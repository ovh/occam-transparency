//! Core enrollment flow.
//!
//! Orchestrates the agent enrollment lifecycle:
//!
//! 1. Validate the TEE quote via the verifier service.
//! 2. Extract MRENCLAVE from the verified quote and check the tenant whitelist.
//! 3. Sign the agent's CSR through the KMS (via [`PkiManager`]).
//! 4. Persist the new enclave record in the database.
//! 5. Return the signed certificate, CA cert, and TTL to the agent.
//!
//! SECURITY:
//! - The Control Plane never holds private keys; only opaque [`KeyRef`] strings.
//! - The tenant is the one the enrolment credential names (2026-10-05,
//!   `occam_shared::enrolment_credential`): a P-256 key the tenant issued,
//!   proved over the binding the quote commits to. `X-Tenant-Id`, relayed by
//!   api-gw as the client sent it, is only checked against it - and, during
//!   the transition, names the tenant of an enrolment with no credential into
//!   a tenant that does not yet require one, audited
//!   `enrollment.legacy_tenant_asserted`. From the cutover (2026-12-01) it is
//!   not read. A renewal is authenticated by the certificate it renews
//!   (`EnrollmentService::renew`, behind api-gw's mTLS). This line said the
//!   tenant was "injected by the API-GW / middleware" until 2026-10-05.
//! - No secrets (quote bytes, MRENCLAVE values) appear in log output.

use std::sync::Arc;

use chrono::Utc;
use uuid::Uuid;

use async_trait::async_trait;
use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use occam_shared::audit_client::{AuditClient, AuditEntry, AuditUnavailable};
use occam_shared::enrolment_credential::{self, Refusal, StoredCredential};
use occam_shared::enrolment_nonce;
use occam_shared::enrolment_recovery::{self, PresentedCertificate, RecoveryRefusal};
use occam_shared::errors::EnrollmentError;
use occam_shared::kms_client::KmsClient;
use occam_shared::types::{
    ActorType, AuditAction, EnclaveStatus, EnrollNonceResponse, EnrollRequest, EnrollResponse,
    KeyRef, KeyType, OccamErrorCode, TeeType,
};
use occam_shared::Measurement;

use crate::mrenclave_registry::MrenclaveRegistry;
use crate::pki::PkiManager;

// ---------------------------------------------------------------------------
// Certificate lifetime
// ---------------------------------------------------------------------------

/// How long before expiry a certificate may be renewed by re-enrolling.
///
/// A re-enrollment inside this window is treated as a renewal rather than a
/// duplicate. The agent uses the same threshold to decide when to ask.
///
/// SECURITY: this must stay well below `CERT_TTL_SECS`. If the TTL is shorter
/// than this window, every certificate is "near expiry" from the moment it is
/// issued, so every re-enrollment takes the renewal branch - duplicate
/// detection never fires, and because that branch runs *before* the MRENCLAVE
/// whitelist check, the whitelist is permanently bypassed for any enclave
/// that has enrolled once. `main` refuses to start on such a configuration.
///
/// Found on 2026-09-02 by a test that could not produce a 409 with the
/// one-hour TTL its fixture used.
///
/// Re-exported, not declared. The agent decides when to *ask* for a renewal
/// using the same number, and it had its own `2 * 3600` in another crate.
/// Renewal worked only while the two matched; see
/// [`occam_shared::cert_lifetime`] for what each way of not matching looks
/// like in the logs, which is the reason this is now one constant.
pub use occam_shared::cert_lifetime::RENEWAL_WINDOW_SECS as CERT_RENEWAL_WINDOW_SECS;

/// A policy's `cert_ttl_secs`, or the minimum if it is below it.
///
/// `main` refuses to *start* on a `CERT_TTL_SECS` below the minimum, and the
/// reason is not cosmetic: a certificate at or under the renewal window is
/// "near expiry" from the moment it is issued, so every re-enrolment takes the
/// renewal branch - which runs before the MRENCLAVE whitelist check. The
/// whitelist is then permanently bypassed for any enclave that has enrolled
/// once.
///
/// A per-policy TTL can reach the same state without going near that check, so
/// it is clamped here rather than trusted. `rest::policies` refuses such a
/// value at write time; this is for rows written before it did, and it says so
/// loudly rather than silently doing something safe - a policy whose stated
/// TTL is not the one in force is a policy that lies.
///
/// The rule itself is `cert_lifetime::effective_ttl_secs`, the one `pki`
/// signs with: until 2026-09-24 this function restated it (`< minimum`), which
/// is how the renewal window once came to be declared twice. `pki` floors
/// every leaf it signs, and the response's `cert_ttl` is read back from the
/// certificate, so what this adds is the warning: breaking its return was
/// watched to change no test on 2026-09-24.
fn clamp_policy_cert_ttl(from_policy: u32, enclave_id: Uuid) -> u32 {
    let floor = occam_shared::cert_lifetime::effective_ttl_secs(from_policy);
    if floor != from_policy {
        tracing::warn!(
            %enclave_id,
            policy_cert_ttl_secs = from_policy,
            issued_cert_ttl_secs = floor,
            "policy asks for a certificate TTL below the minimum; issuing the minimum instead. Below it, every re-enrolment is treated as a renewal and the MRENCLAVE whitelist stops being checked"
        );
        return floor;
    }
    from_policy
}

/// The audit action for a known node's re-enrolment.
///
/// `cert.renewed` only when the certificate was near its end or the enclave
/// stale, which is what a renewal is; `cert.reissued` otherwise - a reboot, a
/// restarted agent, a `--claim-once` attempt. Both get a new certificate. On
/// the reference host on 2026-09-24 one disk-bound check wrote ten `cert.renewed` in
/// two minutes, every one of them `near_expiry=false`, and read like a loop.
const fn reissue_audit_action(cert_near_expiry: bool, is_stale: bool) -> AuditAction {
    if cert_near_expiry || is_stale {
        AuditAction::CertRenewed
    } else {
        AuditAction::CertReissued
    }
}

/// Why an enrolment carrying `encryption_pubkey: []` is refused (400).
pub const EMPTY_ENCRYPTION_KEY_MESSAGE: &str =
    "encryption_pubkey is empty: send the 65-byte uncompressed P-256 point the quote commits to, \
     or omit the field";

/// Why an enrolment carrying `encryption_pubkey_xwing: []` is refused (400).
pub const EMPTY_XWING_KEY_MESSAGE: &str =
    "encryption_pubkey_xwing is empty: send the 1216-byte X-Wing public key the quote commits to, \
     or omit the field";

/// Why an enrolment carrying an X-Wing key without a P-256 key is refused
/// (400): the binding v3 commits to both, and a release falls back to neither.
pub const XWING_KEY_ALONE_MESSAGE: &str =
    "encryption_pubkey_xwing was sent without encryption_pubkey: send both keys, or neither";

/// Why an enrolment whose X-Wing key does not parse is refused (400).
pub const XWING_KEY_INVALID_MESSAGE: &str =
    "encryption_pubkey_xwing is not a 1216-byte X-Wing public key";

/// Why an enrolment carrying `encryption_pubkey_mlkem1024p384: []` is
/// refused (400).
pub const EMPTY_MLKEM1024P384_KEY_MESSAGE: &str =
    "encryption_pubkey_mlkem1024p384 is empty: send the 1665-byte MLKEM1024-P384 public key the \
     quote commits to, or omit the field";

/// Why an enrolment carrying an MLKEM1024-P384 key without a P-256 key is
/// refused (400): the binding v4 commits to every key, and a release falls
/// back to none.
pub const MLKEM1024P384_KEY_ALONE_MESSAGE: &str =
    "encryption_pubkey_mlkem1024p384 was sent without encryption_pubkey: send both keys, or neither";

/// Why an enrolment whose MLKEM1024-P384 key does not parse is refused (400).
pub const MLKEM1024P384_KEY_INVALID_MESSAGE: &str =
    "encryption_pubkey_mlkem1024p384 is not a 1665-byte MLKEM1024-P384 public key";

/// The MLKEM1024-P384 key's shape (2026-12-02, lot PQ-4-KEM), as
/// [`xwing_key_shape_refusal`] for the X-Wing key.
const fn mlkem1024p384_key_shape_refusal(
    p256: Option<&[u8]>,
    mlkem1024p384: Option<&[u8]>,
) -> Option<&'static str> {
    match (p256, mlkem1024p384) {
        (_, Some([])) => Some(EMPTY_MLKEM1024P384_KEY_MESSAGE),
        (None, Some(_)) => Some(MLKEM1024P384_KEY_ALONE_MESSAGE),
        _ => None,
    }
}

/// The X-Wing key's shape, before anything else is read (2026-10-24, lot
/// PQ-2): `None` when the request is acceptable on that ground.
const fn xwing_key_shape_refusal(p256: Option<&[u8]>, xwing: Option<&[u8]>) -> Option<&'static str> {
    match (p256, xwing) {
        (_, Some([])) => Some(EMPTY_XWING_KEY_MESSAGE),
        (None, Some(_)) => Some(XWING_KEY_ALONE_MESSAGE),
        _ => None,
    }
}

/// What starts the reason of an enrolment or a renewal whose CSR is refused
/// (400 `OCCAM_ERR_001`), F-ENRCSR (2026-10-23). `main.rs` answers a reason
/// that starts so as it is: it names the CSR and what to send, nothing
/// internal.
pub const CSR_REFUSED_PREFIX: &str = "CSR refused: ";

/// Why the CSR of `req` is refused, or `None` when it is a PKCS#10 request
/// over a P-256 key whose self-signature verifies (F-ENRCSR, 2026-10-23).
///
/// The check is `occam_shared::x509::parse_csr`, the one the PKI runs again
/// when it signs (`PkiManager::issue_agent_cert`): no second parser. Asked
/// before the nonce is spent and before anything is audited, counted or
/// signed. Until that day the PKI's refusal was the first to see the CSR,
/// after the nonce was spent, the `enrollment.completed` entry stored and
/// the node counted on its credential, and it was answered `503
/// OCCAM_ERR_012`, which the agent retries as transient.
#[must_use]
pub fn csr_refusal(csr: &[u8]) -> Option<String> {
    occam_shared::x509::parse_csr(csr).err().map(|e| {
        format!(
            "{CSR_REFUSED_PREFIX}{e}: send a PKCS#10 request over a P-256 key, signed with that key"
        )
    })
}

/// The `revoke_reason` written on a certificate superseded at renewal:
/// `superseded`, the Display form of `RevocationReason::Superseded` (a test
/// holds the two together).
///
/// Since 2026-09-28. Until then it was `admin_revoked`, because the CHECK on
/// `agent_certificates.revoke_reason` admitted only the five older spellings
/// and an UPDATE writing anything else failed. The schema admits it
/// (`agent_certificates_revoke_reason_allowed`, in the migration's CREATE
/// TABLE), and `deployment/control-plane/06-deploy.sh` migrates the database
/// before the workloads restart, so no pod of this build writes it to a
/// database that refuses it.
/// A pod that did would log a failed revocation and keep renewing: the
/// revocation is not what the enrolment waits on (see `supersession`).
///
/// The public lookup (`/.well-known/revocations/certificates/{serial}`)
/// answers this reason as stored. Rows revoked before the change keep
/// `admin_revoked`.
pub const SUPERSEDED_REVOKE_REASON: &str = "superseded";

/// The `revoked_by` written on a certificate superseded at renewal -
/// revoked, since 2026-10-05, once its replacement has been presented.
///
/// It was the only distinguishing mark while [`SUPERSEDED_REVOKE_REASON`]
/// could not say `superseded`, and is kept: it names the actor, which the
/// reason does not, and the rows revoked before 2026-09-28 are told apart by
/// it alone. A human revocation writes the operator's subject or the tenant
/// id here, never this string.
pub const SUPERSEDED_REVOKED_BY: &str = "enrollment-svc:superseded-at-renewal";

/// Whether a node with this revocation record may enrol.
///
/// `outstanding` is the enclave id of a revocation of this `(tenant_id,
/// node_id)` that no administrator has reinstated, as
/// [`EnclaveStore::outstanding_node_revocation`] answers it.
///
/// Refused whenever one exists, even if the node also holds a live enclave:
/// under this rule that state cannot arise (a refused node gets no new
/// enclave), and the schema's transition records the one legacy form of it -
/// a node already re-enrolled before 2026-09-28 - as reinstated. So a live
/// enclave next to an outstanding revocation is not something to renew
/// around.
///
/// Until 2026-09-28 there was no such check: `find_by_node` skips revoked
/// rows, so a revoked node found nothing and enrolled again as a new enclave
/// on its next boot, and revoking a node lasted until it rebooted.
#[must_use]
pub fn node_standing(outstanding: Option<Uuid>) -> NodeStanding {
    outstanding.map_or(NodeStanding::Admitted, |revoked_enclave| NodeStanding::Refused {
        revoked_enclave,
    })
}

/// What [`node_standing`] decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeStanding {
    /// The node was revoked and not reinstated: refused, naming the revoked
    /// enclave an administrator reinstates it through.
    Refused {
        /// The revoked enclave whose revocation refuses the node.
        revoked_enclave: Uuid,
    },
    /// Nothing refuses the node.
    Admitted,
}

// ---------------------------------------------------------------------------
// Auto-provision configuration
// ---------------------------------------------------------------------------

/// Env var that gates the auto-provisioning code path.
///
/// When unset or not equal to `"true"` (case-insensitive) the service rejects
/// any enrollment that does not carry an explicit, pre-existing `tenant_id`.
const ENV_ALLOW_AUTO_PROVISION: &str = "OCCAM_ALLOW_AUTO_PROVISION";

/// Env var carrying the HMAC-SHA256 key (hex-encoded) used to validate the
/// `bootstrap_token` field of an `EnrollRequest`.
const ENV_BOOTSTRAP_HMAC_KEY: &str = "OCCAM_BOOTSTRAP_HMAC_KEY";

/// The request's bootstrap token, verified against `OCCAM_BOOTSTRAP_HMAC_KEY`
/// (signature, then `exp`), its `jti` not spent: no database, no verifier.
///
/// Called before the quote (`refuse_before_the_verifier`, S-LOW1212,
/// F-1e29032b06 of the audit of 2026-12-12), so an anonymous
/// enrolment with no token spends no nonce and asks verifier-svc nothing,
/// and again where the token is spent.
///
/// # Errors
///
/// [`EnrollmentError::SelfAttestationFailed`]: the key not configured, no
/// token, or the token refused, with the reason it always carried.
fn bootstrap_claims(req: &EnrollRequest, request_id: Uuid) -> Result<BootstrapClaims, EnrollmentError> {
    let hmac_key_hex = std::env::var(ENV_BOOTSTRAP_HMAC_KEY).unwrap_or_default();
    let hmac_key = match hex::decode(hmac_key_hex.trim()) {
        Ok(k) if !k.is_empty() => k,
        _ => {
            tracing::error!(
                request_id = %request_id,
                "Auto-provisioning enabled but {} is missing or invalid",
                ENV_BOOTSTRAP_HMAC_KEY
            );
            return Err(EnrollmentError::SelfAttestationFailed {
                reason: "bootstrap key not configured".to_owned(),
            });
        }
    };

    let token = match req.bootstrap_token.as_deref() {
        Some(t) if !t.is_empty() => t,
        _ => {
            tracing::warn!(
                request_id = %request_id,
                node_id = %req.node_id,
                "Auto-provisioning request missing bootstrap_token"
            );
            return Err(EnrollmentError::SelfAttestationFailed {
                reason: "bootstrap token required".to_owned(),
            });
        }
    };

    verify_bootstrap_token(token, &hmac_key, Utc::now().timestamp()).map_err(|e| {
        tracing::warn!(
            request_id = %request_id,
            node_id = %req.node_id,
            reason = e.reason(),
            "Auto-provisioning request bootstrap_token refused"
        );
        EnrollmentError::SelfAttestationFailed {
            reason: e.reason().to_owned(),
        }
    })
}

/// Returns `true` when `OCCAM_ALLOW_AUTO_PROVISION` is set to `"true"`.
fn auto_provision_enabled() -> bool {
    std::env::var(ENV_ALLOW_AUTO_PROVISION)
        .is_ok_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
}

/// The longest `jti` a bootstrap token may carry, in bytes. The column that
/// remembers spent ones (`bootstrap_tokens_spent.jti`) has the same bound in
/// a CHECK, so a longer one is refused here rather than by the INSERT.
pub const BOOTSTRAP_JTI_MAX_LEN: usize = 128;

/// What a bootstrap token that verifies says: when it stops being valid, and
/// the identifier that is spent on its first use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapClaims {
    /// `exp`, Unix seconds. The token is refused from this instant on.
    pub exp: i64,
    /// `jti`, 1 to [`BOOTSTRAP_JTI_MAX_LEN`] bytes, spent on first use.
    pub jti: String,
}

/// Why a bootstrap token was refused.
///
/// Distinct variants for the log line; the agent is answered the same
/// generic refusal for every one of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootstrapTokenError {
    /// Not `<payload_b64url>.<sig_hex>`, or the HMAC does not verify. Nothing
    /// in the payload is read before the signature is.
    Invalid,
    /// Signed, but the payload is not a JSON object with an integer `exp`.
    MissingExp,
    /// Signed, but no `jti` string of 1 to [`BOOTSTRAP_JTI_MAX_LEN`] bytes.
    MissingJti,
    /// Signed and well-formed, and `exp` has passed.
    Expired,
}

impl BootstrapTokenError {
    /// The reason logged, and carried in `SelfAttestationFailed` (which the
    /// agent never sees: the response body is `sanitized_message`).
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Invalid => "invalid bootstrap token",
            Self::MissingExp => "bootstrap token has no exp",
            Self::MissingJti => "bootstrap token has no jti",
            Self::Expired => "bootstrap token expired",
        }
    }
}

/// Verifies a bootstrap token and returns its claims.
///
/// Token format: `<payload_b64url>.<sig_hex>` where `sig_hex` =
/// `HMAC_SHA256(key, payload_bytes)` and the payload is a JSON object:
///
/// ```text
/// {"exp": <unix seconds>, "jti": "<1 to 128 bytes, unique per token>"}
/// ```
///
/// Until 2026-09-28 this checked the HMAC and nothing else. Its own
/// documentation said the payload "SHOULD include" an `exp` and that "the
/// caller is expected to also enforce" it; no caller did, so a bootstrap
/// token never expired, and it could be presented any number of times - each
/// presentation a new auto-provisioned tenant. Now `exp` is enforced here
/// (`now >= exp` is refused) and `jti` is returned for the caller to spend
/// ([`TenantStore::spend_bootstrap_token`]): a token opens one enrolment.
///
/// **Transition:** a token without `exp` or without `jti` is refused. Every
/// token minted before that day is therefore dead, with no grace period -
/// deliberately: nothing in this repository mints them (an operator signs the
/// payload with `OCCAM_BOOTSTRAP_HMAC_KEY` by hand), auto-provisioning is off
/// unless `OCCAM_ALLOW_AUTO_PROVISION` is set, and a grace period for tokens
/// that never expired would be one more way for them not to.
///
/// SECURITY:
/// - The signature is checked first, in constant time
///   ([`subtle::ConstantTimeEq`]); nothing in an unsigned payload is parsed.
/// - `exp` and `jti` are read only from a payload the key holder signed.
///
/// # Errors
///
/// A [`BootstrapTokenError`] naming the first check that failed.
fn verify_bootstrap_token(
    token: &str,
    hmac_key: &[u8],
    now: i64,
) -> Result<BootstrapClaims, BootstrapTokenError> {
    use BootstrapTokenError::{Expired, Invalid, MissingExp, MissingJti};

    let mut parts = token.splitn(2, '.');
    let payload_b64 = match parts.next() {
        Some(p) if !p.is_empty() => p,
        _ => return Err(Invalid),
    };
    let sig_hex = match parts.next() {
        Some(s) if !s.is_empty() => s,
        _ => return Err(Invalid),
    };

    let provided_sig = match hex::decode(sig_hex) {
        Ok(v) if v.len() == 32 => v,
        _ => return Err(Invalid),
    };

    let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| Invalid)?;

    let mut mac = Hmac::<Sha256>::new_from_slice(hmac_key).map_err(|_| Invalid)?;
    mac.update(payload_bytes.as_slice());
    let expected = mac.finalize().into_bytes();

    // `GenericArray::as_slice` is deprecated in generic-array 1.x; indexing
    // yields the same slice without the deprecation.
    if !bool::from(expected[..].ct_eq(&provided_sig[..])) {
        return Err(Invalid);
    }

    // Signed: the payload is the key holder's, and only now is it read.
    let payload: serde_json::Value =
        serde_json::from_slice(&payload_bytes).map_err(|_| MissingExp)?;
    let exp = payload
        .get("exp")
        .and_then(serde_json::Value::as_i64)
        .ok_or(MissingExp)?;
    let jti = payload
        .get("jti")
        .and_then(serde_json::Value::as_str)
        .filter(|j| !j.is_empty() && j.len() <= BOOTSTRAP_JTI_MAX_LEN)
        .ok_or(MissingJti)?;
    if now >= exp {
        return Err(Expired);
    }
    Ok(BootstrapClaims {
        exp,
        jti: jti.to_owned(),
    })
}

// ---------------------------------------------------------------------------
// Verifier trait (mock-friendly)
// ---------------------------------------------------------------------------

/// Result returned by the quote verifier after successful validation.
#[derive(Debug, Clone)]
pub struct VerifiedQuote {
    /// Measurement extracted from the quote, whole: SEV-SNP MEASUREMENT or
    /// TDX MRTD (48 bytes), or a 32-byte SHA-256 value. Until 2026-09-28 a `[u8; 32]`
    /// holding the first half of the two SHA-384 values.
    pub mrenclave: Measurement,
    /// Signer identity extracted from the quote, whole (SEV-SNP
    /// ID_KEY_DIGEST or TDX MROWNER 48 bytes, or a 32-byte SHA-256 value).
    pub mrsigner: Measurement,
    /// Whether the quote passed basic structural checks.
    pub valid: bool,
}

// ---------------------------------------------------------------------------
// Node ID derivation
// ---------------------------------------------------------------------------

/// Derives a stable, attestation-bound node identifier from verified quote data.
///
/// Format: `N_<hostname>_<hash32>`
///
/// Where `hash32` = first 16 bytes of SHA-256(tee_type || measurement || mrsigner || hostname)
/// encoded as 32 lowercase hex characters (128-bit collision resistance).
///
/// `measurement` and `mrsigner` are hashed whole. Since 2026-09-28 that is 48
/// bytes each for SEV-SNP and TDX where it was their first 32, so every
/// SEV-SNP and TDX node derives a **new** node id at the cutover and enrols as
/// a new enclave; 32-byte values keep their node ids. The tee type fixes both lengths,
/// so the concatenation stays unambiguous.
///
/// SECURITY properties:
/// - Two nodes with the same hostname but different firmware get different IDs.
/// - A malicious agent cannot impersonate a legitimate node without matching
///   the exact TEE measurement (which is verified server-side from the quote).
/// - The hostname is included for human-readable correlation only; identity
///   depends on the attested measurement, not the self-declared hostname.
pub fn derive_node_id(
    hostname: &str,
    tee_type: occam_shared::types::TeeType,
    measurement: &Measurement,
    mrsigner: &Measurement,
) -> String {
    let mut input = Vec::with_capacity(160);
    input.extend_from_slice(tee_type.to_string().as_bytes());
    input.extend_from_slice(measurement.as_bytes());
    input.extend_from_slice(mrsigner.as_bytes());
    input.extend_from_slice(hostname.as_bytes());
    let hash = occam_shared::crypto::sha256(&input);
    // 16 bytes → 32 hex chars - 128-bit space, collision-resistant for any realistic fleet size
    let hex: String = {
        use std::fmt::Write as _;
        hash[..16]
            .iter()
            .fold(String::with_capacity(32), |mut acc, b| {
                let _ = write!(acc, "{b:02x}");
                acc
            })
    };
    format!("N_{hostname}_{hex}")
}

/// An enrolment request past the checks that need neither the verifier nor
/// the database (`EnrollmentService::checked_request`).
struct CheckedRequest {
    /// The server nonce the quote must commit to, its tag and age checked.
    nonce: [u8; enrolment_nonce::NONCE_LEN],
    /// The P-256 encryption key as sent, empty when absent.
    encryption_pubkey: Vec<u8>,
    /// The 32-byte binding the quote commits to and a credential's proof
    /// of possession signs.
    binding: [u8; 32],
}

/// Trait abstracting the verifier-svc call.
///
/// In production this calls the verifier-svc gRPC endpoint.
/// For unit tests a mock implementation is provided.
#[async_trait]
pub trait QuoteVerifier: Send + Sync {
    /// Verifies a TEE quote and returns the extracted measurement.
    ///
    /// `user_data` is what the quote must be bound to - for enrolment, the
    /// SHA-256 of the CSR. **It used to be absent from this signature**, and
    /// the production implementation passed `Vec::new()`, so the verifier's
    /// `report_data` comparison was skipped: it is guarded by
    /// `if !user_data.is_empty()`.
    ///
    /// SECURITY: without it the quote proves that *some* enclave exists and
    /// binds that fact to nothing. The agent has always computed
    /// `user_data[..32] = SHA256(csr)` - its module documentation says so -
    /// and the control plane discarded it, so a quote captured from anywhere
    /// could be presented with an attacker's CSR and yield a certificate
    /// authenticating them as an enclave of that tenant. The bootstrap token
    /// does not close it: that is only required on the auto-provisioning
    /// path, and an enrolment carrying an explicit `tenant_id` needs no
    /// token at all.
    ///
    /// # Errors
    ///
    /// Returns [`EnrollmentError::SelfAttestationFailed`] if the quote
    /// cannot be verified, or if it is not bound to `user_data`.
    async fn verify_quote(
        &self,
        quote: &[u8],
        tee_type: TeeType,
        user_data: &[u8],
    ) -> Result<VerifiedQuote, EnrollmentError>;
}

/// Mock verifier that always succeeds.
///
/// Derives MRENCLAVE deterministically from the quote so that tests can set
/// up matching whitelist entries: a 48-byte quote is a 48-byte (SEV-SNP or
/// TDX) measurement, anything else is padded or cut to 32.
///
/// SECURITY: test-only, and since 2026-09-08 that is **enforced** rather
/// than requested. This comment was the only thing standing between the type
/// and a release binary: there was no `cfg` at all, and the use sites were
/// already inside `#[cfg(test)] mod tests`, which is why nothing broke and
/// why nobody noticed. `#[cfg(test)]` rather than the `test-mocks` feature
/// because both users are in this crate.
#[cfg(test)]
#[derive(Debug, Default)]
pub struct MockQuoteVerifier {
    /// The only `user_data` this double accepts, when set: what a genuine
    /// quote's `report_data` would commit to. `None` accepts any non-empty
    /// block, which is what every test before 2026-09-29 relied on.
    required_user_data: Option<Vec<u8>>,
    /// Every TEE type it was asked to verify a quote as, in order (B300-13:
    /// a composite enrols on its CPU quote, asked as its CPU type).
    asked: std::sync::Mutex<Vec<TeeType>>,
}

#[cfg(test)]
impl MockQuoteVerifier {
    /// Creates a new mock verifier.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A verifier whose quote committed to `user_data` and nothing else, as
    /// verifier-svc's `report_data` comparison would have it: any other block
    /// is refused as a mismatch. How a test tells the binding the service
    /// verifies against from the one an agent computed.
    #[must_use]
    pub fn bound_to(user_data: &[u8]) -> Self {
        Self {
            required_user_data: Some(user_data.to_vec()),
            asked: std::sync::Mutex::default(),
        }
    }

    /// The TEE types it was asked to verify a quote as, in order.
    pub fn asked(&self) -> Vec<TeeType> {
        self.asked.lock().expect("the lock").clone()
    }
}

#[cfg(test)]
#[async_trait]
impl QuoteVerifier for MockQuoteVerifier {
    async fn verify_quote(
        &self,
        quote: &[u8],
        tee_type: TeeType,
        user_data: &[u8],
    ) -> Result<VerifiedQuote, EnrollmentError> {
        self.asked.lock().expect("the lock").push(tee_type);
        if quote.is_empty() {
            return Err(EnrollmentError::SelfAttestationFailed {
                reason: "empty quote".to_owned(),
            });
        }
        // The mock cannot compare a real `report_data` - that is
        // verifier-svc's job and is tested there. What it can do, and what
        // matters here, is refuse to pretend a quote bound to nothing was
        // verified. The bug this guards against was literally `Vec::new()`
        // at the call site.
        if user_data.is_empty() {
            return Err(EnrollmentError::SelfAttestationFailed {
                reason: "quote submitted with no binding".to_owned(),
            });
        }
        if self
            .required_user_data
            .as_deref()
            .is_some_and(|required| required != user_data)
        {
            return Err(EnrollmentError::SelfAttestationFailed {
                reason: "Report data mismatch".to_owned(),
            });
        }

        // Deterministic: a 48-byte quote is taken whole; anything else is
        // padded or truncated to 32 bytes.
        let mrenclave = if quote.len() == Measurement::SHA384_LEN {
            Measurement::from_bytes(quote)
        } else {
            let mut padded = [0u8; 32];
            let copy_len = quote.len().min(32);
            padded[..copy_len].copy_from_slice(&quote[..copy_len]);
            Measurement::from_bytes(&padded)
        }
        .expect("32 or 48 bytes");

        // mrsigner: derive from mrenclave bytes (predictable in tests).
        let mrsigner = Measurement::from_bytes(&occam_shared::crypto::sha256(mrenclave.as_bytes()))
            .expect("32 bytes");

        Ok(VerifiedQuote {
            mrenclave,
            mrsigner,
            valid: true,
        })
    }
}

// ---------------------------------------------------------------------------
// Enclave persistence trait
// ---------------------------------------------------------------------------

/// Record representing an enrolled enclave in the database.
#[derive(Debug, Clone)]
pub struct EnclaveRecord {
    /// Unique enclave identifier.
    pub enclave_id: Uuid,
    /// Owning tenant.
    pub tenant_id: Uuid,
    /// Kubernetes node identifier.
    pub node_id: String,
    /// TEE type of this enclave.
    pub tee_type: TeeType,
    /// Current lifecycle status.
    pub status: EnclaveStatus,
    /// When the enclave was enrolled.
    pub enrolled_at: chrono::DateTime<Utc>,
    /// When the agent certificate expires (enrolled_at + cert_ttl).
    pub cert_expires_at: chrono::DateTime<Utc>,
    /// TEE measurement (MRENCLAVE / SEV measurement / MRTD), whole: 32 or 48
    /// bytes. 32 zero bytes if unavailable.
    pub mrenclave: Measurement,
    /// Signer identity (MRSIGNER / SEV ID_KEY_DIGEST / MROWNER), whole. 32
    /// zero bytes if unavailable.
    pub mrsigner: Measurement,
    /// The P-256 point a released secret is wrapped to, if the agent
    /// registered one. `None` means releases return the secret over TLS,
    /// which is what every agent got before 2026-09-08.
    pub encryption_pubkey: Option<Vec<u8>>,
    /// The X-Wing public key (1216 bytes) a release wraps to with
    /// `secret_wrap` v2 (2026-10-24, lot PQ-2), when the agent registered
    /// one beside its P-256 key, both bound by the enrolment binding v3.
    pub encryption_pubkey_xwing: Option<Vec<u8>>,
    /// The MLKEM1024-P384 public key (1665 bytes) a release wraps to with
    /// `secret_wrap` v3 (2026-12-02, lot PQ-4-KEM), when the agent registered
    /// one, every key bound by the enrolment binding v4.
    pub encryption_pubkey_mlkem1024p384: Option<Vec<u8>>,
}

/// One agent leaf certificate, as `agent_certificates` stores it.
///
/// This exists because an issued leaf used to be recorded nowhere. The serial
/// was minted inside `build_and_sign`, used, and dropped, so the only
/// revocation this product had was `revocation_list`, keyed on `enclave_id` -
/// which a superseded certificate and its replacement both carry. A restarted
/// agent therefore left its previous certificate alive and usable for the rest
/// of its TTL and nothing could cut it short.
#[derive(Debug, Clone)]
pub struct AgentCertificateRecord {
    /// The serial as DER carries it, straight from
    /// [`occam_shared`]-encoded certificate via [`IssuedCertificate`]. Never
    /// re-derived: see that type for the one-in-128 case where a second
    /// derivation disagrees.
    pub serial: Vec<u8>,
    /// The enclave the certificate names in its `CN`.
    pub enclave_id: Uuid,
    /// The owning tenant, its `O`.
    pub tenant_id: Uuid,
    /// The region that issued it.
    pub region: String,
    /// The subject exactly as signed, from `pki::agent_subject_dn`.
    pub subject_dn: String,
    /// Start of validity, as the certificate declares it.
    pub not_before: chrono::DateTime<Utc>,
    /// End of validity, as the certificate declares it.
    pub not_after: chrono::DateTime<Utc>,
    /// How the certificate was obtained (2026-10-05):
    /// `agent_certificates.issued_via`.
    pub issued_via: IssuedVia,
    /// The enrolment credential that admitted it, when one did:
    /// `agent_certificates.enrolment_credential_id`. What
    /// `DELETE /enrolment-credentials/{id}?revoke_enclaves=true` follows.
    /// `None` here (a renewal over mTLS) is recorded by the PostgreSQL store
    /// as the credential of the enclave's latest certificate that names one,
    /// so the column outlives the retention of the first certificate; and a
    /// credential set here is recorded only while it is unrevoked
    /// (S-CREDREVOKE, 2026-12-12, `pg_stores::AGENT_CERTIFICATE_INSERT`).
    pub enrolment_credential_id: Option<Uuid>,
    /// The `pki_certificates` row of the CA that signed it (2026-10-06),
    /// `IssuedCertificate::issuer_ca_id`: `agent_certificates.issuer_ca_id`.
    /// The PostgreSQL store records the certificate only while that row is
    /// the tenant's live CA, so a certificate signed by a CA a rotation has
    /// just retired is never recorded, and api-gw admits it nowhere.
    pub issuer_ca_id: Uuid,
}

/// How an agent certificate was obtained (2026-10-05), as
/// `agent_certificates.issued_via` stores it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssuedVia {
    /// A first enrolment or a reboot, with the tenant's credential proved.
    Credential,
    /// `POST /v1/enroll/renew`, authenticated by the certificate it renews.
    RenewalMtls,
    /// No credential: the tenant a header named, during the transition.
    Legacy,
    /// Auto-provisioning with an operator's bootstrap token.
    BootstrapToken,
    /// `POST /v1/enroll` with `enrolment_recovery` (R-AGENTRECOVER,
    /// 2026-12-21): authenticated by the node's last certificate, expired,
    /// and the proof of its key, beside the quote.
    Recovery,
}

impl IssuedVia {
    /// The column's spelling, which its CHECK admits.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Credential => "credential",
            Self::RenewalMtls => "renewal_mtls",
            Self::Legacy => "legacy",
            Self::BootstrapToken => "bootstrap_token",
            Self::Recovery => "recovery",
        }
    }
}

/// What consuming a credential for one node came to
/// ([`EnclaveStore::admit_with_credential`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialAdmission {
    /// Admitted; `first` when this node was not admitted by it before (the
    /// count went up), `false` for a node it already admitted (a reboot).
    Admitted {
        /// A new node for this credential.
        first: bool,
    },
    /// It already admitted `max_nodes` distinct nodes.
    Exhausted,
    /// Revoked or expired between the check and the consumption.
    Gone,
}

/// The authenticated identity a renewal over mTLS carries
/// (`POST /enroll/renew`): what api-gw's admission read from the client
/// certificate, relayed under the internal token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenewalIdentity {
    /// The enclave the presented certificate names.
    pub enclave_id: Uuid,
    /// Its tenant.
    pub tenant_id: Uuid,
}

/// A certificate presented for a recovery, as `agent_certificates` holds it
/// (R-AGENTRECOVER, 2026-12-21): [`EnclaveStore::recovery_certificate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryCertificate {
    /// The enclave it was issued to.
    pub enclave_id: Uuid,
    /// Its tenant.
    pub tenant_id: Uuid,
    /// The `pki_certificates` row of the CA that signed it; `None` for a
    /// certificate recorded before the column, which recovers nothing.
    pub issuer_ca_id: Option<Uuid>,
    /// Revoked (superseded, by an administrator, by a compromise rotation).
    pub revoked: bool,
    /// No certificate of its enclave issued after it was ever presented. One
    /// issued and never presented does not count: its answer may have been
    /// lost on the way to the agent, which then still holds only this one.
    pub newest: bool,
}

/// Persistence layer for enclave records.
///
/// Implementations may target PostgreSQL (via sqlx), or an in-memory store
/// for testing.
#[async_trait]
pub trait EnclaveStore: Send + Sync {
    /// Inserts a new enclave record.
    ///
    /// # Errors
    ///
    /// Returns [`EnrollmentError::DatabaseError`] on persistence failure.
    async fn insert(&self, record: &EnclaveRecord) -> Result<(), EnrollmentError>;

    /// Looks up an enclave by its identifier.
    ///
    /// # Errors
    ///
    /// Returns [`EnrollmentError::DatabaseError`] on persistence failure.
    async fn find_by_id(&self, enclave_id: Uuid) -> Result<Option<EnclaveRecord>, EnrollmentError>;

    /// Checks whether a node already has an enrolled enclave for the tenant.
    ///
    /// # Errors
    ///
    /// Returns [`EnrollmentError::DatabaseError`] on persistence failure.
    async fn find_by_node(
        &self,
        tenant_id: Uuid,
        node_id: &str,
    ) -> Result<Option<EnclaveRecord>, EnrollmentError>;

    /// Finds any enclave for a given node_id, regardless of tenant.
    /// Used during auto-provisioning to detect if a node was already enrolled.
    ///
    /// # Errors
    ///
    /// Returns [`EnrollmentError::DatabaseError`] on persistence failure.
    async fn find_by_node_id(
        &self,
        node_id: &str,
    ) -> Result<Option<EnclaveRecord>, EnrollmentError>;

    /// The enclave id of a revocation of this node that no administrator has
    /// reinstated, or `None` when nothing refuses it (2026-09-28).
    ///
    /// Read from `node_revocations`, which a trigger fills on every
    /// `UPDATE enclaves SET status = 'revoked'` and which outlives a deleted
    /// enclave - so deleting a revoked enclave does not readmit its node. The
    /// decision is [`node_standing`].
    ///
    /// # Errors
    ///
    /// Returns [`EnrollmentError::DatabaseError`] on persistence failure, and
    /// the caller refuses the enrolment: a node whose standing cannot be read
    /// is not admitted.
    async fn outstanding_node_revocation(
        &self,
        tenant_id: Uuid,
        node_id: &str,
    ) -> Result<Option<Uuid>, EnrollmentError>;

    /// Updates the certificate expiry and resets status to `enrolled`.
    ///
    /// Called during certificate renewal: the enclave keeps its ID,
    /// only the cert TTL and status are refreshed.
    ///
    /// # Errors
    ///
    /// Returns [`EnrollmentError::DatabaseError`] on persistence failure.
    /// `encryption_pubkey` is the key **this** enrolment committed to, and
    /// replaces the stored one when present.
    ///
    /// The agent's encryption keypair is ephemeral and in memory only, so it
    /// is a different key after every restart - and the agent restarts on
    /// every certificate renewal, by design, because `reqwest` freezes the
    /// identity it was built with. This method used to update only
    /// `cert_expires_at`, so the control plane kept wrapping released secrets
    /// to the key from the node's *first* enrolment, which no running agent
    /// still held.
    ///
    /// The enrolment quote binds `SHA256(csr ‖ encryption_pubkey)`, so the new
    /// key arrives proven. Discarding it was the exact failure this repository
    /// names first: the agent computed the binding correctly and the control
    /// plane threw the result away.
    ///
    /// `None` leaves the stored key alone - agents enrolled before 2026-09-08
    /// register none, and overwriting with nothing would take away a working
    /// key.
    ///
    /// `encryption_pubkey_xwing` (2026-10-24) moves with the P-256 key: when
    /// a P-256 key is offered, the stored X-Wing key becomes the request's,
    /// `None` included, since an agent that enrolled again without one holds
    /// no X-Wing key any more and a v2 wrap to the old one would reach
    /// nobody; when no P-256 key is offered both are left alone. The
    /// MLKEM1024-P384 key (2026-12-02) moves the same way.
    async fn renew_cert(
        &self,
        enclave_id: Uuid,
        new_cert_expires_at: chrono::DateTime<Utc>,
        encryption_pubkey: Option<&[u8]>,
        encryption_pubkey_xwing: Option<&[u8]>,
        encryption_pubkey_mlkem1024p384: Option<&[u8]>,
    ) -> Result<(), EnrollmentError>;

    /// `cert_ttl_secs` from the policy that governs this enclave, if any.
    ///
    /// Two readings, the two ways a policy governs an enclave - the same two
    /// `policy-engine` decides by:
    ///
    /// - **a tenant that signs its policies** (a registered key): the policy
    ///   of the *verified* signed set whose whitelist lists `mrenclave`,
    ///   through `occam_shared::policy_set_store::load_verified` and
    ///   `policy_set::select` - at first enrolment as at renewal, since the
    ///   measurement selects it and no `enclaves.policy_id` is needed. Never
    ///   the stored column of such a tenant unverified: an operator could
    ///   rewrite it. A set that does not verify, or selects nothing, answers
    ///   `None`: the certificate **is issued**, under the deployment default
    ///   TTL, with a warning naming the reason. That is a decision, not an
    ///   oversight (2026-10-05): admission to enrolment is gates 1 and 2 -
    ///   the measurement on the whitelist, the whitelist's signature - and
    ///   this lookup only sizes the certificate; refusing here would make a
    ///   TTL read a third admission gate, applied to renewals of running
    ///   nodes as well. What such a certificate admits is the agent's mTLS
    ///   endpoints, and every attestation through them is refused by
    ///   policy-engine on the same grounds (no verified set, no policy
    ///   selected), so no enclave reaches `verified` and no secret is
    ///   released under it. A set whose signature does not verify
    ///   (`LoadError::Invalid`, tampering or a half-written update) is in
    ///   this case; refusing the enrolment on it instead is an open choice
    ///   for the user, not made here;
    /// - **any other tenant**: the policy attached to `enclave_id`
    ///   (`enclaves.policy_id`), `None` at first enrolment (`enclave_id` is
    ///   `None`: a policy is attached afterwards) or when the policy is gone.
    ///
    /// Until 2026-10-05 only the second reading existed, and a signed tenant's
    /// enclaves are bound to no policy: its `cert_ttl_secs` - signed, and
    /// covered by the signature - was inert, every certificate carrying
    /// `CERT_TTL_SECS` (audit of 2026-10-03, *Moyennes*).
    ///
    /// This field was **inert** until 2026-09-17: validated, stored, returned
    /// by the API and round-tripped through the policy engine, and read by
    /// nothing. A policy asking for one hour got whatever `CERT_TTL_SECS` said,
    /// with no error anywhere. That is the inverse of this repository's usual
    /// defect - normally the evaluator enforces what the API cannot express;
    /// here the API expressed what nothing enforced.
    ///
    /// # Errors
    ///
    /// Returns [`EnrollmentError::DatabaseError`] on persistence failure, and
    /// when a signed tenant's policies could not be read or opened (OKMS
    /// unavailable included): the enrolment is then refused and retried,
    /// never issued under a TTL nobody chose.
    async fn policy_cert_ttl(
        &self,
        tenant_id: Uuid,
        enclave_id: Option<Uuid>,
        mrenclave: &Measurement,
    ) -> Result<Option<u32>, EnrollmentError>;

    /// Record an agent leaf certificate as it is issued.
    ///
    /// Called on **both** issue paths in [`EnrollmentService::enroll`] - the
    /// re-issue for an already-enrolled node and the first enrolment. Recording
    /// on one of the two would be this repository's defect repeating: the
    /// unrecorded path's certificates would be invisible to
    /// `POST /pki/certificates/{serial}/revoke`, invisible to the public
    /// lookup, and - since api-gw admits an agent only when its serial is on
    /// file - unable to authenticate at all.
    ///
    /// # Errors
    ///
    /// Returns [`EnrollmentError::DatabaseError`] on persistence failure, and
    /// the caller must **fail the enrolment**. Returning a certificate that was
    /// not recorded would hand the agent an identity that no authorisation
    /// check can admit and no operator can revoke; a loud failure the agent
    /// retries is strictly better than a quiet one it cannot.
    async fn record_agent_certificate(
        &self,
        record: &AgentCertificateRecord,
    ) -> Result<(), EnrollmentError>;

    /// Revoke every unrevoked certificate of `enclave_id` issued no later than
    /// the one whose serial is `current_serial`, except that one. Returns how
    /// many were revoked.
    ///
    /// Called by `supersession::sweep_once` once `current_serial` has been
    /// presented (2026-10-05), so a superseded certificate stops being
    /// admitted at api-gw's mTLS serial check instead of living out its TTL -
    /// and never before the agent has shown it holds the replacement. From
    /// 2026-09-24 to 2026-10-05 the re-issue path called it as soon as the
    /// replacement was recorded, and a lost response left the agent with
    /// only a revoked certificate. Until 2026-09-24 nothing called it.
    ///
    /// "No later than", not "all but": two renewals racing for one enclave
    /// must leave the newer certificate standing, whichever finishes last. And
    /// if `current_serial` is not on file, nothing is revoked - a replacement
    /// that was never recorded must not cost the agent the one it holds.
    ///
    /// Writes [`SUPERSEDED_REVOKE_REASON`] and [`SUPERSEDED_REVOKED_BY`].
    ///
    /// # Errors
    ///
    /// Returns [`EnrollmentError::DatabaseError`] on persistence failure.
    async fn revoke_superseded_certificates(
        &self,
        enclave_id: Uuid,
        current_serial: &[u8],
    ) -> Result<u64, EnrollmentError>;

    /// For each enclave, its newest unexpired certificate that has been
    /// presented (`first_presented_at` set by api-gw's mTLS serial check)
    /// while an older certificate of the enclave - issued no later than it -
    /// is unrevoked and not yet expired at `now`. At most `limit` enclaves.
    ///
    /// What `supersession::sweep_once` revokes from, through
    /// [`EnclaveStore::revoke_superseded_certificates`].
    ///
    /// # Errors
    ///
    /// Returns [`EnrollmentError::DatabaseError`] on persistence failure.
    async fn presented_successors(
        &self,
        now: chrono::DateTime<Utc>,
        limit: i64,
    ) -> Result<Vec<crate::supersession::PresentedSuccessor>, EnrollmentError>;

    /// How many enclaves, not revoked, have a newest certificate - unrevoked,
    /// unexpired at `now` - that has never been presented although the
    /// enclave attested more than `grace_secs` after that certificate was
    /// issued (`enclaves.last_attestation_at`). An attestation reaches
    /// api-gw over mTLS, through the serial check that writes
    /// `first_presented_at`, so a non-zero count means that write is missing
    /// or the agent presents an older certificate (`supersession`, "A writer
    /// this crate does not own").
    ///
    /// # Errors
    ///
    /// Returns [`EnrollmentError::DatabaseError`] on persistence failure.
    async fn unpresented_renewals(
        &self,
        now: chrono::DateTime<Utc>,
        grace_secs: i64,
    ) -> Result<u64, EnrollmentError>;

    /// The right to run one supersession sweep, or `None` when another
    /// replica holds it. Held until the lease is dropped.
    ///
    /// # Errors
    ///
    /// Returns [`EnrollmentError::DatabaseError`] on persistence failure.
    async fn supersession_lease(
        &self,
    ) -> Result<Option<crate::supersession::SweepLease>, EnrollmentError>;

    /// Spend an enrolment nonce: `true` the first time it is presented,
    /// `false` every time after (2026-09-29).
    ///
    /// One `INSERT … ON CONFLICT (nonce) DO NOTHING` into
    /// `enrolment_nonces_spent`, so two replicas presented the same nonce at
    /// once cannot both see it unspent. `expires_at` is the instant past which
    /// [`occam_shared::enrolment_nonce::check`] refuses the nonce on its age
    /// alone, kept so `retention` can delete the row an hour later.
    ///
    /// Called after the quote has verified against the nonce and before
    /// anything is issued: an anonymous caller cannot make this write rows,
    /// because it cannot produce a verifying quote.
    ///
    /// # Errors
    ///
    /// Returns [`EnrollmentError::DatabaseError`] on persistence failure - and
    /// the enrolment is then refused: a nonce that cannot be spent is not
    /// accepted.
    async fn spend_enrolment_nonce(
        &self,
        nonce: &[u8; occam_shared::enrolment_nonce::NONCE_LEN],
        expires_at: chrono::DateTime<Utc>,
    ) -> Result<bool, EnrollmentError>;

    /// The enrolment credential `id`, as stored (2026-10-05), `None` when
    /// there is none. A row whose key, measurements or bound cannot be read
    /// is an error, never a credential admitting more than it says.
    ///
    /// # Errors
    ///
    /// [`EnrollmentError::DatabaseError`] on persistence failure.
    async fn enrolment_credential(
        &self,
        id: Uuid,
    ) -> Result<Option<StoredCredential>, EnrollmentError>;

    /// Consume credential `id` for `node_id`, in one transaction
    /// (2026-10-05): `INSERT … ON CONFLICT DO NOTHING` into
    /// `enrolment_credential_nodes` (INSERT only, as granted), then, for a
    /// node new to it, the conditional increment of `nodes_admitted` - under
    /// `max_nodes`, unrevoked, unexpired - or, for a node it already
    /// admitted, `last_used_at` alone. Nothing is written unless it admits.
    ///
    /// # Errors
    ///
    /// [`EnrollmentError::DatabaseError`] on persistence failure; the
    /// enrolment is then refused.
    async fn admit_with_credential(
        &self,
        id: Uuid,
        node_id: &str,
    ) -> Result<CredentialAdmission, EnrollmentError>;

    /// The certificate `serial`, as a recovery reads it (R-AGENTRECOVER,
    /// 2026-12-21): its enclave and tenant, the CA it was recorded under,
    /// whether it is revoked and whether it is its enclave's newest, the
    /// later ones never presented left out. `None` when no certificate has
    /// that serial. `SELECT` on `agent_certificates` only.
    ///
    /// # Errors
    ///
    /// [`EnrollmentError::DatabaseError`] on persistence failure; the
    /// recovery is then refused (503) and retried.
    async fn recovery_certificate(&self, serial: &[u8]) -> Result<Option<RecoveryCertificate>, EnrollmentError>;
}

// ---------------------------------------------------------------------------
// Tenant auto-provisioning
// ---------------------------------------------------------------------------

/// Minimal tenant record for auto-provisioning.
#[derive(Debug, Clone)]
pub struct TenantRecord {
    /// Unique tenant identifier.
    pub id: Uuid,
    /// Tenant name.
    pub name: String,
    /// Home region.
    pub region: String,
}

/// Persistence layer for tenant records.
#[async_trait]
pub trait TenantStore: Send + Sync {
    /// Creates a new tenant and returns it.
    ///
    /// # Errors
    ///
    /// Returns [`EnrollmentError::DatabaseError`] on persistence failure.
    async fn create(&self, record: &TenantRecord) -> Result<(), EnrollmentError>;

    /// Finds a tenant by id.
    ///
    /// # Errors
    ///
    /// Returns [`EnrollmentError::DatabaseError`] on persistence failure.
    async fn find_by_id(&self, id: Uuid) -> Result<Option<TenantRecord>, EnrollmentError>;

    /// Finds a tenant by name (for retry dedup).
    async fn find_by_name(&self, name: &str) -> Result<Option<TenantRecord>, EnrollmentError>;

    /// Spend a bootstrap token's `jti`: `true` when this is its first use,
    /// `false` when it was already spent (2026-09-28).
    ///
    /// One atomic step - `INSERT … ON CONFLICT (jti) DO NOTHING` and the row
    /// count - so two replicas handed the same token at once cannot both see
    /// it unspent. `expires_at` is the token's `exp`, stored with it.
    ///
    /// Spent at verification, before the tenant is resolved or created: a
    /// token opens one enrolment attempt, whatever its outcome. A freshly
    /// auto-provisioned tenant has an empty whitelist, so its first attempt
    /// is always refused, and the retry after an administrator fills the
    /// whitelist needs a new token.
    ///
    /// # Errors
    ///
    /// Returns [`EnrollmentError::DatabaseError`] on persistence failure; the
    /// caller refuses the enrolment rather than admit a token it could not
    /// spend.
    async fn spend_bootstrap_token(
        &self,
        jti: &str,
        expires_at: chrono::DateTime<Utc>,
    ) -> Result<bool, EnrollmentError>;

    /// `tenants.enrolment_credential_required` (2026-10-05). Not the whole
    /// answer: [`occam_shared::enrolment_credential::required`] adds the
    /// cutover.
    ///
    /// # Errors
    ///
    /// [`EnrollmentError::DatabaseError`] on persistence failure, and for a
    /// tenant that does not exist.
    async fn enrolment_credential_required(&self, tenant_id: Uuid) -> Result<bool, EnrollmentError>;

    /// The tenant's signing key as its chain holds it
    /// (`occam_shared::whitelist_key_chain::read_trusted_key`), `None` for a
    /// tenant that does not sign. What a credential's tenant signature is
    /// verified against at every enrolment.
    ///
    /// # Errors
    ///
    /// [`EnrollmentError::DatabaseError`] on persistence failure, and when
    /// the chain does not hold: a tenant whose key cannot be established
    /// admits nothing on a credential.
    async fn signing_key(&self, tenant_id: Uuid) -> Result<Option<Vec<u8>>, EnrollmentError>;

    /// Registers a KMS key in the DB registry after creation.
    /// No-op for in-memory stores (tests).
    async fn register_kms_key(
        &self,
        _key_name: &str,
        _okms_type: &str,
        _tenant_id: Uuid,
        _region: &str,
    ) -> Result<(), EnrollmentError> {
        Ok(())
    }
}

/// In-memory tenant store for tests.
#[cfg(test)]
#[derive(Debug, Default)]
pub struct InMemoryTenantStore {
    /// Backing store.
    records: tokio::sync::RwLock<Vec<TenantRecord>>,
    /// Spent bootstrap-token `jti`s, as `bootstrap_tokens_spent` holds them.
    spent_jtis: tokio::sync::RwLock<std::collections::HashSet<String>>,
    /// Tenants whose `enrolment_credential_required` is false: those that
    /// existed before 2026-10-05 (`existed_before_credentials`). Any other
    /// tenant this double holds requires a credential, as the column's
    /// default does for a row created since (review of 2026-10-05: the
    /// double answered `false` for a tenant auto-provisioned through
    /// `create`, which PostgreSQL never does, and the auto-provisioning
    /// tests stayed green against it).
    credential_not_required: tokio::sync::RwLock<std::collections::HashSet<Uuid>>,
    /// Signing keys (SEC1) by tenant: the tenants that sign.
    signing_keys: tokio::sync::RwLock<std::collections::HashMap<Uuid, Vec<u8>>>,
}

#[cfg(test)]
impl InMemoryTenantStore {
    /// Creates a new empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Turn `enrolment_credential_required` on for `tenant_id`.
    pub async fn require_credential(&self, tenant_id: Uuid) {
        self.credential_not_required.write().await.remove(&tenant_id);
    }

    /// Mark `tenant_id` as a tenant that existed before 2026-10-05: the
    /// column was added `DEFAULT false` on the databases of then.
    pub async fn existed_before_credentials(&self, tenant_id: Uuid) {
        self.credential_not_required.write().await.insert(tenant_id);
    }

    /// Register `key` (SEC1) as the tenant's signing key.
    pub async fn set_signing_key(&self, tenant_id: Uuid, key: Vec<u8>) {
        self.signing_keys.write().await.insert(tenant_id, key);
    }
}

#[cfg(test)]
#[async_trait]
impl TenantStore for InMemoryTenantStore {
    async fn create(&self, record: &TenantRecord) -> Result<(), EnrollmentError> {
        self.records.write().await.push(record.clone());
        Ok(())
    }

    async fn find_by_id(&self, id: Uuid) -> Result<Option<TenantRecord>, EnrollmentError> {
        let guard = self.records.read().await;
        Ok(guard.iter().find(|r| r.id == id).cloned())
    }

    async fn find_by_name(&self, name: &str) -> Result<Option<TenantRecord>, EnrollmentError> {
        let guard = self.records.read().await;
        Ok(guard.iter().find(|r| r.name == name).cloned())
    }

    /// Mirrors `INSERT … ON CONFLICT (jti) DO NOTHING`: `true` only for the
    /// first insertion, under one write lock.
    async fn spend_bootstrap_token(
        &self,
        jti: &str,
        _expires_at: chrono::DateTime<Utc>,
    ) -> Result<bool, EnrollmentError> {
        Ok(self.spent_jtis.write().await.insert(jti.to_owned()))
    }

    async fn enrolment_credential_required(&self, tenant_id: Uuid) -> Result<bool, EnrollmentError> {
        Ok(!self.credential_not_required.read().await.contains(&tenant_id))
    }

    async fn signing_key(&self, tenant_id: Uuid) -> Result<Option<Vec<u8>>, EnrollmentError> {
        Ok(self.signing_keys.read().await.get(&tenant_id).cloned())
    }
}

/// In-memory enclave store for tests.
#[cfg(test)]
#[derive(Debug, Default)]
pub struct InMemoryEnclaveStore {
    /// Backing store.
    records: tokio::sync::RwLock<Vec<EnclaveRecord>>,
    /// Certificates recorded through `record_agent_certificate`.
    ///
    /// Public through [`InMemoryEnclaveStore::certificates`] so a test can
    /// assert that both issue paths wrote one - which is the only way to catch
    /// the half-wired version of this feature without a database.
    certificates: tokio::sync::RwLock<Vec<AgentCertificateRecord>>,
    /// Serials revoked through `revoke_superseded_certificates`, with the
    /// reason and actor written - the three columns the database sets.
    revoked: tokio::sync::RwLock<Vec<(Vec<u8>, String, String)>>,
    /// Serials an agent has presented - `first_presented_at IS NOT NULL`,
    /// which api-gw writes and a test writes through `present`.
    presented: tokio::sync::RwLock<Vec<Vec<u8>>>,
    /// Attestations, `(enclave, instant)` - `enclaves.last_attestation_at`,
    /// which api-gw writes and a test writes through `attested`.
    attestations: tokio::sync::RwLock<Vec<(Uuid, chrono::DateTime<Utc>)>>,
    /// Another replica holds the supersession lease (`supersession_lease`
    /// answers `None`), set through `hold_lease_elsewhere`.
    lease_held_elsewhere: std::sync::atomic::AtomicBool,
    /// What `policy_cert_ttl` answers. `None` - no policy - unless a test
    /// sets one, so the policy path can be exercised without a database.
    policy_ttl: tokio::sync::RwLock<Option<u32>>,
    /// Revoked enclaves whose node an administrator reinstated - the
    /// `reinstated_at IS NOT NULL` rows of `node_revocations`.
    reinstated: tokio::sync::RwLock<Vec<Uuid>>,
    /// Spent enrolment nonces - `enrolment_nonces_spent`. Refused the second
    /// time, like the table's primary key: a double that let a nonce be
    /// spent twice would let a test pass against behaviour the database
    /// rejects.
    spent_nonces: tokio::sync::RwLock<Vec<[u8; occam_shared::enrolment_nonce::NONCE_LEN]>>,
    /// Enrolment credentials, each with the nodes it admitted -
    /// `enrolment_credentials` and `enrolment_credential_nodes`.
    credentials: tokio::sync::RwLock<Vec<(StoredCredential, Vec<String>)>>,
}

#[cfg(test)]
impl InMemoryEnclaveStore {
    /// Creates a new empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Every certificate recorded so far, in the order they were issued.
    pub async fn certificates(&self) -> Vec<AgentCertificateRecord> {
        self.certificates.read().await.clone()
    }

    /// Every revoked serial, with the reason and actor, in revocation order.
    pub async fn revoked(&self) -> Vec<(Vec<u8>, String, String)> {
        self.revoked.read().await.clone()
    }

    /// Mark a certificate presented, as api-gw's mTLS serial check does the
    /// first time it admits that serial.
    pub async fn present(&self, serial: &[u8]) {
        self.presented.write().await.push(serial.to_vec());
    }

    /// Record an attestation of `enclave_id` at `at`, as api-gw's
    /// `rest/attest.rs` writes `enclaves.last_attestation_at`.
    pub async fn attested(&self, enclave_id: Uuid, at: chrono::DateTime<Utc>) {
        self.attestations.write().await.push((enclave_id, at));
    }

    /// Make `supersession_lease` answer `None`, as when another replica
    /// holds the advisory lock.
    pub fn hold_lease_elsewhere(&self) {
        self.lease_held_elsewhere
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Make `policy_cert_ttl` answer `ttl` for every enclave.
    pub async fn set_policy_cert_ttl(&self, ttl: Option<u32>) {
        *self.policy_ttl.write().await = ttl;
    }

    /// Revoke an enclave, as api-gw's `UPDATE enclaves SET status =
    /// 'revoked'` does - and, through the trigger, record its node.
    pub async fn revoke(&self, enclave_id: Uuid) {
        let mut guard = self.records.write().await;
        if let Some(rec) = guard.iter_mut().find(|r| r.enclave_id == enclave_id) {
            rec.status = EnclaveStatus::Revoked;
        }
        drop(guard);
    }

    /// Revoke a certificate by its serial, as `POST /pki/certificates/{serial}/
    /// revoke` does (R-AGENTRECOVER's tests).
    pub async fn revoke_certificate(&self, serial: &[u8]) {
        self.revoked
            .write()
            .await
            .push((serial.to_vec(), "admin_revoked".to_owned(), "test".to_owned()));
    }

    /// Register an enrolment credential, as `POST /enrolment-credentials`
    /// does.
    pub async fn add_credential(&self, credential: StoredCredential) {
        self.credentials.write().await.push((credential, Vec::new()));
    }

    /// Revoke an enrolment credential, as `DELETE /enrolment-credentials/{id}`
    /// does.
    pub async fn revoke_credential(&self, id: Uuid) {
        let mut guard = self.credentials.write().await;
        if let Some((c, _)) = guard.iter_mut().find(|(c, _)| c.id == id) {
            c.revoked = true;
        }
        drop(guard);
    }

    /// The nodes a credential admitted, in order.
    pub async fn credential_nodes(&self, id: Uuid) -> Vec<String> {
        self.credentials
            .read()
            .await
            .iter()
            .find(|(c, _)| c.id == id)
            .map(|(_, nodes)| nodes.clone())
            .unwrap_or_default()
    }

    /// Reinstate every revocation of this node, as `POST /enclaves/{id}/
    /// reinstate` does in `node_revocations`.
    pub async fn reinstate_node(&self, tenant_id: Uuid, node_id: &str) {
        let revoked: Vec<Uuid> = self
            .records
            .read()
            .await
            .iter()
            .filter(|r| {
                r.tenant_id == tenant_id && r.node_id == node_id && r.status == EnclaveStatus::Revoked
            })
            .map(|r| r.enclave_id)
            .collect();
        self.reinstated.write().await.extend(revoked);
    }
}

#[cfg(test)]
#[async_trait]
impl EnclaveStore for InMemoryEnclaveStore {
    async fn insert(&self, record: &EnclaveRecord) -> Result<(), EnrollmentError> {
        self.records.write().await.push(record.clone());
        Ok(())
    }

    async fn find_by_id(&self, enclave_id: Uuid) -> Result<Option<EnclaveRecord>, EnrollmentError> {
        let guard = self.records.read().await;
        Ok(guard.iter().find(|r| r.enclave_id == enclave_id).cloned())
    }

    async fn find_by_node(
        &self,
        tenant_id: Uuid,
        node_id: &str,
    ) -> Result<Option<EnclaveRecord>, EnrollmentError> {
        let guard = self.records.read().await;
        Ok(guard
            .iter()
            .find(|r| {
                r.tenant_id == tenant_id
                    && r.node_id == node_id
                    && r.status != EnclaveStatus::Revoked
            })
            .cloned())
    }

    async fn find_by_node_id(
        &self,
        node_id: &str,
    ) -> Result<Option<EnclaveRecord>, EnrollmentError> {
        let guard = self.records.read().await;
        Ok(guard
            .iter()
            .find(|r| r.node_id == node_id && r.status != EnclaveStatus::Revoked)
            .cloned())
    }

    /// Mirrors the SQL: a revoked enclave of this node whose revocation is
    /// not among the reinstated ones.
    async fn outstanding_node_revocation(
        &self,
        tenant_id: Uuid,
        node_id: &str,
    ) -> Result<Option<Uuid>, EnrollmentError> {
        let reinstated = self.reinstated.read().await;
        let records = self.records.read().await;
        let found = records
            .iter()
            .find(|r| {
                r.tenant_id == tenant_id
                    && r.node_id == node_id
                    && r.status == EnclaveStatus::Revoked
                    && !reinstated.contains(&r.enclave_id)
            })
            .map(|r| r.enclave_id);
        drop(records);
        drop(reinstated);
        Ok(found)
    }

    async fn renew_cert(
        &self,
        enclave_id: Uuid,
        new_cert_expires_at: chrono::DateTime<Utc>,
        encryption_pubkey: Option<&[u8]>,
        encryption_pubkey_xwing: Option<&[u8]>,
        encryption_pubkey_mlkem1024p384: Option<&[u8]>,
    ) -> Result<(), EnrollmentError> {
        let mut guard = self.records.write().await;
        if let Some(rec) = guard.iter_mut().find(|r| r.enclave_id == enclave_id) {
            // Mirrors the SQL's `AND status != 'revoked'`.
            if rec.status == EnclaveStatus::Revoked {
                return Err(EnrollmentError::EnclaveRevoked { enclave_id });
            }
            rec.cert_expires_at = new_cert_expires_at;
            rec.status = EnclaveStatus::Enrolled;
            // Only when one was offered; see the trait's note. The X-Wing
            // key moves with it, absent included.
            if let Some(key) = encryption_pubkey {
                rec.encryption_pubkey = Some(key.to_vec());
                rec.encryption_pubkey_xwing = encryption_pubkey_xwing.map(<[u8]>::to_vec);
                rec.encryption_pubkey_mlkem1024p384 =
                    encryption_pubkey_mlkem1024p384.map(<[u8]>::to_vec);
            }
        }
        drop(guard);
        Ok(())
    }

    /// `None` unless a test called `set_policy_cert_ttl`: this double holds
    /// enclaves and no policies, so by default the tests exercise the
    /// deployment-default path. The SQL join itself wants the Postgres store
    /// and `pg_integration`.
    async fn policy_cert_ttl(
        &self,
        _tenant_id: Uuid,
        _enclave_id: Option<Uuid>,
        _mrenclave: &Measurement,
    ) -> Result<Option<u32>, EnrollmentError> {
        Ok(*self.policy_ttl.read().await)
    }

    /// Mirrors the SQL: only certificates of this enclave, unrevoked, issued
    /// no later than the current one (recording order stands in for
    /// `issued_at`), never the current one, and nothing at all when the
    /// current serial is not on file.
    async fn revoke_superseded_certificates(
        &self,
        enclave_id: Uuid,
        current_serial: &[u8],
    ) -> Result<u64, EnrollmentError> {
        let certs = self.certificates.read().await;
        let Some(current_at) = certs.iter().position(|c| c.serial == current_serial) else {
            return Ok(0);
        };
        let mut revoked = self.revoked.write().await;
        let mut count = 0;
        for c in &certs[..current_at] {
            if c.enclave_id == enclave_id && !revoked.iter().any(|(s, _, _)| *s == c.serial) {
                revoked.push((
                    c.serial.clone(),
                    SUPERSEDED_REVOKE_REASON.to_owned(),
                    SUPERSEDED_REVOKED_BY.to_owned(),
                ));
                count += 1;
            }
        }
        // Both held until here: the read of `certs` and the writes to
        // `revoked` are one step, as the SQL's single UPDATE is.
        drop(revoked);
        drop(certs);
        Ok(count)
    }

    /// Mirrors the SQL: per enclave, the newest presented certificate
    /// (recording order stands in for `issued_at`) with an older one of the
    /// same enclave unrevoked and unexpired.
    async fn presented_successors(
        &self,
        now: chrono::DateTime<Utc>,
        limit: i64,
    ) -> Result<Vec<crate::supersession::PresentedSuccessor>, EnrollmentError> {
        let certs = self.certificates.read().await;
        let presented = self.presented.read().await;
        let revoked = self.revoked.read().await;
        let mut out: Vec<crate::supersession::PresentedSuccessor> = Vec::new();
        for (at, c) in certs.iter().enumerate().rev() {
            if !presented.contains(&c.serial) || out.iter().any(|o| o.enclave_id == c.enclave_id) {
                continue;
            }
            let has_live_predecessor = certs[..at].iter().any(|older| {
                older.enclave_id == c.enclave_id
                    && older.not_after > now
                    && !revoked.iter().any(|(s, _, _)| *s == older.serial)
            });
            if has_live_predecessor {
                out.push(crate::supersession::PresentedSuccessor {
                    tenant_id: c.tenant_id,
                    enclave_id: c.enclave_id,
                    serial: c.serial.clone(),
                });
            }
        }
        drop(revoked);
        drop(presented);
        drop(certs);
        out.truncate(usize::try_from(limit).unwrap_or(0));
        Ok(out)
    }

    /// Mirrors the SQL: per enclave not revoked, its newest certificate
    /// (recording order stands in for `issued_at`, `not_before` for the
    /// instant) unpresented, unrevoked, unexpired, with an attestation more
    /// than `grace_secs` after it.
    async fn unpresented_renewals(
        &self,
        now: chrono::DateTime<Utc>,
        grace_secs: i64,
    ) -> Result<u64, EnrollmentError> {
        let certs = self.certificates.read().await;
        let presented = self.presented.read().await;
        let revoked = self.revoked.read().await;
        let attestations = self.attestations.read().await;
        let records = self.records.read().await;
        let grace = chrono::Duration::seconds(grace_secs);
        let mut seen: Vec<Uuid> = Vec::new();
        let mut count = 0_u64;
        for c in certs.iter().rev() {
            if seen.contains(&c.enclave_id) {
                continue;
            }
            seen.push(c.enclave_id);
            let enclave_revoked = records
                .iter()
                .any(|r| r.enclave_id == c.enclave_id && r.status == EnclaveStatus::Revoked);
            let attested_since = attestations
                .iter()
                .any(|(e, at)| {
                    *e == c.enclave_id
                        && c.not_before.checked_add_signed(grace).is_some_and(|t| *at > t)
                });
            if !enclave_revoked
                && attested_since
                && c.not_after > now
                && !presented.contains(&c.serial)
                && !revoked.iter().any(|(s, _, _)| *s == c.serial)
            {
                count += 1;
            }
        }
        drop(records);
        drop(attestations);
        drop(revoked);
        drop(presented);
        drop(certs);
        Ok(count)
    }

    async fn supersession_lease(
        &self,
    ) -> Result<Option<crate::supersession::SweepLease>, EnrollmentError> {
        if self
            .lease_held_elsewhere
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Ok(None);
        }
        Ok(Some(crate::supersession::SweepLease::holding(())))
    }

    /// Records the certificate, refusing a duplicate serial.
    ///
    /// The refusal mirrors `ux_agent_certificates_serial` rather than being a
    /// convenience: a double that accepted two rows with one serial would let a
    /// test pass against behaviour the database rejects.
    async fn record_agent_certificate(
        &self,
        record: &AgentCertificateRecord,
    ) -> Result<(), EnrollmentError> {
        let mut guard = self.certificates.write().await;
        if guard.iter().any(|c| c.serial == record.serial) {
            return Err(EnrollmentError::DatabaseError(Box::new(
                std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "duplicate certificate serial",
                ),
            )));
        }
        guard.push(record.clone());
        drop(guard);
        Ok(())
    }

    async fn spend_enrolment_nonce(
        &self,
        nonce: &[u8; occam_shared::enrolment_nonce::NONCE_LEN],
        _expires_at: chrono::DateTime<Utc>,
    ) -> Result<bool, EnrollmentError> {
        let mut guard = self.spent_nonces.write().await;
        if guard.contains(nonce) {
            return Ok(false);
        }
        guard.push(*nonce);
        drop(guard);
        Ok(true)
    }

    async fn enrolment_credential(
        &self,
        id: Uuid,
    ) -> Result<Option<StoredCredential>, EnrollmentError> {
        Ok(self
            .credentials
            .read()
            .await
            .iter()
            .find(|(c, _)| c.id == id)
            .map(|(c, _)| c.clone()))
    }

    /// Mirrors the SQL: a node already admitted is admitted again; a new one
    /// only under `max_nodes`, unrevoked, unexpired, under one write lock as
    /// the transaction is one.
    async fn admit_with_credential(
        &self,
        id: Uuid,
        node_id: &str,
    ) -> Result<CredentialAdmission, EnrollmentError> {
        let mut guard = self.credentials.write().await;
        let Some((c, nodes)) = guard.iter_mut().find(|(c, _)| c.id == id) else {
            return Ok(CredentialAdmission::Gone);
        };
        if c.revoked || Utc::now().timestamp() >= c.expires_at {
            return Ok(CredentialAdmission::Gone);
        }
        if nodes.iter().any(|n| n == node_id) {
            return Ok(CredentialAdmission::Admitted { first: false });
        }
        let under_bound = c
            .max_nodes
            .is_none_or(|max| u32::try_from(nodes.len()).is_ok_and(|n| n < max));
        if !under_bound {
            return Ok(CredentialAdmission::Exhausted);
        }
        nodes.push(node_id.to_owned());
        drop(guard);
        Ok(CredentialAdmission::Admitted { first: true })
    }

    /// Mirrors the SQL: newest while no certificate of its enclave recorded
    /// after it (the vector is in issue order) was presented, revoked is on
    /// the revoked list.
    async fn recovery_certificate(&self, serial: &[u8]) -> Result<Option<RecoveryCertificate>, EnrollmentError> {
        let presented = self.presented.read().await.clone();
        let certificates = self.certificates.read().await;
        let Some(found) = certificates.iter().find(|c| c.serial == serial) else {
            return Ok(None);
        };
        let newest = !certificates
            .iter()
            .rev()
            .take_while(|c| c.serial != serial)
            .any(|c| c.enclave_id == found.enclave_id && presented.contains(&c.serial));
        let (enclave_id, tenant_id, issuer_ca_id) = (found.enclave_id, found.tenant_id, found.issuer_ca_id);
        drop(certificates);
        let revoked = self.revoked.read().await.iter().any(|(s, _, _)| s == serial);
        Ok(Some(RecoveryCertificate {
            enclave_id,
            tenant_id,
            issuer_ca_id: Some(issuer_ca_id),
            revoked,
            newest,
        }))
    }
}

// ---------------------------------------------------------------------------
// Default policy provisioning
// ---------------------------------------------------------------------------

/// Creates a default policy for a newly auto-provisioned tenant.
///
/// In production this is backed by `PgDefaultPolicyCreator` which encrypts
/// the MRENCLAVE whitelist via KMS and inserts a row in the `policies` table.
/// For unit tests `InMemoryDefaultPolicyCreator` is a no-op.
#[async_trait]
pub trait DefaultPolicyCreator: Send + Sync {
    /// Creates a default `standard` policy scoped to `tee_type` for the tenant,
    /// with `mrenclave` pre-whitelisted.
    ///
    /// The implementation MUST be idempotent (e.g. `ON CONFLICT DO NOTHING`).
    async fn create_default_policy(
        &self,
        tenant_id: Uuid,
        tee_type: TeeType,
        mrenclave: &Measurement,
    ) -> Result<Uuid, EnrollmentError>;
}

/// No-op implementation used in unit tests.
#[cfg(test)]
#[derive(Debug, Default)]
pub struct InMemoryDefaultPolicyCreator;

#[cfg(test)]
impl InMemoryDefaultPolicyCreator {
    /// Creates a new in-memory policy creator.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

#[cfg(test)]
#[async_trait]
impl DefaultPolicyCreator for InMemoryDefaultPolicyCreator {
    async fn create_default_policy(
        &self,
        _tenant_id: Uuid,
        _tee_type: TeeType,
        _mrenclave: &Measurement,
    ) -> Result<Uuid, EnrollmentError> {
        Ok(Uuid::new_v4())
    }
}

// ---------------------------------------------------------------------------
// Deterministic tenant ID
// ---------------------------------------------------------------------------

/// Fixed UUIDv5 namespace for oCCAM tenant IDs.
///
/// Generated once with `Uuid::new_v4()` and hardcoded - never changes.
/// Any `(region, node_id)` pair is mapped deterministically to a unique UUID.
const OCCAM_TENANT_NS: Uuid = Uuid::from_bytes([
    0x6f, 0x63, 0x63, 0x61, 0x6d, 0x00, 0x54, 0x4e, 0x80, 0x00, 0x74, 0x65, 0x6e, 0x61, 0x6e, 0x74,
]);

/// Derive a deterministic tenant UUID from (region, node_id) using UUIDv5.
///
/// The same host re-enrolling in the same region always gets the same UUID,
/// preventing orphan tenants and duplicate KMS keys across re-enrollments.
fn tenant_id_for_node(region: &str, node_id: &str) -> Uuid {
    let name = format!("{region}:{node_id}");
    Uuid::new_v5(&OCCAM_TENANT_NS, name.as_bytes())
}

// ---------------------------------------------------------------------------
// Mandatory audit (2026-09-28)
// ---------------------------------------------------------------------------

/// The enrolment error for an audit entry that could not be stored.
///
/// Carried as `EnrollmentError::Internal` around the [`AuditUnavailable`]
/// marker, because `EnrollmentError` lives in `occam_shared::errors` and has
/// no variant of its own for it yet; [`response_code`] is the one place that
/// reads it back out, so the answer is `OCCAM_ERR_016` and 503, never the
/// `KmsUnavailable` that `error_code()` gives every `Internal`.
#[must_use]
pub fn audit_unavailable() -> EnrollmentError {
    EnrollmentError::Internal(anyhow::Error::new(AuditUnavailable))
}

/// Whether this error is an audit entry that could not be stored.
#[must_use]
pub fn is_audit_unavailable(err: &EnrollmentError) -> bool {
    matches!(err, EnrollmentError::Internal(inner) if inner.downcast_ref::<AuditUnavailable>().is_some())
}

/// What an enrolment without a server nonce is answered, word for word
/// (400 `ValidationFailed`). An agent that sends none is older than the
/// enrolment nonce and is refused until it is upgraded.
pub const NONCE_MISSING_MESSAGE: &str =
    "enrolment needs a server nonce (POST /v1/enroll/nonce): this agent predates it";

/// Now, in Unix seconds, as [`occam_shared::enrolment_nonce`] counts it. A
/// clock before 1970 reads as 0, which makes every nonce look like it is
/// from the future: refused, never accepted.
fn unix_now() -> u64 {
    u64::try_from(Utc::now().timestamp()).unwrap_or(0)
}

/// The code an enrolment error is answered with: `error_code()`, except for
/// an audit entry that could not be stored, which is `AuditUnavailable`, and
/// for a refusal of verifier-svc this service classified (ISS-3, GitHub
/// issue #3, 2026-10-15): the platform's TCB is `TcbNonCompliant`, and a
/// verifier-svc that could not decide is `KmsUnavailable` or
/// `AuditUnavailable` (503), never the quote's `MalformedQuote`. Read here
/// and not in occam-shared's `EnrollmentError::error_code`, whose change
/// would move the agent's measurement.
#[must_use]
pub fn response_code(err: &EnrollmentError) -> OccamErrorCode {
    if is_audit_unavailable(err) {
        return OccamErrorCode::AuditUnavailable;
    }
    if let EnrollmentError::SelfAttestationFailed { reason } = err {
        if let Some(code) = crate::verifier_client::response_code_of(reason) {
            return code;
        }
    }
    err.error_code()
}

// ---------------------------------------------------------------------------
// Enrollment Service
// ---------------------------------------------------------------------------

/// Core enrollment service that orchestrates the full enrollment flow.
///
/// Generic over the KMS client, quote verifier, MRENCLAVE registry,
/// enclave store, tenant store, and default policy creator so that each
/// can be independently mocked.
pub struct EnrollmentService<K, V, M, S, T, P>
where
    K: KmsClient,
    V: QuoteVerifier,
    M: MrenclaveRegistry,
    S: EnclaveStore,
    T: TenantStore,
    P: DefaultPolicyCreator,
{
    /// PKI manager (wraps KMS).
    pki: Arc<PkiManager<K>>,
    /// KMS client for key provisioning.
    kms: Arc<K>,
    /// Quote verifier (verifier-svc proxy).
    verifier: Arc<V>,
    /// MRENCLAVE whitelist registry.
    mrenclave_registry: Arc<M>,
    /// Enclave persistence store.
    enclave_store: Arc<S>,
    /// Tenant persistence store.
    tenant_store: Arc<T>,
    /// Creates the default policy when a new tenant is auto-provisioned.
    policy_creator: Arc<P>,
    /// Default region for auto-provisioned tenants.
    region: String,
    /// Audit client. Every entry is `require`d before the action it
    /// describes; an entry that cannot be stored refuses the enrolment
    /// (`AuditUnavailable`, 503).
    audit_client: AuditClient,
    /// The secret enrolment nonces are issued and checked under: the
    /// deployment's `OCCAM_INTERNAL_TOKEN`, as bytes (2026-09-29). See
    /// [`occam_shared::enrolment_nonce`] for why that secret and why nothing
    /// is stored at issuance.
    enrolment_nonce_secret: Zeroizing<Vec<u8>>,
    /// When every tenant starts requiring an enrolment credential
    /// (2026-10-05): `occam_shared::enrolment_credential::cutover_unix()` in
    /// production, the code's date unless a test or `main` says otherwise.
    enrolment_cutover_unix: i64,
    /// The clock the cutover is judged against, in Unix seconds
    /// (DATEFIX, 2026-12-01): the wall clock in production, always; a test
    /// sets a fixed date with `with_cutover_clock`, so that "before the
    /// cutover" and "after it" are held by dates and never by the day the
    /// suite runs. Only the two cutover decisions read it: a credential's
    /// expiry and a bootstrap token are judged against the wall clock, and
    /// their tests hold their dates relative to it.
    cutover_clock: fn() -> i64,
}

/// The wall clock, Unix seconds: the production [`EnrollmentService`]'s
/// `cutover_clock`.
fn wall_clock_unix() -> i64 {
    Utc::now().timestamp()
}

impl<K, V, M, S, T, P> EnrollmentService<K, V, M, S, T, P>
where
    K: KmsClient,
    V: QuoteVerifier,
    M: MrenclaveRegistry,
    S: EnclaveStore,
    T: TenantStore,
    P: DefaultPolicyCreator,
{
    /// Creates a new enrollment service.
    // Ten arguments against clippy's seven: seven injected collaborators plus
    // the region, the audit client and the nonce secret. A params struct would
    // move the same ten names one level down and add a type whose only purpose
    // is to be destructured immediately, at each of the call sites that build
    // it. The secret is an argument and not a later setter on purpose: a
    // service built without one would issue nonces under an empty key, which
    // anyone could forge.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub const fn new(
        pki: Arc<PkiManager<K>>,
        kms: Arc<K>,
        verifier: Arc<V>,
        mrenclave_registry: Arc<M>,
        enclave_store: Arc<S>,
        tenant_store: Arc<T>,
        policy_creator: Arc<P>,
        region: String,
        audit_client: AuditClient,
        enrolment_nonce_secret: Zeroizing<Vec<u8>>,
    ) -> Self {
        Self {
            pki,
            kms,
            verifier,
            mrenclave_registry,
            enclave_store,
            tenant_store,
            policy_creator,
            region,
            audit_client,
            enrolment_nonce_secret,
            enrolment_cutover_unix: enrolment_credential::DEFAULT_CUTOVER_UNIX,
            cutover_clock: wall_clock_unix,
        }
    }

    /// The same service, its cutover judged at the time `clock` gives
    /// (DATEFIX, 2026-12-01). Tests only: production reads the wall clock.
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn with_cutover_clock(mut self, clock: fn() -> i64) -> Self {
        self.cutover_clock = clock;
        self
    }

    /// The same service, with its credential cutover at `cutover_unix`
    /// (2026-10-05): `main` passes
    /// `occam_shared::enrolment_credential::cutover_unix()`, a test a date
    /// already past.
    #[must_use]
    pub const fn with_enrolment_cutover(mut self, cutover_unix: i64) -> Self {
        self.enrolment_cutover_unix = cutover_unix;
        self
    }

    /// The PKI every certificate of this service is issued by, for the
    /// tenant CA rotation route (2026-10-06): the same manager, so a rotation
    /// and the next issuance read one store.
    #[must_use]
    pub const fn pki(&self) -> &Arc<PkiManager<K>> {
        &self.pki
    }

    /// A fresh enrolment nonce, for `POST /enroll/nonce` (2026-09-29).
    ///
    /// Writes nothing and is not audited: issuing a nonce changes no state -
    /// the nonce is recognised later by its tag, not by a row - and grants
    /// nothing until a quote committing to it verifies.
    #[must_use]
    pub fn issue_enrolment_nonce(&self) -> EnrollNonceResponse {
        EnrollNonceResponse {
            nonce: enrolment_nonce::issue(&self.enrolment_nonce_secret, unix_now()).to_vec(),
            expires_in: enrolment_nonce::TTL_SECS,
        }
    }

    /// The request's enrolment nonce, if it is ours and fresh.
    ///
    /// Before the quote is verified, because it costs one HMAC and the
    /// verification costs a round trip to verifier-svc (and, cold, to AMD or
    /// Intel). Not audited, like every refusal before the quote verifies: the
    /// caller is anonymous until then.
    ///
    /// # Errors
    ///
    /// [`EnrollmentError::NonceRefused`] - absent (an agent older than
    /// 2026-09-29), malformed, not issued by this deployment, or expired.
    fn checked_enrolment_nonce(
        &self,
        req: &EnrollRequest,
        request_id: Uuid,
    ) -> Result<[u8; enrolment_nonce::NONCE_LEN], EnrollmentError> {
        let Some(presented) = req.enrolment_nonce.as_deref() else {
            tracing::warn!(
                request_id = %request_id,
                node_id = %req.node_id,
                "Enrolment refused: no server nonce - an agent older than 2026-09-29"
            );
            return Err(EnrollmentError::NonceRefused {
                reason: NONCE_MISSING_MESSAGE.to_owned(),
            });
        };
        let refused = |e: enrolment_nonce::NonceError| {
            tracing::warn!(
                request_id = %request_id,
                node_id = %req.node_id,
                reason = %e,
                "Enrolment refused: server nonce not accepted"
            );
            EnrollmentError::NonceRefused {
                reason: e.to_string(),
            }
        };
        enrolment_nonce::check(&self.enrolment_nonce_secret, presented, unix_now())
            .map_err(refused)?;
        // `check` accepted it, so it is 32 bytes; the conversion cannot fail.
        presented
            .try_into()
            .map_err(|_| refused(enrolment_nonce::NonceError::Malformed))
    }

    /// Spend the enrolment nonce the quote verified against, or refuse.
    ///
    /// After the quote has verified and before anything is issued or created -
    /// auto-provisioning included. A later refusal (whitelist, revoked
    /// node) still spends it: the agent asks for a new one per attempt.
    ///
    /// # Errors
    ///
    /// [`EnrollmentError::NonceReplayed`] when it was already spent;
    /// [`EnrollmentError::DatabaseError`] when the spend cannot be recorded,
    /// which refuses the enrolment rather than accept an unspent nonce.
    async fn spend_enrolment_nonce(
        &self,
        nonce: &[u8; enrolment_nonce::NONCE_LEN],
        request_id: Uuid,
    ) -> Result<(), EnrollmentError> {
        let expires_at = i64::try_from(enrolment_nonce::expires_at(nonce))
            .ok()
            .and_then(|at| chrono::DateTime::from_timestamp(at, 0))
            .ok_or_else(|| EnrollmentError::NonceRefused {
                reason: enrolment_nonce::NonceError::Malformed.to_string(),
            })?;
        if self
            .enclave_store
            .spend_enrolment_nonce(nonce, expires_at)
            .await?
        {
            return Ok(());
        }
        tracing::warn!(
            request_id = %request_id,
            "Enrolment refused: server nonce already spent - a replayed enrolment, or the retry of one whose answer was lost"
        );
        Err(EnrollmentError::NonceReplayed)
    }

    /// Resolve the tenant: use the provided one, or auto-provision a new one.
    ///
    /// SECURITY (post C5 hardening):
    /// - Auto-provisioning is gated on `OCCAM_ALLOW_AUTO_PROVISION=true` and a
    ///   valid `bootstrap_token` (HMAC-SHA256). Both checks are performed in
    ///   `enroll()` BEFORE this function is called.
    /// - The MRENCLAVE from the verified quote is **never** auto-whitelisted.
    ///   A freshly auto-provisioned tenant has an empty whitelist; the agent's
    ///   own enrollment is rejected (fail-closed) until an admin populates it.
    /// - The whitelist check downstream is **never** skipped on the basis of
    ///   `auto_provisioned`.
    async fn resolve_tenant(
        &self,
        explicit_tenant_id: Option<Uuid>,
        node_id: &str,
        mrenclave: &Measurement,
        tee_type: TeeType,
        request_id: Uuid,
    ) -> Result<(Uuid, bool), EnrollmentError> {
        // If an explicit tenant was provided, use it.
        if let Some(tid) = explicit_tenant_id {
            if self.tenant_store.find_by_id(tid).await?.is_none() {
                return Err(EnrollmentError::TenantUnavailable { tenant_id: tid });
            }
            return Ok((tid, false));
        }

        // Check if this node was already enrolled under some tenant.
        if let Some(existing) = self.enclave_store.find_by_node_id(node_id).await? {
            tracing::info!(
                request_id = %request_id,
                tenant_id = %existing.tenant_id,
                node_id = %node_id,
                "Node already known - reusing existing tenant"
            );
            return Ok((existing.tenant_id, false));
        }

        // Check if a tenant was already created for this node (previous
        // failed enrollment attempt). Avoids creating duplicate tenants
        // and KMS keys on retry.
        let tenant_name = format!("auto-{node_id}");
        if let Some(existing_tenant) = self.tenant_store.find_by_name(&tenant_name).await? {
            tracing::info!(
                request_id = %request_id,
                tenant_id = %existing_tenant.id,
                node_id = %node_id,
                "Reusing existing tenant from previous attempt"
            );
            // Idempotently ensure all KMS keys exist. Handles the case where a previous
            // enrollment attempt created the tenant but crashed before all keys were provisioned.
            self.provision_tenant_keys(existing_tenant.id, node_id, request_id)
                .await?;
            // SECURITY (C5): do NOT auto-create a policy seeded with the
            // agent-supplied MRENCLAVE. The admin owns the policy lifecycle.
            let _ = tee_type;
            let _ = mrenclave;
            return Ok((existing_tenant.id, true));
        }

        // Auto-provision a new tenant for this node.
        // The tenant UUID is derived deterministically from (region, node_id) using
        // UUID v5 (SHA-1 name-based).  The same node re-enrolling always gets the
        // same UUID - no stale orphan tenants, no duplicate KMS keys.
        // NOTE: create() uses ON CONFLICT DO NOTHING so concurrent enrollments
        // from the same node are safe - only one INSERT lands.
        let candidate_id = tenant_id_for_node(&self.region, node_id);
        let tenant = TenantRecord {
            id: candidate_id,
            name: tenant_name.clone(),
            region: self.region.clone(),
        };
        self.tenant_store.create(&tenant).await?;

        // Re-fetch to get the canonical record (another concurrent request may
        // have won the INSERT race and we got the DO NOTHING path).
        let canonical = self
            .tenant_store
            .find_by_name(&tenant_name)
            .await?
            .ok_or_else(|| {
                EnrollmentError::DatabaseError(Box::from("tenant not found after create"))
            })?;
        let tenant_id = canonical.id;

        // Only provision KMS keys if we were the actual creator (prevents
        // duplicate KMS key calls).
        //
        // SECURITY (C5): we deliberately DO NOT add the agent-supplied
        // MRENCLAVE to the new tenant's whitelist, and we DO NOT create a
        // default attestation policy that trusts that MRENCLAVE. The
        // whitelist must be populated out-of-band by an admin before any
        // agent can complete enrollment for a freshly auto-provisioned
        // tenant. Without this, an attacker who can forge a quote could
        // self-issue trust on a brand-new tenant.
        if tenant_id == candidate_id {
            self.provision_tenant_keys(tenant_id, node_id, request_id)
                .await?;
            // `tee_type` and `mrenclave` are intentionally NOT used here.
            let _ = tee_type;
            let _ = mrenclave;

            tracing::info!(
                request_id = %request_id,
                tenant_id = %tenant_id,
                node_id = %node_id,
                "Auto-provisioned new tenant - whitelist intentionally empty (admin must configure)"
            );
        } else {
            tracing::info!(
                request_id = %request_id,
                tenant_id = %tenant_id,
                candidate_id = %candidate_id,
                node_id = %node_id,
                "Concurrent enrollment - reusing tenant created by sibling request"
            );
        }

        Ok((tenant_id, true))
    }

    /// Provisions all required KMS keys for a new tenant (physical machine).
    ///
    /// Creates three keys per tenant:
    /// - `TENANT_<region>_<host>_<tid>_PKI` - EC P-256 for signing agent certificates
    /// - `TENANT_<region>_<host>_<tid>_ENC` - AES-256 for encrypting tenant data
    /// - `TENANT_<region>_<host>_<tid>_HMAC` - HMAC for audit log chain integrity
    ///
    /// Fails loudly if any key already exists in the KMS - this must never happen
    /// for a freshly provisioned tenant and indicates a duplicate enrollment attempt.
    async fn provision_tenant_keys(
        &self,
        tenant_id: Uuid,
        _node_id: &str,
        request_id: Uuid,
    ) -> Result<(), EnrollmentError> {
        let keys = vec![
            (
                KeyRef::pki_ca(tenant_id, &self.region),
                KeyType::EcP256,
                "PKI CA",
            ),
            // `self.region` EST la region de ce tenant : il vient d'etre cree
            // ici, dans cette region. Ailleurs il faudrait la lire dans
            // `tenants.home_region`, parce que la region du service et celle du
            // tenant ne coincident que sur le chemin de creation.
            (
                KeyRef::tenant_encryption_in(tenant_id, &self.region),
                KeyType::Aes256,
                "tenant encryption",
            ),
            (
                KeyRef::audit_hmac_in(tenant_id, &self.region),
                KeyType::HmacSha256,
                "audit HMAC",
            ),
            (
                KeyRef::whitelist_hmac_in(tenant_id, &self.region),
                KeyType::HmacSha256,
                "whitelist MAC",
            ),
        ];

        // Single idempotent pass: `create_key` returns Ok(false) if the key already exists,
        // so concurrent or retry enrollments never fail due to pre-existing keys.
        for (key_ref, key_type, desc) in &keys {
            let created = self.kms.create_key(key_ref, *key_type).await.map_err(|e| {
                tracing::error!(
                    request_id = %request_id,
                    tenant_id = %tenant_id,
                    key_ref = %key_ref,
                    error = %e,
                    "Failed to provision {desc} key"
                );
                EnrollmentError::CertSigningFailed(Box::new(e))
            })?;

            if created {
                tracing::info!(
                    request_id = %request_id,
                    tenant_id = %tenant_id,
                    key_ref = %key_ref,
                    "Provisioned new {desc} key"
                );
                // Register key in the DB registry so the UI can display it.
                let okms_type = if *key_type == KeyType::EcP256 {
                    "EC"
                } else {
                    "oct"
                };
                if let Err(e) = self
                    .tenant_store
                    .register_kms_key(&key_ref.to_string(), okms_type, tenant_id, &self.region)
                    .await
                {
                    tracing::warn!(
                        request_id = %request_id,
                        tenant_id = %tenant_id,
                        key_ref = %key_ref,
                        error = %e,
                        "Failed to register KMS key in DB registry (non-fatal)"
                    );
                }
            } else {
                tracing::debug!(
                    request_id = %request_id,
                    tenant_id = %tenant_id,
                    key_ref = %key_ref,
                    "{desc} key already exists in KMS - skipping (idempotent)"
                );
            }
        }

        Ok(())
    }

    /// Calls `policy_creator.create_default_policy()` and logs the result.
    ///
    /// Non-fatal: a policy creation failure warns but does not fail enrollment.
    /// The operator can create policies manually via the policy-engine API.
    async fn create_default_policy_for(
        &self,
        tenant_id: Uuid,
        tee_type: TeeType,
        mrenclave: &Measurement,
        request_id: Uuid,
    ) {
        match self
            .policy_creator
            .create_default_policy(tenant_id, tee_type, mrenclave)
            .await
        {
            Ok(policy_id) => {
                tracing::info!(
                    request_id = %request_id,
                    tenant_id = %tenant_id,
                    policy_id = %policy_id,
                    tee_type = %tee_type,
                    "Default policy provisioned for new tenant"
                );
            }
            Err(e) => {
                tracing::warn!(
                    request_id = %request_id,
                    tenant_id = %tenant_id,
                    tee_type = %tee_type,
                    error = %e,
                    "Default policy creation failed (non-fatal) - create it manually via policy-engine API"
                );
            }
        }
    }

    /// The TTL a certificate for `enclave_id` is asked for: the governing
    /// policy's `cert_ttl_secs` through `clamp_policy_cert_ttl` (the floor of
    /// `occam_shared::cert_lifetime::effective_ttl_secs`), or the
    /// deployment's `CERT_TTL_SECS` when no policy governs it.
    ///
    /// `enrolled` says whether `enclave_id` is on file: at first enrolment it
    /// was just minted and no row binds it to a policy, so only a signed
    /// policy selected by the measurement can govern it.
    async fn cert_ttl_for(
        &self,
        tenant_id: Uuid,
        enclave_id: Uuid,
        enrolled: bool,
        mrenclave: &Measurement,
    ) -> Result<u32, EnrollmentError> {
        Ok(self
            .enclave_store
            .policy_cert_ttl(tenant_id, enrolled.then_some(enclave_id), mrenclave)
            .await?
            .map_or_else(
                || self.pki.default_cert_ttl(),
                |from_policy| clamp_policy_cert_ttl(from_policy, enclave_id),
            ))
    }

    /// Refuse an enrolment or a renewal that a retired policy would govern
    /// (2026-10-05), audited like the whitelist's refusal: the refusal
    /// happens whatever the audit answers, and an unrecorded one is a 503.
    ///
    /// A policy that cannot be read is a refusal too (503), never an
    /// admission: the registry could not say the policy is in force.
    async fn refuse_under_retired_policy(
        &self,
        tenant_id: Uuid,
        node_id: &str,
        enclave_id: Option<Uuid>,
        mrenclave: &Measurement,
    ) -> Result<(), EnrollmentError> {
        let reason = match self
            .mrenclave_registry
            .retired_policy_refusal(tenant_id, enclave_id, mrenclave)
            .await
        {
            Ok(None) => return Ok(()),
            Ok(Some(reason)) => reason,
            Err(e) => {
                tracing::error!(
                    tenant_id = %tenant_id,
                    error = %e,
                    "could not tell whether a retired policy governs this enclave; refusing"
                );
                return Err(EnrollmentError::DatabaseError(Box::new(e)));
            }
        };
        tracing::warn!(
            tenant_id = %tenant_id,
            enclave_id = ?enclave_id,
            %reason,
            "enrolment refused: a retired policy governs this enclave"
        );
        if self
            .audit_client
            .require(AuditEntry {
                tenant_id,
                actor: ActorType::Agent,
                actor_id: node_id.to_owned(),
                action: AuditAction::EnrollmentRejected,
                enclave_id,
                details_plaintext: format!("policy_retired: {reason}").into_bytes(),
            })
            .await
            .is_err()
        {
            return Err(audit_unavailable());
        }
        Err(EnrollmentError::PolicyRetired { reason })
    }

    /// Refuse an enrolment on its credential (2026-10-05).
    ///
    /// Logged with the cause, audited, and answered with one message
    /// whatever the cause. The entry is filed under the tenant when one is
    /// known, and under the system tenant (`occam_shared::SYSTEM_TENANT_ID`)
    /// for a credential id no row names (review of 2026-10-05: a campaign of
    /// guessed ids left a log line only). Each such entry costs the caller a
    /// verified quote and a spent nonce first, so it cannot be had for free.
    /// The refusal stands whatever the audit answers; unrecorded, it is 503
    /// `AuditUnavailable` instead.
    async fn refuse_credential(
        &self,
        tenant_id: Option<Uuid>,
        node_id: &str,
        credential_id: Option<Uuid>,
        refusal: Refusal,
        request_id: Uuid,
    ) -> EnrollmentError {
        tracing::warn!(
            request_id = %request_id,
            tenant_id = ?tenant_id,
            node_id = %node_id,
            credential_id = ?credential_id,
            cause = refusal.cause(),
            "Enrolment refused on its credential"
        );
        let credential = credential_id.map_or_else(|| "none".to_owned(), |c| c.to_string());
        let details = format!("enrolment_credential: {} credential={credential}", refusal.cause());
        if self
            .audit_client
            .require(AuditEntry {
                tenant_id: tenant_id.unwrap_or(occam_shared::SYSTEM_TENANT_ID),
                actor: ActorType::Agent,
                actor_id: node_id.to_owned(),
                action: AuditAction::EnrollmentRejected,
                enclave_id: None,
                details_plaintext: details.into_bytes(),
            })
            .await
            .is_err()
        {
            return audit_unavailable();
        }
        EnrollmentError::CredentialRefused {
            cause: refusal.cause(),
        }
    }

    /// The request's enrolment credential, judged (2026-10-05): `None` when
    /// it presents none, the stored credential when it is admissible, a
    /// refusal otherwise.
    ///
    /// After the quote has verified and its nonce is spent, audited. Since
    /// 2026-10-28 (audit M-4) the same judgement runs first, unaudited,
    /// before verifier-svc is asked (`refuse_before_the_verifier`): the
    /// review of 2026-10-05 kept this row read and these two signatures
    /// after the quote so that a caller without a TEE could not have them
    /// made, and that left the verifier's call to AMD KDS, a dearer thing,
    /// free to such a caller. The proof of possession is over `binding`, the
    /// 32 bytes the quote commits to, so it can be checked before the quote.
    ///
    /// A request that also names a tenant - `X-Tenant-Id` before the
    /// cutover, or the body's `tenant_id` - must name the credential's: a
    /// mismatch is a configuration the operator fixes (400), audited.
    async fn presented_credential(
        &self,
        req: &EnrollRequest,
        header_tenant: Option<Uuid>,
        node_id: &str,
        binding: &[u8; 32],
        request_id: Uuid,
    ) -> Result<Option<StoredCredential>, EnrollmentError> {
        let Some(auth) = req.enrolment_authorization.as_ref() else {
            return Ok(None);
        };
        let Some(stored) = self.enclave_store.enrolment_credential(auth.credential_id).await? else {
            return Err(self
                .refuse_credential(None, node_id, Some(auth.credential_id), Refusal::Unknown, request_id)
                .await);
        };
        if [header_tenant, req.tenant_id]
            .iter()
            .flatten()
            .any(|named| *named != stored.tenant_id)
        {
            let refused = self
                .refuse_credential(
                    Some(stored.tenant_id),
                    node_id,
                    Some(stored.id),
                    Refusal::TenantMismatch,
                    request_id,
                )
                .await;
            return Err(if is_audit_unavailable(&refused) {
                refused
            } else {
                EnrollmentError::CredentialTenantMismatch
            });
        }
        let tenant_key = self.tenant_store.signing_key(stored.tenant_id).await?;
        if let Err(refusal) = enrolment_credential::judge(
            &stored,
            tenant_key.as_deref(),
            Utc::now().timestamp(),
            binding,
            &auth.signature,
        ) {
            return Err(self
                .refuse_credential(Some(stored.tenant_id), node_id, Some(stored.id), refusal, request_id)
                .await);
        }
        Ok(Some(stored))
    }

    /// Refuse an enrolment that presents no credential into a tenant that
    /// requires one: its setting, or the cutover
    /// ([`enrolment_credential::required`], the one answer).
    async fn refuse_without_credential_if_required(
        &self,
        tenant_id: Uuid,
        node_id: &str,
        request_id: Uuid,
    ) -> Result<(), EnrollmentError> {
        let setting = self.tenant_store.enrolment_credential_required(tenant_id).await?;
        if !enrolment_credential::required(setting, (self.cutover_clock)(), self.enrolment_cutover_unix) {
            return Ok(());
        }
        Err(self
            .refuse_credential(Some(tenant_id), node_id, None, Refusal::Required, request_id)
            .await)
    }

    /// The transition's entry (2026-10-05): this enrolment is admitted with
    /// no credential, into the tenant a header named. Required like every
    /// entry, before the certificate is signed; what the hardening report
    /// counts before a tenant turns the requirement on.
    async fn record_legacy_admission(
        &self,
        tenant_id: Uuid,
        node_id: &str,
        via: IssuedVia,
    ) -> Result<(), EnrollmentError> {
        if via != IssuedVia::Legacy {
            return Ok(());
        }
        self.audit_client
            .require(AuditEntry {
                tenant_id,
                actor: ActorType::Agent,
                actor_id: node_id.to_owned(),
                action: AuditAction::EnrollmentLegacyTenantAsserted,
                enclave_id: None,
                details_plaintext: b"tenant named by X-Tenant-Id, no enrolment credential presented"
                    .to_vec(),
            })
            .await
            .map_err(|_| audit_unavailable())
    }

    /// Consume the credential for this node, after the issue path's audit
    /// entry is stored and before its certificate is signed (2026-10-05): an
    /// audit outage then costs no slot, and a retry by the same node - the
    /// same derived node id - is admitted again without counting twice.
    /// Returns the credential's id, for `agent_certificates`.
    async fn consume_credential(
        &self,
        credential: Option<&StoredCredential>,
        tenant_id: Uuid,
        node_id: &str,
        request_id: Uuid,
    ) -> Result<Option<Uuid>, EnrollmentError> {
        let Some(c) = credential else {
            return Ok(None);
        };
        let refusal = match self.enclave_store.admit_with_credential(c.id, node_id).await? {
            CredentialAdmission::Admitted { first } => {
                tracing::info!(
                    request_id = %request_id,
                    credential_id = %c.id,
                    new_node = first,
                    "Enrolment admitted on its credential"
                );
                return Ok(Some(c.id));
            }
            CredentialAdmission::Exhausted => Refusal::Exhausted,
            CredentialAdmission::Gone => Refusal::Revoked,
        };
        Err(self
            .refuse_credential(Some(tenant_id), node_id, Some(c.id), refusal, request_id)
            .await)
    }

    /// The checks every enrolment and renewal shares, up to a verified quote
    /// whose nonce is spent: [`Self::checked_request`], then
    /// [`Self::verified_checked`]. Returns the verified quote and the 32-byte
    /// binding the quote committed to, which a credential's proof of
    /// possession is checked against.
    async fn verified_request(
        &self,
        req: &EnrollRequest,
        request_id: Uuid,
    ) -> Result<(VerifiedQuote, [u8; 32]), EnrollmentError> {
        let checked = self.checked_request(req, request_id)?;
        let verified = self.verified_checked(req, &checked, request_id).await?;
        Ok((verified, checked.binding))
    }

    /// The checks that need neither the verifier nor the database: the TEE
    /// type, the encryption keys' shape, the CSR, the nonce's tag and age.
    /// Returns the nonce, the P-256 key as sent and the binding the quote
    /// must commit to.
    fn checked_request(&self, req: &EnrollRequest, request_id: Uuid) -> Result<CheckedRequest, EnrollmentError> {
        // Step 0: a TEE type this service refuses (B300-03b, 2026-10-13):
        // AMD_MI300X, which has no verifier of its evidence. Refused before
        // the quote is verified or the nonce spent, with `tee_type_refusal`'s
        // sentence, which the agent is answered (400). Not audited, like a
        // quote that does not verify: nothing authenticates the request yet,
        // and an entry would cost the caller nothing. The two composites
        // were refused here too from B300-03b until B300-13 (2026-10-14),
        // which admits them on their CPU quote (step 1).
        if let Some(reason) = occam_shared::tee_type_refusal::refusal(req.tee_type) {
            tracing::warn!(
                request_id = %request_id,
                node_id = %req.node_id,
                tee_type = %req.tee_type,
                "Enrolment refused: this service refuses the TEE type"
            );
            return Err(EnrollmentError::SelfAttestationFailed { reason });
        }

        // Step 1: Validate the quote via verifier-svc, bound to the CSR.
        //
        // SECURITY: `SHA256(csr)` is what the agent puts in the quote's
        // `user_data`, and has since it was written -
        // `data-plane/occam-agent/src/bootstrap/enrollment.rs` says so in its
        // module header. The control plane never checked it, so the quote
        // authorised the *request* and not the *key being certified*.
        //
        // The protocol was right on both ends of the wire and the server
        // discarded the value in the middle, which is why reading either side
        // alone would not have found it.
        // One function, computed on both ends of the wire - see
        // `occam_shared::enrolment_binding`. The bug this replaced was the
        // server discarding a value the agent had always sent, and the fix
        // for the class rather than the instance is that neither side spells
        // the binding out for itself any more.
        // `encryption_pubkey: []` is refused, not read as "no key" (audit of
        // 2026-10-03, 2026-10-05). The binding below cannot tell the two
        // apart - both hash as an empty key - but storage could: an absent
        // key leaves the stored one alone, while `Some([])` reached
        // `renew_cert`'s COALESCE as a value and replaced a valid key with
        // nothing, so every later release had no key to wrap to. A client
        // with no key omits the field.
        if req.encryption_pubkey.as_deref().is_some_and(<[u8]>::is_empty) {
            tracing::warn!(
                request_id = %request_id,
                node_id = %req.node_id,
                "Enrolment refused: an empty encryption_pubkey"
            );
            return Err(EnrollmentError::SelfAttestationFailed {
                reason: EMPTY_ENCRYPTION_KEY_MESSAGE.to_owned(),
            });
        }
        // The X-Wing key (2026-10-24, lot PQ-2): never empty, and never
        // without the P-256 key beside it, the binding v3 committing to both
        // and the release falling back to neither. Refused before the nonce
        // is spent, like an empty P-256 key.
        if let Some(reason) = xwing_key_shape_refusal(
            req.encryption_pubkey.as_deref(),
            req.encryption_pubkey_xwing.as_deref(),
        ) {
            tracing::warn!(
                request_id = %request_id,
                node_id = %req.node_id,
                reason,
                "Enrolment refused: the X-Wing encryption key"
            );
            return Err(EnrollmentError::SelfAttestationFailed { reason: reason.to_owned() });
        }
        // The MLKEM1024-P384 key (2026-12-02, lot PQ-4-KEM): the same rules.
        if let Some(reason) = mlkem1024p384_key_shape_refusal(
            req.encryption_pubkey.as_deref(),
            req.encryption_pubkey_mlkem1024p384.as_deref(),
        ) {
            tracing::warn!(
                request_id = %request_id,
                node_id = %req.node_id,
                reason,
                "Enrolment refused: the MLKEM1024-P384 encryption key"
            );
            return Err(EnrollmentError::SelfAttestationFailed { reason: reason.to_owned() });
        }
        // The CSR (F-ENRCSR, 2026-10-23): not PKCS#10, or its self-signature
        // does not verify, refused 400 with a reason that names it, before
        // the nonce is spent and before anything is audited or counted on a
        // credential. Not audited, like a quote that does not verify.
        if let Some(reason) = csr_refusal(&req.csr) {
            tracing::warn!(
                request_id = %request_id,
                node_id = %req.node_id,
                reason = %reason,
                "Enrolment refused: the CSR"
            );
            return Err(EnrollmentError::SelfAttestationFailed { reason });
        }
        let encryption_pubkey = req.encryption_pubkey.clone().unwrap_or_default();
        // Since 2026-09-29 the binding is v2 and commits to a nonce this
        // service issued, checked here before the quote is (it is cheap) and
        // spent below once the quote has verified. A v1 quote, bound to the
        // CSR and key alone, can be replayed; it is refused by the absence of
        // a nonce, and a v1 quote sent with one fails the comparison.
        let nonce = self.checked_enrolment_nonce(req, request_id)?;
        // What a credential's proof of possession signs (2026-10-05): the
        // same binding the quote committed to (v2, v3 with an X-Wing key, v4
        // with an MLKEM1024-P384 key), through the one function.
        let binding = occam_shared::enrolment_binding::enrolment_binding_for(
            &nonce,
            &req.csr,
            &encryption_pubkey,
            req.encryption_pubkey_xwing.as_deref(),
            req.encryption_pubkey_mlkem1024p384.as_deref(),
        );
        Ok(CheckedRequest { nonce, encryption_pubkey, binding })
    }

    /// The nonce spent, then the quote verified against the binding, then
    /// the keys' points.
    ///
    /// The nonce is spent BEFORE the verifier is asked, since 2026-10-28
    /// (audit M-4): one verification per nonce. Until then it was spent once
    /// the quote had verified, so an anonymous caller could present a forged
    /// report on one nonce for its 300 s, each attempt making verifier-svc
    /// ask AMD KDS. The agent asks a new nonce at every attempt
    /// (`data-plane/occam-agent/src/bootstrap/enrollment.rs`, `attempt`), so
    /// a genuine retry loses nothing; a quote that fails costs its nonce.
    async fn verified_checked(
        &self,
        req: &EnrollRequest,
        checked: &CheckedRequest,
        request_id: Uuid,
    ) -> Result<VerifiedQuote, EnrollmentError> {
        let CheckedRequest { nonce, encryption_pubkey, .. } = checked;
        self.spend_enrolment_nonce(nonce, request_id).await?;
        // The 64-byte block, not the 32-byte binding.
        //
        // The verifier recomputes `SHA256(user_data)` and compares it to
        // `report_data[..32]`, and the agent writes `SHA256` of the padded
        // block. Passing the bare binding here made the two hash different
        // inputs, so every genuine report failed the comparison - measured
        // on real SEV-SNP hardware on 2026-09-15, after the signature
        // itself had been verified against AMD's VCEK.
        //
        // v3 when the agent registers an X-Wing key, v2 otherwise
        // (2026-10-24), v4 with an MLKEM1024-P384 key (2026-12-02):
        // `enrolment_user_data_for` is the agent's choice too.
        let user_data = occam_shared::enrolment_binding::enrolment_user_data_for(
            nonce,
            &req.csr,
            encryption_pubkey,
            req.encryption_pubkey_xwing.as_deref(),
            req.encryption_pubkey_mlkem1024p384.as_deref(),
        );
        // A composite node enrols on its CPU quote (B300-13, AI-EVD-04,
        // AI-EVD-05): verifier-svc is asked for its CPU half
        // (`TeeType::cpu_tee`), whose quote is all an enrolment carries, and
        // the enclave is recorded under the composite the request names.
        // Safe because no result is issued under a composite without GPU
        // evidence NRAS verified (the user's decision of 2026-10-14): any
        // VM whose measurement is whitelisted may enrol under a composite,
        // and attests nothing as one without its GPUs. verifier-svc refuses
        // a composite sent without evidence, so asking for it as itself
        // would refuse every such enrolment.
        // A refusal is answered 400 001 (the quote), 400 008 (the platform's
        // TCB) or 503 012 or 016 (verifier-svc could not decide), by
        // `response_code` (ISS-3); the nonce is spent (M-4), nothing audited.
        let verified = self
            .verifier
            .verify_quote(&req.quote, req.tee_type.cpu_tee().unwrap_or(req.tee_type), &user_data)
            .await?;

        // SECURITY: refuse a key that is not a point before it is stored.
        // A malformed key would fail at release time instead, which is the
        // worst moment to discover it: the enclave is running, the secret is
        // needed, and the failure looks like an outage.
        if !encryption_pubkey.is_empty()
            && occam_shared::secret_wrap::validate_recipient_key(encryption_pubkey).is_err()
        {
            return Err(EnrollmentError::SelfAttestationFailed {
                reason: "encryption_pubkey is not a valid P-256 point".to_owned(),
            });
        }
        if req
            .encryption_pubkey_xwing
            .as_deref()
            .is_some_and(|k| occam_shared::secret_wrap::validate_recipient_key_v2(k).is_err())
        {
            return Err(EnrollmentError::SelfAttestationFailed {
                reason: XWING_KEY_INVALID_MESSAGE.to_owned(),
            });
        }
        if req
            .encryption_pubkey_mlkem1024p384
            .as_deref()
            .is_some_and(|k| occam_shared::secret_wrap::validate_recipient_key_v3(k).is_err())
        {
            return Err(EnrollmentError::SelfAttestationFailed {
                reason: MLKEM1024P384_KEY_INVALID_MESSAGE.to_owned(),
            });
        }

        if !verified.valid {
            tracing::warn!(
                request_id = %request_id,
                "Quote verification returned invalid"
            );
            return Err(EnrollmentError::SelfAttestationFailed {
                reason: "quote verification returned invalid".to_owned(),
            });
        }

        tracing::info!(
            request_id = %request_id,
            "Quote verified successfully"
        );
        Ok(verified)
    }

    /// What can refuse an enrolment before verifier-svc is asked (audit of
    /// 2026-10-28, M-4): its enrolment credential, judged on its own (it
    /// exists, its tenant's signature and its expiry hold, it is not
    /// revoked, and the agent's proof of possession is over this request's
    /// binding), an enrolment that names no tenant at all while
    /// auto-provisioning is off, and, auto-provisioning on, one that names
    /// no tenant and carries no bootstrap token that verifies (its signature
    /// and `exp`; S-LOW1212, 2026-12-12: until then the token was read only
    /// after the nonce was spent and the quote verified).
    ///
    /// Not audited, like a quote that does not verify: nothing authenticates
    /// the request yet, and an entry per anonymous request is what the audit
    /// found growing. The same credential is judged again after the quote,
    /// audited ([`Self::presented_credential`]), with its scope and tenant.
    /// Until that day it was judged only there, after the quote, by the
    /// review of 2026-10-05's choice (no database read for a caller without
    /// a TEE): that left a forged report free to make verifier-svc ask AMD
    /// KDS, which costs more than one row read and two signatures.
    ///
    /// Before the cutover, a header naming a tenant that does not require a
    /// credential still reaches the verifier, as the transition admits; a
    /// tenant that requires one is refused after the quote, audited, as
    /// before (observe-refusals R7).
    async fn refuse_before_the_verifier(
        &self,
        req: &EnrollRequest,
        header_tenant: Option<Uuid>,
        binding: &[u8; 32],
        request_id: Uuid,
    ) -> Result<(), EnrollmentError> {
        let refused = |refusal: Refusal| {
            tracing::warn!(
                request_id = %request_id,
                node_id = %req.node_id,
                cause = refusal.cause(),
                "Enrolment refused on its credential before the quote is verified (not audited)"
            );
            EnrollmentError::CredentialRefused { cause: refusal.cause() }
        };
        if let Some(auth) = req.enrolment_authorization.as_ref() {
            let Some(stored) = self.enclave_store.enrolment_credential(auth.credential_id).await? else {
                return Err(refused(Refusal::Unknown));
            };
            let tenant_key = self.tenant_store.signing_key(stored.tenant_id).await?;
            return enrolment_credential::judge(
                &stored,
                tenant_key.as_deref(),
                Utc::now().timestamp(),
                binding,
                &auth.signature,
            )
            .map_err(refused);
        }
        if header_tenant.is_none() && !auto_provision_enabled() {
            tracing::warn!(
                request_id = %request_id,
                node_id = %req.node_id,
                "Enrollment without explicit tenant rejected before the quote: auto-provision disabled"
            );
            return Err(EnrollmentError::SelfAttestationFailed {
                reason: "auto-provisioning disabled".to_owned(),
            });
        }
        if header_tenant.is_none() {
            // Auto-provisioning on: the bootstrap token, which needs neither
            // the database nor the verifier, before the nonce is spent and
            // verifier-svc asked (S-LOW1212). Its single use is still spent
            // after the quote, where it always was.
            bootstrap_claims(req, request_id)?;
        }
        Ok(())
    }

    /// Executes the full enrollment flow for an incoming request.
    ///
    /// # Arguments
    ///
    /// * `explicit_tenant_id` - The `X-Tenant-Id` api-gw relayed, or `None`.
    ///   Since 2026-10-05 it decides the tenant only for an enrolment that
    ///   presents no credential, during the transition; with a credential it
    ///   is held to the credential's tenant; from the cutover it is ignored.
    /// * `req`                - The enrollment request payload from the agent.
    ///
    /// # Errors
    ///
    /// Returns [`EnrollmentError`] variants for each failure mode.
    // Over clippy's 100 lines, for the reason it always was: the order of the
    // gates is the security property - quote and nonce, credential, bootstrap
    // token, tenant, requirement - and the rest of the gates and both issue
    // paths are in `admit_and_issue`, which a renewal shares.
    #[allow(clippy::too_many_lines)]
    pub async fn enroll(
        &self,
        explicit_tenant_id: Option<Uuid>,
        req: &EnrollRequest,
    ) -> Result<EnrollResponse, EnrollmentError> {
        // A recovery by attestation (R-AGENTRECOVER, 2026-12-21) is its own
        // path: no credential, no header, no auto-provisioning.
        if let Some(recovery) = req.enrolment_recovery.as_ref() {
            return self.recover(req, recovery).await;
        }
        let request_id = Uuid::new_v4();

        tracing::info!(
            request_id = %request_id,
            tenant_id = ?explicit_tenant_id,
            node_id = %req.node_id,
            tee_type = %req.tee_type,
            credential_id = ?req.enrolment_authorization.as_ref().map(|a| a.credential_id),
            "Enrollment request received"
        );

        // The cheap checks, then what can refuse before verifier-svc is
        // asked (M-4, 2026-10-28), then the nonce spent and the quote.
        let checked = self.checked_request(req, request_id)?;
        let cutover_passed =
            enrolment_credential::cutover_passed((self.cutover_clock)(), self.enrolment_cutover_unix);
        let header_tenant = if cutover_passed { None } else { explicit_tenant_id };
        self.refuse_before_the_verifier(req, header_tenant, &checked.binding, request_id)
            .await?;
        let verified = self.verified_checked(req, &checked, request_id).await?;
        let binding = checked.binding;

        // Derive the canonical node_id from attested measurements + hostname.
        // The hostname comes from the agent but identity is bound to the verified
        // measurement - a fake hostname with mismatched firmware won't collide.
        // Derived before the credential since 2026-10-05: a credential counts
        // the nodes it admits by this id.
        let node_id = derive_node_id(
            &req.node_id,
            req.tee_type,
            &verified.mrenclave,
            &verified.mrsigner,
        );

        tracing::info!(
            request_id = %request_id,
            node_id = %node_id,
            "Derived attestation-bound node_id"
        );

        // Step 1b: the tenant's enrolment credential (2026-10-05). When one
        // is presented, the tenant is the credential's and never a header's;
        // from the cutover the header is not read at all.
        let credential = self
            .presented_credential(req, header_tenant, &node_id, &binding, request_id)
            .await?;
        let explicit_tenant_id = credential.as_ref().map(|c| c.tenant_id).or(header_tenant);
        let via = if credential.is_some() {
            IssuedVia::Credential
        } else if explicit_tenant_id.is_some() {
            IssuedVia::Legacy
        } else {
            IssuedVia::BootstrapToken
        };

        // SECURITY (C5): when no explicit tenant_id is provided we are about
        // to enter the auto-provisioning path. This path is OPT-IN
        // (`OCCAM_ALLOW_AUTO_PROVISION=true`) and additionally requires a
        // valid HMAC-signed `bootstrap_token` carried in the request body.
        // Both checks fail closed.
        if explicit_tenant_id.is_none() {
            if !auto_provision_enabled() {
                tracing::warn!(
                    request_id = %request_id,
                    node_id = %req.node_id,
                    "Enrollment without explicit tenant rejected: auto-provision disabled"
                );
                return Err(EnrollmentError::SelfAttestationFailed {
                    reason: "auto-provisioning disabled".to_owned(),
                });
            }

            // Checked once already before the quote
            // (`refuse_before_the_verifier`, S-LOW1212); checked again here,
            // at the instant the token is spent.
            let claims = bootstrap_claims(req, request_id)?;

            // Single use (2026-09-28): spent here, before anything is
            // created, whatever the rest of this enrolment then decides. A
            // token that cannot be spent - already spent, or the database
            // unreachable - opens nothing.
            let expires_at = chrono::DateTime::from_timestamp(claims.exp, 0).ok_or_else(|| {
                EnrollmentError::SelfAttestationFailed {
                    reason: BootstrapTokenError::MissingExp.reason().to_owned(),
                }
            })?;
            if !self
                .tenant_store
                .spend_bootstrap_token(&claims.jti, expires_at)
                .await?
            {
                tracing::warn!(
                    request_id = %request_id,
                    node_id = %req.node_id,
                    "Auto-provisioning request bootstrap_token already used - refused"
                );
                return Err(EnrollmentError::SelfAttestationFailed {
                    reason: "bootstrap token already used".to_owned(),
                });
            }

            tracing::info!(
                request_id = %request_id,
                "Bootstrap token verified and spent - proceeding with auto-provisioning"
            );
        }

        // Step 2: Resolve tenant (explicit or auto-provision).
        let (tenant_id, auto_provisioned) = self
            .resolve_tenant(
                explicit_tenant_id,
                &node_id,
                &verified.mrenclave,
                req.tee_type,
                request_id,
            )
            .await?;

        // Step 2a: no credential, into a tenant that requires one (its
        // setting, or the cutover): refused, audited (2026-10-05). The one
        // exception is the tenant a bootstrap token auto-provisioned for
        // this node (review of 2026-10-05): the token - single use, issued
        // outside the measurement by whoever holds the HMAC key, the
        // operator that also owns that tenant - is its credential, or every
        // auto-provisioned tenant (created `DEFAULT true`) would be created
        // with its keys and then refused forever. A token that resolves to a
        // known node's tenant is no credential of that tenant's.
        let token_admits_own_tenant = via == IssuedVia::BootstrapToken && auto_provisioned;
        if credential.is_none() && !token_admits_own_tenant {
            self.refuse_without_credential_if_required(tenant_id, &node_id, request_id)
                .await?;
        }

        self.admit_and_issue(
            req,
            Admission {
                request_id,
                tenant_id,
                node_id,
                verified,
                credential,
                via,
                renewal_of: None,
            },
        )
        .await
    }

    /// Renew the certificate of an enclave that authenticated with it
    /// (`POST /enroll/renew`, 2026-10-05): api-gw admitted the client
    /// certificate - enclave and serial unrevoked - and relays the identity
    /// it names under the internal token.
    ///
    /// No credential is asked: the certificate is the authentication. The
    /// request is otherwise an enrolment - a fresh nonce, a quote bound to
    /// it, a CSR and an encryption key - and passes the same gates: the node
    /// the quote derives must be the certificate's enclave's (same tenant,
    /// same measurement and hostname, not revoked), the measurement still on
    /// the whitelist, no retired policy, no outstanding node revocation.
    ///
    /// # Errors
    ///
    /// [`EnrollmentError::RenewalNotThisEnclave`] when the quote is not the
    /// certificate's enclave; the variants of [`Self::enroll`] otherwise.
    pub async fn renew(
        &self,
        identity: RenewalIdentity,
        req: &EnrollRequest,
    ) -> Result<EnrollResponse, EnrollmentError> {
        let request_id = Uuid::new_v4();
        tracing::info!(
            request_id = %request_id,
            enclave_id = %identity.enclave_id,
            tenant_id = %identity.tenant_id,
            "Renewal over mTLS received"
        );
        // A recovery is sent on the public route only (R-AGENTRECOVER).
        if req.enrolment_recovery.is_some() {
            return Err(EnrollmentError::RecoveryNotAlone);
        }
        let (verified, _binding) = self.verified_request(req, request_id).await?;
        let node_id = derive_node_id(
            &req.node_id,
            req.tee_type,
            &verified.mrenclave,
            &verified.mrsigner,
        );
        let current = self.enclave_store.find_by_id(identity.enclave_id).await?;
        match current {
            Some(e) if e.status == EnclaveStatus::Revoked => {
                return Err(EnrollmentError::EnclaveRevoked {
                    enclave_id: e.enclave_id,
                });
            }
            Some(e) if e.tenant_id == identity.tenant_id && e.node_id == node_id => {}
            _ => {
                tracing::warn!(
                    request_id = %request_id,
                    enclave_id = %identity.enclave_id,
                    "Renewal refused: the quote does not derive the certificate's enclave"
                );
                return Err(EnrollmentError::RenewalNotThisEnclave);
            }
        }
        self.admit_and_issue(
            req,
            Admission {
                request_id,
                tenant_id: identity.tenant_id,
                node_id,
                verified,
                credential: None,
                via: IssuedVia::RenewalMtls,
                renewal_of: Some(identity.enclave_id),
            },
        )
        .await
    }

    /// Recover an admitted node whose certificate expired, by attestation
    /// (R-AGENTRECOVER, 2026-12-21; `occam_shared::enrolment_recovery`).
    ///
    /// The incident of 2026-12-21: an expired certificate on the ingress for
    /// four hours, every agent's 4-hour certificate expired meanwhile, and
    /// the renewal over mTLS then impossible. The node presents its last
    /// certificate on the public route and proves its key over the binding
    /// the quote commits to.
    ///
    /// The order: the request's cheap checks; then the proof and the
    /// certificate as recorded (on file, signed by its CA row, unrevoked, its
    /// enclave's newest, within the window), unaudited and before verifier-svc
    /// is asked, as a credential is judged since M-4
    /// ([`Self::refuse_recovery_before_the_verifier`]); the nonce spent and
    /// the quote verified; then the certificate as recorded again, since it
    /// may have been revoked or replaced meanwhile, and the enclave the quote
    /// derives, each refusal audited; then every gate a renewal faces
    /// ([`Self::admit_and_issue`], `renewal_of` the certificate's enclave),
    /// recorded `issued_via = 'recovery'`.
    ///
    /// # Errors
    ///
    /// [`EnrollmentError::RecoveryNotAlone`] with a credential or a token
    /// beside it; [`EnrollmentError::RecoveryRefused`] for the certificate
    /// or the enclave; the variants of [`Self::renew`] otherwise.
    async fn recover(
        &self,
        req: &EnrollRequest,
        recovery: &occam_shared::types::EnrolmentRecovery,
    ) -> Result<EnrollResponse, EnrollmentError> {
        let request_id = Uuid::new_v4();
        tracing::info!(
            request_id = %request_id,
            node_id = %req.node_id,
            tee_type = %req.tee_type,
            "Enrolment recovery received"
        );
        if req.enrolment_authorization.is_some() || req.bootstrap_token.is_some() {
            return Err(EnrollmentError::RecoveryNotAlone);
        }
        let checked = self.checked_request(req, request_id)?;
        let presented = self
            .refuse_recovery_before_the_verifier(&req.node_id, recovery, &checked.binding, request_id)
            .await?;
        let verified = self.verified_checked(req, &checked, request_id).await?;
        let node_id = derive_node_id(&req.node_id, req.tee_type, &verified.mrenclave, &verified.mrsigner);
        let enclave = self
            .recovered_enclave(&presented, &recovery.certificate, &node_id, request_id)
            .await?;
        tracing::info!(
            request_id = %request_id,
            enclave_id = %enclave.enclave_id,
            tenant_id = %enclave.tenant_id,
            "Enrolment recovery: the certificate and the quote are this enclave's"
        );
        self.admit_and_issue(
            req,
            Admission {
                request_id,
                tenant_id: enclave.tenant_id,
                node_id,
                verified,
                credential: None,
                via: IssuedVia::Recovery,
                renewal_of: Some(enclave.enclave_id),
            },
        )
        .await
    }

    /// What refuses a recovery before the nonce is spent and verifier-svc is
    /// asked (2026-12-22): its proof, then its certificate as recorded.
    ///
    /// The proof alone says nothing of who issued the certificate: until that
    /// day a self-signed one, its proof made with its own key, reached
    /// verifier-svc, and from there AMD KDS, for any anonymous caller. What
    /// passes here is a certificate this service issued, presented by the
    /// holder of its key.
    ///
    /// Not audited, like a credential refused before the quote
    /// ([`Self::refuse_before_the_verifier`]): an entry per anonymous request
    /// is what M-4 found growing. [`Self::recovered_enclave`] asks the same
    /// of the certificate again after the quote, audited.
    async fn refuse_recovery_before_the_verifier(
        &self,
        node_id: &str,
        recovery: &occam_shared::types::EnrolmentRecovery,
        binding: &[u8; 32],
        request_id: Uuid,
    ) -> Result<PresentedCertificate, EnrollmentError> {
        let refused = |refusal: RecoveryRefusal| {
            tracing::warn!(
                request_id = %request_id,
                node_id = %node_id,
                cause = refusal.cause(),
                "Enrolment recovery refused before the quote is verified (not audited)"
            );
            EnrollmentError::RecoveryRefused { cause: refusal.cause() }
        };
        let presented = enrolment_recovery::verify(&recovery.certificate, &recovery.signature, binding)
            .map_err(refused)?;
        let Some(row) = self.enclave_store.recovery_certificate(&presented.serial).await? else {
            return Err(refused(RecoveryRefusal::UnknownSerial));
        };
        if let Some(refusal) = self.recovery_refusal(&row, &presented, &recovery.certificate).await? {
            return Err(refused(refusal));
        }
        Ok(presented)
    }

    /// The enclave a recovery's certificate names, once the certificate as
    /// recorded admits it and the quote derives it: a revoked enclave is
    /// refused as revoked (`OCCAM_ERR_010`, final for the agent as at a
    /// renewal), anything else refused audited.
    async fn recovered_enclave(
        &self,
        presented: &PresentedCertificate,
        cert_der: &[u8],
        node_id: &str,
        request_id: Uuid,
    ) -> Result<EnclaveRecord, EnrollmentError> {
        let serial = presented.serial.as_slice();
        let Some(row) = self.enclave_store.recovery_certificate(serial).await? else {
            return Err(self
                .refuse_recovery(None, None, node_id, serial, RecoveryRefusal::UnknownSerial, request_id)
                .await);
        };
        if let Some(refusal) = self.recovery_refusal(&row, presented, cert_der).await? {
            return Err(self
                .refuse_recovery(Some(row.tenant_id), Some(row.enclave_id), node_id, serial, refusal, request_id)
                .await);
        }
        match self.enclave_store.find_by_id(row.enclave_id).await? {
            Some(e) if e.status == EnclaveStatus::Revoked => Err(EnrollmentError::EnclaveRevoked {
                enclave_id: e.enclave_id,
            }),
            Some(e) if e.tenant_id == row.tenant_id && e.node_id == node_id => Ok(e),
            _ => Err(self
                .refuse_recovery(
                    Some(row.tenant_id),
                    Some(row.enclave_id),
                    node_id,
                    serial,
                    RecoveryRefusal::NotThisEnclave,
                    request_id,
                )
                .await),
        }
    }

    /// What refuses a recorded certificate for a recovery, in this order:
    /// not signed by the tenant CA row it was recorded under, revoked, not
    /// its enclave's newest (a later one was presented), expired more than
    /// the window ago.
    async fn recovery_refusal(
        &self,
        row: &RecoveryCertificate,
        presented: &PresentedCertificate,
        cert_der: &[u8],
    ) -> Result<Option<RecoveryRefusal>, EnrollmentError> {
        let issuer = match row.issuer_ca_id {
            Some(id) => self
                .pki
                .ca_by_id(id)
                .await
                .map_err(|e| EnrollmentError::DatabaseError(Box::new(e)))?,
            None => None,
        };
        let issued_here = issuer.is_some_and(|ca| {
            ca.tenant_id == Some(row.tenant_id) && occam_shared::x509::issued_by(cert_der, &ca.cert_der)
        });
        Ok(if !issued_here {
            Some(RecoveryRefusal::Issuer)
        } else if row.revoked {
            Some(RecoveryRefusal::Revoked)
        } else if !row.newest {
            Some(RecoveryRefusal::NotNewest)
        } else {
            enrolment_recovery::window_refusal(presented.not_after_unix, Utc::now().timestamp())
        })
    }

    /// Refuse a recovery, audited like the other enrolment refusals
    /// (`EnrollmentRejected`, the cause and the serial in the details), filed
    /// under the certificate's tenant, or the system tenant for a serial no
    /// row names. Answered with one message whatever the cause; unrecorded,
    /// 503 `AuditUnavailable` instead.
    async fn refuse_recovery(
        &self,
        tenant_id: Option<Uuid>,
        enclave_id: Option<Uuid>,
        node_id: &str,
        serial: &[u8],
        refusal: RecoveryRefusal,
        request_id: Uuid,
    ) -> EnrollmentError {
        let serial = hex::encode(serial);
        tracing::warn!(
            request_id = %request_id,
            tenant_id = ?tenant_id,
            enclave_id = ?enclave_id,
            node_id = %node_id,
            serial = %serial,
            cause = refusal.cause(),
            "Enrolment recovery refused"
        );
        if self
            .audit_client
            .require(AuditEntry {
                tenant_id: tenant_id.unwrap_or(occam_shared::SYSTEM_TENANT_ID),
                actor: ActorType::Agent,
                actor_id: node_id.to_owned(),
                action: AuditAction::EnrollmentRejected,
                enclave_id,
                details_plaintext: format!("enrolment_recovery: {} serial={serial}", refusal.cause()).into_bytes(),
            })
            .await
            .is_err()
        {
            return audit_unavailable();
        }
        EnrollmentError::RecoveryRefused { cause: refusal.cause() }
    }

    /// Every gate after the tenant is known, then the issue: step 2b (a
    /// revoked node), step 3 (the whitelist), step 3a (the credential's
    /// scope), step 3b (a retired policy), then step 4 (re-issue for an
    /// enrolled node) or step 5 (first enrolment). Shared by an enrolment
    /// and a renewal over mTLS, so a renewal faces every gate an enrolment
    /// does.
    // Over clippy's 100 lines: the gates and both issue paths, whose order is
    // the security property (see `enroll`). Splitting the two issue paths
    // apart would put the two places a certificate is recorded in two
    // functions, which the note at each of them exists to prevent.
    #[allow(clippy::too_many_lines)]
    async fn admit_and_issue(
        &self,
        req: &EnrollRequest,
        admission: Admission,
    ) -> Result<EnrollResponse, EnrollmentError> {
        let Admission {
            request_id,
            tenant_id,
            node_id,
            verified,
            credential,
            via,
            renewal_of,
        } = admission;
        let verified = &verified;

        // Step 2b: a revoked node stays refused until an administrator
        // reinstates it (2026-09-28).
        //
        // Until that day nothing here looked at revocations: step 4's
        // `find_by_node` skips revoked rows, so a revoked node found no
        // enclave, fell through to step 5 and was enrolled again as a new
        // enclave on its next boot - same machine, same image, same
        // `node_id`, new identity. Revoking a node lasted until it rebooted.
        //
        // Before the whitelist check, so a revoked node is refused as revoked
        // even when its measurement has also been withdrawn. The refusal is
        // audited like the whitelist's: unrecorded, the answer is 503
        // `AuditUnavailable` instead - refused either way.
        let outstanding = self
            .enclave_store
            .outstanding_node_revocation(tenant_id, &node_id)
            .await?;
        if let NodeStanding::Refused { revoked_enclave } = node_standing(outstanding) {
            tracing::warn!(
                request_id = %request_id,
                tenant_id = %tenant_id,
                node_id = %node_id,
                revoked_enclave = %revoked_enclave,
                "Enrolment refused: this node was revoked and has not been reinstated"
            );
            if self
                .audit_client
                .require(AuditEntry {
                    tenant_id,
                    actor: ActorType::Agent,
                    actor_id: node_id.clone(),
                    action: AuditAction::EnrollmentRejected,
                    enclave_id: Some(revoked_enclave),
                    details_plaintext: b"node_revoked: enrolment refused until an administrator \
                                         reinstates the node"
                        .to_vec(),
                })
                .await
                .is_err()
            {
                return Err(audit_unavailable());
            }
            return Err(EnrollmentError::EnclaveRevoked {
                enclave_id: revoked_enclave,
            });
        }

        // Step 3: Check the MRENCLAVE whitelist.
        //
        // This runs BEFORE the re-issue branch below, and that ordering is the
        // whole point of it. Until 2026-09-19 it ran after, so a node already
        // in `enclaves` was re-issued a certificate without the whitelist ever
        // being consulted: an admin could remove a measurement and every node
        // already running it kept renewing indefinitely. Removing a measurement
        // from a whitelist is the one lever an operator has for "stop trusting
        // this build", and it did nothing to the fleet already running it.
        //
        // It hid well. `derive_node_id` folds the verified measurement into
        // `node_id`, so a node whose measurement *changed* finds no existing
        // row and did face the check - which is every case anyone would think
        // to test. What got through was the one case the lever exists for: the
        // de-whitelisted measurement still running, unchanged.
        //
        // The re-issue branch below carried a comment asserting this check had
        // already happened. It had not, and the comment is why nobody looked.
        //
        // SECURITY (C5): this check is performed unconditionally. We previously
        // skipped it when `auto_provisioned == true` because the auto-provision
        // path eagerly added the agent's self-declared MRENCLAVE to the new
        // tenant's whitelist - that bypass is removed. Auto-provisioned
        // tenants now start with an empty whitelist and the first enrollment
        // is rejected here until an admin populates it out-of-band.
        if !self
            .mrenclave_registry
            .is_whitelisted(tenant_id, &verified.mrenclave)
            .await
        {
            // Was this a node that was already enrolled, or a new one?
            //
            // Both are refused, and an operator needs to tell them apart. A new
            // node refused is the whitelist doing its ordinary job. An enrolled
            // node refused is the operator's own withdrawal reaching the fleet,
            // which is what they asked for and also the moment a production
            // workload starts losing its identity at the next renewal. A log
            // line that cannot distinguish those makes the lever unusable, and
            // this lever was doing nothing at all until 2026-09-19.
            //
            // A lookup on the refusal path, which is meant to be rare, and its
            // failure is swallowed: this request is already being refused, and
            // the reason is not in doubt. An unknown answer degrades the label,
            // never the decision.
            let was_enrolled = self
                .enclave_store
                .find_by_node(tenant_id, &node_id)
                .await
                .ok()
                .flatten()
                .is_some();
            tracing::warn!(
                request_id = %request_id,
                tenant_id = %tenant_id,
                was_enrolled,
                "MRENCLAVE not in tenant whitelist"
            );
            let detail: &[u8] = if was_enrolled {
                b"mrenclave_not_whitelisted: renewal refused for an already-enrolled node"
            } else {
                b"mrenclave_not_whitelisted: first enrolment refused"
            };
            // The refusal is the action here, and it happens whatever the
            // audit answers: a request is never admitted because its
            // rejection could not be recorded. What changes is the answer.
            // Unrecorded, it is `AuditUnavailable` (503) instead of 403 -
            // fail closed either way, and the 503 says the truth: this
            // refusal is not on file, and the agent retries later, when it
            // will be refused again and recorded. No timeout wrapper any
            // more: `require` has the client's own (10 s), and a timed-out
            // write now refuses instead of being ignored.
            if self
                .audit_client
                .require(AuditEntry {
                    tenant_id,
                    actor: ActorType::Agent,
                    actor_id: node_id.clone(),
                    action: AuditAction::EnrollmentRejected,
                    enclave_id: None,
                    details_plaintext: detail.to_vec(),
                })
                .await
                .is_err()
            {
                return Err(audit_unavailable());
            }
            return Err(EnrollmentError::MrenclaveNotWhitelisted { tenant_id });
        }

        tracing::info!(
            request_id = %request_id,
            "MRENCLAVE whitelisted"
        );

        // Step 3a: the credential's scope (2026-10-05). The whitelist above
        // applies too; a credential scoped to measurements admits only those,
        // so one issued for the image just built admits no other.
        if let Some(c) = &credential {
            if !enrolment_credential::in_scope(c, &verified.mrenclave) {
                return Err(self
                    .refuse_credential(Some(tenant_id), &node_id, Some(c.id), Refusal::Scope, request_id)
                    .await);
            }
        }

        // Step 3b: no certificate under a retired policy (2026-10-05), first
        // enrolment and renewal alike, after the whitelist and before the
        // re-issue branch for the reason Step 3 gives.
        let existing_enclave = self.enclave_store.find_by_node(tenant_id, &node_id).await?;
        self.refuse_under_retired_policy(
            tenant_id,
            &node_id,
            existing_enclave.as_ref().map(|e| e.enclave_id),
            &verified.mrenclave,
        )
        .await?;

        // Step 4: Reissue for an already-enrolled node.
        if let Some(existing) = existing_enclave {
            // A renewal over mTLS renews the certificate's own enclave and no
            // other (2026-10-05): `renew` held the certificate's enclave to
            // this node, and a race since (a revocation, a re-enrolment) is
            // refused here rather than re-issued under another enclave.
            if renewal_of.is_some_and(|id| id != existing.enclave_id) {
                return Err(EnrollmentError::RenewalNotThisEnclave);
            }
            // A node that is already enrolled is re-issued a certificate on a
            // verified attestation.
            //
            // SECURITY: reaching this line means the request carried a fresh
            // attestation quote bound to a server nonce, that the quote
            // verified, and that its measurement is on this tenant's
            // whitelist - and, since 2026-10-05, either the tenant's
            // credential proved over that quote's binding, or the
            // certificate being renewed presented over mTLS, or (the
            // transition, until the cutover, for a tenant that does not yet
            // require a credential) neither. Until that day a copy of a
            // whitelisted image naming this node's hostname was re-issued
            // this enclave's certificate and replaced its encryption key on
            // a header alone (audit of 2026-10-03).
            //
            // The whitelist sentence was written here while the whitelist
            // check sat 120 lines below, so it was false from the day it was
            // written until 2026-09-19. It is true now because the check was
            // moved above, not because anything here changed. Left in place
            // with this note rather than quietly corrected: a comment
            // asserting a check that runs elsewhere is exactly how this was
            // missed, and the next reader should know the assertion is
            // load-bearing.
            //
            // Until 2026-09-15 this was allowed only when the certificate was
            // within CERT_RENEWAL_WINDOW_SECS of expiry, or the enclave was
            // Stale - described in a comment here as "heartbeat lost but not
            // yet revoked". No code has ever set Stale on a lost heartbeat:
            // the only writer of that status is a FAILED re-attestation, and
            // a heartbeat updates `updated_at`, which nothing reads. So an
            // agent that restarted got 409 AlreadyEnrolled until T-2h of a
            // 24-hour certificate - locked out of its own identity for up to
            // 22 hours, with no way to recover but to wait.
            //
            // The certificate this supersedes is revoked `superseded` once
            // the agent has PRESENTED the new one, by `supersession`'s sweep,
            // and not here (2026-10-05). From 2026-09-24 it was revoked here,
            // right after the replacement was recorded - observed on
            // the reference host on 2026-10-01 (`24df51f`), one new row per renewal
            // and the previous certificate revoked - and a response lost on
            // the way left the agent with only a revoked certificate: 401s,
            // identity cleared, a disk-bound node powered off (audit of
            // 2026-10-03). Until 2026-09-24 nothing revoked it at all.
            //
            // `policies.cert_ttl_secs` now reaches all four places a
            // certificate's lifetime is written: the certificate's own
            // `notAfter`, `agent_certificates.not_after`,
            // `enclaves.cert_expires_at` and the `cert_ttl` the agent schedules
            // its renewal from. Until 2026-09-24 it reached the last two and
            // `issue_agent_cert` signed `default_cert_ttl` whatever the policy
            // said.
            let cert_near_expiry = existing.cert_expires_at
                < Utc::now() + chrono::Duration::seconds(i64::from(CERT_RENEWAL_WINDOW_SECS));
            let is_stale = existing.status == EnclaveStatus::Stale;

            tracing::info!(
                request_id = %request_id,
                enclave_id = %existing.enclave_id,
                cert_near_expiry,
                is_stale,
                issued_via = via.as_str(),
                "Re-enrollment on a verified attestation - reissuing the agent certificate"
            );
            // The governing policy's TTL when it has one, the deployment's
            // otherwise - decided BEFORE signing, because the certificate
            // carries it. See `cert_ttl_for`.
            let cert_ttl = self
                .cert_ttl_for(tenant_id, existing.enclave_id, true, &verified.mrenclave)
                .await?;

            // The audit entry, BEFORE anything is signed (mandatory since
            // 2026-09-28): no certificate is issued, recorded or returned
            // unless this entry is stored. It describes the request, not the
            // outcome, because the outcome does not exist yet - the serial
            // and the TTL the certificate will actually carry (pki floors it)
            // are known only after the action. Until that day the entry was
            // written last and carried `superseded_revoked`; the superseded
            // certificates are now revoked once the new one is presented,
            // under their own `cert.revoked` entry (`supersession`).
            // `requested_ttl_secs` is the TTL asked of pki, before its floor.
            // `issued_via` and the credential since 2026-10-05.
            self.record_legacy_admission(tenant_id, &node_id, via).await?;
            let credential_label = credential.as_ref().map_or_else(|| "none".to_owned(), |c| c.id.to_string());
            self.audit_client
                .require(AuditEntry {
                    tenant_id,
                    actor: ActorType::Agent,
                    actor_id: node_id.clone(),
                    action: reissue_audit_action(cert_near_expiry, is_stale),
                    enclave_id: Some(existing.enclave_id),
                    details_plaintext: format!(
                        "cert_reissue: stale={is_stale} near_expiry={cert_near_expiry} \
                         requested_ttl_secs={cert_ttl} issued_via={} credential={credential_label}",
                        via.as_str()
                    )
                    .into_bytes(),
                })
                .await
                .map_err(|_| audit_unavailable())?;
            let enrolment_credential_id = self
                .consume_credential(credential.as_ref(), tenant_id, &node_id, request_id)
                .await?;

            // Sign the new CSR for that TTL, under the tenant's live CA: a
            // renewal after a CA rotation is the new CA's (2026-10-06), and
            // the chain it carries is that CA's.
            let issued = self
                .pki
                .issue_agent_cert(tenant_id, existing.enclave_id, &req.csr, cert_ttl)
                .await
                .map_err(|e| EnrollmentError::CertSigningFailed(Box::new(e)))?;
            // What the certificate says, not a second clock reading.
            let new_cert_expires_at = issued.not_after;

            // ONE OF THE TWO PLACES A CERTIFICATE IS RECORDED. The other is at
            // the end of step 5. If you are changing one of them, change both:
            // a certificate issued on a path that does not record it is
            // unrevocable, unpublishable, and - because api-gw admits an agent
            // only when its serial is on file - unusable.
            //
            // `?`, not a warning: see `record_agent_certificate` on the trait.
            // The certificate is already signed at this point, and handing it
            // over unrecorded would be worse than making the agent retry.
            //
            // The window recorded is the one read back out of the signed
            // certificate (`IssuedCertificate::not_before`/`not_after`), so
            // this table describes the certificate and not a recomputation.
            self.enclave_store
                .record_agent_certificate(&AgentCertificateRecord {
                    serial: issued.serial.clone(),
                    enclave_id: existing.enclave_id,
                    tenant_id,
                    region: self.region.clone(),
                    subject_dn: crate::pki::agent_subject_dn(tenant_id, existing.enclave_id),
                    not_before: issued.not_before,
                    not_after: issued.not_after,
                    issued_via: via,
                    enrolment_credential_id,
                    issuer_ca_id: issued.issuer_ca_id,
                })
                .await?;

            // The enclave row moves to the new certificate - its expiry and
            // the encryption key it was issued with - only once the
            // certificate is on file (2026-10-05, audit of 2026-10-03). It
            // moved first until then: a recording that failed left the row
            // naming an expiry no certificate carried and a key the agent,
            // told the enrolment failed, would replace on its next attempt;
            // releases in between were wrapped to it. In this order a failed
            // recording changes nothing, and a revocation that lands between
            // the two (`renew_cert` refuses a revoked row) leaves a recorded
            // certificate nobody received, under an enclave api-gw already
            // refuses.
            self.enclave_store
                .renew_cert(
                    existing.enclave_id,
                    new_cert_expires_at,
                    // The key this enrolment's quote committed to, not the one
                    // stored from the node's first. `binding` above is
                    // SHA256(csr ‖ encryption_pubkey) and was verified against
                    // the quote, so this arrives proven. The X-Wing key with
                    // it (binding v3), absent included: see the trait; the
                    // MLKEM1024-P384 key too (binding v4, 2026-12-02).
                    req.encryption_pubkey.as_deref(),
                    req.encryption_pubkey_xwing.as_deref(),
                    req.encryption_pubkey_mlkem1024p384.as_deref(),
                )
                .await?;

            // Nothing is revoked here: see the note at the top of this branch
            // and `supersession`. The certificate the agent authenticated
            // with stays valid until the agent presents this one, and never
            // beyond its own `notAfter`.
            return Ok(EnrollResponse {
                enclave_id: existing.enclave_id,
                tenant_id,
                // Before `der` is moved out: read from the certificate itself.
                cert_ttl: issued.ttl_secs(),
                certificate: issued.der,
                ca_cert: issued.ca_chain_pem,
            });
        }

        // A renewal whose enclave is no longer live (revoked, or deleted,
        // since `renew` read it) gets no new enclave (2026-10-05).
        if let Some(enclave_id) = renewal_of {
            return Err(EnrollmentError::EnclaveRevoked { enclave_id });
        }

        // Step 5: issue the agent certificate for a first enrolment.
        //
        // Reachable only when step 4 found no existing enclave. Both issue
        // paths are now downstream of the whitelist check in step 3.
        //
        // The enclave id is minted here rather than in step 6, because the
        // certificate carries it: the SAN is <enclave_id>.<tenant_id>, and an
        // identity cannot be signed before it exists.
        let enclave_id = Uuid::now_v7();

        // The TTL before the audit entry, so a signed tenant whose policies
        // cannot be read is refused with nothing recorded as completed. A
        // signed tenant's policy applies from this first certificate
        // (2026-10-05); an unsigned tenant's enclave has no policy yet, and
        // gets the deployment default.
        let cert_ttl = self
            .cert_ttl_for(tenant_id, enclave_id, false, &verified.mrenclave)
            .await?;

        // Step 5a: the audit entry, BEFORE the certificate is signed
        // (mandatory since 2026-09-28). Until that day it was step 7, written
        // after the enclave was persisted, under a 5 s timeout whose expiry
        // was a warning: an enrolment could complete with no entry at all.
        // Now nothing is signed, persisted or returned unless it is stored.
        // `EnrollmentCompleted` is written before the completion it names;
        // if a later step fails, the entry describes an enrolment that did
        // not finish, which is the accepted side (see `audit_client`). The
        // enclave id is known - minted just above - and the serial is not.
        // Its details name how it was admitted since 2026-10-05.
        self.record_legacy_admission(tenant_id, &node_id, via).await?;
        let credential_label = credential.as_ref().map_or_else(|| "none".to_owned(), |c| c.id.to_string());
        self.audit_client
            .require(AuditEntry {
                tenant_id,
                actor: ActorType::Agent,
                actor_id: node_id.clone(),
                action: AuditAction::EnrollmentCompleted,
                enclave_id: Some(enclave_id),
                details_plaintext: format!("issued_via={} credential={credential_label}", via.as_str())
                    .into_bytes(),
            })
            .await
            .map_err(|_| audit_unavailable())?;
        let enrolment_credential_id = self
            .consume_credential(credential.as_ref(), tenant_id, &node_id, request_id)
            .await?;

        let issued = self
            .pki
            .issue_agent_cert(tenant_id, enclave_id, &req.csr, cert_ttl)
            .await
            .map_err(|e| EnrollmentError::CertSigningFailed(Box::new(e)))?;

        // Step 6: persist. Both instants are the certificate's own.
        let enrolled_at = issued.not_before;
        let cert_expires_at = issued.not_after;

        let record = EnclaveRecord {
            enclave_id,
            tenant_id,
            node_id,
            tee_type: req.tee_type,
            status: EnclaveStatus::Enrolled,
            enrolled_at,
            cert_expires_at,
            mrenclave: verified.mrenclave.clone(),
            mrsigner: verified.mrsigner.clone(),
            // Stored only after the quote proved the agent committed to it:
            // `binding` above is SHA256(csr ‖ encryption_pubkey), so a key
            // altered in transit makes the quote stop matching.
            encryption_pubkey: req.encryption_pubkey.clone(),
            // Bound with it by the binding v3 (2026-10-24).
            encryption_pubkey_xwing: req.encryption_pubkey_xwing.clone(),
            encryption_pubkey_mlkem1024p384: req.encryption_pubkey_mlkem1024p384.clone(),
        };

        self.enclave_store.insert(&record).await?;

        // THE SECOND OF THE TWO PLACES A CERTIFICATE IS RECORDED. The other is
        // in step 4. See the note there.
        //
        // After `insert`, and not before: `agent_certificates.enclave_id` is a
        // foreign key onto `enclaves(id)`, and the enclave row does not exist
        // until the line above. The certificate was signed earlier because the
        // enclave id has to exist to be put in the subject - which is why these
        // two steps are in this order and cannot simply be swapped.
        self.enclave_store
            .record_agent_certificate(&AgentCertificateRecord {
                serial: issued.serial.clone(),
                enclave_id,
                tenant_id,
                region: self.region.clone(),
                subject_dn: crate::pki::agent_subject_dn(tenant_id, enclave_id),
                not_before: issued.not_before,
                not_after: issued.not_after,
                issued_via: via,
                enrolment_credential_id,
                issuer_ca_id: issued.issuer_ca_id,
            })
            .await?;

        tracing::info!(
            request_id = %request_id,
            enclave_id = %enclave_id,
            tenant_id = %tenant_id,
            "Enclave enrolled and persisted"
        );

        // Step 7 (the audit entry) is step 5a since 2026-09-28: it precedes
        // the signature.

        // Step 8: Return the enrollment response.
        Ok(EnrollResponse {
            enclave_id,
            tenant_id,
            // Before `der` is moved out: read from the certificate itself.
            cert_ttl: issued.ttl_secs(),
            certificate: issued.der,
            // The chain of the CA that signed it, taken with the signature.
            ca_cert: issued.ca_chain_pem,
        })
    }
}

/// What [`EnrollmentService::admit_and_issue`] decides on: the tenant, the
/// node and the verified quote, and how the request was authorised.
struct Admission {
    request_id: Uuid,
    tenant_id: Uuid,
    node_id: String,
    verified: VerifiedQuote,
    /// The tenant's credential, judged and not yet consumed.
    credential: Option<StoredCredential>,
    via: IssuedVia,
    /// The enclave a renewal over mTLS renews; `None` for an enrolment.
    renewal_of: Option<Uuid>,
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    // Shared with main.rs's HTTP tests: see src/testutil.rs. The
    // env guard there also serialises every test that mutates
    // process environment, which these do.
    use crate::mrenclave_registry::InMemoryMrenclaveRegistry;
    use crate::testutil::{
        fresh_enrolment_nonce, make_bootstrap_token, test_nonce_secret, EnvGuard, TEST_NONCE_SECRET,
    };
    use occam_shared::kms_client::MockKmsClient;

    /// A reboot is not a renewal: only an expiring certificate or a stale
    /// enclave is recorded as `cert.renewed`.
    #[test]
    fn a_reenrolment_far_from_expiry_is_a_reissue_not_a_renewal() {
        assert_eq!(reissue_audit_action(false, false), AuditAction::CertReissued);
        assert_eq!(reissue_audit_action(true, false), AuditAction::CertRenewed);
        assert_eq!(reissue_audit_action(false, true), AuditAction::CertRenewed);
    }

    /// The stored node id, held to vectors written outside this crate
    /// (K8S-8, 2026-10-16): `tools/testdata/enclave-node-id-vectors.py`
    /// computes `N_<hostname>_<32 hex>` with `hashlib` from the rule
    /// documented on [`derive_node_id`], and the SDK's revocation controller
    /// (`occam.k8s_controller.agent_node_id`) reads the hostname back out of
    /// the same file to find a revoked enclave's Kubernetes node. Every other
    /// test here computes its expectation with `derive_node_id` itself, so
    /// only this one sees the format move.
    #[test]
    fn derive_node_id_is_the_fixtures() {
        const FIXTURE: &str = include_str!("../../shared/tests/fixtures/enclave_node_id.json");
        fn field<'a>(v: &'a serde_json::Value, k: &str) -> &'a str {
            v[k].as_str().unwrap_or_else(|| panic!("{k} missing in {v}"))
        }
        fn measurement(v: &serde_json::Value, k: &str) -> Measurement {
            Measurement::from_bytes(&hex::decode(field(v, k)).expect("hex")).expect("32 or 48 bytes")
        }
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).expect("the fixture is JSON");
        let vectors = fixture["accepted"].as_array().expect("an `accepted` array");
        assert!(vectors.len() >= 5, "the fixture holds {} vectors", vectors.len());
        for v in vectors {
            let tee: TeeType =
                serde_json::from_value(serde_json::Value::String(field(v, "tee_type").to_owned()))
                    .expect("a known TEE type");
            assert_eq!(
                derive_node_id(
                    field(v, "hostname"),
                    tee,
                    &measurement(v, "measurement_hex"),
                    &measurement(v, "mrsigner_hex"),
                ),
                field(v, "node_id"),
                "vector {}",
                field(v, "name")
            );
        }
    }

    /// Helper: builds a fully-wired enrollment service with mock components,
    /// its cutover judged on 2026-11-01 (DATEFIX): every test written for
    /// the transition is held before the cutover by a date, never by the day
    /// the suite runs.
    #[allow(clippy::type_complexity)]
    fn make_service() -> (
        EnrollmentService<
            MockKmsClient,
            MockQuoteVerifier,
            InMemoryMrenclaveRegistry,
            InMemoryEnclaveStore,
            InMemoryTenantStore,
            InMemoryDefaultPolicyCreator,
        >,
        Arc<InMemoryMrenclaveRegistry>,
        Arc<InMemoryEnclaveStore>,
        Arc<InMemoryTenantStore>,
    ) {
        let (svc, registry, store, tenant_store) = make_wall_clock_service();
        (
            svc.with_cutover_clock(crate::testutil::before_the_cutover_unix),
            registry,
            store,
            tenant_store,
        )
    }

    /// The production service exactly as `new` builds it: its cutover judged
    /// on the wall clock.
    #[allow(clippy::type_complexity)]
    fn make_wall_clock_service() -> (
        EnrollmentService<
            MockKmsClient,
            MockQuoteVerifier,
            InMemoryMrenclaveRegistry,
            InMemoryEnclaveStore,
            InMemoryTenantStore,
            InMemoryDefaultPolicyCreator,
        >,
        Arc<InMemoryMrenclaveRegistry>,
        Arc<InMemoryEnclaveStore>,
        Arc<InMemoryTenantStore>,
    ) {
        let kms = Arc::new(MockKmsClient::new());
        let pki = Arc::new(PkiManager::new(
            Arc::clone(&kms),
            Arc::new(crate::pki::InMemoryCaStore::new()),
            "eu-west-1".to_owned(),
            86400,
        ));
        let verifier = Arc::new(MockQuoteVerifier::new());
        let mrenclave_registry = Arc::new(InMemoryMrenclaveRegistry::new());
        let enclave_store = Arc::new(InMemoryEnclaveStore::new());
        let tenant_store = Arc::new(InMemoryTenantStore::new());
        let policy_creator = Arc::new(InMemoryDefaultPolicyCreator::new());

        let svc = EnrollmentService::new(
            pki,
            kms,
            verifier,
            Arc::clone(&mrenclave_registry),
            Arc::clone(&enclave_store),
            Arc::clone(&tenant_store),
            policy_creator,
            "GRA".to_owned(),
            AuditClient::accept_all(),
            test_nonce_secret(),
        );

        (svc, mrenclave_registry, enclave_store, tenant_store)
    }

    /// Helper: creates a tenant in the store and returns its id.
    async fn create_tenant(store: &InMemoryTenantStore) -> Uuid {
        let id = Uuid::new_v4();
        store
            .create(&TenantRecord {
                id,
                name: format!("test-{id}"),
                region: "GRA".to_owned(),
            })
            .await
            .unwrap();
        // A tenant of the transition, as every test before 2026-10-05 had:
        // a test that wants the requirement turns it on.
        store.existed_before_credentials(id).await;
        id
    }

    /// A genuine PKCS#10 certification request.
    ///
    /// These tests used to pass `b"mock-csr"` - the ASCII string - and assert
    /// that enrolment succeeded. They could only do that because nothing
    /// parsed the field: the control plane handed it to `sign_cert`, which
    /// hashed whatever it was given. Now that the request is parsed and its
    /// proof of possession verified, the fixture has to be a real one, and
    /// these tests assert something they could not assert before.
    fn test_csr() -> Vec<u8> {
        let kp =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("P-256 keypair");
        let params = rcgen::CertificateParams::new(vec!["node-under-test".to_string()])
            .expect("certificate params");
        params
            .serialize_request(&kp)
            .expect("PKCS#10 request")
            .der()
            .to_vec()
    }

    /// Helper: builds a valid enrollment request with a 32-byte quote that
    /// doubles as the expected MRENCLAVE (due to the mock verifier).
    fn make_request() -> (EnrollRequest, Measurement) {
        let mut bytes = [0u8; 32];
        bytes[0] = 0xDE;
        bytes[1] = 0xAD;
        let mrenclave = Measurement::from_bytes(&bytes).unwrap();

        let req = EnrollRequest {
            quote: bytes.to_vec(),
            tenant_id: None,
            node_id: "node-42".to_owned(),
            tee_type: TeeType::SevSnp,
            csr: test_csr(),
            encryption_pubkey: None,
            encryption_pubkey_xwing: None,
            encryption_pubkey_mlkem1024p384: None,
            bootstrap_token: None,
            enrolment_nonce: Some(fresh_enrolment_nonce()),
            enrolment_authorization: None,
            enrolment_recovery: None,
        };

        (req, mrenclave)
    }

    /// `req` with a nonce issued now: what an agent sends on each attempt,
    /// since 2026-09-29 - a nonce is spent by the first enrolment whose
    /// quote verifies, so a test enrolling twice asks twice.
    fn fresh(req: &EnrollRequest) -> EnrollRequest {
        EnrollRequest {
            enrolment_nonce: Some(fresh_enrolment_nonce()),
            ..req.clone()
        }
    }

    #[tokio::test]
    async fn test_successful_enrollment_with_explicit_tenant() {
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();

        // Whitelist the MRENCLAVE.
        registry.add(tenant_id, mrenclave.clone()).await.unwrap();

        let resp = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();

        assert!(!resp.certificate.is_empty(), "resp.certificate is empty");
        assert!(!resp.ca_cert.is_empty(), "resp.ca_cert is empty");
        assert_eq!(resp.cert_ttl, 86400);
        assert_eq!(resp.tenant_id, tenant_id);

        // Verify persistence.
        let record = store.find_by_id(resp.enclave_id).await.unwrap().unwrap();
        assert_eq!(record.tenant_id, tenant_id);
        // node_id is derived server-side from attested measurements.
        let mrsigner =
            Measurement::from_bytes(&occam_shared::crypto::sha256(mrenclave.as_bytes())).unwrap();
        let expected_node_id = derive_node_id("node-42", TeeType::SevSnp, &mrenclave, &mrsigner);
        assert_eq!(record.node_id, expected_node_id);
        assert!(record.node_id.starts_with("N_node-42_"));
        assert_eq!(record.status, EnclaveStatus::Enrolled);
    }

    /// A retired policy refuses the enrolment, whitelisted measurement or
    /// not, before any certificate is signed or any enclave written; and a
    /// node enrolled before the retirement is refused its renewal too
    /// (2026-10-05).
    #[tokio::test]
    async fn an_enrolment_under_a_retired_policy_is_refused() {
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave.clone()).await.unwrap();

        let enrolled = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        let reason = occam_shared::policy_retirement::refusal("prod", Some(Utc::now()));
        registry.set_retired_policy_refusal(reason).await;

        let err = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap_err();
        assert!(matches!(err, EnrollmentError::PolicyRetired { .. }), "got {err:?}");
        assert_eq!(response_code(&err), OccamErrorCode::PolicyRetired);
        assert_eq!(
            store.certificates().await.len(),
            1,
            "the renewal under a retired policy signed nothing"
        );
        assert!(store.find_by_id(enrolled.enclave_id).await.unwrap().is_some());

        registry.set_retired_policy_refusal(None).await;
        assert!(svc.enroll(Some(tenant_id), &fresh(&req)).await.is_ok());
    }

    /// C5: auto-provisioning is rejected when the env flag is unset.
    #[tokio::test]
    async fn test_auto_provisioning_disabled_by_default() {
        // Takes the guard even though it only needs the flag *absent*:
        // clearing it without the lock is precisely what raced with
        // test_auto_provisioning_does_not_whitelist_mrenclave.
        let _guard = EnvGuard::unset(&[ENV_ALLOW_AUTO_PROVISION]);

        let (svc, _registry, _store, _tenant_store) = make_service();
        let (req, _mrenclave) = make_request();

        let err = svc.enroll(None, &fresh(&req)).await.unwrap_err();
        assert!(matches!(err, EnrollmentError::SelfAttestationFailed { .. }));
    }

    /// C5: auto-provisioning requires a valid bootstrap_token.
    #[tokio::test]
    async fn test_auto_provisioning_requires_bootstrap_token() {
        let key = [0xAB_u8; 32];
        let _guard = EnvGuard::set(&[
            (ENV_ALLOW_AUTO_PROVISION, "true"),
            (ENV_BOOTSTRAP_HMAC_KEY, &hex::encode(key)),
        ]);

        let (svc, _registry, _store, _tenant_store) = make_service();
        let (req, _mrenclave) = make_request();

        // Missing bootstrap_token => reject.
        let err = svc.enroll(None, &fresh(&req)).await.unwrap_err();
        assert!(matches!(err, EnrollmentError::SelfAttestationFailed { .. }));
    }

    /// C5: auto-provisioning rejects a forged bootstrap_token.
    #[tokio::test]
    async fn test_auto_provisioning_rejects_forged_token() {
        let key = [0xAB_u8; 32];
        let _guard = EnvGuard::set(&[
            (ENV_ALLOW_AUTO_PROVISION, "true"),
            (ENV_BOOTSTRAP_HMAC_KEY, &hex::encode(key)),
        ]);

        let (svc, _registry, _store, _tenant_store) = make_service();
        let (mut req, _mrenclave) = make_request();
        // Sign with a DIFFERENT key.
        let attacker_key = [0xFF_u8; 32];
        req.bootstrap_token = Some(make_bootstrap_token(&attacker_key));

        let err = svc.enroll(None, &fresh(&req)).await.unwrap_err();
        assert!(matches!(err, EnrollmentError::SelfAttestationFailed { .. }));
    }

    /// C5: even with a valid bootstrap_token, auto-provisioned tenants start
    /// with an empty whitelist and the agent's first enrollment is rejected
    /// with `MrenclaveNotWhitelisted`. The MRENCLAVE is **never** auto-added.
    #[tokio::test]
    async fn test_auto_provisioning_does_not_whitelist_mrenclave() {
        let key = [0xAB_u8; 32];
        let _guard = EnvGuard::set(&[
            (ENV_ALLOW_AUTO_PROVISION, "true"),
            (ENV_BOOTSTRAP_HMAC_KEY, &hex::encode(key)),
        ]);

        let (svc, registry, _store, tenant_store) = make_service();
        let (mut req, mrenclave) = make_request();
        req.bootstrap_token = Some(make_bootstrap_token(&key));

        let err = svc.enroll(None, &fresh(&req)).await.unwrap_err();
        assert!(
            matches!(err, EnrollmentError::MrenclaveNotWhitelisted { .. }),
            "got {err:?}"
        );

        // The tenant SHOULD have been created (KMS keys provisioned), but the
        // MRENCLAVE MUST NOT have been added to its whitelist.
        let mrsigner =
            Measurement::from_bytes(&occam_shared::crypto::sha256(mrenclave.as_bytes())).unwrap();
        let expected_node_id = derive_node_id("node-42", TeeType::SevSnp, &mrenclave, &mrsigner);
        let tenant_name = format!("auto-{expected_node_id}");
        let tenant = tenant_store
            .find_by_name(&tenant_name)
            .await
            .unwrap()
            .expect("tenant should exist");
        assert!(
            !registry.is_whitelisted(tenant.id, &mrenclave).await,
            "MRENCLAVE must NOT be auto-whitelisted"
        );
    }

    // ── bootstrap token: exp and single use (2026-09-28) ────────────────

    const NOW: i64 = 1_800_000_000;

    #[test]
    fn a_bootstrap_token_with_exp_and_jti_verifies_and_yields_both() {
        let key = [0x11_u8; 32];
        let token = crate::testutil::sign_bootstrap_payload(
            &key,
            br#"{"exp":1800000060,"jti":"tok-1"}"#,
        );
        assert_eq!(
            verify_bootstrap_token(&token, &key, NOW),
            Ok(BootstrapClaims {
                exp: 1_800_000_060,
                jti: "tok-1".to_owned()
            })
        );
    }

    /// `exp` is enforced: refused at the instant itself and after it.
    #[test]
    fn an_expired_bootstrap_token_is_refused() {
        let key = [0x11_u8; 32];
        let token = crate::testutil::sign_bootstrap_payload(
            &key,
            br#"{"exp":1800000000,"jti":"tok-1"}"#,
        );
        assert_eq!(
            verify_bootstrap_token(&token, &key, NOW),
            Err(BootstrapTokenError::Expired)
        );
        assert_eq!(
            verify_bootstrap_token(&token, &key, NOW + 1),
            Err(BootstrapTokenError::Expired)
        );
        assert!(verify_bootstrap_token(&token, &key, NOW - 1).is_ok());
    }

    /// The transition rule: the payload every token carried before
    /// 2026-09-28 - an `exp`, no `jti` - is refused, however far its `exp`.
    #[test]
    fn a_token_without_a_jti_is_refused() {
        let key = [0x11_u8; 32];
        for payload in [
            br#"{"exp":99999999999}"#.as_slice(),
            br#"{"exp":99999999999,"jti":""}"#.as_slice(),
            br#"{"exp":99999999999,"jti":42}"#.as_slice(),
        ] {
            let token = crate::testutil::sign_bootstrap_payload(&key, payload);
            assert_eq!(
                verify_bootstrap_token(&token, &key, NOW),
                Err(BootstrapTokenError::MissingJti),
                "{}",
                String::from_utf8_lossy(payload)
            );
        }
        let long = format!(r#"{{"exp":99999999999,"jti":"{}"}}"#, "j".repeat(BOOTSTRAP_JTI_MAX_LEN + 1));
        let token = crate::testutil::sign_bootstrap_payload(&key, long.as_bytes());
        assert_eq!(
            verify_bootstrap_token(&token, &key, NOW),
            Err(BootstrapTokenError::MissingJti)
        );
        let longest = format!(r#"{{"exp":99999999999,"jti":"{}"}}"#, "j".repeat(BOOTSTRAP_JTI_MAX_LEN));
        let token = crate::testutil::sign_bootstrap_payload(&key, longest.as_bytes());
        assert!(verify_bootstrap_token(&token, &key, NOW).is_ok());
    }

    #[test]
    fn a_token_without_an_exp_is_refused() {
        let key = [0x11_u8; 32];
        for payload in [
            br#"{"jti":"tok-1"}"#.as_slice(),
            br#"{"exp":"99999999999","jti":"tok-1"}"#.as_slice(),
            b"not json at all".as_slice(),
        ] {
            let token = crate::testutil::sign_bootstrap_payload(&key, payload);
            assert_eq!(
                verify_bootstrap_token(&token, &key, NOW),
                Err(BootstrapTokenError::MissingExp),
                "{}",
                String::from_utf8_lossy(payload)
            );
        }
    }

    /// Nothing in the payload is believed before the signature: a forged
    /// token with a perfect payload is `Invalid`, not anything more specific.
    #[test]
    fn a_forged_or_malformed_token_is_invalid() {
        let key = [0x11_u8; 32];
        let forged = crate::testutil::sign_bootstrap_payload(
            &[0x22_u8; 32],
            br#"{"exp":1800000060,"jti":"tok-1"}"#,
        );
        assert_eq!(
            verify_bootstrap_token(&forged, &key, NOW),
            Err(BootstrapTokenError::Invalid)
        );
        for malformed in ["", ".", "abc", "abc.", ".00", "!!!.00"] {
            assert_eq!(
                verify_bootstrap_token(malformed, &key, NOW),
                Err(BootstrapTokenError::Invalid),
                "{malformed:?}"
            );
        }
    }

    /// Single use: the same token presented twice opens one attempt. The first
    /// is refused by the (empty) whitelist of the tenant it creates, the
    /// second as already used; a fresh token reaches the whitelist again.
    #[tokio::test]
    async fn a_bootstrap_token_opens_one_enrolment_attempt() {
        let key = [0xAB_u8; 32];
        let _guard = EnvGuard::set(&[
            (ENV_ALLOW_AUTO_PROVISION, "true"),
            (ENV_BOOTSTRAP_HMAC_KEY, &hex::encode(key)),
        ]);

        let (svc, _registry, _store, _tenant_store) = make_service();
        let (mut req, _mrenclave) = make_request();
        req.bootstrap_token = Some(make_bootstrap_token(&key));

        let first = svc.enroll(None, &fresh(&req)).await.unwrap_err();
        assert!(
            matches!(first, EnrollmentError::MrenclaveNotWhitelisted { .. }),
            "got {first:?}"
        );

        let replay = svc.enroll(None, &fresh(&req)).await.unwrap_err();
        assert!(
            matches!(
                &replay,
                EnrollmentError::SelfAttestationFailed { reason } if reason == "bootstrap token already used"
            ),
            "a spent token must be refused, got {replay:?}"
        );

        req.bootstrap_token = Some(make_bootstrap_token(&key));
        let new_token = svc.enroll(None, &fresh(&req)).await.unwrap_err();
        assert!(
            matches!(new_token, EnrollmentError::MrenclaveNotWhitelisted { .. }),
            "a fresh token must reach the whitelist again, got {new_token:?}"
        );
    }

    // ── sticky revocation per node (2026-09-28) ─────────────────────────

    #[test]
    fn a_node_with_an_outstanding_revocation_is_refused() {
        let revoked = Uuid::from_u128(7);
        assert_eq!(
            node_standing(Some(revoked)),
            NodeStanding::Refused {
                revoked_enclave: revoked
            }
        );
        assert_eq!(node_standing(None), NodeStanding::Admitted);
    }

    /// A revoked node does not come back as a new enclave on its next
    /// enrolment; once reinstated, it does - under a new enclave id, the
    /// revoked one staying revoked.
    ///
    /// To watch it fail: make `node_standing` answer `Admitted` for
    /// `Some(_)`, and the second enrolment succeeds.
    #[tokio::test]
    async fn a_revoked_node_is_refused_until_it_is_reinstated() {
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave.clone()).await.unwrap();

        let first = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        let node_id = store
            .find_by_id(first.enclave_id)
            .await
            .unwrap()
            .expect("enrolled")
            .node_id;
        store.revoke(first.enclave_id).await;

        let refused = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap_err();
        assert!(
            matches!(refused, EnrollmentError::EnclaveRevoked { enclave_id } if enclave_id == first.enclave_id),
            "a revoked node must be refused, naming the revoked enclave; got {refused:?}"
        );
        assert_eq!(refused.error_code(), OccamErrorCode::EnclaveRevoked);
        assert!(
            store.find_by_node(tenant_id, &node_id).await.unwrap().is_none(),
            "the refusal must not have enrolled anything"
        );

        store.reinstate_node(tenant_id, &node_id).await;
        let second = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        assert_ne!(second.enclave_id, first.enclave_id, "a reinstated node enrols anew");
        assert_eq!(
            store.find_by_id(first.enclave_id).await.unwrap().unwrap().status,
            EnclaveStatus::Revoked,
            "reinstating the node does not un-revoke the enclave"
        );
    }

    /// The refusal is audited like any other: unrecorded, the answer is
    /// `AuditUnavailable` - still a refusal.
    #[tokio::test]
    async fn a_revoked_node_whose_refusal_cannot_be_audited_is_still_refused() {
        let (mut svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave.clone()).await.unwrap();
        let first = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        store.revoke(first.enclave_id).await;

        svc.audit_client = AuditClient::refuse_all();
        let err = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap_err();
        assert!(is_audit_unavailable(&err), "got {err:?}");
        assert_eq!(store.certificates().await.len(), 1, "nothing issued");
    }

    /// The superseded reason is the enum's own spelling, which the schema's
    /// CHECK admits (`occam_shared::types` holds the CHECK to the enum).
    #[test]
    fn a_superseded_certificate_is_revoked_as_superseded() {
        assert_eq!(
            SUPERSEDED_REVOKE_REASON,
            occam_shared::RevocationReason::Superseded.to_string()
        );
    }

    #[tokio::test]
    async fn test_empty_quote_fails() {
        let (svc, registry, _store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let mrenclave = Measurement::from_bytes(&[0u8; 32]).unwrap();
        registry.add(tenant_id, mrenclave.clone()).await.unwrap();

        let req = EnrollRequest {
            quote: vec![],
            tenant_id: None,
            node_id: "node-1".to_owned(),
            tee_type: TeeType::Tdx,
            csr: test_csr(),
            encryption_pubkey: None,
            encryption_pubkey_xwing: None,
            encryption_pubkey_mlkem1024p384: None,
            bootstrap_token: None,
            enrolment_nonce: Some(fresh_enrolment_nonce()),
            enrolment_authorization: None,
            enrolment_recovery: None,
        };

        let err = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap_err();
        assert!(matches!(err, EnrollmentError::SelfAttestationFailed { .. }));
    }

    #[tokio::test]
    async fn test_mrenclave_not_whitelisted() {
        let (svc, _registry, _store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, _mrenclave) = make_request();
        // Do NOT add mrenclave to registry.

        let err = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap_err();
        assert!(matches!(
            err,
            EnrollmentError::MrenclaveNotWhitelisted { .. }
        ));
    }

    /// The cutover, end to end through the enrolment flow: a 48-byte SEV-SNP
    /// measurement is refused by a whitelist holding only its first 32 bytes
    /// (what every SEV-SNP row held before 2026-09-28), and admitted once the
    /// whole value is registered.
    #[tokio::test]
    async fn a_48_byte_measurement_needs_a_48_byte_whitelist_entry() {
        let (svc, registry, _store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let mut full = [0x42_u8; 48];
        full[32..].fill(0x9E);
        let (mut req, _) = make_request();
        req.quote = full.to_vec();

        registry
            .add(tenant_id, Measurement::from_bytes(&full[..32]).unwrap())
            .await
            .unwrap();
        let err = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap_err();
        assert!(
            matches!(err, EnrollmentError::MrenclaveNotWhitelisted { .. }),
            "a 32-byte prefix admitted a 48-byte measurement: {err:?}"
        );

        registry
            .add(tenant_id, Measurement::from_bytes(&full).unwrap())
            .await
            .unwrap();
        svc.enroll(Some(tenant_id), &fresh(&req))
            .await
            .expect("the whole 48-byte value on the whitelist admits it");
    }

    /// An agent that restarts gets its identity back, not a 409.
    ///
    /// This test asserted the opposite until 2026-09-15, and the behaviour it
    /// asserted was the bug: the agent holds its key in memory and never on
    /// disk, deliberately, so a restart always arrives with a fresh CSR under
    /// the same attestation-derived node_id. Re-issue was allowed only within
    /// two hours of expiry or when the enclave was Stale - a status nothing
    /// sets on a lost heartbeat - so a restarted agent was refused for up to
    /// 22 hours of a 24-hour certificate.
    ///
    /// Reaching the re-issue means a fresh nonce-bound quote verified against
    /// this tenant's whitelist. Refusing then protects nothing.
    #[tokio::test]
    async fn a_restarted_agent_is_reissued_a_certificate() {
        let (svc, registry, _store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();

        registry.add(tenant_id, mrenclave.clone()).await.unwrap();

        let first = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();

        // The agent restarts: same node, same measurement, new keypair.
        let second = svc
            .enroll(Some(tenant_id), &fresh(&req))
            .await
            .expect("a restart must not be refused as a duplicate");

        assert_eq!(
            second.enclave_id, first.enclave_id,
            "identity is bound to the attested node, so the enclave is the same one"
        );
        assert_eq!(second.tenant_id, first.tenant_id);
        assert!(
            !second.certificate.is_empty(),
            "the restart must come back with a usable certificate"
        );
    }

    /// The serial of the certificate an enrolment returns.
    ///
    /// Parsed from the DER rather than taken from anything this service said,
    /// so the assertions below compare the database against the artefact and
    /// not against themselves - which is the mistake CLAUDE.md records as
    /// "a test shared a constant with the code it was testing".
    fn serial_of(cert_der: &[u8]) -> Vec<u8> {
        use x509_cert::der::Decode as _;
        x509_cert::Certificate::from_der(cert_der)
            .expect("an enrolment returns a parseable certificate")
            .tbs_certificate()
            .serial_number()
            .as_bytes()
            .to_vec()
    }

    /// **Both** issue paths record the certificate they hand out.
    ///
    /// This is the test the whole change turns on. `enroll` has two places that
    /// sign a leaf - step 4, the re-issue for a node already in `enclaves`, and
    /// step 5, the first enrolment - and wiring one and not the other is this
    /// repository's characteristic defect, the one the enrolment-quote binding
    /// and the MRENCLAVE whitelist each arrived as. A certificate issued on an
    /// unrecorded path cannot be revoked, cannot be published, and cannot even
    /// authenticate, since api-gw admits an agent only when its serial is on
    /// file - and none of that is visible from reading either path alone.
    ///
    /// Delete the `record_agent_certificate` call from step 5 and the first
    /// assertion fails; delete it from step 4 and the second does. Deleting
    /// both fails the first. There is no way to satisfy this test with one of
    /// the two wired.
    #[tokio::test]
    async fn both_issue_paths_record_the_certificate() {
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave.clone()).await.unwrap();

        // ── step 5: the first enrolment ──────────────────────────────────
        let first = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        let recorded = store.certificates().await;
        assert_eq!(
            recorded.len(),
            1,
            "the first-enrolment path issued a certificate and recorded {} of them",
            recorded.len()
        );
        assert_eq!(
            recorded[0].serial,
            serial_of(&first.certificate),
            "the recorded serial is not the one in the certificate the agent got"
        );
        assert_eq!(recorded[0].enclave_id, first.enclave_id);
        assert_eq!(recorded[0].tenant_id, tenant_id);
        assert_eq!(
            recorded[0].subject_dn,
            crate::pki::agent_subject_dn(tenant_id, first.enclave_id)
        );
        assert!(
            recorded[0].not_after > recorded[0].not_before,
            "a certificate that expires before it starts is not a certificate"
        );

        // ── step 4: the same node restarts and is re-issued ──────────────
        let second = svc
            .enroll(Some(tenant_id), &fresh(&req))
            .await
            .expect("a restart is re-issued");
        assert_eq!(second.enclave_id, first.enclave_id);

        let recorded = store.certificates().await;
        assert_eq!(
            recorded.len(),
            2,
            "the re-issue path issued a certificate and recorded {} in total",
            recorded.len()
        );
        assert_eq!(
            recorded[1].serial,
            serial_of(&second.certificate),
            "the re-issue recorded a serial that is not in the certificate it returned"
        );
        assert_eq!(
            recorded[1].enclave_id, first.enclave_id,
            "a re-issue belongs to the enclave that already exists"
        );

        // The point of recording at all: the two certificates are now
        // distinguishable. Keyed on enclave_id - which is what
        // `revocation_list` is keyed on - they would not be.
        assert_ne!(
            recorded[0].serial, recorded[1].serial,
            "a superseded certificate and its replacement must be tellable apart"
        );
    }

    /// A store that records nothing, so the failure can be forced.
    ///
    /// Everything but `record_agent_certificate` is the real in-memory double;
    /// only the recording fails. Written as a wrapper rather than a second
    /// full double so that the enrolment under test is the same enrolment the
    /// other tests exercise, with exactly one thing changed.
    #[derive(Debug)]
    struct CertRecordingFails {
        /// The real double, doing the rest of the work.
        inner: InMemoryEnclaveStore,
        /// Whether recording fails. On from the start, unless a test turns
        /// it on later - after a first enrolment, to make a re-issue fail.
        failing: std::sync::atomic::AtomicBool,
    }

    impl Default for CertRecordingFails {
        fn default() -> Self {
            Self {
                inner: InMemoryEnclaveStore::default(),
                failing: std::sync::atomic::AtomicBool::new(true),
            }
        }
    }

    #[async_trait]
    impl EnclaveStore for CertRecordingFails {
        async fn insert(&self, record: &EnclaveRecord) -> Result<(), EnrollmentError> {
            self.inner.insert(record).await
        }
        async fn find_by_id(
            &self,
            enclave_id: Uuid,
        ) -> Result<Option<EnclaveRecord>, EnrollmentError> {
            self.inner.find_by_id(enclave_id).await
        }
        async fn find_by_node(
            &self,
            tenant_id: Uuid,
            node_id: &str,
        ) -> Result<Option<EnclaveRecord>, EnrollmentError> {
            self.inner.find_by_node(tenant_id, node_id).await
        }
        async fn find_by_node_id(
            &self,
            node_id: &str,
        ) -> Result<Option<EnclaveRecord>, EnrollmentError> {
            self.inner.find_by_node_id(node_id).await
        }
        async fn outstanding_node_revocation(
            &self,
            tenant_id: Uuid,
            node_id: &str,
        ) -> Result<Option<Uuid>, EnrollmentError> {
            self.inner.outstanding_node_revocation(tenant_id, node_id).await
        }
        async fn renew_cert(
            &self,
            enclave_id: Uuid,
            new_cert_expires_at: chrono::DateTime<Utc>,
            encryption_pubkey: Option<&[u8]>,
            encryption_pubkey_xwing: Option<&[u8]>,
            encryption_pubkey_mlkem1024p384: Option<&[u8]>,
        ) -> Result<(), EnrollmentError> {
            self.inner
                .renew_cert(
                    enclave_id,
                    new_cert_expires_at,
                    encryption_pubkey,
                    encryption_pubkey_xwing,
                    encryption_pubkey_mlkem1024p384,
                )
                .await
        }
        async fn policy_cert_ttl(
            &self,
            tenant_id: Uuid,
            enclave_id: Option<Uuid>,
            mrenclave: &Measurement,
        ) -> Result<Option<u32>, EnrollmentError> {
            self.inner.policy_cert_ttl(tenant_id, enclave_id, mrenclave).await
        }
        async fn record_agent_certificate(
            &self,
            record: &AgentCertificateRecord,
        ) -> Result<(), EnrollmentError> {
            if self.failing.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(EnrollmentError::DatabaseError(Box::new(
                    std::io::Error::other("agent_certificates is unwritable"),
                )));
            }
            self.inner.record_agent_certificate(record).await
        }
        async fn revoke_superseded_certificates(
            &self,
            enclave_id: Uuid,
            current_serial: &[u8],
        ) -> Result<u64, EnrollmentError> {
            self.inner
                .revoke_superseded_certificates(enclave_id, current_serial)
                .await
        }
        async fn presented_successors(
            &self,
            now: chrono::DateTime<Utc>,
            limit: i64,
        ) -> Result<Vec<crate::supersession::PresentedSuccessor>, EnrollmentError> {
            self.inner.presented_successors(now, limit).await
        }
        async fn unpresented_renewals(
            &self,
            now: chrono::DateTime<Utc>,
            grace_secs: i64,
        ) -> Result<u64, EnrollmentError> {
            self.inner.unpresented_renewals(now, grace_secs).await
        }
        async fn supersession_lease(
            &self,
        ) -> Result<Option<crate::supersession::SweepLease>, EnrollmentError> {
            self.inner.supersession_lease().await
        }
        async fn spend_enrolment_nonce(
            &self,
            nonce: &[u8; enrolment_nonce::NONCE_LEN],
            expires_at: chrono::DateTime<Utc>,
        ) -> Result<bool, EnrollmentError> {
            self.inner.spend_enrolment_nonce(nonce, expires_at).await
        }
        async fn enrolment_credential(
            &self,
            id: Uuid,
        ) -> Result<Option<StoredCredential>, EnrollmentError> {
            self.inner.enrolment_credential(id).await
        }
        async fn admit_with_credential(
            &self,
            id: Uuid,
            node_id: &str,
        ) -> Result<CredentialAdmission, EnrollmentError> {
            self.inner.admit_with_credential(id, node_id).await
        }
        async fn recovery_certificate(&self, serial: &[u8]) -> Result<Option<RecoveryCertificate>, EnrollmentError> {
            self.inner.recovery_certificate(serial).await
        }
    }

    /// A certificate that cannot be recorded is not handed out.
    ///
    /// The direction of the failure is the assertion. `enroll` could have
    /// logged the recording failure and returned the certificate anyway, which
    /// reads like resilience and is not: api-gw admits an agent only when its
    /// serial is on file, so that certificate could not authenticate, could not
    /// be revoked, and could not be published - and the agent would have no
    /// idea, because it was handed a perfectly well-formed identity. An error
    /// it retries is strictly better.
    ///
    /// Watched failing before being trusted: replacing the `?` in step 5 with
    /// `let _ = ...` makes `enroll` succeed here and this test fail on
    /// `expect_err`.
    #[tokio::test]
    async fn a_certificate_that_cannot_be_recorded_fails_the_enrolment() {
        let kms = Arc::new(MockKmsClient::new());
        let pki = Arc::new(PkiManager::new(
            Arc::clone(&kms),
            Arc::new(crate::pki::InMemoryCaStore::new()),
            "eu-west-1".to_owned(),
            86_400,
        ));
        let registry = Arc::new(InMemoryMrenclaveRegistry::new());
        let store = Arc::new(CertRecordingFails::default());
        let tenant_store = Arc::new(InMemoryTenantStore::new());
        let svc = EnrollmentService::new(
            pki,
            kms,
            Arc::new(MockQuoteVerifier::new()),
            Arc::clone(&registry),
            Arc::clone(&store),
            Arc::clone(&tenant_store),
            Arc::new(InMemoryDefaultPolicyCreator::new()),
            "GRA".to_owned(),
            AuditClient::accept_all(),
            test_nonce_secret(),
        )
        .with_cutover_clock(crate::testutil::before_the_cutover_unix);

        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave.clone()).await.unwrap();

        let err = svc
            .enroll(Some(tenant_id), &fresh(&req))
            .await
            .expect_err("a certificate that cannot be recorded must not be returned");
        assert!(
            matches!(err, EnrollmentError::DatabaseError(_)),
            "the recording failure must surface, not be swallowed: got {err:?}"
        );
    }

    /// A re-issue whose certificate cannot be recorded leaves the enclave row
    /// as it was: its expiry, and the encryption key secrets are wrapped to
    /// (2026-10-05, audit of 2026-10-03). The row moved first until then, so
    /// a failed recording left it naming a key the agent - told its
    /// enrolment failed - would replace on its next attempt.
    #[tokio::test]
    async fn a_reissue_that_cannot_be_recorded_leaves_the_enclave_as_it_was() {
        let kms = Arc::new(MockKmsClient::new());
        let pki = Arc::new(PkiManager::new(
            Arc::clone(&kms),
            Arc::new(crate::pki::InMemoryCaStore::new()),
            "eu-west-1".to_owned(),
            86_400,
        ));
        let registry = Arc::new(InMemoryMrenclaveRegistry::new());
        let store = Arc::new(CertRecordingFails::default());
        store.failing.store(false, std::sync::atomic::Ordering::SeqCst);
        let tenant_store = Arc::new(InMemoryTenantStore::new());
        let svc = EnrollmentService::new(
            pki,
            kms,
            Arc::new(MockQuoteVerifier::new()),
            Arc::clone(&registry),
            Arc::clone(&store),
            Arc::clone(&tenant_store),
            Arc::new(InMemoryDefaultPolicyCreator::new()),
            "GRA".to_owned(),
            AuditClient::accept_all(),
            test_nonce_secret(),
        )
        .with_cutover_clock(crate::testutil::before_the_cutover_unix);
        let tenant_id = create_tenant(&tenant_store).await;
        let (mut req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave).await.unwrap();

        let first_key = p256_point(0x44);
        req.encryption_pubkey = Some(first_key.clone());
        let enrolled = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        let before = store.inner.find_by_id(enrolled.enclave_id).await.unwrap().unwrap();

        store.failing.store(true, std::sync::atomic::Ordering::SeqCst);
        req.encryption_pubkey = Some(p256_point(0x55));
        svc.enroll(Some(tenant_id), &fresh(&req))
            .await
            .expect_err("a re-issue whose certificate cannot be recorded must fail");

        let after = store.inner.find_by_id(enrolled.enclave_id).await.unwrap().unwrap();
        assert_eq!(
            after.encryption_pubkey.as_ref(),
            Some(&first_key),
            "a failed re-issue replaced the key secrets are wrapped to"
        );
        assert_eq!(
            after.cert_expires_at, before.cert_expires_at,
            "a failed re-issue moved the expiry to a certificate nobody holds"
        );
    }

    /// `encryption_pubkey: []` is refused with its reason, before the quote
    /// is verified or the nonce spent - and the stored key is untouched. It
    /// replaced a valid key with an empty one until 2026-10-05.
    #[tokio::test]
    async fn an_empty_encryption_key_is_refused_and_the_stored_one_kept() {
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (mut req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave).await.unwrap();

        let key = p256_point(0x66);
        req.encryption_pubkey = Some(key.clone());
        let enrolled = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();

        req.encryption_pubkey = Some(Vec::new());
        let attempt = fresh(&req);
        let err = svc
            .enroll(Some(tenant_id), &attempt)
            .await
            .expect_err("an empty encryption key was accepted");
        assert!(
            matches!(&err, EnrollmentError::SelfAttestationFailed { reason } if reason == EMPTY_ENCRYPTION_KEY_MESSAGE),
            "got {err:?}"
        );
        assert_eq!(stored_key(&store, enrolled.enclave_id).await.as_ref(), Some(&key));

        // Refused before the nonce was spent: the same request with the key
        // omitted goes through on that nonce.
        let mut omitted = attempt;
        omitted.encryption_pubkey = None;
        svc.enroll(Some(tenant_id), &omitted)
            .await
            .expect("the refusal spent the nonce, so it came after the quote");
        assert_eq!(stored_key(&store, enrolled.enclave_id).await.as_ref(), Some(&key));
    }

    /// B300-03b (2026-10-13): an enrolment and a renewal naming AMD_MI300X
    /// are refused with `tee_type_refusal`'s sentence, before the quote is
    /// verified or the nonce spent - the mock verifier verifies any quote
    /// whatever its type - and nothing is stored. The same request as
    /// SEV_SNP then enrols on the same nonce. The two composites were
    /// refused here too until B300-13 (2026-10-14).
    #[tokio::test]
    async fn a_refused_tee_type_is_refused_before_the_quote_and_the_nonce() {
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave).await.unwrap();

        for tee in [TeeType::AmdMi300x] {
            let before = store.certificates().await.len();
            let mut attempt = fresh(&req);
            attempt.tee_type = tee;
            let err = svc
                .enroll(Some(tenant_id), &attempt)
                .await
                .expect_err("a refused TEE type enrolled");
            let want = occam_shared::tee_type_refusal::refusal(tee).expect("a refused type");
            assert!(
                matches!(&err, EnrollmentError::SelfAttestationFailed { reason } if *reason == want),
                "{tee}: got {err:?}"
            );
            assert_eq!(response_code(&err), OccamErrorCode::MalformedQuote, "{tee}");
            assert_eq!(store.certificates().await.len(), before, "{tee}: a certificate was issued");

            // Refused before the nonce was spent: the same request as
            // SEV_SNP goes through on it.
            attempt.tee_type = TeeType::SevSnp;
            let enrolled = svc
                .enroll(Some(tenant_id), &attempt)
                .await
                .unwrap_or_else(|e| panic!("{tee}: the refusal spent the nonce: {e:?}"));

            // A renewal of that enclave under the refused type: the same.
            let identity = RenewalIdentity {
                enclave_id: enrolled.enclave_id,
                tenant_id,
            };
            let mut renewal = fresh(&req);
            renewal.tee_type = tee;
            let issued = store.certificates().await.len();
            let err = svc.renew(identity, &renewal).await.expect_err("a refused TEE type renewed");
            assert!(
                matches!(&err, EnrollmentError::SelfAttestationFailed { reason } if *reason == want),
                "{tee}: got {err:?}"
            );
            assert_eq!(store.certificates().await.len(), issued, "{tee}: a renewal was issued");
        }
    }

    /// B300-13 (2026-10-14): a composite node enrols on its CPU quote. The
    /// verifier is asked for its CPU half (SEV_SNP, TDX), never for the
    /// composite, which verifier-svc refuses without GPU evidence; the
    /// enclave is stored as the composite; a renewal is the same. AMD_MI300X
    /// is still refused before the verifier is asked.
    #[tokio::test]
    async fn a_composite_enrols_on_its_cpu_quote_verified_as_its_cpu_type() {
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave).await.unwrap();

        for (composite, cpu) in
            [(TeeType::SevSnpWithNvidiaGpu, TeeType::SevSnp), (TeeType::TdxWithNvidiaGpu, TeeType::Tdx)]
        {
            let mut attempt = fresh(&req);
            attempt.tee_type = composite;
            let asked_before = svc.verifier.asked().len();
            let enrolled = svc
                .enroll(Some(tenant_id), &attempt)
                .await
                .unwrap_or_else(|e| panic!("{composite}: refused: {e:?}"));
            assert_eq!(svc.verifier.asked()[asked_before..], [cpu], "{composite}: asked as");
            let stored = store
                .find_by_id(enrolled.enclave_id)
                .await
                .expect("the store answers")
                .expect("the enclave is enrolled");
            assert_eq!(stored.tee_type, composite, "{composite}: stored as");

            let identity = RenewalIdentity { enclave_id: enrolled.enclave_id, tenant_id };
            let mut renewal = fresh(&req);
            renewal.tee_type = composite;
            let asked_before = svc.verifier.asked().len();
            svc.renew(identity, &renewal).await.unwrap_or_else(|e| panic!("{composite}: renewal refused: {e:?}"));
            assert_eq!(svc.verifier.asked()[asked_before..], [cpu], "{composite}: renewal asked as");
        }

        let mut mi300x = fresh(&req);
        mi300x.tee_type = TeeType::AmdMi300x;
        let asked_before = svc.verifier.asked().len();
        svc.enroll(Some(tenant_id), &mi300x).await.expect_err("AMD_MI300X enrolled");
        assert_eq!(svc.verifier.asked().len(), asked_before, "AMD_MI300X reached the verifier");
    }

    /// No audit entry, no first enrolment (mandatory audit, 2026-09-28).
    ///
    /// Everything else admits the node: a tenant, a whitelisted measurement,
    /// a verified quote. Only audit-svc refuses, and nothing may follow:
    /// no certificate recorded, no enclave persisted, and the answer is
    /// `AuditUnavailable` - the code main.rs maps to 503.
    #[tokio::test]
    async fn a_first_enrolment_whose_entry_cannot_be_stored_issues_nothing() {
        let (mut svc, registry, store, tenant_store) = make_service();
        svc.audit_client = AuditClient::refuse_all();
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave.clone()).await.unwrap();

        let err = svc
            .enroll(Some(tenant_id), &fresh(&req))
            .await
            .expect_err("an enrolment whose audit entry was not stored must not complete");
        assert!(is_audit_unavailable(&err), "got {err:?}");
        assert_eq!(response_code(&err), OccamErrorCode::AuditUnavailable);
        assert!(
            store.certificates().await.is_empty(),
            "a certificate was recorded for an enrolment with no audit entry"
        );
        let mrsigner =
            Measurement::from_bytes(&occam_shared::crypto::sha256(mrenclave.as_bytes())).unwrap();
        let node_id = derive_node_id("node-42", TeeType::SevSnp, &mrenclave, &mrsigner);
        assert!(
            store.find_by_node(tenant_id, &node_id).await.unwrap().is_none(),
            "an enclave was persisted for an enrolment with no audit entry"
        );
    }

    /// No audit entry, no re-issue: the node keeps its current certificate,
    /// and nothing it holds is revoked.
    #[tokio::test]
    async fn a_reissue_whose_entry_cannot_be_stored_issues_nothing() {
        let (mut svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave).await.unwrap();
        svc.enroll(Some(tenant_id), &fresh(&req))
            .await
            .expect("the first enrolment is audited and succeeds, or this proves nothing");
        assert_eq!(store.certificates().await.len(), 1);

        svc.audit_client = AuditClient::refuse_all();
        let err = svc
            .enroll(Some(tenant_id), &fresh(&req))
            .await
            .expect_err("a re-issue whose audit entry was not stored must not happen");
        assert!(is_audit_unavailable(&err), "got {err:?}");
        assert_eq!(
            store.certificates().await.len(),
            1,
            "a second certificate was recorded without its audit entry"
        );
        assert!(
            store.revoked().await.is_empty(),
            "the current certificate was revoked by a re-issue that did not happen"
        );
    }

    /// A rejection that cannot be audited is still a rejection: fail closed.
    /// The answer is `AuditUnavailable` rather than the whitelist's 403, and
    /// no certificate exists either way.
    #[tokio::test]
    async fn a_rejection_whose_entry_cannot_be_stored_is_still_refused() {
        let (mut svc, _registry, store, tenant_store) = make_service();
        svc.audit_client = AuditClient::refuse_all();
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, _mrenclave) = make_request();
        // Not whitelisted.

        let err = svc
            .enroll(Some(tenant_id), &fresh(&req))
            .await
            .expect_err("an unaudited rejection must not turn into an admission");
        assert!(is_audit_unavailable(&err), "got {err:?}");
        assert!(store.certificates().await.is_empty());
    }

    /// The marker survives the trip through `EnrollmentError::Internal`, and
    /// nothing else is mistaken for it.
    #[test]
    fn only_the_audit_marker_answers_audit_unavailable() {
        assert_eq!(response_code(&audit_unavailable()), OccamErrorCode::AuditUnavailable);
        let other = EnrollmentError::Internal(anyhow::anyhow!("KMS decrypt failed"));
        assert!(!is_audit_unavailable(&other));
        assert_eq!(response_code(&other), OccamErrorCode::KmsUnavailable);
    }

    /// Withdrawing a measurement stops the nodes already running it.
    ///
    /// Removing an entry from the whitelist is the one lever an operator has
    /// for "stop trusting this build". Until 2026-09-19 it did nothing to a
    /// fleet already enrolled: the whitelist check ran *after* the re-issue
    /// branch, so any node already in `enclaves` went on renewing forever on a
    /// measurement an admin had withdrawn.
    ///
    /// The case asserted here is deliberately the narrow one. `derive_node_id`
    /// folds the verified measurement into `node_id`, so a node whose
    /// measurement *changed* finds no existing row and always faced the check -
    /// which is every case anyone would think to write a test for. What got
    /// through was this: the measurement unchanged, the node still running it,
    /// and the operator's withdrawal ignored.
    ///
    /// Watched failing before being trusted: with the check back in its old
    /// position, `enroll` returns a certificate here and this test fails on
    /// `expect_err`.
    #[tokio::test]
    async fn a_withdrawn_measurement_stops_renewing() {
        let (svc, registry, _store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();

        registry.add(tenant_id, mrenclave.clone()).await.unwrap();
        let first = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        assert!(
            !first.certificate.is_empty(),
            "the first enrolment must succeed, or this test proves nothing"
        );

        // The admin withdraws the measurement. Nothing about the node changes.
        registry.remove(tenant_id, &mrenclave).await.unwrap();

        let err = svc
            .enroll(Some(tenant_id), &fresh(&req))
            .await
            .expect_err("a withdrawn measurement must not keep obtaining certificates");
        assert!(
            matches!(err, EnrollmentError::MrenclaveNotWhitelisted { .. }),
            "expected the whitelist to refuse the renewal, got {err:?}"
        );
    }

    /// A restart registers a new encryption key, and the control plane keeps it.
    ///
    /// The agent's encryption keypair is ephemeral and in memory only, so it is
    /// a different key after every restart - and the agent restarts on every
    /// certificate renewal by design. `renew_cert` used to update only
    /// `cert_expires_at`, so the stored key stayed the one from the node's very
    /// first enrolment and every released secret was wrapped to a key nobody
    /// held.
    ///
    /// Nothing reported it. The release endpoint returned a `wrapped` object,
    /// which looks like success from the outside; it took an enclave actually
    /// trying to decrypt one, on 2026-09-17, for anything to say otherwise -
    /// "the secret was wrapped to a different one".
    ///
    /// The test above says "new keypair" in a comment and re-sends the same
    /// request, so it could never have caught this. This one changes the key.
    #[tokio::test]
    async fn a_restart_replaces_the_stored_encryption_key() {
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (mut req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave.clone()).await.unwrap();

        let first_key = p256_point(0x11);
        req.encryption_pubkey = Some(first_key.clone());
        let enrolled = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        assert_eq!(
            stored_key(&store, enrolled.enclave_id).await.as_ref(),
            Some(&first_key),
            "the first enrolment must store the key it committed to"
        );

        // The agent restarts and generates a fresh pair, as it does every time.
        let second_key = p256_point(0x22);
        assert_ne!(first_key, second_key, "the fixture must actually differ");
        req.encryption_pubkey = Some(second_key.clone());
        let again = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        assert_eq!(
            again.enclave_id, enrolled.enclave_id,
            "a restart is the same enclave; otherwise this asserts nothing"
        );

        assert_eq!(
            stored_key(&store, again.enclave_id).await.as_ref(),
            Some(&second_key),
            "after a restart the control plane must wrap to the key this enrolment committed to, not the one from the first"
        );
    }

    /// An agent that registers no key does not lose the one it had.
    ///
    /// `None` means "not offered", not "remove it". Overwriting would break
    /// wrapped release for every agent enrolled before encryption keys existed -
    /// which is the compatibility path, not a hypothetical.
    #[tokio::test]
    async fn a_restart_without_a_key_leaves_the_stored_one_alone() {
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (mut req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave.clone()).await.unwrap();

        let key = p256_point(0x33);
        req.encryption_pubkey = Some(key.clone());
        let enrolled = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();

        req.encryption_pubkey = None;
        svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();

        assert_eq!(
            stored_key(&store, enrolled.enclave_id).await.as_ref(),
            Some(&key),
            "an enrolment offering no key must not erase the stored one"
        );
    }

    /// The uncompressed SEC1 point of a fresh P-256 key.
    ///
    /// A real point, because `enroll` runs `secret_wrap::validate_recipient_key`
    /// on it and refuses 65 bytes that are not on the curve - which is the
    /// right behaviour, and makes `vec![4u8; 65]` useless as a fixture.
    ///
    /// `p256` is a dev-dependency for this one fixture. The alternative was to
    /// slice the tail off an rcgen SPKI, which is true for P-256 and is an
    /// assumption about a header length rather than an encoding anyone states;
    /// this is the same two lines `kms_client.rs` and `secret_wrap.rs` already
    /// use to produce a point.
    /// Deterministic, from a seed, which is `secret_wrap`'s own test idiom -
    /// and avoids pulling an RNG crate in for a fixture.
    fn p256_point(seed: u8) -> Vec<u8> {
        use p256::elliptic_curve::sec1::ToSec1Point as _;
        let sk = p256::SecretKey::from_bytes(&[seed; 32].into()).expect("valid scalar");
        sk.public_key().to_sec1_point(false).as_bytes().to_vec()
    }

    /// The encryption key the store currently holds for an enclave.
    ///
    /// By `enclave_id`, not by node id: the stored `node_id` is a canonical
    /// value derived from the attested measurements and the hostname
    /// (`derive_node_id`), not the string the agent sent. Looking up
    /// `req.node_id` finds nothing, and the first version of these tests
    /// failed on that - for a reason with no bearing on what they test, which
    /// is the least useful way for a test to fail.
    async fn stored_key(
        store: &std::sync::Arc<InMemoryEnclaveStore>,
        enclave_id: Uuid,
    ) -> Option<Vec<u8>> {
        store
            .find_by_id(enclave_id)
            .await
            .expect("the store answers")
            .expect("the enclave is enrolled")
            .encryption_pubkey
    }

    /// The 409 still exists, for the case it was written for.
    ///
    /// `pg_stores` raises `AlreadyEnrolled` when the UNIQUE constraint catches
    /// two enrollments racing for the same node. That is a genuine duplicate -
    /// two writers, one row - and is unrelated to a restart.
    #[test]
    fn already_enrolled_is_still_a_distinguishable_error() {
        let enclave_id = Uuid::new_v4();
        let err = EnrollmentError::AlreadyEnrolled { enclave_id };
        assert_eq!(
            err.error_code(),
            occam_shared::types::OccamErrorCode::AlreadyEnrolled
        );
    }

    #[tokio::test]
    async fn test_different_nodes_can_enroll_same_tenant() {
        let (svc, registry, _store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (mut req, mrenclave) = make_request();

        registry.add(tenant_id, mrenclave.clone()).await.unwrap();

        req.node_id = "node-1".to_owned();
        svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();

        req.node_id = "node-2".to_owned();
        svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
    }

    #[tokio::test]
    async fn test_different_tenants_isolated() {
        let (svc, registry, _store, tenant_store) = make_service();
        let t1 = create_tenant(&tenant_store).await;
        let t2 = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();

        // Only whitelist for t1.
        registry.add(t1, mrenclave.clone()).await.unwrap();

        svc.enroll(Some(t1), &fresh(&req)).await.unwrap();

        // Same quote/mrenclave but different tenant should fail.
        let err = svc.enroll(Some(t2), &fresh(&req)).await.unwrap_err();
        assert!(matches!(
            err,
            EnrollmentError::MrenclaveNotWhitelisted { .. }
        ));
    }

    /// The validity window a returned certificate declares, in seconds since
    /// the epoch - parsed from the DER, so these tests compare the database
    /// and the response against the artefact rather than against the code.
    fn validity_of(cert_der: &[u8]) -> (i64, i64) {
        use x509_cert::der::Decode as _;
        let cert = x509_cert::Certificate::from_der(cert_der).expect("parseable certificate");
        let v = &cert.tbs_certificate().validity();
        let secs = |t: &x509_cert::time::Time| i64::try_from(t.to_unix_duration().as_secs()).unwrap();
        (secs(&v.not_before), secs(&v.not_after))
    }

    /// One sweep of `supersession`, every entry accepted.
    async fn sweep(store: &InMemoryEnclaveStore) -> u64 {
        crate::supersession::sweep_once(store, &AuditClient::accept_all(), Utc::now())
            .await
            .expect("the in-memory listing cannot fail")
            .revoked
    }

    /// A re-issue revokes nothing by itself; the certificate it supersedes is
    /// revoked once the new one has been presented, and only that one
    /// (2026-10-05).
    ///
    /// From 2026-09-24 the renewal revoked it at once, before the response
    /// reached the agent, and a lost response left the agent with only a
    /// revoked certificate.
    ///
    /// To watch it fail: drop `!presented.contains(&c.serial) ||` from the
    /// double's `presented_successors` - the stand-in for the SQL's
    /// `first_presented_at IS NOT NULL` - and the first sweep revokes the
    /// first certificate before the second was presented. (The SQL's own
    /// predicate is held by `the_listing_waits_for_a_presented_certificate`
    /// in `pg_stores`.)
    #[tokio::test]
    async fn a_superseded_certificate_is_revoked_once_its_replacement_is_presented() {
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave.clone()).await.unwrap();

        let first = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        store.present(&serial_of(&first.certificate)).await;
        assert_eq!(sweep(&store).await, 0, "a first enrolment supersedes nothing");

        let second = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        assert!(store.revoked().await.is_empty(), "the renewal itself must revoke nothing");
        assert_eq!(
            sweep(&store).await,
            0,
            "the agent has not presented the new certificate: the one it holds stays valid"
        );

        store.present(&serial_of(&second.certificate)).await;
        assert_eq!(sweep(&store).await, 1);
        assert_eq!(
            store.revoked().await,
            vec![(
                serial_of(&first.certificate),
                SUPERSEDED_REVOKE_REASON.to_owned(),
                SUPERSEDED_REVOKED_BY.to_owned()
            )],
            "once presented, the certificate it replaced is revoked"
        );
        assert_eq!(sweep(&store).await, 0, "and only once");
    }

    /// A replacement the agent never received costs it nothing: the agent
    /// renews again on the certificate it holds, and when the next one is
    /// presented both older ones go - the one it held and the one it never
    /// got.
    #[tokio::test]
    async fn a_lost_renewal_response_leaves_the_held_certificate_valid() {
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave.clone()).await.unwrap();

        let held = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        store.present(&serial_of(&held.certificate)).await;
        let lost = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        assert_eq!(sweep(&store).await, 0, "the lost one was never presented");
        let third = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        store.present(&serial_of(&third.certificate)).await;
        assert_eq!(sweep(&store).await, 2);
        let revoked: Vec<Vec<u8>> = store.revoked().await.into_iter().map(|(s, _, _)| s).collect();
        assert_eq!(revoked, vec![serial_of(&held.certificate), serial_of(&lost.certificate)]);
        assert!(!revoked.contains(&serial_of(&third.certificate)));
    }

    /// The entry precedes the revocation: refused, nothing is revoked, and
    /// the next sweep that can store it does.
    #[tokio::test]
    async fn a_supersession_whose_entry_cannot_be_stored_revokes_nothing() {
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave.clone()).await.unwrap();

        svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        let second = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        store.present(&serial_of(&second.certificate)).await;
        let refused = crate::supersession::sweep_once(&*store, &AuditClient::refuse_all(), Utc::now())
            .await
            .unwrap();
        assert_eq!(refused.revoked, 0);
        { let left = &store.revoked().await; assert!(left.is_empty(), "not empty: {left:?}"); }
        assert_eq!(sweep(&store).await, 1);
    }

    /// One replica sweeps at a time: while another holds the lease, a sweep
    /// reads nothing and revokes nothing (2026-10-05). Without it two
    /// replicas each stored a `cert.revoked` entry for one enclave and the
    /// second UPDATE revoked nothing.
    #[tokio::test]
    async fn a_sweep_without_the_lease_revokes_nothing() {
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave.clone()).await.unwrap();

        svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        let second = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        store.present(&serial_of(&second.certificate)).await;
        store.hold_lease_elsewhere();
        let outcome = crate::supersession::sweep_once(&*store, &AuditClient::accept_all(), Utc::now())
            .await
            .unwrap();
        assert!(outcome.skipped, "{outcome:?}");
        assert_eq!(outcome.revoked, 0);
        assert!(store.revoked().await.is_empty(), "the lease holder revokes, not this replica");
    }

    /// A renewed certificate never presented while its enclave attests is
    /// counted - the signature of api-gw not writing `first_presented_at`
    /// (or of the TLS-resumption regression), which otherwise leaves every
    /// superseded certificate valid without a line of log (2026-10-05).
    ///
    /// To watch it fail: make `count_unpresented` in `supersession` answer
    /// 0 without asking the store.
    #[tokio::test]
    async fn a_renewal_never_presented_while_its_enclave_attests_is_counted() {
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave.clone()).await.unwrap();

        let first = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        store.present(&serial_of(&first.certificate)).await;
        let renewed = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        let issued = store.certificates().await.last().unwrap().not_before;
        let outcome = |store: Arc<InMemoryEnclaveStore>| async move {
            crate::supersession::sweep_once(&*store, &AuditClient::accept_all(), Utc::now())
                .await
                .unwrap()
        };

        store.attested(renewed.enclave_id, issued + chrono::Duration::seconds(30)).await;
        assert_eq!(outcome(Arc::clone(&store)).await.unpresented, 0, "within the grace");

        let late = issued + chrono::Duration::seconds(crate::supersession::UNPRESENTED_GRACE_SECS + 60);
        store.attested(renewed.enclave_id, late).await;
        let seen = outcome(Arc::clone(&store)).await;
        assert_eq!(seen.unpresented, 1, "attesting long after, the renewal still unpresented");
        assert_eq!(seen.revoked, 0, "and nothing is revoked on that account");

        store.present(&serial_of(&renewed.certificate)).await;
        let after = outcome(Arc::clone(&store)).await;
        assert_eq!(after.unpresented, 0, "presented: no longer counted");
        assert_eq!(after.revoked, 1);
    }

    /// Another enclave's certificates are not touched by a supersession.
    #[tokio::test]
    async fn a_supersession_does_not_revoke_another_enclaves_certificate() {
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (mut req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave.clone()).await.unwrap();

        req.node_id = "node-a".to_owned();
        let a = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        req.node_id = "node-b".to_owned();
        let b = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        assert_ne!(a.enclave_id, b.enclave_id, "two nodes, two enclaves, or this says nothing");

        // node-b renews and presents its new certificate.
        let b2 = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        store.present(&serial_of(&b2.certificate)).await;
        sweep(&store).await;
        let revoked: Vec<Vec<u8>> = store.revoked().await.into_iter().map(|(s, _, _)| s).collect();
        assert_eq!(revoked, vec![serial_of(&b.certificate)]);
        assert!(!revoked.contains(&serial_of(&a.certificate)));
    }

    /// A policy's `cert_ttl_secs` reaches the certificate's own `notAfter`,
    /// and the four places a lifetime is written agree.
    ///
    /// The service is configured with a day; the policy asks for five hours.
    /// Until 2026-09-24 the renewed certificate said a day while
    /// `cert_expires_at` and `cert_ttl` said five hours.
    ///
    /// To watch it fail: pass `self.pki.default_cert_ttl()` instead of
    /// `cert_ttl` to `issue_agent_cert` in step 4, and the first assertion on
    /// the certificate fails with 86400 against 18000.
    #[tokio::test]
    async fn a_policy_cert_ttl_reaches_the_certificates_not_after() {
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave.clone()).await.unwrap();

        // First enrolment: no policy yet, the deployment default.
        let first = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        let (nb, na) = validity_of(&first.certificate);
        assert_eq!(na - nb, 86_400);
        assert_eq!(first.cert_ttl, 86_400);

        // A policy is attached and asks for five hours.
        let policy_ttl: u32 = 5 * 3600;
        store.set_policy_cert_ttl(Some(policy_ttl)).await;
        let renewed = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();

        let (nb, na) = validity_of(&renewed.certificate);
        assert_eq!(na - nb, i64::from(policy_ttl), "the certificate must carry the policy's TTL");
        assert_eq!(renewed.cert_ttl, policy_ttl, "the agent schedules its renewal from this");

        let record = store.find_by_id(renewed.enclave_id).await.unwrap().unwrap();
        assert_eq!(
            record.cert_expires_at.timestamp(),
            na,
            "enclaves.cert_expires_at must be the certificate's notAfter"
        );
        let recorded = store.certificates().await;
        let last = recorded.last().expect("the renewal was recorded");
        assert_eq!(last.not_before.timestamp(), nb);
        assert_eq!(last.not_after.timestamp(), na, "agent_certificates.not_after must be the certificate's");
    }

    /// A policy TTL below the minimum is signed at the minimum, in the
    /// certificate and in the response alike.
    #[tokio::test]
    async fn a_policy_cert_ttl_below_the_minimum_is_signed_at_the_minimum() {
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave.clone()).await.unwrap();
        svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();

        store.set_policy_cert_ttl(Some(60)).await;
        let renewed = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();

        let floor = occam_shared::cert_lifetime::minimum_ttl_secs();
        let (nb, na) = validity_of(&renewed.certificate);
        assert_eq!(na - nb, i64::from(floor));
        assert_eq!(renewed.cert_ttl, floor);
    }

    /// A policy that governs the enclave from its first enrolment - a signed
    /// tenant's, selected by the measurement - gives the first certificate
    /// its TTL, not only the renewals (2026-10-05). The double answers for
    /// any enclave; the signed reading itself is
    /// `pg_stores::signed_cert_ttl`'s, tested there.
    ///
    /// To watch it fail: sign the first enrolment's certificate for
    /// `self.pki.default_cert_ttl()` again, and the first assertion fails
    /// with 86400 against 18000.
    #[tokio::test]
    async fn a_governing_policy_ttl_applies_from_the_first_certificate() {
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave.clone()).await.unwrap();

        let policy_ttl: u32 = 5 * 3600;
        store.set_policy_cert_ttl(Some(policy_ttl)).await;
        let first = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        let (nb, na) = validity_of(&first.certificate);
        assert_eq!(na - nb, i64::from(policy_ttl), "the first certificate carries the policy's TTL");
        assert_eq!(first.cert_ttl, policy_ttl);
        let recorded = store.certificates().await;
        assert_eq!(recorded.last().expect("recorded").not_after.timestamp(), na);
    }

    // ── the enrolment nonce (2026-09-29) ────────────────────────────────

    /// A service whose verifier accepts exactly one `user_data` block, as a
    /// genuine quote committed to one. Everything else is `make_service`'s.
    #[allow(clippy::type_complexity)]
    fn service_bound_to(
        user_data: &[u8],
    ) -> (
        EnrollmentService<
            MockKmsClient,
            MockQuoteVerifier,
            InMemoryMrenclaveRegistry,
            InMemoryEnclaveStore,
            InMemoryTenantStore,
            InMemoryDefaultPolicyCreator,
        >,
        Arc<InMemoryMrenclaveRegistry>,
        Arc<InMemoryTenantStore>,
    ) {
        let (mut svc, registry, _store, tenant_store) = make_service();
        svc.verifier = Arc::new(MockQuoteVerifier::bound_to(user_data));
        (svc, registry, tenant_store)
    }

    fn nonce_of(req: &EnrollRequest) -> [u8; enrolment_nonce::NONCE_LEN] {
        req.enrolment_nonce
            .as_deref()
            .expect("a nonce")
            .try_into()
            .expect("32 bytes")
    }

    /// An agent older than 2026-09-29 sends no nonce, and is told so - and
    /// the refusal comes before the quote is looked at: this quote is empty,
    /// which the verifier would have refused as `SelfAttestationFailed`.
    #[tokio::test]
    async fn an_enrolment_without_a_nonce_is_refused_before_its_quote_is_verified() {
        let (svc, registry, _store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (mut req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave).await.unwrap();
        req.enrolment_nonce = None;
        req.quote = Vec::new();

        let err = svc.enroll(Some(tenant_id), &req).await.unwrap_err();
        match &err {
            EnrollmentError::NonceRefused { reason } => assert_eq!(reason, NONCE_MISSING_MESSAGE),
            other => panic!("expected NonceRefused, got {other:?}"),
        }
        assert_eq!(response_code(&err), OccamErrorCode::ValidationFailed);
    }

    /// A nonce this deployment did not issue, and one it issued too long
    /// ago, are refused - each with its own reason.
    #[tokio::test]
    async fn a_forged_or_expired_nonce_is_refused() {
        let (svc, registry, _store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (mut req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave).await.unwrap();

        let now = unix_now();
        let cases = [
            (
                enrolment_nonce::issue(b"another deployment's internal token", now).to_vec(),
                enrolment_nonce::NonceError::Forged,
            ),
            (
                enrolment_nonce::issue(TEST_NONCE_SECRET, now - enrolment_nonce::TTL_SECS - 5)
                    .to_vec(),
                enrolment_nonce::NonceError::Expired,
            ),
            (vec![0u8; 16], enrolment_nonce::NonceError::Malformed),
        ];
        for (nonce, why) in cases {
            req.enrolment_nonce = Some(nonce);
            match svc.enroll(Some(tenant_id), &req).await.unwrap_err() {
                EnrollmentError::NonceRefused { reason } => assert_eq!(reason, why.to_string()),
                other => panic!("expected NonceRefused ({why:?}), got {other:?}"),
            }
        }
    }

    /// The quote is verified against the v2 block - nonce, CSR and key - and
    /// the enrolment then proceeds. The positive control of the test below.
    #[tokio::test]
    async fn a_quote_bound_to_the_nonce_enrols() {
        let (req, mrenclave) = make_request();
        let v2 = occam_shared::enrolment_binding::enrolment_user_data_v2(
            &nonce_of(&req),
            &req.csr,
            &[],
        );
        let (svc, registry, tenant_store) = service_bound_to(&v2);
        let tenant_id = create_tenant(&tenant_store).await;
        registry.add(tenant_id, mrenclave).await.unwrap();

        let resp = svc.enroll(Some(tenant_id), &req).await.unwrap();
        assert_eq!(resp.tenant_id, tenant_id);
    }

    /// A quote an agent older than 2026-09-29 produced - bound with v1, to
    /// the CSR and key alone - is refused even when it is sent with a valid
    /// nonce: the service verifies against v2, and v1 is not v2.
    #[tokio::test]
    async fn a_quote_bound_with_v1_is_refused() {
        let (req, mrenclave) = make_request();
        let v1 = occam_shared::enrolment_binding::enrolment_user_data(&req.csr, &[]);
        let (svc, registry, tenant_store) = service_bound_to(&v1);
        let tenant_id = create_tenant(&tenant_store).await;
        registry.add(tenant_id, mrenclave).await.unwrap();

        let err = svc.enroll(Some(tenant_id), &req).await.unwrap_err();
        assert!(
            matches!(err, EnrollmentError::SelfAttestationFailed { .. }),
            "got {err:?}"
        );
    }

    /// An X-Wing public key, deterministic from a seed (2026-10-24).
    fn xwing_key(seed: u8) -> Vec<u8> {
        occam_shared::secret_wrap::XWingSecretKey::from_seed([seed; 32]).public_key()
    }

    async fn stored_xwing(
        store: &std::sync::Arc<InMemoryEnclaveStore>,
        enclave_id: Uuid,
    ) -> Option<Vec<u8>> {
        store
            .find_by_id(enclave_id)
            .await
            .expect("the store answers")
            .expect("the enclave is enrolled")
            .encryption_pubkey_xwing
    }

    /// PQ-2 (2026-10-24): with an X-Wing key the quote is verified against
    /// the binding v3 - nonce, CSR and both keys - and the X-Wing key stored
    /// beside the P-256 one.
    #[tokio::test]
    async fn a_quote_bound_with_v3_enrols_and_stores_the_x_wing_key() {
        let (mut req, mrenclave) = make_request();
        let (p, x) = (p256_point(0x71), xwing_key(0x72));
        req.encryption_pubkey = Some(p.clone());
        req.encryption_pubkey_xwing = Some(x.clone());
        let v3 = occam_shared::enrolment_binding::enrolment_user_data_for(
            &nonce_of(&req),
            &req.csr,
            &p,
            Some(&x),
            None,
        );
        assert_ne!(
            v3,
            occam_shared::enrolment_binding::enrolment_user_data_v2(&nonce_of(&req), &req.csr, &p),
            "with an X-Wing key the binding is v3"
        );
        let (svc, registry, tenant_store) = service_bound_to(&v3);
        let tenant_id = create_tenant(&tenant_store).await;
        registry.add(tenant_id, mrenclave).await.unwrap();
        svc.enroll(Some(tenant_id), &req).await.expect("a v3 quote enrols");
    }

    /// PQ-2: a quote bound with v2 (the P-256 key alone) is refused when the
    /// request also carries an X-Wing key: an X-Wing key the quote did not
    /// commit to would receive every release.
    #[tokio::test]
    async fn an_x_wing_key_the_quote_did_not_commit_to_is_refused() {
        let (mut req, mrenclave) = make_request();
        let p = p256_point(0x73);
        req.encryption_pubkey = Some(p.clone());
        let v2 = occam_shared::enrolment_binding::enrolment_user_data_v2(&nonce_of(&req), &req.csr, &p);
        req.encryption_pubkey_xwing = Some(xwing_key(0x74));
        let (svc, registry, tenant_store) = service_bound_to(&v2);
        let tenant_id = create_tenant(&tenant_store).await;
        registry.add(tenant_id, mrenclave).await.unwrap();
        let err = svc.enroll(Some(tenant_id), &req).await.unwrap_err();
        assert!(matches!(err, EnrollmentError::SelfAttestationFailed { .. }), "got {err:?}");
    }

    /// PQ-2: the X-Wing key is stored, replaced by the next enrolment's, and
    /// cleared by an enrolment that offers a P-256 key without one (that
    /// agent holds no X-Wing key any more).
    #[tokio::test]
    async fn the_x_wing_key_moves_with_the_p256_key() {
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (mut req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave).await.unwrap();

        req.encryption_pubkey = Some(p256_point(0x75));
        req.encryption_pubkey_xwing = Some(xwing_key(0x76));
        let enrolled = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        assert_eq!(stored_xwing(&store, enrolled.enclave_id).await, Some(xwing_key(0x76)));

        req.encryption_pubkey = Some(p256_point(0x77));
        req.encryption_pubkey_xwing = Some(xwing_key(0x78));
        svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        assert_eq!(stored_xwing(&store, enrolled.enclave_id).await, Some(xwing_key(0x78)));

        // No key offered at all: both left alone.
        req.encryption_pubkey = None;
        req.encryption_pubkey_xwing = None;
        svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        assert_eq!(stored_xwing(&store, enrolled.enclave_id).await, Some(xwing_key(0x78)));

        // A P-256 key without an X-Wing key: the X-Wing key is cleared.
        req.encryption_pubkey = Some(p256_point(0x79));
        svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        assert_eq!(stored_xwing(&store, enrolled.enclave_id).await, None);
        assert_eq!(stored_key(&store, enrolled.enclave_id).await, Some(p256_point(0x79)));
    }

    /// PQ-2: an empty X-Wing key, an X-Wing key without a P-256 key, and
    /// 1216 bytes that are not an X-Wing key are each refused with their
    /// own reason, and nothing is stored.
    #[tokio::test]
    async fn a_malformed_x_wing_key_is_refused_with_its_reason() {
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (mut req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave).await.unwrap();
        let cases = [
            (Some(p256_point(0x7a)), Some(Vec::new()), EMPTY_XWING_KEY_MESSAGE),
            (None, Some(xwing_key(0x7b)), XWING_KEY_ALONE_MESSAGE),
            (Some(p256_point(0x7c)), Some(vec![0xffu8; 1216]), XWING_KEY_INVALID_MESSAGE),
            (Some(p256_point(0x7d)), Some(vec![0x01u8; 100]), XWING_KEY_INVALID_MESSAGE),
        ];
        for (p, x, why) in cases {
            req.encryption_pubkey = p;
            req.encryption_pubkey_xwing = x;
            let err = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap_err();
            assert!(
                matches!(&err, EnrollmentError::SelfAttestationFailed { reason } if reason == why),
                "got {err:?}"
            );
        }
        assert_eq!(store.records.read().await.len(), 0, "a refused enrolment stored an enclave");
    }

    /// An MLKEM1024-P384 public key, deterministic from a seed (2026-12-02).
    fn mlkem_key(seed: u8) -> Vec<u8> {
        occam_shared::secret_wrap::MlKem1024P384SecretKey::from_seed([seed; 32]).public_key()
    }

    async fn stored_mlkem(
        store: &std::sync::Arc<InMemoryEnclaveStore>,
        enclave_id: Uuid,
    ) -> Option<Vec<u8>> {
        store
            .find_by_id(enclave_id)
            .await
            .expect("the store answers")
            .expect("the enclave is enrolled")
            .encryption_pubkey_mlkem1024p384
    }

    /// PQ-4-KEM (2026-12-02): with an MLKEM1024-P384 key the quote is
    /// verified against the binding v4 - nonce, CSR and every key - and a v3
    /// quote (the X-Wing key alone) is refused: an MLKEM1024-P384 key the
    /// quote did not commit to would receive every release.
    #[tokio::test]
    async fn a_quote_bound_with_v4_enrols_and_one_bound_with_v3_is_refused() {
        let (mut req, mrenclave) = make_request();
        let (p, x, k) = (p256_point(0x81), xwing_key(0x82), mlkem_key(0x83));
        req.encryption_pubkey = Some(p.clone());
        req.encryption_pubkey_xwing = Some(x.clone());
        req.encryption_pubkey_mlkem1024p384 = Some(k.clone());
        let v4 = occam_shared::enrolment_binding::enrolment_user_data_for(
            &nonce_of(&req),
            &req.csr,
            &p,
            Some(&x),
            Some(&k),
        );
        let v3 = occam_shared::enrolment_binding::enrolment_user_data_for(&nonce_of(&req), &req.csr, &p, Some(&x), None);
        assert_ne!(v4, v3, "with an MLKEM1024-P384 key the binding is v4");
        let (svc, registry, tenant_store) = service_bound_to(&v4);
        let tenant_id = create_tenant(&tenant_store).await;
        registry.add(tenant_id, mrenclave).await.unwrap();
        svc.enroll(Some(tenant_id), &req).await.expect("a v4 quote enrols");

        let (mut req, mrenclave) = make_request();
        req.encryption_pubkey = Some(p.clone());
        req.encryption_pubkey_xwing = Some(x.clone());
        let v3 = occam_shared::enrolment_binding::enrolment_user_data_for(&nonce_of(&req), &req.csr, &p, Some(&x), None);
        req.encryption_pubkey_mlkem1024p384 = Some(k);
        let (svc, registry, tenant_store) = service_bound_to(&v3);
        let tenant_id = create_tenant(&tenant_store).await;
        registry.add(tenant_id, mrenclave).await.unwrap();
        let err = svc.enroll(Some(tenant_id), &req).await.unwrap_err();
        assert!(matches!(err, EnrollmentError::SelfAttestationFailed { .. }), "got {err:?}");
    }

    /// PQ-4-KEM: the MLKEM1024-P384 key is stored, replaced, kept when no key
    /// is offered, and cleared by an enrolment that offers a P-256 key
    /// without one, as the X-Wing key is.
    #[tokio::test]
    async fn the_mlkem1024_p384_key_moves_with_the_p256_key() {
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (mut req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave).await.unwrap();

        req.encryption_pubkey = Some(p256_point(0x84));
        req.encryption_pubkey_xwing = Some(xwing_key(0x85));
        req.encryption_pubkey_mlkem1024p384 = Some(mlkem_key(0x86));
        let enrolled = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        assert_eq!(stored_mlkem(&store, enrolled.enclave_id).await, Some(mlkem_key(0x86)));

        req.encryption_pubkey = Some(p256_point(0x87));
        req.encryption_pubkey_mlkem1024p384 = Some(mlkem_key(0x88));
        svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        assert_eq!(stored_mlkem(&store, enrolled.enclave_id).await, Some(mlkem_key(0x88)));

        req.encryption_pubkey = None;
        req.encryption_pubkey_xwing = None;
        req.encryption_pubkey_mlkem1024p384 = None;
        svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        assert_eq!(stored_mlkem(&store, enrolled.enclave_id).await, Some(mlkem_key(0x88)));

        req.encryption_pubkey = Some(p256_point(0x89));
        svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap();
        assert_eq!(stored_mlkem(&store, enrolled.enclave_id).await, None);
    }

    /// PQ-4-KEM: an empty MLKEM1024-P384 key, one without a P-256 key, and
    /// 1665 bytes that are not such a key (an X-Wing key among them) are each
    /// refused with their own reason, and nothing is stored.
    #[tokio::test]
    async fn a_malformed_mlkem1024_p384_key_is_refused_with_its_reason() {
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (mut req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave).await.unwrap();
        let cases = [
            (Some(p256_point(0x8a)), Some(Vec::new()), EMPTY_MLKEM1024P384_KEY_MESSAGE),
            (None, Some(mlkem_key(0x8b)), MLKEM1024P384_KEY_ALONE_MESSAGE),
            (Some(p256_point(0x8c)), Some(vec![0xffu8; 1665]), MLKEM1024P384_KEY_INVALID_MESSAGE),
            (Some(p256_point(0x8d)), Some(xwing_key(0x8e)), MLKEM1024P384_KEY_INVALID_MESSAGE),
        ];
        for (p, k, why) in cases {
            req.encryption_pubkey = p;
            req.encryption_pubkey_mlkem1024p384 = k;
            let err = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap_err();
            assert!(
                matches!(&err, EnrollmentError::SelfAttestationFailed { reason } if reason == why),
                "got {err:?}"
            );
        }
        assert_eq!(store.records.read().await.len(), 0, "a refused enrolment stored an enclave");
    }

    /// One nonce, one enrolment: the same request presented again - a
    /// replay - is refused as spent, with the code `/v1/attest` answers.
    #[tokio::test]
    async fn the_same_nonce_twice_is_refused_the_second_time() {
        let (svc, registry, _store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave).await.unwrap();

        svc.enroll(Some(tenant_id), &req).await.unwrap();
        let err = svc.enroll(Some(tenant_id), &req).await.unwrap_err();
        assert!(matches!(err, EnrollmentError::NonceReplayed), "got {err:?}");
        assert_eq!(response_code(&err), OccamErrorCode::CertExpiredOrRevoked);
    }

    /// M-4 (audit of 2026-10-28): the nonce is spent before the verifier is
    /// asked, so a quote that fails costs its nonce and one nonce buys one
    /// verification. Until that day a failed quote left it unspent, and a
    /// forged report could be presented on it for its 300 s, each time a
    /// call to verifier-svc (and from there to AMD KDS).
    #[tokio::test]
    async fn m4_a_quote_that_fails_spends_its_nonce() {
        let (svc, registry, _store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave).await.unwrap();

        let broken = EnrollRequest {
            quote: Vec::new(),
            ..req.clone()
        };
        let err = svc.enroll(Some(tenant_id), &broken).await.unwrap_err();
        assert!(matches!(err, EnrollmentError::SelfAttestationFailed { .. }), "got {err:?}");

        let err = svc.enroll(Some(tenant_id), &req).await.unwrap_err();
        assert!(matches!(err, EnrollmentError::NonceReplayed), "the failed quote left its nonce unspent: {err:?}");
        assert_eq!(svc.verifier.asked().len(), 1, "the spent nonce reached the verifier again");
        svc.enroll(Some(tenant_id), &fresh(&req)).await.expect("a new nonce enrols");
    }

    /// The route's answer: 32 bytes, five minutes, and a nonce the same
    /// service accepts.
    #[test]
    fn an_issued_nonce_is_thirty_two_bytes_for_five_minutes() {
        let (svc, _registry, _store, _tenant_store) = make_service();
        let issued = svc.issue_enrolment_nonce();
        assert_eq!(issued.nonce.len(), enrolment_nonce::NONCE_LEN);
        assert_eq!(issued.expires_in, 300);
        assert_eq!(
            enrolment_nonce::check(TEST_NONCE_SECRET, &issued.nonce, unix_now()),
            Ok(())
        );
    }

    // ── Enrolment credentials (2026-10-05) ───────────────────────────────

    /// A credential of `tenant`, its key drawn from `seed`, as the service
    /// stores it - and the guest's half, the string's parse.
    fn credential(
        tenant: Uuid,
        seed: u8,
        max_nodes: Option<u32>,
        scope: Vec<Measurement>,
    ) -> (enrolment_credential::Credential, StoredCredential) {
        let id = Uuid::new_v4();
        let text = format!(
            "occam-ec1.{id}.{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([seed; 32])
        );
        let c = enrolment_credential::Credential::parse(&text).expect("a credential string");
        let stored = StoredCredential {
            id,
            tenant_id: tenant,
            public_key: c.public_key(),
            expires_at: Utc::now().timestamp() + 3_600,
            max_nodes,
            measurements: scope,
            tenant_signature: None,
            revoked: false,
        };
        (c, stored)
    }

    /// `req` with a fresh nonce and `c`'s proof of possession over the
    /// binding v2 that nonce gives - what the agent sends.
    fn authorised(req: &EnrollRequest, c: &enrolment_credential::Credential) -> EnrollRequest {
        authorised_on_its_nonce(&fresh(req), c)
    }

    /// `req` with `c`'s proof of possession over the binding v2 its own
    /// nonce gives, the nonce kept.
    fn authorised_on_its_nonce(req: &EnrollRequest, c: &enrolment_credential::Credential) -> EnrollRequest {
        let mut r = req.clone();
        let nonce: [u8; 32] = r
            .enrolment_nonce
            .clone()
            .expect("a nonce")
            .try_into()
            .expect("32 bytes");
        let binding = occam_shared::enrolment_binding::enrolment_binding_v2(
            &nonce,
            &r.csr,
            r.encryption_pubkey.as_deref().unwrap_or_default(),
        );
        r.enrolment_authorization = Some(occam_shared::types::EnrolmentAuthorization {
            credential_id: c.id(),
            signature: c.authorize(&binding),
        });
        r
    }

    fn cause_of(err: &EnrollmentError) -> &'static str {
        match err {
            EnrollmentError::CredentialRefused { cause } => cause,
            other => panic!("not a credential refusal: {other:?}"),
        }
    }

    /// The tenant is the credential's: no header, no body field, and the
    /// certificate records how it was obtained and under which credential.
    #[tokio::test]
    async fn a_credential_enrols_into_its_own_tenant_without_a_header() {
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        tenant_store.require_credential(tenant_id).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave.clone()).await.unwrap();
        let (c, stored) = credential(tenant_id, 3, Some(1), vec![mrenclave]);
        store.add_credential(stored).await;

        let resp = svc.enroll(None, &authorised(&req, &c)).await.expect("enrolled");
        assert_eq!(resp.tenant_id, tenant_id);
        let certs = store.certificates().await;
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0].issued_via, IssuedVia::Credential);
        assert_eq!(certs[0].enrolment_credential_id, Some(c.id()));
        assert_eq!(store.credential_nodes(c.id()).await.len(), 1);
    }

    /// F-ENRCSR (2026-10-23): a CSR that is not PKCS#10, and a genuine one
    /// whose self-signature was altered by one byte, are refused 400
    /// `OCCAM_ERR_001` with `csr_refusal`'s reason, at enrolment (with a
    /// credential) and at renewal. Refused before any audit entry
    /// (audit-svc refusing, the answer is still the CSR's, never 503 016),
    /// with no certificate issued and no node counted on the credential,
    /// and before the nonce is spent: the same request with a good CSR,
    /// on the same nonce, then goes through. Until that day the PKI's
    /// refusal came after all three, answered 503 `OCCAM_ERR_012`.
    #[tokio::test]
    async fn a_refused_csr_is_400_before_the_nonce_the_audit_and_the_credential() {
        let (mut svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave.clone()).await.unwrap();
        let (c, stored) = credential(tenant_id, 21, Some(1), vec![mrenclave]);
        store.add_credential(stored).await;

        let mut bad_signature = req.csr.clone();
        let last = bad_signature.len() - 1;
        bad_signature[last] ^= 0x01;
        let refused = [("not PKCS#10", vec![0xFF_u8; 64]), ("a bad signature", bad_signature)];
        let mut enclave_id = None;
        for (what, csr) in &refused {
            let certificates = store.certificates().await.len();
            let counted = store.credential_nodes(c.id()).await.len();
            let mut attempt = fresh(&req);
            attempt.csr.clone_from(csr);
            let attempt = authorised_on_its_nonce(&attempt, &c);
            svc.audit_client = AuditClient::refuse_all();
            let err = svc
                .enroll(None, &attempt)
                .await
                .expect_err("an enrolment with a refused CSR was admitted");
            let want = csr_refusal(csr).expect("a refused CSR");
            assert!(want.starts_with(CSR_REFUSED_PREFIX), "{what}: {want}");
            assert!(
                matches!(&err, EnrollmentError::SelfAttestationFailed { reason } if *reason == want),
                "{what}: got {err:?}"
            );
            assert_eq!(response_code(&err), OccamErrorCode::MalformedQuote, "{what}");
            assert_eq!(store.certificates().await.len(), certificates, "{what}: a certificate was issued");
            assert_eq!(
                store.credential_nodes(c.id()).await.len(),
                counted,
                "{what}: the node was counted on the credential"
            );

            // The nonce was not spent: the same request with a good CSR
            // enrols on it.
            svc.audit_client = AuditClient::accept_all();
            let mut good = attempt.clone();
            good.csr.clone_from(&req.csr);
            let good = authorised_on_its_nonce(&good, &c);
            let enrolled = svc
                .enroll(None, &good)
                .await
                .unwrap_or_else(|e| panic!("{what}: the refusal spent the nonce: {e:?}"));
            enclave_id = Some(enrolled.enclave_id);
        }
        let enclave_id = enclave_id.expect("enrolled");

        for (what, csr) in &refused {
            let identity = RenewalIdentity { enclave_id, tenant_id };
            let certificates = store.certificates().await.len();
            let mut renewal = fresh(&req);
            renewal.csr.clone_from(csr);
            svc.audit_client = AuditClient::refuse_all();
            let err = svc
                .renew(identity, &renewal)
                .await
                .expect_err("a renewal with a refused CSR was admitted");
            let want = csr_refusal(csr).expect("a refused CSR");
            assert!(
                matches!(&err, EnrollmentError::SelfAttestationFailed { reason } if *reason == want),
                "{what}: renewal got {err:?}"
            );
            assert_eq!(response_code(&err), OccamErrorCode::MalformedQuote, "{what}");
            assert_eq!(store.certificates().await.len(), certificates, "{what}: a renewal was issued");

            svc.audit_client = AuditClient::accept_all();
            let mut good = renewal.clone();
            good.csr.clone_from(&req.csr);
            let identity = RenewalIdentity { enclave_id, tenant_id };
            svc.renew(identity, &good)
                .await
                .unwrap_or_else(|e| panic!("{what}: the renewal's refusal spent the nonce: {e:?}"));
        }
    }

    /// `csr_refusal` is `x509::parse_csr`'s answer: a genuine request
    /// passes, each refusal names the CSR and the cause.
    #[test]
    fn the_csr_refusal_names_the_csr_and_its_cause() {
        assert_eq!(csr_refusal(&test_csr()), None);
        let garbage = csr_refusal(&[0xFF; 64]).expect("garbage refused");
        assert_eq!(
            garbage,
            "CSR refused: certificate request is not valid PKCS#10: send a PKCS#10 request over a P-256 key, signed with that key"
        );
        let mut csr = test_csr();
        let last = csr.len() - 1;
        csr[last] ^= 0x01;
        let signature = csr_refusal(&csr).expect("a bad signature refused");
        assert!(signature.starts_with(CSR_REFUSED_PREFIX), "{signature}");
        assert!(csr_refusal(&[]).is_some(), "an empty CSR passed");
    }

    /// A tenant that requires a credential refuses an enrolment without one,
    /// before anything is signed: the attack of the audit - a public image
    /// naming the tenant in a header - is refused.
    #[tokio::test]
    async fn an_enrolment_without_a_credential_into_a_tenant_that_requires_one_is_refused() {
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        tenant_store.require_credential(tenant_id).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave).await.unwrap();

        let err = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap_err();
        assert_eq!(cause_of(&err), "credential_required");
        assert_eq!(response_code(&err), OccamErrorCode::EnrolmentCredentialRefused);
        assert!(store.certificates().await.is_empty(), "a certificate was signed");
    }

    /// A known node is not re-issued its certificate, nor its encryption key
    /// replaced, by a request without the credential once the tenant
    /// requires one: the takeover by a copied node id, closed.
    #[tokio::test]
    async fn a_known_node_is_not_taken_over_without_the_credential() {
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (mut req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave.clone()).await.unwrap();
        let (c, stored) = credential(tenant_id, 4, None, vec![]);
        store.add_credential(stored).await;
        req.encryption_pubkey = Some(p256_point(1));
        let first = svc.enroll(None, &authorised(&req, &c)).await.expect("enrolled");
        tenant_store.require_credential(tenant_id).await;

        let mut copy = fresh(&req);
        copy.encryption_pubkey = Some(p256_point(2));
        let err = svc.enroll(Some(tenant_id), &copy).await.unwrap_err();
        assert_eq!(cause_of(&err), "credential_required");
        assert_eq!(store.certificates().await.len(), 1, "the enclave's certificate was re-issued");
        let kept = store.find_by_id(first.enclave_id).await.unwrap().unwrap();
        assert_eq!(kept.encryption_pubkey, Some(p256_point(1)), "the encryption key was replaced");
    }

    /// Unknown, revoked, expired: refused, nothing signed, nothing counted.
    #[tokio::test]
    async fn an_unknown_revoked_or_expired_credential_is_refused() {
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave).await.unwrap();

        let (unknown, _) = credential(tenant_id, 5, None, vec![]);
        let err = svc.enroll(None, &authorised(&req, &unknown)).await.unwrap_err();
        assert_eq!(cause_of(&err), "credential_unknown");

        let (revoked, stored) = credential(tenant_id, 6, None, vec![]);
        store.add_credential(stored).await;
        store.revoke_credential(revoked.id()).await;
        let err = svc.enroll(None, &authorised(&req, &revoked)).await.unwrap_err();
        assert_eq!(cause_of(&err), "revoked");

        let (expired, mut stored) = credential(tenant_id, 8, None, vec![]);
        stored.expires_at = Utc::now().timestamp() - 1;
        store.add_credential(stored).await;
        let err = svc.enroll(None, &authorised(&req, &expired)).await.unwrap_err();
        assert_eq!(cause_of(&err), "expired");
        assert!(store.certificates().await.is_empty());
    }

    /// A proof of possession made over another nonce is refused: it cannot
    /// be lifted onto this quote.
    #[tokio::test]
    async fn a_possession_over_another_nonce_is_refused() {
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave).await.unwrap();
        let (c, stored) = credential(tenant_id, 9, None, vec![]);
        store.add_credential(stored).await;

        let mut lifted = authorised(&req, &c);
        lifted.enrolment_nonce = Some(fresh_enrolment_nonce());
        let err = svc.enroll(None, &lifted).await.unwrap_err();
        assert_eq!(cause_of(&err), "possession");
        assert!(store.certificates().await.is_empty());
    }

    /// For a tenant that signs, a credential admits only with the tenant's
    /// signature, re-verified at enrolment: the row with its bound lifted (an
    /// UPDATE the operator could run) admits nothing.
    #[tokio::test]
    async fn a_signed_tenants_credential_changed_after_signing_is_refused() {
        use p256::ecdsa::signature::Signer as _;
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let tenant_key = p256::ecdsa::SigningKey::from_slice(&[7; 32]).expect("a scalar");
        let sec1 = tenant_key.verifying_key().to_sec1_point(false).as_bytes().to_vec();
        tenant_store.set_signing_key(tenant_id, sec1).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave).await.unwrap();

        let (c, mut stored) = credential(tenant_id, 10, Some(1), vec![]);
        let input = enrolment_credential::tenant_signing_input(
            tenant_id,
            stored.id,
            &stored.public_key,
            stored.expires_at,
            stored.max_nodes,
            &stored.measurements,
        )
        .expect("input");
        let sig: p256::ecdsa::Signature = tenant_key.sign(&input);
        stored.tenant_signature = Some(sig.to_der().as_bytes().to_vec());
        let mut lifted = stored.clone();
        lifted.max_nodes = None;
        store.add_credential(lifted).await;
        let err = svc.enroll(None, &authorised(&req, &c)).await.unwrap_err();
        assert_eq!(cause_of(&err), "signature");

        let (c2, mut unsigned) = credential(tenant_id, 11, None, vec![]);
        unsigned.tenant_signature = None;
        store.add_credential(unsigned).await;
        let err = svc.enroll(None, &authorised(&req, &c2)).await.unwrap_err();
        assert_eq!(cause_of(&err), "signature", "an unsigned row admitted for a tenant that signs");

        let (c3, mut signed) = credential(tenant_id, 12, None, vec![]);
        let input = enrolment_credential::tenant_signing_input(
            tenant_id, signed.id, &signed.public_key, signed.expires_at, None, &[],
        )
        .expect("input");
        let sig: p256::ecdsa::Signature = tenant_key.sign(&input);
        signed.tenant_signature = Some(sig.to_der().as_bytes().to_vec());
        store.add_credential(signed).await;
        svc.enroll(None, &authorised(&req, &c3)).await.expect("the signed row admits");
    }

    /// A credential scoped to measurements admits only those.
    #[tokio::test]
    async fn a_measurement_outside_the_credentials_scope_is_refused() {
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave).await.unwrap();
        let other = Measurement::from_bytes(&[0x42; 48]).unwrap();
        let (c, stored) = credential(tenant_id, 13, None, vec![other]);
        store.add_credential(stored).await;

        let err = svc.enroll(None, &authorised(&req, &c)).await.unwrap_err();
        assert_eq!(cause_of(&err), "scope");
        assert!(store.certificates().await.is_empty());
        assert!(store.credential_nodes(c.id()).await.is_empty(), "a refused node was counted");
    }

    /// `max_nodes: 1` admits one node, and that node again at every reboot
    /// (the disk-bound node's unattended boots); a second node is refused.
    #[tokio::test]
    async fn max_nodes_admits_one_node_and_its_reboots() {
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave).await.unwrap();
        let (c, stored) = credential(tenant_id, 14, Some(1), vec![]);
        store.add_credential(stored).await;

        let first = svc.enroll(None, &authorised(&req, &c)).await.expect("first boot");
        let reboot = svc.enroll(None, &authorised(&req, &c)).await.expect("a reboot");
        assert_eq!(first.enclave_id, reboot.enclave_id);
        assert_eq!(store.credential_nodes(c.id()).await.len(), 1, "a reboot counted twice");

        let mut other = req.clone();
        other.node_id = "node-43".to_owned();
        let err = svc.enroll(None, &authorised(&other, &c)).await.unwrap_err();
        assert_eq!(cause_of(&err), "max_nodes");
        assert_eq!(store.certificates().await.len(), 2, "the second node was signed a certificate");
    }

    /// A request naming another tenant than its credential's is a
    /// configuration error (400), and nothing is issued.
    #[tokio::test]
    async fn a_header_naming_another_tenant_than_the_credential_is_refused() {
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let other_tenant = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave).await.unwrap();
        let (c, stored) = credential(tenant_id, 15, None, vec![]);
        store.add_credential(stored).await;

        let err = svc.enroll(Some(other_tenant), &authorised(&req, &c)).await.unwrap_err();
        assert!(matches!(err, EnrollmentError::CredentialTenantMismatch), "got {err:?}");
        assert_eq!(response_code(&err), OccamErrorCode::ValidationFailed);
        assert!(store.certificates().await.is_empty());
        svc.enroll(Some(tenant_id), &authorised(&req, &c)).await.expect("the same tenant is fine");
    }

    /// A renewal over mTLS needs no credential - the certificate is the
    /// authentication - and is recorded as such; a renewal whose quote is
    /// another node's is refused.
    #[tokio::test]
    async fn a_renewal_over_mtls_needs_no_credential_and_only_renews_its_enclave() {
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        tenant_store.require_credential(tenant_id).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave).await.unwrap();
        let (c, stored) = credential(tenant_id, 16, Some(1), vec![]);
        store.add_credential(stored).await;
        let first = svc.enroll(None, &authorised(&req, &c)).await.expect("enrolled");
        let identity = RenewalIdentity {
            enclave_id: first.enclave_id,
            tenant_id,
        };

        let renewed = svc.renew(identity, &fresh(&req)).await.expect("renewed without a credential");
        assert_eq!(renewed.enclave_id, first.enclave_id);
        let certs = store.certificates().await;
        assert_eq!(certs.last().map(|c| c.issued_via), Some(IssuedVia::RenewalMtls));

        let mut other = fresh(&req);
        other.node_id = "node-43".to_owned();
        let err = svc.renew(identity, &other).await.unwrap_err();
        assert!(matches!(err, EnrollmentError::RenewalNotThisEnclave), "got {err:?}");
        let wrong_tenant = RenewalIdentity {
            enclave_id: first.enclave_id,
            tenant_id: Uuid::new_v4(),
        };
        let err = svc.renew(wrong_tenant, &fresh(&req)).await.unwrap_err();
        assert!(matches!(err, EnrollmentError::RenewalNotThisEnclave), "got {err:?}");
        assert_eq!(store.certificates().await.len(), 2);
    }

    /// From the cutover the header is not read: an enrolment naming a tenant
    /// only by `X-Tenant-Id` is not admitted into it.
    #[tokio::test]
    async fn after_the_cutover_a_header_admits_into_no_tenant() {
        let _guard = EnvGuard::unset(&[ENV_ALLOW_AUTO_PROVISION]);
        let (svc, registry, store, tenant_store) = make_service();
        let svc = svc.with_enrolment_cutover(0);
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave).await.unwrap();

        assert!(svc.enroll(Some(tenant_id), &fresh(&req)).await.is_err());
        assert!(store.certificates().await.is_empty(), "the header admitted after the cutover");
    }

    /// The service `new` builds judges the cutover on the wall clock
    /// (DATEFIX): the test seam `with_cutover_clock` changes nothing in
    /// production.
    #[test]
    fn the_production_service_judges_the_cutover_on_the_wall_clock() {
        let (svc, _, _, _) = make_wall_clock_service();
        let read = (svc.cutover_clock)();
        let now = Utc::now().timestamp();
        assert!((now - read).abs() <= 5, "the cutover clock read {read}, the wall clock {now}");
    }

    /// The production cutover's date, held both ways by fixed clocks and
    /// never by the day the suite runs (DATEFIX, 2026-12-01): the second
    /// before 2026-12-01T00:00:00Z a header still admits into a tenant that
    /// requires nothing, as the transition admits.
    #[tokio::test]
    async fn the_second_before_the_cutover_a_header_still_admits() {
        let _guard = EnvGuard::unset(&[ENV_ALLOW_AUTO_PROVISION]);
        let (svc, registry, store, tenant_store) = make_service();
        let svc = svc.with_cutover_clock(|| enrolment_credential::DEFAULT_CUTOVER_UNIX - 1);
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave).await.unwrap();

        svc.enroll(Some(tenant_id), &fresh(&req))
            .await
            .expect("the header admits the second before the cutover");
        assert_eq!(store.certificates().await.len(), 1);
    }

    /// From 2026-12-01T00:00:00Z, the code's cutover, the header is not
    /// read (DATEFIX): an agent without a credential, its tenant named by
    /// `X-Tenant-Id` alone, is refused before the quote is verified as an
    /// enrolment into no tenant, auto-provisioning off - the 400 the
    /// service answers it (`OCCAM_ERR_001`), nothing signed.
    #[tokio::test]
    async fn from_the_cutover_date_a_header_admits_into_no_tenant() {
        let _guard = EnvGuard::unset(&[ENV_ALLOW_AUTO_PROVISION]);
        let (svc, registry, store, tenant_store) = make_service();
        let svc = svc.with_cutover_clock(crate::testutil::at_the_cutover_unix);
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave).await.unwrap();

        let err = svc.enroll(Some(tenant_id), &fresh(&req)).await.unwrap_err();
        assert!(
            matches!(&err, EnrollmentError::SelfAttestationFailed { reason } if reason == "auto-provisioning disabled"),
            "got {err:?}"
        );
        assert_eq!(response_code(&err), OccamErrorCode::MalformedQuote);
        assert!(store.certificates().await.is_empty(), "the header admitted on the cutover date");
    }

    /// From the cutover every tenant requires a credential, its own setting
    /// off included (DATEFIX): the one path that still reaches a tenant
    /// without one - a bootstrap token resolving to a known node's tenant -
    /// is admitted the day before and refused `credential_required`
    /// (`OCCAM_ERR_018`) from 2026-12-01.
    #[tokio::test]
    async fn from_the_cutover_date_a_tenant_that_requires_nothing_requires_a_credential() {
        let key = [0xAB_u8; 32];
        let _guard = EnvGuard::set(&[
            (ENV_ALLOW_AUTO_PROVISION, "true"),
            (ENV_BOOTSTRAP_HMAC_KEY, &hex::encode(key)),
        ]);
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        assert!(!tenant_store.enrolment_credential_required(tenant_id).await.unwrap());
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave).await.unwrap();
        svc.enroll(Some(tenant_id), &fresh(&req)).await.expect("the legacy enrolment of the node");

        let mut before = fresh(&req);
        before.bootstrap_token = Some(make_bootstrap_token(&key));
        svc.enroll(None, &before)
            .await
            .expect("before the cutover a tenant that requires nothing admits without a credential");
        assert_eq!(store.certificates().await.len(), 2);

        let svc = svc.with_cutover_clock(crate::testutil::at_the_cutover_unix);
        let mut after = fresh(&req);
        after.bootstrap_token = Some(make_bootstrap_token(&key));
        let err = svc.enroll(None, &after).await.unwrap_err();
        assert_eq!(cause_of(&err), "credential_required");
        assert_eq!(response_code(&err), OccamErrorCode::EnrolmentCredentialRefused);
        assert_eq!(store.certificates().await.len(), 2, "a certificate was signed on the cutover date");
    }

    /// An enrolment whose audit entry cannot be stored spends no slot of its
    /// credential: the consumption comes after the entry.
    #[tokio::test]
    async fn a_credential_enrolment_that_cannot_be_audited_counts_no_node() {
        let (mut svc, registry, store, tenant_store) = make_service();
        svc.audit_client = AuditClient::refuse_all();
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave).await.unwrap();
        let (c, stored) = credential(tenant_id, 17, Some(1), vec![]);
        store.add_credential(stored).await;

        let err = svc.enroll(None, &authorised(&req, &c)).await.unwrap_err();
        assert!(is_audit_unavailable(&err), "got {err:?}");
        assert!(store.credential_nodes(c.id()).await.is_empty(), "a slot was spent with no entry");
        assert!(store.certificates().await.is_empty());
    }

    /// M-4 (audit of 2026-10-28): a credential that does not hold on its own
    /// (no row names it, its proof of possession is over another nonce, it
    /// is revoked or expired) is refused before verifier-svc is asked and
    /// before the nonce is spent, unaudited: the audit refusing, the answer
    /// is still the credential's, never 503. Until that day each was refused
    /// after the quote and audited (an unknown id under the system tenant),
    /// so a forged report with any credential id made the verifier ask AMD
    /// KDS first.
    #[tokio::test]
    async fn m4_a_credential_that_does_not_hold_is_refused_before_the_verifier() {
        let (mut svc, registry, store, tenant_store) = make_service();
        svc.audit_client = AuditClient::refuse_all();
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave.clone()).await.unwrap();

        let (unknown, _) = credential(tenant_id, 18, None, vec![]);
        let attempt = authorised(&req, &unknown);
        let err = svc.enroll(None, &attempt).await.unwrap_err();
        assert_eq!(cause_of(&err), "credential_unknown");

        let (c, stored) = credential(tenant_id, 19, None, vec![]);
        store.add_credential(stored).await;
        let mut lifted = authorised(&req, &c);
        lifted.enrolment_nonce = Some(fresh_enrolment_nonce());
        let err = svc.enroll(None, &lifted).await.unwrap_err();
        assert_eq!(cause_of(&err), "possession");

        // A tenant that signs, and a row it never signed.
        let signer = create_tenant(&tenant_store).await;
        let tenant_key = p256::ecdsa::SigningKey::from_slice(&[7; 32]).expect("a scalar");
        let sec1 = tenant_key.verifying_key().to_sec1_point(false).as_bytes().to_vec();
        tenant_store.set_signing_key(signer, sec1).await;
        registry.add(signer, mrenclave).await.unwrap();
        let (unsigned, row) = credential(signer, 20, None, vec![]);
        store.add_credential(row).await;
        let err = svc.enroll(None, &authorised(&req, &unsigned)).await.unwrap_err();
        assert_eq!(cause_of(&err), "signature");

        assert!(svc.verifier.asked().is_empty(), "verifier-svc was asked for a credential that does not hold");

        // What only the quote can say is judged after it and audited, as
        // before: a measurement outside the credential's scope, the audit
        // refusing, is 503.
        let other = Measurement::from_bytes(&[0x42; 48]).unwrap();
        let (scoped, row) = credential(tenant_id, 22, None, vec![other]);
        store.add_credential(row).await;
        let err = svc.enroll(None, &authorised(&req, &scoped)).await.unwrap_err();
        assert!(is_audit_unavailable(&err), "a scope refusal went out unrecorded: {err:?}");
        assert_eq!(svc.verifier.asked().len(), 1, "the scoped credential's quote was verified");
        // Neither spent its nonce: the unknown credential's attempt, its
        // credential now known, enrols on the same nonce.
        let (_, mut known) = credential(tenant_id, 18, None, vec![]);
        known.id = unknown.id();
        store.add_credential(known).await;
        svc.audit_client = AuditClient::accept_all();
        svc.enroll(None, &attempt).await.expect("the refusal before the verifier spent the nonce");
    }

    /// M-4: an enrolment that names no tenant and presents no credential,
    /// auto-provisioning off, is refused before verifier-svc is asked.
    #[tokio::test]
    async fn m4_no_tenant_and_no_credential_is_refused_before_the_verifier() {
        let _guard = EnvGuard::unset(&[ENV_ALLOW_AUTO_PROVISION]);
        let (svc, _registry, _store, _tenant_store) = make_service();
        let (req, _mrenclave) = make_request();
        let err = svc.enroll(None, &fresh(&req)).await.unwrap_err();
        assert!(
            matches!(&err, EnrollmentError::SelfAttestationFailed { reason } if reason == "auto-provisioning disabled"),
            "got {err:?}"
        );
        assert!(svc.verifier.asked().is_empty(), "verifier-svc was asked");
    }

    /// S-LOW1212 (F-1e29032b06 of the audit of 2026-12-12): auto-provisioning
    /// on, an enrolment that names no tenant and carries no bootstrap token
    /// that verifies is refused before verifier-svc is asked and before its
    /// nonce is spent; the same request, given a valid token, then enrols
    /// on that nonce.
    #[tokio::test]
    async fn s_low1212_no_valid_bootstrap_token_is_refused_before_the_verifier() {
        let key = [0xAB_u8; 32];
        let _guard = EnvGuard::set(&[
            (ENV_ALLOW_AUTO_PROVISION, "true"),
            (ENV_BOOTSTRAP_HMAC_KEY, &hex::encode(key)),
        ]);
        let (svc, registry, store, _tenant_store) = make_service();
        let (req, mrenclave) = make_request();
        let mrsigner =
            Measurement::from_bytes(&occam_shared::crypto::sha256(mrenclave.as_bytes())).unwrap();
        let node_id = derive_node_id("node-42", TeeType::SevSnp, &mrenclave, &mrsigner);
        registry.add(tenant_id_for_node("GRA", &node_id), mrenclave).await.unwrap();
        let attempt = fresh(&req);

        let err = svc.enroll(None, &attempt).await.unwrap_err();
        assert!(
            matches!(&err, EnrollmentError::SelfAttestationFailed { reason } if reason == "bootstrap token required"),
            "got {err:?}"
        );
        let mut forged = attempt.clone();
        forged.bootstrap_token = Some(make_bootstrap_token(&[0xCD_u8; 32]));
        let err = svc.enroll(None, &forged).await.unwrap_err();
        assert!(
            matches!(&err, EnrollmentError::SelfAttestationFailed { reason } if reason == "invalid bootstrap token"),
            "got {err:?}"
        );
        assert!(svc.verifier.asked().is_empty(), "verifier-svc was asked before the bootstrap token");

        let mut valid = attempt;
        valid.bootstrap_token = Some(make_bootstrap_token(&key));
        svc.enroll(None, &valid).await.expect("the refusals before the verifier spent no nonce");
        assert_eq!(store.certificates().await.len(), 1);
    }

    /// The bootstrap token admits into the tenant it auto-provisioned, which
    /// requires a credential like any tenant created since 2026-10-05 (the
    /// double mirrors the column's default): the spent token is that
    /// tenant's credential (review of 2026-10-05). Before, the tenant and its
    /// keys were created and the enrolment then refused, every time.
    #[tokio::test]
    async fn a_bootstrap_token_admits_into_the_tenant_it_provisioned() {
        let key = [0xAB_u8; 32];
        let _guard = EnvGuard::set(&[
            (ENV_ALLOW_AUTO_PROVISION, "true"),
            (ENV_BOOTSTRAP_HMAC_KEY, &hex::encode(key)),
        ]);
        let (svc, registry, store, tenant_store) = make_service();
        let (mut req, mrenclave) = make_request();
        let mrsigner =
            Measurement::from_bytes(&occam_shared::crypto::sha256(mrenclave.as_bytes())).unwrap();
        let node_id = derive_node_id("node-42", TeeType::SevSnp, &mrenclave, &mrsigner);
        let auto_tenant = tenant_id_for_node("GRA", &node_id);
        registry.add(auto_tenant, mrenclave).await.unwrap();
        req.bootstrap_token = Some(make_bootstrap_token(&key));

        svc.enroll(None, &fresh(&req)).await.expect("the token admits into its own tenant");
        assert!(
            tenant_store.enrolment_credential_required(auto_tenant).await.unwrap(),
            "the double no longer mirrors the column's default for a created tenant"
        );
        assert_eq!(store.certificates().await.len(), 1);
    }

    /// A bootstrap token is the credential of the tenant it provisioned
    /// only: resolving to a known node's tenant, it admits nothing that
    /// tenant's own requirement refuses (the operator holds the HMAC key,
    /// and a tenant that signs must not be enrolled into on it).
    #[tokio::test]
    async fn a_bootstrap_token_is_no_credential_for_a_known_nodes_tenant() {
        let key = [0xAB_u8; 32];
        let _guard = EnvGuard::set(&[
            (ENV_ALLOW_AUTO_PROVISION, "true"),
            (ENV_BOOTSTRAP_HMAC_KEY, &hex::encode(key)),
        ]);
        let (svc, registry, _store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave).await.unwrap();
        svc.enroll(Some(tenant_id), &fresh(&req)).await.expect("the legacy enrolment of the node");
        tenant_store.require_credential(tenant_id).await;

        let mut again = fresh(&req);
        again.bootstrap_token = Some(make_bootstrap_token(&key));
        let err = svc.enroll(None, &again).await.unwrap_err();
        assert_eq!(cause_of(&err), "credential_required");
    }

    /// A re-issue after a tenant CA rotation is the new CA's (2026-10-06):
    /// recorded against the new CA's row and answered with its chain. It is
    /// the path an agent's next renewal takes, and the one a rotation must
    /// not break: the certificate before the rotation stays recorded under
    /// the previous CA, which stays trusted until it expires.
    #[tokio::test]
    async fn a_reissue_after_a_ca_rotation_is_the_new_cas_and_carries_its_chain() {
        use x509_cert::der::Encode as _;

        let kms = Arc::new(MockKmsClient::new());
        let pki = Arc::new(PkiManager::new(
            Arc::clone(&kms),
            Arc::new(crate::pki::InMemoryCaStore::new()),
            "eu-west-1".to_owned(),
            86400,
        ));
        let registry = Arc::new(InMemoryMrenclaveRegistry::new());
        let store = Arc::new(InMemoryEnclaveStore::new());
        let tenant_store = Arc::new(InMemoryTenantStore::new());
        let svc = EnrollmentService::new(
            Arc::clone(&pki),
            kms,
            Arc::new(MockQuoteVerifier::new()),
            Arc::clone(&registry),
            Arc::clone(&store),
            Arc::clone(&tenant_store),
            Arc::new(InMemoryDefaultPolicyCreator::new()),
            "GRA".to_owned(),
            AuditClient::accept_all(),
            test_nonce_secret(),
        )
        .with_cutover_clock(crate::testutil::before_the_cutover_unix);
        let tenant_id = create_tenant(&tenant_store).await;
        let (req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave).await.unwrap();

        let first = svc
            .enroll(Some(tenant_id), &fresh(&req))
            .await
            .expect("enrolled under the first CA");
        let plan = pki.plan_rotation(tenant_id).await.expect("a CA to rotate");
        pki.rotate(&plan, occam_shared::ca_rotation::RotationMode::Planned, plan.previous.epoch, "test")
            .await
            .expect("rotated");
        let live = pki.tenant_ca(tenant_id).await.expect("the new CA");
        assert_eq!(live.epoch, 2);

        let again = svc
            .enroll(Some(tenant_id), &fresh(&req))
            .await
            .expect("re-issued under the new CA");
        assert_eq!(again.enclave_id, first.enclave_id, "the same enclave, re-issued");
        let recorded = store.certificates().await;
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].issuer_ca_id, plan.previous.id);
        assert_eq!(
            recorded[1].issuer_ca_id, live.id,
            "the re-issue was recorded against the retired CA"
        );
        let chain = x509_cert::Certificate::load_pem_chain(&again.ca_cert).expect("a PEM chain");
        assert_eq!(
            chain[0].to_der().expect("encodes"),
            live.cert_der,
            "the re-issue carried another CA's chain than the one that signed it"
        );
        assert_ne!(again.ca_cert, first.ca_cert);
    }

    // -----------------------------------------------------------------------
    // R-AGENTRECOVER (2026-12-21): recovery by attestation.
    // -----------------------------------------------------------------------

    /// A CSR for a key the test keeps, and that key as the agent holds it
    /// (PKCS#8 DER).
    fn kept_key_csr() -> (Vec<u8>, Vec<u8>) {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("P-256 keypair");
        let csr = rcgen::CertificateParams::new(vec!["node-under-test".to_string()])
            .expect("certificate params")
            .serialize_request(&kp)
            .expect("PKCS#10 request")
            .der()
            .to_vec();
        (kp.serialize_der(), csr)
    }

    /// `req` on a fresh nonce with a new CSR, presenting `certificate` and the
    /// proof of `key` over the request's binding, as the agent's
    /// `Route::Recover` builds it.
    fn recovering(req: &EnrollRequest, key: &[u8], certificate: &[u8]) -> EnrollRequest {
        let mut r = fresh(req);
        r.csr = kept_key_csr().1;
        r.enrolment_authorization = None;
        r.enrolment_recovery = Some(recovery_over(&r, key, certificate));
        r
    }

    /// `certificate` and the proof of `key` over the binding of `r` as it is.
    fn recovery_over(r: &EnrollRequest, key: &[u8], certificate: &[u8]) -> occam_shared::types::EnrolmentRecovery {
        let nonce: [u8; occam_shared::enrolment_nonce::NONCE_LEN] =
            r.enrolment_nonce.clone().expect("a nonce").try_into().expect("32 bytes");
        let binding = occam_shared::enrolment_binding::enrolment_binding_for(
            &nonce,
            &r.csr,
            r.encryption_pubkey.as_deref().unwrap_or_default(),
            r.encryption_pubkey_xwing.as_deref(),
            r.encryption_pubkey_mlkem1024p384.as_deref(),
        );
        occam_shared::types::EnrolmentRecovery {
            certificate: certificate.to_vec(),
            signature: enrolment_recovery::prove(key, certificate, &binding).expect("proves"),
        }
    }

    /// An enrolled node of a tenant that now requires a credential, the key
    /// of its certificate, and that certificate.
    #[allow(clippy::type_complexity)]
    async fn enrolled_for_recovery() -> (
        EnrollmentService<
            MockKmsClient,
            MockQuoteVerifier,
            InMemoryMrenclaveRegistry,
            InMemoryEnclaveStore,
            InMemoryTenantStore,
            InMemoryDefaultPolicyCreator,
        >,
        Arc<InMemoryMrenclaveRegistry>,
        Arc<InMemoryEnclaveStore>,
        (Uuid, EnrollRequest, Measurement, Vec<u8>, EnrollResponse),
    ) {
        let (svc, registry, store, tenant_store) = make_service();
        let tenant_id = create_tenant(&tenant_store).await;
        let (mut req, mrenclave) = make_request();
        registry.add(tenant_id, mrenclave.clone()).await.unwrap();
        let (key, csr) = kept_key_csr();
        req.csr = csr;
        let enrolled = svc.enroll(Some(tenant_id), &fresh(&req)).await.expect("enrolled");
        // Its tenant requires a credential since: a recovery needs none.
        tenant_store.require_credential(tenant_id).await;
        (svc, registry, store, (tenant_id, req, mrenclave, key, enrolled))
    }

    fn recovery_cause(err: &EnrollmentError) -> &'static str {
        match err {
            EnrollmentError::RecoveryRefused { cause } => cause,
            other => panic!("not a recovery refusal: {other:?}"),
        }
    }

    /// A node presenting its last certificate and the proof of its key is
    /// re-issued a certificate for the same enclave, recorded `recovery`,
    /// with no credential and no header, into a tenant that requires one.
    #[tokio::test]
    async fn r_agentrecover_a_node_recovers_with_its_last_certificate() {
        let (svc, _registry, store, (tenant_id, req, _m, key, enrolled)) = enrolled_for_recovery().await;
        let recovered = svc
            .enroll(None, &recovering(&req, &key, &enrolled.certificate))
            .await
            .expect("recovered");
        assert_eq!(recovered.enclave_id, enrolled.enclave_id);
        assert_eq!(recovered.tenant_id, tenant_id);
        let certs = store.certificates().await;
        assert_eq!(certs.len(), 2);
        assert_eq!(certs[1].issued_via, IssuedVia::Recovery);
        assert_eq!(certs[1].enclave_id, enrolled.enclave_id);
        assert_eq!(IssuedVia::Recovery.as_str(), "recovery");
    }

    /// The certificate as recorded: revoked, or followed by one the agent has
    /// presented, it recovers nothing; and the answer is 403 `OCCAM_ERR_002`,
    /// never the credential's `OCCAM_ERR_018`, which the agent takes as final.
    #[tokio::test]
    async fn r_agentrecover_a_revoked_or_superseded_certificate_recovers_nothing() {
        let (svc, _registry, store, (tenant_id, req, _m, key, enrolled)) = enrolled_for_recovery().await;

        // Superseded: a renewal issued a newer certificate, which the agent
        // received and presented.
        let identity = RenewalIdentity { enclave_id: enrolled.enclave_id, tenant_id };
        svc.renew(identity, &fresh(&req)).await.expect("renewed");
        store.present(&store.certificates().await[1].serial).await;
        let err = svc
            .enroll(None, &recovering(&req, &key, &enrolled.certificate))
            .await
            .expect_err("an older certificate recovered");
        assert_eq!(recovery_cause(&err), "not_newest");
        assert_eq!(response_code(&err), OccamErrorCode::CertExpiredOrRevoked);

        // Revoked.
        let (svc, _registry, store, (_t, req, _m, key, enrolled)) = enrolled_for_recovery().await;
        store.revoke_certificate(&store.certificates().await[0].serial).await;
        let err = svc
            .enroll(None, &recovering(&req, &key, &enrolled.certificate))
            .await
            .expect_err("a revoked certificate recovered");
        assert_eq!(recovery_cause(&err), "revoked");
        assert_eq!(store.certificates().await.len(), 1, "a certificate was issued");
    }

    /// A renewal, then a recovery, each issued and recorded while its answer
    /// is lost (2026-12-22): the agent still holds its first certificate, and
    /// recovers with it again. Until then the certificate it never received
    /// refused it `not_newest`. Once the agent presents the one it did
    /// receive, the first recovers nothing more, and the sweep revokes every
    /// certificate before it: one stays live.
    #[tokio::test]
    async fn r_agentrecover_a_recovery_whose_answer_was_lost_is_retried() {
        let (svc, _registry, store, (tenant_id, req, _m, key, enrolled)) = enrolled_for_recovery().await;
        let identity = RenewalIdentity { enclave_id: enrolled.enclave_id, tenant_id };
        svc.renew(identity, &fresh(&req)).await.expect("renewed, the answer lost");
        svc.enroll(None, &recovering(&req, &key, &enrolled.certificate))
            .await
            .expect("recovered after a lost renewal, the answer lost");
        let recovered = svc
            .enroll(None, &recovering(&req, &key, &enrolled.certificate))
            .await
            .expect("a recovery retried after its own lost answer");
        assert_eq!(recovered.enclave_id, enrolled.enclave_id);
        let certs = store.certificates().await;
        assert_eq!(certs.len(), 4);

        store.present(&certs[3].serial).await;
        let err = svc
            .enroll(None, &recovering(&req, &key, &enrolled.certificate))
            .await
            .expect_err("recovered with a certificate whose successor is in use");
        assert_eq!(recovery_cause(&err), "not_newest");
        let swept = crate::supersession::sweep_once(&*store, &AuditClient::accept_all(), Utc::now())
            .await
            .expect("swept");
        assert_eq!(swept.revoked, 3, "a certificate before the presented one stayed live");
    }

    /// A certificate this service did not issue is refused before
    /// verifier-svc is asked, its nonce unspent and nothing audited
    /// (2026-12-22): self-signed, whatever its serial, a genuine one's
    /// included. Until then its proof, made with its own key, was enough to
    /// have a quote verified for an anonymous caller.
    #[tokio::test]
    async fn r_agentrecover_a_self_signed_certificate_never_reaches_the_verifier() {
        let (mut svc, _registry, store, (_t, req, _m, key, enrolled)) = enrolled_for_recovery().await;
        // Audited, a refusal would be 503.
        svc.audit_client = AuditClient::refuse_all();
        let asked = svc.verifier.asked().len();
        let genuine = recovering(&req, &key, &enrolled.certificate);
        let on_file = store.certificates().await[0].serial.clone();
        for (serial, cause) in [(None, "serial_unknown"), (Some(on_file), "issuer")] {
            let own = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("P-256 keypair");
            let mut params =
                rcgen::CertificateParams::new(vec!["node-under-test".to_string()]).expect("certificate params");
            params.serial_number = serial.map(rcgen::SerialNumber::from);
            let certificate = params.self_signed(&own).expect("self-signed").der().to_vec();
            let forged = EnrollRequest {
                enrolment_recovery: Some(recovery_over(&genuine, &own.serialize_der(), &certificate)),
                ..genuine.clone()
            };
            let err = svc.enroll(None, &forged).await.expect_err("a self-signed certificate recovered");
            assert_eq!(recovery_cause(&err), cause);
            assert_eq!(svc.verifier.asked().len(), asked, "{cause}: verifier-svc was asked");
        }
        svc.audit_client = AuditClient::accept_all();
        svc.enroll(None, &genuine).await.expect("the refusals before the verifier spent the nonce");
        assert_eq!(svc.verifier.asked().len(), asked + 1);
    }

    /// A verifier during whose answer the certificate `serial` is revoked.
    struct RevokedMeanwhile {
        inner: MockQuoteVerifier,
        store: Arc<InMemoryEnclaveStore>,
        serial: Vec<u8>,
    }

    #[async_trait]
    impl QuoteVerifier for RevokedMeanwhile {
        async fn verify_quote(
            &self,
            quote: &[u8],
            tee_type: TeeType,
            user_data: &[u8],
        ) -> Result<VerifiedQuote, EnrollmentError> {
            self.store.revoke_certificate(&self.serial).await;
            self.inner.verify_quote(quote, tee_type, user_data).await
        }
    }

    /// The certificate is judged again after the quote (2026-12-22): one
    /// revoked while verifier-svc answered recovers nothing, though it passed
    /// before.
    #[tokio::test]
    async fn r_agentrecover_a_certificate_revoked_during_the_quote_recovers_nothing() {
        let (svc, _registry, store, (_t, req, _m, key, enrolled)) = enrolled_for_recovery().await;
        let serial = store.certificates().await[0].serial.clone();
        let raced = EnrollmentService::new(
            Arc::clone(&svc.pki),
            Arc::clone(&svc.kms),
            Arc::new(RevokedMeanwhile { inner: MockQuoteVerifier::new(), store: Arc::clone(&store), serial }),
            Arc::clone(&svc.mrenclave_registry),
            Arc::clone(&svc.enclave_store),
            Arc::clone(&svc.tenant_store),
            Arc::clone(&svc.policy_creator),
            svc.region.clone(),
            AuditClient::accept_all(),
            test_nonce_secret(),
        );
        let err = raced
            .enroll(None, &recovering(&req, &key, &enrolled.certificate))
            .await
            .expect_err("a certificate revoked meanwhile recovered");
        assert_eq!(recovery_cause(&err), "revoked");
        assert_eq!(raced.verifier.inner.asked().len(), 1, "refused before the quote: the race was not run");
        assert_eq!(store.certificates().await.len(), 1, "a certificate was issued");
    }

    /// A proof over another binding (another CSR than the one sent) is
    /// refused before the quote, and the nonce is not spent; a proof by
    /// another key than the certificate's is not even made.
    #[tokio::test]
    async fn r_agentrecover_a_proof_over_another_binding_is_refused_before_the_quote() {
        let (svc, _registry, store, (_t, req, _m, key, enrolled)) = enrolled_for_recovery().await;
        let good = recovering(&req, &key, &enrolled.certificate);
        let mut lifted = good.clone();
        lifted.csr = kept_key_csr().1;
        let err = svc.enroll(None, &lifted).await.expect_err("a lifted proof recovered");
        assert_eq!(recovery_cause(&err), "signature");
        assert_eq!(store.certificates().await.len(), 1);
        // The nonce was not spent: the right request on it recovers.
        svc.enroll(None, &good).await.expect("the nonce was spent by the refusal");
        let (other_key, _) = kept_key_csr();
        assert_eq!(
            enrolment_recovery::prove(&other_key, &enrolled.certificate, &[0; 32]),
            Err(RecoveryRefusal::Key)
        );
    }

    /// A certificate another control plane issued: its serial is unknown
    /// here; and one whose serial is on file but not signed by the CA row it
    /// was recorded under is refused as such.
    #[tokio::test]
    async fn r_agentrecover_a_certificate_not_issued_here_recovers_nothing() {
        use x509_cert::der::Decode as _;
        let (svc, _registry, store, (_t, req, _m, _key, _enrolled)) = enrolled_for_recovery().await;
        let (other_svc, _r2, _s2, (_t2, _req2, _m2, other_key, other)) = enrolled_for_recovery().await;
        drop(other_svc);
        let err = svc
            .enroll(None, &recovering(&req, &other_key, &other.certificate))
            .await
            .expect_err("a foreign certificate recovered");
        assert_eq!(recovery_cause(&err), "serial_unknown");

        // Its serial recorded here, under this tenant's CA: the signature is
        // the other CA's.
        let mine = store.certificates().await[0].clone();
        let foreign_serial = x509_cert::Certificate::from_der(&other.certificate)
            .expect("parses")
            .tbs_certificate()
            .serial_number()
            .as_bytes()
            .to_vec();
        store
            .record_agent_certificate(&AgentCertificateRecord { serial: foreign_serial, ..mine })
            .await
            .expect("recorded");
        let err = svc
            .enroll(None, &recovering(&req, &other_key, &other.certificate))
            .await
            .expect_err("a certificate signed by another CA recovered");
        assert_eq!(recovery_cause(&err), "issuer");
    }

    /// The quote must derive the certificate's enclave: another node name
    /// (or measurement) is refused, audited; with the audit refusing, 503.
    #[tokio::test]
    async fn r_agentrecover_another_node_presenting_the_certificate_is_refused() {
        let (mut svc, _registry, _store, (_t, req, _m, key, enrolled)) = enrolled_for_recovery().await;
        let mut other = req.clone();
        other.node_id = "node-43".to_owned();
        let err = svc
            .enroll(None, &recovering(&other, &key, &enrolled.certificate))
            .await
            .expect_err("another node recovered this enclave");
        assert_eq!(recovery_cause(&err), "not_this_enclave");
        svc.audit_client = AuditClient::refuse_all();
        let err = svc
            .enroll(None, &recovering(&other, &key, &enrolled.certificate))
            .await
            .expect_err("refused");
        assert_eq!(response_code(&err), OccamErrorCode::AuditUnavailable);
    }

    /// Every gate a renewal faces: a revoked node (refused as revoked, the
    /// agent's final 010), a withdrawn measurement, a retired policy.
    #[tokio::test]
    async fn r_agentrecover_the_renewal_gates_still_apply() {
        let (svc, _registry, store, (_t, req, _m, key, enrolled)) = enrolled_for_recovery().await;
        store.revoke(enrolled.enclave_id).await;
        let err = svc
            .enroll(None, &recovering(&req, &key, &enrolled.certificate))
            .await
            .expect_err("a revoked node recovered");
        assert!(matches!(err, EnrollmentError::EnclaveRevoked { .. }), "got {err:?}");

        let (svc, registry, store, (tenant_id, req, mrenclave, key, enrolled)) = enrolled_for_recovery().await;
        registry.remove(tenant_id, &mrenclave).await.unwrap();
        let err = svc
            .enroll(None, &recovering(&req, &key, &enrolled.certificate))
            .await
            .expect_err("a withdrawn measurement recovered");
        assert!(matches!(err, EnrollmentError::MrenclaveNotWhitelisted { .. }), "got {err:?}");
        assert_eq!(store.certificates().await.len(), 1);

        let (svc, registry, store, (_t, req, _m, key, enrolled)) = enrolled_for_recovery().await;
        registry
            .set_retired_policy_refusal(occam_shared::policy_retirement::refusal("prod", Some(Utc::now())))
            .await;
        let err = svc
            .enroll(None, &recovering(&req, &key, &enrolled.certificate))
            .await
            .expect_err("a node under a retired policy recovered");
        assert!(matches!(err, EnrollmentError::PolicyRetired { .. }), "got {err:?}");
        assert_eq!(store.certificates().await.len(), 1);
    }

    /// One authorisation per request: a recovery beside a bootstrap token,
    /// or on the renewal route, is 400 `OCCAM_ERR_014`.
    #[tokio::test]
    async fn r_agentrecover_a_recovery_is_sent_alone_on_the_public_route() {
        let (svc, _registry, _store, (tenant_id, req, _m, key, enrolled)) = enrolled_for_recovery().await;
        let mut with_token = recovering(&req, &key, &enrolled.certificate);
        with_token.bootstrap_token = Some("a.b".to_owned());
        let err = svc.enroll(None, &with_token).await.expect_err("admitted");
        assert!(matches!(err, EnrollmentError::RecoveryNotAlone), "got {err:?}");
        assert_eq!(response_code(&err), OccamErrorCode::ValidationFailed);
        // Beside a credential's proof, even the node's own.
        let mut with_credential = recovering(&req, &key, &enrolled.certificate);
        with_credential.enrolment_authorization = req.enrolment_authorization.clone().or_else(|| {
            Some(occam_shared::types::EnrolmentAuthorization { credential_id: Uuid::new_v4(), signature: vec![0x30; 8] })
        });
        let err = svc.enroll(None, &with_credential).await.expect_err("admitted beside a credential");
        assert!(matches!(err, EnrollmentError::RecoveryNotAlone), "got {err:?}");
        let identity = RenewalIdentity { enclave_id: enrolled.enclave_id, tenant_id };
        let err = svc
            .renew(identity, &recovering(&req, &key, &enrolled.certificate))
            .await
            .expect_err("admitted on the renewal route");
        assert!(matches!(err, EnrollmentError::RecoveryNotAlone), "got {err:?}");
    }
}
