//! Self-attestation, enrollment, and mTLS certificate acquisition.
//!
//! # Bootstrap Flow
//!
//! 1. Generate ephemeral ECDSA P-256 keypair (in-memory only)
//! 2. Build X.509 CSR from keypair + `node_id`
//! 3. `POST /v1/enroll/nonce` - a server nonce for this attempt (2026-09-29)
//! 4. Generate self-quote: `user_data = enrolment_user_data_for(nonce, csr, encryption_pubkey,
//!    Some(encryption_pubkey_xwing), Some(encryption_pubkey_mlkem1024p384))`, the
//!    binding v4 since 2026-12-02 (lot PQ-4-KEM; v3 since 2026-10-24, lot PQ-2)
//! 5. `POST /v1/enroll { quote, node_id, tee_type, csr, encryption_pubkey,
//!    encryption_pubkey_xwing, encryption_pubkey_mlkem1024p384, enrolment_nonce }`
//! 6. Store cert in memory (`MtlsIdentity` with `ZeroizeOnDrop`)
//! 7. All subsequent communications use mTLS with this cert
//!
//! SECURITY: The private key NEVER leaves memory. The quote's user data binds
//! the CSR (and so the public key), the encryption key and the server nonce;
//! the control plane spends the nonce, so a captured enrolment cannot be
//! replayed. A renewal is an enrolment and takes a new nonce too.
//!
//! # An enrolment whose answer was lost (2026-10-05, audit of 2026-10-03)
//!
//! A re-enrolment changes the control plane before it answers: it signs and
//! records a new certificate, stores the encryption key this request
//! committed to, and revokes the previous certificate as `superseded`. An
//! answer lost on the way back - a timeout, a reset, a 504 from the ingress -
//! left this agent with a revoked certificate, and the control plane
//! wrapping secrets to a key the agent had already thrown away, since every
//! attempt generated new keys.
//!
//! So the key material of an attempt whose outcome is unknown is **kept**
//! ([`Delivery::Unknown`]) and the next attempt sends the same CSR and the
//! same encryption key under a new nonce: the key the control plane stored
//! is one this agent holds, and the retry's certificate is for the key it
//! already has. New keys are drawn only after an answer that settles every
//! attempt: a certificate (success), a 2xx heartbeat with the certificate
//! presented ([`EnrollmentClient::settle_on_accepted_certificate`]: it is not
//! superseded, so the lost attempt issued nothing), or a refusal of the
//! enclave itself ([`Delivery::Ended`]). A plain refusal of a retry
//! ([`Delivery::Refused`]) settles only that retry. And while the outcome is
//! in doubt the heartbeat loop does not take the 401s that a superseded
//! certificate earns for a lost identity
//! ([`EnrollmentClient::renewal_in_doubt`]); it retries the renewal instead.
//!
//! # The tenant's credential, and the renewal over mTLS (2026-10-05)
//!
//! An enrolment is admitted into a tenant by the tenant's **enrolment
//! credential** (`occam_shared::enrolment_credential`), read once from its
//! file (`bootstrap::credential`): the agent signs, with it, the same
//! binding v2 the quote commits to, and sends the signature as
//! `enrolment_authorization`. The key never leaves memory. A guest given no
//! credential enrols without one, and the control plane decides.
//!
//! A renewal is no longer an enrolment: [`EnrollmentClient::renew`] posts to
//! `/v1/enroll/renew` over the mTLS client, whose certificate - the one
//! being renewed - is the authentication, and sends no credential. A control
//! plane that does not serve the route (404, 405) is answered by a fallback
//! to `/v1/enroll`, with the credential. A refusal of the credential
//! (`OCCAM_ERR_018`) is final, like a retired policy: the agent exits with a
//! status its unit does not restart.
//!
//! So is a refusal of this node as revoked (`OCCAM_ERR_010`, ISS-8, GitHub
//! issue #8, 2026-10-16): enrollment-svc refuses every enrolment and renewal
//! of a node whose enclave its tenant revoked, until an administrator
//! reinstates it, so a retry is refused the same way. It is read by its
//! code, never by its message, and the agent exits with the credential's
//! status (79, a definitive admission refusal), which its unit does not
//! restart. Until then it exited 1 and systemd enrolled it again about every
//! 5 s for as long as the machine ran.
//!
//! # A certificate that expired: recovery by attestation (2026-12-21)
//!
//! On 2026-12-21 the ingress served an expired certificate for four hours and
//! every agent's certificate expired meanwhile: the ingress then refuses the
//! handshake, so the renewal over mTLS can never pass again, and the agents
//! retried it for ever. [`EnrollmentClient::recover`] posts to the public
//! `/v1/enroll`, no client certificate, with a fresh nonce and quote like any
//! enrolment, and instead of the credential `enrolment_recovery`: the last
//! certificate and a signature with its key, still in memory, over the binding
//! the quote commits to (`occam_shared::enrolment_recovery`). Refused, the
//! answer is `403 OCCAM_ERR_002`, never final here: the heartbeat loop stops,
//! systemd restarts the agent, which enrols with its credential. A credential
//! refusal (`OCCAM_ERR_018`, an older control plane that ignores the field)
//! is not recorded as final on this route. A 4xx oCCAM did not write (the
//! ingress's own `404 page not found` while its routes load) decided nothing:
//! it is transient on this route, the nonce's included (2026-12-22).
//!
//! # When the certificate is renewed
//!
//! From the certificate's own validity (`notAfter − notBefore`) on a
//! monotonic clock started when the request was sent, never from this
//! machine's wall clock: see `occam_shared::cert_lifetime::renewal_due`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use occam_shared::enrolment_credential::Credential;
use occam_shared::enrolment_nonce::NONCE_LEN;
use occam_shared::types::{EnrolmentAuthorization, EnrolmentRecovery, EnrollNonceResponse};
use occam_shared::{EnrollRequest, EnrollResponse, MtlsIdentity};
use p256::pkcs8::EncodePrivateKey;
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::bootstrap::cert_store::{CertStore, StoredIdentity};
use crate::config::AgentConfig;
use crate::quote_engine::QuoteEngine;

/// Enrollment client for bootstrapping agent identity.
pub struct EnrollmentClient {
    /// HTTP client for enrollment (no mTLS yet - first contact).
    http_client: reqwest::Client,
    /// Control Plane endpoint.
    cp_endpoint: String,
    /// The key material of the last attempt, while its outcome is not known
    /// to be "nothing was issued" - reused by the next attempt. See the
    /// module header.
    pending: Mutex<Option<EnrolmentKeys>>,
    /// An attempt reached the control plane and its answer was lost: the
    /// certificate this agent presents may have been superseded.
    in_doubt: AtomicBool,
    /// The control plane's message once an attempt was refused because the
    /// policy governing this enclave is retired (`OCCAM_ERR_017`): final,
    /// so the caller stops rather than retrying. Never cleared.
    retired: Mutex<Option<String>>,
    /// The tenant's enrolment credential, when this guest was given one
    /// (2026-10-05). Its key is zeroized on drop.
    credential: Option<Credential>,
    /// The control plane's message once an attempt was refused on its
    /// credential (`OCCAM_ERR_018`): final, like a retired policy.
    credential_refused: Mutex<Option<String>>,
    /// The control plane's message once an attempt was refused because this
    /// node is revoked (403 `OCCAM_ERR_010`, ISS-8, GitHub issue #8,
    /// 2026-10-16): final until an administrator reinstates the node. Never
    /// cleared.
    node_revoked: Mutex<Option<String>>,
    /// Whether the last failed attempt was transient (CLAIM-75, 2026-10-15):
    /// the control plane unreachable or answering a 5xx, so that nothing
    /// refused this enrolment and another attempt may pass. A 4xx refusal
    /// sets it false. What `--claim-once` exits 75 on, so that the
    /// initramfs retries it.
    failure_transient: AtomicBool,
}

/// The key material of one enrolment: the mTLS key and its CSR, and the
/// encryption key the quote commits to.
///
/// SECURITY: both private keys are zeroized on drop, like `MtlsIdentity`'s.
struct EnrolmentKeys {
    private_key_der: Zeroizing<Vec<u8>>,
    csr_der: Vec<u8>,
    encryption_key_der: Zeroizing<Vec<u8>>,
    encryption_pubkey: Vec<u8>,
    /// The X-Wing key a release wraps to with `secret_wrap` v2 (2026-10-24,
    /// lot PQ-2), generated beside the P-256 one and registered with it: the
    /// quote commits to both (binding v3). Its seed is zeroized on drop.
    xwing: occam_shared::secret_wrap::XWingSecretKey,
    xwing_pubkey: Vec<u8>,
    /// The MLKEM1024-P384 key a release wraps to with `secret_wrap` v3
    /// (2026-12-02, lot PQ-4-KEM), generated beside the others and registered
    /// with them: the quote commits to the three (binding v4). Its seed is
    /// zeroized on drop.
    mlkem1024p384: occam_shared::secret_wrap::MlKem1024P384SecretKey,
    mlkem1024p384_pubkey: Vec<u8>,
}

impl EnrolmentKeys {
    /// Fresh keys and a CSR for `node_id`.
    fn generate(node_id: &str) -> Result<Self, occam_shared::AgentError> {
        let failed = |what: &str, e: String| occam_shared::AgentError::BootstrapFailed {
            reason: format!("{what}: {e}"),
        };
        // SECURITY: Private key is NEVER written to disk or logged.
        let private_key_der = Zeroizing::new(
            generate_ephemeral_keypair().map_err(|e| failed("Keypair generation failed", e))?,
        );
        let csr_der =
            build_csr(node_id, &private_key_der).map_err(|e| failed("CSR generation failed", e))?;
        // A second P-256 keypair, for receiving wrapped secrets. Separate
        // from the mTLS key deliberately: that one signs, this one does ECDH,
        // and reusing a signing key for key agreement is discouraged even
        // where it is not known to be broken.
        let encryption_key_der = Zeroizing::new(
            generate_ephemeral_keypair()
                .map_err(|e| failed("Encryption keypair generation failed", e))?,
        );
        let encryption_pubkey = encryption_public_point(&encryption_key_der)
            .map_err(|e| failed("Encryption public key extraction failed", e))?;
        // The X-Wing key (2026-10-24): a third key, for receiving wrapped
        // secrets in v2, hybrid post-quantum (ML-KEM-768 and X25519).
        let xwing = occam_shared::secret_wrap::XWingSecretKey::generate()
            .map_err(|e| failed("X-Wing key generation failed", e.to_string()))?;
        let xwing_pubkey = xwing.public_key();
        // The MLKEM1024-P384 key (2026-12-02, lot PQ-4-KEM): a fourth key,
        // for receiving wrapped secrets in v3 (ML-KEM-1024, the CNSA 2.0
        // parameter set, and P-384). The X-Wing key stays: the key mode
        // `okms` seals to it, and a control plane of before wraps v2 to it.
        let mlkem1024p384 = occam_shared::secret_wrap::MlKem1024P384SecretKey::generate()
            .map_err(|e| failed("MLKEM1024-P384 key generation failed", e.to_string()))?;
        let mlkem1024p384_pubkey = mlkem1024p384.public_key();
        Ok(Self {
            private_key_der,
            csr_der,
            encryption_key_der,
            encryption_pubkey,
            xwing,
            xwing_pubkey,
            mlkem1024p384,
            mlkem1024p384_pubkey,
        })
    }
}

/// What a failed enrolment attempt says about the control plane's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Delivery {
    /// The control plane answered with a refusal (4xx): **this** attempt
    /// issued nothing. It says nothing about an earlier attempt whose answer
    /// was lost - a retry refused for its nonce (400 `OCCAM_ERR_014`) or a
    /// UNIQUE race (409) leaves that one exactly as uncertain as it was.
    Refused,
    /// A refusal of the enclave itself - its measurement is no longer on the
    /// whitelist (403 `OCCAM_ERR_007`) or it is revoked (403
    /// `OCCAM_ERR_010`): whatever an earlier lost attempt did, this enclave
    /// has no future, and nothing is left in doubt.
    Ended,
    /// The request never reached it - no connection, or a failure before
    /// the request was sent (nonce, quote) - or it was refused before
    /// anything was signed (503 `OCCAM_ERR_016`, the audit entry every
    /// re-issue writes first; 503 `OCCAM_ERR_012`, a signing or database
    /// failure, which the re-issue answers before it revokes anything):
    /// nothing changed there.
    NotDelivered,
    /// It reached the control plane and no usable answer came back - a
    /// timeout, a reset, a 5xx with no code of enrollment-svc's (an ingress's
    /// 504, api-gw's 502), an unreadable 2xx. A certificate may have been
    /// issued and the previous revoked.
    Unknown,
}

/// The body of an enrolment refusal, as enrollment-svc writes it
/// (`occam_shared::ErrorResponse`, relayed as is by api-gw): the code, and
/// the message for the refusals this agent repeats - a retired policy, a
/// refused credential, a revoked node (ISS-8). A subset of that
/// type rather than the type itself, so that a body whose `request_id` is
/// not a UUID still yields its code; a code this agent does not know reads
/// as none.
#[derive(serde::Deserialize)]
struct RefusalBody {
    error_code: occam_shared::types::OccamErrorCode,
    #[serde(default)]
    message: String,
}

/// The [`Delivery`] of an answer that was not a success, from its status
/// and its body's `error_code`.
fn delivery_of_status(status: reqwest::StatusCode, body: &str) -> Delivery {
    use occam_shared::types::OccamErrorCode as Code;
    let code = serde_json::from_str::<RefusalBody>(body)
        .ok()
        .map(|b| b.error_code);
    if (400..500).contains(&status.as_u16()) {
        // A retired policy (`OCCAM_ERR_017`, 2026-10-05) ends the enclave
        // like a withdrawn measurement: retirement is final, so nothing an
        // earlier attempt did is left to settle.
        // A refused credential (`OCCAM_ERR_018`, 2026-10-05) ends it too:
        // the guest has no other credential to try, and a retry is refused
        // the same way.
        if matches!(
            code,
            Some(Code::MrenclaveNotWhitelisted | Code::EnclaveRevoked | Code::PolicyRetired)
        ) || matches!(code, Some(Code::EnrolmentCredentialRefused))
        {
            Delivery::Ended
        } else {
            Delivery::Refused
        }
    } else if matches!(code, Some(Code::AuditUnavailable | Code::KmsUnavailable)) {
        Delivery::NotDelivered
    } else {
        Delivery::Unknown
    }
}

/// The control plane's message when an answer says the policy governing
/// this enclave is retired: a 4xx whose `error_code` is `OCCAM_ERR_017`.
///
/// 403 at enrolment, renewal and attestation, 409 on the API's other routes.
/// The one refusal no retry changes (2026-10-05): a retirement is never
/// undone (`occam_shared::policy_retirement`), so an agent that went on
/// asking would be refused at every heartbeat for the rest of its life. A
/// 5xx carrying the code is not believed: enrollment-svc and api-gw write it
/// only with a 4xx, and a gateway's error page proves nothing. An empty
/// message is replaced by the code, so the caller always has something to
/// log. The attestation client reads `/v1/attest`'s answer with it too
/// (A-017), so the three answers are read one way - `pub` inside a private
/// module, which clippy prefers to `pub(crate)`.
pub fn retired_policy_refusal(status: reqwest::StatusCode, body: &str) -> Option<String> {
    use occam_shared::types::OccamErrorCode as Code;
    if !status.is_client_error() {
        return None;
    }
    let refusal = serde_json::from_str::<RefusalBody>(body).ok()?;
    if !matches!(refusal.error_code, Code::PolicyRetired) {
        return None;
    }
    if refusal.message.trim().is_empty() {
        Some(Code::PolicyRetired.to_string())
    } else {
        Some(refusal.message)
    }
}

/// The control plane's message when an answer refuses the enrolment on its
/// credential: a 4xx whose `error_code` is `OCCAM_ERR_018` (2026-10-05). A
/// 5xx carrying the code is not believed, as for a retired policy; an empty
/// message is replaced by the code.
fn credential_refusal(status: reqwest::StatusCode, body: &str) -> Option<String> {
    use occam_shared::types::OccamErrorCode as Code;
    status.is_client_error().then_some(())?;
    let refusal = serde_json::from_str::<RefusalBody>(body).ok()?;
    if refusal.error_code != Code::EnrolmentCredentialRefused {
        return None;
    }
    Some(if refusal.message.trim().is_empty() {
        Code::EnrolmentCredentialRefused.to_string()
    } else {
        refusal.message
    })
}

/// The control plane's message when an answer refuses this node as revoked:
/// a 4xx whose `error_code` is `OCCAM_ERR_010` (ISS-8, GitHub issue #8,
/// 2026-10-16).
///
/// enrollment-svc answers it, 403, to every enrolment and renewal of a node
/// whose enclave its tenant revoked (`node_revocations`), until an
/// administrator reinstates the node: a retry is refused the same way, so
/// the agent exits with a status its unit does not restart. Read by the code
/// only: enrollment-svc's message for `OCCAM_ERR_002` (a certificate expired
/// or revoked) is the same text, "Enclave revoked", and that refusal is not
/// final. A 5xx carrying the code is not believed, as for a retired policy;
/// an empty message is replaced by the code.
fn revoked_node_refusal(status: reqwest::StatusCode, body: &str) -> Option<String> {
    use occam_shared::types::OccamErrorCode as Code;
    let refusal = serde_json::from_str::<RefusalBody>(body)
        .ok()
        .filter(|_| status.is_client_error())?;
    (refusal.error_code == Code::EnclaveRevoked).then(|| {
        if refusal.message.trim().is_empty() {
            Code::EnclaveRevoked.to_string()
        } else {
            refusal.message
        }
    })
}

/// The [`Delivery`] of a request that got no answer: a connection that never
/// opened delivered nothing; anything later may have.
const fn delivery_of_send_error(is_connect: bool) -> Delivery {
    if is_connect {
        Delivery::NotDelivered
    } else {
        Delivery::Unknown
    }
}

/// Whether a failed attempt of this [`Delivery`] is worth another
/// (CLAIM-75, 2026-10-15): nothing refused it - no connection, a 5xx, or a
/// failure before the request was sent - or a 429, the rate limit of the
/// moment. Any other 4xx ([`Delivery::Refused`], [`Delivery::Ended`]) is a
/// refusal another attempt meets again.
const fn is_transient(delivery: Delivery, rate_limited: bool) -> bool {
    rate_limited || matches!(delivery, Delivery::NotDelivered | Delivery::Unknown)
}

/// Whether an answer's body is a refusal oCCAM wrote: its error shape, with a
/// code of its own. The code is read as text, so that one this agent does not
/// know yet is still the control plane's.
fn is_occam_refusal(body: &str) -> bool {
    #[derive(serde::Deserialize)]
    struct Coded {
        error_code: String,
    }
    serde_json::from_str::<Coded>(body).is_ok_and(|b| b.error_code.starts_with("OCCAM_ERR_"))
}

/// Whether a recovery met a 4xx oCCAM did not write (2026-12-22).
///
/// An ingress back before its routes answers a bare 404. Nothing judged the
/// recovery, and stopping on it would wipe the one key that proves it, so it
/// is worth another attempt. Only on [`Route::Recover`]: a first enrolment
/// and a renewal read a 4xx as they did, `--claim-once`'s exit code with
/// them.
fn is_undecided_recovery(route: Route<'_>, status: reqwest::StatusCode, body: &str) -> bool {
    matches!(route, Route::Recover(_)) && status.is_client_error() && !is_occam_refusal(body)
}

/// A failed attempt, and what it says about the control plane's state.
struct AttemptFailed {
    error: occam_shared::AgentError,
    delivery: Delivery,
    /// The renewal route answered 404 or 405: not served there yet
    /// (2026-10-05), and `renew` falls back to `/v1/enroll`.
    route_missing: bool,
    /// The control plane answered 429 (CLAIM-75, 2026-10-15): a refusal for
    /// this attempt, transient all the same.
    rate_limited: bool,
}

impl AttemptFailed {
    const fn not_delivered(error: occam_shared::AgentError) -> Self {
        Self {
            error,
            delivery: Delivery::NotDelivered,
            route_missing: false,
            rate_limited: false,
        }
    }
}

impl EnrollmentClient {
    /// Create a new enrollment client.
    ///
    /// If `config.ca_cert_path` is set the PEM file is loaded and used as
    /// the root CA for TLS validation. Otherwise the system roots are used.
    /// `danger_accept_invalid_certs` is never set.
    ///
    /// # Errors
    /// Returns an error if the HTTP client or CA cert cannot be loaded.
    pub fn new(config: &AgentConfig) -> Result<Self, occam_shared::AgentError> {
        // Bounded (`http_limits`, 2026-10-05): an enrolment that hung for
        // ever was a bootstrap systemd never restarted and a renewal the
        // heartbeat loop never came back from.
        let mut builder = crate::http_limits::bounded(occam_shared::http::with_bundled_roots(reqwest::Client::builder())).tls_backend_rustls();

        if let Some(ca_path) = &config.ca_cert_path {
            let pem =
                std::fs::read(ca_path).map_err(|e| occam_shared::AgentError::BootstrapFailed {
                    reason: format!("Failed to read CA cert from {ca_path}: {e}"),
                })?;
            let ca_cert = reqwest::Certificate::from_pem(&pem).map_err(|e| {
                occam_shared::AgentError::BootstrapFailed {
                    reason: format!("Failed to parse CA cert PEM: {e}"),
                }
            })?;
            builder = builder.tls_certs_merge([ca_cert]);
            tracing::info!(ca_path, "Using custom CA certificate for TLS validation");
        } else {
            tracing::debug!("Using system root CA certificates for TLS validation");
        }

        let http_client =
            builder
                .build()
                .map_err(|e| occam_shared::AgentError::BootstrapFailed {
                    reason: format!("Failed to build HTTP client: {e}"),
                })?;

        Ok(Self::with_client(http_client, &config.cp_endpoint))
    }

    /// A client over `http_client`, with no attempt pending. `pub` for the
    /// heartbeat loop's tests, which point it at a stub.
    pub fn with_client(http_client: reqwest::Client, cp_endpoint: &str) -> Self {
        Self {
            http_client,
            cp_endpoint: cp_endpoint.to_owned(),
            pending: Mutex::new(None),
            in_doubt: AtomicBool::new(false),
            retired: Mutex::new(None),
            credential: None,
            credential_refused: Mutex::new(None),
            node_revoked: Mutex::new(None),
            failure_transient: AtomicBool::new(false),
        }
    }

    /// Whether the last failed attempt is worth another (CLAIM-75,
    /// 2026-10-15): no connection, a 5xx, or a failure before the request
    /// was sent, as opposed to a 4xx refusal. False before any failure.
    pub fn failure_is_transient(&self) -> bool {
        self.failure_transient.load(Ordering::SeqCst)
    }

    /// The same client, proving `credential` at every enrolment (2026-10-05).
    #[must_use]
    pub fn with_credential(mut self, credential: Option<Credential>) -> Self {
        self.credential = credential;
        self
    }

    /// The control plane's refusal, when an attempt was refused on its
    /// enrolment credential (403 `OCCAM_ERR_018`, 2026-10-05): absent,
    /// unknown, revoked, expired, out of scope or exhausted - the answer does
    /// not say which. No retry changes it: the agent exits
    /// `CREDENTIAL_REFUSED_EXIT_CODE`.
    pub fn credential_refused(&self) -> Option<String> {
        self.credential_refused
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The control plane's refusal, when an attempt was refused because this
    /// node is revoked (403 `OCCAM_ERR_010`, ISS-8, 2026-10-16): the node id
    /// this agent sends belongs to an enclave its tenant revoked. No retry
    /// changes it until an administrator reinstates the node: the agent
    /// exits `CREDENTIAL_REFUSED_EXIT_CODE`, the definitive admission
    /// refusal its unit does not restart.
    pub fn node_revoked(&self) -> Option<String> {
        self.node_revoked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The control plane's refusal, when an attempt was answered that the
    /// policy governing this enclave is retired (403 `OCCAM_ERR_017`,
    /// 2026-10-05). No retry can change it: the bootstrap exits with
    /// `POLICY_RETIRED_EXIT_CODE` and the heartbeat loop stops the agent,
    /// where any other refusal is retried.
    pub fn policy_retired(&self) -> Option<String> {
        self.retired
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Whether an enrolment reached the control plane and its answer was
    /// lost, with no answer since: the certificate this agent presents may
    /// have been superseded and revoked by it. The heartbeat loop then takes
    /// a 401 for that, not for a lost identity, and retries the renewal.
    pub fn renewal_in_doubt(&self) -> bool {
        self.in_doubt.load(Ordering::SeqCst)
    }

    fn pending_slot(&self) -> MutexGuard<'_, Option<EnrolmentKeys>> {
        // Only a panic while holding the lock poisons it, and nothing here
        // panics while holding it; the slot is still a slot.
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The keys of the attempt in doubt, or fresh ones.
    fn keys_for_this_attempt(&self, node_id: &str) -> Result<EnrolmentKeys, occam_shared::AgentError> {
        let kept = self.pending_slot().take();
        if let Some(keys) = kept {
            tracing::info!(
                "Re-sending the key material of an enrolment whose answer did not arrive, so \
                 the key the control plane may have stored is one this agent holds"
            );
            return Ok(keys);
        }
        EnrolmentKeys::generate(node_id)
    }

    /// The certificate this agent presents was accepted (a 2xx heartbeat):
    /// it is not superseded, so the attempt whose answer was lost issued
    /// nothing, and its keys need not be sent again.
    ///
    /// The one window this leaves: a lost attempt still running inside the
    /// control plane when the heartbeat is accepted. The agent gives up on a
    /// request after `http_limits::REQUEST_TIMEOUT` (60 s), and api-gw on
    /// enrollment-svc after 30 s, so by then that attempt has ended there.
    pub fn settle_on_accepted_certificate(&self) {
        if self.in_doubt.swap(false, Ordering::SeqCst) {
            tracing::info!(
                "The presented certificate was accepted: the enrolment whose answer was lost \
                 issued nothing"
            );
            *self.pending_slot() = None;
        }
    }

    /// Record what a failed attempt says, and keep its keys unless the
    /// control plane said nothing was issued - by this attempt *and* by any
    /// earlier one still in doubt.
    fn settle_failure(&self, keys: EnrolmentKeys, delivery: Delivery) {
        match delivery {
            Delivery::Refused => {
                // This attempt issued nothing. An earlier one in doubt is
                // still in doubt (2026-10-05 review): its keys stay, for the
                // next attempt. Otherwise new keys next time.
                if self.in_doubt.load(Ordering::SeqCst) {
                    *self.pending_slot() = Some(keys);
                } else {
                    drop(keys);
                }
            }
            Delivery::Ended => {
                self.in_doubt.store(false, Ordering::SeqCst);
                drop(keys);
            }
            Delivery::NotDelivered => {
                *self.pending_slot() = Some(keys);
            }
            Delivery::Unknown => {
                self.in_doubt.store(true, Ordering::SeqCst);
                *self.pending_slot() = Some(keys);
            }
        }
    }

    /// Execute the full enrollment flow.
    ///
    /// 1. Generate ephemeral ECDSA P-256 keypair - or take back the keys of
    ///    an attempt whose answer was lost (module header)
    /// 2. Build X.509 CSR
    /// 3. Ask the Control Plane for an enrolment nonce
    /// 4. Generate self-quote bound to nonce, CSR and encryption key (v2)
    /// 5. POST to Control Plane `/v1/enroll`, with the tenant's credential
    ///    proved over that binding when this guest holds one (2026-10-05)
    /// 6. Store identity in the cert store
    ///
    /// # Errors
    /// Returns `AgentError::BootstrapFailed` if any step fails.
    pub async fn enroll(
        &self,
        config: &AgentConfig,
        quote_engine: &dyn QuoteEngine,
        cert_store: &CertStore,
    ) -> Result<(Uuid, Uuid), occam_shared::AgentError> {
        self.run(config, quote_engine, cert_store, Route::Enrol)
            .await
            .map_err(|failed| failed.error)
    }

    /// Renew the certificate over mTLS (`POST /v1/enroll/renew`,
    /// 2026-10-05), with `mtls`, the client that presents the certificate
    /// being renewed: it is the authentication, and no credential is sent.
    ///
    /// A control plane that does not serve the route yet (404 or 405 - an
    /// api-gw or a decision-plane guest older than this agent) is not a
    /// refusal: the renewal falls back to `POST /v1/enroll`, with the same
    /// keys and the credential when this guest holds one, and says so.
    ///
    /// # Errors
    /// As [`Self::enroll`].
    pub async fn renew(
        &self,
        config: &AgentConfig,
        quote_engine: &dyn QuoteEngine,
        cert_store: &CertStore,
        mtls: &reqwest::Client,
    ) -> Result<(Uuid, Uuid), occam_shared::AgentError> {
        match self.run(config, quote_engine, cert_store, Route::Renew(mtls)).await {
            Err(failed) if failed.route_missing => {
                tracing::warn!(
                    "The control plane does not serve POST /v1/enroll/renew (an older api-gw): \
                     renewing through POST /v1/enroll instead"
                );
                self.run(config, quote_engine, cert_store, Route::Enrol)
                    .await
                    .map_err(|failed| failed.error)
            }
            other => other.map_err(|failed| failed.error),
        }
    }

    /// Recover this node's identity by attestation (2026-12-21): its
    /// certificate expired (an outage longer than the certificate's life),
    /// so neither the ingress nor the renewal over mTLS takes it any more.
    /// `POST /v1/enroll` over the plain client, with the certificate the
    /// cert store still holds and the proof of its key; the new identity
    /// replaces it in the store on success, nothing restarted.
    ///
    /// # Errors
    ///
    /// As [`Self::enroll`]; [`Self::failure_is_transient`] tells an outage, a
    /// 4xx oCCAM did not write included (retried), from a refusal (the caller
    /// stops, and the restarted agent enrols with its credential). No stored certificate is a refusal.
    pub async fn recover(
        &self,
        config: &AgentConfig,
        quote_engine: &dyn QuoteEngine,
        cert_store: &CertStore,
    ) -> Result<(Uuid, Uuid), occam_shared::AgentError> {
        let (Some(cert_der), Some(private_key)) = (cert_store.cert_der().await, cert_store.private_key_der().await)
        else {
            self.failure_transient.store(false, Ordering::SeqCst);
            return Err(occam_shared::AgentError::BootstrapFailed {
                reason: "no stored certificate to recover with".to_owned(),
            });
        };
        let material = RecoveryMaterial {
            cert_der,
            private_key: Zeroizing::new(private_key),
        };
        self.run(config, quote_engine, cert_store, Route::Recover(&material))
            .await
            .map_err(|failed| failed.error)
    }

    /// One enrolment or renewal through `route`: keys, attempt, settlement,
    /// and the identity stored on success.
    async fn run(
        &self,
        config: &AgentConfig,
        quote_engine: &dyn QuoteEngine,
        cert_store: &CertStore,
        route: Route<'_>,
    ) -> Result<(Uuid, Uuid), AttemptFailed> {
        tracing::info!(
            node_id = %config.node_id,
            tenant_id = ?config.tenant_id,
            route = route.path(),
            credential = ?self.credential.as_ref().map(Credential::id),
            "Starting enrollment flow"
        );

        self.failure_transient.store(false, Ordering::SeqCst);
        let mut keys = self
            .keys_for_this_attempt(&config.node_id)
            .map_err(AttemptFailed::not_delivered)?;
        let attempt = self.attempt(config, quote_engine, &keys, route).await;
        let (response, sent_at) = match attempt {
            Ok(answered) => answered,
            Err(failed) => {
                tracing::warn!(delivery = ?failed.delivery, "Enrolment attempt failed");
                self.failure_transient
                    .store(is_transient(failed.delivery, failed.rate_limited), Ordering::SeqCst);
                self.settle_failure(keys, failed.delivery);
                return Err(failed);
            }
        };
        self.in_doubt.store(false, Ordering::SeqCst);

        // Step 5: Store the identity in memory.
        //
        // Its lifetime is the certificate's own `notAfter − notBefore`,
        // counted on the monotonic clock from the moment the request left
        // (`sent_at`): never `Utc::now() + cert_ttl`, which a clock stepped
        // by NTP afterwards moves (see `cert_lifetime::renewal_due`).
        let validity = certificate_validity(&response.certificate, response.cert_ttl);
        report_clock_skew(&response.certificate);
        let stored = StoredIdentity {
            identity: MtlsIdentity {
                cert_der: response.certificate,
                private_key: std::mem::take(&mut *keys.private_key_der),
                // Kept so this agent can unwrap a released secret. The
                // control plane wraps to the matching public point, which
                // the quote committed to at enrolment.
                encryption_private_key: Some(std::mem::take(&mut *keys.encryption_key_der)),
                // And the X-Wing seed, for a v2 wrap to the key registered
                // beside it (2026-10-24).
                encryption_xwing_seed: Some(*keys.xwing.seed()),
                // And the MLKEM1024-P384 seed, for a v3 wrap (2026-12-02).
                encryption_mlkem1024p384_seed: Some(*keys.mlkem1024p384.seed()),
            },
            enclave_id: response.enclave_id,
            ca_chain_pem: response.ca_cert,
            issued_at: sent_at,
            validity,
        };
        drop(keys);

        let enclave_id = response.enclave_id;
        let tenant_id = response.tenant_id;
        cert_store.store(stored).await;

        tracing::info!(
            enclave_id = %enclave_id,
            tenant_id = %tenant_id,
            validity_secs = validity.as_secs(),
            "Enrollment complete - mTLS identity stored in memory"
        );

        Ok((enclave_id, tenant_id))
    }

    /// The proof of this guest's credential for one attempt, or `None` when
    /// it holds none or the route is the renewal (authenticated by its
    /// certificate) or a recovery (by its last certificate, 2026-12-21). Over the binding v2 - the same 32 bytes the quote
    /// commits to, through `occam_shared::enrolment_binding`, the one
    /// function - so it cannot be lifted onto another CSR, key or nonce.
    fn authorization(
        &self,
        route: Route<'_>,
        nonce: &[u8; NONCE_LEN],
        keys: &EnrolmentKeys,
    ) -> Option<EnrolmentAuthorization> {
        if matches!(route, Route::Renew(_) | Route::Recover(_)) {
            return None;
        }
        let credential = self.credential.as_ref()?;
        let binding = occam_shared::enrolment_binding::enrolment_binding_for(
            nonce,
            &keys.csr_der,
            &keys.encryption_pubkey,
            Some(&keys.xwing_pubkey),
            Some(&keys.mlkem1024p384_pubkey),
        );
        Some(EnrolmentAuthorization {
            credential_id: credential.id(),
            signature: credential.authorize(&binding),
        })
    }

    /// The recovery proof of one attempt on [`Route::Recover`] (2026-12-21):
    /// the last certificate and its key's signature over the same binding the
    /// quote commits to, through `occam_shared::enrolment_recovery`, the one
    /// function. `None` on any other route. A proof that cannot be made (the
    /// key is not the certificate's) is a refusal: no retry makes it.
    fn recovery(
        route: Route<'_>,
        nonce: &[u8; NONCE_LEN],
        keys: &EnrolmentKeys,
    ) -> Result<Option<EnrolmentRecovery>, AttemptFailed> {
        let Route::Recover(material) = route else {
            return Ok(None);
        };
        let binding = occam_shared::enrolment_binding::enrolment_binding_for(
            nonce,
            &keys.csr_der,
            &keys.encryption_pubkey,
            Some(&keys.xwing_pubkey),
            Some(&keys.mlkem1024p384_pubkey),
        );
        let signature = occam_shared::enrolment_recovery::prove(&material.private_key, &material.cert_der, &binding)
            .map_err(|e| AttemptFailed {
                error: occam_shared::AgentError::BootstrapFailed {
                    reason: format!("the recovery proof cannot be made with the stored certificate: {e}"),
                },
                delivery: Delivery::Refused,
                route_missing: false,
                rate_limited: false,
            })?;
        Ok(Some(EnrolmentRecovery {
            certificate: material.cert_der.clone(),
            signature,
        }))
    }

    /// One attempt with `keys`: a nonce, a quote bound to it, a `POST` to
    /// `route`. Returns the answer and the instant the request left.
    async fn attempt(
        &self,
        config: &AgentConfig,
        quote_engine: &dyn QuoteEngine,
        keys: &EnrolmentKeys,
        route: Route<'_>,
    ) -> Result<(EnrollResponse, Instant), AttemptFailed> {
        tracing::debug!(
            csr_len = keys.csr_der.len(),
            "X.509 CSR and keys ready (key material in memory only)"
        );

        // A server nonce for this attempt (2026-09-29). Asked for here, after
        // the keys and just before the quote, so its 300 s cover only the
        // quote and one round trip. A new one on every call: this function
        // is also the renewal, and a nonce is spent by the first enrolment
        // whose quote verifies.
        let nonce = self.fetch_enrolment_nonce(route).await?;

        // The self-quote, bound to the server nonce, the CSR *and* the
        // encryption key.
        //
        // The whole 64-byte block comes from `occam_shared`, not just the
        // binding inside it.
        //
        // Calling `enrolment_binding` and padding here was still one
        // divergence too many: the control plane hashed the bare 32 bytes
        // while this hashed the padded 64. SHA256 of a value is not
        // SHA256 of that value followed by 32 zero bytes. A genuine
        // SEV-SNP report with a verified signature was refused as a
        // report-data mismatch on 2026-09-15 because of exactly that.
        //
        // v2 since 2026-09-29: the control plane refuses the v1 block, which
        // bound no nonce and could be replayed.
        //
        // v3 since 2026-10-24 (lot PQ-2): the X-Wing key beside the P-256
        // one, each length-prefixed, through the choice enrollment-svc makes
        // too (`enrolment_user_data_for`). v4 since 2026-12-02 (lot
        // PQ-4-KEM): the MLKEM1024-P384 key after the X-Wing key.
        let user_data = occam_shared::enrolment_binding::enrolment_user_data_for(
            &nonce,
            &keys.csr_der,
            &keys.encryption_pubkey,
            Some(&keys.xwing_pubkey),
            Some(&keys.mlkem1024p384_pubkey),
        );

        let tee_type = quote_engine.tee_type();
        let quote = quote_engine.generate_quote(&user_data).await.map_err(|e| {
            AttemptFailed::not_delivered(occam_shared::AgentError::BootstrapFailed {
                reason: format!("Self-quote generation failed: {e}"),
            })
        })?;
        tracing::info!(tee_type = %tee_type, quote_len = quote.len(), "Self-attestation quote generated");

        let enroll_request = EnrollRequest {
            quote,
            tenant_id: config.tenant_id,
            node_id: config.node_id.clone(),
            tee_type,
            csr: keys.csr_der.clone(),
            encryption_pubkey: Some(keys.encryption_pubkey.clone()),
            encryption_pubkey_xwing: Some(keys.xwing_pubkey.clone()),
            encryption_pubkey_mlkem1024p384: Some(keys.mlkem1024p384_pubkey.clone()),
            // `None` is the honest value today: the agent has no
            // configuration for a bootstrap token, so it cannot supply one.
            // The consequence is that authenticated auto-provisioning
            // cannot work from the agent side - an enrollment without an
            // explicit tenant reaches the auto-provisioning branch and is
            // refused. Wiring it is known-gaps step 05.
            bootstrap_token: None,
            // The nonce the quote committed to; the control plane checks it,
            // verifies the quote against it, then spends it.
            enrolment_nonce: Some(nonce.to_vec()),
            // The tenant's credential, proved (2026-10-05): what admits this
            // enrolment into the tenant, which is the credential's.
            enrolment_authorization: self.authorization(route, &nonce, keys),
            // The recovery by attestation, on `Route::Recover` only
            // (2026-12-21).
            enrolment_recovery: Self::recovery(route, &nonce, keys)?,
        };

        // Before the request leaves: the certificate's validity starts no
        // earlier than this, on the control plane's clock.
        let sent_at = Instant::now();
        let response = self.post_enroll(&enroll_request, route).await?;
        Ok((response, sent_at))
    }

    /// Ask the Control Plane for an enrolment nonce (`POST /v1/enroll/nonce`).
    ///
    /// Failing here fails the enrolment, as `AttestationClient::fetch_nonce`
    /// fails an attestation: an unreachable control plane is
    /// `ControlPlaneUnreachable`, retried like any enrolment failure by the
    /// caller; a refusal or an unusable answer is `BootstrapFailed`.
    ///
    /// No nonce issues nothing, so every failure here delivered nothing,
    /// but only a 4xx refused this enrolment (CLAIM-75, 2026-10-15): a 5xx
    /// or no connection is transient, and `--claim-once` exits 75 on it. On
    /// a recovery, only a 4xx oCCAM wrote ([`is_undecided_recovery`]).
    async fn fetch_enrolment_nonce(&self, route: Route<'_>) -> Result<[u8; NONCE_LEN], AttemptFailed> {
        let url = format!("{}/v1/enroll/nonce", self.cp_endpoint);
        let resp = self
            .http_client
            .post(&url)
            .send()
            .await
            .map_err(|_| AttemptFailed::not_delivered(occam_shared::AgentError::ControlPlaneUnreachable))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = crate::http_limits::excerpt(resp).await;
            let error = occam_shared::AgentError::BootstrapFailed {
                reason: format!("Enrolment nonce refused by CP: status={status}, body={body}"),
            };
            if is_undecided_recovery(route, status, &body) {
                return Err(AttemptFailed::not_delivered(error));
            }
            return Err(AttemptFailed {
                delivery: if status.is_client_error() {
                    Delivery::Refused
                } else {
                    Delivery::NotDelivered
                },
                error,
                route_missing: false,
                rate_limited: status == reqwest::StatusCode::TOO_MANY_REQUESTS,
            });
        }
        let parsed: EnrollNonceResponse = crate::http_limits::json_capped(resp, crate::http_limits::NONCE_MAX).await.map_err(|e| {
            AttemptFailed::not_delivered(occam_shared::AgentError::BootstrapFailed {
                reason: format!("Enrolment nonce response was not usable: {e}"),
            })
        })?;
        let nonce = enrolment_nonce_from(&parsed).map_err(AttemptFailed::not_delivered)?;
        tracing::debug!(expires_in = parsed.expires_in, "Enrolment nonce obtained");
        Ok(nonce)
    }

    /// POST the enrollment request to the Control Plane, through `route`.
    async fn post_enroll(
        &self,
        request: &EnrollRequest,
        route: Route<'_>,
    ) -> Result<EnrollResponse, AttemptFailed> {
        let url = format!("{}{}", self.cp_endpoint, route.path());
        tracing::debug!(url = %url, "Posting enrollment request");

        // X-Tenant-Id, as well as the body field - on `/v1/enroll` only.
        //
        // enrollment-svc took the tenant from this header and ignored
        // `EnrollRequest.tenant_id` until 2026-10-05. The agent had only
        // ever sent the body field, so `--tenant-id` was inert end to end:
        // the installer accepted it, the config carried it, the request
        // serialised it, and the server read a different place. Every
        // enrolment reached the auto-provisioning branch and was refused.
        // Measured on 2026-09-15 with a real SEV-SNP agent whose quote had
        // already verified successfully.
        //
        // Since 2026-10-05 the tenant is the enrolment credential's, and
        // both are only checked against it; they still name the tenant of
        // an enrolment with no credential during the transition, until the
        // cutover. A renewal sends neither header: its tenant is its
        // certificate's.
        let mut builder = route.client(&self.http_client).post(&url).json(request);
        if let (Some(tenant_id), Route::Enrol) = (request.tenant_id, route) {
            builder = builder.header("X-Tenant-Id", tenant_id.to_string());
        }

        let response = builder.send().await.map_err(|e| AttemptFailed {
            delivery: delivery_of_send_error(e.is_connect()),
            error: occam_shared::AgentError::BootstrapFailed {
                reason: format!("Enrollment request failed: {e}"),
            },
            route_missing: false,
            rate_limited: false,
        })?;

        if !response.status().is_success() {
            let status = response.status();
            let body = crate::http_limits::excerpt(response).await;
            // A renewal route the control plane does not serve: nothing
            // reached enrollment-svc, and `renew` falls back to /v1/enroll.
            if matches!(route, Route::Renew(_))
                && matches!(status, reqwest::StatusCode::NOT_FOUND | reqwest::StatusCode::METHOD_NOT_ALLOWED)
            {
                return Err(AttemptFailed {
                    delivery: Delivery::NotDelivered,
                    error: occam_shared::AgentError::BootstrapFailed {
                        reason: format!("The renewal route is not served: status={status}"),
                    },
                    route_missing: true,
                    rate_limited: false,
                });
            }
            if let Some(refusal) = retired_policy_refusal(status, &body) {
                *self.retired.lock().unwrap_or_else(PoisonError::into_inner) = Some(refusal);
            }
            // Not on a recovery (2026-12-21): a control plane older than the
            // field reads it as an enrolment without a credential and answers
            // 018, and a restart then enrols with the credential this guest
            // holds; taking that 018 as final would exit 79 for nothing.
            if let Some(refusal) = credential_refusal(status, &body).filter(|_| !matches!(route, Route::Recover(_))) {
                *self.credential_refused.lock().unwrap_or_else(PoisonError::into_inner) = Some(refusal);
            }
            if let Some(refusal) = revoked_node_refusal(status, &body) {
                *self.node_revoked.lock().unwrap_or_else(PoisonError::into_inner) = Some(refusal);
            }
            return Err(AttemptFailed {
                delivery: if is_undecided_recovery(route, status, &body) {
                    Delivery::NotDelivered
                } else {
                    delivery_of_status(status, &body)
                },
                error: occam_shared::AgentError::BootstrapFailed {
                    reason: format!("Enrollment rejected by CP: status={status}, body={body}"),
                },
                route_missing: false,
                rate_limited: status == reqwest::StatusCode::TOO_MANY_REQUESTS,
            });
        }

        // A 2xx whose body cannot be read, or is past its bound: the
        // control plane has issued.
        crate::http_limits::json_capped::<EnrollResponse>(response, crate::http_limits::ENROL_ANSWER_MAX).await.map_err(|e| AttemptFailed {
            delivery: Delivery::Unknown,
            error: occam_shared::AgentError::BootstrapFailed {
                reason: format!("Failed to parse enrollment response: {e}"),
            },
            route_missing: false,
            rate_limited: false,
        })
    }
}

/// Where an attempt is posted (2026-10-05): `POST /v1/enroll` with the plain
/// client - a first enrolment, a reboot, a renewal's fallback, a recovery -
/// or `POST /v1/enroll/renew` with the mTLS client that presents the
/// certificate being renewed.
#[derive(Clone, Copy)]
enum Route<'a> {
    /// `POST /v1/enroll`.
    Enrol,
    /// `POST /v1/enroll/renew`, over this client.
    Renew(&'a reqwest::Client),
    /// `POST /v1/enroll` with the plain client, presenting this expired
    /// certificate and the proof of its key instead of the credential
    /// (2026-12-21).
    Recover(&'a RecoveryMaterial),
}

impl<'a> Route<'a> {
    const fn path(self) -> &'static str {
        match self {
            Self::Enrol | Self::Recover(_) => "/v1/enroll",
            Self::Renew(_) => occam_shared::enrolment_credential::RENEWAL_PATH,
        }
    }

    const fn client(self, plain: &'a reqwest::Client) -> &'a reqwest::Client {
        match self {
            Self::Enrol | Self::Recover(_) => plain,
            Self::Renew(mtls) => mtls,
        }
    }
}

/// What a recovery presents (2026-12-21): the last certificate and its key,
/// copied out of the cert store for one attempt. The key is zeroized on drop.
struct RecoveryMaterial {
    cert_der: Vec<u8>,
    private_key: Zeroizing<Vec<u8>>,
}

/// The nonce out of `POST /v1/enroll/nonce`'s answer, if it has the length
/// the binding takes.
///
/// A nonce of any other length is refused here rather than sent: the control
/// plane would refuse it as malformed, one quote later and further from the
/// cause.
///
/// # Errors
///
/// `BootstrapFailed` naming the length received.
fn enrolment_nonce_from(
    resp: &EnrollNonceResponse,
) -> Result<[u8; NONCE_LEN], occam_shared::AgentError> {
    resp.nonce
        .as_slice()
        .try_into()
        .map_err(|_| occam_shared::AgentError::BootstrapFailed {
            reason: format!(
                "Enrolment nonce is {} bytes, expected {NONCE_LEN}",
                resp.nonce.len()
            ),
        })
}

/// How long the certificate the control plane returned is valid.
///
/// Read from the certificate (`notAfter − notBefore`,
/// `cert_lifetime::validity_secs`), which is what every TLS peer will hold
/// the agent to; `cert_ttl`, the response's statement of the same number, is
/// a check on it. Should they differ the shorter wins, so the agent renews
/// early rather than late; a certificate whose dates cannot be read is
/// scheduled on `cert_ttl` alone, and rustls will refuse it anyway.
fn certificate_validity(cert_der: &[u8], cert_ttl: u32) -> Duration {
    let stated = u64::from(cert_ttl);
    match occam_shared::cert_lifetime::validity_secs(cert_der) {
        Some(secs) if secs == stated => Duration::from_secs(secs),
        Some(secs) => {
            tracing::warn!(
                certificate_secs = secs,
                cert_ttl = stated,
                "the certificate's validity and the response's cert_ttl differ; scheduling on the shorter"
            );
            Duration::from_secs(secs.min(stated))
        }
        None => {
            tracing::warn!(
                cert_ttl = stated,
                "the certificate's validity cannot be read; scheduling on cert_ttl"
            );
            Duration::from_secs(stated)
        }
    }
}

/// How far, in seconds, this machine's clock is from the control plane's,
/// read from a certificate signed just now: wall clock minus its
/// `notBefore`. `None` when the certificate's dates cannot be read.
fn clock_offset_secs(cert_der: &[u8], now_unix: i64) -> Option<i64> {
    let (not_before, _) = occam_shared::cert_lifetime::validity_unix(cert_der)?;
    i64::try_from(not_before)
        .ok()
        .map(|nb| now_unix.saturating_sub(nb))
}

/// A skew beyond which the agent says so. Renewal is unaffected (it runs on
/// elapsed time); the operator should still know, since TLS checks the
/// server's certificate against this clock.
const CLOCK_SKEW_WARNING_SECS: i64 = 300;

/// Log the clock skew a freshly signed certificate reveals, when it is large.
fn report_clock_skew(cert_der: &[u8]) {
    if let Some(offset) = clock_offset_secs(cert_der, chrono::Utc::now().timestamp()) {
        if offset.abs() > CLOCK_SKEW_WARNING_SECS {
            tracing::warn!(
                offset_secs = offset,
                "this machine's clock differs from the control plane's; renewal is scheduled on \
                 elapsed time and is unaffected, but fix the clock (NTP)"
            );
        }
    }
}

/// Generate an ephemeral ECDSA P-256 private key.
///
/// Returns the key as PKCS#8 DER bytes.
///
/// SECURITY: The private key exists only in memory. It will be stored inside
/// `MtlsIdentity` (ZeroizeOnDrop) and never written to disk or logged.
fn generate_ephemeral_keypair() -> Result<Vec<u8>, String> {
    use p256::elliptic_curve::Generate as _;

    let secret_key = p256::SecretKey::try_generate()
        .map_err(|e| format!("the system random source failed: {e}"))?;
    let pkcs8_doc = secret_key
        .to_pkcs8_der()
        .map_err(|e| format!("PKCS#8 DER serialization failed: {e}"))?;
    Ok(pkcs8_doc.as_bytes().to_vec())
}

/// The uncompressed SEC1 public point of a PKCS#8 P-256 private key.
///
/// 65 bytes, `0x04 ‖ x ‖ y`, which is the form
/// `occam_shared::secret_wrap` documents and the control plane validates at
/// enrolment.
/// Visible to the rest of the crate since 2026-09-17 (`pub` inside a private
/// module since 2026-09-27, which clippy prefers to `pub(crate)`): `secrets::claim` sends this to a share
/// releaser so that one able to wrap has something to wrap to. Exposed
/// rather than reimplemented - the point has one correct encoding and the
/// control plane validates it at enrolment against exactly this output.
pub fn encryption_public_point(pkcs8_der: &[u8]) -> Result<Vec<u8>, String> {
    use p256::elliptic_curve::sec1::ToSec1Point as _;
    use p256::pkcs8::DecodePrivateKey as _;

    let secret = p256::SecretKey::from_pkcs8_der(pkcs8_der)
        .map_err(|e| format!("PKCS#8 parse failed: {e}"))?;
    Ok(secret
        .public_key()
        .to_sec1_point(false)
        .as_bytes()
        .to_vec())
}

/// Build an X.509 certificate signing request (CSR) in DER format.
///
/// Uses `rcgen` to produce a PKCS#10 CertificationRequest with `CN = node_id`,
/// self-signed with the provided ECDSA P-256 private key (PKCS#8 DER).
///
/// SECURITY: this used to call `self_signed()`, which produces a *certificate*
/// rather than a request. The control plane then treated that certificate as a
/// CSR, so the agent effectively presented an identity it had signed itself.
/// A PKCS#10 carries a self-signature over the request body, which is what
/// proves possession of the private key - and the control plane now verifies
/// it before issuing anything.
fn build_csr(node_id: &str, private_key_der: &[u8]) -> Result<Vec<u8>, String> {
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(private_key_der.to_vec()));
    let key_pair = KeyPair::from_der_and_sign_algo(&key_der, &PKCS_ECDSA_P256_SHA256)
        .map_err(|e| format!("Failed to import key pair into rcgen: {e}"))?;

    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, node_id);
    params.distinguished_name = dn;

    let csr = params
        .serialize_request(&key_pair)
        .map_err(|e| format!("CSR signing failed: {e}"))?;
    Ok(csr.der().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_http::{service_body, RETIRED_MESSAGE, REVOKED_MESSAGE};

    /// The service's answer, read as the service writes it: a JSON array of
    /// integers, not base64 - the shape `EnrollNonceResponse` serialises to
    /// in enrollment-svc, which is the same type.
    #[test]
    fn an_enrolment_nonce_is_read_from_the_services_json() {
        let wire = serde_json::to_string(&EnrollNonceResponse {
            nonce: (0..32).collect(),
            expires_in: 300,
        })
        .expect("serialises");
        assert!(wire.starts_with("{\"nonce\":[0,1,2,"), "{wire}");
        let parsed: EnrollNonceResponse = serde_json::from_str(&wire).expect("parses");
        let nonce = enrolment_nonce_from(&parsed).expect("32 bytes");
        assert_eq!(nonce.to_vec(), (0..32).collect::<Vec<u8>>());
    }

    #[test]
    fn an_enrolment_nonce_of_the_wrong_length_is_refused() {
        for len in [0_usize, 16, 31, 33, 64] {
            let resp = EnrollNonceResponse {
                nonce: vec![7; len],
                expires_in: 300,
            };
            let err = enrolment_nonce_from(&resp).expect_err("refused");
            assert!(err.to_string().contains(&format!("is {len} bytes")), "{err}");
        }
    }

    /// The request carries the nonce, and it serialises where enrollment-svc
    /// reads it: `enrolment_nonce`, a JSON array. An `EnrollRequest` built
    /// without it would be refused 400 by every control plane since
    /// 2026-09-29.
    #[test]
    fn the_enrol_request_carries_the_nonce_on_the_wire() {
        let req = EnrollRequest {
            quote: vec![1],
            tenant_id: None,
            node_id: "n".to_owned(),
            tee_type: occam_shared::TeeType::SevSnp,
            csr: vec![2],
            encryption_pubkey: None,
            encryption_pubkey_xwing: None,
            encryption_pubkey_mlkem1024p384: None,
            bootstrap_token: None,
            enrolment_nonce: Some(vec![9; NONCE_LEN]),
            enrolment_authorization: None,
            enrolment_recovery: None,
        };
        let v = serde_json::to_value(&req).expect("serialises");
        assert_eq!(v["enrolment_nonce"].as_array().map(Vec::len), Some(NONCE_LEN));
    }

    /// On a recovery a 4xx decides only when oCCAM wrote it (2026-12-22): its
    /// error shape and code, a code this agent does not know included. A
    /// first enrolment's 4xx is read as before.
    #[test]
    fn r_agentrecover_only_a_refusal_occam_wrote_decides_a_recovery() {
        let status = |code: u16| reqwest::StatusCode::from_u16(code).expect("status");
        let material = RecoveryMaterial {
            cert_der: Vec::new(),
            private_key: Zeroizing::new(Vec::new()),
        };
        let recover = Route::Recover(&material);
        for body in ["404 page not found", "", "{}", r#"{"error_code":404}"#, r#"{"error_code":"not_found"}"#] {
            assert!(is_undecided_recovery(recover, status(404), body), "{body:?} taken for oCCAM's");
            assert!(!is_undecided_recovery(Route::Enrol, status(404), body), "{body:?}: a first enrolment");
        }
        for code in ["OCCAM_ERR_002", "OCCAM_ERR_999"] {
            let body = format!(r#"{{"error_code":"{code}","message":"m","request_id":"r"}}"#);
            assert!(!is_undecided_recovery(recover, status(403), &body), "{code} not taken for a refusal");
        }
    }

    // ── An answer lost on the way back (2026-10-05) ──────────────────────

    /// A refusal is an answer for this attempt: nothing was issued. A server
    /// error with no code of enrollment-svc's - a 504 from an ingress whose
    /// upstream went on, api-gw's 502 - is not one. A 503 enrollment-svc
    /// wrote before signing anything (`OCCAM_ERR_016`, `OCCAM_ERR_012`)
    /// delivered nothing; a 403 refusing the enclave itself ends it.
    #[test]
    fn a_4xx_settles_an_attempt_and_a_5xx_leaves_it_in_doubt() {
        let status = |code: u16| reqwest::StatusCode::from_u16(code).expect("status");
        let body = |code: &str| format!(r#"{{"error_code":"{code}","message":"m","request_id":"r"}}"#);
        for code in [400_u16, 401, 403, 409, 422] {
            assert_eq!(delivery_of_status(status(code), ""), Delivery::Refused, "{code}");
        }
        assert_eq!(delivery_of_status(status(400), &body("OCCAM_ERR_014")), Delivery::Refused, "a refused nonce");
        assert_eq!(delivery_of_status(status(409), &body("OCCAM_ERR_006")), Delivery::Refused, "a UNIQUE race");
        assert_eq!(delivery_of_status(status(403), &body("OCCAM_ERR_007")), Delivery::Ended, "whitelist withdrawn");
        assert_eq!(delivery_of_status(status(403), &body("OCCAM_ERR_010")), Delivery::Ended, "revoked");
        for code in [500_u16, 502, 503, 504] {
            assert_eq!(delivery_of_status(status(code), ""), Delivery::Unknown, "{code}");
            assert_eq!(delivery_of_status(status(code), "upstream read error"), Delivery::Unknown, "{code}");
        }
        assert_eq!(delivery_of_status(status(503), &body("OCCAM_ERR_016")), Delivery::NotDelivered, "audit refused first");
        assert_eq!(delivery_of_status(status(503), &body("OCCAM_ERR_012")), Delivery::NotDelivered, "nothing revoked yet");
        assert_eq!(delivery_of_status(status(500), &body("OCCAM_ERR_999")), Delivery::Unknown, "an unknown code");
        assert_eq!(delivery_of_send_error(true), Delivery::NotDelivered);
        assert_eq!(delivery_of_send_error(false), Delivery::Unknown, "a timeout after sending");
    }

    fn client() -> EnrollmentClient {
        EnrollmentClient::with_client(reqwest::Client::new(), "https://cp.invalid")
    }

    /// PQ-2 (2026-10-24): the quote commits to the X-Wing key (binding v3),
    /// the request registers it, and the identity keeps its seed. Read in the
    /// production source: `attempt` needs a control plane and a quote engine.
    #[test]
    fn an_enrolment_registers_and_keeps_its_x_wing_key() {
        let source = include_str!("enrollment.rs").replace("\r\n", "\n");
        let production = source.split("#[cfg(test)]").next().expect("the production part");
        let production = production.split_whitespace().collect::<Vec<_>>().join(" ");
        for line in [
            "let user_data = occam_shared::enrolment_binding::enrolment_user_data_for( &nonce, &keys.csr_der, &keys.encryption_pubkey, Some(&keys.xwing_pubkey),",
            "encryption_pubkey_xwing: Some(keys.xwing_pubkey.clone()),",
            "encryption_xwing_seed: Some(*keys.xwing.seed()),",
            // PQ-4-KEM (2026-12-02): the MLKEM1024-P384 key, binding v4.
            "&keys.encryption_pubkey, Some(&keys.xwing_pubkey), Some(&keys.mlkem1024p384_pubkey), ); let tee_type",
            "encryption_pubkey_mlkem1024p384: Some(keys.mlkem1024p384_pubkey.clone()),",
            "encryption_mlkem1024p384_seed: Some(*keys.mlkem1024p384.seed()),",
        ] {
            assert_eq!(production.matches(line).count(), 1, "{line}");
        }
    }

    /// The keys of an attempt whose outcome is unknown are the next
    /// attempt's - the control plane may have stored that encryption key and
    /// certified that CSR's key - and the renewal is in doubt until an answer.
    #[test]
    fn an_attempt_in_doubt_is_retried_with_the_same_keys() {
        let c = client();
        let first = c.keys_for_this_attempt("node").expect("keys");
        let (csr, point) = (first.csr_der.clone(), first.encryption_pubkey.clone());
        let xwing = first.xwing_pubkey.clone();
        assert!(!c.renewal_in_doubt());

        c.settle_failure(first, Delivery::Unknown);
        assert!(c.renewal_in_doubt(), "a lost answer is not in doubt");
        let retry = c.keys_for_this_attempt("node").expect("keys");
        assert_eq!(retry.csr_der, csr, "the retry drew a new CSR: the key the control plane certified is lost");
        assert_eq!(retry.encryption_pubkey, point, "the retry drew a new encryption key: secrets go to a key nobody holds");
        assert_eq!(retry.xwing_pubkey, xwing, "the retry drew a new X-Wing key: v2 secrets go to a key nobody holds");

        // Not delivered this time: still the same keys, still in doubt.
        c.settle_failure(retry, Delivery::NotDelivered);
        assert!(c.renewal_in_doubt(), "a connection that failed settled a lost answer");
        let again = c.keys_for_this_attempt("node").expect("keys");
        assert_eq!(again.csr_der, csr);

        // The enclave refused itself: settled. New keys next time.
        c.settle_failure(again, Delivery::Ended);
        assert!(!c.renewal_in_doubt());
        let fresh = c.keys_for_this_attempt("node").expect("keys");
        assert_ne!(fresh.csr_der, csr, "keys kept after the control plane ended the enclave");

        // Not in doubt, a refusal draws new keys next time.
        let refused_csr = fresh.csr_der.clone();
        c.settle_failure(fresh, Delivery::Refused);
        assert!(!c.renewal_in_doubt());
        let next = c.keys_for_this_attempt("node").expect("keys");
        assert_ne!(next.csr_der, refused_csr, "keys kept after a refusal with nothing in doubt");
    }

    /// The review's sequence (2026-10-05): attempt 1's answer is lost (the
    /// control plane may hold its keys and have revoked the certificate in
    /// use), the retry is refused for its nonce. That refusal says nothing
    /// about attempt 1: the keys stay, the renewal stays in doubt.
    #[test]
    fn a_refused_retry_does_not_settle_a_lost_answer() {
        let c = client();
        let first = c.keys_for_this_attempt("node").expect("keys");
        let (csr, point) = (first.csr_der.clone(), first.encryption_pubkey.clone());
        c.settle_failure(first, Delivery::Unknown);

        let retry = c.keys_for_this_attempt("node").expect("keys");
        c.settle_failure(retry, delivery_of_status(
            reqwest::StatusCode::BAD_REQUEST,
            r#"{"error_code":"OCCAM_ERR_014","message":"nonce expired","request_id":"r"}"#,
        ));
        assert!(c.renewal_in_doubt(), "a refused retry settled the lost answer before it");
        let again = c.keys_for_this_attempt("node").expect("keys");
        assert_eq!(again.csr_der, csr, "a refused retry dropped the keys the control plane may hold");
        assert_eq!(again.encryption_pubkey, point);
        c.settle_failure(again, Delivery::NotDelivered);

        // A heartbeat accepted with the presented certificate settles it.
        c.settle_on_accepted_certificate();
        assert!(!c.renewal_in_doubt(), "an accepted certificate left the renewal in doubt");
        let fresh = c.keys_for_this_attempt("node").expect("keys");
        assert_ne!(fresh.csr_der, csr, "keys kept after the certificate was accepted");
    }

    // ── A retired policy is final (2026-10-05) ───────────────────────────

    /// `OCCAM_ERR_017` in a 4xx is final, and its message is what the agent
    /// logs; every other refusal - a withdrawn measurement, a spent nonce,
    /// a 401 - stays a refusal the caller retries, and a 5xx carrying the
    /// code is not believed.
    #[test]
    fn only_a_retired_policy_refusal_is_final() {
        use occam_shared::types::OccamErrorCode as Code;
        let retired = service_body(Code::PolicyRetired, RETIRED_MESSAGE);
        assert!(retired.contains(r#""error_code":"OCCAM_ERR_017""#), "{retired}");
        for status in [reqwest::StatusCode::FORBIDDEN, reqwest::StatusCode::CONFLICT] {
            assert_eq!(
                retired_policy_refusal(status, &retired).as_deref(),
                Some(RETIRED_MESSAGE),
                "{status}"
            );
        }
        assert_eq!(
            delivery_of_status(reqwest::StatusCode::FORBIDDEN, &retired),
            Delivery::Ended,
            "a retired policy left an earlier attempt in doubt"
        );
        assert_eq!(
            retired_policy_refusal(reqwest::StatusCode::BAD_GATEWAY, &retired),
            None,
            "a 5xx was taken for the service's refusal"
        );
        for (status, code) in [
            (reqwest::StatusCode::FORBIDDEN, Code::MrenclaveNotWhitelisted),
            (reqwest::StatusCode::FORBIDDEN, Code::EnclaveRevoked),
            (reqwest::StatusCode::BAD_REQUEST, Code::ValidationFailed),
            (reqwest::StatusCode::UNAUTHORIZED, Code::CertExpiredOrRevoked),
            (reqwest::StatusCode::SERVICE_UNAVAILABLE, Code::AuditUnavailable),
        ] {
            assert_eq!(
                retired_policy_refusal(status, &service_body(code, "m")),
                None,
                "{status} {code} made final"
            );
        }
        assert_eq!(retired_policy_refusal(reqwest::StatusCode::FORBIDDEN, ""), None);
        assert_eq!(
            retired_policy_refusal(reqwest::StatusCode::FORBIDDEN, &service_body(Code::PolicyRetired, " ")).as_deref(),
            Some("OCCAM_ERR_017"),
            "an empty message left nothing to log"
        );
    }

    fn enrol_request() -> EnrollRequest {
        EnrollRequest {
            quote: vec![1],
            tenant_id: None,
            node_id: "n".to_owned(),
            tee_type: occam_shared::TeeType::SevSnp,
            csr: vec![2],
            encryption_pubkey: None,
            encryption_pubkey_xwing: None,
            encryption_pubkey_mlkem1024p384: None,
            bootstrap_token: None,
            enrolment_nonce: Some(vec![9; NONCE_LEN]),
            enrolment_authorization: None,
            enrolment_recovery: None,
        }
    }

    /// Through the real `post_enroll`, over a socket: the service's 403
    /// `OCCAM_ERR_017` is recorded as final, with its message; its 403
    /// `OCCAM_ERR_007` is not, so that refusal keeps being retried.
    #[tokio::test]
    async fn a_retired_policy_answer_is_recorded_and_another_refusal_is_not() {
        use occam_shared::types::OccamErrorCode as Code;
        let cp = crate::test_http::serve(vec![(
            "/v1/enroll",
            "403 Forbidden",
            service_body(Code::PolicyRetired, RETIRED_MESSAGE),
        )])
        .await;
        let c = EnrollmentClient::with_client(reqwest::Client::new(), &cp.url);
        assert_eq!(c.policy_retired(), None);
        let failed = c.post_enroll(&enrol_request(), Route::Enrol).await.expect_err("refused");
        assert_eq!(failed.delivery, Delivery::Ended);
        assert_eq!(c.policy_retired().as_deref(), Some(RETIRED_MESSAGE));

        let cp = crate::test_http::serve(vec![(
            "/v1/enroll",
            "403 Forbidden",
            service_body(Code::MrenclaveNotWhitelisted, "m"),
        )])
        .await;
        let c = EnrollmentClient::with_client(reqwest::Client::new(), &cp.url);
        let failed = c.post_enroll(&enrol_request(), Route::Enrol).await.expect_err("refused");
        assert_eq!(failed.delivery, Delivery::Ended);
        assert_eq!(c.policy_retired(), None, "a withdrawn measurement was made final");
        assert_eq!(cp.asked(), vec!["/v1/enroll".to_owned()]);
    }

    /// A certificate dated 2001, valid one day: what a machine whose clock
    /// is decades off - or right, and the control plane's wrong - receives.
    fn cert_of_2001(days: u8) -> Vec<u8> {
        let key = rcgen::KeyPair::generate().expect("key");
        let mut params = CertificateParams::new(vec!["agent".to_owned()]).expect("params");
        params.not_before = rcgen::date_time_ymd(2001, 1, 1);
        params.not_after = rcgen::date_time_ymd(2001, 1, 1 + days);
        params.self_signed(&key).expect("certificate").der().to_vec()
    }

    /// The validity comes from the certificate's dates - their difference,
    /// not their position against this machine's clock, which here would
    /// call the certificate twenty-five years expired.
    #[test]
    fn the_validity_is_the_certificates_whatever_the_clock() {
        let der = cert_of_2001(1);
        assert_eq!(certificate_validity(&der, 86_400), Duration::from_secs(86_400));
        // A response claiming longer than the certificate: the certificate.
        assert_eq!(certificate_validity(&der, 999_999), Duration::from_secs(86_400));
        // Shorter: the shorter, so the renewal is early rather than late.
        assert_eq!(certificate_validity(&der, 3_600), Duration::from_secs(3_600));
        // Unreadable: the response's number.
        assert_eq!(certificate_validity(&[1, 2, 3], 14_400), Duration::from_secs(14_400));

        // And the identity built with it is current and not due.
        let store_validity = certificate_validity(&der, 86_400);
        assert!(!occam_shared::cert_lifetime::renewal_due(store_validity.as_secs(), 0));
    }

    #[test]
    fn the_clock_offset_is_the_wall_clock_minus_not_before() {
        let der = cert_of_2001(1);
        assert_eq!(clock_offset_secs(&der, 978_307_200 + 3_600), Some(3_600));
        assert_eq!(clock_offset_secs(&der, 978_307_200 - 60), Some(-60));
        assert_eq!(clock_offset_secs(&[], 0), None);
    }

    #[test]
    fn test_ephemeral_keypair_uniqueness() {
        let priv1 = generate_ephemeral_keypair().expect("keypair 1");
        let priv2 = generate_ephemeral_keypair().expect("keypair 2");
        assert_ne!(priv1, priv2, "private keys must differ");
    }

    #[test]
    fn test_ephemeral_keypair_pkcs8_structure() {
        let priv_der = generate_ephemeral_keypair().expect("keypair");
        // PKCS#8 DER starts with SEQUENCE tag 0x30.
        assert_eq!(priv_der[0], 0x30, "PKCS#8 DER must start with SEQUENCE tag");
    }

    #[test]
    fn test_csr_contains_node_id() {
        let priv_der = generate_ephemeral_keypair().expect("keypair");
        let csr_der = build_csr("test-node-42", &priv_der).expect("CSR");
        // DER embeds UTF-8 strings verbatim so the bytes are findable.
        let found = csr_der
            .windows("test-node-42".len())
            .any(|w| w == b"test-node-42");
        assert!(found, "CSR DER must contain the node_id as a UTF-8 string");
    }

    #[test]
    fn test_csr_hash_binding() {
        let priv_der = generate_ephemeral_keypair().expect("keypair");
        let csr = build_csr("node-1", &priv_der).expect("CSR");
        // Spelled out rather than imported: production code here calls
        // `enrolment_binding` now, so a bare `crypto` import would be
        // unused outside this test.
        let hash = occam_shared::crypto::sha256(&csr);
        let hash2 = occam_shared::crypto::sha256(&csr);
        assert_eq!(hash, hash2);
        assert_eq!(hash.len(), 32);
    }

    #[test]
    fn test_csr_is_valid_der() {
        let priv_der = generate_ephemeral_keypair().expect("keypair");
        let csr_der = build_csr("my-node", &priv_der).expect("CSR");
        assert!(!csr_der.is_empty(), "csr_der is empty");
        assert_eq!(
            csr_der[0], 0x30,
            "CSR DER must start with SEQUENCE tag (0x30)"
        );
    }

    // ── The tenant's credential and the renewal over mTLS (2026-10-05) ───

    /// The vector of `occam_shared::enrolment_credential` (and of the SDK):
    /// a credential string as the tenant's tool writes it.
    fn a_credential() -> Credential {
        Credential::parse(
            "occam-ec1.0193a5b0-7c1e-7d2f-8a3b-4c5d6e7f8091.AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA",
        )
        .expect("a credential")
    }

    /// The proof is over the binding the quote commits to - v3 since
    /// 2026-10-24, the X-Wing key beside the P-256 one - so the service,
    /// recomputing it from the nonce, the CSR and the keys, verifies it - and
    /// is not sent on a renewal over mTLS.
    #[test]
    fn the_proof_is_over_the_quotes_binding_and_absent_from_a_renewal() {
        let credential = a_credential();
        let public = credential.public_key();
        let id = credential.id();
        let c = client().with_credential(Some(credential));
        let keys = c.keys_for_this_attempt("node").expect("keys");
        let nonce = [9_u8; NONCE_LEN];
        let auth = c.authorization(Route::Enrol, &nonce, &keys).expect("a proof");
        assert_eq!(auth.credential_id, id);
        // v4 since 2026-12-02 (lot PQ-4-KEM): the MLKEM1024-P384 key after
        // the X-Wing key.
        let binding = occam_shared::enrolment_binding::enrolment_binding_v4(
            &nonce,
            &keys.csr_der,
            &keys.encryption_pubkey,
            &keys.xwing_pubkey,
            &keys.mlkem1024p384_pubkey,
        );
        assert_eq!(keys.xwing_pubkey, keys.xwing.public_key());
        assert_eq!(keys.xwing_pubkey.len(), occam_shared::secret_wrap::XWING_PUBKEY_LEN);
        assert_eq!(keys.mlkem1024p384_pubkey, keys.mlkem1024p384.public_key());
        assert_eq!(keys.mlkem1024p384_pubkey.len(), occam_shared::secret_wrap::MLKEM1024P384_PUBKEY_LEN);
        occam_shared::enrolment_credential::verify(
            &public,
            &occam_shared::enrolment_credential::authorization_input(id, &binding),
            &auth.signature,
        )
        .expect("the service's check of the proof");
        let mtls = reqwest::Client::new();
        assert!(c.authorization(Route::Renew(&mtls), &nonce, &keys).is_none(), "a credential sent on a renewal");
        assert!(client().authorization(Route::Enrol, &nonce, &keys).is_none(), "a proof without a credential");
    }

    /// `OCCAM_ERR_018` in a 4xx is final and recorded; in a 5xx, or another
    /// code, it is not.
    #[tokio::test]
    async fn a_credential_refusal_is_final_and_recorded() {
        use occam_shared::types::OccamErrorCode as Code;
        let body = service_body(Code::EnrolmentCredentialRefused, "not authorised");
        assert_eq!(delivery_of_status(reqwest::StatusCode::FORBIDDEN, &body), Delivery::Ended);
        assert_eq!(credential_refusal(reqwest::StatusCode::BAD_GATEWAY, &body), None);
        assert_eq!(
            credential_refusal(reqwest::StatusCode::FORBIDDEN, &service_body(Code::MrenclaveNotWhitelisted, "m")),
            None
        );
        let cp = crate::test_http::serve(vec![("/v1/enroll", "403 Forbidden", body)]).await;
        let c = EnrollmentClient::with_client(reqwest::Client::new(), &cp.url);
        let failed = c
            .post_enroll(&enrol_request(), Route::Enrol)
            .await
            .expect_err("refused");
        assert_eq!(failed.delivery, Delivery::Ended);
        assert_eq!(c.credential_refused().as_deref(), Some("not authorised"));
        assert_eq!(c.policy_retired(), None);
    }

    /// A control plane that does not serve the renewal route: the renewal
    /// goes to `/v1/enroll`, with the same keys, and succeeds there.
    #[tokio::test]
    async fn a_renewal_route_not_served_falls_back_to_enrol() {
        let nonce = serde_json::to_string(&EnrollNonceResponse {
            nonce: vec![7; NONCE_LEN],
            expires_in: 300,
        })
        .expect("serialises");
        let answer = serde_json::to_string(&EnrollResponse {
            enclave_id: Uuid::new_v4(),
            tenant_id: Uuid::new_v4(),
            certificate: cert_of_2001(1),
            ca_cert: Vec::new(),
            cert_ttl: 86_400,
        })
        .expect("serialises");
        let cp = crate::test_http::serve(vec![
            ("/v1/enroll/nonce", "200 OK", nonce),
            ("/v1/enroll/renew", "405 Method Not Allowed", "{}".to_owned()),
            ("/v1/enroll", "200 OK", answer),
        ])
        .await;
        let config = AgentConfig {
            cp_endpoint: cp.url.clone(),
            region: "eu-west-gra".to_owned(),
            tenant_id: None,
            node_id: "node".to_owned(),
            tee_type_override: None,
            gpu_count: None,
            heartbeat_interval_secs: 60,
            skip_preflight: true,
            ca_cert_path: None,
            secrets: Vec::new(),
            optional_secrets: Vec::new(),
            weights_secret: None,
            refresh_secrets: Vec::new(),
            secret_refresh_secs: crate::config::DEFAULT_SECRET_REFRESH_SECS,
            share_releaser_url: None,
            secret_source: crate::config::SecretSource::ControlPlane,
            okms: None,
            secret_commitments: occam_shared::key_commitment::Commitments::default(),
            k8s_secrets: std::sync::Arc::default(),
            split_values: std::sync::Arc::default(),
            agent_socket: None,
            agent_socket_group: None,
            pod_socket: None,
            pod_cri_reader: None,
            pod_join_file: None,
            pod_join_pin_file: None,
            pod_allowlist: String::new(),
            pod_decision_dir: None,
            k8s_wg_socket: None,
            k8s_wg_socket_group: None,
            dp_snp_min_tcb: None,
            csi_socket: None,
            csi_socket_group: None,
            enrolment_credential_file: String::new(),
        };
        let engine = crate::quote_engine::MockQuoteEngine::new(occam_shared::TeeType::SevSnp);
        let store = CertStore::new();
        let c = EnrollmentClient::with_client(reqwest::Client::new(), &cp.url);
        c.renew(&config, &engine, &store, &reqwest::Client::new())
            .await
            .expect("renewed through the fallback");
        assert_eq!(
            cp.asked(),
            ["/v1/enroll/nonce", "/v1/enroll/renew", "/v1/enroll/nonce", "/v1/enroll"],
            "mTLS first, then the fallback"
        );
        assert!(store.enclave_id().await.is_some());
    }

    /// An enclave configured composite enrols under its composite type, with
    /// no GPU field - an enrolment stays CPU only (AI-EVD-04, AI-EVD-05) -
    /// and a refusal of its enrolment (`400 OCCAM_ERR_001`) is an ordinary
    /// failure: neither a retired policy nor a refused credential. The
    /// service refused the composite type itself from B300-03b until
    /// B300-13, which enrols a composite on its CPU quote; the refusal here
    /// is the one any quote that does not verify gets.
    #[tokio::test]
    async fn a_composite_enclave_enrols_under_its_composite_type() {
        use occam_shared::types::OccamErrorCode as Code;
        use occam_shared::TeeType;

        let nonce = serde_json::to_string(&EnrollNonceResponse {
            nonce: vec![7; NONCE_LEN],
            expires_in: 300,
        })
        .expect("serialises");
        assert_eq!(
            occam_shared::tee_type_refusal::refusal(TeeType::SevSnpWithNvidiaGpu),
            None,
            "a composite is enrolled on its CPU quote since B300-13"
        );
        let sentence = "Verification failed: the quote does not verify".to_owned();
        let cp = crate::test_http::serve(vec![
            ("/v1/enroll/nonce", "200 OK", nonce),
            ("/v1/enroll", "400 Bad Request", service_body(Code::MalformedQuote, &sentence)),
        ])
        .await;
        let mut config = crate::test_http::agent_config(&cp.url);
        config.tee_type_override = Some(TeeType::SevSnpWithNvidiaGpu);
        config.gpu_count = Some(2);
        let engine = crate::quote_engine::Composite::new(
            Box::new(crate::quote_engine::MockQuoteEngine::new(TeeType::SevSnp)),
            TeeType::SevSnpWithNvidiaGpu,
        )
        .expect("a composite engine");
        let c = EnrollmentClient::with_client(reqwest::Client::new(), &cp.url);
        c.enroll(&config, &engine, &CertStore::new())
            .await
            .expect_err("refused by the service");
        assert_eq!(cp.asked(), ["/v1/enroll/nonce", "/v1/enroll"]);
        let body = cp.body_of("/v1/enroll").expect("an enrolment body");
        assert_eq!(body["tee_type"], "SEV_SNP_WITH_NVIDIA_GPU");
        let keys: Vec<&String> = body.as_object().expect("an object").keys().collect();
        assert!(
            !keys.iter().any(|k| k.contains("gpu") || k.contains("co_attestation")),
            "an enrolment carried a GPU field: {keys:?}"
        );
        assert_eq!(c.policy_retired(), None);
        assert_eq!(c.credential_refused(), None);
        assert_eq!(c.node_revoked(), None);
    }

    // ── A revoked node is final (ISS-8, GitHub issue #8, 2026-10-16) ─────

    /// `OCCAM_ERR_010` in a 4xx is recorded with its message; the same
    /// message under another code (`OCCAM_ERR_002`, which enrollment-svc
    /// writes "Enclave revoked" too), another code, a 5xx, or no body, is
    /// not. The two other final refusals do not take it for theirs, and it
    /// stays a refusal of the enclave itself, never transient.
    #[test]
    fn only_a_revoked_node_refusal_is_recorded_by_its_code() {
        use occam_shared::types::OccamErrorCode as Code;
        let revoked = service_body(Code::EnclaveRevoked, REVOKED_MESSAGE);
        assert!(revoked.contains(r#""error_code":"OCCAM_ERR_010""#), "{revoked}");
        for status in [
            reqwest::StatusCode::FORBIDDEN,
            reqwest::StatusCode::CONFLICT,
            reqwest::StatusCode::BAD_REQUEST,
        ] {
            assert_eq!(
                revoked_node_refusal(status, &revoked).as_deref(),
                Some(REVOKED_MESSAGE),
                "{status}"
            );
        }
        assert_eq!(
            revoked_node_refusal(reqwest::StatusCode::BAD_GATEWAY, &revoked),
            None,
            "a 5xx was taken for the service's refusal"
        );
        assert_eq!(
            revoked_node_refusal(
                reqwest::StatusCode::FORBIDDEN,
                &service_body(Code::CertExpiredOrRevoked, REVOKED_MESSAGE)
            ),
            None,
            "OCCAM_ERR_002 read as a revoked node by its message"
        );
        for (status, code) in [
            (reqwest::StatusCode::FORBIDDEN, Code::EnrolmentCredentialRefused),
            (reqwest::StatusCode::FORBIDDEN, Code::PolicyRetired),
            (reqwest::StatusCode::FORBIDDEN, Code::MrenclaveNotWhitelisted),
            (reqwest::StatusCode::UNAUTHORIZED, Code::CertExpiredOrRevoked),
            (reqwest::StatusCode::SERVICE_UNAVAILABLE, Code::KmsUnavailable),
            (reqwest::StatusCode::TOO_MANY_REQUESTS, Code::RateLimited),
        ] {
            assert_eq!(
                revoked_node_refusal(status, &service_body(code, "m")),
                None,
                "{status} {code} read as a revoked node"
            );
        }
        assert_eq!(revoked_node_refusal(reqwest::StatusCode::FORBIDDEN, ""), None);
        assert_eq!(
            revoked_node_refusal(reqwest::StatusCode::FORBIDDEN, &service_body(Code::EnclaveRevoked, " "))
                .as_deref(),
            Some("OCCAM_ERR_010"),
            "an empty message left nothing to log"
        );
        assert_eq!(retired_policy_refusal(reqwest::StatusCode::FORBIDDEN, &revoked), None);
        assert_eq!(credential_refusal(reqwest::StatusCode::FORBIDDEN, &revoked), None);
        assert_eq!(
            delivery_of_status(reqwest::StatusCode::FORBIDDEN, &revoked),
            Delivery::Ended,
            "a revoked node left an earlier attempt in doubt"
        );
    }

    /// The enrolment nonce, as enrollment-svc answers it.
    fn a_nonce() -> String {
        serde_json::to_string(&EnrollNonceResponse {
            nonce: vec![7; NONCE_LEN],
            expires_in: 300,
        })
        .expect("serialises")
    }

    /// A client that enrolled against a stub answering `route` with
    /// `status` and `body`, through `enroll` or `renew` (`renewal`), and
    /// what the stub was asked.
    async fn refused_by(route: &'static str, status: &'static str, body: String, renewal: bool) -> (EnrollmentClient, Vec<String>) {
        let cp = crate::test_http::serve(vec![("/v1/enroll/nonce", "200 OK", a_nonce()), (route, status, body)]).await;
        let config = crate::test_http::agent_config(&cp.url);
        let engine = crate::quote_engine::MockQuoteEngine::new(occam_shared::TeeType::SevSnp);
        let c = EnrollmentClient::with_client(reqwest::Client::new(), &cp.url);
        let store = CertStore::new();
        let failed = if renewal {
            c.renew(&config, &engine, &store, &reqwest::Client::new()).await
        } else {
            c.enroll(&config, &engine, &store).await
        };
        assert!(failed.is_err(), "{route} answered {status} and the enrolment passed");
        (c, cp.asked())
    }

    /// Through the real `enroll` and `renew`, over a socket: 403
    /// `OCCAM_ERR_010` is recorded as a revoked node, at enrolment and at a
    /// renewal over mTLS (which does not fall back to `/v1/enroll` on it),
    /// and it is not transient; `OCCAM_ERR_002`, which shares its message,
    /// is not final, at enrolment or at a renewal (401 or 403); the
    /// credential's and the retired policy's refusals, a withdrawn
    /// measurement, a 503 and a 429 are read as they were.
    #[tokio::test]
    async fn a_revoked_node_answer_is_final_and_the_others_unchanged() {
        use occam_shared::types::OccamErrorCode as Code;
        let revoked = service_body(Code::EnclaveRevoked, REVOKED_MESSAGE);

        let (c, _) = refused_by("/v1/enroll", "403 Forbidden", revoked.clone(), false).await;
        assert_eq!(c.node_revoked().as_deref(), Some(REVOKED_MESSAGE));
        assert_eq!(c.credential_refused(), None);
        assert_eq!(c.policy_retired(), None);
        assert!(!c.failure_is_transient(), "a revoked node read as transient");

        let (c, asked) = refused_by("/v1/enroll/renew", "403 Forbidden", revoked, true).await;
        assert_eq!(c.node_revoked().as_deref(), Some(REVOKED_MESSAGE), "a renewal's refusal not recorded");
        assert!(!c.failure_is_transient());
        assert_eq!(asked, ["/v1/enroll/nonce", "/v1/enroll/renew"], "the renewal fell back on a revoked node");

        // `OCCAM_ERR_002`, a certificate expired or revoked, carries the same
        // message and is not final: a certificate revoked without its
        // enclave (one serial, or a CA rotated after a compromise) is
        // recovered by enrolling again. Through the real `enroll` and
        // `renew`, 401 and 403, nothing is recorded as a final refusal.
        for (route, status, renewal) in [
            ("/v1/enroll", "403 Forbidden", false),
            ("/v1/enroll/renew", "401 Unauthorized", true),
            ("/v1/enroll/renew", "403 Forbidden", true),
        ] {
            let (c, _) = refused_by(route, status, service_body(Code::CertExpiredOrRevoked, REVOKED_MESSAGE), renewal).await;
            assert_eq!(
                (c.node_revoked(), c.credential_refused(), c.policy_retired()),
                (None, None, None),
                "{route} {status} OCCAM_ERR_002 read as a final refusal"
            );
        }

        let (c, _) = refused_by(
            "/v1/enroll",
            "403 Forbidden",
            service_body(Code::EnrolmentCredentialRefused, "not authorised"),
            false,
        )
        .await;
        assert_eq!(c.credential_refused().as_deref(), Some("not authorised"));
        assert_eq!(c.node_revoked(), None);

        let (c, _) = refused_by("/v1/enroll", "403 Forbidden", service_body(Code::PolicyRetired, RETIRED_MESSAGE), false).await;
        assert_eq!(c.policy_retired().as_deref(), Some(RETIRED_MESSAGE));
        assert_eq!(c.node_revoked(), None);

        let (c, _) = refused_by(
            "/v1/enroll",
            "403 Forbidden",
            service_body(Code::MrenclaveNotWhitelisted, "not whitelisted"),
            false,
        )
        .await;
        assert_eq!((c.node_revoked(), c.credential_refused(), c.policy_retired()), (None, None, None));
        assert!(!c.failure_is_transient());

        for (status, body) in [
            ("503 Service Unavailable", service_body(Code::KmsUnavailable, "unavailable")),
            ("429 Too Many Requests", service_body(Code::RateLimited, "slow down")),
        ] {
            let (c, _) = refused_by("/v1/enroll", status, body, false).await;
            assert!(c.failure_is_transient(), "{status} no longer transient");
            assert_eq!(c.node_revoked(), None, "{status}");
        }
    }
}
