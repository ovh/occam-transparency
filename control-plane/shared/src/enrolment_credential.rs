//! The credential a tenant issues to admit an enrolment into it (2026-10-05).
//!
//! # What it closes
//!
//! Until this module the tenant an agent enrolled into was the one its
//! `X-Tenant-Id` header named, and admission was by measurement alone: a
//! measurement anyone can reproduce - the public lab image - was a credential
//! for every tenant whose whitelist held it, on any SEV-SNP or TDX host (audit
//! of 2026-10-03, medium finding). Worse, a re-enrolment of a known node
//! re-issued the enclave's certificate and replaced its encryption key on the
//! same three client-asserted facts, so a copy of the public image naming a
//! known `node_id` took over the enclave.
//!
//! # The shape: a key the tenant holds, not a bearer secret
//!
//! The tenant draws a P-256 key **on its own machine** and registers only the
//! public half. The private scalar travels to the guest **outside** its
//! measurement - a credentials disk, cloud-init, an installer file - in one
//! string, [`Credential::parse`]'s format:
//!
//! ```text
//! occam-ec1.<credential id, a lowercase hyphenated UUID>.<base64url, no padding, of the 32-byte scalar>
//! ```
//!
//! The agent proves possession by signing [`authorization_input`]: the
//! credential id and the 32-byte enrolment binding v2
//! (`enrolment_binding::enrolment_binding_v2`), which the quote commits to as
//! well. A signature therefore cannot be lifted onto another CSR, another
//! encryption key or another nonce, and the nonce is spent once. Nothing on
//! the wire, in a log or in the database can enrol: the service stores public
//! keys only.
//!
//! # What the tenant signs
//!
//! For a tenant that signs (gate 2: a key on `whitelist_keys`), the service
//! accepts a credential only with the tenant's signature over
//! [`tenant_signing_input`], checked at registration **and at every
//! enrolment**, against the tenant key the chain holds - the lesson of audit
//! H1: a row the application's database role can write is not trusted alone.
//!
//! ```text
//! signed = "occam/enrolment-credential/ecdsa-p256/v1\0"
//!        ‖ tenant_id (16) ‖ credential_id (16) ‖ public_key (65, SEC1 uncompressed)
//!        ‖ expires_at (i64 BE, Unix seconds) ‖ max_nodes (u32 BE, 0 = no bound)
//!        ‖ count (u32 BE) ‖ (len ‖ digest)…      Measurement::encode_into, sorted, deduplicated
//! ```
//!
//! An empty measurement list means "whatever the tenant's whitelist admits".
//! The label is not signed: it names, it decides nothing.
//!
//! # Independent halves
//!
//! This is the service and agent half. `occam.enrolment_credential` in the
//! Python SDK is the customer half, written from this documentation; both
//! test suites carry the same vectors, computed by a throwaway script with
//! `hashlib`, `struct` and `cryptography` outside both.
//!
//! # The transition
//!
//! A tenant created from 2026-10-05 requires a credential
//! ([`default_enrolment_credential_required`]); an existing one is not
//! required to until it turns the setting on, or until the cutover
//! ([`DEFAULT_CUTOVER_UNIX`], 2026-12-01T00:00:00Z, overridable by
//! `OCCAM_ENROLMENT_CREDENTIAL_CUTOVER`), after which every tenant is.
//! [`required`] is the one answer to "is a credential required?".
//!
//! Standalone: `p256`, `base64`, `uuid` and this crate's `Measurement`. Not
//! built since 2026-10-05.

use base64::Engine as _;
use p256::ecdsa::signature::{Signer as _, Verifier as _};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use uuid::Uuid;

use crate::measurement::Measurement;

/// The first field of a credential string; the version of its format.
pub const CREDENTIAL_PREFIX: &str = "occam-ec1";

/// Domain of the tenant's signature over a credential. Never shared.
pub const DOMAIN_TENANT: &[u8] = b"occam/enrolment-credential/ecdsa-p256/v1\0";

/// Domain of the agent's proof of possession at enrolment. Never shared.
pub const DOMAIN_AUTHORIZATION: &[u8] = b"occam/enrolment-auth/v1\0";

/// An uncompressed SEC1 P-256 point: `0x04 ‖ X ‖ Y`.
pub const PUBLIC_KEY_LEN: usize = 65;

/// The longest DER ECDSA P-256 signature.
pub const MAX_SIGNATURE_LEN: usize = 72;

/// The longest a credential may live: one year. An expiry is required, and
/// "never" is not one.
pub const MAX_LIFETIME_SECS: i64 = 365 * 86_400;

/// 2026-12-01T00:00:00Z: from then every tenant requires a credential and
/// api-gw no longer relays `X-Tenant-Id`.
pub const DEFAULT_CUTOVER_UNIX: i64 = 1_796_083_200;

/// The variable that moves the cutover: RFC 3339 or Unix seconds.
pub const CUTOVER_ENV: &str = "OCCAM_ENROLMENT_CREDENTIAL_CUTOVER";

/// The variable the agent reads the credential file's path from.
pub const FILE_ENV: &str = "OCCAM_ENROLMENT_CREDENTIAL_FILE";

/// Where the agent looks when [`FILE_ENV`] is unset.
pub const DEFAULT_FILE: &str = "/etc/occam/enrolment.credential";

/// The agent route of a renewal over mTLS (2026-10-05).
///
/// The agent Ingress asks a client certificate on it, api-gw admits the
/// certificate and relays to enrollment-svc's `/enroll/renew`. No credential
/// is asked there.
pub const RENEWAL_PATH: &str = "/v1/enroll/renew";

/// The header api-gw writes the authenticated enclave id of a renewal in,
/// and enrollment-svc reads behind the internal token. One spelling for both.
pub const RENEWAL_ENCLAVE_HEADER: &str = "x-occam-renewal-enclave-id";

/// The header for the authenticated tenant of a renewal; see
/// [`RENEWAL_ENCLAVE_HEADER`].
pub const RENEWAL_TENANT_HEADER: &str = "x-occam-renewal-tenant-id";

/// Whether a tenant requires a credential when nothing says otherwise.
///
/// `true`: the column default for a tenant created from 2026-10-05. Tenants
/// that existed before keep `false` (the column was added `DEFAULT false`
/// on the databases of then, then given this default). api-gw, the schema, the
/// dashboard and the SDK follow this one value.
#[must_use]
pub const fn default_enrolment_credential_required() -> bool {
    true
}

/// Why a credential, or a signature over one, is not usable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialError {
    /// The string is not `occam-ec1.<uuid>.<scalar>`; the text says which part.
    Format(&'static str),
    /// A public key that is not a 65-byte uncompressed P-256 point.
    PublicKey,
    /// `max_nodes` of 0: "no bound" is written as `None`.
    MaxNodes,
    /// A signature that is neither DER nor 64-byte `r ‖ s`.
    SignatureEncoding,
    /// The signature does not verify.
    SignatureMismatch,
}

impl std::fmt::Display for CredentialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Format(what) => write!(f, "not an enrolment credential: {what}"),
            Self::PublicKey => f.write_str("the public key is not a 65-byte uncompressed P-256 point"),
            Self::MaxNodes => f.write_str("max_nodes is at least 1; omit it for no bound"),
            Self::SignatureEncoding => f.write_str("the signature is neither DER nor 64-byte r||s"),
            Self::SignatureMismatch => f.write_str("the signature does not verify"),
        }
    }
}

impl std::error::Error for CredentialError {}

/// A credential as the guest holds it: its id and its private key.
///
/// SECURITY: the key is zeroized on drop (`SigningKey` is `ZeroizeOnDrop`),
/// and `Debug` prints the id only.
pub struct Credential {
    id: Uuid,
    key: SigningKey,
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credential").field("id", &self.id).finish_non_exhaustive()
    }
}

impl Credential {
    /// Read a credential string; surrounding whitespace (a trailing newline
    /// in a file) is ignored, anything else is refused.
    ///
    /// # Errors
    ///
    /// [`CredentialError::Format`] naming the part that is wrong.
    pub fn parse(text: &str) -> Result<Self, CredentialError> {
        let mut parts = text.trim().split('.');
        let (Some(prefix), Some(id), Some(scalar), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(CredentialError::Format("three dot-separated fields are expected"));
        };
        if prefix != CREDENTIAL_PREFIX {
            return Err(CredentialError::Format("the first field is not occam-ec1"));
        }
        let not_canonical = CredentialError::Format("the id is not a lowercase hyphenated UUID");
        let parsed = Uuid::parse_str(id).map_err(|_| not_canonical)?;
        let mut buf = Uuid::encode_buffer();
        if &*parsed.hyphenated().encode_lower(&mut buf) != id {
            return Err(not_canonical);
        }
        let id = parsed;
        let raw = zeroize::Zeroizing::new(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(scalar)
                .map_err(|_| CredentialError::Format("the key is not unpadded base64url"))?,
        );
        if raw.len() != 32 {
            return Err(CredentialError::Format("the key is not 32 bytes"));
        }
        let key = SigningKey::from_slice(&raw)
            .map_err(|_| CredentialError::Format("the key is not a P-256 scalar"))?;
        Ok(Self { id, key })
    }

    /// The credential's id: the row the service looks it up by.
    #[must_use]
    pub const fn id(&self) -> Uuid {
        self.id
    }

    /// The public key the tenant registered, uncompressed SEC1.
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        self.key
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec()
    }

    /// The proof of possession for one enrolment: a DER signature over
    /// [`authorization_input`] of this credential and `binding`.
    #[must_use]
    pub fn authorize(&self, binding: &[u8; 32]) -> Vec<u8> {
        let sig: Signature = self.key.sign(&authorization_input(self.id, binding));
        sig.to_der().as_bytes().to_vec()
    }
}

/// What the agent signs: the credential id and the enrolment binding v2.
#[must_use]
pub fn authorization_input(credential_id: Uuid, binding: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(DOMAIN_AUTHORIZATION.len() + 16 + 32);
    out.extend_from_slice(DOMAIN_AUTHORIZATION);
    out.extend_from_slice(credential_id.as_bytes());
    out.extend_from_slice(binding);
    out
}

/// What the tenant signs for one credential. See the module documentation.
///
/// `max_nodes` is `None` for no bound; `measurements` empty for the tenant's
/// whitelist. The measurements are sorted by their encoding and deduplicated,
/// so the same set gives the same bytes in whatever order it arrives.
///
/// # Errors
///
/// [`CredentialError::PublicKey`] for a key that is not 65 bytes starting
/// with 0x04, [`CredentialError::MaxNodes`] for `Some(0)`.
pub fn tenant_signing_input(
    tenant_id: Uuid,
    credential_id: Uuid,
    public_key: &[u8],
    expires_at: i64,
    max_nodes: Option<u32>,
    measurements: &[Measurement],
) -> Result<Vec<u8>, CredentialError> {
    if public_key.len() != PUBLIC_KEY_LEN || public_key[0] != 0x04 {
        return Err(CredentialError::PublicKey);
    }
    if max_nodes == Some(0) {
        return Err(CredentialError::MaxNodes);
    }
    let mut encoded: Vec<Vec<u8>> = measurements
        .iter()
        .map(|m| {
            let mut e = Vec::with_capacity(49);
            m.encode_into(&mut e);
            e
        })
        .collect();
    encoded.sort();
    encoded.dedup();
    // At most a few thousand entries can reach here (the request body is
    // capped), so the count always fits.
    let count = u32::try_from(encoded.len())
        .map_err(|_| CredentialError::Format("more measurements than a u32 counts"))?;
    let mut out = Vec::with_capacity(DOMAIN_TENANT.len() + 16 + 16 + PUBLIC_KEY_LEN + 16 + encoded.len() * 49);
    out.extend_from_slice(DOMAIN_TENANT);
    out.extend_from_slice(tenant_id.as_bytes());
    out.extend_from_slice(credential_id.as_bytes());
    out.extend_from_slice(public_key);
    out.extend_from_slice(&expires_at.to_be_bytes());
    out.extend_from_slice(&max_nodes.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());
    for e in encoded {
        out.extend_from_slice(&e);
    }
    Ok(out)
}

/// Verify an ECDSA P-256 / SHA-256 signature, DER or 64-byte `r ‖ s`.
///
/// # Errors
///
/// [`CredentialError`] naming what failed.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), CredentialError> {
    if signature.len() > MAX_SIGNATURE_LEN {
        return Err(CredentialError::SignatureEncoding);
    }
    let key = VerifyingKey::from_sec1_bytes(public_key).map_err(|_| CredentialError::PublicKey)?;
    let sig = Signature::from_slice(signature)
        .or_else(|_| Signature::from_der(signature))
        .map_err(|_| CredentialError::SignatureEncoding)?;
    key.verify(message, &sig)
        .map_err(|_| CredentialError::SignatureMismatch)
}

/// A credential as the service stores it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredCredential {
    /// The credential id.
    pub id: Uuid,
    /// The tenant the credential admits into: the tenant of the enrolment.
    pub tenant_id: Uuid,
    /// The public key, 65 bytes.
    pub public_key: Vec<u8>,
    /// Unix seconds past which nothing is admitted.
    pub expires_at: i64,
    /// Distinct nodes it may admit, `None` for no bound.
    pub max_nodes: Option<u32>,
    /// The measurements it admits, empty for the tenant's whitelist.
    pub measurements: Vec<Measurement>,
    /// The tenant's signature over [`tenant_signing_input`], when it signed.
    pub tenant_signature: Option<Vec<u8>>,
    /// Revoked (one-way: a trigger refuses to clear it).
    pub revoked: bool,
}

/// Why an enrolment is refused on its credential. The cause goes to the log
/// and the audit entry; the caller is told only that the credential was
/// refused, so the answer is no oracle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// No credential with that id.
    Unknown,
    /// Revoked.
    Revoked,
    /// Past its expiry.
    Expired,
    /// The tenant signs, and this credential's signature is missing or does
    /// not verify under the tenant's current key (after a rotation: until it
    /// is re-signed).
    TenantSignature,
    /// The proof of possession does not verify.
    Possession,
    /// The verified measurement is outside the credential's measurements.
    Scope,
    /// It already admitted `max_nodes` distinct nodes.
    Exhausted,
    /// The request named another tenant than the credential's.
    TenantMismatch,
    /// The tenant requires a credential and none was presented.
    Required,
}

impl Refusal {
    /// The cause as the audit entry writes it.
    #[must_use]
    pub const fn cause(self) -> &'static str {
        match self {
            Self::Unknown => "credential_unknown",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
            Self::TenantSignature => "signature",
            Self::Possession => "possession",
            Self::Scope => "scope",
            Self::Exhausted => "max_nodes",
            Self::TenantMismatch => "tenant_mismatch",
            Self::Required => "credential_required",
        }
    }
}

/// Whether `signature` is the tenant's, under `key`, over this stored
/// credential. The one reading: the enrolment ([`judge`]), the re-signing
/// route and the hardening report ask it the same way.
#[must_use]
pub fn tenant_signature_holds(stored: &StoredCredential, key: &[u8], signature: &[u8]) -> bool {
    tenant_signing_input(
        stored.tenant_id,
        stored.id,
        &stored.public_key,
        stored.expires_at,
        stored.max_nodes,
        &stored.measurements,
    )
    .is_ok_and(|input| verify(key, &input, signature).is_ok())
}

/// Judge a presented credential before its scope and its count.
///
/// Revocation, expiry, the tenant's signature, and the proof of possession
/// over `binding`.
///
/// `tenant_key` is the key the tenant's chain holds today (`None` for a
/// tenant that does not sign). A signed tenant's credential without a
/// signature, or signed under another key, is refused: a row the operator
/// could write admits nothing for a tenant that signs. **After a key
/// rotation** a credential signed under the outgoing key is refused like
/// one signed by nobody, until the tenant re-signs it under the new key
/// (`PUT /enrolment-credentials/{id}/signature`, review of 2026-10-05) - as
/// its whitelist and its policy set. A retired key is not accepted: the
/// point of rotating one is that it stops counting.
///
/// # Errors
///
/// The [`Refusal`].
pub fn judge(
    stored: &StoredCredential,
    tenant_key: Option<&[u8]>,
    now_unix: i64,
    binding: &[u8; 32],
    authorization: &[u8],
) -> Result<(), Refusal> {
    if stored.revoked {
        return Err(Refusal::Revoked);
    }
    if now_unix >= stored.expires_at {
        return Err(Refusal::Expired);
    }
    if let Some(key) = tenant_key {
        let signature = stored.tenant_signature.as_deref().ok_or(Refusal::TenantSignature)?;
        if !tenant_signature_holds(stored, key, signature) {
            return Err(Refusal::TenantSignature);
        }
    }
    verify(&stored.public_key, &authorization_input(stored.id, binding), authorization)
        .map_err(|_| Refusal::Possession)
}

/// Whether `measurement` is one the credential admits: any, when its list is
/// empty; otherwise an exact match (length and every byte).
#[must_use]
pub fn in_scope(stored: &StoredCredential, measurement: &Measurement) -> bool {
    stored.measurements.is_empty() || stored.measurements.contains(measurement)
}

/// How every reader selects a credential's expiry.
///
/// Whole Unix seconds, rounded down - what [`tenant_signing_input`] signs. api-gw refuses an
/// expiry with a fraction of a second at registration, so the stored value
/// is whole; this is the one reading in case one is not (review of
/// 2026-10-05: `::bigint` alone rounds to the nearest second, and a signed
/// `…:00.600Z` would have been refused at every enrolment).
pub const EXPIRES_AT_UNIX_SQL: &str = "floor(extract(epoch FROM expires_at))::bigint";

/// The columns every reader of a stored credential selects, in
/// [`StoredRow`]'s order, with no `WHERE`: enrollment-svc (one id) and
/// api-gw (the re-signing route, the hardening report) append their own.
pub const STORED_SELECT: &str = "SELECT id, tenant_id, public_key, \
     floor(extract(epoch FROM expires_at))::bigint, max_nodes, measurements, tenant_signature, \
     revoked_at IS NOT NULL FROM enrolment_credentials";

/// One row as [`STORED_SELECT`] reads it.
pub type StoredRow = (Uuid, Uuid, Vec<u8>, i64, Option<i32>, Vec<Vec<u8>>, Option<Vec<u8>>, bool);

/// The row, as [`judge`] reads it.
///
/// A key, a bound or a measurement this module would not accept is an
/// error: a row that cannot be read admits nothing, and verifies nothing.
///
/// # Errors
///
/// The column that is not readable.
pub fn stored_from_row(row: StoredRow) -> Result<StoredCredential, String> {
    let (id, tenant_id, public_key, expires_at, max_nodes, measurements, tenant_signature, revoked) =
        row;
    let unreadable = |what: &str| format!("enrolment credential {id}: {what} is not readable");
    let max_nodes = max_nodes
        .map(|n| u32::try_from(n).ok().filter(|n| *n > 0).ok_or_else(|| unreadable("max_nodes")))
        .transpose()?;
    let measurements = measurements
        .iter()
        .map(|m| Measurement::from_bytes(m).map_err(|_| unreadable("a measurement")))
        .collect::<Result<Vec<_>, _>>()?;
    if public_key.len() != PUBLIC_KEY_LEN {
        return Err(unreadable("the public key"));
    }
    Ok(StoredCredential {
        id,
        tenant_id,
        public_key,
        expires_at,
        max_nodes,
        measurements,
        tenant_signature,
        revoked,
    })
}

/// The cutover, from [`CUTOVER_ENV`] when it is set and readable, else
/// [`DEFAULT_CUTOVER_UNIX`]. An unreadable value is logged and ignored: the
/// date in the code, never a later one, holds.
#[must_use]
pub fn cutover_unix() -> i64 {
    std::env::var(CUTOVER_ENV).ok().map_or(DEFAULT_CUTOVER_UNIX, |raw| {
        parse_cutover(&raw).unwrap_or_else(|| {
            tracing::error!(value = %raw, "{CUTOVER_ENV} is neither RFC 3339 nor Unix seconds; the default cutover holds");
            DEFAULT_CUTOVER_UNIX
        })
    })
}

/// RFC 3339 (`2026-12-01T00:00:00Z`) or Unix seconds.
#[must_use]
pub fn parse_cutover(raw: &str) -> Option<i64> {
    let raw = raw.trim();
    raw.parse::<i64>().ok().or_else(|| {
        chrono::DateTime::parse_from_rfc3339(raw)
            .ok()
            .map(|t| t.timestamp())
    })
}

/// Whether the cutover has passed: every tenant then requires a credential,
/// and `X-Tenant-Id` is neither relayed nor read.
#[must_use]
pub const fn cutover_passed(now_unix: i64, cutover_unix: i64) -> bool {
    now_unix >= cutover_unix
}

/// Whether an enrolment into a tenant needs a credential: the tenant's
/// setting, or the cutover. The one answer every path asks.
#[must_use]
pub const fn required(tenant_requires: bool, now_unix: i64, cutover_unix: i64) -> bool {
    tenant_requires || cutover_passed(now_unix, cutover_unix)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The vectors of 2026-10-05, computed by a throwaway script with hashlib,
    // struct, base64 and cryptography - outside this module and the SDK -
    // and carried by clients/occam-sdk-python/tests/test_enrolment_credential.py.
    const CRED_STR: &str =
        "occam-ec1.0193a5b0-7c1e-7d2f-8a3b-4c5d6e7f8091.AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA";
    const CRED_PUB: &str = "04515c3d6eb9e396b904d3feca7f54fdcd0cc1e997bf375dca515ad0a6c3b4035f4536be3a50f318fbf9a5475902a221502bef0d57e08c53b2cc0a56f17d9f9354";
    const TENANT: &str = "11111111-2222-4333-8444-555555555555";
    const CRED_ID: &str = "0193a5b0-7c1e-7d2f-8a3b-4c5d6e7f8091";
    const TENANT_INPUT: &str = "6f6363616d2f656e726f6c6d656e742d63726564656e7469616c2f65636473612d703235362f763100111111112222433384445555555555550193a5b07c1e7d2f8a3b4c5d6e7f809104515c3d6eb9e396b904d3feca7f54fdcd0cc1e997bf375dca515ad0a6c3b4035f4536be3a50f318fbf9a5475902a221502bef0d57e08c53b2cc0a56f17d9f9354000000006b36ec80000000010000000220cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd30abababababababababababababababababababababababababababababababababababababababababababababababab";
    const TENANT_PUB: &str = "041e18532fd4754c02f3041d9c75ceb33b83ffd81ac7ce4fe882ccb1c98bc5896ea46c311c4e2ff40dd96a3653e6e45445d32dfe486eced75c7a90c6a18881c0a3";
    const TENANT_SIG: &str = "3045022034a749edf5ba767485ced08dbcb6f5d644de8261e115be4f6f3271628e09647e022100be527c534f2ffd042d2df7d80fb508004e311a15ac824e4709000ba495b10b54";
    const BINDING: &str = "854b54d8f874be3bc0218f5c08c28712b8376f7ebad3e12b9b0cc6fa56ed7dc1";
    const AUTH_INPUT: &str = "6f6363616d2f656e726f6c6d656e742d617574682f7631000193a5b07c1e7d2f8a3b4c5d6e7f8091854b54d8f874be3bc0218f5c08c28712b8376f7ebad3e12b9b0cc6fa56ed7dc1";
    const AUTH_SIG: &str = "3045022100d745ee5ee0e76afadd160caaa7b50baaf8273b4300e5f273294c0bd9cf64a7ba022035a887b866e5d996f14d0eab242fb338d4912c51b081a190de4703eded16abc6";
    const EXPIRES: i64 = 1_798_761_600;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    fn uuid(s: &str) -> Uuid {
        Uuid::parse_str(s).expect("uuid")
    }

    fn scope() -> Vec<Measurement> {
        vec![
            Measurement::from_bytes(&[0xAB; 48]).expect("48"),
            Measurement::from_bytes(&[0xCD; 32]).expect("32"),
        ]
    }

    fn binding() -> [u8; 32] {
        unhex(BINDING).try_into().expect("32 bytes")
    }

    fn stored() -> StoredCredential {
        StoredCredential {
            id: uuid(CRED_ID),
            tenant_id: uuid(TENANT),
            public_key: unhex(CRED_PUB),
            expires_at: EXPIRES,
            max_nodes: Some(1),
            measurements: scope(),
            tenant_signature: Some(unhex(TENANT_SIG)),
            revoked: false,
        }
    }

    #[test]
    fn the_credential_string_parses_to_the_vectors_key() {
        let c = Credential::parse(CRED_STR).expect("parses");
        assert_eq!(c.id(), uuid(CRED_ID));
        assert_eq!(c.public_key(), unhex(CRED_PUB));
        let with_newline = format!("{CRED_STR}\n");
        assert_eq!(Credential::parse(&with_newline).expect("a trailing newline").id(), c.id());
        assert!(!format!("{c:?}").contains("AQID"), "Debug printed the key");
    }

    #[test]
    fn a_malformed_credential_string_is_refused() {
        let upper = CRED_STR.replace("0193a5b0", "0193A5B0");
        let padded = format!("{CRED_STR}=");
        let short = CRED_STR.trim_end_matches("HyA").to_owned();
        let zero = format!("occam-ec1.{CRED_ID}.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        for bad in [
            "",
            "occam-ec1",
            &CRED_STR.replace("occam-ec1", "occam-ec2"),
            &upper,
            &padded,
            &short,
            &format!("{CRED_STR}.x"),
            &zero,
        ] {
            assert!(Credential::parse(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn the_tenant_signing_input_is_the_vectors() {
        // The scope given in the opposite order and with a duplicate: a set.
        let mut m = scope();
        m.push(Measurement::from_bytes(&[0xAB; 48]).expect("48"));
        let input = tenant_signing_input(uuid(TENANT), uuid(CRED_ID), &unhex(CRED_PUB), EXPIRES, Some(1), &m)
            .expect("input");
        assert_eq!(input, unhex(TENANT_INPUT));
        verify(&unhex(TENANT_PUB), &input, &unhex(TENANT_SIG)).expect("the vector's signature verifies");
    }

    #[test]
    fn the_authorization_input_and_signature_are_the_vectors() {
        assert_eq!(authorization_input(uuid(CRED_ID), &binding()), unhex(AUTH_INPUT));
        verify(&unhex(CRED_PUB), &unhex(AUTH_INPUT), &unhex(AUTH_SIG)).expect("the vector's signature verifies");
        // And this module's own signature, which is deterministic (RFC 6979)
        // and differs from the vector's: both verify.
        let ours = Credential::parse(CRED_STR).expect("parses").authorize(&binding());
        verify(&unhex(CRED_PUB), &unhex(AUTH_INPUT), &ours).expect("ours verifies");
    }

    #[test]
    fn a_valid_credential_is_judged_admissible() {
        let sig = Credential::parse(CRED_STR).expect("parses").authorize(&binding());
        assert_eq!(judge(&stored(), Some(&unhex(TENANT_PUB)), EXPIRES - 1, &binding(), &sig), Ok(()));
        assert_eq!(judge(&stored(), None, EXPIRES - 1, &binding(), &sig), Ok(()));
    }

    #[test]
    fn a_revoked_or_expired_credential_is_refused() {
        let sig = Credential::parse(CRED_STR).expect("parses").authorize(&binding());
        let mut s = stored();
        s.revoked = true;
        assert_eq!(judge(&s, None, EXPIRES - 1, &binding(), &sig), Err(Refusal::Revoked));
        assert_eq!(judge(&stored(), None, EXPIRES, &binding(), &sig), Err(Refusal::Expired));
    }

    #[test]
    fn a_possession_over_another_binding_is_refused() {
        let mut other = binding();
        other[0] ^= 1;
        let sig = Credential::parse(CRED_STR).expect("parses").authorize(&other);
        assert_eq!(judge(&stored(), None, 0, &binding(), &sig), Err(Refusal::Possession));
    }

    /// A row the operator could write - scope widened, bound lifted, expiry
    /// moved, signature dropped - no longer verifies for a tenant that signs.
    #[test]
    fn a_signed_credential_changed_in_the_database_is_refused() {
        let sig = Credential::parse(CRED_STR).expect("parses").authorize(&binding());
        let key = unhex(TENANT_PUB);
        let mut widened = stored();
        widened.measurements.clear();
        let mut unbounded = stored();
        unbounded.max_nodes = None;
        let mut later = stored();
        later.expires_at += 1;
        let mut unsigned = stored();
        unsigned.tenant_signature = None;
        for s in [widened, unbounded, later, unsigned] {
            assert_eq!(judge(&s, Some(&key), 0, &binding(), &sig), Err(Refusal::TenantSignature));
        }
    }

    /// After a rotation the outgoing key's signature no longer admits; the
    /// same credential re-signed under the new key does (review of
    /// 2026-10-05: the disk-bound node would otherwise stop at its next boot,
    /// and nothing said so).
    #[test]
    fn a_rotated_tenant_key_refuses_until_the_credential_is_re_signed() {
        let sig = Credential::parse(CRED_STR).expect("parses").authorize(&binding());
        // Not [7; 32]: that is the vectors' tenant key, the one being rotated
        // out - "next" equal to it made the outgoing signature admit (server,
        // 2026-10-05).
        let next = SigningKey::from_slice(&[9; 32]).expect("a scalar");
        let next_pub = next.verifying_key().to_sec1_point(false).as_bytes().to_vec();
        assert_eq!(
            judge(&stored(), Some(&next_pub), 0, &binding(), &sig),
            Err(Refusal::TenantSignature),
            "the outgoing key's signature admitted under the new key"
        );
        let input = tenant_signing_input(uuid(TENANT), uuid(CRED_ID), &unhex(CRED_PUB), EXPIRES, Some(1), &scope())
            .expect("input");
        let resigned: Signature = p256::ecdsa::signature::Signer::sign(&next, &input);
        let mut s = stored();
        s.tenant_signature = Some(resigned.to_der().as_bytes().to_vec());
        assert!(tenant_signature_holds(&s, &next_pub, s.tenant_signature.as_deref().expect("set")));
        assert_eq!(judge(&s, Some(&next_pub), 0, &binding(), &sig), Ok(()));
        assert!(!tenant_signature_holds(&s, &unhex(TENANT_PUB), s.tenant_signature.as_deref().expect("set")));
    }

    #[test]
    fn the_scope_is_exact_and_empty_means_the_whitelist() {
        let s = stored();
        assert!(in_scope(&s, &Measurement::from_bytes(&[0xAB; 48]).expect("48")));
        assert!(!in_scope(&s, &Measurement::from_bytes(&[0xAB; 32]).expect("32")));
        let mut any = stored();
        any.measurements.clear();
        assert!(in_scope(&any, &Measurement::from_bytes(&[0x01; 48]).expect("48")));
    }

    #[test]
    fn the_requirement_is_the_setting_or_the_cutover() {
        assert!(required(true, 0, DEFAULT_CUTOVER_UNIX));
        assert!(!required(false, DEFAULT_CUTOVER_UNIX - 1, DEFAULT_CUTOVER_UNIX));
        assert!(required(false, DEFAULT_CUTOVER_UNIX, DEFAULT_CUTOVER_UNIX));
        assert_eq!(parse_cutover("2026-12-01T00:00:00Z"), Some(DEFAULT_CUTOVER_UNIX));
        assert_eq!(parse_cutover("1796083200"), Some(DEFAULT_CUTOVER_UNIX));
        assert_eq!(parse_cutover("December"), None);
        assert!(default_enrolment_credential_required());
    }

    #[test]
    fn zero_max_nodes_and_a_short_key_are_refused() {
        assert_eq!(
            tenant_signing_input(uuid(TENANT), uuid(CRED_ID), &unhex(CRED_PUB), 1, Some(0), &[]),
            Err(CredentialError::MaxNodes)
        );
        assert_eq!(
            tenant_signing_input(uuid(TENANT), uuid(CRED_ID), &[4; 33], 1, None, &[]),
            Err(CredentialError::PublicKey)
        );
    }
}
