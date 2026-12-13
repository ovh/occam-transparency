//! Verify an oCCAM Attestation Result, and read a secret released to you.
//!
//! This is the crate a Relying Party writes, published as a reference so that
//! nobody has to write it twice - and so that the claim "the result is a
//! standard JWT anyone can validate" is demonstrated rather than asserted.
//!
//! # What it deliberately does not use
//!
//! It does not depend on `occam-shared`. Reusing the service's own types and
//! crypto here would prove only that our code agrees with itself, which is
//! how the double-hashing bug survived for weeks: the verifier next door made
//! the same mistake, so both sides were consistent and both were wrong.
//!
//! The signature check goes through `jsonwebtoken`, and the secret unwrapping
//! below is an **independent reimplementation** of the scheme documented in
//! `occam_shared::secret_wrap`, written from that document. The tests
//! cross-check the two: if they ever disagree, the scheme is under-specified,
//! and that is worth knowing before an integrator finds out.
//!
//! # The six checks
//!
//! From `product-documentation/attestation-service/reference/eat-profile.md`,
//! and in that order:
//!
//! 1. Resolve `kid` against the JWKS from the issuer you pinned.
//! 2. Verify the JWS - `ES256`, signature as raw `r ‖ s`.
//! 3. Check `aud` contains you, and `exp` is in the future.
//! 4. Check `eat_nonce` equals the nonce you sent.
//! 5. Check `policy_result == "pass"`.
//! 6. Look up `jti` in the revocation list.
//!
//! [`verify`] does 1 to 5. Step 6 needs a network call, so it is
//! [`RevocationCheck`] and the caller decides: this crate will not silently
//! skip it, and it will not silently perform it either.
//!
//! **Steps 4 and 6 are the two most often skipped, and each one alone makes
//! the result replayable.** [`VerifyOptions`] therefore has no default that
//! omits them - `expected_nonce` is required, and passing `None` is a
//! decision you have to write down.
//!
//! Step 4 says the service echoed your nonce. [`require_bound_nonce`] says
//! more: the enclave's quote committed to it (attestation binding v2,
//! `eat_nonce_bound`), so the result's freshness rests on the TEE's signature
//! and not on the service's database. A result from an agent of before
//! carries no such claim; require it once your enclaves run a current agent.
//!
//! # A composite result's GPUs
//!
//! A result of `SEV_SNP_WITH_NVIDIA_GPU` or `TDX_WITH_NVIDIA_GPU` whose GPUs
//! were verified names EAT profile v3 and carries `gpu_claims`, one object
//! per GPU NVIDIA's NRAS accepted (the service's lot B300-09).
//! [`AttestationResult::gpu_claims`] reads them, and [`require_gpu`] holds
//! them to what you require, with each `gpu_id` recomputed here from its
//! documented definition, not from the service's code. A composite
//! attestation that sent no GPU evidence is a CPU-only result since the
//! service's lot B300-10 (profile v2, `gpu_claims` null): [`require_gpu`]
//! refuses it on its profile.
//!
//! # Which key you trust: the signer evidence
//!
//! Step 1 trusts the JWKS you hand [`verify`]. Under the service's
//! `result_signer = tee`, the key that signs results is born in a measured
//! SEV-SNP decision-plane guest, and [`signer_evidence::verify_signer_evidence`]
//! checks the report that says so, to AMD's root and a measurement you pin
//! (K8S-10, 2026-10-17). [`verify_with_signer_key`] then verifies a result
//! with that one key **instead of** the JWKS: the result's header must name
//! its `kid`. oCCAM's own agent verifies a peer of its node mesh this way, the first
//! crate of the workspace to depend on this one.

#![forbid(unsafe_code)]
#![deny(clippy::all, clippy::pedantic)]

use std::collections::HashSet;

use base64::Engine as _;
use serde::Deserialize;

pub mod secret;
// secret_wrap v2, HPKE with X-Wing (2026-10-24, lot PQ-2): its own key
// schedule over RustCrypto's x-wing, independent of occam-shared's hpke.
pub mod secret_v2;
// secret_wrap v3, HPKE with MLKEM1024-P384 (2026-12-02, lot PQ-4-KEM): its
// own seed expansion, combiner and key schedule over RustCrypto's ml-kem and
// p384, independent of occam-shared's hpke.
pub mod secret_v3;
pub mod signer_evidence;
// `cpu_claims.tcb_posture`, read (TCB-POSTURE P5b, 2026-11-30): a reader of
// the service's claim, warn only on the service's side.
pub mod tcb_posture;

pub use secret::{unwrap_secret, UnwrapError, WrappedSecret};
pub use secret_v2::{unwrap_secret_v2, xwing_public_key, WrappedSecretV2};
pub use secret_v3::{mlkem1024p384_public_key, unwrap_secret_v3, WrappedSecretV3};
pub use tcb_posture::{refuse_advisories, require_posture_current, PostureAdvisory, TcbPosture};

/// Why a result was refused.
///
/// Each variant names one of the profile's checks, so a caller can log which
/// one failed without inspecting a string.
#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    /// The token is not a well-formed compact JWS, or its header is not
    /// `ES256`.
    #[error("malformed token: {0}")]
    Malformed(String),

    /// The JWKS did not contain the key the token names in `kid`.
    #[error("no key in the JWKS matches kid {kid:?}")]
    UnknownKey {
        /// The `kid` the token asked for.
        kid: Option<String>,
    },

    /// The JWKS itself could not be read.
    #[error("the JWKS is not usable: {0}")]
    BadJwks(String),

    /// Signature, `exp`, `aud` or `iss` did not check out. Not broken down
    /// further, because `jsonwebtoken` is the authority here and its own
    /// reasons are the useful ones.
    #[error("the token did not verify: {0}")]
    NotVerified(String),

    /// `eat_nonce` is absent or is not the nonce that was sent.
    ///
    /// Its own variant because this is the check a Relying Party is most
    /// likely to leave out, and the one whose absence makes an otherwise
    /// valid result replayable until it expires.
    #[error("eat_nonce does not match the nonce supplied to the attestation")]
    NonceMismatch,

    /// The result does not say `eat_nonce_bound: true`: its quote did not
    /// commit to the nonce (an agent of before attestation binding v2), so
    /// its freshness toward you rests on the service's database, which the
    /// operator can write. Returned by [`require_bound_nonce`] only.
    #[error("eat_nonce is not bound by the hardware: the quote did not commit to it (no eat_nonce_bound)")]
    NonceNotBound,

    /// The appraisal did not pass.
    #[error("policy_result is {0:?}, not \"pass\"")]
    PolicyFailed(String),

    /// A claim the profile requires is missing.
    #[error("the result is missing the required claim {0}")]
    MissingClaim(&'static str),

    /// A composite result's GPUs are not what [`require_gpu`] requires, or
    /// its `gpu_claims` do not read: the rule, in words.
    #[error("GPU requirement not met: {0}")]
    GpuRequirement(String),

    /// `cpu_claims.tcb_posture` does not read, or is not what
    /// [`tcb_posture::refuse_advisories`] or
    /// [`tcb_posture::require_posture_current`] requires: the rule, in words.
    #[error("TCB posture: {0}")]
    TcbPosture(String),
}

/// The composite TEE types and the CPU type each one's quote is verified
/// as: a composite result's `cpu_claims.tee` (EAT profile v3).
const COMPOSITE_CPU_TEE: [(&str, &str); 2] =
    [("SEV_SNP_WITH_NVIDIA_GPU", "SEV_SNP"), ("TDX_WITH_NVIDIA_GPU", "TDX")];

/// One GPU of a composite result (EAT profile v3), as its `gpu_claims` item
/// writes it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GpuClaim {
    /// The index the agent declared for the GPU.
    pub index: u8,
    /// An opaque identifier per enclave and index; [`require_gpu`] recomputes it.
    pub gpu_id: String,
    /// NRAS's `hwmodel`: the chip's name, not the product.
    pub hwmodel: String,
    /// The driver version NRAS read, if any.
    pub driver_version: Option<String>,
    /// The VBIOS version NRAS read, if any.
    pub vbios_version: Option<String>,
    /// `UpToDate` for an accepted GPU.
    pub tcb_status: String,
    /// `nras`, or `local` (the service's own route B, B300-22).
    pub verdict_source: String,
    /// `good` for an accepted GPU.
    pub ocsp_status: String,
    /// The driver RIM verified.
    pub rim_driver_ok: bool,
    /// The VBIOS RIM verified.
    pub rim_vbios_ok: bool,
}

/// What a caller must decide before trusting a result.
///
/// No `Default`. Every field here is a decision, and a defaulted one is a
/// decision nobody made.
#[derive(Debug, Clone)]
pub struct VerifyOptions {
    /// The `iss` you pinned. A regional control plane, e.g.
    /// `https://cp.gra.attestation.ovhcloud.com`.
    pub issuer: String,

    /// Your own audience identifier. The result must name it in `aud`.
    pub audience: String,

    /// The nonce you gave the workload to put in its attestation request.
    ///
    /// `None` means you are accepting a replayable result, and you should be
    /// able to say why. The periodic quote an agent sends is byte-identical
    /// every cycle, so without a nonce of your own choosing a captured result
    /// stays valid for its whole lifetime.
    pub expected_nonce: Option<String>,
}

/// The claims a verified result carries.
///
/// Only the ones the profile requires or recommends are typed. Anything else
/// stays in [`Self::other`], because a verifier must ignore claims it does
/// not know rather than reject them.
#[derive(Debug, Clone, Deserialize)]
pub struct AttestationResult {
    /// The issuer, matching what you pinned.
    pub iss: String,
    /// The enclave identifier.
    pub sub: String,
    /// Result identifier. The handle for the revocation check.
    pub jti: String,
    /// Issued at, Unix seconds.
    pub iat: i64,
    /// Expiry, Unix seconds. Also the revocation window.
    pub exp: i64,
    /// The profile URI, RFC 9711 section 4.3.2.
    pub eat_profile: String,
    /// Universal Entity ID: a type byte then the identifier.
    pub ueid: String,
    /// The nonce, under the name RFC 9711 gives it.
    #[serde(default)]
    pub eat_nonce: Option<String>,
    /// `true` when the enclave's quote committed to `eat_nonce` (attestation
    /// binding v2): the service checked the TEE's signature over your nonce
    /// before it signed this result. `false` when absent, a result of an
    /// agent of before among them. [`require_bound_nonce`] requires it.
    #[serde(default)]
    pub eat_nonce_bound: bool,
    /// `pass`, or the appraisal refused.
    #[serde(default)]
    pub policy_result: String,
    /// Everything else, ignored rather than rejected.
    #[serde(flatten)]
    pub other: serde_json::Map<String, serde_json::Value>,
}

impl AttestationResult {
    /// Whether the platform TCB claim is worth acting on.
    ///
    /// **Always `false`, on purpose.** The `UpToDate` hardcode this comment
    /// once described is gone (2026-09-19): for SEV-SNP the service now says
    /// `NotPublished`, because AMD publishes no status, and `Unknown` for a
    /// fetch fault. On TDX `UpToDate` comes from Intel's signed TCB info, and
    /// a real TD was accepted `UpToDate` by the deployed verifier on
    /// 2026-10-01 - but this crate reads only the signed result, not Intel's
    /// collateral, so it cannot check that verdict itself and still declines
    /// to call any value verified. Read [`Self::asserted_tcb_status`] (and,
    /// on TDX, the `intel_tcb` object of `cpu_claims`, which this crate does
    /// not model: reach it through `other`) and apply your own rule, knowing what
    /// each value means. This paragraph said no real quote had exercised the
    /// Intel path until 2026-10-05.
    ///
    /// See `reference/tee-support-matrix.md#the-tcb-lock`.
    #[must_use]
    pub fn tcb_status_is_verified(&self) -> bool {
        false
    }

    /// The `tcb_status` the result asserts, unverified. See
    /// [`Self::tcb_status_is_verified`].
    #[must_use]
    pub fn asserted_tcb_status(&self) -> Option<&str> {
        self.other
            .get("cpu_claims")?
            .get("tcb_status")?
            .as_str()
    }

    /// `tee_type`: the TEE type the result names (a composite one for a
    /// composite result).
    #[must_use]
    pub fn tee_type(&self) -> Option<&str> {
        self.other.get("tee_type")?.as_str()
    }

    /// `tenant_id`: the tenant the attested enclave belongs to.
    #[must_use]
    pub fn tenant_id(&self) -> Option<&str> {
        self.other.get("tenant_id")?.as_str()
    }

    /// `cpu_claims.measurement`: the launch measurement the verifier read,
    /// lowercase hex (96 characters for a 48-byte one).
    #[must_use]
    pub fn cpu_measurement(&self) -> Option<&str> {
        self.other.get("cpu_claims")?.get("measurement")?.as_str()
    }

    /// `cpu_claims.tee`: the CPU type the quote was verified as. For a
    /// composite result, its CPU half (`SEV_SNP` or `TDX`).
    #[must_use]
    pub fn cpu_tee(&self) -> Option<&str> {
        self.other.get("cpu_claims")?.get("tee")?.as_str()
    }

    /// `gpu_claims`: `None` when the claim is `null` or absent (every CPU
    /// result, and every result under profile v2), the claims otherwise.
    ///
    /// # Errors
    ///
    /// [`VerifyError::GpuRequirement`] when the claim is there and does not
    /// read as a list of GPU claims.
    pub fn gpu_claims(&self) -> Result<Option<Vec<GpuClaim>>, VerifyError> {
        match self.other.get("gpu_claims") {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(value) => serde_json::from_value(value.clone())
                .map(Some)
                .map_err(|e| VerifyError::GpuRequirement(format!("gpu_claims does not read: {e}"))),
        }
    }
}

/// The opaque identifier of the GPU at `index` of the enclave `sub`: a
/// version 8 UUID over `SHA-256("occam/gpu-id/v1\0" || the enclave's 16
/// bytes || index)`, its first 16 bytes. Written from the profile's
/// definition; a test holds it to the service's.
fn gpu_id(sub: &str, index: u8) -> Option<String> {
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;
    let hex: String = sub.chars().filter(|c| *c != '-').collect();
    let dashes: Vec<usize> = sub.char_indices().filter(|(_, c)| *c == '-').map(|(i, _)| i).collect();
    if hex.len() != 32 || dashes != [8, 13, 18, 23] || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut enclave = [0u8; 16];
    for (i, byte) in enclave.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    let digest = Sha256::new()
        .chain_update(b"occam/gpu-id/v1\0")
        .chain_update(enclave)
        .chain_update([index])
        .finalize();
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    b[6] = (b[6] & 0x0F) | 0x80;
    b[8] = (b[8] & 0x3F) | 0x80;
    let mut h = String::with_capacity(32);
    for x in b {
        let _ = write!(h, "{x:02x}");
    }
    Some(format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]))
}

/// Require that a **verified** result is a composite one whose GPUs you
/// accept: at least `min_count` of them, each a chip in `hwmodels` when you
/// give some (NRAS's `hwmodel`, compared exactly: it names the chip, not
/// the product).
///
/// It refuses a result that is not a composite type, does not name EAT
/// profile v3, whose `cpu_claims.tee` is not the composite's CPU half, that
/// carries no GPU claim or fewer than `min_count`, an index twice, a
/// `gpu_id` other than the one of this enclave and index, a `tcb_status`
/// other than `UpToDate`, an `ocsp_status` other than `good`, a RIM not
/// verified, an unknown `verdict_source`, or a `hwmodel` you do not accept.
///
/// # Errors
///
/// [`VerifyError::GpuRequirement`], naming the rule.
pub fn require_gpu(
    result: &AttestationResult,
    min_count: usize,
    hwmodels: Option<&[&str]>,
) -> Result<Vec<GpuClaim>, VerifyError> {
    let refuse = |why: String| Err(VerifyError::GpuRequirement(why));
    if min_count == 0 {
        return refuse("min_count is the fewest GPUs you accept, at least 1".to_owned());
    }
    let tee_type = result.other.get("tee_type").and_then(serde_json::Value::as_str).unwrap_or_default();
    let Some((_, cpu)) = COMPOSITE_CPU_TEE.iter().find(|(composite, _)| *composite == tee_type) else {
        return refuse(format!("tee_type {tee_type:?} is not a composite type"));
    };
    if !result.eat_profile.ends_with("/eat/profile/v3") {
        return refuse(format!("eat_profile {:?} is not profile v3", result.eat_profile));
    }
    if result.cpu_tee() != Some(*cpu) {
        return refuse(format!("cpu_claims.tee is {:?}, not {cpu}", result.cpu_tee()));
    }
    let claims = result.gpu_claims()?.unwrap_or_default();
    if claims.is_empty() {
        return refuse("no GPU claim".to_owned());
    }
    if claims.len() < min_count {
        return refuse(format!("{} GPU(s), fewer than the {min_count} you require", claims.len()));
    }
    let mut seen = HashSet::new();
    for c in &claims {
        if !seen.insert(c.index) {
            return refuse(format!("GPU index {} is named twice", c.index));
        }
        if gpu_id(&result.sub, c.index).as_deref() != Some(c.gpu_id.as_str()) {
            return refuse(format!("GPU {}: gpu_id is not the one of this enclave and index", c.index));
        }
        if c.tcb_status != "UpToDate" {
            return refuse(format!("GPU {}: tcb_status is {}", c.index, c.tcb_status));
        }
        if c.ocsp_status != "good" {
            return refuse(format!("GPU {}: ocsp_status is {}", c.index, c.ocsp_status));
        }
        if !(c.rim_driver_ok && c.rim_vbios_ok) {
            return refuse(format!("GPU {}: a RIM is not verified", c.index));
        }
        if !["nras", "local"].contains(&c.verdict_source.as_str()) {
            return refuse(format!("GPU {}: verdict_source is {}", c.index, c.verdict_source));
        }
        if hwmodels.is_some_and(|accepted| !accepted.contains(&c.hwmodel.as_str())) {
            return refuse(format!("GPU {}: hwmodel {} is none of those you accept", c.index, c.hwmodel));
        }
    }
    Ok(claims)
}

/// One key from a JWKS document.
#[derive(Debug, Deserialize)]
struct Jwk {
    kty: String,
    #[serde(default)]
    crv: String,
    #[serde(default)]
    kid: Option<String>,
    x: String,
    y: String,
}

#[derive(Debug, Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

/// The uncompressed SEC1 point for a P-256 JWK, which is what
/// `jsonwebtoken`'s EC verifier wants.
fn point(jwk: &Jwk) -> Result<Vec<u8>, VerifyError> {
    if jwk.kty != "EC" || jwk.crv != "P-256" {
        return Err(VerifyError::BadJwks(format!(
            "expected an EC P-256 key, got {} {}",
            jwk.kty, jwk.crv
        )));
    }
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let x = engine
        .decode(&jwk.x)
        .map_err(|e| VerifyError::BadJwks(format!("x is not base64url: {e}")))?;
    let y = engine
        .decode(&jwk.y)
        .map_err(|e| VerifyError::BadJwks(format!("y is not base64url: {e}")))?;
    if x.len() != 32 || y.len() != 32 {
        return Err(VerifyError::BadJwks(format!(
            "a P-256 coordinate is 32 bytes; got {} and {}",
            x.len(),
            y.len()
        )));
    }
    let mut out = Vec::with_capacity(65);
    out.push(0x04);
    out.extend_from_slice(&x);
    out.extend_from_slice(&y);
    Ok(out)
}

/// Checks 1 to 5 of the profile.
///
/// `jwks` is the body of `{iss}/.well-known/jwks.json`. Fetching it is the
/// caller's business: a Relying Party that pins an issuer usually also caches
/// its keys, and this crate does no networking.
///
/// # Errors
///
/// One [`VerifyError`] per failed check. [`VerifyError::NonceMismatch`] and
/// [`VerifyError::PolicyFailed`] have their own variants because they are the
/// two a caller is most likely to want to alert on separately.
pub fn verify(
    token: &str,
    jwks: &[u8],
    options: &VerifyOptions,
) -> Result<AttestationResult, VerifyError> {
    let header = jsonwebtoken::decode_header(token)
        .map_err(|e| VerifyError::Malformed(e.to_string()))?;
    if header.alg != jsonwebtoken::Algorithm::ES256 {
        // Refuse rather than trust the header: accepting whatever `alg` the
        // token names is the oldest JWT mistake there is.
        return Err(VerifyError::Malformed(format!(
            "alg is {:?}; this profile is ES256 only",
            header.alg
        )));
    }

    let parsed: Jwks = serde_json::from_slice(jwks)
        .map_err(|e| VerifyError::BadJwks(e.to_string()))?;
    let jwk = parsed
        .keys
        .iter()
        .find(|k| k.kid == header.kid)
        .ok_or_else(|| VerifyError::UnknownKey {
            kid: header.kid.clone(),
        })?;

    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
    validation.set_issuer(&[options.issuer.as_str()]);
    validation.set_audience(&[options.audience.as_str()]);
    validation.required_spec_claims =
        ["exp", "iss", "aud", "sub", "jti"].iter().map(|s| (*s).to_owned()).collect::<HashSet<_>>();

    let data = jsonwebtoken::decode::<AttestationResult>(
        token,
        &jsonwebtoken::DecodingKey::from_ec_der(&point(jwk)?),
        &validation,
    )
    .map_err(|e| VerifyError::NotVerified(e.to_string()))?;
    let claims = data.claims;

    if claims.eat_profile.is_empty() {
        return Err(VerifyError::MissingClaim("eat_profile"));
    }
    if claims.ueid.is_empty() {
        return Err(VerifyError::MissingClaim("ueid"));
    }

    // Check 4. Compared in full rather than "present", because a result
    // carrying somebody else's nonce is worse than one carrying none.
    if let Some(expected) = &options.expected_nonce {
        if claims.eat_nonce.as_deref() != Some(expected.as_str()) {
            return Err(VerifyError::NonceMismatch);
        }
    }
    // A result that says its nonce is bound must carry the nonce it vouches
    // for (attestation binding v2).
    if claims.eat_nonce_bound && claims.eat_nonce.is_none() {
        return Err(VerifyError::MissingClaim("eat_nonce"));
    }

    // Check 5.
    if claims.policy_result != "pass" {
        return Err(VerifyError::PolicyFailed(claims.policy_result.clone()));
    }

    Ok(claims)
}

/// The `kid` a token's header names, if any, once its `alg` is `ES256`.
///
/// # Errors
///
/// [`VerifyError::Malformed`] when the token is not a compact JWS or its
/// `alg` is not `ES256`.
pub fn token_kid(token: &str) -> Result<Option<String>, VerifyError> {
    let header = jsonwebtoken::decode_header(token).map_err(|e| VerifyError::Malformed(e.to_string()))?;
    if header.alg != jsonwebtoken::Algorithm::ES256 {
        return Err(VerifyError::Malformed(format!(
            "alg is {:?}; this profile is ES256 only",
            header.alg
        )));
    }
    Ok(header.kid)
}

/// Require that the hardware signed your nonce: `eat_nonce` is
/// `expected_nonce` and the result says `eat_nonce_bound: true`
/// (attestation binding v2). Call it on a result [`verify`] returned.
///
/// Without it, a result's freshness toward you rests on a single-use row of
/// the service's database, which the operator can rewrite to submit an old
/// genuine quote again under your new nonce. With it, the enclave's TEE
/// signed a quote that commits to your nonce, and the measured decision plane
/// checked that commitment before signing the result. A result from an agent
/// of before carries no such claim and is refused.
///
/// # Errors
///
/// [`VerifyError::NonceMismatch`] when `eat_nonce` is not `expected_nonce`,
/// [`VerifyError::NonceNotBound`] when the result does not say it is bound.
pub fn require_bound_nonce(result: &AttestationResult, expected_nonce: &str) -> Result<(), VerifyError> {
    if result.eat_nonce.as_deref() != Some(expected_nonce) {
        return Err(VerifyError::NonceMismatch);
    }
    if !result.eat_nonce_bound {
        return Err(VerifyError::NonceNotBound);
    }
    Ok(())
}

/// Checks 1 to 5 with the one key a signer evidence vouched for
/// ([`signer_evidence::verify_signer_evidence`]), in place of a JWKS.
///
/// The token's header must name that key's `kid`: a result signed by any
/// other key, one the service's JWKS would list included, is refused.
///
/// # Errors
///
/// [`VerifyError::UnknownKey`] when the header names another `kid` or none,
/// then those of [`verify`].
pub fn verify_with_signer_key(
    token: &str,
    key: &signer_evidence::SignerKey,
    options: &VerifyOptions,
) -> Result<AttestationResult, VerifyError> {
    let kid = token_kid(token)?;
    if kid.as_deref() != Some(key.kid.as_str()) {
        return Err(VerifyError::UnknownKey { kid });
    }
    let jwks = serde_json::json!({
        "keys": [{
            "kty": key.jwk.kty,
            "crv": key.jwk.crv,
            "x": key.jwk.x,
            "y": key.jwk.y,
            "kid": key.kid,
        }]
    });
    let jwks = serde_json::to_vec(&jwks).map_err(|e| VerifyError::BadJwks(e.to_string()))?;
    verify(token, &jwks, options)
}

/// Check 6: the revocation lookup, which this crate will not do for you.
///
/// A result's lifetime **is** the revocation window: revoking an enclave adds
/// its `jti` to a list, and a Relying Party that does not consult that list
/// keeps accepting an already-revoked result until it expires. Checking `exp`
/// alone is not enough for anything an hour matters to.
///
/// The lookup is one unauthenticated GET, so it needs no credential and no
/// client library - which is why this crate hands you the URL instead of an
/// HTTP dependency you did not ask for.
#[derive(Debug, Clone)]
pub struct RevocationCheck {
    /// `GET` this. A 200 whose body says `revoked: true` means refuse.
    pub url: String,
}

impl RevocationCheck {
    /// The URL to check for a verified result.
    #[must_use]
    pub fn for_result(result: &AttestationResult) -> Self {
        Self {
            url: format!(
                "{}/.well-known/revocations/{}",
                result.iss.trim_end_matches('/'),
                result.jti
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::elliptic_curve::sec1::ToSec1Point as _;
    use p256::pkcs8::EncodePrivateKey as _;
    use p256::SecretKey;

    const ISSUER: &str = "https://cp.gra.attestation.ovhcloud.com";
    const AUDIENCE: &str = "https://rp.example.test";
    const NONCE: &str = "a-nonce-the-relying-party-chose";
    const KID: &str = "R_GRA_JWT";

    fn signing_key() -> SecretKey {
        SecretKey::from_bytes(&[0x3du8; 32].into()).expect("a valid P-256 scalar")
    }

    /// The JWKS the issuer would serve for that key.
    fn jwks(sk: &SecretKey, kid: &str) -> Vec<u8> {
        let point = sk.public_key().to_sec1_point(false);
        let bytes = point.as_bytes();
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        serde_json::to_vec(&serde_json::json!({
            "keys": [{
                "kty": "EC",
                "crv": "P-256",
                "kid": kid,
                "x": engine.encode(&bytes[1..33]),
                "y": engine.encode(&bytes[33..65]),
            }]
        }))
        .expect("serialises")
    }

    /// Claims shaped like a real Attestation Result.
    fn claims() -> serde_json::Value {
        let now = 1_788_000_000_i64;
        serde_json::json!({
            "iss": ISSUER,
            "sub": "3f2a9c14-7b58-4e21-9f0d-6c8b1a2d4e59",
            "jti": "9c1d7e40-2b83-4a6f-8e15-0d3c7f9a5b21",
            "iat": now,
            "exp": now + 3600,
            "aud": [AUDIENCE],
            "ueid": "013f2a9c147b584e219f0d6c8b1a2d4e59",
            "eat_profile": "https://cp.gra.attestation.ovhcloud.com/eat/profile/v1",
            "eat_nonce": NONCE,
            "nonce": NONCE,
            "policy_result": "pass",
            "region": "GRA",
            "tee_type": "SEV_SNP",
            "cpu_claims": { "tee": "SEV_SNP", "tcb_status": "UpToDate", "measurement": "" }
        })
    }

    fn sign(sk: &SecretKey, kid: &str, claims: &serde_json::Value) -> String {
        let pkcs8 = sk.to_pkcs8_der().expect("PKCS#8");
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
        header.kid = Some(kid.to_owned());
        jsonwebtoken::encode(
            &header,
            claims,
            &jsonwebtoken::EncodingKey::from_ec_der(pkcs8.as_bytes()),
        )
        .expect("signs")
    }

    fn options() -> VerifyOptions {
        VerifyOptions {
            issuer: ISSUER.to_owned(),
            audience: AUDIENCE.to_owned(),
            expected_nonce: Some(NONCE.to_owned()),
        }
    }

    /// Attestation binding v2: a result saying `eat_nonce_bound: true` for
    /// your nonce passes [`require_bound_nonce`]; one without the claim (an
    /// agent of before), with `false`, or for another nonce is refused; a
    /// result saying it is bound without carrying a nonce is refused by
    /// [`verify`] itself; a claim that is not a boolean does not read.
    #[test]
    fn a_bound_nonce_is_required_only_when_asked_and_checked_when_claimed() {
        let sk = signing_key();
        let mut c = claims();
        c["exp"] = serde_json::json!(i64::MAX / 4);
        let unbound = verify(&sign(&sk, KID, &c), &jwks(&sk, KID), &options()).expect("an unbound result verifies");
        assert!(!unbound.eat_nonce_bound);
        assert!(matches!(require_bound_nonce(&unbound, NONCE), Err(VerifyError::NonceNotBound)));

        c["eat_nonce_bound"] = serde_json::json!(true);
        let bound = verify(&sign(&sk, KID, &c), &jwks(&sk, KID), &options()).expect("a bound result verifies");
        assert!(bound.eat_nonce_bound);
        assert!(require_bound_nonce(&bound, NONCE).is_ok());
        assert!(matches!(require_bound_nonce(&bound, "another-nonce"), Err(VerifyError::NonceMismatch)));

        c["eat_nonce_bound"] = serde_json::json!(false);
        let said_false = verify(&sign(&sk, KID, &c), &jwks(&sk, KID), &options()).expect("verifies");
        assert!(matches!(require_bound_nonce(&said_false, NONCE), Err(VerifyError::NonceNotBound)));

        let mut no_nonce = c.clone();
        no_nonce["eat_nonce_bound"] = serde_json::json!(true);
        no_nonce.as_object_mut().expect("object").remove("eat_nonce");
        let opts = VerifyOptions { expected_nonce: None, ..options() };
        assert!(matches!(
            verify(&sign(&sk, KID, &no_nonce), &jwks(&sk, KID), &opts),
            Err(VerifyError::MissingClaim("eat_nonce"))
        ));

        c["eat_nonce_bound"] = serde_json::json!("yes");
        assert!(verify(&sign(&sk, KID, &c), &jwks(&sk, KID), &options()).is_err(), "not a boolean");
    }

    #[test]
    fn a_well_formed_result_verifies_and_the_claims_come_back() {
        let sk = signing_key();
        // The fixture's exp is in the past, so this checks the four other
        // steps; expiry has its own test below with a live timestamp.
        let mut c = claims();
        c["exp"] = serde_json::json!(i64::MAX / 4);
        let token = sign(&sk, KID, &c);

        let result = verify(&token, &jwks(&sk, KID), &options())
            .expect("a valid result verifies");
        assert_eq!(result.iss, ISSUER);
        assert_eq!(result.eat_nonce.as_deref(), Some(NONCE));
        assert_eq!(result.policy_result, "pass");
        assert!(result.ueid.starts_with("01"), "a UEID is a type byte then the id");
        // Unknown claims are kept rather than rejected, as the profile requires.
        assert_eq!(result.other.get("region").and_then(|v| v.as_str()), Some("GRA"));
    }

    /// DEMO-RECEIPT (2026-10-17): a release receipt, signed by the very key
    /// that signs results, is not a result. Every receipt of the shared
    /// fixture (`control-plane/shared/tests/fixtures/release_receipt.json`,
    /// written outside the Rust) is refused under the key that signed it:
    /// it carries no `aud`, `exp` nor `sub`. A property of the format this
    /// crate holds, not a verifier of receipts, which this crate does not
    /// have (the SDK's `occam.verify.verify_release_receipt` is one).
    /// `token_kid` reads the header of an ES256 token only (K8S-10): a
    /// header naming ES384 or HS256 is refused before its `kid` is read.
    #[test]
    fn token_kid_reads_an_es256_header_only() {
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let token = |alg: &str| {
            let header = format!(r#"{{"alg":"{alg}","typ":"JWT","kid":"k1"}}"#);
            format!("{}.e30.c2ln", engine.encode(header))
        };
        assert_eq!(token_kid(&token("ES256")).expect("ES256"), Some("k1".to_owned()));
        for alg in ["ES384", "HS256"] {
            match token_kid(&token(alg)) {
                Err(VerifyError::Malformed(why)) => assert!(why.contains("ES256 only"), "{alg}: {why}"),
                other => panic!("{alg}: {other:?}"),
            }
        }
    }

    #[test]
    fn a_release_receipt_is_not_an_attestation_result() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../../control-plane/shared/tests/fixtures/release_receipt.json"))
                .expect("the fixture is JSON");
        let keys = serde_json::to_vec(&fixture["jwks"]).expect("serialises");
        let issuer = fixture["issuer"].as_str().expect("an issuer").to_owned();
        let opts = VerifyOptions { issuer: issuer.clone(), audience: issuer, expected_nonce: None };
        for v in fixture["accepted"].as_array().expect("accepted vectors") {
            let token = v["token"].as_str().expect("a token");
            assert!(
                matches!(verify(token, &keys, &opts), Err(VerifyError::NotVerified(_))),
                "a receipt verified as a result: {}",
                v["name"]
            );
        }
    }

    #[test]
    fn the_tcb_status_is_reported_as_unverified() {
        // The method exists so a caller reads the caveat instead of the
        // claim. If the service ever verifies the TCB, this test is the
        // reminder that this crate has to change too.
        let sk = signing_key();
        let mut c = claims();
        c["exp"] = serde_json::json!(i64::MAX / 4);
        let token = sign(&sk, KID, &c);
        let result = verify(&token, &jwks(&sk, KID), &options()).expect("verifies");
        assert_eq!(result.asserted_tcb_status(), Some("UpToDate"));
        assert!(
            !result.tcb_status_is_verified(),
            "this crate reads no manufacturer collateral, so it calls no TCB value verified"
        );
    }

    #[test]
    fn an_expired_result_is_refused() {
        let sk = signing_key();
        let token = sign(&sk, KID, &claims()); // exp is 2026-09, in the past
        let err = verify(&token, &jwks(&sk, KID), &options()).unwrap_err();
        assert!(matches!(err, VerifyError::NotVerified(_)), "got {err:?}");
    }

    #[test]
    fn a_result_for_another_audience_is_refused() {
        // aud was absent from the result until it was added deliberately, and
        // its absence was not merely an interoperability gap: a token valid
        // everywhere is one obtained for one service and replayed at the next.
        let sk = signing_key();
        let mut c = claims();
        c["exp"] = serde_json::json!(i64::MAX / 4);
        c["aud"] = serde_json::json!(["https://someone-else.test"]);
        let token = sign(&sk, KID, &c);
        let err = verify(&token, &jwks(&sk, KID), &options()).unwrap_err();
        assert!(matches!(err, VerifyError::NotVerified(_)), "got {err:?}");
    }

    #[test]
    fn a_result_from_another_issuer_is_refused() {
        let sk = signing_key();
        let mut c = claims();
        c["exp"] = serde_json::json!(i64::MAX / 4);
        c["iss"] = serde_json::json!("https://cp.somewhere-else.invalid");
        let token = sign(&sk, KID, &c);
        let err = verify(&token, &jwks(&sk, KID), &options()).unwrap_err();
        assert!(matches!(err, VerifyError::NotVerified(_)), "got {err:?}");
    }

    #[test]
    fn the_wrong_nonce_is_its_own_refusal() {
        // Compared in full rather than "present": a result carrying somebody
        // else's nonce is worse than one carrying none.
        let sk = signing_key();
        let mut c = claims();
        c["exp"] = serde_json::json!(i64::MAX / 4);
        c["eat_nonce"] = serde_json::json!("somebody-elses-nonce");
        let token = sign(&sk, KID, &c);
        assert!(matches!(
            verify(&token, &jwks(&sk, KID), &options()).unwrap_err(),
            VerifyError::NonceMismatch
        ));
    }

    #[test]
    fn a_missing_nonce_is_refused_when_one_was_expected() {
        let sk = signing_key();
        let mut c = claims();
        c["exp"] = serde_json::json!(i64::MAX / 4);
        c.as_object_mut().expect("object").remove("eat_nonce");
        let token = sign(&sk, KID, &c);
        assert!(matches!(
            verify(&token, &jwks(&sk, KID), &options()).unwrap_err(),
            VerifyError::NonceMismatch
        ));
    }

    #[test]
    fn a_caller_who_supplied_no_nonce_gets_a_replayable_result_and_that_is_allowed() {
        // Deliberate: passing None is a decision, and this test is what makes
        // it a documented one rather than an accident.
        let sk = signing_key();
        let mut c = claims();
        c["exp"] = serde_json::json!(i64::MAX / 4);
        c.as_object_mut().expect("object").remove("eat_nonce");
        let token = sign(&sk, KID, &c);
        let mut opts = options();
        opts.expected_nonce = None;
        assert!(verify(&token, &jwks(&sk, KID), &opts).is_ok());
    }

    #[test]
    fn a_failed_appraisal_is_its_own_refusal() {
        let sk = signing_key();
        let mut c = claims();
        c["exp"] = serde_json::json!(i64::MAX / 4);
        c["policy_result"] = serde_json::json!("fail");
        let token = sign(&sk, KID, &c);
        match verify(&token, &jwks(&sk, KID), &options()).unwrap_err() {
            VerifyError::PolicyFailed(r) => assert_eq!(r, "fail"),
            other => panic!("got {other:?}"),
        }
    }

    #[test]
    fn a_key_the_jwks_does_not_carry_is_refused() {
        let sk = signing_key();
        let mut c = claims();
        c["exp"] = serde_json::json!(i64::MAX / 4);
        let token = sign(&sk, "some-other-kid", &c);
        match verify(&token, &jwks(&sk, KID), &options()).unwrap_err() {
            VerifyError::UnknownKey { kid } => assert_eq!(kid.as_deref(), Some("some-other-kid")),
            other => panic!("got {other:?}"),
        }
    }

    #[test]
    fn another_signer_is_refused_even_with_a_matching_kid() {
        // The check that matters: resolving `kid` is not the same as
        // verifying, and a JWKS that names the right key id for the wrong
        // key must not open the token.
        let sk = signing_key();
        let impostor = SecretKey::from_bytes(&[0x77u8; 32].into()).expect("valid scalar");
        let mut c = claims();
        c["exp"] = serde_json::json!(i64::MAX / 4);
        let token = sign(&impostor, KID, &c);
        let err = verify(&token, &jwks(&sk, KID), &options()).unwrap_err();
        assert!(matches!(err, VerifyError::NotVerified(_)), "got {err:?}");
    }

    #[test]
    fn an_algorithm_other_than_es256_is_refused_before_anything_else() {
        // Trusting the token's own `alg` is the oldest JWT mistake there is.
        // HS256 with the public key as the secret is the classic form.
        let sk = signing_key();
        let point = sk.public_key().to_sec1_point(false);
        let mut c = claims();
        c["exp"] = serde_json::json!(i64::MAX / 4);
        let token = jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
            &c,
            &jsonwebtoken::EncodingKey::from_secret(point.as_bytes()).expect("a non-empty secret"),
        )
        .expect("signs");
        match verify(&token, &jwks(&sk, KID), &options()).unwrap_err() {
            VerifyError::Malformed(m) => assert!(m.contains("ES256"), "got {m}"),
            other => panic!("got {other:?}"),
        }
    }

    #[test]
    fn a_jwks_that_is_not_usable_says_so() {
        let sk = signing_key();
        let mut c = claims();
        c["exp"] = serde_json::json!(i64::MAX / 4);
        let token = sign(&sk, KID, &c);

        for bad in [
            &b"not json"[..],
            &br#"{"keys":[]}"#[..],
            &br#"{"keys":[{"kty":"RSA","kid":"R_GRA_JWT","x":"","y":""}]}"#[..],
            &br#"{"keys":[{"kty":"EC","crv":"P-256","kid":"R_GRA_JWT","x":"AA","y":"AA"}]}"#[..],
        ] {
            let err = verify(&token, bad, &options()).unwrap_err();
            assert!(
                matches!(err, VerifyError::BadJwks(_) | VerifyError::UnknownKey { .. }),
                "got {err:?}"
            );
        }
    }

    /// The composite result of the shared fixture
    /// (`control-plane/shared/tests/fixtures/composite_result_v3.json`,
    /// written outside the Rust), its payload changed by `change`, signed
    /// here with a far `exp` and verified.
    fn composite(change: impl FnOnce(&mut serde_json::Value)) -> AttestationResult {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../control-plane/shared/tests/fixtures/composite_result_v3.json"
        ))
        .expect("the fixture is JSON");
        let mut claims: serde_json::Value =
            serde_json::from_str(fixture["payload"].as_str().expect("a payload")).expect("JSON");
        claims["exp"] = serde_json::json!(i64::MAX / 4);
        change(&mut claims);
        let sk = signing_key();
        let options = VerifyOptions {
            issuer: fixture["issuer"].as_str().expect("an issuer").to_owned(),
            audience: fixture["audience"].as_str().expect("an audience").to_owned(),
            expected_nonce: fixture["nonce"].as_str().map(str::to_owned),
        };
        verify(&sign(&sk, KID, &claims), &jwks(&sk, KID), &options).expect("the fixture verifies")
    }

    #[test]
    fn gpu_claims_of_the_shared_fixture() {
        let result = composite(|_| {});
        assert_eq!(result.cpu_tee(), Some("SEV_SNP"));
        let claims = result.gpu_claims().expect("they read").expect("two GPU claims");
        assert_eq!(claims.iter().map(|c| c.index).collect::<Vec<_>>(), [0, 7]);
        assert_eq!(claims[1].gpu_id, "d7e2de87-30ce-84d6-b523-82fb4b5b8f81");
        assert_eq!(require_gpu(&result, 2, Some(&["GB100"])).expect("accepted"), claims);
        assert_eq!(require_gpu(&result, 1, None).expect("accepted").len(), 2);
        let cpu = composite(|c| {
            c["tee_type"] = serde_json::json!("SEV_SNP");
            c["gpu_claims"] = serde_json::Value::Null;
        });
        assert_eq!(cpu.gpu_claims().expect("null reads"), None);
    }

    /// The crate's `gpu_id`, written from the profile, is the service's.
    #[test]
    fn the_gpu_id_is_the_services() {
        for (enclave, index) in [
            ("0192f3a1-7c2e-7d40-9b1a-3c5d7e9f1a2b", 0u8),
            ("0192f3a1-7c2e-7d40-9b1a-3c5d7e9f1a2b", 7),
            ("00000000-0000-0000-0000-000000000001", 255),
        ] {
            let parsed = enclave.parse().expect("a UUID");
            assert_eq!(
                gpu_id(enclave, index).as_deref(),
                Some(occam_shared::gpu_binding::gpu_id(parsed, index).to_string().as_str()),
                "{enclave} {index}"
            );
        }
        assert_eq!(gpu_id("not-a-uuid", 0), None);
        assert_eq!(gpu_id("0192f3a17c2e7d409b1a3c5d7e9f1a2b", 0), None, "the hyphens are part of the form");
    }

    /// Each case is refused by its own rule: the message names the rule, so
    /// a rule dropped is not hidden by a later one refusing the same result.
    #[test]
    fn require_gpu_refuses_what_you_do_not_require() {
        let refusal = |result: &AttestationResult, min: usize, models: Option<&[&str]>| match require_gpu(
            result, min, models,
        ) {
            Err(VerifyError::GpuRequirement(why)) => why,
            other => panic!("not a GPU requirement refusal: {other:?}"),
        };
        let says = |why: String, rule: &str, case: &str| {
            assert!(why.contains(rule), "{case}: refused by another rule: {why}");
        };
        let good = composite(|_| {});
        says(refusal(&good, 3, None), "fewer than the 3 you require", "more GPUs than the result carries");
        says(refusal(&good, 0, None), "min_count is the fewest GPUs", "no minimum");
        says(refusal(&good, 1, Some(&["GB110"])), "is none of those you accept", "another chip");
        // hwmodel is compared exactly (the user's decision of 2026-10-14): a
        // prefix, a suffix, another case or a longer name is another chip.
        for models in [&["GB"][..], &["GB10"], &["gb100"], &["B100"], &["GB1000"], &["GB", "GB10", "B100"]] {
            says(
                refusal(&good, 1, Some(models)),
                "GPU 0: hwmodel GB100 is none of those you accept",
                &format!("{models:?} matched by more than equality"),
            );
        }
        assert!(require_gpu(&good, 2, Some(&["GB110", "GB100"])).is_ok());
        let altered = composite(|c| c["gpu_claims"][1]["gpu_id"] = c["gpu_claims"][0]["gpu_id"].clone());
        says(refusal(&altered, 1, None), "GPU 7: gpu_id is not the one", "the position's gpu_id");
        let v2 = composite(|c| c["eat_profile"] = serde_json::json!("https://cp.test.invalid/api/eat/profile/v2"));
        says(refusal(&v2, 1, None), "is not profile v3", "profile v2");
        let cpu = composite(|c| {
            c["tee_type"] = serde_json::json!("SEV_SNP");
            c["gpu_claims"] = serde_json::Value::Null;
        });
        says(refusal(&cpu, 1, None), "is not a composite type", "a CPU result");
        // A CPU type that keeps everything else a composite result has: its
        // GPU claims, profile v3 and a cpu_claims.tee equal to its type.
        // Only the type's own rule refuses it.
        let cpu_with_gpus = composite(|c| c["tee_type"] = serde_json::json!("SEV_SNP"));
        says(refusal(&cpu_with_gpus, 1, None), "tee_type \"SEV_SNP\" is not a composite type", "a CPU type with GPU claims");
        let tdx_with_gpus = composite(|c| {
            c["tee_type"] = serde_json::json!("TDX");
            c["cpu_claims"]["tee"] = serde_json::json!("TDX");
        });
        says(refusal(&tdx_with_gpus, 1, None), "tee_type \"TDX\" is not a composite type", "TDX with GPU claims");
        let tee = composite(|c| c["cpu_claims"]["tee"] = serde_json::json!("SEV_SNP_WITH_NVIDIA_GPU"));
        says(refusal(&tee, 1, None), "cpu_claims.tee is", "cpu_claims.tee the composite");
        let twice = composite(|c| {
            c["gpu_claims"][0]["index"] = serde_json::json!(7);
            c["gpu_claims"][0]["gpu_id"] = c["gpu_claims"][1]["gpu_id"].clone();
        });
        says(refusal(&twice, 1, None), "GPU index 7 is named twice", "index 7 twice");
        let ocsp = composite(|c| c["gpu_claims"][1]["ocsp_status"] = serde_json::json!("absent"));
        says(refusal(&ocsp, 1, None), "GPU 7: ocsp_status is absent", "OCSP absent");
        let tcb = composite(|c| c["gpu_claims"][0]["tcb_status"] = serde_json::json!("Unknown"));
        says(refusal(&tcb, 1, None), "GPU 0: tcb_status is Unknown", "TCB Unknown");
        let vbios = composite(|c| c["gpu_claims"][0]["rim_vbios_ok"] = serde_json::json!(false));
        says(refusal(&vbios, 1, None), "GPU 0: a RIM is not verified", "the VBIOS RIM not verified");
        let driver = composite(|c| c["gpu_claims"][1]["rim_driver_ok"] = serde_json::json!(false));
        says(refusal(&driver, 1, None), "GPU 7: a RIM is not verified", "the driver RIM not verified");
        let source = composite(|c| c["gpu_claims"][0]["verdict_source"] = serde_json::json!("self"));
        says(refusal(&source, 1, None), "GPU 0: verdict_source is self", "an unknown source");
        let empty = composite(|c| c["gpu_claims"] = serde_json::json!([]));
        says(refusal(&empty, 1, None), "no GPU claim", "no GPU claim");
        let malformed = composite(|c| c["gpu_claims"][0]["rim_driver_ok"] = serde_json::json!("true"));
        assert!(matches!(malformed.gpu_claims(), Err(VerifyError::GpuRequirement(_))));
        says(refusal(&malformed, 1, None), "gpu_claims does not read", "a claim that does not read");
    }

    /// K8S-10: the key a signer evidence vouched for, and it alone, opens a
    /// result; the header's `kid` is required to be that key's.
    #[test]
    fn verify_with_signer_key_trusts_that_key_alone() {
        let sk = signing_key();
        let jwks_value: serde_json::Value = serde_json::from_slice(&jwks(&sk, KID)).expect("JSON");
        let jwk: signer_evidence::Jwk =
            serde_json::from_value(jwks_value["keys"][0].clone()).expect("a JWK");
        let kid = signer_evidence::jwk_thumbprint(&jwk).expect("a thumbprint");
        let key = signer_evidence::SignerKey {
            kid: kid.clone(),
            jwk: signer_evidence::Jwk { kid: None, ..jwk },
            report: signer_evidence::SnpReport {
                version: 5,
                policy: 0x3_0000,
                measurement: [0; 48],
                report_data: [0; 64],
                reported_tcb: [0; 8],
                chip_id: [0; 64],
                product: "Turin",
                current_tcb: [0; 8],
                committed_tcb: [0; 8],
                launch_tcb: [0; 8],
                cpuid: (0x1A, 0x02),
                vcek_tcb: None,
            },
        };
        let mut c = claims();
        c["exp"] = serde_json::json!(i64::MAX / 4);
        c["tenant_id"] = serde_json::json!("0b1c2d3e-4f50-4617-8293-a4b5c6d7e8f9");
        c["cpu_claims"]["measurement"] = serde_json::json!("ab".repeat(48));
        let result = verify_with_signer_key(&sign(&sk, &kid, &c), &key, &options()).expect("the key's own result");
        assert_eq!(result.tee_type(), Some("SEV_SNP"));
        assert_eq!(result.tenant_id(), Some("0b1c2d3e-4f50-4617-8293-a4b5c6d7e8f9"));
        assert_eq!(result.cpu_measurement(), Some("ab".repeat(48).as_str()));
        assert_eq!(token_kid(&sign(&sk, &kid, &c)).expect("a header"), Some(kid.clone()));

        // Another key under the evidence's kid: the signature is refused.
        let impostor = SecretKey::from_bytes(&[0x77u8; 32].into()).expect("valid scalar");
        assert!(matches!(
            verify_with_signer_key(&sign(&impostor, &kid, &c), &key, &options()),
            Err(VerifyError::NotVerified(_))
        ));
        // A result signed by a key the JWKS would list, under its own kid.
        assert!(matches!(
            verify_with_signer_key(&sign(&sk, KID, &c), &key, &options()),
            Err(VerifyError::UnknownKey { kid: Some(k) }) if k == KID
        ));
        let mut opts = options();
        opts.expected_nonce = Some("another".to_owned());
        assert!(matches!(
            verify_with_signer_key(&sign(&sk, &kid, &c), &key, &opts),
            Err(VerifyError::NonceMismatch)
        ));
    }

    #[test]
    fn the_revocation_url_is_built_from_the_issuer_the_result_names() {
        // Not from the issuer the caller pinned: they are equal by the time
        // this runs, because verification refuses a mismatch, and using the
        // verified claim keeps the two from drifting apart in a caller's code.
        let sk = signing_key();
        let mut c = claims();
        c["exp"] = serde_json::json!(i64::MAX / 4);
        let token = sign(&sk, KID, &c);
        let result = verify(&token, &jwks(&sk, KID), &options()).expect("verifies");
        assert_eq!(
            RevocationCheck::for_result(&result).url,
            format!("{ISSUER}/.well-known/revocations/{}", result.jti)
        );
    }
}
