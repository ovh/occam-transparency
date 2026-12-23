//! JWT Attestation Result emission.
//!
//! Constructs and signs ES256 JWTs containing [`AttestationClaims`] for
//! enclaves that have successfully passed verification.
//!
//! **SECURITY:** two signers, chosen by [`crate::result_signer`].
//! - `okms`: the key never resides in process memory. Signing is delegated
//!   to OKMS under `REGION_<region>_JWT_SIGN`, which is sent the signing input
//!   itself - not its digest, see [`emit_attestation_jwt`].
//! - `tee`: the key resides **only** in process memory, inside an SEV-SNP
//!   guest whose memory the hardware encrypts, and it is published with the
//!   report that binds it. That is the opposite trade and the deliberate one:
//!   an OKMS key can be used by whoever holds the credentials, a key in an
//!   attested guest only by the measured code.

use chrono::Utc;

/// The EAT profile this control plane emits, per RFC 9711 §4.3.2.
///
/// The path, under the token's own issuer, at which the profile is served.
///
/// It used to be the absolute `https://occam.ovhcloud.com/eat/profile/v1`,
/// which served no document. RFC 9711 section 7 wants a profile identified by
/// a URI a Relying Party can *dereference*, so an unfetchable URI made the
/// claim a promise nobody could check - the kind of claim the 360 review was
/// written about.
///
/// Making it relative to `iss` is what actually closes that: the document is
/// served by this service, at this path, in every deployment, so the claim
/// resolves without depending on a domain the chart does not own. The
/// normative text is `product-documentation/attestation-service/reference/
/// eat-profile.md`; `rest/well_known.rs` serves the machine-readable form.
///
/// **v2 since 2026-09-28**: `cpu_claims.measurement` is the full digest in
/// hex - 96 characters for SEV-SNP and TDX (SHA-384), 64 for a 32-byte value - where v1
/// carried the first 32 bytes of a 48-byte measurement
/// (`docs/architecture/measurement-length.md`). A new version rather than a
/// changed v1, because a Relying Party that pinned v1 compares 64 hex
/// characters and must not silently start receiving 96.
pub const EAT_PROFILE_PATH: &str = "/eat/profile/v2";

/// The superseded profile, still served so that a result issued before the
/// cutover (at most one token lifetime old) keeps a dereferenceable
/// `eat_profile`. No result names it any more.
pub const EAT_PROFILE_V1_PATH: &str = "/eat/profile/v1";

/// The profile URI for a given issuer.
pub fn eat_profile_uri(issuer: &str) -> String {
    format!("{}{EAT_PROFILE_PATH}", issuer.trim_end_matches('/'))
}

/// The profile a composite result names (lot B300-09, 2026-10-14; AI-EAT-02):
/// v2's rules, plus `gpu_claims` as an array, one object per GPU, and
/// `cpu_claims.tee` the CPU type the quote was verified as. Every other
/// result keeps v2 and `gpu_claims` `null` (D5), so no CPU result's bytes
/// move: [`EAT_PROFILE_PATH`] and [`build_claims_template`] are unchanged, and
/// only [`into_composite`] names this one.
pub const EAT_PROFILE_V3_PATH: &str = "/eat/profile/v3";

/// The v3 profile URI for a given issuer, the `eat_profile` of a composite
/// result.
pub fn eat_profile_v3_uri(issuer: &str) -> String {
    format!("{}{EAT_PROFILE_V3_PATH}", issuer.trim_end_matches('/'))
}
use occam_shared::crypto::base64url_encode;
use occam_shared::gpu_appraisal::GpuAppraisal;
use occam_shared::gpu_tcb::OcspStatus;
use occam_shared::kms_client::KmsClient;
use occam_shared::types::{AttestationClaims, GpuClaims, KeyRef, TcbStatus};

use crate::result_signer::ResultSigner;

/// Errors that can occur during JWT emission.
#[derive(Debug, thiserror::Error)]
pub enum JwtEmitError {
    /// Failed to serialize claims to JSON.
    #[error("claims serialization failed")]
    Serialization(#[from] serde_json::Error),
    /// KMS signing operation failed.
    #[error("KMS signing failed")]
    Signing(#[from] occam_shared::errors::KmsError),
    /// The KMS returned a signature JWS cannot carry.
    #[error("signature is not a P-256 ECDSA signature")]
    SignatureFormat,
}

/// Convert an ECDSA signature to the encoding JWS requires.
///
/// OKMS returns the raw `r‖s` pair, 64 bytes for P-256 - which is already
/// what JWS wants (RFC 7515 Appendix A.3), so the common path here is a
/// pass-through. The DER branch is kept for a KMS that answers the other way.
///
/// Same signature, two encodings, and a verifier handed the wrong one rejects
/// a perfectly valid token - indistinguishable from a forgery to whoever is
/// reading the logs.
///
/// This doc used to say OKMS returned DER and that "the PKI path needs the
/// DER form and gets it straight from the KMS". The second half was false and
/// cost every certificate this product ever issued: see
/// `occam_shared::x509::ecdsa_signature_der`. The code here was right by
/// accident - the 64-byte branch catches the real case - while its
/// explanation was wrong, which is why the same sentence next door did
/// damage.
fn to_jose_signature(signature: &[u8]) -> Result<Vec<u8>, JwtEmitError> {
    // A KMS that already answers with the fixed-width pair needs no work.
    if signature.len() == 64 {
        return Ok(signature.to_vec());
    }
    let parsed =
        p256::ecdsa::Signature::from_der(signature).map_err(|_| JwtEmitError::SignatureFormat)?;
    Ok(parsed.to_bytes().to_vec())
}

/// Emit a signed ES256 JWT Attestation Result.
///
/// The returned string is a compact JWS (`header.payload.signature`).
///
/// # Arguments
///
/// * `kms` - KMS client used for the signing operation.
/// * `key_ref` - KMS key reference for the JWT signing key.
/// * `claims` - The attestation claims to embed in the JWT.
///
/// # Errors
///
/// Returns [`JwtEmitError`] if serialization or KMS signing fails.
pub async fn emit_attestation_jwt(
    kms: &dyn KmsClient,
    key_ref: &KeyRef,
    claims: &AttestationClaims,
) -> Result<String, JwtEmitError> {
    let signing_input = signing_input(key_ref.as_str(), claims)?;

    // SECURITY: send the signing input itself, not its digest. OKMS
    // hashes the payload as part of the ES256 operation, so pre-hashing
    // produced a signature over SHA256(SHA256(input)) - self-consistent
    // with the verifier next door, and unverifiable by PyJWT, jose,
    // jsonwebtoken or any other standard library. Interoperability is the
    // entire reason to emit a JWT rather than a private format.
    let signature_der = kms.sign(key_ref, signing_input.as_bytes()).await?;
    finish(&signing_input, &signature_der)
}

/// Emit a result under whichever key [`ResultSigner`] holds.
///
/// What the attestation path calls. [`emit_attestation_jwt`] is its OKMS
/// half, kept as it was so that its tests keep proving what they proved.
///
/// # Errors
///
/// [`JwtEmitError`] if serialisation or signing fails.
pub async fn emit_result(
    signer: &ResultSigner,
    claims: &AttestationClaims,
) -> Result<String, JwtEmitError> {
    match signer {
        ResultSigner::Okms { kms, key_ref } => {
            emit_attestation_jwt(kms.as_ref(), key_ref, claims).await
        }
        ResultSigner::Tee(_) => {
            let signing_input = signing_input(signer.kid(), claims)?;
            let signature = signer.sign(signing_input.as_bytes()).await?;
            finish(&signing_input, &signature)
        }
    }
}

/// Sign a release receipt (DEMO-RECEIPT, 2026-10-17) with the key that signs
/// results, whichever [`ResultSigner`] holds: in `tee` mode the key born in
/// the decision-plane guest and bound to its report, so a receipt is verified
/// to AMD's root as a result is.
///
/// Its header and payload are `occam_shared::release_receipt`'s, `typ`
/// `occam-release-receipt+jwt`: [`signing_input`] below, the results' own, is
/// not used, and its frozen bytes do not move.
///
/// # Errors
///
/// [`JwtEmitError`] if serialisation or signing fails; the TEE signer cannot
/// fail to sign, OKMS can.
pub async fn emit_release_receipt(
    signer: &ResultSigner,
    claims: &occam_shared::release_receipt::Claims,
) -> Result<String, JwtEmitError> {
    let signing_input = occam_shared::release_receipt::signing_input(signer.kid(), claims)?;
    let signature = signer.sign(signing_input.as_bytes()).await?;
    finish(&signing_input, &signature)
}

/// `base64url(header) . base64url(payload)`, with `kid` in the header.
fn signing_input(kid: &str, claims: &AttestationClaims) -> Result<String, JwtEmitError> {
    // ── Header ──────────────────────────────────────────────────────────
    let header = serde_json::json!({
        "alg": "ES256",
        "typ": "JWT",
        "kid": kid
    });
    let header_b64 = base64url_encode(
        serde_json::to_string(&header)
            .expect("header serialization is infallible")
            .as_bytes(),
    );

    // ── Payload ─────────────────────────────────────────────────────────
    let payload_json = serde_json::to_string(claims)?;
    let payload_b64 = base64url_encode(payload_json.as_bytes());

    // ── Signing input ───────────────────────────────────────────────────
    Ok(format!("{header_b64}.{payload_b64}"))
}

/// The compact JWS: the signing input and the signature, normalised to the
/// `r ‖ s` JWS requires.
fn finish(signing_input: &str, signature: &[u8]) -> Result<String, JwtEmitError> {
    let signature_b64 = base64url_encode(&to_jose_signature(signature)?);
    Ok(format!("{signing_input}.{signature_b64}"))
}

/// Build [`AttestationClaims`] with standard timing fields pre-populated.
///
/// The caller must fill in enclave-specific fields (cpu/gpu claims, policy
/// result, etc.) before passing the claims to [`emit_attestation_jwt`].
#[must_use]
pub fn build_claims_template(
    issuer: &str,
    region: &str,
    enclave_id: uuid::Uuid,
    tenant_id: uuid::Uuid,
    ttl_secs: i64,
    audience: &[String],
    nonce: Option<String>,
) -> AttestationClaims {
    let issued_at = Utc::now().timestamp();
    AttestationClaims {
        iss: issuer.to_string(),
        sub: enclave_id.to_string(),
        jti: uuid::Uuid::new_v4(),
        iat: issued_at,
        // Valid from the moment it is signed (2026-09-28). One reading of the
        // clock for all three, so `nbf`, `iat` and `exp` cannot disagree.
        nbf: issued_at,
        exp: issued_at + ttl_secs,
        region: region.to_string(),
        tee_type: occam_shared::TeeType::SevSnp, // placeholder - caller overrides
        enclave_id,
        tenant_id,
        aud: audience.to_vec(),
        // RFC 9711 §4.2.1: a UEID is a type byte followed by the identifier.
        // 0x01 is RAND, which a v7 UUID is.
        ueid: format!("01{}", enclave_id.simple()),
        eat_profile: eat_profile_uri(issuer),
        eat_nonce: nonce.clone(),
        // Set by the issuance only when the quote committed to the nonce
        // (binding v2, S-NONCEROW): a template claims no binding.
        eat_nonce_bound: false,
        nonce,
        cpu_claims: occam_shared::CpuClaims {
            tee: occam_shared::TeeType::SevSnp,
            tcb_status: occam_shared::TcbStatus::Unknown,
            measurement: String::new(),
            snp_tcb: None,
            intel_tcb: None,
            tdx: None,
            tcb_posture: None,
            snp_platform: None,
        },
        gpu_claims: None,
        policy_result: "pending".to_string(),
        policy_id: uuid::Uuid::nil(),
        policy: None,
        enclave_encryption_key: None,
        enclave_encryption_key_xwing: None,
        enclave_encryption_key_mlkem1024p384: None,
    }
}

/// Why a composite result is not issued: what the verifier's answer cannot
/// have given for GPUs `gpu_tcb` accepted, or a result that is not the
/// composite the answer is about. Every rule is re-held here, fail-closed,
/// because api-gw reads the answer as JSON from another process.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GpuClaimsRefusal {
    /// The answer is about another type than the result's.
    #[error("the verifier's GPUs are for {answer}, the result for {result}")]
    CompositeMismatch {
        /// The type the verifier's answer names.
        answer: occam_shared::TeeType,
        /// The result's `tee_type`.
        result: occam_shared::TeeType,
    },
    /// The result's type is not a composite: no GPU claim is written for it.
    #[error("{0} is not a composite type: a result of it carries no GPU")]
    NotComposite(occam_shared::TeeType),
    /// `cpu_claims.tee` is not the composite's CPU half (C-03).
    #[error("cpu_claims.tee is {cpu}, not the CPU type of {composite}")]
    CpuTeeMismatch {
        /// What `cpu_claims.tee` says.
        cpu: occam_shared::TeeType,
        /// The composite.
        composite: occam_shared::TeeType,
    },
    /// The answer names no GPU.
    #[error("the verifier's answer names no GPU")]
    NoGpu,
    /// The answer names more GPUs than an attestation carries.
    #[error("the verifier's answer names {0} GPUs, more than an attestation carries")]
    TooManyGpus(usize),
    /// Two GPUs declare the same index.
    #[error("GPU index {0} is named twice")]
    IndexRepeated(u8),
    /// A GPU's chip name is missing: NRAS gives one for every GPU it accepts.
    #[error("GPU index {0} has no hwmodel")]
    HwmodelMissing(u8),
    /// The status is not `UpToDate`, the only one of accepted GPUs.
    #[error("the GPUs' TCB status is {0}, not UpToDate")]
    TcbStatus(TcbStatus),
    /// The OCSP status is not `good`, the only one of accepted GPUs.
    #[error("the GPUs' OCSP status is {0:?}, not good")]
    Ocsp(OcspStatus),
    /// The RIMs are not said verified.
    #[error("the GPUs' RIMs are not said verified")]
    RimsNotVerified,
}

/// A composite result's `gpu_claims` (AI-EAT-01): one per GPU, in the order
/// the agent sent its evidence, each `gpu_id` the opaque identifier of
/// `occam_shared::gpu_binding::gpu_id` over the enclave and the GPU's
/// declared index (never its position, never its hardware identity,
/// AI-SEC-06), the verdict's facts as the verifier's answer gives them.
///
/// The one place a GPU claim is built. [`into_composite`] calls it and holds
/// the verdict's facts; this refuses only a GPU with no `hwmodel`.
///
/// # Errors
///
/// [`GpuClaimsRefusal::HwmodelMissing`].
pub fn gpu_claims(enclave_id: uuid::Uuid, appraisal: &GpuAppraisal) -> Result<Vec<GpuClaims>, GpuClaimsRefusal> {
    appraisal
        .gpus
        .iter()
        .map(|g| {
            Ok(GpuClaims {
                index: g.index,
                gpu_id: occam_shared::gpu_binding::gpu_id(enclave_id, g.index),
                hwmodel: g.hwmodel.clone().ok_or(GpuClaimsRefusal::HwmodelMissing(g.index))?,
                driver_version: g.driver_version.clone(),
                vbios_version: g.vbios_version.clone(),
                tcb_status: appraisal.tcb_status,
                verdict_source: appraisal.source,
                ocsp_status: appraisal.ocsp_status,
                rim_driver_ok: appraisal.rims_verified,
                rim_vbios_ok: appraisal.rims_verified,
            })
        })
        .collect()
}

/// Make `claims` a composite result (lot B300-09): its `gpu_claims` from the
/// verifier's `appraisal` ([`gpu_claims`]) and `eat_profile` the v3 URI under
/// `issuer`. A CPU result never comes here and keeps v2 and `null`.
///
/// Refused, `claims` left as it was, when the result is not the composite
/// the answer is about, `cpu_claims.tee` is not its CPU half, the answer
/// names no GPU or more than an attestation carries, an index twice, a GPU
/// without `hwmodel`, or a verdict fact other than the only one accepted GPUs
/// have (`UpToDate`, `good`, RIMs verified): the verifier gives none of these
/// for a set `gpu_tcb` accepted, and a result is not issued on one.
///
/// # Errors
///
/// The [`GpuClaimsRefusal`] of the first rule that fails.
pub fn into_composite(
    claims: &mut AttestationClaims,
    issuer: &str,
    appraisal: &GpuAppraisal,
) -> Result<(), GpuClaimsRefusal> {
    if claims.tee_type != appraisal.composite {
        return Err(GpuClaimsRefusal::CompositeMismatch { answer: appraisal.composite, result: claims.tee_type });
    }
    if !occam_shared::gpu_evidence::COMPOSITES.contains(&claims.tee_type) {
        return Err(GpuClaimsRefusal::NotComposite(claims.tee_type));
    }
    if Some(claims.cpu_claims.tee) != claims.tee_type.cpu_tee() {
        return Err(GpuClaimsRefusal::CpuTeeMismatch { cpu: claims.cpu_claims.tee, composite: claims.tee_type });
    }
    if appraisal.gpus.is_empty() {
        return Err(GpuClaimsRefusal::NoGpu);
    }
    if appraisal.gpus.len() > occam_shared::gpu_evidence::MAX_EVIDENCES {
        return Err(GpuClaimsRefusal::TooManyGpus(appraisal.gpus.len()));
    }
    let mut seen = std::collections::HashSet::new();
    if let Some(g) = appraisal.gpus.iter().find(|g| !seen.insert(g.index)) {
        return Err(GpuClaimsRefusal::IndexRepeated(g.index));
    }
    if appraisal.tcb_status != TcbStatus::UpToDate {
        return Err(GpuClaimsRefusal::TcbStatus(appraisal.tcb_status));
    }
    if appraisal.ocsp_status != OcspStatus::Good {
        return Err(GpuClaimsRefusal::Ocsp(appraisal.ocsp_status));
    }
    if !appraisal.rims_verified {
        return Err(GpuClaimsRefusal::RimsNotVerified);
    }
    let gpus = gpu_claims(claims.enclave_id, appraisal)?;
    claims.gpu_claims = Some(gpus);
    claims.eat_profile = eat_profile_v3_uri(issuer);
    Ok(())
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use occam_shared::errors::KmsError;
    use occam_shared::kms_client::KmsKeyEntry;
    use occam_shared::types::KeyType;
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::{Signature, SigningKey};

    /// A signer that behaves the way OKMS behaves.
    ///
    /// Two properties matter and neither is incidental:
    ///
    /// - **It returns the raw pair.** OKMS answers a sign call with `r ‖ s`,
    ///   64 bytes for P-256 - measured, not assumed: `deployment/control-plane/06-deploy.sh`
    ///   signs the agent package through the same endpoint and converts the
    ///   result to DER before `openssl` will accept it. This double returned
    ///   DER until 2026-09-15, so every test here exercised a branch
    ///   production never takes, and the branch it does take was covered by
    ///   nothing. The same assumption in `x509::assemble` made every
    ///   certificate this product issued unverifiable.
    /// - **It hashes the message itself.** `Signer::sign` on a P-256 key
    ///   applies SHA-256 as part of ECDSA, exactly as the OKMS ES256
    ///   operation does. So handing it a pre-computed digest would sign
    ///   `SHA256(SHA256(input))` - the bug this emitter had, which was
    ///   self-consistent with the verifier next door and unverifiable by any
    ///   standard library.
    ///
    /// `MockKmsClient` cannot stand in here: its `sign` returns a SHA-256
    /// digest rather than a signature, which is fine for the call sites that
    /// only need opaque bytes back and useless for proving a JWS verifies.
    struct P256Signer(SigningKey);

    impl P256Signer {
        /// A fixed key, so the test needs no RNG and no `rand` dependency.
        fn new() -> Self {
            let scalar = [
                0x4c, 0x0b, 0x36, 0x9b, 0x1f, 0x2a, 0x71, 0xd8, 0x5e, 0x93, 0xa4, 0x17, 0x62,
                0xc5, 0x08, 0xef, 0x30, 0x9d, 0x4b, 0x86, 0x1a, 0x27, 0xf3, 0x5c, 0x74, 0xb9,
                0x02, 0xe6, 0x48, 0xd1, 0x7a, 0x35,
            ];
            Self(SigningKey::from_bytes(&scalar.into()).expect("a valid P-256 scalar"))
        }

        /// The public key as the uncompressed SEC1 point, `0x04 ‖ x ‖ y`,
        /// which is the form `jsonwebtoken` hands to its own verifier.
        fn public_point(&self) -> Vec<u8> {
            self.0
                .verifying_key()
                .to_sec1_point(false)
                .as_bytes()
                .to_vec()
        }
    }

    #[async_trait]
    impl KmsClient for P256Signer {
        async fn sign(&self, _key_ref: &KeyRef, data: &[u8]) -> Result<Vec<u8>, KmsError> {
            let signature: Signature = self.0.sign(data);
            Ok(signature.to_bytes().to_vec())
        }

        // Nothing below is reached. `unimplemented!` rather than a plausible
        // return value on purpose: a stub that answers would let a future
        // test pass through this type believing it had a KMS.
        async fn verify(&self, _: &KeyRef, _: &[u8], _: &[u8]) -> Result<bool, KmsError> {
            unimplemented!("not reached by the JWT emitter")
        }
        async fn encrypt(&self, _: &KeyRef, _: &[u8]) -> Result<Vec<u8>, KmsError> {
            unimplemented!("not reached by the JWT emitter")
        }
        async fn decrypt(
            &self,
            _: &KeyRef,
            _: &[u8],
        ) -> Result<occam_shared::types::SecretBytes, KmsError> {
            unimplemented!("not reached by the JWT emitter")
        }
        async fn get_public_key(&self, _: &KeyRef) -> Result<Vec<u8>, KmsError> {
            Ok(self.public_point())
        }
        async fn hmac(&self, _: &KeyRef, _: &[u8]) -> Result<Vec<u8>, KmsError> {
            unimplemented!("not reached by the JWT emitter")
        }
        async fn hmac_verify(&self, _: &KeyRef, _: &[u8], _: &[u8]) -> Result<bool, KmsError> {
            unimplemented!("not reached by the JWT emitter")
        }
        async fn key_exists(&self, _: &KeyRef) -> Result<bool, KmsError> {
            unimplemented!("not reached by the JWT emitter")
        }
        async fn create_key(&self, _: &KeyRef, _: KeyType) -> Result<bool, KmsError> {
            unimplemented!("not reached by the JWT emitter")
        }
        async fn list_keys(&self) -> Result<Vec<KmsKeyEntry>, KmsError> {
            unimplemented!("not reached by the JWT emitter")
        }
        async fn get_key_id(&self, _: &KeyRef) -> Result<Option<String>, KmsError> {
            unimplemented!("not reached by the JWT emitter")
        }
        async fn rotate_key(&self, _: &KeyRef) -> Result<(), KmsError> {
            unimplemented!("not reached by the JWT emitter")
        }
        async fn delete_key(&self, _: &KeyRef) -> Result<(), KmsError> {
            unimplemented!("not reached by the JWT emitter")
        }
    }

    const ISSUER: &str = "https://cp.test.invalid";
    const AUDIENCE: &str = "https://rp.test.invalid";

    fn a_result() -> AttestationClaims {
        build_claims_template(
            ISSUER,
            "test",
            uuid::Uuid::new_v4(),
            uuid::Uuid::new_v4(),
            3600,
            &[AUDIENCE.to_owned()],
            Some("a-nonce-the-relying-party-chose".to_owned()),
        )
    }

    /// The test the product's own review kept naming as the missing one.
    ///
    /// Emitting a JWT rather than a private format buys exactly one thing:
    /// a Relying Party validates it with a library nobody here wrote. Until
    /// this test existed, no such library had ever seen an oCCAM result - so
    /// the whole point of the format was unverified, and both of the bugs the
    /// signing path has had (the double hash, and DER where JWS wants
    /// `r ‖ s`) were invisible to a verifier that shared the mistake.
    ///
    /// `jsonwebtoken` is a third party to this file in the sense that
    /// matters: it decodes, checks `alg`, verifies the signature, and
    /// enforces `exp` and `aud` without any of this crate's code.
    #[tokio::test]
    async fn a_standard_jwt_library_validates_the_result_we_emit() {
        let signer = P256Signer::new();
        let claims = a_result();
        let jwt = emit_attestation_jwt(&signer, &KeyRef::jwt_signing("test"), &claims)
            .await
            .expect("the emitter signs");

        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
        validation.set_audience(&[AUDIENCE]);
        validation.set_issuer(&[ISSUER]);

        let decoded = jsonwebtoken::decode::<serde_json::Value>(
            &jwt,
            &jsonwebtoken::DecodingKey::from_ec_der(&signer.public_point()),
            &validation,
        )
        .expect("a standard library must accept the result we issue");

        assert_eq!(decoded.header.alg, jsonwebtoken::Algorithm::ES256);
        assert_eq!(
            decoded.header.kid.as_deref(),
            Some(KeyRef::jwt_signing("test").as_str()),
            "kid must name the key, or a Relying Party cannot resolve it in the JWKS"
        );

        // The RFC 9711 claims, read back out of the token by a parser that
        // knows nothing about our types.
        let c = &decoded.claims;
        assert_eq!(c["iss"], ISSUER);
        assert_eq!(c["eat_profile"], eat_profile_uri(ISSUER));
        assert_eq!(c["eat_nonce"], "a-nonce-the-relying-party-chose");
        assert_eq!(c["nbf"], c["iat"], "a result is valid from its issue time");
        assert!(
            c["ueid"].as_str().is_some_and(|u| u.starts_with("01")),
            "a UEID is a type byte then the identifier; 0x01 is RAND"
        );
    }

    /// A result signed in the TEE verifies under the evidence's JWK - and
    /// under nothing else a Relying Party is handed.
    ///
    /// The key is taken from `SignerEvidence::jwk`, the published document,
    /// not from the signer: a Relying Party has only what is published, and
    /// a test that read the key from the object that signed would prove that
    /// the object agrees with itself.
    #[tokio::test]
    async fn a_tee_signed_result_verifies_under_the_published_jwk() {
        let key = p256::ecdsa::SigningKey::from_bytes(&[0x2au8; 32].into()).unwrap();
        let signer = ResultSigner::Tee(Box::new(crate::result_signer::TeeSigner::assemble(
            key,
            &[0u8; 1184],
            Utc::now(),
        )));
        let evidence = signer.evidence().expect("a TEE signer has evidence").clone();

        let jwt = emit_result(&signer, &a_result()).await.expect("the emitter signs");

        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
        validation.set_audience(&[AUDIENCE]);
        validation.set_issuer(&[ISSUER]);
        let decoded = jsonwebtoken::decode::<serde_json::Value>(
            &jwt,
            &jsonwebtoken::DecodingKey::from_ec_components(&evidence.jwk.x, &evidence.jwk.y)
                .expect("the published JWK is a P-256 point"),
            &validation,
        )
        .expect("a standard library must accept a TEE-signed result under the published key");
        assert_eq!(decoded.header.kid.as_deref(), Some(evidence.kid.as_str()));

        // And not under the OKMS key: the two signers are not interchangeable,
        // which is the property the JWKS change rests on.
        let okms = P256Signer::new();
        assert!(jsonwebtoken::decode::<serde_json::Value>(
            &jwt,
            &jsonwebtoken::DecodingKey::from_ec_der(&okms.public_point()),
            &validation,
        )
        .is_err());
    }

    /// AI-EAT-04, lot B300-09: a composite result is signed as every result
    /// is, by the key born in the guest, and verifies under the published
    /// JWK; what a Relying Party decodes names profile v3 and two GPUs.
    #[tokio::test]
    async fn a_composite_result_signed_in_the_tee_verifies_under_the_published_jwk() {
        let key = p256::ecdsa::SigningKey::from_bytes(&[0x2au8; 32].into()).unwrap();
        let signer = ResultSigner::Tee(Box::new(crate::result_signer::TeeSigner::assemble(
            key,
            &[0u8; 1184],
            Utc::now(),
        )));
        let evidence = signer.evidence().expect("a TEE signer has evidence").clone();
        let mut claims = a_result();
        claims.tee_type = occam_shared::TeeType::SevSnpWithNvidiaGpu;
        claims.cpu_claims.tee = occam_shared::TeeType::SevSnp;
        into_composite(&mut claims, ISSUER, &composite_tests::appraisal(&[0, 7])).expect("a composite");

        let jwt = emit_result(&signer, &claims).await.expect("the emitter signs");
        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
        validation.set_audience(&[AUDIENCE]);
        validation.set_issuer(&[ISSUER]);
        let decoded = jsonwebtoken::decode::<serde_json::Value>(
            &jwt,
            &jsonwebtoken::DecodingKey::from_ec_components(&evidence.jwk.x, &evidence.jwk.y)
                .expect("the published JWK is a P-256 point"),
            &validation,
        )
        .expect("a composite result verifies under the published key");
        assert_eq!(decoded.header.kid.as_deref(), Some(evidence.kid.as_str()));
        assert_eq!(decoded.claims["eat_profile"], eat_profile_v3_uri(ISSUER));
        assert_eq!(decoded.claims["gpu_claims"].as_array().map(Vec::len), Some(2));
        let okms = P256Signer::new();
        assert!(jsonwebtoken::decode::<serde_json::Value>(
            &jwt,
            &jsonwebtoken::DecodingKey::from_ec_der(&okms.public_point()),
            &validation,
        )
        .is_err());
    }

    /// DEMO-RECEIPT: a release receipt is signed by the result key, under its
    /// own `typ`, into the very token the shared fixture holds (RFC 6979 on
    /// both sides), and a standard library verifies it under the published
    /// JWK; never under the OKMS key.
    #[tokio::test]
    async fn a_release_receipt_is_signed_by_the_result_key_under_its_own_typ() {
        use occam_shared::release_receipt;
        const FIXTURE: &str = include_str!("../../shared/tests/fixtures/release_receipt.json");
        let f: serde_json::Value = serde_json::from_str(FIXTURE).expect("the fixture is JSON");
        let v = &f["accepted"][0];
        let i = &v["input"];
        let uuid = |k: &str| uuid::Uuid::parse_str(i[k].as_str().expect("a UUID text")).expect("a UUID");
        let input = release_receipt::Input {
            issuer: i["issuer"].as_str().expect("an issuer"),
            iat: i["iat"].as_i64().expect("an iat"),
            jti: uuid("jti"),
            tenant_id: uuid("tenant_id"),
            enclave_id: uuid("enclave_id"),
            result_jti: uuid("result_jti"),
            tee_type: serde_json::from_value(i["tee_type"].clone()).expect("a TEE type"),
            measurement: i["measurement"].as_str().expect("a measurement"),
            name: i["name"].as_str().expect("a name"),
            is_share: i["is_share"].as_bool().expect("is_share"),
            gpus: None,
        };
        let claims = release_receipt::claims(&input);

        let key = p256::ecdsa::SigningKey::from_bytes(&[0x2au8; 32].into()).unwrap();
        let signer = ResultSigner::Tee(Box::new(crate::result_signer::TeeSigner::assemble(
            key,
            &[0u8; 1184],
            Utc::now(),
        )));
        let evidence = signer.evidence().expect("a TEE signer has evidence").clone();
        let token = emit_release_receipt(&signer, &claims).await.expect("the emitter signs");
        assert_eq!(token, v["token"].as_str().expect("the fixture's token"), "the fixture's bytes");

        let header = jsonwebtoken::decode_header(&token).expect("a JWS header");
        assert_eq!(header.alg, jsonwebtoken::Algorithm::ES256);
        assert_eq!(header.kid.as_deref(), Some(evidence.kid.as_str()));
        assert_eq!(header.typ.as_deref(), Some(release_receipt::TYP));

        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
        validation.validate_exp = false;
        validation.validate_aud = false;
        validation.required_spec_claims.clear();
        validation.set_issuer(&[i["issuer"].as_str().expect("an issuer")]);
        let decoded = jsonwebtoken::decode::<serde_json::Value>(
            &token,
            &jsonwebtoken::DecodingKey::from_ec_components(&evidence.jwk.x, &evidence.jwk.y)
                .expect("the published JWK is a P-256 point"),
            &validation,
        )
        .expect("a standard library accepts the receipt under the published key");
        assert_eq!(decoded.claims["receipt"], release_receipt::VERSION);
        assert!(decoded.claims.get("aud").is_none() && decoded.claims.get("exp").is_none());
        let okms = P256Signer::new();
        assert!(jsonwebtoken::decode::<serde_json::Value>(
            &token,
            &jsonwebtoken::DecodingKey::from_ec_der(&okms.public_point()),
            &validation,
        )
        .is_err());
    }

    /// The signature must be 64 raw bytes, not DER.
    ///
    /// Asserted on the wire rather than through the library, because a
    /// library that accepted both would hide the difference. DER for a P-256
    /// signature is 70-72 bytes and starts with `0x30`; `r ‖ s` is exactly
    /// 64 and starts with whatever `r` starts with.
    #[tokio::test]
    async fn the_signature_on_the_wire_is_raw_r_s() {
        let signer = P256Signer::new();
        let jwt = emit_attestation_jwt(&signer, &KeyRef::jwt_signing("test"), &a_result())
            .await
            .expect("the emitter signs");

        let signature_b64 = jwt.rsplit('.').next().expect("a compact JWS has three parts");
        let signature = occam_shared::crypto::base64url_decode(signature_b64)
            .expect("the emitter writes base64url");

        // The length alone tells the two forms apart. A first byte other than
        // 0x30 (DER's SEQUENCE tag) was asserted here too until 2026-10-31,
        // when it failed in WSL: r is random, so a raw signature starts with
        // 0x30 once in 256.
        assert_eq!(
            signature.len(),
            64,
            "RFC 7515 wants r ‖ s for ES256; DER would be 70-72 bytes"
        );
    }

    /// A token signed for one audience must not validate for another.
    ///
    /// `aud` was absent from the result until it was added deliberately, and
    /// its absence was not merely an interoperability gap: a token valid
    /// everywhere is a token obtained for one service and replayed against
    /// the next. This asserts that the claim is not just present but load
    /// bearing, using the third-party validator to enforce it.
    #[tokio::test]
    async fn the_result_does_not_validate_for_an_audience_it_was_not_issued_to() {
        let signer = P256Signer::new();
        let jwt = emit_attestation_jwt(&signer, &KeyRef::jwt_signing("test"), &a_result())
            .await
            .expect("the emitter signs");

        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
        validation.set_audience(&["https://someone-else.test.invalid"]);
        validation.set_issuer(&[ISSUER]);

        let outcome = jsonwebtoken::decode::<serde_json::Value>(
            &jwt,
            &jsonwebtoken::DecodingKey::from_ec_der(&signer.public_point()),
            &validation,
        );
        assert!(
            outcome.is_err(),
            "a result issued for one Relying Party must be refused by another"
        );
    }

    /// Both encodings reach the same JOSE signature.
    ///
    /// The double above now returns what OKMS returns, so the DER branch of
    /// `to_jose_signature` is no longer exercised by anything else. It is kept
    /// for a KMS that answers the other way, and a branch nothing covers is
    /// how the mistake this test was written for happened in the first place.
    #[test]
    fn raw_and_der_forms_convert_to_the_same_jose_signature() {
        let key = P256Signer::new();
        let signature: Signature = key.0.sign(b"a message");

        let from_raw = to_jose_signature(&signature.to_bytes())
            .expect("the raw pair is already the JOSE form");
        let from_der =
            to_jose_signature(signature.to_der().as_bytes()).expect("a DER signature converts");

        assert_eq!(from_raw, from_der, "same signature, one wire form");
        assert_eq!(from_raw.len(), 64, "RFC 7515 wants the fixed-width pair");
    }

    /// `nbf` is `iat` (2026-09-28): a result is valid from the moment it is
    /// issued, and `exp` is exactly its lifetime after that.
    #[test]
    fn a_result_is_valid_from_its_issue_time() {
        let before = Utc::now().timestamp();
        let claims = a_result();
        assert_eq!(claims.nbf, claims.iat);
        assert_eq!(claims.exp, claims.iat + 3600);
        assert!(claims.nbf >= before, "nbf is now, not some earlier time");
        let written = serde_json::to_value(&claims).expect("claims serialise");
        assert_eq!(written["nbf"], written["iat"], "and the token says so");
    }

    /// Bytes in neither encoding are refused rather than emitted.
    #[test]
    fn a_signature_in_no_recognised_encoding_is_refused() {
        for bad in [vec![], vec![0u8; 8], vec![0xFFu8; 71]] {
            assert!(
                to_jose_signature(&bad).is_err(),
                "{} bytes of nothing must not become a JWS signature",
                bad.len()
            );
        }
    }
}

/// A composite result's GPU claims and profile (lot B300-09, 2026-10-14):
/// built in one place from the verifier's answer, refused on anything the
/// verdict cannot have given. Not frozen: the bytes of a whole composite
/// payload are held by `rest::attest`'s `composite_bytes_tests`, against the
/// shared fixture.
#[cfg(test)]
pub mod composite_tests {
    use super::{eat_profile_uri, eat_profile_v3_uri, gpu_claims, into_composite, GpuClaimsRefusal};
    use occam_shared::gpu_appraisal::GpuAppraisal;
    use occam_shared::gpu_tcb::OcspStatus;
    use occam_shared::types::{TcbStatus, TeeType};
    use uuid::Uuid;

    const ISSUER: &str = "https://cp.test.invalid/api";
    const ENCLAVE: Uuid = Uuid::from_u128(0x0192_f3a1_7c2e_7d40_9b1a_3c5d_7e9f_1a2b);

    /// The verifier's answer for GPUs declared at `indices`, in that order,
    /// as verifier-svc writes it for a set NRAS accepted.
    pub fn appraisal(indices: &[u8]) -> GpuAppraisal {
        let gpus: Vec<serde_json::Value> = indices
            .iter()
            .enumerate()
            .map(|(position, index)| {
                serde_json::json!({
                    "position": position, "index": index, "hwmodel": "GB100",
                    "driver_version": "580.95.05", "vbios_version": "97.00.0B.00.01",
                })
            })
            .collect();
        serde_json::from_value(serde_json::json!({
            "composite": "SEV_SNP_WITH_NVIDIA_GPU",
            "source": "nras",
            "tcb_status": "UpToDate",
            "ocsp_status": "good",
            "rims_verified": true,
            "gpus": gpus,
        }))
        .expect("the verifier's answer reads")
    }

    fn template() -> occam_shared::types::AttestationClaims {
        let mut c = super::build_claims_template(ISSUER, "eu-west-gra", ENCLAVE, Uuid::from_u128(3), 3600, &[], None);
        c.tee_type = TeeType::SevSnpWithNvidiaGpu;
        c.cpu_claims.tee = TeeType::SevSnp;
        c
    }

    /// The fixture's two GPU identifiers, computed outside the Rust
    /// (`tools/testdata/gpu-binding-vectors.py`).
    const GPU_ID_0: &str = "8b673ef7-1418-8c3e-8fcc-c87056580b07";
    const GPU_ID_7: &str = "d7e2de87-30ce-84d6-b523-82fb4b5b8f81";

    #[test]
    fn gpu_claims_are_one_per_gpu_in_the_order_sent_with_the_opaque_id() {
        let claims = gpu_claims(ENCLAVE, &appraisal(&[0, 7])).expect("built");
        assert_eq!(claims.len(), 2);
        assert_eq!((claims[0].index, claims[1].index), (0, 7), "the order sent");
        assert_eq!(claims[0].gpu_id.to_string(), GPU_ID_0);
        assert_eq!(claims[1].gpu_id.to_string(), GPU_ID_7, "the declared index, not the position");
        for c in &claims {
            assert_eq!(c.gpu_id, occam_shared::gpu_binding::gpu_id(ENCLAVE, c.index));
            assert_eq!(c.hwmodel, "GB100");
            assert_eq!(c.driver_version.as_deref(), Some("580.95.05"));
            assert_eq!(c.vbios_version.as_deref(), Some("97.00.0B.00.01"));
            assert_eq!(c.tcb_status, TcbStatus::UpToDate);
            assert_eq!(c.verdict_source.as_str(), "nras");
            assert_eq!(c.ocsp_status, OcspStatus::Good);
            assert!(c.rim_driver_ok && c.rim_vbios_ok);
        }
        let reversed = gpu_claims(ENCLAVE, &appraisal(&[7, 0])).expect("built");
        assert_eq!((reversed[0].index, reversed[1].index), (7, 0), "kept in the order sent");
    }

    #[test]
    fn a_composite_result_names_profile_v3_and_a_cpu_result_v2() {
        let mut c = template();
        assert_eq!(c.eat_profile, eat_profile_uri(ISSUER));
        assert!(c.gpu_claims.is_none());
        into_composite(&mut c, ISSUER, &appraisal(&[0, 7])).expect("a composite");
        assert_eq!(c.eat_profile, eat_profile_v3_uri(ISSUER));
        assert_eq!(c.eat_profile, "https://cp.test.invalid/api/eat/profile/v3");
        assert_eq!(c.gpu_claims.as_ref().map(Vec::len), Some(2));
        let cpu = super::build_claims_template(ISSUER, "eu-west-gra", ENCLAVE, Uuid::from_u128(3), 3600, &[], None);
        assert_eq!(cpu.eat_profile, "https://cp.test.invalid/api/eat/profile/v2");
        assert!(cpu.gpu_claims.is_none());
    }

    /// Each rule, with the claims left as they were; then the control.
    #[test]
    fn into_composite_refuses_what_the_verdict_cannot_have_given() {
        let refused = |c: &mut occam_shared::types::AttestationClaims, a: &GpuAppraisal| {
            let before = serde_json::to_string(&*c).expect("serialises");
            let got = into_composite(c, ISSUER, a).expect_err("refused");
            assert_eq!(serde_json::to_string(&*c).expect("serialises"), before, "{got}: the claims moved");
            got
        };
        let mut other = appraisal(&[0]);
        other.composite = TeeType::TdxWithNvidiaGpu;
        assert!(matches!(refused(&mut template(), &other), GpuClaimsRefusal::CompositeMismatch { .. }));
        let mut cpu_type = template();
        cpu_type.tee_type = TeeType::SevSnp;
        let mut cpu_answer = appraisal(&[0]);
        cpu_answer.composite = TeeType::SevSnp;
        assert_eq!(refused(&mut cpu_type, &cpu_answer), GpuClaimsRefusal::NotComposite(TeeType::SevSnp));
        let mut tee_is_composite = template();
        tee_is_composite.cpu_claims.tee = TeeType::SevSnpWithNvidiaGpu;
        assert!(matches!(refused(&mut tee_is_composite, &appraisal(&[0])), GpuClaimsRefusal::CpuTeeMismatch { .. }));
        assert_eq!(refused(&mut template(), &appraisal(&[])), GpuClaimsRefusal::NoGpu);
        let seventeen: Vec<u8> = (0..17).collect();
        assert_eq!(refused(&mut template(), &appraisal(&seventeen)), GpuClaimsRefusal::TooManyGpus(17));
        assert_eq!(refused(&mut template(), &appraisal(&[7, 0, 7])), GpuClaimsRefusal::IndexRepeated(7));
        let mut no_model = appraisal(&[0, 7]);
        no_model.gpus[1].hwmodel = None;
        assert_eq!(refused(&mut template(), &no_model), GpuClaimsRefusal::HwmodelMissing(7));
        let mut unknown = appraisal(&[0]);
        unknown.tcb_status = TcbStatus::Unknown;
        assert_eq!(refused(&mut template(), &unknown), GpuClaimsRefusal::TcbStatus(TcbStatus::Unknown));
        let mut absent = appraisal(&[0]);
        absent.ocsp_status = OcspStatus::Absent;
        assert_eq!(refused(&mut template(), &absent), GpuClaimsRefusal::Ocsp(OcspStatus::Absent));
        let mut rims = appraisal(&[0]);
        rims.rims_verified = false;
        assert_eq!(refused(&mut template(), &rims), GpuClaimsRefusal::RimsNotVerified);
        // The control: the same template and answer, nothing broken, pass.
        into_composite(&mut template(), ISSUER, &appraisal(&[0, 7])).expect("accepted");
        let sixteen: Vec<u8> = (0..16).collect();
        into_composite(&mut template(), ISSUER, &appraisal(&sixteen)).expect("sixteen GPUs");
    }

    /// AI-SEC-06: a GPU claim carries ten keys, in this order, and nothing
    /// that identifies the hardware; its `gpu_id` is a version 8 UUID.
    #[test]
    fn no_gpu_claim_carries_hardware_identity() {
        const DECLARED: [&str; 10] = [
            "index", "gpu_id", "hwmodel", "driver_version", "vbios_version", "tcb_status", "verdict_source",
            "ocsp_status", "rim_driver_ok", "rim_vbios_ok",
        ];
        let claims = gpu_claims(ENCLAVE, &appraisal(&[0])).expect("built");
        let wire = serde_json::to_value(&claims[0]).expect("serialises");
        let mut keys: Vec<&str> = wire.as_object().expect("an object").keys().map(String::as_str).collect();
        keys.sort_unstable();
        let mut declared = DECLARED.to_vec();
        declared.sort_unstable();
        assert_eq!(keys, declared, "exactly these ten keys");
        let text = serde_json::to_string(&claims[0]).expect("serialises");
        let order: Vec<usize> = DECLARED
            .iter()
            .map(|k| text.find(&format!("\"{k}\"")).expect("the key is written"))
            .collect();
        assert!(order.windows(2).all(|w| w[0] < w[1]), "the declared order: {text}");
        // A version NRAS did not give is written null, never skipped: the
        // same ten keys, the two versions `null`.
        let mut unversioned = appraisal(&[0]);
        unversioned.gpus[0].driver_version = None;
        unversioned.gpus[0].vbios_version = None;
        let bare = gpu_claims(ENCLAVE, &unversioned).expect("built");
        let bare_wire = serde_json::to_value(&bare[0]).expect("serialises");
        let mut bare_keys: Vec<&str> = bare_wire.as_object().expect("an object").keys().map(String::as_str).collect();
        bare_keys.sort_unstable();
        assert_eq!(bare_keys, declared, "the ten keys, the versions null");
        let bare_text = serde_json::to_string(&bare[0]).expect("serialises");
        assert!(bare_text.contains("\"driver_version\":null,\"vbios_version\":null"), "{bare_text}");
        for banned in ["ueid", "serial", "pdi", "uuid"] {
            assert!(!keys.iter().any(|k| k.contains(banned)), "{banned}: {text}");
        }
        assert_eq!(claims[0].gpu_id.get_version_num(), 8);
    }
}

/// The JWS header and signing input of 2026-10-12, frozen before the B300 work
/// (B300-02), with the template's defaults a result keeps when nothing sets
/// them. Written from `signing_input` and `build_claims_template` (the header
/// is a `json!` object, its keys written sorted) and seen green on 5913b93a;
/// never edited. The payload's own bytes are frozen in `rest::attest`'s
/// `frozen_bytes_tests`.
#[cfg(test)]
mod frozen_header_tests {
    use super::{build_claims_template, signing_input};
    use occam_shared::crypto::base64url_encode;
    use uuid::Uuid;

    const ENCLAVE: Uuid = Uuid::from_u128(0x0192_f3a1_7c2e_7d40_9b1a_3c5d_7e9f_1a2b);

    /// `{"alg":"ES256","kid":"kid-1","typ":"JWT"}`, base64url without padding:
    /// computed on 2026-10-12 with Python's `base64.urlsafe_b64encode`.
    const FROZEN_HEADER_KID_1: &str = "eyJhbGciOiJFUzI1NiIsImtpZCI6ImtpZC0xIiwidHlwIjoiSldUIn0";

    #[test]
    fn the_jws_header_and_signing_input_are_frozen() {
        let mut claims = build_claims_template(
            "https://cp.test.invalid",
            "test",
            ENCLAVE,
            Uuid::from_u128(3),
            3600,
            &["https://rp.test.invalid".to_owned()],
            Some("cnAtbm9uY2U".to_owned()),
        );
        claims.jti = Uuid::from_u128(1);
        claims.iat = 1_800_000_000;
        claims.nbf = 1_800_000_000;
        claims.exp = 1_800_003_600;
        let input = signing_input("kid-1", &claims).expect("the claims serialise");
        let payload = serde_json::to_string(&claims).expect("the claims serialise");
        assert_eq!(input, format!("{FROZEN_HEADER_KID_1}.{}", base64url_encode(payload.as_bytes())));
        assert_eq!(
            FROZEN_HEADER_KID_1,
            base64url_encode(br#"{"alg":"ES256","kid":"kid-1","typ":"JWT"}"#)
        );
    }

    /// What a result carries when nothing sets it: no GPU claims (written
    /// `null`), no signed policy and no key (absent), `eat_nonce` equal to
    /// `nonce`, the v2 profile under the issuer, a RAND UEID, valid from its
    /// issue time for its lifetime.
    #[test]
    fn the_templates_defaults_are_frozen() {
        let with = build_claims_template(
            "https://cp.test.invalid/api",
            "eu-west-gra",
            ENCLAVE,
            Uuid::from_u128(3),
            3600,
            &["https://rp.test.invalid".to_owned()],
            Some("cnAtbm9uY2U".to_owned()),
        );
        assert!(with.gpu_claims.is_none());
        assert!(with.policy.is_none());
        assert!(with.enclave_encryption_key.is_none());
        assert_eq!(with.nonce.as_deref(), Some("cnAtbm9uY2U"));
        assert_eq!(with.eat_nonce.as_deref(), Some("cnAtbm9uY2U"));
        assert_eq!(with.eat_profile, "https://cp.test.invalid/api/eat/profile/v2");
        assert_eq!(with.ueid, "010192f3a17c2e7d409b1a3c5d7e9f1a2b");
        assert_eq!(with.sub, "0192f3a1-7c2e-7d40-9b1a-3c5d7e9f1a2b");
        assert_eq!(with.nbf, with.iat);
        assert_eq!(with.exp, with.iat + 3600);
        let wire = serde_json::to_value(&with).expect("the claims serialise");
        assert!(wire.get("gpu_claims").is_some_and(serde_json::Value::is_null), "{wire}");
        assert!(wire.get("policy").is_none() && wire.get("enclave_encryption_key").is_none(), "{wire}");

        let without = build_claims_template(
            "https://cp.test.invalid/api",
            "eu-west-gra",
            ENCLAVE,
            Uuid::from_u128(3),
            3600,
            &["https://rp.test.invalid".to_owned()],
            None,
        );
        assert!(without.nonce.is_none() && without.eat_nonce.is_none());
        let wire = serde_json::to_value(&without).expect("the claims serialise");
        assert!(wire.get("nonce").is_none() && wire.get("eat_nonce").is_none(), "{wire}");
    }
}
