//! OCSP for the certificates of a GPU's device chain and of a RIM's chain
//! (B300-22, route B): the request, and the answer read and verified.
//!
//! ## Where it comes from
//!
//! A port of libnvat 2.0.0 (attestation-sdk `11b2bfeb`,
//! `nv-attestation-sdk-cpp/`): the request, one certificate, a CertID over
//! SHA-256 (`include/nv_attestation/nv_ocsp.h:59-61`) and a nonce
//! (`src/nv_ocsp.cpp:160-198`, `OCSP_request_add1_nonce`); the answer
//! (`get_ocsp_response_from_raw`, :200-256: successful, a basic response),
//! its verification (`validate_ocsp_response`, :374-435: OpenSSL's
//! `OCSP_basic_verify`, the responder's signature and its authority), the
//! status of our CertID (`get_ocsp_status`, :437-531: `OCSP_resp_find_status`,
//! thisUpdate, nextUpdate, producedAt, the revocation reason), the nonce
//! (`OCSP_check_nonce`, :366-369), and the cache key, the SHA-256 CertID's
//! DER (`NvHttpOcspCacheClient::get_cache_key`, :663-686). The rules of a
//! responder's authority are RFC 6960's (section 4.2.2.2): the issuer of the
//! certificate itself, or a responder it issued with id-kp-OCSPSigning,
//! which is what NVIDIA's answers carry (every answer of the capture of
//! 2026-10-15: a delegated responder, ResponderID byKey, ecdsa-with-SHA384).
//!
//! ## Choices of this crate, fail-closed
//!
//! - **The window is checked** at the caller's time: thisUpdate no later
//!   than [`CLOCK_SKEW_SECS`] after it (OpenSSL's `ocsp` command default,
//!   `apps/ocsp.c` `MAX_VALIDITY_PERIOD`), nextUpdate no earlier; an answer
//!   without nextUpdate only within [`CLOCK_SKEW_SECS`] of its thisUpdate.
//!   libnvat records a stale answer in a claim and refuses nothing.
//! - **The nonce is required on a fresh answer** ([`verify`] given
//!   `Some`), where libnvat records a mismatch in a claim; an answer read
//!   back from a cache carries the nonce of the request that fetched it, so
//!   it is checked then and not again (`None`): a cached `good` is replayed
//!   until its nextUpdate, by design (Q-14: "cached until its nextUpdate").
//! - **Two algorithms**: the answer signed ecdsa-with-SHA384 under a P-384
//!   responder key; a delegated responder's certificate signed
//!   ecdsa-with-SHA384 or ecdsa-with-SHA256 by its issuer's P-384 key, NVIDIA
//!   signing some with SHA-256 (measured on 2026-10-15). Nothing else.
//! - **The status of a chain is its most severe certificate's**
//!   ([`chain_status`]): libnvat keeps the first status that is not good
//!   (`src/nv_x509.cpp:560-620`), so that an `unknown` can hide a `revoked`
//!   further up; this crate cannot.

use sha1::Sha1;
use sha2::{Digest, Sha256};
use x509_cert::der::asn1::{Any, Null, ObjectIdentifier, OctetString};
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::{CrlReason, ExtendedKeyUsage};
use x509_cert::ext::Extension;
use x509_cert::spki::AlgorithmIdentifierOwned;
use x509_cert::Certificate;
use x509_ocsp::ext::Nonce;
use x509_ocsp::{
    BasicOcspResponse, CertId, CertStatus, OcspRequest, OcspResponse, OcspResponseStatus, Request, ResponderId,
    TbsRequest, Version,
};

use crate::chain::{p384_key, window, Window};

/// The bytes of a request's nonce (RFC 8954 section 2.1 bounds it to 32).
pub const NONCE_LEN: usize = 32;
/// How far ahead of the caller's clock thisUpdate may be.
pub const CLOCK_SKEW_SECS: u64 = 300;
/// The largest answer read: NVIDIA's are about 1 KB.
pub const MAX_ANSWER_BYTES: usize = 16 * 1024;

const OID_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const OID_OCSP_BASIC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.1");
const OID_OCSP_NONCE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.2");
const OID_KP_OCSP_SIGNING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.9");
const OID_EXTENDED_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");
const OID_ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const OID_ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");

/// What NVIDIA's OCSP says of a certificate, in an answer that verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateStatus {
    /// `good`.
    Good,
    /// `revoked`, for any reason but `certificateHold`: the reason, when
    /// the answer gives one (RFC 5280 section 5.3.1's number).
    Revoked(Option<u8>),
    /// `revoked` with the reason `certificateHold` (6): Q-13 refuses it on
    /// its own.
    OnHold,
    /// `unknown`: the responder does not know the certificate.
    Unknown,
}

/// An answer that verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OcspAnswer {
    /// The certificate's status.
    pub status: CertificateStatus,
    /// thisUpdate, seconds since 1970.
    pub this_update: u64,
    /// nextUpdate, seconds since 1970, when the answer gives one: how long a
    /// cache may keep it. An answer without one is not cached.
    pub next_update: Option<u64>,
    /// producedAt, seconds since 1970.
    pub produced_at: u64,
}

/// Why an answer is not one this crate reads as a status. Every refusal
/// stands for "no answer that verifies", `gpu_tcb`'s `OcspStatus::Absent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OcspRefusal {
    /// The certificates cannot be made into a CertID or a request.
    #[error("the certificate cannot be named in an OCSP request")]
    CertId,
    /// Not DER, larger than [`MAX_ANSWER_BYTES`], not an OCSPResponse.
    #[error("the OCSP answer is not readable")]
    Unreadable,
    /// `responseStatus` other than `successful`.
    #[error("the OCSP responder did not answer successfully")]
    NotSuccessful,
    /// Not a basic response.
    #[error("the OCSP answer is not a basic response")]
    NotBasic,
    /// No certificate of the answer, nor the issuer, is the responder its
    /// ResponderID names.
    #[error("the OCSP answer's responder is not among its certificates")]
    ResponderUnknown,
    /// The responder is not the issuer, nor a responder the issuer delegated.
    #[error("the OCSP responder is not authorised for this certificate")]
    ResponderNotAuthorised,
    /// Another algorithm than ecdsa-with-SHA384, or the signature does not
    /// verify under the responder's key.
    #[error("the OCSP answer's signature does not verify")]
    Signature,
    /// No SingleResponse names this certificate.
    #[error("the OCSP answer says nothing of this certificate")]
    CertIdAbsent,
    /// thisUpdate after the caller's time (and the skew), nextUpdate before
    /// it, or no nextUpdate and a thisUpdate too old.
    #[error("the OCSP answer is outside its validity window")]
    Window,
    /// A fresh answer without the request's nonce, or with another.
    #[error("the OCSP answer does not carry the request's nonce")]
    Nonce,
}

/// Seconds since 1970 of an OCSP time.
fn unix(t: &x509_ocsp::OcspGeneralizedTime) -> u64 {
    t.0.to_unix_duration().as_secs()
}

/// A certificate's public key bits: what a CertID's issuerKeyHash and a
/// ResponderID byKey hash.
fn key_bits(cert: &Certificate) -> &[u8] {
    cert.tbs_certificate.subject_public_key_info.subject_public_key.raw_bytes()
}

/// The CertID of `subject`, issued by `issuer`, over SHA-256: libnvat's
/// default (`include/nv_attestation/nv_ocsp.h:59-61`), its algorithm's
/// parameters NULL as OpenSSL writes them.
///
/// # Errors
///
/// [`OcspRefusal::CertId`].
pub fn cert_id(subject: &Certificate, issuer: &Certificate) -> Result<CertId, OcspRefusal> {
    let name = issuer.tbs_certificate.subject.to_der().map_err(|_| OcspRefusal::CertId)?;
    Ok(CertId {
        hash_algorithm: AlgorithmIdentifierOwned { oid: OID_SHA256, parameters: Some(Any::from(Null)) },
        issuer_name_hash: OctetString::new(Sha256::digest(&name).to_vec()).map_err(|_| OcspRefusal::CertId)?,
        issuer_key_hash: OctetString::new(Sha256::digest(key_bits(issuer)).to_vec()).map_err(|_| OcspRefusal::CertId)?,
        serial_number: subject.tbs_certificate.serial_number.clone(),
    })
}

/// The cache key of `subject`'s answer: the lowercase hexadecimal SHA-256 of
/// its CertID's DER (`src/nv_ocsp.cpp:663-686`, which keeps the DER itself).
///
/// # Errors
///
/// [`OcspRefusal::CertId`].
pub fn cache_key(subject: &Certificate, issuer: &Certificate) -> Result<String, OcspRefusal> {
    let der = cert_id(subject, issuer)?.to_der().map_err(|_| OcspRefusal::CertId)?;
    Ok(crate::anchors::sha256_hex(&der))
}

/// The DER of a request for `subject`'s status, carrying `nonce`.
///
/// # Errors
///
/// [`OcspRefusal::CertId`].
pub fn request(subject: &Certificate, issuer: &Certificate, nonce: &[u8; NONCE_LEN]) -> Result<Vec<u8>, OcspRefusal> {
    let nonce = Nonce::new(nonce.to_vec()).map_err(|_| OcspRefusal::CertId)?;
    let value = nonce.to_der().map_err(|_| OcspRefusal::CertId)?;
    let extension = Extension {
        extn_id: OID_OCSP_NONCE,
        critical: false,
        extn_value: OctetString::new(value).map_err(|_| OcspRefusal::CertId)?,
    };
    let req = OcspRequest {
        tbs_request: TbsRequest {
            version: Version::V1,
            requestor_name: None,
            request_list: vec![Request { req_cert: cert_id(subject, issuer)?, single_request_extensions: None }],
            request_extensions: Some(vec![extension]),
        },
        optional_signature: None,
    };
    req.to_der().map_err(|_| OcspRefusal::CertId)
}

/// Whether two CertIDs name the same certificate: the hash algorithm's OID
/// (its parameters NULL or absent alike, as OpenSSL's `OCSP_id_cmp` reads
/// them), both hashes and the serial.
fn same_cert_id(a: &CertId, b: &CertId) -> bool {
    a.hash_algorithm.oid == b.hash_algorithm.oid
        && a.issuer_name_hash == b.issuer_name_hash
        && a.issuer_key_hash == b.issuer_key_hash
        && a.serial_number == b.serial_number
}

/// Whether `cert` carries id-kp-OCSPSigning in its extended key usage.
fn delegated(cert: &Certificate) -> bool {
    cert.tbs_certificate.extensions.as_ref().is_some_and(|exts| {
        exts.iter().filter(|e| e.extn_id == OID_EXTENDED_KEY_USAGE).any(|e| {
            ExtendedKeyUsage::from_der(e.extn_value.as_bytes()).is_ok_and(|eku| eku.0.contains(&OID_KP_OCSP_SIGNING))
        })
    })
}

/// Whether `issuer`'s P-384 key signed `responder`'s certificate, under
/// ecdsa-with-SHA384 or ecdsa-with-SHA256: NVIDIA signs some responders'
/// certificates with SHA-256 (measured on 2026-10-15: "NVIDIA OCSP Responder
/// L3 GH100 003", the responder of the VBIOS RIM signer of the published
/// Hopper sample), where every certificate of a device or RIM chain is
/// ecdsa-with-SHA384, which [`crate::chain`] alone admits.
fn issued_by(responder: &Certificate, issuer: &Certificate) -> bool {
    use p384::ecdsa::signature::hazmat::PrehashVerifier as _;
    let algorithm = responder.signature_algorithm.oid;
    if algorithm != responder.tbs_certificate.signature.oid {
        return false;
    }
    let Ok(key) = p384_key(issuer) else {
        return false;
    };
    let Some(Ok(signature)) = responder.signature.as_bytes().map(p384::ecdsa::Signature::from_der) else {
        return false;
    };
    let Ok(tbs) = responder.tbs_certificate.to_der() else {
        return false;
    };
    if algorithm == OID_ECDSA_SHA384 {
        key.verify_prehash(&sha2::Sha384::digest(&tbs), &signature).is_ok()
    } else if algorithm == OID_ECDSA_SHA256 {
        key.verify_prehash(&Sha256::digest(&tbs), &signature).is_ok()
    } else {
        false
    }
}

/// Whether `cert` is the responder `id` names.
fn names(id: &ResponderId, cert: &Certificate) -> bool {
    match id {
        ResponderId::ByName(name) => name.to_der().ok() == cert.tbs_certificate.subject.to_der().ok(),
        ResponderId::ByKey(hash) => hash.as_bytes() == &Sha1::digest(key_bits(cert))[..],
    }
}

/// Read and verify the answer `der` about `subject` (issued by `issuer`) at
/// `now_unix`.
///
/// `expected_nonce` is the request's nonce on a fresh answer,
/// `None` for one read back from a cache. `issuer` must be a certificate of
/// a chain already verified to its pinned root: a delegated responder is
/// trusted because that issuer issued it.
///
/// # Errors
///
/// The [`OcspRefusal`] of the first check that fails, in this order:
/// readable, successful, basic, the responder found, authorised, its
/// signature, our CertID, the window, the nonce.
pub fn verify(
    der: &[u8],
    subject: &Certificate,
    issuer: &Certificate,
    expected_nonce: Option<&[u8; NONCE_LEN]>,
    now_unix: u64,
) -> Result<OcspAnswer, OcspRefusal> {
    if der.len() > MAX_ANSWER_BYTES {
        return Err(OcspRefusal::Unreadable);
    }
    let response = OcspResponse::from_der(der).map_err(|_| OcspRefusal::Unreadable)?;
    if response.to_der().ok().as_deref() != Some(der) {
        return Err(OcspRefusal::Unreadable);
    }
    if response.response_status != OcspResponseStatus::Successful {
        return Err(OcspRefusal::NotSuccessful);
    }
    let bytes = response.response_bytes.ok_or(OcspRefusal::NotBasic)?;
    if bytes.response_type != OID_OCSP_BASIC {
        return Err(OcspRefusal::NotBasic);
    }
    let basic = BasicOcspResponse::from_der(bytes.response.as_bytes()).map_err(|_| OcspRefusal::Unreadable)?;
    let data = &basic.tbs_response_data;

    // The responder: the issuer itself, or a certificate of the answer.
    let candidates: Vec<&Certificate> =
        std::iter::once(issuer).chain(basic.certs.iter().flatten()).collect();
    let signer = *candidates
        .iter()
        .find(|c| names(&data.responder_id, c))
        .ok_or(OcspRefusal::ResponderUnknown)?;
    let is_issuer = signer.to_der().ok() == issuer.to_der().ok();
    if !is_issuer {
        // RFC 6960 section 4.2.2.2: issued by the CA that issued the
        // certificate, and id-kp-OCSPSigning; in its window at the caller's time.
        let named = signer.tbs_certificate.issuer.to_der().ok() == issuer.tbs_certificate.subject.to_der().ok();
        if !named || !issued_by(signer, issuer) || !delegated(signer) || window(signer, now_unix) != Window::Inside {
            return Err(OcspRefusal::ResponderNotAuthorised);
        }
    }
    if basic.signature_algorithm.oid != OID_ECDSA_SHA384 {
        return Err(OcspRefusal::Signature);
    }
    let tbs = data.to_der().map_err(|_| OcspRefusal::Unreadable)?;
    let key = p384_key(signer).map_err(|()| OcspRefusal::Signature)?;
    let signature = basic.signature.as_bytes().ok_or(OcspRefusal::Signature)?;
    let signature = p384::ecdsa::Signature::from_der(signature).map_err(|_| OcspRefusal::Signature)?;
    {
        use p384::ecdsa::signature::Verifier as _;
        key.verify(&tbs, &signature).map_err(|_| OcspRefusal::Signature)?;
    }

    let ours = cert_id(subject, issuer)?;
    let single = data.responses.iter().find(|r| same_cert_id(&r.cert_id, &ours)).ok_or(OcspRefusal::CertIdAbsent)?;
    let this_update = unix(&single.this_update);
    let next_update = single.next_update.as_ref().map(unix);
    if this_update > now_unix.saturating_add(CLOCK_SKEW_SECS) {
        return Err(OcspRefusal::Window);
    }
    match next_update {
        Some(next) if next < now_unix => return Err(OcspRefusal::Window),
        None if now_unix > this_update.saturating_add(CLOCK_SKEW_SECS) => return Err(OcspRefusal::Window),
        _ => {}
    }
    if let Some(expected) = expected_nonce {
        let echoed = data
            .response_extensions
            .iter()
            .flatten()
            .find(|e| e.extn_id == OID_OCSP_NONCE)
            .and_then(|e| Nonce::from_der(e.extn_value.as_bytes()).ok());
        if echoed.is_none_or(|n| n.0.as_bytes() != expected.as_slice()) {
            return Err(OcspRefusal::Nonce);
        }
    }
    let status = match &single.cert_status {
        CertStatus::Good(_) => CertificateStatus::Good,
        CertStatus::Revoked(info) => match info.revocation_reason {
            Some(CrlReason::CertificateHold) => CertificateStatus::OnHold,
            Some(reason) => CertificateStatus::Revoked(Some(reason as u8)),
            None => CertificateStatus::Revoked(None),
        },
        CertStatus::Unknown(_) => CertificateStatus::Unknown,
    };
    Ok(OcspAnswer { status, this_update, next_update, produced_at: unix(&data.produced_at) })
}

/// What a chain's certificates say together.
///
/// The most severe first: [`ChainOcsp::Revoked`], then [`ChainOcsp::OnHold`], then
/// [`ChainOcsp::Absent`] (an answer that did not verify, an `unknown`, none),
/// then [`ChainOcsp::Good`] when every certificate's is good. The words of
/// `occam_shared::gpu_tcb::OcspStatus`, which this crate does not depend on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainOcsp {
    /// Every certificate `good`.
    Good,
    /// A certificate revoked.
    Revoked,
    /// A certificate on hold.
    OnHold,
    /// A certificate without an answer that verifies, or `unknown`.
    Absent,
}

/// The status of a chain from each of its certificates': `None` for one
/// without an answer that verified. An empty chain has no good answer.
#[must_use]
pub fn chain_status(each: &[Option<CertificateStatus>]) -> ChainOcsp {
    let rank = |s: &Option<CertificateStatus>| match s {
        Some(CertificateStatus::Revoked(_)) => 0,
        Some(CertificateStatus::OnHold) => 1,
        None | Some(CertificateStatus::Unknown) => 2,
        Some(CertificateStatus::Good) => 3,
    };
    match each.iter().map(rank).min() {
        Some(0) => ChainOcsp::Revoked,
        Some(1) => ChainOcsp::OnHold,
        Some(3) => ChainOcsp::Good,
        _ => ChainOcsp::Absent,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vectors::{collateral_manifest, fixture_bytes, local_route_expected};
    use x509_cert::der::DecodePem;

    fn pem(rel: &str) -> Certificate {
        let text = String::from_utf8(fixture_bytes(rel)).expect("ASCII");
        Certificate::from_pem(text.trim()).expect("a certificate")
    }

    fn test_answer(name: &str, subject: &Certificate, issuer: &Certificate, nonce: Option<&[u8; 32]>) -> Result<OcspAnswer, OcspRefusal> {
        let now = local_route_expected()["ocsp_now"].as_u64().expect("now");
        verify(&fixture_bytes(&format!("local-route/ocsp/{name}")), subject, issuer, nonce, now)
    }

    fn test_nonce() -> [u8; 32] {
        hex::decode(local_route_expected()["ocsp_nonce"].as_str().expect("hex")).expect("hex").try_into().expect("32")
    }

    /// The certificates of every captured exchange, by the names the capture
    /// gave the files: the SHA-256 of the subject's and the issuer's DER.
    fn captured() -> Vec<(String, Certificate, Certificate, serde_json::Value)> {
        let manifest = collateral_manifest();
        let mut certs: std::collections::HashMap<String, Certificate> = std::collections::HashMap::new();
        let mut add = |c: Certificate| {
            certs.insert(crate::anchors::sha256_hex(&c.to_der().expect("DER")), c);
        };
        for chain in crate::vectors::all_device_chain_pems() {
            for piece in crate::chain::split_pem(std::str::from_utf8(&chain).expect("ASCII")) {
                add(Certificate::from_pem(piece.trim()).expect("a certificate"));
            }
        }
        add(crate::anchors::device_root().expect("root"));
        add(crate::anchors::rim_root().expect("root"));
        for (rel, entry) in manifest["files"].as_object().expect("files") {
            if rel.starts_with("rim-service/") && entry["http"] == 200 {
                let id = rel.trim_start_matches("rim-service/").trim_end_matches(".json");
                let xml = crate::rim::from_service_json(id, &fixture_bytes(&format!("collateral-20261015/{rel}"))).expect(id);
                for c in crate::vectors::rim_certificates(&xml) {
                    add(c);
                }
            }
        }
        manifest["ocsp"]
            .as_object()
            .expect("ocsp")
            .iter()
            .map(|(name, facts)| {
                let s = facts["subject_der_sha256"].as_str().expect("hex");
                let i = facts["issuer_der_sha256"].as_str().expect("hex");
                (name.clone(), certs[s].clone(), certs[i].clone(), facts.clone())
            })
            .collect()
    }

    #[test]
    fn captured_nvidia_answers_verify_at_their_time() {
        let now = collateral_manifest()["captured_at_unix"].as_u64().expect("time");
        let mut seen = std::collections::BTreeMap::new();
        let all = captured();
        assert_eq!(all.len(), 24, "the capture's 24 exchanges");
        for (name, subject, issuer, facts) in all {
            let nonce: [u8; 32] = hex::decode(facts["nonce"].as_str().expect("hex")).expect("hex").try_into().expect("32");
            let der = fixture_bytes(&format!("collateral-20261015/{name}.resp.der"));
            let got = verify(&der, &subject, &issuer, Some(&nonce), now).unwrap_or_else(|e| panic!("{name}: {e}"));
            let word = match got.status {
                CertificateStatus::Good => "good",
                CertificateStatus::OnHold => "on_hold",
                CertificateStatus::Revoked(_) => "revoked",
                CertificateStatus::Unknown => "unknown",
            };
            assert_eq!(word, facts["status"].as_str().expect("status"), "{name}");
            *seen.entry(word).or_insert(0) += 1;
            // This crate's request is the one NVIDIA answered, byte for byte.
            let sent = fixture_bytes(&format!("collateral-20261015/{name}.req.der"));
            assert_eq!(request(&subject, &issuer, &nonce).expect("request"), sent, "{name}");
            // Read back from a cache, without the nonce: the same status.
            assert_eq!(verify(&der, &subject, &issuer, None, now).map(|a| a.status), Ok(got.status), "{name}");
            // Another nonce on a fresh answer is refused.
            assert_eq!(verify(&der, &subject, &issuer, Some(&[0; 32]), now).err(), Some(OcspRefusal::Nonce), "{name}");
            // After its nextUpdate (24 h), refused.
            let next = got.next_update.expect("NVIDIA's answers carry a nextUpdate");
            assert_eq!(verify(&der, &subject, &issuer, None, next + 1).err(), Some(OcspRefusal::Window), "{name}");
            // About another certificate of the chain: not ours.
            assert_eq!(verify(&der, &issuer, &issuer, None, now).err(), Some(OcspRefusal::CertIdAbsent), "{name}");
        }
        // NVIDIA put the signer of its GB100 VBIOS RIM on hold (measured 2026-10-15).
        assert_eq!(seen, std::collections::BTreeMap::from([("good", 23), ("on_hold", 1)]));
    }

    #[test]
    fn hold_revoked_unknown_nonce_window_are_told_apart() {
        let signer = pem("local-route/pki/signer.pem");
        let ca = pem("local-route/pki/ca.pem");
        let root = pem("local-route/pki/root.pem");
        let nonce = test_nonce();
        let fresh = |name: &str| test_answer(name, &signer, &ca, Some(&nonce)).map(|a| a.status);
        assert_eq!(fresh("signer-good.der"), Ok(CertificateStatus::Good));
        assert_eq!(fresh("signer-revoked.der"), Ok(CertificateStatus::Revoked(Some(1))));
        assert_eq!(fresh("signer-revoked-no-reason.der"), Ok(CertificateStatus::Revoked(None)));
        assert_eq!(fresh("signer-hold.der"), Ok(CertificateStatus::OnHold));
        assert_eq!(fresh("signer-unknown.der"), Ok(CertificateStatus::Unknown));
        assert_eq!(fresh("signer-by-the-ca.der"), Ok(CertificateStatus::Good));
        assert_eq!(fresh("signer-other-nonce.der"), Err(OcspRefusal::Nonce));
        assert_eq!(fresh("signer-no-nonce.der"), Err(OcspRefusal::Nonce));
        assert_eq!(fresh("signer-past.der"), Err(OcspRefusal::Window));
        assert_eq!(fresh("signer-future.der"), Err(OcspRefusal::Window));
        assert_eq!(fresh("signer-no-next-update.der"), Err(OcspRefusal::Window));
        assert_eq!(fresh("signer-by-undelegated.der"), Err(OcspRefusal::ResponderNotAuthorised));
        assert_eq!(fresh("signer-by-stranger.der"), Err(OcspRefusal::ResponderNotAuthorised));
        // Named after the CA and delegated, but not signed by the CA's key:
        // the only cryptographic link between an issuer and its responder.
        assert_eq!(fresh("signer-by-forged-responder.der"), Err(OcspRefusal::ResponderNotAuthorised));
        // Issued by the CA and delegated, but expired at the caller's time.
        assert_eq!(fresh("signer-by-expired-responder.der"), Err(OcspRefusal::ResponderNotAuthorised));
        assert_eq!(fresh("signer-for-the-ca.der"), Err(OcspRefusal::CertIdAbsent));
        // The issuer's name and the serial ours, its key's hash another's.
        assert_eq!(fresh("signer-other-issuer-key-hash.der"), Err(OcspRefusal::CertIdAbsent));
        // Read back from a cache, the same three refusals: nothing there
        // depends on the nonce.
        for name in ["signer-by-forged-responder.der", "signer-by-expired-responder.der", "signer-other-issuer-key-hash.der"] {
            assert!(test_answer(name, &signer, &ca, None).is_err(), "{name}");
        }
        assert_eq!(fresh("signer-try-later.der"), Err(OcspRefusal::NotSuccessful));
        assert_eq!(fresh("signer-bad-signature.der"), Err(OcspRefusal::Signature));
        // Read back from a cache, no nonce compared.
        let cached = |name: &str| test_answer(name, &signer, &ca, None).map(|a| a.status);
        assert_eq!(cached("signer-other-nonce.der"), Ok(CertificateStatus::Good));
        assert_eq!(cached("signer-no-nonce.der"), Ok(CertificateStatus::Good));
        // The CA's own answer, by the root's delegated responder.
        assert_eq!(test_answer("ca-good.der", &ca, &root, Some(&nonce)).map(|a| a.status), Ok(CertificateStatus::Good));
        assert_eq!(test_answer("ca-hold.der", &ca, &root, Some(&nonce)).map(|a| a.status), Ok(CertificateStatus::OnHold));
        // Every answer the vectors name refuses or answers as they say.
        for (name, facts) in local_route_expected()["ocsp"].as_object().expect("ocsp") {
            let (subject, issuer) = if name.starts_with("ca-") { (&ca, &root) } else { (&signer, &ca) };
            let got = test_answer(name, subject, issuer, Some(&nonce));
            assert_eq!(got.is_ok(), facts.get("status").is_some(), "{name}: {got:?}");
        }
    }

    #[test]
    fn a_chains_ocsp_is_its_most_severe_certificate() {
        use CertificateStatus::{Good, OnHold, Revoked, Unknown};
        for (each, want) in [
            (vec![Some(Good), Some(Good), Some(Good)], ChainOcsp::Good),
            (vec![Some(Good), Some(Revoked(Some(1)))], ChainOcsp::Revoked),
            (vec![Some(Revoked(None)), Some(Good)], ChainOcsp::Revoked),
            (vec![Some(Good), Some(OnHold), None], ChainOcsp::OnHold),
            (vec![None, Some(OnHold), Some(Good)], ChainOcsp::OnHold),
            (vec![Some(Unknown), Some(Revoked(None))], ChainOcsp::Revoked),
            (vec![Some(Unknown), Some(OnHold)], ChainOcsp::OnHold),
            (vec![Some(Good), None], ChainOcsp::Absent),
            (vec![Some(Unknown), Some(Good)], ChainOcsp::Absent),
            (vec![], ChainOcsp::Absent),
        ] {
            assert_eq!(chain_status(&each), want, "{each:?}");
        }
    }

    #[test]
    fn the_cache_key_is_the_sha256_of_the_cert_id() {
        let signer = pem("local-route/pki/signer.pem");
        let ca = pem("local-route/pki/ca.pem");
        let id = cert_id(&signer, &ca).expect("CertID");
        assert_eq!(cache_key(&signer, &ca), Ok(crate::anchors::sha256_hex(&id.to_der().expect("DER"))));
        assert_ne!(cache_key(&ca, &ca), cache_key(&signer, &ca));
    }
}
