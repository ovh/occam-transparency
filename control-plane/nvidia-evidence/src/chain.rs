//! The GPU's device certificate chain, validated to the pinned NVIDIA root,
//! and the report signature under its leaf key.
//!
//! Ported from libnvat 2.0.0 (attestation-sdk `11b2bfeb`),
//! `nv-attestation-sdk-cpp/src/nv_x509.cpp`: the PEM split of
//! `append_pem_chain` (:782-810), the path validation of `verify` (:345-417,
//! OpenSSL's `X509_verify_cert` against a store holding only the device root,
//! :163-184), the raw `r || s` report signature of `verify_signature_pkcs11`
//! (:281-343), `get_hwmodel` (:989-1040), `get_cert_serial` (:1091-1131) and
//! `calculate_min_expiration_time` (:419-468). Checked against
//! nv-local-gpu-verifier 2.7.3 (nvtrust `858ada9a`): `cc_admin_utils.py:173-175`
//! (exactly five certificates), `nvml/gpu_cert_chains.py:154-163` (the fifth
//! certificate the GPU supplies is dropped and the pinned root put in its
//! place) and `attestation/__init__.py:93-142` (the report signature).
//!
//! Two choices of this crate, both fail-closed and both written in the README:
//!
//! - **Five certificates, exactly.** The Python rule; libnvat accepts any length.
//! - **The validity window is checked**, against a time the caller gives
//!   (`now_unix`): libnvat passes `X509_V_FLAG_NO_CHECK_TIME` (:399) and reports
//!   `EXPIRED` in a claim (:483-488), the Python verifier refuses
//!   (`cc_admin_utils.py:196-202`). Every certificate of the committed vectors
//!   runs to 9999-12-31 (measured), so no vector depends on it.
//!
//! Every link is ecdsa-with-SHA384 under a P-384 key, the only algorithm the 25
//! certificates of the vectors use (measured); any other is refused.

use p384::ecdsa::signature::Verifier as _;
use p384::ecdsa::{Signature, VerifyingKey};
use x509_cert::der::oid::{AssociatedOid, ObjectIdentifier};
use x509_cert::der::{Decode, DecodePem, Encode};
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages};
use x509_cert::name::Name;
use x509_cert::Certificate;

use crate::refusal::Refusal;

/// The number of certificates a GPU's device chain holds: leaf (FMC), BROM,
/// provisioner ICA, the architecture's identity CA, the device root.
pub const CHAIN_LEN: usize = 5;
/// `append_pem_chain`'s delimiter.
const PEM_END: &str = "-----END CERTIFICATE-----";
/// `ecdsa-with-SHA384`, RFC 5758 section 3.2.
const OID_ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
/// `id-ecPublicKey`, RFC 5480 section 2.1.1.
const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
/// `secp384r1`, RFC 5480 section 2.1.1.1.
const OID_SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
/// `id-at-commonName`.
const OID_COMMON_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");

/// The pieces of a PEM chain, as `append_pem_chain` cuts them: up to and
/// including each `-----END CERTIFICATE-----`, the line breaks after it skipped;
/// anything after the last delimiter is ignored.
#[must_use]
pub fn split_pem(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    while let Some(found) = text[start..].find(PEM_END) {
        let end = start + found + PEM_END.len();
        out.push(&text[start..end]);
        start = end;
        while text[start..].starts_with(['\n', '\r']) {
            start += 1;
        }
    }
    out
}

/// The first common name of `name`, as raw bytes read as UTF-8: what
/// `X509_NAME_get_index_by_NID(.., NID_commonName, -1)` and
/// `ASN1_STRING_get0_data` give libnvat.
#[must_use]
pub fn common_name(name: &Name) -> Option<String> {
    name.0
        .iter()
        .flat_map(|rdn| rdn.0.iter())
        .find(|atv| atv.oid == OID_COMMON_NAME)
        .and_then(|atv| String::from_utf8(atv.value.value().to_vec()).ok())
        .filter(|cn| !cn.is_empty())
}

/// A GPU device chain of five certificates whose last is the pinned root.
#[derive(Debug, Clone)]
pub struct DeviceChain {
    certs: Vec<Certificate>,
    supplied_root_was_pinned: bool,
}

impl DeviceChain {
    /// Read the chain the GPU supplied and put `root` in place of its fifth
    /// certificate. Nothing is validated yet: [`DeviceChain::verify_path`] does.
    ///
    /// # Errors
    ///
    /// [`Refusal::ChainPem`] when a certificate does not parse;
    /// [`Refusal::ChainLength`] when there are not exactly five.
    pub fn from_pem(pem: &[u8], root: &Certificate) -> Result<Self, Refusal> {
        let text = std::str::from_utf8(pem).map_err(|_| Refusal::ChainPem)?;
        let pieces = split_pem(text);
        if pieces.is_empty() {
            return Err(Refusal::ChainPem);
        }
        let mut certs = pieces
            .iter()
            .map(|p| Certificate::from_pem(p.trim()).map_err(|_| Refusal::ChainPem))
            .collect::<Result<Vec<_>, _>>()?;
        if certs.len() != CHAIN_LEN {
            return Err(Refusal::ChainLength { found: certs.len() });
        }
        let supplied = certs.pop().ok_or(Refusal::ChainPem)?;
        let root_der = root.to_der().map_err(|_| Refusal::ChainRootNotPinned)?;
        let supplied_root_was_pinned = supplied.to_der().is_ok_and(|d| d == root_der);
        certs.push(root.clone());
        Ok(Self { certs, supplied_root_was_pinned })
    }

    /// The five certificates, the pinned root last.
    #[must_use]
    pub fn certs(&self) -> &[Certificate] {
        &self.certs
    }

    /// Whether the fifth certificate the GPU supplied was the pinned root
    /// itself. Information only: it is dropped either way.
    #[must_use]
    pub const fn supplied_root_was_pinned(&self) -> bool {
        self.supplied_root_was_pinned
    }

    /// Validate every link, leaf to root, at `now_unix` (seconds since 1970).
    ///
    /// For each certificate below the root, in this order: its issuer name is
    /// the next certificate's subject name, the next certificate may issue
    /// (basicConstraints CA, keyUsage keyCertSign when present,
    /// pathLenConstraint), its signature verifies under the next certificate's
    /// key, and it is inside its validity window; then the root's window.
    ///
    /// # Errors
    ///
    /// [`Refusal::ChainNameMismatch`], [`Refusal::ChainIssuerNotCa`],
    /// [`Refusal::ChainSignatureAlgorithm`], [`Refusal::ChainSignature`],
    /// [`Refusal::ChainValidity`], each with the index it concerns.
    pub fn verify_path(&self, now_unix: u64) -> Result<(), Refusal> {
        for index in 0..CHAIN_LEN - 1 {
            let subject = &self.certs[index];
            let issuer = &self.certs[index + 1];
            let issuer_name = subject.tbs_certificate.issuer.to_der().map_err(|_| Refusal::ChainNameMismatch { index })?;
            let next_subject = issuer.tbs_certificate.subject.to_der().map_err(|_| Refusal::ChainNameMismatch { index })?;
            if issuer_name != next_subject {
                return Err(Refusal::ChainNameMismatch { index });
            }
            check_issuer(issuer, index).map_err(|()| Refusal::ChainIssuerNotCa { index: index + 1 })?;
            verify_certificate_signature(subject, issuer, index)?;
            check_validity(subject, now_unix).map_err(|()| Refusal::ChainValidity { index })?;
        }
        check_validity(&self.certs[CHAIN_LEN - 1], now_unix).map_err(|()| Refusal::ChainValidity { index: CHAIN_LEN - 1 })
    }

    /// Verify the report's signature under the leaf key: `data` is the report
    /// without its last 96 bytes, `signature` those 96 bytes, `r || s`, over
    /// SHA-384 (`verify_signature_pkcs11`, `nv_x509.cpp:281-343`).
    ///
    /// # Errors
    ///
    /// [`Refusal::ReportSignature`] when the signature is not 96 bytes, the
    /// leaf key is not P-384, or the signature does not verify.
    pub fn verify_report_signature(&self, data: &[u8], signature: &[u8]) -> Result<(), Refusal> {
        let key = p384_key(&self.certs[0]).map_err(|()| Refusal::ReportSignature)?;
        let sig = Signature::from_slice(signature).map_err(|_| Refusal::ReportSignature)?;
        key.verify(data, &sig).map_err(|_| Refusal::ReportSignature)
    }

    /// The leaf certificate.
    #[must_use]
    pub fn leaf(&self) -> &Certificate {
        &self.certs[0]
    }

    /// The leaf's common name, which says whether the responder is the GSP or
    /// the FSP (`blackwell_fsp.cpp:79-83`).
    ///
    /// # Errors
    ///
    /// [`Refusal::ChainCommonName`] when the leaf has none.
    pub fn leaf_cn(&self) -> Result<String, Refusal> {
        common_name(&self.certs[0].tbs_certificate.subject).ok_or(Refusal::ChainCommonName { index: 0 })
    }

    /// `hwmodel`: the common name of the second certificate, in full
    /// (`get_hwmodel`, `nv_x509.cpp:989-1040`), e.g. "GH100 A01 GSP BROM".
    ///
    /// # Errors
    ///
    /// [`Refusal::ChainCommonName`] when it has none.
    pub fn hwmodel(&self) -> Result<String, Refusal> {
        common_name(&self.certs[1].tbs_certificate.subject).ok_or(Refusal::ChainCommonName { index: 1 })
    }

    /// The chip: the first word of `hwmodel`, e.g. "GH100". An oCCAM reading,
    /// held by the NRAS capture of 2026-10-12, which answered `hwmodel` "GH100"
    /// for a chain whose second certificate is "GH100 A01 GSP BROM"; libnvat's
    /// tests expect the full name locally (`unit-tests/gpu_evidence_test.cpp:85`).
    ///
    /// # Errors
    ///
    /// [`Refusal::ChainCommonName`] when there is no common name.
    pub fn chip(&self) -> Result<String, Refusal> {
        self.hwmodel()?
            .split_whitespace()
            .next()
            .map(str::to_string)
            .ok_or(Refusal::ChainCommonName { index: 1 })
    }

    /// `ueid`: the leaf's serial number in decimal (`get_cert_serial`,
    /// `nv_x509.cpp:1091-1131`, `BN_bn2dec`).
    #[must_use]
    pub fn ueid(&self) -> String {
        decimal_of_integer(self.certs[0].tbs_certificate.serial_number.as_bytes())
    }

    /// The earliest `notAfter` of the five certificates, seconds since 1970
    /// (`calculate_min_expiration_time`, `nv_x509.cpp:419-468`).
    #[must_use]
    pub fn expires_at_unix(&self) -> u64 {
        self.certs
            .iter()
            .map(|c| c.tbs_certificate.validity.not_after.to_unix_duration().as_secs())
            .min()
            .unwrap_or(0)
    }

    /// What the chain is at `now_unix`, every link read before any window
    /// (B300-22): [`ChainVerdict::Expired`] only for a chain whose every
    /// link verifies and one of whose certificates is past its `notAfter`,
    /// which `gpu_tcb` calls an expired chain ("the chain verifies, and a
    /// certificate of it has expired"); a link that does not verify, or a
    /// certificate before its `notBefore`, [`ChainVerdict::DoesNotVerify`].
    /// [`DeviceChain::verify_path`] refuses at the first fault in link order,
    /// a window included, so that its refusal alone cannot tell the two
    /// apart; route B asks this when [`Refusal::ChainValidity`] stopped an
    /// appraisal.
    #[must_use]
    pub fn verdict(&self, now_unix: u64) -> ChainVerdict {
        path_verdict(&self.certs[..CHAIN_LEN - 1], &self.certs[CHAIN_LEN - 1], now_unix)
    }

    /// The five certificates' DER, the pinned root last: the certificates
    /// whose OCSP status route B asks (B300-22).
    #[must_use]
    pub fn certs_der(&self) -> Vec<Vec<u8>> {
        self.certs.iter().filter_map(|c| c.to_der().ok()).collect()
    }
}

/// What a certificate path is found to be at a time (B300-22): the words of
/// `occam_shared::gpu_tcb::ChainState`, which this crate does not depend on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainVerdict {
    /// Every link verifies to the pinned root, every certificate in its
    /// window.
    Valid,
    /// Every link verifies, and a certificate is past its `notAfter`.
    Expired,
    /// A link does not verify, or a certificate is before its `notBefore`.
    DoesNotVerify,
}

/// Where a time falls in a certificate's validity window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Window {
    Inside,
    Before,
    After,
}

/// Where `now_unix` falls in `cert`'s window.
pub(crate) fn window(cert: &Certificate, now_unix: u64) -> Window {
    let v = &cert.tbs_certificate.validity;
    if now_unix < v.not_before.to_unix_duration().as_secs() {
        Window::Before
    } else if now_unix > v.not_after.to_unix_duration().as_secs() {
        Window::After
    } else {
        Window::Inside
    }
}

/// `path` (leaf first) issued link by link, its last certificate by `root`:
/// each link's issuer name, its issuer's CA constraints and its
/// ecdsa-with-SHA384 signature, the rules of [`DeviceChain::verify_path`];
/// then every window, the root's included.
pub(crate) fn path_verdict(path: &[Certificate], root: &Certificate, now_unix: u64) -> ChainVerdict {
    if path.is_empty() {
        return ChainVerdict::DoesNotVerify;
    }
    for (index, subject) in path.iter().enumerate() {
        let issuer = path.get(index + 1).unwrap_or(root);
        let named = subject.tbs_certificate.issuer.to_der().ok() == issuer.tbs_certificate.subject.to_der().ok();
        if !named || check_issuer(issuer, index).is_err() || verify_certificate_signature(subject, issuer, index).is_err() {
            return ChainVerdict::DoesNotVerify;
        }
    }
    let windows: Vec<Window> = path.iter().chain(std::iter::once(root)).map(|c| window(c, now_unix)).collect();
    if windows.contains(&Window::Before) {
        ChainVerdict::DoesNotVerify
    } else if windows.contains(&Window::After) {
        ChainVerdict::Expired
    } else {
        ChainVerdict::Valid
    }
}

/// What OpenSSL's path validation requires of a certificate that issues
/// another: basicConstraints with CA, keyUsage permitting keyCertSign when the
/// extension is present, and a pathLenConstraint that admits the `below`
/// intermediates under it.
pub(crate) fn check_issuer(cert: &Certificate, below: usize) -> Result<(), ()> {
    let exts = cert.tbs_certificate.extensions.as_ref().ok_or(())?;
    let bc = exts.iter().find(|e| e.extn_id == BasicConstraints::OID).ok_or(())?;
    let bc = BasicConstraints::from_der(bc.extn_value.as_bytes()).map_err(|_| ())?;
    if !bc.ca {
        return Err(());
    }
    if let Some(max) = bc.path_len_constraint {
        if usize::from(max) < below {
            return Err(());
        }
    }
    if let Some(ku) = exts.iter().find(|e| e.extn_id == KeyUsage::OID) {
        let ku = KeyUsage::from_der(ku.extn_value.as_bytes()).map_err(|_| ())?;
        if !ku.0.contains(KeyUsages::KeyCertSign) {
            return Err(());
        }
    }
    Ok(())
}

/// `notBefore <= now <= notAfter`.
fn check_validity(cert: &Certificate, now_unix: u64) -> Result<(), ()> {
    let v = &cert.tbs_certificate.validity;
    let not_before = v.not_before.to_unix_duration().as_secs();
    let not_after = v.not_after.to_unix_duration().as_secs();
    if now_unix < not_before || now_unix > not_after {
        return Err(());
    }
    Ok(())
}

/// A certificate's P-384 public key.
pub(crate) fn p384_key(cert: &Certificate) -> Result<VerifyingKey, ()> {
    let spki = &cert.tbs_certificate.subject_public_key_info;
    if spki.algorithm.oid != OID_EC_PUBLIC_KEY {
        return Err(());
    }
    let curve = spki.algorithm.parameters.as_ref().ok_or(())?;
    let curve = ObjectIdentifier::from_der(&curve.to_der().map_err(|_| ())?).map_err(|_| ())?;
    if curve != OID_SECP384R1 {
        return Err(());
    }
    VerifyingKey::from_sec1_bytes(spki.subject_public_key.raw_bytes()).map_err(|_| ())
}

/// `subject`'s signature under `issuer`'s key, ecdsa-with-SHA384 only.
pub(crate) fn verify_certificate_signature(subject: &Certificate, issuer: &Certificate, index: usize) -> Result<(), Refusal> {
    // RFC 5280 section 4.1.1.2: the outer algorithm is the one inside the TBS.
    if subject.signature_algorithm.oid != OID_ECDSA_SHA384 || subject.tbs_certificate.signature.oid != OID_ECDSA_SHA384 {
        return Err(Refusal::ChainSignatureAlgorithm { index });
    }
    let key = p384_key(issuer).map_err(|()| Refusal::ChainSignatureAlgorithm { index })?;
    let bad = || Refusal::ChainSignature { index };
    let sig = Signature::from_der(subject.signature.as_bytes().ok_or_else(bad)?).map_err(|_| bad())?;
    let tbs = subject.tbs_certificate.to_der().map_err(|_| bad())?;
    key.verify(&tbs, &sig).map_err(|_| bad())
}

/// The decimal writing of a DER INTEGER's content octets (big-endian, two's
/// complement), as `BN_bn2dec` writes the `BIGNUM` OpenSSL makes of it.
#[must_use]
pub fn decimal_of_integer(content: &[u8]) -> String {
    let negative = content.first().is_some_and(|b| b & 0x80 != 0);
    let mut magnitude: Vec<u8> = if negative {
        // Two's complement: invert, then add one.
        let mut m: Vec<u8> = content.iter().map(|b| !b).collect();
        for byte in m.iter_mut().rev() {
            let (sum, carry) = byte.overflowing_add(1);
            *byte = sum;
            if !carry {
                break;
            }
        }
        m
    } else {
        content.to_vec()
    };
    let mut digits = Vec::new();
    while magnitude.iter().any(|b| *b != 0) {
        let mut remainder = 0u32;
        for byte in &mut magnitude {
            let acc = (remainder << 8) | u32::from(*byte);
            *byte = u8::try_from(acc / 10).unwrap_or(0);
            remainder = acc % 10;
        }
        digits.push(char::from(b'0' + u8::try_from(remainder).unwrap_or(0)));
    }
    if digits.is_empty() {
        digits.push('0');
    }
    if negative {
        digits.push('-');
    }
    digits.iter().rev().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anchors::device_root;
    use crate::vectors;

    use std::time::Duration;
    use x509_cert::attr::AttributeTypeAndValue;
    use x509_cert::der::asn1::{Any, BitString, OctetString, SetOfVec, UtcTime};
    use x509_cert::der::Tag;
    use x509_cert::name::RelativeDistinguishedName;
    use x509_cert::time::Time;

    /// 2026-10-12T00:00:00Z.
    const NOW: u64 = 1_791_763_200;
    /// 9999-12-31T23:59:59Z, the `notAfter` of every certificate of the vectors.
    const LAST_SECOND: u64 = 253_402_300_799;
    const RIM_ROOT: &[u8] = include_bytes!("../tests/fixtures/nvidia/roots/RIM_ROOT_CERT.pem");
    /// `ecdsa-with-SHA256`, RFC 5758 section 3.2.
    const OID_ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");

    fn chain_of(v: &vectors::Vector) -> DeviceChain {
        DeviceChain::from_pem(&v.chain, &device_root().expect("root")).expect(v.name)
    }

    fn pieces(pem: &[u8]) -> Vec<String> {
        split_pem(std::str::from_utf8(pem).expect("ASCII")).into_iter().map(str::to_string).collect()
    }

    #[test]
    fn every_vector_chain_is_five_ecdsa_p384_certificates_ending_in_the_pinned_root() {
        let all = vectors::all();
        assert_eq!(all.len(), 19);
        for v in &all {
            let chain = chain_of(v);
            assert!(chain.supplied_root_was_pinned(), "{}: every vector ships the device root fifth", v.name);
            assert_eq!(chain.verify_path(NOW), Ok(()), "{}", v.name);
            let hwmodel = chain.hwmodel().expect("hwmodel");
            assert!(
                ["GH100 A01 GSP BROM", "GB100 A01 GSP BROM", "GB100 A01 FSP BROM", "GR100 A01 GSP BROM"]
                    .contains(&hwmodel.as_str()),
                "{}: {hwmodel}",
                v.name
            );
            assert!(["GH100", "GB100", "GR100"].contains(&chain.chip().expect("chip").as_str()), "{}", v.name);
            assert_eq!(chain.expires_at_unix(), 253_402_300_799, "{}: 9999-12-31T23:59:59Z", v.name);
        }
        // libnvat's own expectation for its Blackwell sample (gpu_evidence_test.cpp:113).
        assert_eq!(chain_of(&vectors::blackwell_gsp()).ueid(), "474146966256510137525212816567191319424869109849");
        // The nvtrust Hopper sample's leaf serial, measured with Python (`cryptography`).
        assert_eq!(chain_of(&vectors::hopper_550()).ueid(), "478176379286082186618948445787393647364802107249");
    }

    #[test]
    fn a_chain_whose_fifth_certificate_is_the_rim_root_is_refused_even_if_self_consistent() {
        let root = device_root().expect("root");
        let v = vectors::hopper_550();
        // The GPU's fifth certificate swapped for the RIM root: dropped all the
        // same, the pinned root in its place, the path still valid.
        let mut swapped = pieces(&v.chain);
        swapped[4] = std::str::from_utf8(RIM_ROOT).expect("ASCII").trim().to_string();
        let chain = DeviceChain::from_pem(swapped.join("\n").as_bytes(), &root).expect("parses");
        assert!(!chain.supplied_root_was_pinned());
        assert_eq!(chain.certs()[4].to_der(), root.to_der(), "the pinned root, not the supplied one");
        assert_eq!(chain.verify_path(NOW), Ok(()));
        // The anchor is the one the caller pins, never the one the GPU supplies:
        // pinned to the RIM root, the genuine chain (which supplies the device
        // root fifth) no longer reaches it.
        let rim = Certificate::from_pem(std::str::from_utf8(RIM_ROOT).expect("ASCII").trim()).expect("RIM root");
        let chain = DeviceChain::from_pem(&v.chain, &rim).expect("parses");
        assert_eq!(chain.verify_path(NOW), Err(Refusal::ChainNameMismatch { index: 3 }));
    }

    #[test]
    fn four_or_six_certificates_a_swapped_pair_and_a_date_outside_validity_are_refused() {
        let root = device_root().expect("root");
        let v = vectors::hopper_550();
        let mut four = pieces(&v.chain);
        four.remove(2);
        assert_eq!(DeviceChain::from_pem(four.join("\n").as_bytes(), &root).err(), Some(Refusal::ChainLength { found: 4 }));
        let mut six = pieces(&v.chain);
        six.insert(1, six[1].clone());
        assert_eq!(DeviceChain::from_pem(six.join("\n").as_bytes(), &root).err(), Some(Refusal::ChainLength { found: 6 }));
        let mut swapped = pieces(&v.chain);
        swapped.swap(0, 1);
        let chain = DeviceChain::from_pem(swapped.join("\n").as_bytes(), &root).expect("parses");
        assert_eq!(chain.verify_path(NOW), Err(Refusal::ChainNameMismatch { index: 0 }));
        // 2017-01-01, before the leaf's notBefore of 2020-10-17.
        assert_eq!(chain_of(&v).verify_path(1_483_228_800), Err(Refusal::ChainValidity { index: 0 }));
        assert_eq!(DeviceChain::from_pem(b"not a chain", &root).err(), Some(Refusal::ChainPem));
    }

    #[test]
    fn the_report_signature_of_every_vector_verifies_under_the_leaf_key_and_one_bit_breaks_it() {
        for v in vectors::all() {
            let chain = chain_of(&v);
            let (data, sig) = v.report.split_at(v.report.len() - 96);
            assert_eq!(chain.verify_report_signature(data, sig), Ok(()), "{}", v.name);
        }
        let v = vectors::hopper_550();
        let chain = chain_of(&v);
        let (data, sig) = v.report.split_at(v.report.len() - 96);
        // A bit of the first measurement block (request 37, response header 8, block header 4).
        let mut flipped = data.to_vec();
        flipped[37 + 8 + 4 + 3] ^= 1;
        assert_eq!(chain.verify_report_signature(&flipped, sig), Err(Refusal::ReportSignature));
        let mut r_flipped = sig.to_vec();
        r_flipped[10] ^= 1;
        assert_eq!(chain.verify_report_signature(data, &r_flipped), Err(Refusal::ReportSignature));
        assert_eq!(chain.verify_report_signature(data, &sig[..95]), Err(Refusal::ReportSignature));
        let blackwell = chain_of(&vectors::blackwell_gsp());
        assert_eq!(blackwell.verify_report_signature(data, sig), Err(Refusal::ReportSignature));
    }

    /// `cert` with every common name of its subject removed, then one whose
    /// value is `cn` added when given.
    fn with_subject_cn(cert: &Certificate, cn: Option<&str>) -> Certificate {
        let mut out = cert.clone();
        let subject = &mut out.tbs_certificate.subject.0;
        subject.retain(|rdn| !rdn.0.iter().any(|atv| atv.oid == OID_COMMON_NAME));
        if let Some(cn) = cn {
            let value = Any::new(Tag::Utf8String, cn.as_bytes()).expect("a UTF8String");
            let atv = AttributeTypeAndValue { oid: OID_COMMON_NAME, value };
            subject.push(RelativeDistinguishedName(SetOfVec::try_from(vec![atv]).expect("a set")));
        }
        out
    }

    #[test]
    fn a_leaf_or_brom_certificate_without_a_common_name_is_refused_by_its_index() {
        let chain = chain_of(&vectors::hopper_550());
        let leaf_cn = chain.leaf_cn().expect("the leaf's common name");
        let with = |index: usize, cn: Option<&str>| {
            let mut certs = chain.certs().to_vec();
            certs[index] = with_subject_cn(&certs[index], cn);
            DeviceChain { certs, supplied_root_was_pinned: true }
        };
        // Positive control: each subject rewritten with its own common name.
        assert_eq!(with(0, Some(&leaf_cn)).leaf_cn(), Ok(leaf_cn));
        assert_eq!(with(1, Some("GH100 A01 GSP BROM")).chip().as_deref(), Ok("GH100"));
        assert_eq!(with(0, None).leaf_cn(), Err(Refusal::ChainCommonName { index: 0 }));
        assert_eq!(with(1, None).hwmodel(), Err(Refusal::ChainCommonName { index: 1 }));
        assert_eq!(with(1, None).chip(), Err(Refusal::ChainCommonName { index: 1 }));
        // A common name of spaces only names no chip.
        assert_eq!(with(1, Some("  ")).hwmodel().as_deref(), Ok("  "));
        assert_eq!(with(1, Some("  ")).chip(), Err(Refusal::ChainCommonName { index: 1 }));
    }

    /// `cert` with the value of its extension `oid` replaced by `value`'s DER.
    /// Its signature no longer covers it: only the checks that read the
    /// extension are meant to see it.
    fn with_extension<T: Encode>(cert: &Certificate, oid: ObjectIdentifier, value: &T) -> Certificate {
        let mut out = cert.clone();
        let der = value.to_der().expect("DER");
        let ext = out.tbs_certificate.extensions.iter_mut().flatten().find(|e| e.extn_id == oid).expect("the extension");
        ext.extn_value = OctetString::new(der).expect("octets");
        out
    }

    #[test]
    fn an_issuer_that_is_not_a_ca_has_too_short_a_path_length_or_no_key_cert_sign_is_refused() {
        let chain = chain_of(&vectors::hopper_550());
        let brom = &chain.certs()[1];
        // Positive control: the BROM certificate (basicConstraints CA, no
        // pathLenConstraint, keyUsage keyCertSign; measured with Python) issues
        // at any depth.
        assert_eq!(check_issuer(brom, 0), Ok(()));
        assert_eq!(check_issuer(brom, 3), Ok(()));
        // The leaf (FMC) has no basicConstraints and keyUsage digitalSignature:
        // it issues nothing.
        assert_eq!(check_issuer(chain.leaf(), 0), Err(()));
        let not_ca = with_extension(brom, BasicConstraints::OID, &BasicConstraints { ca: false, path_len_constraint: None });
        assert_eq!(check_issuer(&not_ca, 0), Err(()));
        let path_zero = with_extension(brom, BasicConstraints::OID, &BasicConstraints { ca: true, path_len_constraint: Some(0) });
        assert_eq!(check_issuer(&path_zero, 0), Ok(()), "pathLenConstraint 0 admits the leaf");
        assert_eq!(check_issuer(&path_zero, 1), Err(()), "and no intermediate under it");
        let signing_only = with_extension(brom, KeyUsage::OID, &KeyUsage(KeyUsages::DigitalSignature.into()));
        assert_eq!(check_issuer(&signing_only, 0), Err(()));
        // Through verify_path, the refusal names the issuing certificate.
        let mut certs = chain.certs().to_vec();
        certs[1] = not_ca;
        let forged = DeviceChain { certs, supplied_root_was_pinned: true };
        assert_eq!(forged.verify_path(NOW), Err(Refusal::ChainIssuerNotCa { index: 1 }));
    }

    #[test]
    fn a_link_declared_other_than_ecdsa_with_sha384_is_refused_by_its_algorithm() {
        let chain = chain_of(&vectors::hopper_550());
        let (leaf, brom) = (&chain.certs()[0], &chain.certs()[1]);
        assert_eq!(verify_certificate_signature(leaf, brom, 0), Ok(()), "positive control");
        // The outer algorithm is outside the signed TBS: only the OID check
        // refuses it, the signature itself still verifies.
        let mut outer = leaf.clone();
        outer.signature_algorithm.oid = OID_ECDSA_SHA256;
        assert_eq!(verify_certificate_signature(&outer, brom, 0), Err(Refusal::ChainSignatureAlgorithm { index: 0 }));
        let mut inner = leaf.clone();
        inner.tbs_certificate.signature.oid = OID_ECDSA_SHA256;
        assert_eq!(verify_certificate_signature(&inner, brom, 0), Err(Refusal::ChainSignatureAlgorithm { index: 0 }));
    }

    #[test]
    fn every_not_after_and_the_pinned_root_window_are_compared() {
        let v = vectors::hopper_550();
        let chain = chain_of(&v);
        assert_eq!(chain.verify_path(LAST_SECOND), Ok(()), "the last second of every window");
        assert_eq!(chain.verify_path(LAST_SECOND + 1), Err(Refusal::ChainValidity { index: 0 }));
        // The pinned root alone out of its window: its notAfter moved to
        // 2025-01-01. Its key and name are unchanged, so every link still
        // verifies; only the root's own window refuses.
        let mut root = device_root().expect("root");
        root.tbs_certificate.validity.not_after =
            Time::UtcTime(UtcTime::from_unix_duration(Duration::from_secs(1_735_689_600)).expect("2025-01-01"));
        let expired = DeviceChain::from_pem(&v.chain, &root).expect("parses");
        // 2024-01-01: every certificate valid, the root included.
        assert_eq!(expired.verify_path(1_704_067_200), Ok(()));
        assert_eq!(expired.verify_path(NOW), Err(Refusal::ChainValidity { index: CHAIN_LEN - 1 }));
    }

    /// `chain` with its certificate `index` replaced by `cert`.
    fn with_cert(chain: &DeviceChain, index: usize, cert: Certificate) -> DeviceChain {
        let mut certs = chain.certs().to_vec();
        certs[index] = cert;
        DeviceChain { certs, supplied_root_was_pinned: true }
    }

    #[test]
    fn the_provisioner_ica_link_refuses_an_altered_signature_a_foreign_issuer_and_a_non_ca_identity() {
        // Link 2: the provisioner ICA (index 2) under the architecture's
        // identity CA (index 3), the link no other test reaches on its own.
        let chain = chain_of(&vectors::hopper_550());
        assert_eq!(chain.verify_path(NOW), Ok(()), "positive control");
        let ica = &chain.certs()[2];
        // The last byte of its signature (the low byte of `s`, so the DER
        // still parses): only the signature check of link 2 sees it.
        let mut sig = ica.signature.raw_bytes().to_vec();
        *sig.last_mut().expect("a signature") ^= 1;
        let mut altered = ica.clone();
        altered.signature = BitString::from_bytes(&sig).expect("a bit string");
        assert_eq!(with_cert(&chain, 2, altered).verify_path(NOW), Err(Refusal::ChainSignature { index: 2 }));
        // Its issuer name rewritten to another certificate's subject: refused
        // by the name check of link 2, before its signature.
        let mut foreign = ica.clone();
        foreign.tbs_certificate.issuer = chain.certs()[1].tbs_certificate.subject.clone();
        assert_eq!(with_cert(&chain, 2, foreign).verify_path(NOW), Err(Refusal::ChainNameMismatch { index: 2 }));
        // The identity CA that issues it no longer a CA: refused by link 2's
        // issuer check, which names the issuing certificate.
        let not_ca =
            with_extension(&chain.certs()[3], BasicConstraints::OID, &BasicConstraints { ca: false, path_len_constraint: None });
        assert_eq!(with_cert(&chain, 3, not_ca).verify_path(NOW), Err(Refusal::ChainIssuerNotCa { index: 3 }));
    }

    #[test]
    fn every_intermediate_window_is_compared_at_its_own_index() {
        // Every certificate of the vectors runs to 9999-12-31, so each
        // intermediate is reached through its notBefore (measured with Python
        // on 2026-10-12), nothing forged.
        // Hopper: the provisioner ICA (index 2) from 2022-03-01, after the
        // leaf and BROM (2020-10-17); the identity CA from 2022-01-12, the
        // root from 2021-11-05.
        let hopper = chain_of(&vectors::hopper_550());
        assert_eq!(hopper.verify_path(1_646_092_800), Ok(()), "2022-03-01T00:00:00Z, the ICA's first second");
        assert_eq!(hopper.verify_path(1_646_092_799), Err(Refusal::ChainValidity { index: 2 }));
        // Rubin: the identity CA (index 3) from 2025-01-01, after the leaf,
        // BROM and ICA (2023-06-20).
        let rubin = chain_of(&vectors::rubin_cmw());
        assert_eq!(rubin.verify_path(1_735_689_600), Ok(()), "2025-01-01T00:00:00Z, the identity CA's first second");
        assert_eq!(rubin.verify_path(1_735_689_599), Err(Refusal::ChainValidity { index: 3 }));
        // Index 1: no vector has a BROM certificate whose window opens after
        // its leaf's, so the Hopper chain is shifted down by one, every link
        // still a genuine signature: BROM, ICA, identity CA, then the
        // self-signed root twice. The ICA is then index 1.
        let certs = hopper.certs();
        let shifted = DeviceChain {
            certs: vec![certs[1].clone(), certs[2].clone(), certs[3].clone(), certs[4].clone(), certs[4].clone()],
            supplied_root_was_pinned: true,
        };
        assert_eq!(shifted.verify_path(1_646_092_800), Ok(()), "positive control");
        assert_eq!(shifted.verify_path(1_646_092_799), Err(Refusal::ChainValidity { index: 1 }));
    }

    #[test]
    fn verify_path_hands_check_issuer_the_number_of_intermediates_below() {
        // The certificate at `index` issues `index - 1` intermediates: a
        // pathLenConstraint one short is refused by the issuer check, one that
        // just admits them passes it, and the link is then refused only
        // because the altered extension broke the certificate's own signature.
        let chain = chain_of(&vectors::hopper_550());
        for index in [2_usize, 3] {
            let short = u8::try_from(index - 2).expect("small");
            let enough = u8::try_from(index - 1).expect("small");
            let with_path_len = |max: u8| {
                let bc = BasicConstraints { ca: true, path_len_constraint: Some(max) };
                with_cert(&chain, index, with_extension(&chain.certs()[index], BasicConstraints::OID, &bc))
            };
            assert_eq!(with_path_len(short).verify_path(NOW), Err(Refusal::ChainIssuerNotCa { index }), "index {index}");
            assert_eq!(with_path_len(enough).verify_path(NOW), Err(Refusal::ChainSignature { index }), "index {index}");
        }
    }

    #[test]
    fn decimal_of_integer_writes_what_bn_bn2dec_writes() {
        assert_eq!(decimal_of_integer(&[0x00]), "0");
        assert_eq!(decimal_of_integer(&[0x01, 0x00]), "256");
        assert_eq!(decimal_of_integer(&[0x00, 0xff]), "255");
        assert_eq!(decimal_of_integer(&[0xff]), "-1");
        assert_eq!(decimal_of_integer(&[0x80]), "-128");
    }
}
