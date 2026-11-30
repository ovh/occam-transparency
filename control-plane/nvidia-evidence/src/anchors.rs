//! The NVIDIA root pinned into this crate.
//!
//! ## Provenance
//!
//! `anchors/nvidia-device-identity-ca.pem` is "NVIDIA Device Identity CA",
//! the `DEVICE_ROOT_CERT` string of attestation-sdk
//! `nv-attestation-sdk-cpp/src/internal/certs.h:52-64`, at commit
//! `11b2bfeb42a1158aa08744603ecb239ccb3d2265`
//! (<https://raw.githubusercontent.com/NVIDIA/attestation-sdk/11b2bfeb42a1158aa08744603ecb239ccb3d2265/nv-attestation-sdk-cpp/src/internal/certs.h>),
//! Apache-2.0. SHA-256 of the file as committed:
//! `5f6ce25ce0374fff3d28b85812d1d902a0c2680e2e3c2aa36e67f7d83f1a543d`;
//! SHA-256 of its DER: [`DEVICE_ROOT_DER_SHA256`]. nvtrust ships the same DER
//! as `guest_tools/gpu_verifiers/local_gpu_verifier/src/verifier/certs/verifier_device_root.pem`
//! (commit `858ada9a17f58c482f578414ea2455498fa51e17`, file SHA-256
//! `6e6e91e84068cb7de2c715ca73d6df168a16b23d96a895b42e553b297a471bfc`), committed
//! as a fixture and held to this one byte for byte by a test.
//!
//! Like verifier-svc's anchors (`control-plane/verifier-svc/src/anchors.rs`),
//! this is a pin to what NVIDIA's two public repositories carried on
//! 2026-10-12, not a fingerprint compared out of band.
//!
//! Since B300-22 (2026-10-15) the crate reads RIMs, and pins the root of
//! their signatures: `anchors/nvidia-corim-signing-root-ca.pem` is "NVIDIA
//! CoRIM signing Root CA", the `RIM_ROOT_CERT` string of the same `certs.h`
//! (lines 22-35), the root libnvat's `get_cert_chain` builds a RIM's chain to
//! (`src/rim.cpp:128-142`); SHA-256 of its DER: [`RIM_ROOT_DER_SHA256`], the
//! whole DER (decision "Racine NVIDIA" and AI-VER-05 of v0.3: a re-issued
//! root needs a release). It is byte for byte `tests/fixtures/nvidia/roots/
//! RIM_ROOT_CERT.pem` and nvtrust's `verifier_RIM_root.pem` (a test holds
//! both). The other root of `certs.h` (lines 37-50, "NVIDIA CoRIM Root
//! CA001") signs CoRIMs, which this crate does not read: it is refused.

use sha2::{Digest, Sha256};
use x509_cert::der::{DecodePem, Encode};
use x509_cert::Certificate;

use crate::refusal::Refusal;

/// The NVIDIA Device Identity CA, PEM, as attestation-sdk's `certs.h` carries it.
pub const DEVICE_ROOT_PEM: &[u8] = include_bytes!("../anchors/nvidia-device-identity-ca.pem");

/// SHA-256 of the pinned root's DER. A root whose DER hashes otherwise is
/// refused: [`device_root`] cannot be talked into another root by an edit of
/// the PEM file alone.
pub const DEVICE_ROOT_DER_SHA256: &str =
    "102bf659d5419614c9d8e6aecebc80454eb26b1df6a769ac720b9a690b167b48";

/// NVIDIA CoRIM signing Root CA, PEM, as attestation-sdk's `certs.h` carries
/// it (`RIM_ROOT_CERT`, lines 22-35).
pub const RIM_ROOT_PEM: &[u8] = include_bytes!("../anchors/nvidia-corim-signing-root-ca.pem");

/// SHA-256 of the pinned RIM root's DER.
pub const RIM_ROOT_DER_SHA256: &str = "12977b5115acb0381179279fffeb5a8c4d264971ebb32298023a465fa41df5d1";

/// The pinned NVIDIA CoRIM signing Root CA, parsed and held to its digest:
/// the root route B verifies a RIM's chain to (B300-22).
///
/// # Errors
///
/// [`Refusal::ChainRootNotPinned`] when the embedded PEM does not parse or its
/// DER is not the pinned one.
pub fn rim_root() -> Result<Certificate, Refusal> {
    pinned_of(RIM_ROOT_PEM, RIM_ROOT_DER_SHA256)
}

/// The pinned NVIDIA Device Identity CA, parsed and held to its digest.
///
/// # Errors
///
/// [`Refusal::ChainRootNotPinned`] when the embedded PEM does not parse or its
/// DER is not the pinned one: a build defect, which the anchor test turns into
/// a failing suite rather than a refused production verdict.
pub fn device_root() -> Result<Certificate, Refusal> {
    pinned_root_of(DEVICE_ROOT_PEM)
}

/// `pem` parsed, and returned only if its DER hashes to
/// [`DEVICE_ROOT_DER_SHA256`]: the check [`device_root`] makes of the embedded
/// file, apart so that a test can hand it another root and see it refused.
fn pinned_root_of(pem: &[u8]) -> Result<Certificate, Refusal> {
    pinned_of(pem, DEVICE_ROOT_DER_SHA256)
}

/// `pem` parsed, and returned only if its DER hashes to `digest`.
fn pinned_of(pem: &[u8], digest: &str) -> Result<Certificate, Refusal> {
    let pem = std::str::from_utf8(pem).map_err(|_| Refusal::ChainRootNotPinned)?;
    let cert = Certificate::from_pem(pem.trim()).map_err(|_| Refusal::ChainRootNotPinned)?;
    let der = cert.to_der().map_err(|_| Refusal::ChainRootNotPinned)?;
    if sha256_hex(&der) != digest {
        return Err(Refusal::ChainRootNotPinned);
    }
    Ok(cert)
}

/// Lower-case hexadecimal SHA-256 of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    Sha256::digest(bytes).iter().fold(String::with_capacity(64), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::common_name;

    const NVTRUST_DEVICE_ROOT: &[u8] =
        include_bytes!("../tests/fixtures/nvidia/nvtrust/local_gpu_verifier/certs/verifier_device_root.pem");
    const RIM_ROOT: &[u8] = include_bytes!("../tests/fixtures/nvidia/roots/RIM_ROOT_CERT.pem");
    const RIM_ROOT_CA001: &[u8] =
        include_bytes!("../tests/fixtures/nvidia/roots/RIM_ROOT_CERT_CA001.pem");
    const NVTRUST_RIM_ROOT: &[u8] =
        include_bytes!("../tests/fixtures/nvidia/nvtrust/local_gpu_verifier/certs/verifier_RIM_root.pem");

    fn der_of_pem(pem: &[u8]) -> Vec<u8> {
        let text = std::str::from_utf8(pem).expect("ASCII PEM");
        Certificate::from_pem(text.trim()).expect("a certificate").to_der().expect("DER")
    }

    #[test]
    fn the_pinned_device_root_is_the_one_both_nvidia_tools_ship() {
        let root = device_root().expect("the pinned root");
        let der = root.to_der().expect("DER");
        assert_eq!(sha256_hex(&der), DEVICE_ROOT_DER_SHA256);
        assert_eq!(
            common_name(&root.tbs_certificate.subject).as_deref(),
            Some("NVIDIA Device Identity CA")
        );
        assert_eq!(
            root.tbs_certificate.subject.to_der().expect("subject"),
            root.tbs_certificate.issuer.to_der().expect("issuer"),
            "the root names itself as its issuer"
        );
        assert_eq!(der_of_pem(NVTRUST_DEVICE_ROOT), der, "nvtrust ships the same DER");
    }

    #[test]
    fn a_root_whose_der_is_not_the_pinned_digest_is_refused() {
        // Positive control: nvtrust's copy of the device root is the same DER.
        assert_eq!(
            pinned_root_of(NVTRUST_DEVICE_ROOT).map(|c| c.to_der().expect("DER")),
            Ok(der_of_pem(DEVICE_ROOT_PEM))
        );
        // A genuine NVIDIA root, well formed and self-signed, but not this one.
        assert_eq!(pinned_root_of(RIM_ROOT).err(), Some(Refusal::ChainRootNotPinned));
        assert_eq!(pinned_root_of(RIM_ROOT_CA001).err(), Some(Refusal::ChainRootNotPinned));
        assert_eq!(pinned_root_of(b"not a certificate").err(), Some(Refusal::ChainRootNotPinned));
    }

    #[test]
    fn the_rim_root_is_the_pinned_whole_der() {
        let root = rim_root().expect("the pinned RIM root");
        let der = root.to_der().expect("DER");
        assert_eq!(sha256_hex(&der), RIM_ROOT_DER_SHA256);
        assert_eq!(RIM_ROOT_PEM, RIM_ROOT, "the anchor is the committed roots/RIM_ROOT_CERT.pem, byte for byte");
        assert_eq!(der_of_pem(NVTRUST_RIM_ROOT), der, "nvtrust ships the same DER");
        assert_eq!(
            common_name(&root.tbs_certificate.subject).as_deref(),
            Some("NVIDIA CoRIM signing Root CA")
        );
        // CoRIM Root CA001 and the device root, both genuine NVIDIA roots, are refused.
        assert_eq!(pinned_of(RIM_ROOT_CA001, RIM_ROOT_DER_SHA256).err(), Some(Refusal::ChainRootNotPinned));
        assert_eq!(pinned_of(DEVICE_ROOT_PEM, RIM_ROOT_DER_SHA256).err(), Some(Refusal::ChainRootNotPinned));
        assert_eq!(pinned_of(RIM_ROOT, RIM_ROOT_DER_SHA256).map(|c| c.to_der().expect("DER")), Ok(der));
    }

    #[test]
    fn the_two_rim_roots_committed_for_b300_22_have_the_digests_certs_h_gives() {
        let rim = der_of_pem(RIM_ROOT);
        let ca001 = der_of_pem(RIM_ROOT_CA001);
        assert_eq!(sha256_hex(&rim), "12977b5115acb0381179279fffeb5a8c4d264971ebb32298023a465fa41df5d1");
        assert_eq!(sha256_hex(&ca001), "35e7a947caff230efc27ba93dd75af135077af4cd244ce465e111e2bae663e5e");
        assert_eq!(der_of_pem(NVTRUST_RIM_ROOT), rim, "nvtrust ships the same RIM root");
        let name = |der: &[u8]| {
            use x509_cert::der::Decode;
            common_name(&Certificate::from_der(der).expect("parse").tbs_certificate.subject)
        };
        assert_eq!(name(&rim).as_deref(), Some("NVIDIA CoRIM signing Root CA"));
        assert_eq!(name(&ca001).as_deref(), Some("NVIDIA CoRIM Root CA001"));
    }
}
