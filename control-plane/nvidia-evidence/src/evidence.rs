//! One GPU's evidence appraised: the report, its chain, its nonce, its FWID.
//!
//! The order is libnvat's `GpuEvidence::AttestationReport::create`
//! (`nv-attestation-sdk-cpp/src/gpu/evidence.cpp:332-395`), then
//! `generate_gpu_evidence_claims` (:228-277) and
//! `generate_attestation_report_claims` (:279-325), with the path validation
//! moved before the report signature: a signature under a key nobody vouched
//! for proves nothing, and both refuse alike. What comes out is an
//! [`Appraisal`]: what the evidence says, verified up to the pinned root. It is
//! not a verdict: the reference measurements (RIM), revocation (OCSP) and the
//! tenant's policy are another lot's.

use std::collections::BTreeMap;
use std::str::FromStr;

use x509_cert::der::oid::ObjectIdentifier;

use crate::anchors::device_root;
use crate::chain::{ChainVerdict, DeviceChain};
use crate::fwid::{self, FwidSource};
use crate::opaque::{GpuMode, GpuOpaque, RawOpaque};
use crate::refusal::Refusal;
use crate::spdm::{Request, Response, REQUEST_LEN};

/// `NVML_CC_GPU_ATTESTATION_REPORT_SIZE`, `nvml.h` 13.4.92 line 4151: the
/// largest report NVML returns.
pub const MAX_REPORT_LEN: usize = 0x2000;
/// `NVML_GPU_ATTESTATION_CERT_CHAIN_SIZE`, `nvml.h` 13.4.92 line 4138: the
/// largest chain NVML returns.
pub const MAX_CHAIN_LEN: usize = 0x1400;
/// The report signature: ECDSA P-384, `r || s` (`evidence.cpp:59-72`).
pub const SIGNATURE_LEN: usize = 96;

/// The GPU architectures libnvat appraises (`evidence.cpp:47-51`). Ampere and
/// `Unknown` are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Architecture {
    /// GH100 and its kin.
    Hopper,
    /// GB100 and its kin.
    Blackwell,
    /// GR100 and its kin.
    Rubin,
}

impl FromStr for Architecture {
    type Err = Refusal;

    /// Case-insensitive, as `from_string` (`evidence.cpp:167-186`).
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_uppercase().as_str() {
            "HOPPER" => Ok(Self::Hopper),
            "BLACKWELL" => Ok(Self::Blackwell),
            "RUBIN" => Ok(Self::Rubin),
            _ => Err(Refusal::ArchitectureUnknown(s.to_string())),
        }
    }
}

impl Architecture {
    /// The name libnvat writes (`evidence.cpp:158-165`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hopper => "HOPPER",
            Self::Blackwell => "BLACKWELL",
            Self::Rubin => "RUBIN",
        }
    }

    /// The report signature's length, 96 for all three (`evidence.cpp:59-72`).
    #[must_use]
    pub const fn signature_len(self) -> usize {
        SIGNATURE_LEN
    }

    /// The OID of the leaf's FWID extension (`evidence.cpp:59-72`).
    #[must_use]
    pub const fn fwid_oid(self) -> ObjectIdentifier {
        match self {
            Self::Hopper => fwid::OID_TCG_DICE_TCB_INFO,
            Self::Blackwell | Self::Rubin => fwid::OID_TCG_DICE_TCB_INFO_ALIAS,
        }
    }

    /// Whether libnvat's local verifier appraises it (`src/gpu/verify.cpp:45-53`):
    /// Hopper and Blackwell. Rubin evidence parses and verifies here, and
    /// NVIDIA's local verifier still declines it.
    #[must_use]
    pub const fn locally_verifiable(self) -> bool {
        matches!(self, Self::Hopper | Self::Blackwell)
    }

    /// The chip prefix the verified chain must name: an oCCAM rule.
    const fn chip_prefix(self) -> &'static str {
        match self {
            Self::Hopper => "GH",
            Self::Blackwell => "GB",
            Self::Rubin => "GR",
        }
    }
}

/// One GPU's evidence as an agent hands it over.
#[derive(Debug, Clone, Copy)]
pub struct Evidence<'a> {
    /// The architecture the agent declares, cross-checked against the chip.
    pub arch: Architecture,
    /// The attestation report: request, response, signature.
    pub report: &'a [u8],
    /// The PEM chain the GPU returned.
    pub cert_chain_pem: &'a [u8],
}

/// Which of the GPU's processors answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Responder {
    /// The GPU System Processor: the opaque data carries the driver and VBIOS.
    Gsp,
    /// The Blackwell FW Security Processor. Held to the same fields as the
    /// GSP: its published report, with empty opaque data, is refused (see
    /// [`require_driver_and_vbios`]).
    Fsp,
}

/// What a piece of evidence says, verified up to the pinned NVIDIA root.
/// Not a verdict: nothing here has been compared to a reference measurement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Appraisal {
    /// The architecture declared, and found to match the chip.
    pub architecture: Architecture,
    /// The chain's second common name, in full (`get_hwmodel`).
    pub hwmodel: String,
    /// The first word of `hwmodel`, e.g. "GH100".
    pub chip: String,
    /// The leaf's serial number, in decimal.
    pub ueid: String,
    /// GSP or FSP.
    pub responder: Responder,
    /// DRIVER_VERSION.
    pub driver_version: Option<String>,
    /// VBIOS_VERSION, formatted as libnvat does.
    pub vbios_version: Option<String>,
    /// PROJECT.
    pub project: Option<String>,
    /// PROJECT_SKU.
    pub project_sku: Option<String>,
    /// CHIP_SKU.
    pub chip_sku: Option<String>,
    /// CHIP_INFO.
    pub chip_info: Option<String>,
    /// The opaque data version (`None` when the legacy format carries none).
    pub opaque_version: Option<u64>,
    /// The mode, from version 1 on (see [`GpuMode`] for the reserve on MPT and SPT).
    pub mode: Option<GpuMode>,
    /// NVDEC0_STATUS.
    pub nvdec0: Option<u8>,
    /// Every measurement value, by block index minus one (`evidence.cpp:604-617`).
    pub measurements: BTreeMap<u8, Vec<u8>>,
    /// The switch PDIs (`evidence.cpp:451-474`).
    pub switch_pdis: Vec<String>,
    /// libnvat's `fwid_match`: true when the opaque FWID equals the leaf's, and
    /// when the opaque data carries none (`evidence.cpp:303-306`).
    pub fwid_matched: bool,
    /// The reading that gave the leaf's FWID, `None` when none was read.
    pub fwid_source: Option<FwidSource>,
    /// The chain's earliest `notAfter`, seconds since 1970.
    pub chain_expires_at_unix: u64,
    /// Whether NVIDIA's local verifier appraises this architecture.
    pub locally_verifiable: bool,
    /// The typed opaque data, which the RIMs' opaque records are compared
    /// with (B300-22, `crate::measurements`, libnvat's
    /// `compare_opaque_data`, `src/gpu/verify.cpp:498-544`).
    pub opaque: GpuOpaque,
    /// The verified chain's DER, leaf first, the pinned root last: the
    /// certificates whose OCSP status route B asks (B300-22).
    pub chain_der: Vec<Vec<u8>>,
    /// The driver's RIM identifier ([`GpuOpaque::driver_rim_id`]), `None`
    /// when the opaque data cannot name one.
    pub driver_rim_id: Option<String>,
    /// The VBIOS's RIM identifier ([`GpuOpaque::vbios_rim_id`]), `None`
    /// when a field it is built from is absent.
    pub vbios_rim_id: Option<String>,
}

/// Appraise one GPU's evidence against the nonce the verifier chose, at
/// `now_unix` (seconds since 1970, the caller's clock: this crate reads none).
///
/// Any nonce the agent declares beside the evidence is never read: the one
/// compared is the request's, against `expected_nonce` (`evidence.cpp:259-268`).
///
/// # Errors
///
/// The first [`Refusal`] met, in this order: size bounds, chain, path, report
/// length and signature, request, response, opaque data, architecture against
/// chip, nonce, FWID, DRIVER_VERSION and VBIOS_VERSION, the mode.
pub fn appraise(ev: &Evidence<'_>, expected_nonce: &[u8; 32], now_unix: u64) -> Result<Appraisal, Refusal> {
    if ev.report.len() > MAX_REPORT_LEN {
        return Err(Refusal::ReportTooLong);
    }
    if ev.cert_chain_pem.len() > MAX_CHAIN_LEN {
        return Err(Refusal::ChainTooLong);
    }
    let chain = DeviceChain::from_pem(ev.cert_chain_pem, &device_root()?)?;
    chain.verify_path(now_unix)?;
    let sig_len = ev.arch.signature_len();
    if ev.report.len() <= sig_len {
        return Err(Refusal::ReportTooShort);
    }
    let (signed, signature) = ev.report.split_at(ev.report.len() - sig_len);
    chain.verify_report_signature(signed, signature)?;
    appraise_signed(ev.arch, &chain, ev.report, expected_nonce)
}

/// What the device chain `cert_chain_pem` is at `now_unix`.
///
/// Every link is read before any window (B300-22, [`DeviceChain::verdict`]): route B asks it when
/// [`appraise`] stopped on [`Refusal::ChainValidity`], whose index alone does
/// not say whether the chain verifies and expired or does not verify.
#[must_use]
pub fn device_chain_verdict(cert_chain_pem: &[u8], now_unix: u64) -> ChainVerdict {
    if cert_chain_pem.len() > MAX_CHAIN_LEN {
        return ChainVerdict::DoesNotVerify;
    }
    device_root()
        .and_then(|root| DeviceChain::from_pem(cert_chain_pem, &root))
        .map_or(ChainVerdict::DoesNotVerify, |chain| chain.verdict(now_unix))
}

/// Everything [`appraise`] checks once the chain is validated and the
/// report's signature verified under its leaf, in the same order: the request,
/// the response, the opaque data, the architecture against the chip, the
/// nonce, the FWID, DRIVER_VERSION and VBIOS_VERSION.
///
/// Apart from [`appraise`] only so that tests can hand it reports no GPU
/// signed (a FWID altered, an entry removed), which the signature check would
/// otherwise refuse before these checks are reached. Never call it on a report
/// whose signature has not been verified under `chain`.
fn appraise_signed(
    arch: Architecture,
    chain: &DeviceChain,
    report: &[u8],
    expected_nonce: &[u8; 32],
) -> Result<Appraisal, Refusal> {
    let sig_len = arch.signature_len();
    let request = Request::parse(report.get(..REQUEST_LEN).ok_or(Refusal::SpdmRequest("truncated"))?)?;
    let response = Response::parse(&report[REQUEST_LEN..], sig_len)?;
    // spdm_resp.cpp:166: the opaque data is parsed only when there is some.
    let raw = if response.opaque.is_empty() { RawOpaque::default() } else { RawOpaque::parse(&response.opaque)? };
    let opaque = GpuOpaque::from_raw(&raw)?;

    let chip = chain.chip()?;
    if !chip_matches(arch, &chip) {
        return Err(Refusal::ArchitectureMismatch { declared: arch, chip });
    }
    if request.nonce != *expected_nonce {
        return Err(Refusal::NonceMismatch);
    }
    // evidence.cpp:286-306: the leaf's FWID is read only when the opaque data
    // carries one to compare it with.
    let fwid_source = if let Some(opaque_fwid) = opaque.fwid() {
        let (cert_fwid, source) = fwid::leaf_fwid(chain.leaf(), arch)?;
        fwid::fwid_matches(Some(opaque_fwid), &cert_fwid)?;
        Some(source)
    } else {
        fwid::fwid_matches(None, &[])?;
        None
    };
    let responder = responder_of(&chain.leaf_cn()?, &chip);
    require_driver_and_vbios(&opaque)?;

    Ok(Appraisal {
        architecture: arch,
        hwmodel: chain.hwmodel()?,
        chip,
        ueid: chain.ueid(),
        responder,
        driver_version: opaque.driver_version()?,
        vbios_version: opaque.vbios_version()?,
        project: opaque.project()?,
        project_sku: opaque.project_sku()?,
        chip_sku: opaque.chip_sku()?,
        chip_info: opaque.chip_info()?,
        opaque_version: opaque.version(),
        mode: opaque.mode()?,
        nvdec0: opaque.nvdec0_status()?,
        measurements: response
            .record
            .blocks
            .into_iter()
            .map(|(index, block)| (index - 1, block.value))
            .collect(),
        switch_pdis: opaque.switch_pdis(),
        fwid_matched: true,
        fwid_source,
        chain_expires_at_unix: chain.expires_at_unix(),
        locally_verifiable: arch.locally_verifiable(),
        driver_rim_id: opaque.driver_rim_id(arch).ok(),
        vbios_rim_id: opaque.vbios_rim_id().ok(),
        chain_der: chain.certs_der(),
        opaque,
    })
}

/// The declared architecture against the chip the verified chain names.
///
/// GH for Hopper, GB for Blackwell, GR for Rubin. An oCCAM rule (specification
/// AI-EVD-01): libnvat sets `arch_match` without a test (`evidence.cpp:250`),
/// though the architecture chooses which certificate extension holds the FWID.
#[must_use]
pub fn chip_matches(arch: Architecture, chip: &str) -> bool {
    chip.starts_with(arch.chip_prefix())
}

/// `is_blackwell_fsp_responder`, `src/gpu/blackwell_fsp.cpp:34-36, 74-84`:
/// the leaf's common name contains "FSP" and the chip is `GB` and three digits.
///
/// libnvat calls it only from its experimental CoRIM verifier
/// (`src/corim_verify.cpp:1733`), never on the evidence path this crate ports,
/// and hands it another model: the `product` of the leaf's DMTF otherName
/// (`corim_verify.cpp:1662-1669`, `src/nv_x509.cpp:1140-1155`), where this
/// crate passes the first word of the BROM certificate's common name
/// ([`DeviceChain::chip`]). The two read "GB100" on the committed FSP vector
/// (otherName `NVIDIA:GB100:48B02DE9F189FC59`, BROM "GB100 A01 FSP BROM";
/// measured with Python on 2026-10-12); nothing says they always agree.
#[must_use]
pub fn responder_of(leaf_cn: &str, chip: &str) -> Responder {
    let blackwell_model = chip.len() == 5 && chip.starts_with("GB") && chip[2..].bytes().all(|b| b.is_ascii_digit());
    if blackwell_model && leaf_cn.contains("FSP") {
        Responder::Fsp
    } else {
        Responder::Gsp
    }
}

/// Every report carries DRIVER_VERSION and VBIOS_VERSION, which libnvat
/// requires before anything else it claims (`evidence.cpp:230-237`), whichever
/// processor answered.
///
/// A Blackwell FSP report is no exception (the user's decision of 2026-10-12,
/// to be reopened with a real B300 report): libnvat's evidence path, the one
/// this crate ports, requires DRIVER_VERSION of every report
/// (`generate_gpu_evidence_claims`, `nv-attestation-sdk-cpp/src/gpu/evidence.cpp:230-233`;
/// `get_field` answers `SpdmFieldNotFound` on an empty opaque,
/// `src/gpu/spdm/gpu_opaque_data_parser.cpp:303-311`), and so refuses the
/// published FSP vector, whose opaque data is empty. Only libnvat's
/// experimental CoRIM verifier admits an FSP responder
/// (`src/corim_verify.cpp:1733`); this crate does not follow it.
///
/// # Errors
///
/// [`Refusal::OpaqueFieldMissing`].
pub fn require_driver_and_vbios(opaque: &GpuOpaque) -> Result<(), Refusal> {
    if opaque.driver_version()?.is_none() {
        return Err(Refusal::OpaqueFieldMissing("DRIVER_VERSION"));
    }
    if opaque.vbios_version()?.is_none() {
        return Err(Refusal::OpaqueFieldMissing("VBIOS_VERSION"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::split_pem;
    use crate::opaque::field;
    use crate::spdm::NONCE_LEN;
    use crate::vectors::{self, hex_nonce, Vector, SAMPLE_FSP_NONCE, SAMPLE_GSP_NONCE};
    use x509_cert::der::asn1::BitString;
    use x509_cert::der::pem::LineEnding;
    use x509_cert::der::{DecodePem, EncodePem};
    use x509_cert::Certificate;

    /// 2026-10-12T00:00:00Z.
    const NOW: u64 = 1_791_763_200;

    fn appraise_vector(v: &Vector, nonce: &[u8; 32]) -> Result<Appraisal, Refusal> {
        appraise(&Evidence { arch: v.arch, report: &v.report, cert_chain_pem: &v.chain }, nonce, NOW)
    }

    /// `v`'s chain read and written back as PEM, with one bit of the signature
    /// of certificate `flip` changed (none for `None`).
    fn chain_pem(v: &Vector, flip: Option<usize>) -> Vec<u8> {
        let text = std::str::from_utf8(&v.chain).expect("ASCII");
        let mut out = String::new();
        for (index, piece) in split_pem(text).into_iter().enumerate() {
            let mut cert = Certificate::from_pem(piece.trim()).expect("a certificate");
            if flip == Some(index) {
                let mut sig = cert.signature.raw_bytes().to_vec();
                let last = sig.len() - 1;
                sig[last] ^= 1;
                cert.signature = BitString::from_bytes(&sig).expect("bits");
            }
            out.push_str(&cert.to_pem(LineEnding::LF).expect("PEM"));
        }
        out.into_bytes()
    }

    #[test]
    fn appraise_refuses_a_chain_out_of_validity_and_a_chain_with_a_forged_link() {
        let v = vectors::hopper_550();
        let nonce = hex_nonce(SAMPLE_GSP_NONCE);
        let with_chain = |chain: &[u8], now: u64| {
            appraise(&Evidence { arch: Architecture::Hopper, report: &v.report, cert_chain_pem: chain }, &nonce, now)
        };
        // Positive control: the chain read and written back is still accepted.
        assert!(with_chain(&chain_pem(&v, None), NOW).is_ok());
        // 2017-01-01, before the leaf's notBefore (2020-10-17): the report and
        // its signature are genuine, the path is not valid then.
        assert_eq!(with_chain(&v.chain, 1_483_228_800), Err(Refusal::ChainValidity { index: 0 }));
        // One bit of a certificate's signature: the link it carries no longer
        // verifies, whatever the certificates below it say. The leaf key the
        // report is signed under is vouched for by that link alone.
        assert_eq!(with_chain(&chain_pem(&v, Some(0)), NOW), Err(Refusal::ChainSignature { index: 0 }));
        assert_eq!(with_chain(&chain_pem(&v, Some(1)), NOW), Err(Refusal::ChainSignature { index: 1 }));
        assert_eq!(with_chain(&chain_pem(&v, Some(3)), NOW), Err(Refusal::ChainSignature { index: 3 }));
        // The fifth certificate the GPU supplies is dropped, its signature unread.
        assert!(with_chain(&chain_pem(&v, Some(4)), NOW).is_ok());
    }

    #[test]
    fn the_report_signature_is_checked_before_any_byte_of_the_report_is_parsed() {
        let v = vectors::hopper_550();
        let nonce = hex_nonce(SAMPLE_GSP_NONCE);
        let chain = DeviceChain::from_pem(&v.chain, &device_root().expect("root")).expect("chain");
        // The request's version (byte 0) and the response's code (byte 1).
        for (at, value, unsigned) in [
            (0, 0x10, Refusal::SpdmRequest("version is not SPDM 1.1")),
            (REQUEST_LEN + 1, 0x61, Refusal::SpdmResponse("code is not MEASUREMENTS")),
        ] {
            let mut report = v.report.clone();
            report[at] = value;
            // Unsigned, the parser would refuse these bytes on its own ...
            assert_eq!(appraise_signed(Architecture::Hopper, &chain, &report, &nonce), Err(unsigned));
            // ... and appraise never lets it read them: the signature comes first.
            let ev = Evidence { arch: Architecture::Hopper, report: &report, cert_chain_pem: &v.chain };
            assert_eq!(appraise(&ev, &nonce, NOW), Err(Refusal::ReportSignature), "byte {at}");
        }
    }

    /// The offset of the legacy-format opaque entry `field_type` in `report`:
    /// the request, the response's eight header bytes, its record, its nonce,
    /// OpaqueLength, then `[type u16][size u16][value]` entries.
    fn legacy_entry(report: &[u8], field_type: u16) -> usize {
        let response = Response::parse(&report[REQUEST_LEN..], SIGNATURE_LEN).expect("response");
        let start = REQUEST_LEN + 8 + response.record_len + NONCE_LEN + 2;
        assert_ne!(&report[start..start + 6], b"NVDAOD", "a legacy opaque");
        let mut at = start;
        while at < start + response.opaque.len() {
            if u16::from_le_bytes([report[at], report[at + 1]]) == field_type {
                return at;
            }
            at += 4 + usize::from(u16::from_le_bytes([report[at + 2], report[at + 3]]));
        }
        panic!("no opaque entry of type {field_type}");
    }

    #[test]
    fn after_the_signature_a_fwid_mismatch_and_a_gsp_report_without_driver_or_vbios_are_refused() {
        let root = device_root().expect("root");
        // The Hopper 590.12 vector carries a FWID in its legacy opaque data.
        let v = vectors::nvat_multi_gpu_hopper().remove(0);
        let nonce = v.declared_nonce.expect("nonce");
        let chain = DeviceChain::from_pem(&v.chain, &root).expect("chain");
        assert!(appraise_signed(Architecture::Hopper, &chain, &v.report, &nonce).is_ok(), "positive control");
        let mut fwid = v.report;
        let at = legacy_entry(&fwid, field::FWID);
        assert_eq!(u16::from_le_bytes([fwid[at + 2], fwid[at + 3]]), 48);
        fwid[at + 4] ^= 1;
        assert_eq!(appraise_signed(Architecture::Hopper, &chain, &fwid, &nonce), Err(Refusal::FwidMismatch));
        // A GSP report (the Hopper 550.90.07 vector) with DRIVER_VERSION, then
        // VBIOS_VERSION, retyped to 0x00FF, a type nothing reads.
        let v = vectors::hopper_550();
        let nonce = hex_nonce(SAMPLE_GSP_NONCE);
        let chain = DeviceChain::from_pem(&v.chain, &root).expect("chain");
        assert!(appraise_signed(Architecture::Hopper, &chain, &v.report, &nonce).is_ok(), "positive control");
        for (retyped, missing) in [(field::DRIVER_VERSION, "DRIVER_VERSION"), (field::VBIOS_VERSION, "VBIOS_VERSION")] {
            let mut report = v.report.clone();
            let at = legacy_entry(&report, retyped);
            report[at..at + 2].copy_from_slice(&0x00FF_u16.to_le_bytes());
            assert_eq!(
                appraise_signed(Architecture::Hopper, &chain, &report, &nonce),
                Err(Refusal::OpaqueFieldMissing(missing))
            );
        }
    }

    #[test]
    fn appraise_accepts_the_twelve_hopper_evidences_under_their_common_nonce_and_refuses_another() {
        let nvtrust = vectors::nvtrust_ppcie();
        let nvat = vectors::nvat_multi_gpu_hopper();
        assert_eq!((nvtrust.len(), nvat.len()), (8, 4));
        let nvtrust_nonce = hex_nonce("4760e30534a0621357d458b1a7936551b5dc4cd1e69718adf7ed9fb0252a537e");
        let nvat_nonce = hex_nonce("e97b23a1718095a0e9e35edca810768c70a6a5a389b705e753b197912bc11576");
        let mut ueids = Vec::new();
        for (set, nonce, other) in [(&nvtrust, nvtrust_nonce, nvat_nonce), (&nvat, nvat_nonce, nvtrust_nonce)] {
            for v in set {
                assert_eq!(v.declared_nonce, Some(nonce), "{}: the envelope's nonce", v.name);
                let a = appraise_vector(v, &nonce).expect(v.name);
                assert_eq!(a.hwmodel, "GH100 A01 GSP BROM");
                assert_eq!(a.chip, "GH100");
                assert_eq!(a.driver_version.as_deref(), Some("590.12"));
                assert_eq!(a.mode, Some(GpuMode::Ppcie));
                assert!(a.fwid_matched && a.locally_verifiable);
                assert_eq!(a.fwid_source, Some(FwidSource::TailBytes));
                assert_eq!(a.measurements.len(), 64);
                ueids.push(a.ueid);
                assert_eq!(appraise_vector(v, &other), Err(Refusal::NonceMismatch), "{}", v.name);
            }
        }
        // Eight GPUs: attestation-sdk's four are nvtrust's first four, under
        // another nonce (measured with Python on 2026-10-12).
        assert_eq!(ueids.iter().collect::<std::collections::BTreeSet<_>>().len(), 8);
        assert_eq!(ueids[8..], ueids[..4]);
    }

    #[test]
    fn a_nonce_that_differs_from_the_requested_one_in_a_single_byte_is_refused() {
        // The Hopper 590.12 vector under the nonce of its envelope.
        let v = vectors::nvat_multi_gpu_hopper().remove(0);
        let nonce = v.declared_nonce.expect("nonce");
        assert!(appraise_vector(&v, &nonce).is_ok(), "positive control");
        // The whole 32 bytes are compared: the last byte, a middle one, the
        // first, each with a single bit changed.
        for at in [NONCE_LEN - 1, NONCE_LEN / 2, 0] {
            let mut other = nonce;
            other[at] ^= 1;
            assert_eq!(appraise_vector(&v, &other), Err(Refusal::NonceMismatch), "byte {at}");
        }
    }

    #[test]
    fn appraise_accepts_blackwell_gsp_and_rubin_each_with_its_facts() {
        let gsp = appraise_vector(&vectors::blackwell_gsp(), &hex_nonce(SAMPLE_GSP_NONCE)).expect("GSP");
        assert_eq!(gsp.responder, Responder::Gsp);
        assert_eq!(gsp.driver_version.as_deref(), Some("575.32"));
        assert_eq!(gsp.mode, None);
        assert!(gsp.fwid_matched);
        assert_eq!(gsp.ueid, "474146966256510137525212816567191319424869109849");
        let rubin_vector = vectors::rubin_cmw();
        let rubin = appraise_vector(&rubin_vector, &rubin_vector.declared_nonce.expect("nonce")).expect("Rubin");
        assert_eq!(rubin.responder, Responder::Gsp);
        assert!(!rubin.locally_verifiable);
        assert_eq!(rubin.mode, Some(GpuMode::Spt), "libnvat's reading of FEATURE_FLAG 1");
        assert!(rubin.measurements.contains_key(&252), "the block of index 253");
        // The CMW envelope carries the same report as the .txt sample.
        let gsp_cmw = vectors::blackwell_gsp_cmw();
        assert_eq!(appraise_vector(&gsp_cmw, &gsp_cmw.declared_nonce.expect("nonce")), Ok(gsp));
    }

    #[test]
    fn the_published_blackwell_fsp_report_is_refused_for_its_missing_driver_version() {
        // The user's decision of 2026-10-12: an FSP responder with empty opaque
        // data is refused, as libnvat's evidence path refuses it
        // (evidence.cpp:230-233, gpu_opaque_data_parser.cpp:303-311).
        assert_eq!(require_driver_and_vbios(&GpuOpaque::default()), Err(Refusal::OpaqueFieldMissing("DRIVER_VERSION")));
        let fsp = vectors::blackwell_fsp();
        // The vector is an FSP responder's, with empty opaque data and 52
        // blocks: what the refusal is about, not a chain or a parse gone wrong.
        let chain = DeviceChain::from_pem(&fsp.chain, &device_root().expect("root")).expect("chain");
        assert_eq!(responder_of(&chain.leaf_cn().expect("cn"), &chain.chip().expect("chip")), Responder::Fsp);
        let response = Response::parse(&fsp.report[REQUEST_LEN..], SIGNATURE_LEN).expect("response");
        { let left = &response.opaque; assert!(left.is_empty(), "not empty: {left:?}"); }
        assert_eq!(response.record.blocks.len(), 52);
        // Every check before it passes: under another nonce the refusal is the nonce's.
        assert_eq!(appraise_vector(&fsp, &hex_nonce(SAMPLE_GSP_NONCE)), Err(Refusal::NonceMismatch));
        let nonce = hex_nonce(SAMPLE_FSP_NONCE);
        let missing = Err(Refusal::OpaqueFieldMissing("DRIVER_VERSION"));
        assert_eq!(appraise_vector(&fsp, &nonce), missing);
        assert_eq!(appraise_vector(&vectors::blackwell_fsp_cmw(), &nonce), missing, "the CMW form of the same report");
        // Witnesses: the Blackwell GSP and the Hopper vectors are still accepted.
        assert!(appraise_vector(&vectors::blackwell_gsp(), &hex_nonce(SAMPLE_GSP_NONCE)).is_ok());
        assert!(appraise_vector(&vectors::hopper_550(), &hex_nonce(SAMPLE_GSP_NONCE)).is_ok());
    }

    #[test]
    fn an_fsp_responder_needs_a_chip_of_gb_and_exactly_three_digits() {
        // blackwell_fsp.cpp:34-36, 76-78. Positive controls: GB and three digits.
        let leaf = "GB100 A01 FSP FMC LF";
        assert_eq!(responder_of(leaf, "GB100"), Responder::Fsp);
        assert_eq!(responder_of(leaf, "GB202"), Responder::Fsp);
        // Two or four digits, a letter among them, another prefix: the GSP's rules.
        for chip in ["GB10", "GB1000", "GBA00", "GB10A", "GR100", "GH100", "G100", ""] {
            assert_eq!(responder_of(leaf, chip), Responder::Gsp, "{chip:?}");
        }
        // A GB chip whose leaf does not name the FSP.
        assert_eq!(responder_of("GB100 A01 GSP FMC LF", "GB100"), Responder::Gsp);
    }

    #[test]
    fn a_declared_architecture_that_contradicts_the_chip_is_refused() {
        let mut gsp = vectors::blackwell_gsp();
        gsp.arch = Architecture::Hopper;
        assert_eq!(
            appraise_vector(&gsp, &hex_nonce(SAMPLE_GSP_NONCE)),
            Err(Refusal::ArchitectureMismatch { declared: Architecture::Hopper, chip: "GB100".into() })
        );
        let mut hopper = vectors::hopper_550();
        hopper.arch = Architecture::Blackwell;
        assert!(matches!(
            appraise_vector(&hopper, &hex_nonce(SAMPLE_GSP_NONCE)),
            Err(Refusal::ArchitectureMismatch { declared: Architecture::Blackwell, .. })
        ));
        let rubin = vectors::rubin_cmw();
        assert!(appraise_vector(&rubin, &rubin.declared_nonce.expect("nonce")).is_ok());
        assert_eq!("ampere".parse::<Architecture>(), Err(Refusal::ArchitectureUnknown("ampere".into())));
        assert_eq!("unknown".parse::<Architecture>(), Err(Refusal::ArchitectureUnknown("unknown".into())));
        assert_eq!("hopper".parse::<Architecture>(), Ok(Architecture::Hopper));
    }

    #[test]
    fn oversized_report_and_chain_are_refused_before_any_parsing() {
        assert_eq!((MAX_REPORT_LEN, MAX_CHAIN_LEN), (0x2000, 0x1400));
        let v = vectors::hopper_550();
        let nonce = hex_nonce(SAMPLE_GSP_NONCE);
        let big = vec![0u8; MAX_REPORT_LEN + 1];
        let ev = Evidence { arch: Architecture::Hopper, report: &big, cert_chain_pem: &v.chain };
        assert_eq!(appraise(&ev, &nonce, NOW), Err(Refusal::ReportTooLong));
        let long_chain = vec![b'A'; MAX_CHAIN_LEN + 1];
        let ev = Evidence { arch: Architecture::Hopper, report: &v.report, cert_chain_pem: &long_chain };
        assert_eq!(appraise(&ev, &nonce, NOW), Err(Refusal::ChainTooLong));
        let short = vec![0u8; SIGNATURE_LEN];
        let ev = Evidence { arch: Architecture::Hopper, report: &short, cert_chain_pem: &v.chain };
        assert_eq!(appraise(&ev, &nonce, NOW), Err(Refusal::ReportTooShort));
        assert_eq!(appraise_vector(&v, &nonce).map(|a| a.vbios_version), Ok(Some("96.00.9F.00.01".to_string())));
    }
}
