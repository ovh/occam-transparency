//! Route B in this service: GPU evidence appraised by `occam-nvidia-evidence`
//! (B300-21b, 2026-10-14), and since B300-22 (2026-10-15) projected with the
//! collateral the service obtained onto `occam_shared::gpu_tcb`'s facts
//! ([`facts_of`], below).
//!
//! [`appraise_set`] reads a `co_attestation` (`occam_shared::gpu_evidence`'s
//! wire type, B300-05) and hands each GPU's report and chain to
//! [`occam_nvidia_evidence::appraise`], the port of NVIDIA's local verifier,
//! against the GPU nonce api-gw derived for this attestation
//! (`gpu_binding::gpu_nonce_hex`, sent as `VerifyRequest::gpu_nonce`), at the
//! time the caller gives. The nonce each evidence declares is never read: the
//! one compared is the service's, against the nonce the GPU signed in its
//! SPDM request.
//!
//! # Who reaches it
//!
//! Since B300-22, route B (`local_route`, selected by `OCCAM_GPU_ROUTE=local`)
//! appraises each GPU of a composite attestation with [`appraise_one`], one
//! outcome per GPU (the all-or-nothing is `gpu_tcb::verdict_of_all`'s, not a
//! first refusal), and projects every outcome with [`facts_of`]. Under
//! `OCCAM_GPU_ROUTE=nras`, the default, route A (`nras`) decides and this
//! module is reached by no request. [`appraise_set`], all or nothing on the
//! wire form, is B300-21b's and is called by its tests alone.
//!
//! # Not a verdict
//!
//! What comes out is one [`LocalAppraisal`] per GPU, in the order sent, each
//! under the index that GPU declared: what verified evidence states, up to
//! the pinned NVIDIA root. No reference measurement (RIM), no revocation
//! (OCSP) and no comparison of the measurements (lot B300-22); no TCB verdict
//! of a GPU (`occam_shared::gpu_tcb`, B300-12). This module is pure: no
//! network, no database, no clock of its own, no audit entry (it fetches no
//! collateral, so AI-VER-13 has nothing to record here).
//!
//! # From what the service verified to the facts of a GPU (B300-22)
//!
//! This module decides no error code and writes no recorded reason.
//! [`facts_of`] projects one GPU's appraisal, and the RIMs and OCSP answers
//! route B obtained for it, onto `occam_shared::gpu_tcb`'s `GpuTcbFacts`,
//! and `local_route` calls `gpu_tcb::verdict_of_all` before any policy: a
//! GPU's refusal has one sentence, `gpu_tcb`'s, and one of its four codes,
//! never an `OCCAM_ERR_001` or a `quote_rejected` of route B's own. The
//! table of [`facts_of`] is written once, here, and held by its tests:
//!
//! - a chain refusal of the crate (its length, PEM, an algorithm, a
//!   signature, a name, a CA constraint, the pinned root): device chain
//!   `DoesNotVerify`;
//! - `ChainValidity`: the chain read again at the time
//!   ([`device_chain_verdict`]), `Expired` when every link verifies, else
//!   `DoesNotVerify`;
//! - a report the crate could not read (its bounds, SPDM, the measurement
//!   record, the opaque data, the architecture, a field missing): report
//!   `NotRead`; `ReportSignature`: read, signature, nonce and FWID `Fails`;
//!   `NonceMismatch`: read, signature `Holds`, nonce and FWID `Fails`; a
//!   FWID refusal: read, signature and nonce `Holds`, FWID `Fails`;
//! - a GPU the crate refused: device OCSP `Absent`, both RIMs `NotObtained`,
//!   measurements `NotCompared` (nothing was fetched for it); an `Unverified`
//!   fact always precedes these, which a test holds for every [`Refusal`], so
//!   that this `NotObtained`, for a RIM nobody asked for, never decides;
//! - a GPU appraised: device chain `Valid`, the report read, every check
//!   `Holds`; the device OCSP the most severe of its second to fourth
//!   certificates' (libnvat checks no device leaf, `src/nv_x509.cpp:514-517`);
//! - a RIM `404`, no answer, air-gap without a cached copy: `NotPublished`,
//!   `NotObtained`, `NotCached`; a RIM that cannot be read: obtained, chain
//!   `DoesNotVerify`, OCSP `Absent`, every check `Fails`; a RIM read: its
//!   chain, its chain's OCSP (the most severe), schema `Holds` (a driver RIM
//!   must name its manufacturer, libnvat `src/gpu/verify.cpp:233-237`), its
//!   signature, its version against the report's, reference values when it
//!   has an active one;
//! - both RIMs read and signed: `measurements::compare`, `Equal`, `Differ`
//!   (a value, an index in both RIMs, an opaque record) or `NotCompared`
//!   (NVDEC0_STATUS unknown); otherwise `NotCompared`.
//!
//! [`LocalRefusal`] stays [`appraise_set`]'s diagnostic, held by its tests;
//! no record carries it.
//!
//! # All or nothing
//!
//! In [`appraise_set`], the first evidence refused refuses the whole set
//! (AI-VER-10), and an empty set is refused rather than admitted as nothing
//! to say. Route B weighs every GPU instead (`gpu_tcb::verdict_of_all`): the
//! most severe refusal decides, the lowest index at equal severity.
//!
//! # Its bounds are the crate's
//!
//! The transport admits a report of up to 12 288 bytes and a chain of up to
//! 9 216 (`gpu_evidence::MAX_REPORT_BYTES`, `MAX_CHAIN_BYTES`, D12); the crate
//! refuses a report longer than NVML's buffer, 0x2000 bytes, and a chain
//! longer than 0x1400 (`occam_nvidia_evidence::evidence::MAX_REPORT_LEN`,
//! `MAX_CHAIN_LEN`). Route B is the stricter of the two: it refuses, never
//! truncates. To be revisited with Q-19 on a real B300 report.
//!
//! The transport rules of `gpu_evidence::check` (the order of the indices,
//! the D12 bounds, the declared nonce) are not repeated here: api-gw applies
//! that one check, before it spends the server nonce. What this module reads
//! again is what it needs to call the crate: the architecture, the two
//! fields' encoding, the service's GPU nonce.
//!
//! # Cost
//!
//! [`appraise_set`] is synchronous and not cheap: up to 16 GPUs, each with
//! five ECDSA P-384 verifications and the parsing of its report. The lot that
//! calls it (B300-22) calls it off the async runtime (`spawn_blocking`).

use std::fmt;

use chrono::{DateTime, Utc};
use occam_nvidia_evidence::measurements::{self, MeasurementOutcome};
use occam_nvidia_evidence::ocsp::{CertificateStatus, ChainOcsp};
use occam_nvidia_evidence::rim::{RimAppraisal, RimContent};
use occam_nvidia_evidence::{appraise, device_chain_verdict, Appraisal, Architecture, ChainVerdict, Evidence, Refusal};
use occam_shared::gpu_appraisal::GpuSummary;
use occam_shared::gpu_tcb::{
    CertificateFacts, ChainState, Check, GpuTcbFacts, Measurements, OcspStatus, ReportFacts, RimFacts,
};
use occam_shared::crypto::base64url_decode;
use occam_shared::gpu_evidence::{CoAttestation, GpuArch};

/// The head of every diagnostic of route B. None of the four prefixes of
/// `occam_shared::gpu_tcb` (B300-12), whose sentences are the only ones a
/// GPU's refusal is recorded with: see the module's documentation.
pub(crate) const LOCAL_REFUSAL_PREFIX: &str = "GPU evidence refused by the local verifier (route B)";

/// One GPU's evidence, appraised: the index the agent declared for it, and
/// what the crate verified it to say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocalAppraisal {
    /// The GPU's index in the set, as sent (`GpuEvidence::index`).
    pub(crate) index: u8,
    /// What the evidence states, verified up to the pinned root.
    pub(crate) appraisal: Appraisal,
}

/// Why route B refused a set. Its `Display` is a fixed sentence: the rule,
/// the position and the index, and the crate's own `Display` of its refusal,
/// never a byte or a string of the evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LocalRefusal {
    /// `gpu_evidence` is empty.
    NoEvidence,
    /// The service's GPU nonce is absent or not 64 lowercase hexadecimal
    /// characters.
    GpuNonce,
    /// The time given reads before 1970, which the crate cannot be handed.
    Clock,
    /// An architecture other than `BLACKWELL` (the user's decision of
    /// 2026-10-13).
    Architecture {
        /// The position of the evidence in the list.
        position: usize,
    },
    /// A field that is not base64url without padding.
    Undecodable {
        /// The position of the evidence in the list.
        position: usize,
        /// `report` or `cert_chain`.
        field: &'static str,
    },
    /// The crate refused the evidence.
    Evidence {
        /// The position of the evidence in the list.
        position: usize,
        /// The index the evidence declared.
        index: u8,
        /// The crate's refusal.
        refusal: Refusal,
    },
}

impl fmt::Display for LocalRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoEvidence => write!(f, "{LOCAL_REFUSAL_PREFIX}: co_attestation holds no evidence"),
            Self::GpuNonce => write!(
                f,
                "{LOCAL_REFUSAL_PREFIX}: the GPU nonce is absent or not 64 lowercase hexadecimal characters"
            ),
            Self::Clock => write!(f, "{LOCAL_REFUSAL_PREFIX}: the verifier's clock reads before 1970"),
            Self::Architecture { position } => {
                write!(f, "{LOCAL_REFUSAL_PREFIX}: gpu_evidence[{position}]: arch is not BLACKWELL")
            }
            Self::Undecodable { position, field } => write!(
                f,
                "{LOCAL_REFUSAL_PREFIX}: gpu_evidence[{position}].{field} is not base64url without padding"
            ),
            Self::Evidence { position, index, refusal } => write!(
                f,
                "{LOCAL_REFUSAL_PREFIX}: gpu_evidence[{position}] (index {index}): {refusal}"
            ),
        }
    }
}

impl std::error::Error for LocalRefusal {}

/// The crate's architecture for a wire architecture. No wildcard: an
/// architecture added to the wire stops this compiling until it is mapped.
const fn architecture(arch: GpuArch) -> Architecture {
    match arch {
        GpuArch::Blackwell => Architecture::Blackwell,
    }
}

/// The GPU nonce as bytes: exactly 64 lowercase hexadecimal characters, as
/// `gpu_binding::gpu_nonce_hex` writes it, else `None`.
pub(crate) fn gpu_nonce_bytes(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0_u8; 32];
    let (pairs, _) = text.as_bytes().as_chunks::<2>();
    for (byte, pair) in out.iter_mut().zip(pairs) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

/// Appraise every GPU of a `co_attestation`, all or nothing.
///
/// `gpu_nonce` is the nonce this service derived for the attestation
/// (`VerifyRequest::gpu_nonce`), never the one an evidence declares; `now`
/// the caller's time, against which every certificate's window is read.
///
/// # Errors
///
/// The first [`LocalRefusal`] that applies, in this order: an empty set; the
/// GPU nonce; a time before 1970; then, for each evidence in the order sent,
/// its architecture, its report's encoding, its chain's encoding, and the
/// crate's appraisal.
pub(crate) fn appraise_set(
    co: &CoAttestation,
    gpu_nonce: Option<&str>,
    now: DateTime<Utc>,
) -> Result<Vec<LocalAppraisal>, LocalRefusal> {
    if co.gpu_evidence.is_empty() {
        return Err(LocalRefusal::NoEvidence);
    }
    let nonce = gpu_nonce.and_then(gpu_nonce_bytes).ok_or(LocalRefusal::GpuNonce)?;
    let now_unix = u64::try_from(now.timestamp()).map_err(|_| LocalRefusal::Clock)?;
    let mut out = Vec::with_capacity(co.gpu_evidence.len());
    for (position, e) in co.gpu_evidence.iter().enumerate() {
        let arch = GpuArch::parse(&e.arch).map(architecture).ok_or(LocalRefusal::Architecture { position })?;
        let report = base64url_decode(&e.report)
            .map_err(|_| LocalRefusal::Undecodable { position, field: "report" })?;
        let cert_chain_pem = base64url_decode(&e.cert_chain)
            .map_err(|_| LocalRefusal::Undecodable { position, field: "cert_chain" })?;
        let evidence = Evidence { arch, report: &report, cert_chain_pem: &cert_chain_pem };
        match appraise(&evidence, &nonce, now_unix) {
            Ok(appraisal) => out.push(LocalAppraisal { index: e.index, appraisal }),
            Err(refusal) => return Err(LocalRefusal::Evidence { position, index: e.index, refusal }),
        }
    }
    Ok(out)
}

/// One GPU's evidence as route B found it (B300-22): appraised, or refused by
/// the crate with what its chain is at the time (read again only when the
/// refusal is `ChainValidity`, whose index does not say which).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EvidenceOutcome {
    /// What the evidence states, verified up to the pinned root.
    Appraised(Box<Appraisal>),
    /// The crate's refusal.
    Refused {
        /// The refusal.
        refusal: Refusal,
        /// The device chain at the time, for a `ChainValidity` refusal; `None`
        /// otherwise.
        chain_at_time: Option<ChainVerdict>,
    },
}

/// Appraise one GPU's decoded evidence against this attestation's GPU nonce,
/// at `now_unix` (B300-22): the crate's `appraise`, and for a validity
/// refusal its chain read again.
pub(crate) fn appraise_one(
    report: &[u8],
    cert_chain_pem: &[u8],
    arch: Architecture,
    nonce: &[u8; 32],
    now_unix: u64,
) -> EvidenceOutcome {
    match appraise(&Evidence { arch, report, cert_chain_pem }, nonce, now_unix) {
        Ok(appraisal) => EvidenceOutcome::Appraised(Box::new(appraisal)),
        Err(refusal) => {
            let chain_at_time = matches!(refusal, Refusal::ChainValidity { .. })
                .then(|| device_chain_verdict(cert_chain_pem, now_unix));
            EvidenceOutcome::Refused { refusal, chain_at_time }
        }
    }
}

/// What route B obtained of one RIM, as [`facts_of`] reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RimFact {
    /// Asked for and not answered, or not asked (a GPU refused by the crate).
    NotObtained,
    /// NVIDIA publishes none (`404`).
    NotPublished,
    /// Air-gap mode, not in the cache.
    NotCached,
    /// Answered with something that is not a readable RIM.
    Unreadable,
    /// Read and appraised, and the OCSP status of its chain.
    Appraised {
        /// What the RIM is.
        rim: Box<RimAppraisal>,
        /// Its chain's OCSP status, the most severe certificate's.
        ocsp: ChainOcsp,
    },
}

/// What route B obtained for one GPU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GpuCollateral {
    /// The device chain's OCSP status, the most severe certificate's.
    pub(crate) device_ocsp: ChainOcsp,
    /// The driver's RIM.
    pub(crate) driver: RimFact,
    /// The VBIOS's RIM.
    pub(crate) vbios: RimFact,
}

impl GpuCollateral {
    /// Nothing obtained: a GPU the crate refused.
    pub(crate) const fn none() -> Self {
        Self { device_ocsp: ChainOcsp::Absent, driver: RimFact::NotObtained, vbios: RimFact::NotObtained }
    }
}

/// A chain's OCSP status in `gpu_tcb`'s words.
pub(crate) const fn ocsp_status(status: ChainOcsp) -> OcspStatus {
    match status {
        ChainOcsp::Good => OcspStatus::Good,
        ChainOcsp::Revoked => OcspStatus::Revoked,
        ChainOcsp::OnHold => OcspStatus::OnHold,
        ChainOcsp::Absent => OcspStatus::Absent,
    }
}

/// A chain verdict in `gpu_tcb`'s words.
pub(crate) const fn chain_state(verdict: ChainVerdict) -> ChainState {
    match verdict {
        ChainVerdict::Valid => ChainState::Valid,
        ChainVerdict::Expired => ChainState::Expired,
        ChainVerdict::DoesNotVerify => ChainState::DoesNotVerify,
    }
}

/// The OCSP status of a chain from each certificate's answer: `None` for one
/// without an answer that verified.
pub(crate) fn chain_ocsp(each: &[Option<CertificateStatus>]) -> ChainOcsp {
    occam_nvidia_evidence::ocsp::chain_status(each)
}

/// Whether the crate refused the device chain itself.
const fn is_chain_refusal(refusal: &Refusal) -> bool {
    matches!(
        refusal,
        Refusal::ChainTooLong
            | Refusal::ChainPem
            | Refusal::ChainLength { .. }
            | Refusal::ChainSignatureAlgorithm { .. }
            | Refusal::ChainSignature { .. }
            | Refusal::ChainNameMismatch { .. }
            | Refusal::ChainCommonName { .. }
            | Refusal::ChainIssuerNotCa { .. }
            | Refusal::ChainRootNotPinned
    )
}

/// The report's facts after a refusal of the crate.
const fn report_after(refusal: &Refusal) -> ReportFacts {
    match refusal {
        Refusal::ReportSignature => {
            ReportFacts::Read { signature: Check::Fails, nonce: Check::Fails, fwid: Check::Fails }
        }
        Refusal::NonceMismatch => ReportFacts::Read { signature: Check::Holds, nonce: Check::Fails, fwid: Check::Fails },
        Refusal::FwidExtensionMissing | Refusal::FwidExtension(_) | Refusal::FwidMismatch => {
            ReportFacts::Read { signature: Check::Holds, nonce: Check::Holds, fwid: Check::Fails }
        }
        _ => ReportFacts::NotRead,
    }
}

/// A check from a boolean.
const fn check(holds: bool) -> Check {
    if holds {
        Check::Holds
    } else {
        Check::Fails
    }
}

/// One RIM's facts: `driver` whether it is the driver's, which must name its
/// manufacturer; `version_matches` the crate's comparison of that RIM's
/// version with the one the GPU reports (`measurements::driver_version_matches`
/// or `vbios_version_matches`, libnvat `src/gpu/verify.cpp:122-160`).
fn rim_facts(fact: &RimFact, driver: bool, version_matches: impl Fn(&RimContent) -> bool) -> RimFacts {
    match fact {
        RimFact::NotObtained => RimFacts::NotObtained,
        RimFact::NotPublished => RimFacts::NotPublished,
        RimFact::NotCached => RimFacts::NotCached,
        RimFact::Unreadable => RimFacts::Obtained {
            certificate: CertificateFacts { chain: ChainState::DoesNotVerify, ocsp: OcspStatus::Absent },
            schema: Check::Fails,
            signature: Check::Fails,
            version: Check::Fails,
            reference_values: Check::Fails,
        },
        RimFact::Appraised { rim, ocsp } => {
            let content = rim.content.as_ref();
            RimFacts::Obtained {
                certificate: CertificateFacts { chain: chain_state(rim.chain), ocsp: ocsp_status(*ocsp) },
                schema: check(!driver || content.is_none_or(|c| c.manufacturer_id.is_some())),
                signature: check(rim.signature),
                version: check(content.is_some_and(version_matches)),
                reference_values: check(content.is_some_and(|c| !c.measurements.is_empty())),
            }
        }
    }
}

/// The measurements of an appraised GPU against its two RIMs, compared only
/// when both were read from signed bytes.
fn measurements_of(appraisal: &Appraisal, collateral: &GpuCollateral) -> Measurements {
    let (RimFact::Appraised { rim: driver, .. }, RimFact::Appraised { rim: vbios, .. }) =
        (&collateral.driver, &collateral.vbios)
    else {
        return Measurements::NotCompared;
    };
    let (Some(d), Some(v)) = (driver.content.as_ref(), vbios.content.as_ref()) else {
        return Measurements::NotCompared;
    };
    match measurements::compare(appraisal, d, v) {
        MeasurementOutcome::Equal => Measurements::Equal,
        MeasurementOutcome::Differ { .. }
        | MeasurementOutcome::IndexConflict { .. }
        | MeasurementOutcome::OpaqueMismatch { .. } => Measurements::Differ,
        MeasurementOutcome::NotCompared => Measurements::NotCompared,
    }
}

/// One GPU's facts: the table of the module's documentation.
pub(crate) fn facts_of(outcome: &EvidenceOutcome, collateral: &GpuCollateral) -> GpuTcbFacts {
    let appraisal = match outcome {
        EvidenceOutcome::Refused { refusal, chain_at_time } => {
            let chain = if is_chain_refusal(refusal) {
                ChainState::DoesNotVerify
            } else {
                match chain_at_time {
                    Some(ChainVerdict::Expired) => ChainState::Expired,
                    Some(ChainVerdict::Valid | ChainVerdict::DoesNotVerify) => ChainState::DoesNotVerify,
                    None => ChainState::Valid,
                }
            };
            return GpuTcbFacts {
                device: CertificateFacts { chain, ocsp: OcspStatus::Absent },
                report: report_after(refusal),
                driver_rim: RimFacts::NotObtained,
                vbios_rim: RimFacts::NotObtained,
                measurements: Measurements::NotCompared,
            };
        }
        EvidenceOutcome::Appraised(appraisal) => appraisal,
    };
    GpuTcbFacts {
        device: CertificateFacts { chain: ChainState::Valid, ocsp: ocsp_status(collateral.device_ocsp) },
        report: ReportFacts::Read { signature: Check::Holds, nonce: Check::Holds, fwid: Check::Holds },
        driver_rim: rim_facts(&collateral.driver, true, |c| measurements::driver_version_matches(appraisal, c)),
        vbios_rim: rim_facts(&collateral.vbios, false, |c| measurements::vbios_version_matches(appraisal, c)),
        measurements: measurements_of(appraisal, collateral),
    }
}

/// What an accepted GPU's claims carry from route B: `hwmodel` the chip, the
/// first word of the second certificate's common name, the form NRAS
/// answers (C-58), so that `require_gpu(models=...)` reads both routes alike.
pub(crate) fn summary(position: usize, index: u8, appraisal: &Appraisal) -> GpuSummary {
    GpuSummary {
        position,
        index,
        hwmodel: Some(appraisal.chip.clone()),
        driver_version: appraisal.driver_version.clone(),
        vbios_version: appraisal.vbios_version.clone(),
    }
}

/// NVIDIA's published vectors, read from the crate's fixtures, as the wire
/// carries them; and the facts measured on them with Python on 2026-10-12,
/// read from the crate's `manifest.json`, never copied from its Rust.
#[cfg(test)]
pub(crate) mod test_support {
    use occam_shared::crypto::base64url_encode;
    use occam_shared::gpu_evidence::{CoAttestation, GpuEvidence};

    const MANIFEST: &str = include_str!("../../nvidia-evidence/tests/fixtures/nvidia/manifest.json");
    const GSP_REPORT: &str =
        include_str!("../../nvidia-evidence/tests/fixtures/nvidia/attestation-sdk/gpu/blackwellAttestationReport.txt");
    const GSP_CHAIN: &[u8] =
        include_bytes!("../../nvidia-evidence/tests/fixtures/nvidia/attestation-sdk/gpu/blackwellCertChain.txt");
    const FSP_REPORT: &str =
        include_str!("../../nvidia-evidence/tests/fixtures/nvidia/attestation-sdk/gpu/blackwellFspAttestationReport.txt");
    const FSP_CHAIN: &[u8] =
        include_bytes!("../../nvidia-evidence/tests/fixtures/nvidia/attestation-sdk/gpu/blackwellFspCertChain.txt");
    const HOPPER_REPORT: &str =
        include_str!("../../nvidia-evidence/tests/fixtures/nvidia/nvtrust/local_gpu_verifier/samples/hopperAttestationReport.txt");
    const HOPPER_CHAIN: &[u8] =
        include_bytes!("../../nvidia-evidence/tests/fixtures/nvidia/nvtrust/local_gpu_verifier/samples/hopperCertChain.txt");

    /// The manifest's key of the GSP sample.
    pub(crate) const GSP: &str = "attestation-sdk/gpu/blackwellAttestationReport.txt";
    /// The manifest's key of the FSP sample.
    pub(crate) const FSP: &str = "attestation-sdk/gpu/blackwellFspAttestationReport.txt";
    /// The manifest's key of the Hopper sample.
    pub(crate) const HOPPER: &str = "nvtrust/local_gpu_verifier/samples/hopperAttestationReport.txt";

    /// A fact the manifest records of a sample's (only) evidence.
    pub(crate) fn fact(file: &str, key: &str) -> serde_json::Value {
        let manifest: serde_json::Value = serde_json::from_str(MANIFEST).expect("the manifest is JSON");
        let value = manifest["files"][file]["evidence"][0][key].clone();
        assert!(!value.is_null(), "{file}: no {key} in the manifest");
        value
    }

    /// A fact the manifest records, as text.
    pub(crate) fn fact_str(file: &str, key: &str) -> String {
        fact(file, key).as_str().unwrap_or_else(|| panic!("{file}: {key} is not text")).to_owned()
    }

    fn unhex(text: &str) -> Vec<u8> {
        let text = text.trim();
        assert!(text.len().is_multiple_of(2), "an even number of hexadecimal digits");
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hexadecimal"))
            .collect()
    }

    /// One evidence as the wire carries it.
    pub(crate) fn evidence(index: u8, report: &[u8], chain: &[u8], arch: &str, nonce: &str) -> GpuEvidence {
        GpuEvidence {
            index,
            report: base64url_encode(report),
            cert_chain: base64url_encode(chain),
            nonce: nonce.to_owned(),
            arch: arch.to_owned(),
        }
    }

    /// The published Blackwell GSP report and chain: (report, chain).
    pub(crate) fn gsp_bytes() -> (Vec<u8>, Vec<u8>) {
        (unhex(GSP_REPORT), GSP_CHAIN.to_vec())
    }

    /// The published Blackwell FSP report and chain: (report, chain).
    pub(crate) fn fsp_bytes() -> (Vec<u8>, Vec<u8>) {
        (unhex(FSP_REPORT), FSP_CHAIN.to_vec())
    }

    /// nvtrust's Hopper sample (550.90.07): (report, chain).
    pub(crate) fn hopper_bytes() -> (Vec<u8>, Vec<u8>) {
        (unhex(HOPPER_REPORT), HOPPER_CHAIN.to_vec())
    }

    /// The published Blackwell GSP report alone, at index 0, declared
    /// `BLACKWELL`, its declared nonce its request's; and that nonce, the GPU
    /// nonce under which route B admits it (the manifest's `request_nonce`).
    pub(crate) fn blackwell_gsp() -> (CoAttestation, String) {
        let nonce = fact_str(GSP, "request_nonce");
        let (report, chain) = gsp_bytes();
        let co = CoAttestation { gpu_evidence: vec![evidence(0, &report, &chain, "BLACKWELL", &nonce)] };
        (co, nonce)
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{self, fact, fact_str, FSP, GSP, HOPPER};
    use super::*;
    use occam_shared::gpu_tcb::{GpuCertificate, GpuTcbRefusal, Unverified};
    use occam_nvidia_evidence::Responder;

    /// The time every appraisal below is made at: the vectors' chains are
    /// valid until 9999.
    fn at() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-10-14T00:00:00Z").expect("a date").with_timezone(&Utc)
    }

    fn time(text: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(text).expect("a date").with_timezone(&Utc)
    }

    /// `gpu_evidence.json`'s Blackwell case: the body api-gw sends to
    /// `/verify`, and this attestation's GPU nonce.
    fn api_gw_case() -> (crate::VerifyRequest, String) {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../shared/tests/fixtures/gpu_evidence.json"))
                .expect("the fixture is JSON");
        let case = fixture["accepted"]
            .as_array()
            .expect("accepted")
            .iter()
            .find(|c| c["name"] == "blackwell_gb100_two_gpus")
            .expect("the Blackwell case")
            .clone();
        let req: crate::VerifyRequest =
            serde_json::from_str(case["verify_body"].as_str().expect("the body")).expect("read as /verify reads it");
        (req, case["gpu_nonce_hex"].as_str().expect("the GPU nonce").to_owned())
    }

    fn refusal_of(got: Result<Vec<LocalAppraisal>, LocalRefusal>) -> LocalRefusal {
        got.expect_err("refused")
    }

    #[test]
    fn the_published_blackwell_gsp_report_is_appraised_with_the_facts_python_measured() {
        let (co, nonce) = test_support::blackwell_gsp();
        let got = appraise_set(&co, Some(&nonce), at()).expect("the GSP report is admitted");
        assert_eq!(got.len(), 1);
        let one = &got[0];
        assert_eq!(one.index, 0);
        assert_eq!(one.appraisal.architecture, Architecture::Blackwell);
        assert_eq!(one.appraisal.chip, "GB100");
        let cns = fact(GSP, "chain_subject_cns");
        assert_eq!(Some(one.appraisal.hwmodel.as_str()), cns[1].as_str(), "the BROM's common name");
        assert_eq!(one.appraisal.ueid, fact_str(GSP, "leaf_serial_decimal"));
        assert_eq!(one.appraisal.driver_version.as_deref(), Some(fact_str(GSP, "driver_version").as_str()));
        assert_eq!(fact_str(GSP, "driver_version"), "575.32");
        assert_eq!(one.appraisal.responder, Responder::Gsp);
    }

    #[test]
    fn two_gpus_admitted_give_two_appraisals_each_under_its_declared_index() {
        // The published GSP report twice, declared at indices 2 and 5, under
        // its own nonce: both admitted, one appraisal each, in the order sent,
        // each under the index it declared, not its position.
        let nonce = fact_str(GSP, "request_nonce");
        assert!(nonce.starts_with("931d8dd0"), "{nonce}");
        let (report, chain) = test_support::gsp_bytes();
        let co = CoAttestation {
            gpu_evidence: vec![
                test_support::evidence(2, &report, &chain, "BLACKWELL", &nonce),
                test_support::evidence(5, &report, &chain, "BLACKWELL", &nonce),
            ],
        };
        let got = appraise_set(&co, Some(&nonce), at()).expect("both GPUs are admitted");
        assert_eq!(got.iter().map(|a| a.index).collect::<Vec<_>>(), vec![2, 5]);
        for one in &got {
            assert_eq!(one.appraisal.chip, "GB100", "index {}", one.index);
            assert_eq!(one.appraisal.architecture, Architecture::Blackwell, "index {}", one.index);
        }
    }

    #[test]
    fn this_attestations_gpu_nonce_is_the_one_compared_never_the_declared_one() {
        let (_, attestation_nonce) = api_gw_case();
        let (report, chain) = test_support::gsp_bytes();
        let report_nonce = fact_str(GSP, "request_nonce");
        assert_ne!(attestation_nonce, report_nonce);

        // The evidence declares the nonce its report carries; the service's
        // is this attestation's: refused.
        let declared_right = CoAttestation {
            gpu_evidence: vec![test_support::evidence(0, &report, &chain, "BLACKWELL", &report_nonce)],
        };
        assert_eq!(
            refusal_of(appraise_set(&declared_right, Some(&attestation_nonce), at())),
            LocalRefusal::Evidence { position: 0, index: 0, refusal: Refusal::NonceMismatch }
        );
        // The roles swapped: the service's nonce is the report's, the declared
        // one anything: admitted.
        let declared_wrong = CoAttestation {
            gpu_evidence: vec![test_support::evidence(0, &report, &chain, "BLACKWELL", &attestation_nonce)],
        };
        assert_eq!(appraise_set(&declared_wrong, Some(&report_nonce), at()).map(|v| v.len()), Ok(1));
    }

    #[test]
    fn one_gpu_refused_refuses_the_set_and_names_its_position_and_index() {
        // The exact body api-gw sends: NVIDIA's reports do not carry this
        // attestation's nonce (AI-SEC-02), so the first is refused.
        let (req, attestation_nonce) = api_gw_case();
        let mut co = req.co_attestation.expect("the evidence");
        assert_eq!(req.gpu_nonce.as_deref(), Some(attestation_nonce.as_str()));
        assert_eq!(
            refusal_of(appraise_set(&co, req.gpu_nonce.as_deref(), at())),
            LocalRefusal::Evidence { position: 0, index: 0, refusal: Refusal::NonceMismatch }
        );
        // Under the GSP's own nonce, the GSP passes and the FSP, of another
        // nonce, refuses the whole set (AI-VER-10), named by its position and
        // by the index it declared.
        co.gpu_evidence[0].index = 3;
        co.gpu_evidence[1].index = 7;
        let gsp_nonce = fact_str(GSP, "request_nonce");
        assert_eq!(
            refusal_of(appraise_set(&co, Some(&gsp_nonce), at())),
            LocalRefusal::Evidence { position: 1, index: 7, refusal: Refusal::NonceMismatch }
        );
    }

    #[test]
    fn the_fsp_report_is_refused_for_its_missing_driver_version_through_this_service() {
        let (report, chain) = test_support::fsp_bytes();
        let nonce = fact_str(FSP, "request_nonce");
        assert!(nonce.starts_with("d42a0594"), "{nonce}");
        let co = CoAttestation { gpu_evidence: vec![test_support::evidence(0, &report, &chain, "BLACKWELL", &nonce)] };
        assert_eq!(
            refusal_of(appraise_set(&co, Some(&nonce), at())),
            LocalRefusal::Evidence { position: 0, index: 0, refusal: Refusal::OpaqueFieldMissing("DRIVER_VERSION") }
        );
    }

    #[test]
    fn a_hopper_report_is_refused_by_its_declared_architecture_before_the_crate() {
        let (report, chain) = test_support::hopper_bytes();
        let nonce = fact_str(HOPPER, "request_nonce");
        assert_eq!(fact_str(HOPPER, "driver_version"), "550.90.07");
        let hopper = CoAttestation { gpu_evidence: vec![test_support::evidence(0, &report, &chain, "HOPPER", &nonce)] };
        assert_eq!(refusal_of(appraise_set(&hopper, Some(&nonce), at())), LocalRefusal::Architecture { position: 0 });
        // Declared BLACKWELL, the crate refuses it for its chip.
        let disguised =
            CoAttestation { gpu_evidence: vec![test_support::evidence(0, &report, &chain, "BLACKWELL", &nonce)] };
        let chip = fact(HOPPER, "chain_subject_cns")[1]
            .as_str()
            .and_then(|cn| cn.split(' ').next())
            .expect("the BROM's chip")
            .to_owned();
        assert_eq!(chip, "GH100");
        assert_eq!(
            refusal_of(appraise_set(&disguised, Some(&nonce), at())),
            LocalRefusal::Evidence {
                position: 0,
                index: 0,
                refusal: Refusal::ArchitectureMismatch { declared: Architecture::Blackwell, chip },
            }
        );
    }

    #[test]
    fn the_callers_time_reaches_the_chain_check() {
        let (co, nonce) = test_support::blackwell_gsp();
        let refused = refusal_of(appraise_set(&co, Some(&nonce), time("1970-01-01T00:00:00Z")));
        assert!(
            matches!(refused, LocalRefusal::Evidence { position: 0, index: 0, refusal: Refusal::ChainValidity { .. } }),
            "{refused:?}"
        );
        assert_eq!(refusal_of(appraise_set(&co, Some(&nonce), time("1969-12-31T23:59:59Z"))), LocalRefusal::Clock);
        assert_eq!(appraise_set(&co, Some(&nonce), at()).map(|v| v.len()), Ok(1));
    }

    #[test]
    fn a_gpu_nonce_absent_or_not_64_lowercase_hex_is_refused_before_any_evidence() {
        let (_, nonce) = test_support::blackwell_gsp();
        let (_, chain) = test_support::gsp_bytes();
        // An evidence whose report does not decode: a nonce refused first
        // shows the order.
        let mut bad = test_support::evidence(0, b"", &chain, "BLACKWELL", &nonce);
        bad.report = String::from("!");
        let co = CoAttestation { gpu_evidence: vec![bad] };
        let upper = nonce.to_ascii_uppercase();
        assert_ne!(upper, nonce);
        let not_hex = "g".repeat(64);
        for gpu_nonce in [None, Some(&nonce[..63]), Some(upper.as_str()), Some(not_hex.as_str())] {
            assert_eq!(refusal_of(appraise_set(&co, gpu_nonce, at())), LocalRefusal::GpuNonce, "{gpu_nonce:?}");
        }
        // The same set under the right nonce reaches the report.
        assert_eq!(
            refusal_of(appraise_set(&co, Some(&nonce), at())),
            LocalRefusal::Undecodable { position: 0, field: "report" }
        );
    }

    #[test]
    fn an_empty_set_an_undecodable_field_or_a_report_past_nvmls_buffer_is_refused_with_its_position() {
        let (gsp, nonce) = test_support::blackwell_gsp();
        assert_eq!(
            refusal_of(appraise_set(&CoAttestation { gpu_evidence: Vec::new() }, Some(&nonce), at())),
            LocalRefusal::NoEvidence
        );

        let mut report_bad = gsp.clone();
        let mut second = gsp.gpu_evidence[0].clone();
        second.index = 1;
        second.report = String::from("!");
        report_bad.gpu_evidence.push(second.clone());
        assert_eq!(
            refusal_of(appraise_set(&report_bad, Some(&nonce), at())),
            LocalRefusal::Undecodable { position: 1, field: "report" }
        );
        let mut chain_bad = gsp.clone();
        second.report = gsp.gpu_evidence[0].report.clone();
        second.cert_chain = String::from("!");
        chain_bad.gpu_evidence.push(second);
        assert_eq!(
            refusal_of(appraise_set(&chain_bad, Some(&nonce), at())),
            LocalRefusal::Undecodable { position: 1, field: "cert_chain" }
        );

        // 8 193 bytes: within the transport's 12 288 (D12), past NVML's
        // 0x2000, which the crate holds.
        let (_, chain) = test_support::gsp_bytes();
        let long = vec![0_u8; 0x2000 + 1];
        assert!(long.len() <= occam_shared::gpu_evidence::MAX_REPORT_BYTES);
        let co = CoAttestation { gpu_evidence: vec![test_support::evidence(0, &long, &chain, "BLACKWELL", &nonce)] };
        assert_eq!(
            refusal_of(appraise_set(&co, Some(&nonce), at())),
            LocalRefusal::Evidence { position: 0, index: 0, refusal: Refusal::ReportTooLong }
        );
    }

    #[test]
    fn every_refusal_is_a_fixed_sentence_with_no_byte_of_the_evidence() {
        let cases = [
            (LocalRefusal::NoEvidence, "GPU evidence refused by the local verifier (route B): co_attestation holds no evidence"),
            (
                LocalRefusal::GpuNonce,
                "GPU evidence refused by the local verifier (route B): the GPU nonce is absent or not 64 lowercase hexadecimal characters",
            ),
            (LocalRefusal::Clock, "GPU evidence refused by the local verifier (route B): the verifier's clock reads before 1970"),
            (
                LocalRefusal::Architecture { position: 2 },
                "GPU evidence refused by the local verifier (route B): gpu_evidence[2]: arch is not BLACKWELL",
            ),
            (
                LocalRefusal::Undecodable { position: 1, field: "cert_chain" },
                "GPU evidence refused by the local verifier (route B): gpu_evidence[1].cert_chain is not base64url without padding",
            ),
            (
                LocalRefusal::Evidence { position: 0, index: 0, refusal: Refusal::NonceMismatch },
                "GPU evidence refused by the local verifier (route B): gpu_evidence[0] (index 0): GPU evidence nonce does not match",
            ),
            (
                LocalRefusal::Evidence {
                    position: 3,
                    index: 9,
                    refusal: Refusal::ArchitectureMismatch { declared: Architecture::Blackwell, chip: String::from("GH100") },
                },
                "GPU evidence refused by the local verifier (route B): gpu_evidence[3] (index 9): declared GPU architecture does not match the chip",
            ),
        ];
        for (refusal, sentence) in cases {
            assert_eq!(refusal.to_string(), sentence);
            assert!(!sentence.contains("GH100"), "{sentence}");
        }
    }

    /// What `gpu_tcb` must say of a GPU the crate refused (B300-22): its
    /// evidence does not verify, whatever else was obtained. The `match` has
    /// no wildcard, so a refusal added to the crate stops this compiling
    /// until its fact is written; the list is held to every variant by its
    /// count of distinct discriminants.
    fn expected_unverified(refusal: &Refusal, chain_at_time: Option<ChainVerdict>) -> Unverified {
        match refusal {
            Refusal::ChainTooLong
            | Refusal::ChainPem
            | Refusal::ChainLength { .. }
            | Refusal::ChainSignatureAlgorithm { .. }
            | Refusal::ChainSignature { .. }
            | Refusal::ChainNameMismatch { .. }
            | Refusal::ChainCommonName { .. }
            | Refusal::ChainIssuerNotCa { .. }
            | Refusal::ChainRootNotPinned => Unverified::ChainDoesNotVerify(GpuCertificate::Device),
            Refusal::ChainValidity { .. } => match chain_at_time {
                Some(ChainVerdict::Expired) => Unverified::ChainExpired(GpuCertificate::Device),
                _ => Unverified::ChainDoesNotVerify(GpuCertificate::Device),
            },
            Refusal::ReportSignature => Unverified::ReportSignature,
            Refusal::NonceMismatch => Unverified::ReportNonce,
            Refusal::FwidExtensionMissing | Refusal::FwidExtension(_) | Refusal::FwidMismatch => Unverified::ReportFwid,
            Refusal::ReportTooLong
            | Refusal::ReportTooShort
            | Refusal::SpdmRequest(_)
            | Refusal::SpdmResponse(_)
            | Refusal::MeasurementRecord(_)
            | Refusal::OpaqueData(_)
            | Refusal::OpaqueProfileUnsupported(_)
            | Refusal::OpaqueVersionUnsupported(_)
            | Refusal::OpaqueFieldMissing(_)
            | Refusal::ArchitectureUnknown(_)
            | Refusal::ArchitectureMismatch { .. } => Unverified::ReportNotRead,
        }
    }

    #[test]
    fn every_crate_refusal_maps_to_its_fact_and_an_unverified_fact_always_precedes() {
        let refusals = [
            Refusal::ReportTooLong,
            Refusal::ChainTooLong,
            Refusal::ReportTooShort,
            Refusal::ChainPem,
            Refusal::ChainLength { found: 4 },
            Refusal::ChainSignatureAlgorithm { index: 1 },
            Refusal::ChainSignature { index: 2 },
            Refusal::ChainNameMismatch { index: 3 },
            Refusal::ChainCommonName { index: 1 },
            Refusal::ChainIssuerNotCa { index: 4 },
            Refusal::ChainValidity { index: 0 },
            Refusal::ChainRootNotPinned,
            Refusal::ReportSignature,
            Refusal::SpdmRequest("x"),
            Refusal::SpdmResponse("x"),
            Refusal::MeasurementRecord("x"),
            Refusal::OpaqueData("x"),
            Refusal::OpaqueProfileUnsupported(1),
            Refusal::OpaqueVersionUnsupported(3),
            Refusal::NonceMismatch,
            Refusal::FwidExtensionMissing,
            Refusal::FwidExtension("x"),
            Refusal::FwidMismatch,
            Refusal::OpaqueFieldMissing("DRIVER_VERSION"),
            Refusal::ArchitectureUnknown(String::from("x")),
            Refusal::ArchitectureMismatch { declared: Architecture::Blackwell, chip: String::from("GH100") },
        ];
        let kinds: std::collections::HashSet<_> = refusals.iter().map(std::mem::discriminant).collect();
        assert_eq!(kinds.len(), 26, "every variant of the crate's Refusal, once");
        for refusal in &refusals {
            let times: &[Option<ChainVerdict>] = if matches!(refusal, Refusal::ChainValidity { .. }) {
                &[Some(ChainVerdict::Expired), Some(ChainVerdict::DoesNotVerify), Some(ChainVerdict::Valid)]
            } else {
                &[None]
            };
            for chain_at_time in times {
                let outcome = EvidenceOutcome::Refused { refusal: refusal.clone(), chain_at_time: *chain_at_time };
                let facts = facts_of(&outcome, &GpuCollateral::none());
                assert_eq!(
                    occam_shared::gpu_tcb::verdict(&facts),
                    Err(GpuTcbRefusal::Unverified(expected_unverified(refusal, *chain_at_time))),
                    "{refusal:?} at {chain_at_time:?}"
                );
            }
        }
    }
}
