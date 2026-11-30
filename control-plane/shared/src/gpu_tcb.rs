//! The TCB verdict of a GPU, one pure function (B300-12, 2026-10-13).
//!
//! Requirements AI-VER-02, AI-VER-07, AI-VER-08, AI-VER-10 and AI-OPS-03 of
//! the B300 specification, and the user's decisions Q-13 and Q-14 of
//! 2026-10-12.
//!
//! # What it decides
//!
//! [`verdict`] reads the facts established about one GPU and gives either
//! [`Accepted`], whose only status is `UpToDate`, or a [`GpuTcbRefusal`].
//! The facts ([`GpuTcbFacts`]) are every per-GPU check a success needs, in
//! the words of NVIDIA's verifier: the device certificate's chain and OCSP
//! status; the attestation report read as its evidence declares it, its
//! signature, its nonce and its FWID against the device certificate's; each
//! RIM (driver and VBIOS) obtained or not, its certificate's chain and OCSP
//! status, its schema, its signature, whether it is the RIM of the version
//! the GPU reports, whether it carries reference values; and whether the
//! measurements equal those reference values. [`verdict_of_all`] does it for
//! every GPU of an enclave: one GPU refused refuses them all (AI-VER-10),
//! and no GPU at all is refused too.
//!
//! Neither takes a policy: a refusal here holds under every policy,
//! `permissive` included. That differs on purpose from the CPU path, where
//! the `permissive` TCB policy accepts an `Unknown` status (`types.rs`,
//! unchanged): for a GPU, an `Unknown` status - a RIM or an OCSP answer that
//! could not be obtained - is refused by the verifier before any policy
//! (Q-14), and a success can carry no other status than `UpToDate`
//! (AI-VER-07: never "success with Unknown").
//!
//! - An OCSP `revoked` is a [`GpuTcbRefusal::Revoked`], status `Revoked`
//!   (AI-OPS-03, Runbook 13).
//! - A `certificateHold` is a [`GpuTcbRefusal::OnHold`], refused with a rule
//!   and a code of its own (Q-13): neither a grade nor a fault, so no
//!   status, and never `SwHardeningNeeded`.
//! - A chain that has expired or does not verify, a report that cannot be
//!   read, whose signature does not verify, that does not carry this
//!   attestation's nonce or whose FWID is not its certificate's, a RIM that
//!   does not follow NVIDIA's schema, whose signature does not verify or
//!   that is not for the version the GPU reports, measurements that differ:
//!   [`Unverified`], no status.
//! - An OCSP answer absent, online and cached alike, a RIM not obtained
//!   (no answer), not published by NVIDIA for the version the GPU reports,
//!   not cached while air-gap mode fetches nothing (B300-22) or carrying no
//!   reference values, measurements not compared:
//!   [`Unknown`], status `Unknown`. An absent OCSP answer refuses
//!   (AI-VER-08), where a CRL the CPU path cannot fetch does not (AMD KDS
//!   throttles hard): a deliberate difference, written in the pages that
//!   describe both. Not every `Unknown` is transient: a RIM NVIDIA does not
//!   publish stays unpublished however often the attestation is retried, so
//!   it has a sentence of its own, under the same code.
//!
//! When several hold, the most severe decides: `Revoked`, then `OnHold`,
//! then `Unverified`, then `Unknown`, so that a stated fact is never hidden
//! behind a fault. That order is written once, in `SEVERITY`: [`verdict`]
//! looks for each class in it, and [`verdict_of_all`] weighs the GPUs'
//! refusals by it. Within a class, the order is the one [`verdict`]
//! documents.
//!
//! # What the facts presuppose
//!
//! Nothing that is a fact about one GPU is decided before this function:
//! each check above is a field of [`GpuTcbFacts`], so that no route has to
//! fold a check it read into another one, and the sentences of a GPU's
//! refusal have one author, this module (a test holds that no other source
//! of the workspace writes their prefixes). Three things come before it and
//! are not GPU facts:
//!
//! - The bounds of the body (AI-VER-12): a request over them is refused
//!   before any parser, by the route that receives it, as today.
//! - Route A, the NRAS answer itself: the token's signature under NRAS's
//!   published keys, `iss`, `nbf` and `exp`, `eat_nonce`, one `submods`
//!   digest per GPU expected (AI-VER-02, AI-VER-03). A token that does not
//!   verify carries no fact about any GPU; NRAS unreachable is a transient
//!   fault, a `503`, never a verdict (AI-VER-04). Both are lot B300-13's,
//!   with a sentence and a `fail_code` rule of their own (B300-08's
//!   vocabulary), never one of this module's four prefixes.
//! - How NVIDIA's strings map onto these facts: a claim NRAS leaves `null`
//!   because an earlier check failed, its revocation reasons, an OCSP
//!   `certStatus`, `measres`, the opaque data records and the VBIOS index
//!   check (which together make [`Measurements`]). Those are facts about
//!   NVIDIA's formats, held by the lots that read them (B300-13 for route A,
//!   B300-21 and B300-22 for route B) and their vectors, not here. A RIM
//!   left `null` because NRAS did not try to fetch it is not
//!   [`RimFacts::NotObtained`], which says an attempt went unanswered: see
//!   that variant.
//!
//! # Who calls it
//!
//! Route A since B300-13 (2026-10-14): verifier-svc's `nras.rs` maps NRAS's
//! claims onto [`GpuTcbFacts`], once NRAS's answer itself has verified, and
//! calls [`verdict_of_all`] before any policy; api-gw records the sentence
//! it answers. Route B since B300-22 (2026-10-15): verifier-svc's
//! `local_route.rs` and `gpu_local::facts_of` project what the service
//! verified itself (the evidence through `occam-nvidia-evidence`, NVIDIA's
//! RIMs and OCSP answers, fetched or read from the cache) onto the same
//! facts, and call [`verdict_of_all`] the same way; which route runs is the
//! deployment's `OCCAM_GPU_ROUTE` (`gpu_appraisal::route_from_env`).
//!
//! The sentences carry the GPU's index, a number this service chooses, and
//! fixed words: no byte and no string of the evidence.
//!
//! Standalone (the `types` module only). Built and tested in WSL on
//! 2026-10-13; not built on the server.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::types::TcbStatus;

/// The words a revoked certificate's refusal starts with. `fail_code::RULES`
/// gives every reason that starts with them the code `gpu_revoked`.
pub const REVOKED_PREFIX: &str = "a GPU certificate is revoked by NVIDIA";

/// The words a certificate on hold's refusal starts with: the code
/// `gpu_certificate_on_hold` (Q-13).
pub const ON_HOLD_PREFIX: &str = "a GPU certificate is on hold at NVIDIA";

/// The words of a refusal for evidence or references that do not verify:
/// the code `gpu_evidence_unverified`.
pub const UNVERIFIED_PREFIX: &str = "the GPU evidence does not verify against NVIDIA's references";

/// The words of a refusal for a status that could not be established: the
/// code `gpu_tcb_unknown` (Q-14).
pub const UNKNOWN_PREFIX: &str = "the GPU TCB status is unknown";

/// The end of every sentence but an unknown status's.
const TAIL: &str = "; refused before any policy";

/// The end of an unknown status's sentence (Q-14).
const UNKNOWN_TAIL: &str = "; refused before any policy, permissive included";

/// A certificate whose chain and OCSP status the verdict reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GpuCertificate {
    /// The GPU's device (attestation) certificate.
    Device,
    /// The certificate that signs the driver RIM.
    DriverRim,
    /// The certificate that signs the VBIOS RIM.
    VbiosRim,
}

/// A reference integrity manifest the verdict reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Rim {
    /// The driver's RIM.
    Driver,
    /// The VBIOS's RIM.
    Vbios,
}

/// The outcome of one check, as found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Check {
    /// The check was made and holds.
    Holds,
    /// The check was made and fails.
    Fails,
}

/// What a certificate chain was found to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChainState {
    /// The chain verifies to NVIDIA's pinned root, every certificate in its
    /// validity period.
    Valid,
    /// The chain verifies, and a certificate of it has expired.
    Expired,
    /// The chain does not verify to NVIDIA's pinned root.
    DoesNotVerify,
}

/// What NVIDIA's OCSP says of a certificate.
///
/// Serialised in snake case (`good`, `revoked`, `on_hold`, `absent`) since
/// lot B300-09 (2026-10-14): an accepted GPU's `ocsp_status` in the
/// verifier's answer and in a composite result's `gpu_claims`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OcspStatus {
    /// `good`, from an answer that verifies.
    Good,
    /// `revoked`, for any reason but `certificateHold`.
    Revoked,
    /// `revoked` with the reason `certificateHold` (Q-13).
    OnHold,
    /// No answer that verifies, online or cached: none was obtained, it does
    /// not verify (signature, nonce, validity window), or it says `unknown`
    /// (Q-14). Never read as `Good`.
    Absent,
}

/// A certificate's chain and its OCSP status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CertificateFacts {
    /// The certificate's chain.
    pub chain: ChainState,
    /// Its OCSP status.
    pub ocsp: OcspStatus,
}

/// The GPU's attestation report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReportFacts {
    /// The report could not be read as its evidence declares it: it does
    /// not parse, or its architecture is not the one declared (route A:
    /// `…-attestation-report-parsed` or `…-arch-check` false; route B: the
    /// refusal of `occam-nvidia-evidence` before its appraisal).
    NotRead,
    /// The report was read.
    Read {
        /// Its signature, under the device certificate's key.
        signature: Check,
        /// Whether it carries this attestation's nonce.
        nonce: Check,
        /// Whether its FWID is the device certificate chain's.
        fwid: Check,
    },
}

/// A RIM, obtained or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RimFacts {
    /// The RIM was asked for and could not be obtained: its service gave no
    /// answer (no connection, a timeout, a `5xx`). Transient: a later
    /// attempt may obtain it. Its sentence says so ("NVIDIA's RIM service
    /// gave no answer"), so it is for an attempt made, and only that.
    ///
    /// Not a RIM nobody asked for: NRAS leaves a RIM's claims `null` when an
    /// earlier check of that GPU failed and it did not try to fetch it (the
    /// VBIOS RIM of every GPU of the capture of 2026-10-12, after the driver
    /// RIM's `404`). Read as `NotObtained`, such a RIM would have this
    /// function name an outage of NVIDIA's service that did not happen
    /// whenever no refusal comes before it in [`verdict`]'s order. Route A
    /// decided it with B300-13, the capture as its vector: such a RIM is
    /// given here as `NotObtained`, and when that is what would decide the
    /// verdict, NRAS's answer is refused instead (`nras_refusal`'s
    /// `ClaimUnexplained`), so that this sentence is never written for an
    /// attempt nobody made; when an earlier failure decides (the driver
    /// RIM's `404` of the capture), the null decides nothing. This module
    /// offers no state for it.
    NotObtained,
    /// The RIM service answered that it holds no RIM for the version the
    /// GPU reports: NVIDIA's `404`, which NRAS writes as
    /// `x-nvidia-gpu-driver-rim-fetched: false` with error `5009`,
    /// `RIM_BUNDLE_NOT_FOUND` (GPU 0 of the capture of 2026-10-12,
    /// `RIM Bundle NV_GPU_DRIVER_GH100_590.12 Not Found`). Definitive: no
    /// retry changes it, only a driver or VBIOS NVIDIA publishes a RIM for.
    NotPublished,
    /// Air-gap mode, and no copy of the RIM in this service's cache: no
    /// attempt was made, so the sentence of [`RimFacts::NotObtained`]
    /// ("NVIDIA's RIM service gave no answer") would be false (route B,
    /// B300-22; the user's decision of 2026-10-15 on the lot's question 5).
    /// Transient like it: a RIM fetched once air-gap is off, or put in the
    /// cache before, is read again. Its own sentence, under `gpu_tcb_unknown`.
    NotCached,
    /// The RIM was obtained.
    Obtained {
        /// The certificate that signs it.
        certificate: CertificateFacts,
        /// Whether it follows NVIDIA's RIM schema.
        schema: Check,
        /// Whether its signature verifies under its certificate.
        signature: Check,
        /// Whether it is the RIM of the version the GPU reports (the
        /// driver's, the VBIOS's): AI-VER-07's "RIM à jour".
        version: Check,
        /// Whether it carries the reference values the measurements are
        /// compared with.
        reference_values: Check,
    },
}

impl RimFacts {
    /// The certificate of a RIM obtained, `None` for one that was not.
    const fn certificate(self) -> Option<CertificateFacts> {
        match self {
            Self::NotObtained | Self::NotPublished | Self::NotCached => None,
            Self::Obtained { certificate, .. } => Some(certificate),
        }
    }
}

/// Whether the GPU's measurements were compared with the RIMs' reference
/// values, and how they came out.
///
/// Route A reads it in `measres`, the opaque data records and the VBIOS
/// index check; route B makes the comparison itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Measurements {
    /// Every measurement equals the RIMs' reference value.
    Equal,
    /// A measurement differs from it.
    Differ,
    /// They were not compared.
    NotCompared,
}

/// What was established about one GPU: what [`verdict`] reads.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct GpuTcbFacts {
    /// The device certificate.
    pub device: CertificateFacts,
    /// The attestation report.
    pub report: ReportFacts,
    /// The driver's RIM.
    pub driver_rim: RimFacts,
    /// The VBIOS's RIM.
    pub vbios_rim: RimFacts,
    /// The measurements against the RIMs.
    pub measurements: Measurements,
}

/// A GPU, or every GPU of an enclave, accepted.
///
/// Its status is `UpToDate` and nothing else: a success with `Unknown`
/// cannot be written (AI-VER-07). Only [`verdict`] and [`verdict_of_all`]
/// produce one: its field is private to this module, so no other module of
/// this crate and no other crate can construct an `Accepted`, only receive
/// one from the verdict (a test holds the two producers, and the compiler
/// refuses the two constructions below). Rust stable checks that each
/// example fails to compile, not why: the error code written is indicative,
/// rustdoc compares it on nightly only (measured 2026-10-13 on 1.98.1, a
/// unit struct's `E0618` accepted under `E0423`). So each example aims at
/// one regression: the first compiles once the field is public, the second
/// once `Accepted` is a unit struct or its field public (its constructor is
/// then a value outside the module).
///
/// ```compile_fail,E0423
/// let forged = occam_shared::gpu_tcb::Accepted(());
/// ```
///
/// ```compile_fail,E0423
/// let forged = occam_shared::gpu_tcb::Accepted;
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Accepted(());

impl Accepted {
    /// The OCSP status of an accepted GPU's device certificate: `Good`, the
    /// only one [`verdict`] accepts (any other is a refusal: `Revoked`,
    /// `OnHold`, or `Absent` under `Unknown`). What a composite result's
    /// `gpu_claims[].ocsp_status` says (lot B300-09), read here rather than
    /// written as a constant where the claims are built, so that a verdict
    /// loosened one day fails the test that holds this to it.
    pub const DEVICE_OCSP: OcspStatus = OcspStatus::Good;
    /// Whether an accepted GPU's two RIMs verified: `true`, the only value
    /// [`verdict`] accepts (both obtained, each certificate's chain valid and
    /// its OCSP `Good`, schema, signature, version and reference values
    /// holding, the measurements equal to them). A composite result's
    /// `gpu_claims[].rim_driver_ok` and `rim_vbios_ok` (lot B300-09), held to
    /// the verdict by a test as [`Self::DEVICE_OCSP`] is.
    pub const RIMS_VERIFIED: bool = true;

    /// `UpToDate`, the only status of an accepted GPU.
    #[must_use]
    pub const fn tcb_status(self) -> TcbStatus {
        TcbStatus::UpToDate
    }
}

/// Evidence or references that do not verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Unverified {
    /// The chain of this certificate has expired.
    ChainExpired(GpuCertificate),
    /// The chain of this certificate does not verify.
    ChainDoesNotVerify(GpuCertificate),
    /// The attestation report could not be read as its evidence declares it.
    ReportNotRead,
    /// The signature of the attestation report does not verify.
    ReportSignature,
    /// The attestation report does not carry this attestation's nonce.
    ReportNonce,
    /// The FWID of the attestation report is not the device certificate's.
    ReportFwid,
    /// This RIM does not follow NVIDIA's RIM schema.
    RimSchema(Rim),
    /// The signature of this RIM does not verify.
    RimSignature(Rim),
    /// This RIM is not for the version the GPU reports.
    RimVersion(Rim),
    /// A measurement differs from the RIMs' reference value.
    MeasurementsDiffer,
}

/// A status that could not be established.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Unknown {
    /// No OCSP answer for this certificate, online or cached.
    OcspAbsent(GpuCertificate),
    /// This RIM could not be obtained: no answer from its service.
    RimNotObtained(Rim),
    /// NVIDIA publishes no such RIM for the version the GPU reports.
    RimNotPublished(Rim),
    /// This RIM is not in the service's cache, and air-gap mode fetches
    /// nothing (route B, B300-22).
    RimNotCached(Rim),
    /// This RIM carries no reference values.
    RimReferenceValuesAbsent(Rim),
    /// The measurements were not compared with the RIMs.
    MeasurementsNotCompared,
}

/// Why one GPU is refused, before any policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GpuTcbRefusal {
    /// NVIDIA's OCSP says this certificate is revoked.
    Revoked(GpuCertificate),
    /// NVIDIA's OCSP says this certificate is on hold (`certificateHold`).
    OnHold(GpuCertificate),
    /// The evidence or the references do not verify.
    Unverified(Unverified),
    /// The status could not be established.
    Unknown(Unknown),
}

/// A class of refusal, which [`SEVERITY`] orders.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Class {
    Revoked,
    OnHold,
    Unverified,
    Unknown,
}

/// The classes, the most severe first: the one declaration of the order, so
/// that a stated fact is never hidden behind a fault. [`verdict`] looks for
/// each class in this order, and [`verdict_of_all`] weighs the GPUs'
/// refusals by their place in it.
const SEVERITY: [Class; 4] = [Class::Revoked, Class::OnHold, Class::Unverified, Class::Unknown];

impl GpuTcbRefusal {
    /// The TCB status the refusal stands for (AI-VER-07): `Revoked` for a
    /// revocation, `Unknown` for a status not established, none for a
    /// certificate on hold (Q-13: neither a grade nor a fault) or evidence
    /// that does not verify.
    #[must_use]
    pub const fn tcb_status(self) -> Option<TcbStatus> {
        match self {
            Self::Revoked(_) => Some(TcbStatus::Revoked),
            Self::Unknown(_) => Some(TcbStatus::Unknown),
            Self::OnHold(_) | Self::Unverified(_) => None,
        }
    }

    /// The class of the refusal: the pass of [`verdict`] that finds it.
    const fn class(self) -> Class {
        match self {
            Self::Revoked(_) => Class::Revoked,
            Self::OnHold(_) => Class::OnHold,
            Self::Unverified(_) => Class::Unverified,
            Self::Unknown(_) => Class::Unknown,
        }
    }

    /// The place of its class in [`SEVERITY`]: 0 is the most severe.
    fn severity(self) -> usize {
        let class = self.class();
        SEVERITY.iter().position(|&c| c == class).unwrap_or(SEVERITY.len())
    }
}

/// Why the GPUs of an enclave are refused, before any policy.
///
/// Its `Display` is the sentence recorded as `fail_reason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Refused {
    /// No GPU evidence to appraise.
    NoGpu,
    /// The GPU at `index` is the same device as the GPU at `first`, an
    /// earlier position of the same set ([`distinct_devices`], audit of
    /// 2026-10-28, P-1): one GPU presented twice would count twice toward a
    /// policy's minimum. Under [`UNVERIFIED_PREFIX`], so `fail_code` gives it
    /// `gpu_evidence_unverified` with no rule of its own.
    DeviceRepeated {
        /// The position of the repeated device's second evidence.
        index: usize,
        /// The position of its first.
        first: usize,
    },
    /// The GPU at `index` is refused: the most severe refusal of all the
    /// GPUs, the lowest index of those equally severe.
    Gpu {
        /// The GPU's index in the evidence.
        index: usize,
        /// Why it is refused.
        refusal: GpuTcbRefusal,
    },
}

/// The verdict on one GPU.
///
/// The first condition found, class by class in the order of [`SEVERITY`]:
/// an OCSP `revoked`, then a `certificateHold`, each over the device
/// certificate, the driver RIM's and the VBIOS RIM's (of the RIMs obtained);
/// then a fact that does not verify: the device certificate's chain, then
/// the report (read, then its signature, its nonce, its FWID), then for each
/// RIM obtained (driver, then VBIOS) its certificate's chain, its schema, its
/// signature and its version, then measurements that differ; then a status
/// not established: an OCSP answer absent (the same three certificates),
/// then for each RIM (driver, then VBIOS) not obtained or carrying no
/// reference values, then measurements not compared. None found: accepted.
///
/// # Errors
///
/// The [`GpuTcbRefusal`] of the first condition found.
pub fn verdict(facts: &GpuTcbFacts) -> Result<Accepted, GpuTcbRefusal> {
    SEVERITY.iter().find_map(|&class| first_of(facts, class)).map_or(Ok(Accepted(())), Err)
}

/// The first condition of `class` that holds, in [`verdict`]'s order.
fn first_of(facts: &GpuTcbFacts, class: Class) -> Option<GpuTcbRefusal> {
    match class {
        Class::Revoked => with_ocsp(facts, OcspStatus::Revoked).map(GpuTcbRefusal::Revoked),
        Class::OnHold => with_ocsp(facts, OcspStatus::OnHold).map(GpuTcbRefusal::OnHold),
        Class::Unverified => first_unverified(facts).map(GpuTcbRefusal::Unverified),
        Class::Unknown => first_unknown(facts).map(GpuTcbRefusal::Unknown),
    }
}

/// The first certificate whose OCSP status is `status`: the device's, then
/// the driver RIM's and the VBIOS RIM's, of the RIMs obtained.
fn with_ocsp(facts: &GpuTcbFacts, status: OcspStatus) -> Option<GpuCertificate> {
    [
        (GpuCertificate::Device, Some(facts.device)),
        (GpuCertificate::DriverRim, facts.driver_rim.certificate()),
        (GpuCertificate::VbiosRim, facts.vbios_rim.certificate()),
    ]
    .into_iter()
    .find(|(_, certificate)| certificate.is_some_and(|c| c.ocsp == status))
    .map(|(which, _)| which)
}

/// What a chain that is not valid makes of `which`, `None` for a valid one.
const fn chain_failure(which: GpuCertificate, chain: ChainState) -> Option<Unverified> {
    match chain {
        ChainState::Valid => None,
        ChainState::Expired => Some(Unverified::ChainExpired(which)),
        ChainState::DoesNotVerify => Some(Unverified::ChainDoesNotVerify(which)),
    }
}

/// The first of `checks` that fails.
fn first_failing<const N: usize>(checks: [(Check, Unverified); N]) -> Option<Unverified> {
    checks.into_iter().find(|&(check, _)| check == Check::Fails).map(|(_, failure)| failure)
}

/// The first fact that does not verify, in [`verdict`]'s order.
fn first_unverified(facts: &GpuTcbFacts) -> Option<Unverified> {
    if let Some(failure) = chain_failure(GpuCertificate::Device, facts.device.chain) {
        return Some(failure);
    }
    match facts.report {
        ReportFacts::NotRead => return Some(Unverified::ReportNotRead),
        ReportFacts::Read { signature, nonce, fwid } => {
            if let Some(failure) = first_failing([
                (signature, Unverified::ReportSignature),
                (nonce, Unverified::ReportNonce),
                (fwid, Unverified::ReportFwid),
            ]) {
                return Some(failure);
            }
        }
    }
    for (rim, which, rim_facts) in [
        (Rim::Driver, GpuCertificate::DriverRim, facts.driver_rim),
        (Rim::Vbios, GpuCertificate::VbiosRim, facts.vbios_rim),
    ] {
        if let RimFacts::Obtained { certificate, schema, signature, version, .. } = rim_facts {
            if let Some(failure) = chain_failure(which, certificate.chain) {
                return Some(failure);
            }
            if let Some(failure) = first_failing([
                (schema, Unverified::RimSchema(rim)),
                (signature, Unverified::RimSignature(rim)),
                (version, Unverified::RimVersion(rim)),
            ]) {
                return Some(failure);
            }
        }
    }
    match facts.measurements {
        Measurements::Differ => Some(Unverified::MeasurementsDiffer),
        Measurements::Equal | Measurements::NotCompared => None,
    }
}

/// The first status not established, in [`verdict`]'s order.
fn first_unknown(facts: &GpuTcbFacts) -> Option<Unknown> {
    if let Some(which) = with_ocsp(facts, OcspStatus::Absent) {
        return Some(Unknown::OcspAbsent(which));
    }
    for (rim, rim_facts) in [(Rim::Driver, facts.driver_rim), (Rim::Vbios, facts.vbios_rim)] {
        match rim_facts {
            RimFacts::NotObtained => return Some(Unknown::RimNotObtained(rim)),
            RimFacts::NotPublished => return Some(Unknown::RimNotPublished(rim)),
            RimFacts::NotCached => return Some(Unknown::RimNotCached(rim)),
            RimFacts::Obtained { reference_values: Check::Fails, .. } => {
                return Some(Unknown::RimReferenceValuesAbsent(rim));
            }
            RimFacts::Obtained { reference_values: Check::Holds, .. } => {}
        }
    }
    match facts.measurements {
        Measurements::NotCompared => Some(Unknown::MeasurementsNotCompared),
        Measurements::Equal | Measurements::Differ => None,
    }
}

/// The verdict on every GPU of an enclave (AI-VER-10).
///
/// Accepted only when there is at least one GPU and every one is accepted.
///
/// # Errors
///
/// [`Refused::NoGpu`] for no GPU at all; otherwise the most severe refusal
/// of all the GPUs, by [`SEVERITY`], the lowest index of those equally
/// severe.
pub fn verdict_of_all(gpus: &[GpuTcbFacts]) -> Result<Accepted, Refused> {
    let mut worst: Option<(usize, GpuTcbRefusal)> = None;
    for (index, facts) in gpus.iter().enumerate() {
        if let Err(refusal) = verdict(facts) {
            if worst.is_none_or(|(_, kept)| refusal.severity() < kept.severity()) {
                worst = Some((index, refusal));
            }
        }
    }
    match worst {
        Some((index, refusal)) => Err(Refused::Gpu { index, refusal }),
        None if gpus.is_empty() => Err(Refused::NoGpu),
        None => Ok(Accepted(())),
    }
}

/// Refuse a set of GPUs that are not distinct devices (audit of
/// 2026-10-28, P-1).
///
/// `devices` is each GPU's device identity in the order of the evidence, as
/// the route established it once the GPU's evidence verified: the device
/// certificate's DER on route B, NRAS's `ueid` on route A. The first
/// identity met again refuses the set, naming both positions. A route calls
/// it once [`verdict_of_all`] has accepted every GPU, so that a stated fact
/// about one GPU (a revocation) is never hidden behind it.
///
/// # Errors
///
/// [`Refused::DeviceRepeated`] for the first repeated identity.
pub fn distinct_devices<T: PartialEq>(devices: &[T]) -> Result<(), Refused> {
    for (index, device) in devices.iter().enumerate() {
        if let Some(first) = devices[..index].iter().position(|earlier| earlier == device) {
            return Err(Refused::DeviceRepeated { index, first });
        }
    }
    Ok(())
}

/// A certificate's name in a sentence.
const fn certificate_name(which: GpuCertificate) -> &'static str {
    match which {
        GpuCertificate::Device => "the device certificate",
        GpuCertificate::DriverRim => "the driver RIM's certificate",
        GpuCertificate::VbiosRim => "the VBIOS RIM's certificate",
    }
}

/// A RIM's name in a sentence.
const fn rim_name(rim: Rim) -> &'static str {
    match rim {
        Rim::Driver => "the driver RIM",
        Rim::Vbios => "the VBIOS RIM",
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (index, refusal) = match *self {
            Self::Gpu { index, refusal } => (index, refusal),
            Self::NoGpu => return write!(f, "{UNKNOWN_PREFIX}: no GPU evidence to appraise{UNKNOWN_TAIL}"),
            Self::DeviceRepeated { index, first } => {
                return write!(
                    f,
                    "{UNVERIFIED_PREFIX}: GPU {index} is the device of GPU {first}, one GPU presented twice{TAIL}"
                );
            }
        };
        let (prefix, tail) = match refusal.class() {
            Class::Revoked => (REVOKED_PREFIX, TAIL),
            Class::OnHold => (ON_HOLD_PREFIX, TAIL),
            Class::Unverified => (UNVERIFIED_PREFIX, TAIL),
            Class::Unknown => (UNKNOWN_PREFIX, UNKNOWN_TAIL),
        };
        write!(f, "{prefix}: GPU {index}, ")?;
        match refusal {
            GpuTcbRefusal::Revoked(c) => write!(f, "{} (OCSP revoked)", certificate_name(c)),
            GpuTcbRefusal::OnHold(c) => write!(f, "{} (OCSP certificateHold)", certificate_name(c)),
            GpuTcbRefusal::Unverified(unverified) => match unverified {
                Unverified::ChainExpired(c) => write!(f, "the chain of {} has expired", certificate_name(c)),
                Unverified::ChainDoesNotVerify(c) => {
                    write!(f, "the chain of {} does not verify", certificate_name(c))
                }
                Unverified::ReportNotRead => {
                    f.write_str("its attestation report could not be read as its evidence declares it")
                }
                Unverified::ReportSignature => f.write_str("the signature of its attestation report does not verify"),
                Unverified::ReportNonce => f.write_str("its attestation report does not carry this attestation's nonce"),
                Unverified::ReportFwid => {
                    f.write_str("the FWID of its attestation report is not its device certificate's")
                }
                Unverified::RimSchema(r) => write!(f, "{} does not follow NVIDIA's RIM schema", rim_name(r)),
                Unverified::RimSignature(r) => write!(f, "the signature of {} does not verify", rim_name(r)),
                Unverified::RimVersion(r) => write!(f, "{} is not for the version the GPU reports", rim_name(r)),
                Unverified::MeasurementsDiffer => {
                    f.write_str("its measurements differ from the RIMs' reference values")
                }
            },
            GpuTcbRefusal::Unknown(unknown) => match unknown {
                Unknown::OcspAbsent(c) => {
                    write!(f, "no OCSP answer for {}, online or cached", certificate_name(c))
                }
                Unknown::RimNotObtained(r) => {
                    write!(f, "{} could not be obtained, NVIDIA's RIM service gave no answer", rim_name(r))
                }
                Unknown::RimNotPublished(r) => {
                    write!(f, "{} is not published by NVIDIA for the version the GPU reports", rim_name(r))
                }
                Unknown::RimNotCached(r) => {
                    write!(f, "{} is not in this service's cache, and air-gap mode fetches nothing", rim_name(r))
                }
                Unknown::RimReferenceValuesAbsent(r) => write!(f, "{} carries no reference values", rim_name(r)),
                Unknown::MeasurementsNotCompared => {
                    f.write_str("its measurements were not compared with the RIMs")
                }
            },
        }?;
        f.write_str(tail)
    }
}

/// Every kind of refusal, each once, the GPU index its position: what the
/// tests of this module and of `fail_code` hold to their sentences and their
/// codes. [`leaf_for_tests`] holds it to the enums.
#[cfg(test)]
pub(crate) fn every_refusal_for_tests() -> Vec<Refused> {
    const CERTIFICATES: [GpuCertificate; 3] =
        [GpuCertificate::Device, GpuCertificate::DriverRim, GpuCertificate::VbiosRim];
    const RIMS: [Rim; 2] = [Rim::Driver, Rim::Vbios];
    let unverified = GpuTcbRefusal::Unverified;
    let unknown = GpuTcbRefusal::Unknown;
    let mut refusals = Vec::new();
    refusals.extend(CERTIFICATES.map(GpuTcbRefusal::Revoked));
    refusals.extend(CERTIFICATES.map(GpuTcbRefusal::OnHold));
    refusals.extend(CERTIFICATES.map(|c| unverified(Unverified::ChainExpired(c))));
    refusals.extend(CERTIFICATES.map(|c| unverified(Unverified::ChainDoesNotVerify(c))));
    refusals.extend(
        [Unverified::ReportNotRead, Unverified::ReportSignature, Unverified::ReportNonce, Unverified::ReportFwid]
            .map(unverified),
    );
    refusals.extend(RIMS.map(|r| unverified(Unverified::RimSchema(r))));
    refusals.extend(RIMS.map(|r| unverified(Unverified::RimSignature(r))));
    refusals.extend(RIMS.map(|r| unverified(Unverified::RimVersion(r))));
    refusals.push(unverified(Unverified::MeasurementsDiffer));
    refusals.extend(CERTIFICATES.map(|c| unknown(Unknown::OcspAbsent(c))));
    refusals.extend(RIMS.map(|r| unknown(Unknown::RimNotObtained(r))));
    refusals.extend(RIMS.map(|r| unknown(Unknown::RimNotPublished(r))));
    refusals.extend(RIMS.map(|r| unknown(Unknown::RimNotCached(r))));
    refusals.extend(RIMS.map(|r| unknown(Unknown::RimReferenceValuesAbsent(r))));
    refusals.push(unknown(Unknown::MeasurementsNotCompared));
    let mut every: Vec<Refused> =
        refusals.into_iter().enumerate().map(|(index, refusal)| Refused::Gpu { index, refusal }).collect();
    every.push(Refused::NoGpu);
    every.push(Refused::DeviceRepeated { index: 1, first: 0 });
    every
}

/// A distinct slot, 0 to 36, for each kind of refusal. Exhaustive, no
/// wildcard: a variant added stops this compiling, and a kind missing from
/// [`every_refusal_for_tests`] leaves a slot empty, which a test refuses.
#[cfg(test)]
pub(crate) const fn leaf_for_tests(refused: &Refused) -> usize {
    const fn certificate(which: GpuCertificate) -> usize {
        match which {
            GpuCertificate::Device => 0,
            GpuCertificate::DriverRim => 1,
            GpuCertificate::VbiosRim => 2,
        }
    }
    const fn rim(which: Rim) -> usize {
        match which {
            Rim::Driver => 0,
            Rim::Vbios => 1,
        }
    }
    match *refused {
        Refused::Gpu { refusal, .. } => match refusal {
            GpuTcbRefusal::Revoked(c) => certificate(c),
            GpuTcbRefusal::OnHold(c) => 3 + certificate(c),
            GpuTcbRefusal::Unverified(u) => match u {
                Unverified::ChainExpired(c) => 6 + certificate(c),
                Unverified::ChainDoesNotVerify(c) => 9 + certificate(c),
                Unverified::ReportNotRead => 12,
                Unverified::ReportSignature => 13,
                Unverified::ReportNonce => 14,
                Unverified::ReportFwid => 15,
                Unverified::RimSchema(r) => 16 + rim(r),
                Unverified::RimSignature(r) => 18 + rim(r),
                Unverified::RimVersion(r) => 20 + rim(r),
                Unverified::MeasurementsDiffer => 22,
            },
            GpuTcbRefusal::Unknown(u) => match u {
                Unknown::OcspAbsent(c) => 23 + certificate(c),
                Unknown::RimNotObtained(r) => 26 + rim(r),
                Unknown::RimNotPublished(r) => 28 + rim(r),
                Unknown::RimNotCached(r) => 30 + rim(r),
                Unknown::RimReferenceValuesAbsent(r) => 32 + rim(r),
                Unknown::MeasurementsNotCompared => 34,
            },
        },
        Refused::NoGpu => 35,
        Refused::DeviceRepeated { .. } => 36,
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::*;
    use crate::types::TcbPolicy;

    const CHAINS: [ChainState; 3] = [ChainState::Valid, ChainState::Expired, ChainState::DoesNotVerify];
    const OCSPS: [OcspStatus; 4] = [OcspStatus::Good, OcspStatus::Revoked, OcspStatus::OnHold, OcspStatus::Absent];
    const CHECKS: [Check; 2] = [Check::Holds, Check::Fails];
    const MEASUREMENTS: [Measurements; 3] = [Measurements::Equal, Measurements::Differ, Measurements::NotCompared];

    const GOOD: CertificateFacts = CertificateFacts { chain: ChainState::Valid, ocsp: OcspStatus::Good };
    const REPORT_GOOD: ReportFacts =
        ReportFacts::Read { signature: Check::Holds, nonce: Check::Holds, fwid: Check::Holds };
    const RIM_GOOD: RimFacts = rim(GOOD, [Check::Holds; 4]);

    /// A RIM obtained: its certificate, then schema, signature, version and
    /// reference values.
    const fn rim(certificate: CertificateFacts, checks: [Check; 4]) -> RimFacts {
        let [schema, signature, version, reference_values] = checks;
        RimFacts::Obtained { certificate, schema, signature, version, reference_values }
    }

    /// A GPU every check of which is good.
    const fn all_good() -> GpuTcbFacts {
        GpuTcbFacts {
            device: GOOD,
            report: REPORT_GOOD,
            driver_rim: RIM_GOOD,
            vbios_rim: RIM_GOOD,
            measurements: Measurements::Equal,
        }
    }

    fn every_certificate() -> Vec<CertificateFacts> {
        CHAINS.iter().flat_map(|&chain| OCSPS.map(|ocsp| CertificateFacts { chain, ocsp })).collect()
    }

    fn every_check_set<const N: usize>() -> Vec<[Check; N]> {
        (0..1_usize << N)
            .map(|bits| std::array::from_fn(|i| if (bits >> i) & 1 == 1 { Check::Fails } else { Check::Holds }))
            .collect()
    }

    /// The report: not read, or read with each of its 8 check sets.
    fn every_report() -> Vec<ReportFacts> {
        let mut reports = vec![ReportFacts::NotRead];
        reports.extend(every_check_set::<3>().into_iter().map(|[signature, nonce, fwid]| ReportFacts::Read {
            signature,
            nonce,
            fwid,
        }));
        reports
    }

    /// 41 RIMs: not obtained; not published; not cached; each of the 12
    /// certificates with every check holding and with every check failing;
    /// a good certificate with each of the 16 check sets (two already listed).
    fn rim_sample() -> Vec<RimFacts> {
        let mut rims = vec![RimFacts::NotObtained, RimFacts::NotPublished, RimFacts::NotCached];
        for certificate in every_certificate() {
            rims.push(rim(certificate, [Check::Holds; 4]));
            rims.push(rim(certificate, [Check::Fails; 4]));
        }
        for checks in every_check_set::<4>() {
            if checks != [Check::Holds; 4] && checks != [Check::Fails; 4] {
                rims.push(rim(GOOD, checks));
            }
        }
        rims
    }

    /// Every device certificate, every report, two RIMs from the sample and
    /// every measurement outcome: 12 * 9 * 41 * 41 * 3 = 544,644 inputs.
    fn for_every_input(mut each: impl FnMut(&GpuTcbFacts)) -> usize {
        let rims = rim_sample();
        let reports = every_report();
        let mut count = 0;
        for device in every_certificate() {
            for &report in &reports {
                for &driver_rim in &rims {
                    for &vbios_rim in &rims {
                        for measurements in MEASUREMENTS {
                            each(&GpuTcbFacts { device, report, driver_rim, vbios_rim, measurements });
                            count += 1;
                        }
                    }
                }
            }
        }
        count
    }

    /// Every condition that holds, the rule as written built another way:
    /// listed class by class, in the order the documentation gives.
    fn conditions(facts: &GpuTcbFacts) -> Vec<GpuTcbRefusal> {
        let rims = [
            (Rim::Driver, GpuCertificate::DriverRim, facts.driver_rim),
            (Rim::Vbios, GpuCertificate::VbiosRim, facts.vbios_rim),
        ];
        let mut certificates = vec![(GpuCertificate::Device, facts.device)];
        for (_, which, rim) in rims {
            if let RimFacts::Obtained { certificate, .. } = rim {
                certificates.push((which, certificate));
            }
        }
        let mut revoked = Vec::new();
        let mut on_hold = Vec::new();
        let mut absent = Vec::new();
        for &(which, c) in &certificates {
            match c.ocsp {
                OcspStatus::Revoked => revoked.push(GpuTcbRefusal::Revoked(which)),
                OcspStatus::OnHold => on_hold.push(GpuTcbRefusal::OnHold(which)),
                OcspStatus::Absent => absent.push(GpuTcbRefusal::Unknown(Unknown::OcspAbsent(which))),
                OcspStatus::Good => {}
            }
        }
        let fails = |check: Check| check == Check::Fails;
        let mut unverified = Vec::new();
        let chain = |which, state| match state {
            ChainState::Valid => None,
            ChainState::Expired => Some(Unverified::ChainExpired(which)),
            ChainState::DoesNotVerify => Some(Unverified::ChainDoesNotVerify(which)),
        };
        unverified.extend(chain(GpuCertificate::Device, facts.device.chain));
        match facts.report {
            ReportFacts::NotRead => unverified.push(Unverified::ReportNotRead),
            ReportFacts::Read { signature, nonce, fwid } => {
                if fails(signature) {
                    unverified.push(Unverified::ReportSignature);
                }
                if fails(nonce) {
                    unverified.push(Unverified::ReportNonce);
                }
                if fails(fwid) {
                    unverified.push(Unverified::ReportFwid);
                }
            }
        }
        let mut unknown = absent;
        for (rim, which, rim_facts) in rims {
            match rim_facts {
                RimFacts::NotObtained => unknown.push(GpuTcbRefusal::Unknown(Unknown::RimNotObtained(rim))),
                RimFacts::NotPublished => unknown.push(GpuTcbRefusal::Unknown(Unknown::RimNotPublished(rim))),
                RimFacts::NotCached => unknown.push(GpuTcbRefusal::Unknown(Unknown::RimNotCached(rim))),
                RimFacts::Obtained { certificate, schema, signature, version, reference_values } => {
                    unverified.extend(chain(which, certificate.chain));
                    if fails(schema) {
                        unverified.push(Unverified::RimSchema(rim));
                    }
                    if fails(signature) {
                        unverified.push(Unverified::RimSignature(rim));
                    }
                    if fails(version) {
                        unverified.push(Unverified::RimVersion(rim));
                    }
                    if fails(reference_values) {
                        unknown.push(GpuTcbRefusal::Unknown(Unknown::RimReferenceValuesAbsent(rim)));
                    }
                }
            }
        }
        if facts.measurements == Measurements::Differ {
            unverified.push(Unverified::MeasurementsDiffer);
        }
        if facts.measurements == Measurements::NotCompared {
            unknown.push(GpuTcbRefusal::Unknown(Unknown::MeasurementsNotCompared));
        }
        let unverified = unverified.into_iter().map(GpuTcbRefusal::Unverified).collect();
        [revoked, on_hold, unverified, unknown].into_iter().flatten().collect()
    }

    /// The class of a refusal, from the most severe (0), written here apart
    /// from `SEVERITY` so that the order is held by a second reading.
    const fn rank(refusal: GpuTcbRefusal) -> u8 {
        match refusal {
            GpuTcbRefusal::Revoked(_) => 0,
            GpuTcbRefusal::OnHold(_) => 1,
            GpuTcbRefusal::Unverified(_) => 2,
            GpuTcbRefusal::Unknown(_) => 3,
        }
    }

    /// The certificate `which` of `facts`, `None` for a RIM not obtained or
    /// not published.
    fn certificate_mut(facts: &mut GpuTcbFacts, which: GpuCertificate) -> Option<&mut CertificateFacts> {
        match which {
            GpuCertificate::Device => Some(&mut facts.device),
            GpuCertificate::DriverRim => rim_certificate_mut(&mut facts.driver_rim),
            GpuCertificate::VbiosRim => rim_certificate_mut(&mut facts.vbios_rim),
        }
    }

    fn rim_certificate_mut(rim: &mut RimFacts) -> Option<&mut CertificateFacts> {
        match rim {
            RimFacts::NotObtained | RimFacts::NotPublished | RimFacts::NotCached => None,
            RimFacts::Obtained { certificate, .. } => Some(certificate),
        }
    }

    fn rim_mut(facts: &mut GpuTcbFacts, which: Rim) -> &mut RimFacts {
        match which {
            Rim::Driver => &mut facts.driver_rim,
            Rim::Vbios => &mut facts.vbios_rim,
        }
    }

    /// Change the certificate `which` of `facts`, when it has one.
    fn change_certificate(facts: &mut GpuTcbFacts, which: GpuCertificate, change: impl FnOnce(&mut CertificateFacts)) {
        if let Some(certificate) = certificate_mut(facts, which) {
            change(certificate);
        }
    }

    /// Fail the check `field` (schema, signature, version, reference values)
    /// of the RIM `which`, when it was obtained.
    fn fail_rim_check(facts: &mut GpuTcbFacts, which: Rim, field: usize) {
        if let RimFacts::Obtained { schema, signature, version, reference_values, .. } = rim_mut(facts, which) {
            *[schema, signature, version, reference_values][field] = Check::Fails;
        }
    }

    /// Fail the check `field` (signature, nonce, FWID) of the report, when it
    /// was read.
    fn fail_report_check(facts: &mut GpuTcbFacts, field: usize) {
        if let ReportFacts::Read { signature, nonce, fwid } = &mut facts.report {
            *[signature, nonce, fwid][field] = Check::Fails;
        }
    }

    /// Make `refusal`'s condition hold in `facts`, where it can: a change to
    /// a RIM not obtained or not published, or to a report not read, does
    /// nothing.
    fn apply(refusal: GpuTcbRefusal, facts: &mut GpuTcbFacts) {
        match refusal {
            GpuTcbRefusal::Revoked(c) => change_certificate(facts, c, |c| c.ocsp = OcspStatus::Revoked),
            GpuTcbRefusal::OnHold(c) => change_certificate(facts, c, |c| c.ocsp = OcspStatus::OnHold),
            GpuTcbRefusal::Unverified(u) => match u {
                Unverified::ChainExpired(c) => change_certificate(facts, c, |c| c.chain = ChainState::Expired),
                Unverified::ChainDoesNotVerify(c) => {
                    change_certificate(facts, c, |c| c.chain = ChainState::DoesNotVerify);
                }
                Unverified::ReportNotRead => facts.report = ReportFacts::NotRead,
                Unverified::ReportSignature => fail_report_check(facts, 0),
                Unverified::ReportNonce => fail_report_check(facts, 1),
                Unverified::ReportFwid => fail_report_check(facts, 2),
                Unverified::RimSchema(r) => fail_rim_check(facts, r, 0),
                Unverified::RimSignature(r) => fail_rim_check(facts, r, 1),
                Unverified::RimVersion(r) => fail_rim_check(facts, r, 2),
                Unverified::MeasurementsDiffer => facts.measurements = Measurements::Differ,
            },
            GpuTcbRefusal::Unknown(u) => match u {
                Unknown::OcspAbsent(c) => change_certificate(facts, c, |c| c.ocsp = OcspStatus::Absent),
                Unknown::RimNotObtained(r) => *rim_mut(facts, r) = RimFacts::NotObtained,
                Unknown::RimNotPublished(r) => *rim_mut(facts, r) = RimFacts::NotPublished,
                Unknown::RimNotCached(r) => *rim_mut(facts, r) = RimFacts::NotCached,
                Unknown::RimReferenceValuesAbsent(r) => fail_rim_check(facts, r, 3),
                Unknown::MeasurementsNotCompared => facts.measurements = Measurements::NotCompared,
            },
        }
    }

    /// A GPU good but for `refusal`'s condition.
    fn only(refusal: GpuTcbRefusal) -> GpuTcbFacts {
        let mut facts = all_good();
        apply(refusal, &mut facts);
        facts
    }

    /// The 35 kinds of a GPU's refusal.
    fn every_gpu_refusal() -> Vec<GpuTcbRefusal> {
        every_refusal_for_tests()
            .into_iter()
            .filter_map(|refused| match refused {
                Refused::Gpu { refusal, .. } => Some(refusal),
                Refused::NoGpu | Refused::DeviceRepeated { .. } => None,
            })
            .collect()
    }

    /// Of the 544,644 inputs, only the one where every check is good is
    /// accepted, and its status is `UpToDate`.
    #[test]
    fn only_every_check_good_is_accepted_and_acceptance_carries_up_to_date() {
        let mut accepted = Vec::new();
        let count = for_every_input(|facts| {
            if verdict(facts).is_ok() {
                accepted.push(facts.clone());
            }
        });
        assert_eq!(count, 544_644);
        assert_eq!(accepted, vec![all_good()]);
        assert_eq!(verdict(&all_good()), Ok(Accepted(())));
        assert_eq!(Accepted(()).tcb_status(), TcbStatus::UpToDate);
        assert_eq!(verdict_of_all(&[all_good()]).map(Accepted::tcb_status), Ok(TcbStatus::UpToDate));
        // Each check alone refuses: none of the facts is ignored.
        for refusal in every_gpu_refusal() {
            assert_eq!(verdict(&only(refusal)), Err(refusal));
        }
    }

    /// What a composite result says of an accepted GPU (lot B300-09) is what
    /// the verdict established: over every input, an accepted one has its
    /// device chain valid with OCSP [`Accepted::DEVICE_OCSP`], both RIMs
    /// obtained, their certificates valid with OCSP `Good` and every check
    /// holding, and the measurements equal, which is what
    /// [`Accepted::RIMS_VERIFIED`] states; and the status is `UpToDate`.
    #[test]
    fn an_accepted_gpu_has_good_ocsp_and_verified_rims() {
        let rim_verified = |rim: RimFacts| match rim {
            RimFacts::Obtained { certificate, schema, signature, version, reference_values } => {
                certificate.chain == ChainState::Valid
                    && certificate.ocsp == OcspStatus::Good
                    && [schema, signature, version, reference_values] == [Check::Holds; 4]
            }
            RimFacts::NotObtained | RimFacts::NotPublished | RimFacts::NotCached => false,
        };
        let mut accepted = 0;
        for_every_input(|facts| {
            if let Ok(verdict) = verdict(facts) {
                accepted += 1;
                assert_eq!(facts.device.ocsp, Accepted::DEVICE_OCSP, "{facts:?}");
                assert_eq!(facts.device.chain, ChainState::Valid, "{facts:?}");
                assert_eq!(rim_verified(facts.driver_rim), Accepted::RIMS_VERIFIED, "{facts:?}");
                assert_eq!(rim_verified(facts.vbios_rim), Accepted::RIMS_VERIFIED, "{facts:?}");
                assert_eq!(facts.measurements, Measurements::Equal, "{facts:?}");
                assert_eq!(verdict.tcb_status(), TcbStatus::UpToDate);
            }
        });
        assert!(accepted > 0, "no input was accepted: the assertions above held on nothing");
        let wire: Vec<String> = [OcspStatus::Good, OcspStatus::Revoked, OcspStatus::OnHold, OcspStatus::Absent]
            .iter()
            .map(|s| serde_json::to_string(s).expect("serialises"))
            .collect();
        assert_eq!(wire, ["\"good\"", "\"revoked\"", "\"on_hold\"", "\"absent\""]);
    }

    /// Every refusal is the most severe condition, in the order written:
    /// revoked, then on hold, then unverified, then unknown.
    #[test]
    fn the_refusal_is_the_most_severe_condition_in_the_written_order() {
        let mut refused = 0;
        for_every_input(|facts| {
            assert_eq!(verdict(facts).err(), conditions(facts).first().copied(), "{facts:?}");
            refused += usize::from(verdict(facts).is_err());
        });
        assert_eq!(refused, 544_643);
        // A few by hand, so the second reading is not the only one.
        let mut facts = all_good();
        facts.device.ocsp = OcspStatus::Absent;
        facts.report = ReportFacts::Read { signature: Check::Holds, nonce: Check::Fails, fwid: Check::Fails };
        facts.vbios_rim = rim(
            CertificateFacts { chain: ChainState::Expired, ocsp: OcspStatus::OnHold },
            [Check::Fails, Check::Fails, Check::Holds, Check::Fails],
        );
        facts.driver_rim = rim(CertificateFacts { chain: ChainState::Valid, ocsp: OcspStatus::Revoked }, [Check::Holds; 4]);
        assert_eq!(verdict(&facts), Err(GpuTcbRefusal::Revoked(GpuCertificate::DriverRim)));
        facts.driver_rim = RimFacts::NotObtained;
        assert_eq!(verdict(&facts), Err(GpuTcbRefusal::OnHold(GpuCertificate::VbiosRim)));
        facts.vbios_rim = rim(
            CertificateFacts { chain: ChainState::Expired, ocsp: OcspStatus::Good },
            [Check::Fails, Check::Fails, Check::Holds, Check::Fails],
        );
        assert_eq!(verdict(&facts), Err(GpuTcbRefusal::Unverified(Unverified::ReportNonce)));
        facts.report = REPORT_GOOD;
        assert_eq!(
            verdict(&facts),
            Err(GpuTcbRefusal::Unverified(Unverified::ChainExpired(GpuCertificate::VbiosRim)))
        );
        facts.vbios_rim = rim(GOOD, [Check::Holds, Check::Holds, Check::Fails, Check::Fails]);
        assert_eq!(verdict(&facts), Err(GpuTcbRefusal::Unverified(Unverified::RimVersion(Rim::Vbios))));
        facts.vbios_rim = rim(GOOD, [Check::Holds, Check::Holds, Check::Holds, Check::Fails]);
        assert_eq!(verdict(&facts), Err(GpuTcbRefusal::Unknown(Unknown::OcspAbsent(GpuCertificate::Device))));
        facts.device.ocsp = OcspStatus::Good;
        assert_eq!(verdict(&facts), Err(GpuTcbRefusal::Unknown(Unknown::RimNotObtained(Rim::Driver))));
        facts.driver_rim = RimFacts::NotPublished;
        assert_eq!(verdict(&facts), Err(GpuTcbRefusal::Unknown(Unknown::RimNotPublished(Rim::Driver))));
        facts.driver_rim = RimFacts::NotCached;
        assert_eq!(verdict(&facts), Err(GpuTcbRefusal::Unknown(Unknown::RimNotCached(Rim::Driver))));
        facts.driver_rim = RIM_GOOD;
        assert_eq!(verdict(&facts), Err(GpuTcbRefusal::Unknown(Unknown::RimReferenceValuesAbsent(Rim::Vbios))));
    }

    /// For every pair of the 35 kinds of refusal, in both orders: two GPUs,
    /// one refused for each, are refused for the one of the most severe
    /// class, the first at equal class; one GPU carrying both is refused for
    /// one of the most severe class. Each refusal's class is the pass that
    /// finds it.
    #[test]
    fn the_most_severe_class_decides_for_every_pair_of_refusals() {
        let refusals = every_gpu_refusal();
        assert_eq!(refusals.len(), 35);
        let mut both_held = 0;
        for &a in &refusals {
            let facts_a = only(a);
            assert_eq!(conditions(&facts_a), vec![a], "{a:?} alone");
            assert_eq!(first_of(&facts_a, a.class()), Some(a), "{a:?}: its class is the pass that finds it");
            for &b in &refusals {
                let facts_b = only(b);
                let expected = if rank(a) <= rank(b) {
                    Refused::Gpu { index: 0, refusal: a }
                } else {
                    Refused::Gpu { index: 1, refusal: b }
                };
                assert_eq!(verdict_of_all(&[facts_a.clone(), facts_b.clone()]), Err(expected), "{a:?}, {b:?}");
                let Refused::Gpu { index, refusal } = expected else { unreachable!() };
                assert_eq!(
                    verdict_of_all(&[all_good(), facts_a.clone(), all_good(), facts_b, all_good()]),
                    Err(Refused::Gpu { index: 1 + 2 * index, refusal }),
                    "{a:?}, {b:?} among good GPUs"
                );
                let mut both = facts_a.clone();
                apply(b, &mut both);
                let held = conditions(&both);
                if held.contains(&a) && held.contains(&b) {
                    both_held += 1;
                    let got = verdict(&both).err();
                    assert_eq!(got.map(rank), Some(rank(a).min(rank(b))), "{a:?} and {b:?} on one GPU: {got:?}");
                }
            }
        }
        assert_eq!(both_held, BOTH_HELD, "pairs that one GPU can carry together");
    }

    /// The pairs of kinds one GPU can carry together, 1,073 of 35 * 35: the
    /// 152 others set one field two ways (an OCSP status, a chain, the
    /// measurements, a RIM not obtained, not published or not cached against
    /// another of the three), or change a RIM not obtained, not published or
    /// not cached, or a report not read. 981 of 33 * 33 until B300-22 added
    /// `RimFacts::NotCached`: 44 more ordered pairs, its 9 changes of an
    /// obtained RIM and its 2 other states, in both orders, for each RIM.
    const BOTH_HELD: usize = 1_073;

    /// Each kind of refusal is this sentence, word for word.
    #[test]
    fn every_refusal_is_this_sentence() {
        let expected = [
            "a GPU certificate is revoked by NVIDIA: GPU 0, the device certificate (OCSP revoked); refused before any policy",
            "a GPU certificate is revoked by NVIDIA: GPU 1, the driver RIM's certificate (OCSP revoked); refused before any policy",
            "a GPU certificate is revoked by NVIDIA: GPU 2, the VBIOS RIM's certificate (OCSP revoked); refused before any policy",
            "a GPU certificate is on hold at NVIDIA: GPU 3, the device certificate (OCSP certificateHold); refused before any policy",
            "a GPU certificate is on hold at NVIDIA: GPU 4, the driver RIM's certificate (OCSP certificateHold); refused before any policy",
            "a GPU certificate is on hold at NVIDIA: GPU 5, the VBIOS RIM's certificate (OCSP certificateHold); refused before any policy",
            "the GPU evidence does not verify against NVIDIA's references: GPU 6, the chain of the device certificate has expired; refused before any policy",
            "the GPU evidence does not verify against NVIDIA's references: GPU 7, the chain of the driver RIM's certificate has expired; refused before any policy",
            "the GPU evidence does not verify against NVIDIA's references: GPU 8, the chain of the VBIOS RIM's certificate has expired; refused before any policy",
            "the GPU evidence does not verify against NVIDIA's references: GPU 9, the chain of the device certificate does not verify; refused before any policy",
            "the GPU evidence does not verify against NVIDIA's references: GPU 10, the chain of the driver RIM's certificate does not verify; refused before any policy",
            "the GPU evidence does not verify against NVIDIA's references: GPU 11, the chain of the VBIOS RIM's certificate does not verify; refused before any policy",
            "the GPU evidence does not verify against NVIDIA's references: GPU 12, its attestation report could not be read as its evidence declares it; refused before any policy",
            "the GPU evidence does not verify against NVIDIA's references: GPU 13, the signature of its attestation report does not verify; refused before any policy",
            "the GPU evidence does not verify against NVIDIA's references: GPU 14, its attestation report does not carry this attestation's nonce; refused before any policy",
            "the GPU evidence does not verify against NVIDIA's references: GPU 15, the FWID of its attestation report is not its device certificate's; refused before any policy",
            "the GPU evidence does not verify against NVIDIA's references: GPU 16, the driver RIM does not follow NVIDIA's RIM schema; refused before any policy",
            "the GPU evidence does not verify against NVIDIA's references: GPU 17, the VBIOS RIM does not follow NVIDIA's RIM schema; refused before any policy",
            "the GPU evidence does not verify against NVIDIA's references: GPU 18, the signature of the driver RIM does not verify; refused before any policy",
            "the GPU evidence does not verify against NVIDIA's references: GPU 19, the signature of the VBIOS RIM does not verify; refused before any policy",
            "the GPU evidence does not verify against NVIDIA's references: GPU 20, the driver RIM is not for the version the GPU reports; refused before any policy",
            "the GPU evidence does not verify against NVIDIA's references: GPU 21, the VBIOS RIM is not for the version the GPU reports; refused before any policy",
            "the GPU evidence does not verify against NVIDIA's references: GPU 22, its measurements differ from the RIMs' reference values; refused before any policy",
            "the GPU TCB status is unknown: GPU 23, no OCSP answer for the device certificate, online or cached; refused before any policy, permissive included",
            "the GPU TCB status is unknown: GPU 24, no OCSP answer for the driver RIM's certificate, online or cached; refused before any policy, permissive included",
            "the GPU TCB status is unknown: GPU 25, no OCSP answer for the VBIOS RIM's certificate, online or cached; refused before any policy, permissive included",
            "the GPU TCB status is unknown: GPU 26, the driver RIM could not be obtained, NVIDIA's RIM service gave no answer; refused before any policy, permissive included",
            "the GPU TCB status is unknown: GPU 27, the VBIOS RIM could not be obtained, NVIDIA's RIM service gave no answer; refused before any policy, permissive included",
            "the GPU TCB status is unknown: GPU 28, the driver RIM is not published by NVIDIA for the version the GPU reports; refused before any policy, permissive included",
            "the GPU TCB status is unknown: GPU 29, the VBIOS RIM is not published by NVIDIA for the version the GPU reports; refused before any policy, permissive included",
            "the GPU TCB status is unknown: GPU 30, the driver RIM is not in this service's cache, and air-gap mode fetches nothing; refused before any policy, permissive included",
            "the GPU TCB status is unknown: GPU 31, the VBIOS RIM is not in this service's cache, and air-gap mode fetches nothing; refused before any policy, permissive included",
            "the GPU TCB status is unknown: GPU 32, the driver RIM carries no reference values; refused before any policy, permissive included",
            "the GPU TCB status is unknown: GPU 33, the VBIOS RIM carries no reference values; refused before any policy, permissive included",
            "the GPU TCB status is unknown: GPU 34, its measurements were not compared with the RIMs; refused before any policy, permissive included",
            "the GPU TCB status is unknown: no GPU evidence to appraise; refused before any policy, permissive included",
            "the GPU evidence does not verify against NVIDIA's references: GPU 1 is the device of GPU 0, one GPU presented twice; refused before any policy",
        ];
        let every = every_refusal_for_tests();
        assert_eq!(every.len(), expected.len());
        let mut slots: Vec<usize> = every.iter().map(leaf_for_tests).collect();
        slots.sort_unstable();
        assert_eq!(slots, (0..37).collect::<Vec<_>>(), "a kind of refusal missing, or listed twice");
        for (refused, sentence) in every.iter().zip(expected) {
            assert_eq!(refused.to_string(), sentence);
            let prefix = match *refused {
                Refused::NoGpu => UNKNOWN_PREFIX,
                Refused::DeviceRepeated { .. } => UNVERIFIED_PREFIX,
                Refused::Gpu { refusal, .. } => match refusal {
                    GpuTcbRefusal::Revoked(_) => REVOKED_PREFIX,
                    GpuTcbRefusal::OnHold(_) => ON_HOLD_PREFIX,
                    GpuTcbRefusal::Unverified(_) => UNVERIFIED_PREFIX,
                    GpuTcbRefusal::Unknown(_) => UNKNOWN_PREFIX,
                },
            };
            assert!(sentence.starts_with(&format!("{prefix}: ")), "{sentence}");
            assert!(!sentence.contains("  "), "{sentence}");
        }
    }

    /// The CPU path's `permissive` accepts `Unknown`; a GPU's `Unknown`,
    /// hold and revocation are refused all the same, and the verdict reads
    /// no policy at all.
    #[test]
    fn an_unknown_gpu_is_refused_where_permissive_accepts_a_cpu_unknown() {
        assert!(TcbPolicy::Permissive.accepts(TcbStatus::Unknown), "the CPU path, unchanged");
        assert!(!TcbPolicy::Permissive.accepts(TcbStatus::Revoked));
        for refusal in every_gpu_refusal() {
            let facts = only(refusal);
            assert!(verdict(&facts).is_err(), "{facts:?}");
            assert!(verdict_of_all(std::slice::from_ref(&facts)).is_err(), "{facts:?}");
        }
        for line in production_lines(include_str!("gpu_tcb.rs")) {
            assert!(!line.contains("TcbPolicy") && !line.contains(".accepts("), "the verdict reads a policy: {line}");
        }
    }

    /// The three test-only items of this module, in the order they come:
    /// each starts on the line after its `#[cfg(test)]`.
    const TEST_ITEMS: [&str; 3] = [
        "pub(crate) fn every_refusal_for_tests() -> Vec<Refused> {",
        "pub(crate) const fn leaf_for_tests(refused: &Refused) -> usize {",
        "mod tests {",
    ];

    /// The production code of this module, the lines the policy test above
    /// and the producers' test below read: every line of the file but its
    /// comments and its three test items, each cut from its `#[cfg(test)]`
    /// to its closing brace at column 0, wherever it sits. An item placed between the test helpers
    /// and `mod tests`, or after `mod tests`, is read like any other; a
    /// fourth test-only item, or a `cfg` left in the code, stops the reader,
    /// so that no producer hides behind one. So does a line at column 0
    /// inside a test item: a test item whose closing brace were indented
    /// would otherwise be cut on to the next brace at column 0, the
    /// production item after it with it.
    fn production_lines(source: &str) -> Vec<&str> {
        let mut lines = source.lines();
        let mut cut = Vec::new();
        let mut code = Vec::new();
        while let Some(line) = lines.next() {
            if line == "#[cfg(test)]" {
                let item = lines.next().unwrap_or_default();
                assert!(TEST_ITEMS.contains(&item), "a test-only item this reader does not know: {item}");
                cut.push(item);
                let mut closed = false;
                for rest in lines.by_ref() {
                    if rest == "}" {
                        closed = true;
                        break;
                    }
                    assert!(
                        rest.is_empty() || rest.starts_with(char::is_whitespace),
                        "a line at column 0 inside the test item {item}: {rest}"
                    );
                }
                assert!(closed, "{item} has no closing brace at column 0");
                continue;
            }
            if line.trim_start().starts_with("//") {
                continue;
            }
            assert!(!line.contains("cfg"), "a cfg in the production code: {line}");
            code.push(line);
        }
        assert_eq!(cut, TEST_ITEMS, "the test-only items, each once, in this order");
        code
    }

    /// The reader those two tests rely on: an item after the test helpers
    /// or after `mod tests` is production code, and the test items are not.
    #[test]
    fn the_production_reader_reads_every_item_but_the_test_items() {
        let code = production_lines(include_str!("gpu_tcb.rs"));
        assert!(code.contains(&"pub fn verdict_of_all(gpus: &[GpuTcbFacts]) -> Result<Accepted, Refused> {"));
        for item in TEST_ITEMS {
            assert!(!code.contains(&item), "{item}");
        }
        let after = "#[cfg(test)]\npub(crate) fn every_refusal_for_tests() -> Vec<Refused> {\n    x\n}\n\
                     pub const fn between() {}\n\
                     #[cfg(test)]\npub(crate) const fn leaf_for_tests(refused: &Refused) -> usize {\n}\n\
                     #[cfg(test)]\nmod tests {\n    fn inside() {}\n}\n\
                     pub const fn after() {}\n";
        assert_eq!(production_lines(after), ["pub const fn between() {}", "pub const fn after() {}"]);
    }

    /// A test item whose closing brace is indented does not take the
    /// production item after it out of the code read: the reader stops on
    /// that item's first line, at column 0.
    #[test]
    #[should_panic(expected = "a line at column 0 inside the test item")]
    fn a_test_item_closed_by_an_indented_brace_stops_the_reader() {
        let indented = "#[cfg(test)]\npub(crate) fn every_refusal_for_tests() -> Vec<Refused> {\n    x\n }\n\
                        pub const fn forged() -> Accepted {\n    Accepted(())\n}\n\
                        #[cfg(test)]\npub(crate) const fn leaf_for_tests(refused: &Refused) -> usize {\n}\n\
                        #[cfg(test)]\nmod tests {\n}\n";
        production_lines(indented);
    }

    /// The production lines of this module that name `Accepted`, each
    /// exactly as written: its declaration, its `impl`, the two verdicts'
    /// signatures and their two constructions (read out of the file by a
    /// Python reading of `production_lines`, 2026-10-13).
    const ACCEPTED_LINES: [&str; 6] = [
        "pub struct Accepted(());",
        "impl Accepted {",
        "pub fn verdict(facts: &GpuTcbFacts) -> Result<Accepted, GpuTcbRefusal> {",
        "    SEVERITY.iter().find_map(|&class| first_of(facts, class)).map_or(Ok(Accepted(())), Err)",
        "pub fn verdict_of_all(gpus: &[GpuTcbFacts]) -> Result<Accepted, Refused> {",
        "        None => Ok(Accepted(())),",
    ];

    /// Only `verdict` and `verdict_of_all` produce a success. `Accepted`'s
    /// field is private to this module, so no other module or crate can
    /// construct one (the two `compile_fail` examples on `Accepted` hold
    /// that with the compiler, each against one regression: they check that
    /// the code fails, not its error code); within this module, these lines are the only
    /// constructions: no other function, no `impl` that makes one (`Default`,
    /// `From`, a constructor in `impl Accepted`), no derive of `Default`.
    /// And whatever its form, the tuple constructor used as a function
    /// (`.map(Accepted)`) or a type alias among them, no production line
    /// but the six of `ACCEPTED_LINES` names the token `Accepted`.
    #[test]
    fn only_verdict_and_verdict_of_all_produce_a_success() {
        let code = production_lines(include_str!("gpu_tcb.rs"));
        let naming: Vec<&str> = code.iter().copied().filter(|line| tokens(line).contains(&"Accepted")).collect();
        assert_eq!(naming, ACCEPTED_LINES, "the production lines that name Accepted");
        let declared = code
            .iter()
            .position(|line| *line == "pub struct Accepted(());")
            .expect("Accepted's field is no longer private to this module");
        assert_eq!(code[declared - 1], "#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]", "Accepted's derives");
        let mut producers = Vec::new();
        let mut function = "";
        let mut in_impl = false;
        for (i, line) in code.iter().enumerate() {
            assert!(!line.contains("for Accepted"), "an impl makes an Accepted: {line}");
            if line.starts_with("impl Accepted") {
                in_impl = true;
            } else if in_impl && *line == "}" {
                in_impl = false;
            }
            if let Some(rest) = line.split("fn ").nth(1) {
                function = rest.split(['(', '<']).next().unwrap_or(rest);
                assert!(!in_impl || function == "tcb_status", "impl Accepted gains {function}");
            }
            let constructs = line.contains("Accepted(") || line.contains("Accepted {");
            let constructs_self = in_impl && (line.contains("Self(") || line.contains("Self {"));
            if (constructs && !line.starts_with("impl ") && i != declared) || constructs_self {
                producers.push(function);
            }
        }
        assert_eq!(producers, ["verdict", "verdict_of_all"], "the functions that construct an Accepted");
    }

    /// The status each refusal stands for (AI-VER-07, Q-13).
    #[test]
    fn a_refusal_has_the_tcb_status_ai_ver_07_names() {
        for refused in every_refusal_for_tests() {
            let Refused::Gpu { refusal, .. } = refused else { continue };
            let expected = match refusal {
                GpuTcbRefusal::Revoked(_) => Some(TcbStatus::Revoked),
                GpuTcbRefusal::Unknown(_) => Some(TcbStatus::Unknown),
                GpuTcbRefusal::OnHold(_) | GpuTcbRefusal::Unverified(_) => None,
            };
            assert_eq!(refusal.tcb_status(), expected, "{refused}");
        }
        assert_eq!(GpuTcbRefusal::OnHold(GpuCertificate::Device).tcb_status(), None);
        assert_eq!(GpuTcbRefusal::Revoked(GpuCertificate::VbiosRim).tcb_status(), Some(TcbStatus::Revoked));
        assert_eq!(
            GpuTcbRefusal::Unknown(Unknown::MeasurementsNotCompared).tcb_status(),
            Some(TcbStatus::Unknown)
        );
    }

    /// One GPU refused refuses them all, the most severe refusal decides,
    /// the lowest index breaks a tie, and no GPU at all is refused.
    #[test]
    fn the_most_severe_gpu_decides_the_lowest_index_breaks_a_tie_and_no_gpu_is_unknown() {
        let ok = all_good();
        let unknown = only(GpuTcbRefusal::Unknown(Unknown::MeasurementsNotCompared));
        let revoked_device = only(GpuTcbRefusal::Revoked(GpuCertificate::Device));
        let revoked_driver = only(GpuTcbRefusal::Revoked(GpuCertificate::DriverRim));
        assert_eq!(verdict_of_all(&[]), Err(Refused::NoGpu));
        assert_eq!(verdict_of_all(&vec![ok.clone(); 8]), Ok(Accepted(())));
        // P-1 (audit of 2026-10-28): the set's devices, once every GPU is
        // accepted, the first repeat named by both positions.
        assert_eq!(distinct_devices::<u8>(&[]), Ok(()));
        assert_eq!(distinct_devices(&[1, 2, 3]), Ok(()));
        assert_eq!(distinct_devices(&[1, 2, 1]), Err(Refused::DeviceRepeated { index: 2, first: 0 }));
        assert_eq!(distinct_devices(&[1, 2, 2, 1]), Err(Refused::DeviceRepeated { index: 2, first: 1 }));
        assert_eq!(
            verdict_of_all(&[ok.clone(), unknown.clone()]),
            Err(Refused::Gpu { index: 1, refusal: GpuTcbRefusal::Unknown(Unknown::MeasurementsNotCompared) })
        );
        assert_eq!(
            verdict_of_all(&[unknown, revoked_device.clone(), ok.clone()]),
            Err(Refused::Gpu { index: 1, refusal: GpuTcbRefusal::Revoked(GpuCertificate::Device) })
        );
        assert_eq!(
            verdict_of_all(&[revoked_device, ok, revoked_driver]),
            Err(Refused::Gpu { index: 0, refusal: GpuTcbRefusal::Revoked(GpuCertificate::Device) })
        );
        // The order is declared once, every class in it once.
        assert_eq!(SEVERITY.len(), 4);
        for refusal in every_gpu_refusal() {
            assert_eq!(usize::from(rank(refusal)), refusal.severity(), "{refusal:?}");
        }
    }

    /// Every `.rs` file under `dir`.
    fn rust_files(dir: &Path, into: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                rust_files(&path, into);
            } else if path.extension().is_some_and(|e| e == "rs") {
                into.push(path);
            }
        }
    }

    /// The names of the four prefixes.
    const PREFIX_NAMES: [&str; 4] = ["REVOKED_PREFIX", "ON_HOLD_PREFIX", "UNVERIFIED_PREFIX", "UNKNOWN_PREFIX"];

    /// The tokens of a Rust source: each identifier, and each other
    /// character but whitespace on its own. Comments and strings are read
    /// as code: a word there counts too.
    fn tokens(text: &str) -> Vec<&str> {
        let mut out = Vec::new();
        let mut start = None;
        for (i, c) in text.char_indices() {
            let word = c.is_alphanumeric() || c == '_';
            if word {
                if start.is_none() {
                    start = Some(i);
                }
                continue;
            }
            if let Some(s) = start.take() {
                out.push(&text[s..i]);
            }
            if !c.is_whitespace() {
                out.push(&text[i..i + c.len_utf8()]);
            }
        }
        if let Some(s) = start {
            out.push(&text[s..]);
        }
        out
    }

    /// What in `text` names a prefix, or names this module otherwise:
    /// whatever the layout, a `use` over several lines included.
    fn second_author(text: &str) -> Option<String> {
        let tokens = tokens(text);
        for (i, &token) in tokens.iter().enumerate() {
            if PREFIX_NAMES.contains(&token) {
                return Some(format!("names {token}"));
            }
            if token != "gpu_tcb" {
                continue;
            }
            let rest = &tokens[i + 1..];
            if rest.first() == Some(&"as") {
                return Some("renames gpu_tcb".to_owned());
            }
            if let Some(tree) = rest.strip_prefix(&[":", ":", "{"][..]) {
                let mut depth = 1_usize;
                for (j, &t) in tree.iter().enumerate() {
                    match t {
                        "{" => depth += 1,
                        "}" => depth -= 1,
                        "self" if tree.get(j + 1) == Some(&"as") => return Some("renames gpu_tcb".to_owned()),
                        _ => {}
                    }
                    if depth == 0 {
                        break;
                    }
                }
            }
        }
        None
    }

    /// The reader the walk below relies on: every layout of a second
    /// author is seen, and a plain use of the module is not one.
    #[test]
    fn a_second_author_is_seen_whatever_the_layout() {
        for author in [
            "const P: &str = occam_shared::gpu_tcb::UNKNOWN_PREFIX;",
            "use occam_shared::gpu_tcb::{\n    UNKNOWN_PREFIX as _GPU_UNKNOWN,\n};",
            "use occam_shared::gpu_tcb::{verdict, Refused,\n    REVOKED_PREFIX};",
            "use occam_shared::gpu_tcb::*;\nconst P: &str = ON_HOLD_PREFIX;",
            "use occam_shared::gpu_tcb as gpu;",
            "use occam_shared::gpu_tcb\n    as gpu;",
            "use occam_shared::{gpu_tcb as gpu, types};",
            "use occam_shared::gpu_tcb::{\n    self as gpu,\n};",
            "use occam_shared::gpu_tcb::{verdict, self as gpu};",
            "// see UNVERIFIED_PREFIX",
        ] {
            assert!(second_author(author).is_some(), "not seen: {author}");
        }
        for plain in [
            "use occam_shared::gpu_tcb::{verdict_of_all, GpuTcbFacts, Refused};",
            "use occam_shared::gpu_tcb::{self, verdict};\nlet r = gpu_tcb::verdict_of_all(&gpus);",
            "use occam_shared::gpu_tcb;\nlet s = refused.to_string();",
            "const MY_UNKNOWN_PREFIXES: usize = 0; let gpu_tcb_as = 1;",
        ] {
            assert_eq!(second_author(plain), None, "{plain}");
        }
        // The names read are this module's constants.
        let own = include_str!("gpu_tcb.rs");
        for name in PREFIX_NAMES {
            assert!(own.contains(&format!("pub const {name}: &str = ")), "{name}");
        }
    }

    /// The four prefixes of a GPU's refusal are written by this module
    /// alone: no other Rust source of the workspace holds their words or
    /// names them, `fail_code.rs` included but for its four rules on them
    /// (`FOUR_RULES`, each there exactly once, and nothing else of that
    /// file taken out: api-gw's own sentences live there), so that a route
    /// reading NRAS or the RIMs cannot write a second sentence under one of
    /// their codes.
    /// A name is read as a whole token, whatever the layout: a `use` over
    /// several lines, as rustfmt writes it, is seen; so is the module
    /// renamed (`gpu_tcb as`, `self as`), even before a prefix is named
    /// through the new name. Not seen, by design of a text reader: a
    /// sentence recomposed from pieces (`format!("the GPU TCB status is
    /// {}", ...)`), which no prefix's words appear in whole; and a prefix
    /// read back out of `fail_code::RULES` by its code (`RULES.iter().find(|r|
    /// r.code == FailCode::GpuTcbUnknown)`), which names neither a prefix
    /// nor this module. The four `FailCode` variants are not refused: they
    /// are the vocabulary a route or a test names to classify a record,
    /// which is a reading, not a second sentence. Both forms are second
    /// authors all the same, and review is their only guard.
    #[test]
    fn no_other_source_writes_these_sentences() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let manifest = std::fs::read_to_string(root.join("Cargo.toml")).expect("the workspace manifest");
        let block = manifest.split("members = [").nth(1).and_then(|rest| rest.split(']').next()).expect("members");
        let members: Vec<&str> = block
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with('"'))
            .map(|line| line.trim_end_matches(',').trim_matches('"'))
            .collect();
        assert!(members.contains(&"control-plane/shared") && members.len() >= 10, "{members:?}");
        let mut files = Vec::new();
        for member in &members {
            rust_files(&root.join(member).join("src"), &mut files);
            rust_files(&root.join(member).join("tests"), &mut files);
        }
        let mut read = 0;
        let mut seen_self = false;
        let mut seen_rules = false;
        for file in &files {
            let name = file.to_string_lossy().replace('\\', "/");
            if name.ends_with("control-plane/shared/src/gpu_tcb.rs") {
                seen_self = true;
                continue;
            }
            let Ok(mut text) = std::fs::read_to_string(file) else { continue };
            if name.ends_with("control-plane/shared/src/fail_code.rs") {
                text = without_the_four_rules(&text);
                seen_rules = true;
            }
            read += 1;
            for prefix in [REVOKED_PREFIX, ON_HOLD_PREFIX, UNVERIFIED_PREFIX, UNKNOWN_PREFIX] {
                assert!(!text.contains(prefix), "{name} writes \"{prefix}\"");
            }
            if let Some(what) = second_author(&text) {
                panic!("{name} {what}");
            }
        }
        assert!(seen_self, "the walk did not reach this module");
        assert!(seen_rules, "the walk did not reach fail_code");
        assert!(read > 100, "only {read} sources read");
    }

    /// The four lines of `fail_code::RULES` that name this module's
    /// prefixes, exactly as written there.
    const FOUR_RULES: [&str; 4] = [
        "Rule { prefix: crate::gpu_tcb::UNVERIFIED_PREFIX, code: FailCode::GpuEvidenceUnverified },",
        "Rule { prefix: crate::gpu_tcb::REVOKED_PREFIX, code: FailCode::GpuRevoked },",
        "Rule { prefix: crate::gpu_tcb::ON_HOLD_PREFIX, code: FailCode::GpuCertificateOnHold },",
        "Rule { prefix: crate::gpu_tcb::UNKNOWN_PREFIX, code: FailCode::GpuTcbUnknown },",
    ];

    /// `fail_code.rs` without its four rules on this module's prefixes, and
    /// nothing else taken out: each rule must be there exactly once, so
    /// that the rest of the file, the place api-gw's own sentences live, is
    /// read like any other source.
    fn without_the_four_rules(text: &str) -> String {
        for rule in FOUR_RULES {
            let count = text.lines().filter(|line| line.trim() == rule).count();
            assert_eq!(count, 1, "fail_code.rs holds {count} times: {rule}");
        }
        text.lines().filter(|line| !FOUR_RULES.contains(&line.trim())).collect::<Vec<_>>().join("\n")
    }

    /// The exception made for `fail_code.rs` is its four rules and nothing
    /// more: a second author anywhere else in that file is seen.
    #[test]
    fn fail_code_is_read_but_for_its_four_rules() {
        let real = include_str!("fail_code.rs");
        let rest = without_the_four_rules(real);
        assert_eq!(rest.lines().count() + 4, real.lines().count());
        assert_eq!(second_author(&rest), None);
        for prefix in [REVOKED_PREFIX, ON_HOLD_PREFIX, UNVERIFIED_PREFIX, UNKNOWN_PREFIX] {
            assert!(!rest.contains(prefix), "{prefix}");
        }
        let forged = format!("{real}\nconst GPU_NRAS: &str = \"{UNKNOWN_PREFIX}: NRAS gave no claim\";\n");
        assert!(without_the_four_rules(&forged).contains(UNKNOWN_PREFIX));
        let named = format!("{real}\nconst P: &str = crate::gpu_tcb::REVOKED_PREFIX;\n");
        assert!(second_author(&without_the_four_rules(&named)).is_some());
    }
}
