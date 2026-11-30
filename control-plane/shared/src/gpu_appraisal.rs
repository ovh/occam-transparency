//! The GPUs of a composite attestation as the verifier accepted them.
//!
//! The `gpu` object of verifier-svc's `/verify` answer, which api-gw reads
//! to build a composite result's `gpu_claims` (lot B300-09, 2026-10-14).
//! One wire type for both ends (CLAUDE.md, "Where two sides have to agree,
//! there is one function"): verifier-svc writes it, api-gw deserialises it,
//! and neither restates its keys. It moved here from verifier-svc's `nras.rs`
//! (B300-13), where `GpuSummary` and `GpuAppraisal` were written for an
//! answer nobody read yet, and gained the verdict's own facts: the TCB
//! status, the device certificate's OCSP status and whether the RIMs
//! verified, read from [`gpu_tcb::Accepted`] by the one producer,
//! [`GpuAppraisal::accepted`], rather than written as constants where the
//! claims are built.
//!
//! [`NRAS_ATTEST_URL`] moved with them, so that the discovery document names
//! the URL route A calls (`caveats.gpu_verification.verifier`).
//!
//! Since B300-22 (2026-10-15) it also holds which route runs: the one
//! reading of the deployment's `OCCAM_GPU_ROUTE` ([`route_from_env`]), which
//! verifier-svc reads to choose the route and api-gw to publish it (the user's
//! decision of 2026-10-15 on the lot's question 1: `nras` unless the
//! operator chooses `local`, measured in the decision plane's environment,
//! no switch when air-gap mode turns on), and the two NVIDIA services route
//! B calls ([`NVIDIA_RIM_SERVICE_URL`], [`NVIDIA_OCSP_URL`]).
//!
//! Since B300-13b (2026-10-20) it also holds what policy-engine judges of
//! each GPU ([`GpuPolicyFact`], projected by the one function
//! [`GpuAppraisal::policy_facts`]), which api-gw carries in the policy
//! evaluation request (`PolicyEvaluationRequest::gpus`), and the one reading
//! of a `hwmodel` as a [`GpuModel`] ([`gpu_model_of_hwmodel`], its table
//! [`HWMODEL_MODELS`]). Until that lot no GPU fact reached a policy: a
//! policy's GPU part judged an empty list.
//!
//! Built and tested in WSL; not built on the server, not deployed.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::gpu_tcb::{self, OcspStatus};
use crate::types::{GpuModel, TcbStatus, TeeType};

/// NRAS's attestation endpoint for GPUs, version 4: what route A calls
/// (verifier-svc's `nras.rs`), and what the discovery document names.
pub const NRAS_ATTEST_URL: &str = "https://nras.attestation.nvidia.com/v4/attest/gpu";

/// NVIDIA's RIM service, which route B asks a RIM of by its identifier
/// (libnvat 2.0.0, attestation-sdk `11b2bfeb`, `src/rim.cpp:484-486`:
/// `{base}/v1/rim/{id}`).
pub const NVIDIA_RIM_SERVICE_URL: &str = "https://rim.attestation.nvidia.com/v1/rim/";

/// NVIDIA's OCSP responder, which route B asks every certificate's status
/// of (`include/nv_attestation/nv_ocsp.h:105`, libnvat's default).
pub const NVIDIA_OCSP_URL: &str = "https://ocsp.ndis.nvidia.com";

/// The deployment's setting of the GPU route (B300-22).
pub const GPU_ROUTE_VAR: &str = "OCCAM_GPU_ROUTE";

/// Which route gave the GPUs' verdict.
///
/// `nras` is route A, NVIDIA's NRAS (B300-13); `local` is route B, the
/// service's own verification (B300-22, `OCCAM_GPU_ROUTE=local`). Lowercase
/// on the wire, in the verifier's answer, a result's
/// `gpu_claims[].verdict_source` and an attestation's audit details.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GpuVerdictSource {
    /// NVIDIA's NRAS (route A).
    Nras,
    /// This service's own verification (route B, B300-22): the RIMs and
    /// OCSP answers it fetches or reads from its cache, the evidence through
    /// `occam-nvidia-evidence`.
    Local,
}

impl GpuVerdictSource {
    /// The wire form: `nras` or `local`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nras => "nras",
            Self::Local => "local",
        }
    }
}

/// The route a value of `OCCAM_GPU_ROUTE` selects.
///
/// Unset or empty, `nras` (the default, the user's decision of 2026-10-15);
/// `nras` or `local`, written so; anything else an error, which stops the
/// service at its start rather than run a route nobody chose.
///
/// # Errors
///
/// The sentence a start refuses with.
pub fn route_from(value: Option<&str>) -> Result<GpuVerdictSource, String> {
    match value {
        None | Some("" | "nras") => Ok(GpuVerdictSource::Nras),
        Some("local") => Ok(GpuVerdictSource::Local),
        Some(_) => Err(format!("{GPU_ROUTE_VAR} must be nras or local (unset: nras)")),
    }
}

/// The route the deployment selects ([`route_from`] of `OCCAM_GPU_ROUTE`):
/// the one reading of the setting, which verifier-svc and api-gw call at
/// their start.
///
/// # Errors
///
/// The sentence a start refuses with, for a value other than `nras` or `local`.
pub fn route_from_env() -> Result<GpuVerdictSource, String> {
    route_from(std::env::var(GPU_ROUTE_VAR).ok().as_deref())
}

impl fmt::Display for GpuVerdictSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a GPU's verdict carried beyond the verdict itself (AI-VER-09):
/// `hwmodel` is NRAS's first word of the chip's name (C-58), which tells a
/// GB100 from a GH100 and no B200 from a B300.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuSummary {
    /// The GPU's position in the evidence sent, NRAS's `GPU-n`.
    pub position: usize,
    /// The index the agent declared for it (NVML's).
    pub index: u8,
    /// NRAS's `hwmodel`.
    pub hwmodel: Option<String>,
    /// NRAS's `x-nvidia-gpu-driver-version`.
    pub driver_version: Option<String>,
    /// NRAS's `x-nvidia-gpu-vbios-version`.
    pub vbios_version: Option<String>,
}

/// The GPUs of a composite attestation, every one accepted: the composite
/// type the attestation was verified as, the route, the verdict's facts and
/// one summary per GPU, in the order sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuAppraisal {
    /// The composite type the attestation was verified as.
    pub composite: TeeType,
    /// The route that verified the GPUs.
    pub source: GpuVerdictSource,
    /// The GPUs' TCB status: `UpToDate`, the only status of an accepted set.
    pub tcb_status: TcbStatus,
    /// The device certificates' OCSP status: `good`, the only one accepted.
    pub ocsp_status: OcspStatus,
    /// Whether every GPU's driver and VBIOS RIMs verified: `true`, the only
    /// value accepted.
    pub rims_verified: bool,
    /// One summary per GPU, in the order sent.
    pub gpus: Vec<GpuSummary>,
}

impl GpuAppraisal {
    /// The answer for a set of GPUs `accepted` holds: the only producer, so
    /// that the three verdict facts are always the verdict's
    /// ([`gpu_tcb::Accepted`]'s status and constants), never a value a
    /// caller chose. An `Accepted` comes only out of `gpu_tcb::verdict` or
    /// `verdict_of_all`.
    #[must_use]
    pub const fn accepted(
        composite: TeeType,
        source: GpuVerdictSource,
        accepted: gpu_tcb::Accepted,
        gpus: Vec<GpuSummary>,
    ) -> Self {
        Self {
            composite,
            source,
            tcb_status: accepted.tcb_status(),
            ocsp_status: gpu_tcb::Accepted::DEVICE_OCSP,
            rims_verified: gpu_tcb::Accepted::RIMS_VERIFIED,
            gpus,
        }
    }
}

/// What policy-engine judges of one GPU of a composite attestation.
///
/// Lot B300-13b: the verifier's appraisal of the GPU, projected by
/// [`GpuAppraisal::policy_facts`], the one producer, and carried by api-gw in
/// `PolicyEvaluationRequest::gpus`.
///
/// No CC or `devtools` mode: no source this service verifies carries one
/// (C-33). NRAS's claims have none, and libnvat, whose claims NRAS's follow,
/// writes `dbgstat` as the constant `"disabled"` whenever the measurements
/// match (`nv-attestation-sdk-cpp/src/gpu/verify.cpp:416-420`, attestation-sdk
/// `11b2bfeb`); its `mode` claim is the FEATURE_FLAG of the opaque data,
/// multi-GPU passthrough, single-GPU passthrough or protected PCIe
/// (`verify.cpp:436-458`), never the CC mode. Its absence here is the
/// assertion: a policy's `gpu_cc_mode_required` and `gpu_dev_mode_refused`
/// are not enforced on a real attestation (policy-engine's `gpu_policy`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GpuPolicyFact {
    /// The index the agent declared for the GPU (NVML's), never its position
    /// in the evidence: the number a refusal names (`: GPU 5`).
    pub index: u8,
    /// The `hwmodel` the route gave, as it gave it (NRAS's first word of the
    /// chip's name, or route B's chip): policy-engine reads it with
    /// [`gpu_model_of_hwmodel`].
    pub hwmodel: Option<String>,
    /// The driver version the route gave, as written.
    pub driver_version: Option<String>,
    /// The VBIOS version the route gave, as written.
    pub vbios_version: Option<String>,
    /// The GPU's TCB status: the set's, the same for every GPU. The verdict
    /// gives one status for the set it accepted ([`gpu_tcb::Accepted`]), and
    /// no route gives one per GPU once the set is accepted.
    pub tcb_status: TcbStatus,
}

impl GpuAppraisal {
    /// What policy-engine judges of each GPU, one fact per GPU in the order
    /// sent: the declared index, the three texts as the route gave them, and
    /// the set's TCB status. The only projection of an appraisal onto a
    /// policy's input (CLAUDE.md, "Where two sides have to agree, there is
    /// one function").
    #[must_use]
    pub fn policy_facts(&self) -> Vec<GpuPolicyFact> {
        self.gpus
            .iter()
            .map(|g| GpuPolicyFact {
                index: g.index,
                hwmodel: g.hwmodel.clone(),
                driver_version: g.driver_version.clone(),
                vbios_version: g.vbios_version.clone(),
                tcb_status: self.tcb_status,
            })
            .collect()
    }
}

/// The chips this service reads as a [`GpuModel`], each written exactly as a
/// route gives a `hwmodel`: the one table, to correct on the first real B300
/// token (B300-17).
///
/// `GB110` is the chip of the HGX B300 chassis read on 2026-10-15
/// (`docs/specs/confidential-inference.html`, *Le châssis du 2026-10-15*;
/// CHANGELOG, that day). No NRAS token and no attestation report of a B300
/// exists in this repository: that NRAS writes `GB110` is a deduction from
/// its rule observed on Hopper (the first word of the chip's name, `GH100` in
/// the capture of 2026-10-12), not an observation. `GB100` (the B200 of
/// NVIDIA's published vectors) is no B300 and is not listed. A chip not
/// listed is no model: a policy that lists models refuses it (AI-POL-02).
pub const HWMODEL_MODELS: &[(&str, GpuModel)] = &[("GB110", GpuModel::B300)];

/// The model a `hwmodel` names: exactly one entry of [`HWMODEL_MODELS`],
/// case and length included, else `None`. Never guessed: no prefix, no case
/// folded, no space trimmed (C-58).
#[must_use]
pub fn gpu_model_of_hwmodel(hwmodel: &str) -> Option<GpuModel> {
    HWMODEL_MODELS
        .iter()
        .find(|(chip, _)| *chip == hwmodel)
        .map(|(_, model)| *model)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one_accepted() -> gpu_tcb::Accepted {
        use gpu_tcb::{CertificateFacts, ChainState, Check, GpuTcbFacts, Measurements, ReportFacts, RimFacts};
        let good = CertificateFacts { chain: ChainState::Valid, ocsp: OcspStatus::Good };
        let rim = RimFacts::Obtained {
            certificate: good,
            schema: Check::Holds,
            signature: Check::Holds,
            version: Check::Holds,
            reference_values: Check::Holds,
        };
        gpu_tcb::verdict(&GpuTcbFacts {
            device: good,
            report: ReportFacts::Read { signature: Check::Holds, nonce: Check::Holds, fwid: Check::Holds },
            driver_rim: rim,
            vbios_rim: rim,
            measurements: Measurements::Equal,
        })
        .expect("every check good is accepted")
    }

    fn summary(position: usize, index: u8) -> GpuSummary {
        GpuSummary {
            position,
            index,
            hwmodel: Some("GB100".to_owned()),
            driver_version: Some("580.95.05".to_owned()),
            vbios_version: None,
        }
    }

    /// The answer verifier-svc writes is the one api-gw reads back, its
    /// source in lowercase and the verdict's facts as the verdict gave them.
    #[test]
    fn the_wire_form_round_trips_and_source_is_lowercase() {
        let appraisal = GpuAppraisal::accepted(
            TeeType::SevSnpWithNvidiaGpu,
            GpuVerdictSource::Nras,
            one_accepted(),
            vec![summary(0, 0), summary(1, 7)],
        );
        let wire = serde_json::to_value(&appraisal).expect("serialises");
        assert_eq!(wire["composite"], "SEV_SNP_WITH_NVIDIA_GPU");
        assert_eq!(wire["source"], "nras");
        assert_eq!(wire["tcb_status"], "UpToDate");
        assert_eq!(wire["ocsp_status"], "good");
        assert_eq!(wire["rims_verified"], true);
        assert_eq!(wire["gpus"][1]["position"], 1);
        assert_eq!(wire["gpus"][1]["index"], 7);
        assert_eq!(wire["gpus"][1]["hwmodel"], "GB100");
        assert_eq!(wire["gpus"][1]["driver_version"], "580.95.05");
        assert!(wire["gpus"][1]["vbios_version"].is_null());
        let back: GpuAppraisal = serde_json::from_value(wire).expect("deserialises");
        assert_eq!(back, appraisal);
        assert_eq!(serde_json::to_string(&GpuVerdictSource::Local).expect("serialises"), "\"local\"");
        assert_eq!(GpuVerdictSource::Nras.to_string(), "nras");
        assert_eq!(GpuVerdictSource::Local.as_str(), "local");
    }

    /// One setting, read one way: unset or empty is route A, the two words
    /// exactly, anything else refused, a case or a space included.
    #[test]
    fn route_from_env_reads_one_setting() {
        assert_eq!(route_from(None), Ok(GpuVerdictSource::Nras));
        assert_eq!(route_from(Some("")), Ok(GpuVerdictSource::Nras));
        assert_eq!(route_from(Some("nras")), Ok(GpuVerdictSource::Nras));
        assert_eq!(route_from(Some("local")), Ok(GpuVerdictSource::Local));
        for wrong in ["Local", "LOCAL", " local", "local ", "NRAS", "route-b", "b", "remote"] {
            assert_eq!(
                route_from(Some(wrong)),
                Err("OCCAM_GPU_ROUTE must be nras or local (unset: nras)".to_owned()),
                "{wrong:?}"
            );
        }
        // The words of the setting are the wire form of the source.
        assert_eq!(route_from(Some(GpuVerdictSource::Local.as_str())), Ok(GpuVerdictSource::Local));
        assert_eq!(route_from(Some(GpuVerdictSource::Nras.as_str())), Ok(GpuVerdictSource::Nras));
    }

    /// B300-13b: one chip, read exactly. `GB110` is a B300; every other
    /// spelling, a neighbour chip, a longer text or nothing is no model.
    ///
    /// To watch it fail: compare with `eq_ignore_ascii_case` or
    /// `starts_with`, add `GB100` to the table, or empty it.
    #[test]
    fn gpu_model_of_hwmodel_reads_one_chip_exactly() {
        assert_eq!(gpu_model_of_hwmodel("GB110"), Some(GpuModel::B300));
        for not_a_b300 in [
            "GB100", "GH100", "GR100", "gb110", "Gb110", " GB110", "GB110 ", "GB1100", "GB11", "GB110 A01 FSP BROM", "",
        ] {
            assert_eq!(gpu_model_of_hwmodel(not_a_b300), None, "{not_a_b300:?}");
        }
        assert_eq!(HWMODEL_MODELS.len(), 1, "one chip is read as a model until a real token says more");
    }

    /// B300-13b: one fact per GPU, in the order sent, by its DECLARED index,
    /// each text as the route gave it, the set's status on every GPU.
    ///
    /// To watch it fail: take the index from the position, swap the driver
    /// and the VBIOS, write `UpToDate` instead of the set's status, or drop
    /// the `hwmodel`.
    #[test]
    fn policy_facts_project_each_gpu_by_its_declared_index() {
        let appraisal: GpuAppraisal = serde_json::from_value(serde_json::json!({
            "composite": "TDX_WITH_NVIDIA_GPU",
            "source": "local",
            "tcb_status": "SwHardeningNeeded",
            "ocsp_status": "good",
            "rims_verified": true,
            "gpus": [
                { "position": 0, "index": 2, "hwmodel": "GB110", "driver_version": "595.58.03", "vbios_version": "97.10.64.00.0A" },
                { "position": 1, "index": 5, "hwmodel": "GB100", "driver_version": "580.95.05", "vbios_version": null },
            ],
        }))
        .expect("the verifier's answer reads");
        assert_eq!(
            appraisal.policy_facts(),
            vec![
                GpuPolicyFact {
                    index: 2,
                    hwmodel: Some("GB110".to_owned()),
                    driver_version: Some("595.58.03".to_owned()),
                    vbios_version: Some("97.10.64.00.0A".to_owned()),
                    tcb_status: TcbStatus::SwHardeningNeeded,
                },
                GpuPolicyFact {
                    index: 5,
                    hwmodel: Some("GB100".to_owned()),
                    driver_version: Some("580.95.05".to_owned()),
                    vbios_version: None,
                    tcb_status: TcbStatus::SwHardeningNeeded,
                },
            ]
        );
    }

    /// B300-13b: the evaluation request of a CPU attestation keeps its bytes:
    /// no `gpus` key when it carries none, and a body written before the
    /// lot, without the key, reads with no GPU.
    ///
    /// To watch it fail: drop `skip_serializing_if` from
    /// `PolicyEvaluationRequest::gpus`.
    #[test]
    fn a_cpu_evaluation_request_keeps_its_bytes() {
        use crate::types::PolicyEvaluationRequest;
        let before = r#"{"tee_type":"SEV_SNP","mrenclave_hex":"aa","mrsigner_hex":"bb","isvsvn":3,"tcb_status":"UpToDate"}"#;
        let read: PolicyEvaluationRequest = serde_json::from_str(before).expect("a body of before reads");
        assert_eq!(read.gpus, None);
        assert_eq!(serde_json::to_string(&read).expect("serialises"), before, "a CPU request's bytes moved");
        let with = PolicyEvaluationRequest { gpus: Some(Vec::new()), ..read };
        assert_eq!(serde_json::to_value(&with).expect("serialises")["gpus"], serde_json::json!([]));
    }

    /// B300-13b: the wire form of a fact, its five keys exactly, and a key it
    /// does not have refused, a `cc_mode` above all: no source fills one
    /// (C-33), so none may be read.
    ///
    /// To watch it fail: drop `deny_unknown_fields`.
    #[test]
    fn the_policy_fact_wire_form() {
        let fact = GpuPolicyFact {
            index: 7,
            hwmodel: Some("GB110".to_owned()),
            driver_version: None,
            vbios_version: Some("97.10.64.00.0A".to_owned()),
            tcb_status: TcbStatus::UpToDate,
        };
        let wire = serde_json::to_value(&fact).expect("serialises");
        let mut keys: Vec<&str> = wire.as_object().expect("an object").keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["driver_version", "hwmodel", "index", "tcb_status", "vbios_version"]);
        assert_eq!(wire["index"], 7);
        assert!(wire["driver_version"].is_null());
        assert_eq!(serde_json::from_value::<GpuPolicyFact>(wire.clone()).expect("reads back"), fact);
        let mut with_mode = wire;
        with_mode["cc_mode"] = serde_json::json!("on");
        assert!(serde_json::from_value::<GpuPolicyFact>(with_mode).is_err(), "a cc_mode was read");
    }
}
