//! GPU-specific policy evaluation (rewritten by lot B300-07/08).
//!
//! Evaluates the facts established about each GPU of an attestation against
//! a `GpuPolicySpec` (AI-POL-01 to 07, AI-VER-07, AI-VER-10), in this order:
//!
//! 1. no GPU at all: refused under `gpu_required`, else passed, whatever
//!    the minimum count (AI-POL-01: only `gpu_required` asks for evidence);
//! 2. the minimum count (`gpu_min_count`), for a result that carries GPUs;
//! 3. the isolation kind, read from the count: one GPU is `dedicated`, two or
//!    more `multi_gpu` (MIG removed, D3);
//! 4. each GPU, in the order given: its model, the Confidential Computing
//!    mode, `devtools` mode (refused unless `gpu_dev_mode_refused` is false),
//!    its TCB status under the policy's `tcb_policy`, its VBIOS against the
//!    allowed list, its driver against the floor - versions compared
//!    component by component, never as text (AI-POL-04).
//!
//! The first refusal decides, and a refusal about one GPU names it after the
//! sentence's fixed words (`: GPU 3`), which `occam_shared::fail_code` reads
//! by prefix (AI-VER-10, C-06). `gpu_co_attestation_req` and
//! `gpu_spdm_required` are never read: GPU evidence is always bound to the
//! CPU quote and always verified (Q-16, AI-POL-05).
//!
//! SECURITY: the facts are what the verifier established, never what the
//! agent declares (AI-POL-02). Since lot B300-13b (2026-10-20) they come from
//! the policy evaluation request (`PolicyEvaluationRequest::gpus`), which
//! api-gw fills with the verifier's appraisal of each GPU it accepted, both
//! routes alike (`GpuAppraisal::policy_facts`), through [`facts_of`]. Until
//! then no path filled them: a required GPU part refused every composite,
//! eight GPUs verified included, and a constrained one passed every result.
//!
//! Not enforced on a real attestation, and said: the CC mode and `devtools`
//! (`gpu_cc_mode_required`, `gpu_dev_mode_refused`, AI-POL-03, AI-GPU-01,
//! AI-SEC-04). No source this service verifies carries a GPU's mode (C-33):
//! NRAS's claims have none, libnvat writes `dbgstat` as a constant whenever
//! the measurements match, and its `mode` claim is the FEATURE_FLAG, not the
//! CC mode (`occam_shared::gpu_appraisal::GpuPolicyFact`, its sources cited
//! there). A real fact's mode is `None`, which neither rule refuses; only the
//! dry-run's simulated GPUs carry one. Every other rule applies: the count,
//! the isolation kind, the model (read from `hwmodel` by
//! `gpu_appraisal::gpu_model_of_hwmodel`, an unknown chip no model), the TCB
//! status under the policy's `tcb_policy`, the VBIOS list and the driver
//! floor (a version the route did not give is unreadable, so refused under a
//! constraint that needs it).

use occam_shared::gpu_appraisal::{gpu_model_of_hwmodel, GpuPolicyFact};
use occam_shared::policy_rules::{driver_version, vbios_version};
use occam_shared::{GpuIsolationKind, GpuModel, GpuPolicySpec, TcbPolicy, TcbStatus};
use serde::{Deserialize, Serialize};

/// The Confidential Computing mode a GPU's verified evidence reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GpuCcMode {
    /// CC on, production.
    On,
    /// CC on with NVIDIA's developer tools (`devtools`): refused unless the
    /// policy admits it (AI-POL-03, AI-GPU-01).
    DevTools,
    /// CC off.
    Off,
}

/// What the verifier established about one GPU, the evaluator's GPU input.
///
/// Filled since lot B300-13b by [`facts_of`] from the request's GPU facts
/// (the verifier's appraisal, `occam_shared::gpu_tcb` having accepted the set
/// before any policy), and by the dry-run from its simulation. It replaced
/// the `GpuReport` and `SpdmTranscript` the evaluator read until lot
/// B300-07/08, which no path filled either.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpuFact {
    /// The GPU's index the agent declared, the number a refusal names.
    pub index: u8,
    /// The model, `None` when the evidence names none this service maps
    /// (`gpu_appraisal::gpu_model_of_hwmodel`: one chip, `GB110`, read as a
    /// B300 from the chassis of 2026-10-15, no real token yet, C-58).
    pub model: Option<GpuModel>,
    /// The CC mode the evidence reports, `None` when no verified source
    /// carries it: always so for a real attestation (C-33), never `On`
    /// assumed. Only the dry-run's simulation sets one.
    pub cc_mode: Option<GpuCcMode>,
    /// The driver version, as the route wrote it, `None` when it gave none.
    pub driver_version: Option<String>,
    /// The VBIOS version, as the route wrote it, `None` when it gave none.
    pub vbios_version: Option<String>,
    /// The GPU's TCB status, as the verdict gave it.
    pub tcb_status: TcbStatus,
}

/// The evaluator's facts from the request's (lot B300-13b): the one
/// conversion, which `main::verification_result` alone calls. The index,
/// the versions and the status are the verifier's; the model is read from
/// `hwmodel` by `gpu_appraisal::gpu_model_of_hwmodel` (an unknown chip is no
/// model); the CC mode is `None`, since no verified source carries it (C-33).
#[must_use]
pub fn facts_of(facts: &[GpuPolicyFact]) -> Vec<GpuFact> {
    facts
        .iter()
        .map(|f| GpuFact {
            index: f.index,
            model: f.hwmodel.as_deref().and_then(gpu_model_of_hwmodel),
            cc_mode: None,
            driver_version: f.driver_version.clone(),
            vbios_version: f.vbios_version.clone(),
            tcb_status: f.tcb_status,
        })
        .collect()
}

/// Result of GPU policy evaluation.
///
/// Separated from the top-level `PolicyResult` so that GPU checks
/// can be composed into the main evaluation pipeline.
#[derive(Debug, Clone)]
pub struct GpuEvalResult {
    /// Whether the GPU policy check passed.
    pub pass: bool,
    /// Reason for failure (generic, no internal details).
    pub fail_reason: Option<String>,
}

impl GpuEvalResult {
    /// A pass.
    const fn pass() -> Self {
        Self { pass: true, fail_reason: None }
    }

    /// A refusal: `sentence`, its fixed words, then `: <detail>` when there
    /// is one. Every call passes a literal, which `fail_code`'s test reads
    /// by this function's qualified name followed by its parenthesis.
    fn refused(sentence: &'static str, detail: Option<String>) -> Self {
        let reason = detail.map_or_else(|| sentence.to_owned(), |d| format!("{sentence}: {d}"));
        Self { pass: false, fail_reason: Some(reason) }
    }
}

/// The detail of a refusal about one GPU.
fn on_gpu(index: u8) -> String {
    format!("GPU {index}")
}

/// Evaluates the facts about an attestation's GPUs against a GPU policy.
///
/// `tcb_policy` is the policy's own, applied to each GPU's status as it is to
/// the CPU's. See the module documentation for the order of the checks.
#[must_use]
pub fn evaluate_gpu_policy(spec: &GpuPolicySpec, tcb_policy: TcbPolicy, facts: &[GpuFact]) -> GpuEvalResult {
    let Some(kind) = GpuIsolationKind::of_count(facts.len()) else {
        // No GPU at all. Only `gpu_required` asks for evidence (AI-POL-01):
        // a constrained policy passes a result that carries none, whatever
        // its minimum count, which is a constraint on the evidence a result
        // carries. AI-REL-01 puts the count a release needs on the secret,
        // so that an image's policy keeps admitting the CPU-only attestation
        // of its initramfs.
        if spec.required {
            return GpuEvalResult::refused("GPU required by policy but no GPU report provided", None);
        }
        return GpuEvalResult::pass();
    };
    // The fewest GPUs a result that carries some may carry, required or
    // constrained alike (AI-POL-06).
    if facts.len() < usize::from(spec.min_count) {
        return GpuEvalResult::refused(
            "fewer GPUs than the policy's minimum",
            Some(format!("{} of {}", facts.len(), spec.min_count)),
        );
    }
    if !spec.isolation_modes.is_empty() && !spec.isolation_modes.contains(&kind) {
        return GpuEvalResult::refused("GPU isolation mode not in allowed list", Some(kind.to_string()));
    }
    for fact in facts {
        if let Some(refusal) = refusal_of_gpu(spec, tcb_policy, fact) {
            return refusal;
        }
    }
    GpuEvalResult::pass()
}

/// The first constraint one GPU breaks, `None` when it meets them all.
fn refusal_of_gpu(spec: &GpuPolicySpec, tcb_policy: TcbPolicy, fact: &GpuFact) -> Option<GpuEvalResult> {
    let gpu = || Some(on_gpu(fact.index));
    if !spec.allowed_models.is_empty() && fact.model.is_none_or(|m| !spec.allowed_models.contains(&m)) {
        return Some(GpuEvalResult::refused("GPU model not in allowed list", gpu()));
    }
    // A mode no verified source established is neither required nor refused
    // (C-33): only a fact that carries `Off` or `DevTools` is.
    if spec.cc_mode_required && fact.cc_mode == Some(GpuCcMode::Off) {
        return Some(GpuEvalResult::refused("GPU Confidential Computing mode required but not enabled", gpu()));
    }
    if spec.dev_mode_refused && fact.cc_mode == Some(GpuCcMode::DevTools) {
        return Some(GpuEvalResult::refused("GPU in devtools mode, which the policy refuses", gpu()));
    }
    if !tcb_policy.accepts(fact.tcb_status) {
        return Some(GpuEvalResult::refused("GPU TCB status not acceptable per policy", gpu()));
    }
    if !spec.allowed_firmware_versions.is_empty() {
        // Compared as numbers, so `96.00.5e.00.01` is `96.00.5E.00.01`; a
        // VBIOS that cannot be read, or that the route did not give,
        // matches nothing.
        let reported = fact.vbios_version.as_deref().and_then(vbios_version);
        let allowed = reported.as_ref().is_some_and(|v| {
            spec.allowed_firmware_versions
                .iter()
                .any(|a| vbios_version(a).as_ref() == Some(v))
        });
        if !allowed {
            return Some(GpuEvalResult::refused("GPU firmware version not in allowed list", gpu()));
        }
    }
    if let Some(floor) = &spec.min_driver_version {
        let Some(reported) = fact.driver_version.as_deref().and_then(driver_version) else {
            return Some(GpuEvalResult::refused("GPU driver version unreadable", gpu()));
        };
        // A floor that is not numbers is refused at write and at read
        // (`policy_rules`); were one to reach here, nothing would meet it.
        if driver_version(floor).is_none_or(|f| !reported.at_least(&f)) {
            return Some(GpuEvalResult::refused("GPU driver version below minimum required", gpu()));
        }
    }
    None
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn fact(index: u8) -> GpuFact {
        GpuFact {
            index,
            model: Some(GpuModel::B300),
            cc_mode: Some(GpuCcMode::On),
            driver_version: Some("595.58.03".to_owned()),
            vbios_version: Some("97.00.82.00.0F".to_owned()),
            tcb_status: TcbStatus::UpToDate,
        }
    }

    fn eight() -> Vec<GpuFact> {
        (0..8).map(fact).collect()
    }

    fn policy() -> GpuPolicySpec {
        GpuPolicySpec {
            required: true,
            allowed_models: vec![GpuModel::B300],
            cc_mode_required: true,
            min_driver_version: Some("595.58.03".to_owned()),
            allowed_firmware_versions: vec!["97.00.82.00.0F".to_owned()],
            isolation_modes: vec![],
            co_attestation_required: true,
            spdm_required: true,
            min_count: 0,
            dev_mode_refused: true,
        }
    }

    fn reason(r: &GpuEvalResult) -> &str {
        assert!(!r.pass, "expected a refusal");
        r.fail_reason.as_deref().expect("a refusal has a reason")
    }

    #[test]
    fn a_required_gpu_without_facts_is_refused_with_the_sentence_of_before() {
        let r = evaluate_gpu_policy(&policy(), TcbPolicy::Standard, &[]);
        assert_eq!(reason(&r), "GPU required by policy but no GPU report provided");
    }

    #[test]
    fn a_constrained_policy_passes_a_result_without_a_gpu() {
        let spec = GpuPolicySpec { required: false, ..policy() };
        assert!(evaluate_gpu_policy(&spec, TcbPolicy::Standard, &[]).pass);
    }

    #[test]
    fn a_compliant_set_passes() {
        assert!(evaluate_gpu_policy(&policy(), TcbPolicy::Standard, &eight()).pass);
        assert!(evaluate_gpu_policy(&policy(), TcbPolicy::Strict, &[fact(0)]).pass);
    }

    /// AI-POL-06: the minimum is a count, met at it and refused below it,
    /// under a required or a constrained GPU part alike.
    #[test]
    fn fewer_gpus_than_the_minimum_are_refused() {
        let spec = GpuPolicySpec { min_count: 8, ..policy() };
        let seven: Vec<GpuFact> = (0..7).map(fact).collect();
        assert_eq!(
            reason(&evaluate_gpu_policy(&spec, TcbPolicy::Standard, &seven)),
            "fewer GPUs than the policy's minimum: 7 of 8"
        );
        assert!(evaluate_gpu_policy(&spec, TcbPolicy::Standard, &eight()).pass);
        let constrained = GpuPolicySpec { required: false, ..spec };
        assert_eq!(
            reason(&evaluate_gpu_policy(&constrained, TcbPolicy::Standard, &[fact(0)])),
            "fewer GPUs than the policy's minimum: 1 of 8"
        );
        assert!(evaluate_gpu_policy(&constrained, TcbPolicy::Standard, &eight()).pass);
    }

    /// AI-POL-01: only `gpu_required` asks for evidence. A constrained
    /// policy with a minimum passes a result without a GPU (the CPU-only
    /// attestation of an image's initramfs, AI-REL-01), and a required one
    /// refuses it with the sentence of before, not the count's.
    #[test]
    fn a_minimum_count_asks_no_evidence_of_a_constrained_policy() {
        let constrained = GpuPolicySpec { required: false, min_count: 8, ..policy() };
        assert!(evaluate_gpu_policy(&constrained, TcbPolicy::Standard, &[]).pass);
        let required = GpuPolicySpec { required: true, ..constrained };
        assert_eq!(
            reason(&evaluate_gpu_policy(&required, TcbPolicy::Standard, &[])),
            "GPU required by policy but no GPU report provided"
        );
    }

    /// AI-POL-07: the kind is the count's.
    #[test]
    fn the_isolation_kind_is_read_from_the_count() {
        let dedicated = GpuPolicySpec { isolation_modes: vec![GpuIsolationKind::Dedicated], ..policy() };
        assert!(evaluate_gpu_policy(&dedicated, TcbPolicy::Standard, &[fact(0)]).pass);
        assert_eq!(
            reason(&evaluate_gpu_policy(&dedicated, TcbPolicy::Standard, &[fact(0), fact(1)])),
            "GPU isolation mode not in allowed list: multi_gpu"
        );
        let multi = GpuPolicySpec { isolation_modes: vec![GpuIsolationKind::MultiGpu], ..policy() };
        assert!(evaluate_gpu_policy(&multi, TcbPolicy::Standard, &eight()).pass);
        assert!(!evaluate_gpu_policy(&multi, TcbPolicy::Standard, &[fact(0)]).pass);
    }

    /// AI-POL-03: `devtools` is refused by default and admitted on demand.
    #[test]
    fn devtools_mode_is_refused_by_default() {
        let mut set = eight();
        set[5].cc_mode = Some(GpuCcMode::DevTools);
        assert_eq!(
            reason(&evaluate_gpu_policy(&policy(), TcbPolicy::Standard, &set)),
            "GPU in devtools mode, which the policy refuses: GPU 5"
        );
        let admitted = GpuPolicySpec { dev_mode_refused: false, ..policy() };
        assert!(evaluate_gpu_policy(&admitted, TcbPolicy::Standard, &set).pass);
    }

    #[test]
    fn cc_off_is_refused_when_required() {
        let mut off = fact(2);
        off.cc_mode = Some(GpuCcMode::Off);
        assert_eq!(
            reason(&evaluate_gpu_policy(&policy(), TcbPolicy::Standard, &[fact(0), off.clone()])),
            "GPU Confidential Computing mode required but not enabled: GPU 2"
        );
        let not_required = GpuPolicySpec { cc_mode_required: false, ..policy() };
        assert!(evaluate_gpu_policy(&not_required, TcbPolicy::Standard, &[off]).pass);
    }

    /// AI-POL-02: a model outside the list, or no model read, is refused; an
    /// empty list admits any, an unknown one included.
    #[test]
    fn a_model_outside_the_list_or_unread_is_refused() {
        let mut unread = fact(3);
        unread.model = None;
        assert_eq!(
            reason(&evaluate_gpu_policy(&policy(), TcbPolicy::Standard, &[fact(0), fact(1), fact(2), unread.clone()])),
            "GPU model not in allowed list: GPU 3"
        );
        let any = GpuPolicySpec { allowed_models: vec![], ..policy() };
        assert!(evaluate_gpu_policy(&any, TcbPolicy::Standard, &[unread]).pass);
    }

    /// AI-VER-07: each GPU's status under the policy's own `tcb_policy`.
    #[test]
    fn a_gpu_tcb_status_is_held_to_the_tcb_policy() {
        let mut hardening = fact(1);
        hardening.tcb_status = TcbStatus::SwHardeningNeeded;
        assert_eq!(
            reason(&evaluate_gpu_policy(&policy(), TcbPolicy::Strict, &[fact(0), hardening.clone()])),
            "GPU TCB status not acceptable per policy: GPU 1"
        );
        assert!(evaluate_gpu_policy(&policy(), TcbPolicy::Standard, &[fact(0), hardening]).pass);
        let mut unknown = fact(0);
        unknown.tcb_status = TcbStatus::Unknown;
        assert!(!evaluate_gpu_policy(&policy(), TcbPolicy::Standard, &[unknown]).pass);
    }

    /// AI-POL-04: the VBIOS compared as numbers, in any case.
    #[test]
    fn a_firmware_is_matched_as_numbers() {
        let spec = GpuPolicySpec { allowed_firmware_versions: vec!["96.00.5E.00.01".to_owned()], ..policy() };
        let mut lower = fact(0);
        lower.vbios_version = Some("96.00.5e.00.01".to_owned());
        assert!(evaluate_gpu_policy(&spec, TcbPolicy::Standard, &[lower]).pass);
        let mut other = fact(0);
        other.vbios_version = Some("96.00.5e.00.02".to_owned());
        assert_eq!(
            reason(&evaluate_gpu_policy(&spec, TcbPolicy::Standard, &[other])),
            "GPU firmware version not in allowed list: GPU 0"
        );
        let mut unreadable = fact(0);
        unreadable.vbios_version = Some("unknown".to_owned());
        assert!(!evaluate_gpu_policy(&spec, TcbPolicy::Standard, &[unreadable]).pass);
    }

    /// AI-POL-04: the driver floor compared component by component.
    #[test]
    fn a_driver_floor_is_compared_component_by_component() {
        let mut newer = fact(0);
        newer.driver_version = Some("595.100.1".to_owned());
        assert!(evaluate_gpu_policy(&policy(), TcbPolicy::Standard, &[newer]).pass);
        let mut older = fact(4);
        older.driver_version = Some("595.58.02".to_owned());
        assert_eq!(
            reason(&evaluate_gpu_policy(&policy(), TcbPolicy::Standard, &[older])),
            "GPU driver version below minimum required: GPU 4"
        );
        let mut unreadable = fact(6);
        unreadable.driver_version = Some("r595".to_owned());
        assert_eq!(
            reason(&evaluate_gpu_policy(&policy(), TcbPolicy::Standard, &[unreadable])),
            "GPU driver version unreadable: GPU 6"
        );
    }

    /// Q-16: the co-attestation and SPDM columns decide nothing.
    #[test]
    fn co_attestation_and_spdm_do_not_change_the_verdict() {
        let mut off = fact(0);
        off.cc_mode = Some(GpuCcMode::Off);
        for (co, spdm) in [(false, false), (true, false), (false, true), (true, true)] {
            let spec = GpuPolicySpec { co_attestation_required: co, spdm_required: spdm, ..policy() };
            assert!(evaluate_gpu_policy(&spec, TcbPolicy::Standard, &eight()).pass, "{co} {spdm}");
            assert!(!evaluate_gpu_policy(&spec, TcbPolicy::Standard, &[off.clone()]).pass, "{co} {spdm}");
            assert!(evaluate_gpu_policy(&GpuPolicySpec { required: false, ..spec }, TcbPolicy::Standard, &[]).pass);
        }
    }

    /// The request's facts as the verifier gave them (B300-13b).
    fn policy_fact(index: u8, hwmodel: Option<&str>) -> GpuPolicyFact {
        GpuPolicyFact {
            index,
            hwmodel: hwmodel.map(str::to_owned),
            driver_version: Some("595.58.03".to_owned()),
            vbios_version: Some("97.00.82.00.0F".to_owned()),
            tcb_status: TcbStatus::UpToDate,
        }
    }

    /// B300-13b: the one conversion keeps the declared index, reads the model
    /// from `hwmodel` through the shared table only (an unknown chip is no
    /// model, never a B300 guessed), and sets no CC mode (C-33).
    ///
    /// To watch it fail: write `cc_mode: Some(GpuCcMode::On)`, map every
    /// `hwmodel` to `Some(GpuModel::B300)`, or take the index from the
    /// position.
    #[test]
    fn facts_of_maps_the_verifiers_facts() {
        let mut fact = policy_fact(5, Some("GB110"));
        fact.vbios_version = None;
        fact.tcb_status = TcbStatus::SwHardeningNeeded;
        let facts = facts_of(&[fact, policy_fact(2, Some("GB100")), policy_fact(7, None)]);
        assert_eq!(
            facts[0],
            GpuFact {
                index: 5,
                model: Some(GpuModel::B300),
                cc_mode: None,
                driver_version: Some("595.58.03".to_owned()),
                vbios_version: None,
                tcb_status: TcbStatus::SwHardeningNeeded,
            }
        );
        assert_eq!((facts[1].index, facts[1].model), (2, None), "GB100 is no B300");
        assert_eq!((facts[2].index, facts[2].model), (7, None), "no hwmodel, no model");
        assert!(facts.iter().all(|f| f.cc_mode.is_none()), "a CC mode no source gave");
    }

    /// B300-13b, C-33: a GPU whose mode no verified source established is
    /// neither required to be on nor refused as devtools: the two rules are
    /// not enforced on a real attestation, and say so, rather than refuse
    /// every composite or pretend a mode was read.
    ///
    /// To watch it fail: write the CC rule `fact.cc_mode != Some(GpuCcMode::On)`,
    /// or the devtools rule `fact.cc_mode.is_none() || ...`.
    #[test]
    fn an_unestablished_cc_mode_is_neither_required_nor_refused() {
        let mut unknown = fact(0);
        unknown.cc_mode = None;
        assert!(policy().cc_mode_required && policy().dev_mode_refused);
        let r = evaluate_gpu_policy(&policy(), TcbPolicy::Standard, &[unknown.clone()]);
        assert!(r.pass, "{:?}", r.fail_reason);
        // The simulated modes are still judged: the rules are there.
        let mut devtools = unknown.clone();
        devtools.cc_mode = Some(GpuCcMode::DevTools);
        assert!(!evaluate_gpu_policy(&policy(), TcbPolicy::Standard, &[devtools]).pass);
        let mut off = unknown;
        off.cc_mode = Some(GpuCcMode::Off);
        assert!(!evaluate_gpu_policy(&policy(), TcbPolicy::Standard, &[off]).pass);
    }

    /// B300-13b: a driver or VBIOS the route did not give is refused under a
    /// constraint that needs it, with the sentences of an unreadable one, and
    /// passes a policy that constrains neither.
    ///
    /// To watch it fail: let a driver the route did not give pass the floor,
    /// or admit a VBIOS it did not give under a list.
    #[test]
    fn an_unread_driver_or_vbios_is_refused_only_under_a_constraint() {
        let mut no_driver = fact(3);
        no_driver.driver_version = None;
        assert_eq!(
            reason(&evaluate_gpu_policy(&policy(), TcbPolicy::Standard, &[no_driver.clone()])),
            "GPU driver version unreadable: GPU 3"
        );
        let mut no_vbios = fact(4);
        no_vbios.vbios_version = None;
        assert_eq!(
            reason(&evaluate_gpu_policy(&policy(), TcbPolicy::Standard, &[no_vbios.clone()])),
            "GPU firmware version not in allowed list: GPU 4"
        );
        let unconstrained =
            GpuPolicySpec { min_driver_version: None, allowed_firmware_versions: vec![], ..policy() };
        assert!(evaluate_gpu_policy(&unconstrained, TcbPolicy::Standard, &[no_driver, no_vbios]).pass);
    }
}
