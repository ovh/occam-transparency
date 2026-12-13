//! A stable machine code for every attestation refusal (F-CODES).
//!
//! `attestation_records.fail_reason` is a sentence: the policy engine's
//! refusal, or the verifier's generic message with its error code. A client
//! branching on it branches on prose, which changes when a sentence is
//! reworded. [`FailCode`] is the contract instead: one `snake_case` value per
//! kind of refusal, served next to `fail_reason` by `GET /attestations`,
//! `GET /attestations/{id}` and `GET /enclaves/{id}/history`, filterable with
//! `GET /attestations?fail_code=`, and returned to the agent by
//! `POST /v1/attest` - the code alone, never the sentence.
//!
//! One table, [`RULES`]: a refusal's fixed prefix and its code. [`classify`]
//! reads a recorded reason with it - the first rule whose prefix starts the
//! reason, [`FailCode::Unclassified`] when none does - and [`of_record`] gives
//! a record its code, none for a pass. The listing's filter binds the same
//! table ([`sql_rules`]) and applies it in SQL, first prefix in table order
//! and `unclassified` otherwise (api-gw `rest::attestations`, whose database
//! test holds that SQL to [`classify`]); the database holds no copy of it.
//!
//! Computed when read, never stored: no schema change, every refusal recorded
//! with a reason gets a code, and a rule added later reaches the old rows
//! too. A record written before the verifier sent its code (2026-09-16), or
//! one with no reason at all, is `unclassified`.
//!
//! The writers are where the sentences are: `policy-engine` (its evaluator
//! and the signed-set route), the shared types it formats (`policy_set`,
//! `policy_set_store`, `policy_retirement`, `measured_root`,
//! `tee_type_refusal`, `gpu_tcb`, the TCB verdict of a GPU, `nras_refusal`,
//! the refusals of NRAS's answer, and `gpu_evidence::missing`, the latter
//! three written by verifier-svc's route A and api-gw since B300-13), and
//! api-gw's attestation route, whose own sentences live here ([`NO_POLICY_APPLIES`], [`POLICY_NOT_EVALUATED`],
//! [`verifier_reason`]). The tests read the
//! refusals out of those sources: a literal needs a rule, any other argument
//! a test of the type it comes from, so a refusal added without a code fails
//! a test rather than reaching a client as `unclassified`. Written on the
//! workstation on 2026-10-06, not built.

use serde::{Deserialize, Serialize};

/// Why an attestation was refused, as a stable code.
///
/// The spelling on the wire is serde's `snake_case`, which
/// [`FailCode::as_str`] writes too; the conformance suite of api-gw holds the
/// OpenAPI enum to it. A code is never renamed or reused: a refusal that no
/// existing code describes gets a new one, and a client reads a code it does
/// not know as it reads `unclassified`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailCode {
    /// The verifier rejected the evidence itself (`OCCAM_ERR_001`): its
    /// format, signature, certificate chain or binding to this service's
    /// nonce.
    QuoteRejected,
    /// The verifier's own TCB checks refused the platform (`OCCAM_ERR_008`):
    /// a status it never accepts, or the operator's floor.
    PlatformTcbRejected,
    /// The verifier did not appraise the evidence: it could not complete
    /// (`OCCAM_ERR_012`: collateral, the PCK cache or the KMS unavailable, an
    /// internal fault), or it refused this service's own call
    /// (`OCCAM_ERR_002`). Not a verdict on the evidence.
    VerifierError,
    /// A GPU's evidence or NVIDIA's references for it do not verify: a
    /// certificate chain expired or broken, a report that cannot be read or
    /// whose signature, nonce or FWID does not verify, a RIM's schema,
    /// signature or version, measurements that differ from the RIMs'
    /// (`gpu_tcb`, B300-12). Refused before any policy. Produced by
    /// verifier-svc's route A (NRAS) since B300-13.
    GpuEvidenceUnverified,
    /// NVIDIA's OCSP says a certificate of a GPU or of its RIMs is revoked
    /// (`gpu_tcb`, B300-12, AI-OPS-03). Refused before any policy. Produced
    /// by verifier-svc's route A (NRAS) since B300-13.
    GpuRevoked,
    /// NVIDIA's OCSP says a certificate of a GPU or of its RIMs is on hold
    /// (`certificateHold`): a rule of its own (Q-13), refused before any
    /// policy. Produced by verifier-svc's route A (NRAS) since B300-13.
    GpuCertificateOnHold,
    /// A GPU's TCB status could not be established: an OCSP answer not
    /// obtained, online or cached, a RIM not obtained (no answer, transient)
    /// or not published by NVIDIA for the version the GPU reports
    /// (definitive), a RIM without reference values, measurements not
    /// compared, or no GPU evidence (`gpu_tcb`, B300-12); the sentence says
    /// which.
    /// Refused before any policy, `permissive` included (Q-14). Produced by
    /// verifier-svc's route A (NRAS) since B300-13.
    GpuTcbUnknown,
    /// NRAS's answer for the GPU evidence does not verify (`nras_refusal`,
    /// B300-13): its form, a token's algorithm, key, signature, issuer,
    /// validity window, nonce or claims version, the digests of the GPU
    /// tokens, a claim absent or left null with nothing to explain it, or
    /// an overall result every GPU's claims contradict. No fact about a GPU
    /// is read from such an answer. Refused before any policy.
    NrasAnswerUnverified,
    /// An attestation of a composite type (`SEV_SNP_WITH_NVIDIA_GPU`,
    /// `TDX_WITH_NVIDIA_GPU`) sent no GPU evidence (`gpu_evidence::missing`,
    /// B300-13, the user's decision of 2026-10-14), recorded by api-gw
    /// before the verifier was asked. Written by nothing since B300-10 (the
    /// user's decision of the same day, AI-EVD-06), when such an attestation
    /// became a CPU-only result; kept for the records of B300-13.
    GpuEvidenceMissing,
    /// A tenant that signs no policy set, and an enclave bound to no policy.
    NoPolicyApplies,
    /// The policy engine gave no verdict api-gw could use.
    PolicyNotEvaluated,
    /// The deciding policy is retired, or only retired policies list the
    /// measurement.
    PolicyRetired,
    /// The tenant has a policy key and no signed set at the epoch in force.
    PolicySetNotSigned,
    /// The signed set's signature does not verify over the stored policies.
    PolicySetSignatureInvalid,
    /// A signed set older than one already accepted for the tenant.
    PolicySetRollback,
    /// The tenant's policies could not be read or opened.
    PolicySetUnreadable,
    /// The stored set cannot be used as signed: its key, its names or its
    /// encoding.
    PolicySetUnusable,
    /// No policy the tenant signed lists the measurement.
    NoSignedPolicyListsMeasurement,
    /// Several signed policies list the measurement.
    SignedPoliciesAmbiguous,
    /// The signed policy changed while it was being evaluated.
    SignedPolicyChanged,
    /// The policy's `tee_types` does not list the evidence's TEE.
    TeeTypeNotAllowed,
    /// This service refuses the enclave's TEE type whatever the policy says
    /// (B300-03b, 2026-10-13): a composite type until GPU evidence is
    /// verified, and `AMD_MI300X` (`tee_type_refusal`). Recorded by api-gw
    /// before the verifier is asked.
    TeeTypeRefused,
    /// The policy lists no measurement and no signer, and refuses everything.
    PolicyIdentifiesNothing,
    /// The measurement is not in the deciding policy's whitelist.
    MeasurementNotWhitelisted,
    /// The signer is not in the deciding policy's whitelist.
    SignerNotWhitelisted,
    /// The policy's stored minimum ISV SVN is negative.
    PolicyMinSvnInvalid,
    /// The ISV SVN is below the policy's minimum.
    SvnBelowMinimum,
    /// The TCB status is outside the policy's `tcb_policy`.
    TcbStatusNotAccepted,
    /// The policy's TCB posture requirement is not met (TCB-POSTURE P8,
    /// `tcb_posture_requirement::refusal`): under `current` a posture
    /// `behind`, `unknown` or absent; under named advisories one of them not
    /// listed `met`. The code says `behind` for all of them, the spec's name;
    /// the sentence says which.
    TcbPostureBehind,
    /// A GPU constraint of the policy is not met: a GPU required and none
    /// attested, a model, the Confidential Computing mode, a firmware, the
    /// driver floor or the isolation kind. The sentence names the GPU by its
    /// index after its fixed words (`: GPU 3`).
    GpuRequirementNotMet,
    /// Fewer GPUs attested than the policy's `gpu_min_count` (AI-POL-06,
    /// lot B300-07/08, the user's decision of 2026-10-14). Produced by no
    /// path yet: nothing fills the evaluator's GPU facts (B300-13 verifies
    /// the GPUs through NRAS and hands the evaluator none).
    GpuCountBelowMinimum,
    /// A GPU in NVIDIA's `devtools` mode under a policy that refuses it,
    /// `gpu_dev_mode_refused` (AI-POL-03, lot B300-07/08). Produced by no path
    /// yet, like [`Self::GpuCountBelowMinimum`].
    GpuDevtoolsModeRefused,
    /// A GPU's TCB status is outside the policy's `tcb_policy` (AI-VER-07,
    /// lot B300-07/08): the GPU's own, never the CPU's `tcb_status_not_accepted`.
    /// Produced by no path yet, like [`Self::GpuCountBelowMinimum`].
    GpuTcbStatusNotAccepted,
    /// The driver version a GPU reports cannot be read as numbers, so the
    /// policy's `gpu_min_driver_version` cannot be compared (AI-POL-04, lot
    /// B300-07/08). Produced by no path yet, like
    /// [`Self::GpuCountBelowMinimum`].
    GpuDriverVersionUnreadable,
    /// The policy requires a measured root and the measurement was registered
    /// without one.
    MeasuredRootNotEstablished,
    /// The policy requires a measured root and the registered one could not
    /// be read or did not verify.
    MeasuredRootUnverified,
    /// A refusal no rule names: a record with no reason, one written before
    /// the verifier sent its code, or a sentence this build does not know.
    Unclassified,
}

impl FailCode {
    /// Every code, in declaration order.
    pub const ALL: [Self; 37] = [
        Self::QuoteRejected,
        Self::PlatformTcbRejected,
        Self::VerifierError,
        Self::GpuEvidenceUnverified,
        Self::GpuRevoked,
        Self::GpuCertificateOnHold,
        Self::GpuTcbUnknown,
        Self::NrasAnswerUnverified,
        Self::GpuEvidenceMissing,
        Self::NoPolicyApplies,
        Self::PolicyNotEvaluated,
        Self::PolicyRetired,
        Self::PolicySetNotSigned,
        Self::PolicySetSignatureInvalid,
        Self::PolicySetRollback,
        Self::PolicySetUnreadable,
        Self::PolicySetUnusable,
        Self::NoSignedPolicyListsMeasurement,
        Self::SignedPoliciesAmbiguous,
        Self::SignedPolicyChanged,
        Self::TeeTypeNotAllowed,
        Self::TeeTypeRefused,
        Self::PolicyIdentifiesNothing,
        Self::MeasurementNotWhitelisted,
        Self::SignerNotWhitelisted,
        Self::PolicyMinSvnInvalid,
        Self::SvnBelowMinimum,
        Self::TcbStatusNotAccepted,
        Self::TcbPostureBehind,
        Self::GpuRequirementNotMet,
        Self::GpuCountBelowMinimum,
        Self::GpuDevtoolsModeRefused,
        Self::GpuTcbStatusNotAccepted,
        Self::GpuDriverVersionUnreadable,
        Self::MeasuredRootNotEstablished,
        Self::MeasuredRootUnverified,
        Self::Unclassified,
    ];

    /// The code as it is written on the wire, serde's spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QuoteRejected => "quote_rejected",
            Self::PlatformTcbRejected => "platform_tcb_rejected",
            Self::VerifierError => "verifier_error",
            Self::GpuEvidenceUnverified => "gpu_evidence_unverified",
            Self::GpuRevoked => "gpu_revoked",
            Self::GpuCertificateOnHold => "gpu_certificate_on_hold",
            Self::GpuTcbUnknown => "gpu_tcb_unknown",
            Self::NrasAnswerUnverified => "nras_answer_unverified",
            Self::GpuEvidenceMissing => "gpu_evidence_missing",
            Self::NoPolicyApplies => "no_policy_applies",
            Self::PolicyNotEvaluated => "policy_not_evaluated",
            Self::PolicyRetired => "policy_retired",
            Self::PolicySetNotSigned => "policy_set_not_signed",
            Self::PolicySetSignatureInvalid => "policy_set_signature_invalid",
            Self::PolicySetRollback => "policy_set_rollback",
            Self::PolicySetUnreadable => "policy_set_unreadable",
            Self::PolicySetUnusable => "policy_set_unusable",
            Self::NoSignedPolicyListsMeasurement => "no_signed_policy_lists_measurement",
            Self::SignedPoliciesAmbiguous => "signed_policies_ambiguous",
            Self::SignedPolicyChanged => "signed_policy_changed",
            Self::TeeTypeNotAllowed => "tee_type_not_allowed",
            Self::TeeTypeRefused => "tee_type_refused",
            Self::PolicyIdentifiesNothing => "policy_identifies_nothing",
            Self::MeasurementNotWhitelisted => "measurement_not_whitelisted",
            Self::SignerNotWhitelisted => "signer_not_whitelisted",
            Self::PolicyMinSvnInvalid => "policy_min_svn_invalid",
            Self::SvnBelowMinimum => "svn_below_minimum",
            Self::TcbStatusNotAccepted => "tcb_status_not_accepted",
            Self::TcbPostureBehind => "tcb_posture_behind",
            Self::GpuRequirementNotMet => "gpu_requirement_not_met",
            Self::GpuCountBelowMinimum => "gpu_count_below_minimum",
            Self::GpuDevtoolsModeRefused => "gpu_devtools_mode_refused",
            Self::GpuTcbStatusNotAccepted => "gpu_tcb_status_not_accepted",
            Self::GpuDriverVersionUnreadable => "gpu_driver_version_unreadable",
            Self::MeasuredRootNotEstablished => "measured_root_not_established",
            Self::MeasuredRootUnverified => "measured_root_unverified",
            Self::Unclassified => "unclassified",
        }
    }

    /// The code `text` spells exactly, or `None`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|code| code.as_str() == text)
    }

    /// Whether this is the code of a GPU verdict verifier-svc reached
    /// (B300-13): a refusal of `gpu_tcb` (its four codes) or of NRAS's
    /// answer (`nras_answer_unverified`). The one list verifier-svc reads to
    /// pass a refusal's sentence to api-gw (`gpu_refusal`) and api-gw reads
    /// to record it: any other sentence of the verifier stays in its log.
    #[must_use]
    pub const fn is_gpu_verdict(self) -> bool {
        matches!(
            self,
            Self::GpuEvidenceUnverified
                | Self::GpuRevoked
                | Self::GpuCertificateOnHold
                | Self::GpuTcbUnknown
                | Self::NrasAnswerUnverified
        )
    }
}

impl std::fmt::Display for FailCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One rule of [`RULES`]: a reason that starts with `prefix` has `code`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rule {
    /// The fixed start of the sentence its writer records.
    pub prefix: &'static str,
    /// The code of every reason that starts with it.
    pub code: FailCode,
}

/// The message verifier-svc gives every failed verification, before api-gw
/// appends the error code (`answer_failed` in verifier-svc).
pub const VERIFIER_REFUSAL: &str = "Verification failed";

/// Why api-gw refuses an attestation no policy decides: the tenant signs no
/// policy set and the enclave is bound to no policy (2026-09-28).
pub const NO_POLICY_APPLIES: &str =
    "no policy applies to this enclave: attach one, or sign a policy set";

/// Why api-gw refuses an attestation the policy engine gave no usable
/// verdict on.
///
/// That is an answer other than a verdict or a 503, or a verifier answer
/// with no measurement to evaluate. Recorded since 2026-10-06; such a record
/// had no reason before.
pub const POLICY_NOT_EVALUATED: &str =
    "the policy could not be evaluated: the policy engine gave no usable verdict";

/// Every refusal a writer records, by its fixed prefix.
///
/// No prefix starts another rule's prefix of a different code (a test holds
/// this), so the order decides nothing; the SQL filter keeps it anyway.
pub const RULES: &[Rule] = &[
    // verifier-svc, through `verifier_reason`: its message and its code, or
    // the code alone. `OCCAM_ERR_009` is constructed by no verifier path.
    Rule { prefix: "Verification failed (OCCAM_ERR_001)", code: FailCode::QuoteRejected },
    Rule { prefix: "OCCAM_ERR_001", code: FailCode::QuoteRejected },
    Rule { prefix: "Verification failed (OCCAM_ERR_008)", code: FailCode::PlatformTcbRejected },
    Rule { prefix: "OCCAM_ERR_008", code: FailCode::PlatformTcbRejected },
    Rule { prefix: "Verification failed (OCCAM_ERR_012)", code: FailCode::VerifierError },
    Rule { prefix: "OCCAM_ERR_012", code: FailCode::VerifierError },
    // verifier-svc refusing this service's own call (`internal_auth`, 401):
    // its body is the shared `ErrorResponse`, `error_code` with no `error`,
    // so the code is recorded alone. A deployment fault, not a verdict.
    Rule { prefix: "OCCAM_ERR_002", code: FailCode::VerifierError },
    // `gpu_tcb::verdict_of_all` (B300-12, 2026-10-13): the TCB verdict of a
    // GPU, refused before any policy. verifier-svc's route A (NRAS) calls it
    // since B300-13 and api-gw records the sentence it answers.
    Rule { prefix: crate::gpu_tcb::UNVERIFIED_PREFIX, code: FailCode::GpuEvidenceUnverified },
    Rule { prefix: crate::gpu_tcb::REVOKED_PREFIX, code: FailCode::GpuRevoked },
    Rule { prefix: crate::gpu_tcb::ON_HOLD_PREFIX, code: FailCode::GpuCertificateOnHold },
    Rule { prefix: crate::gpu_tcb::UNKNOWN_PREFIX, code: FailCode::GpuTcbUnknown },
    // `nras_refusal::NrasRefusal` (B300-13, 2026-10-14): NRAS's answer
    // itself does not verify, so it carries no GPU fact.
    Rule { prefix: crate::nras_refusal::PREFIX, code: FailCode::NrasAnswerUnverified },
    // `gpu_evidence::missing` (B300-13): a composite attestation sent no GPU
    // evidence, recorded by api-gw before the verifier was asked; written by
    // nothing since B300-10, kept for the records of B300-13.
    Rule { prefix: crate::gpu_evidence::MISSING_PREFIX, code: FailCode::GpuEvidenceMissing },
    // api-gw's own sentences.
    Rule { prefix: NO_POLICY_APPLIES, code: FailCode::NoPolicyApplies },
    Rule { prefix: POLICY_NOT_EVALUATED, code: FailCode::PolicyNotEvaluated },
    // `tee_type_refusal::refusal` (B300-03b, 2026-10-13), which api-gw
    // records before the verifier is asked: a rule for the composites and
    // one of its own for AMD_MI300X (AI-VER-15), the same code. Nothing
    // writes the composites' sentence since B300-13, which admits them with
    // GPU evidence NRAS verified; its rule stays so that a record written
    // under B300-03b keeps its code.
    Rule { prefix: crate::tee_type_refusal::COMPOSITE_PREFIX, code: FailCode::TeeTypeRefused },
    Rule { prefix: crate::tee_type_refusal::MI300X_PREFIX, code: FailCode::TeeTypeRefused },
    // `policy_retirement::refusal`, and `policy_set::SelectError::Retired`,
    // which starts with the same words.
    Rule { prefix: crate::policy_retirement::REFUSAL_PREFIX, code: FailCode::PolicyRetired },
    // The signed set: `policy_set_store::LoadError`, `policy_set::PolicySetError`
    // and `SelectError` as they display, and policy-engine's `signed_evaluate`.
    Rule {
        prefix: "the tenant has a policy key and no signed policy set",
        code: FailCode::PolicySetNotSigned,
    },
    Rule {
        prefix: "the policy-set signature does not verify over the policies as stored",
        code: FailCode::PolicySetSignatureInvalid,
    },
    Rule {
        prefix: "the policy-set signature is neither raw r||s nor DER",
        code: FailCode::PolicySetSignatureInvalid,
    },
    Rule { prefix: "policy-set epoch ", code: FailCode::PolicySetRollback },
    Rule { prefix: "could not read the tenant's policies", code: FailCode::PolicySetUnreadable },
    Rule {
        prefix: "the tenant's key is not an uncompressed SEC1 P-256 point",
        code: FailCode::PolicySetUnusable,
    },
    Rule { prefix: "two policies are named ", code: FailCode::PolicySetUnusable },
    Rule { prefix: "a policy field is too long to encode", code: FailCode::PolicySetUnusable },
    Rule { prefix: "the selected policy has no stored id", code: FailCode::PolicySetUnusable },
    Rule {
        prefix: "no policy the tenant signed lists this measurement",
        code: FailCode::NoSignedPolicyListsMeasurement,
    },
    Rule {
        prefix: "several signed policies list this measurement",
        code: FailCode::SignedPoliciesAmbiguous,
    },
    Rule {
        prefix: "the signed policy changed while it was being evaluated",
        code: FailCode::SignedPolicyChanged,
    },
    // policy-engine's evaluator: `PgPolicyStore::evaluate`, and the in-memory
    // `PolicyStore::evaluate` where its sentence differs.
    Rule { prefix: "TEE type not allowed by policy", code: FailCode::TeeTypeNotAllowed },
    Rule {
        prefix: "policy identifies no permitted measurement or signer",
        code: FailCode::PolicyIdentifiesNothing,
    },
    Rule {
        prefix: "Policy has neither MRENCLAVE nor MRSIGNER whitelist",
        code: FailCode::PolicyIdentifiesNothing,
    },
    Rule { prefix: "MRENCLAVE not in whitelist", code: FailCode::MeasurementNotWhitelisted },
    // S-TDXMROWNER: a TDX result under a policy listing no measurement
    // (`policy_rules::tdx_signer_alone_refusal`): its measurement is in no
    // whitelist, so the existing code, and no new one in the API.
    Rule { prefix: "TD measurement required:", code: FailCode::MeasurementNotWhitelisted },
    Rule { prefix: "MRSIGNER not in whitelist", code: FailCode::SignerNotWhitelisted },
    Rule { prefix: "Policy has a negative minimum ISV SVN", code: FailCode::PolicyMinSvnInvalid },
    Rule { prefix: "ISV SVN below minimum required", code: FailCode::SvnBelowMinimum },
    Rule { prefix: "TCB status not acceptable per policy", code: FailCode::TcbStatusNotAccepted },
    // `tcb_posture_requirement::refusal` (TCB-POSTURE P8): the policy's
    // posture requirement, judged by policy-engine after the TCB status.
    Rule { prefix: crate::tcb_posture_requirement::REFUSAL_PREFIX, code: FailCode::TcbPostureBehind },
    // policy-engine's `gpu_policy::evaluate_gpu_policy`. Since lot
    // B300-07/08 a sentence about one GPU carries its index after the fixed
    // words (`: GPU 3`), and four constraints have codes of their own (the
    // user's decision of 2026-10-14, "Codes GPU fins"); the sentences older
    // than that lot keep `gpu_requirement_not_met`, so that no stored record
    // changes code. The SPDM and co-attestation rules stay for the records
    // written before: the evaluator no longer writes them (Q-16).
    Rule {
        prefix: "GPU required by policy but no GPU report provided",
        code: FailCode::GpuRequirementNotMet,
    },
    Rule { prefix: "GPU model not in allowed list", code: FailCode::GpuRequirementNotMet },
    Rule {
        prefix: "GPU Confidential Computing mode required but not enabled",
        code: FailCode::GpuRequirementNotMet,
    },
    Rule {
        prefix: "GPU firmware version not in allowed list",
        code: FailCode::GpuRequirementNotMet,
    },
    Rule {
        prefix: "GPU driver version below minimum required",
        code: FailCode::GpuRequirementNotMet,
    },
    Rule { prefix: "GPU isolation mode not in allowed list", code: FailCode::GpuRequirementNotMet },
    Rule {
        prefix: "SPDM transcript required but not provided for GPU",
        code: FailCode::GpuRequirementNotMet,
    },
    Rule {
        prefix: "Co-attestation required but no SPDM transcripts provided",
        code: FailCode::GpuRequirementNotMet,
    },
    Rule { prefix: "fewer GPUs than the policy's minimum", code: FailCode::GpuCountBelowMinimum },
    Rule {
        prefix: "GPU in devtools mode, which the policy refuses",
        code: FailCode::GpuDevtoolsModeRefused,
    },
    Rule {
        prefix: "GPU TCB status not acceptable per policy",
        code: FailCode::GpuTcbStatusNotAccepted,
    },
    Rule { prefix: "GPU driver version unreadable", code: FailCode::GpuDriverVersionUnreadable },
    // `measured_root::refusal`: no root hash registered, or one that could
    // not be read or verified.
    Rule {
        prefix: crate::measured_root::NOT_ESTABLISHED,
        code: FailCode::MeasuredRootNotEstablished,
    },
    Rule {
        prefix: crate::measured_root::NOT_VERIFIED,
        code: FailCode::MeasuredRootUnverified,
    },
];

/// The code of a recorded refusal reason: the first rule whose prefix starts
/// it, [`FailCode::Unclassified`] when none does.
#[must_use]
pub fn classify(reason: &str) -> FailCode {
    RULES
        .iter()
        .find(|r| reason.starts_with(r.prefix))
        .map_or(FailCode::Unclassified, |r| r.code)
}

/// The code of an attestation record: none for a pass, whatever its reason
/// says; the code of its reason for a refusal, `unclassified` without one.
#[must_use]
pub fn of_record(passed: bool, reason: Option<&str>) -> Option<FailCode> {
    (!passed).then(|| reason.map_or(FailCode::Unclassified, classify))
}

/// The reason api-gw records when the verifier refused: its message and its
/// machine code, `Verification failed (OCCAM_ERR_001)`.
///
/// Whichever of the two it sent when it sent one, `None` when it sent
/// neither. The verifier's message is generic on purpose; its code is what
/// tells a floor set too high from an invalid signature (2026-09-16).
#[must_use]
pub fn verifier_reason(error_code: Option<&str>, message: Option<&str>) -> Option<String> {
    match (error_code, message) {
        (Some(code), Some(text)) => Some(format!("{text} ({code})")),
        (Some(one), None) | (None, Some(one)) => Some(one.to_owned()),
        (None, None) => None,
    }
}

/// [`RULES`] as the two arrays a SQL filter binds - the prefixes and their
/// codes, in table order - so the database applies this table, not a copy.
#[must_use]
pub fn sql_rules() -> (Vec<String>, Vec<String>) {
    RULES
        .iter()
        .map(|r| (r.prefix.to_owned(), r.code.as_str().to_owned()))
        .unzip()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy_set::{PolicySetError, SelectError};
    use crate::policy_set_store::LoadError;
    use crate::AttestationError;

    /// What serde writes for `code`.
    fn wire(code: FailCode) -> String {
        serde_json::to_value(code)
            .expect("a code serialises")
            .as_str()
            .expect("a code is a string")
            .to_owned()
    }

    /// Every code is spelled once, the same way by `as_str`, `Display` and
    /// serde, and read back by `parse` and serde alike; nothing else parses.
    #[test]
    fn a_code_is_spelled_as_serde_writes_it() {
        for code in FailCode::ALL {
            // Exhaustive, so a new variant stops this test compiling until it
            // is spelled - and listed in `ALL`, which the OpenAPI enum is held
            // to by api-gw's conformance suite.
            match code {
                FailCode::QuoteRejected
                | FailCode::PlatformTcbRejected
                | FailCode::VerifierError
                | FailCode::GpuEvidenceUnverified
                | FailCode::GpuRevoked
                | FailCode::GpuCertificateOnHold
                | FailCode::GpuTcbUnknown
                | FailCode::NrasAnswerUnverified
                | FailCode::GpuEvidenceMissing
                | FailCode::NoPolicyApplies
                | FailCode::PolicyNotEvaluated
                | FailCode::PolicyRetired
                | FailCode::PolicySetNotSigned
                | FailCode::PolicySetSignatureInvalid
                | FailCode::PolicySetRollback
                | FailCode::PolicySetUnreadable
                | FailCode::PolicySetUnusable
                | FailCode::NoSignedPolicyListsMeasurement
                | FailCode::SignedPoliciesAmbiguous
                | FailCode::SignedPolicyChanged
                | FailCode::TeeTypeNotAllowed
                | FailCode::TeeTypeRefused
                | FailCode::PolicyIdentifiesNothing
                | FailCode::MeasurementNotWhitelisted
                | FailCode::SignerNotWhitelisted
                | FailCode::PolicyMinSvnInvalid
                | FailCode::SvnBelowMinimum
                | FailCode::TcbStatusNotAccepted
                | FailCode::TcbPostureBehind
                | FailCode::GpuRequirementNotMet
                | FailCode::GpuCountBelowMinimum
                | FailCode::GpuDevtoolsModeRefused
                | FailCode::GpuTcbStatusNotAccepted
                | FailCode::GpuDriverVersionUnreadable
                | FailCode::MeasuredRootNotEstablished
                | FailCode::MeasuredRootUnverified
                | FailCode::Unclassified => {}
            }
            assert_eq!(code.as_str(), wire(code));
            assert_eq!(code.to_string(), wire(code));
            assert_eq!(FailCode::parse(&wire(code)), Some(code));
            let read: FailCode =
                serde_json::from_value(serde_json::Value::String(wire(code))).expect("serde reads it");
            assert_eq!(read, code);
        }
        let distinct: std::collections::HashSet<&str> =
            FailCode::ALL.into_iter().map(FailCode::as_str).collect();
        assert_eq!(distinct.len(), FailCode::ALL.len(), "a code spelled twice");
        for nothing in ["", "Quote_Rejected", " quote_rejected", "quote-rejected", "OCCAM_ERR_001"] {
            assert_eq!(FailCode::parse(nothing), None, "{nothing:?}");
        }
    }

    /// Every rule names a listed code and matches its own prefix, and every
    /// code but `unclassified` is reachable.
    ///
    /// No prefix starts a prefix of another code either, so the table's
    /// order decides nothing.
    #[test]
    fn every_code_has_a_rule_and_no_two_rules_overlap() {
        for r in RULES {
            assert!(!r.prefix.trim().is_empty(), "an empty prefix matches everything");
            assert_ne!(r.code, FailCode::Unclassified, "{:?}", r.prefix);
            assert_eq!(classify(r.prefix), r.code, "{:?}", r.prefix);
            // A rule's code is one the document lists: `ALL` is what the
            // OpenAPI enum, `parse` and the listing's filter read.
            assert!(FailCode::ALL.contains(&r.code), "{} is not in FailCode::ALL", r.code);
        }
        for code in FailCode::ALL {
            let ruled = RULES.iter().any(|r| r.code == code);
            assert_eq!(ruled, code != FailCode::Unclassified, "{code}");
        }
        for a in RULES {
            for b in RULES.iter().filter(|b| b.code != a.code) {
                assert!(
                    !a.prefix.starts_with(b.prefix),
                    "{:?} ({}) starts with {:?} ({})",
                    a.prefix,
                    a.code,
                    b.prefix,
                    b.code
                );
            }
        }
    }

    /// The code policy-engine's signed route writes for each `SelectError`.
    /// Exhaustive: a new variant stops this compiling until it has a code.
    const fn select_code(e: &SelectError) -> FailCode {
        match e {
            SelectError::Uncovered => FailCode::NoSignedPolicyListsMeasurement,
            SelectError::Ambiguous(_) => FailCode::SignedPoliciesAmbiguous,
            SelectError::Retired(_) => FailCode::PolicyRetired,
        }
    }

    /// The code of each `PolicySetError`, displayed as is by the signed
    /// route and inside `LoadError::Invalid`. Exhaustive, like the one above.
    const fn policy_set_code(e: &PolicySetError) -> FailCode {
        match e {
            PolicySetError::DuplicateName(_)
            | PolicySetError::TooLong
            | PolicySetError::BadPublicKey => FailCode::PolicySetUnusable,
            PolicySetError::BadSignatureEncoding | PolicySetError::SignatureMismatch => {
                FailCode::PolicySetSignatureInvalid
            }
            // A set substituted at an epoch already accepted, and a key
            // chain erased under a floor (2026-12-12): both a signed state
            // put back behind the tenant, both written "policy-set epoch ".
            PolicySetError::Rollback { .. }
            | PolicySetError::EpochReused { .. }
            | PolicySetError::KeyGone { .. } => FailCode::PolicySetRollback,
        }
    }

    /// The code of each `LoadError` the signed route records. `NoKey` is no
    /// refusal: the tenant signs nothing and the unsigned rule decides.
    const fn load_code(e: &LoadError) -> Option<FailCode> {
        match e {
            LoadError::NoKey => None,
            LoadError::NotSigned { .. } => Some(FailCode::PolicySetNotSigned),
            LoadError::Invalid(inner) => Some(policy_set_code(inner)),
            LoadError::Storage(_) => Some(FailCode::PolicySetUnreadable),
        }
    }

    /// Every refusal a shared type writes, displayed as policy-engine records
    /// it, has its code - and api-gw's two sentences have theirs.
    #[test]
    fn every_refusal_the_shared_types_write_has_its_code() {
        let names = || vec!["prod".to_owned(), "lab".to_owned()];
        for e in [SelectError::Uncovered, SelectError::Ambiguous(names()), SelectError::Retired(names())] {
            assert_eq!(classify(&e.to_string()), select_code(&e), "{e}");
        }
        let set_errors = || {
            [
                PolicySetError::DuplicateName("prod".to_owned()),
                PolicySetError::TooLong,
                PolicySetError::BadPublicKey,
                PolicySetError::BadSignatureEncoding,
                PolicySetError::SignatureMismatch,
                PolicySetError::Rollback { seen: 9, offered: 7 },
                PolicySetError::EpochReused { epoch: 9 },
                PolicySetError::KeyGone { floor: 9 },
            ]
        };
        for e in set_errors() {
            assert_eq!(classify(&e.to_string()), policy_set_code(&e), "{e}");
        }
        let mut loads = vec![
            LoadError::NoKey,
            LoadError::NotSigned { epoch: 4 },
            LoadError::Storage("SELECT policies: pool timed out".to_owned()),
            LoadError::Storage("the database did not answer, retry later: SELECT policies: x".to_owned()),
        ];
        loads.extend(set_errors().into_iter().map(LoadError::Invalid));
        for e in &loads {
            let expected = load_code(e).unwrap_or(FailCode::Unclassified);
            assert_eq!(classify(&e.to_string()), expected, "{e}");
        }

        let retired = crate::policy_retirement::refusal("prod", Some(chrono::Utc::now()))
            .expect("a retired policy refuses");
        assert_eq!(classify(&retired), FailCode::PolicyRetired);
        let unregistered = crate::measured_root::refusal(true, &Ok::<Option<String>, String>(None))
            .expect("no root hash refuses");
        assert_eq!(classify(&unregistered), FailCode::MeasuredRootNotEstablished);
        let unverified =
            crate::measured_root::refusal(true, &Err::<Option<String>, &str>("row MAC does not match"))
                .expect("an unverified root hash refuses");
        assert_eq!(classify(&unverified), FailCode::MeasuredRootUnverified);
        assert_eq!(classify(NO_POLICY_APPLIES), FailCode::NoPolicyApplies);
        assert_eq!(classify(POLICY_NOT_EVALUATED), FailCode::PolicyNotEvaluated);
    }

    /// Every refusal of a TEE type api-gw records (`refusal_of_type`,
    /// B300-03b) has the code `tee_type_refused`: the two composites and
    /// AMD_MI300X, each by its own sentence.
    #[test]
    fn a_refused_tee_type_has_the_code_tee_type_refused() {
        let mut refused = 0;
        for tee in crate::tee_type_refusal::REFUSED {
            if let Some(reason) = crate::tee_type_refusal::refusal(tee) {
                assert_eq!(classify(&reason), FailCode::TeeTypeRefused, "{reason}");
                refused += 1;
            }
        }
        assert_eq!(refused, 1, "AMD_MI300X, since B300-13 admits the composites");
    }

    /// B300-13: a composite's refusal recorded under B300-03b keeps its code,
    /// though nothing writes it since (its sentence of 2026-10-13, written
    /// here); the two new codes are spelled and read back; exactly five codes
    /// are GPU verdicts.
    #[test]
    fn a_composite_refusal_recorded_under_b300_03b_keeps_its_code() {
        let recorded = "a TEE type with an NVIDIA GPU is refused until this service verifies GPU evidence: \
                        SEV_SNP_WITH_NVIDIA_GPU is neither enrolled nor attested; enrol and attest the VM as SEV_SNP";
        assert_eq!(classify(recorded), FailCode::TeeTypeRefused);
        for (code, text) in [
            (FailCode::NrasAnswerUnverified, "nras_answer_unverified"),
            (FailCode::GpuEvidenceMissing, "gpu_evidence_missing"),
        ] {
            assert_eq!(code.as_str(), text);
            assert_eq!(FailCode::parse(text), Some(code));
            assert_eq!(wire(code), text);
        }
        let gpu: Vec<FailCode> = FailCode::ALL.into_iter().filter(|c| c.is_gpu_verdict()).collect();
        assert_eq!(
            gpu,
            [
                FailCode::GpuEvidenceUnverified,
                FailCode::GpuRevoked,
                FailCode::GpuCertificateOnHold,
                FailCode::GpuTcbUnknown,
                FailCode::NrasAnswerUnverified,
            ]
        );
    }

    /// B300-13: every refusal of NRAS's answer has the code
    /// `nras_answer_unverified`, and a composite attestation without GPU
    /// evidence `gpu_evidence_missing`.
    #[test]
    fn every_nras_refusal_and_the_missing_evidence_have_their_code() {
        for refusal in crate::nras_refusal::every_refusal_for_tests() {
            assert_eq!(classify(&refusal.to_string()), FailCode::NrasAnswerUnverified, "{refusal}");
        }
        for tee in [crate::TeeType::SevSnpWithNvidiaGpu, crate::TeeType::TdxWithNvidiaGpu] {
            let missing = crate::gpu_evidence::missing(tee).expect("a composite");
            assert_eq!(classify(&missing), FailCode::GpuEvidenceMissing, "{missing}");
        }
    }

    /// The code of each refusal `gpu_tcb` writes. Exhaustive, no wildcard: a
    /// kind added stops this compiling until it has a code.
    const fn gpu_tcb_code(refused: &crate::gpu_tcb::Refused) -> FailCode {
        use crate::gpu_tcb::{GpuTcbRefusal, Refused};
        match *refused {
            Refused::Gpu { refusal, .. } => match refusal {
                GpuTcbRefusal::Revoked(_) => FailCode::GpuRevoked,
                GpuTcbRefusal::OnHold(_) => FailCode::GpuCertificateOnHold,
                GpuTcbRefusal::Unverified(_) => FailCode::GpuEvidenceUnverified,
                GpuTcbRefusal::Unknown(_) => FailCode::GpuTcbUnknown,
            },
            Refused::NoGpu => FailCode::GpuTcbUnknown,
            Refused::DeviceRepeated { .. } => FailCode::GpuEvidenceUnverified,
        }
    }

    /// Every refusal of the policy's GPU part (lot B300-07/08) has its code,
    /// alone and with the GPU's index after its fixed words: the sentences
    /// older than the lot keep `gpu_requirement_not_met`, and the four new
    /// constraints have their own codes (the user's decision of 2026-10-14).
    /// A GPU's TCB status refused by the policy is not the CPU's
    /// `tcb_status_not_accepted`.
    #[test]
    fn every_gpu_refusal_of_the_evaluator_has_the_gpu_code() {
        let cases = [
            ("GPU required by policy but no GPU report provided", FailCode::GpuRequirementNotMet),
            ("GPU model not in allowed list", FailCode::GpuRequirementNotMet),
            ("GPU Confidential Computing mode required but not enabled", FailCode::GpuRequirementNotMet),
            ("GPU firmware version not in allowed list", FailCode::GpuRequirementNotMet),
            ("GPU driver version below minimum required", FailCode::GpuRequirementNotMet),
            ("GPU isolation mode not in allowed list", FailCode::GpuRequirementNotMet),
            ("fewer GPUs than the policy's minimum", FailCode::GpuCountBelowMinimum),
            ("GPU in devtools mode, which the policy refuses", FailCode::GpuDevtoolsModeRefused),
            ("GPU TCB status not acceptable per policy", FailCode::GpuTcbStatusNotAccepted),
            ("GPU driver version unreadable", FailCode::GpuDriverVersionUnreadable),
        ];
        for (sentence, code) in cases {
            assert_eq!(classify(sentence), code, "{sentence}");
            let on_gpu = format!("{sentence}: GPU 3");
            assert_eq!(classify(&on_gpu), code, "{on_gpu}");
        }
        assert_eq!(classify("fewer GPUs than the policy's minimum: 7 of 8"), FailCode::GpuCountBelowMinimum);
        assert_ne!(classify("GPU TCB status not acceptable per policy: GPU 0"), FailCode::TcbStatusNotAccepted);
        assert_eq!(FailCode::GpuCountBelowMinimum.as_str(), "gpu_count_below_minimum");
        assert_eq!(FailCode::GpuDevtoolsModeRefused.as_str(), "gpu_devtools_mode_refused");
        assert_eq!(FailCode::GpuTcbStatusNotAccepted.as_str(), "gpu_tcb_status_not_accepted");
        assert_eq!(FailCode::GpuDriverVersionUnreadable.as_str(), "gpu_driver_version_unreadable");
    }

    /// Every refusal of a GPU's TCB verdict (B300-12) has its code: a
    /// revocation `gpu_revoked`, a hold its own `gpu_certificate_on_hold`
    /// (Q-13), evidence that does not verify `gpu_evidence_unverified`, a
    /// status not established and no GPU at all `gpu_tcb_unknown` (Q-14).
    #[test]
    fn every_gpu_tcb_refusal_has_its_code() {
        let every = crate::gpu_tcb::every_refusal_for_tests();
        assert_eq!(every.len(), 37, "every kind of refusal, each once");
        for refused in &every {
            assert_eq!(classify(&refused.to_string()), gpu_tcb_code(refused), "{refused}");
        }
    }

    /// The verifier's refusal, as api-gw records it, has the code of its
    /// error, whether the message came with the code or not.
    #[test]
    fn a_verifier_refusal_has_the_code_of_its_error() {
        let errors = [
            AttestationError::QuoteVerificationFailed { enclave_id: uuid::Uuid::nil(), reason: "x".to_owned() },
            AttestationError::InvalidPckChain("x".to_owned()),
            AttestationError::tcb_refused_for(crate::TcbStatus::OutOfDate, crate::tcb_refusal::TcbRefusalCause::IntelVerdict),
            AttestationError::PolicyViolation { enclave_id: uuid::Uuid::nil(), policy_id: uuid::Uuid::nil() },
            AttestationError::KmsFailure { key_ref: "k".to_owned(), source: "x".into() },
            AttestationError::InvalidCoAttestationBinding,
            AttestationError::NonceExpired,
            AttestationError::UnknownQuoteFormat,
            AttestationError::PckCacheUnavailable,
            AttestationError::Internal(anyhow::anyhow!("x")),
        ];
        for e in &errors {
            // Exhaustive. `PolicyViolation` is constructed by no verifier
            // path (2026-10-06): a policy refuses through policy-engine, with
            // its own sentence. Should it ever be, it reads `unclassified`.
            let expected = match e {
                AttestationError::QuoteVerificationFailed { .. }
                | AttestationError::InvalidPckChain(_)
                | AttestationError::InvalidCoAttestationBinding
                | AttestationError::NonceExpired
                | AttestationError::UnknownQuoteFormat => FailCode::QuoteRejected,
                AttestationError::UnacceptableTcbStatus { .. } => FailCode::PlatformTcbRejected,
                AttestationError::KmsFailure { .. }
                | AttestationError::PckCacheUnavailable
                | AttestationError::Internal(_) => FailCode::VerifierError,
                AttestationError::PolicyViolation { .. } => FailCode::Unclassified,
            };
            let code = e.error_code().to_string();
            let recorded = verifier_reason(Some(&code), Some(VERIFIER_REFUSAL)).expect("a reason");
            assert_eq!(recorded, format!("{VERIFIER_REFUSAL} ({code})"));
            assert_eq!(classify(&recorded), expected, "{recorded}");
            let bare = verifier_reason(Some(&code), None).expect("a reason");
            assert_eq!(classify(&bare), expected, "{bare}");
        }
        // verifier-svc refusing this service's own call: `internal_auth`'s
        // 401 body, read the way api-gw reads a verifier answer.
        let refused = serde_json::to_value(crate::ErrorResponse {
            error_code: crate::OccamErrorCode::CertExpiredOrRevoked,
            message: "Control-Plane authentication required".to_owned(),
            request_id: uuid::Uuid::nil(),
        })
        .expect("an error body serialises");
        let recorded = verifier_reason(
            refused.get("error_code").and_then(serde_json::Value::as_str),
            refused.get("error").and_then(serde_json::Value::as_str),
        )
        .expect("a reason");
        assert_eq!(classify(&recorded), FailCode::VerifierError, "{recorded}");
        // A message without its code says nothing about which check refused:
        // the records written before 2026-09-16.
        assert_eq!(verifier_reason(None, Some(VERIFIER_REFUSAL)).as_deref(), Some(VERIFIER_REFUSAL));
        assert_eq!(classify(VERIFIER_REFUSAL), FailCode::Unclassified);
        assert_eq!(verifier_reason(None, None), None);
    }

    /// A pass has no code, whatever its reason; a refusal has the code of its
    /// reason, `unclassified` without one. A prefix, not a substring.
    #[test]
    fn only_a_failed_record_has_a_code() {
        assert_eq!(of_record(true, None), None);
        assert_eq!(of_record(true, Some("MRENCLAVE not in whitelist")), None);
        assert_eq!(
            of_record(false, Some("MRENCLAVE not in whitelist")),
            Some(FailCode::MeasurementNotWhitelisted)
        );
        assert_eq!(of_record(false, None), Some(FailCode::Unclassified));
        assert_eq!(of_record(false, Some("no rule says this")), Some(FailCode::Unclassified));
        assert_eq!(classify("note: MRENCLAVE not in whitelist"), FailCode::Unclassified);
    }

    /// S-TDXMROWNER: the evaluator's refusal of a TDX result under a policy
    /// listing no measurement (written through `reason)`, which the source
    /// scan leaves to a test) has the code of a measurement in no whitelist.
    #[test]
    fn the_tdx_signer_alone_refusal_has_the_measurement_code() {
        assert_eq!(
            classify(crate::policy_rules::TDX_SIGNER_ALONE_REFUSAL),
            FailCode::MeasurementNotWhitelisted
        );
        let written = crate::policy_rules::tdx_signer_alone_refusal(crate::types::TeeType::Tdx, false).unwrap_or_default();
        assert_eq!(of_record(false, Some(written.as_str())), Some(FailCode::MeasurementNotWhitelisted));
    }

    /// The SQL filter binds the table itself, in its order.
    #[test]
    fn the_sql_rules_are_the_table_in_its_order() {
        let (prefixes, codes) = sql_rules();
        assert_eq!(prefixes.len(), RULES.len());
        assert_eq!(codes.len(), RULES.len());
        for (i, r) in RULES.iter().enumerate() {
            assert_eq!(prefixes[i], r.prefix);
            assert_eq!(codes[i], r.code.as_str());
        }
    }

    /// The sources whose refusals are recorded as `fail_reason`.
    const SOURCES: [(&str, &str); 5] = [
        ("policy-engine/src/pg_store.rs", include_str!("../../policy-engine/src/pg_store.rs")),
        ("policy-engine/src/policy.rs", include_str!("../../policy-engine/src/policy.rs")),
        ("policy-engine/src/gpu_policy.rs", include_str!("../../policy-engine/src/gpu_policy.rs")),
        ("policy-engine/src/main.rs", include_str!("../../policy-engine/src/main.rs")),
        ("api-gw/src/rest/attest.rs", include_str!("../../api-gw/src/rest/attest.rs")),
    ];

    /// How a refusal argument that is not a literal starts, for each one a
    /// test above covers by the type it comes from.
    ///
    /// `reason)`: `measured_root::refusal` and `policy_retirement::refusal`
    /// in the evaluators, and `signed_evaluate`'s own closure;
    /// `load_refusal(&e)`: a `LoadError`; `e.to_string())`: a `SelectError`
    /// or a `PolicySetError`; `NO_POLICY_REASON`: api-gw's sentence;
    /// `refusal_of_type)`: `tee_type_refusal::refusal` in api-gw's
    /// attestation route (B300-03b), covered by
    /// `a_refused_tee_type_has_the_code_tee_type_refused` (from B300-13 to
    /// B300-10 also `gpu_evidence::missing`, covered by
    /// `every_nras_refusal_and_the_missing_evidence_have_their_code`).
    const COVERED_ARGUMENTS: [&str; 5] = [
        "reason)",
        "load_refusal(&e)",
        "e.to_string())",
        "NO_POLICY_REASON",
        "refusal_of_type)",
    ];

    /// A refusal argument found in a source: the literal's value, or the
    /// text of an argument that is not one.
    #[derive(Debug)]
    enum Argument {
        Literal(String),
        Other(String),
    }

    /// Every argument `source` passes as a refusal before its first
    /// `#[cfg(test)]`: that of `fail_reason: Some(`, of `refuse(` and, since
    /// lot B300-07/08, of `GpuEvalResult::refused(`, the evaluator's GPU
    /// refusals (its definition, `fn refused(`, is not a call).
    fn refusal_arguments(source: &str) -> Vec<Argument> {
        // The first test MODULE ends the production code: a `#[cfg(test)]`
        // on an item of its own (policy-engine's policy writers, test-only
        // since S-DBROLES) is not where the refusals stop.
        let production = source.split("\n#[cfg(test)]\nmod ").next().unwrap_or(source);
        let production = production.split("\n#[cfg(test)]\r\nmod ").next().unwrap_or(production);
        let mut found = Vec::new();
        for opener in ["fail_reason: Some(", "refuse(", "GpuEvalResult::refused("] {
            for (at, _) in production.match_indices(opener) {
                let argument = production[at + opener.len()..].trim_start();
                found.push(argument.strip_prefix('"').map_or_else(
                    || Argument::Other(argument.chars().take(40).collect()),
                    |body| Argument::Literal(read_literal(body)),
                ));
            }
        }
        found
    }

    /// The value of a Rust string literal whose opening quote is consumed.
    ///
    /// Escapes, and a line continuation with the whitespace after it, are
    /// read as rustc reads them.
    fn read_literal(body: &str) -> String {
        let mut value = String::new();
        let mut chars = body.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '"' => break,
                '\\' => match chars.next() {
                    Some('\r' | '\n') => {
                        while let Some(' ' | '\t' | '\r' | '\n') = chars.peek() {
                            chars.next();
                        }
                    }
                    Some('n') => value.push('\n'),
                    Some('t') => value.push('\t'),
                    Some(other) => value.push(other),
                    None => break,
                },
                other => value.push(other),
            }
        }
        value
    }

    /// Every refusal the policy engine and api-gw's attestation route write
    /// has a code: a literal by a rule, any other argument by a test above.
    ///
    /// A sentence added without a rule, or a refusal built from anything new,
    /// fails here, not in a client.
    #[test]
    fn every_refusal_in_the_sources_has_a_code() {
        let mut seen = Vec::new();
        for (file, text) in SOURCES {
            for argument in refusal_arguments(text) {
                match argument {
                    Argument::Literal(reason) => {
                        assert_ne!(classify(&reason), FailCode::Unclassified, "{file}: {reason:?} has no code");
                        seen.push(reason);
                    }
                    Argument::Other(start) => assert!(
                        COVERED_ARGUMENTS.iter().any(|covered| start.starts_with(covered)),
                        "{file}: a refusal written from `{start}`: give it a rule in RULES, a case in \
                         the tests above, and list it in COVERED_ARGUMENTS"
                    ),
                }
            }
        }
        // The reader is checked too: one that found nothing would pass anything.
        for known in [
            "MRENCLAVE not in whitelist",
            "Policy has neither MRENCLAVE nor MRSIGNER whitelist (fail-closed)",
            "GPU Confidential Computing mode required but not enabled",
            "fewer GPUs than the policy's minimum",
            "GPU in devtools mode, which the policy refuses",
            "the selected policy has no stored id",
            "the signed policy changed while it was being evaluated; decision withheld",
        ] {
            assert!(seen.iter().any(|s| s == known), "the scan missed {known:?}: {seen:#?}");
        }
        assert!(seen.len() >= 20, "{seen:#?}");
    }

    /// The body of the function `signature` opens in `source`, up to the
    /// first line that closes an item.
    fn body_of<'a>(source: &'a str, signature: &str) -> &'a str {
        let start = source
            .find(signature)
            .unwrap_or_else(|| panic!("no `{signature}` in the source"));
        let rest = &source[start..];
        rest.find("\n}").map_or(rest, |end| &rest[..end])
    }

    /// The verifier's refusal and its token check write what the rules read.
    ///
    /// Reworded there, every verifier refusal would read `unclassified`.
    #[test]
    fn the_verifier_writes_what_its_refusals_are_classified_by() {
        let refusal = body_of(include_str!("../../verifier-svc/src/main.rs"), "async fn answer_failed(");
        let written = format!("error: \"{VERIFIER_REFUSAL}\".to_string(),");
        assert!(refusal.contains(&written), "verifier-svc's answer_failed no longer writes {written}");
        assert!(refusal.contains("error_code: e.error_code().to_string(),"), "{refusal}");
        let token_check = body_of(include_str!("internal_auth.rs"), "pub async fn require_internal_token(");
        let code = "error_code: crate::OccamErrorCode::CertExpiredOrRevoked,";
        assert!(token_check.contains(code), "internal_auth no longer answers {code}");
    }
}
