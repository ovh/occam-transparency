//! The TEE types this service refuses to enrol or attest, and the one
//! refusal every path gives (B300-03b, 2026-10-13; B300-13, 2026-10-14).
//!
//! # What is refused, and until when
//!
//! - `AMD_MI300X`: refused while no verifier of its evidence exists. Until
//!   2026-10-13 verifier-svc sent it to the SEV-SNP verifier and answered it
//!   `SEV_SNP`, so a whitelisted SEV-SNP VM could declare itself an MI300X
//!   (requirement AI-VER-15 of the B300 specification).
//! - The GPU-only type, `NVIDIA_B300_CC` (the only one left since lot
//!   B300-07/08 removed `NVIDIA_H100_CC`, `NVIDIA_H200_CC`, `NVIDIA_B100_CC`
//!   and `NVIDIA_B200_CC`, the user's decision of 2026-10-13), since audit
//!   H7, by verifier-svc's `gpu_alone_refused`, whose sentence is frozen
//!   (B300-02): [`refusal`] answers `None` for it and [`is_refused`] `true`.
//!
//! `SEV_SNP_WITH_NVIDIA_GPU` and `TDX_WITH_NVIDIA_GPU`, the two composite
//! types, were refused here from B300-03b (2026-10-13) until B300-13
//! (2026-10-14), which admits them: a composite node enrols on its CPU quote
//! (`TeeType::cpu_tee`, AI-EVD-04, AI-EVD-05), and an attestation under a
//! composite passes only with GPU evidence NVIDIA's NRAS verified
//! (verifier-svc's route A), or, without GPU evidence, as a CPU-only result
//! (B300-10, AI-EVD-06; refused `gpu_evidence::missing` from B300-13 until
//! then, both 2026-10-14): only a result carrying `gpu_claims` means NRAS
//! verified the GPUs. [`COMPOSITE_PREFIX`]
//! stays, written by nothing, so that a refusal recorded under B300-03b keeps
//! its code (`fail_code::RULES`).
//!
//! # Who calls it
//!
//! - verifier-svc's dispatch of `POST /verify`, the boundary every quote
//!   crosses (an enrolment, a renewal and an attestation alike);
//! - enrollment-svc, before the quote is verified or the enrolment nonce
//!   spent, so the agent is answered this sentence and not the verifier's
//!   generic one;
//! - api-gw's `POST /v1/attest`, before the verifier is asked, so the record
//!   carries this sentence and the `fail_code` `tee_type_refused`
//!   (`fail_code::RULES`), not `quote_rejected`;
//! - api-gw's discovery document, whose `tee_types_refused` is
//!   [`REFUSED`].
//!
//! Standalone (the `types` module only). Built and tested in WSL on
//! 2026-10-13 and, the composites admitted, on 2026-10-14; not built on the
//! server since.

use crate::types::TeeType;

/// The words a composite type's refusal started with, B300-03b to B300-13.
///
/// From 2026-10-13 until B300-13 (2026-10-14), which admits the composites:
/// written by nothing since, kept for `fail_code::RULES`, which gives a
/// record written then the code `tee_type_refused`.
pub const COMPOSITE_PREFIX: &str =
    "a TEE type with an NVIDIA GPU is refused until this service verifies GPU evidence";

/// The words `AMD_MI300X`'s refusal starts with: its own sentence and its own
/// rule (AI-VER-15), the same code.
pub const MI300X_PREFIX: &str = "AMD_MI300X is refused: this service has no verifier of its evidence";

/// Every TEE type this service refuses, in the enum's declaration order.
///
/// The discovery document's `tee_types_refused`. A test holds it to
/// [`is_refused`] over every variant. The two composites were listed here
/// from B300-03b until B300-13 (2026-10-14), which admits them; the GPU-only
/// types are `NVIDIA_B300_CC` alone since lot B300-07/08.
pub const REFUSED: [TeeType; 2] = [
    TeeType::NvidiaB300Cc,
    TeeType::AmdMi300x,
];

/// Why this service neither enrols nor attests an enclave of type `tee`.
///
/// `None` when this module does not refuse it: `SEV_SNP` and `TDX`; the two
/// composites, admitted since B300-13 with GPU evidence NRAS verified; and
/// the GPU-only type, which verifier-svc refuses with its own frozen
/// sentence.
///
/// One arm per variant, no wildcard: a TEE type added to the enum stops this
/// crate compiling until someone says whether it is refused.
#[must_use]
pub fn refusal(tee: TeeType) -> Option<String> {
    match tee {
        TeeType::AmdMi300x => {
            Some(format!("{MI300X_PREFIX}; enrol and attest the VM as {}", TeeType::SevSnp))
        }
        TeeType::SevSnp
        | TeeType::Tdx
        | TeeType::SevSnpWithNvidiaGpu
        | TeeType::TdxWithNvidiaGpu
        | TeeType::NvidiaB300Cc => None,
    }
}

/// Whether this service refuses type `tee` at all: by [`refusal`], or as a
/// GPU alone (audit H7).
#[must_use]
pub fn is_refused(tee: TeeType) -> bool {
    tee.is_gpu_only() || refusal(tee).is_some()
}

/// Whether `reason` is a refusal written by [`refusal`].
#[must_use]
pub fn is_refusal(reason: &str) -> bool {
    reason.starts_with(COMPOSITE_PREFIX) || reason.starts_with(MI300X_PREFIX)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every variant, written here: a new one stops this test compiling.
    fn every_variant() -> [TeeType; 6] {
        const fn listed(t: TeeType) {
            match t {
                TeeType::SevSnp
                | TeeType::Tdx
                | TeeType::NvidiaB300Cc
                | TeeType::AmdMi300x
                | TeeType::SevSnpWithNvidiaGpu
                | TeeType::TdxWithNvidiaGpu => {}
            }
        }
        let all = [
            TeeType::SevSnp,
            TeeType::Tdx,
            TeeType::NvidiaB300Cc,
            TeeType::AmdMi300x,
            TeeType::SevSnpWithNvidiaGpu,
            TeeType::TdxWithNvidiaGpu,
        ];
        for t in all {
            listed(t);
        }
        all
    }

    /// AMD_MI300X is refused with this sentence, written here and not read
    /// from the code, byte for byte B300-03b's; every other type gets none
    /// from this module, the two composites since B300-13 (2026-10-14).
    #[test]
    fn only_mi300x_is_refused_with_this_sentence() {
        assert_eq!(refusal(TeeType::SevSnpWithNvidiaGpu), None);
        assert_eq!(refusal(TeeType::TdxWithNvidiaGpu), None);
        assert_eq!(
            refusal(TeeType::AmdMi300x).as_deref(),
            Some(
                "AMD_MI300X is refused: this service has no verifier of its evidence; \
                 enrol and attest the VM as SEV_SNP"
            )
        );
        for t in every_variant() {
            let refused_here = matches!(t, TeeType::AmdMi300x);
            let reason = refusal(t);
            assert_eq!(reason.is_some(), refused_here, "{t}");
            if let Some(reason) = reason {
                assert!(is_refusal(&reason), "{reason}");
                assert!(!reason.contains("  "), "one clean sentence: {reason:?}");
            }
        }
        assert!(!is_refusal("MRENCLAVE not in whitelist"));
        assert!(!is_refusal("Verification failed (OCCAM_ERR_001)"));
    }

    /// `REFUSED` is the GPU-only type and AMD_MI300X, in declaration order,
    /// and exactly the types `is_refused` names: neither the two CPU TEEs nor,
    /// since B300-13, the two composites. Written here too: since lot
    /// B300-07/08, `NVIDIA_B300_CC` and `AMD_MI300X`.
    #[test]
    fn refused_lists_the_gpu_only_types_and_mi300x_in_declaration_order() {
        assert_eq!(REFUSED.map(|t| t.to_string()), ["NVIDIA_B300_CC", "AMD_MI300X"]);
        let expected: Vec<TeeType> = every_variant()
            .into_iter()
            .filter(|t| t.is_gpu_only() || *t == TeeType::AmdMi300x)
            .collect();
        assert_eq!(expected.len(), 2);
        assert_eq!(REFUSED.to_vec(), expected);
        for t in every_variant() {
            assert_eq!(is_refused(t), REFUSED.contains(&t), "{t}");
        }
        for t in [TeeType::SevSnp, TeeType::Tdx, TeeType::SevSnpWithNvidiaGpu, TeeType::TdxWithNvidiaGpu] {
            assert!(!is_refused(t), "{t}");
        }
    }
}
