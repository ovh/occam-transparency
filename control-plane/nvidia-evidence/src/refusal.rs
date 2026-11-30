//! Every way the crate refuses evidence, one variant per step.
//!
//! A refusal never carries a byte of the report or of the certificate chain,
//! nor a string read from either: the evidence is attacker-supplied until it
//! has been verified, and a message is something somebody logs (the invariant
//! of verifier-svc, `control-plane/verifier-svc/src/main.rs:9-13`). The
//! `&'static str` details are fixed texts of this crate naming what was being
//! read. Each variant names, in its documentation, the NVIDIA line that
//! refuses the same thing: libnvat 2.0.0 (attestation-sdk `11b2bfeb`, paths
//! under `nv-attestation-sdk-cpp/`) and nv-local-gpu-verifier 2.7.3 (nvtrust
//! `858ada9a`, paths under `guest_tools/gpu_verifiers/local_gpu_verifier/src/verifier/`).

use crate::evidence::Architecture;

/// Why a piece of GPU evidence was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// The attestation report is longer than NVML can return:
    /// `NVML_CC_GPU_ATTESTATION_REPORT_SIZE` (0x2000), `nvml.h` 13.4.92 line 4151.
    #[error("GPU attestation report longer than NVML's buffer")]
    ReportTooLong,
    /// The certificate chain is longer than NVML can return:
    /// `NVML_GPU_ATTESTATION_CERT_CHAIN_SIZE` (0x1400), `nvml.h` 13.4.92 line 4138.
    #[error("GPU certificate chain longer than NVML's buffer")]
    ChainTooLong,
    /// The report holds no more than its 96-byte signature:
    /// `src/gpu/evidence.cpp:348-351`.
    #[error("GPU attestation report too short")]
    ReportTooShort,
    /// The chain is not PEM, or a certificate in it does not parse:
    /// `src/nv_x509.cpp:782-810`.
    #[error("GPU certificate chain is not a readable PEM chain")]
    ChainPem,
    /// The chain does not hold exactly five certificates: `cc_admin_utils.py:173-175`.
    /// libnvat does not count them; this crate follows the Python rule.
    #[error("GPU certificate chain has the wrong number of certificates")]
    ChainLength {
        /// How many certificates the chain held.
        found: usize,
    },
    /// A certificate is not signed with ecdsa-with-SHA384 under a P-384 key, the
    /// only algorithm NVIDIA's device chains use (all 25 certificates of the
    /// committed vectors, measured on 2026-10-12).
    #[error("GPU certificate signature algorithm not accepted")]
    ChainSignatureAlgorithm {
        /// Index of the certificate whose signature was being checked.
        index: usize,
    },
    /// A certificate's signature does not verify under its issuer's key:
    /// OpenSSL's path validation, `src/nv_x509.cpp:345-417`.
    #[error("GPU certificate signature does not verify")]
    ChainSignature {
        /// Index of the certificate whose signature failed.
        index: usize,
    },
    /// A certificate's issuer name is not its issuer's subject name.
    #[error("GPU certificate issuer does not name the next certificate")]
    ChainNameMismatch {
        /// Index of the certificate whose issuer did not match.
        index: usize,
    },
    /// A certificate the verifier reads a name from carries no common name:
    /// `src/nv_x509.cpp:1009-1014` (`get_hwmodel`), :1060-1065 (`get_subject_cn`).
    #[error("GPU certificate has no common name")]
    ChainCommonName {
        /// Index of the certificate.
        index: usize,
    },
    /// A certificate that issues another is not a CA (basicConstraints, keyUsage
    /// or pathLenConstraint), as OpenSSL's path validation requires.
    #[error("GPU issuer certificate is not a CA")]
    ChainIssuerNotCa {
        /// Index of the issuing certificate.
        index: usize,
    },
    /// A certificate is outside its validity window at the time the caller gave.
    /// libnvat skips the time check (`X509_V_FLAG_NO_CHECK_TIME`,
    /// `src/nv_x509.cpp:399`) and reports `EXPIRED` in a claim; the Python
    /// verifier refuses (`cc_admin_utils.py:196-202`). This crate refuses.
    #[error("GPU certificate outside its validity window")]
    ChainValidity {
        /// Index of the certificate.
        index: usize,
    },
    /// The pinned NVIDIA Device Identity CA does not parse, or its DER is not
    /// the one this crate pins: a build defect made visible.
    #[error("the pinned NVIDIA device root is unusable")]
    ChainRootNotPinned,
    /// The report's signature does not verify under the leaf key:
    /// `src/gpu/evidence.cpp:357-361`.
    #[error("GPU attestation report signature does not verify")]
    ReportSignature,
    /// The SPDM GET_MEASUREMENTS request is malformed: `src/spdm/spdm_req.cpp:29-77`.
    #[error("SPDM request malformed: {0}")]
    SpdmRequest(&'static str),
    /// The SPDM MEASUREMENTS response is malformed: `src/spdm/spdm_resp.cpp:65-186`.
    #[error("SPDM response malformed: {0}")]
    SpdmResponse(&'static str),
    /// The measurement record is malformed:
    /// `src/spdm/spdm_measurement_records.cpp:83-175`.
    #[error("SPDM measurement record malformed: {0}")]
    MeasurementRecord(&'static str),
    /// The opaque data is malformed: `src/spdm/spdm_opaque_data_parser.cpp:126-180`,
    /// `src/gpu/spdm/gpu_opaque_data_parser.cpp:147-209`.
    #[error("GPU opaque data malformed: {0}")]
    OpaqueData(&'static str),
    /// An NVDAOD header names a profile other than 0:
    /// `src/spdm/spdm_opaque_data_parser.cpp:111-114`.
    #[error("GPU opaque data profile not supported")]
    OpaqueProfileUnsupported(u16),
    /// The opaque data version is above 2:
    /// `src/gpu/spdm/gpu_opaque_data_parser.cpp:246-250`.
    #[error("GPU opaque data version not supported")]
    OpaqueVersionUnsupported(u64),
    /// The nonce of the SPDM request is not the one the verifier expected:
    /// `src/gpu/evidence.cpp:259-268`.
    #[error("GPU evidence nonce does not match")]
    NonceMismatch,
    /// The leaf certificate carries no FWID extension under the architecture's OID:
    /// `src/nv_x509.cpp:870-874`.
    #[error("GPU leaf certificate has no FWID extension")]
    FwidExtensionMissing,
    /// The leaf certificate's FWID extension cannot be read:
    /// `src/nv_x509.cpp:892-901`, `src/dice_tcb_info.cpp:560-713`.
    #[error("GPU leaf certificate FWID extension unreadable: {0}")]
    FwidExtension(&'static str),
    /// The FWID of the opaque data is not the leaf certificate's:
    /// `src/gpu/evidence.cpp:298-302`.
    #[error("GPU evidence FWID does not match the certificate")]
    FwidMismatch,
    /// A field the verifier needs is absent from the opaque data:
    /// `src/gpu/evidence.cpp:230-237`, `src/gpu/verify.cpp:455-458`. Whichever
    /// processor answered: a Blackwell FSP report with empty opaque data is
    /// refused on DRIVER_VERSION, as libnvat's evidence path refuses it
    /// (the user's decision of 2026-10-12, written at
    /// [`crate::evidence::require_driver_and_vbios`]).
    #[error("GPU opaque data lacks {0}")]
    OpaqueFieldMissing(&'static str),
    /// The declared architecture is not Hopper, Blackwell or Rubin:
    /// `src/gpu/evidence.cpp:53-57`. The text never repeats what was declared.
    #[error("GPU architecture not supported")]
    ArchitectureUnknown(String),
    /// The declared architecture is not the one of the chip the verified chain
    /// names. An oCCAM rule (specification AI-EVD-01): libnvat sets
    /// `arch_match` without a test (`src/gpu/evidence.cpp:250`), while the
    /// architecture chooses the FWID OID.
    #[error("declared GPU architecture does not match the chip")]
    ArchitectureMismatch {
        /// The architecture the evidence declared.
        declared: Architecture,
        /// The chip read from the verified chain's second certificate.
        chip: String,
    },
}
