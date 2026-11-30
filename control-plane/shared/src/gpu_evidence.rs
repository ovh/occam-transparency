//! GPU evidence on `POST /v1/attest`: its wire form, its bounds, and the one
//! check every end applies before the evidence is bound (B300-05).
//!
//! # What this module is
//!
//! The transport of the specification for confidential AI on NVIDIA HGX B300
//! (`docs/specs/confidential-ai-b300.html`, AI-EVD-01, AI-EVD-04, AI-VER-12,
//! AI-NFR-04, decisions D12 and D13): the agent sends, beside its CPU quote,
//! `co_attestation: { gpu_evidence: [GpuEvidence, ...] }`, and api-gw checks
//! it here before it spends the server nonce, then recomputes the composite
//! binding of [`crate::gpu_binding`] from the bytes it received. One type and
//! one check, so that the agent (B300-06) builds what api-gw reads: the
//! recurring defect of this repository is two ends that agree on a value and
//! differ on its shape.
//!
//! # The wire form
//!
//! ```text
//! { "index": u8, "report": base64url, "cert_chain": base64url,
//!   "nonce": 64 lowercase hex, "arch": "BLACKWELL" }
//! ```
//!
//! - `report` is `attestationReport[..attestationReportSize]` and
//!   `cert_chain` `attestationCertChain[..attestationCertChainSize]` (PEM), as
//!   NVML returns them, in base64url without padding (RFC 4648 section 5,
//!   canonical: no `=`, no `+` or `/`, never 4n+1 characters, the unused bits
//!   of the last character zero), D12. The only byte fields of the API not
//!   written as arrays of integers: a maximal set is about 460 KB this way,
//!   four times that as arrays.
//! - `nonce` is the GPU nonce the agent asked each GPU to sign, declared: it
//!   is compared with [`crate::gpu_binding::gpu_nonce_hex`] of the server
//!   nonce and the enclave, and never used (the binding derives its own).
//! - `arch` is `BLACKWELL` only: an HGX B300 holds Blackwell GPUs only, the
//!   user's decision of 2026-10-13. `HOPPER`, `RUBIN` and every other value
//!   are refused here, at the transport. The Hopper capture of 2026-10-12
//!   stays a vector of the SPDM parser and of the NRAS token check, never of
//!   this route. Read exactly: no other case.
//! - Unknown keys are refused by serde (`deny_unknown_fields`), never
//!   ignored; so is an index outside 0 to 255. api-gw's extractor answers
//!   those 422 before [`check`] runs.
//!
//! # The rules, in the order they refuse
//!
//! [`check`] answers the first that applies, as a [`Refusal`]:
//!
//! 1. the enclave's TEE type is not one of the two composites
//!    ([`admits_gpu_evidence`]): `not_composite`;
//! 2. the request carries no `encryption_pubkey` (D13): `key_missing`;
//! 3. the list is empty: `empty`;
//! 4. it holds more than [`MAX_EVIDENCES`]: `too_many`;
//! 5. then, for each evidence in the order sent: an index not strictly above
//!    the one before (`index_order`), an architecture other than `BLACKWELL`
//!    (`arch_unknown`), a nonce that is not 64 lowercase hex characters
//!    (`nonce_format`) or not this attestation's (`nonce_not_derived`), a
//!    report whose encoding is empty or longer than [`MAX_REPORT_CHARS`],
//!    checked on the text before any decoding (`report_size`), or not
//!    canonical (`report_encoding`), and the same for the chain against
//!    [`MAX_CHAIN_CHARS`] (`chain_size`, `chain_encoding`).
//!
//! [`MAX_REPORT_BYTES`] and [`MAX_CHAIN_BYTES`] are multiples of 3, so the
//! character bounds are exactly the encodings of the byte bounds: a field
//! within its character bound decodes to at most its byte bound, and one
//! byte more encodes past it. Then the evidences, decoded, go to
//! [`crate::gpu_binding::evidence_digest`] in the order sent.
//!
//! # What this module does not check
//!
//! Nothing of NVIDIA's formats: no SPDM field, no signature, no certificate,
//! not the nonce a report carries at bytes 4 to 36 (C-35). Those are facts
//! about NVIDIA's formats and service, read by NRAS (route A, B300-13) or by
//! `occam-nvidia-evidence` (route B), each the one implementation of its
//! side (CLAUDE.md, *The corollary*). A set this module admits is bound to
//! the quote, not verified: verifier-svc sends it to NRAS (route A,
//! B300-13), which verifies it, and reads NRAS's answer.
//!
//! # A composite attestation without GPU evidence
//!
//! A CPU-only result since B300-10 (the user's decision of 2026-10-14,
//! AI-EVD-06): verifier-svc verifies its CPU quote alone, and api-gw issues
//! a result under the composite type with `gpu_claims` null and EAT profile
//! v2. Only a policy's `gpu_required` and a secret's `require_gpu_evidence`
//! refuse it; a result whose GPUs NVIDIA (NRAS) verified names profile v3 and
//! carries one `gpu_claims` object per GPU (lot B300-09). From B300-13 that
//! morning until then such an attestation was refused: [`missing`] wrote the
//! sentence api-gw recorded before the verifier was asked, under the code
//! `gpu_evidence_missing`. Nothing writes it since; it stays, with its rule,
//! so that a record of that day keeps its code.
//!
//! # Callers
//!
//! api-gw's `/v1/attest` (`checked_gpu_evidence`, then `expected_binding`),
//! before the server nonce is spent: a refusal is a 400 `OCCAM_ERR_014`,
//! nothing recorded, nothing audited. verifier-svc reads the type in
//! `VerifyRequest` and decodes it again with [`decode`], against the GPU
//! nonce api-gw derived, before it hands the evidence to NRAS (B300-13). The
//! agent builds it since B300-06 and calls [`check`] before its quote
//! (`gpu_collector::assemble`): a set api-gw would refuse is never sent.

//!
//! The vectors, `control-plane/shared/tests/fixtures/gpu_evidence.json`, are
//! written by `tools/testdata/gpu-evidence-vectors.py` outside the Rust and
//! the SDK, from NVIDIA's two published Blackwell (GB100) reports among
//! others; the SDK's `occam.gpu_binding` recomputes their binding in its own
//! tests.
//!
//! Written 2026-10-13 (B300-05); built and tested in WSL, not built on the
//! server.

use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::gpu_binding::{self, EvidenceRef};
use crate::types::TeeType;

/// The most evidences one attestation carries (D12): NVML's limit of GPUs
/// in one system, `nvml.h` 13.4.92, the bound `tools/nras-eat-check.py`
/// states too (`MAX_EVIDENCES`).
pub const MAX_EVIDENCES: usize = 16;
/// The largest report, in bytes (D12): an attestation report (0x2000) and
/// its CEC report (0x1000), `nvml.h` 13.4.92 l.4116-4143;
/// `tools/nras-eat-check.py`'s `MAX_EVIDENCE_BYTES`.
pub const MAX_REPORT_BYTES: usize = 12_288;
/// The largest certificate chain, in bytes (D12): 0x1000 + 0x1400, `nvml.h`
/// 13.4.92; `tools/nras-eat-check.py`'s `MAX_CERTIFICATE_BYTES`.
pub const MAX_CHAIN_BYTES: usize = 9_216;
/// The longest `report` text: the base64url of [`MAX_REPORT_BYTES`].
pub const MAX_REPORT_CHARS: usize = MAX_REPORT_BYTES / 3 * 4;
/// The longest `cert_chain` text: the base64url of [`MAX_CHAIN_BYTES`].
pub const MAX_CHAIN_CHARS: usize = MAX_CHAIN_BYTES / 3 * 4;
/// The architectures `arch` may name: Blackwell only (the user's decision of
/// 2026-10-13: an HGX B300 holds only Blackwell GPUs).
pub const ARCHS: [&str; 1] = ["BLACKWELL"];
/// The length of the declared `nonce`: [`gpu_binding::GPU_NONCE_LEN`] bytes
/// in lowercase hex.
pub const NONCE_HEX_LEN: usize = 2 * gpu_binding::GPU_NONCE_LEN;

// The character bounds are exact only for byte bounds that are multiples of
// 3.
const _: () = assert!(MAX_REPORT_BYTES.is_multiple_of(3) && MAX_CHAIN_BYTES.is_multiple_of(3));

/// One GPU's evidence as the agent sends it (AI-EVD-01).
///
/// `Debug` prints the lengths of `report` and `cert_chain`, never their
/// bytes: a request is about 460 KB at its largest.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GpuEvidence {
    /// The GPU's index in the set, 0 to 255, strictly ascending in the list.
    pub index: u8,
    /// `attestationReport[..attestationReportSize]`, base64url without
    /// padding.
    pub report: String,
    /// `attestationCertChain[..attestationCertChainSize]` (PEM), base64url
    /// without padding.
    pub cert_chain: String,
    /// The GPU nonce the agent declares, 64 lowercase hex characters:
    /// compared with the one this service derives, never used.
    pub nonce: String,
    /// The GPU architecture: `BLACKWELL`.
    pub arch: String,
}

impl fmt::Debug for GpuEvidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GpuEvidence")
            .field("index", &self.index)
            .field("report_chars", &self.report.len())
            .field("cert_chain_chars", &self.cert_chain.len())
            .field("nonce", &self.nonce)
            .field("arch", &self.arch)
            .finish_non_exhaustive()
    }
}

/// `AttestRequest.co_attestation` (AI-EVD-04): the evidence of every GPU of
/// the attestation, in the order the agent bound it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoAttestation {
    /// One evidence per GPU, 1 to [`MAX_EVIDENCES`].
    pub gpu_evidence: Vec<GpuEvidence>,
}

/// The architecture of the GPUs of an admitted set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpuArch {
    /// NVIDIA Blackwell (B300's architecture).
    Blackwell,
}

impl GpuArch {
    /// The name on the wire.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blackwell => "BLACKWELL",
        }
    }

    /// The architecture `text` names, exactly as written on the wire.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "BLACKWELL" => Some(Self::Blackwell),
            _ => None,
        }
    }
}

/// Whether an enclave of type `tee` may send GPU evidence: the two
/// composite types, and no other (a GPU alone is refused by verifier-svc,
/// and a CPU TEE has no GPU to attest).
#[must_use]
pub const fn admits_gpu_evidence(tee: TeeType) -> bool {
    matches!(tee, TeeType::SevSnpWithNvidiaGpu | TeeType::TdxWithNvidiaGpu)
}

/// The two composite types, the ones [`admits_gpu_evidence`] names.
///
/// In the enum's declaration order: the discovery document's
/// `tee_types_gpu_not_observed` (B300-13, the user's decision of
/// 2026-10-14), types whose GPUs NRAS verifies and that no machine of this
/// project has yet attested.
pub const COMPOSITES: [TeeType; 2] = [TeeType::SevSnpWithNvidiaGpu, TeeType::TdxWithNvidiaGpu];

/// The words the refusal of a composite attestation without GPU evidence
/// starts with. `fail_code::RULES` gives every reason that starts with them
/// the code `gpu_evidence_missing`.
pub const MISSING_PREFIX: &str =
    "a TEE type with an NVIDIA GPU is attested only with the evidence of its GPUs";

/// The refusal of an attestation of type `tee` that sent no
/// `co_attestation`, when `tee` is a composite; `None` for every other type
/// (B300-13, the user's decision of 2026-10-14).
///
/// Written by nothing since B300-10 (the user's decision of the same day,
/// AI-EVD-06: such an attestation is a CPU-only result); kept so that
/// `fail_code` still reads the records of B300-13.
#[must_use]
pub fn missing(tee: TeeType) -> Option<String> {
    admits_gpu_evidence(tee).then(|| format!("{MISSING_PREFIX}: {tee} sent no co_attestation"))
}

/// One GPU's evidence, decoded: the index it declared, the report and the
/// PEM chain as NVML returned them. What verifier-svc hands NRAS (B300-13).
///
/// `Debug` prints the lengths, never the bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct DecodedEvidence {
    /// The GPU's index, as sent.
    pub index: u8,
    /// `attestationReport[..attestationReportSize]`.
    pub report: Vec<u8>,
    /// `attestationCertChain[..attestationCertChainSize]`.
    pub cert_chain: Vec<u8>,
}

impl fmt::Debug for DecodedEvidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecodedEvidence")
            .field("index", &self.index)
            .field("report_bytes", &self.report.len())
            .field("cert_chain_bytes", &self.cert_chain.len())
            .finish()
    }
}

/// Why [`check`] refused a `co_attestation`. Its `Display` is the message
/// api-gw answers: the rule, the position of the evidence and the bound,
/// never a byte of the evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The enclave's TEE type is not a composite.
    NotComposite,
    /// No `encryption_pubkey` beside the evidence (D13).
    KeyMissing,
    /// `gpu_evidence` is empty.
    Empty,
    /// More than [`MAX_EVIDENCES`].
    TooMany {
        /// How many the request holds.
        count: usize,
    },
    /// An index not strictly above the one before.
    IndexOrder {
        /// The position of the evidence in the list.
        position: usize,
        /// Its index.
        index: u8,
        /// The index of the evidence before it.
        previous: u8,
    },
    /// An architecture other than `BLACKWELL`.
    ArchUnknown {
        /// The position of the evidence in the list.
        position: usize,
    },
    /// A nonce that is not 64 lowercase hex characters.
    NonceFormat {
        /// The position of the evidence in the list.
        position: usize,
    },
    /// A nonce that is not this attestation's GPU nonce.
    NonceNotDerived {
        /// The position of the evidence in the list.
        position: usize,
    },
    /// A `report` whose text is empty or longer than [`MAX_REPORT_CHARS`].
    ReportSize {
        /// The position of the evidence in the list.
        position: usize,
    },
    /// A `report` that is not canonical base64url without padding.
    ReportEncoding {
        /// The position of the evidence in the list.
        position: usize,
    },
    /// A `cert_chain` whose text is empty or longer than [`MAX_CHAIN_CHARS`].
    ChainSize {
        /// The position of the evidence in the list.
        position: usize,
    },
    /// A `cert_chain` that is not canonical base64url without padding.
    ChainEncoding {
        /// The position of the evidence in the list.
        position: usize,
    },
    /// A length the binding's `u32` prefixes cannot carry: unreachable
    /// under the bounds above, refused rather than assumed.
    TooLarge,
}

impl Refusal {
    /// The rule's name, for logs and tests: stable, never a sentence.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotComposite => "not_composite",
            Self::KeyMissing => "key_missing",
            Self::Empty => "empty",
            Self::TooMany { .. } => "too_many",
            Self::IndexOrder { .. } => "index_order",
            Self::ArchUnknown { .. } => "arch_unknown",
            Self::NonceFormat { .. } => "nonce_format",
            Self::NonceNotDerived { .. } => "nonce_not_derived",
            Self::ReportSize { .. } => "report_size",
            Self::ReportEncoding { .. } => "report_encoding",
            Self::ChainSize { .. } => "chain_size",
            Self::ChainEncoding { .. } => "chain_encoding",
            Self::TooLarge => "too_large",
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::NotComposite => f.write_str(
                "co_attestation is accepted only from an enclave of type SEV_SNP_WITH_NVIDIA_GPU or TDX_WITH_NVIDIA_GPU",
            ),
            Self::KeyMissing => f.write_str(
                "an attestation with GPU evidence must carry encryption_pubkey, which the quote commits to with the evidence",
            ),
            Self::Empty => f.write_str(
                "co_attestation.gpu_evidence is empty: send at least one evidence, or no co_attestation",
            ),
            Self::TooMany { count } => write!(
                f,
                "co_attestation.gpu_evidence holds {count} evidences, at most {MAX_EVIDENCES}"
            ),
            Self::IndexOrder { position, index, previous } => write!(
                f,
                "gpu_evidence[{position}]: index {index} does not follow {previous}: indices are unique and ascending"
            ),
            Self::ArchUnknown { position } => write!(
                f,
                "gpu_evidence[{position}]: arch must be BLACKWELL, the architecture of an HGX B300's GPUs"
            ),
            Self::NonceFormat { position } => write!(
                f,
                "gpu_evidence[{position}]: nonce must be {NONCE_HEX_LEN} lowercase hexadecimal characters"
            ),
            Self::NonceNotDerived { position } => write!(
                f,
                "gpu_evidence[{position}]: nonce is not this attestation's GPU nonce"
            ),
            Self::ReportSize { position } => write!(
                f,
                "gpu_evidence[{position}].report must encode 1 to {MAX_REPORT_BYTES} bytes, in at most {MAX_REPORT_CHARS} characters"
            ),
            Self::ReportEncoding { position } => write!(
                f,
                "gpu_evidence[{position}].report is not canonical base64url without padding"
            ),
            Self::ChainSize { position } => write!(
                f,
                "gpu_evidence[{position}].cert_chain must encode 1 to {MAX_CHAIN_BYTES} bytes, in at most {MAX_CHAIN_CHARS} characters"
            ),
            Self::ChainEncoding { position } => write!(
                f,
                "gpu_evidence[{position}].cert_chain is not canonical base64url without padding"
            ),
            Self::TooLarge => f.write_str(
                "co_attestation.gpu_evidence does not fit the length prefixes of the binding",
            ),
        }
    }
}

impl std::error::Error for Refusal {}

/// What [`check`] admitted.
///
/// The architecture, the count and the digest the CPU quote must commit to
/// through [`gpu_binding::attest_user_data_with_gpu`]. No nonce: the
/// declared one is compared, never carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checked {
    arch: GpuArch,
    count: usize,
    digest: [u8; 32],
}

impl Checked {
    /// The architecture of every GPU of the set.
    #[must_use]
    pub const fn arch(&self) -> GpuArch {
        self.arch
    }

    /// How many evidences the set holds.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// [`gpu_binding::evidence_digest`] of the decoded evidences, in the
    /// order sent.
    #[must_use]
    pub const fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
}

/// Why a field's text was refused.
enum FieldFault {
    Size,
    Encoding,
}

/// A `report` or `cert_chain` text, decoded: refused on its length before
/// any decoding, then on its encoding.
fn decode_field(text: &str, max_chars: usize) -> Result<Vec<u8>, FieldFault> {
    if text.is_empty() || text.len() > max_chars {
        return Err(FieldFault::Size);
    }
    crate::crypto::base64url_decode(text).map_err(|_| FieldFault::Encoding)
}

/// Whether `text` is 64 lowercase hexadecimal characters.
fn is_nonce_hex(text: &str) -> bool {
    text.len() == NONCE_HEX_LEN && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Check a `co_attestation` against its rules, in their order, and bind it.
///
/// `tee` is the type the request names (api-gw then holds it to the type
/// the enclave enrolled as); `has_key` whether the request carries an
/// `encryption_pubkey` (its validity as a P-256 point is api-gw's own check,
/// at its place); `server_nonce` the base64url text the service issued, as
/// bytes, and `enclave_id` the certificate's enclave, from which the GPU
/// nonce is derived.
///
/// # Errors
///
/// The first [`Refusal`] that applies, in the order of the module
/// documentation.
pub fn check(
    co: &CoAttestation,
    tee: TeeType,
    has_key: bool,
    server_nonce: &[u8],
    enclave_id: Uuid,
) -> Result<Checked, Refusal> {
    if !admits_gpu_evidence(tee) {
        return Err(Refusal::NotComposite);
    }
    if !has_key {
        return Err(Refusal::KeyMissing);
    }
    let derived = gpu_binding::gpu_nonce_hex(server_nonce, enclave_id);
    let (arch, decoded) = admit(&co.gpu_evidence, &derived)?;
    let refs: Vec<EvidenceRef<'_>> = decoded
        .iter()
        .map(|e| EvidenceRef { index: e.index, report: &e.report, cert_chain: &e.cert_chain })
        .collect();
    let digest = gpu_binding::evidence_digest(&refs).map_err(|_| Refusal::TooLarge)?;
    Ok(Checked { arch, count: refs.len(), digest })
}

/// Rules 3 to 5 of [`check`], in their order, against the GPU nonce
/// `derived` (64 lowercase hex characters): the one reading of a list that
/// [`check`] and [`decode`] share, so that verifier-svc decodes exactly what
/// api-gw admitted.
fn admit(list: &[GpuEvidence], derived: &str) -> Result<(GpuArch, Vec<DecodedEvidence>), Refusal> {
    if list.is_empty() {
        return Err(Refusal::Empty);
    }
    if list.len() > MAX_EVIDENCES {
        return Err(Refusal::TooMany { count: list.len() });
    }
    let mut previous: Option<u8> = None;
    let mut arch = GpuArch::Blackwell;
    let mut decoded: Vec<DecodedEvidence> = Vec::with_capacity(list.len());
    for (position, e) in list.iter().enumerate() {
        if let Some(previous) = previous {
            if e.index <= previous {
                return Err(Refusal::IndexOrder { position, index: e.index, previous });
            }
        }
        previous = Some(e.index);
        arch = GpuArch::parse(&e.arch).ok_or(Refusal::ArchUnknown { position })?;
        if !is_nonce_hex(&e.nonce) {
            return Err(Refusal::NonceFormat { position });
        }
        if e.nonce != derived {
            return Err(Refusal::NonceNotDerived { position });
        }
        let report = decode_field(&e.report, MAX_REPORT_CHARS).map_err(|fault| match fault {
            FieldFault::Size => Refusal::ReportSize { position },
            FieldFault::Encoding => Refusal::ReportEncoding { position },
        })?;
        let cert_chain = decode_field(&e.cert_chain, MAX_CHAIN_CHARS).map_err(|fault| match fault {
            FieldFault::Size => Refusal::ChainSize { position },
            FieldFault::Encoding => Refusal::ChainEncoding { position },
        })?;
        decoded.push(DecodedEvidence { index: e.index, report, cert_chain });
    }
    Ok((arch, decoded))
}

/// The evidences of a `co_attestation`, decoded, for verifier-svc (B300-13).
///
/// Rules 3 to 5 of [`check`] against `gpu_nonce_hex`, the GPU nonce api-gw
/// derived and sent beside the evidence (`VerifyRequest::gpu_nonce`).
///
/// The type and the key are api-gw's to check, as the binding is: this
/// reads again what the verifier needs to hand NRAS, by the same rules, so
/// that what it sends is exactly what api-gw admitted and bound.
///
/// # Errors
///
/// The first [`Refusal`] that applies; a `gpu_nonce_hex` that is not 64
/// lowercase hex characters is [`Refusal::NonceFormat`] at position 0.
pub fn decode(co: &CoAttestation, gpu_nonce_hex: &str) -> Result<(GpuArch, Vec<DecodedEvidence>), Refusal> {
    if !is_nonce_hex(gpu_nonce_hex) {
        return Err(Refusal::NonceFormat { position: 0 });
    }
    admit(&co.gpu_evidence, gpu_nonce_hex)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;

    /// The vectors api-gw, verifier-svc and the SDK read too, written by
    /// `tools/testdata/gpu-evidence-vectors.py`.
    const FIXTURE: &str = include_str!("../tests/fixtures/gpu_evidence.json");
    /// The binding's own vectors (B300-04).
    const BINDING_FIXTURE: &str = include_str!("../tests/fixtures/gpu_binding.json");
    /// NVIDIA's published Blackwell (GB100) reports and chains, GSP and FSP.
    const GSP_REPORT: &str = include_str!(
        "../../nvidia-evidence/tests/fixtures/nvidia/attestation-sdk/gpu/blackwellAttestationReport.txt"
    );
    const GSP_CHAIN: &str =
        include_str!("../../nvidia-evidence/tests/fixtures/nvidia/attestation-sdk/gpu/blackwellCertChain.txt");
    const FSP_REPORT: &str = include_str!(
        "../../nvidia-evidence/tests/fixtures/nvidia/attestation-sdk/gpu/blackwellFspAttestationReport.txt"
    );
    const FSP_CHAIN: &str =
        include_str!("../../nvidia-evidence/tests/fixtures/nvidia/attestation-sdk/gpu/blackwellFspCertChain.txt");
    /// The request NVIDIA's SDK sent NRAS on 2026-10-12, eight Hopper GPUs.
    const CAPTURE: &str = include_str!(
        "../../nvidia-evidence/tests/fixtures/nvidia/nras-capture-20261012/request-20261012T083922Z.json"
    );
    /// The capture tool's gate, which states the same bounds.
    const NRAS_EAT_CHECK: &str = include_str!("../../../tools/nras-eat-check.py");

    fn fixture() -> serde_json::Value {
        serde_json::from_str(FIXTURE).expect("the fixture is JSON")
    }

    fn text<'v>(v: &'v serde_json::Value, key: &str) -> &'v str {
        v[key].as_str().unwrap_or_else(|| panic!("{key} is a string in the fixture"))
    }

    fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len().is_multiple_of(2), "even hex");
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    fn hex(bytes: &[u8]) -> String {
        crate::measurement::hex_lower(bytes)
    }

    fn tee_of(body: &serde_json::Value) -> TeeType {
        serde_json::from_value(body["tee_type"].clone()).expect("a TEE type")
    }

    fn enclave_of(body: &serde_json::Value) -> Uuid {
        Uuid::parse_str(text(body, "enclave_id")).expect("a UUID")
    }

    fn co_of(body: &serde_json::Value) -> CoAttestation {
        serde_json::from_value(body["co_attestation"].clone()).expect("a co_attestation serde reads")
    }

    /// `check` on a fixture body, as api-gw calls it.
    fn check_body(body: &serde_json::Value) -> Result<Checked, Refusal> {
        let has_key = body.get("encryption_pubkey").is_some_and(|k| !k.is_null());
        check(&co_of(body), tee_of(body), has_key, text(body, "server_nonce").as_bytes(), enclave_of(body))
    }

    fn key_of(body: &serde_json::Value) -> Vec<u8> {
        crate::crypto::base64url_decode(text(body, "encryption_pubkey")).expect("base64url")
    }

    fn accepted(name: &str) -> serde_json::Value {
        fixture()["accepted"]
            .as_array()
            .expect("accepted")
            .iter()
            .find(|c| c["name"] == name)
            .unwrap_or_else(|| panic!("no accepted case {name}"))
            .clone()
    }

    /// Every accepted case, under each composite type: admitted, its digest,
    /// `user_data` and `REPORT_DATA` the fixture's; the synthetic case's
    /// digest is B300-04's two-GPU vector, the same evidences declared at
    /// indices 2 and 5 bind those indices (never their positions), and the
    /// Blackwell case's bytes are NVIDIA's GB100 reports and chains as
    /// published.
    #[test]
    fn the_wire_cases_reproduce_the_binding_of_the_fixture() {
        let cases = fixture()["accepted"].as_array().expect("accepted").clone();
        assert!(cases.len() >= 2);
        for case in &cases {
            let mut body = case["body"].clone();
            for tee in ["SEV_SNP_WITH_NVIDIA_GPU", "TDX_WITH_NVIDIA_GPU"] {
                body["tee_type"] = serde_json::json!(tee);
                let got = check_body(&body).unwrap_or_else(|r| panic!("{}: refused {r}", case["name"]));
                assert_eq!(got.arch(), GpuArch::Blackwell);
                assert_eq!(u64::try_from(got.count()).ok(), case["count"].as_u64());
                assert_eq!(hex(got.digest()), text(case, "evidence_digest"), "{}", case["name"]);
                let ud = gpu_binding::attest_user_data_with_gpu(
                    text(&body, "server_nonce").as_bytes(),
                    enclave_of(&body),
                    &key_of(&body),
                    got.digest(),
                );
                assert_eq!(hex(&ud), text(case, "user_data_hex"), "{}", case["name"]);
                assert_eq!(hex(&crate::quote_report_data::for_user_data(&ud)), text(case, "report_data_hex"));
            }
        }
        let binding: serde_json::Value = serde_json::from_str(BINDING_FIXTURE).expect("JSON");
        let two = binding["evidence_digest"]
            .as_array()
            .expect("vectors")
            .iter()
            .find(|v| v["why"] == "two GPUs, index 0 then 1")
            .expect("the two-GPU vector");
        assert_eq!(text(&accepted("synthetic_two_gpus"), "evidence_digest"), text(two, "digest"));
        let spread = accepted("synthetic_indices_2_and_5");
        let indices: Vec<u8> = co_of(&spread["body"]).gpu_evidence.iter().map(|e| e.index).collect();
        assert_eq!(indices, [2, 5]);
        assert_ne!(text(&spread, "evidence_digest"), text(two, "digest"), "the indices are bound");

        let gb100 = accepted("blackwell_gb100_two_gpus");
        let co = co_of(&gb100["body"]);
        let published = [(GSP_REPORT, GSP_CHAIN), (FSP_REPORT, FSP_CHAIN)];
        assert_eq!(co.gpu_evidence.len(), published.len());
        for (e, (report, chain)) in co.gpu_evidence.iter().zip(published) {
            assert_eq!(crate::crypto::base64url_decode(&e.report).expect("base64url"), unhex(report.trim()));
            assert_eq!(crate::crypto::base64url_decode(&e.cert_chain).expect("base64url"), chain.as_bytes());
            assert_eq!(e.arch, "BLACKWELL");
        }
    }

    /// The user's decision of 2026-10-13: the Hopper capture is refused on
    /// this route for its architecture, and for nothing else: the same
    /// evidences under `BLACKWELL` would pass, with the capture's digest of
    /// B300-04.
    #[test]
    fn the_hopper_capture_is_refused_at_the_transport() {
        let f = fixture();
        let hc = &f["hopper_capture"];
        assert_eq!(text(hc, "refusal"), "arch_unknown");
        let req: serde_json::Value = serde_json::from_str(CAPTURE).expect("the capture is JSON");
        assert_eq!(text(&req, "arch"), "HOPPER");
        let base = &accepted("synthetic_two_gpus")["body"];
        let (nonce, enclave) = (text(base, "server_nonce").as_bytes(), enclave_of(base));
        let derived = gpu_binding::gpu_nonce_hex(nonce, enclave);
        let wire = |arch: &str| CoAttestation {
            gpu_evidence: req["evidence_list"]
                .as_array()
                .expect("evidence_list")
                .iter()
                .enumerate()
                .map(|(i, e)| GpuEvidence {
                    index: u8::try_from(i).expect("eight"),
                    report: crate::crypto::base64url_encode(&STANDARD.decode(text(e, "evidence")).expect("base64")),
                    cert_chain: crate::crypto::base64url_encode(
                        &STANDARD.decode(text(e, "certificate")).expect("base64"),
                    ),
                    nonce: derived.clone(),
                    arch: arch.to_owned(),
                })
                .collect(),
        };
        let hopper = wire(text(&req, "arch"));
        assert_eq!(hopper.gpu_evidence.len(), 8);
        assert_eq!(
            check(&hopper, TeeType::SevSnpWithNvidiaGpu, true, nonce, enclave),
            Err(Refusal::ArchUnknown { position: 0 })
        );
        let binding: serde_json::Value = serde_json::from_str(BINDING_FIXTURE).expect("JSON");
        let as_blackwell = check(&wire("BLACKWELL"), TeeType::SevSnpWithNvidiaGpu, true, nonce, enclave)
            .expect("only the architecture refused it");
        assert_eq!(hex(as_blackwell.digest()), text(&binding["capture"], "digest"));
    }

    /// Every refused case of the fixture is refused by the rule it names,
    /// and every rule but `too_large` (unreachable under the bounds) has a
    /// case.
    #[test]
    fn every_refused_case_of_the_fixture_is_refused_with_its_name() {
        let cases = fixture()["refused"].as_array().expect("refused").clone();
        let mut named = std::collections::BTreeSet::new();
        for case in &cases {
            let got = check_body(&case["body"]);
            let name = text(case, "refusal");
            assert_eq!(got.map_err(Refusal::as_str), Err(name), "{}: {}", case["name"], case["why"]);
            named.insert(name.to_owned());
        }
        let all = [
            "not_composite",
            "key_missing",
            "empty",
            "too_many",
            "index_order",
            "arch_unknown",
            "nonce_format",
            "nonce_not_derived",
            "report_size",
            "report_encoding",
            "chain_size",
            "chain_encoding",
        ];
        assert_eq!(named, all.iter().map(|s| (*s).to_owned()).collect());
    }

    /// The bounds are D12's, the fixture's, and the capture tool's.
    #[test]
    fn the_bounds_are_d12s_and_the_capture_tool_states_them() {
        assert_eq!((MAX_EVIDENCES, MAX_REPORT_BYTES, MAX_CHAIN_BYTES), (16, 12_288, 9_216));
        assert_eq!((MAX_REPORT_CHARS, MAX_CHAIN_CHARS, NONCE_HEX_LEN), (16_384, 12_288, 64));
        let f = fixture();
        let b = &f["bounds"];
        for (key, value) in [
            ("max_evidences", MAX_EVIDENCES),
            ("max_report_bytes", MAX_REPORT_BYTES),
            ("max_chain_bytes", MAX_CHAIN_BYTES),
            ("max_report_chars", MAX_REPORT_CHARS),
            ("max_chain_chars", MAX_CHAIN_CHARS),
            ("nonce_hex_len", NONCE_HEX_LEN),
        ] {
            assert_eq!(b[key].as_u64(), u64::try_from(value).ok(), "{key}");
        }
        assert_eq!(b["archs"], serde_json::json!(ARCHS));
        let gate = NRAS_EAT_CHECK.replace("\r\n", "\n");
        for line in [
            format!("\nMAX_EVIDENCES = {MAX_EVIDENCES}\n"),
            format!("\nMAX_EVIDENCE_BYTES = {MAX_REPORT_BYTES}\n"),
            format!("\nMAX_CERTIFICATE_BYTES = {MAX_CHAIN_BYTES}\n"),
        ] {
            assert!(gate.contains(&line), "tools/nras-eat-check.py does not state `{}`", line.trim());
        }
    }

    /// 16 evidences of 12 288 and 9 216 bytes, the largest set D12 admits:
    /// accepted, with the fixture's digest; one more byte, one more
    /// evidence, or one more character is refused, the last on its length
    /// and not its encoding.
    #[test]
    fn a_maximal_set_is_accepted_and_one_more_byte_or_evidence_is_refused() {
        let f = fixture();
        let max = &f["maximal"];
        let base = &accepted("synthetic_two_gpus")["body"];
        let (nonce, enclave) = (text(base, "server_nonce").as_bytes(), enclave_of(base));
        let derived = gpu_binding::gpu_nonce_hex(nonce, enclave);
        let evidence = |i: usize, report_len: usize, chain_len: usize| GpuEvidence {
            index: u8::try_from(i).expect("an index"),
            report: crate::crypto::base64url_encode(
                &(0..report_len).map(|j| u8::try_from((i * 7 + j) % 256).expect("a byte")).collect::<Vec<u8>>(),
            ),
            cert_chain: crate::crypto::base64url_encode(
                &(0..chain_len).map(|j| u8::try_from((i + 3 * j) % 256).expect("a byte")).collect::<Vec<u8>>(),
            ),
            nonce: derived.clone(),
            arch: "BLACKWELL".to_owned(),
        };
        let maximal = |n: usize| CoAttestation {
            gpu_evidence: (0..n).map(|i| evidence(i, MAX_REPORT_BYTES, MAX_CHAIN_BYTES)).collect(),
        };
        let set = maximal(MAX_EVIDENCES);
        let got = check(&set, TeeType::TdxWithNvidiaGpu, true, nonce, enclave).expect("the maximal set");
        assert_eq!(u64::try_from(got.count()).ok(), max["count"].as_u64());
        assert_eq!(hex(got.digest()), text(max, "evidence_digest"));
        let ud = gpu_binding::attest_user_data_with_gpu(nonce, enclave, &key_of(base), got.digest());
        assert_eq!(hex(&ud), text(max, "user_data_hex"));

        let mut more = set.clone();
        more.gpu_evidence[3] = evidence(3, MAX_REPORT_BYTES + 1, MAX_CHAIN_BYTES);
        assert_eq!(check(&more, TeeType::TdxWithNvidiaGpu, true, nonce, enclave), Err(Refusal::ReportSize { position: 3 }));
        let mut more = set.clone();
        more.gpu_evidence[15] = evidence(15, MAX_REPORT_BYTES, MAX_CHAIN_BYTES + 1);
        assert_eq!(check(&more, TeeType::TdxWithNvidiaGpu, true, nonce, enclave), Err(Refusal::ChainSize { position: 15 }));
        assert_eq!(
            check(&maximal(MAX_EVIDENCES + 1), TeeType::TdxWithNvidiaGpu, true, nonce, enclave),
            Err(Refusal::TooMany { count: MAX_EVIDENCES + 1 })
        );
        let mut long = set.clone();
        long.gpu_evidence[0].report = "A".repeat(MAX_REPORT_CHARS + 1);
        assert_eq!(check(&long, TeeType::TdxWithNvidiaGpu, true, nonce, enclave), Err(Refusal::ReportSize { position: 0 }));
        let mut long = set;
        long.gpu_evidence[0].cert_chain = "A".repeat(MAX_CHAIN_CHARS + 1);
        assert_eq!(check(&long, TeeType::TdxWithNvidiaGpu, true, nonce, enclave), Err(Refusal::ChainSize { position: 0 }));
    }

    /// The declared nonce is compared with the derived one and carried no
    /// further: a neighbour's is refused, and an admitted set's digest is
    /// the one of its bytes alone.
    #[test]
    fn the_declared_nonce_is_compared_and_never_used() {
        let base = accepted("synthetic_two_gpus")["body"].clone();
        let (nonce, enclave) = (text(&base, "server_nonce").as_bytes(), enclave_of(&base));
        let co = co_of(&base);
        let got = check(&co, TeeType::SevSnpWithNvidiaGpu, true, nonce, enclave).expect("admitted");
        let owned: Vec<(u8, Vec<u8>, Vec<u8>)> = co
            .gpu_evidence
            .iter()
            .map(|e| {
                (
                    e.index,
                    crate::crypto::base64url_decode(&e.report).expect("report"),
                    crate::crypto::base64url_decode(&e.cert_chain).expect("chain"),
                )
            })
            .collect();
        let refs: Vec<EvidenceRef<'_>> =
            owned.iter().map(|(i, r, c)| EvidenceRef { index: *i, report: r, cert_chain: c }).collect();
        assert_eq!(*got.digest(), gpu_binding::evidence_digest(&refs).expect("small"));
        let mut other = co.clone();
        other.gpu_evidence[1].nonce = gpu_binding::gpu_nonce_hex(nonce, Uuid::from_u128(1));
        assert_eq!(
            check(&other, TeeType::SevSnpWithNvidiaGpu, true, nonce, enclave),
            Err(Refusal::NonceNotDerived { position: 1 })
        );
        let mut other = co;
        other.gpu_evidence[0].nonce = gpu_binding::gpu_nonce_hex(b"another server nonce", enclave);
        assert_eq!(
            check(&other, TeeType::SevSnpWithNvidiaGpu, true, nonce, enclave),
            Err(Refusal::NonceNotDerived { position: 0 })
        );
    }

    /// Unknown keys and an index outside a `u8` are refused by serde, never
    /// ignored; the accepted bodies read.
    #[test]
    fn no_field_of_a_gpu_evidence_is_ignored() {
        let f = fixture();
        let cases = f["unreadable"].as_array().expect("unreadable");
        assert!(cases.len() >= 5);
        for case in cases {
            let read = serde_json::from_value::<CoAttestation>(case["body"]["co_attestation"].clone());
            assert!(read.is_err(), "{}: read as {read:?}", case["name"]);
        }
        for case in f["accepted"].as_array().expect("accepted") {
            let co = co_of(&case["body"]);
            assert_eq!(serde_json::to_value(&co).expect("JSON"), case["body"]["co_attestation"]);
        }
    }

    /// Only the two composites admit GPU evidence. The types listed are the
    /// ones every lot keeps (B300-07/08 removes four GPU-only types).
    #[test]
    fn only_the_two_composites_admit_gpu_evidence() {
        assert!(admits_gpu_evidence(TeeType::SevSnpWithNvidiaGpu));
        assert!(admits_gpu_evidence(TeeType::TdxWithNvidiaGpu));
        for tee in [TeeType::SevSnp, TeeType::Tdx, TeeType::NvidiaB300Cc, TeeType::AmdMi300x] {
            assert!(!admits_gpu_evidence(tee), "{tee}");
        }
    }

    /// Each sentence names the position and the bound it applies, written
    /// from the constants, and none repeats a byte of the evidence.
    #[test]
    fn refusal_sentences_state_the_position_and_the_bound() {
        let at = |r: Refusal| r.to_string();
        assert!(at(Refusal::TooMany { count: 17 }).contains("holds 17 evidences, at most 16"));
        assert!(at(Refusal::KeyMissing).contains("encryption_pubkey"));
        assert!(at(Refusal::NotComposite).contains("SEV_SNP_WITH_NVIDIA_GPU or TDX_WITH_NVIDIA_GPU"));
        assert!(at(Refusal::IndexOrder { position: 3, index: 2, previous: 5 })
            .starts_with("gpu_evidence[3]: index 2 does not follow 5"));
        assert!(at(Refusal::ArchUnknown { position: 3 }).starts_with("gpu_evidence[3]: arch must be BLACKWELL"));
        assert!(at(Refusal::NonceFormat { position: 3 }).contains("64 lowercase hexadecimal"));
        let report = at(Refusal::ReportSize { position: 3 });
        assert!(report.starts_with("gpu_evidence[3].report") && report.contains("1 to 12288 bytes"), "{report}");
        assert!(report.contains("at most 16384 characters"), "{report}");
        let chain = at(Refusal::ChainSize { position: 3 });
        assert!(chain.starts_with("gpu_evidence[3].cert_chain") && chain.contains("1 to 9216 bytes"), "{chain}");
        assert!(chain.contains("at most 12288 characters"), "{chain}");
        for r in [Refusal::ReportEncoding { position: 3 }, Refusal::ChainEncoding { position: 3 }] {
            assert!(at(r).contains("canonical base64url without padding"), "{r}");
        }
        assert!(at(Refusal::NonceNotDerived { position: 3 }).starts_with("gpu_evidence[3]: nonce is not"));
    }

    /// `Debug` of an evidence prints its lengths, never its bytes.
    #[test]
    fn the_debug_of_an_evidence_prints_no_evidence_bytes() {
        let co = co_of(&accepted("blackwell_gb100_two_gpus")["body"]);
        let printed = format!("{co:?}");
        for e in &co.gpu_evidence {
            assert!(!printed.contains(&e.report[..64]), "a report printed");
            assert!(!printed.contains(&e.cert_chain[..64]), "a chain printed");
            assert!(printed.contains(&format!("report_chars: {}", e.report.len())), "{printed}");
        }
        let (_, decoded) = decode(&co, text(&accepted("blackwell_gb100_two_gpus"), "gpu_nonce_hex"))
            .expect("the case decodes");
        let printed = format!("{decoded:?}");
        assert!(printed.contains(&format!("report_bytes: {}", decoded[0].report.len())), "{printed}");
        assert!(!printed.contains("BEGIN CERTIFICATE"), "a chain printed: {printed}");
    }

    /// B300-13: `decode`, verifier-svc's reading, applies `check`'s rules 3
    /// to 5 against the GPU nonce it is given: every accepted case decodes
    /// to the bytes `check` digests, under the architecture it admits; every
    /// refused case whose rule is not the type's or the key's is refused by
    /// the same rule; a GPU nonce that is not 64 lowercase hex characters is
    /// refused at position 0.
    #[test]
    fn decode_applies_checks_rules_against_the_given_nonce() {
        for case in fixture()["accepted"].as_array().expect("accepted") {
            let body = &case["body"];
            let co = co_of(body);
            let (arch, decoded) =
                decode(&co, text(case, "gpu_nonce_hex")).unwrap_or_else(|r| panic!("{}: {r}", case["name"]));
            assert_eq!(arch, GpuArch::Blackwell);
            assert_eq!(decoded.len(), co.gpu_evidence.len());
            for (d, e) in decoded.iter().zip(&co.gpu_evidence) {
                assert_eq!(d.index, e.index);
                assert_eq!(d.report, crate::crypto::base64url_decode(&e.report).expect("base64url"));
                assert_eq!(d.cert_chain, crate::crypto::base64url_decode(&e.cert_chain).expect("base64url"));
            }
            let refs: Vec<EvidenceRef<'_>> = decoded
                .iter()
                .map(|d| EvidenceRef { index: d.index, report: &d.report, cert_chain: &d.cert_chain })
                .collect();
            let digest = gpu_binding::evidence_digest(&refs).expect("within the bounds");
            assert_eq!(hex(&digest), text(case, "evidence_digest"), "{}", case["name"]);
            let upper = text(case, "gpu_nonce_hex").to_uppercase();
            assert_eq!(decode(&co, &upper), Err(Refusal::NonceFormat { position: 0 }));
            assert_eq!(decode(&co, &upper[..63]), Err(Refusal::NonceFormat { position: 0 }));
        }
        let mut compared = 0;
        for case in fixture()["refused"].as_array().expect("refused") {
            let name = text(case, "refusal");
            if matches!(name, "not_composite" | "key_missing") {
                continue;
            }
            let body = &case["body"];
            let derived = gpu_binding::gpu_nonce_hex(text(body, "server_nonce").as_bytes(), enclave_of(body));
            let got = decode(&co_of(body), &derived).map(|_| ());
            assert_eq!(got.map_err(Refusal::as_str), Err(name), "{}", case["name"]);
            compared += 1;
        }
        assert!(compared >= 30, "{compared}");
    }

    /// B300-13: a composite attestation without GPU evidence has this
    /// sentence, written here; no other type has one; the list the discovery
    /// document reads is the two composites.
    #[test]
    fn missing_names_the_composites_only() {
        assert_eq!(
            missing(TeeType::SevSnpWithNvidiaGpu).as_deref(),
            Some(
                "a TEE type with an NVIDIA GPU is attested only with the evidence of its GPUs: \
                 SEV_SNP_WITH_NVIDIA_GPU sent no co_attestation"
            )
        );
        assert_eq!(
            missing(TeeType::TdxWithNvidiaGpu).as_deref(),
            Some(
                "a TEE type with an NVIDIA GPU is attested only with the evidence of its GPUs: \
                 TDX_WITH_NVIDIA_GPU sent no co_attestation"
            )
        );
        for tee in [
            TeeType::SevSnp,
            TeeType::Tdx,
            TeeType::NvidiaB300Cc,
            TeeType::AmdMi300x,
        ] {
            assert_eq!(missing(tee), None, "{tee}");
        }
        assert_eq!(COMPOSITES, [TeeType::SevSnpWithNvidiaGpu, TeeType::TdxWithNvidiaGpu]);
        for tee in COMPOSITES {
            assert!(admits_gpu_evidence(tee), "{tee}");
        }
    }
}
