//! The CPU-GPU binding: what ties a GPU's evidence to the CPU quote of the
//! same attestation (B300-04).
//!
//! # The problem this closes
//!
//! The co-attestation code this replaces (`verifier-svc/src/co_attestation.rs`,
//! removed by B300-03) had the CPU quote commit to a *preliminary* GPU report
//! that was never transmitted, and then compared fields of the request with
//! each other, never with the quote that had actually been verified. A GPU
//! report could be lifted from one attestation and attached to another, and
//! nothing the verifier held could tell. The binding below is the target
//! design of the specification (`docs/specs/confidential-ai-b300.html`,
//! section 3, AI-BIND-01 to 05): the CPU quote commits to the exact set of
//! GPU evidence the service receives, and every GPU report commits to a nonce
//! derived from the service's own nonce, spent once.
//!
//! # Why this is a module
//!
//! For the reason [`crate::attest_binding`] is: the agent builds the binding
//! and the service recomputes it, and the recurring defect of this repository
//! is two ends that agree on a value and differ on its shape. So the three
//! rules live here, once; `occam.gpu_binding` in the Python SDK is the
//! independent half, written from the description, and both read
//! `control-plane/shared/tests/fixtures/gpu_binding.json`, whose vectors
//! `tools/testdata/gpu-binding-vectors.py` computed outside both.
//!
//! # What is bound
//!
//! ```text
//! gpu_nonce       = SHA256("occam/gpu-nonce/v1\0" ‖ server_nonce ‖ enclave_id)
//! evidence_digest = SHA256("occam/gpu-evidence/v1\0" ‖ u32_be(n)
//!                          ‖ for each evidence, in the order sent:
//!                             u8(index) ‖ u32_be(len report) ‖ report
//!                             ‖ u32_be(len chain) ‖ chain)
//! user_data       = attest_user_data(server_nonce, enclave_id)[..32]
//!                   ‖ SHA256("occam/attest-gpu/v1\0" ‖ encryption_pubkey ‖ evidence_digest)
//! REPORT_DATA     = SHA256(user_data) ‖ 0^32        (quote_report_data, unchanged)
//! gpu_id          = UUID v8 over SHA256("occam/gpu-id/v1\0" ‖ enclave_id ‖ u8(index))[..16]
//! ```
//!
//! - `server_nonce` is the **base64url text** `POST /v1/nonce` returned, as
//!   in [`crate::attest_binding`] (C-07): never its decoded bytes.
//! - One `gpu_nonce` for every GPU of an attestation (AI-EVD-02, Q-08): NRAS
//!   takes one nonce per request and a list of evidences, and the whole set
//!   is committed by the CPU quote, so a swap of two reports inside the set
//!   changes the digest. NRAS receives the nonce as 64 lowercase hex
//!   characters ([`gpu_nonce_hex`]) and answers `eat_nonce` in that form.
//! - The nonce a GPU report binds is the SPDM **request** nonce, bytes 4 to
//!   36 of the report, common to every GPU of the set; each GPU carries its
//!   own response nonce besides (C-35). The real Hopper capture of
//!   2026-10-12 carries the request's nonce there, which the tests check.
//! - The digest covers the **decoded** bytes NVML returns: the report
//!   (`attestationReport[..attestationReportSize]`) and the certificate chain
//!   (`attestationCertChain[..attestationCertChainSize]`, PEM), never their
//!   base64 on the wire. Every field is length-prefixed, as
//!   [`crate::measurement`]'s encoding is, so no byte can move between two
//!   fields without changing it.
//! - The first half of `user_data` is today's CPU binding, unchanged; the
//!   second is never [`crate::attest_binding::attest_user_data_with_key`]'s
//!   tail, which stays for a CPU-only attestation (AI-BIND-03).
//! - `gpu_id` is opaque to the GPU's hardware identity (AI-SEC-06): it is
//!   derived from the enclave and the index only, so it is stable for a pair
//!   (enclave, index) and a Relying Party that knows the enclave can compute
//!   it, by design; it says nothing of the serial number or the chip.
//!
//! # What this module does not check
//!
//! It refuses nothing but a length a `u32` cannot carry. An empty list has a
//! digest; duplicate indices, an evidence count or size beyond the bounds of
//! decision D12, a missing encryption key (D13) are refused by the caller
//! before it calls [`evidence_digest`] (B300-05), not here.
//!
//! # Callers
//!
//! api-gw's `/v1/attest` since B300-05: [`crate::gpu_evidence::check`] calls
//! [`evidence_digest`] on the decoded evidences once their bounds hold, and
//! `expected_binding` recomputes `user_data` with
//! [`attest_user_data_with_gpu`] from the nonce it issued and spent, and
//! sends [`gpu_nonce_hex`] to verifier-svc in the body; the agent since
//! B300-06 derives [`gpu_nonce`] and hands it to its GPU collector, declares
//! [`gpu_nonce_hex`] in each evidence and commits its quote with
//! [`attest_user_data_with_gpu`] (`bootstrap::attestation`, after
//! `gpu_evidence::check`); the NVML collector of B300-16b asks for each
//! report with `device.attestation_report(&gpu_nonce(..))`, whose
//! `&[u8; CC_GPU_CEC_NONCE_SIZE]` parameter holds [`GPU_NONCE_LEN`] to
//! NVML's nonce size at compile time (occam-shared does not depend on
//! occam-nvml); verifier-svc sends [`gpu_nonce_hex`] to NRAS (B300-13); the
//! result's `gpu_claims` name [`gpu_id`] (B300-09).
//!
//! Written 2026-10-13 (B300-04); built and tested in WSL, not built on the
//! server; called by api-gw through `gpu_evidence` since B300-05, and by the
//! agent since B300-06.

use sha2::{Digest, Sha256};
use uuid::Uuid;

/// The domain of [`gpu_nonce`].
pub const GPU_NONCE_DOMAIN: &[u8] = b"occam/gpu-nonce/v1\0";
/// The domain of [`evidence_digest`].
pub const EVIDENCE_DOMAIN: &[u8] = b"occam/gpu-evidence/v1\0";
/// The domain of the GPU tail of [`attest_user_data_with_gpu`].
pub const ATTEST_GPU_DOMAIN: &[u8] = b"occam/attest-gpu/v1\0";
/// The domain of [`gpu_id`].
pub const GPU_ID_DOMAIN: &[u8] = b"occam/gpu-id/v1\0";

/// The length of a GPU nonce: `NVML_CC_GPU_CEC_NONCE_SIZE`, 32 bytes, the
/// nonce NVML writes into the SPDM request (Q-22).
pub const GPU_NONCE_LEN: usize = 32;

fn finish(hash: Sha256) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&hash.finalize());
    out
}

/// The nonce every GPU of an attestation is asked to sign:
/// `SHA256("occam/gpu-nonce/v1\0" ‖ server_nonce ‖ enclave_id)`.
///
/// `server_nonce` is the base64url text the service issued, as bytes
/// (`server_nonce.as_bytes()`), exactly as [`crate::attest_binding`] takes
/// it.
#[must_use]
pub fn gpu_nonce(server_nonce: &[u8], enclave_id: Uuid) -> [u8; GPU_NONCE_LEN] {
    let mut nonce_hash = Sha256::new();
    nonce_hash.update(GPU_NONCE_DOMAIN);
    nonce_hash.update(server_nonce);
    nonce_hash.update(enclave_id.as_bytes());
    finish(nonce_hash)
}

/// [`gpu_nonce`] as NRAS takes it and answers it in `eat_nonce`: 64
/// lowercase hexadecimal characters.
#[must_use]
pub fn gpu_nonce_hex(server_nonce: &[u8], enclave_id: Uuid) -> String {
    crate::measurement::hex_lower(&gpu_nonce(server_nonce, enclave_id))
}

/// One GPU's evidence, as the bytes NVML returned them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvidenceRef<'a> {
    /// The GPU's index in the set the agent sends, 0 to 255.
    pub index: u8,
    /// `attestationReport[..attestationReportSize]`, decoded.
    pub report: &'a [u8],
    /// `attestationCertChain[..attestationCertChainSize]` (PEM), decoded.
    pub cert_chain: &'a [u8],
}

/// A length a `u32` prefix cannot carry: an evidence field, or the count of
/// evidences, of 4 GiB or more.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a GPU evidence field of {len} bytes, or a count of {len}, exceeds what a u32 length prefix carries")]
pub struct EvidenceTooLarge {
    /// The length that does not fit.
    pub len: usize,
}

fn be_u32(len: usize) -> Result<[u8; 4], EvidenceTooLarge> {
    u32::try_from(len).map(u32::to_be_bytes).map_err(|_| EvidenceTooLarge { len })
}

/// The digest of a set of GPU evidences, in the order sent:
/// `SHA256("occam/gpu-evidence/v1\0" ‖ u32_be(n) ‖ for each:
/// u8(index) ‖ u32_be(len report) ‖ report ‖ u32_be(len chain) ‖ chain)`.
///
/// Defined for an empty set; the caller refuses one (B300-05).
///
/// # Errors
///
/// [`EvidenceTooLarge`] when the count or a field's length does not fit a
/// `u32`.
pub fn evidence_digest(evidences: &[EvidenceRef<'_>]) -> Result<[u8; 32], EvidenceTooLarge> {
    let mut set_hash = Sha256::new();
    set_hash.update(EVIDENCE_DOMAIN);
    set_hash.update(be_u32(evidences.len())?);
    for e in evidences {
        set_hash.update([e.index]);
        set_hash.update(be_u32(e.report.len())?);
        set_hash.update(e.report);
        set_hash.update(be_u32(e.cert_chain.len())?);
        set_hash.update(e.cert_chain);
    }
    Ok(finish(set_hash))
}

/// The 64 bytes the CPU quote of an attestation with GPU evidence commits to.
///
/// The CPU binding of [`crate::attest_binding::attest_user_data`],
/// unchanged, then `SHA256("occam/attest-gpu/v1\0" ‖ encryption_pubkey ‖
/// evidence_digest)`.
///
/// `encryption_pubkey` is the uncompressed SEC1 point (65 bytes) the agent
/// generated at enrolment. Concatenated without a length, it cannot be
/// confused with the digest: the domain comes first and the digest is the
/// fixed last 32 bytes. The quote engines write
/// [`crate::quote_report_data::for_user_data`] of this block, as for every
/// other `user_data`.
#[must_use]
pub fn attest_user_data_with_gpu(
    server_nonce: &[u8],
    enclave_id: Uuid,
    encryption_pubkey: &[u8],
    evidence_digest: &[u8; 32],
) -> [u8; 64] {
    let mut ud = crate::attest_binding::attest_user_data(server_nonce, enclave_id);
    let mut tail_hash = Sha256::new();
    tail_hash.update(ATTEST_GPU_DOMAIN);
    tail_hash.update(encryption_pubkey);
    tail_hash.update(evidence_digest);
    ud[32..].copy_from_slice(&finish(tail_hash));
    ud
}

/// The opaque identifier of the GPU at `index` in an enclave's set
/// (AI-SEC-06): a version 8 UUID (RFC 9562) over the first 16 bytes of
/// `SHA256("occam/gpu-id/v1\0" ‖ enclave_id ‖ u8(index))`.
///
/// Never the GPU's hardware identity: it is stable for a pair (enclave,
/// index), and computable by whoever knows the enclave.
#[must_use]
pub fn gpu_id(enclave_id: Uuid, index: u8) -> Uuid {
    let mut id_hash = Sha256::new();
    id_hash.update(GPU_ID_DOMAIN);
    id_hash.update(enclave_id.as_bytes());
    id_hash.update([index]);
    let digest = finish(id_hash);
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    uuid::Builder::from_custom_bytes(bytes).into_uuid()
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;

    /// The vectors the SDK's `occam.gpu_binding` tests read too, written by
    /// `tools/testdata/gpu-binding-vectors.py`.
    const FIXTURE: &str = include_str!("../tests/fixtures/gpu_binding.json");
    /// The request NVIDIA's SDK sent NRAS on 2026-10-12, eight Hopper GPUs.
    const CAPTURE: &str = include_str!(
        "../../nvidia-evidence/tests/fixtures/nvidia/nras-capture-20261012/request-20261012T083922Z.json"
    );
    const CAPTURE_PATH: &str =
        "control-plane/nvidia-evidence/tests/fixtures/nvidia/nras-capture-20261012/request-20261012T083922Z.json";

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

    fn id(v: &serde_json::Value) -> Uuid {
        Uuid::parse_str(text(v, "enclave_id")).expect("a UUID")
    }

    fn index(v: &serde_json::Value) -> u8 {
        v["index"].as_u64().and_then(|n| u8::try_from(n).ok()).expect("an index of 0 to 255")
    }

    /// The owned bytes of one `evidence_digest` vector.
    fn evidences(v: &serde_json::Value) -> Vec<(u8, Vec<u8>, Vec<u8>)> {
        v["evidences"]
            .as_array()
            .expect("evidences")
            .iter()
            .map(|e| (index(e), unhex(text(e, "report")), unhex(text(e, "cert_chain"))))
            .collect()
    }

    fn refs(owned: &[(u8, Vec<u8>, Vec<u8>)]) -> Vec<EvidenceRef<'_>> {
        owned.iter().map(|(i, r, c)| EvidenceRef { index: *i, report: r, cert_chain: c }).collect()
    }

    fn digest_of(owned: &[(u8, Vec<u8>, Vec<u8>)]) -> [u8; 32] {
        evidence_digest(&refs(owned)).expect("small fields")
    }

    #[test]
    fn gpu_nonce_matches_the_fixture() {
        let f = fixture();
        assert_eq!(GPU_NONCE_LEN, 32);
        assert_eq!(f["gpu_nonce_len"].as_u64(), Some(32));
        let vectors = f["gpu_nonce"].as_array().expect("gpu_nonce vectors");
        assert!(vectors.len() >= 3);
        for v in vectors {
            let n = text(v, "server_nonce").as_bytes();
            assert_eq!(hex(&gpu_nonce(n, id(v))), text(v, "gpu_nonce"), "{}", text(v, "why"));
            let h = gpu_nonce_hex(n, id(v));
            assert_eq!(h, text(v, "gpu_nonce_hex"), "{}", text(v, "why"));
            assert_eq!(h.len(), 64);
        }
    }

    /// C-07: the nonce enters as the base64url text the service issued, as
    /// in `attest_binding`; a half that hashed the decoded bytes would get
    /// the fixture's `gpu_nonce_of_decoded_bytes`.
    #[test]
    fn the_server_nonce_is_hashed_as_its_text() {
        for v in fixture()["gpu_nonce"].as_array().expect("vectors") {
            let t = text(v, "server_nonce");
            let decoded = crate::crypto::base64url_decode(t).expect("base64url");
            let of_text = gpu_nonce(t.as_bytes(), id(v));
            let of_bytes = gpu_nonce(&decoded, id(v));
            assert_eq!(hex(&of_text), text(v, "gpu_nonce"));
            assert_eq!(hex(&of_bytes), text(v, "gpu_nonce_of_decoded_bytes"));
            assert_ne!(of_text, of_bytes);
        }
    }

    #[test]
    fn a_different_enclave_or_nonce_is_a_different_gpu_nonce() {
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        assert_ne!(gpu_nonce(b"nonce-one", a), gpu_nonce(b"nonce-one", b), "another enclave");
        assert_ne!(gpu_nonce(b"nonce-one", a), gpu_nonce(b"nonce-two", a), "another nonce");
        assert_eq!(gpu_nonce(b"nonce-one", a), gpu_nonce(b"nonce-one", a), "deterministic");
    }

    #[test]
    fn evidence_digest_matches_the_fixture() {
        let vectors = fixture()["evidence_digest"].as_array().expect("vectors").clone();
        assert!(vectors.len() >= 8);
        for v in &vectors {
            assert_eq!(hex(&digest_of(&evidences(v))), text(v, "digest"), "{}", text(v, "why"));
        }
    }

    /// The eight Hopper evidences NVIDIA's SDK sent NRAS on 2026-10-12, as
    /// the bytes NVML returned them (the request's base64 decoded): the
    /// digest is the fixture's, every chain is PEM, and every report carries
    /// the request's nonce at bytes 4 to 36 (C-35).
    #[test]
    fn the_capture_digest_matches_the_fixture() {
        let f = fixture();
        let cap = &f["capture"];
        assert_eq!(text(cap, "file"), CAPTURE_PATH);
        let req: serde_json::Value = serde_json::from_str(CAPTURE).expect("the capture is JSON");
        let request_nonce = unhex(text(&req, "nonce"));
        assert_eq!(text(cap, "spdm_request_nonce"), text(&req, "nonce"));
        let list = req["evidence_list"].as_array().expect("evidence_list");
        assert_eq!(cap["count"].as_u64(), Some(8));
        assert_eq!(list.len(), 8);
        let owned: Vec<(u8, Vec<u8>, Vec<u8>)> = list
            .iter()
            .enumerate()
            .map(|(i, e)| {
                let report = STANDARD.decode(text(e, "evidence")).expect("standard base64");
                let chain = STANDARD.decode(text(e, "certificate")).expect("standard base64");
                assert!(chain.starts_with(b"-----BEGIN CERTIFICATE-----"), "evidence {i}: a PEM chain");
                assert_eq!(&report[4..36], &request_nonce[..], "evidence {i}: the SPDM request nonce");
                (u8::try_from(i).expect("eight"), report, chain)
            })
            .collect();
        let indices: Vec<u64> = owned.iter().map(|(i, _, _)| u64::from(*i)).collect();
        let want: Vec<u64> =
            cap["indices"].as_array().expect("indices").iter().map(|n| n.as_u64().expect("u64")).collect();
        assert_eq!(indices, want);
        assert_eq!(hex(&digest_of(&owned)), text(cap, "digest"));
    }

    /// AI-BIND-02: the order sent is bound.
    #[test]
    fn reordering_two_evidences_changes_the_digest() {
        let a = EvidenceRef { index: 0, report: b"report-a", cert_chain: b"chain-x" };
        let b = EvidenceRef { index: 1, report: b"report-b", cert_chain: b"chain-y" };
        assert_ne!(evidence_digest(&[a, b]), evidence_digest(&[b, a]));
    }

    #[test]
    fn moving_a_byte_between_report_and_chain_changes_the_digest() {
        let one = EvidenceRef { index: 0, report: b"ab", cert_chain: b"c" };
        let other = EvidenceRef { index: 0, report: b"a", cert_chain: b"bc" };
        assert_ne!(evidence_digest(&[one]), evidence_digest(&[other]));
    }

    #[test]
    fn the_index_is_bound() {
        let zero = EvidenceRef { index: 0, report: b"report", cert_chain: b"chain" };
        let one = EvidenceRef { index: 1, ..zero };
        assert_ne!(evidence_digest(&[zero]), evidence_digest(&[one]));
    }

    /// The length prefixes are 32 bits: a longer field is refused, never
    /// truncated into another prefix (a 4 GiB field is not allocated here:
    /// `be_u32` is what `evidence_digest` asks, which the next test holds).
    #[test]
    fn a_length_beyond_u32_is_refused() {
        let max = usize::try_from(u32::MAX).expect("a 64-bit target");
        assert_eq!(be_u32(max), Ok([0xFF; 4]));
        assert_eq!(be_u32(0x0102_0304), Ok([1, 2, 3, 4]));
        let err = be_u32(max + 1).expect_err("refused");
        assert_eq!(err, EvidenceTooLarge { len: max + 1 });
        assert!(err.to_string().contains(&(max + 1).to_string()), "the message names the length");
    }

    /// `evidence_digest` writes each of its three length prefixes (the
    /// count, the report's, the chain's) through `be_u32(..)?`, and no
    /// length any other way: a cast would truncate a 4 GiB field into a
    /// prefix the fixture's lengths, all below 4 GiB, cannot tell apart.
    /// Read from this file's source, since no test allocates 4 GiB.
    #[test]
    fn evidence_digest_prefixes_every_length_through_be_u32() {
        let source = include_str!("gpu_binding.rs");
        let start = source.find("pub fn evidence_digest(").expect("evidence_digest is in this file");
        let len = source[start..].find("\n}").expect("evidence_digest ends with a closing brace");
        let body = &source[start..start + len];
        for prefix in ["be_u32(evidences.len())?", "be_u32(e.report.len())?", "be_u32(e.cert_chain.len())?"] {
            assert_eq!(body.matches(prefix).count(), 1, "evidence_digest writes `{prefix}` once");
        }
        assert_eq!(body.matches("be_u32(").count(), 3, "three length prefixes, each through be_u32");
        for forbidden in ["as u32", "as u16", "as u8", "to_be_bytes", "u32::", "unwrap", "expect("] {
            assert!(!body.contains(forbidden), "evidence_digest writes a length with `{forbidden}`");
        }
    }

    #[test]
    fn user_data_and_report_data_match_the_fixture() {
        let vectors = fixture()["user_data"].as_array().expect("vectors").clone();
        assert!(vectors.len() >= 2);
        for v in &vectors {
            let digest: [u8; 32] = unhex(text(v, "evidence_digest")).try_into().expect("32 bytes");
            let key = unhex(text(v, "encryption_pubkey"));
            let ud = attest_user_data_with_gpu(text(v, "server_nonce").as_bytes(), id(v), &key, &digest);
            assert_eq!(hex(&ud), text(v, "user_data"), "{}", text(v, "why"));
            assert_eq!(hex(&crate::quote_report_data::for_user_data(&ud)), text(v, "report_data"));
            assert_ne!(hex(&ud[32..]), text(v, "keyed_tail_not"), "never the CPU-only keyed tail");
        }
    }

    /// AI-BIND-03: the first half is the CPU binding of today, unchanged.
    #[test]
    fn the_head_is_the_cpu_binding_unchanged() {
        let id = Uuid::from_u128(0x0192_f3a1);
        let ud = attest_user_data_with_gpu(b"a-server-nonce", id, &[0x04; 65], &[9; 32]);
        let cpu = crate::attest_binding::attest_user_data(b"a-server-nonce", id);
        assert_eq!(ud[..32], cpu[..32]);
    }

    #[test]
    fn the_gpu_tail_is_never_the_keyed_tail() {
        let id = Uuid::from_u128(7);
        let (key, other_key) = ([0x04; 65], [0x05; 65]);
        let ud = attest_user_data_with_gpu(b"n", id, &key, &[1; 32]);
        assert_ne!(ud, crate::attest_binding::attest_user_data_with_key(b"n", id, &key));
        assert_ne!(ud, attest_user_data_with_gpu(b"n", id, &key, &[2; 32]), "another digest");
        assert_ne!(ud, attest_user_data_with_gpu(b"n", id, &other_key, &[1; 32]), "another key");
    }

    #[test]
    fn gpu_id_matches_the_fixture_and_is_a_v8_uuid() {
        let vectors = fixture()["gpu_id"].as_array().expect("vectors").clone();
        assert!(vectors.len() >= 5);
        for v in &vectors {
            let g = gpu_id(id(v), index(v));
            assert_eq!(g.to_string(), text(v, "gpu_id"));
            assert_eq!(g.get_version(), Some(uuid::Version::Custom));
            assert_eq!(g.get_variant(), uuid::Variant::RFC4122);
        }
        let e = Uuid::from_u128(42);
        assert_ne!(gpu_id(e, 0), gpu_id(e, 1), "two indices, two identifiers");
        assert_ne!(gpu_id(e, 0), gpu_id(Uuid::from_u128(43), 0), "two enclaves, two identifiers");
    }

    #[test]
    fn the_domains_are_the_fixtures() {
        let f = fixture();
        let d = &f["domains"];
        assert_eq!(hex(GPU_NONCE_DOMAIN), text(d, "gpu_nonce"));
        assert_eq!(hex(EVIDENCE_DOMAIN), text(d, "evidence"));
        assert_eq!(hex(ATTEST_GPU_DOMAIN), text(d, "attest_gpu"));
        assert_eq!(hex(GPU_ID_DOMAIN), text(d, "gpu_id"));
    }
}
