//! # oCCAM NVIDIA GPU evidence
//!
//! A Rust port of the evidence half of NVIDIA's local GPU verifier: the SPDM
//! report a GPU signs, its opaque data, its device certificate chain to the
//! pinned NVIDIA root, and the FWID binding the report to the chain. Route B of
//! the confidential AI specification (`docs/specs/confidential-ai-b300.html`,
//! lot B300-21, first half).
//!
//! ## Where it comes from
//!
//! A port, never a re-derivation (CLAUDE.md, "The corollary"): every parser
//! cites the file and line of libnvat 2.0.0 (NVIDIA attestation-sdk, commit
//! `11b2bfeb42a1158aa08744603ecb239ccb3d2265`, `nv-attestation-sdk-cpp/`) it
//! ports, checked against nv-local-gpu-verifier 2.7.3 (NVIDIA nvtrust, commit
//! `858ada9a17f58c482f578414ea2455498fa51e17`). Each step is tested on NVIDIA's
//! published vectors, committed under `tests/fixtures/nvidia/` with their
//! licences and a provenance manifest.
//!
//! | NVIDIA file | Module |
//! |---|---|
//! | `src/spdm/spdm_req.cpp`, `spdm_resp.cpp`, `spdm_measurement_records.cpp` | [`spdm`] |
//! | `src/spdm/spdm_opaque_data_parser.cpp`, `src/gpu/spdm/gpu_opaque_data_parser.cpp`, `src/gpu/evidence.cpp:397-647` | [`opaque`] |
//! | `src/nv_x509.cpp` (chain, signature, hwmodel, serial), `src/internal/certs.h` | [`chain`], [`anchors`] |
//! | `src/nv_x509.cpp:851-942`, `src/dice_tcb_info.cpp` | [`fwid`] |
//! | `src/gpu/evidence.cpp:228-395`, `src/gpu/blackwell_fsp.cpp`, `src/gpu/verify.cpp:45-53` | [`evidence`] |
//! | `src/rim.cpp:98-202, 310-454, 484-549, 688-760`, `src/internal/certs.h:22-35` (B300-22) | [`rim`], [`anchors`] |
//! | xmlsec's C14N (`src/rim.cpp:204-250`): the W3C standard, not NVIDIA code (B300-22) | [`c14n`] |
//! | `src/nv_ocsp.cpp:160-531, 663-686`, `include/nv_attestation/nv_ocsp.h:59-61, 105`, `src/nv_x509.cpp:507-620` (B300-22) | [`ocsp`] |
//! | `src/gpu/verify.cpp:122-160, 287-434, 477-544` (B300-22) | [`measurements`] |
//!
//! ## The order of the checks
//!
//! [`evidence::appraise`]: the size bounds of NVML's buffers; the chain read,
//! exactly five certificates, the fifth replaced by the pinned root; every link
//! validated; the report's ECDSA P-384 signature under the leaf key, before any
//! byte of the report is parsed; the SPDM request and response; the opaque
//! data; the declared architecture against the chip; the request nonce against
//! the one the caller chose; the FWID; the fields a GSP report must carry.
//!
//! ## The RIMs and OCSP (B300-22, 2026-10-15)
//!
//! [`rim::appraise_rim`] reads a RIM (the RIM service's JSON or the XML),
//! checks its closed structure, its chain to the pinned NVIDIA CoRIM signing
//! root, its reference digest over the document canonicalised by [`c14n`]
//! and its ECDSA P-384 signature, and reads its version and reference values
//! out of the signed bytes; [`ocsp`] builds a request with a nonce and
//! verifies an answer (responder, signature, CertID, window, nonce),
//! certificateHold told apart from a revocation (Q-13);
//! [`measurements::compare`] holds a report's measurements to the two RIMs.
//!
//! ## What it does not do
//!
//! No network, no cache, no clock (the caller gives the time) and no policy
//! verdict: an [`evidence::Appraisal`], a [`rim::RimAppraisal`], an
//! [`ocsp::OcspAnswer`] and a [`measurements::MeasurementOutcome`] say what
//! verified material states, not whether it is acceptable. verifier-svc's
//! route B (`local_route.rs`) fetches the RIMs and the OCSP answers, and
//! `occam_shared::gpu_tcb` gives the verdict.
//!
//! ## Who calls it
//!
//! verifier-svc, and no other crate, depends on it since B300-21b
//! (2026-10-14): its module `gpu_local` appraises a `co_attestation` through
//! [`evidence::appraise`], and its start reads [`anchors::device_root`].
//! Since B300-22 (2026-10-15) its route B (`local_route.rs`, selected by
//! `OCCAM_GPU_ROUTE=local`) calls every module of this crate for a composite
//! attestation. The test `only_verifier_svc_depends_on_this_crate` holds the
//! list of dependents.
#![deny(clippy::all, clippy::pedantic, unsafe_code)]
// Lint policy, matching verifier-svc and occam-shared (control-plane/verifier-svc/src/main.rs:14-29):
//
// `nursery` is warn, not deny: its contents change between clippy releases.
// `doc_markdown` wants backticks around every identifier in prose dense with
// protocol names (SPDM, NVDAOD, DiceTcbInfo); no reader benefits.
#![warn(clippy::nursery)]
#![allow(clippy::doc_markdown)]
#![deny(missing_docs, rust_2018_idioms)]
#![allow(clippy::redundant_pub_crate, clippy::module_name_repetitions)]

pub mod anchors;
pub mod c14n;
pub mod chain;
pub mod evidence;
pub mod fwid;
pub mod measurements;
pub mod ocsp;
pub mod opaque;
pub mod refusal;
pub mod rim;
pub mod spdm;

#[cfg(test)]
mod vectors;

pub use chain::ChainVerdict;
pub use evidence::{appraise, device_chain_verdict, Appraisal, Architecture, Evidence, Responder};
pub use opaque::GpuMode;
pub use refusal::Refusal;

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    const SOURCES: [(&str, &str); 13] = [
        ("lib.rs", include_str!("lib.rs")),
        ("anchors.rs", include_str!("anchors.rs")),
        ("c14n.rs", include_str!("c14n.rs")),
        ("chain.rs", include_str!("chain.rs")),
        ("evidence.rs", include_str!("evidence.rs")),
        ("fwid.rs", include_str!("fwid.rs")),
        ("measurements.rs", include_str!("measurements.rs")),
        ("ocsp.rs", include_str!("ocsp.rs")),
        ("opaque.rs", include_str!("opaque.rs")),
        ("refusal.rs", include_str!("refusal.rs")),
        ("rim.rs", include_str!("rim.rs")),
        ("spdm.rs", include_str!("spdm.rs")),
        ("vectors.rs", include_str!("vectors.rs")),
    ];
    const MANIFEST: &str = include_str!("../Cargo.toml");
    /// Every other member of the workspace, and the workspace itself.
    const MEMBERS: [(&str, &str); 10] = [
        ("Cargo.toml", include_str!("../../../Cargo.toml")),
        ("control-plane/shared", include_str!("../../shared/Cargo.toml")),
        ("control-plane/enrollment-svc", include_str!("../../enrollment-svc/Cargo.toml")),
        ("control-plane/verifier-svc", include_str!("../../verifier-svc/Cargo.toml")),
        ("control-plane/policy-engine", include_str!("../../policy-engine/Cargo.toml")),
        ("control-plane/api-gw", include_str!("../../api-gw/Cargo.toml")),
        ("control-plane/audit-svc", include_str!("../../audit-svc/Cargo.toml")),
        ("data-plane/occam-agent", include_str!("../../../data-plane/occam-agent/Cargo.toml")),
        ("data-plane/occam-nvml", include_str!("../../../data-plane/occam-nvml/Cargo.toml")),
        ("clients/occam-verify", include_str!("../../../clients/occam-verify/Cargo.toml")),
    ];
    const THIS_CRATE: &str = "occam-nvidia-evidence";

    /// The key a manifest line sets, or `None` for a comment, a header or a blank.
    fn key_of(line: &str) -> Option<&str> {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
            return None;
        }
        line.split(['=', ' ', '.', '\t']).next().map(|k| k.trim_matches('"'))
    }

    /// Whether a manifest names `krate` as a dependency, under any table or
    /// renamed with `package = "..."`.
    fn names_dependency(manifest: &str, krate: &str) -> bool {
        let renamed = format!("package = \"{krate}\"");
        manifest
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .any(|l| key_of(l) == Some(krate) || l.contains(&renamed))
    }

    /// The keys of one table of a manifest.
    fn table_keys<'a>(manifest: &'a str, table: &str) -> BTreeSet<&'a str> {
        let mut current = "";
        let mut out = BTreeSet::new();
        for line in manifest.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('[') {
                current = trimmed;
                continue;
            }
            if current == table {
                out.extend(key_of(line));
            }
        }
        out
    }

    /// Whether a source line uses the keyword, outside a comment.
    fn uses_keyword(line: &str, keyword: &str) -> bool {
        let code = line.split("//").next().unwrap_or("");
        code.match_indices(keyword).any(|(at, _)| {
            let before = code[..at].chars().next_back();
            let after = code[at + keyword.len()..].chars().next();
            let ident = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
            !ident(before) && !ident(after)
        })
    }

    #[test]
    fn no_source_file_of_this_crate_contains_unsafe_and_its_manifest_names_only_the_allowed_dependencies() {
        let keyword = ["un", "safe"].concat();
        for (name, source) in SOURCES {
            for (n, line) in source.lines().enumerate() {
                assert!(!uses_keyword(line, &keyword), "{name}:{}: {line}", n + 1);
            }
        }
        assert!(uses_keyword(&format!("let x = {keyword} {{ 1 }};"), &keyword), "the scan sees the keyword");
        assert!(!uses_keyword("#![deny(unsafe_code)]", &keyword));
        assert_eq!(
            table_keys(MANIFEST, "[dependencies]"),
            BTreeSet::from([
                "p384", "x509-cert", "sha2", "thiserror", "roxmltree", "x509-ocsp", "sha1", "base64", "serde_json",
            ]),
            "a new dependency goes through tools/audit-deps.py first (AI-ENG-10)"
        );
        assert_eq!(table_keys(MANIFEST, "[dev-dependencies]"), BTreeSet::from(["hex"]));
    }

    /// verifier-svc depends on this crate since B300-21b (route B); no other
    /// member does. Replaces `no_other_workspace_crate_depends_on_this_one_yet`,
    /// which B300-21b removed as its comment asked.
    #[test]
    fn only_verifier_svc_depends_on_this_crate() {
        // A crate that comes to depend on this one is added here by the lot
        // that makes it, and said in its commit.
        const DEPENDENTS: [&str; 1] = ["control-plane/verifier-svc"];
        // The guard sees a dependency however it is written.
        for written in [
            "[dependencies]\noccam-nvidia-evidence = { path = \"../nvidia-evidence\" }\n",
            "[dev-dependencies]\noccam-nvidia-evidence.path = \"../nvidia-evidence\"\n",
            "[dependencies]\nnv = { package = \"occam-nvidia-evidence\", path = \"../nvidia-evidence\" }\n",
            "[workspace.dependencies]\n\"occam-nvidia-evidence\" = { path = \"control-plane/nvidia-evidence\" }\n",
        ] {
            assert!(names_dependency(written, THIS_CRATE), "{written}");
        }
        assert!(!names_dependency("# occam-nvidia-evidence = { path = \"x\" }\n", THIS_CRATE));
        for (member, manifest) in MEMBERS {
            assert_eq!(
                names_dependency(manifest, THIS_CRATE),
                DEPENDENTS.contains(&member),
                "{member}: depends on {THIS_CRATE} unlike this test says"
            );
        }
    }
}
