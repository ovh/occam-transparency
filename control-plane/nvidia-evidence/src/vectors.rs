//! Test reader for NVIDIA's published vectors (`tests/fixtures/nvidia/`).
//!
//! It unwraps the three envelopes the vectors come in, none of which is the
//! report itself, so this is not a second implementation of an NVIDIA format:
//! the NRAS JSON list (`{arch, nonce, evidence, certificate}`, standard base64,
//! the certificate field being the PEM chain), the CMW collection (base64url
//! without padding, `[media type, payload]` pairs) and the hexadecimal `.txt`
//! samples beside a PEM chain. Provenance, licences and the facts measured on
//! each vector: `tests/fixtures/nvidia/manifest.json`.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde_json::Value;

use crate::evidence::Architecture;

const NVAT_MULTI_GPU_HOPPER: &str = include_str!("../tests/fixtures/nvidia/attestation-sdk/multi_gpu_hopper.json");
const NVAT_HOPPER_EVIDENCE: &str = include_str!("../tests/fixtures/nvidia/attestation-sdk/hopper_evidence.json");
const NVAT_BLACKWELL_REPORT: &str =
    include_str!("../tests/fixtures/nvidia/attestation-sdk/gpu/blackwellAttestationReport.txt");
const NVAT_BLACKWELL_CHAIN: &[u8] = include_bytes!("../tests/fixtures/nvidia/attestation-sdk/gpu/blackwellCertChain.txt");
const NVAT_BLACKWELL_FSP_REPORT: &str =
    include_str!("../tests/fixtures/nvidia/attestation-sdk/gpu/blackwellFspAttestationReport.txt");
const NVAT_BLACKWELL_FSP_CHAIN: &[u8] =
    include_bytes!("../tests/fixtures/nvidia/attestation-sdk/gpu/blackwellFspCertChain.txt");
const NVAT_BLACKWELL_CMW: &str = include_str!("../tests/fixtures/nvidia/attestation-sdk/blackwell_evidence.cmw.json");
const NVAT_BLACKWELL_FSP_CMW: &str =
    include_str!("../tests/fixtures/nvidia/attestation-sdk/blackwell_fsp_evidence.cmw.json");
const NVAT_RUBIN_CMW: &str = include_str!("../tests/fixtures/nvidia/attestation-sdk/rubin_evidence.cmw.json");
const NVTRUST_PPCIE: &str = include_str!("../tests/fixtures/nvidia/nvtrust/ppcie-verifier-sdk-cpp/tests/data/gpu_evidence.json");
const NVTRUST_HOPPER_REPORT: &str =
    include_str!("../tests/fixtures/nvidia/nvtrust/local_gpu_verifier/samples/hopperAttestationReport.txt");
const NVTRUST_HOPPER_CHAIN: &[u8] =
    include_bytes!("../tests/fixtures/nvidia/nvtrust/local_gpu_verifier/samples/hopperCertChain.txt");

/// The request nonce of the hexadecimal samples, which carry no nonce beside
/// the report: read from their request on 2026-10-12 and written in the
/// manifest. The two `.txt` GSP samples share it.
pub const SAMPLE_GSP_NONCE: &str = "931d8dd0add203ac3d8b4fbde75e115278eefcdceac5b87671a748f32364dfcb";
/// The request nonce of the Blackwell FSP sample, measured the same way.
pub const SAMPLE_FSP_NONCE: &str = "d42a0594c5cd5743ee08fe5ec3cf884b1fac4f106879cda98b7d1c51652b04b7";

/// One piece of published evidence.
#[derive(Debug, Clone)]
pub struct Vector {
    /// Where it comes from, for assertion messages.
    pub name: &'static str,
    /// The architecture its envelope declares, if any.
    pub arch: Architecture,
    /// The attestation report: request, response, signature.
    pub report: Vec<u8>,
    /// The PEM chain.
    pub chain: Vec<u8>,
    /// The nonce the envelope declares beside the report, if any. `appraise`
    /// never reads it.
    pub declared_nonce: Option<[u8; 32]>,
    /// The VBIOS version the envelope writes beside the report, if any.
    pub declared_vbios: Option<String>,
}

fn nonce_of(bytes: &[u8]) -> [u8; 32] {
    bytes.try_into().expect("a 32-byte nonce")
}

/// The expected nonce for a vector: the one its envelope declares, or the
/// manifest's for the `.txt` samples.
pub fn hex_nonce(hex_str: &str) -> [u8; 32] {
    nonce_of(&hex::decode(hex_str).expect("hex"))
}

fn nras_list(name: &'static str, json: &str) -> Vec<Vector> {
    let list: Vec<Value> = serde_json::from_str(json).expect("a JSON list");
    list.iter()
        .map(|e| Vector {
            name,
            arch: e["arch"].as_str().expect("arch").parse().expect("a known architecture"),
            report: STANDARD.decode(e["evidence"].as_str().expect("evidence")).expect("base64"),
            chain: STANDARD.decode(e["certificate"].as_str().expect("certificate")).expect("base64"),
            declared_nonce: e["nonce"].as_str().map(hex_nonce),
            declared_vbios: e["vbios_version"].as_str().map(str::to_string),
        })
        .collect()
}

fn cmw(name: &'static str, json: &str, arch: Architecture) -> Vector {
    let doc: Value = serde_json::from_str(json).expect("a CMW collection");
    let gpu = &doc["gpu_0"];
    let payload = |pair: &Value, media: &str| {
        assert_eq!(pair[0].as_str(), Some(media), "{name}: media type");
        URL_SAFE_NO_PAD.decode(pair[1].as_str().expect("payload")).expect("base64url")
    };
    let nonce = doc.get("nonce").or_else(|| gpu.get("nonce"));
    Vector {
        name,
        arch,
        report: payload(&gpu["evidence"], "application/vnd.nvidia.spdm-measurement-transcript"),
        chain: payload(&gpu["certificate"], "application/vnd.nvidia.pem-cert-chain"),
        declared_nonce: nonce.map(|n| nonce_of(&payload(n, "application/octet-stream"))),
        declared_vbios: None,
    }
}

fn sample(name: &'static str, arch: Architecture, report_hex: &str, chain: &[u8]) -> Vector {
    Vector {
        name,
        arch,
        report: hex::decode(report_hex.trim()).expect("hexadecimal report"),
        chain: chain.to_vec(),
        declared_nonce: None,
        declared_vbios: None,
    }
}

/// attestation-sdk `common-test-data/serialized_test_evidence/multi_gpu_hopper.json`: 4 Hopper, driver 590.12.
pub fn nvat_multi_gpu_hopper() -> Vec<Vector> {
    nras_list("attestation-sdk multi_gpu_hopper.json", NVAT_MULTI_GPU_HOPPER)
}

/// attestation-sdk `common-test-data/serialized_test_evidence/hopper_evidence.json`: 1 Hopper.
pub fn nvat_hopper_evidence() -> Vec<Vector> {
    nras_list("attestation-sdk hopper_evidence.json", NVAT_HOPPER_EVIDENCE)
}

/// nvtrust `ppcie-verifier-sdk-cpp/tests/data/gpu_evidence.json`: 8 Hopper, driver 590.12.
pub fn nvtrust_ppcie() -> Vec<Vector> {
    nras_list("nvtrust gpu_evidence.json", NVTRUST_PPCIE)
}

/// nvtrust `local_gpu_verifier/src/verifier/samples/hopper*.txt`: Hopper, driver 550.90.07.
pub fn hopper_550() -> Vector {
    sample("nvtrust hopperAttestationReport.txt", Architecture::Hopper, NVTRUST_HOPPER_REPORT, NVTRUST_HOPPER_CHAIN)
}

/// attestation-sdk `unit-tests/testdata/sample_attestation_data/gpu/blackwell*.txt`: GB100 GSP.
pub fn blackwell_gsp() -> Vector {
    sample("attestation-sdk blackwellAttestationReport.txt", Architecture::Blackwell, NVAT_BLACKWELL_REPORT, NVAT_BLACKWELL_CHAIN)
}

/// attestation-sdk `.../gpu/blackwellFsp*.txt`: GB100 FSP, empty opaque data.
pub fn blackwell_fsp() -> Vector {
    sample(
        "attestation-sdk blackwellFspAttestationReport.txt",
        Architecture::Blackwell,
        NVAT_BLACKWELL_FSP_REPORT,
        NVAT_BLACKWELL_FSP_CHAIN,
    )
}

/// attestation-sdk `common-test-data/cmw/blackwell_evidence.cmw.json`.
pub fn blackwell_gsp_cmw() -> Vector {
    cmw("attestation-sdk blackwell_evidence.cmw.json", NVAT_BLACKWELL_CMW, Architecture::Blackwell)
}

/// attestation-sdk `.../sample_attestation_data/blackwell_fsp_evidence.cmw.json`.
pub fn blackwell_fsp_cmw() -> Vector {
    cmw("attestation-sdk blackwell_fsp_evidence.cmw.json", NVAT_BLACKWELL_FSP_CMW, Architecture::Blackwell)
}

/// attestation-sdk `.../sample_attestation_data/rubin_evidence.cmw.json`: GR100, NVDAOD opaque data.
pub fn rubin_cmw() -> Vector {
    cmw("attestation-sdk rubin_evidence.cmw.json", NVAT_RUBIN_CMW, Architecture::Rubin)
}

/// Every committed vector: 19 reports, 8 + 4 + 1 + 1 Hopper, 2 + 2 Blackwell, 1 Rubin.
pub fn all() -> Vec<Vector> {
    let mut out = nvtrust_ppcie();
    out.extend(nvat_multi_gpu_hopper());
    out.extend(nvat_hopper_evidence());
    out.extend([
        hopper_550(),
        blackwell_gsp(),
        blackwell_gsp_cmw(),
        blackwell_fsp(),
        blackwell_fsp_cmw(),
        rubin_cmw(),
    ]);
    out
}

// ---------------------------------------------------------------------------
// B300-22: the collateral captured on 2026-10-15 and the route B test
// vectors, read at run time (`tests/fixtures/nvidia/collateral-20261015/`,
// `tests/fixtures/nvidia/local-route/`).
// ---------------------------------------------------------------------------

/// The NRAS capture of 2026-10-12: its request, which carries the 8 GPUs'
/// evidence and chains.
const NRAS_CAPTURE_REQUEST: &str = include_str!("../tests/fixtures/nvidia/nras-capture-20261012/request-20261012T083922Z.json");

/// The bytes of a fixture, `rel` under `tests/fixtures/nvidia/`.
pub fn fixture_bytes(rel: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nvidia").join(rel);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// A real RIM's XML: a RIM service answer (`.json`) unwrapped, else the file.
pub fn real_rim_xml(rel: &str) -> String {
    let bytes = fixture_bytes(rel);
    if std::path::Path::new(rel).extension().is_some_and(|e| e == "json") {
        let doc: Value = serde_json::from_slice(&bytes).expect("JSON");
        let rim = STANDARD.decode(doc["rim"].as_str().expect("a rim")).expect("base64");
        String::from_utf8(rim).expect("UTF-8")
    } else {
        String::from_utf8(bytes).expect("UTF-8")
    }
}

/// The capture's manifest.
pub fn collateral_manifest() -> Value {
    serde_json::from_slice(&fixture_bytes("collateral-20261015/manifest.json")).expect("JSON")
}

/// What the route B test vectors are named to give.
pub fn local_route_expected() -> Value {
    serde_json::from_slice(&fixture_bytes("local-route/expected.json")).expect("JSON")
}

/// The NRAS capture's 8 Hopper evidences of 2026-10-12, driver 590.12.
pub fn nras_capture() -> Vec<Vector> {
    nras_list("nras capture 2026-10-12", &{
        let doc: Value = serde_json::from_str(NRAS_CAPTURE_REQUEST).expect("JSON");
        let nonce = doc["nonce"].as_str().expect("nonce").to_owned();
        let list: Vec<Value> = doc["evidence_list"]
            .as_array()
            .expect("a list")
            .iter()
            .map(|e| {
                serde_json::json!({
                    "arch": doc["arch"], "nonce": nonce, "evidence": e["evidence"], "certificate": e["certificate"],
                })
            })
            .collect();
        serde_json::to_string(&list).expect("JSON")
    })
}

/// Every device chain whose OCSP answers the capture holds: the Hopper
/// sample's, the GB100 GSP report's and the NRAS capture's eight.
pub fn all_device_chain_pems() -> Vec<Vec<u8>> {
    let mut out = vec![hopper_550().chain, blackwell_gsp().chain];
    out.extend(nras_capture().into_iter().map(|v| v.chain));
    out
}

/// The certificates of a RIM's `KeyInfo`.
pub fn rim_certificates(xml: &str) -> Vec<x509_cert::Certificate> {
    crate::rim::certificates_of(xml)
}
