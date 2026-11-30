//! The GPU evidence an attestation carries, collected behind a trait
//! (B300-06).
//!
//! # What this module is
//!
//! The agent's half of the transport `occam_shared::gpu_evidence` defines
//! (B300-05): an enclave of a composite type (`SEV_SNP_WITH_NVIDIA_GPU`,
//! `TDX_WITH_NVIDIA_GPU`, read from the measured profile, decision Q-27)
//! asks a [`GpuEvidenceCollector`] for every GPU's report and certificate
//! chain, signed over the one GPU nonce of the attestation
//! (`gpu_binding::gpu_nonce`, AI-EVD-02), and [`assemble`] turns them into the
//! `co_attestation` `POST /v1/attest` carries, checked by the same function
//! api-gw checks it with (`gpu_evidence::check`) before any quote is taken.
//! The quote then commits to the set through
//! `gpu_binding::attest_user_data_with_gpu` (AI-BIND-03), in
//! `bootstrap::attestation`.
//!
//! # The collector's contract
//!
//! - `Ok(None)`: this collector reads no GPU here. [`WithoutNvml`] always
//!   answers it: the collector of an initramfs (`--claim-once`), which holds
//!   no NVIDIA driver, and of an agent of a CPU type. Under a composite type
//!   the quote is then sent without `co_attestation`, its binding the CPU
//!   one, and the control plane answers it with a CPU-only composite result
//!   since B300-10 (AI-EVD-06: `gpu_claims` null, EAT profile v2, which a
//!   secret's `require_gpu_evidence` refuses; refused `gpu_evidence_missing`
//!   from B300-13 until then). The running system's agent of a composite type reads its
//!   GPUs through NVML since B300-16b (`gpu_nvml::NvmlCollector`, chosen by
//!   [`uses_nvml`]), which never answers it: no library is an error there.
//! - `Ok(Some(list))`: the evidence of every GPU seen. [`assemble`] refuses a
//!   list whose length is not the count the measured profile declares
//!   (`OCCAM_GPU_COUNT`): a partial set is never sent (AI-EVD-03).
//! - `Err(_)`: a GPU seen did not give its evidence. The attestation fails
//!   before its quote; nothing is sent (AI-EVD-03).
//!
//! The agent never reads what the evidence says (AI-EVD-01): no model, no
//! version, no CC mode. NVIDIA's formats are read by the verifier (route A,
//! NRAS, B300-13; route B, `occam-nvidia-evidence`).
//!
//! # The ready state
//!
//! [`GpuEvidenceCollector::set_ready_state`] (B300-16b, AI-DRV-03) lets the
//! GPUs accept work. The heartbeat loop alone calls it, once, after a
//! passing result whose attestation carried every declared GPU's evidence,
//! and before it claims the weights key; never a start-up script, never to
//! 0. [`WithoutNvml`] refuses it: a collector that read no GPU has no state
//! to set.
//!
//! # What this module is not
//!
//! No SPDM: NVML holds the session. NVML itself is `gpu_nvml`'s. The test
//! doubles live in [`test_doubles`], behind `#[cfg(test)]` (AI-ENG-08), and
//! serve NVIDIA's published Blackwell GB100 reports out of the B300-05
//! fixture.
//!
//! Written 2026-10-14 (B300-06), the ready state and [`uses_nvml`] the same
//! day (B300-16b); built and tested in WSL, not built on the server.

use std::fmt;

use async_trait::async_trait;
use occam_shared::gpu_binding::{self, GPU_NONCE_LEN};
use occam_shared::gpu_evidence::{self, CoAttestation, GpuArch, GpuEvidence};
use occam_shared::{AgentError, TeeType};
use uuid::Uuid;

/// One GPU's evidence, as NVML returns it: the report and the PEM chain, as
/// bytes. `Debug` prints their lengths, never their bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct CollectedEvidence {
    /// The GPU's index in the set, ascending in the list.
    pub index: u8,
    /// The GPU's architecture (`BLACKWELL`, the user's decision of
    /// 2026-10-13).
    pub arch: GpuArch,
    /// `attestationReport[..attestationReportSize]`.
    pub report: Vec<u8>,
    /// `attestationCertChain[..attestationCertChainSize]` (PEM).
    pub cert_chain: Vec<u8>,
}

impl fmt::Debug for CollectedEvidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CollectedEvidence")
            .field("index", &self.index)
            .field("arch", &self.arch)
            .field("report_bytes", &self.report.len())
            .field("cert_chain_bytes", &self.cert_chain.len())
            .finish()
    }
}

/// The GPUs' ready state around [`GpuEvidenceCollector::set_ready_state`],
/// as NVML wrote it (`NVML_CC_ACCEPTING_CLIENT_REQUESTS_*`, raw): before the
/// call, and read back after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadyState {
    /// The state read before it was set.
    pub before: u32,
    /// The state read back after it was set: `1`, or the call failed.
    pub after: u32,
}

/// Whatever reads the GPUs' evidence: NVML in a running system (B300-16b),
/// nothing in an initramfs, a test's stand-in. The contract is the module's.
#[async_trait]
pub trait GpuEvidenceCollector: Send + Sync {
    /// The evidence of every GPU seen, each report signed over `nonce`.
    ///
    /// # Errors
    ///
    /// A GPU seen that did not give its evidence (AI-EVD-03).
    async fn collect(
        &self,
        nonce: &[u8; GPU_NONCE_LEN],
    ) -> Result<Option<Vec<CollectedEvidence>>, AgentError>;

    /// Let the GPUs accept work (AI-DRV-03, B300-16b): set the ready state
    /// to accepting and read it back. Called by the heartbeat loop alone,
    /// once a passing result carried every declared GPU's evidence; never by
    /// a start-up script, never to 0.
    ///
    /// # Errors
    ///
    /// The state could not be set, or did not read back as accepting; and
    /// always for a collector that reads no GPU.
    async fn set_ready_state(&self) -> Result<ReadyState, AgentError>;

    /// What this collector is, for the journal.
    fn name(&self) -> &'static str;
}

/// The collector that reads no GPU (`Ok(None)`): an initramfs's, which
/// holds no NVIDIA driver, and a CPU type's. It never sets a ready state.
#[derive(Debug, Clone, Copy, Default)]
pub struct WithoutNvml;

#[async_trait]
impl GpuEvidenceCollector for WithoutNvml {
    async fn collect(
        &self,
        _nonce: &[u8; GPU_NONCE_LEN],
    ) -> Result<Option<Vec<CollectedEvidence>>, AgentError> {
        Ok(None)
    }

    async fn set_ready_state(&self) -> Result<ReadyState, AgentError> {
        Err(AgentError::BootstrapFailed {
            reason: "this collector reads no GPU: there is no ready state to set".to_owned(),
        })
    }

    fn name(&self) -> &'static str {
        "none: this collector reads no GPU (an initramfs, or a CPU type)"
    }
}

/// Whether the agent reads its GPUs through NVML (B300-16b): under a
/// composite TEE type, and never with `--claim-once`, the initramfs's mode,
/// which holds no NVIDIA driver (AI-REL-02: the driver lives in the
/// encrypted root). Otherwise [`WithoutNvml`].
#[must_use]
pub const fn uses_nvml(tee: TeeType, claim_once: bool) -> bool {
    gpu_evidence::admits_gpu_evidence(tee) && !claim_once
}

/// A set [`assemble`] admitted: the wire form, and the evidence digest the
/// quote commits to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpuSet {
    /// `AttestRequest.co_attestation`.
    pub co_attestation: CoAttestation,
    /// `gpu_binding::evidence_digest` of the evidences, as
    /// `gpu_evidence::check` computed it.
    pub digest: [u8; 32],
}

/// The `co_attestation` of `collected`, checked as the control plane checks
/// it, and its digest.
///
/// `declared` is `OCCAM_GPU_COUNT`; `has_key` whether the attestation sends
/// an `encryption_pubkey` (D13); `server_nonce` the base64url text the
/// control plane issued, from which, with `enclave_id`, the GPU nonce every
/// evidence declares is derived.
///
/// # Errors
///
/// `QuoteGenerationFailed`, never naming a byte of the evidence: a count
/// other than the declared one (AI-EVD-03), or the first refusal of
/// `gpu_evidence::check`, the function api-gw refuses the request with
/// (`400 OCCAM_ERR_014`). Nothing is sent then.
pub fn assemble(
    collected: &[CollectedEvidence],
    declared: Option<u8>,
    tee: TeeType,
    has_key: bool,
    server_nonce: &str,
    enclave_id: Uuid,
) -> Result<GpuSet, AgentError> {
    let fail = |reason: String| AgentError::QuoteGenerationFailed {
        tee_type: tee.to_string(),
        reason,
    };
    let Some(declared) = declared else {
        return Err(fail(
            "GPU evidence was collected but OCCAM_GPU_COUNT declares no GPU".to_owned(),
        ));
    };
    if collected.len() != usize::from(declared) {
        return Err(fail(format!(
            "{} GPU evidence(s) collected for the {declared} GPU(s) the measured profile declares: \
             a partial set is never sent (AI-EVD-03)",
            collected.len()
        )));
    }
    let nonce = gpu_binding::gpu_nonce_hex(server_nonce.as_bytes(), enclave_id);
    let co_attestation = CoAttestation {
        gpu_evidence: collected
            .iter()
            .map(|e| GpuEvidence {
                index: e.index,
                report: occam_shared::crypto::base64url_encode(&e.report),
                cert_chain: occam_shared::crypto::base64url_encode(&e.cert_chain),
                nonce: nonce.clone(),
                arch: e.arch.as_str().to_owned(),
            })
            .collect(),
    };
    // The digest is the one `check` computed over the decoded set, never a
    // second computation of this module's.
    let digest = gpu_evidence::check(
        &co_attestation,
        tee,
        has_key,
        server_nonce.as_bytes(),
        enclave_id,
    )
    .map(|checked| *checked.digest())
    .map_err(|refusal| {
        fail(format!(
            "the GPU evidence would be refused by the control plane: {refusal}"
        ))
    })?;
    Ok(GpuSet {
        co_attestation,
        digest,
    })
}

/// The collectors of the tests, and the fixture they serve: never compiled
/// into the agent (AI-ENG-08).
#[cfg(test)]
pub mod test_doubles {
    use std::sync::{Mutex, PoisonError};

    use super::{AgentError, CollectedEvidence, GpuArch, GpuEvidenceCollector, ReadyState, GPU_NONCE_LEN};
    use async_trait::async_trait;
    use uuid::Uuid;

    /// The B300-05 vectors (`tools/testdata/gpu-evidence-vectors.py`), which
    /// api-gw, verifier-svc and the SDK read too.
    pub const FIXTURE: &str =
        include_str!("../../../control-plane/shared/tests/fixtures/gpu_evidence.json");

    /// One `accepted` case of the fixture, read for an agent.
    pub struct Accepted {
        /// The whole body an agent sends (`quote` `[2, 0, 0, 0]`).
        pub body: serde_json::Value,
        /// Its evidences, decoded: what NVML would have returned.
        pub evidence: Vec<CollectedEvidence>,
        /// The SEC1 point of `encryption_pubkey`.
        pub pubkey: Vec<u8>,
        /// The enclave.
        pub enclave_id: Uuid,
        /// The GPU nonce every evidence declares, in hex.
        pub gpu_nonce_hex: String,
    }

    /// The accepted case `name` of the fixture.
    pub fn accepted(name: &str) -> Accepted {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).expect("the fixture is JSON");
        let case = fixture["accepted"]
            .as_array()
            .expect("accepted cases")
            .iter()
            .find(|c| c["name"] == name)
            .unwrap_or_else(|| panic!("no accepted case {name}"))
            .clone();
        let body = case["body"].clone();
        let decode = |v: &serde_json::Value| {
            occam_shared::crypto::base64url_decode(v.as_str().expect("text")).expect("base64url")
        };
        let evidence = body["co_attestation"]["gpu_evidence"]
            .as_array()
            .expect("evidences")
            .iter()
            .map(|e| CollectedEvidence {
                index: u8::try_from(e["index"].as_u64().expect("an index")).expect("a u8"),
                arch: GpuArch::parse(e["arch"].as_str().expect("an arch")).expect("BLACKWELL"),
                report: decode(&e["report"]),
                cert_chain: decode(&e["cert_chain"]),
            })
            .collect();
        Accepted {
            pubkey: decode(&body["encryption_pubkey"]),
            enclave_id: body["enclave_id"].as_str().and_then(|s| s.parse().ok()).expect("a UUID"),
            gpu_nonce_hex: case["gpu_nonce_hex"].as_str().expect("a nonce").to_owned(),
            evidence,
            body,
        }
    }

    /// Lowercase hex, for comparing a nonce with the fixture's.
    pub fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write as _;
        bytes.iter().fold(String::new(), |mut text, b| {
            let _ = write!(text, "{b:02x}");
            text
        })
    }

    /// Serves `evidence` for any nonce, or fails at the GPU `fail_at`, and
    /// keeps every nonce it was asked to sign; sets the ready state when
    /// asked, recording how many collections came before each call, or
    /// fails to set it the first `ready_failures` times (B300-16b).
    pub struct Serving {
        evidence: Vec<CollectedEvidence>,
        fail_at: Option<u8>,
        asked: Mutex<Vec<[u8; GPU_NONCE_LEN]>>,
        ready_calls: Mutex<Vec<usize>>,
        ready_failures: std::sync::atomic::AtomicU32,
    }

    impl Serving {
        /// Serves `evidence`.
        pub const fn new(evidence: Vec<CollectedEvidence>) -> Self {
            Self {
                evidence,
                fail_at: None,
                asked: Mutex::new(Vec::new()),
                ready_calls: Mutex::new(Vec::new()),
                ready_failures: std::sync::atomic::AtomicU32::new(0),
            }
        }

        /// Serves the accepted case `name` of the fixture.
        pub fn fixture(name: &str) -> Self {
            Self::new(accepted(name).evidence)
        }

        /// Fails when it reaches the GPU of index `index`, as NVML would on
        /// a GPU that does not answer.
        #[must_use]
        pub fn failing_at(mut self, index: u8) -> Self {
            self.fail_at = Some(index);
            self
        }

        /// Fails to set the ready state the first `times` times it is
        /// asked (`u32::MAX`: always), as NVML would on a GPU whose
        /// setter answers an error.
        #[must_use]
        pub fn failing_ready(self, times: u32) -> Self {
            self.ready_failures.store(times, std::sync::atomic::Ordering::SeqCst);
            self
        }

        /// The nonces asked so far.
        pub fn asked(&self) -> Vec<[u8; GPU_NONCE_LEN]> {
            self.asked.lock().unwrap_or_else(PoisonError::into_inner).clone()
        }

        /// For each `set_ready_state` call, how many collections came
        /// before it.
        pub fn ready_calls(&self) -> Vec<usize> {
            self.ready_calls.lock().unwrap_or_else(PoisonError::into_inner).clone()
        }
    }

    #[async_trait]
    impl GpuEvidenceCollector for Serving {
        async fn collect(
            &self,
            nonce: &[u8; GPU_NONCE_LEN],
        ) -> Result<Option<Vec<CollectedEvidence>>, AgentError> {
            self.asked.lock().unwrap_or_else(PoisonError::into_inner).push(*nonce);
            if let Some(index) = self.fail_at {
                if self.evidence.iter().any(|e| e.index == index) {
                    return Err(AgentError::QuoteGenerationFailed {
                        tee_type: "test".to_owned(),
                        reason: format!("GPU {index} gave no evidence"),
                    });
                }
            }
            Ok(Some(self.evidence.clone()))
        }

        async fn set_ready_state(&self) -> Result<ReadyState, AgentError> {
            let collected = self.asked.lock().unwrap_or_else(PoisonError::into_inner).len();
            self.ready_calls.lock().unwrap_or_else(PoisonError::into_inner).push(collected);
            let failing = self
                .ready_failures
                .try_update(std::sync::atomic::Ordering::SeqCst, std::sync::atomic::Ordering::SeqCst, |left| left.checked_sub(1))
                .is_ok();
            if failing {
                return Err(AgentError::QuoteGenerationFailed {
                    tee_type: "test".to_owned(),
                    reason: "the GPUs' ready state was not set".to_owned(),
                });
            }
            Ok(ReadyState { before: 0, after: 1 })
        }

        fn name(&self) -> &'static str {
            "test: serving fixed evidence"
        }
    }

    /// Reads no GPU, as an initramfs's collector does, counting the times
    /// it was asked; fails the test if asked to set the ready state.
    #[derive(Default)]
    pub struct ReadsNone {
        asked: std::sync::atomic::AtomicUsize,
    }

    impl ReadsNone {
        /// How many times it was asked to collect.
        pub fn asked(&self) -> usize {
            self.asked.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl GpuEvidenceCollector for ReadsNone {
        async fn collect(
            &self,
            _nonce: &[u8; GPU_NONCE_LEN],
        ) -> Result<Option<Vec<CollectedEvidence>>, AgentError> {
            self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(None)
        }

        async fn set_ready_state(&self) -> Result<ReadyState, AgentError> {
            panic!("the ready state was set after an attestation that carried no GPU evidence")
        }

        fn name(&self) -> &'static str {
            "test: reads no GPU"
        }
    }

    /// Fails the test if it is ever asked.
    pub struct Panicking;

    #[async_trait]
    impl GpuEvidenceCollector for Panicking {
        async fn collect(
            &self,
            _nonce: &[u8; GPU_NONCE_LEN],
        ) -> Result<Option<Vec<CollectedEvidence>>, AgentError> {
            panic!("the GPU collector was asked for an attestation that carries no GPU evidence")
        }

        async fn set_ready_state(&self) -> Result<ReadyState, AgentError> {
            panic!("the GPU collector was asked to set the ready state")
        }

        fn name(&self) -> &'static str {
            "test: never to be asked"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_doubles::accepted;
    use super::*;

    /// The collector without NVML reads no GPU, for any nonce, and never
    /// sets a ready state; the agent's attestation client holds it by
    /// default; and the production code implements the trait twice, for it
    /// here and for `NvmlCollector` in `gpu_nvml.rs`, nowhere else
    /// (AI-ENG-08: no double outside the tests).
    #[tokio::test]
    async fn the_production_collector_reads_no_gpu() {
        for nonce in [[0_u8; GPU_NONCE_LEN], [0xFF; GPU_NONCE_LEN]] {
            assert_eq!(WithoutNvml.collect(&nonce).await.expect("no error"), None);
        }
        assert!(
            WithoutNvml.set_ready_state().await.is_err(),
            "a collector that reads no GPU claimed to set the ready state"
        );
        let client = crate::bootstrap::attestation::AttestationClient::new(
            reqwest::Client::new(),
            "http://127.0.0.1:9",
        );
        assert_eq!(client.gpu_collector_name(), WithoutNvml.name());
        // A checkout with CRLF line ends reads the same.
        let source = include_str!("gpu_collector.rs").replace("\r\n", "\n");
        let production = source
            .split("\n#[cfg(test)]\n")
            .next()
            .expect("the production code");
        assert_eq!(
            production.matches("impl GpuEvidenceCollector for").count(),
            1,
            "a collector other than WithoutNvml outside the tests"
        );
        assert!(production.contains("impl GpuEvidenceCollector for WithoutNvml"));
        let nvml = include_str!("gpu_nvml.rs").replace("\r\n", "\n");
        let nvml_production = nvml.split("\n#[cfg(test)]\n").next().expect("the production code");
        assert_eq!(
            nvml_production.matches("impl GpuEvidenceCollector for").count(),
            1,
            "a collector other than NvmlCollector in gpu_nvml.rs outside the tests"
        );
        assert!(nvml_production.contains("impl GpuEvidenceCollector for NvmlCollector"));
        for (file, source) in [
            ("main.rs", include_str!("main.rs")),
            ("config.rs", include_str!("config.rs")),
            ("bootstrap/attestation.rs", include_str!("bootstrap/attestation.rs")),
            ("heartbeat/loop_task.rs", include_str!("heartbeat/loop_task.rs")),
            ("workload_socket.rs", include_str!("workload_socket.rs")),
        ] {
            assert!(
                !source.contains(concat!("impl GpuEvidenceCollector", " for")),
                "{file} implements a GPU collector"
            );
        }
    }

    /// The initramfs never loads NVML: `--claim-once` reads no GPU under
    /// either composite type, the running system's agent of a composite type
    /// does, and a CPU type never does (B300-16b).
    #[test]
    fn the_initramfs_never_uses_nvml() {
        for tee in [TeeType::SevSnpWithNvidiaGpu, TeeType::TdxWithNvidiaGpu] {
            assert!(!uses_nvml(tee, true), "{tee}: the initramfs would load NVML");
            assert!(uses_nvml(tee, false), "{tee}: the running system would read no GPU");
        }
        for tee in [TeeType::SevSnp, TeeType::Tdx] {
            assert!(!uses_nvml(tee, false) && !uses_nvml(tee, true), "{tee}");
        }
    }

    /// `Debug` names the lengths of the evidence, never its bytes.
    #[test]
    fn collected_evidence_prints_lengths_only() {
        let case = accepted("blackwell_gb100_two_gpus");
        let e = &case.evidence[0];
        let printed = format!("{e:?}");
        assert!(printed.contains(&e.report.len().to_string()), "{printed}");
        assert!(printed.contains(&e.cert_chain.len().to_string()), "{printed}");
        let some_bytes = &e.report[..16];
        assert!(!printed.contains(&format!("{some_bytes:?}")[1..20]), "{printed}");
        assert!(!printed.contains(&super::test_doubles::hex(some_bytes)), "{printed}");
        assert!(!printed.contains("BEGIN CERTIFICATE"), "{printed}");
        assert!(printed.len() < 200, "{printed}");
    }
}
