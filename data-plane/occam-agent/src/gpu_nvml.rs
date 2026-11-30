//! The GPUs' evidence read through NVML (B300-16b, written 2026-10-14).
//!
//! # What this module is
//!
//! The production [`GpuEvidenceCollector`] of the running system's agent of
//! a composite TEE type (`gpu_collector::uses_nvml`): `libnvidia-ml.so.1`,
//! loaded at run time by `occam-nvml` (`dlopen` by its soname, the one crate
//! of the workspace with `unsafe` code; this one keeps
//! `#![deny(unsafe_code)]`), every GPU read in parallel over the
//! attestation's one GPU nonce (`Nvml::collect_all`), the count held to the
//! measured profile's `OCCAM_GPU_COUNT` and the architecture to BLACKWELL
//! before anything is sent (AI-EVD-03, the user's decision of 2026-10-13).
//! The agent depending on `occam-nvml` unconditionally is the user's
//! decision of 2026-10-14 (Q1 of B300-16b), which closes Q-18 de facto.
//!
//! The library is loaded at the first attestation that asks, not at start,
//! and a failure to load it is retried at the next: a driver that comes up
//! after the agent is found. A failure is an error, never `Ok(None)`: the
//! running system of a GPU image holds the driver (AI-REL-02), so a library
//! that does not load is a fault, and the attestation fails before its quote
//! with nothing sent. An initramfs never reaches this module.
//!
//! At its first load the module logs the system's CC state and the GPUs'
//! ready state as NVML wrote them, judged nowhere here (AI-EVD-01); at each
//! collection, the sizes and the times of every call (Q-19, AI-NFR-02),
//! never a byte of the evidence. [`NvmlCollector::set_ready_state`] sets the
//! ready state to accepting and reads it back (AI-DRV-03); nothing here sets
//! it to 0. Since B300-READY (2026-10-22) it asks the root helper
//! `occam-gpu-ready` when it is installed (`gpu_ready`): the driver refuses
//! the setter to the agent, which never holds `CAP_SYS_ADMIN` (observed on
//! the HGX B300 TD that day: `NVML_ERROR_NO_PERMISSION`); without the
//! helper it calls the setter itself, a warning said, as before.
//!
//! # What it is not
//!
//! Never run against a GPU or a real NVML: tested against the fake library
//! of `occam-nvml` (`tests/fake/fake_nvml.c`), which the tests here compile
//! with `cc` (a test harness copied from occam-nvml's `test_fake.rs`, its
//! `-D` macros the same, since that crate's test code is not visible to its
//! dependents). The CEC report NVML may return beside the GPU's is not sent:
//! the transport (`occam_shared::gpu_evidence`) carries the GPU's report and
//! its attestation chain only, as NVIDIA's client sends them. Whether a real
//! driver loads under the agent's hardened unit (`MemoryDenyWriteExecute`,
//! `RTLD_NOW`, the `DeviceAllow` drop-in) is the phase 1 trial's to observe.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use occam_nvml::ffi::{ARCH_BLACKWELL, CC_ACCEPTING_CLIENT_REQUESTS_TRUE, CC_GPU_CEC_NONCE_SIZE};
use occam_nvml::{Collection, Nvml};
use occam_shared::gpu_binding::GPU_NONCE_LEN;
use occam_shared::gpu_evidence::GpuArch;
use occam_shared::AgentError;

use crate::gpu_collector::{CollectedEvidence, GpuEvidenceCollector, ReadyState};
use crate::gpu_ready::ReadyHelper;

// The one GPU nonce of an attestation (`gpu_binding::gpu_nonce`) is the
// nonce NVML's report call takes, byte for byte: held at compile time.
const _: () = assert!(GPU_NONCE_LEN == CC_GPU_CEC_NONCE_SIZE);

/// What the errors of this module name as the "TEE" of
/// `AgentError::QuoteGenerationFailed`.
const SOURCE: &str = "NVIDIA GPU (NVML)";

fn fail(reason: String) -> AgentError {
    AgentError::QuoteGenerationFailed { tee_type: SOURCE.to_owned(), reason }
}

/// The GPUs of a composite enclave, read through NVML.
pub struct NvmlCollector {
    /// `OCCAM_GPU_COUNT`, the measured profile's count.
    declared: u8,
    /// The library to load: its soname when `None`, a path in the tests.
    path: Option<PathBuf>,
    /// The library, once loaded; kept for the life of the process. A
    /// failed load leaves it empty, to be tried again at the next call.
    nvml: tokio::sync::OnceCell<Arc<Nvml>>,
    /// The root helper that sets the ready state (B300-READY).
    ready_helper: ReadyHelper,
}

impl NvmlCollector {
    /// A collector of `declared` GPUs, loading `libnvidia-ml.so.1` by its
    /// soname at the first collection.
    #[must_use]
    pub fn new(declared: u8) -> Self {
        Self {
            declared,
            path: None,
            nvml: tokio::sync::OnceCell::const_new(),
            ready_helper: ReadyHelper::production(),
        }
    }

    /// The same with the library at `path`: the tests' fake, and no helper
    /// installed (its paths under a directory that does not exist).
    #[cfg(test)]
    fn at(path: impl Into<PathBuf>, declared: u8) -> Self {
        let none = std::env::temp_dir().join(format!("occam-no-gpu-ready-{}", uuid::Uuid::new_v4().simple()));
        Self::with_helper(path, declared, ReadyHelper::under(&none, Duration::from_secs(1)))
    }

    /// The same with the helper `ready_helper`.
    #[cfg(test)]
    fn with_helper(path: impl Into<PathBuf>, declared: u8, ready_helper: ReadyHelper) -> Self {
        Self { declared, path: Some(path.into()), nvml: tokio::sync::OnceCell::const_new(), ready_helper }
    }

    /// The library, loaded now if it was not (one load at a time; a failed
    /// one tried again at the next call), its CC state and ready state
    /// logged raw at that first load.
    async fn loaded(&self) -> Result<Arc<Nvml>, AgentError> {
        self.nvml.get_or_try_init(|| self.load()).await.map(Arc::clone)
    }

    /// Load the library and log its states, raw.
    async fn load(&self) -> Result<Arc<Nvml>, AgentError> {
        let path = self.path.clone();
        let (nvml, cc_state, ready) = tokio::task::spawn_blocking(move || {
            let nvml = path.as_ref().map_or_else(Nvml::open, |path| Nvml::open_path(path))?;
            let cc_state = nvml.cc_state();
            let ready = nvml.gpus_ready_state();
            Ok::<_, occam_nvml::Error>((nvml, cc_state, ready))
        })
        .await
        .map_err(|e| fail(format!("loading NVML did not complete: {e}")))?
        .map_err(|e| fail(format!("NVML could not be loaded: {e}")))?;
        tracing::info!(
            cc_state = ?cc_state,
            gpus_ready_state = ?ready,
            "NVML loaded: the CC state and the GPUs' ready state as NVML wrote them, judged by the verifier"
        );
        Ok(Arc::new(nvml))
    }
}

/// The architecture NVML wrote, as the transport names it: BLACKWELL, and
/// nothing else (the user's decision of 2026-10-13: an HGX B300 holds
/// Blackwell GPUs only).
fn arch_of(raw: u32) -> Result<GpuArch, String> {
    if raw == ARCH_BLACKWELL {
        Ok(GpuArch::Blackwell)
    } else {
        Err(format!(
            "NVML reports architecture {raw}, not Blackwell ({ARCH_BLACKWELL}): only Blackwell GPUs are attested"
        ))
    }
}

/// The GPUs' ready state, read through NVML.
async fn read_ready_state(nvml: &Arc<Nvml>) -> Result<u32, AgentError> {
    let nvml = Arc::clone(nvml);
    tokio::task::spawn_blocking(move || nvml.gpus_ready_state())
        .await
        .map_err(|e| fail(format!("reading the ready state did not complete: {e}")))?
        .map_err(|e| fail(format!("the GPUs' ready state could not be read: {e}")))
}

/// Milliseconds, for the journal.
const fn ms(d: Duration) -> u128 {
    d.as_millis()
}

/// One journal line per collection: the count, then per GPU the report's
/// and the chain's sizes and the two calls' times, then the total (Q-19).
fn log_sizes_and_times(collection: &Collection) {
    let list = |f: &dyn Fn(&occam_nvml::GpuCollection) -> String| {
        collection.gpus.iter().map(f).collect::<Vec<_>>().join(",")
    };
    tracing::info!(
        gpus = collection.gpus.len(),
        report_bytes = %list(&|g| g.report.report.len().to_string()),
        cert_chain_bytes = %list(&|g| g.certificate.attestation_cert_chain.len().to_string()),
        report_ms = %list(&|g| ms(g.report_time).to_string()),
        certificate_ms = %list(&|g| ms(g.certificate_time).to_string()),
        total_ms = ms(collection.elapsed),
        "GPU evidence collected through NVML: sizes and times (Q-19)"
    );
}

#[async_trait]
impl GpuEvidenceCollector for NvmlCollector {
    async fn collect(
        &self,
        nonce: &[u8; GPU_NONCE_LEN],
    ) -> Result<Option<Vec<CollectedEvidence>>, AgentError> {
        let nvml = self.loaded().await?;
        let nonce = *nonce;
        let collection = tokio::task::spawn_blocking(move || nvml.collect_all(&nonce))
            .await
            .map_err(|e| fail(format!("the GPUs' collection did not complete: {e}")))?
            .map_err(|e| fail(format!("the GPUs' evidence was not collected: {e}")))?;
        if collection.gpus.len() != usize::from(self.declared) {
            return Err(fail(format!(
                "NVML reports {} GPU(s) where the measured profile declares {}: \
                 no other set is ever sent (AI-EVD-03)",
                collection.gpus.len(),
                self.declared
            )));
        }
        log_sizes_and_times(&collection);
        let evidence = collection
            .gpus
            .into_iter()
            .map(|gpu| {
                let index = u8::try_from(gpu.index)
                    .map_err(|_| fail(format!("NVML gave a GPU the index {}", gpu.index)))?;
                let arch = arch_of(gpu.architecture).map_err(|e| fail(format!("GPU {index}: {e}")))?;
                Ok(CollectedEvidence {
                    index,
                    arch,
                    report: gpu.report.report,
                    cert_chain: gpu.certificate.attestation_cert_chain,
                })
            })
            .collect::<Result<Vec<_>, AgentError>>()?;
        Ok(Some(evidence))
    }

    async fn set_ready_state(&self) -> Result<ReadyState, AgentError> {
        let nvml = self.loaded().await?;
        let before = read_ready_state(&nvml).await?;
        if self.ready_helper.installed() {
            // B300-READY: the driver's control is privileged (CAP_SYS_ADMIN),
            // which this process never holds; root's helper sets it, and the
            // state is read back below whatever it answered.
            self.ready_helper.request().await.map_err(|e| {
                fail(format!(
                    "the GPUs' ready state was not set: {} answered: {e}",
                    self.ready_helper.helper().display()
                ))
            })?;
        } else {
            tracing::warn!(
                helper = %self.ready_helper.helper().display(),
                "occam-gpu-ready is not installed: the agent sets the GPUs' ready state itself, \
                 which NVIDIA's driver refuses without CAP_SYS_ADMIN (NVML_ERROR_NO_PERMISSION)"
            );
            let setter = Arc::clone(&nvml);
            tokio::task::spawn_blocking(move || setter.set_gpus_ready_state(true))
                .await
                .map_err(|e| fail(format!("setting the ready state did not complete: {e}")))?
                .map_err(|e| {
                    fail(format!(
                        "the GPUs' ready state was not set: {e} (no occam-gpu-ready at {}: the agent \
                         holds no CAP_SYS_ADMIN, which the driver requires)",
                        self.ready_helper.helper().display()
                    ))
                })?;
        }
        let after = read_ready_state(&nvml).await?;
        if after != CC_ACCEPTING_CLIENT_REQUESTS_TRUE {
            return Err(fail(format!(
                "the GPUs' ready state read back {after} after it was set to accepting \
                 ({CC_ACCEPTING_CLIENT_REQUESTS_TRUE}): the GPUs do not accept work"
            )));
        }
        Ok(ReadyState { before, after })
    }

    fn name(&self) -> &'static str {
        "NVML (libnvidia-ml.so.1 through occam-nvml)"
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::OnceLock;

    use super::*;
    use crate::gpu_collector::test_doubles::{accepted, hex};

    /// occam-nvml's directory, where the fake and NVIDIA's Blackwell vector
    /// live.
    fn nvml_crate() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../occam-nvml")
    }

    /// NVIDIA's published Blackwell GSP report, decoded from its hexadecimal
    /// file (4121 bytes), as occam-nvml's `test_fake::vector_report` reads it.
    fn vector_report() -> Vec<u8> {
        let path = nvml_crate().join("tests/fixtures/nvidia/blackwell-gsp/blackwellAttestationReport.txt");
        let text = std::fs::read_to_string(path).expect("report fixture");
        let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).expect("ascii"), 16).expect("hex"))
            .collect()
    }

    /// NVIDIA's published GB100 chain, PEM, without any `\r`.
    fn vector_chain() -> Vec<u8> {
        let path = nvml_crate().join("tests/fixtures/nvidia/blackwell-gsp/blackwellCertChain.txt");
        std::fs::read(path).expect("chain fixture").into_iter().filter(|&b| b != b'\r').collect()
    }

    /// Beside the test binary, in the target directory (executable where
    /// the test runs), as occam-nvml's harness writes its own.
    fn work_dir() -> &'static Path {
        static DIR: OnceLock<PathBuf> = OnceLock::new();
        DIR.get_or_init(|| {
            let exe = std::env::current_exe().expect("test binary path");
            let deps = exe.parent().expect("deps directory");
            let dir = deps.parent().unwrap_or(deps).join(format!("occam-agent-nvml-fake-{}", std::process::id()));
            std::fs::create_dir_all(&dir).expect("fake work directory");
            std::fs::write(dir.join("report.bin"), vector_report()).expect("report.bin");
            std::fs::write(dir.join("chain.pem"), vector_chain()).expect("chain.pem");
            dir
        })
    }

    /// `fake_nvml.c` compiled with `defines` into `<variant>.so`, with the
    /// flags of occam-nvml's `Fake::compile`. A missing `cc` fails the test,
    /// naming the package.
    fn fake(variant: &str, defines: &[&str]) -> PathBuf {
        let dir = work_dir();
        let path = dir.join(format!("{variant}.so"));
        let mut cmd = Command::new("cc");
        cmd.args(["-shared", "-fPIC", "-O0", "-Wall", "-Werror", "-o"])
            .arg(&path)
            .arg(format!("-DFAKE_REPORT_FILE=\"{}\"", dir.join("report.bin").display()))
            .arg(format!("-DFAKE_CHAIN_FILE=\"{}\"", dir.join("chain.pem").display()));
        for define in defines {
            cmd.arg(format!("-D{define}"));
        }
        cmd.arg(nvml_crate().join("tests/fake/fake_nvml.c"));
        let out = match cmd.output() {
            Ok(out) => out,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                panic!("cc not found: install build-essential (the fake libnvidia-ml is C compiled by the test)")
            }
            Err(e) => panic!("cc could not be run: {e}"),
        };
        assert!(out.status.success(), "cc failed:\n{}", String::from_utf8_lossy(&out.stderr));
        path
    }

    /// Every GPU the profile declares is read over the attestation's GPU
    /// nonce - the one `gpu_binding::gpu_nonce` derives from the B300-05
    /// fixture's server nonce and enclave, equal to the nonce the fixture
    /// declares (computed outside the Rust) - and the set is one the
    /// control plane admits (`assemble`, `gpu_evidence::check`).
    #[tokio::test]
    async fn nvml_collects_every_gpu_declared_over_the_attestation_nonce() {
        let case = accepted("blackwell_gb100_two_gpus");
        let server_nonce = case.body["server_nonce"].as_str().expect("a server nonce");
        let gpu_nonce = occam_shared::gpu_binding::gpu_nonce(server_nonce.as_bytes(), case.enclave_id);
        assert_eq!(hex(&gpu_nonce), case.gpu_nonce_hex);

        let collector = NvmlCollector::at(fake("agent_two", &["FAKE_DEVICE_COUNT=2"]), 2);
        let evidence = collector.collect(&gpu_nonce).await.expect("collected").expect("not None");
        assert_eq!(evidence.iter().map(|e| e.index).collect::<Vec<_>>(), [0, 1]);
        for e in &evidence {
            assert_eq!(e.arch, GpuArch::Blackwell);
            assert_eq!(e.report[4..36], gpu_nonce, "GPU {}: the attestation's GPU nonce did not reach NVML", e.index);
            assert_eq!(e.cert_chain, vector_chain(), "GPU {}: not the attestation chain", e.index);
        }
        let set = crate::gpu_collector::assemble(
            &evidence,
            Some(2),
            occam_shared::TeeType::SevSnpWithNvidiaGpu,
            true,
            server_nonce,
            case.enclave_id,
        )
        .expect("a set the control plane admits");
        assert_eq!(set.co_attestation.gpu_evidence.len(), 2);
    }

    /// A count other than the measured profile's fails the collection
    /// itself, naming both, before anything is sent (AI-EVD-03).
    #[tokio::test]
    async fn a_count_other_than_the_profile_s_fails_before_anything_is_sent() {
        let collector = NvmlCollector::at(fake("agent_three", &["FAKE_DEVICE_COUNT=3"]), 2);
        let refused = collector.collect(&[7; GPU_NONCE_LEN]).await.expect_err("three for two").to_string();
        assert!(refused.contains("3 GPU(s)") && refused.contains("declares 2"), "{refused}");
    }

    /// An architecture other than Blackwell is refused, naming it: no
    /// evidence is returned.
    #[tokio::test]
    async fn an_architecture_other_than_blackwell_is_refused() {
        let collector = NvmlCollector::at(fake("agent_hopper", &["FAKE_DEVICE_COUNT=1", "FAKE_ARCH=9"]), 1);
        let refused = collector.collect(&[7; GPU_NONCE_LEN]).await.expect_err("Hopper").to_string();
        assert!(refused.contains("architecture 9"), "{refused}");
    }

    /// No library is an error naming dlerror's text, never `Ok(None)`: the
    /// running system of a GPU image holds the driver, and a CPU attestation
    /// in its place would leave its weights locked with no word said.
    #[tokio::test]
    async fn a_missing_library_fails_the_daemon_s_attestation() {
        let collector = NvmlCollector::at("/nonexistent/libnvidia-ml.so.1", 2);
        let refused = collector.collect(&[7; GPU_NONCE_LEN]).await.expect_err("no library").to_string();
        assert!(refused.contains("/nonexistent/libnvidia-ml.so.1"), "{refused}");
        assert!(refused.contains("cannot open shared object file"), "dlerror's text: {refused}");
        assert!(
            collector.set_ready_state().await.is_err(),
            "a ready state set without a library"
        );
    }

    /// The ready state is set to accepting and read back (AI-DRV-03): the
    /// fake's own state, read by a second handle, is accepting after; a
    /// refused call, and a call that answers success and changes nothing,
    /// are errors.
    #[tokio::test]
    async fn the_ready_state_is_set_to_accepting_and_read_back() {
        let path = fake("agent_ready", &["FAKE_DEVICE_COUNT=2"]);
        let collector = NvmlCollector::at(&path, 2);
        assert_eq!(collector.set_ready_state().await.expect("set"), ReadyState { before: 0, after: 1 });
        let other = Nvml::open_path(&path).expect("a second handle on the fake");
        assert_eq!(other.gpus_ready_state().expect("read"), CC_ACCEPTING_CLIENT_REQUESTS_TRUE);

        let refused = NvmlCollector::at(fake("agent_ready_refused", &["FAKE_SET_READY_RC=3"]), 1);
        assert!(refused.set_ready_state().await.is_err(), "a refused call taken as set");

        let ignored = NvmlCollector::at(fake("agent_ready_noop", &["FAKE_SET_READY_NOOP"]), 1);
        let err = ignored.set_ready_state().await.expect_err("a state that did not move").to_string();
        assert!(err.contains("read back 0"), "{err}");
    }

    /// A helper installed under a fresh temporary layout.
    fn installed_helper(wait_ms: u64) -> (crate::gpu_ready::test_doubles::Root, ReadyHelper) {
        let (root, helper) = crate::gpu_ready::test_doubles::layout(wait_ms);
        std::fs::create_dir_all(helper.helper().parent().expect("its directory")).expect("its directory");
        std::fs::write(helper.helper(), "#!/bin/sh\n").expect("the helper installed");
        (root, helper)
    }

    /// B300-READY: with the helper installed, the agent asks it and the
    /// state root's nvidia-smi sets (a second handle on the fake, the same
    /// driver) is read back as accepting. That the agent made no call of
    /// its own is held by the two tests below.
    #[tokio::test]
    async fn with_the_helper_installed_the_state_it_sets_is_read_back() {
        use crate::gpu_ready::test_doubles::{spawn, Act};
        let path = fake("agent_ready_helper_sets", &["FAKE_DEVICE_COUNT=2"]);
        let (_root, helper) = installed_helper(5000);
        let collector = NvmlCollector::with_helper(&path, 2, helper.clone());
        let root_path = path.clone();
        let task = spawn(
            &helper,
            Act::Ok(Box::new(move || {
                let root = Nvml::open_path(&root_path).expect("root's handle on the driver");
                root.set_gpus_ready_state(true).expect("root sets the state");
            })),
        );
        assert_eq!(collector.set_ready_state().await.expect("set by the helper"), ReadyState { before: 0, after: 1 });
        assert!(helper.request_path().exists(), "the helper was asked");
        task.await.expect("the helper");
    }

    /// B300-READY: the helper answering `ok` is not enough: the state is
    /// read back, and a state that did not move fails the attempt. The fake
    /// refuses the setter NO_PERMISSION, so a call of the agent's own would
    /// have failed with another error: the agent did not make one.
    #[tokio::test]
    async fn an_ok_of_the_helper_with_a_state_that_did_not_move_fails() {
        use crate::gpu_ready::test_doubles::{spawn, Act};
        let path = fake("agent_ready_helper_noop", &["FAKE_DEVICE_COUNT=2", "FAKE_SET_READY_RC=4"]);
        let (_root, helper) = installed_helper(5000);
        let collector = NvmlCollector::with_helper(&path, 2, helper.clone());
        let task = spawn(&helper, Act::Ok(Box::new(|| {})));
        let err = collector.set_ready_state().await.expect_err("the state did not move").to_string();
        task.await.expect("the helper");
        assert!(err.contains("read back 0"), "{err}");
    }

    /// B300-READY: the helper's error, and its silence, fail the attempt
    /// with its text; the agent does not fall back to its own call (the
    /// fake's setter would succeed here, and the state stays 0).
    #[tokio::test]
    async fn the_helper_s_error_or_silence_fails_without_a_call_of_the_agent_s_own() {
        use crate::gpu_ready::test_doubles::{spawn, Act};
        let path = fake("agent_ready_helper_refused", &["FAKE_DEVICE_COUNT=1"]);
        let (_root, helper) = installed_helper(600);
        let collector = NvmlCollector::with_helper(&path, 1, helper.clone());
        let task = spawn(&helper, Act::Error("nvidia-smi conf-compute -srs 1 exited 4: Insufficient Permissions"));
        let err = collector.set_ready_state().await.expect_err("refused").to_string();
        task.await.expect("the helper");
        assert!(err.contains("Insufficient Permissions") && err.contains("occam-gpu-ready"), "{err}");

        std::fs::remove_file(helper.request_path()).expect("the first request gone");
        let task = spawn(&helper, Act::Silent);
        let err = collector.set_ready_state().await.expect_err("no answer").to_string();
        task.await.expect("the helper");
        assert!(err.contains("did not answer"), "{err}");
        let other = Nvml::open_path(&path).expect("a second handle");
        assert_eq!(other.gpus_ready_state().expect("read"), 0, "the agent set the state itself");
    }

    /// B300-READY: without the helper, the setter's refusal for want of
    /// privilege names the missing helper.
    #[tokio::test]
    async fn without_the_helper_the_refusal_names_it() {
        let collector = NvmlCollector::at(fake("agent_ready_no_permission", &["FAKE_SET_READY_RC=4"]), 1);
        let err = collector.set_ready_state().await.expect_err("no permission").to_string();
        assert!(err.contains("no occam-gpu-ready at") && err.contains("CAP_SYS_ADMIN"), "{err}");
    }

    /// B300-READY: a collection never asks the helper; only the ready state
    /// does, which the heartbeat loop calls after the first passing
    /// composite result (B300-16b's tests hold that order).
    #[tokio::test]
    async fn a_collection_never_asks_the_helper() {
        let (_root, helper) = installed_helper(100);
        let collector =
            NvmlCollector::with_helper(fake("agent_collect_no_request", &["FAKE_DEVICE_COUNT=1"]), 1, helper.clone());
        collector.collect(&[7; GPU_NONCE_LEN]).await.expect("collected");
        assert!(!helper.request_path().exists(), "a request written by a collection");
    }

    /// The production collector asks the installed helper's paths.
    #[test]
    fn the_production_collector_asks_the_installed_helper() {
        assert_eq!(NvmlCollector::new(8).ready_helper, ReadyHelper::production());
    }

    /// The agent never sets the ready state to 0 (AI-DRV-03: "If the
    /// ready-state is set to 0 after attestation, the driver fails to
    /// load"): one call in this module's production code, with `true`, and
    /// none anywhere else in the agent.
    #[test]
    fn the_agent_never_sets_the_ready_state_to_zero() {
        let source = include_str!("gpu_nvml.rs").replace("\r\n", "\n");
        let production = source.split("\n#[cfg(test)]\nmod tests").next().expect("the production code");
        let call = concat!("set_gpus_ready_state", "(");
        assert_eq!(production.matches(call).count(), 1, "the ready state set more than once");
        assert!(production.contains(concat!("set_gpus_ready_state", "(true)")));
        for (file, other) in [
            ("main.rs", include_str!("main.rs")),
            ("gpu_collector.rs", include_str!("gpu_collector.rs")),
            ("heartbeat/loop_task.rs", include_str!("heartbeat/loop_task.rs")),
            ("bootstrap/attestation.rs", include_str!("bootstrap/attestation.rs")),
            ("workload_socket.rs", include_str!("workload_socket.rs")),
        ] {
            assert!(!other.contains(call), "{file} sets the ready state");
        }
    }
}
