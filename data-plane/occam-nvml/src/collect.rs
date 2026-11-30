//! Every GPU's evidence in one call, the GPUs read in parallel (B300-16b,
//! written 2026-10-14). No `unsafe` here: the calls are `nvml.rs`'s, and a
//! test of this crate reads this file for the token.
//!
//! What it returns is what `nvml.rs` returns, per GPU, with the time each
//! call took: the architecture NVML wrote, the report and the chains as
//! bytes, nothing interpreted (AI-EVD-01). The sizes and the times are the
//! ones Q-19 and AI-NFR-02 ask the phase 1 trial to measure; the fake the
//! tests compile measures nothing of a real GPU.
//!
//! A GPU that does not give its evidence fails the whole collection, naming
//! its index: `NVML_ERROR_NO_PERMISSION` included, never a GPU fewer
//! (AI-EVD-03).

use std::time::{Duration, Instant};

use crate::error::{Error, Result};
use crate::ffi::CC_GPU_CEC_NONCE_SIZE;
use crate::nvml::{AttestationReport, Certificate, Nvml};

/// One GPU's evidence, as NVML returned it, and the time each call took.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GpuCollection {
    /// The index NVML gave the GPU (`nvmlDeviceGetHandleByIndex_v2`).
    pub index: u32,
    /// `nvmlDeviceGetArchitecture`, raw (`ffi::ARCH_BLACKWELL` is 10).
    pub architecture: u32,
    /// `nvmlDeviceGetConfComputeGpuAttestationReport` over the caller's nonce.
    pub report: AttestationReport,
    /// `nvmlDeviceGetConfComputeGpuCertificate`.
    pub certificate: Certificate,
    /// How long the report call took.
    pub report_time: Duration,
    /// How long the certificate call took.
    pub certificate_time: Duration,
}

/// Every GPU's evidence, ascending by index, and the time the whole
/// collection took.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Collection {
    /// One entry per GPU `nvmlDeviceGetCount_v2` reported, by index.
    pub gpus: Vec<GpuCollection>,
    /// From the count to the last GPU's last call.
    pub elapsed: Duration,
}

impl Nvml {
    /// The evidence of every GPU NVML reports, each report over `nonce`,
    /// one thread per GPU.
    ///
    /// No GPU is an empty collection, not an error: how many GPUs there must
    /// be is the caller's to say (the agent compares the count with the
    /// measured profile's). Every thread is joined before anything is
    /// returned; a panic in one is resumed here.
    ///
    /// # Errors
    ///
    /// [`Error::Nvml`] from `nvmlDeviceGetCount_v2`, or [`Error::Gpu`]
    /// naming the lowest index whose GPU did not give its evidence, with
    /// that GPU's own error as its source.
    pub fn collect_all(&self, nonce: &[u8; CC_GPU_CEC_NONCE_SIZE]) -> Result<Collection> {
        let started = Instant::now();
        let count = self.device_count()?;
        let outcomes: Vec<(u32, Result<GpuCollection>)> = std::thread::scope(|scope| {
            // Every thread is spawned before the first is joined: an
            // iterator not collected here would spawn and join one GPU at a
            // time (the_gpus_are_collected_in_parallel holds it).
            #[allow(clippy::needless_collect, reason = "spawn every GPU's thread before joining any")]
            let handles: Vec<_> = (0..count)
                .map(|index| (index, scope.spawn(move || self.collect_one(index, nonce))))
                .collect();
            handles
                .into_iter()
                .map(|(index, handle)| {
                    let outcome = handle.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic));
                    (index, outcome)
                })
                .collect()
        });
        let mut gpus = Vec::with_capacity(outcomes.len());
        for (index, outcome) in outcomes {
            match outcome {
                Ok(gpu) => gpus.push(gpu),
                Err(source) => return Err(Error::Gpu { index, source: Box::new(source) }),
            }
        }
        gpus.sort_by_key(|gpu| gpu.index);
        Ok(Collection { gpus, elapsed: started.elapsed() })
    }

    /// One GPU's evidence, the report and the certificate timed.
    fn collect_one(&self, index: u32, nonce: &[u8; CC_GPU_CEC_NONCE_SIZE]) -> Result<GpuCollection> {
        let device = self.device(index)?;
        let architecture = device.architecture()?;
        let at = Instant::now();
        let report = device.attestation_report(nonce)?;
        let report_time = at.elapsed();
        let at = Instant::now();
        let certificate = device.certificate()?;
        let certificate_time = at.elapsed();
        Ok(GpuCollection { index, architecture, report, certificate, report_time, certificate_time })
    }
}
