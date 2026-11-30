//! Quote engine - TEE type detection and quote generation.
//!
//! This module provides a trait-based abstraction over the hardware-specific
//! TEE quote generation. Each TEE type (SEV-SNP, TDX) has its own
//! implementation that talks to the appropriate kernel device.
//!
//! A composite type (`SEV_SNP_WITH_NVIDIA_GPU`, `TDX_WITH_NVIDIA_GPU`) has no
//! engine of its own: [`Composite`] quotes with its CPU half's engine and
//! declares the composite type (B300-06). The GPU evidence beside the quote
//! is `crate::gpu_collector`'s, never this module's.
//!
//! A mock implementation is provided for testing and development on
//! non-TEE hardware.

pub mod sev_snp;
pub mod tdx;

use std::collections::BTreeSet;
use std::path::PathBuf;

use async_trait::async_trait;
use occam_shared::{AgentError, TeeType};

/// Trait for TEE quote generation.
///
/// Implementations access the platform-specific attestation device
/// (e.g. `/dev/sev-guest`, `/dev/tdx_guest`) to
/// produce cryptographic evidence of the execution environment.
#[async_trait]
pub trait QuoteEngine: Send + Sync {
    /// The TEE type this engine handles.
    fn tee_type(&self) -> TeeType;

    /// Generate a TEE quote with the given user data embedded.
    ///
    /// The `user_data` is the 64-byte block of `occam_shared`'s bindings:
    /// `enrolment_binding::enrolment_user_data_v2` at enrolment,
    /// `attest_binding::attest_user_data` or `attest_user_data_with_key` at
    /// a CPU attestation, `gpu_binding::attest_user_data_with_gpu` at an
    /// attestation that carries GPU evidence (B300-06). The engines write
    /// `quote_report_data::for_user_data` of it.
    ///
    /// # Errors
    /// Returns `AgentError::QuoteGenerationFailed` if the device is unavailable
    /// or the quote generation fails.
    async fn generate_quote(&self, user_data: &[u8; 64]) -> Result<Vec<u8>, AgentError>;

    /// Check whether the TEE device is available on this system.
    fn is_available(&self) -> bool;

    /// Device path for this TEE type (for preflight checks).
    fn device_path(&self) -> &'static str;
}

/// Where platform evidence is read from: `/` on a real machine, a
/// directory laid out like one in tests.
///
/// Every path this module reads is absolute and is looked up under `root`,
/// so a test builds `root/dev/sev-guest` and `root/proc/cpuinfo` rather than
/// needing the hardware, and the production path is the same code with
/// `root = /`.
#[derive(Debug, Clone)]
pub struct Platform {
    /// The directory standing for `/`.
    root: PathBuf,
}

impl Platform {
    /// The machine this process runs on.
    #[must_use]
    pub fn this_machine() -> Self {
        Self::under(PathBuf::from("/"))
    }

    /// A platform whose `/` is `root`.
    #[must_use]
    pub const fn under(root: PathBuf) -> Self {
        Self { root }
    }

    /// `absolute` resolved under the root.
    fn path(&self, absolute: &str) -> PathBuf {
        self.root.join(absolute.trim_start_matches('/'))
    }

    /// The first of `absolute_paths` that exists, if any.
    fn first_existing<'a>(&self, absolute_paths: &[&'a str]) -> Option<&'a str> {
        absolute_paths
            .iter()
            .copied()
            .find(|p| self.path(p).exists())
    }

    /// The text of `absolute`, or `None` when it cannot be read.
    fn read(&self, absolute: &str) -> Option<String> {
        std::fs::read_to_string(self.path(absolute)).ok()
    }
}

/// What `/proc/cpuinfo` says about the CPU, as far as detection cares.
///
/// Read from the first processor block: vendor and feature flags are the
/// same on every logical CPU of a guest.
#[derive(Debug, Default, PartialEq, Eq)]
struct CpuEvidence {
    /// `vendor_id`, e.g. `AuthenticAMD` or `GenuineIntel`.
    vendor: Option<String>,
    /// The `flags` line, split; `None` when there is no such line.
    flags: Option<BTreeSet<String>>,
}

impl CpuEvidence {
    /// Parse `/proc/cpuinfo`. Lines this does not know are ignored.
    fn parse(cpuinfo: &str) -> Self {
        let mut evidence = Self::default();
        for line in cpuinfo.lines() {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            match key.trim() {
                "vendor_id" if evidence.vendor.is_none() => {
                    evidence.vendor = Some(value.trim().to_owned());
                }
                "flags" if evidence.flags.is_none() => {
                    evidence.flags = Some(value.split_whitespace().map(str::to_owned).collect());
                }
                _ => {}
            }
        }
        evidence
    }

    /// Whether the flags line lists `flag`: `None` when there is no flags
    /// line to ask.
    fn has_flag(&self, flag: &str) -> Option<bool> {
        self.flags.as_ref().map(|f| f.contains(flag))
    }
}

/// `/proc/cpuinfo`'s vendor for AMD.
const AMD_VENDOR: &str = "AuthenticAMD";
/// `/proc/cpuinfo`'s vendor for Intel.
const INTEL_VENDOR: &str = "GenuineIntel";

/// Check a device-based detection against what the CPU says, and refuse a
/// contradiction.
///
/// `device` is the device path the detection rests on; `cpu` is `None` when
/// `/proc/cpuinfo` could not be read, which is an absence of evidence and
/// not a contradiction - detection then rests on the device alone, as it
/// did before this check existed.
///
/// What counts as a contradiction, each one a fact of the kernel rather than
/// a heuristic:
///
/// - **SEV-SNP** - the vendor is not `AuthenticAMD`, or the flags carry
///   `tdx_guest`. Nothing *positive* is required: whether `sev_snp` appears
///   in a guest's flags depends on what the kernel decides about host
///   capability bits, so its absence proves nothing.
/// - **TDX** - the vendor is not `GenuineIntel`, or the flags lack
///   `tdx_guest`. The `tdx-guest` driver that creates the device loads only
///   when the kernel has set that flag.
///
/// Intel SGX was removed on 2026-10-02 (the user's decision): an SGX
/// device on its own is no TEE this agent attests.
///
/// # Errors
///
/// The contradiction, in words, for the operator.
fn corroborate(tee: TeeType, device: &str, cpu: Option<&CpuEvidence>) -> Result<(), String> {
    let Some(cpu) = cpu else {
        return Ok(());
    };
    let vendor_is = |expected: &str| cpu.vendor.as_deref().is_none_or(|v| v == expected);
    let wrong_vendor = |expected: &str| {
        format!(
            "{device} is present, but /proc/cpuinfo names vendor {} rather than {expected}",
            cpu.vendor.as_deref().unwrap_or("?")
        )
    };
    match tee {
        TeeType::SevSnp => {
            if !vendor_is(AMD_VENDOR) {
                return Err(wrong_vendor(AMD_VENDOR));
            }
            if cpu.has_flag("tdx_guest") == Some(true) {
                return Err(format!(
                    "{device} is present, but /proc/cpuinfo carries the tdx_guest flag: \
                     this is an Intel TD, not an SEV-SNP guest"
                ));
            }
        }
        TeeType::Tdx => {
            if !vendor_is(INTEL_VENDOR) {
                return Err(wrong_vendor(INTEL_VENDOR));
            }
            if cpu.has_flag("tdx_guest") == Some(false) {
                return Err(format!(
                    "{device} is present, but /proc/cpuinfo lacks the tdx_guest flag, \
                     without which the kernel's TDX guest driver does not load"
                ));
            }
        }
        // Detection yields only the two above.
        _ => {}
    }
    Ok(())
}

/// Detect the TEE type available on this system.
///
/// Checks devices in order of preference - TDX, then SEV-SNP - and then
/// holds the device found to what `/proc/cpuinfo` says (see
/// [`corroborate`]). `Ok(None)` if no TEE device is found.
///
/// Until 2026-09-28 the device alone decided. A device file is a weak
/// witness: `/dev/sev` on every EPYC host once made each of them detect
/// itself as a guest (`sev_snp.rs`), and a stray node or a container with a
/// host's `/dev` mounted in would do the same today. The quote the engine
/// then produces is what the control plane verifies, so this is not a
/// security boundary; it is what turns a wrong platform into a refusal that
/// names the contradiction, instead of an enrolment that fails later or a
/// quote of the wrong kind.
///
/// # Errors
///
/// [`AgentError::TeeDeviceUnavailable`] when a device is present and the
/// CPU contradicts it.
pub fn detect_tee_type() -> Result<Option<TeeType>, AgentError> {
    detect_tee_type_on(&Platform::this_machine())
}

/// [`detect_tee_type`] on `platform`.
///
/// # Errors
///
/// As [`detect_tee_type`].
pub fn detect_tee_type_on(platform: &Platform) -> Result<Option<TeeType>, AgentError> {
    // An SGX device (`/dev/sgx_enclave`, which a TD may also show) is not
    // probed: SGX was removed on 2026-10-02, and a TD is detected by its
    // own device.
    let found = [
        (TeeType::Tdx, tdx::DEVICE_PATHS),
        (TeeType::SevSnp, sev_snp::DEVICE_PATHS),
    ]
    .into_iter()
    .find_map(|(tee, devices)| platform.first_existing(devices).map(|d| (tee, d)));
    let Some((tee, device)) = found else {
        return Ok(None);
    };

    let cpu = platform
        .read("/proc/cpuinfo")
        .map(|t| CpuEvidence::parse(&t));
    if cpu.is_none() {
        tracing::warn!(
            tee_type = %tee,
            device,
            "/proc/cpuinfo could not be read; the TEE type rests on the device alone"
        );
    }
    corroborate(tee, device, cpu.as_ref())
        .map_err(|reason| AgentError::TeeDeviceUnavailable { device: reason })?;
    Ok(Some(tee))
}

/// Create a `QuoteEngine` for the given TEE type.
///
/// Returns a boxed trait object suitable for the detected (or configured) TEE
/// type. A composite type is its CPU half's engine inside a [`Composite`],
/// which declares the composite (B300-06): until then the composite's engine
/// was the CPU engine itself, so an enclave configured composite enrolled and
/// attested under its CPU type.
///
/// # Errors
/// Returns `AgentError::TeeDeviceUnavailable` if the device for the requested
/// TEE type is not present.
pub fn create_quote_engine(tee_type: TeeType) -> Result<Box<dyn QuoteEngine>, AgentError> {
    match tee_type {
        TeeType::SevSnp => Ok(Box::new(sev_snp::SevSnpQuoteEngine::new())),
        TeeType::Tdx => Ok(Box::new(tdx::TdxQuoteEngine::new())),
        TeeType::SevSnpWithNvidiaGpu => Ok(Box::new(Composite::new(
            Box::new(sev_snp::SevSnpQuoteEngine::new()),
            tee_type,
        )?)),
        TeeType::TdxWithNvidiaGpu => Ok(Box::new(Composite::new(
            Box::new(tdx::TdxQuoteEngine::new()),
            tee_type,
        )?)),
        other => Err(AgentError::TeeDeviceUnavailable {
            device: format!("No CPU quote engine for TEE type: {other}"),
        }),
    }
}

/// The CPU TEE type a composite type's quote is made by: `SEV_SNP` for
/// `SEV_SNP_WITH_NVIDIA_GPU`, `TDX` for `TDX_WITH_NVIDIA_GPU`, `None` for
/// every other type.
///
/// Local to the agent: the verifier will need the same pairing when it
/// verifies a composite (B300-13), and may lift it into `occam-shared` then;
/// this lot leaves `TeeType`'s impl alone, which B300-07 changes.
const fn cpu_half(tee: TeeType) -> Option<TeeType> {
    match tee {
        TeeType::SevSnpWithNvidiaGpu => Some(TeeType::SevSnp),
        TeeType::TdxWithNvidiaGpu => Some(TeeType::Tdx),
        _ => None,
    }
}

/// The engine of a composite type (B300-06, AI-EVD-05): every quote is its
/// CPU half's, and the type it declares - the one enrolment, renewal and
/// every attestation send - is the composite.
///
/// The GPU evidence is not this engine's: `crate::gpu_collector` collects
/// it, and `AttestationClient::attest` binds it into the `user_data` this
/// engine is handed.
pub struct Composite {
    /// The CPU half's engine.
    cpu: Box<dyn QuoteEngine>,
    /// The composite type declared.
    declared: TeeType,
}

impl Composite {
    /// `cpu` declared as `declared`.
    ///
    /// # Errors
    ///
    /// `TeeDeviceUnavailable` when `declared` is not a composite type, or
    /// `cpu` is not the engine of its CPU half (an SEV-SNP engine declared
    /// `TDX_WITH_NVIDIA_GPU` would send a quote the type contradicts).
    pub fn new(cpu: Box<dyn QuoteEngine>, declared: TeeType) -> Result<Self, AgentError> {
        match cpu_half(declared) {
            Some(half) if half == cpu.tee_type() => Ok(Self { cpu, declared }),
            Some(half) => Err(AgentError::TeeDeviceUnavailable {
                device: format!(
                    "a {declared} enclave quotes with a {half} engine, not a {}",
                    cpu.tee_type()
                ),
            }),
            None => Err(AgentError::TeeDeviceUnavailable {
                device: format!("{declared} is not a composite TEE type"),
            }),
        }
    }
}

#[async_trait]
impl QuoteEngine for Composite {
    fn tee_type(&self) -> TeeType {
        self.declared
    }

    async fn generate_quote(&self, user_data: &[u8; 64]) -> Result<Vec<u8>, AgentError> {
        self.cpu.generate_quote(user_data).await
    }

    fn is_available(&self) -> bool {
        self.cpu.is_available()
    }

    fn device_path(&self) -> &'static str {
        self.cpu.device_path()
    }
}

/// Mock quote engine for testing on non-TEE hardware.
///
/// Produces deterministic but realistic-looking quotes.
#[derive(Debug)]
#[cfg(any(test, feature = "test-mocks"))]
pub struct MockQuoteEngine {
    /// TEE type to simulate.
    tee_type: TeeType,
}

#[cfg(any(test, feature = "test-mocks"))]
impl MockQuoteEngine {
    /// Create a new mock quote engine for the given TEE type.
    #[must_use]
    pub const fn new(tee_type: TeeType) -> Self {
        Self { tee_type }
    }
}

#[cfg(any(test, feature = "test-mocks"))]
#[async_trait]
impl QuoteEngine for MockQuoteEngine {
    fn tee_type(&self) -> TeeType {
        self.tee_type
    }

    async fn generate_quote(&self, user_data: &[u8; 64]) -> Result<Vec<u8>, AgentError> {
        // Build a mock quote that includes identifiable structure.
        let mut quote = Vec::with_capacity(256);
        // Header identifying the TEE type.
        quote.extend_from_slice(format!("MOCK-QUOTE-{}", self.tee_type).as_bytes());
        quote.push(b':');
        // Include the user data so verification can check binding.
        quote.extend_from_slice(user_data);
        // Add a nonce for uniqueness.
        quote.extend_from_slice(&occam_shared::crypto::generate_nonce());
        // Pad to a realistic quote size.
        quote.resize(256, 0x00);
        Ok(quote)
    }

    fn is_available(&self) -> bool {
        true // Mock is always available.
    }

    fn device_path(&self) -> &'static str {
        "/dev/mock_tee"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_mock_quote_engine_generates_quote() {
        let engine = MockQuoteEngine::new(TeeType::Tdx);
        let user_data = [0xABu8; 64];
        let quote = engine.generate_quote(&user_data).await.unwrap();
        assert!(!quote.is_empty(), "quote is empty");
        assert_eq!(quote.len(), 256);
    }

    /// A composite engine declares the composite and quotes with its CPU
    /// half (B300-06, AI-EVD-05); it refuses a CPU engine of the other half
    /// and a type that is not a composite, and `create_quote_engine` wraps
    /// both composites and still refuses a GPU-alone type.
    #[tokio::test]
    async fn a_composite_engine_declares_the_composite_and_quotes_with_its_cpu_half() {
        let engine = Composite::new(
            Box::new(MockQuoteEngine::new(TeeType::SevSnp)),
            TeeType::SevSnpWithNvidiaGpu,
        )
        .expect("the SEV-SNP half of SEV_SNP_WITH_NVIDIA_GPU");
        assert_eq!(engine.tee_type(), TeeType::SevSnpWithNvidiaGpu);
        assert_eq!(engine.device_path(), "/dev/mock_tee");
        assert!(engine.is_available());
        let user_data = [0x5A_u8; 64];
        let quote = engine.generate_quote(&user_data).await.expect("quoted");
        // The mock writes its type, then the user data: the CPU half's type.
        let head = b"MOCK-QUOTE-SEV_SNP:";
        assert_eq!(&quote[..head.len()], head);
        assert_eq!(&quote[head.len()..head.len() + 64], &user_data);

        assert!(Composite::new(
            Box::new(MockQuoteEngine::new(TeeType::Tdx)),
            TeeType::SevSnpWithNvidiaGpu
        )
        .is_err());
        assert!(Composite::new(
            Box::new(MockQuoteEngine::new(TeeType::SevSnp)),
            TeeType::TdxWithNvidiaGpu
        )
        .is_err());
        assert!(Composite::new(Box::new(MockQuoteEngine::new(TeeType::SevSnp)), TeeType::SevSnp).is_err());

        let snp = create_quote_engine(TeeType::SevSnpWithNvidiaGpu).expect("an engine");
        assert_eq!(snp.tee_type(), TeeType::SevSnpWithNvidiaGpu);
        assert_eq!(snp.device_path(), create_quote_engine(TeeType::SevSnp).expect("snp").device_path());
        let tdx = create_quote_engine(TeeType::TdxWithNvidiaGpu).expect("an engine");
        assert_eq!(tdx.tee_type(), TeeType::TdxWithNvidiaGpu);
        assert_eq!(tdx.device_path(), create_quote_engine(TeeType::Tdx).expect("tdx").device_path());
        assert_eq!(create_quote_engine(TeeType::SevSnp).expect("snp").tee_type(), TeeType::SevSnp);
        assert!(create_quote_engine(TeeType::NvidiaB300Cc).is_err());
    }

    #[tokio::test]
    async fn test_mock_quote_uniqueness() {
        let engine = MockQuoteEngine::new(TeeType::Tdx);
        let user_data = [0x00u8; 64];
        let q1 = engine.generate_quote(&user_data).await.unwrap();
        let q2 = engine.generate_quote(&user_data).await.unwrap();
        // Quotes should differ due to nonce.
        assert_ne!(q1, q2);
    }

    #[test]
    fn test_mock_is_always_available() {
        let engine = MockQuoteEngine::new(TeeType::Tdx);
        assert!(engine.is_available());
    }

    // ── platform detection ──────────────────────────────────────────────

    /// The first lines of an SEV-SNP guest's `/proc/cpuinfo`, two CPUs.
    const AMD_GUEST: &str = "processor\t: 0\nvendor_id\t: AuthenticAMD\n\
        cpu family\t: 26\nflags\t\t: fpu vme de pse tsc msr hypervisor sev sev_es\n\n\
        processor\t: 1\nvendor_id\t: AuthenticAMD\nflags\t\t: fpu hypervisor\n";
    /// An Intel TD's.
    const INTEL_TD: &str = "processor\t: 0\nvendor_id\t: GenuineIntel\n\
        flags\t\t: fpu vme hypervisor tdx_guest\n";
    /// An Intel host or VM with SGX.
    const INTEL_SGX: &str = "processor\t: 0\nvendor_id\t: GenuineIntel\n\
        flags\t\t: fpu vme sgx sgx_lc\n";
    /// An Intel CPU with neither.
    const INTEL_PLAIN: &str = "processor\t: 0\nvendor_id\t: GenuineIntel\nflags\t\t: fpu vme\n";

    /// A directory standing for `/`, removed when dropped. One per test,
    /// named after it, since the tests run in parallel in one process.
    struct FakeRoot(std::path::PathBuf);

    impl FakeRoot {
        fn new(test: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("occam-agent-detect-{}-{test}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("create the fake root");
            Self(dir)
        }

        /// Create `absolute` under the root with `content`: a device node is
        /// a regular file here, since detection only asks whether it exists.
        fn with(self, absolute: &str, content: &str) -> Self {
            let path = self.0.join(absolute.trim_start_matches('/'));
            std::fs::create_dir_all(path.parent().expect("an absolute path has a parent"))
                .expect("create the parent directory");
            std::fs::write(&path, content).expect("write the fake file");
            self
        }

        fn detect(&self) -> Result<Option<TeeType>, AgentError> {
            detect_tee_type_on(&Platform::under(self.0.clone()))
        }
    }

    impl Drop for FakeRoot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn cpuinfo_is_read_from_the_first_processor_block() {
        let cpu = CpuEvidence::parse(AMD_GUEST);
        assert_eq!(cpu.vendor.as_deref(), Some("AuthenticAMD"));
        assert_eq!(cpu.has_flag("sev_es"), Some(true));
        assert_eq!(cpu.has_flag("tdx_guest"), Some(false));
        // No flags line is no answer, not "the flag is absent".
        let bare = CpuEvidence::parse("processor\t: 0\nvendor_id\t: AuthenticAMD\n");
        assert_eq!(bare.has_flag("tdx_guest"), None);
    }

    #[test]
    fn an_sev_snp_guest_is_detected_and_corroborated() {
        let root = FakeRoot::new("snp-ok")
            .with("/dev/sev-guest", "")
            .with("/proc/cpuinfo", AMD_GUEST);
        assert_eq!(
            root.detect().expect("no contradiction"),
            Some(TeeType::SevSnp)
        );
    }

    /// The case the check exists for: a guest device on a CPU that cannot
    /// have produced it.
    #[test]
    fn a_sev_guest_device_on_an_intel_cpu_is_refused() {
        let root = FakeRoot::new("snp-intel")
            .with("/dev/sev-guest", "")
            .with("/proc/cpuinfo", INTEL_PLAIN);
        let err = root
            .detect()
            .expect_err("the vendor contradicts the device");
        assert!(format!("{err}").contains("GenuineIntel"), "{err}");
    }

    #[test]
    fn a_sev_guest_device_in_an_intel_td_is_refused() {
        // AMD vendor string and the TD flag together cannot both be true;
        // either way the device is not evidence of an SEV-SNP guest.
        let cpuinfo = "vendor_id\t: AuthenticAMD\nflags\t\t: fpu tdx_guest\n";
        let root = FakeRoot::new("snp-td")
            .with("/dev/sev-guest", "")
            .with("/proc/cpuinfo", cpuinfo);
        assert!(root.detect().is_err());
    }

    /// Absence of evidence is not a contradiction: an initramfs without
    /// `/proc` detects on the device alone, as before.
    #[test]
    fn without_cpuinfo_the_device_alone_decides() {
        let root = FakeRoot::new("snp-noproc").with("/dev/sev-guest", "");
        assert_eq!(
            root.detect().expect("nothing contradicts"),
            Some(TeeType::SevSnp)
        );
    }

    /// The host's PSP device is not a guest device: an EPYC host without a
    /// guest detects nothing (the 2026-09 regression `sev_snp.rs` describes).
    #[test]
    fn the_hosts_psp_device_is_not_a_tee() {
        let root = FakeRoot::new("host-psp")
            .with("/dev/sev", "")
            .with("/proc/cpuinfo", AMD_GUEST);
        assert_eq!(root.detect().expect("no device, no error"), None);
    }

    #[test]
    fn a_td_is_detected_and_needs_the_tdx_guest_flag() {
        let ok = FakeRoot::new("tdx-ok")
            .with("/dev/tdx_guest", "")
            .with("/proc/cpuinfo", INTEL_TD);
        assert_eq!(ok.detect().expect("corroborated"), Some(TeeType::Tdx));

        let no_flag = FakeRoot::new("tdx-noflag")
            .with("/dev/tdx_guest", "")
            .with("/proc/cpuinfo", INTEL_PLAIN);
        assert!(
            no_flag.detect().is_err(),
            "no tdx_guest flag, no TDX driver"
        );

        let amd = FakeRoot::new("tdx-amd")
            .with("/dev/tdx_guest", "")
            .with("/proc/cpuinfo", AMD_GUEST);
        assert!(amd.detect().is_err(), "a TDX device on an AMD CPU");
    }

    /// A TD may also show an SGX device; it is detected by its own.
    #[test]
    fn a_td_that_also_shows_an_sgx_device_is_a_td() {
        let root = FakeRoot::new("tdx-and-sgx")
            .with("/dev/tdx_guest", "")
            .with("/dev/sgx_enclave", "")
            .with("/proc/cpuinfo", INTEL_TD);
        assert_eq!(root.detect().expect("corroborated"), Some(TeeType::Tdx));
    }

    /// SGX was removed on 2026-10-02: an SGX device alone, in-kernel or
    /// out-of-tree, with or without the flag, is no TEE at all.
    #[test]
    fn an_sgx_device_alone_is_no_tee() {
        let in_kernel = FakeRoot::new("sgx-only")
            .with("/dev/sgx_enclave", "")
            .with("/proc/cpuinfo", INTEL_SGX);
        assert_eq!(in_kernel.detect().expect("no TEE, no error"), None);

        let legacy = FakeRoot::new("sgx-legacy-only")
            .with("/dev/sgx/enclave", "")
            .with("/proc/cpuinfo", INTEL_PLAIN);
        assert_eq!(legacy.detect().expect("no TEE, no error"), None);
    }

    /// A GPU's device nodes beside the CPU's never make a composite: the
    /// composite type comes from the measured profile, never from a
    /// detection (B300-06, decision Q-27).
    #[test]
    fn detection_never_yields_a_composite() {
        let snp = FakeRoot::new("snp-gpu")
            .with("/dev/sev-guest", "")
            .with("/dev/nvidiactl", "")
            .with("/dev/nvidia0", "")
            .with("/proc/cpuinfo", AMD_GUEST);
        assert_eq!(snp.detect().expect("corroborated"), Some(TeeType::SevSnp));
        let td = FakeRoot::new("tdx-gpu")
            .with("/dev/tdx_guest", "")
            .with("/dev/nvidiactl", "")
            .with("/dev/nvidia0", "")
            .with("/proc/cpuinfo", INTEL_TD);
        assert_eq!(td.detect().expect("corroborated"), Some(TeeType::Tdx));
    }

    #[test]
    fn no_device_is_no_tee_whatever_the_cpu_says() {
        let root = FakeRoot::new("nothing").with("/proc/cpuinfo", INTEL_TD);
        assert_eq!(root.detect().expect("no device, no error"), None);
    }

    /// A cpuinfo with no `vendor_id` (not x86, or truncated) contradicts
    /// nothing about the vendor.
    #[test]
    fn an_unknown_vendor_is_not_a_contradiction() {
        let cpu = CpuEvidence::parse("flags\t\t: fpu\n");
        assert!(corroborate(TeeType::SevSnp, "/dev/sev-guest", Some(&cpu)).is_ok());
    }
}
