//! The one module that calls into NVML. Every `unsafe` block of the crate
//! outside its tests is here, one operation each, with its `SAFETY:`.
//!
//! What it returns is bytes and raw values: no report is parsed, no
//! certificate read, no value judged (AI-EVD-01, AI-DRV-04). What it refuses
//! is only what would make those bytes untrue to what NVML wrote: a size
//! above its buffer, an empty report or chain, a CEC flag present with no
//! byte or neither 0 nor 1 (absent is absent whatever the size beside it).

use std::ffi::{c_uint, CStr};
use std::path::Path;

use libloading::os::unix::{Library, RTLD_LOCAL, RTLD_NOW};

use crate::error::{Error, Result};
use crate::ffi::{
    ConfComputeGpuAttestationReport, ConfComputeGpuCertificate, ConfComputeSystemState, NvmlDevice,
    NvmlDeviceGetArchitecture, NvmlDeviceGetConfComputeGpuAttestationReport, NvmlDeviceGetConfComputeGpuCertificate,
    NvmlDeviceGetCountV2, NvmlDeviceGetHandleByIndexV2, NvmlErrorString, NvmlInitV2, NvmlShutdown,
    NvmlSystemGetConfComputeGpusReadyState, NvmlSystemGetConfComputeState, NvmlSystemSetConfComputeGpusReadyState,
    ReturnCode, CC_ACCEPTING_CLIENT_REQUESTS_FALSE, CC_ACCEPTING_CLIENT_REQUESTS_TRUE,
    CC_CEC_ATTESTATION_REPORT_NOT_PRESENT, CC_CEC_ATTESTATION_REPORT_PRESENT, CC_GPU_ATTESTATION_REPORT_SIZE,
    CC_GPU_CEC_ATTESTATION_REPORT_SIZE, CC_GPU_CEC_NONCE_SIZE, GPU_ATTESTATION_CERT_CHAIN_SIZE, GPU_CERT_CHAIN_SIZE,
    SONAME,
};

/// The eleven functions, resolved before `nvmlInit_v2` is called.
#[derive(Clone, Copy, Debug)]
struct Functions {
    init: NvmlInitV2,
    shutdown: NvmlShutdown,
    error_string: NvmlErrorString,
    device_get_count: NvmlDeviceGetCountV2,
    device_get_handle_by_index: NvmlDeviceGetHandleByIndexV2,
    device_get_attestation_report: NvmlDeviceGetConfComputeGpuAttestationReport,
    device_get_certificate: NvmlDeviceGetConfComputeGpuCertificate,
    system_get_cc_state: NvmlSystemGetConfComputeState,
    system_get_ready_state: NvmlSystemGetConfComputeGpusReadyState,
    system_set_ready_state: NvmlSystemSetConfComputeGpusReadyState,
    device_get_architecture: NvmlDeviceGetArchitecture,
}

/// What a failed `dlopen` or `dlsym` said, `dlerror`'s text included.
/// libloading 0.9's `Display` of these errors is "dlopen failed" or "dlsym
/// failed" alone (its src/error.rs:136, 138), `dlerror`'s text being the
/// error's `source()` (src/error.rs:118): without it the cause the phase 1
/// trial reads (an `EPERM` under `MemoryDenyWriteExecute`, the name of an
/// unresolved symbol, a path that names nothing) would be thrown away.
fn dl_detail(e: &libloading::Error) -> String {
    std::error::Error::source(e).map_or_else(|| e.to_string(), |source| format!("{e}: {source}"))
}

/// One symbol of `library`, as the function pointer type `T` written from
/// `nvml.h` for `name` in `ffi.rs`. A symbol absent, or present at a null
/// address, is [`Error::SymbolMissing`].
fn symbol<T: Copy>(library: &Library, name: &'static str) -> Result<T> {
    // SAFETY: `T` is the `unsafe extern "C" fn` type declared in ffi.rs for
    // exactly this symbol, from its prototype in nvml.h (each type cites its
    // line). Read through `Option<T>`, whose null niche makes a null address
    // `None` rather than an invalid function pointer; libloading checks that
    // `Option<T>` has a pointer's size before reading it.
    let found = unsafe { library.get::<Option<T>>(name) };
    match found {
        Ok(symbol) => (*symbol).ok_or_else(|| Error::SymbolMissing {
            symbol: name,
            detail: "dlsym resolved it to a null address".to_owned(),
        }),
        Err(e) => Err(Error::SymbolMissing { symbol: name, detail: dl_detail(&e) }),
    }
}

impl Functions {
    /// Every symbol of `ffi::SYMBOLS`, in that order, the first one missing
    /// refusing the library.
    fn resolve(library: &Library) -> Result<Self> {
        Ok(Self {
            init: symbol(library, "nvmlInit_v2")?,
            shutdown: symbol(library, "nvmlShutdown")?,
            error_string: symbol(library, "nvmlErrorString")?,
            device_get_count: symbol(library, "nvmlDeviceGetCount_v2")?,
            device_get_handle_by_index: symbol(library, "nvmlDeviceGetHandleByIndex_v2")?,
            device_get_attestation_report: symbol(library, "nvmlDeviceGetConfComputeGpuAttestationReport")?,
            device_get_certificate: symbol(library, "nvmlDeviceGetConfComputeGpuCertificate")?,
            system_get_cc_state: symbol(library, "nvmlSystemGetConfComputeState")?,
            system_get_ready_state: symbol(library, "nvmlSystemGetConfComputeGpusReadyState")?,
            system_set_ready_state: symbol(library, "nvmlSystemSetConfComputeGpusReadyState")?,
            device_get_architecture: symbol(library, "nvmlDeviceGetArchitecture")?,
        })
    }

    /// `Ok` on `NVML_SUCCESS`, else [`Error::Nvml`] with the library's own
    /// text for the code (as nvml_client.cpp:149-154 logs it).
    fn check(&self, function: &'static str, code: ReturnCode) -> Result<()> {
        if code == ReturnCode::SUCCESS {
            return Ok(());
        }
        // SAFETY: `error_string` is `nvmlErrorString` (nvml.h:4521), which
        // takes any `nvmlReturn_t` and returns a pointer to a static string
        // or null; it may be called before or after a failed init.
        let text = unsafe { (self.error_string)(code) };
        let text = if text.is_null() {
            "(nvmlErrorString returned no text)".to_owned()
        } else {
            // SAFETY: a non-null result of nvmlErrorString is a
            // NUL-terminated string the library keeps for its lifetime;
            // `self` holds the library loaded while it is read and copied.
            unsafe { CStr::from_ptr(text) }.to_string_lossy().into_owned()
        };
        Err(Error::Nvml { function, code, text })
    }
}

/// A size NVML wrote, as a `usize` no larger than the buffer it describes.
/// Above it is [`Error::SizeOutOfRange`]: never truncated, since a
/// truncated report would still be sent as if whole.
fn bounded(field: &'static str, size: u32, max: usize) -> Result<usize> {
    let n = usize::try_from(size).unwrap_or(usize::MAX);
    if n > max {
        return Err(Error::SizeOutOfRange { field, size, max });
    }
    Ok(n)
}

/// The library, loaded and initialised. `nvmlShutdown` is called once, by
/// [`Nvml::close`] or else on drop.
///
/// `Send` and `Sync` by its parts (libloading's `Library` and function
/// pointers): NVML "is thread-safe so it is safe to make simultaneous NVML
/// calls from multiple threads" (nvml.h:44).
#[derive(Debug)]
pub struct Nvml {
    functions: Functions,
    shut_down: bool,
    // Held, never read: the functions above point into it. Last, so that
    // it is dropped (dlclose) after `Drop::drop` has called nvmlShutdown
    // through `functions`.
    _library: Library,
}

/// `nvmlSystemGetConfComputeState`, as NVML wrote it (nvml.h:4091-4095),
/// raw: no boolean is derived here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CcState {
    /// `environment`: `NVML_CC_SYSTEM_ENVIRONMENT_*` (nvml.h:4081-4083).
    pub environment: u32,
    /// `ccFeature`: `NVML_CC_SYSTEM_FEATURE_*` (nvml.h:4088-4089).
    pub cc_feature: u32,
    /// `devToolsMode`: `NVML_CC_SYSTEM_DEVTOOLS_MODE_*` (nvml.h:4075-4076).
    pub dev_tools_mode: u32,
}

impl Nvml {
    /// Load `libnvidia-ml.so.1` by its soname, resolve the eleven symbols,
    /// then call `nvmlInit_v2`.
    ///
    /// # Errors
    ///
    /// [`Error::LibraryNotFound`], [`Error::SymbolMissing`] (before any
    /// initialisation), or [`Error::Nvml`] from `nvmlInit_v2`.
    pub fn open() -> Result<Self> {
        Self::load(SONAME)
    }

    /// The same as [`Nvml::open`] with the library at `path`: the tests'
    /// fake library, or a driver's library named explicitly for a trial.
    ///
    /// # Errors
    ///
    /// As [`Nvml::open`].
    pub fn open_path(path: &Path) -> Result<Self> {
        Self::load(path.as_os_str())
    }

    fn load<P>(name: P) -> Result<Self>
    where
        P: libloading::AsFilename + AsRef<std::ffi::OsStr>,
    {
        let shown = name.as_ref().to_string_lossy().into_owned();
        // RTLD_NOW where NVIDIA's client passes RTLD_LAZY
        // (nvml_client.cpp:195): a library with an unresolved symbol is
        // refused here, when it is loaded, rather than at the first call
        // that reaches it (held by the test
        // an_unresolved_symbol_refuses_the_library_at_load). RTLD_LOCAL as
        // NVIDIA's: its symbols stay out of the process's global namespace.
        //
        // SAFETY: loading runs the library's initialisers (and its
        // finalisers at dlclose). The library is NVIDIA's NVML, whose
        // initialisers are run by every NVML client this way
        // (nvml_client.cpp:195), or the fake the tests build, which has none.
        let library = unsafe { Library::open(Some(name), RTLD_NOW | RTLD_LOCAL) }
            .map_err(|e| Error::LibraryNotFound { name: shown, detail: dl_detail(&e) })?;
        let functions = Functions::resolve(&library)?;
        // SAFETY: nvmlInit_v2 (nvml.h:4450) takes no argument; NVML counts
        // initialisations (nvml.h:1527), and the matching nvmlShutdown is
        // made once by `close` or `Drop`, never when this init failed.
        let rc = unsafe { (functions.init)() };
        functions.check("nvmlInit_v2", rc)?;
        Ok(Self { functions, shut_down: false, _library: library })
    }

    /// The number of GPUs `nvmlDeviceGetCount_v2` reports, including any
    /// this process may not talk to (nvml.h:5085-5090): their handle is then
    /// refused by [`Nvml::device`].
    ///
    /// # Errors
    ///
    /// [`Error::Nvml`].
    pub fn device_count(&self) -> Result<u32> {
        let mut count: c_uint = 0;
        // SAFETY: nvmlDeviceGetCount_v2 (nvml.h:5096) writes one unsigned
        // int through a valid pointer to a local.
        let rc = unsafe { (self.functions.device_get_count)(&raw mut count) };
        self.functions.check("nvmlDeviceGetCount_v2", rc)?;
        Ok(count)
    }

    /// The GPU at `index`. `NVML_ERROR_NO_PERMISSION` is an error like any
    /// other (AI-EVD-03): a GPU the agent cannot read is never a GPU fewer.
    ///
    /// # Errors
    ///
    /// [`Error::Nvml`] from `nvmlDeviceGetHandleByIndex_v2`.
    pub fn device(&self, index: u32) -> Result<Device<'_>> {
        let mut handle = NvmlDevice { handle: std::ptr::null_mut() };
        // SAFETY: nvmlDeviceGetHandleByIndex_v2 (nvml.h:5164) reads an index
        // and writes one nvmlDevice_t through a valid pointer to a local.
        let rc = unsafe { (self.functions.device_get_handle_by_index)(index, &raw mut handle) };
        self.functions.check("nvmlDeviceGetHandleByIndex_v2", rc)?;
        Ok(Device { nvml: self, handle, index })
    }

    /// `nvmlSystemGetConfComputeState`, raw.
    ///
    /// # Errors
    ///
    /// [`Error::Nvml`].
    pub fn cc_state(&self) -> Result<CcState> {
        let mut state = ConfComputeSystemState::default();
        // SAFETY: nvmlSystemGetConfComputeState (nvml.h:8546) writes one
        // nvmlConfComputeSystemState_t (nvml.h:4091-4095, the layout the
        // tests hold to the C compiler's) through a valid pointer.
        let rc = unsafe { (self.functions.system_get_cc_state)(&raw mut state) };
        self.functions.check("nvmlSystemGetConfComputeState", rc)?;
        Ok(CcState {
            environment: state.environment,
            cc_feature: state.cc_feature,
            dev_tools_mode: state.dev_tools_mode,
        })
    }

    /// `nvmlSystemGetConfComputeGpusReadyState`, raw:
    /// `NVML_CC_ACCEPTING_CLIENT_REQUESTS_TRUE` (1) or `_FALSE` (0) as NVML
    /// wrote it, any other value returned as written.
    ///
    /// # Errors
    ///
    /// [`Error::Nvml`].
    pub fn gpus_ready_state(&self) -> Result<u32> {
        let mut accepting: c_uint = 0;
        // SAFETY: nvmlSystemGetConfComputeGpusReadyState (nvml.h:8581)
        // writes one unsigned int through a valid pointer to a local.
        let rc = unsafe { (self.functions.system_get_ready_state)(&raw mut accepting) };
        self.functions.check("nvmlSystemGetConfComputeGpusReadyState", rc)?;
        Ok(accepting)
    }

    /// `nvmlSystemSetConfComputeGpusReadyState` (nvml.h:8673-8688): `true`
    /// lets the GPUs accept work. Which result allows it, and when, is the
    /// caller's decision (AI-DRV-03); this crate decides nothing.
    ///
    /// # Errors
    ///
    /// [`Error::Nvml`].
    pub fn set_gpus_ready_state(&self, accepting: bool) -> Result<()> {
        let value = if accepting { CC_ACCEPTING_CLIENT_REQUESTS_TRUE } else { CC_ACCEPTING_CLIENT_REQUESTS_FALSE };
        // SAFETY: nvmlSystemSetConfComputeGpusReadyState (nvml.h:8688)
        // takes one unsigned int by value, 0 or 1 here (nvml.h:4131-4132).
        let rc = unsafe { (self.functions.system_set_ready_state)(value) };
        self.functions.check("nvmlSystemSetConfComputeGpusReadyState", rc)
    }

    /// Shut NVML down now, and say what `nvmlShutdown` answered, which
    /// `Drop` cannot. Either way it is not called again.
    ///
    /// # Errors
    ///
    /// [`Error::Nvml`] from `nvmlShutdown`.
    pub fn close(mut self) -> Result<()> {
        self.shut_down = true;
        // SAFETY: nvmlShutdown (nvml.h:4500) takes no argument and matches
        // the one successful nvmlInit_v2 this value holds; `shut_down` is
        // set first, so `Drop` will not call it a second time.
        let rc = unsafe { (self.functions.shutdown)() };
        self.functions.check("nvmlShutdown", rc)
    }
}

impl Drop for Nvml {
    fn drop(&mut self) {
        if !self.shut_down {
            self.shut_down = true;
            // SAFETY: as in `close`: the one shutdown matching this value's
            // successful init. Its code cannot be returned from a drop (and
            // this crate logs nothing); `close` exists to read it.
            let _ = unsafe { (self.functions.shutdown)() };
        }
        // `self._library` is dropped (dlclose) after this function returns.
    }
}

/// One GPU, borrowed from the [`Nvml`] that found it.
#[derive(Debug)]
pub struct Device<'a> {
    nvml: &'a Nvml,
    handle: NvmlDevice,
    index: u32,
}

// SAFETY: a `Device` is an opaque NVML handle and a shared borrow of an
// `Nvml`, which is `Sync`. NVML is thread-safe (nvml.h:44), so one GPU's
// handle may be used from another thread than the one that obtained it, as
// collecting eight GPUs' evidence in parallel will. The handle is never
// dereferenced on this side.
unsafe impl Send for Device<'_> {}

/// A GPU attestation report as NVML returned it: the bytes, uninterpreted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestationReport {
    /// `attestationReport[..attestationReportSize]`.
    pub report: Vec<u8>,
    /// `cecAttestationReport[..cecAttestationReportSize]` when
    /// `isCecAttestationReportPresent` is 1, else `None`.
    pub cec_report: Option<Vec<u8>>,
}

/// A GPU's certificate chains as NVML returned them, uninterpreted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    /// `certChain[..certChainSize]` (may be empty).
    pub cert_chain: Vec<u8>,
    /// `attestationCertChain[..attestationCertChainSize]`: the chain
    /// NVIDIA's client sends as evidence (nvml_client.cpp:301-312), PEM.
    pub attestation_cert_chain: Vec<u8>,
}

impl Device<'_> {
    /// The index this device was obtained at.
    #[must_use]
    pub const fn index(&self) -> u32 {
        self.index
    }

    /// `nvmlDeviceGetArchitecture`, raw (`ffi::ARCH_BLACKWELL` is 10,
    /// `ffi::ARCH_HOPPER` 9). Nothing is concluded from it here: an agent
    /// declares, the verifier judges.
    ///
    /// # Errors
    ///
    /// [`Error::Nvml`].
    pub fn architecture(&self) -> Result<u32> {
        let mut arch: c_uint = 0;
        // SAFETY: nvmlDeviceGetArchitecture (nvml.h:9123) reads a handle the
        // library gave (`self.handle`, the library still loaded through
        // `self.nvml`) and writes one unsigned int through a valid pointer.
        let rc = unsafe { (self.nvml.functions.device_get_architecture)(self.handle, &raw mut arch) };
        self.nvml.functions.check("nvmlDeviceGetArchitecture", rc)?;
        Ok(arch)
    }

    /// `nvmlDeviceGetConfComputeGpuAttestationReport` with `nonce` written
    /// into the structure's input field first, as NVIDIA's clients do
    /// (nvml_client.cpp:318-328; go-nvtrust `nvml_handler.go:120-121`).
    ///
    /// # Errors
    ///
    /// [`Error::Nvml`]; [`Error::SizeOutOfRange`] for a size above its
    /// buffer; [`Error::EmptyReport`]; [`Error::CecFlagInconsistent`].
    pub fn attestation_report(&self, nonce: &[u8; CC_GPU_CEC_NONCE_SIZE]) -> Result<AttestationReport> {
        // 12332 bytes: on the heap, zeroed without unsafe.
        let mut raw = Box::new(ConfComputeGpuAttestationReport::zeroed());
        raw.nonce = *nonce;
        // SAFETY: nvmlDeviceGetConfComputeGpuAttestationReport
        // (nvml.h:8636-8637) reads a handle the library gave and the nonce,
        // and writes into one nvmlConfComputeGpuAttestationReport_t
        // (nvml.h:4158-4165, the layout the tests hold to the C compiler's)
        // through a valid, exclusive pointer to a boxed value of that size.
        let rc = unsafe { (self.nvml.functions.device_get_attestation_report)(self.handle, &raw mut *raw) };
        self.nvml.functions.check("nvmlDeviceGetConfComputeGpuAttestationReport", rc)?;
        let n = bounded("attestationReportSize", raw.attestation_report_size, CC_GPU_ATTESTATION_REPORT_SIZE)?;
        if n == 0 {
            return Err(Error::EmptyReport);
        }
        let cec_report = cec_report(&raw)?;
        Ok(AttestationReport { report: raw.attestation_report[..n].to_vec(), cec_report })
    }

    /// `nvmlDeviceGetConfComputeGpuCertificate`.
    ///
    /// # Errors
    ///
    /// [`Error::Nvml`]; [`Error::SizeOutOfRange`] for a size above its
    /// buffer; [`Error::EmptyCertChain`] for an empty attestation chain.
    pub fn certificate(&self) -> Result<Certificate> {
        // 9224 bytes: on the heap, zeroed without unsafe.
        let mut raw = Box::new(ConfComputeGpuCertificate::zeroed());
        // SAFETY: nvmlDeviceGetConfComputeGpuCertificate (nvml.h:8617-8618)
        // reads a handle the library gave and writes into one
        // nvmlConfComputeGpuCertificate_t (nvml.h:4140-4145, the layout the
        // tests hold to the C compiler's) through a valid, exclusive pointer.
        let rc = unsafe { (self.nvml.functions.device_get_certificate)(self.handle, &raw mut *raw) };
        self.nvml.functions.check("nvmlDeviceGetConfComputeGpuCertificate", rc)?;
        let chain = bounded("certChainSize", raw.cert_chain_size, GPU_CERT_CHAIN_SIZE)?;
        let attestation =
            bounded("attestationCertChainSize", raw.attestation_cert_chain_size, GPU_ATTESTATION_CERT_CHAIN_SIZE)?;
        if attestation == 0 {
            return Err(Error::EmptyCertChain);
        }
        Ok(Certificate {
            cert_chain: raw.cert_chain[..chain].to_vec(),
            attestation_cert_chain: raw.attestation_cert_chain[..attestation].to_vec(),
        })
    }
}

/// The CEC report when, and only when, its flag says present with some
/// bytes; a flag that says absent is `None` whatever the size beside it;
/// anything else is refused. The size is not read when the flag says
/// absent: NVML 595.58.03 on eight HGX B300 (the B300 host, 2026-10-21)
/// wrote the flag 0 with `cecAttestationReportSize` 4096, the buffer's
/// size, which this function refused until then, so no GPU evidence was
/// ever collected on real hardware.
fn cec_report(raw: &ConfComputeGpuAttestationReport) -> Result<Option<Vec<u8>>> {
    let flag = raw.is_cec_attestation_report_present;
    let size = raw.cec_attestation_report_size;
    match flag {
        CC_CEC_ATTESTATION_REPORT_NOT_PRESENT => Ok(None),
        CC_CEC_ATTESTATION_REPORT_PRESENT if size > 0 => {
            let n = bounded("cecAttestationReportSize", size, CC_GPU_CEC_ATTESTATION_REPORT_SIZE)?;
            Ok(Some(raw.cec_attestation_report[..n].to_vec()))
        }
        _ => Err(Error::CecFlagInconsistent { flag, size }),
    }
}
