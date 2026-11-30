//! The crate against the fake library of `tests/fake/fake_nvml.c`, compiled
//! per test by `test_fake`. What these tests prove is the plumbing: the
//! layouts, the symbols, the codes, the bounds, the order of the calls.
//! What a real driver writes (the nonce's place in a real report, the real
//! sizes, the CEC report, NO_PERMISSION under the agent's unit, the ready
//! state) is the phase 1 trial's to observe; nothing here observes it.

use std::fmt::Write as _;
use std::mem::{offset_of, size_of};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::ffi::{
    ConfComputeGpuAttestationReport, ConfComputeGpuCertificate, ConfComputeSystemState, NvmlDevice, ARCH_BLACKWELL,
    ARCH_HOPPER, ARCH_UNKNOWN, CC_ACCEPTING_CLIENT_REQUESTS_FALSE, CC_ACCEPTING_CLIENT_REQUESTS_TRUE,
    CC_CEC_ATTESTATION_REPORT_NOT_PRESENT, CC_CEC_ATTESTATION_REPORT_PRESENT, CC_GPU_ATTESTATION_REPORT_SIZE,
    CC_GPU_CEC_ATTESTATION_REPORT_SIZE, CC_GPU_CEC_NONCE_SIZE, GPU_ATTESTATION_CERT_CHAIN_SIZE, GPU_CERT_CHAIN_SIZE,
};
use crate::test_fake::{vector_chain, vector_report, Fake};
use crate::{CcState, Error, Nvml, ReturnCode, SONAME, SYMBOLS};

/// sha256 of NVIDIA's Blackwell GSP report, decoded (manifest.json).
const REPORT_SHA256: &str = "5fec340fd11c818ef1418c77992878a3e8354c7cf453579705b1ba018a9a6a99";
/// sha256 of NVIDIA's GB100 chain, PEM without `\r` (manifest.json).
const CHAIN_SHA256: &str = "e7f4f73380aabac5d0e43f69a3c6ae4913a55dc0d376372c764632c25e91dfc1";

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().fold(String::new(), |mut hex, b| {
        let _ = write!(hex, "{b:02x}");
        hex
    })
}

fn open(fake: &Fake) -> Nvml {
    Nvml::open_path(&fake.path).expect("the fake opens")
}

fn nonce() -> [u8; CC_GPU_CEC_NONCE_SIZE] {
    let mut n = [0u8; CC_GPU_CEC_NONCE_SIZE];
    for (i, b) in n.iter_mut().enumerate() {
        *b = u8::try_from(i + 1).expect("small");
    }
    n
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn the_struct_layouts_agree_with_the_c_compiler() {
    let fake = Fake::build("layouts", &[]);
    let rust = [
        size_of::<ConfComputeGpuAttestationReport>(),
        offset_of!(ConfComputeGpuAttestationReport, attestation_report_size),
        offset_of!(ConfComputeGpuAttestationReport, cec_attestation_report_size),
        offset_of!(ConfComputeGpuAttestationReport, nonce),
        offset_of!(ConfComputeGpuAttestationReport, attestation_report),
        offset_of!(ConfComputeGpuAttestationReport, cec_attestation_report),
        size_of::<ConfComputeGpuCertificate>(),
        offset_of!(ConfComputeGpuCertificate, attestation_cert_chain),
        size_of::<ConfComputeSystemState>(),
        offset_of!(ConfComputeSystemState, cc_feature),
        offset_of!(ConfComputeSystemState, dev_tools_mode),
        size_of::<NvmlDevice>(),
    ];
    // Computed by hand from nvml.h:4140-4145 and 4158-4165 (unsigned int 4
    // bytes, unsigned char 1, no padding at an alignment of 4) and 158-161
    // (one pointer): a second reading the C compiler's must also equal.
    let by_hand = [12_332, 4, 8, 12, 44, 8_236, 9_224, 4_104, 12, 4, 8, 8];
    assert_eq!(rust, by_hand, "the Rust layout is not the one read from nvml.h by hand");
    let c = fake.layout().map(|v| usize::try_from(v).expect("size"));
    assert_eq!(rust, c, "the Rust layout is not the C compiler's");
}

#[test]
fn a_library_that_does_not_exist_is_named() {
    let missing = std::env::temp_dir().join("occam-nvml-no-such-dir").join("no-such-libnvidia-ml.so.1");
    let err = Nvml::open_path(&missing).expect_err("nothing to load");
    match &err {
        Error::LibraryNotFound { name, detail } => {
            assert!(name.ends_with("no-such-libnvidia-ml.so.1"), "{name}");
            // dlerror's own text, not libloading's "dlopen failed" alone: the
            // path it could not open and why.
            assert!(detail.starts_with("dlopen failed: "), "{detail}");
            assert!(
                detail.contains("no-such-libnvidia-ml.so.1") && detail.contains("No such file or directory"),
                "dlerror's text is carried: {detail}"
            );
        }
        other => panic!("a missing library is LibraryNotFound, not {other:?}"),
    }
    assert!(err.to_string().contains("no-such-libnvidia-ml.so.1"), "{err}");
}

#[test]
fn a_missing_symbol_is_refused_before_init() {
    let fake = Fake::build("missing_symbol", &["FAKE_OMIT_SET_READY_STATE"]);
    let err = Nvml::open_path(&fake.path).expect_err("a symbol is missing");
    match &err {
        Error::SymbolMissing { symbol, detail } => {
            assert_eq!(*symbol, "nvmlSystemSetConfComputeGpusReadyState");
            // dlerror's own text, not libloading's "dlsym failed" alone.
            assert!(detail.starts_with("dlsym failed: "), "{detail}");
            assert!(
                detail.contains("undefined symbol: nvmlSystemSetConfComputeGpusReadyState"),
                "dlerror names the symbol: {detail}"
            );
        }
        other => panic!("expected SymbolMissing, got {other:?}"),
    }
    assert_eq!(fake.init_calls(), 0, "nvmlInit_v2 ran before every symbol was resolved");
}

#[test]
fn an_unresolved_symbol_refuses_the_library_at_load() {
    // The fake with a function that calls a symbol no object defines,
    // linked lazily: under NVIDIA's RTLD_LAZY (nvml_client.cpp:195) it would
    // load and fail only at the first call reaching that function; under
    // this crate's RTLD_NOW (nvml.rs) it is refused when it is loaded.
    let path = Fake::compile(
        "unresolved",
        &["FAKE_UNRESOLVED"],
        &["-Wl,-z,lazy", "-Wl,--unresolved-symbols=ignore-all"],
    );
    let err = Nvml::open_path(&path).expect_err("a library with an unresolved symbol is refused at load");
    match &err {
        Error::LibraryNotFound { name, detail } => {
            assert!(name.ends_with("unresolved.so"), "{name}");
            assert!(detail.contains("fake_symbol_that_does_not_exist"), "dlerror names the symbol: {detail}");
        }
        other => panic!("an unresolved symbol is LibraryNotFound at load, not {other:?}"),
    }
    // The control, opened only after the refusal, so that the crate's
    // dlopen was the object's first load: the same object loads under
    // RTLD_LAZY, its probe and its counters there, so the refusal above is
    // the binding mode's and not a broken build. A toolchain that ignored
    // `-z lazy` (DF_BIND_NOW) fails here, saying so.
    let control = Fake::open_lazy(path).unwrap_or_else(|e| {
        panic!("the unresolved fake did not load under RTLD_LAZY: the toolchain did not honour -z lazy ({e})")
    });
    assert!(control.defines("fake_unresolved_probe"), "the variant was compiled without FAKE_UNRESOLVED");
    assert_eq!(control.init_calls(), 0, "nvmlInit_v2 ran in an object the crate refused");
}

#[test]
fn an_init_failure_carries_the_nvml_code_and_text() {
    let fake = Fake::build("init_failure", &["FAKE_INIT_RC=9"]);
    let err = Nvml::open_path(&fake.path).expect_err("init fails");
    assert_eq!(
        err,
        Error::Nvml {
            function: "nvmlInit_v2",
            code: ReturnCode::DRIVER_NOT_LOADED,
            text: "fake: Driver Not Loaded".to_owned(),
        }
    );
    let shown = err.to_string();
    assert!(shown.contains("NVML_ERROR_DRIVER_NOT_LOADED (9)") && shown.contains("fake: Driver Not Loaded"), "{shown}");
    assert_eq!(fake.init_calls(), 1);
    assert_eq!(fake.shutdown_calls(), 0, "nothing to shut down after a failed init");
}

#[test]
fn the_symbol_names_are_the_headers() {
    assert_eq!(SONAME, "libnvidia-ml.so.1");
    assert_eq!(
        SYMBOLS,
        [
            "nvmlInit_v2",
            "nvmlShutdown",
            "nvmlErrorString",
            "nvmlDeviceGetCount_v2",
            "nvmlDeviceGetHandleByIndex_v2",
            "nvmlDeviceGetConfComputeGpuAttestationReport",
            "nvmlDeviceGetConfComputeGpuCertificate",
            "nvmlSystemGetConfComputeState",
            "nvmlSystemGetConfComputeGpusReadyState",
            "nvmlSystemSetConfComputeGpusReadyState",
            "nvmlDeviceGetArchitecture",
        ]
    );
    // And the loader resolves exactly these: nvml.rs names each one.
    let source = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/nvml.rs")).expect("nvml.rs");
    for symbol in SYMBOLS {
        assert_eq!(source.matches(&format!("symbol(library, \"{symbol}\")")).count(), 1, "{symbol}");
    }
}

#[test]
fn the_device_count_and_handles_follow_the_fake() {
    let fake = Fake::build("count", &["FAKE_DEVICE_COUNT=8"]);
    let nvml = open(&fake);
    assert_eq!(nvml.device_count().expect("count"), 8);
    for i in 0..8 {
        assert_eq!(nvml.device(i).expect("a handle").index(), i);
    }
    let err = nvml.device(8).expect_err("no ninth GPU");
    assert!(
        matches!(err, Error::Nvml { function: "nvmlDeviceGetHandleByIndex_v2", code: ReturnCode::INVALID_ARGUMENT, .. }),
        "{err:?}"
    );

    // The count's own code: the fake writes 8, then answers
    // NVML_ERROR_OPERATING_SYSTEM; the 8 must not be returned.
    let fake = Fake::build("count_refused", &["FAKE_DEVICE_COUNT=8", "FAKE_COUNT_RC=17"]);
    assert_eq!(
        open(&fake).device_count(),
        Err(Error::Nvml {
            function: "nvmlDeviceGetCount_v2",
            code: ReturnCode::OPERATING_SYSTEM,
            text: "fake: Unknown Error".to_owned(),
        })
    );
}

#[test]
fn a_device_without_permission_is_an_error_not_a_gap() {
    let fake = Fake::build(
        "no_permission",
        &["FAKE_DEVICE_COUNT=8", "FAKE_NO_PERMISSION_INDEX=3", "FAKE_REPORT_FAIL_INDEX=5"],
    );
    let nvml = open(&fake);
    assert_eq!(nvml.device_count().expect("count"), 8, "the _v2 count includes the GPU we may not read");
    // The fake writes a plausible handle for GPU 3, then answers
    // NO_PERMISSION: the handle must not be returned.
    let err = nvml.device(3).expect_err("no permission on GPU 3");
    assert!(
        matches!(err, Error::Nvml { function: "nvmlDeviceGetHandleByIndex_v2", code: ReturnCode::NO_PERMISSION, .. }),
        "{err:?}"
    );
    nvml.device(2).expect("GPU 2");
    nvml.device(4).expect("GPU 4");
    // A GPU whose report call fails is an error too, never an empty report.
    let err = nvml.device(5).expect("GPU 5").attestation_report(&nonce()).expect_err("the report fails");
    assert!(
        matches!(
            err,
            Error::Nvml { function: "nvmlDeviceGetConfComputeGpuAttestationReport", code: ReturnCode::NOT_SUPPORTED, .. }
        ),
        "{err:?}"
    );
}

#[test]
fn the_report_is_the_fakes_bytes_with_the_nonce_where_it_put_it() {
    let vector = vector_report();
    assert_eq!(vector.len(), 4121);
    assert_eq!(sha256_hex(&vector), REPORT_SHA256, "the fixture is not NVIDIA's published report");
    let ours = nonce();
    assert_ne!(vector[4..36], ours, "the published report must carry another nonce, or this proves nothing");

    let fake = Fake::build("report", &[]);
    let nvml = open(&fake);
    let got = nvml.device(0).expect("GPU 0").attestation_report(&ours).expect("a report");
    assert_eq!(got.report.len(), 4121);
    assert_eq!(got.report[..4], [0x11, 0xe0, 0x01, 0xff]);
    // The fake's simulation: the nonce it received, at bytes 4 to 36.
    assert_eq!(got.report[4..36], ours, "the nonce did not reach the library whole");
    assert_eq!(got.report[36..], vector[36..]);
    assert_eq!(got.cec_report, None);

    // The call's own code: the fake writes the report, its sizes, a CEC
    // report and the nonce, then answers NVML_ERROR_TIMEOUT; none of it may
    // be returned as evidence.
    let fake = Fake::build("report_refused", &["FAKE_REPORT_RC=10", "FAKE_CEC_PRESENT=1", "FAKE_CEC_SIZE=2017"]);
    assert_eq!(
        open(&fake).device(0).expect("GPU 0").attestation_report(&ours),
        Err(Error::Nvml {
            function: "nvmlDeviceGetConfComputeGpuAttestationReport",
            code: ReturnCode::TIMEOUT,
            text: "fake: Unknown Error".to_owned(),
        })
    );
}

#[test]
fn a_report_size_above_its_buffer_is_refused() {
    let fake = Fake::build("report_too_big", &["FAKE_REPORT_SIZE=0x2001"]);
    let nvml = open(&fake);
    let err = nvml.device(0).expect("GPU 0").attestation_report(&nonce()).expect_err("too big");
    assert_eq!(err, Error::SizeOutOfRange { field: "attestationReportSize", size: 8193, max: 8192 });

    // The bound itself is admitted (nvml.h:4151, 4158-4165): a size equal to the
    // buffer is the whole buffer. The fake read the 4121 bytes of the vector
    // into it and wrote nothing after them, which the crate had zeroed.
    let fake = Fake::build("report_exact", &["FAKE_REPORT_SIZE=0x2000"]);
    let ours = nonce();
    let got = open(&fake).device(0).expect("GPU 0").attestation_report(&ours).expect("a report of 8192 bytes");
    assert_eq!(got.report.len(), 8192);
    let vector = vector_report();
    assert_eq!(got.report[4..36], ours);
    assert_eq!(got.report[36..4121], vector[36..]);
    assert!(got.report[4121..].iter().all(|&b| b == 0), "the bytes after the vector are the zeroed buffer");
}

#[test]
fn an_empty_report_is_refused() {
    let fake = Fake::build("report_empty", &["FAKE_REPORT_SIZE=0"]);
    let nvml = open(&fake);
    let err = nvml.device(0).expect("GPU 0").attestation_report(&nonce()).expect_err("empty");
    assert_eq!(err, Error::EmptyReport);
}

#[test]
fn the_cec_report_is_returned_only_when_the_flag_says_present() {
    let report = |variant: &str, defines: &[&str]| {
        let fake = Fake::build(variant, defines);
        let nvml = open(&fake);
        let device = nvml.device(0).expect("GPU 0");
        device.attestation_report(&nonce())
    };
    let present = report("cec_present", &["FAKE_CEC_PRESENT=1", "FAKE_CEC_SIZE=2017"]).expect("present");
    let expected: Vec<u8> = (0..2017usize).map(|i| u8::try_from((i * 7 + 3) & 0xff).expect("byte")).collect();
    assert_eq!(present.cec_report, Some(expected));
    assert_eq!(
        report("cec_flag_two", &["FAKE_CEC_PRESENT=2", "FAKE_CEC_SIZE=2017"]),
        Err(Error::CecFlagInconsistent { flag: 2, size: 2017 })
    );
    assert_eq!(
        report("cec_present_empty", &["FAKE_CEC_PRESENT=1", "FAKE_CEC_SIZE=0"]),
        Err(Error::CecFlagInconsistent { flag: 1, size: 0 })
    );
    // Absent whatever the size: NVML 595.58.03 on HGX B300 wrote the flag 0
    // with the buffer's size, 4096 (the B300 host, 2026-10-21).
    assert_eq!(report("cec_absent_with_bytes", &["FAKE_CEC_PRESENT=0", "FAKE_CEC_SIZE=5"]).expect("absent").cec_report, None);
    assert_eq!(
        report("cec_absent_b300", &["FAKE_CEC_PRESENT=0", "FAKE_CEC_SIZE=0x1000"]).expect("absent, as on B300").cec_report,
        None
    );
    assert_eq!(
        report("cec_too_big", &["FAKE_CEC_PRESENT=1", "FAKE_CEC_SIZE=0x1001"]),
        Err(Error::SizeOutOfRange { field: "cecAttestationReportSize", size: 4097, max: 4096 })
    );
    assert_eq!(report("cec_absent", &[]).expect("absent").cec_report, None);
    // The bound itself is admitted (nvml.h:4152, 4158-4165).
    let exact = report("cec_exact", &["FAKE_CEC_PRESENT=1", "FAKE_CEC_SIZE=0x1000"]).expect("a CEC report of 4096 bytes");
    let expected: Vec<u8> = (0..4096usize).map(|i| u8::try_from((i * 7 + 3) & 0xff).expect("byte")).collect();
    assert_eq!(exact.cec_report, Some(expected));
}

#[test]
fn the_certificate_chains_are_the_fakes_bytes() {
    let vector = vector_chain();
    assert_eq!(vector.len(), 4902);
    assert_eq!(sha256_hex(&vector), CHAIN_SHA256, "the fixture is not NVIDIA's published chain");
    let fake = Fake::build("certificate", &[]);
    let nvml = open(&fake);
    let got = nvml.device(0).expect("GPU 0").certificate().expect("chains");
    assert_eq!(got.attestation_cert_chain, vector);
    assert_eq!(String::from_utf8_lossy(&got.attestation_cert_chain).matches("BEGIN CERTIFICATE").count(), 5);
    let pattern: Vec<u8> = (0..300usize).map(|i| u8::try_from((i * 13 + 5) & 0xff).expect("byte")).collect();
    assert_eq!(got.cert_chain, pattern);

    // The call's own code: the fake fills both chains, then answers
    // NVML_ERROR_NO_DATA; the chains must not be returned as evidence.
    let fake = Fake::build("certificate_refused", &["FAKE_CERT_RC=21"]);
    let nvml = open(&fake);
    assert_eq!(
        nvml.device(0).expect("GPU 0").certificate(),
        Err(Error::Nvml {
            function: "nvmlDeviceGetConfComputeGpuCertificate",
            code: ReturnCode::NO_DATA,
            text: "fake: Unknown Error".to_owned(),
        })
    );
}

#[test]
fn a_chain_size_above_its_buffer_or_empty_is_refused() {
    let certificate = |variant: &str, defines: &[&str]| {
        let fake = Fake::build(variant, defines);
        let nvml = open(&fake);
        let device = nvml.device(0).expect("GPU 0");
        device.certificate()
    };
    assert_eq!(
        certificate("att_chain_too_big", &["FAKE_ATT_CHAIN_SIZE=0x1401"]),
        Err(Error::SizeOutOfRange { field: "attestationCertChainSize", size: 5121, max: 5120 })
    );
    assert_eq!(certificate("att_chain_empty", &["FAKE_ATT_CHAIN_SIZE=0"]), Err(Error::EmptyCertChain));
    assert_eq!(
        certificate("chain_too_big", &["FAKE_CHAIN_SIZE=0x1001"]),
        Err(Error::SizeOutOfRange { field: "certChainSize", size: 4097, max: 4096 })
    );

    // The bounds themselves are admitted (nvml.h:4137-4138, 4140-4145): a
    // size equal to its buffer is the whole buffer.
    let vector = vector_chain();
    let exact = certificate("att_chain_exact", &["FAKE_ATT_CHAIN_SIZE=0x1400"]).expect("a chain of 5120 bytes");
    assert_eq!(exact.attestation_cert_chain.len(), 5120);
    assert_eq!(exact.attestation_cert_chain[..vector.len()], vector[..]);
    assert!(
        exact.attestation_cert_chain[vector.len()..].iter().all(|&b| b == 0),
        "the bytes after the vector are the zeroed buffer"
    );
    let exact = certificate("chain_exact", &["FAKE_CHAIN_SIZE=0x1000"]).expect("a certChain of 4096 bytes");
    let pattern: Vec<u8> = (0..4096usize).map(|i| u8::try_from((i * 13 + 5) & 0xff).expect("byte")).collect();
    assert_eq!(exact.cert_chain, pattern);
}

#[test]
fn the_cc_state_is_returned_raw() {
    let fake = Fake::build("cc_state_prod", &["FAKE_CC_ENV=2", "FAKE_CC_FEATURE=1", "FAKE_DEVTOOLS=0"]);
    assert_eq!(
        open(&fake).cc_state().expect("state"),
        CcState { environment: 2, cc_feature: 1, dev_tools_mode: 0 }
    );
    let fake = Fake::build("cc_state_devtools", &["FAKE_CC_ENV=1", "FAKE_CC_FEATURE=0", "FAKE_DEVTOOLS=1"]);
    assert_eq!(
        open(&fake).cc_state().expect("state"),
        CcState { environment: 1, cc_feature: 0, dev_tools_mode: 1 }
    );
    // The call's own code: the fake writes the state, then answers
    // NVML_ERROR_GPU_IS_LOST.
    let fake = Fake::build("cc_state_refused", &["FAKE_CC_ENV=2", "FAKE_CC_FEATURE=1", "FAKE_CC_STATE_RC=15"]);
    assert_eq!(
        open(&fake).cc_state(),
        Err(Error::Nvml {
            function: "nvmlSystemGetConfComputeState",
            code: ReturnCode::GPU_IS_LOST,
            text: "fake: Unknown Error".to_owned(),
        })
    );
}

#[test]
fn the_ready_state_round_trips_through_the_fake() {
    let fake = Fake::build("ready", &[]);
    let nvml = open(&fake);
    assert_eq!(nvml.gpus_ready_state().expect("read"), CC_ACCEPTING_CLIENT_REQUESTS_FALSE);
    assert_eq!(fake.ready_state_last(), 0xffff_ffff, "nothing set yet");
    nvml.set_gpus_ready_state(true).expect("set true");
    assert_eq!(fake.ready_state_last(), 1);
    assert_eq!(nvml.gpus_ready_state().expect("read"), CC_ACCEPTING_CLIENT_REQUESTS_TRUE);
    nvml.set_gpus_ready_state(false).expect("set false");
    assert_eq!(fake.ready_state_last(), 0);
    assert_eq!(nvml.gpus_ready_state().expect("read"), CC_ACCEPTING_CLIENT_REQUESTS_FALSE);

    let fake = Fake::build("ready_refused", &["FAKE_SET_READY_RC=3"]);
    let err = open(&fake).set_gpus_ready_state(true).expect_err("refused");
    assert!(
        matches!(
            err,
            Error::Nvml { function: "nvmlSystemSetConfComputeGpusReadyState", code: ReturnCode::NOT_SUPPORTED, .. }
        ),
        "{err:?}"
    );

    // The read's own code: the fake writes 0, then answers
    // NVML_ERROR_NOT_READY; the 0 must not be returned as the state.
    let fake = Fake::build("ready_read_refused", &["FAKE_GET_READY_RC=27"]);
    assert_eq!(
        open(&fake).gpus_ready_state(),
        Err(Error::Nvml {
            function: "nvmlSystemGetConfComputeGpusReadyState",
            code: ReturnCode::NOT_READY,
            text: "fake: Unknown Error".to_owned(),
        })
    );
}

#[test]
fn the_architecture_is_returned_raw_and_the_constants_are_the_headers() {
    let fake = Fake::build("arch_blackwell", &["FAKE_ARCH=10"]);
    assert_eq!(open(&fake).device(0).expect("GPU 0").architecture().expect("arch"), ARCH_BLACKWELL);
    let fake = Fake::build("arch_hopper", &["FAKE_ARCH=9"]);
    assert_eq!(open(&fake).device(0).expect("GPU 0").architecture().expect("arch"), ARCH_HOPPER);
    // The call's own code: the fake writes 10, then answers
    // NVML_ERROR_INSUFFICIENT_RESOURCES; the 10 must not be returned.
    let fake = Fake::build("arch_refused", &["FAKE_ARCH=10", "FAKE_ARCH_RC=23"]);
    assert_eq!(
        open(&fake).device(0).expect("GPU 0").architecture(),
        Err(Error::Nvml {
            function: "nvmlDeviceGetArchitecture",
            code: ReturnCode::INSUFFICIENT_RESOURCES,
            text: "fake: Unknown Error".to_owned(),
        })
    );
    // nvml.h:1778, 1780, 1789, 4131-4132, 4137-4138, 4150-4154.
    assert_eq!((ARCH_HOPPER, ARCH_BLACKWELL, ARCH_UNKNOWN), (9, 10, 0xffff_ffff));
    assert_eq!((CC_ACCEPTING_CLIENT_REQUESTS_FALSE, CC_ACCEPTING_CLIENT_REQUESTS_TRUE), (0, 1));
    assert_eq!((GPU_CERT_CHAIN_SIZE, GPU_ATTESTATION_CERT_CHAIN_SIZE), (0x1000, 0x1400));
    assert_eq!(
        (CC_GPU_CEC_NONCE_SIZE, CC_GPU_ATTESTATION_REPORT_SIZE, CC_GPU_CEC_ATTESTATION_REPORT_SIZE),
        (0x20, 0x2000, 0x1000)
    );
    assert_eq!((CC_CEC_ATTESTATION_REPORT_NOT_PRESENT, CC_CEC_ATTESTATION_REPORT_PRESENT), (0, 1));
}

#[test]
fn shutdown_is_called_once_on_drop_and_close_returns_its_code() {
    let fake = Fake::build("shutdown", &[]);
    drop(open(&fake));
    assert_eq!(fake.shutdown_calls(), 1, "drop shuts NVML down once");
    open(&fake).close().expect("close");
    assert_eq!(fake.shutdown_calls(), 2, "close shuts down, and the drop after it does not again");
    assert_eq!(fake.init_calls(), 2);

    let fake = Fake::build("shutdown_refused", &["FAKE_SHUTDOWN_RC=1"]);
    let err = open(&fake).close().expect_err("refused");
    assert!(
        matches!(err, Error::Nvml { function: "nvmlShutdown", code: ReturnCode::UNINITIALIZED, .. }),
        "{err:?}"
    );
    assert_eq!(fake.shutdown_calls(), 1);
}

#[test]
fn the_return_codes_are_nvml_h() {
    // nvml.h:1522-1553, read again for this test.
    let header: [(u32, &str); 32] = [
        (0, "NVML_SUCCESS"),
        (1, "NVML_ERROR_UNINITIALIZED"),
        (2, "NVML_ERROR_INVALID_ARGUMENT"),
        (3, "NVML_ERROR_NOT_SUPPORTED"),
        (4, "NVML_ERROR_NO_PERMISSION"),
        (5, "NVML_ERROR_ALREADY_INITIALIZED"),
        (6, "NVML_ERROR_NOT_FOUND"),
        (7, "NVML_ERROR_INSUFFICIENT_SIZE"),
        (8, "NVML_ERROR_INSUFFICIENT_POWER"),
        (9, "NVML_ERROR_DRIVER_NOT_LOADED"),
        (10, "NVML_ERROR_TIMEOUT"),
        (11, "NVML_ERROR_IRQ_ISSUE"),
        (12, "NVML_ERROR_LIBRARY_NOT_FOUND"),
        (13, "NVML_ERROR_FUNCTION_NOT_FOUND"),
        (14, "NVML_ERROR_CORRUPTED_INFOROM"),
        (15, "NVML_ERROR_GPU_IS_LOST"),
        (16, "NVML_ERROR_RESET_REQUIRED"),
        (17, "NVML_ERROR_OPERATING_SYSTEM"),
        (18, "NVML_ERROR_LIB_RM_VERSION_MISMATCH"),
        (19, "NVML_ERROR_IN_USE"),
        (20, "NVML_ERROR_MEMORY"),
        (21, "NVML_ERROR_NO_DATA"),
        (22, "NVML_ERROR_VGPU_ECC_NOT_SUPPORTED"),
        (23, "NVML_ERROR_INSUFFICIENT_RESOURCES"),
        (24, "NVML_ERROR_FREQ_NOT_SUPPORTED"),
        (25, "NVML_ERROR_ARGUMENT_VERSION_MISMATCH"),
        (26, "NVML_ERROR_DEPRECATED"),
        (27, "NVML_ERROR_NOT_READY"),
        (28, "NVML_ERROR_GPU_NOT_FOUND"),
        (29, "NVML_ERROR_INVALID_STATE"),
        (30, "NVML_ERROR_RESET_TYPE_NOT_SUPPORTED"),
        (999, "NVML_ERROR_UNKNOWN"),
    ];
    let ours: Vec<(u32, &str)> = ReturnCode::ALL.iter().map(|(code, name)| (code.0, *name)).collect();
    assert_eq!(ours, header);
    for (value, name) in header {
        assert_eq!(ReturnCode(value).name(), Some(name));
    }
    assert_eq!(ReturnCode::UNKNOWN, ReturnCode(999));
    assert_eq!(ReturnCode(31).name(), None);
    assert_eq!(ReturnCode::NO_PERMISSION.to_string(), "NVML_ERROR_NO_PERMISSION (4)");
}

/// The lines of `manifest` in a dependency table (`[dependencies]`,
/// `[dev-dependencies]`, `[build-dependencies]`, and their `target.*`
/// forms) that name `crate_name`.
fn dependency_lines<'a>(manifest: &'a str, crate_name: &str) -> Vec<&'a str> {
    let mut in_dependencies = false;
    let mut found = Vec::new();
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_dependencies = line.trim_matches(|c| c == '[' || c == ']').ends_with("dependencies")
                || line.contains("dependencies.");
            if line.contains(&format!("dependencies.{crate_name}")) {
                found.push(line);
            }
            continue;
        }
        if in_dependencies && !line.starts_with('#') && line.contains(crate_name) {
            found.push(line);
        }
    }
    found
}

#[test]
fn unsafe_stays_in_this_crate() {
    let root = workspace_root();
    let read = |rel: &str| std::fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"));
    // The agent and occam-shared deny unsafe code by a line of their own,
    // occam-verify forbids it, and each service's deny names it.
    for (file, line) in [
        ("data-plane/occam-agent/src/main.rs", "#![deny(unsafe_code)]"),
        ("control-plane/shared/src/lib.rs", "#![deny(unsafe_code)]"),
        ("clients/occam-verify/src/lib.rs", "#![forbid(unsafe_code)]"),
    ] {
        assert!(read(file).lines().any(|l| l.trim() == line), "{file} no longer carries {line}");
    }
    for file in [
        "control-plane/api-gw/src/main.rs",
        "control-plane/audit-svc/src/main.rs",
        "control-plane/enrollment-svc/src/main.rs",
        "control-plane/policy-engine/src/main.rs",
        "control-plane/verifier-svc/src/main.rs",
    ] {
        assert!(
            read(file).lines().any(|l| l.trim_start().starts_with("#![deny(") && l.contains("unsafe_code")),
            "{file} no longer denies unsafe_code"
        );
    }
    // The agent alone depends on this crate, by one unconditional line (the
    // user's decision of 2026-10-14 on Q1 of B300-16b, which closes Q-18 de
    // facto); no other member names it in a dependency table.
    let workspace = read("Cargo.toml");
    let members: Vec<&str> = workspace
        .split("members = [")
        .nth(1)
        .and_then(|rest| rest.split(']').next())
        .expect("the workspace's members")
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with('"'))
        .map(|l| l.trim_end_matches(',').trim_matches('"'))
        .collect();
    assert!(members.contains(&"data-plane/occam-agent") && members.contains(&"data-plane/occam-nvml"), "{members:?}");
    assert!(members.len() >= 9, "the members were not read: {members:?}");
    for member in members.iter().filter(|m| **m != "data-plane/occam-nvml") {
        let manifest = read(&format!("{member}/Cargo.toml"));
        let lines = dependency_lines(&manifest, "occam-nvml");
        if *member == "data-plane/occam-agent" {
            assert_eq!(
                lines,
                [r#"occam-nvml = { path = "../occam-nvml" }"#],
                "the agent's dependency on occam-nvml is not the one line of B300-16b"
            );
        } else {
            assert!(lines.is_empty(), "{member} depends on occam-nvml: {lines:?}");
        }
    }
}

#[test]
fn the_fake_library_is_built_by_the_tests_alone() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest = std::fs::read_to_string(dir.join("Cargo.toml")).expect("Cargo.toml");
    assert!(!dir.join("build.rs").exists(), "a build script would compile the fake into the build");
    for table in ["[build-dependencies]", "[features]", "[target."] {
        assert!(!manifest.contains(table), "the manifest gained {table}");
    }
    for key in ["build =", "links ="] {
        assert!(!manifest.lines().any(|l| l.trim_start().starts_with(key)), "the manifest gained `{key}`");
    }
    // sha2 alone in [dev-dependencies]: it hashes the vectors; the double is C.
    let dev = manifest.split("[dev-dependencies]").nth(1).expect("[dev-dependencies]");
    let dev_crates: Vec<&str> = dev
        .lines()
        .map(str::trim)
        .take_while(|l| !l.starts_with('['))
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    assert_eq!(dev_crates, ["sha2 = { workspace = true }"]);
    assert!(dir.join("tests/fake/fake_nvml.c").is_file());
}

// -- B300-16b: every GPU's evidence in one call (collect.rs) ---------------

/// Eight GPUs, each read over the caller's nonce: eight entries ascending by
/// index, each with NVIDIA's report (the nonce where the fake writes it),
/// NVIDIA's chain and the architecture NVML wrote, each call's time within
/// the whole collection's.
#[test]
fn eight_gpus_are_collected_each_over_the_nonce_in_index_order() {
    let fake = Fake::build("collect_eight", &["FAKE_DEVICE_COUNT=8"]);
    let nvml = open(&fake);
    let collection = nvml.collect_all(&nonce()).expect("eight GPUs");
    let indices: Vec<u32> = collection.gpus.iter().map(|gpu| gpu.index).collect();
    assert_eq!(indices, (0..8).collect::<Vec<u32>>());
    let report = vector_report();
    for gpu in &collection.gpus {
        assert_eq!(gpu.report.report.len(), report.len(), "GPU {}", gpu.index);
        assert_eq!(gpu.report.report[4..36], nonce(), "GPU {}: the nonce did not reach NVML", gpu.index);
        assert_eq!(gpu.report.report[36..], report[36..], "GPU {}", gpu.index);
        assert_eq!(gpu.certificate.attestation_cert_chain, vector_chain(), "GPU {}", gpu.index);
        assert_eq!(gpu.architecture, ARCH_BLACKWELL, "GPU {}", gpu.index);
        assert!(gpu.report_time <= collection.elapsed, "GPU {}", gpu.index);
        assert!(gpu.certificate_time <= collection.elapsed, "GPU {}", gpu.index);
    }
}

/// The GPUs are read at once, one thread each: eight reports that each take
/// 300 ms take well under the 2400 ms they would one after another, and
/// each report's own time is its 300 ms.
#[test]
fn the_gpus_are_collected_in_parallel() {
    let fake = Fake::build("collect_parallel", &["FAKE_DEVICE_COUNT=8", "FAKE_REPORT_DELAY_MS=300"]);
    let nvml = open(&fake);
    let collection = nvml.collect_all(&nonce()).expect("eight GPUs");
    assert_eq!(collection.gpus.len(), 8);
    for gpu in &collection.gpus {
        assert!(gpu.report_time >= std::time::Duration::from_millis(290), "GPU {}: {:?}", gpu.index, gpu.report_time);
    }
    assert!(
        collection.elapsed < std::time::Duration::from_millis(1200),
        "eight reports of 300 ms took {:?}: not read in parallel",
        collection.elapsed
    );
}

/// One GPU that does not give its evidence fails the whole collection,
/// naming its index and carrying its own error: never a GPU fewer
/// (AI-EVD-03). With two, the lowest index is named.
#[test]
fn one_gpu_that_fails_fails_the_collection_naming_it() {
    let fake = Fake::build("collect_report_fails", &["FAKE_DEVICE_COUNT=8", "FAKE_REPORT_FAIL_INDEX=5"]);
    let err = open(&fake).collect_all(&nonce()).expect_err("GPU 5 fails");
    let Error::Gpu { index, source } = &err else { panic!("not a GPU's error: {err:?}") };
    assert_eq!(*index, 5);
    assert!(
        matches!(
            **source,
            Error::Nvml { function: "nvmlDeviceGetConfComputeGpuAttestationReport", code: ReturnCode::NOT_SUPPORTED, .. }
        ),
        "{source:?}"
    );
    assert!(err.to_string().starts_with("GPU 5: nvmlDeviceGetConfComputeGpuAttestationReport"), "{err}");
    assert!(std::error::Error::source(&err).is_some(), "the GPU's own error is not the source");

    let fake = Fake::build("collect_no_permission", &["FAKE_DEVICE_COUNT=8", "FAKE_NO_PERMISSION_INDEX=3"]);
    let err = open(&fake).collect_all(&nonce()).expect_err("GPU 3 may not be read");
    assert!(
        matches!(
            &err,
            Error::Gpu { index: 3, source }
                if matches!(**source, Error::Nvml { code: ReturnCode::NO_PERMISSION, .. })
        ),
        "{err:?}"
    );

    let fake = Fake::build(
        "collect_two_fail",
        &["FAKE_DEVICE_COUNT=8", "FAKE_NO_PERMISSION_INDEX=6", "FAKE_REPORT_FAIL_INDEX=2"],
    );
    let err = open(&fake).collect_all(&nonce()).expect_err("GPUs 2 and 6 fail");
    assert!(matches!(err, Error::Gpu { index: 2, .. }), "not the lowest index: {err:?}");
}

/// No GPU is an empty collection: how many there must be is the caller's
/// to say (the agent compares the count with the measured profile's).
#[test]
fn no_gpu_is_an_empty_collection() {
    let fake = Fake::build("collect_none", &["FAKE_DEVICE_COUNT=0"]);
    let collection = open(&fake).collect_all(&nonce()).expect("no GPU is not an error here");
    { let left = &collection.gpus; assert!(left.is_empty(), "not empty: {left:?}"); }
}

/// The collection holds no `unsafe`: every block of the crate stays in
/// nvml.rs, one operation each.
#[test]
fn collect_holds_no_unsafe() {
    let source = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/collect.rs"))
        .expect("src/collect.rs");
    let code: Vec<&str> = source.lines().filter(|l| !l.trim_start().starts_with("//")).collect();
    assert!(!code.iter().any(|l| l.contains("unsafe")), "collect.rs holds unsafe code");
}
