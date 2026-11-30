//! The fake libnvidia-ml the tests compile (`tests/fake/fake_nvml.c`), and
//! the NVIDIA vectors it serves. Test code only: the module is declared
//! under `#[cfg(test)]`, and the C is compiled here, by `cc`, never by cargo
//! build (AI-ENG-08: no double reaches a binary).

use std::ffi::{c_uint, c_ulong};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use libloading::os::unix::{Library, RTLD_LAZY, RTLD_LOCAL, RTLD_NOW};

/// The Blackwell GSP vector's directory (`manifest.json` there says where
/// each file comes from).
fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nvidia/blackwell-gsp")
}

/// NVIDIA's published Blackwell GSP attestation report, decoded from its
/// hexadecimal file (4121 bytes).
pub fn vector_report() -> Vec<u8> {
    let text = std::fs::read_to_string(fixture_dir().join("blackwellAttestationReport.txt")).expect("report fixture");
    let hex: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let (pairs, rest) = hex.as_chunks::<2>();
    assert!(rest.is_empty(), "the report fixture is not whole bytes");
    pairs
        .iter()
        .map(|pair| {
            let digits = std::str::from_utf8(pair).expect("ascii");
            u8::from_str_radix(digits, 16).expect("hexadecimal digits")
        })
        .collect()
}

/// NVIDIA's published GB100 certificate chain, PEM, without any `\r` a
/// checkout may have added (4902 bytes).
pub fn vector_chain() -> Vec<u8> {
    let raw = std::fs::read(fixture_dir().join("blackwellCertChain.txt")).expect("chain fixture");
    raw.into_iter().filter(|&b| b != b'\r').collect()
}

/// Where the fakes and the files they serve are written: beside the test
/// binary, in the target directory, which is executable wherever the test
/// itself runs (a `/tmp` mounted `noexec` would refuse to map the object).
fn work_dir() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let exe = std::env::current_exe().expect("test binary path");
        let deps = exe.parent().expect("deps directory");
        let base = deps.parent().unwrap_or(deps);
        let dir = base.join(format!("occam-nvml-fake-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("fake work directory");
        std::fs::write(dir.join("report.bin"), vector_report()).expect("write report.bin");
        std::fs::write(dir.join("chain.pem"), vector_chain()).expect("write chain.pem");
        dir
    })
}

/// One compiled fake, and a handle of the test's own on it: it keeps the
/// object loaded across the crate's `dlclose`, so its counters survive, and
/// reads them without going through the crate under test.
pub struct Fake {
    pub path: PathBuf,
    lib: Library,
}

impl Fake {
    /// Compile `fake_nvml.c` with `defines` into `<variant>.so`, then hold
    /// it loaded (`RTLD_NOW`) by a handle of the test's own. A variant name
    /// is one test's: two tests never share an object, so never its
    /// counters.
    pub fn build(variant: &str, defines: &[&str]) -> Self {
        let path = Self::compile(variant, defines, &[]);
        // SAFETY: the object is the fake just compiled from
        // tests/fake/fake_nvml.c, which has no initialiser or finaliser.
        let lib = unsafe { Library::open(Some(path.as_os_str()), RTLD_NOW | RTLD_LOCAL) }.expect("open the fake");
        Self { path, lib }
    }

    /// Compile `fake_nvml.c` with `defines` and the extra linker arguments
    /// `link` into `<variant>.so`, and return its path without loading it.
    /// A missing `cc`, or a toolchain that refuses an argument, FAILS the
    /// test, naming the cause: a skipped test here would be a check nobody
    /// watched fail.
    pub fn compile(variant: &str, defines: &[&str], link: &[&str]) -> PathBuf {
        let dir = work_dir();
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fake/fake_nvml.c");
        let path = dir.join(format!("{variant}.so"));
        let mut cmd = Command::new("cc");
        cmd.args(["-shared", "-fPIC", "-O0", "-Wall", "-Werror", "-o"])
            .arg(&path)
            .arg(format!("-DFAKE_REPORT_FILE=\"{}\"", dir.join("report.bin").display()))
            .arg(format!("-DFAKE_CHAIN_FILE=\"{}\"", dir.join("chain.pem").display()));
        for define in defines {
            cmd.arg(format!("-D{define}"));
        }
        cmd.arg(&source);
        // After the source: a linker argument given here comes after the
        // toolchain's defaults, so `-z lazy` overrides a default `-z now`.
        cmd.args(link);
        let out = match cmd.output() {
            Ok(out) => out,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                panic!("cc not found: install build-essential (the fake libnvidia-ml is C compiled by the test)")
            }
            Err(e) => panic!("cc could not be run: {e}"),
        };
        assert!(
            out.status.success(),
            "cc failed on {} with {link:?}:\n{}",
            source.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        path
    }

    /// Hold an object `compile` wrote loaded by a handle of the test's own,
    /// with `RTLD_LAZY`: an unresolved function is then bound at its first
    /// call, and never called here.
    ///
    /// # Errors
    ///
    /// dlerror's text when the object cannot be loaded even lazily.
    pub fn open_lazy(path: PathBuf) -> Result<Self, String> {
        // SAFETY: the object is a fake compiled from tests/fake/fake_nvml.c,
        // which has no initialiser or finaliser; the unresolved function of
        // its FAKE_UNRESOLVED variant is never called.
        let lib = unsafe { Library::open(Some(path.as_os_str()), RTLD_LAZY | RTLD_LOCAL) }.map_err(|e| e.to_string())?;
        Ok(Self { path, lib })
    }

    /// Whether the object defines `name` (resolved, never called).
    pub fn defines(&self, name: &str) -> bool {
        // SAFETY: the symbol is only resolved, its address never used.
        unsafe { self.lib.get::<unsafe extern "C" fn()>(name) }.is_ok()
    }

    fn counter(&self, name: &str) -> c_uint {
        // SAFETY: the three counters of fake_nvml.c are
        // `unsigned int name(void)`.
        let f = unsafe { self.lib.get::<unsafe extern "C" fn() -> c_uint>(name) }.expect("counter symbol");
        // SAFETY: a call with no argument to the function just resolved,
        // the object held loaded by `self.lib`.
        unsafe { f() }
    }

    /// How many times the fake's `nvmlInit_v2` ran.
    pub fn init_calls(&self) -> u32 {
        self.counter("fake_init_calls")
    }

    /// How many times the fake's `nvmlShutdown` ran.
    pub fn shutdown_calls(&self) -> u32 {
        self.counter("fake_shutdown_calls")
    }

    /// The last value `nvmlSystemSetConfComputeGpusReadyState` accepted,
    /// `0xffffffff` before any.
    pub fn ready_state_last(&self) -> u32 {
        self.counter("fake_ready_state_last")
    }

    /// The C compiler's sizes and offsets of the structures, in
    /// `fake_layout`'s order.
    pub fn layout(&self) -> [u64; 12] {
        let mut out: [c_ulong; 12] = [0; 12];
        // SAFETY: fake_layout is `void fake_layout(unsigned long out[12])`.
        let f = unsafe { self.lib.get::<unsafe extern "C" fn(*mut c_ulong)>("fake_layout") }.expect("fake_layout");
        // SAFETY: it writes twelve unsigned longs into a buffer of twelve.
        unsafe { f(out.as_mut_ptr()) };
        out
    }
}
