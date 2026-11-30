//! What can go wrong, each with its own name. Written by hand, without
//! `thiserror`: this crate keeps one dependency, `libloading`, and no
//! procedural macro.

use crate::ffi::ReturnCode;

/// An error of this crate. Every refusal of a size or a flag happens before
/// any byte is copied out of the structure NVML filled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The library could not be loaded (`dlopen` failed): no driver in this
    /// system, or a path that names nothing.
    LibraryNotFound {
        /// The soname or path given to `dlopen`.
        name: String,
        /// What `dlerror` said.
        detail: String,
    },
    /// The library loaded but does not export one of the symbols this crate
    /// needs; nothing was initialised.
    SymbolMissing {
        /// The symbol, as in `nvml.h`.
        symbol: &'static str,
        /// What `dlsym`/`dlerror` said.
        detail: String,
    },
    /// An NVML function answered something other than `NVML_SUCCESS`.
    Nvml {
        /// The function, as in `nvml.h`.
        function: &'static str,
        /// The code it returned.
        code: ReturnCode,
        /// What `nvmlErrorString` says of that code.
        text: String,
    },
    /// A size NVML wrote is larger than the buffer it describes: refused,
    /// never truncated.
    SizeOutOfRange {
        /// The structure field, as in `nvml.h`.
        field: &'static str,
        /// The size NVML wrote.
        size: u32,
        /// The buffer's size in `nvml.h`.
        max: usize,
    },
    /// NVML answered success with an attestation report of zero bytes
    /// (refused as NVIDIA's own client refuses it, nvml_client.cpp:338-341).
    EmptyReport,
    /// NVML answered success with an empty attestation certificate chain.
    EmptyCertChain,
    /// The CEC report's presence flag is neither `0` nor `1`, or says
    /// present with no byte. Absent (`0`) is never refused, whatever the
    /// size beside it (NVML 595.58.03 on HGX B300 writes 4096 there).
    CecFlagInconsistent {
        /// `isCecAttestationReportPresent` as written.
        flag: u32,
        /// `cecAttestationReportSize` as written.
        size: u32,
    },
    /// One GPU of [`crate::Nvml::collect_all`] did not give its evidence
    /// (B300-16b): the whole collection fails, naming the lowest such
    /// index, never a GPU fewer (AI-EVD-03).
    Gpu {
        /// The index NVML gave the GPU.
        index: u32,
        /// That GPU's own error.
        source: Box<Self>,
    },
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LibraryNotFound { name, detail } => {
                write!(f, "the NVML library {name} could not be loaded: {detail}")
            }
            Self::SymbolMissing { symbol, detail } => {
                write!(f, "the NVML library does not export {symbol}, so it was not initialised: {detail}")
            }
            Self::Nvml { function, code, text } => write!(f, "{function} returned {code}: {text}"),
            Self::SizeOutOfRange { field, size, max } => {
                write!(f, "NVML wrote {field} = {size}, above its buffer of {max} bytes: refused, not truncated")
            }
            Self::EmptyReport => f.write_str("NVML returned an attestation report of zero bytes"),
            Self::EmptyCertChain => f.write_str("NVML returned an empty attestation certificate chain"),
            Self::CecFlagInconsistent { flag, size } => write!(
                f,
                "NVML wrote isCecAttestationReportPresent = {flag} with cecAttestationReportSize = {size}: \
                 neither absent nor present with some bytes"
            ),
            Self::Gpu { index, source } => write!(f, "GPU {index}: {source}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Gpu { source, .. } => Some(source.as_ref()),
            _ => None,
        }
    }
}

/// This crate's result.
pub type Result<T> = std::result::Result<T, Error>;
