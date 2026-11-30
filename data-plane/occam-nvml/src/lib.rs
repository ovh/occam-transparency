//! NVML, loaded at run time, for the evidence of a GPU in confidential
//! computing mode (B300-16a, written 2026-10-12).
//!
//! # What this crate is
//!
//! A loader for `libnvidia-ml.so.1` (`dlopen` by its soname, as NVIDIA's own
//! clients load it, never linked at build time) and a port of the
//! declarations of `nvml.h` 13.4.92 it needs, cited line by line in
//! [`ffi`]: initialisation and shutdown, the GPU count and handles, a GPU's
//! attestation report for a caller's 32-byte nonce, its certificate chains,
//! the system's CC state, and the GPUs' ready state, read and set.
//!
//! It is the only crate of this workspace that holds `unsafe` code: every
//! block outside the tests is in `nvml.rs`, one operation each, with its
//! `SAFETY:` comment (two clippy lints below hold both). The agent keeps
//! `#![deny(unsafe_code)]`, and a test of this crate reads it there.
//!
//! # What it is not
//!
//! It interprets nothing (AI-EVD-01, AI-DRV-04): a report is bytes, a chain
//! is bytes, an architecture or a CC state is the integer NVML wrote. It
//! refuses only what would make its bytes untrue to NVML's: a size above its
//! buffer, an empty report or chain, a CEC flag present with no byte or
//! neither 0 nor 1.
//! Verifying evidence is the verifier's work, on the control plane.
//!
//! [`Nvml::collect_all`] (B300-16b) reads every GPU's evidence in one call,
//! one thread per GPU, with the time each call took (Q-19, AI-NFR-02).
//!
//! # Where it stands
//!
//! The agent depends on it since B300-16b (2026-10-14), unconditionally:
//! the user's decision of that day, which closes Q-18 de facto. The agent
//! loads `libnvidia-ml.so.1` only for a composite TEE type, and never in an
//! initramfs (`--claim-once`). No other crate depends on it. Tested only
//! against a fake library the tests compile from C; never run against a
//! GPU or a real NVML.
//!
//! The header's notice, which NVIDIA asks to travel with any use of it, is
//! reproduced in full at the top of [`ffi`].

#![deny(clippy::all, clippy::pedantic)]
// Matching occam-shared (control-plane/shared/src/lib.rs:5-16): nursery is
// warn, its contents changing between clippy releases.
#![warn(clippy::nursery)]
#![allow(clippy::doc_markdown)]
// The two restriction lints that make an `unsafe` block reviewable one by
// one: each carries its `SAFETY:` comment, and each does one unsafe thing.
#![deny(clippy::undocumented_unsafe_blocks, clippy::multiple_unsafe_ops_per_block)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(missing_docs)]
#![deny(rust_2018_idioms)]

#[cfg(not(unix))]
compile_error!("occam-nvml loads libnvidia-ml.so.1 with dlopen and builds on Linux only");

mod collect;
mod error;
pub mod ffi;
mod nvml;

pub use collect::{Collection, GpuCollection};
pub use error::{Error, Result};
pub use ffi::{ReturnCode, SONAME, SYMBOLS};
pub use nvml::{AttestationReport, CcState, Certificate, Device, Nvml};

#[cfg(test)]
mod test_fake;
#[cfg(test)]
mod tests;
