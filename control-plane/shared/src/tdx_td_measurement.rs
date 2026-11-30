//! What a TDX measurement on a whitelist stands for: the whole launched TD,
//! not its firmware alone.
//!
//! # The problem this closes
//!
//! Until 2026-10-02 a TDX whitelist row held `MRTD`, which TDX computes over
//! the TD's initial memory - the TDVF firmware and nothing else. Kernel,
//! initrd and command line are extended later, by the firmware and the Linux
//! EFI stub, into `RTMR1` and `RTMR2`, and the ACPI tables and TD HOB QEMU
//! builds (memory size, vCPUs, devices) into `RTMR0`. None of those was read:
//! a policy approving an MRTD approved every OS that booted on that firmware.
//!
//! # What is measured
//!
//! ```text
//! td_measurement = SHA-384( DOMAIN ‖ MRTD ‖ RTMR0 ‖ RTMR1 ‖ RTMR2 )
//! ```
//!
//! 48 bytes, so the whitelist, the signed policy set, the API, the SDK and
//! the dashboard keep the one measurement shape they already have (the
//! user's decision, 2026-10-02). `RTMR3` is left out: it is the register the
//! running TD may extend itself, so it attests nothing about what was
//! launched. `TD_ATTRIBUTES` stays enforced where it is (`DEBUG` refused by
//! the verifier); `MROWNER` stays the signer value.
//!
//! The registers themselves are also passed to the Relying Party
//! (`cpu_claims.tdx`), so a mismatch can be attributed to one register.
//!
//! # Why this is a module
//!
//! Because two ends compute it: the verifier, from a quote, and whoever
//! registers the value - from a running TD today (`source = observed`), from
//! the image artefacts once they can be computed (`source = build`).
//! `clients/occam-sdk-python` (`occam.tdx_measurement`) reimplements it
//! **independently**, and both test suites carry the same vectors, computed
//! with Python's `hashlib` and checked with `openssl dgst -sha384`, outside
//! both. Standalone: `sha2` and `std` only, so
//! `tools/typecheck-no-linker.sh` can check it on the workstation.

use sha2::{Digest, Sha384};

/// Domain separation, NUL-terminated, versioned: a v2 is a new tag.
pub const DOMAIN: &[u8] = b"occam/tdx-td/v1\0";

/// One TD measurement register: 48 bytes of SHA-384.
pub const REGISTER_LEN: usize = 48;

/// The registers a TD measurement covers, as the TD report carries them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TdRegisters {
    /// `MRTD`: the TD's initial memory, the TDVF firmware.
    pub mrtd: [u8; REGISTER_LEN],
    /// `RTMR0`: the launch configuration (TD HOB, ACPI tables, firmware
    /// variables).
    pub rtmr0: [u8; REGISTER_LEN],
    /// `RTMR1`: the kernel the firmware started.
    pub rtmr1: [u8; REGISTER_LEN],
    /// `RTMR2`: the kernel command line and the initrd.
    pub rtmr2: [u8; REGISTER_LEN],
}

/// The 48-byte value a TDX whitelist row holds for these registers.
#[must_use]
pub fn td_measurement(r: &TdRegisters) -> [u8; REGISTER_LEN] {
    let mut h = Sha384::new();
    h.update(DOMAIN);
    h.update(r.mrtd);
    h.update(r.rtmr0);
    h.update(r.rtmr1);
    h.update(r.rtmr2);
    // generic-array implements `From` for small arrays only, not for 48.
    let mut out = [0u8; REGISTER_LEN];
    out.copy_from_slice(&h.finalize());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex48(s: &str) -> [u8; REGISTER_LEN] {
        assert_eq!(s.len(), 96, "{s}");
        let mut out = [0u8; REGISTER_LEN];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex");
        }
        out
    }

    fn hex(b: &[u8]) -> String {
        use std::fmt::Write as _;
        b.iter().fold(String::with_capacity(b.len() * 2), |mut out, x| {
            let _ = write!(out, "{x:02x}");
            out
        })
    }

    /// Bytes 0..192 in order: `openssl dgst -sha384` over
    /// `printf 'occam/tdx-td/v1\0'` followed by those bytes gives this value,
    /// as Python's `hashlib` does.
    #[test]
    fn the_counting_vector_computed_outside_both_implementations() {
        let seq: Vec<u8> = (0u8..192).collect();
        let r = TdRegisters {
            mrtd: seq[0..48].try_into().unwrap(),
            rtmr0: seq[48..96].try_into().unwrap(),
            rtmr1: seq[96..144].try_into().unwrap(),
            rtmr2: seq[144..192].try_into().unwrap(),
        };
        assert_eq!(
            hex(&td_measurement(&r)),
            "9a077a340094598827830442c5a77d52fe5cd38ecad208d2c72472e954164ec76e52f0ecaa2fc381ae0a2539207d4387"
        );
    }

    /// The registers of the real Xeon 6527P quote of 2026-09-30
    /// (`verifier-svc/tests/fixtures/intel/live/`), read by Python.
    #[test]
    fn the_xeon_6527p_quote_vector() {
        let r = TdRegisters {
            mrtd: unhex48("261f1a73c95b64d89aaea387d6e4a361875394531bd52c61ab7cd1d897ef9356f080707158bbeebdd30b6127374e48d7"),
            rtmr0: unhex48("59a28f4f679febfb7f1c4e29301442df9f6ed1afe137cbc553ef1926a8dc3b04569c6bf2361252b8dbbb1949bb663b0f"),
            rtmr1: unhex48("23d0103edd85d2e3b954f1bd44dc93426631504b660790b6484252ba9c4b2afb0e31d81c04508bf6acdef7578ee2701d"),
            rtmr2: unhex48("f81bf24261aa86d9bca3eb72c612c1ddd276acd25ea285c64c72da821008b75fa37c5adca8845526eb2dae9230961d96"),
        };
        assert_eq!(
            hex(&td_measurement(&r)),
            "05e849fd9c669759824dec781d9a63254e1bde4dba49a9bc329555ef0604c6288ba02a5058848894aa56e4dd32e4073a"
        );
    }

    /// Each register moves the value, and so does their order: a kernel
    /// change (RTMR1) is not absorbed, and RTMR1 and RTMR2 cannot be swapped.
    #[test]
    fn every_register_counts_and_in_its_place() {
        let base = TdRegisters { mrtd: [1; 48], rtmr0: [2; 48], rtmr1: [3; 48], rtmr2: [4; 48] };
        let m = td_measurement(&base);
        for f in 0..4 {
            let mut r = base;
            match f {
                0 => r.mrtd[47] ^= 1,
                1 => r.rtmr0[47] ^= 1,
                2 => r.rtmr1[47] ^= 1,
                _ => r.rtmr2[47] ^= 1,
            }
            assert_ne!(td_measurement(&r), m, "register {f} ignored");
        }
        let swapped = TdRegisters { rtmr1: base.rtmr2, rtmr2: base.rtmr1, ..base };
        assert_ne!(td_measurement(&swapped), m);
        assert_ne!(m.to_vec(), [1u8; 48].to_vec(), "not the MRTD alone");
    }
}
