//! What an agent's CPU evidence carries in `REPORT_DATA`, and the check that
//! it does: `SHA256(user_data) ‖ 0³²`.
//!
//! # Why this is one function (2026-10-01)
//!
//! Both ends of this binding were written several times. The agent's SEV-SNP
//! engine built it (`report_data_for`, which was itself the fix for a hardware
//! path that wrote `user_data` straight through while its mock hashed); the
//! SEV-SNP, SGX and TDX verifiers each recomputed `sha256(user_data)` and
//! compared it with `report_data[..32]` (SGX was removed on 2026-10-02); and
//! the TDX and SGX mocks wrote
//! `user_data` unhashed - a binding no verifier would ever have accepted,
//! invisible while neither had a hardware path. The TDX hardware path was
//! about to become a fourth writer. So the binding lives here, the agent
//! writes with [`for_user_data`] and the verifiers check with [`binds`].
//!
//! `user_data` is what the agent was asked to bind - the enrolment binding,
//! or the attestation binding with or without its key
//! ([`crate::enrolment_binding`], [`crate::attest_binding`]). This module
//! only says how those 64 bytes enter the quote.
//!
//! Only the first 32 bytes are compared. The other 32 are written as zeros
//! and not read: anything there would change the evidence without being
//! checked, which is why the writer leaves them zero.
//!
//! sha2 and the standard library only, so that
//! `tools/typecheck-no-linker.sh` can check it on the workstation.

use sha2::{Digest, Sha256};

/// The length of `REPORT_DATA` in an SEV-SNP report and a TDX quote alike.
pub const LEN: usize = 64;

/// How many of those bytes carry the binding.
pub const BOUND: usize = 32;

/// The `REPORT_DATA` the agent hands its TEE for `user_data`: the SHA-256 of
/// `user_data`, then 32 zero bytes. The TEE copies it verbatim.
#[must_use]
pub fn for_user_data(user_data: &[u8; 64]) -> [u8; LEN] {
    let mut blob = [0u8; LEN];
    blob[..BOUND].copy_from_slice(&Sha256::digest(user_data));
    blob
}

/// Whether `report_data`, read from verified evidence, binds `user_data`:
/// its first 32 bytes equal `SHA256(user_data)`, compared in constant time.
/// A `report_data` shorter than 32 bytes binds nothing.
#[must_use]
pub fn binds(report_data: &[u8], user_data: &[u8]) -> bool {
    let Some(bound) = report_data.get(..BOUND) else {
        return false;
    };
    let expected = Sha256::digest(user_data);
    // Constant time: every byte is compared whatever the first difference.
    bound
        .iter()
        .zip(expected.iter())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A vector computed outside this crate: Python
    /// `hashlib.sha256(bytes(range(64))).hexdigest()`.
    const SHA256_OF_0_TO_63: &str =
        "fdeab9acf3710362bd2658cdc9a29e8f9c757fcf9811603a8c447cd1d9151108";

    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write as _;
        bytes.iter().fold(String::new(), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
    }

    #[test]
    fn the_first_half_is_the_hash_and_the_second_is_zero() {
        let mut user_data = [0u8; 64];
        for (i, b) in user_data.iter_mut().enumerate() {
            *b = u8::try_from(i).unwrap();
        }
        let blob = for_user_data(&user_data);
        assert_eq!(hex(&blob[..BOUND]), SHA256_OF_0_TO_63);
        assert!(blob[BOUND..].iter().all(|b| *b == 0));
        assert_ne!(&blob[..BOUND], &user_data[..BOUND], "user_data written straight through");
    }

    #[test]
    fn what_the_writer_writes_the_checker_accepts() {
        let user_data = [0x5Au8; 64];
        assert!(binds(&for_user_data(&user_data), &user_data));
    }

    #[test]
    fn raw_user_data_another_value_or_a_flipped_bit_binds_nothing() {
        let user_data = [0x5Au8; 64];
        assert!(!binds(&user_data, &user_data), "user_data written unhashed must not bind");
        assert!(!binds(&for_user_data(&[0xA5; 64]), &user_data));
        let mut flipped = for_user_data(&user_data);
        flipped[31] ^= 1;
        assert!(!binds(&flipped, &user_data));
        assert!(!binds(&flipped[..31], &user_data), "a short report_data binds nothing");
    }

    /// The second half is not read: the verifier never compared it, and this
    /// says so rather than leave it to be assumed.
    #[test]
    fn the_second_half_is_not_compared() {
        let user_data = [1u8; 64];
        let mut blob = for_user_data(&user_data);
        blob[63] = 0xFF;
        assert!(binds(&blob, &user_data));
    }

    /// A real TD quote (Xeon 6527P, 2026-09-30): the guest bound the 54 bytes
    /// of `user-data.bin`, and its `REPORT_DATA` - at 48 + 520 in a version 4
    /// quote - binds them by this rule.
    #[test]
    fn a_real_tdx_quote_binds_its_user_data_by_this_rule() {
        let quote: &[u8] =
            include_bytes!("../../verifier-svc/tests/fixtures/intel/live/tdx-quote-v4-gnr-6527p.dat");
        let user_data: &[u8] =
            include_bytes!("../../verifier-svc/tests/fixtures/intel/live/user-data.bin");
        let report_data = &quote[48 + 520..48 + 520 + LEN];
        assert!(binds(report_data, user_data));
        assert!(report_data[BOUND..].iter().all(|b| *b == 0));
    }
}
