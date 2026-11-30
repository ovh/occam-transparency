//! What ties the key that signs Attestation Results to the TEE it lives in.
//!
//! # The problem this closes
//!
//! An Attestation Result is a JWT signed by `api-gw`, and until this module
//! the only signer was an OKMS key, `REGION_<region>_JWT_SIGN`. Whoever holds
//! `api-gw`'s OKMS credentials can therefore sign a result for a quote nobody
//! verified - and that includes the operator. `trusting-the-verifier.md`
//! states it as the residual trust: "your own re-verification catches a
//! *wrong* verdict; it does not catch a result minted for evidence that was
//! never presented".
//!
//! The answer is a signing key that only an attested guest can use. The
//! decision plane - `api-gw`, `verifier-svc` and `policy-engine` in one
//! measured SEV-SNP guest - generates a P-256 key at boot, never exports it,
//! and asks the AMD Secure Processor for a report whose `REPORT_DATA` commits
//! to the public half. A Relying Party then checks, with AMD's root and
//! nothing of ours:
//!
//! ```text
//!   ARK → ASK → VCEK → report signature       (the report is genuine)
//!   report.MEASUREMENT == published build     (the code is the code)
//!   report.REPORT_DATA == binding(jwk)        (this key is that code's key)
//!   JWT signature under jwk                   (the result is that code's)
//! ```
//!
//! and the operator, who can boot the guest, cannot make it sign anything
//! the measured code would not.
//!
//! # Why this is a module
//!
//! Because it is a binding between two ends - the guest that asks for the
//! report and the Relying Party that checks it - and every binding in this
//! repository that was spelled out twice was eventually spelled out
//! differently. `clients/occam-sdk-python` (`occam.signer_evidence`)
//! reimplements it **independently**, on purpose, and the two test suites
//! carry the same vectors, computed outside both: if they ever disagree, the
//! format is under-specified and that is the bug worth knowing about.
//!
//! `clients/occam-verify` implements it since K8S-10 (2026-10-17,
//! `signer_evidence`), with AMD's chain and the report's signature before
//! it - a binding read from an unsigned report is a binding the operator
//! wrote - and reads the same fixture; the agent's WireGuard admission
//! socket verifies a peer's EAT through it.
//!
//! # What is bound
//!
//! ```text
//! REPORT_DATA = SHA-512( DOMAIN ‖ 0x04 ‖ X ‖ Y )
//! ```
//!
//! `X ‖ Y` is the uncompressed SEC1 encoding of the P-256 public key, the same
//! 64 bytes a JWK carries base64url-encoded in `x` and `y`. All 64 bytes of
//! `REPORT_DATA` are used, and that is deliberate:
//!
//! - an agent's quote carries `SHA256(user_data) ‖ 0³²`
//!   (`quote_engine::sev_snp::report_data_for`), so its second half is zero.
//!   A signer binding's second half is zero with probability 2⁻²⁵⁶, and the
//!   domain tag differs besides, so neither kind of report can be presented
//!   as the other;
//! - SHA-512 fills the field without a padding convention that the two ends
//!   would have to agree on - the defect `attest_binding` documents cost a
//!   working deployment on 2026-09-15.
//!
//! # What this does not prove
//!
//! That the measurement is one the Relying Party should trust. The binding
//! says "this key belongs to the code with this measurement"; which
//! measurement the code *should* have is published by the build and checked
//! by the Relying Party, never by this service. A check the service performed
//! on its own behalf would be the service vouching for itself.
//!
//! No dependency but `sha2`, so that `rustc --emit=metadata` can type-check
//! it on a workstation without a linker (see `CLAUDE.md`).

use sha2::{Digest, Sha512};

/// The domain tag. Fixed, versioned, and never shared with another binding.
///
/// NUL-terminated so that no future tag can be a prefix of this one.
pub const DOMAIN: &[u8] = b"occam/result-signer/v1\0";

/// Length of `REPORT_DATA` in an SEV-SNP report (ABI rev 1.55, offset 0x50).
pub const REPORT_DATA_LEN: usize = 64;

/// Length of an uncompressed SEC1 P-256 public key: `0x04 ‖ X ‖ Y`.
pub const SEC1_UNCOMPRESSED_LEN: usize = 65;

/// Why a public key cannot be bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingError {
    /// Not 65 bytes, or not starting with the uncompressed-point marker.
    ///
    /// A compressed key (`0x02`/`0x03`, 33 bytes) is refused rather than
    /// decompressed: the JWK carries `x` and `y`, the binding is over both,
    /// and a second encoding of one key is a second way for two ends to hash
    /// different bytes.
    NotUncompressedSec1,
}

impl std::fmt::Display for BindingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotUncompressedSec1 => f.write_str(
                "the public key is not an uncompressed SEC1 P-256 point (65 bytes, 0x04 ‖ X ‖ Y)",
            ),
        }
    }
}

impl std::error::Error for BindingError {}

/// The 64 bytes the decision-plane guest writes into `REPORT_DATA`.
///
/// # Errors
///
/// [`BindingError::NotUncompressedSec1`] if `sec1_pubkey` is not
/// `0x04 ‖ X ‖ Y`. The point is not checked to be on the curve here: the key
/// is generated by `p256` on one end and parsed by it on the other, and this
/// module stays free of it so that it type-checks without a linker.
pub fn report_data_for_key(sec1_pubkey: &[u8]) -> Result<[u8; REPORT_DATA_LEN], BindingError> {
    if sec1_pubkey.len() != SEC1_UNCOMPRESSED_LEN || sec1_pubkey[0] != 0x04 {
        return Err(BindingError::NotUncompressedSec1);
    }
    let mut h = Sha512::new();
    h.update(DOMAIN);
    h.update(sec1_pubkey);
    let mut out = [0u8; REPORT_DATA_LEN];
    out.copy_from_slice(&h.finalize());
    Ok(out)
}

/// The same binding, from the two JWK coordinates.
///
/// What a Relying Party has in hand: `x` and `y`, already base64url-decoded.
///
/// # Errors
///
/// [`BindingError::NotUncompressedSec1`] if either coordinate is not 32 bytes.
pub fn report_data_for_coordinates(
    x: &[u8],
    y: &[u8],
) -> Result<[u8; REPORT_DATA_LEN], BindingError> {
    if x.len() != 32 || y.len() != 32 {
        return Err(BindingError::NotUncompressedSec1);
    }
    let mut sec1 = [0u8; SEC1_UNCOMPRESSED_LEN];
    sec1[0] = 0x04;
    sec1[1..33].copy_from_slice(x);
    sec1[33..].copy_from_slice(y);
    report_data_for_key(&sec1)
}

/// Whether `report_data` commits to `sec1_pubkey`.
///
/// Not constant-time, and it does not need to be: both inputs are public -
/// the report is published and so is the key. Nothing here is a secret an
/// attacker could learn byte by byte.
#[must_use]
pub fn report_data_binds_key(report_data: &[u8], sec1_pubkey: &[u8]) -> bool {
    report_data_for_key(sec1_pubkey).is_ok_and(|expected| expected[..] == *report_data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> [u8; SEC1_UNCOMPRESSED_LEN] {
        let mut k = [b; SEC1_UNCOMPRESSED_LEN];
        k[0] = 0x04;
        k
    }

    /// A vector computed outside Rust, so that this test cannot share a
    /// mistake with the function it tests:
    ///
    /// ```text
    /// python -c "import hashlib; print(hashlib.sha512(b'occam/result-signer/v1\0' + b'\x04' + b'\x11'*64).hexdigest())"
    /// ```
    ///
    /// The Python SDK's test carries the same constant, and so does
    /// occam-verify's - which is what makes three implementations one format.
    #[test]
    fn the_binding_matches_a_vector_computed_outside_rust() {
        let got = report_data_for_key(&key(0x11)).unwrap();
        assert_eq!(hex(&got), KNOWN_VECTOR_0X11);
    }

    #[test]
    fn a_different_key_is_a_different_binding() {
        assert_ne!(
            report_data_for_key(&key(1)).unwrap(),
            report_data_for_key(&key(2)).unwrap()
        );
    }

    #[test]
    fn the_coordinates_form_binds_the_same_bytes() {
        let k = key(0x5a);
        assert_eq!(
            report_data_for_coordinates(&k[1..33], &k[33..]).unwrap(),
            report_data_for_key(&k).unwrap()
        );
    }

    #[test]
    fn a_compressed_or_truncated_key_is_refused() {
        let mut compressed = [0u8; 33];
        compressed[0] = 0x02;
        assert_eq!(
            report_data_for_key(&compressed),
            Err(BindingError::NotUncompressedSec1)
        );
        let mut wrong_marker = key(3);
        wrong_marker[0] = 0x05;
        assert_eq!(
            report_data_for_key(&wrong_marker),
            Err(BindingError::NotUncompressedSec1)
        );
        assert_eq!(
            report_data_for_coordinates(&[0; 31], &[0; 32]),
            Err(BindingError::NotUncompressedSec1)
        );
    }

    /// The property that keeps the two kinds of report apart: an agent's
    /// quote has a zero second half, a signer binding does not.
    #[test]
    fn a_signer_binding_never_looks_like_an_agent_quote() {
        let rd = report_data_for_key(&key(0x11)).unwrap();
        assert_ne!(&rd[32..], &[0u8; 32][..]);
    }

    #[test]
    fn the_check_accepts_the_bound_key_and_nothing_else() {
        let rd = report_data_for_key(&key(7)).unwrap();
        assert!(report_data_binds_key(&rd, &key(7)));
        assert!(!report_data_binds_key(&rd, &key(8)));
        assert!(!report_data_binds_key(&rd[..63], &key(7)));
        assert!(!report_data_binds_key(&rd, &[0x04; 10]));
    }

    const KNOWN_VECTOR_0X11: &str = "bb67cf4db4f9b6f2fa6de08e068f53612a778fec85c65309aaafdf115debfed5f170969b6ecc6c86f1eb0cd8c7baaed121951df16e899b48799654ce8e56b19d";

    fn hex(b: &[u8]) -> String {
        use std::fmt::Write as _;
        b.iter().fold(String::new(), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
    }
}
