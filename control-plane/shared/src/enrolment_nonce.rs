//! The server nonce an enrolment quote commits to, issued and checked here.
//!
//! # The problem this closes
//!
//! Until 2026-09-29 an enrolment quote was bound to
//! `SHA256(csr ‖ encryption_pubkey)` and to nothing the service chose
//! ([`crate::enrolment_binding`], v1). A quote is not a secret - it crosses
//! the network in the enrolment body - so anyone who captured one enrolment,
//! quote and CSR, *and* the CSR's private key, could submit the same bytes
//! again at any later time and be enrolled: the quote proved "this enclave
//! existed once", not "this enclave is asking now". Periodic attestation had
//! already been given a server nonce for exactly this reason
//! ([`crate::attest_binding`], `POST /v1/nonce`); enrolment had not.
//!
//! Now the agent first asks `POST /v1/enroll/nonce`, the quote commits to
//! that nonce through [`crate::enrolment_binding::enrolment_user_data_v2`],
//! the service checks the nonce here before verifying the quote, and spends
//! it once the quote has verified. A captured enrolment is then bound to a
//! nonce that is either spent or expired.
//!
//! # What a nonce is
//!
//! ```text
//! nonce = issued_at (u64, big-endian, 8) ‖ random (8) ‖ tag (16)      32 bytes
//! key   = SHA256( "occam/enrolment-nonce-key/v1\0" ‖ secret )
//! tag   = HMAC-SHA256( key, "occam/enrolment-nonce/v1\0" ‖ issued_at ‖ random )[..16]
//! ```
//!
//! `secret` is enrollment-svc's own `OCCAM_ENROLMENT_NONCE_SECRET`
//! ([`secret_from_env`]), held by no other service (S-DBROLES, 2026-11-13).
//! From 2026-09-29 to that day it was the deployment's shared
//! `OCCAM_INTERNAL_TOKEN`, which every control-plane service held, so any of
//! them could mint a nonce enrollment-svc accepted; once that token became
//! one per service, keying the nonces with enrollment-svc's own token would
//! have tied a token rotation to the nonces in flight. A nonce issued under
//! the old secret and presented after the switch is refused once
//! (`Forged`): the agent asks for a new one, its enrolment retried, within
//! the 300 s of [`TTL_SECS`]. It is hashed under its own domain rather than
//! used directly.
//!
//! # Why stateless
//!
//! The issuing route is public: an enrolling agent has no identity yet, which
//! is what it is asking for. A nonce stored at issuance would give anyone on
//! the internet one database row per request. So issuance writes nothing: the
//! tag lets the service recognise its own nonces later, and the only row is
//! written when a nonce is *spent* - after a quote has verified against it,
//! which an anonymous caller cannot produce at will.
//!
//! # What this does not do
//!
//! - It does not keep the operator out. Whoever holds the secret
//!   can mint nonces. That is the operator, who already runs the CA that
//!   signs the certificates enrolment hands out, so being able to mint the
//!   nonce gains them nothing they do not have.
//! - It does not make a nonce single-use by itself: [`check`] says a nonce is
//!   genuine and fresh, and the caller must then spend it exactly once
//!   (enrollment-svc: `enrolment_nonces_spent`, `INSERT … ON CONFLICT DO
//!   NOTHING`).
//! - It does not bind the nonce to a node or a tenant. The quote does that:
//!   the nonce is inside the binding the quote commits to, beside the CSR.
//!
//! # Re-running the test vector outside Rust
//!
//! ```text
//! python -c "
//! import hashlib, hmac, struct
//! secret = b'0123456789abcdef0123456789abcdef'
//! key = hashlib.sha256(b'occam/enrolment-nonce-key/v1\0' + secret).digest()
//! t = struct.pack('>Q', 1_800_000_000); r = bytes(range(1, 9))
//! tag = hmac.new(key, b'occam/enrolment-nonce/v1\0' + t + r, hashlib.sha256).digest()[:16]
//! print((t + r + tag).hex())"
//! ```
//!
//! prints `000000006b49d200010203040506070862d08433df39d1d4e3ed995a587d605d`,
//! the constant the test `a_vector_computed_outside_rust` holds this module
//! to (computed on the workstation, Python 3.12, 2026-09-29).

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::{constant_time_eq, fill_random};

/// Width of a nonce, in bytes.
pub const NONCE_LEN: usize = 32;

/// How long a nonce is accepted after it was issued, in seconds.
///
/// Five minutes, as for the periodic-attestation nonce: it bounds the window
/// between asking and submitting, which is one round trip plus a quote.
pub const TTL_SECS: u64 = 300;

/// How far in the future a nonce's `issued_at` may be and still be accepted.
///
/// Replicas issue and check nonces with their own clocks, so a nonce issued
/// by one replica may look slightly in the future to another.
pub const CLOCK_SKEW_SECS: u64 = 30;

/// Width of the truncated tag, in bytes. 128 bits: a forger must guess it.
const TAG_LEN: usize = 16;

/// Where the random half starts: after the 8-byte `issued_at`.
const RANDOM_AT: usize = 8;

/// Where the tag starts: after the 8-byte random half.
const TAG_AT: usize = 16;

/// Domain of the key derived from the deployment secret.
const KEY_DOMAIN: &[u8] = b"occam/enrolment-nonce-key/v1\0";

/// Domain of the tag.
const TAG_DOMAIN: &[u8] = b"occam/enrolment-nonce/v1\0";

/// Why a nonce was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NonceError {
    /// Not [`NONCE_LEN`] bytes.
    #[error("the enrolment nonce is not 32 bytes")]
    Malformed,
    /// The tag does not verify: not issued by this deployment, or altered.
    #[error("the enrolment nonce was not issued by this service")]
    Forged,
    /// Issued more than [`TTL_SECS`] ago.
    #[error("the enrolment nonce has expired: ask for a new one")]
    Expired,
    /// Issued more than [`CLOCK_SKEW_SECS`] in the future.
    #[error("the enrolment nonce is dated in the future")]
    FromTheFuture,
}

/// The environment variable enrollment-svc reads its nonce secret from.
pub const SECRET_ENV: &str = "OCCAM_ENROLMENT_NONCE_SECRET";

/// The shortest secret accepted, in bytes: what `openssl rand -hex 32`
/// gives is 64.
pub const MIN_SECRET_LEN: usize = 32;

/// The nonce secret of [`SECRET_ENV`], trimmed, when it is at least
/// [`MIN_SECRET_LEN`] bytes long; `None` otherwise, and enrollment-svc then
/// refuses to start.
#[must_use]
pub fn secret_from_env() -> Option<Zeroizing<Vec<u8>>> {
    let value = Zeroizing::new(std::env::var(SECRET_ENV).ok()?);
    let trimmed = value.trim();
    (trimmed.len() >= MIN_SECRET_LEN).then(|| Zeroizing::new(trimmed.as_bytes().to_vec()))
}

/// The HMAC key, derived from the nonce secret.
fn key(secret: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha256::new();
    hasher.update(KEY_DOMAIN);
    hasher.update(secret);
    Zeroizing::new(hasher.finalize().into())
}

/// The truncated tag over the first 16 bytes of a nonce.
///
/// # Panics
///
/// It does not: HMAC accepts a key of any length, and this one is 32 bytes.
/// `new_from_slice` is fallible only because the trait is generic over key
/// length - the same unreachable `expect` as `audit_mac::AuditChainKey::mac`.
fn tag(secret: &[u8], head: &[u8]) -> [u8; TAG_LEN] {
    let key = key(secret);
    // Unreachable - see the `# Panics` section above.
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key.as_slice())
        .expect("HMAC-SHA256 accepts a 32-byte key");
    mac.update(TAG_DOMAIN);
    mac.update(head);
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; TAG_LEN];
    out.copy_from_slice(&full[..TAG_LEN]);
    out
}

/// A nonce from its three parts. Split from [`issue`] so the test vector can
/// fix the random half.
fn assemble(secret: &[u8], issued_at: u64, random: [u8; 8]) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[..RANDOM_AT].copy_from_slice(&issued_at.to_be_bytes());
    nonce[RANDOM_AT..TAG_AT].copy_from_slice(&random);
    let tag = tag(secret, &nonce[..TAG_AT]);
    nonce[TAG_AT..].copy_from_slice(&tag);
    nonce
}

/// Issue a nonce at `now` (Unix seconds), under the deployment secret.
///
/// Writes nothing anywhere: see the module documentation.
///
/// # Panics
///
/// If the operating system's CSPRNG is unavailable - deliberately fatal, as
/// in [`crate::crypto::generate_nonce`]: two nonces with the same `issued_at`
/// and a predictable random half would be the same nonce, and the second
/// enrolment would be refused as a replay, or worse, predicted.
#[must_use]
pub fn issue(secret: &[u8], now: u64) -> [u8; NONCE_LEN] {
    let mut random = [0u8; 8];
    fill_random(&mut random)
        .expect("OS CSPRNG unavailable - refusing to issue a predictable enrolment nonce");
    assemble(secret, now, random)
}

/// The instant a nonce was issued, Unix seconds. Authenticated only once
/// [`check`] has accepted the nonce.
#[must_use]
pub fn issued_at(nonce: &[u8; NONCE_LEN]) -> u64 {
    let mut at = [0u8; 8];
    at.copy_from_slice(&nonce[..RANDOM_AT]);
    u64::from_be_bytes(at)
}

/// The instant after which [`check`] refuses a nonce as expired, Unix seconds.
///
/// What a spent nonce's row keeps as `expires_at`: past it, the nonce is
/// refused on its age alone, and the row can go.
#[must_use]
pub fn expires_at(nonce: &[u8; NONCE_LEN]) -> u64 {
    issued_at(nonce).saturating_add(TTL_SECS)
}

/// Whether `nonce` was issued by this deployment and is still fresh at `now`.
///
/// The tag is checked **before** the time, in constant time: the time is
/// only meaningful once it is known to be ours, and a forged nonce is
/// refused as forged whatever it claims about its age.
///
/// Accepted from `issued_at - CLOCK_SKEW_SECS` to `issued_at + TTL_SECS`
/// inclusive. This does not spend the nonce: the caller must.
///
/// # Errors
///
/// [`NonceError::Malformed`] for a length other than [`NONCE_LEN`],
/// [`NonceError::Forged`] for a tag that does not verify,
/// [`NonceError::FromTheFuture`] and [`NonceError::Expired`] outside the
/// window above.
pub fn check(secret: &[u8], nonce: &[u8], now: u64) -> Result<(), NonceError> {
    let nonce: &[u8; NONCE_LEN] = nonce.try_into().map_err(|_| NonceError::Malformed)?;
    let expected = tag(secret, &nonce[..TAG_AT]);
    if !constant_time_eq(&expected, &nonce[TAG_AT..]) {
        return Err(NonceError::Forged);
    }
    let issued = issued_at(nonce);
    if issued > now.saturating_add(CLOCK_SKEW_SECS) {
        return Err(NonceError::FromTheFuture);
    }
    if now.saturating_sub(issued) > TTL_SECS {
        return Err(NonceError::Expired);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";
    const NOW: u64 = 1_800_000_000;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn an_issued_nonce_checks() {
        let nonce = issue(SECRET, NOW);
        assert_eq!(check(SECRET, &nonce, NOW), Ok(()));
        assert_eq!(issued_at(&nonce), NOW);
        assert_eq!(expires_at(&nonce), NOW + TTL_SECS);
    }

    #[test]
    fn two_nonces_issued_in_the_same_second_differ() {
        assert_ne!(issue(SECRET, NOW), issue(SECRET, NOW));
    }

    /// Every bit is covered: the time and the random half by the tag, the
    /// tag by itself. A flip anywhere is refused - as forged, never as
    /// merely expired, since the time is not trusted before the tag.
    #[test]
    fn a_flipped_bit_anywhere_is_refused() {
        let nonce = issue(SECRET, NOW);
        for byte in 0..NONCE_LEN {
            for bit in 0..8 {
                let mut altered = nonce;
                altered[byte] ^= 1 << bit;
                assert_eq!(
                    check(SECRET, &altered, NOW),
                    Err(NonceError::Forged),
                    "byte {byte} bit {bit}"
                );
            }
        }
    }

    #[test]
    fn a_nonce_issued_under_another_secret_is_forged() {
        let nonce = issue(b"another deployment's internal token!", NOW);
        assert_eq!(check(SECRET, &nonce, NOW), Err(NonceError::Forged));
    }

    #[test]
    fn it_lives_three_hundred_seconds_and_not_one_more() {
        let nonce = issue(SECRET, NOW);
        assert_eq!(check(SECRET, &nonce, NOW + TTL_SECS), Ok(()));
        assert_eq!(check(SECRET, &nonce, NOW + TTL_SECS + 1), Err(NonceError::Expired));
        assert_eq!(TTL_SECS, 300, "the lifetime the route documents");
    }

    #[test]
    fn a_nonce_from_the_future_is_accepted_within_the_skew_only() {
        let nonce = issue(SECRET, NOW);
        assert_eq!(check(SECRET, &nonce, NOW - CLOCK_SKEW_SECS), Ok(()));
        assert_eq!(
            check(SECRET, &nonce, NOW - CLOCK_SKEW_SECS - 1),
            Err(NonceError::FromTheFuture)
        );
        assert_eq!(CLOCK_SKEW_SECS, 30);
    }

    #[test]
    fn a_nonce_of_the_wrong_length_is_malformed() {
        let nonce = issue(SECRET, NOW);
        assert_eq!(check(SECRET, &nonce[..31], NOW), Err(NonceError::Malformed));
        let mut long = nonce.to_vec();
        long.push(0);
        assert_eq!(check(SECRET, &long, NOW), Err(NonceError::Malformed));
        assert_eq!(check(SECRET, &[], NOW), Err(NonceError::Malformed));
    }

    /// The vector of the module documentation, computed by Python's
    /// `hashlib` and `hmac` rather than by this code.
    #[test]
    fn a_vector_computed_outside_rust() {
        let expected = unhex("000000006b49d200010203040506070862d08433df39d1d4e3ed995a587d605d");
        let nonce = assemble(SECRET, NOW, [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(nonce.to_vec(), expected);
        assert_eq!(check(SECRET, &expected, NOW), Ok(()));
    }

    /// S-DBROLES (2026-11-13): the secret is enrollment-svc's own
    /// `OCCAM_ENROLMENT_NONCE_SECRET`, never the internal token every
    /// service held, and a short one is refused. One test, so that no other
    /// test of this crate touches the variable meanwhile.
    #[test]
    fn the_nonce_secret_is_enrollment_svcs_own() {
        assert_eq!(SECRET_ENV, "OCCAM_ENROLMENT_NONCE_SECRET");
        assert_ne!(SECRET_ENV, crate::internal_auth::INTERNAL_TOKEN_ENV);
        std::env::set_var(SECRET_ENV, format!("  {}  ", "ab".repeat(32)));
        assert_eq!(secret_from_env().as_deref().map(Vec::as_slice), Some("ab".repeat(32).as_bytes()));
        std::env::set_var(SECRET_ENV, "short");
        assert!(secret_from_env().is_none(), "a short secret accepted");
        std::env::remove_var(SECRET_ENV);
        assert!(secret_from_env().is_none());
    }
}
