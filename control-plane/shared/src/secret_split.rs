//! Splitting a secret so that this service cannot release it alone.
//!
//! # The argument this answers
//!
//! IONOS sells confidential VMs and refuses, as a matter of design, to operate
//! the attestation service: *"IONOS CLOUD cannot operate this service on your
//! behalf"*, because doing so *"would undermine the zero-trust key-release
//! model"*. Their claim is not that their software is better. It is that they
//! hold no key, so there is nothing to compel, subpoena or steal from them.
//!
//! oCCAM's proposition is the opposite - a verifier operated by the host - and
//! against that argument a feature list is no answer. The answer is to make
//! the same claim true here: split the secret, hold one share, and let the
//! customer keep the other. A release from this service then yields a share,
//! which is nothing on its own.
//!
//! What remains, and is the point of the product: the customer's share is
//! worth handing over only once an attestation has succeeded, and the EAT this
//! service issues is what tells them so. They verify it themselves -
//! `clients/occam-verify` is an independent implementation of exactly that,
//! and the JWKS is public. So the host decides *whether the enclave is
//! trustworthy* and the customer decides *whether to release*, which is the
//! separation IONOS gets by not offering a service at all.
//!
//! # The scheme
//!
//! Two-of-two XOR sharing. Not Shamir, deliberately: at a 2-of-2 threshold
//! Shamir over GF(256) degenerates to exactly this, with a polynomial's worth
//! of code around it.
//!
//! ```text
//! held  <- N uniformly random bytes          // this service's share
//! kept  <- secret XOR held                   // the customer's share
//! secret = held XOR kept
//! ```
//!
//! Each share alone is uniformly distributed and independent of the secret -
//! information-theoretic, not computational. An adversary holding one share
//! and unbounded time learns the length of the secret and nothing else.
//!
//! # The two ways to get this wrong
//!
//! **Reusing a share across secrets.** Two secrets split against the same
//! `held` give `kept₁ XOR kept₂ = secret₁ XOR secret₂`. That is a one-time-pad
//! reuse, and it is fatal without either share being disclosed. [`split`]
//! generates `held` internally from the OS CSPRNG and offers no way to supply
//! it, so this cannot be done through this API.
//!
//! **Believing a share is protected.** A share is not encrypted and is not
//! meant to be: its secrecy is the whole mechanism. This service's share must
//! be stored and transported exactly as carefully as an unsplit secret was.
//! Splitting removes the *unilateral* capability; it does not reduce how
//! sensitive the bytes here are.
//!
//! # What this does not do
//!
//! It does not authenticate anything. A share that arrives corrupted combines
//! into garbage rather than failing, because XOR has no integrity. Whatever
//! carries a share is responsible for that - [`crate::secret_wrap`] binds both
//! public keys into an AEAD's additional data and is the intended carrier for
//! the share this service releases.

use crate::crypto::fill_random;
use zeroize::Zeroizing;

/// The longest secret that may be split.
///
/// Not a cryptographic limit - XOR has none. It bounds what a single request
/// can make this service allocate twice and hold in memory, and it is far
/// above any key, token or credential this is for.
pub const MAX_SECRET_LEN: usize = 64 * 1024;

/// A secret that has been split in two.
///
/// Both fields are secret. `held` is this service's share and `kept` is the
/// customer's; the names say who ends up with which, not which is sensitive.
/// Zeroized on drop, which matters most for `kept`: it exists in this process
/// only for as long as it takes to hand it back, and must not survive in a
/// reused allocation.
pub struct SplitSecret {
    /// This service's share. Stored here; released on a successful appraisal.
    pub held: Zeroizing<Vec<u8>>,
    /// The customer's share. Returned once, at split time, and never stored.
    pub kept: Zeroizing<Vec<u8>>,
}

/// What can go wrong.
#[derive(Debug, PartialEq, Eq)]
pub enum SplitError {
    /// An empty secret has no shares. Refused rather than returning two empty
    /// vectors, which would combine back to an empty secret and look like it
    /// had worked.
    Empty,
    /// Longer than [`MAX_SECRET_LEN`].
    TooLong {
        /// The length that was offered.
        len: usize,
    },
    /// The two shares given to [`combine`] are of different lengths, so they
    /// are not two shares of one secret.
    LengthMismatch {
        /// Length of the share this service holds.
        held: usize,
        /// Length of the share the customer kept.
        kept: usize,
    },
    /// The system random source failed.
    ///
    /// Reported rather than papered over: a share that is not uniformly
    /// random is not a share, and falling back to anything else here would
    /// turn an information-theoretic guarantee into a guess.
    NoRandomness,
}

impl std::fmt::Display for SplitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => write!(f, "an empty secret cannot be split"),
            Self::TooLong { len } => write!(
                f,
                "secret is {len} bytes; the limit for splitting is {MAX_SECRET_LEN}"
            ),
            Self::LengthMismatch { held, kept } => write!(
                f,
                "shares are {held} and {kept} bytes; two shares of one secret \
                 are the same length"
            ),
            Self::NoRandomness => write!(f, "no randomness available"),
        }
    }
}

impl std::error::Error for SplitError {}

/// Split a secret into this service's share and the customer's.
///
/// The randomness comes from the OS CSPRNG and cannot be supplied by the
/// caller - see the module's note on share reuse, which is the one way to
/// destroy this construction while every test still passes.
///
/// # Errors
///
/// [`SplitError::Empty`] for an empty secret, [`SplitError::TooLong`] beyond
/// [`MAX_SECRET_LEN`], [`SplitError::NoRandomness`] if the system random
/// source fails.
pub fn split(secret: &[u8]) -> Result<SplitSecret, SplitError> {
    if secret.is_empty() {
        return Err(SplitError::Empty);
    }
    if secret.len() > MAX_SECRET_LEN {
        return Err(SplitError::TooLong { len: secret.len() });
    }

    let mut held = Zeroizing::new(vec![0_u8; secret.len()]);
    fill_random(held.as_mut_slice()).map_err(|_| SplitError::NoRandomness)?;

    let mut kept = Zeroizing::new(vec![0_u8; secret.len()]);
    for (i, byte) in secret.iter().enumerate() {
        kept[i] = byte ^ held[i];
    }

    Ok(SplitSecret { held, kept })
}

/// Recombine two shares.
///
/// This runs inside the enclave, not here: this service never sees both
/// shares, which is the entire property. It lives in this crate so that the
/// agent and any customer-side tooling use one implementation, and so the
/// tests below exercise the same code both ends run.
///
/// # Errors
///
/// [`SplitError::LengthMismatch`] if the shares differ in length -
/// combining them would silently truncate to the shorter one and yield a
/// plausible-looking wrong secret.
pub fn combine(held: &[u8], kept: &[u8]) -> Result<Zeroizing<Vec<u8>>, SplitError> {
    if held.len() != kept.len() {
        return Err(SplitError::LengthMismatch {
            held: held.len(),
            kept: kept.len(),
        });
    }
    let mut out = Zeroizing::new(vec![0_u8; held.len()]);
    for (i, byte) in held.iter().enumerate() {
        out[i] = byte ^ kept[i];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{combine, split, SplitError, MAX_SECRET_LEN};

    #[test]
    fn a_split_secret_combines_back() {
        let secret = b"okms-wrapped-tenant-key-material";
        let s = split(secret).expect("splits");
        assert_eq!(
            combine(&s.held, &s.kept).expect("combines").as_slice(),
            &secret[..]
        );
    }

    #[test]
    fn either_share_alone_is_not_the_secret() {
        // Weak as an assertion and worth making anyway: the failure it guards
        // against is an implementation that returns the secret as one of the
        // shares, which every round-trip test above would still pass.
        let secret = b"the-secret-itself";
        let s = split(secret).expect("splits");
        assert_ne!(s.held.as_slice(), &secret[..]);
        assert_ne!(s.kept.as_slice(), &secret[..]);
    }

    #[test]
    fn the_order_of_the_shares_does_not_matter() {
        let secret = b"xor is commutative and this documents it";
        let s = split(secret).expect("splits");
        assert_eq!(
            combine(&s.held, &s.kept).expect("combines").as_slice(),
            combine(&s.kept, &s.held).expect("combines").as_slice()
        );
    }

    #[test]
    fn two_splits_of_one_secret_share_nothing() {
        // The share must be fresh per split. If it were derived from the
        // secret, or cached, two splits would produce the same bytes - and
        // two secrets split against one share leak their XOR.
        let secret = b"split me twice";
        let a = split(secret).expect("splits");
        let b = split(secret).expect("splits");
        assert_ne!(a.held.as_slice(), b.held.as_slice());
        assert_ne!(a.kept.as_slice(), b.kept.as_slice());
    }

    #[test]
    fn a_wrong_share_combines_into_garbage_rather_than_failing() {
        // XOR carries no integrity, and pretending otherwise is how a caller
        // ends up trusting a combined value. Asserted so the property is
        // stated in the test suite rather than only in prose: whatever carries
        // a share has to authenticate it.
        let secret = b"authenticate the carrier";
        let a = split(secret).expect("splits");
        let b = split(secret).expect("splits");
        let mixed = combine(&a.held, &b.kept).expect("combines anyway");
        assert_ne!(mixed.as_slice(), &secret[..]);
    }

    #[test]
    fn shares_of_different_lengths_are_refused() {
        assert_eq!(
            combine(&[1, 2, 3], &[1, 2]),
            Err(SplitError::LengthMismatch { held: 3, kept: 2 })
        );
    }

    #[test]
    fn an_empty_secret_is_refused() {
        // Rather than returning two empty shares, which would combine back to
        // an empty secret and look exactly like success.
        assert!(matches!(split(b""), Err(SplitError::Empty)));
    }

    #[test]
    fn a_secret_beyond_the_limit_is_refused() {
        let big = vec![0_u8; MAX_SECRET_LEN + 1];
        assert!(matches!(
            split(&big),
            Err(SplitError::TooLong { len }) if len == MAX_SECRET_LEN + 1
        ));
    }

    #[test]
    fn shares_are_the_length_of_the_secret() {
        // Length is what a share does leak, and saying so here keeps anyone
        // from later assuming padding they did not add.
        for len in [1_usize, 16, 32, 4096] {
            let s = split(&vec![7_u8; len]).expect("splits");
            assert_eq!(s.held.len(), len);
            assert_eq!(s.kept.len(), len);
        }
    }
}
