//! The audit chain's MAC - one deterministic function, one key, one place.
//!
//! # Why this module exists
//!
//! The audit log is a hash chain: entry *n* MACs the MAC of entry *n−1*, so
//! editing any entry invalidates every entry after it. That property requires
//! one thing above all others - **the MAC must be a function of the message**.
//! Recomputing it tomorrow, on another machine, must give the same bytes.
//!
//! Until 2026-09-19 it was not. `OvhKmsClient::hmac` computed
//! `KMS.encrypt(SHA256(message))`, and OKMS `encrypt` returns a JWE compact
//! token with a fresh content-encryption key and a fresh IV per call. The
//! same message therefore MACed to different bytes every time, and the
//! result was several hundred bytes rather than 32. Two consequences, and
//! the first makes the second inevitable:
//!
//! 1. A chain built on it **cannot be recomputed and compared**. It can only
//!    be taken apart one entry at a time, which is what `hmac_verify` did:
//!    decrypt the stored token, compare the digest inside.
//! 2. Verification therefore cost one HTTPS round trip to OKMS **per entry** -
//!    up to 10 000 of them for one `POST /api/v1/audit/verify`.
//!
//! # What OKMS offers, and what follows from it
//!
//! The OKMS REST surface this repository uses is `/v1/servicekey/{id}` with
//! `sign` (`alg: ES256`, EC keys only), `verify`, `encrypt`, `decrypt`,
//! `?format=jwk`, `rotate`, `deactivate` and `DELETE`. There is no `mac`, no
//! `hmac`, and no key-derivation endpoint anywhere in this repository -
//! `kms_client.rs` provisions a `KeyType::HmacSha256` as an OKMS `oct` key
//! with the operations `["encrypt", "decrypt"]`, which is the shape of the
//! admission that OKMS has nothing else to give a symmetric key.
//!
//! So the KMS cannot compute a MAC for us. What it can do is hold a key we
//! cannot read without it - and that is exactly the shape
//! [`crate::kms_envelope`] already uses for the PCK cache: **OKMS protects a
//! key, the service does the deterministic crypto with it.**
//!
//! # The scheme
//!
//! ```text
//! chain key  = 32 random bytes, generated once per tenant
//! stored as  = kms_envelope::seal(KMS, T_<tid8>_HMAC, chain key)
//! mac        = HMAC-SHA256(chain key, DOMAIN ‖ message)      // 32 bytes
//! ```
//!
//! Deterministic, 32 bytes wide, and the key is recoverable only by someone
//! who can call OKMS `decrypt` on that tenant's key. A copy of the database
//! yields the wrapped key and nothing else, so a database dump does not let
//! anyone forge a chain - which is the entire reason a KMS is in this path.
//!
//! `DOMAIN` is prepended so that a chain key can never be made to
//! authenticate bytes meant for some other purpose, should this key ever be
//! reused. It costs one hash block and removes a whole class of question.
//!
//! # What this does NOT do
//!
//! - It does **not** rotate. A new chain key invalidates every MAC already
//!   written, which would turn the whole trail unverifiable in one step -
//!   the opposite of what the chain is for. Rotation would need a per-entry
//!   key epoch and a re-MAC pass, and neither exists.
//! - It does **not** protect against an attacker who has the audit service's
//!   process memory: the chain key is cached there for the life of the
//!   process, exactly as `kms_envelope` caches nothing but says the same
//!   about its data key. Such an attacker can already write entries.
//! - It does **not** make a legacy entry verifiable. Entries written under
//!   [`MacScheme::KmsJweDigest`] carry a JWE token, not a MAC; they can only
//!   be checked by asking OKMS to decrypt each one, one round trip at a
//!   time. [`MacScheme::is_recomputable`] is how a caller tells the two
//!   apart, and reporting a legacy entry as *verified* without doing that
//!   work would be a lie.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::crypto::{constant_time_eq, fill_random};
use crate::errors::KmsError;

/// Width of a chain MAC, in bytes. HMAC-SHA-256.
///
/// Fixed width is not cosmetic: [`GENESIS_MAC`] is the `prev_hmac` of the
/// first entry in a chain, and a genesis value only means something when
/// every other link is the same size.
pub const MAC_LEN: usize = 32;

/// Width of a chain key, in bytes.
pub const CHAIN_KEY_LEN: usize = 32;

/// The `prev_hmac` of the first entry in a tenant's chain.
///
/// Thirty-two zero bytes. Chosen when the chain was written and kept, so
/// that a chain whose first entry was deleted fails at seq 2 rather than
/// verifying happily from wherever it now starts.
pub const GENESIS_MAC: [u8; MAC_LEN] = [0u8; MAC_LEN];

/// Domain separation tag mixed in ahead of every message.
///
/// The `v2` names the scheme, not the product version - see [`MacScheme`].
const DOMAIN: &[u8] = b"occam/audit-chain/hmac-sha256/v2\0";

/// Domain separation tag of [`MacScheme::HmacSha256ActorId`] (S-AUDACTOR,
/// 2026-11-10). Its own tag, not the v2 one: a row relabelled from 3 to 2,
/// or from 2 to 3, never verifies, whatever its fields.
const DOMAIN_V3: &[u8] = b"occam/audit-chain/hmac-sha256/v3\0";

/// Which scheme produced a stored MAC.
///
/// Persisted in `audit_log.mac_scheme`, because the two are not
/// distinguishable by inspection in any way worth relying on, and because a
/// verifier that guesses is a verifier that can guess wrong in the direction
/// of "verified".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacScheme {
    /// `KMS.encrypt(SHA256(message))` - a JWE token, not a MAC.
    ///
    /// Non-deterministic and variable width, so it cannot be recomputed. Rows
    /// written before 2026-09-19 carry this, and the column defaults to it
    /// precisely so that a row nobody marked is treated as the older, weaker
    /// thing rather than the newer one.
    KmsJweDigest,

    /// `HMAC-SHA256(chain key, DOMAIN ‖ message)` - 32 bytes, deterministic.
    ///
    /// Its message does not cover `actor_id` (S-AUDACTOR): written until
    /// 2026-11-10, still verified, never written again.
    HmacSha256,

    /// `HMAC-SHA256(chain key, DOMAIN_V3 ‖ message)`, the message also
    /// covering `actor_id`, length-prefixed (S-AUDACTOR, 2026-11-10). What
    /// every new entry is written with ([`MacScheme::CURRENT`]).
    HmacSha256ActorId,
}

impl MacScheme {
    /// The `SMALLINT` written to `audit_log.mac_scheme`.
    #[must_use]
    pub const fn as_i16(self) -> i16 {
        match self {
            Self::KmsJweDigest => 1,
            Self::HmacSha256 => 2,
            Self::HmacSha256ActorId => 3,
        }
    }

    /// The scheme a stored `SMALLINT` names, or `None` for a value this
    /// build does not know.
    ///
    /// `None` is deliberately not "assume the newest": a row written by a
    /// future version, read by this one, must be reported as unverifiable
    /// rather than run through the wrong function and declared broken.
    #[must_use]
    pub const fn from_i16(value: i16) -> Option<Self> {
        match value {
            1 => Some(Self::KmsJweDigest),
            2 => Some(Self::HmacSha256),
            3 => Some(Self::HmacSha256ActorId),
            _ => None,
        }
    }

    /// Whether a MAC under this scheme can be recomputed from the entry.
    ///
    /// [`Self::HmacSha256`] and [`Self::HmacSha256ActorId`] can. A
    /// [`Self::KmsJweDigest`] entry is not *invalid* - it is unverifiable
    /// without one KMS round trip, and the two verdicts must not be collapsed
    /// into one.
    #[must_use]
    pub const fn is_recomputable(self) -> bool {
        matches!(self, Self::HmacSha256 | Self::HmacSha256ActorId)
    }

    /// The scheme every new entry is written with.
    pub const CURRENT: Self = Self::HmacSha256ActorId;

    /// Whether this scheme's message covers `actor_id`.
    #[must_use]
    pub const fn covers_actor_id(self) -> bool {
        matches!(self, Self::HmacSha256ActorId)
    }

    /// The domain tag a recomputable scheme MACs under; `None` for the
    /// legacy one, which is not a local MAC.
    const fn domain(self) -> Option<&'static [u8]> {
        match self {
            Self::KmsJweDigest => None,
            Self::HmacSha256 => Some(DOMAIN),
            Self::HmacSha256ActorId => Some(DOMAIN_V3),
        }
    }
}

impl std::fmt::Display for MacScheme {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KmsJweDigest => write!(f, "kms-jwe-digest (legacy, not recomputable)"),
            Self::HmacSha256 => write!(f, "hmac-sha256"),
            Self::HmacSha256ActorId => write!(f, "hmac-sha256-actor-id"),
        }
    }
}

/// A tenant's audit chain key, in process memory and nowhere else.
///
/// Zeroised on drop. Its [`std::fmt::Debug`] prints no key material: a chain
/// key in a log line is a forged audit trail, and a `#[derive(Debug)]` on a
/// struct that holds one is how that happens.
pub struct AuditChainKey(Zeroizing<[u8; CHAIN_KEY_LEN]>);

impl std::fmt::Debug for AuditChainKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuditChainKey(<redacted>)")
    }
}

impl AuditChainKey {
    /// A fresh chain key from the system CSPRNG.
    ///
    /// # Errors
    ///
    /// [`KmsError::EncryptionFailed`] if the system has no entropy. Failing
    /// is the only option: a chain key that is not random is not a key.
    pub fn generate() -> Result<Self, KmsError> {
        let mut key = Zeroizing::new([0u8; CHAIN_KEY_LEN]);
        fill_random(key.as_mut_slice()).map_err(|_| {
            KmsError::EncryptionFailed(Box::new(std::io::Error::other(
                "no entropy available for an audit chain key",
            )))
        })?;
        Ok(Self(key))
    }

    /// The chain key recovered from an unwrapped envelope.
    ///
    /// # Errors
    ///
    /// [`KmsError::DecryptionFailed`] if the bytes are not
    /// [`CHAIN_KEY_LEN`] long - which is what a wrong `key_ref`, a
    /// truncated column or a blob from another scheme looks like by the time
    /// it reaches here.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, KmsError> {
        let key: [u8; CHAIN_KEY_LEN] = bytes.try_into().map_err(|_| {
            KmsError::DecryptionFailed(Box::new(std::io::Error::other(
                "audit chain key has the wrong length",
            )))
        })?;
        Ok(Self(Zeroizing::new(key)))
    }

    /// The raw key, for the single purpose of handing it to the KMS to wrap.
    ///
    /// Named for what it is allowed to be used for. Nothing else in this
    /// workspace should call it, and a caller that logs, stores or transmits
    /// the result has defeated the whole design - the key's only home is
    /// OKMS and this process's memory.
    #[must_use]
    pub fn expose_for_wrapping(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// The MAC of `message` under this key.
    ///
    /// Deterministic: the same key and the same message always give the same
    /// 32 bytes. That is the whole point, and it is what the scheme this
    /// replaces could not do.
    ///
    /// # Panics
    ///
    /// It does not. `new_from_slice` is fallible in the trait because HMAC is
    /// generic over key length, and it rejects nothing: any byte string is a
    /// valid HMAC key, and this one is always [`CHAIN_KEY_LEN`] bytes. There
    /// is no infallible constructor to call instead, so the `expect` stands
    /// and this section says it is unreachable rather than leaving it
    /// undocumented.
    ///
    /// The alternative - falling back to some other key - is deliberately not
    /// taken: a MAC computed under the wrong key is a wrong MAC written into
    /// an append-only table, which is worse than a crash by exactly the amount
    /// that a silent wrong answer is worse than a loud one.
    #[must_use]
    pub fn mac(&self, message: &[u8]) -> [u8; MAC_LEN] {
        // Unreachable - see the `# Panics` section above.
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(self.0.as_slice())
            .expect("HMAC-SHA256 accepts a 32-byte key");
        mac.update(DOMAIN);
        mac.update(message);
        mac.finalize().into_bytes().into()
    }

    /// Whether `mac` is this key's MAC of `message`.
    ///
    /// Constant time, and length-checked first: a stored value that is not
    /// [`MAC_LEN`] bytes is not a MAC under this scheme and is refused
    /// rather than compared against a truncation of one.
    #[must_use]
    pub fn matches(&self, message: &[u8], mac: &[u8]) -> bool {
        if mac.len() != MAC_LEN {
            return false;
        }
        constant_time_eq(&self.mac(message), mac)
    }

    /// The MAC of `message` under `scheme`'s domain tag, `None` for a scheme
    /// that is not recomputable. [`Self::mac`] is this under
    /// [`MacScheme::HmacSha256`], byte for byte.
    ///
    /// # Panics
    ///
    /// It does not, for the reason given on [`Self::mac`].
    #[must_use]
    pub fn mac_with(&self, scheme: MacScheme, message: &[u8]) -> Option<[u8; MAC_LEN]> {
        let domain = scheme.domain()?;
        // Unreachable - see the `# Panics` section of `mac`.
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(self.0.as_slice())
            .expect("HMAC-SHA256 accepts a 32-byte key");
        mac.update(domain);
        mac.update(message);
        Some(mac.finalize().into_bytes().into())
    }

    /// Whether `mac` is this key's MAC of `message` under `scheme`: `false`
    /// for a scheme that is not recomputable and for a value of another
    /// width. Constant time.
    #[must_use]
    pub fn matches_with(&self, scheme: MacScheme, message: &[u8], mac: &[u8]) -> bool {
        if mac.len() != MAC_LEN {
            return false;
        }
        self.mac_with(scheme, message)
            .is_some_and(|expected| constant_time_eq(&expected, mac))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The property the old scheme did not have, stated as a test.
    ///
    /// `OvhKmsClient::hmac` returned a fresh JWE token per call, so this
    /// assertion would have failed against it - which is why it is written
    /// this way round rather than as a round trip.
    #[test]
    fn the_same_message_always_macs_to_the_same_bytes() {
        let key = AuditChainKey::generate().unwrap();
        let a = key.mac(b"seq 7, tenant 3f2a, enrolment approved");
        let b = key.mac(b"seq 7, tenant 3f2a, enrolment approved");
        assert_eq!(a, b, "a non-deterministic MAC cannot form a chain");
    }

    #[test]
    fn a_mac_is_exactly_thirty_two_bytes() {
        let key = AuditChainKey::generate().unwrap();
        assert_eq!(key.mac(b"").len(), MAC_LEN);
        assert_eq!(key.mac(&vec![0u8; 100_000]).len(), MAC_LEN);
        assert_eq!(GENESIS_MAC.len(), MAC_LEN, "genesis must be a link's width");
    }

    #[test]
    fn a_different_message_gives_a_different_mac() {
        let key = AuditChainKey::generate().unwrap();
        assert_ne!(key.mac(b"approved"), key.mac(b"approvee"));
    }

    #[test]
    fn a_different_key_gives_a_different_mac() {
        let a = AuditChainKey::generate().unwrap();
        let b = AuditChainKey::generate().unwrap();
        assert_ne!(
            a.mac(b"same message"),
            b.mac(b"same message"),
            "two tenants must not be able to MAC each other's entries"
        );
    }

    #[test]
    fn matches_accepts_its_own_mac_and_nothing_else() {
        let key = AuditChainKey::generate().unwrap();
        let mac = key.mac(b"entry");
        assert!(key.matches(b"entry", &mac));
        assert!(!key.matches(b"entry tampered", &mac));

        // A truncation of a valid MAC must not pass. This is the case a
        // naive `expected.starts_with(stored)` gets wrong.
        assert!(!key.matches(b"entry", &mac[..16]));
        assert!(!key.matches(b"entry", &[]));

        // A JWE token in the column - what every legacy row holds - is
        // refused on length before any comparison happens.
        assert!(!key.matches(b"entry", b"eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..abc.def.ghi"));
    }

    #[test]
    fn a_key_survives_a_wrap_and_unwrap_as_bytes() {
        let key = AuditChainKey::generate().unwrap();
        let copy = AuditChainKey::from_slice(key.expose_for_wrapping()).unwrap();
        assert_eq!(key.mac(b"round trip"), copy.mac(b"round trip"));
    }

    #[test]
    fn a_key_of_the_wrong_length_is_refused() {
        assert!(AuditChainKey::from_slice(&[0u8; 31]).is_err());
        assert!(AuditChainKey::from_slice(&[0u8; 33]).is_err());
        assert!(AuditChainKey::from_slice(&[]).is_err());
    }

    /// The scheme marker round-trips, and an unknown value stays unknown.
    #[test]
    fn scheme_codes_round_trip_and_unknown_stays_unknown() {
        for scheme in [MacScheme::KmsJweDigest, MacScheme::HmacSha256, MacScheme::HmacSha256ActorId] {
            assert_eq!(MacScheme::from_i16(scheme.as_i16()), Some(scheme));
        }
        assert_eq!(MacScheme::from_i16(0), None);
        assert_eq!(MacScheme::from_i16(4), None);
        assert_eq!(MacScheme::from_i16(-1), None);
    }

    /// S-AUDACTOR (2026-11-10): scheme 2 keeps its bytes, scheme 3 MACs
    /// under its own tag, and each verifies only under its own number. Both
    /// vectors computed outside this crate (Python `hmac`, key `0x42` x 32,
    /// message `m`).
    #[test]
    fn scheme_two_keeps_its_bytes_and_scheme_three_has_its_own_tag() {
        fn hex(b: &[u8]) -> String {
            use std::fmt::Write as _;
            b.iter().fold(String::new(), |mut s, x| {
                let _ = write!(s, "{x:02x}");
                s
            })
        }
        let key = AuditChainKey::from_slice(&[0x42; CHAIN_KEY_LEN]).unwrap();
        let v2 = key.mac(b"m");
        assert_eq!(hex(&v2), "82d04dd3bdb5f08d485ebf38609970764aa9f00387b930247e7b95dbe025e19f");
        assert_eq!(key.mac_with(MacScheme::HmacSha256, b"m"), Some(v2));
        let v3 = key.mac_with(MacScheme::HmacSha256ActorId, b"m").unwrap();
        assert_eq!(hex(&v3), "1e4b67f622f7a99d16487f01443f22833023c2d08f2e785a97637e2723981232");
        assert!(key.matches_with(MacScheme::HmacSha256ActorId, b"m", &v3));
        assert!(!key.matches_with(MacScheme::HmacSha256, b"m", &v3), "a v3 MAC verified as v2");
        assert!(!key.matches_with(MacScheme::HmacSha256ActorId, b"m", &v2), "a v2 MAC verified as v3");
        assert!(key.mac_with(MacScheme::KmsJweDigest, b"m").is_none());
        assert!(!key.matches_with(MacScheme::KmsJweDigest, b"m", &v2));
        assert!(!key.matches_with(MacScheme::HmacSha256ActorId, b"m", &v3[..16]));
        assert_eq!(MacScheme::CURRENT, MacScheme::HmacSha256ActorId);
        assert!(MacScheme::HmacSha256ActorId.is_recomputable());
        assert!(MacScheme::HmacSha256ActorId.covers_actor_id());
        assert!(!MacScheme::HmacSha256.covers_actor_id());
    }

    /// The default in the schema is 1, and 1 must be the *legacy* scheme.
    ///
    /// If these were the other way round, every row written before the
    /// column existed would claim to be recomputable, and verification would
    /// report them broken rather than unverifiable.
    #[test]
    fn the_column_default_names_the_legacy_scheme() {
        assert_eq!(MacScheme::KmsJweDigest.as_i16(), 1);
        assert!(!MacScheme::KmsJweDigest.is_recomputable());
        assert!(MacScheme::HmacSha256.is_recomputable());
    }

    /// A key must not print itself.
    #[test]
    fn debug_does_not_leak_key_material() {
        let key = AuditChainKey::generate().unwrap();
        let shown = format!("{key:?}");
        assert_eq!(shown, "AuditChainKey(<redacted>)");
    }

    /// Domain separation: a raw HMAC of the message is not the chain MAC.
    #[test]
    fn the_domain_tag_is_actually_mixed_in() {
        let key = AuditChainKey::generate().unwrap();
        let mut raw = <Hmac<Sha256> as KeyInit>::new_from_slice(key.expose_for_wrapping()).unwrap();
        raw.update(b"message");
        let raw: [u8; MAC_LEN] = raw.finalize().into_bytes().into();
        assert_ne!(raw, key.mac(b"message"));
    }
}
