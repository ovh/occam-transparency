//! The gateway's HPKE keys: born in memory, published as RFC 9458 key
//! configurations, rotated, erased at the end of their grace window, and the
//! replay memory of each (CI-KEY-01, 02, 04; CI-PRO-01, 04).
//!
//! # A key's life
//!
//! A key is current from its birth to its `not_after` (birth plus the
//! lifetime, 24 h by default, Q-CI-05): the one a client encapsulates to. At
//! `not_after` a new key becomes current and the old one still opens
//! requests until `accept_until` (`not_after` plus the grace, 10 min), then
//! it is dropped, its private key with it,
//! and a request to its `key_id` is refused `ohttp_key_expired` until the id
//! is reused (256 rotations later).
//!
//! The private key is HPKE's DeriveKeyPair for MLKEM1024-P384 (the `hpke`
//! crate: `draft-ietf-hpke-pq-05` section 4, a 32-byte seed derived by
//! SHAKE256 from the input) over 32 bytes of the operating system's
//! randomness, which are zeroed at once; it never leaves this structure: no
//! route, no log, no file.
//!
//! # The one suite (Q-PQ-1, the user's decisions of 2026-10-24 and 2026-12-03)
//!
//! MLKEM1024-P384 (KEM `0x0051`), HKDF-SHA384 (`0x0002`), AES-256-GCM
//! (`0x0002`): exactly the suite of `draft-ietf-hpke-pq-05` Appendix A.6, a
//! hybrid post-quantum key agreement as strong as the stronger of ML-KEM-1024
//! (CNSA 2.0's parameter set) and P-384. It replaced X-Wing (MLKEM768-X25519,
//! KEM `0x647a`, HKDF-SHA256) on 2026-12-03 (lot PQ-4-KEM-CI), which had
//! replaced DHKEM(P-256), the suite of CI-2b, on 2026-10-24 (PQ-1). One suite
//! at a time: a request naming any other suite, X-Wing's included, is refused
//! `ohttp_suite_refused`, so there is no weaker suite to downgrade to.
//!
//! # Replays
//!
//! Every request opened under a key leaves the SHA-256 of its `enc` (the
//! client's ephemeral public key) in the key's memory, kept until the key is
//! dropped, so an encapsulated request opens once (CI-PRO-04). The memory is
//! bounded: when the current key's reaches its bound the gateway rotates at
//! once, so it never forgets a request it can still open; the previous key
//! then refuses new requests once its own is full.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use hpke::{Kem as _, Serializable as _};
use rand::Rng as _;
use sha2::{Digest, Sha256};
use zeroize::Zeroize as _;

use crate::error::{self, Refusal};

/// MLKEM1024-P384 (`draft-ietf-hpke-pq-05`, `0x0051`).
pub const KEM_ID: u16 = 0x0051;
/// HKDF-SHA384.
pub const KDF_ID: u16 = 0x0002;
/// AES-256-GCM.
pub const AEAD_ID: u16 = 0x0002;
/// `key_id`, then the three identifiers (RFC 9458 section 4.3).
pub const HEADER_LEN: usize = 7;
/// `enc` of MLKEM1024-P384: ML-KEM-1024's ciphertext (1568) and an
/// uncompressed P-384 point (97).
pub const ENC_LEN: usize = 1665;
/// The public key of MLKEM1024-P384: ML-KEM-1024's encapsulation key (1568)
/// and an uncompressed P-384 point (97).
pub const PK_LEN: usize = 1665;
/// AES-256-GCM's tag.
pub const TAG_LEN: usize = 16;
/// The key configuration of the one suite: 1 + 2 + 1665 + 2 + 4.
pub const KEY_CONFIG_LEN: usize = 1674;
/// Requests remembered per key before the gateway rotates.
pub const MAX_SEEN: usize = 1 << 20;

/// The KEM of the one suite.
pub type SuiteKem = hpke::kem::MlKem1024P384;
/// The KDF of the one suite: the request's key schedule and the response's
/// key derivation (RFC 9458 section 4.4 uses the suite's KDF).
pub type SuiteKdf = hpke::kdf::HkdfSha384;
/// The AEAD of the one suite.
pub type SuiteAead = hpke::aead::AesGcm256;
/// AES-256-GCM's key length, the response secret's length.
pub const NK: usize = 32;
/// The private key of the one suite.
pub type PrivateKey = <SuiteKem as hpke::Kem>::PrivateKey;

/// Gives the 32 bytes a key is derived from, for a `key_id`.
pub type KeyMaker = fn(u8) -> [u8; 32];

/// The production key maker: 32 bytes of the operating system's randomness.
#[must_use]
pub fn generate(_key_id: u8) -> [u8; 32] {
    let mut ikm = [0u8; 32];
    rand::rand_core::UnwrapErr(rand::rngs::SysRng).fill_bytes(&mut ikm);
    ikm
}

/// The attestation the gateway published for a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Published {
    /// The agent's result.
    pub eat: String,
    /// The gateway's nonce it was asked over.
    pub nonce: String,
    /// When it was obtained (Unix seconds).
    pub obtained_at: u64,
}

struct Key {
    id: u8,
    sk: Arc<PrivateKey>,
    config: Vec<u8>,
    not_after: u64,
    accept_until: u64,
    seen: HashSet<[u8; 32]>,
    published: Option<Published>,
}

/// What a client needs of a key: its configuration and its two times.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyView {
    /// The key's identifier.
    pub key_id: u8,
    /// The RFC 9458 key configuration, the bytes the binding hashes.
    pub config: Vec<u8>,
    /// The last second a client may encapsulate to it.
    pub not_after: u64,
    /// The last second the gateway opens a request to it.
    pub accept_until: u64,
    /// Whether it is the current key.
    pub current: bool,
    /// Its newest published attestation, when one is shown.
    pub published: Option<Published>,
}

/// A request's key, found before it is opened.
pub struct Found {
    /// The key's identifier.
    pub key_id: u8,
    /// Its private key.
    pub sk: Arc<PrivateKey>,
}

/// A published attestation is shown for a key no longer current until it is
/// this old (Q-CI-07's 120 s).
pub const PUBLISHED_MAX_AGE_SECS: u64 = 120;

/// The keys the gateway holds: the current one and the previous one inside
/// its grace window.
pub struct KeyRing {
    lifetime: u64,
    grace: u64,
    max_seen: usize,
    maker: KeyMaker,
    next_id: u8,
    current: Key,
    previous: Option<Key>,
    erased: HashMap<u8, u64>,
}

/// Why the ring cannot make a key.
#[derive(Debug)]
pub struct KeyError(pub String);

impl KeyRing {
    /// A ring with its first key, born `now`.
    ///
    /// # Errors
    ///
    /// When no key can be made, or its public key is not MLKEM1024-P384's
    /// 1665 bytes.
    pub fn new(now: u64, lifetime: u64, grace: u64, max_seen: usize, maker: KeyMaker, first_id: u8) -> Result<Self, KeyError> {
        let current = make_key(maker, first_id, now, lifetime, grace)?;
        Ok(Self {
            lifetime,
            grace,
            max_seen,
            maker,
            next_id: first_id.wrapping_add(1),
            current,
            previous: None,
            erased: HashMap::new(),
        })
    }

    /// Rotate at `not_after`, drop the previous key after `accept_until`.
    /// Returns whether a new key became current.
    ///
    /// # Errors
    ///
    /// When the new key cannot be made: the current one stays.
    pub fn maintain(&mut self, now: u64) -> Result<bool, KeyError> {
        if self.previous.as_ref().is_some_and(|p| now > p.accept_until) {
            self.erase_previous(now);
        }
        if now >= self.current.not_after {
            self.rotate(now)?;
            return Ok(true);
        }
        Ok(false)
    }

    fn erase_previous(&mut self, now: u64) {
        if let Some(old) = self.previous.take() {
            self.erased.insert(old.id, now);
        }
    }

    fn rotate(&mut self, now: u64) -> Result<(), KeyError> {
        let key_id = self.next_id;
        let fresh = make_key(self.maker, key_id, now, self.lifetime, self.grace)?;
        self.next_id = key_id.wrapping_add(1);
        self.erased.remove(&key_id);
        // A previous key still inside its window when another rotation comes
        // (an early rotation) is dropped: at most two keys are held.
        self.erase_previous(now);
        let mut old = std::mem::replace(&mut self.current, fresh);
        old.not_after = old.not_after.min(now);
        old.accept_until = old.not_after.saturating_add(self.grace);
        self.previous = Some(old);
        Ok(())
    }

    /// The current key.
    #[must_use]
    pub fn current(&self) -> KeyView {
        view(&self.current, true, None)
    }

    /// Every key listed by `GET /ci/v1/keys`, the current one first.
    #[must_use]
    pub fn listing(&self, now: u64) -> Vec<KeyView> {
        let mut out = vec![view(&self.current, true, None)];
        if let Some(p) = &self.previous {
            out.push(view(p, false, Some(now)));
        }
        out
    }

    /// The key of `key_id`, current or previous.
    ///
    /// # Errors
    ///
    /// `ohttp_key_expired` for a dropped key, `ohttp_key_unknown` otherwise.
    pub fn key(&self, key_id: u8, now: u64) -> Result<KeyView, Refusal> {
        if self.current.id == key_id {
            return Ok(view(&self.current, true, None));
        }
        if let Some(p) = self.previous.as_ref().filter(|p| p.id == key_id) {
            return Ok(view(p, false, Some(now)));
        }
        if self.erased.contains_key(&key_id) {
            return Err(error::OHTTP_KEY_EXPIRED);
        }
        Err(error::OHTTP_KEY_UNKNOWN)
    }

    /// Record a published attestation for `key_id`, if that key is still
    /// the current one with this `not_after`.
    pub fn set_published(&mut self, key_id: u8, not_after: u64, published: Published) -> bool {
        if self.current.id == key_id && self.current.not_after == not_after {
            self.current.published = Some(published);
            return true;
        }
        false
    }

    /// The key an encapsulated request names, or the refusal in the clear.
    ///
    /// # Errors
    ///
    /// `ohttp_malformed` (too short), `ohttp_suite_refused`,
    /// `ohttp_key_expired`, `ohttp_key_unknown`, in this order.
    pub fn find(&self, request: &[u8]) -> Result<Found, Refusal> {
        if request.len() < HEADER_LEN + ENC_LEN + TAG_LEN {
            return Err(error::OHTTP_MALFORMED);
        }
        let id = |i: usize| u16::from_be_bytes([request[i], request[i + 1]]);
        if (id(1), id(3), id(5)) != (KEM_ID, KDF_ID, AEAD_ID) {
            return Err(error::OHTTP_SUITE_REFUSED);
        }
        let key_id = request[0];
        for key in std::iter::once(&self.current).chain(self.previous.as_ref()) {
            if key.id == key_id {
                return Ok(Found {
                    key_id,
                    sk: Arc::clone(&key.sk),
                });
            }
        }
        if self.erased.contains_key(&key_id) {
            return Err(error::OHTTP_KEY_EXPIRED);
        }
        Err(error::OHTTP_KEY_UNKNOWN)
    }

    /// Record that a request with this `enc` was opened by `found`, or say
    /// why it must not be served (inside the envelope). May rotate at once
    /// when the current key's memory is full.
    ///
    /// # Errors
    ///
    /// `replay`, or `replay_window_full` for a previous key whose memory is
    /// full or that was erased while the request was opened.
    pub fn record(&mut self, found: &Found, enc: &[u8], now: u64) -> Result<(), Refusal> {
        let digest: [u8; 32] = Sha256::digest(enc).into();
        let max_seen = self.max_seen;
        let is_current = Arc::ptr_eq(&self.current.sk, &found.sk);
        let key = if is_current {
            &mut self.current
        } else {
            match self.previous.as_mut() {
                Some(p) if Arc::ptr_eq(&p.sk, &found.sk) => p,
                // Erased while the request was opened (its accept_until
                // passed, or an early rotation): its replay memory is gone
                // with it, so the request is not served (S-LOW1212,
                // F-48c6485527 of the audit of 2026-12-12). Until then it
                // was served unrecorded, and a copy sent at that instant
                // ran as many times as it was sent.
                _ => return Err(error::REPLAY_WINDOW_FULL),
            }
        };
        if key.seen.contains(&digest) {
            return Err(error::REPLAY);
        }
        if !is_current && key.seen.len() >= max_seen {
            return Err(error::REPLAY_WINDOW_FULL);
        }
        key.seen.insert(digest);
        if is_current && key.seen.len() >= max_seen {
            key.not_after = now;
            // Best effort: a key that cannot be made leaves the current one,
            // full, and the next request rotates again.
            let _ = self.rotate(now);
        }
        Ok(())
    }
}

/// The RFC 9458 section 3 key configuration of one key of the one suite:
/// `key_id ‖ kem_id ‖ public key ‖ u16 length of the suites ‖ kdf_id ‖
/// aead_id`, 1674 bytes.
#[must_use]
pub fn key_config(key_id: u8, public_key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(KEY_CONFIG_LEN);
    out.push(key_id);
    out.extend_from_slice(&KEM_ID.to_be_bytes());
    out.extend_from_slice(public_key);
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&KDF_ID.to_be_bytes());
    out.extend_from_slice(&AEAD_ID.to_be_bytes());
    out
}

/// Open an encapsulated request with `found`'s key, the one suite.
///
/// # Errors
///
/// `ohttp_decrypt_failed`, whatever the reason: a client learns nothing
/// more of why.
pub fn open(found: &Found, request: &[u8]) -> Result<crate::frame::Opened, Refusal> {
    crate::frame::open::<SuiteKem, SuiteKdf, SuiteAead>(&found.sk, request, ENC_LEN, NK).map_err(|_| error::OHTTP_DECRYPT_FAILED)
}

fn make_key(maker: KeyMaker, key_id: u8, now: u64, lifetime: u64, grace: u64) -> Result<Key, KeyError> {
    let mut ikm = maker(key_id);
    let (sk, pk) = SuiteKem::derive_keypair(&ikm);
    ikm.zeroize();
    let public = pk.to_bytes();
    if public.len() != PK_LEN {
        return Err(KeyError("the public key is not MLKEM1024-P384's 1665 bytes".to_owned()));
    }
    let encoded = key_config(key_id, &public);
    let not_after = now.saturating_add(lifetime);
    Ok(Key {
        id: key_id,
        sk: Arc::new(sk),
        config: encoded,
        not_after,
        accept_until: not_after.saturating_add(grace),
        seen: HashSet::new(),
        published: None,
    })
}

fn view(key: &Key, current: bool, now: Option<u64>) -> KeyView {
    let published = key
        .published
        .clone()
        .filter(|p| now.is_none_or(|now| now.saturating_sub(p.obtained_at) < PUBLISHED_MAX_AGE_SECS));
    KeyView {
        key_id: key.id,
        config: key.config.clone(),
        not_after: key.not_after,
        accept_until: key.accept_until,
        current,
        published,
    }
}

#[cfg(test)]
pub mod tests;
