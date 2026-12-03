//! Wrapping a released secret to a key the recipient holds.
//!
//! # Why
//!
//! `POST /api/v1/secrets/{name}/release` returns the secret over TLS. That
//! closes the loop against an unauthorised *caller* - ten conditions decide
//! whether to release (`api-gw` `rest/secrets.rs`) - and not against a compromised *transport*: anything
//! that terminates or intercepts that TLS session sees the secret in the
//! clear, and so does anything that later reads a log or a proxy buffer.
//!
//! Azure's Secure Key Release and AWS Nitro both do the stronger thing:
//! encrypt the secret to a public key whose private half exists only inside
//! the enclave, so the plaintext never exists anywhere the operator can
//! reach. This module is that operation.
//!
//! # The scheme
//!
//! ECIES over P-256. Nothing novel, deliberately:
//!
//! ```text
//! eph_sk, eph_pk  <- fresh P-256 keypair, one per release
//! z               <- ECDH(eph_sk, recipient_pk)      // x-coordinate, 32 B
//! info            <- "occam/secret-wrap/v1" || recipient_pk || eph_pk
//! key             <- HKDF-SHA256(ikm = z, salt = none, info)   // 32 B
//! nonce           <- 12 random bytes
//! ct              <- AES-256-GCM(key, nonce, plaintext, aad = info)
//! ```
//!
//! **Both public keys are bound into `info` and into the AEAD's additional
//! data.** That is not decoration. Without it, a wrapped secret is a bag of
//! bytes that says nothing about who it was for, and an attacker who can
//! replace `epk` in transit can try to make a recipient derive a key of the
//! attacker's choosing. Binding both keys means a recipient who derives a
//! different `info` than the sender used gets an AEAD failure rather than
//! plaintext.
//!
//! A fresh ephemeral key per release means two releases of the same secret
//! share no ciphertext, so the wire form leaks nothing about repetition.
//!
//! # What this does not do
//!
//! It does not prove the recipient key belongs to an enclave. That is the
//! enrolment path's job: the key has to arrive bound to evidence, or wrapping
//! to it only proves the secret reached *whoever registered that key*. The
//! primitive is separate from that question on purpose - it is checkable on
//! its own, and the binding is checked where the binding is made.
//!
//! v1 is not a KEM in the RFC 9180 sense, and a recording of it falls to a
//! quantum computer (one discrete logarithm on P-256).
//!
//! # v2: HPKE with X-Wing (2026-10-24, lot PQ-2)
//!
//! The user's decisions of 2026-10-24 ("the most secure, state-of-the-art
//! choices", `docs/specs/pq-crypto-study.md` section 4.2, option W-A):
//!
//! ```text
//! suite      KEM 0x647a MLKEM768-X25519 (X-Wing), KDF 0x0001 HKDF-SHA256,
//!            AEAD 0x0002 AES-256-GCM
//! mode       base (0x00), single-shot (RFC 9180 section 6.1)
//! info       "occam/secret-wrap/v2" || recipient_pk      (1216 bytes)
//! aad        empty
//! enc, ct    SealBase(recipient_pk, info, aad, plaintext)
//! wire       {"v": 2, "enc": base64url(1120 bytes), "ct": base64url(ct || tag)}
//! ```
//!
//! The AAD is empty, where the brief said "the same info": the customer's
//! half (`occam.secret_wrap`, cryptography 50.0.1's `Suite.encrypt`) takes
//! no AAD in its public API (measured 2026-10-24), and HPKE binds `info`
//! into the key schedule already (`info_hash` in `key_schedule_context`), so
//! repeating it as AAD binds nothing more.
//!
//! The recipient key is the enclave's X-Wing key, registered beside its P-256
//! key at enrolment (binding v3, [`crate::enrolment_binding`]). Its private
//! half is the 32-byte X-Wing seed ([`XWingSecretKey`]). The product side is
//! the `hpke` crate 0.15.2 (rozbb, its `mlkem` feature over RustCrypto's
//! `x-wing` 0.1.1); `clients/occam-verify` is the independent half, its own
//! key schedule over `x-wing`, and `occam.secret_wrap` in the SDK the
//! customer half, over `cryptography`. All three read
//! `control-plane/shared/tests/fixtures/secret_wrap.json`
//! (`tools/testdata/secret-wrap-vectors.py`), anchored on
//! draft-ietf-hpke-pq-05 Appendix A.5.1.
//!
//! [`wrap_for`] is the one decision of the version: v2 whenever the enclave
//! registered an X-Wing key, never v1 then. [`v2_required`] is the one
//! answer to "is v1 still accepted?": a tenant's setting, or the cutover
//! ([`DEFAULT_V2_CUTOVER_UNIX`], 2027-01-01T00:00:00Z, the user's decision
//! of 2026-10-24).
//!
//! # v3: HPKE with MLKEM1024-P384 (2026-12-02, lot PQ-4-KEM)
//!
//! The user's decision of 2026-12-02, "ML-KEM-1024 instead of 768", after the
//! NSA's advisory of that day (CNSA 2.0 approves ML-KEM-1024, not 768), hybrid
//! always (`docs/specs/pq-cnsa2-study.md`, section 6):
//!
//! ```text
//! suite      KEM 0x0051 MLKEM1024-P384, KDF 0x0002 HKDF-SHA384,
//!            AEAD 0x0002 AES-256-GCM
//! mode       base (0x00), single-shot
//! info       "occam/secret-wrap/v3" || recipient_pk      (1665 bytes)
//! aad        empty
//! wire       {"v": 3, "enc": base64url(1665 bytes), "ct": base64url(ct || tag)}
//! ```
//!
//! The suite is exactly that of `draft-ietf-hpke-pq-05` Appendix A.6, the
//! published vector the three halves are held to
//! (`control-plane/shared/tests/fixtures/secret_wrap_v3.json`,
//! `tools/testdata/secret-wrap-v3-vectors.py`): `hpke` here, its `nistp`
//! feature over RustCrypto's `ml-kem` and `p384`; `clients/occam-verify`'s
//! own key schedule over the same two; `occam.secret_wrap` over
//! `cryptography`. The recipient key is the enclave's third key, registered
//! beside the P-256 and X-Wing keys at enrolment (binding v4). [`wrap_for`]
//! picks v3 whenever it is registered; [`v3_required`] is the tenant's
//! one-way floor, with no date for every tenant.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use p256::ecdh::diffie_hellman;
use p256::elliptic_curve::sec1::ToSec1Point as _;
use p256::{PublicKey, SecretKey};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::crypto::{base64url_decode, base64url_encode, fill_random};

/// Domain separation. A change here is a wire-format change.
const DOMAIN: &[u8] = b"occam/secret-wrap/v1";

/// An uncompressed SEC1 P-256 point: `0x04 ‖ x ‖ y`.
pub const PUBKEY_LEN: usize = 65;

/// AES-GCM nonce length.
const NONCE_LEN: usize = 12;

/// Why a wrap or unwrap failed.
///
/// Deliberately coarse on the unwrap side: a caller learns that it failed and
/// not which step, because the steps that can fail are exactly the ones an
/// attacker would probe.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WrapError {
    /// The recipient's public key is not a valid uncompressed P-256 point.
    #[error("the recipient public key is not a valid uncompressed P-256 point")]
    BadRecipientKey,

    /// The wrapped form is malformed - wrong field lengths, or not base64url.
    #[error("the wrapped secret is malformed")]
    Malformed,

    /// Decryption failed: wrong key, tampered ciphertext, or tampered `epk`.
    #[error("the wrapped secret did not decrypt")]
    DecryptionFailed,

    /// The system random source failed.
    #[error("no randomness available")]
    NoRandomness,

    /// A v1 wrap (ECIES to the P-256 key) offered to an enclave that holds an
    /// X-Wing key (S-WRAPV1, 2026-11-07): every sender wraps v2 to such an
    /// enclave (`wrap_for`), so a v1 form is a downgrade, refused.
    #[error("a v1 wrap was offered to an enclave that holds an X-Wing key: a downgrade, refused")]
    Downgrade,
}

/// A secret wrapped to one recipient, in the shape the API returns.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WrappedSecret {
    /// Scheme version. `1` is the scheme in this module's documentation.
    pub v: u8,
    /// The ephemeral public key, base64url, uncompressed SEC1.
    pub epk: String,
    /// The AES-GCM nonce, base64url, 12 bytes.
    pub nonce: String,
    /// Ciphertext with the GCM tag appended, base64url.
    pub ct: String,
}

/// `info` for HKDF, and the AEAD's additional data. Binds both keys.
fn info(recipient: &[u8], ephemeral: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(DOMAIN.len() + recipient.len() + ephemeral.len());
    v.extend_from_slice(DOMAIN);
    v.extend_from_slice(recipient);
    v.extend_from_slice(ephemeral);
    v
}

fn derive(z: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, z)
        .expand(info, key.as_mut())
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    key
}

/// Is this a key [`wrap`] could encrypt to?
///
/// Defined here, with the code that consumes the key, rather than at the
/// enrolment path that receives it: what counts as a usable recipient key is
/// a property of the wrapping scheme, and a second opinion on it elsewhere is
/// how the two drift apart.
///
/// Called at enrolment so that a malformed key is refused while the agent is
/// still enrolling. Deferring it to release time means discovering it when
/// the enclave is running and the secret is needed, which is the worst
/// moment: the failure then looks like an outage.
///
/// # Errors
///
/// [`WrapError::BadRecipientKey`] if the bytes are not a valid P-256 point.
pub fn validate_recipient_key(pubkey: &[u8]) -> Result<(), WrapError> {
    PublicKey::from_sec1_bytes(pubkey)
        .map(|_| ())
        .map_err(|_| WrapError::BadRecipientKey)
}

/// Encrypt `plaintext` so that only the holder of `recipient_pubkey`'s
/// private half can read it.
///
/// `recipient_pubkey` is an uncompressed SEC1 P-256 point, 65 bytes.
///
/// # Errors
///
/// [`WrapError::BadRecipientKey`] if the point is not a valid P-256 public
/// key, and [`WrapError::NoRandomness`] if the system random source fails.
pub fn wrap(recipient_pubkey: &[u8], plaintext: &[u8]) -> Result<WrappedSecret, WrapError> {
    let recipient =
        PublicKey::from_sec1_bytes(recipient_pubkey).map_err(|_| WrapError::BadRecipientKey)?;

    // A fresh ephemeral key per call. Reusing one would let two wraps of the
    // same plaintext produce the same ciphertext.
    let mut sk_bytes = Zeroizing::new([0u8; 32]);
    fill_random(sk_bytes.as_mut()).map_err(|_| WrapError::NoRandomness)?;
    let ephemeral_secret =
        SecretKey::from_slice(sk_bytes.as_ref()).map_err(|_| WrapError::NoRandomness)?;
    let ephemeral_point = ephemeral_secret.public_key().to_sec1_point(false);
    let ephemeral_bytes = ephemeral_point.as_bytes();

    let shared = diffie_hellman(ephemeral_secret.to_nonzero_scalar(), recipient.as_affine());
    let info = info(recipient_pubkey, ephemeral_bytes);
    let key = derive(shared.raw_secret_bytes(), &info);

    let mut nonce = [0u8; NONCE_LEN];
    fill_random(&mut nonce).map_err(|_| WrapError::NoRandomness)?;

    let ct = Aes256Gcm::new((&*key).into())
        .encrypt(
            &Nonce::from(nonce),
            Payload { msg: plaintext, aad: &info },
        )
        .map_err(|_| WrapError::DecryptionFailed)?;

    Ok(WrappedSecret {
        v: 1,
        epk: base64url_encode(ephemeral_bytes),
        nonce: base64url_encode(&nonce),
        ct: base64url_encode(&ct),
    })
}

/// Decrypt a [`WrappedSecret`] with the recipient's private key.
///
/// Present here rather than only in a client so that the round trip is
/// testable in one place, and so a client SDK has a reference implementation
/// to disagree with.
///
/// # Errors
///
/// [`WrapError::Malformed`] for a wrapped form that does not parse, and
/// [`WrapError::DecryptionFailed`] for anything else - a wrong key, a
/// tampered ciphertext or a substituted ephemeral key are not distinguished.
pub fn unwrap(
    recipient_secret: &SecretKey,
    wrapped: &WrappedSecret,
) -> Result<Zeroizing<Vec<u8>>, WrapError> {
    if wrapped.v != 1 {
        return Err(WrapError::Malformed);
    }
    let epk = base64url_decode(&wrapped.epk).map_err(|_| WrapError::Malformed)?;
    let nonce = base64url_decode(&wrapped.nonce).map_err(|_| WrapError::Malformed)?;
    let ct = base64url_decode(&wrapped.ct).map_err(|_| WrapError::Malformed)?;
    if epk.len() != PUBKEY_LEN {
        return Err(WrapError::Malformed);
    }
    // The conversion is the length check. Checking the length and then
    // passing a slice leaves two statements that have to agree about 12;
    // this one cannot succeed and hand back something of another size.
    let nonce: [u8; NONCE_LEN] = nonce
        .as_slice()
        .try_into()
        .map_err(|_| WrapError::Malformed)?;

    let ephemeral_public =
        PublicKey::from_sec1_bytes(&epk).map_err(|_| WrapError::DecryptionFailed)?;
    let recipient_point = recipient_secret.public_key().to_sec1_point(false);

    let shared = diffie_hellman(recipient_secret.to_nonzero_scalar(), ephemeral_public.as_affine());
    let info = info(recipient_point.as_bytes(), &epk);
    let key = derive(shared.raw_secret_bytes(), &info);

    let plaintext = Aes256Gcm::new((&*key).into())
        .decrypt(
            &Nonce::from(nonce),
            Payload { msg: &ct, aad: &info },
        )
        .map_err(|_| WrapError::DecryptionFailed)?;

    Ok(Zeroizing::new(plaintext))
}

// =============================================================================
// v2: HPKE base mode, X-Wing, HKDF-SHA256, AES-256-GCM
// =============================================================================

type V2Kem = hpke::kem::XWing;
type V2Kdf = hpke::kdf::HkdfSha256;
type V2Aead = hpke::aead::AesGcm256;

/// Domain separation of v2. A change here is a wire-format change.
const DOMAIN_V2: &[u8] = b"occam/secret-wrap/v2";

/// The HPKE KEM identifier of X-Wing (MLKEM768-X25519).
pub const V2_KEM_ID: u16 = 0x647a;
/// The HPKE KDF identifier of HKDF-SHA256.
pub const V2_KDF_ID: u16 = 0x0001;
/// The HPKE AEAD identifier of AES-256-GCM.
pub const V2_AEAD_ID: u16 = 0x0002;

/// An X-Wing public key: the ML-KEM-768 encapsulation key, then the X25519
/// public key.
pub const XWING_PUBKEY_LEN: usize = 1216;

/// An X-Wing encapsulation (`enc`).
pub const XWING_ENC_LEN: usize = 1120;

/// An X-Wing private key: its seed.
pub const XWING_SEED_LEN: usize = 32;

/// The AES-GCM tag, the shortest a v2 ciphertext can be.
const TAG_LEN: usize = 16;

/// The randomness one X-Wing encapsulation draws.
const ENCAP_RANDOMNESS_LEN: usize = 64;

/// 2027-01-01T00:00:00Z: from then every release refuses an enclave that can
/// only receive v1 (the user's decision of 2026-10-24, Q-PQ-4).
pub const DEFAULT_V2_CUTOVER_UNIX: i64 = 1_798_761_600;

/// The variable that moves the v2 cutover: RFC 3339 or Unix seconds.
pub const V2_CUTOVER_ENV: &str = "OCCAM_SECRET_WRAP_V2_CUTOVER";

/// An enclave's X-Wing private key, its 32-byte seed. Zeroized on drop.
#[derive(Clone)]
pub struct XWingSecretKey(Zeroizing<[u8; XWING_SEED_LEN]>);

impl std::fmt::Debug for XWingSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("XWingSecretKey(..)")
    }
}

impl XWingSecretKey {
    /// The key whose seed is `seed`.
    #[must_use]
    pub fn from_seed(seed: [u8; XWING_SEED_LEN]) -> Self {
        Self(Zeroizing::new(seed))
    }

    /// A fresh key from the system random source.
    ///
    /// # Errors
    ///
    /// [`WrapError::NoRandomness`] when the random source fails.
    pub fn generate() -> Result<Self, WrapError> {
        let mut seed = Zeroizing::new([0u8; XWING_SEED_LEN]);
        fill_random(seed.as_mut()).map_err(|_| WrapError::NoRandomness)?;
        Ok(Self(seed))
    }

    /// The seed, for a caller that keeps the key (never logged).
    #[must_use]
    pub fn seed(&self) -> &[u8; XWING_SEED_LEN] {
        &self.0
    }

    fn private(&self) -> <V2Kem as hpke::Kem>::PrivateKey {
        use hpke::Deserializable as _;
        <V2Kem as hpke::Kem>::PrivateKey::from_bytes(self.0.as_ref())
            .expect("a 32-byte seed is an X-Wing private key")
    }

    /// The 1216-byte public key a sender wraps to.
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        use hpke::Serializable as _;
        <V2Kem as hpke::Kem>::sk_to_pk(&self.private()).to_bytes().to_vec()
    }
}

/// A secret wrapped with v2, in the shape the API returns.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WrappedSecretV2 {
    /// Scheme version: `2`.
    pub v: u8,
    /// The X-Wing encapsulation, base64url, 1120 bytes.
    pub enc: String,
    /// The AES-256-GCM output with its tag, base64url.
    pub ct: String,
}

/// A wrapped secret of any version, as the release answers it.
///
/// A v1 form carries `epk` and `nonce`; a v2 and a v3 form both carry `enc`
/// and `ct` and differ by `v` alone, so they are read by `v` (a hand-written
/// [`serde::Deserialize`]): an HPKE form whose `v` is 3 is [`Wrapped::V3`],
/// any other is [`Wrapped::V2`], whose unwrap refuses a `v` that is not 2.
/// Written untagged, each form exactly as its struct writes it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(untagged)]
pub enum Wrapped {
    /// ECIES over P-256.
    V1(WrappedSecret),
    /// HPKE with X-Wing.
    V2(WrappedSecretV2),
    /// HPKE with MLKEM1024-P384 (2026-12-02, lot PQ-4-KEM).
    V3(WrappedSecretV3),
}

/// The two shapes a wrapped form has on the wire, before `v` decides.
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum WrappedShape {
    Ecies(WrappedSecret),
    Hpke(WrappedSecretV2),
}

impl<'de> serde::Deserialize<'de> for Wrapped {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(match WrappedShape::deserialize(deserializer)? {
            WrappedShape::Ecies(w) => Self::V1(w),
            WrappedShape::Hpke(w) if w.v == 3 => {
                Self::V3(WrappedSecretV3 { v: w.v, enc: w.enc, ct: w.ct })
            }
            WrappedShape::Hpke(w) => Self::V2(w),
        })
    }
}

impl Wrapped {
    /// The scheme version this form claims.
    #[must_use]
    pub const fn version(&self) -> u8 {
        match self {
            Self::V1(w) => w.v,
            Self::V2(w) => w.v,
            Self::V3(w) => w.v,
        }
    }
}

/// `info` of v2: the domain, then the recipient's whole public key.
fn info_v2(recipient: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(DOMAIN_V2.len() + recipient.len());
    v.extend_from_slice(DOMAIN_V2);
    v.extend_from_slice(recipient);
    v
}

/// Is this a key [`wrap_v2`] could encrypt to? The X-Wing counterpart of
/// [`validate_recipient_key`], called at enrolment for the same reason.
///
/// # Errors
///
/// [`WrapError::BadRecipientKey`] if the bytes are not a 1216-byte X-Wing
/// public key whose ML-KEM part is well formed.
pub fn validate_recipient_key_v2(pubkey: &[u8]) -> Result<(), WrapError> {
    xwing_public(pubkey).map(|_| ())
}

fn xwing_public(pubkey: &[u8]) -> Result<<V2Kem as hpke::Kem>::PublicKey, WrapError> {
    use hpke::Deserializable as _;
    if pubkey.len() != XWING_PUBKEY_LEN {
        return Err(WrapError::BadRecipientKey);
    }
    <V2Kem as hpke::Kem>::PublicKey::from_bytes(pubkey).map_err(|_| WrapError::BadRecipientKey)
}

/// The randomness of one encapsulation, drawn from the system source before
/// the seal so that a failing source is an error and never a panic.
///
/// `hpke` takes a `rand_core` generator whose error is `Infallible`; this
/// one serves the `N` bytes the KEM draws (64 for X-Wing, 80 for
/// MLKEM1024-P384: ML-KEM's 32 and P-384's 48) and records any draw beyond
/// them, which the seal then refuses rather than sealing with bytes it did
/// not draw from the system.
struct Drawn<const N: usize> {
    bytes: Zeroizing<[u8; N]>,
    used: usize,
    overdrawn: bool,
}

impl<const N: usize> hpke::rand_core::TryRng for Drawn<N> {
    type Error = std::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        let end = self.used + dst.len();
        if end > N {
            self.overdrawn = true;
            dst.fill(0);
            return Ok(());
        }
        dst.copy_from_slice(&self.bytes[self.used..end]);
        self.used = end;
        Ok(())
    }
}

impl<const N: usize> hpke::rand_core::TryCryptoRng for Drawn<N> {}

/// Encrypt `plaintext` to an enclave's X-Wing key (v2).
///
/// # Errors
///
/// [`WrapError::BadRecipientKey`] if the key is not an X-Wing public key,
/// [`WrapError::NoRandomness`] if the system random source fails.
pub fn wrap_v2(recipient_pubkey: &[u8], plaintext: &[u8]) -> Result<WrappedSecretV2, WrapError> {
    let mut randomness = Zeroizing::new([0u8; ENCAP_RANDOMNESS_LEN]);
    fill_random(randomness.as_mut()).map_err(|_| WrapError::NoRandomness)?;
    seal_v2(recipient_pubkey, plaintext, randomness)
}

/// [`wrap_v2`] with the encapsulation's randomness given: the tests' entry,
/// and the place a draw beyond those 64 bytes is refused.
fn seal_v2(
    recipient_pubkey: &[u8],
    plaintext: &[u8],
    randomness: Zeroizing<[u8; ENCAP_RANDOMNESS_LEN]>,
) -> Result<WrappedSecretV2, WrapError> {
    use hpke::Serializable as _;
    let recipient = xwing_public(recipient_pubkey)?;
    let mut rng = Drawn::<ENCAP_RANDOMNESS_LEN> { bytes: randomness, used: 0, overdrawn: false };
    let (enc, ct) = hpke::single_shot_seal_with_rng::<V2Aead, V2Kdf, V2Kem>(
        &hpke::OpModeS::Base,
        &recipient,
        &info_v2(recipient_pubkey),
        plaintext,
        &[],
        &mut rng,
    )
    .map_err(|_| WrapError::BadRecipientKey)?;
    if rng.overdrawn || rng.used != ENCAP_RANDOMNESS_LEN {
        return Err(WrapError::NoRandomness);
    }
    Ok(WrappedSecretV2 {
        v: 2,
        enc: base64url_encode(&enc.to_bytes()),
        ct: base64url_encode(&ct),
    })
}

/// Decrypt a v2 wrapped secret with the enclave's X-Wing key.
///
/// # Errors
///
/// [`WrapError::Malformed`] for a form that does not parse (another version,
/// not base64url, `enc` not 1120 bytes, `ct` shorter than a tag), and
/// [`WrapError::DecryptionFailed`] for anything else.
pub fn unwrap_v2(
    recipient_secret: &XWingSecretKey,
    wrapped: &WrappedSecretV2,
) -> Result<Zeroizing<Vec<u8>>, WrapError> {
    if wrapped.v != 2 {
        return Err(WrapError::Malformed);
    }
    let enc = base64url_decode(&wrapped.enc).map_err(|_| WrapError::Malformed)?;
    let ct = base64url_decode(&wrapped.ct).map_err(|_| WrapError::Malformed)?;
    open_v2_with_info(recipient_secret, &enc, &ct, &info_v2(&recipient_secret.public_key()))
}

/// Open one HPKE seal of v2's suite under the `info` the caller gives.
///
/// The suite is X-Wing, HKDF-SHA256, AES-256-GCM, base mode, single shot,
/// empty AAD: the one HPKE opening of the agent. [`unwrap_v2`] calls it with v2's own `info`;
/// the customer's OKMS (the okms key mode, SKR-OKMS-07) seals with
/// `"okms/attested-decrypt/v1\0" || key id || nonce`, which its caller builds.
///
/// # Errors
///
/// [`WrapError::Malformed`] when `enc` is not 1120 bytes or not an X-Wing
/// encapsulation, or `ct` is shorter than a tag, and
/// [`WrapError::DecryptionFailed`] for anything else.
pub fn open_v2_with_info(
    recipient_secret: &XWingSecretKey,
    enc: &[u8],
    ct: &[u8],
    info: &[u8],
) -> Result<Zeroizing<Vec<u8>>, WrapError> {
    use hpke::Deserializable as _;
    if enc.len() != XWING_ENC_LEN || ct.len() < TAG_LEN {
        return Err(WrapError::Malformed);
    }
    let encapped =
        <V2Kem as hpke::Kem>::EncappedKey::from_bytes(enc).map_err(|_| WrapError::Malformed)?;
    hpke::single_shot_open::<V2Aead, V2Kdf, V2Kem>(
        &hpke::OpModeR::Base,
        &recipient_secret.private(),
        &encapped,
        info,
        ct,
        &[],
    )
    .map(Zeroizing::new)
    .map_err(|_| WrapError::DecryptionFailed)
}

// =============================================================================
// v3: HPKE base mode, MLKEM1024-P384, HKDF-SHA384, AES-256-GCM
// =============================================================================

type V3Kem = hpke::kem::MlKem1024P384;
type V3Kdf = hpke::kdf::HkdfSha384;
type V3Aead = hpke::aead::AesGcm256;

/// Domain separation of v3. A change here is a wire-format change.
const DOMAIN_V3: &[u8] = b"occam/secret-wrap/v3";

/// The HPKE KEM identifier of MLKEM1024-P384 (`draft-ietf-hpke-pq-05`).
pub const V3_KEM_ID: u16 = 0x0051;
/// The HPKE KDF identifier of HKDF-SHA384.
pub const V3_KDF_ID: u16 = 0x0002;
/// The HPKE AEAD identifier of AES-256-GCM.
pub const V3_AEAD_ID: u16 = 0x0002;

/// An MLKEM1024-P384 public key: the ML-KEM-1024 encapsulation key (1568),
/// then the uncompressed P-384 point (97).
pub const MLKEM1024P384_PUBKEY_LEN: usize = 1665;

/// An MLKEM1024-P384 encapsulation (`enc`): ML-KEM-1024's ciphertext (1568),
/// then the uncompressed ephemeral P-384 point (97).
pub const MLKEM1024P384_ENC_LEN: usize = 1665;

/// An MLKEM1024-P384 private key: its seed.
pub const MLKEM1024P384_SEED_LEN: usize = 32;

/// The randomness one MLKEM1024-P384 encapsulation draws: ML-KEM-1024's 32
/// bytes, then P-384's 48 (one scalar; a candidate at or above the group
/// order, about one in 2^190, draws again and is refused as an overdraw).
const ENCAP_RANDOMNESS_LEN_V3: usize = 80;

/// An enclave's MLKEM1024-P384 private key, its 32-byte seed (expanded by
/// SHAKE256 into the ML-KEM-1024 `d || z` and the P-384 scalar,
/// `draft-ietf-hpke-pq-05` section 4). Zeroized on drop.
#[derive(Clone)]
pub struct MlKem1024P384SecretKey(Zeroizing<[u8; MLKEM1024P384_SEED_LEN]>);

impl std::fmt::Debug for MlKem1024P384SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MlKem1024P384SecretKey(..)")
    }
}

impl MlKem1024P384SecretKey {
    /// The key whose seed is `seed`.
    #[must_use]
    pub fn from_seed(seed: [u8; MLKEM1024P384_SEED_LEN]) -> Self {
        Self(Zeroizing::new(seed))
    }

    /// A fresh key from the system random source.
    ///
    /// # Errors
    ///
    /// [`WrapError::NoRandomness`] when the random source fails.
    pub fn generate() -> Result<Self, WrapError> {
        let mut seed = Zeroizing::new([0u8; MLKEM1024P384_SEED_LEN]);
        fill_random(seed.as_mut()).map_err(|_| WrapError::NoRandomness)?;
        Ok(Self(seed))
    }

    /// The seed, for a caller that keeps the key (never logged).
    #[must_use]
    pub fn seed(&self) -> &[u8; MLKEM1024P384_SEED_LEN] {
        &self.0
    }

    fn private(&self) -> <V3Kem as hpke::Kem>::PrivateKey {
        use hpke::Deserializable as _;
        // The seed's expansion rejection-samples the P-384 scalar from one
        // 48-byte candidate: a candidate of zero or at least the order, about
        // one seed in 2^190, panics inside `hpke`. Never met in practice.
        <V3Kem as hpke::Kem>::PrivateKey::from_bytes(self.0.as_ref())
            .expect("a 32-byte seed is an MLKEM1024-P384 private key")
    }

    /// The 1665-byte public key a sender wraps to.
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        use hpke::Serializable as _;
        <V3Kem as hpke::Kem>::sk_to_pk(&self.private()).to_bytes().to_vec()
    }
}

/// A secret wrapped with v3, in the shape the API returns.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WrappedSecretV3 {
    /// Scheme version: `3`.
    pub v: u8,
    /// The MLKEM1024-P384 encapsulation, base64url, 1665 bytes.
    pub enc: String,
    /// The AES-256-GCM output with its tag, base64url.
    pub ct: String,
}

/// `info` of v3: the domain, then the recipient's whole public key.
fn info_v3(recipient: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(DOMAIN_V3.len() + recipient.len());
    v.extend_from_slice(DOMAIN_V3);
    v.extend_from_slice(recipient);
    v
}

/// Is this a key [`wrap_v3`] could encrypt to? Called at enrolment, as
/// [`validate_recipient_key_v2`] is.
///
/// # Errors
///
/// [`WrapError::BadRecipientKey`] if the bytes are not a 1665-byte
/// MLKEM1024-P384 public key: a well-formed ML-KEM-1024 key, then an
/// uncompressed point on P-384.
pub fn validate_recipient_key_v3(pubkey: &[u8]) -> Result<(), WrapError> {
    mlkem1024p384_public(pubkey).map(|_| ())
}

fn mlkem1024p384_public(pubkey: &[u8]) -> Result<<V3Kem as hpke::Kem>::PublicKey, WrapError> {
    use hpke::Deserializable as _;
    if pubkey.len() != MLKEM1024P384_PUBKEY_LEN {
        return Err(WrapError::BadRecipientKey);
    }
    <V3Kem as hpke::Kem>::PublicKey::from_bytes(pubkey).map_err(|_| WrapError::BadRecipientKey)
}

/// Encrypt `plaintext` to an enclave's MLKEM1024-P384 key (v3).
///
/// ```text
/// suite      KEM 0x0051 MLKEM1024-P384, KDF 0x0002 HKDF-SHA384,
///            AEAD 0x0002 AES-256-GCM (draft-ietf-hpke-pq-05 A.6's suite)
/// mode       base (0x00), single-shot (RFC 9180 section 6.1)
/// info       "occam/secret-wrap/v3" || recipient_pk      (1665 bytes)
/// aad        empty
/// wire       {"v": 3, "enc": base64url(1665 bytes), "ct": base64url(ct || tag)}
/// ```
///
/// # Errors
///
/// [`WrapError::BadRecipientKey`] if the key is not an MLKEM1024-P384 public
/// key, [`WrapError::NoRandomness`] if the system random source fails.
pub fn wrap_v3(recipient_pubkey: &[u8], plaintext: &[u8]) -> Result<WrappedSecretV3, WrapError> {
    let mut randomness = Zeroizing::new([0u8; ENCAP_RANDOMNESS_LEN_V3]);
    fill_random(randomness.as_mut()).map_err(|_| WrapError::NoRandomness)?;
    seal_v3(recipient_pubkey, plaintext, randomness)
}

/// [`wrap_v3`] with the encapsulation's randomness given: the tests' entry,
/// and the place a draw beyond those 80 bytes is refused.
fn seal_v3(
    recipient_pubkey: &[u8],
    plaintext: &[u8],
    randomness: Zeroizing<[u8; ENCAP_RANDOMNESS_LEN_V3]>,
) -> Result<WrappedSecretV3, WrapError> {
    use hpke::Serializable as _;
    let recipient = mlkem1024p384_public(recipient_pubkey)?;
    let mut rng = Drawn::<ENCAP_RANDOMNESS_LEN_V3> { bytes: randomness, used: 0, overdrawn: false };
    let (enc, ct) = hpke::single_shot_seal_with_rng::<V3Aead, V3Kdf, V3Kem>(
        &hpke::OpModeS::Base,
        &recipient,
        &info_v3(recipient_pubkey),
        plaintext,
        &[],
        &mut rng,
    )
    .map_err(|_| WrapError::BadRecipientKey)?;
    if rng.overdrawn || rng.used != ENCAP_RANDOMNESS_LEN_V3 {
        return Err(WrapError::NoRandomness);
    }
    Ok(WrappedSecretV3 {
        v: 3,
        enc: base64url_encode(&enc.to_bytes()),
        ct: base64url_encode(&ct),
    })
}

/// Decrypt a v3 wrapped secret with the enclave's MLKEM1024-P384 key.
///
/// # Errors
///
/// [`WrapError::Malformed`] for a form that does not parse (another version,
/// not base64url, `enc` not 1665 bytes or not an encapsulation, `ct` shorter
/// than a tag), and [`WrapError::DecryptionFailed`] for anything else.
pub fn unwrap_v3(
    recipient_secret: &MlKem1024P384SecretKey,
    wrapped: &WrappedSecretV3,
) -> Result<Zeroizing<Vec<u8>>, WrapError> {
    use hpke::Deserializable as _;
    if wrapped.v != 3 {
        return Err(WrapError::Malformed);
    }
    let enc = base64url_decode(&wrapped.enc).map_err(|_| WrapError::Malformed)?;
    let ct = base64url_decode(&wrapped.ct).map_err(|_| WrapError::Malformed)?;
    if enc.len() != MLKEM1024P384_ENC_LEN || ct.len() < TAG_LEN {
        return Err(WrapError::Malformed);
    }
    let encapped =
        <V3Kem as hpke::Kem>::EncappedKey::from_bytes(&enc).map_err(|_| WrapError::Malformed)?;
    hpke::single_shot_open::<V3Aead, V3Kdf, V3Kem>(
        &hpke::OpModeR::Base,
        &recipient_secret.private(),
        &encapped,
        &info_v3(&recipient_secret.public_key()),
        &ct,
        &[],
    )
    .map(Zeroizing::new)
    .map_err(|_| WrapError::DecryptionFailed)
}

/// Decrypt a wrapped secret with the enclave's keys: each version with its
/// key, never a weaker version than the strongest key the enclave holds.
///
/// A v3 form needs the MLKEM1024-P384 key and a v2 form the X-Wing key;
/// without it the form is [`WrapError::Malformed`] (this enclave never
/// registered a key it could have been wrapped to). A v1 form to an enclave
/// that holds an X-Wing or an MLKEM1024-P384 key, and a v2 form to one that
/// holds an MLKEM1024-P384 key, are [`WrapError::Downgrade`] (S-WRAPV1,
/// 2026-11-07, extended by PQ-4-KEM): [`wrap_for`], the one decision of every
/// sender, never chooses them for such an enclave, so the form came from
/// something that chose the weaker scheme.
///
/// # Errors
///
/// As [`unwrap`], [`unwrap_v2`] and [`unwrap_v3`], and [`WrapError::Downgrade`].
pub fn unwrap_any(
    p256: &SecretKey,
    xwing: Option<&XWingSecretKey>,
    mlkem1024p384: Option<&MlKem1024P384SecretKey>,
    wrapped: &Wrapped,
) -> Result<Zeroizing<Vec<u8>>, WrapError> {
    match (wrapped, xwing, mlkem1024p384) {
        (Wrapped::V3(w), _, Some(key)) => unwrap_v3(key, w),
        (Wrapped::V2(_) | Wrapped::V1(_), _, Some(_)) | (Wrapped::V1(_), Some(_), None) => {
            Err(WrapError::Downgrade)
        }
        (Wrapped::V2(w), Some(key), None) => unwrap_v2(key, w),
        (Wrapped::V3(_), _, None) | (Wrapped::V2(_), None, None) => Err(WrapError::Malformed),
        (Wrapped::V1(w), None, None) => unwrap(p256, w),
    }
}

/// How a released secret goes back to an enclave, given the keys it
/// registered: the one decision of the version.
///
/// v3 to its MLKEM1024-P384 key whenever it registered one, else v2 to its
/// X-Wing key whenever it registered one, else v1 to its P-256 key, `None`
/// (the clear form over TLS) when it registered none: never a weaker version
/// than the strongest key (no downgrade). For api-gw and any other sender.
///
/// # Errors
///
/// [`WrapError::BadRecipientKey`] for the chosen key when it does not parse
/// (never a fall back to a weaker version), [`WrapError::NoRandomness`] if
/// the random source fails. An empty key counts as none.
pub fn wrap_for(
    p256: Option<&[u8]>,
    xwing: Option<&[u8]>,
    mlkem1024p384: Option<&[u8]>,
    plaintext: &[u8],
) -> Result<Option<Wrapped>, WrapError> {
    match (
        p256.filter(|k| !k.is_empty()),
        xwing.filter(|k| !k.is_empty()),
        mlkem1024p384.filter(|k| !k.is_empty()),
    ) {
        (_, _, Some(k)) => wrap_v3(k, plaintext).map(|w| Some(Wrapped::V3(w))),
        (_, Some(x), None) => wrap_v2(x, plaintext).map(|w| Some(Wrapped::V2(w))),
        (Some(p), None, None) => wrap(p, plaintext).map(|w| Some(Wrapped::V1(w))),
        (None, None, None) => Ok(None),
    }
}

/// The v2 cutover, from [`V2_CUTOVER_ENV`] when it is set and readable.
///
/// Else [`DEFAULT_V2_CUTOVER_UNIX`]; an unreadable value is logged and
/// ignored. Read with [`crate::enrolment_credential::parse_cutover`], the one
/// reader of a cutover.
#[must_use]
pub fn v2_cutover_unix() -> i64 {
    std::env::var(V2_CUTOVER_ENV).ok().map_or(DEFAULT_V2_CUTOVER_UNIX, |raw| {
        crate::enrolment_credential::parse_cutover(&raw).unwrap_or_else(|| {
            tracing::error!(value = %raw, "{V2_CUTOVER_ENV} is neither RFC 3339 nor Unix seconds; the default cutover holds");
            DEFAULT_V2_CUTOVER_UNIX
        })
    })
}

/// Whether a release to this tenant requires v2: its setting, or the cutover.
///
/// Q-PQ-4, the user's decision of 2026-10-24. When it does, an enclave that
/// registered no X-Wing key receives nothing: neither a v1 wrap nor the clear
/// form. Modelled on [`crate::enrolment_credential::required`].
#[must_use]
pub const fn v2_required(tenant_requires: bool, now_unix: i64, cutover_unix: i64) -> bool {
    tenant_requires || now_unix >= cutover_unix
}

/// What [`wrap_for`] would answer is allowed under the tenant's floor.
///
/// When v3 is required ([`v3_required`]) only an enclave with an
/// MLKEM1024-P384 key passes; when v2 is required ([`v2_required`]) an
/// enclave with an X-Wing or an MLKEM1024-P384 key passes (v3 is stronger
/// than the floor v2 sets, and [`wrap_for`] picks it); else every enclave.
#[must_use]
pub fn release_allowed(
    v2_is_required: bool,
    v3_is_required: bool,
    xwing: Option<&[u8]>,
    mlkem1024p384: Option<&[u8]>,
) -> bool {
    let has = |k: Option<&[u8]>| k.is_some_and(|k| !k.is_empty());
    if v3_is_required {
        return has(mlkem1024p384);
    }
    !v2_is_required || has(xwing) || has(mlkem1024p384)
}

/// Whether a release to this tenant requires v3: its setting alone.
///
/// No date decides it for every tenant, unlike v2's cutover (Q-PQ4K-1 of
/// `docs/specs/pq-cnsa2-study.md`). When it does, an enclave that registered
/// no MLKEM1024-P384 key receives nothing: no v2 or v1 wrap, no clear form.
#[must_use]
pub const fn v3_required(tenant_requires_v3: bool) -> bool {
    tenant_requires_v3
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fixed recipient, so the tests need no RNG of their own.
    fn recipient() -> SecretKey {
        let scalar = [
            0x7b, 0x2f, 0x81, 0x4c, 0x0a, 0x36, 0xd9, 0x15, 0x63, 0xe8, 0x47, 0x1f, 0xa2, 0x5c,
            0x90, 0x38, 0xb1, 0x6d, 0x24, 0xf7, 0x08, 0x53, 0xce, 0x9a, 0x41, 0x7e, 0x2b, 0x86,
            0xd0, 0x35, 0x69, 0xc4,
        ];
        SecretKey::from_bytes(&scalar.into()).expect("a valid P-256 scalar")
    }

    fn pubkey(sk: &SecretKey) -> Vec<u8> {
        sk.public_key().to_sec1_point(false).as_bytes().to_vec()
    }

    #[test]
    fn a_wrapped_secret_comes_back_out() {
        let sk = recipient();
        let secret = b"a disk key nobody else should read";
        let wrapped = wrap(&pubkey(&sk), secret).expect("wraps");
        assert_eq!(wrapped.v, 1);
        assert_eq!(unwrap(&sk, &wrapped).expect("unwraps").as_slice(), secret);
    }

    #[test]
    fn the_plaintext_is_nowhere_in_the_wire_form() {
        // The obvious property, asserted because the obvious property is the
        // one that would be missed if the AEAD were wired up wrongly.
        let sk = recipient();
        let secret = b"correct-horse-battery-staple";
        let wrapped = wrap(&pubkey(&sk), secret).expect("wraps");
        let wire = serde_json::to_string(&wrapped).expect("serialises");
        assert!(!wire.contains("correct-horse"));
        assert!(!wire.as_bytes().windows(secret.len()).any(|w| w == secret));
    }

    #[test]
    fn two_wraps_of_the_same_secret_differ() {
        // A fresh ephemeral key per call. Without it, an observer learns that
        // the same secret was released twice.
        let sk = recipient();
        let a = wrap(&pubkey(&sk), b"same").expect("wraps");
        let b = wrap(&pubkey(&sk), b"same").expect("wraps");
        assert_ne!(a.epk, b.epk);
        assert_ne!(a.ct, b.ct);
        // And both still decrypt.
        assert_eq!(unwrap(&sk, &a).expect("a").as_slice(), b"same");
        assert_eq!(unwrap(&sk, &b).expect("b").as_slice(), b"same");
    }

    #[test]
    fn another_key_cannot_read_it() {
        let sk = recipient();
        let wrapped = wrap(&pubkey(&sk), b"secret").expect("wraps");
        let other = SecretKey::from_bytes(&[0x11u8; 32].into()).expect("valid scalar");
        assert_eq!(
            unwrap(&other, &wrapped).unwrap_err(),
            WrapError::DecryptionFailed
        );
    }

    #[test]
    fn a_tampered_ciphertext_is_refused() {
        let sk = recipient();
        let mut wrapped = wrap(&pubkey(&sk), b"secret").expect("wraps");
        let mut ct = base64url_decode(&wrapped.ct).expect("decodes");
        ct[0] ^= 0x01;
        wrapped.ct = base64url_encode(&ct);
        assert_eq!(
            unwrap(&sk, &wrapped).unwrap_err(),
            WrapError::DecryptionFailed
        );
    }

    #[test]
    fn substituting_the_ephemeral_key_is_refused() {
        // This is what binding both public keys into `info` and the AEAD's
        // additional data buys. With a bare ECIES that derived from the
        // shared secret alone, an attacker could swap `epk` and the recipient
        // would derive a key without noticing anything was replaced.
        let sk = recipient();
        let mut wrapped = wrap(&pubkey(&sk), b"secret").expect("wraps");
        let attacker = SecretKey::from_bytes(&[0x22u8; 32].into()).expect("valid scalar");
        wrapped.epk = base64url_encode(&pubkey(&attacker));
        assert_eq!(
            unwrap(&sk, &wrapped).unwrap_err(),
            WrapError::DecryptionFailed
        );
    }

    #[test]
    fn a_tampered_nonce_is_refused() {
        let sk = recipient();
        let mut wrapped = wrap(&pubkey(&sk), b"secret").expect("wraps");
        let mut nonce = base64url_decode(&wrapped.nonce).expect("decodes");
        nonce[0] ^= 0xff;
        wrapped.nonce = base64url_encode(&nonce);
        assert_eq!(
            unwrap(&sk, &wrapped).unwrap_err(),
            WrapError::DecryptionFailed
        );
    }

    #[test]
    fn a_malformed_wire_form_is_refused_before_any_crypto() {
        let sk = recipient();
        let good = wrap(&pubkey(&sk), b"secret").expect("wraps");

        for bad in [
            WrappedSecret { v: 2, ..good.clone() },
            WrappedSecret { epk: "not base64!!".to_owned(), ..good.clone() },
            WrappedSecret { epk: base64url_encode(&[4u8; 64]), ..good.clone() },
            // Last arm, so `good` is moved rather than cloned. The three
            // above it still clone, because `good` is read again.
            WrappedSecret { nonce: base64url_encode(&[0u8; 11]), ..good },
        ] {
            assert_eq!(unwrap(&sk, &bad).unwrap_err(), WrapError::Malformed);
        }
    }

    #[test]
    fn a_recipient_key_that_is_not_a_point_is_refused() {
        assert_eq!(
            wrap(&[0u8; PUBKEY_LEN], b"secret").unwrap_err(),
            WrapError::BadRecipientKey
        );
        assert_eq!(
            wrap(&[4u8; 10], b"secret").unwrap_err(),
            WrapError::BadRecipientKey
        );
        // A compressed point is a valid P-256 encoding but not the 65-byte
        // uncompressed form this API documents; it is accepted by
        // `from_sec1_bytes`, so the wrap succeeds and the recipient still
        // has to send the uncompressed form to interoperate. Asserted so the
        // asymmetry is deliberate rather than discovered.
        let sk = SecretKey::from_bytes(&[0x33u8; 32].into()).expect("valid scalar");
        let compressed = sk.public_key().to_sec1_point(true).as_bytes().to_vec();
        assert_eq!(compressed.len(), 33);
        assert!(wrap(&compressed, b"secret").is_ok());
    }

    #[test]
    fn validate_recipient_key_agrees_with_wrap() {
        // The two must not disagree: a key validate accepts and wrap refuses
        // would be refused at release time, after enrolment said it was fine.
        let sk = recipient();
        assert!(validate_recipient_key(&pubkey(&sk)).is_ok());
        assert!(wrap(&pubkey(&sk), b"x").is_ok());
        for bad in [vec![0u8; PUBKEY_LEN], vec![4u8; 10], vec![]] {
            assert_eq!(
                validate_recipient_key(&bad).unwrap_err(),
                WrapError::BadRecipientKey
            );
            assert_eq!(wrap(&bad, b"x").unwrap_err(), WrapError::BadRecipientKey);
        }
    }

    #[test]
    fn an_empty_secret_round_trips() {
        // Not a useful call, but it must not panic: a zero-length plaintext
        // is a legal AEAD input and the length arithmetic should not assume
        // otherwise.
        let sk = recipient();
        let wrapped = wrap(&pubkey(&sk), b"").expect("wraps");
        assert!(unwrap(&sk, &wrapped).expect("unwraps").is_empty());
    }

    // ---- v2 and v1, held to the shared fixture (2026-10-24) ----------------

    const FIXTURE: &str = include_str!("../tests/fixtures/secret_wrap.json");

    fn fixture() -> serde_json::Value {
        serde_json::from_str(FIXTURE).expect("the fixture is JSON")
    }

    fn hex(v: &serde_json::Value) -> Vec<u8> {
        let s = v.as_str().expect("a hex string");
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    fn seed_of(f: &serde_json::Value, name: &str) -> XWingSecretKey {
        let r = f["v2"]["recipients"]
            .as_array()
            .expect("recipients")
            .iter()
            .find(|r| r["name"] == name)
            .expect("the recipient is listed");
        XWingSecretKey::from_seed(hex(&r["seed"]).try_into().expect("32 bytes"))
    }

    fn v2_form(v: &serde_json::Value) -> WrappedSecretV2 {
        serde_json::from_value(v.clone()).expect("a v2 wrapped form")
    }

    #[test]
    fn v2_the_draft_a5_vector_through_the_hpke_crate() {
        // draft-ietf-hpke-pq-05 A.5.1, copied from the draft's text by the
        // generator: DeriveKeyPair, the public key, and the first two
        // encryptions opened by one receiver context (ChaCha20Poly1305 there;
        // the KEM, the KDF and the key schedule are v2's).
        use hpke::{Deserializable as _, Kem as _, Serializable as _};
        let a = &fixture()["anchor"];
        assert_eq!(a["suite"]["kem_id"], V2_KEM_ID);
        let (sk, pk) = V2Kem::derive_keypair(&hex(&a["ikmR"]));
        assert_eq!(sk.to_bytes().to_vec(), hex(&a["skRm"]));
        assert_eq!(pk.to_bytes().to_vec(), hex(&a["pkRm"]));
        let key = XWingSecretKey::from_seed(hex(&a["skRm"]).try_into().expect("32 bytes"));
        assert_eq!(key.public_key(), hex(&a["pkRm"]));
        let enc = <V2Kem as hpke::Kem>::EncappedKey::from_bytes(&hex(&a["enc"])).expect("enc");
        let mut ctx = hpke::setup_receiver::<hpke::aead::ChaCha20Poly1305, V2Kdf, V2Kem>(
            &hpke::OpModeR::Base,
            &sk,
            &enc,
            &hex(&a["info"]),
        )
        .expect("decapsulates");
        let encryptions = a["encryptions"].as_array().expect("encryptions");
        assert_eq!(encryptions.len(), 2);
        for e in encryptions {
            let pt = ctx.open(&hex(&e["ct"]), &hex(&e["aad"])).expect("opens");
            assert_eq!(pt, hex(&e["pt"]), "sequence {}", e["sequence"]);
        }
    }

    #[test]
    fn v2_the_recipients_are_derive_key_pair_of_their_ikm() {
        use hpke::{Kem as _, Serializable as _};
        let f = fixture();
        for r in f["v2"]["recipients"].as_array().expect("recipients") {
            let (sk, pk) = V2Kem::derive_keypair(&hex(&r["ikm"]));
            assert_eq!(sk.to_bytes().to_vec(), hex(&r["seed"]));
            assert_eq!(pk.to_bytes().to_vec(), hex(&r["public_key"]));
            let key = seed_of(&f, r["name"].as_str().expect("name"));
            assert_eq!(key.public_key(), hex(&r["public_key"]));
            assert_eq!(key.public_key().len(), XWING_PUBKEY_LEN);
        }
    }

    #[test]
    fn v2_the_fixtures_accepted_vectors_open() {
        let f = fixture();
        assert_eq!(f["v2"]["suite"]["kem_id"], V2_KEM_ID);
        assert_eq!(f["v2"]["suite"]["kdf_id"], V2_KDF_ID);
        assert_eq!(f["v2"]["suite"]["aead_id"], V2_AEAD_ID);
        assert_eq!(f["v2"]["domain"].as_str(), Some("occam/secret-wrap/v2"));
        let accepted = f["v2"]["accepted"].as_array().expect("accepted");
        assert_eq!(accepted.len(), 3);
        for a in accepted {
            let key = seed_of(&f, a["recipient"].as_str().expect("recipient"));
            assert_eq!(info_v2(&key.public_key()), hex(&a["info"]), "{}", a["name"]);
            let pt = unwrap_v2(&key, &v2_form(&a["wrapped"])).expect("opens");
            assert_eq!(pt.to_vec(), hex(&a["plaintext"]), "{}", a["name"]);
        }
    }

    #[test]
    fn v2_the_fixtures_refused_vectors_are_refused_for_their_reason() {
        let f = fixture();
        let refused = f["v2"]["refused"].as_array().expect("refused");
        assert_eq!(refused.len(), 12);
        for r in refused {
            let key = seed_of(&f, r["recipient"].as_str().expect("recipient"));
            let want = match r["error"].as_str() {
                Some("malformed") => WrapError::Malformed,
                Some("decryption_failed") => WrapError::DecryptionFailed,
                other => panic!("unknown error {other:?}"),
            };
            let form = v2_form(&r["wrapped"]);
            assert_eq!(unwrap_v2(&key, &form).unwrap_err(), want, "{}", r["name"]);
        }
    }

    #[test]
    fn v2_a_wrap_opens_and_names_its_version() {
        let f = fixture();
        let key = seed_of(&f, "alice");
        let w = wrap_v2(&key.public_key(), b"a weights key").expect("wraps");
        assert_eq!(w.v, 2);
        assert_eq!(base64url_decode(&w.enc).expect("b64").len(), XWING_ENC_LEN);
        assert_eq!(unwrap_v2(&key, &w).expect("opens").as_slice(), b"a weights key");
        let other = seed_of(&f, "bob");
        assert_eq!(unwrap_v2(&other, &w).unwrap_err(), WrapError::DecryptionFailed);
    }

    #[test]
    fn v2_two_wraps_of_one_secret_differ() {
        let key = seed_of(&fixture(), "alice");
        let a = wrap_v2(&key.public_key(), b"same").expect("wraps");
        let b = wrap_v2(&key.public_key(), b"same").expect("wraps");
        assert_ne!(a.enc, b.enc);
        assert_ne!(a.ct, b.ct);
    }

    #[test]
    fn v2_the_seal_uses_the_randomness_it_is_given_and_no_more() {
        // Deterministic given its 64 bytes: two seals with the same bytes are
        // one ciphertext, two with different bytes are not.
        let key = seed_of(&fixture(), "alice");
        let pk = key.public_key();
        let one = || Zeroizing::new([0x42u8; ENCAP_RANDOMNESS_LEN]);
        let a = seal_v2(&pk, b"x", one()).expect("seals");
        let b = seal_v2(&pk, b"x", one()).expect("seals");
        assert_eq!(a, b);
        let c = seal_v2(&pk, b"x", Zeroizing::new([0x43u8; ENCAP_RANDOMNESS_LEN])).expect("seals");
        assert_ne!(a.enc, c.enc);
        assert_eq!(unwrap_v2(&key, &a).expect("opens").as_slice(), b"x");
    }

    #[test]
    fn v2_the_plaintext_is_nowhere_in_the_wire_form() {
        let key = seed_of(&fixture(), "alice");
        let secret = b"correct-horse-battery-staple";
        let w = wrap_v2(&key.public_key(), secret).expect("wraps");
        let wire = serde_json::to_string(&Wrapped::V2(w)).expect("serialises");
        assert!(!wire.contains("correct-horse"));
        assert!(wire.starts_with("{\"v\":2,\"enc\":"), "{wire}");
    }

    #[test]
    fn v2_a_key_that_is_not_x_wing_is_refused() {
        let key = seed_of(&fixture(), "alice");
        let pk = key.public_key();
        assert!(validate_recipient_key_v2(&pk).is_ok());
        let bad_keys = [
            pk[..XWING_PUBKEY_LEN - 1].to_vec(),
            [pk.clone(), vec![0]].concat(),
            vec![],
            vec![0xffu8; XWING_PUBKEY_LEN],
        ];
        for bad in bad_keys {
            assert_eq!(validate_recipient_key_v2(&bad).unwrap_err(), WrapError::BadRecipientKey);
            assert_eq!(wrap_v2(&bad, b"x").unwrap_err(), WrapError::BadRecipientKey);
        }
    }

    #[test]
    fn the_fixtures_v1_vectors_open_and_are_refused_for_their_reason() {
        let f = fixture();
        let scalar: [u8; 32] = hex(&f["v1"]["recipient"]["scalar"]).try_into().expect("32 bytes");
        let sk = SecretKey::from_bytes(&scalar.into()).expect("a P-256 scalar");
        assert_eq!(pubkey(&sk), hex(&f["v1"]["recipient"]["public_key"]));
        for a in f["v1"]["accepted"].as_array().expect("accepted") {
            let w: WrappedSecret = serde_json::from_value(a["wrapped"].clone()).expect("v1 form");
            assert_eq!(unwrap(&sk, &w).expect("opens").to_vec(), hex(&a["plaintext"]));
        }
        for r in f["v1"]["refused"].as_array().expect("refused") {
            let w: WrappedSecret = serde_json::from_value(r["wrapped"].clone()).expect("v1 form");
            let want = if r["error"] == "malformed" {
                WrapError::Malformed
            } else {
                WrapError::DecryptionFailed
            };
            assert_eq!(unwrap(&sk, &w).unwrap_err(), want, "{}", r["name"]);
        }
    }

    #[test]
    fn the_wire_forms_parse_as_their_version() {
        let f = fixture();
        let v1: Wrapped =
            serde_json::from_value(f["v1"]["accepted"][0]["wrapped"].clone()).expect("parses");
        assert!(matches!(v1, Wrapped::V1(_)) && v1.version() == 1);
        let v2: Wrapped =
            serde_json::from_value(f["v2"]["accepted"][0]["wrapped"].clone()).expect("parses");
        assert!(matches!(v2, Wrapped::V2(_)) && v2.version() == 2);
        // A v1 form serialises exactly as before 2026-10-24.
        let again = serde_json::to_value(&v1).expect("serialises");
        assert_eq!(again, f["v1"]["accepted"][0]["wrapped"]);
    }

    #[test]
    fn unwrap_any_routes_each_version_to_its_key() {
        let f = fixture();
        let p256 = recipient();
        let x = seed_of(&f, "alice");
        let v1 = Wrapped::V1(wrap(&pubkey(&p256), b"one").expect("wraps"));
        let v2 = Wrapped::V2(wrap_v2(&x.public_key(), b"two").expect("wraps"));
        // S-WRAPV1: v1 to an enclave holding an X-Wing key is a downgrade.
        assert_eq!(unwrap_any(&p256, Some(&x), None, &v1).unwrap_err(), WrapError::Downgrade);
        assert_eq!(unwrap_any(&p256, None, None, &v1).expect("v1").as_slice(), b"one");
        assert_eq!(unwrap_any(&p256, Some(&x), None, &v2).expect("v2").as_slice(), b"two");
        assert_eq!(unwrap_any(&p256, None, None, &v2).unwrap_err(), WrapError::Malformed);
    }

    #[test]
    fn wrap_for_takes_v2_whenever_an_x_wing_key_is_registered() {
        let f = fixture();
        let p256 = recipient();
        let x = seed_of(&f, "alice");
        let (pp, xp) = (pubkey(&p256), x.public_key());
        assert!(matches!(wrap_for(Some(&pp), Some(&xp), None, b"s"), Ok(Some(Wrapped::V2(_)))));
        assert!(matches!(wrap_for(None, Some(&xp), None, b"s"), Ok(Some(Wrapped::V2(_)))));
        assert!(matches!(wrap_for(Some(&pp), None, None, b"s"), Ok(Some(Wrapped::V1(_)))));
        assert!(matches!(wrap_for(Some(&pp), Some(&[]), None, b"s"), Ok(Some(Wrapped::V1(_)))));
        assert!(matches!(wrap_for(None, None, None, b"s"), Ok(None)));
        assert!(matches!(wrap_for(Some(&[]), None, Some(&[]), b"s"), Ok(None)));
        // A registered X-Wing key that does not parse is an error, never a
        // fall back to v1.
        assert_eq!(
            wrap_for(Some(&pp), Some(&[1u8; 10]), None, b"s").unwrap_err(),
            WrapError::BadRecipientKey
        );
    }

    #[test]
    fn v2_is_required_by_the_tenant_or_the_cutover() {
        let cut = DEFAULT_V2_CUTOVER_UNIX;
        assert!(!v2_required(false, cut - 1, cut));
        assert!(v2_required(false, cut, cut));
        assert!(v2_required(true, cut - 1, cut));
        // 2027-01-01T00:00:00Z.
        assert_eq!(
            crate::enrolment_credential::parse_cutover("2027-01-01T00:00:00Z"),
            Some(cut)
        );
        assert!(release_allowed(false, false, None, None));
        assert!(!release_allowed(true, false, None, None));
        assert!(!release_allowed(true, false, Some(&[]), None));
        assert!(release_allowed(true, false, Some(&[1u8]), None));
    }

    // ---- v3, held to its own fixture (2026-12-02, lot PQ-4-KEM) --------------

    const FIXTURE_V3: &str = include_str!("../tests/fixtures/secret_wrap_v3.json");

    fn fixture_v3() -> serde_json::Value {
        serde_json::from_str(FIXTURE_V3).expect("the v3 fixture is JSON")
    }

    fn v3_key_of(f: &serde_json::Value, name: &str) -> MlKem1024P384SecretKey {
        let r = f["v3"]["recipients"]
            .as_array()
            .expect("recipients")
            .iter()
            .find(|r| r["name"] == name)
            .expect("the recipient is listed");
        MlKem1024P384SecretKey::from_seed(hex(&r["seed"]).try_into().expect("32 bytes"))
    }

    fn v3_form(v: &serde_json::Value) -> WrappedSecretV3 {
        serde_json::from_value(v.clone()).expect("a v3 wrapped form")
    }

    #[test]
    fn v3_the_draft_a6_vector_through_the_hpke_crate() {
        // draft-ietf-hpke-pq-05 A.6.1, copied from the draft's text by the
        // generator: MLKEM1024-P384, HKDF-SHA384, AES-256-GCM, v3's suite
        // exactly. DeriveKeyPair, the public key, and the first two
        // encryptions opened by one receiver context.
        use hpke::{Deserializable as _, Kem as _, Serializable as _};
        let a = &fixture_v3()["anchor"];
        assert_eq!(a["suite"]["kem_id"], V3_KEM_ID);
        assert_eq!(a["suite"]["kdf_id"], V3_KDF_ID);
        assert_eq!(a["suite"]["aead_id"], V3_AEAD_ID);
        let (sk, pk) = V3Kem::derive_keypair(&hex(&a["ikmR"]));
        assert_eq!(sk.to_bytes().to_vec(), hex(&a["skRm"]));
        assert_eq!(pk.to_bytes().to_vec(), hex(&a["pkRm"]));
        let key = MlKem1024P384SecretKey::from_seed(hex(&a["skRm"]).try_into().expect("32 bytes"));
        assert_eq!(key.public_key(), hex(&a["pkRm"]));
        let enc = <V3Kem as hpke::Kem>::EncappedKey::from_bytes(&hex(&a["enc"])).expect("enc");
        let mut ctx = hpke::setup_receiver::<V3Aead, V3Kdf, V3Kem>(
            &hpke::OpModeR::Base,
            &sk,
            &enc,
            &hex(&a["info"]),
        )
        .expect("decapsulates");
        let encryptions = a["encryptions"].as_array().expect("encryptions");
        assert_eq!(encryptions.len(), 2);
        for e in encryptions {
            let pt = ctx.open(&hex(&e["ct"]), &hex(&e["aad"])).expect("opens");
            assert_eq!(pt, hex(&e["pt"]), "sequence {}", e["sequence"]);
        }
    }

    #[test]
    fn v3_the_recipients_are_derive_key_pair_of_their_ikm() {
        use hpke::{Kem as _, Serializable as _};
        let f = fixture_v3();
        for r in f["v3"]["recipients"].as_array().expect("recipients") {
            let (sk, pk) = V3Kem::derive_keypair(&hex(&r["ikm"]));
            assert_eq!(sk.to_bytes().to_vec(), hex(&r["seed"]));
            assert_eq!(pk.to_bytes().to_vec(), hex(&r["public_key"]));
            let key = v3_key_of(&f, r["name"].as_str().expect("name"));
            assert_eq!(key.public_key(), hex(&r["public_key"]));
            assert_eq!(key.public_key().len(), MLKEM1024P384_PUBKEY_LEN);
        }
    }

    #[test]
    fn v3_the_fixtures_accepted_vectors_open() {
        let f = fixture_v3();
        assert_eq!(f["v3"]["suite"]["kem_id"], V3_KEM_ID);
        assert_eq!(f["v3"]["suite"]["kdf_id"], V3_KDF_ID);
        assert_eq!(f["v3"]["suite"]["aead_id"], V3_AEAD_ID);
        assert_eq!(f["v3"]["domain"].as_str(), Some("occam/secret-wrap/v3"));
        let accepted = f["v3"]["accepted"].as_array().expect("accepted");
        assert_eq!(accepted.len(), 3);
        for a in accepted {
            let key = v3_key_of(&f, a["recipient"].as_str().expect("recipient"));
            assert_eq!(info_v3(&key.public_key()), hex(&a["info"]), "{}", a["name"]);
            let pt = unwrap_v3(&key, &v3_form(&a["wrapped"])).expect("opens");
            assert_eq!(pt.to_vec(), hex(&a["plaintext"]), "{}", a["name"]);
        }
    }

    #[test]
    fn v3_the_fixtures_refused_vectors_are_refused_for_their_reason() {
        let f = fixture_v3();
        let refused = f["v3"]["refused"].as_array().expect("refused");
        assert_eq!(refused.len(), 12);
        for r in refused {
            let key = v3_key_of(&f, r["recipient"].as_str().expect("recipient"));
            let want = match r["error"].as_str() {
                Some("malformed") => WrapError::Malformed,
                Some("decryption_failed") => WrapError::DecryptionFailed,
                other => panic!("unknown error {other:?}"),
            };
            let form = v3_form(&r["wrapped"]);
            assert_eq!(unwrap_v3(&key, &form).unwrap_err(), want, "{}", r["name"]);
        }
    }

    #[test]
    fn v3_a_wrap_opens_and_names_its_version() {
        let f = fixture_v3();
        let key = v3_key_of(&f, "alice");
        let w = wrap_v3(&key.public_key(), b"a weights key").expect("wraps");
        assert_eq!(w.v, 3);
        assert_eq!(base64url_decode(&w.enc).expect("b64").len(), MLKEM1024P384_ENC_LEN);
        assert_eq!(unwrap_v3(&key, &w).expect("opens").as_slice(), b"a weights key");
        let other = v3_key_of(&f, "bob");
        assert_eq!(unwrap_v3(&other, &w).unwrap_err(), WrapError::DecryptionFailed);
    }

    #[test]
    fn v3_the_seal_uses_the_randomness_it_is_given_and_no_more() {
        // Deterministic given its 80 bytes (ML-KEM-1024's 32, P-384's 48):
        // an encapsulation that drew more or fewer would be refused.
        let key = v3_key_of(&fixture_v3(), "alice");
        let pk = key.public_key();
        let one = || Zeroizing::new([0x42u8; ENCAP_RANDOMNESS_LEN_V3]);
        let a = seal_v3(&pk, b"x", one()).expect("seals");
        let b = seal_v3(&pk, b"x", one()).expect("seals");
        assert_eq!(a, b);
        let c = seal_v3(&pk, b"x", Zeroizing::new([0x43u8; ENCAP_RANDOMNESS_LEN_V3])).expect("seals");
        assert_ne!(a.enc, c.enc);
        assert_eq!(unwrap_v3(&key, &a).expect("opens").as_slice(), b"x");
    }

    #[test]
    fn v3_two_wraps_of_one_secret_differ_and_hide_the_plaintext() {
        let key = v3_key_of(&fixture_v3(), "alice");
        let a = wrap_v3(&key.public_key(), b"correct-horse-battery-staple").expect("wraps");
        let b = wrap_v3(&key.public_key(), b"correct-horse-battery-staple").expect("wraps");
        assert_ne!(a.enc, b.enc);
        assert_ne!(a.ct, b.ct);
        let wire = serde_json::to_string(&Wrapped::V3(a)).expect("serialises");
        assert!(!wire.contains("correct-horse"));
        assert!(wire.starts_with("{\"v\":3,\"enc\":"), "{wire}");
    }

    #[test]
    fn v3_a_key_that_is_not_mlkem1024_p384_is_refused() {
        let key = v3_key_of(&fixture_v3(), "alice");
        let pk = key.public_key();
        assert!(validate_recipient_key_v3(&pk).is_ok());
        let mut off_curve = pk.clone();
        off_curve[MLKEM1024P384_PUBKEY_LEN - 1] ^= 1;
        let bad_keys = [
            pk[..MLKEM1024P384_PUBKEY_LEN - 1].to_vec(),
            [pk.clone(), vec![0]].concat(),
            vec![],
            vec![0xffu8; MLKEM1024P384_PUBKEY_LEN],
            off_curve,
            seed_of(&fixture(), "alice").public_key(),
        ];
        for bad in bad_keys {
            assert_eq!(validate_recipient_key_v3(&bad).unwrap_err(), WrapError::BadRecipientKey);
            assert_eq!(wrap_v3(&bad, b"x").unwrap_err(), WrapError::BadRecipientKey);
        }
    }

    #[test]
    fn v3_and_v2_forms_parse_by_their_version() {
        let f3 = fixture_v3();
        let v3: Wrapped =
            serde_json::from_value(f3["v3"]["accepted"][0]["wrapped"].clone()).expect("parses");
        assert!(matches!(v3, Wrapped::V3(_)) && v3.version() == 3);
        let again = serde_json::to_value(&v3).expect("serialises");
        assert_eq!(again, f3["v3"]["accepted"][0]["wrapped"]);
        let v2: Wrapped =
            serde_json::from_value(fixture()["v2"]["accepted"][0]["wrapped"].clone()).expect("parses");
        assert!(matches!(v2, Wrapped::V2(_)) && v2.version() == 2);
        // Any other v on an HPKE form stays a V2, whose unwrap refuses it.
        let v9: Wrapped =
            serde_json::from_value(serde_json::json!({"v": 9, "enc": "AA", "ct": "AA"})).expect("parses");
        assert!(matches!(v9, Wrapped::V2(_)) && v9.version() == 9);
    }

    #[test]
    fn unwrap_any_never_opens_a_weaker_version_than_the_strongest_key() {
        let p256 = recipient();
        let x = seed_of(&fixture(), "alice");
        let k = v3_key_of(&fixture_v3(), "alice");
        let v1 = Wrapped::V1(wrap(&pubkey(&p256), b"one").expect("wraps"));
        let v2 = Wrapped::V2(wrap_v2(&x.public_key(), b"two").expect("wraps"));
        let v3 = Wrapped::V3(wrap_v3(&k.public_key(), b"three").expect("wraps"));
        assert_eq!(unwrap_any(&p256, Some(&x), Some(&k), &v3).expect("v3").as_slice(), b"three");
        assert_eq!(unwrap_any(&p256, None, Some(&k), &v3).expect("v3").as_slice(), b"three");
        assert_eq!(unwrap_any(&p256, Some(&x), None, &v3).unwrap_err(), WrapError::Malformed);
        assert_eq!(unwrap_any(&p256, Some(&x), Some(&k), &v2).unwrap_err(), WrapError::Downgrade);
        assert_eq!(unwrap_any(&p256, Some(&x), Some(&k), &v1).unwrap_err(), WrapError::Downgrade);
        assert_eq!(unwrap_any(&p256, None, Some(&k), &v1).unwrap_err(), WrapError::Downgrade);
        assert_eq!(unwrap_any(&p256, Some(&x), None, &v2).expect("v2").as_slice(), b"two");
    }

    #[test]
    fn wrap_for_takes_v3_whenever_an_mlkem1024_p384_key_is_registered() {
        let p256 = recipient();
        let (pp, xp) = (pubkey(&p256), seed_of(&fixture(), "alice").public_key());
        let kp = v3_key_of(&fixture_v3(), "alice").public_key();
        assert!(matches!(wrap_for(Some(&pp), Some(&xp), Some(&kp), b"s"), Ok(Some(Wrapped::V3(_)))));
        assert!(matches!(wrap_for(None, None, Some(&kp), b"s"), Ok(Some(Wrapped::V3(_)))));
        assert!(matches!(wrap_for(Some(&pp), Some(&xp), Some(&[]), b"s"), Ok(Some(Wrapped::V2(_)))));
        // A registered MLKEM1024-P384 key that does not parse is an error,
        // never a fall back to v2 or v1.
        assert_eq!(
            wrap_for(Some(&pp), Some(&xp), Some(&[1u8; 10]), b"s").unwrap_err(),
            WrapError::BadRecipientKey
        );
    }

    #[test]
    fn v3_is_required_by_the_tenant_alone_and_v3_meets_the_v2_floor() {
        assert!(v3_required(true));
        assert!(!v3_required(false));
        let (x, k) = (Some(&[1u8][..]), Some(&[2u8][..]));
        assert!(!release_allowed(false, true, x, None));
        assert!(!release_allowed(true, true, x, Some(&[])));
        assert!(release_allowed(false, true, None, k));
        assert!(release_allowed(true, false, None, k));
        assert!(release_allowed(true, true, x, k));
    }

    // ---- open_v2_with_info, held to the okms key mode's fixture -------------

    const OKMS_FIXTURE: &str = include_str!("../tests/fixtures/okms_attested_decrypt.json");

    /// The `info` the customer's OKMS seals under (SKR-OKMS-07), built here
    /// from the fixture's own fields: domain, key id, nonce, no length prefix.
    fn okms_info(f: &serde_json::Value, v: &serde_json::Value) -> Vec<u8> {
        let mut info = hex(&f["domain_hex"]);
        info.extend_from_slice(v["key_id"].as_str().expect("key_id").as_bytes());
        info.extend_from_slice(v["nonce"].as_str().expect("nonce").as_bytes());
        info
    }

    fn okms_recipient(f: &serde_json::Value, name: &str) -> XWingSecretKey {
        let r = f["recipients"]
            .as_array()
            .expect("recipients")
            .iter()
            .find(|r| r["name"] == name)
            .expect("the recipient is listed");
        let key = XWingSecretKey::from_seed(hex(&r["seed_hex"]).try_into().expect("32 bytes"));
        assert_eq!(key.public_key(), hex(&r["public_key_hex"]), "{name}");
        key
    }

    fn okms_open(
        key: &XWingSecretKey,
        answer: &serde_json::Value,
        info: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, WrapError> {
        let c = &answer["ciphertext_for_recipient"];
        let enc = base64url_decode(c["enc"].as_str().expect("enc")).expect("enc base64url");
        let ct = base64url_decode(c["ct"].as_str().expect("ct")).expect("ct base64url");
        open_v2_with_info(key, &enc, &ct, info)
    }

    #[test]
    fn okms_key_the_fixtures_accepted_answers_open_under_their_info() {
        let f: serde_json::Value = serde_json::from_str(OKMS_FIXTURE).expect("the fixture is JSON");
        assert_eq!(hex(&f["domain_hex"]), b"okms/attested-decrypt/v1\0");
        assert_eq!(f["suite"]["kem"], "0x647a");
        let accepted = f["accepted"].as_array().expect("accepted");
        assert!(accepted.len() >= 4);
        for a in accepted {
            let key = okms_recipient(&f, a["recipient"].as_str().expect("recipient"));
            let info = okms_info(&f, a);
            assert_eq!(info, hex(&a["info_hex"]), "{}", a["name"]);
            let pt = okms_open(&key, &a["answer"], &info).expect("opens");
            assert_eq!(pt.to_vec(), hex(&a["plaintext_hex"]), "{}", a["name"]);
            // Under v2's own info the same seal does not open.
            assert_eq!(
                okms_open(&key, &a["answer"], &info_v2(&key.public_key())).unwrap_err(),
                WrapError::DecryptionFailed,
                "{}",
                a["name"]
            );
        }
    }

    #[test]
    fn okms_key_the_fixtures_open_failed_answers_do_not_open() {
        let f: serde_json::Value = serde_json::from_str(OKMS_FIXTURE).expect("the fixture is JSON");
        let mut seen = 0;
        for r in f["refused"].as_array().expect("refused") {
            if r["refusal"] != "open_failed" {
                continue;
            }
            seen += 1;
            let key = okms_recipient(&f, r["recipient"].as_str().expect("recipient"));
            assert_eq!(
                okms_open(&key, &r["answer"], &okms_info(&f, r)).unwrap_err(),
                WrapError::DecryptionFailed,
                "{}",
                r["name"]
            );
        }
        assert!(seen >= 5, "the fixture's open_failed vectors: {seen}");
    }

    #[test]
    fn okms_key_unwrap_v2_still_opens_through_open_v2_with_info() {
        let key = seed_of(&fixture(), "alice");
        let w = wrap_v2(&key.public_key(), b"delegated").expect("wraps");
        assert_eq!(unwrap_v2(&key, &w).expect("opens").as_slice(), b"delegated");
        let enc = base64url_decode(&w.enc).expect("enc");
        let ct = base64url_decode(&w.ct).expect("ct");
        assert_eq!(
            open_v2_with_info(&key, &enc[..enc.len() - 1], &ct, b"x").unwrap_err(),
            WrapError::Malformed
        );
        assert_eq!(
            open_v2_with_info(&key, &enc, &ct[..TAG_LEN - 1], b"x").unwrap_err(),
            WrapError::Malformed
        );
        assert_eq!(
            open_v2_with_info(&key, &enc, &ct, b"another info").unwrap_err(),
            WrapError::DecryptionFailed
        );
    }
}
