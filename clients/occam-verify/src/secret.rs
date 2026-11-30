//! Read a secret that was released to your enclave.
//!
//! An **independent reimplementation** of the scheme documented in
//! `occam_shared::secret_wrap`, written from that document rather than from
//! that code. That is the whole point: if a scheme can only be decrypted by
//! the crate that encrypted it, the specification is decoration.
//!
//! The scheme, restated so this file stands alone:
//!
//! ```text
//! z    = ECDH(your_secret_key, epk)          // x-coordinate, 32 bytes
//! info = "occam/secret-wrap/v1" || your_public_key || epk
//! key  = HKDF-SHA256(ikm = z, salt = none, info)
//! plaintext = AES-256-GCM-open(key, nonce, ct, aad = info)
//! ```
//!
//! Both public keys go into `info` **and** into the AEAD's additional data,
//! uncompressed SEC1 (`0x04 ‖ x ‖ y`, 65 bytes). Get either one wrong and you
//! get an authentication failure rather than wrong plaintext, which is the
//! property that makes this safe to reimplement: a mistake here fails loudly.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use hkdf::Hkdf;
use p256::ecdh::diffie_hellman;
use p256::elliptic_curve::sec1::ToSec1Point as _;
use p256::{PublicKey, SecretKey};
use serde::Deserialize;
use sha2::Sha256;
use zeroize::Zeroizing;

/// The domain separator. A different value here is a different scheme.
const DOMAIN: &[u8] = b"occam/secret-wrap/v1";

/// What `POST /api/v1/secrets/{name}/release` returns in its `wrapped` field.
#[derive(Debug, Clone, Deserialize)]
pub struct WrappedSecret {
    /// Scheme version. This crate implements `1`.
    pub v: u8,
    /// Ephemeral public key, base64url, uncompressed SEC1.
    pub epk: String,
    /// AES-GCM nonce, base64url, 12 bytes.
    pub nonce: String,
    /// Ciphertext with the GCM tag appended, base64url.
    pub ct: String,
}

/// Why a wrapped secret could not be read.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum UnwrapError {
    /// A version this crate does not implement.
    #[error("wrapped secret version {0} is not supported")]
    UnsupportedVersion(u8),

    /// A field is not base64url, or is the wrong length.
    #[error("the wrapped secret is malformed")]
    Malformed,

    /// The wrong key, a tampered ciphertext, or a substituted ephemeral key.
    ///
    /// Not broken down further, and that is deliberate on both sides of this
    /// protocol: those are the three cases an attacker would probe.
    #[error("the wrapped secret did not decrypt")]
    DecryptionFailed,
}

/// Decrypt a released secret with your enclave's encryption key.
///
/// `secret_key` is the P-256 private key whose public point was registered at
/// enrolment - and which the enrolment quote committed to, via
/// `SHA256(csr ‖ encryption_pubkey)`. That binding is what makes this
/// meaningful: without it, a wrapped secret only proves it reached whoever
/// registered a key.
///
/// # Errors
///
/// [`UnwrapError::UnsupportedVersion`] for a future scheme,
/// [`UnwrapError::Malformed`] for a field that does not parse, and
/// [`UnwrapError::DecryptionFailed`] for anything else.
pub fn unwrap_secret(
    secret_key: &SecretKey,
    wrapped: &WrappedSecret,
) -> Result<Zeroizing<Vec<u8>>, UnwrapError> {
    if wrapped.v != 1 {
        return Err(UnwrapError::UnsupportedVersion(wrapped.v));
    }

    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let epk = engine
        .decode(&wrapped.epk)
        .map_err(|_| UnwrapError::Malformed)?;
    let nonce = engine
        .decode(&wrapped.nonce)
        .map_err(|_| UnwrapError::Malformed)?;
    let ct = engine
        .decode(&wrapped.ct)
        .map_err(|_| UnwrapError::Malformed)?;
    if epk.len() != 65 {
        return Err(UnwrapError::Malformed);
    }
    // The conversion is the length check - see the note in
    // occam_shared::secret_wrap, which this file deliberately does not
    // share code with.
    let nonce: [u8; 12] = nonce
        .as_slice()
        .try_into()
        .map_err(|_| UnwrapError::Malformed)?;

    let ephemeral =
        PublicKey::from_sec1_bytes(&epk).map_err(|_| UnwrapError::DecryptionFailed)?;
    let mine = secret_key.public_key().to_sec1_point(false);

    let shared = diffie_hellman(secret_key.to_nonzero_scalar(), ephemeral.as_affine());

    let mut info = Vec::with_capacity(DOMAIN.len() + 65 + 65);
    info.extend_from_slice(DOMAIN);
    info.extend_from_slice(mine.as_bytes());
    info.extend_from_slice(&epk);

    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, shared.raw_secret_bytes())
        .expand(&info, key.as_mut())
        .map_err(|_| UnwrapError::DecryptionFailed)?;

    let plaintext = Aes256Gcm::new((&*key).into())
        .decrypt(
            &Nonce::from(nonce),
            Payload {
                msg: &ct,
                aad: &info,
            },
        )
        .map_err(|_| UnwrapError::DecryptionFailed)?;

    Ok(Zeroizing::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fixed key, so the tests need no RNG.
    fn enclave_key() -> SecretKey {
        SecretKey::from_bytes(&[0x5cu8; 32].into()).expect("a valid P-256 scalar")
    }

    fn point(sk: &SecretKey) -> Vec<u8> {
        sk.public_key().to_sec1_point(false).as_bytes().to_vec()
    }

    /// Turn the service's own wrapped form into this crate's.
    ///
    /// Through JSON on purpose: that is how it actually crosses, and it means
    /// the field names are part of what the test checks.
    fn over_the_wire(w: &occam_shared::secret_wrap::WrappedSecret) -> WrappedSecret {
        let json = serde_json::to_string(w).expect("the service serialises it");
        serde_json::from_str(&json).expect("this crate parses what the service sends")
    }

    #[test]
    fn this_crate_reads_what_the_service_wrote() {
        // The interoperability test, and the reason this crate does not
        // depend on occam-shared outside of dev-dependencies: two
        // implementations written from one document have to agree, or the
        // document is not a specification.
        let sk = enclave_key();
        let secret = b"a disk key nobody else may read";
        let wrapped = occam_shared::secret_wrap::wrap(&point(&sk), secret)
            .expect("the service wraps");

        let read = unwrap_secret(&sk, &over_the_wire(&wrapped)).expect("this crate unwraps");
        assert_eq!(read.as_slice(), secret);
    }

    #[test]
    fn a_secret_wrapped_to_someone_else_is_refused() {
        let mine = enclave_key();
        let theirs = SecretKey::from_bytes(&[0x11u8; 32].into()).expect("valid scalar");
        let wrapped = occam_shared::secret_wrap::wrap(&point(&theirs), b"not for me")
            .expect("wraps");
        assert_eq!(
            unwrap_secret(&mine, &over_the_wire(&wrapped)).unwrap_err(),
            UnwrapError::DecryptionFailed
        );
    }

    #[test]
    fn a_substituted_ephemeral_key_is_refused() {
        // The property both implementations get from binding the two public
        // keys into `info` and the AEAD's additional data. Asserted here as
        // well as in the service, because an integrator who skipped that
        // binding would still decrypt a well-formed secret and would have no
        // way to notice.
        let sk = enclave_key();
        let wrapped = occam_shared::secret_wrap::wrap(&point(&sk), b"secret").expect("wraps");
        let mut over = over_the_wire(&wrapped);
        let attacker = SecretKey::from_bytes(&[0x22u8; 32].into()).expect("valid scalar");
        over.epk = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(point(&attacker));
        assert_eq!(
            unwrap_secret(&sk, &over).unwrap_err(),
            UnwrapError::DecryptionFailed
        );
    }

    #[test]
    fn a_tampered_ciphertext_is_refused() {
        let sk = enclave_key();
        let wrapped = occam_shared::secret_wrap::wrap(&point(&sk), b"secret").expect("wraps");
        let mut over = over_the_wire(&wrapped);
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let mut ct = engine.decode(&over.ct).expect("decodes");
        ct[0] ^= 0x01;
        over.ct = engine.encode(&ct);
        assert_eq!(
            unwrap_secret(&sk, &over).unwrap_err(),
            UnwrapError::DecryptionFailed
        );
    }

    #[test]
    fn a_future_version_is_refused_rather_than_guessed_at() {
        let sk = enclave_key();
        let wrapped = occam_shared::secret_wrap::wrap(&point(&sk), b"secret").expect("wraps");
        let mut over = over_the_wire(&wrapped);
        over.v = 2;
        assert_eq!(
            unwrap_secret(&sk, &over).unwrap_err(),
            UnwrapError::UnsupportedVersion(2)
        );
    }

    #[test]
    fn malformed_fields_are_refused_before_any_crypto() {
        let sk = enclave_key();
        let wrapped = occam_shared::secret_wrap::wrap(&point(&sk), b"secret").expect("wraps");
        let good = over_the_wire(&wrapped);
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;

        for bad in [
            WrappedSecret { epk: "!!!".to_owned(), ..good.clone() },
            WrappedSecret { epk: engine.encode([4u8; 64]), ..good.clone() },
            WrappedSecret { nonce: engine.encode([0u8; 11]), ..good.clone() },
        ] {
            assert_eq!(unwrap_secret(&sk, &bad).unwrap_err(), UnwrapError::Malformed);
        }
    }
}
