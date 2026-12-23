//! Envelope encryption for payloads a KMS will not take whole.
//!
//! # Why
//!
//! OKMS caps the plaintext of `POST /v1/servicekey/{id}/encrypt`. Measured
//! against `eu-west-gra` on 2026-09-15:
//!
//! ```text
//! HTTP 400 request body has an error: doesn't match schema
//!   #/components/schemas/EncryptRequest:
//!   Error at '/plaintext': maximum string length is 5464
//! ```
//!
//! 5464 base64 characters is 4098 bytes - a 4 KiB limit, the same one AWS
//! KMS and most others impose, and for the same reason: an `encrypt` call
//! is meant to wrap a key, not to carry a document.
//!
//! `verifier-svc`'s VCEK cache handed it a serialised `PckCacheEntry`: two
//! DER certificates, about 6 KB, which `serde_json` writes as arrays of
//! decimal numbers and so about 21 KB on the wire. Every store failed, the
//! failure was a `warn!` and verification continued, so the cache simply
//! never held anything and every attestation went to AMD KDS - which
//! answers 429. One SEV-SNP attestation in two failed with
//! `OCCAM_ERR_012 PCK cache unavailable`, and had done since the cache was
//! written. The RIM cache has the same shape and NVIDIA's manifests are
//! larger still.
//!
//! # The scheme
//!
//! Standard envelope encryption, nothing novel:
//!
//! ```text
//! DEK        = 32 random bytes
//! ciphertext = AES-256-GCM(DEK, nonce, plaintext)
//! wrapped    = KMS.encrypt(key_ref, DEK)      // 32 bytes in, always
//! blob       = MAGIC ‖ u32(len(wrapped)) ‖ wrapped ‖ nonce ‖ ciphertext
//! ```
//!
//! The KMS therefore sees 32 bytes whatever the payload is, and the payload
//! itself is bounded only by memory. The data-encryption key exists in
//! process memory for the duration of one call and is zeroised after.
//!
//! # Why this is one module and not two methods on the caches
//!
//! Sealing and opening have to agree on the byte layout, and two caches
//! need both. That is the shape of defect this repository keeps producing -
//! the agent computed a binding the control plane discarded, the evaluator
//! enforced a rule the API could not express - so the layout is written
//! once, here (the VCEK cache's shared rows through `column_binding`).
//!
//! # What this does not do
//!
//! [`seal`] binds nothing beyond the key: since 2026-12-11 (S-DBAD) a
//! database column seals with [`seal_bound`], whose associated data names
//! its column and its row (`crate::column_binding`). What follows is about
//! [`seal`].
//!
//! It does not authenticate the *wrapped key* against the ciphertext: an
//! attacker able to rewrite cache storage could swap in a blob wrapped
//! under the same KMS key. Both current callers keep their cache in process
//! memory, where such an attacker already has better options. A
//! database-backed cache should bind the two with AAD before relying on
//! this.

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit};
use zeroize::Zeroizing;

use crate::crypto::fill_random;
use crate::errors::KmsError;
use crate::kms_client::KmsClient;
use crate::types::{KeyRef, SecretBytes};

/// Format tag. A blob that does not start with this is not one of ours, and
/// is refused rather than parsed - the caches were storing a different
/// layout before this module existed.
const MAGIC: &[u8; 8] = b"OCCENV1\0";

/// Size of the data-encryption key, in bytes. AES-256.
const DEK_LEN: usize = 32;

/// Size of the AES-GCM nonce, in bytes.
const NONCE_LEN: usize = 12;

/// The largest plaintext OKMS accepts, in bytes.
///
/// Not enforced here - this module exists so the limit is never reached -
/// but recorded, and asserted against in the tests: a change that starts
/// sending the payload itself to the KMS must fail loudly rather than
/// silently reintroduce the 429 spiral.
pub const KMS_PLAINTEXT_LIMIT: usize = 4098;

fn crypto_error(what: &'static str) -> KmsError {
    KmsError::EncryptionFailed(Box::new(std::io::Error::other(what)))
}

/// Encrypt `plaintext` of any size under `key_ref`.
///
/// The KMS is asked to wrap a 32-byte key and nothing else.
///
/// # Errors
///
/// Returns [`KmsError`] if the system has no entropy, if AES-GCM fails, or
/// if the KMS refuses to wrap the data key.
pub async fn seal<K: KmsClient + ?Sized>(
    kms: &K,
    key_ref: &KeyRef,
    plaintext: &[u8],
) -> Result<Vec<u8>, KmsError> {
    let mut dek = Zeroizing::new([0u8; DEK_LEN]);
    fill_random(dek.as_mut_slice()).map_err(|_| crypto_error("no entropy for the data key"))?;

    let mut nonce = [0u8; NONCE_LEN];
    fill_random(&mut nonce).map_err(|_| crypto_error("no entropy for the nonce"))?;

    let ciphertext = Aes256Gcm::new(&(*dek).into())
        .encrypt(&nonce.into(), plaintext)
        .map_err(|_| crypto_error("AES-256-GCM encrypt failed"))?;

    // The only thing the KMS ever sees.
    let wrapped = kms.encrypt(key_ref, dek.as_slice()).await?;

    let wrapped_len = u32::try_from(wrapped.len())
        .map_err(|_| crypto_error("wrapped data key is implausibly large"))?;

    let mut blob =
        Vec::with_capacity(MAGIC.len() + 4 + wrapped.len() + NONCE_LEN + ciphertext.len());
    blob.extend_from_slice(MAGIC);
    blob.extend_from_slice(&wrapped_len.to_be_bytes());
    blob.extend_from_slice(&wrapped);
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ciphertext);
    Ok(blob)
}

/// Decrypt a blob produced by [`seal`] under the same `key_ref`.
///
/// # Errors
///
/// Returns [`KmsError::DecryptionFailed`] if the blob is not this format or
/// is truncated, or if AES-GCM rejects it - which is what a wrong `key_ref`
/// looks like, since the unwrapped data key will not be the right one.
pub async fn open<K: KmsClient + ?Sized>(
    kms: &K,
    key_ref: &KeyRef,
    blob: &[u8],
) -> Result<SecretBytes, KmsError> {
    fn malformed(what: &'static str) -> KmsError {
        KmsError::DecryptionFailed(Box::new(std::io::Error::other(what)))
    }

    let header = MAGIC.len() + 4;
    if blob.len() < header || &blob[..MAGIC.len()] != MAGIC {
        return Err(malformed("not an envelope blob"));
    }

    let mut len_bytes = [0u8; 4];
    len_bytes.copy_from_slice(&blob[MAGIC.len()..header]);
    let wrapped_len = usize::try_from(u32::from_be_bytes(len_bytes))
        .map_err(|_| malformed("wrapped key length does not fit this platform"))?;

    let rest = &blob[header..];
    if rest.len() < wrapped_len + NONCE_LEN {
        return Err(malformed("envelope blob is truncated"));
    }
    let (wrapped, rest) = rest.split_at(wrapped_len);
    let (nonce, ciphertext) = rest.split_at(NONCE_LEN);

    let dek = kms.decrypt(key_ref, wrapped).await?;
    if dek.as_bytes().len() != DEK_LEN {
        return Err(malformed("unwrapped data key has the wrong length"));
    }
    let mut key = Zeroizing::new([0u8; DEK_LEN]);
    key.copy_from_slice(dek.as_bytes());

    let nonce: [u8; NONCE_LEN] = nonce
        .try_into()
        .map_err(|_| malformed("malformed envelope nonce"))?;

    let plaintext = Aes256Gcm::new(&(*key).into())
        .decrypt(&nonce.into(), ciphertext)
        .map_err(|_| malformed("AES-256-GCM rejected the envelope"))?;

    Ok(SecretBytes::new(plaintext))
}

/// Format tag of an envelope whose payload is bound to associated data
/// (S-DBAD, 2026-12-11).
///
/// Same layout as [`MAGIC`]'s, the AES-GCM tag also
/// covering the caller's associated data: [`open_bound`] with any other
/// associated data fails. A reader tells the two formats apart by this tag
/// and by nothing else (`crate::column_binding`).
pub const MAGIC_BOUND: &[u8; 8] = b"OCCENV2\0";

/// Whether `blob` carries [`MAGIC_BOUND`].
#[must_use]
pub fn is_bound(blob: &[u8]) -> bool {
    blob.starts_with(MAGIC_BOUND)
}

/// [`seal`], with `associated_data` covered by the AES-GCM tag and the
/// [`MAGIC_BOUND`] tag in front. The associated data is not stored: the
/// reader rebuilds it (`crate::column_binding::associated_data`).
///
/// # Errors
///
/// As [`seal`].
pub async fn seal_bound<K: KmsClient + ?Sized>(
    kms: &K,
    key_ref: &KeyRef,
    plaintext: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>, KmsError> {
    use aes_gcm::aead::Payload;

    let mut dek = Zeroizing::new([0u8; DEK_LEN]);
    fill_random(dek.as_mut_slice()).map_err(|_| crypto_error("no entropy for the data key"))?;

    let mut nonce = [0u8; NONCE_LEN];
    fill_random(&mut nonce).map_err(|_| crypto_error("no entropy for the nonce"))?;

    let ciphertext = Aes256Gcm::new(&(*dek).into())
        .encrypt(
            &nonce.into(),
            Payload {
                msg: plaintext,
                aad: associated_data,
            },
        )
        .map_err(|_| crypto_error("AES-256-GCM encrypt failed"))?;

    let wrapped = kms.encrypt(key_ref, dek.as_slice()).await?;
    let wrapped_len = u32::try_from(wrapped.len())
        .map_err(|_| crypto_error("wrapped data key is implausibly large"))?;

    let mut blob =
        Vec::with_capacity(MAGIC_BOUND.len() + 4 + wrapped.len() + NONCE_LEN + ciphertext.len());
    blob.extend_from_slice(MAGIC_BOUND);
    blob.extend_from_slice(&wrapped_len.to_be_bytes());
    blob.extend_from_slice(&wrapped);
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ciphertext);
    Ok(blob)
}

/// Open a blob of [`seal_bound`] under `key_ref` and the same associated
/// data.
///
/// # Errors
///
/// [`KmsError::DecryptionFailed`] if the blob does not carry
/// [`MAGIC_BOUND`], is truncated, or AES-GCM refuses it: a wrong key, or
/// associated data other than the sealer's (another row, another column).
pub async fn open_bound<K: KmsClient + ?Sized>(
    kms: &K,
    key_ref: &KeyRef,
    blob: &[u8],
    associated_data: &[u8],
) -> Result<SecretBytes, KmsError> {
    use aes_gcm::aead::Payload;

    fn malformed(what: &'static str) -> KmsError {
        KmsError::DecryptionFailed(Box::new(std::io::Error::other(what)))
    }

    let header = MAGIC_BOUND.len() + 4;
    if blob.len() < header || !is_bound(blob) {
        return Err(malformed("not a bound envelope blob"));
    }
    let mut len_bytes = [0u8; 4];
    len_bytes.copy_from_slice(&blob[MAGIC_BOUND.len()..header]);
    let wrapped_len = usize::try_from(u32::from_be_bytes(len_bytes))
        .map_err(|_| malformed("wrapped key length does not fit this platform"))?;
    let rest = &blob[header..];
    if rest.len() < wrapped_len + NONCE_LEN {
        return Err(malformed("envelope blob is truncated"));
    }
    let (wrapped, rest) = rest.split_at(wrapped_len);
    let (nonce, ciphertext) = rest.split_at(NONCE_LEN);

    let dek = kms.decrypt(key_ref, wrapped).await?;
    if dek.as_bytes().len() != DEK_LEN {
        return Err(malformed("unwrapped data key has the wrong length"));
    }
    let mut key = Zeroizing::new([0u8; DEK_LEN]);
    key.copy_from_slice(dek.as_bytes());
    let nonce: [u8; NONCE_LEN] = nonce
        .try_into()
        .map_err(|_| malformed("malformed envelope nonce"))?;

    let plaintext = Aes256Gcm::new(&(*key).into())
        .decrypt(
            &nonce.into(),
            Payload {
                msg: ciphertext,
                aad: associated_data,
            },
        )
        .map_err(|_| malformed("AES-256-GCM rejected the envelope or its associated data"))?;
    Ok(SecretBytes::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kms_client::{EncryptingMockKmsClient, KmsKeyEntry};
    use crate::types::KeyType;
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A KMS that refuses what OKMS refuses.
    ///
    /// `EncryptingMockKmsClient` accepts a plaintext of any size, so a test
    /// built on it passes whether the payload is wrapped or sent whole -
    /// which is precisely the bug this module exists to fix, and precisely
    /// why the original cache shipped broken with tests that were green.
    /// This double returns an error above the measured OKMS ceiling, and
    /// records the largest plaintext it was ever asked to encrypt.
    struct BoundedKms {
        inner: EncryptingMockKmsClient,
        largest_seen: AtomicUsize,
    }

    impl BoundedKms {
        fn new() -> Self {
            Self {
                inner: EncryptingMockKmsClient::new(),
                largest_seen: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait]
    impl KmsClient for BoundedKms {
        async fn encrypt(&self, key_ref: &KeyRef, plaintext: &[u8]) -> Result<Vec<u8>, KmsError> {
            self.largest_seen
                .fetch_max(plaintext.len(), Ordering::SeqCst);
            if plaintext.len() > KMS_PLAINTEXT_LIMIT {
                // The shape of the real refusal, measured 2026-09-15:
                // HTTP 400 "Error at '/plaintext': maximum string length is 5464".
                return Err(KmsError::EncryptionFailed(Box::new(std::io::Error::other(
                    "plaintext exceeds the KMS limit",
                ))));
            }
            self.inner.encrypt(key_ref, plaintext).await
        }
        async fn decrypt(
            &self,
            key_ref: &KeyRef,
            ciphertext: &[u8],
        ) -> Result<SecretBytes, KmsError> {
            self.inner.decrypt(key_ref, ciphertext).await
        }
        async fn sign(&self, key_ref: &KeyRef, data: &[u8]) -> Result<Vec<u8>, KmsError> {
            self.inner.sign(key_ref, data).await
        }
        async fn verify(
            &self,
            key_ref: &KeyRef,
            data: &[u8],
            signature: &[u8],
        ) -> Result<bool, KmsError> {
            self.inner.verify(key_ref, data, signature).await
        }
        async fn get_public_key(&self, key_ref: &KeyRef) -> Result<Vec<u8>, KmsError> {
            self.inner.get_public_key(key_ref).await
        }
        async fn hmac(&self, key_ref: &KeyRef, data: &[u8]) -> Result<Vec<u8>, KmsError> {
            self.inner.hmac(key_ref, data).await
        }
        async fn hmac_verify(
            &self,
            key_ref: &KeyRef,
            data: &[u8],
            mac: &[u8],
        ) -> Result<bool, KmsError> {
            self.inner.hmac_verify(key_ref, data, mac).await
        }
        async fn key_exists(&self, key_ref: &KeyRef) -> Result<bool, KmsError> {
            self.inner.key_exists(key_ref).await
        }
        async fn create_key(&self, key_ref: &KeyRef, key_type: KeyType) -> Result<bool, KmsError> {
            self.inner.create_key(key_ref, key_type).await
        }
        async fn list_keys(&self) -> Result<Vec<KmsKeyEntry>, KmsError> {
            self.inner.list_keys().await
        }
        async fn get_key_id(&self, key_ref: &KeyRef) -> Result<Option<String>, KmsError> {
            self.inner.get_key_id(key_ref).await
        }
        async fn rotate_key(&self, key_ref: &KeyRef) -> Result<(), KmsError> {
            self.inner.rotate_key(key_ref).await
        }
        async fn delete_key(&self, key_ref: &KeyRef) -> Result<(), KmsError> {
            self.inner.delete_key(key_ref).await
        }
    }

    fn key() -> KeyRef {
        KeyRef::pck_cache("GRA")
    }

    /// The payload that broke production, at its real size.
    ///
    /// A serialised `PckCacheEntry` for a Turin VCEK measured about 21 KB:
    /// 1289 + 4676 bytes of DER, written by `serde_json` as arrays of
    /// decimal numbers. Five times the ceiling.
    #[tokio::test]
    async fn a_payload_far_over_the_kms_limit_round_trips() {
        let kms = BoundedKms::new();
        let plaintext = vec![0xA5_u8; 21_300];

        let blob = seal(&kms, &key(), &plaintext)
            .await
            .expect("a 21 KB payload must seal; this is the whole point");
        let opened = open(&kms, &key(), &blob).await.expect("and must open");

        assert_eq!(opened.as_bytes(), &plaintext[..]);
        assert_eq!(
            kms.largest_seen.load(Ordering::SeqCst),
            DEK_LEN,
            "the KMS must only ever see the 32-byte data key, never the payload"
        );
    }

    /// Empty and single-byte payloads are not special cases anywhere.
    #[tokio::test]
    async fn small_payloads_round_trip_too() {
        let kms = BoundedKms::new();
        for plaintext in [vec![], vec![0u8], vec![7u8; 4097]] {
            let blob = seal(&kms, &key(), &plaintext).await.unwrap();
            let opened = open(&kms, &key(), &blob).await.unwrap();
            assert_eq!(opened.as_bytes(), &plaintext[..]);
        }
    }

    /// A blob sealed under one key must not open under another.
    #[tokio::test]
    async fn the_wrong_key_does_not_open_the_envelope() {
        let kms = BoundedKms::new();
        let blob = seal(&kms, &KeyRef::pck_cache("GRA"), b"collateral")
            .await
            .unwrap();
        assert!(
            open(&kms, &KeyRef::pck_cache("SBG"), &blob).await.is_err(),
            "a different region's key must not decrypt this entry"
        );
    }

    /// Two seals of the same plaintext differ, or the nonce is not random.
    #[tokio::test]
    async fn sealing_twice_does_not_produce_the_same_blob() {
        let kms = BoundedKms::new();
        let a = seal(&kms, &key(), b"same").await.unwrap();
        let b = seal(&kms, &key(), b"same").await.unwrap();
        assert_ne!(a, b, "a fixed nonce would make GCM catastrophically unsafe");
    }

    /// Anything that is not one of our blobs is refused, not parsed.
    #[tokio::test]
    async fn a_foreign_blob_is_refused() {
        let kms = BoundedKms::new();
        for bad in [b"".to_vec(), b"mock_enc_something".to_vec(), MAGIC.to_vec()] {
            assert!(
                open(&kms, &key(), &bad).await.is_err(),
                "a blob in another format must not be parsed as an envelope"
            );
        }
    }

    /// Truncation must be an error, never a panic.
    #[tokio::test]
    async fn a_truncated_blob_is_an_error_not_a_panic() {
        let kms = BoundedKms::new();
        let blob = seal(&kms, &key(), &vec![3u8; 9_000]).await.unwrap();
        for cut in [blob.len() - 1, blob.len() / 2, MAGIC.len() + 4] {
            assert!(open(&kms, &key(), &blob[..cut]).await.is_err());
        }
    }
}
