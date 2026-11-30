//! Local encrypted PCK certificate cache with 7-day TTL.
//!
//! PCK certificates are fetched from the Intel Provisioning Certificate
//! Service (PCS) and cached locally in encrypted form. The encryption
//! key is derived from the TEE identity to prevent extraction outside
//! the enclave.
//!
//! SECURITY: Cache entries are encrypted with a key derived from the
//! TEE measurement. Entries expire after 7 days to ensure freshness
//! of the TCB status.

use std::collections::HashMap;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use occam_shared::crypto;
use tokio::sync::RwLock;

/// Default TTL for cached PCK certificates (7 days).
const DEFAULT_TTL_DAYS: i64 = 7;

/// Maximum number of cached entries (prevent unbounded growth).
const MAX_CACHE_ENTRIES: usize = 256;

/// A cached PCK certificate entry.
#[derive(Debug, Clone)]
struct CacheEntry {
    /// Encrypted PCK certificate chain (DER).
    encrypted_cert: Vec<u8>,
    /// TCB information associated with this PCK cert.
    tcb_info: Vec<u8>,
    /// When this entry was cached.
    cached_at: DateTime<Utc>,
    /// When this entry expires.
    expires_at: DateTime<Utc>,
}

impl CacheEntry {
    /// Check if this entry has expired.
    fn is_expired(&self) -> bool {
        Utc::now() > self.expires_at
    }
}

/// Cache key derived from platform identity.
///
/// For SEV-SNP/TDX: `(chip_id, reported_tcb)`
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct PckCacheKey {
    /// Platform identifier (opaque hash).
    platform_id: [u8; 32],
}

impl PckCacheKey {
    /// Create a cache key from raw platform identity components.
    #[must_use]
    pub fn new(components: &[u8]) -> Self {
        Self {
            platform_id: crypto::sha256(components),
        }
    }
}

/// Cached PCK certificate with metadata.
#[derive(Debug, Clone)]
pub struct CachedPckCert {
    /// PCK certificate chain (DER, decrypted).
    pub cert_chain: Vec<u8>,
    /// TCB information.
    pub tcb_info: Vec<u8>,
    /// When this entry was cached.
    pub cached_at: DateTime<Utc>,
}

/// Local encrypted PCK certificate cache.
///
/// Thread-safe, bounded, with automatic TTL expiry.
#[derive(Debug)]
pub struct PckCache {
    /// Cache entries, keyed by platform identity.
    entries: Arc<RwLock<HashMap<PckCacheKey, CacheEntry>>>,
    /// Encryption key for cache entries (derived from TEE identity).
    /// In a real implementation, this would be a key from the KMS.
    cache_key: [u8; 32],
    /// TTL for cached entries.
    ttl: Duration,
}

impl PckCache {
    /// Create a new PCK cache with the default 7-day TTL.
    #[must_use]
    pub fn new(cache_key: [u8; 32]) -> Self {
        Self {
            entries: Arc::new(RwLock::new(HashMap::new())),
            cache_key,
            ttl: Duration::days(DEFAULT_TTL_DAYS),
        }
    }

    /// Create a new PCK cache with a custom TTL (for testing).
    #[must_use]
    pub fn with_ttl(cache_key: [u8; 32], ttl: Duration) -> Self {
        Self {
            entries: Arc::new(RwLock::new(HashMap::new())),
            cache_key,
            ttl,
        }
    }

    /// Look up a PCK certificate in the cache.
    ///
    /// Returns `None` if the entry is not cached or has expired.
    pub async fn get(&self, key: &PckCacheKey) -> Option<CachedPckCert> {
        let entries = self.entries.read().await;
        let entry = entries.get(key)?;

        if entry.is_expired() {
            tracing::debug!("PCK cache entry expired");
            return None;
        }

        // Decrypt the cached certificate.
        let cert_chain = self.decrypt(&entry.encrypted_cert);
        let tcb_info = entry.tcb_info.clone();
        let cached_at = entry.cached_at;
        drop(entries);

        Some(CachedPckCert {
            cert_chain,
            tcb_info,
            cached_at,
        })
    }

    /// Store a PCK certificate in the cache.
    ///
    /// Encrypts the certificate before storage. If the cache is at capacity,
    /// expired entries are evicted first.
    pub async fn put(&self, key: PckCacheKey, cert_chain: &[u8], tcb_info: &[u8]) {
        let mut entries = self.entries.write().await;

        // Evict expired entries if at capacity.
        if entries.len() >= MAX_CACHE_ENTRIES {
            Self::evict_expired(&mut entries);
        }

        // If still at capacity after eviction, remove the oldest entry.
        if entries.len() >= MAX_CACHE_ENTRIES {
            if let Some(oldest_key) = entries
                .iter()
                .min_by_key(|(_, v)| v.cached_at)
                .map(|(k, _)| k.clone())
            {
                entries.remove(&oldest_key);
            }
        }

        let now = Utc::now();
        let encrypted_cert = self.encrypt(cert_chain);

        entries.insert(
            key,
            CacheEntry {
                encrypted_cert,
                tcb_info: tcb_info.to_vec(),
                cached_at: now,
                expires_at: now + self.ttl,
            },
        );

        tracing::debug!(
            cache_size = entries.len(),
            ttl_days = self.ttl.num_days(),
            "PCK certificate cached"
        );
    }

    /// Invalidate a specific cache entry.
    pub async fn invalidate(&self, key: &PckCacheKey) {
        let mut entries = self.entries.write().await;
        if entries.remove(key).is_some() {
            tracing::debug!("PCK cache entry invalidated");
        }
    }

    /// Clear all cache entries.
    pub async fn clear(&self) {
        self.entries.write().await.clear();
        tracing::info!("PCK cache cleared");
    }

    /// Get the current number of cached entries.
    pub async fn len(&self) -> usize {
        let entries = self.entries.read().await;
        entries.len()
    }

    /// Check if the cache is empty.
    pub async fn is_empty(&self) -> bool {
        let entries = self.entries.read().await;
        entries.is_empty()
    }

    /// Encrypt data using the cache key.
    ///
    /// In production, this would use AES-256-GCM via the KMS.
    /// Mock implementation uses XOR with a derived key.
    fn encrypt(&self, plaintext: &[u8]) -> Vec<u8> {
        // Mock encryption: XOR with key-derived stream.
        // SECURITY: In production, use AES-256-GCM via KMS.
        let key_stream = self.derive_key_stream(plaintext.len());
        plaintext
            .iter()
            .zip(key_stream.iter())
            .map(|(p, k)| p ^ k)
            .collect()
    }

    /// Decrypt data using the cache key.
    fn decrypt(&self, ciphertext: &[u8]) -> Vec<u8> {
        // XOR is symmetric - decrypt is the same as encrypt.
        self.encrypt(ciphertext)
    }

    /// Derive a key stream from the cache key (mock).
    fn derive_key_stream(&self, len: usize) -> Vec<u8> {
        let mut stream = Vec::with_capacity(len);
        let mut counter = 0u64;
        while stream.len() < len {
            let mut input = Vec::new();
            input.extend_from_slice(&self.cache_key);
            input.extend_from_slice(&counter.to_le_bytes());
            let block = crypto::sha256(&input);
            let remaining = len - stream.len();
            stream.extend_from_slice(&block[..remaining.min(32)]);
            counter += 1;
        }
        stream
    }

    /// Evict expired entries from the cache.
    fn evict_expired(entries: &mut HashMap<PckCacheKey, CacheEntry>) {
        let before = entries.len();
        entries.retain(|_, v| !v.is_expired());
        let evicted = before - entries.len();
        if evicted > 0 {
            tracing::debug!(evicted, "Evicted expired PCK cache entries");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cache() -> PckCache {
        let key = crypto::sha256(b"test-cache-key");
        PckCache::new(key)
    }

    fn test_key() -> PckCacheKey {
        PckCacheKey::new(b"test-platform-identity")
    }

    #[tokio::test]
    async fn test_cache_put_get() {
        let cache = test_cache();
        let key = test_key();
        let cert = b"test-pck-cert-chain";
        let tcb = b"test-tcb-info";

        cache.put(key.clone(), cert, tcb).await;

        let cached = cache.get(&key).await.unwrap();
        assert_eq!(cached.cert_chain, cert);
        assert_eq!(cached.tcb_info, tcb);
    }

    #[tokio::test]
    async fn test_cache_miss() {
        let cache = test_cache();
        let key = test_key();
        assert!(cache.get(&key).await.is_none());
    }

    #[tokio::test]
    async fn test_cache_invalidate() {
        let cache = test_cache();
        let key = test_key();
        cache.put(key.clone(), b"cert", b"tcb").await;
        assert!(cache.get(&key).await.is_some());

        cache.invalidate(&key).await;
        assert!(cache.get(&key).await.is_none());
    }

    #[tokio::test]
    async fn test_cache_clear() {
        let cache = test_cache();
        cache.put(test_key(), b"cert", b"tcb").await;
        assert_eq!(cache.len().await, 1);

        cache.clear().await;
        assert!(cache.is_empty().await);
    }

    #[tokio::test]
    async fn test_cache_ttl_expiry() {
        let key = crypto::sha256(b"test-cache-key");
        // Create a cache with zero TTL (immediate expiry).
        let cache = PckCache::with_ttl(key, Duration::zero());

        let cache_key = test_key();
        cache.put(cache_key.clone(), b"cert", b"tcb").await;

        // Entry should be expired immediately.
        assert!(cache.get(&cache_key).await.is_none());
    }

    #[tokio::test]
    async fn test_cache_encryption_roundtrip() {
        let cache = test_cache();
        let plaintext = b"sensitive PCK certificate data";
        let encrypted = cache.encrypt(plaintext);
        let decrypted = cache.decrypt(&encrypted);
        assert_eq!(&decrypted, plaintext);
        // Encrypted should differ from plaintext.
        assert_ne!(&encrypted, plaintext.as_slice());
    }

    #[test]
    fn test_cache_key_deterministic() {
        let k1 = PckCacheKey::new(b"same-platform");
        let k2 = PckCacheKey::new(b"same-platform");
        assert_eq!(k1, k2);
    }

    #[test]
    fn test_cache_key_different_platforms() {
        let k1 = PckCacheKey::new(b"platform-1");
        let k2 = PckCacheKey::new(b"platform-2");
        assert_ne!(k1, k2);
    }
}
