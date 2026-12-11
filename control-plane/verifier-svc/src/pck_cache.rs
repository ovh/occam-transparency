//! PCK/VCEK certificate cache, encrypted under a KMS-wrapped data key.
//!
//! Caches PCK (Provisioning Certification Key) certificates fetched from
//! Intel PCS, and VCEK certificates fetched from AMD KDS. Entries are
//! encrypted at rest under `REGION_{region}_PCK_ENC` - the name this module
//! documented as `pck_cache_enc_{region}` until 2026-09-15, which is not and
//! has never been what `KeyRef::pck_cache` produces.
//!
//! ## Two layers
//!
//! - **L1**, an `RwLock<HashMap>` in this process. Fast, and lost on every
//!   pod restart.
//! - **L2**, the `pck_cache` table. Shared by all three replicas and durable.
//!
//! Until 2026-09-19 there was only L1, and the consequences were not subtle.
//! `grep -rn "INTO pck_cache" --include=*.rs control-plane` returned nothing:
//! the table existed, was granted, was indexed, and was written by no code at
//! all. So a VCEK fetched by one replica was fetched again by the other two;
//! every rollout emptied all three at once, and the next attestation of every
//! platform went to AMD KDS - which answers 429 under very little load. And
//! the dashboard's cache-hit ratio, which reads this table, was structurally
//! zero no matter how well the in-memory cache was working.
//!
//! L1 is kept because it is doing real work: an L1 hit costs one KMS
//! `decrypt`, an L2 hit costs two plus a re-seal, and a miss costs a round
//! trip to AMD. The layers are strictly ordered - L1, then L2, then the
//! caller's fetch - and a fill writes both.
//!
//! ## Cache policy
//!
//! - TTL: 7 days (604800 seconds), in both layers. L1 expires on `cached_at`,
//!   L2 on the `expires_at` column, and both derive from the same constant.
//! - Key: SHA-256 hash of platform identity, region-qualified in L2.
//! - On cache miss: returns `None` (caller handles PCS/KDS fetch).
//! - Encryption: envelope, via `occam_shared::kms_envelope`. The KMS wraps a
//!   32-byte data key and the entry is sealed under it with AES-256-GCM.
//!   Calling `KmsClient::encrypt` on the entry itself - which this module did
//!   until 2026-09-15 - exceeds the 4098-byte OKMS plaintext limit for any
//!   real certificate, so every store failed and the cache was always empty.
//!   L2 uses the same scheme and no other: a second sealing format for the
//!   database would be the two-implementations defect this repository keeps
//!   producing.
//!
//! ## The entry is split in L2, and why
//!
//! `PckCacheEntry` bundles a certificate chain with a TCB verdict, and the
//! two have very different lifetimes. A VCEK or PCK certificate is a
//! statement about a piece of silicon: it does not change while the platform
//! does not. A TCB verdict is a statement about the *world's current opinion*
//! of that platform - it changes the day AMD or Intel publishes a TCB
//! recovery, with nothing about the machine having moved.
//!
//! The `pck_cache` table has carried two columns for exactly this since it
//! was written, `cert_chain_enc` and `tcb_info_enc`, both `NOT NULL`. So the
//! split is not invented here; it is filled in here. `cert_chain_enc` holds
//! the two certificates, `tcb_info_enc` holds the status and the SVN
//! components, each sealed separately.
//!
//! **What this does NOT do:** it does not give the two halves different
//! lifetimes. Both still share one `expires_at` and the one 7-day TTL, and a
//! read takes both or neither. Expiring the verdict sooner than the
//! certificate is a change to what the verifier will accept, and that belongs
//! to a change about TCB policy, not to one about where the cache lives. What
//! the split buys today is that such a change becomes an `expires_at` per
//! column rather than a re-encoding of every row.
//!
//! ## Security invariants
//!
//! - Cache entries are **always** encrypted, in both layers, before storage.
//! - Decrypted entries are held in memory only during verification.
//! - Cache key material never leaves the KMS.
//! - Expired entries are pruned on access (lazy expiry), in both layers.
//! - Each sealed half carries the `platform_id_hash` it belongs to, and a
//!   read that does not match the hash asked for is discarded rather than
//!   returned: an attacker who can rewrite rows cannot move one platform's
//!   certificate onto another's key. Since S-DBAD (2026-12-11) each half
//!   is also sealed bound to its column and to the row's cache key
//!   (`occam_shared::column_binding`, the envelope's AAD); a row sealed
//!   before opens unbound while `LEGACY_UNBOUND_ACCEPTED` holds, and is
//!   gone within its seven days, rewritten by the next fetch.

use std::collections::HashMap;
use std::sync::Arc;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use tokio::sync::RwLock;

use occam_shared::kms_client::KmsClient;
use occam_shared::column_binding::{self, Field};
use occam_shared::kms_envelope;
use occam_shared::types::{KeyRef, TcbStatus, TeeType};
use occam_shared::AttestationError;

// =============================================================================
// Constants
// =============================================================================

/// Cache entry TTL in seconds (7 days).
const CACHE_TTL_SECS: i64 = 604_800;

// =============================================================================
// Cache entry
// =============================================================================

/// A cached PCK certificate entry (plaintext, after decryption).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PckCacheEntry {
    /// PCK certificate bytes (DER-encoded X.509).
    pub pck_cert: Vec<u8>,
    /// Intermediate CA certificate (DER-encoded X.509).
    pub intermediate_cert: Vec<u8>,
    /// TCB status at the time of fetch.
    pub tcb_status: TcbStatus,
    /// TCB info SVN components.
    pub tcb_svn: Vec<u16>,
    /// Timestamp when this entry was cached.
    pub cached_at: DateTime<Utc>,
    /// Platform identity hash (used as cache key).
    pub platform_id_hash: [u8; 32],
    /// Which TEE this collateral was fetched for.
    ///
    /// Added when the cache gained its L2: the `pck_cache` table has always
    /// declared `tee_type TEXT NOT NULL`, and nothing could have filled it,
    /// because the entry did not know. Every write today is `SevSnp` - the
    /// one `put` call site in this crate is in `snp_verifier` - but the TDX
    /// verifier reads this cache, so a row that does not say which kind of
    /// collateral it holds would be a trap the day it starts writing.
    pub tee_type: TeeType,
}

impl PckCacheEntry {
    /// Check whether this cache entry has expired.
    #[must_use]
    pub fn is_expired(&self) -> bool {
        let age = Utc::now().signed_duration_since(self.cached_at);
        age.num_seconds() > CACHE_TTL_SECS
    }

    /// When this entry stops being usable. The single derivation of the TTL,
    /// so L1's age check and L2's `expires_at` column cannot disagree.
    #[must_use]
    pub fn expires_at(&self) -> DateTime<Utc> {
        self.cached_at + ChronoDuration::seconds(CACHE_TTL_SECS)
    }
}

/// The certificate half of an entry, as sealed into `cert_chain_enc`.
///
/// Carries `platform_id_hash` so the row can be bound to the key it was read
/// under; see the module docs.
#[derive(Debug, Serialize, Deserialize)]
struct CertHalf {
    /// PCK/VCEK certificate bytes (DER-encoded X.509).
    pck_cert: Vec<u8>,
    /// Intermediate CA certificate (DER-encoded X.509).
    intermediate_cert: Vec<u8>,
    /// The platform this chain belongs to.
    platform_id_hash: [u8; 32],
    /// Which TEE this collateral was fetched for.
    ///
    /// Sealed, although the row also carries a plaintext `tee_type` column.
    /// The column is there for an operator reading the table and for the
    /// `NOT NULL` the schema has always declared; this is the copy the
    /// verifier believes, because the column is writable by anyone who can
    /// write to the table and the sealed half is not. Two spellings of one
    /// value with different trust is worth the four bytes.
    tee_type: TeeType,
}

/// The TCB half of an entry, as sealed into `tcb_info_enc`.
#[derive(Debug, Serialize, Deserialize)]
struct TcbHalf {
    /// TCB status at the time of fetch.
    tcb_status: TcbStatus,
    /// TCB info SVN components.
    tcb_svn: Vec<u16>,
    /// The platform this verdict is about.
    platform_id_hash: [u8; 32],
}

/// An encrypted cache entry as stored in the L1 map.
#[derive(Clone)]
struct EncryptedEntry {
    /// Ciphertext of the whole entry (output of `kms_envelope::seal`).
    ///
    /// One blob, not the two halves L2 stores. An L1 hit is the hot path of
    /// every SEV-SNP attestation and costs one KMS `decrypt`; storing the
    /// halves separately here would double that for no benefit, since nothing
    /// in this process expires them independently.
    ciphertext: Vec<u8>,
    /// Timestamp for lazy expiry without decryption.
    cached_at: DateTime<Utc>,
    /// Whether this replica has already recorded a use of the row in L2.
    ///
    /// Set once per entry per replica, so the dashboard's ratio counts
    /// entries that have been served without adding a database write to every
    /// attestation. See `PckCache::note_used`.
    used_marked: bool,
}

// =============================================================================
// PckCache
// =============================================================================

/// PCK certificate cache with KMS-based encryption: in-process L1 over a
/// database L2.
///
/// Thread-safe via `RwLock`. Constructed with [`PckCache::new`] it is L1 only,
/// which is what the unit tests use; production builds it with
/// [`PckCache::with_database`] so the three replicas share one cache and keep
/// it across restarts.
pub struct PckCache<K: KmsClient> {
    /// KMS client for encrypt/decrypt operations.
    kms: Arc<K>,
    /// KMS key reference for cache encryption.
    key_ref: KeyRef,
    /// Region, stored on each L2 row and folded into its cache key.
    region: String,
    /// In-memory L1: platform_id_hash -> encrypted entry.
    cache: RwLock<HashMap<[u8; 32], EncryptedEntry>>,
    /// Shared L2. `None` leaves this an in-process cache and nothing else;
    /// every path that touches it is written so that its absence and its
    /// failure are the same case.
    db: Option<PgPool>,
}

impl<K: KmsClient> PckCache<K> {
    /// Create an L1-only PCK cache for the given region.
    ///
    /// Nothing is shared between replicas and nothing survives a restart. Kept
    /// for tests and for any caller that has no pool; production wants
    /// [`PckCache::with_database`].
    pub fn new(kms: Arc<K>, region: &str) -> Self {
        Self {
            kms,
            key_ref: KeyRef::pck_cache(region),
            region: region.to_owned(),
            cache: RwLock::new(HashMap::new()),
            db: None,
        }
    }

    /// Create a PCK cache with the `pck_cache` table as its shared L2.
    pub fn with_database(kms: Arc<K>, region: &str, db: PgPool) -> Self {
        Self {
            db: Some(db),
            ..Self::new(kms, region)
        }
    }

    /// The L2 row key for a platform hash.
    ///
    /// Region-qualified, although `region` is also a column of its own. Rows
    /// are sealed under `REGION_{region}_PCK_ENC`, so a row written by one
    /// region is undecryptable by another; folding the region into the UNIQUE
    /// key makes that collision impossible rather than leaving it as a
    /// decryption failure to be diagnosed.
    fn cache_key(&self, platform_id_hash: &[u8; 32]) -> String {
        format!(
            "{}:{}",
            self.region,
            occam_shared::crypto::base64url_encode(platform_id_hash)
        )
    }

    /// Look up a PCK cache entry by platform identity hash.
    ///
    /// Returns `Ok(Some(entry))` on cache hit, `Ok(None)` on cache miss,
    /// or `Err` if decryption of an L1 entry fails.
    ///
    /// L1 first, then L2. Expired entries are lazily pruned in whichever layer
    /// they were found in.
    ///
    /// **An L2 failure is a miss, never an error.** The caller's next move on
    /// a miss is to fetch from Intel PCS or AMD KDS, which is correct and
    /// already fails closed if the fetch fails; turning a database outage into
    /// a verification error would take the whole region down for something the
    /// cache exists only to make faster.
    ///
    /// # Errors
    ///
    /// Returns `AttestationError::KmsFailure` if an L1 entry is found and the
    /// KMS cannot open it, and `AttestationError::Internal` if it opens to
    /// something that is not an entry.
    pub async fn get(
        &self,
        platform_id_hash: &[u8; 32],
    ) -> Result<Option<PckCacheEntry>, AttestationError> {
        if let Some(entry) = self.l1_get(platform_id_hash).await? {
            return Ok(Some(entry));
        }

        let Some(entry) = self.l2_get(platform_id_hash).await else {
            return Ok(None);
        };

        // Promote into L1 so the next verification on this replica costs one
        // KMS call instead of two. A failure to promote is not a failure to
        // answer: the entry is already in hand.
        if let Err(e) = self.l1_put(&entry, true).await {
            tracing::warn!(
                error = %e,
                "VCEK read from the shared cache but not promoted into the in-process one"
            );
        }
        Ok(Some(entry))
    }

    /// L1 lookup. `Ok(None)` covers both "absent" and "expired".
    async fn l1_get(
        &self,
        platform_id_hash: &[u8; 32],
    ) -> Result<Option<PckCacheEntry>, AttestationError> {
        let cache = self.cache.read().await;
        let Some(encrypted) = cache.get(platform_id_hash).cloned() else {
            return Ok(None);
        };
        drop(cache);

        // Check lazy expiry before decryption.
        let age = Utc::now().signed_duration_since(encrypted.cached_at);
        if age.num_seconds() > CACHE_TTL_SECS {
            self.cache.write().await.remove(platform_id_hash);
            tracing::debug!("PCK cache entry expired and removed");
            return Ok(None);
        }

        let decrypted = kms_envelope::open(&*self.kms, &self.key_ref, &encrypted.ciphertext)
            .await
            .map_err(|e| AttestationError::KmsFailure {
                key_ref: self.key_ref.to_string(),
                source: Box::new(e),
            })?;

        let entry: PckCacheEntry = serde_json::from_slice(decrypted.as_bytes()).map_err(|e| {
            AttestationError::Internal(anyhow::anyhow!(
                "Failed to deserialize PCK cache entry: {e}"
            ))
        })?;

        // Double-check expiry after deserialization.
        if entry.is_expired() {
            self.cache.write().await.remove(platform_id_hash);
            return Ok(None);
        }

        if !encrypted.used_marked {
            self.note_used(platform_id_hash).await;
        }

        Ok(Some(entry))
    }

    /// L2 lookup. Every failure - no pool, no row, unreadable database, a row
    /// the KMS will not open, a row bound to another platform - is a miss.
    async fn l2_get(&self, platform_id_hash: &[u8; 32]) -> Option<PckCacheEntry> {
        let db = self.db.as_ref()?;
        let key = self.cache_key(platform_id_hash);

        // One bind: $1 is the cache key. The TTL is enforced in the predicate
        // rather than after the read, so an expired row is a miss even if the
        // sweep has not run.
        //
        // `tee_type` is deliberately not selected: the value the verifier uses
        // comes out of the sealed half, and reading the plaintext column here
        // would be trusting a field anyone with write access to the table can
        // set.
        let row: Option<(Vec<u8>, Vec<u8>, DateTime<Utc>)> = match sqlx::query_as(
            "SELECT cert_chain_enc, tcb_info_enc, cached_at \
             FROM pck_cache WHERE cache_key = $1 AND expires_at > NOW()",
        )
        .bind(&key)
        .fetch_optional(db)
        .await
        {
            Ok(row) => row,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "shared PCK cache unreadable; treating as a miss, so this verification \
                     will reach the manufacturer"
                );
                return None;
            }
        };

        let (cert_enc, tcb_enc, cached_at) = row?;

        // Each half bound to its column and to this row's cache key (S-DBAD).
        let cert: CertHalf = self.open_half(&cert_enc, column_binding::PCK_CACHE_CERT_CHAIN, &key).await?;
        let tcb: TcbHalf = self.open_half(&tcb_enc, column_binding::PCK_CACHE_TCB_INFO, &key).await?;

        // The binding check. Both halves say which platform they belong to,
        // and a row that says anything else is discarded rather than served -
        // since S-DBAD each half is also bound to its row's cache key, and a
        // row sealed before (accepted while `LEGACY_UNBOUND_ACCEPTED`, gone
        // within its seven days) is held by this check alone: it stops one
        // platform's certificate being moved onto another's key by anyone
        // able to write to the table.
        if &cert.platform_id_hash != platform_id_hash || &tcb.platform_id_hash != platform_id_hash {
            tracing::error!(
                "SECURITY: a shared PCK cache row decrypted to a different platform than its \
                 key; discarding it and refusing to use it"
            );
            self.l2_delete(&key).await;
            return None;
        }

        self.note_used(platform_id_hash).await;
        tracing::info!("VCEK shared-cache hit - no manufacturer call");

        Some(PckCacheEntry {
            pck_cert: cert.pck_cert,
            intermediate_cert: cert.intermediate_cert,
            tcb_status: tcb.tcb_status,
            tcb_svn: tcb.tcb_svn,
            cached_at,
            platform_id_hash: *platform_id_hash,
            tee_type: cert.tee_type,
        })
    }

    /// Open one sealed half, logging rather than erroring: a half that will
    /// not open is a miss, and the caller goes to the manufacturer.
    async fn open_half<T: for<'de> Deserialize<'de>>(
        &self,
        blob: &[u8],
        bound: column_binding::Column,
        cache_key: &str,
    ) -> Option<T> {
        let column = bound.column;
        match column_binding::open(&*self.kms, &self.key_ref, bound, &[Field::Text(cache_key)], blob).await {
            Ok(plain) => match serde_json::from_slice(plain.as_bytes()) {
                Ok(value) => Some(value),
                Err(e) => {
                    tracing::warn!(column, error = %e, "shared PCK cache row did not parse");
                    None
                }
            },
            Err(e) => {
                tracing::warn!(
                    column,
                    error = %e,
                    key_ref = %self.key_ref,
                    "shared PCK cache row could not be opened; treating as a miss"
                );
                None
            }
        }
    }

    /// Store a PCK cache entry, encrypting it via KMS.
    ///
    /// Writes L1 first and L2 second, and L2 failing is a warning and not an
    /// error: the entry is usable on this replica either way.
    ///
    /// # Errors
    ///
    /// Returns `AttestationError` if KMS encryption of the L1 blob fails.
    pub async fn put(&self, entry: &PckCacheEntry) -> Result<(), AttestationError> {
        self.l1_put(entry, false).await?;
        self.l2_put(entry).await;
        Ok(())
    }

    /// Seal an entry and place it in L1.
    ///
    /// `already_used` is `true` when the entry came from L2, which is itself a
    /// use and has already been recorded - without it, promoting a row into L1
    /// would make the next hit record a second use of the same row.
    async fn l1_put(
        &self,
        entry: &PckCacheEntry,
        already_used: bool,
    ) -> Result<(), AttestationError> {
        let serialized = serde_json::to_vec(entry).map_err(|e| {
            AttestationError::Internal(anyhow::anyhow!("Failed to serialize PCK cache entry: {e}"))
        })?;

        // Envelope, not a direct KMS encrypt: OKMS caps a plaintext at 4098
        // bytes and this entry is several times that, so every store used to
        // fail. See occam_shared::kms_envelope.
        let ciphertext = kms_envelope::seal(&*self.kms, &self.key_ref, &serialized)
            .await
            .map_err(|e| AttestationError::KmsFailure {
                key_ref: self.key_ref.to_string(),
                source: Box::new(e),
            })?;

        let encrypted = EncryptedEntry {
            ciphertext,
            cached_at: entry.cached_at,
            used_marked: already_used,
        };

        let mut cache = self.cache.write().await;
        cache.insert(entry.platform_id_hash, encrypted);
        drop(cache);

        tracing::debug!(key = %self.key_ref, "PCK cache entry stored (encrypted)");
        Ok(())
    }

    /// Seal both halves and upsert the shared row. Never fails the caller.
    async fn l2_put(&self, entry: &PckCacheEntry) {
        let Some(db) = self.db.as_ref() else {
            return;
        };

        let cert = CertHalf {
            pck_cert: entry.pck_cert.clone(),
            intermediate_cert: entry.intermediate_cert.clone(),
            platform_id_hash: entry.platform_id_hash,
            tee_type: entry.tee_type,
        };
        let tcb = TcbHalf {
            tcb_status: entry.tcb_status,
            tcb_svn: entry.tcb_svn.clone(),
            platform_id_hash: entry.platform_id_hash,
        };

        let key = self.cache_key(&entry.platform_id_hash);
        let (Some(cert_enc), Some(tcb_enc)) = (
            self.seal_half(&cert, column_binding::PCK_CACHE_CERT_CHAIN, &key).await,
            self.seal_half(&tcb, column_binding::PCK_CACHE_TCB_INFO, &key).await,
        ) else {
            // Half a row is worse than none: `tcb_info_enc` is NOT NULL, and a
            // row carrying a certificate with a verdict that failed to seal
            // would be a row the reader cannot use and the sweep will not
            // remove for seven days.
            tracing::warn!(
                "could not seal the shared PCK cache row; it is not written, so every replica \
                 will keep calling the manufacturer for this platform"
            );
            return;
        };

        // Seven binds, in this order: $1 tee_type, $2 cache_key, $3 region,
        // $4 cert_chain_enc, $5 tcb_info_enc, $6 cached_at, $7 expires_at.
        // `last_used_at` is deliberately reset to NULL on a refresh: a row
        // that has just been re-fetched has not been served yet, and leaving
        // the old timestamp would make the dashboard's ratio count a use of a
        // row that no longer exists.
        let result = sqlx::query(
            "INSERT INTO pck_cache \
                 (tee_type, cache_key, region, cert_chain_enc, tcb_info_enc, cached_at, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (cache_key) DO UPDATE SET \
                 tee_type       = EXCLUDED.tee_type, \
                 region         = EXCLUDED.region, \
                 cert_chain_enc = EXCLUDED.cert_chain_enc, \
                 tcb_info_enc   = EXCLUDED.tcb_info_enc, \
                 cached_at      = EXCLUDED.cached_at, \
                 expires_at     = EXCLUDED.expires_at, \
                 last_used_at   = NULL",
        )
        .bind(entry.tee_type.to_string())
        .bind(&key)
        .bind(&self.region)
        .bind(cert_enc)
        .bind(tcb_enc)
        .bind(entry.cached_at)
        .bind(entry.expires_at())
        .execute(db)
        .await;

        match result {
            Ok(_) => tracing::debug!("PCK cache entry stored in the shared cache"),
            Err(e) => tracing::warn!(
                error = %e,
                "could not write the shared PCK cache row; the other replicas will keep \
                 calling the manufacturer for this platform"
            ),
        }
    }

    /// Seal one half for storage. `None` on failure, already logged.
    ///
    /// `Sync` because `half` is held by the future across the KMS call, and a
    /// future the caller spawns must be `Send`; both halves are plain data.
    async fn seal_half<T: Serialize + Sync>(
        &self,
        half: &T,
        bound: column_binding::Column,
        cache_key: &str,
    ) -> Option<Vec<u8>> {
        let column = bound.column;
        let bytes = match serde_json::to_vec(half) {
            Ok(bytes) => bytes,
            Err(e) => {
                tracing::warn!(column, error = %e, "could not serialise a PCK cache half");
                return None;
            }
        };
        match column_binding::seal(&*self.kms, &self.key_ref, bound, &[Field::Text(cache_key)], &bytes).await {
            Ok(blob) => Some(blob),
            Err(e) => {
                tracing::warn!(
                    column,
                    error = %e,
                    key_ref = %self.key_ref,
                    "could not seal a PCK cache half"
                );
                None
            }
        }
    }

    /// Record that a row has been served, for the dashboard.
    ///
    /// `GET /api/v1/dashboard/stats` computes its PCK cache-hit ratio as
    /// `COUNT(*) FILTER (WHERE last_used_at IS NOT NULL) / COUNT(*)` over this
    /// table, so what it reports is **the share of cached entries that have
    /// been served at least once** - whether the cache is paying for what it
    /// stores. It is deliberately not a per-request hit rate: that would mean
    /// a database write on every attestation, on the hot path, to move a
    /// number on a page.
    ///
    /// Called at most once per entry per replica, and once on every L2 hit.
    /// The flag is set optimistically before the write, so a failed write
    /// under-reports one row rather than retrying on every subsequent hit.
    async fn note_used(&self, platform_id_hash: &[u8; 32]) {
        {
            let mut cache = self.cache.write().await;
            if let Some(entry) = cache.get_mut(platform_id_hash) {
                entry.used_marked = true;
            }
        }

        let Some(db) = self.db.as_ref() else {
            return;
        };

        // One bind: $1 is the cache key.
        if let Err(e) =
            sqlx::query("UPDATE pck_cache SET last_used_at = NOW() WHERE cache_key = $1")
                .bind(self.cache_key(platform_id_hash))
                .execute(db)
                .await
        {
            tracing::debug!(
                error = %e,
                "could not record a use of a shared PCK cache row; the dashboard ratio will \
                 under-report by one entry"
            );
        }
    }

    /// Remove one shared row. Used when a row cannot be trusted.
    async fn l2_delete(&self, key: &str) {
        let Some(db) = self.db.as_ref() else {
            return;
        };
        // One bind: $1 is the cache key.
        if let Err(e) = sqlx::query("DELETE FROM pck_cache WHERE cache_key = $1")
            .bind(key)
            .execute(db)
            .await
        {
            tracing::warn!(error = %e, "could not remove an unusable shared PCK cache row");
        }
    }

    /// Remove all expired entries from both layers.
    ///
    /// Called periodically or as part of maintenance. Does not require
    /// decryption - uses the stored `cached_at` timestamp in L1 and the
    /// `expires_at` column in L2.
    ///
    /// The returned count is L1's, unchanged from before there was an L2: it
    /// is per-replica and the callers that report it treat it that way. The
    /// number of shared rows swept is logged instead, because it is a fleet
    /// number and adding it to a per-replica one would produce a total that
    /// means nothing.
    pub async fn prune_expired(&self) -> usize {
        let mut cache = self.cache.write().await;
        let before = cache.len();

        cache.retain(|_, entry| {
            let age = Utc::now().signed_duration_since(entry.cached_at);
            age.num_seconds() <= CACHE_TTL_SECS
        });

        let pruned = before - cache.len();
        drop(cache);
        if pruned > 0 {
            tracing::info!(pruned_count = pruned, "PCK cache entries pruned");
        }

        if let Some(db) = self.db.as_ref() {
            // One bind: $1 is the region. Scoped to it, so one region's sweep
            // does not delete another's rows if they ever share a database.
            match sqlx::query("DELETE FROM pck_cache WHERE expires_at <= NOW() AND region = $1")
                .bind(&self.region)
                .execute(db)
                .await
            {
                Ok(done) if done.rows_affected() > 0 => {
                    tracing::info!(
                        shared_pruned = done.rows_affected(),
                        "shared PCK cache rows pruned"
                    );
                }
                Ok(_) => {}
                Err(e) => tracing::warn!(error = %e, "could not prune the shared PCK cache"),
            }
        }

        pruned
    }

    /// Return the current number of entries in L1.
    pub async fn len(&self) -> usize {
        self.cache.read().await.len()
    }

    /// Return whether L1 is empty.
    pub async fn is_empty(&self) -> bool {
        self.cache.read().await.is_empty()
    }
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use occam_shared::kms_client::MockKmsClient;

    /// The environment variable naming the test database, matching
    /// `enrollment-svc`'s convention.
    const TEST_URL_VAR: &str = "OCCAM_TEST_DATABASE_URL";

    fn make_test_entry(platform_id_hash: [u8; 32]) -> PckCacheEntry {
        PckCacheEntry {
            pck_cert: vec![0x30; 256],
            intermediate_cert: vec![0x30; 512],
            tcb_status: TcbStatus::UpToDate,
            tcb_svn: vec![2, 2, 2, 2, 2, 2, 2, 2],
            cached_at: Utc::now(),
            platform_id_hash,
            tee_type: TeeType::SevSnp,
        }
    }

    #[tokio::test]
    async fn test_cache_put_and_get() {
        let kms = Arc::new(MockKmsClient::new());
        let cache = PckCache::new(kms, "test");

        let platform_hash = [0x11; 32];
        let entry = make_test_entry(platform_hash);

        cache.put(&entry).await.unwrap();

        let result = cache.get(&platform_hash).await.unwrap();
        assert!(result.is_some());

        let cached = result.unwrap();
        assert_eq!(cached.tcb_status, TcbStatus::UpToDate);
        assert_eq!(cached.platform_id_hash, platform_hash);
        assert_eq!(cached.tee_type, TeeType::SevSnp);
    }

    #[tokio::test]
    async fn test_cache_miss() {
        let kms = Arc::new(MockKmsClient::new());
        let cache = PckCache::new(kms, "test");

        let result = cache.get(&[0xFF; 32]).await.unwrap();
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn test_expired_entry_pruned_on_get() {
        let kms = Arc::new(MockKmsClient::new());
        let cache = PckCache::new(kms, "test");

        let platform_hash = [0x22; 32];
        let mut entry = make_test_entry(platform_hash);
        // Set cached_at to 8 days ago (beyond 7-day TTL)
        entry.cached_at = Utc::now() - chrono::Duration::days(8);

        cache.put(&entry).await.unwrap();

        // Should return None because entry is expired
        let result = cache.get(&platform_hash).await.unwrap();
        assert!(result.is_none());

        // Cache should be empty after pruning
        assert!(cache.is_empty().await);
    }

    #[tokio::test]
    async fn test_prune_expired() {
        let kms = Arc::new(MockKmsClient::new());
        let cache = PckCache::new(kms, "test");

        // Insert a fresh entry
        let fresh = make_test_entry([0x01; 32]);
        cache.put(&fresh).await.unwrap();

        // Insert an expired entry
        let mut expired = make_test_entry([0x02; 32]);
        expired.cached_at = Utc::now() - chrono::Duration::days(8);
        cache.put(&expired).await.unwrap();

        assert_eq!(cache.len().await, 2);

        let pruned = cache.prune_expired().await;
        assert_eq!(pruned, 1);
        assert_eq!(cache.len().await, 1);
    }

    #[test]
    fn test_entry_expiry_check() {
        let mut entry = make_test_entry([0x00; 32]);
        assert!(!entry.is_expired());

        entry.cached_at = Utc::now() - chrono::Duration::days(8);
        assert!(entry.is_expired());
    }

    /// `expires_at` is what the L2 column is filled from and `is_expired` is
    /// what L1 checks. They derive from one constant and this pins where they
    /// agree - and where they do not.
    ///
    /// They are not identical, and claiming they were would be the kind of
    /// comment this repository keeps finding to be false. L1 asks
    /// `age > TTL`, L2 asks `expires_at > NOW()`, i.e. `age < TTL`, so at an
    /// age of exactly `TTL` seconds L1 still serves the entry and L2 counts it
    /// a miss. That is one second in seven days, and it falls the harmless
    /// way: the shared layer goes to the manufacturer a second early, and
    /// never serves something the in-process layer considers dead. Re-derived
    /// in Python over the boundary range; the only disagreement is that one
    /// value.
    #[test]
    fn the_two_layers_expire_within_a_second_of_each_other() {
        let entry = make_test_entry([0x00; 32]);
        assert_eq!(
            entry.expires_at() - entry.cached_at,
            chrono::Duration::seconds(CACHE_TTL_SECS)
        );
        assert_eq!(chrono::Duration::days(7).num_seconds(), CACHE_TTL_SECS);

        let mut just_inside = make_test_entry([0x00; 32]);
        just_inside.cached_at = Utc::now() - chrono::Duration::seconds(CACHE_TTL_SECS - 1);
        assert!(!just_inside.is_expired());
        assert!(just_inside.expires_at() > Utc::now());

        let mut just_outside = make_test_entry([0x00; 32]);
        just_outside.cached_at = Utc::now() - chrono::Duration::seconds(CACHE_TTL_SECS + 1);
        assert!(just_outside.is_expired());
        assert!(just_outside.expires_at() < Utc::now());

        // The one second they disagree about, asserted rather than glossed
        // over: L1 would still serve this, L2's predicate would not.
        let mut on_the_boundary = make_test_entry([0x00; 32]);
        on_the_boundary.cached_at = Utc::now() - chrono::Duration::seconds(CACHE_TTL_SECS);
        assert!(
            !on_the_boundary.is_expired(),
            "L1 asks age > TTL, so exactly TTL is still fresh to it"
        );
        assert!(
            on_the_boundary.expires_at() <= Utc::now(),
            "L2 asks expires_at > NOW(), so exactly TTL is already a miss to it"
        );
    }

    #[test]
    fn test_cache_key_ref_format() {
        // The convention is the one documented in the README's KMS key table:
        // REGION_{r}_PCK_ENC. This test still asserted an older
        // `pck_cache_enc_{r}` shape, and nothing noticed because the crate
        // did not compile.
        let key_ref = KeyRef::pck_cache("eu-west-1");
        assert_eq!(key_ref.as_str(), "REGION_eu-west-1_PCK_ENC");
    }

    /// Two regions must not collide on one row, because a row sealed under one
    /// region's key is undecryptable by the other.
    #[test]
    fn the_shared_key_carries_the_region() {
        let kms = Arc::new(MockKmsClient::new());
        let gra = PckCache::new(Arc::clone(&kms), "GRA");
        let sbg = PckCache::new(kms, "SBG");
        let hash = [0x42; 32];
        assert_ne!(gra.cache_key(&hash), sbg.cache_key(&hash));
        assert!(gra.cache_key(&hash).starts_with("GRA:"));
        // Stable: the key is derived, not generated, so two calls agree.
        assert_eq!(gra.cache_key(&hash), gra.cache_key(&hash));
    }

    /// The halves carry the platform they belong to. Without this the binding
    /// check in `l2_get` would be comparing a field nothing fills.
    #[tokio::test]
    async fn both_halves_carry_the_platform_they_belong_to() {
        let kms = Arc::new(MockKmsClient::new());
        let cache = PckCache::new(kms, "test");
        let entry = make_test_entry([0x77; 32]);

        let cert = CertHalf {
            pck_cert: entry.pck_cert.clone(),
            intermediate_cert: entry.intermediate_cert.clone(),
            platform_id_hash: entry.platform_id_hash,
            tee_type: entry.tee_type,
        };
        let key = cache.cache_key(&entry.platform_id_hash);
        let sealed = cache
            .seal_half(&cert, column_binding::PCK_CACHE_CERT_CHAIN, &key)
            .await
            .expect("seal");
        let opened: CertHalf = cache
            .open_half(&sealed, column_binding::PCK_CACHE_CERT_CHAIN, &key)
            .await
            .expect("open");
        // S-DBAD: bound to its row and its column.
        let other = cache.cache_key(&[0x78; 32]);
        assert!(cache
            .open_half::<CertHalf>(&sealed, column_binding::PCK_CACHE_CERT_CHAIN, &other)
            .await
            .is_none(), "a half moved to another platform's row opened");
        assert!(cache
            .open_half::<CertHalf>(&sealed, column_binding::PCK_CACHE_TCB_INFO, &key)
            .await
            .is_none(), "a half moved to the other column opened");
        assert_eq!(opened.platform_id_hash, entry.platform_id_hash);
        assert_eq!(opened.pck_cert, entry.pck_cert);
        assert_eq!(
            opened.tee_type, entry.tee_type,
            "the TEE type the verifier believes comes from here, not from the column"
        );
    }

    /// Without an L2 every path must behave exactly as it did before there was
    /// one. This is the test that would catch an L2 helper that panics or
    /// errors when `db` is `None`.
    #[tokio::test]
    async fn an_l1_only_cache_never_touches_the_database() {
        let kms = Arc::new(MockKmsClient::new());
        let cache = PckCache::new(kms, "test");
        let entry = make_test_entry([0x55; 32]);

        cache.put(&entry).await.expect("put");
        assert!(cache.get(&[0x55; 32]).await.expect("get").is_some());
        cache.l2_delete("test:whatever").await;
        cache.note_used(&[0x55; 32]).await;
        assert_eq!(cache.prune_expired().await, 0);
    }

    // ── database round trip ───────────────────────────────────────────────
    //
    // Run against a live PostgreSQL carrying this schema:
    //
    //   OCCAM_TEST_DATABASE_URL=postgres://postgres:PASSWORD@localhost:5432/occam \
    //     cargo test -p occam-verifier-svc --bins -- --ignored pg_integration
    //
    // These use MockKmsClient, so what they prove is the SQL, the bind order
    // and the layering - not that OKMS accepts the payload, which
    // kms_envelope's own bounded-KMS test covers.

    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn pg_integration_l2_survives_an_empty_l1() {
        let url = std::env::var(TEST_URL_VAR).expect("OCCAM_TEST_DATABASE_URL");
        let db = PgPool::connect(&url).await.expect("connect");
        let kms = Arc::new(MockKmsClient::new());

        let hash = [0xA1; 32];
        let writer = PckCache::with_database(Arc::clone(&kms), "pgtest", db.clone());
        writer.l2_delete(&writer.cache_key(&hash)).await;
        writer.put(&make_test_entry(hash)).await.expect("put");

        // A second replica: same region, same database, its own empty L1.
        let reader = PckCache::with_database(kms, "pgtest", db.clone());
        assert!(
            reader.is_empty().await,
            "L1 starts empty, as after a restart"
        );

        let found = reader.get(&hash).await.expect("get").expect("shared hit");
        assert_eq!(found.platform_id_hash, hash);
        assert_eq!(found.tcb_status, TcbStatus::UpToDate);
        assert_eq!(found.tcb_svn, vec![2, 2, 2, 2, 2, 2, 2, 2]);
        assert_eq!(found.tee_type, TeeType::SevSnp);

        // Promoted into L1, so the second read costs one KMS call, not two.
        assert!(!reader.is_empty().await);

        // And the dashboard's SELECT can now see it as used.
        let used: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM pck_cache WHERE cache_key = $1 AND last_used_at IS NOT NULL",
        )
        .bind(writer.cache_key(&hash))
        .fetch_one(&db)
        .await
        .expect("count");
        assert_eq!(used.0, 1, "an L2 hit must mark the row as used");

        writer.l2_delete(&writer.cache_key(&hash)).await;
    }

    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn pg_integration_an_expired_row_is_a_miss_and_is_swept() {
        let url = std::env::var(TEST_URL_VAR).expect("OCCAM_TEST_DATABASE_URL");
        let db = PgPool::connect(&url).await.expect("connect");
        let kms = Arc::new(MockKmsClient::new());
        let cache = PckCache::with_database(kms, "pgtest-expiry", db.clone());

        let hash = [0xB2; 32];
        let mut entry = make_test_entry(hash);
        entry.cached_at = Utc::now() - chrono::Duration::days(8);
        cache.put(&entry).await.expect("put");

        // L1 drops it on age; L2's predicate drops it on expires_at. Neither
        // may serve it.
        assert!(cache.get(&hash).await.expect("get").is_none());

        cache.prune_expired().await;
        let left: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM pck_cache WHERE cache_key = $1")
            .bind(cache.cache_key(&hash))
            .fetch_one(&db)
            .await
            .expect("count");
        assert_eq!(left.0, 0, "the sweep must remove the expired shared row");
    }

    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn pg_integration_a_refetch_resets_the_used_marker() {
        let url = std::env::var(TEST_URL_VAR).expect("OCCAM_TEST_DATABASE_URL");
        let db = PgPool::connect(&url).await.expect("connect");
        let kms = Arc::new(MockKmsClient::new());
        let cache = PckCache::with_database(kms, "pgtest-refetch", db.clone());

        let hash = [0xC3; 32];
        cache.put(&make_test_entry(hash)).await.expect("put");
        cache.note_used(&hash).await;

        // The upsert arm: same key, new content, and last_used_at back to NULL
        // so the ratio counts uses of the row that is actually there.
        cache.put(&make_test_entry(hash)).await.expect("re-put");
        let used: Option<DateTime<Utc>> =
            sqlx::query_scalar("SELECT last_used_at FROM pck_cache WHERE cache_key = $1")
                .bind(cache.cache_key(&hash))
                .fetch_one(&db)
                .await
                .expect("select");
        assert!(used.is_none(), "a refreshed row has not been served yet");

        cache.l2_delete(&cache.cache_key(&hash)).await;
    }
}
