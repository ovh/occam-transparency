//! Per-tenant audit data keys: stored wrapped, unwrapped once, cached briefly.
//!
//! # The row
//!
//! `audit_data_keys (tenant_id, key_epoch, wrapped_dek, created_at)`, primary
//! key `(tenant_id, key_epoch)`. `wrapped_dek` is the 32-byte key sealed by
//! `occam_shared::tenant_crypto::seal` - OKMS `encrypt` under the tenant's
//! `T_<region>_<tid8>_ENC` - and opened by `tenant_crypto::open`, the only
//! code that seals and opens under that key. The key-deletion guard in api-gw
//! already refuses to delete a tenant's `_ENC` key, so no new reference to it
//! has to be recorded.
//!
//! `occam` holds `SELECT, INSERT` on the table and nothing else. Creation is
//! [`CLAIM_DATA_KEY`], an `INSERT … ON CONFLICT DO NOTHING` followed by a
//! re-read: two replicas reaching a new tenant at once both insert, one row
//! wins, and the loser adopts the winner's key instead of sealing under its
//! own. `DO UPDATE` would need a privilege `occam` does not have - and would
//! replace a key entries are already sealed under.
//!
//! # The cache, and its accepted cost
//!
//! An unwrapped key is kept in audit-svc's memory for at most
//! [`DEK_CACHE_TTL`], for at most [`DEK_CACHE_MAX`] tenant-epochs, and zeroised
//! when the last reference to it drops. While it is cached, whoever can read
//! audit-svc's memory can read that tenant's audit details without OKMS -
//! the same trade the audit chain key already makes, for the life of the
//! process. Accepted by the user on 2026-09-29, against one OKMS round trip
//! per entry read, which OKMS refused at 12,238 entries.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use uuid::Uuid;

use occam_shared::errors::AuditError;
use occam_shared::kms_client::KmsClient;

use crate::details_envelope::AuditDataKey;

/// How long an unwrapped data key stays in memory.
pub const DEK_CACHE_TTL: Duration = Duration::from_secs(15 * 60);

/// How many unwrapped data keys (tenant, epoch) are held at once.
pub const DEK_CACHE_MAX: usize = 1024;

/// A tenant's wrapped key of one epoch.
pub const SELECT_DATA_KEY: &str =
    "SELECT wrapped_dek FROM audit_data_keys WHERE tenant_id = $1 AND key_epoch = $2";

/// Claims the row for a new key. `DO NOTHING`, never `DO UPDATE`: see the
/// module documentation.
pub const CLAIM_DATA_KEY: &str = "INSERT INTO audit_data_keys \
     (tenant_id, key_epoch, wrapped_dek) VALUES ($1, $2, $3) \
     ON CONFLICT (tenant_id, key_epoch) DO NOTHING";

/// Unwrapped data keys, bounded in number and in age.
pub struct DekCache {
    entries: HashMap<(Uuid, u32), (Arc<AuditDataKey>, Instant)>,
    ttl: Duration,
    max: usize,
}

impl DekCache {
    /// An empty cache.
    #[must_use]
    pub fn new(ttl: Duration, max: usize) -> Self {
        Self {
            entries: HashMap::new(),
            ttl,
            max: max.max(1),
        }
    }

    /// The key of `tenant_id` at `key_epoch`, if loaded less than the TTL
    /// before `now`.
    #[must_use]
    pub fn get(&self, tenant_id: Uuid, key_epoch: u32, now: Instant) -> Option<Arc<AuditDataKey>> {
        self.entries
            .get(&(tenant_id, key_epoch))
            .filter(|(_, loaded)| now.saturating_duration_since(*loaded) < self.ttl)
            .map(|(key, _)| Arc::clone(key))
    }

    /// Holds `key`, loaded at `now`. Expired entries go first; when the cache
    /// is still full, the oldest.
    pub fn insert(&mut self, tenant_id: Uuid, key_epoch: u32, key: Arc<AuditDataKey>, now: Instant) {
        let ttl = self.ttl;
        self.entries
            .retain(|_, (_, loaded)| now.saturating_duration_since(*loaded) < ttl);
        while self.entries.len() >= self.max && !self.entries.contains_key(&(tenant_id, key_epoch)) {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, (_, loaded))| *loaded)
                .map(|(k, _)| *k);
            let Some(k) = oldest else { break };
            self.entries.remove(&k);
        }
        self.entries.insert((tenant_id, key_epoch), (key, now));
    }

    /// How many keys are held, expired ones included until the next insert.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no key is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// An epoch as the `INTEGER` column stores it.
fn epoch_column(key_epoch: u32) -> i32 {
    i32::try_from(key_epoch).unwrap_or(i32::MAX)
}

fn db_error(tenant_id: Uuid, what: &'static str, e: sqlx::Error) -> AuditError {
    tracing::error!(tenant_id = %tenant_id, error = %e, "{what}");
    AuditError::EncryptionFailed(Box::new(e))
}

/// The stored `wrapped_dek` of one tenant-epoch.
async fn fetch_wrapped(
    conn: &mut sqlx::PgConnection,
    tenant_id: Uuid,
    key_epoch: u32,
) -> Result<Option<Vec<u8>>, AuditError> {
    sqlx::query_scalar(SELECT_DATA_KEY)
        .bind(tenant_id)
        .bind(epoch_column(key_epoch))
        .fetch_optional(conn)
        .await
        .map_err(|e| db_error(tenant_id, "audit data key read failed", e))
}

/// The row key a data key's wrapping is bound to (S-DBAD): the tenant and
/// the epoch as the row stores it.
fn row_key(tenant_id: Uuid, key_epoch: u32) -> [occam_shared::column_binding::Field<'static>; 2] {
    use occam_shared::column_binding::Field;
    [Field::Uuid(tenant_id), Field::Int(i64::from(epoch_column(key_epoch)))]
}

/// Unwraps a stored key through OKMS, under the tenant's `_ENC` key, bound
/// to its row (S-DBAD; an unbound wrapping is refused).
async fn open_wrapped(
    kms: &dyn KmsClient,
    tenant_id: Uuid,
    key_epoch: u32,
    region: &str,
    wrapped: &[u8],
) -> Result<AuditDataKey, AuditError> {
    let opened = occam_shared::column_binding::open_for_tenant(
        kms,
        tenant_id,
        region,
        occam_shared::column_binding::AUDIT_DATA_KEYS_WRAPPED_DEK,
        &row_key(tenant_id, key_epoch),
        wrapped,
    )
    .await
        .map_err(|e| {
            tracing::error!(
                tenant_id = %tenant_id,
                region = %region,
                error = %e,
                "could not unwrap the audit data key: no format-2 entry of this tenant can be written or read"
            );
            AuditError::EncryptionFailed(Box::new(e))
        })?;
    AuditDataKey::from_slice(opened.as_bytes()).map_err(|e| AuditError::EncryptionFailed(Box::new(e)))
}

/// A new key for `tenant_id` at `key_epoch`, sealed under the tenant's
/// `_ENC` key of `region`, claimed with `DO NOTHING` and re-read.
///
/// Called only after [`load_or_create`] found no row. When another replica
/// claimed the row in between, its key is unwrapped and returned instead of
/// the fresh one: the fresh one was never stored and nothing is sealed under
/// it. OKMS ciphertexts differ on every call, so the stored blob equals ours
/// exactly when our insert won.
///
/// # Errors
///
/// [`AuditError::EncryptionFailed`] if there is no entropy, OKMS will not wrap
/// or unwrap, or the database refuses.
pub async fn create(
    conn: &mut sqlx::PgConnection,
    kms: &dyn KmsClient,
    tenant_id: Uuid,
    key_epoch: u32,
    region: &str,
) -> Result<AuditDataKey, AuditError> {
    let fresh = AuditDataKey::generate().map_err(|e| AuditError::EncryptionFailed(Box::new(e)))?;
    let wrapped = occam_shared::column_binding::seal_for_tenant(
        kms,
        tenant_id,
        region,
        occam_shared::column_binding::AUDIT_DATA_KEYS_WRAPPED_DEK,
        &row_key(tenant_id, key_epoch),
        fresh.expose_for_wrapping(),
    )
    .await
        .map_err(|e| {
            tracing::error!(tenant_id = %tenant_id, region = %region, error = %e, "OKMS would not wrap a new audit data key");
            AuditError::EncryptionFailed(Box::new(e))
        })?;
    sqlx::query(CLAIM_DATA_KEY)
        .bind(tenant_id)
        .bind(epoch_column(key_epoch))
        .bind(wrapped.as_slice())
        .execute(&mut *conn)
        .await
        .map_err(|e| db_error(tenant_id, "audit data key insert failed", e))?;
    let Some(stored) = fetch_wrapped(conn, tenant_id, key_epoch).await? else {
        tracing::error!(tenant_id = %tenant_id, "audit data key missing right after its insert");
        return Err(AuditError::EncryptionFailed(Box::new(std::io::Error::other(
            "audit data key missing right after its insert",
        ))));
    };
    if stored == wrapped {
        tracing::info!(tenant_id = %tenant_id, key_epoch, region = %region, "audit data key created");
        return Ok(fresh);
    }
    tracing::info!(tenant_id = %tenant_id, key_epoch, "audit data key created by another replica first; adopting it");
    open_wrapped(kms, tenant_id, key_epoch, region, &stored).await
}

/// The tenant's data key at `key_epoch`: the stored one unwrapped, or - with
/// `may_create` - a new one when none is stored. `region` is the tenant's
/// `home_region`, which names its `_ENC` key.
///
/// Reading never creates: a format-2 row whose key is missing is a fault to
/// report, and a fresh key could not open it anyway.
///
/// # Errors
///
/// [`AuditError::EncryptionFailed`] if the database or OKMS refuses, or if no
/// key is stored and `may_create` is false.
pub async fn load_or_create(
    conn: &mut sqlx::PgConnection,
    kms: &dyn KmsClient,
    tenant_id: Uuid,
    key_epoch: u32,
    region: &str,
    may_create: bool,
) -> Result<AuditDataKey, AuditError> {
    if let Some(wrapped) = fetch_wrapped(&mut *conn, tenant_id, key_epoch).await? {
        return open_wrapped(kms, tenant_id, key_epoch, region, &wrapped).await;
    }
    if !may_create {
        tracing::error!(tenant_id = %tenant_id, key_epoch, "an entry is sealed under an audit data key that is not stored");
        return Err(AuditError::EncryptionFailed(Box::new(std::io::Error::other(
            "no audit data key stored for this tenant and epoch",
        ))));
    }
    create(conn, kms, tenant_id, key_epoch, region).await
}

#[cfg(test)]
mod cache_tests {
    use super::*;

    fn key() -> Arc<AuditDataKey> {
        Arc::new(AuditDataKey::generate().unwrap())
    }

    /// A key is served for fifteen minutes after it was unwrapped, and not
    /// after: the next read unwraps it again through OKMS.
    #[test]
    fn a_cached_key_expires_after_its_lifetime() {
        let t0 = Instant::now();
        let tenant = Uuid::from_u128(1);
        let mut cache = DekCache::new(DEK_CACHE_TTL, DEK_CACHE_MAX);
        cache.insert(tenant, 1, key(), t0);

        assert!(cache.get(tenant, 1, t0 + Duration::from_secs(14 * 60)).is_some());
        assert!(cache.get(tenant, 1, t0 + DEK_CACHE_TTL).is_none(), "served past its lifetime");
        assert!(cache.get(tenant, 2, t0).is_none(), "another epoch is another key");
        assert!(cache.get(Uuid::from_u128(2), 1, t0).is_none(), "another tenant's key");
    }

    /// Bounded in number: the oldest goes when the cache is full, and an
    /// expired key goes before any live one.
    #[test]
    fn the_cache_is_bounded_and_evicts_the_oldest() {
        let t0 = Instant::now();
        let mut cache = DekCache::new(DEK_CACHE_TTL, 2);
        cache.insert(Uuid::from_u128(1), 1, key(), t0);
        cache.insert(Uuid::from_u128(2), 1, key(), t0 + Duration::from_secs(1));
        cache.insert(Uuid::from_u128(3), 1, key(), t0 + Duration::from_secs(2));
        assert_eq!(cache.len(), 2);
        let now = t0 + Duration::from_secs(3);
        assert!(cache.get(Uuid::from_u128(1), 1, now).is_none(), "the oldest was kept");
        assert!(cache.get(Uuid::from_u128(3), 1, now).is_some());

        let later = t0 + DEK_CACHE_TTL + Duration::from_secs(10);
        cache.insert(Uuid::from_u128(4), 1, key(), later);
        assert_eq!(cache.len(), 1, "expired keys are dropped, not kept until evicted");
    }

    /// The last reference dropped is the key zeroised: the cache holds `Arc`s
    /// and nothing else holds the bytes.
    #[test]
    fn an_evicted_key_is_released() {
        let t0 = Instant::now();
        let held = key();
        let weak = Arc::downgrade(&held);
        let mut cache = DekCache::new(DEK_CACHE_TTL, 1);
        cache.insert(Uuid::from_u128(1), 1, held, t0);
        cache.insert(Uuid::from_u128(2), 1, key(), t0);
        assert!(weak.upgrade().is_none(), "an evicted key is still alive somewhere");
    }
}

/// A format-2 row's data key that OKMS cannot unwrap hands the refusal on as
/// `destroyed_keys` reads it (2026-10-14): a key not found asks for a
/// verdict, an unavailable OKMS does not.
#[cfg(test)]
mod destroyed_key_tests {
    use super::open_wrapped;
    use crate::destroyed_keys::asks_for_a_verdict;
    use crate::destroyed_keys::refusing_kms::{Refusal, RefusingKms};
    use uuid::Uuid;

    /// A bound envelope whose wrapped key OKMS is asked for: the refusal
    /// is OKMS's (an unbound blob is refused before OKMS is asked, since
    /// S-DBAD's closure).
    fn bound_blob() -> Vec<u8> {
        let wrapped = b"eyJ.a.b.c.d";
        let mut blob = occam_shared::kms_envelope::MAGIC_BOUND.to_vec();
        blob.extend_from_slice(&u32::try_from(wrapped.len()).expect("short").to_be_bytes());
        blob.extend_from_slice(wrapped);
        blob.extend_from_slice(&[0u8; 12]);
        blob.extend_from_slice(&[0u8; 32]);
        blob
    }

    #[tokio::test]
    async fn an_unwrap_refused_for_a_missing_key_asks_and_an_unavailable_okms_does_not() {
        let tenant = Uuid::from_u128(0x1aad_dd80_0000_4000_8000_0000_0000_0001);
        let blob = bound_blob();
        let gone = open_wrapped(&RefusingKms(Refusal::NotFound), tenant, 1, "eu-west-gra", &blob)
            .await
            .unwrap_err();
        assert!(asks_for_a_verdict(&gone), "{gone:?}");
        let busy = open_wrapped(&RefusingKms(Refusal::Unavailable), tenant, 1, "eu-west-gra", &blob)
            .await
            .unwrap_err();
        assert!(!asks_for_a_verdict(&busy), "{busy:?}");
    }
}

#[cfg(test)]
mod grants {
    const SCHEMA: &str = occam_shared::schema_fixture::SCHEMA;

    /// audit-svc's role may read and insert a data key (the column UPDATE
    /// S-DBAD's rewrite used is revoked by v0003): the claim is `DO NOTHING`,
    /// and an upsert needs a table-wide UPDATE, which no role holds - replacing a
    /// key would strand every entry sealed under it (the 2026-09-27
    /// signature regression was an upsert against such a grant).
    #[test]
    fn audit_svc_may_only_select_and_insert_data_keys() {
        use occam_shared::schema_fixture::{granted, grantees, set};
        assert_eq!(grantees(SCHEMA, "audit_data_keys"), set(&["occam_audit"]));
        assert_eq!(granted(SCHEMA, "occam_audit", "audit_data_keys"), set(&["SELECT", "INSERT"]));
        assert!(super::CLAIM_DATA_KEY.contains("ON CONFLICT (tenant_id, key_epoch) DO NOTHING"));
        assert!(!super::CLAIM_DATA_KEY.contains("DO UPDATE"));
    }

    /// A row written without a format reads as format 1, and nothing
    /// re-seals one: `audit_log` rewrites every UPDATE to nothing, and the
    /// chain MAC covers the ciphertext.
    #[test]
    fn existing_rows_read_as_format_one_and_are_never_updated() {
        let table = occam_shared::schema_fixture::create_table(SCHEMA, "audit_log");
        for line in ["    details_format smallint DEFAULT 1 NOT NULL,", "    details_key_epoch integer,"] {
            assert!(table.lines().any(|l| l == line), "{line}");
        }
        assert!(SCHEMA.contains("CREATE RULE no_update_audit AS\n    ON UPDATE TO audit_log DO INSTEAD NOTHING;"));
    }
}

/// Data-key creation against a real PostgreSQL (2026-09-29).
///
/// ```sh
/// OCCAM_TEST_DATABASE_URL=postgres://postgres:PASSWORD@localhost:5432/occam \
///     cargo test -p occam-audit-svc --bins -- --ignored pg_integration
/// ```
///
/// A TEMPORARY `audit_data_keys` on its own connection shadows the real table
/// for that session only. FAILS rather than skips without a database.
#[cfg(test)]
mod pg_integration {
    use super::{create, load_or_create};
    use crate::details_envelope::{open, seal, Binding};
    use occam_shared::kms_client::EncryptingMockKmsClient;
    use sqlx::Connection as _;
    use uuid::Uuid;

    const REGION: &str = "eu-west-gra";

    const TEMP_TABLE: &str = "CREATE TEMPORARY TABLE audit_data_keys ( \
         tenant_id UUID NOT NULL, key_epoch INTEGER NOT NULL, \
         wrapped_dek BYTEA NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), \
         PRIMARY KEY (tenant_id, key_epoch))";

    /// Two creators that both found no row - two replicas reaching a new
    /// tenant at once - end with one row and one key between them.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn two_creators_end_with_one_row_and_one_key() {
        let url = std::env::var("OCCAM_TEST_DATABASE_URL")
            .unwrap_or_else(|_| panic!("OCCAM_TEST_DATABASE_URL is not set: this test ran no SQL"));
        let mut conn = sqlx::PgConnection::connect(&url).await.expect("connect");
        sqlx::query(TEMP_TABLE).execute(&mut conn).await.expect("temp table");
        let kms = EncryptingMockKmsClient::new();
        let tenant = Uuid::from_u128(0xa1b2_c3d4_0000_4000_8000_0000_0000_0001);

        let first = create(&mut conn, &kms, tenant, 1, REGION).await.expect("first");
        let second = create(&mut conn, &kms, tenant, 1, REGION).await.expect("second");
        assert_eq!(first.expose_for_wrapping(), second.expose_for_wrapping());

        let (rows,): (i64,) = sqlx::query_as("SELECT count(*) FROM audit_data_keys")
            .fetch_one(&mut conn)
            .await
            .unwrap();
        assert_eq!(rows, 1);

        // What one sealed, a later reader (no creation allowed) opens.
        let b = Binding { tenant_id: tenant, key_epoch: 1, seq: 42 };
        let blob = seal(&first, &b, b"{\"k\":1}").unwrap();
        let reader = load_or_create(&mut conn, &kms, tenant, 1, REGION, false).await.expect("load");
        assert_eq!(open(&reader, &b, &blob).unwrap().as_bytes(), b"{\"k\":1}");
        assert!(load_or_create(&mut conn, &kms, tenant, 2, REGION, false).await.is_err(), "reading created a key");
    }
}
