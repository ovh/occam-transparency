//! A purged tenant's audit trail, kept readable once its own keys are gone
//! (lot TENANT-PURGE, 2026-11-02, the user's decision: "history stays
//! readable by an administrator").
//!
//! # The problem
//!
//! A tenant's audit details are sealed under keys only that tenant's OKMS
//! keys open: a format-2 entry under its audit data key (`audit_data_keys`,
//! wrapped under `T_<region>_<tid8>_ENC`), a format-1 entry directly under
//! that `_ENC` key (one JWE each), and its chain MAC under a chain key
//! wrapped under its `_HMAC` key (`audit_chain_keys`). A purge destroys
//! those OKMS keys, and until this module everything they opened became
//! unreadable (`destroyed_keys`, F-TENANTKEYS).
//!
//! # The scheme
//!
//! `audit_log` is never written: the rule `no_update_audit` rewrites every
//! UPDATE to nothing, and the chain MAC covers `details_enc` as stored, so a
//! re-sealed row would break the chain at the first one. What is re-sealed
//! is what OPENS the rows, beside them:
//!
//! 1. every format-1 entry of the tenant, opened through OKMS under the
//!    tenant's `_ENC` key and sealed again in the format-2 envelope
//!    ([`crate::details_envelope::seal`], AAD tenant, epoch, seq) under the
//!    tenant's audit data key of [`FIRST_KEY_EPOCH`] (created first if the
//!    tenant never had one), into `audit_details_resealed` (seq);
//! 2. every audit data key of the tenant, unwrapped under its `_ENC` key and
//!    wrapped again under the SYSTEM tenant's encryption key
//!    (`occam_shared::tenant_crypto::seal`), into `audit_key_archive`
//!    (`data_key`, its epoch); the row records the tenant and the region
//!    whose key seals it (`sealed_by_tenant`, `sealed_region`);
//! 3. its chain key, the same way (`chain_key`, epoch 0), so that the chain
//!    of `mac_scheme = 2` entries still verifies;
//! 4. the mark, `audit_tenant_archives`, written only when nothing is left:
//!    api-gw destroys the tenant's OKMS keys only once it exists.
//!
//! Each row is written **after** its new wrapping or blob was opened again
//! and found equal to what it archives ("re-seal, verify it opens, then
//! mark"), with `INSERT ... ON CONFLICT DO NOTHING`, then read back and
//! checked again: a second caller, a crash or a restart between two rows
//! resumes where the first stopped, and the loser of a race adopts the
//! winner's row after checking it opens to the same key. No entry is lost:
//! a row that does not open stops the run with an error, and nothing is
//! marked.
//!
//! # Reading
//!
//! [`archived_data_key`], [`archived_chain_key`] and [`resealed_details`]
//! are what `PgAuditLogEngine` asks first: an archived key is opened under
//! the system tenant's key, and a re-sealed format-1 entry under the
//! archived data key. A tenant never archived has none of these rows and is
//! read as before.
//!
//! # What this does not do
//!
//! - It does not make the entries MACed with `mac_scheme = 1` (before
//!   2026-09-19, one OKMS `encrypt` under the tenant's `_HMAC` key each)
//!   verifiable once that key is destroyed: their MAC cannot be recomputed
//!   (`occam_shared::audit_mac`). Their details stay readable.
//! - It does not archive an entry written after the mark under a format
//!   other than 2: audit-svc writes format 2 only, under the data key the
//!   archive already holds.
//! - The rows `audit_log_purge` deletes leave their `audit_details_resealed`
//!   row behind (`occam` holds no DELETE there): a blob nothing reads.

use uuid::Uuid;

use occam_shared::audit_mac::AuditChainKey;
use occam_shared::kms_client::KmsClient;
use occam_shared::types::{KeyRef, SYSTEM_TENANT_ID};

use crate::details_envelope::{self, AuditDataKey, Binding, FIRST_KEY_EPOCH};

/// The tenant's status and region, read first.
pub const TENANT_SQL: &str = "SELECT status, home_region FROM tenants WHERE id = $1";

/// The status a tenant must have to be archived: deleted (a purge soft-deletes
/// it first). An active tenant's trail is never archived.
pub const ARCHIVABLE_STATUS: &str = "deleted";

/// The format-1 entries of a tenant not re-sealed yet, oldest first, a page.
pub const FORMAT_ONE_LEFT_SQL: &str = "SELECT a.seq, a.details_enc FROM audit_log a \
     WHERE a.tenant_id = $1 AND a.details_format = 1 \
       AND NOT EXISTS (SELECT 1 FROM audit_details_resealed r WHERE r.seq = a.seq) \
     ORDER BY a.seq LIMIT 100";

/// How many format-1 entries of a tenant are not re-sealed.
pub const FORMAT_ONE_COUNT_SQL: &str = "SELECT count(*) FROM audit_log a \
     WHERE a.tenant_id = $1 AND a.details_format = 1 \
       AND NOT EXISTS (SELECT 1 FROM audit_details_resealed r WHERE r.seq = a.seq)";

/// A re-sealed entry, written once.
pub const INSERT_RESEALED_SQL: &str = "INSERT INTO audit_details_resealed \
     (seq, tenant_id, key_epoch, details_enc) VALUES ($1, $2, $3, $4) \
     ON CONFLICT (seq) DO NOTHING";

/// The re-sealed blob of one entry of one tenant.
pub const SELECT_RESEALED_SQL: &str =
    "SELECT key_epoch, details_enc FROM audit_details_resealed WHERE seq = $1 AND tenant_id = $2";

/// An archived key, written once.
pub const INSERT_KEY_SQL: &str = "INSERT INTO audit_key_archive \
     (tenant_id, kind, key_epoch, sealed_by_tenant, sealed_region, wrapped) \
     VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (tenant_id, kind, key_epoch) DO NOTHING";

/// One archived key of a tenant.
pub const SELECT_KEY_SQL: &str = "SELECT sealed_by_tenant, sealed_region, wrapped \
     FROM audit_key_archive WHERE tenant_id = $1 AND kind = $2 AND key_epoch = $3";

/// The mark, written last.
pub const INSERT_MARK_SQL: &str = "INSERT INTO audit_tenant_archives \
     (tenant_id, rows_resealed, data_keys, chain_key) VALUES ($1, $2, $3, $4) \
     ON CONFLICT (tenant_id) DO NOTHING";

/// `kind` of an archived audit data key.
pub const KIND_DATA_KEY: &str = "data_key";
/// `kind` of an archived chain key.
pub const KIND_CHAIN_KEY: &str = "chain_key";
/// The epoch a chain key is archived under: it has none.
pub const CHAIN_KEY_EPOCH: i32 = 0;

/// What an archive did, or found done.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Outcome {
    /// Format-1 entries of the tenant re-sealed, in all.
    pub rows_resealed: i64,
    /// Audit data keys archived (epochs).
    pub data_keys: i32,
    /// Whether a chain key was archived (false: the tenant had none).
    pub chain_key: bool,
    /// The mark was there already: nothing was done.
    pub already_complete: bool,
    /// The trail was deleted, not archived: the tenant's keys were gone
    /// ([`archive_lost_keys`]).
    pub keys_lost: bool,
}

/// Why an archive did not complete. Nothing is marked on any of these.
#[derive(Debug, thiserror::Error)]
pub enum ArchiveError {
    /// The tenant does not exist.
    #[error("no such tenant")]
    NoTenant,
    /// The tenant is not deleted: its trail stays under its own keys.
    #[error("the tenant is {0}, not deleted: its audit trail is not archived")]
    NotDeleted(String),
    /// A read or a write of the database failed.
    #[error("database: {0}")]
    Database(#[from] sqlx::Error),
    /// OKMS would not open or seal a key or an entry.
    #[error("OKMS: {0}")]
    Kms(String),
    /// A new wrapping or blob did not open to what it archives.
    #[error("{0} did not open again to what it archives: nothing was marked")]
    Mismatch(&'static str),
    /// The completion check found something left.
    #[error("not complete: {0}")]
    Incomplete(String),
    /// An archived key's row names a sealer other than the system tenant of
    /// this deployment's region ([`sealer_refusal`]): not opened.
    #[error("{0}: refused, the archive is sealed by the system tenant only")]
    Sealer(String),
    /// A lost-keys deletion found one of the tenant's keys in OKMS: the
    /// trail can be archived, so nothing is deleted.
    #[error("the key {0} exists in OKMS: the trail is archived, not deleted")]
    KeysPresent(String),
    /// This replica holds no connection as the audit purge role.
    #[error("no connection as the audit purge role on this replica")]
    NoPurgeRole,
}

/// What is left to archive, or `None` when nothing is (the mark may be
/// written): one rule, read by [`archive_tenant`] before it marks.
#[must_use]
pub fn completion_problem(
    format_one_left: i64,
    data_key_epochs: &[i32],
    archived_epochs: &[i32],
    has_chain_key: bool,
    chain_key_archived: bool,
) -> Option<String> {
    let mut left = Vec::new();
    if format_one_left != 0 {
        left.push(format!("{format_one_left} format-1 entries not re-sealed"));
    }
    let missing: Vec<String> = data_key_epochs
        .iter()
        .filter(|e| !archived_epochs.contains(e))
        .map(i32::to_string)
        .collect();
    if !missing.is_empty() {
        left.push(format!("audit data key epoch(s) {} not archived", missing.join(", ")));
    }
    if has_chain_key && !chain_key_archived {
        left.push("the chain key not archived".to_owned());
    }
    (!left.is_empty()).then(|| left.join("; "))
}

/// The key of an `audit_key_archive` row: what its wrapping is bound to
/// (S-DBAD, `occam_shared::column_binding::AUDIT_KEY_ARCHIVE_WRAPPED`).
#[derive(Debug, Clone, Copy)]
pub struct ArchivedKey {
    /// The archived tenant.
    pub tenant_id: Uuid,
    /// [`KIND_DATA_KEY`] or [`KIND_CHAIN_KEY`].
    pub kind: &'static str,
    /// The data key's epoch, [`CHAIN_KEY_EPOCH`] for the chain key.
    pub epoch: i32,
}

impl ArchivedKey {
    fn fields(&self) -> [occam_shared::column_binding::Field<'static>; 3] {
        use occam_shared::column_binding::Field;
        [Field::Uuid(self.tenant_id), Field::Text(self.kind), Field::Int(i64::from(self.epoch))]
    }
}

/// Wraps `raw` under the system tenant's encryption key of `system_region`,
/// bound to the archive row `row` (S-DBAD), opens the wrapping again and
/// requires the same bytes: the only wrapping this module stores.
///
/// # Errors
///
/// [`ArchiveError::Kms`] when OKMS refuses, [`ArchiveError::Mismatch`] when
/// the wrapping does not open to `raw`.
pub async fn wrap_verified(
    kms: &dyn KmsClient,
    system_region: &str,
    row: ArchivedKey,
    raw: &[u8],
) -> Result<Vec<u8>, ArchiveError> {
    use occam_shared::column_binding as cb;
    let fields = row.fields();
    let wrapped = cb::seal_for_tenant(kms, SYSTEM_TENANT_ID, system_region, cb::AUDIT_KEY_ARCHIVE_WRAPPED, &fields, raw)
        .await
        .map_err(|e| ArchiveError::Kms(e.to_string()))?;
    let opened = cb::open_for_tenant(kms, SYSTEM_TENANT_ID, system_region, cb::AUDIT_KEY_ARCHIVE_WRAPPED, &fields, &wrapped)
        .await
        .map_err(|e| ArchiveError::Kms(e.to_string()))?;
    if opened.as_bytes() != raw {
        return Err(ArchiveError::Mismatch(row.kind));
    }
    Ok(wrapped)
}

/// Whether `tenant_id`'s audit trail is archived: the tenant is deleted and
/// its archive's mark is written (S-AUDARCH, 2026-11-10). The only tenants
/// whose keys are read from the archive: until then the archive was read
/// first for EVERY tenant, so a row a database writer inserted there
/// (`occam` holds INSERT) replaced a live tenant's audit data key or chain
/// key. A tenant restored after its archive (its keys still in OKMS) is
/// `active` again and reads its own keys.
pub const IS_ARCHIVED_SQL: &str = "SELECT EXISTS (SELECT 1 FROM tenants t \
     JOIN audit_tenant_archives a ON a.tenant_id = t.id \
     WHERE t.id = $1 AND t.status = 'deleted' \
       AND t.id <> '00000000-0000-0000-0000-000000000001'::uuid)";

/// Whether the trail of `tenant_id` is read from its archive
/// ([`IS_ARCHIVED_SQL`]).
///
/// # Errors
///
/// The database's: never read as "not archived".
pub async fn is_archived(pool: &sqlx::PgPool, tenant_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(IS_ARCHIVED_SQL).bind(tenant_id).fetch_one(pool).await
}

/// Why an archived key's row is not opened, or `None` (S-AUDARCH): only a
/// wrapping by the SYSTEM tenant's key of this deployment's region is
/// opened. The row names the key that opens it, and a row naming another
/// tenant would be opened under that tenant's key, a key whose plaintexts
/// that tenant chooses (a stored secret is one): a database writer could
/// then hand an archived tenant a chain key it knows.
#[must_use]
pub fn sealer_refusal(sealed_by: Uuid, sealed_region: &str, deployment_region: &str) -> Option<String> {
    if sealed_by != SYSTEM_TENANT_ID {
        return Some(format!("an archived key sealed by tenant {sealed_by}, not the system tenant"));
    }
    if !sealed_region.eq_ignore_ascii_case(deployment_region) {
        return Some(format!(
            "an archived key sealed in region {sealed_region}, not this deployment's ({deployment_region})"
        ));
    }
    None
}

/// Opens an archived wrapping of the row `row`, under the system tenant's
/// key of `deployment_region` and nothing else ([`sealer_refusal`]), bound
/// to that row (S-DBAD).
async fn open_archived(
    kms: &dyn KmsClient,
    sealed_by: Uuid,
    region: &str,
    deployment_region: &str,
    row: ArchivedKey,
    wrapped: &[u8],
) -> Result<occam_shared::types::SecretBytes, ArchiveError> {
    use occam_shared::column_binding as cb;
    if let Some(refusal) = sealer_refusal(sealed_by, region, deployment_region) {
        return Err(ArchiveError::Sealer(refusal));
    }
    cb::open_for_tenant(kms, SYSTEM_TENANT_ID, deployment_region, cb::AUDIT_KEY_ARCHIVE_WRAPPED, &row.fields(), wrapped)
        .await
        .map_err(|e| ArchiveError::Kms(e.to_string()))
}

/// One archived key row of a tenant, if any.
async fn archived_row(
    pool: &sqlx::PgPool,
    tenant_id: Uuid,
    kind: &str,
    epoch: i32,
) -> Result<Option<(Uuid, String, Vec<u8>)>, sqlx::Error> {
    sqlx::query_as(SELECT_KEY_SQL)
        .bind(tenant_id)
        .bind(kind)
        .bind(epoch)
        .fetch_optional(pool)
        .await
}

/// The tenant's audit data key of `key_epoch` from its archive, `Ok(None)`
/// when the tenant is not archived ([`is_archived`]) or that epoch never
/// was. Read first by `PgAuditLogEngine::data_key`. Opened under the system
/// tenant's key of `deployment_region` only ([`sealer_refusal`]).
///
/// # Errors
///
/// [`ArchiveError`] when a row cannot be read, names another sealer, or
/// does not open: never a silent fall-back to the tenant's own key once its
/// archive is marked.
pub async fn archived_data_key(
    pool: &sqlx::PgPool,
    kms: &dyn KmsClient,
    deployment_region: &str,
    tenant_id: Uuid,
    key_epoch: u32,
) -> Result<Option<AuditDataKey>, ArchiveError> {
    if !is_archived(pool, tenant_id).await? {
        return Ok(None);
    }
    let epoch = i32::try_from(key_epoch).unwrap_or(i32::MAX);
    let Some((by, region, wrapped)) = archived_row(pool, tenant_id, KIND_DATA_KEY, epoch).await? else {
        return Ok(None);
    };
    let row = ArchivedKey { tenant_id, kind: KIND_DATA_KEY, epoch };
    let raw = open_archived(kms, by, &region, deployment_region, row, &wrapped).await?;
    AuditDataKey::from_slice(raw.as_bytes())
        .map(Some)
        .map_err(|_| ArchiveError::Mismatch("an archived audit data key"))
}

/// The tenant's chain key from its archive, `Ok(None)` when the tenant is
/// not archived or its chain key never was.
///
/// # Errors
///
/// As [`archived_data_key`].
pub async fn archived_chain_key(
    pool: &sqlx::PgPool,
    kms: &dyn KmsClient,
    deployment_region: &str,
    tenant_id: Uuid,
) -> Result<Option<AuditChainKey>, ArchiveError> {
    if !is_archived(pool, tenant_id).await? {
        return Ok(None);
    }
    let Some((by, region, wrapped)) =
        archived_row(pool, tenant_id, KIND_CHAIN_KEY, CHAIN_KEY_EPOCH).await?
    else {
        return Ok(None);
    };
    let row = ArchivedKey { tenant_id, kind: KIND_CHAIN_KEY, epoch: CHAIN_KEY_EPOCH };
    let raw = open_archived(kms, by, &region, deployment_region, row, &wrapped).await?;
    AuditChainKey::from_slice(raw.as_bytes())
        .map(Some)
        .map_err(|_| ArchiveError::Mismatch("an archived chain key"))
}

/// The re-sealed blob of a format-1 entry, and the data key epoch it is
/// sealed under; `None` when the tenant is not archived ([`is_archived`])
/// or the entry never was re-sealed. A re-sealed blob is opened under the
/// archived data key, which only an archived tenant reads; for a live
/// tenant a row here is ignored (S-AUDARCH), its entry read through OKMS.
///
/// # Errors
///
/// The database's.
pub async fn resealed_details(
    pool: &sqlx::PgPool,
    tenant_id: Uuid,
    seq: i64,
) -> Result<Option<(u32, Vec<u8>)>, sqlx::Error> {
    if !is_archived(pool, tenant_id).await? {
        return Ok(None);
    }
    stored_resealed(pool, tenant_id, seq).await
}

/// The re-sealed blob of one entry as stored, whatever the tenant's state:
/// the archive's own read-back while it runs, before its mark exists.
async fn stored_resealed(
    pool: &sqlx::PgPool,
    tenant_id: Uuid,
    seq: i64,
) -> Result<Option<(u32, Vec<u8>)>, sqlx::Error> {
    let row: Option<(i32, Vec<u8>)> = sqlx::query_as(SELECT_RESEALED_SQL)
        .bind(seq)
        .bind(tenant_id)
        .fetch_optional(pool)
        .await?;
    Ok(row.and_then(|(e, blob)| u32::try_from(e).ok().map(|e| (e, blob))))
}

/// A sequence number as the envelope's AAD binds it.
fn seq_u64(seq: i64) -> u64 {
    u64::try_from(seq).unwrap_or(0)
}

/// Re-seals one format-1 entry under `dek`, verified, and stores it.
async fn reseal_one(
    pool: &sqlx::PgPool,
    kms: &dyn KmsClient,
    tenant_id: Uuid,
    region: &str,
    dek: &AuditDataKey,
    seq: i64,
    blob: &[u8],
) -> Result<(), ArchiveError> {
    let plain = occam_shared::tenant_crypto::open(kms, tenant_id, region, blob)
        .await
        .map_err(|e| ArchiveError::Kms(format!("entry {seq}: {e}")))?;
    let binding = Binding { tenant_id, key_epoch: FIRST_KEY_EPOCH, seq: seq_u64(seq) };
    let sealed = details_envelope::seal(dek, &binding, plain.as_bytes())
        .map_err(|_| ArchiveError::Mismatch("a re-sealed entry"))?;
    let again = details_envelope::open(dek, &binding, &sealed)
        .map_err(|_| ArchiveError::Mismatch("a re-sealed entry"))?;
    if again.as_bytes() != plain.as_bytes() {
        return Err(ArchiveError::Mismatch("a re-sealed entry"));
    }
    sqlx::query(INSERT_RESEALED_SQL)
        .bind(seq)
        .bind(tenant_id)
        .bind(i32::try_from(FIRST_KEY_EPOCH).unwrap_or(1))
        .bind(sealed.as_slice())
        .execute(pool)
        .await?;
    // Read back: a concurrent archive may have written its own blob first,
    // which must open to the same details.
    let Some((epoch, stored)) = stored_resealed(pool, tenant_id, seq).await? else {
        return Err(ArchiveError::Mismatch("a re-sealed entry (absent after its insert)"));
    };
    let binding = Binding { tenant_id, key_epoch: epoch, seq: seq_u64(seq) };
    let opened = details_envelope::open(dek, &binding, &stored)
        .map_err(|_| ArchiveError::Mismatch("a re-sealed entry"))?;
    if opened.as_bytes() != plain.as_bytes() {
        return Err(ArchiveError::Mismatch("a re-sealed entry"));
    }
    Ok(())
}

/// Archives one key (`raw`) under `kind`/`epoch`, or checks the row already
/// there opens to the same bytes.
async fn archive_key(
    pool: &sqlx::PgPool,
    kms: &dyn KmsClient,
    system_region: &str,
    tenant_id: Uuid,
    kind: &'static str,
    epoch: i32,
    raw: &[u8],
) -> Result<(), ArchiveError> {
    let row = ArchivedKey { tenant_id, kind, epoch };
    if archived_row(pool, tenant_id, kind, epoch).await?.is_none() {
        let wrapped = wrap_verified(kms, system_region, row, raw).await?;
        sqlx::query(INSERT_KEY_SQL)
            .bind(tenant_id)
            .bind(kind)
            .bind(epoch)
            .bind(SYSTEM_TENANT_ID)
            .bind(system_region)
            .bind(wrapped.as_slice())
            .execute(pool)
            .await?;
    }
    let Some((by, region, stored)) = archived_row(pool, tenant_id, kind, epoch).await? else {
        return Err(ArchiveError::Mismatch(kind));
    };
    let opened = open_archived(kms, by, &region, system_region, row, &stored).await?;
    if opened.as_bytes() != raw {
        return Err(ArchiveError::Mismatch(kind));
    }
    Ok(())
}

/// Archives what opens `tenant_id`'s audit trail (see the module
/// documentation). Idempotent and resumable: a call after the mark answers
/// `already_complete`, a call after a crash continues.
///
/// `system_region` is the region of the system tenant's encryption key.
///
/// # Errors
///
/// [`ArchiveError`]; nothing is marked unless it returns `Ok`.
pub async fn archive_tenant(
    pool: &sqlx::PgPool,
    kms: &dyn KmsClient,
    system_region: &str,
    tenant_id: Uuid,
) -> Result<Outcome, ArchiveError> {
    let tenant: Option<(String, String)> =
        sqlx::query_as(TENANT_SQL).bind(tenant_id).fetch_optional(pool).await?;
    let Some((status, region)) = tenant else {
        return Err(ArchiveError::NoTenant);
    };
    if status != ARCHIVABLE_STATUS || tenant_id == SYSTEM_TENANT_ID {
        return Err(ArchiveError::NotDeleted(status));
    }
    if let Some(done) = marked(pool, tenant_id).await? {
        return Ok(done);
    }

    // 1. Format-1 entries, under the tenant's data key of the current epoch
    //    (created now if the tenant never had one: it is archived below).
    let mut conn = pool.acquire().await?;
    loop {
        let page: Vec<(i64, Vec<u8>)> = sqlx::query_as(FORMAT_ONE_LEFT_SQL)
            .bind(tenant_id)
            .fetch_all(&mut *conn)
            .await?;
        if page.is_empty() {
            break;
        }
        let dek = crate::data_keys::load_or_create(
            &mut conn,
            kms,
            tenant_id,
            FIRST_KEY_EPOCH,
            &region,
            true,
        )
        .await
        .map_err(|e| ArchiveError::Kms(e.to_string()))?;
        for (seq, blob) in &page {
            reseal_one(pool, kms, tenant_id, &region, &dek, *seq, blob).await?;
        }
    }

    // 2. Every audit data key of the tenant.
    let wrapped_keys: Vec<(i32, Vec<u8>)> =
        sqlx::query_as("SELECT key_epoch, wrapped_dek FROM audit_data_keys WHERE tenant_id = $1 ORDER BY key_epoch")
            .bind(tenant_id)
            .fetch_all(&mut *conn)
            .await?;
    let mut epochs = Vec::new();
    for (epoch, wrapped) in &wrapped_keys {
        // Bound to its row (S-DBAD), as `data_keys` seals it.
        let raw = occam_shared::column_binding::open_for_tenant(
            kms,
            tenant_id,
            &region,
            occam_shared::column_binding::AUDIT_DATA_KEYS_WRAPPED_DEK,
            &[
                occam_shared::column_binding::Field::Uuid(tenant_id),
                occam_shared::column_binding::Field::Int(i64::from(*epoch)),
            ],
            wrapped,
        )
        .await
        .map_err(|e| ArchiveError::Kms(format!("audit data key epoch {epoch}: {e}")))?;
        archive_key(pool, kms, system_region, tenant_id, KIND_DATA_KEY, *epoch, raw.as_bytes()).await?;
        epochs.push(*epoch);
    }

    // 3. The chain key, under the OKMS key its row names.
    let chain: Option<(Vec<u8>, String)> =
        sqlx::query_as("SELECT wrapped_key, key_ref FROM audit_chain_keys WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_optional(&mut *conn)
            .await?;
    if let Some((wrapped, key_ref)) = &chain {
        // Only under one of the tenant's own chain key names (S-AUDARCH):
        // archiving a chain key a row wrapped under another key would put
        // it beyond any later check.
        if !occam_shared::tenant_key_migration::names_own_key(
            occam_shared::tenant_key_migration::EnvelopeTable::AuditChain,
            tenant_id,
            Some(&region),
            key_ref,
        ) {
            return Err(ArchiveError::Kms(format!(
                "chain key: its row names {key_ref}, not one of the tenant's own keys"
            )));
        }
        let raw = occam_shared::column_binding::open(
            kms,
            &KeyRef::from_name(key_ref),
            occam_shared::column_binding::AUDIT_CHAIN_KEYS_WRAPPED_KEY,
            &[occam_shared::column_binding::Field::Uuid(tenant_id)],
            wrapped,
        )
        .await
            .map_err(|e| ArchiveError::Kms(format!("chain key: {e}")))?;
        archive_key(pool, kms, system_region, tenant_id, KIND_CHAIN_KEY, CHAIN_KEY_EPOCH, raw.as_bytes())
            .await?;
    }

    // 4. Nothing left, then the mark.
    drop(conn);
    let data_keys = i32::try_from(epochs.len()).unwrap_or(i32::MAX);
    mark_if_complete(pool, tenant_id, data_keys, chain.is_some()).await
}

/// The mark ([`INSERT_MARK_SQL`]), written only when
/// [`completion_problem`] finds nothing left.
async fn mark_if_complete(
    pool: &sqlx::PgPool,
    tenant_id: Uuid,
    data_keys: i32,
    has_chain_key: bool,
) -> Result<Outcome, ArchiveError> {
    let mut conn = pool.acquire().await?;
    let left: i64 = sqlx::query_scalar(FORMAT_ONE_COUNT_SQL)
        .bind(tenant_id)
        .fetch_one(&mut *conn)
        .await?;
    let archived: Vec<i32> = sqlx::query_scalar(
        "SELECT key_epoch FROM audit_key_archive WHERE tenant_id = $1 AND kind = 'data_key'",
    )
    .bind(tenant_id)
    .fetch_all(&mut *conn)
    .await?;
    let chain_archived = archived_row(pool, tenant_id, KIND_CHAIN_KEY, CHAIN_KEY_EPOCH)
        .await?
        .is_some();
    let all_epochs: Vec<i32> = sqlx::query_scalar("SELECT key_epoch FROM audit_data_keys WHERE tenant_id = $1")
        .bind(tenant_id)
        .fetch_all(&mut *conn)
        .await?;
    if let Some(problem) = completion_problem(left, &all_epochs, &archived, has_chain_key, chain_archived) {
        return Err(ArchiveError::Incomplete(problem));
    }
    let rows_resealed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_details_resealed WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_one(&mut *conn)
            .await?;
    sqlx::query(INSERT_MARK_SQL)
        .bind(tenant_id)
        .bind(rows_resealed)
        .bind(data_keys)
        .bind(has_chain_key)
        .execute(&mut *conn)
        .await?;
    tracing::warn!(%tenant_id, rows_resealed, data_keys, chain_key = has_chain_key, "audit trail archived under the system tenant's key");
    Ok(Outcome { rows_resealed, data_keys, chain_key: has_chain_key, already_complete: false, keys_lost: false })
}

/// The archive mark of a tenant, as an outcome found done.
async fn marked(pool: &sqlx::PgPool, tenant_id: Uuid) -> Result<Option<Outcome>, ArchiveError> {
    let row: Option<(i64, i32, bool, bool)> = sqlx::query_as(
        "SELECT rows_resealed, data_keys, chain_key, keys_lost FROM audit_tenant_archives WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(rows_resealed, data_keys, chain_key, keys_lost)| Outcome {
        rows_resealed,
        data_keys,
        chain_key,
        already_complete: true,
        keys_lost,
    }))
}

/// The call that deletes a trail whose keys are lost, as the audit purge
/// role (the database function's guards: a deleted tenant, a running delete
/// job that acknowledged the lost keys, no archive mark yet).
pub const KEYS_LOST_PURGE_SQL: &str = "SELECT purged_table, purged FROM audit_keys_lost_purge($1::uuid)";

/// What OKMS answered for each key a lost-keys deletion needs absent: the
/// refusal, or `None` when every one is positively absent. One rule, read
/// by [`archive_lost_keys`]: a key that exists means the trail can still be
/// archived, and an OKMS error is no proof of absence.
#[must_use]
pub fn lost_keys_refusal(answers: Vec<(String, Result<bool, String>)>) -> Option<ArchiveError> {
    for (name, answer) in answers {
        match answer {
            Ok(false) => {}
            Ok(true) => return Some(ArchiveError::KeysPresent(name)),
            Err(e) => return Some(ArchiveError::Kms(format!("{name}: {e}"))),
        }
    }
    None
}

/// Deletes the audit trail of a deleted tenant whose OKMS keys are gone (the
/// user's decision of 2026-12-11), instead of archiving it, which would need
/// them. Only when OKMS answers that the tenant's encryption key, its audit
/// HMAC key and the key its chain row names are all absent; then the
/// database function, as the audit purge role, deletes the trail and writes
/// the mark with `keys_lost`, so that api-gw's purge proceeds.
///
/// # Errors
///
/// [`ArchiveError`]: nothing is deleted on any of these.
pub async fn archive_lost_keys(
    pool: &sqlx::PgPool,
    purge_pool: Option<&sqlx::PgPool>,
    kms: &dyn KmsClient,
    tenant_id: Uuid,
) -> Result<Outcome, ArchiveError> {
    let tenant: Option<(String, String)> =
        sqlx::query_as(TENANT_SQL).bind(tenant_id).fetch_optional(pool).await?;
    let Some((status, region)) = tenant else {
        return Err(ArchiveError::NoTenant);
    };
    if status != ARCHIVABLE_STATUS || tenant_id == SYSTEM_TENANT_ID {
        return Err(ArchiveError::NotDeleted(status));
    }
    if let Some(done) = marked(pool, tenant_id).await? {
        return Ok(done);
    }
    let mut keys = vec![
        KeyRef::tenant_encryption_in(tenant_id, &region),
        KeyRef::audit_hmac_in(tenant_id, &region),
    ];
    let chain_ref: Option<String> = sqlx::query_scalar("SELECT key_ref FROM audit_chain_keys WHERE tenant_id = $1")
        .bind(tenant_id)
        .fetch_optional(pool)
        .await?;
    if let Some(name) = chain_ref {
        keys.push(KeyRef::from_name(name));
    }
    let mut answers = Vec::with_capacity(keys.len());
    for key in &keys {
        answers.push((key.as_str().to_owned(), kms.key_exists(key).await.map_err(|e| e.to_string())));
    }
    if let Some(refusal) = lost_keys_refusal(answers) {
        return Err(refusal);
    }
    let purge_pool = purge_pool.ok_or(ArchiveError::NoPurgeRole)?;
    let purged: Vec<(String, i64)> = sqlx::query_as(KEYS_LOST_PURGE_SQL).bind(tenant_id).fetch_all(purge_pool).await?;
    tracing::warn!(%tenant_id, ?purged, "audit trail DELETED: the tenant's OKMS keys are gone, nothing could archive it");
    Ok(Outcome { rows_resealed: 0, data_keys: 0, chain_key: false, already_complete: false, keys_lost: true })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_trail_is_deleted_only_when_okms_says_every_key_absent() {
        let absent = |n: &str| (n.to_owned(), Ok(false));
        assert!(lost_keys_refusal(vec![absent("enc"), absent("hmac")]).is_none());
        let present = lost_keys_refusal(vec![absent("enc"), ("hmac".to_owned(), Ok(true))]);
        assert!(matches!(present, Some(ArchiveError::KeysPresent(ref n)) if n == "hmac"), "{present:?}");
        let unknown = lost_keys_refusal(vec![("enc".to_owned(), Err("503".to_owned())), absent("hmac")]);
        assert!(matches!(unknown, Some(ArchiveError::Kms(_))), "an OKMS error is no proof of absence: {unknown:?}");
    }
    use occam_shared::kms_client::EncryptingMockKmsClient;

    #[test]
    fn nothing_left_is_the_only_completion() {
        assert_eq!(completion_problem(0, &[1], &[1], true, true), None);
        assert_eq!(completion_problem(0, &[], &[], false, false), None);
        assert!(completion_problem(3, &[1], &[1], true, true).unwrap().contains("3 format-1"));
        assert!(completion_problem(0, &[1, 2], &[1], false, false).unwrap().contains("epoch(s) 2"));
        assert!(completion_problem(0, &[1], &[1], true, false).unwrap().contains("chain key"));
        // An archived epoch the tenant no longer lists is no problem; one it
        // lists and the archive does not, is.
        assert_eq!(completion_problem(0, &[1], &[1, 7], false, false), None);
    }

    #[tokio::test]
    async fn a_wrapping_is_stored_only_when_it_opens_to_the_key() {
        let kms = EncryptingMockKmsClient::new();
        let raw = [7u8; 32];
        let tenant = Uuid::from_u128(0x5555_5555_0000_4000_8000_0000_0000_0006);
        let row = ArchivedKey { tenant_id: tenant, kind: KIND_DATA_KEY, epoch: 1 };
        let wrapped = wrap_verified(&kms, "eu-west-gra", row, &raw).await.expect("wraps");
        assert_ne!(wrapped.as_slice(), raw.as_slice(), "stored in the clear");
        let opened = open_archived(&kms, SYSTEM_TENANT_ID, "eu-west-gra", "eu-west-gra", row, &wrapped)
            .await
            .expect("opens");
        assert_eq!(opened.as_bytes(), raw.as_slice());
        // Under the system tenant's key, never another's.
        let other = Uuid::from_u128(0x5555_5555_0000_4000_8000_0000_0000_0005);
        assert!(occam_shared::column_binding::open_for_tenant(
            &kms,
            other,
            "eu-west-gra",
            occam_shared::column_binding::AUDIT_KEY_ARCHIVE_WRAPPED,
            &row.fields(),
            &wrapped,
        )
        .await
        .is_err());
        // Bound to its row (S-DBAD): another epoch, another kind, another
        // tenant's row do not open it.
        for moved in [
            ArchivedKey { epoch: 2, ..row },
            ArchivedKey { kind: KIND_CHAIN_KEY, epoch: CHAIN_KEY_EPOCH, ..row },
            ArchivedKey { tenant_id: other, ..row },
        ] {
            assert!(open_archived(&kms, SYSTEM_TENANT_ID, "eu-west-gra", "eu-west-gra", moved, &wrapped).await.is_err());
        }
    }

    /// The archive is appended to: audit-svc's role reads and inserts (the
    /// column UPDATE S-DBAD's rewrite used is revoked by v0003, the rewrite
    /// gone), api-gw reads the marks, and nobody holds an UPDATE or a
    /// DELETE.
    #[test]
    fn the_archive_tables_are_append_only_by_grant() {
        use occam_shared::schema_fixture::{granted, grantees, set};
        const SCHEMA: &str = occam_shared::schema_fixture::SCHEMA;
        assert_eq!(granted(SCHEMA, "occam_audit", "audit_key_archive"), set(&["SELECT", "INSERT"]));
        assert_eq!(granted(SCHEMA, "occam_audit", "audit_details_resealed"), set(&["SELECT", "INSERT"]));
        assert_eq!(granted(SCHEMA, "occam_audit", "audit_tenant_archives"), set(&["SELECT", "INSERT"]));
        assert_eq!(grantees(SCHEMA, "audit_key_archive"), set(&["occam_audit"]));
        assert_eq!(grantees(SCHEMA, "audit_details_resealed"), set(&["occam_audit"]));
        assert_eq!(grantees(SCHEMA, "audit_tenant_archives"), set(&["occam_api_gw", "occam_audit"]));
        assert_eq!(granted(SCHEMA, "occam_api_gw", "audit_tenant_archives"), set(&["SELECT"]));
        for sql in [INSERT_RESEALED_SQL, INSERT_KEY_SQL, INSERT_MARK_SQL] {
            assert!(sql.contains("DO NOTHING") && !sql.contains("DO UPDATE"), "{sql}");
        }
    }

    #[test]
    fn only_a_deleted_tenant_is_archived() {
        assert_eq!(ARCHIVABLE_STATUS, "deleted");
    }

    /// S-AUDARCH: the archive is read for a deleted, marked tenant only, and
    /// opened only under the system tenant's key of this region.
    #[test]
    fn the_archive_is_read_for_an_archived_tenant_under_the_system_key_alone() {
        for needed in ["t.status = 'deleted'", "audit_tenant_archives", "00000000-0000-0000-0000-000000000001"] {
            assert!(IS_ARCHIVED_SQL.contains(needed), "{needed}");
        }
        assert_eq!(sealer_refusal(SYSTEM_TENANT_ID, "eu-west-gra", "eu-west-gra"), None);
        assert_eq!(sealer_refusal(SYSTEM_TENANT_ID, "EU-WEST-GRA", "eu-west-gra"), None);
        let other = Uuid::from_u128(0x5555_5555_0000_4000_8000_0000_0000_0005);
        assert!(sealer_refusal(other, "eu-west-gra", "eu-west-gra").is_some());
        assert!(sealer_refusal(SYSTEM_TENANT_ID, "eu-west-sbg", "eu-west-gra").is_some());
    }

    /// A row naming another sealer is refused before OKMS is asked.
    #[tokio::test]
    async fn a_row_sealed_by_another_tenant_is_not_opened() {
        let kms = EncryptingMockKmsClient::new();
        let other = Uuid::from_u128(0x5555_5555_0000_4000_8000_0000_0000_0005);
        let wrapped = occam_shared::tenant_crypto::seal(&kms, other, "eu-west-gra", &[7u8; 32]).await.unwrap();
        let row = ArchivedKey { tenant_id: other, kind: KIND_DATA_KEY, epoch: 1 };
        let refused = open_archived(&kms, other, "eu-west-gra", "eu-west-gra", row, &wrapped).await;
        assert!(matches!(refused, Err(ArchiveError::Sealer(_))), "{refused:?}");
    }
}

/// The archive end to end on a real PostgreSQL, with a KMS double whose keys
/// are bound to their names (`EncryptingMockKmsClient`): a format-1 entry, a
/// data key and a chain key of a deleted tenant archived, opened again under
/// the system tenant's key alone, and the mark written once.
///
/// ```sh
/// OCCAM_TEST_DATABASE_URL=postgres://postgres@<host>:5432/postgres \
///     cargo test -p occam-audit-svc --bins -- --ignored archive::pg_integration
/// ```
#[cfg(test)]
mod pg_integration {
    use super::*;
    use occam_shared::kms_client::EncryptingMockKmsClient;
    use sqlx::postgres::PgPoolOptions;

    const SCHEMA: &str = occam_shared::schema_fixture::SCHEMA;
    const REGION: &str = "eu-west-gra";

    async fn fixture() -> (sqlx::PgPool, sqlx::PgPool, String) {
        let url = std::env::var("OCCAM_TEST_DATABASE_URL")
            .expect("OCCAM_TEST_DATABASE_URL: this test was asked for and has no database");
        let name = format!("occam_archive_{}", Uuid::new_v4().simple());
        let admin = PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connects");
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&admin).await.expect("a database");
        let base = url.rsplit_once('/').map_or(url.as_str(), |(b, _)| b).to_owned();
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect(&format!("{base}/{name}"))
            .await
            .expect("connects to the new database");
        for stmt in occam_shared::schema_fixture::ddl(SCHEMA) {
            sqlx::query(sqlx::AssertSqlSafe(&*stmt))
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("applying `{}...`: {e}", &stmt[..60.min(stmt.len())]));
        }
        (pool, admin, name)
    }

    /// S-DBAD: the archived data key is bound to its row and opens under
    /// the system tenant's key, never under the tenant's own.
    async fn the_archived_data_key_opens_under_the_system_key_only(
        pool: &sqlx::PgPool,
        kms: &EncryptingMockKmsClient,
        tenant: Uuid,
    ) {
        let (dek_epoch, wrapped_dek): (i32, Vec<u8>) = sqlx::query_as(
            "SELECT key_epoch, wrapped FROM audit_key_archive WHERE tenant_id = $1 AND kind = 'data_key'",
        )
        .bind(tenant)
        .fetch_one(pool)
        .await
        .expect("read");
        let row = ArchivedKey { tenant_id: tenant, kind: KIND_DATA_KEY, epoch: dek_epoch };
        assert!(
            occam_shared::column_binding::open_for_tenant(
                kms,
                tenant,
                REGION,
                occam_shared::column_binding::AUDIT_KEY_ARCHIVE_WRAPPED,
                &row.fields(),
                &wrapped_dek,
            )
            .await
            .is_err(),
            "the archived data key opens under the tenant's own key"
        );
        assert!(
            open_archived(kms, SYSTEM_TENANT_ID, REGION, REGION, row, &wrapped_dek).await.is_ok(),
            "the archived data key opens under the system tenant's key, bound to its row"
        );

    }

    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn pg_a_deleted_tenants_trail_opens_under_the_system_key_alone() {
        let (pool, admin, name) = fixture().await;
        let kms = EncryptingMockKmsClient::new();
        let tenant = Uuid::new_v4();
        for (id, n) in [(SYSTEM_TENANT_ID, "__system__".to_owned()), (tenant, format!("t-{}", tenant.simple()))] {
            sqlx::query(
                "INSERT INTO tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref) \
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(id)
            .bind(&n)
            .bind(REGION)
            .bind(format!("enc-{n}"))
            .bind(format!("pki-{n}"))
            .execute(&pool)
            .await
            .expect("a tenant");
        }
        // A format-1 entry, sealed under the tenant's own key.
        let details = b"Tenant soft-delete requested".to_vec();
        let blob = occam_shared::tenant_crypto::seal(&kms, tenant, REGION, &details).await.expect("sealed");
        let seq: i64 = sqlx::query_scalar(
            "INSERT INTO audit_log (tenant_id, actor_type, actor_id, action, details_enc, details_size, \
             prev_hmac, hmac, region) VALUES ($1, 'admin', 'op', 'tenant.deleted', $2, 1, $3, $3, $4) RETURNING seq",
        )
        .bind(tenant)
        .bind(&blob)
        .bind(vec![0_u8; 32])
        .bind(REGION)
        .fetch_one(&pool)
        .await
        .expect("an entry");
        // Its chain key, wrapped under its HMAC key.
        let chain = AuditChainKey::generate().expect("a chain key");
        let chain_ref = KeyRef::audit_hmac_in(tenant, REGION);
        let wrapped = occam_shared::column_binding::seal(
            &kms,
            &chain_ref,
            occam_shared::column_binding::AUDIT_CHAIN_KEYS_WRAPPED_KEY,
            &[occam_shared::column_binding::Field::Uuid(tenant)],
            chain.expose_for_wrapping(),
        )
        .await
        .expect("wrapped");
        sqlx::query("INSERT INTO audit_chain_keys (tenant_id, key_ref, wrapped_key) VALUES ($1, $2, $3)")
            .bind(tenant)
            .bind(chain_ref.as_str())
            .bind(&wrapped)
            .execute(&pool)
            .await
            .expect("the chain key");

        // An active tenant is not archived.
        let refused = archive_tenant(&pool, &kms, REGION, tenant).await;
        assert!(matches!(refused, Err(ArchiveError::NotDeleted(_))), "{refused:?}");
        sqlx::query("UPDATE tenants SET status = 'deleted' WHERE id = $1")
            .bind(tenant)
            .execute(&pool)
            .await
            .expect("deleted");

        let done = archive_tenant(&pool, &kms, REGION, tenant).await.expect("archived");
        assert_eq!(done.rows_resealed, 1);
        assert_eq!(done.data_keys, 1, "the data key the re-seal created is archived");
        assert!(done.chain_key && !done.already_complete);

        // Opened under the system tenant's key: the archived rows name it,
        // and not the tenant's.
        let (by, region): (Uuid, String) = sqlx::query_as(
            "SELECT DISTINCT sealed_by_tenant, sealed_region FROM audit_key_archive WHERE tenant_id = $1",
        )
        .bind(tenant)
        .fetch_one(&pool)
        .await
        .expect("one sealer");
        assert_eq!((by, region.as_str()), (SYSTEM_TENANT_ID, REGION));
        let dek = archived_data_key(&pool, &kms, REGION, tenant, FIRST_KEY_EPOCH).await.expect("read").expect("archived");
        let (epoch, sealed) = resealed_details(&pool, tenant, seq).await.expect("read").expect("re-sealed");
        let binding = Binding { tenant_id: tenant, key_epoch: epoch, seq: u64::try_from(seq).unwrap() };
        let opened = details_envelope::open(&dek, &binding, &sealed).expect("opens");
        assert_eq!(opened.as_bytes(), details.as_slice());
        let chain_again = archived_chain_key(&pool, &kms, REGION, tenant).await.expect("read").expect("archived");
        assert_eq!(chain_again.expose_for_wrapping(), chain.expose_for_wrapping());
        // S-AUDARCH: in another deployment's region the archive is not opened.
        assert!(matches!(
            archived_chain_key(&pool, &kms, "eu-west-sbg", tenant).await,
            Err(ArchiveError::Sealer(_))
        ));
        the_archived_data_key_opens_under_the_system_key_only(&pool, &kms, tenant).await;

        // Again: nothing done, the mark answered.
        let again = archive_tenant(&pool, &kms, REGION, tenant).await.expect("again");
        assert!(again.already_complete);
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_details_resealed WHERE tenant_id = $1")
            .bind(tenant)
            .fetch_one(&pool)
            .await
            .expect("count");
        assert_eq!(rows, 1);
        pool.close().await;
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!("DROP DATABASE IF EXISTS {name}"))).execute(&admin).await;
    }

    /// S-AUDARCH (2026-11-10): rows a database writer inserts in the archive
    /// tables for a LIVE tenant are never read; once that tenant is deleted
    /// and marked, a row sealed by another tenant is refused, and the schema
    /// refuses to store one at all.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn pg_a_live_tenant_is_never_read_from_the_archive() {
        let (pool, admin, name) = fixture().await;
        // The sealer's CHECK is in the migration's CREATE TABLE, which the
        // fixture applies.
        assert!(occam_shared::schema_fixture::create_table(SCHEMA, "audit_key_archive")
            .contains("CONSTRAINT audit_key_archive_sealed_by_system CHECK "));
        let kms = EncryptingMockKmsClient::new();
        let tenant = Uuid::new_v4();
        let attacker = Uuid::new_v4();
        for (id, n) in [
            (SYSTEM_TENANT_ID, "__system__".to_owned()),
            (tenant, format!("t-{}", tenant.simple())),
            (attacker, format!("a-{}", attacker.simple())),
        ] {
            sqlx::query(
                "INSERT INTO tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref) \
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(id)
            .bind(&n)
            .bind(REGION)
            .bind(format!("enc-{n}"))
            .bind(format!("pki-{n}"))
            .execute(&pool)
            .await
            .expect("a tenant");
        }
        // A chain key the attacker knows, wrapped under the system tenant's
        // key (a row occam can insert), for a live tenant.
        let forged = AuditChainKey::generate().expect("a key");
        let wrapped = wrap_verified(
            &kms,
            REGION,
            ArchivedKey { tenant_id: tenant, kind: KIND_CHAIN_KEY, epoch: CHAIN_KEY_EPOCH },
            forged.expose_for_wrapping(),
        )
        .await
        .expect("wraps");
        sqlx::query(INSERT_KEY_SQL)
            .bind(tenant)
            .bind(KIND_CHAIN_KEY)
            .bind(CHAIN_KEY_EPOCH)
            .bind(SYSTEM_TENANT_ID)
            .bind(REGION)
            .bind(&wrapped)
            .execute(&pool)
            .await
            .expect("a row occam may insert");
        // And a data key row of epoch 1, as the archive writes one: without
        // it the data key's read found no row and answered None whatever
        // its guard said (its watch case MISSED on the reference host, 2026-11-11).
        let data = AuditDataKey::generate().expect("a data key");
        let wrapped_data = wrap_verified(
            &kms,
            REGION,
            ArchivedKey { tenant_id: tenant, kind: KIND_DATA_KEY, epoch: 1 },
            data.expose_for_wrapping(),
        )
        .await
        .expect("wraps");
        sqlx::query(INSERT_KEY_SQL)
            .bind(tenant)
            .bind(KIND_DATA_KEY)
            .bind(1_i32)
            .bind(SYSTEM_TENANT_ID)
            .bind(REGION)
            .bind(&wrapped_data)
            .execute(&pool)
            .await
            .expect("a row occam may insert");
        assert!(archived_chain_key(&pool, &kms, REGION, tenant).await.expect("read").is_none(),
            "a live tenant's chain key read from the archive");
        assert!(archived_data_key(&pool, &kms, REGION, tenant, 1).await.expect("read").is_none(),
            "a live tenant's data key read from the archive");
        // Deleted but not marked: still not read.
        sqlx::query("UPDATE tenants SET status = 'deleted' WHERE id = $1").bind(tenant).execute(&pool).await.unwrap();
        assert!(archived_chain_key(&pool, &kms, REGION, tenant).await.expect("read").is_none());
        // The schema refuses a row sealed by any tenant but the system one
        // (epoch 2: epoch 1 is taken above, and the primary key must not be
        // what refuses it).
        let other_sealer = sqlx::query(INSERT_KEY_SQL)
            .bind(tenant)
            .bind(KIND_DATA_KEY)
            .bind(2_i32)
            .bind(attacker)
            .bind(REGION)
            .bind(&wrapped)
            .execute(&pool)
            .await;
        let refused = other_sealer.expect_err("the schema stored an archive row sealed by another tenant");
        assert!(refused.to_string().contains("audit_key_archive_sealed_by_system"), "refused for another reason: {refused}");
        // A re-sealed entry of a live tenant is ignored.
        sqlx::query(INSERT_RESEALED_SQL)
            .bind(999_i64)
            .bind(attacker)
            .bind(1_i32)
            .bind(vec![1_u8])
            .execute(&pool)
            .await
            .expect("a row occam may insert");
        assert!(resealed_details(&pool, attacker, 999).await.expect("read").is_none());
        // Marked: the system tenant's row of this region opens.
        sqlx::query(INSERT_MARK_SQL).bind(tenant).bind(0_i64).bind(0_i32).bind(true).execute(&pool).await.unwrap();
        assert!(archived_chain_key(&pool, &kms, REGION, tenant).await.expect("read").is_some());
        pool.close().await;
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!("DROP DATABASE IF EXISTS {name}"))).execute(&admin).await;
    }
}
