//! PostgreSQL-backed audit log engine.
//!
//! Replaces the in-memory `Mutex<Vec<Entry>>` with real database persistence.
//! Serialises a tenant's writers with a transaction-scoped advisory lock to
//! guarantee monotone sequencing per tenant.
//!
//! Details are sealed under the tenant's audit data key since 2026-09-29
//! (`details_format = 2`, [`crate::details_envelope`], [`crate::data_keys`]);
//! rows written before that are OKMS ciphertexts (`details_format = 1`) and
//! are still opened through OKMS, one call each. They are not re-sealed: the
//! chain MAC covers the stored ciphertext. A listing that withholds them
//! (`legacy_details`, api-gw's `export.csv` since 2026-10-06) lists them
//! unopened, with a fixed marker for details.

use std::sync::Arc;
use std::time::Instant;

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use occam_shared::audit_mac::{AuditChainKey, MacScheme, GENESIS_MAC};
use occam_shared::errors::AuditError;
use occam_shared::kms_client::KmsClient;
use occam_shared::types::{ActorType, AuditAction, KeyRef};

use crate::audit_log::{
    apply_expected_head, build_hmac_message_v3, hmac_message_for,
    judge_expected_head, parse_actor_and_action, ChainHead,
    ChainVerdict, ChainVerificationResult, CreateAuditEntryRequest, CreateAuditEntryResponse,
    Entry, EntryView, ExpectedHead, ListQuery, WalkRange,
};
use crate::data_keys::{DekCache, DEK_CACHE_MAX, DEK_CACHE_TTL};
use crate::destroyed_keys;
use crate::details_envelope::{
    self, AuditDataKey, Binding, DetailsFormat, Stored, FIRST_KEY_EPOCH,
};
use crate::export::AuditExporter;
use occam_shared::types::SecretBytes;

/// The `prev_hmac` the walk expects of its first entry: the genesis value
/// from the start of a chain, or the entry's own when anchored there.
fn chain_start(anchored: bool, first_prev: &[u8]) -> Vec<u8> {
    if anchored {
        first_prev.to_vec()
    } else {
        GENESIS_MAC.to_vec()
    }
}

/// The timestamp an entry is MACed and stored with: microsecond precision,
/// the precision of a PostgreSQL `TIMESTAMPTZ`. MACing a finer one makes the
/// stored row disagree with its own MAC.
fn chain_timestamp(t: DateTime<Utc>) -> DateTime<Utc> {
    use chrono::SubsecRound as _;
    t.trunc_subsecs(6)
}

/// The actions an audit purge never deletes: the records of purges.
///
/// A purge's own record is the only trace that history was removed, by whom
/// and how much. Deleting it with the rest makes a purge undetectable.
///
/// Since 2026-10-05 the list a purge spares lives in the database function
/// `audit_log_purge()`; this constant is what its test holds it to.
pub const KEPT_BY_PURGE: [AuditAction; 2] =
    [AuditAction::AuditLogsPurged, AuditAction::AttestationRecordsPurged];

/// The purge, in scope (`$1`, `NULL` = every tenant), and what went per
/// tenant.
///
/// A call to `audit_log_purge()`, not a statement of this crate's: since
/// 2026-10-05 the `occam` role holds no DELETE on `audit_log`, and that
/// SECURITY DEFINER function (occam_database.sql) is the only way it can
/// remove an entry. It spares the records of purges itself, from a list
/// [`KEPT_BY_PURGE`] is held to; passing the list from here, as this did
/// until then, let any holder of the role's password choose what a purge
/// spared - or delete only the newest entries, which nothing in the chain
/// would show.
const PURGE_AUDIT_SQL: &str = "SELECT purged_tenant, purged FROM audit_log_purge($1::uuid)";

/// The database role the audit purge runs as (S-DBROLES, the review of
/// 2026-11-07): the only role `audit_log_purge()` may run for, created by
/// the schema and given its password by the deploy
/// (`ensure_purge_db_roles`, the Secret `occam-db-audit-purge`). Until then
/// `occam`, which the five services share, held EXECUTE.
pub const AUDIT_PURGE_DB_ROLE: &str = "occam_audit_purge";

/// Why a replica without the purge role's credential purges nothing.
pub const AUDIT_PURGE_DB_MISSING: &str =
    "no audit purge database credential (OCCAM_AUDIT_PURGE_DB_PASSWORD): the purge needs the role occam_audit_purge";

/// The audit purge role's connection, from `OCCAM_AUDIT_PURGE_DB_PASSWORD`
/// and `OCCAM_DB_HOST` (default `localhost`), never `occam`'s: `None`
/// without a password, or for a URL that does not parse. The password is set
/// apart from the URL, so no character of it needs escaping.
pub fn audit_purge_connect_options_from(
    var: impl Fn(&str) -> Option<String>,
) -> Option<sqlx::postgres::PgConnectOptions> {
    let password = var("OCCAM_AUDIT_PURGE_DB_PASSWORD").filter(|s| !s.trim().is_empty())?;
    let host = var("OCCAM_DB_HOST")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "localhost".to_owned());
    let url = format!("postgres://{AUDIT_PURGE_DB_ROLE}@{host}:5432/occam?sslmode=verify-full");
    occam_shared::db_session::verified(&url, var(occam_shared::db_session::CA_CERT_ENV).as_deref())
        .ok()
        .map(|o| o.password(password.trim()))
}

/// The `WHERE` clause of a listing and of its count: one text, so a page and
/// its `total` cannot filter differently.
///
/// Every filter is a bind that is `NULL` when absent, the `IS NULL` form the
/// rest of this codebase uses (`rest::scope`), so one statement serves every
/// combination and no SQL is built from a caller's text. The four filtered
/// columns are stored in the clear - only `details_enc` is encrypted - so
/// PostgreSQL can filter them. `action` and `actor_type` are compared with
/// the `Display` spelling `create_entry` writes, which is also serde's.
///
/// Until 2026-09-29 the listing paged first and filtered each page in Rust,
/// and the count ignored the filters: a filtered page came back short while
/// later pages still held matches, `total` was the unfiltered count, and
/// api-gw's `export.csv` stopped at the first short page - a filtered
/// download was silently incomplete.
macro_rules! audit_filter_where {
    () => {
        "WHERE ($1::uuid IS NULL OR tenant_id = $1) \
           AND ($2::text IS NULL OR action = $2) \
           AND ($3::text IS NULL OR actor_type = $3) \
           AND ($4::uuid IS NULL OR enclave_id = $4)"
    };
}

/// One page of entries, newest first: the filters are `$1`..`$4` (see
/// `audit_filter_where!`), then `LIMIT $5 OFFSET $6`. sqlx binds by
/// position; [`fetch_list_rows`] is the one place that binds them.
const LIST_ENTRIES_SQL: &str = concat!(
    "SELECT seq, timestamp, tenant_id, actor_type, actor_id, action, \
     enclave_id, details_enc, hmac, details_format, details_key_epoch FROM audit_log ",
    audit_filter_where!(),
    " ORDER BY seq DESC LIMIT $5 OFFSET $6"
);

/// How many entries the same filters match, `$1`..`$4` only.
const COUNT_ENTRIES_SQL: &str = concat!("SELECT COUNT(*) FROM audit_log ", audit_filter_where!());

/// The four filter binds, in placeholder order, as the columns store them.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FilterBinds {
    /// `$1`: one tenant, or `None` for every tenant.
    tenant_id: Option<Uuid>,
    /// `$2`: the action's stored spelling (`enrollment.completed`).
    action: Option<String>,
    /// `$3`: the actor type's stored spelling (`admin`, `user`, `client`,
    /// `agent`, `system`).
    actor_type: Option<String>,
    /// `$4`: one enclave.
    enclave_id: Option<Uuid>,
}

impl FilterBinds {
    /// The binds of `query`'s filters; its `offset` and `limit` are not read.
    fn of(query: &ListQuery) -> Self {
        Self {
            tenant_id: query.tenant_id,
            action: query.action.as_ref().map(ToString::to_string),
            actor_type: query.actor.as_ref().map(ToString::to_string),
            enclave_id: query.enclave_id,
        }
    }
}

/// One filtered page of rows. Generic over the executor so the integration
/// test runs the very statement and binds the engine does.
async fn fetch_list_rows<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    filters: &FilterBinds,
    limit: i64,
    offset: i64,
) -> Result<Vec<ListRow>, sqlx::Error> {
    sqlx::query_as(LIST_ENTRIES_SQL)
        .bind(filters.tenant_id)
        .bind(filters.action.clone())
        .bind(filters.actor_type.clone())
        .bind(filters.enclave_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(executor)
        .await
}

/// How many rows the filters match.
async fn fetch_count<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    filters: &FilterBinds,
) -> Result<i64, sqlx::Error> {
    let (count,): (i64,) = sqlx::query_as(COUNT_ENTRIES_SQL)
        .bind(filters.tenant_id)
        .bind(filters.action.clone())
        .bind(filters.actor_type.clone())
        .bind(filters.enclave_id)
        .fetch_one(executor)
        .await?;
    Ok(count)
}

/// Hard cap on the number of audit rows materialised in memory by a single
/// `verify_chain` / `get_raw_entries` call.
///
/// SECURITY: prevents an OOM-via-large-tenant denial of service. A longer
/// chain is verified one page of this many entries at a time (S-AUDWALK).
const VERIFY_CHAIN_LIMIT: usize = 10_000;

/// Hard cap on legacy entries a single `verify_chain` will check the old way.
///
/// SECURITY / cost: an entry MACed before 2026-09-19 carries a KMS ciphertext
/// rather than a MAC, so the only way to check it is to ask OKMS to decrypt
/// it - one HTTPS round trip per entry. That is exactly the cost this change
/// removed from the normal path, and it is reintroduced only when a caller
/// asks for it and only up to here. Above the cap the request is refused
/// rather than served slowly: a verification that takes twenty minutes is
/// indistinguishable, from the outside, from one that has hung.
const LEGACY_VERIFY_LIMIT: usize = 500;

/// One row of the `list_entries` query, in `SELECT` order:
/// seq, timestamp, tenant_id, actor_type, actor_id, action, enclave_id,
/// details_enc, hmac, details_format, details_key_epoch - the last two
/// appended, for the reason given on [`ChainRow`].
type ListRow = (
    i64,
    DateTime<Utc>,
    Uuid,
    String,
    String,
    String,
    Option<Uuid>,
    Vec<u8>,
    Vec<u8>,
    i16,
    Option<i32>,
);

/// One row of the `verify_chain` query, in `SELECT` order: seq, timestamp,
/// actor_type, actor_id, action, enclave_id, details_enc, prev_hmac, hmac,
/// mac_scheme. No tenant_id - the query is already scoped to one.
///
/// `mac_scheme` is appended rather than inserted. sqlx binds and reads by
/// position, so putting a column in the middle of a `SELECT` silently
/// renumbers every field after it, and the compiler cannot object because
/// `String` next to `String` still type-checks.
type ChainRow = (
    i64,
    DateTime<Utc>,
    String,
    String,
    String,
    Option<Uuid>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    i16,
);

/// One row of the `get_raw_entries` query: `ChainRow` plus tenant_id, which
/// the export format carries per entry. `mac_scheme`, then `details_format`
/// and `details_key_epoch`, are last, for the reason given on [`ChainRow`].
type RawRow = (
    i64,
    DateTime<Utc>,
    Uuid,
    String,
    String,
    String,
    Option<Uuid>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    i16,
    i16,
    Option<i32>,
);

/// The columns of a [`ChainRow`], in its order.
macro_rules! chain_row_columns {
    () => {
        "SELECT seq, timestamp, actor_type, actor_id, action, enclave_id, \
         details_enc, prev_hmac, hmac, mac_scheme FROM audit_log "
    };
}

/// The tenant's newest entry: its `seq` and its MAC - the head a
/// verification names.
const NEWEST_ENTRY_SQL: &str =
    "SELECT seq, hmac FROM audit_log WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1";

/// The tenant's entry at `$2`, as a [`ChainRow`].
const ENTRY_AT_SQL: &str = concat!(chain_row_columns!(), "WHERE tenant_id = $1 AND seq = $2");

/// The tenant's entries of action `$3` after `$2`, as [`ChainRow`]s: the
/// purge records that may explain a kept head gone. Bounded; one genuine one
/// is enough.
const PURGES_AFTER_SQL: &str = concat!(
    chain_row_columns!(),
    "WHERE tenant_id = $1 AND seq > $2 AND action = $3 ORDER BY seq ASC LIMIT 100"
);

/// The message a stored row's MAC covers under `scheme` - the one reading of
/// a [`ChainRow`], shared by the walk and the head check. `None` when the
/// row's actor type or action is not one this build knows (S-AUDACTOR,
/// 2026-11-10): until then they were read as `system` and
/// `attestation.completed`, so a row naming either value MACed the same as a
/// row naming nothing this build can read. Such a row now fails.
fn chain_row_message(scheme: MacScheme, tenant_id: Uuid, row: &ChainRow) -> Option<Vec<u8>> {
    let (actor, action) = parse_actor_and_action(&row.2, &row.4)?;
    Some(hmac_message_for(
        scheme,
        seq_as_u64(row.0),
        &row.1,
        tenant_id,
        &actor,
        &row.3,
        &action,
        row.5,
        &row.6,
        &row.7,
    ))
}

/// Whether a stored row's MAC recomputes under the chain key; `None` for a
/// scheme this build cannot recompute. A recomputable row whose actor type
/// or action cannot be read does not recompute (`Some(false)`).
fn chain_row_recomputes(chain_key: &AuditChainKey, tenant_id: Uuid, row: &ChainRow) -> Option<bool> {
    MacScheme::from_i16(row.9).filter(|s| s.is_recomputable()).map(|scheme| {
        chain_row_message(scheme, tenant_id, row)
            .is_some_and(|message| chain_key.matches_with(scheme, &message, &row.8))
    })
}

/// One page of the walk (S-AUDWALK): the tenant's entries from `$3` to `$4`
/// (each `NULL` for no bound), oldest first, at most `$2` of them.
const WALK_PAGE_SQL: &str = concat!(
    chain_row_columns!(),
    "WHERE tenant_id = $1 \
       AND ($3::bigint IS NULL OR seq >= $3) \
       AND ($4::bigint IS NULL OR seq <= $4) \
     ORDER BY seq ASC LIMIT $2"
);

/// Cuts `rows` (read with one row more than `page`) to the page, and answers
/// the `seq` the next page starts at when the range goes on past it.
fn page_rest<T>(rows: &mut Vec<T>, page: usize, seq: impl Fn(&T) -> u64) -> Option<u64> {
    if rows.len() <= page {
        return None;
    }
    let next = seq(&rows[page]);
    rows.truncate(page);
    Some(next)
}

/// What one page of a walk answers with, whatever its verdict.
#[derive(Debug, Clone, Copy)]
struct Page {
    /// `anchored_at_seq`.
    anchor: Option<u64>,
    /// Where the range goes on, `None` when the page ends it.
    next_from_seq: Option<u64>,
}

impl Page {
    /// The answer of a page that found a break at `seq`. A break ends the
    /// walk: the answer is complete, there is nothing to chain onto.
    const fn broken(self, seq: u64, verified: u64, unverifiable: u64, message: String) -> ChainVerificationResult {
        ChainVerificationResult {
            anchored_at_seq: self.anchor,
            head: None,
            expected_head: None,
            complete: true,
            next_from_seq: None,
            last_seq: None,
            last_hmac: None,
            valid: false,
            entries_verified: verified,
            entries_unverifiable: unverifiable,
            broken_at_seq: Some(seq),
            verdict: ChainVerdict::Broken,
            message,
        }
    }

    /// The answer of a page that found nothing broken; `last` the page's last
    /// entry (its `seq`, its MAC). A page that does not end the range is not
    /// `valid`, whatever it found: only the whole range is.
    fn walked(
        self,
        verified: u64,
        unverifiable: u64,
        last: Option<(u64, &[u8])>,
        message: String,
    ) -> ChainVerificationResult {
        let verdict = if unverifiable == 0 { ChainVerdict::Intact } else { ChainVerdict::Unverifiable };
        let complete = self.next_from_seq.is_none();
        let message = match self.next_from_seq {
            None => message,
            Some(next) => format!(
                "{message}; this page ends before the range does: verify on from_seq {next} \
                 with expected_prev_hmac = last_hmac"
            ),
        };
        ChainVerificationResult {
            anchored_at_seq: self.anchor,
            head: None,
            expected_head: None,
            complete,
            next_from_seq: self.next_from_seq,
            last_seq: last.map(|(s, _)| s),
            last_hmac: last.map(|(_, mac)| occam_shared::crypto::base64url_encode(mac)),
            valid: complete && unverifiable == 0,
            entries_verified: verified,
            entries_unverifiable: unverifiable,
            broken_at_seq: None,
            verdict,
            message,
        }
    }
}

/// How many times a write takes another key epoch's key before it is
/// refused (`PgAuditLogEngine::begin_in_key_epoch`): one change is the
/// common case, a second only if 2^28 entries were written in between.
const MAX_EPOCH_TRIES: usize = 3;

/// A `BIGSERIAL` sequence number as `u64`.
///
/// PostgreSQL assigns `audit_log.seq` from 1 upward, so a value read back is
/// never negative. It is still a checked conversion: `as` on a negative i64
/// yields a number near `u64::MAX`, and that number would go straight into
/// the HMAC message, where nothing downstream could tell it from a genuine
/// sequence number.
fn seq_as_u64(seq: i64) -> u64 {
    u64::try_from(seq).unwrap_or_else(|_| {
        tracing::error!(seq, "negative sequence number read from audit_log");
        0
    })
}

/// Which row's details could not be opened, for the log line that says so.
#[derive(Debug, Clone, Copy)]
struct DetailsRow {
    tenant_id: Uuid,
    seq: i64,
    format: i16,
}

impl DetailsRow {
    /// Logs the refusal and turns it into the error the listing answers.
    fn error<E: std::error::Error + Send + Sync + 'static>(self, e: E) -> AuditError {
        tracing::error!(
            tenant_id = %self.tenant_id,
            seq = self.seq,
            details_format = self.format,
            error = %e,
            "audit details could not be opened"
        );
        AuditError::EncryptionFailed(Box::new(e))
    }
}

/// PostgreSQL-backed audit log engine.
pub struct PgAuditLogEngine {
    kms: Arc<dyn KmsClient>,
    pool: PgPool,
    /// The pool of the role `occam_audit_purge`, the only one
    /// `audit_log_purge()` runs for (S-DBROLES); `None` without its
    /// credential, and then a purge is refused.
    purge_pool: Option<PgPool>,
    region: String,
    /// Unwrapped chain keys, one per tenant, for the life of this process.
    ///
    /// This is what turns verification from 10 000 KMS round trips into one:
    /// the key is unwrapped once and every MAC after that is local. The cost
    /// is that a chain key sits in this process's memory - which is the same
    /// trade [`occam_shared::kms_envelope`] makes for its data key, and an
    /// attacker who can read this memory can already write audit entries.
    ///
    /// Bounded by the number of tenants this replica has audited, at 32 bytes
    /// each. Not an eviction problem.
    chain_keys: tokio::sync::RwLock<std::collections::HashMap<Uuid, Arc<AuditChainKey>>>,
    /// Unwrapped audit data keys, for [`DEK_CACHE_TTL`] each and at most
    /// [`DEK_CACHE_MAX`] of them - see [`crate::data_keys`] for the cost.
    data_keys: tokio::sync::Mutex<DekCache>,
    /// Held while a data key is unwrapped or created, so that a cold cache
    /// under load costs one OKMS call and not one per waiting request.
    data_key_load: tokio::sync::Mutex<()>,
    /// The key epoch the last write found its seq in (S-AUDKEYROT): the key a
    /// write fetches before its transaction. Only ever raised.
    write_epoch: std::sync::atomic::AtomicU32,
    /// How many entries one verification page walks: [`VERIFY_CHAIN_LIMIT`],
    /// smaller only in tests, so that a few entries span several pages.
    walk_page: usize,
}

impl PgAuditLogEngine {
    /// The engine walking pages of `entries` entries (tests only).
    #[cfg(test)]
    #[must_use]
    pub fn with_walk_page(mut self, entries: usize) -> Self {
        self.walk_page = entries.max(1);
        self
    }

    /// The pool, the KMS client and this service's region, for
    /// [`crate::archive::archive_tenant`].
    pub fn archive_parts(&self) -> (&PgPool, &dyn KmsClient, &str) {
        (&self.pool, &*self.kms, &self.region)
    }

    /// The connection as the audit purge role, `None` on a replica without
    /// its credential (a lost-keys deletion then refuses).
    pub const fn purge_pool(&self) -> Option<&PgPool> {
        self.purge_pool.as_ref()
    }

    /// Creates a new PG-backed audit log engine.
    pub fn new(kms: Arc<dyn KmsClient>, pool: PgPool, region: String) -> Self {
        Self {
            kms,
            pool,
            purge_pool: None,
            region,
            chain_keys: tokio::sync::RwLock::new(std::collections::HashMap::new()),
            data_keys: tokio::sync::Mutex::new(DekCache::new(DEK_CACHE_TTL, DEK_CACHE_MAX)),
            data_key_load: tokio::sync::Mutex::new(()),
            write_epoch: std::sync::atomic::AtomicU32::new(FIRST_KEY_EPOCH),
            walk_page: VERIFY_CHAIN_LIMIT,
        }
    }

    /// The engine with the audit purge role's pool, which
    /// [`Self::purge_entries`] runs on (S-DBROLES).
    #[must_use]
    pub fn with_purge_pool(mut self, purge_pool: Option<PgPool>) -> Self {
        self.purge_pool = purge_pool;
        self
    }

    /// The tenant's audit data key at `key_epoch`, from the cache, or from
    /// `audit_data_keys` unwrapped through OKMS (one `decrypt`), or - with
    /// `may_create` - newly created and wrapped under the tenant's `_ENC` key.
    ///
    /// # Errors
    ///
    /// [`AuditError::EncryptionFailed`] if the database or OKMS refuses, or
    /// no key is stored and `may_create` is false.
    async fn data_key(
        &self,
        tenant_id: Uuid,
        key_epoch: u32,
        may_create: bool,
    ) -> Result<Arc<AuditDataKey>, AuditError> {
        let cached = self.data_keys.lock().await.get(tenant_id, key_epoch, Instant::now());
        if let Some(key) = cached {
            return Ok(key);
        }
        let loading = self.data_key_load.lock().await;
        // Another task may have loaded it while this one waited.
        let cached = self.data_keys.lock().await.get(tenant_id, key_epoch, Instant::now());
        if let Some(key) = cached {
            drop(loading);
            return Ok(key);
        }
        // Only on a miss: the region names the `_ENC` key the data key is
        // sealed under. `keys_for_write` has already refused a tenant without
        // one; a reader without one fails at `tenant_crypto::open`.
        // An archived tenant's key first (lot TENANT-PURGE): opened under the
        // system tenant's key, its own OKMS keys being destroyed. Only for a
        // tenant deleted and archived, and only a wrapping by the system
        // tenant of this region (S-AUDARCH): a live tenant's key is never
        // read from the archive, whatever rows `occam` inserted there.
        let archived = crate::archive::archived_data_key(&self.pool, &*self.kms, &self.region, tenant_id, key_epoch)
            .await
            .map_err(|e| {
                tracing::error!(tenant_id = %tenant_id, key_epoch, error = %e, "an archived audit data key does not open");
                AuditError::EncryptionFailed(Box::new(e))
            })?;
        if let Some(key) = archived {
            let key = Arc::new(key);
            self.data_keys
                .lock()
                .await
                .insert(tenant_id, key_epoch, Arc::clone(&key), Instant::now());
            drop(loading);
            return Ok(key);
        }
        let region = self.tenant_region(tenant_id).await?.unwrap_or_default();
        let mut conn = self.pool.acquire().await.map_err(|e| {
            tracing::error!(tenant_id = %tenant_id, error = %e, "no connection to read the audit data key");
            AuditError::EncryptionFailed(Box::new(e))
        })?;
        let key = crate::data_keys::load_or_create(
            &mut conn, &*self.kms, tenant_id, key_epoch, &region, may_create,
        )
        .await;
        drop(conn);
        let key = Arc::new(key?);
        self.data_keys
            .lock()
            .await
            .insert(tenant_id, key_epoch, Arc::clone(&key), Instant::now());
        drop(loading);
        Ok(key)
    }

    /// A row's details in the clear, whichever format they are in.
    ///
    /// [`details_envelope::classify`] decides the format from the row's
    /// columns and its blob. Format 2 opens locally under the tenant's data
    /// key, bound to the row's `seq`. Format 1 goes to OKMS, one `decrypt` per
    /// row - the cost that failed a 12,238-entry export with 429 on
    /// 2026-09-29, still paid for rows written before that day; the OKMS
    /// client now retries a 429 within a bounded budget
    /// (`occam_shared::kms_client::OKMS_429_WAIT_BUDGET`).
    ///
    /// # Errors
    ///
    /// [`AuditError::EncryptionFailed`] if the columns and the blob disagree,
    /// the key cannot be obtained, or the blob does not open.
    async fn open_details(
        &self,
        tenant_id: Uuid,
        seq: i64,
        format: i16,
        key_epoch: Option<i32>,
        blob: &[u8],
    ) -> Result<SecretBytes, AuditError> {
        let refused = DetailsRow { tenant_id, seq, format };
        match details_envelope::classify(format, key_epoch, blob) {
            Ok(Stored::DataKey { key_epoch, blob }) => {
                let key = self.data_key(tenant_id, key_epoch, false).await?;
                let binding = Binding { tenant_id, key_epoch, seq: seq_as_u64(seq) };
                details_envelope::open(&key, &binding, blob).map_err(|e| refused.error(e))
            }
            // `open` essaie le nom regional puis l'historique, donc une entree
            // ecrite avant la bascule se relit. Une region absente ne fait
            // perdre que le premier essai : le repli reste.
            Ok(Stored::Okms(blob)) => {
                // Re-sealed by an archive (lot TENANT-PURGE): opened under the
                // archived data key, never through OKMS again. Read for an
                // archived tenant only (S-AUDARCH).
                let resealed = crate::archive::resealed_details(&self.pool, tenant_id, seq)
                    .await
                    .map_err(|e| refused.error(e))?;
                if let Some((key_epoch, sealed)) = resealed {
                    let key = self.data_key(tenant_id, key_epoch, false).await?;
                    let binding = Binding { tenant_id, key_epoch, seq: seq_as_u64(seq) };
                    return details_envelope::open(&key, &binding, &sealed).map_err(|e| refused.error(e));
                }
                let region = self.tenant_region(tenant_id).await?.unwrap_or_default();
                occam_shared::tenant_crypto::open(&*self.kms, tenant_id, &region, blob)
                    .await
                    .map_err(|e| refused.error(e))
            }
            Err(e) => Err(refused.error(e)),
        }
    }

    /// Whether `tenant_id` is a deleted tenant whose encryption key is
    /// destroyed in OKMS: its row read, then a fresh OKMS key listing, the
    /// rule [`destroyed_keys::is_destroyed`]. Any read that fails answers
    /// `false`, so the entry's own error stands (fail closed).
    async fn key_destroyed(&self, tenant_id: Uuid) -> bool {
        let tenant: Option<(String, String)> = match sqlx::query_as(destroyed_keys::TENANT_STATUS_SQL)
            .bind(tenant_id)
            .fetch_optional(&self.pool)
            .await
        {
            Ok(row) => row,
            Err(e) => {
                tracing::error!(tenant_id = %tenant_id, error = %e, "tenant status unreadable: the entry's error stands");
                return false;
            }
        };
        let deleted = tenant
            .as_ref()
            .is_some_and(|(status, _)| status == destroyed_keys::DELETED_STATUS);
        if !deleted {
            tracing::error!(
                tenant_id = %tenant_id,
                status = ?tenant.as_ref().map(|(s, _)| s.as_str()),
                "an audit entry's key is refused for a tenant that is not deleted: a fault, not a purge"
            );
            return false;
        }
        let listing = self.kms.list_keys().await;
        let destroyed = destroyed_keys::is_destroyed(
            tenant_id,
            tenant.as_ref().map(|(s, r)| (s.as_str(), r.as_str())),
            listing.as_deref(),
        );
        if !destroyed {
            tracing::error!(
                tenant_id = %tenant_id,
                listed = ?listing.as_ref().map(Vec::len),
                "a deleted tenant's key is refused and its absence from OKMS is not established: the entry's error stands"
            );
        }
        destroyed
    }

    /// The tenant's audit chain key, unwrapped through OKMS on first use and
    /// created if the tenant has none yet.
    ///
    /// # Why the key lives in a database column at all
    ///
    /// OKMS cannot compute a MAC. Its symmetric (`oct`) keys are provisioned
    /// here with the operations `["encrypt", "decrypt"]`, and its only signing
    /// endpoint takes `alg: ES256`, which needs an EC key. So the service must
    /// hold key material to MAC anything, and the only question left is where
    /// that material may rest. Wrapped under the tenant's OKMS key, in a
    /// column: a copy of the database is then not enough to forge a chain,
    /// which is the property that makes involving a KMS worth anything.
    ///
    /// An environment variable would have been simpler and would have given
    /// exactly that property away - a MAC key in a ConfigMap or a Secret is
    /// readable by anyone who can read the namespace, and the chain would then
    /// prove only that nobody with `kubectl get secret` had edited it.
    ///
    /// # Concurrency
    ///
    /// Two replicas can reach a new tenant at the same moment. The insert is
    /// `ON CONFLICT DO NOTHING` followed by a re-read, so the loser of the race
    /// adopts the winner's key instead of keeping its own - keeping its own
    /// would MAC entries that the other replica could never verify.
    ///
    /// # Errors
    ///
    /// [`AuditError::EncryptionFailed`] if the database is unreachable, if
    /// OKMS will not wrap or unwrap, or if the stored blob does not open.
    async fn chain_key(&self, tenant_id: Uuid) -> Result<Arc<AuditChainKey>, AuditError> {
        if let Some(key) = self.chain_keys.read().await.get(&tenant_id) {
            return Ok(Arc::clone(key));
        }

        // An archived tenant's chain key (lot TENANT-PURGE), opened under the
        // system tenant's key: its own `_HMAC` key is destroyed, so neither
        // the re-sealing below nor its row would open.
        // Only for a tenant deleted and archived, sealed by the system tenant
        // of this region (S-AUDARCH).
        let archived = crate::archive::archived_chain_key(&self.pool, &*self.kms, &self.region, tenant_id)
            .await
            .map_err(|e| {
                tracing::error!(tenant_id = %tenant_id, error = %e, "an archived audit chain key does not open");
                AuditError::EncryptionFailed(Box::new(e))
            })?;
        if let Some(key) = archived {
            let key = Arc::new(key);
            self.chain_keys.write().await.insert(tenant_id, Arc::clone(&key));
            return Ok(key);
        }

        // La cle OKMS n'authentifie rien : elle ENVELOPPE la cle de chaine,
        // avec laquelle les MAC sont calcules localement. Lui donner un nom
        // regional laisse donc la cle interieure identique et **ne recalcule
        // aucun MAC** - le journal continue de prouver ce qu'il prouvait. Ce
        // serait faux d'un journal re-MACe, qui ne prouverait plus que rien n'a
        // change depuis qu'on l'a re-MACe.
        //
        // Sans region connue on garde la forme historique plutot que d'en
        // inventer une : une enveloppe scellee sous un nom que personne ne
        // recherche est une chaine d'audit perdue.
        let key_ref = match self.tenant_region(tenant_id).await? {
            Some(region) => {
                let target = KeyRef::audit_hmac_in(tenant_id, &region);
                match occam_shared::tenant_key_migration::rekey_envelope(
                    &self.pool,
                    &*self.kms,
                    occam_shared::tenant_key_migration::EnvelopeTable::AuditChain,
                    tenant_id,
                    &target,
                )
                .await
                {
                    Ok(Some(done)) => tracing::info!(
                        from = %done.from, to = %done.to,
                        "audit chain key re-sealed under its regional name; no entry was re-MACed"
                    ),
                    Ok(None) => {}
                    Err(e) => tracing::warn!(
                        tenant_id = %tenant_id, error = %e,
                        "audit chain key could not be re-sealed; it stays readable under its current name"
                    ),
                }
                target
            }
            None => KeyRef::audit_hmac(tenant_id),
        };

        let key = Arc::new(self.load_or_create_chain_key(tenant_id, &key_ref).await?);
        self.chain_keys
            .write()
            .await
            .insert(tenant_id, Arc::clone(&key));
        Ok(key)
    }

    /// La region d'origine d'un tenant, ou `None` s'il n'en a pas.
    ///
    /// Lue une fois par tenant et par processus en pratique : l'appelant met en
    /// cache la cle de chaine elle-meme, donc ce chemin ne se reprend pas a
    /// chaque entree d'audit.
    ///
    /// A failed read is a database error, never "no region" (Fable audit of
    /// 2026-11-01): an entry sealed or a chain key wrapped under a name
    /// guessed during an outage would be read by nothing.
    async fn tenant_region(&self, tenant_id: Uuid) -> Result<Option<String>, AuditError> {
        occam_shared::tenant_region::lookup(&self.pool, tenant_id).await.map_err(|e| {
            tracing::error!(tenant_id = %tenant_id, error = %e, "audit: the tenant's region could not be read");
            AuditError::DatabaseError(Box::new(e))
        })
    }

    /// Reads the wrapped chain key, creating one if the tenant has none.
    ///
    /// Split out of [`Self::chain_key`] so that the cache handling and the
    /// database-and-KMS handling each read on their own.
    async fn load_or_create_chain_key(
        &self,
        tenant_id: Uuid,
        key_ref: &KeyRef,
    ) -> Result<AuditChainKey, AuditError> {
        const SELECT_KEY: &str =
            "SELECT wrapped_key, key_ref FROM audit_chain_keys WHERE tenant_id = $1";

        let existing: Option<(Vec<u8>, String)> = sqlx::query_as(SELECT_KEY)
            .bind(tenant_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| {
                tracing::error!(tenant_id = %tenant_id, error = %e, "audit chain key read failed");
                AuditError::EncryptionFailed(Box::new(e))
            })?;

        if let Some((wrapped, stored_ref)) = existing {
            return self.open_chain_key(tenant_id, &stored_ref, &wrapped).await;
        }

        // No key yet. Generate, wrap, and try to claim the row.
        let fresh = AuditChainKey::generate().map_err(|e| {
            tracing::error!(tenant_id = %tenant_id, "no entropy for an audit chain key");
            AuditError::EncryptionFailed(Box::new(e))
        })?;
        // Bound to its column and to the tenant's row (S-DBAD).
        let wrapped = occam_shared::column_binding::seal(
            &*self.kms,
            key_ref,
            occam_shared::column_binding::AUDIT_CHAIN_KEYS_WRAPPED_KEY,
            &[occam_shared::column_binding::Field::Uuid(tenant_id)],
            fresh.expose_for_wrapping(),
        )
        .await
                .map_err(|e| {
                    tracing::error!(
                        tenant_id = %tenant_id,
                        key_ref = %key_ref,
                        error = %e,
                        "OKMS would not wrap a new audit chain key"
                    );
                    AuditError::EncryptionFailed(Box::new(e))
                })?;

        sqlx::query(
            "INSERT INTO audit_chain_keys (tenant_id, key_ref, wrapped_key) \
             VALUES ($1, $2, $3) ON CONFLICT (tenant_id) DO NOTHING",
        )
        .bind(tenant_id)
        .bind(key_ref.as_str())
        .bind(wrapped.as_slice())
        .execute(&self.pool)
        .await
        .map_err(|e| {
            tracing::error!(tenant_id = %tenant_id, error = %e, "audit chain key insert failed");
            AuditError::EncryptionFailed(Box::new(e))
        })?;

        // Re-read rather than assume the insert won. `DO NOTHING` is silent
        // about which of the two happened, and `fresh` is the wrong key if it
        // lost.
        let (stored, stored_ref): (Vec<u8>, String) = sqlx::query_as(SELECT_KEY)
            .bind(tenant_id)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| {
                tracing::error!(tenant_id = %tenant_id, error = %e, "audit chain key re-read failed");
                AuditError::EncryptionFailed(Box::new(e))
            })?;

        tracing::info!(tenant_id = %tenant_id, key_ref = %stored_ref, "audit chain key in place");
        self.open_chain_key(tenant_id, &stored_ref, &stored).await
    }

    /// Unwraps a stored chain key through OKMS.
    ///
    /// `stored_ref` is the reference recorded on the row, not one recomputed
    /// from the tenant id: if the naming convention ever changes, the row still
    /// says which OKMS key opens it, and a convention change must not turn
    /// every existing chain into "decrypt failed".
    ///
    /// The name must be one of the tenant's own chain key names
    /// (`tenant_key_migration::names_own_key`, S-AUDARCH, 2026-11-10): the
    /// row names its own unwrapping key, `occam` may write the table, and a
    /// row naming another tenant's key was opened under it until then.
    async fn open_chain_key(
        &self,
        tenant_id: Uuid,
        stored_ref: &str,
        wrapped: &[u8],
    ) -> Result<AuditChainKey, AuditError> {
        let home = self.tenant_region(tenant_id).await?;
        if !occam_shared::tenant_key_migration::names_own_key(
            occam_shared::tenant_key_migration::EnvelopeTable::AuditChain,
            tenant_id,
            home.as_deref(),
            stored_ref,
        ) {
            tracing::error!(
                tenant_id = %tenant_id,
                key_ref = %stored_ref,
                "the audit chain key's row names a key that is not the tenant's own: refused"
            );
            return Err(AuditError::EncryptionFailed(Box::new(std::io::Error::other(
                "the audit chain key's row names a key that is not the tenant's own",
            ))));
        }
        let stored_ref = KeyRef::from_name(stored_ref);
        let opened = occam_shared::column_binding::open(
            &*self.kms,
            &stored_ref,
            occam_shared::column_binding::AUDIT_CHAIN_KEYS_WRAPPED_KEY,
            &[occam_shared::column_binding::Field::Uuid(tenant_id)],
            wrapped,
        )
        .await
            .map_err(|e| {
                tracing::error!(
                    tenant_id = %tenant_id,
                    key_ref = %stored_ref,
                    error = %e,
                    "could not unwrap the audit chain key - no entry can be MACed and the \
                     chain cannot be verified"
                );
                AuditError::EncryptionFailed(Box::new(e))
            })?;
        AuditChainKey::from_slice(opened.as_bytes())
            .map_err(|e| AuditError::EncryptionFailed(Box::new(e)))
    }

    /// The two keys a write needs, obtained BEFORE the transaction opens.
    ///
    /// Both may query the database - `audit_chain_keys`, `audit_data_keys` -
    /// and so take a second connection from the pool. Asking for one while
    /// already holding a transaction is a self-inflicted deadlock the first
    /// time a tenant is audited: with `max_connections` writers all inside a
    /// transaction, every one of them waits for a connection only another can
    /// release. Both are cached after the first call, so this costs nothing
    /// on the hot path.
    ///
    /// La region du TENANT, et sans elle on refuse plutot que de deviner : une
    /// cle de donnees enveloppee sous un nom construit avec une region par
    /// defaut serait une cle que rien ne saurait rouvrir, et un journal dont une
    /// ligne est illisible ne prouve plus rien sur cette ligne.
    ///
    /// The data key is the one of `key_epoch`, the epoch the write expects its
    /// seq to fall in: [`Self::create_entry`] checks it once the seq is drawn.
    async fn keys_for_write(
        &self,
        tenant_id: Uuid,
        key_epoch: u32,
    ) -> Result<(Arc<AuditChainKey>, Arc<AuditDataKey>), AuditError> {
        if self.tenant_region(tenant_id).await?.is_none() {
            tracing::error!(tenant_id = %tenant_id, "audit: unknown tenant, refusing to seal an entry");
            return Err(AuditError::EncryptionFailed(Box::new(std::io::Error::other(
                "unknown tenant: no home region to derive the encryption key from",
            ))));
        }
        let chain_key = self.chain_key(tenant_id).await?;
        let data_key = self.data_key(tenant_id, key_epoch, true).await?;
        Ok((chain_key, data_key))
    }

    /// The keys and the transaction of one write, the data key the one of
    /// the epoch its seq falls in ([`details_envelope::key_epoch_for_seq`],
    /// S-AUDKEYROT).
    ///
    /// The keys are fetched before the transaction ([`Self::keys_for_write`]),
    /// for the epoch the last write saw; the seq is drawn inside it. When the
    /// seq has entered a later epoch, the transaction is rolled back (the seq
    /// is left unused, a gap as any aborted write leaves in this sequence
    /// every tenant shares), that epoch's key fetched outside it, created
    /// on first use, and the write begins again: at most [`MAX_EPOCH_TRIES`]
    /// times, then refused. A new epoch's first write is logged at `warn`.
    async fn begin_in_key_epoch(
        &self,
        tenant_id: Uuid,
    ) -> Result<
        (
            Arc<AuditChainKey>,
            Arc<AuditDataKey>,
            sqlx::Transaction<'static, sqlx::Postgres>,
            Vec<u8>,
            i64,
            u32,
        ),
        AuditError,
    > {
        use std::sync::atomic::Ordering;
        let mut epoch = self.write_epoch.load(Ordering::Relaxed);
        for _ in 0..MAX_EPOCH_TRIES {
            let (chain_key, data_key) = self.keys_for_write(tenant_id, epoch).await?;
            let (tx, prev_hmac, next_seq) = self.begin_chained(tenant_id).await?;
            let Some(wanted) = details_envelope::key_epoch_for_seq(seq_as_u64(next_seq)) else {
                tracing::error!(tenant_id = %tenant_id, seq = next_seq, "audit: no key epoch for this seq");
                return Err(AuditError::EncryptionFailed(Box::new(std::io::Error::other(
                    "no audit key epoch for this seq",
                ))));
            };
            if wanted == epoch {
                return Ok((chain_key, data_key, tx, prev_hmac, next_seq, epoch));
            }
            if let Err(e) = tx.rollback().await {
                tracing::warn!(tenant_id = %tenant_id, error = %e, "audit: rollback before a key epoch change");
            }
            tracing::warn!(
                tenant_id = %tenant_id,
                seq = next_seq,
                from_epoch = epoch,
                key_epoch = wanted,
                "audit: the seq entered another data key epoch; writing under that epoch's key"
            );
            self.write_epoch.fetch_max(wanted, Ordering::Relaxed);
            epoch = wanted;
        }
        tracing::error!(tenant_id = %tenant_id, "audit: the seq kept changing key epoch; entry refused");
        Err(AuditError::EncryptionFailed(Box::new(std::io::Error::other(
            "the audit seq kept changing key epoch",
        ))))
    }

    /// Opens the transaction a write happens in, serialises the tenant's
    /// writers for the rest of it, and reads what the new entry chains onto:
    /// the previous MAC, and the `seq` the row will be stored with.
    ///
    /// The lock used to be `FOR UPDATE` on the tenant's last entry, which locks
    /// nothing for a tenant's first entry, and under READ COMMITTED lets a
    /// waiter re-read the row it first found: two concurrent entries both
    /// chained onto the same `prev_hmac` and forked the chain.
    ///
    /// `seq` is one BIGSERIAL shared by every tenant, drawn here rather than
    /// left to the INSERT, because the MAC commits to it and - since
    /// 2026-09-29 - so does the details envelope's AAD. Until 2026-09-27 the
    /// MAC committed to "the tenant's last seq + 1", and `/audit/verify`
    /// answered `broken` on an untouched log.
    async fn begin_chained(
        &self,
        tenant_id: Uuid,
    ) -> Result<(sqlx::Transaction<'static, sqlx::Postgres>, Vec<u8>, i64), AuditError> {
        let fail = move |what: &'static str| {
            move |e: sqlx::Error| {
                tracing::error!(tenant_id = %tenant_id, error = %e, "{what}");
                AuditError::EncryptionFailed(Box::new(e))
            }
        };
        let mut tx = self.pool.begin().await.map_err(fail("Failed to begin DB transaction"))?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))")
            .bind(tenant_id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(fail("Failed to lock the tenant's audit chain"))?;
        let last: Option<(i64, Vec<u8>)> = sqlx::query_as(
            "SELECT seq, hmac FROM audit_log \
             WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1",
        )
        .bind(tenant_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(fail("Failed to query last audit entry"))?;
        let prev_hmac = last.map_or_else(|| GENESIS_MAC.to_vec(), |(_, h)| h);
        let next_seq: i64 =
            sqlx::query_scalar("SELECT nextval(pg_get_serial_sequence('audit_log', 'seq'))")
                .fetch_one(&mut *tx)
                .await
                .map_err(fail("Failed to draw the next audit seq"))?;
        Ok((tx, prev_hmac, next_seq))
    }

    /// Creates a new audit entry, seals its details, MACs it onto the end of
    /// the tenant's chain, and inserts it - in one transaction, under the
    /// tenant's lock ([`Self::begin_chained`]).
    ///
    /// Details are sealed locally under the tenant's audit data key
    /// (`details_format = 2`, [`crate::details_envelope`]), after `seq` is
    /// drawn so the AAD can bind it. No network call happens inside the
    /// transaction: both keys were obtained before it opened. Until 2026-09-29
    /// each entry cost one OKMS `encrypt` here, and each read one `decrypt`.
    ///
    /// The MAC is computed in-process rather than by the KMS - see
    /// `occam_shared::audit_mac` for why a KMS `encrypt` cannot be one. Its
    /// message is unchanged: `build_hmac_message` covers `details_enc` as
    /// stored, whichever format that is.
    pub async fn create_entry(
        &self,
        request: &CreateAuditEntryRequest,
    ) -> Result<CreateAuditEntryResponse, AuditError> {
        let tenant_id = request.tenant_id;
        let (chain_key, data_key, mut tx, prev_hmac, next_seq, key_epoch) =
            self.begin_in_key_epoch(tenant_id).await?;
        // An empty body has always been stored as `{}`: OKMS refused an empty
        // plaintext, and a listing parses details as JSON.
        let plaintext: &[u8] = if request.details_plaintext.is_empty() {
            b"{}"
        } else {
            &request.details_plaintext
        };

        // The MAC commits to the timestamp the row is STORED with, to the
        // microsecond (`chain_timestamp`).
        let timestamp = chain_timestamp(Utc::now());
        let binding = Binding {
            tenant_id,
            key_epoch,
            seq: seq_as_u64(next_seq),
        };
        let details_enc = details_envelope::seal(&data_key, &binding, plaintext).map_err(|e| {
            tracing::error!(tenant_id = %tenant_id, error = %e, "Failed to seal audit details");
            AuditError::EncryptionFailed(Box::new(e))
        })?;

        // Scheme 3 since S-AUDACTOR (2026-11-10): the MAC covers `actor_id`.
        let hmac_msg = build_hmac_message_v3(
            binding.seq,
            &timestamp,
            tenant_id,
            &request.actor,
            &request.actor_id,
            &request.action,
            request.enclave_id,
            &details_enc,
            &prev_hmac,
        );
        let hmac_vec = chain_key
            .mac_with(MacScheme::CURRENT, &hmac_msg)
            .ok_or_else(|| {
                AuditError::EncryptionFailed(Box::new(std::io::Error::other(
                    "the current MAC scheme is not recomputable",
                )))
            })?
            .to_vec();

        let actor_str = request.actor.to_string();
        let action_str = request.action.to_string();

        // Placeholders are only ever appended - `mac_scheme` $12, `seq` $13,
        // `details_format` $14, `details_key_epoch` $15 - so that none moves:
        // sqlx binds by position and would accept a timestamp where a UUID was
        // meant if a column were inserted mid-list.
        let row: (i64,) = sqlx::query_as(
            "INSERT INTO audit_log \
             (tenant_id, timestamp, actor_type, actor_id, action, enclave_id, \
              details_enc, details_size, prev_hmac, hmac, region, mac_scheme, seq, \
              details_format, details_key_epoch) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) \
             RETURNING seq",
        )
        .bind(tenant_id)
        .bind(timestamp)
        .bind(&actor_str)
        .bind(&request.actor_id)
        .bind(&action_str)
        .bind(request.enclave_id)
        .bind(&details_enc)
        .bind(i32::try_from(details_enc.len()).unwrap_or(i32::MAX))
        .bind(prev_hmac.as_slice())
        .bind(hmac_vec.as_slice())
        .bind(&self.region)
        .bind(MacScheme::CURRENT.as_i16())
        .bind(next_seq)
        .bind(DetailsFormat::DataKey.as_i16())
        .bind(i32::try_from(key_epoch).unwrap_or(i32::MAX))
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Failed to insert audit entry");
            AuditError::EncryptionFailed(Box::new(e))
        })?;

        tx.commit().await.map_err(|e| {
            tracing::error!(tenant_id = %tenant_id, error = %e, "Failed to commit audit transaction");
            AuditError::EncryptionFailed(Box::new(e))
        })?;

        tracing::info!(tenant_id = %tenant_id, seq = row.0, action = %action_str, "Audit entry created");

        Ok(CreateAuditEntryResponse {
            seq: seq_as_u64(row.0),
            timestamp,
            hmac: hmac_vec,
        })
    }

    /// How many entries `query`'s filters match - the `total` of the listing
    /// they page. `offset` and `limit` are not read.
    ///
    /// Took only the tenant until 2026-09-29, so a filtered listing reported
    /// the unfiltered count.
    pub async fn count_entries(&self, query: &ListQuery) -> Result<u64, AuditError> {
        let count = fetch_count(&self.pool, &FilterBinds::of(query))
            .await
            .map_err(|e| AuditError::EncryptionFailed(Box::new(e)))?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    /// Deletes audit entries for one tenant, or for every tenant when
    /// `tenant_id` is `None`, and answers how many went per tenant.
    ///
    /// The `None` case exists because an administrator's audit view is
    /// fleet-wide: purging what they can see means purging across tenants.
    /// Who may ask for that is api-gw's decision, not this engine's.
    ///
    /// The records of earlier purges ([`KEPT_BY_PURGE`]) are never deleted:
    /// `audit_log_purge()` spares them.
    /// Until 2026-09-27 an audit purge removed them with the rest, so an
    /// administrator who cleared the attestation history and then the audit
    /// log left no trace of either.
    pub async fn purge_entries(
        &self,
        tenant_id: Option<Uuid>,
    ) -> Result<Vec<(Uuid, u64)>, AuditError> {
        // Never `self.pool` (`occam`), which holds no EXECUTE since
        // S-DBROLES: a replica without the purge role's credential refuses.
        let Some(purge_pool) = self.purge_pool.as_ref() else {
            tracing::error!(?tenant_id, "{AUDIT_PURGE_DB_MISSING}");
            return Err(AuditError::DatabaseError(AUDIT_PURGE_DB_MISSING.into()));
        };
        let rows: Vec<(Uuid, i64)> = sqlx::query_as(PURGE_AUDIT_SQL)
            .bind(tenant_id)
            .fetch_all(purge_pool)
            .await
            .map_err(|e| {
                tracing::error!(?tenant_id, error = %e, "Failed to purge audit entries");
                AuditError::EncryptionFailed(Box::new(e))
            })?;
        Ok(rows
            .into_iter()
            .map(|(t, n)| (t, u64::try_from(n).unwrap_or(0)))
            .collect())
    }

    /// Lists audit entries, decrypting details on-the-fly.
    /// Returns entries ordered by seq DESC (most recent first).
    ///
    /// A format-2 row costs no OKMS call once its tenant's data key is cached;
    /// a format-1 row still costs one ([`Self::open_details`]) - unless the
    /// query withholds them (`legacy_details`, which api-gw's `export.csv`
    /// asks for since 2026-10-06): such a row is listed with its columns and
    /// the marker, its blob never sent to OKMS ([`details_envelope::withholds`]).
    ///
    /// Filtered in SQL, before `LIMIT`/`OFFSET` (see `audit_filter_where!`):
    /// a page holds `limit` matching entries while that many remain, and
    /// `offset` counts matching entries.
    pub async fn list_entries(&self, query: &ListQuery) -> Result<Vec<EntryView>, AuditError> {
        let limit = i64::try_from(query.limit.unwrap_or(100).min(1000)).unwrap_or(1000);
        let offset = i64::try_from(query.offset.unwrap_or(0)).unwrap_or(i64::MAX);
        // No single key here: with `tenant_id: None` the rows span
        // tenants, and each one's details are encrypted under its own
        // tenant's key. Resolving one key up front and applying it to
        // every row would decrypt nothing and report it as an
        // encryption failure.
        let rows = fetch_list_rows(&self.pool, &FilterBinds::of(query), limit, offset)
            .await
            .map_err(|e| AuditError::EncryptionFailed(Box::new(e)))?;

        let mut views = Vec::with_capacity(rows.len());
        // Per listing: whether a tenant's encryption key is destroyed, asked
        // once per tenant ([`destroyed_keys::Verdicts`], 2026-10-14).
        let mut verdicts = destroyed_keys::Verdicts::default();

        for row in rows {
            // row.2 is the entry's own tenant, and its key is looked up per
            // row: a fleet listing spans tenants. A format-1 row the query
            // withholds is not opened: no OKMS call, the marker for details.
            let withheld = details_envelope::withholds(query.legacy_details, row.9, row.10, &row.7);
            // An entry of a deleted tenant whose key is destroyed is listed
            // with its own marker; every other failure to open stops the
            // listing, as before.
            let (details, details_withheld) = verdicts
                .details(
                    withheld,
                    row.2,
                    self.open_details(row.2, row.0, row.9, row.10, &row.7),
                    || self.key_destroyed(row.2),
                )
                .await?;

            let hmac = row.8.clone();

            let actor: ActorType = serde_json::from_value(serde_json::Value::String(row.3.clone()))
                .unwrap_or(ActorType::System);
            let action: AuditAction =
                serde_json::from_value(serde_json::Value::String(row.5.clone()))
                    .unwrap_or(AuditAction::AttestationCompleted);

            views.push(EntryView {
                seq: seq_as_u64(row.0),
                timestamp: row.1,
                tenant_id: row.2,
                actor,
                actor_id: row.4.clone(),
                action,
                enclave_id: row.6,
                details,
                details_withheld,
                hmac,
            });
        }

        Ok(views)
    }

    /// Verifies the tenant's chain ([`Self::walk_chain`]), names its newest
    /// entry (`head`), and - when the caller presents a head it kept from an
    /// earlier verification - checks that this entry is still there.
    ///
    /// # Why a head the caller keeps
    ///
    /// The walk shows an entry edited, or removed from the middle: each MAC
    /// covers its predecessor's. It cannot show entries removed from the end,
    /// because nothing follows the newest one to break. Until 2026-10-05,
    /// deleting the newest rows left this answering `intact` (audit of
    /// 2026-10-03). The `occam` role can no longer delete a row except
    /// through the purge; the database's superuser still can, and no grant
    /// stops it. A [`crate::audit_log::ChainHead`] kept OFF this database
    /// does: its MAC is computed under the tenant's chain key, so nobody can
    /// write a row that matches a head they made up, and a kept head that is
    /// gone with no purge recorded after it is a removal from the end
    /// ([`crate::audit_log::judge_expected_head`]).
    ///
    /// A purge record counts only if its own MAC recomputes under the chain
    /// key: a row written by anyone else is not a purge.
    ///
    /// # Errors
    ///
    /// Those of [`Self::walk_chain`], and [`AuditError::EncryptionFailed`]
    /// when the database cannot be read.
    pub async fn verify_chain(
        &self,
        tenant_id: Uuid,
        verify_legacy: bool,
        range: &WalkRange,
        expected_head: Option<(u64, Vec<u8>)>,
    ) -> Result<ChainVerificationResult, AuditError> {
        let unreadable = |e: sqlx::Error| {
            tracing::error!(tenant_id = %tenant_id, error = %e, "audit chain head could not be read");
            AuditError::EncryptionFailed(Box::new(e))
        };
        let mut result = self.walk_chain(tenant_id, verify_legacy, range).await?;
        let newest: Option<(i64, Vec<u8>)> = sqlx::query_as(NEWEST_ENTRY_SQL)
            .bind(tenant_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(unreadable)?;
        result.head = newest.map(|(seq, mac)| ChainHead::of(seq_as_u64(seq), &mac));

        let Some((seq, kept_mac)) = expected_head else {
            return Ok(result);
        };
        let at = i64::try_from(seq).unwrap_or(i64::MAX);
        let stored: Option<ChainRow> = sqlx::query_as(ENTRY_AT_SQL)
            .bind(tenant_id)
            .bind(at)
            .fetch_optional(&self.pool)
            .await
            .map_err(unreadable)?;
        let chain_key = self.chain_key(tenant_id).await?;
        let purged_after = if stored.is_some() {
            false
        } else {
            let purges: Vec<ChainRow> = sqlx::query_as(PURGES_AFTER_SQL)
                .bind(tenant_id)
                .bind(at)
                .bind(AuditAction::AuditLogsPurged.to_string())
                .fetch_all(&self.pool)
                .await
                .map_err(unreadable)?;
            purges
                .iter()
                .any(|row| chain_row_recomputes(&chain_key, tenant_id, row) == Some(true))
        };
        let found = judge_expected_head(
            &kept_mac,
            stored
                .as_ref()
                .map(|row| (row.8.as_slice(), chain_row_recomputes(&chain_key, tenant_id, row))),
            purged_after,
        );
        if found != ExpectedHead::Matched {
            tracing::warn!(tenant_id = %tenant_id, seq, ?found, "the audit chain head the caller kept did not match");
        }
        Ok(apply_expected_head(result, seq, found))
    }

    /// Walks the MAC chain of a tenant's audit log ([`Self::verify_chain`]
    /// adds the head).
    ///
    /// # Cost
    ///
    /// One KMS round trip to unwrap the chain key - and none at all once this
    /// process has done it once for the tenant - plus one local HMAC-SHA256
    /// per entry. Verifying [`VERIFY_CHAIN_LIMIT`] entries used to mean up to
    /// 10 000 HTTPS requests to OKMS, because the stored value could only be
    /// decrypted, never recomputed.
    ///
    /// # Legacy entries
    ///
    /// Rows written before 2026-09-19 carry `mac_scheme = 1`: a JWE token from
    /// `KMS.encrypt(SHA256(message))`, which is not a function of the message
    /// and cannot be recomputed. They are counted in `entries_unverifiable`,
    /// never in `entries_verified`, and the verdict becomes
    /// [`ChainVerdict::Unverifiable`] with `valid: false`.
    ///
    /// `valid: false` for a chain nobody has tampered with is deliberate. The
    /// alternative - reporting "cannot check" as "checked" - is the failure
    /// this whole change exists to remove, and an operator who sees
    /// `broken_at_seq: null` alongside it can tell the two cases apart.
    ///
    /// Setting `verify_legacy` asks for those entries to be checked the old
    /// way, one KMS round trip each, bounded by [`LEGACY_VERIFY_LIMIT`]. It is
    /// opt-in because the cost is a property of the request, not of the
    /// service, and the caller is the only one who knows whether they want to
    /// spend it.
    ///
    /// # Errors
    ///
    /// [`AuditError::ExportFailed`] if the page holds more legacy entries
    /// than [`LEGACY_VERIFY_LIMIT`] with `verify_legacy` set. A range longer
    /// than [`VERIFY_CHAIN_LIMIT`] entries is walked one page at a time
    /// (`complete`, `next_from_seq`, `last_hmac`), never refused.
    /// [`AuditError::EncryptionFailed`] if the chain key cannot be obtained.
    // 150 lines against clippy's 100. It is one walk over one chain with one
    // early return per failure mode; splitting the loop body out would mean a
    // helper that takes eight fields and returns a three-way answer, which is
    // the same code with a worse name.
    #[allow(clippy::too_many_lines)]
    async fn walk_chain(
        &self,
        tenant_id: Uuid,
        verify_legacy: bool,
        range: &WalkRange,
    ) -> Result<ChainVerificationResult, AuditError> {
        // One page at most (S-AUDWALK, 2026-11-10): one extra row tells
        // whether the range goes on past it. Until then a chain longer than
        // the page was refused whole, naming a paginated verification that
        // did not exist, so only its newest 10,000 entries could be checked.
        let mut rows: Vec<ChainRow> = sqlx::query_as(WALK_PAGE_SQL)
            .bind(tenant_id)
            .bind(i64::try_from(self.walk_page + 1).unwrap_or(i64::MAX))
            .bind(range.from_seq.map(|s| i64::try_from(s).unwrap_or(i64::MAX)))
            .bind(range.to_seq.map(|s| i64::try_from(s).unwrap_or(i64::MAX)))
            .fetch_all(&self.pool)
            .await
            .map_err(|e| AuditError::EncryptionFailed(Box::new(e)))?;
        let next_from_seq = page_rest(&mut rows, self.walk_page, |r| seq_as_u64(r.0));

        // Walked from `from_seq` alone: the first entry's stored `prev_hmac`
        // is taken as given, and the verdict covers that entry and what
        // follows. A chain whose head was purged, or MACed by a build that got
        // it wrong (before 2026-09-27), can then still be checked from where
        // it is sound - and the answer says it did not look further back.
        // With `expected_prev_hmac` (the previous page's `last_hmac`), the
        // first entry's link is checked against it: not an anchor.
        let anchor = range
            .from_seq
            .filter(|_| range.expected_prev_hmac.is_none())
            .and_then(|_| rows.first().map(|r| seq_as_u64(r.0)));
        let page = Page { anchor, next_from_seq };

        if rows.is_empty() {
            if let (Some(from), Some(_)) = (range.from_seq, range.expected_prev_hmac.as_ref()) {
                // A continuation finds nothing where the previous page said
                // the chain went on: the entries after it were removed.
                return Ok(page.broken(
                    from,
                    0,
                    0,
                    "the entries the previous page continued at are gone".to_owned(),
                ));
            }
            return Ok(page.walked(0, 0, None, "No entries for this tenant".to_string()));
        }

        let legacy_count = rows
            .iter()
            .filter(|r| !MacScheme::from_i16(r.9).is_some_and(MacScheme::is_recomputable))
            .count();
        if verify_legacy && legacy_count > LEGACY_VERIFY_LIMIT {
            return Err(AuditError::ExportFailed {
                reason: format!(
                    "{legacy_count} entries predate the current MAC scheme and each costs \
                     one KMS round trip to check; the cap is {LEGACY_VERIFY_LIMIT}. Verify \
                     without verify_legacy to get the recomputable entries checked and the \
                     rest reported as unverifiable"
                ),
            });
        }

        let chain_key = self.chain_key(tenant_id).await?;

        // Volontairement la forme HISTORIQUE, et pas la regionale. Les entrees
        // de schema 1 - `kms-jwe-digest` - ont ete MACees avec la cle OKMS
        // elle-meme, pas avec la cle de chaine. Le re-scellement d'enveloppe ne
        // les touche pas et ne peut pas les toucher : leur MAC est lie a CETTE
        // cle-la, sous CE nom-la.
        //
        // Consequence a tenir : `T_<tid8>_HMAC` ne doit pas etre supprimee tant
        // qu'il reste une ligne de schema 1. La compter dans les cles a nettoyer
        // rendrait ces entrees invérifiables pour toujours, ce qui est
        // exactement ce que ce journal existe pour empecher.
        //
        //   SELECT mac_scheme, count(*) FROM audit_log GROUP BY 1;
        //
        // repond en une ligne s'il en reste.
        let legacy_key_ref = KeyRef::audit_hmac(tenant_id);
        let mut expected_prev_hmac: Vec<u8> = range.expected_prev_hmac.clone().unwrap_or_else(|| {
            chain_start(anchor.is_some(), rows.first().map_or(&[][..], |r| r.7.as_slice()))
        });
        let mut verified: u64 = 0;
        let mut unverifiable: u64 = 0;

        for row in &rows {
            if row.7 != expected_prev_hmac {
                return Ok(page.broken(
                    seq_as_u64(row.0),
                    verified,
                    unverifiable,
                    format!("chain broken at seq {}: prev_hmac mismatch", row.0),
                ));
            }

            let stored_hmac = row.8.clone();
            let scheme = MacScheme::from_i16(row.9);

            // Three outcomes, kept apart on purpose: matched, did not match,
            // and could not be checked. Folding the third into either of the
            // other two is the defect. A row whose actor type or action this
            // build cannot read has no message (S-AUDACTOR): it does not
            // match, it is never recomputed over a stand-in value.
            let checked: Option<bool> = match scheme {
                Some(s) if s.is_recomputable() => Some(
                    chain_row_message(s, tenant_id, row)
                        .is_some_and(|m| chain_key.matches_with(s, &m, &stored_hmac)),
                ),
                Some(MacScheme::KmsJweDigest) if verify_legacy => {
                    match chain_row_message(MacScheme::KmsJweDigest, tenant_id, row) {
                        Some(m) => Some(
                            self.kms
                                .hmac_verify(&legacy_key_ref, &m, &stored_hmac)
                                .await
                                .map_err(|e| AuditError::EncryptionFailed(Box::new(e)))?,
                        ),
                        None => Some(false),
                    }
                }
                // A legacy entry nobody asked to spend a round trip on, or a
                // scheme number this build does not know. Neither is a pass.
                _ => None,
            };

            match checked {
                Some(true) => verified += 1,
                Some(false) => {
                    return Ok(page.broken(
                        seq_as_u64(row.0),
                        verified,
                        unverifiable,
                        format!("chain broken at seq {}: MAC does not match (entry edited)", row.0),
                    ));
                }
                None => unverifiable += 1,
            }

            expected_prev_hmac = stored_hmac;
        }

        let message = if unverifiable == 0 {
            format!("all {verified} entries recomputed and matched")
        } else {
            format!(
                "{verified} entries recomputed and matched; {unverifiable} could not be \
                 verified - they were MACed before the scheme changed on 2026-09-19, so \
                 their stored value is a KMS ciphertext rather than a function of the \
                 entry. Re-run with verify_legacy to check them at one KMS round trip each"
            )
        };
        let last = rows.last().map(|r| (seq_as_u64(r.0), r.8.as_slice()));
        Ok(page.walked(verified, unverifiable, last, message))
    }

    /// Returns raw entries for export.
    ///
    /// SECURITY: capped at [`VERIFY_CHAIN_LIMIT`] rows to prevent OOM on
    /// large tenants. Callers needing more must paginate.
    ///
    /// # Errors
    ///
    /// [`AuditError::ExportFailed`] when the query fails - not an empty
    /// list, which is what `unwrap_or_default` made of it until 2026-10-05.
    pub async fn get_raw_entries(&self, tenant_id: Uuid) -> Result<Vec<Entry>, AuditError> {
        let limit = i64::try_from(VERIFY_CHAIN_LIMIT).unwrap_or(i64::MAX);
        let rows: Vec<RawRow> = sqlx::query_as(
            "SELECT seq, timestamp, tenant_id, actor_type, actor_id, action, \
                 enclave_id, details_enc, prev_hmac, hmac, mac_scheme, \
                 details_format, details_key_epoch \
                 FROM audit_log WHERE tenant_id = $1 ORDER BY seq ASC LIMIT $2",
        )
        .bind(tenant_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| {
            tracing::error!(tenant_id = %tenant_id, error = %e, "audit export: entries could not be read");
            AuditError::ExportFailed {
                reason: format!("reading the audit entries failed: {e}"),
            }
        })?;

        Ok(rows
            .into_iter()
            .filter_map(|row| {
                let actor: ActorType =
                    serde_json::from_value(serde_json::Value::String(row.3)).ok()?;
                let action: AuditAction =
                    serde_json::from_value(serde_json::Value::String(row.5)).ok()?;

                let prev_hmac = row.8.clone();
                let hmac = row.9.clone();

                Some(Entry {
                    seq: seq_as_u64(row.0),
                    timestamp: row.1,
                    tenant_id: row.2,
                    actor,
                    actor_id: row.4,
                    action,
                    enclave_id: row.6,
                    details: row.7,
                    prev_hmac,
                    hmac,
                    // Exported as stored. An auditor holding the file has to
                    // be able to tell which entries they can recompute.
                    mac_scheme: row.10,
                    details_format: row.11,
                    details_key_epoch: row.12,
                })
            })
            .collect())
    }
}

#[async_trait::async_trait]
impl AuditExporter for PgAuditLogEngine {
    async fn get_raw_entries(&self, tenant_id: Uuid) -> Result<Vec<Entry>, AuditError> {
        self.get_raw_entries(tenant_id).await
    }
}

#[cfg(test)]
mod purge_tests {
    use super::{KEPT_BY_PURGE, PURGE_AUDIT_SQL};

    const SCHEMA: &str = include_str!("../../database/occam_database.sql");

    /// The definition of `audit_log_purge()` in the schema, up to its end.
    fn purge_function() -> &'static str {
        let start = SCHEMA
            .find("CREATE OR REPLACE FUNCTION audit_log_purge(p_tenant UUID)")
            .expect("the schema defines audit_log_purge()");
        let body = &SCHEMA[start..];
        let end = body.find("$$;").expect("the function body ends");
        &body[..end]
    }

    /// A purge must spare the records of purges, or clearing the attestation
    /// history then the audit log leaves no trace of either. The list lives
    /// in the database function; this holds it to [`KEPT_BY_PURGE`].
    #[test]
    fn an_audit_purge_spares_the_records_of_purges() {
        let kept: Vec<String> = KEPT_BY_PURGE.iter().map(ToString::to_string).collect();
        assert_eq!(kept, ["audit.logs_purged", "attestation.records_purged"]);
        let quoted: Vec<String> = kept.iter().map(|a| format!("'{a}'")).collect();
        let spared = format!("AND action <> ALL (ARRAY[{}])", quoted.join(", "));
        assert!(
            purge_function().contains(&spared),
            "audit_log_purge() no longer spares exactly the purge records ({spared})"
        );
    }

    /// The purge is the function, called with the scope alone: the caller
    /// chooses neither what is spared nor which entries go.
    #[test]
    fn the_purge_calls_the_definer_function_with_the_scope_alone() {
        assert_eq!(
            PURGE_AUDIT_SQL,
            "SELECT purged_tenant, purged FROM audit_log_purge($1::uuid)"
        );
        let f = purge_function();
        for pinned in [
            "SECURITY DEFINER",
            "SET search_path = pg_catalog, public",
            "DELETE FROM public.audit_log",
            "(p_tenant IS NULL OR tenant_id = p_tenant)",
        ] {
            assert!(f.contains(pinned), "audit_log_purge() lacks `{pinned}`");
        }
    }

    /// `occam` may not delete an audit entry, nor a revocation, except
    /// through that function - read from the schema, because a test run as
    /// the superuser cannot see a grant. The REVOKEs are what converge a
    /// live database that still holds the privileges.
    #[test]
    fn occam_holds_no_delete_on_the_audit_log_or_the_revocation_list() {
        for line in [
            "GRANT SELECT, INSERT, UPDATE ON audit_log TO occam;",
            "REVOKE DELETE, TRUNCATE ON audit_log FROM occam;",
            "GRANT SELECT, INSERT ON revocation_list TO occam;",
            "REVOKE UPDATE, DELETE, TRUNCATE ON revocation_list FROM occam;",
            "REVOKE ALL ON FUNCTION audit_log_purge(UUID) FROM PUBLIC;",
            "REVOKE EXECUTE ON FUNCTION audit_log_purge(UUID) FROM occam;",
            "GRANT EXECUTE ON FUNCTION audit_log_purge(UUID) TO occam_audit_purge;",
        ] {
            assert!(SCHEMA.contains(line), "the schema lacks `{line}`");
        }
        // S-DBROLES (2026-11-07): `occam` no longer runs the purge.
        assert!(
            !SCHEMA.contains("GRANT EXECUTE ON FUNCTION audit_log_purge(UUID) TO occam;"),
            "occam runs audit_log_purge() again"
        );
        for table in ["audit_log", "revocation_list"] {
            let suffix = format!(" ON {table} TO occam;");
            let granted: Vec<&str> = SCHEMA
                .lines()
                .map(str::trim)
                .filter(|l| l.starts_with("GRANT ") && l.ends_with(suffix.as_str()))
                .collect();
            assert_eq!(granted.len(), 1, "{table}: {granted:?}");
            assert!(!granted[0].contains("DELETE"), "{table}: {}", granted[0]);
        }
        let created = SCHEMA
            .find("CREATE TABLE IF NOT EXISTS audit_log (")
            .expect("audit_log is created");
        let function = SCHEMA
            .find("CREATE OR REPLACE FUNCTION audit_log_purge")
            .expect("audit_log_purge() is created");
        assert!(created < function, "a SQL function's body is checked when it is created");
    }

    /// The replay, run as a superuser, resolves no name in a schema the
    /// database's owner chose, and takes `public` away from that owner.
    #[test]
    fn the_replay_does_not_trust_the_owner_of_public() {
        let first_create = SCHEMA
            .find("CREATE SCHEMA IF NOT EXISTS keycloak")
            .expect("the keycloak schema is created");
        // `public` alone since 0511078: listed first, pg_catalog made itself
        // the schema every unqualified CREATE went to, and the replay died on
        // its first table; unlisted, it is still searched first.
        let set = SCHEMA
            .find("\nSET search_path = public;\n")
            .expect("the replay sets its search_path");
        assert!(set < first_create, "set before the first object the replay creates");
        for pinned in [
            "EXECUTE format('ALTER SCHEMA public OWNER TO %I', me);",
            "REVOKE CREATE ON SCHEMA public FROM PUBLIC;",
            "refusing to replay the schema as %: functions in schema public",
            "refusing to replay the schema as %: triggers in schema public",
            "EXECUTE format('ALTER TABLE %s OWNER TO %I', rel.name, me);",
            "SET search_path = public',",
        ] {
            assert!(SCHEMA.contains(pinned), "the replay preflight lacks `{pinned}`");
        }
    }

    /// `ALTER TABLE … OWNER TO` leaves the old owner nothing on the table
    /// until the GRANTs further down run, so the replay lends it DML through
    /// `occam_owner_handover` right after the transfer and takes the loan
    /// back only after the last GRANT of the file (adversarial review of
    /// 2026-10-05): a replay that dies in between leaves the application
    /// running, and one that completes leaves exactly the file's GRANTs.
    #[test]
    fn the_ownership_handover_lends_dml_until_every_grant_has_run() {
        let transfer = SCHEMA
            .find("EXECUTE format('ALTER TABLE %s OWNER TO %I', rel.name, me);")
            .expect("the replay transfers the tables");
        let lend = SCHEMA
            .find("EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE %s TO occam_owner_handover', rel.name);")
            .expect("the replay lends DML to the old owner");
        let member = SCHEMA
            .find("EXECUTE format('GRANT occam_owner_handover TO %I', rel.owner);")
            .expect("the old owner is a member of the loan");
        assert!(member < transfer && transfer < lend, "the loan follows each transfer");
        assert!(
            SCHEMA.contains("GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO occam_owner_handover;"),
            "the sequences that moved with their tables are lent too"
        );
        let taken_back = SCHEMA
            .rfind("DROP OWNED BY occam_owner_handover;")
            .expect("the loan is taken back");
        let last_grant = SCHEMA.rfind(" TO occam;").expect("the schema grants to occam");
        assert!(last_grant < taken_back, "the loan is taken back after the last GRANT to occam");
        let after = &SCHEMA[taken_back..];
        assert!(after.contains("DROP ROLE occam_owner_handover;"), "the role goes with the loan");
        for statement in ["CREATE TABLE", "ALTER TABLE", "GRANT ", "CREATE INDEX"] {
            assert!(!after.contains(statement), "`{statement}` after the handover ends");
        }
    }
}

/// The format-1 path hands OKMS's refusal on as `destroyed_keys` reads it
/// (2026-10-14): a key not found asks for a verdict, an unavailable OKMS
/// does not.
#[cfg(test)]
mod destroyed_key_tests {
    use super::DetailsRow;
    use crate::destroyed_keys::asks_for_a_verdict;
    use crate::destroyed_keys::refusing_kms::{Refusal, RefusingKms};
    use uuid::Uuid;

    async fn refused(refusal: Refusal) -> occam_shared::errors::AuditError {
        let tenant = Uuid::from_u128(0x1aad_dd80_0000_4000_8000_0000_0000_0001);
        let row = DetailsRow { tenant_id: tenant, seq: 9310, format: 1 };
        let e = occam_shared::tenant_crypto::open(&RefusingKms(refusal), tenant, "eu-west-gra", b"eyJ.a.b.c.d")
            .await
            .unwrap_err();
        row.error(e)
    }

    #[tokio::test]
    async fn a_format_one_key_not_found_asks_and_an_unavailable_okms_does_not() {
        assert!(asks_for_a_verdict(&refused(Refusal::NotFound).await));
        assert!(!asks_for_a_verdict(&refused(Refusal::Unavailable).await));
    }
}

#[cfg(test)]
mod chain_timestamp_tests {
    use super::chain_timestamp;
    use crate::audit_log::build_hmac_message;
    use chrono::{DateTime, TimeZone as _, Utc};
    use occam_shared::types::{ActorType, AuditAction};
    use uuid::Uuid;

    /// What PostgreSQL gives back for a timestamp: the same instant, to the
    /// microsecond.
    fn as_stored(t: DateTime<Utc>) -> DateTime<Utc> {
        DateTime::from_timestamp_micros(t.timestamp_micros()).unwrap()
    }

    fn message(t: &DateTime<Utc>) -> Vec<u8> {
        build_hmac_message(
            7,
            t,
            Uuid::from_u128(0xa1b2_c3d4),
            &ActorType::Agent,
            &AuditAction::AttestationCompleted,
            None,
            b"details",
            &[0u8; 32],
        )
    }

    /// The MAC written must be the MAC verification recomputes from the
    /// stored row. With nanoseconds it never was.
    #[test]
    fn an_entry_is_maced_with_the_timestamp_it_is_stored_with() {
        let now = Utc.timestamp_opt(1_790_000_000, 123_456_789).unwrap();
        let written = chain_timestamp(now);
        assert_eq!(message(&written), message(&as_stored(written)));
    }
}

#[cfg(test)]
mod chain_start_tests {
    use super::chain_start;
    use occam_shared::audit_mac::GENESIS_MAC;

    /// Anchored, the walk takes the first entry's link as given; otherwise it
    /// demands the genesis value, which is what makes a head deletion show.
    #[test]
    fn a_walk_starts_from_genesis_unless_anchored() {
        let prev = [7u8; 32];
        assert_eq!(chain_start(false, &prev), GENESIS_MAC.to_vec());
        assert_eq!(chain_start(true, &prev), prev.to_vec());
    }
}

/// S-AUDWALK (2026-11-10): one page at a time, never a refusal of a long
/// chain, and a page that does not end the range never `valid`.
#[cfg(test)]
mod walk_page_tests {
    use super::{page_rest, Page, WALK_PAGE_SQL};
    use crate::audit_log::{ChainVerdict, WalkRange};

    #[test]
    fn a_page_is_cut_and_names_where_the_next_starts() {
        let mut rows: Vec<u64> = (10..=14).collect();
        assert_eq!(page_rest(&mut rows, 3, |s| *s), Some(13));
        assert_eq!(rows, vec![10, 11, 12]);
        let mut rows: Vec<u64> = (10..=12).collect();
        assert_eq!(page_rest(&mut rows, 3, |s| *s), None, "a page that ends the range");
        assert_eq!(rows.len(), 3);
    }

    #[test]
    fn a_page_short_of_the_end_is_not_valid() {
        let mac = [5u8; 32];
        let page = Page { anchor: None, next_from_seq: Some(13) };
        let r = page.walked(3, 0, Some((12, &mac)), "all 3 entries recomputed and matched".to_owned());
        assert!(!r.complete && !r.valid, "{}", r.message);
        assert_eq!(r.verdict, ChainVerdict::Intact);
        assert_eq!((r.next_from_seq, r.last_seq), (Some(13), Some(12)));
        assert_eq!(r.last_hmac.as_deref(), Some(occam_shared::crypto::base64url_encode(&mac).as_str()));
        let end = Page { anchor: None, next_from_seq: None }.walked(3, 0, Some((12, &mac)), String::new());
        assert!(end.complete && end.valid);
        let broken = page.broken(11, 1, 0, "x".to_owned());
        assert!(broken.complete && !broken.valid && broken.last_hmac.is_none());
    }

    #[test]
    fn the_walk_reads_a_bounded_range_and_refuses_no_length() {
        for bound in ["seq >= $3", "seq <= $4", "LIMIT $2", "ORDER BY seq ASC", "tenant_id = $1"] {
            assert!(WALK_PAGE_SQL.contains(bound), "{bound}");
        }
        let src = include_str!("pg_engine.rs");
        assert!(!src.contains(concat!("use paginated", " verification")), "a long chain refused again");
    }

    #[test]
    fn a_continuation_needs_its_start() {
        let only_mac = WalkRange { from_seq: None, to_seq: None, expected_prev_hmac: Some(vec![1]) };
        assert!(only_mac.problem().is_some());
        let backwards = WalkRange { from_seq: Some(9), to_seq: Some(3), expected_prev_hmac: None };
        assert!(backwards.problem().is_some());
        let empty = WalkRange { from_seq: Some(9), to_seq: None, expected_prev_hmac: Some(vec![]) };
        assert!(empty.problem().is_some());
        let sound = WalkRange { from_seq: Some(3), to_seq: Some(9), expected_prev_hmac: Some(vec![1]) };
        assert!(sound.problem().is_none());
        assert!(WalkRange::default().problem().is_none());
    }
}

/// S-AUDACTOR (2026-11-10): a row whose actor type or action this build
/// cannot read never recomputes, under any scheme.
#[cfg(test)]
mod chain_row_tests {
    use super::{chain_row_message, chain_row_recomputes, ChainRow};
    use crate::audit_log::build_hmac_message_v3;
    use chrono::{TimeZone as _, Utc};
    use occam_shared::audit_mac::{AuditChainKey, MacScheme, GENESIS_MAC};
    use occam_shared::types::{ActorType, AuditAction};
    use uuid::Uuid;

    fn row(key: &AuditChainKey, tenant: Uuid, actor_type: &str, action: &str) -> ChainRow {
        let ts = Utc.with_ymd_and_hms(2026, 11, 10, 0, 0, 0).unwrap();
        let msg = build_hmac_message_v3(7, &ts, tenant, &ActorType::Admin, "op", &AuditAction::PolicyCreated, None, b"d", &GENESIS_MAC);
        let mac = key.mac_with(MacScheme::HmacSha256ActorId, &msg).unwrap().to_vec();
        (7, ts, actor_type.to_owned(), "op".to_owned(), action.to_owned(), None, b"d".to_vec(), GENESIS_MAC.to_vec(), mac, 3)
    }

    #[test]
    fn an_unreadable_actor_type_or_action_never_recomputes() {
        let key = AuditChainKey::generate().unwrap();
        let tenant = Uuid::from_u128(7);
        let good = row(&key, tenant, "admin", "policy.created");
        assert_eq!(chain_row_recomputes(&key, tenant, &good), Some(true));
        let bad_actor = row(&key, tenant, "root", "policy.created");
        assert!(chain_row_message(MacScheme::HmacSha256ActorId, tenant, &bad_actor).is_none());
        assert_eq!(chain_row_recomputes(&key, tenant, &bad_actor), Some(false));
        let bad_action = row(&key, tenant, "admin", "policy.exploded");
        assert_eq!(chain_row_recomputes(&key, tenant, &bad_action), Some(false));
        // Another actor id under scheme 3: no match.
        let mut moved = good.clone();
        moved.3 = "someone-else".to_owned();
        assert_eq!(chain_row_recomputes(&key, tenant, &moved), Some(false));
        // The same row labelled scheme 2: no match either (another domain tag).
        let mut relabelled = good;
        relabelled.9 = 2;
        assert_eq!(chain_row_recomputes(&key, tenant, &relabelled), Some(false));
    }
}

#[cfg(test)]
mod filter_sql_tests {
    use super::{FilterBinds, COUNT_ENTRIES_SQL, LIST_ENTRIES_SQL};
    use crate::audit_log::ListQuery;
    use crate::details_envelope::LegacyDetails;
    use occam_shared::types::{ActorType, AuditAction};
    use uuid::Uuid;

    fn query() -> ListQuery {
        ListQuery {
            tenant_id: Some(Uuid::from_u128(1)),
            offset: Some(400),
            limit: Some(200),
            action: Some(AuditAction::EnclaveRevoked),
            actor: Some(ActorType::Admin),
            enclave_id: Some(Uuid::from_u128(2)),
            after: None,
            before: None,
            legacy_details: LegacyDetails::Open,
        }
    }

    /// The filters are in the SQL, ahead of `LIMIT`/`OFFSET`, so a page is a
    /// page of matches. They used to be applied in Rust to a page already
    /// cut, which is how a filtered page came back short with more behind it.
    #[test]
    fn a_listing_filters_before_it_pages() {
        let filtered_at = LIST_ENTRIES_SQL
            .find("AND ($2::text IS NULL OR action = $2)")
            .expect("the action filter is in the listing's SQL");
        let paged_at = LIST_ENTRIES_SQL.find("LIMIT $5 OFFSET $6").expect("the listing pages");
        assert!(filtered_at < paged_at, "{LIST_ENTRIES_SQL}");
        for filter in [
            "($1::uuid IS NULL OR tenant_id = $1)",
            "($3::text IS NULL OR actor_type = $3)",
            "($4::uuid IS NULL OR enclave_id = $4)",
        ] {
            assert!(LIST_ENTRIES_SQL.contains(filter), "{filter} missing: {LIST_ENTRIES_SQL}");
        }
    }

    /// `total` counts what the listing filters, with the same clause: a count
    /// of every entry beside a filtered page is how a client paging by
    /// `total` learnt nothing true.
    #[test]
    fn the_count_filters_exactly_as_the_listing_does() {
        let clause = |sql: &str| {
            let from = sql.find("WHERE").expect("a WHERE clause");
            let to = sql.find(" ORDER BY").unwrap_or(sql.len());
            sql[from..to].to_owned()
        };
        assert_eq!(clause(COUNT_ENTRIES_SQL), clause(LIST_ENTRIES_SQL));
        assert!(COUNT_ENTRIES_SQL.starts_with("SELECT COUNT(*) FROM audit_log WHERE"));
        assert!(!COUNT_ENTRIES_SQL.contains("$5"), "{COUNT_ENTRIES_SQL}");
    }

    /// The binds are the spellings `create_entry` stores (`Display`), in
    /// placeholder order.
    #[test]
    fn the_filter_binds_are_the_stored_spellings() {
        assert_eq!(
            FilterBinds::of(&query()),
            FilterBinds {
                tenant_id: Some(Uuid::from_u128(1)),
                action: Some("enclave.revoked".to_owned()),
                actor_type: Some("admin".to_owned()),
                enclave_id: Some(Uuid::from_u128(2)),
            }
        );
        let none = ListQuery {
            action: None,
            actor: None,
            enclave_id: None,
            tenant_id: None,
            ..query()
        };
        assert_eq!(
            FilterBinds::of(&none),
            FilterBinds { tenant_id: None, action: None, actor_type: None, enclave_id: None }
        );
    }
}

/// The listing's statements against a real PostgreSQL (2026-09-29).
///
/// ```sh
/// OCCAM_TEST_DATABASE_URL=postgres://postgres:PASSWORD@localhost:5432/occam \
///     cargo test -p occam-audit-svc --bins -- --ignored pg_integration
/// ```
///
/// It creates a TEMPORARY `audit_log` on its own connection, which shadows
/// the real table for that session only and disappears with it, so it reads
/// and writes nothing of the deployment's. Ignored by default, and it FAILS
/// rather than skips when asked for without a database: a test that is green
/// for having run no SQL claims what it did not check.
#[cfg(test)]
mod pg_integration {
    use super::{fetch_count, fetch_list_rows, FilterBinds};
    use sqlx::Connection as _;
    use uuid::Uuid;

    const ENV_URL: &str = "OCCAM_TEST_DATABASE_URL";

    /// The columns the listing reads, as `occam_database.sql` declares them.
    /// The two details columns are last and defaulted, as the convergence
    /// block adds them, so the positional INSERT below still fills the first
    /// nine.
    const TEMP_TABLE: &str = "CREATE TEMPORARY TABLE audit_log ( \
         seq BIGINT PRIMARY KEY, timestamp TIMESTAMPTZ NOT NULL, tenant_id UUID NOT NULL, \
         actor_type TEXT NOT NULL, actor_id TEXT NOT NULL, action TEXT NOT NULL, \
         enclave_id UUID, details_enc BYTEA NOT NULL, hmac BYTEA NOT NULL, \
         details_format SMALLINT NOT NULL DEFAULT 1, details_key_epoch INTEGER)";

    /// Thirty entries of one tenant: every third `enclave.revoked` (seq 3, 6,
    /// ..., 30), the even ones by `admin`, the first ten about one enclave;
    /// and five of another tenant, all `enclave.revoked`.
    async fn seeded(url: &str) -> sqlx::PgConnection {
        let mut conn = sqlx::PgConnection::connect(url).await.expect("connect");
        sqlx::query(TEMP_TABLE).execute(&mut conn).await.expect("temp table");
        for seq in 1..=35_i64 {
            let tenant = if seq <= 30 { Uuid::from_u128(1) } else { Uuid::from_u128(9) };
            let action = if seq % 3 == 0 || seq > 30 { "enclave.revoked" } else { "attestation.completed" };
            let actor = if seq % 2 == 0 { "admin" } else { "agent" };
            let enclave = (seq <= 10).then_some(Uuid::from_u128(2));
            sqlx::query(
                "INSERT INTO audit_log VALUES ($1, now(), $2, $3, 'id', $4, $5, decode('00', 'hex'), decode('00', 'hex'))",
            )
            .bind(seq)
            .bind(tenant)
            .bind(actor)
            .bind(action)
            .bind(enclave)
            .execute(&mut conn)
            .await
            .expect("insert");
        }
        conn
    }

    fn filters(action: Option<&str>, actor: Option<&str>, enclave: Option<u128>) -> FilterBinds {
        FilterBinds {
            tenant_id: Some(Uuid::from_u128(1)),
            action: action.map(str::to_owned),
            actor_type: actor.map(str::to_owned),
            enclave_id: enclave.map(Uuid::from_u128),
        }
    }

    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn pages_and_totals_are_filtered_in_sql() {
        let url = std::env::var(ENV_URL)
            .unwrap_or_else(|_| panic!("{ENV_URL} is not set: this test ran no SQL"));
        let mut conn = seeded(&url).await;
        let seqs = |rows: Vec<super::ListRow>| rows.into_iter().map(|r| r.0).collect::<Vec<_>>();

        let revoked = filters(Some("enclave.revoked"), None, None);
        assert_eq!(fetch_count(&mut conn, &revoked).await.unwrap(), 10);
        // A full page of matches, then the rest: offset counts matches.
        let first = fetch_list_rows(&mut conn, &revoked, 4, 0).await.unwrap();
        assert_eq!(seqs(first), vec![30, 27, 24, 21]);
        let last = fetch_list_rows(&mut conn, &revoked, 4, 8).await.unwrap();
        assert_eq!(seqs(last), vec![6, 3]);

        let both = filters(Some("enclave.revoked"), Some("admin"), None);
        assert_eq!(fetch_count(&mut conn, &both).await.unwrap(), 5);
        let enclave = filters(None, None, Some(2));
        assert_eq!(fetch_count(&mut conn, &enclave).await.unwrap(), 10);
        let all_three = filters(Some("enclave.revoked"), Some("admin"), Some(2));
        let rows = fetch_list_rows(&mut conn, &all_three, 200, 0).await.unwrap();
        assert_eq!(seqs(rows), vec![6]);

        // No filter: the tenant's thirty; no tenant either: all thirty-five.
        assert_eq!(fetch_count(&mut conn, &filters(None, None, None)).await.unwrap(), 30);
        let fleet = FilterBinds { tenant_id: None, ..filters(Some("enclave.revoked"), None, None) };
        assert_eq!(fetch_count(&mut conn, &fleet).await.unwrap(), 15);
    }

    /// The tables the engine writes, as TEMPORARY tables created on the one
    /// connection of the pool below: they shadow the real ones for that
    /// session only.
    const ENGINE_TABLES: [&str; 7] = [
        "CREATE TEMPORARY TABLE tenants (id UUID PRIMARY KEY, home_region TEXT NOT NULL, \
         status TEXT NOT NULL DEFAULT 'active')",
        // Read since S-AUDARCH to decide whether a tenant's keys come from
        // its archive: empty here, every tenant live.
        "CREATE TEMPORARY TABLE audit_tenant_archives (tenant_id UUID PRIMARY KEY, \
         rows_resealed BIGINT NOT NULL, data_keys INTEGER NOT NULL, chain_key BOOLEAN NOT NULL, \
         completed_at TIMESTAMPTZ NOT NULL DEFAULT NOW())",
        "CREATE TEMPORARY TABLE audit_chain_keys (tenant_id UUID PRIMARY KEY, \
         key_ref TEXT NOT NULL, wrapped_key BYTEA NOT NULL, \
         created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())",
        "CREATE TEMPORARY TABLE audit_data_keys (tenant_id UUID NOT NULL, \
         key_epoch INTEGER NOT NULL, wrapped_dek BYTEA NOT NULL, \
         created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), PRIMARY KEY (tenant_id, key_epoch))",
        "CREATE TEMPORARY TABLE audit_log (seq BIGSERIAL PRIMARY KEY, \
         timestamp TIMESTAMPTZ NOT NULL, tenant_id UUID NOT NULL, actor_type TEXT NOT NULL, \
         actor_id TEXT NOT NULL, action TEXT NOT NULL, enclave_id UUID, \
         details_enc BYTEA NOT NULL, details_size INTEGER NOT NULL, prev_hmac BYTEA NOT NULL, \
         hmac BYTEA NOT NULL, mac_scheme SMALLINT NOT NULL DEFAULT 1, region TEXT NOT NULL, \
         details_format SMALLINT NOT NULL DEFAULT 1, details_key_epoch INTEGER)",
        // The archive the engine reads first since lot TENANT-PURGE (an
        // archived tenant's keys and re-sealed entries): empty here, but read.
        "CREATE TEMPORARY TABLE audit_key_archive (tenant_id UUID NOT NULL, kind TEXT NOT NULL, \
         key_epoch INTEGER NOT NULL, sealed_by_tenant UUID NOT NULL, sealed_region TEXT NOT NULL, \
         wrapped BYTEA NOT NULL, archived_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), \
         PRIMARY KEY (tenant_id, kind, key_epoch))",
        "CREATE TEMPORARY TABLE audit_details_resealed (seq BIGINT PRIMARY KEY, \
         tenant_id UUID NOT NULL, key_epoch INTEGER NOT NULL, details_enc BYTEA NOT NULL, \
         resealed_at TIMESTAMPTZ NOT NULL DEFAULT NOW())",
    ];

    /// One connection, never recycled, carrying the temporary tables.
    async fn engine_pool(url: &str) -> sqlx::PgPool {
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .idle_timeout(None)
            .max_lifetime(None)
            .after_connect(|conn, _| {
                Box::pin(async move {
                    for ddl in ENGINE_TABLES {
                        sqlx::query(ddl).execute(&mut *conn).await?;
                    }
                    Ok(())
                })
            })
            .connect(url)
            .await
            .expect("connect")
    }

    /// The engine itself, end to end: a row written before 2026-09-29
    /// (format 1, one KMS ciphertext, the column left to its default) and two
    /// written now (format 2, fifteen positional binds) list together and
    /// verify intact; a second engine with a cold cache unwraps the stored
    /// data key and reads them too.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn the_engine_writes_format_two_and_reads_both_formats() {
        use super::{chain_timestamp, seq_as_u64, PgAuditLogEngine};
        use crate::audit_log::{build_hmac_message, CreateAuditEntryRequest, ListQuery};
        use crate::audit_log::ChainVerdict;
        use crate::details_envelope::LegacyDetails;
        use occam_shared::audit_mac::GENESIS_MAC;
        use occam_shared::kms_client::{EncryptingMockKmsClient, KmsClient};
        use occam_shared::types::{ActorType, AuditAction, KeyRef};
        use std::sync::Arc;

        let url = std::env::var(ENV_URL)
            .unwrap_or_else(|_| panic!("{ENV_URL} is not set: this test ran no SQL"));
        let pool = engine_pool(&url).await;
        let kms: Arc<dyn KmsClient> = Arc::new(EncryptingMockKmsClient::new());
        let engine = PgAuditLogEngine::new(Arc::clone(&kms), pool.clone(), "eu-west-gra".into());
        let tenant = Uuid::from_u128(0xa1b2_c3d4_0000_4000_8000_0000_0000_0002);
        sqlx::query("INSERT INTO tenants VALUES ($1, 'eu-west-gra')")
            .bind(tenant)
            .execute(&pool)
            .await
            .unwrap();

        // The legacy row, chained and MACed as the engine chains.
        let seq: i64 = sqlx::query_scalar("SELECT nextval(pg_get_serial_sequence('audit_log', 'seq'))")
            .fetch_one(&pool)
            .await
            .unwrap();
        let ts = chain_timestamp(chrono::Utc::now());
        let sealed = kms
            .encrypt(&KeyRef::tenant_encryption_in(tenant, "eu-west-gra"), br#"{"n":1}"#)
            .await
            .unwrap();
        let (actor, action) = (ActorType::System, AuditAction::AttestationCompleted);
        let message = build_hmac_message(seq_as_u64(seq), &ts, tenant, &actor, &action, None, &sealed, &GENESIS_MAC);
        let mac = engine.chain_key(tenant).await.unwrap().mac(&message).to_vec();
        sqlx::query(
            "INSERT INTO audit_log (seq, timestamp, tenant_id, actor_type, actor_id, action, \
             details_enc, details_size, prev_hmac, hmac, mac_scheme, region) \
             VALUES ($1, $2, $3, $4, 'before', $5, $6, 7, $7, $8, 2, 'eu-west-gra')",
        )
        .bind(seq)
        .bind(ts)
        .bind(tenant)
        .bind(actor.to_string())
        .bind(action.to_string())
        .bind(&sealed)
        .bind(GENESIS_MAC.as_slice())
        .bind(&mac)
        .execute(&pool)
        .await
        .unwrap();

        for n in 2..=3 {
            let request = CreateAuditEntryRequest {
                tenant_id: tenant,
                actor: ActorType::Admin,
                actor_id: "now".into(),
                action: AuditAction::EnclaveRevoked,
                enclave_id: None,
                details_plaintext: format!(r#"{{"n":{n}}}"#).into_bytes(),
            };
            engine.create_entry(&request).await.expect("create");
        }

        let formats: Vec<(i16, Option<i32>)> =
            sqlx::query_as("SELECT details_format, details_key_epoch FROM audit_log ORDER BY seq")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(formats, vec![(1, None), (2, Some(1)), (2, Some(1))]);

        let query = ListQuery {
            tenant_id: Some(tenant),
            offset: None,
            limit: None,
            action: None,
            actor: None,
            enclave_id: None,
            after: None,
            before: None,
            legacy_details: LegacyDetails::Open,
        };
        for reader in [&engine, &PgAuditLogEngine::new(Arc::clone(&kms), pool.clone(), "eu-west-gra".into())] {
            let views = reader.list_entries(&query).await.expect("list");
            let ns: Vec<i64> = views.iter().map(|v| v.details["n"].as_i64().unwrap()).collect();
            assert_eq!(ns, vec![3, 2, 1]);
        }

        let verdict = engine.verify_chain(tenant, false, &crate::audit_log::WalkRange::default(), None).await.unwrap();
        assert_eq!(verdict.verdict, ChainVerdict::Intact, "{}", verdict.message);
        assert_eq!(verdict.entries_verified, 3);
        let (keys,): (i64,) = sqlx::query_as("SELECT count(*) FROM audit_data_keys")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(keys, 1);
    }

    /// S-AUDKEYROT, end to end: an entry in epoch 1, then the sequence moved
    /// to the last value of epoch 1, and the next entry is written under a
    /// second data key, epoch 2, created on first use; both list and verify,
    /// and a cold engine opens both. The temporary table's own sequence is
    /// the one moved (`setval` on a throwaway database's temporary table).
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn a_seq_past_two_to_the_28_writes_under_a_second_data_key() {
        use super::PgAuditLogEngine;
        use crate::audit_log::{ChainVerdict, ListQuery};
        use crate::details_envelope::{LegacyDetails, SEQS_PER_KEY_EPOCH};
        use occam_shared::kms_client::{EncryptingMockKmsClient, KmsClient};
        use occam_shared::types::AuditAction;
        use std::sync::Arc;

        let url = std::env::var(ENV_URL)
            .unwrap_or_else(|_| panic!("{ENV_URL} is not set: this test ran no SQL"));
        let pool = engine_pool(&url).await;
        let kms: Arc<dyn KmsClient> = Arc::new(EncryptingMockKmsClient::new());
        let engine = PgAuditLogEngine::new(Arc::clone(&kms), pool.clone(), "eu-west-gra".into());
        let tenant = Uuid::from_u128(0xa1b2_c3d4_0000_4000_8000_0000_0000_0004);
        sqlx::query("INSERT INTO tenants VALUES ($1, 'eu-west-gra')")
            .bind(tenant)
            .execute(&pool)
            .await
            .unwrap();
        write(&engine, tenant, AuditAction::EnclaveRevoked).await;
        sqlx::query("SELECT setval(pg_get_serial_sequence('audit_log', 'seq'), $1)")
            .bind(i64::try_from(SEQS_PER_KEY_EPOCH - 1).unwrap())
            .execute(&pool)
            .await
            .unwrap();
        write(&engine, tenant, AuditAction::EnclaveRevoked).await;
        write(&engine, tenant, AuditAction::EnclaveRevoked).await;

        let rows: Vec<(i64, Option<i32>)> =
            sqlx::query_as("SELECT seq, details_key_epoch FROM audit_log ORDER BY seq")
                .fetch_all(&pool)
                .await
                .unwrap();
        let first_of_two = i64::try_from(SEQS_PER_KEY_EPOCH).unwrap();
        assert_eq!(rows[0].1, Some(1));
        // The write that drew 2^28, the first seq of epoch 2, under epoch 1's
        // key rolled back and drew again: 2^28 is left unused, a gap as any
        // aborted write leaves (`begin_in_key_epoch`).
        assert_eq!(rows.len(), 3, "{rows:?}");
        assert_eq!(rows[1], (first_of_two + 1, Some(2)), "{rows:?}");
        assert_eq!(rows[2], (first_of_two + 2, Some(2)), "{rows:?}");
        let epochs: Vec<i32> =
            sqlx::query_scalar("SELECT key_epoch FROM audit_data_keys WHERE tenant_id = $1 ORDER BY key_epoch")
                .bind(tenant)
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(epochs, vec![1, 2]);

        let query = ListQuery {
            tenant_id: Some(tenant),
            offset: None,
            limit: None,
            action: None,
            actor: None,
            enclave_id: None,
            after: None,
            before: None,
            legacy_details: LegacyDetails::Open,
        };
        for reader in [&engine, &PgAuditLogEngine::new(Arc::clone(&kms), pool.clone(), "eu-west-gra".into())] {
            assert_eq!(reader.list_entries(&query).await.expect("list").len(), 3);
        }
        let verdict = engine.verify_chain(tenant, false, &crate::audit_log::WalkRange::default(), None).await.unwrap();
        assert_eq!(verdict.verdict, ChainVerdict::Intact, "{}", verdict.message);
        assert_eq!(verdict.entries_verified, 3);
    }

    /// An engine over the temporary tables, with one tenant.
    async fn head_engine(url: &str) -> (super::PgAuditLogEngine, sqlx::PgPool, Uuid) {
        use occam_shared::kms_client::{EncryptingMockKmsClient, KmsClient};
        use std::sync::Arc;

        let pool = engine_pool(url).await;
        let kms: Arc<dyn KmsClient> = Arc::new(EncryptingMockKmsClient::new());
        let engine = super::PgAuditLogEngine::new(kms, pool.clone(), "eu-west-gra".into());
        let tenant = Uuid::from_u128(0xa1b2_c3d4_0000_4000_8000_0000_0000_0003);
        sqlx::query("INSERT INTO tenants VALUES ($1, 'eu-west-gra')")
            .bind(tenant)
            .execute(&pool)
            .await
            .unwrap();
        (engine, pool, tenant)
    }

    /// One entry of `action`, written by the engine: chained and MACed under
    /// the tenant's chain key.
    async fn write(engine: &super::PgAuditLogEngine, tenant: Uuid, action: occam_shared::types::AuditAction) {
        let request = crate::audit_log::CreateAuditEntryRequest {
            tenant_id: tenant,
            actor: occam_shared::types::ActorType::Admin,
            actor_id: "head".into(),
            action,
            enclave_id: None,
            details_plaintext: b"{}".to_vec(),
        };
        engine.create_entry(&request).await.expect("create");
    }

    /// The tenant's newest entry as a verification names it, and as a caller
    /// keeps it: `(seq, MAC)`.
    async fn kept_head(engine: &super::PgAuditLogEngine, tenant: Uuid) -> (u64, Vec<u8>) {
        let head = engine
            .verify_chain(tenant, false, &crate::audit_log::WalkRange::default(), None)
            .await
            .unwrap()
            .head
            .expect("a chain with entries names its head");
        (head.seq, head.mac().expect("the head's MAC decodes"))
    }

    /// The head kept off the database, end to end through the engine's own
    /// SQL (`NEWEST_ENTRY_SQL`, `ENTRY_AT_SQL`, `PURGES_AFTER_SQL`): still
    /// there, rewritten, removed with no purge after it, removed with a
    /// purge record somebody wrote without the chain key, and removed by a
    /// purge the engine recorded (adversarial review of 2026-10-05: none of
    /// these statements had run in a test).
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn a_kept_head_is_judged_against_the_rows_the_database_holds() {
        use crate::audit_log::{ChainVerdict, ExpectedHead};
        use occam_shared::types::AuditAction;

        let url = std::env::var(ENV_URL)
            .unwrap_or_else(|_| panic!("{ENV_URL} is not set: this test ran no SQL"));
        let (engine, pool, tenant) = head_engine(&url).await;
        for _ in 0..3 {
            write(&engine, tenant, AuditAction::EnclaveRevoked).await;
        }
        let (seq, mac) = kept_head(&engine, tenant).await;
        let at = i64::try_from(seq).unwrap();
        let judged = |r: &crate::audit_log::ChainVerificationResult| (r.expected_head, r.verdict, r.broken_at_seq);

        let r = engine.verify_chain(tenant, false, &crate::audit_log::WalkRange::default(), Some((seq, mac.clone()))).await.unwrap();
        assert_eq!(judged(&r), (Some(ExpectedHead::Matched), ChainVerdict::Intact, None), "{}", r.message);

        // Rewritten: another MAC at the kept seq.
        sqlx::query("UPDATE audit_log SET hmac = decode('00', 'hex') WHERE seq = $1")
            .bind(at)
            .execute(&pool)
            .await
            .unwrap();
        let r = engine.verify_chain(tenant, false, &crate::audit_log::WalkRange::default(), Some((seq, mac.clone()))).await.unwrap();
        assert_eq!(r.expected_head, Some(ExpectedHead::Differs), "{}", r.message);
        assert_eq!(r.verdict, ChainVerdict::Broken);

        // Removed from the end, as the superuser can: nothing follows it to
        // break, and only the kept head shows it.
        sqlx::query("DELETE FROM audit_log WHERE seq = $1").bind(at).execute(&pool).await.unwrap();
        let r = engine.verify_chain(tenant, false, &crate::audit_log::WalkRange::default(), Some((seq, mac.clone()))).await.unwrap();
        assert_eq!(judged(&r), (Some(ExpectedHead::Missing), ChainVerdict::Broken, Some(seq)), "{}", r.message);
        assert!(r.head.is_some_and(|h| h.seq < seq), "the head named is the newest left");

        // A purge record written by somebody without the chain key is not a purge.
        sqlx::query(
            "INSERT INTO audit_log (seq, timestamp, tenant_id, actor_type, actor_id, action, \
             details_enc, details_size, prev_hmac, hmac, mac_scheme, region) \
             VALUES ($1, now(), $2, 'admin', 'forged', $3, decode('00', 'hex'), 1, \
             decode('00', 'hex'), decode('00', 'hex'), 2, 'eu-west-gra')",
        )
        .bind(at + 100)
        .bind(tenant)
        .bind(AuditAction::AuditLogsPurged.to_string())
        .execute(&pool)
        .await
        .unwrap();
        let r = engine.verify_chain(tenant, false, &crate::audit_log::WalkRange::default(), Some((seq, mac))).await.unwrap();
        assert_eq!(r.expected_head, Some(ExpectedHead::Missing), "{}", r.message);
        sqlx::query("DELETE FROM audit_log WHERE seq = $1").bind(at + 100).execute(&pool).await.unwrap();

        // A purge as `audit_log_purge()` does it: its record written first
        // (api-gw writes `audit.logs_purged` before it purges), then every
        // entry but the records of purges deleted.
        let (seq, mac) = kept_head(&engine, tenant).await;
        write(&engine, tenant, AuditAction::AuditLogsPurged).await;
        sqlx::query("DELETE FROM audit_log WHERE tenant_id = $1 AND action <> $2")
            .bind(tenant)
            .bind(AuditAction::AuditLogsPurged.to_string())
            .execute(&pool)
            .await
            .unwrap();
        let r = engine.verify_chain(tenant, false, &crate::audit_log::WalkRange::default(), Some((seq, mac))).await.unwrap();
        assert_eq!(r.expected_head, Some(ExpectedHead::Purged), "{}", r.message);
        assert_ne!(r.broken_at_seq, Some(seq), "a recorded purge is not a break at the head");
    }

    /// A format-1 row as written before 2026-09-29: `sealed` for details, its
    /// format columns left to their defaults, chained and MACed onto the
    /// tenant's chain as the engine chains.
    async fn insert_format_one(
        engine: &super::PgAuditLogEngine,
        pool: &sqlx::PgPool,
        tenant: Uuid,
        sealed: &[u8],
    ) {
        use super::{chain_timestamp, seq_as_u64};
        use crate::audit_log::build_hmac_message;
        use occam_shared::audit_mac::GENESIS_MAC;
        use occam_shared::types::{ActorType, AuditAction};

        let prev: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT hmac FROM audit_log WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1")
                .bind(tenant)
                .fetch_optional(pool)
                .await
                .unwrap();
        let prev = prev.unwrap_or_else(|| GENESIS_MAC.to_vec());
        let seq: i64 = sqlx::query_scalar("SELECT nextval(pg_get_serial_sequence('audit_log', 'seq'))")
            .fetch_one(pool)
            .await
            .unwrap();
        let ts = chain_timestamp(chrono::Utc::now());
        let (actor, action) = (ActorType::System, AuditAction::AttestationCompleted);
        let message =
            build_hmac_message(seq_as_u64(seq), &ts, tenant, &actor, &action, None, sealed, &prev);
        let mac = engine.chain_key(tenant).await.unwrap().mac(&message).to_vec();
        sqlx::query(concat!(
            "INSERT INTO audit_log (seq, timestamp, tenant_id, actor_type, actor_id, action, ",
            "details_enc, details_size, prev_hmac, hmac, mac_scheme, region) ",
            "VALUES ($1, $2, $3, $4, 'before', $5, $6, 7, $7, $8, 2, 'eu-west-gra')"
        ))
        .bind(seq)
        .bind(ts)
        .bind(tenant)
        .bind(actor.to_string())
        .bind(action.to_string())
        .bind(sealed)
        .bind(prev.as_slice())
        .bind(&mac)
        .execute(pool)
        .await
        .unwrap();
    }

    /// The export's listing through the engine's own SQL (A-CSV,
    /// 2026-10-06): under `legacy_details=withhold`, format-1 rows - one the
    /// KMS opens and one it cannot - are listed with their columns and the
    /// marker, format-2 rows are opened, `total` counts every row, and the
    /// chain verifies intact over the blobs as stored, none rewritten.
    /// Opened, the row the KMS cannot open fails the listing: that path is
    /// unchanged.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn an_export_listing_withholds_format_one_and_the_chain_still_verifies() {
        use crate::audit_log::{ChainVerdict, ListQuery};
        use crate::details_envelope::{LegacyDetails, LEGACY_DETAILS_MARKER};
        use occam_shared::kms_client::{EncryptingMockKmsClient, KmsClient};
        use occam_shared::types::{AuditAction, KeyRef};

        let url = std::env::var(ENV_URL)
            .unwrap_or_else(|_| panic!("{ENV_URL} is not set: this test ran no SQL"));
        let (engine, pool, tenant) = head_engine(&url).await;
        let openable = EncryptingMockKmsClient::new()
            .encrypt(&KeyRef::tenant_encryption_in(tenant, "eu-west-gra"), br#"{"n":1}"#)
            .await
            .unwrap();
        let nobody_opens = b"eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..iv.ciphertext.tag".to_vec();
        insert_format_one(&engine, &pool, tenant, &openable).await;
        insert_format_one(&engine, &pool, tenant, &nobody_opens).await;
        for _ in 0..2 {
            write(&engine, tenant, AuditAction::EnclaveRevoked).await;
        }

        let opening = ListQuery {
            tenant_id: Some(tenant),
            offset: None,
            limit: None,
            action: None,
            actor: None,
            enclave_id: None,
            after: None,
            before: None,
            legacy_details: LegacyDetails::Open,
        };
        assert!(
            engine.list_entries(&opening).await.is_err(),
            "opened, the row the KMS cannot open fails the listing"
        );
        let withholding = ListQuery { legacy_details: LegacyDetails::Withhold, ..opening };
        let views = engine
            .list_entries(&withholding)
            .await
            .expect("nothing withheld reaches the KMS");
        let shown: Vec<bool> = views.iter().map(|v| v.details_withheld).collect();
        assert_eq!(shown, vec![false, false, true, true], "newest first: format 2, then format 1");
        for old in &views[2..] {
            assert_eq!(old.details, LEGACY_DETAILS_MARKER);
            assert_eq!(old.actor_id, "before", "the columns are listed as stored");
        }
        for new in &views[..2] {
            assert_eq!(new.details, serde_json::json!({}));
        }
        assert_eq!(engine.count_entries(&withholding).await.unwrap(), 4, "total counts every row");

        let verdict = engine.verify_chain(tenant, false, &crate::audit_log::WalkRange::default(), None).await.unwrap();
        assert_eq!(verdict.verdict, ChainVerdict::Intact, "{}", verdict.message);
        assert_eq!(verdict.entries_verified, 4);
        let stored: Vec<Vec<u8>> =
            sqlx::query_scalar("SELECT details_enc FROM audit_log WHERE details_format = 1 ORDER BY seq")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(stored, vec![openable, nobody_opens], "nothing was rewritten");
    }

    /// S-AUDWALK (2026-11-10): a chain longer than a page is walked page by
    /// page, each anchored on the previous page's last MAC, to its end; a
    /// page is never `valid` on its own; an entry edited past the first page
    /// is found; a continuation that does not link is a break.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn pg_a_long_chain_is_walked_page_by_page_to_its_end() {
        use crate::audit_log::{ChainVerdict, WalkRange};
        use occam_shared::types::AuditAction;

        async fn walk_all(
            engine: &super::PgAuditLogEngine,
            tenant: Uuid,
        ) -> Vec<crate::audit_log::ChainVerificationResult> {
            let mut range = WalkRange::default();
            let mut pages = Vec::new();
            loop {
                let r = engine.verify_chain(tenant, false, &range, None).await.unwrap();
                let next = r.next_from_seq;
                let last = r.last_hmac.clone();
                pages.push(r);
                match (next, last) {
                    (Some(from), Some(mac)) => {
                        range = WalkRange {
                            from_seq: Some(from),
                            to_seq: None,
                            expected_prev_hmac: Some(occam_shared::crypto::base64url_decode(&mac).unwrap()),
                        };
                    }
                    _ => break,
                }
                assert!(pages.len() < 10, "the walk does not end");
            }
            pages
        }
        let url = std::env::var(ENV_URL)
            .unwrap_or_else(|_| panic!("{ENV_URL} is not set: this test ran no SQL"));
        let (engine, pool, tenant) = head_engine(&url).await;
        let engine = engine.with_walk_page(3);
        for _ in 0..7 {
            write(&engine, tenant, AuditAction::EnclaveRevoked).await;
        }
        let pages = walk_all(&engine, tenant).await;
        assert_eq!(pages.len(), 3, "7 entries in pages of 3");
        for p in &pages[..2] {
            assert!(!p.complete && !p.valid && p.verdict == ChainVerdict::Intact, "{}", p.message);
            assert_eq!(p.entries_verified, 3);
            assert!(p.anchored_at_seq.is_none(), "a chained page is not an anchor");
        }
        let end = pages.last().unwrap();
        assert!(end.complete && end.valid, "{}", end.message);
        assert_eq!(end.entries_verified, 1);

        // An entry of the second page edited: found there.
        let seqs: Vec<i64> = sqlx::query_scalar("SELECT seq FROM audit_log ORDER BY seq").fetch_all(&pool).await.unwrap();
        sqlx::query("UPDATE audit_log SET actor_id = 'edited' WHERE seq = $1").bind(seqs[4]).execute(&pool).await.unwrap();
        let pages = walk_all(&engine, tenant).await;
        let broken = pages.last().unwrap();
        assert_eq!(broken.verdict, ChainVerdict::Broken, "{}", broken.message);
        assert_eq!(broken.broken_at_seq, Some(u64::try_from(seqs[4]).unwrap()));

        // A continuation anchored on another MAC is a break at its first entry.
        let r = engine
            .verify_chain(
                tenant,
                false,
                &WalkRange { from_seq: Some(u64::try_from(seqs[3]).unwrap()), to_seq: None, expected_prev_hmac: Some(vec![9; 32]) },
                None,
            )
            .await
            .unwrap();
        assert_eq!(r.broken_at_seq, Some(u64::try_from(seqs[3]).unwrap()), "{}", r.message);
        // `to_seq` bounds the walk.
        let r = engine
            .verify_chain(tenant, false, &WalkRange { from_seq: None, to_seq: Some(u64::try_from(seqs[1]).unwrap()), expected_prev_hmac: None }, None)
            .await
            .unwrap();
        assert!(r.complete && r.valid && r.entries_verified == 2, "{}", r.message);
    }

    /// S-AUDACTOR (2026-11-10): the engine writes scheme 3; an `actor_id`
    /// rewritten in the database is a break, and an action this build cannot
    /// read is a break, never a stand-in recomputed.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn pg_an_entry_whose_actor_id_or_action_was_rewritten_breaks_the_chain() {
        use crate::audit_log::{ChainVerdict, WalkRange};
        use occam_shared::types::AuditAction;

        let url = std::env::var(ENV_URL)
            .unwrap_or_else(|_| panic!("{ENV_URL} is not set: this test ran no SQL"));
        let (engine, pool, tenant) = head_engine(&url).await;
        for _ in 0..2 {
            write(&engine, tenant, AuditAction::EnclaveRevoked).await;
        }
        let schemes: Vec<i16> = sqlx::query_scalar("SELECT mac_scheme FROM audit_log ORDER BY seq").fetch_all(&pool).await.unwrap();
        assert_eq!(schemes, vec![3, 3]);
        let first: i64 = sqlx::query_scalar("SELECT min(seq) FROM audit_log").fetch_one(&pool).await.unwrap();
        let all = WalkRange::default();
        assert_eq!(engine.verify_chain(tenant, false, &all, None).await.unwrap().verdict, ChainVerdict::Intact);

        sqlx::query("UPDATE audit_log SET actor_id = 'someone-else' WHERE seq = $1").bind(first).execute(&pool).await.unwrap();
        let r = engine.verify_chain(tenant, false, &all, None).await.unwrap();
        assert_eq!((r.verdict, r.broken_at_seq), (ChainVerdict::Broken, Some(u64::try_from(first).unwrap())), "{}", r.message);
        sqlx::query("UPDATE audit_log SET actor_id = 'head', action = 'no.such.action' WHERE seq = $1")
            .bind(first)
            .execute(&pool)
            .await
            .unwrap();
        let r = engine.verify_chain(tenant, false, &all, None).await.unwrap();
        assert_eq!(r.broken_at_seq, Some(u64::try_from(first).unwrap()), "{}", r.message);
    }

    /// S-AUDARCH (2026-11-10), through the engine: a live tenant whose
    /// archive tables hold rows a database writer inserted (a chain key it
    /// knows, sealed by the system tenant) still MACs and verifies under its
    /// own chain key, and a chain key row naming another tenant's key is
    /// refused.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn pg_a_live_tenants_keys_are_its_own_whatever_the_archive_holds() {
        use crate::audit_log::{ChainVerdict, WalkRange};
        use occam_shared::audit_mac::AuditChainKey;
        use occam_shared::kms_client::{EncryptingMockKmsClient, KmsClient};
        use occam_shared::types::{AuditAction, SYSTEM_TENANT_ID};
        use std::sync::Arc;

        let url = std::env::var(ENV_URL)
            .unwrap_or_else(|_| panic!("{ENV_URL} is not set: this test ran no SQL"));
        let pool = engine_pool(&url).await;
        let kms = Arc::new(EncryptingMockKmsClient::new());
        let dyn_kms: Arc<dyn KmsClient> = kms.clone();
        let engine = super::PgAuditLogEngine::new(Arc::clone(&dyn_kms), pool.clone(), "eu-west-gra".into());
        let tenant = Uuid::from_u128(0xa1b2_c3d4_0000_4000_8000_0000_0000_0009);
        sqlx::query("INSERT INTO tenants VALUES ($1, 'eu-west-gra')").bind(tenant).execute(&pool).await.unwrap();
        let forged = AuditChainKey::generate().unwrap();
        let row = crate::archive::ArchivedKey {
            tenant_id: tenant,
            kind: crate::archive::KIND_CHAIN_KEY,
            epoch: crate::archive::CHAIN_KEY_EPOCH,
        };
        let wrapped = crate::archive::wrap_verified(&*kms, "eu-west-gra", row, forged.expose_for_wrapping()).await.unwrap();
        sqlx::query(crate::archive::INSERT_KEY_SQL)
            .bind(tenant)
            .bind(crate::archive::KIND_CHAIN_KEY)
            .bind(crate::archive::CHAIN_KEY_EPOCH)
            .bind(SYSTEM_TENANT_ID)
            .bind("eu-west-gra")
            .bind(&wrapped)
            .execute(&pool)
            .await
            .unwrap();
        write(&engine, tenant, AuditAction::EnclaveRevoked).await;
        let (mac, msg_scheme): (Vec<u8>, i16) =
            sqlx::query_as("SELECT hmac, mac_scheme FROM audit_log WHERE tenant_id = $1").bind(tenant).fetch_one(&pool).await.unwrap();
        assert_eq!(msg_scheme, 3);
        // The entry is not MACed under the forged key: recomputed with it, it
        // does not match.
        let row: super::ChainRow = sqlx::query_as(concat!(chain_row_columns!(), "WHERE tenant_id = $1"))
            .bind(tenant)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(super::chain_row_recomputes(&forged, tenant, &row), Some(false), "MACed under the forged key");
        assert_eq!(row.8, mac);
        let r = engine.verify_chain(tenant, false, &WalkRange::default(), None).await.unwrap();
        assert_eq!(r.verdict, ChainVerdict::Intact, "{}", r.message);

        // A chain key row naming another tenant's key: a cold engine refuses it.
        // `other` must not share `tenant`'s first eight hex digits: OKMS key
        // names carry only those (`T_<region>_<tid8>_HMAC`), so a tenant of
        // the same prefix would name the very same key, its own.
        let other = Uuid::from_u128(0x5d1c_0b7a_0000_4000_8000_0000_0000_000a);
        sqlx::query("INSERT INTO tenants VALUES ($1, 'eu-west-gra')").bind(other).execute(&pool).await.unwrap();
        let foreign = occam_shared::types::KeyRef::audit_hmac_in(tenant, "eu-west-gra");
        let blob = occam_shared::kms_envelope::seal(&*kms, &foreign, forged.expose_for_wrapping()).await.unwrap();
        sqlx::query("INSERT INTO audit_chain_keys (tenant_id, key_ref, wrapped_key) VALUES ($1, $2, $3)")
            .bind(other)
            .bind(foreign.as_str())
            .bind(&blob)
            .execute(&pool)
            .await
            .unwrap();
        let cold = super::PgAuditLogEngine::new(dyn_kms, pool.clone(), "eu-west-gra".into());
        assert!(cold.chain_key(other).await.is_err(), "a chain key wrapped under another tenant's key opened");
    }
}

/// S-DBROLES (the review of 2026-11-07) on a real PostgreSQL: the audit
/// purge runs for a member of `occam_audit_purge` alone. The application role
/// (`occam`, played by a role of this test holding exactly the schema's
/// grants on the function) is refused, through the engine itself; the purge
/// role's session deletes the tenant's entries and spares the purge records.
#[cfg(test)]
mod audit_purge_role_pg {
    use super::PgAuditLogEngine;
    use occam_shared::kms_client::{KmsClient, MockKmsClient};
    use sqlx::postgres::PgPoolOptions;
    use std::sync::Arc;
    use uuid::Uuid;

    const SCHEMA: &str = include_str!("../../database/occam_database.sql");

    /// The statement of the schema that starts with `start`, up to and
    /// including the first `end` after it.
    fn piece(start: &str, end: &str) -> String {
        let schema = SCHEMA.replace("\r\n", "\n");
        let at = schema.find(start).unwrap_or_else(|| panic!("the schema lacks `{start}`"));
        let rest = &schema[at..];
        let stop = rest.find(end).unwrap_or_else(|| panic!("no `{end}` after `{start}`")) + end.len();
        rest[..stop].to_owned()
    }

    /// A pool on `url` whose sessions run as `role`.
    async fn pool_as(url: &str, role: &str) -> sqlx::PgPool {
        let set = format!("SET SESSION AUTHORIZATION {role}");
        PgPoolOptions::new()
            .max_connections(1)
            .after_connect(move |conn, _| {
                let set = set.clone();
                Box::pin(async move {
                    sqlx::query(sqlx::AssertSqlSafe(&*set)).execute(&mut *conn).await?;
                    Ok(())
                })
            })
            .connect(url)
            .await
            .expect("connects")
    }

    /// A trail whose keys are lost (2026-12-11): deleted only by the audit
    /// purge role, only for a deleted tenant whose running delete job
    /// acknowledged the lost keys, and marked so that the purge proceeds.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    #[allow(clippy::too_many_lines, reason = "one database, every guard of the function in turn")]
    async fn pg_a_trail_whose_keys_are_lost_is_deleted_only_as_acknowledged() {
        let url = std::env::var("OCCAM_TEST_DATABASE_URL")
            .expect("OCCAM_TEST_DATABASE_URL: this test was asked for and has no database");
        let name = format!("occam_keyslost_{}", Uuid::new_v4().simple());
        let admin = PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connects");
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&admin).await.expect("a database");
        let base = url.rsplit_once('/').map_or(url.as_str(), |(b, _)| b).to_owned();
        let db_url = format!("{base}/{name}");
        let pool = PgPoolOptions::new().max_connections(1).connect(&db_url).await.expect("connects");
        for stmt in occam_shared::schema_fixture::ddl(SCHEMA) {
            sqlx::query(sqlx::AssertSqlSafe(&*stmt)).execute(&pool).await.unwrap_or_else(|e| panic!("{e}: {stmt}"));
        }
        let role_block = piece(
            "DO $$\nBEGIN\n    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'occam_audit_purge')",
            "END $$;",
        );
        if let Err(e) = sqlx::raw_sql(sqlx::AssertSqlSafe(&*role_block)).execute(&pool).await {
            let code = e.as_database_error().and_then(|d| d.code().map(std::borrow::Cow::into_owned));
            assert!(matches!(code.as_deref(), Some("42710" | "23505")), "the role: {e}");
        }
        sqlx::raw_sql(sqlx::AssertSqlSafe(&*piece("CREATE OR REPLACE FUNCTION audit_keys_lost_purge(p_tenant UUID)", "$$;")))
            .execute(&pool)
            .await
            .expect("the function");
        let app = format!("{name}_app");
        let purger = format!("{name}_purge");
        for stmt in [
            format!("CREATE ROLE {app} NOLOGIN"),
            format!("CREATE ROLE {purger} NOLOGIN IN ROLE occam_audit_purge"),
            format!("GRANT SELECT ON ALL TABLES IN SCHEMA public TO {app}, {purger}"),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(&*stmt)).execute(&pool).await.unwrap_or_else(|e| panic!("{e}: {stmt}"));
        }
        let grants = piece("REVOKE ALL ON FUNCTION audit_keys_lost_purge(UUID) FROM PUBLIC;", "END $$;");
        sqlx::raw_sql(sqlx::AssertSqlSafe(&*grants)).execute(&pool).await.expect("the function's grants");

        let tenant = Uuid::new_v4();
        let s = tenant.simple().to_string();
        sqlx::query(
            "INSERT INTO tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref, status) \
             VALUES ($1, $2, 'eu-west-gra', $3, $4, 'active')",
        )
        .bind(tenant)
        .bind(format!("t-{s}"))
        .bind(format!("T_{s}_ENC"))
        .bind(format!("T_{s}_PKI"))
        .execute(&pool)
        .await
        .expect("the tenant");
        for action in ["enclave.revoked", "attestation.completed"] {
            sqlx::query(
                "INSERT INTO audit_log (tenant_id, actor_type, actor_id, action, details_enc, \
                 details_size, prev_hmac, hmac, region) \
                 VALUES ($1, 'admin', 'a', $2, '\\x00', 1, '\\x00', '\\x00', 'eu-west-gra')",
            )
            .bind(tenant)
            .bind(action)
            .execute(&pool)
            .await
            .expect("an entry");
        }
        sqlx::query("INSERT INTO audit_chain_keys (tenant_id, key_ref, wrapped_key) VALUES ($1, $2, '\\x00')")
            .bind(tenant)
            .bind(format!("T_eu-west-gra_{}_HMAC", &s[..8]))
            .execute(&pool)
            .await
            .expect("a chain key");
        let left = || async {
            sqlx::query_scalar::<_, i64>(
                "SELECT (SELECT count(*) FROM audit_log WHERE tenant_id = $1) \
                      + (SELECT count(*) FROM audit_chain_keys WHERE tenant_id = $1)",
            )
            .bind(tenant)
            .fetch_one(&pool)
            .await
            .expect("a count")
        };
        let kms = MockKmsClient::new();
        let as_purger = pool_as(&db_url, &purger).await;
        let as_app = pool_as(&db_url, &app).await;

        // An active tenant: refused before OKMS is asked.
        let refused = crate::archive::archive_lost_keys(&pool, Some(&as_purger), &kms, tenant).await;
        assert!(matches!(refused, Err(crate::archive::ArchiveError::NotDeleted(_))), "{refused:?}");
        sqlx::query("UPDATE tenants SET status = 'deleted' WHERE id = $1").bind(tenant).execute(&pool).await.expect("deleted");

        // No running delete job that acknowledged the lost keys: the function refuses.
        let refused = crate::archive::archive_lost_keys(&pool, Some(&as_purger), &kms, tenant).await;
        assert!(refused.is_err(), "deleted without an acknowledged job: {refused:?}");
        sqlx::query(
            "INSERT INTO tenant_purge_jobs (tenant_id, mode, step, requested_by, keys_lost_acknowledged) \
             VALUES ($1, 'delete', 'archive_audit', 'op', false)",
        )
        .bind(tenant)
        .execute(&pool)
        .await
        .expect("a job");
        let refused = crate::archive::archive_lost_keys(&pool, Some(&as_purger), &kms, tenant).await;
        assert!(refused.is_err(), "deleted under a job that did not acknowledge: {refused:?}");
        sqlx::query("UPDATE tenant_purge_jobs SET keys_lost_acknowledged = true WHERE tenant_id = $1")
            .bind(tenant)
            .execute(&pool)
            .await
            .expect("acknowledged");

        // Not as a service role, nor without the purge role's connection.
        let refused = crate::archive::archive_lost_keys(&pool, Some(&as_app), &kms, tenant).await;
        assert!(refused.is_err(), "deleted as the service role: {refused:?}");
        let refused = crate::archive::archive_lost_keys(&pool, None, &kms, tenant).await;
        assert!(matches!(refused, Err(crate::archive::ArchiveError::NoPurgeRole)), "{refused:?}");
        assert_eq!(left().await, 3, "a refusal deleted something");

        // As the purge role, under the acknowledged job: deleted and marked.
        let done = crate::archive::archive_lost_keys(&pool, Some(&as_purger), &kms, tenant).await.expect("deleted");
        assert!(done.keys_lost && !done.already_complete);
        assert_eq!(left().await, 0, "the trail or the chain key stayed");
        let mark: bool = sqlx::query_scalar("SELECT keys_lost FROM audit_tenant_archives WHERE tenant_id = $1")
            .bind(tenant)
            .fetch_one(&pool)
            .await
            .expect("the mark");
        assert!(mark);
        let again = crate::archive::archive_lost_keys(&pool, Some(&as_purger), &kms, tenant).await.expect("again");
        assert!(again.already_complete && again.keys_lost);

        drop((as_purger, as_app, pool));
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!("DROP DATABASE {name} WITH (FORCE)"))).execute(&admin).await;
        for role in [&app, &purger] {
            let _ = sqlx::query(sqlx::AssertSqlSafe(format!("DROP OWNED BY {role}"))).execute(&admin).await;
            let _ = sqlx::query(sqlx::AssertSqlSafe(format!("DROP ROLE IF EXISTS {role}"))).execute(&admin).await;
        }
    }

    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn pg_only_the_audit_purge_role_purges() {
        let url = std::env::var("OCCAM_TEST_DATABASE_URL")
            .expect("OCCAM_TEST_DATABASE_URL: this test was asked for and has no database");
        let name = format!("occam_auditpurge_{}", Uuid::new_v4().simple());
        let admin = PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connects");
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&admin).await.expect("a database");
        let base = url.rsplit_once('/').map_or(url.as_str(), |(b, _)| b).to_owned();
        let db_url = format!("{base}/{name}");
        let pool = PgPoolOptions::new().max_connections(1).connect(&db_url).await.expect("connects");
        for stmt in occam_shared::schema_fixture::ddl(SCHEMA) {
            sqlx::query(sqlx::AssertSqlSafe(&*stmt)).execute(&pool).await.unwrap_or_else(|e| panic!("{e}: {stmt}"));
        }
        sqlx::raw_sql(sqlx::AssertSqlSafe(&*piece("CREATE OR REPLACE FUNCTION audit_log_purge(p_tenant UUID)", "$$;")))
            .execute(&pool)
            .await
            .expect("the function");
        // The role is cluster-wide: tests running at once race on its
        // creation, and the loser's duplicate is the role existing.
        let role_block = piece(
            "DO $$\nBEGIN\n    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'occam_audit_purge')",
            "END $$;",
        );
        if let Err(e) = sqlx::raw_sql(sqlx::AssertSqlSafe(&*role_block)).execute(&pool).await {
            let code = e.as_database_error().and_then(|d| d.code().map(std::borrow::Cow::into_owned));
            assert!(matches!(code.as_deref(), Some("42710" | "23505")), "the role: {e}");
        }
        let app = format!("{name}_app");
        let purger = format!("{name}_purge");
        for stmt in [
            format!("CREATE ROLE {app} NOLOGIN"),
            format!("CREATE ROLE {purger} NOLOGIN IN ROLE occam_audit_purge"),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(&*stmt)).execute(&pool).await.unwrap_or_else(|e| panic!("{e}: {stmt}"));
        }
        let grants = piece("REVOKE ALL ON FUNCTION audit_log_purge(UUID) FROM PUBLIC;", "END $$;")
            .replace("'occam'", &format!("'{app}'"))
            .replace(" occam;", &format!(" {app};"));
        sqlx::raw_sql(sqlx::AssertSqlSafe(&*grants)).execute(&pool).await.expect("the function's grants");

        let tenant = Uuid::new_v4();
        let s = tenant.simple().to_string();
        sqlx::query(
            "INSERT INTO tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref) \
             VALUES ($1, $2, 'eu-west-gra', $3, $4)",
        )
        .bind(tenant)
        .bind(format!("t-{s}"))
        .bind(format!("T_{s}_ENC"))
        .bind(format!("T_{s}_PKI"))
        .execute(&pool)
        .await
        .expect("the tenant");
        for action in ["enclave.revoked", "attestation.completed", "audit.logs_purged"] {
            sqlx::query(
                "INSERT INTO audit_log (tenant_id, actor_type, actor_id, action, details_enc, \
                 details_size, prev_hmac, hmac, region) \
                 VALUES ($1, 'admin', 'a', $2, '\\x00', 1, '\\x00', '\\x00', 'eu-west-gra')",
            )
            .bind(tenant)
            .bind(action)
            .execute(&pool)
            .await
            .expect("an entry");
        }
        let count = || async {
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM audit_log WHERE tenant_id = $1")
                .bind(tenant)
                .fetch_one(&pool)
                .await
                .expect("a count")
        };

        let kms: Arc<dyn KmsClient> = Arc::new(MockKmsClient::new());
        let as_occam = PgAuditLogEngine::new(Arc::clone(&kms), pool.clone(), "eu-west-gra".into())
            .with_purge_pool(Some(pool_as(&db_url, &app).await));
        assert!(as_occam.purge_entries(Some(tenant)).await.is_err(), "occam purged the audit log");
        assert_eq!(count().await, 3, "occam deleted entries");

        let as_purger = PgAuditLogEngine::new(Arc::clone(&kms), pool.clone(), "eu-west-gra".into())
            .with_purge_pool(Some(pool_as(&db_url, &purger).await));
        let gone = as_purger.purge_entries(Some(tenant)).await.expect("the purge role purges");
        assert_eq!(gone, vec![(tenant, 2)]);
        assert_eq!(count().await, 1, "the purge record went, or an entry stayed");

        drop((as_occam, as_purger, pool));
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!("DROP DATABASE {name} WITH (FORCE)"))).execute(&admin).await;
        for role in [&app, &purger] {
            let _ = sqlx::query(sqlx::AssertSqlSafe(format!("DROP ROLE IF EXISTS {role}"))).execute(&admin).await;
        }
    }
}
