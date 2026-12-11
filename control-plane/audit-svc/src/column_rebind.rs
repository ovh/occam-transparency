//! The rewrite of audit-svc's wrapped keys into their bound form (S-DBAD).
//!
//! # Why (2026-12-11)
//!
//! Since S-DBAD the wrapping of every new audit data key, chain key and
//! archived key is bound to its column and its row
//! (`occam_shared::column_binding`). The rows written before are not: they
//! open the old way while `column_binding::LEGACY_UNBOUND_ACCEPTED` holds.
//! This job rewrites them, as api-gw's `rest::column_rebind` does its
//! columns: in key order from where the last batch stopped, opened the old
//! way, sealed bound, read back and compared, written only if the row
//! still holds the blob read (compare-and-set). Nothing it does moves an
//! inner key: no MAC is recomputed, no entry re-sealed, the chain proves
//! what it proved.
//!
//! An archived tenant's `audit_data_keys` and `audit_chain_keys` rows are
//! skipped: its OKMS keys are destroyed after its archive is marked, so
//! they cannot be opened, and nothing reads them any more (its keys are
//! read from `audit_key_archive`, which this job rewrites under the system
//! tenant's key). They stay unbound, unreadable either way.
//!
//! Not audited: it changes no entry and no key, only the form of a
//! wrapping. `audit_data_keys` and `audit_key_archive` are append-only by
//! grant; the rewrite needs `UPDATE` on their wrapped column alone (the
//! schema's lot E block, a column grant: no other column can be changed).

use std::time::Duration;

use occam_shared::column_binding::{self, Field};
use occam_shared::kms_client::KmsClient;
use occam_shared::tenant_key_migration::{self, EnvelopeTable};
use occam_shared::types::SYSTEM_TENANT_ID;
use sqlx::PgPool;
use uuid::Uuid;

/// Rows read per batch.
const BATCH: i64 = 100;

/// Pause between two passes.
const PASS_INTERVAL: Duration = Duration::from_secs(3600);

/// Unbound data keys of tenants not archived, after `($1, $2)`.
const UNBOUND_DATA_KEYS_SQL: &str = "SELECT d.tenant_id, d.key_epoch, d.wrapped_dek FROM audit_data_keys d \
     WHERE substring(d.wrapped_dek FROM 1 FOR 8) <> '\\x4f4343454e563200'::bytea \
       AND NOT EXISTS (SELECT 1 FROM audit_tenant_archives a WHERE a.tenant_id = d.tenant_id) \
       AND (d.tenant_id, d.key_epoch) > ($1, $2) \
     ORDER BY d.tenant_id, d.key_epoch LIMIT $3";

const REBIND_DATA_KEY_SQL: &str = "UPDATE audit_data_keys SET wrapped_dek = $3 \
     WHERE tenant_id = $1 AND key_epoch = $2 AND wrapped_dek = $4";

/// Unbound chain keys of tenants not archived, after `$1`.
const UNBOUND_CHAIN_KEYS_SQL: &str = "SELECT c.tenant_id FROM audit_chain_keys c \
     WHERE substring(c.wrapped_key FROM 1 FOR 8) <> '\\x4f4343454e563200'::bytea \
       AND NOT EXISTS (SELECT 1 FROM audit_tenant_archives a WHERE a.tenant_id = c.tenant_id) \
       AND c.tenant_id > $1 \
     ORDER BY c.tenant_id LIMIT $2";

/// Unbound archived keys, after `($1, $2, $3)`.
const UNBOUND_ARCHIVE_SQL: &str = "SELECT tenant_id, kind, key_epoch, sealed_by_tenant, sealed_region, wrapped \
     FROM audit_key_archive \
     WHERE substring(wrapped FROM 1 FOR 8) <> '\\x4f4343454e563200'::bytea \
       AND (tenant_id, kind, key_epoch) > ($1, $2, $3) \
     ORDER BY tenant_id, kind, key_epoch LIMIT $4";

const REBIND_ARCHIVE_SQL: &str = "UPDATE audit_key_archive SET wrapped = $4 \
     WHERE tenant_id = $1 AND kind = $2 AND key_epoch = $3 AND wrapped = $5";

/// Rewritten and left, per pass.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Pass {
    /// Rows rewritten.
    pub rebound: u64,
    /// Rows left unbound: not opened, refused, or changed under the job.
    pub left: u64,
}

impl Pass {
    const fn count(&mut self, rebound: bool) {
        if rebound {
            self.rebound += 1;
        } else {
            self.left += 1;
        }
    }
}

/// Run the three passes at start, then once an hour, forever.
/// `deployment_region` is the only region an archive is opened in
/// (`archive::sealer_refusal`).
pub async fn run_forever(pool: PgPool, kms: std::sync::Arc<dyn KmsClient>, deployment_region: String) {
    loop {
        match data_keys_pass(&pool, &*kms).await {
            Ok(p) => tracing::info!(rebound = p.rebound, left = p.left, "S-DBAD: audit_data_keys.wrapped_dek rebound"),
            Err(e) => tracing::error!(error = %e, "S-DBAD: the data keys' rebind pass could not use the database"),
        }
        match chain_keys_pass(&pool, &*kms).await {
            Ok(p) => tracing::info!(rebound = p.rebound, left = p.left, "S-DBAD: audit_chain_keys.wrapped_key rebound"),
            Err(e) => tracing::error!(error = %e, "S-DBAD: the chain keys' rebind pass could not use the database"),
        }
        match archive_pass(&pool, &*kms, &deployment_region).await {
            Ok(p) => tracing::info!(rebound = p.rebound, left = p.left, "S-DBAD: audit_key_archive.wrapped rebound"),
            Err(e) => tracing::error!(error = %e, "S-DBAD: the archive's rebind pass could not use the database"),
        }
        tokio::time::sleep(PASS_INTERVAL).await;
    }
}

/// One pass over `audit_data_keys`.
///
/// # Errors
///
/// A database read or write that failed.
pub async fn data_keys_pass(pool: &PgPool, kms: &dyn KmsClient) -> Result<Pass, sqlx::Error> {
    let mut out = Pass::default();
    let mut after = (Uuid::nil(), i32::MIN);
    loop {
        let rows: Vec<(Uuid, i32, Vec<u8>)> = sqlx::query_as(UNBOUND_DATA_KEYS_SQL)
            .bind(after.0)
            .bind(after.1)
            .bind(BATCH)
            .fetch_all(pool)
            .await?;
        let Some(last) = rows.last() else {
            return Ok(out);
        };
        after = (last.0, last.1);
        for (tenant_id, epoch, wrapped) in rows {
            let Ok(Some(region)) = occam_shared::tenant_region::lookup(pool, tenant_id).await else {
                tracing::warn!(%tenant_id, epoch, "S-DBAD: no region for an audit data key's tenant, left unbound");
                out.count(false);
                continue;
            };
            let row = [Field::Uuid(tenant_id), Field::Int(i64::from(epoch))];
            let column = column_binding::AUDIT_DATA_KEYS_WRAPPED_DEK;
            let Some(bound) = checked_rebind_for_tenant(kms, tenant_id, &region, column, &row, &wrapped).await else {
                tracing::warn!(%tenant_id, epoch, "S-DBAD: an audit data key could not be rebound, left unbound");
                out.count(false);
                continue;
            };
            let done = sqlx::query(REBIND_DATA_KEY_SQL)
                .bind(tenant_id)
                .bind(epoch)
                .bind(&bound)
                .bind(&wrapped)
                .execute(pool)
                .await?;
            out.count(done.rows_affected() == 1);
        }
    }
}

/// One pass over `audit_chain_keys`, through the one re-seal of a wrapped
/// key (`tenant_key_migration::rebind_envelope`, its own-key check
/// included).
///
/// # Errors
///
/// A database read that failed.
pub async fn chain_keys_pass(pool: &PgPool, kms: &dyn KmsClient) -> Result<Pass, sqlx::Error> {
    let mut out = Pass::default();
    let mut after = Uuid::nil();
    loop {
        let tenants: Vec<Uuid> =
            sqlx::query_scalar(UNBOUND_CHAIN_KEYS_SQL).bind(after).bind(BATCH).fetch_all(pool).await?;
        let Some(&last) = tenants.last() else {
            return Ok(out);
        };
        after = last;
        for tenant_id in tenants {
            match tenant_key_migration::rebind_envelope(pool, kms, EnvelopeTable::AuditChain, tenant_id).await {
                Ok(done) => out.count(done),
                Err(e) => {
                    tracing::warn!(%tenant_id, error = %e, "S-DBAD: an audit chain key left unbound");
                    out.count(false);
                }
            }
        }
    }
}

/// One pass over `audit_key_archive`: only a row sealed by the system
/// tenant in this deployment's region is opened (S-AUDARCH).
///
/// # Errors
///
/// A database read or write that failed.
pub async fn archive_pass(pool: &PgPool, kms: &dyn KmsClient, deployment_region: &str) -> Result<Pass, sqlx::Error> {
    let mut out = Pass::default();
    let mut after = (Uuid::nil(), String::new(), i32::MIN);
    loop {
        let rows: Vec<(Uuid, String, i32, Uuid, String, Vec<u8>)> = sqlx::query_as(UNBOUND_ARCHIVE_SQL)
            .bind(after.0)
            .bind(&after.1)
            .bind(after.2)
            .bind(BATCH)
            .fetch_all(pool)
            .await?;
        let Some(last) = rows.last() else {
            return Ok(out);
        };
        after = (last.0, last.1.clone(), last.2);
        for (tenant_id, kind, epoch, by, region, wrapped) in rows {
            if let Some(refusal) = crate::archive::sealer_refusal(by, &region, deployment_region) {
                tracing::warn!(%tenant_id, %kind, epoch, %refusal, "S-DBAD: an archived key not opened, left unbound");
                out.count(false);
                continue;
            }
            let row = [Field::Uuid(tenant_id), Field::Text(&kind), Field::Int(i64::from(epoch))];
            let column = column_binding::AUDIT_KEY_ARCHIVE_WRAPPED;
            let Some(bound) =
                checked_rebind_for_tenant(kms, SYSTEM_TENANT_ID, deployment_region, column, &row, &wrapped).await
            else {
                tracing::warn!(%tenant_id, %kind, epoch, "S-DBAD: an archived key could not be rebound, left unbound");
                out.count(false);
                continue;
            };
            let done = sqlx::query(REBIND_ARCHIVE_SQL)
                .bind(tenant_id)
                .bind(&kind)
                .bind(epoch)
                .bind(&bound)
                .bind(&wrapped)
                .execute(pool)
                .await?;
            out.count(done.rows_affected() == 1);
        }
    }
}

/// The bound form of an unbound wrapping under a tenant's `_ENC` key, read
/// back and compared with the old one's plaintext before it is returned:
/// a key lost here is an audit trail lost. `None` when it cannot be opened,
/// is already bound, or the round trip differs.
async fn checked_rebind_for_tenant(
    kms: &dyn KmsClient,
    tenant_id: Uuid,
    region: &str,
    column: column_binding::Column,
    row: &[Field<'_>],
    wrapped: &[u8],
) -> Option<Vec<u8>> {
    let bound = column_binding::rebind_for_tenant(kms, tenant_id, region, column, row, wrapped).await.ok()??;
    let before = column_binding::open_for_tenant(kms, tenant_id, region, column, row, wrapped).await.ok()?;
    let after = column_binding::open_for_tenant(kms, tenant_id, region, column, row, &bound).await.ok()?;
    (before.as_bytes() == after.as_bytes()).then_some(bound)
}

#[cfg(test)]
mod tests {
    use super::*;
    use occam_shared::kms_client::EncryptingMockKmsClient;

    /// Every read skips the bound form (`kms_envelope::MAGIC_BOUND`).
    #[test]
    fn the_sql_tag_is_the_bound_magic() {
        let hex = occam_shared::policy_whitelist::to_hex(occam_shared::kms_envelope::MAGIC_BOUND);
        for sql in [UNBOUND_DATA_KEYS_SQL, UNBOUND_CHAIN_KEYS_SQL, UNBOUND_ARCHIVE_SQL] {
            assert!(sql.contains(&format!("'\\x{hex}'::bytea")), "{sql}");
        }
    }

    /// Every write is a compare-and-set on the blob read, and an archived
    /// tenant's own wrapped keys are never selected.
    #[test]
    fn every_rewrite_is_a_compare_and_set() {
        assert!(REBIND_DATA_KEY_SQL.ends_with("AND wrapped_dek = $4"));
        assert!(REBIND_ARCHIVE_SQL.ends_with("AND wrapped = $5"));
        for sql in [UNBOUND_DATA_KEYS_SQL, UNBOUND_CHAIN_KEYS_SQL] {
            assert!(sql.contains("NOT EXISTS (SELECT 1 FROM audit_tenant_archives"), "{sql}");
        }
    }

    /// A legacy wrapping comes back bound, opening to the same key under its
    /// row and not under another epoch's.
    #[tokio::test]
    async fn a_legacy_data_key_is_rebound_to_its_row() {
        let kms = EncryptingMockKmsClient::new();
        let tenant = Uuid::from_u128(0x7777_0000_0000_4000_8000_0000_0000_0001);
        let raw = [9u8; 32];
        let legacy = occam_shared::tenant_crypto::seal(&kms, tenant, "eu-west-gra", &raw).await.expect("sealed");
        let column = column_binding::AUDIT_DATA_KEYS_WRAPPED_DEK;
        let row = [Field::Uuid(tenant), Field::Int(1)];
        let bound = checked_rebind_for_tenant(&kms, tenant, "eu-west-gra", column, &row, &legacy)
            .await
            .expect("rebound");
        assert!(occam_shared::kms_envelope::is_bound(&bound));
        let opened = column_binding::open_for_tenant(&kms, tenant, "eu-west-gra", column, &row, &bound)
            .await
            .expect("opens under its row");
        assert_eq!(opened.as_bytes(), raw.as_slice());
        let epoch_2 = [Field::Uuid(tenant), Field::Int(2)];
        assert!(column_binding::open_for_tenant(&kms, tenant, "eu-west-gra", column, &epoch_2, &bound).await.is_err());
        // Already bound: nothing to rewrite.
        assert!(checked_rebind_for_tenant(&kms, tenant, "eu-west-gra", column, &row, &bound).await.is_none());
    }
}
