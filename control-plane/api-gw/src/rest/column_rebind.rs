//! The rewrite of api-gw's sealed columns into their bound form (S-DBAD).
//!
//! # Why (2026-12-11)
//!
//! Since S-DBAD every new blob of `released_secrets.ciphertext`, of
//! `whitelist_mac_keys.wrapped_key` and (lot G, 2026-12-11) of the two
//! sealed whitelists of `policies` is bound to its column and its row
//! (`occam_shared::column_binding`). `enclaves`' two measurements are
//! enrollment-svc's, the one service that reads them, and its own pass
//! rewrites them (`pg_stores::rebind_sealed_measurements`). The rows written before are not: they
//! open the old way while `column_binding::LEGACY_UNBOUND_ACCEPTED` holds,
//! and that is the window S-DBAD leaves open. This job closes the data half
//! of it: it reads the unbound rows a batch at a time, in key order from
//! where the last batch stopped (a row it cannot open never blocks the ones
//! after it), opens each the old way, seals it bound, and writes it back
//! only if the row still holds the blob it read (compare-and-set), so a
//! store that wins the race is never overwritten and two replicas running
//! it at once do the work twice at worst, never wrongly. A row it cannot
//! open (its tenant's key destroyed, OKMS refusing) is logged and left as
//! it is.
//!
//! Not audited: it changes no secret, no policy and no verdict, only the
//! form of a ciphertext, and its plaintext never leaves the process. The
//! counts it logs at the end of a pass are what tell an operator the window
//! can be closed: `left` zero, and no unbound row in any sealed column,
//! then the release that sets `LEGACY_UNBOUND_ACCEPTED` to false.

use std::time::Duration;

use occam_shared::column_binding::{self, Field};
use occam_shared::tenant_key_migration::{self, EnvelopeTable};
use uuid::Uuid;

use crate::AppState;

/// Rows read per batch.
const BATCH: i64 = 100;

/// Pause between two passes.
const PASS_INTERVAL: Duration = Duration::from_secs(3600);

/// The unbound rows after `($1, $2)` in key order: a blob not starting
/// with `kms_envelope::MAGIC_BOUND` (`OCCENV2\0`, its hex below).
const UNBOUND_SECRETS_SQL: &str = "SELECT tenant_id, name, ciphertext FROM released_secrets \
     WHERE substring(ciphertext FROM 1 FOR 8) <> '\\x4f4343454e563200'::bytea \
       AND (tenant_id, name) > ($1, $2) \
     ORDER BY tenant_id, name LIMIT $3";

/// Compare-and-set on the blob read.
const REBIND_SECRET_SQL: &str = "UPDATE released_secrets SET ciphertext = $3 \
     WHERE tenant_id = $1 AND name = $2 AND ciphertext = $4";

/// The policies with a sealed list not yet bound, after `($1, $2)` in key
/// order: a non-empty MRENCLAVE list, or a non-empty MRSIGNER list of a
/// format that seals it (every format but 1,
/// `policy_whitelist::stored_shape`), not starting with
/// `kms_envelope::MAGIC_BOUND`.
const UNBOUND_POLICIES_SQL: &str = "SELECT tenant_id, id, whitelist_format, \
     mrenclave_whitelist_enc, mrsigner_whitelist_enc FROM policies \
     WHERE ((octet_length(mrenclave_whitelist_enc) > 0 \
             AND substring(mrenclave_whitelist_enc FROM 1 FOR 8) <> '\\x4f4343454e563200'::bytea) \
         OR (whitelist_format <> 1 AND octet_length(mrsigner_whitelist_enc) > 0 \
             AND substring(mrsigner_whitelist_enc FROM 1 FOR 8) <> '\\x4f4343454e563200'::bytea)) \
       AND (tenant_id, id) > ($1, $2) \
     ORDER BY tenant_id, id LIMIT $3";

/// Compare-and-set on both lists and the format as read. A retired policy
/// is rewritten too: its retirement is not touched (its trigger refuses a
/// change of `retired_at`, not of a list).
const REBIND_POLICY_SQL: &str = "UPDATE policies SET mrenclave_whitelist_enc = $3, mrsigner_whitelist_enc = $4 \
     WHERE tenant_id = $1 AND id = $2 AND whitelist_format = $5 \
       AND mrenclave_whitelist_enc = $6 AND mrsigner_whitelist_enc = $7";

/// One row of [`UNBOUND_POLICIES_SQL`].
type PolicyLists = (Uuid, Uuid, i16, Vec<u8>, Vec<u8>);

/// What one pass did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Pass {
    /// Rows rewritten.
    pub rebound: u64,
    /// Rows left unbound: not opened, or changed under the job.
    pub left: u64,
}

/// Run a pass at start, then one an hour, forever.
pub async fn run_forever(state: AppState) {
    loop {
        match secrets_pass(&state).await {
            Ok(p) => tracing::info!(
                rebound = p.rebound,
                left = p.left,
                "S-DBAD: released_secrets.ciphertext rebound"
            ),
            Err(e) => tracing::error!(error = %e, "S-DBAD: the secrets' rebind pass could not read the database"),
        }
        match policies_pass(&state).await {
            Ok(p) => tracing::info!(
                rebound = p.rebound,
                left = p.left,
                "S-DBAD: policies.mrenclave_whitelist_enc and mrsigner_whitelist_enc rebound"
            ),
            Err(e) => tracing::error!(error = %e, "S-DBAD: the policies' rebind pass could not read the database"),
        }
        match tenant_key_migration::rebind_all(&state.db, &*state.kms, EnvelopeTable::WhitelistMac).await {
            Ok((rebound, left)) => tracing::info!(rebound, left, "S-DBAD: whitelist_mac_keys.wrapped_key rebound"),
            Err(e) => tracing::error!(error = %e, "S-DBAD: the MAC keys' rebind pass could not read the database"),
        }
        tokio::time::sleep(PASS_INTERVAL).await;
    }
}

/// One pass over `released_secrets`, in key order.
///
/// # Errors
///
/// A database read or write that failed.
pub async fn secrets_pass(state: &AppState) -> Result<Pass, sqlx::Error> {
    let mut out = Pass::default();
    let mut after: (Uuid, String) = (Uuid::nil(), String::new());
    loop {
        let rows: Vec<(Uuid, String, Vec<u8>)> = sqlx::query_as(UNBOUND_SECRETS_SQL)
            .bind(after.0)
            .bind(&after.1)
            .bind(BATCH)
            .fetch_all(&state.db)
            .await?;
        let Some(last) = rows.last() else {
            return Ok(out);
        };
        after = (last.0, last.1.clone());
        for (tenant_id, name, blob) in rows {
            if rebind_secret(state, tenant_id, &name, &blob).await? {
                out.rebound += 1;
            } else {
                out.left += 1;
            }
        }
    }
}

/// One secret: `Ok(true)` when rewritten.
async fn rebind_secret(state: &AppState, tenant_id: Uuid, name: &str, blob: &[u8]) -> Result<bool, sqlx::Error> {
    let Ok(Some(region)) = state.tenant_regions.of(tenant_id).await else {
        tracing::warn!(%tenant_id, %name, "S-DBAD: no region for the secret's tenant, left unbound");
        return Ok(false);
    };
    let row = [Field::Uuid(tenant_id), Field::Text(name)];
    let bound = match column_binding::rebind_for_tenant(
        &*state.kms,
        tenant_id,
        &region,
        column_binding::RELEASED_SECRETS_CIPHERTEXT,
        &row,
        blob,
    )
    .await
    {
        Ok(Some(b)) => b,
        // Selected as unbound, so not reached; nothing to write.
        Ok(None) => return Ok(true),
        Err(e) => {
            tracing::warn!(%tenant_id, %name, error = %e, "S-DBAD: a secret could not be opened, left unbound");
            return Ok(false);
        }
    };
    let done = sqlx::query(REBIND_SECRET_SQL)
        .bind(tenant_id)
        .bind(name)
        .bind(&bound)
        .bind(blob)
        .execute(&state.db)
        .await?;
    Ok(done.rows_affected() == 1)
}

/// One pass over `policies`, in key order.
///
/// # Errors
///
/// A database read or write that failed.
pub async fn policies_pass(state: &AppState) -> Result<Pass, sqlx::Error> {
    let mut out = Pass::default();
    let mut after = (Uuid::nil(), Uuid::nil());
    loop {
        let rows: Vec<PolicyLists> = sqlx::query_as(UNBOUND_POLICIES_SQL)
            .bind(after.0)
            .bind(after.1)
            .bind(BATCH)
            .fetch_all(&state.db)
            .await?;
        let Some(last) = rows.last() else {
            return Ok(out);
        };
        after = (last.0, last.1);
        for row in rows {
            if rebind_policy(state, row).await? {
                out.rebound += 1;
            } else {
                out.left += 1;
            }
        }
    }
}

/// One list as it is to be stored: bound, or as it was when it is empty,
/// held in the clear by its format, or already bound.
async fn rebound_list(
    state: &AppState,
    (tenant_id, policy_id, column): (Uuid, Uuid, column_binding::Column),
    region: &str,
    sealed: bool,
    blob: &[u8],
) -> Result<Vec<u8>, occam_shared::errors::KmsError> {
    if !sealed || blob.is_empty() {
        return Ok(blob.to_vec());
    }
    let row = column_binding::tenant_row(tenant_id, policy_id);
    Ok(column_binding::rebind_for_tenant(&*state.kms, tenant_id, region, column, &row, blob)
        .await?
        .unwrap_or_else(|| blob.to_vec()))
}

/// One policy: `Ok(true)` when rewritten.
async fn rebind_policy(state: &AppState, (tenant_id, id, format, mrenclave, mrsigner): PolicyLists) -> Result<bool, sqlx::Error> {
    let Some(shape) = occam_shared::policy_whitelist::stored_shape(format) else {
        tracing::warn!(%tenant_id, policy_id = %id, format, "S-DBAD: a policy of an unknown whitelist_format, left unbound");
        return Ok(false);
    };
    let Ok(Some(region)) = state.tenant_regions.of(tenant_id).await else {
        tracing::warn!(%tenant_id, policy_id = %id, "S-DBAD: no region for the policy's tenant, left unbound");
        return Ok(false);
    };
    let (Ok(me), Ok(ms)) = (
        rebound_list(
            state,
            (tenant_id, id, column_binding::POLICIES_MRENCLAVE_WHITELIST),
            &region,
            shape.mrenclave_encrypted,
            &mrenclave,
        )
        .await,
        rebound_list(
            state,
            (tenant_id, id, column_binding::POLICIES_MRSIGNER_WHITELIST),
            &region,
            shape.mrsigner_encrypted,
            &mrsigner,
        )
        .await,
    ) else {
        tracing::warn!(%tenant_id, policy_id = %id, "S-DBAD: a policy's list could not be opened, left unbound");
        return Ok(false);
    };
    let done = sqlx::query(REBIND_POLICY_SQL)
        .bind(tenant_id)
        .bind(id)
        .bind(&me)
        .bind(&ms)
        .bind(format)
        .bind(&mrenclave)
        .bind(&mrsigner)
        .execute(&state.db)
        .await?;
    Ok(done.rows_affected() == 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The SQL's tag is `kms_envelope::MAGIC_BOUND`, byte for byte.
    #[test]
    fn the_sql_tag_is_the_bound_magic() {
        let hex = occam_shared::policy_whitelist::to_hex(occam_shared::kms_envelope::MAGIC_BOUND);
        assert!(UNBOUND_SECRETS_SQL.contains(&format!("'\\x{hex}'::bytea")), "{UNBOUND_SECRETS_SQL}");
    }

    /// The policies' pass: the tag twice, the MRSIGNER list only where its
    /// format seals it (1 is the one that does not, `stored_shape`), and a
    /// compare-and-set on both lists and the format.
    #[test]
    fn the_policies_pass_reads_sealed_unbound_lists_and_writes_compare_and_set() {
        let hex = occam_shared::policy_whitelist::to_hex(occam_shared::kms_envelope::MAGIC_BOUND);
        assert_eq!(UNBOUND_POLICIES_SQL.matches(&format!("<> '\\x{hex}'::bytea")).count(), 2);
        let plain = occam_shared::policy_whitelist::FORMAT_MRSIGNER_PLAINTEXT;
        assert!(UNBOUND_POLICIES_SQL.contains(&format!("whitelist_format <> {plain} AND")));
        for format in [plain, occam_shared::policy_whitelist::FORMAT_BOTH_ENCRYPTED, occam_shared::policy_whitelist::FORMAT_LENGTH_PREFIXED] {
            let shape = occam_shared::policy_whitelist::stored_shape(format).expect("a known format");
            assert!(shape.mrenclave_encrypted);
            assert_eq!(shape.mrsigner_encrypted, format != plain, "format {format}");
        }
        assert!(UNBOUND_POLICIES_SQL.contains("AND (tenant_id, id) > ($1, $2)"));
        assert!(REBIND_POLICY_SQL.contains("AND mrenclave_whitelist_enc = $6 AND mrsigner_whitelist_enc = $7"));
        assert!(REBIND_POLICY_SQL.contains("AND whitelist_format = $5"));
    }

    /// Every write is a compare-and-set on the blob it read, and every read
    /// goes on from the last key: a row that cannot be opened never holds
    /// back the ones after it.
    #[test]
    fn every_rewrite_is_a_compare_and_set_and_the_reads_move_on() {
        assert!(REBIND_SECRET_SQL.contains("AND ciphertext = $4"));
        assert!(UNBOUND_SECRETS_SQL.contains("AND (tenant_id, name) > ($1, $2)"));
    }
}
