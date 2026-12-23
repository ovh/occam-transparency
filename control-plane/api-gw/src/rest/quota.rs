//! The per-tenant ceilings of `occam_shared::tenant_quota`, applied to the
//! writes that store (SEC-QUOTA-1, the customer-readiness review of
//! 2026-12-05).
//!
//! Two counts per write, both refusing `409 OCCAM_ERR_014` past the ceiling:
//!
//! - [`precheck`], before the audit entry and without a lock: a tenant at
//!   its ceiling is refused with no entry written. It holds a database
//!   connection for one statement.
//! - [`check`], in the transaction of the write, after the entry and after
//!   every call to another service (audit-svc, the key service): it takes
//!   the tenant's advisory lock for the kind, waiting at most
//!   `tenant_quota::LOCK_WAIT_MS` (`503` past it), and counts again. The
//!   lock is held until the transaction ends, so two concurrent writes of
//!   one tenant are counted one after the other, and nothing slow runs
//!   under it: a count, the write, the commit.
//!
//! The first version of this module took the lock before the entry. A
//! handler then held a pooled connection and the lock across the call to
//! audit-svc, and every concurrent write of the tenant held another
//! connection while it waited for the lock with no bound: one credential,
//! with audit-svc slow, could take the whole pool from every other tenant.
//! `the_lock_is_taken_after_the_entry_and_the_count_before_it` holds the
//! order. What it costs: two writes that cross the ceiling together are
//! both past [`precheck`], and the one refused by [`check`] leaves an entry
//! that describes a request, as an entry written before its action does.
//!
//! Callers: `policies::create_policy` and `update_policy` (policies,
//! allowlist bytes), `secrets::store_secret`, `mrenclaves::add_mrenclave`
//! and `approve_computed` (their `check` is in `store_registered` and
//! `store_computed`, after the row's MAC key is loaded),
//! `enrolment_credentials::create`.

use axum::http::StatusCode;
use axum::response::Response;
use occam_shared::tenant_quota::{self, Kind};
use occam_shared::OccamErrorCode;
use uuid::Uuid;

use super::error_response;

/// The lock of one tenant and kind, held to the end of the transaction.
pub const LOCK_SQL: &str = "SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text, $2))";

/// The transaction's `lock_timeout`, in milliseconds as text: the wait for
/// [`LOCK_SQL`], then `0` again so that the write keeps the session's own.
pub const LOCK_WAIT_SQL: &str = "SELECT set_config('lock_timeout', $1, true)";

/// PostgreSQL's `lock_not_available`: the wait for the lock ran out.
const LOCK_NOT_AVAILABLE: &str = "55P03";

/// The tenant's policies, retired ones included.
pub const COUNT_POLICIES_SQL: &str = "SELECT count(*) FROM policies WHERE tenant_id = $1";

/// The tenant's secrets but the one stored again under its name.
pub const COUNT_SECRETS_SQL: &str = "SELECT count(*) FROM released_secrets WHERE tenant_id = $1 AND name <> $2";

/// The tenant's measurements but the one registered again.
pub const COUNT_MEASUREMENTS_SQL: &str =
    "SELECT count(*) FROM mrenclave_whitelist WHERE tenant_id = $1 AND mrenclave <> $2";

/// The tenant's live enrolment credentials.
pub const COUNT_LIVE_CREDENTIALS_SQL: &str = "SELECT count(*) FROM enrolment_credentials \
     WHERE tenant_id = $1 AND revoked_at IS NULL AND expires_at > NOW()";

/// The tenant's enrolment credentials, revoked and expired ones included:
/// no route deletes a credential's row.
pub const COUNT_CREDENTIALS_SQL: &str = "SELECT count(*) FROM enrolment_credentials WHERE tenant_id = $1";

/// The bytes of the tenant's allowlists but the one of the policy written.
pub const SUM_ALLOWLIST_SQL: &str = "SELECT COALESCE(sum(octet_length(k8s_allowlist)), 0)::bigint \
     FROM policies WHERE tenant_id = $1 AND id <> $2";

/// What a write adds, with what it replaces.
#[derive(Debug, Clone, Copy)]
pub enum Adding<'a> {
    /// A new policy.
    Policy,
    /// A secret stored under `name` (a replacement adds nothing).
    Secret(&'a str),
    /// A measurement on the whitelist (registered again, it adds nothing).
    Measurement(&'a [u8]),
    /// A new enrolment credential, among the live ones.
    LiveCredential,
    /// A new enrolment credential, among all the tenant ever created.
    Credential,
    /// `bytes` of allowlist on the policy `policy` (its previous allowlist
    /// replaced).
    Allowlist {
        /// The policy written (a new id for a create).
        policy: Uuid,
        /// The allowlist's length.
        bytes: usize,
    },
}

impl Adding<'_> {
    const fn kind(self) -> Kind {
        match self {
            Self::Policy => Kind::Policies,
            Self::Secret(_) => Kind::Secrets,
            Self::Measurement(_) => Kind::Measurements,
            Self::LiveCredential => Kind::LiveEnrolmentCredentials,
            Self::Credential => Kind::EnrolmentCredentials,
            Self::Allowlist { .. } => Kind::AllowlistBytes,
        }
    }
}

/// What the tenant holds of the kind, and what the write adds.
async fn count<'e, E>(db: E, tenant: Uuid, adding: Adding<'_>) -> Result<(i64, i64), sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let (held, added): (i64, i64) = match adding {
        Adding::Policy => (sqlx::query_scalar(COUNT_POLICIES_SQL).bind(tenant).fetch_one(db).await?, 1),
        Adding::Secret(name) => (sqlx::query_scalar(COUNT_SECRETS_SQL).bind(tenant).bind(name).fetch_one(db).await?, 1),
        Adding::Measurement(value) => {
            (sqlx::query_scalar(COUNT_MEASUREMENTS_SQL).bind(tenant).bind(value).fetch_one(db).await?, 1)
        }
        Adding::LiveCredential => (sqlx::query_scalar(COUNT_LIVE_CREDENTIALS_SQL).bind(tenant).fetch_one(db).await?, 1),
        Adding::Credential => (sqlx::query_scalar(COUNT_CREDENTIALS_SQL).bind(tenant).fetch_one(db).await?, 1),
        Adding::Allowlist { policy, bytes } => (
            sqlx::query_scalar(SUM_ALLOWLIST_SQL).bind(tenant).bind(policy).fetch_one(db).await?,
            i64::try_from(bytes).unwrap_or(i64::MAX),
        ),
    };
    Ok((held, added))
}

/// The refusal of a count past its ceiling, or `Ok`.
fn decided(tenant: Uuid, kind: Kind, held: i64, added: i64) -> Result<(), Box<Response>> {
    tenant_quota::refusal(kind, held, added).map_or(Ok(()), |sentence| {
        tracing::warn!(%tenant, ?kind, held, added, "a write refused at the tenant's ceiling");
        Err(Box::new(error_response(StatusCode::CONFLICT, OccamErrorCode::ValidationFailed, &sentence)))
    })
}

fn unavailable(e: &sqlx::Error) -> Response {
    crate::rest::read_unavailable("tenant's stored objects", e)
}

/// Counts without a lock, before the audit entry: a tenant at its ceiling
/// is refused before anything is written, its entry included. Not the
/// decision under concurrency: [`check`] is.
///
/// # Errors
///
/// The response to send instead of going on: `409 OCCAM_ERR_014` past the
/// ceiling, `503 OCCAM_ERR_012` when the database cannot be read.
pub async fn precheck<'e, E>(db: E, tenant: Uuid, adding: Adding<'_>) -> Result<(), Box<Response>>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let (held, added) = count(db, tenant, adding).await.map_err(|e| Box::new(unavailable(&e)))?;
    decided(tenant, adding.kind(), held, added)
}

/// Takes the lock, counts, and answers the refusal to send, or `Ok`. A
/// read that fails is a 503, never a pass. Called in the transaction of the
/// write, immediately before it: nothing but the database is asked between
/// this call and the commit.
///
/// # Errors
///
/// The response to send instead of writing: `409 OCCAM_ERR_014` past the
/// ceiling, `503 OCCAM_ERR_012` when the database cannot be read or the
/// lock is not had within `tenant_quota::LOCK_WAIT_MS`.
pub async fn check(conn: &mut sqlx::PgConnection, tenant: Uuid, adding: Adding<'_>) -> Result<(), Box<Response>> {
    let kind = adding.kind();
    sqlx::query(LOCK_WAIT_SQL)
        .bind(tenant_quota::LOCK_WAIT_MS.to_string())
        .execute(&mut *conn)
        .await
        .map_err(|e| Box::new(unavailable(&e)))?;
    if let Err(e) = sqlx::query(LOCK_SQL).bind(tenant).bind(kind.lock_key()).execute(&mut *conn).await {
        if e.as_database_error().and_then(sqlx::error::DatabaseError::code).as_deref() == Some(LOCK_NOT_AVAILABLE) {
            tracing::warn!(%tenant, ?kind, "a write gave up waiting for the tenant's ceiling lock");
            return Err(Box::new(error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                OccamErrorCode::KmsUnavailable,
                "Other writes of this tenant are in progress: nothing was written, try again",
            )));
        }
        return Err(Box::new(unavailable(&e)));
    }
    sqlx::query(LOCK_WAIT_SQL).bind("0").execute(&mut *conn).await.map_err(|e| Box::new(unavailable(&e)))?;
    let (held, added) = count(&mut *conn, tenant, adding).await.map_err(|e| Box::new(unavailable(&e)))?;
    decided(tenant, kind, held, added)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each write path that stores counts before its audit entry, without
    /// a lock, and takes the lock only after the entry and after every call
    /// to another service, read from the sources: a write that skips one
    /// compiles and passes every other test, and a lock taken before the
    /// entry holds a pooled connection across the call to audit-svc while
    /// the tenant's other writes wait for it, each on a connection.
    ///
    /// `after` is the last thing the function asks of another service (the
    /// entry; for the two whitelist writers, the MAC key). To watch it
    /// fail: remove one call, or move a `check` above its entry.
    #[test]
    fn the_lock_is_taken_after_the_entry_and_the_count_before_it() {
        let locked = concat!("quota::", "check(");
        for (file, function, after, prechecks, lock, locks) in [
            (include_str!("policies.rs"), "async fn create_policy(", "require_policy_entry(", 2, locked, 2),
            (include_str!("policies.rs"), "async fn update_policy(", "require_policy_entry(", 1, locked, 1),
            (include_str!("secrets.rs"), "async fn store_secret(", "require_secret_entry(", 1, locked, 1),
            (include_str!("mrenclaves.rs"), "async fn add_mrenclave(", ".require(entry)", 1, locked, 0),
            (include_str!("mrenclaves.rs"), "async fn approve_computed(", ".require(entry)", 1, locked, 0),
            // The two whitelist writers take the lock through `counted_tx`.
            (include_str!("mrenclaves.rs"), "async fn store_registered(", "row_mac(", 0, "counted_tx(", 1),
            (include_str!("mrenclaves.rs"), "async fn store_computed(", "row_mac(", 0, "counted_tx(", 1),
            (include_str!("mrenclaves.rs"), "async fn counted_tx(", ".begin()", 0, locked, 1),
            (include_str!("enrolment_credentials.rs"), "async fn create(", ".require(AuditEntry {", 1, locked, 1),
        ] {
            let start = file.find(function).unwrap_or_else(|| panic!("{function} not found"));
            let body = &file[start..start + file[start..].find("\n}\n").expect("its end")];
            let after_at = body.find(after).unwrap_or_else(|| panic!("{function}: no {after}"));
            assert_eq!(body.matches(after).count(), 1, "{function}: {after} twice");
            assert_eq!(body.matches(concat!("quota::", "precheck(")).count(), prechecks, "{function}: its counts");
            assert_eq!(body.matches(lock).count(), locks, "{function}: its locked counts");
            if let Some(last) = body.rfind(concat!("quota::", "precheck(")) {
                assert!(last < after_at, "{function}: counted after its audit entry");
            }
            if let Some(first) = body.find(lock) {
                assert!(after_at < first, "{function}: the tenant's lock is taken before {after}");
                let rest = &body[first..];
                for slow in [".require(", "require_secret_entry(", "require_policy_entry(", "row_mac(", "state.kms"] {
                    assert!(!rest.contains(slow), "{function}: {slow} under the tenant's lock");
                }
            }
        }
    }

    /// A credential is counted twice over, among the live ones and among
    /// all of them, before the entry and under the locks: both loops of
    /// `create` run over the same two kinds. To watch it fail: drop
    /// `Adding::Credential` from `ceilings`.
    #[test]
    fn a_credential_is_counted_among_the_live_ones_and_among_all() {
        let file = include_str!("enrolment_credentials.rs");
        let start = file.find("async fn create(").expect("create");
        let body = &file[start..start + file[start..].find("\n}\n").expect("its end")];
        assert!(
            body.contains(concat!(
                "let ceilings = [crate::rest::quota::Adding::LiveCredential, ",
                "crate::rest::quota::Adding::Credential];"
            )),
            "one of the two ceilings is not counted"
        );
        assert_eq!(body.matches("for adding in ceilings {").count(), 2, "counted once only");
    }

    /// The wait for the lock is bounded, and the bound is lifted before the
    /// write. To watch it fail: drop the first `LOCK_WAIT_SQL` of `check`.
    #[test]
    fn the_wait_for_the_lock_is_bounded() {
        let file = include_str!("quota.rs");
        let start = file.find("pub async fn check(").expect("check");
        let body = &file[start..start + file[start..].find("\n}\n").expect("its end")];
        let bounded = body.find("sqlx::query(LOCK_WAIT_SQL)").expect("no bound on the wait");
        let lock = body.find("sqlx::query(LOCK_SQL)").expect("no lock");
        let lifted = body.rfind("sqlx::query(LOCK_WAIT_SQL)").expect("no bound on the wait");
        assert!(bounded < lock && lock < lifted, "the lock is waited for without a bound");
        assert!(body[bounded..lock].contains("LOCK_WAIT_MS"), "the bound is not the documented one");
        assert!(LOCK_WAIT_SQL.contains("'lock_timeout', $1, true"), "a bound that outlives its transaction");
    }

    /// The lock takes the kind's own key, and every count is of the
    /// tenant's rows.
    #[test]
    fn the_counts_are_the_tenant_s() {
        for sql in [
            COUNT_POLICIES_SQL,
            COUNT_SECRETS_SQL,
            COUNT_MEASUREMENTS_SQL,
            COUNT_LIVE_CREDENTIALS_SQL,
            COUNT_CREDENTIALS_SQL,
            SUM_ALLOWLIST_SQL,
        ] {
            assert!(sql.contains("WHERE tenant_id = $1"), "{sql}");
        }
        // A revoked or expired credential keeps its row, and is counted.
        assert!(!COUNT_CREDENTIALS_SQL.contains("revoked_at"), "{COUNT_CREDENTIALS_SQL}");
        assert!(!COUNT_CREDENTIALS_SQL.contains("expires_at"), "{COUNT_CREDENTIALS_SQL}");
        assert!(LOCK_SQL.contains("pg_advisory_xact_lock"), "a lock that outlives its transaction");
    }

    /// The check against a real database, as `occam_api_gw`: a tenant at its
    /// ceiling of live enrolment credentials is refused `409`, with and
    /// without the lock, a revoked credential frees room among the live
    /// ones and none among all of them, another tenant is not counted, and
    /// a second transaction of the same tenant waits for the first one's
    /// lock, no longer than the bound: it is answered `503` then, and at
    /// once after the first one ends.
    ///
    /// To watch it fail: drop `revoked_at IS NULL` from
    /// `COUNT_LIVE_CREDENTIALS_SQL`, take the lock with another key per
    /// call, or drop the first `LOCK_WAIT_SQL` of `check`.
    #[tokio::test]
    #[ignore = "pg_integration: needs OCCAM_TEST_DATABASE_URL (a superuser)"]
    async fn pg_integration_a_tenant_at_its_ceiling_is_refused_under_its_lock() {
        use occam_shared::service_identity::Service;
        use occam_shared::service_roles_fixture::{test_url, ScratchDb};
        let Some(url) = test_url() else { return };
        let db = ScratchDb::new(&url).await;
        let (full, other) = (Uuid::new_v4(), Uuid::new_v4());
        for tenant in [full, other] {
            let s = tenant.simple().to_string();
            sqlx::query(
                "INSERT INTO tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref) \
                 VALUES ($1, $2, 'eu-west-gra', $3, $4)",
            )
            .bind(tenant)
            .bind(format!("t-{s}"))
            .bind(format!("T_{s}_ENC"))
            .bind(format!("T_{s}_PKI"))
            .execute(&db.admin)
            .await
            .expect("the tenant");
        }
        // The ceiling's worth of live credentials, each with its own key.
        sqlx::query(
            "INSERT INTO enrolment_credentials (id, tenant_id, public_key, expires_at, created_by) \
             SELECT gen_random_uuid(), $1, \
                    '\\x04'::bytea || sha256(convert_to('x' || g, 'UTF8')) || sha256(convert_to('y' || g, 'UTF8')), \
                    NOW() + INTERVAL '1 day', 'test' \
             FROM generate_series(1, $2) AS g",
        )
        .bind(full)
        .bind(tenant_quota::MAX_LIVE_ENROLMENT_CREDENTIALS)
        .execute(&db.admin)
        .await
        .expect("the credentials");

        let pool = db.pool_as(Service::ApiGw).await;
        let mut tx = pool.begin().await.expect("a transaction");
        let refused = check(&mut tx, full, Adding::LiveCredential).await.expect_err("one past the ceiling passed");
        assert_eq!(refused.status(), StatusCode::CONFLICT);
        let refused = precheck(&pool, full, Adding::LiveCredential).await.expect_err("one past the ceiling passed");
        assert_eq!(refused.status(), StatusCode::CONFLICT);
        precheck(&pool, other, Adding::LiveCredential).await.expect("another tenant's rows were counted");
        check(&mut tx, other, Adding::LiveCredential).await.expect("another tenant's rows were counted");
        tx.rollback().await.expect("rolled back");

        sqlx::query(
            "UPDATE enrolment_credentials SET revoked_at = NOW(), revoked_by = 'test' \
             WHERE id = (SELECT id FROM enrolment_credentials WHERE tenant_id = $1 LIMIT 1)",
        )
        .bind(full)
        .execute(&db.admin)
        .await
        .expect("one revoked");
        let mut first = pool.begin().await.expect("a transaction");
        check(&mut first, full, Adding::LiveCredential).await.expect("a revoked credential still counts");
        // Among all the tenant's credentials the revoked one still counts.
        let all: i64 = sqlx::query_scalar(COUNT_CREDENTIALS_SQL).bind(full).fetch_one(&pool).await.expect("count");
        assert_eq!(all, tenant_quota::MAX_LIVE_ENROLMENT_CREDENTIALS, "a revoked credential left the total");
        precheck(&pool, full, Adding::Credential).await.expect("far under the ceiling of all credentials");

        // The same tenant and kind in a second transaction: it waits, and
        // no longer than the bound. The test has a limit of its own, so that
        // a wait without a bound fails it instead of hanging it: `first`
        // holds the lock until this answers.
        let mut second = pool.begin().await.expect("a second transaction");
        let started = std::time::Instant::now();
        let limit = std::time::Duration::from_secs(30);
        let gave_up = tokio::time::timeout(limit, check(&mut second, full, Adding::LiveCredential))
            .await
            .expect("the wait for the tenant's lock has no bound")
            .expect_err("two transactions of one tenant counted at once");
        assert_eq!(gave_up.status(), StatusCode::SERVICE_UNAVAILABLE);
        let waited = i64::try_from(started.elapsed().as_millis()).expect("milliseconds");
        assert!(waited >= tenant_quota::LOCK_WAIT_MS - 100, "it did not wait for the lock: {waited} ms");
        assert!(waited < tenant_quota::LOCK_WAIT_MS + 5_000, "it waited past its bound: {waited} ms");
        drop(second);
        first.rollback().await.expect("rolled back");
        let mut third = pool.begin().await.expect("a third transaction");
        check(&mut third, full, Adding::LiveCredential).await.expect("the lock outlived its transaction");
        third.rollback().await.expect("rolled back");
        pool.close().await;
        db.drop().await;
    }
}
