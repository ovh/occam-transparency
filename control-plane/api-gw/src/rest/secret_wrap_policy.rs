//! A tenant's requirement of `secret_wrap` v2 (2026-10-24, lot PQ-2, Q-PQ-4)
//! and v3 (2026-12-02, lot PQ-4-KEM).
//!
//! ```text
//! GET /tenants/:id/secret-wrap-policy - the settings, the cutover, and the
//!                                       tenant's enclaves that could not meet each
//! PUT /tenants/:id/secret-wrap-policy - {"require_secret_wrap_v2": true,
//!                                        "require_secret_wrap_v3": true, "force": false}
//! ```
//!
//! Each requirement is optional in the body since that day (absent leaves
//! it as it is; a body naming neither is a 400). `require_secret_wrap_v3`: `tenants.require_secret_wrap_v3`, off by default and one-way like
//! v2's. On, a release to the tenant answers nothing to an enclave that
//! registered no MLKEM1024-P384 key (an agent of before 2026-12-02): no v2,
//! no v1, no clear form. No date turns it on for every tenant
//! (`occam_shared::secret_wrap::v3_required`). Turning it on is refused 409
//! while live enclaves of the tenant hold no such key, unless `force`.
//!
//! # What it sets
//!
//! `tenants.require_secret_wrap_v2`. Off by default. On, a release to the
//! tenant answers nothing to an enclave that registered no X-Wing key: neither
//! a v1 wrap (ECIES over P-256, which a quantum computer opens from a
//! recording) nor the clear form. From the cutover, 2027-01-01T00:00:00Z (the
//! user's decision of 2026-10-24; `OCCAM_SECRET_WRAP_V2_CUTOVER` moves it),
//! every tenant requires it whatever the setting. The one answer is
//! `occam_shared::secret_wrap::v2_required`, which the release asks.
//!
//! # Who
//!
//! The tenant itself, or an administrator for any tenant: the rule of the
//! enrolment policy (`enrolment_credentials::policy_tenant`). Another
//! tenant's id is 404.
//!
//! # Refusals, in order
//!
//! - 404 for a tenant the caller may not see;
//! - 409 for `false` once it is `true`: one-way, as the enrolment
//!   requirement (and a trigger holds it against any other statement);
//! - 409 when turning it on would leave live enclaves of the tenant with no
//!   X-Wing key (agents of before 2026-10-24) unable to receive anything,
//!   unless `force`, which the entry records;
//! - 503 `OCCAM_ERR_016` when the `tenant.secret_wrap_policy_changed` entry
//!   was not stored: nothing changes.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use occam_shared::audit_client::AuditEntry;
use occam_shared::secret_wrap;
use occam_shared::{AuditAction, OccamErrorCode};

use crate::middleware::auth::AuthIdentity;
use crate::middleware::tenant_ctx::TenantCtx;
use crate::rest::enrolment_credentials::policy_tenant;
use crate::rest::error_response;
use crate::AppState;

/// Register the routes (mounted under `/api/v1`).
pub fn routes() -> Router<AppState> {
    Router::new().route("/tenants/{id}/secret-wrap-policy", get(get_policy).put(put_policy))
}

/// A tenant's v2 requirement, as the API shows it.
#[derive(Debug, Serialize)]
pub struct SecretWrapPolicy {
    /// The tenant.
    pub tenant_id: Uuid,
    /// The tenant's setting (`tenants.require_secret_wrap_v2`).
    pub require_secret_wrap_v2: bool,
    /// Whether a release needs v2 now: the setting, or the cutover
    /// (`occam_shared::secret_wrap::v2_required`).
    pub effective_required: bool,
    /// From this instant every tenant requires v2.
    pub cutover: DateTime<Utc>,
    /// The tenant's enclaves not revoked that registered neither an X-Wing
    /// nor an MLKEM1024-P384 key: what would receive nothing once v2 is
    /// required.
    pub enclaves_without_xwing_key: i64,
    /// The tenant's v3 setting (`tenants.require_secret_wrap_v3`,
    /// 2026-12-02, lot PQ-4-KEM). No date overrides it.
    pub require_secret_wrap_v3: bool,
    /// The tenant's enclaves not revoked that registered no MLKEM1024-P384
    /// key: what would receive nothing once v3 is required.
    pub enclaves_without_mlkem1024p384_key: i64,
}

/// Body of `PUT /tenants/:id/secret-wrap-policy`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutSecretWrapPolicy {
    /// `true` to require v2. `false` is refused once it is true: one-way.
    /// Absent (since 2026-12-02) leaves the setting as it is; a body naming
    /// neither requirement is refused 400.
    #[serde(default)]
    pub require_secret_wrap_v2: Option<bool>,
    /// `true` to require v3 (2026-12-02). Absent leaves the setting as it
    /// is; `false` is refused once it is true: one-way.
    #[serde(default)]
    pub require_secret_wrap_v3: Option<bool>,
    /// Turn a requirement on although enclaves of the tenant registered no
    /// key that meets it. Recorded in the audit entry.
    #[serde(default)]
    pub force: bool,
}

/// The settings and the tenant's live enclaves that could not meet each:
/// without an X-Wing or an MLKEM1024-P384 key (v2), without an
/// MLKEM1024-P384 key (v3). One bind: the tenant.
const READ_SQL: &str = "SELECT t.require_secret_wrap_v2, \
     (SELECT count(*) FROM enclaves e WHERE e.tenant_id = t.id AND e.status != 'revoked' \
         AND e.encryption_pubkey_xwing IS NULL AND e.encryption_pubkey_mlkem1024p384 IS NULL), \
     t.require_secret_wrap_v3, \
     (SELECT count(*) FROM enclaves e WHERE e.tenant_id = t.id AND e.status != 'revoked' \
         AND e.encryption_pubkey_mlkem1024p384 IS NULL) \
     FROM tenants t WHERE t.id = $1";

/// The write, after its entry: ONE statement for both requirements, so
/// that what the entry says changed is what changed, all of it or none.
/// Binds: the tenant, whether v2 is turned on, whether v3 is. `OR` only ever
/// leaves a requirement as it is or turns it on.
///
/// Until 2026-12-05 there were two statements outside any transaction: the
/// second failing left v2 on for good and v3 off under an entry recording
/// both.
const WRITE_SQL: &str = "UPDATE tenants SET require_secret_wrap_v2 = require_secret_wrap_v2 OR $2, require_secret_wrap_v3 = require_secret_wrap_v3 OR $3 WHERE id = $1";

/// Turn on the requirements named, in the one statement.
async fn write(db: &sqlx::PgPool, tenant_id: Uuid, turn_on_v2: bool, turn_on_v3: bool) -> Result<(), sqlx::Error> {
    sqlx::query(WRITE_SQL).bind(tenant_id).bind(turn_on_v2).bind(turn_on_v3).execute(db).await.map(|_| ())
}

/// The refusal of `false` once the requirement is on.
pub const ONE_WAY: &str =
    "The requirement is one-way: a tenant that requires secret_wrap v2 cannot stop requiring it";

/// The refusal of a body that names no requirement (2026-12-02).
pub const NEITHER: &str = "Name require_secret_wrap_v2, require_secret_wrap_v3, or both";

/// The refusal of `false` once the v3 requirement is on (2026-12-02).
pub const ONE_WAY_V3: &str =
    "The requirement is one-way: a tenant that requires secret_wrap v3 cannot stop requiring it";

/// The 409's message when enclaves of the tenant could not receive anything
/// once v3 is required (2026-12-02).
fn without_mlkem_refusal(count: i64) -> String {
    format!(
        "{count} enclave(s) of this tenant registered no MLKEM1024-P384 key (an agent of before 2026-12-02): \
         once secret_wrap v3 is required they receive no secret at all. Rebuild their images with \
         the current agent first, or pass force=true."
    )
}

/// The details of the entry when the v3 requirement is turned on.
fn change_details_v3(force: bool, without: i64) -> String {
    format!("require_secret_wrap_v3: false -> true force={force} without_mlkem1024p384_key={without}")
}

/// The 409's message when enclaves of the tenant could not receive anything.
fn without_xwing_refusal(count: i64) -> String {
    format!(
        "{count} enclave(s) of this tenant registered no X-Wing key (an agent of before 2026-10-24): \
         once secret_wrap v2 is required they receive no secret at all. Rebuild their images with \
         the current agent first, or pass force=true."
    )
}

/// The details of the `tenant.secret_wrap_policy_changed` entry.
fn change_details(force: bool, without: i64) -> String {
    format!("require_secret_wrap_v2: false -> true force={force} without_xwing_key={without}")
}

async fn read(state: &AppState, tenant_id: Uuid) -> Result<Option<SecretWrapPolicy>, sqlx::Error> {
    let row: Option<(bool, i64, bool, i64)> =
        sqlx::query_as(READ_SQL).bind(tenant_id).fetch_optional(&state.db).await?;
    let cutover_unix = secret_wrap::v2_cutover_unix();
    let cutover = DateTime::from_timestamp(cutover_unix, 0).unwrap_or_default();
    Ok(row.map(|(setting, without, setting_v3, without_v3)| SecretWrapPolicy {
        tenant_id,
        require_secret_wrap_v2: setting,
        effective_required: secret_wrap::v2_required(setting, Utc::now().timestamp(), cutover_unix),
        cutover,
        enclaves_without_xwing_key: without,
        require_secret_wrap_v3: secret_wrap::v3_required(setting_v3),
        enclaves_without_mlkem1024p384_key: without_v3,
    }))
}

fn not_found() -> Response {
    error_response(StatusCode::NOT_FOUND, OccamErrorCode::ResourceNotFound, "No such tenant")
}

fn unavailable(what: &str, e: &sqlx::Error) -> Response {
    tracing::error!(error = %e, "secret wrap policy: {what} failed");
    error_response(
        StatusCode::SERVICE_UNAVAILABLE,
        OccamErrorCode::KmsUnavailable,
        "Could not read or write the secret wrap policy",
    )
}

/// `GET /tenants/:id/secret-wrap-policy`.
async fn get_policy(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Path(id): Path<Uuid>,
) -> Response {
    let Some(tenant_id) = policy_tenant(identity.as_ref().map(|e| &e.0), tenant_ctx.tenant_id, id) else {
        return not_found();
    };
    match read(&state, tenant_id).await {
        Ok(Some(p)) => (StatusCode::OK, Json(p)).into_response(),
        Ok(None) => not_found(),
        Err(e) => unavailable("reading the setting", &e),
    }
}

/// `PUT /tenants/:id/secret-wrap-policy` - require v2.
///
/// The refusals are the module's, in its order. Unchanged: 200 with the
/// current state and no entry.
async fn put_policy(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Path(id): Path<Uuid>,
    Json(body): Json<PutSecretWrapPolicy>,
) -> Response {
    let identity = identity.as_ref().map(|e| &e.0);
    let Some(tenant_id) = policy_tenant(identity, tenant_ctx.tenant_id, id) else {
        return not_found();
    };
    let current = match read(&state, tenant_id).await {
        Ok(Some(p)) => p,
        Ok(None) => return not_found(),
        Err(e) => return unavailable("reading the setting", &e),
    };
    if body.require_secret_wrap_v2.is_none() && body.require_secret_wrap_v3.is_none() {
        return error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, NEITHER);
    }
    let want_v2 = body.require_secret_wrap_v2.unwrap_or(current.require_secret_wrap_v2);
    let want_v3 = body.require_secret_wrap_v3.unwrap_or(current.require_secret_wrap_v3);
    let turn_on_v2 = !current.require_secret_wrap_v2 && want_v2;
    let turn_on_v3 = !current.require_secret_wrap_v3 && want_v3;
    if current.require_secret_wrap_v2 && !want_v2 {
        return error_response(StatusCode::CONFLICT, OccamErrorCode::ValidationFailed, ONE_WAY);
    }
    if current.require_secret_wrap_v3 && !want_v3 {
        return error_response(StatusCode::CONFLICT, OccamErrorCode::ValidationFailed, ONE_WAY_V3);
    }
    if !turn_on_v2 && !turn_on_v3 {
        return (StatusCode::OK, Json(current)).into_response();
    }
    if turn_on_v2 && current.enclaves_without_xwing_key > 0 && !body.force {
        return error_response(
            StatusCode::CONFLICT,
            OccamErrorCode::ValidationFailed,
            &without_xwing_refusal(current.enclaves_without_xwing_key),
        );
    }
    if turn_on_v3 && current.enclaves_without_mlkem1024p384_key > 0 && !body.force {
        return error_response(
            StatusCode::CONFLICT,
            OccamErrorCode::ValidationFailed,
            &without_mlkem_refusal(current.enclaves_without_mlkem1024p384_key),
        );
    }
    let details = [
        turn_on_v2.then(|| change_details(body.force, current.enclaves_without_xwing_key)),
        turn_on_v3.then(|| change_details_v3(body.force, current.enclaves_without_mlkem1024p384_key)),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join("; ");
    let actor = crate::middleware::auth::audit_actor(identity, tenant_ctx.tenant_id);
    let entry = AuditEntry {
        tenant_id,
        actor: actor.kind,
        actor_id: actor.id,
        action: AuditAction::TenantSecretWrapPolicyChanged,
        enclave_id: None,
        details_plaintext: details.into_bytes(),
    };
    if state.audit_client.require(entry).await.is_err() {
        return crate::rest::audit_unavailable();
    }
    if let Err(e) = write(&state.db, tenant_id, turn_on_v2, turn_on_v3).await {
        return unavailable("writing the setting", &e);
    }
    match read(&state, tenant_id).await {
        Ok(Some(p)) => (StatusCode::OK, Json(p)).into_response(),
        Ok(None) => not_found(),
        Err(e) => unavailable("reading the setting back", &e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_body_requires_the_field_and_refuses_another() {
        let read = |s: &str| serde_json::from_str::<PutSecretWrapPolicy>(s);
        // `{}` parses (each field optional since 2026-12-02) and the handler
        // refuses it 400 (`NEITHER`).
        let empty = read("{}").expect("reads");
        assert!(empty.require_secret_wrap_v2.is_none() && empty.require_secret_wrap_v3.is_none());
        assert!(read(r#"{"require_secret_wrap_v2": true, "forced": true}"#).is_err());
        let b = read(r#"{"require_secret_wrap_v2": true}"#).expect("reads");
        assert!(b.require_secret_wrap_v2 == Some(true) && !b.force);
        assert_eq!(b.require_secret_wrap_v3, None, "absent leaves the v3 setting as it is");
        let b = read(r#"{"require_secret_wrap_v3": true}"#).expect("reads");
        assert_eq!((b.require_secret_wrap_v2, b.require_secret_wrap_v3), (None, Some(true)));
    }

    #[test]
    fn the_entry_and_the_refusal_name_the_count() {
        assert_eq!(
            change_details(true, 3),
            "require_secret_wrap_v2: false -> true force=true without_xwing_key=3"
        );
        let m = without_xwing_refusal(2);
        assert!(m.starts_with("2 enclave(s) of this tenant registered no X-Wing key"), "{m}");
        assert!(m.contains("force=true"), "{m}");
        assert_eq!(
            change_details_v3(false, 4),
            "require_secret_wrap_v3: false -> true force=false without_mlkem1024p384_key=4"
        );
        let m = without_mlkem_refusal(5);
        assert!(m.starts_with("5 enclave(s) of this tenant registered no MLKEM1024-P384 key"), "{m}");
    }

    /// The read counts the live enclaves without an X-Wing key, and the
    /// write only ever turns it on.
    #[test]
    fn the_statements_count_live_enclaves_and_only_turn_it_on() {
        assert_eq!(READ_SQL.matches("e.status != 'revoked'").count(), 2, "each count, live enclaves only");
        assert!(READ_SQL.contains("e.encryption_pubkey_xwing IS NULL AND e.encryption_pubkey_mlkem1024p384 IS NULL"));
        assert!(READ_SQL.contains("AND e.encryption_pubkey_mlkem1024p384 IS NULL) FROM"));
        assert!(WRITE_SQL.contains("require_secret_wrap_v2 = require_secret_wrap_v2 OR $2"));
        assert!(WRITE_SQL.contains("require_secret_wrap_v3 = require_secret_wrap_v3 OR $3"));
    }

    /// The review of 2026-12-05: one audit entry, one write. Both
    /// requirements go in ONE statement, executed once by the handler, so a
    /// failure cannot leave one on and the other off under an entry that
    /// records both.
    ///
    /// To watch it fail: give the handler a second `sqlx::query(` UPDATE.
    #[test]
    fn both_requirements_are_written_by_one_statement() {
        assert_eq!(WRITE_SQL.matches("UPDATE").count(), 1);
        assert_eq!(WRITE_SQL.matches(';').count(), 0);
        let source = include_str!("secret_wrap_policy.rs");
        let production = source.split("#[cfg(test)]").next().unwrap_or_default();
        assert_eq!(production.matches("UPDATE tenants").count(), 1, "one UPDATE of tenants in this module");
        assert_eq!(production.matches("sqlx::query(").count(), 1, "one write, in `write`");
        assert_eq!(production.matches("write(&state.db, tenant_id, turn_on_v2, turn_on_v3)").count(), 1);
        assert!(!production.contains("begin()"), "one statement needs no transaction");
    }
}

/// The handler's statements against a database, as `occam` holds it: by
/// its grants alone (CLAUDE.md, 2026-09-27).
///
/// ```sh
/// OCCAM_TEST_DATABASE_URL=postgres://postgres:PASSWORD@localhost:5432/occam \
///     cargo test -p occam-api-gw --bins -- --ignored secret_wrap_policy::pg_integration
/// ```
#[cfg(test)]
mod pg_integration {
    use super::*;
    use sqlx::postgres::PgPoolOptions;

    const SCHEMA_SQL: &str = include_str!("../../../database/occam_database.sql");

    const GRANTS: [&str; 2] = [
        "GRANT SELECT, INSERT, UPDATE, DELETE ON tenants TO occam;",
        "GRANT SELECT, INSERT, UPDATE, DELETE ON enclaves TO occam;",
    ];

    async fn run(pool: &sqlx::PgPool, sql: &str) {
        sqlx::query(sqlx::AssertSqlSafe(sql)).execute(pool).await.unwrap_or_else(|e| panic!("{sql}: {e}"));
    }

    /// The v2 or v3 requirement's one-way trigger, read out of the schema:
    /// the fixture's DDL is tables, indexes and added columns only.
    async fn wrap_trigger(admin: &sqlx::PgPool, schema: &str, version: &str) {
        let start = schema
            .find(&format!("CREATE OR REPLACE FUNCTION tenants_wrap_{version}_requirement_is_final()"))
            .expect("the trigger function is in the schema");
        let body_end = schema[start..].find("$$;").expect("the body ends") + start + 3;
        let t = schema
            .find(&format!("CREATE TRIGGER trg_tenants_wrap_{version}_requirement_is_final"))
            .expect("the trigger is in the schema");
        let t_end = schema[t..].find(';').expect("the trigger ends") + t;
        for statement in [&schema[start..body_end], &schema[t..t_end]] {
            sqlx::query(sqlx::AssertSqlSafe(statement)).execute(admin).await.expect("the trigger applies");
        }
    }

    async fn pool_in(url: &str, schema: &str, role: Option<&str>) -> sqlx::PgPool {
        let schema = schema.to_owned();
        let role = role.map(str::to_owned);
        PgPoolOptions::new()
            .max_connections(1)
            .after_connect(move |conn, _meta| {
                let schema = schema.clone();
                let role = role.clone();
                Box::pin(async move {
                    sqlx::query(sqlx::AssertSqlSafe(format!("SET search_path TO {schema}, public"))).execute(&mut *conn).await?;
                    if let Some(role) = role {
                        sqlx::query(sqlx::AssertSqlSafe(format!("SET ROLE {role}"))).execute(&mut *conn).await?;
                    }
                    Ok(())
                })
            })
            .connect(url)
            .await
            .expect("the database accepts a connection")
    }

    /// The read counts the live enclaves without an X-Wing key (one with a
    /// key, one revoked: not counted), the write turns the setting on, and
    /// turning it off is refused by the trigger.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL superuser: set OCCAM_TEST_DATABASE_URL"]
    async fn the_read_counts_and_the_requirement_is_one_way() {
        let url = std::env::var("OCCAM_TEST_DATABASE_URL")
            .expect("OCCAM_TEST_DATABASE_URL: this test was asked for and has no database");
        let scratch = format!("occam_wrap_it_{}", Uuid::new_v4().simple());
        let bootstrap = PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connects");
        run(&bootstrap, &format!("CREATE SCHEMA {scratch}")).await;
        occam_shared::schema_fixture::ensure_uuid_ossp(&bootstrap).await;
        bootstrap.close().await;
        let admin = pool_in(&url, &scratch, None).await;
        for statement in occam_shared::schema_fixture::ddl(SCHEMA_SQL) {
            run(&admin, &statement).await;
        }
        wrap_trigger(&admin, SCHEMA_SQL, "v2").await;
        wrap_trigger(&admin, SCHEMA_SQL, "v3").await;
        run(&admin, &format!("CREATE ROLE {scratch} NOLOGIN")).await;
        run(&admin, &format!("GRANT USAGE ON SCHEMA {scratch} TO {scratch}")).await;
        for grant in GRANTS {
            assert!(SCHEMA_SQL.contains(grant), "the schema lacks {grant}");
            run(&admin, &grant.replace("TO occam;", &format!("TO {scratch}"))).await;
        }
        let tenant = Uuid::new_v4();
        run(&admin, &format!(
            "INSERT INTO tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref) \
             VALUES ('{tenant}', 'wrap-{tenant}', 'eu-west-gra', 'E-{tenant}', 'P-{tenant}')"
        ))
        .await;
        for (status, xwing, mlkem) in [
            ("enrolled", false, false),
            ("enrolled", true, false),
            ("enrolled", true, true),
            ("revoked", false, false),
            ("stale", false, false),
        ] {
            sqlx::query(
                "INSERT INTO enclaves (id, tenant_id, node_id, region, tee_type, status, encryption_pubkey_xwing, \
                 encryption_pubkey_mlkem1024p384) \
                 VALUES ($1, $2, $3, 'eu-west-gra', 'SEV_SNP', $4, $5, $6)",
            )
            .bind(Uuid::new_v4())
            .bind(tenant)
            .bind(format!("n-{}", Uuid::new_v4()))
            .bind(status)
            .bind(xwing.then(|| vec![0x5au8; 1216]))
            .bind(mlkem.then(|| vec![0x6bu8; 1665]))
            .execute(&admin)
            .await
            .expect("the enclaves INSERT matches the table");
        }
        let app = pool_in(&url, &scratch, Some(&scratch)).await;
        let outcome = async {
            let row: (bool, i64, bool, i64) = sqlx::query_as(READ_SQL).bind(tenant).fetch_one(&app).await?;
            if row != (false, 2, false, 3) {
                return Err(format!("the read gave {row:?}, not (false, 2, false, 3)").into());
            }
            // The one statement: nothing asked changes nothing, v3 alone
            // leaves v2, and a later write asking nothing of v3 leaves it on.
            write(&app, tenant, false, false).await?;
            let row: (bool, i64, bool, i64) = sqlx::query_as(READ_SQL).bind(tenant).fetch_one(&app).await?;
            if row.0 || row.2 {
                return Err("a write asking nothing turned a requirement on".into());
            }
            write(&app, tenant, false, true).await?;
            let row: (bool, i64, bool, i64) = sqlx::query_as(READ_SQL).bind(tenant).fetch_one(&app).await?;
            if row.0 || !row.2 {
                return Err(format!("v3 alone gave {row:?}").into());
            }
            write(&app, tenant, true, false).await?;
            let row: (bool, i64, bool, i64) = sqlx::query_as(READ_SQL).bind(tenant).fetch_one(&app).await?;
            if !row.0 || !row.2 {
                return Err("the writes did not turn them on".into());
            }
            if sqlx::query("UPDATE tenants SET require_secret_wrap_v3 = false WHERE id = $1")
                .bind(tenant)
                .execute(&app)
                .await
                .is_ok()
            {
                return Err("the v3 requirement was turned off".into());
            }
            if sqlx::query("UPDATE tenants SET require_secret_wrap_v2 = false WHERE id = $1")
                .bind(tenant)
                .execute(&app)
                .await
                .is_ok()
            {
                return Err("the requirement was turned off".into());
            }
            Ok::<(), Box<dyn std::error::Error>>(())
        }
        .await;
        app.close().await;
        run(&admin, &format!("DROP SCHEMA {scratch} CASCADE")).await;
        run(&admin, &format!("DROP OWNED BY {scratch}")).await;
        run(&admin, &format!("DROP ROLE {scratch}")).await;
        if let Err(e) = outcome {
            panic!("{e}");
        }
    }
}
