//! A tenant's opt-in revocation of its enclaves left stale too long.
//!
//! ```text
//! GET /tenants/:id/stale-revocation - the setting, and the tenant's stale enclaves
//! PUT /tenants/:id/stale-revocation - set it in seconds, or turn it off with null
//! ```
//!
//! # What it sets
//!
//! `tenants.auto_revoke_stale_after_secs` (2026-10-06, F-AUTOREV). Off - NULL -
//! by default and for every tenant that existed before: nothing is revoked
//! for a tenant that did not opt in. On, from one hour to a year,
//! enrollment-svc's `stale_revocation` sweep revokes as `stale_heartbeat`,
//! each one audited first, every enclave of the tenant left `stale` and
//! unheard for longer; the revocation is sticky like any other, its node
//! refused until an administrator reinstates it. The bounds, the predicate
//! and the write are `occam_shared::enclave_revocation`'s, which this route
//! and the sweep share.
//!
//! # Who
//!
//! The tenant itself, or an administrator for any tenant: the rule of the
//! enrolment policy (`enrolment_credentials::policy_tenant`). Another
//! tenant's id is 404.
//!
//! # Refusals, in order
//!
//! - 400 for a body without the field - absent is not off, as for an
//!   enclave's policy - and for a value outside the bounds, before anything
//!   is read;
//! - 404 for a tenant the caller may not see;
//! - 409 when the new value would revoke enclaves at once - those of the
//!   tenant already stale and unheard for longer - unless `force`, which the
//!   entry records;
//! - 503 `OCCAM_ERR_016` when the `tenant.stale_revocation_changed` entry was
//!   not stored: nothing changes.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use occam_shared::audit_client::AuditEntry;
use occam_shared::enclave_revocation::{self, AUTO_REVOKE_MAX_SECS, AUTO_REVOKE_MIN_SECS};
use occam_shared::{AuditAction, OccamErrorCode};

use crate::middleware::auth::AuthIdentity;
use crate::middleware::tenant_ctx::TenantCtx;
use crate::rest::enrolment_credentials::policy_tenant;
use crate::rest::error_response;
use crate::AppState;

/// Register the routes (mounted under `/api/v1`).
pub fn routes() -> Router<AppState> {
    Router::new().route(
        "/tenants/{id}/stale-revocation",
        get(get_setting).put(put_setting),
    )
}

/// A tenant's setting, as the API shows it.
#[derive(Debug, Serialize)]
pub struct StaleRevocation {
    /// The tenant.
    pub tenant_id: Uuid,
    /// How long a `stale` enclave may stay unheard before it is revoked, in
    /// seconds; `null` when automatic revocation is off.
    pub auto_revoke_stale_after_secs: Option<i32>,
    /// The tenant's enclaves `stale` now, whatever the setting.
    pub stale_enclaves: i64,
    /// The shortest setting accepted, in seconds.
    pub min_secs: i64,
    /// The longest.
    pub max_secs: i64,
}

/// Body of `PUT /tenants/:id/stale-revocation`.
#[derive(Debug, Deserialize)]
pub struct PutStaleRevocation {
    /// Seconds, or `null` to turn it off; required.
    ///
    /// Absent, null and a number are three states, as for an enclave's
    /// policy (`enclaves::SetPolicyRequest`): a client that dropped the field
    /// would otherwise turn the tenant's protection off in silence.
    #[allow(
        clippy::option_option,
        reason = "absent is refused, null turns it off: serde's two layers are the three states"
    )]
    #[serde(default, deserialize_with = "crate::rest::enclaves::explicit_option")]
    pub auto_revoke_stale_after_secs: Option<Option<i64>>,
    /// Set it although enclaves of the tenant are already stale for longer,
    /// which the next sweep then revokes. Recorded in the audit entry.
    #[serde(default)]
    pub force: bool,
}

/// The refusal of a body without the field.
pub const FIELD_REQUIRED: &str = "auto_revoke_stale_after_secs is required: a number of seconds, \
     or null to turn automatic revocation off";

/// The setting and the tenant's stale enclaves. One bind: the tenant.
const READ_SQL: &str = "SELECT t.auto_revoke_stale_after_secs, \
     (SELECT count(*) FROM enclaves e WHERE e.tenant_id = t.id AND e.status = 'stale') \
     FROM tenants t WHERE t.id = $1";

/// The write, after its entry. Two binds: the tenant, the setting or NULL.
/// A plain UPDATE: `occam` holds UPDATE on `tenants`.
const WRITE_SQL: &str = "UPDATE tenants SET auto_revoke_stale_after_secs = $2 WHERE id = $1";

/// The tenant's setting, or `None` when there is no such tenant.
async fn read(state: &AppState, tenant_id: Uuid) -> Result<Option<StaleRevocation>, sqlx::Error> {
    let row: Option<(Option<i32>, i64)> = sqlx::query_as(READ_SQL)
        .bind(tenant_id)
        .fetch_optional(&state.db)
        .await?;
    Ok(row.map(|(setting, stale)| StaleRevocation {
        tenant_id,
        auto_revoke_stale_after_secs: setting,
        stale_enclaves: stale,
        min_secs: AUTO_REVOKE_MIN_SECS,
        max_secs: AUTO_REVOKE_MAX_SECS,
    }))
}

fn not_found() -> Response {
    error_response(StatusCode::NOT_FOUND, OccamErrorCode::ResourceNotFound, "No such tenant")
}

fn unavailable(what: &str, e: &sqlx::Error) -> Response {
    tracing::error!(error = %e, "stale revocation setting: {what} failed");
    error_response(
        StatusCode::SERVICE_UNAVAILABLE,
        OccamErrorCode::KmsUnavailable,
        "Could not read or write the stale revocation setting",
    )
}

/// The 409's message: how many enclaves the value would revoke at once.
fn would_revoke_refusal(due: i64, secs: i32) -> String {
    format!(
        "{due} enclave(s) of this tenant have been stale and unheard for longer than {secs} s: \
         the next sweep would revoke them, and each node would then be refused until an \
         administrator reinstates it. Pass force=true to set it anyway, or choose a longer value."
    )
}

/// The details of the `tenant.stale_revocation_changed` entry.
fn change_details(from: Option<i32>, to: Option<i32>, force: bool, due: i64) -> String {
    let shown = |v: Option<i32>| v.map_or_else(|| "off".to_owned(), |s| s.to_string());
    format!(
        "auto_revoke_stale_after_secs: {} -> {} force={force} due_now={due}",
        shown(from),
        shown(to)
    )
}

/// `GET /tenants/:id/stale-revocation`.
async fn get_setting(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Path(id): Path<Uuid>,
) -> Response {
    let Some(tenant_id) = policy_tenant(identity.as_ref().map(|e| &e.0), tenant_ctx.tenant_id, id)
    else {
        return not_found();
    };
    match read(&state, tenant_id).await {
        Ok(Some(setting)) => (StatusCode::OK, Json(setting)).into_response(),
        Ok(None) => not_found(),
        Err(e) => unavailable("reading the setting", &e),
    }
}

/// `PUT /tenants/:id/stale-revocation` - set it, or turn it off with `null`.
///
/// The refusals are the module's, in its order. Unchanged: 200 with the
/// current state and no entry.
async fn put_setting(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Path(id): Path<Uuid>,
    Json(body): Json<PutStaleRevocation>,
) -> Response {
    let Some(requested) = body.auto_revoke_stale_after_secs else {
        return error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, FIELD_REQUIRED);
    };
    let setting = match enclave_revocation::check_setting(requested) {
        Ok(setting) => setting,
        Err(e) => {
            return error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, &e.to_string());
        }
    };
    let identity = identity.as_ref().map(|e| &e.0);
    let Some(tenant_id) = policy_tenant(identity, tenant_ctx.tenant_id, id) else {
        return not_found();
    };
    let current = match read(&state, tenant_id).await {
        Ok(Some(current)) => current,
        Ok(None) => return not_found(),
        Err(e) => return unavailable("reading the setting", &e),
    };
    if current.auto_revoke_stale_after_secs == setting {
        return (StatusCode::OK, Json(current)).into_response();
    }
    // What the next sweep would revoke at once under the new value: the
    // tenant's enclaves already stale for longer. Off revokes nothing.
    let due = match setting {
        None => 0,
        Some(secs) => match enclave_revocation::would_revoke(&state.db, tenant_id, secs, Utc::now()).await {
            Ok(due) if due > 0 && !body.force => {
                return error_response(
                    StatusCode::CONFLICT,
                    OccamErrorCode::ValidationFailed,
                    &would_revoke_refusal(due, secs),
                );
            }
            Ok(due) => due,
            Err(e) => return unavailable("counting the enclaves it would revoke", &e),
        },
    };
    let actor = crate::middleware::auth::audit_actor(identity, tenant_ctx.tenant_id);
    let entry = AuditEntry {
        tenant_id,
        actor: actor.kind,
        actor_id: actor.id,
        action: AuditAction::TenantStaleRevocationChanged,
        enclave_id: None,
        details_plaintext: change_details(current.auto_revoke_stale_after_secs, setting, body.force, due)
            .into_bytes(),
    };
    if state.audit_client.require(entry).await.is_err() {
        return crate::rest::audit_unavailable();
    }
    if let Err(e) = sqlx::query(WRITE_SQL).bind(tenant_id).bind(setting).execute(&state.db).await {
        return unavailable("writing the setting", &e);
    }
    match read(&state, tenant_id).await {
        Ok(Some(stored)) => (StatusCode::OK, Json(stored)).into_response(),
        Ok(None) => not_found(),
        Err(e) => unavailable("reading the setting back", &e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::middleware::auth::ActorKind;
    use crate::rest::mrenclaves::test_state;
    use occam_shared::audit_client::AuditClient;

    fn a_tenant_user(tenant_id: Uuid) -> axum::Extension<AuthIdentity> {
        axum::Extension(AuthIdentity {
            tenant_id,
            actor: ActorKind::Human { subject: "tenant-user".to_owned(), client: false },
            is_admin: false,
        })
    }

    async fn put(audit: AuditClient, body: &str) -> (StatusCode, String) {
        let tenant = Uuid::from_u128(7);
        let body: PutStaleRevocation = serde_json::from_str(body).expect("a body serde reads");
        let response = put_setting(
            State(test_state::with_audit(audit)),
            axum::Extension(TenantCtx { tenant_id: tenant }),
            Some(a_tenant_user(tenant)),
            Path(tenant),
            Json(body),
        )
        .await;
        test_state::status_and_code(response).await
    }

    /// Absent is refused, `null` turns it off, a number sets it.
    #[test]
    fn absent_null_and_a_number_are_three_requests() {
        let read = |s: &str| {
            serde_json::from_str::<PutStaleRevocation>(s)
                .expect("a body serde reads")
                .auto_revoke_stale_after_secs
        };
        assert_eq!(read("{}"), None);
        assert_eq!(read(r#"{"force": true}"#), None);
        assert_eq!(read(r#"{"auto_revoke_stale_after_secs": null}"#), Some(None));
        assert_eq!(read(r#"{"auto_revoke_stale_after_secs": 7200}"#), Some(Some(7_200)));
    }

    /// A body without the field, or a value outside an hour to a year, is
    /// refused before anything is read: the state's database cannot be
    /// reached, and a handler that went to it would answer 503
    /// `OCCAM_ERR_012`, not 400.
    #[tokio::test]
    async fn a_malformed_setting_is_refused_before_anything_is_read() {
        for body in [
            "{}",
            r#"{"force": true}"#,
            r#"{"auto_revoke_stale_after_secs": 60}"#,
            r#"{"auto_revoke_stale_after_secs": 3599}"#,
            r#"{"auto_revoke_stale_after_secs": 31536001}"#,
            r#"{"auto_revoke_stale_after_secs": -3600}"#,
        ] {
            assert_eq!(
                put(AuditClient::accept_all(), body).await,
                (StatusCode::BAD_REQUEST, "OCCAM_ERR_014".to_owned()),
                "{body}"
            );
        }
    }

    /// The control: a value in range goes on to the database, which this
    /// state cannot reach.
    #[tokio::test]
    async fn a_setting_in_range_goes_on_to_the_database() {
        for body in [r#"{"auto_revoke_stale_after_secs": 3600}"#, r#"{"auto_revoke_stale_after_secs": null}"#] {
            assert_eq!(
                put(AuditClient::accept_all(), body).await,
                (StatusCode::SERVICE_UNAVAILABLE, "OCCAM_ERR_012".to_owned()),
                "{body}"
            );
        }
    }

    #[test]
    fn the_entry_names_the_change_the_force_and_the_count() {
        assert_eq!(
            change_details(None, Some(86_400), true, 3),
            "auto_revoke_stale_after_secs: off -> 86400 force=true due_now=3"
        );
        assert_eq!(
            change_details(Some(3_600), None, false, 0),
            "auto_revoke_stale_after_secs: 3600 -> off force=false due_now=0"
        );
    }

    #[test]
    fn the_refusal_names_the_count_and_the_way_through() {
        let m = would_revoke_refusal(2, 7_200);
        assert!(m.starts_with("2 enclave(s) of this tenant"), "{m}");
        assert!(m.contains("longer than 7200 s") && m.contains("force=true"), "{m}");
        assert!(m.contains("reinstates"), "{m}");
    }

    /// The bounds the API document states are the code's: the PUT field's
    /// `minimum` and `maximum`, and the GET example's, written by
    /// `tools/gen-openapi.py` and read here from the document it wrote.
    #[test]
    fn the_documented_bounds_are_the_code_s() {
        let spec: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../product-documentation/attestation-service/reference/openapi.json"
        ))
        .expect("openapi.json is valid JSON");
        let schemas = &spec["components"]["schemas"];
        let put = &schemas["PutStaleRevocationRequest"];
        let field = &put["properties"]["auto_revoke_stale_after_secs"];
        assert_eq!(field["minimum"].as_i64(), Some(AUTO_REVOKE_MIN_SECS));
        assert_eq!(field["maximum"].as_i64(), Some(AUTO_REVOKE_MAX_SECS));
        let example = &schemas["StaleRevocation"]["examples"][0];
        assert_eq!(example["min_secs"].as_i64(), Some(AUTO_REVOKE_MIN_SECS));
        assert_eq!(example["max_secs"].as_i64(), Some(AUTO_REVOKE_MAX_SECS));
        assert_eq!(
            put["required"],
            serde_json::json!(["auto_revoke_stale_after_secs"]),
            "absent is refused: the document says the field is required"
        );
    }
}

/// The handler against a database, as `occam` holds it: by its grants alone.
///
/// A test run as the superuser cannot see a grant (CLAUDE.md, 2026-09-27):
/// this one creates `tenants`, `policies` and `enclaves` from the schema in a
/// scratch schema, a role holding exactly their GRANT lines, and calls the
/// handler with a pool that runs as that role. It holds the order too: with
/// the entry refused the setting is unchanged; a value that would revoke a
/// stale enclave at once is 409 until forced; and the schema's CHECK refuses
/// a value under the hour to the role itself.
///
/// ```sh
/// OCCAM_TEST_DATABASE_URL=postgres://postgres:PASSWORD@localhost:5432/occam \
///     cargo test -p occam-api-gw --bins -- --ignored stale_revocation::pg_integration
/// ```
#[cfg(test)]
mod pg_integration {
    use super::*;
    use crate::middleware::auth::ActorKind;
    use crate::rest::mrenclaves::test_state;
    use occam_shared::audit_client::AuditClient;
    use sqlx::postgres::PgPoolOptions;

    const SCHEMA_SQL: &str = include_str!("../../../database/occam_database.sql");

    /// The GRANT lines of the three tables, exactly as the schema writes them.
    const GRANTS: [&str; 3] = [
        "GRANT SELECT, INSERT, UPDATE, DELETE ON tenants TO occam;",
        "GRANT SELECT, INSERT, UPDATE, DELETE ON policies TO occam;",
        "GRANT SELECT, INSERT, UPDATE, DELETE ON enclaves TO occam;",
    ];

    /// A table's CREATE TABLE, as the schema file writes it.
    fn create_table(name: &str) -> String {
        let start = SCHEMA_SQL
            .find(&format!("CREATE TABLE IF NOT EXISTS {name} ("))
            .unwrap_or_else(|| panic!("{name} is in the schema"));
        let end = SCHEMA_SQL[start..].find("\n);").expect("the statement is closed") + start + 3;
        SCHEMA_SQL[start..end].to_owned()
    }

    async fn run(pool: &sqlx::PgPool, statement: &str) {
        sqlx::query(sqlx::AssertSqlSafe(statement))
            .execute(pool)
            .await
            .unwrap_or_else(|e| panic!("{statement}: {e}"));
    }

    /// One connection whose `search_path` is the scratch schema, and whose
    /// role is `role` when one is given.
    async fn pool_in(url: &str, schema: &str, role: Option<&str>) -> sqlx::PgPool {
        let schema = schema.to_owned();
        let role = role.map(str::to_owned);
        PgPoolOptions::new()
            .max_connections(1)
            .after_connect(move |conn, _meta| {
                let schema = schema.clone();
                let role = role.clone();
                Box::pin(async move {
                    sqlx::query(sqlx::AssertSqlSafe(format!("SET search_path TO {schema}, public")))
                        .execute(&mut *conn)
                        .await?;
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

    async fn setting(admin: &sqlx::PgPool, schema: &str, tenant: Uuid) -> Option<i32> {
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT auto_revoke_stale_after_secs FROM {schema}.tenants WHERE id = $1"
        )))
        .bind(tenant)
        .fetch_one(admin)
        .await
        .expect("the tenant row")
    }

    async fn put(state: &AppState, tenant: Uuid, body: &str) -> StatusCode {
        let body: PutStaleRevocation = serde_json::from_str(body).expect("a body serde reads");
        put_setting(
            State(state.clone()),
            axum::Extension(TenantCtx { tenant_id: tenant }),
            Some(axum::Extension(AuthIdentity {
                tenant_id: tenant,
                actor: ActorKind::Human { subject: "tenant-user".to_owned(), client: false },
                is_admin: false,
            })),
            Path(tenant),
            Json(body),
        )
        .await
        .status()
    }

    /// The scratch schema, its three tables and the role holding their
    /// grants; the tenant and its enclave unheard for three hours.
    async fn fixture(url: &str, scratch: &str, tenant: Uuid) -> sqlx::PgPool {
        let bootstrap = PgPoolOptions::new().max_connections(1).connect(url).await.expect("connects");
        run(&bootstrap, &format!("CREATE SCHEMA {scratch}")).await;
        // The suite's fixtures race on it: the shared helper takes the race.
        occam_shared::schema_fixture::ensure_uuid_ossp(&bootstrap).await;
        bootstrap.close().await;

        let admin = pool_in(url, scratch, None).await;
        // Before any DDL: a search_path that did not take would land the
        // statements below in the deployment's own schema.
        let current: String = sqlx::query_scalar("SELECT current_schema()")
            .fetch_one(&admin)
            .await
            .expect("current_schema()");
        assert_eq!(current, scratch, "search_path did not take; refusing to apply DDL");
        for table in ["tenants", "policies", "enclaves"] {
            run(&admin, &create_table(table)).await;
        }
        run(&admin, &format!("CREATE ROLE {scratch} NOLOGIN")).await;
        run(&admin, &format!("GRANT USAGE ON SCHEMA {scratch} TO {scratch}")).await;
        for grant in GRANTS {
            assert!(SCHEMA_SQL.contains(grant), "the schema lacks {grant}");
            run(&admin, &grant.replace("TO occam;", &format!("TO {scratch}"))).await;
        }
        run(&admin, &format!(
            "INSERT INTO {scratch}.tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref) \
             VALUES ('{tenant}', 'stale-{tenant}', 'eu-west-gra', 'E-{tenant}', 'P-{tenant}')"
        ))
        .await;
        run(&admin, &format!(
            "INSERT INTO {scratch}.enclaves (tenant_id, node_id, region, tee_type, status, updated_at) \
             VALUES ('{tenant}', 'node-a', 'eu-west-gra', 'SEV_SNP', 'stale', NOW() - INTERVAL '3 hours')"
        ))
        .await;
        admin
    }

    #[tokio::test]
    #[ignore = "needs a PostgreSQL superuser: set OCCAM_TEST_DATABASE_URL"]
    async fn the_setting_is_written_under_the_grants_and_only_after_its_entry() {
        let url = std::env::var("OCCAM_TEST_DATABASE_URL")
            .expect("OCCAM_TEST_DATABASE_URL: this test was asked for and has no database");
        let scratch = format!("occam_stale_it_{}", Uuid::new_v4().simple());
        let tenant = Uuid::new_v4();
        let admin = fixture(&url, &scratch, tenant).await;
        let as_occam = pool_in(&url, &scratch, Some(&scratch)).await;

        let mut state = test_state::with_audit(AuditClient::refuse_all());
        state.db = as_occam.clone();
        let forced = r#"{"auto_revoke_stale_after_secs": 7200, "force": true}"#;
        assert_eq!(put(&state, tenant, forced).await, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(setting(&admin, &scratch, tenant).await, None, "nothing written without the entry");

        state.audit_client = AuditClient::accept_all();
        let unforced = r#"{"auto_revoke_stale_after_secs": 7200}"#;
        assert_eq!(put(&state, tenant, unforced).await, StatusCode::CONFLICT, "it would revoke node-a at once");
        assert_eq!(setting(&admin, &scratch, tenant).await, None);
        assert_eq!(put(&state, tenant, forced).await, StatusCode::OK);
        assert_eq!(setting(&admin, &scratch, tenant).await, Some(7_200));
        let four_hours = r#"{"auto_revoke_stale_after_secs": 14400}"#;
        assert_eq!(put(&state, tenant, four_hours).await, StatusCode::OK, "three hours is not past four");
        assert_eq!(setting(&admin, &scratch, tenant).await, Some(14_400));
        assert_eq!(put(&state, tenant, r#"{"auto_revoke_stale_after_secs": null}"#).await, StatusCode::OK);
        assert_eq!(setting(&admin, &scratch, tenant).await, None);
        let read_back = read(&state, tenant).await.expect("read").expect("the tenant");
        assert_eq!(read_back.stale_enclaves, 1);

        // The floor holds below the API: the role's own UPDATE is refused.
        let under = sqlx::query("UPDATE tenants SET auto_revoke_stale_after_secs = 60 WHERE id = $1")
            .bind(tenant)
            .execute(&as_occam)
            .await;
        assert!(under.is_err(), "the CHECK let a minute through");

        as_occam.close().await;
        run(&admin, &format!("DROP SCHEMA {scratch} CASCADE")).await;
        run(&admin, &format!("DROP OWNED BY {scratch}")).await;
        run(&admin, &format!("DROP ROLE {scratch}")).await;
    }
}
