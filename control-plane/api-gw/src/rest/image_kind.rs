//! What an image's policy was declared to be, declared once.
//!
//! ```text
//! GET  /api/v1/policies/:id/image-kind   - the tenant, or an administrator
//! PUT  /api/v1/policies/:id/image-kind   - the tenant, or an administrator; audited
//! ```
//!
//! # Why (ROLE-KIND, 2026-11-02)
//!
//! The enclave and attestation listings show a role derived when they are
//! read (`occam_shared::enclave_role`): a cVM of an image whose tenant stores
//! the join secret `<image id>-k8s-join` was listed as a Kubernetes node.
//! Since 2026-11-01 a pool can be built in the customer key mode
//! (`docs/architecture/customer-key-mode.md`), which stores no secret of the
//! pool with oCCAM, its join secret included: its nodes were listed as cVMs
//! (observed on the public demo cluster on 2026-11-02). `occam-k8s register`
//! now declares the pool's image policy `image-<id>` a `k8s_node` image,
//! whatever its key mode, and `enclave_role`'s rule 1 reads the declaration
//! beside the join secret (`rest::enclave_roles` gathers both).
//!
//! # What it is, and what it is not
//!
//! **Declared, not attested**, and outside the signed policy set: it is what
//! the tenant's tool said, and an operator could write it too. Nothing is
//! decided on it: it changes a label in two listings, no policy, release or
//! verdict reads it. Written once per policy (SELECT and INSERT, by grant):
//! the same kind again is 200 `created: false`, another one 409. Only a
//! policy named `image-<12 hex>` takes one, since the role reads no other.
//! Model: `rest::key_mode`, without its supersession (a wrong label is
//! harmless) and without its lock (no secret store reads the kind).
//!
//! Written on the workstation on 2026-11-02: built and tested in WSL, not
//! built on the server, not deployed.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use occam_shared::audit_client::AuditEntry;
use occam_shared::enclave_role::{image_of_policy, ImageKind};
use occam_shared::{AuditAction, OccamErrorCode};

use crate::middleware::auth::{AuditActor, AuthIdentity};
use crate::middleware::tenant_ctx::TenantCtx;
use crate::rest::error_response;
use crate::AppState;

/// The policy, its tenant, whether it is retired, and its declared kind and
/// when it was declared, if any.
const POLICY_SQL: &str = concat!(
    "SELECT p.tenant_id, p.name, p.retired_at, k.kind, k.declared_at ",
    "FROM policies p LEFT JOIN policy_image_kinds k ON k.policy_id = p.id ",
    "WHERE p.id = $1 AND ($2::uuid IS NULL OR p.tenant_id = $2)"
);
/// The declaration: `ON CONFLICT DO NOTHING`, INSERT only.
const INSERT_SQL: &str = concat!(
    "INSERT INTO policy_image_kinds (policy_id, tenant_id, kind, declared_by) ",
    "VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING RETURNING declared_at"
);

/// The schema's grant on the table, as the tests hold it.
#[cfg(test)]
const GRANT: &str = "GRANT SELECT, INSERT ON policy_image_kinds TO occam;";

/// The answer of both routes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyImageKind {
    /// The policy.
    pub policy_id: Uuid,
    /// Its tenant.
    pub tenant_id: Uuid,
    /// `k8s_node`, the kind declared; `null` when nothing was declared (a
    /// cVM's image, or a pool registered before 2026-11-02).
    pub kind: Option<String>,
    /// When it was declared.
    pub declared_at: Option<DateTime<Utc>>,
    /// Always `true` when `kind` is set: the tenant's tool said so; the
    /// service attests nothing of it.
    pub declared_not_attested: bool,
    /// Whether this request wrote the declaration (`PUT` only; `false` on `GET`).
    pub created: bool,
}

/// The body of `PUT /api/v1/policies/{id}/image-kind`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclareImageKind {
    /// `k8s_node`.
    pub kind: String,
}

/// The routes, under `/api/v1`. `:id`, the name every policy route uses at
/// that position.
pub fn routes() -> Router<AppState> {
    Router::new().route("/policies/{id}/image-kind", get(get_image_kind).put(declare_image_kind))
}

type PolicyRow = (Uuid, String, Option<DateTime<Utc>>, Option<String>, Option<DateTime<Utc>>);

/// Why a kind is refused before anything is read (400), or `None`.
fn kind_problem(requested: &str) -> Option<String> {
    ImageKind::parse(requested).is_none().then(|| format!("kind {requested:?}: k8s_node"))
}

/// Why a declaration is refused from what is stored, in order: a retired
/// policy (409 `OCCAM_ERR_017`), a policy that is no image's (400
/// `OCCAM_ERR_014`: the role reads only `image-<12 hex>`), another kind
/// declared (409 `OCCAM_ERR_014`). The handler's one call, so that each rule
/// is held by a test with no database.
fn declaration_refusal(
    requested: &str,
    name: &str,
    retired_at: Option<DateTime<Utc>>,
    declared: Option<&str>,
) -> Option<(StatusCode, OccamErrorCode, String)> {
    if let Some(reason) = occam_shared::policy_retirement::refusal(name, retired_at) {
        return Some((StatusCode::CONFLICT, OccamErrorCode::PolicyRetired, reason));
    }
    if image_of_policy(name).is_none() {
        return Some((
            StatusCode::BAD_REQUEST,
            OccamErrorCode::ValidationFailed,
            format!("policy {name:?} is no image's: an image kind is declared on a policy image-<12 hex> only"),
        ));
    }
    if let Some(d) = declared {
        if d != requested {
            return Some((
                StatusCode::CONFLICT,
                OccamErrorCode::ValidationFailed,
                format!("this policy is declared {d}: an image kind is declared once"),
            ));
        }
    }
    None
}

/// The `policy.image_kind_declared` entry, under the policy's tenant.
fn declaration_entry(tenant: Uuid, actor: &AuditActor, policy: Uuid, name: &str, kind: &str) -> AuditEntry {
    AuditEntry {
        tenant_id: tenant,
        actor: actor.kind.clone(),
        actor_id: actor.id.clone(),
        action: AuditAction::PolicyImageKindDeclared,
        enclave_id: None,
        details_plaintext: format!("policy:{policy} name:{name} kind:{kind}").into_bytes(),
    }
}

async fn policy_row(state: &AppState, id: Uuid, scope: Option<Uuid>) -> Result<Option<PolicyRow>, sqlx::Error> {
    sqlx::query_as(POLICY_SQL).bind(id).bind(scope).fetch_optional(&state.db).await
}

fn not_found() -> Response {
    error_response(StatusCode::NOT_FOUND, OccamErrorCode::PolicyViolation, "Policy not found")
}

fn body(id: Uuid, row: &PolicyRow, created: bool) -> Response {
    let (tenant_id, _, _, kind, declared_at) = row.clone();
    (
        StatusCode::OK,
        Json(PolicyImageKind {
            policy_id: id,
            tenant_id,
            declared_not_attested: kind.is_some(),
            kind,
            declared_at,
            created,
        }),
    )
        .into_response()
}

/// `GET /api/v1/policies/{id}/image-kind`. 404 for a policy not the
/// caller's; 503 when it cannot be read.
async fn get_image_kind(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Path(id): Path<Uuid>,
) -> Response {
    let scope = crate::rest::scope::listing_scope(identity.as_ref().map(|e| &e.0), tenant_ctx.tenant_id, None);
    match policy_row(&state, id, scope).await {
        Ok(Some(row)) => body(id, &row, false),
        Ok(None) => not_found(),
        Err(e) => crate::rest::read_unavailable("policy's image kind", &e),
    }
}

/// `PUT /api/v1/policies/{id}/image-kind` - declare it, once. 400 a kind
/// not `k8s_node`, or a policy that is no image's; 404 no such policy of the
/// caller's; 409 a retired policy, or another kind already declared; 503 a
/// read that failed or no audit entry (`OCCAM_ERR_016`).
async fn declare_image_kind(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Path(id): Path<Uuid>,
    Json(req): Json<DeclareImageKind>,
) -> Response {
    if let Some(problem) = kind_problem(&req.kind) {
        return error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, &problem);
    }
    let scope = crate::rest::scope::listing_scope(identity.as_ref().map(|e| &e.0), tenant_ctx.tenant_id, None);
    let row = match policy_row(&state, id, scope).await {
        Ok(Some(row)) => row,
        Ok(None) => return not_found(),
        Err(e) => return crate::rest::read_unavailable("policy's image kind", &e),
    };
    let (tenant, name, retired_at, declared, _) = row.clone();
    if declared.as_deref() == Some(req.kind.as_str()) {
        return body(id, &row, false);
    }
    if let Some((status, code, message)) = declaration_refusal(&req.kind, &name, retired_at, declared.as_deref()) {
        return error_response(status, code, &message);
    }
    let actor = crate::middleware::auth::audit_actor(identity.as_ref().map(|e| &e.0), tenant_ctx.tenant_id);
    if state
        .audit_client
        .require(declaration_entry(tenant, &actor, id, &name, &req.kind))
        .await
        .is_err()
    {
        return crate::rest::audit_unavailable();
    }
    let inserted: Result<Option<(DateTime<Utc>,)>, _> = sqlx::query_as(INSERT_SQL)
        .bind(id)
        .bind(tenant)
        .bind(&req.kind)
        .bind(&actor.id)
        .fetch_optional(&state.db)
        .await;
    match inserted {
        Ok(Some((at,))) => {
            tracing::info!(policy_id = %id, kind = %req.kind, "policy image kind declared");
            body(id, &(tenant, name, retired_at, Some(req.kind.clone()), Some(at)), true)
        }
        // A concurrent declaration: read it back, the same kind or a 409.
        Ok(None) => match policy_row(&state, id, Some(tenant)).await {
            Ok(Some(now)) if now.3.as_deref() == Some(req.kind.as_str()) => body(id, &now, false),
            Ok(Some(now)) => error_response(
                StatusCode::CONFLICT,
                OccamErrorCode::ValidationFailed,
                &format!(
                    "this policy is declared {}: an image kind is declared once",
                    now.3.unwrap_or_default()
                ),
            ),
            Ok(None) => not_found(),
            Err(e) => crate::rest::read_unavailable("policy's image kind", &e),
        },
        Err(e) => {
            tracing::error!(error = %e, "policy image kind: the declaration was not stored");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "The image kind could not be stored",
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ROLE-KIND: the kinds are the SDK's and the schema's.
    #[test]
    fn the_kinds_are_the_sdks() {
        let sdk = include_str!("../../../../clients/occam-sdk-python/occam/client.py");
        assert!(sdk.contains("IMAGE_KINDS = (\"k8s_node\",)"), "the SDK names the same kinds");
        assert_eq!(kind_problem("k8s_node"), None);
        for bad in ["K8s_node", "cvm", "", "k8s-node"] {
            assert!(kind_problem(bad).is_some(), "{bad:?}");
        }
    }

    /// ROLE-KIND: once, on an image's policy only, never on a retired one,
    /// the retirement first.
    #[test]
    fn a_kind_is_declared_once_on_an_image_policy_only() {
        let code = |r: Option<(StatusCode, OccamErrorCode, String)>| r.map(|(s, c, _)| (s, c));
        assert_eq!(declaration_refusal("k8s_node", "image-0123456789ab", None, None), None);
        assert_eq!(declaration_refusal("k8s_node", "image-0123456789ab", None, Some("k8s_node")), None);
        assert_eq!(
            code(declaration_refusal("k8s_node", "image-0123456789ab", None, Some("other"))),
            Some((StatusCode::CONFLICT, OccamErrorCode::ValidationFailed))
        );
        for name in ["prod", "image-0123456789AB", "image-0123456789a", "snp-lab"] {
            let r = declaration_refusal("k8s_node", name, None, None).expect("refused");
            assert_eq!((r.0, r.1), (StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed), "{name}");
            assert!(r.2.contains("image-<12 hex>"), "{}", r.2);
        }
        for name in ["image-0123456789ab", "prod"] {
            assert_eq!(
                code(declaration_refusal("k8s_node", name, Some(Utc::now()), Some("other"))),
                Some((StatusCode::CONFLICT, OccamErrorCode::PolicyRetired)),
                "{name}"
            );
        }
    }

    /// ROLE-KIND: the entry names the policy and the kind under its tenant.
    #[test]
    fn the_entry_names_the_policy_and_the_kind() {
        let (t, p) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let actor = AuditActor { kind: occam_shared::ActorType::User, id: "u".to_owned() };
        let e = declaration_entry(t, &actor, p, "image-0123456789ab", "k8s_node");
        assert_eq!((e.tenant_id, e.action), (t, AuditAction::PolicyImageKindDeclared));
        assert_eq!(
            String::from_utf8(e.details_plaintext).expect("utf-8"),
            format!("policy:{p} name:image-0123456789ab kind:k8s_node")
        );
    }

    /// ROLE-KIND: INSERT only, under the grant alone, and the entry before it.
    #[test]
    fn the_statements_need_no_more_than_the_grant() {
        assert!(INSERT_SQL.contains("ON CONFLICT DO NOTHING") && !INSERT_SQL.contains("DO UPDATE"));
        let schema = include_str!("../../../database/occam_database.sql");
        let granted: Vec<&str> = schema
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with("GRANT") && l.contains(" ON policy_image_kinds "))
            .collect();
        // S-DBROLES: and api-gw's own role, the same privileges, no more.
        assert_eq!(granted, [GRANT, "GRANT SELECT, INSERT ON policy_image_kinds TO occam_api_gw;"]);
        let src = include_str!("image_kind.rs").replace("\r\n", "\n");
        let h = src.find("async fn declare_image_kind(").expect("the handler");
        let d = &src[h..];
        let refused = d.find("declaration_refusal(&req.kind, &name, retired_at, declared.as_deref())").expect("judged");
        let entry = d.find(".require(declaration_entry(").expect("audited");
        let insert = d.find("sqlx::query_as(INSERT_SQL)").expect("inserted");
        assert!(refused < entry && entry < insert, "judged, then audited, then written");
    }
}

/// The handlers, driven with no database.
#[cfg(test)]
mod handler_tests {
    use super::*;
    use crate::middleware::auth::ActorKind;
    use crate::rest::mrenclaves::test_state::{status_and_code, with_audit};
    use occam_shared::audit_client::AuditClient;

    /// ROLE-KIND: a kind not `k8s_node` is a 400 before anything is read.
    #[tokio::test]
    async fn an_unknown_kind_is_refused_before_any_read() {
        let identity = axum::Extension(AuthIdentity {
            tenant_id: Uuid::from_u128(1),
            actor: ActorKind::Human { subject: "u".to_owned(), client: false },
            is_admin: false,
        });
        let r = declare_image_kind(
            State(with_audit(AuditClient::refuse_all())),
            axum::Extension(TenantCtx { tenant_id: Uuid::from_u128(1) }),
            Some(identity),
            Path(Uuid::from_u128(2)),
            Json(DeclareImageKind { kind: "cvm".to_owned() }),
        )
        .await;
        assert_eq!(status_and_code(r).await, (StatusCode::BAD_REQUEST, "OCCAM_ERR_014".to_owned()));
    }

    /// ROLE-KIND: a read that fails is a 503, never a null kind.
    #[tokio::test]
    async fn a_read_that_fails_is_a_503() {
        let r = get_image_kind(
            State(with_audit(AuditClient::accept_all())),
            axum::Extension(TenantCtx { tenant_id: Uuid::from_u128(1) }),
            None,
            Path(Uuid::from_u128(2)),
        )
        .await;
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}

/// The declaration as the handler wires it, on a real PostgreSQL, and the
/// role it then gives an enclave of the image.
///
/// ```sh
/// OCCAM_TEST_DATABASE_URL=postgres://postgres@<host>:5432/postgres \
///     cargo test -p occam-api-gw --bins -- --ignored image_kind::pg_integration
/// ```
#[cfg(test)]
mod pg_integration {
    use super::*;
    use crate::middleware::auth::ActorKind;
    use crate::rest::enclave_roles::K8sJoins;
    use occam_shared::audit_client::AuditClient;
    use occam_shared::enclave_role::EnclaveRole;
    use sqlx::postgres::PgPoolOptions;

    const SCHEMA: &str = include_str!("../../../database/occam_database.sql");
    const NODE: &str = "N_occam-image-0123456789ab-89abcdef_7ae8d0156fe927a1f7fe4cab0c0f88ac";

    async fn fixture() -> sqlx::PgPool {
        let url = std::env::var("OCCAM_TEST_DATABASE_URL")
            .expect("OCCAM_TEST_DATABASE_URL: this test was asked for and has no database");
        let schema = format!("occam_image_kind_it_{}", Uuid::new_v4().simple());
        let admin = PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connects");
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}"))).execute(&admin).await.expect("a schema");
        occam_shared::schema_fixture::ensure_uuid_ossp(&admin).await;
        admin.close().await;
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .after_connect(move |conn, _meta| {
                let schema = schema.clone();
                Box::pin(async move {
                    sqlx::query(sqlx::AssertSqlSafe(format!("SET search_path TO {schema}, public"))).execute(conn).await?;
                    Ok(())
                })
            })
            .connect(&url)
            .await
            .expect("connects");
        for stmt in occam_shared::schema_fixture::ddl(SCHEMA) {
            sqlx::query(sqlx::AssertSqlSafe(&*stmt))
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("applying `{}...`: {e}", &stmt[..60.min(stmt.len())]));
        }
        pool
    }

    /// A tenant and one policy of it named `name`.
    async fn a_policy(pool: &sqlx::PgPool, name: &str) -> (Uuid, Uuid) {
        let tenant = Uuid::new_v4();
        let suffix = tenant.simple().to_string();
        sqlx::query(concat!(
            "INSERT INTO tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref) ",
            "VALUES ($1, $2, 'eu-west-gra', $3, $4)"
        ))
        .bind(tenant)
        .bind(format!("t-{suffix}"))
        .bind(format!("T_{suffix}_ENC"))
        .bind(format!("T_{suffix}_CA_PKI"))
        .execute(pool)
        .await
        .expect("the tenant");
        let policy: Uuid = sqlx::query_scalar(concat!(
            "INSERT INTO policies (tenant_id, name, tee_types, mrenclave_whitelist_enc, mrsigner_whitelist_enc, created_by) ",
            "VALUES ($1, $2, ARRAY['SEV_SNP'], $3, $3, 'test') RETURNING id"
        ))
        .bind(tenant)
        .bind(name)
        .bind(vec![0_u8])
        .fetch_one(pool)
        .await
        .expect("the policy");
        (tenant, policy)
    }

    async fn declare(
        pool: &sqlx::PgPool,
        audit: AuditClient,
        tenant: Uuid,
        policy: Uuid,
        kind: &str,
    ) -> (StatusCode, serde_json::Value) {
        let mut state = crate::rest::tests::test_state();
        state.db = pool.clone();
        state.audit_client = audit;
        let identity = axum::Extension(AuthIdentity {
            tenant_id: tenant,
            actor: ActorKind::Human { subject: "u".to_owned(), client: false },
            is_admin: false,
        });
        let r = declare_image_kind(
            State(state),
            axum::Extension(TenantCtx { tenant_id: tenant }),
            Some(identity),
            Path(policy),
            Json(DeclareImageKind { kind: kind.to_owned() }),
        )
        .await;
        let status = r.status();
        let bytes = axum::body::to_bytes(r.into_body(), 64 * 1024).await.expect("a body");
        (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
    }

    async fn declared(pool: &sqlx::PgPool, policy: Uuid) -> Option<String> {
        sqlx::query_scalar("SELECT kind FROM policy_image_kinds WHERE policy_id = $1")
            .bind(policy)
            .fetch_optional(pool)
            .await
            .expect("read back")
    }

    /// ROLE-KIND: pg: without its entry nothing is declared (503
    /// `OCCAM_ERR_016`); declared, then again `created: false`; and an
    /// enclave of the image is then listed `k8s_node` with no join secret
    /// stored, by the listings' own gatherer.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL database: set OCCAM_TEST_DATABASE_URL"]
    async fn a_declared_image_makes_its_nodes_k8s_nodes() {
        let pool = fixture().await;
        let (tenant, policy) = a_policy(&pool, "image-0123456789ab").await;
        let before = K8sJoins::read(&pool, &[tenant]).await.expect("the gatherer runs");
        assert_eq!(before.role(tenant, Some(NODE), None), EnclaveRole::CvmImage);
        let (status, body) = declare(&pool, AuditClient::refuse_all(), tenant, policy, "k8s_node").await;
        assert_eq!((status, body["error_code"].as_str()), (StatusCode::SERVICE_UNAVAILABLE, Some("OCCAM_ERR_016")));
        assert_eq!(declared(&pool, policy).await, None, "nothing written without its entry");
        let (status, body) = declare(&pool, AuditClient::accept_all(), tenant, policy, "k8s_node").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!((body["kind"].as_str(), body["created"].as_bool()), (Some("k8s_node"), Some(true)), "{body}");
        assert_eq!(body["declared_not_attested"].as_bool(), Some(true));
        let (status, body) = declare(&pool, AuditClient::refuse_all(), tenant, policy, "k8s_node").await;
        assert_eq!((status, body["created"].as_bool()), (StatusCode::OK, Some(false)), "{body}");
        assert_eq!(declared(&pool, policy).await.as_deref(), Some("k8s_node"));
        let after = K8sJoins::read(&pool, &[tenant]).await.expect("the gatherer runs");
        assert_eq!(after.role(tenant, Some(NODE), None), EnclaveRole::K8sNode);
        assert_eq!(after.role(Uuid::new_v4(), Some(NODE), None), EnclaveRole::CvmImage, "its own tenant's only");
    }

    /// ROLE-KIND: pg: a policy that is no image's is refused 400, a retired
    /// one 409 `OCCAM_ERR_017`, another tenant's 404; nothing written.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL database: set OCCAM_TEST_DATABASE_URL"]
    async fn the_refusals_write_nothing() {
        let pool = fixture().await;
        let (tenant, prod) = a_policy(&pool, "prod").await;
        let (status, body) = declare(&pool, AuditClient::accept_all(), tenant, prod, "k8s_node").await;
        assert_eq!((status, body["error_code"].as_str()), (StatusCode::BAD_REQUEST, Some("OCCAM_ERR_014")), "{body}");
        assert_eq!(declared(&pool, prod).await, None);
        let (tenant, image) = a_policy(&pool, "image-0123456789ab").await;
        sqlx::query("UPDATE policies SET retired_at = NOW() WHERE id = $1")
            .bind(image)
            .execute(&pool)
            .await
            .expect("retired");
        let (status, body) = declare(&pool, AuditClient::accept_all(), tenant, image, "k8s_node").await;
        assert_eq!((status, body["error_code"].as_str()), (StatusCode::CONFLICT, Some("OCCAM_ERR_017")), "{body}");
        assert_eq!(declared(&pool, image).await, None);
        let (_, other) = a_policy(&pool, "image-fedcba987654").await;
        let (status, _) = declare(&pool, AuditClient::accept_all(), tenant, other, "k8s_node").await;
        assert_eq!(status, StatusCode::NOT_FOUND, "another tenant's policy");
        assert_eq!(declared(&pool, other).await, None);
    }
}
