//! A Kubernetes pod's secret volume, recorded before a node's agent claims
//! it (K8S-7, K8S-SEC-02, K8S-UNT-04).
//!
//! ```text
//! POST /v1/k8s/pod-secret-requests   (agent mTLS)   {PodSecretRequest}   -> 204
//! ```
//!
//! The node's agent decides on a pod's secret volume from its measured
//! allowlist (`data-plane/occam-agent/src/pod_secrets.rs`), then, before it
//! claims any secret, asks this route to store the audit entry
//! `secret.pod_release_requested`: who asked (the pod as the Kubernetes
//! server declared it), which secret volume, the stored names, the
//! allowlist's SHA-256 and the node's decision. Each secret is then claimed
//! by the existing `POST /v1/secrets/{name}/release`, unchanged: its thirteen
//! conditions, its receipt and its own `secret.released` entry. A refusal the
//! node decided is recorded here too, with `decision: refused`.
//!
//! What the route checks, in a fixed order: an agent's identity (a person's
//! token is refused, as on `/v1/heartbeat`); the body's rules
//! (`occam_shared::k8s_pod_secret::check`, which also keeps the details free
//! of anything a field could inject); the body's enclave equal to the
//! certificate's; the enclave this tenant's and not revoked (a failed read a
//! `503`, never a pass); then the entry, required (`503` `OCCAM_ERR_016`
//! when audit-svc cannot store it, and the agent then claims nothing).
//! Nothing else is written: no table, no grant.
//!
//! Written 2026-10-18 (K8S-7); built and tested in WSL, not built on the
//! server, not deployed.

use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};

use occam_shared::audit_client::AuditEntry;
use occam_shared::k8s_pod_secret::{self, Decision, PodSecretRequest};
use occam_shared::types::{ActorType, AuditAction};
use occam_shared::OccamErrorCode;

use crate::middleware::auth::{ActorKind, AuthIdentity};
use crate::rest::error_response;
use crate::AppState;

/// The fields of the details the Kubernetes server declared, not the node.
pub const DECLARED_BY_SERVER: &str = "namespace,pod_name,pod_uid,service_account";

/// The agent route, mounted with the other agent endpoints in `main.rs`
/// (behind the agent's mTLS authentication).
pub fn agent_routes() -> Router<AppState> {
    Router::new().route(k8s_pod_secret::REQUESTS_PATH, post(record_pod_secret_request))
}

/// The audit details of a pod secret request: one line, `key:value` fields
/// separated by spaces, the values `check` already held to their rules.
#[must_use]
pub fn pod_release_requested_details(req: &PodSecretRequest) -> String {
    let decision = match (req.decision, req.refusal.as_deref()) {
        (Decision::Admitted, _) => "admitted".to_owned(),
        (Decision::Refused, Some(code)) => format!("refused:{code}"),
        (Decision::Refused, None) => "refused".to_owned(),
    };
    format!(
        "pod:{ns}/{pod} uid:{uid} sa:{ns}/{sa} volume:{volume} secret_volume:{sv} secrets:{secrets} \
         allowlist:{sha} decision:{decision} declared_by_server:{DECLARED_BY_SERVER}",
        ns = req.namespace,
        pod = req.pod_name,
        uid = req.pod_uid,
        sa = req.service_account,
        volume = req.volume,
        sv = req.secret_volume,
        secrets = req.secrets.join(","),
        sha = req.allowlist_sha256,
    )
}

/// `POST /v1/k8s/pod-secret-requests`: the entry first, then `204`.
async fn record_pod_secret_request(
    State(state): State<AppState>,
    Extension(identity): Extension<AuthIdentity>,
    Json(req): Json<PodSecretRequest>,
) -> Response {
    let enclave = match &identity.actor {
        ActorKind::Agent { enclave_id } => *enclave_id,
        ActorKind::Human { .. } => {
            return error_response(StatusCode::FORBIDDEN, OccamErrorCode::CertExpiredOrRevoked, "agent identity required");
        }
    };
    if let Err(why) = k8s_pod_secret::check(&req) {
        return error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, why);
    }
    if req.enclave_id != enclave {
        return error_response(StatusCode::FORBIDDEN, OccamErrorCode::TenantMismatch, "enclave identity mismatch");
    }
    let row: Result<Option<(String,)>, sqlx::Error> =
        sqlx::query_as("SELECT status FROM enclaves WHERE id = $1 AND tenant_id = $2")
            .bind(enclave)
            .bind(identity.tenant_id)
            .fetch_optional(&state.db)
            .await;
    match row {
        Err(e) => return crate::rest::read_unavailable("enclave", &e),
        Ok(None) => return error_response(StatusCode::NOT_FOUND, OccamErrorCode::ResourceNotFound, "enclave not found"),
        Ok(Some((status,))) if status == "revoked" => {
            return error_response(StatusCode::FORBIDDEN, OccamErrorCode::EnclaveRevoked, "enclave revoked");
        }
        Ok(Some(_)) => {}
    }
    let stored = state
        .audit_client
        .require(AuditEntry {
            tenant_id: identity.tenant_id,
            actor: ActorType::Agent,
            actor_id: enclave.to_string(),
            action: AuditAction::SecretPodReleaseRequested,
            enclave_id: Some(enclave),
            details_plaintext: pod_release_requested_details(&req).into_bytes(),
        })
        .await;
    if stored.is_err() {
        return crate::rest::audit_unavailable();
    }
    tracing::info!(
        enclave_id = %enclave,
        namespace = %req.namespace,
        pod = %req.pod_name,
        secret_volume = %req.secret_volume,
        decision = ?req.decision,
        "pod secret request recorded"
    );
    StatusCode::NO_CONTENT.into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Method, Request};
    use tower::ServiceExt as _;
    use uuid::Uuid;

    fn request(decision: Decision, refusal: Option<&str>) -> PodSecretRequest {
        PodSecretRequest {
            enclave_id: Uuid::from_u128(7),
            namespace: "prod".to_owned(),
            pod_name: "app-0".to_owned(),
            pod_uid: "0b9c7e5e-6f4d-4f2a-9a3e-1c2d3e4f5a6b".to_owned(),
            service_account: "app".to_owned(),
            volume: "db".to_owned(),
            secret_volume: "db-credentials".to_owned(),
            secrets: vec!["a55837b7cf68-pod-db-password".to_owned(), "a55837b7cf68-pod-tls.key".to_owned()],
            allowlist_sha256: "ab".repeat(32),
            decision,
            refusal: refusal.map(ToOwned::to_owned),
        }
    }

    #[test]
    fn the_details_name_the_pod_as_the_server_declared_it() {
        let sha = "ab".repeat(32);
        assert_eq!(
            pod_release_requested_details(&request(Decision::Admitted, None)),
            format!(
                "pod:prod/app-0 uid:0b9c7e5e-6f4d-4f2a-9a3e-1c2d3e4f5a6b sa:prod/app volume:db \
                 secret_volume:db-credentials secrets:a55837b7cf68-pod-db-password,a55837b7cf68-pod-tls.key \
                 allowlist:{sha} decision:admitted declared_by_server:namespace,pod_name,pod_uid,service_account"
            )
        );
        let mut refused = request(Decision::Refused, Some("namespace_not_allowed"));
        refused.secrets.clear();
        assert_eq!(
            pod_release_requested_details(&refused),
            format!(
                "pod:prod/app-0 uid:0b9c7e5e-6f4d-4f2a-9a3e-1c2d3e4f5a6b sa:prod/app volume:db \
                 secret_volume:db-credentials secrets: allowlist:{sha} decision:refused:namespace_not_allowed \
                 declared_by_server:namespace,pod_name,pod_uid,service_account"
            )
        );
    }

    /// The handler's order, read in its source: the identity, the body's
    /// rules, the enclave compared, the enclave read, then one required
    /// entry, then the `204`.
    #[test]
    fn the_entry_is_stored_before_the_answer_and_after_every_check() {
        let src = include_str!("k8s_pod_secrets.rs");
        let handler = &src[src.find("async fn record_pod_secret_request").expect("the handler")..src.find("#[cfg(test)]").expect("the tests")];
        let at = |needle: &str| handler.find(needle).unwrap_or_else(|| panic!("{needle} in the handler"));
        let identity = at("ActorKind::Human");
        let checked = at("k8s_pod_secret::check(&req)");
        let compared = at("req.enclave_id != enclave");
        let read = at("SELECT status FROM enclaves");
        let entry = at(".require(AuditEntry {");
        let answered = at("StatusCode::NO_CONTENT");
        assert!(identity < checked && checked < compared && compared < read && read < entry && entry < answered);
        assert_eq!(handler.matches(".require(").count(), 1, "one entry");
        assert!(handler.contains("return crate::rest::audit_unavailable();"), "an entry not stored answers 503");
        assert!(handler.contains("Err(e) => return crate::rest::read_unavailable(\"enclave\", &e)"), "a failed read is a 503");
        assert!(handler.contains("if status == \"revoked\""), "a revoked enclave is refused");
    }

    /// A router on the test state, the audit client refusing every entry,
    /// the identity given, the database refusing every connection.
    async fn ask(identity: AuthIdentity, body: &PodSecretRequest) -> (StatusCode, serde_json::Value) {
        let mut state = crate::rest::tests::test_state();
        state.audit_client = occam_shared::audit_client::AuditClient::refuse_all();
        state.db = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_secs(3))
            .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
            .expect("a lazy pool does not connect");
        let response = agent_routes()
            .layer(Extension(identity))
            .with_state(state)
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(k8s_pod_secret::REQUESTS_PATH)
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(body).expect("serialises")))
                    .expect("request builds"),
            )
            .await
            .expect("the router answers");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024).await.expect("a body");
        (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
    }

    fn agent(enclave: u128) -> AuthIdentity {
        AuthIdentity {
            tenant_id: Uuid::from_u128(1),
            actor: ActorKind::Agent { enclave_id: Uuid::from_u128(enclave) },
            is_admin: false,
        }
    }

    /// Each refusal before the entry asks audit-svc for nothing: the audit
    /// client refuses every entry, and none of these is a `503`. A request
    /// that passes every check reads the enclave first: the database's
    /// failure (`OCCAM_ERR_012`) answers, never the audit's.
    #[tokio::test]
    async fn a_human_or_another_enclave_is_refused() {
        let human = AuthIdentity {
            tenant_id: Uuid::from_u128(1),
            actor: ActorKind::Human { subject: "s".to_owned(), client: false },
            is_admin: false,
        };
        let ok = request(Decision::Admitted, None);
        let (status, body) = ask(human, &ok).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error_code"], "OCCAM_ERR_002");
        let (status, body) = ask(agent(8), &ok).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["message"], "enclave identity mismatch");
        let mut bad = ok.clone();
        bad.namespace = "Prod".to_owned();
        let (status, body) = ask(agent(7), &bad).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["message"], "namespace is not a DNS-1123 label");
        let (status, body) = ask(agent(7), &ok).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(body["error_code"], "OCCAM_ERR_012", "the enclave read before the entry: {body}");
    }

    #[test]
    fn main_mounts_the_pod_secret_route_with_the_agent_endpoints() {
        let main = include_str!("../main.rs");
        let start = main.find("let agent_endpoints = ").expect("the agent endpoints");
        let end = start + main[start..].find(".layer(axum::middleware::from_fn_with_state(").expect("their auth layer");
        assert!(main[start..end].contains(".merge(rest::k8s_pod_secrets::agent_routes())"), "{}", &main[start..end]);
        assert_eq!(main.matches("k8s_pod_secrets::agent_routes()").count(), 1, "mounted once, with the agent endpoints");
    }

    /// The agent Ingress asks for a client certificate on this path, Exact:
    /// without it the decision plane's ingress never routes an agent here
    /// with its certificate (the lesson of `/v1/secrets`, 2026-09-16).
    #[test]
    fn the_agent_ingress_routes_the_path_with_a_client_certificate() {
        let chart = include_str!("../../../../charts/occam/templates/control-plane/api-gw.yaml");
        let agent = &chart[chart.find("- path: /v1/heartbeat").expect("the agent Ingress")..];
        let at = agent
            .find(&format!("- path: {}", k8s_pod_secret::REQUESTS_PATH))
            .expect("the path in the agent Ingress");
        assert!(agent[at..].lines().nth(1).is_some_and(|l| l.trim() == "pathType: Prefix"), "{}", &agent[at..at + 80]);
    }
}

/// The route against a PostgreSQL (K8S-7, the lot's verification of
/// 2026-10-19): the enclave read under the certificate's tenant, absent in
/// another tenant (`404`), revoked (`403 OCCAM_ERR_010`), live (`204`).
///
/// ```sh
/// OCCAM_TEST_DATABASE_URL=postgres://... cargo test -p occam-api-gw --bins -- --ignored k8s_pod_secrets::pg_integration
/// ```
#[cfg(test)]
mod pg_integration {
    use super::*;
    use axum::body::Body;
    use axum::http::{Method, Request};
    use sqlx::postgres::PgPoolOptions;
    use tower::ServiceExt as _;
    use uuid::Uuid;

    const SCHEMA: &str = include_str!("../../../database/occam_database.sql");
    const REGION: &str = "eu-west-gra";

    async fn fixture() -> sqlx::PgPool {
        let url = std::env::var("OCCAM_TEST_DATABASE_URL")
            .expect("OCCAM_TEST_DATABASE_URL: this test was asked for and has no database");
        let schema = format!("occam_pod_secret_it_{}", Uuid::new_v4().simple());
        let admin = PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connects");
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}"))).execute(&admin).await.expect("a schema");
        occam_shared::schema_fixture::ensure_uuid_ossp(&admin).await;
        admin.close().await;
        let pool = PgPoolOptions::new()
            .max_connections(2)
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

    async fn a_tenant(pool: &sqlx::PgPool) -> Uuid {
        let tenant = Uuid::new_v4();
        let suffix = tenant.simple().to_string();
        sqlx::query(
            "INSERT INTO tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(tenant)
        .bind(format!("t-{suffix}"))
        .bind(REGION)
        .bind(format!("T_{suffix}_ENC"))
        .bind(format!("T_{suffix}_CA_PKI"))
        .execute(pool)
        .await
        .expect("the tenant");
        tenant
    }

    async fn an_enclave(pool: &sqlx::PgPool, tenant: Uuid, status: &str) -> Uuid {
        let enclave = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO enclaves (id, tenant_id, node_id, region, tee_type, status) VALUES ($1, $2, 'n', $3, 'SEV_SNP', $4)",
        )
        .bind(enclave)
        .bind(tenant)
        .bind(REGION)
        .bind(status)
        .execute(pool)
        .await
        .expect("the enclave");
        enclave
    }

    async fn ask(pool: &sqlx::PgPool, tenant: Uuid, enclave: Uuid) -> (StatusCode, serde_json::Value) {
        let mut state = crate::rest::tests::test_state();
        state.db = pool.clone();
        state.audit_client = occam_shared::audit_client::AuditClient::accept_all();
        let identity = AuthIdentity { tenant_id: tenant, actor: ActorKind::Agent { enclave_id: enclave }, is_admin: false };
        let body = PodSecretRequest {
            enclave_id: enclave,
            namespace: "prod".to_owned(),
            pod_name: "app-0".to_owned(),
            pod_uid: "0b9c7e5e-6f4d-4f2a-9a3e-1c2d3e4f5a6b".to_owned(),
            service_account: "app".to_owned(),
            volume: "db".to_owned(),
            secret_volume: "db-credentials".to_owned(),
            secrets: vec!["a55837b7cf68-pod-db-password".to_owned()],
            allowlist_sha256: "ab".repeat(32),
            decision: Decision::Admitted,
            refusal: None,
        };
        let response = agent_routes()
            .layer(Extension(identity))
            .with_state(state)
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(k8s_pod_secret::REQUESTS_PATH)
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).expect("serialises")))
                    .expect("request builds"),
            )
            .await
            .expect("the router answers");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024).await.expect("a body");
        (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
    }

    #[tokio::test]
    #[ignore = "needs a PostgreSQL database: set OCCAM_TEST_DATABASE_URL"]
    async fn the_enclave_is_read_under_the_certificates_tenant() {
        let pool = fixture().await;
        let a = a_tenant(&pool).await;
        let b = a_tenant(&pool).await;
        let live = an_enclave(&pool, a, "verified").await;
        let revoked = an_enclave(&pool, a, "revoked").await;
        let other = an_enclave(&pool, b, "verified").await;

        let (status, body) = ask(&pool, a, live).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        let (status, body) = ask(&pool, a, revoked).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error_code"], "OCCAM_ERR_010", "{body}");
        // Another tenant's enclave, presented under tenant A's identity: not
        // found, never recorded under A.
        let (status, body) = ask(&pool, a, other).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["error_code"], "OCCAM_ERR_015", "{body}");
        // The same enclave under its own tenant: recorded.
        let (status, body) = ask(&pool, b, other).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    }
}
