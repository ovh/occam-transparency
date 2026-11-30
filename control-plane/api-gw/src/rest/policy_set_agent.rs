//! The tenant's signed policy set, served to its own nodes (lot K8S-5b).
//!
//! ```text
//! GET /v1/policy-set - the agent's mTLS; the set the service verified
//! ```
//!
//! A confidential Kubernetes node's agent reads its policy's signed
//! Kubernetes allowlist here (Q-K-04), and hands it to the node's NRI plugin
//! once the signature verifies under the key the node pins
//! (`occam-agent`'s `k8s_policy`). The answer is
//! [`occam_shared::policy_set_wire::SignedSetWire`]: the set
//! [`occam_shared::policy_set_store::load_verified_signed`] loaded and
//! verified, with the signature and the key, so that the node verifies it
//! again itself. The service is not trusted by the node for any of it: a
//! changed policy, another tenant's set or an older one is refused there, by
//! the signature, the pinned key and the node's own floor.
//!
//! Not audited: a read, as `/v1/heartbeat` is. The decisions it serves were
//! audited when they were written and signed. Served only to an agent whose
//! enclave exists under its certificate's tenant and is not revoked.

use axum::extract::{Extension, State};
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};

use occam_shared::policy_set_store::{load_verified_signed, LoadError};
use occam_shared::policy_set_wire::{SignedSetWire, AGENT_PATH};
use occam_shared::OccamErrorCode;

use crate::middleware::auth::{ActorKind, AuthIdentity};
use crate::rest::error_response;
use crate::AppState;

/// Register the route. Authentication (agent mTLS) and the rate limiter are
/// applied by the caller (`agent_endpoints` in `main.rs`).
pub fn agent_routes() -> Router<AppState> {
    Router::new().route(AGENT_PATH, get(policy_set_handler))
}

/// The answer to a load that gave no set: one function, so that each case is
/// tested without a database.
///
/// A tenant that signs nothing is a 404 (no set exists); a key without a
/// signature at the epoch in force, a signature that does not verify over the
/// rows, or an epoch below the recorded floor is a 409 that says which; a
/// database or OKMS that did not answer is a 503 (`rest::read_unavailable`'s
/// answer, F-EMPTYLIST), never an empty set; a row that cannot be read a 500.
#[must_use]
pub fn refusal_of(e: &LoadError) -> (StatusCode, OccamErrorCode, String) {
    if e.is_database_unavailable() || e.is_kms_unavailable() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            OccamErrorCode::KmsUnavailable,
            "Could not read the signed policy set".to_owned(),
        );
    }
    match e {
        LoadError::NoKey => (
            StatusCode::NOT_FOUND,
            OccamErrorCode::ResourceNotFound,
            "the tenant signs no policies: no signed policy set exists".to_owned(),
        ),
        LoadError::NotSigned { .. } | LoadError::Invalid(_) => {
            (StatusCode::CONFLICT, OccamErrorCode::PolicyViolation, e.to_string())
        }
        LoadError::Storage(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            OccamErrorCode::KmsUnavailable,
            "the signed policy set could not be read".to_owned(),
        ),
    }
}

/// `GET /v1/policy-set`.
async fn policy_set_handler(
    State(state): State<AppState>,
    Extension(identity): Extension<AuthIdentity>,
) -> axum::response::Response {
    let ActorKind::Agent { enclave_id } = identity.actor else {
        return error_response(
            StatusCode::FORBIDDEN,
            OccamErrorCode::CertExpiredOrRevoked,
            "agent identity required",
        );
    };
    let status: Result<Option<String>, sqlx::Error> =
        sqlx::query_scalar("SELECT status FROM enclaves WHERE id = $1 AND tenant_id = $2")
            .bind(enclave_id)
            .bind(identity.tenant_id)
            .fetch_optional(&state.db)
            .await;
    match status {
        Err(e) => return crate::rest::read_unavailable("enclave", &e),
        Ok(None) => {
            return error_response(StatusCode::NOT_FOUND, OccamErrorCode::ResourceNotFound, "enclave not found")
        }
        Ok(Some(s)) if s == "revoked" => {
            return error_response(StatusCode::FORBIDDEN, OccamErrorCode::EnclaveRevoked, "the enclave is revoked")
        }
        Ok(Some(_)) => {}
    }
    let region = match state.tenant_regions.of(identity.tenant_id).await {
        Ok(Some(region)) => region,
        Ok(None) => return error_response(StatusCode::NOT_FOUND, OccamErrorCode::ResourceNotFound, "No such tenant"),
        Err(e) => return crate::rest::read_unavailable("tenant", &e),
    };
    match load_verified_signed(&state.db, state.kms.as_ref(), identity.tenant_id, &region).await {
        Ok((set, signature)) => {
            let policies: Vec<_> = set.policies.into_iter().map(|(_, p)| p).collect();
            let wire = SignedSetWire::of(identity.tenant_id, set.epoch, &set.public_key, &signature, &policies);
            ([(header::CACHE_CONTROL, "no-store")], Json(wire)).into_response()
        }
        Err(e) => {
            let (status, code, message) = refusal_of(&e);
            if status.is_server_error() {
                tracing::error!(error = %e, tenant_id = %identity.tenant_id, "the signed policy set could not be served");
            }
            error_response(status, code, &message)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use occam_shared::policy_set::PolicySetError;

    /// K8S-5b: each way the load can fail has its own answer: no key is a
    /// 404 and never an empty set served as a 200, a signature that does not
    /// hold is a 409 naming the reason, a transient fault a 503 and never a
    /// verdict, an unreadable row a 500.
    #[test]
    fn refusal_of_maps_each_load_error() {
        let code = |e: &LoadError| {
            let (s, c, _) = refusal_of(e);
            (s, c)
        };
        assert_eq!(code(&LoadError::NoKey), (StatusCode::NOT_FOUND, OccamErrorCode::ResourceNotFound));
        assert_eq!(
            code(&LoadError::NotSigned { epoch: 3 }),
            (StatusCode::CONFLICT, OccamErrorCode::PolicyViolation)
        );
        let rollback = LoadError::Invalid(PolicySetError::Rollback { seen: 8, offered: 7 });
        assert_eq!(code(&rollback), (StatusCode::CONFLICT, OccamErrorCode::PolicyViolation));
        assert!(refusal_of(&rollback).2.contains("older signed set is being replayed"));
        let mismatch = LoadError::Invalid(PolicySetError::SignatureMismatch);
        assert_eq!(code(&mismatch), (StatusCode::CONFLICT, OccamErrorCode::PolicyViolation));
        let database = LoadError::Storage("the database did not answer, retry later: SELECT policies: x".to_owned());
        assert!(database.is_database_unavailable());
        assert_eq!(code(&database), (StatusCode::SERVICE_UNAVAILABLE, OccamErrorCode::KmsUnavailable));
        let okms = LoadError::Storage("OKMS is unavailable, retry later: policy \"p\"".to_owned());
        assert!(okms.is_kms_unavailable());
        assert_eq!(code(&okms), (StatusCode::SERVICE_UNAVAILABLE, OccamErrorCode::KmsUnavailable));
        let row = LoadError::Storage("policy \"p\" has whitelist_format 9, unknown to this build".to_owned());
        assert_eq!(code(&row), (StatusCode::INTERNAL_SERVER_ERROR, OccamErrorCode::KmsUnavailable));
        assert!(!refusal_of(&row).2.contains("whitelist_format"), "a row's text is never answered");
    }
}


/// The route against a PostgreSQL, through its handler (K8S-5b):
///
/// ```sh
/// OCCAM_TEST_DATABASE_URL=postgres://... cargo test -p occam-api-gw --bins -- --ignored pg_integration
/// ```
#[cfg(test)]
mod pg_integration {
    use super::*;
    use axum::body::to_bytes;
    use occam_shared::policy_set::{set_signing_input, verify_set};
    use occam_shared::policy_set_store::{load_signable, put_in_force, PutInForce};
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::{Signature, SigningKey};
    use sqlx::postgres::PgPoolOptions;
    use std::sync::Arc;
    use uuid::Uuid;

    const SCHEMA: &str = include_str!("../../../database/occam_database.sql");
    const REGION: &str = "eu-west-gra";

    async fn fixture() -> (sqlx::PgPool, String) {
        let url = std::env::var("OCCAM_TEST_DATABASE_URL")
            .expect("OCCAM_TEST_DATABASE_URL: this test was asked for and has no database");
        let schema = format!("occam_policy_set_it_{}", Uuid::new_v4().simple());
        let admin = PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connects");
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}"))).execute(&admin).await.expect("a schema");
        occam_shared::schema_fixture::ensure_uuid_ossp(&admin).await;
        admin.close().await;
        let on_connect = schema.clone();
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .after_connect(move |conn, _meta| {
                let schema = on_connect.clone();
                Box::pin(async move {
                    sqlx::query(sqlx::AssertSqlSafe(format!("SET search_path TO {schema}, public"))).execute(conn).await?;
                    Ok(())
                })
            })
            .connect(&url)
            .await
            .expect("connects");
        let statements = occam_shared::schema_fixture::ddl(SCHEMA).into_iter().chain([
            "ALTER TABLE tenants ADD COLUMN IF NOT EXISTS policy_set_epoch BIGINT NOT NULL DEFAULT 0".to_owned(),
            "ALTER TABLE tenants ADD COLUMN IF NOT EXISTS whitelist_pubkey BYTEA".to_owned(),
        ]);
        for stmt in statements {
            sqlx::query(sqlx::AssertSqlSafe(&*stmt))
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("applying `{}...`: {e}", &stmt[..60.min(stmt.len())]));
        }
        (pool, schema)
    }

    /// A tenant that registered `key`, a policy carrying an allowlist, its
    /// set signed and put in force, and an enclave of the tenant.
    async fn a_signing_tenant(pool: &sqlx::PgPool, key: &SigningKey) -> (Uuid, Uuid) {
        let tenant = Uuid::new_v4();
        let suffix = tenant.simple().to_string();
        let public = key.verifying_key().to_sec1_point(false).as_bytes().to_vec();
        sqlx::query(
            "INSERT INTO tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref, whitelist_pubkey) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(tenant)
        .bind(format!("t-{suffix}"))
        .bind(REGION)
        .bind(format!("T_{suffix}_ENC"))
        .bind(format!("T_{suffix}_CA_PKI"))
        .bind(&public)
        .execute(pool)
        .await
        .expect("the tenant");
        sqlx::query("INSERT INTO whitelist_keys (tenant_id, key_epoch, pubkey) VALUES ($1, 1, $2)")
            .bind(tenant)
            .bind(&public)
            .execute(pool)
            .await
            .expect("the key chain");
        sqlx::query(
            "INSERT INTO policies (id, tenant_id, name, tee_types, mrenclave_whitelist_enc, mrsigner_whitelist_enc, \
             whitelist_format, created_by, k8s_allowlist) \
             VALUES ($1, $2, 'image-0123456789ab', ARRAY['SEV_SNP'], '\\x', '\\x', $3, 'test', $4)",
        )
        .bind(Uuid::new_v4())
        .bind(tenant)
        .bind(occam_shared::policy_whitelist::CURRENT_FORMAT)
        .bind(br#"{"schema":"occam-k8s-allowlist/v1"}"#.to_vec())
        .execute(pool)
        .await
        .expect("the policy");
        let kms = occam_shared::kms_client::MockKmsClient::new();
        let set: Vec<_> = load_signable(pool, &kms, tenant, REGION).await.expect("loads").into_iter().map(|(_, p)| p).collect();
        let sig: Signature = key.sign(&set_signing_input(tenant, 1, &set).expect("encodes"));
        let put = put_in_force(pool, tenant, 1, &sig.to_bytes(), 1).await.expect("submitted");
        assert_eq!(put, PutInForce::InForce);
        let enclave = Uuid::new_v4();
        sqlx::query("INSERT INTO enclaves (id, tenant_id, node_id, region, tee_type) VALUES ($1, $2, 'n', $3, 'SEV_SNP')")
            .bind(enclave)
            .bind(tenant)
            .bind(REGION)
            .execute(pool)
            .await
            .expect("the enclave");
        (tenant, enclave)
    }

    fn state(pool: &sqlx::PgPool) -> crate::AppState {
        let mut s = crate::rest::tests::test_state();
        s.db = pool.clone();
        s.tenant_regions = Arc::new(occam_shared::tenant_region::TenantRegions::new(pool.clone()));
        s
    }

    async fn ask(pool: &sqlx::PgPool, tenant: Uuid, actor: ActorKind) -> (StatusCode, Option<String>, Vec<u8>) {
        let identity = AuthIdentity { tenant_id: tenant, actor, is_admin: false };
        let response = policy_set_handler(State(state(pool)), Extension(identity)).await;
        let status = response.status();
        let cache = response
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let body = to_bytes(response.into_body(), 1 << 20).await.expect("a body").to_vec();
        (status, cache, body)
    }

    /// K8S-5b: an agent of a signing tenant is served the set the service
    /// verified, uncached, its parts verifying under the tenant's key with
    /// the allowlist the row holds; a person's token is refused, a revoked
    /// enclave too, and a row changed after the signature is a 409.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL database: set OCCAM_TEST_DATABASE_URL"]
    async fn the_agent_route_serves_the_verified_set() {
        let (pool, schema) = fixture().await;
        let key = SigningKey::from_slice(&[0x42; 32]).expect("a scalar");
        let (tenant, enclave) = a_signing_tenant(&pool, &key).await;

        let (status, cache, body) = ask(&pool, tenant, ActorKind::Agent { enclave_id: enclave }).await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        assert_eq!(cache.as_deref(), Some("no-store"));
        let wire: SignedSetWire = serde_json::from_slice(&body).expect("the wire form");
        let parts = wire.into_parts().expect("decodes");
        assert_eq!((parts.tenant_id, parts.epoch), (tenant, 1));
        verify_set(&parts.public_key, parts.tenant_id, parts.epoch, &parts.policies, &parts.signature)
            .expect("verifies under the tenant's key");
        assert_eq!(parts.policies[0].k8s_allowlist, br#"{"schema":"occam-k8s-allowlist/v1"}"#);

        let human = ActorKind::Human { subject: "u".to_owned(), client: false };
        assert_eq!(ask(&pool, tenant, human).await.0, StatusCode::FORBIDDEN);

        sqlx::query("UPDATE policies SET k8s_allowlist = NULL WHERE tenant_id = $1")
            .bind(tenant)
            .execute(&pool)
            .await
            .expect("a writer clears it");
        assert_eq!(ask(&pool, tenant, ActorKind::Agent { enclave_id: enclave }).await.0, StatusCode::CONFLICT);

        sqlx::query("UPDATE enclaves SET status = 'revoked' WHERE id = $1").bind(enclave).execute(&pool).await.expect("revoked");
        assert_eq!(ask(&pool, tenant, ActorKind::Agent { enclave_id: enclave }).await.0, StatusCode::FORBIDDEN);
        assert_eq!(
            ask(&pool, tenant, ActorKind::Agent { enclave_id: Uuid::new_v4() }).await.0,
            StatusCode::NOT_FOUND
        );

        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE"))).execute(&pool).await.expect("drops the schema");
    }
}
