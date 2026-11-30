//! Agent heartbeat endpoint.
//!
//! ```text
//! POST /v1/heartbeat - periodic re-attestation check (no auth required)
//! ```
//!
//! The agent sends this every `heartbeat_interval_secs` to confirm the enclave
//! is still live. The CP updates the enclave status and returns whether the
//! agent should continue operating.

use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::post;
use axum::{Json, Router};
use chrono::Utc;

use occam_shared::types::{HeartbeatRequest, HeartbeatResponse};

use crate::middleware::auth::{ActorKind, AuthIdentity};
use crate::AppState;

/// Register the `/v1/heartbeat` route. Authentication (agent mTLS) is applied
/// by the caller via the `agent_auth` middleware stack in `main.rs`.
pub fn routes() -> Router<AppState> {
    Router::new().route("/v1/heartbeat", post(heartbeat_handler))
}

/// `POST /v1/heartbeat` - update enclave liveness and return control directive.
///
/// SECURITY: requires authenticated agent identity. Heartbeats from a cert
/// not bound to the requested enclave_id are rejected; without this check
/// any caller could resurrect a stale enclave to `verified` status.
async fn heartbeat_handler(
    State(state): State<AppState>,
    Extension(identity): Extension<AuthIdentity>,
    Json(req): Json<HeartbeatRequest>,
) -> impl IntoResponse {
    let cert_enclave_id = match &identity.actor {
        ActorKind::Agent { enclave_id } => *enclave_id,
        ActorKind::Human { .. } => {
            return (
                StatusCode::FORBIDDEN,
                Json(occam_shared::ErrorResponse {
                error_code: occam_shared::OccamErrorCode::CertExpiredOrRevoked,
                message: "agent identity required".to_owned(),
                request_id: uuid::Uuid::new_v4(),
            }),
            )
                .into_response();
        }
    };
    if cert_enclave_id != req.enclave_id {
        tracing::warn!(
            cert_enclave = %cert_enclave_id,
            body_enclave = %req.enclave_id,
            "heartbeat: enclave_id mismatch between cert and body"
        );
        return (
            StatusCode::FORBIDDEN,
            Json(occam_shared::ErrorResponse {
                error_code: occam_shared::OccamErrorCode::TenantMismatch,
                message: "enclave identity mismatch".to_owned(),
                request_id: uuid::Uuid::new_v4(),
            }),
        )
            .into_response();
    }

    // Look up the enclave, scoped to the authenticated tenant. A read that
    // fails is a 503, never "enclave not found" (Fable audit of 2026-11-01,
    // F-EMPTYLIST: a 404 here read as a deleted enclave).
    let row: Option<(String,)> =
        match sqlx::query_as("SELECT status FROM enclaves WHERE id = $1 AND tenant_id = $2")
            .bind(req.enclave_id)
            .bind(identity.tenant_id)
            .fetch_optional(&state.db)
            .await
        {
            Ok(row) => row,
            Err(e) => return crate::rest::read_unavailable("enclave", &e),
        };

    match row {
        None => (
            StatusCode::NOT_FOUND,
            Json(occam_shared::ErrorResponse {
                error_code: occam_shared::OccamErrorCode::ResourceNotFound,
                message: "enclave not found".to_owned(),
                request_id: uuid::Uuid::new_v4(),
            }),
        )
            .into_response(),
        Some((status,)) if status == "revoked" => {
            tracing::warn!(
                enclave_id = %req.enclave_id,
                "Heartbeat from revoked enclave"
            );
            (
                StatusCode::OK,
                Json(HeartbeatResponse {
                    ok: false,
                    next_attest_in_secs: 0,
                }),
            )
                .into_response()
        }
        Some(_) => {
            // SECURITY: do NOT auto-promote arbitrary enclaves to `verified`
            // on a mere heartbeat. Heartbeat refreshes liveness; only a
            // successful `/v1/attest` flips status to verified.
            // A liveness not recorded is not answered `ok: true` (Fable
            // audit of 2026-11-01): the enclave would go stale with every
            // heartbeat acknowledged.
            if let Err(e) = sqlx::query(
                "UPDATE enclaves SET updated_at = $1 \
                 WHERE id = $2 AND tenant_id = $3 AND status != 'revoked'",
            )
            .bind(Utc::now())
            .bind(req.enclave_id)
            .bind(identity.tenant_id)
            .execute(&state.db)
            .await
            {
                tracing::error!(enclave_id = %req.enclave_id, error = %e, "heartbeat: liveness not recorded");
                return crate::rest::error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    occam_shared::OccamErrorCode::KmsUnavailable,
                    "The heartbeat could not be recorded",
                );
            }

            tracing::debug!(enclave_id = %req.enclave_id, "Heartbeat accepted");

            (
                StatusCode::OK,
                Json(HeartbeatResponse {
                    ok: true,
                    next_attest_in_secs: 60,
                }),
            )
                .into_response()
        }
    }
}

/// Fable audit of 2026-11-01 (F-EMPTYLIST): a database that does not answer
/// is a 503, never "enclave not found".
#[cfg(test)]
mod failed_read_tests {
    use super::*;
    use crate::rest::mrenclaves::test_state::{status_and_code, with_audit};
    use occam_shared::audit_client::AuditClient;

    #[tokio::test]
    async fn a_heartbeat_unread_is_a_503_not_a_404() {
        let enclave = uuid::Uuid::from_u128(0xe1);
        let identity = AuthIdentity { tenant_id: uuid::Uuid::from_u128(7), actor: ActorKind::Agent { enclave_id: enclave }, is_admin: false };
        let req = HeartbeatRequest { enclave_id: enclave, status: occam_shared::types::EnclaveStatus::Verified };
        let answer = heartbeat_handler(State(with_audit(AuditClient::accept_all())), Extension(identity), Json(req))
            .await
            .into_response();
        assert_eq!(status_and_code(answer).await, (StatusCode::SERVICE_UNAVAILABLE, "OCCAM_ERR_012".to_owned()));
        // The liveness write: a failed UPDATE answered 503, read in the source.
        let source = include_str!("heartbeat.rs").replace("\r\n", "\n");
        let production = source.split("\n#[cfg(test)]\n").next().expect("production");
        assert!(production.contains(concat!(
            "            .await\n",
            "            {\n",
            "                tracing::error!(enclave_id = %req.enclave_id, error = %e, \"heartbeat: liveness not recorded\");"
        )));
        assert!(!production.contains("let _ = sqlx::query("), "a write whose failure is answered ok");
    }
}
