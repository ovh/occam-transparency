//! Admin session endpoint.
//!
//! ```text
//! POST /auth/session - record an admin session start (emits AdminSessionStarted)
//! ```
//!
//! Called by the dashboard immediately after a successful Keycloak login so that
//! every admin sign-in is captured in the immutable audit log.

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::post;
use axum::Router;

use occam_shared::audit_client::AuditEntry;
use occam_shared::AuditAction;

use crate::middleware::auth::AuthIdentity;
use crate::AppState;

/// Register auth session routes.
pub fn routes() -> Router<AppState> {
    Router::new().route("/auth/session", post(record_session))
}

/// `POST /auth/session` - record admin session start.
///
/// Requires a valid JWT Bearer token (Keycloak RS256).  On success, emits an
/// `AdminSessionStarted` audit entry and returns `204 No Content`.
async fn record_session(
    State(state): State<AppState>,
    request: axum::extract::Request,
) -> impl IntoResponse {
    let identity = match request.extensions().get::<AuthIdentity>() {
        Some(id) => id.clone(),
        None => return StatusCode::UNAUTHORIZED.into_response(),
    };

    let subject = identity.actor.audit_id();

    // Admin users are cross-tenant; record under the system pseudo-tenant.
    let tenant_id = if identity.is_admin {
        state.system_tenant_id
    } else {
        identity.tenant_id
    };

    // The entry is the whole action here: a 204 says the session start is in
    // the audit log, so it is answered only once audit-svc stored it
    // (2026-09-28; until then this answered 204 over a lost entry).
    if state
        .audit_client
        .require(AuditEntry {
            tenant_id,
            actor: identity.audit_actor_type(),
            actor_id: subject.clone(),
            action: AuditAction::AdminSessionStarted,
            enclave_id: None,
            details_plaintext: format!("admin_session_started: subject={subject}").into_bytes(),
        })
        .await
        .is_err()
    {
        return crate::rest::audit_unavailable();
    }

    StatusCode::NO_CONTENT.into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rest::collateral_endpoints::tests::{admin, assert_audit_refusal, state};
    use occam_shared::audit_client::AuditClient;
    use occam_shared::kms_client::MockKmsClient;
    use std::sync::Arc;

    fn session_request() -> axum::extract::Request {
        let mut request = axum::extract::Request::new(axum::body::Body::empty());
        request.extensions_mut().insert(admin());
        request
    }

    /// A session start whose entry is not stored is not acknowledged.
    ///
    /// The 204 is this route's whole statement - "your sign-in is in the
    /// audit log" - and until 2026-09-28 it was made over an entry audit-svc
    /// had refused, as every administrator session filed under the system
    /// tenant had been.
    #[tokio::test]
    async fn a_session_is_not_acknowledged_without_its_audit_entry() {
        let state = state(AuditClient::refuse_all(), "", Arc::new(MockKmsClient::new()));
        let response = record_session(State(state), session_request()).await.into_response();
        assert_audit_refusal(response).await;
    }

    /// The control: the same request with the entry stored answers 204.
    #[tokio::test]
    async fn a_session_is_acknowledged_once_its_audit_entry_is_stored() {
        let state = state(AuditClient::accept_all(), "", Arc::new(MockKmsClient::new()));
        let response = record_session(State(state), session_request()).await.into_response();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }
}
