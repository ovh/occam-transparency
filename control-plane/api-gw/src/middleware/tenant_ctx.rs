//! Tenant context extractor middleware.
//!
//! Extracts `tenant_id` from the authenticated identity (mTLS cert CN or
//! JWT `tenant_id` claim) and stores it in request extensions so that
//! downstream handlers can apply per-tenant WHERE clauses on DB queries.
//!
//! **RLS NOTE:** no table has a Row-Level Security policy and no code
//! issues `SET LOCAL app.tenant_id`: with a connection pool a session
//! setting is not guaranteed across middleware and handler boundaries.
//! Tenant isolation is enforced by explicit `WHERE tenant_id = $1` bindings
//! in every handler query, with the tenant id this middleware supplies.
//! Since S-DBROLES (2026-11-13) api-gw connects as its own role,
//! `occam_api_gw`, which is `NOBYPASSRLS`; the `occam` role, which holds
//! `BYPASSRLS`, is used by no service any more.

use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use tracing::warn;
use uuid::Uuid;

use crate::AppState;

/// Tenant context carried through the request lifetime.
#[derive(Debug, Clone)]
pub struct TenantCtx {
    /// The authenticated tenant identifier.
    pub tenant_id: Uuid,
}

/// Middleware function that extracts tenant context from the request.
///
/// The tenant identity is expected to have been placed in extensions by the
/// auth middleware (either from the mTLS client certificate or from a
/// validated JWT Bearer token).
///
/// On success the middleware inserts [`TenantCtx`] into request extensions
/// for use by downstream handlers.
pub async fn extract_tenant_ctx(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    // The auth middleware should have deposited an AuthIdentity.
    let identity = request.extensions().get::<super::auth::AuthIdentity>();
    let Some(identity) = identity else {
        warn!("tenant_ctx: no AuthIdentity in request extensions");
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(occam_shared::ErrorResponse {
                error_code: occam_shared::OccamErrorCode::TenantMismatch,
                message: "Missing tenant identity".to_string(),
                request_id: Uuid::new_v4(),
            }),
        )
            .into_response();
    };
    let Some(ctx) = tenant_ctx_for(identity) else {
        warn!("tenant_ctx: an agent certificate on a tenant route, refused");
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(occam_shared::ErrorResponse {
                error_code: occam_shared::OccamErrorCode::TenantMismatch,
                message: "An agent certificate is not a tenant credential".to_string(),
                request_id: Uuid::new_v4(),
            }),
        )
            .into_response();
    };

    // A deleted tenant's tokens stop here. Until 2026-09-27 deleting a
    // tenant only set its status, and nothing on the request path read it:
    // its machine clients kept reading and writing enclaves, policies and
    // secrets.
    let status: Result<Option<String>, sqlx::Error> =
        sqlx::query_scalar("SELECT status FROM tenants WHERE id = $1")
            .bind(ctx.tenant_id)
            .fetch_optional(&state.db)
            .await;
    match status {
        Ok(s) if tenant_is_serving(s.as_deref()) => {}
        Ok(_) => {
            warn!(tenant_id = %ctx.tenant_id, "tenant_ctx: a deleted or unknown tenant, refused");
            return (
                StatusCode::FORBIDDEN,
                axum::Json(occam_shared::ErrorResponse {
                    error_code: occam_shared::OccamErrorCode::TenantMismatch,
                    message: "Tenant not active".to_string(),
                    request_id: Uuid::new_v4(),
                }),
            )
                .into_response();
        }
        Err(e) => {
            warn!(error = %e, "tenant_ctx: could not read the tenant's status");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                axum::Json(occam_shared::ErrorResponse {
                    error_code: occam_shared::OccamErrorCode::KmsUnavailable,
                    message: "Service temporarily unavailable".to_string(),
                    request_id: Uuid::new_v4(),
                }),
            )
                .into_response();
        }
    }

    request.extensions_mut().insert(ctx);
    next.run(request).await
}

/// Whether a tenant whose row reads `status` may use the API. Unknown or
/// anything but `active` may not.
fn tenant_is_serving(status: Option<&str>) -> bool {
    status == Some("active")
}

/// The tenant context of a caller on the tenant API, or `None` for an agent.
///
/// The Ingress verifies a client certificate on every path of the host, so an
/// enrolled agent's certificate authenticates on `/api/v1` too. Until
/// 2026-09-27 it was then given its tenant's whole non-admin API: approving a
/// measurement, detaching a policy, deleting secrets, registering the
/// whitelist key of a tenant that had none. A compromised workload became the
/// administrator of its tenant. An agent's routes are `/v1/*`; `/api/v1` is
/// for operators and machine clients, which carry a JWT.
#[must_use]
pub const fn tenant_ctx_for(identity: &super::auth::AuthIdentity) -> Option<TenantCtx> {
    match identity.actor {
        super::auth::ActorKind::Agent { .. } => None,
        super::auth::ActorKind::Human { .. } => Some(TenantCtx {
            tenant_id: identity.tenant_id,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::tenant_ctx_for;
    use crate::middleware::auth::{ActorKind, AuthIdentity};
    use uuid::Uuid;

    const T: Uuid = Uuid::from_u128(0xa1b2_c3d4_e5f6_4a7b_8c9d_0e1f_2a3b_4c5d);

    #[test]
    fn an_agent_certificate_is_not_a_tenant_credential() {
        let agent = AuthIdentity {
            tenant_id: T,
            actor: ActorKind::Agent { enclave_id: Uuid::from_u128(1) },
            is_admin: false,
        };
        assert!(tenant_ctx_for(&agent).is_none());
    }

    #[test]
    fn a_deleted_or_unknown_tenant_is_not_served() {
        assert!(!super::tenant_is_serving(Some("deleted")));
        assert!(!super::tenant_is_serving(Some("suspended")));
        assert!(!super::tenant_is_serving(None));
        assert!(super::tenant_is_serving(Some("active")));
    }

    #[test]
    fn a_jwt_caller_gets_its_tenant() {
        let human = AuthIdentity {
            tenant_id: T,
            actor: ActorKind::Human {
                subject: "service-account-occam-automation".to_string(),
                client: true,
            },
            is_admin: false,
        };
        assert_eq!(tenant_ctx_for(&human).map(|c| c.tenant_id), Some(T));
    }
}
