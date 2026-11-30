//! Reverse proxy for agent enrollment.
//!
//! Forwards `POST /v1/enroll` to the internal enrollment-svc, which is
//! the only service that holds the PKI / verifier integration, and
//! `POST /v1/enroll/nonce` (2026-09-29), the server nonce an enrolment quote
//! commits to - issued by enrollment-svc, which alone can check it later
//! (`occam_shared::enrolment_nonce`).
//!
//! `POST /v1/enroll/renew` (2026-10-05) is the renewal over mTLS: mounted
//! with the agent endpoints, behind `middleware::auth` (the client
//! certificate, its enclave and its serial unrevoked), and relayed to
//! enrollment-svc's `/enroll/renew` with the enclave and tenant that
//! authentication established, under the internal token. Until that day a
//! renewal was an unauthenticated `/v1/enroll`, and a copy of a whitelisted
//! image naming a known node took over its enclave (audit of 2026-10-03).
//!
//! **Why proxy instead of direct ingress?**
//! Routing all external traffic through the API Gateway ensures a single
//! TLS termination point, centralised rate limiting, and a uniform audit
//! surface. The enrollment-svc never receives traffic from outside the
//! cluster.
//!
//! **Security:**
//! - Rate limiting is applied *before* this handler (middleware layer).
//! - Request body is capped at 64 KiB to prevent abuse.
//! - Only `POST` is accepted; all other methods return 405.
//! - The internal call uses HTTPS (self-signed, skip verify for in-cluster).

use std::sync::OnceLock;

use axum::body::Bytes;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use tracing::error;

/// Maximum enrollment request body size (64 KiB).
///
/// An enrollment request contains a TEE quote (~5 KiB for TDX,
/// ~2 KiB for SEV-SNP), a CSR (~1 KiB), and metadata. 64 KiB is
/// generous while still preventing abuse.
const MAX_BODY_SIZE: usize = 64 * 1024;

/// Shared HTTP client for enrollment-svc calls (in-cluster self-signed TLS).
///
/// Created once and reused across requests to benefit from connection pooling.
static ENROLLMENT_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();

fn enrollment_client() -> &'static reqwest::Client {
    // SECURITY: TLS is validated against the system trust store by default.
    // Set `OCCAM_INSECURE_TLS=1` only for local development.
    ENROLLMENT_CLIENT.get_or_init(|| occam_shared::http::build_internal_http_client(30))
}

/// Resolve the enrollment-svc base URL from the environment.
///
/// Defaults to the in-cluster Kubernetes service DNS name.
fn enrollment_svc_url() -> String {
    std::env::var("ENROLLMENT_SVC_URL").unwrap_or_else(|_| {
        let ns = std::env::var("OCCAM_NAMESPACE").unwrap_or_else(|_| "occam-system".into());
        format!("https://occam-enrollment-svc.{ns}.svc:8443")
    })
}

/// Register the public `/v1/enroll` and `/v1/enroll/nonce` routes (no
/// authentication required: an enrolling agent has no identity yet).
pub fn routes() -> Router<crate::AppState> {
    Router::new()
        .route("/v1/enroll", post(proxy_enroll))
        .route("/v1/enroll/nonce", post(proxy_enroll_nonce))
}

/// The renewal route, `POST /v1/enroll/renew` (2026-10-05). The caller
/// mounts it with the agent endpoints, behind `middleware::auth`: it is
/// reached with the client certificate it renews, and nothing else.
pub fn renewal_routes() -> Router<crate::AppState> {
    Router::new().route(
        occam_shared::enrolment_credential::RENEWAL_PATH,
        post(proxy_enroll_renew),
    )
}

/// `POST /v1/enroll/renew` - relay a renewal with the identity the agent's
/// certificate established.
///
/// Only an agent identity is relayed: a bearer token reaching this route
/// (the agent group also accepts one) is refused 403, as the heartbeat
/// refuses it. The enclave and tenant are api-gw's, read from the admitted
/// certificate - never from the body - and enrollment-svc believes them only
/// behind the internal token, which this request carries.
async fn proxy_enroll_renew(
    axum::Extension(identity): axum::Extension<crate::middleware::auth::AuthIdentity>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let crate::middleware::auth::ActorKind::Agent { enclave_id } = identity.actor else {
        return crate::rest::error_response(
            StatusCode::FORBIDDEN,
            occam_shared::OccamErrorCode::CertExpiredOrRevoked,
            "agent identity required",
        );
    };
    if body.len() > MAX_BODY_SIZE {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            "Request body exceeds 64 KiB limit",
        )
            .into_response();
    }
    let Some(token) = occam_shared::internal_auth::internal_token() else {
        error!("OCCAM_INTERNAL_TOKEN is not set: a renewal cannot be relayed");
        return (StatusCode::SERVICE_UNAVAILABLE, "renewal unavailable").into_response();
    };
    let upstream_url = format!("{}/enroll/renew", enrollment_svc_url());
    let mut req = enrollment_client()
        .post(&upstream_url)
        .body(body.to_vec())
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(
            occam_shared::enrolment_credential::RENEWAL_ENCLAVE_HEADER,
            enclave_id.to_string(),
        )
        .header(
            occam_shared::enrolment_credential::RENEWAL_TENANT_HEADER,
            identity.tenant_id.to_string(),
        );
    if let Some(ct) = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()) {
        req = req.header(header::CONTENT_TYPE, ct);
    }
    relay(req, &upstream_url).await
}

/// Relay a tenant CA rotation to enrollment-svc (2026-10-06), and its answer.
///
/// `rest::pki::rotate_pki` has authenticated the caller and decided the
/// tenant; this carries both in `occam_shared::ca_rotation`'s headers, under
/// the internal token, to `ROTATE_PATH`, where enrollment-svc stores the
/// `pki.rotation` entry and rotates. The body is the request as parsed here,
/// re-encoded: nothing the caller sent beyond the mode and the epoch it
/// rotates from reaches the service.
pub async fn relay_ca_rotation(
    tenant_id: uuid::Uuid,
    actor_type: &str,
    actor_id: &str,
    request: &occam_shared::ca_rotation::RotateRequest,
) -> Response {
    use occam_shared::ca_rotation::{ACTOR_ID_HEADER, ACTOR_TYPE_HEADER, ROTATE_PATH, TENANT_HEADER};
    let Some(token) = occam_shared::internal_auth::internal_token() else {
        error!("OCCAM_INTERNAL_TOKEN is not set: a CA rotation cannot be relayed");
        // JSON, as every `/api/v1` refusal: the dashboard and the SDK read
        // `error_code` (the agent routes above answer plain text).
        return crate::rest::error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            occam_shared::OccamErrorCode::KmsUnavailable,
            "CA rotation unavailable: this service cannot relay it, and nothing was rotated",
        );
    };
    let upstream_url = format!("{}{ROTATE_PATH}", enrollment_svc_url());
    let req = enrollment_client()
        .post(&upstream_url)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(TENANT_HEADER, tenant_id.to_string())
        .header(ACTOR_TYPE_HEADER, actor_type)
        .header(ACTOR_ID_HEADER, actor_id)
        .json(request);
    relay(req, &upstream_url).await
}

/// Relay a regional root rotation or retirement to enrollment-svc
/// (S-ROOTROT, 2026-11-12), and its answer.
///
/// `rest::pki` has authenticated an administrator; this carries it in
/// `ca_rotation`'s caller headers, under the internal token, to `path`
/// (`root_rotation::ROTATE_PATH` or `RETIRE_PATH`), where enrollment-svc
/// stores the audit entry first and acts. The body is the request as parsed
/// here, re-encoded.
pub async fn relay_root_rotation<B: serde::Serialize + Sync>(path: &str, actor_id: &str, request: &B) -> Response {
    use occam_shared::ca_rotation::{ACTOR_ID_HEADER, ACTOR_TYPE_HEADER};
    let Some(token) = occam_shared::internal_auth::internal_token() else {
        error!("OCCAM_INTERNAL_TOKEN is not set: a root rotation cannot be relayed");
        return crate::rest::error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            occam_shared::OccamErrorCode::KmsUnavailable,
            "Root rotation unavailable: this service cannot relay it, and nothing was changed",
        );
    };
    let upstream_url = format!("{}{path}", enrollment_svc_url());
    let req = enrollment_client()
        .post(&upstream_url)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(ACTOR_TYPE_HEADER, "admin")
        .header(ACTOR_ID_HEADER, actor_id)
        .json(request);
    relay(req, &upstream_url).await
}

/// `POST /v1/enroll/nonce` - a fresh enrolment nonce from enrollment-svc,
/// relayed as it answered (200 `{nonce, expires_in}`).
///
/// No body is forwarded: the route takes none, and a caller's bytes have no
/// reason to reach the service. Issuing writes nothing, so the rate limit in
/// front of this handler is the only cost a flood of calls can impose.
async fn proxy_enroll_nonce() -> Response {
    let upstream_url = format!("{}/enroll/nonce", enrollment_svc_url());
    relay(enrollment_client().post(&upstream_url), &upstream_url).await
}

/// `POST /v1/enroll` - forward to enrollment-svc and relay the response.
async fn proxy_enroll(headers: HeaderMap, body: Bytes) -> Response {
    // ── body size guard ─────────────────────────────────────────────
    if body.len() > MAX_BODY_SIZE {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            "Request body exceeds 64 KiB limit",
        )
            .into_response();
    }

    let upstream_url = format!("{}/enroll", enrollment_svc_url());

    // Forward Content-Type if present.
    let mut req = enrollment_client().post(&upstream_url).body(body.to_vec());
    if let Some(ct) = headers.get(header::CONTENT_TYPE) {
        if let Ok(ct_str) = ct.to_str() {
            req = req.header(header::CONTENT_TYPE, ct_str);
        }
    }

    // Forward X-Forwarded-For for audit trail in enrollment-svc.
    if let Some(xff) = headers.get("x-forwarded-for") {
        if let Ok(xff_str) = xff.to_str() {
            req = req.header("x-forwarded-for", xff_str);
        }
    }

    // Forward X-Tenant-Id - until the cutover (2026-12-01), and no longer
    // as what decides the tenant of an enrolment that presents a credential.
    //
    // Until 2026-09-15 it was not forwarded, and explicit-tenant enrolment
    // was impossible through this proxy. Until 2026-10-05 it was the ONLY
    // way enrollment-svc learnt the tenant, and it is client-asserted by
    // nature: a measurement anyone can reproduce was a credential for every
    // tenant whose whitelist held it (audit of 2026-10-03).
    //
    // SECURITY: since 2026-10-05 the tenant is the enrolment credential's
    // (`occam_shared::enrolment_credential`), proved by the agent over the
    // binding its quote commits to; enrollment-svc holds this header to it
    // (400 when it names another tenant). Without a credential it still
    // names the tenant during the transition, for a tenant that does not yet
    // require one, and enrollment-svc audits every such admission
    // (`enrollment.legacy_tenant_asserted`). From the cutover the header is
    // not relayed - this - and not read - enrollment-svc - so a tenant
    // reached by header alone does not exist any more. Both read the one
    // date, `enrolment_credential::cutover_unix()`.
    let cutover_passed = occam_shared::enrolment_credential::cutover_passed(
        chrono::Utc::now().timestamp(),
        occam_shared::enrolment_credential::cutover_unix(),
    );
    if !cutover_passed {
        if let Some(tid) = headers.get("x-tenant-id") {
            if let Ok(tid_str) = tid.to_str() {
                req = req.header("x-tenant-id", tid_str);
            }
        }
    }

    relay(req, &upstream_url).await
}

/// Send `req` to enrollment-svc and relay its status, `Content-Type` and body.
/// 502 when it cannot be reached or its body cannot be read.
async fn relay(req: reqwest::RequestBuilder, upstream_url: &str) -> Response {
    match req.send().await {
        Ok(resp) => {
            let status =
                StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            let resp_headers = resp.headers().clone();
            match resp.bytes().await {
                Ok(resp_body) => {
                    let mut builder = Response::builder().status(status);
                    // Relay Content-Type from upstream.
                    if let Some(ct) = resp_headers.get(header::CONTENT_TYPE) {
                        builder = builder.header(header::CONTENT_TYPE, ct);
                    }
                    builder
                        .body(axum::body::Body::from(resp_body))
                        .unwrap_or_else(|_| {
                            (StatusCode::INTERNAL_SERVER_ERROR, "response build error")
                                .into_response()
                        })
                }
                Err(e) => {
                    error!(error = %e, "failed to read enrollment-svc response body");
                    (StatusCode::BAD_GATEWAY, "upstream read error").into_response()
                }
            }
        }
        Err(e) => {
            error!(error = %e, upstream = %upstream_url, "enrollment-svc unreachable");
            (StatusCode::BAD_GATEWAY, "enrollment service unavailable").into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    /// The renewal route is the shared constant's, and is not among the
    /// public ones: mounted only where the agent's certificate is required.
    #[test]
    fn the_renewal_route_is_the_shared_path_and_not_public() {
        assert_eq!(occam_shared::enrolment_credential::RENEWAL_PATH, "/v1/enroll/renew");
        let public = include_str!("enrollment_proxy.rs");
        let routes_fn = public
            .split("pub fn routes()")
            .nth(1)
            .and_then(|rest| rest.split("pub fn renewal_routes()").next())
            .expect("routes() precedes renewal_routes()");
        assert!(!routes_fn.contains("RENEWAL_PATH"), "the renewal route is public");
    }
}
