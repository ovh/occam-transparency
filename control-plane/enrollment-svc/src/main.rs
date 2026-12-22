//! # oCCAM Enrollment Service
//!
//! Control Plane service that bootstraps Data Plane agents via TEE attestation.
//!
//! ## Enrollment flow
//!
//! ```text
//! Agent --> POST /enroll { quote, tenant_id, node_id, tee_type, csr }
//!   1. Validate the quote via verifier-svc (mock for now)
//!   2. Check MRENCLAVE is in the tenant's whitelist
//!   3. Verify the CSR's proof of possession, then issue a leaf certificate
//!      signed by the tenant CA (itself signed by the regional root)
//!   4. Return { enclave_id, certificate, ca_cert, cert_ttl }
//!   5. Persist enclave in DB (status=ENROLLED)
//! ```
//!
//! ## SECURITY
//!
//! - The Control Plane **never** holds private keys -- only `KeyRef` strings.
//! - The tenant of an enrolment is its **enrolment credential's** since
//!   2026-10-05 (`occam_shared::enrolment_credential`): a key the tenant
//!   issued, proved over the binding the quote commits to. On `POST /enroll`
//!   the `X-Tenant-Id` header is **client-asserted** - api-gw relays it
//!   unchanged from an agent that has no identity yet
//!   (`rest/enrollment_proxy.rs`) - and is only held to the credential's
//!   tenant; without a credential it still names the tenant, during the
//!   transition, of a tenant that does not require one (audited
//!   `enrollment.legacy_tenant_asserted`). Until that day naming a tenant was
//!   the whole of it, and a measurement anyone can reproduce (a public image)
//!   was a credential for every tenant that whitelisted it (audit,
//!   2026-10-03). From the cutover (2026-12-01) the header is not read.
//!   `POST /enroll/renew` (2026-10-05) is behind the internal token and
//!   believes the enclave api-gw authenticated over mTLS.
//! - No secrets appear in logs -- only UUID opaques.
//! - `ZeroizeOnDrop` on all secrets.
#![deny(clippy::all)]
#![deny(clippy::pedantic)]
// Lint policy, matching occam-shared:
//
// `nursery` is warn, not deny. Clippy's own documentation calls the group
// lints "still under development" and its contents change between releases,
// so denying it turns every clippy upgrade into a build break unrelated to
// this crate.
//
// `doc_markdown` wants backticks around every identifier in prose. The doc
// comments here are prose dense with protocol names (HMAC-SHA256, SEV-SNP,
// MRENCLAVE, OKMS); it accounted for the majority of clippy's output in
// occam-shared and no reader benefits from the churn.
#![warn(clippy::nursery)]
#![allow(clippy::doc_markdown)]
#![deny(unsafe_code)]
#![deny(missing_docs)]
#![deny(rust_2018_idioms)]
// Allow module_name_repetitions which pedantic flags on re-exported items.
#![allow(clippy::module_name_repetitions)]
#![allow(dead_code)]

mod enrollment;
mod mrenclave_registry;
mod pg_stores;
mod pki;
mod retention;
mod stale_revocation;
mod supersession;
#[cfg(test)]
mod testutil;
mod verifier_client;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::State;
use axum::http::HeaderMap;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use uuid::Uuid;

use occam_shared::audit_client::{AuditClient, AuditEntry};
use occam_shared::ca_rotation::{self, RotateRequest};
use occam_shared::root_rotation;
use occam_shared::kms_client::{KmsClient, OvhKmsClient};
use occam_shared::Measurement;
use occam_shared::types::{
    ActorType, AuditAction, EnrollNonceResponse, EnrollRequest, EnrollResponse, ErrorResponse,
    OccamErrorCode,
};

use crate::enrollment::{
    DefaultPolicyCreator, EnclaveStore, EnrollmentService, QuoteVerifier, RenewalIdentity,
    TenantStore,
};
use occam_shared::errors::EnrollmentError;
use crate::mrenclave_registry::MrenclaveRegistry;
use crate::pg_stores::{
    PgDefaultPolicyCreator, PgEnclaveStore, PgMrenclaveRegistry, PgTenantStore,
};
use crate::pki::{PgCaStore, PkiError, PkiManager};
use crate::verifier_client::VerifierClient;

// ===========================================================================
// Application state
// ===========================================================================

/// Shared application state passed to every Axum handler via `State`.
///
/// Wrapped in `Arc` so it can be cheaply cloned across tasks.
struct AppState<K, V, M, S, T, P>
where
    K: KmsClient,
    V: QuoteVerifier,
    M: MrenclaveRegistry,
    S: EnclaveStore,
    T: TenantStore,
    P: DefaultPolicyCreator,
{
    /// Core enrollment service.
    enrollment: EnrollmentService<K, V, M, S, T, P>,
    /// MRENCLAVE registry (exposed for admin endpoints).
    mrenclave_registry: Arc<M>,
    /// Audit client for recording security-relevant events.
    audit_client: AuditClient,
    /// The database pool, for `/readyz`: the same pool the stores hold -
    /// `PgPool` is an `Arc` - so the probe asks the connections enrolment
    /// would use.
    db: sqlx::PgPool,
}

// ===========================================================================
// TenantCtx extractor
// ===========================================================================

/// Tenant context extracted from the `X-Tenant-Id` request header.
///
/// This extractor authenticates nothing itself. The `/admin/mrenclave`
/// routes sit behind `require_internal_token` (401 without the Control-Plane
/// token) and are not mounted at all when no caller is accepted
/// (`OCCAM_INTERNAL_ACCEPT_API_GW`), so the header there comes from api-gw. Only on
/// `POST /enroll` is it relayed **as the client sent it**: an enrolling agent
/// has no identity yet, so the header is exactly as client-asserted as a body
/// field would be, and what admits the agent is the tenant's whitelist (and
/// its signature, under gate 2), not the header. This comment said the
/// header was "never accepted from external clients" until 2026-10-05.
///
/// SECURITY: The tenant identifier is the primary isolation boundary.
/// Every data access and KMS key reference is scoped to the tenant.
#[derive(Debug, Clone)]
struct TenantCtx {
    /// Authenticated tenant identifier.
    tenant_id: Uuid,
}

/// Rejection returned when `X-Tenant-Id` is missing or invalid.
#[derive(Debug)]
struct TenantCtxRejection {
    /// Human-readable reason.
    message: String,
}

impl IntoResponse for TenantCtxRejection {
    fn into_response(self) -> Response {
        let body = ErrorResponse {
            error_code: OccamErrorCode::TenantMismatch,
            message: self.message,
            request_id: Uuid::new_v4(),
        };
        (StatusCode::BAD_REQUEST, Json(body)).into_response()
    }
}

/// The shared application state, behind an `Arc`.
///
/// `AppState` is generic over its six collaborators so the tests can hand it
/// in-memory stores; written out at every handler it is three levels of
/// nesting for one idea.
type SharedState<K, V, M, S, T, P> = Arc<AppState<K, V, M, S, T, P>>;

/// Extracts the tenant context from request headers.
/// Returns `Ok(None)` if the header is absent (auto-provisioning path).
fn extract_tenant(headers: &HeaderMap) -> Result<Option<TenantCtx>, TenantCtxRejection> {
    let Some(header_value) = headers.get("X-Tenant-Id") else {
        return Ok(None);
    };
    let header_str = header_value.to_str().map_err(|_| TenantCtxRejection {
        message: "X-Tenant-Id header is not valid UTF-8".to_owned(),
    })?;
    let tenant_id = Uuid::parse_str(header_str).map_err(|_| TenantCtxRejection {
        message: "X-Tenant-Id header is not a valid UUID".to_owned(),
    })?;
    Ok(Some(TenantCtx { tenant_id }))
}

/// Extracts tenant context, requiring it to be present.
/// Used by admin endpoints where a tenant is always required.
fn require_tenant(headers: &HeaderMap) -> Result<TenantCtx, TenantCtxRejection> {
    extract_tenant(headers)?.ok_or_else(|| TenantCtxRejection {
        message: "Missing X-Tenant-Id header".to_owned(),
    })
}

// ===========================================================================
// Handlers
// ===========================================================================

/// Health-check endpoint.
///
/// Returns 200 OK with a simple status payload. Used by load balancers
/// and Kubernetes liveness probes.
#[allow(clippy::unused_async)]
async fn health() -> impl IntoResponse {
    Json(serde_json::json!({
        "status": "ok",
        "service": "enrollment-svc"
    }))
}

/// How long `/readyz` waits for `SELECT 1` before answering 503.
///
/// Under the kubelet's default one-second probe timeout, so a database that
/// hangs rather than refuses is reported by this handler, with a log line,
/// instead of by the kubelet giving up on a request that never answered. The
/// pool's own ten-second `acquire_timeout` would otherwise decide. The value
/// audit-svc uses, for the same reason.
const READYZ_DB_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(800);

/// Readiness probe: can this replica enrol an agent?
///
/// `/readyz` was routed to [`health`] until 2026-09-28, so it was a constant
/// 200: a replica whose database was unreachable was sent enrolments, and
/// every one of them failed - tenant lookup, whitelist, node revocations and
/// the certificate record all read or write PostgreSQL.
///
/// Checks the database only. OKMS and verifier-svc are not probed, for the
/// reason api-gw gives about OKMS: a blip in a shared dependency would take
/// every replica out of service at once, and the paths that need them
/// already fail closed.
async fn readyz<K, V, M, S, T, P>(State(state): State<SharedState<K, V, M, S, T, P>>) -> StatusCode
where
    K: KmsClient + 'static,
    V: QuoteVerifier + 'static,
    M: MrenclaveRegistry + 'static,
    S: EnclaveStore + 'static,
    T: TenantStore + 'static,
    P: DefaultPolicyCreator + 'static,
{
    database_ready(&state.db).await
}

/// `SELECT 1` on `db`, bounded by [`READYZ_DB_TIMEOUT`]: 200 or 503.
async fn database_ready(db: &sqlx::PgPool) -> StatusCode {
    let probe = sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(db);
    match tokio::time::timeout(READYZ_DB_TIMEOUT, probe).await {
        Ok(Ok(_)) => StatusCode::OK,
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "readiness: database unreachable");
            StatusCode::SERVICE_UNAVAILABLE
        }
        Err(_) => {
            tracing::warn!(
                timeout_ms = READYZ_DB_TIMEOUT.as_millis(),
                "readiness: database did not answer in time"
            );
            StatusCode::SERVICE_UNAVAILABLE
        }
    }
}

/// Enrollment handler.
///
/// Accepts a JSON `EnrollRequest` and delegates to `EnrollmentService::enroll`.
///
/// The `X-Tenant-Id` header is extracted by the `TenantCtx` extractor and
/// handed to the service, which since 2026-10-05 takes the tenant from the
/// request's enrolment credential when it has one, and holds the header and
/// the body's `tenant_id` to it (400 when either names another tenant).
// `Result<_, Response>` and not `Result<_, Box<Response>>`, which is what
// `clippy::result_large_err` asks for and what `api-gw` does at every
// equivalent site. It cannot be done here: these three are routed axum
// handlers, `Router::route` needs the return type to implement
// `IntoResponse`, and axum implements it for `Response` and not for
// `Box<Response>`. Boxing would need a newtype carrying the box and an
// `IntoResponse` of its own - more machinery than 128 bytes on a path that
// renders one response per request is worth.
//
// The three private helpers that could be boxed were:
// `api-gw/src/rest/mrenclaves.rs` (`GuestParamsResult`), `secrets.rs`
// (`protect_for_enclave`) and `audit.rs` (`fetch_audit_page`).
#[allow(
    clippy::result_large_err,
    reason = "axum requires E: IntoResponse and Box<Response> is not; see enroll_handler"
)]
async fn enroll_handler<K, V, M, S, T, P>(
    State(state): State<SharedState<K, V, M, S, T, P>>,
    headers: HeaderMap,
    Json(req): Json<EnrollRequest>,
) -> Result<Json<EnrollResponse>, Response>
where
    K: KmsClient + 'static,
    V: QuoteVerifier + 'static,
    M: MrenclaveRegistry + 'static,
    S: EnclaveStore + 'static,
    T: TenantStore + 'static,
    P: DefaultPolicyCreator + 'static,
{
    // Tenant from header takes priority; if absent, auto-provision.
    let explicit_tenant_id = extract_tenant(&headers)
        .map_err(IntoResponse::into_response)?
        .map(|t| t.tenant_id);

    let response = state
        .enrollment
        .enroll(explicit_tenant_id, &req)
        .await
        .map_err(|e| EnrollmentErrorResponse(e).into_response())?;

    tracing::info!(
        enclave_id = %response.enclave_id,
        tenant_id = %response.tenant_id,
        "Enrollment completed successfully"
    );

    Ok(Json(response))
}

/// The identity api-gw authenticated for a renewal over mTLS, read from the
/// two headers it relays it in (`occam_shared::enrolment_credential`'s
/// constants, the one spelling both ends use). Believed only behind the
/// internal token, which the route sits behind.
fn renewal_identity(headers: &HeaderMap) -> Result<RenewalIdentity, TenantCtxRejection> {
    let read = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| Uuid::parse_str(s).ok())
    };
    match (
        read(occam_shared::enrolment_credential::RENEWAL_ENCLAVE_HEADER),
        read(occam_shared::enrolment_credential::RENEWAL_TENANT_HEADER),
    ) {
        (Some(enclave_id), Some(tenant_id)) => Ok(RenewalIdentity {
            enclave_id,
            tenant_id,
        }),
        _ => Err(TenantCtxRejection {
            message: "a renewal carries the enclave and the tenant api-gw authenticated".to_owned(),
        }),
    }
}

/// `POST /enroll/renew` - renew the certificate of an enclave api-gw
/// authenticated over mTLS (2026-10-05). Behind the internal token, so the
/// identity headers come from api-gw; no enrolment credential is asked. See
/// `EnrollmentService::renew`.
#[allow(
    clippy::result_large_err,
    reason = "axum requires E: IntoResponse and Box<Response> is not; see enroll_handler"
)]
async fn renew_handler<K, V, M, S, T, P>(
    State(state): State<SharedState<K, V, M, S, T, P>>,
    headers: HeaderMap,
    Json(req): Json<EnrollRequest>,
) -> Result<Json<EnrollResponse>, Response>
where
    K: KmsClient + 'static,
    V: QuoteVerifier + 'static,
    M: MrenclaveRegistry + 'static,
    S: EnclaveStore + 'static,
    T: TenantStore + 'static,
    P: DefaultPolicyCreator + 'static,
{
    let identity = renewal_identity(&headers).map_err(IntoResponse::into_response)?;
    let response = state
        .enrollment
        .renew(identity, &req)
        .await
        .map_err(|e| EnrollmentErrorResponse(e).into_response())?;
    tracing::info!(
        enclave_id = %response.enclave_id,
        tenant_id = %response.tenant_id,
        "Renewal over mTLS completed"
    );
    Ok(Json(response))
}

// ===========================================================================
// Tenant CA rotation (2026-10-06)
// ===========================================================================

/// The tenant and the caller api-gw relays a rotation for, read from the
/// headers it writes (`occam_shared::ca_rotation`'s constants, the one
/// spelling both ends use). Believed only behind the internal token, which
/// the route sits behind.
fn rotation_caller(headers: &HeaderMap) -> Result<(Uuid, ActorType, String), TenantCtxRejection> {
    let read = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    let tenant_id = read(ca_rotation::TENANT_HEADER).and_then(|s| Uuid::parse_str(s).ok());
    let actor = read(ca_rotation::ACTOR_TYPE_HEADER).and_then(ca_rotation::actor_type_from_header);
    let actor_id = read(ca_rotation::ACTOR_ID_HEADER).filter(|s| !s.is_empty());
    match (tenant_id, actor, actor_id) {
        (Some(tenant_id), Some(actor), Some(actor_id)) => Ok((tenant_id, actor, actor_id.to_owned())),
        _ => Err(TenantCtxRejection {
            message: "a rotation carries the tenant and the caller api-gw authenticated".to_owned(),
        }),
    }
}

/// `POST /admin/pki/rotate` - rotate a tenant's CA (2026-10-06).
///
/// Behind the internal token: api-gw's `POST /api/v1/pki/rotate` is its only
/// caller, and the tenant and the caller are the ones it authenticated and
/// allowed. The plan is read first, because the `pki.rotation` entry names
/// both keys; the entry is stored before anything is created, and without it
/// nothing is (503 `OCCAM_ERR_016`). See `PkiManager::rotate` for what a
/// rotation does and `occam_shared::ca_rotation` for the two modes.
///
/// A tenant's own user or client is refused (409) while its tenant still has
/// `ca_rotation::RETIRED_KEYS_A_TENANT_MAY_LEAVE` retired CA keys in OKMS
/// (2026-10-07), before the entry: every rotation creates a key, and only an
/// administrator deletes one.
///
/// The request names the epoch it rotates from (`from_epoch`, 2026-10-07).
/// A plan whose live CA is at another epoch is refused (409, naming the
/// epoch in force) before the entry, as the retired keys are: a refusal,
/// not an action. A rotation from that epoch that commits between the plan
/// and the transaction is refused the same way under the transaction's
/// lock, after the entry, which then describes a request that rotated
/// nothing - as for the concurrent rotation it is. So the same request
/// sent twice, after a 502 hid the first one's commit, rotates once.
async fn rotate_ca_handler<K, V, M, S, T, P>(
    State(state): State<SharedState<K, V, M, S, T, P>>,
    headers: HeaderMap,
    Json(req): Json<RotateRequest>,
) -> Response
where
    K: KmsClient + 'static,
    V: QuoteVerifier + 'static,
    M: MrenclaveRegistry + 'static,
    S: EnclaveStore + 'static,
    T: TenantStore + 'static,
    P: DefaultPolicyCreator + 'static,
{
    let (tenant_id, actor, actor_id) = match rotation_caller(&headers) {
        Ok(caller) => caller,
        Err(refused) => return refused.into_response(),
    };
    let pki = state.enrollment.pki();
    let plan = match pki.plan_rotation(tenant_id).await {
        Ok(plan) => plan,
        Err(e) => return rotation_refused(&e),
    };
    if plan.previous.epoch != req.from_epoch {
        return rotation_refused(&PkiError::EpochMismatch {
            asked: req.from_epoch,
            current: plan.previous.epoch,
        });
    }
    if !ca_rotation::may_rotate(&actor, plan.retired_keys_in_okms.len()) {
        return retired_keys_pending(&plan.retired_keys_in_okms);
    }
    if state
        .audit_client
        .require(AuditEntry {
            tenant_id,
            actor,
            actor_id: actor_id.clone(),
            action: AuditAction::PkiRotation,
            enclave_id: None,
            details_plaintext: plan.audit_details(req.mode).into_bytes(),
        })
        .await
        .is_err()
    {
        return EnrollmentErrorResponse(enrollment::audit_unavailable()).into_response();
    }
    match pki
        .rotate(&plan, req.mode, req.from_epoch, &ca_rotation::revoked_by(&actor_id))
        .await
    {
        Ok(done) => (StatusCode::OK, Json(done)).into_response(),
        Err(e) => rotation_refused(&e),
    }
}

/// The answer to a rotation that did not happen, by its cause: nothing was
/// changed in any of them, and the message says what to do next.
fn rotation_refused(e: &PkiError) -> Response {
    let (status, error_code, message) = match e {
        PkiError::NoTenantCa => (
            StatusCode::NOT_FOUND,
            OccamErrorCode::ResourceNotFound,
            "This tenant has no CA yet: its first CA is created at its first enrolment, so there is nothing to rotate".to_owned(),
        ),
        // The request named another epoch than the live CA's (2026-10-07):
        // the text is `ca_rotation::epoch_refusal`'s, which names the epoch
        // in force and what a retry after a lost answer means.
        PkiError::EpochMismatch { asked, current } => (
            StatusCode::CONFLICT,
            OccamErrorCode::ValidationFailed,
            ca_rotation::epoch_refusal(*asked, *current),
        ),
        PkiError::RotatedConcurrently => (
            StatusCode::CONFLICT,
            OccamErrorCode::ValidationFailed,
            "Another rotation of this tenant's CA committed first, and nothing was written: read GET /api/v1/pki/ca before asking again".to_owned(),
        ),
        // S-ROOTROT: a root rotation's own refusals, answered by
        // `root_refused`; reached here only if a tenant rotation met one.
        PkiError::RootEpochMismatch { .. }
        | PkiError::NoRoot
        | PkiError::RootNotRetirable { .. }
        | PkiError::RootStillInUse { .. } => (
            StatusCode::CONFLICT,
            OccamErrorCode::ValidationFailed,
            format!("{e}"),
        ),
        PkiError::Kms(_) | PkiError::Store(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            OccamErrorCode::KmsUnavailable,
            "OKMS or the certificate store did not answer, and nothing was rotated".to_owned(),
        ),
        PkiError::Csr(_) | PkiError::Build(_) | PkiError::SerialUnreadable => (
            StatusCode::INTERNAL_SERVER_ERROR,
            OccamErrorCode::KmsUnavailable,
            "Internal error: nothing was rotated".to_owned(),
        ),
    };
    let request_id = Uuid::new_v4();
    tracing::error!(request_id = %request_id, error = %e, "Tenant CA rotation refused");
    let body = ErrorResponse {
        error_code,
        message,
        request_id,
    };
    (status, Json(body)).into_response()
}

// ===========================================================================
// Regional root rotation and retirement (S-ROOTROT, 2026-11-12)
// ===========================================================================

/// The administrator api-gw relays a root rotation or retirement for: the
/// caller headers `ca_rotation` defines, the type `admin` and nothing else.
/// Believed only behind the internal token.
fn root_caller(headers: &HeaderMap) -> Result<String, TenantCtxRejection> {
    let read = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    let actor = read(ca_rotation::ACTOR_TYPE_HEADER).and_then(ca_rotation::actor_type_from_header);
    let actor_id = read(ca_rotation::ACTOR_ID_HEADER).filter(|s| !s.is_empty());
    match (actor, actor_id) {
        (Some(ActorType::Admin), Some(actor_id)) => Ok(actor_id.to_owned()),
        _ => Err(TenantCtxRejection {
            message: "a root rotation carries the administrator api-gw authenticated".to_owned(),
        }),
    }
}

/// `POST /admin/pki/root/rotate` - rotate the regional root (S-ROOTROT).
///
/// Behind the internal token: api-gw's administrator-only
/// `POST /api/v1/pki/root/rotate` is its only caller. The plan is read first,
/// because the `pki.root_rotation` entry names both keys; a plan whose live
/// root is at another epoch than the request's is refused (409) before the
/// entry; the entry is stored before anything is created, and without it
/// nothing is (503 `OCCAM_ERR_016`). See `PkiManager::rotate_root` and
/// `occam_shared::root_rotation`. The entry is filed under the system
/// tenant: the root is the region's, no tenant's.
async fn rotate_root_handler<K, V, M, S, T, P>(
    State(state): State<SharedState<K, V, M, S, T, P>>,
    headers: HeaderMap,
    Json(req): Json<root_rotation::RotateRequest>,
) -> Response
where
    K: KmsClient + 'static,
    V: QuoteVerifier + 'static,
    M: MrenclaveRegistry + 'static,
    S: EnclaveStore + 'static,
    T: TenantStore + 'static,
    P: DefaultPolicyCreator + 'static,
{
    let actor_id = match root_caller(&headers) {
        Ok(caller) => caller,
        Err(refused) => return refused.into_response(),
    };
    let pki = state.enrollment.pki();
    let plan = match pki.plan_root_rotation().await {
        Ok(plan) => plan,
        Err(e) => return root_refused(&e),
    };
    if req.from_epoch != plan.previous.epoch {
        return root_refused(&PkiError::RootEpochMismatch {
            asked: req.from_epoch,
            current: plan.previous.epoch,
        });
    }
    if state
        .audit_client
        .require(AuditEntry {
            tenant_id: occam_shared::types::SYSTEM_TENANT_ID,
            actor: ActorType::Admin,
            actor_id: actor_id.clone(),
            action: AuditAction::PkiRootRotation,
            enclave_id: None,
            details_plaintext: plan.audit_details(req.mode).into_bytes(),
        })
        .await
        .is_err()
    {
        return root_audit_unavailable();
    }
    match pki
        .rotate_root(&plan, req.mode, req.from_epoch, &root_rotation::revoked_by(&actor_id))
        .await
    {
        Ok(done) => (StatusCode::OK, Json(done)).into_response(),
        Err(e) => root_refused(&e),
    }
}

/// `POST /admin/pki/root/retire` - end the trust of a retired root
/// (S-ROOTROT). The `pki.root_retired` entry is stored first; the refusals
/// (the live root, a root no longer trusted, certificates still chaining to
/// it) are decided under the transaction's lock and write nothing beyond it.
async fn retire_root_handler<K, V, M, S, T, P>(
    State(state): State<SharedState<K, V, M, S, T, P>>,
    headers: HeaderMap,
    Json(req): Json<root_rotation::RetireRequest>,
) -> Response
where
    K: KmsClient + 'static,
    V: QuoteVerifier + 'static,
    M: MrenclaveRegistry + 'static,
    S: EnclaveStore + 'static,
    T: TenantStore + 'static,
    P: DefaultPolicyCreator + 'static,
{
    let actor_id = match root_caller(&headers) {
        Ok(caller) => caller,
        Err(refused) => return refused.into_response(),
    };
    let pki = state.enrollment.pki();
    let key = match pki.root_key_at(req.epoch).await {
        Ok(key) => key,
        Err(e) => return root_refused(&e),
    };
    if state
        .audit_client
        .require(AuditEntry {
            tenant_id: occam_shared::types::SYSTEM_TENANT_ID,
            actor: ActorType::Admin,
            actor_id,
            action: AuditAction::PkiRootRetired,
            enclave_id: None,
            details_plaintext: root_rotation::retire_audit_details(&key, req.epoch).into_bytes(),
        })
        .await
        .is_err()
    {
        return root_audit_unavailable();
    }
    match pki.retire_root(req.epoch).await {
        Ok(done) => (StatusCode::OK, Json(done)).into_response(),
        Err(e) => root_refused(&e),
    }
}

/// 503 `OCCAM_ERR_016`: the root's audit entry could not be stored, and
/// nothing was changed - the answer every audited refusal of this service
/// gives (`enrollment::audit_unavailable`).
fn root_audit_unavailable() -> Response {
    EnrollmentErrorResponse(enrollment::audit_unavailable()).into_response()
}

/// The answer to a root rotation or retirement that did not happen, by its
/// cause: nothing was changed in any of them.
fn root_refused(e: &PkiError) -> Response {
    let (status, error_code, message) = match e {
        PkiError::NoRoot => (
            StatusCode::NOT_FOUND,
            OccamErrorCode::ResourceNotFound,
            "This region has no root yet: it is created at the first enrolment, so there is nothing to rotate".to_owned(),
        ),
        PkiError::RootEpochMismatch { asked, current } => (
            StatusCode::CONFLICT,
            OccamErrorCode::ValidationFailed,
            root_rotation::epoch_refusal(*asked, *current),
        ),
        PkiError::RotatedConcurrently => (
            StatusCode::CONFLICT,
            OccamErrorCode::ValidationFailed,
            "Another rotation of the root, or of a tenant CA, or a new tenant CA, committed first, and nothing was written: read GET /api/v1/pki/root before asking again".to_owned(),
        ),
        PkiError::RootNotRetirable { epoch, live } => (
            StatusCode::CONFLICT,
            OccamErrorCode::ValidationFailed,
            root_rotation::not_retirable(*epoch, *live),
        ),
        PkiError::RootStillInUse { epoch, certificates } => (
            StatusCode::CONFLICT,
            OccamErrorCode::ValidationFailed,
            root_rotation::still_in_use(*epoch, *certificates),
        ),
        PkiError::Kms(_) | PkiError::Store(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            OccamErrorCode::KmsUnavailable,
            "OKMS or the certificate store did not answer, and nothing was changed".to_owned(),
        ),
        PkiError::NoTenantCa
        | PkiError::EpochMismatch { .. }
        | PkiError::Csr(_)
        | PkiError::Build(_)
        | PkiError::SerialUnreadable => (
            StatusCode::INTERNAL_SERVER_ERROR,
            OccamErrorCode::KmsUnavailable,
            "Internal error: nothing was changed".to_owned(),
        ),
    };
    let request_id = Uuid::new_v4();
    tracing::error!(request_id = %request_id, error = %e, "Regional root rotation or retirement refused");
    (
        status,
        Json(ErrorResponse {
            error_code,
            message,
            request_id,
        }),
    )
        .into_response()
}

/// The answer to a tenant's own rotation while `keys`, retired CA keys of
/// its tenant, are still in OKMS (2026-10-07): 409, naming them and who can
/// lift it. A refusal, not an action: nothing is audited or changed.
fn retired_keys_pending(keys: &[String]) -> Response {
    let request_id = Uuid::new_v4();
    tracing::warn!(
        request_id = %request_id,
        retired_keys = ?keys,
        "Tenant CA rotation refused: the tenant's retired CA keys are still in OKMS"
    );
    let body = ErrorResponse {
        error_code: OccamErrorCode::ValidationFailed,
        message: format!(
            "This tenant's CA already left {} retired keys in OKMS ({}), the most a tenant may: an administrator deletes them (DELETE /api/v1/kms/keys/{{name}}) or rotates the CA itself. Nothing was rotated",
            keys.len(),
            keys.join(", ")
        ),
        request_id,
    };
    (StatusCode::CONFLICT, Json(body)).into_response()
}

/// `POST /enroll/nonce` - a fresh enrolment nonce (2026-09-29).
///
/// Public, like `/enroll`: an enrolling agent has no identity yet. Writes
/// nothing and is not audited - see
/// [`EnrollmentService::issue_enrolment_nonce`]. api-gw relays it as
/// `POST /v1/enroll/nonce`.
async fn enroll_nonce_handler<K, V, M, S, T, P>(
    State(state): State<SharedState<K, V, M, S, T, P>>,
) -> Json<EnrollNonceResponse>
where
    K: KmsClient + 'static,
    V: QuoteVerifier + 'static,
    M: MrenclaveRegistry + 'static,
    S: EnclaveStore + 'static,
    T: TenantStore + 'static,
    P: DefaultPolicyCreator + 'static,
{
    Json(state.enrollment.issue_enrolment_nonce())
}

// ===========================================================================
// MRENCLAVE admin endpoints
// ===========================================================================

/// Request body for adding an MRENCLAVE entry.
#[derive(Debug, serde::Deserialize)]
struct AddMrenclaveRequest {
    /// Hex-encoded measurement, whole: 96 hex characters for a 48-byte
    /// SEV-SNP or TDX measurement, 64 for a 32-byte value. Exactly 64
    /// until 2026-09-28.
    mrenclave_hex: String,
}

/// Response for MRENCLAVE admin operations.
#[derive(Debug, serde::Serialize)]
struct MrenclaveAdminResponse {
    /// Operation result.
    ok: bool,
    /// Number of entries after the operation.
    count: usize,
}

/// The `actor_id` of an entry written by `/admin/mrenclave`.
///
/// The route authenticates the Control-Plane token and nothing else, so the
/// caller is whoever holds api-gw's internal token; this names that, rather
/// than the `"admin"` written until 2026-10-05, which named no one (audit of
/// 2026-10-03, medium). No component of this repository calls the route.
const INTERNAL_ADMIN_ACTOR: &str = "internal-token:enrollment-svc/admin/mrenclave";

/// Adds an MRENCLAVE to the tenant's whitelist.
#[allow(
    clippy::result_large_err,
    reason = "axum requires E: IntoResponse and Box<Response> is not; see enroll_handler"
)]
async fn add_mrenclave<K, V, M, S, T, P>(
    State(state): State<SharedState<K, V, M, S, T, P>>,
    headers: HeaderMap,
    Json(req): Json<AddMrenclaveRequest>,
) -> Result<Json<MrenclaveAdminResponse>, Response>
where
    K: KmsClient + 'static,
    V: QuoteVerifier + 'static,
    M: MrenclaveRegistry + 'static,
    S: EnclaveStore + 'static,
    T: TenantStore + 'static,
    P: DefaultPolicyCreator + 'static,
{
    let tenant = require_tenant(&headers).map_err(IntoResponse::into_response)?;

    let mrenclave = parse_mrenclave_hex(&req.mrenclave_hex).map_err(IntoResponse::into_response)?;

    // The audit entry BEFORE the insert (mandatory since 2026-09-28): a
    // measurement the whitelist admits without an entry on file is exactly
    // what the rule exists to prevent. Until that day it was written after
    // the insert and its outcome ignored. Unstored: logged by `require`,
    // nothing inserted, 503 `AuditUnavailable`.
    state
        .audit_client
        .require(AuditEntry {
            tenant_id: tenant.tenant_id,
            actor: ActorType::Admin,
            actor_id: INTERNAL_ADMIN_ACTOR.to_owned(),
            action: AuditAction::MrenclaveAdded,
            enclave_id: None,
            details_plaintext: req.mrenclave_hex.as_bytes().to_vec(),
        })
        .await
        .map_err(|_| EnrollmentErrorResponse(enrollment::audit_unavailable()).into_response())?;

    state
        .mrenclave_registry
        .add(tenant.tenant_id, mrenclave)
        .await
        .map_err(|e| {
            EnrollmentErrorResponse(occam_shared::errors::EnrollmentError::DatabaseError(
                Box::new(e),
            ))
            .into_response()
        })?;

    let entries = state
        .mrenclave_registry
        .list(tenant.tenant_id)
        .await
        .map_err(|e| {
            EnrollmentErrorResponse(occam_shared::errors::EnrollmentError::DatabaseError(
                Box::new(e),
            ))
            .into_response()
        })?;

    Ok(Json(MrenclaveAdminResponse {
        ok: true,
        count: entries.len(),
    }))
}

/// Lists all MRENCLAVE entries for a tenant.
#[allow(
    clippy::result_large_err,
    reason = "axum requires E: IntoResponse and Box<Response> is not; see enroll_handler"
)]
async fn list_mrenclaves<K, V, M, S, T, P>(
    State(state): State<SharedState<K, V, M, S, T, P>>,
    headers: HeaderMap,
) -> Result<Json<Vec<String>>, Response>
where
    K: KmsClient + 'static,
    V: QuoteVerifier + 'static,
    M: MrenclaveRegistry + 'static,
    S: EnclaveStore + 'static,
    T: TenantStore + 'static,
    P: DefaultPolicyCreator + 'static,
{
    let tenant = require_tenant(&headers).map_err(IntoResponse::into_response)?;

    let entries = state
        .mrenclave_registry
        .list(tenant.tenant_id)
        .await
        .map_err(|e| {
            EnrollmentErrorResponse(occam_shared::errors::EnrollmentError::DatabaseError(
                Box::new(e),
            ))
            .into_response()
        })?;

    let hex_entries: Vec<String> = entries.iter().map(Measurement::to_hex).collect();
    Ok(Json(hex_entries))
}

// ===========================================================================
// Error mapping
// ===========================================================================

/// Wrapper that converts `EnrollmentError` into an Axum response.
struct EnrollmentErrorResponse(occam_shared::errors::EnrollmentError);

impl IntoResponse for EnrollmentErrorResponse {
    fn into_response(self) -> Response {
        // Not `error_code()` alone: an audit entry that could not be stored
        // travels as `EnrollmentError::Internal`, and `response_code` is what
        // reads it back as `AuditUnavailable`.
        let error_code = enrollment::response_code(&self.0);
        let status = match error_code {
            // `ValidationFailed` fell to the 500 arm until 2026-09-29: the
            // enrolment-nonce refusals, its first users here, were answered
            // "Internal error" live while every unit test - which checked the
            // variant and the code, never the response - stayed green.
            // `TcbNonCompliant` since ISS-3 (2026-10-15): a refusal, as the
            // 001 it was before, so that the agent still reads it as one.
            OccamErrorCode::MalformedQuote
            | OccamErrorCode::ValidationFailed
            | OccamErrorCode::TcbNonCompliant => StatusCode::BAD_REQUEST,
            OccamErrorCode::AlreadyEnrolled | OccamErrorCode::DuplicateKmsKey => {
                StatusCode::CONFLICT
            }
            OccamErrorCode::MrenclaveNotWhitelisted
            | OccamErrorCode::TenantMismatch
            | OccamErrorCode::CertExpiredOrRevoked
            | OccamErrorCode::EnclaveRevoked
            | OccamErrorCode::PolicyRetired
            | OccamErrorCode::EnrolmentCredentialRefused => StatusCode::FORBIDDEN,
            OccamErrorCode::KmsUnavailable | OccamErrorCode::AuditUnavailable => {
                StatusCode::SERVICE_UNAVAILABLE
            }
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };

        // SECURITY: Never leak internal details. Log them server-side only.
        let request_id = Uuid::new_v4();
        tracing::error!(
            request_id = %request_id,
            error_code = %error_code,
            error = %self.0,
            "Enrollment request failed"
        );

        // The nonce refusals say which: the reason names no secret, and
        // "Internal error" or "Enclave revoked" would send an operator after
        // the wrong cause. A spent nonce keeps the code `/v1/attest` answers
        // (`OCCAM_ERR_002`) with its own words, not that code's generic ones.
        let message = match &self.0 {
            EnrollmentError::NonceRefused { reason } => reason.clone(),
            EnrollmentError::NonceReplayed => NONCE_REPLAYED_MESSAGE.to_owned(),
            // A request the client can fix, and the fix is in the reason
            // (2026-10-05); it names nothing internal.
            EnrollmentError::SelfAttestationFailed { reason }
                if reason == enrollment::EMPTY_ENCRYPTION_KEY_MESSAGE =>
            {
                reason.clone()
            }
            // The X-Wing key's three refusals (2026-10-24, lot PQ-2): each
            // names the field and what to send, nothing internal.
            EnrollmentError::SelfAttestationFailed { reason }
                if [
                    enrollment::EMPTY_XWING_KEY_MESSAGE,
                    enrollment::XWING_KEY_ALONE_MESSAGE,
                    enrollment::XWING_KEY_INVALID_MESSAGE,
                    enrollment::EMPTY_MLKEM1024P384_KEY_MESSAGE,
                    enrollment::MLKEM1024P384_KEY_ALONE_MESSAGE,
                    enrollment::MLKEM1024P384_KEY_INVALID_MESSAGE,
                ]
                .contains(&reason.as_str()) =>
            {
                reason.clone()
            }
            // A CSR that is not PKCS#10 or whose self-signature does not
            // verify (F-ENRCSR, 2026-10-23): the reason names the CSR and
            // what to send, nothing internal.
            EnrollmentError::SelfAttestationFailed { reason }
                if reason.starts_with(enrollment::CSR_REFUSED_PREFIX) =>
            {
                reason.clone()
            }
            // A TEE type this service refuses (B300-03b, 2026-10-13;
            // AMD_MI300X alone since B300-13): the sentence names the type
            // and the type to enrol as instead, and nothing internal.
            EnrollmentError::SelfAttestationFailed { reason }
                if occam_shared::tee_type_refusal::is_refusal(reason) =>
            {
                reason.clone()
            }
            // A TCB refusal that says why (2026-12-08): the status, its
            // cause, Intel's level or the SEV-SNP floor, and that no policy
            // admits it. The manufacturer's verdict on the caller's own
            // platform; nothing of this service but the floor.
            EnrollmentError::SelfAttestationFailed { reason }
                if crate::verifier_client::tcb_sentence_of(reason).is_some() =>
            {
                crate::verifier_client::tcb_sentence_of(reason)
                    .unwrap_or_default()
                    .to_owned()
            }
            // A configuration the operator fixes (2026-10-05); the sentence
            // names neither tenant.
            // And a recovery sent beside a credential or a token
            // (R-AGENTRECOVER, 2026-12-21), the request the client fixes.
            EnrollmentError::CredentialTenantMismatch | EnrollmentError::RecoveryNotAlone => self.0.to_string(),
            // A refused recovery by attestation (R-AGENTRECOVER,
            // 2026-12-21): one sentence whatever the cause, which is in the
            // log line above and the audit entry.
            EnrollmentError::RecoveryRefused { .. } => RECOVERY_REFUSED_MESSAGE.to_owned(),
            _ => sanitized_message(error_code),
        };
        let body = ErrorResponse {
            error_code,
            message,
            request_id,
        };

        (status, Json(body)).into_response()
    }
}

/// What every credential refusal is answered (403 `OCCAM_ERR_018`),
/// 2026-10-05. The agent exits on it with a status its unit does not restart.
const ENROLMENT_CREDENTIAL_REFUSED_MESSAGE: &str = concat!(
    "Enrolment not authorised: present a valid enrolment credential this tenant ",
    "issued (OCCAM_ENROLMENT_CREDENTIAL_FILE)"
);

/// What a refusal of the platform's TCB by verifier-svc is answered (400
/// `OCCAM_ERR_008`), since ISS-3 (GitHub issue #3, 2026-10-15). One sentence
/// for both CPU platforms: verifier-svc's body, which says which, stays in
/// the log line of `into_response`. Not worded as if the quote had verified:
/// on SEV-SNP the operator's floor is checked before the signature. The
/// customer documentation quotes it word for word, and a test holds it to
/// them.
const TCB_REFUSED_MESSAGE: &str = concat!(
    "The platform's TCB was refused: on Intel TDX, Intel's TCB status for this ",
    "platform or its TDX module is neither UpToDate nor SwHardeningNeeded, or none ",
    "could be obtained; on AMD SEV-SNP, the platform's TCB is below the operator's ",
    "floor for its processor generation (OCCAM_SNP_MIN_TCB), its generation is not ",
    "admitted, or AMD revoked its VCEK. Update the platform's BIOS and firmware ",
    "(on SEV-SNP, then commit its TCB and relaunch the guest), or ask the operator"
);

/// What every refused recovery by attestation is answered (403
/// `OCCAM_ERR_002`, R-AGENTRECOVER, 2026-12-21). It starts `recovery refused:`
/// and names no cause; the agent falls back to its enrolment credential.
const RECOVERY_REFUSED_MESSAGE: &str = concat!(
    "recovery refused: the certificate presented cannot recover this node ",
    "(replaced by one the node has used, revoked, expired too long ago, or not this ",
    "enclave's); enrol with the enrolment credential"
);

/// What a spent enrolment nonce is answered (403 `OCCAM_ERR_002`), 2026-09-29.
const NONCE_REPLAYED_MESSAGE: &str =
    "Enrolment nonce already spent: ask POST /v1/enroll/nonce for a new one";

/// Returns a safe, generic message for each error code.
///
/// SECURITY: Never include stack traces, MRENCLAVE values, key refs, or
/// other internal details in client-facing messages.
fn sanitized_message(code: OccamErrorCode) -> String {
    match code {
        OccamErrorCode::MalformedQuote => "Quote verification failed".to_owned(),
        // ISS-3 (2026-10-15): the platform's firmware, not its quote.
        OccamErrorCode::TcbNonCompliant => TCB_REFUSED_MESSAGE.to_owned(),
        OccamErrorCode::ValidationFailed => "Request validation failed".to_owned(),
        OccamErrorCode::AlreadyEnrolled => "Node already enrolled".to_owned(),
        OccamErrorCode::DuplicateKmsKey => {
            "Enrollment rejected: key pair already exists for this tenant".to_owned()
        }
        OccamErrorCode::MrenclaveNotWhitelisted => "Enclave measurement not approved".to_owned(),
        OccamErrorCode::TenantMismatch => "Tenant authorization failed".to_owned(),
        OccamErrorCode::CertExpiredOrRevoked | OccamErrorCode::EnclaveRevoked => {
            "Enclave revoked".to_owned()
        }
        OccamErrorCode::KmsUnavailable => "Service temporarily unavailable".to_owned(),
        OccamErrorCode::AuditUnavailable => {
            occam_shared::audit_client::AUDIT_UNAVAILABLE_MESSAGE.to_owned()
        }
        // The policy's name stays in the log line above (2026-10-05).
        OccamErrorCode::PolicyRetired => {
            "The policy that governs this enclave is retired: no certificate is issued under it"
                .to_owned()
        }
        // One sentence whatever the cause (2026-10-05): the cause is in the
        // log line above and in the audit entry, never in the answer.
        OccamErrorCode::EnrolmentCredentialRefused => ENROLMENT_CREDENTIAL_REFUSED_MESSAGE.to_owned(),
        _ => "Internal error".to_owned(),
    }
}

// ===========================================================================
// Hex utilities
// ===========================================================================

/// Parses a measurement in hex: 64 characters (32 bytes) or 96 (48 bytes),
/// through [`Measurement::from_hex`], the one parser every service uses.
/// Any other length is refused, never cut or padded.
fn parse_mrenclave_hex(hex: &str) -> Result<Measurement, EnrollmentErrorResponse> {
    Measurement::from_hex(hex).map_err(|e| {
        EnrollmentErrorResponse(occam_shared::errors::EnrollmentError::SelfAttestationFailed {
            reason: format!("MRENCLAVE must be 64 or 96 hex characters: {e}"),
        })
    })
}

// ===========================================================================
// Router construction
// ===========================================================================

/// Builds the Axum router with all enrollment-svc routes.
fn build_router<K, V, M, S, T, P>(state: Arc<AppState<K, V, M, S, T, P>>) -> Router
where
    K: KmsClient + 'static,
    V: QuoteVerifier + 'static,
    M: MrenclaveRegistry + 'static,
    S: EnclaveStore + 'static,
    T: TenantStore + 'static,
    P: DefaultPolicyCreator + 'static,
{
    let router = Router::new()
        .route("/healthz", get(health))
        .route("/metrics", get(occam_shared::metrics::metrics_handler))
        .route("/readyz", get(readyz::<K, V, M, S, T, P>))
        .route("/enroll", post(enroll_handler::<K, V, M, S, T, P>))
        .route("/enroll/nonce", post(enroll_nonce_handler::<K, V, M, S, T, P>));

    // SECURITY: behind the Control-Plane token. It was served with no
    // authentication until 2026-09-27: any peer that could reach the pod
    // could approve a measurement for any tenant, with a valid gate-1 MAC,
    // and read any tenant's whitelist. Nothing in the product calls it -
    // api-gw has its own authenticated whitelist routes - so without a token
    // it is not mounted at all.
    //
    // `/enroll/renew` (2026-10-05) is behind the same token, for a stronger
    // reason: it believes the enclave and tenant headers api-gw writes after
    // authenticating the agent's certificate, and a header anyone else could
    // write would authenticate nothing. The tenant CA rotation (2026-10-06)
    // believes api-gw's tenant and caller headers the same way.
    //
    // Since S-DBROLES (2026-11-13) the token is api-gw's own, admitted by its
    // SHA-256 (`OCCAM_INTERNAL_ACCEPT_API_GW`), api-gw being this service's
    // one caller; no accepted caller, no route, as before.
    let router = if let Ok(accept) =
        occam_shared::internal_auth::AcceptList::from_env(occam_shared::service_identity::Service::EnrollmentSvc)
    {
        router.merge(
            Router::new()
                .route(
                    "/admin/mrenclave",
                    post(add_mrenclave::<K, V, M, S, T, P>)
                        .get(list_mrenclaves::<K, V, M, S, T, P>),
                )
                .route(
                    ca_rotation::ROTATE_PATH,
                    post(rotate_ca_handler::<K, V, M, S, T, P>),
                )
                // S-ROOTROT (2026-11-12): the regional root, an
                // administrator's alone, relayed by api-gw the same way.
                .route(
                    root_rotation::ROTATE_PATH,
                    post(rotate_root_handler::<K, V, M, S, T, P>),
                )
                .route(
                    root_rotation::RETIRE_PATH,
                    post(retire_root_handler::<K, V, M, S, T, P>),
                )
                .route("/enroll/renew", post(renew_handler::<K, V, M, S, T, P>))
                .layer(axum::middleware::from_fn_with_state(
                    accept,
                    occam_shared::internal_auth::require_internal_token,
                )),
        )
    } else {
        router
    };
    router.with_state(state)
}

// ===========================================================================
// Entry point
// ===========================================================================

/// The agent certificate lifetime, and the floor it may not go under.
///
/// Four hours, not twenty-four.
///
/// The TTL is the bound on how long a *superseded* certificate stays usable.
/// It used to be the only bound, because issued agent certificates were
/// recorded nowhere and `revocation_list` is keyed on `enclave_id`, which a
/// replaced certificate and its replacement both carry. Since 2026-09-19 every
/// leaf is recorded in `agent_certificates` and can be revoked individually,
/// and since 2026-09-24 the certificates a re-issue supersedes are revoked
/// (`EnclaveStore::revoke_superseded_certificates`) - at renewal until
/// 2026-10-05 (observed on the reference host on 2026-10-01: each renewal in place
/// wrote one new row and revoked the previous certificate `superseded`), and
/// since then once the agent has presented the replacement (`supersession`).
/// The TTL is therefore
/// no longer the only measured bound; it is left at four hours for the reason
/// `occam_shared::cert_lifetime` gives (this comment said "never run against a
/// live agent" until 2026-10-05). It is also, since 2026-09-24, the
/// `notAfter` of a certificate whose enclave has no policy; a policy's
/// `cert_ttl_secs` replaces it - an unsigned tenant's from the first renewal
/// (the policy is attached after enrolment), a signed tenant's from the first
/// certificate (selected by the measurement, since 2026-10-05).
/// `occam_shared::cert_lifetime` says why four hours is the floor reachable
/// without changing the renewal machinery.
///
/// Lifted out of `main` on 2026-09-19, which was two lines over the hundred-
/// line limit. It reads better here: the value and the rule that constrains it
/// are one subject.
///
/// # Errors
///
/// A `CERT_TTL_SECS` that is not a number, or one at or below the renewal
/// window. The second is a refusal to start, and deliberately so: a TTL at or
/// below the window makes every certificate "near expiry" the moment it is
/// issued, every re-enrolment then takes the renewal branch, and duplicate
/// detection never fires. Found by a test that could not produce a 409 with
/// the one-hour TTL its fixture used.
///
/// The threshold is `cert_lifetime::minimum_ttl_secs()` rather than a
/// comparison spelled out here: the rule and the number it depends on are one
/// thing, and this guard existed while the window it compares against was
/// declared separately in two crates.
fn resolve_cert_ttl() -> anyhow::Result<u32> {
    let cert_ttl: u32 = std::env::var("CERT_TTL_SECS")
        .map_or(Ok(occam_shared::cert_lifetime::DEFAULT_TTL_SECS), |v| {
            v.parse()
        })?;

    if cert_ttl < occam_shared::cert_lifetime::minimum_ttl_secs() {
        anyhow::bail!(
            "CERT_TTL_SECS is {cert_ttl}, below the {} second minimum for a {} second renewal window. Every certificate would spend most or all of its life renewable, which disables duplicate-enrollment detection and permanently bypasses the MRENCLAVE whitelist.",
            occam_shared::cert_lifetime::minimum_ttl_secs(),
            occam_shared::cert_lifetime::RENEWAL_WINDOW_SECS,
        );
    }
    Ok(cert_ttl)
}

/// Fait tourner la racine PKI regionale si un operateur le demande.
///
/// Extraite de `main`, que ce bloc a fait passer a 109 lignes - neuf de trop
/// pour `clippy::too_many_lines`. La limite a bien choisi : une operation
/// qui retire une ancre et en installe une autre se lit mieux seule qu'au
/// milieu d'un demarrage de service.
async fn rotate_root_if_asked<K: occam_shared::kms_client::KmsClient>(
    pki: &PkiManager<K>,
    region: &str,
) {
// ── la rotation de racine, si et seulement si on la demande ──────
//
// Ici, au demarrage, et non derriere une route d'administration : une
// rotation invalide les caches de `PkiManager`, et a une route il faudrait
// un mecanisme d'invalidation entre services pour une operation qui arrive
// une fois par decennie. Au demarrage les caches sont vides par
// construction, et le redemarrage roulant fait deja partie du deploiement.
//
// Desarme par defaut. Arme par `OCCAM_PKI_ROOT_ROTATE=1`, et l'operation
// se desarme d'elle-meme : son premier acte est de creer la cle canonique,
// donc le demarrage suivant la resout et ne fait rien. Un declencheur qu'il
// faut penser a retirer est un declencheur qu'on oublie arme.
//
// Ce que ca casse est ecrit sur `rotate_root_to_canonical` et se resume a
// une phrase : chaque agent vivant voit son mTLS refuse jusqu'a son
// re-enrolement, parce que sa chaine remonte a l'ancienne ancre.
if std::env::var("OCCAM_PKI_ROOT_ROTATE").as_deref() == Ok("1") {
    match pki.rotate_root_to_canonical().await {
        Ok(Some(r)) => {
            tracing::warn!(
                from = %r.from,
                to = %r.to,
                superseded = r.superseded,
                "PKI ROOT ROTATED. Every live agent certificate chains to the old root and will be refused until the agent re-enrols. The old key is still in OKMS under the name above; delete it deliberately, not from here."
            );
        }
        Ok(None) => {
            tracing::info!(
                key = %occam_shared::types::KeyRef::pki_root(region).as_str(),
                "OCCAM_PKI_ROOT_ROTATE is set and the root is already canonical; nothing done"
            );
        }
        Err(e) => {
            // Pas fatal, et c'est un choix. Une rotation ratee laisse la
            // racine en place - `rotate_root_to_canonical` refuse avant de
            // retirer quoi que ce soit - donc le service peut servir. Sortir
            // ici transformerait une operation manquee en indisponibilite.
            tracing::error!(error = %e, "PKI root rotation FAILED; the existing root is untouched");
        }
    }
}
}

/// The service's background work, each part never fatal to it.
///
/// Out of `main` since 2026-10-06, which it took past clippy's hundred
/// lines.
fn spawn_background_work(db: &sqlx::PgPool, enclave_store: &Arc<PgEnclaveStore>, region: &str) {
    // The retention sweep of `agent_certificates` (2026-09-28): rows of
    // certificates over for more than 90 days, hourly. See `retention`.
    tokio::spawn(retention::sweep_forever(db.clone(), AuditClient::in_cluster()));

    // The revocation of a renewed agent's previous certificate, once the
    // agent has presented the new one (2026-10-05). See `supersession`.
    tokio::spawn(supersession::sweep_forever(
        Arc::clone(enclave_store),
        AuditClient::in_cluster(),
    ));

    // The revocation of enclaves left stale too long, for the tenants that set
    // `auto_revoke_stale_after_secs` (2026-10-06, F-AUTOREV); a tenant that
    // did not is never touched. See `stale_revocation`.
    tokio::spawn(stale_revocation::sweep_forever(
        Arc::new(stale_revocation::PgStaleStore::new(db.clone(), region.to_owned())),
        AuditClient::in_cluster(),
    ));

    // The enclave rows still holding their measurements in the clear
    // (`measurement_format` 1, enrolled before 2026-09-19), sealed under
    // their tenant's key, once per start and never fatally (2026-09-28).
    // See `pg_stores::reseal_at_startup`.
    tokio::spawn(pg_stores::reseal_at_startup(
        Arc::clone(enclave_store),
        AuditClient::in_cluster(),
    ));
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    occam_shared::tls_provider::install_process_default();

    // ── telemetry ────────────────────────────────────────────────────
    occam_shared::telemetry::init_telemetry("occam_enrollment_svc");

    // ── configuration ────────────────────────────────────────────────
    // No default. It names every regional and tenant key, and a default of
    // "GRA" provisioned REGION_gra_* keys in OKMS on 2026-09-23. See
    // occam_shared::region.
    let region = occam_shared::region::from_env().map_err(|e| anyhow::anyhow!("{e}"))?;
    let listen_addr: SocketAddr = std::env::var("LISTEN_ADDR")
        .unwrap_or_else(|_| "0.0.0.0:8443".to_owned())
        .parse()?;
    let cert_ttl = resolve_cert_ttl()?;
    let kms_endpoint = std::env::var("KMS_ENDPOINT").ok();
    let verifier_url = std::env::var("OCCAM_VERIFIER_SVC")
        .unwrap_or_else(|_| "https://occam-verifier-svc.occam-system.svc:8444".to_owned());

    tracing::info!(
        region = %region,
        listen_addr = %listen_addr,
        cert_ttl = cert_ttl,
        "Starting enrollment-svc"
    );

    // ── database ─────────────────────────────────────────────────────
    // Its own role since S-DBROLES (2026-11-13): occam_shared::service_identity.
    let database_url = occam_shared::service_identity::database_url(occam_shared::service_identity::Service::EnrollmentSvc);
    // The server is verified (S-DEPLOYPW, 2026-11-18): verify-full against
    // the CA file OCCAM_DB_CA_CERT names, whatever sslmode the URL carries,
    // and no pool without that file; see `occam_shared::db_session`.
    // The search path is pinned at connection (2026-10-07, S-SPATH): the
    // application role owns the database and could put a schema of its own
    // ahead of `public`; see `occam_shared::db_session`.
    let connect_opts = occam_shared::db_session::connect_options(&database_url)?;
    tracing::info!(host = %connect_opts.get_host(), port = connect_opts.get_port(), "Connecting to database...");
    let db = sqlx::postgres::PgPoolOptions::new()
        .max_connections(10)
        .acquire_timeout(std::time::Duration::from_secs(10))
        .connect_with(connect_opts)
        .await?;
    tracing::info!("database pool ready");

    // SECURITY: enrollment-svc calls verifier-svc for every quote, and
    // audit-svc for every enrollment. Both require this service's own
    // Control-Plane token (S-DBROLES), so check it here rather than
    // discovering it on the first agent. It is attached automatically by
    // occam_shared::http::build_internal_http_client.
    if occam_shared::internal_auth::internal_token().is_none() {
        anyhow::bail!(occam_shared::internal_auth::MISSING_TOKEN_MESSAGE);
    }
    // The enrolment nonces' secret (2026-09-29), enrollment-svc's own since
    // S-DBROLES: every replica derives the same key from it, so a nonce
    // issued by one is accepted by another; no other service holds it.
    let Some(nonce_secret) = occam_shared::enrolment_nonce::secret_from_env() else {
        anyhow::bail!(
            "{} is not set, or is shorter than {} bytes: enrolment nonces cannot be issued. deployment/control-plane/06-deploy.sh creates it (the Secret occam-enrolment-nonce).",
            occam_shared::enrolment_nonce::SECRET_ENV,
            occam_shared::enrolment_nonce::MIN_SECRET_LEN
        );
    };

    // ── KMS ──────────────────────────────────────────────────────────
    // SECURITY: no fallback. The tenant CA lives in OKMS and every
    // certificate operation is a KMS call, so a service without one cannot
    // enroll anything. Pointing at a fabricated localhost endpoint only
    // moved the failure to the first agent and made it look like a network
    // fault.
    let Some(kms_endpoint) = kms_endpoint else {
        anyhow::bail!(occam_shared::kms_client::MISSING_KMS_MESSAGE);
    };
    let kms = Arc::new(OvhKmsClient::new(&kms_endpoint, &region)?);

    // ── verifier ─────────────────────────────────────────────────────
    let verifier = Arc::new(VerifierClient::new(&verifier_url));
    tracing::info!(url = %verifier_url, "Using live verifier-svc");

    // ── stores ───────────────────────────────────────────────────────
    // The store encrypts `mrenclave_enc` and `mrsigner_enc` through OKMS, so
    // it needs the same client the rest of this service uses. `kms` is moved
    // into `PkiManager` below; the coercion to `Arc<dyn KmsClient>` happens
    // here, before that.
    let kms_for_enclaves: Arc<dyn KmsClient> = kms.clone();
    let enclave_store = Arc::new(PgEnclaveStore::new(
        db.clone(),
        region.clone(),
        kms_for_enclaves,
    ));
    let tenant_store = Arc::new(PgTenantStore::new(db.clone()));
    let mrenclave_registry = Arc::new(PgMrenclaveRegistry::new(db.clone(), kms.clone()));

    // ── enrollment service ───────────────────────────────────────────
    let kms_for_enrollment = Arc::clone(&kms);
    let kms_for_policy: Arc<dyn occam_shared::kms_client::KmsClient> = kms.clone();
    let pki = Arc::new(PkiManager::new(
        kms,
        Arc::new(PgCaStore::new(db.clone())),
        region.clone(),
        cert_ttl,
    ));
    rotate_root_if_asked(pki.as_ref(), &region).await;

    // The regional root CA, created now rather than on somebody's first tenant.
    //
    // `root_ca()` was reachable only through `tenant_ca()` - see
    // `pki.rs:403` - so a *regional* object, one per region with nothing to do
    // with any customer, came into existence as a side effect of a tenant
    // being created. The deployment needs it before that: it puts this
    // certificate in the secret the ingress verifies agent certificates
    // against, and without it agent mTLS cannot be turned on at all.
    //
    // That made a clean install take two deploys with a tenant created by hand
    // in between, and on 2026-09-16 it was worse than inconvenient: the
    // Ingress applied while the secret did not exist made ingress-nginx refuse
    // the whole server, so every URL on the host answered 403 - including the
    // dashboard, which is where that tenant has to be created.
    //
    // Deliberately NOT fatal. A control plane that cannot reach OKMS at boot
    // should still start and retry on use, which is what the lazy path
    // continues to do; making this a hard failure would trade a two-pass
    // deploy for a service that will not start.
    match pki.root_ca().await {
        Ok(ca) => tracing::info!(
            subject = %ca.subject_dn,
            not_after = %ca.not_after,
            "Regional root CA ready"
        ),
        Err(e) => tracing::warn!(
            error = %e,
            "Could not create the regional root CA at startup; it will be created \
             on first use. Agent mTLS stays off until it exists."
        ),
    }

    let policy_creator = Arc::new(PgDefaultPolicyCreator::new(db.clone(), kms_for_policy));

    let enrollment_svc = EnrollmentService::new(
        pki,
        kms_for_enrollment,
        verifier,
        Arc::clone(&mrenclave_registry),
        Arc::clone(&enclave_store),
        Arc::clone(&tenant_store),
        policy_creator,
        region.clone(),
        AuditClient::in_cluster(),
        nonce_secret,
    )
    // The date every tenant starts requiring an enrolment credential
    // (2026-10-05): OCCAM_ENROLMENT_CREDENTIAL_CUTOVER, or the code's.
    .with_enrolment_cutover(occam_shared::enrolment_credential::cutover_unix());

    spawn_background_work(&db, &enclave_store, &region);

    let state = Arc::new(AppState {
        enrollment: enrollment_svc,
        mrenclave_registry,
        audit_client: AuditClient::in_cluster(),
        db,
    });

    let app = build_router(state);

    tracing::info!(listen_addr = %listen_addr, "enrollment-svc ready");

    occam_shared::tls::serve_tls(listen_addr, app).await?;

    Ok(())
}

// ===========================================================================
// Integration-style tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{header, Request};
    use tower::ServiceExt as _;

    use crate::enrollment::{
        InMemoryDefaultPolicyCreator, InMemoryEnclaveStore, InMemoryTenantStore, MockQuoteVerifier,
        TenantRecord, TenantStore,
    };
    use crate::mrenclave_registry::InMemoryMrenclaveRegistry;
    use occam_shared::kms_client::MockKmsClient;

    /// Builds a test router with all mock backends.
    /// A genuine PKCS#10 certification request.
    ///
    /// These handler tests used to post `[0x01, 0x02]` as the CSR and expect
    /// 200. Enrolment now parses the request and verifies its proof of
    /// possession, so two bytes are correctly a 4xx - the fixture was the
    /// thing that was wrong, not the check.
    fn test_csr() -> Vec<u8> {
        let kp =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("P-256 keypair");
        let params = rcgen::CertificateParams::new(vec!["node-under-test".to_string()])
            .expect("certificate params");
        params
            .serialize_request(&kp)
            .expect("PKCS#10 request")
            .der()
            .to_vec()
    }

    /// A pool that never connects: nothing listens on port 1. The handler
    /// tests reach no database - their stores are in memory - and `/readyz`
    /// must report this one as unreachable.
    fn unreachable_pool(acquire_timeout: std::time::Duration) -> sqlx::PgPool {
        sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(acquire_timeout)
            .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
            .expect("a connection string that is never reached")
    }

    fn test_app() -> (
        Router,
        Arc<InMemoryMrenclaveRegistry>,
        Arc<InMemoryTenantStore>,
    ) {
        test_app_with_audit(&AuditClient::accept_all())
    }

    /// [`test_app`] with the given audit double, for both the enrolment
    /// service and the admin handlers.
    fn test_app_with_audit(
        audit: &AuditClient,
    ) -> (
        Router,
        Arc<InMemoryMrenclaveRegistry>,
        Arc<InMemoryTenantStore>,
    ) {
        test_app_with(audit, Arc::new(MockQuoteVerifier::new()))
    }

    /// [`test_app_with_audit`] with the given quote verifier (ISS-3: the
    /// real `VerifierClient` against a stub verifier-svc).
    fn test_app_with<V: QuoteVerifier + 'static>(
        audit: &AuditClient,
        verifier: Arc<V>,
    ) -> (
        Router,
        Arc<InMemoryMrenclaveRegistry>,
        Arc<InMemoryTenantStore>,
    ) {
        let kms = Arc::new(MockKmsClient::new());
        let pki = Arc::new(PkiManager::new(
            Arc::clone(&kms),
            Arc::new(crate::pki::InMemoryCaStore::new()),
            "test-region".to_owned(),
            86400,
        ));
        let mrenclave_registry = Arc::new(InMemoryMrenclaveRegistry::new());
        let enclave_store = Arc::new(InMemoryEnclaveStore::new());
        let tenant_store = Arc::new(InMemoryTenantStore::new());
        let policy_creator = Arc::new(InMemoryDefaultPolicyCreator::new());

        let enrollment_svc = EnrollmentService::new(
            pki,
            kms,
            verifier,
            Arc::clone(&mrenclave_registry),
            Arc::clone(&enclave_store),
            Arc::clone(&tenant_store),
            policy_creator,
            "test-region".to_owned(),
            audit.clone(),
            crate::testutil::test_nonce_secret(),
        )
        .with_cutover_clock(crate::testutil::before_the_cutover_unix);

        let state = Arc::new(AppState {
            enrollment: enrollment_svc,
            mrenclave_registry: Arc::clone(&mrenclave_registry),
            audit_client: audit.clone(),
            db: unreachable_pool(std::time::Duration::from_millis(250)),
        });

        let router = build_router(state);
        (router, mrenclave_registry, tenant_store)
    }

    /// Builds a test router with a shared enclave store (for duplicate tests).
    fn test_app_with_shared_store(
        mrenclave_registry: Arc<InMemoryMrenclaveRegistry>,
        enclave_store: &Arc<InMemoryEnclaveStore>,
    ) -> (Router, Arc<InMemoryTenantStore>) {
        let kms = Arc::new(MockKmsClient::new());
        let pki = Arc::new(PkiManager::new(
            Arc::clone(&kms),
            Arc::new(crate::pki::InMemoryCaStore::new()),
            "test-region".to_owned(),
            86400,
        ));
        let verifier = Arc::new(MockQuoteVerifier::new());
        let tenant_store = Arc::new(InMemoryTenantStore::new());
        let policy_creator = Arc::new(InMemoryDefaultPolicyCreator::new());

        let enrollment_svc = EnrollmentService::new(
            pki,
            kms,
            verifier,
            Arc::clone(&mrenclave_registry),
            Arc::clone(enclave_store),
            Arc::clone(&tenant_store),
            policy_creator,
            "test-region".to_owned(),
            AuditClient::accept_all(),
            crate::testutil::test_nonce_secret(),
        )
        .with_cutover_clock(crate::testutil::before_the_cutover_unix);

        let state = Arc::new(AppState {
            enrollment: enrollment_svc,
            mrenclave_registry,
            audit_client: AuditClient::accept_all(),
            db: unreachable_pool(std::time::Duration::from_millis(250)),
        });

        (build_router(state), tenant_store)
    }

    /// `/enroll/renew` (2026-10-05) answers nobody without the Control-Plane
    /// token, and with it refuses a request that carries no authenticated
    /// identity (400) before reading its body: the headers are what api-gw
    /// vouches for, and a renewal without them would trust nothing.
    #[tokio::test]
    async fn the_renewal_route_needs_the_internal_token_and_the_identity() {
        let token = "0123456789abcdef0123456789abcdef";
        let request = |with_token: bool, with_identity: bool| {
            let mut b = Request::builder()
                .method("POST")
                .uri("/enroll/renew")
                .header(header::CONTENT_TYPE, "application/json");
            if with_token {
                b = b.header("authorization", format!("Bearer {token}"));
            }
            if with_identity {
                b = b
                    .header(occam_shared::enrolment_credential::RENEWAL_ENCLAVE_HEADER, Uuid::from_u128(1).to_string())
                    .header(occam_shared::enrolment_credential::RENEWAL_TENANT_HEADER, Uuid::from_u128(2).to_string());
            }
            b.body(Body::from(
                serde_json::json!({
                    "quote": [1], "node_id": "n", "tee_type": "SEV_SNP", "csr": test_csr(),
                    "enrolment_nonce": crate::testutil::fresh_enrolment_nonce()
                })
                .to_string(),
            ))
            .unwrap()
        };
        let _guard = crate::testutil::EnvGuard::api_gw_token(token);
        let (app, _, _) = test_app();
        let response = app.clone().oneshot(request(false, true)).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "no token");
        let response = app.clone().oneshot(request(true, false)).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "no identity");
        // Token and identity, but no such enclave: refused by the service, not
        // by the route - a 403 for an enclave that is not the quote's.
        let response = app.oneshot(request(true, true)).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "unknown enclave");
    }

    /// `/admin/mrenclave` answers nobody without the Control-Plane token:
    /// with one configured, a request without it is 401; with none, the
    /// route is not there.
    #[tokio::test]
    async fn the_admin_whitelist_route_needs_the_internal_token() {
        let request = || {
            Request::builder()
                .method("POST")
                .uri("/admin/mrenclave")
                .header(header::CONTENT_TYPE, "application/json")
                .header("X-Tenant-Id", Uuid::from_u128(1).to_string())
                .body(Body::from(r#"{"mrenclave_hex":"00"}"#))
                .unwrap()
        };
        {
            let _guard = crate::testutil::EnvGuard::api_gw_token("0123456789abcdef0123456789abcdef");
            let (app, _, _) = test_app();
            let response = app.oneshot(request()).await.unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }
        {
            let _guard = crate::testutil::EnvGuard::unset(&["OCCAM_INTERNAL_ACCEPT_API_GW", "OCCAM_INTERNAL_ACCEPT_LEGACY"]);
            let (app, _, _) = test_app();
            let response = app.oneshot(request()).await.unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
        }
    }

    /// `/readyz` reports a database it cannot reach; `/healthz` does not,
    /// because liveness is not readiness. Until 2026-09-28 both were the
    /// same constant 200.
    #[tokio::test]
    async fn the_readiness_route_checks_the_database_and_liveness_does_not() {
        let get = |uri: &str| Request::builder().uri(uri).body(Body::empty()).unwrap();
        let (app, _, _) = test_app();
        let ready = app.clone().oneshot(get("/readyz")).await.unwrap();
        assert_eq!(ready.status(), StatusCode::SERVICE_UNAVAILABLE);
        let live = app.oneshot(get("/healthz")).await.unwrap();
        assert_eq!(live.status(), StatusCode::OK);
    }

    /// The pool's own wait would be 30 s here; the probe answers within its
    /// own bound instead, or the kubelet's one-second timeout decides without
    /// a log line saying why.
    #[tokio::test]
    async fn readyz_answers_within_its_own_timeout() {
        let db = unreachable_pool(std::time::Duration::from_secs(30));
        let started = std::time::Instant::now();
        assert_eq!(database_ready(&db).await, StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "readyz waited {:?}, past its {READYZ_DB_TIMEOUT:?} bound",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn test_health_endpoint() {
        let (app, _, _) = test_app();

        let req = Request::builder()
            .uri("/healthz")
            .body(Body::empty())
            .unwrap();

        let response = app.oneshot(req).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    /// Builds an enrollment body whose 32-byte quote doubles as the
    /// expected MRENCLAVE, because the mock verifier echoes it back.
    fn enroll_body(node_id: &str, mrenclave: &[u8; 32], token: Option<&str>) -> serde_json::Value {
        let mut body = serde_json::json!({
            "quote": mrenclave.to_vec(),
            "node_id": node_id,
            "tee_type": "SEV_SNP",
            "csr": test_csr(),
            "enrolment_nonce": crate::testutil::fresh_enrolment_nonce()
        });
        if let Some(t) = token {
            body["bootstrap_token"] = serde_json::Value::String(t.to_owned());
        }
        body
    }

    fn post_enroll(body: &serde_json::Value, tenant: Option<Uuid>) -> Request<Body> {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/enroll")
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(t) = tenant {
            builder = builder.header("X-Tenant-Id", t.to_string());
        }
        builder
            .body(Body::from(serde_json::to_vec(body).unwrap()))
            .unwrap()
    }

    // These three tests used to assert that enrolling with no tenant header
    // and no credential returned 200 with a freshly provisioned tenant -
    // that is, that unauthenticated auto-provisioning works. It is exactly
    // the door the C5 hardening closed, and they had never run, so nothing
    // noticed they were asserting the inverse of the security property.
    //
    // The auto-provisioning path is now a chain of three refusals, and each
    // link gets a test.

    #[tokio::test]
    async fn test_enroll_without_tenant_header_is_refused_by_default() {
        // Depends on the flag being absent, so it takes the lock too.
        let _guard = crate::testutil::EnvGuard::unset(&["OCCAM_ALLOW_AUTO_PROVISION"]);

        let (app, _, _) = test_app();
        let mrenclave = [0xDEu8; 32];

        let response = app
            .oneshot(post_enroll(
                &enroll_body("node-auto-1", &mrenclave, None),
                None,
            ))
            .await
            .unwrap();

        // Auto-provisioning is opt-in and off by default. The refusal is
        // classified SelfAttestationFailed, hence 400 rather than 403.
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    /// B300-03b (2026-10-13): an enrolment naming AMD_MI300X is answered
    /// 400 `OCCAM_ERR_001` with `tee_type_refusal`'s sentence, which says
    /// what to enrol as, where any other quote refusal is answered the
    /// generic one. The two composites were answered so too until B300-13
    /// (2026-10-14), which admits them on their CPU quote.
    #[tokio::test]
    async fn a_refused_tee_type_is_answered_its_sentence() {
        let (app, registry, tenants) = test_app();
        let mrenclave = [0xDEu8; 32];
        let tenant_id = Uuid::new_v4();
        tenants
            .create(&TenantRecord {
                id: tenant_id,
                name: "test".to_owned(),
                region: "test-region".to_owned(),
            })
            .await
            .unwrap();
        tenants.existed_before_credentials(tenant_id).await;
        registry
            .add(tenant_id, Measurement::from_bytes(&mrenclave).unwrap())
            .await
            .unwrap();

        for (tee, t) in [("AMD_MI300X", occam_shared::TeeType::AmdMi300x)] {
            let mut body = enroll_body("node-refused", &mrenclave, None);
            body["tee_type"] = serde_json::Value::String(tee.to_owned());
            let response = app.clone().oneshot(post_enroll(&body, Some(tenant_id))).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{tee}");
            let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
            let answer: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(answer["error_code"], "OCCAM_ERR_001", "{tee}: {answer}");
            let want = occam_shared::tee_type_refusal::refusal(t).expect("a refused type");
            assert_eq!(answer["message"], want, "{tee}: {answer}");
        }

        // Any other quote refusal keeps the generic sentence.
        let mut empty_quote = enroll_body("node-refused", &mrenclave, None);
        empty_quote["quote"] = serde_json::json!([]);
        let response = app.oneshot(post_enroll(&empty_quote, Some(tenant_id))).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        let answer: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(answer["message"], "Quote verification failed", "{answer}");
    }

    /// R-AGENTRECOVER (2026-12-21): a refused recovery is 403
    /// `OCCAM_ERR_002` with one sentence starting `recovery refused:` and
    /// naming no cause, never the credential's `OCCAM_ERR_018` (final for the
    /// agent); a recovery beside a credential or a token is 400
    /// `OCCAM_ERR_014`, the sentence saying what to send.
    #[tokio::test]
    async fn r_agentrecover_a_refused_recovery_is_403_002_and_says_so() {
        for cause in ["serial_unknown", "not_newest", "outside_window", "not_this_enclave"] {
            let response =
                EnrollmentErrorResponse(occam_shared::errors::EnrollmentError::RecoveryRefused { cause }).into_response();
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{cause}");
            let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
            let answer: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(answer["error_code"], "OCCAM_ERR_002", "{cause}: {answer}");
            let message = answer["message"].as_str().expect("a message");
            assert!(message.starts_with("recovery refused:"), "{message}");
            assert!(!message.contains(cause), "the cause leaked: {message}");
            assert_eq!(message, RECOVERY_REFUSED_MESSAGE, "one sentence whatever the cause");
        }
        let response =
            EnrollmentErrorResponse(occam_shared::errors::EnrollmentError::RecoveryNotAlone).into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        let answer: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(answer["error_code"], "OCCAM_ERR_014", "{answer}");
        assert!(answer["message"].as_str().is_some_and(|m| m.contains("enrolment_recovery")), "{answer}");
    }

    /// What a stub verifier-svc answers, its status and body; `None` for
    /// nothing listening where it is expected.
    type VerifierStub = Option<(u16, String)>;

    /// The answer of `/enroll` when verifier-svc, a stub on 127.0.0.1 behind
    /// the real `VerifierClient`, answers `status` and `body`; or, without
    /// one, when nothing listens where it is expected.
    async fn enrol_against_verifier(stub: VerifierStub) -> (StatusCode, serde_json::Value) {
        let base_url = match stub {
            Some((status, body)) => crate::testutil::stub_verifier(status, body).await,
            None => crate::testutil::refused_base_url(),
        };
        let (app, _, _) = test_app_with(
            &AuditClient::accept_all(),
            Arc::new(VerifierClient::new(&base_url)),
        );
        let body = enroll_body("node-iss3", &[0xDEu8; 32], None);
        let response = app.oneshot(post_enroll(&body, Some(Uuid::new_v4()))).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        let text = String::from_utf8(bytes.to_vec()).expect("UTF-8");
        assert!(
            !text.contains(crate::testutil::STUB_VERIFIER_REQUEST_ID),
            "verifier-svc's body reached the agent: {text}"
        );
        (status, serde_json::from_str(&text).expect("a JSON answer"))
    }

    /// ISS-3 (GitHub issue #3, 2026-10-15): a TDX platform whose TCB Intel
    /// calls `OutOfDate` was answered 400 `OCCAM_ERR_001` "Quote
    /// verification failed", as a bad quote. It is answered 400
    /// `OCCAM_ERR_008` with the one sentence that names both platforms'
    /// causes, and nothing of verifier-svc's body.
    #[tokio::test]
    async fn a_tcb_refusal_of_the_verifier_is_answered_400_occam_err_008() {
        let (status, answer) = enrol_against_verifier(Some((
            400,
            crate::testutil::verifier_error_body("Verification failed", "OCCAM_ERR_008"),
        )))
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
        assert_eq!(answer["error_code"], "OCCAM_ERR_008", "{answer}");
        assert_eq!(answer["message"], TCB_REFUSED_MESSAGE, "{answer}");
        assert!(!answer.to_string().contains("Verification failed"), "{answer}");
    }

    /// 2026-12-08: a TCB refusal whose `tcb_refusal` says why is answered
    /// with its sentence (the status, the part behind, that no policy admits
    /// it), still 400 `OCCAM_ERR_008` and nothing else of verifier-svc's
    /// body; the case of that day, an Intel `OutOfDate`.
    #[tokio::test]
    async fn a_tcb_refusal_that_says_why_is_answered_with_its_sentence() {
        use occam_shared::tcb_refusal::{TcbRefusal, TcbRefusalCause};
        let refusal = TcbRefusal::new(occam_shared::TcbStatus::OutOfDate, TcbRefusalCause::IntelVerdict);
        let mut body: serde_json::Value = serde_json::from_str(&crate::testutil::verifier_error_body(
            "Verification failed",
            "OCCAM_ERR_008",
        ))
        .expect("json");
        body["tcb_refusal"] = serde_json::to_value(&refusal).expect("json");
        let (status, answer) = enrol_against_verifier(Some((400, body.to_string()))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
        assert_eq!(answer["error_code"], "OCCAM_ERR_008", "{answer}");
        assert_eq!(answer["message"], refusal.sentence().as_str(), "{answer}");
        let message = answer["message"].as_str().expect("a message");
        assert!(message.contains("OutOfDate"), "{message}");
        assert!(message.contains("permissive included"), "{message}");
        assert!(!answer.to_string().contains("Verification failed"), "{answer}");

        // A body naming a refusal under any other code keeps that code's
        // answer: the sentence is a TCB refusal's only.
        body["error_code"] = serde_json::json!("OCCAM_ERR_001");
        let (_, answer) = enrol_against_verifier(Some((400, body.to_string()))).await;
        assert_eq!(answer["error_code"], "OCCAM_ERR_001", "{answer}");
        assert_eq!(answer["message"], "Quote verification failed", "{answer}");
    }

    /// ISS-3: verifier-svc unable to decide is the service's fault, answered
    /// 503 (the agent retries; `--claim-once` exits 75), never a bad quote;
    /// a quote it refused stays 400 `OCCAM_ERR_001`.
    #[tokio::test]
    async fn a_verifier_fault_is_answered_503_never_as_a_bad_quote() {
        let body = crate::testutil::verifier_error_body;
        let cases: [(VerifierStub, StatusCode, &str, &str); 5] = [
            (
                Some((500, String::new())),
                StatusCode::SERVICE_UNAVAILABLE,
                "OCCAM_ERR_012",
                "Service temporarily unavailable",
            ),
            (
                Some((400, body("Verification failed", "OCCAM_ERR_012"))),
                StatusCode::SERVICE_UNAVAILABLE,
                "OCCAM_ERR_012",
                "Service temporarily unavailable",
            ),
            (
                Some((503, body("Audit unavailable", "OCCAM_ERR_016"))),
                StatusCode::SERVICE_UNAVAILABLE,
                "OCCAM_ERR_016",
                occam_shared::audit_client::AUDIT_UNAVAILABLE_MESSAGE,
            ),
            (
                None,
                StatusCode::SERVICE_UNAVAILABLE,
                "OCCAM_ERR_012",
                "Service temporarily unavailable",
            ),
            (
                Some((400, body("Verification failed", "OCCAM_ERR_001"))),
                StatusCode::BAD_REQUEST,
                "OCCAM_ERR_001",
                "Quote verification failed",
            ),
        ];
        for (stub, want_status, want_code, want_message) in cases {
            let label = format!("{stub:?}");
            let (status, answer) = enrol_against_verifier(stub).await;
            assert_eq!(status, want_status, "{label}: {answer}");
            assert_eq!(answer["error_code"], want_code, "{label}: {answer}");
            assert_eq!(answer["message"], want_message, "{label}: {answer}");
        }
    }

    /// ISS-3: the generic TCB sentence (a verifier-svc that sends no
    /// `tcb_refusal`) names both platforms and the operator's floor. Since
    /// 2026-12-08 the customer documentation quotes the end every precise
    /// sentence carries, `NO_POLICY_ADMITS`, word for word, and points to
    /// the reference's table of them: a change to either fails here.
    #[test]
    fn the_tcb_sentence_names_both_platforms_and_is_the_one_the_docs_quote() {
        for word in ["Intel TDX", "AMD SEV-SNP", "OCCAM_SNP_MIN_TCB", "UpToDate"] {
            assert!(TCB_REFUSED_MESSAGE.contains(word), "{word}");
        }
        assert!(
            !TCB_REFUSED_MESSAGE.contains(char::from_u32(0x2014).unwrap())
                && !TCB_REFUSED_MESSAGE.contains(char::from_u32(0x2013).unwrap()),
            "no em or en dash"
        );
        let docs = [
            (
                "07-troubleshooting.md",
                include_str!("../../../product-documentation/sdk-python/07-troubleshooting.md"),
            ),
            (
                "api-reference.md",
                include_str!(
                    "../../../product-documentation/attestation-service/reference/api-reference.md"
                ),
            ),
        ];
        for (name, text) in docs {
            assert!(
                text.contains(occam_shared::tcb_refusal::NO_POLICY_ADMITS),
                "{name} does not quote the end of the TCB sentence"
            );
            assert!(
                text.contains("when-the-platforms-tcb-is-refused"),
                "{name} does not point to the table of TCB sentences"
            );
        }
    }

    #[tokio::test]
    async fn test_auto_provision_requires_a_bootstrap_token() {
        let key = [0xABu8; 32];
        let _guard = crate::testutil::EnvGuard::set(&[
            ("OCCAM_ALLOW_AUTO_PROVISION", "true"),
            ("OCCAM_BOOTSTRAP_HMAC_KEY", &hex::encode(key)),
        ]);

        let (app, _, _) = test_app();
        let mrenclave = [0xDEu8; 32];

        let response = app
            .oneshot(post_enroll(
                &enroll_body("node-auto-2", &mrenclave, None),
                None,
            ))
            .await
            .unwrap();

        // Opt-in alone is not enough: the request must carry a signed token.
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn test_auto_provision_never_whitelists_the_agent_measurement() {
        let key = [0xABu8; 32];
        let _guard = crate::testutil::EnvGuard::set(&[
            ("OCCAM_ALLOW_AUTO_PROVISION", "true"),
            ("OCCAM_BOOTSTRAP_HMAC_KEY", &hex::encode(key)),
        ]);
        let token = crate::testutil::make_bootstrap_token(&key);

        let (app, _, _) = test_app();
        let mrenclave = [0xDEu8; 32];

        let response = app
            .oneshot(post_enroll(
                &enroll_body("node-auto-3", &mrenclave, Some(&token)),
                None,
            ))
            .await
            .unwrap();

        // Even fully authenticated, an auto-provisioned tenant starts with an
        // empty whitelist and the agent's own measurement is never added to
        // it. So the first enrollment is refused. This is the HTTP-level
        // counterpart of the C5 service test, and it is the property that
        // stops an attacker who controls an agent from whitelisting itself.
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn test_enroll_unknown_explicit_tenant_rejected() {
        let (app, _registry, _tenants) = test_app();
        let tenant_id = Uuid::new_v4();

        let body = serde_json::json!({
            "quote": [0xDE, 0xAD],
            "node_id": "node-1",
            "tee_type": "SEV_SNP",
            "csr": test_csr(),
            "enrolment_nonce": crate::testutil::fresh_enrolment_nonce()
        });

        // Explicit tenant that doesn't exist => TenantUnavailable => FORBIDDEN.
        let req = Request::builder()
            .method("POST")
            .uri("/enroll")
            .header(header::CONTENT_TYPE, "application/json")
            .header("X-Tenant-Id", tenant_id.to_string())
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();

        let response = app.oneshot(req).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    /// The supported success path: an existing tenant, and a measurement
    /// an administrator has whitelisted. Auto-provisioning cannot produce a
    /// successful first enrollment by design, so this is what "success"
    /// means at this layer.
    #[tokio::test]
    async fn test_enroll_success_with_explicit_tenant() {
        let (app, registry, tenants) = test_app();
        let mrenclave = [0xDEu8; 32];

        let tenant_id = Uuid::new_v4();
        tenants
            .create(&TenantRecord {
                id: tenant_id,
                name: "test".to_owned(),
                region: "test-region".to_owned(),
            })
            .await
            .unwrap();
        tenants.existed_before_credentials(tenant_id).await;
        registry
            .add(tenant_id, Measurement::from_bytes(&mrenclave).unwrap())
            .await
            .unwrap();

        let response = app
            .oneshot(post_enroll(
                &enroll_body("node-1", &mrenclave, None),
                Some(tenant_id),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let body_bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let enroll_resp: EnrollResponse = serde_json::from_slice(&body_bytes).unwrap();
        assert!(!enroll_resp.certificate.is_empty(), "enroll_resp.certificate is empty");
        assert!(!enroll_resp.ca_cert.is_empty(), "enroll_resp.ca_cert is empty");
        assert_eq!(enroll_resp.tenant_id, tenant_id);
        assert_eq!(enroll_resp.cert_ttl, 86400);
    }

    /// Two enrollments of the same node_id: the second is a conflict.
    ///
    /// Rewritten to use an explicit tenant with a whitelisted measurement.
    /// It previously relied on auto-provisioning succeeding on the first
    /// request, which the C5 hardening makes impossible by design - an
    /// auto-provisioned tenant starts with an empty whitelist and the
    /// agent's own measurement is never added to it.
    /// A second enrollment for the same node is a restart, and gets a
    /// certificate - over HTTP, the same rule `enrollment.rs` now applies.
    ///
    /// This asserted 409 CONFLICT until 2026-09-15, one of two tests that
    /// pinned the behaviour in which a restarted agent was refused its own
    /// identity for up to 22 hours. See
    /// `enrollment::tests::a_restarted_agent_is_reissued_a_certificate`
    /// for why refusing protects nothing: reaching the handler at all means a
    /// nonce-bound quote verified against the tenant's whitelist.
    #[tokio::test]
    async fn a_second_enrollment_for_the_same_node_is_reissued() {
        let mrenclave = [0xDEu8; 32];

        let registry = Arc::new(InMemoryMrenclaveRegistry::new());
        let enclave_store = Arc::new(InMemoryEnclaveStore::new());
        let (app, tenants) = test_app_with_shared_store(Arc::clone(&registry), &enclave_store);

        let tenant_id = Uuid::new_v4();
        tenants
            .create(&TenantRecord {
                id: tenant_id,
                name: "test".to_owned(),
                region: "test-region".to_owned(),
            })
            .await
            .unwrap();
        tenants.existed_before_credentials(tenant_id).await;
        registry
            .add(tenant_id, Measurement::from_bytes(&mrenclave).unwrap())
            .await
            .unwrap();

        let body = enroll_body("node-1", &mrenclave, None);

        let resp1 = app
            .clone()
            .oneshot(post_enroll(&body, Some(tenant_id)))
            .await
            .unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);

        // Same node_id again: the agent restarted and presented a new CSR -
        // with a new nonce, as it asks for one per attempt (2026-09-29).
        let resp2 = app
            .oneshot(post_enroll(&enroll_body("node-1", &mrenclave, None), Some(tenant_id)))
            .await
            .unwrap();
        assert_eq!(
            resp2.status(),
            StatusCode::OK,
            "a restart must be re-issued a certificate, not refused as a duplicate"
        );
    }

    /// The status and body of a refused enrolment, as a client reads them.
    async fn refusal(app: Router, body: &serde_json::Value, tenant: Uuid) -> (StatusCode, serde_json::Value) {
        let response = app.oneshot(post_enroll(body, Some(tenant))).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        (status, serde_json::from_slice(&bytes).expect("a JSON error body"))
    }

    /// Over HTTP, not only as a variant: no nonce, a forged one and an
    /// expired one are each 400 `OCCAM_ERR_014` with the reason. They were
    /// 500 "Internal error" live on 2026-09-29, with every unit test green.
    #[tokio::test]
    async fn a_refused_enrolment_nonce_is_400_with_its_reason() {
        let (app, _registry, tenants) = test_app();
        let tenant_id = Uuid::new_v4();
        tenants
            .create(&TenantRecord {
                id: tenant_id,
                name: "test".to_owned(),
                region: "test-region".to_owned(),
            })
            .await
            .unwrap();
        tenants.existed_before_credentials(tenant_id).await;
        let mut body = enroll_body("node-1", &[0xABu8; 32], None);
        let now = u64::try_from(chrono::Utc::now().timestamp()).unwrap();
        let expired = occam_shared::enrolment_nonce::issue(
            crate::testutil::TEST_NONCE_SECRET,
            now - occam_shared::enrolment_nonce::TTL_SECS - 5,
        );
        let forged = occam_shared::enrolment_nonce::issue(b"another deployment", now);
        let cases = [
            (serde_json::Value::Null, crate::enrollment::NONCE_MISSING_MESSAGE.to_owned()),
            (serde_json::json!(forged.to_vec()), occam_shared::enrolment_nonce::NonceError::Forged.to_string()),
            (serde_json::json!(expired.to_vec()), occam_shared::enrolment_nonce::NonceError::Expired.to_string()),
        ];
        for (nonce, reason) in cases {
            body["enrolment_nonce"] = nonce;
            let (status, json) = refusal(app.clone(), &body, tenant_id).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
            assert_eq!(json["error_code"], "OCCAM_ERR_014", "{json}");
            assert_eq!(json["message"], reason.as_str(), "{json}");
        }
    }

    /// `encryption_pubkey: []`, over HTTP: 400 with the reason, not the
    /// generic "Quote verification failed" - the quote was never looked at.
    #[tokio::test]
    async fn an_empty_encryption_key_is_400_with_its_reason() {
        let (app, _registry, tenants) = test_app();
        let tenant_id = Uuid::new_v4();
        tenants
            .create(&TenantRecord {
                id: tenant_id,
                name: "test".to_owned(),
                region: "test-region".to_owned(),
            })
            .await
            .unwrap();
        tenants.existed_before_credentials(tenant_id).await;
        let mut body = enroll_body("node-1", &[0xABu8; 32], None);
        body["encryption_pubkey"] = serde_json::json!([]);
        let (status, json) = refusal(app, &body, tenant_id).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert_eq!(json["message"], crate::enrollment::EMPTY_ENCRYPTION_KEY_MESSAGE, "{json}");
    }

    /// F-ENRCSR (2026-10-23), over HTTP: a CSR that is not PKCS#10 is 400
    /// `OCCAM_ERR_001` with the reason that names it, not 503
    /// `OCCAM_ERR_012`; and the nonce is not spent, so the same body with a
    /// good CSR then enrols (200).
    #[tokio::test]
    async fn a_refused_csr_is_400_with_its_reason_and_the_nonce_kept() {
        let (app, registry, tenants) = test_app();
        let tenant_id = Uuid::new_v4();
        tenants
            .create(&TenantRecord {
                id: tenant_id,
                name: "test".to_owned(),
                region: "test-region".to_owned(),
            })
            .await
            .unwrap();
        tenants.existed_before_credentials(tenant_id).await;
        let mrenclave = [0xABu8; 32];
        registry
            .add(tenant_id, Measurement::from_bytes(&mrenclave).unwrap())
            .await
            .unwrap();
        let mut body = enroll_body("node-1", &mrenclave, None);
        let good = body["csr"].clone();
        body["csr"] = serde_json::json!(vec![0xFF_u8; 64]);
        let (status, json) = refusal(app.clone(), &body, tenant_id).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert_eq!(json["error_code"], "OCCAM_ERR_001", "{json}");
        let want = crate::enrollment::csr_refusal(&[0xFF_u8; 64]).expect("refused");
        assert_eq!(json["message"], want.as_str(), "{json}");

        body["csr"] = good;
        let response = app.oneshot(post_enroll(&body, Some(tenant_id))).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "the refusal spent the nonce");
    }

    /// The same enrolment body twice: the second is a replay, 403
    /// `OCCAM_ERR_002`, and says so - not "Enclave revoked".
    #[tokio::test]
    async fn a_replayed_enrolment_nonce_is_403_and_says_so() {
        let (app, registry, tenants) = test_app();
        let mrenclave = [0xCDu8; 32];
        let tenant_id = Uuid::new_v4();
        tenants
            .create(&TenantRecord {
                id: tenant_id,
                name: "test".to_owned(),
                region: "test-region".to_owned(),
            })
            .await
            .unwrap();
        tenants.existed_before_credentials(tenant_id).await;
        registry
            .add(tenant_id, Measurement::from_bytes(&mrenclave).unwrap())
            .await
            .unwrap();
        let body = enroll_body("node-1", &mrenclave, None);
        let first = app.clone().oneshot(post_enroll(&body, Some(tenant_id))).await.unwrap();
        assert_eq!(first.status(), StatusCode::OK);
        let (status, json) = refusal(app, &body, tenant_id).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{json}");
        assert_eq!(json["error_code"], "OCCAM_ERR_002", "{json}");
        assert_eq!(json["message"], NONCE_REPLAYED_MESSAGE, "{json}");
    }

    /// No audit entry, no enrolment, over HTTP: a tenant and a whitelisted
    /// measurement, audit-svc refusing, and the answer is 503
    /// `OCCAM_ERR_016` with no certificate in the body.
    #[tokio::test]
    async fn an_enrolment_that_cannot_be_audited_is_503_audit_unavailable() {
        let (app, registry, tenants) = test_app_with_audit(&AuditClient::refuse_all());
        let mrenclave = [0xDEu8; 32];
        let tenant_id = Uuid::new_v4();
        tenants
            .create(&TenantRecord {
                id: tenant_id,
                name: "test".to_owned(),
                region: "test-region".to_owned(),
            })
            .await
            .unwrap();
        tenants.existed_before_credentials(tenant_id).await;
        registry
            .add(tenant_id, Measurement::from_bytes(&mrenclave).unwrap())
            .await
            .unwrap();

        let response = app
            .oneshot(post_enroll(
                &enroll_body("node-1", &mrenclave, None),
                Some(tenant_id),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body_bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body["error_code"], "OCCAM_ERR_016", "body: {body}");
        assert!(body.get("certificate").is_none(), "body: {body}");
    }

    /// No audit entry, no whitelist insert: `POST /admin/mrenclave` with
    /// audit-svc refusing answers 503 and the whitelist stays empty.
    #[tokio::test]
    async fn a_whitelist_insert_that_cannot_be_audited_inserts_nothing() {
        let token = "0123456789abcdef0123456789abcdef";
        // The router reads the token when it is built, so the guard only
        // needs to cover construction.
        let (app, registry, _) = {
            let _guard = crate::testutil::EnvGuard::api_gw_token(token);
            test_app_with_audit(&AuditClient::refuse_all())
        };
        let tenant_id = Uuid::from_u128(7);
        let hex = "ab".repeat(32);

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/mrenclave")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header("X-Tenant-Id", tenant_id.to_string())
                    .body(Body::from(
                        serde_json::to_vec(&serde_json::json!({ "mrenclave_hex": hex })).unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            registry.list(tenant_id).await.unwrap().is_empty(),
            "a measurement was whitelisted without its audit entry"
        );
    }

    /// [`test_app_with_audit`], with the PKI it issues from at hand: the
    /// rotation tests need a tenant CA to rotate and the store to read back.
    fn rotation_app(audit: &AuditClient) -> (Router, Arc<PkiManager<MockKmsClient>>) {
        let kms = Arc::new(MockKmsClient::new());
        let pki = Arc::new(PkiManager::new(
            Arc::clone(&kms),
            Arc::new(crate::pki::InMemoryCaStore::new()),
            "test-region".to_owned(),
            86400,
        ));
        (rotation_app_over(audit, &kms, &pki), pki)
    }

    /// A router over `pki`, as [`rotation_app`] builds one: two routers over
    /// one PKI are two replicas over one store, each with its audit double.
    fn rotation_app_over(
        audit: &AuditClient,
        kms: &Arc<MockKmsClient>,
        pki: &Arc<PkiManager<MockKmsClient>>,
    ) -> Router {
        let enrollment_svc = EnrollmentService::new(
            Arc::clone(pki),
            Arc::clone(kms),
            Arc::new(MockQuoteVerifier::new()),
            Arc::new(InMemoryMrenclaveRegistry::new()),
            Arc::new(InMemoryEnclaveStore::new()),
            Arc::new(InMemoryTenantStore::new()),
            Arc::new(InMemoryDefaultPolicyCreator::new()),
            "test-region".to_owned(),
            audit.clone(),
            crate::testutil::test_nonce_secret(),
        )
        .with_cutover_clock(crate::testutil::before_the_cutover_unix);
        let state = Arc::new(AppState {
            enrollment: enrollment_svc,
            mrenclave_registry: Arc::new(InMemoryMrenclaveRegistry::new()),
            audit_client: audit.clone(),
            db: unreachable_pool(std::time::Duration::from_millis(250)),
        });
        build_router(state)
    }

    /// A rotation request as api-gw relays it: the token when given, the
    /// tenant and an administrator caller when a tenant is given.
    fn rotation_request(token: Option<&str>, tenant: Option<Uuid>, body: &str) -> Request<Body> {
        rotation_request_by(token, tenant, "admin", body)
    }

    /// [`rotation_request`], the caller relayed as `actor` (`admin`, `user`
    /// or `client`, `ca_rotation::actor_type_header`'s spellings).
    fn rotation_request_by(
        token: Option<&str>,
        tenant: Option<Uuid>,
        actor: &str,
        body: &str,
    ) -> Request<Body> {
        let mut b = Request::builder()
            .method("POST")
            .uri(ca_rotation::ROTATE_PATH)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(token) = token {
            b = b.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        if let Some(tenant) = tenant {
            b = b
                .header(ca_rotation::TENANT_HEADER, tenant.to_string())
                .header(ca_rotation::ACTOR_TYPE_HEADER, actor)
                .header(ca_rotation::ACTOR_ID_HEADER, "ops-1");
        }
        b.body(Body::from(body.to_owned())).unwrap()
    }

    /// The tenant CA rotation route (2026-10-06) answers nobody without the
    /// Control-Plane token, refuses a request that does not name the tenant
    /// and the caller api-gw authenticated, and has nothing to rotate for a
    /// tenant no agent ever enrolled into - creating no CA to rotate.
    #[tokio::test]
    async fn the_rotation_route_needs_the_token_the_caller_and_a_ca() {
        let token = "0123456789abcdef0123456789abcdef";
        let (app, pki) = {
            let _guard = crate::testutil::EnvGuard::api_gw_token(token);
            rotation_app(&AuditClient::accept_all())
        };
        let tenant = Uuid::from_u128(0x7e);
        let body = r#"{"mode":"planned","from_epoch":1}"#;

        let response = app.clone().oneshot(rotation_request(None, Some(tenant), body)).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "no token");
        let response = app.clone().oneshot(rotation_request(Some(token), None, body)).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "no caller");
        let response = app.oneshot(rotation_request(Some(token), Some(tenant), body)).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "no CA to rotate");
        assert!(
            matches!(pki.plan_rotation(tenant).await, Err(crate::pki::PkiError::NoTenantCa)),
            "asking for a rotation created a CA"
        );
    }

    /// A rotation whose `pki.rotation` entry cannot be stored rotates
    /// nothing: the live CA is the same row, at the same epoch.
    #[tokio::test]
    async fn a_rotation_that_cannot_be_audited_rotates_nothing() {
        let token = "0123456789abcdef0123456789abcdef";
        let (app, pki) = {
            let _guard = crate::testutil::EnvGuard::api_gw_token(token);
            rotation_app(&AuditClient::refuse_all())
        };
        let tenant = Uuid::from_u128(0x7e);
        let before = pki.tenant_ca(tenant).await.expect("the tenant's first CA");

        let response = app
            .oneshot(rotation_request(Some(token), Some(tenant), r#"{"mode":"compromise","from_epoch":1}"#))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let after = pki.tenant_ca(tenant).await.unwrap();
        assert_eq!(after.id, before.id, "the CA rotated without its audit entry");
        assert_eq!(after.epoch, 1);
    }

    /// A rotation answers the CA it retired and the CA it installed, and the
    /// next certificate is issued by the new one.
    #[tokio::test]
    async fn a_rotation_answers_both_cas_and_the_next_issuance_is_the_new_ones() {
        let token = "0123456789abcdef0123456789abcdef";
        let (app, pki) = {
            let _guard = crate::testutil::EnvGuard::api_gw_token(token);
            rotation_app(&AuditClient::accept_all())
        };
        let tenant = Uuid::from_u128(0x7e);
        let first = pki.tenant_ca(tenant).await.unwrap();

        let response = app
            .oneshot(rotation_request(Some(token), Some(tenant), r#"{"mode":"planned","from_epoch":1}"#))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        let done: ca_rotation::RotateResponse =
            serde_json::from_slice(&bytes).expect("the answer is a RotateResponse");
        assert_eq!(done.tenant_id, tenant);
        assert_eq!(done.mode, ca_rotation::RotationMode::Planned);
        assert_eq!((done.previous.epoch, done.previous.key_ref), (1, first.key_ref));
        assert_eq!(done.current.epoch, 2);
        assert_eq!(done.certificates_revoked, 0);
        assert!(done.audited);

        let live = pki.tenant_ca(tenant).await.unwrap();
        assert_eq!(live.epoch, 2, "the store did not install the new CA");
        let issued = pki
            .issue_agent_cert(tenant, Uuid::now_v7(), &test_csr(), 14_400)
            .await
            .unwrap();
        assert_eq!(issued.issuer_ca_id, live.id, "issued by the retired CA");
    }

    /// A root rotation or retirement request as api-gw relays it: the token
    /// when given, the caller as `actor` when given.
    fn root_request(path: &str, token: Option<&str>, actor: Option<&str>, body: &str) -> Request<Body> {
        let mut b = Request::builder()
            .method("POST")
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(token) = token {
            b = b.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        if let Some(actor) = actor {
            b = b
                .header(ca_rotation::ACTOR_TYPE_HEADER, actor)
                .header(ca_rotation::ACTOR_ID_HEADER, "ops-1");
        }
        b.body(Body::from(body.to_owned())).unwrap()
    }

    /// S-ROOTROT: the root routes answer nobody without the Control-Plane
    /// token, nobody but an administrator, and a region with no root has
    /// nothing to rotate - creating no root to rotate.
    ///
    /// To watch it fail: accept a `user` caller in `root_caller`.
    #[tokio::test]
    async fn s_rootrot_the_root_routes_need_the_token_and_an_administrator() {
        let token = "0123456789abcdef0123456789abcdef";
        let (app, pki) = {
            let _guard = crate::testutil::EnvGuard::api_gw_token(token);
            rotation_app(&AuditClient::accept_all())
        };
        let body = r#"{"mode":"planned","from_epoch":1}"#;
        let path = root_rotation::ROTATE_PATH;
        let r = app.clone().oneshot(root_request(path, None, Some("admin"), body)).await.unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "no token");
        for actor in [None, Some("user"), Some("client")] {
            let r = app.clone().oneshot(root_request(path, Some(token), actor, body)).await.unwrap();
            assert_eq!(r.status(), StatusCode::BAD_REQUEST, "{actor:?} rotated the root");
        }
        let r = app
            .clone()
            .oneshot(root_request(root_rotation::RETIRE_PATH, Some(token), Some("user"), r#"{"epoch":1}"#))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST, "a user retired a root");
        let r = app.oneshot(root_request(path, Some(token), Some("admin"), body)).await.unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "no root to rotate");
        assert!(matches!(pki.plan_root_rotation().await, Err(crate::pki::PkiError::NoRoot)));
    }

    /// S-ROOTROT: a root rotation whose `pki.root_rotation` entry cannot be
    /// stored rotates nothing; one stored rotates, answers both roots and
    /// the CAs re-issued, and the same request again is refused 409 naming
    /// the epoch in force; the retirement of the root still live is refused
    /// 409, of the old one answered 200.
    ///
    /// To watch it fail: rotate before `audit_client.require` in
    /// `rotate_root_handler`.
    #[tokio::test]
    async fn s_rootrot_a_root_rotation_is_audited_first_and_rotates_once() {
        let token = "0123456789abcdef0123456789abcdef";
        let (refusing, pki) = {
            let _guard = crate::testutil::EnvGuard::api_gw_token(token);
            rotation_app(&AuditClient::refuse_all())
        };
        let tenant = Uuid::from_u128(0x7e);
        pki.tenant_ca(tenant).await.unwrap();
        let root = pki.root_ca().await.unwrap();
        let body = r#"{"mode":"planned","from_epoch":1}"#;
        let r = refusing
            .oneshot(root_request(root_rotation::ROTATE_PATH, Some(token), Some("admin"), body))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(pki.root_ca().await.unwrap().id, root.id, "the root rotated without its entry");

        let kms = Arc::new(MockKmsClient::new());
        let accepting = {
            let _guard = crate::testutil::EnvGuard::api_gw_token(token);
            rotation_app_over(&AuditClient::accept_all(), &kms, &pki)
        };
        let r = accepting
            .clone()
            .oneshot(root_request(root_rotation::ROTATE_PATH, Some(token), Some("admin"), body))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(r.into_body(), 1024 * 1024).await.unwrap();
        let done: root_rotation::RotateResponse = serde_json::from_slice(&bytes).expect("a RotateResponse");
        assert_eq!((done.previous.epoch, done.current.epoch, done.tenant_cas_reissued), (1, 2, 1));
        assert!(done.audited);

        let again = accepting
            .clone()
            .oneshot(root_request(root_rotation::ROTATE_PATH, Some(token), Some("admin"), body))
            .await
            .unwrap();
        assert_eq!(again.status(), StatusCode::CONFLICT);
        let bytes = axum::body::to_bytes(again.into_body(), 1024 * 1024).await.unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("The regional root is at epoch 2, not 1"), "{text}");
        assert_eq!(pki.root_ca().await.unwrap().epoch, 2, "rotated twice");

        let live = accepting
            .clone()
            .oneshot(root_request(root_rotation::RETIRE_PATH, Some(token), Some("admin"), r#"{"epoch":2}"#))
            .await
            .unwrap();
        assert_eq!(live.status(), StatusCode::CONFLICT, "the live root retired");
        let old = accepting
            .oneshot(root_request(root_rotation::RETIRE_PATH, Some(token), Some("admin"), r#"{"epoch":1}"#))
            .await
            .unwrap();
        assert_eq!(old.status(), StatusCode::OK);
    }

    /// A tenant's own user or client is refused once its CA has left two
    /// retired keys in OKMS (2026-10-07) - before any audit entry: the audit
    /// double here refuses every entry, and the answer is still 409, not 503 -
    /// while an administrator passes the bound and still needs its entry.
    /// Nothing rotates in any of them.
    #[tokio::test]
    async fn a_tenant_caller_is_refused_once_two_retired_keys_are_left_and_an_administrator_is_not() {
        let token = "0123456789abcdef0123456789abcdef";
        let (app, pki) = {
            let _guard = crate::testutil::EnvGuard::api_gw_token(token);
            rotation_app(&AuditClient::refuse_all())
        };
        let tenant = Uuid::from_u128(0x7e);
        pki.tenant_ca(tenant).await.expect("the tenant's first CA");
        for mode in [
            ca_rotation::RotationMode::Planned,
            ca_rotation::RotationMode::Compromise,
        ] {
            let plan = pki.plan_rotation(tenant).await.unwrap();
            pki.rotate(&plan, mode, plan.previous.epoch, "ops-1").await.expect("rotated");
        }
        let ask = |actor: &str| {
            rotation_request_by(Some(token), Some(tenant), actor, r#"{"mode":"compromise","from_epoch":3}"#)
        };

        for actor in ["user", "client"] {
            let refused = app.clone().oneshot(ask(actor)).await.unwrap();
            assert_eq!(refused.status(), StatusCode::CONFLICT, "{actor} left a third retired key");
        }
        let admin = app.oneshot(ask("admin")).await.unwrap();
        assert_eq!(
            admin.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "an administrator was bounded, or rotated without its entry"
        );
        assert_eq!(pki.tenant_ca(tenant).await.unwrap().epoch, 3, "a refused rotation rotated");
    }

    /// The same request sent twice - a retry after a 502 that hid the
    /// first one's commit - rotates once (2026-10-07). The retry, served by a
    /// replica whose audit double refuses every entry, names an epoch the
    /// live CA has left: 409 naming the epoch in force - not the 503 of a
    /// refused entry, so it was refused before any - and the live CA is the
    /// first rotation's. A body without `from_epoch` is not a rotation
    /// request at all. The transaction's own check is `live_matches`'s test
    /// and the database test of `pg_stores`.
    ///
    /// To watch it fail: drop the plan's epoch check from
    /// `rotate_ca_handler`.
    #[tokio::test]
    async fn the_same_rotation_request_sent_twice_rotates_once() {
        let token = "0123456789abcdef0123456789abcdef";
        let (app, refusing, pki) = {
            let _guard = crate::testutil::EnvGuard::api_gw_token(token);
            let kms = Arc::new(MockKmsClient::new());
            let pki = Arc::new(PkiManager::new(
                Arc::clone(&kms),
                Arc::new(crate::pki::InMemoryCaStore::new()),
                "test-region".to_owned(),
                86400,
            ));
            let app = rotation_app_over(&AuditClient::accept_all(), &kms, &pki);
            let refusing = rotation_app_over(&AuditClient::refuse_all(), &kms, &pki);
            (app, refusing, pki)
        };
        let tenant = Uuid::from_u128(0x7e);
        pki.tenant_ca(tenant).await.expect("the tenant's first CA");
        let body = r#"{"mode":"compromise","from_epoch":1}"#;

        let first = app.oneshot(rotation_request(Some(token), Some(tenant), body)).await.unwrap();
        assert_eq!(first.status(), StatusCode::OK);
        let rotated = pki.tenant_ca(tenant).await.unwrap();
        assert_eq!(rotated.epoch, 2);

        let again = refusing.clone().oneshot(rotation_request(Some(token), Some(tenant), body)).await.unwrap();
        assert_eq!(again.status(), StatusCode::CONFLICT, "the retry rotated a second time");
        let bytes = axum::body::to_bytes(again.into_body(), 64 * 1024).await.unwrap();
        let refused: ErrorResponse = serde_json::from_slice(&bytes).expect("an error body");
        assert_eq!(refused.error_code, OccamErrorCode::ValidationFailed);
        assert_eq!(refused.message, ca_rotation::epoch_refusal(1, 2));
        let live = pki.tenant_ca(tenant).await.unwrap();
        assert_eq!((live.id, live.epoch), (rotated.id, 2), "the refused retry moved the CA");

        let without = refusing
            .oneshot(rotation_request(Some(token), Some(tenant), r#"{"mode":"compromise"}"#))
            .await
            .unwrap();
        assert!(without.status().is_client_error(), "a request without from_epoch: {}", without.status());
        assert_eq!(pki.tenant_ca(tenant).await.unwrap().epoch, 2);
    }

    #[test]
    fn test_hex_encode_roundtrip() {
        // 32 bytes (a SHA-256 value) and 48 (SEV-SNP, TDX), both whole.
        for len in [32_usize, 48] {
            let mut data = vec![0u8; len];
            data[0] = 0xAB;
            data[len - 1] = 0xCD;

            let hex = Measurement::from_bytes(&data).unwrap().to_hex();
            assert_eq!(hex.len(), 2 * len);

            let parsed = parse_mrenclave_hex(&hex)
                .ok()
                .expect("valid hex should parse");
            assert_eq!(parsed.as_bytes(), &data[..]);
        }
    }

    #[test]
    fn test_parse_mrenclave_hex_invalid_length() {
        assert!(parse_mrenclave_hex("abcdef").is_err());
        // Neither 64 nor 96: refused, not cut or padded.
        for n in [62_usize, 66, 94, 98, 128] {
            assert!(parse_mrenclave_hex(&"ab".repeat(n / 2)).is_err(), "{n} hex characters");
        }
    }

    #[test]
    fn test_parse_mrenclave_hex_invalid_chars() {
        let bad = "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz";
        let result = parse_mrenclave_hex(bad);
        assert!(result.is_err());
    }

    #[test]
    fn test_sanitized_message_never_leaks_details() {
        // Verify that all error codes produce a generic, safe message.
        let codes = [
            OccamErrorCode::MalformedQuote,
            OccamErrorCode::AlreadyEnrolled,
            OccamErrorCode::MrenclaveNotWhitelisted,
            OccamErrorCode::TenantMismatch,
            OccamErrorCode::KmsUnavailable,
            OccamErrorCode::EnclaveNotFound,
            OccamErrorCode::AuditUnavailable,
            OccamErrorCode::PolicyRetired,
            OccamErrorCode::EnrolmentCredentialRefused,
            OccamErrorCode::TcbNonCompliant,
        ];
        for code in codes {
            let msg = sanitized_message(code);
            // Must not contain internal details.
            assert!(!msg.contains("pki_ca_"));
            assert!(!msg.contains("MRENCLAVE"));
            assert!(!msg.contains("stack"));
        }
    }
}
