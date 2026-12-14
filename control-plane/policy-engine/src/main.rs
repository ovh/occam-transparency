//! # oCCAM Policy Engine
//!
//! Manages CRUD for attestation policies and evaluates them against
//! enclave verification results. This service is the policy decision
//! point in the oCCAM Control Plane.
//!
//! ## REST Endpoints
//!
//! | Method | Path                                | Description                    |
//! |--------|-------------------------------------|--------------------------------|
//! | GET    | `/api/v1/policies`                  | List policies (tenant-scoped)  |
//! | POST   | `/api/v1/policies`                  | Create policy                  |
//! | GET    | `/api/v1/policies/:id`             | Get policy detail              |
//! | PUT    | `/api/v1/policies/:id`             | Update policy                  |
//! | DELETE | `/api/v1/policies/:id`             | Delete policy                  |
//! | POST   | `/api/v1/policies/:id/validate`    | Dry-run against an enclave     |
//!
//! ## Security
//!
//! - MRENCLAVE whitelists are stored encrypted (AES-256-GCM via KMS tenant key)
//! - `tenant_id` is extracted from middleware, never from the client
//! - No sensitive data (MRENCLAVE, keys, internal errors) in API responses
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
#![allow(dead_code)]

mod dry_run;
mod gpu_policy;
mod pg_store;
mod policy;
mod refusals;

use std::sync::Arc;

use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use occam_shared::kms_client::{KmsClient, OvhKmsClient};
use occam_shared::types::PolicyEvaluationRequest;
use occam_shared::{ErrorResponse, OccamErrorCode, PolicyError};
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

use crate::dry_run::{DryRunRequest, DryRunResponse};
use crate::pg_store::PgPolicyStore;
use crate::policy::{PolicyDetail, PolicySummary};

// =============================================================================
// Application state
// =============================================================================

/// Shared application state, accessible from all route handlers.
struct AppState {
    /// The PostgreSQL-backed policy store.
    store: PgPolicyStore,
    /// The highest signed policy-set epoch accepted per tenant, raised at
    /// start to the floors recorded in the database
    /// (`pg_store::seed_epoch_floor`, 2026-10-06), then by every set this
    /// process admits. See `occam_shared::policy_set::EpochFloor`.
    epoch_floor: occam_shared::policy_set::EpochFloor,
}

// =============================================================================
// Tenant extraction - middleware placeholder
// =============================================================================

/// Extracts the tenant ID from the `X-Tenant-Id` header.
fn extract_tenant_id(
    headers: &axum::http::HeaderMap,
) -> Result<Uuid, (StatusCode, Json<ErrorResponse>)> {
    let header_value = headers
        .get("X-Tenant-Id")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            let err = ErrorResponse {
                error_code: OccamErrorCode::TenantMismatch,
                message: "Missing tenant context".to_owned(),
                request_id: Uuid::new_v4(),
            };
            (StatusCode::UNAUTHORIZED, Json(err))
        })?;

    Uuid::parse_str(header_value).map_err(|_| {
        let err = ErrorResponse {
            error_code: OccamErrorCode::TenantMismatch,
            message: "Invalid tenant context".to_owned(),
            request_id: Uuid::new_v4(),
        };
        (StatusCode::BAD_REQUEST, Json(err))
    })
}

// =============================================================================
// Error conversion
// =============================================================================

/// Converts a `PolicyError` to an Axum HTTP response.
// By value for the same reason as `kms_to_policy_error`: all nine call sites
// are `map_err`, which passes the error by value.
#[allow(clippy::needless_pass_by_value)]
fn policy_error_to_response(err: PolicyError) -> (StatusCode, Json<ErrorResponse>) {
    let request_id = Uuid::new_v4();

    tracing::warn!(
        request_id = %request_id,
        error = %err,
        "Policy operation failed"
    );

    let (status, code, message) = match &err {
        // The typed errors carried in `Internal` (`refusals`), first: an
        // OKMS outage, and a database that did not answer while the signed
        // set was read (2026-10-06), are a 503 the caller retries, never a
        // verdict; a write to a retired policy is the 409 api-gw gives
        // (2026-10-05).
        PolicyError::Internal(_) if refusals::is_okms_unavailable(&err) => (
            StatusCode::SERVICE_UNAVAILABLE,
            OccamErrorCode::KmsUnavailable,
            refusals::OKMS_UNAVAILABLE_MESSAGE.to_owned(),
        ),
        PolicyError::Internal(_) if refusals::is_database_unavailable(&err) => (
            StatusCode::SERVICE_UNAVAILABLE,
            OccamErrorCode::KmsUnavailable,
            refusals::DATABASE_UNAVAILABLE_MESSAGE.to_owned(),
        ),
        PolicyError::Internal(_) if refusals::retired_reason(&err).is_some() => (
            StatusCode::CONFLICT,
            OccamErrorCode::PolicyRetired,
            refusals::retired_reason(&err).unwrap_or_default(),
        ),
        PolicyError::NotFound { .. } => (
            StatusCode::NOT_FOUND,
            OccamErrorCode::EnclaveNotFound,
            "Policy not found".to_owned(),
        ),
        PolicyError::ValidationFailed { reason } => (
            StatusCode::BAD_REQUEST,
            OccamErrorCode::PolicyViolation,
            reason.clone(),
        ),
        PolicyError::NameConflict => (
            StatusCode::CONFLICT,
            OccamErrorCode::PolicyViolation,
            "A policy with this name already exists".to_owned(),
        ),
        PolicyError::DatabaseError(_) | PolicyError::Internal(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            OccamErrorCode::KmsUnavailable,
            "Internal service error".to_owned(),
        ),
        PolicyError::RegoEvaluation(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            OccamErrorCode::PolicyViolation,
            "Policy evaluation error".to_owned(),
        ),
    };

    (
        status,
        Json(ErrorResponse {
            error_code: code,
            message,
            request_id,
        }),
    )
}

// =============================================================================
// Route handlers
// =============================================================================

/// `GET /api/v1/policies` - List all policies for the authenticated tenant.
async fn list_policies(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<impl IntoResponse, (StatusCode, Json<ErrorResponse>)> {
    let tenant_id = extract_tenant_id(&headers)?;
    let policies: Vec<PolicySummary> = state.store.list(tenant_id).await.map_err(policy_error_to_response)?;

    tracing::debug!(
        tenant_id = %tenant_id,
        count = policies.len(),
        "Listed policies"
    );

    Ok(Json(policies))
}

/// `GET /api/v1/policies/:id` - Get a single policy's detail.
async fn get_policy(
    State(state): State<Arc<AppState>>,
    Path(policy_id): Path<Uuid>,
    headers: axum::http::HeaderMap,
) -> Result<impl IntoResponse, (StatusCode, Json<ErrorResponse>)> {
    let tenant_id = extract_tenant_id(&headers)?;
    let detail: PolicyDetail = state
        .store
        .get(tenant_id, policy_id)
        .await
        .map_err(policy_error_to_response)?;

    Ok(Json(detail))
}

/// `POST /api/v1/policies/:id/validate` - Dry-run policy validation.
async fn validate_policy(
    State(state): State<Arc<AppState>>,
    Path(policy_id): Path<Uuid>,
    headers: axum::http::HeaderMap,
    Json(request): Json<DryRunRequest>,
) -> Result<impl IntoResponse, (StatusCode, Json<ErrorResponse>)> {
    let tenant_id = extract_tenant_id(&headers)?;
    let response: DryRunResponse =
        dry_run::execute_dry_run(&state.store, tenant_id, policy_id, &request)
            .await
            .map_err(policy_error_to_response)?;

    Ok(Json(response))
}

/// `POST /api/v1/policies/:id/evaluate` - evaluate a verification result.
///
/// This is the route that made `policy-engine` reachable. Until 2026-09-06
/// the service exposed CRUD over policies and nothing that applied one:
/// `evaluate` existed, was the best-tested code in the repository, and had no
/// caller. Whitelists, TCB policy and GPU constraints were therefore never
/// applied to a real attestation.
///
/// Called by `api-gw` on the attestation path, with the tenant in
/// `X-Tenant-Id` and the Control-Plane bearer token on the request.
async fn evaluate_policy(
    State(state): State<Arc<AppState>>,
    Path(policy_id): Path<Uuid>,
    headers: axum::http::HeaderMap,
    Json(request): Json<PolicyEvaluationRequest>,
) -> Result<impl IntoResponse, (StatusCode, Json<ErrorResponse>)> {
    let tenant_id = extract_tenant_id(&headers)?;

    let result = verification_result(&request, parse_measurement(&request.mrenclave_hex)?)?;

    let outcome = state
        .store
        .evaluate(tenant_id, policy_id, &result)
        .await
        .map_err(policy_error_to_response)?;

    // The reason, not just the verdict. `evaluate` computes one for every
    // refusal and this line printed only `pass`, so the single fact an
    // operator needs - which check said no - existed in the HTTP response and
    // in no log on either side of it.
    tracing::info!(
        tenant_id = %tenant_id,
        policy_id = %policy_id,
        pass = outcome.pass,
        reason = outcome.fail_reason.as_deref().unwrap_or("-"),
        "Policy evaluated"
    );
    Ok(Json(outcome))
}

/// `POST /api/v1/policies/signed-evaluate` - decide under the tenant's
/// SIGNED policy set, or say the tenant has none.
///
/// Phase 3, piece A. The policy is not the one `enclaves.policy_id` names -
/// that column is the operator's to write - but the one, in the set the tenant
/// signed, whose MRENCLAVE whitelist lists the measurement from the verified
/// quote. No signed set, a signature that does not verify, an epoch older than
/// one already accepted - below the floor recorded in the database, which the
/// load checks (2026-10-06), or the one this process holds - no policy listing
/// the measurement or two of them: a refusal, with the reason.
///
/// A tenant with no registered key answers `mode: unsigned`, and the caller
/// keeps its previous rule, saying so in the result - unless this process
/// holds an epoch floor for it (S-KCHAINERASE, the core security audit of
/// 2026-12-12): that tenant signed, its key chain was erased from the
/// database, and the attestation is refused. And a set other than the one
/// this process accepted at the same epoch is refused (S-FLOOREQ, the same
/// day): `EpochFloor::admit_set`.
///
/// The policy judged is the verified one (`PgPolicyStore::evaluate_signed`,
/// S-EVALROW, the security assessment of 2026-11-10): every rule comes from
/// the `SignablePolicy` selected in the set whose signature verified, none
/// from the `policies` row, which whoever holds PostgreSQL can make answer
/// otherwise to a second `SELECT`. Until that day this route judged a row
/// `evaluate` read again, guarded only by a second load afterwards. That
/// second load stays: the set is verified again after the evaluation, and the
/// decision stands only if the epoch and the policy's digest are unchanged,
/// so no verdict is signed under a set no longer in force.
#[allow(clippy::too_many_lines, reason = "one decision in order: key, floor, set, policy, verdict, the second load")]
async fn signed_evaluate(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<PolicyEvaluationRequest>,
) -> Result<impl IntoResponse, (StatusCode, Json<ErrorResponse>)> {
    use occam_shared::policy_set::{policy_digest, select, set_digest, SignablePolicy};
    use occam_shared::policy_set_store::{key_thumbprint, load_verified, LoadError};
    use occam_shared::types::{SignedPolicyClaim, SignedPolicyMode, SignedPolicyOutcome};

    let tenant_id = extract_tenant_id(&headers)?;
    // The facts first, so that a malformed request (its GPU part included,
    // lot B300-13b) is a 400 before anything is loaded.
    let result = verification_result(&request, parse_measurement(&request.mrenclave_hex)?)?;
    let pool = state.store.pool();
    let kms = state.store.kms();
    let region = occam_shared::tenant_region::lookup(pool, tenant_id)
        .await
        .map_err(|_| policy_error_to_response(refusals::database_unavailable()))?
        .unwrap_or_default();

    let refuse = |reason: String| {
        tracing::warn!(tenant_id = %tenant_id, %reason, "signed policy refused the attestation");
        Json(SignedPolicyOutcome {
            mode: SignedPolicyMode::Signed,
            pass: false,
            fail_reason: Some(reason),
            policy: None,
            posture_compliance: None,
            attestation_ttl_secs: None,
        })
    };

    let set = match load_verified(pool, kms, tenant_id, &region).await {
        Ok(set) => set,
        Err(LoadError::NoKey) => {
            // A tenant this process holds a floor for signed: no key is its
            // chain erased from the database, never a tenant that signs
            // nothing (S-KCHAINERASE, 2026-12-12).
            if let Err(e) = state.epoch_floor.refuse_keyless(tenant_id) {
                return Ok(refuse(e.to_string()));
            }
            return Ok(Json(SignedPolicyOutcome {
                mode: SignedPolicyMode::Unsigned,
                pass: false,
                fail_reason: None,
                policy: None,
                posture_compliance: None,
                attestation_ttl_secs: None,
            }));
        }
        // OKMS (2026-10-05) or the database (2026-10-06) did not answer: a
        // 503 for the caller to retry, not a refusal that would mark the
        // enclave stale.
        Err(e) => return Ok(refuse(load_refusal(&e).map_err(policy_error_to_response)?)),
    };
    let plain: Vec<SignablePolicy> = set.policies.iter().map(|(_, p)| p.clone()).collect();
    // The floor remembers which set it accepted at its epoch, and refuses
    // another one signed at the same epoch (S-FLOOREQ, 2026-12-12).
    let admitted = set_digest(tenant_id, set.epoch, &plain)
        .and_then(|signed| state.epoch_floor.admit_set(tenant_id, set.epoch, signed));
    if let Err(e) = admitted {
        return Ok(refuse(e.to_string()));
    }
    let chosen = match select(&plain, &result.mrenclave) {
        Ok(p) => p.clone(),
        Err(e) => return Ok(refuse(e.to_string())),
    };
    let Some(policy_id) = set
        .policies
        .iter()
        .find(|(_, p)| p.name == chosen.name)
        .map(|(id, _)| *id)
    else {
        return Ok(refuse("the selected policy has no stored id".to_owned()));
    };
    let digest = match policy_digest(&chosen) {
        Ok(d) => d,
        Err(e) => return Ok(refuse(e.to_string())),
    };

    // The policy judged is `chosen`, the one the tenant signed, every rule
    // read from it (S-EVALROW, 2026-11-10): never the `policies` row read
    // again, which the operator holds.
    let outcome = state
        .store
        .evaluate_signed(tenant_id, policy_id, &chosen, &result)
        .await
        .map_err(policy_error_to_response)?;

    // The set in force must still be the one this decision rests on: a set
    // the tenant signed again meanwhile withholds the decision. Since
    // S-EVALROW this is no longer what keeps a swapped row from being
    // judged (nothing judged comes from the row); it keeps the guest from
    // signing a verdict under a set no longer in force.
    if !still_signed(pool, kms, tenant_id, &region, set.epoch, policy_id, digest)
        .await
        .map_err(policy_error_to_response)?
    {
        return Ok(refuse(
            "the signed policy changed while it was being evaluated; decision withheld".to_owned(),
        ));
    }

    // The lifetime the tenant signed, from `chosen` like every rule judged
    // (S-EVALROW2, 2026-12-12): api-gw issues the result with it rather than
    // with the `policies` row read again.
    let attestation_ttl_secs = Some(chosen.attestation_ttl_secs);
    let claim = SignedPolicyClaim {
        id: policy_id,
        name: chosen.name,
        digest: crate::dry_run::hex_encode(&digest),
        set_epoch: set.epoch,
        signer: key_thumbprint(&set.public_key).unwrap_or_default(),
    };
    tracing::info!(
        tenant_id = %tenant_id,
        policy = %claim.name,
        digest = %claim.digest,
        set_epoch = claim.set_epoch,
        pass = outcome.pass,
        reason = outcome.fail_reason.as_deref().unwrap_or("-"),
        "Signed policy evaluated"
    );
    Ok(Json(SignedPolicyOutcome {
        mode: SignedPolicyMode::Signed,
        pass: outcome.pass,
        fail_reason: outcome.fail_reason,
        policy: Some(claim),
        posture_compliance: outcome.posture_compliance,
        attestation_ttl_secs,
    }))
}

/// The facts both evaluation routes judge, from the request and its
/// already-parsed MRENCLAVE. One builder, so the signed and the legacy route
/// cannot read the request differently.
///
/// The GPUs are the request's (lot B300-13b): the verifier's appraisal of
/// each GPU it accepted, which api-gw carries, held to its shape first
/// ([`gpu_part_problem`], a 400) and converted by `gpu_policy::facts_of`, the
/// one conversion. None for a CPU type and for a composite's CPU-only result.
/// Until that lot this built an empty list whatever the request, so a
/// required GPU part refused every composite and a constrained one passed
/// every result.
fn verification_result(
    request: &PolicyEvaluationRequest,
    mrenclave: occam_shared::Measurement,
) -> Result<crate::policy::VerificationResult, (StatusCode, Json<ErrorResponse>)> {
    if let Some(problem) = gpu_part_problem(request) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error_code: OccamErrorCode::ValidationFailed,
                message: problem.to_owned(),
                request_id: Uuid::new_v4(),
            }),
        ));
    }
    Ok(crate::policy::VerificationResult {
        tee_type: request.tee_type,
        mrenclave,
        mrsigner: parse_measurement(&request.mrsigner_hex)?,
        isvsvn: request.isvsvn,
        tcb_status: request.tcb_status,
        gpu_facts: request.gpus.as_deref().map_or_else(Vec::new, gpu_policy::facts_of),
        // The result's posture as api-gw carried it (TCB-POSTURE P8): judged
        // only by a policy that requires one.
        tcb_posture: request.tcb_posture.clone(),
    })
}

/// What is wrong with the request's GPU part, if anything (lot B300-13b): a
/// list given but empty, given under a type that is not composite, longer
/// than an attestation's evidence (`gpu_evidence::MAX_EVIDENCES`), or naming
/// one index twice. api-gw writes none of these (`composite_part` holds the
/// verifier's GPUs to the evidence sent, which `gpu_evidence::check` bounded);
/// they are refused here because a request that carries one was not built by
/// it. An error message, never a policy's `fail_reason`.
fn gpu_part_problem(request: &PolicyEvaluationRequest) -> Option<&'static str> {
    let gpus = request.gpus.as_ref()?;
    if gpus.is_empty() {
        return Some("gpus, when present, names at least one GPU");
    }
    if !occam_shared::gpu_evidence::COMPOSITES.contains(&request.tee_type) {
        return Some("gpus is accepted only under a composite TEE type");
    }
    if gpus.len() > occam_shared::gpu_evidence::MAX_EVIDENCES {
        return Some("gpus names more GPUs than an attestation carries");
    }
    let mut seen = [false; 256];
    for gpu in gpus {
        if std::mem::replace(&mut seen[usize::from(gpu.index)], true) {
            return Some("gpus names one GPU index twice");
        }
    }
    None
}

/// The refusal a signed set that could not be loaded gives, or - OKMS or the
/// database unavailable - the error of a transient fault, answered 503.
///
/// `LoadError::is_transient` is the one test of that distinction
/// (`occam_shared::policy_set_store`). Until 2026-10-05 every load error was
/// a `pass: false` here, and an OKMS 429 marked a healthy enclave `stale`.
/// Until 2026-10-06 a database that did not answer still did: the first
/// statement of every load reads the recorded epoch floor beside the
/// signature, and a new build serving before the schema replay had created
/// that table refused every signing tenant (review of 2026-10-06).
fn load_refusal(e: &occam_shared::policy_set_store::LoadError) -> Result<String, PolicyError> {
    if e.is_kms_unavailable() {
        tracing::warn!(error = %e, "signed policy set not loaded: OKMS unavailable; answering 503");
        return Err(refusals::okms_unavailable());
    }
    if e.is_transient() {
        tracing::warn!(error = %e, "signed policy set not loaded: the database did not answer; answering 503");
        return Err(refusals::database_unavailable());
    }
    Ok(e.to_string())
}

/// Whether the tenant's signed set still verifies at `epoch` and still holds
/// `policy_id` with exactly `digest` - the second verification
/// `signed_evaluate` makes after evaluating, so that a set signed again or
/// rolled in between withholds the decision. The policy judged is the one the
/// first load verified (S-EVALROW), so this no longer stands between a
/// swapped row and a verdict: nothing judged is read from the row.
///
/// # Errors
///
/// OKMS or the database unavailable on the second load: a 503, as on the
/// first - not "changed", which would be a refusal.
async fn still_signed(
    pool: &sqlx::PgPool,
    kms: &dyn KmsClient,
    tenant_id: Uuid,
    region: &str,
    epoch: i64,
    policy_id: Uuid,
    digest: [u8; 32],
) -> Result<bool, PolicyError> {
    use occam_shared::policy_set::policy_digest;
    match occam_shared::policy_set_store::load_verified(pool, kms, tenant_id, region).await {
        Ok(again) => Ok(again.epoch == epoch
            && again
                .policies
                .iter()
                .any(|(id, p)| *id == policy_id && policy_digest(p).ok() == Some(digest))),
        Err(e) => load_refusal(&e).map(|_| false),
    }
}

/// Decode a measurement from hex: 64 hex characters (SHA-256, 32 bytes) or 96
/// (SHA-384, SEV-SNP and TDX), whole - `occam_shared::Measurement`, whose
/// length is part of its value. Anything else is refused: a 48-byte digest is
/// never cut to 32 here or anywhere downstream, so it can only ever equal a
/// 48-byte whitelist entry.
fn parse_measurement(
    hex: &str,
) -> Result<occam_shared::Measurement, (StatusCode, Json<ErrorResponse>)> {
    occam_shared::Measurement::from_hex(hex).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error_code: OccamErrorCode::MalformedQuote,
                message: format!(
                    "measurement must be 64 or 96 hex characters (a 32- or 48-byte digest): {e}"
                ),
                request_id: Uuid::new_v4(),
            }),
        )
    })
}

/// `GET /healthz` - liveness: the process is running and serving.
///
/// Deliberately checks nothing else: a liveness probe that fails on a
/// database outage gets the pod restarted, which does not bring the database
/// back.
async fn health_check() -> impl IntoResponse {
    StatusCode::OK
}

/// How long `/readyz` waits for `SELECT 1` before answering 503.
///
/// Under the kubelet's default one-second probe timeout, so a database that
/// hangs rather than refuses is reported by this handler, with a log line,
/// instead of by the kubelet giving up on a request that never answered.
/// Without it the pool's own ten-second `acquire_timeout` would decide.
const READYZ_DB_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(800);

/// `GET /readyz` - can this replica read and write policies?
///
/// Routed to [`health_check`] until 2026-09-28, so it was a constant 200: a
/// replica whose database was unreachable was sent traffic, and every
/// policy read, write and signed evaluation it received failed.
///
/// Checks the database, through the pool the store itself uses. OKMS is not
/// probed, for the reason api-gw gives: an OKMS blip would take every
/// replica out of service at once, and the routes that need it already fail
/// closed.
async fn readyz(State(state): State<Arc<AppState>>) -> StatusCode {
    database_ready(state.store.pool()).await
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
                timeout = ?READYZ_DB_TIMEOUT,
                "readiness: database did not answer in time"
            );
            StatusCode::SERVICE_UNAVAILABLE
        }
    }
}

// =============================================================================
// Router construction
// =============================================================================

/// Builds the Axum router with all policy-engine routes.
/// No policy is written here (2026-10-05): api-gw writes policies, each with
/// its audit entry and under the signed-set guard, and the `POST`, `PUT` and
/// `DELETE` this router carried wrote none, for anything holding the
/// internal token, while nothing in the product called them.
///
/// SECURITY: every route except the health probes requires the
/// Control-Plane bearer token. This service takes its tenant from an
/// `X-Tenant-Id` header, so without the token its MRENCLAVE and MRSIGNER
/// whitelists - the values that decide whether an attestation passes - were
/// rewritable by anything able to talk to the pod.
fn build_router(state: Arc<AppState>, accept: occam_shared::internal_auth::AcceptList) -> Router {
    // Health probes stay open: kubelet cannot present a bearer token.
    let public = Router::new()
        .route("/healthz", get(health_check))
        .route("/readyz", get(readyz))
        .route("/metrics", get(occam_shared::metrics::metrics_handler));

    let protected = Router::new()
        .route("/api/v1/policies", get(list_policies))
        .route("/api/v1/policies/{id}", get(get_policy))
        .route("/api/v1/policies/{id}/validate", post(validate_policy))
        .route("/api/v1/policies/{id}/evaluate", post(evaluate_policy))
        .route("/api/v1/policies/signed-evaluate", post(signed_evaluate))
        .layer(axum::middleware::from_fn_with_state(
            accept,
            occam_shared::internal_auth::require_internal_token,
        ));

    public.merge(protected).with_state(state)
}

// =============================================================================
// Entry point
// =============================================================================

#[tokio::main]
async fn main() {
    occam_shared::tls_provider::install_process_default();
    // Initialize structured logging.
    occam_shared::telemetry::init_telemetry("occam_policy_engine");

    let bind_addr = std::env::var("BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8445".to_owned());
    // No default. It names every regional and tenant key, and a default of
    // "GRA" provisioned REGION_gra_* keys in OKMS on 2026-09-23. `main`
    // returns `()` here, so exit explicitly, as for the token and KMS below.
    let region = match occam_shared::region::from_env() {
        Ok(r) => r,
        Err(e) => {
            tracing::error!("{e}");
            std::process::exit(1);
        }
    };

    tracing::info!(
        bind_addr = %bind_addr,
        "Starting oCCAM Policy Engine"
    );

    // ── database ────────────────────────────────────────────────────────
    // Its own role since S-DBROLES (2026-11-13): occam_shared::service_identity.
    let database_url = occam_shared::service_identity::database_url(occam_shared::service_identity::Service::PolicyEngine);

    // The server is verified (S-DEPLOYPW, 2026-11-18): verify-full against
    // the CA file OCCAM_DB_CA_CERT names, whatever sslmode the URL carries,
    // and no pool without that file; see `occam_shared::db_session`.
    // The search path is pinned at connection (2026-10-07, S-SPATH): the
    // application role owns the database and could put a schema of its own
    // ahead of `public`; see `occam_shared::db_session`.
    let connect_opts = occam_shared::db_session::connect_options(&database_url)
        .expect("Invalid database URL");

    tracing::info!(host = %connect_opts.get_host(), "Connecting to database...");
    let db = PgPoolOptions::new()
        .max_connections(10)
        .acquire_timeout(std::time::Duration::from_secs(10))
        .connect_with(connect_opts)
        .await
        .expect("Failed to connect to database");
    tracing::info!("database pool ready");

    // SECURITY: refuse to start without the Control-Plane token. Without
    // it, this service's MRENCLAVE and MRSIGNER whitelists are rewritable
    // by anything able to talk to the pod. `main` here returns `()`, so
    // exit explicitly rather than panicking.
    if occam_shared::internal_auth::internal_token().is_none() {
        tracing::error!("{}", occam_shared::internal_auth::MISSING_TOKEN_MESSAGE);
        std::process::exit(1);
    }
    // S-DBROLES (2026-11-13): this service's callers' tokens, by their
    // SHA-256, one variable per caller (occam_shared::internal_auth); none
    // accepted, no start.
    let accept = match occam_shared::internal_auth::AcceptList::from_env(
        occam_shared::service_identity::Service::PolicyEngine,
    ) {
        Ok(a) => a,
        Err(e) => {
            tracing::error!("{e}");
            std::process::exit(1);
        },
    };
    tracing::info!(callers = ?accept.callers(), "internal callers accepted");

    // ── KMS client ──────────────────────────────────────────────────────
    // SECURITY: no fallback. Without OKMS the MRENCLAVE and MRSIGNER
    // whitelists this service stores - the values that decide whether an
    // attestation passes - would be written in plaintext.
    //
    // `main` here returns `()`, so exit explicitly rather than panicking:
    // this is an operator configuration error and a backtrace would only
    // obscure the message.
    let Ok(kms_endpoint) = std::env::var("KMS_ENDPOINT") else {
        tracing::error!("{}", occam_shared::kms_client::MISSING_KMS_MESSAGE);
        std::process::exit(1);
    };
    let kms: Arc<dyn KmsClient> =
        Arc::new(OvhKmsClient::new(&kms_endpoint, &region).expect("Failed to create KMS client"));

    let state = Arc::new(AppState {
        store: PgPolicyStore::new(db, kms),
        epoch_floor: occam_shared::policy_set::EpochFloor::default(),
    });

    // The floor a restart used to forget, raised from the database before
    // the first request (2026-10-06): a rollback written while this process
    // was down is refused from its first evaluation.
    pg_store::seed_epoch_floor(&state.store, &state.epoch_floor).await;

    // The policies still holding their MRSIGNER whitelist in the clear
    // (`whitelist_format` 1, written before 2026-09-10), sealed under their
    // tenant's key, once per start and never fatally (2026-09-28). The lists
    // do not change, so neither does any signed policy digest. See
    // `pg_store::reseal_at_startup`.
    let reseal_state = Arc::clone(&state);
    tokio::spawn(async move {
        pg_store::reseal_at_startup(
            &reseal_state.store,
            occam_shared::audit_client::AuditClient::in_cluster(),
        )
        .await;
    });

    let app = build_router(state, accept);

    let bind_addr: std::net::SocketAddr = bind_addr.parse().expect("Invalid bind address");

    occam_shared::tls::serve_tls(bind_addr, app)
        .await
        .expect("Server error");
}

// =============================================================================
// Integration-style tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{CreatePolicyRequest, PolicyStore, UpdatePolicyRequest};
    // Not re-exported by `use super::*` any more: MockKmsClient left the
    // production import when the mock KMS was removed from the product
    // (542fabc), and is now behind occam-shared's `test-mocks` feature,
    // enabled for this crate through [dev-dependencies].
    use axum::body::Body;
    use axum::http::{self, Request};
    use http_body_util::BodyExt;
    use occam_shared::kms_client::MockKmsClient;
    use tower::ServiceExt;

    /// Builds a test router with an in-memory store (for unit tests).
    fn test_app() -> Router {
        // Tests still use the in-memory store.
        let state = Arc::new(InMemoryAppState {
            store: PolicyStore::new(MockKmsClient::new()),
        });
        build_test_router(state)
    }

    struct InMemoryAppState {
        store: PolicyStore<MockKmsClient>,
    }

    fn build_test_router(state: Arc<InMemoryAppState>) -> Router {
        Router::new()
            .route("/healthz", get(health_check))
            .route(
                "/api/v1/policies",
                get(test_list_policies).post(test_create_policy),
            )
            .route(
                "/api/v1/policies/{id}",
                get(test_get_policy)
                    .put(test_update_policy)
                    .delete(test_delete_policy),
            )
            .with_state(state)
    }

    async fn test_list_policies(
        State(state): State<Arc<InMemoryAppState>>,
        headers: axum::http::HeaderMap,
    ) -> Result<impl IntoResponse, (StatusCode, Json<ErrorResponse>)> {
        let tenant_id = extract_tenant_id(&headers)?;
        let policies: Vec<PolicySummary> = state.store.list(tenant_id).await;
        Ok(Json(policies))
    }

    async fn test_create_policy(
        State(state): State<Arc<InMemoryAppState>>,
        headers: axum::http::HeaderMap,
        Json(request): Json<CreatePolicyRequest>,
    ) -> Result<impl IntoResponse, (StatusCode, Json<ErrorResponse>)> {
        let tenant_id = extract_tenant_id(&headers)?;
        let stored = state
            .store
            .create(tenant_id, &request)
            .await
            .map_err(policy_error_to_response)?;
        let summary = PolicySummary {
            id: stored.id,
            name: stored.name,
            tee_types: stored.tee_types,
            tcb_policy: stored.tcb_policy,
            has_gpu_policy: stored.gpu_policy.is_some(),
            created_at: stored.created_at,
            updated_at: stored.updated_at,
        };
        Ok((StatusCode::CREATED, Json(summary)))
    }

    async fn test_get_policy(
        State(state): State<Arc<InMemoryAppState>>,
        Path(policy_id): Path<Uuid>,
        headers: axum::http::HeaderMap,
    ) -> Result<impl IntoResponse, (StatusCode, Json<ErrorResponse>)> {
        let tenant_id = extract_tenant_id(&headers)?;
        let detail: PolicyDetail = state
            .store
            .get(tenant_id, policy_id)
            .await
            .map_err(policy_error_to_response)?;
        Ok(Json(detail))
    }

    async fn test_update_policy(
        State(state): State<Arc<InMemoryAppState>>,
        Path(policy_id): Path<Uuid>,
        headers: axum::http::HeaderMap,
        Json(request): Json<UpdatePolicyRequest>,
    ) -> Result<impl IntoResponse, (StatusCode, Json<ErrorResponse>)> {
        let tenant_id = extract_tenant_id(&headers)?;
        let stored = state
            .store
            .update(tenant_id, policy_id, &request)
            .await
            .map_err(policy_error_to_response)?;
        let summary = PolicySummary {
            id: stored.id,
            name: stored.name,
            tee_types: stored.tee_types,
            tcb_policy: stored.tcb_policy,
            has_gpu_policy: stored.gpu_policy.is_some(),
            created_at: stored.created_at,
            updated_at: stored.updated_at,
        };
        Ok(Json(summary))
    }

    async fn test_delete_policy(
        State(state): State<Arc<InMemoryAppState>>,
        Path(policy_id): Path<Uuid>,
        headers: axum::http::HeaderMap,
    ) -> Result<impl IntoResponse, (StatusCode, Json<ErrorResponse>)> {
        let tenant_id = extract_tenant_id(&headers)?;
        state
            .store
            .delete(tenant_id, policy_id)
            .await
            .map_err(policy_error_to_response)?;
        Ok(StatusCode::NO_CONTENT)
    }

    fn create_body() -> String {
        // A measurement is written as hex since 2026-09-28
        // (`occam_shared::Measurement` serialises as a hex string, 64 or 96
        // characters); it was an array of 32 numbers before.
        let mrenclave = "aa".repeat(32);
        let mrsigner = "bb".repeat(32);
        serde_json::json!({
            "spec": {
                "name": "integration-test",
                "tee_types": ["TDX"],
                "mrenclave_whitelist": [mrenclave],
                "mrsigner_whitelist": [mrsigner],
                "min_isvsvn": 2,
                "tcb_policy": "standard",
                "attestation_ttl_secs": 3600,
                "cert_ttl_secs": 86400,
                "gpu_policy": null
            }
        })
        .to_string()
    }

    /// B300-13b: both evaluation routes hand `store.evaluate` the facts
    /// `verification_result` built, as built: one `let result` from it, the
    /// one call to `evaluate` with `&result`, and nothing in between that
    /// writes the facts, the GPUs' or any other. Read in each handler's
    /// source, since the routes reach `store.evaluate` only over a database
    /// (`pg_store`'s `both_routes_judge_the_gpus_a_request_carries` drives
    /// both through this router there); until then a handler could have
    /// judged no GPU with every test green.
    ///
    /// To watch it fail: write `gpu_facts: Vec::new()` over
    /// `verification_result`'s value in `signed_evaluate` or in
    /// `evaluate_policy`.
    #[test]
    fn both_evaluation_routes_judge_the_facts_verification_result_built() {
        let source = include_str!("main.rs").replace("\r\n", "\n");
        let built = "    let result = verification_result(&request, parse_measurement(&request.mrenclave_hex)?)?;\n";
        for (handler, judge) in [
            ("\nasync fn evaluate_policy(", ".evaluate(tenant_id, policy_id, &result)"),
            ("\nasync fn signed_evaluate(", ".evaluate_signed(tenant_id, policy_id, &chosen, &result)"),
        ] {
            let body = source
                .split(handler)
                .nth(1)
                .and_then(|rest| rest.split("\n}\n").next())
                .unwrap_or_else(|| panic!("{handler} is in the file"));
            assert_eq!(body.matches(built).count(), 1, "{handler}: the facts not built by verification_result");
            assert_eq!(body.matches("result =").count(), 1, "{handler}: the facts written again");
            assert_eq!(body.matches(judge).count(), 1, "{handler}: another value judged");
            for write in ["gpu_facts", "VerificationResult", "&mut result", "let mut result", "result.gpu"] {
                assert!(!body.contains(write), "{handler}: `{write}` between the facts and the evaluation");
            }
            let at = body.find(built).expect("built");
            let judged = body.find(judge).expect("judged");
            assert!(at < judged, "{handler}: judged before the facts were built");
        }
    }

    /// The service's real state over a pool whose every query fails, the
    /// way a database outage makes it fail: `connect_lazy` opens nothing at
    /// construction, and the first query dials 127.0.0.1:1 and is refused
    /// until `acquire_timeout`.
    fn state_over_unreachable_database(acquire_timeout: std::time::Duration) -> Arc<AppState> {
        let pool = PgPoolOptions::new()
            .acquire_timeout(acquire_timeout)
            .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
            .expect("a connection string that is never reached");
        Arc::new(AppState {
            store: PgPolicyStore::new(pool, Arc::new(MockKmsClient::new())),
            epoch_floor: occam_shared::policy_set::EpochFloor::default(),
        })
    }

    /// Through the production router, so the route table is covered: the
    /// defect this replaces was `/readyz` pointed at `health_check`.
    #[tokio::test]
    async fn readyz_is_503_when_the_database_cannot_be_reached_and_healthz_is_not() {
        let app = || {
            build_router(
                state_over_unreachable_database(std::time::Duration::from_millis(250)),
                occam_shared::internal_auth::AcceptList::api_gw("test-token-at-least-32-chars-long"),
            )
        };
        let request = |uri: &str| Request::builder().uri(uri).body(Body::empty()).unwrap();

        let ready = app().oneshot(request("/readyz")).await.unwrap();
        assert_eq!(ready.status(), StatusCode::SERVICE_UNAVAILABLE);
        let live = app().oneshot(request("/healthz")).await.unwrap();
        assert_eq!(live.status(), StatusCode::OK);
    }

    /// No policy write is routed (2026-10-05): behind a valid token, a
    /// `POST`, `PUT` or `DELETE` on the policies is a 405 - the router's
    /// answer, before any handler or database.
    #[tokio::test]
    async fn the_production_router_routes_no_policy_write() {
        let token = "test-token-at-least-32-chars-long";
        let id = Uuid::new_v4();
        for (method, uri) in [
            (http::Method::POST, "/api/v1/policies".to_owned()),
            (http::Method::PUT, format!("/api/v1/policies/{id}")),
            (http::Method::DELETE, format!("/api/v1/policies/{id}")),
        ] {
            let app = build_router(
                state_over_unreachable_database(std::time::Duration::from_millis(250)),
                occam_shared::internal_auth::AcceptList::api_gw(token),
            );
            let request = Request::builder()
                .method(method.clone())
                .uri(&uri)
                .header(http::header::AUTHORIZATION, format!("Bearer {token}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap();
            let answer = app.oneshot(request).await.unwrap();
            assert_eq!(answer.status(), StatusCode::METHOD_NOT_ALLOWED, "{method} {uri}");
        }
    }

    /// The pool's own wait would be 30 s here; the probe must answer within
    /// its own bound, or the kubelet's timeout decides without a log line.
    #[tokio::test]
    async fn readyz_answers_within_its_own_timeout() {
        let state = state_over_unreachable_database(std::time::Duration::from_secs(30));
        let started = std::time::Instant::now();
        assert_eq!(readyz(State(state)).await, StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "readyz waited {:?}, past its {READYZ_DB_TIMEOUT:?} bound",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn test_health_check() {
        let app = test_app();
        let req = Request::builder()
            .uri("/healthz")
            .body(Body::empty())
            .unwrap();

        let response = app.oneshot(req).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_list_requires_tenant() {
        let app = test_app();
        let req = Request::builder()
            .uri("/api/v1/policies")
            .body(Body::empty())
            .unwrap();

        let response = app.oneshot(req).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_create_and_get() {
        let state = Arc::new(InMemoryAppState {
            store: PolicyStore::new(MockKmsClient::new()),
        });
        let app = build_test_router(state);
        let tenant_id = Uuid::new_v4();

        let create_req = Request::builder()
            .method(http::Method::POST)
            .uri("/api/v1/policies")
            .header("Content-Type", "application/json")
            .header("X-Tenant-Id", tenant_id.to_string())
            .body(Body::from(create_body()))
            .unwrap();

        let response = app.clone().oneshot(create_req).await.unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);

        let body = response.into_body().collect().await.unwrap().to_bytes();
        let created: PolicySummary = serde_json::from_slice(&body).unwrap();
        assert_eq!(created.name, "integration-test");

        let get_req = Request::builder()
            .uri(format!("/api/v1/policies/{}", created.id))
            .header("X-Tenant-Id", tenant_id.to_string())
            .body(Body::empty())
            .unwrap();

        let response = app.oneshot(get_req).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let body = response.into_body().collect().await.unwrap().to_bytes();
        let detail: PolicyDetail = serde_json::from_slice(&body).unwrap();
        assert_eq!(detail.name, "integration-test");
        assert_eq!(detail.tenant_id, tenant_id);
    }

    /// An OKMS outage is a 503 `OCCAM_ERR_012`, the answer api-gw passes on
    /// without recording a refusal; any other internal error stays a 500
    /// (2026-10-05).
    #[test]
    fn an_okms_outage_is_a_503_and_not_a_500() {
        let (status, Json(body)) = policy_error_to_response(refusals::okms_unavailable());
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body.error_code, OccamErrorCode::KmsUnavailable);
        assert_eq!(body.message, refusals::OKMS_UNAVAILABLE_MESSAGE);

        let (status, _) =
            policy_error_to_response(PolicyError::Internal(anyhow::anyhow!("KMS operation failed")));
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// A write to a retired policy is a 409 `OCCAM_ERR_017` carrying the
    /// shared refusal, as api-gw's own `PUT /policies/{id}` answers.
    #[test]
    fn a_write_to_a_retired_policy_is_a_409_policy_retired() {
        let reason = occam_shared::policy_retirement::refusal("prod", Some(chrono::Utc::now()))
            .expect("a retired policy refuses");
        let (status, Json(body)) = policy_error_to_response(refusals::retired(reason));
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body.error_code, OccamErrorCode::PolicyRetired);
        assert!(occam_shared::policy_retirement::is_retirement_refusal(&body.message), "{}", body.message);
    }

    /// The floor recorded in the database is raised into memory before the
    /// first request (2026-10-06): `main` seeds it before it serves. `main`
    /// itself runs nothing a test can reach, so its text is held; the
    /// seeding is `pg_store`'s `the_recorded_floor_is_raised_into_memory_at_start`.
    ///
    /// To watch it fail: drop the seeding from `main`, or move it after
    /// `serve_tls`.
    #[test]
    fn main_raises_the_recorded_floor_before_it_serves() {
        let source = include_str!("main.rs").replace("\r\n", "\n");
        let body = source
            .split("\nasync fn main() {")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("main is in the file");
        let seeded = body
            .find("pg_store::seed_epoch_floor(&state.store, &state.epoch_floor).await;")
            .expect("main raises the recorded floor");
        let served = body.find("serve_tls(").expect("main serves");
        assert!(seeded < served, "main serves before it raises the recorded floor");
    }

    /// S-KCHAINERASE and S-FLOOREQ (the core security audit of 2026-12-12):
    /// `signed_evaluate` asks this process's floor before it answers
    /// `mode: unsigned`, and admits a set by its digest, never by its epoch
    /// alone. The handler needs a database to run, so its text is held; the
    /// rules are `occam_shared::policy_set`'s
    /// `a_tenant_with_a_floor_is_never_read_as_keyless` and
    /// `a_second_set_at_the_epoch_of_the_floor_is_refused`.
    ///
    /// To watch it fail: drop the floor's question from the `NoKey` arm, or
    /// admit the set by its epoch alone.
    #[test]
    fn signed_evaluate_asks_the_floor_before_unsigned_and_admits_the_set() {
        let source = include_str!("main.rs").replace("\r\n", "\n");
        let body = source
            .split("\nasync fn signed_evaluate(")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("signed_evaluate is in the file");
        let unsigned = body.find("mode: SignedPolicyMode::Unsigned").expect("the unsigned answer");
        let asked = body
            .find("state.epoch_floor.refuse_keyless(tenant_id)")
            .expect("a tenant with a floor read as unsigned");
        assert!(asked < unsigned, "the floor is asked after the unsigned answer");
        assert!(
            body.contains("state.epoch_floor.admit_set(tenant_id, set.epoch, signed)"),
            "the set is not admitted by its digest"
        );
        assert!(!body.contains("state.epoch_floor.admit(tenant_id"), "the set is admitted by its epoch alone");
    }

    /// A signed set that could not be loaded because OKMS did not answer is
    /// the 503; one with a bad row is a refusal with its reason. The first
    /// text is the one `policy_set_store` writes for an outage (its prefix
    /// is private there): if it ever changes, this test says so.
    #[test]
    fn a_signed_set_unloaded_for_an_okms_outage_is_not_a_refusal() {
        use occam_shared::policy_set_store::LoadError;
        let outage = LoadError::Storage(
            "OKMS is unavailable, retry later: policy \"p\": a whitelist could not be decrypted"
                .to_owned(),
        );
        assert!(outage.is_kms_unavailable(), "the shared prefix moved");
        let err = load_refusal(&outage).expect_err("an outage is no refusal");
        assert_eq!(policy_error_to_response(err).0, StatusCode::SERVICE_UNAVAILABLE);

        let bad = LoadError::Storage("policy \"p\": a whitelist is malformed: x".to_owned());
        let reason = load_refusal(&bad).expect("a bad row is a refusal");
        assert!(reason.contains("malformed"), "{reason}");
        assert!(load_refusal(&LoadError::NotSigned { epoch: 3 }).is_ok());
    }

    /// A database that does not answer is a 503 at `signed-evaluate`, which
    /// api-gw passes on without recording a refusal or moving the enclave's
    /// status - never `pass: false` with the query's error as its reason,
    /// which marked a healthy enclave `stale` (review of 2026-10-06). The
    /// first statement of every load, the signature state read with the
    /// recorded floor, fails here as it fails over a database that is down,
    /// or one the schema replay has not given `policy_set_epoch_floor` yet.
    ///
    /// To watch it fail: let `load_refusal` exempt an OKMS outage alone, or
    /// classify a failed `signature_state` query as a plain
    /// `LoadError::Storage` again.
    #[tokio::test]
    async fn a_database_that_does_not_answer_is_a_503_at_signed_evaluate() {
        use occam_shared::types::{TcbStatus, TeeType};
        let token = "test-token-at-least-32-chars-long";
        let app = build_router(
            state_over_unreachable_database(std::time::Duration::from_millis(250)),
            occam_shared::internal_auth::AcceptList::api_gw(token),
        );
        let evaluation = PolicyEvaluationRequest {
            tee_type: TeeType::SevSnp,
            mrenclave_hex: "5a".repeat(48),
            mrsigner_hex: "00".repeat(48),
            isvsvn: 0,
            tcb_status: TcbStatus::UpToDate,
            gpus: None,
            tcb_posture: None,
        };
        let request = Request::builder()
            .method(http::Method::POST)
            .uri("/api/v1/policies/signed-evaluate")
            .header(http::header::AUTHORIZATION, format!("Bearer {token}"))
            .header(http::header::CONTENT_TYPE, "application/json")
            .header("X-Tenant-Id", Uuid::new_v4().to_string())
            .body(Body::from(serde_json::to_vec(&evaluation).expect("the request serialises")))
            .unwrap();
        let answer = app.oneshot(request).await.unwrap();
        let status = answer.status();
        let body = answer.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{}", String::from_utf8_lossy(&body));
        let error: ErrorResponse = serde_json::from_slice(&body).expect("an error body");
        assert_eq!(error.error_code, OccamErrorCode::KmsUnavailable);
        assert_eq!(error.message, refusals::DATABASE_UNAVAILABLE_MESSAGE);
    }

    /// A composite's evaluation request, as api-gw builds it, with `count`
    /// GPUs at indices 0 to `count - 1` of the chip `hwmodel` (lot B300-13b).
    fn composite_request(count: u8, hwmodel: &str) -> PolicyEvaluationRequest {
        use occam_shared::gpu_appraisal::GpuPolicyFact;
        use occam_shared::types::{TcbStatus, TeeType};
        PolicyEvaluationRequest {
            tee_type: TeeType::SevSnpWithNvidiaGpu,
            mrenclave_hex: "aa".repeat(48),
            mrsigner_hex: "bb".repeat(48),
            isvsvn: 5,
            tcb_status: TcbStatus::UpToDate,
            gpus: Some(
                (0..count)
                    .map(|index| GpuPolicyFact {
                        index,
                        hwmodel: Some(hwmodel.to_owned()),
                        driver_version: Some("595.58.03".to_owned()),
                        vbios_version: Some("97.10.64.00.0A".to_owned()),
                        tcb_status: TcbStatus::UpToDate,
                    })
                    .collect(),
            ),
            tcb_posture: None,
        }
    }

    fn result_of(request: &PolicyEvaluationRequest) -> crate::policy::VerificationResult {
        verification_result(request, parse_measurement(&request.mrenclave_hex).expect("a measurement"))
            .expect("the request reads")
    }

    /// B300-13b, the defect the lot closes: the GPUs the request carries reach
    /// the evaluator, one fact per GPU, by the one conversion. A request
    /// without them gives none.
    ///
    /// To watch it fail: build `gpu_facts: Vec::new()` again.
    #[test]
    fn verification_result_fills_the_gpu_facts_from_the_request() {
        let request = composite_request(8, "GB110");
        let result = result_of(&request);
        assert_eq!(
            result.gpu_facts,
            gpu_policy::facts_of(request.gpus.as_deref().expect("gpus")),
            "the request's GPUs did not reach the evaluator"
        );
        assert_eq!(result.gpu_facts.len(), 8);
        assert_eq!(result.gpu_facts[7].index, 7);
        assert_eq!(result.gpu_facts[0].model, Some(occam_shared::GpuModel::B300));
        let without = PolicyEvaluationRequest { gpus: None, ..request };
        { let left = &result_of(&without).gpu_facts; assert!(left.is_empty(), "not empty: {left:?}"); }
    }

    /// TCB-POSTURE P8: the posture the request carries reaches the
    /// evaluator, and a request without one gives none.
    ///
    /// To watch it fail: build `tcb_posture: None` in `verification_result`.
    #[test]
    fn tcb_posture_p8_verification_result_carries_the_requests_posture() {
        let posture = occam_shared::tcb_baseline::TcbPosture {
            baseline: None,
            generation: None,
            platform: None,
            level: occam_shared::tcb_baseline::LEVEL_TDX.to_owned(),
            verdict: occam_shared::tcb_baseline::PostureVerdict::Unknown,
            advisories: Vec::new(),
        };
        let request = PolicyEvaluationRequest { tcb_posture: Some(posture.clone()), ..composite_request(1, "GB110") };
        assert_eq!(result_of(&request).tcb_posture, Some(posture));
        assert_eq!(result_of(&composite_request(1, "GB110")).tcb_posture, None);
    }

    /// TCB-POSTURE P8b: the signed route answers the outcome of a report-only
    /// posture requirement the evaluation computed, and the legacy route
    /// answers the evaluation itself (`Json(outcome)`). Read in the source:
    /// the signed route needs a database.
    ///
    /// To watch it fail: answer `posture_compliance: None` in the signed
    /// route's last `SignedPolicyOutcome`.
    #[test]
    fn tcb_posture_p8b_the_signed_route_answers_the_report_outcome() {
        let source = include_str!("main.rs").replace("\r\n", "\n");
        let route = &source[source.find("\nasync fn signed_evaluate(").expect("the route")..];
        let route = &route[..route.find("\n}\n").expect("its end")];
        assert!(route.contains("        policy: Some(claim),\n        posture_compliance: outcome.posture_compliance,\n"));
        let legacy = &source[source.find("\nasync fn evaluate_policy(").expect("the route")..];
        let legacy = &legacy[..legacy.find("\n}\n").expect("its end")];
        assert!(legacy.contains("Ok(Json(outcome))"));
    }

    /// B300-13b: a GPU part api-gw cannot have written is a 400 before
    /// anything is read, through the production router and with no database:
    /// an empty list, a CPU type, more GPUs than an attestation carries, one
    /// index twice. `signed-evaluate` refuses it before the signed set is
    /// loaded, `evaluate` before the policy is read.
    ///
    /// To watch it fail: drop any one of `gpu_part_problem`'s four guards.
    #[tokio::test]
    async fn a_malformed_gpu_part_is_a_400() {
        use occam_shared::types::TeeType;
        let token = "test-token-at-least-32-chars-long";
        let mut empty = composite_request(1, "GB110");
        empty.gpus = Some(Vec::new());
        let mut cpu = composite_request(1, "GB110");
        cpu.tee_type = TeeType::SevSnp;
        let too_many = composite_request(17, "GB110");
        let mut twice = composite_request(2, "GB110");
        if let Some(g) = twice.gpus.as_mut() {
            g[1].index = 0;
        }
        for (name, request, expected) in [
            ("empty", empty, "gpus, when present, names at least one GPU"),
            ("cpu", cpu, "gpus is accepted only under a composite TEE type"),
            ("too many", too_many, "gpus names more GPUs than an attestation carries"),
            ("twice", twice, "gpus names one GPU index twice"),
        ] {
            for uri in [
                "/api/v1/policies/signed-evaluate".to_owned(),
                format!("/api/v1/policies/{}/evaluate", Uuid::new_v4()),
            ] {
                let app = build_router(
                    state_over_unreachable_database(std::time::Duration::from_millis(250)),
                    occam_shared::internal_auth::AcceptList::api_gw(token),
                );
                let answer = app
                    .oneshot(
                        Request::builder()
                            .method(http::Method::POST)
                            .uri(&uri)
                            .header(http::header::AUTHORIZATION, format!("Bearer {token}"))
                            .header(http::header::CONTENT_TYPE, "application/json")
                            .header("X-Tenant-Id", Uuid::new_v4().to_string())
                            .body(Body::from(serde_json::to_vec(&request).expect("serialises")))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let status = answer.status();
                let body = answer.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(status, StatusCode::BAD_REQUEST, "{name} {uri}: {}", String::from_utf8_lossy(&body));
                let error: ErrorResponse = serde_json::from_slice(&body).expect("an error body");
                assert_eq!(error.error_code, OccamErrorCode::ValidationFailed, "{name}");
                assert_eq!(error.message, expected, "{name} {uri}");
            }
        }
        // Sixteen GPUs, the most an attestation carries, are no problem.
        assert_eq!(gpu_part_problem(&composite_request(16, "GB110")), None);
    }

    /// B300-13b, the lot's acceptance on the evaluator: a policy whose GPU
    /// part is required judges the GPUs the verifier accepted. Eight B300
    /// pass a minimum of eight; seven are refused on the count; a GB100 is
    /// no B300; a driver below the floor is refused; a CPU-only result is
    /// refused as before. The request goes through `verification_result`, as
    /// on the route.
    ///
    /// To watch it fail: build `gpu_facts: Vec::new()` again.
    #[tokio::test]
    async fn a_required_policy_judges_the_verified_gpus() {
        use occam_shared::{GpuModel, GpuPolicySpec, Measurement, PolicySpec, TcbPolicy, TeeType};
        let store = PolicyStore::new(MockKmsClient::new());
        let tenant = Uuid::new_v4();
        let spec = PolicySpec {
            name: "hgx-b300".to_owned(),
            tee_types: vec![TeeType::SevSnpWithNvidiaGpu],
            mrenclave_whitelist: vec![Measurement::from([0xAA_u8; 48])],
            mrsigner_whitelist: vec![],
            min_isvsvn: None,
            tcb_policy: TcbPolicy::Standard,
            attestation_ttl_secs: 3600,
            cert_ttl_secs: 14_400,
            require_split_secret: true,
            require_measured_root: false,
            gpu_policy: Some(GpuPolicySpec {
                required: true,
                allowed_models: vec![GpuModel::B300],
                cc_mode_required: true,
                min_driver_version: Some("595.58.03".to_owned()),
                allowed_firmware_versions: vec![],
                isolation_modes: vec![],
                co_attestation_required: true,
                spdm_required: true,
                min_count: 8,
                dev_mode_refused: true,
            }),
        };
        let id = store.create(tenant, &CreatePolicyRequest { spec }).await.expect("created").id;
        let verdict = |request: PolicyEvaluationRequest| {
            let store = &store;
            async move { store.evaluate(tenant, id, &result_of(&request)).await.expect("evaluates") }
        };

        let eight = verdict(composite_request(8, "GB110")).await;
        assert!(eight.pass, "eight verified B300 refused: {:?}", eight.fail_reason);
        let seven = verdict(composite_request(7, "GB110")).await;
        assert_eq!(seven.fail_reason.as_deref(), Some("fewer GPUs than the policy's minimum: 7 of 8"));
        let mut one_b200 = composite_request(8, "GB110");
        if let Some(g) = one_b200.gpus.as_mut() {
            g[3].hwmodel = Some("GB100".to_owned());
        }
        assert_eq!(
            verdict(one_b200).await.fail_reason.as_deref(),
            Some("GPU model not in allowed list: GPU 3")
        );
        let mut old_driver = composite_request(8, "GB110");
        if let Some(g) = old_driver.gpus.as_mut() {
            g[6].driver_version = Some("595.58.02".to_owned());
        }
        assert_eq!(
            verdict(old_driver).await.fail_reason.as_deref(),
            Some("GPU driver version below minimum required: GPU 6")
        );
        let cpu_only = PolicyEvaluationRequest { gpus: None, ..composite_request(8, "GB110") };
        assert_eq!(
            verdict(cpu_only).await.fail_reason.as_deref(),
            Some("GPU required by policy but no GPU report provided")
        );
    }
}
