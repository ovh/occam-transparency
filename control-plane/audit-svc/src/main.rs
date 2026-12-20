//! # oCCAM audit-svc
//!
//! Immutable, HMAC-chained, encrypted audit log service for the oCCAM
//! Control Plane.
//!
//! ## Endpoints
//!
//! | Method | Path                          | Description                              |
//! |--------|-------------------------------|------------------------------------------|
//! | POST   | `/internal/audit`             | Create audit entry (internal CP services)|
//! | GET    | `/api/v1/audit`               | List audit entries (decrypted on-the-fly)|
//! | POST   | `/api/v1/audit/verify`        | Verify the MAC chain for a tenant        |
//! | POST   | `/api/v1/audit/export`        | Start async export job (S3/Syslog)       |
//! | GET    | `/api/v1/audit/export/{id}`   | Check export job status                  |
//!
//! ## Security
//!
//! - Append-only in the database: the rule `no_update_audit` rewrites an
//!   UPDATE to nothing, and since the schema of 2026-10-05 (written, not yet
//!   deployed) the `occam` role holds no DELETE on `audit_log`. The
//!   administrator's purge (`DELETE /api/v1/audit`) calls the SECURITY
//!   DEFINER function `audit_log_purge()`, which removes every entry of a
//!   tenant (or of all) except the records of purges, and cannot be narrowed
//!   to the newest rows. Until then `occam` held DELETE, and deleting the
//!   newest rows still verified `intact` (audit of 2026-10-03).
//! - The end of the chain is anchored by its reader, not by this database: a
//!   verification names the newest entry (`head`: seq and MAC), and a caller
//!   that keeps it elsewhere and presents it later (`expected_head`) is told
//!   `matched`, `purged`, `missing` or `differs` - `missing` and `differs`
//!   are a break. That is what catches the database superuser, whom no grant
//!   stops; a caller that keeps no head is not protected against a tail
//!   removed by the superuser. This section said "no UPDATE/DELETE at DB
//!   level" until 2026-10-05, before either was true.
//! - MAC chain integrity verifiable at any time, and verifiable *cheaply*:
//!   the MAC is HMAC-SHA256 computed in this process under a key OKMS wraps,
//!   so a chain is recomputed locally rather than decrypted one entry at a
//!   time. See `occam_shared::audit_mac`.
//! - Details always AES-256-GCM encrypted before storage: since 2026-09-29
//!   locally, under a per-tenant audit data key OKMS wraps (`details_envelope`,
//!   `data_keys`), so reading a page costs no OKMS call once the key is cached.
//! - No sensitive data in plain columns.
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
// Allow certain pedantic lints that are too restrictive for this service.
#![allow(clippy::module_name_repetitions)]
#![allow(dead_code)]

mod archive;
mod audit_log;
mod data_keys;
mod destroyed_keys;
mod details_envelope;
mod export;
mod pg_engine;

use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Json, Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::Router;
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

use occam_shared::kms_client::{KmsClient, OvhKmsClient};
use occam_shared::telemetry;

use occam_shared::types::{ActorType, AuditAction};

use crate::audit_log::{
    ChainHead, ChainVerificationResult, CreateAuditEntryRequest, CreateAuditEntryResponse,
    EntryView, ListQuery,
};
use crate::details_envelope::LegacyDetails;
use crate::export::{ExportManager, ExportRequest, JobStatus, PgJobs};
use crate::pg_engine::PgAuditLogEngine;

// =============================================================================
// Application State
// =============================================================================

/// Shared application state for the Axum handlers.
struct AppState {
    /// The database pool, for `/readyz`. The same pool the engine holds -
    /// `PgPool` is an `Arc` - so the probe asks the connections the routes
    /// would use, not a second set that could be healthy while they are not.
    db: sqlx::PgPool,
    /// The core PostgreSQL-backed audit log engine.
    audit_engine: Arc<PgAuditLogEngine>,
    /// The export manager for async export jobs.
    export_manager: Arc<ExportManager<PgAuditLogEngine>>,
}

// =============================================================================
// API Types
// =============================================================================

/// Request body for the chain verification endpoint.
#[derive(Debug, Deserialize)]
struct VerifyChainRequest {
    /// Tenant whose MAC chain to verify.
    tenant_id: Uuid,
    /// Also check entries MACed before the scheme changed on 2026-09-19.
    ///
    /// Those carry a KMS ciphertext rather than a MAC, so each one costs an
    /// HTTPS round trip to OKMS to check - the cost the current scheme exists
    /// to remove. Off by default, and capped in the engine: a caller who wants
    /// it has to ask, because only they know whether the wait is worth it.
    ///
    /// Defaulting rather than `Option`, so an older client that sends only
    /// `tenant_id` gets the cheap verification rather than a 422.
    #[serde(default)]
    verify_legacy: bool,
    /// Walk from this entry rather than from the start of the chain; the
    /// answer then carries `anchored_at_seq`.
    #[serde(default)]
    from_seq: Option<u64>,
    /// Walk up to this entry (S-AUDWALK). A walk covers one page of at most
    /// 10,000 entries anyway: the answer says whether it reached the end
    /// (`complete`) and where the next page starts (`next_from_seq`).
    #[serde(default)]
    to_seq: Option<u64>,
    /// The previous page's `last_hmac` (base64url), with `from_seq` its
    /// `next_from_seq`: the first entry must link to it, so pages chained
    /// this way are verified as one walk, not each anchored on what it found.
    #[serde(default)]
    expected_prev_hmac: Option<String>,
    /// A head kept from an earlier verification (its `head`), to learn
    /// whether entries were removed back to it, or before it, without a
    /// recorded purge. Entries written after it and removed are not seen
    /// (keep the head of every check); a legacy (`mac_scheme = 1`) head is
    /// compared on its stored MAC only. See `audit_log::ChainHead`.
    #[serde(default)]
    expected_head: Option<ChainHead>,
}

/// Query parameters for listing audit entries (from HTTP query string).
#[derive(Debug, Deserialize)]
struct ListParams {
    /// Tenant to query. Omitted means every tenant.
    ///
    /// audit-svc is internal-only and reachable solely through api-gw,
    /// which is where the admin check lives: it omits this parameter
    /// only for a caller whose token carries the admin role.
    tenant_id: Option<Uuid>,
    /// Offset for pagination.
    offset: Option<u64>,
    /// Limit for pagination (max 1000).
    limit: Option<u64>,
    /// Filter by action type.
    action: Option<String>,
    /// Filter by actor type.
    actor: Option<String>,
    /// Filter by enclave ID.
    enclave_id: Option<Uuid>,
    /// Only the entries below this `seq` (`ListQuery::before_seq`): the
    /// cursor of a walk newest first.
    before_seq: Option<u64>,
    /// `false`: no `total` (answered `null`), so no `COUNT(*)` over every
    /// entry the filters match. A walker by cursor stops on a short page and
    /// never reads it; `export.csv` sends `false` since 2026-12-20. Absent:
    /// counted, as before.
    count: Option<bool>,
    /// `withhold`: entries sealed under OKMS (format 1) are listed unopened,
    /// with a fixed marker for details ([`LegacyDetails`]); absent or `open`:
    /// opened, one OKMS call each. Not a filter. api-gw's `export.csv` sends
    /// `withhold` on every page since 2026-10-06; any other value is a 400
    /// from the query extractor.
    #[serde(default)]
    legacy_details: LegacyDetails,
}

/// Unified API error response.
///
/// SECURITY: Never includes stack traces, internal details, or sensitive data.
#[derive(Debug, Serialize)]
struct ApiError {
    /// Human-readable error message (generic).
    error: String,
    /// Request ID for correlation with audit logs.
    request_id: Uuid,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> axum::response::Response {
        let status = StatusCode::INTERNAL_SERVER_ERROR;
        let body = serde_json::to_string(&self).unwrap_or_else(|_| {
            r#"{"error":"Internal server error","request_id":"00000000-0000-0000-0000-000000000000"}"#.to_string()
        });
        (status, [("content-type", "application/json")], body).into_response()
    }
}

/// Wrapper for successful JSON responses.
#[derive(Debug, Serialize)]
struct ApiResponse<T> {
    /// The response payload.
    data: T,
    /// Request ID for correlation.
    request_id: Uuid,
}

/// Response for the export start endpoint.
#[derive(Debug, Serialize)]
struct ExportStartResponse {
    /// Unique job identifier for status polling.
    job_id: Uuid,
}

// =============================================================================
// Handlers
// =============================================================================

/// `POST /internal/audit` -- Create a new audit entry.
///
/// Called by other CP services (enrollment-svc, verifier-svc, policy-engine)
/// to record auditable actions. This is an internal endpoint and should not
/// be exposed to external clients.
async fn create_audit_entry(
    State(state): State<Arc<AppState>>,
    Json(request): Json<CreateAuditEntryRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let request_id = Uuid::new_v4();

    tracing::info!(
        request_id = %request_id,
        tenant_id = %request.tenant_id,
        action = %request.action,
        actor = %request.actor,
        "Creating audit entry"
    );

    let response = state
        .audit_engine
        .create_entry(&request)
        .await
        .map_err(|e| {
            tracing::error!(
                request_id = %request_id,
                error = %e,
                "Failed to create audit entry"
            );
            ApiError {
                error: "Failed to create audit entry".to_string(),
                request_id,
            }
        })?;

    let body = ApiResponse::<CreateAuditEntryResponse> {
        data: response,
        request_id,
    };

    Ok((StatusCode::CREATED, Json(body)))
}

/// `GET /api/v1/audit` -- List audit entries with decrypted details.
///
/// Returns entries for the specified tenant with details decrypted
/// on-the-fly via KMS. Supports pagination and filtering. With
/// `legacy_details=withhold`, entries written before 2026-09-29 (format 1)
/// are listed unopened, `details` the fixed marker and `details_withheld`
/// true: what `export.csv` asks for, so that a whole trail exports without
/// one OKMS call per old entry.
async fn list_audit_entries(
    State(state): State<Arc<AppState>>,
    Query(params): Query<ListParams>,
) -> Result<axum::response::Response, ApiError> {
    let request_id = Uuid::new_v4();

    tracing::info!(
        request_id = %request_id,
        tenant_id = ?params.tenant_id,
        legacy_details = ?params.legacy_details,
        "Listing audit entries"
    );

    let counted = params.count.unwrap_or(true);
    let query = match query_of(params) {
        Ok(query) => query,
        Err(reason) => {
            tracing::warn!(request_id = %request_id, %reason, "audit listing refused");
            return Ok(bad_request(reason, request_id));
        }
    };

    let total = async {
        if counted {
            state.audit_engine.count_entries(&query).await.map(Some)
        } else {
            Ok(None)
        }
    };
    let (entries, total) = tokio::try_join!(state.audit_engine.list_entries(&query), total)
    .map_err(|e| {
        tracing::error!(request_id = %request_id, error = %e, "Failed to list audit entries");
        ApiError {
            error: "Failed to list audit entries".to_string(),
            request_id,
        }
    })?;

    let body = list_body(&entries, total, &query, request_id);
    Ok((StatusCode::OK, Json(body)).into_response())
}

/// The answer of `GET /api/v1/audit`: one page, `total` the number of entries
/// the same filters match (filtered since 2026-09-29), and the paging it
/// applied. api-gw reads `data` and `total`; its tests read this shape from
/// `tests/fixtures/list_page.json`, which a test here holds to this function.
fn list_body(
    entries: &[EntryView],
    total: Option<u64>,
    query: &ListQuery,
    request_id: Uuid,
) -> serde_json::Value {
    serde_json::json!({
        "data": entries,
        "total": total,
        "offset": query.offset.unwrap_or(0),
        "limit": query.limit.unwrap_or(100).min(1000),
        "request_id": request_id,
    })
}

/// The listing a request's parameters ask for, or why they are refused.
///
/// Its paging, its filters ([`parse_list_filters`]) and whether it withholds
/// format-1 details (`legacy_details`): the one reading of [`ListParams`], so
/// a test can hold it to the query api-gw's `export.csv` sends
/// (`tests/fixtures/export_page_query.txt`).
fn query_of(params: ListParams) -> Result<ListQuery, String> {
    let (action, actor) = parse_list_filters(params.action, params.actor)?;
    Ok(ListQuery {
        tenant_id: params.tenant_id,
        offset: params.offset,
        limit: params.limit,
        action,
        actor,
        enclave_id: params.enclave_id,
        after: None,
        before: None,
        before_seq: params.before_seq,
        legacy_details: params.legacy_details,
    })
}

/// The `action` and `actor` filters of a listing, parsed, or why not.
///
/// A value that names no action or actor type is refused. Until 2026-09-29 it
/// was dropped - `.ok()` on the parse - and the listing came back
/// **unfiltered**: a typo in `action=` returned every entry, and a caller who
/// trusted the filter read the whole trail as the entries it asked for.
///
/// Parsed with serde, the spelling `AuditAction` and `ActorType` serialise
/// to and the one `create_entry` stores.
fn parse_list_filters(
    action: Option<String>,
    actor: Option<String>,
) -> Result<(Option<AuditAction>, Option<ActorType>), String> {
    let action = action
        .map(|a| {
            serde_json::from_value(serde_json::Value::String(a.clone()))
                .map_err(|_| format!("action {a:?} is not an audit action (dot notation, e.g. enclave.revoked)"))
        })
        .transpose()?;
    let actor = actor
        .map(|a| {
            serde_json::from_value(serde_json::Value::String(a.clone()))
                .map_err(|_| format!("actor {a:?} is not an actor type (admin, user, client, agent or system)"))
        })
        .transpose()?;
    Ok((action, actor))
}

/// A 400 in this service's error shape, naming what was refused. The
/// message is the caller's own mistake, never an internal detail.
fn bad_request(error: String, request_id: Uuid) -> axum::response::Response {
    (StatusCode::BAD_REQUEST, Json(ApiError { error, request_id })).into_response()
}

/// The range a verification request asks for, or the caller's mistake
/// (S-AUDWALK): `expected_prev_hmac` not base64url, empty, or without
/// `from_seq`, and `to_seq` before `from_seq`.
fn walk_range_of(request: &VerifyChainRequest) -> Result<audit_log::WalkRange, String> {
    let expected_prev_hmac = request
        .expected_prev_hmac
        .as_deref()
        .map(|h| {
            occam_shared::crypto::base64url_decode(h)
                .map_err(|e| format!("expected_prev_hmac is not base64url: {e}"))
        })
        .transpose()?;
    let range = audit_log::WalkRange {
        from_seq: request.from_seq,
        to_seq: request.to_seq,
        expected_prev_hmac,
    };
    range.problem().map_or(Ok(range), |problem| Err(problem.to_owned()))
}

/// `POST /api/v1/audit/verify` -- Verify MAC chain integrity.
///
/// Walks the whole chain for the specified tenant and reports one of three
/// answers: intact, broken at a named sequence number, or partly
/// unverifiable. The third is not a pass - see
/// `occam_shared::audit_mac` for why some entries cannot be recomputed.
///
/// Reachable from api-gw as `POST /api/v1/audit/verify`, admin-only. Before
/// 2026-09-19 it was reachable only by a service holding
/// `OCCAM_INTERNAL_TOKEN`, so no operator or auditor could run the one
/// operation the audit chain exists for.
async fn verify_chain(
    State(state): State<Arc<AppState>>,
    Json(request): Json<VerifyChainRequest>,
) -> axum::response::Response {
    let request_id = Uuid::new_v4();
    // A damaged head is the caller's error, answered 400 before anything is
    // read: compared against a row, it would read as a removal.
    let expected_head = match request
        .expected_head
        .as_ref()
        .map(|h| h.mac().map(|mac| (h.seq, mac)))
        .transpose()
    {
        Ok(kept) => kept,
        Err(reason) => return bad_request(reason, request_id),
    };
    let range = match walk_range_of(&request) {
        Ok(range) => range,
        Err(reason) => return bad_request(reason, request_id),
    };

    tracing::info!(
        request_id = %request_id,
        tenant_id = %request.tenant_id,
        verify_legacy = request.verify_legacy,
        "Verifying audit MAC chain"
    );

    let result = state
        .audit_engine
        .verify_chain(request.tenant_id, request.verify_legacy, &range, expected_head)
        .await
        .map_err(|e| {
            // An Err here is a refusal or an outage, never a verdict: a broken
            // chain comes back as Ok with `valid: false`. Conflating the two
            // would report a KMS outage as tampering, and tampering as an
            // outage.
            tracing::error!(
                request_id = %request_id,
                error = %e,
                "audit chain verification could not run"
            );
            ApiError {
                error: "Failed to verify audit chain".to_string(),
                request_id,
            }
        });

    match result {
        Ok(data) => (
            StatusCode::OK,
            Json(ApiResponse::<ChainVerificationResult> { data, request_id }),
        )
            .into_response(),
        Err(e) => e.into_response(),
    }
}

/// `POST /api/v1/audit/export` -- Start an async export job.
///
/// Queues a background export of the tenant's audit log to the
/// specified destination (S3 or Syslog). Returns the job ID for
/// status polling.
async fn start_export(
    State(state): State<Arc<AppState>>,
    Json(request): Json<ExportRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let request_id = Uuid::new_v4();

    tracing::info!(
        request_id = %request_id,
        tenant_id = %request.tenant_id,
        "Starting audit export"
    );

    let job_id = state
        .export_manager
        .start_export(request)
        .await
        .map_err(|e| {
            tracing::error!(
                request_id = %request_id,
                error = %e,
                "Failed to start audit export"
            );
            ApiError {
                error: "Failed to start audit export".to_string(),
                request_id,
            }
        })?;

    let body = ApiResponse::<ExportStartResponse> {
        data: ExportStartResponse { job_id },
        request_id,
    };

    Ok((StatusCode::ACCEPTED, Json(body)))
}

/// `GET /api/v1/audit/export/{id}` -- Check export job status.
///
/// Returns the current status of the specified export job, including
/// progress, completion, or error information.
///
/// An unknown id is a 404. It was a 500 until 2026-09-29, which api-gw
/// passed on as a server fault. Jobs live in the database since API-1
/// (review of 2026-12-05), so a job started on the other replica, or before
/// a restart, is answered here too; a store that cannot be read is a 503,
/// never "not found".
async fn get_export_status(
    State(state): State<Arc<AppState>>,
    Path(job_id): Path<Uuid>,
) -> axum::response::Response {
    let request_id = Uuid::new_v4();

    tracing::info!(
        request_id = %request_id,
        job_id = %job_id,
        "Checking export status"
    );

    match state.export_manager.get_job_status(job_id).await {
        Ok(Some(status)) => {
            let body = ApiResponse::<JobStatus> {
                data: status,
                request_id,
            };
            (StatusCode::OK, Json(body)).into_response()
        }
        Ok(None) => {
            tracing::warn!(request_id = %request_id, job_id = %job_id, "Export job not found");
            let body = ApiError {
                error: format!("Export job {job_id} not found"),
                request_id,
            };
            (StatusCode::NOT_FOUND, Json(body)).into_response()
        }
        Err(e) => {
            tracing::error!(
                request_id = %request_id,
                job_id = %job_id,
                error = %e,
                "Export job state unreadable"
            );
            let body = ApiError {
                error: "The export job's state could not be read".to_string(),
                request_id,
            };
            (StatusCode::SERVICE_UNAVAILABLE, Json(body)).into_response()
        }
    }
}

/// Query for `DELETE /api/v1/audit`.
///
/// A separate type from `VerifyChainRequest`, which it used to borrow: that
/// one requires a tenant, and sharing it is what made the parameter
/// mandatory here.
#[derive(Debug, Deserialize)]
struct PurgeAuditRequest {
    /// Tenant to purge, or every tenant when absent.
    tenant_id: Option<Uuid>,
}

/// `DELETE /api/v1/audit` -- Purge audit entries.
///
/// `tenant_id` narrows the purge to one tenant. Omitting it purges **every**
/// tenant, which is what an administrator looking at the fleet-wide audit
/// view is asking for when they purge what they can see.
///
/// Authorisation is the caller's business, not this service's: api-gw decides
/// who may ask and for which tenant, and nothing else can reach this port.
///
/// Until 2026-09-15 the parameter was mandatory and api-gw always sent the
/// caller's own tenant - the system tenant for an administrator, which owns
/// no entries. The button reported success and deleted nothing.
async fn purge_audit(
    State(state): State<Arc<AppState>>,
    Query(params): Query<PurgeAuditRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let request_id = Uuid::new_v4();

    tracing::warn!(
        request_id = %request_id,
        tenant_id = ?params.tenant_id,
        "Purging audit entries"
    );

    let by_tenant = state
        .audit_engine
        .purge_entries(params.tenant_id)
        .await
        .map_err(|e| {
            tracing::error!(request_id = %request_id, error = %e, "Failed to purge audit entries");
            ApiError {
                error: "Failed to purge audit entries".to_string(),
                request_id,
            }
        })?;

    // Per tenant, so api-gw can file the purge's record with each tenant
    // whose entries went, rather than under the system tenant.
    let deleted: u64 = by_tenant.iter().map(|(_, n)| n).sum();
    let by_tenant: serde_json::Map<String, serde_json::Value> = by_tenant
        .into_iter()
        .map(|(t, n)| (t.to_string(), serde_json::Value::from(n)))
        .collect();
    let body = serde_json::json!({
        "deleted": deleted,
        "by_tenant": by_tenant,
        "request_id": request_id,
    });

    Ok((StatusCode::OK, Json(body)))
}

/// `POST /internal/tenants/{id}/audit-archive` - archive what opens a deleted
/// tenant's audit trail under the system tenant's key ([`archive`]), before
/// api-gw destroys the tenant's OKMS keys (lot TENANT-PURGE, 2026-11-02).
///
/// Idempotent: 200 with the outcome, `already_complete` once marked. 404 for
/// no such tenant, 409 for a tenant that is not deleted, 503 when the
/// database or OKMS does not answer or an entry does not re-seal (nothing is
/// marked: api-gw destroys no key and asks again).
async fn archive_tenant_audit(
    State(state): State<Arc<AppState>>,
    Path(tenant_id): Path<Uuid>,
    Query(query): Query<ArchiveQuery>,
) -> axum::response::Response {
    let request_id = Uuid::new_v4();
    let (pool, kms, region) = state.audit_engine.archive_parts();
    if query.keys_lost {
        // A tenant whose OKMS keys are gone (the user's decision of
        // 2026-12-11): its trail is deleted, never archived, and only when
        // OKMS answers that every one of its keys is absent.
        return match archive::archive_lost_keys(pool, state.audit_engine.purge_pool(), kms, tenant_id).await {
            Ok(outcome) => (
                StatusCode::OK,
                Json(serde_json::json!({"data": outcome, "request_id": request_id})),
            )
                .into_response(),
            Err(archive::ArchiveError::NoTenant) => {
                archive_answer(StatusCode::NOT_FOUND, "no such tenant", request_id)
            }
            Err(e @ (archive::ArchiveError::NotDeleted(_) | archive::ArchiveError::KeysPresent(_))) => {
                archive_answer(StatusCode::CONFLICT, &e.to_string(), request_id)
            }
            Err(e) => {
                tracing::error!(%request_id, %tenant_id, error = %e, "lost keys: the tenant's audit trail is not deleted");
                archive_answer(StatusCode::SERVICE_UNAVAILABLE, &e.to_string(), request_id)
            }
        };
    }
    // The system tenant's key of THIS deployment's region (`OCCAM_REGION`),
    // the region api-gw gives the system tenant and its keys at its start
    // (`provision_system_tenant`), and the only one the reader opens an
    // archive under (S-AUDARCH, `archive::sealer_refusal`). Until 2026-11-10
    // it was read from the system tenant's row, which `occam` may UPDATE.
    match archive::archive_tenant(pool, kms, region, tenant_id).await {
        Ok(outcome) => (
            StatusCode::OK,
            Json(serde_json::json!({"data": outcome, "request_id": request_id})),
        )
            .into_response(),
        Err(archive::ArchiveError::NoTenant) => {
            archive_answer(StatusCode::NOT_FOUND, "no such tenant", request_id)
        }
        Err(e @ archive::ArchiveError::NotDeleted(_)) => {
            archive_answer(StatusCode::CONFLICT, &e.to_string(), request_id)
        }
        Err(e) => {
            tracing::error!(%request_id, %tenant_id, error = %e, "archive: the tenant's audit trail is not archived");
            archive_answer(StatusCode::SERVICE_UNAVAILABLE, &e.to_string(), request_id)
        }
    }
}

/// The archive route's query: `keys_lost=true` for a tenant whose OKMS
/// keys are gone ([`archive::archive_lost_keys`]).
#[derive(Debug, Default, serde::Deserialize)]
struct ArchiveQuery {
    #[serde(default)]
    keys_lost: bool,
}

/// An archive's refusal, `{"error", "request_id"}` as every answer here.
fn archive_answer(status: StatusCode, error: &str, request_id: Uuid) -> axum::response::Response {
    (status, Json(serde_json::json!({"error": error, "request_id": request_id}))).into_response()
}

/// Liveness probe: the process is running and the router is serving.
///
/// Deliberately checks nothing else: a liveness probe that fails on a
/// database outage gets the pod restarted, which does not bring the database
/// back.
#[allow(clippy::unused_async)]
async fn health() -> impl IntoResponse {
    (StatusCode::OK, "OK")
}

/// How long `/readyz` waits for `SELECT 1` before answering 503.
///
/// Under the kubelet's default one-second probe timeout, so a database that
/// hangs rather than refuses is reported by this handler, with a log line,
/// instead of by the kubelet giving up on a request that never answered.
/// Without it the pool's own ten-second `acquire_timeout` would decide.
const READYZ_DB_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(800);

/// Readiness probe: can this replica store and read audit entries?
///
/// `/readyz` was routed to [`health`] until 2026-09-28, so it was a constant
/// 200: a replica whose database was unreachable was sent traffic, and every
/// `POST /internal/audit` it received failed - and a caller that `require`s
/// its entry refuses the operation the entry describes.
///
/// Checks the database only. Every route needs it. OKMS is not probed, for
/// the reason api-gw gives: an OKMS blip would take every replica out of
/// service at once, and the routes that need it already fail closed.
async fn readyz(State(state): State<Arc<AppState>>) -> StatusCode {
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
                timeout = ?READYZ_DB_TIMEOUT,
                "readiness: database did not answer in time"
            );
            StatusCode::SERVICE_UNAVAILABLE
        }
    }
}

// =============================================================================
// Router
// =============================================================================

/// Default body-size limit (256 KiB).
///
/// SECURITY: bounds memory usage per request. Audit entries are small JSON
/// envelopes (a few KiB at most) - 256 KiB is generous while preventing abuse.
const DEFAULT_BODY_LIMIT: usize = 256 * 1024;

/// Builds the Axum router with all audit-svc routes.
///
/// SECURITY: every route except the health probes requires the
/// Control-Plane bearer token. Without it, `GET /api/v1/audit` returned
/// **decrypted** entries for any tenant named in a query parameter, and
/// `POST /internal/audit` accepted forged entries that chained correctly -
/// so `verify_chain` would then attest to their integrity. Only the
/// NetworkPolicies stood in the way.
fn build_router(state: Arc<AppState>, accept: occam_shared::internal_auth::AcceptList) -> Router {
    // Health probes stay open: kubelet cannot present a bearer token, and
    // they expose nothing.
    let public = Router::new()
        .route("/healthz", get(health))
        .route("/metrics", get(occam_shared::metrics::metrics_handler))
        .route("/readyz", get(readyz));

    let protected = Router::new()
        // Internal endpoint for other CP services.
        .route("/internal/audit", post(create_audit_entry))
        // A purged tenant's audit trail archived under the system tenant's
        // key before api-gw destroys its keys (lot TENANT-PURGE).
        .route("/internal/tenants/{id}/audit-archive", post(archive_tenant_audit))
        // Tenant-scoped API, proxied by api-gw.
        .route("/api/v1/audit", get(list_audit_entries).delete(purge_audit))
        .route("/api/v1/audit/verify", post(verify_chain))
        .route("/api/v1/audit/export", post(start_export))
        .route("/api/v1/audit/export/{id}", get(get_export_status))
        .layer(axum::middleware::from_fn_with_state(
            accept,
            occam_shared::internal_auth::require_internal_token,
        ));

    public
        .merge(protected)
        // SECURITY: cap request bodies at 256 KiB.
        .layer(DefaultBodyLimit::max(DEFAULT_BODY_LIMIT))
        .with_state(state)
}

// =============================================================================
// Entry Point
// =============================================================================

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    occam_shared::tls_provider::install_process_default();
    // Initialize telemetry.
    telemetry::init_telemetry("occam_audit_svc");

    // Determine bind address from environment or default.
    let bind_addr = std::env::var("AUDIT_SVC_BIND").unwrap_or_else(|_| "0.0.0.0:8447".to_string());
    // No default. It names every regional and tenant key, and a default of
    // "GRA" provisioned REGION_gra_* keys in OKMS on 2026-09-23. See
    // occam_shared::region.
    let region = occam_shared::region::from_env().map_err(|e| anyhow::anyhow!("{e}"))?;

    // ── database ────────────────────────────────────────────────────────
    // Its own role since S-DBROLES (2026-11-13): occam_shared::service_identity.
    let database_url = occam_shared::service_identity::database_url(occam_shared::service_identity::Service::AuditSvc);

    // The server is verified (S-DEPLOYPW, 2026-11-18): verify-full against
    // the CA file OCCAM_DB_CA_CERT names, whatever sslmode the URL carries,
    // and no pool without that file; see `occam_shared::db_session`.
    // The search path is pinned at connection (2026-10-07, S-SPATH): the
    // application role owns the database and could put a schema of its own
    // ahead of `public`; see `occam_shared::db_session`.
    let connect_opts = occam_shared::db_session::connect_options(&database_url)?;

    tracing::info!(host = %connect_opts.get_host(), "Connecting to database...");
    let db = PgPoolOptions::new()
        .max_connections(10)
        .acquire_timeout(std::time::Duration::from_secs(10))
        .connect_with(connect_opts)
        .await?;
    tracing::info!("database pool ready");

    // SECURITY: refuse to start without the Control-Plane token. This
    // service has no other authentication, so without it every route except
    // the health probes is reachable by anything able to talk to the pod.
    if occam_shared::internal_auth::internal_token().is_none() {
        anyhow::bail!(occam_shared::internal_auth::MISSING_TOKEN_MESSAGE);
    }
    // S-DBROLES (2026-11-13): this service's callers' tokens, by their
    // SHA-256, one variable per caller (occam_shared::internal_auth); none
    // accepted, no start.
    let accept = match occam_shared::internal_auth::AcceptList::from_env(
        occam_shared::service_identity::Service::AuditSvc,
    ) {
        Ok(a) => a,
        Err(e) => anyhow::bail!(e),
    };
    tracing::info!(callers = ?accept.callers(), "internal callers accepted");

    // ── KMS client ──────────────────────────────────────────────────────
    // SECURITY: no fallback. The audit chain's MAC is an OKMS operation;
    // without it the chain is forgeable by anyone who reaches the
    // database - the one property this service exists to provide.
    let Ok(kms_endpoint) = std::env::var("KMS_ENDPOINT") else {
        anyhow::bail!(occam_shared::kms_client::MISSING_KMS_MESSAGE);
    };
    let kms: Arc<dyn KmsClient> = Arc::new(OvhKmsClient::new(&kms_endpoint, &region)?);

    // Initialize the PostgreSQL-backed audit log engine.
    // The purge runs as the role `occam_audit_purge`, never as `occam`
    // (S-DBROLES, 2026-11-07).

    let audit_engine = Arc::new(
        PgAuditLogEngine::new(Arc::clone(&kms), db.clone(), region).with_purge_pool(audit_purge_pool()),
    );

    // Initialize the export manager.
    // Its job states in the database, read by every replica (API-1).
    let export_manager = Arc::new(ExportManager::new(Arc::clone(&audit_engine), Arc::new(PgJobs::new(db.clone()))));

    // Build application state.
    let state = Arc::new(AppState {
        db,
        audit_engine,
        export_manager,
    });

    // Build router.
    let app = build_router(state, accept);

    tracing::info!(
        bind = %bind_addr,
        "oCCAM audit-svc starting"
    );

    let bind_addr: std::net::SocketAddr = bind_addr.parse()?;
    occam_shared::tls::serve_tls(bind_addr, app).await?;

    Ok(())
}

/// The audit purge role's pool (S-DBROLES, 2026-11-07), lazy (no
/// connection until a purge), one connection; `None` without
/// `OCCAM_AUDIT_PURGE_DB_PASSWORD`, and then every purge is refused.
fn audit_purge_pool() -> Option<sqlx::PgPool> {
    let pool = crate::pg_engine::audit_purge_connect_options_from(|k| std::env::var(k).ok()).map(|options| {
        PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_secs(10))
            .connect_lazy_with(options)
    });
    if pool.is_none() {
        tracing::warn!("{}", crate::pg_engine::AUDIT_PURGE_DB_MISSING);
    }
    pool
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use occam_shared::kms_client::MockKmsClient;
    use std::time::Duration;

    /// A pool whose every query fails, the way a database outage makes it
    /// fail. `connect_lazy` opens nothing at construction; the first query
    /// dials 127.0.0.1:1, is refused, and sqlx retries until
    /// `acquire_timeout`. It needs a Tokio runtime to exist, hence
    /// `#[tokio::test]` below.
    fn unreachable_pool(acquire_timeout: Duration) -> sqlx::PgPool {
        PgPoolOptions::new()
            .acquire_timeout(acquire_timeout)
            .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
            .expect("a connection string that is never reached")
    }

    /// The state of [`state_over`], its export jobs in `jobs`.
    fn state_with_jobs(db: sqlx::PgPool, jobs: Arc<dyn crate::export::JobStore>) -> Arc<AppState> {
        let kms: Arc<dyn KmsClient> = Arc::new(MockKmsClient::new());
        let audit_engine = Arc::new(PgAuditLogEngine::new(kms, db.clone(), "test-region".to_string()));
        let export_manager = Arc::new(ExportManager::new(Arc::clone(&audit_engine), jobs));
        Arc::new(AppState { db, audit_engine, export_manager })
    }

    /// The service's real state over `db`, with the test KMS double.
    fn state_over(db: sqlx::PgPool) -> Arc<AppState> {
        let jobs = Arc::new(PgJobs::new(db.clone()));
        state_with_jobs(db, jobs)
    }

    /// The status line `GET path` receives from `app` over a real socket, so
    /// the assertion covers the route table as well as the handler: the
    /// defect this replaces was a route, `/readyz` pointed at `health`.
    async fn status_line(app: Router, path: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a loopback port");
        let addr = listener.local_addr().expect("the bound address");
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect to the test server");
        let request =
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream
            .write_all(request.as_bytes())
            .await
            .expect("write the request");
        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .await
            .expect("read the response");
        server.abort();
        String::from_utf8_lossy(&response)
            .lines()
            .next()
            .unwrap_or_default()
            .to_string()
    }

    /// S-DBROLES (2026-11-07): a purge runs on the purge role's pool only;
    /// without it the engine refuses at once and never asks `occam`'s pool,
    /// which holds no EXECUTE on `audit_log_purge()` any more.
    #[tokio::test]
    async fn a_purge_without_the_purge_role_is_refused() {
        let state = state_over(unreachable_pool(Duration::from_secs(5)));
        let started = std::time::Instant::now();
        let err = state.audit_engine.purge_entries(None).await.expect_err("a purge ran as occam");
        assert!(started.elapsed() < Duration::from_secs(2), "the application's pool was asked");
        match err {
            occam_shared::errors::AuditError::DatabaseError(e) => {
                assert_eq!(e.to_string(), crate::pg_engine::AUDIT_PURGE_DB_MISSING);
            }
            other => panic!("{other:?}"),
        }
    }

    /// The purge role's connection: only with its own password, as
    /// `occam_audit_purge`, never as `occam`, through the pinned search path.
    #[test]
    fn the_audit_purge_connection_is_the_purge_roles_own() {
        use crate::pg_engine::{audit_purge_connect_options_from, AUDIT_PURGE_DB_ROLE};
        assert!(audit_purge_connect_options_from(|_| None).is_none(), "no password, a pool");
        let only_app = |k: &str| (k == "OCCAM_DB_SECRET").then(|| "app".to_owned());
        assert!(audit_purge_connect_options_from(only_app).is_none(), "the application's password used");
        let blank = |k: &str| (k == "OCCAM_AUDIT_PURGE_DB_PASSWORD").then(|| " ".to_owned());
        assert!(audit_purge_connect_options_from(blank).is_none());
        let set = |k: &str| match k {
            "OCCAM_AUDIT_PURGE_DB_PASSWORD" => Some("ab12".to_owned()),
            "OCCAM_DB_HOST" => Some("db.invalid".to_owned()),
            "OCCAM_DB_CA_CERT" => Some("/etc/occam/db-ca/ca.crt".to_owned()),
            _ => None,
        };
        // S-DEPLOYPW: without the database's CA, no pool; with it, the server
        // verified whatever else is set.
        let no_ca = |k: &str| if k == "OCCAM_DB_CA_CERT" { None } else { set(k) };
        assert!(audit_purge_connect_options_from(no_ca).is_none(), "a pool that verifies no server");
        let options = audit_purge_connect_options_from(set).expect("a pool");
        assert!(matches!(options.get_ssl_mode(), sqlx::postgres::PgSslMode::VerifyFull));
        assert!(format!("{options:?}").contains("/etc/occam/db-ca/ca.crt"), "the CA is not the one given");
        assert_eq!(AUDIT_PURGE_DB_ROLE, "occam_audit_purge");
        assert_eq!(options.get_username(), AUDIT_PURGE_DB_ROLE);
        assert_eq!(options.get_host(), "db.invalid");
        assert_eq!(options.get_database(), Some("occam"));
        assert!(options.get_options().is_some_and(|o| o.contains("search_path=public")));
    }

    /// `main` hands the engine the purge role's pool.
    #[test]
    fn main_hands_the_engine_the_purge_pool() {
        let source = include_str!("main.rs").replace("\r\n", "\n");
        let main = source
            .split("async fn main()")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("main");
        assert!(main.contains(".with_purge_pool(audit_purge_pool())"), "main runs the purge as occam");
    }

    #[tokio::test]
    async fn readyz_is_503_when_the_database_cannot_be_reached() {
        let state = state_over(unreachable_pool(Duration::from_millis(250)));
        assert_eq!(readyz(State(state)).await, StatusCode::SERVICE_UNAVAILABLE);
    }

    /// The pool's own wait would be 30 s here; the probe must answer within
    /// its own bound instead, or the kubelet's one-second timeout decides
    /// without a log line saying why.
    #[tokio::test]
    async fn readyz_answers_within_its_own_timeout() {
        let state = state_over(unreachable_pool(Duration::from_secs(30)));
        let started = std::time::Instant::now();
        assert_eq!(readyz(State(state)).await, StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "readyz waited {:?}, past its {READYZ_DB_TIMEOUT:?} bound",
            started.elapsed()
        );
    }

    /// Through the router: `/readyz` reports the outage, `/healthz` does not.
    #[tokio::test]
    async fn the_readiness_route_checks_the_database_and_liveness_does_not() {
        let app = || {
            build_router(
                state_over(unreachable_pool(Duration::from_millis(250))),
                occam_shared::internal_auth::AcceptList::api_gw("test-token-at-least-32-chars-long"),
            )
        };
        let ready = status_line(app(), "/readyz").await;
        assert!(
            ready.starts_with("HTTP/1.1 503"),
            "/readyz answered {ready:?}"
        );
        let live = status_line(app(), "/healthz").await;
        assert!(
            live.starts_with("HTTP/1.1 200"),
            "/healthz answered {live:?}"
        );
    }

    /// The Control-Plane token the routers below are built with.
    const TOKEN: &str = "test-token-at-least-32-chars-long";

    /// The status line of `GET path` with the Control-Plane token, as
    /// api-gw sends it.
    async fn authorised_status_line(path: &str) -> String {
        authorised_status_line_over(state_over(unreachable_pool(Duration::from_millis(250))), path).await
    }

    /// [`authorised_status_line`] against `state`.
    async fn authorised_status_line_over(state: Arc<AppState>, path: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let app = build_router(state, occam_shared::internal_auth::AcceptList::api_gw(TOKEN));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a loopback port");
        let addr = listener.local_addr().expect("the bound address");
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect to the test server");
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {TOKEN}\r\nConnection: close\r\n\r\n"
        );
        stream
            .write_all(request.as_bytes())
            .await
            .expect("write the request");
        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .await
            .expect("read the response");
        server.abort();
        String::from_utf8_lossy(&response)
            .lines()
            .next()
            .unwrap_or_default()
            .to_string()
    }

    /// The status line of `POST /api/v1/audit/verify` with `body`.
    async fn verify_status_line(body: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let app = build_router(
            state_over(unreachable_pool(Duration::from_millis(250))),
            occam_shared::internal_auth::AcceptList::api_gw(TOKEN),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a loopback port");
        let addr = listener.local_addr().expect("the bound address");
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect to the test server");
        let request = format!(
            "POST /api/v1/audit/verify HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream
            .write_all(request.as_bytes())
            .await
            .expect("write the request");
        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .await
            .expect("read the response");
        server.abort();
        String::from_utf8_lossy(&response)
            .lines()
            .next()
            .unwrap_or_default()
            .to_string()
    }

    /// A kept head whose MAC is not base64url is the caller's error, refused
    /// before the database is asked; a well-formed one reaches the
    /// (unreachable) database, which answers 500 - so the 400 is the head's.
    #[tokio::test]
    async fn a_damaged_expected_head_is_a_400() {
        let tenant = "00000000-0000-0000-0000-000000000042";
        let damaged = format!(r#"{{"tenant_id":"{tenant}","expected_head":{{"seq":7,"hmac":"!!"}}}}"#);
        let line = verify_status_line(&damaged).await;
        assert!(line.starts_with("HTTP/1.1 400"), "answered {line:?}");

        let sound = format!(r#"{{"tenant_id":"{tenant}","expected_head":{{"seq":7,"hmac":"AQID"}}}}"#);
        let line = verify_status_line(&sound).await;
        assert!(line.starts_with("HTTP/1.1 500"), "answered {line:?}");
    }

    /// S-AUDWALK: a page's range the walk cannot honour is the caller's
    /// error, answered 400 before the database is asked; a sound one reaches
    /// the (unreachable) database.
    #[tokio::test]
    async fn a_damaged_page_range_is_a_400() {
        let tenant = "00000000-0000-0000-0000-000000000042";
        for body in [
            format!(r#"{{"tenant_id":"{tenant}","from_seq":5,"expected_prev_hmac":"!!"}}"#),
            format!(r#"{{"tenant_id":"{tenant}","expected_prev_hmac":"AQID"}}"#),
            format!(r#"{{"tenant_id":"{tenant}","from_seq":9,"to_seq":3}}"#),
        ] {
            let line = verify_status_line(&body).await;
            assert!(line.starts_with("HTTP/1.1 400"), "{body} answered {line:?}");
        }
        let sound = format!(r#"{{"tenant_id":"{tenant}","from_seq":5,"to_seq":9,"expected_prev_hmac":"AQID"}}"#);
        let line = verify_status_line(&sound).await;
        assert!(line.starts_with("HTTP/1.1 500"), "answered {line:?}");
    }

    /// A filter value that names no action is refused before the database is
    /// asked - the pool here cannot be reached, so a 400 is the handler's
    /// refusal and not an outage. Until 2026-09-29 such a value was dropped
    /// and the listing came back unfiltered.
    #[tokio::test]
    async fn an_unknown_action_or_actor_filter_is_a_400() {
        for path in [
            "/api/v1/audit?action=enclave.revokd",
            "/api/v1/audit?actor=root",
        ] {
            let line = authorised_status_line(path).await;
            assert!(line.starts_with("HTTP/1.1 400"), "{path} answered {line:?}");
        }
    }

    /// The control for the test above: a valid filter gets past the parse and
    /// reaches the unreachable database, which answers 500 - so the 400s are
    /// the filters' own.
    #[tokio::test]
    async fn a_valid_filter_reaches_the_database() {
        let line = authorised_status_line("/api/v1/audit?action=enclave.revoked&actor=admin").await;
        assert!(line.starts_with("HTTP/1.1 500"), "answered {line:?}");
    }

    #[test]
    fn the_filters_parse_to_what_create_entry_stores() {
        let (action, actor) =
            parse_list_filters(Some("enclave.revoked".to_owned()), Some("agent".to_owned()))
                .expect("both are valid");
        assert_eq!(action, Some(AuditAction::EnclaveRevoked));
        assert_eq!(actor, Some(ActorType::Agent));
        // The two kinds added on 2026-10-05 filter like the three before.
        for (spelled, kind) in [("user", ActorType::User), ("client", ActorType::Client)] {
            let (_, actor) = parse_list_filters(None, Some(spelled.to_owned())).expect("valid");
            assert_eq!(actor, Some(kind));
        }
        assert_eq!(parse_list_filters(None, None), Ok((None, None)));
        let refused = parse_list_filters(Some("EnclaveRevoked".to_owned()), None)
            .expect_err("the variant name is not the stored spelling");
        assert!(refused.contains("EnclaveRevoked"), "{refused}");
    }

    /// An export job nobody started is a 404, not the 500 it used to be.
    #[tokio::test]
    async fn an_unknown_export_job_is_a_404() {
        let state = state_with_jobs(
            unreachable_pool(Duration::from_millis(250)),
            Arc::new(crate::export::MemoryJobs::default()),
        );
        let line =
            authorised_status_line_over(state, "/api/v1/audit/export/7d1c6a2e-5b4f-4c3d-9e8a-1f2b3c4d5e6f").await;
        assert!(line.starts_with("HTTP/1.1 404"), "answered {line:?}");
    }

    /// An export job whose store cannot be read is a 503, never the 404 of
    /// a job nobody started (API-1: the jobs are in the database).
    #[tokio::test]
    async fn an_unreadable_export_job_store_is_a_503() {
        let line = authorised_status_line("/api/v1/audit/export/7d1c6a2e-5b4f-4c3d-9e8a-1f2b3c4d5e6f").await;
        assert!(line.starts_with("HTTP/1.1 503"), "answered {line:?}");
    }

    // ── the bytes api-gw's tests read ───────────────────────────────────
    //
    // api-gw cannot link this binary crate, so its tests read these answers
    // from `tests/fixtures/`, and these tests hold each file to what this
    // service serialises. Until 2026-09-29 api-gw read the job id at the top
    // level of the export answer, which nests it under `data`, and put a
    // random UUID in its place.

    const FIXTURE_EXPORT_STARTED: &str = include_str!("../tests/fixtures/export_started.json");
    const FIXTURE_EXPORT_STATUS: &str = include_str!("../tests/fixtures/export_status.json");
    const FIXTURE_LIST_PAGE: &str = include_str!("../tests/fixtures/list_page.json");
    /// A page of an export: one entry opened, one written before 2026-09-29
    /// and withheld (A-CSV, 2026-10-06). api-gw's tests and the SDK's read it.
    const FIXTURE_LIST_PAGE_WITHHELD: &str =
        include_str!("../tests/fixtures/list_page_withheld.json");
    /// A page of a listing: one entry opened, one of a deleted tenant whose
    /// encryption key is destroyed (2026-10-14). The SDK's and the
    /// dashboard's tests read it.
    const FIXTURE_LIST_PAGE_KEY_DESTROYED: &str =
        include_str!("../tests/fixtures/list_page_key_destroyed.json");
    /// The parameter api-gw's `export.csv` adds to every page it asks for.
    const FIXTURE_EXPORT_PAGE_QUERY: &str = include_str!("../tests/fixtures/export_page_query.txt");
    const FIXTURE_EXPORT_CURSOR_QUERY: &str = include_str!("../tests/fixtures/export_cursor_query.txt");
    const JOB: &str = "7d1c6a2e-5b4f-4c3d-9e8a-1f2b3c4d5e6f";
    const REQUEST: &str = "0f9e8d7c-6b5a-4938-8271-605f4e3d2c1b";
    const TENANT: &str = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d";

    fn fixture(text: &str) -> serde_json::Value {
        serde_json::from_str(text).expect("the fixture is JSON")
    }

    fn at(rfc3339: &str) -> chrono::DateTime<chrono::Utc> {
        rfc3339.parse().expect("an RFC 3339 instant")
    }

    #[test]
    fn the_export_start_answer_is_the_fixture_api_gw_reads() {
        let body = ApiResponse {
            data: ExportStartResponse {
                job_id: JOB.parse().unwrap(),
            },
            request_id: REQUEST.parse().unwrap(),
        };
        assert_eq!(
            serde_json::to_value(&body).unwrap(),
            fixture(FIXTURE_EXPORT_STARTED)
        );
    }

    #[test]
    fn the_export_status_answer_is_the_fixture_api_gw_reads() {
        let body = ApiResponse {
            data: JobStatus {
                job_id: JOB.parse().unwrap(),
                tenant_id: TENANT.parse().unwrap(),
                status: crate::export::Status::Completed,
                entries_exported: 57,
                total_entries: Some(57),
                destination: crate::export::Destination::S3 {
                    bucket: "acme-audit".to_owned(),
                    prefix: "occam/".to_owned(),
                    endpoint: None,
                    region: "gra".to_owned(),
                },
                created_at: at("2026-09-29T12:00:00Z"),
                completed_at: Some(at("2026-09-29T12:00:05Z")),
                error: None,
            },
            request_id: REQUEST.parse().unwrap(),
        };
        assert_eq!(
            serde_json::to_value(&body).unwrap(),
            fixture(FIXTURE_EXPORT_STATUS)
        );
    }

    #[test]
    fn the_listing_answer_is_the_fixture_api_gw_reads() {
        let entry = EntryView {
            seq: 4821,
            timestamp: at("2026-09-29T12:00:00Z"),
            tenant_id: TENANT.parse().unwrap(),
            actor: ActorType::Admin,
            actor_id: "dashboard-admin".to_owned(),
            action: AuditAction::EnclaveRevoked,
            enclave_id: Some("5b49c35e-1d2a-4f3b-8c4d-9e0f1a2b3c4d".parse().unwrap()),
            details: serde_json::json!({"reason": "admin_revoked"}),
            details_withheld: false,
            hmac: vec![1, 2, 3],
        };
        let query = ListQuery {
            tenant_id: None,
            offset: None,
            limit: None,
            action: None,
            actor: None,
            enclave_id: None,
            after: None,
            before: None,
            before_seq: None,
            legacy_details: LegacyDetails::Open,
        };
        assert_eq!(
            list_body(&[entry], Some(1), &query, REQUEST.parse().unwrap()),
            fixture(FIXTURE_LIST_PAGE)
        );
    }

    /// An entry of the fixtures' tenant, its details made as both engines
    /// make them (`audit_log::listed_details`): `opened`, or withheld.
    fn listed(seq: u64, when: &str, opened: Option<&[u8]>) -> EntryView {
        let (details, details_withheld) = crate::audit_log::listed_details(opened);
        EntryView {
            seq,
            timestamp: at(when),
            tenant_id: TENANT.parse().unwrap(),
            actor: ActorType::Admin,
            actor_id: "dashboard-admin".to_owned(),
            action: AuditAction::EnclaveRevoked,
            enclave_id: Some("5b49c35e-1d2a-4f3b-8c4d-9e0f1a2b3c4d".parse().unwrap()),
            details,
            details_withheld,
            hmac: vec![1, 2, 3],
        }
    }

    /// A page of an export holding an entry opened and one written before
    /// 2026-09-29, as the engines list them under `legacy_details=withhold`,
    /// is the fixture api-gw's tests and the SDK's read: the withheld entry's
    /// `details` the marker and `details_withheld` true; the opened one
    /// carries no `details_withheld` at all, so every other answer keeps its
    /// shape (A-CSV, 2026-10-06).
    #[test]
    fn the_withheld_listing_answer_is_the_fixture_api_gw_reads() {
        let page = [
            listed(12_240, "2026-09-30T08:00:00Z", Some(br#"{"reason":"admin_revoked"}"#.as_slice())),
            listed(4821, "2026-09-28T12:00:00Z", None),
        ];
        let query = ListQuery {
            tenant_id: Some(TENANT.parse().unwrap()),
            offset: None,
            limit: Some(200),
            action: None,
            actor: None,
            enclave_id: None,
            after: None,
            before: None,
            before_seq: None,
            legacy_details: LegacyDetails::Withhold,
        };
        let body = list_body(&page, Some(2), &query, REQUEST.parse().unwrap());
        assert_eq!(body, fixture(FIXTURE_LIST_PAGE_WITHHELD));
        assert_eq!(
            body["data"][1]["details"],
            crate::details_envelope::LEGACY_DETAILS_MARKER,
            "the marker is the documented one"
        );
    }

    /// A page holding an entry of a deleted tenant whose encryption key is
    /// destroyed, as the pg engine lists it (`audit_log::listed_key_destroyed`),
    /// is the fixture the SDK's and the dashboard's tests read: `details` the
    /// marker and `details_withheld` true, so api-gw counts it with the
    /// withheld details (2026-10-14).
    #[test]
    fn the_key_destroyed_listing_answer_is_the_fixture_the_clients_read() {
        let (details, details_withheld) = crate::audit_log::listed_key_destroyed();
        let destroyed = EntryView {
            seq: 9310,
            timestamp: at("2026-10-03T12:00:00Z"),
            tenant_id: "1aaddd80-0000-4000-8000-000000000001".parse().unwrap(),
            actor: ActorType::Admin,
            actor_id: "dashboard-admin".to_owned(),
            action: AuditAction::EnclaveRevoked,
            enclave_id: Some("5b49c35e-1d2a-4f3b-8c4d-9e0f1a2b3c4d".parse().unwrap()),
            details,
            details_withheld,
            hmac: vec![1, 2, 3],
        };
        let page = [
            listed(12_240, "2026-09-30T08:00:00Z", Some(br#"{"reason":"admin_revoked"}"#.as_slice())),
            destroyed,
        ];
        let query = ListQuery {
            tenant_id: None,
            offset: None,
            limit: Some(200),
            action: None,
            actor: None,
            enclave_id: None,
            after: None,
            before: None,
            before_seq: None,
            legacy_details: LegacyDetails::Withhold,
        };
        let body = list_body(&page, Some(2), &query, REQUEST.parse().unwrap());
        assert_eq!(body, fixture(FIXTURE_LIST_PAGE_KEY_DESTROYED));
        assert_eq!(body["data"][1]["details"], crate::destroyed_keys::KEY_DESTROYED_MARKER);
        assert_eq!(body["data"][1]["details_withheld"], true);
        assert_ne!(
            crate::destroyed_keys::KEY_DESTROYED_MARKER,
            crate::details_envelope::LEGACY_DETAILS_MARKER,
            "a reader tells the two apart"
        );
    }

    /// The parameter api-gw's `export.csv` sends on every page
    /// (`tests/fixtures/export_page_query.txt`, which api-gw's test holds its
    /// requests to) makes a listing that withholds format-1 details; none, or
    /// `open`, one that opens them, as every listing did until 2026-10-06.
    #[test]
    fn the_export_query_asks_audit_svc_to_withhold() {
        let read = |q: &str| {
            let uri: axum::http::Uri = format!("/api/v1/audit?{q}").parse().expect("a URI");
            let Query(params) = Query::<ListParams>::try_from_uri(&uri).expect("the parameters parse");
            query_of(params).expect("a valid listing")
        };
        assert_eq!(read(FIXTURE_EXPORT_PAGE_QUERY.trim()).legacy_details, LegacyDetails::Withhold);
        assert_eq!(read("limit=200&offset=400").legacy_details, LegacyDetails::Open);
        assert_eq!(read("legacy_details=open").legacy_details, LegacyDetails::Open);
    }

    /// What every page of api-gw's `export.csv` sends since 2026-12-20
    /// (`tests/fixtures/export_cursor_query.txt`, which api-gw's test holds its
    /// requests to): `count=false` is read as no total, and `before_seq` as
    /// the cursor. Absent, a listing is counted and has no cursor, as before.
    #[test]
    fn the_export_cursor_query_is_read_as_a_cursor_without_a_count() {
        let read = |q: &str| {
            let uri: axum::http::Uri = format!("/api/v1/audit?{q}").parse().expect("a URI");
            let Query(params) = Query::<ListParams>::try_from_uri(&uri).expect("the parameters parse");
            params
        };
        let cursor = read(FIXTURE_EXPORT_CURSOR_QUERY.trim());
        assert_eq!((cursor.count, cursor.before_seq), (Some(false), Some(4821)));
        assert_eq!(query_of(cursor).expect("a valid listing").before_seq, Some(4821));
        let plain = read("limit=200&offset=400");
        assert_eq!((plain.count, plain.before_seq), (None, None));
    }

    /// A `legacy_details` that names no mode is refused before the database
    /// is asked; the export's own gets past the parse to the unreachable
    /// database, which answers 500 - so the 400 is the parameter's.
    #[tokio::test]
    async fn an_unknown_legacy_details_is_a_400_and_the_export_s_reaches_the_database() {
        let line = authorised_status_line("/api/v1/audit?legacy_details=withold").await;
        assert!(line.starts_with("HTTP/1.1 400"), "answered {line:?}");
        let export = format!("/api/v1/audit?{}", FIXTURE_EXPORT_PAGE_QUERY.trim());
        let line = authorised_status_line(&export).await;
        assert!(line.starts_with("HTTP/1.1 500"), "answered {line:?}");
    }
}

/// S-DBROLES (2026-11-13): audit-svc's own database role, `occam_audit`, runs
/// the engine on the schema's migrations applied in a scratch database, and is
/// refused the tables it is not granted.
#[cfg(test)]
mod db_role_tests {
    use std::sync::Arc;

    use occam_shared::kms_client::{EncryptingMockKmsClient, KmsClient};
    use occam_shared::service_identity::Service;
    use occam_shared::service_roles_fixture::{is_permission_denied, test_url, ScratchDb};
    use occam_shared::types::{ActorType, AuditAction};
    use uuid::Uuid;

    use crate::audit_log::{CreateAuditEntryRequest, ListQuery, WalkRange};
    use crate::details_envelope::LegacyDetails;
    use crate::pg_engine::PgAuditLogEngine;

    /// The engine as `occam_audit`: two entries (the chain key created and
    /// registered in `kms_keys`, the data key, `nextval` of the sequence,
    /// `audit_log`), listed, counted and the chain verified (`tenants` read).
    /// Then the tables of other services, refused, and a DELETE on its own
    /// log refused (the purge is `occam_audit_purge`'s alone).
    ///
    /// To watch it fail: drop a privilege of `occam_audit` from the schema's
    /// service-roles block.
    #[tokio::test]
    #[ignore = "pg_integration: needs OCCAM_TEST_DATABASE_URL (a superuser)"]
    async fn pg_integration_audit_svc_runs_as_its_own_role() {
        let Some(url) = test_url() else { return };
        let db = ScratchDb::new(&url).await;
        let tenant = Uuid::new_v4();
        let s = tenant.simple().to_string();
        sqlx::query(
            "INSERT INTO tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref) \
             VALUES ($1, $2, 'eu-west-gra', $3, $4)",
        )
        .bind(tenant)
        .bind(format!("t-{s}"))
        .bind(format!("T_{s}_ENC"))
        .bind(format!("T_{s}_PKI"))
        .execute(&db.admin)
        .await
        .expect("the tenant");
        assert_eq!(db.memberships(Service::AuditSvc).await, 0, "occam_audit is a member of a role");
        let pool = db.pool_as(Service::AuditSvc).await;
        let kms: Arc<dyn KmsClient> = Arc::new(EncryptingMockKmsClient::new());
        let engine = PgAuditLogEngine::new(Arc::clone(&kms), pool.clone(), "eu-west-gra".into());
        for n in 0..2 {
            let request = CreateAuditEntryRequest {
                tenant_id: tenant,
                actor: ActorType::Admin,
                actor_id: "role".into(),
                action: AuditAction::EnclaveRevoked,
                enclave_id: None,
                details_plaintext: format!(r#"{{"n":{n}}}"#).into_bytes(),
            };
            engine.create_entry(&request).await.expect("an entry written as occam_audit");
        }
        let query = ListQuery {
            tenant_id: Some(tenant),
            offset: None,
            limit: None,
            action: None,
            actor: None,
            enclave_id: None,
            after: None,
            before: None,
            before_seq: None,
            legacy_details: LegacyDetails::Open,
        };
        assert_eq!(engine.list_entries(&query).await.expect("list").len(), 2);
        assert_eq!(engine.count_entries(&query).await.expect("count"), 2);
        let verdict = engine.verify_chain(tenant, false, &WalkRange::default(), None).await.expect("verify");
        assert_eq!(verdict.entries_verified, 2, "{}", verdict.message);

        for refused in [
            "SELECT 1 FROM policies LIMIT 1",
            "SELECT 1 FROM enclaves LIMIT 1",
            "SELECT 1 FROM released_secrets LIMIT 1",
            "DELETE FROM audit_log",
            "UPDATE tenants SET status = status",
            "TRUNCATE audit_export_jobs",
        ] {
            let r = sqlx::query(refused).execute(&pool).await;
            assert!(is_permission_denied(&r), "occam_audit ran `{refused}`: {r:?}");
        }
        pool.close().await;
        db.drop().await;
    }

    /// API-1 (review of 2026-12-05): an export job recorded by one replica,
    /// as `occam_audit`, is read by another replica over a pool of its own,
    /// through every state; a job left `running` past the stale bound is
    /// answered `failed`. And a start deletes the tenant's finished jobs
    /// past its newest `KEPT_JOBS`, as `occam_audit` (the DELETE it is
    /// granted), never a running one nor another tenant's.
    ///
    /// To watch it fail: drop `audit_export_jobs` from `occam_audit`'s grants
    /// in the schema's service-roles block (or its DELETE alone), make
    /// `PgJobs::get` skip `FAIL_STALE_JOB_SQL`, or drop `status IN
    /// ('completed', 'failed') OR` from `PRUNE_JOBS_SQL`.
    #[tokio::test]
    #[ignore = "pg_integration: needs OCCAM_TEST_DATABASE_URL (a superuser)"]
    async fn pg_integration_export_jobs_are_read_by_every_replica() {
        use crate::export::{Destination, JobStatus, JobStore, PgJobs, Status, STALE_REASON};
        let Some(url) = test_url() else { return };
        let db = ScratchDb::new(&url).await;
        let (pool_a, pool_b) = (db.pool_as(Service::AuditSvc).await, db.pool_as(Service::AuditSvc).await);
        let first = PgJobs::new(pool_a.clone());
        let second = PgJobs::new(pool_b.clone());
        let job = JobStatus {
            job_id: Uuid::new_v4(),
            tenant_id: Uuid::new_v4(),
            status: Status::Pending,
            entries_exported: 0,
            total_entries: None,
            destination: Destination::Syslog {
                host: "syslog.example.com".into(),
                port: 6514,
                use_tls: true,
                facility: None,
            },
            created_at: chrono::Utc::now(),
            completed_at: None,
            error: None,
        };
        first.insert(&job).await.expect("recorded as occam_audit");
        let read = second.get(job.job_id).await.expect("read").expect("the other replica knows the job");
        assert_eq!(read.status, Status::Pending);
        assert!(matches!(read.destination, Destination::Syslog { port: 6514, .. }), "{:?}", read.destination);
        first.set_running(job.job_id).await.expect("running");
        first.set_total(job.job_id, 7).await.expect("total");
        let read = second.get(job.job_id).await.expect("read").expect("job");
        assert_eq!((read.status, read.total_entries), (Status::Running, Some(7)));
        first.finish(job.job_id, Ok(7)).await.expect("finished");
        let read = second.get(job.job_id).await.expect("read").expect("job");
        assert_eq!((read.status, read.entries_exported), (Status::Completed, 7));
        assert!(read.completed_at.is_some());
        assert!(second.get(Uuid::new_v4()).await.expect("read").is_none(), "an id nobody recorded");

        // A replica that stopped mid-export: its job is answered failed once stale.
        let stale = JobStatus { job_id: Uuid::new_v4(), created_at: chrono::Utc::now() - chrono::Duration::hours(2), ..job.clone() };
        first.insert(&stale).await.expect("recorded");
        first.set_running(stale.job_id).await.expect("running");
        let read = second.get(stale.job_id).await.expect("read").expect("job");
        assert_eq!(read.status, Status::Failed);
        assert_eq!(read.error.as_deref(), Some(STALE_REASON));

        // Retention: one tenant's finished jobs past its newest KEPT_JOBS go
        // at its next start; a running job and another tenant's job stay.
        let (tenant, other) = (Uuid::new_v4(), Uuid::new_v4());
        let aged = |tenant_id: Uuid, secs: i64| JobStatus {
            job_id: Uuid::new_v4(),
            tenant_id,
            created_at: chrono::Utc::now() - chrono::Duration::seconds(secs),
            ..job.clone()
        };
        let (oldest, running, theirs) = (aged(tenant, 3000), aged(tenant, 2900), aged(other, 3000));
        for j in [&oldest, &running, &theirs] {
            first.insert(j).await.expect("recorded");
        }
        first.finish(oldest.job_id, Ok(0)).await.expect("finished");
        first.finish(theirs.job_id, Ok(0)).await.expect("finished");
        first.set_running(running.job_id).await.expect("running");
        sqlx::query(
            "INSERT INTO audit_export_jobs (job_id, tenant_id, status, destination, created_at, completed_at) \
             SELECT gen_random_uuid(), $1, 'completed', '{}'::jsonb, NOW() - (g * INTERVAL '1 second'), NOW() \
             FROM generate_series(1, $2) AS g",
        )
        .bind(tenant)
        .bind(crate::export::KEPT_JOBS)
        .execute(&db.admin)
        .await
        .expect("the newer jobs");
        second.insert(&aged(tenant, 0)).await.expect("a start that prunes, as occam_audit");
        assert!(second.get(oldest.job_id).await.expect("read").is_none(), "a finished job past the newest is kept");
        assert!(second.get(running.job_id).await.expect("read").is_some(), "a job being run was deleted");
        assert!(second.get(theirs.job_id).await.expect("read").is_some(), "another tenant's job was deleted");
        let held: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_export_jobs WHERE tenant_id = $1")
            .bind(tenant)
            .fetch_one(&db.admin)
            .await
            .expect("count");
        assert_eq!(held, crate::export::KEPT_JOBS + 2, "the newest, the running one and the one just started");
        pool_a.close().await;
        pool_b.close().await;
        db.drop().await;
    }
}
