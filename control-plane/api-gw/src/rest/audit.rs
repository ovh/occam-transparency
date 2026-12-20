//! Audit log endpoints.
//!
//! ```text
//! GET    /audit                - query audit log entries (proxied to audit-svc, decrypted)
//! DELETE /audit                - purge (admin)
//! POST   /audit/verify         - walk and recompute the tenant's MAC chain (admin)
//! GET    /audit/export.csv     - the entries in scope, filtered, as a file
//! POST   /audit/export         - start an archival job to S3 or syslog
//! GET    /audit/export/:job_id - that job's state
//! ```
//!
//! Filters (`action`, `actor_type`, `enclave_id`) are applied by audit-svc in
//! SQL, before it pages, since 2026-09-29, and a value that names nothing is a
//! 400; `total` counts the matching entries.
//!
//! The `GET /audit` handler proxies to `audit-svc GET /api/v1/audit` which
//! decrypts entry details on-the-fly via KMS.  Direct DB reads are avoided so
//! the encrypted `details` column is never returned in plaintext.
//!
//! `export.csv` asks audit-svc to withhold the details of entries written
//! before 2026-09-29 (`details_format = 1`, one OKMS call each, not migrated
//! by the user's decision of that day): they are exported with their columns
//! and a fixed marker for details, counted in `X-Occam-Export-Details-Withheld`
//! and in the export's audit entry (A-CSV, 2026-10-06). `GET /audit` still
//! opens them, a page at a time.

use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use occam_shared::audit_client::AuditEntry;
use occam_shared::{ActorType, AuditAction, OccamErrorCode};

use crate::middleware::auth::AuthIdentity;
use crate::middleware::tenant_ctx::TenantCtx;
use crate::AppState;

use super::error_response;

// ═══════════════════════════════════════════════════════════════════════════
// Public types
// ═══════════════════════════════════════════════════════════════════════════

/// Query parameters accepted by the api-gw audit endpoint.
#[derive(Debug, Deserialize)]
pub struct AuditQuery {
    /// Filter by action string (forwarded to audit-svc).
    pub action: Option<String>,
    /// Filter by actor type string (forwarded to audit-svc as `actor`).
    pub actor_type: Option<String>,
    /// Page offset (forwarded to audit-svc).
    #[serde(default)]
    pub offset: u64,
    /// Maximum entries to return (forwarded to audit-svc, capped at 200).
    #[serde(default = "default_limit")]
    pub limit: u64,
    /// Filter by enclave ID (forwarded to audit-svc).
    pub enclave_id: Option<Uuid>,
    /// Restrict an admin's fleet-wide listing to one tenant.
    ///
    /// Ignored for non-admins, who always see their own tenant and
    /// nothing else. Supplying it is how an admin narrows the view;
    /// omitting it is how they see the fleet.
    pub tenant_id: Option<Uuid>,
}

/// How many entries `GET /audit` returns when `limit` is absent. Read by the
/// conformance suite in `rest::mod`, which holds `openapi.json` to it.
pub const fn default_limit() -> u64 {
    100
}

/// The largest `limit` `GET /audit` honours; a larger one is cut to this.
pub const AUDIT_LIMIT_MAX: u64 = 200;

/// Why `query`'s `action` or `actor_type` names nothing, or `None`.
///
/// Refused here as well as in audit-svc, so the caller gets api-gw's error
/// shape (400 `ValidationFailed`) with the reason, and no audit-svc round
/// trip is spent. Until 2026-09-29 audit-svc dropped such a value and
/// returned the listing unfiltered. Parsed with serde, the spelling audit-svc
/// stores and filters on.
fn filter_refusal(query: &AuditQuery) -> Option<String> {
    if let Some(action) = &query.action {
        if serde_json::from_value::<AuditAction>(serde_json::Value::String(action.clone())).is_err() {
            return Some(format!(
                "action {action:?} is not an audit action (dot notation, e.g. enclave.revoked)"
            ));
        }
    }
    if let Some(actor) = &query.actor_type {
        if serde_json::from_value::<ActorType>(serde_json::Value::String(actor.clone())).is_err() {
            return Some(format!(
                "actor_type {actor:?} is not an actor type (admin, user, client, agent or system)"
            ));
        }
    }
    None
}

/// One audit entry as `GET /audit` and `export.csv` hand it out, made from
/// audit-svc's `EntryView` by [`transform_entry`].
///
/// A struct rather than a `json!` literal since 2026-09-29, so that
/// `tools/gen-openapi.py` can hold the `AuditEntry` schema to its fields
/// (`STRUCT_CHECKS`): the schema had described `id` as a UUID, a `tenant_id`
/// and a `created_at` that no answer ever carried.
#[derive(Debug, Clone, Serialize)]
pub struct AuditEntryView {
    /// The entry's `seq`, as a string.
    pub id: String,
    /// When it was written, RFC 3339.
    pub timestamp: String,
    /// The actor's id - a subject, an enclave id, a tenant id - not its type.
    pub actor: String,
    /// Dot notation, e.g. `enclave.revoked`.
    pub action: String,
    /// Inferred from the action's prefix by [`infer_resource_type`].
    pub resource_type: &'static str,
    /// The enclave the entry is about, or `""`.
    pub resource_id: String,
    /// The decrypted details: JSON text, or audit-svc's base64url of a
    /// plaintext that was not JSON - or, in `export.csv`, audit-svc's marker
    /// for an entry it withheld.
    pub details: String,
    /// Always `""`: no address is stored. Kept for the dashboard's type.
    pub ip_address: String,
    /// Whether audit-svc withheld this entry's details - written before
    /// 2026-09-29 (`details_format = 1`) and listed unopened, `details` its
    /// fixed marker - which only `export.csv` asks for. Counted from here,
    /// never from the text, which a stored plaintext could equal. Not
    /// serialised: the listing's JSON and the CSV columns are unchanged.
    #[serde(skip)]
    pub details_withheld: bool,
}

/// How audit-svc lists an entry sealed under OKMS before 2026-09-29
/// (`details_format = 1`), which costs one OKMS call to open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LegacyDetails {
    /// Opened: `GET /audit`, at most [`AUDIT_LIMIT_MAX`] entries a page.
    Open,
    /// Listed unopened, `details` audit-svc's fixed marker: `export.csv`,
    /// which pages through a whole trail and cannot pay one OKMS round trip
    /// per old entry within its 10 s a page (A-CSV, 2026-10-06).
    Withhold,
}

/// The query pair that asks audit-svc to withhold, as its `ListParams`
/// reads it. Written once in `audit-svc/tests/fixtures/export_page_query.txt`,
/// to which a test on each side holds its code.
const WITHHOLD_LEGACY_DETAILS: (&str, &str) = ("legacy_details", "withhold");

/// The query pair that asks audit-svc for no `total`, so no `COUNT(*)`
/// (`ListParams::count`), and the name of its cursor (`before_seq`): what
/// every page of `export.csv` sends since 2026-12-20. Written once in
/// `audit-svc/tests/fixtures/export_cursor_query.txt`, to which a test on
/// each side holds its code.
const NO_TOTAL: (&str, &str) = ("count", "false");
const BEFORE_SEQ: &str = "before_seq";

/// The `export.csv` header counting the entries exported with audit-svc's
/// marker in place of their details.
const DETAILS_WITHHELD_HEADER: &str = "x-occam-export-details-withheld";

/// Where a page of audit-svc's listing starts: at an `offset` with its
/// `total` (`GET /audit`, whose callers page by number), or below a `seq`
/// with no `total` (`export.csv`, which walks the whole trail).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PageAt {
    /// Skip this many entries, and count them all.
    Offset(u64),
    /// The entries below this `seq` (`None`: from the newest), uncounted.
    Below(Option<u64>),
}

/// One page from audit-svc: the entries, and `total` - the number of
/// entries its filters match (filtered since 2026-09-29), when it said.
struct AuditPage {
    rows: Vec<AuditEntryView>,
    total: Option<u64>,
}

/// Query string of `POST /audit/verify`.
#[derive(Debug, Deserialize)]
pub struct VerifyChainQuery {
    /// Which tenant's chain to walk.
    ///
    /// Required for an administrator, whose own token carries the system
    /// tenant and whose audit view is fleet-wide. A chain is per-tenant -
    /// there is no such thing as verifying "every tenant's chain" in one
    /// answer, because a break in one says nothing about another.
    pub tenant_id: Option<Uuid>,

    /// Also check entries written before the MAC scheme changed.
    ///
    /// Those cost one OKMS round trip each, so this is off unless asked for.
    /// Without it they come back counted as `entries_unverifiable`, which is
    /// the honest answer rather than a cheap one.
    #[serde(default)]
    pub verify_legacy: bool,

    /// Walk from this entry rather than from the start of the chain.
    ///
    /// Its link to the entries before it is not checked, and the answer says
    /// so in `anchored_at_seq`. For a chain whose head was purged, or whose
    /// older entries were MACed by a build that got it wrong.
    #[serde(default)]
    pub from_seq: Option<u64>,

    /// Walk up to this entry (S-AUDWALK, 2026-11-10). A walk covers one page
    /// of at most 10,000 entries anyway; the answer's `complete`,
    /// `next_from_seq` and `last_hmac` say where the next page starts.
    #[serde(default)]
    pub to_seq: Option<u64>,

    /// The previous page's `last_hmac`, with `from_seq` its
    /// `next_from_seq`: the page's first entry must link to it, so the pages
    /// are verified as one walk.
    #[serde(default)]
    pub expected_prev_hmac: Option<String>,

    /// With `expected_head_hmac`: a head kept from an earlier verification
    /// (its `head.seq`), forwarded to audit-svc as `expected_head`. The answer
    /// then says whether that entry is still there (`matched`), was removed by
    /// a recorded purge (`purged`), or is gone or altered (`missing`,
    /// `differs`, both a break). Since 2026-10-05 (audit of 2026-10-03).
    #[serde(default)]
    pub expected_head_seq: Option<u64>,

    /// With `expected_head_seq`: the kept head's `hmac`, base64url.
    #[serde(default)]
    pub expected_head_hmac: Option<String>,
}

/// The `expected_head` object audit-svc reads, from the two query
/// parameters: both or neither, since a head is one entry's `seq` and MAC.
fn expected_head_of(params: &VerifyChainQuery) -> Result<Option<serde_json::Value>, &'static str> {
    match (params.expected_head_seq, params.expected_head_hmac.as_deref()) {
        (None, None) => Ok(None),
        (Some(seq), Some(hmac)) => Ok(Some(serde_json::json!({ "seq": seq, "hmac": hmac }))),
        _ => Err("expected_head_seq and expected_head_hmac go together: a kept head is both"),
    }
}

/// The body api-gw hands audit-svc's `POST /api/v1/audit/verify`: the
/// caller's range (`from_seq`, `to_seq`, `expected_prev_hmac`, S-AUDWALK)
/// and kept head, for the tenant `listing_scope` chose.
fn verify_body(
    tenant_id: Uuid,
    params: &VerifyChainQuery,
    expected_head: Option<serde_json::Value>,
) -> serde_json::Value {
    serde_json::json!({
        "tenant_id": tenant_id,
        "verify_legacy": params.verify_legacy,
        "from_seq": params.from_seq,
        "to_seq": params.to_seq,
        "expected_prev_hmac": params.expected_prev_hmac,
        "expected_head": expected_head,
    })
}

/// Request body for `POST /audit/export`.
///
/// This is the **archival** path: audit-svc writes the export to an S3 bucket
/// or a syslog host that the caller names. It is not a download - there is no
/// endpoint anywhere that returns the artefact, and there never was. For a
/// file in the operator's hands, `GET /audit/export.csv` is the one.
#[derive(Debug, Deserialize)]
pub struct ExportRequest {
    /// Output format: `"csv"` (default) or `"json"`.
    #[serde(default = "default_format")]
    pub format: String,
    /// ISO 8601 start datetime (inclusive). Defaults to 30 days ago if absent.
    pub from: Option<String>,
    /// ISO 8601 end datetime (inclusive). Defaults to now if absent.
    pub to: Option<String>,
    /// Where audit-svc writes the export.
    ///
    /// Forwarded verbatim to `audit_svc::export::Destination`, a tagged enum:
    /// `{"type":"s3",...}` or `{"type":"syslog",...}`. It is **required** there -
    /// non-`Option`, no serde default - and api-gw did not send it at all,
    /// so every request failed to deserialise upstream and came back to the
    /// operator as a 500 blaming the audit service.
    pub destination: Option<serde_json::Value>,
}

fn default_format() -> String {
    "csv".to_string()
}

/// Response for `POST /audit/export`.
#[derive(Debug, Serialize)]
pub struct ExportJobResponse {
    pub job_id: Uuid,
    pub status: String,
    pub format: String,
    pub message: String,
}

// ═══════════════════════════════════════════════════════════════════════════
// Router
// ═══════════════════════════════════════════════════════════════════════════

/// Register audit routes.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/audit", get(list_audit).delete(purge_audit))
        .route("/audit/verify", post(verify_chain))
        .route("/audit/export", post(request_export))
        .route("/audit/export.csv", get(export_csv))
        .route("/audit/export/{job_id}", get(export_status))
}

// ═══════════════════════════════════════════════════════════════════════════
// Handlers
// ═══════════════════════════════════════════════════════════════════════════

/// `GET /audit` - proxy to audit-svc for decrypted audit entries.
///
/// Requires an authenticated tenant context.  Forwards pagination and filter
/// params to `audit-svc GET /api/v1/audit` and returns the `data` array.
async fn list_audit(
    State(state): State<AppState>,
    Query(query): Query<AuditQuery>,
    request: axum::extract::Request,
) -> impl IntoResponse {
    let Some(ctx) = request.extensions().get::<TenantCtx>() else {
        return error_response(
            StatusCode::UNAUTHORIZED,
            OccamErrorCode::TenantMismatch,
            "Missing tenant context",
        );
    };
    let own_tenant = ctx.tenant_id;
    let is_admin = request
        .extensions()
        .get::<AuthIdentity>()
        .is_some_and(|i| i.is_admin);

    // Which tenant's entries to return.
    //
    // A non-admin sees their own and nothing else. An admin sees the
    // fleet unless they name a tenant.
    //
    // Scoping every caller to their own tenant meant the dashboard's
    // audit page could never show anything: an admin token carries no
    // tenant claim, so auth.rs scopes it to the system tenant, which
    // has no entries and is not even seeded. Observed 2026-09-15 with
    // a real enrolment recorded in the database and an empty page
    // above it. auth.rs already warned about this shape: handlers
    // that enumerate across tenants must check `is_admin` and must
    // not trust tenant_id alone.
    //
    // SECURITY: an admin token now reads every tenant's audit trail.
    // That is the point of a fleet view and it is a real widening -
    // the narrower alternative was to require an explicit
    // tenant_id. is_admin comes only from a verified realm role
    // (auth.rs), never from claim absence.
    let scope_tenant: Option<Uuid> = if is_admin {
        query.tenant_id
    } else {
        Some(own_tenant)
    };

    if let Some(reason) = filter_refusal(&query) {
        return error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, &reason);
    }

    let limit = query.limit.min(AUDIT_LIMIT_MAX);
    let url = format!("{}/api/v1/audit", state.audit_svc_url);

    // One request builder for this page and for every page of `export.csv`,
    // so the two cannot forward the filters differently. A page of the
    // listing opens every entry it holds, the old ones through OKMS.
    let page = match fetch_audit_page(
        &state,
        &url,
        &query,
        scope_tenant,
        limit,
        PageAt::Offset(query.offset),
        LegacyDetails::Open,
    )
    .await
    {
        Ok(p) => p,
        Err(rendered) => return *rendered,
    };

    // `total` is audit-svc's count of the entries its filters match; a
    // service that sends none gets the page's length, as before.
    let total = page.total.unwrap_or(page.rows.len() as u64);
    let paginated = serde_json::json!({
        "data": page.rows,
        "total": total,
        "offset": query.offset,
        "limit": limit
    });
    (StatusCode::OK, Json(paginated)).into_response()
}

/// `POST /audit/export` - request an async audit log export.
///
/// Proxies to `audit-svc POST /api/v1/audit/export`, emits `AuditExportRequested`,
/// and returns a job_id for polling via `GET /audit/export/:job_id`.
async fn request_export(
    State(state): State<AppState>,
    Extension(tenant_ctx): Extension<TenantCtx>,
    identity: Option<Extension<crate::middleware::auth::AuthIdentity>>,
    Query(filter): Query<crate::rest::scope::TenantFilter>,
    Json(body): Json<ExportRequest>,
) -> impl IntoResponse {
    // Was `tenant_ctx.tenant_id` directly - the same defect as `purge_audit`
    // one function below, fixed there and left here. An admin token carries
    // the system tenant, which owns no entries, so the job covered zero rows
    // while the page above it listed the whole fleet.
    //
    // `None` here means every tenant, which is what audit-svc already does
    // with an absent tenant_id on the listing path.
    let tenant_id = crate::rest::scope::listing_scope(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
        filter.tenant_id,
    );

    if body.format != "csv" && body.format != "json" {
        return error_response(
            StatusCode::BAD_REQUEST,
            OccamErrorCode::MalformedQuote,
            "format must be 'csv' or 'json'",
        );
    }

    // audit-svc's `tenant_id` is a `Uuid`, not an `Option<Uuid>`: this job
    // archives one tenant's trail. A fleet-wide admin read has no value to put
    // there, so the tenant is named rather than guessed.
    let Some(tenant_id) = tenant_id else {
        return error_response(
            StatusCode::BAD_REQUEST,
            OccamErrorCode::ValidationFailed,
            "An archival export covers one tenant. Name it with ?tenant_id=, or use \
              GET /audit/export.csv for a fleet-wide download.",
        );
    };

    if let Some(reason) = export_window_refusal(&body) {
        return error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, &reason);
    }

    let Some(destination) = body.destination.clone() else {
        return error_response(
            StatusCode::NOT_IMPLEMENTED,
            OccamErrorCode::ValidationFailed,
            "This endpoint archives to an S3 bucket or a syslog host and needs a \
              `destination`. There is no dashboard screen that configures one, and no \
              endpoint returns the artefact. For a file now, use GET /audit/export.csv.",
        );
    };

    // Stored before audit-svc is asked to start the job, and the job is not
    // asked for without it (2026-09-28: an audit entry is mandatory).
    let actor_id = crate::middleware::auth::audit_actor_id(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
    );
    let actor = crate::middleware::auth::audit_actor_type(identity.as_ref().map(|e| &e.0));
    if require_export_entry(&state, tenant_id, actor, actor_id, &body).await.is_err() {
        return crate::rest::audit_unavailable();
    }

    let job_id = match start_upstream_job(&state, tenant_id, destination, &body).await {
        Ok(id) => id,
        Err(rendered) => return *rendered,
    };

    (
        StatusCode::ACCEPTED,
        Json(ExportJobResponse {
            job_id,
            status: "pending".to_string(),
            format: body.format,
            message: format!("Export job {job_id} started. Poll GET /audit/export/{job_id}"),
        }),
    )
        .into_response()
}

/// Why an export's `from`/`to` cannot be forwarded, if it cannot.
///
/// audit-svc reads `after` and `before` as RFC 3339 (`DateTime<Utc>`), and
/// any other text failed its deserialisation, which came back here as a 500
/// "Audit service failed to start export" after the audit entry had been
/// stored (audit of 2026-10-03, low). Refused here, before the entry, with
/// the field named, since 2026-10-05.
fn export_window_refusal(body: &ExportRequest) -> Option<String> {
    [("from", body.from.as_deref()), ("to", body.to.as_deref())]
        .into_iter()
        .find_map(|(field, value)| {
            let value = value?;
            chrono::DateTime::parse_from_rfc3339(value).is_err().then(|| {
                format!("{field} is not an RFC 3339 date-time (e.g. 2026-10-05T00:00:00Z): {value:?}")
            })
        })
}

/// Asks audit-svc to start the archival job and answers the id it gave the
/// job, or the response to send instead (boxed, as `fetch_audit_page`'s).
///
/// Proxied in the shape audit-svc's `ExportRequest` declares: `destination`,
/// `after`, `before` - not `format`, `from`, `to`.
///
/// The job's id is audit-svc's, and nothing else names the job. Until
/// 2026-09-29 it was read at the top level of an answer that nests it under
/// `data`, never found, and replaced by `Uuid::new_v4()` - so every caller was
/// handed an id no job had, and polling it could only fail. An answer without
/// one is now a 502: the job may exist, and inventing an id for it would be
/// worse than saying it cannot be named.
async fn start_upstream_job(
    state: &AppState,
    tenant_id: Uuid,
    destination: serde_json::Value,
    body: &ExportRequest,
) -> Result<Uuid, Box<axum::response::Response>> {
    let url = format!("{}/api/v1/audit/export", state.audit_svc_url);
    let upstream_body = serde_json::json!({
        "tenant_id": tenant_id,
        "destination": destination,
        "after": body.from,
        "before": body.to,
    });
    let resp = match state.http_client.post(&url).json(&upstream_body).send().await {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, "audit-svc export request failed");
            return Err(Box::new(error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                OccamErrorCode::KmsUnavailable,
                "Audit service temporarily unavailable",
            )));
        }
    };
    if !resp.status().is_success() {
        tracing::error!(status = %resp.status(), "audit-svc export returned error");
        return Err(Box::new(error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            OccamErrorCode::KmsUnavailable,
            "Audit service failed to start export",
        )));
    }
    let answer = resp.json::<serde_json::Value>().await;
    if let Err(e) = &answer {
        tracing::error!(error = %e, "audit-svc export answer would not parse");
    }
    let job_id = answer.ok().as_ref().and_then(job_id_of);
    job_id.ok_or_else(|| {
        tracing::error!(%tenant_id, "audit-svc started an export and named no job id");
        Box::new(error_response(
            StatusCode::BAD_GATEWAY,
            OccamErrorCode::KmsUnavailable,
            "The audit service accepted the export but did not name the job; it cannot be polled",
        ))
    })
}

/// Store the `audit.export_requested` entry of an archival export, before
/// audit-svc is asked to start it.
///
/// The job id is audit-svc's and exists only once the job does, so the entry
/// describes the request instead: the format and the window. Until
/// 2026-09-28 it was written after the job started, with its id, and
/// fire-and-forget.
async fn require_export_entry(
    state: &AppState,
    tenant_id: Uuid,
    actor: ActorType,
    actor_id: String,
    body: &ExportRequest,
) -> Result<(), occam_shared::audit_client::AuditUnavailable> {
    state
        .audit_client
        .require(AuditEntry {
            tenant_id,
            actor,
            actor_id,
            action: AuditAction::AuditExportRequested,
            enclave_id: None,
            details_plaintext: format!(
                "export_requested: format={} from={} to={}",
                body.format,
                body.from.as_deref().unwrap_or("-"),
                body.to.as_deref().unwrap_or("-"),
            )
            .into_bytes(),
        })
        .await
}

/// The job id in audit-svc's answer to `POST /api/v1/audit/export`, which is
/// `{"data": {"job_id": …}, "request_id": …}` (`ApiResponse<ExportStartResponse>`,
/// held to `audit-svc/tests/fixtures/export_started.json` by audit-svc's own
/// test), or `None`. Never `request_id`, which names the request.
fn job_id_of(answer: &serde_json::Value) -> Option<Uuid> {
    answer
        .get("data")?
        .get("job_id")?
        .as_str()?
        .parse()
        .ok()
}

/// The owner of an export job, from audit-svc's answer to
/// `GET /api/v1/audit/export/{id}` (`ApiResponse<JobStatus>`, fixture
/// `export_status.json`): `data.tenant_id`, or `None`.
fn job_owner_of(answer: &serde_json::Value) -> Option<Uuid> {
    answer
        .get("data")?
        .get("tenant_id")?
        .as_str()?
        .parse()
        .ok()
}

/// Whether a caller whose listing scope is `scope` may read a job owned by
/// `owner`.
///
/// `scope` is `listing_scope`'s answer, as for every audit route: a tenant's
/// own tenant whatever it asked for; for an administrator, the tenant it
/// names with `?tenant_id=`, or `None` - the fleet - when it names none. A
/// job with no readable owner is nobody's.
///
/// Until 2026-09-29 the owner was compared with the token's tenant. An
/// administrator's token carries the system tenant, and `request_export`
/// makes an administrator name the job's tenant, so an administrator could
/// never read a job it had started: 404 every time.
fn may_read_job(scope: Option<Uuid>, owner: Option<Uuid>) -> bool {
    owner.is_some_and(|o| scope.is_none_or(|s| s == o))
}

/// `GET /audit/export/:job_id` - poll export job status.
///
/// Proxies to `audit-svc GET /api/v1/audit/export/:job_id`.
///
/// SECURITY: job ids are opaque but guessable-by-enumeration, and neither
/// this handler nor `audit-svc` used to check ownership - so any
/// authenticated caller could read any tenant's job, which exposes its
/// `tenant_id`, its entry counts and its destination (the S3 bucket and
/// prefix, or the syslog host and port). Every neighbouring handler in
/// this file takes `TenantCtx`; this one had been missed.
///
/// A job belonging to another tenant is reported as `404`, not `403`: a
/// 403 would confirm that the id exists. Who may read which job is
/// [`may_read_job`]: a tenant its own; an administrator the named tenant's,
/// or any with no tenant named.
async fn export_status(
    State(state): State<AppState>,
    Extension(tenant_ctx): Extension<TenantCtx>,
    identity: Option<Extension<AuthIdentity>>,
    Query(filter): Query<crate::rest::scope::TenantFilter>,
    Path(job_id): Path<Uuid>,
) -> impl IntoResponse {
    let not_found = || {
        error_response(StatusCode::NOT_FOUND, OccamErrorCode::ResourceNotFound, "Export job not found")
    };
    let scope = crate::rest::scope::listing_scope(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
        filter.tenant_id,
    );
    let url = format!("{}/api/v1/audit/export/{job_id}", state.audit_svc_url);
    let resp = match state.http_client.get(&url).send().await {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, "audit-svc export status unreachable");
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                OccamErrorCode::KmsUnavailable,
                "Audit service temporarily unavailable",
            );
        }
    };
    // audit-svc answers 404 for a job it does not hold (since 2026-09-29; a
    // 500 before), which is the same answer as a job that is not the caller's.
    if resp.status() == StatusCode::NOT_FOUND {
        return not_found();
    }
    // Its job store (the database since API-1) unreadable: unavailable, and
    // retried, never told as a missing job or a server fault.
    if resp.status() == StatusCode::SERVICE_UNAVAILABLE {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            OccamErrorCode::KmsUnavailable,
            "Audit service temporarily unavailable",
        );
    }
    if !resp.status().is_success() {
        tracing::error!(status = %resp.status(), "audit-svc export status refused");
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            OccamErrorCode::KmsUnavailable,
            "Audit service returned an error",
        );
    }
    let Ok(body) = resp.json::<serde_json::Value>().await else {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            OccamErrorCode::KmsUnavailable,
            "Failed to parse audit-svc response",
        );
    };
    // Forwarded only once it is confirmed the caller may read it; a body
    // without a usable owner is nobody's.
    if !may_read_job(scope, job_owner_of(&body)) {
        tracing::warn!(%job_id, ?scope, "export job outside the caller's scope");
        return not_found();
    }
    (StatusCode::OK, Json(body)).into_response()
}

/// One CSV field, RFC 4180.
///
/// Always quoted, with internal quotes doubled. Unconditional quoting is the
/// cheap way to be right: an audit `details` field carries operator-supplied
/// text, and a single comma or newline in it silently shifts every later
/// column of that row in a spreadsheet - a corruption that looks like data.
fn csv_field(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

/// How many entries one download may contain.
///
/// Bounded because this builds the whole file in memory before answering. The
/// async S3/syslog job is the path for an archive larger than this; the cap is
/// reported in the response header so a truncated file cannot be mistaken for
/// a complete one.
const CSV_MAX_ROWS: u64 = 50_000;

/// How many entries are requested from audit-svc per round trip.
const CSV_PAGE: u64 = 200;

/// `GET /audit/export.csv` - the audit log, as a file, now.
///
/// # Why this exists next to `POST /audit/export`
///
/// The dashboard's "Export CSV" button could never work, for two independent
/// reasons.
///
/// The body api-gw sent upstream was `{tenant_id, format, from, to}`, and
/// `audit_svc::export::ExportRequest` is `{tenant_id, destination, after,
/// before}` - `destination` being a required, non-`Option` tagged enum with no
/// serde default. Deserialisation could not succeed, so every click answered
/// 500 with a message blaming the audit service.
///
/// And even repaired, it would have handed the operator nothing: audit-svc
/// exports to an S3 bucket or a syslog host, and there is no endpoint anywhere
/// that returns the artefact. The button promised a file the product did not
/// produce.
///
/// That async path is a real feature - archival to an operator's own storage -
/// and is left alone. This is the other thing the button was asking for: the
/// rows on screen, in a file, synchronously, with no destination to configure.
/// Every column after `id`, in order. Read by the header and by the rows.
///
/// They were twelve lines apart and agreed by hand, which is the sort of thing
/// that survives until somebody adds a column - and then the export has a
/// header that does not describe its own contents.
const CSV_COLUMNS_AFTER_ID: [&str; 6] = [
    "timestamp",
    "actor",
    "action",
    "resource_type",
    "resource_id",
    "details",
];

/// The CSV header line, built from the same list the rows are.
fn csv_header() -> String {
    let mut h = String::from("id");
    for key in CSV_COLUMNS_AFTER_ID {
        h.push(',');
        h.push_str(key);
    }
    h.push('\n');
    h
}

/// One page of audit entries from audit-svc, or the response to send instead.
///
/// `Err` carries a rendered `Response` rather than an error type, because each
/// of the three failures here already had its own status, error code and log
/// line in the caller, and turning them into a single error variant would
/// either lose that or need a second enum to carry it back. It is boxed
/// because a `Response` is 128 bytes and `clippy::result_large_err` refuses to
/// let every success carry a failure's worth of stack - the same shape
/// `mrenclaves.rs` uses for `GuestParamsResult` and `secrets.rs` for
/// `protect_for_enclave`. This is a private helper, so boxing is free; the
/// three handlers in `enrollment-svc` cannot do it, and say why at their own
/// signatures.
///
/// Extracted so `export_csv` is the loop and this is the request; since
/// 2026-09-29 `GET /audit` sends its one page through it too, so the listing
/// and the download cannot forward the filters differently.
///
/// audit-svc answers 400 for a filter value it cannot parse. `filter_refusal`
/// stops those first, so a 400 here is a disagreement between the two
/// services, answered 400 with a generic message: the upstream text is not
/// relayed (`error_response`'s rule).
///
/// `legacy` says whether audit-svc opens the entries written before
/// 2026-09-29 or withholds their details ([`LegacyDetails`]); an audit-svc
/// older than that parameter ignores it and opens them.
async fn fetch_audit_page(
    state: &AppState,
    url: &str,
    query: &AuditQuery,
    scope: Option<Uuid>,
    want: u64,
    at: PageAt,
    legacy: LegacyDetails,
) -> Result<AuditPage, Box<axum::response::Response>> {
    let mut req = state.http_client.get(url).query(&[("limit", want.to_string())]);
    match at {
        PageAt::Offset(offset) => req = req.query(&[("offset", offset.to_string())]),
        PageAt::Below(seq) => {
            req = req.query(&[NO_TOTAL]);
            if let Some(seq) = seq {
                req = req.query(&[(BEFORE_SEQ, seq.to_string())]);
            }
        }
    }
    if let Some(tid) = scope {
        req = req.query(&[("tenant_id", tid.to_string())]);
    }
    if legacy == LegacyDetails::Withhold {
        req = req.query(&[WITHHOLD_LEGACY_DETAILS]);
    }
    if let Some(action) = &query.action {
        req = req.query(&[("action", action)]);
    }
    if let Some(actor) = &query.actor_type {
        req = req.query(&[("actor", actor)]);
    }
    if let Some(eid) = query.enclave_id {
        req = req.query(&[("enclave_id", eid.to_string())]);
    }

    let upstream = match req.send().await {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, "audit export: audit-svc unreachable");
            return Err(Box::new(error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                OccamErrorCode::KmsUnavailable,
                "Audit service temporarily unavailable",
            )));
        }
    };
    if upstream.status() == StatusCode::BAD_REQUEST {
        tracing::warn!("audit-svc refused filters api-gw had accepted");
        return Err(Box::new(error_response(
            StatusCode::BAD_REQUEST,
            OccamErrorCode::ValidationFailed,
            "The audit service refused these filters",
        )));
    }
    if !upstream.status().is_success() {
        tracing::error!(status = %upstream.status(), "audit export: audit-svc refused");
        return Err(Box::new(error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            OccamErrorCode::KmsUnavailable,
            "Audit service returned an error",
        )));
    }
    let body: serde_json::Value = match upstream.json().await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(error = %e, "audit export: answer did not parse");
            return Err(Box::new(error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Failed to parse audit service response",
            )));
        }
    };

    Ok(page_of(&body))
}

/// The entries and the `total` of one audit-svc listing answer
/// (`audit-svc/tests/fixtures/list_page.json` is its shape).
fn page_of(body: &serde_json::Value) -> AuditPage {
    AuditPage {
        rows: body
            .get("data")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().map(transform_entry).collect())
            .unwrap_or_default(),
        total: body.get("total").and_then(serde_json::Value::as_u64),
    }
}

/// Append one CSV line per audit entry.
///
/// Extracted from `export_csv` because it is the only part of that function
/// with no I/O in it: given rows it produces text, and it can be tested
/// without an audit service, a tenant or a token. The columns are read off
/// the entry's own serialisation, by the names in `CSV_COLUMNS_AFTER_ID`; a
/// test holds every one of them to a field of [`AuditEntryView`].
fn append_csv_rows(out: &mut String, page: &[AuditEntryView]) {
    for entry in page {
        let row = serde_json::to_value(entry).unwrap_or_default();
        let get = |k: &str| row.get(k).and_then(|v| v.as_str()).unwrap_or("").to_owned();
        out.push_str(&csv_field(&get("id")));
        for key in CSV_COLUMNS_AFTER_ID {
            out.push(',');
            out.push_str(&csv_field(&get(key)));
        }
        out.push('\n');
    }
}

/// A CSV export: the file, and the summary its headers and its audit entry
/// give of it.
struct CsvExport {
    /// The header line, then one line per entry.
    body: String,
    /// How many entries the file holds.
    rows: u64,
    /// Whether more entries matched than the file holds.
    truncated: bool,
    /// How many of them carry audit-svc's marker in place of their details:
    /// written before 2026-09-29 and not opened (`details_withheld`).
    details_withheld: u64,
}

/// The CSV body of an export, how many entries it holds, whether more
/// matched than it holds, and how many went out with the legacy marker - or
/// the response to send instead.
///
/// Walks audit-svc newest first by `seq` (`PageAt::Below`), each page below
/// the last entry of the one before, until a page comes back empty.
///
/// Until 2026-12-20 it paged by `offset` and audit-svc counted every
/// matching entry on every page: up to 250 round trips, each reading and
/// dropping every entry above its offset and counting the whole filter
/// again. On a tenant holding a million `attestation.completed` entries the
/// export outlived the SDK's 30 s (`test-sdk-live.py`'s `audit-csv`,
/// 2026-12-20). A cursor reads one page of the index whatever the depth,
/// and no page is counted. It ends on an empty page, never a short one, so a
/// service that caps its pages below `want` still exports everything; and
/// before 2026-09-29, when audit-svc filtered after paging, a short page did
/// not mean the end either.
///
/// Every page asks audit-svc to withhold the details of entries written
/// before 2026-09-29 ([`LegacyDetails::Withhold`]): each costs one OKMS round
/// trip to open, and a page of them did not fit api-gw's 10 s - the
/// `503 OCCAM_ERR_012` of a whole-trail export on the reference host (2026-09-29,
/// 2026-10-05). They are exported with their columns, and counted.
///
/// At [`CSV_MAX_ROWS`] it asks for one more entry, and reports truncation
/// only when there is one: the header says whether the file is incomplete,
/// not merely whether the cap was reached. An entry seen twice is written
/// once, by `id`.
async fn collect_csv(
    state: &AppState,
    query: &AuditQuery,
    scope: Option<Uuid>,
) -> Result<CsvExport, Box<axum::response::Response>> {
    let url = format!("{}/api/v1/audit", state.audit_svc_url);
    let mut out = CsvExport { body: csv_header(), rows: 0, truncated: false, details_withheld: 0 };
    let mut seen = std::collections::HashSet::new();
    let mut below: Option<u64> = None;
    loop {
        if out.rows >= CSV_MAX_ROWS {
            let probe =
                fetch_audit_page(state, &url, query, scope, 1, PageAt::Below(below), LegacyDetails::Withhold)
                    .await?;
            out.truncated = probe.rows.iter().any(|r| !seen.contains(&r.id));
            return Ok(out);
        }
        let want = CSV_PAGE.min(CSV_MAX_ROWS - out.rows);
        let page =
            fetch_audit_page(state, &url, query, scope, want, PageAt::Below(below), LegacyDetails::Withhold)
                .await?;
        // The lowest `seq` of the page is where the next one starts. A page
        // whose entries carry no `seq` cannot be walked past: stopping there
        // is what an empty page would do, and asking again would loop.
        let lowest = page.rows.iter().filter_map(|r| r.id.parse::<u64>().ok()).min();
        let Some(lowest) = lowest.filter(|l| below.is_none_or(|b| *l < b)) else {
            return Ok(out);
        };
        below = Some(lowest);
        let fresh: Vec<AuditEntryView> =
            page.rows.into_iter().filter(|r| seen.insert(r.id.clone())).collect();
        out.rows += fresh.len() as u64;
        out.details_withheld += fresh.iter().filter(|r| r.details_withheld).count() as u64;
        append_csv_rows(&mut out.body, &fresh);
    }
}

/// The details of the `audit.export_requested` entry a CSV export stores
/// before the file is sent: how many entries it holds, whether it is
/// complete, and how many carry the legacy marker for details.
fn csv_export_record(export: &CsvExport) -> String {
    format!(
        "csv rows:{} truncated:{} details_withheld:{}",
        export.rows, export.truncated, export.details_withheld
    )
}

async fn export_csv(
    State(state): State<AppState>,
    Extension(tenant_ctx): Extension<TenantCtx>,
    identity: Option<Extension<crate::middleware::auth::AuthIdentity>>,
    Query(query): Query<AuditQuery>,
) -> impl IntoResponse {
    // The same scoping rule as the listing above it, through the same helper.
    // `request_export` read `tenant_ctx.tenant_id` directly, so for an admin -
    // whose token carries the system tenant, which owns no entries - the job
    // covered zero rows while the page above it listed the whole fleet.
    let scope = crate::rest::scope::listing_scope(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
        query.tenant_id,
    );

    if let Some(reason) = filter_refusal(&query) {
        return error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, &reason);
    }

    let export = match collect_csv(&state, &query, scope).await {
        Ok(collected) => collected,
        Err(rendered) => return *rendered,
    };

    // Audited like the async job, because this reads the whole trail - an
    // export is a disclosure whether or not it went to S3. The disclosure is
    // the response, so the file is not sent unless the entry is stored
    // (2026-09-28: an audit entry is mandatory).
    if state
        .audit_client
        .require(AuditEntry {
            tenant_id: tenant_ctx.tenant_id,
            actor: crate::middleware::auth::audit_actor_type(identity.as_ref().map(|e| &e.0)),
            actor_id: crate::middleware::auth::audit_actor_id(
                identity.as_ref().map(|e| &e.0),
                tenant_ctx.tenant_id,
            ),
            action: AuditAction::AuditExportRequested,
            enclave_id: None,
            details_plaintext: csv_export_record(&export).into_bytes(),
        })
        .await
        .is_err()
    {
        return crate::rest::audit_unavailable();
    }

    tracing::info!(
        ?scope,
        rows = export.rows,
        truncated = export.truncated,
        details_withheld = export.details_withheld,
        "audit log exported as CSV"
    );

    let filename = format!(
        "occam-audit-{}.csv",
        chrono::Utc::now().format("%Y%m%dT%H%M%SZ")
    );
    (
        StatusCode::OK,
        [
            (
                axum::http::header::CONTENT_TYPE,
                "text/csv; charset=utf-8".to_string(),
            ),
            (
                axum::http::header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{filename}\""),
            ),
            // So a caller that hit the cap can tell, without counting lines.
            (
                axum::http::HeaderName::from_static("x-occam-export-truncated"),
                export.truncated.to_string(),
            ),
            // How many rows carry audit-svc's marker in place of their
            // details (entries written before 2026-09-29, not opened).
            (
                axum::http::HeaderName::from_static(DETAILS_WITHHELD_HEADER),
                export.details_withheld.to_string(),
            ),
        ],
        export.body,
    )
        .into_response()
}

/// `POST /audit/verify` - walk a tenant's audit chain and report on it.
///
/// # Why this route exists
///
/// audit-svc has served `POST /api/v1/audit/verify` since it was written, and
/// nothing could reach it. It sits behind `internal_auth::require_internal_token`
/// and api-gw did not proxy it, so the only callers able to run it were other
/// control-plane services holding `OCCAM_INTERNAL_TOKEN` - and none of them
/// ever did. The one operation the audit chain exists to support could not be
/// performed by the one person who needs it.
///
/// # Admin-only
///
/// Same gate as `DELETE /audit`, for a different reason: a verification names
/// how many entries a tenant has and where a break is, which is a shape of
/// the trail rather than its contents, and there is no per-tenant use for it
/// that an operator does not already cover.
///
/// # Writes nothing
///
/// Deliberately not audited. An audit entry recording "the chain was
/// verified" would lengthen the chain being verified, so running the check
/// twice would change its own answer - and the check is meant to be cheap
/// enough to run often.
async fn verify_chain(
    State(state): State<AppState>,
    Extension(tenant_ctx): Extension<TenantCtx>,
    Extension(identity): Extension<AuthIdentity>,
    Query(params): Query<VerifyChainQuery>,
) -> impl IntoResponse {
    if !identity.is_admin {
        // `InsufficientRole`, not `TenantMismatch`. The neighbouring purge
        // sends the latter, which says the caller addressed the wrong tenant
        // rather than that they lack a role; a client branching on
        // `error_code` cannot act on it.
        return error_response(
            StatusCode::FORBIDDEN,
            OccamErrorCode::InsufficientRole,
            "Admin privilege required to verify the audit chain",
        );
    }

    // `listing_scope` answers `None` for an admin who named no tenant, which
    // every listing reads as "the whole fleet". A chain has no fleet-wide
    // form, so that case is a 400 here rather than a silently narrowed answer
    // about the system tenant - which owns no entries and would have reported
    // a perfect empty chain.
    let Some(tenant_id) =
        crate::rest::scope::listing_scope(Some(&identity), tenant_ctx.tenant_id, params.tenant_id)
    else {
        return error_response(
            StatusCode::BAD_REQUEST,
            OccamErrorCode::ValidationFailed,
            "tenant_id is required: an audit chain is per-tenant",
        );
    };

    let expected_head = match expected_head_of(&params) {
        Ok(head) => head,
        Err(reason) => {
            return error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, reason);
        }
    };

    let url = format!("{}/api/v1/audit/verify", state.audit_svc_url);
    let body = verify_body(tenant_id, &params, expected_head);

    tracing::info!(
        %tenant_id,
        verify_legacy = params.verify_legacy,
        "verifying the audit chain"
    );

    let upstream = match state.http_client.post(&url).json(&body).send().await {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, "audit-svc unreachable for chain verification");
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                OccamErrorCode::KmsUnavailable,
                "Audit service temporarily unavailable",
            );
        }
    };

    if upstream.status() == StatusCode::BAD_REQUEST {
        // audit-svc's 400s are the caller's input, not an outage: a kept head
        // it cannot read, or a page range it cannot walk (S-AUDWALK).
        return error_response(
            StatusCode::BAD_REQUEST,
            OccamErrorCode::ValidationFailed,
            "expected_head_hmac is not a head's MAC (base64url, not empty), or the page range \
             cannot be walked (expected_prev_hmac base64url and with from_seq, to_seq not before from_seq)",
        );
    }

    if !upstream.status().is_success() {
        // An upstream failure is a failure to *run* the check, never a
        // verdict. audit-svc answers 200 with `valid: false` for a broken
        // chain, so anything else here means the walk did not happen - and
        // reporting "could not verify" as "chain broken" would send an
        // operator looking for an intruder over a KMS timeout.
        tracing::error!(status = %upstream.status(), "audit-svc refused chain verification");
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            OccamErrorCode::KmsUnavailable,
            "The audit chain could not be verified - this is not a verdict on the chain",
        );
    }

    match upstream.json::<serde_json::Value>().await {
        Ok(payload) => {
            // audit-svc wraps its result as {"data": ..., "request_id": ...}.
            // The `data` object is handed on unchanged: it carries `verdict`,
            // `entries_verified`, `entries_unverifiable` and `broken_at_seq`,
            // and dropping any of them here would put the caller back to
            // reading one boolean.
            // Two statements, not one chained expression: the borrow taken
            // by `get` ends at the semicolon, so the fallback can move
            // `payload` without the borrow checker having an opinion.
            let data = payload.get("data").cloned();
            let result = data.unwrap_or(payload);
            (StatusCode::OK, Json(result)).into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "audit-svc verification response would not parse");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Failed to parse the audit verification response",
            )
        }
    }
}

/// `DELETE /audit` - purge all audit entries for the authenticated tenant.
///
/// Admin-only: clearing audit history is a privileged operation.
async fn purge_audit(
    State(state): State<AppState>,
    Extension(tenant_ctx): Extension<TenantCtx>,
    Extension(identity): Extension<AuthIdentity>,
    Query(filter): Query<crate::rest::scope::TenantFilter>,
) -> impl IntoResponse {
    if !identity.is_admin {
        return error_response(
            StatusCode::FORBIDDEN,
            OccamErrorCode::TenantMismatch,
            "Admin privilege required to purge audit logs",
        );
    }

    // The same scope the listing uses, so a purge deletes what the page shows.
    //
    // This used to send `tenant_ctx.tenant_id` unconditionally. An admin token
    // carries the system tenant, which owns no entries, so the button
    // answered 200 with `deleted: 0` while the page in front of it listed
    // entries from every tenant. Reported as "le bouton ne marche pas", and it
    // did not.
    let scope =
        crate::rest::scope::listing_scope(Some(&identity), tenant_ctx.tenant_id, filter.tenant_id);

    let url = match scope {
        Some(tenant_id) => format!("{}/api/v1/audit?tenant_id={tenant_id}", state.audit_svc_url),
        // No tenant named by an administrator: every tenant, which is what the
        // fleet-wide view they are looking at contains.
        None => format!("{}/api/v1/audit", state.audit_svc_url),
    };
    tracing::warn!(?scope, "purging audit entries");

    // Recorded BEFORE the purge, once per tenant that can lose entries, under
    // that tenant; audit-svc never purges these records (`KEPT_BY_PURGE`), so
    // writing them first costs nothing. Since 2026-09-28 nothing is purged
    // unless every one is stored. Until then they were written after, from
    // audit-svc's `by_tenant`, and before that as one record under the
    // system tenant, whose region `system` named no key: no purge left a trace.
    let candidates = match purge_candidates(&state, scope).await {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "audit purge: could not list the tenants it touches; nothing purged");
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Internal error",
            );
        }
    };
    if require_audit_purge_entries(
        &state,
        &candidates,
        scope,
        &identity.audit_actor_type(),
        &identity.actor.audit_id(),
    )
    .await
    .is_err()
    {
        return crate::rest::audit_unavailable();
    }

    match state.http_client.delete(&url).send().await {
        Ok(resp) => {
            let status = resp.status();
            let body_result = resp.json::<serde_json::Value>().await;
            if let (Ok(body), true) = (&body_result, status.is_success()) {
                // A tenant whose first entry was written between the listing
                // and the purge lost entries with no purge record: audit-svc
                // cannot be confined to the listed tenants. Said at `error`,
                // because it is exactly what the entries above exist to prevent.
                for (t, deleted) in purged_tenants(body, scope) {
                    if !candidates.contains(&t) {
                        tracing::error!(tenant_id = %t, deleted, "audit purge removed entries of a tenant it recorded no purge for");
                    }
                }
            }
            body_result.map_or_else(
                |_| {
                    error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        OccamErrorCode::KmsUnavailable,
                        "Failed to parse audit-svc purge response",
                    )
                },
                |mut body| {
                    if let Some(obj) = body.as_object_mut() {
                        // Always true since 2026-09-28: nothing is purged unaudited.
                        obj.insert("purge_recorded".to_string(), true.into());
                    }
                    (status, Json(body)).into_response()
                },
            )
        }
        Err(e) => {
            tracing::error!(error = %e, "audit-svc purge request failed");
            error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                OccamErrorCode::KmsUnavailable,
                "Audit service temporarily unavailable",
            )
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Helpers
// ═══════════════════════════════════════════════════════════════════════════

/// The tenants an audit purge in `scope` can remove entries from, read before
/// it runs so each gets its record first: the named tenant of a scoped purge
/// (recorded even when it holds nothing, so the attempt is on its trail too),
/// or every tenant holding an entry.
///
/// A superset: a tenant holding only records of earlier purges, which the
/// purge spares, is listed too, and gets a record of an attempt that removed
/// nothing of its own.
async fn purge_candidates(state: &AppState, scope: Option<Uuid>) -> Result<Vec<Uuid>, sqlx::Error> {
    if let Some(t) = scope {
        return Ok(vec![t]);
    }
    sqlx::query_scalar("SELECT DISTINCT tenant_id FROM audit_log ORDER BY tenant_id")
        .fetch_all(&state.db)
        .await
}

/// Store one `audit.logs_purged` entry per tenant in `tenants`, before the
/// purge. They describe the request, not its count: how many entries went is
/// audit-svc's answer and exists only afterwards. A failure part-way leaves
/// records of a purge that then did not happen - the accepted side.
async fn require_audit_purge_entries(
    state: &AppState,
    tenants: &[Uuid],
    scope: Option<Uuid>,
    actor: &ActorType,
    actor_id: &str,
) -> Result<(), occam_shared::audit_client::AuditUnavailable> {
    let scope_label = scope.map_or_else(|| "all".to_string(), |t| t.to_string());
    for &tenant_id in tenants {
        state
            .audit_client
            .require(AuditEntry {
                tenant_id,
                actor: actor.clone(),
                actor_id: actor_id.to_owned(),
                action: AuditAction::AuditLogsPurged,
                enclave_id: None,
                details_plaintext: format!("requested: purge scope:{scope_label}").into_bytes(),
            })
            .await?;
    }
    Ok(())
}

/// The tenants an audit purge removed entries from, with how many, read from
/// audit-svc's `by_tenant`, and the named tenant of a scoped purge even when
/// it deleted nothing. Since 2026-09-28 it checks, after the purge, that no
/// tenant lost entries without the record [`purge_candidates`] gave it first.
fn purged_tenants(body: &serde_json::Value, scope: Option<Uuid>) -> Vec<(Uuid, u64)> {
    let mut out: Vec<(Uuid, u64)> = body
        .get("by_tenant")
        .and_then(serde_json::Value::as_object)
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| Some((k.parse().ok()?, v.as_u64()?)))
                .collect()
        })
        .unwrap_or_default();
    if let Some(t) = scope {
        if !out.iter().any(|(id, _)| *id == t) {
            out.push((t, 0));
        }
    }
    out.sort();
    out
}

/// Transform an audit-svc `EntryView` JSON object into the format the dashboard expects.
///
/// Mapping:
/// - `seq`        → `id` (as string)
/// - `timestamp`  → `timestamp`
/// - `actor_id`   → `actor`
/// - `action`     → `action`
/// - `enclave_id` → `resource_id`
/// - (inferred)   → `resource_type`
/// - `details`    → `details` (serialised to string)
/// - (absent)     → `ip_address` (empty string - not stored in DB)
/// - `details_withheld` → `details_withheld` (absent: `false`, as audit-svc
///   writes it for every entry it opened)
fn transform_entry(entry: &serde_json::Value) -> AuditEntryView {
    let id = entry
        .get("seq")
        .and_then(serde_json::Value::as_u64)
        .map(|n| n.to_string())
        .unwrap_or_default();
    let timestamp = entry
        .get("timestamp")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let actor = entry
        .get("actor_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let action = entry
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let resource_id = entry
        .get("enclave_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let details = match entry.get("details") {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(v) if !v.is_null() => v.to_string(),
        _ => String::new(),
    };
    let resource_type = infer_resource_type(&action);
    let details_withheld = entry
        .get("details_withheld")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);

    AuditEntryView {
        id,
        timestamp,
        actor,
        action,
        resource_type,
        resource_id,
        details,
        ip_address: String::new(),
        details_withheld,
    }
}

/// Infer a `resource_type` label from an action string.
fn infer_resource_type(action: &str) -> &'static str {
    if action.starts_with("enrollment.")
        || action.starts_with("attestation.")
        || action.starts_with("cert.")
        || action.starts_with("enclave.")
    {
        "enclave"
    } else if action.starts_with("policy.") {
        "policy"
    } else if action.starts_with("pki.") {
        "certificate"
    } else if action.starts_with("tenant.") || action.starts_with("enrolment_credential.") {
        // A tenant's enrolment credential (2026-10-05) is the tenant's.
        "tenant"
    } else if action.starts_with("kms.") {
        "kms_key"
    } else if action.starts_with("settings.") {
        "settings"
    } else {
        "system"
    }
}

/// A kept head reaches audit-svc as one object, or not at all (2026-10-05).
#[cfg(test)]
mod expected_head_tests {
    use super::{expected_head_of, VerifyChainQuery};

    fn query(seq: Option<u64>, hmac: Option<&str>) -> VerifyChainQuery {
        VerifyChainQuery {
            tenant_id: None,
            verify_legacy: false,
            from_seq: None,
            to_seq: None,
            expected_prev_hmac: None,
            expected_head_seq: seq,
            expected_head_hmac: hmac.map(str::to_owned),
        }
    }

    /// S-AUDWALK: a page's range reaches audit-svc as the caller sent it.
    #[test]
    fn a_page_range_is_relayed_to_audit_svc() {
        let tenant = uuid::Uuid::from_u128(7);
        let mut q = query(None, None);
        q.from_seq = Some(10_001);
        q.to_seq = Some(20_000);
        q.expected_prev_hmac = Some("AQID".to_owned());
        let body = super::verify_body(tenant, &q, None);
        assert_eq!(body["from_seq"], 10_001);
        assert_eq!(body["to_seq"], 20_000);
        assert_eq!(body["expected_prev_hmac"], "AQID");
        assert_eq!(body["tenant_id"], tenant.to_string());
    }

    #[test]
    fn an_export_window_that_is_not_rfc_3339_is_refused_with_its_field() {
        let body = |from: Option<&str>, to: Option<&str>| super::ExportRequest {
            format: "csv".to_owned(),
            from: from.map(str::to_owned),
            to: to.map(str::to_owned),
            destination: None,
        };
        assert_eq!(super::export_window_refusal(&body(None, None)), None);
        assert_eq!(
            super::export_window_refusal(&body(Some("2026-10-01T00:00:00Z"), Some("2026-10-05T12:30:00+02:00"))),
            None
        );
        let from = super::export_window_refusal(&body(Some("2026-10-01"), None)).expect("refused");
        assert!(from.starts_with("from "), "{from}");
        let to = super::export_window_refusal(&body(None, Some("yesterday"))).expect("refused");
        assert!(to.starts_with("to "), "{to}");
    }

    #[test]
    fn a_kept_head_is_forwarded_whole_or_refused() {
        assert_eq!(expected_head_of(&query(None, None)), Ok(None));
        assert_eq!(
            expected_head_of(&query(Some(7), Some("AQID"))),
            Ok(Some(serde_json::json!({ "seq": 7, "hmac": "AQID" })))
        );
        assert!(expected_head_of(&query(Some(7), None)).is_err());
        assert!(expected_head_of(&query(None, Some("AQID"))).is_err());
    }
}

#[cfg(test)]
mod purge_record_tests {
    use super::purged_tenants;
    use uuid::Uuid;

    const A: &str = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d";
    const B: &str = "2f667f88-0000-4000-8000-000000000001";

    /// audit-svc's answer, as `purge_audit` writes it.
    fn body(by_tenant: &str) -> serde_json::Value {
        serde_json::from_str(&format!(
            r#"{{"deleted": 5, "by_tenant": {by_tenant}, "request_id": "00000000-0000-4000-8000-000000000000"}}"#
        ))
        .unwrap()
    }

    /// Each tenant whose entries went gets the purge's record, never the
    /// system tenant, whose entries cannot be sealed.
    #[test]
    fn a_fleet_wide_purge_is_recorded_with_every_tenant_it_touched() {
        let got = purged_tenants(&body(&format!(r#"{{"{A}": 3, "{B}": 2}}"#)), None);
        let a: Uuid = A.parse().unwrap();
        let b: Uuid = B.parse().unwrap();
        let mut want = vec![(a, 3), (b, 2)];
        want.sort();
        assert_eq!(got, want);
    }

    #[test]
    fn a_purge_of_one_tenant_is_recorded_with_it_even_when_nothing_went() {
        let a: Uuid = A.parse().unwrap();
        assert_eq!(purged_tenants(&body("{}"), Some(a)), vec![(a, 0)]);
    }
}

/// The three audit defects of 2026-09-29, against audit-svc's real bytes.
///
/// api-gw cannot link audit-svc (a binary crate), so audit-svc's answers are
/// read from `control-plane/audit-svc/tests/fixtures/`, and audit-svc's own
/// tests hold each file to what it serialises. The stub below serves those
/// bytes over a real socket, so each handler is driven through its HTTP
/// client exactly as in production.
#[cfg(test)]
mod audit_svc_wire_tests {
    use super::*;
    use crate::middleware::auth::ActorKind;
    use crate::rest::collateral_endpoints::tests::{admin, state};
    use crate::rest::scope::TenantFilter;
    use axum::extract::RawQuery;
    use occam_shared::audit_client::AuditClient;
    use occam_shared::kms_client::MockKmsClient;
    use std::sync::{Arc, Mutex};

    const FIXTURE_EXPORT_STARTED: &str =
        include_str!("../../../audit-svc/tests/fixtures/export_started.json");
    const FIXTURE_EXPORT_STATUS: &str =
        include_str!("../../../audit-svc/tests/fixtures/export_status.json");
    const FIXTURE_LIST_PAGE: &str = include_str!("../../../audit-svc/tests/fixtures/list_page.json");
    /// A page of an export with an entry audit-svc withheld (A-CSV).
    const FIXTURE_LIST_PAGE_WITHHELD: &str =
        include_str!("../../../audit-svc/tests/fixtures/list_page_withheld.json");
    /// The pair audit-svc reads as "withhold" (`ListParams`, held by its test).
    const FIXTURE_EXPORT_PAGE_QUERY: &str =
        include_str!("../../../audit-svc/tests/fixtures/export_page_query.txt");
    /// The pair and the cursor's name every export page sends (A-CSVCURSOR,
    /// held by audit-svc's test too).
    const FIXTURE_EXPORT_CURSOR_QUERY: &str =
        include_str!("../../../audit-svc/tests/fixtures/export_cursor_query.txt");
    /// The job and its owner, as the fixtures name them.
    const JOB: &str = "7d1c6a2e-5b4f-4c3d-9e8a-1f2b3c4d5e6f";
    const OWNER: &str = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d";
    const STRANGER: &str = "2f667f88-0000-4000-8000-000000000001";

    fn fixture(text: &str) -> serde_json::Value {
        serde_json::from_str(text).expect("the fixture is JSON")
    }

    fn owner() -> Uuid {
        OWNER.parse().unwrap()
    }

    fn stranger() -> Uuid {
        STRANGER.parse().unwrap()
    }

    /// What the stub audit-svc answers.
    #[derive(Clone)]
    struct Stub {
        /// The body of `POST /api/v1/audit/export`, answered 202.
        start_answer: Arc<String>,
        /// How many matching entries `GET /api/v1/audit` holds.
        entries: usize,
        /// The most it returns per page, whatever `limit` asks.
        page_cap: usize,
        /// How many of the oldest entries were written before 2026-09-29
        /// (format 1): withheld when the query asks, as audit-svc lists them.
        legacy: usize,
        /// The query strings `GET /api/v1/audit` received.
        queries: Arc<Mutex<Vec<String>>>,
    }

    impl Stub {
        fn new(entries: usize) -> Self {
            Self {
                start_answer: Arc::new(FIXTURE_EXPORT_STARTED.to_owned()),
                entries,
                page_cap: usize::MAX,
                legacy: 0,
                queries: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    /// Whether a query string carries the pair audit-svc reads as
    /// "withhold" - the fixture's bytes, not a copy of the constant.
    fn asks_to_withhold(raw: &str) -> bool {
        raw.split('&').any(|kv| kv == FIXTURE_EXPORT_PAGE_QUERY.trim())
    }

    /// One page of the listing, cut from `stub.entries` copies of the
    /// fixture's entry with descending `seq`, and `total` = all of them - as
    /// audit-svc answers once it filters in SQL. The `legacy` oldest are the
    /// withheld fixture's entry when the query asks to withhold.
    async fn list_stub(
        State(stub): State<Stub>,
        RawQuery(raw): RawQuery,
    ) -> axum::response::Response {
        let raw = raw.unwrap_or_default();
        stub.queries.lock().unwrap().push(raw.clone());
        let param = |name: &str| -> usize {
            raw.split('&')
                .find_map(|kv| kv.strip_prefix(&format!("{name}=")).map(str::to_owned))
                .and_then(|v| v.parse().ok())
                .unwrap_or(0)
        };
        let has = |name: &str| raw.split('&').any(|kv| kv.starts_with(&format!("{name}=")));
        let limit = param("limit").min(stub.page_cap);
        // Entry `i` (0 the newest) has `seq` = entries - i, so the entries
        // below `before_seq` b start at i = entries + 1 - b.
        let offset = if has("before_seq") {
            (stub.entries + 1).saturating_sub(param("before_seq"))
        } else {
            param("offset")
        };
        let template = fixture(FIXTURE_LIST_PAGE)["data"][0].clone();
        let withheld = fixture(FIXTURE_LIST_PAGE_WITHHELD)["data"][1].clone();
        let asked_to_withhold = asks_to_withhold(&raw);
        let data: Vec<serde_json::Value> = (offset..stub.entries.min(offset + limit))
            .map(|i| {
                let seq = stub.entries - i;
                let mut e = if asked_to_withhold && seq <= stub.legacy { withheld.clone() } else { template.clone() };
                e["seq"] = serde_json::json!(seq);
                e
            })
            .collect();
        let body = serde_json::json!({
            "data": data,
            "total": if raw.split('&').any(|kv| kv == "count=false") { serde_json::Value::Null } else { serde_json::json!(stub.entries) },
            "offset": offset, "limit": limit,
            "request_id": "0f9e8d7c-6b5a-4938-8271-605f4e3d2c1b",
        });
        Json(body).into_response()
    }

    /// Serves `stub` on a loopback port; answers its base URL.
    async fn serve(stub: Stub) -> String {
        let json = || [(axum::http::header::CONTENT_TYPE, "application/json")];
        let app = Router::new()
            .route(
                "/api/v1/audit/export",
                post(move |State(s): State<Stub>| async move {
                    (StatusCode::ACCEPTED, json(), s.start_answer.to_string())
                }),
            )
            .route(
                "/api/v1/audit/export/{id}",
                get(move || async move { (json(), FIXTURE_EXPORT_STATUS) }),
            )
            .route("/api/v1/audit", get(list_stub))
            .with_state(stub);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a local port binds");
        let url = format!("http://{}", listener.local_addr().expect("a bound address"));
        tokio::spawn(async move { axum::serve(listener, app).await });
        url
    }

    async fn state_for(stub: Stub) -> AppState {
        let mut s = state(AuditClient::accept_all(), "", Arc::new(MockKmsClient::new()));
        s.audit_svc_url = serve(stub).await;
        s
    }

    fn tenant(tenant_id: Uuid) -> AuthIdentity {
        AuthIdentity {
            tenant_id,
            actor: ActorKind::Human { subject: "tenant-under-test".to_owned(), client: false },
            is_admin: false,
        }
    }

    async fn body_json(response: axum::response::Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("the body reads");
        serde_json::from_slice(&bytes).expect("a JSON body")
    }

    // ── 1. the job id ────────────────────────────────────────────────────

    #[test]
    fn the_job_id_is_read_under_data_and_never_invented() {
        assert_eq!(job_id_of(&fixture(FIXTURE_EXPORT_STARTED)), Some(JOB.parse().unwrap()));
        // The shape api-gw used to read, and the request id beside the job:
        // neither is the job's id.
        assert_eq!(job_id_of(&serde_json::json!({ "job_id": JOB })), None);
        assert_eq!(
            job_id_of(&serde_json::json!({ "request_id": JOB, "data": {} })),
            None
        );
    }

    async fn start(stub: Stub) -> axum::response::Response {
        let caller = tenant(owner());
        request_export(
            State(state_for(stub).await),
            Extension(TenantCtx { tenant_id: owner() }),
            Some(Extension(caller)),
            Query(TenantFilter { tenant_id: None }),
            Json(ExportRequest {
                format: "json".to_owned(),
                from: None,
                to: None,
                destination: Some(serde_json::json!({
                    "type": "syslog", "host": "logs.test.invalid", "port": 6514, "use_tls": true
                })),
            }),
        )
        .await
        .into_response()
    }

    /// The id handed back is the one audit-svc gave its job. It used to be a
    /// fresh random UUID on every call.
    #[tokio::test]
    async fn an_export_answers_the_job_id_audit_svc_gave() {
        let response = start(Stub::new(0)).await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        assert_eq!(body_json(response).await["job_id"], JOB);
    }

    /// An answer that names no job is a 502, not an id made up for it.
    #[tokio::test]
    async fn an_export_answer_without_a_job_id_is_a_502() {
        let stub = Stub {
            start_answer: Arc::new(r#"{"request_id":"0f9e8d7c-6b5a-4938-8271-605f4e3d2c1b"}"#.to_owned()),
            ..Stub::new(0)
        };
        assert_eq!(start(stub).await.status(), StatusCode::BAD_GATEWAY);
    }

    // ── 2. who reads a job ───────────────────────────────────────────────

    #[test]
    fn a_job_is_read_within_the_listing_scope_only() {
        assert!(may_read_job(Some(owner()), Some(owner())));
        assert!(!may_read_job(Some(stranger()), Some(owner())));
        assert!(may_read_job(None, Some(owner())), "an administrator naming no tenant");
        assert!(!may_read_job(None, None), "a job without an owner is nobody's");
    }

    async fn poll(identity: AuthIdentity, named: Option<Uuid>) -> StatusCode {
        let own = identity.tenant_id;
        export_status(
            State(state_for(Stub::new(0)).await),
            Extension(TenantCtx { tenant_id: own }),
            Some(Extension(identity)),
            Query(TenantFilter { tenant_id: named }),
            Path(JOB.parse().unwrap()),
        )
        .await
        .into_response()
        .status()
    }

    /// The job belongs to `OWNER` (the fixture). Its tenant reads it; another
    /// tenant does not, even naming the owner; an administrator reads it when
    /// it names the owner or no tenant, and not when it names another.
    #[tokio::test]
    async fn an_export_job_is_readable_by_its_tenant_and_by_an_administrator_naming_it() {
        assert_eq!(poll(tenant(owner()), None).await, StatusCode::OK);
        assert_eq!(poll(tenant(stranger()), None).await, StatusCode::NOT_FOUND);
        assert_eq!(poll(tenant(stranger()), Some(owner())).await, StatusCode::NOT_FOUND);
        assert_eq!(poll(admin(), Some(owner())).await, StatusCode::OK);
        assert_eq!(poll(admin(), Some(stranger())).await, StatusCode::NOT_FOUND);
        assert_eq!(poll(admin(), None).await, StatusCode::OK);
    }

    /// audit-svc answering 503 for a job (its job store unreadable) is a
    /// `503 OCCAM_ERR_012` here, to be retried: never the 404 of a job
    /// nobody started, nor a 500. To watch it fail: remove the
    /// `SERVICE_UNAVAILABLE` arm of `export_status`.
    #[tokio::test]
    async fn an_export_job_whose_store_is_unreadable_is_a_503() {
        let app = axum::Router::new().fallback(|| async { StatusCode::SERVICE_UNAVAILABLE });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("a local port binds");
        let url = format!("http://{}", listener.local_addr().expect("a bound address"));
        tokio::spawn(async move { axum::serve(listener, app).await });
        let mut s = state(AuditClient::accept_all(), "", Arc::new(MockKmsClient::new()));
        s.audit_svc_url = url;
        let response = export_status(
            State(s),
            Extension(TenantCtx { tenant_id: owner() }),
            Some(Extension(tenant(owner()))),
            Query(TenantFilter { tenant_id: None }),
            Path(JOB.parse().unwrap()),
        )
        .await
        .into_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body_json(response).await["error_code"], "OCCAM_ERR_012");
    }

    // ── 3. filtered, complete exports ────────────────────────────────────

    fn query(action: Option<&str>, actor_type: Option<&str>) -> AuditQuery {
        AuditQuery {
            action: action.map(str::to_owned),
            actor_type: actor_type.map(str::to_owned),
            offset: 0,
            limit: default_limit(),
            enclave_id: None,
            tenant_id: None,
        }
    }

    async fn export(stub: Stub, q: AuditQuery) -> axum::response::Response {
        export_csv(
            State(state_for(stub).await),
            Extension(TenantCtx { tenant_id: owner() }),
            Some(Extension(tenant(owner()))),
            Query(q),
        )
        .await
        .into_response()
    }

    async fn csv_of(response: axum::response::Response) -> (String, String) {
        let flag = response
            .headers()
            .get("x-occam-export-truncated")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("the body reads");
        (String::from_utf8(bytes.to_vec()).expect("UTF-8"), flag)
    }

    /// A page shorter than asked is not the end: the export walks on until a
    /// page comes back empty. With a service answering at most 150 per page,
    /// the loop that stopped at the first short page exported 150 of 450 and
    /// said `truncated: false`.
    #[tokio::test]
    async fn a_short_page_does_not_end_the_export() {
        let stub = Stub { page_cap: 150, ..Stub::new(450) };
        let response = export(stub, query(Some("enclave.revoked"), None)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let (csv, truncated) = csv_of(response).await;
        assert_eq!(csv.lines().count(), 1 + 450, "header and every entry");
        assert_eq!(truncated, "false");
    }

    /// The filters reach audit-svc on every page, under audit-svc's names.
    #[tokio::test]
    async fn the_filters_are_forwarded_on_every_page() {
        let stub = Stub::new(450);
        let seen = Arc::clone(&stub.queries);
        let response = export(stub, query(Some("enclave.revoked"), Some("admin"))).await;
        assert_eq!(response.status(), StatusCode::OK);
        let queries = seen.lock().unwrap().clone();
        assert_eq!(queries.len(), 4, "three pages and the empty one that ends the walk: {queries:?}");
        for q in &queries {
            assert!(q.contains("action=enclave.revoked") && q.contains("actor=admin"), "{q}");
        }
    }

    /// A filter value that names nothing is refused here, before audit-svc
    /// is asked, rather than dropped into an unfiltered file.
    #[tokio::test]
    async fn an_unknown_filter_is_refused_before_audit_svc_is_asked() {
        let stub = Stub::new(10);
        let seen = Arc::clone(&stub.queries);
        let response = export(stub, query(Some("enclave.revokd"), None)).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(body_json(response).await["error_code"], "OCCAM_ERR_014");
        assert!(seen.lock().unwrap().is_empty(), "audit-svc was asked anyway");
        assert!(filter_refusal(&query(None, Some("root"))).is_some());
        assert!(filter_refusal(&query(Some("enclave.revoked"), Some("agent"))).is_none());
    }

    /// Every CSV column is a field of the entry the listing hands out, and
    /// the fixture's entry becomes the row the listing shows.
    #[test]
    fn the_csv_columns_are_the_entry_s_fields() {
        let page = page_of(&fixture(FIXTURE_LIST_PAGE));
        assert_eq!(page.total, Some(1));
        let entry = &page.rows[0];
        assert_eq!(entry.id, "4821");
        assert_eq!(entry.actor, "dashboard-admin");
        assert_eq!(entry.resource_type, "enclave");
        let fields = serde_json::to_value(entry).unwrap();
        for column in CSV_COLUMNS_AFTER_ID {
            assert!(fields.get(column).is_some(), "{column} is not a field of AuditEntryView");
        }
        let mut out = String::new();
        append_csv_rows(&mut out, &page.rows);
        assert!(out.starts_with("\"4821\",\"2026-09-29T12:00:00Z\",\"dashboard-admin\""), "{out}");
    }

    // ── 4. entries written before 2026-09-29 (A-CSV, 2026-10-06) ─────────

    /// The value of `name` in `response`'s headers, or "".
    fn header(response: &axum::response::Response, name: &str) -> String {
        response
            .headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    }

    /// audit-svc's marker for a withheld entry, read from its fixture.
    fn marker() -> String {
        fixture(FIXTURE_LIST_PAGE_WITHHELD)["data"][1]["details"]
            .as_str()
            .expect("the marker is text")
            .to_owned()
    }

    /// The withheld fixture's entries as the export hands them on: the
    /// opened one unflagged, the withheld one flagged with audit-svc's
    /// marker for details, its columns as stored, and both written as CSV
    /// rows of the same seven columns. The flag stays out of the JSON.
    #[test]
    fn a_withheld_entry_reaches_the_csv_with_the_marker_and_its_flag() {
        let page = page_of(&fixture(FIXTURE_LIST_PAGE_WITHHELD));
        assert_eq!(page.total, Some(2));
        let flags: Vec<bool> = page.rows.iter().map(|r| r.details_withheld).collect();
        assert_eq!(flags, vec![false, true]);
        assert_eq!(page.rows[1].details, marker());
        assert_eq!((page.rows[1].id.as_str(), page.rows[1].action.as_str()), ("4821", "enclave.revoked"));
        let listed = serde_json::to_value(&page.rows[1]).unwrap();
        assert!(listed.get("details_withheld").is_none(), "the listing's JSON keeps its shape");

        let mut out = csv_header();
        append_csv_rows(&mut out, &page.rows);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 3, "{out}");
        let last_field = format!(",\"{}\"", marker());
        assert!(lines[2].ends_with(&last_field), "{}", lines[2]);
        assert!(!lines[1].contains(&marker()), "{}", lines[1]);
    }

    /// A whole-trail export over entries written before 2026-09-29 asks
    /// audit-svc to withhold them on every page, exports every entry, and
    /// counts the withheld ones in its header. Until then audit-svc opened
    /// them one OKMS call each, and on the reference host the export answered 503.
    #[tokio::test]
    async fn a_csv_export_withholds_legacy_details_and_counts_them() {
        let stub = Stub { legacy: 120, ..Stub::new(450) };
        let seen = Arc::clone(&stub.queries);
        let response = export(stub, query(None, None)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let withheld = header(&response, DETAILS_WITHHELD_HEADER);
        let (csv, truncated) = csv_of(response).await;
        assert_eq!((withheld.as_str(), truncated.as_str()), ("120", "false"));
        assert_eq!(csv.lines().count(), 1 + 450, "header and every entry");
        let withheld_text = marker();
        assert_eq!(csv.lines().filter(|l| l.contains(&withheld_text)).count(), 120);
        let queries = seen.lock().unwrap().clone();
        assert_eq!(queries.len(), 4, "three pages and the empty one that ends the walk: {queries:?}");
        assert!(queries.iter().all(|q| asks_to_withhold(q.as_str())), "{queries:?}");
    }

    /// `GET /audit` still opens every entry, the old ones through OKMS: its
    /// page asks audit-svc for no withholding.
    #[tokio::test]
    async fn the_listing_does_not_ask_to_withhold() {
        let stub = Stub { legacy: 5, ..Stub::new(10) };
        let seen = Arc::clone(&stub.queries);
        let mut request = axum::extract::Request::new(axum::body::Body::empty());
        request.extensions_mut().insert(TenantCtx { tenant_id: owner() });
        request.extensions_mut().insert(tenant(owner()));
        let response = list_audit(State(state_for(stub).await), Query(query(None, None)), request)
            .await
            .into_response();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["data"].as_array().map(Vec::len), Some(10));
        let queries = seen.lock().unwrap().clone();
        assert_eq!(queries.len(), 1, "{queries:?}");
        assert!(!asks_to_withhold(&queries[0]), "{queries:?}");
    }

    /// The export walks by cursor and asks for no count: the first page
    /// carries `count=false` and no cursor, every later page `count=false`
    /// and `before_seq` the lowest `seq` of the page before, and no page an
    /// `offset`, the pair and the name being the fixture's (audit-svc's test
    /// reads the same file). Until 2026-12-20 every page carried an `offset`
    /// and audit-svc counted the whole filter each time: on a million
    /// entries the export outlived the SDK's 30 s.
    #[tokio::test]
    async fn the_export_walks_by_seq_and_asks_for_no_count() {
        let fixture_pairs: Vec<&str> = FIXTURE_EXPORT_CURSOR_QUERY.trim().split('&').collect();
        assert!(fixture_pairs.contains(&format!("{}={}", NO_TOTAL.0, NO_TOTAL.1).as_str()), "{fixture_pairs:?}");
        assert!(fixture_pairs.iter().any(|kv| kv.starts_with(&format!("{BEFORE_SEQ}="))), "{fixture_pairs:?}");
        let stub = Stub::new(450);
        let seen = Arc::clone(&stub.queries);
        let response = export(stub, query(None, None)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let (csv, truncated) = csv_of(response).await;
        assert_eq!((csv.lines().count(), truncated.as_str()), (1 + 450, "false"));
        let queries = seen.lock().unwrap().clone();
        let cursors: Vec<Option<String>> = queries
            .iter()
            .map(|q| q.split('&').find_map(|kv| kv.strip_prefix("before_seq=").map(str::to_owned)))
            .collect();
        assert_eq!(
            cursors,
            vec![None, Some("251".to_owned()), Some("51".to_owned()), Some("1".to_owned())],
            "{queries:?}"
        );
        for q in &queries {
            assert!(q.split('&').any(|kv| kv == "count=false"), "{q}");
            assert!(!q.split('&').any(|kv| kv.starts_with("offset=")), "{q}");
        }
    }

    /// A page whose entries carry no `seq` (an older audit-svc, or a
    /// malformed answer) ends the walk instead of asking for it again.
    #[test]
    fn a_page_without_seq_cannot_be_walked_past() {
        let page = page_of(&serde_json::json!({ "data": [{ "timestamp": "2026-12-20T00:00:00Z" }] }));
        assert_eq!(page.rows.len(), 1);
        assert!(page.rows[0].id.parse::<u64>().is_err(), "no seq, no id to walk below");
    }

    /// The export's audit entry says how many entries went out with the
    /// marker, beside the count and the truncation it always recorded.
    #[test]
    fn the_export_record_counts_the_withheld_details() {
        let file = CsvExport { body: String::new(), rows: 450, truncated: false, details_withheld: 120 };
        assert_eq!(csv_export_record(&file), "csv rows:450 truncated:false details_withheld:120");
    }
}
