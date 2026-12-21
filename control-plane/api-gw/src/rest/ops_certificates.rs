//! The certificate watch, for the administrator's dashboard (O-TLSEXPIRE,
//! 2026-12-21; docs/operations/cert-watch.md).
//!
//! On 2026-12-19 the public certificate expired and production went down;
//! nothing read a certificate's end date. The watch (`tools/cert-watch.py`)
//! runs on the control-plane host, a systemd timer, and reads every
//! certificate the control plane depends on. It reaches the cluster and
//! cert-manager; api-gw does not (its decision-plane guests have no access
//! to Kubernetes, and a service on the Internet is given no right on the
//! cluster), so the dashboard's actions are requests the watch carries out:
//!
//! - `POST /api/v1/ops/certificates/report`: the watch's run
//!   (`occam-cert-watch-report/v1`), every field held to its rule before
//!   anything is written (400), audited `cert_watch.reported` first, stored
//!   append-only (`cert_watch_reports`), keyed by the SHA-256 of the bytes;
//! - `GET /api/v1/ops/certificates`: the newest report, `stale` when none
//!   was received for more than 48 hours (the silence is the signal), and
//!   the newest requests with their outcome;
//! - `POST /api/v1/ops/certificates/requests`: an administrator asks to
//!   renew a cert-manager Certificate the newest report lists as renewable,
//!   or to run the watch now; audited `cert_watch.requested` first;
//! - `GET /api/v1/ops/certificates/requests?pending=true`: what the watch
//!   has to do (unanswered, less than 24 hours old);
//! - `POST /api/v1/ops/certificates/requests/{id}/outcome`: the watch's
//!   answer, once per request, audited `cert_watch.request_answered` first.
//!
//! Administrators only: the watch posts as `occam-operator-cli`, the
//! dashboard as an administrator. Nothing here touches a certificate: the
//! watch decides again on the host (being issued, a Let's Encrypt "retry
//! after", once a day per Certificate) and answers `refused` with why.
//!
//! When the certificate the public endpoint serves no longer verifies, the
//! watch cannot reach this API either (it verifies TLS) and the dashboard is
//! not served to a browser without a warning: the journal and the unit's
//! failure remain the alert there, and `stale` says the silence afterwards.
//!
//! Written on the workstation on 2026-12-21: built and tested in WSL, not
//! built on the server, not deployed.

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use occam_shared::audit_client::AuditEntry;
use occam_shared::{AuditAction, OccamErrorCode};

use crate::middleware::auth::{AuditActor, AuthIdentity};
use crate::rest::error_response;
use crate::rest::tcb_watch::sha256_hex;
use crate::AppState;

/// The schema a report names (`REPORT_SCHEMA` in the tool).
pub const REPORT_SCHEMA: &str = "occam-cert-watch-report/v1";
/// The largest report body, in bytes (the table's bound).
pub const MAX_BODY: usize = 128 * 1024;
/// The most certificates a report lists.
pub const MAX_ITEMS: usize = 300;
/// No report received for longer than this: `stale` (two runs a day, each
/// up to 20 minutes late, and a day of slack).
pub const STALE_AFTER_SECS: i64 = 48 * 3600;
/// A request unanswered for longer than this has lapsed: never handed to
/// the watch again, shown `expired`.
pub const PENDING_FOR_SECS: i64 = 24 * 3600;
/// The kinds of certificate a report names, each an item id's prefix.
pub const ITEM_KINDS: [&str; 5] = ["served", "cert-manager", "secret", "okms", "k3s"];
/// A certificate's status, and a report's (its worst item's).
pub const STATUSES: [&str; 3] = ["ok", "warn", "critical"];
/// What an administrator may ask.
pub const REQUEST_KINDS: [&str; 2] = ["renew", "check"];
/// The watch's answers.
pub const OUTCOMES: [&str; 3] = ["done", "refused", "failed"];
/// The newest requests the view lists.
pub const RECENT_REQUESTS: i64 = 20;
/// The most pending requests handed to the watch at once.
pub const MAX_PENDING: i64 = 20;
/// The longest text a report or an outcome carries in one field.
pub const MAX_TEXT: usize = 500;
/// The oldest report accepted, from when it ran.
const MAX_REPORT_AGE_SECS: i64 = 24 * 3600;
/// A report from the future, past the clocks' slack.
const MAX_REPORT_AHEAD_SECS: i64 = 300;

const NEWEST_REPORT_SQL: &str = "SELECT report_sha256, status, report_json, received_at \
     FROM cert_watch_reports ORDER BY received_at DESC, report_sha256 LIMIT 1";
const INSERT_REPORT_SQL: &str = "INSERT INTO cert_watch_reports \
     (report_sha256, status, checked_at, report_json, reported_by) \
     VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING RETURNING received_at";
const RECENT_REQUESTS_SQL: &str = "SELECT r.id, r.kind, r.target, r.requested_by, r.requested_at, \
     o.outcome, o.detail, o.answered_at \
     FROM cert_watch_requests r LEFT JOIN cert_watch_outcomes o ON o.request_id = r.id \
     ORDER BY r.requested_at DESC, r.id LIMIT $1";
const PENDING_REQUESTS_SQL: &str = "SELECT r.id, r.kind, r.target, r.requested_by, r.requested_at, \
     o.outcome, o.detail, o.answered_at \
     FROM cert_watch_requests r LEFT JOIN cert_watch_outcomes o ON o.request_id = r.id \
     WHERE o.request_id IS NULL AND r.requested_at > $1 \
     ORDER BY r.requested_at, r.id LIMIT $2";
const SAME_PENDING_SQL: &str = "SELECT r.id FROM cert_watch_requests r \
     LEFT JOIN cert_watch_outcomes o ON o.request_id = r.id \
     WHERE o.request_id IS NULL AND r.requested_at > $1 AND r.kind = $2 \
     AND r.target IS NOT DISTINCT FROM $3 LIMIT 1";
const INSERT_REQUEST_SQL: &str = "INSERT INTO cert_watch_requests (id, kind, target, requested_by) \
     VALUES ($1, $2, $3, $4) RETURNING requested_at";
const REQUEST_SQL: &str = "SELECT r.id, r.kind, r.target, r.requested_by, r.requested_at, \
     o.outcome, o.detail, o.answered_at \
     FROM cert_watch_requests r LEFT JOIN cert_watch_outcomes o ON o.request_id = r.id \
     WHERE r.id = $1";
const INSERT_OUTCOME_SQL: &str = "INSERT INTO cert_watch_outcomes (request_id, outcome, detail, answered_by) \
     VALUES ($1, $2, $3, $4) ON CONFLICT (request_id) DO NOTHING RETURNING answered_at";

// =============================================================================
// Shapes
// =============================================================================

/// One certificate, as the watch read it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertItem {
    /// `<kind>:<what>`: `served:<domain>`, `cert-manager:<ns>/<name>`,
    /// `secret:<ns>/<name>/<key>`, `okms:<file>`, `k3s:<file>`.
    pub id: String,
    /// What the journal calls it.
    pub name: String,
    /// One of [`ITEM_KINDS`], the id's prefix.
    pub kind: String,
    /// One of [`STATUSES`].
    pub status: String,
    /// Days to its end, negative once ended; `null` when unread.
    pub days_left: Option<f64>,
    /// Its end.
    pub not_after: Option<DateTime<Utc>>,
    /// What is wrong, `null` when nothing.
    pub problem: Option<String>,
    /// What the watch did or decided about it.
    pub action: Option<String>,
    /// A cert-manager Certificate the dashboard may ask to renew.
    pub renewable: bool,
    /// Why a renewal would not be forced now, `null` when it would.
    pub renew_blocked: Option<String>,
}

/// A run of the watch, as posted.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertReport {
    /// [`REPORT_SCHEMA`].
    pub schema: String,
    /// When it ran.
    pub checked_at: DateTime<Utc>,
    /// Its worst item's status.
    pub status: String,
    /// Every certificate read.
    pub items: Vec<CertItem>,
}

/// The newest report, as the view serves it.
#[derive(Debug, Clone, Serialize)]
pub struct ReportView {
    /// When api-gw received it.
    pub received_at: DateTime<Utc>,
    /// When the watch ran.
    pub checked_at: DateTime<Utc>,
    /// Its status.
    pub status: String,
    /// Its certificates.
    pub items: Vec<CertItem>,
}

/// A request and its answer.
#[derive(Debug, Clone, Serialize)]
pub struct CertRequest {
    /// Its id.
    pub id: Uuid,
    /// One of [`REQUEST_KINDS`].
    pub kind: String,
    /// The Certificate a renewal names (`<namespace>/<name>`).
    pub target: Option<String>,
    /// When it was made.
    pub requested_at: DateTime<Utc>,
    /// Who made it.
    pub requested_by: String,
    /// One of [`OUTCOMES`], `expired` when unanswered past
    /// [`PENDING_FOR_SECS`], `null` while pending.
    pub outcome: Option<String>,
    /// The watch's detail.
    pub detail: Option<String>,
    /// When the watch answered.
    pub answered_at: Option<DateTime<Utc>>,
}

/// `GET /api/v1/ops/certificates`.
#[derive(Debug, Clone, Serialize)]
pub struct CertificatesView {
    /// The newest report, `null` when none was ever received.
    pub report: Option<ReportView>,
    /// No report, or none received for more than [`STALE_AFTER_SECS`].
    pub stale: bool,
    /// The newest requests, newest first.
    pub requests: Vec<CertRequest>,
}

/// `POST /api/v1/ops/certificates/report`'s answer.
#[derive(Debug, Clone, Serialize)]
pub struct ReportReceipt {
    /// The report's key.
    pub report_sha256: String,
    /// `false` when the same bytes were already stored.
    pub created: bool,
}

/// `GET /api/v1/ops/certificates/requests?pending=true`.
#[derive(Debug, Clone, Serialize)]
pub struct PendingRequests {
    /// The unanswered requests of the last 24 hours, oldest first.
    pub requests: Vec<CertRequest>,
}

/// An administrator's request.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewRequest {
    /// One of [`REQUEST_KINDS`].
    pub kind: String,
    /// For `renew`: `<namespace>/<name>`; absent for `check`.
    #[serde(default)]
    pub target: Option<String>,
}

/// The watch's answer to a request.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewOutcome {
    /// One of [`OUTCOMES`].
    pub outcome: String,
    /// What happened, at most [`MAX_TEXT`] characters.
    #[serde(default)]
    pub detail: Option<String>,
}

/// `?pending=`.
#[derive(Debug, Deserialize)]
pub struct RequestsQuery {
    /// Only what the watch has to do.
    pub pending: Option<bool>,
}

#[derive(Debug, sqlx::FromRow)]
struct StoredReport {
    report_sha256: String,
    status: String,
    report_json: String,
    received_at: DateTime<Utc>,
}

#[derive(Debug, sqlx::FromRow)]
struct RequestRow {
    id: Uuid,
    kind: String,
    target: Option<String>,
    requested_by: String,
    requested_at: DateTime<Utc>,
    outcome: Option<String>,
    detail: Option<String>,
    answered_at: Option<DateTime<Utc>>,
}

// =============================================================================
// Rules
// =============================================================================

/// A Kubernetes name: a DNS label (the namespace) `/` a DNS subdomain (the
/// Certificate), the migration's CHECK on `cert_watch_requests.target`.
#[must_use]
pub fn is_certificate_target(s: &str) -> bool {
    let Some((ns, name)) = s.split_once('/') else { return false };
    let alnum = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    let edges = |p: &str| p.chars().next().is_some_and(alnum) && p.chars().next_back().is_some_and(alnum);
    !ns.is_empty()
        && ns.len() <= 63
        && edges(ns)
        && ns.chars().all(|c| alnum(c) || c == '-')
        && !name.is_empty()
        && name.len() <= 253
        && edges(name)
        && name.chars().all(|c| alnum(c) || c == '-' || c == '.')
}

/// Text a person reads: 1 to `max` characters, no control character.
fn text_ok(s: &str, max: usize) -> bool {
    let n = s.chars().count();
    (1..=max).contains(&n) && !s.chars().any(char::is_control)
}

fn rank(status: &str) -> usize {
    STATUSES.iter().position(|s| *s == status).unwrap_or(0)
}

fn item_problem(i: &CertItem) -> Option<String> {
    if !ITEM_KINDS.contains(&i.kind.as_str()) {
        return Some(format!("kind: one of {ITEM_KINDS:?}"));
    }
    let Some(rest) = i.id.strip_prefix(&format!("{}:", i.kind)) else {
        return Some("id: <kind>:<what>, its kind's prefix".into());
    };
    if !(1..=280).contains(&rest.len()) || !rest.bytes().all(|b| b.is_ascii_graphic()) {
        return Some("id: 1 to 280 printable ASCII characters after the kind".into());
    }
    if !text_ok(&i.name, 300) {
        return Some(format!("{}: name, 1 to 300 characters, no control character", i.id));
    }
    if !STATUSES.contains(&i.status.as_str()) {
        return Some(format!("{}: status, one of {STATUSES:?}", i.id));
    }
    if i.days_left.is_some_and(|d| !d.is_finite() || d.abs() > 36_500.0) {
        return Some(format!("{}: days_left, a number of days within a century", i.id));
    }
    for (field, v) in [("problem", &i.problem), ("action", &i.action), ("renew_blocked", &i.renew_blocked)] {
        if v.as_deref().is_some_and(|t| !text_ok(t, MAX_TEXT)) {
            return Some(format!("{}: {field}, 1 to {MAX_TEXT} characters, no control character", i.id));
        }
    }
    if i.renewable && !(i.kind == "cert-manager" && is_certificate_target(rest)) {
        return Some(format!("{}: renewable, a cert-manager Certificate only", i.id));
    }
    if i.renew_blocked.is_some() && !i.renewable {
        return Some(format!("{}: renew_blocked, a renewable item only", i.id));
    }
    None
}

/// Why a report is refused, `None` when it is taken.
#[must_use]
pub fn report_problem(r: &CertReport, now: DateTime<Utc>) -> Option<String> {
    if r.schema != REPORT_SCHEMA {
        return Some(format!("schema: {REPORT_SCHEMA}"));
    }
    if r.checked_at < now - Duration::seconds(MAX_REPORT_AGE_SECS)
        || r.checked_at > now + Duration::seconds(MAX_REPORT_AHEAD_SECS)
    {
        return Some("checked_at: within the last day, not in the future".into());
    }
    if r.items.is_empty() || r.items.len() > MAX_ITEMS {
        return Some(format!("items: 1 to {MAX_ITEMS}"));
    }
    let mut ids = std::collections::BTreeSet::new();
    for i in &r.items {
        if let Some(p) = item_problem(i) {
            return Some(p);
        }
        if !ids.insert(i.id.as_str()) {
            return Some(format!("{}: listed twice", i.id));
        }
    }
    let worst = r.items.iter().map(|i| rank(&i.status)).max().unwrap_or(0);
    if !STATUSES.contains(&r.status.as_str()) || rank(&r.status) != worst {
        return Some("status: the worst item's".into());
    }
    None
}

/// Why a request is refused (400), `None` when its shape is right.
#[must_use]
pub fn request_problem(r: &NewRequest) -> Option<&'static str> {
    match (r.kind.as_str(), r.target.as_deref()) {
        ("check", None) => None,
        ("check", Some(_)) => Some("target: none for a check"),
        ("renew", Some(t)) if is_certificate_target(t) => None,
        ("renew", _) => Some("target: <namespace>/<name> of a cert-manager Certificate"),
        _ => Some("kind: renew or check"),
    }
}

/// Why an outcome is refused (400), `None` when its shape is right.
#[must_use]
pub fn outcome_problem(o: &NewOutcome) -> Option<String> {
    if !OUTCOMES.contains(&o.outcome.as_str()) {
        return Some(format!("outcome: one of {OUTCOMES:?}"));
    }
    if o.detail.as_deref().is_some_and(|d| !text_ok(d, MAX_TEXT)) {
        return Some(format!("detail: 1 to {MAX_TEXT} characters, no control character"));
    }
    None
}

/// Why a renewal of `target` is not queued against the newest report: 400
/// when it lists no such renewable Certificate, 409 when the watch would
/// not force it now (its own reason). `None`: queue it.
#[must_use]
pub fn renewal_refusal(report: Option<&CertReport>, target: &str) -> Option<(StatusCode, String)> {
    let id = format!("cert-manager:{target}");
    match report.map(|r| r.items.iter().find(|i| i.id == id && i.renewable)) {
        None => Some((StatusCode::CONFLICT, "The watch has not reported yet: run it first".into())),
        Some(None) => Some((StatusCode::BAD_REQUEST, "target: not a renewable Certificate of the newest report".into())),
        Some(Some(i)) => i
            .renew_blocked
            .as_ref()
            .map(|why| (StatusCode::CONFLICT, format!("Not renewed now: {why}"))),
    }
}

/// A row, as served: `expired` once unanswered past [`PENDING_FOR_SECS`].
fn request_of(row: RequestRow, now: DateTime<Utc>) -> CertRequest {
    let lapsed = row.outcome.is_none() && now - row.requested_at > Duration::seconds(PENDING_FOR_SECS);
    CertRequest {
        id: row.id,
        kind: row.kind,
        target: row.target,
        requested_at: row.requested_at,
        requested_by: row.requested_by,
        outcome: if lapsed { Some("expired".into()) } else { row.outcome },
        detail: row.detail,
        answered_at: row.answered_at,
    }
}

/// Whether the view is stale: no report, or none received for more than
/// [`STALE_AFTER_SECS`].
#[must_use]
pub fn is_stale(received_at: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    received_at.is_none_or(|t| (now - t).num_seconds() > STALE_AFTER_SECS)
}

// =============================================================================
// Audit entries
// =============================================================================

fn report_entry(system_tenant: Uuid, actor: &AuditActor, sha: &str, r: &CertReport) -> AuditEntry {
    let count = |s: &str| r.items.iter().filter(|i| i.status == s).count();
    AuditEntry {
        tenant_id: system_tenant,
        actor: actor.kind.clone(),
        actor_id: actor.id.clone(),
        action: AuditAction::CertWatchReported,
        enclave_id: None,
        details_plaintext: format!(
            "cert_watch_report:{sha} status:{} checked_at:{} items:{} critical:{} warn:{}",
            r.status,
            r.checked_at.to_rfc3339(),
            r.items.len(),
            count("critical"),
            count("warn")
        )
        .into_bytes(),
    }
}

fn request_entry(system_tenant: Uuid, actor: &AuditActor, id: Uuid, r: &NewRequest) -> AuditEntry {
    AuditEntry {
        tenant_id: system_tenant,
        actor: actor.kind.clone(),
        actor_id: actor.id.clone(),
        action: AuditAction::CertWatchRequested,
        enclave_id: None,
        details_plaintext: format!(
            "cert_watch_request:{id} kind:{} target:{}",
            r.kind,
            r.target.as_deref().unwrap_or("none")
        )
        .into_bytes(),
    }
}

fn outcome_entry(system_tenant: Uuid, actor: &AuditActor, id: Uuid, o: &NewOutcome) -> AuditEntry {
    AuditEntry {
        tenant_id: system_tenant,
        actor: actor.kind.clone(),
        actor_id: actor.id.clone(),
        action: AuditAction::CertWatchRequestAnswered,
        enclave_id: None,
        details_plaintext: format!(
            "cert_watch_request:{id} outcome:{} detail_chars:{}",
            o.outcome,
            o.detail.as_deref().map_or(0, |d| d.chars().count())
        )
        .into_bytes(),
    }
}

// =============================================================================
// The handlers
// =============================================================================

const ADMIN_ONLY: &str = "the certificate watch is the operator's";

/// The routes, under `/api/v1`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/ops/certificates", get(view))
        .route(
            "/ops/certificates/report",
            post(report).layer(axum::extract::DefaultBodyLimit::max(MAX_BODY + 4096)),
        )
        .route("/ops/certificates/requests", get(requests).post(create_request))
        .route("/ops/certificates/requests/{id}/outcome", post(answer_request))
}

fn forbidden() -> Response {
    error_response(StatusCode::FORBIDDEN, OccamErrorCode::InsufficientRole, ADMIN_ONLY)
}

fn bad(message: &str) -> Response {
    error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, message)
}

fn not_stored(what: &str, e: &sqlx::Error) -> Response {
    tracing::error!(error = %e, "certificate watch: {what} was not stored");
    error_response(StatusCode::SERVICE_UNAVAILABLE, OccamErrorCode::KmsUnavailable, &format!("The {what} could not be stored"))
}

/// `POST /api/v1/ops/certificates/report`. Administrators only (403). 400
/// for a body past [`MAX_BODY`], another shape or a field off its rule,
/// before anything; audited first (503 without the entry); stored
/// append-only, keyed by the SHA-256 of the bytes.
async fn report(State(state): State<AppState>, identity: axum::Extension<AuthIdentity>, body: Bytes) -> Response {
    if !identity.is_admin {
        return forbidden();
    }
    if body.len() > MAX_BODY {
        return bad(&format!("a report is at most {MAX_BODY} bytes"));
    }
    let Ok(text) = std::str::from_utf8(&body) else { return bad("a report is UTF-8 JSON") };
    let Ok(r) = serde_json::from_str::<CertReport>(text) else {
        return bad("not an occam-cert-watch-report/v1 document (a field missing, unknown or of another type)");
    };
    if let Some(p) = report_problem(&r, Utc::now()) {
        return bad(&p);
    }
    let sha = sha256_hex(&body);
    let actor = crate::middleware::auth::audit_actor(Some(&identity.0), identity.tenant_id);
    if state.audit_client.require(report_entry(state.system_tenant_id, &actor, &sha, &r)).await.is_err() {
        return crate::rest::audit_unavailable();
    }
    let inserted: Result<Option<(DateTime<Utc>,)>, _> = sqlx::query_as(INSERT_REPORT_SQL)
        .bind(&sha)
        .bind(&r.status)
        .bind(r.checked_at)
        .bind(text)
        .bind(&actor.id)
        .fetch_optional(&state.db)
        .await;
    match inserted {
        Ok(row) => (StatusCode::OK, Json(ReportReceipt { report_sha256: sha, created: row.is_some() })).into_response(),
        Err(e) => not_stored("report", &e),
    }
}

/// The newest report, checked: `Ok(None)` when none, `Err` the answer to
/// give when it cannot be read or no longer hashes to its key.
async fn newest_report(db: &sqlx::PgPool) -> Result<Option<(CertReport, DateTime<Utc>)>, Box<Response>> {
    let row: Option<StoredReport> = match sqlx::query_as(NEWEST_REPORT_SQL).fetch_optional(db).await {
        Ok(row) => row,
        Err(e) => return Err(Box::new(crate::rest::read_unavailable("certificate watch reports", &e))),
    };
    let Some(row) = row else { return Ok(None) };
    let parsed = serde_json::from_str::<CertReport>(&row.report_json).ok();
    match parsed {
        Some(r) if sha256_hex(row.report_json.as_bytes()) == row.report_sha256 && r.status == row.status => {
            Ok(Some((r, row.received_at)))
        }
        _ => {
            tracing::error!(
                report_sha256 = %row.report_sha256,
                "certificate watch: a stored report no longer hashes to its key or reads: not served"
            );
            Err(Box::new(error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::ValidationFailed,
                "The stored report failed its integrity check",
            )))
        }
    }
}

/// `GET /api/v1/ops/certificates`. Administrators only (403); 503 when a
/// table cannot be read, never an empty view; 500 when the newest report no
/// longer hashes to its key (logged, never served).
async fn view(State(state): State<AppState>, identity: axum::Extension<AuthIdentity>) -> Response {
    if !identity.is_admin {
        return forbidden();
    }
    let newest = match newest_report(&state.db).await {
        Ok(n) => n,
        Err(answer) => return *answer,
    };
    let rows: Vec<RequestRow> = match sqlx::query_as(RECENT_REQUESTS_SQL).bind(RECENT_REQUESTS).fetch_all(&state.db).await {
        Ok(rows) => rows,
        Err(e) => return crate::rest::read_unavailable("certificate watch requests", &e),
    };
    let now = Utc::now();
    let v = CertificatesView {
        stale: is_stale(newest.as_ref().map(|(_, t)| *t), now),
        report: newest.map(|(r, received_at)| ReportView {
            received_at,
            checked_at: r.checked_at,
            status: r.status,
            items: r.items,
        }),
        requests: rows.into_iter().map(|row| request_of(row, now)).collect(),
    };
    (StatusCode::OK, Json(v)).into_response()
}

/// `GET /api/v1/ops/certificates/requests[?pending=true]`. Administrators
/// only (403); with `pending`, the unanswered requests of the last 24 hours,
/// oldest first (what the watch has to do); without it, the newest
/// [`RECENT_REQUESTS`]. 503 when the table cannot be read.
async fn requests(
    State(state): State<AppState>,
    identity: axum::Extension<AuthIdentity>,
    Query(q): Query<RequestsQuery>,
) -> Response {
    if !identity.is_admin {
        return forbidden();
    }
    let now = Utc::now();
    let rows: Result<Vec<RequestRow>, _> = if q.pending.unwrap_or(false) {
        sqlx::query_as(PENDING_REQUESTS_SQL)
            .bind(now - Duration::seconds(PENDING_FOR_SECS))
            .bind(MAX_PENDING)
            .fetch_all(&state.db)
            .await
    } else {
        sqlx::query_as(RECENT_REQUESTS_SQL).bind(RECENT_REQUESTS).fetch_all(&state.db).await
    };
    match rows {
        Ok(rows) => (
            StatusCode::OK,
            Json(PendingRequests { requests: rows.into_iter().map(|row| request_of(row, now)).collect() }),
        )
            .into_response(),
        Err(e) => crate::rest::read_unavailable("certificate watch requests", &e),
    }
}

/// `POST /api/v1/ops/certificates/requests`. Administrators only (403). 400
/// for another shape, or a renewal of a Certificate the newest report does
/// not list as renewable; 409 when the watch would not force it now (its
/// reason), when it has never reported, or when the same request is
/// already pending; audited first (503 without the entry); 201 with the
/// request. Two simultaneous clicks may both be stored: the watch carries
/// out the first and refuses the second (a renewal at most once a day).
async fn create_request(State(state): State<AppState>, identity: axum::Extension<AuthIdentity>, body: Bytes) -> Response {
    if !identity.is_admin {
        return forbidden();
    }
    let Ok(r) = serde_json::from_slice::<NewRequest>(&body) else {
        return bad("body: {kind: renew|check, target}");
    };
    if let Some(p) = request_problem(&r) {
        return bad(p);
    }
    if let Some(target) = r.target.as_deref() {
        let newest = match newest_report(&state.db).await {
            Ok(n) => n,
            Err(answer) => return *answer,
        };
        if let Some((code, why)) = renewal_refusal(newest.as_ref().map(|(rep, _)| rep), target) {
            return error_response(code, OccamErrorCode::ValidationFailed, &why);
        }
    }
    let now = Utc::now();
    let same: Result<Option<(Uuid,)>, _> = sqlx::query_as(SAME_PENDING_SQL)
        .bind(now - Duration::seconds(PENDING_FOR_SECS))
        .bind(&r.kind)
        .bind(r.target.as_deref())
        .fetch_optional(&state.db)
        .await;
    match same {
        Ok(Some(_)) => {
            return error_response(
                StatusCode::CONFLICT,
                OccamErrorCode::ValidationFailed,
                "The same request is already waiting for the watch",
            );
        }
        Ok(None) => {}
        Err(e) => return crate::rest::read_unavailable("certificate watch requests", &e),
    }
    let id = Uuid::new_v4();
    let actor = crate::middleware::auth::audit_actor(Some(&identity.0), identity.tenant_id);
    if state.audit_client.require(request_entry(state.system_tenant_id, &actor, id, &r)).await.is_err() {
        return crate::rest::audit_unavailable();
    }
    let inserted: Result<(DateTime<Utc>,), _> = sqlx::query_as(INSERT_REQUEST_SQL)
        .bind(id)
        .bind(&r.kind)
        .bind(r.target.as_deref())
        .bind(&actor.id)
        .fetch_one(&state.db)
        .await;
    match inserted {
        Ok((requested_at,)) => (
            StatusCode::CREATED,
            Json(CertRequest {
                id,
                kind: r.kind,
                target: r.target,
                requested_at,
                requested_by: actor.id,
                outcome: None,
                detail: None,
                answered_at: None,
            }),
        )
            .into_response(),
        Err(e) => not_stored("request", &e),
    }
}

/// `POST /api/v1/ops/certificates/requests/{id}/outcome`. Administrators
/// only (403). 400 for another shape; 404 when no such request; 409 when it
/// was already answered; audited first (503 without the entry); 200 with
/// the request answered.
async fn answer_request(
    State(state): State<AppState>,
    identity: axum::Extension<AuthIdentity>,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    if !identity.is_admin {
        return forbidden();
    }
    let Ok(id) = Uuid::parse_str(&id) else { return bad("id: a request id") };
    let Ok(o) = serde_json::from_slice::<NewOutcome>(&body) else {
        return bad("body: {outcome: done|refused|failed, detail}");
    };
    if let Some(p) = outcome_problem(&o) {
        return bad(&p);
    }
    let row: Option<RequestRow> = match sqlx::query_as(REQUEST_SQL).bind(id).fetch_optional(&state.db).await {
        Ok(row) => row,
        Err(e) => return crate::rest::read_unavailable("certificate watch requests", &e),
    };
    let Some(row) = row else {
        return error_response(StatusCode::NOT_FOUND, OccamErrorCode::ResourceNotFound, "No such request");
    };
    let answered = || error_response(StatusCode::CONFLICT, OccamErrorCode::ValidationFailed, "The request was already answered");
    if row.outcome.is_some() {
        return answered();
    }
    let actor = crate::middleware::auth::audit_actor(Some(&identity.0), identity.tenant_id);
    if state.audit_client.require(outcome_entry(state.system_tenant_id, &actor, id, &o)).await.is_err() {
        return crate::rest::audit_unavailable();
    }
    let inserted: Result<Option<(DateTime<Utc>,)>, _> = sqlx::query_as(INSERT_OUTCOME_SQL)
        .bind(id)
        .bind(&o.outcome)
        .bind(o.detail.as_deref())
        .bind(&actor.id)
        .fetch_optional(&state.db)
        .await;
    match inserted {
        Ok(Some((answered_at,))) => (
            StatusCode::OK,
            Json(CertRequest {
                outcome: Some(o.outcome),
                detail: o.detail,
                answered_at: Some(answered_at),
                ..request_of(row, Utc::now())
            }),
        )
            .into_response(),
        Ok(None) => answered(),
        Err(e) => not_stored("outcome", &e),
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-21T12:30:00Z").expect("a time").with_timezone(&Utc)
    }

    /// A report as `tools/cert-watch.py` writes it (its suite's state of
    /// 2026-12-21: the public certificate expired, rate limited).
    pub fn good() -> serde_json::Value {
        serde_json::json!({
            "schema": REPORT_SCHEMA,
            "checked_at": "2026-12-21T12:29:58Z",
            "status": "critical",
            "items": [
                {"id": "served:occam.example.test", "name": "served certificate of occam.example.test:443",
                 "kind": "served", "status": "critical", "days_left": -1.7,
                 "not_after": "2026-12-19T19:34:22Z",
                 "problem": "does not verify: certificate has expired", "action": null,
                 "renewable": false, "renew_blocked": null},
                {"id": "cert-manager:occam-system/occam-api-tls", "name": "cert-manager occam-system/occam-api-tls",
                 "kind": "cert-manager", "status": "critical", "days_left": -1.7,
                 "not_after": "2026-12-19T19:34:22Z",
                 "problem": "not Ready (SecretMismatch: Issuing certificate as Secret does not match)",
                 "action": "rate limited until 2026-12-21 12:20 UTC",
                 "renewable": true, "renew_blocked": null},
                {"id": "k3s:/var/lib/rancher/k3s/server/tls/client-ca.crt",
                 "name": "/var/lib/rancher/k3s/server/tls/client-ca.crt", "kind": "k3s", "status": "ok",
                 "days_left": 3400.2, "not_after": "2036-04-05T10:00:00Z", "problem": null, "action": null,
                 "renewable": false, "renew_blocked": null}
            ]
        })
    }

    fn parse(v: &serde_json::Value) -> CertReport {
        serde_json::from_value(v.clone()).expect("the report's shape")
    }

    /// O-TLSEXPIRE: the tool's report is taken as it writes it.
    #[test]
    fn the_watchs_report_is_taken() {
        assert_eq!(report_problem(&parse(&good()), now()), None);
    }

    /// O-TLSEXPIRE: an unknown key is no report.
    #[test]
    fn an_unknown_key_is_refused() {
        let mut v = good();
        v["items"][0]["secret_key"] = serde_json::json!("x");
        assert!(serde_json::from_value::<CertReport>(v).is_err());
        let mut v = good();
        v["extra"] = serde_json::json!(1);
        assert!(serde_json::from_value::<CertReport>(v).is_err());
    }

    /// O-TLSEXPIRE: each rule refuses what it names.
    #[test]
    fn each_field_is_held_to_its_rule() {
        type Break = fn(&mut serde_json::Value);
        let cases: [(&str, Break); 13] = [
            ("schema", |v| v["schema"] = "occam-cert-watch/v1".into()),
            ("checked_at", |v| v["checked_at"] = "2026-12-19T12:00:00Z".into()),
            ("checked_at", |v| v["checked_at"] = "2026-12-21T13:00:00Z".into()),
            ("items: 1 to", |v| v["items"] = serde_json::json!([])),
            ("kind", |v| v["items"][2]["kind"] = "vault".into()),
            ("id", |v| v["items"][2]["id"] = "okms:/x".into()),
            ("name", |v| v["items"][2]["name"] = "a\nb".into()),
            ("status, one of", |v| v["items"][2]["status"] = "fine".into()),
            ("problem", |v| v["items"][2]["problem"] = "x".repeat(501).into()),
            ("renewable", |v| v["items"][2]["renewable"] = true.into()),
            ("renew_blocked", |v| v["items"][0]["renew_blocked"] = "being issued".into()),
            ("listed twice", |v| v["items"][2] = v["items"][1].clone()),
            ("status: the worst", |v| v["status"] = "warn".into()),
        ];
        for (want, break_it) in cases {
            let mut v = good();
            break_it(&mut v);
            let got = serde_json::from_value::<CertReport>(v).map(|r| report_problem(&r, now()));
            let got = got.expect("still the shape").unwrap_or_default();
            assert!(got.contains(want), "{want}: {got}");
        }
    }

    /// O-TLSEXPIRE: the migration's CHECK on a renewal's target, read the
    /// same way here.
    #[test]
    fn a_target_is_a_namespace_and_a_certificate_name() {
        for ok in ["occam-system/occam-api-tls", "a/b", "kube-system/x.y-z"] {
            assert!(is_certificate_target(ok), "{ok}");
        }
        let long = format!("{}/x", "a".repeat(64));
        for bad in ["", "occam-system", "/x", "x/", "Occam/x", "a/-x", "a/x-", "a b/x", "a/x/y", "../etc", long.as_str()] {
            assert!(!is_certificate_target(bad), "{bad}");
        }
    }

    /// O-TLSEXPIRE: a request is a renewal of one Certificate or a check.
    #[test]
    fn a_request_names_what_it_asks() {
        let req = |k: &str, t: Option<&str>| NewRequest { kind: k.into(), target: t.map(Into::into) };
        assert_eq!(request_problem(&req("check", None)), None);
        assert_eq!(request_problem(&req("renew", Some("occam-system/occam-api-tls"))), None);
        assert!(request_problem(&req("check", Some("a/b"))).is_some());
        assert!(request_problem(&req("renew", None)).is_some());
        assert!(request_problem(&req("renew", Some("../etc"))).is_some());
        assert!(request_problem(&req("delete", None)).is_some());
        assert!(serde_json::from_value::<NewRequest>(serde_json::json!({"kind": "check", "force": true})).is_err());
    }

    /// O-TLSEXPIRE: a renewal is queued only for a renewable Certificate of
    /// the newest report the watch would force now.
    #[test]
    fn a_renewal_is_held_to_the_newest_report() {
        let r = parse(&good());
        assert_eq!(renewal_refusal(Some(&r), "occam-system/occam-api-tls"), None);
        assert_eq!(renewal_refusal(Some(&r), "occam-system/other").map(|(c, _)| c), Some(StatusCode::BAD_REQUEST));
        assert_eq!(renewal_refusal(None, "occam-system/occam-api-tls").map(|(c, _)| c), Some(StatusCode::CONFLICT));
        let mut v = good();
        v["items"][1]["renew_blocked"] = "rate limited until 2026-12-21 12:20 UTC".into();
        let blocked = renewal_refusal(Some(&parse(&v)), "occam-system/occam-api-tls").expect("refused");
        assert_eq!(blocked.0, StatusCode::CONFLICT);
        assert!(blocked.1.contains("rate limited until"), "{}", blocked.1);
    }

    /// O-TLSEXPIRE: an outcome is one of three, its detail bounded.
    #[test]
    fn an_outcome_is_held_to_its_rule() {
        let o = |k: &str, d: Option<&str>| NewOutcome { outcome: k.into(), detail: d.map(Into::into) };
        assert_eq!(outcome_problem(&o("done", Some("renewal forced"))), None);
        assert_eq!(outcome_problem(&o("refused", None)), None);
        assert!(outcome_problem(&o("expired", None)).is_some());
        assert!(outcome_problem(&o("done", Some(""))).is_some());
        assert!(outcome_problem(&o("done", Some(&"x".repeat(501)))).is_some());
    }

    /// O-TLSEXPIRE: stale past 48 hours, or with no report at all.
    #[test]
    fn the_view_is_stale_after_two_days_of_silence() {
        assert!(is_stale(None, now()));
        assert!(!is_stale(Some(now() - Duration::hours(47)), now()));
        assert!(is_stale(Some(now() - Duration::hours(49)), now()));
    }

    /// O-TLSEXPIRE: a request unanswered past a day reads `expired`; an
    /// answered one keeps its outcome.
    #[test]
    fn an_unanswered_request_lapses_after_a_day() {
        let row = |age_h: i64, outcome: Option<&str>| RequestRow {
            id: Uuid::from_u128(7),
            kind: "check".into(),
            target: None,
            requested_by: "admin".into(),
            requested_at: now() - Duration::hours(age_h),
            outcome: outcome.map(Into::into),
            detail: None,
            answered_at: None,
        };
        assert_eq!(request_of(row(1, None), now()).outcome, None);
        assert_eq!(request_of(row(25, None), now()).outcome.as_deref(), Some("expired"));
        assert_eq!(request_of(row(25, Some("done")), now()).outcome.as_deref(), Some("done"));
    }

    /// O-TLSEXPIRE: every write is audited before it is stored, under the
    /// system tenant.
    #[test]
    fn every_write_is_audited_first() {
        let src = include_str!("ops_certificates.rs");
        for (handler, entry, insert) in [
            ("async fn report(", ".require(report_entry(", "query_as(INSERT_REPORT_SQL)"),
            ("async fn create_request(", ".require(request_entry(", "query_as(INSERT_REQUEST_SQL)"),
            ("async fn answer_request(", ".require(outcome_entry(", "query_as(INSERT_OUTCOME_SQL)"),
        ] {
            let start = src.find(handler).expect("the handler");
            let body = &src[start..];
            let end = body[1..].find("\nasync fn ").map_or(body.len(), |e| e + 1);
            let body = &body[..end];
            let a = body.find(entry).unwrap_or_else(|| panic!("{handler}: no entry"));
            let i = body.find(insert).unwrap_or_else(|| panic!("{handler}: no insert"));
            assert!(a < i, "{handler}: the entry comes first");
        }
        let actor = AuditActor { kind: occam_shared::ActorType::Admin, id: "occam-operator-cli".into() };
        let e = report_entry(Uuid::from_u128(1), &actor, &"c".repeat(64), &parse(&good()));
        assert_eq!((e.tenant_id, e.action), (Uuid::from_u128(1), AuditAction::CertWatchReported));
        let d = String::from_utf8(e.details_plaintext).expect("text");
        assert_eq!(d, format!("cert_watch_report:{} status:critical checked_at:2026-12-21T12:29:58+00:00 items:3 critical:2 warn:0", "c".repeat(64)));
        let r = NewRequest { kind: "renew".into(), target: Some("occam-system/occam-api-tls".into()) };
        let e = request_entry(Uuid::from_u128(1), &actor, Uuid::from_u128(2), &r);
        assert_eq!(e.action, AuditAction::CertWatchRequested);
        assert!(String::from_utf8(e.details_plaintext).expect("text").ends_with("kind:renew target:occam-system/occam-api-tls"));
        let o = NewOutcome { outcome: "refused".into(), detail: Some("being issued".into()) };
        let e = outcome_entry(Uuid::from_u128(1), &actor, Uuid::from_u128(2), &o);
        assert_eq!(e.action, AuditAction::CertWatchRequestAnswered);
        assert!(String::from_utf8(e.details_plaintext).expect("text").ends_with("outcome:refused detail_chars:12"));
    }

    /// O-TLSEXPIRE: the three tables are append-only by grant: api-gw's role
    /// alone holds SELECT and INSERT on them.
    #[test]
    fn the_tables_are_append_only_by_grant() {
        use occam_shared::schema_fixture::{granted, grantees, set};
        let schema = occam_shared::schema_fixture::SCHEMA;
        for table in ["cert_watch_reports", "cert_watch_requests", "cert_watch_outcomes"] {
            assert_eq!(grantees(schema, table), set(&["occam_api_gw"]), "{table}");
            assert_eq!(granted(schema, "occam_api_gw", table), set(&["SELECT", "INSERT"]), "{table}");
        }
    }
}

/// The statements on a real PostgreSQL (O-TLSEXPIRE), on scratch tables with
/// the migration's own definitions: the report's idempotent insert and the
/// newest read back, a request pending then answered once, a lapsed request
/// never handed to the watch.
///
/// ```sh
/// OCCAM_TEST_DATABASE_URL=postgres://postgres@localhost:5432/postgres \
///     cargo test -p occam-api-gw --bins -- --ignored ops_certificates::pg_integration
/// ```
#[cfg(test)]
mod pg_integration {
    use super::*;
    use sqlx::postgres::PgPoolOptions;

    async fn run(conn: &mut sqlx::PgConnection, statement: &str) {
        sqlx::query(sqlx::AssertSqlSafe(statement))
            .execute(&mut *conn)
            .await
            .unwrap_or_else(|e| panic!("{statement}: {e}"));
    }

    #[tokio::test]
    #[ignore = "needs a PostgreSQL database: set OCCAM_TEST_DATABASE_URL"]
    async fn pg_integration_o_tlsexpire_the_statements_read_what_was_written() {
        let url = std::env::var("OCCAM_TEST_DATABASE_URL")
            .expect("OCCAM_TEST_DATABASE_URL: this test was asked for and has no database");
        let pool = PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connects");
        let mut conn = pool.acquire().await.expect("a connection");
        let scratch = format!("occam_certwatch_it_{}", Uuid::new_v4().simple());
        run(&mut conn, &format!("CREATE SCHEMA {scratch}")).await;
        run(&mut conn, &format!("SET search_path TO {scratch}")).await;
        let outcome = exercise(&mut conn).await;
        run(&mut conn, "RESET search_path").await;
        run(&mut conn, &format!("DROP SCHEMA {scratch} CASCADE")).await;
        outcome.expect("each statement read what was written");
    }

    async fn exercise(conn: &mut sqlx::PgConnection) -> Result<(), String> {
        let s = occam_shared::schema_fixture::SCHEMA;
        let block: Vec<String> = ["cert_watch_reports", "cert_watch_requests", "cert_watch_outcomes"]
            .iter()
            .flat_map(|t| occam_shared::schema_fixture::table_ddl(s, t))
            .collect();
        sqlx::raw_sql(sqlx::AssertSqlSafe(&*block.join("\n")))
            .execute(&mut *conn)
            .await
            .map_err(|e| format!("schema: {e}"))?;
        let text = super::tests::good().to_string();
        let sha = sha256_hex(text.as_bytes());
        for (round, want_stored) in [(1, true), (2, false)] {
            let row: Option<(DateTime<Utc>,)> = sqlx::query_as(INSERT_REPORT_SQL)
                .bind(&sha)
                .bind("critical")
                .bind(Utc::now())
                .bind(&text)
                .bind("op")
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| e.to_string())?;
            if row.is_some() != want_stored {
                return Err(format!("report insert {round}: stored {}", row.is_some()));
            }
        }
        let newest: StoredReport = sqlx::query_as(NEWEST_REPORT_SQL).fetch_one(&mut *conn).await.map_err(|e| e.to_string())?;
        if newest.report_sha256 != sha || newest.report_json != text {
            return Err("the newest report is not the one stored".into());
        }
        let (fresh, old) = (Uuid::new_v4(), Uuid::new_v4());
        for (id, kind, target) in [(fresh, "renew", Some("occam-system/occam-api-tls")), (old, "check", None)] {
            sqlx::query(INSERT_REQUEST_SQL)
                .bind(id)
                .bind(kind)
                .bind(target)
                .bind("admin")
                .execute(&mut *conn)
                .await
                .map_err(|e| format!("request: {e}"))?;
        }
        let since = |h: i64| Utc::now() - Duration::hours(h);
        let pending: Vec<RequestRow> =
            sqlx::query_as(PENDING_REQUESTS_SQL).bind(since(24)).bind(MAX_PENDING).fetch_all(&mut *conn).await.map_err(|e| e.to_string())?;
        if pending.len() != 2 {
            return Err(format!("pending: {}", pending.len()));
        }
        let lapsed: Vec<RequestRow> =
            sqlx::query_as(PENDING_REQUESTS_SQL).bind(Utc::now() + Duration::hours(1)).bind(MAX_PENDING).fetch_all(&mut *conn).await.map_err(|e| e.to_string())?;
        if !lapsed.is_empty() {
            return Err("a request older than the cutoff handed to the watch".into());
        }
        let same: Option<(Uuid,)> = sqlx::query_as(SAME_PENDING_SQL)
            .bind(since(24))
            .bind("check")
            .bind(None::<String>)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| e.to_string())?;
        if same.map(|(i,)| i) != Some(old) {
            return Err("the same pending check not found".into());
        }
        for (round, want_stored) in [(1, true), (2, false)] {
            let row: Option<(DateTime<Utc>,)> = sqlx::query_as(INSERT_OUTCOME_SQL)
                .bind(fresh)
                .bind("done")
                .bind(Some("renewal forced"))
                .bind("op")
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| e.to_string())?;
            if row.is_some() != want_stored {
                return Err(format!("outcome insert {round}: stored {}", row.is_some()));
            }
        }
        let row: RequestRow = sqlx::query_as(REQUEST_SQL).bind(fresh).fetch_one(&mut *conn).await.map_err(|e| e.to_string())?;
        if row.outcome.as_deref() != Some("done") || row.detail.as_deref() != Some("renewal forced") {
            return Err("the answer not read back".into());
        }
        let recent: Vec<RequestRow> =
            sqlx::query_as(RECENT_REQUESTS_SQL).bind(RECENT_REQUESTS).fetch_all(&mut *conn).await.map_err(|e| e.to_string())?;
        if recent.len() != 2 {
            return Err(format!("recent: {}", recent.len()));
        }
        Ok(())
    }
}
