//! The bulletins' captures: the bytes the watch fetched, sealed at rest,
//! read as text, downloaded as an attachment, kept a year (TCB-POSTURE Q9d,
//! the design of Q9b; docs/specs/tcb-posture.md sections 7.9 and 7.11).
//!
//! What is captured: an AMD bulletin page (`text/html`, from `www.amd.com`),
//! an Intel CSAF document and a CVE record (`application/json`, from
//! `raw.githubusercontent.com` and `cveawg.mitre.org`); never NVD's search
//! pages. The watch asks whether a digest is held (`GET
//! /api/v1/tcb/watch/captures/{sha256}`, unaudited: it says nothing but
//! that) and uploads only a new one (`PUT`, audited
//! `tcb_watch.capture_stored` first), at most 2 MiB, the SHA-256 of the
//! bytes the path's.
//!
//! At rest: `occam_shared::kms_envelope` under the system tenant's
//! encryption key (`T_<region>_<tid8>_ENC`), as every system-tenant row api-gw
//! seals, never a new cipher; the bytes and the page's extracted text each.
//! Every read and download opens the blob and hashes the plaintext again: a
//! mismatch is a 500, logged, never served. That check also binds what
//! `kms_envelope` does not (its module says so): a blob swapped for another
//! sealed under the same key opens to bytes that do not hash to the key.
//!
//! What a person sees: the exact bytes as `application/octet-stream`, an
//! attachment (a browser never renders a vendor's HTML in the control
//! plane's origin), or a reading: the HTML's text, extracted by the watch,
//! and for a CVE record or a CSAF document their fields, every value as
//! text. Each audited first, administrators only.

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use occam_shared::audit_client::AuditEntry;
use occam_shared::types::KeyRef;
use occam_shared::{AuditAction, OccamErrorCode};

use crate::middleware::auth::{AuditActor, AuthIdentity};
use crate::rest::error_response;
use crate::rest::tcb_bulletins::{capture_source, capture_url_ok, is_cve_id};
use crate::rest::tcb_watch::{is_amd_id, is_hex64, is_intel_id, sha256_hex};
use crate::AppState;

/// The schema an upload names.
pub const CAPTURE_SCHEMA: &str = "occam-tcb-watch-capture/v1";
/// The largest capture, in bytes.
pub const MAX_CAPTURE_BYTES: usize = 2 * 1024 * 1024;
/// The largest extracted text, in bytes.
pub const MAX_TEXT_BYTES: usize = 512 * 1024;
/// The largest upload body: the bytes in base64, the text, the fields.
pub const MAX_UPLOAD_BODY: usize = 4 * 1024 * 1024;
/// How long a capture is kept, unless the newest of a subject kept.
pub const RETENTION_DAYS: u32 = 365;

const HELD_SQL: &str = "SELECT EXISTS (SELECT 1 FROM tcb_watch_captures WHERE capture_sha256 = $1)";
const INSERT_SQL: &str = "INSERT INTO tcb_watch_captures \
     (capture_sha256, subject, source, url, content_type, size, fetched_at, sealed, text_sha256, text_sealed, stored_by) \
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) ON CONFLICT DO NOTHING RETURNING received_at";
const ROW_SQL: &str = "SELECT capture_sha256, subject, source, url, content_type, size, fetched_at, received_at, \
            sealed, text_sha256, text_sealed FROM tcb_watch_captures WHERE capture_sha256 = $1";
/// The captures of some subjects, newest first.
pub const LIST_SQL: &str = "SELECT capture_sha256 AS sha256, subject, source, url, content_type, size, fetched_at, \
            received_at, text_sha256 IS NOT NULL AS has_text FROM tcb_watch_captures \
      WHERE subject = ANY($1) ORDER BY received_at DESC, capture_sha256 LIMIT 200";
/// The retention, the schema's function.
pub const PURGE_SQL: &str = "SELECT tcb_watch_capture_purge($1)";

/// An upload.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureUpload {
    /// [`CAPTURE_SCHEMA`].
    pub schema: String,
    /// The bulletin, advisory or CVE it belongs to.
    pub subject: String,
    /// `amd-bulletin`, `cve` or `intel-csaf`.
    pub source: String,
    /// The address fetched.
    pub url: String,
    /// When.
    pub fetched_at: DateTime<Utc>,
    /// `text/html` or `application/json`, the source's.
    pub content_type: String,
    /// The bytes, base64 (standard alphabet).
    pub content_base64: String,
    /// The page's text the watch extracted (HTML), `null` for JSON.
    pub text: Option<String>,
}

/// What a listing says of a capture.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct CaptureMeta {
    /// Its SHA-256.
    pub sha256: String,
    /// Its subject.
    pub subject: String,
    /// Its source.
    pub source: String,
    /// The address fetched.
    pub url: String,
    /// Its content type.
    pub content_type: String,
    /// Its size in bytes.
    pub size: i32,
    /// When the watch fetched it.
    pub fetched_at: DateTime<Utc>,
    /// When stored.
    pub received_at: DateTime<Utc>,
    /// Whether a text was extracted (HTML).
    pub has_text: bool,
}

/// The captures of some subjects, newest first.
///
/// # Errors
///
/// The database's.
pub async fn captures_of(db: &sqlx::PgPool, subjects: &[String]) -> Result<Vec<CaptureMeta>, sqlx::Error> {
    sqlx::query_as(LIST_SQL).bind(subjects).fetch_all(db).await
}

fn subject_ok(source: &str, subject: &str) -> bool {
    match source {
        "amd-bulletin" => is_amd_id(subject),
        "intel-csaf" => is_intel_id(subject),
        "cve" => is_cve_id(subject),
        _ => false,
    }
}

/// The bytes of an upload, every rule held; why it is refused otherwise.
/// `sha` is the path's, `now` the receiving replica's clock.
///
/// # Errors
///
/// The rule broken, as the 400 says it.
pub fn upload_bytes(sha: &str, u: &CaptureUpload, now: DateTime<Utc>) -> Result<Vec<u8>, String> {
    if u.schema != CAPTURE_SCHEMA {
        return Err(format!("schema: {CAPTURE_SCHEMA}"));
    }
    let Some((_, content_type)) = capture_source(&u.source) else {
        return Err("source: amd-bulletin, cve or intel-csaf".into());
    };
    if !subject_ok(&u.source, &u.subject) {
        return Err("subject: the bulletin, advisory or CVE id its source reads".into());
    }
    if !capture_url_ok(&u.source, &u.url) {
        return Err("url: an https address on its source's host".into());
    }
    if u.content_type != content_type {
        return Err(format!("content_type: {content_type} for {}", u.source));
    }
    if u.fetched_at > now + Duration::minutes(10) || u.fetched_at < now - Duration::days(30) {
        return Err("fetched_at: within the last thirty days, not in the future".into());
    }
    if u.content_base64.len() > MAX_CAPTURE_BYTES.div_ceil(3) * 4 {
        return Err(format!("content: at most {MAX_CAPTURE_BYTES} bytes"));
    }
    let bytes = occam_shared::crypto::base64_standard_decode(&u.content_base64)
        .map_err(|_| "content_base64: standard base64".to_owned())?;
    if bytes.is_empty() || bytes.len() > MAX_CAPTURE_BYTES {
        return Err(format!("content: 1 to {MAX_CAPTURE_BYTES} bytes"));
    }
    if sha256_hex(&bytes) != sha {
        return Err("content: its SHA-256 is not the path's".into());
    }
    let first = bytes.iter().find(|b| !b.is_ascii_whitespace() && **b != 0xEF && **b != 0xBB && **b != 0xBF);
    let shape_ok = match content_type {
        "text/html" => first == Some(&b'<'),
        _ => matches!(first, Some(b'{' | b'[')),
    };
    if !shape_ok {
        return Err(format!("content: not {content_type} by its first character"));
    }
    match (&u.text, content_type) {
        (Some(t), "text/html") if t.len() <= MAX_TEXT_BYTES => {}
        (Some(_), "text/html") => return Err(format!("text: at most {MAX_TEXT_BYTES} bytes")),
        (None, "application/json") => {}
        _ => return Err("text: the page's text for HTML, null for JSON".into()),
    }
    Ok(bytes)
}

/// Whether opened bytes are the ones stored under `sha`.
#[must_use]
pub fn integrity_holds(plain: &[u8], sha: &str) -> bool {
    sha256_hex(plain) == sha
}

/// The system tenant's encryption key, in its region.
#[allow(clippy::result_large_err, reason = "the error is the answer the handler returns as it is")]
async fn system_key(state: &AppState) -> Result<KeyRef, Response> {
    match state.tenant_regions.of(state.system_tenant_id).await {
        Ok(Some(region)) => Ok(KeyRef::tenant_encryption_in(state.system_tenant_id, &region)),
        Ok(None) => {
            tracing::error!("bulletin captures: the system tenant has no region: nothing sealed or opened");
            Err(error_response(StatusCode::SERVICE_UNAVAILABLE, OccamErrorCode::KmsUnavailable, "The system tenant could not be read"))
        }
        Err(e) => Err(crate::rest::read_unavailable("system tenant", &e)),
    }
}

fn kms_unavailable(what: &str, e: &dyn std::fmt::Display) -> Response {
    tracing::error!(error = %e, "bulletin captures: {what}");
    error_response(StatusCode::SERVICE_UNAVAILABLE, OccamErrorCode::KmsUnavailable, "The KMS did not answer")
}

fn integrity_failed(sha: &str, what: &str) -> Response {
    tracing::error!(capture_sha256 = %sha, "bulletin captures: the {what} opened does not hash to its key: not served");
    error_response(StatusCode::INTERNAL_SERVER_ERROR, OccamErrorCode::ValidationFailed, "The stored capture failed its integrity check")
}

/// The routes, under `/api/v1`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/tcb/watch/captures/{capture}",
            get(held).put(upload).layer(axum::extract::DefaultBodyLimit::max(MAX_UPLOAD_BODY + 4096)),
        )
        .route("/tcb/watch/captures/{capture}/read", get(read))
        .route("/tcb/watch/captures/{capture}/download", get(download))
        .route("/tcb/watch/captures/purge", post(purge))
}

const ADMIN_ONLY: &str = "the bulletins' captures are the operator's";

fn forbidden() -> Response {
    error_response(StatusCode::FORBIDDEN, OccamErrorCode::InsufficientRole, ADMIN_ONLY)
}

fn bad_sha() -> Response {
    error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, "a capture's key is 64 lowercase hexadecimal characters")
}

/// `{sha256, held}`.
#[derive(Debug, Serialize)]
pub struct Held {
    /// The digest asked.
    pub sha256: String,
    /// Whether it is stored.
    pub held: bool,
}

/// `GET /api/v1/tcb/watch/captures/{sha256}`: whether it is held.
async fn held(State(state): State<AppState>, identity: axum::Extension<AuthIdentity>, Path(sha): Path<String>) -> Response {
    if !identity.is_admin {
        return forbidden();
    }
    if !is_hex64(&sha) {
        return bad_sha();
    }
    match sqlx::query_scalar::<_, bool>(HELD_SQL).bind(&sha).fetch_one(&state.db).await {
        Ok(h) => (StatusCode::OK, Json(Held { sha256: sha, held: h })).into_response(),
        Err(e) => crate::rest::read_unavailable("bulletin captures", &e),
    }
}

/// `{sha256, created}`.
#[derive(Debug, Serialize)]
pub struct Stored {
    /// The capture's key.
    pub sha256: String,
    /// False when it was already stored.
    pub created: bool,
}

fn capture_entry(system_tenant: Uuid, actor: &AuditActor, action: AuditAction, details: String) -> AuditEntry {
    AuditEntry {
        tenant_id: system_tenant,
        actor: actor.kind.clone(),
        actor_id: actor.id.clone(),
        action,
        enclave_id: None,
        details_plaintext: details.into_bytes(),
    }
}

/// `PUT /api/v1/tcb/watch/captures/{sha256}`. Administrators only (403);
/// 400 for a body off its rules, before anything; sealed (503 when the KMS
/// does not answer), audited first (503 without the entry), stored.
async fn upload(
    State(state): State<AppState>,
    identity: axum::Extension<AuthIdentity>,
    Path(sha): Path<String>,
    body: Bytes,
) -> Response {
    let refuse = |m: &str| error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, m);
    if !identity.is_admin {
        return forbidden();
    }
    if !is_hex64(&sha) {
        return bad_sha();
    }
    if body.len() > MAX_UPLOAD_BODY {
        return refuse(&format!("an upload is at most {MAX_UPLOAD_BODY} bytes"));
    }
    let Ok(u) = serde_json::from_slice::<CaptureUpload>(&body) else {
        return refuse("not an occam-tcb-watch-capture/v1 document (a field missing, unknown or of another type)");
    };
    let bytes = match upload_bytes(&sha, &u, Utc::now()) {
        Ok(b) => b,
        Err(p) => return refuse(&p),
    };
    let key = match system_key(&state).await {
        Ok(k) => k,
        Err(r) => return r,
    };
    let sealed = match occam_shared::kms_envelope::seal(&*state.kms, &key, &bytes).await {
        Ok(s) => s,
        Err(e) => return kms_unavailable("the capture was not sealed", &e),
    };
    let (text_sha, text_sealed) = match &u.text {
        Some(t) => match occam_shared::kms_envelope::seal(&*state.kms, &key, t.as_bytes()).await {
            Ok(s) => (Some(sha256_hex(t.as_bytes())), Some(s)),
            Err(e) => return kms_unavailable("the capture's text was not sealed", &e),
        },
        None => (None, None),
    };
    let actor = crate::middleware::auth::audit_actor(Some(&identity.0), identity.tenant_id);
    let details = format!(
        "tcb_watch_capture:{sha} subject:{} source:{} size:{} url:{}",
        u.subject,
        u.source,
        bytes.len(),
        u.url
    );
    if state
        .audit_client
        .require(capture_entry(state.system_tenant_id, &actor, AuditAction::TcbWatchCaptureStored, details))
        .await
        .is_err()
    {
        return crate::rest::audit_unavailable();
    }
    let inserted: Result<Option<(DateTime<Utc>,)>, _> = sqlx::query_as(INSERT_SQL)
        .bind(&sha)
        .bind(&u.subject)
        .bind(&u.source)
        .bind(&u.url)
        .bind(&u.content_type)
        .bind(i32::try_from(bytes.len()).unwrap_or(i32::MAX))
        .bind(u.fetched_at)
        .bind(sealed)
        .bind(text_sha)
        .bind(text_sealed)
        .bind(&actor.id)
        .fetch_optional(&state.db)
        .await;
    match inserted {
        Ok(row) => (StatusCode::OK, Json(Stored { sha256: sha, created: row.is_some() })).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "bulletin captures: the capture was not stored");
            error_response(StatusCode::SERVICE_UNAVAILABLE, OccamErrorCode::KmsUnavailable, "The capture could not be stored")
        }
    }
}

#[derive(Debug, sqlx::FromRow)]
struct CaptureRow {
    capture_sha256: String,
    subject: String,
    source: String,
    url: String,
    content_type: String,
    fetched_at: DateTime<Utc>,
    sealed: Vec<u8>,
    text_sha256: Option<String>,
    text_sealed: Option<Vec<u8>>,
}

/// The row of a capture, the caller an administrator and the key a digest:
/// 403, 400, 404 or 503 otherwise.
#[allow(clippy::result_large_err, reason = "the error is the answer the handler returns as it is")]
async fn capture_row(state: &AppState, identity: &AuthIdentity, sha: &str) -> Result<CaptureRow, Response> {
    if !identity.is_admin {
        return Err(forbidden());
    }
    if !is_hex64(sha) {
        return Err(bad_sha());
    }
    match sqlx::query_as::<_, CaptureRow>(ROW_SQL).bind(sha).fetch_optional(&state.db).await {
        Ok(Some(r)) => Ok(r),
        Ok(None) => Err(error_response(StatusCode::NOT_FOUND, OccamErrorCode::ResourceNotFound, "No such capture")),
        Err(e) => Err(crate::rest::read_unavailable("bulletin captures", &e)),
    }
}

/// Open a sealed blob and check it hashes to `sha`.
#[allow(clippy::result_large_err, reason = "the error is the answer the handler returns as it is")]
async fn open_checked(state: &AppState, key: &KeyRef, blob: &[u8], sha: &str, what: &str) -> Result<Vec<u8>, Response> {
    let opened = occam_shared::kms_envelope::open(&*state.kms, key, blob)
        .await
        .map_err(|e| kms_unavailable("a capture was not opened", &e))?;
    if !integrity_holds(opened.as_bytes(), sha) {
        return Err(integrity_failed(sha, what));
    }
    Ok(opened.as_bytes().to_vec())
}

#[allow(clippy::result_large_err, reason = "the error is the answer the handler returns as it is")]
async fn audited(state: &AppState, identity: &AuthIdentity, action: AuditAction, row: &CaptureRow) -> Result<(), Response> {
    let actor = crate::middleware::auth::audit_actor(Some(identity), identity.tenant_id);
    let details = format!("tcb_watch_capture:{} subject:{} source:{}", row.capture_sha256, row.subject, row.source);
    if state.audit_client.require(capture_entry(state.system_tenant_id, &actor, action, details)).await.is_err() {
        return Err(crate::rest::audit_unavailable());
    }
    Ok(())
}

/// The name a download is saved under.
#[must_use]
pub fn file_name(subject: &str, source: &str, sha: &str, content_type: &str) -> String {
    let ext = if content_type == "text/html" { "html" } else { "json" };
    format!("{subject}-{source}-{}.{ext}", &sha[..12.min(sha.len())])
}

/// `GET /api/v1/tcb/watch/captures/{sha256}/download`. Administrators only;
/// audited first; the exact bytes, `application/octet-stream`, an
/// attachment; 500 (logged) when they no longer hash to the key.
async fn download(State(state): State<AppState>, identity: axum::Extension<AuthIdentity>, Path(sha): Path<String>) -> Response {
    let row = match capture_row(&state, &identity, &sha).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    if let Err(r) = audited(&state, &identity, AuditAction::TcbWatchCaptureDownloaded, &row).await {
        return r;
    }
    let key = match system_key(&state).await {
        Ok(k) => k,
        Err(r) => return r,
    };
    let bytes = match open_checked(&state, &key, &row.sealed, &row.capture_sha256, "capture").await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let name = file_name(&row.subject, &row.source, &row.capture_sha256, &row.content_type);
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_owned()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\"")),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_owned()),
            (header::CACHE_CONTROL, "no-store".to_owned()),
        ],
        bytes,
    )
        .into_response()
}

/// A CVSS as a reading shows it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ReadCvss {
    /// The version.
    pub version: String,
    /// The score.
    pub score: f64,
    /// The severity.
    pub severity: String,
    /// The vector.
    pub vector: String,
}

/// A CVE as a reading shows it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ReadCve {
    /// Its id.
    pub id: String,
    /// Its title, when the document gives one.
    pub title: Option<String>,
    /// Its CVSS.
    pub cvss: Option<ReadCvss>,
}

/// A remediation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReadRemediation {
    /// Its category.
    pub category: String,
    /// What it says.
    pub details: String,
}

/// The fields of a CVE record or a CSAF document, every value text.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct CaptureFields {
    /// The document's id.
    pub id: Option<String>,
    /// Its title.
    pub title: Option<String>,
    /// Its description or summary.
    pub description: Option<String>,
    /// Published.
    pub published: Option<String>,
    /// Updated.
    pub updated: Option<String>,
    /// Its CVEs.
    pub cves: Vec<ReadCve>,
    /// The products it names.
    pub products: Vec<String>,
    /// Its remediations.
    pub remediations: Vec<ReadRemediation>,
    /// Its references, https only.
    pub references: Vec<String>,
}

/// `GET .../read`.
#[derive(Debug, Serialize)]
pub struct CaptureReading {
    /// The capture's key.
    pub sha256: String,
    /// Its subject.
    pub subject: String,
    /// Its source.
    pub source: String,
    /// The address fetched.
    pub url: String,
    /// When fetched.
    pub fetched_at: DateTime<Utc>,
    /// Its content type.
    pub content_type: String,
    /// `text`, `cve_record` or `csaf`.
    pub kind: String,
    /// The HTML's text.
    pub text: Option<String>,
    /// The JSON's fields.
    pub fields: Option<CaptureFields>,
}

/// A string of a document, control characters but new lines dropped, at
/// most `max` characters.
fn txt(v: Option<&Value>, max: usize) -> Option<String> {
    let s = v?.as_str()?;
    let clean: String = s.chars().filter(|c| !c.is_control() || *c == '\n').take(max).collect();
    let clean = clean.trim().to_owned();
    (!clean.is_empty()).then_some(clean)
}

fn https_refs(items: Option<&Value>) -> Vec<String> {
    items
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|r| txt(r.get("url"), 512))
                .filter(|u| u.starts_with("https://") && u.bytes().all(|b| b.is_ascii_graphic()))
                .take(20)
                .collect()
        })
        .unwrap_or_default()
}

fn read_cvss(m: &Value) -> Option<ReadCvss> {
    Some(ReadCvss {
        version: txt(m.get("version"), 8)?,
        score: m.get("baseScore")?.as_f64().filter(|s| (0.0..=10.0).contains(s))?,
        severity: txt(m.get("baseSeverity"), 16).unwrap_or_default(),
        vector: txt(m.get("vectorString"), 256).unwrap_or_default(),
    })
}

/// The fields of a CVE record (JSON 5.x), the CNA's container.
#[must_use]
pub fn cve_fields(doc: &Value) -> CaptureFields {
    let meta = doc.get("cveMetadata");
    let cna = doc.pointer("/containers/cna");
    let id = txt(meta.and_then(|m| m.get("cveId")), 32);
    let description = cna
        .and_then(|c| c.get("descriptions"))
        .and_then(Value::as_array)
        .and_then(|d| d.iter().find(|x| x.get("lang").and_then(Value::as_str).is_some_and(|l| l.starts_with("en"))))
        .and_then(|x| txt(x.get("value"), 4000));
    let cvss = cna.and_then(|c| c.get("metrics")).and_then(Value::as_array).and_then(|ms| {
        ["cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"].iter().find_map(|k| ms.iter().find_map(|m| m.get(*k).and_then(read_cvss)))
    });
    let products = cna
        .and_then(|c| c.get("affected"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .take(50)
                .filter_map(|p| {
                    let name = txt(p.get("product"), 200)?;
                    let unaffected: Vec<String> = p
                        .get("versions")
                        .and_then(Value::as_array)
                        .map(|vs| {
                            vs.iter()
                                .filter(|v| v.get("status").and_then(Value::as_str) == Some("unaffected"))
                                .filter_map(|v| txt(v.get("version"), 64))
                                .collect()
                        })
                        .unwrap_or_default();
                    Some(if unaffected.is_empty() { name } else { format!("{name} (unaffected: {})", unaffected.join(", ")) })
                })
                .collect()
        })
        .unwrap_or_default();
    let remediations = cna
        .and_then(|c| c.get("solutions"))
        .and_then(Value::as_array)
        .map(|s| {
            s.iter()
                .take(20)
                .filter_map(|x| txt(x.get("value"), 2000).map(|d| ReadRemediation { category: "solution".into(), details: d }))
                .collect()
        })
        .unwrap_or_default();
    CaptureFields {
        title: txt(cna.and_then(|c| c.get("title")), 300),
        description,
        published: txt(meta.and_then(|m| m.get("datePublished")), 40),
        updated: txt(meta.and_then(|m| m.get("dateUpdated")), 40),
        cves: id.iter().map(|i| ReadCve { id: i.clone(), title: None, cvss: cvss.clone() }).collect(),
        id,
        products,
        remediations,
        references: https_refs(cna.and_then(|c| c.get("references"))),
    }
}

fn csaf_products(node: &Value, out: &mut Vec<String>) {
    if out.len() >= 50 {
        return;
    }
    if let Some(names) = node.get("full_product_names").and_then(Value::as_array) {
        out.extend(names.iter().filter_map(|n| txt(n.get("name"), 200)).take(50 - out.len()));
    }
    if node.get("category").and_then(Value::as_str) == Some("product_name") {
        if let Some(n) = txt(node.get("name"), 200) {
            out.push(n);
        }
    }
    if let Some(bs) = node.get("branches").and_then(Value::as_array) {
        for b in bs {
            csaf_products(b, out);
        }
    }
}

/// The fields of a CSAF 2.0 document.
#[must_use]
pub fn csaf_fields(doc: &Value) -> CaptureFields {
    let d = doc.get("document");
    let tracking = d.and_then(|x| x.get("tracking"));
    let description = d
        .and_then(|x| x.get("notes"))
        .and_then(Value::as_array)
        .and_then(|ns| ns.iter().find(|n| n.get("category").and_then(Value::as_str) == Some("summary")))
        .and_then(|n| txt(n.get("text"), 4000));
    let vulns = doc.get("vulnerabilities").and_then(Value::as_array);
    let cves = vulns
        .map(|vs| {
            vs.iter()
                .take(100)
                .filter_map(|v| {
                    let id = txt(v.get("cve"), 32).filter(|c| is_cve_id(c))?;
                    let cvss = v.get("scores").and_then(Value::as_array).and_then(|ss| {
                        ss.iter().find_map(|s| s.get("cvss_v4").or_else(|| s.get("cvss_v3")).and_then(read_cvss))
                    });
                    Some(ReadCve { id, title: txt(v.get("title"), 300), cvss })
                })
                .collect()
        })
        .unwrap_or_default();
    let remediations = vulns
        .map(|vs| {
            vs.iter()
                .flat_map(|v| v.get("remediations").and_then(Value::as_array).cloned().unwrap_or_default())
                .filter_map(|r| {
                    Some(ReadRemediation { category: txt(r.get("category"), 40)?, details: txt(r.get("details"), 2000)? })
                })
                .take(20)
                .collect()
        })
        .unwrap_or_default();
    let mut products = Vec::new();
    if let Some(tree) = doc.get("product_tree") {
        csaf_products(tree, &mut products);
    }
    products.dedup();
    CaptureFields {
        id: txt(tracking.and_then(|t| t.get("id")), 32),
        title: txt(d.and_then(|x| x.get("title")), 300),
        description,
        published: txt(tracking.and_then(|t| t.get("initial_release_date")), 40),
        updated: txt(tracking.and_then(|t| t.get("current_release_date")), 40),
        cves,
        products,
        remediations,
        references: https_refs(d.and_then(|x| x.get("references"))),
    }
}

/// `GET /api/v1/tcb/watch/captures/{sha256}/read`. Administrators only;
/// audited first; the HTML's extracted text, or the JSON's fields; 500
/// (logged) when what was opened no longer hashes to its key.
async fn read(State(state): State<AppState>, identity: axum::Extension<AuthIdentity>, Path(sha): Path<String>) -> Response {
    let row = match capture_row(&state, &identity, &sha).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    if let Err(r) = audited(&state, &identity, AuditAction::TcbWatchCaptureRead, &row).await {
        return r;
    }
    let key = match system_key(&state).await {
        Ok(k) => k,
        Err(r) => return r,
    };
    let (kind, text, fields) = if row.content_type == "text/html" {
        let (Some(text_sha), Some(sealed)) = (&row.text_sha256, &row.text_sealed) else {
            return error_response(StatusCode::NOT_FOUND, OccamErrorCode::ResourceNotFound, "No text was extracted from this page");
        };
        let bytes = match open_checked(&state, &key, sealed, text_sha, "text").await {
            Ok(b) => b,
            Err(r) => return r,
        };
        ("text", Some(String::from_utf8_lossy(&bytes).into_owned()), None)
    } else {
        let bytes = match open_checked(&state, &key, &row.sealed, &row.capture_sha256, "capture").await {
            Ok(b) => b,
            Err(r) => return r,
        };
        let doc: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        if row.source == "cve" {
            ("cve_record", None, Some(cve_fields(&doc)))
        } else {
            ("csaf", None, Some(csaf_fields(&doc)))
        }
    };
    let reading = CaptureReading {
        sha256: row.capture_sha256,
        subject: row.subject,
        source: row.source,
        url: row.url,
        fetched_at: row.fetched_at,
        content_type: row.content_type,
        kind: kind.to_owned(),
        text,
        fields,
    };
    (StatusCode::OK, Json(reading)).into_response()
}

/// `{purged}`.
#[derive(Debug, Serialize)]
pub struct PurgeOutcome {
    /// Captures deleted.
    pub purged: i32,
    /// The retention, in days.
    pub retention_days: u32,
    /// Subjects whose newest capture is kept whatever its age.
    pub kept_subjects: usize,
}

/// Why the retention does not run on this reading, `None` when it may: the
/// keep list is built from the newest record of every bulletin, so a read
/// that left one out (the list cut at its limit, a record that no longer
/// hashes to its key or no longer parses) gives a list that does not name
/// that bulletin, and the purge would delete the captures of a subject it
/// should keep. Nothing is deleted on such a read: until 2026-12-09 the
/// purge ran on whatever the read gave.
#[must_use]
pub fn purge_refusal(reading: &crate::rest::tcb_bulletins::Reading) -> Option<String> {
    if reading.every_bulletin_read() {
        return None;
    }
    Some(format!(
        "the bulletins were not all read (list cut at its limit: {}, records unreadable: {}): nothing purged",
        reading.bulletins_cut, reading.records_unreadable
    ))
}

/// `POST /api/v1/tcb/watch/captures/purge`. Administrators only (the watch
/// calls it at the end of each run); audited first; the schema's
/// `tcb_watch_capture_purge` with the subjects to keep. A read that fails,
/// or that left a bulletin out ([`purge_refusal`]), is a 503 with nothing
/// audited and nothing deleted.
async fn purge(State(state): State<AppState>, identity: axum::Extension<AuthIdentity>) -> Response {
    if !identity.is_admin {
        return forbidden();
    }
    let (loaded, reading) = match crate::rest::tcb_bulletins::load_reading(&state.db).await {
        Ok(l) => l,
        Err((what, e)) => return crate::rest::read_unavailable(what, &e),
    };
    if let Some(why) = purge_refusal(&reading) {
        return crate::rest::read_unavailable("bulletin records", &why);
    }
    let keep = crate::rest::tcb_bulletins::keep_subjects(&loaded, occam_shared::tcb_baseline::embedded());
    let actor = crate::middleware::auth::audit_actor(Some(&identity.0), identity.tenant_id);
    let details = format!("tcb_watch_captures_purge retention_days:{RETENTION_DAYS} kept_subjects:{}", keep.len());
    if state
        .audit_client
        .require(capture_entry(state.system_tenant_id, &actor, AuditAction::TcbWatchCapturesPurged, details))
        .await
        .is_err()
    {
        return crate::rest::audit_unavailable();
    }
    match sqlx::query_scalar::<_, i32>(PURGE_SQL).bind(&keep).fetch_one(&state.db).await {
        Ok(n) => (StatusCode::OK, Json(PurgeOutcome { purged: n, retention_days: RETENTION_DAYS, kept_subjects: keep.len() }))
            .into_response(),
        Err(e) => {
            tracing::error!(error = %e, "bulletin captures: the retention did not run");
            error_response(StatusCode::SERVICE_UNAVAILABLE, OccamErrorCode::KmsUnavailable, "The retention could not run")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use occam_shared::kms_client::EncryptingMockKmsClient;

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-01T10:30:00Z").expect("a time").with_timezone(&Utc)
    }

    const PAGE: &[u8] = b"\n<!DOCTYPE html><html><h1>AMD-SB-3059</h1><script>alert(1)</script></html>";

    fn upload(source: &str, bytes: &[u8]) -> CaptureUpload {
        let (subject, url, ct) = match source {
            "amd-bulletin" => ("AMD-SB-3059", "https://www.amd.com/en/resources/product-security/bulletin/amd-sb-3059.html", "text/html"),
            "cve" => ("CVE-2026-0462", "https://cveawg.mitre.org/api/cve/CVE-2026-0462", "application/json"),
            _ => ("INTEL-SA-01580", "https://raw.githubusercontent.com/intel/security-center/main/advisories/INTEL-SA-01580.JSON", "application/json"),
        };
        CaptureUpload {
            schema: CAPTURE_SCHEMA.into(),
            subject: subject.into(),
            source: source.into(),
            url: url.into(),
            fetched_at: now(),
            content_type: ct.into(),
            content_base64: occam_shared::crypto::base64_standard_encode(bytes),
            text: (ct == "text/html").then(|| "AMD-SB-3059\nalert(1) is text here".to_owned()),
        }
    }

    /// TCB-POSTURE Q9d: a capture as the watch uploads it is taken, HTML and
    /// JSON alike.
    #[test]
    fn tcb_posture_q9d_a_capture_as_the_watch_uploads_it_is_taken() {
        let sha = sha256_hex(PAGE);
        assert_eq!(upload_bytes(&sha, &upload("amd-bulletin", PAGE), now()).as_deref(), Ok(PAGE));
        let json = br#"{"cveMetadata":{"cveId":"CVE-2026-0462"}}"#;
        assert!(upload_bytes(&sha256_hex(json), &upload("cve", json), now()).is_ok());
        assert!(upload_bytes(&sha256_hex(json), &upload("intel-csaf", json), now()).is_ok());
    }

    /// TCB-POSTURE Q9d: every rule of an upload: the digest, the size, the
    /// host per source, the content type and its first character, the text
    /// for HTML only, the subject per source.
    #[test]
    fn tcb_posture_q9d_a_capture_off_its_rules_is_refused() {
        type Mutation = fn(&mut CaptureUpload);
        let sha = sha256_hex(PAGE);
        let cases: &[(&str, Mutation)] = &[
            ("another schema", |u| u.schema = "x".into()),
            ("NVD as a source", |u| u.source = "nvd".into()),
            ("a host off its source", |u| u.url = "https://cveawg.mitre.org/api/cve/x".into()),
            ("http", |u| u.url = "http://www.amd.com/x".into()),
            ("user information", |u| u.url = "https://a@www.amd.com/x".into()),
            ("JSON declared for an AMD page", |u| u.content_type = "application/json".into()),
            ("a CVE as an AMD page's subject", |u| u.subject = "CVE-2026-0462".into()),
            ("no text for HTML", |u| u.text = None),
            ("a text past 512 KiB", |u| u.text = Some("x".repeat(MAX_TEXT_BYTES + 1))),
            ("bytes not the path's", |u| u.content_base64 = occam_shared::crypto::base64_standard_encode(b"<html>other</html>")),
            ("not base64", |u| u.content_base64 = "***".into()),
            ("fetched in the future", |u| u.fetched_at = now() + Duration::hours(1)),
        ];
        for (what, change) in cases {
            let mut u = upload("amd-bulletin", PAGE);
            change(&mut u);
            assert!(upload_bytes(&sha, &u, now()).is_err(), "{what} was taken");
        }
        let not_json = b"<html></html>";
        assert!(upload_bytes(&sha256_hex(not_json), &upload("cve", not_json), now()).is_err(), "HTML as a CVE record");
        let not_html = b"{\"a\":1}";
        assert!(upload_bytes(&sha256_hex(not_html), &upload("amd-bulletin", not_html), now()).is_err(), "JSON as a page");
        let mut j = upload("cve", br"{}");
        j.text = Some("x".into());
        assert!(upload_bytes(&sha256_hex(b"{}"), &j, now()).is_err(), "a text for JSON");
        let big = vec![b'{'; MAX_CAPTURE_BYTES + 1];
        assert!(upload_bytes(&sha256_hex(&big), &upload("cve", &big), now()).is_err(), "past 2 MiB");
    }

    /// TCB-POSTURE Q9d: sealed by the envelope, opened, its digest checked
    /// again: a blob sealed for other bytes under the same key does not
    /// pass, the swap `kms_envelope` alone does not see.
    #[tokio::test]
    async fn tcb_posture_q9d_a_swapped_blob_fails_the_integrity_check() {
        let kms = EncryptingMockKmsClient::new();
        let key = KeyRef::tenant_encryption_in(Uuid::nil(), "eu-west-gra");
        let sha = sha256_hex(PAGE);
        let sealed = occam_shared::kms_envelope::seal(&kms, &key, PAGE).await.expect("sealed");
        assert!(!sealed.windows(PAGE.len()).any(|w| w == PAGE), "the bytes are not at rest in clear");
        let opened = occam_shared::kms_envelope::open(&kms, &key, &sealed).await.expect("opened");
        assert!(integrity_holds(opened.as_bytes(), &sha));
        let other = occam_shared::kms_envelope::seal(&kms, &key, b"<html>forged</html>").await.expect("sealed");
        let opened = occam_shared::kms_envelope::open(&kms, &key, &other).await.expect("opened");
        assert!(!integrity_holds(opened.as_bytes(), &sha), "a swapped blob passed");
    }

    /// TCB-POSTURE Q9d: the download is the exact bytes, never rendered:
    /// an attachment of `application/octet-stream`, `nosniff`; and each
    /// read and download is audited before anything is opened.
    /// The retention never deletes on a read that left a bulletin out: a
    /// list cut at its limit or a record that does not read is refused
    /// before the audit entry and before the purge, as a failed read is (a
    /// 503). A fleet past the view's enclave limit does not stop it: the
    /// keep list names no enclave.
    #[test]
    fn the_retention_refuses_a_reading_that_left_a_bulletin_out() {
        use crate::rest::tcb_bulletins::Reading;
        assert_eq!(purge_refusal(&Reading::default()), None);
        assert_eq!(purge_refusal(&Reading { truncated: true, bulletins_cut: false, records_unreadable: 0 }), None);
        let cut = purge_refusal(&Reading { truncated: true, bulletins_cut: true, records_unreadable: 0 }).expect("a refusal");
        assert!(cut.contains("cut at its limit: true") && cut.contains("nothing purged"), "{cut}");
        let unreadable =
            purge_refusal(&Reading { truncated: false, bulletins_cut: false, records_unreadable: 2 }).expect("a refusal");
        assert!(unreadable.contains("records unreadable: 2"), "{unreadable}");

        let src = include_str!("tcb_captures.rs");
        let handler = &src[src.find("async fn purge(").expect("the handler")..];
        let handler = &handler[..handler.find("\n}\n").expect("its end")];
        assert!(handler.contains("tcb_bulletins::load_reading(&state.db)"), "the reading is kept");
        let refusal = handler.find("if let Some(why) = purge_refusal(&reading) {").expect("the refusal");
        assert!(handler[refusal..].starts_with(
            "if let Some(why) = purge_refusal(&reading) {\n        return crate::rest::read_unavailable(\"bulletin records\", &why);"
        ));
        assert!(refusal < handler.find(".require(capture_entry(").expect("the entry"), "refused before the entry");
        assert!(refusal < handler.find("PURGE_SQL").expect("the purge"), "refused before anything is deleted");
    }

    #[test]
    fn tcb_posture_q9d_a_download_is_an_attachment_audited_first() {
        let src = include_str!("tcb_captures.rs");
        for handler in ["async fn download(", "async fn read("] {
            let body = &src[src.find(handler).expect("the handler")..];
            let audit = body.find("audited(&state").expect("the entry");
            let open = body.find("open_checked(").expect("the open");
            assert!(audit < open, "{handler}: audited first");
        }
        let body = &src[src.find("async fn download(").expect("download")..src.find("/// A CVSS as a reading").expect("end")];
        for h in ["\"application/octet-stream\"", "format!(\"attachment; filename=", "\"nosniff\""] {
            assert!(body.contains(h), "{h}");
        }
        let up = &src[src.find("async fn upload(").expect("upload")..src.find("#[derive(Debug, sqlx::FromRow)]\nstruct CaptureRow").expect("end")];
        assert!(up.find(".require(capture_entry(").expect("entry") < up.find("sqlx::query_as(INSERT_SQL)").expect("insert"));
        assert_eq!(file_name("AMD-SB-3059", "amd-bulletin", &"a".repeat(64), "text/html"), "AMD-SB-3059-amd-bulletin-aaaaaaaaaaaa.html");
    }

    /// TCB-POSTURE Q9d: a CVE record and a CSAF document read as fields,
    /// every value text, control characters dropped, a reference other than
    /// https dropped.
    #[test]
    fn tcb_posture_q9d_json_captures_read_as_fields() {
        let cve: Value = serde_json::from_str(include_str!("../../../../tools/testdata/bulletin-watch/cve-2026-0462.json"))
            .expect("the captured record");
        let f = cve_fields(&cve);
        assert_eq!(f.id.as_deref(), Some("CVE-2026-0462"));
        assert!(f.description.as_deref().is_some_and(|d| d.contains("Insufficient Granularity")));
        assert!(f.products.iter().any(|p| p.contains("9005") && p.contains("1.3A.0A")), "{:?}", f.products);
        assert!(f.references.iter().all(|r| r.starts_with("https://")));
        let csaf: Value = serde_json::from_str(include_str!("../../../../tools/testdata/bulletin-watch/intel-sa-01580.json"))
            .expect("the captured advisory");
        let c = csaf_fields(&csaf);
        assert_eq!(c.id.as_deref(), Some("INTEL-SA-01580"));
        assert!(c.cves.iter().any(|v| v.id == "CVE-2026-61887"), "{:?}", c.cves);
        let hostile = serde_json::json!({
            "cveMetadata": {"cveId": "CVE-2026-1"},
            "containers": {"cna": {"title": "a\u{1b}[31mb", "references": [{"url": "javascript:alert(1)"}, {"url": "https://ok.example/x"}]}}
        });
        let h = cve_fields(&hostile);
        assert_eq!(h.title.as_deref(), Some("a[31mb"));
        assert_eq!(h.references, vec!["https://ok.example/x".to_owned()]);
    }
}
