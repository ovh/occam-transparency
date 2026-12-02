//! `POST /api/v1/tcb/watch` and `GET /api/v1/tcb/watch`: the daily bulletin
//! watch's status, for the administrator's cockpit (TCB-POSTURE Q9,
//! 2026-12-01; docs/specs/tcb-posture.md section 7.8).
//!
//! The watch (`tools/bulletin-watch.py`) runs on the control-plane host, a
//! systemd timer; at the end of each run it posts its report
//! (`occam-tcb-watch-report/v1`) as the administrator client
//! `occam-operator-cli`. The report says what the watch did and how it is
//! configured: per source its addresses, its counts, the kind and HTTP code
//! of its last error; the pending proposals' ids; what was deferred; the
//! configuration in effect, the mail's recipients masked. It carries ids,
//! counts, states, timestamps and addresses on the vendors' hosts, and every
//! field is held to a shape before anything is written (400 otherwise): no
//! text of a page the watch read reaches the database.
//!
//! The POST is audited first (`tcb_watch.reported`, under the system tenant,
//! the report's SHA-256 and its predecessor's in the details), then stored
//! append-only (`tcb_watch_reports`, SELECT and INSERT by grant), keyed by
//! the SHA-256 of the bytes received. Each report names the SHA-256 of the
//! one before it (`previous_sha256`), so the stored reports form a chain the
//! audit log anchors; the GET says whether the newest continues it, and
//! answers 500 (logged), never the report, when the stored bytes no longer
//! hash to their key.
//!
//! The GET adds what only the control plane knows: `late` when no report was
//! received for more than 26 h (the silence itself is the signal) and
//! `never_reported`. Every other state is the watch's own (`run_state` in the
//! tool, the one rule). Nothing here refuses an attestation: the watch
//! proposes, a person decides.
//!
//! Written on the workstation on 2026-12-01: not built (the workstation's
//! disk had no room for a WSL build that day), not tested, not deployed.

use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use occam_shared::audit_client::AuditEntry;
use occam_shared::{AuditAction, OccamErrorCode};

use crate::middleware::auth::{AuditActor, AuthIdentity};
use crate::rest::error_response;
use crate::AppState;

/// The schema a report names (`REPORT_SCHEMA` in the tool).
pub const SCHEMA: &str = "occam-tcb-watch-report/v1";
/// The largest report body, in bytes.
pub const MAX_BODY: usize = 64 * 1024;
/// No report received for longer than this: `late` (26 h: a daily timer
/// with up to an hour of random delay, and an hour of slack).
pub const LATE_AFTER_SECS: i64 = 26 * 3600;
/// The six sources, in the tool's order: `intel-pcs`, Intel's TDX TCB info
/// published early, since TDX-POSTURE (2026-12-01).
pub const SOURCES: [&str; 6] = ["nvd", "cve", "amd-index", "amd-bulletin", "intel-csaf", "intel-pcs"];
/// The hosts a source address may name: the watch's `ALLOWED_HOSTS`.
pub const SOURCE_HOSTS: [&str; 6] = [
    "services.nvd.nist.gov",
    "cveawg.mitre.org",
    "www.amd.com",
    "api.github.com",
    "raw.githubusercontent.com",
    "api.trustedservices.intel.com",
];
/// The states a report may carry (`run_state` in the tool).
pub const REPORT_STATES: [&str; 5] = ["current", "proposals_pending", "degraded", "unreachable", "disabled_air_gap"];
/// The kinds of a source's error (`ERROR_KINDS` in the tool).
pub const ERROR_KINDS: [&str; 5] = ["http", "unreachable", "refused", "too_large", "unreadable"];
/// The kinds of a mail's error (`MailError` in the tool, `config` included).
pub const MAIL_ERROR_KINDS: [&str; 5] = ["connect", "tls", "auth", "send", "config"];
/// The most proposals a report lists (it counts them all).
pub const MAX_PROPOSALS: usize = 100;
/// The most record and capture digests a report names (Q9d).
pub const MAX_DIGESTS: usize = 500;
/// A count's ceiling: anything above is not a count of this watch.
const MAX_COUNT: u32 = 1_000_000;

/// The newest two reports: the newest, and the one its chain names.
const NEWEST_SQL: &str = "SELECT report_sha256, previous_sha256, state, report_json, received_at \
     FROM tcb_watch_reports ORDER BY received_at DESC, report_sha256 LIMIT 2";
/// A report: written once, keyed by the SHA-256 of its bytes; the same bytes
/// again return no row (INSERT only, no arbiter).
const INSERT_SQL: &str = "INSERT INTO tcb_watch_reports \
     (report_sha256, previous_sha256, state, run_at, report_json, reported_by) \
     VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING RETURNING received_at";

/// The schema's grant on the table, as the tests hold it.
#[cfg(test)]
const GRANTS: [&str; 2] = [
    "GRANT SELECT, INSERT ON tcb_watch_reports TO occam;",
    "GRANT SELECT, INSERT ON tcb_watch_reports TO occam_api_gw;",
];

/// A source's last error: its kind, its HTTP code, the address asked.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchSourceError {
    /// When.
    pub at: DateTime<Utc>,
    /// One of [`ERROR_KINDS`].
    pub kind: String,
    /// The HTTP code the source answered, when it answered one.
    pub http_status: Option<u16>,
    /// The address asked, on a source host.
    pub url: String,
}

/// One source of a report.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchSource {
    /// One of [`SOURCES`].
    pub name: String,
    /// What it asks: addresses on [`SOURCE_HOSTS`].
    pub urls: Vec<String>,
    /// NVD's keywords (empty for the others).
    pub keywords: Vec<String>,
    /// Whether this run asked it.
    pub asked: bool,
    /// Requests answered this run.
    pub answered: u32,
    /// Requests failed this run.
    pub failed: u32,
    /// Runs in a row it failed.
    pub consecutive_failures: u32,
    /// Its last run with an answer.
    pub last_success: Option<DateTime<Utc>>,
    /// Its last error while it fails.
    pub last_error: Option<WatchSourceError>,
    /// What it gave this run (CVEs, records, bulletins, pages, advisories).
    pub items_seen: u32,
}

/// A pending proposal: its id and kind only.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchProposal {
    /// `AMD-SB-NNNN`, `AMD-SN-NNNN` or `INTEL-SA-NNNNN`.
    pub id: String,
    /// `revision` or `new` (AMD), `intel` (Intel).
    pub kind: String,
    /// The SHA-256 of the proposal's content (`proposal_digest` in the
    /// tool), so that a revised proposal is told from the same one (TCB-POSTURE
    /// Q9c, the control plane's mail); absent from a report of an older watch.
    #[serde(default)]
    pub digest: Option<String>,
}

/// Counts per kind of item: deferred to the next run, or not in the baseline.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchDeferred {
    /// AMD bulletin pages past the per-run cap.
    pub amd_bulletins: u32,
    /// CVE records past the per-run cap.
    pub cve_records: u32,
    /// Intel advisories past the per-run cap.
    pub intel_advisories: u32,
}

/// What names SEV, SEV-SNP or TDX and the baseline does not list.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchUncovered {
    /// AMD bulletins.
    pub amd_bulletins: u32,
    /// CVEs.
    pub cves: u32,
    /// Intel advisories.
    pub intel_advisories: u32,
}

/// The mail's state, as of the run before.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchMailStatus {
    /// Whether mail is configured.
    pub configured: bool,
    /// The last mail sent.
    pub last_sent_at: Option<DateTime<Utc>>,
    /// The last mail's failure, one of [`MAIL_ERROR_KINDS`].
    pub last_error: Option<String>,
}

/// The per-run caps.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchCaps {
    /// AMD bulletin pages per run.
    pub amd_pages: u32,
    /// Intel advisories per run.
    pub intel_advisories: u32,
    /// CVE records per run.
    pub cve_records: u32,
}

/// The timer's schedule, read from its unit.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchSchedule {
    /// `OnCalendar=`.
    pub on_calendar: String,
    /// `RandomizedDelaySec=`.
    pub randomized_delay: Option<String>,
}

/// The mail's configuration, the recipients masked.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchMailConfig {
    /// Whether a mail is sent.
    pub enabled: bool,
    /// Each recipient as `s***@domain`.
    pub to_masked: Vec<String>,
    /// The SMTP server.
    pub smtp_host: Option<String>,
    /// `starttls` or `implicit`.
    pub smtp_tls: Option<String>,
}

/// The baseline the watch compares against.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchBaseline {
    /// Its revision.
    pub revision: u32,
    /// The SHA-256 of its bytes (the discovery document's digest).
    pub sha256: Option<String>,
}

/// The configuration in effect, shown read only.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchConfig {
    /// How far back a run proposes, in days.
    pub lookback_days: u32,
    /// The per-run caps.
    pub caps: WatchCaps,
    /// The timer's schedule, `null` when not read.
    pub schedule: Option<WatchSchedule>,
    /// Whether the operator declared an air gap.
    pub air_gap: bool,
    /// The mail.
    pub mail: WatchMailConfig,
    /// The baseline.
    pub baseline: WatchBaseline,
    /// The client the report is posted as.
    pub client_id: String,
}

/// `occam-tcb-watch-report/v1`, as the watch posts it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchReport {
    /// [`SCHEMA`].
    pub schema: String,
    /// The SHA-256 of the report before it, as posted; `null` for the first.
    pub previous_sha256: Option<String>,
    /// The configuration in effect.
    pub config: WatchConfig,
    /// When the run started.
    pub run_at: DateTime<Utc>,
    /// One of [`REPORT_STATES`].
    pub state: String,
    /// The run's exit status, 0 to 4.
    pub exit_code: u8,
    /// Whether the operator declared an air gap.
    pub air_gap: bool,
    /// The baseline's revision.
    pub baseline_revision: u32,
    /// The timer's next run, as systemd computed it.
    pub next_run_at: Option<DateTime<Utc>>,
    /// The six sources.
    pub sources: Vec<WatchSource>,
    /// Proposals pending review.
    pub proposals_pending: u32,
    /// The first [`MAX_PROPOSALS`] of them.
    pub proposals: Vec<WatchProposal>,
    /// Deferred to the next run.
    pub deferred: WatchDeferred,
    /// Not in the baseline.
    pub uncovered: WatchUncovered,
    /// Intel advisories asked for and absent from Intel's CSAF repository.
    pub intel_not_in_repository: Vec<String>,
    /// The mail's state.
    pub mail: WatchMailStatus,
    /// The SHA-256 of each bulletin record api-gw took this run
    /// (`POST /tcb/watch/bulletins`, TCB-POSTURE Q9d), at most
    /// [`MAX_DIGESTS`]: the chain covers them. Absent from a report of
    /// before Q9d.
    #[serde(default)]
    pub bulletin_records: Vec<String>,
    /// The SHA-256 of each capture held or uploaded this run (Q9d), at most
    /// [`MAX_DIGESTS`].
    #[serde(default)]
    pub captures: Vec<String>,
}

/// The answer to a POST.
#[derive(Debug, Serialize)]
pub struct WatchReceipt {
    /// The SHA-256 of the bytes received: the report's key.
    pub report_sha256: String,
    /// False when these bytes were already stored.
    pub created: bool,
    /// When it was stored, `null` when it already was.
    pub received_at: Option<DateTime<Utc>>,
    /// Whether the control plane mails the watch's alerts (mail settings in
    /// force, TCB-POSTURE Q9c): the watch then sends none of its own.
    pub control_plane_mails: bool,
}

/// A pending proposal with the vendor's page.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct WatchProposalLink {
    /// Its id.
    pub id: String,
    /// Its kind.
    pub kind: String,
    /// The vendor's own page, derived from the id ([`vendor_url`]).
    pub url: String,
}

/// `GET /api/v1/tcb/watch`.
#[derive(Debug, Serialize)]
pub struct TcbWatchView {
    /// `never_reported`, `late`, else the newest report's state.
    pub state: String,
    /// [`LATE_AFTER_SECS`].
    pub late_after_secs: i64,
    /// When the newest report was received.
    pub received_at: Option<DateTime<Utc>>,
    /// Its key.
    pub report_sha256: Option<String>,
    /// `none` (no report), `starts` (it names no predecessor), `continuous`
    /// (its predecessor is the report stored before it), `broken`.
    pub chain: String,
    /// Its pending proposals with their vendor pages.
    pub proposals: Vec<WatchProposalLink>,
    /// The newest report as stored, `null` when none.
    pub report: Option<serde_json::Value>,
}

/// The routes, under `/api/v1`.
pub fn routes() -> Router<AppState> {
    Router::new().route("/tcb/watch", get(view).post(report))
}

// =============================================================================
// Shapes
// =============================================================================

/// 64 lowercase hexadecimal characters.
#[must_use]
pub fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn digits(s: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}

/// `AMD-SB-NNNN[N]` or `AMD-SN-NNNN[N]`.
#[must_use]
pub fn is_amd_id(id: &str) -> bool {
    id.strip_prefix("AMD-SB-").or_else(|| id.strip_prefix("AMD-SN-")).is_some_and(|n| digits(n, 4, 5))
}

/// `INTEL-SA-NNNNN`.
#[must_use]
pub fn is_intel_id(id: &str) -> bool {
    id.strip_prefix("INTEL-SA-").is_some_and(|n| digits(n, 5, 5))
}

/// The vendor's own page of a bulletin or an advisory, derived from its id,
/// so that the cockpit links nowhere a report could name.
#[must_use]
pub fn vendor_url(id: &str) -> Option<String> {
    if is_amd_id(id) {
        Some(format!("https://www.amd.com/en/resources/product-security/bulletin/{}.html", id.to_ascii_lowercase()))
    } else if is_intel_id(id) {
        Some(format!(
            "https://www.intel.com/content/www/us/en/security-center/advisory/{}.html",
            id.to_ascii_lowercase()
        ))
    } else {
        None
    }
}

/// An `https://` address on [`SOURCE_HOSTS`], printable ASCII, at most 512
/// characters; a port or user information makes the host not match.
#[must_use]
pub fn source_url_ok(url: &str) -> bool {
    if url.len() > 512 || !url.bytes().all(|b| b.is_ascii_graphic()) {
        return false;
    }
    let Some(rest) = url.strip_prefix("https://") else { return false };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    SOURCE_HOSTS.contains(&host)
}

/// A host name: letters, digits, dots and dashes, not starting or ending
/// with a dot or a dash, at most 253.
#[must_use]
pub fn hostname_ok(h: &str) -> bool {
    (1..=253).contains(&h.len())
        && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && !h.starts_with(['.', '-'])
        && !h.ends_with(['.', '-'])
}

fn chars_ok(s: &str, min: usize, max: usize, extra: &[u8]) -> bool {
    (min..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
}

fn keyword_ok(k: &str) -> bool {
    chars_ok(k, 1, 64, b" .-") && k.as_bytes()[0].is_ascii_alphanumeric()
}

/// `s***@domain` or `***@domain`.
fn masked_ok(a: &str) -> bool {
    let Some((local, domain)) = a.split_once("***@") else { return false };
    local.len() <= 1 && chars_ok(local, 0, 1, b"._%+-") && hostname_ok(domain)
}

// =============================================================================
// The report's rules
// =============================================================================

fn source_problem(s: &WatchSource) -> Option<String> {
    let name = &s.name;
    if s.urls.is_empty() || s.urls.len() > 4 || !s.urls.iter().all(|u| source_url_ok(u)) {
        return Some(format!("source {name}: one to four https addresses on the sources' hosts"));
    }
    if s.keywords.len() > 8 || !s.keywords.iter().all(|k| keyword_ok(k)) {
        return Some(format!("source {name}: at most eight keywords, letters, digits, spaces, dots and dashes"));
    }
    if [s.answered, s.failed, s.consecutive_failures, s.items_seen].iter().any(|n| *n > MAX_COUNT) {
        return Some(format!("source {name}: a count past {MAX_COUNT}"));
    }
    if let Some(e) = &s.last_error {
        if !ERROR_KINDS.contains(&e.kind.as_str()) {
            return Some(format!("source {name}: an error kind is one of {}", ERROR_KINDS.join(", ")));
        }
        if e.http_status.is_some_and(|c| !(100..=599).contains(&c)) {
            return Some(format!("source {name}: an HTTP code is 100 to 599"));
        }
        if !source_url_ok(&e.url) {
            return Some(format!("source {name}: its error's address is not on the sources' hosts"));
        }
    }
    None
}

fn config_problem(c: &WatchConfig) -> Option<String> {
    if !(1..=120).contains(&c.lookback_days) {
        return Some("config.lookback_days: 1 to 120".into());
    }
    if [c.caps.amd_pages, c.caps.intel_advisories, c.caps.cve_records].iter().any(|n| *n > 10_000) {
        return Some("config.caps: each at most 10000".into());
    }
    if let Some(s) = &c.schedule {
        if !chars_ok(&s.on_calendar, 1, 64, b"*:,./ -")
            || s.randomized_delay.as_deref().is_some_and(|d| !chars_ok(d, 1, 16, b" "))
        {
            return Some("config.schedule: OnCalendar and RandomizedDelaySec as a timer unit writes them".into());
        }
    }
    let m = &c.mail;
    if m.to_masked.len() > 10 || !m.to_masked.iter().all(|a| masked_ok(a)) {
        return Some("config.mail.to_masked: at most ten addresses, each masked as s***@domain".into());
    }
    if m.smtp_host.as_deref().is_some_and(|h| !hostname_ok(h)) {
        return Some("config.mail.smtp_host: a host name".into());
    }
    if m.smtp_tls.as_deref().is_some_and(|t| t != "starttls" && t != "implicit") {
        return Some("config.mail.smtp_tls: starttls or implicit".into());
    }
    if m.enabled != (m.smtp_host.is_some() && m.smtp_tls.is_some() && !m.to_masked.is_empty()) {
        return Some("config.mail: enabled exactly when recipients, a host and a TLS mode are named".into());
    }
    if c.baseline.sha256.as_deref().is_some_and(|d| !is_hex64(d)) {
        return Some("config.baseline.sha256: 64 lowercase hexadecimal characters".into());
    }
    if !chars_ok(&c.client_id, 1, 64, b"._-") {
        return Some("config.client_id: letters, digits, dots, underscores and dashes".into());
    }
    None
}

/// Why a report is refused, `None` when every field holds its shape. `now`
/// is the receiving replica's clock.
#[must_use]
pub fn report_problem(r: &WatchReport, now: DateTime<Utc>) -> Option<String> {
    if r.schema != SCHEMA {
        return Some(format!("schema: {SCHEMA}"));
    }
    if r.previous_sha256.as_deref().is_some_and(|d| !is_hex64(d)) {
        return Some("previous_sha256: 64 lowercase hexadecimal characters, or null".into());
    }
    if r.run_at > now + Duration::minutes(10) || r.run_at < now - Duration::days(7) {
        return Some("run_at: within the last seven days, not in the future".into());
    }
    if r.next_run_at.is_some_and(|t| t > now + Duration::days(8)) {
        return Some("next_run_at: within eight days".into());
    }
    if !REPORT_STATES.contains(&r.state.as_str()) || r.exit_code > 4 {
        return Some(format!("state: one of {}; exit_code 0 to 4", REPORT_STATES.join(", ")));
    }
    if r.air_gap != (r.state == "disabled_air_gap") || r.air_gap != r.config.air_gap {
        return Some("air_gap: declared exactly when the state is disabled_air_gap".into());
    }
    let mut names: Vec<&str> = r.sources.iter().map(|s| s.name.as_str()).collect();
    names.sort_unstable();
    let mut want = SOURCES;
    want.sort_unstable();
    if names != want {
        return Some(format!("sources: each of {} once", SOURCES.join(", ")));
    }
    if let Some(p) = r.sources.iter().find_map(source_problem) {
        return Some(p);
    }
    if r.proposals.len() > MAX_PROPOSALS
        || r.proposals_pending > MAX_COUNT
        || u32::try_from(r.proposals.len()).unwrap_or(u32::MAX) > r.proposals_pending
    {
        return Some(format!("proposals: at most {MAX_PROPOSALS}, and no more than proposals_pending"));
    }
    for p in &r.proposals {
        let ok = (is_amd_id(&p.id) && (p.kind == "revision" || p.kind == "new"))
            || (is_intel_id(&p.id) && p.kind == "intel");
        if !ok {
            return Some("proposals: an AMD bulletin (revision or new) or an Intel advisory (intel), by its id".into());
        }
        if p.digest.as_deref().is_some_and(|d| !is_hex64(d)) {
            return Some("proposals: a digest is 64 lowercase hexadecimal characters".into());
        }
    }
    let counts = [
        r.deferred.amd_bulletins,
        r.deferred.cve_records,
        r.deferred.intel_advisories,
        r.uncovered.amd_bulletins,
        r.uncovered.cves,
        r.uncovered.intel_advisories,
    ];
    if counts.iter().any(|n| *n > MAX_COUNT) {
        return Some(format!("deferred, uncovered: counts at most {MAX_COUNT}"));
    }
    if r.intel_not_in_repository.len() > 50 || !r.intel_not_in_repository.iter().all(|a| is_intel_id(a)) {
        return Some("intel_not_in_repository: at most fifty INTEL-SA ids".into());
    }
    for list in [&r.bulletin_records, &r.captures] {
        if list.len() > MAX_DIGESTS || !list.iter().all(|d| is_hex64(d)) {
            return Some(format!("bulletin_records, captures: at most {MAX_DIGESTS} SHA-256 each"));
        }
    }
    if r.mail.last_error.as_deref().is_some_and(|k| !MAIL_ERROR_KINDS.contains(&k)) {
        return Some(format!("mail.last_error: one of {}", MAIL_ERROR_KINDS.join(", ")));
    }
    config_problem(&r.config)
}

/// The SHA-256 of bytes, lowercase hex.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// The `tcb_watch.reported` entry, under the system tenant: the report's key,
/// its predecessor's, its state and counts. The audit chain anchors the
/// watch's.
fn report_entry(system_tenant: uuid::Uuid, actor: &AuditActor, sha: &str, r: &WatchReport) -> AuditEntry {
    AuditEntry {
        tenant_id: system_tenant,
        actor: actor.kind.clone(),
        actor_id: actor.id.clone(),
        action: AuditAction::TcbWatchReported,
        enclave_id: None,
        details_plaintext: format!(
            "tcb_watch_report:{sha} previous:{} state:{} exit_code:{} run_at:{} proposals_pending:{} air_gap:{}",
            r.previous_sha256.as_deref().unwrap_or("none"),
            r.state,
            r.exit_code,
            r.run_at.to_rfc3339(),
            r.proposals_pending,
            r.air_gap
        )
        .into_bytes(),
    }
}

// =============================================================================
// The handlers
// =============================================================================

const ADMIN_ONLY: &str = "the bulletin watch's status is the operator's";

/// `POST /api/v1/tcb/watch`. Administrators only (403). 400 for a body past
/// [`MAX_BODY`], not JSON in the report's shape, or a field off its rule;
/// audited first (503 without the entry); 200 with the report's key.
async fn report(State(state): State<AppState>, identity: axum::Extension<AuthIdentity>, body: Bytes) -> Response {
    let refuse = |m: &str| error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, m);
    if !identity.is_admin {
        return error_response(StatusCode::FORBIDDEN, OccamErrorCode::InsufficientRole, ADMIN_ONLY);
    }
    if body.len() > MAX_BODY {
        return refuse(&format!("a report is at most {MAX_BODY} bytes"));
    }
    let Ok(text) = std::str::from_utf8(&body) else { return refuse("a report is UTF-8 JSON") };
    let Ok(report) = serde_json::from_str::<WatchReport>(text) else {
        return refuse("not an occam-tcb-watch-report/v1 document (a field missing, unknown or of another type)");
    };
    if let Some(problem) = report_problem(&report, Utc::now()) {
        return refuse(&problem);
    }
    let sha = sha256_hex(&body);
    let actor = crate::middleware::auth::audit_actor(Some(&identity.0), identity.tenant_id);
    if state.audit_client.require(report_entry(state.system_tenant_id, &actor, &sha, &report)).await.is_err() {
        return crate::rest::audit_unavailable();
    }
    let inserted: Result<Option<(DateTime<Utc>,)>, _> = sqlx::query_as(INSERT_SQL)
        .bind(&sha)
        .bind(report.previous_sha256.as_deref())
        .bind(&report.state)
        .bind(report.run_at)
        .bind(text)
        .bind(&actor.id)
        .fetch_optional(&state.db)
        .await;
    match inserted {
        Ok(received_at) => {
            let created = received_at.is_some();
            // TCB-POSTURE Q9c: the control plane's mail, decided in the
            // background against the last settled report.
            let control_plane_mails = crate::rest::tcb_watch_mail::control_plane_mails(&state.db).await;
            if created && control_plane_mails {
                crate::rest::tcb_watch_mail::spawn_after_report(state.clone(), sha.clone());
            }
            (
                StatusCode::OK,
                Json(WatchReceipt {
                    report_sha256: sha,
                    created,
                    received_at: received_at.map(|(t,)| t),
                    control_plane_mails,
                }),
            )
                .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "bulletin watch: the report was not stored");
            error_response(StatusCode::SERVICE_UNAVAILABLE, OccamErrorCode::KmsUnavailable, "The report could not be stored")
        }
    }
}

/// One stored report.
#[derive(Debug, sqlx::FromRow)]
struct StoredReport {
    report_sha256: String,
    previous_sha256: Option<String>,
    state: String,
    report_json: String,
    received_at: DateTime<Utc>,
}

/// The cockpit's state: `never_reported`, `late` past [`LATE_AFTER_SECS`]
/// since the newest report was received, else its own.
#[must_use]
pub fn view_state(newest: Option<(&str, DateTime<Utc>)>, now: DateTime<Utc>) -> String {
    match newest {
        None => "never_reported".into(),
        Some((_, received)) if (now - received).num_seconds() > LATE_AFTER_SECS => "late".into(),
        Some((state, _)) => state.into(),
    }
}

/// Whether the newest report continues the chain: `starts` when it names no
/// predecessor, `continuous` when its predecessor is the report stored
/// before it, `broken` otherwise.
#[must_use]
pub fn chain_of(previous: Option<&str>, before: Option<&str>) -> &'static str {
    match (previous, before) {
        (None, _) => "starts",
        (Some(p), Some(b)) if p == b => "continuous",
        _ => "broken",
    }
}

/// The pending proposals of a stored report, each with its vendor page.
fn proposal_links(report: &serde_json::Value) -> Vec<WatchProposalLink> {
    report
        .get("proposals")
        .and_then(serde_json::Value::as_array)
        .map(|ps| {
            ps.iter()
                .filter_map(|p| {
                    let id = p.get("id")?.as_str()?;
                    let kind = p.get("kind")?.as_str()?;
                    Some(WatchProposalLink { id: id.to_owned(), kind: kind.to_owned(), url: vendor_url(id)? })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// `GET /api/v1/tcb/watch`. Administrators only (403); 503 when the table
/// cannot be read; 500 when the newest report's bytes no longer hash to its
/// key (logged, never served).
async fn view(State(state): State<AppState>, identity: axum::Extension<AuthIdentity>) -> Response {
    if !identity.is_admin {
        return error_response(StatusCode::FORBIDDEN, OccamErrorCode::InsufficientRole, ADMIN_ONLY);
    }
    let rows: Vec<StoredReport> = match sqlx::query_as(NEWEST_SQL).fetch_all(&state.db).await {
        Ok(rows) => rows,
        Err(e) => return crate::rest::read_unavailable("bulletin watch reports", &e),
    };
    let now = Utc::now();
    let Some(newest) = rows.first() else {
        let v = TcbWatchView {
            state: view_state(None, now),
            late_after_secs: LATE_AFTER_SECS,
            received_at: None,
            report_sha256: None,
            chain: "none".into(),
            proposals: Vec::new(),
            report: None,
        };
        return (StatusCode::OK, Json(v)).into_response();
    };
    if sha256_hex(newest.report_json.as_bytes()) != newest.report_sha256 {
        tracing::error!(
            report_sha256 = %newest.report_sha256,
            "bulletin watch: a stored report no longer hashes to its key: not served"
        );
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            OccamErrorCode::ValidationFailed,
            "The stored report failed its integrity check",
        );
    }
    let report: Option<serde_json::Value> = serde_json::from_str(&newest.report_json).ok();
    let v = TcbWatchView {
        state: view_state(Some((newest.state.as_str(), newest.received_at)), now),
        late_after_secs: LATE_AFTER_SECS,
        received_at: Some(newest.received_at),
        report_sha256: Some(newest.report_sha256.clone()),
        chain: chain_of(newest.previous_sha256.as_deref(), rows.get(1).map(|r| r.report_sha256.as_str())).into(),
        proposals: report.as_ref().map(proposal_links).unwrap_or_default(),
        report,
    };
    (StatusCode::OK, Json(v)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-01T10:30:00Z").expect("a time").with_timezone(&Utc)
    }

    /// A report as `tools/bulletin-watch.py` writes it (its suite's first run).
    fn good() -> serde_json::Value {
        let src = |name: &str, urls: &[&str]| {
            serde_json::json!({
                "name": name, "urls": urls, "keywords": [], "asked": true, "answered": 1, "failed": 0,
                "consecutive_failures": 0, "last_success": "2026-12-01T10:05:00Z", "last_error": null,
                "items_seen": 3
            })
        };
        let mut nvd = src("nvd", &["https://services.nvd.nist.gov/rest/json/cves/2.0"]);
        nvd["keywords"] = serde_json::json!(["SEV-SNP", "Secure Encrypted Virtualization", "Trust Domain Extensions", "TDX"]);
        let mut amd = src("amd-index", &["https://www.amd.com/en/resources/product-security.html"]);
        amd["failed"] = serde_json::json!(1);
        amd["consecutive_failures"] = serde_json::json!(1);
        amd["last_error"] = serde_json::json!({
            "at": "2026-12-01T10:05:00Z", "kind": "http", "http_status": 404,
            "url": "https://www.amd.com/en/resources/product-security.html"
        });
        serde_json::json!({
            "schema": SCHEMA,
            "previous_sha256": null,
            "config": {
                "lookback_days": 120,
                "caps": { "amd_pages": 10, "intel_advisories": 25, "cve_records": 40 },
                "schedule": { "on_calendar": "*-*-* 06:10:00", "randomized_delay": "1h" },
                "air_gap": false,
                "mail": { "enabled": true, "to_masked": ["s***@example.test"], "smtp_host": "smtp.example.test",
                          "smtp_tls": "starttls" },
                "baseline": { "revision": 2, "sha256": "ab".repeat(32) },
                "client_id": "occam-operator-cli"
            },
            "run_at": "2026-12-01T10:05:00Z",
            "state": "proposals_pending",
            "exit_code": 1,
            "air_gap": false,
            "baseline_revision": 2,
            "next_run_at": "2026-12-02T06:40:00Z",
            "sources": [
                nvd,
                src("cve", &["https://cveawg.mitre.org/api/cve/"]),
                amd,
                src("amd-bulletin", &["https://www.amd.com/en/resources/product-security/bulletin/"]),
                src("intel-csaf", &[
                    "https://api.github.com/repos/intel/security-center/contents/advisories",
                    "https://raw.githubusercontent.com/intel/security-center/main/advisories/"
                ]),
                src("intel-pcs", &["https://api.trustedservices.intel.com/tdx/certification/v4/tcb"])
            ],
            "proposals_pending": 2,
            "proposals": [ { "id": "AMD-SB-3059", "kind": "revision" }, { "id": "INTEL-SA-01580", "kind": "intel" } ],
            "deferred": { "amd_bulletins": 3, "cve_records": 0, "intel_advisories": 0 },
            "uncovered": { "amd_bulletins": 0, "cves": 0, "intel_advisories": 1 },
            "intel_not_in_repository": ["INTEL-SA-01036"],
            "mail": { "configured": true, "last_sent_at": null, "last_error": null }
        })
    }

    fn problem(v: &serde_json::Value) -> Option<String> {
        match serde_json::from_value::<WatchReport>(v.clone()) {
            Ok(r) => report_problem(&r, now()),
            Err(e) => Some(format!("shape: {e}")),
        }
    }

    /// TCB-POSTURE Q9: the watch's report, as its tool writes it, is taken.
    #[test]
    fn the_tools_report_is_taken() {
        assert_eq!(problem(&good()), None);
    }

    /// TCB-POSTURE Q9c: a proposal's digest, as the watch adds it since Q9c,
    /// is taken; a report of an older watch, without it, still is.
    #[test]
    fn a_proposal_digest_is_taken() {
        let mut v = good();
        v["proposals"][0]["digest"] = serde_json::json!("d".repeat(64));
        assert_eq!(problem(&v), None);
        let r: WatchReport = serde_json::from_value(v).expect("the report");
        assert_eq!(r.proposals[0].digest.as_deref(), Some("d".repeat(64).as_str()));
        assert!(r.proposals[1].digest.is_none());
    }

    /// TCB-POSTURE Q9d: a report naming the run's record and capture
    /// digests is taken, and one of before Q9d, naming none, still is.
    #[test]
    fn tcb_posture_q9d_a_report_names_its_records_and_captures() {
        let mut v = good();
        v["bulletin_records"] = serde_json::json!(["a".repeat(64)]);
        v["captures"] = serde_json::json!(["b".repeat(64), "c".repeat(64)]);
        assert_eq!(problem(&v), None);
        let r: WatchReport = serde_json::from_value(good()).expect("a report of before");
        assert!(r.bulletin_records.is_empty() && r.captures.is_empty());
    }

    /// TCB-POSTURE Q9: every field held to its shape: a page's text, a host
    /// off the list, an unknown key, a state or id off its rule, a recipient
    /// in clear are each refused before anything is written.
    #[test]
    fn a_report_off_its_rules_is_refused() {
        type Mutation = fn(&mut serde_json::Value);
        let cases: &[(&str, Mutation)] = &[
            ("an unknown key (a page's text)", |v| v["summary"] = serde_json::json!("Insufficient Granularity")),
            ("an error's text", |v| v["sources"][2]["last_error"]["text"] = serde_json::json!("x")),
            ("a source host off the list", |v| v["sources"][0]["urls"] = serde_json::json!(["https://evil.example/x"])),
            ("a source address over http", |v| v["sources"][0]["urls"] = serde_json::json!(["http://www.amd.com/x"])),
            ("a host with user information", |v| v["sources"][0]["urls"] = serde_json::json!(["https://a@www.amd.com/x"])),
            ("an error address off the list", |v| v["sources"][2]["last_error"]["url"] = serde_json::json!("https://evil.example/")),
            ("an error kind off the list", |v| v["sources"][2]["last_error"]["kind"] = serde_json::json!("boom")),
            ("an HTTP code that is none", |v| v["sources"][2]["last_error"]["http_status"] = serde_json::json!(1000)),
            ("a source missing", |v| { v["sources"].as_array_mut().expect("a list").pop(); }),
            ("a source twice", |v| v["sources"][1]["name"] = serde_json::json!("nvd")),
            ("a state off the list", |v| v["state"] = serde_json::json!("fine")),
            ("an exit code past 4", |v| v["exit_code"] = serde_json::json!(5)),
            ("an air gap with another state", |v| v["air_gap"] = serde_json::json!(true)),
            ("a proposal id off the rule", |v| v["proposals"][0]["id"] = serde_json::json!("AMD-SB-30<script>")),
            ("an Intel id as an AMD kind", |v| v["proposals"][1]["kind"] = serde_json::json!("revision")),
            ("more proposals listed than pending", |v| v["proposals_pending"] = serde_json::json!(1)),
            ("a recipient in clear", |v| v["config"]["mail"]["to_masked"] = serde_json::json!(["sec@example.test"])),
            ("a one-letter recipient in clear", |v| v["config"]["mail"]["to_masked"] = serde_json::json!(["s@example.test"])),
            ("plain SMTP", |v| v["config"]["mail"]["smtp_tls"] = serde_json::json!("none")),
            ("a keyword with markup", |v| v["sources"][0]["keywords"] = serde_json::json!(["<b>"])),
            ("a run in the future", |v| v["run_at"] = serde_json::json!("2026-12-02T10:05:00Z")),
            ("a run a month old", |v| v["run_at"] = serde_json::json!("2026-11-01T10:05:00Z")),
            ("a previous hash not hex", |v| v["previous_sha256"] = serde_json::json!("XYZ")),
            ("another schema", |v| v["schema"] = serde_json::json!("occam-tcb-watch-report/v2")),
            ("an Intel id not an id", |v| v["intel_not_in_repository"] = serde_json::json!(["INTEL-SA-1"])),
            ("a mail error off the list", |v| v["mail"]["last_error"] = serde_json::json!("oops")),
            ("a proposal digest not hex", |v| v["proposals"][0]["digest"] = serde_json::json!("<b>x</b>")),
            ("TCB-POSTURE Q9d: a record digest not hex", |v| v["bulletin_records"] = serde_json::json!(["x"])),
            ("TCB-POSTURE Q9d: too many capture digests", |v| v["captures"] = serde_json::json!(vec!["a".repeat(64); 501])),
        ];
        for (what, change) in cases {
            let mut v = good();
            change(&mut v);
            assert!(problem(&v).is_some(), "{what} was taken");
        }
    }

    /// TCB-POSTURE Q9: a proposal links to the vendor's own page, derived
    /// from its id, never to an address a report names.
    #[test]
    fn a_proposal_links_to_the_vendors_page_derived_from_its_id() {
        assert_eq!(
            vendor_url("AMD-SB-3059").as_deref(),
            Some("https://www.amd.com/en/resources/product-security/bulletin/amd-sb-3059.html")
        );
        assert_eq!(
            vendor_url("INTEL-SA-01580").as_deref(),
            Some("https://www.intel.com/content/www/us/en/security-center/advisory/intel-sa-01580.html")
        );
        assert_eq!(vendor_url("AMD-SB-3059.html?x"), None);
        let links = proposal_links(&good());
        assert_eq!(links.len(), 2);
        assert_eq!(links[1].kind, "intel");
    }

    /// TCB-POSTURE Q9: the silence is the signal: no report is
    /// `never_reported`, one older than 26 h is `late`, else its own state.
    #[test]
    fn the_cockpit_state_says_late_from_time_alone() {
        let n = now();
        assert_eq!(view_state(None, n), "never_reported");
        assert_eq!(view_state(Some(("current", n - Duration::hours(25))), n), "current");
        assert_eq!(view_state(Some(("current", n - Duration::hours(27))), n), "late");
        assert_eq!(view_state(Some(("disabled_air_gap", n - Duration::hours(27))), n), "late");
    }

    /// TCB-POSTURE Q9: the chain of reports, as the GET says it.
    #[test]
    fn the_chain_is_continuous_only_on_its_predecessor() {
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        assert_eq!(chain_of(None, Some(&a)), "starts");
        assert_eq!(chain_of(Some(&a), Some(&a)), "continuous");
        assert_eq!(chain_of(Some(&a), Some(&b)), "broken");
        assert_eq!(chain_of(Some(&a), None), "broken");
    }

    /// TCB-POSTURE Q9: the report's key is the SHA-256 of the bytes received,
    /// the tool's `report_bytes` hashed the same way.
    #[test]
    fn the_key_is_the_sha256_of_the_bytes() {
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    /// TCB-POSTURE Q9: the entry is written before the INSERT, under the
    /// system tenant, naming the report's key and its predecessor's.
    #[test]
    fn the_report_is_audited_before_it_is_stored() {
        let src = include_str!("tcb_watch.rs");
        let handler = &src[src.find("async fn report(").expect("the handler")..src.find("/// One stored report.").expect("its end")];
        let audit = handler.find(".require(report_entry(").expect("the entry");
        let insert = handler.find("sqlx::query_as(INSERT_SQL)").expect("the insert");
        assert!(audit < insert, "the audit entry comes first");
        let r: WatchReport = serde_json::from_value(good()).expect("the report");
        let actor = AuditActor { kind: occam_shared::ActorType::Admin, id: "operator-cli".into() };
        let e = report_entry(uuid::Uuid::from_u128(1), &actor, &"c".repeat(64), &r);
        assert_eq!((e.tenant_id, e.action), (uuid::Uuid::from_u128(1), AuditAction::TcbWatchReported));
        let d = String::from_utf8(e.details_plaintext).expect("text");
        assert!(d.starts_with(&format!("tcb_watch_report:{} previous:none state:proposals_pending", "c".repeat(64))), "{d}");
    }

    /// TCB-POSTURE Q9: the table is append-only by grant, as the schema and
    /// the service-roles block write it.
    #[test]
    fn the_table_is_append_only_by_grant() {
        let schema = include_str!("../../../database/occam_database.sql");
        for grant in GRANTS {
            assert!(schema.contains(grant), "{grant}");
        }
        for verb in ["UPDATE", "DELETE"] {
            assert!(!schema.contains(&format!("GRANT SELECT, INSERT, {verb} ON tcb_watch_reports")), "{verb}");
        }
    }
}
