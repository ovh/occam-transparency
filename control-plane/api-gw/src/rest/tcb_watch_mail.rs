//! `GET`, `PUT` and `DELETE /api/v1/tcb/watch/mail`, `POST
//! /api/v1/tcb/watch/mail/test`: the bulletin watch's mail alerts, set in the
//! cockpit and sent by the control plane (TCB-POSTURE Q9c, 2026-12-01; the
//! user's request "je dois pouvoir compléter ces infos dans la UI aussi";
//! docs/specs/tcb-posture.md section 7.10).
//!
//! # The settings
//!
//! Recipients (1 to 10), the sender, the SMTP host, its port, the TLS mode
//! (`starttls` or `implicit`, never plain SMTP), a user and its password.
//! Administrators only. Every change is a row of `tcb_watch_mail_settings`
//! (SELECT and INSERT by grant), the newest in force, audited first
//! (`tcb_watch.mail_settings_changed`, under the system tenant, the
//! addresses masked as `s***@domain`, the password named only as `set`,
//! `kept`, `cleared` or `none`). `DELETE` writes a row with `enabled` false:
//! the mail is off, the password gone.
//!
//! # The password
//!
//! Write-only: a `PUT` sets or replaces it, no route returns it, the `GET`
//! says `password_set`. It is sealed with the mechanism every sealed value
//! of this service uses, `occam_shared::tenant_crypto::seal` (OKMS
//! `encrypt` under the system tenant's regional key `T_<region>_00000000_ENC`,
//! the key audit-svc's archive wraps under), never a cipher of its own. What
//! is sealed is [`password_plaintext`]: a context, the SMTP host and the user
//! before the password, checked when opened ([`password_from_plaintext`]).
//! So a sealed blob copied to a row naming another host, or another
//! ciphertext of the system tenant written into the column by whoever can
//! write the database, is refused before anything is sent: neither can make
//! this service hand a decrypted value to an SMTP server of their choosing.
//! For the same reason a `PUT` that changes the host or the user without a
//! new password is refused 400: a stored password is never sent to another
//! server than the one it was given for.
//!
//! # Who mails
//!
//! The control plane, when settings are in force; the host's watch then
//! sends none (`control_plane_mails: true` in its report's receipt), and its
//! own mail (`/etc/occam/bulletin-watch.conf`) stays the fallback for a
//! control plane it cannot reach (an air gap, an outage). `GET` names the
//! sender in force: `control_plane`, `host` (the newest report says the
//! host's mail is configured) or `none`.
//!
//! When the control plane mails ([`after_report`], [`late_check`]):
//!
//! - after each report stored, when, against the last report whose alert
//!   was settled (none was needed, or it was sent), the state turns worse,
//!   a proposal appears, or a proposal's digest changes (revised); an alert
//!   that failed is so not lost: the next report decides against the same
//!   baseline and mails again;
//! - when no report was received for more than 26 h (`LATE_AFTER_SECS`, the
//!   cockpit's `late`), once per episode (the newest report's key, `never`
//!   when none ever came and the settings are older than 26 h), retried at
//!   most twice an hour apart if it failed;
//! - a test, on an administrator's request, at most one a minute.
//!
//! Each mail is claimed in `tcb_watch_mail_sends` before it is sent, its
//! episode unique (`report:<sha256>`, `late:<key>:<attempt>`,
//! `test:<minute>`): of the replicas and decision-plane guests that run
//! this, one sends, and a restart finds the claim and does not send again.
//! What each became is a row of `tcb_watch_mail_outcomes`.
//!
//! # The client
//!
//! lettre 0.11 (SMTP, tokio, rustls), compiled with no crypto provider of
//! its own (`rustls-no-provider`): it builds its rustls configuration on the
//! process default, which is `occam_shared::tls_provider`'s, installed first
//! in `main` and again before every send ([`send_mail`]). lettre takes no
//! whole rustls configuration from its caller; the provider and the roots
//! are what it takes, and the roots are Mozilla's set as webpki-roots
//! carries it (the set `occam_shared::http::with_bundled_roots` gives every
//! HTTPS client of this workspace through webpki-root-certs, released with
//! it), never the host's store. STARTTLS
//! is required (`Tls::Required`: a server that offers none is refused before
//! any credential or message), implicit TLS is `Tls::Wrapper`.
//!
//! Built and tested in WSL on 2026-12-01 (its SMTP tests against a fake
//! server on a real socket, its statements against PostgreSQL as
//! `occam_api_gw`); not built on the server, not deployed, never run against
//! a real SMTP server.

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration as StdDuration;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use occam_shared::audit_client::AuditEntry;
use occam_shared::{AuditAction, OccamErrorCode};

use crate::middleware::auth::{AuditActor, AuthIdentity};
use crate::rest::error_response;
use crate::rest::tcb_watch::{hostname_ok, vendor_url, LATE_AFTER_SECS};
use crate::AppState;

/// Recipients at most.
pub const MAX_RECIPIENTS: usize = 10;
/// A password's length at most, in bytes.
pub const MAX_PASSWORD: usize = 256;
/// A user's length at most, in bytes.
pub const MAX_USER: usize = 256;
/// The TLS modes: STARTTLS required, or TLS from the first byte. Never plain.
pub const TLS_MODES: [&str; 2] = ["starttls", "implicit"];
/// The kinds of a failed send.
pub const ERROR_KINDS: [&str; 6] = ["connect", "tls", "auth", "send", "config", "kms"];
/// The variable that admits an SMTP relay on an internal address: `yes`,
/// and nothing else, set by the deployment (the chart's
/// `controlPlane.apiGateway.smtpInternalRelay`), never by the API.
pub const INTERNAL_RELAY_VAR: &str = "OCCAM_SMTP_INTERNAL_RELAY";
/// One SMTP conversation at most this long.
pub const SMTP_TIMEOUT_SECS: u64 = 20;
/// The lateness check runs this often on every replica.
pub const LATE_CHECK_EVERY_SECS: u64 = 600;
/// Attempts per lateness episode.
pub const LATE_ATTEMPTS: u32 = 3;
/// A failed lateness mail is tried again after this long.
pub const LATE_RETRY_AFTER_SECS: i64 = 3600;
/// The earlier reports read to find the last settled one.
const SETTLED_HORIZON: i64 = 30;
/// What is sealed starts with this: the purpose, then the host and the user.
pub const PASSWORD_CONTEXT: &[u8] = b"occam/tcb-watch-smtp-password/v1\0";
/// The path of the cockpit's page, under the deployment's origin.
pub const COCKPIT_PATH: &str = "/admin/firmware-posture";

/// The settings in force: the newest row.
pub const IN_FORCE_SQL: &str = "SELECT id, enabled, recipients, mail_from, smtp_host, smtp_port, smtp_tls, \
     smtp_user, password_sealed, changed_by, changed_at FROM tcb_watch_mail_settings \
     ORDER BY changed_at DESC, id LIMIT 1";
/// A change of the settings: a new row, its id chosen before the audit
/// entry so that the entry names it.
pub const INSERT_SQL: &str = "INSERT INTO tcb_watch_mail_settings \
     (id, enabled, recipients, mail_from, smtp_host, smtp_port, smtp_tls, smtp_user, password_sealed, changed_by) \
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id, changed_at";
/// A mail claimed before it is sent; no row when another replica holds it.
pub const CLAIM_SQL: &str = "INSERT INTO tcb_watch_mail_sends \
     (episode, kind, reasons, settings_id, requested_by) VALUES ($1, $2, $3, $4, $5) \
     ON CONFLICT (episode) DO NOTHING RETURNING id";
/// Whether an episode is claimed (the test's rate, before its audit entry).
pub const CLAIMED_SQL: &str = "SELECT EXISTS (SELECT 1 FROM tcb_watch_mail_sends WHERE episode = $1)";
/// What a claimed mail became.
pub const OUTCOME_SQL: &str =
    "INSERT INTO tcb_watch_mail_outcomes (send_id, outcome, error_kind) VALUES ($1, $2, $3)";
/// The newest outcomes, with their mail's kind.
pub const RECENT_OUTCOMES_SQL: &str = "SELECT s.kind, o.outcome, o.error_kind, o.at \
     FROM tcb_watch_mail_outcomes o JOIN tcb_watch_mail_sends s ON s.id = o.send_id \
     ORDER BY o.at DESC LIMIT 50";
/// A stored report and when it was received.
pub const REPORT_SQL: &str = "SELECT report_json, received_at FROM tcb_watch_reports WHERE report_sha256 = $1";
/// The newest report's key, time and bytes.
pub const NEWEST_REPORT_SQL: &str = "SELECT report_sha256, received_at, report_json FROM tcb_watch_reports \
     ORDER BY received_at DESC, report_sha256 LIMIT 1";
/// The reports before one, newest first, each with whether its alert was
/// claimed and whether one was sent.
pub const EARLIER_REPORTS_SQL: &str = "SELECT r.report_json, \
     EXISTS (SELECT 1 FROM tcb_watch_mail_sends s WHERE s.episode = 'report:' || r.report_sha256) AS claimed, \
     EXISTS (SELECT 1 FROM tcb_watch_mail_sends s JOIN tcb_watch_mail_outcomes o ON o.send_id = s.id \
             WHERE s.episode = 'report:' || r.report_sha256 AND o.outcome = 'sent') AS sent \
     FROM tcb_watch_reports r WHERE r.report_sha256 <> $1 AND r.received_at <= $2 \
     ORDER BY r.received_at DESC, r.report_sha256 LIMIT $3";
/// The attempts of a lateness episode (`late:<key>:%`), each with whether
/// it was sent.
pub const LATE_ATTEMPTS_SQL: &str = "SELECT s.episode, s.requested_at, \
     EXISTS (SELECT 1 FROM tcb_watch_mail_outcomes o WHERE o.send_id = s.id AND o.outcome = 'sent') AS sent \
     FROM tcb_watch_mail_sends s WHERE s.kind = 'late' AND s.episode LIKE $1 ORDER BY s.requested_at DESC";

/// The schema's grants on the three tables, as the tests hold them.
#[cfg(test)]
const GRANTS: [&str; 6] = [
    "GRANT SELECT, INSERT ON tcb_watch_mail_settings TO occam;",
    "GRANT SELECT, INSERT ON tcb_watch_mail_sends TO occam;",
    "GRANT SELECT, INSERT ON tcb_watch_mail_outcomes TO occam;",
    "GRANT SELECT, INSERT ON tcb_watch_mail_settings TO occam_api_gw;",
    "GRANT SELECT, INSERT ON tcb_watch_mail_sends TO occam_api_gw;",
    "GRANT SELECT, INSERT ON tcb_watch_mail_outcomes TO occam_api_gw;",
];

// =============================================================================
// Shapes
// =============================================================================

/// `PUT /api/v1/tcb/watch/mail`. The password is write-only: absent, the
/// stored one is kept (same host and user only); `clear_password` removes it.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailSettingsRequest {
    /// One to ten addresses.
    pub recipients: Vec<String>,
    /// The sender's address.
    pub from: String,
    /// The SMTP server's host name.
    pub smtp_host: String,
    /// Its port, 1 to 65535 (587 for STARTTLS, 465 for implicit TLS usually).
    pub smtp_port: u16,
    /// `starttls` or `implicit`.
    pub smtp_tls: String,
    /// The user to log in as; `null`, no login.
    #[serde(default)]
    pub smtp_user: Option<String>,
    /// A new password; absent, the stored one is kept.
    #[serde(default)]
    pub password: Option<String>,
    /// Remove the stored password.
    #[serde(default)]
    pub clear_password: bool,
}

impl std::fmt::Debug for MailSettingsRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailSettingsRequest")
            .field("recipients", &self.recipients.len())
            .field("smtp_host", &self.smtp_host)
            .field("smtp_port", &self.smtp_port)
            .field("smtp_tls", &self.smtp_tls)
            .field("password", &self.password.as_ref().map(|_| "<set>"))
            .field("clear_password", &self.clear_password)
            .finish_non_exhaustive()
    }
}

/// A row of `tcb_watch_mail_settings`.
#[derive(Clone, sqlx::FromRow)]
pub struct StoredSettings {
    /// Its id.
    pub id: Uuid,
    /// False: the mail is off.
    pub enabled: bool,
    /// The recipients.
    pub recipients: Vec<String>,
    /// The sender.
    pub mail_from: Option<String>,
    /// The SMTP host.
    pub smtp_host: Option<String>,
    /// Its port.
    pub smtp_port: Option<i32>,
    /// `starttls` or `implicit`.
    pub smtp_tls: Option<String>,
    /// The user.
    pub smtp_user: Option<String>,
    /// [`password_plaintext`], sealed.
    pub password_sealed: Option<Vec<u8>>,
    /// Who changed it.
    pub changed_by: String,
    /// When.
    pub changed_at: DateTime<Utc>,
}

impl std::fmt::Debug for StoredSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredSettings")
            .field("id", &self.id)
            .field("enabled", &self.enabled)
            .field("smtp_host", &self.smtp_host)
            .field("password_sealed", &self.password_sealed.is_some())
            .finish_non_exhaustive()
    }
}

/// A mail sent or failed.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct MailEvent {
    /// `report`, `late` or `test`.
    pub kind: String,
    /// When.
    pub at: DateTime<Utc>,
    /// One of [`ERROR_KINDS`] when it failed.
    pub error_kind: Option<String>,
}

/// `GET /api/v1/tcb/watch/mail`. Never the password.
#[derive(Debug, Serialize)]
pub struct MailSettingsView {
    /// Settings in force and enabled: the control plane mails.
    pub configured: bool,
    /// The recipients.
    pub recipients: Vec<String>,
    /// The sender.
    pub from: Option<String>,
    /// The SMTP host.
    pub smtp_host: Option<String>,
    /// Its port.
    pub smtp_port: Option<u16>,
    /// `starttls` or `implicit`.
    pub smtp_tls: Option<String>,
    /// The user.
    pub smtp_user: Option<String>,
    /// Whether a password is stored. The password itself is never returned.
    pub password_set: bool,
    /// When the settings in force were written (`null`: never).
    pub changed_at: Option<DateTime<Utc>>,
    /// By whom.
    pub changed_by: Option<String>,
    /// Who sends the watch's mail: `control_plane`, `host` or `none`.
    pub sender: String,
    /// The last mail sent by the control plane.
    pub last_sent: Option<MailEvent>,
    /// The last that failed.
    pub last_failure: Option<MailEvent>,
}

/// The answer to a `PUT`.
#[derive(Debug, Serialize)]
pub struct MailSettingsReceipt {
    /// The row written.
    pub settings_id: Uuid,
    /// When.
    pub changed_at: DateTime<Utc>,
    /// Whether a password is stored now.
    pub password_set: bool,
}

/// The answer to a test.
#[derive(Debug, Serialize)]
pub struct MailTestOutcome {
    /// Whether the SMTP server took the message.
    pub sent: bool,
    /// One of [`ERROR_KINDS`] when not.
    pub error_kind: Option<String>,
    /// The fixed sentence of that kind ([`failure_sentence`]), never what
    /// the server or the client said: the detail is in the service log.
    pub message: Option<String>,
}

/// The routes, under `/api/v1`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/tcb/watch/mail", get(view).put(change).delete(disable))
        .route("/tcb/watch/mail/test", post(test))
}

// =============================================================================
// The rules
// =============================================================================

/// An address as the watch's tool takes one (`_ADDRESS` in
/// `tools/bulletin-watch.py`, `isMailAddress` in the dashboard): a local
/// part of letters, digits and `._%+-`, at most 64, `@`, a host name whose
/// last label is 2 to 63 letters.
#[must_use]
pub fn is_address(a: &str) -> bool {
    let Some((local, domain)) = a.split_once('@') else { return false };
    let local_ok = (1..=64).contains(&local.len())
        && local.bytes().all(|b| b.is_ascii_alphanumeric() || b"._%+-".contains(&b));
    let tld_ok = domain
        .rsplit_once('.')
        .is_some_and(|(_, tld)| (2..=63).contains(&tld.len()) && tld.bytes().all(|b| b.is_ascii_alphabetic()));
    local_ok && hostname_ok(domain) && tld_ok
}

/// `s***@domain`: the first character and the domain (the report's rule,
/// `mask_address` in the tool).
#[must_use]
pub fn mask_address(a: &str) -> String {
    let (local, domain) = a.split_once('@').unwrap_or((a, ""));
    let first: String = local.chars().take(1).collect();
    format!("{first}***@{domain}")
}

fn user_ok(u: &str) -> bool {
    (1..=MAX_USER).contains(&u.len()) && !u.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn password_ok(p: &str) -> bool {
    (1..=MAX_PASSWORD).contains(&p.len()) && !p.chars().any(char::is_control)
}

/// What a change does to the stored password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordFate {
    /// A new one, given in the request.
    Set,
    /// The stored one, same host and same user.
    Kept,
    /// Removed.
    Cleared,
    /// None stored, none given.
    None,
}

impl PasswordFate {
    /// The word the audit entry carries.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Set => "set",
            Self::Kept => "kept",
            Self::Cleared => "cleared",
            Self::None => "none",
        }
    }
}

/// Why a name is refused as the SMTP server of new settings, `None` when it
/// is taken. The control plane connects to that name on an administrator's
/// word and says how the connection ended, so a name of the control plane's
/// own network would make the test route a probe of it: an IP address in
/// any spelling (the last label of a DNS name starts with a letter, the last
/// part of an address never does, decimal, octal or `0x`), a single-label
/// name, `localhost` and the cluster's service names (`.svc`,
/// `.cluster.local`) are refused. This reads the name only: a name that
/// resolves to an internal address, and a `<service>.<namespace>` pair a
/// pod's resolver completes from its search list, are refused when the
/// connection is made ([`relay_address`]), on the addresses themselves.
#[must_use]
pub fn smtp_host_problem(host: &str) -> Option<&'static str> {
    if !hostname_ok(host) {
        return Some("smtp_host: a host name (letters, digits, dots and dashes)");
    }
    let name = host.to_ascii_lowercase();
    let labels: Vec<&str> = name.split('.').collect();
    let last = labels.last().copied().unwrap_or_default();
    if labels.len() < 2 || labels.iter().any(|l| l.is_empty()) {
        return Some("smtp_host: a fully qualified DNS name (a single-label name is refused)");
    }
    if !last.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) {
        return Some("smtp_host: a DNS name, not an IP address");
    }
    if last == "localhost" || last == "svc" || name.ends_with(".cluster.local") {
        return Some("smtp_host: a name of the control plane's own network (localhost, .svc, .cluster.local) is refused");
    }
    None
}

/// Why a change is refused, or what it does to the password. `previous` is
/// the settings in force when enabled.
///
/// # Errors
/// The rule the request breaks, in a sentence (the 400's message).
pub fn settings_problem(req: &MailSettingsRequest, previous: Option<&StoredSettings>) -> Result<PasswordFate, String> {
    if req.recipients.is_empty() || req.recipients.len() > MAX_RECIPIENTS {
        return Err(format!("recipients: one to {MAX_RECIPIENTS} addresses"));
    }
    if let Some(bad) = req.recipients.iter().find(|a| !is_address(a)) {
        return Err(format!("recipients: {} is not an address (letters, digits, ._%+- @ a host name)", mask_address(bad)));
    }
    if !is_address(&req.from) {
        return Err("from: one address".into());
    }
    if let Some(problem) = smtp_host_problem(&req.smtp_host) {
        return Err(problem.into());
    }
    if req.smtp_port == 0 {
        return Err("smtp_port: 1 to 65535".into());
    }
    if !TLS_MODES.contains(&req.smtp_tls.as_str()) {
        return Err("smtp_tls: starttls or implicit (plain SMTP is never used)".into());
    }
    if req.smtp_user.as_deref().is_some_and(|u| !user_ok(u)) {
        return Err(format!("smtp_user: 1 to {MAX_USER} characters, no white space"));
    }
    if req.password.as_deref().is_some_and(|p| !password_ok(p)) {
        return Err(format!("password: 1 to {MAX_PASSWORD} bytes, no control character"));
    }
    if req.password.is_some() && req.clear_password {
        return Err("password and clear_password: one or the other".into());
    }
    let stored = previous.filter(|p| p.enabled && p.password_sealed.is_some());
    let fate = if req.password.is_some() {
        PasswordFate::Set
    } else if req.clear_password {
        PasswordFate::Cleared
    } else if let Some(p) = stored {
        if p.smtp_host.as_deref() == Some(req.smtp_host.as_str()) && p.smtp_user == req.smtp_user {
            PasswordFate::Kept
        } else {
            return Err("the SMTP host or user changed: give the password again (a stored password is never sent to \
                        another server than the one it was given for)"
                .into());
        }
    } else {
        PasswordFate::None
    };
    let has_password = matches!(fate, PasswordFate::Set | PasswordFate::Kept);
    match (req.smtp_user.is_some(), has_password) {
        (true, false) => Err("smtp_user: a user needs a password".into()),
        (false, true) => Err("password: a password needs a user (smtp_user)".into()),
        _ => Ok(fate),
    }
}

/// What is sealed for a password: [`PASSWORD_CONTEXT`], the host, a NUL,
/// the user, a NUL, the password.
#[must_use]
pub fn password_plaintext(host: &str, user: &str, password: &str) -> Zeroizing<Vec<u8>> {
    let mut v = Zeroizing::new(Vec::with_capacity(PASSWORD_CONTEXT.len() + host.len() + user.len() + password.len() + 2));
    v.extend_from_slice(PASSWORD_CONTEXT);
    v.extend_from_slice(host.as_bytes());
    v.push(0);
    v.extend_from_slice(user.as_bytes());
    v.push(0);
    v.extend_from_slice(password.as_bytes());
    v
}

/// The password out of an opened [`password_plaintext`], when it names
/// this context, this host and this user; `None` otherwise.
#[must_use]
pub fn password_from_plaintext(plain: &[u8], host: &str, user: &str) -> Option<Zeroizing<String>> {
    let rest = plain.strip_prefix(PASSWORD_CONTEXT)?;
    let rest = rest.strip_prefix(host.as_bytes())?.strip_prefix(b"\0")?;
    let rest = rest.strip_prefix(user.as_bytes())?.strip_prefix(b"\0")?;
    let password = std::str::from_utf8(rest).ok()?;
    password_ok(password).then(|| Zeroizing::new(password.to_owned()))
}

/// The `tcb_watch.mail_settings_changed` entry: the row, the addresses
/// masked, the server, what became of the password. Never the password, and
/// no address in clear.
fn settings_entry(
    system_tenant: Uuid,
    actor: &AuditActor,
    settings_id: Uuid,
    req: Option<&MailSettingsRequest>,
    fate: PasswordFate,
) -> AuditEntry {
    let details = req.map_or_else(
        || format!("tcb_watch_mail:settings settings_id:{settings_id} enabled:false password:{}", fate.as_str()),
        |r| {
            format!(
                "tcb_watch_mail:settings settings_id:{settings_id} enabled:true recipients:{} to:{} from:{} smtp:{}:{} \
                 tls:{} user:{} password:{}",
                r.recipients.len(),
                r.recipients.iter().map(|a| mask_address(a)).collect::<Vec<_>>().join(","),
                mask_address(&r.from),
                r.smtp_host,
                r.smtp_port,
                r.smtp_tls,
                r.smtp_user.as_deref().map_or_else(|| "none".to_owned(), mask_user),
                fate.as_str()
            )
        },
    );
    AuditEntry {
        tenant_id: system_tenant,
        actor: actor.kind.clone(),
        actor_id: actor.id.clone(),
        action: AuditAction::TcbWatchMailSettingsChanged,
        enclave_id: None,
        details_plaintext: details.into_bytes(),
    }
}

/// A user, masked as an address is (it often is one).
fn mask_user(u: &str) -> String {
    if u.contains('@') {
        mask_address(u)
    } else {
        format!("{}***", u.chars().take(1).collect::<String>())
    }
}

/// The `tcb_watch.mail_test_requested` entry.
fn test_entry(system_tenant: Uuid, actor: &AuditActor, s: &StoredSettings) -> AuditEntry {
    AuditEntry {
        tenant_id: system_tenant,
        actor: actor.kind.clone(),
        actor_id: actor.id.clone(),
        action: AuditAction::TcbWatchMailTestRequested,
        enclave_id: None,
        details_plaintext: format!(
            "tcb_watch_mail:test settings_id:{} to:{} smtp:{}:{}",
            s.id,
            s.recipients.iter().map(|a| mask_address(a)).collect::<Vec<_>>().join(","),
            s.smtp_host.as_deref().unwrap_or(""),
            s.smtp_port.unwrap_or(0)
        )
        .into_bytes(),
    }
}

// =============================================================================
// When to mail
// =============================================================================

/// A report's state and its pending proposals with their digests, as the
/// mail decides on them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportFacts {
    /// The report's state.
    pub state: String,
    /// Each pending proposal's id and digest (absent from a report of an
    /// older watch).
    pub proposals: Vec<(String, Option<String>)>,
}

impl ReportFacts {
    /// Read from a stored report.
    #[must_use]
    pub fn of(report: &serde_json::Value) -> Option<Self> {
        let state = report.get("state")?.as_str()?.to_owned();
        let proposals = report
            .get("proposals")
            .and_then(serde_json::Value::as_array)
            .map(|ps| {
                ps.iter()
                    .filter_map(|p| {
                        let id = p.get("id")?.as_str()?.to_owned();
                        let digest = p.get("digest").and_then(serde_json::Value::as_str).map(str::to_owned);
                        Some((id, digest))
                    })
                    .collect()
            })
            .unwrap_or_default();
        Some(Self { state, proposals })
    }
}

/// The order of the states for the mail: a mail when it turns worse, never
/// when it turns better (`STATE_RANK` in the tool). An air gap is declared,
/// never a worsening.
#[must_use]
pub fn state_rank(state: &str) -> Option<u8> {
    match state {
        "current" => Some(0),
        "proposals_pending" => Some(1),
        "degraded" => Some(2),
        "unreachable" => Some(3),
        _ => None,
    }
}

/// Why a report is mailed (empty: it is not) and its new or revised
/// proposals.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Decision {
    /// The reasons, in a sentence each.
    pub reasons: Vec<String>,
    /// The proposals new or revised since the baseline.
    pub fresh: Vec<String>,
}

/// The decision for a report against `baseline`, the last report whose
/// alert was settled (`None`: there is none, as if the watch had been
/// `current` with nothing pending).
#[must_use]
pub fn decide(new: &ReportFacts, baseline: Option<&ReportFacts>) -> Decision {
    let last = baseline.and_then(|b| state_rank(&b.state)).unwrap_or(0);
    let worse = state_rank(&new.state).is_some_and(|r| r > last);
    let fresh: Vec<String> = new
        .proposals
        .iter()
        .filter(|(id, digest)| {
            match baseline.and_then(|b| b.proposals.iter().find(|(bid, _)| bid == id)) {
                None => true,
                Some((_, before)) => digest.is_some() && before.is_some() && digest != before,
            }
        })
        .map(|(id, _)| id.clone())
        .collect();
    let mut reasons = Vec::new();
    if worse {
        reasons.push(format!("state {}", new.state));
    }
    if !fresh.is_empty() {
        reasons.push(format!("{} new or revised proposal{}", fresh.len(), if fresh.len() == 1 { "" } else { "s" }));
    }
    Decision { reasons, fresh }
}

/// An earlier report: its bytes, whether its alert was claimed, whether one
/// was sent.
pub type EarlierReport = (String, bool, bool);

/// The last settled report among `earlier` (newest first): its alert was
/// not needed (never claimed) or was sent.
#[must_use]
pub fn baseline_of(earlier: &[EarlierReport]) -> Option<ReportFacts> {
    earlier
        .iter()
        .find(|(_, claimed, sent)| !claimed || *sent)
        .and_then(|(json, _, _)| serde_json::from_str::<serde_json::Value>(json).ok())
        .and_then(|v| ReportFacts::of(&v))
}

/// The lateness episode `now` is in, when the watch is late: the newest
/// report's key, or `never` when no report ever came and the settings in
/// force are older than [`LATE_AFTER_SECS`].
#[must_use]
pub fn lateness(newest: Option<(&str, DateTime<Utc>)>, settings_since: DateTime<Utc>, now: DateTime<Utc>) -> Option<String> {
    match newest {
        Some((sha, at)) => ((now - at).num_seconds() > LATE_AFTER_SECS).then(|| sha.to_owned()),
        None => ((now - settings_since).num_seconds() > LATE_AFTER_SECS).then(|| "never".to_owned()),
    }
}

/// The attempt to claim next in a lateness episode, from its attempts so
/// far (number, when claimed, whether sent): the first; none once one was
/// sent or [`LATE_ATTEMPTS`] were made; the next an hour after the last.
#[must_use]
pub fn late_attempt(attempts: &[(u32, DateTime<Utc>, bool)], now: DateTime<Utc>) -> Option<u32> {
    if attempts.iter().any(|(_, _, sent)| *sent) {
        return None;
    }
    let Some((n, at, _)) = attempts.iter().max_by_key(|(n, _, _)| *n) else { return Some(1) };
    (*n < LATE_ATTEMPTS && (now - *at).num_seconds() >= LATE_RETRY_AFTER_SECS).then_some(n + 1)
}

/// The attempt number of a lateness episode's claim, `late:<key>:<n>`.
fn attempt_of(episode: &str) -> Option<u32> {
    episode.rsplit_once(':').and_then(|(_, n)| n.parse().ok())
}

// =============================================================================
// The mails
// =============================================================================

/// The cockpit's page under the deployment's origin, read from the issuer
/// (`https://<domain>/api`); `None` when the issuer is not https.
#[must_use]
pub fn cockpit_url(issuer: &str) -> Option<String> {
    let rest = issuer.strip_prefix("https://")?;
    let authority = rest.split('/').next().filter(|a| !a.is_empty())?;
    Some(format!("https://{authority}{COCKPIT_PATH}"))
}

/// The name the client gives in EHLO: the deployment's host, else
/// `localhost`.
#[must_use]
pub fn hello_name(issuer: &str) -> String {
    issuer
        .strip_prefix("https://")
        .and_then(|r| r.split(['/', ':']).next())
        .filter(|h| hostname_ok(h))
        .unwrap_or("localhost")
        .to_owned()
}

fn str_of<'a>(v: &'a serde_json::Value, key: &str) -> &'a str {
    v.get(key).and_then(serde_json::Value::as_str).unwrap_or("")
}

fn u64_of(v: &serde_json::Value, key: &str) -> u64 {
    v.get(key).and_then(serde_json::Value::as_u64).unwrap_or(0)
}

/// The mail of a report: the state, why it is sent, each source, each
/// pending proposal with its vendor's page (derived from its id). Ids,
/// counts, states and addresses only: never a page's text (`mail_text` in
/// the tool, the same lines).
#[must_use]
pub fn report_mail(report: &serde_json::Value, reasons: &[String], fresh: &[String], cockpit: Option<&str>) -> (String, String) {
    let state = str_of(report, "state");
    let n = u64_of(report, "proposals_pending");
    let mut subject = format!("[oCCAM bulletin watch] {state}");
    if n > 0 {
        let _ = write!(subject, ": {n} proposal{} to review", if n == 1 { "" } else { "s" });
    }
    let mut lines = vec![
        format!("The bulletin watch of {}: state {state} (exit {}).", str_of(report, "run_at"), u64_of(report, "exit_code")),
        format!("Sent because: {}.", reasons.join("; ")),
        String::new(),
    ];
    if let Some(c) = cockpit {
        lines.push(format!("Cockpit: {c} (Firmware posture)."));
        lines.push(String::new());
    }
    lines.push("Sources:".into());
    for s in report.get("sources").and_then(serde_json::Value::as_array).into_iter().flatten() {
        let mut line = format!("  {}: {} answered, {} failed", str_of(s, "name"), u64_of(s, "answered"), u64_of(s, "failed"));
        let runs = u64_of(s, "consecutive_failures");
        if runs > 0 {
            let _ = write!(line, ", {runs} runs in a row");
        }
        if let Some(e) = s.get("last_error").filter(|e| e.is_object()) {
            let http = e.get("http_status").and_then(serde_json::Value::as_u64).map(|c| format!(" HTTP {c}")).unwrap_or_default();
            let _ = write!(line, " (last error: {}{http}, {})", str_of(e, "kind"), str_of(e, "url"));
        }
        lines.push(line);
    }
    if let Some(d) = report.get("deferred") {
        let parts: Vec<String> = ["amd_bulletins", "cve_records", "intel_advisories"]
            .iter()
            .filter(|k| u64_of(d, k) > 0)
            .map(|k| format!("{} {}", u64_of(d, k), k.replace('_', " ")))
            .collect();
        if !parts.is_empty() {
            lines.push(format!("Deferred to the next run: {}", parts.join(", ")));
        }
    }
    lines.push(String::new());
    lines.push(format!("Proposals pending review: {n}"));
    for p in report.get("proposals").and_then(serde_json::Value::as_array).into_iter().flatten() {
        let id = str_of(p, "id");
        let mark = if fresh.iter().any(|f| f == id) { ", new or revised" } else { "" };
        lines.push(format!("  {id} ({}{mark}): {}", str_of(p, "kind"), vendor_url(id).unwrap_or_default()));
    }
    lines.extend([
        String::new(),
        "On the control-plane host, as root:".into(),
        format!("  {HOST_COMMAND} status"),
        format!("  {HOST_COMMAND} propose-diff /var/lib/occam-bulletin-watch/proposals/<ID>.json"),
        "Runbook: docs/operations/bulletin-watch.md. Nothing here changed the baseline or the floor.".into(),
        "Sent by the control plane (its mail settings, Firmware posture page).".into(),
    ]);
    (subject, lines.join("\n") + "\n")
}

/// The command the mails tell the operator to type on the control-plane
/// host: the one `tools/bulletin-watch.py install` writes on root's PATH
/// (its `COMMAND`), which runs the installed copy with its arguments. The
/// mails named `python3` and the installed copy's path before it existed;
/// a test below holds the name to the tool's.
pub const HOST_COMMAND: &str = "occam-bulletin-watch";

/// The mail of a lateness episode.
#[must_use]
pub fn late_mail(newest: Option<(DateTime<Utc>, &str)>, cockpit: Option<&str>) -> (String, String) {
    let subject = "[oCCAM bulletin watch] late: no report for more than 26 h".to_owned();
    let what = newest.map_or_else(
        || "No report of the bulletin watch has ever reached the control plane.".to_owned(),
        |(at, state)| format!("The last report of the bulletin watch reached the control plane at {} (state {state}).", at.to_rfc3339()),
    );
    let mut lines = vec![
        what,
        "The watch runs once a day (occam-bulletin-watch.timer): past 26 h without a report, it did not run, failed \
         before reporting, or could not reach the control plane."
            .to_owned(),
        String::new(),
    ];
    if let Some(c) = cockpit {
        lines.push(format!("Cockpit: {c} (Firmware posture)."));
    }
    lines.extend([
        "On the control-plane host, as root:".to_owned(),
        "  systemctl status occam-bulletin-watch.service occam-bulletin-watch.timer".to_owned(),
        "  journalctl -u occam-bulletin-watch.service -n 50".to_owned(),
        format!("  {HOST_COMMAND} status"),
        "Runbook: docs/operations/bulletin-watch.md. This mail is sent once per episode.".to_owned(),
    ]);
    (subject, lines.join("\n") + "\n")
}

/// The test mail.
#[must_use]
pub fn test_mail(now: DateTime<Utc>, cockpit: Option<&str>) -> (String, String) {
    let mut body = format!(
        "A test of the oCCAM bulletin watch's mail, sent by the control plane at {} on an administrator's request.\n\
         The control plane mails here when the watch's state turns worse, a proposal appears or is revised, or no \
         report arrived for more than 26 h. Runbook: docs/operations/bulletin-watch.md.\n",
        now.to_rfc3339()
    );
    if let Some(c) = cockpit {
        let _ = writeln!(body, "Cockpit: {c} (Firmware posture).");
    }
    ("[oCCAM bulletin watch] test".to_owned(), body)
}

// =============================================================================
// Sending
// =============================================================================

/// Settings opened for one send: the password in clear for its duration.
pub struct MailConfig {
    /// The recipients.
    pub recipients: Vec<String>,
    /// The sender.
    pub from: String,
    /// The SMTP host.
    pub host: String,
    /// Its port.
    pub port: u16,
    /// `starttls` or `implicit`.
    pub tls: String,
    /// The user and the password.
    pub login: Option<(String, Zeroizing<String>)>,
}

/// Why a mail was not sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailError {
    /// One of [`ERROR_KINDS`].
    pub kind: &'static str,
    /// What was said, clipped.
    pub message: String,
}

impl MailError {
    fn new(kind: &'static str, message: impl std::fmt::Display) -> Self {
        Self { kind, message: clip(&message.to_string(), 300) }
    }
}

/// What a failed send is answered, by its kind: a fixed sentence, never the
/// peer's words. The test route answered the SMTP server's or the client's
/// own text until 2026-12-06, which told an administrator's caller what
/// listens on a host and port of the control plane's network. The text is
/// logged with the send's id by [`send_claimed`].
#[must_use]
pub fn failure_sentence(kind: &str) -> &'static str {
    match kind {
        "connect" => "The SMTP server could not be reached",
        "tls" => "The TLS session with the SMTP server could not be established",
        "auth" => "The SMTP server refused the login",
        "send" => "The SMTP server did not take the message",
        "config" => "The mail settings in force cannot be used",
        "kms" => "The stored password could not be opened",
        _ => "The mail was not sent",
    }
}

/// The answer to a test, from the send's outcome: the kind and its fixed
/// sentence.
#[must_use]
pub fn test_outcome(outcome: &Result<(), MailError>) -> MailTestOutcome {
    match outcome {
        Ok(()) => MailTestOutcome { sent: true, error_kind: None, message: None },
        Err(e) => MailTestOutcome {
            sent: false,
            error_kind: Some(e.kind.to_owned()),
            message: Some(failure_sentence(e.kind).to_owned()),
        },
    }
}

/// At most `n` characters, control characters as spaces.
fn clip(s: &str, n: usize) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).take(n).collect()
}

/// The settings in force opened: the password out of its seal, checked
/// against its host and user.
///
/// # Errors
/// `kms` when OKMS does not open it or it names another context, host or
/// user; `config` when the row is incomplete.
pub async fn open_settings(state: &AppState, s: &StoredSettings) -> Result<MailConfig, MailError> {
    let (Some(from), Some(host), Some(port), Some(tls)) = (s.mail_from.clone(), s.smtp_host.clone(), s.smtp_port, s.smtp_tls.clone())
    else {
        return Err(MailError::new("config", "the settings in force are incomplete"));
    };
    let port = u16::try_from(port).map_err(|_| MailError::new("config", "the port is out of range"))?;
    let login = match (&s.smtp_user, &s.password_sealed) {
        (Some(user), Some(sealed)) => {
            let opened = occam_shared::tenant_crypto::open(&*state.kms, state.system_tenant_id, &state.region, sealed)
                .await
                .map_err(|e| MailError::new("kms", format!("the SMTP password could not be opened: {e}")))?;
            let password = password_from_plaintext(opened.as_bytes(), &host, user).ok_or_else(|| {
                MailError::new("kms", "the sealed SMTP password names another host, user or purpose: refused")
            })?;
            Some((user.clone(), password))
        }
        (None, None) => None,
        _ => return Err(MailError::new("config", "a user without a password, or a password without a user")),
    };
    Ok(MailConfig { recipients: s.recipients.clone(), from, host, port, tls, login })
}

/// Whether a value of [`INTERNAL_RELAY_VAR`] admits a relay on an internal
/// address: `yes` exactly. Unset, empty or anything else does not.
#[must_use]
pub fn internal_relay_from(value: Option<&str>) -> bool {
    value == Some("yes")
}

/// Whether an IPv4 address is one a public SMTP server never has: this
/// host, a private or shared network, the link, or a range no route leads
/// to (unspecified, `0.0.0.0/8`, carrier-grade NAT `100.64.0.0/10`,
/// `192.0.0.0/24`, documentation, multicast, `240.0.0.0/4`, broadcast).
#[must_use]
pub const fn internal_v4(a: Ipv4Addr) -> bool {
    let o = a.octets();
    a.is_loopback()
        || a.is_private()
        || a.is_link_local()
        || a.is_unspecified()
        || a.is_broadcast()
        || a.is_documentation()
        || a.is_multicast()
        || o[0] == 0
        || (o[0] == 100 && o[1] & 0xC0 == 64)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || o[0] >= 240
}

/// The same for an IPv6 address: loopback, unspecified, multicast, unique
/// local (`fc00::/7`), link-local (`fe80::/10`), the old site-local
/// (`fec0::/10`), and an IPv4 address carried in one (mapped
/// `::ffff:a.b.c.d`, compatible `::a.b.c.d`, NAT64 `64:ff9b::/96`) judged
/// as that IPv4 address.
#[must_use]
pub const fn internal_v6(a: Ipv6Addr) -> bool {
    let s = a.segments();
    let o = a.octets();
    if a.is_loopback() || a.is_unspecified() || a.is_multicast() {
        return true;
    }
    if s[0] & 0xFE00 == 0xFC00 || s[0] & 0xFFC0 == 0xFE80 || s[0] & 0xFFC0 == 0xFEC0 {
        return true;
    }
    let carried = Ipv4Addr::new(o[12], o[13], o[14], o[15]);
    let low_only = s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0;
    let mapped_or_compatible = low_only && (s[5] == 0xFFFF || s[5] == 0);
    let nat64 = s[0] == 0x64 && s[1] == 0xFF9B && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0;
    (mapped_or_compatible || nat64) && internal_v4(carried)
}

/// Whether an address is internal ([`internal_v4`], [`internal_v6`]).
#[must_use]
pub const fn internal_address(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(v4) => internal_v4(v4),
        IpAddr::V6(v6) => internal_v6(v6),
    }
}

/// The address the mail's connection is made to, out of the addresses the
/// SMTP server's name resolved to: refused when the name resolved to none,
/// or when ANY of them is internal ([`internal_address`]) and the
/// deployment did not admit an internal relay ([`INTERNAL_RELAY_VAR`]). One
/// internal address among public ones is refused too: which one a
/// connection takes is not the caller's choice. The first IPv4 address, else
/// the first: the caller connects to that address and resolves nothing
/// again, so the address checked is the address reached.
///
/// # Errors
/// Why the name is refused, a sentence for the log.
pub fn relay_address(resolved: &[IpAddr], internal_relay: bool) -> Result<IpAddr, String> {
    if let Some(bad) = resolved.iter().find(|a| !internal_relay && internal_address(**a)) {
        return Err(format!(
            "the SMTP server's name resolves to an internal address ({bad}): refused ({INTERNAL_RELAY_VAR}=yes admits an internal relay)"
        ));
    }
    resolved
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| resolved.first())
        .copied()
        .ok_or_else(|| "the SMTP server's name resolves to no address".to_owned())
}

/// The SMTP server's name resolved once and checked ([`relay_address`]).
async fn resolved_relay(host: &str, port: u16, internal_relay: bool, timeout: StdDuration) -> Result<IpAddr, MailError> {
    let resolved: Vec<IpAddr> = match tokio::time::timeout(timeout, tokio::net::lookup_host((host, port))).await {
        Ok(Ok(found)) => found.map(|a| a.ip()).collect(),
        Ok(Err(e)) => return Err(MailError::new("connect", format!("the SMTP server's name did not resolve: {e}"))),
        Err(_) => return Err(MailError::new("connect", "the SMTP server's name did not resolve in time")),
    };
    relay_address(&resolved, internal_relay).map_err(|why| MailError::new("connect", why))
}

/// lettre's TLS parameters: the host's name verified against Mozilla's
/// roots (webpki-roots, never the host's store; and `extra`, a test's own
/// root), on the process's provider.
fn tls_parameters(
    host: &str,
    extra: &[rustls::pki_types::CertificateDer<'static>],
) -> Result<lettre::transport::smtp::client::TlsParameters, MailError> {
    use lettre::transport::smtp::client::{Certificate, CertificateStore, TlsParameters};
    let mut b = TlsParameters::builder(host.to_owned()).certificate_store(CertificateStore::WebpkiRoots);
    for der in extra {
        let cert = Certificate::from_der(der.as_ref().to_vec()).map_err(|e| MailError::new("config", e))?;
        b = b.add_root_certificate(cert);
    }
    b.build_rustls().map_err(|e| MailError::new("tls", e))
}

/// The kind of a lettre error.
fn kind_of(e: &lettre::transport::smtp::Error) -> &'static str {
    if e.is_tls() {
        "tls"
    } else if e.is_timeout() {
        "connect"
    } else if let Some(code) = e.status() {
        let c = code.to_string();
        if ["530", "534", "535", "538", "454"].contains(&c.as_str()) {
            "auth"
        } else {
            "send"
        }
    } else if e.is_client() {
        let m = e.to_string();
        if m.contains("STARTTLS") {
            "tls"
        } else if m.to_ascii_lowercase().contains("auth") {
            "auth"
        } else {
            "config"
        }
    } else if e.is_permanent() || e.is_transient() || e.is_response() {
        "send"
    } else {
        "connect"
    }
}

/// One message, sent over STARTTLS (required) or implicit TLS, the
/// server's certificate and name verified. The server's name is resolved
/// once, here; a name with an internal address among its own is refused
/// (`connect`) unless the deployment set [`INTERNAL_RELAY_VAR`], and the
/// connection goes to the address checked ([`relay_address`]).
///
/// # Errors
/// [`MailError`], its kind one of [`ERROR_KINDS`].
pub async fn send_mail(cfg: &MailConfig, hello: &str, subject: &str, body: String) -> Result<(), MailError> {
    let internal_relay = internal_relay_from(std::env::var(INTERNAL_RELAY_VAR).ok().as_deref());
    send_mail_with(cfg, hello, subject, body, &[], StdDuration::from_secs(SMTP_TIMEOUT_SECS), internal_relay).await
}

async fn send_mail_with(
    cfg: &MailConfig,
    hello: &str,
    subject: &str,
    body: String,
    extra_roots: &[rustls::pki_types::CertificateDer<'static>],
    timeout: StdDuration,
    internal_relay: bool,
) -> Result<(), MailError> {
    use lettre::message::header::ContentType;
    use lettre::message::Mailbox;
    use lettre::transport::smtp::authentication::Credentials;
    use lettre::transport::smtp::client::Tls;
    use lettre::transport::smtp::extension::ClientId;
    use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

    // lettre takes the process's provider (compiled with none of its own);
    // idempotent, and a test process has installed nothing.
    occam_shared::tls_provider::install_process_default();
    let mailbox = |a: &str| a.parse::<Mailbox>().map_err(|e| MailError::new("config", e));
    let mut message = Message::builder()
        .from(mailbox(&cfg.from)?)
        .subject(subject)
        .date_now()
        .message_id(Some(format!("<{}@occam-bulletin-watch>", Uuid::new_v4().simple())))
        .header(ContentType::TEXT_PLAIN);
    for to in &cfg.recipients {
        message = message.to(mailbox(to)?);
    }
    let message = message.body(body).map_err(|e| MailError::new("config", e))?;
    // The TLS session verifies the NAME (`params`); the TCP connection goes
    // to the one address resolved and checked here, so lettre resolves
    // nothing and a second answer of the resolver cannot differ.
    let address = resolved_relay(&cfg.host, cfg.port, internal_relay, timeout).await?;
    let params = tls_parameters(&cfg.host, extra_roots)?;
    let tls = if cfg.tls == "implicit" { Tls::Wrapper(params) } else { Tls::Required(params) };
    let mut builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(address.to_string())
        .port(cfg.port)
        .tls(tls)
        .timeout(Some(timeout))
        .hello_name(ClientId::Domain(hello.to_owned()));
    if let Some((user, password)) = &cfg.login {
        builder = builder.credentials(Credentials::new(user.clone(), password.to_string()));
    }
    let transport = builder.build::<Tokio1Executor>();
    match tokio::time::timeout(timeout + StdDuration::from_secs(5), transport.send(message)).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(MailError::new(kind_of(&e), &e)),
        Err(_) => Err(MailError::new("connect", "the SMTP conversation timed out")),
    }
}

// =============================================================================
// The store
// =============================================================================

/// The settings in force, `None` when none was ever written.
///
/// # Errors
/// The database's.
pub async fn in_force(db: &sqlx::PgPool) -> Result<Option<StoredSettings>, sqlx::Error> {
    sqlx::query_as(IN_FORCE_SQL).fetch_optional(db).await
}

/// Whether the control plane mails: settings in force and enabled. A read
/// that fails says no (the host's watch then mails: twice is better than
/// never).
pub async fn control_plane_mails(db: &sqlx::PgPool) -> bool {
    match in_force(db).await {
        Ok(s) => s.is_some_and(|s| s.enabled),
        Err(e) => {
            tracing::warn!(error = %e, "bulletin watch mail: the settings could not be read");
            false
        }
    }
}

/// Claim an episode; `None` when it is already claimed.
async fn claim(
    db: &sqlx::PgPool,
    episode: &str,
    kind: &str,
    reasons: &str,
    settings_id: Uuid,
    by: &str,
) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar(CLAIM_SQL)
        .bind(episode)
        .bind(kind)
        .bind(clip(reasons, 1024))
        .bind(settings_id)
        .bind(by)
        .fetch_optional(db)
        .await
}

/// Record what a claimed send became.
async fn record(db: &sqlx::PgPool, send_id: Uuid, outcome: &Result<(), MailError>) {
    let (o, k) = match outcome {
        Ok(()) => ("sent", None),
        Err(e) => ("failed", Some(e.kind)),
    };
    if let Err(e) = sqlx::query(OUTCOME_SQL).bind(send_id).bind(o).bind(k).execute(db).await {
        tracing::error!(error = %e, %send_id, "bulletin watch mail: the outcome was not recorded");
    }
}

/// Open the settings, send, record. The outcome as recorded.
async fn send_claimed(state: &AppState, s: &StoredSettings, send_id: Uuid, subject: &str, body: String) -> Result<(), MailError> {
    let outcome = match open_settings(state, s).await {
        Ok(cfg) => send_mail(&cfg, &hello_name(&state.issuer), subject, body).await,
        Err(e) => Err(e),
    };
    match &outcome {
        Ok(()) => tracing::info!(%send_id, to = s.recipients.len(), "bulletin watch mail: sent"),
        Err(e) => tracing::warn!(%send_id, kind = e.kind, error = %e.message, "bulletin watch mail: not sent"),
    }
    record(&state.db, send_id, &outcome).await;
    outcome
}

/// After a report is stored: decide against the last settled report, claim
/// `report:<sha256>`, send. Nothing when no settings are in force.
///
/// # Errors
/// A database read or claim that failed, said.
pub async fn after_report(state: &AppState, sha: &str) -> Result<(), String> {
    let Some(settings) = in_force(&state.db).await.map_err(|e| e.to_string())?.filter(|s| s.enabled) else {
        return Ok(());
    };
    let (json, received_at): (String, DateTime<Utc>) =
        sqlx::query_as(REPORT_SQL).bind(sha).fetch_one(&state.db).await.map_err(|e| e.to_string())?;
    let report: serde_json::Value = serde_json::from_str(&json).map_err(|e| e.to_string())?;
    let new = ReportFacts::of(&report).ok_or("the stored report has no state")?;
    let earlier: Vec<EarlierReport> = sqlx::query_as(EARLIER_REPORTS_SQL)
        .bind(sha)
        .bind(received_at)
        .bind(SETTLED_HORIZON)
        .fetch_all(&state.db)
        .await
        .map_err(|e| e.to_string())?;
    let d = decide(&new, baseline_of(&earlier).as_ref());
    if d.reasons.is_empty() {
        return Ok(());
    }
    let reasons = d.reasons.join("; ");
    let Some(send_id) = claim(&state.db, &format!("report:{sha}"), "report", &reasons, settings.id, "api-gw")
        .await
        .map_err(|e| e.to_string())?
    else {
        return Ok(());
    };
    let (subject, body) = report_mail(&report, &d.reasons, &d.fresh, cockpit_url(&state.issuer).as_deref());
    let _ = send_claimed(state, &settings, send_id, &subject, body).await;
    Ok(())
}

/// After a report is stored, in the background: the watch's POST is not
/// held by an SMTP conversation.
pub fn spawn_after_report(state: AppState, sha: String) {
    tokio::spawn(async move {
        if let Err(e) = after_report(&state, &sha).await {
            tracing::warn!(error = %e, report_sha256 = %sha, "bulletin watch mail: no decision on the report");
        }
    });
}

/// One lateness check at `now`: when the watch is late, claim the episode's
/// next attempt and send.
///
/// # Errors
/// A database read or claim that failed, said.
pub async fn late_check(state: &AppState, now: DateTime<Utc>) -> Result<(), String> {
    let Some(settings) = in_force(&state.db).await.map_err(|e| e.to_string())?.filter(|s| s.enabled) else {
        return Ok(());
    };
    let newest: Option<(String, DateTime<Utc>, String)> =
        sqlx::query_as(NEWEST_REPORT_SQL).fetch_optional(&state.db).await.map_err(|e| e.to_string())?;
    let Some(key) = lateness(newest.as_ref().map(|(s, at, _)| (s.as_str(), *at)), settings.changed_at, now) else {
        return Ok(());
    };
    let rows: Vec<(String, DateTime<Utc>, bool)> = sqlx::query_as(LATE_ATTEMPTS_SQL)
        .bind(format!("late:{key}:%"))
        .fetch_all(&state.db)
        .await
        .map_err(|e| e.to_string())?;
    let attempts: Vec<(u32, DateTime<Utc>, bool)> =
        rows.iter().filter_map(|(ep, at, sent)| attempt_of(ep).map(|n| (n, *at, *sent))).collect();
    let Some(n) = late_attempt(&attempts, now) else { return Ok(()) };
    let Some(send_id) = claim(&state.db, &format!("late:{key}:{n}"), "late", "no report for more than 26 h", settings.id, "api-gw")
        .await
        .map_err(|e| e.to_string())?
    else {
        return Ok(());
    };
    let state_of = newest.as_ref().and_then(|(_, _, json)| {
        serde_json::from_str::<serde_json::Value>(json).ok().and_then(|v| ReportFacts::of(&v)).map(|f| f.state)
    });
    let (subject, body) = late_mail(
        newest.as_ref().map(|(_, at, _)| (*at, state_of.as_deref().unwrap_or("unknown"))),
        cockpit_url(&state.issuer).as_deref(),
    );
    let _ = send_claimed(state, &settings, send_id, &subject, body).await;
    Ok(())
}

/// Every replica, forever: the lateness check every
/// [`LATE_CHECK_EVERY_SECS`].
pub async fn late_check_forever(state: AppState) {
    loop {
        tokio::time::sleep(StdDuration::from_secs(LATE_CHECK_EVERY_SECS)).await;
        if let Err(e) = late_check(&state, Utc::now()).await {
            tracing::warn!(error = %e, "bulletin watch mail: the lateness check did not run");
        }
    }
}

// =============================================================================
// The handlers
// =============================================================================

const ADMIN_ONLY: &str = "the bulletin watch's mail is the operator's";

fn admin_refusal(identity: &AuthIdentity) -> Option<Response> {
    (!identity.is_admin).then(|| error_response(StatusCode::FORBIDDEN, OccamErrorCode::InsufficientRole, ADMIN_ONLY))
}

/// The last sent and the last failed of the recent outcomes (newest first).
#[must_use]
pub fn last_events(rows: &[(String, String, Option<String>, DateTime<Utc>)]) -> (Option<MailEvent>, Option<MailEvent>) {
    let pick = |outcome: &str| {
        rows.iter()
            .find(|(_, o, _, _)| o == outcome)
            .map(|(kind, _, e, at)| MailEvent { kind: kind.clone(), at: *at, error_kind: e.clone() })
    };
    (pick("sent"), pick("failed"))
}

/// Who sends the watch's mail.
#[must_use]
pub const fn sender(control_plane: bool, host_configured: bool) -> &'static str {
    if control_plane {
        "control_plane"
    } else if host_configured {
        "host"
    } else {
        "none"
    }
}

/// `GET /api/v1/tcb/watch/mail`. Administrators only; 503 when a table
/// cannot be read. Never the password.
async fn view(State(state): State<AppState>, identity: axum::Extension<AuthIdentity>) -> Response {
    if let Some(r) = admin_refusal(&identity) {
        return r;
    }
    let settings = match in_force(&state.db).await {
        Ok(s) => s.filter(|s| s.enabled),
        Err(e) => return crate::rest::read_unavailable("bulletin watch mail settings", &e),
    };
    let rows: Vec<(String, String, Option<String>, DateTime<Utc>)> =
        match sqlx::query_as(RECENT_OUTCOMES_SQL).fetch_all(&state.db).await {
            Ok(r) => r,
            Err(e) => return crate::rest::read_unavailable("bulletin watch mail outcomes", &e),
        };
    let newest: Option<(String, DateTime<Utc>, String)> = match sqlx::query_as(NEWEST_REPORT_SQL).fetch_optional(&state.db).await
    {
        Ok(n) => n,
        Err(e) => return crate::rest::read_unavailable("bulletin watch reports", &e),
    };
    let host_configured = newest
        .as_ref()
        .and_then(|(_, _, json)| serde_json::from_str::<serde_json::Value>(json).ok())
        .and_then(|v| v.pointer("/config/mail/enabled").and_then(serde_json::Value::as_bool))
        .unwrap_or(false);
    let (last_sent, last_failure) = last_events(&rows);
    let v = settings.map_or_else(
        || MailSettingsView {
            configured: false,
            recipients: Vec::new(),
            from: None,
            smtp_host: None,
            smtp_port: None,
            smtp_tls: None,
            smtp_user: None,
            password_set: false,
            changed_at: None,
            changed_by: None,
            sender: sender(false, host_configured).into(),
            last_sent: None,
            last_failure: None,
        },
        |s| MailSettingsView {
            configured: true,
            recipients: s.recipients,
            from: s.mail_from,
            smtp_host: s.smtp_host,
            smtp_port: s.smtp_port.and_then(|p| u16::try_from(p).ok()),
            smtp_tls: s.smtp_tls,
            smtp_user: s.smtp_user,
            password_set: s.password_sealed.is_some(),
            changed_at: Some(s.changed_at),
            changed_by: Some(s.changed_by),
            sender: sender(true, host_configured).into(),
            last_sent: None,
            last_failure: None,
        },
    );
    (StatusCode::OK, Json(MailSettingsView { last_sent, last_failure, ..v })).into_response()
}

/// `PUT /api/v1/tcb/watch/mail`. Administrators only (403). 400 for a body
/// off its shape or a field off its rule, before anything is sealed or
/// written; the password sealed (503 when OKMS refuses); audited first (503
/// without the entry); 200 with the row written.
async fn change(State(state): State<AppState>, identity: axum::Extension<AuthIdentity>, body: Bytes) -> Response {
    if let Some(r) = admin_refusal(&identity) {
        return r;
    }
    let refuse = |m: &str| error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, m);
    let Ok(req) = serde_json::from_slice::<MailSettingsRequest>(&body) else {
        return refuse("not the mail settings (a field missing, unknown or of another type)");
    };
    let previous = match in_force(&state.db).await {
        Ok(p) => p,
        Err(e) => return crate::rest::read_unavailable("bulletin watch mail settings", &e),
    };
    let fate = match settings_problem(&req, previous.as_ref()) {
        Ok(f) => f,
        Err(m) => return refuse(&m),
    };
    let sealed = match fate {
        PasswordFate::Set => {
            let (Some(user), Some(password)) = (req.smtp_user.as_deref(), req.password.as_deref()) else {
                return refuse("password: a password needs a user (smtp_user)");
            };
            let plain = password_plaintext(&req.smtp_host, user, password);
            match occam_shared::tenant_crypto::seal(&*state.kms, state.system_tenant_id, &state.region, &plain).await {
                Ok(b) => Some(b),
                Err(e) => {
                    tracing::error!(error = %e, "bulletin watch mail: the password could not be sealed");
                    return error_response(StatusCode::SERVICE_UNAVAILABLE, OccamErrorCode::KmsUnavailable, "KMS unavailable");
                }
            }
        }
        PasswordFate::Kept => previous.as_ref().and_then(|p| p.password_sealed.clone()),
        PasswordFate::Cleared | PasswordFate::None => None,
    };
    let settings_id = Uuid::new_v4();
    let actor = crate::middleware::auth::audit_actor(Some(&identity.0), identity.tenant_id);
    if state
        .audit_client
        .require(settings_entry(state.system_tenant_id, &actor, settings_id, Some(&req), fate))
        .await
        .is_err()
    {
        return crate::rest::audit_unavailable();
    }
    let written: Result<(Uuid, DateTime<Utc>), _> = sqlx::query_as(INSERT_SQL)
        .bind(settings_id)
        .bind(true)
        .bind(&req.recipients)
        .bind(&req.from)
        .bind(&req.smtp_host)
        .bind(i32::from(req.smtp_port))
        .bind(&req.smtp_tls)
        .bind(req.smtp_user.as_deref())
        .bind(sealed.as_deref())
        .bind(&actor.id)
        .fetch_one(&state.db)
        .await;
    match written {
        Ok((id, changed_at)) => (
            StatusCode::OK,
            Json(MailSettingsReceipt { settings_id: id, changed_at, password_set: sealed.is_some() }),
        )
            .into_response(),
        Err(e) => {
            tracing::error!(error = %e, "bulletin watch mail: the settings were not stored");
            error_response(StatusCode::SERVICE_UNAVAILABLE, OccamErrorCode::KmsUnavailable, "The settings could not be stored")
        }
    }
}

/// `DELETE /api/v1/tcb/watch/mail`: the mail off, the password gone.
/// Administrators only; 204, nothing written when no settings are in force;
/// audited first.
async fn disable(State(state): State<AppState>, identity: axum::Extension<AuthIdentity>) -> Response {
    if let Some(r) = admin_refusal(&identity) {
        return r;
    }
    let previous = match in_force(&state.db).await {
        Ok(p) => p.filter(|p| p.enabled),
        Err(e) => return crate::rest::read_unavailable("bulletin watch mail settings", &e),
    };
    let Some(previous) = previous else { return StatusCode::NO_CONTENT.into_response() };
    let fate = if previous.password_sealed.is_some() { PasswordFate::Cleared } else { PasswordFate::None };
    let settings_id = Uuid::new_v4();
    let actor = crate::middleware::auth::audit_actor(Some(&identity.0), identity.tenant_id);
    if state.audit_client.require(settings_entry(state.system_tenant_id, &actor, settings_id, None, fate)).await.is_err() {
        return crate::rest::audit_unavailable();
    }
    let written = sqlx::query(INSERT_SQL)
        .bind(settings_id)
        .bind(false)
        .bind(Vec::<String>::new())
        .bind(None::<String>)
        .bind(None::<String>)
        .bind(None::<i32>)
        .bind(None::<String>)
        .bind(None::<String>)
        .bind(None::<Vec<u8>>)
        .bind(&actor.id)
        .execute(&state.db)
        .await;
    match written {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => {
            tracing::error!(error = %e, "bulletin watch mail: the settings were not stored");
            error_response(StatusCode::SERVICE_UNAVAILABLE, OccamErrorCode::KmsUnavailable, "The settings could not be stored")
        }
    }
}

/// The test's episode: one a minute, every replica alike.
#[must_use]
pub fn test_episode(now: DateTime<Utc>) -> String {
    format!("test:{}", now.timestamp().div_euclid(60))
}

/// `POST /api/v1/tcb/watch/mail/test`. Administrators only; 409 when no
/// settings are in force; 429 when a test was sent this minute; audited
/// first; 200 with whether the server took it.
async fn test(State(state): State<AppState>, identity: axum::Extension<AuthIdentity>) -> Response {
    if let Some(r) = admin_refusal(&identity) {
        return r;
    }
    let settings = match in_force(&state.db).await {
        Ok(s) => s.filter(|s| s.enabled),
        Err(e) => return crate::rest::read_unavailable("bulletin watch mail settings", &e),
    };
    let Some(settings) = settings else {
        return error_response(StatusCode::CONFLICT, OccamErrorCode::ValidationFailed, "No mail settings are in force");
    };
    let now = Utc::now();
    let episode = test_episode(now);
    let too_soon = || error_response(StatusCode::TOO_MANY_REQUESTS, OccamErrorCode::RateLimited, "One test mail a minute");
    match sqlx::query_scalar::<_, bool>(CLAIMED_SQL).bind(&episode).fetch_one(&state.db).await {
        Ok(true) => return too_soon(),
        Ok(false) => {}
        Err(e) => return crate::rest::read_unavailable("bulletin watch mail sends", &e),
    }
    let actor = crate::middleware::auth::audit_actor(Some(&identity.0), identity.tenant_id);
    if state.audit_client.require(test_entry(state.system_tenant_id, &actor, &settings)).await.is_err() {
        return crate::rest::audit_unavailable();
    }
    let send_id = match claim(&state.db, &episode, "test", "a test requested", settings.id, &actor.id).await {
        Ok(Some(id)) => id,
        Ok(None) => return too_soon(),
        Err(e) => return crate::rest::read_unavailable("bulletin watch mail sends", &e),
    };
    let (subject, body) = test_mail(now, cockpit_url(&state.issuer).as_deref());
    let outcome = send_claimed(&state, &settings, send_id, &subject, body).await;
    (StatusCode::OK, Json(test_outcome(&outcome))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn t(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).expect("a time").with_timezone(&Utc)
    }

    fn req() -> MailSettingsRequest {
        MailSettingsRequest {
            recipients: vec!["security@example.com".into(), "ops+tcb@example.org".into()],
            from: "occam@example.com".into(),
            smtp_host: "smtp.example.com".into(),
            smtp_port: 587,
            smtp_tls: "starttls".into(),
            smtp_user: Some("occam@example.com".into()),
            password: Some("correct horse battery staple".into()),
            clear_password: false,
        }
    }

    fn stored(host: &str, user: Option<&str>, password: bool) -> StoredSettings {
        StoredSettings {
            id: Uuid::from_u128(7),
            enabled: true,
            recipients: vec!["security@example.com".into()],
            mail_from: Some("occam@example.com".into()),
            smtp_host: Some(host.into()),
            smtp_port: Some(587),
            smtp_tls: Some("starttls".into()),
            smtp_user: user.map(str::to_owned),
            password_sealed: password.then(|| vec![1, 2, 3]),
            changed_by: "admin".into(),
            changed_at: t("2026-12-01T10:00:00Z"),
        }
    }

    /// TCB-POSTURE Q9c: the settings as the cockpit sends them are taken,
    /// and the password is set.
    #[test]
    fn the_cockpits_settings_are_taken() {
        assert_eq!(settings_problem(&req(), None), Ok(PasswordFate::Set));
        let mut r = req();
        r.smtp_user = None;
        r.password = None;
        assert_eq!(settings_problem(&r, None), Ok(PasswordFate::None));
    }

    /// TCB-POSTURE Q9c: every field held to its rule before anything is
    /// sealed or written, the tool's and the dashboard's rules alike.
    #[test]
    fn settings_off_their_rules_are_refused() {
        type Mutation = fn(&mut MailSettingsRequest);
        let cases: &[(&str, Mutation)] = &[
            ("no recipient", |r| r.recipients.clear()),
            ("eleven recipients", |r| r.recipients = vec!["a@example.com".into(); 11]),
            ("a recipient with no domain", |r| r.recipients[0] = "security".into()),
            ("a recipient with a header", |r| r.recipients[0] = "a@example.com\r\nBcc: x@evil.test".into()),
            ("a recipient with a display name", |r| r.recipients[0] = "Sec <sec@example.com>".into()),
            ("a recipient with a numeric top domain", |r| r.recipients[0] = "a@10.0.0.1".into()),
            ("a sender that is no address", |r| r.from = "occam".into()),
            ("a host with a scheme", |r| r.smtp_host = "smtp://smtp.example.com".into()),
            ("a host with a port", |r| r.smtp_host = "smtp.example.com:25".into()),
            ("port 0", |r| r.smtp_port = 0),
            ("plain SMTP", |r| r.smtp_tls = "none".into()),
            ("the word tls", |r| r.smtp_tls = "tls".into()),
            ("a user with a space", |r| r.smtp_user = Some("a b".into())),
            ("a password with a new line", |r| r.password = Some("a\nb".into())),
            ("a password too long", |r| r.password = Some("x".repeat(MAX_PASSWORD + 1))),
            ("a password and its clearing", |r| r.clear_password = true),
            ("a user with no password", |r| r.password = None),
            ("a password with no user", |r| r.smtp_user = None),
        ];
        for (what, change) in cases {
            let mut r = req();
            change(&mut r);
            assert!(settings_problem(&r, None).is_err(), "{what} was taken");
        }
    }

    /// The SMTP server of new settings is a public DNS name: an address in
    /// any spelling, a single-label name, `localhost` and the cluster's
    /// service names are refused before anything is sealed or written, so
    /// the test route cannot be pointed at the control plane's own network.
    #[test]
    fn an_smtp_host_that_is_an_address_or_an_internal_name_is_refused() {
        for bad in [
            "10.0.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "0x7f.0.0.1",
            "0177.0.0.1",
            "2130706433",
            "127.1",
            "localhost",
            "LOCALHOST",
            "smtp",
            "mail.localhost",
            "smtp.mail.svc",
            "smtp.mail.svc.cluster.local",
            "SMTP.Mail.SVC.Cluster.Local",
            "kubernetes.default.svc",
            "occam-db-rw.occam.svc.cluster.local",
            "relay.cluster.local",
        ] {
            let mut r = req();
            r.smtp_host = bad.into();
            assert!(smtp_host_problem(bad).is_some(), "{bad} was taken");
            assert!(settings_problem(&r, None).is_err(), "{bad} was taken by the settings");
        }
        for good in ["smtp.example.com", "SMTP.Example.COM", "mail-1.example.co.uk", "mx.xn--p1ai", "smtp.svc.example.com"] {
            let mut r = req();
            r.smtp_host = good.into();
            assert_eq!(smtp_host_problem(good), None, "{good}");
            assert!(settings_problem(&r, None).is_ok(), "{good} was refused by the settings");
        }
    }

    /// A failed test answers its kind and that kind's fixed sentence, never
    /// what the peer said: the text of an SMTP banner, a refused login or a
    /// connection error stays in the log. Each kind has its own sentence,
    /// and the handler answers through `test_outcome` only.
    #[test]
    fn a_failed_test_answers_a_fixed_sentence_never_the_peers_text() {
        let peer = "permanent error (535): 5.7.8 internal-relay-7.cluster.local says no";
        for kind in ERROR_KINDS {
            let v = test_outcome(&Err(MailError::new(kind, peer)));
            assert!(!v.sent);
            assert_eq!(v.error_kind.as_deref(), Some(kind));
            assert_eq!(v.message.as_deref(), Some(failure_sentence(kind)));
            let body = serde_json::to_string(&v).expect("a body");
            assert!(!body.contains("535") && !body.contains("internal-relay"), "{body}");
        }
        let sentences: std::collections::BTreeSet<&str> = ERROR_KINDS.iter().map(|k| failure_sentence(k)).collect();
        assert_eq!(sentences.len(), ERROR_KINDS.len(), "a sentence per kind");
        assert!(!sentences.contains(failure_sentence("anything else")));
        let sent = test_outcome(&Ok(()));
        assert!(sent.sent && sent.error_kind.is_none() && sent.message.is_none());
        let src = include_str!("tcb_watch_mail.rs");
        let handlers = &src[..src.find("mod tests {").expect("the tests")];
        assert!(handlers.contains("(StatusCode::OK, Json(test_outcome(&outcome))).into_response()"));
        assert!(!handlers.contains("message: Some(e.message)"), "the peer's text answered");
    }

    /// TCB-POSTURE Q9c: the stored password is kept for the same host and
    /// user only; another host or user without a new password is refused,
    /// so a stored password never goes to another server.
    #[test]
    fn a_stored_password_follows_its_host_and_user_only() {
        let prev = stored("smtp.example.com", Some("occam@example.com"), true);
        let mut r = req();
        r.password = None;
        assert_eq!(settings_problem(&r, Some(&prev)), Ok(PasswordFate::Kept));
        r.recipients = vec!["other@example.net".into()];
        assert_eq!(settings_problem(&r, Some(&prev)), Ok(PasswordFate::Kept), "recipients alone change");
        r.smtp_host = "smtp.evil.test".into();
        assert!(settings_problem(&r, Some(&prev)).is_err(), "another host kept the password");
        let mut r = req();
        r.password = None;
        r.smtp_user = Some("someone@example.com".into());
        assert!(settings_problem(&r, Some(&prev)).is_err(), "another user kept the password");
        let mut r = req();
        r.password = None;
        r.smtp_user = None;
        r.clear_password = true;
        assert_eq!(settings_problem(&r, Some(&prev)), Ok(PasswordFate::Cleared));
        let mut off = prev;
        off.enabled = false;
        let mut r = req();
        r.password = None;
        assert!(settings_problem(&r, Some(&off)).is_err(), "a password of disabled settings came back");
    }

    /// TCB-POSTURE Q9c: the sealed text names its purpose, its host and its
    /// user; opened for another, or another ciphertext's text, it gives
    /// nothing.
    #[test]
    fn the_sealed_password_is_bound_to_its_host_and_user() {
        let p = password_plaintext("smtp.example.com", "occam@example.com", "s3cret pass");
        assert_eq!(
            password_from_plaintext(&p, "smtp.example.com", "occam@example.com").as_deref().map(String::as_str),
            Some("s3cret pass")
        );
        assert!(password_from_plaintext(&p, "smtp.evil.test", "occam@example.com").is_none());
        assert!(password_from_plaintext(&p, "smtp.example.com", "other@example.com").is_none());
        assert!(password_from_plaintext(&p, "smtp.example.co", "m\0occam@example.com").is_none());
        assert!(password_from_plaintext(&[7u8; 32], "smtp.example.com", "occam@example.com").is_none(), "a data key");
        assert!(password_from_plaintext(b"tcb_watch_report:abc", "smtp.example.com", "occam@example.com").is_none());
    }

    /// TCB-POSTURE Q9c: sealed through the system tenant's key and opened
    /// back; another tenant's key opens nothing.
    #[tokio::test]
    async fn the_password_is_sealed_under_the_system_tenants_key() {
        let kms = occam_shared::kms_client::EncryptingMockKmsClient::new();
        let system = occam_shared::SYSTEM_TENANT_ID;
        let plain = password_plaintext("smtp.example.com", "u", "pw");
        let blob = occam_shared::tenant_crypto::seal(&kms, system, "eu-west-gra", &plain).await.expect("sealed");
        assert!(!blob.windows(2).any(|w| w == b"pw"), "the password in clear in the blob");
        let opened = occam_shared::tenant_crypto::open(&kms, system, "eu-west-gra", &blob).await.expect("opened");
        assert!(password_from_plaintext(opened.as_bytes(), "smtp.example.com", "u").is_some());
        let other = Uuid::from_u128(0x1111_1111_0000_0000_0000_0000_0000_0001);
        assert!(occam_shared::tenant_crypto::open(&kms, other, "eu-west-gra", &blob).await.is_err());
    }

    /// TCB-POSTURE Q9c: the audit entry masks every address and never
    /// carries the password.
    #[test]
    fn the_settings_entry_masks_and_never_names_the_password() {
        let actor = AuditActor { kind: occam_shared::ActorType::Admin, id: "admin".into() };
        let r = req();
        let e = settings_entry(Uuid::from_u128(1), &actor, Uuid::from_u128(9), Some(&r), PasswordFate::Set);
        assert_eq!((e.tenant_id, e.action), (Uuid::from_u128(1), AuditAction::TcbWatchMailSettingsChanged));
        let d = String::from_utf8(e.details_plaintext).expect("text");
        for secret in ["security@example.com", "ops+tcb@example.org", "occam@example.com", "correct horse", "battery"] {
            assert!(!d.contains(secret), "{secret} in {d}");
        }
        assert!(d.contains("to:s***@example.com,o***@example.org"), "{d}");
        assert!(d.contains("password:set") && d.contains("smtp:smtp.example.com:587"), "{d}");
        let off = settings_entry(Uuid::from_u128(1), &actor, Uuid::from_u128(9), None, PasswordFate::Cleared);
        assert!(String::from_utf8(off.details_plaintext).expect("text").contains("enabled:false password:cleared"));
        let s = stored("smtp.example.com", Some("u"), true);
        let d = String::from_utf8(test_entry(Uuid::from_u128(1), &actor, &s).details_plaintext).expect("text");
        assert!(!d.contains("security@example.com") && d.contains("to:s***@example.com"), "{d}");
    }

    /// TCB-POSTURE Q9c: every handler that changes or sends writes its
    /// entry first: before the INSERT, before the claim.
    #[test]
    fn every_change_and_test_is_audited_first() {
        let src = include_str!("tcb_watch_mail.rs");
        let body = |start: &str, end: &str| {
            let a = src.find(start).expect("the handler");
            &src[a..a + src[a..].find(end).expect("its end")]
        };
        let change = body("async fn change(", "\n}\n");
        assert!(change.find(".require(settings_entry(").expect("entry") < change.find("INSERT_SQL").expect("insert"));
        assert!(change.find("tenant_crypto::seal(").expect("seal") < change.find(".require(").expect("entry"));
        let disable = body("async fn disable(", "\n}\n");
        assert!(disable.find(".require(settings_entry(").expect("entry") < disable.find("INSERT_SQL").expect("insert"));
        let test = body("async fn test(", "\n}\n");
        assert!(test.find(".require(test_entry(").expect("entry") < test.find("claim(&state.db").expect("claim"));
        assert!(test.find(".require(test_entry(").expect("entry") < test.find("send_claimed(").expect("send"));
    }

    fn facts(state: &str, proposals: &[(&str, Option<&str>)]) -> ReportFacts {
        ReportFacts {
            state: state.into(),
            proposals: proposals.iter().map(|(i, d)| ((*i).to_owned(), d.map(str::to_owned))).collect(),
        }
    }

    /// TCB-POSTURE Q9c: a mail when the state turns worse, a proposal
    /// appears or is revised; none on a day like the one before, none when
    /// it turns better, none for an air gap.
    #[test]
    fn the_control_plane_mails_on_a_worse_state_or_a_new_proposal_only() {
        let a = Some("a".repeat(64));
        let b = Some("b".repeat(64));
        let same = facts("proposals_pending", &[("AMD-SB-3059", a.as_deref())]);
        assert_eq!(decide(&same, Some(&same)), Decision::default(), "a day like the one before");
        let d = decide(&facts("degraded", &[("AMD-SB-3059", a.as_deref())]), Some(&same));
        assert_eq!(d.reasons, vec!["state degraded".to_owned()]);
        assert_eq!(decide(&facts("current", &[]), Some(&facts("degraded", &[]))).reasons, Vec::<String>::new(), "better");
        assert_eq!(decide(&facts("disabled_air_gap", &[]), Some(&facts("current", &[]))).reasons, Vec::<String>::new(), "air gap");
        let d = decide(&facts("proposals_pending", &[("AMD-SB-3059", a.as_deref()), ("INTEL-SA-01580", None)]), Some(&same));
        assert_eq!(d.fresh, vec!["INTEL-SA-01580".to_owned()], "a new proposal");
        let d = decide(&facts("proposals_pending", &[("AMD-SB-3059", b.as_deref())]), Some(&same));
        assert_eq!(d.fresh, vec!["AMD-SB-3059".to_owned()], "a revised proposal");
        let old_watch = facts("proposals_pending", &[("AMD-SB-3059", None)]);
        assert_eq!(decide(&old_watch, Some(&same)).reasons, Vec::<String>::new(), "no digest is no revision");
        let first = decide(&facts("proposals_pending", &[("AMD-SB-3059", None)]), None);
        assert_eq!(first.reasons.len(), 2, "the first report: worse than current, and its proposal new");
    }

    /// TCB-POSTURE Q9c: the baseline is the last settled report: a failed
    /// alert is not one, so the next report mails again.
    #[test]
    fn a_failed_alert_is_mailed_again_by_the_next_report() {
        let rep = |state: &str| serde_json::json!({ "state": state, "proposals": [] }).to_string();
        let earlier = vec![(rep("degraded"), true, false), (rep("current"), false, false)];
        assert_eq!(baseline_of(&earlier).map(|f| f.state), Some("current".into()));
        let d = decide(&facts("degraded", &[]), baseline_of(&earlier).as_ref());
        assert_eq!(d.reasons, vec!["state degraded".to_owned()], "the failed alert again");
        let sent = vec![(rep("degraded"), true, true), (rep("current"), false, false)];
        assert_eq!(decide(&facts("degraded", &[]), baseline_of(&sent).as_ref()).reasons, Vec::<String>::new());
        assert_eq!(baseline_of(&[]), None);
    }

    /// TCB-POSTURE Q9c: late past 26 h, once per episode, at most three
    /// attempts an hour apart; `never` only when the settings are older
    /// than 26 h.
    #[test]
    fn lateness_mails_once_per_episode() {
        let now = t("2026-12-03T12:00:00Z");
        let since = t("2026-12-01T00:00:00Z");
        let sha = "c".repeat(64);
        assert_eq!(lateness(Some((&sha, now - Duration::hours(25))), since, now), None);
        assert_eq!(lateness(Some((&sha, now - Duration::hours(27))), since, now), Some(sha.clone()));
        assert_eq!(lateness(None, since, now), Some("never".into()));
        assert_eq!(lateness(None, now - Duration::hours(2), now), None, "settings just written");
        assert_eq!(late_attempt(&[], now), Some(1));
        assert_eq!(late_attempt(&[(1, now - Duration::minutes(10), false)], now), None, "too soon");
        assert_eq!(late_attempt(&[(1, now - Duration::hours(2), false)], now), Some(2));
        assert_eq!(late_attempt(&[(1, now - Duration::hours(2), true)], now), None, "sent once");
        assert_eq!(late_attempt(&[(3, now - Duration::hours(5), false), (2, now - Duration::hours(6), false)], now), None);
        assert_eq!(attempt_of(&format!("late:{sha}:2")), Some(2));
        assert_eq!(attempt_of("late:never:3"), Some(3));
    }

    /// TCB-POSTURE Q9c: the addresses the tool takes, and only those; the
    /// mask the report uses.
    #[test]
    fn addresses_follow_the_tools_rule() {
        for ok in ["a@example.com", "first.last+tag@sub.example.co.uk", "x_y%z@example.museum"] {
            assert!(is_address(ok), "{ok}");
        }
        for bad in ["", "@example.com", "a@", "a@example", "a@example.c", "a b@example.com", "a@-x.com", "a@x.c0m", "é@example.com"] {
            assert!(!is_address(bad), "{bad}");
        }
        assert_eq!(mask_address("security@example.com"), "s***@example.com");
    }

    /// TCB-POSTURE Q9c: the mail lists ids, counts, states and the vendors'
    /// pages derived from ids; the cockpit's address is the deployment's.
    #[test]
    fn the_report_mail_says_why_and_links_the_vendors_pages() {
        let report = serde_json::json!({
            "state": "proposals_pending", "run_at": "2026-12-01T10:05:00Z", "exit_code": 1, "proposals_pending": 2,
            "sources": [{ "name": "amd-index", "answered": 0, "failed": 1, "consecutive_failures": 1,
                          "last_error": { "kind": "http", "http_status": 404, "url": "https://www.amd.com/x" } }],
            "deferred": { "amd_bulletins": 3, "cve_records": 0, "intel_advisories": 0 },
            "proposals": [{ "id": "AMD-SB-3059", "kind": "revision" }, { "id": "INTEL-SA-01580", "kind": "intel" }]
        });
        let cockpit = cockpit_url("https://occam.example.com/api");
        assert_eq!(cockpit.as_deref(), Some("https://occam.example.com/admin/firmware-posture"));
        let (subject, body) = report_mail(&report, &["1 new or revised proposal".into()], &["INTEL-SA-01580".into()], cockpit.as_deref());
        assert_eq!(subject, "[oCCAM bulletin watch] proposals_pending: 2 proposals to review");
        assert!(body.contains("Sent because: 1 new or revised proposal."), "{body}");
        assert!(body.contains("amd-index: 0 answered, 1 failed, 1 runs in a row (last error: http HTTP 404, https://www.amd.com/x)"));
        assert!(body.contains("INTEL-SA-01580 (intel, new or revised): https://www.intel.com/"), "{body}");
        assert!(body.contains("Deferred to the next run: 3 amd bulletins"));
        assert!(body.contains("https://occam.example.com/admin/firmware-posture"));
        assert_eq!(hello_name("https://occam.example.com:8443/api"), "occam.example.com");
        assert_eq!(hello_name("http://x"), "localhost");
        let (s, b) = late_mail(None, None);
        assert!(s.contains("late") && b.contains("has ever reached the control plane"), "{b}");
    }

    /// Both mails name the command the watch's install writes on the host,
    /// read from the tool itself, and never the installed copy's path.
    #[test]
    fn the_mails_name_the_command_the_install_writes() {
        let tool = include_str!("../../../../tools/bulletin-watch.py");
        let command = format!("COMMAND = \"/usr/local/bin/{HOST_COMMAND}\"");
        assert!(tool.lines().any(|line| line == command), "the tool's COMMAND moved");
        let report = serde_json::json!({ "state": "proposals_pending", "proposals_pending": 1,
                                         "proposals": [{ "id": "AMD-SB-3059", "kind": "revision" }] });
        let (_, alert) = report_mail(&report, &[], &[], None);
        let (_, late) = late_mail(None, None);
        for body in [&alert, &late] {
            assert!(body.lines().any(|line| line == "  occam-bulletin-watch status"), "{body}");
            assert!(!body.contains("python3") && !body.contains("/usr/local/lib/occam"), "{body}");
        }
        assert!(
            alert.lines().any(|line| line == "  occam-bulletin-watch propose-diff /var/lib/occam-bulletin-watch/proposals/<ID>.json"),
            "{alert}"
        );
    }

    /// TCB-POSTURE Q9c: who sends, and the last of each outcome.
    #[test]
    fn the_cockpit_names_the_sender_and_the_last_outcomes() {
        assert_eq!(sender(true, true), "control_plane");
        assert_eq!(sender(false, true), "host");
        assert_eq!(sender(false, false), "none");
        let at = t("2026-12-01T10:00:00Z");
        let rows = vec![
            ("late".to_owned(), "failed".to_owned(), Some("auth".to_owned()), at),
            ("test".to_owned(), "sent".to_owned(), None, at - Duration::hours(1)),
        ];
        let (sent, failed) = last_events(&rows);
        assert_eq!(sent.map(|e| e.kind), Some("test".into()));
        assert_eq!(failed.and_then(|e| e.error_kind), Some("auth".into()));
        assert_eq!(test_episode(t("2026-12-01T10:00:59Z")), test_episode(t("2026-12-01T10:00:00Z")));
        assert_ne!(test_episode(t("2026-12-01T10:01:00Z")), test_episode(t("2026-12-01T10:00:59Z")));
    }

    /// TCB-POSTURE Q9c: the three tables are append-only by grant, as the
    /// schema and the service-roles block write them, and the episode's
    /// shape is the schema's.
    #[test]
    fn the_mail_tables_are_append_only_by_grant() {
        let schema = include_str!("../../../database/occam_database.sql");
        for grant in GRANTS {
            assert!(schema.contains(grant), "{grant}");
        }
        for table in ["tcb_watch_mail_settings", "tcb_watch_mail_sends", "tcb_watch_mail_outcomes"] {
            for verb in ["UPDATE", "DELETE"] {
                assert!(!schema.contains(&format!("GRANT SELECT, INSERT, {verb} ON {table}")), "{verb} {table}");
            }
        }
        for kind in ERROR_KINDS {
            assert!(schema.contains(&format!("'{kind}'")), "{kind}");
        }
    }

    /// TCB-POSTURE Q9c: the API document never returns the password: no
    /// response of the four operations names it, and the request's is
    /// write-only.
    #[test]
    fn the_api_document_never_returns_the_password() {
        let doc: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../product-documentation/attestation-service/reference/openapi.json"
        ))
        .expect("the document");
        for (path, verbs) in [("/api/v1/tcb/watch/mail", &["get", "put", "delete"][..]), ("/api/v1/tcb/watch/mail/test", &["post"][..])] {
            for verb in verbs {
                let responses = doc["paths"][path][verb]["responses"].to_string();
                assert!(!responses.contains("\"password\""), "{verb} {path} returns a password");
            }
        }
        let view = doc["components"]["schemas"]["TcbWatchMailView"]["properties"].to_string();
        assert!(!view.contains("\"password\"") && view.contains("password_set"), "{view}");
        assert_eq!(doc["components"]["schemas"]["TcbWatchMailRequest"]["properties"]["password"]["writeOnly"], true);
    }

    /// TCB-POSTURE Q9c: lettre is compiled with no crypto provider and no
    /// TLS stack but rustls, so its rustls configuration is built on the
    /// process's provider, `occam_shared::tls_provider`'s.
    #[test]
    fn lettre_has_no_provider_of_its_own() {
        let manifest = include_str!("../../Cargo.toml");
        let line = manifest.lines().find(|l| l.starts_with("lettre")).expect("lettre");
        assert!(line.contains("default-features = false"), "{line}");
        assert!(line.contains("\"rustls-no-provider\"") && line.contains("\"tokio1-rustls\""), "{line}");
        for feature in ["\"ring\"", "\"aws-lc-rs\"", "native-tls", "boring", "rustls-tls\"", "rustls-native-certs", "rustls-platform-verifier"] {
            assert!(!line.contains(feature), "{feature} in {line}");
        }
    }

    // ---------------------------------------------------------------------
    // A fake SMTP server: the real client's bytes, over a real socket.
    // ---------------------------------------------------------------------

    use std::sync::Arc;
    use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

    /// What the server saw: each line the client sent, `tls:` or `plain:`
    /// before it; the key exchange group of the TLS session.
    #[derive(Debug, Default)]
    struct Seen {
        lines: Vec<String>,
        group: Option<String>,
    }

    enum Next<S> {
        Quit,
        StartTls(S),
    }

    async fn serve<S: AsyncRead + AsyncWrite + Unpin>(s: S, tls: bool, offer_starttls: bool, seen: &mut Seen) -> Next<S> {
        let mut r = BufReader::new(s);
        let mut in_data = false;
        loop {
            let mut line = String::new();
            if r.read_line(&mut line).await.unwrap_or(0) == 0 {
                return Next::Quit;
            }
            let line = line.trim_end_matches(['\r', '\n']).to_owned();
            seen.lines.push(format!("{}:{line}", if tls { "tls" } else { "plain" }));
            let w = r.get_mut();
            if in_data {
                if line == "." {
                    in_data = false;
                    let _ = w.write_all(b"250 queued\r\n").await;
                }
                continue;
            }
            let upper = line.to_ascii_uppercase();
            let answer: &[u8] = if upper.starts_with("EHLO") {
                if offer_starttls && !tls {
                    b"250-localhost\r\n250-STARTTLS\r\n250 AUTH PLAIN LOGIN\r\n"
                } else {
                    b"250-localhost\r\n250 AUTH PLAIN LOGIN\r\n"
                }
            } else if upper == "STARTTLS" && offer_starttls && !tls {
                let _ = w.write_all(b"220 go ahead\r\n").await;
                let _ = w.flush().await;
                return Next::StartTls(r.into_inner());
            } else if upper.starts_with("AUTH PLAIN") {
                b"235 ok\r\n"
            } else if upper.starts_with("MAIL FROM") || upper.starts_with("RCPT TO") || upper.starts_with("RSET") {
                b"250 ok\r\n"
            } else if upper == "DATA" {
                in_data = true;
                b"354 go\r\n"
            } else if upper == "QUIT" {
                let _ = w.write_all(b"221 bye\r\n").await;
                return Next::Quit;
            } else {
                b"502 no\r\n"
            };
            let _ = w.write_all(answer).await;
            let _ = w.flush().await;
        }
    }

    fn localhost_cert() -> (rustls::pki_types::CertificateDer<'static>, Arc<rustls::ServerConfig>) {
        let c = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("a certificate");
        let der = rustls::pki_types::CertificateDer::from(c.cert.der().to_vec());
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(c.signing_key.serialize_der()));
        let config = rustls::ServerConfig::builder_with_provider(occam_shared::tls_provider::shared())
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(vec![der.clone()], key)
            .expect("the server's certificate");
        (der, Arc::new(config))
    }

    /// One connection served: `mode` `starttls`, `implicit` or `plain-only`
    /// (a server that offers no STARTTLS).
    async fn fake_smtp(mode: &'static str, config: Arc<rustls::ServerConfig>) -> (u16, tokio::task::JoinHandle<Seen>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let task = tokio::spawn(async move {
            let mut seen = Seen::default();
            let (tcp, _) = listener.accept().await.expect("a client");
            let acceptor = tokio_rustls::TlsAcceptor::from(config);
            if mode == "implicit" {
                let mut tls = acceptor.accept(tcp).await.expect("a TLS session");
                seen.group = tls.get_ref().1.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name()));
                tls.write_all(b"220 localhost ESMTP\r\n").await.expect("greeting");
                let _ = serve(tls, true, false, &mut seen).await;
                return seen;
            }
            let mut tcp = tcp;
            tcp.write_all(b"220 localhost ESMTP\r\n").await.expect("greeting");
            if let Next::StartTls(tcp) = serve(tcp, false, mode == "starttls", &mut seen).await {
                let tls = acceptor.accept(tcp).await.expect("a TLS session");
                seen.group = tls.get_ref().1.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name()));
                let _ = serve(tls, true, false, &mut seen).await;
            }
            seen
        });
        (port, task)
    }

    fn config(port: u16, tls: &str) -> MailConfig {
        MailConfig {
            recipients: vec!["security@example.com".into()],
            from: "occam@example.com".into(),
            host: "localhost".into(),
            port,
            tls: tls.into(),
            login: Some(("occam@example.com".into(), Zeroizing::new("s3cret".into()))),
        }
    }

    fn auth_line(seen: &Seen) -> Option<String> {
        seen.lines.iter().find(|l| l.to_ascii_uppercase().contains("AUTH PLAIN")).cloned()
    }

    /// TCB-POSTURE Q9c: over STARTTLS the login and the message travel only
    /// after the handshake, the server's name verified, on the hybrid group
    /// `occam_shared::tls_provider` puts first.
    #[tokio::test]
    async fn a_mail_goes_over_starttls_only_after_the_handshake() {
        let (root, server) = localhost_cert();
        let (port, task) = fake_smtp("starttls", server).await;
        let out = send_mail_with(&config(port, "starttls"), "occam.example.com", "subject Q9c", "body\n".into(), &[root], StdDuration::from_secs(10), true).await;
        let seen = task.await.expect("the server");
        assert_eq!(out, Ok(()), "{seen:?}");
        let auth = auth_line(&seen).expect("a login");
        assert!(auth.starts_with("tls:"), "the login in clear: {seen:?}");
        let b64 = auth.rsplit(' ').next().expect("its argument");
        let plain = occam_shared::crypto::base64_standard_decode(b64).expect("base64");
        assert_eq!(plain, b"\0occam@example.com\0s3cret");
        assert!(seen.lines.iter().filter(|l| l.contains("MAIL FROM") || l.contains("Subject:")).all(|l| l.starts_with("tls:")), "{seen:?}");
        assert!(seen.lines.iter().any(|l| l == "tls:Subject: subject Q9c"), "{seen:?}");
        assert!(seen.lines.iter().any(|l| l.starts_with("plain:EHLO occam.example.com")), "{seen:?}");
        assert_eq!(seen.group.as_deref(), Some("X25519MLKEM768"), "{seen:?}");
    }

    /// TCB-POSTURE Q9c: implicit TLS from the first byte.
    #[tokio::test]
    async fn a_mail_goes_over_implicit_tls() {
        let (root, server) = localhost_cert();
        let (port, task) = fake_smtp("implicit", server).await;
        let out = send_mail_with(&config(port, "implicit"), "occam.example.com", "s", "b\n".into(), &[root], StdDuration::from_secs(10), true).await;
        let seen = task.await.expect("the server");
        assert_eq!(out, Ok(()), "{seen:?}");
        assert!(seen.lines.iter().all(|l| l.starts_with("tls:")), "{seen:?}");
    }

    /// TCB-POSTURE Q9c: a server that offers no STARTTLS is refused before
    /// any login or message: plain SMTP is never spoken.
    #[tokio::test]
    async fn a_server_without_starttls_gets_no_login_and_no_message() {
        let (root, server) = localhost_cert();
        let (port, task) = fake_smtp("plain-only", server).await;
        let out = send_mail_with(&config(port, "starttls"), "occam.example.com", "s", "b\n".into(), &[root], StdDuration::from_secs(10), true).await;
        let seen = task.await.expect("the server");
        assert_eq!(out.as_ref().map_err(|e| e.kind), Err("tls"), "{out:?} {seen:?}");
        assert!(auth_line(&seen).is_none(), "a login in clear: {seen:?}");
        assert!(!seen.lines.iter().any(|l| l.contains("MAIL FROM") || l == "plain:DATA"), "{seen:?}");
    }

    /// The SMTP server's name is refused on the addresses it resolves to:
    /// loopback, private, shared, link-local, unspecified and unroutable
    /// ranges, in IPv4, in IPv6 and as an IPv4 address carried in an IPv6
    /// one; one internal address among public ones refuses the name; the
    /// address taken is one of those checked. Only the deployment's
    /// variable, `yes` exactly, admits an internal relay.
    #[test]
    fn a_name_that_resolves_to_an_internal_address_is_refused() {
        let ip = |s: &str| s.parse::<IpAddr>().expect("an address");
        for internal in [
            "127.0.0.1", "127.8.9.10", "10.0.0.1", "10.43.0.10", "172.16.0.1", "172.31.255.254", "192.168.1.1",
            "169.254.169.254", "0.0.0.0", "0.1.2.3", "100.64.0.1", "100.127.255.254", "192.0.0.8", "192.0.2.1",
            "198.51.100.7", "203.0.113.9", "224.0.0.1", "240.0.0.1", "255.255.255.255",
            "::1", "::", "fc00::1", "fd12:3456::1", "fe80::1", "fec0::1", "ff02::1",
            "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::10.0.0.1", "64:ff9b::a00:1", "64:ff9b::7f00:1",
        ] {
            assert!(internal_address(ip(internal)), "{internal} was taken as public");
            assert!(relay_address(&[ip(internal)], false).is_err(), "{internal} was connected to");
            assert!(relay_address(&[ip("9.9.9.9"), ip(internal)], false).is_err(), "{internal} hidden behind a public address");
            assert_eq!(relay_address(&[ip(internal)], true), Ok(ip(internal)), "{internal}: the deployment admitted it");
        }
        for public in [
            "9.9.9.9", "8.8.8.8", "100.63.255.255", "100.128.0.1", "172.15.0.1", "172.32.0.1", "192.0.1.1",
            "169.253.0.1", "2001:4860:4860::8888", "2606:4700:4700::1111", "::ffff:8.8.8.8", "64:ff9b::808:808",
        ] {
            assert!(!internal_address(ip(public)), "{public} was refused");
            assert_eq!(relay_address(&[ip(public)], false), Ok(ip(public)));
        }
        let refused = relay_address(&[ip("10.43.0.10")], false).expect_err("a refusal");
        assert!(refused.contains("internal address (10.43.0.10)") && refused.contains("OCCAM_SMTP_INTERNAL_RELAY=yes"), "{refused}");
        assert!(relay_address(&[], false).is_err() && relay_address(&[], true).is_err(), "no address is no server");
        // The first IPv4 address, else the first: always one of those checked.
        assert_eq!(relay_address(&[ip("2001:4860:4860::8888"), ip("8.8.8.8"), ip("8.8.4.4")], false), Ok(ip("8.8.8.8")));
        assert_eq!(relay_address(&[ip("2001:4860:4860::8888"), ip("2606:4700:4700::1111")], false), Ok(ip("2001:4860:4860::8888")));

        assert!(internal_relay_from(Some("yes")));
        for no in [None, Some(""), Some("no"), Some("true"), Some("1"), Some("YES"), Some("yes ")] {
            assert!(!internal_relay_from(no), "{no:?} admitted an internal relay");
        }
        // The failure is `connect`'s fixed sentence: the address stays in the log.
        let answered = serde_json::to_string(&test_outcome(&Err(MailError::new("connect", &refused)))).expect("a body");
        assert!(!answered.contains("10.43.0.10") && answered.contains(failure_sentence("connect")), "{answered}");

        let src = include_str!("tcb_watch_mail.rs");
        let code = &src[..src.find("mod tests {").expect("the tests")];
        let send = &code[code.find("async fn send_mail_with(").expect("the sender")..];
        let send = &send[..send.find("\n}\n").expect("its end")];
        let resolved = send.find("let address = resolved_relay(&cfg.host, cfg.port, internal_relay, timeout).await?;").expect("resolved once");
        let connected = send.find("builder_dangerous(address.to_string())").expect("the address checked is the one reached");
        assert!(resolved < connected);
        assert!(!send.contains("builder_dangerous(cfg.host"), "the name is resolved a second time by the client");
        assert!(send.contains("let params = tls_parameters(&cfg.host, extra_roots)?;"), "the certificate is verified for the name");
        assert_eq!(code.matches("lookup_host(").count(), 1, "one resolution");
        assert!(code.contains("internal_relay_from(std::env::var(INTERNAL_RELAY_VAR).ok().as_deref())"));
    }

    /// The same on a real socket: with no internal relay admitted, a name
    /// that resolves to this host (`localhost`) gets no connection at all,
    /// and the failure is `connect`; admitted, the same settings send (the
    /// tests above), the certificate still verified for the name.
    #[tokio::test]
    async fn a_server_on_an_internal_address_gets_no_connection() {
        let (root, _server) = localhost_cert();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let out =
            send_mail_with(&config(port, "starttls"), "occam.example.com", "s", "b\n".into(), &[root], StdDuration::from_secs(10), false).await;
        let e = out.expect_err("the mail went to an internal address");
        assert_eq!(e.kind, "connect", "{e:?}");
        assert!(e.message.contains("internal address"), "{e:?}");
        let knocked = tokio::time::timeout(StdDuration::from_millis(300), listener.accept()).await;
        assert!(knocked.is_err(), "a connection was made to the internal address");
    }

    /// TCB-POSTURE Q9c: a certificate that does not chain to the roots is
    /// refused before any login (the server's own root not given).
    #[tokio::test]
    async fn an_unknown_certificate_gets_no_login() {
        let (_root, server) = localhost_cert();
        let (port, task) = fake_smtp("starttls", server).await;
        let out = send_mail_with(&config(port, "starttls"), "occam.example.com", "s", "b\n".into(), &[], StdDuration::from_secs(10), true).await;
        assert!(out.is_err(), "an unknown certificate was taken");
        task.abort();
    }
}

/// The statements against a real PostgreSQL, as `occam_api_gw` on the
/// reference schema: the settings stored and read in force, a claim won
/// once, an outcome, the reports' history and the settled baseline, the
/// lateness attempts; then refused, an UPDATE or DELETE of any of the three
/// tables.
///
/// ```text
/// OCCAM_TEST_DATABASE_URL=postgres://postgres@127.0.0.1:55488/postgres \
///     cargo test -p occam-api-gw --bins -- --ignored tcb_watch_mail::pg_integration
/// ```
#[cfg(test)]
mod pg_integration {
    use super::*;
    use occam_shared::service_identity::Service;
    use occam_shared::service_roles_fixture::{is_permission_denied, test_url, ScratchDb};

    async fn report(admin: &sqlx::PgPool, sha: &str, state: &str, ago_hours: i32, proposals: serde_json::Value) {
        let json = serde_json::json!({ "state": state, "proposals": proposals }).to_string();
        sqlx::query(
            "INSERT INTO tcb_watch_reports (report_sha256, previous_sha256, state, run_at, report_json, reported_by, received_at) \
             VALUES ($1, NULL, $2, NOW(), $3, 'test', NOW() - make_interval(hours => $4))",
        )
        .bind(sha)
        .bind(state)
        .bind(json)
        .bind(ago_hours)
        .execute(admin)
        .await
        .expect("a report");
    }

    /// TCB-POSTURE Q9c: every statement of the module, as `occam_api_gw`.
    ///
    /// To watch it fail: drop a grant of the three tables from the
    /// service-roles block, or break a statement's SQL.
    #[tokio::test]
    #[ignore = "pg_integration: needs OCCAM_TEST_DATABASE_URL (a superuser)"]
    #[allow(clippy::too_many_lines, reason = "one role, the module's statements in order")]
    async fn pg_integration_tcb_posture_q9c_the_mail_statements_run_as_api_gw() {
        let Some(url) = test_url() else { return };
        let db = ScratchDb::new(&url).await;
        let pool = db.pool_as(Service::ApiGw).await;

        assert!(in_force(&pool).await.expect("the settings read").is_none());
        let id = Uuid::new_v4();
        let (written, _): (Uuid, DateTime<Utc>) = sqlx::query_as(INSERT_SQL)
            .bind(id)
            .bind(true)
            .bind(vec!["security@example.com".to_owned()])
            .bind("occam@example.com")
            .bind("smtp.example.com")
            .bind(587_i32)
            .bind("starttls")
            .bind(Some("occam@example.com"))
            .bind(Some(vec![1_u8, 2, 3]))
            .bind("admin")
            .fetch_one(&pool)
            .await
            .expect("the settings written as occam_api_gw");
        assert_eq!(written, id);
        let s = in_force(&pool).await.expect("read").expect("in force");
        assert!(s.enabled && s.password_sealed.is_some() && s.smtp_port == Some(587));
        assert!(control_plane_mails(&pool).await);

        let refused = sqlx::query(INSERT_SQL)
            .bind(Uuid::new_v4())
            .bind(true)
            .bind(Vec::<String>::new())
            .bind(None::<String>)
            .bind(None::<String>)
            .bind(None::<i32>)
            .bind(None::<String>)
            .bind(None::<String>)
            .bind(None::<Vec<u8>>)
            .bind("admin")
            .execute(&pool)
            .await;
        assert!(refused.is_err(), "enabled settings with nothing in them were stored");

        let sha1 = "1".repeat(64);
        let sha2 = "2".repeat(64);
        let sha3 = "3".repeat(64);
        report(&db.admin, &sha1, "current", 50, serde_json::json!([])).await;
        report(&db.admin, &sha2, "degraded", 30, serde_json::json!([])).await;
        report(&db.admin, &sha3, "degraded", 27, serde_json::json!([{ "id": "AMD-SB-3059", "digest": "a" }])).await;

        let first = claim(&pool, &format!("report:{sha2}"), "report", "state degraded", id, "api-gw").await.expect("claim");
        let again = claim(&pool, &format!("report:{sha2}"), "report", "state degraded", id, "api-gw").await.expect("claim");
        assert!(first.is_some() && again.is_none(), "the episode claimed twice");
        record(&pool, first.expect("claimed"), &Err(MailError::new("auth", "535"))).await;
        let bad_episode = claim(&pool, "report:xyz", "report", "", id, "api-gw").await;
        assert!(bad_episode.is_err(), "an episode off its shape");

        let (_, received): (String, DateTime<Utc>) = sqlx::query_as(REPORT_SQL).bind(&sha3).fetch_one(&pool).await.expect("the report");
        let earlier: Vec<EarlierReport> = sqlx::query_as(EARLIER_REPORTS_SQL)
            .bind(&sha3)
            .bind(received)
            .bind(SETTLED_HORIZON)
            .fetch_all(&pool)
            .await
            .expect("the earlier reports");
        assert_eq!(earlier.len(), 2);
        assert!(earlier[0].1 && !earlier[0].2, "the degraded report's alert claimed and failed: {earlier:?}");
        assert_eq!(baseline_of(&earlier).map(|f| f.state), Some("current".into()), "the failed alert is not settled");

        let newest: Option<(String, DateTime<Utc>, String)> = sqlx::query_as(NEWEST_REPORT_SQL).fetch_optional(&pool).await.expect("newest");
        assert_eq!(newest.as_ref().map(|n| n.0.clone()), Some(sha3.clone()));
        let late = claim(&pool, &format!("late:{sha3}:1"), "late", "no report", id, "api-gw").await.expect("claim").expect("won");
        record(&pool, late, &Ok(())).await;
        let rows: Vec<(String, DateTime<Utc>, bool)> =
            sqlx::query_as(LATE_ATTEMPTS_SQL).bind(format!("late:{sha3}:%")).fetch_all(&pool).await.expect("attempts");
        assert_eq!(rows.len(), 1);
        assert!(rows[0].2, "the late mail recorded as sent");

        let test_ep = test_episode(Utc::now());
        assert!(!sqlx::query_scalar::<_, bool>(CLAIMED_SQL).bind(&test_ep).fetch_one(&pool).await.expect("claimed?"));
        claim(&pool, &test_ep, "test", "a test", id, "admin").await.expect("claim").expect("won");
        assert!(sqlx::query_scalar::<_, bool>(CLAIMED_SQL).bind(&test_ep).fetch_one(&pool).await.expect("claimed?"));

        let outcomes: Vec<(String, String, Option<String>, DateTime<Utc>)> =
            sqlx::query_as(RECENT_OUTCOMES_SQL).fetch_all(&pool).await.expect("outcomes");
        let (sent, failed) = last_events(&outcomes);
        assert_eq!(sent.map(|e| e.kind), Some("late".into()));
        assert_eq!(failed.and_then(|e| e.error_kind), Some("auth".into()));

        sqlx::query(INSERT_SQL)
            .bind(Uuid::new_v4())
            .bind(false)
            .bind(Vec::<String>::new())
            .bind(None::<String>)
            .bind(None::<String>)
            .bind(None::<i32>)
            .bind(None::<String>)
            .bind(None::<String>)
            .bind(None::<Vec<u8>>)
            .bind("admin")
            .execute(&pool)
            .await
            .expect("the mail turned off");
        assert!(!control_plane_mails(&pool).await, "the newest row is in force");

        for refused in [
            "UPDATE tcb_watch_mail_settings SET smtp_host = 'smtp.evil.test'",
            "DELETE FROM tcb_watch_mail_settings",
            "UPDATE tcb_watch_mail_sends SET reasons = 'x'",
            "DELETE FROM tcb_watch_mail_sends",
            "UPDATE tcb_watch_mail_outcomes SET outcome = 'sent'",
            "DELETE FROM tcb_watch_mail_outcomes",
        ] {
            let r = sqlx::query(sqlx::AssertSqlSafe(refused)).execute(&pool).await;
            assert!(is_permission_denied(&r), "occam_api_gw ran `{refused}`: {r:?}");
        }
        pool.close().await;
        db.drop().await;
    }
}
