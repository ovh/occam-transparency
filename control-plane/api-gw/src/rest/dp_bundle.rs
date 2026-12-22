//! Where each decision plane's launch bundle is published, recorded here.
//!
//! ```text
//! GET /.well-known/decision-plane-bundle[?measurement=<hex96>]  - public
//! GET /.well-known/decision-plane-bundle?latest=1                 - public
//! GET /api/v1/decision-plane/bundles                              - administrator
//! PUT /api/v1/decision-plane/bundles/:measurement                 - administrator
//! POST /api/v1/decision-plane/bundles/:measurement/supersede      - administrator
//! ```
//!
//! # The deployment's bucket, and a record superseded (2026-11-01)
//!
//! The Fable audit of 2026-11-01 found a record's URL held only to `https`
//! and to its measurement: an administrator could record, once and for
//! ever, any host. A record now names the deployment's bundle bucket only,
//! `OCCAM_DP_BUNDLE_URL_PREFIX` + `/<measurement>/` exactly, the prefix
//! measured into the decision-plane guests beside the release log
//! (`build-decision-plane-initrd.sh --dp-bundle-url-prefix`), so that the
//! bucket a record may name is part of what a Relying Party pins. Without
//! the prefix nothing is recorded. And a record written wrong is no longer
//! wrong for ever: `POST .../supersede` appends a superseding row to
//! `decision_plane_bundle_supersessions` (SELECT and INSERT only, like the
//! records), audited `decision_plane.bundle_superseded` first, with its
//! reason; the newest one is what every route answers, with its time in
//! `superseded_at`. Nothing is updated or deleted: the original row and
//! every supersession stay readable in the database.
//!
//! # Why this exists (2026-10-30, lot TRANSPARENCY)
//!
//! A Relying Party pins one 48-byte value, the SEV-SNP measurement of the
//! decision-plane guests. The launch bundle (`occam.dp_bundle`, published
//! once under Object Lock by `tools/dp-bundle.py publish`) carries the bytes
//! that value is the digest of, so that it can be recomputed. Until this lot
//! the bundle's address was the operator's word in a document; the control
//! plane now records each publication and answers, without a credential,
//! where the bundle of the decision plane in service is.
//!
//! # What a record proves, and what it does not
//!
//! That an administrator recorded this manifest at this address. Not that
//! the bytes are there, nor that they recompute the measurement: that is
//! `occam-dp-bundle fetch` and `verify`, on the Relying Party's machine, with
//! virtee's `sev-snp-measure`. The record is written once (SELECT and INSERT
//! only, by grant): it cannot be pointed at other bytes after it was read.
//!
//! # Which decision plane is in service
//!
//! A guest knows its own measurement once `verifier-svc` has verified its
//! report (`ResultSigner::own_measurement`); every process also reads the
//! measurements the live guests recorded in `decision_plane_signers` (seen
//! in the last `SIGNER_LIVENESS_SECS`). Without `?measurement=`, the public
//! route answers for this guest's own, else for the one live measurement,
//! and 404 when there is none or more than one (a rollout): ask by value.
//!
//! `?latest=1` (2026-11-01, the user's decision: the transparency page is
//! never degraded by the guests' state) answers the newest record whatever
//! is in service, with `in_service` saying whether it is: with the guests
//! stopped and the route on the pods, no measurement is in service, and the
//! page shows the newest bundle amber, saying so. It changes nothing of the
//! answer without it (the 404 a rollout gives stays a 404).
//!
//! The release log's address (`OCCAM_RELEASE_LOG_URL`) is read here too: the
//! discovery document names it, `null` when unset. In the decision-plane
//! guests it is part of the measured `/etc/occam/decision-plane.env`.
//!
//! Written on the workstation on 2026-10-30: built and tested in WSL, not
//! built on the server, not deployed.

use std::sync::OnceLock;

use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use occam_shared::audit_client::AuditEntry;
use occam_shared::{AuditAction, OccamErrorCode};

use crate::middleware::auth::{AuditActor, AuthIdentity};
use crate::rest::error_response;
use crate::AppState;

/// The public route, at the root and under the issuer's path.
pub const BUNDLE_PATH: &str = "/.well-known/decision-plane-bundle";

/// The schema a manifest names: `occam.dp_bundle.SCHEMA`.
pub const SCHEMA: &str = "occam-dp-bundle/v1";
/// The files a bundle carries: `occam.dp_bundle.FILES`, sorted.
pub const FILES: [&str; 3] = ["OVMF.fd", "initrd.img", "vmlinuz"];
/// The longest manifest, in bytes: `occam.dp_bundle.MAX_MANIFEST`.
pub const MAX_MANIFEST: usize = 64 * 1024;
/// The largest file a manifest may name: `occam.dp_bundle.MAX_FILE`.
pub const MAX_FILE: i64 = 1024 * 1024 * 1024;
/// The most vCPUs a launch may name: `occam.dp_bundle.MAX_VCPUS`.
pub const MAX_VCPUS: i64 = 255;
/// The longest command line and vCPU type, in characters.
pub const MAX_CMDLINE: usize = 4096;
/// The longest vCPU type, in characters.
pub const MAX_VCPU_TYPE: usize = 64;
/// The longest URL a record may carry: the column's CHECK.
pub const MAX_URL: usize = 2048;

/// The variable that names the release log, read once.
pub const RELEASE_LOG_VAR: &str = "OCCAM_RELEASE_LOG_URL";

/// The variable that names the deployment's bundle bucket: the prefix every
/// record's URL is under, `<prefix>/<measurement>/`. Measured into the
/// decision-plane guests (Fable audit of 2026-11-01).
pub const BUNDLE_PREFIX_VAR: &str = "OCCAM_DP_BUNDLE_URL_PREFIX";

/// The longest reason a supersession carries, in characters: the column's
/// CHECK.
pub const MAX_REASON: usize = 512;

/// The public answer may be cached a minute: a new decision plane is put in
/// service at a deploy, and its bundle recorded by that deploy.
const PUBLIC_CACHE: &str = "public, max-age=60";

/// A caller who is not an administrator.
const ADMIN_ONLY: &str = concat!(
    "Recording a decision-plane bundle is reserved to an administrator: it is ",
    "the deployment's, served to every tenant and every Relying Party."
);
/// The table could not be read.
const UNREADABLE: &str = "The decision-plane bundles cannot be read now. Retry.";
/// Two records of one measurement at the same moment.
const RACED: &str = concat!(
    "another record of this measurement was stored at the same time: read ",
    "GET /.well-known/decision-plane-bundle?measurement=<hex> and retry"
);

/// The record in force of each measurement: its row, or the newest row that
/// superseded it (2026-11-01), whose time is `superseded_at`.
macro_rules! effective_select {
    () => {
        concat!(
            "SELECT b.measurement, COALESCE(s.manifest, b.manifest) AS manifest, ",
            "COALESCE(s.manifest_sha256, b.manifest_sha256) AS manifest_sha256, ",
            "COALESCE(s.commit, b.commit) AS commit, COALESCE(s.url, b.url) AS url, ",
            "b.recorded_at, s.superseded_at ",
            "FROM decision_plane_bundles b LEFT JOIN LATERAL (",
            "SELECT x.manifest, x.manifest_sha256, x.commit, x.url, x.superseded_at ",
            "FROM decision_plane_bundle_supersessions x WHERE x.measurement = b.measurement ",
            "ORDER BY x.superseded_at DESC LIMIT 1) s ON TRUE "
        )
    };
}
/// Every record, newest first.
const LIST_SQL: &str = concat!(effective_select!(), "ORDER BY b.recorded_at DESC, b.measurement");
/// The newest record in force (`?latest=1`), its supersession applied.
const NEWEST_SQL: &str = concat!(effective_select!(), "ORDER BY b.recorded_at DESC, b.measurement LIMIT 1");
/// One record.
const ONE_SQL: &str = concat!(effective_select!(), "WHERE b.measurement = $1");
/// A supersession: INSERT alone, appended; two at the same microsecond
/// collide on the key and the second is answered 409.
const SUPERSEDE_SQL: &str = concat!(
    "INSERT INTO decision_plane_bundle_supersessions ",
    "(measurement, manifest, manifest_sha256, commit, url, reason, superseded_by) ",
    "VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING superseded_at"
);
/// A record: `ON CONFLICT DO NOTHING`, which needs INSERT only. A conflict
/// returns no row, answered 409.
const INSERT_SQL: &str = concat!(
    "INSERT INTO decision_plane_bundles ",
    "(measurement, manifest, manifest_sha256, commit, url, recorded_by) ",
    "VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING RETURNING recorded_at"
);
/// The measurements the live guests recorded, each once.
const LIVE_SQL: &str = concat!(
    "SELECT DISTINCT lower(measurement) FROM decision_plane_signers ",
    "WHERE measurement IS NOT NULL ",
    "AND last_seen_at > NOW() - ($1::text || ' seconds')::interval ",
    "ORDER BY 1"
);

/// The schema's grant on the table to api-gw's role, as the migration writes
/// it and the tests hold it.
#[cfg(test)]
const GRANTS: [&str; 1] = ["GRANT SELECT,INSERT ON TABLE decision_plane_bundles TO occam_api_gw;"];
/// The supersessions' grant, as the tests hold it.
#[cfg(test)]
const SUPERSESSION_GRANTS: [&str; 1] = ["GRANT SELECT,INSERT ON TABLE decision_plane_bundle_supersessions TO occam_api_gw;"];

/// One recorded bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DecisionPlaneBundle {
    /// The decision plane's SEV-SNP measurement, 96 lowercase hex.
    pub measurement: String,
    /// Where the bundle is published: `<base>/<measurement>/`, https.
    pub url: String,
    /// `manifest.json` as recorded, parsed.
    pub manifest: serde_json::Value,
    /// SHA-256 of `manifest.json`'s bytes as recorded, lowercase hex.
    pub manifest_sha256: String,
    /// The commit the manifest names.
    pub commit: String,
    /// When it was recorded.
    pub recorded_at: DateTime<Utc>,
    /// When the record in force superseded the first one, `null` when the
    /// first one stands (2026-11-01).
    pub superseded_at: Option<DateTime<Utc>>,
}

/// The public answer: a record, and whether it is the decision plane in service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PublicDecisionPlaneBundle {
    /// The decision plane's SEV-SNP measurement, 96 lowercase hex.
    pub measurement: String,
    /// Where the bundle is published: `<base>/<measurement>/`, https.
    pub url: String,
    /// `manifest.json` as recorded, parsed.
    pub manifest: serde_json::Value,
    /// SHA-256 of `manifest.json`'s bytes as recorded, lowercase hex.
    pub manifest_sha256: String,
    /// The commit the manifest names.
    pub commit: String,
    /// When it was recorded.
    pub recorded_at: DateTime<Utc>,
    /// When the record in force superseded the first one, `null` when the
    /// first one stands (2026-11-01).
    pub superseded_at: Option<DateTime<Utc>>,
    /// This guest's own measurement, or one a live guest recorded: this
    /// process's reading, not evidence (the guests' report is).
    pub in_service: bool,
}

/// The answer of `PUT /api/v1/decision-plane/bundles/{measurement}`.
#[derive(Debug, Serialize)]
pub struct RecordBundleResponse {
    /// The record, as the public route now answers it.
    pub bundle: DecisionPlaneBundle,
    /// Whether this request recorded it; `false` when the same manifest at
    /// the same address already was.
    pub created: bool,
}

/// The body of `PUT /api/v1/decision-plane/bundles/{measurement}`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordBundleRequest {
    /// `manifest.json` as published, its text.
    pub manifest_json: String,
    /// Where it is published: `<base>/<measurement>/`, https.
    pub url: String,
}

/// The body of `POST /api/v1/decision-plane/bundles/{measurement}/supersede`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupersedeBundleRequest {
    /// `manifest.json` as published, its text.
    pub manifest_json: String,
    /// Where it is published: `<prefix>/<measurement>/`, https.
    pub url: String,
    /// Why the record in force is superseded: 1 to [`MAX_REASON`]
    /// characters, no control character.
    pub reason: String,
}

/// The answer of `POST /api/v1/decision-plane/bundles/{measurement}/supersede`.
#[derive(Debug, Serialize)]
pub struct SupersedeBundleResponse {
    /// The record now in force, as the public route answers it.
    pub bundle: DecisionPlaneBundle,
}

/// The query of the public route.
#[derive(Debug, Default, Deserialize)]
pub struct BundleQuery {
    /// A decision-plane measurement, 96 hex; absent: the one in service.
    #[serde(default)]
    pub measurement: Option<String>,
    /// `1` or `true`: the newest record, whatever is in service
    /// (2026-11-01); refused beside `measurement`.
    #[serde(default)]
    pub latest: Option<String>,
}

/// A stored row.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
struct BundleRow {
    measurement: String,
    manifest: String,
    manifest_sha256: String,
    commit: String,
    url: String,
    recorded_at: DateTime<Utc>,
    superseded_at: Option<DateTime<Utc>>,
}

impl BundleRow {
    fn record(self) -> DecisionPlaneBundle {
        DecisionPlaneBundle {
            manifest: serde_json::from_str(&self.manifest).unwrap_or(serde_json::Value::Null),
            measurement: self.measurement,
            manifest_sha256: self.manifest_sha256,
            commit: self.commit,
            url: self.url,
            recorded_at: self.recorded_at,
            superseded_at: self.superseded_at,
        }
    }
}

/// A manifest that passed [`manifest_problem`]: what a record keeps of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedManifest {
    /// Its measurement.
    pub measurement: String,
    /// Its commit.
    pub commit: String,
    /// SHA-256 of its bytes, lowercase hex.
    pub sha256: String,
}

/// The public route, at the root.
pub fn public_routes() -> Router<AppState> {
    Router::new().route("/.well-known/decision-plane-bundle", get(public_bundle))
}

/// The same route under the issuer's path, which the discovery document names.
pub fn public_routes_under(prefix: &str) -> Router<AppState> {
    Router::new().route(&format!("{prefix}{BUNDLE_PATH}"), get(public_bundle))
}

/// The administrator's routes, under `/api/v1`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/decision-plane/bundles", get(list_bundles))
        .route("/decision-plane/bundles/{measurement}", put(record_bundle))
        .route("/decision-plane/bundles/{measurement}/supersede", post(supersede_bundle))
}

// =============================================================================
// The rules
// =============================================================================

/// Whether `s` is `n` lowercase hexadecimal characters.
fn lower_hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A measurement named in a path or a query: 96 hex, either case, lowered.
#[must_use]
pub fn parse_measurement(raw: &str) -> Option<String> {
    let lowered = raw.trim().to_ascii_lowercase();
    lower_hex(&lowered, 96).then_some(lowered)
}

/// Why a manifest's text is refused, or what a record keeps of it.
///
/// The rules of `occam.dp_bundle.manifest_problem`, the bundle's one
/// implementation, held to it by one fixture both read
/// (`control-plane/shared/tests/fixtures/dp_bundle_manifest.json`), plus the
/// size `fetch` bounds a manifest to.
///
/// # Errors
///
/// The reason, as text.
pub fn manifest_problem(text: &str) -> Result<CheckedManifest, String> {
    if text.len() > MAX_MANIFEST {
        return Err(format!("the manifest is {} bytes, at most {MAX_MANIFEST}", text.len()));
    }
    let m: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("the manifest is not JSON: {e}"))?;
    let Some(obj) = m.as_object() else {
        return Err(format!("schema None, not {SCHEMA}: the manifest is not a JSON object"));
    };
    if obj.get("schema").and_then(serde_json::Value::as_str) != Some(SCHEMA) {
        return Err(format!("schema {:?}, not {SCHEMA}", obj.get("schema")));
    }
    let measurement = obj.get("measurement").and_then(serde_json::Value::as_str).unwrap_or_default();
    if !lower_hex(measurement, 96) {
        return Err("the measurement is not 96 lowercase hex".to_owned());
    }
    let commit = obj.get("commit").and_then(serde_json::Value::as_str).unwrap_or_default();
    if !lower_hex(commit, 40) {
        return Err("the commit is not 40 lowercase hex".to_owned());
    }
    launch_problem(obj.get("launch"))?;
    files_problem(obj.get("files"))?;
    Ok(CheckedManifest {
        measurement: measurement.to_owned(),
        commit: commit.to_owned(),
        sha256: hex::encode(occam_shared::crypto::sha256(text.as_bytes())),
    })
}

/// Why the manifest's `launch` is refused.
fn launch_problem(launch: Option<&serde_json::Value>) -> Result<(), String> {
    let incomplete = || "the launch is incomplete".to_owned();
    let launch = launch.and_then(serde_json::Value::as_object).ok_or_else(incomplete)?;
    if launch.get("mode").and_then(serde_json::Value::as_str) != Some("snp") {
        return Err(incomplete());
    }
    let vcpus = launch.get("vcpus").and_then(serde_json::Value::as_i64).ok_or_else(incomplete)?;
    if !(1..=MAX_VCPUS).contains(&vcpus) {
        return Err(format!("the launch names {vcpus} vCPUs, 1 to {MAX_VCPUS}"));
    }
    let vcpu_type = launch.get("vcpu_type").and_then(serde_json::Value::as_str).ok_or_else(incomplete)?;
    let cmdline = launch.get("cmdline").and_then(serde_json::Value::as_str).ok_or_else(incomplete)?;
    if cmdline.is_empty() {
        return Err(incomplete());
    }
    // Both go into the command a third party is given to paste.
    if !vcpu_type.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')) || vcpu_type.is_empty() {
        return Err(format!("the launch's vcpu_type {vcpu_type:?} is not letters, digits, '.', '_' and '-'"));
    }
    if cmdline.chars().any(char::is_control) {
        return Err("the launch's cmdline carries a control character".to_owned());
    }
    if vcpu_type.chars().count() > MAX_VCPU_TYPE || cmdline.chars().count() > MAX_CMDLINE {
        return Err(format!(
            "the launch's vcpu_type or cmdline is too long ({MAX_VCPU_TYPE} and {MAX_CMDLINE} characters at most)"
        ));
    }
    Ok(())
}

/// Why the manifest's `files` is refused.
fn files_problem(files: Option<&serde_json::Value>) -> Result<(), String> {
    let Some(files) = files.and_then(serde_json::Value::as_object) else {
        return Err(format!("it lists no files, not {}", FILES.join(", ")));
    };
    let mut names: Vec<&str> = files.keys().map(String::as_str).collect();
    names.sort_unstable();
    if names != FILES {
        return Err(format!("it lists {names:?}, not {}", FILES.join(", ")));
    }
    for (name, f) in files {
        let digest = f.get("sha256").and_then(serde_json::Value::as_str).unwrap_or_default();
        let size = f.get("size").and_then(serde_json::Value::as_i64).unwrap_or(0);
        if !lower_hex(digest, 64) || !(1..=MAX_FILE).contains(&size) {
            return Err(format!("{name}: no digest or no size within {MAX_FILE} bytes"));
        }
    }
    Ok(())
}

/// Why a record's URL is refused: https, at most [`MAX_URL`] characters, no
/// space or control character, ending `/<measurement>/` (where
/// `tools/dp-bundle.py publish` writes the bundle), and exactly
/// `<prefix>/<measurement>/` under the deployment's bundle bucket (Fable
/// audit of 2026-11-01): without a prefix configured, nothing is recorded.
#[must_use]
pub fn url_problem(url: &str, measurement: &str, prefix: Option<&str>) -> Option<String> {
    if !url.starts_with("https://") {
        return Some("the url is not https://".to_owned());
    }
    if url.len() > MAX_URL {
        return Some(format!("the url is {} characters, at most {MAX_URL}", url.len()));
    }
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Some("the url carries a space or a control character".to_owned());
    }
    if !url.ends_with(&format!("/{measurement}/")) {
        return Some(format!("the url must end /{measurement}/, where the bundle of this measurement is published"));
    }
    let Some(prefix) = prefix else {
        return Some(format!(
            "no bundle bucket is configured for this deployment ({BUNDLE_PREFIX_VAR}, measured into the \
             decision plane): a record names the deployment's bucket only, so nothing is recorded"
        ));
    };
    let expected = format!("{}/{measurement}/", prefix.trim_end_matches('/'));
    if url != expected {
        return Some(format!("the url must be {expected}, under the deployment's bundle bucket ({BUNDLE_PREFIX_VAR})"));
    }
    None
}

/// Why a supersession's reason is refused: 1 to [`MAX_REASON`] characters,
/// no control character.
#[must_use]
pub fn reason_problem(reason: &str) -> Option<String> {
    let n = reason.chars().count();
    if n == 0 || n > MAX_REASON {
        return Some(format!("the reason is {n} characters: 1 to {MAX_REASON}"));
    }
    if reason.chars().any(char::is_control) {
        return Some("the reason carries a control character".to_owned());
    }
    None
}

/// What a record does, given the row already stored for its measurement.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// Nothing stored: insert.
    Create,
    /// The same manifest at the same address: nothing to write.
    Unchanged,
    /// Another record, and why.
    Conflict(String),
}

/// What a record does: written once per measurement.
fn decide(existing: Option<&BundleRow>, checked: &CheckedManifest, url: &str) -> Outcome {
    let Some(row) = existing else {
        return Outcome::Create;
    };
    if row.manifest_sha256 == checked.sha256 && row.url == url {
        Outcome::Unchanged
    } else {
        Outcome::Conflict(format!(
            "a bundle is already recorded for this measurement (manifest {}, {}): a record is written once",
            row.manifest_sha256, row.url
        ))
    }
}

/// Why a supersession of `existing` by this manifest at this URL is refused:
/// nothing recorded to supersede (404), or the record in force already
/// names them (409).
fn supersede_refusal(existing: Option<&BundleRow>, checked: &CheckedManifest, url: &str) -> Option<(StatusCode, String)> {
    match existing {
        None => Some((
            StatusCode::NOT_FOUND,
            "no bundle is recorded for this measurement: record it with PUT, nothing is superseded".to_owned(),
        )),
        Some(row) if row.manifest_sha256 == checked.sha256 && row.url == url => Some((
            StatusCode::CONFLICT,
            "the record in force already names this manifest at this url: nothing to supersede".to_owned(),
        )),
        Some(_) => None,
    }
}

/// The `decision_plane.bundle_superseded` entry, filed under the system
/// tenant: the new record, the one it supersedes, and why.
fn supersede_entry(
    system_tenant: Uuid,
    actor: &AuditActor,
    checked: &CheckedManifest,
    url: &str,
    previous: &BundleRow,
    reason: &str,
) -> AuditEntry {
    AuditEntry {
        tenant_id: system_tenant,
        actor: actor.kind.clone(),
        actor_id: actor.id.clone(),
        action: AuditAction::DecisionPlaneBundleSuperseded,
        enclave_id: None,
        details_plaintext: format!(
            "decision_plane_bundle:{} manifest_sha256:{} commit:{} url:{url} supersedes_manifest_sha256:{} \
             supersedes_url:{} reason:{reason}",
            checked.measurement, checked.sha256, checked.commit, previous.manifest_sha256, previous.url
        )
        .into_bytes(),
    }
}

/// The `decision_plane.bundle_recorded` entry, filed under the system tenant.
fn record_entry(system_tenant: Uuid, actor: &AuditActor, checked: &CheckedManifest, url: &str) -> AuditEntry {
    AuditEntry {
        tenant_id: system_tenant,
        actor: actor.kind.clone(),
        actor_id: actor.id.clone(),
        action: AuditAction::DecisionPlaneBundleRecorded,
        enclave_id: None,
        details_plaintext: format!(
            "decision_plane_bundle:{} manifest_sha256:{} commit:{} url:{url}",
            checked.measurement, checked.sha256, checked.commit
        )
        .into_bytes(),
    }
}

// =============================================================================
// The decision plane in service
// =============================================================================

/// What this process knows of the decision plane in service.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InService {
    /// This guest's own measurement, once verified; `None` on a pod.
    pub own: Option<String>,
    /// The measurements live guests recorded, each once, sorted.
    pub live: Vec<String>,
}

impl InService {
    /// The one measurement in service: this guest's, else the one live.
    #[must_use]
    pub fn current(&self) -> Option<&str> {
        if let Some(own) = &self.own {
            return Some(own);
        }
        match self.live.as_slice() {
            [one] => Some(one),
            _ => None,
        }
    }

    /// Whether `measurement` is in service: this guest's, or a live one.
    #[must_use]
    pub fn contains(&self, measurement: &str) -> bool {
        self.own.as_deref() == Some(measurement) || self.live.iter().any(|m| m == measurement)
    }

    /// Every measurement in service, each once, sorted.
    #[must_use]
    pub fn all(&self) -> Vec<String> {
        let mut out = self.live.clone();
        out.extend(self.own.iter().cloned());
        out.sort_unstable();
        out.dedup();
        out
    }
}

/// Read what this process knows of the decision plane in service.
///
/// # Errors
///
/// The database's.
pub async fn in_service(state: &AppState) -> Result<InService, sqlx::Error> {
    let live: Vec<String> = sqlx::query_scalar(LIVE_SQL)
        .bind(crate::result_signer::SIGNER_LIVENESS_SECS.to_string())
        .fetch_all(&state.db)
        .await?;
    Ok(InService {
        own: state.result_signer.own_measurement(),
        live: live.into_iter().filter(|m| lower_hex(m, 96)).collect(),
    })
}

/// The newest record, if any is.
///
/// # Errors
///
/// The database's.
pub async fn newest(state: &AppState) -> Result<Option<DecisionPlaneBundle>, sqlx::Error> {
    let row: Option<BundleRow> = sqlx::query_as(NEWEST_SQL).fetch_optional(&state.db).await?;
    Ok(row.map(BundleRow::record))
}

/// What `?latest=` asks: `false` absent, `true` for `1` or `true`.
///
/// # Errors
///
/// Any other value, refused.
fn latest_of(raw: Option<&str>) -> Result<bool, ()> {
    match raw {
        None => Ok(false),
        Some("1" | "true") => Ok(true),
        Some(_) => Err(()),
    }
}

/// The record of one measurement, if one is.
///
/// # Errors
///
/// The database's.
pub async fn recorded(state: &AppState, measurement: &str) -> Result<Option<DecisionPlaneBundle>, sqlx::Error> {
    let row: Option<BundleRow> = sqlx::query_as(ONE_SQL).bind(measurement).fetch_optional(&state.db).await?;
    Ok(row.map(BundleRow::record))
}

// =============================================================================
// The release log
// =============================================================================

/// Why a release log URL is refused: https, at most [`MAX_URL`] bytes,
/// printable ASCII only (`!` to `~`: no space, no control character, nothing
/// outside ASCII, which a URL percent-encodes). Byte for byte the rule of
/// `build-decision-plane-initrd.sh`'s `release_log_url_value`, so that no
/// value the build measures stops api-gw at its start in the guests (the
/// lot's verification found the shell counting characters and missing
/// U+00A0, which Rust's `is_whitespace` refused).
#[must_use]
pub fn release_log_problem(url: &str) -> Option<String> {
    if !url.starts_with("https://") {
        return Some(format!("{RELEASE_LOG_VAR} is not https://"));
    }
    if url.len() > MAX_URL || url.bytes().any(|b| !(b'!'..=b'~').contains(&b)) {
        return Some(format!("{RELEASE_LOG_VAR}: at most {MAX_URL} bytes, printable ASCII, no space"));
    }
    None
}

/// The release log URL a value of [`RELEASE_LOG_VAR`] gives: `None` unset
/// or empty.
///
/// # Errors
///
/// [`release_log_problem`]'s reason.
pub fn release_log_from(value: Option<&str>) -> Result<Option<String>, String> {
    match value.map(str::trim) {
        None | Some("") => Ok(None),
        Some(url) => release_log_problem(url).map_or_else(|| Ok(Some(url.to_owned())), Err),
    }
}

/// The release log URL of this process, read once from the environment;
/// `main` calls [`release_log_from_env`] first and refuses to start on a
/// malformed value, so `None` here is "not configured".
#[must_use]
pub fn release_log_url() -> Option<&'static str> {
    RELEASE_LOG.get_or_init(|| release_log_from(std::env::var(RELEASE_LOG_VAR).ok().as_deref()).ok().flatten())
        .as_deref()
}

static RELEASE_LOG: OnceLock<Option<String>> = OnceLock::new();

/// Read [`RELEASE_LOG_VAR`] at start.
///
/// # Errors
///
/// [`release_log_problem`]'s reason: `main` stops on it.
pub fn release_log_from_env() -> Result<Option<String>, String> {
    release_log_from(std::env::var(RELEASE_LOG_VAR).ok().as_deref())
}

/// The bundle bucket's prefix a value of [`BUNDLE_PREFIX_VAR`] gives, its
/// trailing `/` removed: `None` unset or empty. The release log's rule
/// (https, at most [`MAX_URL`] bytes, printable ASCII), byte for byte the
/// rule of `build-decision-plane-initrd.sh`'s `dp_bundle_url_prefix_value`,
/// which measures it.
///
/// # Errors
///
/// The reason, naming the variable.
pub fn bundle_prefix_from(value: Option<&str>) -> Result<Option<String>, String> {
    match value.map(str::trim) {
        None | Some("") => Ok(None),
        Some(url) => match release_log_problem(url) {
            Some(_) => Err(format!("{BUNDLE_PREFIX_VAR}: https://, at most {MAX_URL} bytes, printable ASCII, no space")),
            None => Ok(Some(url.trim_end_matches('/').to_owned())),
        },
    }
}

/// Read [`BUNDLE_PREFIX_VAR`] at start.
///
/// # Errors
///
/// [`bundle_prefix_from`]'s reason: `main` stops on it.
pub fn bundle_prefix_from_env() -> Result<Option<String>, String> {
    bundle_prefix_from(std::env::var(BUNDLE_PREFIX_VAR).ok().as_deref())
}

// =============================================================================
// The handlers
// =============================================================================

/// A public error: the API's body, and the CORS pair every public GET sends.
fn public_error(status: StatusCode, code: OccamErrorCode, message: &str) -> Response {
    (
        status,
        crate::jwks::public_cors(),
        Json(occam_shared::ErrorResponse {
            error_code: code,
            message: message.to_owned(),
            request_id: Uuid::new_v4(),
        }),
    )
        .into_response()
}

/// `GET /.well-known/decision-plane-bundle[?measurement=]` - where the
/// launch bundle of a decision plane is, public.
///
/// 200 the record; 400 a measurement that is not 96 hex, a `latest` other
/// than `1` or `true`, or both; 404 nothing recorded for it, or no single
/// measurement in service to answer for (with `?latest=1`: nothing recorded
/// at all); 503 a read that failed.
async fn public_bundle(State(state): State<AppState>, Query(q): Query<BundleQuery>) -> Response {
    let Ok(latest) = latest_of(q.latest.as_deref()) else {
        return public_error(
            StatusCode::BAD_REQUEST,
            OccamErrorCode::ValidationFailed,
            "latest: 1 or true, the newest record whatever is in service",
        );
    };
    if latest && q.measurement.is_some() {
        return public_error(
            StatusCode::BAD_REQUEST,
            OccamErrorCode::ValidationFailed,
            "measurement or latest: one or the other",
        );
    }
    let asked = match q.measurement.as_deref() {
        Some(raw) => match parse_measurement(raw) {
            Some(m) => Some(m),
            None => {
                return public_error(
                    StatusCode::BAD_REQUEST,
                    OccamErrorCode::ValidationFailed,
                    "measurement: 96 hexadecimal characters, the decision plane's SEV-SNP MEASUREMENT",
                )
            }
        },
        None => None,
    };
    let service = match in_service(&state).await {
        Ok(s) => s,
        Err(e) => return unreadable(&e),
    };
    if latest {
        return match newest(&state).await {
            Ok(Some(b)) => public_answer(b, &service),
            Ok(None) => public_error(
                StatusCode::NOT_FOUND,
                OccamErrorCode::ResourceNotFound,
                "no launch bundle is recorded here",
            ),
            Err(e) => unreadable(&e),
        };
    }
    let Some(measurement) = asked.or_else(|| service.current().map(str::to_owned)) else {
        return public_error(
            StatusCode::NOT_FOUND,
            OccamErrorCode::ResourceNotFound,
            &format!(
                "no single decision-plane measurement is known in service here ({} live): ask \
                 ?measurement=<the value you pin>",
                service.live.len()
            ),
        );
    };
    match recorded(&state, &measurement).await {
        Ok(Some(b)) => public_answer(b, &service),
        Ok(None) => public_error(
            StatusCode::NOT_FOUND,
            OccamErrorCode::ResourceNotFound,
            &format!("no launch bundle is recorded for the decision plane {measurement}"),
        ),
        Err(e) => unreadable(&e),
    }
}

/// The public 200: a record, and whether it is in service.
fn public_answer(b: DecisionPlaneBundle, service: &InService) -> Response {
    let body = public_body(b, service);
    (StatusCode::OK, crate::jwks::public_cors(), [(header::CACHE_CONTROL, PUBLIC_CACHE)], Json(body)).into_response()
}

/// A record as the public route answers it.
fn public_body(b: DecisionPlaneBundle, service: &InService) -> PublicDecisionPlaneBundle {
    let in_service = service.contains(&b.measurement);
    PublicDecisionPlaneBundle {
        measurement: b.measurement,
        url: b.url,
        manifest: b.manifest,
        manifest_sha256: b.manifest_sha256,
        commit: b.commit,
        recorded_at: b.recorded_at,
        superseded_at: b.superseded_at,
        in_service,
    }
}

/// The public 503, logged.
fn unreadable(e: &sqlx::Error) -> Response {
    tracing::error!(error = %e, "decision-plane bundle: a table could not be read");
    public_error(StatusCode::SERVICE_UNAVAILABLE, OccamErrorCode::KmsUnavailable, UNREADABLE)
}

/// `GET /api/v1/decision-plane/bundles` - every record, newest first.
/// Administrators only; 503 when the table cannot be read.
async fn list_bundles(State(state): State<AppState>, identity: axum::Extension<AuthIdentity>) -> Response {
    if !identity.is_admin {
        return error_response(StatusCode::FORBIDDEN, OccamErrorCode::InsufficientRole, ADMIN_ONLY);
    }
    let rows: Result<Vec<BundleRow>, _> = sqlx::query_as(LIST_SQL).fetch_all(&state.db).await;
    match rows {
        Ok(rows) => {
            let data: Vec<DecisionPlaneBundle> = rows.into_iter().map(BundleRow::record).collect();
            (StatusCode::OK, Json(serde_json::json!({ "data": data }))).into_response()
        }
        Err(e) => crate::rest::read_unavailable("decision-plane bundles", &e),
    }
}

/// `PUT /api/v1/decision-plane/bundles/{measurement}` - record a
/// publication. Administrators only.
///
/// Checked in this order, each refusal writing nothing: the caller (403),
/// the path, the manifest and the URL (400: a manifest whose measurement is
/// not the path's among them). Then the audit entry, under the system tenant
/// (503 `OCCAM_ERR_016` without it). A measurement is recorded once: the
/// same manifest at the same URL again is 200 `created: false`, anything
/// else 409.
async fn record_bundle(
    State(state): State<AppState>,
    identity: axum::Extension<AuthIdentity>,
    Path(raw): Path<String>,
    Json(req): Json<RecordBundleRequest>,
) -> Response {
    let refuse = |m: &str| error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, m);
    if !identity.is_admin {
        return error_response(StatusCode::FORBIDDEN, OccamErrorCode::InsufficientRole, ADMIN_ONLY);
    }
    let Some(measurement) = parse_measurement(&raw) else {
        return refuse("the path names a decision-plane measurement: 96 hexadecimal characters");
    };
    let checked = match manifest_problem(&req.manifest_json) {
        Ok(c) => c,
        Err(reason) => return refuse(&reason),
    };
    if checked.measurement != measurement {
        return refuse(&format!(
            "the manifest is for {}, the path names {measurement}: record a bundle under its own measurement",
            checked.measurement
        ));
    }
    if let Some(reason) = url_problem(&req.url, &measurement, state.dp_bundle_url_prefix.as_deref()) {
        return refuse(&reason);
    }

    let actor = crate::middleware::auth::audit_actor(Some(&identity.0), identity.tenant_id);
    if state
        .audit_client
        .require(record_entry(state.system_tenant_id, &actor, &checked, &req.url))
        .await
        .is_err()
    {
        return crate::rest::audit_unavailable();
    }

    let existing: Result<Option<BundleRow>, _> =
        sqlx::query_as(ONE_SQL).bind(&measurement).fetch_optional(&state.db).await;
    let existing = match existing {
        Ok(row) => row,
        Err(e) => return crate::rest::read_unavailable("decision-plane bundles", &e),
    };
    match decide(existing.as_ref(), &checked, &req.url) {
        Outcome::Conflict(message) => {
            error_response(StatusCode::CONFLICT, OccamErrorCode::ValidationFailed, &message)
        }
        Outcome::Unchanged => existing.map(BundleRow::record).map_or_else(
            || error_response(StatusCode::CONFLICT, OccamErrorCode::ValidationFailed, RACED),
            |bundle| (StatusCode::OK, Json(RecordBundleResponse { bundle, created: false })).into_response(),
        ),
        Outcome::Create => create(&state, &actor, &checked, &req).await,
    }
}

/// Insert a record nothing collided with.
async fn create(state: &AppState, actor: &AuditActor, checked: &CheckedManifest, req: &RecordBundleRequest) -> Response {
    let inserted: Result<Option<(DateTime<Utc>,)>, _> = sqlx::query_as(INSERT_SQL)
        .bind(&checked.measurement)
        .bind(&req.manifest_json)
        .bind(&checked.sha256)
        .bind(&checked.commit)
        .bind(&req.url)
        .bind(&actor.id)
        .fetch_optional(&state.db)
        .await;
    match inserted {
        Ok(Some((recorded_at,))) => {
            tracing::warn!(
                measurement = %checked.measurement,
                url = %req.url,
                "decision-plane bundle recorded: served by /.well-known/decision-plane-bundle"
            );
            let bundle = BundleRow {
                measurement: checked.measurement.clone(),
                manifest: req.manifest_json.clone(),
                manifest_sha256: checked.sha256.clone(),
                commit: checked.commit.clone(),
                url: req.url.clone(),
                recorded_at,
                superseded_at: None,
            }
            .record();
            (StatusCode::OK, Json(RecordBundleResponse { bundle, created: true })).into_response()
        }
        Ok(None) => error_response(StatusCode::CONFLICT, OccamErrorCode::ValidationFailed, RACED),
        Err(e) => {
            tracing::error!(error = %e, "decision-plane bundle: the record was not stored");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "The record could not be stored",
            )
        }
    }
}

/// `POST /api/v1/decision-plane/bundles/{measurement}/supersede` - replace
/// the record in force by another publication of the same measurement, for
/// a reason (Fable audit of 2026-11-01). Administrators only.
///
/// The rules of a record (403, then 400: the path, the manifest, its
/// measurement, the URL under the deployment's bucket) and a reason. Then
/// the record in force is read (503 when it cannot be, 404 when there is
/// none, 409 when it already names this manifest at this URL), then the
/// `decision_plane.bundle_superseded` entry under the system tenant (503
/// `OCCAM_ERR_016` without it), then the supersession is appended: the
/// first record and every earlier supersession stay in the database.
async fn supersede_bundle(
    State(state): State<AppState>,
    identity: axum::Extension<AuthIdentity>,
    Path(raw): Path<String>,
    Json(req): Json<SupersedeBundleRequest>,
) -> Response {
    let refuse = |m: &str| error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, m);
    if !identity.is_admin {
        return error_response(StatusCode::FORBIDDEN, OccamErrorCode::InsufficientRole, ADMIN_ONLY);
    }
    let Some(measurement) = parse_measurement(&raw) else {
        return refuse("the path names a decision-plane measurement: 96 hexadecimal characters");
    };
    let checked = match manifest_problem(&req.manifest_json) {
        Ok(c) => c,
        Err(reason) => return refuse(&reason),
    };
    if checked.measurement != measurement {
        return refuse(&format!(
            "the manifest is for {}, the path names {measurement}: a record is superseded by a bundle of its own measurement",
            checked.measurement
        ));
    }
    if let Some(reason) = url_problem(&req.url, &measurement, state.dp_bundle_url_prefix.as_deref()) {
        return refuse(&reason);
    }
    if let Some(reason) = reason_problem(&req.reason) {
        return refuse(&reason);
    }
    let existing: Result<Option<BundleRow>, _> =
        sqlx::query_as(ONE_SQL).bind(&measurement).fetch_optional(&state.db).await;
    let existing = match existing {
        Ok(row) => row,
        Err(e) => return crate::rest::read_unavailable("decision-plane bundles", &e),
    };
    if let Some((status, message)) = supersede_refusal(existing.as_ref(), &checked, &req.url) {
        let code = if status == StatusCode::NOT_FOUND { OccamErrorCode::ResourceNotFound } else { OccamErrorCode::ValidationFailed };
        return error_response(status, code, &message);
    }
    let Some(previous) = existing else {
        return error_response(StatusCode::CONFLICT, OccamErrorCode::ValidationFailed, RACED);
    };

    let actor = crate::middleware::auth::audit_actor(Some(&identity.0), identity.tenant_id);
    if state
        .audit_client
        .require(supersede_entry(state.system_tenant_id, &actor, &checked, &req.url, &previous, &req.reason))
        .await
        .is_err()
    {
        return crate::rest::audit_unavailable();
    }

    let inserted: Result<(DateTime<Utc>,), _> = sqlx::query_as(SUPERSEDE_SQL)
        .bind(&checked.measurement)
        .bind(&req.manifest_json)
        .bind(&checked.sha256)
        .bind(&checked.commit)
        .bind(&req.url)
        .bind(&req.reason)
        .bind(&actor.id)
        .fetch_one(&state.db)
        .await;
    match inserted {
        Ok((superseded_at,)) => {
            tracing::warn!(
                measurement = %checked.measurement,
                url = %req.url,
                "decision-plane bundle record superseded: served by /.well-known/decision-plane-bundle"
            );
            let bundle = BundleRow {
                measurement: checked.measurement,
                manifest: req.manifest_json,
                manifest_sha256: checked.sha256,
                commit: checked.commit,
                url: req.url,
                recorded_at: previous.recorded_at,
                superseded_at: Some(superseded_at),
            }
            .record();
            (StatusCode::OK, Json(SupersedeBundleResponse { bundle })).into_response()
        }
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
            error_response(StatusCode::CONFLICT, OccamErrorCode::ValidationFailed, RACED)
        }
        Err(e) => {
            tracing::error!(error = %e, "decision-plane bundle: the supersession was not stored");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "The supersession could not be stored",
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fixture `occam.dp_bundle` reads too.
    fn fixture() -> serde_json::Value {
        serde_json::from_str(include_str!("../../../shared/tests/fixtures/dp_bundle_manifest.json"))
            .expect("the fixture is JSON")
    }

    /// TRANSPARENCY: every accepted manifest of the fixture is accepted, with
    /// its measurement, commit and SHA-256; every refused one refused with
    /// the reason the fixture names.
    #[test]
    fn the_manifest_rules_are_the_fixtures() {
        let f = fixture();
        let accepted = f["accepted"].as_array().expect("accepted");
        assert!(!accepted.is_empty(), "accepted is empty");
        for case in accepted {
            let text = case["text"].as_str().expect("text");
            let checked = manifest_problem(text).unwrap_or_else(|e| panic!("{}: {e}", case["name"]));
            assert_eq!(checked.measurement, case["measurement"].as_str().expect("m"), "{}", case["name"]);
            assert_eq!(checked.commit, case["commit"].as_str().expect("c"), "{}", case["name"]);
            assert_eq!(checked.sha256, case["sha256"].as_str().expect("s"), "{}", case["name"]);
        }
        let refused = f["refused"].as_array().expect("refused");
        assert!(refused.len() >= 15, "{} refused cases", refused.len());
        for case in refused {
            let text = case["text"].as_str().expect("text");
            let needle = case["reason"].as_str().expect("reason");
            match manifest_problem(text) {
                Ok(_) => panic!("{} accepted", case["name"]),
                Err(e) => assert!(e.contains(needle), "{}: {e} lacks {needle}", case["name"]),
            }
        }
    }

    /// TRANSPARENCY: the bounds are the SDK's.
    #[test]
    fn the_bounds_are_the_sdks() {
        let sdk = include_str!("../../../../clients/occam-sdk-python/occam/dp_bundle.py");
        for line in [
            "MAX_MANIFEST = 64 * 1024",
            "MAX_FILE = 1024 * 1024 * 1024",
            "MAX_VCPUS = 255",
            "MAX_CMDLINE = 4096",
            "MAX_VCPU_TYPE = 64",
            "SCHEMA = \"occam-dp-bundle/v1\"",
            "FILES = (\"OVMF.fd\", \"initrd.img\", \"vmlinuz\")",
        ] {
            assert!(sdk.contains(line), "occam.dp_bundle says {line}");
        }
    }

    /// TRANSPARENCY: a URL is https, under its measurement, and one line.
    #[test]
    fn a_url_is_https_and_names_its_measurement() {
        let m = "ab".repeat(48);
        let prefix = Some("https://bucket.s3.gra.io.cloud.ovh.net/decision-plane");
        let good = format!("https://bucket.s3.gra.io.cloud.ovh.net/decision-plane/{m}/");
        assert_eq!(url_problem(&good, &m, prefix), None);
        for (bad, needle) in [
            (format!("http://bucket/decision-plane/{m}/"), "https"),
            (format!("https://bucket/decision-plane/{m}"), "must end"),
            (format!("https://bucket/decision-plane/{}/", "cd".repeat(48)), "must end"),
            (format!("https://bucket/a b/{m}/"), "space"),
            (format!("https://{}/{m}/", "x".repeat(MAX_URL)), "at most"),
        ] {
            let reason = url_problem(&bad, &m, prefix).unwrap_or_else(|| panic!("{bad} accepted"));
            assert!(reason.contains(needle), "{bad}: {reason}");
        }
    }

    /// Fable audit of 2026-11-01: a URL names the deployment's bundle bucket
    /// and nothing else; without a bucket configured nothing is recorded.
    #[test]
    fn a_url_is_held_to_the_deployments_bucket() {
        let m = "ab".repeat(48);
        let prefix = Some("https://occam-storage-eu-west-gra.s3.gra.io.cloud.ovh.net/decision-plane/");
        let good = format!("https://occam-storage-eu-west-gra.s3.gra.io.cloud.ovh.net/decision-plane/{m}/");
        assert_eq!(url_problem(&good, &m, prefix), None, "a trailing / on the prefix changes nothing");
        for bad in [
            format!("https://attacker.example/decision-plane/{m}/"),
            format!("https://occam-storage-eu-west-gra.s3.gra.io.cloud.ovh.net/other/{m}/"),
            format!("https://occam-storage-eu-west-gra.s3.gra.io.cloud.ovh.net/decision-plane/x/{m}/"),
            format!("https://occam-storage-eu-west-gra.s3.gra.io.cloud.ovh.net.attacker.example/decision-plane/{m}/"),
        ] {
            let reason = url_problem(&bad, &m, prefix).unwrap_or_else(|| panic!("{bad} accepted"));
            assert!(reason.contains(BUNDLE_PREFIX_VAR), "{bad}: {reason}");
        }
        let unset = url_problem(&good, &m, None).expect("no bucket configured, refused");
        assert!(unset.contains("no bundle bucket is configured"), "{unset}");
    }

    /// Fable audit of 2026-11-01: the prefix is the release log's rule, its
    /// trailing `/` dropped; unset is none.
    #[test]
    fn the_bundle_prefix_is_https_or_nothing() {
        assert_eq!(bundle_prefix_from(None), Ok(None));
        assert_eq!(bundle_prefix_from(Some(" ")), Ok(None));
        assert_eq!(bundle_prefix_from(Some("https://b/decision-plane/")), Ok(Some("https://b/decision-plane".to_owned())));
        for bad in ["http://b/x", "https://b/a b", "https://b/\u{e9}"] {
            let reason = bundle_prefix_from(Some(bad)).expect_err(bad);
            assert!(reason.contains(BUNDLE_PREFIX_VAR), "{reason}");
        }
        let shell = include_str!("../../../../deployment/snp/build-decision-plane-initrd.sh");
        assert!(shell.contains("OCCAM_DP_BUNDLE_URL_PREFIX=${DP_BUNDLE_URL_PREFIX}"), "measured by the build");
    }

    /// Fable audit of 2026-11-01: a reason is 1 to 512 characters, one line.
    #[test]
    fn a_reason_is_one_line_of_at_most_512_characters() {
        assert_eq!(reason_problem("wrong bucket"), None);
        assert_eq!(reason_problem(&"\u{e9}".repeat(MAX_REASON)), None, "counted in characters");
        assert!(reason_problem("").is_some());
        assert!(reason_problem(&"x".repeat(MAX_REASON + 1)).is_some());
        assert!(reason_problem("a\nb").is_some());
    }

    /// Fable audit of 2026-11-01: a supersession needs a record, and another
    /// manifest or another URL than the one in force; its entry names both.
    #[test]
    fn a_supersession_replaces_a_record_by_another() {
        let checked = CheckedManifest { measurement: "ab".repeat(48), commit: "c".repeat(40), sha256: "1".repeat(64) };
        assert_eq!(supersede_refusal(None, &checked, "https://x/").map(|r| r.0), Some(StatusCode::NOT_FOUND));
        let same = row(&"1".repeat(64), "https://x/");
        assert_eq!(supersede_refusal(Some(&same), &checked, "https://x/").map(|r| r.0), Some(StatusCode::CONFLICT));
        assert_eq!(supersede_refusal(Some(&same), &checked, "https://y/"), None, "another URL");
        assert_eq!(supersede_refusal(Some(&row(&"2".repeat(64), "https://x/")), &checked, "https://x/"), None, "another manifest");
        let actor = AuditActor { kind: occam_shared::ActorType::Admin, id: "op".to_owned() };
        let system = Uuid::new_v4();
        let entry = supersede_entry(system, &actor, &checked, "https://y/", &same, "wrong bucket");
        assert_eq!((entry.tenant_id, entry.action), (system, AuditAction::DecisionPlaneBundleSuperseded));
        let details = String::from_utf8(entry.details_plaintext).expect("utf-8");
        assert_eq!(
            details,
            format!(
                "decision_plane_bundle:{} manifest_sha256:{} commit:{} url:https://y/ supersedes_manifest_sha256:{} \
                 supersedes_url:https://x/ reason:wrong bucket",
                "ab".repeat(48), "1".repeat(64), "c".repeat(40), "1".repeat(64)
            )
        );
    }

    /// TRANSPARENCY: a measurement in a path or a query is 96 hex, lowered.
    #[test]
    fn a_measurement_is_96_hex() {
        let m = "AB".repeat(48);
        assert_eq!(parse_measurement(&m), Some("ab".repeat(48)));
        for bad in ["", &"ab".repeat(47), &format!("{}g", "a".repeat(95)), &"ab".repeat(49)] {
            assert_eq!(parse_measurement(bad), None, "{bad}");
        }
    }

    fn row(sha: &str, url: &str) -> BundleRow {
        BundleRow {
            measurement: "ab".repeat(48),
            manifest: "{}".to_owned(),
            manifest_sha256: sha.to_owned(),
            commit: "c".repeat(40),
            url: url.to_owned(),
            recorded_at: DateTime::<Utc>::from_timestamp(1_790_000_000, 0).expect("a time"),
            superseded_at: None,
        }
    }

    /// TRANSPARENCY: a measurement is recorded once; the same manifest at the
    /// same URL is idempotent, anything else a conflict.
    #[test]
    fn a_record_is_written_once() {
        let checked = CheckedManifest { measurement: "ab".repeat(48), commit: "c".repeat(40), sha256: "1".repeat(64) };
        assert_eq!(decide(None, &checked, "https://x/"), Outcome::Create);
        assert_eq!(decide(Some(&row(&"1".repeat(64), "https://x/")), &checked, "https://x/"), Outcome::Unchanged);
        assert!(matches!(decide(Some(&row(&"2".repeat(64), "https://x/")), &checked, "https://x/"), Outcome::Conflict(_)));
        assert!(matches!(decide(Some(&row(&"1".repeat(64), "https://y/")), &checked, "https://x/"), Outcome::Conflict(_)));
    }

    /// TRANSPARENCY: this guest's own measurement first, else the one live;
    /// none when several are live.
    #[test]
    fn the_decision_plane_in_service_is_this_guest_or_the_one_live() {
        let (a, b) = ("a".repeat(96), "b".repeat(96));
        let pod_one = InService { own: None, live: vec![a.clone()] };
        assert_eq!(pod_one.current(), Some(a.as_str()));
        let rollout = InService { own: None, live: vec![a.clone(), b.clone()] };
        assert_eq!(rollout.current(), None);
        assert!(rollout.contains(&b));
        let guest = InService { own: Some(b.clone()), live: vec![a.clone(), b.clone()] };
        assert_eq!(guest.current(), Some(b.as_str()));
        assert_eq!(guest.all(), vec![a.clone(), b.clone()]);
        assert_eq!(InService::default().current(), None);
        assert!(!InService { own: Some(a), live: vec![] }.contains(&b));
    }

    /// TRANSPARENCY: the entry names the record under the system tenant.
    #[test]
    fn the_entry_names_the_record_under_the_system_tenant() {
        let system = Uuid::new_v4();
        let actor = AuditActor { kind: occam_shared::ActorType::Admin, id: "op".to_owned() };
        let checked = CheckedManifest { measurement: "ab".repeat(48), commit: "c".repeat(40), sha256: "1".repeat(64) };
        let entry = record_entry(system, &actor, &checked, "https://x/");
        assert_eq!(entry.tenant_id, system);
        assert_eq!(entry.action, AuditAction::DecisionPlaneBundleRecorded);
        let details = String::from_utf8(entry.details_plaintext).expect("utf-8");
        assert_eq!(
            details,
            format!("decision_plane_bundle:{} manifest_sha256:{} commit:{} url:https://x/", "ab".repeat(48), "1".repeat(64), "c".repeat(40))
        );
    }

    /// TRANSPARENCY: the release log is https or nothing.
    #[test]
    fn the_release_log_is_https_or_nothing() {
        assert_eq!(release_log_from(None), Ok(None));
        assert_eq!(release_log_from(Some("  ")), Ok(None));
        assert_eq!(
            release_log_from(Some("https://occam-storage-eu-west-gra.s3.gra.io.cloud.ovh.net/release-log/")),
            Ok(Some("https://occam-storage-eu-west-gra.s3.gra.io.cloud.ovh.net/release-log/".to_owned()))
        );
        assert!(release_log_from(Some("http://x")).is_err());
        assert!(release_log_from(Some("https://a b")).is_err());
        // Printable ASCII only, counted in bytes: the build's own rule.
        assert!(release_log_from(Some("https://x/a\u{a0}b")).is_err(), "U+00A0");
        assert!(release_log_from(Some("https://x/\u{e9}")).is_err(), "outside ASCII");
        assert!(release_log_from(Some("https://x/a\u{7f}")).is_err(), "DEL");
        let at = format!("https://{}", "x".repeat(MAX_URL - 8));
        assert_eq!(release_log_from(Some(&at)), Ok(Some(at.clone())));
        assert!(release_log_from(Some(&format!("{at}x"))).is_err(), "one byte over");
        // The shell's reader is these rules: its test runs the same values.
        let shell = include_str!("../../../../deployment/snp/build-decision-plane-initrd.sh");
        assert!(shell.contains("LC_ALL=C grep -q '[^!-~]'"), "the build refuses what is not printable ASCII");
    }

    /// TRANSPARENCY: no upsert, no DELETE, and the schema grants SELECT and
    /// INSERT alone.
    #[test]
    fn the_statements_need_no_more_than_the_grant() {
        assert!(INSERT_SQL.contains("ON CONFLICT DO NOTHING"));
        assert!(!INSERT_SQL.contains("DO UPDATE"));
        let schema = occam_shared::schema_fixture::SCHEMA;
        let granted: Vec<&str> = schema
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with("GRANT") && l.contains(" ON TABLE decision_plane_bundles "))
            .collect();
        // S-DBROLES: api-gw's own role alone, SELECT and INSERT, no more.
        assert_eq!(granted, GRANTS, "exactly this grant: no UPDATE, no DELETE");
        assert!(LIVE_SQL.contains("last_seen_at > NOW()"));
        // The supersessions: appended, never updated or deleted (2026-11-01).
        assert!(SUPERSEDE_SQL.starts_with("INSERT INTO decision_plane_bundle_supersessions"));
        assert!(!SUPERSEDE_SQL.contains("ON CONFLICT"));
        let superseding: Vec<&str> = schema
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with("GRANT") && l.contains(" ON TABLE decision_plane_bundle_supersessions "))
            .collect();
        assert_eq!(superseding, SUPERSESSION_GRANTS, "exactly this grant: no UPDATE, no DELETE");
        // The record in force is the newest supersession, else the record.
        for sql in [ONE_SQL, LIST_SQL] {
            assert!(sql.contains("ORDER BY x.superseded_at DESC LIMIT 1) s ON TRUE"), "{sql}");
            assert!(sql.contains("COALESCE(s.url, b.url) AS url"), "{sql}");
            assert!(sql.contains("COALESCE(s.manifest_sha256, b.manifest_sha256) AS manifest_sha256"), "{sql}");
        }
    }
}

/// The handlers, driven with no database: who is refused, in which order,
/// and that nothing is read before the audit entry is stored.
#[cfg(test)]
mod handler_tests {
    use super::*;
    use crate::middleware::auth::ActorKind;
    use crate::rest::mrenclaves::test_state::{status_and_code, with_audit};
    use occam_shared::audit_client::AuditClient;

    fn caller(is_admin: bool) -> axum::Extension<AuthIdentity> {
        axum::Extension(AuthIdentity {
            tenant_id: Uuid::nil(),
            actor: ActorKind::Human { subject: "op".to_owned(), client: false },
            is_admin,
        })
    }

    fn good() -> (String, RecordBundleRequest) {
        let f: serde_json::Value =
            serde_json::from_str(include_str!("../../../shared/tests/fixtures/dp_bundle_manifest.json")).expect("json");
        let case = &f["accepted"][0];
        let m = case["measurement"].as_str().expect("m").to_owned();
        let req = RecordBundleRequest {
            manifest_json: case["text"].as_str().expect("t").to_owned(),
            url: format!("https://bucket.example/decision-plane/{m}/"),
        };
        (m, req)
    }

    /// The test state, under the bucket `good()` names.
    fn state_for(audit: AuditClient) -> AppState {
        let mut state = with_audit(audit);
        state.dp_bundle_url_prefix = Some("https://bucket.example/decision-plane".to_owned());
        state
    }

    async fn record(audit: AuditClient, is_admin: bool, path: String, req: RecordBundleRequest) -> (StatusCode, String) {
        status_and_code(record_bundle(State(state_for(audit)), caller(is_admin), Path(path), Json(req)).await).await
    }

    async fn supersede(audit: AuditClient, is_admin: bool, path: String, req: SupersedeBundleRequest) -> (StatusCode, String) {
        status_and_code(supersede_bundle(State(state_for(audit)), caller(is_admin), Path(path), Json(req)).await).await
    }

    fn superseding(req: RecordBundleRequest) -> SupersedeBundleRequest {
        SupersedeBundleRequest { manifest_json: req.manifest_json, url: req.url, reason: "wrong bucket".to_owned() }
    }

    /// Fable audit of 2026-11-01: a record under another bucket, or on a
    /// deployment with none configured, is refused 400 before the entry.
    #[tokio::test]
    async fn a_record_outside_the_bucket_is_refused_before_the_entry() {
        let bad = (StatusCode::BAD_REQUEST, "OCCAM_ERR_014".to_owned());
        let (m, mut req) = good();
        req.url = format!("https://attacker.example/decision-plane/{m}/");
        assert_eq!(record(AuditClient::refuse_all(), true, m.clone(), req).await, bad, "another host");
        let (m, req) = good();
        let unset = status_and_code(
            record_bundle(State(with_audit(AuditClient::refuse_all())), caller(true), Path(m), Json(req)).await,
        )
        .await;
        assert_eq!(unset, bad, "no bucket configured");
    }

    /// Fable audit of 2026-11-01: a supersession is the administrator's, its
    /// rules refuse before anything is read, and with them met the record
    /// in force is read (a database the test state cannot reach: 503) before
    /// any entry (a refusing audit client would answer 503 OCCAM_ERR_016).
    #[tokio::test]
    async fn a_supersession_is_the_administrators_and_checked_first() {
        let (m, req) = good();
        assert_eq!(
            supersede(AuditClient::refuse_all(), false, m.clone(), superseding(req)).await,
            (StatusCode::FORBIDDEN, "OCCAM_ERR_004".to_owned())
        );
        let bad = (StatusCode::BAD_REQUEST, "OCCAM_ERR_014".to_owned());
        let (_, req) = good();
        let mut empty = superseding(req);
        empty.reason = String::new();
        assert_eq!(supersede(AuditClient::refuse_all(), true, m.clone(), empty).await, bad, "no reason");
        let (_, mut req) = good();
        req.url = format!("https://attacker.example/decision-plane/{m}/");
        assert_eq!(supersede(AuditClient::refuse_all(), true, m.clone(), superseding(req)).await, bad, "another host");
        let (_, req) = good();
        let (status, code) = supersede(AuditClient::refuse_all(), true, m, superseding(req)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_ne!(code, "OCCAM_ERR_016", "the entry asked before the record in force was read");
    }

    /// TRANSPARENCY: a tenant is refused before anything else.
    #[tokio::test]
    async fn a_tenant_cannot_record_a_bundle() {
        let (m, req) = good();
        assert_eq!(record(AuditClient::refuse_all(), false, m, req).await, (StatusCode::FORBIDDEN, "OCCAM_ERR_004".to_owned()));
    }

    /// TRANSPARENCY: a path, a manifest or a URL refused is a 400 before the
    /// entry (a refusing audit client would answer 503).
    #[tokio::test]
    async fn a_bad_record_is_refused_before_the_entry() {
        let bad = (StatusCode::BAD_REQUEST, "OCCAM_ERR_014".to_owned());
        let (m, req) = good();
        assert_eq!(record(AuditClient::refuse_all(), true, "ab".to_owned(), req).await, bad);
        // A URL under the path's measurement, so that the manifest's own
        // measurement is the one refusal.
        let (_, mut req) = good();
        let other = "cd".repeat(48);
        req.url = format!("https://bucket.example/decision-plane/{other}/");
        assert_eq!(record(AuditClient::refuse_all(), true, other, req).await, bad, "another measurement");
        let (_, mut req) = good();
        req.url = format!("http://bucket.example/decision-plane/{m}/");
        assert_eq!(record(AuditClient::refuse_all(), true, m.clone(), req).await, bad, "http");
        let (_, mut req) = good();
        req.manifest_json = "{}".to_owned();
        assert_eq!(record(AuditClient::refuse_all(), true, m, req).await, bad, "no schema");
    }

    /// TRANSPARENCY: no entry, nothing read: 503 `OCCAM_ERR_016`.
    #[tokio::test]
    async fn a_record_whose_entry_is_refused_touches_nothing() {
        let (m, req) = good();
        assert_eq!(
            record(AuditClient::refuse_all(), true, m, req).await,
            (StatusCode::SERVICE_UNAVAILABLE, "OCCAM_ERR_016".to_owned())
        );
    }

    /// TRANSPARENCY: the control: with the entry stored, the request reaches
    /// the database, which the test state cannot reach.
    #[tokio::test]
    async fn with_the_entry_stored_the_record_reaches_the_database() {
        let (m, req) = good();
        let (status, code) = record(AuditClient::accept_all(), true, m, req).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_ne!(code, "OCCAM_ERR_016");
    }

    /// TRANSPARENCY: the public route refuses a malformed measurement at
    /// once, and answers a read that fails 503, never 404.
    #[tokio::test]
    async fn the_public_route_is_400_or_503_without_a_database() {
        let state = with_audit(AuditClient::accept_all());
        let bad = public_bundle(State(state.clone()), Query(BundleQuery { measurement: Some("zz".to_owned()), latest: None })).await;
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
        assert_eq!(bad.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN).map(axum::http::HeaderValue::as_bytes), Some(&b"*"[..]));
        let unread = public_bundle(State(state), Query(BundleQuery::default())).await;
        assert_eq!(unread.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    /// TRANSPARENCY-HOME: `?latest=` is `1` or `true`, never beside a
    /// measurement, refused before any read; without a database it reaches
    /// the read (503), never a 404.
    #[tokio::test]
    async fn latest_is_1_or_true_alone() {
        let state = with_audit(AuditClient::accept_all());
        for (measurement, latest) in [(None, "yes"), (None, "0"), (None, ""), (Some("ab".repeat(48)), "1")] {
            let r = public_bundle(
                State(state.clone()),
                Query(BundleQuery { measurement: measurement.clone(), latest: Some(latest.to_owned()) }),
            )
            .await;
            assert_eq!(r.status(), StatusCode::BAD_REQUEST, "{measurement:?} {latest}");
            assert_eq!(
                r.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN).map(axum::http::HeaderValue::as_bytes),
                Some(&b"*"[..])
            );
        }
        for latest in ["1", "true"] {
            let r = public_bundle(State(state.clone()), Query(BundleQuery { measurement: None, latest: Some(latest.to_owned()) }))
                .await;
            assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE, "{latest}");
        }
        assert_eq!(latest_of(None), Ok(false));
        assert_eq!(latest_of(Some("1")), Ok(true));
        assert_eq!(latest_of(Some("true")), Ok(true));
        assert_eq!(latest_of(Some("TRUE")), Err(()));
    }

    /// TRANSPARENCY-HOME: the newest record answers `in_service` false when
    /// no guest is live: the page then shows it amber.
    #[test]
    fn the_newest_record_says_whether_it_is_in_service() {
        let m = "ab".repeat(48);
        let b = DecisionPlaneBundle {
            measurement: m.clone(),
            url: format!("https://b/{m}/"),
            manifest: serde_json::Value::Null,
            manifest_sha256: "1".repeat(64),
            commit: "c".repeat(40),
            recorded_at: DateTime::<Utc>::from_timestamp(1_790_000_000, 0).expect("a time"),
            superseded_at: None,
        };
        assert!(!public_body(b.clone(), &InService::default()).in_service, "no guest live");
        assert!(public_body(b.clone(), &InService { own: None, live: vec![m] }).in_service);
        assert!(!public_body(b, &InService { own: None, live: vec!["cd".repeat(48)] }).in_service);
        assert!(NEWEST_SQL.ends_with("ORDER BY b.recorded_at DESC, b.measurement LIMIT 1"));
    }

    /// TRANSPARENCY: the listing is the administrator's.
    #[tokio::test]
    async fn the_listing_is_the_administrators() {
        let state = with_audit(AuditClient::accept_all());
        let (status, code) = status_and_code(list_bundles(State(state), caller(false)).await).await;
        assert_eq!((status, code.as_str()), (StatusCode::FORBIDDEN, "OCCAM_ERR_004"));
    }
}

/// The statements under the table's grant alone, on a real PostgreSQL.
///
/// ```sh
/// OCCAM_TEST_DATABASE_URL=postgres://postgres@<host>:5432/postgres \
///     cargo test -p occam-api-gw --bins -- --ignored dp_bundle::pg_integration
/// ```
#[cfg(test)]
mod pg_integration {
    use super::*;
    use sqlx::postgres::PgPoolOptions;

    const SCHEMA_SQL: &str = occam_shared::schema_fixture::SCHEMA;

    /// The table, its keys and its indexes as the migration builds them.
    fn create_table(name: &str) -> Vec<String> {
        occam_shared::schema_fixture::table_ddl(SCHEMA_SQL, name)
    }

    async fn run(conn: &mut sqlx::PgConnection, statement: &str) {
        sqlx::query(sqlx::AssertSqlSafe(statement)).execute(&mut *conn).await.unwrap_or_else(|e| panic!("{statement}: {e}"));
    }

    /// TRANSPARENCY: pg: the record, its read, the live measurements, under
    /// the grant alone; UPDATE and DELETE refused.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL superuser: set OCCAM_TEST_DATABASE_URL"]
    async fn the_statements_run_under_the_grant_alone() {
        let url = std::env::var("OCCAM_TEST_DATABASE_URL").expect("OCCAM_TEST_DATABASE_URL");
        let scratch = format!("occam_dpb_it_{}", Uuid::new_v4().simple());
        let pool = PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connects");
        let mut conn = pool.acquire().await.expect("a connection");
        run(&mut conn, &format!("CREATE SCHEMA {scratch}")).await;
        run(&mut conn, &format!("SET search_path TO {scratch}")).await;
        for table in ["decision_plane_bundles", "decision_plane_bundle_supersessions", "decision_plane_signers"] {
            for statement in create_table(table) {
                run(&mut conn, &statement).await;
            }
        }
        run(&mut conn, &format!("CREATE ROLE {scratch} NOLOGIN")).await;
        run(&mut conn, &format!("GRANT USAGE ON SCHEMA {scratch} TO {scratch}")).await;
        for grant in GRANTS.iter().chain(SUPERSESSION_GRANTS.iter()) {
            run(&mut conn, &grant.replace("TO occam_api_gw;", &format!("TO {scratch}"))).await;
        }
        run(&mut conn, &format!("GRANT SELECT ON decision_plane_signers TO {scratch}")).await;
        let m = "ab".repeat(48);
        run(
            &mut conn,
            &format!("INSERT INTO decision_plane_signers (kid, evidence, measurement) VALUES ('k1', '{{}}', upper('{m}'))"),
        )
        .await;
        run(&mut conn, &format!("SET ROLE {scratch}")).await;
        let outcome = exercise(&mut conn, &m).await;
        run(&mut conn, "RESET ROLE").await;
        run(&mut conn, &format!("DROP SCHEMA {scratch} CASCADE")).await;
        run(&mut conn, &format!("DROP OWNED BY {scratch}")).await;
        run(&mut conn, &format!("DROP ROLE {scratch}")).await;
        outcome.expect("every statement ran under the grant, and the forbidden ones did not");
    }

    async fn exercise(conn: &mut sqlx::PgConnection, m: &str) -> Result<(), String> {
        let insert = |sha: &'static str| {
            sqlx::query_as::<_, (DateTime<Utc>,)>(INSERT_SQL)
                .bind(m.to_owned())
                .bind("{\"schema\": \"x\"}")
                .bind(sha.repeat(64))
                .bind("c".repeat(40))
                .bind(format!("https://b/{m}/"))
                .bind("op")
        };
        let first = insert("1").fetch_optional(&mut *conn).await.map_err(|e| format!("insert: {e}"))?;
        let again = insert("2").fetch_optional(&mut *conn).await.map_err(|e| format!("insert again: {e}"))?;
        if first.is_none() || again.is_some() {
            return Err(format!("insert answered {first:?}, then {again:?}"));
        }
        let one: Option<BundleRow> =
            sqlx::query_as(ONE_SQL).bind(m).fetch_optional(&mut *conn).await.map_err(|e| format!("one: {e}"))?;
        let listed: Vec<BundleRow> = sqlx::query_as(LIST_SQL).fetch_all(&mut *conn).await.map_err(|e| format!("list: {e}"))?;
        let newest: Option<BundleRow> =
            sqlx::query_as(NEWEST_SQL).fetch_optional(&mut *conn).await.map_err(|e| format!("newest: {e}"))?;
        if newest.map(|r| r.measurement) != Some(m.to_owned()) {
            return Err("the newest record was not read back".to_owned());
        }
        if one.map(|r| r.manifest_sha256) != Some("1".repeat(64)) || listed.len() != 1 {
            return Err("the record was not read back".to_owned());
        }
        // A supersession, appended under the grant alone, is the record in
        // force; the first row stays (2026-11-01).
        let superseded: (DateTime<Utc>,) = sqlx::query_as(SUPERSEDE_SQL)
            .bind(m)
            .bind("{\"schema\": \"y\"}")
            .bind("3".repeat(64))
            .bind("d".repeat(40))
            .bind(format!("https://c/{m}/"))
            .bind("wrong bucket")
            .bind("op")
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| format!("supersede: {e}"))?;
        let now: Option<BundleRow> =
            sqlx::query_as(ONE_SQL).bind(m).fetch_optional(&mut *conn).await.map_err(|e| format!("one again: {e}"))?;
        let now = now.ok_or("the record vanished")?;
        if now.manifest_sha256 != "3".repeat(64)
            || now.url != format!("https://c/{m}/")
            || now.commit != "d".repeat(40)
            || now.superseded_at != Some(superseded.0)
        {
            return Err(format!("the supersession is not the record in force: {now:?}"));
        }
        let first: (String,) = sqlx::query_as("SELECT manifest_sha256 FROM decision_plane_bundles WHERE measurement = $1")
            .bind(m)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| format!("first: {e}"))?;
        if first.0 != "1".repeat(64) {
            return Err("the first record was changed".to_owned());
        }
        for forbidden in [
            "UPDATE decision_plane_bundle_supersessions SET url = 'https://x/'",
            "DELETE FROM decision_plane_bundle_supersessions",
        ] {
            match sqlx::query(forbidden).execute(&mut *conn).await {
                Err(e) if e.to_string().contains("permission denied") => {}
                other => return Err(format!("{forbidden}: {other:?}, not a permission error")),
            }
        }
        let live: Vec<String> = sqlx::query_scalar(LIVE_SQL)
            .bind(crate::result_signer::SIGNER_LIVENESS_SECS.to_string())
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| format!("live: {e}"))?;
        if live != [m.to_owned()] {
            return Err(format!("live: {live:?}"));
        }
        for forbidden in ["UPDATE decision_plane_bundles SET url = 'https://x/'", "DELETE FROM decision_plane_bundles"] {
            match sqlx::query(forbidden).execute(&mut *conn).await {
                Err(e) if e.to_string().contains("permission denied") => {}
                other => return Err(format!("{forbidden}: {other:?}, not a permission error")),
            }
        }
        Ok(())
    }
}
