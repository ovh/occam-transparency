//! The bulletins the watch read, their exposure and their workflow
//! (TCB-POSTURE Q9d, 2026-12-01; docs/specs/tcb-posture.md section 7.11).
//!
//! The watch (`tools/bulletin-watch.py`) posts one structured record per
//! bulletin that names SEV-SNP or TDX (`occam-tcb-bulletin-record/v1`,
//! fields only, each held here to its shape before anything is written),
//! `POST /api/v1/tcb/watch/bulletins`, audited `tcb_watch.bulletins_reported`
//! first and stored append-only in `tcb_bulletin_records`, keyed by the
//! SHA-256 of the record's canonical bytes (as this module re-serialises it).
//!
//! `GET /api/v1/tcb/vulnerabilities` answers, per bulletin, its newest record,
//! its exposure, the action it calls for and its workflow status. The
//! exposure is computed on every read and never stored: each live enclave's
//! newest passing record, its SEV-SNP levels (the stored token's
//! `cpu_claims.snp_tcb`, read by `tcb_posture::snp_tcb_of`) and generation
//! (its posture's), judged by `occam_shared::tcb_baseline::snp_posture`
//! against a baseline of that one bulletin built from the record's values:
//! the one judging function, never a second. An Intel advisory is read from
//! the posture verifier-svc already computed, which judges every Intel entry
//! of the baseline like an AMD one since TDX-POSTURE (2026-12-01); one the
//! baseline does not hold is vulnerable where Intel's standard TCB info lists
//! it against the TD's level (`cpu_claims.intel_tcb.level.advisory_ids`),
//! unknown otherwise. Information only: nothing here refuses anything.
//! Blocking stays the policy modes of P8 against the baseline compiled into
//! the decision plane.
//!
//! The workflow (`new`, `on_hold`, `archived`, `approved_for_baseline`) is
//! one append-only row per click (`tcb_bulletin_status`), audited
//! `tcb_bulletin.status_changed` first; `in_baseline` is computed from the
//! baseline in service, never clicked.
//!
//! Administrators only: a platform id across tenants says which cVMs share a
//! host.

use std::collections::{BTreeMap, BTreeSet};

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Duration, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use occam_shared::audit_client::AuditEntry;
use occam_shared::tcb_baseline::{
    self, AdvisoryStatus, AmdEntry, Baseline, Components, GenerationFix, Missing, TcbPosture, TdxLevel,
};
use occam_shared::types::{SnpTcbLevels, SnpTcbVersion};
use occam_shared::{AuditAction, OccamErrorCode};

use crate::middleware::auth::{AuditActor, AuthIdentity};
use crate::rest::error_response;
use crate::rest::tcb_watch::{is_amd_id, is_intel_id, sha256_hex, source_url_ok, vendor_url};
use crate::AppState;

/// The schema a record names.
pub const RECORD_SCHEMA: &str = "occam-tcb-bulletin-record/v1";
/// The schema a batch names.
pub const BATCH_SCHEMA: &str = "occam-tcb-bulletin-batch/v1";
/// The largest batch body, in bytes.
pub const MAX_BATCH_BODY: usize = 1024 * 1024;
/// The most records a batch carries.
pub const MAX_BATCH_RECORDS: usize = 200;
/// The largest record, canonical bytes.
pub const MAX_RECORD_BYTES: usize = 65_536;
/// The most bulletins a view reads.
pub const MAX_BULLETINS: i64 = 2_000;
/// The most live enclaves a view judges.
pub const MAX_LIVE_ENCLAVES: i64 = 5_000;
/// The statuses a click may set.
pub const CLICKED_STATUSES: [&str; 4] = ["new", "on_hold", "archived", "approved_for_baseline"];
/// The capture sources, with the host each is read from and its content type.
pub const CAPTURE_SOURCES: [(&str, &str, &str); 3] = [
    ("amd-bulletin", "www.amd.com", "text/html"),
    ("cve", "cveawg.mitre.org", "application/json"),
    ("intel-csaf", "raw.githubusercontent.com", "application/json"),
];
const CVSS_VERSIONS: [&str; 4] = ["2.0", "3.0", "3.1", "4.0"];
const CVSS_SEVERITIES: [&str; 5] = ["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
const COMPONENT_NAMES: [&str; 5] = ["fmc", "bl", "tee", "snp", "ucode"];

/// A record: written once, keyed by the SHA-256 of its canonical bytes.
const INSERT_RECORD_SQL: &str = "INSERT INTO tcb_bulletin_records \
     (record_sha256, bulletin_id, vendor, record_json, reported_by) \
     VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING RETURNING received_at";
/// The newest record of every bulletin, with how many it has.
pub const NEWEST_RECORDS_SQL: &str = "SELECT DISTINCT ON (r.bulletin_id) r.record_sha256, r.bulletin_id, \
            r.record_json, r.received_at, \
            (SELECT count(*) FROM tcb_bulletin_records c WHERE c.bulletin_id = r.bulletin_id) AS stored \
       FROM tcb_bulletin_records r \
      ORDER BY r.bulletin_id, r.received_at DESC, r.record_sha256 LIMIT $1";
/// Every record of one bulletin, newest first.
const RECORDS_OF_SQL: &str = "SELECT record_sha256, bulletin_id, record_json, received_at, 0::bigint AS stored \
       FROM tcb_bulletin_records WHERE bulletin_id = $1 ORDER BY received_at DESC, record_sha256 LIMIT 100";
/// The newest status of every bulletin that has one.
pub const NEWEST_STATUS_SQL: &str = "SELECT DISTINCT ON (bulletin_id) bulletin_id, status, note, actor, at, record_sha256 \
       FROM tcb_bulletin_status ORDER BY bulletin_id, at DESC, id";
/// Every status of one bulletin, newest first.
const STATUSES_OF_SQL: &str = "SELECT bulletin_id, status, note, actor, at, record_sha256 FROM tcb_bulletin_status \
      WHERE bulletin_id = $1 ORDER BY at DESC, id LIMIT 200";
/// A click, with the key of the record it was made on.
const INSERT_STATUS_SQL: &str = "INSERT INTO tcb_bulletin_status (id, bulletin_id, status, note, actor, record_sha256) \
     VALUES ($1, $2, $3, $4, $5, $6) RETURNING at";
/// The key of a bulletin's newest record, no row when it has none: the
/// order of [`NEWEST_RECORDS_SQL`] within one bulletin.
const NEWEST_RECORD_KEY_SQL: &str = "SELECT record_sha256 FROM tcb_bulletin_records WHERE bulletin_id = $1 \
      ORDER BY received_at DESC, record_sha256 LIMIT 1";
/// Each live enclave's newest passing record: what the exposure judges. The
/// newest PASS, as `ENCLAVES_BY_POSTURE_SQL` and `NEWEST_PASS_POSTURE_JOIN`
/// read it, over the statuses the gauge counts. One chunk of the fleet, in
/// the order of the enclaves' ids: `$1` rows from row `$2`.
pub const LIVE_ENCLAVES_SQL: &str = "SELECT e.id AS enclave_id, e.node_id, e.tenant_id, np.tee_type, \
            np.platform_id, np.tcb_posture, np.jwt, np.attested_at \
       FROM enclaves e \
       JOIN LATERAL (SELECT ar.tee_type, ar.platform_id, ar.tcb_posture, ar.jwt, ar.attested_at \
                       FROM attestation_records ar \
                      WHERE ar.enclave_id = e.id AND ar.result = 'pass' \
                      ORDER BY ar.attested_at DESC LIMIT 1) np ON TRUE \
      WHERE e.status IN ('enrolled', 'verified') ORDER BY e.id LIMIT $1 OFFSET $2";
/// The snapshot [`live_all`] reads its chunks in: one view of the fleet for
/// every chunk, so that an enclave enrolled or revoked between two chunks
/// neither repeats a row nor skips one.
const LIVE_SNAPSHOT_SQL: &str = "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY";
/// Enclaves a page of `GET /tcb/vulnerabilities/{id}` returns when the
/// caller names no `limit`.
pub const DETAIL_ENCLAVES_LIMIT: i64 = 100;
/// The most enclaves one page of `GET /tcb/vulnerabilities/{id}` returns.
pub const DETAIL_ENCLAVES_MAX: i64 = 500;

/// The schema's grants on the three tables, as the tests hold them.
#[cfg(test)]
const GRANTS: [&str; 6] = [
    "GRANT SELECT, INSERT ON tcb_bulletin_records TO occam_api_gw;",
    "GRANT SELECT, INSERT ON tcb_bulletin_status TO occam_api_gw;",
    "GRANT SELECT, INSERT ON tcb_watch_captures TO occam_api_gw;",
    "GRANT SELECT, INSERT ON tcb_bulletin_records TO occam;",
    "GRANT SELECT, INSERT ON tcb_bulletin_status TO occam;",
    "GRANT SELECT, INSERT ON tcb_watch_captures TO occam;",
];

// =============================================================================
// The record
// =============================================================================

/// A CVE's CVSS, as the watch read it (NVD's, else the CVE record's).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cvss {
    /// `2.0`, `3.0`, `3.1` or `4.0`.
    pub version: String,
    /// 0.0 to 10.0.
    pub score: f64,
    /// `NONE`, `LOW`, `MEDIUM`, `HIGH` or `CRITICAL`.
    pub severity: String,
    /// The vector string.
    pub vector: String,
    /// `nvd` or `cna`.
    pub source: String,
}

/// One CVE of a bulletin.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordCve {
    /// `CVE-YYYY-N...`.
    pub id: String,
    /// Its CVSS, `null` when none was read.
    pub cvss: Option<Cvss>,
}

/// What a bulletin states of one generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordFix {
    /// The platform firmware (AMD's PI package).
    pub firmware: Option<String>,
    /// What the bulletin says of its release, as written.
    pub firmware_release: Option<String>,
    /// The watch's reading of it: `false` "target", "planned" or "TBD".
    pub released: Option<bool>,
    /// The SEV firmware version.
    pub sev_firmware: Option<String>,
    /// The TCB components it states, the baseline's names.
    pub min: Option<BTreeMap<String, u8>>,
}

/// One revision of a bulletin, as its table writes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordRevision {
    /// `YYYY-MM-DD`.
    pub date: String,
    /// What changed.
    pub description: String,
}

/// A capture a record was read from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordCapture {
    /// `amd-bulletin`, `cve` or `intel-csaf`.
    pub source: String,
    /// The address read.
    pub url: String,
    /// The capture's SHA-256.
    pub sha256: String,
}

/// `occam-tcb-bulletin-record/v1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BulletinRecord {
    /// [`RECORD_SCHEMA`].
    pub schema: String,
    /// `AMD-SB-N`, `AMD-SN-N` or `INTEL-SA-N`.
    pub id: String,
    /// `amd` or `intel`.
    pub vendor: String,
    /// `SEV-SNP` or `TDX`.
    pub technology: String,
    /// The bulletin's title.
    pub title: String,
    /// First published, `YYYY-MM-DD`.
    pub published: Option<String>,
    /// Last revised, `YYYY-MM-DD`.
    pub revised: Option<String>,
    /// Intel: the CSAF document's version.
    pub intel_version: Option<String>,
    /// Its CVEs.
    pub cves: Vec<RecordCve>,
    /// AMD: the generations its table names.
    pub generations: Vec<String>,
    /// AMD: per generation, what it states.
    pub fixed: BTreeMap<String, RecordFix>,
    /// Its revision table.
    pub revisions: Vec<RecordRevision>,
    /// The captures it was read from.
    pub captures: Vec<RecordCapture>,
    /// When the watch read it.
    pub read_at: DateTime<Utc>,
}

/// A batch.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordBatch {
    /// [`BATCH_SCHEMA`].
    pub schema: String,
    /// At most [`MAX_BATCH_RECORDS`].
    pub records: Vec<BulletinRecord>,
}

/// One record taken.
#[derive(Debug, Serialize)]
pub struct RecordTaken {
    /// The bulletin.
    pub id: String,
    /// The record's key.
    pub record_sha256: String,
    /// False when those bytes were already stored.
    pub created: bool,
}

/// The answer to a batch.
#[derive(Debug, Serialize)]
pub struct BatchReceipt {
    /// Each record, in the batch's order.
    pub records: Vec<RecordTaken>,
}

/// Text of `min` to `max` characters, no control character.
#[must_use]
pub fn text_ok(s: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&s.chars().count()) && !s.chars().any(char::is_control)
}

/// `YYYY-MM-DD`, a real date.
#[must_use]
pub fn date_ok(s: &str) -> bool {
    s.len() == 10 && NaiveDate::parse_from_str(s, "%Y-%m-%d").is_ok()
}

/// `CVE-YYYY-NNNN[NNN]`.
#[must_use]
pub fn is_cve_id(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("CVE-") else { return false };
    let Some((year, n)) = rest.split_once('-') else { return false };
    year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && (4..=7).contains(&n.len())
        && n.bytes().all(|b| b.is_ascii_digit())
}

/// A firmware name: the watch's pattern (`FIRMWARE_VALUE`).
#[must_use]
pub fn firmware_ok(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=64).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || b"_.- ".contains(c))
}

fn vector_ok(s: &str) -> bool {
    (1..=256).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b":/.()_+-".contains(&b))
}

fn cvss_problem(c: &Cvss) -> Option<&'static str> {
    if !CVSS_VERSIONS.contains(&c.version.as_str()) {
        return Some("cvss.version: 2.0, 3.0, 3.1 or 4.0");
    }
    if !c.score.is_finite() || !(0.0..=10.0).contains(&c.score) {
        return Some("cvss.score: 0.0 to 10.0");
    }
    if !CVSS_SEVERITIES.contains(&c.severity.as_str()) {
        return Some("cvss.severity: NONE, LOW, MEDIUM, HIGH or CRITICAL");
    }
    if !vector_ok(&c.vector) {
        return Some("cvss.vector: at most 256 characters of A-Za-z0-9:/.()_+-");
    }
    if c.source != "nvd" && c.source != "cna" {
        return Some("cvss.source: nvd or cna");
    }
    None
}

fn min_problem(generation: &str, min: &BTreeMap<String, u8>) -> Option<&'static str> {
    if min.is_empty() {
        return Some("fixed.min: names at least one component, or is null");
    }
    if min.keys().any(|k| !COMPONENT_NAMES.contains(&k.as_str())) {
        return Some("fixed.min: components fmc, bl, tee, snp, ucode");
    }
    if min.contains_key("fmc") && generation != "Turin" {
        return Some("fixed.min: fmc under Turin only");
    }
    None
}

/// The host a capture of `source` is read from, and its content type.
#[must_use]
pub fn capture_source(source: &str) -> Option<(&'static str, &'static str)> {
    CAPTURE_SOURCES.iter().find(|(s, _, _)| *s == source).map(|(_, h, t)| (*h, *t))
}

/// An `https://` address on the source's own host.
#[must_use]
pub fn capture_url_ok(source: &str, url: &str) -> bool {
    let Some((host, _)) = capture_source(source) else { return false };
    source_url_ok(url)
        && url.strip_prefix("https://").and_then(|r| r.split(['/', '?', '#']).next()) == Some(host)
}

fn fix_problem(generation: &str, f: &RecordFix) -> Option<&'static str> {
    if f.firmware.as_deref().is_some_and(|v| !firmware_ok(v)) || f.sev_firmware.as_deref().is_some_and(|v| !firmware_ok(v))
    {
        return Some("fixed: a firmware name is 1 to 64 letters, digits, spaces, dots, dashes and underscores");
    }
    if f.firmware_release.as_deref().is_some_and(|v| !text_ok(v, 1, 120)) {
        return Some("fixed.firmware_release: 1 to 120 characters, no control character");
    }
    f.min.as_ref().and_then(|m| min_problem(generation, m))
}

/// Why a record is refused, `None` when every field holds its shape. `now`
/// is the receiving replica's clock.
#[must_use]
pub fn record_problem(r: &BulletinRecord, now: DateTime<Utc>) -> Option<String> {
    if r.schema != RECORD_SCHEMA {
        return Some(format!("schema: {RECORD_SCHEMA}"));
    }
    let amd = match (r.vendor.as_str(), r.technology.as_str()) {
        ("amd", "SEV-SNP") if is_amd_id(&r.id) => true,
        ("intel", "TDX") if is_intel_id(&r.id) => false,
        _ => return Some("id, vendor, technology: an AMD bulletin (SEV-SNP) or an Intel advisory (TDX)".into()),
    };
    let id = &r.id;
    if !text_ok(&r.title, 1, 200) {
        return Some(format!("{id}: title, 1 to 200 characters, no control character"));
    }
    if [&r.published, &r.revised].into_iter().flatten().any(|d| !date_ok(d)) {
        return Some(format!("{id}: published and revised are YYYY-MM-DD or null"));
    }
    match (&r.intel_version, amd) {
        (Some(_), true) => return Some(format!("{id}: intel_version is an Intel advisory's")),
        (Some(v), false) if !(1..=16).contains(&v.len()) || !v.bytes().all(|b| b.is_ascii_digit() || b == b'.') => {
            return Some(format!("{id}: intel_version, digits and dots"));
        }
        _ => {}
    }
    if r.cves.len() > 100 {
        return Some(format!("{id}: at most 100 CVEs"));
    }
    let mut seen = BTreeSet::new();
    for c in &r.cves {
        if !is_cve_id(&c.id) || !seen.insert(c.id.as_str()) {
            return Some(format!("{id}: a CVE is CVE-YYYY-N, each once"));
        }
        if let Some(p) = c.cvss.as_ref().and_then(cvss_problem) {
            return Some(format!("{id} {}: {p}", c.id));
        }
    }
    let gens: BTreeSet<&str> = r.generations.iter().map(String::as_str).collect();
    if gens.len() != r.generations.len() || !gens.iter().all(|g| tcb_baseline::GENERATIONS.contains(g)) {
        return Some(format!("{id}: generations, each of Milan, Genoa, Turin at most once"));
    }
    if !amd && (!r.generations.is_empty() || !r.fixed.is_empty()) {
        return Some(format!("{id}: an Intel advisory names no generation and no fix"));
    }
    for (g, f) in &r.fixed {
        if !tcb_baseline::GENERATIONS.contains(&g.as_str()) {
            return Some(format!("{id}: fixed names Milan, Genoa or Turin"));
        }
        if let Some(p) = fix_problem(g, f) {
            return Some(format!("{id} {g}: {p}"));
        }
    }
    if r.revisions.len() > 50 || r.revisions.iter().any(|v| !date_ok(&v.date) || !text_ok(&v.description, 0, 200)) {
        return Some(format!("{id}: at most 50 revisions, each a date and at most 200 characters"));
    }
    if r.captures.len() > 50
        || r.captures.iter().any(|c| !crate::rest::tcb_watch::is_hex64(&c.sha256) || !capture_url_ok(&c.source, &c.url))
    {
        return Some(format!("{id}: at most 50 captures, each a source, an address on its host and a SHA-256"));
    }
    if r.read_at > now + Duration::minutes(10) || r.read_at < now - Duration::days(30) {
        return Some(format!("{id}: read_at within the last thirty days, not in the future"));
    }
    None
}

/// The canonical bytes of a record: as this module serialises it (its fields
/// in a fixed order, no white space). Its SHA-256 is the record's key.
///
/// # Errors
///
/// Never in practice: every field serialises.
pub fn canonical(r: &BulletinRecord) -> Result<String, serde_json::Error> {
    serde_json::to_string(r)
}

// =============================================================================
// Judging: the one function, a baseline of one bulletin
// =============================================================================

/// The baseline's components of a record's `min`.
#[must_use]
pub fn components_of(min: &BTreeMap<String, u8>) -> Components {
    let get = |k: &str| min.get(k).copied();
    Components { fmc: get("fmc"), bl: get("bl"), tee: get("tee"), snp: get("snp"), ucode: get("ucode") }
}

/// A decoded level's components, FMC absent where the part has none.
#[must_use]
pub const fn level_components(v: SnpTcbVersion) -> Components {
    Components { fmc: v.fmc, bl: Some(v.bl), tee: Some(v.tee), snp: Some(v.snp), ucode: Some(v.ucode) }
}

/// The page an AMD bulletin's entry cites, as the baseline writes it.
#[must_use]
pub fn amd_source_url(id: &str) -> String {
    format!("https://www.amd.com/en/resources/product-security/bulletin/{id}.html")
}

/// Whether the record's generations come from the bulletin's own table: the
/// page was captured and its table gave a PI for at least one generation.
/// A record that fell back on the baseline's generations (a page never read,
/// or a table this parser did not read) states nothing of the others.
#[must_use]
pub fn table_read(r: &BulletinRecord) -> bool {
    r.captures.iter().any(|c| c.source == "amd-bulletin")
        && r.generations.iter().any(|g| r.fixed.get(g).is_some_and(|f| f.firmware.is_some()))
}

/// The generations an AMD record leaves out of its table, which AMD's note
/// under every bulletin table declares not affected ("Products believed to
/// not be affected by the listed CVEs are not included"); none when the
/// table was not read ([`table_read`]). In the file's order.
#[must_use]
pub fn not_affected_of(r: &BulletinRecord) -> Vec<String> {
    if !table_read(r) {
        return Vec::new();
    }
    ["Turin", "Genoa", "Milan"]
        .iter()
        .filter(|g| !r.generations.iter().any(|n| n.as_str() == **g))
        .map(|g| (*g).to_owned())
        .collect()
}

/// The baseline entry an AMD record states: its CVEs, dates, title as the
/// summary, per generation the values it read (a generation stating
/// nothing left out: absent and `null` mean the same, no value), and the
/// generations its table leaves out as not affected ([`not_affected_of`]).
#[must_use]
pub fn amd_entry_of(r: &BulletinRecord) -> AmdEntry {
    AmdEntry {
        id: r.id.clone(),
        cves: r.cves.iter().map(|c| c.id.clone()).collect(),
        published: r.published.clone(),
        summary: r.title.clone(),
        source: amd_source_url(&r.id),
        fixed: r
            .fixed
            .iter()
            .filter(|(_, f)| f.firmware.is_some() || f.sev_firmware.is_some() || f.min.is_some())
            .map(|(g, f)| {
                (
                    g.clone(),
                    GenerationFix {
                        firmware: f.firmware.clone(),
                        sev_firmware: f.sev_firmware.clone(),
                        min: f.min.as_ref().map(components_of),
                    },
                )
            })
            .collect(),
        not_affected: not_affected_of(r),
    }
}

/// A baseline holding that one bulletin: what `snp_posture` judges an
/// enclave against for this bulletin's exposure.
#[must_use]
pub fn single_entry_baseline(r: &BulletinRecord) -> Baseline {
    Baseline {
        schema: tcb_baseline::SCHEMA.to_owned(),
        revision: 1,
        issued: "1970-01-01".to_owned(),
        amd: vec![amd_entry_of(r)],
        intel_advisories_of_interest: Vec::new(),
        tdx_platforms: BTreeMap::new(),
        intel_tdx: Vec::new(),
        digest: String::new(),
    }
}

/// A live enclave's newest passing record, read.
#[derive(Debug, Clone)]
pub struct LiveEnclave {
    /// The enclave.
    pub enclave_id: Uuid,
    /// Its node id.
    pub node_id: Option<String>,
    /// Its tenant.
    pub tenant_id: Uuid,
    /// The record's TEE type.
    pub tee_type: String,
    /// The record's platform id.
    pub platform_id: Option<String>,
    /// The record's posture, when it carries one that reads.
    pub posture: Option<TcbPosture>,
    /// The token's SEV-SNP levels, when it carries them.
    pub levels: Option<SnpTcbLevels>,
    /// TDX: the level a posture judges, read from the token's
    /// `cpu_claims.intel_tcb` (TDX-POSTURE).
    pub tdx_level: Option<TdxLevel>,
    /// TDX: the advisories Intel's standard TCB info lists against the
    /// matched level (`cpu_claims.intel_tcb.level.advisory_ids`).
    pub intel_advisories: Vec<String>,
    /// When.
    pub attested_at: DateTime<Utc>,
}

#[derive(Debug, sqlx::FromRow)]
struct LiveRow {
    enclave_id: Uuid,
    node_id: Option<String>,
    tenant_id: Uuid,
    tee_type: String,
    platform_id: Option<String>,
    tcb_posture: Option<sqlx::types::Json<serde_json::Value>>,
    jwt: Option<String>,
    attested_at: DateTime<Utc>,
}

impl From<LiveRow> for LiveEnclave {
    fn from(r: LiveRow) -> Self {
        let intel = crate::rest::tcb_posture::intel_tcb_of(r.jwt.as_deref());
        Self {
            enclave_id: r.enclave_id,
            node_id: r.node_id,
            tenant_id: r.tenant_id,
            tee_type: r.tee_type,
            platform_id: r.platform_id,
            posture: r.tcb_posture.and_then(|p| serde_json::from_value(p.0).ok()),
            levels: crate::rest::tcb_posture::snp_tcb_of(r.jwt.as_deref())
                .and_then(|v| serde_json::from_value(v).ok()),
            tdx_level: intel.clone().and_then(|v| serde_json::from_value(v).ok()),
            intel_advisories: intel
                .and_then(|v| serde_json::from_value(v["level"]["advisory_ids"].clone()).ok())
                .unwrap_or_default(),
            attested_at: r.attested_at,
        }
    }
}

/// What a bulletin says of one enclave.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EnclaveExposure {
    /// Below what the bulletin requires (AMD), or the advisory is listed
    /// against its TCB level (Intel).
    Vulnerable,
    /// What the bulletin requires is met, or the advisory is not listed.
    Met,
    /// No value for its generation, or nothing to judge with.
    Unknown,
}

/// One enclave a bulletin concerns.
#[derive(Debug, Clone, Serialize)]
pub struct ExposedEnclave {
    /// The enclave.
    pub enclave_id: Uuid,
    /// Its node id.
    pub node_id: Option<String>,
    /// Its tenant.
    pub tenant_id: Uuid,
    /// Its platform.
    pub platform_id: Option<String>,
    /// The record's TEE type.
    pub tee_type: String,
    /// Its generation (SEV-SNP).
    pub generation: Option<String>,
    /// The verdict.
    pub status: EnclaveExposure,
    /// The level judged (SEV-SNP).
    pub level: Option<Components>,
    /// What the bulletin requires for its generation.
    pub required: Option<Components>,
    /// What the level lacks, `vulnerable` only.
    pub missing: Option<Components>,
    /// TDX: the advisories its posture lists behind, then those Intel's
    /// standard TCB info lists against its level.
    pub advisories: Vec<String>,
    /// Its newest pass.
    pub last_attested_at: DateTime<Utc>,
}

/// What `record` says of `e`, `None` when the bulletin does not concern its
/// TEE type. `single` is [`single_entry_baseline`] of an AMD record.
#[must_use]
pub fn judge(record: &BulletinRecord, single: Option<&Baseline>, e: &LiveEnclave) -> Option<ExposedEnclave> {
    let generation = e.posture.as_ref().and_then(|p| p.generation.clone());
    let mut out = ExposedEnclave {
        enclave_id: e.enclave_id,
        node_id: e.node_id.clone(),
        tenant_id: e.tenant_id,
        platform_id: e.platform_id.clone(),
        tee_type: e.tee_type.clone(),
        generation: generation.clone(),
        status: EnclaveExposure::Unknown,
        level: None,
        required: None,
        missing: None,
        advisories: Vec::new(),
        last_attested_at: e.attested_at,
    };
    if record.vendor == "intel" {
        if !e.tee_type.starts_with("TDX") {
            return None;
        }
        // TDX-POSTURE: the posture verifier-svc computed judges every Intel
        // entry of the baseline like an AMD one, so its status for this
        // advisory is the exposure. An advisory the baseline does not hold is
        // vulnerable where Intel's standard TCB info lists it against the
        // TD's level, and unknown otherwise: that feed may lag Intel's newer
        // evaluation, so its silence is not "met". A posture of before
        // TDX-POSTURE (`intel_tcb_level`) listed Intel's advisories only and
        // was judged against no baseline entry: it never reads "met" (it
        // did until 2026-12-06, on its silence), only vulnerable where the
        // advisory is listed, and unknown otherwise.
        let legacy = e.posture.as_ref().is_some_and(|p| p.level == tcb_baseline::LEVEL_INTEL);
        let listed = e.posture.as_ref().and_then(|p| p.advisories.iter().find(|a| a.id == record.id));
        if let Some(p) = &e.posture {
            out.advisories =
                p.advisories.iter().filter(|a| a.status == AdvisoryStatus::Behind).map(|a| a.id.clone()).collect();
        }
        for id in &e.intel_advisories {
            if !out.advisories.contains(id) {
                out.advisories.push(id.clone());
            }
        }
        let status = listed.map(|a| a.status);
        out.status = if status == Some(AdvisoryStatus::Behind)
            || (status.is_none() && e.intel_advisories.contains(&record.id))
        {
            EnclaveExposure::Vulnerable
        } else if status == Some(AdvisoryStatus::Met) && !legacy {
            EnclaveExposure::Met
        } else {
            EnclaveExposure::Unknown
        };
        return Some(out);
    }
    if !e.tee_type.starts_with("SEV_SNP") {
        return None;
    }
    out.required = generation
        .as_deref()
        .and_then(|g| record.fixed.get(g))
        .and_then(|f| f.min.as_ref())
        .map(components_of);
    let (Some(levels), Some(b)) = (&e.levels, single) else { return Some(out) };
    out.level = Some(level_components(tcb_baseline::judged_level(levels).0));
    let posture = tcb_baseline::snp_posture(Some(b), generation.as_deref(), levels);
    match posture.advisories.first() {
        Some(a) if a.status == AdvisoryStatus::Met => out.status = EnclaveExposure::Met,
        Some(a) if a.status == AdvisoryStatus::Behind => {
            out.status = EnclaveExposure::Vulnerable;
            out.missing = a.missing.as_ref().and_then(Missing::snp);
        }
        _ => {}
    }
    Some(out)
}

/// A bulletin's exposure over the live enclaves it concerns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Exposure {
    /// `vulnerable`, `none` (some judged, none vulnerable; the unknown
    /// counted beside), `unknown` (none judged) or `no_enclave`.
    pub state: String,
    /// Enclaves vulnerable.
    pub vulnerable: usize,
    /// Enclaves judged (vulnerable or met).
    pub judged: usize,
    /// Enclaves the bulletin concerns and nothing judges.
    pub unknown: usize,
}

/// The exposure of a judged list.
#[must_use]
pub fn exposure_of(list: &[ExposedEnclave]) -> Exposure {
    let count = |s| list.iter().filter(|e| e.status == s).count();
    let vulnerable = count(EnclaveExposure::Vulnerable);
    let judged = vulnerable + count(EnclaveExposure::Met);
    let unknown = count(EnclaveExposure::Unknown);
    let state = if list.is_empty() {
        "no_enclave"
    } else if vulnerable > 0 {
        "vulnerable"
    } else if judged > 0 {
        "none"
    } else {
        "unknown"
    };
    Exposure { state: state.to_owned(), vulnerable, judged, unknown }
}

/// One platform to patch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PatchPlatform {
    /// The platform id, `null` for a record of before TCB-POSTURE.
    pub platform_id: Option<String>,
    /// Its generation (SEV-SNP).
    pub generation: Option<String>,
    /// The TEE type.
    pub tee_type: String,
    /// The platform firmware to install (AMD).
    pub firmware: Option<String>,
    /// The SEV firmware it carries (AMD).
    pub sev_firmware: Option<String>,
    /// Whether that firmware is released per the bulletin.
    pub fix_released: bool,
    /// Its vulnerable enclaves.
    pub enclaves: usize,
}

/// What a bulletin calls for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BulletinAction {
    /// `patch_required`, `fix_not_published`, `to_assess` or `nothing_to_do`.
    pub kind: String,
    /// The platforms of the vulnerable enclaves.
    pub platforms: Vec<PatchPlatform>,
}

/// Whether the fix for a generation is out: a firmware named and not said
/// to be a target.
#[must_use]
pub fn fix_released(fix: Option<&RecordFix>) -> bool {
    fix.is_some_and(|f| f.firmware.is_some() && f.released != Some(false))
}

/// The action of a bulletin over its judged list.
#[must_use]
pub fn action_of(record: &BulletinRecord, list: &[ExposedEnclave]) -> BulletinAction {
    let exposure = exposure_of(list);
    let mut platforms: Vec<PatchPlatform> = Vec::new();
    for e in list.iter().filter(|e| e.status == EnclaveExposure::Vulnerable) {
        if let Some(p) = platforms.iter_mut().find(|p| p.platform_id == e.platform_id && p.generation == e.generation) {
            p.enclaves += 1;
            continue;
        }
        let fix = e.generation.as_deref().and_then(|g| record.fixed.get(g));
        platforms.push(PatchPlatform {
            platform_id: e.platform_id.clone(),
            generation: e.generation.clone(),
            tee_type: e.tee_type.clone(),
            firmware: fix.and_then(|f| f.firmware.clone()),
            sev_firmware: fix.and_then(|f| f.sev_firmware.clone()),
            fix_released: record.vendor == "intel" || fix_released(fix),
            enclaves: 1,
        });
    }
    let kind = if platforms.iter().any(|p| p.fix_released) {
        "patch_required"
    } else if !platforms.is_empty() {
        "fix_not_published"
    } else if exposure.judged == 0 && exposure.unknown > 0 {
        "to_assess"
    } else {
        "nothing_to_do"
    };
    BulletinAction { kind: kind.to_owned(), platforms }
}

/// Whether the baseline in service holds the bulletin (`in_baseline`), and
/// whether the record states a value its entry does not (`differs`).
#[must_use]
pub fn baseline_holds(b: &Baseline, r: &BulletinRecord) -> (bool, bool) {
    if r.vendor == "intel" {
        // TDX-POSTURE: an Intel advisory is held as an entry with its levels,
        // or named among the advisories of interest. The record states no
        // level (Intel's advisory gives none: they are read from Intel's TCB
        // info), so it never differs from the entry.
        let held = b.intel_tdx.iter().any(|e| e.id == r.id) || b.intel_advisories_of_interest.contains(&r.id);
        return (held, false);
    }
    let Some(entry) = b.amd.iter().find(|e| e.id == r.id) else { return (false, false) };
    let mut differs = r.cves.iter().any(|c| !entry.cves.contains(&c.id))
        || r.published.as_ref().is_some_and(|p| entry.published.as_ref() != Some(p));
    if table_read(r) {
        // What a revision would write (`tcb_baseline_next::revise`): the
        // table's omissions, but never a generation the entry fixes.
        let stated: Vec<String> = not_affected_of(r).into_iter().filter(|g| !entry.fixed.contains_key(g)).collect();
        differs |= stated != entry.not_affected;
    }
    for (g, f) in &r.fixed {
        let held = entry.fixed.get(g);
        let firmware = held.and_then(|h| h.firmware.as_ref());
        let sev = held.and_then(|h| h.sev_firmware.as_ref());
        let min = held.and_then(|h| h.min);
        differs |= f.firmware.as_ref().is_some_and(|v| firmware != Some(v))
            || f.sev_firmware.as_ref().is_some_and(|v| sev != Some(v))
            || f.min.as_ref().is_some_and(|m| states_another(&components_of(m), min.as_ref()));
    }
    (true, differs)
}

/// Whether a record's components state a value the entry's do not hold. A
/// component the record does not state is not compared: a revision keeps
/// the entry's (`tcb_baseline_next::revise`), so the record's silence is not
/// a difference.
fn states_another(stated: &Components, held: Option<&Components>) -> bool {
    let held = held.copied().unwrap_or_default();
    [(stated.fmc, held.fmc), (stated.bl, held.bl), (stated.tee, held.tee), (stated.snp, held.snp), (stated.ucode, held.ucode)]
        .iter()
        .any(|(s, h)| s.is_some() && s != h)
}

// =============================================================================
// The views
// =============================================================================

/// The CVE of the highest CVSS score.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MaxCvss {
    /// The CVE.
    pub cve: String,
    /// Its CVSS.
    #[serde(flatten)]
    pub cvss: Cvss,
}

/// One bulletin as the table shows it.
#[derive(Debug, Clone, Serialize)]
pub struct VulnerabilityRow {
    /// Its id.
    pub id: String,
    /// `amd` or `intel`.
    pub vendor: String,
    /// `SEV-SNP` or `TDX`.
    pub technology: String,
    /// Its title.
    pub title: String,
    /// The vendor's own page, derived from the id.
    pub url: String,
    /// First published.
    pub published: Option<String>,
    /// Last revised.
    pub revised: Option<String>,
    /// Intel: the CSAF version.
    pub intel_version: Option<String>,
    /// Its CVEs.
    pub cves: Vec<RecordCve>,
    /// The highest CVSS among them.
    pub max_cvss: Option<MaxCvss>,
    /// The generations its table names.
    pub generations: Vec<String>,
    /// What it states per generation.
    pub fixed: BTreeMap<String, RecordFix>,
    /// Its exposure.
    pub exposure: Exposure,
    /// Its action.
    pub action: BulletinAction,
    /// `new`, `on_hold`, `archived`, `approved_for_baseline` or `in_baseline`.
    pub status: String,
    /// The newest click's note.
    pub status_note: Option<String>,
    /// The newest click's time.
    pub status_at: Option<DateTime<Utc>>,
    /// The newest click's actor.
    pub status_by: Option<String>,
    /// The baseline in service names it.
    pub in_baseline: bool,
    /// It does, and the record states a value its entry does not hold.
    pub baseline_differs: bool,
    /// The newest click approved the bulletin on another record than the
    /// newest one (or before clicks named their record): the approval no
    /// longer holds and the status reads `new`.
    pub approval_lapsed: bool,
    /// The newest record's key.
    pub record_sha256: String,
    /// When it was received.
    pub record_received_at: DateTime<Utc>,
    /// How many records the bulletin has.
    pub records_stored: i64,
}

/// The baseline in service, as the views name it.
#[derive(Debug, Clone, Serialize)]
pub struct BaselineInService {
    /// Its revision.
    pub revision: u32,
    /// Its SHA-256.
    pub digest: String,
    /// Its date.
    pub issued: String,
}

/// The header's counts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct VulnerabilitySummary {
    /// Bulletins listed.
    pub bulletins: usize,
    /// Among them, `new`.
    pub new: usize,
    /// Among them, `patch_required`.
    pub patch_required: usize,
    /// Distinct enclaves vulnerable to at least one of them.
    pub enclaves_vulnerable: usize,
    /// AMD bulletins of which a generation's fix is not released or not
    /// named.
    pub fix_not_published: usize,
}

/// `GET /api/v1/tcb/vulnerabilities`.
#[derive(Debug, Serialize)]
pub struct VulnerabilitiesView {
    /// The baseline in service.
    pub baseline: Option<BaselineInService>,
    /// The counts.
    pub summary: VulnerabilitySummary,
    /// Whether archived bulletins are listed.
    pub include_archived: bool,
    /// Whether the read stopped at one of its limits ([`MAX_BULLETINS`]
    /// bulletins, [`MAX_LIVE_ENCLAVES`] live enclaves): the list and its
    /// counts are then those of what was read, not of everything stored.
    pub truncated: bool,
    /// The bulletins whose newest stored record was left out because it no
    /// longer hashes to its key or no longer reads as a record (each logged
    /// with its key): they are absent from `bulletins` and from the counts.
    pub records_unreadable: usize,
    /// The bulletins, most exposed first, then newest.
    pub bulletins: Vec<VulnerabilityRow>,
}

/// One version of a bulletin's record.
#[derive(Debug, Serialize)]
pub struct RecordVersion {
    /// Its key.
    pub record_sha256: String,
    /// When received.
    pub received_at: DateTime<Utc>,
    /// Its dates, title, version and fix as read then.
    pub published: Option<String>,
    /// Last revised then.
    pub revised: Option<String>,
    /// The title then.
    pub title: String,
    /// Intel's version then.
    pub intel_version: Option<String>,
    /// The fix then.
    pub fixed: BTreeMap<String, RecordFix>,
}

/// One click.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct StatusEvent {
    /// The bulletin.
    #[serde(skip)]
    pub bulletin_id: String,
    /// The status set.
    pub status: String,
    /// Its note.
    pub note: Option<String>,
    /// Who.
    pub actor: String,
    /// When.
    pub at: DateTime<Utc>,
    /// The key of the bulletin's newest record when the click was made;
    /// `null` on a click stored before clicks named it (2026-12-05).
    pub record_sha256: Option<String>,
}

/// `GET /api/v1/tcb/vulnerabilities/{id}`.
#[derive(Debug, Serialize)]
pub struct VulnerabilityDetail {
    /// The row.
    pub row: VulnerabilityRow,
    /// One page of the enclaves it concerns, vulnerable first: `enclaves_limit`
    /// of them from `enclaves_offset`. The row's exposure counts all of them.
    pub enclaves: Vec<ExposedEnclave>,
    /// How many enclaves it concerns, over the whole fleet.
    pub enclaves_total: usize,
    /// The first enclave of this page.
    pub enclaves_offset: i64,
    /// The most enclaves this page holds.
    pub enclaves_limit: i64,
    /// Every record, newest first.
    pub record_history: Vec<RecordVersion>,
    /// The newest record's revision table.
    pub revisions: Vec<RecordRevision>,
    /// Every click, newest first.
    pub status_history: Vec<StatusEvent>,
    /// Its captures and its CVEs', newest first.
    pub captures: Vec<crate::rest::tcb_captures::CaptureMeta>,
}

/// A stored record, its integrity checked.
#[derive(Debug, Clone)]
pub struct StoredRecord {
    /// Its key.
    pub sha: String,
    /// The record.
    pub record: BulletinRecord,
    /// When received.
    pub received_at: DateTime<Utc>,
    /// How many the bulletin has.
    pub stored: i64,
}

#[derive(Debug, sqlx::FromRow)]
struct RecordRow {
    record_sha256: String,
    bulletin_id: String,
    record_json: String,
    received_at: DateTime<Utc>,
    stored: i64,
}

/// A stored row read back: its bytes hashed again and parsed; `None`
/// (logged) when they no longer hash to its key or do not read.
fn checked(row: RecordRow) -> Option<StoredRecord> {
    if sha256_hex(row.record_json.as_bytes()) != row.record_sha256 {
        tracing::error!(record_sha256 = %row.record_sha256, bulletin = %row.bulletin_id,
            "a stored bulletin record no longer hashes to its key: left out");
        return None;
    }
    match serde_json::from_str::<BulletinRecord>(&row.record_json) {
        Ok(record) => Some(StoredRecord { sha: row.record_sha256, record, received_at: row.received_at, stored: row.stored }),
        Err(e) => {
            tracing::error!(record_sha256 = %row.record_sha256, error = %e, "a stored bulletin record does not read: left out");
            None
        }
    }
}

/// The rows that read, and how many did not: a row left out is counted,
/// never only logged, so a view can say its list is short.
fn checked_all(rows: Vec<RecordRow>) -> (Vec<StoredRecord>, usize) {
    let read = rows.len();
    let records: Vec<StoredRecord> = rows.into_iter().filter_map(checked).collect();
    let unreadable = read - records.len();
    (records, unreadable)
}

/// Hold `rows` to `max`: whether there were more. A read asks for one row
/// more than its limit, so that reaching the limit exactly is not mistaken
/// for a cut list.
fn cut<T>(rows: &mut Vec<T>, max: i64) -> bool {
    let max = usize::try_from(max).unwrap_or(usize::MAX);
    let over = rows.len() > max;
    rows.truncate(max);
    over
}

/// What a read left out, which a view says ([`VulnerabilitiesView`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Reading {
    /// More bulletins than [`MAX_BULLETINS`] or more live enclaves than
    /// [`MAX_LIVE_ENCLAVES`]: the rest was not read.
    pub truncated: bool,
    /// More bulletins than [`MAX_BULLETINS`]: the part of `truncated` that
    /// leaves bulletins out.
    pub bulletins_cut: bool,
    /// Newest records left out by [`checked`].
    pub records_unreadable: usize,
}

impl Reading {
    /// Whether the read holds the newest record of every bulletin stored:
    /// none cut at [`MAX_BULLETINS`], none left out as unreadable. What
    /// [`keep_subjects`] needs before the retention deletes by its list: a
    /// bulletin the read left out is a subject the list does not name. The
    /// live enclaves are no part of that list, so a fleet past
    /// [`MAX_LIVE_ENCLAVES`] does not make it short.
    #[must_use]
    pub const fn every_bulletin_read(&self) -> bool {
        !self.bulletins_cut && self.records_unreadable == 0
    }
}

/// Everything a view reads, once.
#[derive(Debug, Default)]
pub struct Loaded {
    /// The newest record of each bulletin.
    pub records: Vec<StoredRecord>,
    /// The newest click of each bulletin.
    pub statuses: BTreeMap<String, StatusEvent>,
    /// The live enclaves.
    pub live: Vec<LiveEnclave>,
}

/// Read the newest records, the statuses and the live enclaves.
///
/// # Errors
///
/// What failed, and the database's error.
pub async fn load(db: &sqlx::PgPool) -> Result<Loaded, (&'static str, sqlx::Error)> {
    load_reading(db).await.map(|(loaded, _)| loaded)
}

/// [`load`], with what the read left out: a list cut at a limit and the
/// records that no longer read, both logged here.
///
/// # Errors
///
/// What failed, and the database's error.
pub async fn load_reading(db: &sqlx::PgPool) -> Result<(Loaded, Reading), (&'static str, sqlx::Error)> {
    let mut rows: Vec<RecordRow> = sqlx::query_as(NEWEST_RECORDS_SQL)
        .bind(MAX_BULLETINS + 1)
        .fetch_all(db)
        .await
        .map_err(|e| ("bulletin records", e))?;
    let statuses: Vec<StatusEvent> =
        sqlx::query_as(NEWEST_STATUS_SQL).fetch_all(db).await.map_err(|e| ("bulletin statuses", e))?;
    let mut live: Vec<LiveRow> = sqlx::query_as(LIVE_ENCLAVES_SQL)
        .bind(MAX_LIVE_ENCLAVES + 1)
        .bind(0_i64)
        .fetch_all(db)
        .await
        .map_err(|e| ("live enclaves", e))?;
    let bulletins_cut = cut(&mut rows, MAX_BULLETINS);
    let enclaves_cut = cut(&mut live, MAX_LIVE_ENCLAVES);
    if bulletins_cut || enclaves_cut {
        tracing::warn!(
            bulletins_cut,
            enclaves_cut,
            max_bulletins = MAX_BULLETINS,
            max_live_enclaves = MAX_LIVE_ENCLAVES,
            "bulletins: the read stopped at a limit: the view is truncated"
        );
    }
    let (records, records_unreadable) = checked_all(rows);
    if records_unreadable > 0 {
        tracing::error!(records_unreadable, "bulletins: stored records left out of the view (each named above)");
    }
    Ok((
        Loaded {
            records,
            statuses: statuses.into_iter().map(|s| (s.bulletin_id.clone(), s)).collect(),
            live: live.into_iter().map(LiveEnclave::from).collect(),
        },
        Reading { truncated: bulletins_cut || enclaves_cut, bulletins_cut, records_unreadable },
    ))
}

/// Every live enclave, read [`MAX_LIVE_ENCLAVES`] at a time in one snapshot:
/// what a bulletin's detail judges. The detail read the first
/// [`MAX_LIVE_ENCLAVES`] and said nothing of the rest until 2026-12-09, so a
/// larger fleet's exposure was counted short with no sign of it.
///
/// # Errors
///
/// The database's.
pub async fn live_all(db: &sqlx::PgPool) -> Result<Vec<LiveEnclave>, sqlx::Error> {
    let mut tx = db.begin().await?;
    sqlx::query(LIVE_SNAPSHOT_SQL).execute(&mut *tx).await?;
    let live = live_chunks(&mut tx, MAX_LIVE_ENCLAVES).await?;
    tx.commit().await?;
    Ok(live)
}

/// [`LIVE_ENCLAVES_SQL`], `chunk` rows at a time until a chunk comes short.
async fn live_chunks(conn: &mut sqlx::PgConnection, chunk: i64) -> Result<Vec<LiveEnclave>, sqlx::Error> {
    let mut live: Vec<LiveEnclave> = Vec::new();
    let mut offset = 0_i64;
    loop {
        let rows: Vec<LiveRow> = sqlx::query_as(LIVE_ENCLAVES_SQL).bind(chunk).bind(offset).fetch_all(&mut *conn).await?;
        let read = i64::try_from(rows.len()).unwrap_or(i64::MAX);
        live.extend(rows.into_iter().map(LiveEnclave::from));
        if read < chunk {
            return Ok(live);
        }
        offset = offset.saturating_add(chunk);
    }
}

/// One page of a list: `limit` items from `offset`, both as
/// [`crate::rest::scope::PageFilter::bounds`] gives them.
fn page_of<T>(list: Vec<T>, limit: i64, offset: i64) -> Vec<T> {
    let skip = usize::try_from(offset).unwrap_or(usize::MAX);
    let take = usize::try_from(limit).unwrap_or(0);
    list.into_iter().skip(skip).take(take).collect()
}

/// Whether the newest click approved the bulletin on another record than
/// `newest`, its newest record's key: an approval is a person's reading of
/// one record's values, so a record that arrives later under the same id
/// (the vendor revised its page, or the page was read otherwise) is not
/// approved by it. A click stored before clicks named their record names
/// none and does not hold either.
#[must_use]
pub fn approval_lapsed(click: Option<&StatusEvent>, newest: &str) -> bool {
    click.is_some_and(|c| c.status == "approved_for_baseline" && c.record_sha256.as_deref() != Some(newest))
}

/// The effective status: `in_baseline` when the baseline holds the record,
/// else the newest click's, else `new`; an approval made on another record
/// than `newest` ([`approval_lapsed`]) reads `new`, never
/// `approved_for_baseline`.
#[must_use]
pub fn effective_status(in_baseline: bool, differs: bool, click: Option<&StatusEvent>, newest: &str) -> String {
    if in_baseline && !differs {
        return "in_baseline".to_owned();
    }
    if approval_lapsed(click, newest) {
        return "new".to_owned();
    }
    click.map_or_else(|| "new".to_owned(), |c| c.status.clone())
}

/// A row and the enclaves it concerns.
#[must_use]
pub fn row_of(
    stored: &StoredRecord,
    click: Option<&StatusEvent>,
    baseline: Option<&Baseline>,
    live: &[LiveEnclave],
) -> (VulnerabilityRow, Vec<ExposedEnclave>) {
    let r = &stored.record;
    let single = (r.vendor == "amd").then(|| single_entry_baseline(r));
    let mut list: Vec<ExposedEnclave> = live.iter().filter_map(|e| judge(r, single.as_ref(), e)).collect();
    list.sort_by_key(|e| (e.status != EnclaveExposure::Vulnerable, e.status != EnclaveExposure::Unknown, e.node_id.clone()));
    let (in_baseline, differs) = baseline.map_or((false, false), |b| baseline_holds(b, r));
    let max_cvss = r
        .cves
        .iter()
        .filter_map(|c| c.cvss.as_ref().map(|v| (c, v)))
        .fold(None::<(&RecordCve, &Cvss)>, |best, (c, v)| match best {
            Some((_, b)) if b.score >= v.score => best,
            _ => Some((c, v)),
        })
        .map(|(c, v)| MaxCvss { cve: c.id.clone(), cvss: v.clone() });
    let row = VulnerabilityRow {
        id: r.id.clone(),
        vendor: r.vendor.clone(),
        technology: r.technology.clone(),
        title: r.title.clone(),
        url: vendor_url(&r.id).unwrap_or_default(),
        published: r.published.clone(),
        revised: r.revised.clone(),
        intel_version: r.intel_version.clone(),
        cves: r.cves.clone(),
        max_cvss,
        generations: r.generations.clone(),
        fixed: r.fixed.clone(),
        exposure: exposure_of(&list),
        action: action_of(r, &list),
        status: effective_status(in_baseline, differs, click, &stored.sha),
        status_note: click.and_then(|c| c.note.clone()),
        status_at: click.map(|c| c.at),
        status_by: click.map(|c| c.actor.clone()),
        in_baseline,
        baseline_differs: in_baseline && differs,
        approval_lapsed: (!in_baseline || differs) && approval_lapsed(click, &stored.sha),
        record_sha256: stored.sha.clone(),
        record_received_at: stored.received_at,
        records_stored: stored.stored,
    };
    (row, list)
}

/// An AMD record of which a generation's fix is not released or not named.
fn fix_missing(r: &BulletinRecord) -> bool {
    r.vendor == "amd" && r.fixed.values().any(|f| !fix_released(Some(f)))
}

/// The rows, the archived left out unless asked, most exposed first then
/// newest; the counts over the rows listed. A complete read: delegates to
/// [`view_of_reading`] with nothing left out.
#[must_use]
pub fn view_of(loaded: &Loaded, baseline: Option<&Baseline>, include_archived: bool) -> VulnerabilitiesView {
    view_of_reading(loaded, Reading::default(), baseline, include_archived)
}

/// [`view_of`], saying what the read left out (`truncated`,
/// `records_unreadable`).
#[must_use]
pub fn view_of_reading(
    loaded: &Loaded,
    reading: Reading,
    baseline: Option<&Baseline>,
    include_archived: bool,
) -> VulnerabilitiesView {
    let mut rows = Vec::new();
    let mut vulnerable: BTreeSet<Uuid> = BTreeSet::new();
    let mut fix_not_published = 0;
    for stored in &loaded.records {
        let (row, list) = row_of(stored, loaded.statuses.get(&stored.record.id), baseline, &loaded.live);
        if row.status == "archived" && !include_archived {
            continue;
        }
        vulnerable.extend(list.iter().filter(|e| e.status == EnclaveExposure::Vulnerable).map(|e| e.enclave_id));
        fix_not_published += usize::from(fix_missing(&stored.record));
        rows.push(row);
    }
    sort_rows(&mut rows);
    let summary = VulnerabilitySummary {
        bulletins: rows.len(),
        new: rows.iter().filter(|r| r.status == "new").count(),
        patch_required: rows.iter().filter(|r| r.action.kind == "patch_required").count(),
        enclaves_vulnerable: vulnerable.len(),
        fix_not_published,
    };
    VulnerabilitiesView {
        baseline: baseline.map(|b| BaselineInService {
            revision: b.revision,
            digest: b.digest.clone(),
            issued: b.issued.clone(),
        }),
        summary,
        include_archived,
        truncated: reading.truncated,
        records_unreadable: reading.records_unreadable,
        bulletins: rows,
    }
}

/// Most vulnerable enclaves first, then the newest date (revised, else
/// published), then the id.
pub fn sort_rows(rows: &mut [VulnerabilityRow]) {
    rows.sort_by(|a, b| {
        b.exposure
            .vulnerable
            .cmp(&a.exposure.vulnerable)
            .then_with(|| b.revised.as_ref().or(b.published.as_ref()).cmp(&a.revised.as_ref().or(a.published.as_ref())))
            .then_with(|| a.id.cmp(&b.id))
    });
}

/// The subjects whose newest capture the retention keeps: every bulletin
/// the baseline in service names and its CVEs, every bulletin whose status
/// is not `archived` and its newest record's CVEs.
#[must_use]
pub fn keep_subjects(loaded: &Loaded, baseline: Option<&Baseline>) -> Vec<String> {
    let mut keep: BTreeSet<String> = BTreeSet::new();
    if let Some(b) = baseline {
        for e in &b.amd {
            keep.insert(e.id.clone());
            keep.extend(e.cves.iter().cloned());
        }
        keep.extend(b.intel_advisories_of_interest.iter().cloned());
        for e in &b.intel_tdx {
            keep.insert(e.id.clone());
            keep.extend(e.cves.iter().cloned());
        }
    }
    for stored in &loaded.records {
        let r = &stored.record;
        let (in_b, differs) = baseline.map_or((false, false), |b| baseline_holds(b, r));
        if effective_status(in_b, differs, loaded.statuses.get(&r.id), &stored.sha) != "archived" {
            keep.insert(r.id.clone());
            keep.extend(r.cves.iter().map(|c| c.id.clone()));
        }
    }
    keep.into_iter().collect()
}

// =============================================================================
// The handlers
// =============================================================================

const ADMIN_ONLY: &str =
    "the vulnerabilities view is the operator's: a platform id across tenants says which cVMs share a host";

/// The routes, under `/api/v1`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/tcb/vulnerabilities", get(list))
        .route("/tcb/vulnerabilities/{bulletin}", get(detail))
        .route("/tcb/vulnerabilities/{bulletin}/status", post(set_status))
        .route(
            "/tcb/watch/bulletins",
            post(report_records).layer(axum::extract::DefaultBodyLimit::max(MAX_BATCH_BODY + 4096)),
        )
}

fn forbidden() -> Response {
    error_response(StatusCode::FORBIDDEN, OccamErrorCode::InsufficientRole, ADMIN_ONLY)
}

/// The `tcb_watch.bulletins_reported` entry, under the system tenant.
fn records_entry(system_tenant: Uuid, actor: &AuditActor, taken: &[(String, String)]) -> AuditEntry {
    let list: Vec<String> = taken.iter().map(|(id, sha)| format!("{id}={sha}")).collect();
    AuditEntry {
        tenant_id: system_tenant,
        actor: actor.kind.clone(),
        actor_id: actor.id.clone(),
        action: AuditAction::TcbWatchBulletinsReported,
        enclave_id: None,
        details_plaintext: format!("tcb_bulletin_records:{} {}", taken.len(), list.join(" ")).into_bytes(),
    }
}

/// `POST /api/v1/tcb/watch/bulletins`. Administrators only (403). 400 for a
/// body past [`MAX_BATCH_BODY`], another shape, or a record off its rule,
/// before anything; audited first (503 without the entry); each record
/// stored append-only, keyed by the SHA-256 of its canonical bytes.
async fn report_records(State(state): State<AppState>, identity: axum::Extension<AuthIdentity>, body: Bytes) -> Response {
    let refuse = |m: &str| error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, m);
    if !identity.is_admin {
        return forbidden();
    }
    if body.len() > MAX_BATCH_BODY {
        return refuse(&format!("a batch is at most {MAX_BATCH_BODY} bytes"));
    }
    let Ok(batch) = serde_json::from_slice::<RecordBatch>(&body) else {
        return refuse("not an occam-tcb-bulletin-batch/v1 document (a field missing, unknown or of another type)");
    };
    if batch.schema != BATCH_SCHEMA {
        return refuse(&format!("schema: {BATCH_SCHEMA}"));
    }
    if batch.records.is_empty() || batch.records.len() > MAX_BATCH_RECORDS {
        return refuse(&format!("records: 1 to {MAX_BATCH_RECORDS}"));
    }
    let now = Utc::now();
    let mut prepared: Vec<(BulletinRecord, String, String)> = Vec::with_capacity(batch.records.len());
    for r in batch.records {
        if let Some(problem) = record_problem(&r, now) {
            return refuse(&problem);
        }
        let Ok(bytes) = canonical(&r) else { return refuse("a record does not serialise") };
        if bytes.len() > MAX_RECORD_BYTES {
            return refuse(&format!("{}: a record is at most {MAX_RECORD_BYTES} bytes", r.id));
        }
        let sha = sha256_hex(bytes.as_bytes());
        prepared.push((r, sha, bytes));
    }
    let actor = crate::middleware::auth::audit_actor(Some(&identity.0), identity.tenant_id);
    let taken: Vec<(String, String)> = prepared.iter().map(|(r, sha, _)| (r.id.clone(), sha.clone())).collect();
    if state.audit_client.require(records_entry(state.system_tenant_id, &actor, &taken)).await.is_err() {
        return crate::rest::audit_unavailable();
    }
    let mut out = Vec::with_capacity(prepared.len());
    for (r, sha, bytes) in prepared {
        let inserted: Result<Option<(DateTime<Utc>,)>, _> = sqlx::query_as(INSERT_RECORD_SQL)
            .bind(&sha)
            .bind(&r.id)
            .bind(&r.vendor)
            .bind(&bytes)
            .bind(&actor.id)
            .fetch_optional(&state.db)
            .await;
        match inserted {
            Ok(row) => out.push(RecordTaken { id: r.id, record_sha256: sha, created: row.is_some() }),
            Err(e) => {
                tracing::error!(error = %e, "bulletin watch: a record was not stored");
                return error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    OccamErrorCode::KmsUnavailable,
                    "The records could not be stored",
                );
            }
        }
    }
    (StatusCode::OK, Json(BatchReceipt { records: out })).into_response()
}

/// `?include_archived=`.
#[derive(Debug, Deserialize)]
pub struct ListQuery {
    /// List the archived bulletins too.
    pub include_archived: Option<bool>,
}

/// `GET /api/v1/tcb/vulnerabilities`. Administrators only (403); 503 when a
/// table cannot be read, never an empty list.
async fn list(
    State(state): State<AppState>,
    identity: axum::Extension<AuthIdentity>,
    Query(q): Query<ListQuery>,
) -> Response {
    if !identity.is_admin {
        return forbidden();
    }
    let (loaded, reading) = match load_reading(&state.db).await {
        Ok(l) => l,
        Err((what, e)) => return crate::rest::read_unavailable(what, &e),
    };
    let view = view_of_reading(&loaded, reading, tcb_baseline::embedded(), q.include_archived.unwrap_or(false));
    (StatusCode::OK, Json(view)).into_response()
}

fn bad_id() -> Response {
    error_response(
        StatusCode::BAD_REQUEST,
        OccamErrorCode::ValidationFailed,
        "a bulletin id is AMD-SB-N, AMD-SN-N or INTEL-SA-N",
    )
}

fn no_such_bulletin() -> Response {
    error_response(StatusCode::NOT_FOUND, OccamErrorCode::ResourceNotFound, "The watch has no record of this bulletin")
}

/// `GET /api/v1/tcb/vulnerabilities/{id}`. Administrators only (403); 400
/// for an id off its rule, 404 when no record names it, 503 when unreadable.
/// The exposure judges every live enclave ([`live_all`]); the enclaves it
/// concerns are answered one page at a time (`?limit=`, `?offset=`, the
/// other listings' [`crate::rest::scope::PageFilter`], whose `tenant_id`
/// this route does not read), `enclaves_total` saying how many there are.
async fn detail(
    State(state): State<AppState>,
    identity: axum::Extension<AuthIdentity>,
    Path(id): Path<String>,
    Query(page): Query<crate::rest::scope::PageFilter>,
) -> Response {
    if !identity.is_admin {
        return forbidden();
    }
    if !is_amd_id(&id) && !is_intel_id(&id) {
        return bad_id();
    }
    let rows: Vec<RecordRow> = match sqlx::query_as(RECORDS_OF_SQL).bind(&id).fetch_all(&state.db).await {
        Ok(r) => r,
        Err(e) => return crate::rest::read_unavailable("bulletin records", &e),
    };
    let total = i64::try_from(rows.len()).unwrap_or(i64::MAX);
    let history: Vec<StoredRecord> = rows.into_iter().filter_map(checked).collect();
    let Some(newest) = history.first().cloned() else { return no_such_bulletin() };
    let statuses: Vec<StatusEvent> = match sqlx::query_as(STATUSES_OF_SQL).bind(&id).fetch_all(&state.db).await {
        Ok(s) => s,
        Err(e) => return crate::rest::read_unavailable("bulletin statuses", &e),
    };
    let live = match live_all(&state.db).await {
        Ok(l) => l,
        Err(e) => return crate::rest::read_unavailable("live enclaves", &e),
    };
    let mut subjects: Vec<String> = newest.record.cves.iter().map(|c| c.id.clone()).collect();
    subjects.push(id.clone());
    let captures = match crate::rest::tcb_captures::captures_of(&state.db, &subjects).await {
        Ok(c) => c,
        Err(e) => return crate::rest::read_unavailable("bulletin captures", &e),
    };
    let stored = StoredRecord { stored: total, ..newest };
    let (row, enclaves) = row_of(&stored, statuses.first(), tcb_baseline::embedded(), &live);
    let (enclaves_limit, enclaves_offset) = page.bounds(DETAIL_ENCLAVES_LIMIT, DETAIL_ENCLAVES_MAX);
    let enclaves_total = enclaves.len();
    let d = VulnerabilityDetail {
        row,
        enclaves: page_of(enclaves, enclaves_limit, enclaves_offset),
        enclaves_total,
        enclaves_offset,
        enclaves_limit,
        revisions: stored.record.revisions,
        record_history: history
            .into_iter()
            .map(|s| RecordVersion {
                record_sha256: s.sha,
                received_at: s.received_at,
                published: s.record.published,
                revised: s.record.revised,
                title: s.record.title,
                intel_version: s.record.intel_version,
                fixed: s.record.fixed,
            })
            .collect(),
        status_history: statuses,
        captures,
    };
    (StatusCode::OK, Json(d)).into_response()
}

/// The body of a click.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusChange {
    /// One of [`CLICKED_STATUSES`].
    pub status: String,
    /// Required for `on_hold` and `archived`, 1 to 500 characters.
    #[serde(default)]
    pub note: Option<String>,
    /// The key of the record the caller read (the row's `record_sha256`):
    /// required for `approved_for_baseline`; when given, the click is
    /// refused (409) unless it is still the bulletin's newest record.
    #[serde(default)]
    pub record_sha256: Option<String>,
}

/// Why a click is refused, `None` when it holds.
#[must_use]
pub fn status_problem(c: &StatusChange) -> Option<&'static str> {
    if !CLICKED_STATUSES.contains(&c.status.as_str()) {
        return Some("status: new, on_hold, archived or approved_for_baseline");
    }
    match c.record_sha256.as_deref() {
        None if c.status == "approved_for_baseline" => {
            return Some("record_sha256: required to approve, the key of the record that was read");
        }
        Some(k) if k.len() != 64 || !k.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) => {
            return Some("record_sha256: 64 lowercase hexadecimal digits");
        }
        _ => {}
    }
    match c.note.as_deref() {
        None if c.status == "on_hold" || c.status == "archived" => Some("note: required to put on hold or to archive"),
        Some(n) if n.trim().is_empty() || !(1..=500).contains(&n.chars().count()) => Some("note: 1 to 500 characters"),
        Some(n) if n.chars().any(|ch| ch.is_control() && ch != '\n') => Some("note: no control character but a new line"),
        _ => None,
    }
}

/// The answer to a click.
#[derive(Debug, Serialize)]
pub struct StatusReceipt {
    /// The bulletin.
    pub id: String,
    /// Its status now.
    pub status: String,
    /// When.
    pub at: DateTime<Utc>,
    /// The record the click was made on: the bulletin's newest then.
    pub record_sha256: String,
}

/// The `tcb_bulletin.status_changed` entry, under the system tenant; it
/// names the record the click is made on, so that the trail says which
/// values a person approved.
fn status_entry(
    system_tenant: Uuid,
    actor: &AuditActor,
    id: &str,
    from: &str,
    change: &StatusChange,
    record: &str,
) -> AuditEntry {
    AuditEntry {
        tenant_id: system_tenant,
        actor: actor.kind.clone(),
        actor_id: actor.id.clone(),
        action: AuditAction::TcbBulletinStatusChanged,
        enclave_id: None,
        details_plaintext: format!(
            "bulletin:{id} from:{from} to:{} note_chars:{} record:{record}",
            change.status,
            change.note.as_deref().map_or(0, |n| n.chars().count())
        )
        .into_bytes(),
    }
}

/// `POST /api/v1/tcb/vulnerabilities/{id}/status`. Administrators only
/// (403); 400 for an id, a status, a note or a record key off its rule; 404
/// when no record names the bulletin; 409 when the record the caller read is
/// no longer the bulletin's newest; audited first (503 without the entry).
/// The click is stored with the key of the newest record.
async fn set_status(
    State(state): State<AppState>,
    identity: axum::Extension<AuthIdentity>,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    if !identity.is_admin {
        return forbidden();
    }
    if !is_amd_id(&id) && !is_intel_id(&id) {
        return bad_id();
    }
    let Ok(change) = serde_json::from_slice::<StatusChange>(&body) else {
        return error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, "body: {status, note, record_sha256}");
    };
    if let Some(p) = status_problem(&change) {
        return error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, p);
    }
    let newest: String = match sqlx::query_scalar::<_, String>(NEWEST_RECORD_KEY_SQL).bind(&id).fetch_optional(&state.db).await {
        Ok(Some(key)) => key,
        Ok(None) => return no_such_bulletin(),
        Err(e) => return crate::rest::read_unavailable("bulletin records", &e),
    };
    if change.record_sha256.as_deref().is_some_and(|read| read != newest) {
        return error_response(
            StatusCode::CONFLICT,
            OccamErrorCode::ValidationFailed,
            "The bulletin's record changed since it was read: read it again, then set its status",
        );
    }
    let previous: Option<StatusEvent> = match sqlx::query_as(STATUSES_OF_SQL).bind(&id).fetch_optional(&state.db).await {
        Ok(p) => p,
        Err(e) => return crate::rest::read_unavailable("bulletin statuses", &e),
    };
    let from = previous.map_or_else(|| "new".to_owned(), |p| p.status);
    let actor = crate::middleware::auth::audit_actor(Some(&identity.0), identity.tenant_id);
    if state.audit_client.require(status_entry(state.system_tenant_id, &actor, &id, &from, &change, &newest)).await.is_err() {
        return crate::rest::audit_unavailable();
    }
    let inserted: Result<(DateTime<Utc>,), _> = sqlx::query_as(INSERT_STATUS_SQL)
        .bind(Uuid::new_v4())
        .bind(&id)
        .bind(&change.status)
        .bind(change.note.as_deref())
        .bind(&actor.id)
        .bind(&newest)
        .fetch_one(&state.db)
        .await;
    match inserted {
        Ok((at,)) => {
            (StatusCode::OK, Json(StatusReceipt { id, status: change.status, at, record_sha256: newest })).into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "a bulletin's status was not stored");
            error_response(StatusCode::SERVICE_UNAVAILABLE, OccamErrorCode::KmsUnavailable, "The status could not be stored")
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use occam_shared::tcb_baseline::PostureVerdict;

    pub fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-01T10:30:00Z").expect("a time").with_timezone(&Utc)
    }

    /// AMD-SB-3059 as the watch writes it from the captured page.
    pub fn amd_3059() -> serde_json::Value {
        serde_json::json!({
            "schema": RECORD_SCHEMA,
            "id": "AMD-SB-3059",
            "vendor": "amd",
            "technology": "SEV-SNP",
            "title": "AMD SEV-SNP Insufficient Granularity of Access Control",
            "published": "2026-11-10",
            "revised": "2026-11-10",
            "intel_version": null,
            "cves": [{"id": "CVE-2026-0462", "cvss": {"version": "4.0", "score": 5.9, "severity": "MEDIUM",
                      "vector": "CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N", "source": "nvd"}}],
            "generations": ["Milan", "Genoa", "Turin"],
            "fixed": {
                "Turin": {"firmware": "TurinPI_1.0.0.C", "firmware_release": "Target release planned for Dec'26",
                          "released": false, "sev_firmware": "SEV 1.3A.0A", "min": {"snp": 8}},
                "Genoa": {"firmware": "GenoaPI_1.0.0.K", "firmware_release": "2026-11-10", "released": true,
                          "sev_firmware": "SEV 1.3A.04", "min": {"snp": 30}},
                "Milan": {"firmware": "MilanPI-SP3_1.0.0.L", "firmware_release": null, "released": null,
                          "sev_firmware": "SEV 1.3A.03", "min": {"snp": 31}}
            },
            "revisions": [{"date": "2026-11-10", "description": "Initial version"}],
            "captures": [{"source": "amd-bulletin",
                          "url": "https://www.amd.com/en/resources/product-security/bulletin/amd-sb-3059.html",
                          "sha256": "ab".repeat(32)}],
            "read_at": "2026-12-01T10:05:00Z"
        })
    }

    pub fn intel_01580() -> serde_json::Value {
        serde_json::json!({
            "schema": RECORD_SCHEMA, "id": "INTEL-SA-01580", "vendor": "intel", "technology": "TDX",
            "title": "Intel TDX Module Advisory", "published": "2026-11-10", "revised": "2026-11-12",
            "intel_version": "1.0.1",
            "cves": [{"id": "CVE-2026-61887", "cvss": null}],
            "generations": [], "fixed": {}, "revisions": [], "captures": [], "read_at": "2026-12-01T10:05:00Z"
        })
    }

    pub fn record(v: &serde_json::Value) -> BulletinRecord {
        serde_json::from_value(v.clone()).expect("a record")
    }

    fn problem(v: &serde_json::Value) -> Option<String> {
        match serde_json::from_value::<BulletinRecord>(v.clone()) {
            Ok(r) => record_problem(&r, now()),
            Err(e) => Some(format!("shape: {e}")),
        }
    }

    fn levels(snp: u8, fmc: Option<u8>) -> SnpTcbLevels {
        let v = SnpTcbVersion { fmc, bl: 3, tee: 0, snp, ucode: 98 };
        SnpTcbLevels { reported: v, current: v, committed: v, launch: v, signing: Some(v) }
    }

    pub fn enclave(n: u128, tee: &str, generation: Option<&str>, lv: Option<SnpTcbLevels>, platform: &str) -> LiveEnclave {
        let posture = generation.map(|g| TcbPosture {
            baseline: None,
            generation: Some(g.to_owned()),
            level: tcb_baseline::LEVEL_COMMITTED_LAUNCH_SIGNING.to_owned(),
            verdict: PostureVerdict::Unknown,
            advisories: Vec::new(),
        });
        LiveEnclave {
            enclave_id: Uuid::from_u128(n),
            node_id: Some(format!("node-{n}")),
            tenant_id: Uuid::from_u128(100),
            tee_type: tee.to_owned(),
            platform_id: Some(platform.repeat(64)),
            posture,
            levels: lv,
            tdx_level: None,
            intel_advisories: Vec::new(),
            attested_at: now(),
        }
    }

    /// A TD whose posture is judged against the embedded baseline (the lab
    /// TD's level, Xeon 6542Y), Intel's standard feed listing `intel`.
    fn tdx(n: u128, level: TdxLevel, intel: &[&str]) -> LiveEnclave {
        let mut e = enclave(n, "TDX", None, None, "9");
        e.posture = Some(tcb_baseline::tdx_posture(tcb_baseline::embedded(), &level));
        e.tdx_level = Some(level);
        e.intel_advisories = intel.iter().map(|s| (*s).to_owned()).collect();
        e
    }

    fn lab_6542y() -> TdxLevel {
        TdxLevel {
            fmspc: "b0c06f000000".into(),
            pce_svn: 11,
            sgx_tcb_components: vec![4, 4, 2, 2, 4, 1, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0],
            tee_tcb_svn: Some("0c010400000000000000000000000000".into()),
        }
    }

    fn gnr_6527p() -> TdxLevel {
        TdxLevel {
            fmspc: "70a06d070000".into(),
            pce_svn: 13,
            sgx_tcb_components: vec![8, 8, 2, 2, 7, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0],
            tee_tcb_svn: Some("09030800000000000000000000000000".into()),
        }
    }

    /// TCB-POSTURE Q9d: a record as the watch writes it is taken, AMD and Intel.
    #[test]
    fn tcb_posture_q9d_the_watchs_records_are_taken() {
        assert_eq!(problem(&amd_3059()), None);
        assert_eq!(problem(&intel_01580()), None);
    }

    /// TCB-POSTURE Q9d: every field held to its shape before anything is
    /// written: a page's free text, a host off the list, an unknown key, a
    /// component off the baseline's names, an Intel advisory with a fix.
    #[test]
    fn tcb_posture_q9d_a_record_off_its_rules_is_refused() {
        type Mutation = fn(&mut serde_json::Value);
        let cases: &[(&str, Mutation)] = &[
            ("an unknown key (a page's text)", |v| v["description"] = serde_json::json!("x")),
            ("another schema", |v| v["schema"] = serde_json::json!("occam-tcb-bulletin-record/v2")),
            ("an id off its rule", |v| v["id"] = serde_json::json!("AMD-SB-30<b>")),
            ("an AMD id under Intel", |v| v["vendor"] = serde_json::json!("intel")),
            ("a title with a control character", |v| v["title"] = serde_json::json!("a\u{7}b")),
            ("a title too long", |v| v["title"] = serde_json::json!("x".repeat(201))),
            ("a date not a date", |v| v["published"] = serde_json::json!("2026-13-40")),
            ("a CVE off its rule", |v| v["cves"][0]["id"] = serde_json::json!("CVE-26-1")),
            ("a CVSS above 10", |v| v["cves"][0]["cvss"]["score"] = serde_json::json!(11.0)),
            ("a CVSS severity off the list", |v| v["cves"][0]["cvss"]["severity"] = serde_json::json!("SEVERE")),
            ("a CVSS vector with markup", |v| v["cves"][0]["cvss"]["vector"] = serde_json::json!("<script>")),
            ("a generation off the list", |v| v["generations"] = serde_json::json!(["Rome"])),
            ("a component off the baseline's names", |v| v["fixed"]["Turin"]["min"] = serde_json::json!({"bootloader": 9})),
            ("fmc under Genoa", |v| v["fixed"]["Genoa"]["min"] = serde_json::json!({"fmc": 1})),
            ("a component past 255", |v| v["fixed"]["Turin"]["min"] = serde_json::json!({"snp": 300})),
            ("an empty min", |v| v["fixed"]["Turin"]["min"] = serde_json::json!({})),
            ("a firmware name off the pattern", |v| v["fixed"]["Turin"]["firmware"] = serde_json::json!("<a href>")),
            ("a capture off its host", |v| v["captures"][0]["url"] = serde_json::json!("https://evil.example/x")),
            ("a capture of NVD", |v| v["captures"][0]["source"] = serde_json::json!("nvd")),
            ("a read in the future", |v| v["read_at"] = serde_json::json!("2026-12-02T10:05:00Z")),
            ("an Intel version on AMD", |v| v["intel_version"] = serde_json::json!("1.0")),
        ];
        for (what, change) in cases {
            let mut v = amd_3059();
            change(&mut v);
            assert!(problem(&v).is_some(), "{what} was taken");
        }
        let mut v = intel_01580();
        v["fixed"] = serde_json::json!({"Turin": {"firmware": null, "firmware_release": null, "released": null,
                                                   "sev_firmware": null, "min": {"snp": 1}}});
        assert!(problem(&v).is_some(), "an Intel advisory with a fix was taken");
    }

    /// TCB-POSTURE Q9d: the exposure is the one judging function's: an
    /// enclave below the bulletin's minimum for its generation is
    /// vulnerable, one at it is not, one without levels or of a generation
    /// the bulletin gives no value for is unknown, another TEE type is not
    /// concerned; the action names the platform and the firmware to install,
    /// or says the fix is not released.
    #[test]
    fn tcb_posture_q9d_exposure_is_snp_postures_verdict() {
        let rec = record(&amd_3059());
        let single = single_entry_baseline(&rec);
        let live = [
            enclave(1, "SEV_SNP", Some("Turin"), Some(levels(6, Some(1))), "a"),
            enclave(2, "SEV_SNP", Some("Turin"), Some(levels(8, Some(1))), "a"),
            enclave(3, "SEV_SNP", Some("Genoa"), Some(levels(29, None)), "b"),
            enclave(4, "SEV_SNP", Some("Turin"), None, "a"),
            enclave(5, "TDX", None, None, "c"),
        ];
        let list: Vec<ExposedEnclave> = live.iter().filter_map(|e| judge(&rec, Some(&single), e)).collect();
        assert_eq!(list.len(), 4, "the TD is not concerned");
        let status: Vec<EnclaveExposure> = list.iter().map(|e| e.status).collect();
        assert_eq!(
            status,
            [EnclaveExposure::Vulnerable, EnclaveExposure::Met, EnclaveExposure::Vulnerable, EnclaveExposure::Unknown]
        );
        assert_eq!(list[0].missing, Some(Components { snp: Some(8), ..Components::default() }));
        assert_eq!(list[0].required, Some(Components { snp: Some(8), ..Components::default() }));
        assert_eq!(list[0].level.and_then(|l| l.snp), Some(6));
        let x = exposure_of(&list);
        assert_eq!((x.state.as_str(), x.vulnerable, x.judged, x.unknown), ("vulnerable", 2, 3, 1));
        let a = action_of(&rec, &list);
        assert_eq!(a.kind, "patch_required", "Genoa's fix is released");
        assert_eq!(a.platforms.len(), 2);
        let genoa = a.platforms.iter().find(|p| p.generation.as_deref() == Some("Genoa")).expect("Genoa");
        assert_eq!((genoa.firmware.as_deref(), genoa.fix_released), (Some("GenoaPI_1.0.0.K"), true));
        let turin = a.platforms.iter().find(|p| p.generation.as_deref() == Some("Turin")).expect("Turin");
        assert!(!turin.fix_released, "Turin's PI is a target");
        // Turin alone: the fix is not published.
        let only_turin: Vec<ExposedEnclave> = list.iter().filter(|e| e.generation.as_deref() == Some("Turin")).cloned().collect();
        assert_eq!(action_of(&rec, &only_turin).kind, "fix_not_published");
        // A generation the bulletin gives no value for is unknown.
        let mut no_milan = rec;
        no_milan.fixed.remove("Milan");
        let b = single_entry_baseline(&no_milan);
        let m = judge(&no_milan, Some(&b), &enclave(6, "SEV_SNP", Some("Milan"), Some(levels(1, None)), "d")).expect("concerned");
        assert_eq!(m.status, EnclaveExposure::Unknown);
        assert_eq!(action_of(&no_milan, &[m]).kind, "to_assess");
        assert_eq!(exposure_of(&[]).state, "no_enclave");
    }

    /// TCB-POSTURE Q9d, TDX-POSTURE: an Intel advisory the baseline holds is
    /// read from the posture the verifier computed against it (the lab TD
    /// behind on INTEL-SA-01439, the Xeon 6527P meeting it); one it does not
    /// hold is vulnerable where Intel's standard feed lists it against the
    /// TD's level and unknown where it does not, never met for its silence.
    #[test]
    fn tdx_posture_intel_exposure_reads_the_posture_then_intels_list() {
        let mut held = record(&intel_01580());
        held.id = "INTEL-SA-01439".into();
        let live = [tdx(1, lab_6542y(), &[]), tdx(2, gnr_6527p(), &[]), enclave(3, "SEV_SNP", Some("Turin"), None, "a")];
        let list: Vec<ExposedEnclave> = live.iter().filter_map(|e| judge(&held, None, e)).collect();
        assert_eq!(list.iter().map(|e| e.status).collect::<Vec<_>>(), [EnclaveExposure::Vulnerable, EnclaveExposure::Met]);
        assert!(list[0].advisories.contains(&"INTEL-SA-01439".to_owned()), "{:?}", list[0].advisories);
        assert_eq!(action_of(&held, &list).kind, "patch_required");

        let r = record(&intel_01580());
        let live = [tdx(1, lab_6542y(), &["INTEL-SA-01580", "INTEL-SA-00837"]), tdx(2, gnr_6527p(), &["INTEL-SA-00837"])];
        let list: Vec<ExposedEnclave> = live.iter().filter_map(|e| judge(&r, None, e)).collect();
        assert_eq!(list.iter().map(|e| e.status).collect::<Vec<_>>(), [EnclaveExposure::Vulnerable, EnclaveExposure::Unknown]);
        assert_eq!(action_of(&r, &list).kind, "patch_required");

        // A stored posture of before TDX-POSTURE: Intel's list was the
        // posture, nothing judged it against the baseline, so its silence
        // about an advisory is unknown, never met; a "met" it would carry
        // is not believed either, and what it lists behind stays vulnerable.
        let mut old = enclave(4, "TDX", None, None, "9");
        old.posture = Some(TcbPosture {
            baseline: None,
            generation: None,
            level: tcb_baseline::LEVEL_INTEL.to_owned(),
            verdict: PostureVerdict::Behind,
            advisories: Vec::new(),
        });
        assert_eq!(judge(&r, None, &old).map(|e| e.status), Some(EnclaveExposure::Unknown));
        let advisory = |status| tcb_baseline::AdvisoryPosture { id: r.id.clone(), status, missing: None, of_interest: false };
        if let Some(p) = old.posture.as_mut() {
            p.advisories = vec![advisory(AdvisoryStatus::Met)];
        }
        assert_eq!(judge(&r, None, &old).map(|e| e.status), Some(EnclaveExposure::Unknown));
        if let Some(p) = old.posture.as_mut() {
            p.advisories = vec![advisory(AdvisoryStatus::Behind)];
        }
        assert_eq!(judge(&r, None, &old).map(|e| e.status), Some(EnclaveExposure::Vulnerable));
    }

    /// TCB-POSTURE Q9d: `in_baseline` is computed: the bulletin in service
    /// with the values it holds is `in_baseline` whatever was clicked; a
    /// record stating a value its entry does not hold keeps its status and
    /// says `baseline_differs`.
    #[test]
    fn tcb_posture_q9d_in_baseline_is_computed_never_clicked() {
        let b = tcb_baseline::embedded().expect("the baseline");
        let r = record(&amd_3059());
        assert_eq!(baseline_holds(b, &r), (true, false));
        let click = StatusEvent {
            bulletin_id: r.id.clone(),
            status: "approved_for_baseline".into(),
            note: None,
            actor: "a".into(),
            at: now(),
            record_sha256: Some("c".repeat(64)),
        };
        assert_eq!(effective_status(true, false, Some(&click), &"c".repeat(64)), "in_baseline");
        let mut newer = r;
        newer.fixed.get_mut("Turin").expect("Turin").min = Some(BTreeMap::from([("snp".to_owned(), 9)]));
        assert_eq!(baseline_holds(b, &newer), (true, true));
        assert_eq!(effective_status(true, true, Some(&click), &"c".repeat(64)), "approved_for_baseline");
        assert_eq!(effective_status(false, false, None, &"c".repeat(64)), "new");
        assert_eq!(baseline_holds(b, &record(&intel_01580())), (false, false));
        let mut held = record(&intel_01580());
        held.id = "INTEL-SA-01442".into();
        assert_eq!(baseline_holds(b, &held), (true, false), "an Intel entry of the baseline");
    }

    /// TCB-POSTURE Q9d: the default view hides the archived, sorts the most
    /// exposed first, and counts what the header says.
    #[test]
    fn tcb_posture_q9d_the_view_sorts_hides_and_counts() {
        let amd = record(&amd_3059());
        let mut other = amd.clone();
        other.id = "AMD-SB-4000".into();
        other.published = Some("2026-11-30".into());
        other.revised = None;
        let intel = record(&intel_01580());
        let stored = |r: BulletinRecord| StoredRecord { sha: "c".repeat(64), record: r, received_at: now(), stored: 1 };
        let archived = StatusEvent {
            bulletin_id: "INTEL-SA-01580".into(),
            status: "archived".into(),
            note: Some("no TD".into()),
            actor: "a".into(),
            at: now(),
            record_sha256: Some("c".repeat(64)),
        };
        let loaded = Loaded {
            records: vec![stored(intel), stored(other), stored(amd)],
            statuses: BTreeMap::from([("INTEL-SA-01580".to_owned(), archived)]),
            live: vec![
                enclave(1, "SEV_SNP", Some("Genoa"), Some(levels(29, None)), "b"),
                enclave(2, "SEV_SNP", Some("Genoa"), Some(levels(29, None)), "e"),
            ],
        };
        let b = tcb_baseline::embedded();
        let v = view_of(&loaded, b, false);
        assert_eq!(v.bulletins.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), ["AMD-SB-4000", "AMD-SB-3059"]);
        assert_eq!(v.bulletins[1].status, "in_baseline");
        assert_eq!(v.bulletins[0].status, "new");
        assert_eq!(
            v.summary,
            VulnerabilitySummary { bulletins: 2, new: 1, patch_required: 2, enclaves_vulnerable: 2, fix_not_published: 2 }
        );
        let all = view_of(&loaded, b, true);
        assert_eq!(all.bulletins.len(), 3);
        assert_eq!(all.bulletins[2].status, "archived");
        let keep = keep_subjects(&loaded, b);
        assert!(keep.contains(&"AMD-SB-4000".to_owned()) && keep.contains(&"CVE-2026-0462".to_owned()));
        assert!(!keep.contains(&"INTEL-SA-01580".to_owned()), "archived: its captures age out");
        assert_eq!(v.bulletins[0].max_cvss.as_ref().map(|m| m.cvss.score), Some(5.9));
    }

    /// A view says what its read left out: a list cut at a limit
    /// (`truncated`, the limit itself reached exactly is not a cut) and the
    /// stored records that no longer hash to their key or no longer read
    /// (`records_unreadable`), which were logged and dropped without a
    /// count until 2026-12-06. The list route passes both to the view.
    #[test]
    fn a_view_says_a_cut_read_and_counts_the_records_that_do_not_read() {
        let mut exact: Vec<u8> = vec![0; 3];
        assert!(!cut(&mut exact, 3), "the limit reached exactly is not a cut");
        assert_eq!(exact.len(), 3);
        let mut over: Vec<u8> = vec![0; 4];
        assert!(cut(&mut over, 3));
        assert_eq!(over.len(), 3, "held to the limit");

        let json = canonical(&record(&amd_3059())).expect("a record");
        let row = |sha: String, json: &str| RecordRow {
            record_sha256: sha,
            bulletin_id: "AMD-SB-3059".to_owned(),
            record_json: json.to_owned(),
            received_at: now(),
            stored: 1,
        };
        let (records, unreadable) = checked_all(vec![
            row(sha256_hex(json.as_bytes()), &json),
            row("0".repeat(64), &json),
            row(sha256_hex(b"{}"), "{}"),
        ]);
        assert_eq!((records.len(), unreadable), (1, 2), "a wrong key and a record that does not parse are counted");

        let loaded = Loaded { records, ..Loaded::default() };
        let whole = serde_json::to_value(view_of(&loaded, None, false)).expect("a view");
        assert_eq!((&whole["truncated"], &whole["records_unreadable"]), (&serde_json::json!(false), &serde_json::json!(0)));
        let reading = Reading { truncated: true, bulletins_cut: true, records_unreadable: unreadable };
        let short = serde_json::to_value(view_of_reading(&loaded, reading, None, false)).expect("a view");
        assert_eq!((&short["truncated"], &short["records_unreadable"]), (&serde_json::json!(true), &serde_json::json!(2)));
        assert_eq!(short["bulletins"].as_array().map(Vec::len), Some(1));

        let src = include_str!("tcb_bulletins.rs");
        let handlers = &src[..src.find("pub mod tests {").expect("the tests")];
        assert!(handlers.contains(".bind(MAX_BULLETINS + 1)") && handlers.contains(".bind(MAX_LIVE_ENCLAVES + 1)"));
        assert!(handlers.contains("let view = view_of_reading(&loaded, reading, tcb_baseline::embedded(),"));
    }

    /// TCB-POSTURE Q9d: a click's note is required to put on hold or to
    /// archive, and held to 500 characters.
    #[test]
    fn tcb_posture_q9d_a_click_is_held_to_its_rule() {
        let c = |s: &str, n: Option<&str>| StatusChange {
            status: s.into(),
            note: n.map(str::to_owned),
            record_sha256: Some("c".repeat(64)),
        };
        assert_eq!(status_problem(&c("approved_for_baseline", None)), None);
        assert_eq!(status_problem(&c("archived", Some("not our hardware"))), None);
        assert!(status_problem(&c("archived", None)).is_some());
        assert!(status_problem(&c("on_hold", Some("   "))).is_some());
        assert!(status_problem(&c("on_hold", Some(&"x".repeat(501)))).is_some());
        assert!(status_problem(&c("in_baseline", None)).is_some(), "computed, never clicked");
        assert!(status_problem(&c("new", Some("a\u{1b}[31m"))).is_some());
    }

    /// An approval names the record that was read (2026-12-05): none, or a
    /// key off its shape, is refused; the other statuses may name none.
    #[test]
    fn an_approval_names_the_record_it_was_made_on() {
        let c = |s: &str, n: Option<&str>, k: Option<&str>| StatusChange {
            status: s.into(),
            note: n.map(str::to_owned),
            record_sha256: k.map(str::to_owned),
        };
        let key = "c".repeat(64);
        assert_eq!(status_problem(&c("approved_for_baseline", None, Some(&key))), None);
        assert!(status_problem(&c("approved_for_baseline", None, None)).is_some(), "an approval of nothing read");
        assert_eq!(status_problem(&c("on_hold", Some("wait"), None)), None);
        for bad in [String::new(), "c".to_owned(), "C".repeat(64), "g".repeat(64), "c".repeat(63), "c".repeat(65)] {
            assert!(status_problem(&c("approved_for_baseline", None, Some(&bad))).is_some(), "{bad}");
            assert!(status_problem(&c("on_hold", Some("wait"), Some(&bad))).is_some(), "{bad}");
        }
    }

    /// An approval holds for the record it was made on and for no other: a
    /// record that arrives later under the same id reads `new`, and so does
    /// an approval stored before clicks named their record. The other
    /// statuses follow the bulletin, not the record.
    #[test]
    fn an_approval_lapses_when_another_record_arrives() {
        let click = |status: &str, key: Option<&str>| StatusEvent {
            bulletin_id: "AMD-SB-3059".into(),
            status: status.into(),
            note: None,
            actor: "op".into(),
            at: DateTime::<Utc>::UNIX_EPOCH,
            record_sha256: key.map(str::to_owned),
        };
        let (read, later) = ("c".repeat(64), "d".repeat(64));
        let approved = click("approved_for_baseline", Some(&read));
        assert!(!approval_lapsed(Some(&approved), &read));
        assert_eq!(effective_status(false, false, Some(&approved), &read), "approved_for_baseline");
        assert!(approval_lapsed(Some(&approved), &later));
        assert_eq!(effective_status(false, false, Some(&approved), &later), "new");
        let legacy = click("approved_for_baseline", None);
        assert!(approval_lapsed(Some(&legacy), &read), "a click that names no record approves none");
        assert_eq!(effective_status(false, false, Some(&legacy), &read), "new");
        let held = click("on_hold", Some(&read));
        assert!(!approval_lapsed(Some(&held), &later));
        assert_eq!(effective_status(false, false, Some(&held), &later), "on_hold");
        assert!(!approval_lapsed(None, &read));
        assert_eq!(effective_status(true, false, Some(&approved), &later), "in_baseline", "what is in service is computed");
    }

    /// The entry of a click names the record a person approved, and the
    /// handler reads that key before it writes the entry.
    #[test]
    fn a_click_s_audit_entry_names_its_record() {
        let actor = AuditActor { kind: occam_shared::ActorType::Admin, id: "op".into() };
        let change = StatusChange { status: "approved_for_baseline".into(), note: None, record_sha256: Some("c".repeat(64)) };
        let e = status_entry(Uuid::from_u128(1), &actor, "AMD-SB-3059", "new", &change, &"c".repeat(64));
        assert_eq!(e.action, AuditAction::TcbBulletinStatusChanged);
        assert_eq!(
            String::from_utf8(e.details_plaintext).expect("text"),
            format!("bulletin:AMD-SB-3059 from:new to:approved_for_baseline note_chars:0 record:{}", "c".repeat(64))
        );
        let src = include_str!("tcb_bulletins.rs");
        let handler = &src[src.find("async fn set_status(").expect("the handler")..];
        let key = handler.find("NEWEST_RECORD_KEY_SQL").expect("the newest key is read");
        assert!(key < handler.find(".require(status_entry(").expect("the entry"), "the key is read before the entry names it");
    }

    /// A bulletin's detail judges the whole fleet and answers the enclaves
    /// it concerns a page at a time: the row's exposure counts every one,
    /// `enclaves_total` says how many there are, and the pages put end to
    /// end are the whole list, in order, each enclave once. Until
    /// 2026-12-09 the route read the first [`MAX_LIVE_ENCLAVES`] live
    /// enclaves and said nothing of the rest.
    #[test]
    fn a_details_enclaves_come_in_pages_and_its_exposure_counts_the_fleet() {
        assert_eq!(page_of(vec![1, 2, 3, 4, 5], 2, 0), vec![1, 2]);
        assert_eq!(page_of(vec![1, 2, 3, 4, 5], 2, 4), vec![5]);
        assert_eq!(page_of(vec![1, 2, 3, 4, 5], 2, 5), Vec::<i32>::new());
        assert_eq!(page_of(vec![1, 2, 3, 4, 5], 500, 0).len(), 5);
        assert_eq!(page_of(vec![1, 2, 3], 2, i64::MAX), Vec::<i32>::new());

        let stored = StoredRecord { sha: "a".repeat(64), record: record(&amd_3059()), received_at: now(), stored: 1 };
        let live: Vec<LiveEnclave> =
            (1..=7).map(|n| enclave(n, "SEV_SNP", Some("Turin"), Some(levels(6, Some(1))), "a")).collect();
        let (row, all) = row_of(&stored, None, None, &live);
        assert_eq!(all.len(), 7);
        let filter = |limit, offset| crate::rest::scope::PageFilter { tenant_id: None, limit, offset };
        assert_eq!(filter(None, 0).bounds(DETAIL_ENCLAVES_LIMIT, DETAIL_ENCLAVES_MAX), (100, 0));
        assert_eq!(filter(Some(100_000), -3).bounds(DETAIL_ENCLAVES_LIMIT, DETAIL_ENCLAVES_MAX), (500, 0));
        let mut read: Vec<Uuid> = Vec::new();
        for offset in [0, 3, 6, 9] {
            let (limit, offset) = filter(Some(3), offset).bounds(DETAIL_ENCLAVES_LIMIT, DETAIL_ENCLAVES_MAX);
            read.extend(page_of(all.clone(), limit, offset).into_iter().map(|e| e.enclave_id));
        }
        assert_eq!(read, all.iter().map(|e| e.enclave_id).collect::<Vec<_>>(), "the pages are the list");

        let d = VulnerabilityDetail {
            row,
            enclaves: page_of(all.clone(), 3, 6),
            enclaves_total: all.len(),
            enclaves_offset: 6,
            enclaves_limit: 3,
            record_history: Vec::new(),
            revisions: Vec::new(),
            status_history: Vec::new(),
            captures: Vec::new(),
        };
        let v = serde_json::to_value(&d).expect("a detail");
        assert_eq!(v["enclaves"].as_array().map(Vec::len), Some(1));
        assert_eq!((&v["enclaves_total"], &v["enclaves_offset"], &v["enclaves_limit"]), (&serde_json::json!(7), &serde_json::json!(6), &serde_json::json!(3)));
        let counted = ["judged", "unknown"].iter().filter_map(|k| v["row"]["exposure"][k].as_u64()).sum::<u64>();
        assert_eq!(counted, 7, "the exposure counts the fleet, not the page: {}", v["row"]["exposure"]);

        let src = include_str!("tcb_bulletins.rs");
        let handlers = &src[..src.find("pub mod tests {").expect("the tests")];
        let detail = &handlers[handlers.find("async fn detail(").expect("the handler")..];
        let detail = &detail[..detail.find("\n}\n").expect("its end")];
        assert!(detail.contains("Query(page): Query<crate::rest::scope::PageFilter>"), "the other listings' filter");
        assert!(detail.contains("let live = match live_all(&state.db).await {"), "the whole fleet is judged");
        assert!(detail.contains("page.bounds(DETAIL_ENCLAVES_LIMIT, DETAIL_ENCLAVES_MAX)"));
        assert!(detail.contains("enclaves: page_of(enclaves, enclaves_limit, enclaves_offset),"));
        assert!(detail.contains("let enclaves_total = enclaves.len();"));
        assert!(!detail.contains("LIVE_ENCLAVES_SQL"), "the detail reads the fleet through live_all only");
        let chunks = &handlers[handlers.find("async fn live_chunks(").expect("the reader")..];
        let chunks = &chunks[..chunks.find("\n}\n").expect("its end")];
        assert!(chunks.contains("if read < chunk {"), "it stops on a short chunk only");
        assert!(LIVE_ENCLAVES_SQL.ends_with("ORDER BY e.id LIMIT $1 OFFSET $2"));
    }

    /// The retention's keep list is whole only when every bulletin's newest
    /// record was read: a list cut at [`MAX_BULLETINS`] or a record left out
    /// as unreadable makes it short, a fleet past [`MAX_LIVE_ENCLAVES`] does
    /// not (the list names no enclave).
    #[test]
    fn a_reading_says_whether_every_bulletin_was_read() {
        assert!(Reading::default().every_bulletin_read());
        assert!(Reading { truncated: true, bulletins_cut: false, records_unreadable: 0 }.every_bulletin_read(), "enclaves cut only");
        assert!(!Reading { truncated: true, bulletins_cut: true, records_unreadable: 0 }.every_bulletin_read());
        assert!(!Reading { truncated: false, bulletins_cut: false, records_unreadable: 1 }.every_bulletin_read());
        let src = include_str!("tcb_bulletins.rs");
        let handlers = &src[..src.find("pub mod tests {").expect("the tests")];
        assert!(handlers.contains("Reading { truncated: bulletins_cut || enclaves_cut, bulletins_cut, records_unreadable }"));
    }

    /// TCB-POSTURE Q9d: every write is audited before it is stored.
    #[test]
    fn tcb_posture_q9d_each_write_is_audited_first() {
        let src = include_str!("tcb_bulletins.rs");
        for (handler, entry, write) in [
            ("async fn report_records(", ".require(records_entry(", "sqlx::query_as(INSERT_RECORD_SQL)"),
            ("async fn set_status(", ".require(status_entry(", "sqlx::query_as(INSERT_STATUS_SQL)"),
        ] {
            let body = &src[src.find(handler).expect("the handler")..];
            let audit = body.find(entry).expect("the entry");
            let insert = body.find(write).expect("the write");
            assert!(audit < insert, "{handler}: the audit entry comes first");
        }
        let actor = AuditActor { kind: occam_shared::ActorType::Admin, id: "op".into() };
        let e = records_entry(Uuid::from_u128(1), &actor, &[("AMD-SB-3059".into(), "d".repeat(64))]);
        assert_eq!(e.action, AuditAction::TcbWatchBulletinsReported);
        assert_eq!(String::from_utf8(e.details_plaintext).expect("text"), format!("tcb_bulletin_records:1 AMD-SB-3059={}", "d".repeat(64)));
    }

    /// TCB-POSTURE Q9d: the three tables are append-only by grant.
    #[test]
    fn tcb_posture_q9d_the_tables_are_append_only_by_grant() {
        let schema = include_str!("../../../database/occam_database.sql");
        for grant in GRANTS {
            assert!(schema.contains(grant), "{grant}");
        }
        for table in ["tcb_bulletin_records", "tcb_bulletin_status", "tcb_watch_captures"] {
            for verb in ["UPDATE", "DELETE"] {
                assert!(!schema.contains(&format!("GRANT SELECT, INSERT, {verb} ON {table}")), "{table} {verb}");
            }
        }
    }

    /// TCB-POSTURE Q9d: the canonical bytes are stable: the same record
    /// read back serialises to the same bytes, its key.
    #[test]
    fn tcb_posture_q9d_the_key_is_the_canonical_bytes_hash() {
        let r = record(&amd_3059());
        let a = canonical(&r).expect("bytes");
        let back: BulletinRecord = serde_json::from_str(&a).expect("reads back");
        assert_eq!(canonical(&back).expect("bytes"), a);
        assert!(!a.contains(": ") && a.starts_with("{\"schema\""));
    }
}

/// The statements on a real PostgreSQL (TCB-POSTURE Q9d), on scratch tables
/// with the schema's own column definitions: the newest record per
/// bulletin, the newest click, the live enclaves' newest pass, the insert's
/// idempotence and the purge function's retention.
///
/// ```sh
/// OCCAM_TEST_DATABASE_URL=postgres://postgres@localhost:5432/postgres \
///     cargo test -p occam-api-gw --bins -- --ignored tcb_bulletins::pg_integration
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

    /// The schema's block for the three tables and the function, cut out of
    /// the schema file: the test runs the real definitions.
    fn schema_block() -> &'static str {
        let s = include_str!("../../../database/occam_database.sql");
        let start = s.find("CREATE TABLE IF NOT EXISTS tcb_bulletin_records").expect("the tables");
        let end = s[start..].find("REVOKE ALL ON FUNCTION tcb_watch_capture_purge").expect("the function's end");
        &s[start..start + end]
    }

    #[tokio::test]
    #[ignore = "needs a PostgreSQL database: set OCCAM_TEST_DATABASE_URL"]
    async fn pg_integration_tcb_posture_q9d_the_statements_read_what_was_written() {
        let url = std::env::var("OCCAM_TEST_DATABASE_URL")
            .expect("OCCAM_TEST_DATABASE_URL: this test was asked for and has no database");
        let pool = PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connects");
        let mut conn = pool.acquire().await.expect("a connection");
        let scratch = format!("occam_q9d_it_{}", Uuid::new_v4().simple());
        run(&mut conn, &format!("CREATE SCHEMA {scratch}")).await;
        run(&mut conn, &format!("SET search_path TO {scratch}")).await;
        let outcome = exercise(&mut conn, &scratch).await;
        run(&mut conn, "RESET search_path").await;
        run(&mut conn, &format!("DROP SCHEMA {scratch} CASCADE")).await;
        outcome.expect("each statement read what was written");
    }

    async fn exercise(conn: &mut sqlx::PgConnection, scratch: &str) -> Result<(), String> {
        // The function names its table `public.`: rewritten to the scratch
        // schema here, the definition otherwise the schema's own.
        let block = schema_block().replace("public.tcb_watch_captures", &format!("{scratch}.tcb_watch_captures"));
        sqlx::raw_sql(sqlx::AssertSqlSafe(&*block)).execute(&mut *conn).await.map_err(|e| format!("schema: {e}"))?;
        records(conn).await?;
        statuses(conn).await?;
        live(conn).await?;
        purge(conn).await
    }

    async fn insert_record(conn: &mut sqlx::PgConnection, r: &BulletinRecord) -> Result<bool, String> {
        let bytes = canonical(r).map_err(|e| e.to_string())?;
        let row: Option<(DateTime<Utc>,)> = sqlx::query_as(INSERT_RECORD_SQL)
            .bind(sha256_hex(bytes.as_bytes()))
            .bind(&r.id)
            .bind(&r.vendor)
            .bind(&bytes)
            .bind("op")
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| format!("insert: {e}"))?;
        Ok(row.is_some())
    }

    async fn records(conn: &mut sqlx::PgConnection) -> Result<(), String> {
        let first = super::tests::record(&super::tests::amd_3059());
        let mut second = first.clone();
        second.revised = Some("2026-11-20".into());
        if !insert_record(conn, &first).await? || insert_record(conn, &first).await? {
            return Err("the same bytes stored twice, or the first not stored".into());
        }
        insert_record(conn, &second).await?;
        insert_record(conn, &super::tests::record(&super::tests::intel_01580())).await?;
        let rows: Vec<RecordRow> = sqlx::query_as(NEWEST_RECORDS_SQL)
            .bind(MAX_BULLETINS)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| format!("newest: {e}"))?;
        let got: Vec<(String, i64, Option<String>)> = rows
            .into_iter()
            .filter_map(checked)
            .map(|s| (s.record.id.clone(), s.stored, s.record.revised))
            .collect();
        let want = vec![
            ("AMD-SB-3059".to_owned(), 2, Some("2026-11-20".to_owned())),
            ("INTEL-SA-01580".to_owned(), 1, Some("2026-11-12".to_owned())),
        ];
        if got != want {
            return Err(format!("newest records: {got:?}"));
        }
        let history: Vec<RecordRow> = sqlx::query_as(RECORDS_OF_SQL)
            .bind("AMD-SB-3059")
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| format!("history: {e}"))?;
        if history.len() != 2 {
            return Err(format!("history: {} records", history.len()));
        }
        // A row whose bytes were altered is left out, never served.
        run(conn, "ALTER TABLE tcb_bulletin_records DROP CONSTRAINT tcb_bulletin_records_size").await;
        run(conn, "UPDATE tcb_bulletin_records SET record_json = record_json || ' ' WHERE bulletin_id = 'INTEL-SA-01580'").await;
        let rows: Vec<RecordRow> = sqlx::query_as(NEWEST_RECORDS_SQL)
            .bind(MAX_BULLETINS)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| format!("newest: {e}"))?;
        if rows.into_iter().filter_map(checked).count() != 1 {
            return Err("an altered record was served".into());
        }
        Ok(())
    }

    async fn statuses(conn: &mut sqlx::PgConnection) -> Result<(), String> {
        for (status, note) in [("on_hold", Some("wait")), ("approved_for_baseline", None)] {
            sqlx::query_as::<_, (DateTime<Utc>,)>(INSERT_STATUS_SQL)
                .bind(Uuid::new_v4())
                .bind("AMD-SB-3059")
                .bind(status)
                .bind(note)
                .bind("op")
                .bind((status == "approved_for_baseline").then(|| "c".repeat(64)))
                .fetch_one(&mut *conn)
                .await
                .map_err(|e| format!("status: {e}"))?;
        }
        if sqlx::query("INSERT INTO tcb_bulletin_status (id, bulletin_id, status, actor) VALUES ($1, 'AMD-SB-3059', 'in_baseline', 'op')")
            .bind(Uuid::new_v4())
            .execute(&mut *conn)
            .await
            .is_ok()
        {
            return Err("in_baseline was stored: it is computed, never clicked".into());
        }
        let newest: Vec<StatusEvent> =
            sqlx::query_as(NEWEST_STATUS_SQL).fetch_all(&mut *conn).await.map_err(|e| format!("newest: {e}"))?;
        if newest.len() != 1 || newest[0].status != "approved_for_baseline" {
            return Err(format!("newest status: {newest:?}"));
        }
        if newest[0].record_sha256.as_deref() != Some("c".repeat(64).as_str()) {
            return Err(format!("the approval lost the record it was made on: {newest:?}"));
        }
        if sqlx::query(INSERT_STATUS_SQL)
            .bind(Uuid::new_v4())
            .bind("AMD-SB-3059")
            .bind("approved_for_baseline")
            .bind(None::<String>)
            .bind("op")
            .bind("not a key")
            .execute(&mut *conn)
            .await
            .is_ok()
        {
            return Err("a record key that is not 64 hex digits was stored".into());
        }
        let key: Option<String> = sqlx::query_scalar(NEWEST_RECORD_KEY_SQL)
            .bind("AMD-SB-9999")
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| format!("key: {e}"))?;
        if key.is_some() {
            return Err("a bulletin with no record has one".into());
        }
        Ok(())
    }

    async fn live(conn: &mut sqlx::PgConnection) -> Result<(), String> {
        run(conn, "CREATE TABLE enclaves (id UUID PRIMARY KEY, node_id TEXT NOT NULL, tenant_id UUID NOT NULL, status TEXT NOT NULL)").await;
        run(
            conn,
            "CREATE TABLE attestation_records (id UUID PRIMARY KEY, enclave_id UUID NOT NULL, result TEXT NOT NULL, \
             tee_type TEXT NOT NULL, platform_id TEXT, tcb_posture JSONB, jwt TEXT, attested_at TIMESTAMPTZ NOT NULL)",
        )
        .await;
        let [e1, e2, e3] = [1, 2, 3].map(Uuid::from_u128);
        for (e, status) in [(e1, "verified"), (e2, "revoked"), (e3, "enrolled")] {
            sqlx::query("INSERT INTO enclaves (id, node_id, tenant_id, status) VALUES ($1, 'n', $1, $2)")
                .bind(e)
                .bind(status)
                .execute(&mut *conn)
                .await
                .map_err(|e| format!("enclave: {e}"))?;
        }
        // e1: an older pass, a newer refusal, its newest pass in between.
        for (e, result, ago, generation) in
            [(e1, "pass", 300, "Genoa"), (e1, "pass", 100, "Turin"), (e1, "fail", 10, "Milan"), (e2, "pass", 5, "Turin")]
        {
            sqlx::query(
                "INSERT INTO attestation_records (id, enclave_id, result, tee_type, tcb_posture, attested_at) \
                 VALUES ($1, $2, $3, 'SEV_SNP', $4, NOW() - make_interval(secs => $5))",
            )
            .bind(Uuid::new_v4())
            .bind(e)
            .bind(result)
            .bind(serde_json::json!({"baseline": null, "generation": generation, "level": "x", "verdict": "unknown", "advisories": []}))
            .bind(f64::from(ago))
            .execute(&mut *conn)
            .await
            .map_err(|e| format!("record: {e}"))?;
        }
        let rows: Vec<LiveRow> = sqlx::query_as(LIVE_ENCLAVES_SQL)
            .bind(MAX_LIVE_ENCLAVES)
            .bind(0_i64)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| format!("live: {e}"))?;
        let got: Vec<(Uuid, Option<String>)> = rows
            .into_iter()
            .map(LiveEnclave::from)
            .map(|l| (l.enclave_id, l.posture.and_then(|p| p.generation)))
            .collect();
        // e1's newest PASS (Turin); e2 revoked; e3 never passed.
        if got != vec![(e1, Some("Turin".to_owned()))] {
            return Err(format!("live enclaves: {got:?}"));
        }
        // The detail's reader: the fleet a chunk at a time, every live
        // enclave once and in the order of one read, whatever the chunk.
        let more = [4, 5, 6].map(Uuid::from_u128);
        for e in more {
            sqlx::query("INSERT INTO enclaves (id, node_id, tenant_id, status) VALUES ($1, 'n', $1, 'verified')")
                .bind(e)
                .execute(&mut *conn)
                .await
                .map_err(|e| format!("enclave: {e}"))?;
            sqlx::query(
                "INSERT INTO attestation_records (id, enclave_id, result, tee_type, attested_at) \
                 VALUES ($1, $2, 'pass', 'SEV_SNP', NOW())",
            )
            .bind(Uuid::new_v4())
            .bind(e)
            .execute(&mut *conn)
            .await
            .map_err(|e| format!("record: {e}"))?;
        }
        let want = vec![e1, more[0], more[1], more[2]];
        for chunk in [1, 2, 3, 4, 5, MAX_LIVE_ENCLAVES] {
            let got: Vec<Uuid> =
                live_chunks(conn, chunk).await.map_err(|e| format!("chunks of {chunk}: {e}"))?.into_iter().map(|l| l.enclave_id).collect();
            if got != want {
                return Err(format!("live enclaves in chunks of {chunk}: {got:?}"));
            }
        }
        Ok(())
    }

    async fn purge(conn: &mut sqlx::PgConnection) -> Result<(), String> {
        // (sha digit, subject, days ago): two old captures of a kept subject
        // (the newest kept, the older gone), an old one of a subject not
        // kept (gone), a recent one (kept).
        for (d, subject, days) in [("1", "AMD-SB-3059", 500), ("2", "AMD-SB-3059", 400), ("3", "AMD-SB-1000", 400), ("4", "AMD-SB-1000", 10)] {
            sqlx::query(
                "INSERT INTO tcb_watch_captures (capture_sha256, subject, source, url, content_type, size, fetched_at, \
                 sealed, stored_by, received_at) VALUES ($1, $2, 'amd-bulletin', 'https://www.amd.com/x', 'text/html', 1, \
                 NOW(), '\\x00', 'op', NOW() - make_interval(days => $3))",
            )
            .bind(d.repeat(64))
            .bind(subject)
            .bind(days)
            .execute(&mut *conn)
            .await
            .map_err(|e| format!("capture: {e}"))?;
        }
        let n: i32 = sqlx::query_scalar(crate::rest::tcb_captures::PURGE_SQL)
            .bind(vec!["AMD-SB-3059".to_owned()])
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| format!("purge: {e}"))?;
        let mut left: Vec<String> = sqlx::query_scalar("SELECT left(capture_sha256, 1) FROM tcb_watch_captures")
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| format!("left: {e}"))?;
        left.sort();
        if n != 2 || left != ["2", "4"] {
            return Err(format!("purged {n}, left {left:?}"));
        }
        Ok(())
    }
}
