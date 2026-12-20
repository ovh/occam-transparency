//! The next revision of the bulletin baseline, prepared from the bulletins
//! an administrator approved (TCB-POSTURE Q9d, 2026-12-01;
//! docs/specs/tcb-posture.md section 7.11).
//!
//! `GET /api/v1/tcb/baseline/next` composes the baseline in service
//! (`occam_shared::tcb_baseline::embedded`) with every bulletin whose status
//! is `approved_for_baseline`: an AMD entry from the bulletin's newest
//! record, which is the record the approval was made on (an approval of
//! another record does not hold, `tcb_bulletins::approval_lapsed`), an Intel
//! advisory added to `advisories_of_interest`; revision + 1,
//! issued today (UTC). It renders the file in its own layout (a test holds
//! that rendering the file in service gives its bytes), loads it with the
//! one reader, `tcb_baseline::load` (the refusal code when it does not), and
//! says what it would move: the unified diff against the file in service,
//! the posture every live SEV-SNP enclave would get under it (through
//! `tcb_baseline::snp_posture`, the one judging function), the CHANGELOG
//! line. Read only.
//!
//! **Nothing here puts it in service.** The baseline is compiled into the
//! decision plane and measured, its digest published: a runtime value would
//! break that. `tools/bulletin-watch.py apply-approved`, on the
//! control-plane host's checkout, fetches this, checks it with the
//! independent readers, writes the file and prints the commit; the deploy
//! that follows puts it in service, and the bulletins then read
//! `in_baseline` by themselves.

use std::fmt::Write as _;

use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use chrono::Utc;
use serde::Serialize;
use uuid::Uuid;

use occam_shared::tcb_baseline::{
    self, AmdEntry, Baseline, Components, GenerationFix, IntelEntry, PostureVerdict, TdxComponents, TdxFix, TdxPlatform,
};
use occam_shared::OccamErrorCode;

use crate::middleware::auth::AuthIdentity;
use crate::rest::error_response;
use crate::rest::tcb_bulletins::{self as bulletins, BaselineInService, BulletinRecord, Loaded};
use crate::AppState;

/// The host command that puts a prepared revision into the checkout.
pub const APPLY_COMMAND: &str = "python3 tools/bulletin-watch.py apply-approved";

/// The order the file writes the generations in: newest first.
const FILE_GENERATIONS: [&str; 3] = ["Turin", "Genoa", "Milan"];

/// The JSON text of a string.
fn js(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned())
}

fn opt(s: Option<&String>) -> String {
    s.map_or_else(|| "null".to_owned(), |v| js(v))
}

fn list(items: &[String]) -> String {
    format!("[{}]", items.iter().map(|s| js(s)).collect::<Vec<_>>().join(", "))
}

fn components_text(c: &Components) -> String {
    let parts: Vec<String> = [("fmc", c.fmc), ("bl", c.bl), ("tee", c.tee), ("snp", c.snp), ("ucode", c.ucode)]
        .iter()
        .filter_map(|(k, v)| v.map(|v| format!("\"{k}\": {v}")))
        .collect();
    format!("{{{}}}", parts.join(", "))
}

fn fix_text(f: &GenerationFix) -> String {
    format!(
        "{{\"firmware\": {}, \"sev_firmware\": {}, \"min\": {}}}",
        opt(f.firmware.as_ref()),
        opt(f.sev_firmware.as_ref()),
        f.min.as_ref().map_or_else(|| "null".to_owned(), components_text)
    )
}

fn entry_text(e: &AmdEntry) -> String {
    let fixed: Vec<String> = FILE_GENERATIONS
        .iter()
        .filter_map(|g| e.fixed.get(*g).map(|f| format!("        {}: {}", js(g), fix_text(f))))
        .collect();
    let fixed = if fixed.is_empty() { "{}".to_owned() } else { format!("{{\n{}\n      }}", fixed.join(",\n")) };
    let not_affected = if e.not_affected.is_empty() {
        String::new()
    } else {
        format!(",\n      \"not_affected\": {}", list(&e.not_affected))
    };
    format!(
        "    {{\n      \"id\": {},\n      \"cves\": {},\n      \"published\": {},\n      \"summary\": {},\n      \"source\": {},\n      \"fixed\": {}{}\n    }}",
        js(&e.id),
        list(&e.cves),
        opt(e.published.as_ref()),
        js(&e.summary),
        js(&e.source),
        fixed,
        not_affected
    )
}

fn svns_text(v: &[u8]) -> String {
    format!("[{}]", v.iter().map(u8::to_string).collect::<Vec<_>>().join(", "))
}

fn tdx_components_text(c: &TdxComponents) -> String {
    let mut parts = Vec::new();
    if let Some(s) = &c.sgx {
        parts.push(format!("\"sgx\": {}", svns_text(s)));
    }
    if let Some(p) = c.pcesvn {
        parts.push(format!("\"pcesvn\": {p}"));
    }
    if let Some(t) = &c.tdx {
        parts.push(format!("\"tdx\": {}", svns_text(t)));
    }
    if let Some(m) = &c.tdx_module {
        let ids: Vec<String> = m.iter().map(|(id, svn)| format!("{}: {svn}", js(id))).collect();
        parts.push(format!("\"tdx_module\": {{{}}}", ids.join(", ")));
    }
    format!("{{{}}}", parts.join(", "))
}

fn tdx_fix_text(f: &TdxFix) -> String {
    format!(
        "{{\"tcb_date\": {}, \"tcb_evaluation\": {}, \"min\": {}}}",
        opt(f.tcb_date.as_ref()),
        f.tcb_evaluation.map_or_else(|| "null".to_owned(), |n| n.to_string()),
        f.min.as_ref().map_or_else(|| "null".to_owned(), tdx_components_text)
    )
}

fn intel_entry_text(e: &IntelEntry) -> String {
    let fixed: Vec<String> =
        e.fixed.iter().map(|(fmspc, f)| format!("          {}: {}", js(fmspc), tdx_fix_text(f))).collect();
    let fixed = if fixed.is_empty() { "{}".to_owned() } else { format!("{{\n{}\n        }}", fixed.join(",\n")) };
    format!(
        "      {{\n        \"id\": {},\n        \"cves\": {},\n        \"published\": {},\n        \"summary\": {},\n        \"source\": {},\n        \"fixed\": {}\n      }}",
        js(&e.id),
        list(&e.cves),
        opt(e.published.as_ref()),
        js(&e.summary),
        js(&e.source),
        fixed
    )
}

fn platform_text(fmspc: &str, p: &TdxPlatform) -> String {
    format!(
        "      {}: {{\"tcb_evaluation\": {}, \"tdx_modules\": {}, \"source\": {}}}",
        js(fmspc),
        p.tcb_evaluation,
        list(&p.tdx_modules),
        js(&p.source)
    )
}

/// The `intel` object's text: `advisories_of_interest` alone, as revisions 1
/// and 2 wrote it, when no TDX platform or entry is held; else with
/// `tdx_platforms` (one line per FMSPC) and `tdx` (one line per FMSPC fixed).
fn intel_text(b: &Baseline) -> String {
    let interest = list(&b.intel_advisories_of_interest);
    if b.tdx_platforms.is_empty() && b.intel_tdx.is_empty() {
        return format!("{{\n    \"advisories_of_interest\": {interest}\n  }}");
    }
    let platforms: Vec<String> = b.tdx_platforms.iter().map(|(f, p)| platform_text(f, p)).collect();
    let platforms =
        if platforms.is_empty() { "{}".to_owned() } else { format!("{{\n{}\n    }}", platforms.join(",\n")) };
    let entries = if b.intel_tdx.is_empty() {
        "[]".to_owned()
    } else {
        format!("[\n{}\n    ]", b.intel_tdx.iter().map(intel_entry_text).collect::<Vec<_>>().join(",\n"))
    };
    format!(
        "{{\n    \"advisories_of_interest\": {interest},\n    \"tdx_platforms\": {platforms},\n    \"tdx\": {entries}\n  }}"
    )
}

/// A baseline's file text, in the layout of
/// `control-plane/shared/data/tcb-baseline.json`: two spaces, one line per
/// generation, the generations newest first, one line per FMSPC, LF, a
/// final new line.
#[must_use]
pub fn render(b: &Baseline) -> String {
    let amd = if b.amd.is_empty() {
        "[]".to_owned()
    } else {
        format!("[\n{}\n  ]", b.amd.iter().map(entry_text).collect::<Vec<_>>().join(",\n"))
    };
    format!(
        "{{\n  \"schema\": {},\n  \"revision\": {},\n  \"issued\": {},\n  \"amd\": {},\n  \"intel\": {}\n}}\n",
        js(&b.schema),
        b.revision,
        js(&b.issued),
        amd,
        intel_text(b)
    )
}

/// What a revision does to one bulletin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EntryChange {
    /// The bulletin.
    pub id: String,
    /// `added`, `revised` or `intel_added`.
    pub change: String,
}

/// A component of an entry in service that a record states lower: what a
/// revision would weaken. Never silent: the view names each, and the tools
/// that write the file refuse them unless told to accept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LoweredFloor {
    /// The bulletin.
    pub id: String,
    /// The generation.
    pub generation: String,
    /// `fmc`, `bl`, `tee`, `snp` or `ucode`.
    pub component: String,
    /// The value in service.
    pub from: u8,
    /// The value the record states.
    pub to: u8,
}

/// An entry in service, revised by a record: every value the record states
/// replaces the entry's, its CVEs joined; the summary and the source kept.
/// `not_affected` is the record's when its table was read
/// ([`bulletins::table_read`]), else the entry's, and never names a
/// generation the revised entry fixes.
/// A `min` is revised component by component: a component the record does
/// not state keeps the value in service (a record never removes a
/// requirement by its silence), and one it states lower is replaced and
/// named in the second value.
#[must_use]
pub fn revise(entry: &AmdEntry, r: &BulletinRecord) -> (AmdEntry, Vec<LoweredFloor>) {
    let stated = bulletins::amd_entry_of(r);
    let mut out = entry.clone();
    let mut lowered = Vec::new();
    for c in stated.cves {
        if !out.cves.contains(&c) {
            out.cves.push(c);
        }
    }
    if stated.published.is_some() {
        out.published = stated.published;
    }
    for (g, f) in stated.fixed {
        let held = out.fixed.entry(g.clone()).or_insert(GenerationFix { firmware: None, sev_firmware: None, min: None });
        if f.firmware.is_some() {
            held.firmware = f.firmware;
        }
        if f.sev_firmware.is_some() {
            held.sev_firmware = f.sev_firmware;
        }
        if let Some(new) = f.min {
            let mut merged = held.min.unwrap_or_default();
            let parts: [(&str, Option<u8>, &mut Option<u8>); 5] = [
                ("fmc", new.fmc, &mut merged.fmc),
                ("bl", new.bl, &mut merged.bl),
                ("tee", new.tee, &mut merged.tee),
                ("snp", new.snp, &mut merged.snp),
                ("ucode", new.ucode, &mut merged.ucode),
            ];
            for (name, to, slot) in parts {
                let Some(to) = to else { continue };
                if let Some(from) = *slot {
                    if to < from {
                        lowered.push(LoweredFloor {
                            id: entry.id.clone(),
                            generation: g.clone(),
                            component: name.to_owned(),
                            from,
                            to,
                        });
                    }
                }
                *slot = Some(to);
            }
            held.min = Some(merged);
        }
    }
    let unaffected = if bulletins::table_read(r) { stated.not_affected } else { out.not_affected.clone() };
    out.not_affected = unaffected.into_iter().filter(|g| !out.fixed.contains_key(g)).collect();
    (out, lowered)
}

/// The baseline in service with the approved records applied, revision + 1,
/// issued on `issued`; what each did, and every component it would lower.
#[must_use]
pub fn compose(
    current: &Baseline,
    approved: &[&BulletinRecord],
    issued: &str,
) -> (Baseline, Vec<EntryChange>, Vec<LoweredFloor>) {
    let mut next = current.clone();
    next.revision = current.revision.saturating_add(1);
    issued.clone_into(&mut next.issued);
    let mut changes = Vec::new();
    let mut lowered = Vec::new();
    for r in approved {
        if r.vendor == "intel" {
            // An Intel record states no level (they are read from Intel's TCB
            // info, `tools/bulletin-watch.py`'s proposal): an advisory the
            // baseline holds as an entry stays as it is, another is named.
            if !next.intel_tdx.iter().any(|e| e.id == r.id) && !next.intel_advisories_of_interest.contains(&r.id) {
                next.intel_advisories_of_interest.push(r.id.clone());
                changes.push(EntryChange { id: r.id.clone(), change: "intel_added".into() });
            }
            continue;
        }
        if let Some(i) = next.amd.iter().position(|e| e.id == r.id) {
            let (revised, mut weaker) = revise(&next.amd[i], r);
            next.amd[i] = revised;
            lowered.append(&mut weaker);
            changes.push(EntryChange { id: r.id.clone(), change: "revised".into() });
        } else {
            let mut e = bulletins::amd_entry_of(r);
            e.cves.sort();
            next.amd.push(e);
            changes.push(EntryChange { id: r.id.clone(), change: "added".into() });
        }
    }
    (next, changes, lowered)
}

/// A unified diff of two texts, three lines of context, `---`/`+++` named.
#[must_use]
#[allow(clippy::many_single_char_names, reason = "a, b, i, j, k: the diff algorithm's own names")]
pub fn unified_diff(old: &str, new: &str, old_name: &str, new_name: &str) -> String {
    let a: Vec<&str> = old.lines().collect();
    let b: Vec<&str> = new.lines().collect();
    // The longest common subsequence, table from the end.
    let mut lcs = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            lcs[i][j] = if a[i] == b[j] { lcs[i + 1][j + 1] + 1 } else { lcs[i + 1][j].max(lcs[i][j + 1]) };
        }
    }
    // The edit script: (' ' | '-' | '+', line, old index, new index).
    let mut ops: Vec<(char, &str, usize, usize)> = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        if i < a.len() && j < b.len() && a[i] == b[j] {
            ops.push((' ', a[i], i, j));
            i += 1;
            j += 1;
        } else if i < a.len() && (j == b.len() || lcs[i + 1][j] >= lcs[i][j + 1]) {
            ops.push(('-', a[i], i, j));
            i += 1;
        } else {
            ops.push(('+', b[j], i, j));
            j += 1;
        }
    }
    let changed: Vec<usize> = ops.iter().enumerate().filter(|(_, o)| o.0 != ' ').map(|(k, _)| k).collect();
    if changed.is_empty() {
        return String::new();
    }
    let mut out = format!("--- {old_name}\n+++ {new_name}\n");
    let mut k = 0;
    while k < changed.len() {
        let start = changed[k].saturating_sub(3);
        let mut end = (changed[k] + 4).min(ops.len());
        while k + 1 < changed.len() && changed[k + 1] < end + 3 {
            k += 1;
            end = (changed[k] + 4).min(ops.len());
        }
        let hunk = &ops[start..end];
        let old_start = hunk.first().map_or(0, |o| o.2);
        let new_start = hunk.first().map_or(0, |o| o.3);
        let old_len = hunk.iter().filter(|o| o.0 != '+').count();
        let new_len = hunk.iter().filter(|o| o.0 != '-').count();
        let _ = writeln!(out, "@@ -{},{old_len} +{},{new_len} @@", old_start + 1, new_start + 1);
        for (c, line, _, _) in hunk {
            out.push(*c);
            out.push_str(line);
            out.push('\n');
        }
        k += 1;
    }
    out
}

/// One enclave whose verdict the revision would move.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerdictChange {
    /// The enclave.
    pub enclave_id: Uuid,
    /// Its node id.
    pub node_id: Option<String>,
    /// Its generation.
    pub generation: Option<String>,
    /// Under the baseline in service.
    pub from: PostureVerdict,
    /// Under the next.
    pub to: PostureVerdict,
}

/// What the revision would move.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Impact {
    /// Live SEV-SNP and TDX enclaves judged (their newest pass carries
    /// levels).
    pub judged: usize,
    /// Of them, whose verdict moves.
    pub moved: usize,
    /// The first 200 of them.
    pub changes: Vec<VerdictChange>,
}

/// The posture of every live SEV-SNP enclave under `current` and under
/// `next`, through `snp_posture`, and of every live TDX enclave through
/// `tdx_posture` (TDX-POSTURE).
#[must_use]
pub fn impact(current: &Baseline, next: &Baseline, live: &[bulletins::LiveEnclave]) -> Impact {
    let mut out = Impact::default();
    for e in live {
        let generation = e.posture.as_ref().and_then(|p| p.generation.clone());
        let (from, to) = match (&e.levels, &e.tdx_level) {
            (Some(levels), _) if e.tee_type.starts_with("SEV_SNP") => (
                tcb_baseline::snp_posture(Some(current), generation.as_deref(), levels).verdict,
                tcb_baseline::snp_posture(Some(next), generation.as_deref(), levels).verdict,
            ),
            (_, Some(level)) if e.tee_type.starts_with("TDX") => (
                tcb_baseline::tdx_posture(Some(current), level).verdict,
                tcb_baseline::tdx_posture(Some(next), level).verdict,
            ),
            _ => continue,
        };
        out.judged += 1;
        if from != to {
            out.moved += 1;
            if out.changes.len() < 200 {
                out.changes.push(VerdictChange { enclave_id: e.enclave_id, node_id: e.node_id.clone(), generation, from, to });
            }
        }
    }
    out
}

/// The prepared revision.
#[derive(Debug, Clone, Serialize)]
pub struct NextRevision {
    /// The baseline's next revision.
    pub revision: u32,
    /// Its date.
    pub issued: String,
    /// The file's text.
    pub file: String,
    /// Its SHA-256: the digest every posture will name once in service.
    pub sha256: String,
    /// `null` when the reader loads it, else the rule it breaks.
    pub refusal: Option<String>,
    /// The diff against the file in service.
    pub diff: String,
    /// The line for CHANGELOG.md.
    pub changelog_line: String,
    /// What each approved bulletin did.
    pub entries: Vec<EntryChange>,
    /// Every component the revision would lower against the baseline in
    /// service; empty for a revision that only adds or raises. The tools
    /// that write the file refuse a revision that lowers one unless told
    /// `--acknowledge-lowered`.
    pub lowered: Vec<LoweredFloor>,
    /// What it would move.
    pub impact: Impact,
}

/// `GET /api/v1/tcb/baseline/next`.
#[derive(Debug, Serialize)]
pub struct NextBaselineView {
    /// The baseline in service.
    pub in_service: Option<BaselineInService>,
    /// The bulletins approved and not yet in it.
    pub approved: Vec<String>,
    /// The revision, `null` when nothing is approved.
    pub next: Option<NextRevision>,
    /// [`APPLY_COMMAND`].
    pub apply_command: String,
}

/// The CHANGELOG line of a revision.
#[must_use]
pub fn changelog_line(revision: u32, issued: &str, changes: &[EntryChange]) -> String {
    let what: Vec<String> = changes
        .iter()
        .map(|c| match c.change.as_str() {
            "added" => format!("{} added", c.id),
            "revised" => format!("{} revised", c.id),
            _ => format!("{} named among the Intel advisories of interest", c.id),
        })
        .collect();
    format!(
        "- TCB baseline revision {revision} ({issued}): {}. Prepared by the control plane from the bulletins approved in the \
         Vulnerabilities tab (`GET /api/v1/tcb/baseline/next`), written by `bulletin-watch.py apply-approved`; \
         in service once deployed (the decision plane's measurement moves).",
        what.join("; ")
    )
}

/// The view, from what was read: the approved bulletins not yet held as
/// approved, composed on `current`, dated `issued`.
#[must_use]
pub fn view_of(loaded: &Loaded, current: Option<&Baseline>, issued: &str) -> NextBaselineView {
    let mut approved_records: Vec<&BulletinRecord> = Vec::new();
    for stored in &loaded.records {
        let r = &stored.record;
        let (in_b, differs) = current.map_or((false, false), |b| bulletins::baseline_holds(b, r));
        if bulletins::effective_status(in_b, differs, loaded.statuses.get(&r.id), &stored.sha) == "approved_for_baseline" {
            approved_records.push(r);
        }
    }
    approved_records.sort_by(|a, b| a.id.cmp(&b.id));
    let approved: Vec<String> = approved_records.iter().map(|r| r.id.clone()).collect();
    let next = match current {
        Some(b) if !approved_records.is_empty() => {
            let (next, entries, lowered) = compose(b, &approved_records, issued);
            let file = render(&next);
            let sha256 = crate::rest::tcb_watch::sha256_hex(file.as_bytes());
            let (refusal, imp) = match tcb_baseline::load(&file) {
                Ok(loaded_next) => (None, impact(b, &loaded_next, &loaded.live)),
                Err(e) => (Some(e.code().to_owned()), Impact::default()),
            };
            let diff = unified_diff(tcb_baseline::EMBEDDED, &file, "tcb-baseline.json (in service)", "tcb-baseline.json (next)");
            Some(NextRevision {
                revision: next.revision,
                issued: next.issued.clone(),
                changelog_line: changelog_line(next.revision, &next.issued, &entries),
                file,
                sha256,
                refusal,
                diff,
                entries,
                lowered,
                impact: imp,
            })
        }
        _ => None,
    };
    NextBaselineView {
        in_service: current.map(|b| BaselineInService { revision: b.revision, digest: b.digest.clone(), issued: b.issued.clone() }),
        approved,
        next,
        apply_command: APPLY_COMMAND.to_owned(),
    }
}

const ADMIN_ONLY: &str = "the baseline's next revision is the operator's";

/// The routes, under `/api/v1`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/tcb/baseline/next", get(next_view))
        .route("/tcb/baseline/next/file", get(next_file))
        .route("/tcb/baseline/next/diff", get(next_diff))
}

#[allow(clippy::result_large_err, reason = "the error is the answer the handler returns as it is")]
async fn prepared(state: &AppState, identity: &AuthIdentity) -> Result<NextBaselineView, Response> {
    if !identity.is_admin {
        return Err(error_response(StatusCode::FORBIDDEN, OccamErrorCode::InsufficientRole, ADMIN_ONLY));
    }
    let loaded = bulletins::load(&state.db).await.map_err(|(what, e)| crate::rest::read_unavailable(what, &e))?;
    Ok(view_of(&loaded, tcb_baseline::embedded(), &Utc::now().format("%Y-%m-%d").to_string()))
}

/// `GET /api/v1/tcb/baseline/next`. Administrators only (403); 503 when a
/// table cannot be read.
async fn next_view(State(state): State<AppState>, identity: axum::Extension<AuthIdentity>) -> Response {
    match prepared(&state, &identity).await {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(r) => r,
    }
}

fn attachment(name: &str, body: String) -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_owned()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\"")),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_owned()),
            (header::CACHE_CONTROL, "no-store".to_owned()),
        ],
        body,
    )
        .into_response()
}

fn nothing_to_serve(why: &str) -> Response {
    error_response(StatusCode::CONFLICT, OccamErrorCode::ValidationFailed, why)
}

/// The file or the diff of the prepared revision: 409 when nothing is
/// approved or the reader refuses the file.
fn served(v: NextBaselineView, diff: bool) -> Response {
    let Some(next) = v.next else { return nothing_to_serve("No bulletin is approved for the baseline") };
    if let Some(code) = next.refusal {
        return nothing_to_serve(&format!("The prepared baseline is refused by its reader: {code}"));
    }
    if diff {
        attachment(&format!("tcb-baseline-r{}.diff", next.revision), next.diff)
    } else {
        attachment("tcb-baseline.json", next.file)
    }
}

/// `GET /api/v1/tcb/baseline/next/file`: the file, an attachment.
async fn next_file(State(state): State<AppState>, identity: axum::Extension<AuthIdentity>) -> Response {
    match prepared(&state, &identity).await {
        Ok(v) => served(v, false),
        Err(r) => r,
    }
}

/// `GET /api/v1/tcb/baseline/next/diff`: the diff, an attachment.
async fn next_diff(State(state): State<AppState>, identity: axum::Extension<AuthIdentity>) -> Response {
    match prepared(&state, &identity).await {
        Ok(v) => served(v, true),
        Err(r) => r,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rest::tcb_bulletins::tests::{amd_3059, enclave, intel_01580, now, record};
    use crate::rest::tcb_bulletins::{StatusEvent, StoredRecord};
    use occam_shared::types::{SnpTcbLevels, SnpTcbVersion};
    use std::collections::BTreeMap;

    fn current() -> &'static Baseline {
        tcb_baseline::embedded().expect("the baseline in service")
    }

    /// TCB-POSTURE Q9d: rendering the baseline in service gives its bytes:
    /// the file's own layout, so the diff shows what moved and nothing else.
    #[test]
    fn tcb_posture_q9d_rendering_the_file_in_service_gives_its_bytes() {
        assert_eq!(render(current()), tcb_baseline::EMBEDDED);
    }

    fn levels(snp: u8) -> SnpTcbLevels {
        let v = SnpTcbVersion { fmc: Some(1), bl: 3, tee: 0, snp, ucode: 98 };
        SnpTcbLevels { reported: v, current: v, committed: v, launch: v, signing: Some(v) }
    }

    fn stored(r: BulletinRecord) -> StoredRecord {
        StoredRecord { sha: "c".repeat(64), record: r, received_at: now(), stored: 1 }
    }

    fn approved(id: &str) -> (String, StatusEvent) {
        (
            id.to_owned(),
            StatusEvent {
                bulletin_id: id.to_owned(),
                status: "approved_for_baseline".into(),
                note: None,
                actor: "op".into(),
                at: now(),
                record_sha256: Some("c".repeat(64)),
            },
        )
    }

    /// TCB-POSTURE Q9d: approving a new bulletin, a revision of one in
    /// service and an Intel advisory prepares revision + 1 that the one
    /// reader loads, with its diff, its CHANGELOG line and the verdicts it
    /// would move; nothing approved prepares nothing.
    #[test]
    fn tcb_posture_q9d_approved_bulletins_make_the_next_revision() {
        let mut new_one = record(&amd_3059());
        new_one.id = "AMD-SB-4000".into();
        new_one.fixed.retain(|g, _| g == "Turin");
        new_one.fixed.get_mut("Turin").expect("Turin").min = Some(BTreeMap::from([("snp".to_owned(), 9)]));
        let mut revised = record(&amd_3059());
        revised.fixed.get_mut("Genoa").expect("Genoa").min = Some(BTreeMap::from([("snp".to_owned(), 31)]));
        let intel = record(&intel_01580());
        let loaded = Loaded {
            records: vec![stored(new_one), stored(revised), stored(intel)],
            statuses: [approved("AMD-SB-4000"), approved("AMD-SB-3059"), approved("INTEL-SA-01580")].into_iter().collect(),
            live: vec![enclave(1, "SEV_SNP", Some("Turin"), Some(levels(8)), "a")],
        };
        let v = view_of(&loaded, Some(current()), "2026-12-02");
        assert_eq!(v.approved, ["AMD-SB-3059", "AMD-SB-4000", "INTEL-SA-01580"]);
        let next = v.next.expect("a revision");
        assert_eq!(next.refusal, None, "the reader loads it");
        assert_eq!(next.revision, current().revision + 1);
        let loaded_next = tcb_baseline::load(&next.file).expect("loads");
        assert_eq!(loaded_next.digest, next.sha256);
        assert_eq!(render(&loaded_next), next.file, "render and load agree");
        assert_eq!(loaded_next.for_generation("Genoa").and_then(|c| c.snp), Some(31));
        assert_eq!(loaded_next.amd.iter().find(|e| e.id == "AMD-SB-3059").map(|e| e.summary.as_str()),
            Some("a malicious hypervisor attacking SEV-SNP guests"), "the summary in service kept");
        // Appended to the revision in service's own (three since revision 4).
        let mut interest = current().intel_advisories_of_interest.clone();
        interest.push("INTEL-SA-01580".to_owned());
        assert_eq!(loaded_next.intel_advisories_of_interest, interest);
        let (from, to) = (current().revision, current().revision + 1);
        assert!(
            next.diff.contains(&format!("-  \"revision\": {from},")) && next.diff.contains(&format!("+  \"revision\": {to},")),
            "{}",
            next.diff
        );
        assert!(next.diff.contains("+      \"id\": \"AMD-SB-4000\","));
        assert!(next.changelog_line.contains(&format!("revision {to}")) && next.changelog_line.contains("AMD-SB-4000 added"));
        assert_eq!(loaded_next.intel_tdx, current().intel_tdx, "the Intel entries in service kept");
        assert!(!next.changelog_line.contains('\u{2014}') && !next.changelog_line.contains('\u{2013}'));
        // The Turin enclave at snp 8 meets 3059 and not 4000 (snp 9).
        assert_eq!((next.impact.judged, next.impact.moved), (1, 1));
        assert_eq!((next.impact.changes[0].from, next.impact.changes[0].to), (PostureVerdict::Current, PostureVerdict::Behind));
        let none = view_of(&Loaded::default(), Some(current()), "2026-12-02");
        assert!(none.next.is_none() && none.approved.is_empty());
        assert_eq!(none.apply_command, APPLY_COMMAND);
    }

    /// The final verification of 2026-12-05: an approval is of one record.
    /// A record that arrives later under an approved id is not in the next
    /// revision until it is approved itself, and neither is a bulletin
    /// approved before clicks named their record.
    #[test]
    fn an_approval_holds_for_the_record_it_was_made_on_only() {
        let mut r = record(&amd_3059());
        r.id = "AMD-SB-4000".into();
        let on = |sha: &str, approved_on: Option<&str>| {
            let mut click = approved("AMD-SB-4000");
            click.1.record_sha256 = approved_on.map(str::to_owned);
            let loaded = Loaded {
                records: vec![StoredRecord { sha: sha.to_owned(), ..stored(r.clone()) }],
                statuses: std::iter::once(click).collect(),
                live: Vec::new(),
            };
            view_of(&loaded, Some(current()), "2026-12-06")
        };
        let same = "c".repeat(64);
        let other = "d".repeat(64);
        assert_eq!(on(&same, Some(&same)).approved, ["AMD-SB-4000"]);
        let newer = on(&other, Some(&same));
        assert!(newer.approved.is_empty() && newer.next.is_none(), "approved on another record: nothing prepared");
        let legacy = on(&same, None);
        assert!(legacy.approved.is_empty() && legacy.next.is_none(), "a click naming no record approves none");
    }

    /// The final verification of 2026-12-05: a revision never weakens the
    /// baseline in silence. A component the record does not state keeps the
    /// value in service; one it states lower is taken and named.
    #[test]
    fn a_revision_names_what_it_lowers_and_keeps_what_it_does_not_state() {
        let held = current().amd.iter().find(|e| e.id == "AMD-SB-3059").expect("3059 in service");
        let turin = held.fixed.get("Turin").and_then(|f| f.min).expect("Turin's components");
        let snp = turin.snp.expect("an snp requirement in service");
        assert!(snp > 0);
        // The record states a lower snp and nothing else for Turin.
        let mut r = record(&amd_3059());
        r.fixed.get_mut("Turin").expect("Turin").min = Some(BTreeMap::from([("snp".to_owned(), snp - 1)]));
        let (revised, lowered) = revise(held, &r);
        let after = revised.fixed.get("Turin").and_then(|f| f.min).expect("Turin still held");
        assert_eq!(after.snp, Some(snp - 1));
        assert_eq!((after.fmc, after.bl, after.tee, after.ucode), (turin.fmc, turin.bl, turin.tee, turin.ucode), "unstated components kept");
        assert_eq!(
            lowered,
            [LoweredFloor { id: "AMD-SB-3059".into(), generation: "Turin".into(), component: "snp".into(), from: snp, to: snp - 1 }]
        );
        // The same record as the entry, or a higher value, lowers nothing.
        assert_eq!(revise(held, &record(&amd_3059())).1, Vec::<LoweredFloor>::new());
        r.fixed.get_mut("Turin").expect("Turin").min = Some(BTreeMap::from([("snp".to_owned(), snp + 1)]));
        assert_eq!(revise(held, &r).1, Vec::<LoweredFloor>::new());
        // And the view carries it.
        r.fixed.get_mut("Turin").expect("Turin").min = Some(BTreeMap::from([("snp".to_owned(), snp - 1)]));
        let loaded = Loaded {
            records: vec![stored(r)],
            statuses: std::iter::once(approved("AMD-SB-3059")).collect(),
            live: Vec::new(),
        };
        let next = view_of(&loaded, Some(current()), "2026-12-06").next.expect("a revision");
        assert_eq!(next.lowered.len(), 1);
        assert_eq!((next.lowered[0].from, next.lowered[0].to), (snp, snp - 1));
    }

    /// AMD-SB-3058 as the watch reads it: its table names Turin alone, and
    /// AMD's note under it says the products left out are believed not
    /// affected. Revision 4 holds the entry without saying so, so every Milan
    /// and Genoa platform was unknown (the user's decision of 2026-12-08).
    fn amd_3058(held: &AmdEntry) -> BulletinRecord {
        let turin = held.fixed.get("Turin").expect("Turin in service");
        let mut v = amd_3059();
        v["id"] = serde_json::json!("AMD-SB-3058");
        v["cves"] = serde_json::json!(held.cves.iter().map(|c| serde_json::json!({"id": c, "cvss": null})).collect::<Vec<_>>());
        v["published"] = serde_json::json!(held.published);
        v["generations"] = serde_json::json!(["Turin"]);
        v["fixed"] = serde_json::json!({"Turin": {
            "firmware": turin.firmware, "firmware_release": null, "released": null,
            "sev_firmware": turin.sev_firmware, "min": {"snp": turin.min.and_then(|m| m.snp).expect("snp")}}});
        record(&v)
    }

    /// The generations a bulletin's table leaves out are written
    /// `not_affected`: the omission alone is a difference to approve, the
    /// revision writes the key, the reader loads it, and a Milan platform
    /// becomes current. A record whose page was not captured says nothing
    /// of them and leaves the entry as it is.
    #[test]
    fn a_table_that_leaves_generations_out_writes_them_not_affected() {
        // The baseline in service with no entry saying a generation is not
        // affected (revision 4's state), so that a revision that writes some
        // does not take this test's premise away (revision 4 had to be
        // written into tests by hand; see tools/sync-baseline-copies.py).
        let mut base = current().clone();
        for e in &mut base.amd {
            e.not_affected.clear();
        }
        let base = &base;
        let held = base.amd.iter().find(|e| e.id == "AMD-SB-3058").expect("3058 in service");
        let r = amd_3058(held);
        assert_eq!(bulletins::not_affected_of(&r), ["Genoa", "Milan"]);
        assert_eq!(bulletins::baseline_holds(base, &r), (true, true));
        let (revised, lowered) = revise(held, &r);
        assert_eq!(revised.not_affected, ["Genoa", "Milan"]);
        assert_eq!((revised.fixed, lowered), (held.fixed.clone(), Vec::new()), "only the omission moves");
        let loaded = Loaded {
            records: vec![stored(r.clone())],
            statuses: std::iter::once(approved("AMD-SB-3058")).collect(),
            live: Vec::new(),
        };
        let next = view_of(&loaded, Some(base), "2026-12-08").next.expect("a revision");
        assert_eq!(next.refusal, None, "the reader loads it");
        let b = tcb_baseline::load(&next.file).expect("loads");
        assert_eq!(render(&b), next.file, "render and load agree");
        assert!(next.file.contains("      \"not_affected\": [\"Genoa\", \"Milan\"]"), "{}", next.file);
        let milan = tcb_baseline::snp_posture(Some(&b), Some("Milan"), &levels(31));
        assert_eq!(milan.verdict, PostureVerdict::Current, "{milan:?}");
        // AMD-SB-3054 still names no Genoa value until its own record is approved.
        let genoa = tcb_baseline::snp_posture(Some(&b), Some("Genoa"), &levels(30));
        assert_eq!(genoa.verdict, PostureVerdict::Unknown, "{genoa:?}");
        // Not captured: nothing said of the others.
        let mut unread = r;
        unread.captures.clear();
        assert_eq!(bulletins::not_affected_of(&unread), Vec::<String>::new());
        assert_eq!(revise(held, &unread).0.not_affected, held.not_affected);
        assert_eq!(bulletins::baseline_holds(base, &unread), (true, false));
        // A generation the entry fixes is never written not affected.
        let mut fixes_milan = held.clone();
        fixes_milan.fixed.insert("Milan".into(), held.fixed["Turin"].clone());
        assert_eq!(revise(&fixes_milan, &amd_3058(held)).0.not_affected, ["Genoa"]);
    }

    /// TCB-POSTURE Q9d: a record the reader would refuse is said, never
    /// served as a file: fmc stated for Genoa cannot reach the file.
    #[test]
    fn tcb_posture_q9d_a_refused_revision_is_said_not_served() {
        let mut r = record(&amd_3059());
        r.id = "AMD-SB-4001".into();
        r.title = String::new();
        let loaded = Loaded {
            records: vec![stored(r)],
            statuses: std::iter::once(approved("AMD-SB-4001")).collect(),
            live: Vec::new(),
        };
        let v = view_of(&loaded, Some(current()), "2026-12-02");
        assert_eq!(v.next.as_ref().and_then(|n| n.refusal.as_deref()), Some("summary"));
        assert_eq!(served(v, false).status(), StatusCode::CONFLICT);
    }

    /// TCB-POSTURE Q9d: the diff is a unified diff: context, hunks, nothing
    /// for equal texts.
    #[test]
    fn tcb_posture_q9d_the_diff_is_unified() {
        assert_eq!(unified_diff("a\nb\n", "a\nb\n", "x", "y"), "");
        let d = unified_diff("a\nb\nc\n", "a\nB\nc\nd\n", "x", "y");
        assert_eq!(d, "--- x\n+++ y\n@@ -1,3 +1,4 @@\n a\n-b\n+B\n c\n+d\n");
    }
}
