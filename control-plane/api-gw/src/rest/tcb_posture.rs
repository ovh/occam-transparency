//! `GET /api/v1/tcb/posture`: the firmware posture of the fleet, for the
//! administrator's cockpit (TCB-POSTURE P3, 2026-11-30; the dashboard lot P4
//! reads it).
//!
//! Read only, computed from stored records: the posture each result carried
//! (`attestation_records.tcb_posture`, verifier-svc's, never recomputed here)
//! and the platform it came from (`attestation_records.platform_id`, an
//! operator's key that no tenant sees). Warn only, as the posture is: nothing
//! here refuses anything. Administrators only, since a platform id across
//! tenants says which cVMs share a host.
//!
//! The answer, field by field, is documented in `docs/api/rest.md` and the
//! OpenAPI document (`TcbPostureView`); the dashboard's type is held to it.

use std::collections::BTreeMap;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

use occam_shared::tcb_baseline::{AdvisoryPosture, BaselineRef, PostureVerdict, TcbPosture};
use occam_shared::OccamErrorCode;

use crate::middleware::auth::AuthIdentity;
use crate::AppState;

use super::error_response;

/// How far back a record counts for the platform view: one day.
pub const WINDOW_SECS: i64 = 86_400;

/// The most records the view reads (newest per enclave within the window).
pub const MAX_RECORDS: i64 = 5_000;

/// The newest record of each enclave, within the window, that names a
/// platform and carries a posture, newest platform first.
const NEWEST_SQL: &str = "SELECT enclave_id, tenant_id, platform_id, tee_type, tcb_posture, jwt, attested_at, \
            node_id, status FROM ( \
       SELECT DISTINCT ON (ar.enclave_id) ar.enclave_id, ar.tenant_id, ar.platform_id, ar.tee_type, \
              ar.tcb_posture, ar.jwt, ar.attested_at, e.node_id, e.status \
         FROM attestation_records ar LEFT JOIN enclaves e ON e.id = ar.enclave_id \
        WHERE ar.platform_id IS NOT NULL AND ar.tcb_posture IS NOT NULL \
          AND ar.attested_at > NOW() - make_interval(secs => $1) \
        ORDER BY ar.enclave_id, ar.attested_at DESC) newest \
     ORDER BY platform_id, attested_at DESC LIMIT $2";

/// Enclaves enrolled or verified whose newest passing record carries the
/// outcome of a report-only posture requirement (TCB-POSTURE P8b), by that
/// outcome: `compliant` (met) or `non_compliant` (not met, recorded and not
/// refused). An enclave whose newest pass carries none (no such policy, or a
/// record of before) is not counted. The newest PASS, as
/// `ENCLAVES_BY_POSTURE_SQL` reads it: a report outcome never refuses, so the
/// record that carries it is a pass.
pub const REPORT_COMPLIANCE_SQL: &str = "SELECT CASE WHEN (c.compliance->>'met') = 'true' \
            THEN 'compliant' ELSE 'non_compliant' END, count(*) \
     FROM enclaves e \
     JOIN LATERAL (SELECT ar.posture_compliance AS compliance FROM attestation_records ar \
                    WHERE ar.enclave_id = e.id AND ar.result = 'pass' \
                    ORDER BY ar.attested_at DESC LIMIT 1) c ON TRUE \
     WHERE e.status IN ('enrolled', 'verified') AND c.compliance IS NOT NULL GROUP BY 1";

/// One enclave's newest record on a platform.
#[derive(Debug, sqlx::FromRow)]
struct NewestRow {
    enclave_id: Uuid,
    tenant_id: Uuid,
    platform_id: String,
    tee_type: String,
    tcb_posture: sqlx::types::Json<serde_json::Value>,
    jwt: Option<String>,
    attested_at: DateTime<Utc>,
    node_id: Option<String>,
    status: Option<String>,
}

/// One enclave seen on a platform.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct PlatformEnclave {
    /// The enclave.
    pub enclave_id: Uuid,
    /// Its tenant.
    pub tenant_id: Uuid,
    /// Its node id, `null` once the enclave is deleted.
    pub node_id: Option<String>,
    /// Its status (`verified`, `stale`, `revoked`, ...), `null` once deleted.
    pub status: Option<String>,
    /// The verdict of its newest record.
    pub verdict: PostureVerdict,
    /// The bulletins its newest record is behind on.
    pub behind: Vec<String>,
    /// When.
    pub last_attested_at: DateTime<Utc>,
}

/// One platform.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct HostPlatform {
    /// `occam_shared::tcb_baseline::snp_platform_id` or `tdx_platform_id`.
    pub platform_id: String,
    /// The TEE type of its newest record (`SEV_SNP`, `TDX`, a composite).
    pub tee_type: String,
    /// The generation its newest posture names (SEV-SNP), else `null`.
    pub generation: Option<String>,
    /// The processor platform its newest posture names
    /// (`tcb_posture.platform`: SEV-SNP Milan, Genoa, Siena or Turin, TDX
    /// the Xeon family of the FMSPC), `null` on an older record. A label.
    pub platform: Option<String>,
    /// The verdict of its newest record.
    pub verdict: PostureVerdict,
    /// The level judged there.
    pub level: String,
    /// The baseline it was judged against.
    pub baseline: Option<BaselineRef>,
    /// The per-bulletin or per-advisory detail of its newest record.
    pub advisories: Vec<AdvisoryPosture>,
    /// The four SEV-SNP levels and `signing` of its newest result, read
    /// from the stored token's `cpu_claims.snp_tcb`; `null` on TDX, or when
    /// no result was issued (a policy refusal).
    pub snp_tcb: Option<serde_json::Value>,
    /// Its newest record.
    pub last_seen: DateTime<Utc>,
    /// Each enclave whose newest record in the window is on it, newest first.
    pub enclaves: Vec<PlatformEnclave>,
    /// The distinct tenants among them.
    pub tenants: usize,
}

/// The whole answer.
#[derive(Debug, Serialize)]
pub struct TcbPostureView {
    /// The discovery document's `tcb_baseline`: the baseline in service.
    pub baseline: serde_json::Value,
    /// The discovery document's `snp_tcb_floor`: the floor this replica reads.
    pub snp_tcb_floor: serde_json::Value,
    /// The window the platforms were read over, in seconds.
    pub window_secs: i64,
    /// Whether [`MAX_RECORDS`] cut the reading short.
    pub truncated: bool,
    /// The platforms, worst first (`behind`, `unknown`, `current`), then by
    /// newest record.
    pub platforms: Vec<HostPlatform>,
    /// Enclaves enrolled or verified by the verdict of their newest passing
    /// record (`current`, `behind`, `unknown`, `not_assessed`): the gauge
    /// `occam_enclaves_by_posture`'s statement.
    pub counts: BTreeMap<String, i64>,
    /// Enclaves enrolled or verified under a report-only posture requirement,
    /// by the outcome of their newest passing record (`compliant`,
    /// `non_compliant`; TCB-POSTURE P8b): [`REPORT_COMPLIANCE_SQL`]. Both
    /// keys always present.
    pub report_compliance: BTreeMap<String, i64>,
}

/// The routes, under `/api/v1`.
pub fn routes() -> Router<AppState> {
    Router::new().route("/tcb/posture", get(view))
}

/// `cpu_claims.snp_tcb` of a stored token, read from its payload; the token
/// is this service's own, written by `/v1/attest`, so nothing is verified.
/// The vulnerabilities view (`rest::tcb_bulletins`, Q9d) reads the levels it
/// judges a bulletin against through this same function.
pub fn snp_tcb_of(jwt: Option<&str>) -> Option<serde_json::Value> {
    cpu_claim_of(jwt, "snp_tcb")
}

/// `cpu_claims.intel_tcb` of a stored token, read as [`snp_tcb_of`] reads
/// its key (TDX-POSTURE: the level a TDX posture judges, and Intel's own
/// advisory list for the matched level).
pub fn intel_tcb_of(jwt: Option<&str>) -> Option<serde_json::Value> {
    cpu_claim_of(jwt, "intel_tcb")
}

fn cpu_claim_of(jwt: Option<&str>, key: &str) -> Option<serde_json::Value> {
    let payload = jwt?.split('.').nth(1)?;
    let bytes = occam_shared::crypto::base64url_decode(payload).ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    claims.get("cpu_claims")?.get(key).filter(|v| v.is_object()).cloned()
}

const fn severity(v: PostureVerdict) -> u8 {
    match v {
        PostureVerdict::Behind => 0,
        PostureVerdict::Unknown => 1,
        PostureVerdict::Current => 2,
    }
}

fn behind_of(p: &TcbPosture) -> Vec<String> {
    p.advisories
        .iter()
        .filter(|a| a.status == occam_shared::tcb_baseline::AdvisoryStatus::Behind)
        .map(|a| a.id.clone())
        .collect()
}

/// The platforms, from the rows in [`NEWEST_SQL`]'s order: one per platform
/// id, its newest row deciding it; a row whose posture does not read is left
/// out.
fn platforms_of(rows: Vec<NewestRow>) -> Vec<HostPlatform> {
    let mut out: Vec<HostPlatform> = Vec::new();
    for row in rows {
        let Ok(posture) = serde_json::from_value::<TcbPosture>(row.tcb_posture.0) else { continue };
        let enclave = PlatformEnclave {
            enclave_id: row.enclave_id,
            tenant_id: row.tenant_id,
            node_id: row.node_id,
            status: row.status,
            verdict: posture.verdict,
            behind: behind_of(&posture),
            last_attested_at: row.attested_at,
        };
        if let Some(p) = out.last_mut().filter(|p| p.platform_id == row.platform_id) {
            p.enclaves.push(enclave);
            continue;
        }
        out.push(HostPlatform {
            platform_id: row.platform_id,
            tee_type: row.tee_type,
            generation: posture.generation,
            platform: posture.platform,
            verdict: posture.verdict,
            level: posture.level,
            baseline: posture.baseline,
            advisories: posture.advisories,
            snp_tcb: snp_tcb_of(row.jwt.as_deref()),
            last_seen: row.attested_at,
            enclaves: vec![enclave],
            tenants: 0,
        });
    }
    for p in &mut out {
        let mut tenants: Vec<Uuid> = p.enclaves.iter().map(|e| e.tenant_id).collect();
        tenants.sort_unstable();
        tenants.dedup();
        p.tenants = tenants.len();
    }
    out.sort_by(|a, b| severity(a.verdict).cmp(&severity(b.verdict)).then(b.last_seen.cmp(&a.last_seen)));
    out
}

/// `GET /api/v1/tcb/posture`. Administrators only (403); 503 when the
/// records cannot be read, never an empty fleet.
async fn view(State(state): State<AppState>, identity: axum::Extension<AuthIdentity>) -> Response {
    if !identity.is_admin {
        return error_response(
            StatusCode::FORBIDDEN,
            OccamErrorCode::InsufficientRole,
            "the TCB posture view is the operator's: a platform id across tenants says which cVMs share a host",
        );
    }
    let rows: Vec<NewestRow> = match sqlx::query_as(NEWEST_SQL)
        .bind(WINDOW_SECS)
        .bind(MAX_RECORDS)
        .fetch_all(&state.db)
        .await
    {
        Ok(rows) => rows,
        Err(e) => return crate::rest::read_unavailable("TCB posture records", &e),
    };
    let truncated = i64::try_from(rows.len()).unwrap_or(i64::MAX) >= MAX_RECORDS;
    let counts: Vec<(String, i64)> = match sqlx::query_as(occam_shared::metrics::ENCLAVES_BY_POSTURE_SQL)
        .bind(None::<Uuid>)
        .fetch_all(&state.db)
        .await
    {
        Ok(c) => c,
        Err(e) => return crate::rest::read_unavailable("TCB posture counts", &e),
    };
    let compliance: Vec<(String, i64)> = match sqlx::query_as(REPORT_COMPLIANCE_SQL).fetch_all(&state.db).await {
        Ok(c) => c,
        Err(e) => return crate::rest::read_unavailable("TCB posture report outcomes", &e),
    };
    let view = TcbPostureView {
        baseline: crate::rest::well_known::tcb_baseline_document(),
        snp_tcb_floor: crate::rest::well_known::snp_tcb_floor_of(std::env::var("OCCAM_SNP_MIN_TCB").ok().as_deref()),
        window_secs: WINDOW_SECS,
        truncated,
        platforms: platforms_of(rows),
        counts: counts_of(counts),
        report_compliance: report_compliance_of(compliance),
    };
    (StatusCode::OK, Json(view)).into_response()
}

/// The four counts, every verdict present (0 when none): the gauge's and
/// the dashboard's one filling.
fn counts_of(read: Vec<(String, i64)>) -> BTreeMap<String, i64> {
    occam_shared::metrics::enclave_posture_counts(read)
}

/// The two report outcomes, both present (0 when none).
fn report_compliance_of(read: Vec<(String, i64)>) -> BTreeMap<String, i64> {
    let mut out: BTreeMap<String, i64> =
        ["compliant", "non_compliant"].into_iter().map(|k| (k.to_owned(), 0)).collect();
    for (outcome, n) in read {
        out.insert(outcome, n);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::middleware::auth::ActorKind;

    /// TCB-POSTURE P8b: both report outcomes are counted, 0 when the
    /// database has none.
    #[test]
    fn tcb_posture_p8b_the_report_counts_name_both_outcomes() {
        let got = report_compliance_of(vec![("non_compliant".to_owned(), 2)]);
        assert_eq!(got.len(), 2);
        assert_eq!(got["non_compliant"], 2);
        assert_eq!(got["compliant"], 0);
    }

    fn posture(verdict: &str, generation: Option<&str>, behind: &[&str]) -> serde_json::Value {
        let advisories: Vec<serde_json::Value> = behind
            .iter()
            .map(|id| serde_json::json!({ "id": id, "status": "behind", "missing": { "snp": 8 } }))
            .collect();
        let mut p = serde_json::json!({
            "baseline": { "revision": 1, "digest": "ab".repeat(32) },
            "level": "lowest_of_committed_launch_signing",
            "verdict": verdict,
            "advisories": advisories
        });
        if let Some(g) = generation {
            p["generation"] = serde_json::json!(g);
        }
        p
    }

    fn row(platform: &str, tenant: u128, enclave: u128, secs: i64, p: serde_json::Value, jwt: Option<&str>) -> NewestRow {
        NewestRow {
            enclave_id: Uuid::from_u128(enclave),
            tenant_id: Uuid::from_u128(tenant),
            platform_id: platform.to_owned(),
            tee_type: "SEV_SNP".to_owned(),
            tcb_posture: sqlx::types::Json(p),
            jwt: jwt.map(str::to_owned),
            attested_at: DateTime::from_timestamp(secs, 0).expect("a time"),
            node_id: Some(format!("node-{enclave}")),
            status: Some("verified".to_owned()),
        }
    }

    /// TCB-POSTURE P3: rows grouped by platform in the statement's order, the
    /// newest row deciding a platform, its enclaves and distinct tenants
    /// counted, a posture that does not read left out, platforms worst first.
    #[test]
    fn the_platforms_are_grouped_decided_by_their_newest_row_and_sorted_worst_first() {
        let payload = occam_shared::crypto::base64url_encode(
            br#"{"cpu_claims":{"snp_tcb":{"committed":{"bl":3,"tee":2,"snp":6,"ucode":98}}}}"#,
        );
        let jwt = format!("h.{payload}.s");
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let rows = vec![
            row(&a, 1, 10, 300, posture("current", Some("Turin"), &[]), None),
            row(&a, 2, 11, 200, posture("behind", Some("Turin"), &["AMD-SB-3059"]), None),
            row(&a, 1, 12, 100, serde_json::json!({ "verdict": "nonsense" }), None),
            row(&b, 3, 20, 250, posture("behind", Some("Genoa"), &["AMD-SB-3059"]), Some(&jwt)),
        ];
        let got = platforms_of(rows);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].platform_id, b, "behind sorts first");
        assert_eq!(got[0].verdict, PostureVerdict::Behind);
        assert_eq!(got[0].generation.as_deref(), Some("Genoa"));
        assert_eq!(got[0].platform, None, "a record of an older service names no platform");
        assert_eq!(got[0].snp_tcb, Some(serde_json::json!({ "committed": { "bl": 3, "tee": 2, "snp": 6, "ucode": 98 } })));
        assert_eq!(got[0].enclaves[0].behind, vec!["AMD-SB-3059".to_owned()]);
        assert_eq!(got[1].platform_id, a);
        assert_eq!(got[1].verdict, PostureVerdict::Current, "its newest row decides it");
        assert_eq!(got[1].enclaves.len(), 2, "the unreadable posture is left out");
        assert_eq!(got[1].tenants, 2);
        assert_eq!(got[1].enclaves[1].verdict, PostureVerdict::Behind, "a guest to relaunch, listed");
        assert_eq!(got[1].snp_tcb, None, "no token, no levels");
    }

    /// TCB-POSTURE P3: a stored token's levels, read from its payload; none
    /// from no token, a malformed one, or one without the block.
    #[test]
    fn the_levels_come_from_the_stored_tokens_payload() {
        let enc = |s: &str| occam_shared::crypto::base64url_encode(s.as_bytes());
        assert_eq!(snp_tcb_of(None), None);
        assert_eq!(snp_tcb_of(Some("not a token")), None);
        assert_eq!(snp_tcb_of(Some(&format!("h.{}.s", enc("{}")))), None);
        assert_eq!(snp_tcb_of(Some(&format!("h.{}.s", enc(r#"{"cpu_claims":{"snp_tcb":null}}"#)))), None);
        assert_eq!(
            snp_tcb_of(Some(&format!("h.{}.s", enc(r#"{"cpu_claims":{"snp_tcb":{"launch":1}}}"#)))),
            Some(serde_json::json!({ "launch": 1 }))
        );
    }

    /// TCB-POSTURE P3: every verdict is counted, 0 when the database has none.
    #[test]
    fn the_counts_name_every_verdict() {
        let got = counts_of(vec![("behind".to_owned(), 3)]);
        assert_eq!(got.len(), 4);
        assert_eq!(got["behind"], 3);
        assert_eq!(got["current"], 0);
        assert_eq!(got["not_assessed"], 0);
    }

    /// TCB-POSTURE P3: a caller that is not an administrator is refused
    /// before anything is read.
    #[tokio::test]
    async fn a_tenant_is_refused_the_view() {
        let state = crate::rest::mrenclaves::test_state::with_audit(
            occam_shared::audit_client::AuditClient::accept_all(),
        );
        let caller = axum::Extension(AuthIdentity {
            tenant_id: Uuid::from_u128(7),
            actor: ActorKind::Human { subject: "t".to_owned(), client: false },
            is_admin: false,
        });
        let (status, code) =
            crate::rest::mrenclaves::test_state::status_and_code(view(State(state), caller).await).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(code, "OCCAM_ERR_004");
    }
}

/// The statements on a real PostgreSQL (TCB-POSTURE P3), on scratch tables
/// holding the columns they read, the schema's own column definitions:
/// the view's newest row per enclave in the window, the platform's previous
/// verdict the attestation compares, and the two gauges' counts.
///
/// ```sh
/// OCCAM_TEST_DATABASE_URL=postgres://postgres@localhost:5432/postgres \
///     cargo test -p occam-api-gw --bins -- --ignored tcb_posture::pg_integration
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

    fn posture(verdict: &str, generation: Option<&str>) -> serde_json::Value {
        let mut p = serde_json::json!({ "baseline": null, "level": "lowest_of_committed_launch_signing",
            "verdict": verdict, "advisories": [] });
        if let Some(g) = generation {
            p["generation"] = serde_json::json!(g);
        }
        p
    }

    /// The gauge and the view agree on how far back a platform counts, and the
    /// gauge never reads the whole history (2026-12-23).
    #[test]
    fn the_platforms_gauge_reads_the_views_window_only() {
        let bound = format!("attested_at > NOW() - INTERVAL '{WINDOW_SECS} seconds'");
        assert!(occam_shared::metrics::PLATFORMS_BY_POSTURE_SQL.contains(&bound));
    }

    #[tokio::test]
    #[ignore = "needs a PostgreSQL database: set OCCAM_TEST_DATABASE_URL"]
    async fn pg_integration_the_posture_statements_read_what_was_recorded() {
        let url = std::env::var("OCCAM_TEST_DATABASE_URL")
            .expect("OCCAM_TEST_DATABASE_URL: this test was asked for and has no database");
        let pool = PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connects");
        let mut conn = pool.acquire().await.expect("a connection");
        let scratch = format!("occam_tcbp_it_{}", Uuid::new_v4().simple());
        run(&mut conn, &format!("CREATE SCHEMA {scratch}")).await;
        run(&mut conn, &format!("SET search_path TO {scratch}")).await;
        let outcome = exercise(&mut conn).await;
        run(&mut conn, "RESET search_path").await;
        run(&mut conn, &format!("DROP SCHEMA {scratch} CASCADE")).await;
        outcome.expect("each statement read what was recorded");
    }

    /// One seeded record: enclave, platform, result, seconds ago, posture.
    type Seeded<'a> = (Uuid, Option<&'a str>, &'a str, u32, Option<serde_json::Value>);

    /// The two platforms and the four enclaves the records name.
    fn ids() -> (String, String, [Uuid; 4]) {
        ("1".repeat(64), "2".repeat(64), [1, 2, 3, 4].map(Uuid::from_u128))
    }

    /// The two tenants the enclaves belong to: e1 is A's, e2 to e4 B's.
    fn tenants() -> (Uuid, Uuid) {
        (Uuid::from_u128(98), Uuid::from_u128(99))
    }

    async fn exercise(conn: &mut sqlx::PgConnection) -> Result<(), String> {
        seed(conn).await?;
        check(conn).await
    }

    async fn seed(conn: &mut sqlx::PgConnection) -> Result<(), String> {
        run(
            conn,
            "CREATE TABLE enclaves (id UUID PRIMARY KEY, tenant_id UUID NOT NULL, node_id TEXT NOT NULL, status TEXT NOT NULL)",
        )
        .await;
        run(
            conn,
            "CREATE TABLE attestation_records (id UUID PRIMARY KEY, enclave_id UUID NOT NULL, \
             tenant_id UUID NOT NULL, result TEXT NOT NULL, tee_type TEXT NOT NULL, jwt TEXT, \
             attested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), \
             platform_id TEXT CONSTRAINT attestation_records_platform_id_hex \
                 CHECK (platform_id ~ '^[0-9a-f]{64}$'), \
             tcb_posture JSONB)",
        )
        .await;
        let (p1, p2, [e1, e2, e3, e4]) = ids();
        // e1 is tenant A's, the three others tenant B's.
        let (tenant_a, tenant_b) = tenants();
        for (e, tenant, status) in
            [(e1, tenant_a, "verified"), (e2, tenant_b, "verified"), (e3, tenant_b, "enrolled"), (e4, tenant_b, "revoked")]
        {
            sqlx::query("INSERT INTO enclaves (id, tenant_id, node_id, status) VALUES ($1, $2, $3, $4)")
                .bind(e)
                .bind(tenant)
                .bind(format!("node-{e}"))
                .bind(status)
                .execute(&mut *conn)
                .await
                .map_err(|e| format!("enclave: {e}"))?;
        }
        // (enclave, platform, result, seconds ago, posture)
        // p3 has been silent for more than a day: no count, no view lists it.
        let p3 = "3".repeat(64);
        let rows: [Seeded<'_>; 8] = [
            (e4, Some(&p3), "pass", 200_001, Some(posture("behind", Some("Genoa")))),
            (e1, Some(&p1), "pass", 7200, Some(posture("current", Some("Turin")))),
            (e1, Some(&p1), "pass", 60, Some(posture("behind", Some("Turin")))),
            (e2, Some(&p1), "pass", 120, Some(posture("current", Some("Turin")))),
            (e3, Some(&p2), "pass", 30, Some(posture("unknown", None))),
            (e3, None, "fail", 10, None),
            (e4, Some(&p2), "pass", 200_000, Some(posture("behind", Some("Genoa")))),
            (e2, None, "pass", 5, None),
        ];
        for (e, platform, result, ago, p) in rows {
            sqlx::query(
                "INSERT INTO attestation_records (id, enclave_id, tenant_id, result, tee_type, attested_at, \
                 platform_id, tcb_posture) \
                 VALUES ($1, $2, $3, $4, 'SEV_SNP', NOW() - make_interval(secs => $5), $6, $7)",
            )
            .bind(Uuid::new_v4())
            .bind(e)
            .bind(Uuid::from_u128(99))
            .bind(result)
            .bind(f64::from(ago))
            .bind(platform)
            .bind(p)
            .execute(&mut *conn)
            .await
            .map_err(|e| format!("record: {e}"))?;
        }
        if sqlx::query("INSERT INTO attestation_records (id, enclave_id, tenant_id, result, tee_type, platform_id) \
                        VALUES ($1, $2, $3, 'pass', 'SEV_SNP', 'ABC')")
            .bind(Uuid::new_v4())
            .bind(e1)
            .bind(Uuid::from_u128(99))
            .execute(&mut *conn)
            .await
            .is_ok()
        {
            return Err("a platform id that is not 64 lowercase hex was stored".to_owned());
        }
        Ok(())
    }

    async fn check(conn: &mut sqlx::PgConnection) -> Result<(), String> {
        let (p1, p2, [e1, e2, e3, _]) = ids();
        let newest: Vec<NewestRow> = sqlx::query_as(NEWEST_SQL)
            .bind(WINDOW_SECS)
            .bind(MAX_RECORDS)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| format!("newest: {e}"))?;
        let got: Vec<(Uuid, String)> = newest.iter().map(|r| (r.enclave_id, r.platform_id.clone())).collect();
        // e1's newest (60 s, behind), e2's newest naming a platform (120 s),
        // e3's (30 s); e4's is outside the window.
        if got != vec![(e1, p1.clone()), (e2, p1.clone()), (e3, p2.clone())] {
            return Err(format!("newest rows: {got:?}"));
        }
        let platforms = platforms_of(newest);
        if platforms[0].platform_id != p1 || platforms[0].verdict != PostureVerdict::Behind {
            return Err(format!("platform order or verdict: {platforms:?}"));
        }

        // Two enclaves of one platform, two verdicts: each reads its own
        // (e1 behind at 60 s, e2 current at 120 s), never the other's.
        for (enclave, want) in [(e1, Some("behind")), (e2, Some("current")), (e3, None)] {
            let previous: Option<Option<String>> = sqlx::query_scalar(crate::rest::attest::PREVIOUS_POSTURE_VERDICT_SQL)
                .bind(&p1)
                .bind(enclave)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| format!("previous: {e}"))?;
            if previous.flatten().as_deref() != want {
                return Err(format!("the previous verdict of {enclave} on the platform is not its own newest ({want:?})"));
            }
        }
        let none: Option<Option<String>> = sqlx::query_scalar(crate::rest::attest::PREVIOUS_POSTURE_VERDICT_SQL)
            .bind("3".repeat(64))
            .bind(e1)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| format!("previous: {e}"))?;
        if none.is_some() {
            return Err("a platform never seen has a previous verdict".to_owned());
        }

        let mut enclaves: Vec<(String, i64)> = sqlx::query_as(occam_shared::metrics::ENCLAVES_BY_POSTURE_SQL)
            .bind(None::<Uuid>)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| format!("enclave counts: {e}"))?;
        enclaves.sort();
        // e1 behind, e2 newest pass without a posture, e3 its newest pass
        // unknown; e4 revoked, not counted.
        let want = vec![("behind".to_owned(), 1), ("not_assessed".to_owned(), 1), ("unknown".to_owned(), 1)];
        if enclaves != want {
            return Err(format!("enclave counts: {enclaves:?}"));
        }
        listing_agrees(conn, &enclaves).await?;
        // The dashboard's scope: one tenant's enclaves only, by the same
        // statement.
        let (tenant_a, tenant_b) = tenants();
        for (tenant, want) in [
            (tenant_a, vec![("behind".to_owned(), 1)]),
            (tenant_b, vec![("not_assessed".to_owned(), 1), ("unknown".to_owned(), 1)]),
            (Uuid::from_u128(97), vec![]),
        ] {
            let mut scoped: Vec<(String, i64)> = sqlx::query_as(occam_shared::metrics::ENCLAVES_BY_POSTURE_SQL)
                .bind(Some(tenant))
                .fetch_all(&mut *conn)
                .await
                .map_err(|e| format!("enclave counts of {tenant}: {e}"))?;
            scoped.sort();
            if scoped != want {
                return Err(format!("enclave counts of {tenant}: {scoped:?}"));
            }
        }
        let mut platforms: Vec<(String, String, i64)> = sqlx::query_as(occam_shared::metrics::PLATFORMS_BY_POSTURE_SQL)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| format!("platform counts: {e}"))?;
        platforms.sort();
        let want = vec![
            ("SEV_SNP".to_owned(), "unknown".to_owned(), 1),
            ("Turin".to_owned(), "behind".to_owned(), 1),
        ];
        if platforms != want {
            return Err(format!("platform counts: {platforms:?}"));
        }
        Ok(())
    }

    /// TCB-POSTURE P8b: the cockpit's count reads each live enclave's newest
    /// PASS and counts it by its report outcome; an enclave whose newest pass
    /// carries none, a revoked one and an older outcome do not count.
    ///
    /// To watch it fail: drop `AND ar.result = 'pass'` from
    /// `REPORT_COMPLIANCE_SQL`.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL database: set OCCAM_TEST_DATABASE_URL"]
    async fn pg_integration_tcb_posture_p8b_the_report_counts_read_the_newest_pass() {
        let url = std::env::var("OCCAM_TEST_DATABASE_URL")
            .expect("OCCAM_TEST_DATABASE_URL: this test was asked for and has no database");
        let pool = PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connects");
        let mut conn = pool.acquire().await.expect("a connection");
        let scratch = format!("occam_tcbp8b_it_{}", Uuid::new_v4().simple());
        run(&mut conn, &format!("CREATE SCHEMA {scratch}")).await;
        run(&mut conn, &format!("SET search_path TO {scratch}")).await;
        let outcome = report_counts(&mut conn).await;
        run(&mut conn, "RESET search_path").await;
        run(&mut conn, &format!("DROP SCHEMA {scratch} CASCADE")).await;
        outcome.expect("the report counts read the newest pass");
    }

    async fn report_counts(conn: &mut sqlx::PgConnection) -> Result<(), String> {
        run(conn, "CREATE TABLE enclaves (id UUID PRIMARY KEY, status TEXT NOT NULL)").await;
        run(
            conn,
            "CREATE TABLE attestation_records (id UUID PRIMARY KEY, enclave_id UUID NOT NULL, \
             result TEXT NOT NULL, attested_at TIMESTAMPTZ NOT NULL, posture_compliance JSONB)",
        )
        .await;
        let not_met = serde_json::json!({"mode": "report", "met": false, "reason": "x", "baseline_revision": 2});
        let met = serde_json::json!({"mode": "report", "met": true, "reason": null, "baseline_revision": 2});
        let [e1, e2, e3, e4, e5] = [1, 2, 3, 4, 5].map(Uuid::from_u128);
        for (e, status) in [(e1, "verified"), (e2, "verified"), (e3, "enrolled"), (e4, "revoked"), (e5, "verified")] {
            sqlx::query("INSERT INTO enclaves (id, status) VALUES ($1, $2)")
                .bind(e)
                .bind(status)
                .execute(&mut *conn)
                .await
                .map_err(|e| format!("enclave: {e}"))?;
        }
        // (enclave, result, seconds ago, outcome): e1 met before, not met
        // now; e2 not met then a later refusal (its newest pass still
        // counts); e3 met; e4 revoked; e5 not met before, none now.
        let rows = [
            (e1, "pass", 120, Some(met.clone())),
            (e1, "pass", 10, Some(not_met.clone())),
            (e2, "pass", 60, Some(not_met.clone())),
            (e2, "fail", 5, Some(met.clone())),
            (e3, "pass", 30, Some(met)),
            (e4, "pass", 30, Some(not_met.clone())),
            (e5, "pass", 90, Some(not_met)),
            (e5, "pass", 20, None),
        ];
        for (e, result, ago, c) in rows {
            sqlx::query(
                "INSERT INTO attestation_records (id, enclave_id, result, attested_at, posture_compliance) \
                 VALUES ($1, $2, $3, NOW() - make_interval(secs => $4), $5)",
            )
            .bind(Uuid::new_v4())
            .bind(e)
            .bind(result)
            .bind(f64::from(ago))
            .bind(c)
            .execute(&mut *conn)
            .await
            .map_err(|e| format!("record: {e}"))?;
        }
        let mut got: Vec<(String, i64)> = sqlx::query_as(REPORT_COMPLIANCE_SQL)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| format!("report counts: {e}"))?;
        got.sort();
        if got != vec![("compliant".to_owned(), 1), ("non_compliant".to_owned(), 2)] {
            return Err(format!("report counts: {got:?}"));
        }
        Ok(())
    }

    /// TCB-POSTURE P3b: the enclave listing's join and `tcb_posture`
    /// predicate select, over the live statuses the gauge counts, exactly the
    /// gauge's count for each value, and the revoked enclave e4 too once the
    /// status is not narrowed; the posture each enclave carries is its newest
    /// pass's.
    async fn listing_agrees(conn: &mut sqlx::PgConnection, gauge: &[(String, i64)]) -> Result<(), String> {
        let join = crate::rest::enclaves::NEWEST_PASS_POSTURE_JOIN;
        let predicate = crate::rest::enclaves::posture_predicate(1);
        let live = format!(
            "SELECT count(*) FROM enclaves e {join} WHERE e.status IN ('enrolled', 'verified') AND {predicate}"
        );
        for value in crate::rest::enclaves::POSTURE_FILTERS {
            let (n,): (i64,) = sqlx::query_as(sqlx::AssertSqlSafe(&*live))
                .bind(value)
                .fetch_one(&mut *conn)
                .await
                .map_err(|e| format!("listing {value}: {e}"))?;
            let want = gauge.iter().find(|(v, _)| v == value).map_or(0, |(_, n)| *n);
            if n != want {
                return Err(format!("the listing selects {n} {value}, the gauge counts {want}"));
            }
        }
        let every = format!("SELECT count(*) FROM enclaves e {join} WHERE {predicate}");
        let (behind,): (i64,) = sqlx::query_as(sqlx::AssertSqlSafe(&*every))
            .bind("behind")
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| format!("listing, every status: {e}"))?;
        if behind != 2 {
            return Err(format!("every status: {behind} behind, want e1 and the revoked e4"));
        }
        let (_, _, [e1, e2, _, _]) = ids();
        let read = format!("SELECT e.id, pp.tcb_posture->>'verdict' FROM enclaves e {join} WHERE e.id = ANY($1) ORDER BY e.id");
        let got: Vec<(Uuid, Option<String>)> = sqlx::query_as(sqlx::AssertSqlSafe(&*read))
            .bind(vec![e1, e2])
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| format!("listing posture: {e}"))?;
        if got != vec![(e1, Some("behind".to_owned())), (e2, None)] {
            return Err(format!("the postures the listing reads: {got:?}"));
        }
        Ok(())
    }
}
