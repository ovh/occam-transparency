//! Dashboard statistics endpoint.
//!
//! ```text
//! GET /dashboard/stats - aggregated stats for the tenant
//! ```
//!
//! **Tenant scoping:** every query carries an explicit
//! `WHERE ($n::uuid IS NULL OR tenant_id = $n)`, with the scope resolved by
//! `rest::scope::listing_scope` - the fleet for an administrator, their own
//! tenant for everyone else. Scoped to the caller's own tenant, as it was
//! until 2026-09-15, every counter on this page read zero for an
//! administrator: an admin token carries the system tenant, which owns no
//! enclaves, no attestations and no revocations. It was the most visible
//! instance of the defect and the last one found.
//!
//! Row-Level Security is *not* what enforces this:
//! the schema enables RLS on four tables and then neutralises it with
//! `ALTER ROLE occam BYPASSRLS`, and `SET LOCAL app.tenant_id` - asserted in
//! six doc-comments before 2026-09-06 - exists nowhere in the code. The
//! isolation is hand-written and has no safety net; see known-gaps step 06.

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};

use crate::middleware::auth::AuthIdentity;
use crate::middleware::tenant_ctx::TenantCtx;
use crate::AppState;

/// Aggregated dashboard statistics.
#[derive(Debug, Serialize)]
pub struct DashboardStats {
    /// Active enclave counts.
    pub active_enclaves: ActiveEnclaves,
    /// Attestation results over the last 24 hours.
    pub attestations_24h: Attestations24h,
    /// Number of revocations in the last 24 hours.
    pub revocations_24h: i64,
    /// PCK cache hit ratio (0.0 - 1.0).
    pub pck_cache_hit_ratio: f64,
    /// Hourly attestation breakdown (last 24h).
    pub attestation_timeline: Vec<TimelineEntry>,
    /// Enclave count by TEE type.
    pub enclave_distribution: Vec<DistributionEntry>,
    /// Active enclaves (`enrolled` or `verified`) in scope by the TCB
    /// posture verdict of their newest passing record: `current`, `behind`,
    /// `unknown` and `not_assessed`, every key present (0 when none). The
    /// gauge `occam_enclaves_by_posture`'s statement, scoped like the rest.
    pub enclaves_by_posture: BTreeMap<String, i64>,
}

/// Active enclave breakdown.
#[derive(Debug, Serialize)]
pub struct ActiveEnclaves {
    /// Total active (enrolled + verified) enclaves.
    pub total: i64,
    /// Breakdown by TEE type.
    pub by_tee_type: HashMap<String, i64>,
}

/// Attestation stats over 24h.
#[derive(Debug, Serialize)]
pub struct Attestations24h {
    /// Total attestation attempts.
    pub total: i64,
    /// Passed attestations.
    pub success: i64,
    /// Failed attestations.
    pub failure: i64,
}

/// Hourly attestation timeline entry.
#[derive(Debug, Serialize)]
pub struct TimelineEntry {
    /// Hour label (ISO‑8601).
    pub hour: String,
    /// Successful attestations in this hour.
    pub success: i64,
    /// Failed attestations in this hour.
    pub failure: i64,
}

/// TEE type distribution entry.
#[derive(Debug, Serialize)]
pub struct DistributionEntry {
    /// TEE technology name.
    pub tee_type: String,
    /// Number of enclaves.
    pub count: i64,
}

/// Register dashboard routes.
pub fn routes() -> Router<AppState> {
    Router::new().route("/dashboard/stats", get(get_stats))
}

/// Hits over total, as a ratio in `[0, 1]`.
///
/// Both arguments are row counts from `COUNT(*)`, so they are non-negative
/// and nowhere near 2^53, where f64 stops representing integers exactly.
/// A zero or negative total yields `0.0` rather than a NaN on a dashboard.
#[allow(clippy::cast_precision_loss)]
fn ratio(hits: i64, total: i64) -> f64 {
    if total <= 0 || hits <= 0 {
        return 0.0;
    }
    hits as f64 / total as f64
}

/// The 401 body: every counter at zero.
///
/// A dashboard that renders nothing is better than one that renders a
/// half-filled page, and the shape has to match the success case or the client
/// has two payloads to parse.
fn unauthorised_stats() -> (StatusCode, Json<DashboardStats>) {
    (
        StatusCode::UNAUTHORIZED,
        Json(DashboardStats {
            active_enclaves: ActiveEnclaves {
                total: 0,
                by_tee_type: HashMap::new(),
            },
            attestations_24h: Attestations24h {
                total: 0,
                success: 0,
                failure: 0,
            },
            revocations_24h: 0,
            pck_cache_hit_ratio: 0.0,
            attestation_timeline: vec![],
            enclave_distribution: vec![],
            enclaves_by_posture: occam_shared::metrics::enclave_posture_counts(vec![]),
        }),
    )
}

/// `GET /dashboard/stats` - return aggregated dashboard metrics.
///
/// All queries are scoped to the authenticated tenant, or the fleet for an
/// administrator. A count that cannot be read is a 503, never a zero: until
/// 2026-10-11 every read here fell back to `0` or `[]` (`unwrap_or`), and a
/// database outage drew a fleet with no enclave and no attestation
/// (F-EMPTYLIST).
async fn get_stats(
    State(state): State<AppState>,
    request: axum::extract::Request,
) -> axum::response::Response {
    let Some(ctx) = request.extensions().get::<TenantCtx>() else {
        return unauthorised_stats().into_response();
    };
    // The fleet for an administrator, their own tenant for everyone else.
    //
    // Scoped to the caller's own tenant, every counter on this page read zero
    // for an administrator: an admin token carries the system tenant, which
    // owns no enclaves, no attestations and no revocations. The page was the
    // most visible instance of the defect a20c7c8 fixed in the listings and
    // left everywhere else.
    let tenant_id = crate::rest::scope::listing_scope(
        request.extensions().get::<AuthIdentity>(),
        ctx.tenant_id,
        None,
    );

    match read_stats(&state.db, tenant_id).await {
        // `counts`, not `stats`: clippy's similar_names reads it as `state`.
        Ok(counts) => (StatusCode::OK, Json(counts)).into_response(),
        Err(e) => crate::rest::read_unavailable("dashboard counts", &e),
    }
}

// Over clippy's 100 lines. One dashboard payload assembled from eight
// independent COUNT queries; the length is the number of counters, and each
// is a few lines that mean nothing away from the struct they fill.
#[allow(clippy::too_many_lines)]
async fn read_stats(
    db: &sqlx::PgPool,
    tenant_id: Option<uuid::Uuid>,
) -> Result<DashboardStats, sqlx::Error> {
    // ── active enclaves ────────────────────────────────────────────
    let total: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM enclaves WHERE ($1::uuid IS NULL OR tenant_id = $1) AND status IN ('enrolled', 'verified')",
    )
    .bind(tenant_id)
    .fetch_one(db)
    .await?;

    let by_tee_rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT tee_type, COUNT(*) FROM enclaves \
         WHERE ($1::uuid IS NULL OR tenant_id = $1) AND status IN ('enrolled', 'verified') \
         GROUP BY tee_type",
    )
    .bind(tenant_id)
    .fetch_all(db)
    .await?;

    // Converted here, not left as the database spelling. Every other listing
    // endpoint does this and this one did not, which is why the TEE
    // distribution pie and the badges on the home page rendered colourless.
    let by_tee_type: HashMap<String, i64> = by_tee_rows
        .into_iter()
        .map(|(tee_type, count): (String, i64)| (crate::rest::wire_tee_type(&tee_type), count))
        .collect();

    // ── attestations 24h ───────────────────────────────────────────
    let att_row: (i64, i64, i64) = sqlx::query_as(
        "SELECT \
           COUNT(*), \
           COUNT(*) FILTER (WHERE result = 'pass'), \
           COUNT(*) FILTER (WHERE result = 'fail') \
         FROM attestation_records \
         WHERE ($1::uuid IS NULL OR tenant_id = $1) AND attested_at >= NOW() - INTERVAL '24 hours'",
    )
    .bind(tenant_id)
    .fetch_one(db)
    .await?;

    // ── revocations 24h ────────────────────────────────────────────
    let rev_row: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM revocation_list \
         WHERE ($1::uuid IS NULL OR tenant_id = $1) AND revoked_at >= NOW() - INTERVAL '24 hours'",
    )
    .bind(tenant_id)
    .fetch_one(db)
    .await?;

    // ── pck cache hit ratio (approximate - global, no tenant scope) ─
    let cache_row: (i64, i64) = sqlx::query_as(
        "SELECT \
           COUNT(*), \
           COUNT(*) FILTER (WHERE last_used_at IS NOT NULL) \
         FROM pck_cache",
    )
    .fetch_one(db)
    .await?;

    let pck_cache_hit_ratio = ratio(cache_row.1, cache_row.0);

    // ── attestation timeline (hourly, last 24h) ────────────────────
    let timeline_rows: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT \
           TO_CHAR(DATE_TRUNC('hour', attested_at), 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), \
           COUNT(*) FILTER (WHERE result = 'pass'), \
           COUNT(*) FILTER (WHERE result = 'fail') \
         FROM attestation_records \
         WHERE ($1::uuid IS NULL OR tenant_id = $1) AND attested_at >= NOW() - INTERVAL '24 hours' \
         GROUP BY DATE_TRUNC('hour', attested_at) \
         ORDER BY DATE_TRUNC('hour', attested_at)",
    )
    .bind(tenant_id)
    .fetch_all(db)
    .await?;

    let attestation_timeline: Vec<TimelineEntry> = timeline_rows
        .into_iter()
        .map(|(hour, success, failure)| TimelineEntry {
            hour,
            success,
            failure,
        })
        .collect();

    // ── enclave distribution ───────────────────────────────────────
    let dist_rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT tee_type, COUNT(*) FROM enclaves \
         WHERE ($1::uuid IS NULL OR tenant_id = $1) \
         GROUP BY tee_type ORDER BY COUNT(*) DESC",
    )
    .bind(tenant_id)
    .fetch_all(db)
    .await?;

    let enclave_distribution: Vec<DistributionEntry> = dist_rows
        .into_iter()
        .map(|(tee_type, count): (String, i64)| DistributionEntry {
            tee_type: crate::rest::wire_tee_type(&tee_type),
            count,
        })
        .collect();

    // ── TCB posture of the active enclaves ─────────────────────────
    // The gauge's one statement, bound to the caller's scope: the home
    // page's tile and `occam_enclaves_by_posture` cannot count apart.
    let posture_rows: Vec<(String, i64)> = sqlx::query_as(occam_shared::metrics::ENCLAVES_BY_POSTURE_SQL)
        .bind(tenant_id)
        .fetch_all(db)
        .await?;
    let enclaves_by_posture = occam_shared::metrics::enclave_posture_counts(posture_rows);

    Ok(DashboardStats {
        active_enclaves: ActiveEnclaves {
            total: total.0,
            by_tee_type,
        },
        attestations_24h: Attestations24h {
            total: att_row.0,
            success: att_row.1,
            failure: att_row.2,
        },
        revocations_24h: rev_row.0,
        pck_cache_hit_ratio,
        attestation_timeline,
        enclave_distribution,
        enclaves_by_posture,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::middleware::auth::ActorKind;
    use crate::rest::collateral_endpoints::tests::{assert_unavailable, without_database};

    /// F-EMPTYLIST: a database that does not answer is a 503, not a fleet of
    /// zeros.
    ///
    /// To watch it fail: answer `read_stats`'s error with a 200. (Putting
    /// `.unwrap_or((0,))` back on one count alone would not: the next read
    /// fails the same way and still answers 503.)
    #[tokio::test]
    async fn the_counts_are_unavailable_when_the_database_does_not_answer() {
        let mut request = axum::extract::Request::new(axum::body::Body::empty());
        request.extensions_mut().insert(TenantCtx { tenant_id: uuid::Uuid::nil() });
        request.extensions_mut().insert(AuthIdentity {
            tenant_id: uuid::Uuid::nil(),
            actor: ActorKind::Human { subject: "admin-under-test".to_owned(), client: false },
            is_admin: true,
        });
        assert_unavailable(get_stats(State(without_database()), request).await).await;
    }

    /// The fleet's TCB posture: the four verdicts always written, 0 when
    /// none, so the console tells an older service (no key) from a fleet
    /// with nothing behind (zeros).
    ///
    /// To watch it fail: drop `enclaves_by_posture` from `DashboardStats`,
    /// or fill it with an empty map in `unauthorised_stats`.
    #[test]
    fn the_posture_counts_name_every_verdict_even_with_none() {
        let (_, Json(stats)) = unauthorised_stats();
        let body = serde_json::to_value(&stats).expect("serialises");
        assert_eq!(
            body["enclaves_by_posture"],
            serde_json::json!({ "behind": 0, "current": 0, "not_assessed": 0, "unknown": 0 })
        );
        let filled =
            occam_shared::metrics::enclave_posture_counts(vec![("behind".to_owned(), 2), ("current".to_owned(), 5)]);
        assert_eq!(
            serde_json::to_value(&filled).expect("serialises"),
            serde_json::json!({ "behind": 2, "current": 5, "not_assessed": 0, "unknown": 0 })
        );
    }

    /// The tile counts by the gauge's statement, bound to the stats' scope,
    /// not a second statement.
    ///
    /// To watch it fail: write a statement of its own in `read_stats`, or
    /// drop the `.bind(tenant_id)` that follows it.
    #[test]
    fn the_posture_counts_use_the_gauges_statement_in_scope() {
        let source = include_str!("dashboard.rs");
        let production = source.split("mod tests").next().unwrap_or_default();
        let compact: String = production.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            compact.contains("sqlx::query_as(occam_shared::metrics::ENCLAVES_BY_POSTURE_SQL) .bind(tenant_id)"),
            "the stats read the posture with the gauge's statement, scoped"
        );
        assert!(!production.contains("tcb_posture->>"), "no second posture statement");
        let sql = occam_shared::metrics::ENCLAVES_BY_POSTURE_SQL;
        assert!(sql.contains("($1::uuid IS NULL OR e.tenant_id = $1)"), "{sql}");
    }
}
