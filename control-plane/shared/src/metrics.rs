//! Prometheus metrics for the oCCAM control plane.
//!
//! ## Why this module exists
//!
//! The Helm chart has always shipped five `ServiceMonitor`s, eight alert
//! rules with `runbook_url`s, and an eight-panel Grafana dashboard -
//! referencing seven `occam_*` metric names that existed nowhere in the
//! code. No service exposed `/metrics` at all, and no crate depended on a
//! metrics library. The whole observability stack pointed at nothing, and a
//! `PrometheusRule` that can never fire is worse than no alert: it reads as
//! coverage.
//!
//! ## What is populated, and from where
//!
//! Six names, every one of them set from a real source (2026-09-28):
//!
//! | Metric | Where it is set |
//! |---|---|
//! | `occam_attestation_verdicts_total` | `verifier-svc`, per appraisal |
//! | `occam_attestation_duration_seconds` | `verifier-svc`, per appraisal |
//! | `occam_attestation_revocations_total` | `api-gw`, on revocation |
//! | `occam_enrollments_active_total{tee_type}` | the database, [`publish_fleet_gauges_forever`] |
//! | `occam_pck_cache_entries_expiring_within_hours{hours}` | the database, same task |
//! | `occam_tls_cert_expiry_seconds{service}` | the database, same task |
//! | `occam_gpu_verdicts_total{source,status}` | `verifier-svc`, per GPU appraisal (B300-13) |
//! | `occam_nras_latency_seconds{outcome}` | `verifier-svc`, per call to NRAS (B300-13) |
//! | `occam_enclaves_by_posture{verdict}` | the database, [`publish_fleet_gauges_forever`] (TCB-POSTURE) |
//! | `occam_platforms_by_posture{generation,verdict}` | the database, same task, platforms seen in the last day (TCB-POSTURE) |
//!
//! The last three are **fleet-wide** numbers read from PostgreSQL, not
//! per-process counts. Every `api-gw` replica runs the task and publishes the
//! same value, so they aggregate with `max`, never `sum`: `sum` over two
//! replicas reports twice the fleet.
//!
//! Until 2026-09-28 four names were registered and set by nothing, each with
//! `NOT YET POPULATED` in its help text. Three now have a source.
//! The fourth, `occam_tcb_advisories_ingested_total`, was **removed**, and
//! stays removed: nothing counts an advisory. Intel's advisory IDs ARE read,
//! since 2026-10-02: verifier-svc carries the matched level's `advisoryIDs`
//! into `cpu_claims.intel_tcb.level.advisory_ids`, and since TCB-POSTURE
//! (2026-11-30) names them in `cpu_claims.tcb_posture` (this comment said
//! they were not read until that lot). A counter of them would still be
//! wrong: the cache holding Intel's TCB info is per process, so "new" would
//! mean "new since this replica started", and every restart would announce
//! every advisory; AMD publishes no equivalent at all (its bulletins reach
//! oCCAM only through the curated baseline, `tcb_baseline`). Exporting a
//! counter that can only ever be zero, or that counts restarts, is the
//! failure this module was written to end. The posture gauges
//! (`occam_enclaves_by_posture`, `occam_platforms_by_posture`) count stored
//! verdicts instead.
//!
//! See `product-documentation/as-built/known-gaps.md` step 06.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;
use std::time::Duration;

use chrono::{DateTime, Utc};
use prometheus::{
    Encoder, HistogramOpts, HistogramVec, IntCounterVec, IntGaugeVec, Opts, Registry, TextEncoder,
};

/// Every oCCAM metric, and the registry they belong to.
pub struct Metrics {
    /// The registry to encode when serving `/metrics`.
    pub registry: Registry,

    /// Attestation outcomes, by verdict and TEE type.
    pub attestation_verdicts: IntCounterVec,
    /// Appraisal wall time. Produces the `_bucket` series the dashboard uses.
    pub attestation_duration: HistogramVec,
    /// Revocations, by reason.
    pub attestation_revocations: IntCounterVec,
    /// GPU verdicts (B300-13, AI-OPS-04), by source (`nras`, route A) and
    /// status (`accepted`, `refused`, `transient`): one per composite
    /// attestation that reached a GPU verifier.
    pub gpu_verdicts: IntCounterVec,
    /// Wall time of one call to NRAS (B300-13), by outcome (`answered`,
    /// `refused`, `transient`).
    pub nras_latency: HistogramVec,

    /// Seconds until the earliest `notAfter` of each RIM's certificate chain
    /// route B verified, by RIM identifier (B300-22, AI-OPS-02).
    pub gpu_rim_cert_expiry: IntGaugeVec,

    /// Route B's fetches of NVIDIA collateral, by kind (`rim`, `ocsp`) and
    /// outcome (B300-22, AI-OPS-04).
    pub gpu_collateral_fetches: IntCounterVec,

    /// Enclaves currently enrolled - `enrolled` or `verified`, not `stale`
    /// and not `revoked` - by TEE type, read from the `enclaves` table.
    ///
    /// `stale` is left out on purpose: a disk-bound node or a lab agent
    /// re-enrols under a new enclave id, so the old row stays `stale` for
    /// ever and counting it would make the gauge climb with every reboot.
    pub enrollments_active: IntGaugeVec,
    /// PCK/VCEK cache entries expiring within N hours, read from the
    /// `pck_cache` table (the cache's durable L2, shared by every
    /// `verifier-svc` replica). Entries already expired are not counted.
    pub pck_cache_expiring: IntGaugeVec,
    /// Seconds until the soonest-expiring current certificate of each kind of
    /// certificate authority this service runs: `pki-root` and
    /// `pki-tenant-ca`, from `pki_certificates` (superseded rows excluded).
    ///
    /// Not the internal TLS certificate - self-signed, regenerated on every
    /// process start and far-future dated, so its expiry means nothing - and
    /// not the agent certificates: they live four hours and are renewed in
    /// their last two (`occam_shared::cert_lifetime`), so the shortest-lived
    /// one is below the shipped alert's two-hour threshold in normal
    /// operation, all the time. An expiring CA is the event nothing else
    /// reports: every agent certificate it issued stops verifying at once.
    pub tls_cert_expiry: IntGaugeVec,
    /// Enclaves enrolled or verified, by the TCB posture verdict of their
    /// newest passing record (`current`, `behind`, `unknown`, or
    /// `not_assessed` for one without a posture): TCB-POSTURE P3, 2026-11-30.
    pub enclaves_by_posture: IntGaugeVec,
    /// Platforms (`attestation_records.platform_id`), by generation (the
    /// posture's, or the record's TEE type for TDX) and the verdict of their
    /// newest record carrying a posture: TCB-POSTURE P3.
    pub platforms_by_posture: IntGaugeVec,
}

impl Metrics {
    fn new() -> Self {
        let registry = Registry::new();

        let attestation_verdicts = IntCounterVec::new(
            Opts::new(
                "occam_attestation_verdicts_total",
                "Attestation appraisals by verdict and TEE type",
            ),
            &["verdict", "tee_type"],
        )
        .expect("metric definition is a constant");

        let attestation_duration = HistogramVec::new(
            HistogramOpts::new(
                "occam_attestation_duration_seconds",
                "Wall time of an attestation appraisal, including collateral fetches",
            )
            // Collateral fetches dominate a cache miss, so the upper buckets
            // matter more here than for a typical request histogram.
            .buckets(vec![
                0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
            ]),
            &["tee_type"],
        )
        .expect("metric definition is a constant");

        let attestation_revocations = IntCounterVec::new(
            Opts::new(
                "occam_attestation_revocations_total",
                "Enclave revocations by reason",
            ),
            &["reason"],
        )
        .expect("metric definition is a constant");

        let (gpu_verdicts, nras_latency) = gpu_metrics();
        let (gpu_rim_cert_expiry, gpu_collateral_fetches) = route_b_metrics();

        let tls_cert_expiry = IntGaugeVec::new(
            Opts::new(
                "occam_tls_cert_expiry_seconds",
                "Seconds until the soonest-expiring current CA certificate of each kind \
                 (pki-root, pki-tenant-ca) expires. Fleet-wide, read from the database \
                 by every api-gw replica: aggregate with max, not sum.",
            ),
            &["service"],
        )
        .expect("metric definition is a constant");

        let enrollments_active = IntGaugeVec::new(
            Opts::new(
                "occam_enrollments_active_total",
                "Enclaves enrolled or verified (not stale, not revoked), by TEE type. \
                 Fleet-wide, read from the database by every api-gw replica: aggregate \
                 with max, not sum.",
            ),
            &["tee_type"],
        )
        .expect("metric definition is a constant");

        let pck_cache_expiring = IntGaugeVec::new(
            Opts::new(
                "occam_pck_cache_entries_expiring_within_hours",
                "Entries of the durable PCK/VCEK cache (the pck_cache table) that expire \
                 within N hours and have not expired yet. Fleet-wide, read from the \
                 database by every api-gw replica: aggregate with max, not sum.",
            ),
            &["hours"],
        )
        .expect("metric definition is a constant");

        let (enclaves_by_posture, platforms_by_posture) = posture_metrics();

        for collector in [
            Box::new(attestation_verdicts.clone()) as Box<dyn prometheus::core::Collector>,
            Box::new(attestation_duration.clone()),
            Box::new(attestation_revocations.clone()),
            Box::new(gpu_verdicts.clone()),
            Box::new(nras_latency.clone()),
            Box::new(gpu_rim_cert_expiry.clone()),
            Box::new(gpu_collateral_fetches.clone()),
            Box::new(tls_cert_expiry.clone()),
            Box::new(enrollments_active.clone()),
            Box::new(pck_cache_expiring.clone()),
            Box::new(enclaves_by_posture.clone()),
            Box::new(platforms_by_posture.clone()),
        ] {
            registry
                .register(collector)
                .expect("each metric is registered exactly once");
        }

        Self {
            registry,
            attestation_verdicts,
            attestation_duration,
            attestation_revocations,
            gpu_verdicts,
            nras_latency,
            gpu_rim_cert_expiry,
            gpu_collateral_fetches,
            enrollments_active,
            pck_cache_expiring,
            tls_cert_expiry,
            enclaves_by_posture,
            platforms_by_posture,
        }
    }
}

/// The two posture gauges (TCB-POSTURE P3): fleet-wide, read from the
/// database by every api-gw replica, aggregated with `max`.
fn posture_metrics() -> (IntGaugeVec, IntGaugeVec) {
    let enclaves = IntGaugeVec::new(
        Opts::new(
            "occam_enclaves_by_posture",
            "Enclaves enrolled or verified, by the TCB posture verdict of their newest passing \
             record (current, behind, unknown, not_assessed). Fleet-wide, read from the database \
             by every api-gw replica: aggregate with max, not sum.",
        ),
        &["verdict"],
    )
    .expect("metric definition is a constant");
    let platforms = IntGaugeVec::new(
        Opts::new(
            "occam_platforms_by_posture",
            "Platforms, by generation and the TCB posture verdict of their newest record carrying \
             one. Fleet-wide, read from the database by every api-gw replica: aggregate with max, \
             not sum.",
        ),
        &["generation", "verdict"],
    )
    .expect("metric definition is a constant");
    (enclaves, platforms)
}

/// The two metrics of route A (B300-13, AI-OPS-04): GPU verdicts by source
/// and status, and the latency of a call to NRAS by outcome.
fn gpu_metrics() -> (IntCounterVec, HistogramVec) {
    let gpu_verdicts = IntCounterVec::new(
        Opts::new(
            "occam_gpu_verdicts_total",
            "GPU verdicts of composite attestations, by source (nras) and status \
             (accepted, refused, transient)",
        ),
        &["source", "status"],
    )
    .expect("metric definition is a constant");
    let nras_latency = HistogramVec::new(
        HistogramOpts::new(
            "occam_nras_latency_seconds",
            "Wall time of one call to NVIDIA's NRAS, by outcome (answered, refused, transient)",
        )
        .buckets(vec![0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 15.0, 30.0]),
        &["outcome"],
    )
    .expect("metric definition is a constant");
    (gpu_verdicts, nras_latency)
}

/// The two metrics of route B (B300-22): the remaining lifetime of each
/// RIM's certificate chain (AI-OPS-02), and the fetches of NVIDIA collateral
/// by kind and outcome (AI-OPS-04).
fn route_b_metrics() -> (IntGaugeVec, IntCounterVec) {
    let expiry = IntGaugeVec::new(
        Opts::new(
            "occam_gpu_rim_cert_expiry_seconds",
            "Seconds until the earliest notAfter of the certificate chain of each NVIDIA RIM route B verified, by RIM identifier; negative once expired",
        ),
        &["rim"],
    )
    .expect("metric definition is a constant");
    let fetches = IntCounterVec::new(
        Opts::new(
            "occam_gpu_collateral_fetch_total",
            "Route B's fetches of NVIDIA collateral, by kind (rim, ocsp) and outcome (fetched, cached, not_published, no_answer, air_gap, unverified, cache_unavailable)",
        ),
        &["kind", "outcome"],
    )
    .expect("metric definition is a constant");
    (expiry, fetches)
}

/// The process-wide metrics, built on first use.
pub fn metrics() -> &'static Metrics {
    static METRICS: OnceLock<Metrics> = OnceLock::new();
    METRICS.get_or_init(Metrics::new)
}

/// Render the registry in Prometheus text format.
#[must_use]
pub fn render() -> String {
    let mut buffer = Vec::new();
    let encoder = TextEncoder::new();
    if let Err(e) = encoder.encode(&metrics().registry.gather(), &mut buffer) {
        tracing::error!(error = %e, "failed to encode metrics");
        return String::new();
    }
    String::from_utf8(buffer).unwrap_or_default()
}

/// Axum handler for `GET /metrics`.
///
/// Mount it unauthenticated and rely on a NetworkPolicy to restrict the
/// scrape, as the shipped `ServiceMonitor`s expect. Nothing here is
/// tenant-scoped: the metrics are counts and durations, with TEE type,
/// verdict, horizon and CA kind as the only labels. No enclave id, no tenant
/// id, no measurement - label cardinality is bounded and nothing identifies a
/// customer.
// `clippy::unused_async` flags this, and following it breaks every service:
// axum implements `Handler` for functions returning a `Future`, so a sync fn
// is not a handler at all. The `async` is the trait contract, not an
// oversight. Removing it once cost five crates their build.
#[allow(clippy::unused_async)]
pub async fn metrics_handler() -> ([(&'static str, &'static str); 1], String) {
    (
        [("content-type", "text/plain; version=0.0.4; charset=utf-8")],
        render(),
    )
}

/// Record one appraisal outcome and its duration.
pub fn record_attestation(tee_type: &str, verdict: &str, seconds: f64) {
    let m = metrics();
    m.attestation_verdicts
        .with_label_values(&[verdict, tee_type])
        .inc();
    m.attestation_duration
        .with_label_values(&[tee_type])
        .observe(seconds);
}

/// Record one GPU verdict (B300-13): `source` is the route (`nras`, or
/// `local` since B300-22), `status` `accepted`, `refused` or `transient`.
/// Bounded labels only.
pub fn record_gpu_verdict(source: &str, status: &str) {
    metrics().gpu_verdicts.with_label_values(&[source, status]).inc();
}

/// Record the wall time of one call to NRAS (B300-13), by outcome:
/// `answered`, `refused` or `transient`.
pub fn record_nras_latency(seconds: f64, outcome: &str) {
    metrics().nras_latency.with_label_values(&[outcome]).observe(seconds);
}

/// Publish the remaining lifetime of a RIM's certificate chain (B300-22):
/// `rim` its identifier, which NVIDIA's RIM service names it by.
pub fn set_gpu_rim_cert_expiry(rim: &str, seconds_remaining: i64) {
    metrics().gpu_rim_cert_expiry.with_label_values(&[rim]).set(seconds_remaining);
}

/// Record one fetch of NVIDIA collateral by route B (B300-22): `kind` `rim`
/// or `ocsp`, `outcome` one of the words of `occam_gpu_collateral_fetch_total`.
pub fn record_gpu_collateral(kind: &str, outcome: &str) {
    metrics().gpu_collateral_fetches.with_label_values(&[kind, outcome]).inc();
}

/// Record one revocation.
pub fn record_revocation(reason: &str) {
    metrics()
        .attestation_revocations
        .with_label_values(&[reason])
        .inc();
}

/// Publish the remaining lifetime of a certificate.
pub fn set_cert_expiry(service: &str, seconds_remaining: i64) {
    metrics()
        .tls_cert_expiry
        .with_label_values(&[service])
        .set(seconds_remaining);
}

// =============================================================================
// Fleet gauges, read from the database
// =============================================================================

/// How often the fleet gauges are re-read.
const FLEET_GAUGE_INTERVAL: Duration = Duration::from_secs(60);

/// The horizons of `occam_pck_cache_entries_expiring_within_hours`, in hours.
/// 24 is the one the shipped alert and dashboard read; entries live 7 days.
const PCK_EXPIRY_HORIZONS_HOURS: [i32; 2] = [1, 24];

/// Everything one refresh read, before any of it is published.
struct FleetReading {
    /// `(tee_type, count)` of enclaves enrolled or verified.
    enrolled: Vec<(String, i64)>,
    /// `(hours, count)` of cache entries expiring within that horizon.
    pck_expiring: Vec<(i32, i64)>,
    /// `(kind, soonest not_after)` of the current CA certificates.
    ca_expiry: Vec<(String, Option<DateTime<Utc>>)>,
    /// `(verdict, count)` of enclaves, [`ENCLAVES_BY_POSTURE_SQL`].
    enclaves_by_posture: Vec<(String, i64)>,
    /// `(generation, verdict, count)` of platforms, [`PLATFORMS_BY_POSTURE_SQL`].
    platforms_by_posture: Vec<(String, String, i64)>,
}

/// Enclaves enrolled or verified, by the posture verdict of their newest
/// passing record (TCB-POSTURE P3); `not_assessed` when it carries none.
///
/// One bind: `$1`, the tenant (`uuid`), NULL for the whole fleet. The gauge
/// and `/tcb/posture` bind NULL; the dashboard's stats bind the caller's
/// scope, so the home page's tile and the gauge count with one statement.
pub const ENCLAVES_BY_POSTURE_SQL: &str = "SELECT COALESCE(p.verdict, 'not_assessed'), count(*) \
     FROM enclaves e \
     LEFT JOIN LATERAL (SELECT ar.tcb_posture->>'verdict' AS verdict FROM attestation_records ar \
                         WHERE ar.enclave_id = e.id AND ar.result = 'pass' \
                         ORDER BY ar.attested_at DESC LIMIT 1) p ON TRUE \
     WHERE e.status IN ('enrolled', 'verified') AND ($1::uuid IS NULL OR e.tenant_id = $1) GROUP BY 1";

/// The four posture verdicts an enclave is counted under.
pub const ENCLAVE_POSTURE_VERDICTS: [&str; 4] = ["current", "behind", "unknown", "not_assessed"];

/// The counts [`ENCLAVES_BY_POSTURE_SQL`] read, every verdict of
/// [`ENCLAVE_POSTURE_VERDICTS`] present (0 when none).
#[must_use]
pub fn enclave_posture_counts(read: Vec<(String, i64)>) -> BTreeMap<String, i64> {
    let mut out: BTreeMap<String, i64> = ENCLAVE_POSTURE_VERDICTS.into_iter().map(|k| (k.to_owned(), 0)).collect();
    for (verdict, n) in read {
        out.insert(verdict, n);
    }
    out
}

/// Platforms by generation (the posture's, else the record's TEE type) and
/// the verdict of their newest record of the last day carrying a posture
/// (TCB-POSTURE P3).
///
/// The last day, as `GET /tcb/posture` lists them: every api-gw runs this each
/// minute, and without a bound it sorted every record kept (2026-12-23). A
/// platform silent for a day is counted no more.
pub const PLATFORMS_BY_POSTURE_SQL: &str = "SELECT generation, verdict, count(*) FROM ( \
       SELECT DISTINCT ON (platform_id) \
              COALESCE(tcb_posture->>'generation', tee_type) AS generation, \
              COALESCE(tcb_posture->>'verdict', 'unknown') AS verdict \
         FROM attestation_records \
        WHERE platform_id IS NOT NULL AND tcb_posture IS NOT NULL \
          AND attested_at > NOW() - INTERVAL '86400 seconds' \
        ORDER BY platform_id, attested_at DESC) newest \
     GROUP BY generation, verdict";

/// Label sets published by earlier refreshes, so that one that is no longer
/// in the database is zeroed or withdrawn rather than left at its last value.
#[derive(Default)]
struct PublishedLabels {
    /// TEE types given a count at least once.
    tee_types: BTreeSet<String>,
    /// CA kinds currently given an expiry.
    ca_services: BTreeSet<String>,
    /// Posture verdicts given an enclave count at least once.
    enclave_verdicts: BTreeSet<String>,
    /// `(generation, verdict)` pairs given a platform count at least once.
    platform_pairs: BTreeSet<(String, String)>,
}

/// Refresh the three fleet gauges from `db` every [`FLEET_GAUGE_INTERVAL`],
/// until the process ends.
///
/// Spawned by `api-gw`. Read-only, so replicas running it at once cost three
/// small queries each and conflict on nothing. A refresh that fails withdraws
/// the three gauges rather than leaving the last values standing: a number
/// nobody has read for an hour must not look like a current one, and the
/// database outage that caused it is reported by `/readyz`.
pub async fn publish_fleet_gauges_forever(db: sqlx::PgPool) {
    let mut ticker = tokio::time::interval(FLEET_GAUGE_INTERVAL);
    // A database that has just come back must not get a burst of catch-up
    // refreshes from every replica.
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut published = PublishedLabels::default();
    loop {
        ticker.tick().await;
        match read_fleet(&db).await {
            Ok(reading) => publish_fleet(&reading, &mut published, Utc::now()),
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "fleet gauges could not be read; withdrawn until the next refresh"
                );
                let m = metrics();
                m.enrollments_active.reset();
                m.pck_cache_expiring.reset();
                m.tls_cert_expiry.reset();
                m.enclaves_by_posture.reset();
                m.platforms_by_posture.reset();
                published = PublishedLabels::default();
            }
        }
    }
}

/// Read all three sources. Nothing is published until all three answered,
/// so a failure half-way cannot leave one gauge current and another stale.
async fn read_fleet(db: &sqlx::PgPool) -> Result<FleetReading, sqlx::Error> {
    let enrolled = sqlx::query_as::<_, (String, i64)>(
        "SELECT tee_type, count(*) FROM enclaves \
         WHERE status IN ('enrolled', 'verified') GROUP BY tee_type",
    )
    .fetch_all(db)
    .await?;

    let mut pck_expiring = Vec::with_capacity(PCK_EXPIRY_HORIZONS_HOURS.len());
    for hours in PCK_EXPIRY_HORIZONS_HOURS {
        // One bind: $1 is the horizon in hours.
        let count = sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM pck_cache \
             WHERE expires_at > NOW() AND expires_at <= NOW() + make_interval(hours => $1)",
        )
        .bind(hours)
        .fetch_one(db)
        .await?;
        pck_expiring.push((hours, count));
    }

    let ca_expiry = sqlx::query_as::<_, (String, Option<DateTime<Utc>>)>(
        "SELECT kind, min(not_after) FROM pki_certificates \
         WHERE superseded_at IS NULL GROUP BY kind",
    )
    .fetch_all(db)
    .await?;

    let enclaves_by_posture = sqlx::query_as::<_, (String, i64)>(ENCLAVES_BY_POSTURE_SQL)
        .bind(None::<uuid::Uuid>)
        .fetch_all(db)
        .await?;
    let platforms_by_posture = sqlx::query_as::<_, (String, String, i64)>(PLATFORMS_BY_POSTURE_SQL)
        .fetch_all(db)
        .await?;

    Ok(FleetReading {
        enrolled,
        pck_expiring,
        ca_expiry,
        enclaves_by_posture,
        platforms_by_posture,
    })
}

/// Publish one reading.
fn publish_fleet(reading: &FleetReading, published: &mut PublishedLabels, now: DateTime<Utc>) {
    let m = metrics();

    // A TEE type whose last enclave went away is a real zero, not an absence.
    let tee_types: Vec<&str> = reading.enrolled.iter().map(|(t, _)| t.as_str()).collect();
    for gone in vanished(&published.tee_types, &tee_types) {
        m.enrollments_active
            .with_label_values(&[gone.as_str()])
            .set(0);
    }
    for (tee_type, count) in &reading.enrolled {
        m.enrollments_active
            .with_label_values(&[tee_type.as_str()])
            .set(*count);
        published.tee_types.insert(tee_type.clone());
    }

    for (hours, count) in &reading.pck_expiring {
        m.pck_cache_expiring
            .with_label_values(&[hours.to_string().as_str()])
            .set(*count);
    }

    // A CA kind that is no longer there is withdrawn, never zeroed: zero
    // seconds would fire the shipped "expires in under two hours" alert for a
    // certificate that does not exist.
    let expiries: Vec<(&'static str, i64)> = reading
        .ca_expiry
        .iter()
        .filter_map(|(kind, not_after)| {
            Some((
                cert_expiry_service(kind)?,
                seconds_until((*not_after)?, now),
            ))
        })
        .collect();
    let services: Vec<&str> = expiries.iter().map(|(s, _)| *s).collect();
    for gone in vanished(&published.ca_services, &services) {
        // An absent label set is not an error worth a line: the goal is that
        // it is absent.
        let _ = m.tls_cert_expiry.remove_label_values(&[gone.as_str()]);
        published.ca_services.remove(&gone);
    }
    for (service, seconds) in expiries {
        set_cert_expiry(service, seconds);
        published.ca_services.insert(service.to_owned());
    }

    // TCB-POSTURE: a verdict or a (generation, verdict) pair no longer read
    // is a real zero, as a gone TEE type is.
    let verdicts: Vec<&str> = reading.enclaves_by_posture.iter().map(|(v, _)| v.as_str()).collect();
    for gone in vanished(&published.enclave_verdicts, &verdicts) {
        m.enclaves_by_posture.with_label_values(&[gone.as_str()]).set(0);
    }
    for (verdict, count) in &reading.enclaves_by_posture {
        m.enclaves_by_posture.with_label_values(&[verdict.as_str()]).set(*count);
        published.enclave_verdicts.insert(verdict.clone());
    }
    for (generation, verdict) in &published.platform_pairs {
        if !reading.platforms_by_posture.iter().any(|(g, v, _)| g == generation && v == verdict) {
            m.platforms_by_posture.with_label_values(&[generation.as_str(), verdict.as_str()]).set(0);
        }
    }
    for (generation, verdict, count) in &reading.platforms_by_posture {
        m.platforms_by_posture.with_label_values(&[generation.as_str(), verdict.as_str()]).set(*count);
        published.platform_pairs.insert((generation.clone(), verdict.clone()));
    }
}

/// The labels published before that the current reading no longer has.
fn vanished(published: &BTreeSet<String>, current: &[&str]) -> Vec<String> {
    published
        .iter()
        .filter(|label| !current.contains(&label.as_str()))
        .cloned()
        .collect()
}

/// The `service` label for a `pki_certificates.kind`, or `None` for a kind
/// this metric does not know (the column's CHECK allows only these two).
fn cert_expiry_service(kind: &str) -> Option<&'static str> {
    match kind {
        "root" => Some("pki-root"),
        "tenant_ca" => Some("pki-tenant-ca"),
        _ => None,
    }
}

/// Whole seconds from `now` until `not_after`; negative once it has passed,
/// which is exactly what the alert should see.
fn seconds_until(not_after: DateTime<Utc>, now: DateTime<Utc>) -> i64 {
    (not_after - now).num_seconds()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Touch one label combination of every labelled metric.
    ///
    /// A labelled prometheus metric contributes no series - and so no
    /// `# HELP` line - until a label set exists. The tests below read the
    /// rendered output, they share one process and one registry, and the
    /// harness picks the order, so each has to establish the series it
    /// depends on rather than inherit them from the other. That inheritance
    /// is exactly what made this module fail its first real run.
    fn touch_every_series() {
        record_attestation("sev_snp", "pass", 0.01);
        record_revocation("test");
        record_gpu_verdict("nras", "accepted");
        record_nras_latency(0.3, "answered");
        set_gpu_rim_cert_expiry("NV_GPU_DRIVER_TEST", 3600);
        record_gpu_collateral("rim", "fetched");
        set_cert_expiry("test", 3600);
        metrics()
            .pck_cache_expiring
            .with_label_values(&["test"])
            .set(0);
        metrics()
            .enrollments_active
            .with_label_values(&["test"])
            .set(0);
        metrics().enclaves_by_posture.with_label_values(&["test"]).set(0);
        metrics().platforms_by_posture.with_label_values(&["test", "test"]).set(0);
    }

    #[test]
    fn every_metric_the_chart_references_is_registered() {
        // The names the shipped ServiceMonitors, PrometheusRules and Grafana
        // dashboard use. If one of these disappears, those files start
        // pointing at nothing again, which is the state this module exists
        // to end. `occam_tcb_advisories_ingested_total` is not here: it was
        // removed on 2026-09-28, having no source (see the module docs).
        let expected = [
            "occam_attestation_verdicts_total",
            "occam_attestation_duration_seconds",
            "occam_attestation_revocations_total",
            "occam_enrollments_active_total",
            "occam_pck_cache_entries_expiring_within_hours",
            "occam_tls_cert_expiry_seconds",
            // B300-13 (AI-OPS-04): set by verifier-svc's route A.
            "occam_gpu_verdicts_total",
            "occam_nras_latency_seconds",
            // B300-22 (AI-OPS-02, AI-OPS-04): set by verifier-svc's route B.
            "occam_gpu_rim_cert_expiry_seconds",
            "occam_gpu_collateral_fetch_total",
            // TCB-POSTURE P3: the posture gauges, read from the database.
            "occam_enclaves_by_posture",
            "occam_platforms_by_posture",
        ];

        touch_every_series();

        let rendered = render();
        for name in expected {
            assert!(
                rendered.contains(name),
                "{name} is missing from /metrics; the chart references it"
            );
        }
    }

    /// No metric is exported that nothing sets: the one that had no source
    /// was removed rather than left at a constant zero.
    #[test]
    fn no_metric_without_a_source_is_registered() {
        touch_every_series();
        let rendered = render();
        assert!(!rendered.contains("occam_tcb_advisories_ingested_total"));
        assert!(!rendered.contains("NOT YET POPULATED"));
    }

    #[test]
    fn a_label_is_vanished_only_when_the_reading_no_longer_has_it() {
        let published: BTreeSet<String> = ["SEV_SNP", "TDX"].map(str::to_owned).into();
        assert_eq!(
            vanished(&published, &["SEV_SNP", "TDX"]),
            Vec::<String>::new()
        );
        assert_eq!(vanished(&published, &["SEV_SNP"]), vec!["TDX".to_owned()]);
        assert_eq!(
            vanished(&published, &[]),
            vec!["SEV_SNP".to_owned(), "TDX".to_owned()]
        );
        // A label new in this reading is not "vanished".
        assert_eq!(vanished(&BTreeSet::new(), &["NVIDIA_B300_CC"]), Vec::<String>::new());
    }

    #[test]
    fn the_two_ca_kinds_have_a_service_label_and_nothing_else_does() {
        assert_eq!(cert_expiry_service("root"), Some("pki-root"));
        assert_eq!(cert_expiry_service("tenant_ca"), Some("pki-tenant-ca"));
        assert_eq!(cert_expiry_service("leaf"), None);
        assert_eq!(cert_expiry_service(""), None);
    }

    #[test]
    fn seconds_until_is_signed_and_whole() {
        let now = DateTime::parse_from_rfc3339("2026-09-28T12:00:00Z")
            .expect("a valid timestamp")
            .with_timezone(&Utc);
        assert_eq!(seconds_until(now + chrono::Duration::hours(2), now), 7200);
        assert_eq!(seconds_until(now, now), 0);
        // Expired: negative, so an alert on "< 7200" still fires.
        assert_eq!(seconds_until(now - chrono::Duration::seconds(90), now), -90);
    }

    /// One reading published end to end, then a second in which a TEE type
    /// and a CA kind have gone: the count goes to zero, the expiry goes away.
    ///
    /// Label values no other test uses, since the registry is process-wide
    /// and tests run in parallel; `vanished` is what decides which labels a
    /// publication touches, so the stray labels of other tests are never read
    /// or written here.
    #[test]
    fn publishing_zeroes_a_gone_tee_type_and_withdraws_a_gone_ca() {
        let now = DateTime::parse_from_rfc3339("2026-09-28T12:00:00Z")
            .expect("a valid timestamp")
            .with_timezone(&Utc);
        let mut published = PublishedLabels::default();
        let first = FleetReading {
            enrolled: vec![
                ("PUBLISH_TEST_A".to_owned(), 3),
                ("PUBLISH_TEST_B".to_owned(), 1),
            ],
            pck_expiring: vec![(24, 7)],
            ca_expiry: vec![("root".to_owned(), Some(now + chrono::Duration::days(30)))],
            enclaves_by_posture: vec![],
            platforms_by_posture: vec![],
        };
        publish_fleet(&first, &mut published, now);

        let m = metrics();
        let active = |t: &str| m.enrollments_active.with_label_values(&[t]).get();
        assert_eq!(active("PUBLISH_TEST_A"), 3);
        assert_eq!(active("PUBLISH_TEST_B"), 1);
        assert_eq!(m.pck_cache_expiring.with_label_values(&["24"]).get(), 7);
        assert!(render().contains("occam_tls_cert_expiry_seconds{service=\"pki-root\"} 2592000"));

        let second = FleetReading {
            enrolled: vec![("PUBLISH_TEST_A".to_owned(), 2)],
            pck_expiring: vec![(24, 0)],
            ca_expiry: vec![],
            enclaves_by_posture: vec![],
            platforms_by_posture: vec![],
        };
        publish_fleet(&second, &mut published, now);
        assert_eq!(active("PUBLISH_TEST_A"), 2);
        assert_eq!(
            active("PUBLISH_TEST_B"),
            0,
            "a gone TEE type is a real zero"
        );
        assert_eq!(m.pck_cache_expiring.with_label_values(&["24"]).get(), 0);
        assert!(
            !render().contains("service=\"pki-root\""),
            "a CA that is no longer there must not be reported as expiring in 0 s"
        );
    }

    /// TCB-POSTURE P3: the posture gauges published, then a verdict and a
    /// platform pair gone from the reading: each a real zero.
    #[test]
    fn publishing_the_posture_gauges_zeroes_what_went() {
        let now = Utc::now();
        let mut published = PublishedLabels::default();
        let reading = |enclaves: Vec<(&str, i64)>, platforms: Vec<(&str, &str, i64)>| FleetReading {
            enrolled: vec![],
            pck_expiring: vec![],
            ca_expiry: vec![],
            enclaves_by_posture: enclaves.into_iter().map(|(v, n)| (v.to_owned(), n)).collect(),
            platforms_by_posture: platforms.into_iter().map(|(g, v, n)| (g.to_owned(), v.to_owned(), n)).collect(),
        };
        publish_fleet(
            &reading(vec![("POSTURE_TEST_behind", 4), ("POSTURE_TEST_current", 2)], vec![("POSTURE_TEST_Turin", "behind", 1)]),
            &mut published,
            now,
        );
        let m = metrics();
        let enclaves = |v: &str| m.enclaves_by_posture.with_label_values(&[v]).get();
        let platforms = |g: &str, v: &str| m.platforms_by_posture.with_label_values(&[g, v]).get();
        assert_eq!(enclaves("POSTURE_TEST_behind"), 4);
        assert_eq!(enclaves("POSTURE_TEST_current"), 2);
        assert_eq!(platforms("POSTURE_TEST_Turin", "behind"), 1);
        publish_fleet(
            &reading(vec![("POSTURE_TEST_current", 6)], vec![("POSTURE_TEST_Turin", "current", 1)]),
            &mut published,
            now,
        );
        assert_eq!(enclaves("POSTURE_TEST_behind"), 0, "a verdict gone is a real zero");
        assert_eq!(enclaves("POSTURE_TEST_current"), 6);
        assert_eq!(platforms("POSTURE_TEST_Turin", "behind"), 0, "a pair gone is a real zero");
        assert_eq!(platforms("POSTURE_TEST_Turin", "current"), 1);
    }
}
