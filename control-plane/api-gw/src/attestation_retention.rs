//! Retention of `attestation_records`, off unless the operator sets it (G38,
//! the code review of 2026-12-22).
//!
//! # Why
//!
//! Each attestation inserts one row carrying its Attestation Result, the
//! policy's outcome and the firmware posture, about one a minute per enclave,
//! and only an administrator's purge (`DELETE /api/v1/attestations`) removed
//! any: the table grows until the database's volume is full, and `PostgreSQL`
//! then refuses every write, every audited action with it.
//!
//! # The setting
//!
//! [`RETENTION_ENV`], in days: `0`, empty or unset deletes nothing, and that
//! is the default. How long a tenant's attestation history is kept is the
//! operator's decision, not this code's. Below [`MIN_RETENTION_DAYS`] or
//! above [`MAX_RETENTION_DAYS`], or not a number, the service does not start:
//! a mistyped value must neither delete more than was meant nor be read as
//! "off". The chart gives it to the api-gw pods alone; the decision-plane
//! guests' environment is measured and does not carry it.
//!
//! # What may go, and what must not
//!
//! A record goes when it is older than the setting **and**
//!
//! - it is not its enclave's newest record, so the last state of an enclave,
//!   a stale one included, stays readable;
//! - it is not its enclave's newest *passing* record: the enclave's listed
//!   measurement and its last pass are read from it;
//! - its Attestation Result has expired: revocation is built from the live
//!   ones (`rest::attestations::purge_attestations` says how).
//!
//! The refusals an administrator's purge keeps for a week are kept here too,
//! the setting never being shorter.
//!
//! # Where it runs
//!
//! Hourly in every api-gw pod, but the cutoff moves once a day, at midnight
//! UTC: the first sweep of the day finds the rows of one more day, the others
//! find none. A tenant thus gets about one audit entry a day, and a pod that
//! restarts often still sweeps. In batches of [`BATCH`], so that no statement
//! holds many rows; a first sweep over a long history drains over several
//! hours. api-gw holds the table's `DELETE` since the first schema, for the
//! purge: no grant changes.
//!
//! # What it does not do
//!
//! It gives no space back to the volume, only to later rows of the table. It
//! does not touch `audit_log`, which gains an entry per attestation and is
//! never swept.

use chrono::{DateTime, Duration, Utc};
use occam_shared::audit_client::{AuditClient, AuditEntry};
use occam_shared::types::{ActorType, AuditAction};
use sqlx::PgPool;
use uuid::Uuid;

/// The variable naming how many days an attestation record is kept.
pub const RETENTION_ENV: &str = "OCCAM_ATTESTATION_RETENTION_DAYS";

/// The shortest retention: a refusal outlives a purge by as much.
pub const MIN_RETENTION_DAYS: i32 = crate::rest::attestations::REFUSAL_RETENTION_DAYS;

/// The longest: ten years.
pub const MAX_RETENTION_DAYS: i32 = 3_650;

/// Rows deleted per statement.
pub const BATCH: i64 = 5_000;

/// Statements per sweep, at most; what is left goes at the next.
pub const MAX_BATCHES_PER_SWEEP: u32 = 100;

/// How often a replica sweeps.
pub const SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(3_600);

/// The setting's value, `None` for off.
///
/// # Errors
///
/// A sentence naming the variable, for a value that is not a number of days
/// it accepts: the start stops on it.
pub fn retention_days(raw: Option<&str>) -> Result<Option<i32>, String> {
    let raw = raw.unwrap_or_default().trim();
    if raw.is_empty() {
        return Ok(None);
    }
    match raw.parse::<i32>() {
        Ok(0) => Ok(None),
        Ok(days) if (MIN_RETENTION_DAYS..=MAX_RETENTION_DAYS).contains(&days) => Ok(Some(days)),
        _ => Err(format!(
            "{RETENTION_ENV}={raw:?}: 0 (nothing deleted) or a number of days from \
             {MIN_RETENTION_DAYS} to {MAX_RETENTION_DAYS}"
        )),
    }
}

/// [`retention_days`] of the environment.
///
/// # Errors
///
/// As [`retention_days`].
pub fn retention_days_from_env() -> Result<Option<i32>, String> {
    retention_days(std::env::var(RETENTION_ENV).ok().as_deref())
}

/// The instant before which a record is past a retention of `days`: that many
/// days before today began, UTC, so that it moves once a day.
#[must_use]
pub fn cutoff(now: DateTime<Utc>, days: i32) -> DateTime<Utc> {
    now.date_naive().and_time(chrono::NaiveTime::MIN).and_utc() - Duration::days(i64::from(days))
}

/// The rule of the module documentation, `r` the record: `$1` the cutoff,
/// `$2` now. A macro so that the count and the deletion carry one predicate.
///
/// Both comparisons are strict, so of two newest records of one instant
/// neither goes. The newest has none after it, so two replicas sweeping at
/// once still leave it.
macro_rules! past_retention {
    () => {
        "r.attested_at < $1 \
         AND (r.jwt_jti IS NULL OR r.jwt_expires_at IS NULL OR r.jwt_expires_at <= $2) \
         AND EXISTS (SELECT 1 FROM attestation_records n \
                      WHERE n.enclave_id = r.enclave_id AND n.attested_at > r.attested_at) \
         AND (r.result <> 'pass' OR EXISTS (SELECT 1 FROM attestation_records p \
                      WHERE p.enclave_id = r.enclave_id AND p.result = 'pass' AND p.attested_at > r.attested_at)) "
    };
}

/// How many records each tenant has past retention: what the audit entries
/// written before the sweep name.
pub const DUE_PER_TENANT: &str = concat!(
    "SELECT r.tenant_id, count(*) FROM attestation_records r WHERE ",
    past_retention!(),
    "GROUP BY r.tenant_id"
);

/// One batch: `$3` its size, `$4` the tenants whose entry was stored. By `id`
/// through a sub-select, `DELETE` having no LIMIT.
pub const SWEEP_BATCH: &str = concat!(
    "DELETE FROM attestation_records WHERE id IN (SELECT r.id FROM attestation_records r WHERE ",
    past_retention!(),
    "AND r.tenant_id = ANY($4) LIMIT $3)"
);

/// The details of a purge entry: what is about to go, and the rule.
fn purge_details(count: i64, cutoff: DateTime<Utc>, days: i32) -> String {
    format!(
        "requested: delete up to {count} attestation record(s) older than {} (retention {days} days)",
        cutoff.to_rfc3339()
    )
}

/// Delete the records past a retention of `days`, in batches. Returns how
/// many went.
///
/// Audited first, as every deletion: one entry per tenant with records due,
/// and only the tenants whose entry was stored lose any.
///
/// # Errors
///
/// The first statement that fails; what earlier batches deleted stays
/// deleted, and the next sweep resumes.
pub async fn sweep_once(
    pool: &PgPool,
    audit: &AuditClient,
    now: DateTime<Utc>,
    days: i32,
) -> Result<u64, sqlx::Error> {
    let cutoff = cutoff(now, days);
    let due: Vec<(Uuid, i64)> = sqlx::query_as(DUE_PER_TENANT)
        .bind(cutoff)
        .bind(now)
        .fetch_all(pool)
        .await?;
    let mut entitled: Vec<Uuid> = Vec::with_capacity(due.len());
    for (tenant_id, count) in due {
        let entry = AuditEntry {
            tenant_id,
            actor: ActorType::System,
            actor_id: "api-gw:attestation-retention".to_owned(),
            action: AuditAction::AttestationRecordsPurged,
            enclave_id: None,
            details_plaintext: purge_details(count, cutoff, days).into_bytes(),
        };
        if audit.require(entry).await.is_ok() {
            entitled.push(tenant_id);
        } else {
            tracing::error!(
                tenant_id = %tenant_id,
                "attestation record retention: the purge entry was not stored; this tenant's records stay"
            );
        }
    }
    if entitled.is_empty() {
        return Ok(0);
    }
    let mut total = 0_u64;
    for _ in 0..MAX_BATCHES_PER_SWEEP {
        let done = sqlx::query(SWEEP_BATCH)
            .bind(cutoff)
            .bind(now)
            .bind(BATCH)
            .bind(&entitled)
            .execute(pool)
            .await?
            .rows_affected();
        total += done;
        if done < BATCH.unsigned_abs() {
            break;
        }
    }
    Ok(total)
}

/// Sweep every [`SWEEP_INTERVAL`], forever, the first one interval after the
/// start.
pub async fn sweep_forever(pool: PgPool, audit: AuditClient, days: i32) {
    let mut ticker =
        tokio::time::interval_at(tokio::time::Instant::now() + SWEEP_INTERVAL, SWEEP_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        match sweep_once(&pool, &audit, Utc::now(), days).await {
            Ok(0) => tracing::debug!(days, "attestation record retention: nothing past it"),
            Ok(deleted) => tracing::info!(
                deleted,
                days,
                "attestation record retention: records older than it deleted, each enclave's newest kept"
            ),
            Err(e) => tracing::error!(
                error = %e,
                "attestation record retention sweep failed; the next one resumes"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A seeded record: its age in days, its result, whether its Attestation
    /// Result is still live, and whether it is to stay.
    type Record = (i32, &'static str, bool, bool);

    /// Off by default, and a value that is not one of its days stops the
    /// start rather than delete or be read as off.
    #[test]
    fn g38_the_retention_is_off_unless_a_valid_number_of_days_is_set() {
        for off in [None, Some(""), Some("  "), Some("0")] {
            assert_eq!(retention_days(off), Ok(None), "{off:?}");
        }
        for (raw, days) in [("7", 7), (" 90 ", 90), ("3650", 3_650)] {
            assert_eq!(retention_days(Some(raw)), Ok(Some(days)));
        }
        for refused in ["1", "6", "-30", "3651", "30d", "ninety", "99999999999"] {
            let sentence = retention_days(Some(refused)).expect_err(refused);
            assert!(sentence.contains(RETENTION_ENV), "{sentence}");
        }
    }

    /// The cutoff is the same all day long and moves at midnight UTC.
    #[test]
    fn g38_the_cutoff_moves_once_a_day() {
        let at = |s: &str| DateTime::parse_from_rfc3339(s).expect("a date").to_utc();
        let want = at("2026-11-22T00:00:00Z");
        assert_eq!(cutoff(at("2026-12-22T00:00:00Z"), 30), want);
        assert_eq!(cutoff(at("2026-12-22T23:59:59Z"), 30), want);
        assert_eq!(cutoff(at("2026-12-23T00:00:00Z"), 30), at("2026-11-23T00:00:00Z"));
    }

    /// The count and the deletion hold one rule, the deletion bounded and
    /// confined to the tenants audited; and the role may run it.
    #[test]
    fn g38_the_sweep_is_bounded_audited_and_granted() {
        assert!(SWEEP_BATCH.contains(past_retention!()) && DUE_PER_TENANT.contains(past_retention!()));
        assert!(SWEEP_BATCH.contains("AND r.tenant_id = ANY($4) LIMIT $3"), "{SWEEP_BATCH}");
        assert_eq!(SWEEP_BATCH.matches("DELETE").count(), 1);
        let held = occam_shared::schema_fixture::granted(
            occam_shared::schema_fixture::SCHEMA,
            "occam_api_gw",
            "attestation_records",
        );
        assert!(held.contains("SELECT") && held.contains("DELETE"), "{held:?}");
        let d = purge_details(3, cutoff(Utc::now(), 90), 90);
        assert!(d.starts_with("requested: delete up to 3 ") && d.contains("retention 90 days"), "{d}");
    }

    /// Against the real schema, as `occam_api_gw`, a retention of 30 days:
    /// each enclave keeps its newest record and its newest pass whatever
    /// their age, a record whose result is live stays, the rest goes; and
    /// nothing goes for a tenant whose entry is not stored.
    #[tokio::test]
    #[ignore = "pg_integration: needs OCCAM_TEST_DATABASE_URL (a superuser)"]
    async fn pg_integration_g38_the_sweep_keeps_each_enclaves_newest_record_and_pass() {
        use occam_shared::service_roles_fixture::{test_url, ScratchDb};
        let Some(url) = test_url() else { return };
        let db = ScratchDb::new(&url).await;
        let tenant = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref) \
             VALUES ($1, 'g38', 'GRA', 'T_g38_ENC', 'T_g38_PKI')",
        )
        .bind(tenant)
        .execute(&db.admin)
        .await
        .expect("the tenant");
        // Per enclave: each record's age in days, result, whether its
        // Attestation Result is still live, and whether it is to stay.
        let enclaves: [(&str, &[Record]); 3] = [
            ("silent", &[(100, "fail", false, false), (95, "pass", false, false), (90, "pass", false, true)]),
            ("failing", &[(80, "pass", false, false), (60, "pass", false, true), (50, "fail", false, false), (40, "fail", false, true)]),
            ("live", &[(90, "pass", true, true), (70, "pass", false, false), (10, "pass", false, true), (0, "pass", true, true)]),
        ];
        let mut want: Vec<(String, i32)> = Vec::new();
        for (node, records) in enclaves {
            let enclave = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO enclaves (id, tenant_id, node_id, region, tee_type, status, cert_expires_at) \
                 VALUES ($1, $2, $3, 'GRA', 'SEV_SNP', 'enrolled', NOW() + INTERVAL '1 hour')",
            )
            .bind(enclave)
            .bind(tenant)
            .bind(node)
            .execute(&db.admin)
            .await
            .expect("an enclave");
            for &(age, result, live, stays) in records {
                sqlx::query(
                    "INSERT INTO attestation_records \
                       (enclave_id, tenant_id, result, tcb_status, tee_type, latency_ms, jwt_jti, jwt_expires_at, attested_at) \
                     VALUES ($1, $2, $3, 'NotPublished', 'SEV_SNP', $4, gen_random_uuid(), \
                             NOW() + make_interval(hours => CASE WHEN $5 THEN 1 ELSE -1 END), \
                             NOW() - make_interval(days => $4))",
                )
                .bind(enclave)
                .bind(tenant)
                .bind(result)
                .bind(age)
                .bind(live)
                .execute(&db.admin)
                .await
                .expect("a record");
                if stays {
                    want.push((node.to_owned(), age));
                }
            }
        }
        want.sort();

        let pool = db.pool_as(occam_shared::service_identity::Service::ApiGw).await;
        let now = Utc::now();
        let none = sweep_once(&pool, &AuditClient::refuse_all(), now, 30).await.expect("the count");
        assert_eq!(none, 0, "no entry stored, nothing deleted");
        let gone = sweep_once(&pool, &AuditClient::accept_all(), now, 30).await.expect("as occam_api_gw");
        assert_eq!(gone, 5);
        let mut left: Vec<(String, i32)> = sqlx::query_as(
            "SELECT e.node_id, r.latency_ms FROM attestation_records r JOIN enclaves e ON e.id = r.enclave_id",
        )
        .fetch_all(&db.admin)
        .await
        .expect("what is left");
        left.sort();
        assert_eq!(left, want);
        assert_eq!(sweep_once(&pool, &AuditClient::accept_all(), now, 30).await.expect("again"), 0);
        pool.close().await;
        db.drop().await;
    }
}
