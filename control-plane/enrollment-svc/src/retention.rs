//! Retention of `agent_certificates`: rows whose certificate has been over
//! for 90 days are deleted.
//!
//! # Why
//!
//! One row is written per issued agent certificate - every enrolment, every
//! renewal, every agent restart - and nothing removed any. The table's own
//! comment said so from the day it shipped (2026-09-19): "a retention sweep
//! that the CA table must never be subjected to", with an index on
//! `not_after` and a DELETE grant written in advance "for the retention sweep
//! that does not exist yet". This is that sweep (2026-09-28).
//!
//! # What may go, and what must not
//!
//! A row is two things: the record api-gw's mTLS check admits a serial by,
//! and - once revoked - the revocation that
//! `GET /.well-known/revocations/certificates/{serial}` publishes. Deleting a
//! revoked row whose certificate is still valid would make that lookup answer
//! "not listed", the word for never revoked: an un-revocation. So a row goes
//! only when its certificate is **over**, and over for long enough that no
//! Relying Party still has a use for its status:
//!
//! - its `not_after` is more than [`RETENTION_DAYS`] ago; or
//! - it was revoked more than [`RETENTION_DAYS`] ago **and** its `not_after`
//!   has passed - a revoked certificate that is somehow still inside its
//!   validity window keeps its row, however old the revocation.
//!
//! An expired certificate is refused by TLS itself, so neither case removes
//! anything an agent can still present. With four-hour certificates the
//! second case changes nothing in practice; it is there because the request
//! was for both, and it is written so that it can never remove a live
//! revocation.
//!
//! # The grant
//!
//! `occam` has held `DELETE` on `agent_certificates` since the table existed
//! (`GRANT SELECT, INSERT, UPDATE, DELETE`, granted ahead of this sweep), so
//! no grant changes. A `SECURITY DEFINER` function that could delete only
//! these rows would be narrower, and was not written: the privilege is
//! already there and used by `DELETE /enclaves/{id}` for a revoked enclave's
//! unrevoked certificates, so a function would not take it away - it would
//! add a second way in.
//!
//! # Spent enrolment nonces (2026-09-29)
//!
//! The same tick also deletes the rows of `enrolment_nonces_spent` whose
//! nonce expired more than [`NONCE_GRACE_SECS`] ago ([`NONCE_SWEEP`]). Past
//! its `expires_at` a nonce is refused on its age alone by
//! `occam_shared::enrolment_nonce::check`, so its row no longer decides
//! anything: deleting it cannot let a replay through. The hour of grace is far
//! wider than the 30 s of clock skew the check tolerates between replicas.
//!
//! **Not audited, deliberately.** The mandatory audit entry (2026-09-28)
//! covers actions on a tenant's records - certificates, enclaves, whitelists.
//! A spent-nonce row belongs to no tenant (the table has no `tenant_id`), and
//! records no action anybody could ask about: the enrolment it served is
//! audited on its own (`enclave.enrolled`). Writing an entry per sweep would
//! record that a replay cache forgot what the clock already refuses.
//!
//! # Where it runs
//!
//! In every enrollment-svc replica, hourly. Idempotent: two replicas deleting
//! the same rows delete them once. In batches of [`BATCH`], so one sweep never
//! holds a long lock on the table every enrolment writes to.

use chrono::{DateTime, Duration, Utc};
use occam_shared::audit_client::{AuditClient, AuditEntry};
use occam_shared::types::{ActorType, AuditAction};
use sqlx::PgPool;
use uuid::Uuid;

/// Days a certificate's row outlives the end of the certificate.
pub const RETENTION_DAYS: i64 = 90;

/// Rows deleted per statement.
pub const BATCH: i64 = 5_000;

/// Statements per sweep, at most: [`BATCH`] × this rows an hour. A backlog
/// larger than that drains over several sweeps rather than in one long run.
pub const MAX_BATCHES_PER_SWEEP: u32 = 100;

/// How often a replica sweeps.
pub const SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(3_600);

/// How long after its expiry a spent nonce's row is kept, in seconds.
pub const NONCE_GRACE_SECS: i64 = 3_600;

/// The deletion of expired spent-nonce rows. One bind: the instant before
/// which a row's `expires_at` must fall, now minus [`NONCE_GRACE_SECS`].
pub const NONCE_SWEEP: &str = "DELETE FROM enrolment_nonces_spent WHERE expires_at < $1";

/// Delete the spent-nonce rows expired for more than [`NONCE_GRACE_SECS`].
/// Returns how many went. Not audited - see the module documentation.
///
/// # Errors
///
/// The statement's.
pub async fn sweep_spent_nonces(pool: &PgPool, now: DateTime<Utc>) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query(NONCE_SWEEP)
        .bind(now - Duration::seconds(NONCE_GRACE_SECS))
        .execute(pool)
        .await?
        .rows_affected())
}

/// The instant before which a certificate's end is old enough to forget.
#[must_use]
pub fn cutoff(now: DateTime<Utc>) -> DateTime<Utc> {
    now - Duration::days(RETENTION_DAYS)
}

/// Whether a row is past retention, by the rule in the module documentation.
///
/// The statement below is this predicate in SQL, with `$1` = [`cutoff`] and
/// `$2` = `now`; the two are held together by
/// `the_statement_is_the_predicate` below, which reads the SQL.
#[must_use]
pub fn past_retention(
    not_after: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> bool {
    let cutoff = cutoff(now);
    not_after < cutoff || (revoked_at.is_some_and(|r| r < cutoff) && not_after < now)
}

/// One batch of the sweep. Four binds, `$1..$4` in order: the cutoff, now,
/// the batch size, and the tenants whose purge entry was stored. By `id`
/// through a sub-select because PostgreSQL's DELETE has no LIMIT.
pub const SWEEP_BATCH: &str = "DELETE FROM agent_certificates WHERE id IN (\
     SELECT id FROM agent_certificates \
     WHERE (not_after < $1 OR (revoked_at < $1 AND not_after < $2)) \
     AND tenant_id = ANY($4) \
     LIMIT $3)";

/// How many rows each tenant has past retention: what the audit entries
/// written before the sweep name. Two binds: the cutoff, now.
pub const DUE_PER_TENANT: &str = "SELECT tenant_id, count(*) FROM agent_certificates \
     WHERE not_after < $1 OR (revoked_at < $1 AND not_after < $2) \
     GROUP BY tenant_id";

/// Delete every row past retention, in batches. Returns how many went.
///
/// Audited like every deletion since 2026-09-28: one entry per tenant with
/// rows due, written first; only the tenants whose entry was stored lose
/// rows. A tenant whose entry is refused keeps them until a later sweep.
///
/// # Errors
///
/// The first statement that fails; the rows deleted by earlier batches stay
/// deleted, and the next sweep resumes.
pub async fn sweep_once(
    pool: &PgPool,
    audit: &AuditClient,
    now: DateTime<Utc>,
) -> Result<u64, sqlx::Error> {
    let cutoff = cutoff(now);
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
            actor_id: "enrollment-svc:retention".to_owned(),
            action: AuditAction::CertificatesPurged,
            enclave_id: None,
            details_plaintext: purge_details(count, cutoff).into_bytes(),
        };
        if audit.require(entry).await.is_ok() {
            entitled.push(tenant_id);
        } else {
            tracing::error!(
                tenant_id = %tenant_id,
                "agent certificate retention: the purge entry was not stored; this tenant's rows stay"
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
        if done < u64::try_from(BATCH).unwrap_or(u64::MAX) {
            break;
        }
    }
    Ok(total)
}

/// Sweep every [`SWEEP_INTERVAL`], forever. The first sweep runs one interval
/// after start, not at start, so a rolling restart of every replica does not
/// sweep N times at once.
/// The details of a purge entry: what is about to go, and the rule.
fn purge_details(count: i64, cutoff: DateTime<Utc>) -> String {
    format!(
        "requested: delete up to {count} agent certificate row(s) over before {} \
         (retention {RETENTION_DAYS} days)",
        cutoff.to_rfc3339()
    )
}

pub async fn sweep_forever(pool: PgPool, audit: AuditClient) {
    let mut ticker = tokio::time::interval_at(
        tokio::time::Instant::now() + SWEEP_INTERVAL,
        SWEEP_INTERVAL,
    );
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        match sweep_once(&pool, &audit, Utc::now()).await {
            Ok(0) => tracing::debug!("agent certificate retention: nothing past {RETENTION_DAYS} days"),
            Ok(n) => tracing::info!(
                deleted = n,
                retention_days = RETENTION_DAYS,
                "agent certificate retention: rows of certificates over for more than the retention deleted"
            ),
            Err(e) => tracing::error!(
                error = %e,
                "agent certificate retention sweep failed; the next one resumes"
            ),
        }
        match sweep_spent_nonces(&pool, Utc::now()).await {
            Ok(n) => tracing::debug!(deleted = n, "spent enrolment nonces past expiry deleted"),
            Err(e) => tracing::error!(
                error = %e,
                "spent enrolment nonce sweep failed; the next one resumes"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(days_ago: i64, now: DateTime<Utc>) -> DateTime<Utc> {
        now - Duration::days(days_ago)
    }

    fn now() -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000, 0).expect("a representable instant")
    }

    #[test]
    fn a_certificate_over_for_more_than_ninety_days_goes() {
        let now = now();
        assert!(past_retention(at(91, now), None, now));
        assert!(past_retention(at(91, now), Some(at(95, now)), now));
    }

    #[test]
    fn a_certificate_over_for_less_than_ninety_days_stays() {
        let now = now();
        assert!(!past_retention(at(89, now), None, now));
        assert!(!past_retention(at(1, now), None, now));
        // Exactly at the cutoff is not past it.
        assert!(!past_retention(cutoff(now), None, now));
    }

    #[test]
    fn an_old_revocation_of_an_expired_certificate_goes() {
        let now = now();
        assert!(past_retention(at(1, now), Some(at(91, now)), now));
    }

    /// The case that must never go: a revocation of a certificate still
    /// inside its validity window, however old. Deleting it would make the
    /// public lookup answer "not listed" for a certificate still presentable.
    #[test]
    fn a_revocation_of_a_still_valid_certificate_stays_however_old() {
        let now = now();
        let still_valid = now + Duration::hours(1);
        assert!(!past_retention(still_valid, Some(at(400, now)), now));
        assert!(!past_retention(still_valid, None, now));
    }

    #[test]
    fn a_recent_revocation_of_an_expired_certificate_stays() {
        let now = now();
        assert!(!past_retention(at(5, now), Some(at(10, now)), now));
    }

    /// The SQL says what `past_retention` says: the same two clauses, bound
    /// to the same two instants. A statement edited on its own - `revoked_at
    /// < $1` alone, say - fails here before it deletes a live revocation.
    #[test]
    fn a_purge_entry_names_the_count_and_the_rule() {
        let cutoff = cutoff(now());
        let d = purge_details(3, cutoff);
        assert!(d.starts_with("requested: delete up to 3 agent certificate row(s)"), "{d}");
        assert!(d.contains(&cutoff.to_rfc3339()) && d.contains("retention 90 days"), "{d}");
    }

    #[test]
    fn only_tenants_whose_entry_was_stored_lose_rows() {
        assert!(SWEEP_BATCH.contains("AND tenant_id = ANY($4)"), "{SWEEP_BATCH}");
        assert!(DUE_PER_TENANT.contains("GROUP BY tenant_id"));
    }

    #[test]
    fn the_statement_is_the_predicate() {
        assert!(SWEEP_BATCH.starts_with("DELETE FROM agent_certificates WHERE id IN ("));
        assert!(
            // Parenthesised whole: the tenant filter after it must bind to both
            // halves, and AND binds tighter than OR.
            SWEEP_BATCH.contains("WHERE (not_after < $1 OR (revoked_at < $1 AND not_after < $2)) AND tenant_id = ANY($4)"),
            "{SWEEP_BATCH}"
        );
        assert!(SWEEP_BATCH.contains("LIMIT $3"));
        assert_eq!(SWEEP_BATCH.matches("DELETE").count(), 1);
    }

    /// Only rows whose nonce has expired, with an hour of grace: a row whose
    /// nonce is still accepted by `check` must stay, or a replay within the
    /// nonce's five minutes would find it unspent.
    #[test]
    fn the_nonce_sweep_deletes_only_expired_rows() {
        assert_eq!(NONCE_SWEEP, "DELETE FROM enrolment_nonces_spent WHERE expires_at < $1");
        assert!(
            NONCE_GRACE_SECS >= i64::try_from(occam_shared::enrolment_nonce::CLOCK_SKEW_SECS).unwrap(),
            "the grace covers the skew replicas tolerate"
        );
        let schema = occam_shared::schema_fixture::SCHEMA;
        assert!(occam_shared::schema_fixture::granted(schema, "occam_enrollment", "enrolment_nonces_spent").contains("DELETE"));
    }

    /// The grant the sweep needs, read from the schema: a test run as the
    /// superuser cannot see a missing one.
    #[test]
    fn enrollment_svc_may_delete_agent_certificates() {
        let schema = occam_shared::schema_fixture::SCHEMA;
        assert!(occam_shared::schema_fixture::granted(schema, "occam_enrollment", "agent_certificates").contains("DELETE"));
    }
}
