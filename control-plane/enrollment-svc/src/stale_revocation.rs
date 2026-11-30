//! Revocation of enclaves left stale too long, for the tenants that asked.
//!
//! # What (2026-10-06, F-AUTOREV)
//!
//! A tenant that set `tenants.auto_revoke_stale_after_secs` - `PUT
//! /api/v1/tenants/{id}/stale-revocation`, from one hour to a year - has every
//! enclave left `stale` and unheard for longer than that revoked as
//! `stale_heartbeat`. Until that day `RevocationReason::StaleHeartbeat` existed
//! and nothing constructed it: a node gone for a month stayed `stale`, its
//! certificate renewable by nobody, its results valid until their `exp`.
//!
//! The predicate, the bounds and the write are
//! `occam_shared::enclave_revocation`'s - the write is the one api-gw's
//! routes run - and this module is the sweep: list, store the entry, revoke.
//! A tenant that did not opt in (NULL, the default) is never listed and never
//! touched; nor is a suspended or deleted one.
//!
//! # When, exactly
//!
//! api-gw marks an enclave `stale` once it has been unheard for
//! `OCCAM_HEARTBEAT_STALE_AFTER_SECS` (300 s by default) and stamps
//! `updated_at` as it does. This sweep revokes it once its tenant's setting
//! has passed since that stamp: about five minutes of silence more than the
//! setting, and up to two minutes later for the two one-minute ticks. A
//! heartbeat in between - a stale enclave's included - moves the stamp and
//! starts the wait again.
//!
//! # Audit
//!
//! One `enclave.revoked` entry per enclave, actor `system`
//! [`SWEEP_ACTOR`], stored **before** the revocation (mandatory since
//! 2026-09-28) and worded as the request, `reason=stale_heartbeat
//! requested: …`; an enclave whose entry is refused is not revoked and is
//! listed again at the next sweep. An entry can still precede an UPDATE that
//! revokes nothing - the enclave heard from, revoked by an administrator, or
//! its tenant's setting turned off between the listing and the UPDATE, which
//! checks the predicate again - and "requested" says so.
//!
//! # Sticky
//!
//! Like every revocation: the node is refused at enrolment until an
//! administrator reinstates it (`POST /api/v1/enclaves/{id}/reinstate`).
//! That is what the tenant opts into, and why the floor is an hour.
//!
//! # What reaches whom
//!
//! The UPDATE's triggers write the `revocation_list` row api-gw's streams
//! re-read every ten seconds - the agent hears its revocation there and stops -
//! and the node's refusal; every unexpired result goes on the list, so a
//! Relying Party's lookup answers `revoked`. No in-process event: that is
//! api-gw's, and this service has no stream.
//!
//! # A control plane that hears nobody
//!
//! Before it revokes anything, a sweep that found enclaves due asks whether
//! the control plane has heard any enclave of any tenant within
//! `FLEET_HEARD_WITHIN_SECS` (ten minutes). If not, it revokes nothing, says
//! so at warn, and lists them again a minute later: an ingress down or a
//! partition in front of api-gw makes every agent look silent at once, and
//! a sticky revocation of the fleet is not the answer to the control
//! plane's own fault. The predicate is `occam_shared::enclave_revocation`'s
//! (`FLEET_HEARD`). The cost: a fleet whose every enclave is silent - one
//! node, say - is never revoked.
//!
//! # One replica at a time
//!
//! As for `supersession`: a transaction-scoped advisory lock, under a name of
//! its own ([`LOCK_NAME`]); a replica that finds it taken skips the tick.
//! Without it two replicas crossing on one enclave would each store an entry
//! and the second UPDATE revoke nothing.
//!
//! # Not here
//!
//! Vendor TCB advisories. Nothing revokes an enclave because Intel or AMD
//! published one; that ingestion does not exist.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use occam_shared::audit_client::{AuditClient, AuditEntry};
use occam_shared::enclave_revocation::{self, EnclaveRevocation, Grounds, Revoked, StaleEnclave};
use occam_shared::types::{ActorType, AuditAction, RevocationReason};
use sqlx::PgPool;

use crate::supersession::SweepLease;

/// How often a replica looks for enclaves stale too long.
pub const SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

/// Enclaves revoked per sweep, at most; a backlog drains over several.
pub const BATCH: i64 = 200;

/// The `actor_id` of the entries, and `revoked_by` on the `jti` rows.
pub const SWEEP_ACTOR: &str = "enrollment-svc:stale-revocation";

/// The name the sweep's advisory lock is taken under.
pub const LOCK_NAME: &str = "occam/enrollment-svc/stale-revocation";

/// What the sweep needs from the database: [`PgStaleStore`], or a test's double.
#[async_trait]
pub trait StaleStore: Send + Sync {
    /// The right to run one sweep, or `None` when another replica holds it.
    ///
    /// # Errors
    ///
    /// The lock query's.
    async fn lease(&self) -> Result<Option<SweepLease>, sqlx::Error>;

    /// The enclaves stale too long at `now`, oldest silence first.
    ///
    /// # Errors
    ///
    /// The SELECT's.
    async fn due(&self, now: DateTime<Utc>, limit: i64) -> Result<Vec<StaleEnclave>, sqlx::Error>;

    /// Whether any enclave of any tenant was heard lately, at `now`.
    ///
    /// # Errors
    ///
    /// The SELECT's.
    async fn fleet_heard(&self, now: DateTime<Utc>) -> Result<bool, sqlx::Error>;

    /// Revoke one listed enclave if it is still stale too long at `now`.
    ///
    /// # Errors
    ///
    /// The UPDATE's; nothing was revoked.
    async fn revoke(&self, enclave: &StaleEnclave, now: DateTime<Utc>) -> Result<Option<Revoked>, sqlx::Error>;
}

/// The sweep's store over PostgreSQL.
pub struct PgStaleStore {
    pool: PgPool,
    region: String,
}

impl PgStaleStore {
    /// A store on `pool`, writing `region` on the `jti` rows it lists.
    #[must_use]
    pub const fn new(pool: PgPool, region: String) -> Self {
        Self { pool, region }
    }
}

#[async_trait]
impl StaleStore for PgStaleStore {
    async fn lease(&self) -> Result<Option<SweepLease>, sqlx::Error> {
        // The supersession sweep's statement - transaction-scoped, never
        // blocking - under this sweep's name: released when the transaction
        // the lease holds is dropped.
        let mut tx = self.pool.begin().await?;
        let (held,): (bool,) = sqlx::query_as(crate::pg_stores::SUPERSESSION_LOCK)
            .bind(LOCK_NAME)
            .fetch_one(&mut *tx)
            .await?;
        Ok(held.then(|| SweepLease::holding(tx)))
    }

    async fn due(&self, now: DateTime<Utc>, limit: i64) -> Result<Vec<StaleEnclave>, sqlx::Error> {
        enclave_revocation::due_stale_enclaves(&self.pool, now, limit).await
    }

    async fn fleet_heard(&self, now: DateTime<Utc>) -> Result<bool, sqlx::Error> {
        enclave_revocation::fleet_heard(&self.pool, now).await
    }

    async fn revoke(&self, enclave: &StaleEnclave, now: DateTime<Utc>) -> Result<Option<Revoked>, sqlx::Error> {
        enclave_revocation::revoke(
            &self.pool,
            &EnclaveRevocation {
                enclave_id: enclave.enclave_id,
                owner: enclave.tenant_id,
                reason: RevocationReason::StaleHeartbeat,
                grounds: Grounds::StaleTooLong { now },
                revoked_by: SWEEP_ACTOR,
                region: &self.region,
            },
        )
        .await
    }
}

/// What one sweep did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SweepOutcome {
    /// Another replica held the lease: nothing was read or revoked.
    pub skipped: bool,
    /// Enclaves were due and none was revoked: no enclave of any tenant had
    /// been heard lately, so the control plane may be the deaf party.
    pub held_back: bool,
    /// Enclaves the listing returned.
    pub listed: u64,
    /// Enclaves revoked.
    pub revoked: u64,
}

/// The details of the entry written before an enclave is revoked.
#[must_use]
pub fn revocation_details(enclave: &StaleEnclave) -> String {
    let setting = enclave
        .after_secs
        .map_or_else(|| "off".to_owned(), |s| s.to_string());
    format!(
        "reason=stale_heartbeat requested: stale and unheard since {} for more than the \
         tenant's auto_revoke_stale_after_secs={setting}",
        enclave.updated_at.to_rfc3339()
    )
}

/// One sweep, under the lease: the listing, then for each enclave its entry
/// and its revocation.
///
/// Nothing is revoked, and `held_back` is set, when enclaves are due while no
/// enclave of any tenant has been heard lately: see the module's "A control
/// plane that hears nobody".
///
/// # Errors
///
/// The lease's, the listing's and the fleet check's. A revocation that fails
/// is logged and the sweep goes on: the next one lists the same enclave
/// again.
pub async fn sweep_once<S: StaleStore + ?Sized>(
    store: &S,
    audit: &AuditClient,
    now: DateTime<Utc>,
) -> Result<SweepOutcome, sqlx::Error> {
    let Some(_lease) = store.lease().await? else {
        tracing::debug!("another replica holds the stale revocation sweep; this tick is skipped");
        return Ok(SweepOutcome {
            skipped: true,
            ..SweepOutcome::default()
        });
    };
    let due = store.due(now, BATCH).await?;
    let mut outcome = SweepOutcome {
        listed: u64::try_from(due.len()).unwrap_or(u64::MAX),
        ..SweepOutcome::default()
    };
    if !due.is_empty() && !store.fleet_heard(now).await? {
        tracing::warn!(
            due = outcome.listed,
            "stale revocation held back: no enclave of any tenant heard in ten minutes, \
             so the control plane may be the one that cannot hear; nothing revoked"
        );
        outcome.held_back = true;
        return Ok(outcome);
    }
    for enclave in &due {
        if revoke_one(store, audit, enclave, now).await {
            outcome.revoked += 1;
        }
    }
    Ok(outcome)
}

/// The entry, then the revocation, for one listed enclave. `true` when it
/// was revoked.
async fn revoke_one<S: StaleStore + ?Sized>(
    store: &S,
    audit: &AuditClient,
    enclave: &StaleEnclave,
    now: DateTime<Utc>,
) -> bool {
    // The listing is the predicate in SQL; asked again here, a statement
    // edited on its own cannot revoke an enclave its tenant's setting does
    // not cover.
    if !enclave_revocation::is_due(enclave.after_secs, enclave.updated_at, now) {
        tracing::error!(
            enclave_id = %enclave.enclave_id,
            "stale revocation: listed although not due under its tenant's setting; left alone"
        );
        return false;
    }
    let entry = AuditEntry {
        tenant_id: enclave.tenant_id,
        actor: ActorType::System,
        actor_id: SWEEP_ACTOR.to_owned(),
        action: AuditAction::EnclaveRevoked,
        enclave_id: Some(enclave.enclave_id),
        details_plaintext: revocation_details(enclave).into_bytes(),
    };
    if audit.require(entry).await.is_err() {
        tracing::error!(
            enclave_id = %enclave.enclave_id,
            "stale revocation: the entry was not stored; the enclave is not revoked, the next sweep lists it again"
        );
        return false;
    }
    match store.revoke(enclave, now).await {
        Ok(Some(done)) => {
            tracing::warn!(
                enclave_id = %enclave.enclave_id,
                tenant_id = %done.tenant_id,
                node_id = %enclave.node_id,
                results_blacklisted = ?done.results_blacklisted,
                "enclave revoked: stale and unheard for longer than its tenant's setting; \
                 its node is refused until an administrator reinstates it"
            );
            true
        }
        Ok(None) => {
            tracing::info!(
                enclave_id = %enclave.enclave_id,
                "stale revocation: heard from, revoked, or its tenant's setting changed since the listing; nothing revoked"
            );
            false
        }
        Err(e) => {
            tracing::error!(
                enclave_id = %enclave.enclave_id,
                error = %e,
                "stale revocation failed; the next sweep retries"
            );
            false
        }
    }
}

/// Sweep every [`SWEEP_INTERVAL`], forever, from one interval after start.
/// One replica per tick, by the lease; the others skip it.
pub async fn sweep_forever<S: StaleStore + ?Sized>(store: Arc<S>, audit: AuditClient) {
    let mut ticker = tokio::time::interval_at(
        tokio::time::Instant::now() + SWEEP_INTERVAL,
        SWEEP_INTERVAL,
    );
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        match sweep_once(&*store, &audit, Utc::now()).await {
            Ok(outcome) if outcome.revoked > 0 => tracing::warn!(
                revoked = outcome.revoked,
                listed = outcome.listed,
                "enclaves stale too long revoked, at their tenants' request"
            ),
            Ok(_) => {}
            Err(e) => tracing::error!(error = %e, "stale revocation sweep failed; the next one resumes"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use chrono::TimeDelta;
    use uuid::Uuid;

    use super::*;

    /// A store whose listing is fixed, and which records what it revoked.
    struct Listed {
        lease_free: bool,
        due: Vec<StaleEnclave>,
        /// Whether the UPDATE's own check still finds the enclave stale too long.
        still_due: bool,
        /// Whether any enclave of the fleet was heard lately.
        heard: bool,
        listings: Mutex<u32>,
        revoked: Mutex<Vec<Uuid>>,
    }

    impl Listed {
        fn of(due: Vec<StaleEnclave>) -> Self {
            Self {
                lease_free: true,
                due,
                still_due: true,
                heard: true,
                listings: Mutex::new(0),
                revoked: Mutex::new(Vec::new()),
            }
        }

        fn revoked(&self) -> Vec<Uuid> {
            self.revoked.lock().expect("not poisoned").clone()
        }
    }

    #[async_trait]
    impl StaleStore for Listed {
        async fn lease(&self) -> Result<Option<SweepLease>, sqlx::Error> {
            Ok(self.lease_free.then(|| SweepLease::holding(())))
        }

        async fn due(&self, _now: DateTime<Utc>, _limit: i64) -> Result<Vec<StaleEnclave>, sqlx::Error> {
            *self.listings.lock().expect("not poisoned") += 1;
            Ok(self.due.clone())
        }

        async fn fleet_heard(&self, _now: DateTime<Utc>) -> Result<bool, sqlx::Error> {
            Ok(self.heard)
        }

        async fn revoke(&self, enclave: &StaleEnclave, _now: DateTime<Utc>) -> Result<Option<Revoked>, sqlx::Error> {
            if !self.still_due {
                return Ok(None);
            }
            self.revoked.lock().expect("not poisoned").push(enclave.enclave_id);
            Ok(Some(Revoked {
                tenant_id: enclave.tenant_id,
                results_blacklisted: Some(0),
            }))
        }
    }

    fn now() -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000, 0).expect("a representable instant")
    }

    /// An enclave of a tenant set to an hour, unheard for `silent`.
    fn stale_for(silent: TimeDelta) -> StaleEnclave {
        StaleEnclave {
            enclave_id: Uuid::new_v4(),
            tenant_id: Uuid::new_v4(),
            node_id: "N_lab_0123".to_owned(),
            updated_at: now() - silent,
            after_secs: Some(3_600),
        }
    }

    #[tokio::test]
    async fn a_due_enclave_is_revoked_once_its_entry_is_stored() {
        let enclave = stale_for(TimeDelta::hours(2));
        let store = Listed::of(vec![enclave.clone()]);
        let outcome = sweep_once(&store, &AuditClient::accept_all(), now()).await.expect("a sweep");
        assert_eq!(outcome, SweepOutcome { listed: 1, revoked: 1, ..SweepOutcome::default() });
        assert_eq!(store.revoked(), vec![enclave.enclave_id]);
    }

    /// Mandatory since 2026-09-28: no entry, no revocation.
    #[tokio::test]
    async fn a_stale_revocation_whose_entry_cannot_be_stored_revokes_nothing() {
        let store = Listed::of(vec![stale_for(TimeDelta::hours(2))]);
        let outcome = sweep_once(&store, &AuditClient::refuse_all(), now()).await.expect("a sweep");
        assert_eq!(outcome.revoked, 0);
        assert!(store.revoked().is_empty(), "revoked without its entry");
    }

    /// Another replica holds the lease: nothing is listed, nothing revoked.
    #[tokio::test]
    async fn a_stale_sweep_without_the_lease_revokes_nothing() {
        let mut store = Listed::of(vec![stale_for(TimeDelta::hours(2))]);
        store.lease_free = false;
        let outcome = sweep_once(&store, &AuditClient::accept_all(), now()).await.expect("a sweep");
        assert!(outcome.skipped);
        let listings = *store.listings.lock().expect("not poisoned");
        assert_eq!(listings, 0, "listed without the lease");
        { let left = &store.revoked(); assert!(left.is_empty(), "not empty: {left:?}"); }
    }

    /// The listing is asked again in Rust: a row its tenant's setting does
    /// not cover - no setting, not long enough, a value under the floor - is
    /// left alone even when a statement lists it.
    #[tokio::test]
    async fn an_enclave_listed_but_not_due_is_left_alone() {
        let mut off = stale_for(TimeDelta::days(30));
        off.after_secs = None;
        let recent = stale_for(TimeDelta::minutes(30));
        let mut under_the_floor = stale_for(TimeDelta::hours(2));
        under_the_floor.after_secs = Some(60);
        let store = Listed::of(vec![off, recent, under_the_floor]);
        let outcome = sweep_once(&store, &AuditClient::accept_all(), now()).await.expect("a sweep");
        assert_eq!(outcome, SweepOutcome { listed: 3, ..SweepOutcome::default() });
        { let left = &store.revoked(); assert!(left.is_empty(), "not empty: {left:?}"); }
    }

    /// Heard from between the listing and the UPDATE: the UPDATE's own
    /// check revokes nothing, and nothing is counted.
    #[tokio::test]
    async fn an_enclave_heard_from_since_the_listing_is_not_revoked() {
        let mut store = Listed::of(vec![stale_for(TimeDelta::hours(2))]);
        store.still_due = false;
        let outcome = sweep_once(&store, &AuditClient::accept_all(), now()).await.expect("a sweep");
        assert_eq!(outcome.revoked, 0);
    }

    /// No enclave of any tenant heard lately: the control plane may be the
    /// deaf party, and nothing is revoked until one is heard again.
    #[tokio::test]
    async fn a_control_plane_that_heard_no_enclave_lately_revokes_nothing() {
        let mut store = Listed::of(vec![stale_for(TimeDelta::hours(2))]);
        store.heard = false;
        // accept_all: with the guard gone, this sweep would revoke.
        let outcome = sweep_once(&store, &AuditClient::accept_all(), now()).await.expect("a sweep");
        assert_eq!(outcome, SweepOutcome { held_back: true, listed: 1, ..SweepOutcome::default() });
        assert!(store.revoked().is_empty(), "revoked while the control plane heard nobody");
        store.heard = true;
        let outcome = sweep_once(&store, &AuditClient::accept_all(), now()).await.expect("a sweep");
        assert_eq!(outcome.revoked, 1, "heard again: the same enclave is revoked");
    }

    #[test]
    fn the_entry_names_the_reason_the_silence_and_the_setting() {
        let enclave = stale_for(TimeDelta::hours(2));
        let d = revocation_details(&enclave);
        assert!(d.starts_with("reason=stale_heartbeat requested: stale and unheard since "), "{d}");
        assert!(d.contains(&enclave.updated_at.to_rfc3339()), "{d}");
        assert!(d.ends_with("auto_revoke_stale_after_secs=3600"), "{d}");
    }

    #[test]
    fn the_sweep_has_its_own_lock_and_its_own_name() {
        assert_ne!(LOCK_NAME, crate::pg_stores::SUPERSESSION_LOCK_NAME);
        assert_ne!(SWEEP_ACTOR, crate::supersession::SWEEP_ACTOR);
        assert!(crate::pg_stores::SUPERSESSION_LOCK.contains("pg_try_advisory_xact_lock"));
    }
}
