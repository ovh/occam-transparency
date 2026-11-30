//! System-wide settings that survive a restart and read the same on every
//! replica, and the air-gap switch built on one of them.
//!
//! # Why this exists
//!
//! The air-gap switch was an `Arc<AtomicBool>` in this process, seeded from
//! `COLLATERAL_FETCH_DISABLED` and written nowhere, while
//! `verifierSvc.replicas` is 3. `POST /admin/air-gap/enable` reached whichever
//! replica the Service happened to pick; the other two went on fetching
//! collateral from Intel PCS, AMD KDS and NVIDIA RIM, and the next rollout
//! reset all three to the environment variable. The operator saw
//! `air_gap_mode: true` - read back from the same replica that had accepted
//! the write - and the fleet was not air-gapped. A control whose display
//! agrees with the operator while the behaviour does not is worse than no
//! control, because nobody looks again.
//!
//! The switch is now one row in `system_settings`. Every replica reads it.
//!
//! # Which value wins, and why
//!
//! One rule, short enough to hold in the head:
//!
//! **The stored row wins, except that `COLLATERAL_FETCH_DISABLED` can only
//! ever turn air-gap ON - never off - and when it does it writes through, so
//! afterwards there is again one value and not two.**
//!
//! Spelled out, the four cases at startup:
//!
//! | stored row | `COLLATERAL_FETCH_DISABLED` | result |
//! |---|---|---|
//! | absent | unset | seed `false`; the row is the truth from here on |
//! | absent | set | seed `true`; the variable is a fresh install's initial value |
//! | `false` | set | `true`, written back to the row, logged at WARN |
//! | anything | unset | the row, unchanged |
//!
//! Row-wins is the whole point: an operator's toggle is a deliberate act, and
//! before this it was silently undone by the next rollout. The exception is
//! there because the variable lives in the Deployment, where setting it is
//! also a deliberate act, and a deliberate request to *block* external fetches
//! must never be silently ignored - that is the same failure in the other
//! direction. It cannot turn air-gap off, so an operator who leaves the
//! variable set in `values.yaml` will find air-gap re-armed on the next
//! restart; that is loud in the log and fails in the safe direction.
//!
//! # Staleness: the value is a lease, not a cache
//!
//! Each replica re-reads the row every `OCCAM_AIR_GAP_POLL_SECS` seconds
//! (default 15) and treats a successful read as a lease valid for
//! `OCCAM_AIR_GAP_LEASE_SECS` (default 60). So:
//!
//! - **Propagation:** at most one poll interval - 15 s by default - between an
//!   operator enabling air-gap and the last replica honouring it. The replica
//!   that served the `POST` honours it immediately. Fifteen seconds of one
//!   replica still reaching AMD KDS is a real window, and it is stated here
//!   rather than rounded to "immediately"; a durable flag cached for an hour
//!   would not be obviously better than a volatile one, which is why this is
//!   seconds.
//! - **Cost:** three replicas × one primary-key `SELECT` every 15 s is 0.2
//!   queries per second. Not worth a `LISTEN`/`NOTIFY` connection and its own
//!   reconnect path.
//! - **Database outage:** the lease is not renewed. The last known value
//!   stands until the lease expires, and when it expires the replica assumes
//!   air-gap - it does **not** go on assuming "not air-gapped". A database
//!   that cannot answer must never silently mean the fleet is online. The 60 s
//!   of grace exists so a CNPG failover or a brief blip does not blank the
//!   whole fleet's collateral; set `OCCAM_AIR_GAP_LEASE_SECS=0` to flip on the
//!   first failed read instead.
//!
//! # What this does not do
//!
//! It does not make the switch instantaneous, and it does not notify. It does
//! not touch `collateral_endpoints`: nothing reads those rows, on purpose
//! since 2026-09-15, and a live switch in a table no service reads would
//! rebuild the drift that change removed. It does not audit - api-gw records
//! `AirGapEnabled` / `AirGapDisabled` for the operator's action, and a second
//! entry written here would report one act twice.

use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use sqlx::PgPool;

/// The `system_settings` key holding the air-gap switch.
///
/// Dotted and namespaced so that a second setting has an obvious shape to
/// follow.
pub const AIR_GAP_KEY: &str = "collateral.air_gap_mode";

/// Default seconds between two reads of the row by one replica.
const DEFAULT_POLL_SECS: u64 = 15;

/// Default seconds a successful read stays valid without being renewed.
const DEFAULT_LEASE_SECS: i64 = 60;

/// Environment variable overriding [`DEFAULT_POLL_SECS`].
const POLL_SECS_VAR: &str = "OCCAM_AIR_GAP_POLL_SECS";

/// Environment variable overriding [`DEFAULT_LEASE_SECS`].
const LEASE_SECS_VAR: &str = "OCCAM_AIR_GAP_LEASE_SECS";

/// The environment variable that supplies the initial value on a fresh
/// install, and that can re-arm air-gap but never disarm it.
pub const FETCH_DISABLED_VAR: &str = "COLLATERAL_FETCH_DISABLED";

/// Read and write access to the `system_settings` table.
///
/// Deliberately thin: a key/value table wants a key/value API, and every
/// interpretation of a value - what `"true"` means, what an unparseable value
/// means - belongs to the reader that owns the setting, not here.
#[derive(Clone)]
pub struct SystemSettings {
    /// Connection pool. `PgPool` is itself an `Arc`, so cloning is cheap.
    db: PgPool,
}

impl SystemSettings {
    /// Wrap a pool.
    #[must_use]
    pub const fn new(db: PgPool) -> Self {
        Self { db }
    }

    /// Read one setting. `Ok(None)` means the row is absent, which is a
    /// different thing from an unreadable database; every caller here treats
    /// the two differently.
    ///
    /// # Errors
    ///
    /// Returns [`sqlx::Error`] if the database cannot be reached or refuses
    /// the query.
    pub async fn get(&self, key: &str) -> Result<Option<String>, sqlx::Error> {
        // One bind: $1 is the key.
        sqlx::query_scalar::<_, String>(
            "SELECT setting_value FROM system_settings WHERE setting_key = $1",
        )
        .bind(key)
        .fetch_optional(&self.db)
        .await
    }

    /// Write one setting, replacing any existing value.
    ///
    /// # Errors
    ///
    /// Returns [`sqlx::Error`] if the write does not land. The caller must
    /// treat that as "the setting did not change", not as a partial success:
    /// this row is the single place the fleet agrees on.
    pub async fn set(&self, key: &str, value: &str, actor: &str) -> Result<(), sqlx::Error> {
        // Three binds, in this order: $1 key, $2 value, $3 actor. `updated_at`
        // is NOW() on both arms rather than a bind, so the timestamp is the
        // database's and not whichever replica's clock happened to answer.
        sqlx::query(
            "INSERT INTO system_settings (setting_key, setting_value, updated_at, updated_by) \
             VALUES ($1, $2, NOW(), $3) \
             ON CONFLICT (setting_key) DO UPDATE \
             SET setting_value = EXCLUDED.setting_value, \
                 updated_at    = NOW(), \
                 updated_by    = EXCLUDED.updated_by",
        )
        .bind(key)
        .bind(value)
        .bind(actor)
        .execute(&self.db)
        .await
        .map(|_| ())
    }

    /// Write one setting only if no row exists yet.
    ///
    /// Returns `true` when this call is the one that created the row. Three
    /// replicas starting together race here; they all read the same
    /// environment variable from the same Deployment, so they all propose the
    /// same value and the losers simply read the winner's row back.
    ///
    /// # Errors
    ///
    /// Returns [`sqlx::Error`] if the database cannot be reached.
    pub async fn seed_if_absent(
        &self,
        key: &str,
        value: &str,
        actor: &str,
    ) -> Result<bool, sqlx::Error> {
        // Three binds, in this order: $1 key, $2 value, $3 actor.
        let done = sqlx::query(
            "INSERT INTO system_settings (setting_key, setting_value, updated_at, updated_by) \
             VALUES ($1, $2, NOW(), $3) \
             ON CONFLICT (setting_key) DO NOTHING",
        )
        .bind(key)
        .bind(value)
        .bind(actor)
        .execute(&self.db)
        .await?;
        Ok(done.rows_affected() == 1)
    }
}

/// The stored spelling of the switch when it is on.
const TRUE_TEXT: &str = "true";

/// The stored spelling of the switch when it is off.
const FALSE_TEXT: &str = "false";

/// Parse a stored air-gap value.
///
/// `None` for anything that is not exactly `true` or `false`. There is no
/// lenient arm, on purpose: `"1"`, `"yes"` and `"TRUE"` are all things a human
/// could put there by hand, and guessing at one of them is how a switch comes
/// to mean something nobody chose. Every caller turns `None` into "assume
/// air-gap".
fn parse_flag(raw: &str) -> Option<bool> {
    match raw.trim() {
        TRUE_TEXT => Some(true),
        FALSE_TEXT => Some(false),
        _ => None,
    }
}

/// Render a flag for storage.
const fn flag_text(enabled: bool) -> &'static str {
    if enabled {
        TRUE_TEXT
    } else {
        FALSE_TEXT
    }
}

/// Read an interval from the environment, falling back to `default`.
///
/// A value that does not parse is a configuration mistake and is reported,
/// not silently replaced - but it does not stop the service, because refusing
/// to start over a polling interval would be a worse outcome than polling at
/// the default.
fn secs_from_env<T>(var: &str, default: T) -> T
where
    T: std::str::FromStr + std::fmt::Display + Copy,
{
    std::env::var(var).map_or(default, |raw| {
        raw.parse::<T>().unwrap_or_else(|_| {
            tracing::warn!(
                var = var,
                value = %raw,
                default = %default,
                "unparseable interval; using the default"
            );
            default
        })
    })
}

/// The air-gap switch: one durable row, one atomic per replica, one lease.
///
/// The `Arc<AtomicBool>` is the same one `RuntimeSwitchFetcher` checks before
/// every outbound request, so nothing on the fetch path changed - what changed
/// is who may write it and where the value comes from.
pub struct AirGapSwitch {
    /// Durable storage for the row.
    settings: SystemSettings,
    /// What the fetcher reads. Shared, never copied: a second source for this
    /// boolean is exactly the defect being fixed.
    flag: Arc<AtomicBool>,
    /// Unix seconds of the last successful read of the row.
    last_read_unix: AtomicI64,
    /// How long a successful read stays valid without renewal.
    lease_secs: i64,
    /// How often the background task re-reads the row.
    poll_interval: Duration,
}

impl AirGapSwitch {
    /// Reconcile the stored row against `COLLATERAL_FETCH_DISABLED` and return
    /// the switch, with the flag set to the value this replica must honour.
    ///
    /// See the module docs for the table of four cases. The short version: the
    /// row wins, and the environment variable can only turn air-gap on.
    ///
    /// # Errors
    ///
    /// Returns [`sqlx::Error`] if the row cannot be read or seeded. The caller
    /// must refuse to start rather than fall back to the environment variable:
    /// that fallback is precisely the reversion this replaces.
    pub async fn bind(
        settings: SystemSettings,
        env_requests_air_gap: bool,
    ) -> Result<Self, sqlx::Error> {
        let stored = settings.get(AIR_GAP_KEY).await?;

        let effective = match stored.as_deref().map(parse_flag) {
            // No row: first start. The environment variable is the initial
            // value, and from here on the row is.
            None => {
                let seeded = settings
                    .seed_if_absent(AIR_GAP_KEY, flag_text(env_requests_air_gap), "startup")
                    .await?;
                tracing::info!(
                    air_gap = env_requests_air_gap,
                    seeded_by_this_replica = seeded,
                    "no stored air-gap setting; {FETCH_DISABLED_VAR} supplied the initial value"
                );
                // Re-read rather than trust the value proposed. If another
                // replica won the race with a different value - which should
                // not happen, since they share one Deployment - the row is
                // still the one truth and this replica honours it.
                settings
                    .get(AIR_GAP_KEY)
                    .await?
                    .as_deref()
                    .and_then(parse_flag)
                    .unwrap_or(true)
            }
            // A row exists and says something nobody chose. Fail closed and
            // say so; do not rewrite it, because a hand-edited value is a sign
            // somebody is working on this row and overwriting it hides that.
            Some(None) => {
                tracing::error!(
                    key = AIR_GAP_KEY,
                    "stored air-gap value is neither 'true' nor 'false'; assuming air-gap"
                );
                true
            }
            // The row is authoritative - with the one exception.
            Some(Some(stored_flag)) => {
                if env_requests_air_gap && !stored_flag {
                    tracing::warn!(
                        "{FETCH_DISABLED_VAR} is set and the stored setting says air-gap is off. \
                         The variable wins in this direction only: air-gap is being re-armed and \
                         written back, so the fleet converges on one value. Unset it in the \
                         Deployment if the toggle is to decide."
                    );
                    settings
                        .set(AIR_GAP_KEY, flag_text(true), FETCH_DISABLED_VAR)
                        .await?;
                    true
                } else {
                    stored_flag
                }
            }
        };

        let poll_secs = secs_from_env(POLL_SECS_VAR, DEFAULT_POLL_SECS).max(1);
        let lease_secs = secs_from_env(LEASE_SECS_VAR, DEFAULT_LEASE_SECS).max(0);

        tracing::info!(
            air_gap = effective,
            poll_secs,
            lease_secs,
            "air-gap switch bound to system_settings"
        );

        Ok(Self {
            settings,
            flag: Arc::new(AtomicBool::new(effective)),
            last_read_unix: AtomicI64::new(chrono::Utc::now().timestamp()),
            lease_secs,
            poll_interval: Duration::from_secs(poll_secs),
        })
    }

    /// The flag the collateral fetcher checks. Clone it into
    /// `RuntimeSwitchFetcher`; do not copy its value anywhere else.
    #[must_use]
    pub fn flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.flag)
    }

    /// What this replica currently honours.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.flag.load(Ordering::Relaxed)
    }

    /// Seconds since this replica last read the row successfully.
    #[must_use]
    pub fn lease_age_secs(&self) -> i64 {
        chrono::Utc::now().timestamp() - self.last_read_unix.load(Ordering::Relaxed)
    }

    /// Whether the lease has run out - this replica's value is no longer
    /// backed by a recent read.
    #[must_use]
    pub fn lease_expired(&self) -> bool {
        self.lease_age_secs() > self.lease_secs
    }

    /// Change the setting: write first, then honour it locally.
    ///
    /// The order is the whole contract of this method. If the write fails,
    /// this replica's flag is left alone and the caller answers an error. One
    /// replica flipped and two not - with the operator told "enabled" - is the
    /// exact state this change exists to make impossible, and an honest
    /// failure is better than a divergence.
    ///
    /// # Errors
    ///
    /// Returns [`sqlx::Error`] if the row could not be written. Nothing
    /// changed when this returns `Err`.
    pub async fn set(&self, enabled: bool, actor: &str) -> Result<(), sqlx::Error> {
        self.settings
            .set(AIR_GAP_KEY, flag_text(enabled), actor)
            .await?;
        self.flag.store(enabled, Ordering::Relaxed);
        self.last_read_unix
            .store(chrono::Utc::now().timestamp(), Ordering::Relaxed);
        Ok(())
    }

    /// Re-read the row once and adopt what it says. Renews the lease.
    ///
    /// A row that has gone missing, or that holds a value that is neither
    /// `true` nor `false`, does **not** renew the lease and does not change
    /// the flag: it is treated exactly like an unreadable database, so one
    /// fail-closed path handles both.
    ///
    /// # Errors
    ///
    /// Returns [`sqlx::Error`] if the read fails, or
    /// [`sqlx::Error::RowNotFound`] if the row is absent or unparseable.
    pub async fn refresh(&self) -> Result<bool, sqlx::Error> {
        let raw = self.settings.get(AIR_GAP_KEY).await?;
        let Some(flag) = raw.as_deref().and_then(parse_flag) else {
            return Err(sqlx::Error::RowNotFound);
        };
        self.flag.store(flag, Ordering::Relaxed);
        self.last_read_unix
            .store(chrono::Utc::now().timestamp(), Ordering::Relaxed);
        Ok(flag)
    }

    /// Apply the fail-closed rule: an expired lease means air-gap.
    ///
    /// Returns `true` when this call is what changed the flag, so a caller can
    /// log the transition once rather than on every poll.
    ///
    /// The asymmetry is deliberate. An expired lease can only turn air-gap
    /// **on**. Not knowing what the setting says must never be read as "the
    /// fleet is online": the fleet reaching Intel PCS and AMD KDS while the
    /// operator believes it is isolated is the harm, whereas refusing to
    /// appraise a quote is an outage - visible, and recoverable.
    pub fn enforce_lease(&self) -> bool {
        self.lease_expired() && !self.flag.swap(true, Ordering::Relaxed)
    }

    /// Run the poll loop until the process ends.
    ///
    /// Spawned once from `main`. It logs transitions, not state, so a healthy
    /// fleet produces no lines at all and a flipped switch produces exactly
    /// one line per replica.
    pub async fn run_refresher(self: Arc<Self>) {
        let mut ticker = tokio::time::interval(self.poll_interval);
        // Ticks missed while a slow query ran are delayed rather than fired
        // back to back: a database that has just come back would otherwise get
        // a burst from every replica at once.
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let before = self.is_enabled();
            match self.refresh().await {
                Ok(now) => {
                    if now != before {
                        tracing::warn!(
                            air_gap = now,
                            "air-gap setting changed by an operator or another replica; adopted"
                        );
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        lease_age_secs = self.lease_age_secs(),
                        lease_secs = self.lease_secs,
                        "could not read the air-gap setting; the last known value stands until \
                         the lease expires"
                    );
                    if self.enforce_lease() {
                        tracing::error!(
                            "SECURITY: the air-gap setting has been unreadable for longer than \
                             the lease. Assuming air-gap: external collateral fetches are now \
                             BLOCKED on this replica until the database answers again."
                        );
                    }
                }
            }
        }
    }
}

// =============================================================================
// Test construction
// =============================================================================

/// Build a switch directly, bypassing [`AirGapSwitch::bind`], so the lease
/// rules and the handlers can be exercised without a database.
///
/// `#[cfg(test)]` and nothing else: the pool it holds will never connect, and
/// a constructor that hands out a switch nobody has reconciled against the
/// stored row has no business in a running verifier. This is the rule from
/// CLAUDE.md - a test double lives behind `cfg`, not behind a comment.
#[cfg(test)]
pub(crate) fn switch_for_tests(
    flag: bool,
    last_read_age_secs: i64,
    lease_secs: i64,
) -> AirGapSwitch {
    // `connect_lazy` performs no I/O *at construction*, so this is a real
    // `SystemSettings` over a real `PgPool` whose every query fails - which is
    // what "the database is down" is, rather than a stub that pretends to be
    // one. The query itself does dial, and that is the point below.
    //
    // It still requires a Tokio runtime. sqlx 0.8's pool spawns a background
    // reaper the moment it is constructed, lazily connected or not, so every
    // caller of this helper must be a `#[tokio::test]`. Four were plain
    // `#[test]` and panicked with "this functionality requires a Tokio
    // context" on the first run against a real toolchain, 2026-09-19 - no I/O
    // and no runtime are two different claims and the sentence above conflated
    // them.
    // The default `acquire_timeout` is 30 SECONDS, and "never dialled" above was
    // wrong: `connect_lazy` defers the dial, it does not cancel it, so the first
    // query really does try 127.0.0.1:1 and sqlx keeps retrying until that
    // timeout expires. `a_failed_read_leaves_the_flag_where_it_was` calls
    // `refresh()` twice, which is where the 60.01 s of every `occam-verifier-svc`
    // test run came from - measured 2026-09-21, and it was the whole of it: the
    // other 150 tests finish in well under a second between them.
    //
    // 250 ms is still a failure and still the right kind: `refresh()` returns
    // `Err(PoolTimedOut)` rather than succeeding, which is exactly what these
    // tests assert.
    let pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(250))
        .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
        .expect("a connection string that is never reached");
    AirGapSwitch {
        settings: SystemSettings::new(pool),
        flag: Arc::new(AtomicBool::new(flag)),
        last_read_unix: AtomicI64::new(chrono::Utc::now().timestamp() - last_read_age_secs),
        lease_secs,
        poll_interval: Duration::from_secs(15),
    }
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// The environment variable naming the test database, matching
    /// `enrollment-svc`'s convention.
    const TEST_URL_VAR: &str = "OCCAM_TEST_DATABASE_URL";

    /// Local alias, so the assertions below read as prose.
    fn switch_with(flag: bool, last_read_age_secs: i64, lease_secs: i64) -> AirGapSwitch {
        switch_for_tests(flag, last_read_age_secs, lease_secs)
    }

    #[test]
    fn only_true_and_false_parse() {
        assert_eq!(parse_flag("true"), Some(true));
        assert_eq!(parse_flag("false"), Some(false));
        assert_eq!(parse_flag(" true \n"), Some(true));
        // Everything a human might reasonably type, none of it guessed at.
        // Each of these becomes "assume air-gap" at the call site.
        for hopeful in ["1", "0", "TRUE", "True", "yes", "on", "", "null"] {
            assert_eq!(parse_flag(hopeful), None, "{hopeful} must not parse");
        }
    }

    #[test]
    fn the_stored_spelling_round_trips() {
        assert_eq!(parse_flag(flag_text(true)), Some(true));
        assert_eq!(parse_flag(flag_text(false)), Some(false));
    }

    /// The lease is the fail-closed rule, so it is asserted directly rather
    /// than through a database. A switch whose last read is older than the
    /// lease must flip on, and must report the transition exactly once.
    #[tokio::test]
    async fn an_expired_lease_turns_air_gap_on_once() {
        let switch = switch_with(false, 3600, 60);
        assert!(switch.lease_expired());
        assert!(switch.enforce_lease(), "the first call is the transition");
        assert!(switch.is_enabled());
        assert!(
            !switch.enforce_lease(),
            "a second call must not report a transition that already happened"
        );
    }

    /// A lease still inside its window leaves the flag alone. Without this,
    /// the test above would pass on a switch that flipped unconditionally.
    #[tokio::test]
    async fn a_live_lease_leaves_the_flag_alone() {
        let switch = switch_with(false, 0, 60);
        assert!(!switch.lease_expired());
        assert!(!switch.enforce_lease());
        assert!(!switch.is_enabled());
    }

    /// An expired lease can only ever turn air-gap on. If it could turn it
    /// off, an unreadable database would put the fleet back on the internet -
    /// the one outcome this module exists to prevent.
    #[tokio::test]
    async fn an_expired_lease_never_turns_air_gap_off() {
        let switch = switch_with(true, 3600, 60);
        assert!(!switch.enforce_lease(), "already on, so not a transition");
        assert!(switch.is_enabled());
    }

    /// `OCCAM_AIR_GAP_LEASE_SECS=0` is documented as "flip on the first failed
    /// read". Asserted, because an off-by-one in `lease_expired` would make
    /// the documented escape hatch silently do nothing.
    #[tokio::test]
    async fn a_zero_lease_expires_immediately() {
        let switch = switch_with(false, 1, 0);
        assert!(switch.lease_expired());
        assert!(switch.enforce_lease());
    }

    /// `set` writes before it stores. With a pool that cannot connect the
    /// write fails, and the local flag must be untouched: one replica flipped
    /// while the row says otherwise is the divergence being removed.
    #[tokio::test]
    async fn a_failed_write_does_not_flip_this_replica() {
        let switch = switch_with(false, 0, 60);
        assert!(switch.set(true, "test").await.is_err());
        assert!(
            !switch.is_enabled(),
            "the flag must not move when the row did not"
        );
    }

    /// A failed read does not renew the lease, and does not change the flag on
    /// its own - only `enforce_lease` may do that, and only in one direction.
    #[tokio::test]
    async fn a_failed_read_leaves_the_flag_where_it_was() {
        let switch = switch_with(true, 0, 60);
        assert!(switch.refresh().await.is_err());
        assert!(switch.is_enabled());

        let switch = switch_with(false, 0, 60);
        assert!(switch.refresh().await.is_err());
        assert!(!switch.is_enabled(), "still inside the lease");
    }

    #[test]
    fn the_interval_falls_back_rather_than_panicking() {
        // Nothing sets this in the test process, so the default comes back;
        // the point being asserted is that the accessor does not unwrap.
        assert_eq!(secs_from_env::<u64>("OCCAM_NO_SUCH_VAR_HERE", 15), 15);
        assert_eq!(secs_from_env::<i64>("OCCAM_NO_SUCH_VAR_HERE", 60), 60);
    }

    // ── database round trip ───────────────────────────────────────────────
    //
    // Run against a live PostgreSQL carrying this schema:
    //
    //   OCCAM_TEST_DATABASE_URL=postgres://postgres:PASSWORD@localhost:5432/occam \
    //     cargo test -p occam-verifier-svc --bins -- --ignored pg_integration
    //
    // The unit tests above cannot see the thing that matters most here - that
    // the SQL is valid and the binds are in the order the statement expects -
    // because nothing in this file executes a statement.

    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn pg_integration_settings_round_trip() {
        let url = std::env::var(TEST_URL_VAR).expect("OCCAM_TEST_DATABASE_URL");
        let pool = PgPool::connect(&url).await.expect("connect");
        let settings = SystemSettings::new(pool);
        let key = "test.round_trip";

        settings.set(key, "false", "test").await.expect("first set");
        assert_eq!(
            settings.get(key).await.expect("get"),
            Some("false".to_owned())
        );

        // The upsert arm, which a fresh key would never exercise.
        settings.set(key, "true", "test").await.expect("second set");
        assert_eq!(
            settings.get(key).await.expect("get"),
            Some("true".to_owned())
        );

        // seed_if_absent must not overwrite, and must say that it did not.
        let seeded = settings
            .seed_if_absent(key, "false", "test")
            .await
            .expect("seed");
        assert!(!seeded, "the row exists, so nothing was seeded");
        assert_eq!(
            settings.get(key).await.expect("get"),
            Some("true".to_owned())
        );

        assert_eq!(
            settings.get("test.absent").await.expect("get"),
            None,
            "an absent row is None, not an error"
        );
    }

    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn pg_integration_bind_seeds_then_the_row_wins() {
        let url = std::env::var(TEST_URL_VAR).expect("OCCAM_TEST_DATABASE_URL");
        let pool = PgPool::connect(&url).await.expect("connect");
        let settings = SystemSettings::new(pool);

        // Start from a known state for the real key.
        settings
            .set(AIR_GAP_KEY, "true", "test")
            .await
            .expect("arrange");

        // The row says air-gap is on and the environment variable is not set:
        // the row wins. This is the restart that used to revert.
        let switch = AirGapSwitch::bind(settings.clone(), false)
            .await
            .expect("bind");
        assert!(
            switch.is_enabled(),
            "a restart must not undo the operator's toggle"
        );

        // Write through, then read back through a second binding - this stands
        // in for the other two replicas.
        switch.set(false, "test").await.expect("set");
        let other = AirGapSwitch::bind(settings.clone(), false)
            .await
            .expect("bind");
        assert!(!other.is_enabled(), "the second replica reads the same row");

        // The one exception: the variable re-arms air-gap, and writes through.
        let rearmed = AirGapSwitch::bind(settings.clone(), true)
            .await
            .expect("bind");
        assert!(rearmed.is_enabled());
        assert_eq!(
            settings.get(AIR_GAP_KEY).await.expect("get"),
            Some("true".to_owned()),
            "re-arming must be written back, not held in one process"
        );

        // And a refresh adopts what another replica wrote.
        other.set(true, "test").await.expect("set");
        assert!(switch.refresh().await.expect("refresh"));
        assert!(switch.is_enabled(), "the poll loop is what makes this work");
    }
}
