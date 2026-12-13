//! Revoking an enclave: the one write behind every path that revokes, and
//! the tenant's opt-in revocation of an enclave left stale too long.
//!
//! # One write
//!
//! An enclave is revoked by `POST /enclaves/{id}/revoke`, `DELETE
//! /pki/certs/{id}`, a credential revoked with `revoke_enclaves=true` and a
//! tenant's deletion - all through api-gw's `rest::enclaves::revoke` - and,
//! since 2026-10-06 (F-AUTOREV), by enrollment-svc's `stale_revocation`
//! sweep. Each caller stores its own audit entry first, under its own actor
//! (mandatory since 2026-09-28); what follows the entry is [`revoke`], here,
//! for all of them:
//!
//! - the row: `status = 'revoked'`, `revoked_at`, `revoke_reason` - the
//!   Display form of [`RevocationReason`], which `insert_revocation_record`
//!   copies into `revocation_list`, CHECK-constrained to those strings - and,
//!   through the two triggers on `enclaves`, the one `revocation_list` row the
//!   revocation streams re-read and the `node_revocations` row that refuses
//!   the node's next enrolment until an administrator reinstates it;
//! - every agent certificate of the enclave not revoked yet, revoked with the
//!   same reason and actor ([`REVOKE_CERTIFICATES`], S-ENCREVCERT,
//!   2026-12-12), so the public lookup `/.well-known/revocations/
//!   certificates/{serial}` answers `revoked` for them and a later `DELETE
//!   /enclaves/{id}` keeps their rows (it deletes the unrevoked ones only);
//!   until that day they stayed unrevoked, and that lookup answered
//!   `not_listed` for a revoked enclave's certificates;
//! - every Attestation Result the enclave still holds, unexpired, put on
//!   `revocation_list` by its `jti`, so a Relying Party's lookup answers
//!   `revoked` for it;
//! - the revocation counter, by reason.
//!
//! The row, the certificates and the `jti` rows are one transaction since
//! 2026-12-12 (S-LOW1212): until then the `jti` rows were a second statement
//! after the row had committed, a failure of it was logged and never
//! retried (a second revocation found the enclave revoked and did nothing),
//! and the enclave's results stayed releasable until they expired. Now a
//! failure of any of the three revokes nothing, and the caller's retry does
//! all three.
//!
//! Until 2026-09-24 two routes revoked an enclave with two implementations,
//! and the second wrote the status and nothing else: no reason, no `jti` on
//! the list, no event. A sweep in another crate with an UPDATE of its own
//! would have been the third. api-gw keeps what only it can do - the
//! in-process event of its revocation stream; the sweep's revocations reach
//! the stream through the durable `revocation_list` row, which the stream
//! re-reads every ten seconds.
//!
//! # Grounds
//!
//! What may be revoked is the one thing that differs between the callers, and
//! it is a parameter, not a second statement: [`Grounds::Requested`] revokes
//! the owner's enclave if it is not revoked yet; [`Grounds::StaleTooLong`]
//! revokes it only if, **when the UPDATE runs**, it is `stale`, unheard for
//! longer than its tenant's setting, and its tenant is active and opted in.
//! The sweep lists with that predicate and the UPDATE checks it again, so a
//! heartbeat, an attestation, an administrator, or the tenant turning the
//! setting off between the two revokes nothing. [`REVOKE_ENCLAVE`] and
//! [`REVOKE_STALE_ENCLAVE`] are one SET and one WHERE by construction (one
//! macro), and the listing, the guard and [`WOULD_REVOKE`] share one
//! comparison the same way.
//!
//! # The setting
//!
//! `tenants.auto_revoke_stale_after_secs`. NULL - the default, and the value
//! of every tenant that existed before - never revokes anything: a tenant
//! that did not opt in is never touched. A number of seconds from
//! [`AUTO_REVOKE_MIN_SECS`] (one hour) to [`AUTO_REVOKE_MAX_SECS`] (a year)
//! has the sweep revoke, as `stale_heartbeat`, each enclave of the tenant
//! that has been `stale` and unheard for longer ([`check_setting`] for a
//! value a caller sends, [`is_due`] for one enclave). The schema's CHECK
//! holds the same bounds, and the predicate refuses a value outside them even
//! past the CHECK.
//!
//! # What "unheard for longer" is measured on
//!
//! `enclaves.updated_at`. api-gw's liveness reaper marks an enclave `stale`
//! when that column has not moved for `OCCAM_HEARTBEAT_STALE_AFTER_SECS`
//! (300 s by default) and sets it as it does; every heartbeat - a stale
//! enclave's included - and every other write to the row move it again. So
//! an enclave the reaper marked is due once the setting has passed since it
//! was marked: about five minutes of silence more than the setting, and up to
//! two more for the reaper's and the sweep's one-minute ticks. One left
//! `stale` by a failed attestation while its agent still heartbeats is never
//! due: `stale_heartbeat` would not be true of it. Any write to the row
//! postpones the revocation by the whole setting, so the measure can be late,
//! never early. `enclaves.stale_since` exists in the schema and nothing has
//! ever written it; it is not read here.
//!
//! # Sticky
//!
//! A revocation made here is a revocation like any other: final for the
//! enclave, and refusing its node through `node_revocations` until an
//! administrator calls `POST /enclaves/{id}/reinstate`. Opting in therefore
//! means that a node switched off, or cut off from the control plane, for
//! longer than the setting needs an administrator before it can enrol again.
//! That is the trade the tenant makes, and why it is opt-in with a floor of
//! an hour.
//!
//! # A control plane that hears nobody
//!
//! Silence is measured from the control plane's side, so a fault there - an
//! ingress down, a certificate the agents no longer accept, a partition in
//! front of api-gw - makes every agent look silent at once, and a sticky
//! revocation would turn that transient fault into one administrator call
//! per node. So the sweep revokes nothing while no enclave of any tenant has
//! been heard within [`FLEET_HEARD_WITHIN_SECS`] ([`FLEET_HEARD`]): the
//! control plane is then more likely the deaf party than the whole fleet.
//! "Heard" is an enclave `enrolled` or `verified` whose row changed within
//! the window - the reaper's own stamp is on `stale` rows only, so it never
//! counts. The cost: in a fleet whose every enclave is silent - a fleet of
//! one node, say - nothing is ever revoked, the safe side.
//!
//! # What this does not do
//!
//! Ingest vendor TCB advisories. Nothing revokes an enclave because Intel or
//! AMD published one; `tcb_out_of_date` and `tcb_revoked` remain reasons a
//! caller gives.

use chrono::{DateTime, TimeDelta, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use crate::RevocationReason;

/// The shortest `auto_revoke_stale_after_secs` a tenant may set: one hour.
///
/// The SQL predicate and the schema's CHECK write it as `3600`;
/// `the_bounds_are_the_schemas_and_the_predicates` holds the three together.
pub const AUTO_REVOKE_MIN_SECS: i64 = 3_600;

/// The longest: 365 days.
pub const AUTO_REVOKE_MAX_SECS: i64 = 31_536_000;

/// The SET of every revocation, and the rows it may touch whatever the grounds.
///
/// The enclave (`$1`), pinned to the owner the caller's audit entry names
/// (`$3`), not already revoked; `$2` is the reason's Display form. A macro so
/// that [`REVOKE_ENCLAVE`] and [`REVOKE_STALE_ENCLAVE`] are one statement
/// with one difference, and not two that can drift.
macro_rules! revoke_enclave_head {
    () => {
        concat!(
            "UPDATE enclaves SET status = 'revoked', revoked_at = NOW(), revoke_reason = $2 ",
            "WHERE id = $1 AND tenant_id = $3 AND status <> 'revoked'"
        )
    };
}

/// An enclave unheard since before `$now` minus `$secs` seconds.
///
/// The one comparison of the listing, the UPDATE's guard and
/// [`WOULD_REVOKE`]. Strictly older, as [`is_due`] says.
macro_rules! older_than {
    ($now:literal, $secs:literal) => {
        concat!(
            "enclaves.updated_at < ",
            $now,
            "::timestamptz - ",
            $secs,
            " * INTERVAL '1 second'"
        )
    };
}

/// An enclave left stale too long, at the instant bound to `$now`.
///
/// `stale`, of an active tenant whose setting is within the bounds, and
/// unheard for strictly longer than that setting. `enclaves` is named in full
/// because the UPDATE that carries it has no alias. A macro so that
/// [`DUE_STALE_ENCLAVES`], which lists, and [`REVOKE_STALE_ENCLAVE`], which
/// checks again, carry one predicate.
macro_rules! stale_too_long {
    ($now:literal) => {
        concat!(
            "enclaves.status = 'stale' AND EXISTS (SELECT 1 FROM tenants t ",
            "WHERE t.id = enclaves.tenant_id AND t.status = 'active' ",
            "AND t.auto_revoke_stale_after_secs BETWEEN 3600 AND 31536000 AND ",
            older_than!($now, "t.auto_revoke_stale_after_secs"),
            ")"
        )
    };
}

/// A requested revocation. Three binds: the enclave, the reason, the owner.
///
/// Answers the owner as the UPDATE matched it, or no row.
pub const REVOKE_ENCLAVE: &str = concat!(revoke_enclave_head!(), " RETURNING tenant_id");

/// The sweep's revocation, which checks again that the enclave is stale too long.
///
/// Four binds: the enclave, the reason, the owner, and the instant judged at.
/// It revokes nothing unless the enclave is still stale too long under its
/// tenant's setting as it stands when the UPDATE runs.
pub const REVOKE_STALE_ENCLAVE: &str = concat!(
    revoke_enclave_head!(),
    " AND ",
    stale_too_long!("$4"),
    " RETURNING tenant_id"
);

/// The enclaves stale too long at `$1`, oldest silence first, at most `$2`.
///
/// Answers id, tenant, node, `updated_at`, and the tenant's setting.
pub const DUE_STALE_ENCLAVES: &str = concat!(
    "SELECT enclaves.id, enclaves.tenant_id, enclaves.node_id, enclaves.updated_at, ",
    "(SELECT t.auto_revoke_stale_after_secs FROM tenants t WHERE t.id = enclaves.tenant_id) ",
    "FROM enclaves WHERE ",
    stale_too_long!("$1"),
    " ORDER BY enclaves.updated_at LIMIT $2"
);

/// How many of a tenant's enclaves a proposed setting would have revoked.
///
/// Three binds: the tenant, the instant, the proposed setting in seconds.
/// What `PUT /tenants/{id}/stale-revocation` reads before it turns the
/// setting on or lowers it: the enclaves the next sweep would revoke at once.
pub const WOULD_REVOKE: &str = concat!(
    "SELECT count(*) FROM enclaves WHERE enclaves.tenant_id = $1 ",
    "AND enclaves.status = 'stale' ",
    "AND EXISTS (SELECT 1 FROM tenants t WHERE t.id = $1 AND t.status = 'active') AND ",
    older_than!("$2", "$3::integer")
);

/// How recently some enclave must have been heard for the sweep to revoke.
///
/// Ten minutes: ten agent heartbeats, and twice the liveness reaper's default
/// threshold, after which a silent enclave is no longer `verified`.
pub const FLEET_HEARD_WITHIN_SECS: i32 = 600;

/// Whether any enclave of any tenant was heard within `$2` seconds of `$1`.
///
/// An enclave `enrolled` or `verified` whose row changed in the window: a
/// heartbeat, an attestation or an enrolment. Never a `stale` row, whose
/// `updated_at` is the reaper's stamp, not something heard.
pub const FLEET_HEARD: &str = concat!(
    "SELECT EXISTS (SELECT 1 FROM enclaves ",
    "WHERE enclaves.status IN ('enrolled', 'verified') ",
    "AND enclaves.updated_at >= $1::timestamptz - $2::integer * INTERVAL '1 second')"
);

/// Every unexpired Attestation Result of the enclave onto `revocation_list`.
///
/// By its `jti`, for the enclave `$1`, with the reason (`$2`), who revoked
/// (`$3`) and this control plane's region (`$4`). A plain INSERT: `occam`
/// holds SELECT and INSERT on the list, no UPDATE.
pub const BLACKLIST_RESULTS: &str = concat!(
    "INSERT INTO revocation_list (enclave_id, tenant_id, jti, reason, revoked_by, region) ",
    "SELECT enclave_id, tenant_id, jwt_jti, $2, $3, $4 FROM attestation_records ",
    "WHERE enclave_id = $1 AND jwt_jti IS NOT NULL AND jwt_expires_at > NOW()"
);

/// Every agent certificate of the enclave `$1` not revoked yet, revoked.
///
/// With the enclave's reason (`$2`, its Display form, which the CHECK on
/// `agent_certificates.revoke_reason` admits for every
/// [`RevocationReason`]) and who revoked (`$3`, cut to the column's 255
/// characters so that no actor id refuses a revocation). `revoked_at IS
/// NULL` keeps the first revocation of a certificate (a supersession, a CA
/// compromise) as it was. S-ENCREVCERT (2026-12-12): `occam_api_gw` and
/// `occam_enrollment` both hold UPDATE on `agent_certificates`.
pub const REVOKE_CERTIFICATES: &str = concat!(
    "UPDATE agent_certificates SET revoked_at = NOW(), revoke_reason = $2, revoked_by = left($3, 255) ",
    "WHERE enclave_id = $1 AND revoked_at IS NULL"
);

/// A value of `auto_revoke_stale_after_secs` outside the bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettingOutOfRange(pub i64);

impl std::fmt::Display for SettingOutOfRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "auto_revoke_stale_after_secs is null (off) or from {AUTO_REVOKE_MIN_SECS} to {AUTO_REVOKE_MAX_SECS} seconds; {} is neither",
            self.0
        )
    }
}

impl std::error::Error for SettingOutOfRange {}

/// The setting to store, from the value a caller sent: `None` turns it off.
///
/// # Errors
///
/// [`SettingOutOfRange`] for a value under an hour or over a year.
pub fn check_setting(secs: Option<i64>) -> Result<Option<i32>, SettingOutOfRange> {
    match secs {
        None => Ok(None),
        Some(s) if (AUTO_REVOKE_MIN_SECS..=AUTO_REVOKE_MAX_SECS).contains(&s) => {
            i32::try_from(s).map(Some).map_err(|_| SettingOutOfRange(s))
        }
        Some(s) => Err(SettingOutOfRange(s)),
    }
}

/// Whether an enclave unheard since `updated_at` is past its tenant's `setting`.
///
/// Strictly longer at `now`, as the SQL's `<` says. No setting, or one
/// outside the bounds, is never due. The sweep asks it of every row the
/// listing returns, and `the_listing_and_the_guard_are_this_predicate` holds
/// the SQL to it.
#[must_use]
pub fn is_due(setting: Option<i32>, updated_at: DateTime<Utc>, now: DateTime<Utc>) -> bool {
    let Some(secs) = setting
        .map(i64::from)
        .filter(|s| (AUTO_REVOKE_MIN_SECS..=AUTO_REVOKE_MAX_SECS).contains(s))
    else {
        return false;
    };
    TimeDelta::try_seconds(secs).is_some_and(|limit| now.signed_duration_since(updated_at) > limit)
}

/// What a revocation may touch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grounds {
    /// A caller asked and stored its entry: the owner's enclave, if not yet
    /// revoked ([`REVOKE_ENCLAVE`]).
    Requested,
    /// The tenant's opt-in: only an enclave still stale too long at `now`,
    /// checked by the UPDATE itself ([`REVOKE_STALE_ENCLAVE`]).
    StaleTooLong {
        /// The instant the sweep judged at.
        now: DateTime<Utc>,
    },
}

/// One revocation, as a caller describes it after storing its entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnclaveRevocation<'a> {
    /// The enclave.
    pub enclave_id: Uuid,
    /// Its owner, as the caller read it and filed the entry under.
    pub owner: Uuid,
    /// Why; written in its Display form.
    pub reason: RevocationReason,
    /// What the UPDATE may touch.
    pub grounds: Grounds,
    /// Who revoked, for the `jti` rows: the acting identity, or the sweep.
    pub revoked_by: &'a str,
    /// This control plane's region, for the `jti` rows.
    pub region: &'a str,
}

/// What a revocation did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Revoked {
    /// The owner, as the UPDATE matched it.
    pub tenant_id: Uuid,
    /// Results put on `revocation_list`. Always `Some` since 2026-12-12
    /// (S-LOW1212): the `jti` rows are written in the revocation's
    /// transaction, and a failure of them revokes nothing. `None` meant that
    /// write had failed after the enclave was revoked.
    pub results_blacklisted: Option<u64>,
}

/// Revoke an enclave once its caller's audit entry is stored.
///
/// In one transaction: the row, its agent certificates
/// ([`REVOKE_CERTIFICATES`]), its outstanding results
/// ([`BLACKLIST_RESULTS`]); then the counter. `Ok(None)` when the UPDATE
/// matched nothing - not this owner's, already revoked, or, on
/// [`Grounds::StaleTooLong`], no longer stale too long.
///
/// # Errors
///
/// Any of the three statements', or the commit's. Nothing was revoked: the
/// caller may revoke again (2026-12-12; until then a failure after the
/// UPDATE was logged and left the enclave revoked with its results not
/// listed).
pub async fn revoke(db: &PgPool, r: &EnclaveRevocation<'_>) -> Result<Option<Revoked>, sqlx::Error> {
    // Display, not Debug: `{:?}` gives `AdminRevoked`, which the CHECK on
    // `revocation_list.reason` refuses through the trigger - how `POST
    // /enclaves/{id}/revoke` failed every time until 2026-09-19.
    let reason = r.reason.to_string();
    let mut tx = db.begin().await?;
    let owner: Option<Uuid> = match r.grounds {
        Grounds::Requested => {
            sqlx::query_scalar::<_, Uuid>(REVOKE_ENCLAVE)
                .bind(r.enclave_id)
                .bind(&reason)
                .bind(r.owner)
                .fetch_optional(&mut *tx)
                .await?
        }
        Grounds::StaleTooLong { now } => {
            sqlx::query_scalar::<_, Uuid>(REVOKE_STALE_ENCLAVE)
                .bind(r.enclave_id)
                .bind(&reason)
                .bind(r.owner)
                .bind(now)
                .fetch_optional(&mut *tx)
                .await?
        }
    };
    let Some(tenant_id) = owner else {
        // Nothing written: dropping the transaction rolls it back.
        return Ok(None);
    };
    let certificates = sqlx::query(REVOKE_CERTIFICATES)
        .bind(r.enclave_id)
        .bind(&reason)
        .bind(r.revoked_by)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    let results_blacklisted = blacklist_outstanding_results(&mut tx, r.enclave_id, &reason, r.revoked_by, r.region).await?;
    tx.commit().await?;
    tracing::info!(
        enclave_id = %r.enclave_id,
        certificates_revoked = certificates,
        jti_blacklisted = results_blacklisted,
        "Revocation: the enclave, its agent certificates and its outstanding attestation results"
    );
    // Reason only, never the enclave or the tenant: the series would be
    // unbounded and tenant-identifying.
    crate::metrics::record_revocation(&reason);
    Ok(Some(Revoked {
        tenant_id,
        results_blacklisted: Some(results_blacklisted),
    }))
}

/// [`BLACKLIST_RESULTS`] for one enclave, on the revocation's connection.
///
/// Only unexpired results: one past its `exp` is refused by any conforming
/// verifier already, and listing it would grow the list for nothing.
async fn blacklist_outstanding_results(
    conn: &mut sqlx::PgConnection,
    enclave_id: Uuid,
    reason: &str,
    revoked_by: &str,
    region: &str,
) -> Result<u64, sqlx::Error> {
    sqlx::query(BLACKLIST_RESULTS)
        .bind(enclave_id)
        .bind(reason)
        .bind(revoked_by)
        .bind(region)
        .execute(conn)
        .await
        .map(|done| done.rows_affected())
}

/// One enclave [`DUE_STALE_ENCLAVES`] lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleEnclave {
    /// The enclave.
    pub enclave_id: Uuid,
    /// Its tenant.
    pub tenant_id: Uuid,
    /// Its node, as `enclaves.node_id` spells it.
    pub node_id: String,
    /// When the control plane last heard anything of it.
    pub updated_at: DateTime<Utc>,
    /// The tenant's setting, read with it.
    pub after_secs: Option<i32>,
}

/// One row of [`DUE_STALE_ENCLAVES`], in its column order: the enclave, its
/// tenant, its node, when it was last heard, the tenant's setting.
type StaleEnclaveRow = (Uuid, Uuid, String, DateTime<Utc>, Option<i32>);

/// The enclaves stale too long at `now`, oldest silence first, at most `limit`.
///
/// # Errors
///
/// The SELECT's.
pub async fn due_stale_enclaves(
    db: &PgPool,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<StaleEnclave>, sqlx::Error> {
    let rows: Vec<StaleEnclaveRow> =
        sqlx::query_as(DUE_STALE_ENCLAVES)
            .bind(now)
            .bind(limit)
            .fetch_all(db)
            .await?;
    Ok(rows
        .into_iter()
        .map(|(enclave_id, tenant_id, node_id, updated_at, after_secs)| StaleEnclave {
            enclave_id,
            tenant_id,
            node_id,
            updated_at,
            after_secs,
        })
        .collect())
}

/// [`FLEET_HEARD`] at `now`, over [`FLEET_HEARD_WITHIN_SECS`].
///
/// # Errors
///
/// The SELECT's.
pub async fn fleet_heard(db: &PgPool, now: DateTime<Utc>) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar::<_, bool>(FLEET_HEARD)
        .bind(now)
        .bind(FLEET_HEARD_WITHIN_SECS)
        .fetch_one(db)
        .await
}

/// [`WOULD_REVOKE`]: the tenant's enclaves `after_secs` would revoke at `now`.
///
/// # Errors
///
/// The SELECT's.
pub async fn would_revoke(
    db: &PgPool,
    tenant_id: Uuid,
    after_secs: i32,
    now: DateTime<Utc>,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar::<_, i64>(WOULD_REVOKE)
        .bind(tenant_id)
        .bind(now)
        .bind(after_secs)
        .fetch_one(db)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCHEMA: &str = crate::schema_fixture::SCHEMA;

    fn at(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(secs, 0).expect("a representable instant")
    }

    /// Off, or an hour to a year; anything else is refused before it is
    /// stored.
    #[test]
    fn a_setting_is_off_or_from_an_hour_to_a_year() {
        assert_eq!(check_setting(None), Ok(None));
        assert_eq!(check_setting(Some(3_600)), Ok(Some(3_600)));
        assert_eq!(check_setting(Some(86_400)), Ok(Some(86_400)));
        assert_eq!(check_setting(Some(31_536_000)), Ok(Some(31_536_000)));
        for refused in [i64::MIN, -1, 0, 60, 3_599, 31_536_001, i64::MAX] {
            assert_eq!(check_setting(Some(refused)), Err(SettingOutOfRange(refused)), "{refused}");
        }
        let message = SettingOutOfRange(60).to_string();
        assert!(message.contains("from 3600 to 31536000 seconds; 60 is neither"), "{message}");
    }

    /// Strictly longer than the setting, never at it; no setting, or one
    /// outside the bounds, never.
    #[test]
    fn an_enclave_is_due_only_strictly_past_its_tenants_setting() {
        let now = at(1_800_000_000);
        assert!(!is_due(Some(3_600), at(1_800_000_000 - 3_600), now), "exactly at the setting");
        assert!(is_due(Some(3_600), at(1_800_000_000 - 3_601), now));
        assert!(
            is_due(Some(3_600), at(1_800_000_000 - 3_600) - TimeDelta::milliseconds(1), now),
            "a millisecond past, as the SQL's timestamptz comparison says"
        );
        assert!(!is_due(None, at(0), now), "a tenant that did not opt in is never due");
        assert!(!is_due(Some(60), at(0), now), "a setting under the minimum, written around the CHECK");
        assert!(!is_due(Some(i32::MAX), at(0), now), "a setting over the maximum");
        assert!(!is_due(Some(3_600), now + TimeDelta::hours(2), now), "heard in the future");
    }

    /// The two UPDATEs write the same columns of the same rows; the sweep's
    /// adds its guard and nothing else.
    #[test]
    fn every_revocation_is_one_statement_with_one_difference() {
        let head = REVOKE_ENCLAVE
            .strip_suffix(" RETURNING tenant_id")
            .expect("the requested revocation answers the owner");
        assert!(
            head.starts_with("UPDATE enclaves SET status = 'revoked', revoked_at = NOW(), revoke_reason = $2 "),
            "{head}"
        );
        assert!(head.ends_with("WHERE id = $1 AND tenant_id = $3 AND status <> 'revoked'"), "{head}");
        let guard = REVOKE_STALE_ENCLAVE
            .strip_prefix(head)
            .and_then(|rest| rest.strip_suffix(" RETURNING tenant_id"))
            .expect("the sweep's revocation is the same statement plus its guard");
        assert_eq!(guard, concat!(" AND ", stale_too_long!("$4")));
        for statement in [REVOKE_ENCLAVE, REVOKE_STALE_ENCLAVE, BLACKLIST_RESULTS] {
            assert!(!statement.contains("ON CONFLICT"), "an upsert needs UPDATE: {statement}");
            assert!(!statement.contains("DELETE"), "{statement}");
        }
    }

    /// The listing, the UPDATE's guard and the count are one comparison, and
    /// the predicate is [`is_due`]'s: stale, an active tenant, a setting
    /// within the bounds, strictly older than it.
    #[test]
    fn the_listing_and_the_guard_are_this_predicate() {
        let listing = stale_too_long!("$1");
        let guard = stale_too_long!("$4");
        assert!(DUE_STALE_ENCLAVES.contains(listing), "{DUE_STALE_ENCLAVES}");
        assert!(REVOKE_STALE_ENCLAVE.contains(guard), "{REVOKE_STALE_ENCLAVE}");
        assert_eq!(listing.replace("$1", "$4"), guard);
        for part in [
            "enclaves.status = 'stale'",
            "t.id = enclaves.tenant_id",
            "t.status = 'active'",
            "t.auto_revoke_stale_after_secs BETWEEN 3600 AND 31536000",
            "enclaves.updated_at < $1::timestamptz - t.auto_revoke_stale_after_secs * INTERVAL '1 second'",
        ] {
            assert!(listing.contains(part), "{listing} lacks {part}");
        }
        assert!(DUE_STALE_ENCLAVES.ends_with(" ORDER BY enclaves.updated_at LIMIT $2"));
        assert!(WOULD_REVOKE.ends_with(older_than!("$2", "$3::integer")), "{WOULD_REVOKE}");
        assert!(WOULD_REVOKE.contains("enclaves.status = 'stale'"), "{WOULD_REVOKE}");
        assert!(WOULD_REVOKE.contains("t.id = $1 AND t.status = 'active'"), "{WOULD_REVOKE}");
    }

    /// The bounds `check_setting` and `is_due` apply are the schema's CHECK
    /// and the predicate's.
    #[test]
    fn the_bounds_are_the_schemas_and_the_predicates() {
        let tenants = crate::schema_fixture::create_table(SCHEMA, "tenants");
        let check = format!(
            "CHECK (((auto_revoke_stale_after_secs IS NULL) OR ((auto_revoke_stale_after_secs >= {AUTO_REVOKE_MIN_SECS}) AND (auto_revoke_stale_after_secs <= {AUTO_REVOKE_MAX_SECS}))))"
        );
        assert_eq!(tenants.matches(check.as_str()).count(), 1, "{check}");
        assert!(tenants.contains("\n    auto_revoke_stale_after_secs integer,\n"), "a nullable integer");
        assert!(stale_too_long!("$1").contains(&format!(
            "BETWEEN {AUTO_REVOKE_MIN_SECS} AND {AUTO_REVOKE_MAX_SECS} "
        )));
    }

    /// What the statements read and write, against the grants of api-gw's
    /// role, which runs the sweep: a test run as the superuser cannot see a
    /// missing one.
    #[test]
    fn the_statements_need_no_more_than_the_grants() {
        use crate::schema_fixture::{granted, set};
        for (table, needed) in [
            ("enclaves", &["SELECT", "UPDATE"][..]),
            ("tenants", &["SELECT"][..]),
            ("attestation_records", &["SELECT"][..]),
            ("revocation_list", &["SELECT", "INSERT"][..]),
            // The trigger's INSERT of the revoked node.
            ("node_revocations", &["SELECT", "INSERT", "UPDATE"][..]),
        ] {
            let held = granted(SCHEMA, "occam_api_gw", table);
            assert!(held.is_superset(&set(needed)), "occam_api_gw on {table}: {held:?}, needs {needed:?}");
        }
        assert!(BLACKLIST_RESULTS.starts_with("INSERT INTO revocation_list "));
        // S-ENCREVCERT: the certificates' UPDATE, by both roles that revoke
        // (api-gw's routes, enrollment-svc's stale sweep).
        assert!(REVOKE_CERTIFICATES.starts_with("UPDATE agent_certificates SET "));
        for role in ["occam_api_gw", "occam_enrollment"] {
            let held = granted(SCHEMA, role, "agent_certificates");
            assert!(held.is_superset(&set(&["UPDATE"])), "{role} on agent_certificates: {held:?}");
        }
    }

    /// The certificates' revocation writes the columns the CHECK
    /// `agent_certificates_revocation_complete` requires together, and every
    /// reason an enclave is revoked for is one `revoke_reason` admits.
    #[test]
    fn the_certificates_are_revoked_with_a_reason_their_check_admits() {
        for part in ["revoked_at = NOW()", "revoke_reason = $2", "revoked_by = left($3, 255)", "revoked_at IS NULL"] {
            assert!(REVOKE_CERTIFICATES.contains(part), "{REVOKE_CERTIFICATES} lacks {part}");
        }
        let table = crate::schema_fixture::create_table(SCHEMA, "agent_certificates");
        for reason in [
            RevocationReason::AdminRevoked,
            RevocationReason::TcbOutOfDate,
            RevocationReason::TcbRevoked,
            RevocationReason::StaleHeartbeat,
            RevocationReason::PolicyViolation,
            RevocationReason::Superseded,
        ] {
            assert!(table.contains(&format!("'{reason}'::text")), "{reason} refused by agent_certificates");
        }
    }

    /// S-ENCREVCERT and S-LOW1212 (2026-12-12) on a real PostgreSQL, as each
    /// role that revokes: the enclave's unrevoked certificates are revoked
    /// with it (an earlier revocation of one kept as it was), its result's
    /// `jti` listed; and a `jti` write that fails revokes nothing - not the
    /// row, not a certificate - so a second revocation does all of it.
    ///
    /// To watch it fail: `tools/watch-new-tests-fail.py --only S-ENCREVCERT:`
    /// and `--only S-LOW1212:`.
    #[tokio::test]
    #[ignore = "pg_integration: needs OCCAM_TEST_DATABASE_URL (a superuser)"]
    #[allow(clippy::too_many_lines, reason = "two roles, one path each, in order")]
    async fn pg_integration_a_revocation_revokes_the_certificates_and_lists_the_results_or_nothing() {
        use crate::service_identity::Service;
        use crate::service_roles_fixture::{test_url, ScratchDb};
        let Some(url) = test_url() else { return };
        let db = ScratchDb::new(&url).await;
        for (tag, service) in [(1_u8, Service::ApiGw), (2_u8, Service::EnrollmentSvc)] {
            let tenant = Uuid::new_v4();
            let s = tenant.simple().to_string();
            sqlx::query(
                "INSERT INTO tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref) \
                 VALUES ($1, $2, 'GRA', $3, $4)",
            )
            .bind(tenant)
            .bind(format!("t-{s}"))
            .bind(format!("T_{s}_ENC"))
            .bind(format!("T_{s}_PKI"))
            .execute(&db.admin)
            .await
            .expect("the tenant");
            let enclave = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO enclaves (id, tenant_id, node_id, region, tee_type, status, cert_expires_at) \
                 VALUES ($1, $2, 'node-rev', 'GRA', 'SEV_SNP', 'verified', NOW() + INTERVAL '1 hour')",
            )
            .bind(enclave)
            .bind(tenant)
            .execute(&db.admin)
            .await
            .expect("an enclave");
            for (serial, superseded) in [(1_u8, true), (2, false), (3, false)] {
                sqlx::query(
                    "INSERT INTO agent_certificates (serial, enclave_id, tenant_id, region, subject_dn, \
                     not_before, not_after, revoked_at, revoke_reason, revoked_by) \
                     VALUES ($1, $2, $3, 'GRA', 'CN=x', NOW(), NOW() + INTERVAL '4 hours', \
                     CASE WHEN $4 THEN NOW() - INTERVAL '1 hour' END, CASE WHEN $4 THEN 'superseded' END, \
                     CASE WHEN $4 THEN 'supersession' END)",
                )
                .bind(vec![tag, serial])
                .bind(enclave)
                .bind(tenant)
                .bind(superseded)
                .execute(&db.admin)
                .await
                .expect("a certificate");
            }
            let jti = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO attestation_records (enclave_id, tenant_id, result, tcb_status, tee_type, jwt_jti, jwt_expires_at) \
                 VALUES ($1, $2, 'pass', 'UpToDate', 'SEV_SNP', $3, NOW() + INTERVAL '1 hour')",
            )
            .bind(enclave)
            .bind(tenant)
            .bind(jti)
            .execute(&db.admin)
            .await
            .expect("a result");
            let pool = db.pool_as(service).await;
            let revocation = EnclaveRevocation {
                enclave_id: enclave,
                owner: tenant,
                reason: RevocationReason::PolicyViolation,
                grounds: Grounds::Requested,
                revoked_by: "rev-test",
                region: "GRA",
            };
            let state = |admin: PgPool| async move {
                sqlx::query_as::<_, (String, i64, i64, i64)>(
                    "SELECT (SELECT status FROM enclaves WHERE id = $1), \
                     (SELECT count(*) FROM agent_certificates WHERE enclave_id = $1 AND revoked_at IS NULL), \
                     (SELECT count(*) FROM agent_certificates WHERE enclave_id = $1 \
                        AND revoke_reason = 'policy_violation' AND revoked_by = 'rev-test'), \
                     (SELECT count(*) FROM revocation_list WHERE jti = $2)",
                )
                .bind(enclave)
                .bind(jti)
                .fetch_one(&admin)
                .await
                .expect("the state")
            };

            // The `jti` write refused: nothing of the revocation stands.
            sqlx::query("ALTER TABLE revocation_list ADD CONSTRAINT s_low1212_no_jti CHECK (jti IS NULL) NOT VALID")
                .execute(&db.admin)
                .await
                .expect("a CHECK that refuses the jti rows");
            let refused = revoke(&pool, &revocation).await;
            assert!(refused.is_err(), "{service:?}: the jti write was refused, yet {refused:?}");
            assert_eq!(
                state(db.admin.clone()).await,
                ("verified".to_owned(), 2, 0, 0),
                "{service:?}: a revocation whose jti write failed left something behind"
            );
            sqlx::query("ALTER TABLE revocation_list DROP CONSTRAINT s_low1212_no_jti")
                .execute(&db.admin)
                .await
                .expect("the CHECK dropped");

            // Again: all of it, the superseded certificate kept as it was.
            let done = revoke(&pool, &revocation).await.expect("the revocation").expect("revoked");
            assert_eq!(done.tenant_id, tenant);
            assert_eq!(done.results_blacklisted, Some(1));
            assert_eq!(
                state(db.admin.clone()).await,
                ("revoked".to_owned(), 0, 2, 1),
                "{service:?}: the certificates or the jti of a revoked enclave"
            );
            let kept: String = sqlx::query_scalar("SELECT revoke_reason FROM agent_certificates WHERE serial = $1")
                .bind(vec![tag, 1])
                .fetch_one(&db.admin)
                .await
                .expect("the superseded certificate");
            assert_eq!(kept, "superseded", "an earlier revocation of a certificate rewritten");
            pool.close().await;
        }
        db.drop().await;
    }

    /// "Heard" is a row an agent moved: `enrolled` or `verified`, changed
    /// within the window. A `stale` row's `updated_at` is the reaper's stamp,
    /// and counting it would let a control plane that hears nobody revoke
    /// the whole fleet five minutes after its first sweep.
    #[test]
    fn the_fleet_is_heard_only_from_enclaves_an_agent_moved() {
        assert!(
            FLEET_HEARD.contains("WHERE enclaves.status IN ('enrolled', 'verified') "),
            "{FLEET_HEARD}"
        );
        assert!(!FLEET_HEARD.contains("'stale'"), "{FLEET_HEARD}");
        assert!(
            FLEET_HEARD.ends_with(
                "AND enclaves.updated_at >= $1::timestamptz - $2::integer * INTERVAL '1 second')"
            ),
            "{FLEET_HEARD}"
        );
    }

    /// `stale_heartbeat` is the reason the sweep writes, in the spelling the
    /// CHECK on `revocation_list.reason` admits.
    #[test]
    fn the_sweeps_reason_is_one_the_list_admits() {
        assert_eq!(RevocationReason::StaleHeartbeat.to_string(), "stale_heartbeat");
        assert!(crate::schema_fixture::create_table(SCHEMA, "revocation_list").contains("'tcb_revoked'::text, 'stale_heartbeat'::text,"));
    }
}
