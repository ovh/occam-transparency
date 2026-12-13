//! Is this enclave still allowed in?
//!
//! A revoked enclave keeps a valid client certificate until it expires, and
//! `occam_shared::cert_lifetime` makes that four hours. Until this module
//! existed, revocation changed a row, wrote an audit record and published an
//! SSE event - and then the revoked agent went on authenticating, because
//! nothing on the authentication path ever asked. `heartbeat.rs` refused it
//! and `attest.rs` refused it, each through its own `status != 'revoked'`
//! clause; every other agent endpoint - secret release included - did not.
//! Revocation that takes effect on some endpoints is not revocation.
//!
//! So the question is asked once, here, for every mTLS identity, before the
//! request reaches any handler.
//!
//! ## Two questions, not one
//!
//! [`agent_is_admitted`] asks about the **enclave**. [`certificate_is_admitted`]
//! asks about the **certificate**, and it is a different question with a
//! different answer: re-enrolment re-issues unconditionally, so a restarted
//! agent leaves its previous certificate alive and usable for the rest of its
//! TTL. Both certificates name the same enclave, so the enclave-level check
//! cannot tell them apart - which is why, until `agent_certificates` existed,
//! revoking a specific certificate was not a thing this product could do.
//!
//! Both must pass. They share this module's cache machinery, its timeout, its
//! four outcomes and its fail-closed rule, because two admission checks with
//! two behaviours is how the two come to disagree.
//!
//! ## Why `enclaves.status` and not `revocation_list`
//!
//! Both record the same event and they are written together - the schema's
//! revocation trigger inserts into `revocation_list` when `enclaves.status`
//! becomes `'revoked'`, so the status column is the cause and the list is the
//! consequence. Asking the cause means:
//!
//! * one row to look at, by primary key, instead of an existence query over a
//!   table that grows for ever;
//! * no dependency on the trigger having fired. A revocation that updated the
//!   status and somehow failed to produce a list row would still be enforced,
//!   whereas the reverse - trusting the list - would let that enclave back in.
//!
//! `revocation_list` stays what its name says: the audit record of why and by
//! whom, and the feed the dashboard and the SSE stream read.
//!
//! ## The cache, and what it costs
//!
//! Agents heartbeat continuously (`OCCAM_HEARTBEAT_INTERVAL_SECS`, default
//! 60) and every agent request passes through here, so an uncached lookup
//! would put a database round trip in front of every one of them. Verdicts
//! are therefore cached for [`CACHE_TTL`].
//!
//! **The trade-off, stated rather than left to be discovered: a revocation
//! takes up to [`CACHE_TTL`] to bite.** For up to ten seconds after an
//! operator revokes an enclave, that enclave's requests are still
//! authenticated by this layer. That is a deliberate exchange of ten seconds
//! against four hours, which is what the exposure was before; it is not an
//! accident, and shortening it is a matter of changing one constant and
//! accepting the query load. Handlers that do their own `status != 'revoked'`
//! check - heartbeat, attest - are unaffected and stay exact.
//!
//! ## Fail closed
//!
//! When the verdict cannot be established - database error, timeout, a
//! certificate naming an enclave with no row, a serial `agent_certificates`
//! has never seen - the request is refused. This
//! repository has a history of checks that answered `Ok` on the degraded path
//! and were discovered only when someone measured them; a guard that stops
//! guarding when the database hiccups is not a guard. The one thing that is
//! *not* refused is a poisoned cache mutex: the cache is an optimisation and
//! the database is the authority, so a poisoned lock skips the cache and asks
//! the database, which still fails closed on its own.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use sqlx::PgPool;
use tracing::{error, warn};
use uuid::Uuid;

use crate::middleware::auth::PresentedCertificate;

/// How long a verdict is reused before the database is asked again.
///
/// Ten seconds is short enough that a revoked enclave is locked out while the
/// operator who revoked it is still looking at the screen, and long enough
/// that a fleet heartbeating every 60 seconds produces at most one lookup per
/// enclave per ten seconds instead of one per request. See the module
/// documentation for the trade-off this buys.
const CACHE_TTL: Duration = Duration::from_secs(10);

/// Upper bound on the number of cached verdicts.
///
/// Keys only ever come from a certificate a trusted proxy verified, so the key
/// space is already bounded by the certificates this control plane has issued.
/// The bound is here anyway, on the same reasoning as the rate limiter's
/// `MAX_BUCKETS`: an in-memory map on the authentication path should not be
/// the thing that decides how much memory this process uses.
const MAX_ENTRIES: usize = 10_000;

/// How long the lookup may take before the request is refused.
///
/// The request is refused on a database error already, so waiting longer can
/// never turn the answer into "allowed" - it only holds the connection and the
/// caller. Five seconds rather than one: the query is a primary-key read and
/// takes well under a millisecond on a healthy pool, but `PgPoolOptions` in
/// `main.rs` allows up to ten seconds just to *acquire* a connection, and a
/// timeout tighter than the pool's own would turn a busy moment into a
/// fleet-wide 401.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

/// Record the first presentation of an admitted certificate (2026-10-05).
///
/// enrollment-svc's supersession sweep revokes the certificates a renewal
/// replaced only once the new one has a `first_presented_at`: until it is
/// presented, the agent may never have received it (a renewal response lost
/// on the way back), and revoking the certificate it does hold would lock it
/// out. Written once - `first_presented_at IS NULL` - and never on a revoked
/// row. api-gw's role holds UPDATE on `agent_certificates` (the schema's
/// migration).
const MARK_PRESENTED: &str = "UPDATE agent_certificates SET first_presented_at = NOW() \
     WHERE serial = $1 AND enclave_id = $2 \
     AND first_presented_at IS NULL AND revoked_at IS NULL";

/// The `enclaves.status` value that means "no longer allowed in".
///
/// The schema's CHECK constraint restricts the column to
/// `enrolled | verified | stale | revoked`, all lowercase, so an exact
/// comparison is right and a case-insensitive one would only hide a schema
/// change.
const REVOKED_STATUS: &str = "revoked";

/// Process-wide verdict cache.
///
/// `OnceLock` rather than `LazyLock` for the workspace's
/// `rust-version = "1.75.0"`, and process-wide rather than a field of
/// `AppState` to match `middleware::rate_limit` - one pattern for middleware
/// state in this crate, not two.
static CACHE: OnceLock<Mutex<VerdictCache<Uuid>>> = OnceLock::new();

/// Process-wide certificate verdict cache.
///
/// A second instance of the same [`VerdictCache`], not a second cache
/// implementation: the TTL, the bound, the expiry rule and the eviction rule
/// are the ones the tests below pin, and having two copies of them is how the
/// two come to differ.
///
/// Keyed on the serial, the enclave the certificate claims **and** the
/// issuer it names, because the verdict covers all three - see
/// [`cert_lookup`]. Without the issuer, a certificate a retired CA's key
/// signed over a live serial would inherit, for ten seconds, the verdict of
/// the genuine one (2026-10-06).
static CERT_CACHE: OnceLock<Mutex<VerdictCache<CertKey>>> = OnceLock::new();

/// What a certificate verdict is cached under: the serial as DER carries it,
/// the enclave the presented subject DN named, and the issuer `Name` the
/// certificate carries, DER.
type CertKey = (Vec<u8>, Uuid, Vec<u8>);

/// The certificate's row and the subject of the CA recorded as its issuer
/// (2026-10-06): `revoked_at IS NULL`, the tenant, `issuer_ca_id`, and the
/// subject of the `pki_certificates` row it names. `occam` holds SELECT on
/// both tables.
const CERT_LOOKUP: &str = "SELECT c.revoked_at IS NULL, c.tenant_id, c.issuer_ca_id, p.subject_dn \
     FROM agent_certificates c \
     LEFT JOIN pki_certificates p ON p.id = c.issuer_ca_id \
     WHERE c.serial = $1 AND c.enclave_id = $2";

/// One row of [`CERT_LOOKUP`].
type CertRow = (bool, Uuid, Option<Uuid>, Option<String>);

/// Whether an mTLS identity naming `enclave_id` may proceed.
///
/// Returns `false` for a revoked enclave, for an enclave with no row, and for
/// every case where the answer could not be established. Every refusal is
/// logged at `warn` with the enclave id: an agent that suddenly cannot
/// authenticate gets an opaque 401 by design, and without this line there is
/// nothing anywhere that says which enclave it was or why.
pub async fn agent_is_admitted(db: &PgPool, enclave_id: Uuid) -> Admission {
    // Taken before the lookup, so a verdict is timed from when the question
    // was asked rather than from when a slow database answered it.
    let asked_at = Instant::now();

    if let Some(admitted) = cached_verdict(enclave_id, asked_at) {
        if !admitted {
            warn!(
                %enclave_id,
                "refused an agent request: enclave is revoked (cached verdict)"
            );
        }
        return Admission::from_verdict(admitted);
    }

    let admitted = match lookup(db, enclave_id).await {
        Lookup::Active => true,
        Lookup::Revoked => {
            warn!(%enclave_id, "refused an agent request: enclave is revoked");
            false
        }
        Lookup::Unknown => {
            warn!(
                %enclave_id,
                "refused an agent request: certificate names an enclave with no row"
            );
            false
        }
        Lookup::Unavailable => {
            warn!(
                %enclave_id,
                "refused an agent request: revocation status could not be established"
            );
            // Deliberately not cached. The condition is transient, and caching
            // it would turn one database blip into ten seconds of refusals for
            // an enclave that was never revoked. And not a refusal: a 503,
            // which the agent retries, where a 401 tells it its identity is
            // gone (audit H4, 2026-10-03).
            return Admission::Unavailable;
        }
    };

    remember(enclave_id, admitted, asked_at);
    Admission::from_verdict(admitted)
}

/// The answer to "may this agent come in?", in three: the third is neither.
///
/// Until 2026-10-03 both questions answered a bool, and "could not be
/// established" was `false`, so a database the gateway could not reach for a
/// few seconds answered every agent 401. Three 401s and an agent concludes
/// its identity is gone, clears it and stops; on a disk-bound node, PID 1
/// then powered the machine off (audit H4). A database blip is not a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// Active.
    Admitted,
    /// Revoked, or unknown: a verdict, answered 401.
    Refused,
    /// No verdict could be reached: answered 503 with `Retry-After`.
    Unavailable,
}

impl Admission {
    const fn from_verdict(admitted: bool) -> Self {
        if admitted {
            Self::Admitted
        } else {
            Self::Refused
        }
    }
}

/// What the database said, or failed to say.
///
/// One enum for both questions. The four outcomes are the same four whether
/// the subject is an enclave or a certificate, and so is what each of them
/// means for admission - which is the property that must not drift between
/// them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lookup {
    /// A row exists and it is not revoked.
    Active,
    /// A row exists and it is revoked.
    Revoked,
    /// No row. The certificate names an enclave this control plane does not
    /// have, or carries a serial this control plane never recorded issuing.
    /// Neither can be established as allowed, so neither is.
    Unknown,
    /// The question could not be put to the database, or it did not answer in
    /// time.
    Unavailable,
}

/// The enclave's status and whether its tenant is serving: `active`, the
/// rule of `tenant_ctx`'s `tenant_is_serving`. One bind, the enclave. A LEFT
/// JOIN, so an enclave whose tenant row is missing is found and refused (its
/// tenant is not `active`), not answered `Unknown`. `occam_api_gw` holds
/// SELECT on both tables.
const ADMISSION_LOOKUP: &str = "SELECT e.status, COALESCE(t.status = 'active', false) \
     FROM enclaves e LEFT JOIN tenants t ON t.id = e.tenant_id WHERE e.id = $1";

/// The one place this product asks whether an enclave is revoked on the
/// authentication path.
///
/// Every other `status != 'revoked'` in the codebase is a handler narrowing
/// its own statement; this is the admission decision. Adding a second one is
/// how the two come to disagree - see the `cert_lifetime` entry in CLAUDE.md
/// for what that costs.
///
/// An enclave of a tenant that is not `active` is refused like a revoked
/// one (S-LOW1212, 2026-12-12): a tenant's deletion revokes its enclaves one
/// by one and counts, without undoing the deletion, the ones it could not
/// revoke; until that day such an enclave's agent went on attesting and
/// releasing its deleted tenant's secrets. The 2026-12-12 fix refused only
/// `deleted`; since 2026-12-13 (the user's decision) every status but
/// `active` is refused, `suspended` and `pending_deletion` (which no code
/// writes) included, the same rule as the tenant API's `tenant_ctx`.
async fn lookup(db: &PgPool, enclave_id: Uuid) -> Lookup {
    let query = sqlx::query_as::<_, (String, bool)>(ADMISSION_LOOKUP)
        .bind(enclave_id)
        .fetch_optional(db);

    match tokio::time::timeout(LOOKUP_TIMEOUT, query).await {
        Ok(Ok(Some((status, tenant_serving)))) => {
            if status == REVOKED_STATUS {
                Lookup::Revoked
            } else if !tenant_serving {
                warn!(%enclave_id, "the enclave's tenant is not active: refused as revoked");
                Lookup::Revoked
            } else {
                Lookup::Active
            }
        }
        Ok(Ok(None)) => Lookup::Unknown,
        Ok(Err(e)) => {
            error!(%enclave_id, error = %e, "revocation check: database query failed");
            Lookup::Unavailable
        }
        Err(_) => {
            error!(
                %enclave_id,
                timeout_secs = LOOKUP_TIMEOUT.as_secs(),
                "revocation check: database query timed out"
            );
            Lookup::Unavailable
        }
    }
}

/// Whether the certificate with this `serial`, presented for `enclave_id`, may
/// proceed.
///
/// Returns `false` for a revoked certificate, for a serial this control plane
/// has no record of issuing, for a certificate recorded against a *different*
/// enclave than the subject DN claims, and for every case where the answer
/// could not be established.
///
/// # The rollout consequence, stated rather than discovered
///
/// A serial with no row is refused. Every agent certificate issued before
/// `agent_certificates` existed has no row, so those agents are refused from
/// the moment this check is deployed and must re-enrol - which for the agent
/// means a restart, since it enrols at start-up and a 401 on the heartbeat
/// path only backs off and retries. The alternative, admitting an unrecorded
/// serial, is a check that passes for exactly the certificates it cannot
/// revoke; a control that is optional until someone notices is not a control.
/// `/v1/enroll` is unauthenticated and on a different Ingress, so re-enrolment
/// is not blocked by this.
///
/// # The issuer (2026-10-06)
///
/// The serial's row names the CA that signed it (`issuer_ca_id`), and the
/// certificate presented must name that CA as its issuer. A tenant CA
/// rotation leaves the retired CA verifiable at the ingress - same regional
/// root - so without this a key a compromise retired could sign a copy of a
/// live certificate, its serial and subject, and be admitted under the new
/// CA's row. See [`recorded_verdict`].
pub async fn certificate_is_admitted(
    db: &PgPool,
    presented: &PresentedCertificate,
    enclave_id: Uuid,
) -> Admission {
    let asked_at = Instant::now();
    let serial = presented.serial.as_slice();
    let key = (presented.serial.clone(), enclave_id, presented.issuer.clone());

    if let Some(admitted) = cached_cert_verdict(&key, asked_at) {
        if !admitted {
            warn!(
                %enclave_id,
                serial = %hex::encode_upper(serial),
                "refused an agent request: certificate is not admitted (cached verdict)"
            );
        }
        return Admission::from_verdict(admitted);
    }

    let admitted = match cert_lookup(db, presented, enclave_id).await {
        Lookup::Active => {
            // Off the request path: the request is admitted either way, and a
            // slow UPDATE must not hold it.
            let (db, serial) = (db.clone(), serial.to_vec());
            tokio::spawn(async move { mark_presented(&db, &serial, enclave_id).await });
            true
        }
        Lookup::Revoked => {
            warn!(
                %enclave_id,
                serial = %hex::encode_upper(serial),
                "refused an agent request: this certificate is revoked"
            );
            false
        }
        Lookup::Unknown => {
            warn!(
                %enclave_id,
                serial = %hex::encode_upper(serial),
                "refused an agent request: no issued certificate with this serial, \
                 for this enclave, under the CA it names. A certificate issued \
                 before certificate recording existed has no row - restart the \
                 agent so it re-enrols."
            );
            false
        }
        Lookup::Unavailable => {
            warn!(
                %enclave_id,
                serial = %hex::encode_upper(serial),
                "refused an agent request: certificate status could not be established"
            );
            // Deliberately not cached, for the same reason the enclave check
            // does not cache it: the condition is transient and caching it
            // would turn one database blip into ten seconds of refusals.
            return Admission::Unavailable;
        }
    };

    remember_cert(key, admitted, asked_at);
    Admission::from_verdict(admitted)
}

/// The one place this product asks whether a *certificate* is revoked.
///
/// The predicate binds three things at once, and all three are load-bearing:
///
/// * `serial = $1` - the certificate, which is what this whole change exists
///   to make nameable;
/// * `enclave_id = $2` - the certificate must be the one issued to the enclave
///   the subject DN claims. nginx sets both the DN and the certificate from
///   the same verified peer, so a mismatch is not something a client can
///   produce today; asserting it means a future proxy change that decoupled
///   the two would fail closed rather than quietly admit a pairing nobody
///   issued.
/// * `revoked_at IS NULL` - not revoked.
///
/// Expiry is deliberately **not** in the predicate. nginx answers
/// `ssl-client-verify: SUCCESS` only for a certificate inside its validity
/// window, so a second expiry rule here would be a second authority on the
/// same fact - and the two would disagree the first time a clock drifted.
/// The validity nginx reads is the presented certificate's own, which is why
/// a compromise rotation revokes the expired rows of the CA it retires too.
///
/// And, since 2026-10-06, the issuer: the row's CA must be the one the
/// certificate names ([`recorded_verdict`]). A certificate presented under
/// another issuer is answered as one this control plane never issued.
async fn cert_lookup(db: &PgPool, presented: &PresentedCertificate, enclave_id: Uuid) -> Lookup {
    let query = sqlx::query_as::<_, CertRow>(CERT_LOOKUP)
        .bind(presented.serial.as_slice())
        .bind(enclave_id)
        .fetch_optional(db);

    match tokio::time::timeout(LOOKUP_TIMEOUT, query).await {
        Ok(Ok(Some((active, tenant_id, issuer_ca_id, issuer_subject)))) => {
            match recorded_verdict(
                active,
                tenant_id,
                issuer_ca_id,
                issuer_subject.as_deref(),
                &presented.issuer,
            ) {
                Recorded::Active => Lookup::Active,
                Recorded::Revoked => Lookup::Revoked,
                Recorded::OtherIssuer => {
                    warn!(
                        %enclave_id,
                        serial = %hex::encode_upper(&presented.serial),
                        issuer_ca_id = ?issuer_ca_id,
                        "refused an agent request: the certificate names another issuer than \
                         the CA recorded as having issued its serial - a CA rotation's retired \
                         key, or another tenant's CA"
                    );
                    Lookup::Unknown
                }
            }
        }
        Ok(Ok(None)) => Lookup::Unknown,
        Ok(Err(e)) => {
            error!(
                %enclave_id,
                error = %e,
                "certificate revocation check: database query failed"
            );
            Lookup::Unavailable
        }
        Err(_) => {
            error!(
                %enclave_id,
                timeout_secs = LOOKUP_TIMEOUT.as_secs(),
                "certificate revocation check: database query timed out"
            );
            Lookup::Unavailable
        }
    }
}

/// What a recorded certificate's row says of the certificate presented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Recorded {
    /// Not revoked, and presented under the CA recorded as its issuer.
    Active,
    /// Revoked, whoever presents it.
    Revoked,
    /// Not revoked, and presented under another issuer: not the certificate
    /// this serial was issued as.
    OtherIssuer,
}

/// The verdict on a certificate whose serial has a row (2026-10-06).
///
/// `active` is `revoked_at IS NULL`; `tenant_id`, `issuer_ca_id` and
/// `issuer_subject` are the row's and its CA's, as [`CERT_LOOKUP`] reads
/// them; `presented_issuer` is the issuer `Name` the certificate carries.
/// The CA a row names, or epoch 1's for a row recorded before the column
/// existed, is `occam_shared::ca_rotation::recorded_issuer`, and the
/// comparison `occam_shared::ca_rotation::issuer_is` - the functions
/// enrollment-svc's issuance is tested against, not a second reading here.
fn recorded_verdict(
    active: bool,
    tenant_id: Uuid,
    issuer_ca_id: Option<Uuid>,
    issuer_subject: Option<&str>,
    presented_issuer: &[u8],
) -> Recorded {
    if !active {
        return Recorded::Revoked;
    }
    let under_its_ca =
        occam_shared::ca_rotation::recorded_issuer(tenant_id, issuer_ca_id, issuer_subject)
            .is_some_and(|subject| occam_shared::ca_rotation::issuer_is(presented_issuer, &subject));
    if under_its_ca {
        Recorded::Active
    } else {
        Recorded::OtherIssuer
    }
}

/// Run [`MARK_PRESENTED`] for a certificate just admitted.
///
/// Best effort, and never a reason to refuse: the request is already
/// admitted. A failure only delays the supersession sweep, which then warns
/// that a renewal was never presented - the warning to look for.
async fn mark_presented(db: &PgPool, serial: &[u8], enclave_id: Uuid) {
    let update = sqlx::query(MARK_PRESENTED)
        .bind(serial)
        .bind(enclave_id)
        .execute(db);
    match tokio::time::timeout(LOOKUP_TIMEOUT, update).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => warn!(
            %enclave_id,
            serial = %hex::encode_upper(serial),
            error = %e,
            "certificate presentation not recorded: the supersession sweep waits for it"
        ),
        Err(_) => warn!(
            %enclave_id,
            serial = %hex::encode_upper(serial),
            timeout_secs = LOOKUP_TIMEOUT.as_secs(),
            "certificate presentation not recorded (timed out): the supersession sweep waits for it"
        ),
    }
}

/// The certificate verdict cache handle, initialised on first use.
fn cert_cache() -> &'static Mutex<VerdictCache<CertKey>> {
    CERT_CACHE.get_or_init(|| Mutex::new(VerdictCache::default()))
}

/// A fresh cached certificate verdict, if there is one. A poisoned mutex
/// answers `None` and sends the caller to the database, exactly as the enclave
/// cache does.
fn cached_cert_verdict(key: &CertKey, now: Instant) -> Option<bool> {
    cert_cache().lock().map_or_else(
        |_| {
            error!("certificate revocation cache mutex poisoned - asking the database directly");
            None
        },
        |guard| guard.get(key, now, CACHE_TTL),
    )
}

/// Record a certificate verdict for the next [`CACHE_TTL`].
fn remember_cert(key: CertKey, admitted: bool, now: Instant) {
    if let Ok(mut guard) = cert_cache().lock() {
        guard.insert(key, admitted, now, CACHE_TTL);
    }
}

/// The enclave verdict cache handle, initialised on first use.
fn cache() -> &'static Mutex<VerdictCache<Uuid>> {
    CACHE.get_or_init(|| Mutex::new(VerdictCache::default()))
}

/// A fresh cached verdict for `enclave_id`, if there is one.
///
/// A poisoned mutex answers `None`, which sends the caller to the database.
/// That is the safe direction: the cache only ever saves a round trip, so
/// losing it costs latency, while failing the request on it would lock every
/// agent out until the process restarted.
fn cached_verdict(enclave_id: Uuid, now: Instant) -> Option<bool> {
    cache().lock().map_or_else(
        |_| {
            error!("revocation cache mutex poisoned - asking the database directly");
            None
        },
        |guard| guard.get(&enclave_id, now, CACHE_TTL),
    )
}

/// Record a verdict for the next [`CACHE_TTL`].
fn remember(enclave_id: Uuid, admitted: bool, now: Instant) {
    if let Ok(mut guard) = cache().lock() {
        guard.insert(enclave_id, admitted, now, CACHE_TTL);
    }
}

/// One cached decision.
#[derive(Debug, Clone, Copy)]
struct Verdict {
    /// Whether the enclave was allowed in when the question was last asked.
    admitted: bool,
    /// When it was asked.
    decided_at: Instant,
}

impl Verdict {
    /// Whether this verdict is still young enough to reuse.
    ///
    /// Strictly younger than the TTL: an entry exactly at the boundary is
    /// stale, so the window a revocation can hide in is at most `ttl` and
    /// never `ttl` plus an instant.
    fn is_fresh(self, now: Instant, ttl: Duration) -> bool {
        now.duration_since(self.decided_at) < ttl
    }
}

/// The verdict map.
///
/// Kept as a plain struct with `now` passed in rather than read from the clock
/// inside, so its expiry behaviour can be tested exactly instead of by
/// sleeping - a test that sleeps for a TTL is a test nobody runs.
///
/// Generic over the key so the enclave check and the certificate check share
/// one implementation and therefore one set of properties. Two structs with
/// the same fields would be two places for the TTL boundary, the bound and the
/// eviction rule to drift apart, and the tests below would only ever pin one
/// of them.
#[derive(Debug)]
struct VerdictCache<K> {
    /// Verdicts by subject.
    verdicts: HashMap<K, Verdict>,
}

// Hand-written rather than derived: `#[derive(Default)]` would demand
// `K: Default`, which has nothing to do with being usable as a key.
impl<K: Eq + Hash> Default for VerdictCache<K> {
    fn default() -> Self {
        Self {
            verdicts: HashMap::new(),
        }
    }
}

impl<K: Eq + Hash> VerdictCache<K> {
    /// The fresh verdict for `key`, or `None` when there is none or it has
    /// expired.
    fn get<Q>(&self, key: &Q, now: Instant, ttl: Duration) -> Option<bool>
    where
        K: std::borrow::Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.verdicts
            .get(key)
            .filter(|v| v.is_fresh(now, ttl))
            .map(|v| v.admitted)
    }

    /// Store a verdict, evicting expired entries first if the map has grown to
    /// [`MAX_ENTRIES`].
    fn insert(&mut self, key: K, admitted: bool, now: Instant, ttl: Duration) {
        if self.verdicts.len() >= MAX_ENTRIES {
            self.verdicts.retain(|_, v| v.is_fresh(now, ttl));
        }
        self.verdicts.insert(
            key,
            Verdict {
                admitted,
                decided_at: now,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The tests drive the cache with an explicit clock, so this is the TTL
    /// under test rather than the one the middleware happens to use.
    const TTL: Duration = Duration::from_secs(10);

    #[test]
    fn a_verdict_younger_than_the_ttl_is_reused() {
        let mut cache: VerdictCache<Uuid> = VerdictCache::default();
        let enclave = Uuid::new_v4();
        let t0 = Instant::now();

        cache.insert(enclave, true, t0, TTL);

        assert_eq!(
            cache.get(&enclave, t0, TTL),
            Some(true),
            "at the instant it was decided"
        );
        assert_eq!(
            cache.get(&enclave, t0 + Duration::from_millis(9_999), TTL),
            Some(true),
            "one millisecond before it expires"
        );
    }

    /// The boundary is the whole point: past it the database is asked again,
    /// which is what puts an upper bound on how long a revocation can hide.
    #[test]
    fn a_verdict_at_or_past_the_ttl_is_not_reused() {
        let mut cache: VerdictCache<Uuid> = VerdictCache::default();
        let enclave = Uuid::new_v4();
        let t0 = Instant::now();

        cache.insert(enclave, true, t0, TTL);

        assert_eq!(
            cache.get(&enclave, t0 + TTL, TTL),
            None,
            "exactly at the TTL"
        );
        assert_eq!(
            cache.get(&enclave, t0 + TTL + Duration::from_secs(1), TTL),
            None,
            "past the TTL"
        );
    }

    #[test]
    fn an_enclave_that_was_never_looked_up_has_no_verdict() {
        let mut cache: VerdictCache<Uuid> = VerdictCache::default();
        let t0 = Instant::now();
        cache.insert(Uuid::new_v4(), true, t0, TTL);

        assert_eq!(cache.get(&Uuid::new_v4(), t0, TTL), None);
    }

    /// A refusal is cached exactly like an admission. Without this, a revoked
    /// enclave that keeps retrying would query the database on every request -
    /// the load the cache exists to avoid, arriving from precisely the agent
    /// least entitled to cause it.
    #[test]
    fn a_refusal_is_cached_and_expires_on_the_same_schedule() {
        let mut cache: VerdictCache<Uuid> = VerdictCache::default();
        let enclave = Uuid::new_v4();
        let t0 = Instant::now();

        cache.insert(enclave, false, t0, TTL);

        assert_eq!(cache.get(&enclave, t0, TTL), Some(false));
        assert_eq!(cache.get(&enclave, t0 + TTL, TTL), None);
    }

    /// A later verdict replaces the earlier one and restarts its life, so an
    /// enclave that is re-enrolled is not held out by a stale entry.
    #[test]
    fn a_later_verdict_replaces_an_earlier_one() {
        let mut cache: VerdictCache<Uuid> = VerdictCache::default();
        let enclave = Uuid::new_v4();
        let t0 = Instant::now();

        cache.insert(enclave, true, t0, TTL);
        cache.insert(enclave, false, t0 + Duration::from_secs(1), TTL);

        assert_eq!(
            cache.get(&enclave, t0 + Duration::from_secs(1), TTL),
            Some(false)
        );
        assert_eq!(
            cache.get(&enclave, t0 + Duration::from_secs(10), TTL),
            Some(false),
            "the replacement is timed from its own insert, not the original"
        );
    }

    #[test]
    fn reaching_the_bound_evicts_expired_entries_rather_than_growing() {
        let mut cache: VerdictCache<Uuid> = VerdictCache::default();
        let t0 = Instant::now();

        for _ in 0..MAX_ENTRIES {
            cache.insert(Uuid::new_v4(), true, t0, TTL);
        }
        assert_eq!(cache.verdicts.len(), MAX_ENTRIES);

        // One more, once every existing entry has expired.
        cache.insert(Uuid::new_v4(), true, t0 + TTL, TTL);

        assert_eq!(
            cache.verdicts.len(),
            1,
            "expired entries are dropped before the insert"
        );
    }

    /// Entries still fresh are kept even at the bound: eviction must not be a
    /// way to make the cache forget a live revocation.
    #[test]
    fn reaching_the_bound_keeps_entries_that_are_still_fresh() {
        let mut cache: VerdictCache<Uuid> = VerdictCache::default();
        let t0 = Instant::now();

        for _ in 0..MAX_ENTRIES {
            cache.insert(Uuid::new_v4(), false, t0, TTL);
        }
        cache.insert(Uuid::new_v4(), true, t0 + Duration::from_secs(1), TTL);

        assert_eq!(cache.verdicts.len(), MAX_ENTRIES + 1);
    }

    // ═══════════════════════════════════════════════════════════════════════
    // The certificate verdict shares the cache, so it shares its properties
    // ═══════════════════════════════════════════════════════════════════════

    /// A certificate verdict expires on the same schedule as an enclave one.
    ///
    /// The same struct with a different key, which is the point: the ten-second
    /// window a revocation can hide in is one number and one boundary rule, not
    /// two that happen to agree today.
    #[test]
    fn a_certificate_verdict_expires_on_the_same_schedule() {
        let mut cache: VerdictCache<CertKey> = VerdictCache::default();
        let key = (vec![0x01, 0x02, 0x03], Uuid::new_v4(), vec![0x30, 0x00]);
        let t0 = Instant::now();

        cache.insert(key.clone(), true, t0, TTL);

        assert_eq!(cache.get(&key, t0, TTL), Some(true));
        assert_eq!(
            cache.get(&key, t0 + Duration::from_millis(9_999), TTL),
            Some(true)
        );
        assert_eq!(cache.get(&key, t0 + TTL, TTL), None, "exactly at the TTL");
    }

    /// Two certificates of the same enclave are two cache entries.
    ///
    /// This is the whole reason the certificate check exists. Re-enrolment
    /// re-issues unconditionally, so an enclave holds a superseded certificate
    /// and its replacement at the same time; a cache keyed on the enclave -
    /// which is what the enclave check uses - would give both the same verdict
    /// and revoking one would revoke or spare both.
    #[test]
    fn two_certificates_of_one_enclave_are_told_apart() {
        let mut cache: VerdictCache<CertKey> = VerdictCache::default();
        let enclave = Uuid::new_v4();
        let old = (vec![0xAA], enclave, vec![0x30, 0x00]);
        let new = (vec![0xBB], enclave, vec![0x30, 0x00]);
        let t0 = Instant::now();

        cache.insert(old.clone(), false, t0, TTL);
        cache.insert(new.clone(), true, t0, TTL);

        assert_eq!(
            cache.get(&old, t0, TTL),
            Some(false),
            "the superseded certificate stays refused"
        );
        assert_eq!(
            cache.get(&new, t0, TTL),
            Some(true),
            "its replacement stays admitted"
        );
    }

    /// The same serial presented for a different enclave is a different
    /// question, and gets no answer from the first one's verdict.
    #[test]
    fn a_serial_is_only_cached_against_the_enclave_it_was_checked_for() {
        let mut cache: VerdictCache<CertKey> = VerdictCache::default();
        let serial = vec![0x7F, 0x10];
        let t0 = Instant::now();

        cache.insert((serial.clone(), Uuid::new_v4(), vec![0x30, 0x00]), true, t0, TTL);

        assert_eq!(
            cache.get(&(serial, Uuid::new_v4(), vec![0x30, 0x00]), t0, TTL),
            None,
            "a verdict must not carry across to another claimed enclave"
        );
    }

    /// The admission caches its verdict under the issuer presented
    /// (2026-10-06): a certificate admitted once does not admit, from the
    /// cache, a copy with its serial and enclave under another issuer - that
    /// copy is asked of the database, here one that cannot be reached, so it
    /// is not admitted.
    #[tokio::test]
    async fn an_admitted_certificate_does_not_admit_a_copy_under_another_issuer() {
        let enclave = Uuid::new_v4();
        let serial = Uuid::new_v4().as_bytes().to_vec();
        let genuine = PresentedCertificate {
            serial: serial.clone(),
            issuer: vec![0x30, 0x01, 0x01],
        };
        let copy = PresentedCertificate {
            serial,
            issuer: vec![0x30, 0x01, 0x02],
        };
        remember_cert(
            (genuine.serial.clone(), enclave, genuine.issuer.clone()),
            true,
            Instant::now(),
        );
        let unreachable = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(250))
            .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
            .expect("a pool that never connects");

        assert_eq!(
            certificate_is_admitted(&unreachable, &genuine, enclave).await,
            Admission::Admitted,
            "the genuine certificate's cached verdict"
        );
        assert_ne!(
            certificate_is_admitted(&unreachable, &copy, enclave).await,
            Admission::Admitted,
            "a copy under another issuer inherited the genuine one's verdict"
        );
    }

    /// A row's verdict on the certificate presented (2026-10-06): admitted
    /// only under the CA recorded as its issuer - epoch 1's for a row
    /// recorded before `issuer_ca_id` existed - and refused under a retired
    /// epoch, another tenant's CA, or a CA row that cannot be found. A
    /// revoked row is revoked whatever the issuer.
    #[test]
    fn a_certificate_is_admitted_only_under_the_ca_recorded_for_it() {
        use occam_shared::ca_rotation::tenant_ca_subject_dn;
        use x509_cert::der::Encode as _;

        let tenant = Uuid::from_u128(0x7e);
        let issuer = |dn: &str| {
            occam_shared::x509::parse_dn(dn)
                .expect("a name")
                .to_der()
                .expect("encodes")
        };
        let (first_dn, second_dn) = (tenant_ca_subject_dn(tenant, 1), tenant_ca_subject_dn(tenant, 2));
        let elsewhere_dn = tenant_ca_subject_dn(Uuid::from_u128(0x7f), 2);
        let (first, second, elsewhere) = (first_dn.as_str(), second_dn.as_str(), elsewhere_dn.as_str());
        let ca: Option<Uuid> = Some(Uuid::from_u128(2));

        let verdict = |row_ca: Option<Uuid>, subject: Option<&str>, presented: &str| {
            recorded_verdict(true, tenant, row_ca, subject, &issuer(presented))
        };
        assert_eq!(verdict(ca, Some(second), second), Recorded::Active);
        assert_eq!(
            verdict(ca, Some(second), first),
            Recorded::OtherIssuer,
            "a leaf of the retired key under the new CA's row"
        );
        assert_eq!(
            verdict(None, None, first),
            Recorded::Active,
            "a row recorded before issuer_ca_id existed is epoch 1's"
        );
        assert_eq!(verdict(None, None, second), Recorded::OtherIssuer);
        assert_eq!(verdict(ca, None, second), Recorded::OtherIssuer, "a CA row nobody can find");
        assert_eq!(verdict(ca, Some(second), elsewhere), Recorded::OtherIssuer, "another tenant's CA");
        assert_eq!(
            recorded_verdict(false, tenant, ca, Some(second), &issuer(second)),
            Recorded::Revoked
        );
    }

    /// The bound and its eviction rule apply to certificate verdicts too,
    /// because there is one implementation of them.
    #[test]
    fn the_certificate_cache_is_bounded_the_same_way() {
        let mut cache: VerdictCache<CertKey> = VerdictCache::default();
        let t0 = Instant::now();

        for i in 0..MAX_ENTRIES {
            cache.insert((i.to_be_bytes().to_vec(), Uuid::new_v4(), Vec::new()), true, t0, TTL);
        }
        assert_eq!(cache.verdicts.len(), MAX_ENTRIES);

        cache.insert((vec![0xFF], Uuid::new_v4(), Vec::new()), true, t0 + TTL, TTL);
        assert_eq!(
            cache.verdicts.len(),
            1,
            "expired entries are dropped before the insert, for either key type"
        );
    }

    /// S-LOW1212 (2026-12-12, widened 2026-12-13), as `occam_api_gw`: an
    /// enclave not revoked is admitted while its tenant is `active` only,
    /// refused once its tenant is `suspended`, `pending_deletion` or
    /// `deleted`, admitted again when it is `active` again, and a revoked one
    /// stays refused.
    ///
    /// To watch it fail: `tools/watch-new-tests-fail.py --only S-LOW1212:`.
    #[tokio::test]
    #[ignore = "pg_integration: needs OCCAM_TEST_DATABASE_URL (a superuser)"]
    async fn pg_integration_an_agent_of_a_tenant_not_active_is_refused() {
        use occam_shared::service_identity::Service;
        use occam_shared::service_roles_fixture::{test_url, ScratchDb};
        let Some(url) = test_url() else { return };
        let db = ScratchDb::new(&url).await;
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
        let (live, revoked) = (Uuid::new_v4(), Uuid::new_v4());
        for (id, node, status) in [(live, "node-live", "verified"), (revoked, "node-revoked", "revoked")] {
            sqlx::query(
                "INSERT INTO enclaves (id, tenant_id, node_id, region, tee_type, status, cert_expires_at) \
                 VALUES ($1, $2, $3, 'GRA', 'SEV_SNP', $4, NOW() + INTERVAL '1 hour')",
            )
            .bind(id)
            .bind(tenant)
            .bind(node)
            .bind(status)
            .execute(&db.admin)
            .await
            .expect("an enclave");
        }
        let pool = db.pool_as(Service::ApiGw).await;
        assert_eq!(lookup(&pool, live).await, Lookup::Active);
        assert_eq!(lookup(&pool, revoked).await, Lookup::Revoked);
        assert_eq!(lookup(&pool, Uuid::new_v4()).await, Lookup::Unknown);
        for (status, expected) in [
            ("suspended", Lookup::Revoked),
            ("pending_deletion", Lookup::Revoked),
            ("deleted", Lookup::Revoked),
            ("active", Lookup::Active),
        ] {
            sqlx::query("UPDATE tenants SET status = $2 WHERE id = $1")
                .bind(tenant)
                .bind(status)
                .execute(&db.admin)
                .await
                .expect("the tenant's status");
            assert_eq!(lookup(&pool, live).await, expected, "an enclave of a {status} tenant");
            assert_eq!(lookup(&pool, revoked).await, Lookup::Revoked);
        }
        pool.close().await;
        db.drop().await;
    }

    /// The presentation mark is written once, on the certificate admitted,
    /// never on a revoked row, into a column the schema declares and on a
    /// table `occam` may UPDATE. A text check only: no unit test reaches a
    /// database, and the sweep that reads the column is covered by
    /// enrollment-svc's `pg_integration` tests.
    #[test]
    fn the_first_presentation_is_marked_once_on_the_admitted_certificate() {
        let sql = MARK_PRESENTED.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(sql.starts_with("UPDATE agent_certificates SET first_presented_at = NOW() WHERE "));
        for clause in [
            "serial = $1",
            "enclave_id = $2",
            "first_presented_at IS NULL",
            "revoked_at IS NULL",
        ] {
            assert!(sql.contains(clause), "{clause} missing from {sql}");
        }
        let schema = occam_shared::schema_fixture::SCHEMA;
        assert!(occam_shared::schema_fixture::granted(schema, "occam_api_gw", "agent_certificates").contains("UPDATE"));
        assert!(occam_shared::schema_fixture::create_table(schema, "agent_certificates")
            .contains("\n    first_presented_at timestamp with time zone,\n"));
    }
}
