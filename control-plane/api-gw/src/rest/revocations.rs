//! Revocation endpoints - the SSE stream, the tenant listing, and the one
//! public lookup a Relying Party can make.
//!
//! ```text
//! GET /revocations/stream            - SSE stream of revocation events
//! GET /revocations                   - the durable list, tenant-scoped
//! GET /.well-known/revocations/:jti  - public, no credential
//! GET /.well-known/revocations/certificates/:serial
//!                                    - public, no credential
//! ```
//!
//! The first two are the inside view and need a credential. The last two are
//! the outside view and deliberately do not: see [`revocation_status`].
//!
//! The two public lookups answer the same two-word vocabulary about two
//! different objects. `:jti` is about an **Attestation Result** a Relying
//! Party holds; `certificates/:serial` is about the **client certificate** an
//! agent presents. A Relying Party that terminates mTLS from an oCCAM agent
//! itself needs the second: the certificate is valid and signed by our CA for
//! the whole of its TTL, and re-enrolment leaves superseded ones alive inside
//! that window, so validity is not an answer to "should I still accept this".
//!
//! # The stream, and its wire format
//!
//! Served at two paths by one handler: `/api/v1/revocations/stream` (a
//! tenant's bearer token) and `/v1/events/revocations` (an agent's client
//! certificate, through the agent Ingress). Every frame is exactly
//!
//! ```text
//! event: revocation
//! id: <revoked_at as Unix microseconds>
//! data: {"enclave_id":"<uuid>","reason":"<RevocationReason>","revoked_at":"<RFC 3339>"}
//!
//! ```
//!
//! preceded once, on connect, by `: connected` and `retry:5000`, and
//! interleaved with a `: keep-alive` comment whenever
//! [`KEEP_ALIVE_INTERVAL`] passes without a frame. The data is always one
//! line: a client may read it line by line.
//!
//! The event name, the keep-alive, the retry advice and the `data:` encoding
//! are [`occam_shared::revocation_stream`]'s, which the agent reads too; the
//! bytes are held in `control-plane/shared/tests/fixtures/revocation_stream.json`,
//! which this module's tests, the agent's and the dashboard's all read.
//!
//! Two sources feed it. The in-process broadcast channel carries a
//! revocation made through *this* replica's `POST /enclaves/:id/revoke`
//! within milliseconds; the durable `revocation_list` - the one row per
//! enclave revocation its trigger writes, `jti IS NULL` - is re-read every
//! [`POLL_INTERVAL`], so a revocation made through another replica, or by
//! `DELETE /pki/certs/:id`, which publishes no event at all, still arrives.
//! Until 2026-09-24 the broadcast channel was the only source, so both of
//! those were silently never streamed.
//!
//! A third, for an **agent's** own connection only (2026-10-07, written, not
//! built): the certificates of its enclave a CA compromise rotation revoked
//! (`POST /pki/rotate` in `compromise` mode, [`COMPROMISE_SINCE`]), read at
//! the same poll. The rotation revokes every certificate of the tenant and no
//! enclave: until then no frame said so, and an agent learnt it only from
//! its own refused calls, five minutes of them (`loop_task.rs`,
//! `REFUSAL_WINDOW`). The frame is the format's own - its enclave, the
//! certificates' reason (`admin_revoked`), the rotation's instant - and does
//! what every frame on that connection does: the agent clears its identity
//! and exits, and enrols again with its enrolment credential. It is not sent
//! to a tenant's subscriber, whose frames each name an enclave revoked -
//! revoked for good, its node refused until reinstated - while a compromise
//! leaves every enclave enrolled: such a frame would say what did not
//! happen, and the format has no field to say what did.
//!
//! Delivery is **at least once**. A reconnecting client sends the last `id`
//! it saw as `Last-Event-ID` and is replayed everything after it, minus
//! [`REPLAY_SLACK_SECS`] of overlap so a revocation committed late is not
//! stepped over. A frame can therefore arrive twice; revoking is idempotent,
//! and both clients key on `enclave_id`.
//!
//! **SECURITY:** a subscriber sees its own tenant's revocations, and an
//! *agent* sees only its own enclave's - it has no use for the ids of its
//! neighbours and is not given them. See [`StreamScope`]. The broadcast
//! channel is process-wide, so the scope is applied to every frame from
//! either source in [`Feed::admit`], the one place a frame is let through.
//! Until 2026-09 this module asserted tenant scoping in a comment and
//! implemented none of it.
//!
//! # Bounds (audit of 2026-10-28, M-5)
//!
//! Each stream holds a task that reads the database twice every
//! [`POLL_INTERVAL`] on a pool every tenant shares, and the rate limiter
//! counts requests, not open connections. So the streams one replica holds
//! are bounded ([`STREAM_LIMITS`]: [`StreamSlots`]): 512 in all, 16 a
//! tenant's bearer holders may open, 4 per enclave for agents (one is enough,
//! the others cover a reconnection whose old connection the server has not
//! seen close yet), and 256, half the replica's, for one tenant's agents
//! together (S-LOW1212, F-bf6e8f6fd0 of the audit of 2026-12-12: until then
//! one tenant's 128 enclaves could hold every place of a replica). One more is answered `429` with `Retry-After` (30 s), and
//! a stream ends when the credential that opened it expires (a bearer's
//! `exp`, an agent certificate's `notAfter`) or after
//! [`MAX_STREAM_LIFETIME`], whichever comes first: until then a stream
//! outlived its token. Both clients reconnect on either: the agent's watcher
//! reads a non-2xx answer and a closed stream as "reconnect" with its
//! backoff (1 s, doubling to 60 s), the dashboard's hook likewise (a refused
//! `fetch` and an ended body), refreshing its token first. Not done: one
//! poller shared by the streams of a scope; each stream still polls.

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderName, StatusCode};
use axum::body::{Body, Bytes};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use chrono::{DateTime, Utc};
// The `event:` name, the longest silence before a `: keep-alive`, the hello
// and the `data:` encoding are the contract with the agent and the
// dashboard, and the agent's idle timeout is derived from the keep-alive in
// the same module, so they are imported rather than spelled here. Until
// 2026-09-28 each was written in this file, in the agent and in the
// dashboard, held together by comments.
use occam_shared::revocation_stream::{
    encode_frame, encode_hello, encode_keep_alive, RevocationData, KEEP_ALIVE_INTERVAL,
};
use tokio::sync::{broadcast, mpsc};
use uuid::Uuid;

use crate::middleware::auth::{ActorKind, AuthIdentity, CredentialExpiry};
use crate::{AppState, RevocationEvent};

/// Register revocation routes.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/revocations/stream", get(revocation_stream))
        .route("/revocations", get(list_revocations))
}

/// Register the agent SSE route at `/v1/events/revocations`.
///
/// Same handler as `/api/v1/revocations/stream`. It is mounted behind the
/// authentication layer in `main.rs` - like every other agent endpoint -
/// so an [`AuthIdentity`] is always present and the stream can be scoped.
///
/// It is *not* behind `extract_tenant_ctx`, which is why the handler reads
/// the tenant from `AuthIdentity` rather than `TenantCtx`: that is the one
/// extractor available at both mount points.
pub fn agent_sse_routes() -> Router<AppState> {
    Router::new().route("/v1/events/revocations", get(revocation_stream))
}

/// Register the **public** revocation lookup at `/.well-known/revocations/:jti`.
///
/// Mounted outside every authentication layer, next to the JWKS, because the
/// caller it exists for is a Relying Party: a third party that holds one of
/// our Attestation Results and holds no account here. Asking it for a tenant
/// credential before it may learn that the token it is about to trust was
/// revoked would put the answer behind the thing the answer is supposed to
/// protect.
pub fn public_routes() -> Router<AppState> {
    Router::new()
        .route("/.well-known/revocations/{jti}", get(revocation_status))
        .route(
            "/.well-known/revocations/certificates/{serial}",
            get(certificate_revocation_status),
        )
}

/// The same route, under a path prefix.
///
/// For the same reason `jwks::routes_under` exists: the issuer carries `/api`
/// in the default deployment and every token, and the discovery document
/// builds its URLs from the issuer. Measured on 2026-09-15, the well-known
/// routes were mounted at the root only, so a Relying Party following the
/// document asked `/api/.well-known/...` and was answered 401 by the fallback.
/// `clients/occam-verify` builds this URL as `{iss}/.well-known/revocations/
/// {jti}`, so the issuer-prefixed mount is the one that client actually hits.
pub fn public_routes_under(prefix: &str) -> Router<AppState> {
    Router::new()
        .route(
            &format!("{prefix}/.well-known/revocations/{{jti}}"),
            get(revocation_status),
        )
        .route(
            &format!("{prefix}/.well-known/revocations/certificates/{{serial}}"),
            get(certificate_revocation_status),
        )
}

// ═══════════════════════════════════════════════════════════════════════════
// The stream
// ═══════════════════════════════════════════════════════════════════════════

/// How often the durable feed is re-read, per subscriber.
///
/// This is the delivery bound for a revocation the broadcast channel never
/// carries: one made through another replica, or through
/// `DELETE /pki/certs/:id`. The query is one indexed lookup for an agent
/// (`idx_revocation_enclave`) and a short scan for a tenant.
const POLL_INTERVAL: Duration = Duration::from_secs(10);

/// The overlap, in seconds, each poll re-reads behind its cursor.
///
/// `revocation_list.revoked_at` is the revoking transaction's `NOW()`, which
/// is its *start*: a transaction that began before the cursor and committed
/// after the last poll would otherwise be stepped over for good. Duplicates
/// this produces are removed by [`Feed::admit`] within a connection and are
/// harmless across one.
pub const REPLAY_SLACK_SECS: i64 = 10;

/// The oldest `Last-Event-ID` honoured, in seconds before now.
///
/// A client that has been away longer than this is not replayed the gap: it
/// should read `GET /api/v1/revocations`, which is the durable answer, and
/// an agent that was offline that long has been refused by its heartbeat
/// already. Unbounded, a forged id of `0` would replay a tenant's history.
const MAX_RESUME_SECS: i64 = 3600;

/// Frames queued between the feed task and the wire.
const STREAM_BUFFER: usize = 32;

/// How long a subscriber that has stopped reading may hold a frame up before
/// it is disconnected.
///
/// The backpressure rule. The feed task waits on a full queue rather than
/// dropping frames, and a client that has stopped reading would otherwise
/// pin a task, a broadcast receiver and a database poll for ever. Dropped,
/// it reconnects with `Last-Event-ID` and loses nothing.
const SEND_TIMEOUT: Duration = Duration::from_secs(30);

/// Rows read per poll. The cursor advances past them, so a longer backlog is
/// drained over successive polls rather than refused.
const POLL_LIMIT: i64 = 200;

/// Bound on the per-connection dedupe set. Clearing it can only cause a
/// duplicate, which the clients tolerate.
const SEEN_LIMIT: usize = 4096;

/// The longest a stream stays open, whatever the credential that opened it
/// (M-5). The client reconnects with `Last-Event-ID` and loses nothing; a
/// connection the server has not seen close holds its slot no longer.
pub const MAX_STREAM_LIFETIME: Duration = Duration::from_secs(15 * 60);

/// What a `429` asks the client to wait before it opens another stream.
pub const STREAM_RETRY_AFTER_SECS: u64 = 30;

/// How many revocation streams one replica holds open (M-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamLimits {
    /// Every stream of the replica, agents' and tenants' alike.
    pub global: usize,
    /// The streams of one tenant's bearer holders (people, machine
    /// clients). An agent's stream is not counted here: a tenant has as many
    /// agents as nodes.
    pub per_tenant: usize,
    /// The streams of one enclave's agent.
    pub per_enclave: usize,
    /// The streams of one tenant's agents together (S-LOW1212): one
    /// tenant's fleet never holds more than this share of `global`.
    pub per_tenant_agents: usize,
}

/// The bounds in force: see the module documentation.
pub const STREAM_LIMITS: StreamLimits = StreamLimits {
    global: 512,
    per_tenant: 16,
    per_enclave: 4,
    per_tenant_agents: 256,
};

/// The open streams of this replica, counted against [`StreamLimits`]
/// (`AppState::revocation_streams`).
#[derive(Debug)]
pub struct StreamSlots {
    limits: StreamLimits,
    counts: Mutex<SlotCounts>,
}

#[derive(Debug, Default)]
struct SlotCounts {
    open: usize,
    tenants: HashMap<Uuid, usize>,
    enclaves: HashMap<Uuid, usize>,
    tenant_agents: HashMap<Uuid, usize>,
}

impl Default for StreamSlots {
    fn default() -> Self {
        Self::with_limits(STREAM_LIMITS)
    }
}

/// One open stream's place in [`StreamSlots`], given back when dropped: when
/// the task behind the stream ends, however it ends.
#[derive(Debug)]
pub struct StreamSlot {
    slots: Arc<StreamSlots>,
    scope: StreamScope,
}

impl StreamSlots {
    /// Slots under `limits`.
    #[must_use]
    pub fn with_limits(limits: StreamLimits) -> Self {
        Self {
            limits,
            counts: Mutex::new(SlotCounts::default()),
        }
    }

    /// A slot for a stream of `scope`, or `None` when a bound is reached.
    /// A poisoned lock is recovered: the counts are changed by statements
    /// that cannot panic, so they stay consistent.
    fn try_open(self: &Arc<Self>, scope: StreamScope) -> Option<StreamSlot> {
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        if counts.open >= self.limits.global {
            return None;
        }
        match scope {
            StreamScope::Tenant(tenant) => {
                let n = counts.tenants.entry(tenant).or_insert(0);
                if *n >= self.limits.per_tenant {
                    return None;
                }
                *n += 1;
            }
            StreamScope::Enclave { tenant_id, enclave_id } => {
                let fleet = counts.tenant_agents.get(&tenant_id).copied().unwrap_or(0);
                if fleet >= self.limits.per_tenant_agents {
                    return None;
                }
                let n = counts.enclaves.entry(enclave_id).or_insert(0);
                if *n >= self.limits.per_enclave {
                    return None;
                }
                *n += 1;
                *counts.tenant_agents.entry(tenant_id).or_insert(0) += 1;
            }
        }
        counts.open += 1;
        drop(counts);
        Some(StreamSlot {
            slots: Arc::clone(self),
            scope,
        })
    }

    /// The streams open now, in all.
    #[must_use]
    pub fn open(&self) -> usize {
        self.counts.lock().unwrap_or_else(PoisonError::into_inner).open
    }
}

impl Drop for StreamSlot {
    fn drop(&mut self) {
        release(&mut self.slots.counts.lock().unwrap_or_else(PoisonError::into_inner), self.scope);
    }
}

/// Give one stream of `scope` back to `counts`.
fn release(counts: &mut SlotCounts, scope: StreamScope) {
    counts.open = counts.open.saturating_sub(1);
    if let StreamScope::Enclave { tenant_id, .. } = scope {
        give_back(&mut counts.tenant_agents, tenant_id);
    }
    let (map, key) = match scope {
        StreamScope::Tenant(tenant) => (&mut counts.tenants, tenant),
        StreamScope::Enclave { enclave_id, .. } => (&mut counts.enclaves, enclave_id),
    };
    give_back(map, key);
}

/// One less under `key` in `map`, the key dropped at zero.
fn give_back(map: &mut HashMap<Uuid, usize>, key: Uuid) {
    if let Some(n) = map.get_mut(&key) {
        *n = n.saturating_sub(1);
        if *n == 0 {
            map.remove(&key);
        }
    }
}

/// The `429` a stream beyond its bounds is answered.
fn too_many_streams() -> Response {
    (
        StatusCode::TOO_MANY_REQUESTS,
        [(header::RETRY_AFTER, STREAM_RETRY_AFTER_SECS.to_string())],
        Json(occam_shared::ErrorResponse {
            error_code: occam_shared::OccamErrorCode::RateLimited,
            message: "Too many revocation streams open. Try again later.".to_owned(),
            request_id: Uuid::new_v4(),
        }),
    )
        .into_response()
}

/// How long a stream opened now may stay open: [`MAX_STREAM_LIFETIME`], or
/// less when the credential that opened it expires first. A credential
/// already expired gives zero, which ends the stream at once.
fn stream_lifetime(now: DateTime<Utc>, expiry: Option<CredentialExpiry>) -> Duration {
    expiry.map_or(MAX_STREAM_LIFETIME, |CredentialExpiry(at)| {
        (at - now).to_std().unwrap_or(Duration::ZERO).min(MAX_STREAM_LIFETIME)
    })
}

/// Which revocations one subscriber may see.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamScope {
    /// A person or a service holding a tenant token: that tenant's
    /// revocations.
    Tenant(Uuid),
    /// An agent, by its client certificate: its own enclave's revocation
    /// and nothing else.
    Enclave {
        /// The tenant from the certificate's `O`.
        tenant_id: Uuid,
        /// The enclave from the certificate's `CN`.
        enclave_id: Uuid,
    },
}

impl StreamScope {
    /// The scope an authenticated identity is entitled to.
    ///
    /// An administrator is scoped to its own tenant, as it always was here;
    /// the cross-tenant view is `GET /api/v1/revocations?tenant_id=`.
    const fn of(identity: &AuthIdentity) -> Self {
        match &identity.actor {
            ActorKind::Agent { enclave_id } => Self::Enclave {
                tenant_id: identity.tenant_id,
                enclave_id: *enclave_id,
            },
            ActorKind::Human { .. } => Self::Tenant(identity.tenant_id),
        }
    }

    const fn tenant_id(self) -> Uuid {
        match self {
            Self::Tenant(tenant_id) | Self::Enclave { tenant_id, .. } => tenant_id,
        }
    }

    const fn enclave_id(self) -> Option<Uuid> {
        match self {
            Self::Tenant(_) => None,
            Self::Enclave { enclave_id, .. } => Some(enclave_id),
        }
    }

    /// SECURITY: the only test a frame has to pass to reach the wire.
    fn admits(self, frame: &RevocationFrame) -> bool {
        frame.tenant_id == self.tenant_id()
            && self.enclave_id().is_none_or(|own| own == frame.enclave_id)
    }
}

/// One revocation as it goes on the wire, from either source.
///
/// Its own type rather than a serialised [`RevocationEvent`], because the
/// durable feed has no `RevocationReason` to hand - the column is text under
/// a CHECK constraint - and one type is what keeps the two sources' frames
/// byte-identical. What goes on the wire is [`RevocationFrame::data`], the
/// shared [`RevocationData`]: `tenant_id` is not in it.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct RevocationFrame {
    /// The revoked enclave.
    pub enclave_id: Uuid,
    /// The wire spelling of `occam_shared::RevocationReason`.
    pub reason: String,
    /// When. Also the frame's `id`, in microseconds.
    pub revoked_at: DateTime<Utc>,
    /// Routing only, never on the wire - see [`RevocationEvent::tenant_id`].
    pub tenant_id: Uuid,
}

impl RevocationFrame {
    fn from_live(event: &RevocationEvent) -> Self {
        Self {
            enclave_id: event.enclave_id,
            reason: event.reason.to_string(),
            revoked_at: event.revoked_at,
            tenant_id: event.tenant_id,
        }
    }

    /// The SSE `id`, which a client hands back as `Last-Event-ID`.
    fn event_id(&self) -> String {
        occam_shared::revocation_stream::event_id(self.revoked_at)
    }

    /// The `data:` of this frame: the three fields a client reads, and
    /// nothing that names the tenant.
    fn data(&self) -> RevocationData {
        RevocationData::new(self.enclave_id, self.reason.clone(), self.revoked_at)
    }

    /// The frame's bytes, written by the shared module's one encoder.
    fn to_wire(&self) -> String {
        encode_frame(&self.event_id(), &self.data())
    }
}

/// Where a connection resumes: the client's `Last-Event-ID`, bounded to
/// `[now - MAX_RESUME_SECS, now]`, or now.
///
/// Anything unparseable is treated as absent rather than refused. The header
/// is a hint about what the client has seen; the worst a wrong one can do
/// inside the bound is replay an hour of the client's own tenant.
fn resume_point(headers: &HeaderMap, now: DateTime<Utc>) -> DateTime<Utc> {
    let floor = now - chrono::TimeDelta::seconds(MAX_RESUME_SECS);
    headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<i64>().ok())
        .and_then(DateTime::from_timestamp_micros)
        .map_or(now, |t| t.clamp(floor, now))
}

/// The per-connection state: what has been sent, and from where to read.
#[derive(Debug)]
struct Feed {
    scope: StreamScope,
    /// Latest `revoked_at` the durable feed has returned - the database's
    /// clock only. Live events do not move it: they carry this process's
    /// clock, and a cursor that mixed the two could step over a row.
    cursor: DateTime<Utc>,
    /// Enclaves already sent on this connection. An enclave is revoked at
    /// most once (`status != 'revoked'` guards every UPDATE), so this is the
    /// natural dedupe key across the two sources.
    seen: HashSet<Uuid>,
    /// The last poll returned a full page: more rows may follow the cursor.
    ///
    /// Until 2026-09-27 every poll re-read the cursor minus the slack, so a
    /// burst of more than `POLL_LIMIT` revocations inside the slack returned
    /// the same page for ever and nothing after it was ever streamed.
    draining: bool,
}

impl Feed {
    fn new(scope: StreamScope, cursor: DateTime<Utc>) -> Self {
        Self {
            scope,
            cursor,
            seen: HashSet::new(),
            draining: false,
        }
    }

    fn poll_since(&self) -> DateTime<Utc> {
        if self.draining {
            // Just before the cursor, not the slack before it: the next page.
            self.cursor - chrono::TimeDelta::microseconds(1)
        } else {
            self.cursor - chrono::TimeDelta::seconds(REPLAY_SLACK_SECS)
        }
    }

    /// SECURITY: scope, then dedupe. Every frame from either source passes
    /// through here and nowhere else.
    fn admit(&mut self, frame: RevocationFrame) -> Option<RevocationFrame> {
        if !self.scope.admits(&frame) {
            return None;
        }
        if self.seen.len() >= SEEN_LIMIT {
            self.seen.clear();
        }
        self.seen.insert(frame.enclave_id).then_some(frame)
    }

    fn accept_rows(&mut self, rows: Vec<RevocationFrame>) -> Vec<RevocationFrame> {
        self.draining = rows.len() >= usize::try_from(POLL_LIMIT).unwrap_or(usize::MAX);
        if let Some(latest) = rows.iter().map(|r| r.revoked_at).max() {
            self.cursor = self.cursor.max(latest);
        }
        rows.into_iter().filter_map(|r| self.admit(r)).collect()
    }

    /// Whether this frame ends the connection: an agent told of its own
    /// revocation has nothing further to hear, and a revoked agent should
    /// not go on holding a connection it could no longer open.
    fn is_final(&self, frame: &RevocationFrame) -> bool {
        self.scope.enclave_id() == Some(frame.enclave_id)
    }
}

/// The durable feed: enclave revocations after `since`, within `scope`.
///
/// `jti IS NULL` selects the one row `insert_revocation_record` writes per
/// enclave revocation, whatever path revoked it. The rows the admin revoke
/// adds for each blacklisted Attestation Result carry a `jti` and would
/// repeat the same enclave once per result.
async fn fetch_since(
    db: &sqlx::PgPool,
    scope: StreamScope,
    since: DateTime<Utc>,
) -> Result<Vec<RevocationFrame>, sqlx::Error> {
    sqlx::query_as(
        "SELECT enclave_id, reason, revoked_at, tenant_id \
         FROM revocation_list \
         WHERE jti IS NULL AND revoked_at > $1 AND tenant_id = $2 \
           AND ($3::uuid IS NULL OR enclave_id = $3) \
         ORDER BY revoked_at ASC \
         LIMIT $4",
    )
    .bind(since)
    .bind(scope.tenant_id())
    .bind(scope.enclave_id())
    .bind(POLL_LIMIT)
    .fetch_all(db)
    .await
}

/// The certificates of an agent's own enclave a CA compromise rotation
/// revoked after `$1`, as one frame (2026-10-07).
///
/// `revoked_by` starts with `ca_rotation::COMPROMISE_REVOKED_BY_PREFIX`, the
/// predicate of the partial index `idx_agent_certificates_compromise`, so
/// the question asked of every agent connection at every poll is an index
/// probe that almost always finds nothing. `NOT EXISTS` spares an agent that
/// has enrolled again since: its enclave keeps its id, and a live
/// certificate issued after the compromise is that agent, already under the
/// new CA - telling it again would only stop it a second time. `SELECT` on
/// `agent_certificates` is `occam`'s.
pub const COMPROMISE_SINCE: &str = concat!(
    "SELECT c.enclave_id, c.revoke_reason AS reason, c.revoked_at, c.tenant_id ",
    "FROM agent_certificates c ",
    "WHERE c.enclave_id = $3 AND c.tenant_id = $2 AND c.revoked_at > $1 ",
    "AND c.revoked_by LIKE 'pki-rotation:compromise:%' ",
    "AND NOT EXISTS (SELECT 1 FROM agent_certificates n ",
    "WHERE n.enclave_id = c.enclave_id AND n.issued_at > c.revoked_at AND n.revoked_at IS NULL) ",
    "ORDER BY c.revoked_at ASC LIMIT 1"
);

/// What [`COMPROMISE_SINCE`] finds for `scope` after `since`: nothing for a
/// tenant's subscriber, without asking (see the module documentation).
async fn fetch_compromise_since(
    db: &sqlx::PgPool,
    scope: StreamScope,
    since: DateTime<Utc>,
) -> Result<Option<RevocationFrame>, sqlx::Error> {
    let StreamScope::Enclave { tenant_id, enclave_id } = scope else {
        return Ok(None);
    };
    sqlx::query_as(COMPROMISE_SINCE)
        .bind(since)
        .bind(tenant_id)
        .bind(enclave_id)
        .fetch_optional(db)
        .await
}

/// The compromise frame for this connection, if one is due and not sent
/// yet, through [`Feed::admit`] like every other frame. A failed read is
/// logged and retried at the next poll: the agent's refused calls stay the
/// backstop.
async fn compromise_frame(db: &sqlx::PgPool, feed: &mut Feed, since: DateTime<Utc>) -> Option<RevocationFrame> {
    match fetch_compromise_since(db, feed.scope, since).await {
        Ok(found) => found.and_then(|frame| feed.admit(frame)),
        Err(e) => {
            tracing::warn!(
                error = %e,
                "revocation stream: the certificates a CA compromise revoked are unreadable; \
                 asked again at the next poll"
            );
            None
        }
    }
}

/// Hand frames to the wire, or say why the connection must end.
///
/// `false` means stop: the client went away, stopped reading for
/// [`SEND_TIMEOUT`], or has just been told of its own revocation.
async fn deliver(feed: &Feed, frames: Vec<RevocationFrame>, tx: &mpsc::Sender<String>) -> bool {
    for frame in frames {
        match tokio::time::timeout(SEND_TIMEOUT, tx.send(frame.to_wire())).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return false,
            Err(_) => {
                tracing::warn!(
                    "revocation stream: subscriber stopped reading; disconnected so it \
                     resumes with Last-Event-ID"
                );
                return false;
            }
        }
        if feed.is_final(&frame) {
            return false;
        }
    }
    true
}

/// The task behind one connection: merge the live channel and the durable
/// feed into `tx` until the client goes away.
async fn pump(
    db: &sqlx::PgPool,
    live: &mut broadcast::Receiver<RevocationEvent>,
    feed: &mut Feed,
    tx: &mpsc::Sender<String>,
    lifetime: Duration,
) {
    // The first tick is immediate: that is the replay.
    let mut poll = tokio::time::interval(POLL_INTERVAL);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The stream's end (M-5): dropping `tx` ends the body, and the client
    // reconnects with `Last-Event-ID`.
    let end = tokio::time::sleep(lifetime);
    tokio::pin!(end);
    loop {
        let frames = tokio::select! {
            () = tx.closed() => return,
            () = &mut end => return,
            _ = poll.tick() => {
                // One instant for both durable reads: the cursor the first
                // moves is not the one the second was due to read from.
                let since = feed.poll_since();
                let mut admitted = match fetch_since(db, feed.scope, since).await {
                    Ok(rows) => {
                        let admitted = feed.accept_rows(rows);
                        if feed.draining {
                            // A full page: read the next one now.
                            poll.reset_immediately();
                        }
                        admitted
                    }
                    Err(e) => {
                        tracing::warn!(
                            error = %e,
                            "revocation stream: revocation_list unreadable; live events only \
                             until the next poll"
                        );
                        Vec::new()
                    }
                };
                admitted.extend(compromise_frame(db, feed, since).await);
                admitted
            },
            received = live.recv() => match received {
                Ok(event) => feed.admit(RevocationFrame::from_live(&event)).into_iter().collect(),
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    // Frames were dropped by the channel, not by us. The
                    // durable feed has every one of them: read it now.
                    tracing::warn!(lagged = n, "revocation stream: subscriber lagged; resyncing");
                    poll.reset_immediately();
                    Vec::new()
                }
                Err(broadcast::error::RecvError::Closed) => return,
            },
        };
        if !deliver(feed, frames, tx).await {
            return;
        }
    }
}

/// The wire side of one connection: the frames as the pump queues them,
/// and a `: keep-alive` after [`KEEP_ALIVE_INTERVAL`] without one.
///
/// Written here since axum 0.8 (2026-11-27): its `Sse` writes the retry
/// advice as `retry: 5000`, where the contract (the shared fixture the agent,
/// the dashboard and the SDK read) is `retry:5000`. Every byte now comes from
/// `occam_shared::revocation_stream`'s encoders; the keep-alive timer is reset
/// by every frame, as axum's `KeepAliveStream` reset it.
pub struct FrameStream {
    rx: mpsc::Receiver<String>,
    keep_alive: std::pin::Pin<Box<tokio::time::Sleep>>,
}

impl FrameStream {
    fn new(rx: mpsc::Receiver<String>) -> Self {
        Self { rx, keep_alive: Box::pin(tokio::time::sleep(KEEP_ALIVE_INTERVAL)) }
    }
}

impl futures_core::Stream for FrameStream {
    type Item = Result<Bytes, Infallible>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        use std::future::Future as _;
        use std::task::Poll;
        let next = tokio::time::Instant::now() + KEEP_ALIVE_INTERVAL;
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(frame)) => {
                self.keep_alive.as_mut().reset(next);
                Poll::Ready(Some(Ok(Bytes::from(frame))))
            }
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => match self.keep_alive.as_mut().poll(cx) {
                Poll::Ready(()) => {
                    self.keep_alive.as_mut().reset(next);
                    Poll::Ready(Some(Ok(Bytes::from(encode_keep_alive()))))
                }
                Poll::Pending => Poll::Pending,
            },
        }
    }
}

/// The response every stream is served as.
///
/// `X-Accel-Buffering: no` is what made the stream a stream through
/// ingress-nginx, the ingress until 2026-11-03 (Traefik, since, sets no
/// buffering on it, and `observe-ingress.py`'s `sse-*` checks time a frame). With `proxy_buffering` on - its default, and nothing in the
/// chart turns it off - nginx holds an upstream response until a buffer
/// fills, so a revocation frame of ~150 bytes waited behind kilobytes that
/// never came. nginx honours this header per response, which keeps the fix
/// beside the one route that needs it rather than in a chart-wide
/// annotation.
///
/// `text/event-stream` and `no-cache`, the two headers axum's `Sse` set.
fn sse_response(frames: FrameStream) -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/event-stream"),
            (header::CACHE_CONTROL, "no-cache"),
            (HeaderName::from_static("x-accel-buffering"), "no"),
        ],
        Body::from_stream(frames),
    )
        .into_response()
}

/// The first frame of every connection: a comment, and the retry advice.
///
/// Sent at once so that headers and a first byte leave through every proxy
/// on the path immediately - a client can tell "connected" from "still
/// connecting" without waiting for a revocation or a keep-alive.
fn hello() -> String {
    encode_hello()
}

/// `GET /revocations/stream` and `GET /v1/events/revocations` - SSE stream
/// of revocation events. See the module documentation for the wire format.
///
/// Authenticated by the layer in front of it: a bearer token under
/// `/api/v1`, the agent's client certificate under `/v1`. Browsers cannot
/// use `EventSource` here, which sets no `Authorization` header; the
/// dashboard reads the stream with `fetch` and a bearer token instead.
async fn revocation_stream(
    State(state): State<AppState>,
    Extension(identity): Extension<AuthIdentity>,
    expiry: Option<Extension<CredentialExpiry>>,
    headers: HeaderMap,
) -> Response {
    let scope = StreamScope::of(&identity);
    // Its slot first (M-5): beyond a bound nothing is spawned.
    let Some(slot) = state.revocation_streams.try_open(scope) else {
        tracing::warn!(
            tenant_id = %scope.tenant_id(),
            enclave_id = ?scope.enclave_id(),
            open = state.revocation_streams.open(),
            "revocation stream refused: too many open; answered 429"
        );
        return too_many_streams();
    };
    let now = Utc::now();
    let lifetime = stream_lifetime(now, expiry.map(|Extension(e)| e));
    let feed = Feed::new(scope, resume_point(&headers, now));
    // Subscribed before the task starts, so nothing published from here on
    // can fall between the replay and the live feed.
    let live = state.revocation_tx.subscribe();
    let (tx, rx) = mpsc::channel(STREAM_BUFFER);
    // The queue is empty, so this cannot fail for want of room.
    let _ = tx.try_send(hello());
    let db = state.db;
    tokio::spawn(async move {
        let (mut live, mut feed) = (live, feed);
        pump(&db, &mut live, &mut feed, &tx, lifetime).await;
        // Given back when the stream's task ends, however it ends.
        drop(slot);
    });
    sse_response(FrameStream::new(rx))
}

/// One entry of the revocation list, as the dashboard reads it.
#[derive(Debug, serde::Serialize, sqlx::FromRow)]
pub struct RevocationRow {
    /// The blacklisted Attestation Result's `jti`.
    ///
    /// Nullable in the schema, and the distinction is real: a row with no
    /// `jti` records that the enclave was revoked without any live result to
    /// blacklist - which is what the trigger writes, and what a revoke after
    /// a history purge used to produce.
    pub jti: Option<Uuid>,
    /// Enclave the result was issued to.
    pub enclave_id: Uuid,
    /// Owning tenant.
    pub tenant_id: Uuid,
    /// The enclave's node id, when the enclave row still exists.
    pub enclave_name: Option<String>,
    /// Why it was revoked.
    pub reason: String,
    /// When.
    pub revoked_at: chrono::DateTime<chrono::Utc>,
}

/// `GET /revocations` - the revocation list, newest first.
///
/// # Why this exists next to the SSE stream
///
/// The dashboard's revocation panel opened
/// `new EventSource('/api/v1/revocations/stream')`. `EventSource` cannot set
/// an `Authorization` header, and the route sits behind an authentication
/// layer that accepts only a bearer token or a proxy-verified client
/// certificate - no query-parameter token, no cookie. So every connection was
/// answered 401, `onerror` closed the source, nothing retried, and the panel
/// showed "Reconnecting…" and "No recent revocations" for ever, including
/// while enclaves were being revoked.
///
/// A token in the query string would have made `EventSource` work and put a
/// credential into every access log and proxy buffer on the path. This is the
/// other answer: the same facts, over the authenticated request the rest of
/// the page already makes.
///
/// It also reads the durable table rather than a process-local broadcast
/// channel, so it does not share the stream's known limitation - with more
/// than one replica, a subscriber only ever saw revocations published by the
/// replica it happened to reach.
async fn list_revocations(
    State(state): State<AppState>,
    tenant_ctx: Option<Extension<crate::middleware::tenant_ctx::TenantCtx>>,
    identity: Option<Extension<AuthIdentity>>,
    axum::extract::Query(filter): axum::extract::Query<crate::rest::scope::PageFilter>,
) -> impl axum::response::IntoResponse {
    let own = tenant_ctx.as_ref().map_or_else(
        || identity.as_ref().map_or_else(Uuid::nil, |i| i.tenant_id),
        |c| c.tenant_id,
    );
    let scope =
        crate::rest::scope::listing_scope(identity.as_ref().map(|e| &e.0), own, filter.tenant_id);

    // One page (API-4, review of 2026-12-05): it was the 100 newest rows and
    // nothing else, so one fleet-wide revocation hid every earlier one.
    let (limit, offset) = filter.bounds(REVOCATION_LIST_LIMIT, REVOCATION_LIST_MAX);
    let total: Result<i64, sqlx::Error> = sqlx::query_scalar(
        "SELECT count(*) FROM revocation_list r WHERE ($1::uuid IS NULL OR r.tenant_id = $1)",
    )
    .bind(scope)
    .fetch_one(&state.db)
    .await;
    let read: Result<Vec<RevocationRow>, sqlx::Error> = sqlx::query_as(
        "SELECT r.jti, r.enclave_id, r.tenant_id, e.node_id AS enclave_name, \
         r.reason, r.revoked_at \
         FROM revocation_list r \
         LEFT JOIN enclaves e ON e.id = r.enclave_id \
         WHERE ($1::uuid IS NULL OR r.tenant_id = $1) \
         ORDER BY r.revoked_at DESC, r.enclave_id, r.jti \
         LIMIT $2 OFFSET $3",
    )
    .bind(scope)
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.db)
    .await;
    // A failed read is a 503, never `{"data": []}`, which reads as "nothing
    // revoked" (F-EMPTYLIST). A Relying Party's own check, the public lookup
    // `/.well-known/revocations/{jti}`, already failed closed the same way.
    let (rows, total) = match (read, total) {
        (Ok(rows), Ok(total)) => (rows, total),
        (Err(e), _) | (_, Err(e)) => return crate::rest::read_unavailable("revocations", &e),
    };

    (
        axum::http::StatusCode::OK,
        axum::Json(serde_json::json!({ "data": rows, "total": total, "offset": offset, "limit": limit })),
    )
        .into_response()
}

/// Rows a page of `GET /revocations` returns when the caller names no
/// `limit` (API-4): the 100 the listing always answered.
pub const REVOCATION_LIST_LIMIT: i64 = 100;

/// The most rows one page of `GET /revocations` returns.
pub const REVOCATION_LIST_MAX: i64 = 500;

// ═══════════════════════════════════════════════════════════════════════════
// The public lookup
// ═══════════════════════════════════════════════════════════════════════════

/// What this service is able to say about one `jti`.
///
/// Two variants and not three, and the names are the point. A boolean
/// `revoked: false` reads as "this token is good", and it is not that: the
/// list only ever holds the still-unexpired Attestation Results of enclaves
/// that were revoked, so absence from it means *this control plane has not
/// revoked that jti*, which is a strictly smaller statement. `not_listed`
/// says the smaller statement out loud; `valid` or `active` would have
/// promised the larger one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationVerdict {
    /// The `jti` is on the blacklist. `revoked_at` and `reason` say when and
    /// why. Stop trusting the token.
    Revoked,
    /// The `jti` is not on the blacklist.
    ///
    /// **Not an endorsement.** It is also the answer for a `jti` that was
    /// never issued, one whose enclave was revoked after its result had
    /// already expired, and one issued by a different oCCAM deployment. A
    /// Relying Party still has to verify the signature, the `iss`, the `aud`
    /// and the `exp` itself; this endpoint answers one question and only one.
    NotListed,
}

impl RevocationVerdict {
    /// The one-bit form of the same verdict.
    ///
    /// Exists so the `revoked` field of the response body is *derived* from
    /// the verdict rather than written beside it. This repository's recurring
    /// defect is two places holding one fact and drifting apart; a body that
    /// could say `"status": "revoked", "revoked": false` would be that bug
    /// with the blast radius of a security control.
    #[must_use]
    pub const fn is_revoked(self) -> bool {
        matches!(self, Self::Revoked)
    }
}

/// The public answer for one `jti`.
///
/// Every field here is about a token the caller already holds. Nothing in it
/// names a tenant, an enclave, a node, a measurement or a policy, and there
/// is no field whose value depends on how many of any of those exist - see
/// [`revocation_status`] for why that is the hard constraint on this
/// endpoint rather than a nicety.
#[derive(Debug, serde::Serialize)]
pub struct RevocationStatus {
    /// Echoed back, so a batched or pipelined caller can match answer to
    /// question without relying on response ordering.
    pub jti: Uuid,
    /// The verdict, named rather than implied.
    pub status: RevocationVerdict,
    /// `status == "revoked"`, for a caller that wants to branch on a boolean.
    ///
    /// Derived from `status` and kept because it is what the published
    /// contract has said since the endpoint first appeared; removing it would
    /// silently change the meaning of every deployed check written against
    /// it, which is the one failure mode worse than not having the field.
    pub revoked: bool,
    /// When the revocation was recorded. Absent when `status` is
    /// `not_listed`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Why, in the wire spelling of `occam_shared::RevocationReason`. Absent
    /// when `status` is `not_listed`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The revoked result's own `exp`, when the attestation record that
    /// issued it is still on file. Absent when `status` is `not_listed`, and
    /// also when that record has been purged - the revocation outlives it.
    ///
    /// Informational: a caller reads the same instant out of the token it is
    /// holding. It is published so that an entry a caller finds surprising -
    /// a revocation for a token that died an hour ago - explains itself
    /// rather than looking like a list that never forgets anything.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_expires_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// The revocation list's row for one `jti`, joined to the result it
/// blacklists.
#[derive(Debug, sqlx::FromRow)]
struct RevokedResultRow {
    /// `revocation_list.reason`, one of the five values the column's CHECK
    /// constraint permits.
    reason: String,
    /// `revocation_list.revoked_at`.
    revoked_at: chrono::DateTime<chrono::Utc>,
    /// `attestation_records.jwt_expires_at`, or `NULL` when no record with
    /// this `jti` survives.
    result_expires_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl RevocationStatus {
    /// Build the answer from the row the list holds, or from its absence.
    ///
    /// The single place the two shapes of this body are constructed, so the
    /// `not_listed` shape cannot acquire a `reason` and the `revoked` shape
    /// cannot lose one.
    fn from_row(jti: Uuid, row: Option<RevokedResultRow>) -> Self {
        row.map_or(
            Self {
                jti,
                status: RevocationVerdict::NotListed,
                revoked: RevocationVerdict::NotListed.is_revoked(),
                revoked_at: None,
                reason: None,
                result_expires_at: None,
            },
            |r| Self {
                jti,
                status: RevocationVerdict::Revoked,
                revoked: RevocationVerdict::Revoked.is_revoked(),
                revoked_at: Some(r.revoked_at),
                reason: Some(r.reason),
                result_expires_at: r.result_expires_at,
            },
        )
    }
}

/// `Cache-Control` for a `revoked` answer.
///
/// Safe to cache because the fact is monotone: `revoked` is a terminal
/// enclave status and no code path deletes a `revocation_list` row, so a
/// cached "revoked" can never go stale in the direction that matters. Five
/// minutes is short enough that a caller correlating this against a dashboard
/// does not see two different worlds for long.
const REVOKED_CACHE: &str = "public, max-age=300";

/// `Cache-Control` for everything else this handler returns.
///
/// A cached `not_listed` is precisely the failure this endpoint was built to
/// remove: a Relying Party would go on being told a token is not blacklisted
/// for the whole life of the cache entry, which is the window a revocation
/// has to close. Negative answers are never cached, and neither is the 503.
const NOT_LISTED_CACHE: &str = "no-store";

/// The headers every response from the public lookup carries.
///
/// The CORS pair comes from [`crate::jwks::public_cors`] rather than being
/// spelled again here: a browser-based Relying Party that can fetch the JWKS
/// and not the revocation answer is a Relying Party that skips the revocation
/// check, and two copies of one header set is how the two ends drift.
fn public_headers(cache: &'static str) -> [(header::HeaderName, &'static str); 3] {
    let [origin, methods] = crate::jwks::public_cors();
    [origin, methods, (header::CACHE_CONTROL, cache)]
}

/// `GET /.well-known/revocations/:jti` - has this Attestation Result been
/// revoked?
///
/// # Why it is public
///
/// oCCAM issues an Attestation Result as a signed EAT that anybody can verify
/// against the published JWKS. Revoking an enclave blacklists the `jti` of
/// every unexpired result it holds (`rest/enclaves.rs`) and a trigger records
/// the enclave-level revocation. While that blacklist was not readable from
/// outside it was recorded and not published: the holder of a valid,
/// unexpired result had no way to ask, and the token's `attestation_ttl_secs`
/// *was* the revocation window. The as-built capability matrix carried the
/// row "Revocation reaching a Relying Party" as **partial** for that reason.
///
/// A Relying Party is a third party. Requiring a tenant credential to check a
/// revocation would put the check behind an account relationship that the
/// whole point of publishing a self-verifiable token is to avoid - so this
/// sits outside every authentication layer, beside the JWKS, and follows the
/// same CORS rules.
///
/// # SECURITY - what an anonymous caller can and cannot learn
///
/// The hard constraint on a public read over a revocation list is that it
/// must not become an enumeration oracle. The reasoning, written down because
/// the next person to add a field here needs it:
///
/// - **One `jti` per request, and no listing.** There is no collection form
///   of this route and no filter. The tenant-scoped list is
///   `GET /api/v1/revocations`, behind authentication, and stays there.
/// - **Nothing in the answer counts anything.** No totals, no "and N others
///   from the same enclave", no pagination cursor. A caller cannot learn how
///   many enclaves exist, or that two results came from the same one.
/// - **A guessed `jti` teaches nothing.** `jti` is a v4 UUID, so guessing is
///   a 2^122 search, and the answer to a guess that misses is `not_listed` -
///   byte for byte the answer for a `jti` that exists, was issued, and is
///   perfectly valid. That identity is the property that matters: absence
///   from the list deliberately does **not** distinguish "never issued" from
///   "issued and still good". A 404 would have distinguished them, which is
///   why this route is one of the three exemptions in
///   `member_paths_document_a_404`.
/// - **`reason` is published and the tenant is not.** The five values of
///   `revocation_list.reason` are a closed set describing the caller's *own*
///   token - `tcb_out_of_date` tells a Relying Party to expect a re-attested
///   replacement, `admin_revoked` tells it not to. Neither the value nor its
///   presence reveals a tenant, an enclave, a node id or a count.
/// - **Failure is closed.** A list that cannot be read answers **503**, never
///   `not_listed`. "I do not know" must not be served as "not revoked". The
///   code on that 503 is `OCCAM_ERR_012`, whose name is `KmsUnavailable` and
///   which `reference/statuses.md` records as the API's catch-all for SQL
///   failures - no KMS is involved here, and the alternative was inventing a
///   sixteenth error code on a route a Relying Party reads.
///
/// # Expiry: why nothing is filtered here
///
/// `revocation_list` has no expiry column of its own; the result's `exp`
/// lives in `attestation_records.jwt_expires_at`, joined below. It would be
/// one clause to add `AND a.jwt_expires_at > NOW()` and stop serving dead
/// entries. That is deliberately not done:
///
/// 1. Filtering turns a known revocation into `not_listed`, and `not_listed`
///    is the answer a caller cannot distinguish from "never issued". The only
///    caller who would ever notice is one whose clock or `exp` leeway
///    disagrees with ours - exactly the caller for whom the blacklist is
///    still load-bearing. Filtering moves the failure to the unsafe side to
///    save a row read.
/// 2. The growth this would be fighting is already bounded where the rows are
///    written rather than where they are read: the INSERT every revocation
///    runs (`occam_shared::enclave_revocation::BLACKLIST_RESULTS`) selects
///    only `jwt_expires_at > NOW()`, so nothing
///    enters the list already dead, and the trigger's enclave-level row
///    carries no `jti` at all and can never match this query.
/// 3. What is genuinely missing is a retention sweep that deletes entries
///    whose result expired long ago. There is none, and a public `GET` is not
///    the place to invent one - a read path that deletes rows is how a
///    scanner becomes a data-loss incident.
///
/// So an expired entry is still served, and `result_expires_at` says so, so
/// that a caller can see an entry is historical rather than infer it.
async fn revocation_status(
    State(state): State<AppState>,
    Path(jti): Path<Uuid>,
) -> impl IntoResponse {
    // ORDER BY ... LIMIT 1 rather than a plain lookup: nothing constrains
    // `revocation_list.jti` to be unique, and an enclave revoked, re-enrolled
    // and revoked again can leave two rows for one result. The earliest is
    // the answer - it is the instant from which the token should never have
    // been trusted.
    let found: Result<Option<RevokedResultRow>, _> = sqlx::query_as(
        "SELECT r.reason, r.revoked_at, a.jwt_expires_at AS result_expires_at \
         FROM revocation_list r \
         LEFT JOIN attestation_records a ON a.jwt_jti = r.jti \
         WHERE r.jti = $1 \
         ORDER BY r.revoked_at ASC \
         LIMIT 1",
    )
    .bind(jti)
    .fetch_optional(&state.db)
    .await;

    match found {
        Ok(row) => {
            let body = RevocationStatus::from_row(jti, row);
            let cache = if body.revoked {
                REVOKED_CACHE
            } else {
                NOT_LISTED_CACHE
            };
            (StatusCode::OK, public_headers(cache), Json(body)).into_response()
        }
        Err(e) => {
            // SECURITY: fail closed. If the list cannot be read we do not know
            // whether this result was revoked, and answering `not_listed`
            // would be a guess in the dangerous direction. The message says
            // nothing about the database beyond "unavailable"; the detail goes
            // to the log, where a caller cannot read it.
            //
            // `ErrorResponse` rather than an ad-hoc `json!`, which is what
            // this used to be: the document's `Error` schema requires
            // `request_id`, and a hand-rolled body without one made the 503
            // undocumentable without writing something false. The id is
            // logged beside the SQL error, so quoting it in a support request
            // actually reaches the failure - which is the only thing the
            // field is for.
            let request_id = Uuid::new_v4();
            tracing::error!(
                error = %e,
                request_id = %request_id,
                "revocation_status: revocation list unreadable"
            );
            (
                StatusCode::SERVICE_UNAVAILABLE,
                public_headers(NOT_LISTED_CACHE),
                Json(occam_shared::ErrorResponse {
                    error_code: occam_shared::OccamErrorCode::KmsUnavailable,
                    message: "revocation list unavailable".to_owned(),
                    request_id,
                }),
            )
                .into_response()
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// The public lookup, for a certificate
// ═══════════════════════════════════════════════════════════════════════════

/// The public answer about one certificate serial.
///
/// Deliberately the same shape and the same two-word vocabulary as
/// [`RevocationStatus`], down to the derived `revoked` boolean: a caller that
/// already speaks one of these endpoints should not have to learn a second
/// dialect to speak the other.
///
/// As there, every field is about a certificate the caller already holds.
/// Nothing names a tenant, an enclave, a node or a policy, and no field's
/// value depends on how many of any of those exist.
#[derive(Debug, serde::Serialize)]
pub struct CertificateRevocationStatus {
    /// Echoed back in canonical form - uppercase hex, no separators, no
    /// leading zero octets - so a caller who asked with padding or colons can
    /// see what the question was normalised to.
    pub serial: String,
    /// The verdict, named rather than implied.
    pub status: RevocationVerdict,
    /// `status == "revoked"`, derived from it in one place.
    pub revoked: bool,
    /// When the revocation was recorded. Absent when `status` is `not_listed`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Why, in the wire spelling of `occam_shared::RevocationReason`. Absent
    /// when `status` is `not_listed`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The certificate's own `notAfter`. Absent when `status` is
    /// `not_listed` - see [`certificate_revocation_status`] for why this field
    /// cannot be served for an unrevoked serial.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// The `agent_certificates` row for one serial, when it is revoked.
#[derive(Debug, sqlx::FromRow)]
struct RevokedCertificateRow {
    /// One of the five values the column's CHECK constraint permits.
    reason: String,
    /// When it was revoked.
    revoked_at: chrono::DateTime<chrono::Utc>,
    /// The certificate's `notAfter`.
    not_after: chrono::DateTime<chrono::Utc>,
}

impl CertificateRevocationStatus {
    /// Build the answer from the row, or from its absence.
    ///
    /// The single place both shapes are constructed, so the `not_listed` shape
    /// cannot acquire a `reason` and the `revoked` shape cannot lose one.
    fn from_row(serial: String, row: Option<RevokedCertificateRow>) -> Self {
        // A let-else rather than `map_or_else`: both closures would capture
        // `serial`, one to move it, and the borrow checker refuses the pair.
        let Some(r) = row else {
            return Self {
                serial,
                status: RevocationVerdict::NotListed,
                revoked: RevocationVerdict::NotListed.is_revoked(),
                revoked_at: None,
                reason: None,
                expires_at: None,
            };
        };
        Self {
            serial,
            status: RevocationVerdict::Revoked,
            revoked: RevocationVerdict::Revoked.is_revoked(),
            revoked_at: Some(r.revoked_at),
            reason: Some(r.reason),
            expires_at: Some(r.not_after),
        }
    }
}

/// `GET /.well-known/revocations/certificates/:serial` - has this certificate
/// been revoked?
///
/// # Why it is public, and why it is not the same question as `:jti`
///
/// A Relying Party can hold two different things from this deployment: an
/// Attestation Result, which `:jti` covers, and - if it terminates mTLS from
/// an agent itself - the agent's client certificate. The second needs its own
/// answer, because certificate validity is not one. The certificate is signed
/// by our CA and inside its window for the whole of its TTL, and re-enrolment
/// re-issues unconditionally, so an agent that restarted leaves a perfectly
/// valid superseded certificate behind. Chain validation says yes to it. Only
/// this endpoint says no.
///
/// # SECURITY - what an anonymous caller can and cannot learn
///
/// The same constraint as the `:jti` lookup, and one extra hazard that is
/// specific to this table.
///
/// - **One serial per request, and no listing.** No collection form, no
///   filter, no cursor, no counts.
/// - **A guessed serial teaches nothing.** A serial is 159 bits of randomness.
///   The answer to a guess that misses is `not_listed` - byte for byte the
///   answer for a certificate that exists, was issued by us, and is perfectly
///   good.
/// - **That identity is the extra hazard here.** `revocation_list` only ever
///   held revoked things, so absence was absence. `agent_certificates` holds
///   **every** certificate this PKI has issued, so a body that said anything
///   at all about an unrevoked row - its expiry, its enclave, that it exists -
///   would turn this into an oracle for "is this a certificate you issued".
///   The `not_listed` shape therefore carries `serial`, `status` and `revoked`
///   and nothing else, whether the row is there or not, and the test
///   `an_unlisted_serial_says_only_that` pins the exact field set. `expires_at`
///   appears only on a `revoked` answer, where the caller is being told about
///   a certificate it is holding and already knows the expiry of.
/// - **`reason` is published and the tenant is not.** The same closed set of
///   five values, describing the caller's own certificate.
/// - **Failure is closed.** A table that cannot be read answers **503**, never
///   `not_listed`. "I do not know" must not be served as "not revoked".
///
/// # Caching
///
/// Asymmetric, exactly as the `:jti` lookup: a `revoked` answer is monotone -
/// nothing ever un-revokes a certificate and no code path deletes the row - so
/// it is `public, max-age=300`. A `not_listed` answer is `no-store`, because
/// caching a negative re-opens the window this endpoint exists to close. The
/// 503 is not cached either.
///
/// # Expiry
///
/// A revoked certificate's row is served after its `notAfter` has passed, and
/// `expires_at` says so. Filtering expired entries out would turn a known
/// revocation into `not_listed`, and the only caller who would notice is one
/// whose clock disagrees with ours - exactly the caller the answer is still
/// protecting. The retention sweep that will eventually delete long-dead rows
/// is not written yet, and a public `GET` is not where it belongs.
async fn certificate_revocation_status(
    State(state): State<AppState>,
    Path(serial_hex): Path<String>,
) -> impl IntoResponse {
    // An unparseable serial is a 400 and not a `not_listed`. It is not a
    // question about a certificate at all, and answering the two the same way
    // would tell a caller with a typo that its certificate is fine.
    let Some(serial) = crate::rest::serial_from_hex(&serial_hex) else {
        return (
            StatusCode::BAD_REQUEST,
            public_headers(NOT_LISTED_CACHE),
            Json(occam_shared::ErrorResponse {
                error_code: occam_shared::OccamErrorCode::ValidationFailed,
                message: "The serial must be hexadecimal, at most 20 octets - \
                          the form `openssl x509 -noout -serial` prints."
                    .to_owned(),
                request_id: Uuid::new_v4(),
            }),
        )
            .into_response();
    };
    let canonical = crate::rest::serial_to_hex(&serial);

    // `revoked_at IS NOT NULL` is in the predicate rather than in the mapping,
    // so an unrevoked certificate produces no row and takes the same code path
    // as a serial that was never issued. Selecting the row and branching in
    // Rust would work too, and would be one refactor away from leaking which
    // serials exist through a timing or a field difference.
    let found: Result<Option<RevokedCertificateRow>, _> = sqlx::query_as(
        "SELECT revoke_reason AS reason, revoked_at, not_after \
         FROM agent_certificates \
         WHERE serial = $1 AND revoked_at IS NOT NULL",
    )
    .bind(&serial)
    .fetch_optional(&state.db)
    .await;

    match found {
        Ok(row) => {
            let body = CertificateRevocationStatus::from_row(canonical, row);
            let cache = if body.revoked {
                REVOKED_CACHE
            } else {
                NOT_LISTED_CACHE
            };
            (StatusCode::OK, public_headers(cache), Json(body)).into_response()
        }
        Err(e) => {
            // SECURITY: fail closed, as the `:jti` lookup does. A table that
            // cannot be read means we do not know, and `not_listed` would be a
            // guess in the dangerous direction.
            let request_id = Uuid::new_v4();
            tracing::error!(
                error = %e,
                request_id = %request_id,
                "certificate_revocation_status: agent_certificates unreadable"
            );
            (
                StatusCode::SERVICE_UNAVAILABLE,
                public_headers(NOT_LISTED_CACHE),
                Json(occam_shared::ErrorResponse {
                    error_code: occam_shared::OccamErrorCode::KmsUnavailable,
                    message: "certificate revocation list unavailable".to_owned(),
                    request_id,
                }),
            )
                .into_response()
        }
    }
}

#[cfg(test)]
mod public_lookup_tests {
    use super::{RevocationStatus, RevocationVerdict, RevokedResultRow};
    use uuid::Uuid;

    /// A `jti` nobody revoked must serialise to the smaller statement, and to
    /// nothing else.
    ///
    /// Written as an exact field set rather than a spot check: the leak this
    /// endpoint has to avoid is a field somebody adds later without noticing
    /// that the absent case now carries it too. A new field fails this test.
    #[test]
    fn an_unlisted_jti_says_only_that() {
        let jti = Uuid::from_u128(0x2b);
        let body = serde_json::to_value(RevocationStatus::from_row(jti, None))
            .expect("the body serialises");
        let obj = body.as_object().expect("an object");
        let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            ["jti", "revoked", "status"],
            "the not_listed answer grew a field; check it names no tenant, \
             enclave or count before widening this assertion"
        );
        assert_eq!(body["status"], "not_listed");
        assert_eq!(body["revoked"].as_bool(), Some(false));
    }

    /// And a revoked one says when and why, in the wire spelling
    /// `RevocationReason` uses.
    ///
    /// `revoked` is derived from `status`, and the assertion on both is what
    /// keeps it derived: a future edit that sets one without the other fails
    /// here rather than serving a body that contradicts itself.
    #[test]
    fn a_revoked_jti_says_when_and_why() {
        let jti = Uuid::from_u128(0x2b);
        let revoked_at =
            chrono::DateTime::from_timestamp(1_757_000_000, 0).expect("a representable instant");
        let body = serde_json::to_value(RevocationStatus::from_row(
            jti,
            Some(RevokedResultRow {
                reason: occam_shared::RevocationReason::TcbOutOfDate.to_string(),
                revoked_at,
                result_expires_at: None,
            }),
        ))
        .expect("the body serialises");
        assert_eq!(body["status"], "revoked");
        assert_eq!(body["revoked"].as_bool(), Some(true));
        assert_eq!(body["reason"], "tcb_out_of_date");
        assert!(body["revoked_at"].is_string());
        // The record was purged; the revocation outlives it and the field is
        // omitted rather than sent as null.
        assert!(body.get("result_expires_at").is_none());
    }

    /// A serial nobody revoked must say only that - and this table is the
    /// reason the assertion is exact rather than a spot check.
    ///
    /// `agent_certificates` holds **every** certificate ever issued, not only
    /// the revoked ones. A field added here later would be served for rows that
    /// exist and not for rows that do not, and the difference would answer "is
    /// this one of yours" to an unauthenticated caller. A new field fails this
    /// test, which is the point.
    #[test]
    fn an_unlisted_serial_says_only_that() {
        let body = serde_json::to_value(super::CertificateRevocationStatus::from_row(
            "7F11".to_owned(),
            None,
        ))
        .expect("the body serialises");
        let obj = body.as_object().expect("an object");
        let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            ["revoked", "serial", "status"],
            "the not_listed answer grew a field; a field that appears only for \
             serials we issued is an oracle for which serials we issued"
        );
        assert_eq!(body["status"], "not_listed");
        assert_eq!(body["revoked"].as_bool(), Some(false));
    }

    /// And a revoked one says when, why, and until when.
    #[test]
    fn a_revoked_serial_says_when_and_why() {
        let revoked_at =
            chrono::DateTime::from_timestamp(1_757_000_000, 0).expect("a representable instant");
        let body = serde_json::to_value(super::CertificateRevocationStatus::from_row(
            "7F112233".to_owned(),
            Some(super::RevokedCertificateRow {
                reason: occam_shared::RevocationReason::AdminRevoked.to_string(),
                revoked_at,
                not_after: revoked_at + chrono::Duration::seconds(14_400),
            }),
        ))
        .expect("the body serialises");
        assert_eq!(body["serial"], "7F112233");
        assert_eq!(body["status"], "revoked");
        assert_eq!(body["revoked"].as_bool(), Some(true));
        assert_eq!(body["reason"], "admin_revoked");
        assert!(body["revoked_at"].is_string());
        assert!(body["expires_at"].is_string());
    }

    /// The two public lookups speak one vocabulary.
    ///
    /// They are two endpoints about two objects, and a Relying Party writing
    /// one client for both must not find `revoked` / `not_listed` on one and
    /// something else on the other. Sharing `RevocationVerdict` is what makes
    /// that true; this asserts it stays shared rather than being copied.
    #[test]
    fn both_public_lookups_use_the_same_two_words() {
        let jti = serde_json::to_value(RevocationStatus::from_row(Uuid::nil(), None)).unwrap();
        let cert = serde_json::to_value(super::CertificateRevocationStatus::from_row(
            "01".into(),
            None,
        ))
        .unwrap();
        assert_eq!(jti["status"], cert["status"]);
        assert_eq!(jti["revoked"], cert["revoked"]);
    }

    /// Serial parsing: the padded, the colon-separated and the bare spellings
    /// are one question.
    ///
    /// The one-in-128 case is the reason. A serial whose leading octet is zero
    /// is encoded in nineteen octets, printed by OpenSSL without the `00`, and
    /// stored that way - while a caller who knows serials are "twenty bytes"
    /// will happily send the padded form. Both must find the row.
    #[test]
    fn a_serial_is_the_same_question_however_it_is_spelled() {
        use crate::rest::{serial_from_hex, serial_to_hex};

        let canonical = serial_from_hex("7F112233").expect("bare hex");
        assert_eq!(serial_to_hex(&canonical), "7F112233");

        for spelling in [
            "7f112233",
            "0x7F112233",
            "7F:11:22:33",
            "  7F112233  ",
            "000000007F112233",
        ] {
            assert_eq!(
                serial_from_hex(spelling).as_deref(),
                Some(canonical.as_slice()),
                "{spelling:?} is the same serial"
            );
        }
    }

    /// And what is refused. An all-zero serial is not a legal serial, an odd
    /// digit count is a truncated paste, and anything over twenty octets is
    /// not something this PKI could have issued - none of which should reach
    /// the database as a query.
    #[test]
    fn a_serial_that_could_not_have_been_issued_is_refused() {
        use crate::rest::serial_from_hex;
        for bad in [
            "",
            "0",
            "7F1",
            "zz",
            "00",
            "0000000000000000000000000000000000000000",
            // Twenty-one octets.
            "7F112233445566778899AABBCCDDEEFF0011223344",
        ] {
            assert!(
                serial_from_hex(bad).is_none(),
                "{bad:?} must not become a lookup"
            );
        }
        // Twenty octets exactly is the limit and is accepted.
        assert!(serial_from_hex("7F112233445566778899AABBCCDDEEFF00112233").is_some());
    }

    #[test]
    fn the_boolean_and_the_name_cannot_disagree() {
        for v in [RevocationVerdict::Revoked, RevocationVerdict::NotListed] {
            match v {
                RevocationVerdict::Revoked => assert!(v.is_revoked()),
                RevocationVerdict::NotListed => assert!(!v.is_revoked()),
            }
        }
    }
}

#[cfg(test)]
mod stream_tests {
    //! The stream's wire format and its scoping, without a database.
    //!
    //! The byte vector is the contract with the agent and the dashboard. It
    //! is written once, in [`FIXTURE`], which `revocation_watcher.rs`'s tests
    //! and `useRevocationStream.test.ts` parse too. No suite computes it from
    //! another's code.

    use super::{
        hello, resume_point, sse_response, Feed, FrameStream, RevocationFrame, StreamScope,
        MAX_RESUME_SECS,
    };
    use crate::middleware::auth::{ActorKind, AuthIdentity};
    use axum::http::HeaderMap;
    use chrono::{DateTime, TimeDelta, Utc};
    use tokio::sync::mpsc;
    use uuid::Uuid;

    const TENANT: Uuid = Uuid::from_u128(0xA0);
    const OTHER_TENANT: Uuid = Uuid::from_u128(0xB0);
    const ENCLAVE: Uuid = Uuid::from_u128(0x1111_1111_2222_4333_8444_5555_5555_5555);
    const NEIGHBOUR: Uuid = Uuid::from_u128(0x2222);

    /// Exactly what one connection that carried one revocation puts on the
    /// wire, written out by hand in the one file the agent's and the
    /// dashboard's tests read too.
    const FIXTURE: &str = include_str!("../../../shared/tests/fixtures/revocation_stream.json");

    fn fixture() -> serde_json::Value {
        serde_json::from_str(FIXTURE).expect("the fixture is JSON")
    }

    fn at(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(secs, 0).expect("a representable instant")
    }

    fn frame(tenant_id: Uuid, enclave_id: Uuid, secs: i64) -> RevocationFrame {
        RevocationFrame {
            enclave_id,
            reason: "tcb_revoked".to_owned(),
            revoked_at: at(secs),
            tenant_id,
        }
    }

    fn agent(tenant_id: Uuid, enclave_id: Uuid) -> AuthIdentity {
        AuthIdentity {
            tenant_id,
            actor: ActorKind::Agent { enclave_id },
            is_admin: false,
        }
    }

    fn person(tenant_id: Uuid, is_admin: bool) -> AuthIdentity {
        AuthIdentity {
            tenant_id,
            actor: ActorKind::Human {
                subject: "operator".to_owned(),
                client: false,
            },
            is_admin,
        }
    }

    async fn body_of(events: Vec<String>) -> (HeaderMap, String) {
        let (tx, rx) = mpsc::channel(8);
        for e in events {
            tx.try_send(e).expect("room in the queue");
        }
        drop(tx);
        let response = sse_response(FrameStream::new(rx));
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 16)
            .await
            .expect("a finite stream ends");
        (headers, String::from_utf8(bytes.to_vec()).expect("UTF-8"))
    }

    #[tokio::test]
    async fn a_revocation_goes_on_the_wire_exactly_as_the_agent_parses_it() {
        let v = fixture();
        let enclave: Uuid = v["frame"]["data"]["enclave_id"]
            .as_str()
            .expect("a string")
            .parse()
            .expect("a UUID");
        let secs = v["frame"]["revoked_at_unix_secs"]
            .as_i64()
            .expect("an integer");
        let mut f = frame(TENANT, enclave, secs);
        v["frame"]["data"]["reason"]
            .as_str()
            .expect("a string")
            .clone_into(&mut f.reason);
        let (_, body) = body_of(vec![hello(), f.to_wire()]).await;
        assert_eq!(body, v["wire"].as_str().expect("a string"));
    }

    /// A silent stream says `: keep-alive` every [`KEEP_ALIVE_INTERVAL`],
    /// and a frame starts the interval again: what axum's `KeepAliveStream`
    /// did before the stream was written here (axum 0.8, 2026-11-27).
    #[tokio::test(start_paused = true)]
    async fn a_silent_stream_keeps_alive_and_a_frame_resets_the_interval() {
        use futures_core::Stream as _;
        use std::time::Duration;
        use occam_shared::revocation_stream::{encode_keep_alive, KEEP_ALIVE_INTERVAL};
        async fn next(
            stream: &mut std::pin::Pin<&mut FrameStream>,
        ) -> Option<Result<axum::body::Bytes, std::convert::Infallible>> {
            std::future::poll_fn(|cx| stream.as_mut().poll_next(cx)).await
        }
        let (tx, rx) = mpsc::channel(8);
        let mut stream = std::pin::pin!(FrameStream::new(rx));
        let start = tokio::time::Instant::now();
        tx.send(hello()).await.expect("queued");
        let first = next(&mut stream).await.expect("a frame").expect("bytes");
        assert_eq!(first, hello().as_bytes());
        let keep = next(&mut stream).await.expect("a frame").expect("bytes");
        assert_eq!(keep, encode_keep_alive().as_bytes());
        assert_eq!(start.elapsed(), KEEP_ALIVE_INTERVAL);
        tokio::time::sleep(Duration::from_secs(5)).await;
        let f = frame(TENANT, ENCLAVE, 1_757_000_000);
        tx.send(f.to_wire()).await.expect("queued");
        let got = next(&mut stream).await.expect("a frame").expect("bytes");
        assert_eq!(got, f.to_wire().as_bytes());
        let keep = next(&mut stream).await.expect("a frame").expect("bytes");
        assert_eq!(keep, encode_keep_alive().as_bytes());
        assert_eq!(start.elapsed(), KEEP_ALIVE_INTERVAL * 2 + Duration::from_secs(5));
        drop(tx);
        assert!(next(&mut stream).await.is_none(), "the stream ends with its queue");
    }

    #[tokio::test]
    async fn the_response_is_unbuffered_and_uncached_through_a_proxy() {
        let (headers, _) = body_of(vec![hello()]).await;
        assert_eq!(headers["content-type"], "text/event-stream");
        assert_eq!(headers["cache-control"], "no-cache");
        // Without this, ingress-nginx (the ingress until 2026-11-03) held
        // every frame in its buffer.
        assert_eq!(headers["x-accel-buffering"], "no");
    }

    #[test]
    fn the_frame_never_names_the_tenant() {
        let json: serde_json::Value =
            serde_json::from_str(&frame(TENANT, ENCLAVE, 0).data().to_json()).unwrap();
        let mut keys: Vec<&str> = json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, ["enclave_id", "reason", "revoked_at"]);
    }

    #[test]
    fn an_agent_hears_only_its_own_enclave() {
        let scope = StreamScope::of(&agent(TENANT, ENCLAVE));
        assert!(scope.admits(&frame(TENANT, ENCLAVE, 0)));
        assert!(!scope.admits(&frame(TENANT, NEIGHBOUR, 0)));
        assert!(!scope.admits(&frame(OTHER_TENANT, ENCLAVE, 0)));
    }

    #[test]
    fn a_person_hears_the_tenant_and_no_other_even_as_an_admin() {
        for is_admin in [false, true] {
            let scope = StreamScope::of(&person(TENANT, is_admin));
            assert!(scope.admits(&frame(TENANT, ENCLAVE, 0)));
            assert!(scope.admits(&frame(TENANT, NEIGHBOUR, 0)));
            assert!(!scope.admits(&frame(OTHER_TENANT, ENCLAVE, 0)));
        }
    }

    #[test]
    fn the_feed_sends_each_enclave_once_across_both_sources() {
        let mut feed = Feed::new(StreamScope::Tenant(TENANT), at(1_000));
        // Live first, then the same revocation from the durable feed.
        assert!(feed.admit(frame(TENANT, ENCLAVE, 1_001)).is_some());
        let sent = feed.accept_rows(vec![
            frame(TENANT, ENCLAVE, 1_000),
            frame(TENANT, NEIGHBOUR, 1_002),
            frame(OTHER_TENANT, Uuid::from_u128(9), 1_003),
        ]);
        assert_eq!(sent, vec![frame(TENANT, NEIGHBOUR, 1_002)]);
    }

    #[test]
    fn the_cursor_follows_the_database_and_reads_back_the_slack() {
        let mut feed = Feed::new(StreamScope::Tenant(TENANT), at(1_000));
        assert_eq!(feed.poll_since(), at(1_000 - super::REPLAY_SLACK_SECS));
        // A live event does not move it: another clock.
        feed.admit(frame(TENANT, ENCLAVE, 5_000));
        assert_eq!(feed.poll_since(), at(1_000 - super::REPLAY_SLACK_SECS));
        feed.accept_rows(vec![frame(TENANT, NEIGHBOUR, 1_500)]);
        assert_eq!(feed.poll_since(), at(1_500 - super::REPLAY_SLACK_SECS));
        // An empty or older batch never moves it back.
        feed.accept_rows(vec![frame(TENANT, Uuid::from_u128(7), 1_200)]);
        assert_eq!(feed.poll_since(), at(1_500 - super::REPLAY_SLACK_SECS));
    }

    /// More than a page of revocations inside the slack: the next poll must
    /// read after the page, not the same page again.
    #[test]
    fn a_full_page_moves_the_next_poll_past_it() {
        let mut feed = Feed::new(StreamScope::Tenant(TENANT), at(1_000));
        let page: Vec<_> = (0..super::POLL_LIMIT)
            .map(|i| frame(TENANT, Uuid::from_u128(1_000 + u128::try_from(i).unwrap()), 1_001))
            .collect();
        feed.accept_rows(page);
        assert_eq!(feed.poll_since(), at(1_001) - chrono::TimeDelta::microseconds(1));
        // A short page ends the draining, and the slack is back.
        feed.accept_rows(vec![frame(TENANT, NEIGHBOUR, 1_002)]);
        assert_eq!(feed.poll_since(), at(1_002 - super::REPLAY_SLACK_SECS));
    }

    /// The question asked of an agent's connection for a CA compromise
    /// (2026-10-07) is the one the partial index answers - `revoked_by` by
    /// the prefix the rotation writes - for its own enclave only, and spares
    /// an agent already enrolled again.
    ///
    /// To watch it fail: drop the `NOT EXISTS` clause from
    /// `COMPROMISE_SINCE`.
    #[test]
    fn the_compromise_query_is_the_indexed_one_and_spares_an_agent_enrolled_again() {
        let sql = super::COMPROMISE_SINCE;
        let prefix = occam_shared::ca_rotation::COMPROMISE_REVOKED_BY_PREFIX;
        assert!(sql.contains(&format!("AND c.revoked_by LIKE '{prefix}%' ")), "{sql}");
        let schema = occam_shared::schema_fixture::SCHEMA;
        let flat = schema.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            flat.contains(&format!(
                "CREATE INDEX idx_agent_certificates_compromise ON agent_certificates USING btree (enclave_id, revoked_at) WHERE (revoked_by ~~ '{prefix}%'::text);"
            )),
            "the partial index the poll relies on is not the schema's"
        );
        assert!(sql.contains("WHERE c.enclave_id = $3 AND c.tenant_id = $2 AND c.revoked_at > $1 "), "{sql}");
        assert!(
            sql.contains("AND NOT EXISTS (SELECT 1 FROM agent_certificates n WHERE n.enclave_id = c.enclave_id AND n.issued_at > c.revoked_at AND n.revoked_at IS NULL) "),
            "{sql}"
        );
        assert!(occam_shared::schema_fixture::granted(schema, "occam_api_gw", "agent_certificates").contains("SELECT"));
    }

    /// Only an agent's connection asks: a tenant's subscriber is answered
    /// nothing without a query - here a database that does not answer, which
    /// the agent's connection reaches and the tenant's never does.
    ///
    /// To watch it fail: ask for every scope in `fetch_compromise_since`.
    #[tokio::test]
    async fn only_an_agents_connection_asks_for_a_compromise() {
        let unreachable = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(250))
            .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
            .expect("a connection string that is never reached");
        let tenant = super::fetch_compromise_since(&unreachable, StreamScope::Tenant(TENANT), at(0)).await;
        assert!(matches!(tenant, Ok(None)), "a tenant's subscriber asked for a compromise: {tenant:?}");
        let own = StreamScope::of(&agent(TENANT, ENCLAVE));
        let asked = super::fetch_compromise_since(&unreachable, own, at(0)).await;
        assert!(asked.is_err(), "an agent's connection did not ask: {asked:?}");
        // And a failed read sends nothing, and leaves the connection open.
        let mut feed = Feed::new(own, at(0));
        assert!(super::compromise_frame(&unreachable, &mut feed, at(0)).await.is_none());
    }

    #[test]
    fn an_agent_connection_ends_on_its_own_revocation() {
        let feed = Feed::new(StreamScope::of(&agent(TENANT, ENCLAVE)), at(0));
        assert!(feed.is_final(&frame(TENANT, ENCLAVE, 0)));
        let tenant_feed = Feed::new(StreamScope::Tenant(TENANT), at(0));
        assert!(!tenant_feed.is_final(&frame(TENANT, ENCLAVE, 0)));
    }

    fn last_event_id(value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("last-event-id", value.parse().unwrap());
        h
    }

    #[test]
    fn last_event_id_resumes_within_the_bound_and_nowhere_else() {
        let now = at(1_757_000_000);
        let ten_min_ago = now - TimeDelta::minutes(10);
        let id = ten_min_ago.timestamp_micros().to_string();
        assert_eq!(resume_point(&last_event_id(&id), now), ten_min_ago);
        // Absent, garbage: now.
        assert_eq!(resume_point(&HeaderMap::new(), now), now);
        assert_eq!(resume_point(&last_event_id("not-a-number"), now), now);
        // From the future: now.
        let ahead = (now + TimeDelta::hours(1)).timestamp_micros().to_string();
        assert_eq!(resume_point(&last_event_id(&ahead), now), now);
        // `0`, or anything older than the bound: the bound.
        assert_eq!(
            resume_point(&last_event_id("0"), now),
            now - TimeDelta::seconds(MAX_RESUME_SECS)
        );
    }

    #[test]
    fn the_id_a_frame_carries_is_the_one_resume_reads() {
        let now = at(1_757_000_600);
        let f = frame(TENANT, ENCLAVE, 1_757_000_000);
        assert_eq!(resume_point(&last_event_id(&f.event_id()), now), f.revoked_at);
    }
}

/// The CA compromise frame against a real PostgreSQL (2026-10-07): the query
/// an agent's connection asks at every poll, run as a role holding the
/// schema's grants and nothing else, over the rows a compromise rotation
/// writes - and the partial index it is meant to use, created from the
/// schema's own statement.
///
/// ```sh
/// OCCAM_TEST_DATABASE_URL=postgres://postgres:PASSWORD@localhost:5432/occam \
///     cargo test -p occam-api-gw --bins -- --ignored revocations::pg_integration
/// ```
#[cfg(test)]
mod pg_integration {
    use super::{fetch_compromise_since, StreamScope};
    use chrono::{DateTime, Duration, Utc};
    use sqlx::postgres::PgPoolOptions;
    use uuid::Uuid;

    const SCHEMA_SQL: &str = occam_shared::schema_fixture::SCHEMA;

    /// The four tables, whose grants to api-gw's role the role under test
    /// holds.
    const TABLES: [&str; 4] = ["tenants", "policies", "enclaves", "agent_certificates"];

    /// A table, its keys and its indexes (the partial index the poll relies
    /// on among them), as the migration writes them.
    fn create_table(name: &str) -> Vec<String> {
        occam_shared::schema_fixture::table_ddl(SCHEMA_SQL, name)
    }

    async fn run(pool: &sqlx::PgPool, sql: &str) {
        sqlx::query(sqlx::AssertSqlSafe(sql)).execute(pool).await.unwrap_or_else(|e| panic!("{sql}: {e}"));
    }

    /// One connection whose `search_path` is the scratch schema, and whose
    /// role is `role` when one is given.
    async fn pool_in(url: &str, schema: &str, role: Option<&str>) -> sqlx::PgPool {
        let schema = schema.to_owned();
        let role = role.map(str::to_owned);
        PgPoolOptions::new()
            .max_connections(1)
            .after_connect(move |conn, _meta| {
                let schema = schema.clone();
                let role = role.clone();
                Box::pin(async move {
                    sqlx::query(sqlx::AssertSqlSafe(format!("SET search_path TO {schema}, public")))
                        .execute(&mut *conn)
                        .await?;
                    if let Some(role) = role {
                        sqlx::query(sqlx::AssertSqlSafe(format!("SET ROLE {role}"))).execute(&mut *conn).await?;
                    }
                    Ok(())
                })
            })
            .connect(url)
            .await
            .expect("the database accepts a connection")
    }

    /// An enclave of `tenant`.
    async fn an_enclave(admin: &sqlx::PgPool, tenant: Uuid, node: &str) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO enclaves (tenant_id, node_id, region, tee_type) \
             VALUES ($1, $2, 'eu-west-gra', 'SEV_SNP') RETURNING id",
        )
        .bind(tenant)
        .bind(node)
        .fetch_one(admin)
        .await
        .expect("the enclave row")
    }

    /// A certificate of `enclave`, issued at `issued`, revoked at `revoked`
    /// by `by` when given.
    async fn a_certificate(
        admin: &sqlx::PgPool,
        (tenant, enclave, serial): (Uuid, Uuid, u8),
        issued: DateTime<Utc>,
        revoked: Option<(DateTime<Utc>, &str, &str)>,
    ) {
        sqlx::query(
            "INSERT INTO agent_certificates (serial, enclave_id, tenant_id, region, subject_dn, \
             not_before, not_after, issued_at, revoked_at, revoke_reason, revoked_by) \
             VALUES ($1, $2, $3, 'eu-west-gra', 'CN=test', $4, $5, $4, $6, $7, $8)",
        )
        .bind(vec![serial])
        .bind(enclave)
        .bind(tenant)
        .bind(issued)
        .bind(issued + Duration::hours(4))
        .bind(revoked.map(|(at, _, _)| at))
        .bind(revoked.map(|(_, reason, _)| reason))
        .bind(revoked.map(|(_, _, by)| by))
        .execute(admin)
        .await
        .expect("the certificate row");
    }

    /// The compromise of 2026-10-07's design: an agent connected to its
    /// stream hears that its enclave's certificates were revoked, its
    /// neighbour hears its own, a certificate superseded at renewal and
    /// another tenant are no compromise, a later poll hears nothing, and an
    /// agent enrolled again under the new CA is not told twice. Run as a role
    /// holding the schema's grants, with the schema's partial index.
    ///
    /// To watch it fail: drop the `NOT EXISTS` clause from
    /// `COMPROMISE_SINCE`.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL superuser: set OCCAM_TEST_DATABASE_URL"]
    async fn an_agent_hears_the_compromise_of_its_certificates_once() {
        let url = std::env::var("OCCAM_TEST_DATABASE_URL")
            .expect("OCCAM_TEST_DATABASE_URL: this test was asked for and has no database");
        let scratch = format!("occam_ca_frame_it_{}", Uuid::new_v4().simple());
        let bootstrap = PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connects");
        run(&bootstrap, &format!("CREATE SCHEMA {scratch}")).await;
        bootstrap.close().await;

        let admin = pool_in(&url, &scratch, None).await;
        let current: String = sqlx::query_scalar("SELECT current_schema()")
            .fetch_one(&admin)
            .await
            .expect("current_schema()");
        assert_eq!(current, scratch, "search_path did not take; refusing to apply DDL");
        for table in TABLES {
            for statement in create_table(table) {
                run(&admin, &statement).await;
            }
        }
        run(&admin, &format!("CREATE ROLE {scratch} NOLOGIN")).await;
        run(&admin, &format!("GRANT USAGE ON SCHEMA {scratch} TO {scratch}")).await;
        for grant in occam_shared::schema_fixture::grant_statements(SCHEMA_SQL, "occam_api_gw", &TABLES, &scratch) {
            run(&admin, &grant).await;
        }
        let (tenant, other) = (Uuid::new_v4(), Uuid::new_v4());
        for t in [tenant, other] {
            run(&admin, &format!(
                "INSERT INTO tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref) \
                 VALUES ('{t}', 'frame-{t}', 'eu-west-gra', 'E-{t}', 'P-{t}')"
            ))
            .await;
        }
        let own = an_enclave(&admin, tenant, "node-own").await;
        let neighbour = an_enclave(&admin, tenant, "node-neighbour").await;
        let foreign = an_enclave(&admin, other, "node-foreign").await;
        let compromise = Utc::now() - Duration::seconds(5);
        let issued = compromise - Duration::hours(1);
        let by = occam_shared::ca_rotation::revoked_by("ops-1");
        let revoked = Some((compromise, "admin_revoked", by.as_str()));
        a_certificate(&admin, (tenant, own, 0x01), issued, revoked).await;
        a_certificate(&admin, (tenant, neighbour, 0x02), issued, revoked).await;
        a_certificate(&admin, (other, foreign, 0x03), issued, revoked).await;
        a_certificate(&admin, (tenant, own, 0x04), issued, Some((compromise, "superseded", "test"))).await;

        let app = pool_in(&url, &scratch, Some(&scratch)).await;
        let outcome = async {
            let agent = |tenant_id, enclave_id| StreamScope::Enclave { tenant_id, enclave_id };
            let before = compromise - Duration::seconds(10);
            let heard = fetch_compromise_since(&app, agent(tenant, own), before).await?;
            let frame = heard.ok_or("the agent heard nothing")?;
            if (frame.enclave_id, frame.reason.as_str(), frame.tenant_id) != (own, "admin_revoked", tenant) {
                return Err(format!("the agent heard {frame:?}").into());
            }
            if (frame.revoked_at - compromise).num_milliseconds().abs() > 1 {
                return Err(format!("the frame names {} for {compromise}", frame.revoked_at).into());
            }
            let theirs = fetch_compromise_since(&app, agent(tenant, neighbour), before).await?;
            if theirs.map(|f| f.enclave_id) != Some(neighbour) {
                return Err("the neighbour did not hear its own".into());
            }
            if fetch_compromise_since(&app, agent(other, own), before).await?.is_some() {
                return Err("another tenant's scope heard this tenant's enclave".into());
            }
            if fetch_compromise_since(&app, agent(tenant, own), compromise + Duration::seconds(1)).await?.is_some() {
                return Err("a poll after the compromise heard it again".into());
            }
            // Enrolled again, under the new CA: a live certificate issued after.
            a_certificate(&admin, (tenant, own, 0x05), compromise + Duration::seconds(2), None).await;
            if fetch_compromise_since(&app, agent(tenant, own), before).await?.is_some() {
                return Err("an agent enrolled again was told again".into());
            }
            if fetch_compromise_since(&app, StreamScope::Tenant(tenant), before).await?.is_some() {
                return Err("a tenant's subscriber was answered a compromise".into());
            }
            Ok::<(), Box<dyn std::error::Error>>(())
        }
        .await;
        app.close().await;
        run(&admin, &format!("DROP SCHEMA {scratch} CASCADE")).await;
        run(&admin, &format!("DROP OWNED BY {scratch}")).await;
        run(&admin, &format!("DROP ROLE {scratch}")).await;
        if let Err(e) = outcome {
            panic!("{e}");
        }
    }
}

/// F-EMPTYLIST: a database that does not answer is a 503, not an empty list
/// of revocations, which reads as "nothing revoked".
#[cfg(test)]
mod read_failure_tests {
    use super::list_revocations;
    use crate::middleware::tenant_ctx::TenantCtx;
    use crate::rest::collateral_endpoints::tests::{admin, assert_unavailable, without_database};
    use crate::rest::scope::PageFilter;
    use axum::extract::{Query, State};
    use axum::response::IntoResponse as _;

    /// To watch it fail: put `.unwrap_or_default()` back on the read.
    #[tokio::test]
    async fn the_revocations_are_unavailable_when_the_database_does_not_answer() {
        let response = list_revocations(
            State(without_database()),
            Some(axum::Extension(TenantCtx { tenant_id: uuid::Uuid::nil() })),
            Some(axum::Extension(admin())),
            Query(PageFilter { tenant_id: None, limit: None, offset: 0 }),
        )
        .await
        .into_response();
        assert_unavailable(response).await;
    }
}

/// M-5 (audit of 2026-10-28): the streams one replica holds are bounded per
/// tenant, per enclave and in all, and a stream ends when its credential
/// expires or after its maximum lifetime.
#[cfg(test)]
mod stream_bound_tests {
    use super::{
        revocation_stream, stream_lifetime, StreamLimits, StreamScope, StreamSlots, MAX_STREAM_LIFETIME,
        STREAM_LIMITS, STREAM_RETRY_AFTER_SECS,
    };
    use crate::middleware::auth::{ActorKind, AuthIdentity, CredentialExpiry};
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::Extension;
    use chrono::{TimeDelta, Utc};
    use std::sync::Arc;
    use std::time::Duration;
    use uuid::Uuid;

    const TENANT: Uuid = Uuid::from_u128(0xA5);
    const ENCLAVE: Uuid = Uuid::from_u128(0xE5);

    fn small() -> Arc<StreamSlots> {
        Arc::new(StreamSlots::with_limits(StreamLimits {
            global: 4,
            per_tenant: 2,
            per_enclave: 1,
            per_tenant_agents: 3,
        }))
    }

    #[test]
    fn the_limits_in_force_are_the_documented_ones() {
        assert_eq!(
            STREAM_LIMITS,
            StreamLimits { global: 512, per_tenant: 16, per_enclave: 4, per_tenant_agents: 256 }
        );
        assert_eq!(MAX_STREAM_LIFETIME, Duration::from_secs(900));
        assert_eq!(STREAM_RETRY_AFTER_SECS, 30);
    }

    #[test]
    fn a_tenant_an_enclave_and_the_replica_each_have_their_bound() {
        let slots = small();
        let tenant = StreamScope::Tenant(TENANT);
        let enclave = StreamScope::Enclave { tenant_id: TENANT, enclave_id: ENCLAVE };
        let a = slots.try_open(tenant).expect("the first of a tenant");
        let b = slots.try_open(tenant).expect("the second of a tenant");
        assert!(slots.try_open(tenant).is_none(), "a third of a tenant at 2");
        // An agent's stream is not counted against its tenant's.
        let e = slots.try_open(enclave).expect("an enclave's, beside its tenant's two");
        // Refused by its own bound: three are open, the replica holds four.
        assert!(slots.try_open(enclave).is_none(), "a second of an enclave at 1");
        assert_eq!(slots.open(), 3);
        let c = slots.try_open(StreamScope::Tenant(Uuid::from_u128(0xB5))).expect("another tenant's first");
        // The replica is full: a third tenant's first is refused too.
        assert!(slots.try_open(StreamScope::Tenant(Uuid::from_u128(0xC5))).is_none(), "beyond the global bound");
        drop((a, c));
        assert_eq!(slots.open(), 2);
        let again = slots.try_open(tenant).expect("a slot given back is usable again");
        drop((b, e, again));
        assert_eq!(slots.open(), 0);
        assert!(slots.try_open(enclave).is_some(), "the enclave's slot was not given back");
    }

    /// S-LOW1212 (F-bf6e8f6fd0 of the audit of 2026-12-12): one tenant's
    /// agents together hold at most `per_tenant_agents` streams, so another
    /// tenant's agent still gets one; a slot given back counts again.
    #[test]
    fn one_tenants_agents_cannot_take_every_stream_of_the_replica() {
        let slots = Arc::new(StreamSlots::with_limits(StreamLimits {
            global: 8,
            per_tenant: 2,
            per_enclave: 4,
            per_tenant_agents: 3,
        }));
        let fleet: Vec<_> = (1..=3_u128)
            .map(|e| {
                slots
                    .try_open(StreamScope::Enclave { tenant_id: TENANT, enclave_id: Uuid::from_u128(e) })
                    .expect("within the tenant's share")
            })
            .collect();
        assert!(
            slots.try_open(StreamScope::Enclave { tenant_id: TENANT, enclave_id: Uuid::from_u128(4) }).is_none(),
            "a fourth enclave of the same tenant beyond its share"
        );
        let other = slots
            .try_open(StreamScope::Enclave { tenant_id: Uuid::from_u128(0xB5), enclave_id: Uuid::from_u128(5) })
            .expect("another tenant's agent");
        drop(fleet);
        assert_eq!(slots.open(), 1);
        let again = slots
            .try_open(StreamScope::Enclave { tenant_id: TENANT, enclave_id: Uuid::from_u128(4) })
            .expect("the tenant's slots were given back");
        drop((other, again));
        assert_eq!(slots.open(), 0);
    }

    #[test]
    fn a_stream_lives_until_its_credential_expires_or_its_lifetime_ends() {
        let now = Utc::now();
        assert_eq!(stream_lifetime(now, None), MAX_STREAM_LIFETIME);
        assert_eq!(
            stream_lifetime(now, Some(CredentialExpiry(now + TimeDelta::seconds(60)))),
            Duration::from_secs(60)
        );
        assert_eq!(stream_lifetime(now, Some(CredentialExpiry(now - TimeDelta::seconds(1)))), Duration::ZERO);
        assert_eq!(
            stream_lifetime(now, Some(CredentialExpiry(now + TimeDelta::days(1)))),
            MAX_STREAM_LIFETIME
        );
    }

    /// The task behind a stream ends at its lifetime, although the client is
    /// still reading and nothing was revoked.
    #[tokio::test]
    async fn the_task_ends_at_the_streams_lifetime() {
        let state = crate::rest::collateral_endpoints::tests::without_database();
        let mut live = state.revocation_tx.subscribe();
        let mut feed = super::Feed::new(StreamScope::Tenant(TENANT), Utc::now());
        let (tx, _rx) = tokio::sync::mpsc::channel(super::STREAM_BUFFER);
        tokio::time::timeout(
            Duration::from_secs(5),
            super::pump(&state.db, &mut live, &mut feed, &tx, Duration::from_millis(50)),
        )
        .await
        .expect("the stream outlived its lifetime");
    }

    /// Through the handler: one stream beyond the bound is a 429 with
    /// `Retry-After`, and the slot of a stream whose client went away is
    /// given back.
    #[tokio::test]
    async fn a_stream_beyond_the_bound_is_429_and_a_closed_one_frees_its_slot() {
        let mut state = crate::rest::collateral_endpoints::tests::without_database();
        state.revocation_streams = small();
        let agent = AuthIdentity {
            tenant_id: TENANT,
            actor: ActorKind::Agent { enclave_id: ENCLAVE },
            is_admin: false,
        };
        let open = |state: crate::AppState| {
            revocation_stream(State(state), Extension(agent.clone()), None, HeaderMap::new())
        };
        let first = open(state.clone()).await;
        assert_eq!(first.status(), StatusCode::OK);
        let refused = open(state.clone()).await;
        assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            refused.headers().get(axum::http::header::RETRY_AFTER).and_then(|v| v.to_str().ok()),
            Some("30")
        );
        drop(first);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while state.revocation_streams.open() > 0 {
            assert!(tokio::time::Instant::now() < deadline, "the closed stream kept its slot");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(open(state).await.status(), StatusCode::OK);
    }

    /// Through the handler: a stream opened by a credential that has
    /// expired ends at once, its body read to its end.
    #[tokio::test]
    async fn a_stream_opened_with_an_expired_credential_ends_at_once() {
        let state = crate::rest::collateral_endpoints::tests::without_database();
        // Held open: a broadcast channel whose last sender went would end
        // the stream by itself, whatever its lifetime.
        let _live = state.revocation_tx.clone();
        let person = AuthIdentity {
            tenant_id: TENANT,
            actor: ActorKind::Human { subject: "m5".to_owned(), client: false },
            is_admin: false,
        };
        let expired = CredentialExpiry(Utc::now() - TimeDelta::seconds(1));
        let response =
            revocation_stream(State(state), Extension(person), Some(Extension(expired)), HeaderMap::new()).await;
        assert_eq!(response.status(), StatusCode::OK);
        tokio::time::timeout(Duration::from_secs(5), axum::body::to_bytes(response.into_body(), 1 << 16))
            .await
            .expect("the stream outlived the credential that opened it")
            .expect("the body reads");
    }

    /// Through `build_router`: the authentication layer hands the bearer's
    /// `exp` to the stream, which ends when it passes. On the agent path,
    /// which reads a bearer too and has no tenant context to ask a database.
    #[tokio::test]
    async fn a_bearer_stream_ends_when_its_token_expires() {
        use tower::ServiceExt as _;
        let mut state = crate::rest::collateral_endpoints::tests::without_database();
        crate::middleware::auth::test_keycloak::serve(&mut state).await;
        let token = crate::middleware::auth::test_keycloak::token(TENANT, "m5-stream", 2);
        // Held open, as above.
        let _live = state.revocation_tx.clone();
        let mut request = axum::http::Request::builder()
            .uri("/v1/events/revocations")
            .header("authorization", format!("Bearer {token}"))
            .body(axum::body::Body::empty())
            .expect("request builds");
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from(([192, 0, 2, 207], 40_007))));
        // An agent route refuses a bearer since the Fable audit of
        // 2026-11-01; this test is about the expiry the layer hands on.
        request.extensions_mut().insert(crate::middleware::auth::AdmitBearerOnAgentRoute);
        let response = crate::build_router(state).oneshot(request).await.expect("the router answers");
        assert_eq!(response.status(), StatusCode::OK);
        tokio::time::timeout(Duration::from_secs(10), axum::body::to_bytes(response.into_body(), 1 << 16))
            .await
            .expect("the stream outlived its token")
            .expect("the body reads");
    }
}
