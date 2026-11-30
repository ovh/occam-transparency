//! Rate limiting middleware.
//!
//! A fixed window per key, in memory, one table per [`LimitClass`]: each
//! replica (each decision-plane guest, each pod) counts what it serves.
//!
//! ## One table per class of route (S-CLIENTIP, 2026-11-07)
//!
//! Until 2026-11-07 every limited route shared ONE table keyed by address,
//! 200 requests a minute: the anonymous public pages (`/demo`,
//! `/transparency`, `/demo/v1/feed`), the enrolment proxy, the agents'
//! routes and `/api/v1`. Behind an ingress whose Service masqueraded the
//! Internet's traffic (Traefik's `externalTrafficPolicy: Cluster`, read on
//! the reference host that day) every client had one address, so one anonymous
//! client reloading `/demo` made every agent's heartbeat answer 429. Now:
//!
//! - [`LimitClass::PublicPage`]: the public pages and the demo feed, by
//!   address, [`LimitClass::budget`] 200;
//! - [`LimitClass::PublicRead`]: the public reads a Relying Party or an
//!   installer makes (`/.well-known/*`, the key set, the revocation lookups,
//!   the firmware, the launch bundle, the agent's package), by address, 600,
//!   where nothing limited them before;
//! - [`LimitClass::Enrolment`]: `/v1/enroll` and its nonce, by address, 200;
//! - [`LimitClass::AgentAddress`] then [`LimitClass::AgentIdentity`]: the
//!   agents' routes, first by address with a budget no node behind one
//!   address reaches (3000: the nodes of one VM host share its address),
//!   then, once [`super::auth`] has named the caller, by its enclave: 120;
//! - [`LimitClass::ApiAddress`] then [`LimitClass::ApiIdentity`]: `/api/v1`,
//!   by address (1200) then by the token's tenant and subject (600).
//!
//! A class's table holds only its own keys: no request of one class spends
//! another's budget. The address limit comes before the authentication, so
//! that a flood is refused before any token is verified or any database read;
//! the identity limit after it, so that callers behind one address do not
//! share one budget. [`by_address`] and [`by_identity`] are the two layers.
//!
//! **SECURITY:** an address limit is the outermost layer of its group (inside
//! the error log only), before any authentication or database work.
//!
//! ## Client IP resolution
//!
//! `X-Forwarded-For` is **trusted only** when the immediate peer (the
//! transport-level connection) is itself a trusted proxy listed in
//! `OCCAM_TRUSTED_PROXIES` (comma-separated CIDR list). In that case the
//! last hop of the XFF chain (i.e. the IP the trusted proxy saw) is used.
//! Otherwise the peer connection IP is used and any XFF header is ignored.
//!
//! When `OCCAM_TRUSTED_PROXIES` is unset, XFF is **never** trusted - this
//! is the fail-safe default that prevents `X-Forwarded-For` spoofing from
//! distributing rate-limit budget across attacker-controlled "client" IPs.
//!
//! ## The key: an IPv4 address, or an IPv6 /64
//!
//! An IPv6 client usually holds a whole /64 (RFC 6177's advice, and what
//! most providers hand out), so keying on the full address gave one client
//! 2^64 buckets. Since 2026-10-28 (audit of that day, P-3) an IPv6 address
//! is keyed by its /64, and an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`)
//! by its IPv4 address. See [`BucketKey`].
//!
//! ## Bounded table, O(1) per request
//!
//! The table holds at most [`MAX_BUCKETS`] keys. Every window lasts
//! [`WINDOW_SECS`], so the buckets expire in the order they were opened: a
//! queue in that order lets each request drop the expired ones from its
//! front, and, the table full of live windows, drop the oldest one to make
//! room. Each request does constant work, amortised, under the lock.
//! Until 2026-10-28 this section said the map was bounded while it was
//! not: at the threshold every request ran a `retain` over the whole map
//! under the global lock (O(n)) and then inserted anyway, live windows
//! included, so the map grew past the bound. Dropping the oldest live
//! window hands its key a fresh budget, which a client with more keys than
//! the table could have taken anyway: the limit that holds against such a
//! client is the ingress's, not this one.
//!
//! ## Lock poisoning
//!
//! If the inner `Mutex` becomes poisoned (a thread panicked while holding
//! it) the middleware **fails closed** - the request is rejected with 503
//! rather than allowed to bypass rate limiting.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Instant;

use axum::extract::{ConnectInfo, Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use tracing::warn;
use uuid::Uuid;

use crate::middleware::auth::{ActorKind, AuthIdentity};

/// The budget of the classes that kept the limit every route had before
/// 2026-11-07: [`LimitClass::PublicPage`] and [`LimitClass::Enrolment`].
const MAX_REQUESTS_PER_WINDOW: u64 = 200;

/// Window duration in seconds.
pub const WINDOW_SECS: u64 = 60;

/// A class of routes, with its own table and budget: see the module's *One
/// table per class of route*.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitClass {
    /// `/demo`, `/transparency`, `/demo/v1/feed`: anonymous, by address.
    PublicPage,
    /// The public reads (`/.well-known/*`, the key set, the revocation
    /// lookups, the firmware, the launch bundle, `/agent/*`): by address.
    PublicRead,
    /// The public enrolment proxy: by address.
    Enrolment,
    /// The agents' routes before authentication: by address.
    AgentAddress,
    /// The agents' routes after authentication: by enclave.
    AgentIdentity,
    /// `/api/v1` before authentication: by address.
    ApiAddress,
    /// `/api/v1` after authentication: by the token's tenant and subject.
    ApiIdentity,
}

impl LimitClass {
    /// Every class, in [`Self::index`] order.
    pub const ALL: [Self; 7] = [
        Self::PublicPage,
        Self::PublicRead,
        Self::Enrolment,
        Self::AgentAddress,
        Self::AgentIdentity,
        Self::ApiAddress,
        Self::ApiIdentity,
    ];

    /// Requests admitted per key and window of [`WINDOW_SECS`].
    #[must_use]
    pub const fn budget(self) -> u64 {
        match self {
            Self::PublicPage | Self::Enrolment => MAX_REQUESTS_PER_WINDOW,
            Self::PublicRead | Self::ApiIdentity => 600,
            Self::AgentAddress => 3000,
            Self::AgentIdentity => 120,
            Self::ApiAddress => 1200,
        }
    }

    /// The class's name in a log line.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PublicPage => "public_page",
            Self::PublicRead => "public_read",
            Self::Enrolment => "enrolment",
            Self::AgentAddress => "agent_address",
            Self::AgentIdentity => "agent_identity",
            Self::ApiAddress => "api_address",
            Self::ApiIdentity => "api_identity",
        }
    }

    /// The class's table in [`LIMITERS`].
    const fn index(self) -> usize {
        match self {
            Self::PublicPage => 0,
            Self::PublicRead => 1,
            Self::Enrolment => 2,
            Self::AgentAddress => 3,
            Self::AgentIdentity => 4,
            Self::ApiAddress => 5,
            Self::ApiIdentity => 6,
        }
    }
}

/// Maximum number of buckets kept in memory: see the module's *Bounded
/// table*.
const MAX_BUCKETS: usize = 10_000;

/// One table per [`LimitClass`], by [`LimitClass::index`], made on first use.
static LIMITERS: [std::sync::OnceLock<Mutex<RateLimiterState>>; LimitClass::ALL.len()] =
    [const { std::sync::OnceLock::new() }; LimitClass::ALL.len()];

/// The keys [`subject_key`] hashes with, drawn once per process: a caller
/// cannot choose a subject that lands in another's bucket without them.
static SUBJECT_HASHER: std::sync::OnceLock<std::collections::hash_map::RandomState> =
    std::sync::OnceLock::new();

/// Trusted-proxy CIDR allow-list, parsed once from `OCCAM_TRUSTED_PROXIES`.
static TRUSTED_PROXIES: std::sync::OnceLock<Vec<TrustedCidr>> = std::sync::OnceLock::new();

/// A trusted-proxy CIDR (IPv4 or IPv6).
#[derive(Debug, Clone, Copy)]
struct TrustedCidr {
    network: IpAddr,
    prefix: u8,
}

impl TrustedCidr {
    fn parse(s: &str) -> Option<Self> {
        let (addr_str, prefix_str) = s.split_once('/')?;
        let network: IpAddr = addr_str.trim().parse().ok()?;
        let prefix: u8 = prefix_str.trim().parse().ok()?;
        match network {
            IpAddr::V4(_) if prefix <= 32 => Some(Self { network, prefix }),
            IpAddr::V6(_) if prefix <= 128 => Some(Self { network, prefix }),
            _ => None,
        }
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(net), IpAddr::V4(addr)) => {
                if self.prefix == 0 {
                    return true;
                }
                let mask: u32 = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                (u32::from(net) & mask) == (u32::from(addr) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(addr)) => {
                if self.prefix == 0 {
                    return true;
                }
                let net_bits = u128::from(net);
                let addr_bits = u128::from(addr);
                let mask: u128 = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                (net_bits & mask) == (addr_bits & mask)
            }
            _ => false,
        }
    }
}

fn trusted_proxies() -> &'static [TrustedCidr] {
    TRUSTED_PROXIES.get_or_init(|| {
        std::env::var("OCCAM_TRUSTED_PROXIES")
            .ok()
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .filter_map(TrustedCidr::parse)
                    .collect()
            })
            .unwrap_or_default()
    })
}

/// Whether `ip` is one of the proxies configured in
/// `OCCAM_TRUSTED_PROXIES`.
///
/// Exposed to the crate because the authentication middleware needs the
/// same decision: the client-certificate headers carry an identity and must only be
/// believed when the immediate peer is a proxy we trust to have written
/// it. Keeping one implementation means the two cannot drift - the
/// original defect was precisely that rate limiting checked the peer and
/// authentication did not.
pub fn is_trusted_proxy(ip: IpAddr) -> bool {
    trusted_proxies().iter().any(|c| c.contains(ip))
}

/// What a bucket is kept for: an IPv4 address, or the /64 an IPv6 address
/// belongs to (P-3); in an identity class, an enclave or a token's subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum BucketKey {
    /// An IPv4 address, or an IPv4-mapped IPv6 one.
    V4(u32),
    /// The first 64 bits of an IPv6 address.
    V6Net(u64),
    /// An enrolled agent's enclave id.
    Enclave(u128),
    /// A bearer token's tenant and subject, hashed by [`subject_key`].
    Subject(u64),
}

/// The bucket of a token's `sub` in its tenant.
fn subject_key(tenant: Uuid, subject: &str) -> BucketKey {
    use std::hash::{BuildHasher, Hash, Hasher};
    let mut hasher = SUBJECT_HASHER
        .get_or_init(std::collections::hash_map::RandomState::new)
        .build_hasher();
    tenant.hash(&mut hasher);
    subject.hash(&mut hasher);
    BucketKey::Subject(hasher.finish())
}

/// The bucket of an authenticated caller: its enclave, or its token's
/// tenant and subject.
fn identity_key(identity: &AuthIdentity) -> BucketKey {
    match &identity.actor {
        ActorKind::Agent { enclave_id } => BucketKey::Enclave(enclave_id.as_u128()),
        ActorKind::Human { subject, .. } => subject_key(identity.tenant_id, subject),
    }
}

impl BucketKey {
    fn of(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::V4(u32::from(v4)),
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or_else(
                // The high half of the address, its /64: the shift leaves
                // 64 bits, so the conversion cannot fail.
                || Self::V6Net(u64::try_from(u128::from(v6) >> 64).unwrap_or(u64::MAX)),
                |v4| Self::V4(u32::from(v4)),
            ),
        }
    }
}

/// Per-key token bucket entry.
struct BucketEntry {
    /// Number of tokens remaining in the current window. The window's start
    /// is the bucket's entry in `RateLimiterState::order`: a bucket is
    /// dropped when its window ends, never reset in place.
    tokens: u64,
}

/// In-memory rate limiter state.
///
/// `order` holds one `(key, window_start)` per bucket, in the order the
/// windows opened, which is the order they expire: the two hold the same
/// keys at every return of [`RateLimiterState::check_at`].
struct RateLimiterState {
    /// Buckets by key.
    buckets: HashMap<BucketKey, BucketEntry>,
    /// The buckets' windows, oldest first.
    order: VecDeque<(BucketKey, Instant)>,
    /// The most buckets kept: [`MAX_BUCKETS`] outside the tests.
    capacity: usize,
    /// Requests admitted per key and window: its class's
    /// [`LimitClass::budget`].
    budget: u64,
}

impl RateLimiterState {
    // Not `const fn`: `HashMap::new` is not const (E0015). It does not need
    // to be - the only caller is the `OnceLock::get_or_init` closure in
    // `rate_limit`, which is a runtime context.
    fn new(budget: u64) -> Self {
        Self::with_capacity_and_budget(MAX_BUCKETS, budget)
    }

    #[cfg(test)]
    fn with_capacity(capacity: usize) -> Self {
        Self::with_capacity_and_budget(capacity, MAX_REQUESTS_PER_WINDOW)
    }

    fn with_capacity_and_budget(capacity: usize, budget: u64) -> Self {
        Self {
            buckets: HashMap::with_capacity(capacity),
            order: VecDeque::with_capacity(capacity),
            capacity: capacity.max(1),
            budget: budget.max(1),
        }
    }

    /// Drop the oldest bucket, `false` when there is none. Every bucket's
    /// window is in `order` once, so the front names a bucket of the table.
    fn evict_oldest(&mut self) -> bool {
        self.order.pop_front().is_some_and(|(key, _)| {
            self.buckets.remove(&key);
            true
        })
    }

    /// [`Self::check`] for `key` at `now`: amortised O(1).
    fn check_at(&mut self, key: BucketKey, now: Instant) -> bool {
        let window = std::time::Duration::from_secs(WINDOW_SECS);

        // The expired windows, from the front of the queue: every window
        // lasts as long, so they are the front.
        while self
            .order
            .front()
            .is_some_and(|&(_, start)| now.duration_since(start) >= window)
        {
            self.evict_oldest();
        }

        if let Some(entry) = self.buckets.get_mut(&key) {
            if entry.tokens > 0 {
                entry.tokens -= 1;
                return true;
            }
            return false;
        }

        // A new key, the table full of live windows: the oldest goes.
        // `evict_oldest` stops the loop on an empty queue, so a table and a
        // queue that disagreed could never hold the lock for ever.
        while self.buckets.len() >= self.capacity && self.evict_oldest() {}
        self.buckets.insert(
            key,
            BucketEntry {
                tokens: self.budget - 1,
            },
        );
        self.order.push_back((key, now));
        true
    }
}

/// The address limit of `class`, a layer: keyed by the client's address
/// ([`extract_client_ip`]). `axum::middleware::from_fn_with_state(class,
/// by_address)`.
pub async fn by_address(State(class): State<LimitClass>, request: Request, next: Next) -> Response {
    let ip = extract_client_ip(&request);
    match refusal(class, BucketKey::of(ip)) {
        None => next.run(request).await,
        Some(refused) => {
            if refused.status() == StatusCode::TOO_MANY_REQUESTS {
                warn!(class = class.name(), client_ip = %ip, "rate limit exceeded");
            }
            refused
        }
    }
}

/// The identity limit of `class`, a layer placed inside an authentication
/// layer: keyed by the [`AuthIdentity`] it set, an enclave or a token's
/// subject, and by the client's address when there is none (a route of the
/// group that does not authenticate).
pub async fn by_identity(State(class): State<LimitClass>, request: Request, next: Next) -> Response {
    let ip = extract_client_ip(&request);
    let identity = request.extensions().get::<AuthIdentity>().cloned();
    let key = identity.as_ref().map_or_else(|| BucketKey::of(ip), identity_key);
    match refusal(class, key) {
        None => next.run(request).await,
        Some(refused) => {
            if refused.status() == StatusCode::TOO_MANY_REQUESTS {
                let who = identity.as_ref().map_or_else(
                    || "none".to_owned(),
                    |i| match &i.actor {
                        ActorKind::Agent { enclave_id } => format!("enclave {enclave_id}"),
                        ActorKind::Human { .. } => format!("a token of tenant {}", i.tenant_id),
                    },
                );
                warn!(class = class.name(), client_ip = %ip, identity = %who, "rate limit exceeded");
            }
            refused
        }
    }
}

/// Spend one request of `key` in `class`'s table: `None` when admitted, else
/// the answer, 429, or 503 when the table's lock is poisoned (fail closed: a
/// thread that panicked inside the limiter must not open it).
fn refusal(class: LimitClass, key: BucketKey) -> Option<Response> {
    let limiter = LIMITERS[class.index()].get_or_init(|| Mutex::new(RateLimiterState::new(class.budget())));
    let allowed = match limiter.lock() {
        Ok(mut state) => state.check_at(key, Instant::now()),
        Err(poisoned) => {
            tracing::error!(class = class.name(), "rate-limit mutex poisoned - failing closed (rejecting request)");
            drop(poisoned);
            return Some((
                StatusCode::SERVICE_UNAVAILABLE,
                axum::Json(occam_shared::ErrorResponse {
                    error_code: occam_shared::OccamErrorCode::RateLimited,
                    message: "Rate limiter unavailable. Try again later.".to_string(),
                    request_id: Uuid::new_v4(),
                }),
            )
                .into_response());
        }
    };
    if allowed {
        return None;
    }
    Some((
        StatusCode::TOO_MANY_REQUESTS,
        [(axum::http::header::RETRY_AFTER, WINDOW_SECS.to_string())],
        axum::Json(occam_shared::ErrorResponse {
            error_code: occam_shared::OccamErrorCode::RateLimited,
            message: "Rate limit exceeded. Try again later.".to_string(),
            request_id: Uuid::new_v4(),
        }),
    )
        .into_response())
}

/// Extract the client IP for rate-limiting purposes.
///
/// Resolution order:
/// 1. Take the transport-level peer IP from `ConnectInfo<SocketAddr>`.
/// 2. If the peer is a trusted proxy (per `OCCAM_TRUSTED_PROXIES`) AND the
///    request carries an `X-Forwarded-For` header, use the **last** hop of
///    that chain - that is the IP the trusted proxy saw on its inbound side.
/// 3. Otherwise return the peer IP and ignore XFF entirely.
///
/// When the peer IP cannot be determined (no `ConnectInfo`), fall back to
/// loopback to avoid panicking; in practice the API gateway is always
/// served with `into_make_service_with_connect_info`.
fn extract_client_ip(request: &Request) -> IpAddr {
    let peer_ip = request
        .extensions()
        .get::<ConnectInfo<std::net::SocketAddr>>()
        .map_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), |ci| ci.0.ip());

    if !is_trusted_proxy(peer_ip) {
        // Peer is not a trusted proxy - XFF cannot be trusted.
        return peer_ip;
    }

    // Peer IS a trusted proxy: take the LAST entry of XFF, which is what the
    // proxy itself wrote (the source it saw). This is more robust than the
    // first entry, which an attacker can spoof simply by sending an XFF header.
    request
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.rsplit(',').next())
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
        .unwrap_or(peer_ip)
}

#[cfg(test)]
mod tests {
    use tower::ServiceExt;
    use super::*;

    #[test]
    fn cidr_parse_v4() {
        let c = TrustedCidr::parse("10.0.0.0/8").unwrap();
        assert!(c.contains("10.1.2.3".parse().unwrap()));
        assert!(!c.contains("11.0.0.1".parse().unwrap()));
    }

    #[test]
    fn cidr_parse_v6() {
        let c = TrustedCidr::parse("fd00::/8").unwrap();
        assert!(c.contains("fd12::1".parse().unwrap()));
        assert!(!c.contains("fe00::1".parse().unwrap()));
    }

    #[test]
    fn cidr_zero_prefix_matches_all() {
        let c = TrustedCidr::parse("0.0.0.0/0").unwrap();
        assert!(c.contains("1.2.3.4".parse().unwrap()));
    }

    #[test]
    fn cidr_invalid_prefix_rejected() {
        assert!(TrustedCidr::parse("10.0.0.0/33").is_none());
        assert!(TrustedCidr::parse("fd00::/129").is_none());
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("an address")
    }

    /// P-3: an IPv6 address is keyed by its /64, an IPv4-mapped one by its
    /// IPv4 address, an IPv4 address by itself.
    #[test]
    fn an_ipv6_client_is_one_bucket_per_64() {
        assert_eq!(BucketKey::of(ip("2001:db8:1:2::1")), BucketKey::of(ip("2001:db8:1:2:ffff:ffff:ffff:ffff")));
        assert_ne!(BucketKey::of(ip("2001:db8:1:2::1")), BucketKey::of(ip("2001:db8:1:3::1")));
        assert_eq!(BucketKey::of(ip("2001:db8:1:2::1")), BucketKey::V6Net(0x2001_0db8_0001_0002));
        assert_eq!(BucketKey::of(ip("::ffff:192.0.2.7")), BucketKey::of(ip("192.0.2.7")));
        assert_ne!(BucketKey::of(ip("192.0.2.7")), BucketKey::of(ip("192.0.2.8")));
        // One /64 shares one budget.
        let mut state = RateLimiterState::with_capacity(8);
        let now = Instant::now();
        let mut allowed = 0;
        for i in 0..=MAX_REQUESTS_PER_WINDOW {
            let addr = ip(&format!("2001:db8:1:2::{:x}", i + 1));
            allowed += u64::from(state.check_at(BucketKey::of(addr), now));
        }
        assert_eq!(allowed, MAX_REQUESTS_PER_WINDOW);
    }

    /// P-3: the table never holds more than its capacity, a new key beyond it
    /// drops the oldest window, an expired window is dropped, and a key's
    /// budget is spent then given back when its window ends.
    #[test]
    fn the_table_is_bounded_and_drops_the_oldest_window() {
        let mut state = RateLimiterState::with_capacity(4);
        let start = Instant::now();
        for k in 0..10_u32 {
            assert!(state.check_at(BucketKey::V4(k), start + std::time::Duration::from_millis(u64::from(k))));
            assert!(state.buckets.len() <= 4 && state.order.len() == state.buckets.len());
        }
        // The four newest are kept.
        let kept: Vec<BucketKey> = state.order.iter().map(|&(k, _)| k).collect();
        assert_eq!(kept, (6..10).map(BucketKey::V4).collect::<Vec<_>>());
        // A key's budget, then refused, then given back after its window.
        let mut one = RateLimiterState::with_capacity(4);
        for _ in 0..MAX_REQUESTS_PER_WINDOW {
            assert!(one.check_at(BucketKey::V4(1), start));
        }
        assert!(!one.check_at(BucketKey::V4(1), start), "beyond the budget");
        let later = start + std::time::Duration::from_secs(WINDOW_SECS);
        assert!(one.check_at(BucketKey::V4(1), later), "the window ended");
        assert_eq!((one.buckets.len(), one.order.len()), (1, 1));
        // Another key after every window ended finds the table emptied.
        assert!(state.check_at(BucketKey::V4(99), later + std::time::Duration::from_secs(1)));
        assert_eq!((state.buckets.len(), state.order.len()), (1, 1));
    }

    // ── S-CLIENTIP: one table per class of route ────────────────────────

    /// Each class has its own table and the budget the module says.
    #[test]
    fn every_class_has_its_own_table_and_budget() {
        let mut seen = std::collections::HashSet::new();
        for class in LimitClass::ALL {
            assert!(seen.insert(class.index()), "{class:?} shares a table");
            assert!(class.index() < LimitClass::ALL.len());
        }
        let budgets: Vec<(&str, u64)> = LimitClass::ALL.iter().map(|c| (c.name(), c.budget())).collect();
        assert_eq!(
            budgets,
            [
                ("public_page", 200),
                ("public_read", 600),
                ("enrolment", 200),
                ("agent_address", 3000),
                ("agent_identity", 120),
                ("api_address", 1200),
                ("api_identity", 600),
            ]
        );
        // A table made for a class admits its budget and no more.
        let mut state = RateLimiterState::with_capacity_and_budget(4, LimitClass::AgentIdentity.budget());
        let now = Instant::now();
        let admitted = (0..=LimitClass::AgentIdentity.budget())
            .filter(|_| state.check_at(BucketKey::V4(7), now))
            .count();
        assert_eq!(admitted as u64, LimitClass::AgentIdentity.budget());
    }

    /// One caller is one key: an enclave by its id, a token by its tenant
    /// and subject, never two tenants' same subject as one.
    #[test]
    fn an_identity_is_keyed_by_enclave_or_by_tenant_and_subject() {
        let tenant = Uuid::new_v4();
        let other = Uuid::new_v4();
        assert_eq!(subject_key(tenant, "alice"), subject_key(tenant, "alice"));
        assert_ne!(subject_key(tenant, "alice"), subject_key(tenant, "bob"));
        assert_ne!(subject_key(tenant, "alice"), subject_key(other, "alice"));
        let enclave = Uuid::new_v4();
        let agent = AuthIdentity { tenant_id: tenant, actor: ActorKind::Agent { enclave_id: enclave }, is_admin: false };
        assert_eq!(identity_key(&agent), BucketKey::Enclave(enclave.as_u128()));
        let human = AuthIdentity {
            tenant_id: tenant,
            actor: ActorKind::Human { subject: "alice".to_owned(), client: false },
            is_admin: false,
        };
        assert_eq!(identity_key(&human), subject_key(tenant, "alice"));
    }

    /// A router whose one route answers 200, behind `by_identity` of
    /// `AgentIdentity`, an outer layer setting the identity a test names in
    /// the header `x-test-enclave` (as `authenticate_agent` sets it).
    fn identity_router() -> axum::Router {
        async fn named(mut request: Request, next: Next) -> Response {
            if let Some(id) = request
                .headers()
                .get("x-test-enclave")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<Uuid>().ok())
            {
                request.extensions_mut().insert(AuthIdentity {
                    tenant_id: Uuid::nil(),
                    actor: ActorKind::Agent { enclave_id: id },
                    is_admin: false,
                });
            }
            next.run(request).await
        }
        axum::Router::new()
            .route("/x", axum::routing::get(|| async { StatusCode::OK }))
            .layer(axum::middleware::from_fn_with_state(LimitClass::AgentIdentity, by_identity))
            .layer(axum::middleware::from_fn(named))
    }

    async fn status_of(router: &axum::Router, peer: [u8; 4], enclave: Option<Uuid>) -> StatusCode {
        let mut builder = axum::http::Request::builder().uri("/x");
        if let Some(e) = enclave {
            builder = builder.header("x-test-enclave", e.to_string());
        }
        let mut request = builder.body(axum::body::Body::empty()).expect("request builds");
        request.extensions_mut().insert(ConnectInfo(std::net::SocketAddr::from((peer, 40_100))));
        router.clone().oneshot(request).await.expect("the router answers").status()
    }

    /// S-CLIENTIP: two enclaves behind ONE address (the nodes of one VM
    /// host) each get the agents' budget, and one spending its own leaves
    /// the other's whole.
    #[tokio::test]
    async fn two_enclaves_behind_one_address_have_a_budget_each() {
        let router = identity_router();
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        let peer = [203, 0, 113, 61];
        for _ in 0..LimitClass::AgentIdentity.budget() {
            assert_eq!(status_of(&router, peer, Some(a)).await, StatusCode::OK);
        }
        assert_eq!(status_of(&router, peer, Some(a)).await, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(status_of(&router, peer, Some(b)).await, StatusCode::OK, "b shares a's budget");
        // Without an identity, the address is the key.
        assert_eq!(status_of(&router, [203, 0, 113, 62], None).await, StatusCode::OK);
    }

    /// A 429 says when to come back: one window.
    #[tokio::test]
    async fn a_429_carries_retry_after() {
        let router = identity_router();
        let a = Uuid::new_v4();
        let peer = [203, 0, 113, 63];
        for _ in 0..LimitClass::AgentIdentity.budget() {
            status_of(&router, peer, Some(a)).await;
        }
        let mut request = axum::http::Request::builder()
            .uri("/x")
            .header("x-test-enclave", a.to_string())
            .body(axum::body::Body::empty())
            .expect("request builds");
        request.extensions_mut().insert(ConnectInfo(std::net::SocketAddr::from((peer, 40_100))));
        let response = router.oneshot(request).await.expect("the router answers");
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            response.headers().get(axum::http::header::RETRY_AFTER).and_then(|v| v.to_str().ok()),
            Some("60")
        );
    }

    async fn router_status(router: &axum::Router, method: &str, uri: &str, peer: [u8; 4]) -> StatusCode {
        let mut request = axum::http::Request::builder()
            .method(method)
            .uri(uri)
            .body(axum::body::Body::empty())
            .expect("request builds");
        request.extensions_mut().insert(ConnectInfo(std::net::SocketAddr::from((peer, 40_200))));
        router.clone().oneshot(request).await.expect("the router answers").status()
    }

    /// S-CLIENTIP, through `build_router`: one address that has spent the
    /// public pages' budget on `/demo` is still served on the agents'
    /// routes, the enrolment proxy, `/api/v1` and the public reads, each its
    /// own table, and it is the anonymous page alone that answers 429.
    #[tokio::test]
    async fn the_public_pages_cannot_starve_the_agents_routes() {
        let router = crate::build_router(crate::rest::tests::test_state());
        let peer = [203, 0, 113, 64];
        for _ in 0..LimitClass::PublicPage.budget() {
            assert_eq!(router_status(&router, "GET", "/demo", peer).await, StatusCode::OK);
        }
        assert_eq!(router_status(&router, "GET", "/demo", peer).await, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(router_status(&router, "GET", "/transparency", peer).await, StatusCode::TOO_MANY_REQUESTS, "one class for the pages");
        for (method, uri) in [
            ("POST", "/v1/heartbeat"),
            ("POST", "/v1/attest"),
            ("POST", "/v1/enroll/renew"),
            ("POST", "/v1/secrets/x/release"),
            ("GET", "/api/v1/tenants"),
            ("POST", "/v1/enroll/nonce"),
            ("GET", "/.well-known/attestation-service"),
        ] {
            let status = router_status(&router, method, uri, peer).await;
            assert_ne!(status, StatusCode::TOO_MANY_REQUESTS, "{method} {uri} starved by /demo");
        }
    }

    /// S-PUBHDR: the public reads, unlimited until 2026-11-07, answer 429
    /// beyond their budget from one address.
    #[tokio::test]
    async fn the_public_reads_are_limited() {
        let router = crate::build_router(crate::rest::tests::test_state());
        let peer = [203, 0, 113, 65];
        for _ in 0..LimitClass::PublicRead.budget() {
            let status = router_status(&router, "GET", "/agent/latest", peer).await;
            assert_ne!(status, StatusCode::TOO_MANY_REQUESTS);
        }
        assert_eq!(router_status(&router, "GET", "/agent/latest", peer).await, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            router_status(&router, "GET", "/.well-known/firmware", peer).await,
            StatusCode::TOO_MANY_REQUESTS,
            "one class for every public read"
        );
        // Another class from the same address is not spent.
        assert_eq!(router_status(&router, "GET", "/demo", peer).await, StatusCode::OK);
    }

    /// The order of the layers in `build_router`: in each authenticated
    /// group, the address limit outside the authentication and the identity
    /// limit inside it (a test reads `main.rs`: the order is the layers'
    /// composition, which no request through the whole router shows without
    /// an ingress).
    #[test]
    fn the_identity_limits_sit_inside_the_authentication() {
        let main = include_str!("../main.rs");
        let body = &main[main.find("fn build_router").expect("build_router")..];
        let pos = |needle: &str| body.find(needle).unwrap_or_else(|| panic!("{needle} not in build_router"));
        assert!(pos("LimitClass::AgentIdentity") < pos("middleware::auth::authenticate_agent"));
        assert!(pos("middleware::auth::authenticate_agent") < pos("LimitClass::AgentAddress"));
        assert!(pos("LimitClass::ApiIdentity") < pos("middleware::auth::authenticate,"));
        assert!(pos("middleware::auth::authenticate,") < pos("LimitClass::ApiAddress"));
        assert!(pos("LimitClass::Enrolment") < pos("let attest_endpoint"));
        assert!(pos("LimitClass::PublicRead") < pos("let enrollment"));
        // No layer of the one table every route shared before (its function
        // is gone; a name left in main.rs would not build, this says why).
        assert_eq!(main.matches("rate_limit::rate_limit").count(), 0);
        assert_eq!(body.matches("middleware::rate_limit::by_identity").count(), 2);
        assert_eq!(body.matches("middleware::rate_limit::by_address").count(), 4);
    }
}
