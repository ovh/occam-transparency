//! The gateway's three routes in the clear (CI-API-02) and the task that
//! keeps the current key's attestation published (Q-CI-07).
//!
//! `docs/specs/confidential-inference-wire.md` is their contract. Every line
//! this module logs is a route, a status, a code, a duration, a `key_id` and
//! a size class: never a body, a header value, a nonce or a key (Q-CI-10).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use occam_shared::crypto::base64url_encode;
use rand::Rng as _;
use tokio::sync::Semaphore;

use crate::api_keys::ApiKeys;
use crate::attestation::{self, AttestQueue, RateLimit};
use crate::config::Config;
use crate::error::{self, Refusal};
use crate::keys::{self, KeyRing, KeyView, Published};
use crate::frame::{ChunkSealer, MAX_CHUNK};
use crate::relay::{self, Answer, Started, Upstream};

/// The media type of a chunked response (`draft-ietf-ohai-chunked-ohttp-05`).
pub const CHUNKED_RESPONSE_TYPE: &str = "message/ohttp-chunked-res";
/// The version every answer names.
pub const VERSION: &str = "occam-ci/v1";
/// The largest attestation request body.
pub const MAX_ATTESTATION_BODY: usize = 1024;
/// At least this long between two publications' attempts, so that an agent
/// that refuses is not asked every second.
pub const PUBLISH_RETRY_SECS: u64 = 10;

/// Unix seconds, from the caller's clock.
pub type Clock = Box<dyn Fn() -> u64 + Send + Sync>;

/// The system clock.
pub fn system_clock() -> Clock {
    Box::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    })
}

/// Everything the routes share.
pub struct GatewayState {
    /// The configuration read at start.
    pub config: Config,
    /// The keys.
    pub ring: Mutex<KeyRing>,
    /// The attestations' queue.
    pub queue: AttestQueue,
    /// The per-address bound of client attestations.
    pub limit: RateLimit,
    /// Encapsulated requests in flight.
    pub in_flight: Arc<Semaphore>,
    /// The inference server.
    pub upstream: Upstream,
    /// The API key check (CI-2c).
    pub api_keys: ApiKeys,
    /// Unix seconds.
    pub clock: Clock,
    /// When the publication last asked the agent (Unix seconds).
    pub publish_attempt: AtomicU64,
}

impl GatewayState {
    fn ring(&self) -> MutexGuard<'_, KeyRing> {
        self.ring.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The ring brought to `now` (rotation, erasure); a key that cannot be
    /// made leaves the current one and is said in the journal.
    fn maintained(&self) -> (MutexGuard<'_, KeyRing>, u64) {
        let now = (self.clock)();
        let mut ring = self.ring();
        if let Err(e) = ring.maintain(now) {
            tracing::error!(error = %e.0, "keys: rotation failed, the current key stays");
        }
        (ring, now)
    }
}

/// The router of the three routes, everything else `404 not_found`.
pub fn router(state: Arc<GatewayState>) -> Router {
    Router::new()
        .route("/ci/v1/keys", get(keys).fallback(method_not_allowed))
        .route("/ci/v1/attestation", post(attest).fallback(method_not_allowed))
        .route("/ci/v1/ohttp", post(ohttp).fallback(method_not_allowed))
        .fallback(not_found)
        .with_state(state)
}

async fn not_found() -> Response {
    log_line("other", 404, error::NOT_FOUND.code, Instant::now(), None, 0);
    error::NOT_FOUND.into_response()
}

async fn method_not_allowed() -> Response {
    log_line("other", 405, error::METHOD_NOT_ALLOWED.code, Instant::now(), None, 0);
    error::METHOD_NOT_ALLOWED.into_response()
}

/// A size in powers of two, never the exact length: `<=1KiB`, `<=4KiB`,
/// `<=2MiB` (Q-CI-10).
#[must_use]
pub fn size_class(n: usize) -> String {
    let p = n.max(1).next_power_of_two().max(1024);
    if p < 1 << 20 {
        format!("<={}KiB", p >> 10)
    } else {
        format!("<={}MiB", p >> 20)
    }
}

/// The one line of a streamed answer, at its end: the gateway's code and
/// the number of chunks, never their sizes or content (Q-CI-10).
fn log_stream(code: &str, started: Instant, key_id: u8, size: usize, chunks: u64) {
    let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    tracing::info!(
        route = "ohttp",
        status = 200,
        code,
        ms,
        key_id = i32::from(key_id),
        size_class = %size_class(size),
        chunks,
        "ci-gateway: streamed"
    );
}

fn log_line(route: &str, status: u16, code: &str, started: Instant, key_id: Option<u8>, size: usize) {
    let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    tracing::info!(
        route,
        status,
        code,
        ms,
        key_id = key_id.map_or(-1, i32::from),
        size_class = %size_class(size),
        "ci-gateway: answered"
    );
}

fn json(status: StatusCode, value: &serde_json::Value) -> Response {
    let mut response = (status, serde_json::to_vec(value).unwrap_or_default()).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn key_json(key: &KeyView) -> serde_json::Value {
    serde_json::json!({
        "key_id": key.key_id,
        "key_config": base64url_encode(&key.config),
        "not_after": key.not_after,
        "accept_until": key.accept_until,
    })
}

async fn keys(State(state): State<Arc<GatewayState>>) -> Response {
    let started = Instant::now();
    let listing = {
        let (ring, now) = state.maintained();
        ring.listing(now)
    };
    let keys: Vec<serde_json::Value> = listing
        .iter()
        .map(|k| {
            let mut v = key_json(k);
            v["current"] = serde_json::Value::Bool(k.current);
            v["attestation"] = k.published.as_ref().map_or(serde_json::Value::Null, |p| {
                serde_json::json!({ "attestation_jwt": p.eat, "nonce": p.nonce, "obtained_at": p.obtained_at })
            });
            v
        })
        .collect();
    log_line("keys", 200, "ok", started, listing.first().map(|k| k.key_id), 0);
    json(StatusCode::OK, &serde_json::json!({ "version": VERSION, "keys": keys }))
}

fn content_type_is(headers: &HeaderMap, expected: &str) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case(expected))
}

/// The body, at most `limit` bytes, whole within `deadline` (audit L-6: a
/// client that withholds its body is answered `408 body_timeout`).
async fn read_body(headers: &HeaderMap, body: Body, limit: usize, deadline: Duration) -> Result<Vec<u8>, Refusal> {
    let declared = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n > limit as u64) {
        return Err(error::BODY_TOO_LARGE);
    }
    tokio::time::timeout(deadline, axum::body::to_bytes(body, limit))
        .await
        .map_or(Err(error::BODY_TIMEOUT), |read| read.map(|b| b.to_vec()).map_err(|_| error::BODY_TOO_LARGE))
}

/// `{"key_id": 0..255, "nonce": "..."}` (`key_id` optional: the current
/// key), nothing else, the nonce a Relying Party nonce.
///
/// # Errors
///
/// `body_malformed`, `nonce_refused`.
pub fn parse_attestation_body(body: &[u8]) -> Result<(Option<u8>, String), Refusal> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        key_id: Option<u8>,
        nonce: String,
    }
    let parsed: Body = serde_json::from_slice(body).map_err(|_| error::BODY_MALFORMED)?;
    occam_shared::relying_party_nonce::check(&parsed.nonce).map_err(error::nonce_refused)?;
    Ok((parsed.key_id, parsed.nonce))
}

/// Obtain the agent's result over `nonce` for the key `key_id` (the current
/// one when none is named), read when the turn comes.
async fn attest_key(
    state: &GatewayState,
    place: &attestation::Place<'_>,
    key_id: Option<u8>,
    nonce: &str,
) -> Result<(KeyView, String), Refusal> {
    state
        .queue
        .run(place, async {
            let key = {
                let (ring, now) = state.maintained();
                match key_id {
                    None => ring.current(),
                    Some(id) => ring.key(id, now)?,
                }
            };
            let eat_nonce = attestation::eat_nonce_for(&key, nonce)?;
            let eat = attestation::ask_agent(&state.config.agent_socket, &eat_nonce).await?;
            Ok((key, eat))
        })
        .await
}

async fn attest(
    State(state): State<Arc<GatewayState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let started = Instant::now();
    let outcome = async {
        if !content_type_is(&headers, "application/json") {
            return Err(error::CONTENT_TYPE_JSON);
        }
        let raw = read_body(&headers, body, MAX_ATTESTATION_BODY, state.config.body_timeout).await?;
        let (key_id, nonce) = parse_attestation_body(&raw)?;
        let address = attestation::client_address(peer, &headers, &state.config.trusted_proxies);
        state.limit.admit(address)?;
        let place = state.queue.join()?;
        let (key, eat) = attest_key(&state, &place, key_id, &nonce).await?;
        Ok((key, eat, nonce))
    }
    .await;
    match outcome {
        Ok((key, eat, nonce)) => {
            log_line("attestation", 200, "ok", started, Some(key.key_id), 0);
            let mut v = key_json(&key);
            v["attestation_jwt"] = serde_json::Value::String(eat);
            v["nonce"] = serde_json::Value::String(nonce);
            json(StatusCode::OK, &v)
        }
        Err(refusal) => {
            log_line("attestation", refusal.status, refusal.code, started, None, 0);
            refusal.into_response()
        }
    }
}

/// What came of an encapsulated request: the answer in the clear, the
/// sealed inner answer and its code, or a chunked response (CI-2d) whose
/// bytes a task sends as they are sealed.
enum Outcome {
    Clear(Refusal),
    Sealed { body: Vec<u8>, code: &'static str, key_id: u8 },
    Streamed { chunks: tokio::sync::mpsc::Receiver<Vec<u8>> },
}

/// How many sealed pieces of a stream wait for the client.
pub const STREAM_QUEUE: usize = 16;

/// How long the pump waits for room in a full queue, that is for a client
/// that has stopped reading, before it gives the stream up (`client_stalled`)
/// and frees its permit. The client then reads a stream without its final
/// chunk: a truncation, which it refuses.
pub const STREAM_SEND_STALL: Duration = Duration::from_secs(60);

/// The receiving end of a stream's pieces, as a body.
struct ChunkStream(tokio::sync::mpsc::Receiver<Vec<u8>>);

impl futures_core::Stream for ChunkStream {
    type Item = Result<axum::body::Bytes, std::convert::Infallible>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.0.poll_recv(cx).map(|o| o.map(|v| Ok(axum::body::Bytes::from(v))))
    }
}

/// Where a stream's upstream bytes come from: the inference server's open
/// answer, or a test's list.
pub trait StreamSource: Send {
    /// The next bytes, `Ok(None)` at the stream's end, or why it was cut.
    fn next_bytes(&mut self) -> impl std::future::Future<Output = Result<Option<Vec<u8>>, Refusal>> + Send;
}

impl StreamSource for reqwest::Response {
    async fn next_bytes(&mut self) -> Result<Option<Vec<u8>>, Refusal> {
        self.chunk().await.map(|o| o.map(|b| b.to_vec())).map_err(|e| relay::interruption(&e))
    }
}

/// Seal a stream (CI-2d): the response nonce, a first chunk holding the
/// known-length Binary HTTP head (`status`, `content_type`, no content),
/// then the upstream's bytes as they arrive, at most `MAX_CHUNK` per chunk,
/// then a final chunk: empty at the stream's end, or an `event: error` with
/// the code of what cut it (`upstream_stream_interrupted`,
/// `upstream_timeout`, `upstream_response_too_large` past `max` bytes).
/// Returns the code and the number of chunks sealed; `client_closed` when
/// the client went away first, `client_stalled` when it took nothing for
/// [`STREAM_SEND_STALL`].
pub async fn pump<S: StreamSource>(
    mut sealer: ChunkSealer,
    status: u16,
    content_type: Vec<u8>,
    mut source: S,
    max: usize,
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
) -> (&'static str, u64) {
    macro_rules! send {
        ($bytes:expr) => {
            // Bounded: a client that stops reading fills the queue, and the
            // pump would wait here without end, holding its in-flight permit
            // (64 such streams answered `429 busy` to everyone else; the
            // security analysis of 2026-11-17). The upstream's own timeout
            // does not fire while its body is not polled.
            match tokio::time::timeout(STREAM_SEND_STALL, tx.send($bytes)).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return ("client_closed", sealer.count()),
                Err(_) => return ("client_stalled", sealer.count()),
            }
        };
    }
    macro_rules! seal {
        ($plain:expr, $last:expr) => {
            match sealer.seal($plain, $last) {
                Ok(c) => c,
                // Nothing to send that would open: the client reads a
                // stream without its final chunk, a truncation.
                Err(_) => return (error::INTERNAL.code, sealer.count()),
            }
        };
    }
    send!(sealer.response_nonce().to_vec());
    let head = Answer {
        status,
        content_type: Some(content_type),
        body: Vec::new(),
    };
    let Ok(head) = relay::encode_answer(&head) else {
        return (error::INTERNAL.code, sealer.count());
    };
    send!(seal!(&head, false));
    let mut total = 0usize;
    loop {
        let refusal = match source.next_bytes().await {
            Ok(Some(bytes)) => {
                total = total.saturating_add(bytes.len());
                if total > max {
                    error::UPSTREAM_TOO_LARGE
                } else {
                    for piece in bytes.chunks(MAX_CHUNK) {
                        send!(seal!(piece, false));
                    }
                    continue;
                }
            }
            Ok(None) => {
                send!(seal!(b"", true));
                return ("ok", sealer.count());
            }
            Err(refusal) => refusal,
        };
        send!(seal!(&relay::error_event(&refusal), true));
        return (refusal.code, sealer.count());
    }
}

async fn open_and_serve(state: &GatewayState, headers: &HeaderMap, body: Body) -> (Outcome, usize) {
    if !content_type_is(headers, "message/ohttp-req") {
        return (Outcome::Clear(error::CONTENT_TYPE_OHTTP), 0);
    }
    // The body first, under its deadline, then the permit (audit L-6): a
    // client that withholds its body holds no permit, and none longer than
    // the deadline.
    let request = match read_body(headers, body, state.config.max_request_bytes, state.config.body_timeout).await {
        Ok(r) => r,
        Err(r) => return (Outcome::Clear(r), 0),
    };
    let size = request.len();
    let Ok(permit) = Arc::clone(&state.in_flight).try_acquire_owned() else {
        return (Outcome::Clear(error::BUSY_IN_FLIGHT.retry_after(1)), size);
    };
    let found = {
        let (ring, _) = state.maintained();
        match ring.find(&request) {
            Ok(f) => f,
            Err(r) => return (Outcome::Clear(r), size),
        }
    };
    let opened = match keys::open(&found, &request) {
        Ok(o) => o,
        Err(r) => return (Outcome::Clear(r), size),
    };
    // The API key is the gateway's own check (CI-2c), after the request
    // opened and before anything reaches the inference server. The request
    // enters the replay memory only once its key is admitted (audit L-5):
    // requests without a key neither fill the memory nor rotate the key,
    // and a replayed admitted request is still refused `replay`.
    let admitted = relay::parse_inner(&opened.plaintext)
        .and_then(|inner| state.api_keys.check(inner.authorization.as_deref()).map(|()| inner))
        .and_then(|inner| {
            let now = (state.clock)();
            state.ring().record(&found, &opened.enc, now).map(|()| inner)
        });
    let (answer, code) = match admitted {
        Err(refusal) => (Answer::from(&refusal), refusal.code),
        // A stream (CI-2d): any refusal before the first chunk is sealed
        // whole, as today; an answer that is not a stream too.
        Ok(inner) if inner.stream => match state.upstream.start(&inner).await {
            Ok(Started::Stream {
                status,
                content_type,
                response,
            }) => {
                let Ok(sealer) = opened.responder.chunked() else {
                    return (Outcome::Clear(error::INTERNAL), size);
                };
                let (tx, rx) = tokio::sync::mpsc::channel(STREAM_QUEUE);
                let max = state.upstream.max_response();
                let key_id = found.key_id;
                let started = Instant::now();
                tokio::spawn(async move {
                    // The permit is held until the stream ends.
                    let _held = permit;
                    let (code, chunks) = pump(sealer, status, content_type, response, max, tx).await;
                    log_stream(code, started, key_id, size, chunks);
                });
                return (Outcome::Streamed { chunks: rx }, size);
            }
            Ok(Started::Whole(answer)) => (answer, "ok"),
            Err(refusal) => (Answer::from(&refusal), refusal.code),
        },
        Ok(inner) => match state.upstream.relay(&inner).await {
            Ok(answer) => (answer, "ok"),
            Err(refusal) => (Answer::from(&refusal), refusal.code),
        },
    };
    let encoded = relay::encode_answer(&answer).or_else(|r| relay::encode_answer(&Answer::from(&r)));
    let sealed = encoded.ok().and_then(|bytes| opened.responder.seal(&bytes).ok());
    match sealed {
        Some(body) => (
            Outcome::Sealed {
                body,
                code,
                key_id: found.key_id,
            },
            size,
        ),
        None => (Outcome::Clear(error::INTERNAL), size),
    }
}

async fn ohttp(State(state): State<Arc<GatewayState>>, headers: HeaderMap, body: Body) -> Response {
    let started = Instant::now();
    let (outcome, size) = open_and_serve(&state, &headers, body).await;
    match outcome {
        Outcome::Clear(refusal) => {
            log_line("ohttp", refusal.status, refusal.code, started, None, size);
            refusal.into_response()
        }
        Outcome::Sealed {
            body,
            code,
            key_id,
        } => {
            // The inner status is the client's to read, not the journal's:
            // only the gateway's own code is logged (`ok` for any answer
            // the inference server gave).
            log_line("ohttp", 200, code, started, Some(key_id), size);
            let mut response = (StatusCode::OK, body).into_response();
            let h = response.headers_mut();
            h.insert(header::CONTENT_TYPE, HeaderValue::from_static("message/ohttp-res"));
            h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
        // Logged by its task at its end, with its chunk count.
        Outcome::Streamed { chunks } => {
            let mut response = (StatusCode::OK, Body::from_stream(ChunkStream(chunks))).into_response();
            let h = response.headers_mut();
            h.insert(header::CONTENT_TYPE, HeaderValue::from_static(CHUNKED_RESPONSE_TYPE));
            h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
    }
}

/// Serve `app` on `listener` until `shutdown` resolves, then let the
/// connections in flight finish.
///
/// `axum::serve` sets no timer, so hyper reads a request's headers for as
/// long as a client takes: this loop gives HTTP/1 a `header_timeout`
/// (audit L-6), after which hyper closes the connection, and hands each
/// request its peer as `ConnectInfo`, as `into_make_service_with_connect_info`
/// does. An accept that fails is logged and retried.
///
/// S-CICONN (the security analysis of 2026-11-17): at most
/// `max_connections` are held at once, a connection's place taken before it
/// is accepted and given back when it closes, so a client that opens
/// connections without end waits in the kernel's backlog instead of using
/// the process's file descriptors; and HTTP/1 only, since the header timer
/// is HTTP/1's and an h2c connection would have none (no client of the wire
/// contract speaks HTTP/2 to the gateway).
///
/// S-LOW1212 (F-5c4335e4db of the audit of 2026-12-12): a peer address that
/// is not a trusted proxy holds at most `per_address` of those places
/// ([`AddressPlaces`]); a connection beyond it is closed as soon as it is
/// accepted. Until then one source could hold all of them.
pub async fn serve<F>(
    listener: tokio::net::TcpListener,
    app: Router,
    header_timeout: Duration,
    bounds: ConnectionBounds,
    shutdown: F,
) where
    F: std::future::Future<Output = ()> + Send,
{
    let mut builder =
        hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new()).http1_only();
    builder
        .http1()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(header_timeout);
    let graceful = hyper_util::server::graceful::GracefulShutdown::new();
    let places = Arc::new(Semaphore::new(bounds.max_connections));
    let per_address = Arc::new(AddressPlaces::new(bounds.per_address));
    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        let place = tokio::select! {
            // Never closed, so never an error: a place, or the shutdown.
            place = Arc::clone(&places).acquire_owned() => match place {
                Ok(p) => p,
                Err(_) => break,
            },
            () = &mut shutdown => break,
        };
        let (stream, peer) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(a) => a,
                Err(e) => {
                    // EMFILE and its kind: wait instead of spinning.
                    tracing::warn!(error = %e, "ci-gateway: accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            () = &mut shutdown => break,
        };
        let address_place = if bounds.trusted.iter().any(|c| c.contains(peer.ip())) {
            None
        } else {
            let Some(held) = per_address.take(peer.ip()) else {
                // Its address holds its share: closed at once, the place back.
                drop((stream, place));
                continue;
            };
            Some(held)
        };
        let service = hyper_util::service::TowerToHyperService::new(app.clone().layer(axum::Extension(ConnectInfo(peer))));
        let connection = builder
            .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
            .into_owned();
        let watched = graceful.watch(connection);
        tokio::spawn(async move {
            let _ = watched.await;
            drop((place, address_place));
        });
    }
    drop(listener);
    graceful.shutdown().await;
}

/// The bounds of [`serve`]: every connection, those of one address, and the
/// proxies the second does not apply to.
#[derive(Debug, Clone)]
pub struct ConnectionBounds {
    /// Connections held at once (S-CICONN).
    pub max_connections: usize,
    /// Connections one peer address holds at once (S-LOW1212).
    pub per_address: usize,
    /// The trusted proxies, not bounded per address.
    pub trusted: Vec<crate::config::Cidr>,
}

impl ConnectionBounds {
    /// The bounds `config` names.
    #[must_use]
    pub fn of(config: &Config) -> Self {
        Self {
            max_connections: config.max_connections,
            per_address: config.max_connections_per_address,
            trusted: config.trusted_proxies.clone(),
        }
    }
}

/// The connections each peer address holds ([`attestation::bound_key`]),
/// at most `max` each (S-LOW1212). An address with none is not remembered.
#[derive(Debug)]
pub struct AddressPlaces {
    held: Mutex<std::collections::HashMap<std::net::IpAddr, usize>>,
    max: usize,
}

/// One connection's place in [`AddressPlaces`], given back when dropped.
#[derive(Debug)]
pub struct AddressPlace {
    places: Arc<AddressPlaces>,
    key: std::net::IpAddr,
}

impl AddressPlaces {
    /// At most `max` connections per address.
    #[must_use]
    pub fn new(max: usize) -> Self {
        Self {
            held: Mutex::new(std::collections::HashMap::new()),
            max,
        }
    }

    /// A place for a connection from `ip`, or `None` when its address holds
    /// `max` already.
    #[must_use]
    pub fn take(self: &Arc<Self>, ip: std::net::IpAddr) -> Option<AddressPlace> {
        let key = attestation::bound_key(ip);
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let n = held.entry(key).or_insert(0);
        if *n >= self.max {
            return None;
        }
        *n += 1;
        drop(held);
        Some(AddressPlace {
            places: Arc::clone(self),
            key,
        })
    }

    /// The connections `ip`'s address holds now (tests).
    #[cfg(test)]
    #[must_use]
    pub fn held(&self, ip: std::net::IpAddr) -> usize {
        let key = attestation::bound_key(ip);
        self.held.lock().unwrap_or_else(PoisonError::into_inner).get(&key).copied().unwrap_or(0)
    }
}

impl Drop for AddressPlace {
    fn drop(&mut self) {
        let mut held = self.places.held.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = held.get_mut(&self.key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                held.remove(&self.key);
            }
        }
    }
}

/// A nonce of the gateway's own: 32 random bytes, 43 base64url characters.
#[must_use]
pub fn gateway_nonce() -> String {
    let mut bytes = [0u8; 32];
    rand::rand_core::UnwrapErr(rand::rngs::SysRng).fill_bytes(&mut bytes);
    base64url_encode(&bytes)
}

/// Publish an attestation of the current key over a nonce of the gateway's
/// own, when none is younger than `publish_secs` or the key changed.
/// Returns whether one was published.
pub async fn publish_if_due(state: &GatewayState) -> bool {
    let (key, now) = {
        let (ring, now) = state.maintained();
        (ring.current(), now)
    };
    let due = key
        .published
        .as_ref()
        .is_none_or(|p| now.saturating_sub(p.obtained_at) >= state.config.publish_secs);
    let last = state.publish_attempt.load(Ordering::SeqCst);
    if !due || (last != 0 && now < last.saturating_add(PUBLISH_RETRY_SECS)) {
        return false;
    }
    state.publish_attempt.store(now, Ordering::SeqCst);
    let Ok(place) = state.queue.join() else {
        tracing::warn!("publication: the attestation queue is full, next round");
        return false;
    };
    let nonce = gateway_nonce();
    let obtained = state
        .queue
        .run(&place, async {
            let eat_nonce = attestation::eat_nonce_for(&key, &nonce)?;
            attestation::ask_agent(&state.config.agent_socket, &eat_nonce).await
        })
        .await;
    match obtained {
        Ok(eat) => {
            let published = Published {
                eat,
                nonce,
                obtained_at: (state.clock)(),
            };
            let set = state.ring().set_published(key.key_id, key.not_after, published);
            tracing::info!(key_id = key.key_id, current = set, "publication: an attestation of the key obtained");
            set
        }
        Err(refusal) => {
            tracing::warn!(key_id = key.key_id, code = refusal.code, "publication: no attestation obtained");
            false
        }
    }
}

/// Every second: rotate and erase on time, publish when due.
pub async fn keep_published(state: Arc<GatewayState>) {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let _ = publish_if_due(&state).await;
    }
}

#[cfg(test)]
mod tests;
