//! Test doubles, compiled for the tests only (CI-ENG-03): a fake agent
//! workload socket speaking `workload_socket.rs`'s bytes, a fake
//! OpenAI-compatible server, a gateway on a loopback port with a clock the
//! test moves, a client of the one suite (`encapsulate`, written from RFC
//! 9458), and the process's journal.

#[derive(Clone)]
struct Sink(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Sink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("journal").extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The test process's journal: a JSON subscriber at TRACE set as the global
/// default once, every test's lines in one buffer.
pub fn journal() -> Arc<Mutex<Vec<u8>>> {
    static JOURNAL: std::sync::OnceLock<Arc<Mutex<Vec<u8>>>> = std::sync::OnceLock::new();
    Arc::clone(JOURNAL.get_or_init(|| {
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let sink = Sink(Arc::clone(&buffer));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || sink.clone())
            .finish();
        tracing::subscriber::set_global_default(subscriber).expect("the one global subscriber of the tests");
        buffer
    }))
}

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::Router;
use bhttp::{Message, Mode};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use crate::attestation::{AttestQueue, RateLimit};
use crate::config::Config;
use crate::keys::KeyRing;
use crate::relay::Upstream;
use crate::server::{self, GatewayState};

/// How the fake agent answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentMode {
    /// 200 with a token naming the nonce asked.
    Pass,
    /// 403, the attestation did not pass.
    NotPassed,
    /// 200 for another nonce.
    WrongNonce,
    /// 200 with a body that is not JSON.
    Garbage,
    /// 502, as the agent answers when it cannot attest.
    Unavailable,
    /// Never answers.
    Hang,
}

/// A fake agent workload socket.
pub struct FakeAgent {
    /// Its path.
    pub path: String,
    /// The nonces it was asked, in order.
    pub asked: Arc<Mutex<Vec<String>>>,
    /// Its mode, changeable while it runs.
    pub mode: Arc<Mutex<AgentMode>>,
}

/// A path for a socket that does not exist yet.
pub fn temp_socket_path() -> String {
    let mut p: PathBuf = std::env::temp_dir();
    p.push(format!("occam-ci-gateway-test-{}-{}.sock", std::process::id(), rand_suffix()));
    p.to_string_lossy().into_owned()
}

fn rand_suffix() -> u64 {
    use rand::Rng as _;
    rand::rand_core::UnwrapErr(rand::rngs::SysRng).next_u64()
}

/// The token the fake agent issues for `nonce`: a JWS-shaped string whose
/// payload names it as `eat_nonce` (the gateway reads none of it).
pub fn fake_token(nonce: &str) -> String {
    let payload = occam_shared::crypto::base64url_encode(
        serde_json::json!({ "eat_nonce": nonce, "fake": true }).to_string().as_bytes(),
    );
    format!("eyJhbGciOiJFUzI1NiJ9.{payload}.c2ln")
}

impl FakeAgent {
    /// Listening at a fresh path.
    pub fn start(mode: AgentMode) -> Self {
        let path = temp_socket_path();
        let listener = tokio::net::UnixListener::bind(&path).expect("bind the fake socket");
        let asked = Arc::new(Mutex::new(Vec::new()));
        let mode = Arc::new(Mutex::new(mode));
        let (a, m) = (Arc::clone(&asked), Arc::clone(&mode));
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (a, m) = (Arc::clone(&a), Arc::clone(&m));
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 1024];
                    let body = loop {
                        let Ok(n) = stream.read(&mut chunk).await else { return };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                            let len: usize = head
                                .lines()
                                .find_map(|l| l.strip_prefix("content-length:"))
                                .and_then(|v| v.trim().parse().ok())
                                .unwrap_or(0);
                            if buf.len() >= end + 4 + len {
                                break buf[end + 4..end + 4 + len].to_vec();
                            }
                        }
                    };
                    let nonce = serde_json::from_slice::<serde_json::Value>(&body)
                        .ok()
                        .and_then(|v| v["nonce"].as_str().map(str::to_owned))
                        .unwrap_or_default();
                    a.lock().expect("asked").push(nonce.clone());
                    let mode = *m.lock().expect("mode");
                    let (status, reason, body) = match mode {
                        AgentMode::Pass => (200, "OK", serde_json::json!({
                            "attestation_jwt": fake_token(&nonce), "attestation_id": "0", "tcb_status": "UpToDate", "nonce": nonce
                        }).to_string()),
                        AgentMode::NotPassed => (403, "Forbidden", serde_json::json!({
                            "error": "the attestation did not pass", "tcb_status": "OutOfDate"
                        }).to_string()),
                        AgentMode::WrongNonce => (200, "OK", serde_json::json!({
                            "attestation_jwt": fake_token("other"), "attestation_id": "0", "tcb_status": "UpToDate",
                            "nonce": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                        }).to_string()),
                        AgentMode::Garbage => (200, "OK", "not json".to_owned()),
                        AgentMode::Unavailable => (502, "Bad Gateway", serde_json::json!({"error": "no"}).to_string()),
                        AgentMode::Hang => {
                            tokio::time::sleep(Duration::from_secs(3600)).await;
                            return;
                        }
                    };
                    let answer = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(answer.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self { path, asked, mode }
    }
}

impl Drop for FakeAgent {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// What the fake OpenAI server saw.
#[derive(Debug, Default, Clone)]
pub struct Seen {
    /// Each request: method, path, its headers, its body.
    pub requests: Vec<(String, String, HeaderMap, Vec<u8>)>,
}

/// A fake OpenAI-compatible server on a loopback port.
pub struct FakeOpenAi {
    /// Its address.
    pub addr: SocketAddr,
    /// What it saw.
    pub seen: Arc<Mutex<Seen>>,
}

/// The bytes the fake answers to `GET /v1/models`.
pub const MODELS: &str = r#"{"object":"list","data":[{"id":"tiny","object":"model"}]}"#;

impl FakeOpenAi {
    /// Started on 127.0.0.1, port chosen by the system.
    pub async fn start() -> Self {
        let seen = Arc::new(Mutex::new(Seen::default()));
        let record = |method: &'static str, path: &'static str, seen: Arc<Mutex<Seen>>| {
            move |headers: HeaderMap, body: Bytes| {
                let seen = Arc::clone(&seen);
                async move {
                    seen.lock().expect("seen").requests.push((method.to_owned(), path.to_owned(), headers, body.to_vec()));
                    let asked: serde_json::Value = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
                    if asked["slow"].as_bool() == Some(true) {
                        tokio::time::sleep(Duration::from_secs(30)).await;
                    }
                    if asked["sse"].as_bool() == Some(true) {
                        return ([("content-type", "text/event-stream")], "data: {}\n\n".to_owned()).into_response();
                    }
                    if let Some(n) = asked["big"].as_u64() {
                        let n = usize::try_from(n).unwrap_or(0);
                        return ([("content-type", "application/json")], "x".repeat(n)).into_response();
                    }
                    if asked["fail"].as_bool() == Some(true) {
                        return (StatusCode::BAD_REQUEST, [("content-type", "application/json")], r#"{"error":"vllm says no"}"#.to_owned()).into_response();
                    }
                    if asked["stream"].as_bool() == Some(true) && asked["nostream"].as_bool() != Some(true) {
                        return sse_answer(&asked);
                    }
                    if method == "GET" {
                        return ([("content-type", "application/json")], MODELS.to_owned()).into_response();
                    }
                    let answer = serde_json::json!({ "object": "chat.completion", "echo": asked, "path": path });
                    ([("content-type", "application/json")], answer.to_string()).into_response()
                }
            }
        };
        let app = Router::new()
            .route("/v1/chat/completions", post(record("POST", "/v1/chat/completions", Arc::clone(&seen))))
            .route("/v1/completions", post(record("POST", "/v1/completions", Arc::clone(&seen))))
            .route("/v1/embeddings", post(record("POST", "/v1/embeddings", Arc::clone(&seen))))
            .route("/v1/models", get(record("GET", "/v1/models", Arc::clone(&seen))))
            .route("/v1/other", post(record("POST", "/v1/other", Arc::clone(&seen))));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self { addr, seen }
    }
}

/// The events of a fake stream, as a body.
struct Events(tokio::sync::mpsc::Receiver<Result<Bytes, std::io::Error>>);

impl futures_core::Stream for Events {
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

/// The server-sent events the fake answers a `"stream": true` request with:
/// `events` (3) events `data: {"n":i,"prompt":...}`, each its own write 10
/// ms apart, an event of `bytes` bytes first when asked, then `data:
/// [DONE]`; `"cut": true` breaks the connection after two events.
pub fn sse_events(asked: &serde_json::Value) -> Vec<Vec<u8>> {
    let prompt = asked["prompt"].as_str().unwrap_or("");
    let mut out = Vec::new();
    if let Some(n) = asked["bytes"].as_u64() {
        out.push(format!("data: {}\n\n", "y".repeat(usize::try_from(n).unwrap_or(0))).into_bytes());
    }
    for i in 0..asked["events"].as_u64().unwrap_or(3) {
        out.push(format!("data: {}\n\n", serde_json::json!({ "n": i, "prompt": prompt })).into_bytes());
    }
    out.push(b"data: [DONE]\n\n".to_vec());
    out
}

fn sse_answer(asked: &serde_json::Value) -> axum::response::Response {
    let events = sse_events(asked);
    let cut = asked["cut"].as_bool() == Some(true);
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    tokio::spawn(async move {
        for (i, e) in events.into_iter().enumerate() {
            if cut && i == 2 {
                let _ = tx.send(Err(std::io::Error::other("cut"))).await;
                return;
            }
            if tx.send(Ok(Bytes::from(e))).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
    ([("content-type", "text/event-stream")], axum::body::Body::from_stream(Events(rx))).into_response()
}

/// A key maker whose keys are derived from a fixed input per `key_id`, so a
/// test can hold the gateway's key.
pub const fn derived_key(key_id: u8) -> [u8; 32] {
    [key_id; 32]
}

/// A client of the one suite (MLKEM1024-P384, HKDF-SHA384, AES-256-GCM),
/// the proxy's role, written in the test from RFC 9458 sections 4.3 and 4.4:
/// the `ohttp` crate has neither this KEM nor AES-256-GCM.
pub struct Client {
    secret: Vec<u8>,
    chunked_secret: Vec<u8>,
    enc: Vec<u8>,
}

/// Encapsulate `inner` to the key configuration `config`.
pub fn encapsulate(config: &[u8], inner: &[u8]) -> (Vec<u8>, Client) {
    use hpke::{Deserializable as _, Serializable as _};
    assert_eq!(config.len(), crate::keys::KEY_CONFIG_LEN, "a configuration of the one suite");
    assert_eq!(config[1..3], crate::keys::KEM_ID.to_be_bytes(), "MLKEM1024-P384");
    let pk = <hpke::kem::MlKem1024P384 as hpke::Kem>::PublicKey::from_bytes(&config[3..3 + crate::keys::PK_LEN])
        .expect("an MLKEM1024-P384 key");
    let [k0, k1] = crate::keys::KEM_ID.to_be_bytes();
    let header = [config[0], k0, k1, 0x00, 0x02, 0x00, 0x02];
    let mut info = b"message/bhttp request\0".to_vec();
    info.extend_from_slice(&header);
    let (encapped, mut ctx) = hpke::setup_sender::<hpke::aead::AesGcm256, hpke::kdf::HkdfSha384, hpke::kem::MlKem1024P384>(
        &hpke::OpModeS::Base,
        &pk,
        &info,
    )
    .expect("SetupBaseS");
    let ct = ctx.seal(inner, b"").expect("seal");
    let mut secret = vec![0u8; 32];
    ctx.export(b"message/bhttp response", &mut secret).expect("export");
    let mut chunked_secret = vec![0u8; 32];
    ctx.export(b"message/bhttp chunked response", &mut chunked_secret).expect("export");
    let enc = encapped.to_bytes().to_vec();
    let mut request = header.to_vec();
    request.extend_from_slice(&enc);
    request.extend_from_slice(&ct);
    (request, Client { secret, chunked_secret, enc })
}

impl Client {
    /// Open an encapsulated response, or `None`.
    pub fn open(&self, sealed: &[u8]) -> Option<Vec<u8>> {
        response_open(&self.secret, &self.enc, sealed)
    }

    /// Open a chunked response.
    ///
    /// # Errors
    ///
    /// What [`open_chunked`] refuses.
    pub fn open_chunked(&self, body: &[u8]) -> Result<ChunksOpened, &'static str> {
        open_chunked(&self.chunked_secret, &self.enc, body)
    }
}

/// A chunked response opened: each chunk's plaintext, and whether its final
/// chunk was read.
#[derive(Debug, Default)]
pub struct ChunksOpened {
    /// The plaintexts, the final chunk's last.
    pub chunks: Vec<Vec<u8>>,
    /// The final chunk was read and opened.
    pub finished: bool,
}

fn read_varint(body: &[u8], at: &mut usize) -> Option<u64> {
    let first = *body.get(*at)?;
    let size = 1usize << (first >> 6);
    let raw = body.get(*at..*at + size)?;
    *at += size;
    let mut n = u64::from(first & 0x3f);
    for b in &raw[1..] {
        n = (n << 8) | u64::from(*b);
    }
    Some(n)
}

/// `draft-ietf-ohai-chunked-ohttp-05` section 6.2 read in the test, apart
/// from the gateway's sealer, on the one suite (its response keys derived
/// with HKDF-SHA384, the suite's KDF): the response nonce, then length-prefixed
/// chunks opened in order (nonce XOR counter, AAD empty), then the chunk of
/// length 0 to the end, opened with the AAD `"final"`. A body that ends
/// before its final chunk is `finished: false`; a chunk that does not open
/// is an error.
///
/// # Errors
///
/// `"short"`, `"inside a chunk"`, `"does not open"`.
pub fn open_chunked(secret: &[u8], enc: &[u8], body: &[u8]) -> Result<ChunksOpened, &'static str> {
    use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
    let nk = secret.len();
    if body.len() < nk {
        return Err("short");
    }
    let (response_nonce, mut rest) = body.split_at(nk);
    let mut salt = enc.to_vec();
    salt.extend_from_slice(response_nonce);
    let hk = hkdf::Hkdf::<sha2::Sha384>::new(Some(&salt), secret);
    let mut key = vec![0u8; nk];
    hk.expand(b"key", &mut key).map_err(|_| "short")?;
    let mut base = [0u8; 12];
    hk.expand(b"nonce", &mut base).map_err(|_| "short")?;
    let cipher = aes_gcm::Aes256Gcm::new_from_slice(&key).map_err(|_| "short")?;
    let mut out = ChunksOpened::default();
    let mut counter = 0u64;
    while !rest.is_empty() {
        let mut at = 0;
        let len = read_varint(rest, &mut at).ok_or("inside a chunk")?;
        let mut nonce = base;
        for (o, c) in nonce[4..].iter_mut().zip(counter.to_be_bytes()) {
            *o ^= c;
        }
        let (ciphertext, aad, remaining) = if len == 0 {
            (&rest[at..], &b"final"[..], &rest[rest.len()..])
        } else {
            let end = at + usize::try_from(len).map_err(|_| "inside a chunk")?;
            let piece = rest.get(at..end).ok_or("inside a chunk")?;
            (piece, &b""[..], &rest[end..])
        };
        let plain = cipher
            .decrypt(&aes_gcm::Nonce::from(nonce), Payload { msg: ciphertext, aad })
            .map_err(|_| "does not open")?;
        out.chunks.push(plain);
        counter += 1;
        rest = remaining;
        if len == 0 {
            out.finished = true;
        }
    }
    Ok(out)
}

/// RFC 9458 section 4.4 read in the test, on the one suite: the response
/// nonce of `max(Nn, Nk)` bytes, HKDF-SHA384 (the suite's KDF) over
/// `enc ‖ response_nonce` and the exported secret, "key" and "nonce",
/// AES-GCM (16 or 32 bytes of key).
pub fn response_open(secret: &[u8], enc: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    response_open_with(crate::frame::ResponseKdf::Sha384, secret, enc, sealed)
}

/// The same with the response KDF `kdf`: HKDF-SHA256 for the `ohttp` crate's suites
/// and RFC 9458's example.
pub fn response_open_with(kdf: crate::frame::ResponseKdf, secret: &[u8], enc: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    use aes_gcm::aead::{Aead as _, KeyInit as _};
    let key_len = secret.len();
    if sealed.len() < key_len {
        return None;
    }
    let (response_nonce, ct) = sealed.split_at(key_len);
    let mut salt = enc.to_vec();
    salt.extend_from_slice(response_nonce);
    let mut key = vec![0u8; key_len];
    let mut iv = [0u8; 12];
    if kdf == crate::frame::ResponseKdf::Sha256 {
        let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(&salt), secret);
        hk.expand(b"key", &mut key).ok()?;
        hk.expand(b"nonce", &mut iv).ok()?;
    } else {
        let hk = hkdf::Hkdf::<sha2::Sha384>::new(Some(&salt), secret);
        hk.expand(b"key", &mut key).ok()?;
        hk.expand(b"nonce", &mut iv).ok()?;
    }
    let nonce = aes_gcm::Nonce::from(iv);
    match key_len {
        16 => aes_gcm::Aes128Gcm::new_from_slice(&key).ok()?.decrypt(&nonce, ct).ok(),
        32 => aes_gcm::Aes256Gcm::new_from_slice(&key).ok()?.decrypt(&nonce, ct).ok(),
        _ => None,
    }
}

/// The start of the test clock.
pub const T0: u64 = 1_800_000_000;

/// A gateway on 127.0.0.1 with the test's clock and bounds.
pub struct TestGateway {
    /// Its address.
    pub addr: SocketAddr,
    /// Its state.
    pub state: Arc<GatewayState>,
    /// The clock, Unix seconds, moved by the test.
    pub now: Arc<AtomicU64>,
}

/// What a test may change of the gateway.
pub struct Options {
    /// The configuration.
    pub config: Config,
    /// Requests remembered per key.
    pub max_seen: usize,
    /// The attestation queue.
    pub queue: AttestQueue,
    /// The per-address bound.
    pub limit: RateLimit,
}

impl Options {
    /// The defaults, the agent at `socket`, the inference server at `upstream`.
    pub fn new(socket: &str, upstream: SocketAddr) -> Self {
        let mut config = Config::from_vars(&|_| None).expect("defaults");
        config.agent_socket = socket.to_owned();
        config.upstream = upstream;
        config.upstream_timeout = Duration::from_secs(2);
        // The tests of the relay and the envelope check no key; those of
        // CI-2c set a list (`with_api_keys`).
        config.api_keys = None;
        Self {
            config,
            max_seen: crate::keys::MAX_SEEN,
            queue: AttestQueue::with(Duration::ZERO, crate::attestation::QUEUE_MAX),
            limit: RateLimit::new(),
        }
    }
}

impl Options {
    /// The same, with API keys required against the list at `path`.
    pub fn with_api_keys(mut self, path: &str) -> Self {
        self.config.api_keys = Some(path.to_owned());
        self
    }
}

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// A path for a file that does not exist yet.
pub fn temp_file_path(what: &str) -> String {
    let mut p: PathBuf = std::env::temp_dir();
    p.push(format!("occam-ci-gateway-test-{}-{}-{what}", std::process::id(), rand_suffix()));
    p.to_string_lossy().into_owned()
}

impl TestGateway {
    /// Started with `options`.
    pub async fn start(options: Options) -> Self {
        let now = Arc::new(AtomicU64::new(T0));
        let clock_now = Arc::clone(&now);
        let config = options.config;
        let ring = KeyRing::new(T0, config.key_lifetime_secs, config.key_grace_secs, options.max_seen, derived_key, 7)
            .expect("the first key");
        let upstream = Upstream::new(config.upstream, config.upstream_timeout, config.max_response_bytes).expect("client");
        let api_keys = config.api_keys.as_ref().map_or(crate::api_keys::ApiKeys::Off, crate::api_keys::ApiKeys::file);
        let state = Arc::new(GatewayState {
            api_keys,
            in_flight: Arc::new(tokio::sync::Semaphore::new(config.max_in_flight)),
            ring: Mutex::new(ring),
            queue: options.queue,
            limit: options.limit,
            upstream,
            clock: Box::new(move || clock_now.load(Ordering::SeqCst)),
            publish_attempt: AtomicU64::new(0),
            config,
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let app = server::router(Arc::clone(&state));
        let header_timeout = state.config.header_timeout;
        let max_connections = state.config.max_connections;
        tokio::spawn(server::serve(listener, app, header_timeout, max_connections, std::future::pending::<()>()));
        Self { addr, state, now }
    }

    /// The URL of `path`.
    pub fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    /// Move the clock to `T0 + secs`.
    pub fn at(&self, secs: u64) {
        self.now.store(T0 + secs, Ordering::SeqCst);
    }
}

/// An HTTP client of the tests.
pub fn http() -> reqwest::Client {
    reqwest::Client::builder().no_proxy().build().expect("client")
}

/// A known-length Binary HTTP request.
pub fn bhttp_request(method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut m = Message::request(method.as_bytes().to_vec(), b"https".to_vec(), b"gateway".to_vec(), path.as_bytes().to_vec());
    for (n, v) in headers {
        m.put_header(*n, *v);
    }
    m.write_content(body);
    let mut out = Vec::new();
    m.write_bhttp(Mode::KnownLength, &mut out).expect("bhttp");
    out
}

/// An inner response read back: status, content type, body.
pub fn read_bhttp_response(bytes: &[u8]) -> (u16, Option<String>, Vec<u8>) {
    let m = Message::read_bhttp(&mut std::io::Cursor::new(bytes)).expect("a Binary HTTP response");
    let status = m.control().status().expect("a status").code();
    let ct = m.header().get(b"content-type").map(|v| String::from_utf8_lossy(v).into_owned());
    (status, ct, m.content().to_vec())
}

/// The current key configuration the gateway lists.
pub async fn current_config(gw: &TestGateway) -> Vec<u8> {
    let listing: serde_json::Value = http().get(gw.url("/ci/v1/keys")).send().await.expect("keys").json().await.expect("json");
    let text = listing["keys"][0]["key_config"].as_str().expect("key_config").to_owned();
    occam_shared::crypto::base64url_decode(&text).expect("base64url")
}

/// Encapsulate `inner` to `config`, POST it, and give the outer status, the
/// raw answer and the client's response context.
pub async fn post_encapsulated(gw: &TestGateway, config: &[u8], inner: &[u8]) -> (u16, Vec<u8>, Client, Vec<u8>) {
    let (request, response) = encapsulate(config, inner);
    let (status, body) = post_raw(gw, &request).await;
    (status, body, response, request)
}

/// POST raw bytes as `message/ohttp-req`.
pub async fn post_raw(gw: &TestGateway, body: &[u8]) -> (u16, Vec<u8>) {
    let answer = http()
        .post(gw.url("/ci/v1/ohttp"))
        .header("content-type", "message/ohttp-req")
        .body(body.to_vec())
        .send()
        .await
        .expect("sent");
    let status = answer.status().as_u16();
    (status, answer.bytes().await.expect("body").to_vec())
}

/// The `code` of a JSON error body.
pub fn code_of(body: &[u8]) -> String {
    let v: serde_json::Value = serde_json::from_slice(body).expect("a JSON error");
    v["error"]["code"].as_str().expect("a code").to_owned()
}

/// One round trip through the envelope: the inner answer.
pub async fn round_trip(gw: &TestGateway, inner: &[u8]) -> (u16, Option<String>, Vec<u8>) {
    let config = current_config(gw).await;
    let (status, body, response, _) = post_encapsulated(gw, &config, inner).await;
    assert_eq!(status, 200, "outer status, body {}", String::from_utf8_lossy(&body));
    let plain = response.open(&body).expect("the answer opens");
    read_bhttp_response(&plain)
}
