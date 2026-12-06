//! Time limits on every HTTP call the agent makes.
//!
//! # Why (2026-10-05, audit of 2026-10-03)
//!
//! No client of the agent had a timeout of any kind: not the enrolment
//! client, not the mTLS client every heartbeat, attestation, renewal and
//! secret claim goes through. A control plane - or anything in between, an
//! ingress, a proxy, a half-open TCP connection - that accepted a connection
//! and never answered froze the call for ever. In the heartbeat loop that is
//! the whole agent: no heartbeat, no attestation, no renewal, and its
//! certificate expiring under it while its log shows nothing after the last
//! request. At bootstrap it is a process systemd never restarts, because it
//! never fails.
//!
//! Every client is built through one of the two functions below, and a test
//! holds the call sites to it.
//!
//! # The values
//!
//! [`CONNECT_TIMEOUT`] bounds the TCP connection (and the TLS handshake is
//! part of the request). [`REQUEST_TIMEOUT`] bounds a whole request, answer
//! included. It is above the bounds the control plane puts on itself - api-gw
//! gives enrollment-svc 30 s, enrollment-svc gives verifier-svc 30 s
//! (`occam_shared::http::build_internal_http_client(30)`), so a slow but
//! genuine enrolment answers inside it - and far below anything that looks
//! like a hang.
//!
//! The revocation stream is the exception: it is a response that never ends,
//! so an overall timeout would cut it after [`REQUEST_TIMEOUT`] every time.
//! Its client ([`streaming`]) bounds the connection only, and the watcher
//! bounds the headers and every read with
//! `occam_shared::revocation_stream::IDLE_TIMEOUT`, as it did before.
//!
//! # Size limits on every answer (SEC-AGENT-BODY-1)
//!
//! A time limit is not a size limit: whoever answers the agent's TLS
//! connection (the control plane, its ingress, a customer's share releaser)
//! could send as many bytes as the link carries in [`REQUEST_TIMEOUT`], on
//! every heartbeat, and `Response::json()` or `text()` buffered them all, in
//! a confidential VM sized for its workload. Every answer the agent reads is
//! now read through [`json_capped`] or [`excerpt`], with a bound per answer
//! ([`NONCE_MAX`], [`ATTEST_RESULT_MAX`], [`ENROL_ANSWER_MAX`],
//! [`HEARTBEAT_MAX`], [`RELEASE_MAX`], [`REFUSAL_EXCERPT_MAX`]): a
//! `Content-Length` above it is refused before a byte is read, and a body
//! that grows past it is refused at the chunk that crosses it, the error
//! naming the bound. A test reads the sources and refuses a bare
//! `.json()`, `.text()` or `.bytes()` on a response. The signed policy set
//! (`k8s_policy::fetch`) and the OKMS answer (`okms_source`) had bounds of
//! their own already and keep them.

use std::time::Duration;

/// The longest a TCP connection to the control plane may take to open.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The longest one request may take, from sending it to the end of its
/// answer.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// The control plane's own bound on the calls an enrolment makes inside it
/// (api-gw → enrollment-svc → verifier-svc, 30 s each).
const CONTROL_PLANE_INTERNAL_BOUND_SECS: u64 = 30;

// Checked on every build, release included: above the control plane's own
// bound, so a slow but genuine enrolment is not cut short, and the connection
// bound the smaller of the two.
const _: () = {
    assert!(REQUEST_TIMEOUT.as_secs() > CONTROL_PLANE_INTERNAL_BOUND_SECS);
    assert!(CONNECT_TIMEOUT.as_secs() < REQUEST_TIMEOUT.as_secs());
};

/// A client for request/response calls: connection and whole request bounded.
pub fn bounded(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    with_limits(builder, CONNECT_TIMEOUT, REQUEST_TIMEOUT)
}

/// A client for the revocation stream: the connection bounded, the response
/// not (it never ends), its idle time bounded by the watcher.
pub fn streaming(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    builder.connect_timeout(CONNECT_TIMEOUT)
}

/// The two limits of [`bounded`], separate from their values so a test can
/// use short ones.
fn with_limits(
    builder: reqwest::ClientBuilder,
    connect: Duration,
    request: Duration,
) -> reqwest::ClientBuilder {
    builder.connect_timeout(connect).timeout(request)
}

/// The longest nonce answer read (`/v1/nonce`, `/v1/enroll/nonce`, a
/// share releaser's `GET /nonce`): a few dozen bytes of JSON in practice.
pub const NONCE_MAX: usize = 16 * 1024;

/// The longest attestation answer read (`/v1/attest`): the signed result and
/// its claims, a GPU claim per GPU included, a few KiB in practice.
pub const ATTEST_RESULT_MAX: usize = 256 * 1024;

/// The longest enrolment or renewal answer read: the certificate, its chain
/// and the CA bundle during a root rotation, a few KiB in practice.
pub const ENROL_ANSWER_MAX: usize = 256 * 1024;

/// The longest heartbeat answer read: a handful of fields.
pub const HEARTBEAT_MAX: usize = 64 * 1024;

/// The longest secret release read, from the control plane or a share
/// releaser: a secret is stored in a body of at most 256 KiB (api-gw's
/// `DEFAULT_BODY_LIMIT`), wrapped to the enclave's keys and encoded again.
pub const RELEASE_MAX: usize = 1024 * 1024;

/// The most of a refusal's body read, for its error code and the log line.
/// Read up to here and no further: a longer refusal is cut, never an error.
pub const REFUSAL_EXCERPT_MAX: usize = 16 * 1024;

/// Why a bounded answer could not be used.
#[derive(Debug)]
pub enum BodyError {
    /// The answer is longer than the bound (announced, or read).
    TooLarge {
        /// The bound, in bytes.
        max: usize,
    },
    /// The body could not be read (the connection failed, the time ran out).
    Unreadable(String),
    /// The body is not the JSON expected.
    NotJson(String),
}

impl std::fmt::Display for BodyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge { max } => write!(f, "the answer is larger than {max} bytes, the most this agent reads"),
            Self::Unreadable(e) => write!(f, "the answer could not be read: {e}"),
            Self::NotJson(e) => write!(f, "{e}"),
        }
    }
}

/// At most `max` bytes of `response`'s body: a `Content-Length` above it, or
/// more bytes read than it, refused before the rest is buffered.
///
/// # Errors
///
/// [`BodyError::TooLarge`] past `max`, [`BodyError::Unreadable`] when the
/// body cannot be read.
pub async fn read_capped(mut response: reqwest::Response, max: usize) -> Result<Vec<u8>, BodyError> {
    if response.content_length().is_some_and(|n| n > max as u64) {
        return Err(BodyError::TooLarge { max });
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| BodyError::Unreadable(e.to_string()))? {
        if body.len() + chunk.len() > max {
            return Err(BodyError::TooLarge { max });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// `response`'s body, at most `max` bytes, read as `T`.
///
/// # Errors
///
/// As [`read_capped`], and [`BodyError::NotJson`] when the body is not `T`.
pub async fn json_capped<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
    max: usize,
) -> Result<T, BodyError> {
    let body = read_capped(response, max).await?;
    serde_json::from_slice(&body).map_err(|e| BodyError::NotJson(e.to_string()))
}

/// The first [`REFUSAL_EXCERPT_MAX`] bytes of a refusal's body, as text:
/// read up to the bound and no further, the rest left unread. Empty when the
/// body cannot be read, as `text().await.unwrap_or_default()` was.
pub async fn excerpt(mut response: reqwest::Response) -> String {
    let mut body = Vec::new();
    while body.len() < REFUSAL_EXCERPT_MAX {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                let room = REFUSAL_EXCERPT_MAX - body.len();
                body.extend_from_slice(&chunk[..chunk.len().min(room)]);
            }
            Ok(None) | Err(_) => break,
        }
    }
    String::from_utf8_lossy(&body).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A server that accepts every connection and never says a word - the
    /// failure this module exists for. Returns its address; the listener
    /// lives as long as the test's runtime.
    async fn silent_server() -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("address");
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                // Kept open, never read, never answered.
                tokio::spawn(async move {
                    let _held = socket;
                    std::future::pending::<()>().await;
                });
            }
        });
        addr
    }

    /// A request to a server that never answers fails as a timeout, inside
    /// the limit - it does not hang.
    #[tokio::test]
    async fn a_server_that_never_answers_times_out() {
        let addr = silent_server().await;
        let client = with_limits(
            reqwest::Client::builder(),
            Duration::from_millis(500),
            Duration::from_millis(300),
        )
        .build()
        .expect("client");

        let outcome = tokio::time::timeout(
            Duration::from_secs(10),
            client.get(format!("http://{addr}/v1/heartbeat")).send(),
        )
        .await
        .expect("the request hung past ten seconds: the client has no request timeout");
        let err = outcome.expect_err("a server that never answers produced a response");
        assert!(err.is_timeout(), "expected a timeout, got {err}");
    }

    /// Every client the agent builds goes through `bounded` or `streaming`.
    ///
    /// Read from the sources, because a client built without them compiles,
    /// runs and passes every other test - until a control plane stops
    /// answering. Every `.rs` file under `src/` is read at test time (not a
    /// hand-kept list: a client added in a module nobody listed would have
    /// passed), and a `Client::builder()` in any of them must be wrapped, or
    /// this fails and names the file.
    #[test]
    fn every_client_builder_is_bounded() {
        fn rust_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).expect("read src/") {
                let path = entry.expect("entry").path();
                if path.is_dir() {
                    rust_files(&path, out);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    out.push(path);
                }
            }
        }
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        rust_files(&src, &mut files);
        assert!(files.len() > 10, "src/ read as {} files: the walk is not reading the crate", files.len());
        let mut builders = 0;
        for path in &files {
            let text = std::fs::read_to_string(path).expect("source");
            // Production code only: the test modules build throwaway clients.
            // Cut at the inline test module, not at the first `#[cfg(test)]`:
            // main.rs declares `#[cfg(test)] mod test_http;` near its top, and
            // cutting there hid the two clients main.rs builds (2026-10-05).
            let production = text.find("#[cfg(test)]\nmod tests {").map_or(text.as_str(), |i| &text[..i]);
            for line in production.lines().filter(|l| l.contains("Client::builder()")) {
                builders += 1;
                assert!(
                    line.contains("http_limits::bounded(") || line.contains("http_limits::streaming("),
                    "{}: an HTTP client built without a time limit: `{}`",
                    path.display(),
                    line.trim()
                );
            }
        }
        // The enrolment client, the mTLS request client, the stream's, the
        // WireGuard admission socket's (k8s_wg::HttpFetch, K8S-10), and the
        // customer's OKMS client (okms_source::OkmsClient, the key mode okms).
        assert_eq!(builders, 5, "the clients this test was written for are not all where it looks");
    }

    /// A server that answers every request with `head` then, when
    /// `endless`, chunks of 4 KiB for as long as the client reads: the
    /// answer the size limits exist for. Returns its address.
    async fn talkative_server(head: String, endless: bool) -> std::net::SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("address");
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let head = head.clone();
                tokio::spawn(async move {
                    let mut seen = Vec::new();
                    let mut buf = [0_u8; 1024];
                    while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                        match socket.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => seen.extend_from_slice(&buf[..n]),
                        }
                    }
                    if socket.write_all(head.as_bytes()).await.is_err() {
                        return;
                    }
                    let chunk = format!("1000\r\n{}\r\n", "a".repeat(4096));
                    while endless && socket.write_all(chunk.as_bytes()).await.is_ok() {}
                });
            }
        });
        addr
    }

    async fn get(addr: std::net::SocketAddr) -> reqwest::Response {
        bounded(reqwest::Client::builder())
            .build()
            .expect("client")
            .get(format!("http://{addr}/v1/heartbeat"))
            .send()
            .await
            .expect("an answer")
    }

    /// A `Content-Length` past the bound is refused before the body is read,
    /// and the error names the bound.
    #[tokio::test]
    async fn an_answer_announced_past_its_bound_is_refused() {
        let body = "x".repeat(10_000);
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        let addr = talkative_server(head, false).await;
        let err = read_capped(get(addr).await, 1000).await.expect_err("10000 bytes read under a bound of 1000");
        assert!(matches!(err, BodyError::TooLarge { max: 1000 }), "{err}");
        assert!(err.to_string().contains("larger than 1000 bytes"), "{err}");
    }

    /// An answer with no length that never ends is refused at the chunk that
    /// crosses the bound: the read ends, within the time limit.
    #[tokio::test]
    async fn an_endless_answer_is_refused_at_its_bound() {
        let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_owned();
        let addr = talkative_server(head, true).await;
        let outcome = tokio::time::timeout(Duration::from_secs(20), read_capped(get(addr).await, HEARTBEAT_MAX))
            .await
            .expect("the bounded read did not end: it buffers an endless answer");
        assert!(matches!(outcome, Err(BodyError::TooLarge { max: HEARTBEAT_MAX })), "{outcome:?}");
    }

    /// An answer within its bound is read whole, and as JSON.
    #[tokio::test]
    async fn an_answer_within_its_bound_is_read() {
        let body = r#"{"nonce":"abc"}"#;
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        let addr = talkative_server(head, false).await;
        let value: serde_json::Value = json_capped(get(addr).await, NONCE_MAX).await.expect("read");
        assert_eq!(value["nonce"], "abc");
    }

    /// A refusal's excerpt stops at its bound, of an endless answer too.
    #[tokio::test]
    async fn a_refusal_excerpt_stops_at_its_bound() {
        let head = "HTTP/1.1 403 Forbidden\r\nTransfer-Encoding: chunked\r\n\r\n".to_owned();
        let addr = talkative_server(head, true).await;
        let text = tokio::time::timeout(Duration::from_secs(20), excerpt(get(addr).await))
            .await
            .expect("the excerpt did not end: it reads an endless refusal");
        assert_eq!(text.len(), REFUSAL_EXCERPT_MAX);
    }

    /// Every answer the agent reads goes through this module's readers.
    ///
    /// Read from the sources, as `every_client_builder_is_bounded` reads
    /// them: a bare `.json()`, `.text()` or `.bytes()` on a response
    /// compiles, runs and passes every other test, and buffers whatever the
    /// peer sends. Production code only (cut at the inline test module).
    #[test]
    fn every_answer_is_read_with_a_bound() {
        fn rust_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).expect("read src/") {
                let path = entry.expect("entry").path();
                if path.is_dir() {
                    rust_files(&path, out);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    out.push(path);
                }
            }
        }
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        rust_files(&src, &mut files);
        assert!(files.len() > 10, "src/ read as {} files: the walk is not reading the crate", files.len());
        let mut bounded_reads = 0;
        for path in &files {
            let text = std::fs::read_to_string(path).expect("source");
            let production = text.find("#[cfg(test)]\nmod tests {").map_or(text.as_str(), |i| &text[..i]);
            for line in production.lines() {
                let code = line.split("//").next().unwrap_or_default();
                for bare in [".json().await", ".json::<", ".text().await", ".bytes().await"] {
                    assert!(
                        !code.contains(bare),
                        "{}: an answer read without a size bound (`{bare}`): `{}`. Read it with \
                         http_limits::json_capped or http_limits::excerpt",
                        path.display(),
                        line.trim()
                    );
                }
                // `resp.json()` with its `.await` on the next line.
                let tail = code.trim_end();
                assert!(
                    !(tail.ends_with(".json()") || tail.ends_with(".text()") || tail.ends_with(".bytes()")),
                    "{}: an answer read without a size bound: `{}`",
                    path.display(),
                    line.trim()
                );
                bounded_reads += code.matches("http_limits::json_capped(").count()
                    + code.matches("http_limits::json_capped::<").count()
                    + code.matches("http_limits::excerpt(").count();
            }
        }
        // attestation.rs 3, enrollment.rs 4, loop_task.rs 2, secrets.rs 3.
        assert_eq!(bounded_reads, 12, "the bounded reads this test was written for are not all where it looks");
    }
}
