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
}
