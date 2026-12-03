//! The workload socket: a fresh Attestation Result for a Relying Party's nonce.
//!
//! ```text
//!   workload ──POST /attest {"nonce": "<RP's nonce>"}──> /run/occam/agent.sock
//!   agent    ──POST /v1/nonce, quote, POST /v1/attest {nonce}──> control plane
//!   workload <──{"attestation_jwt": ..., "nonce": ...}──
//! ```
//!
//! # Why it exists
//!
//! A result lives for its whole lifetime - an hour by default - and until
//! 2026-09-24 the agent never sent a Relying Party nonce, so every result it
//! obtained was replayable for that hour by anyone who saw it. A workload that
//! wants to convince *its* Relying Party that it runs here now needs a result
//! carrying the RP's own nonce (`eat_nonce`, RFC 9711), and only the agent can
//! take the quote that obtains one. This socket is how a workload asks.
//!
//! # What it refuses, and how small it is kept
//!
//! - **Opt-in.** Served only when `OCCAM_AGENT_SOCKET` names a path.
//! - **Local and group-scoped.** A Unix socket, mode `0660`, group from
//!   `OCCAM_AGENT_SOCKET_GROUP` (a name or a number) or the agent's own. The
//!   socket is created under the process umask and set to `0660` at once;
//!   under the unit's default umask (`0022`) nobody but the agent's user can
//!   connect in between, because connecting needs write permission.
//! - **One request per connection, one connection at a time.** Each request
//!   costs a control-plane nonce and a quote, so a workload that floods this
//!   socket waits behind itself rather than multiplying the load.
//! - **Bounded.** 4 KiB of head, 1 KiB of body, `Content-Length` required and
//!   `Transfer-Encoding` refused, nothing after the body, five seconds to send
//!   the request and sixty for the attestation.
//! - **A nonce the result may carry.** `occam_shared::relying_party_nonce`:
//!   11 to 86 characters of base64url without padding, the canonical
//!   encoding of 8 to 64 bytes - the bound api-gw holds `POST /v1/attest` to
//!   and the share releaser's path is held to (one function since
//!   2026-10-06). Any other is answered 422 with the function's sentence,
//!   which names the bound.
//!
//! # What handing out a result costs
//!
//! Nothing secret. A result is not a credential: the control plane wraps every
//! secret to the key the enclave's quote committed to, and the reference share
//! releaser wraps its share to the same key. A process in the group that
//! obtains a result for a nonce of its choice can prove "this enclave passed,
//! just now" - which is exactly what the socket is for - and cannot open
//! anything released against it.

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

// The shared bound, under the names this module logged it with before it
// moved into occam-shared (2026-10-06).
use occam_shared::relying_party_nonce::{
    MAX_BYTES as RP_NONCE_MAX_BYTES, MIN_BYTES as RP_NONCE_MIN_BYTES,
};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::UnixListener;
use tokio::sync::watch;
use uuid::Uuid;

use crate::bootstrap::attestation::AttestationClient;
use crate::bootstrap::cert_store::CertStore;
use crate::config::AgentConfig;
use crate::quote_engine::QuoteEngine;

/// The largest request head accepted: request line and headers
/// (`local_http`, which frames both local sockets since K8S-6).
pub use crate::local_http::MAX_HEAD_BYTES;
/// The largest body accepted. `{"nonce": "<86 characters>"}` is under 100.
pub const MAX_BODY_BYTES: usize = 1024;
/// How long a client has to send its whole request.
const READ_TIMEOUT: Duration = Duration::from_secs(5);
/// How long one attestation may take before the client is told so.
const ATTEST_TIMEOUT: Duration = Duration::from_secs(60);

/// What a request buffer holds so far.
#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    /// Not a whole request yet; read more.
    Incomplete,
    /// A well-formed `POST /attest` carrying a nonce a result may carry.
    Attest {
        /// The Relying Party's nonce, as sent.
        nonce: String,
    },
    /// A request this socket will not serve, with the status to answer.
    Refused {
        /// HTTP status code.
        status: u16,
        /// One sentence for the client: a constant, or the shared nonce
        /// refusal, which states the bound (2026-10-06).
        reason: Cow<'static, str>,
    },
}

const fn refused(status: u16, reason: &'static str) -> Parsed {
    Parsed::Refused {
        status,
        reason: Cow::Borrowed(reason),
    }
}

/// The workload socket's route: `POST /attest`, a body of at most 1 KiB.
const ATTEST_ROUTE: crate::local_http::Route = crate::local_http::Route {
    target: "/attest",
    not_found: "this socket serves POST /attest and nothing else",
    wrong_method: "POST /attest with {\"nonce\": \"...\"}",
    max_body: MAX_BODY_BYTES,
    too_large: "the body is larger than 1 KiB",
};

/// Parse one HTTP/1.x request, or say why not.
///
/// A pure function of the bytes received, so every refusal is testable
/// without a socket. `Incomplete` only while the request could still become
/// valid: a head past [`MAX_HEAD_BYTES`] or a declared body past
/// [`MAX_BODY_BYTES`] is refused before the rest arrives. The framing is
/// `local_http::parse_framed`'s (K8S-6), unchanged.
#[must_use]
pub fn parse_request(buf: &[u8]) -> Parsed {
    match crate::local_http::parse_framed(buf, &ATTEST_ROUTE) {
        crate::local_http::Framed::Incomplete => Parsed::Incomplete,
        crate::local_http::Framed::Refused { status, reason } => Parsed::Refused { status, reason },
        crate::local_http::Framed::Body(body) => parse_body(body),
    }
}

/// `{"nonce": "..."}` and nothing else.
fn parse_body(body: &[u8]) -> Parsed {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        nonce: String,
    }
    let Ok(parsed) = serde_json::from_slice::<Body>(body) else {
        return refused(
            400,
            "the body must be {\"nonce\": \"...\"} and nothing else",
        );
    };
    // The bound api-gw holds `POST /v1/attest` to, and its sentence: a nonce
    // refused here would be refused there, after a server nonce and a quote.
    if let Err(refusal) = occam_shared::relying_party_nonce::check(&parsed.nonce) {
        return Parsed::Refused {
            status: 422,
            reason: Cow::Owned(refusal.to_string()),
        };
    }
    Parsed::Attest {
        nonce: parsed.nonce,
    }
}

/// A result obtained for a workload.
#[derive(Debug)]
pub struct Issued {
    /// The signed Attestation Result, carrying the nonce as `eat_nonce`.
    pub jwt: String,
    /// The control plane's record of this attestation.
    pub attestation_id: Uuid,
    /// The TCB status the verifier reported.
    pub tcb_status: String,
}

/// Why no result was obtained.
#[derive(Debug)]
pub enum Refusal {
    /// The attestation ran and did not pass.
    NotPassed {
        /// The TCB status the verifier reported.
        tcb_status: String,
    },
    /// The attestation could not be run, or returned no token.
    Unavailable(String),
}

/// Whatever obtains a result for a nonce: the agent, or a test's stand-in.
#[async_trait::async_trait]
pub trait ResultIssuer: Send + Sync {
    /// A fresh result for `nonce`, already checked by [`parse_request`].
    async fn issue(&self, nonce: &str) -> Result<Issued, Refusal>;
}

/// The agent's own issuer: a new quote, a new control-plane nonce, every time.
pub struct AgentIssuer {
    /// The agent's configuration.
    pub config: Arc<AgentConfig>,
    /// The enrolment identity.
    pub cert_store: Arc<CertStore>,
    /// The same client the heartbeat loop attests with.
    pub client: Arc<AttestationClient>,
    /// The TEE's quote engine.
    pub engine: Arc<dyn QuoteEngine>,
}

#[async_trait::async_trait]
impl ResultIssuer for AgentIssuer {
    async fn issue(&self, nonce: &str) -> Result<Issued, Refusal> {
        let Some(enclave_id) = self.cert_store.enclave_id().await else {
            return Err(Refusal::Unavailable(
                "this agent has no enclave identity".to_owned(),
            ));
        };
        let pubkey = self
            .cert_store
            .encryption_private_key()
            .await
            .and_then(|der| crate::bootstrap::enrollment::encryption_public_point(&der).ok());
        // The X-Wing key beside it (2026-10-24, lot PQ-2): the result names
        // both, so the workload's Relying Party can wrap with v2.
        let xwing = self.cert_store.encryption_xwing_key().await.map(|k| k.public_key());
        // And the MLKEM1024-P384 key (2026-12-02, lot PQ-4-KEM), for a v3 wrap.
        let mlkem = self.cert_store.encryption_mlkem1024p384_key().await.map(|k| k.public_key());
        let result = self
            .client
            .attest_with_keys(
                &self.config,
                enclave_id,
                self.engine.as_ref(),
                pubkey.as_deref(),
                crate::bootstrap::attestation::PqKeys { xwing: xwing.as_deref(), mlkem1024p384: mlkem.as_deref() },
                Some(nonce),
            )
            .await
            .map_err(|e| Refusal::Unavailable(format!("the attestation could not be run: {e}")))?;
        if !result.success {
            return Err(Refusal::NotPassed {
                tcb_status: result.tcb_status,
            });
        }
        let jwt = result.jwt.ok_or_else(|| {
            Refusal::Unavailable(
                "the control plane issued no token for this attestation".to_owned(),
            )
        })?;
        Ok(Issued {
            jwt,
            attestation_id: result.attestation_id,
            tcb_status: result.tcb_status,
        })
    }
}

/// One complete HTTP/1.1 response, `Connection: close` (`local_http`).
pub use crate::local_http::response;

/// Read until the buffer parses to something other than `Incomplete`.
async fn read_request<S: AsyncRead + Unpin>(stream: &mut S) -> Parsed {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    loop {
        let n = match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => {
                return refused(400, "the connection closed before the request was complete")
            }
            Ok(n) => n,
        };
        buf.extend_from_slice(&chunk[..n]);
        match parse_request(&buf) {
            Parsed::Incomplete if buf.len() > MAX_HEAD_BYTES + 4 + MAX_BODY_BYTES => {
                return refused(413, "the request is larger than this socket reads");
            }
            Parsed::Incomplete => {}
            done => return done,
        }
    }
}

/// Obtain the result for `nonce` and say how it went, as status and body.
async fn answer(issuer: &dyn ResultIssuer, nonce: &str) -> (u16, serde_json::Value) {
    match tokio::time::timeout(ATTEST_TIMEOUT, issuer.issue(nonce)).await {
        Err(_) => (
            504,
            serde_json::json!({ "error": "the attestation did not complete within 60 s" }),
        ),
        Ok(Ok(outcome)) => (
            200,
            serde_json::json!({
                "attestation_jwt": outcome.jwt,
                "attestation_id": outcome.attestation_id,
                "tcb_status": outcome.tcb_status,
                "nonce": nonce,
            }),
        ),
        Ok(Err(Refusal::NotPassed { tcb_status })) => (
            403,
            serde_json::json!({ "error": "the attestation did not pass", "tcb_status": tcb_status }),
        ),
        Ok(Err(Refusal::Unavailable(why))) => (502, serde_json::json!({ "error": why })),
    }
}

/// Serve one connection: one request, one response, then close.
pub async fn handle<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, issuer: &dyn ResultIssuer) {
    let (status, body) = match tokio::time::timeout(READ_TIMEOUT, read_request(&mut stream)).await {
        Err(_) => (
            408,
            serde_json::json!({ "error": "the request was not complete within 5 s" }),
        ),
        Ok(Parsed::Attest { nonce }) => answer(issuer, &nonce).await,
        Ok(Parsed::Refused { status, reason }) => (status, serde_json::json!({ "error": reason })),
        Ok(Parsed::Incomplete) => (400, serde_json::json!({ "error": "incomplete request" })),
    };
    tracing::info!(status, "workload socket: answered POST /attest");
    let _ = stream.write_all(&response(status, &body)).await;
    let _ = stream.shutdown().await;
}

/// The GID of `name` in an `/etc/group`-format text.
#[must_use]
pub fn gid_in_group_file(contents: &str, name: &str) -> Option<u32> {
    contents.lines().find_map(|line| {
        // name:password:gid:members
        let mut fields = line.split(':');
        if fields.next()? != name {
            return None;
        }
        fields.nth(1)?.parse().ok()
    })
}

/// `OCCAM_AGENT_SOCKET_GROUP`: a number as given, a name from `/etc/group`.
///
/// # Errors
///
/// `NotFound` when the name is in no group, or `/etc/group` cannot be read.
pub fn resolve_group(group: &str) -> std::io::Result<u32> {
    if let Ok(gid) = group.parse::<u32>() {
        return Ok(gid);
    }
    let contents = std::fs::read_to_string("/etc/group")?;
    gid_in_group_file(&contents, group).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("OCCAM_AGENT_SOCKET_GROUP: no group named {group} in /etc/group"),
        )
    })
}

/// Create the socket at `path`, mode `0660`, in `group` when one is named.
///
/// A stale socket from a previous run is replaced; anything else at `path` -
/// a file, a directory, a symlink - is refused rather than removed.
///
/// # Errors
///
/// Any I/O failure creating the directory, binding, or setting the mode or
/// the group, and `AlreadyExists` when `path` is taken by something that is
/// not a socket.
pub fn bind(path: &str, group: Option<&str>) -> std::io::Result<UnixListener> {
    use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};

    let p = std::path::Path::new(path);
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.file_type().is_socket() => std::fs::remove_file(p)?,
        Ok(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("{path} exists and is not a socket: refusing to replace it"),
            ))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    // Resolved before binding, so a bad group leaves no socket behind.
    let gid = group.map(resolve_group).transpose()?;
    let listener = UnixListener::bind(p)?;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o660))?;
    if let Some(gid) = gid {
        std::os::unix::fs::chown(p, None, Some(gid))?;
    }
    Ok(listener)
}

/// Accept connections one at a time until shutdown, then remove the socket.
#[allow(
    clippy::needless_pass_by_value,
    reason = "spawned: the task must own the listener and the issuer"
)]
pub async fn serve(
    listener: UnixListener,
    path: String,
    issuer: Arc<dyn ResultIssuer>,
    mut shutdown: watch::Receiver<bool>,
) {
    tracing::info!(
        path = %path,
        "workload socket listening: POST /attest {{\"nonce\"}} answers a result bound to it \
         ({RP_NONCE_MIN_BYTES} to {RP_NONCE_MAX_BYTES} bytes, base64url)"
    );
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    if let Ok(cred) = stream.peer_cred() {
                        tracing::info!(uid = cred.uid(), gid = cred.gid(), "workload socket: connection");
                    }
                    // Inline, not spawned: one at a time, on purpose.
                    tokio::select! {
                        _ = shutdown.changed() => break,
                        () = handle(stream, issuer.as_ref()) => {}
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "workload socket: accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
        }
    }
    let _ = std::fs::remove_file(&path);
    tracing::info!(path = %path, "workload socket closed");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(method: &str, target: &str, body: &str) -> Vec<u8> {
        format!(
            "{method} {target} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    fn status_of(p: &Parsed) -> u16 {
        match p {
            Parsed::Refused { status, .. } => *status,
            Parsed::Attest { .. } => 200,
            Parsed::Incomplete => 0,
        }
    }

    fn nonce32() -> String {
        occam_shared::crypto::base64url_encode(&[0x42; 32])
    }

    #[test]
    fn a_well_formed_request_yields_its_nonce() {
        let n = nonce32();
        let got = parse_request(&req("POST", "/attest", &format!(r#"{{"nonce":"{n}"}}"#)));
        assert_eq!(got, Parsed::Attest { nonce: n });
    }

    #[test]
    fn a_partial_request_is_incomplete_not_refused() {
        let full = req(
            "POST",
            "/attest",
            &format!(r#"{{"nonce":"{}"}}"#, nonce32()),
        );
        for cut in [0, 10, 40, full.len() - 1] {
            assert_eq!(
                parse_request(&full[..cut]),
                Parsed::Incomplete,
                "cut at {cut}"
            );
        }
    }

    #[test]
    fn every_other_request_is_refused_with_its_status() {
        let ok_body = format!(r#"{{"nonce":"{}"}}"#, nonce32());
        let cases = [
            (req("GET", "/attest", ""), 405),
            (req("POST", "/other", &ok_body), 404),
            (req("POST", "/attest", r#"{"nonce":"c2hvcnQ"}"#), 422),
            (req("POST", "/attest", r#"{"nonce":"x","extra":1}"#), 400),
            (req("POST", "/attest", "not json"), 400),
            (b"POST /attest HTTP/1.1\r\n\r\n".to_vec(), 411),
            (
                b"POST /attest HTTP/1.1\r\nContent-Length: 2048\r\n\r\n".to_vec(),
                413,
            ),
            (
                b"POST /attest HTTP/1.1\r\nContent-Length: +5\r\n\r\n".to_vec(),
                400,
            ),
            (
                b"POST /attest HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx"
                    .to_vec(),
                400,
            ),
            (
                b"POST /attest HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec(),
                400,
            ),
            (
                b"POST /attest HTTP/1.1\r\nno colon here\r\n\r\n".to_vec(),
                400,
            ),
            (b"POST /attest\r\n\r\n".to_vec(), 400),
            (b"POST /attest HTTP/2 extra\r\n\r\n".to_vec(), 400),
        ];
        for (raw, want) in cases {
            let got = parse_request(&raw);
            assert_eq!(
                status_of(&got),
                want,
                "{:?} gave {got:?}",
                String::from_utf8_lossy(&raw)
            );
        }
        let mut two = req("POST", "/attest", &ok_body);
        two.extend_from_slice(b"GET");
        assert_eq!(
            status_of(&parse_request(&two)),
            400,
            "one request per connection"
        );
    }

    /// Every vector of the shared fixture (`control-plane/shared/tests/
    /// fixtures/relying_party_nonce.json`), in a well-formed request: the
    /// verdict of `occam_shared::relying_party_nonce`, the bound api-gw holds
    /// `POST /v1/attest` to, a refusal answered 422 with the shared sentence,
    /// which names the bound (2026-10-06).
    #[test]
    fn the_socket_holds_each_nonce_to_the_shared_bound() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../control-plane/shared/tests/fixtures/relying_party_nonce.json"
        ))
        .expect("the fixture is JSON");
        let vectors = fixture["vectors"].as_array().expect("vectors");
        assert!(vectors.len() >= 20, "the fixture holds its vectors");
        for case in vectors {
            let nonce = case["nonce"].as_str().expect("a nonce");
            let body = serde_json::json!({ "nonce": nonce }).to_string();
            match parse_request(&req("POST", "/attest", &body)) {
                Parsed::Attest { nonce: got } if case["refusal"].is_null() => {
                    assert_eq!(got, nonce);
                }
                Parsed::Refused { status: 422, reason } if !case["refusal"].is_null() => {
                    assert!(reason.contains("11 to 86 characters"), "{reason}");
                    assert!(reason.contains("8 to 64 bytes"), "{reason}");
                }
                other => panic!("{nonce:?}: {other:?}"),
            }
        }
    }

    #[test]
    fn an_oversized_head_is_refused_before_it_ends() {
        let mut raw = b"POST /attest HTTP/1.1\r\nX-Pad: ".to_vec();
        raw.resize(MAX_HEAD_BYTES + 1, b'a');
        assert_eq!(status_of(&parse_request(&raw)), 431);
    }

    #[test]
    fn a_group_is_found_by_name_in_etc_group() {
        let file = "root:x:0:\noccamgrp:x:998:occam\nworkload:x:1001:app,web\n";
        assert_eq!(gid_in_group_file(file, "workload"), Some(1001));
        assert_eq!(gid_in_group_file(file, "occamgrp"), Some(998));
        assert_eq!(
            gid_in_group_file(file, "occam"),
            None,
            "a member is not a group"
        );
        assert_eq!(gid_in_group_file(file, "nobody"), None);
    }

    struct Fixed(Result<(), String>);

    #[async_trait::async_trait]
    impl ResultIssuer for Fixed {
        async fn issue(&self, nonce: &str) -> Result<Issued, Refusal> {
            match &self.0 {
                Ok(()) => Ok(Issued {
                    jwt: format!("jwt-for-{nonce}"),
                    attestation_id: Uuid::nil(),
                    tcb_status: "UpToDate".to_owned(),
                }),
                Err(t) => Err(Refusal::NotPassed {
                    tcb_status: t.clone(),
                }),
            }
        }
    }

    async fn round_trip(issuer: Fixed, chunks: Vec<Vec<u8>>) -> (String, serde_json::Value) {
        let (mut client, server) = tokio::net::UnixStream::pair().expect("a socket pair");
        let handler = tokio::spawn(async move { handle(server, &issuer).await });
        for c in chunks {
            client.write_all(&c).await.expect("write");
        }
        let mut out = String::new();
        client.read_to_string(&mut out).await.expect("read");
        handler.await.expect("handler");
        let (head, body) = out.split_once("\r\n\r\n").expect("a head");
        (
            head.to_owned(),
            serde_json::from_str(body).expect("a JSON body"),
        )
    }

    #[tokio::test]
    async fn the_result_is_obtained_for_the_nonce_sent_even_in_pieces() {
        let n = nonce32();
        let raw = req("POST", "/attest", &format!(r#"{{"nonce":"{n}"}}"#));
        let (a, b) = raw.split_at(20);
        let (head, body) = round_trip(Fixed(Ok(())), vec![a.to_vec(), b.to_vec()]).await;
        assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}");
        assert_eq!(body["attestation_jwt"], format!("jwt-for-{n}"));
        assert_eq!(body["nonce"], n);
    }

    #[tokio::test]
    async fn a_failed_attestation_is_a_403_that_names_the_tcb_status() {
        let raw = req(
            "POST",
            "/attest",
            &format!(r#"{{"nonce":"{}"}}"#, nonce32()),
        );
        let (head, body) = round_trip(Fixed(Err("OutOfDate".to_owned())), vec![raw]).await;
        assert!(head.starts_with("HTTP/1.1 403"), "{head}");
        assert_eq!(body["tcb_status"], "OutOfDate");
        assert!(body.get("attestation_jwt").is_none());
    }

    #[tokio::test]
    async fn a_refused_request_never_reaches_the_issuer() {
        // An issuer that would fail the test if asked: the refusal is decided
        // from the bytes alone.
        let raw = req("POST", "/attest", r#"{"nonce":"c2hvcnQ"}"#);
        let (head, _) = round_trip(Fixed(Err("SHOULD NOT BE ASKED".to_owned())), vec![raw]).await;
        assert!(head.starts_with("HTTP/1.1 422"), "{head}");
    }

    /// The agent's own issuer, for an enclave of a composite type, hands
    /// out a composite result: the attestation it runs for the Relying
    /// Party's nonce carries the GPUs' evidence beside the quote and the
    /// nonce (AI-EVD-07, B300-06).
    #[tokio::test]
    async fn the_socket_hands_out_a_composite_result() {
        use occam_shared::TeeType;
        use p256::pkcs8::EncodePrivateKey as _;

        let jwt = "header.payload.signature";
        let cp = crate::test_http::serve(vec![
            ("/v1/nonce", "200 OK", crate::test_http::attestation_nonce()),
            (
                "/v1/attest",
                "200 OK",
                serde_json::json!({
                    "success": true,
                    "attestation_id": Uuid::nil(),
                    "tcb_status": "UpToDate",
                    "jwt": jwt,
                    "ttl_secs": 3600,
                })
                .to_string(),
            ),
        ])
        .await;
        let mut config = crate::test_http::agent_config(&cp.url);
        config.tee_type_override = Some(TeeType::SevSnpWithNvidiaGpu);
        config.gpu_count = Some(2);
        let key = <p256::SecretKey as p256::elliptic_curve::Generate>::generate()
            .to_pkcs8_der()
            .expect("a PKCS#8 key")
            .as_bytes()
            .to_vec();
        let cert_store = Arc::new(CertStore::new());
        cert_store
            .store(crate::bootstrap::cert_store::StoredIdentity {
                identity: occam_shared::MtlsIdentity {
                    cert_der: vec![0xDE, 0xAD],
                    private_key: vec![0xBE, 0xEF],
                    encryption_private_key: Some(key),
                    encryption_xwing_seed: None,
                    encryption_mlkem1024p384_seed: None,
                },
                enclave_id: Uuid::new_v4(),
                ca_chain_pem: Vec::new(),
                issued_at: std::time::Instant::now(),
                validity: Duration::from_secs(4 * 3600),
            })
            .await;
        let issuer = AgentIssuer {
            config: Arc::new(config),
            cert_store,
            client: Arc::new(
                AttestationClient::new(reqwest::Client::new(), &cp.url).with_gpu_collector(Arc::new(
                    crate::gpu_collector::test_doubles::Serving::fixture("blackwell_gb100_two_gpus"),
                )),
            ),
            engine: Arc::new(
                crate::quote_engine::Composite::new(
                    Box::new(crate::quote_engine::MockQuoteEngine::new(TeeType::SevSnp)),
                    TeeType::SevSnpWithNvidiaGpu,
                )
                .expect("the SEV-SNP half"),
            ),
        };
        let rp_nonce = nonce32();
        let result = issuer.issue(&rp_nonce).await.expect("a result");
        assert_eq!(result.jwt, jwt);
        let body = cp.body_of("/v1/attest").expect("an attestation body");
        assert_eq!(body["nonce"], rp_nonce);
        assert_eq!(body["tee_type"], "SEV_SNP_WITH_NVIDIA_GPU");
        assert_eq!(
            body["co_attestation"]["gpu_evidence"].as_array().map(Vec::len),
            Some(2),
            "{body}"
        );
    }
}
