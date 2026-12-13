//! A loopback HTTP/1.1 stub for the agent's tests (2026-10-05): answers each
//! request by its path, after reading it whole - a stub that answers before
//! reading the body is reset on Windows, which made `test_client.py` in the
//! SDK fail one run in two - and records every path it was asked for, with
//! the request's body (B300-06), so a test can say what the agent did, what
//! it sent and what it did not.
//!
//! Test-only: `mod test_http` is declared under `#[cfg(test)]` in `main.rs`.

use std::sync::{Arc, Mutex, PoisonError};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// An error body as enrollment-svc and api-gw write it, built from the type
/// they serialise (`occam_shared::ErrorResponse`).
pub fn service_body(code: occam_shared::types::OccamErrorCode, message: &str) -> String {
    serde_json::to_string(&occam_shared::ErrorResponse {
        error_code: code,
        message: message.to_owned(),
        request_id: uuid::Uuid::new_v4(),
    })
    .expect("serialises")
}

/// The message enrollment-svc's `sanitized_message` gives `OCCAM_ERR_017`
/// (2026-10-05), copied: that crate is a binary, so it cannot be imported.
/// The agent never compares it; it only logs what it is given.
pub const RETIRED_MESSAGE: &str =
    "The policy that governs this enclave is retired: no certificate is issued under it";

/// The message enrollment-svc's `sanitized_message` gives `OCCAM_ERR_010`
/// (a revoked node, ISS-8) - and `OCCAM_ERR_002` too - copied: that crate is
/// a binary. The agent never compares it; it reads the code and logs this.
pub const REVOKED_MESSAGE: &str = "Enclave revoked";

/// The message api-gw answers `/v1/attest` with under a retired policy
/// (`403 OCCAM_ERR_017`, A-017, 2026-10-05): policy-engine's verdict, which
/// is `occam_shared::policy_retirement::refusal`'s sentence - called here,
/// not copied.
pub fn attestation_retired_message() -> String {
    occam_shared::policy_retirement::refusal("prod", Some(chrono::Utc::now()))
        .expect("a retired policy refuses")
}

/// What api-gw's `POST /v1/nonce` answers: the two fields of its
/// `NonceResponse`, a nonce of `attest_binding::NONCE_LEN` bytes.
pub fn attestation_nonce() -> String {
    serde_json::json!({
        "nonce": occam_shared::crypto::base64url_encode(&[7_u8; occam_shared::attest_binding::NONCE_LEN]),
        "expires_in": 300,
    })
    .to_string()
}

/// An agent configuration whose control plane is `cp_endpoint`.
pub fn agent_config(cp_endpoint: &str) -> crate::config::AgentConfig {
    crate::config::AgentConfig {
        cp_endpoint: cp_endpoint.to_owned(),
        region: "eu-west-gra".to_owned(),
        tenant_id: None,
        node_id: "node".to_owned(),
        tee_type_override: None,
        gpu_count: None,
        heartbeat_interval_secs: 60,
        skip_preflight: true,
        ca_cert_path: None,
        secrets: Vec::new(),
        optional_secrets: Vec::new(),
        weights_secret: None,
        refresh_secrets: Vec::new(),
        secret_refresh_secs: crate::config::DEFAULT_SECRET_REFRESH_SECS,
        share_releaser_url: None,
        secret_source: crate::config::SecretSource::ControlPlane,
        okms: None,
        secret_commitments: occam_shared::key_commitment::Commitments::default(),
        k8s_secrets: std::sync::Arc::default(),
        split_values: std::sync::Arc::default(),
        agent_socket: None,
        agent_socket_group: None,
        pod_socket: None,
        pod_cri_reader: None,
        pod_join_file: None,
        pod_join_pin_file: None,
        pod_allowlist: String::new(),
        pod_decision_dir: None,
        k8s_wg_socket: None,
        k8s_wg_socket_group: None,
        dp_snp_min_tcb: None,
        csi_socket: None,
        csi_socket_group: None,
        enrolment_credential_file: String::new(),
    }
}

/// One route: a path prefix, the status line, the JSON body.
pub type Route = (&'static str, &'static str, String);

/// What the stub received: each request's path and body, in order.
type Received = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

/// A running stub: its base URL and the requests it received, in order.
pub struct Stub {
    pub url: String,
    asked: Received,
}

impl Stub {
    /// The paths asked for so far.
    pub fn asked(&self) -> Vec<String> {
        self.asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(path, _)| path.clone())
            .collect()
    }

    /// The JSON body of the last request whose path starts with `prefix`
    /// (B300-06): `None` when there was none, or it was not JSON.
    pub fn body_of(&self, prefix: &str) -> Option<serde_json::Value> {
        self.asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .rev()
            .find(|(path, _)| path.starts_with(prefix))
            .and_then(|(_, body)| serde_json::from_slice(body).ok())
    }

    /// The JSON bodies of every request whose path starts with `prefix`, in
    /// order (the key mode okms: one attestation per claim, each for its own
    /// nonce); a body that is not JSON is `Value::Null`.
    pub fn bodies_of(&self, prefix: &str) -> Vec<serde_json::Value> {
        self.asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(path, _)| path.starts_with(prefix))
            .map(|(_, body)| serde_json::from_slice(body).unwrap_or(serde_json::Value::Null))
            .collect()
    }
}

/// How many times each route prefix has answered (B300-16b).
type Answered = Mutex<std::collections::HashMap<&'static str, usize>>;

/// Serve `routes` on 127.0.0.1 until the test ends. A path no route matches
/// is answered 404 with an empty JSON object.
///
/// A prefix given more than once answers in turn (B300-16b): its first
/// route the first time, its second the second, and its last from then
/// on - so that a test can have `/v1/attest` pass once, then refuse.
pub async fn serve(routes: Vec<Route>) -> Stub {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&asked);
    let routes = Arc::new(routes);
    let answered: Arc<Answered> = Arc::default();
    tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else {
                return;
            };
            let log = Arc::clone(&log);
            let routes = Arc::clone(&routes);
            let answered = Arc::clone(&answered);
            tokio::spawn(async move { answer(sock, &routes, &answered, &log).await });
        }
    });
    Stub { url, asked }
}

/// The route that answers `path`: the first route whose prefix it starts
/// with, then, among the routes of that same prefix, the one whose turn it
/// is (the last from then on).
fn route_for<'r>(routes: &'r [Route], answered: &Answered, path: &str) -> Option<&'r Route> {
    let prefix = routes.iter().find(|(prefix, _, _)| path.starts_with(prefix))?.0;
    let same: Vec<&Route> = routes.iter().filter(|(p, _, _)| *p == prefix).collect();
    let mut counts = answered.lock().unwrap_or_else(PoisonError::into_inner);
    let count = counts.entry(prefix).or_insert(0);
    let turn = *count;
    *count += 1;
    drop(counts);
    Some(same[turn.min(same.len() - 1)])
}

/// Read one request whole, then answer it and close.
async fn answer(
    mut sock: tokio::net::TcpStream,
    routes: &[Route],
    answered: &Answered,
    log: &Mutex<Vec<(String, Vec<u8>)>>,
) {
    let Some((head, request_body)) = read_request(&mut sock).await else {
        return;
    };
    let path = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("")
        .to_owned();
    log.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push((path.clone(), request_body));
    let (status, body) = route_for(routes, answered, &path)
        .map_or_else(
            || ("404 Not Found", "{}".to_owned()),
            |(_, s, b)| (*s, b.clone()),
        );
    let reply = format!(
        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = sock.write_all(reply.as_bytes()).await;
    let _ = sock.shutdown().await;
}

/// The request's head and its body, once the head and `content-length`
/// bytes of body have arrived; `None` when the peer closed first. The body
/// is kept since B300-06, for the tests that read what the agent sent.
async fn read_request(sock: &mut tokio::net::TcpStream) -> Option<(String, Vec<u8>)> {
    let mut seen = Vec::new();
    let mut buf = [0_u8; 4096];
    loop {
        let n = sock.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        seen.extend_from_slice(&buf[..n]);
        let Some(end) = seen.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&seen[..end]).into_owned();
        let wanted = head
            .lines()
            .find_map(|l| {
                l.to_ascii_lowercase()
                    .strip_prefix("content-length:")
                    .and_then(|v| v.trim().parse::<usize>().ok())
            })
            .unwrap_or(0);
        if seen.len() >= end + 4 + wanted {
            let body = seen[end + 4..end + 4 + wanted].to_vec();
            return Some((head, body));
        }
    }
}
