//! The WireGuard admission socket of a confidential Kubernetes node (K8S-10,
//! 2026-10-17): the agent's half of "a peer is admitted by the node, on an
//! attested EAT, never on a key read from the Kubernetes API".
//!
//! ```text
//!   occam-k8s-wg ──POST /wg-attest {ca_der, public_key}──────────> /run/occam/k8s-wg.sock
//!   agent        ──POST /v1/nonce, quote, POST /v1/attest {nonce = wg_peer_nonce}──> control plane
//!   occam-k8s-wg <──{attestation_jwt, nonce, node_name, iat, exp}──
//!
//!   occam-k8s-wg ──POST /wg-verify-peer {ca_der, node_name, public_key, eat,
//!                                         decision_plane, peers}──> agent
//!   agent        ──GET discovery, GET signer evidence ?kid=, GET revocations/{jti}──> control plane
//!   occam-k8s-wg <──{admitted: true, jti, exp, ...} | {admitted: false, code, reason}──
//! ```
//!
//! # What it holds
//!
//! - **The node's own EAT names its own WireGuard key.** `/wg-attest` takes
//!   no node name: the agent binds `OCCAM_NODE_ID`, its measured name, with
//!   `occam_shared::k8s_binding::wg_peer_nonce(cluster_id(ca_der), node_id,
//!   public_key)` and obtains a result whose `eat_nonce` is that nonce. The
//!   key is born in the cVM (`occam-k8s-wg`); the cluster CA is the one of
//!   the join secret oCCAM released to the node.
//! - **A peer is admitted only on its EAT, verified here.** `/wg-verify-peer`
//!   recomputes the nonce a peer's EAT must carry from the peer's name and
//!   key as the annotation gave them, then verifies the EAT with the key the
//!   decision plane's **signer evidence** vouches for
//!   (`occam_verify::signer_evidence`, AMD's root and the decision-plane
//!   measurements the node pins), never with the JWKS; requires a CPU TEE
//!   type (`SEV_SNP` or `TDX`), this node's tenant, a measurement the node
//!   accepts for a peer, and asks the revocation list for that very `jti`,
//!   with no cache. The Kubernetes annotation that carried the EAT is
//!   transport: a key the server substitutes changes the nonce, and the EAT
//!   no longer verifies.
//! - **Fail closed.** A control plane that does not answer is `503
//!   unavailable`, never an admission: `occam-k8s-wg` keeps a peer it had
//!   admitted until its EAT's `exp`, and admits no new one. A Kubernetes API
//!   that does not answer keeps no peer longer: `occam-k8s-wg` asks this
//!   route again about the peers it set, from their last EAT.
//! - **A decision-plane guest that stops does not cut the mesh** (D-K-10
//!   (1)). Every `after-deploy` relaunches the guests under new `kid`s, and
//!   api-gw answers 404 for a guest's evidence `SIGNER_LIVENESS_SECS` (600
//!   s) after it stopped. A key this verifier verified from its evidence is
//!   kept (`Vouched::Retained`): a 404 for it is no refusal, and it verifies
//!   again, revocation asked each time, the EATs this verifier admitted
//!   under it, until their `exp`; any other EAT under that `kid` is refused
//!   `unknown_kid`. So a deployment that moved the decision plane's
//!   measurement leaves the EATs admitted before it admitted, and
//!   `occam-k8s-wg` keeps a peer on its previous EAT when its next one is
//!   refused. The memory is this process's: an agent restarted after a
//!   guest stopped refuses the EATs that guest signed.
//!
//! # What it is not
//!
//! - It hands out no secret and serves no `/attest`: the workload socket is
//!   `workload_socket`, unchanged.
//! - It does not keep the admission EAT to the WireGuard component. The
//!   socket's group is `occam-k8s`, the group of every oCCAM component of a
//!   node (the k8s-node recipe's drop-in `50-occam-k8s-socket.conf`, which
//!   gives the workload socket `/run/occam/agent.sock` the same group), and
//!   a process in it obtains here an EAT binding a WireGuard key of its
//!   choice to this node. Any caller of the workload socket's `POST
//!   /attest` obtains more: it signs a nonce the caller chooses, so asked
//!   for `wg_peer_nonce(cluster, ANY node name of the pool, its key)` it
//!   returns an EAT the pool's nodes admit for that name. The EAT names no
//!   node (`sub` is the enclave id) and `/wg-verify-peer` cannot tie the
//!   announced name to the enclave that signed: with a server that rewrites
//!   another node's annotation, a member of `occam-k8s` here has its key
//!   admitted in that node's place. The domain `occam/k8s-wg/v1` separates
//!   that nonce from `pod_nonce`'s, never from a Relying Party's, which are
//!   opaque bytes, so the workload socket cannot refuse it. A dedicated
//!   group for this socket would close nothing while the workload socket's
//!   group is the same. Hence, on a node: no relay of an outside nonce to
//!   `/run/occam/agent.sock`, and every member of `occam-k8s` trusted as the
//!   node is (K8S-NET-02's residual). Closing it needs the node's name bound
//!   to the result (a later lot).
//! - It sets no WireGuard peer: `occam-k8s-wg` (Go, `data-plane/occam-k8s-wg`)
//!   does, from these answers.
//! - Never run in a node: written, built and tested in WSL with fakes of the
//!   control plane (K8S-ENG-04), not observed.
//!
//! The bodies of both routes are held to one fixture,
//! `data-plane/occam-agent/tests/fixtures/k8s_wg_socket.json`, which the Go
//! component's tests read too.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use occam_shared::k8s_binding;
use occam_verify::signer_evidence::{EvidenceError, SignerKey, TcbFloor};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::UnixListener;
use tokio::sync::watch;
use uuid::Uuid;

use crate::config::AgentConfig;
use crate::local_http::{self, Framed, Route};
use crate::workload_socket::{Refusal, ResultIssuer};

/// The route a node's WireGuard component asks its own EAT on.
pub const ATTEST_PATH: &str = "/wg-attest";
/// The route it asks a peer's EAT to be verified on.
pub const VERIFY_PATH: &str = "/wg-verify-peer";
/// The largest `/wg-attest` body.
pub const MAX_ATTEST_BODY: usize = 4 * 1024;
/// The largest `/wg-verify-peer` body.
pub const MAX_VERIFY_BODY: usize = 32 * 1024;
/// The largest peer EAT accepted.
pub const MAX_EAT_BYTES: usize = 8 * 1024;
/// The largest cluster CA certificate, DER.
pub const MAX_CA_DER: usize = 4096;
/// The most decision-plane measurements a node pins.
pub const MAX_DECISION_PLANE: usize = 8;
/// The most peer measurements a node accepts.
pub const MAX_PEERS: usize = 16;
/// The CPU TEE types a WireGuard peer may be (the composites: K8S-11).
pub const PEER_TEE_TYPES: [&str; 2] = ["SEV_SNP", "TDX"];
/// Where the control plane's discovery document is, at its root.
pub const DISCOVERY_PATH: &str = "/.well-known/attestation-service";
/// How long a discovery document is kept.
pub const DISCOVERY_TTL: Duration = Duration::from_secs(600);
/// How long a positive signer-evidence verdict is kept (on tokio's clock,
/// so that a test on a paused clock sees it expire).
pub const EVIDENCE_TTL: Duration = Duration::from_secs(600);
/// The most (peer, key) pairs remembered to log an admission once: past
/// it the memory is cleared and the next admissions are logged again.
pub const ADMITTED_LOG_MAX: usize = 1024;
/// One request to the control plane.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
/// The largest answer read from the control plane.
const MAX_FETCHED: usize = 64 * 1024;
/// How long a client has to send its whole request.
const READ_TIMEOUT: Duration = Duration::from_secs(5);
/// How long one request may take.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// The refusal codes of `/wg-verify-peer`, beside `k8s_binding`'s
/// `node_name_empty` and `too_long`.
pub mod code {
    /// The EAT does not carry the nonce of this name, key and cluster.
    pub const NONCE_MISMATCH: &str = "nonce_mismatch";
    /// The peer's TEE did not sign that nonce (no `eat_nonce_bound`).
    pub const NONCE_NOT_BOUND: &str = "nonce_not_bound";
    /// The EAT's header names no key.
    pub const NO_KID: &str = "no_kid";
    /// No signer evidence for the key the EAT names (404).
    pub const UNKNOWN_KID: &str = "unknown_kid";
    /// The signer evidence was refused.
    pub const EVIDENCE_REFUSED: &str = "evidence_refused";
    /// The control plane's results are not signed by a key born in a TEE.
    pub const SIGNER_NOT_TEE: &str = "signer_not_tee";
    /// The discovery document lacks a field or points elsewhere.
    pub const BAD_DISCOVERY: &str = "bad_discovery";
    /// The EAT does not verify (signature, issuer, audience, expiry, form).
    pub const TOKEN_REFUSED: &str = "token_refused";
    /// The EAT's appraisal did not pass.
    pub const POLICY_FAILED: &str = "policy_failed";
    /// The EAT names a TEE type a peer may not be.
    pub const TEE_TYPE_REFUSED: &str = "tee_type_refused";
    /// The EAT names another tenant.
    pub const TENANT_MISMATCH: &str = "tenant_mismatch";
    /// This agent knows no tenant of its own.
    pub const NO_TENANT: &str = "no_tenant";
    /// The EAT's measurement is none the node accepts for a peer.
    pub const MEASUREMENT_REFUSED: &str = "measurement_refused";
    /// The EAT is on the revocation list.
    pub const REVOKED: &str = "revoked";
    /// The control plane did not answer: no verdict.
    pub const UNAVAILABLE: &str = "unavailable";
}

/// A `/wg-attest` request, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestRequest {
    /// The DER of the cluster CA, one certificate.
    pub ca_der: Vec<u8>,
    /// The node's own WireGuard public key.
    pub public_key: [u8; 32],
}

/// A `/wg-verify-peer` request, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyRequest {
    /// The DER of the cluster CA, one certificate.
    pub ca_der: Vec<u8>,
    /// The peer's node name, as the Kubernetes API gave it.
    pub node_name: String,
    /// The peer's WireGuard public key, as its annotation gave it.
    pub public_key: [u8; 32],
    /// The peer's EAT, as its annotation gave it.
    pub eat: String,
    /// The decision-plane measurements this node pins.
    pub decision_plane: Vec<[u8; 48]>,
    /// The measurements this node accepts for a peer.
    pub peers: Vec<[u8; 48]>,
}

/// What a request buffer holds so far.
#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    /// Not a whole request yet; read more.
    Incomplete,
    /// `POST /wg-attest`.
    Attest(AttestRequest),
    /// `POST /wg-verify-peer`.
    VerifyPeer(VerifyRequest),
    /// A request this socket will not serve, with the status to answer.
    Refused {
        /// HTTP status code.
        status: u16,
        /// One sentence for the client.
        reason: Cow<'static, str>,
    },
}

const fn refused(status: u16, reason: &'static str) -> Parsed {
    Parsed::Refused {
        status,
        reason: Cow::Borrowed(reason),
    }
}

/// The 404 sentence of this socket, naming both its routes.
const NOT_FOUND: &str = "this socket serves POST /wg-attest and POST /wg-verify-peer and nothing else";
/// The 405 sentence of this socket.
const WRONG_METHOD: &str = "POST /wg-attest or POST /wg-verify-peer, with a JSON body";

/// The socket's two routes, framed by the agent's one local HTTP reader
/// (`local_http`, the workload and pod sockets' too): index 0 is
/// `/wg-attest`, index 1 `/wg-verify-peer`, each with its body bound.
const ROUTES: [Route; 2] = [
    Route {
        target: ATTEST_PATH,
        not_found: NOT_FOUND,
        wrong_method: WRONG_METHOD,
        max_body: MAX_ATTEST_BODY,
        too_large: "the body is larger than 4 KiB",
    },
    Route {
        target: VERIFY_PATH,
        not_found: NOT_FOUND,
        wrong_method: WRONG_METHOD,
        max_body: MAX_VERIFY_BODY,
        too_large: "the body is larger than 32 KiB",
    },
];

/// Parse one request, or say why not. A pure function of the bytes.
#[must_use]
pub fn parse_request(buf: &[u8]) -> Parsed {
    match local_http::parse_framed_among(buf, &ROUTES) {
        (_, Framed::Incomplete) => Parsed::Incomplete,
        (_, Framed::Refused { status, reason }) => Parsed::Refused { status, reason },
        (Some(0), Framed::Body(body)) => parse_attest(body),
        (Some(_), Framed::Body(body)) => parse_verify(body),
        (None, Framed::Body(_)) => refused(404, NOT_FOUND),
    }
}

/// `n` lowercase hexadecimal bytes, or `None`.
fn lower_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != 2 * N || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Why a field of a body is refused: a 422's sentence.
type FieldRefusal = Cow<'static, str>;

fn ca_der_of(text: &str) -> Result<Vec<u8>, FieldRefusal> {
    let der = occam_shared::crypto::base64url_decode(text)
        .map_err(|_| Cow::Borrowed("ca_der is not base64url without padding"))?;
    if der.is_empty() || der.len() > MAX_CA_DER || der[0] != 0x30 {
        return Err(Cow::Borrowed(
            "ca_der is not the DER of one certificate: 1 to 4096 bytes, a SEQUENCE",
        ));
    }
    Ok(der)
}

fn public_key_of(text: &str) -> Result<[u8; 32], FieldRefusal> {
    lower_hex::<32>(text).filter(|k| *k != [0u8; 32]).ok_or(Cow::Borrowed(
        "public_key is not 64 lowercase hexadecimal characters of a WireGuard key other than zero",
    ))
}

fn measurements_of(texts: &[String], max: usize, what: &'static str) -> Result<Vec<[u8; 48]>, FieldRefusal> {
    if texts.is_empty() || texts.len() > max {
        return Err(Cow::Owned(format!("{what}: 1 to {max} measurements")));
    }
    let mut out: Vec<[u8; 48]> = Vec::with_capacity(texts.len());
    for text in texts {
        let Some(m) = lower_hex::<48>(text) else {
            return Err(Cow::Owned(format!("{what}: each is 96 lowercase hexadecimal characters")));
        };
        if out.contains(&m) {
            return Err(Cow::Owned(format!("{what}: a measurement is named twice")));
        }
        out.push(m);
    }
    Ok(out)
}

const fn unprocessable(reason: FieldRefusal) -> Parsed {
    Parsed::Refused { status: 422, reason }
}

fn parse_attest(body: &[u8]) -> Parsed {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        ca_der: String,
        public_key: String,
    }
    let Ok(b) = serde_json::from_slice::<Body>(body) else {
        return refused(
            400,
            "the body must be {\"ca_der\": \"...\", \"public_key\": \"...\"} and nothing else",
        );
    };
    let read = || -> Result<AttestRequest, FieldRefusal> {
        Ok(AttestRequest {
            ca_der: ca_der_of(&b.ca_der)?,
            public_key: public_key_of(&b.public_key)?,
        })
    };
    match read() {
        Ok(req) => Parsed::Attest(req),
        Err(why) => unprocessable(why),
    }
}

fn parse_verify(body: &[u8]) -> Parsed {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        ca_der: String,
        node_name: String,
        public_key: String,
        eat: String,
        decision_plane: Vec<String>,
        peers: Vec<String>,
    }
    let Ok(b) = serde_json::from_slice::<Body>(body) else {
        return refused(
            400,
            "the body must be {\"ca_der\", \"node_name\", \"public_key\", \"eat\", \"decision_plane\", \"peers\"} and nothing else",
        );
    };
    let read = || -> Result<VerifyRequest, FieldRefusal> {
        let ca_der = ca_der_of(&b.ca_der)?;
        let public_key = public_key_of(&b.public_key)?;
        if b.eat.is_empty() || b.eat.len() > MAX_EAT_BYTES {
            return Err(Cow::Borrowed("eat is empty or larger than 8 KiB"));
        }
        let decision_plane = measurements_of(&b.decision_plane, MAX_DECISION_PLANE, "decision_plane")?;
        let peers = measurements_of(&b.peers, MAX_PEERS, "peers")?;
        Ok(VerifyRequest {
            ca_der,
            node_name: b.node_name.clone(),
            public_key,
            eat: b.eat.clone(),
            decision_plane,
            peers,
        })
    };
    match read() {
        Ok(req) => Parsed::VerifyPeer(req),
        Err(why) => unprocessable(why),
    }
}

/// The `eat_nonce` an EAT of `node_name` and `public_key` in the cluster of
/// `ca_der` carries: base64url of `wg_peer_nonce`, 43 characters.
///
/// # Errors
///
/// `k8s_binding`'s refusal: an empty name, or one too long for a `u32`.
pub fn eat_nonce(ca_der: &[u8], node_name: &str, public_key: &[u8; 32]) -> Result<String, k8s_binding::Refusal> {
    let cluster = k8s_binding::cluster_id(ca_der);
    let nonce = k8s_binding::wg_peer_nonce(&cluster, node_name, public_key)?;
    Ok(occam_shared::crypto::base64url_encode(&nonce))
}

/// The `iat` and `exp` a token's payload carries, read without verifying:
/// the agent obtained the token itself, and the Go component never reads a
/// JWT.
#[must_use]
pub fn token_times(jwt: &str) -> Option<(i64, i64)> {
    let payload = jwt.split('.').nth(1)?;
    let claims: serde_json::Value =
        serde_json::from_slice(&occam_shared::crypto::base64url_decode(payload).ok()?).ok()?;
    Some((claims.get("iat")?.as_i64()?, claims.get("exp")?.as_i64()?))
}

/// The `/wg-attest` answer.
#[must_use]
pub fn attested_body(jwt: &str, nonce: &str, node_name: &str, iat: i64, exp: i64) -> serde_json::Value {
    serde_json::json!({
        "attestation_jwt": jwt,
        "nonce": nonce,
        "node_name": node_name,
        "iat": iat,
        "exp": exp,
    })
}

/// Obtain this node's EAT for its own WireGuard key: the nonce bound to
/// `node_name`, which is the agent's `OCCAM_NODE_ID`, never the caller's.
pub async fn attest(issuer: &dyn ResultIssuer, node_name: &str, req: &AttestRequest) -> (u16, serde_json::Value) {
    let nonce = match eat_nonce(&req.ca_der, node_name, &req.public_key) {
        Ok(n) => n,
        Err(refusal) => return (422, serde_json::json!({ "error": refusal.to_string() })),
    };
    match issuer.issue(&nonce).await {
        Ok(result) => match token_times(&result.jwt) {
            Some((iat, exp)) => (200, attested_body(&result.jwt, &nonce, node_name, iat, exp)),
            None => (
                502,
                serde_json::json!({ "error": "the control plane's token carries no iat and exp" }),
            ),
        },
        Err(Refusal::NotPassed { tcb_status }) => (
            403,
            serde_json::json!({ "error": "the attestation did not pass", "tcb_status": tcb_status }),
        ),
        Err(Refusal::Unavailable(why)) => (503, serde_json::json!({ "error": why })),
    }
}

/// A peer admitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admission {
    /// The EAT's `jti`.
    pub jti: String,
    /// The EAT's `exp`: the admission ends there.
    pub exp: i64,
    /// The peer's enclave (`sub`).
    pub enclave_id: String,
    /// The peer's measurement, lowercase hex.
    pub measurement: String,
    /// The peer's TEE type.
    pub tee_type: String,
    /// The key that signed the EAT.
    pub kid: String,
}

/// The answer to a peer's verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Every rule held.
    Admitted(Admission),
    /// A rule did not: its code and why.
    Refused {
        /// One of [`code`]'s, or `k8s_binding`'s.
        code: &'static str,
        /// One sentence.
        reason: String,
    },
    /// The control plane did not answer: no verdict.
    Unavailable(String),
}

fn refuse(code: &'static str, reason: impl Into<String>) -> Verdict {
    Verdict::Refused {
        code,
        reason: reason.into(),
    }
}

/// The status and body of a verdict, as the socket answers it.
#[must_use]
pub fn verdict_body(verdict: &Verdict) -> (u16, serde_json::Value) {
    match verdict {
        Verdict::Admitted(a) => (
            200,
            serde_json::json!({
                "admitted": true,
                "jti": a.jti,
                "exp": a.exp,
                "enclave_id": a.enclave_id,
                "measurement": a.measurement,
                "tee_type": a.tee_type,
                "kid": a.kid,
            }),
        ),
        Verdict::Refused { code, reason } => (
            200,
            serde_json::json!({ "admitted": false, "code": code, "reason": reason }),
        ),
        Verdict::Unavailable(reason) => (
            503,
            serde_json::json!({ "admitted": false, "code": code::UNAVAILABLE, "reason": reason }),
        ),
    }
}

/// What a fetch from the control plane gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fetched {
    /// `200`, its body.
    Body(Vec<u8>),
    /// `404`.
    NotFound,
    /// Anything else: not reached, another status, a body too large.
    Unavailable(String),
}

/// The three reads a verification makes. The production one is
/// [`HttpFetch`]; the tests' doubles are `#[cfg(test)]` (K8S-ENG-04).
#[async_trait::async_trait]
pub trait PeerFetch: Send + Sync {
    /// `GET {OCCAM_CP_ENDPOINT}/.well-known/attestation-service`.
    async fn discovery(&self) -> Fetched;
    /// `GET` the signer evidence of one `kid`, at `url`.
    async fn evidence(&self, url: &str) -> Fetched;
    /// `GET` the revocation answer of one `jti`, at `url`.
    async fn revocation(&self, url: &str) -> Fetched;
}

/// The production reads: one HTTPS client with the agent's roots (or
/// `OCCAM_CA_CERT_PATH`), no client certificate, 10 s per request, 64 KiB
/// per answer.
pub struct HttpFetch {
    client: reqwest::Client,
    discovery_url: String,
}

impl HttpFetch {
    /// A client for `config`'s control plane.
    ///
    /// # Errors
    ///
    /// The CA file named by `OCCAM_CA_CERT_PATH` does not read, or the client
    /// cannot be built.
    pub fn new(config: &AgentConfig) -> Result<Self, String> {
        let mut builder = crate::http_limits::bounded(occam_shared::http::with_bundled_roots(reqwest::Client::builder())).tls_backend_rustls();
        if let Some(ca_path) = &config.ca_cert_path {
            let pem = std::fs::read(ca_path).map_err(|e| format!("{ca_path}: {e}"))?;
            let ca = reqwest::Certificate::from_pem(&pem).map_err(|e| format!("{ca_path}: {e}"))?;
            builder = builder.tls_certs_merge([ca]);
        }
        let client = builder.build().map_err(|e| format!("the HTTP client: {e}"))?;
        Ok(Self {
            client,
            discovery_url: format!("{}{DISCOVERY_PATH}", config.cp_endpoint.trim_end_matches('/')),
        })
    }

    async fn get(&self, url: &str) -> Fetched {
        let mut resp = match self.client.get(url).timeout(FETCH_TIMEOUT).send().await {
            Ok(r) => r,
            Err(e) => return Fetched::Unavailable(format!("GET {url}: {e}")),
        };
        match resp.status().as_u16() {
            200 => {}
            404 => return Fetched::NotFound,
            other => return Fetched::Unavailable(format!("GET {url} answered {other}")),
        }
        let mut body = Vec::new();
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    body.extend_from_slice(&chunk);
                    if body.len() > MAX_FETCHED {
                        return Fetched::Unavailable(format!("GET {url}: the answer is larger than 64 KiB"));
                    }
                }
                Ok(None) => return Fetched::Body(body),
                Err(e) => return Fetched::Unavailable(format!("GET {url}: {e}")),
            }
        }
    }
}

#[async_trait::async_trait]
impl PeerFetch for HttpFetch {
    async fn discovery(&self) -> Fetched {
        self.get(&self.discovery_url).await
    }
    async fn evidence(&self, url: &str) -> Fetched {
        self.get(url).await
    }
    async fn revocation(&self, url: &str) -> Fetched {
        self.get(url).await
    }
}

/// How a signer evidence is verified: `occam_verify`'s, in production. Its
/// arguments: the document, the pinned measurements, the expected `kid`, the
/// node's floor for the decision plane's TCB (S-RELDPTCB) and the time the
/// certificates must be valid at.
pub type EvidenceCheck = fn(
    &[u8],
    &[[u8; 48]],
    Option<&str>,
    Option<TcbFloor>,
    std::time::SystemTime,
) -> Result<SignerKey, EvidenceError>;

/// The placeholder of `signer_evidence_by_kid_uri`.
#[allow(
    clippy::literal_string_with_formatting_args,
    reason = "a URI template of the discovery document, not a format string"
)]
const KID_TEMPLATE: &str = "{kid}";
/// The placeholder of `revocation_uri`.
#[allow(
    clippy::literal_string_with_formatting_args,
    reason = "a URI template of the discovery document, not a format string"
)]
const JTI_TEMPLATE: &str = "{jti}";

/// What the discovery document says, as far as a peer's verification reads
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Discovery {
    issuer: String,
    audience: String,
    evidence_by_kid_uri: String,
    revocation_uri: String,
}

/// `scheme://authority` of a URL, lowercased, or `None`.
fn origin(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if scheme.is_empty() || authority.is_empty() {
        return None;
    }
    Some(format!("{}://{}", scheme.to_ascii_lowercase(), authority.to_ascii_lowercase()))
}

/// `text` with every byte outside RFC 3986's unreserved set percent-encoded.
fn percent_encode(text: &str) -> String {
    use std::fmt::Write as _;
    text.bytes().fold(String::with_capacity(text.len()), |mut s, b| {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            s.push(char::from(b));
        } else {
            let _ = write!(s, "%{b:02X}");
        }
        s
    })
}

/// The discovery document read for a peer's verification, or the verdict
/// that ends it.
fn read_discovery(body: &[u8], cp_endpoint: &str) -> Result<Discovery, Box<Verdict>> {
    let bad = |why: &str| Box::new(refuse(code::BAD_DISCOVERY, format!("the discovery document: {why}")));
    let doc: serde_json::Value = serde_json::from_slice(body).map_err(|_| bad("not JSON"))?;
    let text = |key: &str| doc.get(key).and_then(serde_json::Value::as_str).filter(|s| !s.is_empty());
    let issuer = text("issuer").ok_or_else(|| bad("no issuer"))?.to_owned();
    let audience = doc
        .get("audience")
        .and_then(serde_json::Value::as_array)
        .and_then(|a| a.first())
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| bad("no audience"))?
        .to_owned();
    if text("result_signer") != Some("tee") {
        return Err(Box::new(refuse(
            code::SIGNER_NOT_TEE,
            "the control plane's results are not signed by a key born in a TEE (result_signer is not tee): no signer evidence can vouch for them",
        )));
    }
    let home = origin(cp_endpoint).ok_or_else(|| bad("OCCAM_CP_ENDPOINT has no origin"))?;
    let at_home = |key: &str, placeholder: &str| -> Result<String, Box<Verdict>> {
        let uri = text(key).ok_or_else(|| bad(&format!("no {key}")))?;
        if !uri.contains(placeholder) {
            return Err(bad(&format!("{key} has no {placeholder}")));
        }
        if origin(uri).as_deref() != Some(home.as_str()) {
            return Err(bad(&format!("{key} is not at {home}")));
        }
        Ok(uri.to_owned())
    };
    let evidence_by_kid_uri = at_home("signer_evidence_by_kid_uri", KID_TEMPLATE)?;
    let revocation_uri = at_home("revocation_uri", JTI_TEMPLATE)?;
    Ok(Discovery {
        issuer,
        audience,
        evidence_by_kid_uri,
        revocation_uri,
    })
}

/// The revocation answer about `jti`, read strictly as
/// `occam.verify._read_revocation` reads it: `Some(true)` revoked,
/// `Some(false)` not listed, `None` an answer that is not about it.
fn read_revocation(body: &[u8], jti: &str) -> Option<bool> {
    let doc: serde_json::Value = serde_json::from_slice(body).ok()?;
    let status = doc.get("status")?.as_str()?;
    let revoked = doc.get("revoked")?.as_bool()?;
    let echo = doc.get("jti")?.as_str()?;
    if !matches!(status, "revoked" | "not_listed") || revoked != (status == "revoked") {
        return None;
    }
    let same = match (Uuid::parse_str(echo), Uuid::parse_str(jti)) {
        (Ok(a), Ok(b)) => a == b,
        _ => echo == jti,
    };
    same.then_some(revoked)
}

/// A signer key verified from its evidence, kept by `kid` and the pinned
/// set it was verified against.
struct CachedSigner {
    /// When its evidence was last fetched and verified.
    verified_at: tokio::time::Instant,
    key: SignerKey,
    /// The EATs admitted under it, `jti` to `exp`: once the control plane
    /// no longer serves its evidence (a guest stopped: 404 after
    /// `SIGNER_LIVENESS_SECS`), only these are verified again with it,
    /// until their `exp` (D-K-10 (1)).
    admitted: HashMap<String, i64>,
}

type EvidenceCache = HashMap<(String, Vec<[u8; 48]>), CachedSigner>;

/// How a signer key was vouched for at this verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Vouched {
    /// Its evidence fetched and verified within `EVIDENCE_TTL`.
    Live,
    /// Its evidence verified before, now answered 404: it verifies again
    /// only an EAT this verifier admitted under it.
    Retained,
}

/// Seconds since the epoch, on the wall clock an EAT's `exp` is read on.
fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// The cache's key for `kid` under `pinned`, whatever their order.
fn cache_key(kid: &str, pinned: &[[u8; 48]]) -> (String, Vec<[u8; 48]>) {
    let mut set = pinned.to_vec();
    set.sort_unstable();
    (kid.to_owned(), set)
}

/// What the agent says once at start when the node pins no floor for the
/// decision plane's SEV-SNP TCB (S-RELDPTCB), or pins one level for any
/// generation (S-VERIFYTCB); `None` when it pins a level per generation.
#[must_use]
pub const fn no_dp_floor_warning(config: &AgentConfig) -> Option<&'static str> {
    match config.dp_snp_min_tcb {
        None => Some(
            "OCCAM_DP_SNP_MIN_TCB is not set: the decision plane's signer evidence is held to no SEV-SNP TCB floor \
             (only its certificates' windows, its measurement and its binding); set a level per generation, \
             Turin=0,0,1,71, in the node's measured configuration (occam-k8s node-image build --dp-snp-tcb-floor)",
        ),
        Some(floor) if !floor.names_generations() => Some(
            "OCCAM_DP_SNP_MIN_TCB names no processor generation, so its one level is held to any: AMD numbers each \
             generation's levels on a scale of its own; write a level per generation, Turin=0,0,1,71, in the node's \
             measured configuration (occam-k8s node-image build --dp-snp-tcb-floor)",
        ),
        Some(_) => None,
    }
}

/// Verifies peers' EATs: the agent's side of `/wg-verify-peer`.
pub struct PeerVerifier {
    cp_endpoint: String,
    tenant_id: Option<Uuid>,
    fetch: Arc<dyn PeerFetch>,
    evidence_check: EvidenceCheck,
    /// The node's floor for the decision plane's SEV-SNP TCB, from its
    /// measured configuration (`OCCAM_DP_SNP_MIN_TCB`, S-RELDPTCB).
    dp_snp_min_tcb: Option<TcbFloor>,
    discovery: Mutex<Option<(Instant, Discovery)>>,
    evidence: Mutex<EvidenceCache>,
    admitted: Mutex<HashMap<String, String>>,
}

impl PeerVerifier {
    /// The production verifier of `config`'s control plane.
    ///
    /// # Errors
    ///
    /// [`HttpFetch::new`]'s.
    pub fn new(config: &AgentConfig) -> Result<Self, String> {
        if let Some(why) = no_dp_floor_warning(config) {
            tracing::warn!("{why}");
        }
        Ok(Self::with(
            config,
            Arc::new(HttpFetch::new(config)?),
            occam_verify::signer_evidence::verify_signer_evidence,
        ))
    }

    /// A verifier reading through `fetch` and checking evidence with
    /// `evidence_check`.
    #[must_use]
    pub fn with(config: &AgentConfig, fetch: Arc<dyn PeerFetch>, evidence_check: EvidenceCheck) -> Self {
        Self {
            cp_endpoint: config.cp_endpoint.clone(),
            tenant_id: config.tenant_id,
            fetch,
            evidence_check,
            dp_snp_min_tcb: config.dp_snp_min_tcb,
            discovery: Mutex::new(None),
            evidence: Mutex::new(HashMap::new()),
            admitted: Mutex::new(HashMap::new()),
        }
    }

    async fn discovery(&self) -> Result<Discovery, Box<Verdict>> {
        if let Some((at, d)) = self.discovery.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
            if at.elapsed() < DISCOVERY_TTL {
                return Ok(d.clone());
            }
        }
        let body = match self.fetch.discovery().await {
            Fetched::Body(b) => b,
            Fetched::NotFound => {
                return Err(Box::new(Verdict::Unavailable(
                    "the discovery document answered 404".to_owned(),
                )))
            }
            Fetched::Unavailable(why) => return Err(Box::new(Verdict::Unavailable(why))),
        };
        let d = read_discovery(&body, &self.cp_endpoint)?;
        *self.discovery.lock().unwrap_or_else(PoisonError::into_inner) = Some((Instant::now(), d.clone()));
        Ok(d)
    }

    /// The key `kid` names, vouched for by its signer evidence under
    /// `pinned`. Within `EVIDENCE_TTL` of its last verification it is
    /// `Live` without a fetch; past it the evidence is fetched again, and a
    /// 404 for a key verified before gives it back `Retained` (the guest
    /// that held it stopped: its evidence, self-verifying, vouched for it
    /// then), never a refusal by itself. A key whose admitted EATs have all
    /// expired, and whose evidence is past `EVIDENCE_TTL`, is forgotten.
    async fn signer_key(&self, d: &Discovery, kid: &str, pinned: &[[u8; 48]]) -> Result<(SignerKey, Vouched), Box<Verdict>> {
        let cache_key = cache_key(kid, pinned);
        let known = {
            let now = unix_now();
            let mut cache = self.evidence.lock().unwrap_or_else(PoisonError::into_inner);
            cache.retain(|_, c| {
                c.admitted.retain(|_, exp| *exp > now);
                c.verified_at.elapsed() < EVIDENCE_TTL || !c.admitted.is_empty()
            });
            let found = cache.get(&cache_key).map(|c| (c.key.clone(), c.verified_at.elapsed() < EVIDENCE_TTL));
            drop(cache);
            match found {
                Some((key, true)) => return Ok((key, Vouched::Live)),
                found => found.map(|(key, _)| key),
            }
        };
        let url = d.evidence_by_kid_uri.replace(KID_TEMPLATE, &percent_encode(kid));
        let body = match self.fetch.evidence(&url).await {
            Fetched::Body(b) => b,
            Fetched::NotFound => {
                return known.map(|key| (key, Vouched::Retained)).ok_or_else(|| {
                    Box::new(refuse(
                        code::UNKNOWN_KID,
                        format!("the control plane has no signer evidence for kid {kid}"),
                    ))
                })
            }
            Fetched::Unavailable(why) => return Err(Box::new(Verdict::Unavailable(why))),
        };
        let now = std::time::SystemTime::now();
        let key = (self.evidence_check)(&body, pinned, Some(kid), self.dp_snp_min_tcb, now).map_err(|e| {
            Box::new(refuse(code::EVIDENCE_REFUSED, format!("the signer evidence of kid {kid}: {e}")))
        })?;
        let mut cache = self.evidence.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = cache.entry(cache_key).or_insert_with(|| CachedSigner {
            verified_at: tokio::time::Instant::now(),
            key: key.clone(),
            admitted: HashMap::new(),
        });
        entry.verified_at = tokio::time::Instant::now();
        entry.key = key.clone();
        drop(cache);
        Ok((key, Vouched::Live))
    }

    /// Whether `jti` was admitted under the key `kid` names (a `Retained`
    /// key verifies nothing else).
    fn admitted_under(&self, kid: &str, pinned: &[[u8; 48]], jti: &str) -> bool {
        self.evidence
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&cache_key(kid, pinned))
            .is_some_and(|c| c.admitted.contains_key(jti))
    }

    /// Record `jti`, valid until `exp`, as admitted under `kid`.
    fn record_admission(&self, kid: &str, pinned: &[[u8; 48]], jti: &str, exp: i64) {
        if let Some(c) = self
            .evidence
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(&cache_key(kid, pinned))
        {
            c.admitted.insert(jti.to_owned(), exp);
        }
    }

    /// Verify one peer's EAT, every rule in its order.
    pub async fn verify(&self, req: &VerifyRequest) -> Verdict {
        let verdict = self.decide(req).await;
        match &verdict {
            Verdict::Admitted(a) => {
                let key = format!("{}/{}", req.node_name, hex(&req.public_key));
                let mut admitted = self.admitted.lock().unwrap_or_else(PoisonError::into_inner);
                if admitted.len() >= ADMITTED_LOG_MAX && !admitted.contains_key(&key) {
                    admitted.clear();
                }
                let first = admitted.insert(key, a.jti.clone()).as_deref() != Some(a.jti.as_str());
                drop(admitted);
                if first {
                    tracing::info!(peer = %req.node_name, jti = %a.jti, measurement = %a.measurement, "WireGuard peer admitted on its EAT");
                }
            }
            Verdict::Refused { code, reason } => {
                tracing::warn!(peer = %req.node_name, code = *code, reason = %reason, "WireGuard peer refused");
            }
            Verdict::Unavailable(why) => {
                tracing::warn!(peer = %req.node_name, reason = %why, "WireGuard peer not verified: the control plane did not answer");
            }
        }
        verdict
    }

    async fn decide(&self, req: &VerifyRequest) -> Verdict {
        let nonce = match eat_nonce(&req.ca_der, &req.node_name, &req.public_key) {
            Ok(n) => n,
            Err(refusal) => return refuse(refusal.as_str(), refusal.to_string()),
        };
        let kid = match occam_verify::token_kid(&req.eat) {
            Ok(Some(kid)) => kid,
            Ok(None) => return refuse(code::NO_KID, "the EAT's header names no key"),
            Err(e) => return refuse(code::TOKEN_REFUSED, e.to_string()),
        };
        let d = match self.discovery().await {
            Ok(d) => d,
            Err(v) => return *v,
        };
        let (key, vouched) = match self.signer_key(&d, &kid, &req.decision_plane).await {
            Ok(k) => k,
            Err(v) => return *v,
        };
        let options = occam_verify::VerifyOptions {
            issuer: d.issuer.clone(),
            audience: d.audience.clone(),
            expected_nonce: Some(nonce.clone()),
        };
        let result = match occam_verify::verify_with_signer_key(&req.eat, &key, &options) {
            Ok(r) => r,
            Err(occam_verify::VerifyError::NonceMismatch) => {
                return refuse(
                    code::NONCE_MISMATCH,
                    "the EAT does not carry the nonce of this node name, WireGuard key and cluster",
                )
            }
            Err(e @ occam_verify::VerifyError::PolicyFailed(_)) => return refuse(code::POLICY_FAILED, e.to_string()),
            Err(e) => return refuse(code::TOKEN_REFUSED, e.to_string()),
        };
        // The nonce is what names the peer's WireGuard key: unless the peer's
        // TEE signed it, that binding rests on a row of the service's
        // database, and an operator could submit an old genuine quote of the
        // peer under the nonce of a key of its own.
        if let Err(e) = occam_verify::require_bound_nonce(&result, &nonce) {
            return refuse(code::NONCE_NOT_BOUND, e.to_string());
        }
        if vouched == Vouched::Retained && !self.admitted_under(&kid, &req.decision_plane, &result.jti) {
            return refuse(
                code::UNKNOWN_KID,
                format!(
                    "the control plane no longer serves the signer evidence of kid {kid}: only an EAT this node admitted under it is verified again, until its exp"
                ),
            );
        }
        let tee_type = result.tee_type().unwrap_or_default().to_owned();
        if !PEER_TEE_TYPES.contains(&tee_type.as_str()) {
            return refuse(
                code::TEE_TYPE_REFUSED,
                format!("the EAT names tee_type {tee_type:?}; a WireGuard peer is a SEV_SNP or TDX node"),
            );
        }
        let Some(tenant) = self.tenant_id else {
            return refuse(code::NO_TENANT, "this agent has no OCCAM_TENANT_ID: it cannot tell a peer of its own tenant");
        };
        if result.tenant_id().and_then(|t| Uuid::parse_str(t).ok()) != Some(tenant) {
            return refuse(code::TENANT_MISMATCH, "the EAT names another tenant than this node's");
        }
        let measurement = result.cpu_measurement().unwrap_or_default().to_owned();
        if !lower_hex::<48>(&measurement).is_some_and(|m| req.peers.contains(&m)) {
            return refuse(
                code::MEASUREMENT_REFUSED,
                format!("the peer's measurement {measurement:?} is none this node accepts for a peer"),
            );
        }
        let url = d.revocation_uri.replace(JTI_TEMPLATE, &percent_encode(&result.jti));
        match self.fetch.revocation(&url).await {
            Fetched::Body(body) => match read_revocation(&body, &result.jti) {
                Some(false) => {}
                Some(true) => return refuse(code::REVOKED, format!("the EAT {} is revoked", result.jti)),
                None => {
                    return Verdict::Unavailable(format!(
                        "the revocation answer about {} does not read: its status is unknown",
                        result.jti
                    ))
                }
            },
            Fetched::NotFound => {
                return Verdict::Unavailable(format!("the revocation lookup of {} answered 404", result.jti))
            }
            Fetched::Unavailable(why) => return Verdict::Unavailable(why),
        }
        self.record_admission(&kid, &req.decision_plane, &result.jti, result.exp);
        Verdict::Admitted(Admission {
            jti: result.jti.clone(),
            exp: result.exp,
            enclave_id: result.sub.clone(),
            measurement,
            tee_type,
            kid: key.kid,
        })
    }
}

/// Read until the buffer parses to something other than `Incomplete`.
async fn read_request<S: AsyncRead + Unpin>(stream: &mut S) -> Parsed {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        let n = match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return refused(400, "the connection closed before the request was complete"),
            Ok(n) => n,
        };
        buf.extend_from_slice(&chunk[..n]);
        match parse_request(&buf) {
            Parsed::Incomplete if buf.len() > local_http::MAX_HEAD_BYTES + 4 + MAX_VERIFY_BODY => {
                return refused(413, "the request is larger than this socket reads");
            }
            Parsed::Incomplete => {}
            done => return done,
        }
    }
}

/// Serve one connection: one request, one response, then close.
pub async fn handle<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    issuer: &dyn ResultIssuer,
    verifier: &PeerVerifier,
    node_name: &str,
) {
    let (status, body) = match tokio::time::timeout(READ_TIMEOUT, read_request(&mut stream)).await {
        Err(_) => (408, serde_json::json!({ "error": "the request was not complete within 5 s" })),
        Ok(Parsed::Attest(req)) => tokio::time::timeout(REQUEST_TIMEOUT, attest(issuer, node_name, &req))
            .await
            .unwrap_or_else(|_| (504, serde_json::json!({ "error": "the attestation did not complete within 30 s" }))),
        Ok(Parsed::VerifyPeer(req)) => tokio::time::timeout(REQUEST_TIMEOUT, verifier.verify(&req))
            .await
            .map_or_else(
                |_| verdict_body(&Verdict::Unavailable("the verification did not complete within 30 s".to_owned())),
                |verdict| verdict_body(&verdict),
            ),
        Ok(Parsed::Refused { status, reason }) => (status, serde_json::json!({ "error": reason })),
        Ok(Parsed::Incomplete) => (400, serde_json::json!({ "error": "incomplete request" })),
    };
    let _ = stream.write_all(&local_http::response(status, &body)).await;
    let _ = stream.shutdown().await;
}

/// Accept connections one at a time until shutdown, then remove the socket.
#[allow(
    clippy::needless_pass_by_value,
    reason = "spawned: the task must own the listener, the issuer and the verifier"
)]
pub async fn serve(
    listener: UnixListener,
    path: String,
    issuer: Arc<dyn ResultIssuer>,
    verifier: Arc<PeerVerifier>,
    node_name: String,
    mut shutdown: watch::Receiver<bool>,
) {
    tracing::info!(path = %path, node = %node_name, "WireGuard admission socket listening: POST /wg-attest, POST /wg-verify-peer");
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    tokio::select! {
                        _ = shutdown.changed() => break,
                        () = handle(stream, issuer.as_ref(), verifier.as_ref(), &node_name) => {}
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "WireGuard admission socket: accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
        }
    }
    let _ = std::fs::remove_file(&path);
    tracing::info!(path = %path, "WireGuard admission socket closed");
}

#[cfg(test)]
mod tests;
