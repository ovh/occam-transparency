//! The pod socket: an Attestation Result naming the pod that asks (K8S-6,
//! K8S-POD-01 and -04).
//!
//! ```text
//!   pod  ──POST /pod-attest {"pod_key_spki": "<base64url of its SPKI DER>"}──> /run/occam-pod/pod.sock
//!   agent: identify the caller (pod_identity), compute the pod nonce
//!   agent ──POST /v1/nonce, quote, POST /v1/attest {nonce: <pod nonce>}──> control plane
//!   pod  <──{"attestation_jwt", "eat_nonce", "namespace", "pod_uid", "images", ...}──
//! ```
//!
//! # Why a second socket
//!
//! The user's decision Q-K-15 (2026-10-16): a pod reaches the agent through a
//! socket of its own, which serves `POST /pod-attest` and nothing else,
//! mounted into the pod by one hostPath the measured allowlist names
//! read-only. The workload socket (`workload_socket`, `/attest`) stays as it
//! is, for the node's own components, and is never reachable from a pod
//! (its directory, `/run/occam`, is one of the NRI plugin's protected roots).
//!
//! # What it accepts, and how small it is kept
//!
//! - **Opt-in.** Served only when `OCCAM_POD_SOCKET` names a path, with
//!   `OCCAM_POD_CRI_READER` and `OCCAM_POD_JOIN` beside it (the k8s-node
//!   recipe's drop-in `51-occam-k8s-pod-socket.conf`).
//! - **The pod says only its key.** `{"pod_key_spki": "..."}`, the DER
//!   SubjectPublicKeyInfo of a key the pod holds, canonical base64url without
//!   padding, 1 to 1024 bytes, a DER SEQUENCE. Everything else the result
//!   names the node reads (`pod_identity`).
//! - **Mode `0666`, in a directory systemd creates.** The gate is not a Unix
//!   group: every pod would need it. It is the hostPath (only a pod whose
//!   allowlist entry names `/run/occam-pod` read-only is admitted by the NRI
//!   plugin, and only such a pod's caller is answered here) and the
//!   identification of the caller by the kernel.
//! - **No caller holds another's request (S-PODSTARVE, 2026-11-10).** The
//!   accept loop reads nothing: it names the caller (its pidfd and cgroup,
//!   local reads), gives it a place among the connections not yet read,
//!   [`MAX_UNREAD_PER_POD`] per pod (the callers outside any pod sharing one
//!   such bucket) and [`MAX_UNREAD`] in all, and hands the connection to a
//!   task of its own; a caller with no place left is answered `429` with
//!   `Retry-After: 60` at once and closed without its request being read.
//!   Until then one pod that opened connections and sent nothing held every
//!   other pod's `POST /pod-attest` for 5 s each, in the accept loop.
//! - **A bounded queue, measured.** Each connection is read and identified
//!   within 10 s, in its own task; an identified request waits in a queue of
//!   [`POD_QUEUE_MAX`] for the one worker that attests, one attestation at a
//!   time, 60 s at most each (the workload socket's bound). A full queue,
//!   or a pod with a request already waiting, is answered `429` with
//!   `Retry-After: 60`; a request that waited more than 120 s is answered
//!   `503` without being attested. Every answer of the worker says how long
//!   it waited and how long its attestation took, and is logged with them.
//!
//! # What a result proves, and what it does not
//!
//! That a node whose measured root carries this allowlist attested just now,
//! for a nonce binding the cluster, the pod's namespace and UID, the key it
//! sent and the images of its running containers. The namespace, UID and name
//! are the untrusted Kubernetes server's, declared (`declared_by_server`); the
//! nonce carries no freshness of its own, and nothing here proves the pod
//! holds the private key: a Relying Party verifies the result
//! (`occam.k8s_pod.verify_pod_result`) and asks the pod to sign a challenge
//! of its own.
//!
//! Written 2026-10-17 (K8S-6); built and tested in WSL, not built on the
//! server, never run in a node.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::UnixListener;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::local_http::{self, Framed, Route};
use crate::pod_identity::{self, CriReader, PodIdentity, PodRefusal};
use crate::workload_socket::{Refusal, ResultIssuer};

/// The path the k8s-node recipe gives the pod socket, under
/// [`pod_identity::POD_SOCKET_DIR`].
pub const POD_SOCKET_PATH_EXAMPLE: &str = "/run/occam-pod/pod.sock";
/// The largest body read: `{"pod_key_spki": "<1366 characters>"}` at most.
pub const MAX_BODY_BYTES: usize = 2048;
/// The largest pod key accepted, in bytes of DER.
pub const MAX_KEY_BYTES: usize = 1024;
/// The requests waiting for the worker, at most.
pub const POD_QUEUE_MAX: usize = 8;
/// How long a client has to send its whole request.
pub const READ_TIMEOUT: Duration = Duration::from_secs(5);
/// How long reading and identifying one connection may take.
pub const IDENTIFY_TIMEOUT: Duration = Duration::from_secs(10);
/// How long one attestation may take: the workload socket's bound.
pub const ATTEST_TIMEOUT: Duration = Duration::from_secs(60);
/// The longest a request may wait in the queue before it is answered `503`.
pub const MAX_QUEUE_WAIT: Duration = Duration::from_secs(120);
/// How long a connection refused before its request was read is drained.
pub const LINGER: Duration = Duration::from_millis(500);
/// The `Retry-After` of a `429`.
pub const RETRY_AFTER_SECS: u64 = 60;
/// The connections of one pod not yet read and identified, at most
/// (S-PODSTARVE): a pod's next one is answered `429` at once. The callers
/// outside any pod share one such bucket.
pub const MAX_UNREAD_PER_POD: usize = 2;
/// The connections not yet read and identified, at most, every caller
/// together: what bounds the tasks and their buffers.
pub const MAX_UNREAD: usize = 32;
/// How long the answer to a connection refused a place may take to write:
/// a fresh socket's buffer takes it at once, so the accept loop never waits
/// on that peer longer.
pub const EXCESS_WRITE: Duration = Duration::from_millis(100);
/// The fields of a result's answer the Kubernetes server declared.
pub const DECLARED_BY_SERVER: [&str; 3] = ["namespace", "pod_uid", "pod_name"];

const POD_ROUTE: Route = Route {
    target: "/pod-attest",
    not_found: "this socket serves POST /pod-attest and nothing else",
    wrong_method: "POST /pod-attest with {\"pod_key_spki\": \"...\"}",
    max_body: MAX_BODY_BYTES,
    too_large: "the body is larger than 2 KiB",
};

/// What a request buffer holds so far.
#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    /// Not a whole request yet; read more.
    Incomplete,
    /// A well-formed `POST /pod-attest`: the pod key's DER.
    Key(Vec<u8>),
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

/// Parse one HTTP/1.x request of the pod socket, or say why not.
#[must_use]
pub fn parse_pod_request(buf: &[u8]) -> Parsed {
    match local_http::parse_framed(buf, &POD_ROUTE) {
        Framed::Incomplete => Parsed::Incomplete,
        Framed::Refused { status, reason } => Parsed::Refused { status, reason },
        Framed::Body(body) => parse_key_body(body),
    }
}

/// `{"pod_key_spki": "..."}` and nothing else.
fn parse_key_body(body: &[u8]) -> Parsed {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        pod_key_spki: String,
    }
    let Ok(parsed) = serde_json::from_slice::<Body>(body) else {
        return refused(400, "the body must be {\"pod_key_spki\": \"...\"} and nothing else");
    };
    // The crate's base64url refuses padding and any non-canonical encoding.
    let Ok(key) = occam_shared::crypto::base64url_decode(&parsed.pod_key_spki) else {
        return refused(400, "pod_key_spki is not canonical base64url without padding");
    };
    if key.is_empty() {
        return refused(400, "pod_key_spki is empty");
    }
    if key.len() > MAX_KEY_BYTES {
        return refused(400, "pod_key_spki is larger than 1024 bytes");
    }
    if key[0] != 0x30 {
        return refused(400, "pod_key_spki is not a DER SubjectPublicKeyInfo (a SEQUENCE)");
    }
    Parsed::Key(key)
}

/// Read until the buffer parses to something other than `Incomplete`.
async fn read_request<S: AsyncRead + Unpin>(stream: &mut S) -> Parsed {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    loop {
        let n = match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return refused(400, "the connection closed before the request was complete"),
            Ok(n) => n,
        };
        buf.extend_from_slice(&chunk[..n]);
        match parse_pod_request(&buf) {
            Parsed::Incomplete if buf.len() > local_http::MAX_HEAD_BYTES + 4 + MAX_BODY_BYTES => {
                return refused(413, "the request is larger than this socket reads");
            }
            Parsed::Incomplete => {}
            done => return done,
        }
    }
}

/// What the pod socket needs besides the connection.
pub struct PodDeps {
    /// Obtains a result for a nonce: the agent's own issuer.
    pub issuer: Arc<dyn ResultIssuer>,
    /// Describes a container's pod: the CRI reader.
    pub cri: Arc<dyn CriReader>,
    /// The allowlist of the node's measured root.
    pub allowlist_path: String,
    /// On a node that pins a tenant policy key (K8S-5b), where the agent
    /// writes its decision (`k8s_policy::OUT_DIR`): the allowlist a pod is
    /// judged by is then the one the NRI plugin enforces
    /// (`pod_identity::applied_allowlist`). `None` on a node that pins none.
    pub decision_dir: Option<String>,
    /// The join secret the agent claimed.
    pub join_path: String,
    /// The cluster CA `k8s_join.py exec-k3s` pinned for the agent's life
    /// (`OCCAM_POD_JOIN_PIN`, K8S-2): the cluster id is read there, not in a
    /// join secret refreshed since. `None`: the join secret's.
    pub join_pin_path: Option<String>,
}

/// A writable end of a connection, owned by the queue until it is answered.
trait Conn: AsyncWrite + Unpin + Send {}
impl<T: AsyncWrite + Unpin + Send> Conn for T {}

/// One identified request, waiting for the worker.
struct Job {
    conn: Box<dyn Conn>,
    identity: PodIdentity,
    enqueued: Instant,
}

/// The pods with a request waiting or being attested, by UID.
type Pending = Arc<Mutex<HashSet<String>>>;

/// The connections handed on and not yet read and identified: per pod (its
/// UID, or `""` for the callers outside any pod), and in all.
#[derive(Debug, Default)]
struct Unread {
    per_pod: HashMap<String, usize>,
    total: usize,
}

/// The one count of unread connections [`hand_on`] takes places from.
type UnreadGate = Arc<Mutex<Unread>>;

/// Why a connection was given no place among the unread ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Excess {
    /// Its pod has [`MAX_UNREAD_PER_POD`] connections not yet read.
    Pod,
    /// [`MAX_UNREAD`] connections are not yet read.
    All,
}

/// A place among the unread connections, given back when dropped: once the
/// connection is answered or queued for the worker.
struct Ticket {
    gate: UnreadGate,
    pod: String,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut g = self.gate.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        g.total = g.total.saturating_sub(1);
        if let Some(n) = g.per_pod.get_mut(&self.pod) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                g.per_pod.remove(&self.pod);
            }
        }
    }
}

/// A place for one more connection of `pod`, or why none.
fn enter(gate: &UnreadGate, pod: &str) -> Result<Ticket, Excess> {
    let mut g = gate.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if g.total >= MAX_UNREAD {
        return Err(Excess::All);
    }
    let n = g.per_pod.get(pod).copied().unwrap_or(0);
    if n >= MAX_UNREAD_PER_POD {
        return Err(Excess::Pod);
    }
    g.per_pod.insert(pod.to_owned(), n + 1);
    g.total += 1;
    drop(g);
    Ok(Ticket { gate: Arc::clone(gate), pod: pod.to_owned() })
}

/// The bucket a caller's connections count in: its pod's UID, read from the
/// cgroup the kernel gave, or `""` for every caller outside a pod.
fn pod_key(cgroup: &Result<String, PodRefusal>) -> String {
    cgroup
        .as_ref()
        .ok()
        .and_then(|text| pod_identity::container_of_cgroup(text).ok())
        .map_or_else(String::new, |c| c.pod_uid)
}

/// Hand one accepted connection on (S-PODSTARVE): its caller given a place
/// among the unread connections, then read, identified and queued by
/// [`Admission::admit`] in a task of `tasks`, the place given back with it.
/// A caller with no place left is answered `429` with `Retry-After` at once,
/// within [`EXCESS_WRITE`], and the connection closed unread: its peer may
/// read `ECONNRESET` after the answer (an `AF_UNIX` socket closed on data it
/// never read, see [`answer_unread`]), the price of never waiting on it.
async fn hand_on<S>(
    admission: &Arc<Admission>,
    gate: &UnreadGate,
    tasks: &mut JoinSet<()>,
    mut stream: S,
    cgroup: Result<String, PodRefusal>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let pod = pod_key(&cgroup);
    let ticket = match enter(gate, &pod) {
        Ok(t) => t,
        Err(excess) => {
            let body = match excess {
                Excess::Pod => serde_json::json!({
                    "error": format!("{MAX_UNREAD_PER_POD} connections of this caller's pod are not read yet: send each request at once"),
                    "refusal": "pod_unread_limit",
                }),
                Excess::All => serde_json::json!({
                    "error": format!("{MAX_UNREAD} connections are not read yet: try again later"),
                    "refusal": "unread_limit",
                }),
            };
            tracing::info!(status = 429, refusal = %body["refusal"], "pod socket: no place for a connection");
            let _ = tokio::time::timeout(EXCESS_WRITE, answer_now(&mut stream, 429, &body, Some(RETRY_AFTER_SECS))).await;
            return;
        }
    };
    let admission = Arc::clone(admission);
    tasks.spawn(async move {
        admission.admit(stream, cgroup).await;
        drop(ticket);
    });
}

/// Reads, identifies and queues the connections, one at a time.
pub struct Admission {
    deps: Arc<PodDeps>,
    tx: mpsc::Sender<Job>,
    pending: Pending,
}

async fn answer_now<S: AsyncWrite + Unpin + ?Sized>(stream: &mut S, status: u16, body: &serde_json::Value, retry: Option<u64>) {
    let _ = stream.write_all(&local_http::response_with(status, body, retry)).await;
    let _ = stream.shutdown().await;
}

/// Answer a request not yet read, then read and drop what the client sends,
/// up to a request's bound and [`LINGER`] at most, before the connection is
/// closed. On `AF_UNIX` a socket closed with data it never read makes the
/// peer's read end in `ECONNRESET` after the answer (`unix_release_sock`,
/// measured under WSL's 6.6 kernel), which a client may take for a failure.
async fn answer_unread<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, status: u16, body: &serde_json::Value) {
    answer_now(stream, status, body, None).await;
    let _ = tokio::time::timeout(LINGER, async {
        let mut sink = [0u8; 512];
        let mut left = local_http::MAX_HEAD_BYTES + 4 + MAX_BODY_BYTES;
        while left > 0 {
            match stream.read(&mut sink).await {
                Ok(0) | Err(_) => break,
                Ok(n) => left = left.saturating_sub(n),
            }
        }
    })
    .await;
}

fn refusal_body(r: &PodRefusal) -> (u16, serde_json::Value) {
    (
        r.kind.status(),
        serde_json::json!({ "error": r.detail, "refusal": r.kind.as_str() }),
    )
}

impl Admission {
    /// The admission and the queue's receiving end, for [`worker`].
    fn with_queue(deps: Arc<PodDeps>) -> (Self, mpsc::Receiver<Job>) {
        let (tx, rx) = mpsc::channel(POD_QUEUE_MAX);
        (
            Self {
                deps,
                tx,
                pending: Arc::new(Mutex::new(HashSet::new())),
            },
            rx,
        )
    }

    /// Read one request, identify its caller (whose cgroup the accept read),
    /// then queue it, or answer at once: every refusal is decided here,
    /// before the issuer is asked. A caller the kernel could not name, or
    /// that is no pod's container, is answered before its request is read;
    /// the request has [`READ_TIMEOUT`] (`408`), the whole identification
    /// [`IDENTIFY_TIMEOUT`] (`503`), so that one silent connection holds the
    /// accept loop for a bounded time.
    async fn admit<S>(&self, mut stream: S, cgroup: Result<String, PodRefusal>)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let deps = &self.deps;
        // A caller the kernel cannot name, or that is no pod's container, is
        // answered at once: it never holds the accept loop for READ_TIMEOUT.
        let cgroup = match cgroup.and_then(|text| pod_identity::container_of_cgroup(&text).map(|_| text)) {
            Ok(text) => text,
            Err(r) => {
                let (status, body) = refusal_body(&r);
                tracing::info!(status, refusal = %body["refusal"], error = %body["error"], "pod socket: refused");
                return answer_unread(&mut stream, status, &body).await;
            }
        };
        let identified = tokio::time::timeout(IDENTIFY_TIMEOUT, async {
            let key = match tokio::time::timeout(READ_TIMEOUT, read_request(&mut stream)).await {
                Err(_) => {
                    return Err((
                        408,
                        serde_json::json!({ "error": "the request was not complete within 5 s", "refusal": "read_timeout" }),
                    ));
                }
                Ok(Parsed::Key(key)) => key,
                Ok(Parsed::Refused { status, reason }) => return Err((status, serde_json::json!({ "error": reason }))),
                Ok(Parsed::Incomplete) => return Err((400, serde_json::json!({ "error": "incomplete request" }))),
            };
            pod_identity::identify(
                &cgroup,
                deps.cri.as_ref(),
                &deps.allowlist_path,
                deps.decision_dir.as_deref(),
                &deps.join_path,
                deps.join_pin_path.as_deref(),
                &key,
            )
                .await
                .map_err(|r| refusal_body(&r))
        })
        .await;
        let identity = match identified {
            Err(_) => {
                let body = serde_json::json!({
                    "error": "the caller was not identified within 10 s",
                    "refusal": "identify_timeout",
                });
                tracing::warn!(status = 503, "pod socket: identification timed out");
                return answer_now(&mut stream, 503, &body, None).await;
            }
            Ok(Err((status, body))) => {
                tracing::info!(status, refusal = %body["refusal"], error = %body["error"], "pod socket: refused");
                return answer_now(&mut stream, status, &body, None).await;
            }
            Ok(Ok(identity)) => identity,
        };
        let uid = identity.facts.pod_uid.clone();
        let busy = {
            let mut pending = self.pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            !pending.insert(uid.clone())
        };
        if busy {
            let body = serde_json::json!({
                "error": "a request of this pod is already waiting",
                "refusal": "pod_already_waiting",
            });
            tracing::info!(namespace = %identity.facts.namespace, pod = %identity.facts.pod_name, status = 429, "pod socket: a second request of a waiting pod");
            return answer_now(&mut stream, 429, &body, Some(RETRY_AFTER_SECS)).await;
        }
        let job = Job {
            conn: Box::new(stream),
            identity,
            enqueued: Instant::now(),
        };
        if let Err(e) = self.tx.try_send(job) {
            self.pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&uid);
            let (status, body, retry) = match e {
                mpsc::error::TrySendError::Full(_) => (
                    429,
                    serde_json::json!({
                        "error": format!("{POD_QUEUE_MAX} requests are waiting: try again later"),
                        "refusal": "queue_full",
                    }),
                    Some(RETRY_AFTER_SECS),
                ),
                mpsc::error::TrySendError::Closed(_) => (
                    503,
                    serde_json::json!({ "error": "the pod socket is closing", "refusal": "closing" }),
                    None,
                ),
            };
            let mut job = match e {
                mpsc::error::TrySendError::Full(job) | mpsc::error::TrySendError::Closed(job) => job,
            };
            tracing::info!(
                namespace = %job.identity.facts.namespace,
                pod = %job.identity.facts.pod_name,
                status,
                "pod socket: not queued"
            );
            answer_now(&mut job.conn, status, &body, retry).await;
        }
    }
}

/// The result for one identified pod, as status and body.
async fn attest(issuer: &dyn ResultIssuer, identity: &PodIdentity, waited: Duration) -> (u16, serde_json::Value) {
    let started = Instant::now();
    let outcome = tokio::time::timeout(ATTEST_TIMEOUT, issuer.issue(&identity.eat_nonce)).await;
    let took = millis(started.elapsed());
    match outcome {
        Err(_) => (
            504,
            serde_json::json!({ "error": "the attestation did not complete within 60 s", "refusal": "attest_timeout" }),
        ),
        Ok(Ok(result)) => {
            let f = &identity.facts;
            (
                200,
                serde_json::json!({
                    "attestation_jwt": result.jwt,
                    "attestation_id": result.attestation_id,
                    "tcb_status": result.tcb_status,
                    "eat_nonce": identity.eat_nonce,
                    "cluster_id": hex(&identity.cluster_id),
                    "namespace": f.namespace,
                    "pod_uid": f.pod_uid,
                    "pod_name": f.pod_name,
                    "images": identity.images,
                    "declared_by_server": DECLARED_BY_SERVER,
                    "queue_wait_ms": millis(waited),
                    "attestation_ms": took,
                }),
            )
        }
        Ok(Err(Refusal::NotPassed { tcb_status })) => (
            403,
            serde_json::json!({ "error": "the attestation did not pass", "refusal": "attestation_not_passed", "tcb_status": tcb_status }),
        ),
        Ok(Err(Refusal::Unavailable(why))) => (502, serde_json::json!({ "error": why, "refusal": "attestation_unavailable" })),
    }
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The one worker: attests the queued requests one at a time.
async fn worker(mut rx: mpsc::Receiver<Job>, issuer: Arc<dyn ResultIssuer>, pending: Pending) {
    while let Some(job) = rx.recv().await {
        answer_job(issuer.as_ref(), &pending, job).await;
    }
}

/// Attest one queued request, unless it waited too long, and answer it.
async fn answer_job(issuer: &dyn ResultIssuer, pending: &Pending, mut job: Job) {
    let waited = job.enqueued.elapsed();
    let (status, body) = if waited > MAX_QUEUE_WAIT {
        (
            503,
            serde_json::json!({
                "error": "the request waited more than 120 s in the queue: try again",
                "refusal": "queue_wait",
                "queue_wait_ms": millis(waited),
            }),
        )
    } else {
        attest(issuer, &job.identity, waited).await
    };
    let f = &job.identity.facts;
    tracing::info!(
        namespace = %f.namespace,
        pod = %f.pod_name,
        status,
        queue_wait_ms = millis(waited),
        attestation_ms = %body.get("attestation_ms").map_or_else(|| "-".to_owned(), ToString::to_string),
        "pod socket: answered POST /pod-attest"
    );
    let uid = f.pod_uid.clone();
    answer_now(&mut job.conn, status, &body, None).await;
    pending
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&uid);
}

/// Create the socket at `path`, mode `0666`, in a directory that must exist
/// (systemd's `RuntimeDirectory=occam-pod` creates it, and removes it with
/// the agent). A stale socket is replaced; anything else is refused.
///
/// # Errors
///
/// `NotFound` without the directory, `AlreadyExists` when `path` is taken by
/// something that is not a socket, any I/O failure binding or setting the mode.
pub fn bind(path: &str) -> std::io::Result<UnixListener> {
    use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};

    let p = std::path::Path::new(path);
    let parent = p.parent().unwrap_or_else(|| std::path::Path::new("/"));
    if !parent.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!(
                "{} does not exist: systemd creates it (RuntimeDirectory=occam-pod), this agent does not",
                parent.display()
            ),
        ));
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
    let listener = UnixListener::bind(p)?;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o666))?;
    Ok(listener)
}

/// Accept connections until shutdown, handing each on to a task of its own
/// ([`hand_on`]); one worker attests the queued ones. The socket is removed
/// at the end, and every task still reading is stopped.
#[allow(
    clippy::needless_pass_by_value,
    reason = "spawned: the task must own the listener and its dependencies"
)]
pub async fn serve(listener: UnixListener, path: String, deps: Arc<PodDeps>, mut shutdown: watch::Receiver<bool>) {
    tracing::info!(
        path = %path,
        queue = POD_QUEUE_MAX,
        "pod socket listening: POST /pod-attest {{\"pod_key_spki\"}} answers a result naming the calling pod"
    );
    let (admission, rx) = Admission::with_queue(Arc::clone(&deps));
    let worker_task = tokio::spawn(worker(rx, Arc::clone(&deps.issuer), Arc::clone(&admission.pending)));
    let admission = Arc::new(admission);
    let gate = UnreadGate::default();
    let mut tasks = JoinSet::new();
    loop {
        let accepted = tokio::select! {
            _ = shutdown.changed() => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => continue,
            accepted = listener.accept() => accepted,
        };
        match accepted {
            Ok((stream, _)) => {
                if let Ok(cred) = stream.peer_cred() {
                    tracing::debug!(uid = cred.uid(), gid = cred.gid(), "pod socket: connection");
                }
                let cgroup = pod_identity::caller_cgroup(&stream);
                hand_on(&admission, &gate, &mut tasks, stream, cgroup).await;
            }
            Err(e) => {
                tracing::warn!(error = %e, "pod socket: accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
    tasks.abort_all();
    worker_task.abort();
    let _ = std::fs::remove_file(&path);
    tracing::info!(path = %path, "pod socket closed");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pod_identity::test_doubles::{fixture_answer, FixtureCriReader};
    use crate::pod_identity::{CriAnswer, CriContainer, CriSandbox, RefusalKind};
    use crate::workload_socket::Issued;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use uuid::Uuid;

    const TESTDATA: &str = "../../deployment/k8s-node/testdata";
    const CGROUP: &str = include_str!("../../../deployment/k8s-node/testdata/cgroup/systemd-besteffort.txt");

    fn testdata(rel: &str) -> String {
        format!("{}/{TESTDATA}/{rel}", env!("CARGO_MANIFEST_DIR"))
    }

    fn vectors() -> serde_json::Value {
        serde_json::from_str(include_str!("../../../deployment/k8s-node/testdata/pod-identity.json")).expect("vectors")
    }

    fn key() -> Vec<u8> {
        let hex = vectors()["pod_key_spki_hex"].as_str().unwrap().to_owned();
        (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
    }

    fn req(method: &str, target: &str, body: &str) -> Vec<u8> {
        format!(
            "{method} {target} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    fn key_request(key: &[u8]) -> Vec<u8> {
        let body = serde_json::json!({ "pod_key_spki": occam_shared::crypto::base64url_encode(key) }).to_string();
        req("POST", "/pod-attest", &body)
    }

    fn status_of(p: &Parsed) -> u16 {
        match p {
            Parsed::Refused { status, .. } => *status,
            Parsed::Key(_) => 200,
            Parsed::Incomplete => 0,
        }
    }

    #[test]
    fn a_pod_request_carries_its_key_and_nothing_else() {
        assert_eq!(parse_pod_request(&key_request(&key())), Parsed::Key(key()));
        let k = occam_shared::crypto::base64url_encode(&key());
        for body in [
            format!(r#"{{"pod_key_spki":"{k}","namespace":"other"}}"#),
            "{}".to_owned(),
            "not json".to_owned(),
            format!(r#"{{"pod_key":"{k}"}}"#),
        ] {
            assert_eq!(status_of(&parse_pod_request(&req("POST", "/pod-attest", &body))), 400, "{body}");
        }
    }

    #[test]
    fn the_pod_socket_serves_pod_attest_only() {
        let body = serde_json::json!({ "pod_key_spki": occam_shared::crypto::base64url_encode(&key()) }).to_string();
        match parse_pod_request(&req("POST", "/attest", &body)) {
            Parsed::Refused { status: 404, reason } => assert!(reason.contains("/pod-attest"), "{reason}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(status_of(&parse_pod_request(&req("GET", "/pod-attest", ""))), 405);
        assert_eq!(
            status_of(&parse_pod_request(b"POST /pod-attest HTTP/1.1\r\nContent-Length: 4096\r\n\r\n")),
            413
        );
    }

    #[test]
    fn a_pod_key_is_a_bounded_canonical_der_sequence() {
        let enc = occam_shared::crypto::base64url_encode;
        let body = |k: &str| serde_json::json!({ "pod_key_spki": k }).to_string();
        let refused_with = |k: &str, needle: &str| match parse_pod_request(&req("POST", "/pod-attest", &body(k))) {
            Parsed::Refused { status: 400, reason } => assert!(reason.contains(needle), "{k}: {reason}"),
            other => panic!("{k}: {other:?}"),
        };
        refused_with("", "empty");
        let mut big = vec![0x30];
        big.resize(MAX_KEY_BYTES + 1, 0);
        refused_with(&enc(&big), "1024");
        let mut max = vec![0x30];
        max.resize(MAX_KEY_BYTES, 0);
        assert!(matches!(parse_pod_request(&req("POST", "/pod-attest", &body(&enc(&max)))), Parsed::Key(_)));
        refused_with(&enc(&[0x31, 0x00]), "SEQUENCE");
        let padded = base64_padded(&key());
        refused_with(&padded, "canonical");
        refused_with("MFkw+EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE", "canonical");
    }

    fn base64_padded(data: &[u8]) -> String {
        let mut s = occam_shared::crypto::base64url_encode(data);
        while !s.len().is_multiple_of(4) {
            s.push('=');
        }
        s
    }

    /// An issuer that records the nonces it is asked, waits `delay`, and
    /// counts how many attestations run at once.
    struct Recording {
        delay: Duration,
        asked: Mutex<Vec<String>>,
        running: AtomicUsize,
        most: AtomicUsize,
        gate: Option<tokio::sync::Semaphore>,
    }

    impl Recording {
        fn new(delay: Duration) -> Arc<Self> {
            Arc::new(Self { delay, asked: Mutex::new(Vec::new()), running: AtomicUsize::new(0), most: AtomicUsize::new(0), gate: None })
        }

        fn gated() -> Arc<Self> {
            Arc::new(Self {
                delay: Duration::ZERO,
                asked: Mutex::new(Vec::new()),
                running: AtomicUsize::new(0),
                most: AtomicUsize::new(0),
                gate: Some(tokio::sync::Semaphore::new(0)),
            })
        }
    }

    #[async_trait::async_trait]
    impl ResultIssuer for Recording {
        async fn issue(&self, nonce: &str) -> Result<Issued, Refusal> {
            self.asked.lock().unwrap().push(nonce.to_owned());
            let now = self.running.fetch_add(1, Ordering::SeqCst) + 1;
            self.most.fetch_max(now, Ordering::SeqCst);
            if let Some(gate) = &self.gate {
                let _permit = gate.acquire().await.expect("the gate");
            }
            tokio::time::sleep(self.delay).await;
            self.running.fetch_sub(1, Ordering::SeqCst);
            Ok(Issued { jwt: format!("jwt-for-{nonce}"), attestation_id: Uuid::nil(), tcb_status: "UpToDate".to_owned() })
        }
    }

    /// An issuer that fails the test if asked.
    struct NeverAsked;

    #[async_trait::async_trait]
    impl ResultIssuer for NeverAsked {
        async fn issue(&self, _nonce: &str) -> Result<Issued, Refusal> {
            panic!("a refused request reached the issuer");
        }
    }

    /// A reader answering for many pods: pod `i`'s container id is `i` in
    /// hexadecimal and its UID ends in `i`; one container `app` running the
    /// fixture allowlist's image.
    struct ManyPods;

    fn many_uid(i: usize) -> String {
        format!("00000000-0000-4000-8000-{i:012x}")
    }

    fn many_cgroup(i: usize) -> String {
        format!("0::/kubepods/besteffort/pod{}/{i:064x}\n", many_uid(i))
    }

    #[async_trait::async_trait]
    impl CriReader for ManyPods {
        async fn describe(&self, container_id: &str) -> Result<CriAnswer, PodRefusal> {
            let i = usize::from_str_radix(container_id, 16).expect("a test id");
            Ok(CriAnswer {
                version: 1,
                container_id: container_id.to_owned(),
                sandbox: CriSandbox {
                    id: format!("{:064x}", i + 1_000_000),
                    state: "SANDBOX_READY".to_owned(),
                    namespace: "load".to_owned(),
                    name: format!("pod-{i}"),
                    uid: many_uid(i),
                },
                containers: vec![CriContainer {
                    id: container_id.to_owned(),
                    name: "app".to_owned(),
                    state: "CONTAINER_RUNNING".to_owned(),
                    image_ref: Some(format!("registry.example.test/app@sha256:{}", "a1".repeat(32))),
                    pod_uid: many_uid(i),
                }],
            })
        }
    }

    fn deps(issuer: Arc<dyn ResultIssuer>, cri: Arc<dyn CriReader>) -> Arc<PodDeps> {
        Arc::new(PodDeps {
            issuer,
            cri,
            allowlist_path: testdata("allowlist-pod.json"),
            decision_dir: None,
            join_path: testdata("join/two-certs.join"),
            join_pin_path: None,
        })
    }

    /// The admission and its worker, as `serve` runs them, without a socket.
    fn start(deps: &Arc<PodDeps>) -> Arc<Admission> {
        let (admission, rx) = Admission::with_queue(Arc::clone(deps));
        tokio::spawn(worker(rx, Arc::clone(&deps.issuer), Arc::clone(&admission.pending)));
        Arc::new(admission)
    }

    /// Send `request` on an in-memory connection admitted with `cgroup`;
    /// the answer's status line, headers and body, once it comes.
    async fn ask(
        admission: &Admission,
        cgroup: Result<String, PodRefusal>,
        request: Vec<u8>,
    ) -> tokio::task::JoinHandle<(String, serde_json::Value)> {
        let (mut client, server) = tokio::io::duplex(16 * 1024);
        client.write_all(&request).await.expect("write");
        let reader = tokio::spawn(async move {
            let mut out = String::new();
            client.read_to_string(&mut out).await.expect("read");
            let (head, body) = out.split_once("\r\n\r\n").expect("a head");
            (head.to_owned(), serde_json::from_str(body).expect("a JSON body"))
        });
        admission.admit(server, cgroup).await;
        reader
    }

    #[tokio::test]
    async fn the_eat_carries_the_pod_nonce() {
        let issuer = Recording::new(Duration::ZERO);
        let admission = start(&deps(issuer.clone(), Arc::new(FixtureCriReader(Some(fixture_answer())))));
        let (head, body) = ask(&admission, Ok(CGROUP.to_owned()), key_request(&key())).await.await.unwrap();
        let v = vectors();
        let want = v["eat_nonce"].as_str().unwrap();
        assert!(head.starts_with("HTTP/1.1 200 OK"), "{head} {body}");
        assert_eq!(issuer.asked.lock().unwrap().as_slice(), [want.to_owned()]);
        assert_eq!(want.len(), 43);
        assert!(occam_shared::relying_party_nonce::check(want).is_ok());
        assert_eq!(body["attestation_jwt"], format!("jwt-for-{want}"));
        assert_eq!(body["eat_nonce"], want);
        assert_eq!(body["cluster_id"], v["cluster_id"]);
        assert_eq!(body["namespace"], v["namespace"]);
        assert_eq!(body["pod_uid"], v["pod_uid"]);
        assert_eq!(body["pod_name"], v["pod_name"]);
        assert_eq!(body["images"], v["images"]);
        assert_eq!(body["declared_by_server"], serde_json::json!(["namespace", "pod_uid", "pod_name"]));
        assert!(body["queue_wait_ms"].is_u64() && body["attestation_ms"].is_u64(), "{body}");
    }

    /// A caller's cgroup, its request, the status and the refusal code expected.
    type RefusalCase = (Result<String, PodRefusal>, Vec<u8>, u16, &'static str);

    #[tokio::test]
    async fn a_refusal_never_reaches_the_issuer() {
        let never: Arc<dyn ResultIssuer> = Arc::new(NeverAsked);
        let fixture = || -> Arc<dyn CriReader> { Arc::new(FixtureCriReader(Some(fixture_answer()))) };
        let admission = start(&deps(Arc::clone(&never), fixture()));
        let gone = PodRefusal { kind: RefusalKind::CallerGone, detail: "gone".to_owned() };
        let cases: Vec<RefusalCase> = vec![
            (Err(gone), key_request(&key()), 403, "caller_gone"),
            (Ok("0::/system.slice/occam-k3s-agent.service\n".to_owned()), key_request(&key()), 403, "not_a_pod_container"),
            (Ok(CGROUP.to_owned()), key_request(&[0x31]), 400, ""),
        ];
        for (cgroup, request, status, code) in cases {
            let (head, body) = ask(&admission, cgroup, request).await.await.unwrap();
            assert!(head.starts_with(&format!("HTTP/1.1 {status} ")), "{head} {body}");
            if !code.is_empty() {
                assert_eq!(body["refusal"], code);
            }
        }
        let unavailable = start(&deps(Arc::clone(&never), Arc::new(FixtureCriReader(None))));
        let (head, body) = ask(&unavailable, Ok(CGROUP.to_owned()), key_request(&key())).await.await.unwrap();
        assert!(head.starts_with("HTTP/1.1 503 "), "{head}");
        assert_eq!(body["refusal"], "cri_unavailable");
        let no_list = Arc::new(PodDeps {
            issuer: Arc::clone(&never),
            cri: fixture(),
            allowlist_path: testdata("no-such-allowlist.json"),
            decision_dir: None,
            join_path: testdata("join/two-certs.join"),
            join_pin_path: None,
        });
        let (head, body) = ask(&start(&no_list), Ok(CGROUP.to_owned()), key_request(&key())).await.await.unwrap();
        assert!(head.starts_with("HTTP/1.1 403 "), "{head}");
        assert_eq!(body["refusal"], "no_allowlist");
        // K8S-5b: on a node that pins a tenant policy key, the root's
        // allowlist (which admits the pod) is not read while the agent has
        // delivered no decision: the request reaches `identify` with the
        // decision directory, as the NRI plugin refuses every container then.
        let undecided = std::env::temp_dir().join(format!("occam-k8s5b-undecided-{}", std::process::id()));
        let pinned = Arc::new(PodDeps {
            issuer: Arc::clone(&never),
            cri: fixture(),
            allowlist_path: testdata("allowlist-pod.json"),
            decision_dir: Some(undecided.to_string_lossy().into_owned()),
            join_path: testdata("join/two-certs.join"),
            join_pin_path: None,
        });
        let (head, body) = ask(&start(&pinned), Ok(CGROUP.to_owned()), key_request(&key())).await.await.unwrap();
        assert!(head.starts_with("HTTP/1.1 403 "), "{head}");
        assert_eq!(body["refusal"], "no_allowlist");
    }

    #[tokio::test]
    async fn one_attestation_at_a_time() {
        let issuer = Recording::new(Duration::from_millis(20));
        let admission = start(&deps(issuer.clone(), Arc::new(ManyPods)));
        let mut answers = Vec::new();
        for i in 1..=5 {
            answers.push(ask(&admission, Ok(many_cgroup(i)), key_request(&key())).await);
        }
        for a in answers {
            let (head, _) = a.await.unwrap();
            assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
        }
        assert_eq!(issuer.most.load(Ordering::SeqCst), 1);
        assert_eq!(issuer.asked.lock().unwrap().len(), 5);
    }

    #[tokio::test]
    async fn the_queue_is_bounded() {
        let issuer = Recording::gated();
        let admission = start(&deps(issuer.clone(), Arc::new(ManyPods)));
        let first = ask(&admission, Ok(many_cgroup(1)), key_request(&key())).await;
        while issuer.running.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        let mut queued = Vec::new();
        for i in 2..=(POD_QUEUE_MAX + 1) {
            queued.push(ask(&admission, Ok(many_cgroup(i)), key_request(&key())).await);
        }
        let (head, body) = ask(&admission, Ok(many_cgroup(100)), key_request(&key())).await.await.unwrap();
        assert!(head.starts_with("HTTP/1.1 429 "), "{head}");
        assert!(head.contains("Retry-After: 60\r\n"), "{head}");
        assert_eq!(body["refusal"], "queue_full");
        let (head, body) = ask(&admission, Ok(many_cgroup(2)), key_request(&key())).await.await.unwrap();
        assert!(head.starts_with("HTTP/1.1 429 ") && head.contains("Retry-After: 60\r\n"), "{head}");
        assert_eq!(body["refusal"], "pod_already_waiting");
        issuer.gate.as_ref().unwrap().add_permits(POD_QUEUE_MAX + 1);
        for a in std::iter::once(first).chain(queued) {
            let (head, _) = a.await.unwrap();
            assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
        }
        let (head, _) = ask(&admission, Ok(many_cgroup(2)), key_request(&key())).await.await.unwrap();
        assert!(head.starts_with("HTTP/1.1 200 "), "the pod may ask again once answered: {head}");
        let (head, body) = ask(&admission, Ok(many_cgroup(100)), key_request(&key())).await.await.unwrap();
        assert!(
            head.starts_with("HTTP/1.1 200 "),
            "a pod the full queue refused is not left waiting: {head} {body}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_attestation_past_60_s_is_a_504_and_a_wait_past_120_s_a_503() {
        let slow = start(&deps(Recording::new(Duration::from_secs(61)), Arc::new(ManyPods)));
        let (head, body) = ask(&slow, Ok(many_cgroup(1)), key_request(&key())).await.await.unwrap();
        assert!(head.starts_with("HTTP/1.1 504 "), "{head}");
        assert_eq!(body["refusal"], "attest_timeout");
        let issuer = Recording::new(Duration::from_secs(59));
        let queue = start(&deps(issuer.clone(), Arc::new(ManyPods)));
        let mut answers = Vec::new();
        for i in 1..=4 {
            answers.push(ask(&queue, Ok(many_cgroup(i)), key_request(&key())).await);
        }
        let mut statuses = Vec::new();
        for a in answers {
            let (head, body) = a.await.unwrap();
            statuses.push((head[9..12].to_owned(), body["refusal"].clone()));
        }
        assert_eq!(statuses[..3].iter().map(|s| s.0.as_str()).collect::<Vec<_>>(), ["200", "200", "200"]);
        assert_eq!(statuses[3].0, "503", "{statuses:?}");
        assert_eq!(statuses[3].1, "queue_wait");
        assert_eq!(issuer.asked.lock().unwrap().len(), 3, "the request that waited too long was not attested");
    }

    /// A reader that answers the fixture after its delay.
    struct SlowCri(Duration);

    #[async_trait::async_trait]
    impl CriReader for SlowCri {
        async fn describe(&self, _container_id: &str) -> Result<CriAnswer, PodRefusal> {
            tokio::time::sleep(self.0).await;
            Ok(fixture_answer())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_not_sent_within_5_s_is_a_408() {
        let issuer = Recording::new(Duration::ZERO);
        let admission = start(&deps(issuer.clone(), Arc::new(FixtureCriReader(Some(fixture_answer())))));
        let started = Instant::now();
        let (head, body) = ask(&admission, Ok(CGROUP.to_owned()), b"POST /pod-attest HTTP/1.1\r\n".to_vec()).await.await.unwrap();
        assert!(head.starts_with("HTTP/1.1 408 "), "{head} {body}");
        assert_eq!(body["refusal"], "read_timeout");
        assert!((READ_TIMEOUT..READ_TIMEOUT + Duration::from_secs(1)).contains(&started.elapsed()), "{:?}", started.elapsed());
        assert!(issuer.asked.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn an_identification_past_10_s_is_a_503() {
        let issuer = Recording::new(Duration::ZERO);
        let admission = start(&deps(issuer.clone(), Arc::new(SlowCri(IDENTIFY_TIMEOUT + Duration::from_secs(1)))));
        let started = Instant::now();
        let (head, body) = ask(&admission, Ok(CGROUP.to_owned()), key_request(&key())).await.await.unwrap();
        assert!(head.starts_with("HTTP/1.1 503 "), "{head} {body}");
        assert_eq!(body["refusal"], "identify_timeout");
        assert!((IDENTIFY_TIMEOUT..IDENTIFY_TIMEOUT + Duration::from_secs(1)).contains(&started.elapsed()), "{:?}", started.elapsed());
        assert!(issuer.asked.lock().unwrap().is_empty());
        let quick = start(&deps(issuer.clone(), Arc::new(SlowCri(IDENTIFY_TIMEOUT.saturating_sub(Duration::from_secs(1))))));
        let (head, _) = ask(&quick, Ok(CGROUP.to_owned()), key_request(&key())).await.await.unwrap();
        assert!(head.starts_with("HTTP/1.1 200 "), "an identification inside the bound: {head}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_caller_outside_a_pod_is_answered_before_its_request() {
        let admission = start(&deps(Arc::new(NeverAsked), Arc::new(FixtureCriReader(Some(fixture_answer())))));
        let gone = PodRefusal { kind: RefusalKind::CallerGone, detail: "gone".to_owned() };
        for (cgroup, code) in [
            (Ok("0::/system.slice/sshd.service\n".to_owned()), "not_a_pod_container"),
            (Err(gone), "caller_gone"),
        ] {
            let started = Instant::now();
            let (head, body) = ask(&admission, cgroup, Vec::new()).await.await.unwrap();
            assert!(head.starts_with("HTTP/1.1 403 "), "{head} {body}");
            assert_eq!(body["refusal"], code);
            assert!(started.elapsed() < Duration::from_secs(1), "answered without waiting for a request: {:?}", started.elapsed());
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn n_pods_are_served_and_measured() {
        let attest = Duration::from_millis(10);
        let issuer = Recording::new(attest);
        let admission = start(&deps(issuer.clone(), Arc::new(ManyPods)));
        let n = 20;
        let mut answers = Vec::new();
        for i in 1..=n {
            answers.push(ask(&admission, Ok(many_cgroup(i)), key_request(&key())).await);
        }
        let (mut served, mut busy, mut longest) = (0, 0, 0);
        for a in answers {
            let (head, body) = a.await.unwrap();
            match &head[9..12] {
                "200" => {
                    served += 1;
                    longest = longest.max(body["queue_wait_ms"].as_u64().expect("a measured wait"));
                }
                "429" => busy += 1,
                other => panic!("{other}: {body}"),
            }
        }
        assert_eq!(served + busy, n, "every request answered");
        assert!(served >= POD_QUEUE_MAX, "{served} served: at least the queue's places");
        assert_eq!(issuer.asked.lock().unwrap().len(), served);
        let bound = u64::try_from((attest * u32::try_from(POD_QUEUE_MAX + 1).unwrap() + IDENTIFY_TIMEOUT).as_millis()).unwrap();
        assert!(longest <= bound, "the longest wait {longest} ms is past {bound} ms");
    }

    #[tokio::test]
    async fn the_socket_is_0666_and_never_replaces_a_file() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("occam-k8s6-bind-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pod.sock").to_string_lossy().into_owned();
        let listener = bind(&path).expect("bound");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o666);
        drop(listener);
        bind(&path).expect("a stale socket replaced");
        let file = dir.join("file").to_string_lossy().into_owned();
        std::fs::write(&file, b"x").unwrap();
        assert_eq!(bind(&file).map(|_| ()).map_err(|e| e.kind()), Err(std::io::ErrorKind::AlreadyExists));
        let missing = dir.join("absent/pod.sock").to_string_lossy().into_owned();
        assert_eq!(bind(&missing).map(|_| ()).map_err(|e| e.kind()), Err(std::io::ErrorKind::NotFound));
        assert!(!dir.join("absent").exists(), "the directory is systemd's to create");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn serve_refuses_a_caller_outside_a_pod() {
        let dir = std::env::temp_dir().join(format!("occam-k8s6-serve-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pod.sock").to_string_lossy().into_owned();
        let listener = bind(&path).expect("bound");
        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(serve(
            listener,
            path.clone(),
            deps(Arc::new(NeverAsked), Arc::new(FixtureCriReader(Some(fixture_answer())))),
            rx,
        ));
        let mut client = tokio::net::UnixStream::connect(&path).await.expect("connect");
        client.write_all(&key_request(&key())).await.unwrap();
        let mut out = String::new();
        client.read_to_string(&mut out).await.unwrap();
        assert!(out.starts_with("HTTP/1.1 403 "), "{out}");
        assert!(out.contains("not_a_pod_container"), "this test process is no pod's: {out}");
        tx.send(true).unwrap();
        task.await.unwrap();
        assert!(!std::path::Path::new(&path).exists(), "the socket removed at shutdown");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// S-PODSTARVE: a connection handed on as `serve` hands it, on an
    /// in-memory pair: the client's end, after `request` is written.
    async fn hand(
        admission: &Arc<Admission>,
        gate: &UnreadGate,
        tasks: &mut JoinSet<()>,
        cgroup: Result<String, PodRefusal>,
        request: &[u8],
    ) -> tokio::io::DuplexStream {
        let (mut client, server) = tokio::io::duplex(16 * 1024);
        client.write_all(request).await.expect("write");
        hand_on(admission, gate, tasks, server, cgroup).await;
        client
    }

    async fn answer_of(mut client: tokio::io::DuplexStream) -> (String, serde_json::Value) {
        let mut out = String::new();
        client.read_to_string(&mut out).await.expect("read");
        let (head, body) = out.split_once("\r\n\r\n").expect("a head");
        (head.to_owned(), serde_json::from_str(body).expect("a JSON body"))
    }

    /// S-PODSTARVE: one pod holding silent connections never delays another
    /// pod's request: the other pod is answered while the silent ones still
    /// wait for their 5 s, and the silent pod's connections past
    /// [`MAX_UNREAD_PER_POD`] are answered `429` at once.
    #[tokio::test(start_paused = true)]
    async fn a_silent_pod_never_holds_another_pods_request() {
        let issuer = Recording::new(Duration::ZERO);
        let admission = start(&deps(issuer.clone(), Arc::new(ManyPods)));
        let gate = UnreadGate::default();
        let mut tasks = JoinSet::new();
        let started = Instant::now();
        let mut silent = Vec::new();
        for _ in 0..MAX_UNREAD_PER_POD {
            silent.push(hand(&admission, &gate, &mut tasks, Ok(many_cgroup(1)), b"").await);
        }
        let mut excess = Vec::new();
        for _ in 0..3 {
            excess.push(hand(&admission, &gate, &mut tasks, Ok(many_cgroup(1)), b"").await);
        }
        for client in excess {
            let (head, body) = answer_of(client).await;
            assert!(head.starts_with("HTTP/1.1 429 ") && head.contains("Retry-After: 60\r\n"), "{head}");
            assert_eq!(body["refusal"], "pod_unread_limit");
        }
        let other = hand(&admission, &gate, &mut tasks, Ok(many_cgroup(2)), &key_request(&key())).await;
        let (head, body) = answer_of(other).await;
        assert!(head.starts_with("HTTP/1.1 200 "), "{head} {body}");
        assert!(started.elapsed() < Duration::from_secs(1), "answered behind the silent pod: {:?}", started.elapsed());
        for client in silent {
            let (head, body) = answer_of(client).await;
            assert!(head.starts_with("HTTP/1.1 408 "), "{head}");
            assert_eq!(body["refusal"], "read_timeout");
        }
        let again = hand(&admission, &gate, &mut tasks, Ok(many_cgroup(1)), &key_request(&key())).await;
        let (head, _) = answer_of(again).await;
        assert!(head.starts_with("HTTP/1.1 200 "), "the silent pod's places given back: {head}");
        assert_eq!(gate.lock().unwrap().total, 0, "every place given back");
    }

    /// S-PODSTARVE: every caller together holds at most [`MAX_UNREAD`]
    /// unread connections; the next is answered `429` at once.
    #[tokio::test(start_paused = true)]
    async fn the_unread_connections_are_bounded_in_all() {
        let admission = start(&deps(Recording::new(Duration::ZERO), Arc::new(ManyPods)));
        let gate = UnreadGate::default();
        let mut tasks = JoinSet::new();
        let mut silent = Vec::new();
        for i in 0..MAX_UNREAD {
            silent.push(hand(&admission, &gate, &mut tasks, Ok(many_cgroup(1000 + i)), b"").await);
        }
        let (status, body) = answer_of(hand(&admission, &gate, &mut tasks, Ok(many_cgroup(5000)), b"").await).await;
        assert!(status.starts_with("HTTP/1.1 429 "), "{status}");
        assert_eq!(body["refusal"], "unread_limit");
        drop(silent);
    }

    /// S-PODSTARVE: the serving loop itself never waits on a silent caller:
    /// over a real socket, connections that send nothing do not delay the
    /// next caller's answer (here a caller outside any pod, refused at once).
    #[tokio::test]
    async fn serve_answers_while_callers_stay_silent() {
        let dir = std::env::temp_dir().join(format!("occam-podstarve-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pod.sock").to_string_lossy().into_owned();
        let listener = bind(&path).expect("bound");
        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(serve(
            listener,
            path.clone(),
            deps(Arc::new(NeverAsked), Arc::new(FixtureCriReader(Some(fixture_answer())))),
            rx,
        ));
        // Each silent caller outside a pod held the loop for LINGER (500 ms)
        // before S-PODSTARVE: five of them, 2.5 s.
        let mut silent = Vec::new();
        for _ in 0..5 {
            silent.push(tokio::net::UnixStream::connect(&path).await.expect("connect"));
        }
        let started = std::time::Instant::now();
        let mut client = tokio::net::UnixStream::connect(&path).await.expect("connect");
        // A caller outside a pod is answered before its request is read, so
        // the write may meet a closed socket (EPIPE: seen in WSL on
        // 2026-11-27 under tokio 1.54, whose accepted sockets start ready):
        // the answer is in the receive buffer either way.
        let _ = client.write_all(&key_request(&key())).await;
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut out)).await;
        let out = String::from_utf8_lossy(&out);
        assert!(out.starts_with("HTTP/1.1 "), "{out}");
        assert!(started.elapsed() < Duration::from_secs(1), "the loop waited on a silent caller: {:?}", started.elapsed());
        drop(silent);
        tx.send(true).unwrap();
        task.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_recipe_nri_and_agent_name_one_pod_socket_dir() {
        let dropin = include_str!("../../../deployment/k8s-node/51-occam-k8s-pod-socket.conf");
        let env = |name: &str| {
            dropin
                .lines()
                .find_map(|l| l.strip_prefix(&format!("Environment={name}=")))
                .unwrap_or_else(|| panic!("{name} in the drop-in"))
                .to_owned()
        };
        let socket = env("OCCAM_POD_SOCKET");
        assert_eq!(socket, POD_SOCKET_PATH_EXAMPLE);
        assert_eq!(
            std::path::Path::new(&socket).parent().unwrap().to_str().unwrap(),
            pod_identity::POD_SOCKET_DIR
        );
        assert!(dropin.lines().any(|l| l == "RuntimeDirectory=occam-pod"));
        assert_eq!(format!("/run/{}", "occam-pod"), pod_identity::POD_SOCKET_DIR);
        assert_eq!(env("OCCAM_POD_ALLOWLIST"), pod_identity::DEFAULT_ALLOWLIST_PATH);
        assert_eq!(env("OCCAM_POD_CRI_READER"), "/run/occam-cri/cri.sock");
        let node_env = include_str!("../../../deployment/k8s-node/k8s-node.env");
        assert!(node_env.lines().any(|l| l == format!("OCCAM_K8S_JOIN={}", env("OCCAM_POD_JOIN"))));
        let go = include_str!("../../occam-nri/internal/allowlist/load.go");
        assert!(go.contains(&format!("const PodSocketDir = \"{}\"", pod_identity::POD_SOCKET_DIR)));
        let reader = include_str!("../../../deployment/k8s-node/occam-k8s-cri-reader.py");
        assert!(reader.contains(&format!("SOCKET = \"{}\"", env("OCCAM_POD_CRI_READER"))));
        // containerd's socket, which the agent's CAP_DAC_OVERRIDE would reach,
        // lies under the path the drop-in hides from the agent's namespace.
        let covered = dropin
            .lines()
            .find_map(|l| l.strip_prefix("InaccessiblePaths="))
            .expect("containerd's socket hidden from the agent");
        let endpoint = reader
            .lines()
            .find_map(|l| l.strip_prefix("RUNTIME_ENDPOINT = \"unix://"))
            .and_then(|r| r.strip_suffix('"'))
            .expect("the reader's CRI endpoint");
        assert!(endpoint.starts_with(&format!("{covered}/")), "{endpoint} under {covered}");
        assert!(dropin.lines().any(|l| l == format!("ExecStartPre=+/usr/bin/mkdir -p {covered}")));
    }
}
