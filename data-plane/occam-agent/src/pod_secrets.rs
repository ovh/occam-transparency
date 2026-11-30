//! The CSI socket: a pod's secret volume, for the Secrets Store CSI provider
//! `occam` (K8S-7, K8S-SEC-01 to -04, C-K-32).
//!
//! ```text
//!   provider ──POST /pod-secret {pod_uid, namespace, pod_name,
//!                                service_account, volume, secret_volume}──> /run/occam-csi/agent.sock
//!   agent: the measured allowlist's secret volume (its definition, an entry
//!          mounting it under that volume's name, its namespaces and service
//!          accounts, which only narrow)
//!   agent ──POST /v1/k8s/pod-secret-requests (the audit entry FIRST)──> control plane
//!   agent ──POST /v1/secrets/<image id>-pod-<NAME>/release (each, unchanged)──> control plane
//!   provider <──{"schema", "secret_volume", "allowlist_sha256", "files": [{path, mode, contents_b64}]}──
//! ```
//!
//! # Why a third socket
//!
//! The pod socket of K8S-6 serves `POST /pod-attest` alone (Q-K-15) and
//! answers only a caller the kernel names as a process of a pod's container,
//! which the provider is not: it is a node service of the k8s-node recipe,
//! `occam-k8s-csi-provider.service`. The workload socket promises that it
//! hands out nothing secret, and stays so. This socket is mode `0660` in the
//! group `occam-csi` (`OCCAM_CSI_SOCKET_GROUP`), which only the provider's
//! unit joins, in the directory `/run/occam-csi` the agent's drop-in
//! `52-occam-k8s-csi-socket.conf` makes (`RuntimeDirectory=occam-csi`), and
//! that the NRI plugin forbids every hostPath to reach.
//!
//! # What the node decides, and what the Kubernetes server only declares
//!
//! The provider reads the pod's UID and the volume's name from the kubelet's
//! target path, the namespace, the pod's name and its service account from
//! the attributes the kubelet hands the driver: all of them the untrusted
//! server's. The list of secrets, their file names and modes come from the
//! measured allowlist, never from the request or the server's
//! SecretProviderClass: a request names a secret volume by its id, nothing
//! else. A secret volume is released only when the allowlist defines it and
//! an entry mounts it (kind `csi`) under that volume's name; a namespace or a
//! service account, when the definition lists any, only narrows that
//! (C-K-32). A namespace the server usurps opens nothing: the digest
//! condition is held when a container is created, by the NRI plugin, which
//! compares the marker the provider writes beside the files with the
//! container's own entry (`data-plane/occam-nri/internal/secretvolume`).
//!
//! # The order, and why the entry comes first
//!
//! The pod's UID canonical and the six fields held to
//! `occam_shared::k8s_pod_secret`'s rules (`400`); the allowlist read and
//! hashed (no allowlist `403 no_allowlist`, unreadable `500
//! allowlist_invalid`, neither recorded: there is no allowlist to name); the
//! definition, its mount, its namespaces, its service accounts, a refusal
//! recorded with api-gw (`decision: refused`) and answered `403` even when
//! that record fails; then the admitted request recorded FIRST: an entry not
//! stored (`503 audit_unavailable`) or refused (`403 audit_refused`) claims
//! nothing. Then each secret through the existing release, all or nothing:
//! one secret not obtained, and nothing is answered (`403 release_refused`
//! or `503 release_unavailable`). One connection at a time, 5 s to send the
//! request (`408`), 50 s for the whole (`504`), under the kubelet's 2 minutes
//! for a `NodePublishVolume` (`pkg/volume/csi/csi_plugin.go:56`, Kubernetes
//! v1.36.4) which the driver passes to its provider.
//!
//! # What it does not do
//!
//! It keeps no secret: the values live in `Zeroizing` buffers until the
//! answer is written, then are dropped. The provider writes nothing itself:
//! the driver writes the files in the tmpfs it mounts. It never logs a value,
//! only the pod's namespace and name, the secret volume and the stored names.
//!
//! Written 2026-10-18 (K8S-7); built and tested in WSL, not built on the
//! server, never run in a node, never against the driver.

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

use occam_shared::k8s_pod_secret::{self, Decision, PodFields, PodSecretRequest};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::UnixListener;
use tokio::sync::watch;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::local_http::{self, Framed, Route};
use crate::pod_identity::{self, Allowlist, RefusalKind as PodRefusalKind};

/// The CSI socket's directory, which the agent's drop-in makes and the NRI
/// plugin protects (its `fixedProtected`).
pub const CSI_SOCKET_DIR: &str = "/run/occam-csi";
/// The path the k8s-node recipe gives the CSI socket.
pub const CSI_SOCKET_PATH_EXAMPLE: &str = "/run/occam-csi/agent.sock";
/// The largest body read.
pub const MAX_BODY_BYTES: usize = 2048;
/// How long the provider has to send its whole request.
pub const READ_TIMEOUT: Duration = Duration::from_secs(5);
/// How long one request may take, the attestations of every secret included.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(50);
/// The modes a secret's file may have: read-only, by its owner, its group or
/// everyone in the container.
pub const MODES: [&str; 3] = ["0400", "0440", "0444"];
/// The longest file name of a secret in its volume.
pub const MAX_PATH_LEN: usize = 64;
/// The marker the provider writes beside the files, which no secret's file
/// may be named (the NRI plugin's `secretvolume.MarkerFile`).
pub const MARKER_FILE: &str = "occam-secret-volume.json";

const ROUTE: Route = Route {
    target: "/pod-secret",
    not_found: "this socket serves POST /pod-secret and nothing else",
    wrong_method: "POST /pod-secret with {\"pod_uid\", \"namespace\", \"pod_name\", \"service_account\", \"volume\", \"secret_volume\"}",
    max_body: MAX_BODY_BYTES,
    too_large: "the body is larger than 2 KiB",
};

/// What the provider sends: the pod as the kubelet and the server name it,
/// and the secret volume the SecretProviderClass's parameter names.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Body {
    /// The pod's UID, from the kubelet's target path.
    pub pod_uid: String,
    /// The pod's namespace (the server's).
    pub namespace: String,
    /// The pod's name (the server's).
    pub pod_name: String,
    /// The pod's service account (the server's).
    pub service_account: String,
    /// The pod volume's name, from the kubelet's target path.
    pub volume: String,
    /// The allowlist's secret volume.
    pub secret_volume: String,
}

/// What a request buffer holds so far.
#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    /// Not a whole request yet; read more.
    Incomplete,
    /// A well-formed `POST /pod-secret`.
    Request(Body),
    /// A request this socket will not serve.
    Refused {
        /// HTTP status code.
        status: u16,
        /// One sentence for the provider.
        reason: Cow<'static, str>,
    },
}

/// Parse one HTTP/1.x request of the CSI socket, or say why not.
#[must_use]
pub fn parse_request(buf: &[u8]) -> Parsed {
    match local_http::parse_framed(buf, &ROUTE) {
        Framed::Incomplete => Parsed::Incomplete,
        Framed::Refused { status, reason } => Parsed::Refused { status, reason },
        Framed::Body(body) => serde_json::from_slice::<Body>(body).map_or(
            Parsed::Refused {
                status: 400,
                reason: Cow::Borrowed(
                    "the body must be {\"pod_uid\", \"namespace\", \"pod_name\", \"service_account\", \"volume\", \"secret_volume\"} and nothing else",
                ),
            },
            Parsed::Request,
        ),
    }
}

/// Why a pod's secret volume is not answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalKind {
    /// A field breaks its rule.
    BadRequest,
    /// The pod's UID is not a canonical lowercase UUID.
    PodUidInvalid,
    /// The node carries no allowlist.
    NoAllowlist,
    /// The node's allowlist, or a definition in it, cannot be used.
    AllowlistInvalid,
    /// No secret volume of this id.
    SecretVolumeUnknown,
    /// No entry mounts it under this volume's name.
    SecretVolumeUnmounted,
    /// The pod's namespace is not among the definition's.
    NamespaceNotAllowed,
    /// The pod's service account is not among the definition's.
    ServiceAccountNotAllowed,
    /// The audit entry could not be stored.
    AuditUnavailable,
    /// api-gw refused the audit entry.
    AuditRefused,
    /// A secret was refused.
    ReleaseRefused,
    /// A secret could not be obtained now.
    ReleaseUnavailable,
    /// The whole took longer than [`REQUEST_TIMEOUT`].
    Timeout,
}

impl RefusalKind {
    /// The code answered in `refusal`, and recorded for the four the node
    /// decides from the allowlist (`k8s_pod_secret::REFUSALS`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BadRequest => "bad_request",
            Self::PodUidInvalid => "pod_uid_invalid",
            Self::NoAllowlist => "no_allowlist",
            Self::AllowlistInvalid => "allowlist_invalid",
            Self::SecretVolumeUnknown => "secret_volume_unknown",
            Self::SecretVolumeUnmounted => "secret_volume_unmounted",
            Self::NamespaceNotAllowed => "namespace_not_allowed",
            Self::ServiceAccountNotAllowed => "service_account_not_allowed",
            Self::AuditUnavailable => "audit_unavailable",
            Self::AuditRefused => "audit_refused",
            Self::ReleaseRefused => "release_refused",
            Self::ReleaseUnavailable => "release_unavailable",
            Self::Timeout => "timeout",
        }
    }

    /// The HTTP status: 400 for the request, 403 for what the node refuses,
    /// 500 for its own configuration, 503 for what may pass on a retry, 504
    /// past the deadline.
    #[must_use]
    pub const fn status(self) -> u16 {
        match self {
            Self::BadRequest | Self::PodUidInvalid => 400,
            Self::NoAllowlist
            | Self::SecretVolumeUnknown
            | Self::SecretVolumeUnmounted
            | Self::NamespaceNotAllowed
            | Self::ServiceAccountNotAllowed
            | Self::AuditRefused
            | Self::ReleaseRefused => 403,
            Self::AllowlistInvalid => 500,
            Self::AuditUnavailable | Self::ReleaseUnavailable => 503,
            Self::Timeout => 504,
        }
    }
}

/// A refusal and its sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// What was refused.
    pub kind: RefusalKind,
    /// Why, in one sentence.
    pub detail: String,
}

fn refusal(kind: RefusalKind, detail: impl Into<String>) -> Refusal {
    Refusal { kind, detail: detail.into() }
}

/// What the node releases: the stored names, and each one's file and mode,
/// in the definition's order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admitted {
    /// `<image id>-pod-<NAME>`, in the definition's order.
    pub stored: Vec<String>,
    /// Each secret's file name and mode, in the same order.
    pub files: Vec<(String, String)>,
}

fn is_file_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_PATH_LEN
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
        && s != MARKER_FILE
}

/// The node's decision on `req` from `list`, the stored names under
/// `image_id`. A refusal carries the stored names of the definition when it
/// is known, for the record.
///
/// # Errors
///
/// In this order: `SecretVolumeUnknown`, `AllowlistInvalid` (a definition
/// the node cannot use: no secret, more than eight, an empty restriction
/// list, a name, a file or a mode outside the rules, a file twice),
/// `SecretVolumeUnmounted` (no entry with
/// a `csi` mount of this volume's name AND this secret volume),
/// `NamespaceNotAllowed`, `ServiceAccountNotAllowed` (`<namespace>/<name>`).
pub fn decide(list: &Allowlist, req: &Body, image_id: &str) -> Result<Admitted, (Refusal, Vec<String>)> {
    let Some(def) = list.secret_volumes.iter().find(|d| d.id == req.secret_volume) else {
        return Err((
            refusal(RefusalKind::SecretVolumeUnknown, format!("the node's allowlist has no secret volume {:?}", req.secret_volume)),
            Vec::new(),
        ));
    };
    let invalid = |why: &str| {
        Err((
            refusal(RefusalKind::AllowlistInvalid, format!("the secret volume {:?} of the node's allowlist: {why}", def.id)),
            Vec::new(),
        ))
    };
    if def.secrets.is_empty() || def.secrets.len() > k8s_pod_secret::MAX_SECRETS {
        return invalid("1 to 8 secrets");
    }
    if def.namespaces.as_ref().is_some_and(Vec::is_empty) || def.service_accounts.as_ref().is_some_and(Vec::is_empty) {
        return invalid("an empty namespaces or service_accounts list (the plugin refuses it; leave the key out)");
    }
    let mut admitted = Admitted { stored: Vec::new(), files: Vec::new() };
    for s in &def.secrets {
        let Ok(stored) = k8s_pod_secret::stored_name(image_id, &s.name) else {
            return invalid("a secret's name outside [A-Za-z0-9][A-Za-z0-9._-]{0,127}");
        };
        if !is_file_name(&s.path) || admitted.files.iter().any(|(p, _)| *p == s.path) {
            return invalid("a file name outside its rule, the marker's, or twice");
        }
        if !MODES.contains(&s.mode.as_str()) {
            return invalid("a mode other than 0400, 0440 or 0444");
        }
        admitted.stored.push(stored);
        admitted.files.push((s.path.clone(), s.mode.clone()));
    }
    let mounted = list.entries().iter().any(|e| {
        e.mounts.iter().any(|m| {
            m.kind == "csi"
                && m.name.as_deref() == Some(req.volume.as_str())
                && m.secret_volume.as_deref() == Some(def.id.as_str())
        })
    });
    if !mounted {
        return Err((
            refusal(
                RefusalKind::SecretVolumeUnmounted,
                format!("no entry of the node's allowlist mounts the secret volume {:?} as the volume {:?}", def.id, req.volume),
            ),
            admitted.stored,
        ));
    }
    if def.namespaces.as_ref().is_some_and(|ns| !ns.contains(&req.namespace)) {
        return Err((
            refusal(RefusalKind::NamespaceNotAllowed, "the pod's namespace is not among the secret volume's namespaces"),
            admitted.stored,
        ));
    }
    let account = format!("{}/{}", req.namespace, req.service_account);
    if def.service_accounts.as_ref().is_some_and(|sas| !sas.contains(&account)) {
        return Err((
            refusal(RefusalKind::ServiceAccountNotAllowed, "the pod's service account is not among the secret volume's"),
            admitted.stored,
        ));
    }
    Ok(admitted)
}

/// Why the secrets were not all obtained.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceError {
    /// A secret was refused: the control plane or the releaser said no.
    Refused(String),
    /// A secret could not be obtained now: no result to claim with.
    Unavailable(String),
}

/// Whatever obtains a pod's secrets by their stored names: the agent's own
/// claim, or a test's double.
#[async_trait::async_trait]
pub trait SecretSource: Send + Sync {
    /// Every secret of `stored`, in that order, or the first failure.
    async fn claim_all(&self, stored: &[String]) -> Result<Vec<Zeroizing<Vec<u8>>>, SourceError>;
}

/// Why the audit entry was not stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditError {
    /// api-gw could not store it now (its `503`), or did not answer.
    Unavailable(String),
    /// api-gw refused it, with this status.
    Refused(u16),
}

/// Whatever records a pod's request with api-gw: the control plane, or a
/// test's double.
#[async_trait::async_trait]
pub trait RequestAudit: Send + Sync {
    /// Store the request's audit entry, before anything is claimed.
    async fn record(&self, req: &PodSecretRequest) -> Result<(), AuditError>;
}

/// The control plane's route, over the agent's mTLS client.
pub struct ControlPlaneAudit {
    /// The mTLS client the heartbeat uses.
    pub http: reqwest::Client,
    /// Control Plane endpoint.
    pub cp_endpoint: String,
}

#[async_trait::async_trait]
impl RequestAudit for ControlPlaneAudit {
    async fn record(&self, req: &PodSecretRequest) -> Result<(), AuditError> {
        let url = format!("{}{}", self.cp_endpoint.trim_end_matches('/'), k8s_pod_secret::REQUESTS_PATH);
        let resp = self
            .http
            .post(url)
            .json(req)
            .send()
            .await
            .map_err(|e| AuditError::Unavailable(format!("the control plane did not answer: {e}")))?;
        match resp.status().as_u16() {
            204 => Ok(()),
            503 => Err(AuditError::Unavailable("the control plane could not store the entry".to_owned())),
            other => Err(AuditError::Refused(other)),
        }
    }
}

/// Whatever names this agent's enclave: its certificate store, or a test's.
#[async_trait::async_trait]
pub trait EnclaveOf: Send + Sync {
    /// The enclave this agent enrolled as, when it has.
    async fn enclave_id(&self) -> Option<Uuid>;
}

#[async_trait::async_trait]
impl EnclaveOf for crate::bootstrap::cert_store::CertStore {
    async fn enclave_id(&self) -> Option<Uuid> {
        Self::enclave_id(self).await
    }
}

/// What the CSI socket needs besides the connection.
pub struct CsiDeps {
    /// Records each request with api-gw, first.
    pub audit: Arc<dyn RequestAudit>,
    /// Claims the secrets.
    pub source: Arc<dyn SecretSource>,
    /// Names the agent's enclave.
    pub enclave: Arc<dyn EnclaveOf>,
    /// The allowlist of the node's measured root.
    pub allowlist_path: String,
    /// On a node that pins a tenant policy key (K8S-5b), the directory of
    /// the agent's allowlist decision: the socket then decides on the
    /// allowlist that decision names, the one the NRI plugin enforces, and
    /// writes that allowlist's SHA-256 into the marker
    /// (`pod_identity::applied_allowlist_with_sha`). `None` on a node that
    /// pins none: the root's.
    pub decision_dir: Option<String>,
    /// This node's image id, read from its join entry.
    pub image_id: String,
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The answer's body: the schema, the secret volume, the allowlist's
/// SHA-256 and each file, its content base64url without padding, in a
/// buffer zeroed when dropped.
#[must_use]
pub fn answer_body(secret_volume: &str, allowlist_sha256: &str, files: &[(String, String)], contents: &[Zeroizing<Vec<u8>>]) -> Zeroizing<Vec<u8>> {
    let quote = |s: &str| serde_json::to_string(s).unwrap_or_default();
    let size: usize = contents.iter().map(|c| c.len() * 4 / 3 + 64).sum::<usize>() + 256;
    let mut out = Zeroizing::new(Vec::with_capacity(size));
    out.extend_from_slice(b"{\"schema\":");
    out.extend_from_slice(quote(k8s_pod_secret::ANSWER_SCHEMA).as_bytes());
    out.extend_from_slice(b",\"secret_volume\":");
    out.extend_from_slice(quote(secret_volume).as_bytes());
    out.extend_from_slice(b",\"allowlist_sha256\":");
    out.extend_from_slice(quote(allowlist_sha256).as_bytes());
    out.extend_from_slice(b",\"files\":[");
    for (i, ((path, mode), content)) in files.iter().zip(contents).enumerate() {
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(b"{\"path\":");
        out.extend_from_slice(quote(path).as_bytes());
        out.extend_from_slice(b",\"mode\":");
        out.extend_from_slice(quote(mode).as_bytes());
        out.extend_from_slice(b",\"contents_b64\":\"");
        let encoded = Zeroizing::new(occam_shared::crypto::base64url_encode(content));
        out.extend_from_slice(encoded.as_bytes());
        out.extend_from_slice(b"\"}");
    }
    out.extend_from_slice(b"]}");
    out
}

/// What one request is answered: a status and its body.
pub struct Answer {
    /// HTTP status.
    pub status: u16,
    /// The JSON body, zeroed when dropped.
    pub body: Zeroizing<Vec<u8>>,
}

fn refused_answer(r: &Refusal) -> Answer {
    let body = serde_json::json!({ "error": r.detail, "refusal": r.kind.as_str() }).to_string();
    Answer { status: r.kind.status(), body: Zeroizing::new(body.into_bytes()) }
}

/// Decide, record, claim and answer one well-formed request.
pub async fn serve_one(req: &Body, deps: &CsiDeps) -> Answer {
    match decide_and_claim(req, deps).await {
        Ok(answer) => {
            tracing::info!(namespace = %req.namespace, pod = %req.pod_name, secret_volume = %req.secret_volume, status = 200, "CSI socket: secret volume answered");
            answer
        }
        Err(r) => {
            tracing::info!(namespace = %req.namespace, pod = %req.pod_name, secret_volume = %req.secret_volume, status = r.kind.status(), refusal = r.kind.as_str(), error = %r.detail, "CSI socket: refused");
            refused_answer(&r)
        }
    }
}

fn request_of(enclave: Uuid, req: &Body, stored: Vec<String>, sha: &str, refused: Option<RefusalKind>) -> PodSecretRequest {
    PodSecretRequest {
        enclave_id: enclave,
        namespace: req.namespace.clone(),
        pod_name: req.pod_name.clone(),
        pod_uid: req.pod_uid.clone(),
        service_account: req.service_account.clone(),
        volume: req.volume.clone(),
        secret_volume: req.secret_volume.clone(),
        secrets: stored,
        allowlist_sha256: sha.to_owned(),
        decision: if refused.is_some() { Decision::Refused } else { Decision::Admitted },
        refusal: refused.map(|k| k.as_str().to_owned()),
    }
}

async fn decide_and_claim(req: &Body, deps: &CsiDeps) -> Result<Answer, Refusal> {
    if !pod_identity::is_canonical_uuid(&req.pod_uid) {
        return Err(refusal(RefusalKind::PodUidInvalid, "pod_uid is not a canonical lowercase UUID"));
    }
    k8s_pod_secret::check_pod_fields(&PodFields {
        namespace: &req.namespace,
        volume: &req.volume,
        pod_name: &req.pod_name,
        service_account: &req.service_account,
        pod_uid: &req.pod_uid,
        secret_volume: &req.secret_volume,
    })
    .map_err(|why| refusal(RefusalKind::BadRequest, why))?;
    let (list, sha) = pod_identity::applied_allowlist_with_sha(&deps.allowlist_path, deps.decision_dir.as_deref()).map_err(|e| match e.kind {
        PodRefusalKind::NoAllowlist => refusal(RefusalKind::NoAllowlist, e.detail),
        _ => refusal(RefusalKind::AllowlistInvalid, e.detail),
    })?;
    let sha = hex(&sha);
    let Some(enclave) = deps.enclave.enclave_id().await else {
        return Err(refusal(RefusalKind::ReleaseUnavailable, "this agent has no enclave identity yet"));
    };
    let admitted = match decide(&list, req, &deps.image_id) {
        Ok(admitted) => admitted,
        Err((r, stored)) => {
            if k8s_pod_secret::REFUSALS.contains(&r.kind.as_str()) {
                if let Err(e) = deps.audit.record(&request_of(enclave, req, stored, &sha, Some(r.kind))).await {
                    tracing::warn!(error = ?e, refusal = r.kind.as_str(), "CSI socket: the refusal's audit entry was not stored; the refusal holds");
                }
            }
            return Err(r);
        }
    };
    match deps.audit.record(&request_of(enclave, req, admitted.stored.clone(), &sha, None)).await {
        Ok(()) => {}
        Err(AuditError::Unavailable(why)) => {
            return Err(refusal(RefusalKind::AuditUnavailable, format!("the audit entry could not be stored, nothing is claimed: {why}")));
        }
        Err(AuditError::Refused(status)) => {
            return Err(refusal(RefusalKind::AuditRefused, format!("the control plane refused the audit entry (HTTP {status}), nothing is claimed")));
        }
    }
    let claimed = match deps.source.claim_all(&admitted.stored).await {
        Ok(contents) if contents.len() == admitted.files.len() => Ok(contents),
        Ok(_) => Err(refusal(RefusalKind::ReleaseUnavailable, "a secret of the volume is missing, none is answered")),
        Err(SourceError::Refused(why)) => Err(refusal(RefusalKind::ReleaseRefused, format!("a secret of the volume was refused, none is answered: {why}"))),
        Err(SourceError::Unavailable(why)) => {
            Err(refusal(RefusalKind::ReleaseUnavailable, format!("a secret of the volume could not be obtained, none is answered: {why}")))
        }
    };
    let contents = match claimed {
        Ok(contents) => contents,
        Err(r) => {
            // F-PODAUDIT (2026-11-13): the `admitted` entry above is not the
            // end of it. The claim's refusal is recorded too, so that the
            // audit does not read `admitted` for a volume the pod never got;
            // best effort, as the allowlist's refusals are: the refusal holds
            // whether the entry is stored or not.
            if let Err(e) = deps.audit.record(&request_of(enclave, req, admitted.stored.clone(), &sha, Some(r.kind))).await {
                tracing::warn!(error = ?e, refusal = r.kind.as_str(), "CSI socket: the claim's refusal was not recorded; the refusal holds");
            }
            return Err(r);
        }
    };
    tracing::info!(secrets = %admitted.stored.join(","), "CSI socket: every secret of the volume claimed");
    Ok(Answer { status: 200, body: answer_body(&req.secret_volume, &sha, &admitted.files, &contents) })
}

/// Read until the buffer parses to something other than `Incomplete`.
async fn read_request<S: AsyncRead + Unpin>(stream: &mut S) -> Parsed {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    loop {
        let n = match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => {
                return Parsed::Refused { status: 400, reason: Cow::Borrowed("the connection closed before the request was complete") };
            }
            Ok(n) => n,
        };
        buf.extend_from_slice(&chunk[..n]);
        match parse_request(&buf) {
            Parsed::Incomplete if buf.len() > local_http::MAX_HEAD_BYTES + 4 + MAX_BODY_BYTES => {
                return Parsed::Refused { status: 413, reason: Cow::Borrowed("the request is larger than this socket reads") };
            }
            Parsed::Incomplete => {}
            done => return done,
        }
    }
}

/// One complete HTTP/1.1 response whose body may hold secrets: built in a
/// buffer zeroed when dropped.
fn response_bytes(answer: &Answer) -> Zeroizing<Vec<u8>> {
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{}Cache-Control: no-store\r\nConnection: close\r\n\r\n",
        answer.status,
        local_http::reason_phrase(answer.status),
        answer.body.len(),
        if answer.status == 405 { "Allow: POST\r\n" } else { "" },
    );
    let mut out = Zeroizing::new(Vec::with_capacity(head.len() + answer.body.len()));
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(&answer.body);
    out
}

/// Serve one connection: one request, one response, then close.
pub async fn handle<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, deps: &CsiDeps) {
    let answer = match tokio::time::timeout(READ_TIMEOUT, read_request(&mut stream)).await {
        Err(_) => refused_answer(&refusal(RefusalKind::BadRequest, "the request was not complete within 5 s")).with_status(408),
        Ok(Parsed::Request(body)) => tokio::time::timeout(REQUEST_TIMEOUT, serve_one(&body, deps)).await.unwrap_or_else(|_| {
            refused_answer(&refusal(RefusalKind::Timeout, "the secret volume was not obtained within 50 s, none is answered"))
        }),
        Ok(Parsed::Refused { status, reason }) => Answer {
            status,
            body: Zeroizing::new(serde_json::json!({ "error": reason, "refusal": "bad_request" }).to_string().into_bytes()),
        },
        Ok(Parsed::Incomplete) => refused_answer(&refusal(RefusalKind::BadRequest, "incomplete request")),
    };
    let _ = stream.write_all(&response_bytes(&answer)).await;
    let _ = stream.shutdown().await;
}

impl Answer {
    const fn with_status(mut self, status: u16) -> Self {
        self.status = status;
        self
    }
}

/// Create the socket at `path`, mode `0660`, in `group`: the workload
/// socket's `bind`, which refuses to replace anything but a stale socket.
///
/// # Errors
///
/// As `workload_socket::bind`.
pub fn bind(path: &str, group: Option<&str>) -> std::io::Result<UnixListener> {
    crate::workload_socket::bind(path, group)
}

/// Accept connections one at a time until shutdown, then remove the socket.
#[allow(
    clippy::needless_pass_by_value,
    reason = "spawned: the task must own the listener and its dependencies"
)]
pub async fn serve(listener: UnixListener, path: String, deps: Arc<CsiDeps>, mut shutdown: watch::Receiver<bool>) {
    tracing::info!(
        path = %path,
        image = %deps.image_id,
        "CSI socket listening: POST /pod-secret answers a pod's secret volume the node's allowlist defines"
    );
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    if let Ok(cred) = stream.peer_cred() {
                        tracing::debug!(uid = cred.uid(), gid = cred.gid(), "CSI socket: connection");
                    }
                    // Inline, not spawned: one at a time, on purpose.
                    tokio::select! {
                        _ = shutdown.changed() => break,
                        () = handle(stream, deps.as_ref()) => {}
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "CSI socket: accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
        }
    }
    let _ = std::fs::remove_file(&path);
    tracing::info!(path = %path, "CSI socket closed");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    const TESTDATA: &str = "../../deployment/k8s-node/testdata/csi";

    fn testdata(rel: &str) -> String {
        format!("{}/{TESTDATA}/{rel}", env!("CARGO_MANIFEST_DIR"))
    }

    fn read_json(rel: &str) -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(testdata(rel)).expect("the fixture")).expect("JSON")
    }

    fn fixture_body() -> Body {
        serde_json::from_value(read_json("agent-request.json")).expect("the request fixture is the provider's body")
    }

    fn image_id() -> String {
        read_json("vectors.json")["image_id"].as_str().unwrap().to_owned()
    }

    fn contents() -> std::collections::HashMap<String, Vec<u8>> {
        read_json("vectors.json")["contents_hex"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| {
                let h = v.as_str().unwrap();
                (k.clone(), (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect())
            })
            .collect()
    }

    /// The order of the doubles' calls, shared.
    type Log = Arc<Mutex<Vec<String>>>;

    struct Audit {
        log: Log,
        answer: Result<(), AuditError>,
        seen: Mutex<Vec<PodSecretRequest>>,
    }

    #[async_trait::async_trait]
    impl RequestAudit for Audit {
        async fn record(&self, req: &PodSecretRequest) -> Result<(), AuditError> {
            self.log.lock().unwrap().push("record".to_owned());
            self.seen.lock().unwrap().push(req.clone());
            self.answer.clone()
        }
    }

    struct Source {
        log: Log,
        fail_at: Option<(usize, SourceError)>,
        asked: Mutex<Vec<String>>,
        hang: bool,
    }

    #[async_trait::async_trait]
    impl SecretSource for Source {
        async fn claim_all(&self, stored: &[String]) -> Result<Vec<Zeroizing<Vec<u8>>>, SourceError> {
            self.log.lock().unwrap().push("claim".to_owned());
            if self.hang {
                tokio::time::sleep(Duration::from_secs(3600)).await;
            }
            let all = contents();
            let mut out = Vec::new();
            for (i, name) in stored.iter().enumerate() {
                self.asked.lock().unwrap().push(name.clone());
                if let Some((at, e)) = &self.fail_at {
                    if *at == i {
                        return Err(e.clone());
                    }
                }
                out.push(Zeroizing::new(all.get(name).cloned().unwrap_or_else(|| b"x".to_vec())));
            }
            Ok(out)
        }
    }

    struct Fixed(Option<Uuid>);

    #[async_trait::async_trait]
    impl EnclaveOf for Fixed {
        async fn enclave_id(&self) -> Option<Uuid> {
            self.0
        }
    }

    struct World {
        log: Log,
        audit: Arc<Audit>,
        source: Arc<Source>,
        deps: CsiDeps,
    }

    fn world_with(allowlist: String, audit: Result<(), AuditError>, fail_at: Option<(usize, SourceError)>, hang: bool) -> World {
        let log: Log = Arc::default();
        let audit = Arc::new(Audit { log: Arc::clone(&log), answer: audit, seen: Mutex::default() });
        let source = Arc::new(Source { log: Arc::clone(&log), fail_at, asked: Mutex::default(), hang });
        let deps = CsiDeps {
            audit: Arc::clone(&audit) as Arc<dyn RequestAudit>,
            source: Arc::clone(&source) as Arc<dyn SecretSource>,
            enclave: Arc::new(Fixed(Some(Uuid::from_u128(7)))),
            allowlist_path: allowlist,
            decision_dir: None,
            image_id: image_id(),
        };
        World { log, audit, source, deps }
    }

    fn world() -> World {
        world_with(testdata("allowlist.json"), Ok(()), None, false)
    }

    fn req(method: &str, target: &str, body: &str) -> Vec<u8> {
        format!("{method} {target} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
    }

    fn status_of(p: &Parsed) -> u16 {
        match p {
            Parsed::Refused { status, .. } => *status,
            Parsed::Request(_) => 200,
            Parsed::Incomplete => 0,
        }
    }

    fn json_of(a: &Answer) -> serde_json::Value {
        serde_json::from_slice(&a.body).expect("a JSON body")
    }

    #[test]
    fn the_socket_serves_pod_secret_only_with_its_six_fields() {
        let body = std::fs::read_to_string(testdata("agent-request.json")).unwrap();
        assert_eq!(parse_request(&req("POST", "/pod-secret", body.trim())), Parsed::Request(fixture_body()));
        match parse_request(&req("POST", "/attest", body.trim())) {
            Parsed::Refused { status: 404, reason } => assert!(reason.contains("/pod-secret"), "{reason}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(status_of(&parse_request(&req("GET", "/pod-secret", ""))), 405);
        assert_eq!(status_of(&parse_request(b"POST /pod-secret HTTP/1.1\r\nContent-Length: 4096\r\n\r\n")), 413);
        let mut extra = read_json("agent-request.json");
        extra["secrets"] = serde_json::json!(["a55837b7cf68-pod-other"]);
        let mut missing = read_json("agent-request.json");
        missing.as_object_mut().unwrap().remove("volume");
        for b in [extra.to_string(), missing.to_string(), "not json".to_owned()] {
            assert_eq!(status_of(&parse_request(&req("POST", "/pod-secret", &b))), 400, "{b}");
        }
    }

    #[tokio::test]
    async fn a_pod_uid_is_canonical() {
        let w = world();
        for uid in ["0B9C7E5E-6F4D-4F2A-9A3E-1C2D3E4F5A6B", "0b9c7e5e6f4d4f2a9a3e1c2d3e4f5a6b"] {
            let body = Body { pod_uid: uid.to_owned(), ..fixture_body() };
            let a = serve_one(&body, &w.deps).await;
            assert_eq!(a.status, 400);
            assert_eq!(json_of(&a)["refusal"], "pod_uid_invalid");
        }
        assert!(w.log.lock().unwrap().is_empty(), "neither recorded nor claimed");
    }

    #[tokio::test]
    async fn the_files_come_from_the_allowlist_never_the_request() {
        let w = world();
        let a = serve_one(&fixture_body(), &w.deps).await;
        assert_eq!(a.status, 200, "{}", String::from_utf8_lossy(&a.body));
        let want: Vec<String> = read_json("vectors.json")["stored"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_owned()).collect();
        assert_eq!(*w.source.asked.lock().unwrap(), want, "the source asked the stored names, every one");
        let files = json_of(&a)["files"].as_array().unwrap().clone();
        assert_eq!(files.len(), 2);
        assert_eq!((files[0]["path"].as_str(), files[0]["mode"].as_str()), (Some("password"), Some("0400")));
        assert_eq!((files[1]["path"].as_str(), files[1]["mode"].as_str()), (Some("tls.key"), Some("0440")));
    }

    #[tokio::test]
    async fn the_answer_is_the_fixtures_shape() {
        let w = world();
        let a = serve_one(&fixture_body(), &w.deps).await;
        assert_eq!(a.status, 200);
        assert_eq!(json_of(&a), read_json("agent-answer.json"));
        let text = String::from_utf8(a.body.to_vec()).unwrap();
        assert!(!text.contains('='), "base64url without padding: {text}");
        assert!(text.starts_with("{\"schema\":\"occam-pod-secret-answer/v1\","), "{text}");
    }

    fn alter_allowlist(edit: impl FnOnce(&mut serde_json::Value)) -> String {
        let mut v = read_json("allowlist.json");
        edit(&mut v);
        let dir = std::env::temp_dir().join(format!("occam-k8s7-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("allowlist.json");
        std::fs::write(&p, v.to_string()).unwrap();
        p.to_string_lossy().into_owned()
    }

    #[tokio::test]
    async fn an_unknown_secret_volume_is_refused_and_audited() {
        let w = world();
        let body = Body { secret_volume: "other".to_owned(), ..fixture_body() };
        let a = serve_one(&body, &w.deps).await;
        assert_eq!(a.status, 403);
        assert_eq!(json_of(&a)["refusal"], "secret_volume_unknown");
        let seen = w.audit.seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].decision, Decision::Refused);
        assert_eq!(seen[0].refusal.as_deref(), Some("secret_volume_unknown"));
        { let left = &seen[0].secrets; assert!(left.is_empty(), "not empty: {left:?}"); }
        assert_eq!(k8s_pod_secret::check(&seen[0]), Ok(()));
        assert_eq!(*w.log.lock().unwrap(), ["record"], "never claimed");
    }

    #[tokio::test]
    async fn a_definition_no_entry_mounts_under_this_volume_is_refused() {
        let w = world();
        let a = serve_one(&Body { volume: "other".to_owned(), ..fixture_body() }, &w.deps).await;
        assert_eq!(json_of(&a)["refusal"], "secret_volume_unmounted");
        let path = alter_allowlist(|v| {
            for m in v["containers"][0]["mounts"].as_array_mut().unwrap() {
                if m["kind"] == "csi" {
                    m["secret_volume"] = serde_json::json!("another");
                }
            }
        });
        let w2 = world_with(path, Ok(()), None, false);
        let a = serve_one(&fixture_body(), &w2.deps).await;
        assert_eq!(a.status, 403);
        assert_eq!(json_of(&a)["refusal"], "secret_volume_unmounted");
        assert!(w2.source.asked.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_namespace_only_restricts() {
        let w = world();
        let a = serve_one(&Body { namespace: "dev".to_owned(), ..fixture_body() }, &w.deps).await;
        assert_eq!(json_of(&a)["refusal"], "namespace_not_allowed");
        // The right namespace on a volume no entry mounts: still refused.
        let a = serve_one(&Body { volume: "other".to_owned(), ..fixture_body() }, &w.deps).await;
        assert_eq!(json_of(&a)["refusal"], "secret_volume_unmounted");
        // A definition without namespaces: any namespace, once mounted.
        let path = alter_allowlist(|v| {
            let d = v["secret_volumes"][0].as_object_mut().unwrap();
            d.remove("namespaces");
            d.remove("service_accounts");
        });
        let w2 = world_with(path, Ok(()), None, false);
        let a = serve_one(&Body { namespace: "dev".to_owned(), ..fixture_body() }, &w2.deps).await;
        assert_eq!(a.status, 200, "{}", String::from_utf8_lossy(&a.body));
    }

    #[tokio::test]
    async fn a_service_account_only_restricts() {
        let path = alter_allowlist(|v| {
            v["secret_volumes"][0].as_object_mut().unwrap().remove("namespaces");
        });
        let w = world_with(path, Ok(()), None, false);
        for (ns, sa) in [("prod", "other"), ("dev", "app")] {
            let a = serve_one(&Body { namespace: ns.to_owned(), service_account: sa.to_owned(), ..fixture_body() }, &w.deps).await;
            assert_eq!(json_of(&a)["refusal"], "service_account_not_allowed", "{ns}/{sa}");
        }
        let a = serve_one(&fixture_body(), &w.deps).await;
        assert_eq!(a.status, 200);
    }

    #[tokio::test]
    async fn the_audit_entry_comes_first() {
        let w = world_with(testdata("allowlist.json"), Err(AuditError::Unavailable("down".to_owned())), None, false);
        let a = serve_one(&fixture_body(), &w.deps).await;
        assert_eq!(a.status, 503);
        assert_eq!(json_of(&a)["refusal"], "audit_unavailable");
        assert_eq!(*w.log.lock().unwrap(), ["record"], "nothing claimed without the entry");
        let w = world_with(testdata("allowlist.json"), Err(AuditError::Refused(404)), None, false);
        let a = serve_one(&fixture_body(), &w.deps).await;
        assert_eq!((a.status, json_of(&a)["refusal"].clone()), (403, serde_json::json!("audit_refused")));
        assert_eq!(*w.log.lock().unwrap(), ["record"]);
        let w = world();
        let _ = serve_one(&fixture_body(), &w.deps).await;
        assert_eq!(*w.log.lock().unwrap(), ["record", "claim"], "the entry, then the claim");
    }

    #[tokio::test]
    async fn the_admitted_record_names_what_will_be_released() {
        let w = world();
        let _ = serve_one(&fixture_body(), &w.deps).await;
        let seen = w.audit.seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1);
        let r = &seen[0];
        assert_eq!(k8s_pod_secret::check(r), Ok(()));
        assert_eq!(r.decision, Decision::Admitted);
        assert_eq!(r.enclave_id, Uuid::from_u128(7));
        assert_eq!((r.namespace.as_str(), r.pod_name.as_str(), r.service_account.as_str(), r.volume.as_str()), ("prod", "app-0", "app", "db"));
        assert_eq!(r.allowlist_sha256, read_json("agent-answer.json")["allowlist_sha256"].as_str().unwrap());
        assert_eq!(r.allowlist_sha256, read_json("MANIFEST.json")["sha256"]["allowlist.json"].as_str().unwrap());
        assert_eq!(serde_json::to_value(&r.secrets).unwrap(), read_json("vectors.json")["stored"]);
    }

    #[tokio::test]
    async fn one_secret_refused_releases_none() {
        for (e, status, code) in [
            (SourceError::Refused("no".to_owned()), 403, "release_refused"),
            (SourceError::Unavailable("later".to_owned()), 503, "release_unavailable"),
        ] {
            let w = world_with(testdata("allowlist.json"), Ok(()), Some((1, e)), false);
            let a = serve_one(&fixture_body(), &w.deps).await;
            assert_eq!(a.status, status);
            let v = json_of(&a);
            assert_eq!(v["refusal"], code);
            assert!(v.get("files").is_none(), "no file answered: {v}");
            // F-PODAUDIT: the admitted entry, then the claim's refusal
            // recorded after it, naming the same secrets.
            let seen = w.audit.seen.lock().unwrap().clone();
            assert_eq!(seen.len(), 2, "{code}: the admitted entry and the refusal");
            assert_eq!(seen[0].decision, Decision::Admitted);
            assert_eq!(seen[1].decision, Decision::Refused);
            assert_eq!(seen[1].refusal.as_deref(), Some(code));
            assert_eq!(seen[1].secrets, seen[0].secrets);
            k8s_pod_secret::check(&seen[1]).expect("the service's rules accept the refusal");
        }
    }

    async fn ask(deps: &CsiDeps, request: Vec<u8>) -> (String, serde_json::Value) {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        client.write_all(&request).await.unwrap();
        let reader = tokio::spawn(async move {
            let mut out = String::new();
            client.read_to_string(&mut out).await.unwrap();
            out
        });
        handle(server, deps).await;
        let out = reader.await.unwrap();
        let (head, body) = out.split_once("\r\n\r\n").expect("a head");
        (head.to_owned(), serde_json::from_str(body).expect("a JSON body"))
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_past_its_deadline_is_a_504() {
        let w = world_with(testdata("allowlist.json"), Ok(()), None, true);
        let body = std::fs::read_to_string(testdata("agent-request.json")).unwrap();
        let started = tokio::time::Instant::now();
        let (head, v) = ask(&w.deps, req("POST", "/pod-secret", body.trim())).await;
        assert!(head.starts_with("HTTP/1.1 504 "), "{head}");
        assert_eq!(v["refusal"], "timeout");
        assert!((REQUEST_TIMEOUT..REQUEST_TIMEOUT + Duration::from_secs(1)).contains(&started.elapsed()));
        let w = world();
        let started = tokio::time::Instant::now();
        let (head, _) = ask(&w.deps, b"POST /pod-secret HTTP/1.1\r\n".to_vec()).await;
        assert!(head.starts_with("HTTP/1.1 408 "), "{head}");
        assert!((READ_TIMEOUT..READ_TIMEOUT + Duration::from_secs(1)).contains(&started.elapsed()));
        assert!(w.log.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn control_plane_audit_reads_the_routes_answers() {
        let request = || request_of(Uuid::from_u128(7), &fixture_body(), vec!["a55837b7cf68-pod-db-password".to_owned()], &"ab".repeat(32), None);
        for (status, want) in [
            ("204 No Content", Ok(())),
            ("503 Service Unavailable", Err(AuditError::Unavailable("the control plane could not store the entry".to_owned()))),
            ("400 Bad Request", Err(AuditError::Refused(400))),
            ("403 Forbidden", Err(AuditError::Refused(403))),
            // An api-gw without the route (before K8S-7): its 404 is a
            // refusal, never read as stored, so nothing is released.
            ("404 Not Found", Err(AuditError::Refused(404))),
            ("200 OK", Err(AuditError::Refused(200))),
            ("500 Internal Server Error", Err(AuditError::Refused(500))),
        ] {
            let cp = crate::test_http::serve(vec![(k8s_pod_secret::REQUESTS_PATH, status, String::new())]).await;
            let audit = ControlPlaneAudit { http: reqwest::Client::new(), cp_endpoint: cp.url.clone() };
            assert_eq!(audit.record(&request()).await, want, "{status}");
            assert_eq!(cp.asked(), [k8s_pod_secret::REQUESTS_PATH]);
            assert_eq!(cp.body_of(k8s_pod_secret::REQUESTS_PATH), Some(serde_json::to_value(request()).unwrap()));
        }
    }

    fn refusal_of(a: &Answer) -> (u16, String) {
        (a.status, json_of(a)["refusal"].as_str().unwrap_or_default().to_owned())
    }

    /// Each rule of a definition the node cannot use, in a copy of the
    /// fixture: `500 allowlist_invalid`, nothing recorded, nothing claimed
    /// (K8S-7, the lot's verification of 2026-10-19).
    #[tokio::test]
    async fn each_definition_rule_is_refused_before_any_record() {
        type Edit = Box<dyn FnOnce(&mut serde_json::Value)>;
        let secret = |v: &mut serde_json::Value, i: usize, key: &str, value: serde_json::Value| {
            v["secret_volumes"][0]["secrets"][i][key] = value;
        };
        let cases: Vec<(&str, Edit)> = vec![
            ("no secret", Box::new(|v| v["secret_volumes"][0]["secrets"] = serde_json::json!([]))),
            (
                "nine secrets",
                Box::new(|v| {
                    let all = v["secret_volumes"][0]["secrets"].as_array_mut().unwrap();
                    for i in 0..7 {
                        all.push(serde_json::json!({"name": format!("s{i}"), "path": format!("f{i}"), "mode": "0400"}));
                    }
                }),
            ),
            ("a name outside its rule", Box::new(move |v| secret(v, 0, "name", serde_json::json!(".hidden")))),
            ("a file named as the marker", Box::new(move |v| secret(v, 0, "path", serde_json::json!(MARKER_FILE)))),
            ("a hidden file", Box::new(move |v| secret(v, 0, "path", serde_json::json!(".password")))),
            ("a file twice", Box::new(move |v| secret(v, 1, "path", serde_json::json!("password")))),
            ("a writable mode", Box::new(move |v| secret(v, 0, "mode", serde_json::json!("0644")))),
            ("an empty namespaces list", Box::new(|v| v["secret_volumes"][0]["namespaces"] = serde_json::json!([]))),
            ("an empty service_accounts list", Box::new(|v| v["secret_volumes"][0]["service_accounts"] = serde_json::json!([]))),
        ];
        for (what, edit) in cases {
            let w = world_with(alter_allowlist(edit), Ok(()), None, false);
            let a = serve_one(&fixture_body(), &w.deps).await;
            assert_eq!(refusal_of(&a), (500, "allowlist_invalid".to_owned()), "{what}");
            assert!(w.log.lock().unwrap().is_empty(), "{what}: neither recorded nor claimed");
        }
        // Eight secrets, the bound itself: admitted.
        let w = world_with(
            alter_allowlist(|v| {
                let all = v["secret_volumes"][0]["secrets"].as_array_mut().unwrap();
                for i in 0..6 {
                    all.push(serde_json::json!({"name": format!("s{i}"), "path": format!("f{i}"), "mode": "0444"}));
                }
            }),
            Ok(()),
            None,
            false,
        );
        let a = serve_one(&fixture_body(), &w.deps).await;
        assert_eq!(a.status, 200, "{}", String::from_utf8_lossy(&a.body));
        assert_eq!(w.source.asked.lock().unwrap().len(), 8);
    }

    /// A restriction misspelled, in another case or twice makes the whole
    /// allowlist unreadable, as the NRI plugin's loader does: it never reads
    /// as no restriction (K8S-7, C-K-32).
    #[tokio::test]
    async fn a_misspelled_restriction_never_widens() {
        let fixture = std::fs::read_to_string(testdata("allowlist.json")).unwrap();
        let dir = std::env::temp_dir().join(format!("occam-k8s7-spell-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        for (i, (from, to)) in [
            ("\"namespaces\": [", "\"namespace\": ["),
            ("\"namespaces\": [", "\"Namespaces\": ["),
            ("\"service_accounts\": [", "\"service_acounts\": ["),
            ("\"namespaces\": [", "\"namespaces\": [\"dev\"], \"namespaces\": ["),
            ("\"mode\": \"0400\"", "\"mode\": \"0400\", \"owner\": \"root\""),
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(fixture.matches(from).count(), 1, "{from}");
            let path = dir.join(format!("allowlist-{i}.json"));
            std::fs::write(&path, fixture.replace(from, to)).unwrap();
            let w = world_with(path.to_string_lossy().into_owned(), Ok(()), None, false);
            // A pod of another namespace and account: admitted if the
            // restriction were read as none.
            let body = Body { namespace: "dev".to_owned(), service_account: "other".to_owned(), ..fixture_body() };
            let a = serve_one(&body, &w.deps).await;
            assert_eq!(refusal_of(&a), (500, "allowlist_invalid".to_owned()), "{to}");
            assert!(w.log.lock().unwrap().is_empty(), "{to}: neither recorded nor claimed");
        }
    }

    /// No allowlist on the node: `403 no_allowlist`, nothing recorded; no
    /// enclave identity yet: `503 release_unavailable`, nothing recorded.
    #[tokio::test]
    async fn no_allowlist_and_no_identity_record_nothing() {
        let w = world_with(testdata("absent.json"), Ok(()), None, false);
        let a = serve_one(&fixture_body(), &w.deps).await;
        assert_eq!(refusal_of(&a), (403, "no_allowlist".to_owned()));
        assert!(w.log.lock().unwrap().is_empty());
        let mut w = world();
        w.deps.enclave = Arc::new(Fixed(None));
        let a = serve_one(&fixture_body(), &w.deps).await;
        assert_eq!(refusal_of(&a), (503, "release_unavailable".to_owned()));
        assert!(w.log.lock().unwrap().is_empty());
    }

    /// A source that answers fewer contents than files: nothing answered.
    struct Short;

    #[async_trait::async_trait]
    impl SecretSource for Short {
        async fn claim_all(&self, stored: &[String]) -> Result<Vec<Zeroizing<Vec<u8>>>, SourceError> {
            Ok(stored.iter().skip(1).map(|_| Zeroizing::new(b"x".to_vec())).collect())
        }
    }

    #[tokio::test]
    async fn a_secret_missing_from_the_claim_answers_none() {
        let mut w = world();
        w.deps.source = Arc::new(Short);
        let a = serve_one(&fixture_body(), &w.deps).await;
        assert_eq!(refusal_of(&a), (503, "release_unavailable".to_owned()));
        assert!(json_of(&a).get("files").is_none());
    }

    /// K8S-7 with K8S-5b: on a node that pins a tenant policy key, the socket
    /// decides on the allowlist the agent's decision names, the one the NRI
    /// plugin enforces, and writes that allowlist's SHA-256 (the signed
    /// file's, its name) into the answer and the record; never the root's.
    #[tokio::test]
    async fn a_pinned_node_releases_by_the_signed_allowlist() {
        use crate::k8s_policy::{allowlist_sha256, write_decision, Decision as PolicyDecision};
        use sha2::Digest as _;
        let dir = std::env::temp_dir().join(format!("occam-k8s7-signed-{}-{}", std::process::id(), rand::random::<u64>()));
        let decisions = dir.join("k8s-policy");
        std::fs::create_dir_all(&dir).unwrap();
        let with_volume = std::fs::read(testdata("allowlist.json")).unwrap();
        let mut v: serde_json::Value = serde_json::from_slice(&with_volume).unwrap();
        v.as_object_mut().unwrap().remove("secret_volumes");
        let without_volume = serde_json::to_vec_pretty(&v).unwrap();
        let root_without = dir.join("root-without.json");
        std::fs::write(&root_without, &without_volume).unwrap();
        let signed = |epoch: i64, allowlist: Vec<u8>| PolicyDecision::Signed {
            epoch,
            policy: "image-a55837b7cf68".into(),
            policy_digest: [0xab; 32],
            allowlist,
        };
        let pinned = |root: &str| {
            let mut w = world_with(root.to_owned(), Ok(()), None, false);
            w.deps.decision_dir = Some(decisions.to_string_lossy().into_owned());
            w
        };

        // Pinned, no decision yet: refused whatever the root says.
        let w = pinned(&testdata("allowlist.json"));
        assert_eq!(refusal_of(&serve_one(&fixture_body(), &w.deps).await), (403, "no_allowlist".to_owned()));
        assert!(w.log.lock().unwrap().is_empty());

        // The signed allowlist defines the volume, the root does not: released,
        // under the signed file's SHA-256.
        write_decision(&decisions, &signed(4, with_volume.clone())).unwrap();
        let w = pinned(&root_without.to_string_lossy());
        let a = serve_one(&fixture_body(), &w.deps).await;
        assert_eq!(a.status, 200, "{}", String::from_utf8_lossy(&a.body));
        let want = allowlist_sha256(&with_volume);
        assert_eq!(want, hex(&sha2::Sha256::digest(&with_volume)));
        assert_eq!(json_of(&a)["allowlist_sha256"], want.as_str());
        assert_eq!(w.audit.seen.lock().unwrap()[0].allowlist_sha256, want);

        // The signed allowlist drops the volume the root defines: refused,
        // recorded under the signed file's SHA-256, nothing claimed.
        write_decision(&decisions, &signed(5, without_volume.clone())).unwrap();
        let w = pinned(&testdata("allowlist.json"));
        let a = serve_one(&fixture_body(), &w.deps).await;
        assert_eq!(refusal_of(&a), (403, "secret_volume_unknown".to_owned()));
        let seen = w.audit.seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].allowlist_sha256, allowlist_sha256(&without_volume));
        assert!(w.source.asked.lock().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_recipe_nri_provider_and_agent_name_one_csi_socket_dir() {
        let dropin = include_str!("../../../deployment/k8s-node/52-occam-k8s-csi-socket.conf");
        let env = |name: &str| {
            dropin
                .lines()
                .find_map(|l| l.strip_prefix(&format!("Environment={name}=")))
                .unwrap_or_else(|| panic!("{name} in the drop-in"))
                .to_owned()
        };
        assert_eq!(env("OCCAM_CSI_SOCKET"), CSI_SOCKET_PATH_EXAMPLE);
        assert_eq!(std::path::Path::new(CSI_SOCKET_PATH_EXAMPLE).parent().unwrap().to_str(), Some(CSI_SOCKET_DIR));
        assert!(dropin.lines().any(|l| l == "RuntimeDirectory=occam-csi"));
        assert_eq!(format!("/run/{}", "occam-csi"), CSI_SOCKET_DIR);
        assert_eq!(env("OCCAM_CSI_SOCKET_GROUP"), "occam-csi");
        let load = include_str!("../../occam-nri/internal/allowlist/load.go");
        assert!(load.contains(&format!("\"{CSI_SOCKET_DIR}\"")), "the CSI socket's directory protected by the NRI plugin");
        let al = include_str!("../../occam-nri/internal/allowlist/allowlist.go");
        assert!(al.contains(&format!("const MaxSecretsPerVolume = {}", k8s_pod_secret::MAX_SECRETS)));
        let marker = include_str!("../../occam-nri/internal/secretvolume/marker.go");
        assert!(marker.contains(&format!("const MarkerFile = \"{MARKER_FILE}\"")));
        let provider = include_str!("../../occam-nri/cmd/occam-csi-provider/main.go");
        assert!(provider.contains(&format!("\"{CSI_SOCKET_PATH_EXAMPLE}\"")), "the provider's default agent socket");
        let unit = include_str!("../../../deployment/k8s-node/occam-k8s-csi-provider.service");
        assert!(unit.lines().any(|l| l == "SupplementaryGroups=occam-csi"));
    }
}
