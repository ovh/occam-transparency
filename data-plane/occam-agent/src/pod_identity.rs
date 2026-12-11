//! Who is asking on the pod socket, and the pod nonce the agent computes for
//! it (K8S-6, K8S-POD-02 and -03).
//!
//! ```text
//!  pod process ──connect──> /run/occam-pod/pod.sock          (pod_socket)
//!  agent: SO_PEERPIDFD of the connection -> the live pid (fdinfo, read twice)
//!         /proc/<pid>/cgroup -> exactly one pod container: (pod UID, container id)
//!  agent ──{"container_id"}──> /run/occam-cri/cri.sock       (the CRI reader)
//!  reader: `k3s crictl` ps --id, inspectp, ps --pod, inspect (fixed argvs)
//!  agent: the answer held to the cgroup; the running containers' manifest
//!         digests; every one in the measured allowlist; the caller's entry
//!         naming the pod socket's directory read-only
//!  agent: cluster id = SHA-256 of the DER of the join secret's FIRST certificate
//!  agent: pod_nonce(cluster id, namespace, pod UID, the pod's key, the images)
//! ```
//!
//! # Why the caller is identified by the node, never by what it says
//!
//! Model A (`docs/specs/confidential-k8s.html`, section 5, the user's
//! decisions of 2026-10-16): the Kubernetes server is outside every enclave and
//! untrusted, and a pod is never enrolled. A pod that could name its own
//! namespace, UID or images would obtain an EAT for another pod's identity.
//! So the pod sends its public key alone; everything else the node reads:
//!
//! - **the process**, by the pidfd the kernel captured at `connect()`
//!   (`SO_PEERPIDFD`, Linux 6.5 and later). `SO_PEERCRED`'s pid alone could be
//!   reused while the request waits; a pidfd cannot. The pid read from the
//!   pidfd's fdinfo is read again after the cgroup: equal and positive, the
//!   cgroup read was the live process's.
//! - **the container**, by its cgroup v2 path, under either kubelet cgroup
//!   driver (systemd's slices or cgroupfs's directories): exactly one pod
//!   container, never a deeper or shallower cgroup.
//! - **the pod**, by the CRI, read by a separate least-privilege component
//!   (`deployment/k8s-node/occam-k8s-cri-reader.py`, K8S-POD-03): the agent
//!   keeps `User=occam` and no new capability. Its unit's `CAP_DAC_OVERRIDE`
//!   alone would let it connect to containerd's socket (`root:root 0660`), so
//!   the recipe's drop-in covers `/run/k3s` in the agent's mount namespace
//!   (`InaccessiblePaths=`): the reader is the one process that reaches it.
//!   The reader runs `k3s crictl`, the CRI's own client pinned in k3s
//!   (K8S-ENG-02: no reimplementation of the CRI here), and answers a
//!   normalised JSON the agent checks against the cgroup.
//! - **the images**, as the manifest digests the CRI reports for the
//!   pod's RUNNING containers (`<repository>@sha256:<64 hex>`; a bare
//!   `sha256:` image id is a configuration digest and is refused), the caller
//!   included, an exited init container not: the set
//!   `k8s_binding::pod_nonce` binds.
//! - **the admission**, by the allowlist the NRI plugin enforces
//!   ([`applied_allowlist`]): on a node that pins no tenant policy key, the
//!   measured root's (`/etc/occam-k8s/k8s-allowlist.json`, K8S-5a, K8S-9); on a node
//!   that pins one (K8S-5b, `OCCAM_K8S_POLICY_SIGNER`), the one the agent's
//!   own decision names in `/run/occam/k8s-policy` (`current.json`, then
//!   `allowlist-<sha256>.json`, its bytes held to its name), the root's only
//!   on a decision of kind `root`, and every pod refused while the agent has
//!   delivered none. Every running container's name and digest listed, and
//!   the caller's entry naming the pod socket's directory as a read-only
//!   hostPath. Without an allowlist every pod is refused. The plugin's
//!   loader is stricter than this reader (it refuses an unknown key): on a
//!   signed allowlist the plugin cannot load, the plugin refuses every new
//!   container while this module still judges the running ones by it, the
//!   tenant's newest signed allowlist.
//! - **the cluster**, by the join secret the agent itself claimed (its first
//!   certificate, the cluster CA), never a server's answer (Q-K-10).
//!
//! # What this does not prove
//!
//! The namespace, the pod UID and its name are the Kubernetes server's, read
//! through the CRI: declared, not attested (K8S-UNT-07). Nothing here checks
//! that the pod holds the private key of the key it sent: that is the Relying
//! Party's protocol (a challenge the pod signs).
//!
//! **Until K8S-9, the untrusted server can obtain a pod result for a key of
//! its own** (found by the third review of 2026-10-18): a process the
//! Kubernetes server has the kubelet start in an admitted container, an exec
//! probe or an exec `lifecycle` hook (the CRI's `ExecSync`, which runs with
//! the kubelet's debug handlers off, K8S-HARD-02 not stopping it), joins that
//! container's cgroup, so this module identifies it as the container and the
//! agent answers it a result whose pod nonce binds the key it sent. A
//! challenge the pod signs proves nothing then: that process holds the
//! private key. The same limit as K8S-5a's (spec section 10): no workload
//! integrity holds against the server until K8S-9 refuses `ExecSync` in the
//! node (K8S-9, 2026-10-17, written and tested, never run in a node: the
//! recipe's `occam-runc` refuses every `runc exec`, the path `ExecSync`
//! takes; not observed, K8S-3). A defence proposed to the main session, not built: the CRI reader
//! also returns the container's init pid (`info.pid` of `crictl inspect`)
//! and the agent refuses a caller that does not descend from it, an exec'd
//! process having the shim for parent, outside the container's PID
//! namespace. The fixtures the tests read
//! are composed from the CRI's and the kubelet's sources, not captured from a
//! node (`deployment/k8s-node/testdata/MANIFEST.json`, K8S-ENG-07).
//!
//! Written 2026-10-17 (K8S-6); built and tested in WSL, not built on the
//! server, never run in a node.

use std::fmt;
use std::os::fd::{AsFd, AsRawFd as _, OwnedFd};
use std::time::Duration;

use occam_shared::k8s_binding;
use serde::Deserialize;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// Where the node image carries the allowlist: the NRI plugin's
/// `allowlist.DefaultPath`, held to it by a test. Under the k8s-node
/// recipe's own directory since K8S-9 (`/etc/occam/k8s-allowlist.json`
/// before it), which the recipe writes and the image builder does not own.
pub const DEFAULT_ALLOWLIST_PATH: &str = "/etc/occam-k8s/k8s-allowlist.json";
/// The one value of the allowlist's `schema`.
pub const ALLOWLIST_SCHEMA: &str = "occam-k8s-allowlist/v1";
/// The pod socket's directory: the one hostPath a pod may mount to reach the
/// agent, read-only, named by the caller's allowlist entry. The NRI plugin's
/// `PodSocketDir` and the recipe's drop-in name the same.
pub const POD_SOCKET_DIR: &str = "/run/occam-pod";
/// The largest allowlist read: the NRI plugin's `MaxBytes`.
pub const MAX_ALLOWLIST_BYTES: usize = 1 << 20;
/// The largest join secret read, the value of `occam.k8s_join.MAX_BYTES`.
pub const MAX_JOIN_BYTES: usize = 65536;
/// The largest answer read from the CRI reader.
pub const MAX_CRI_ANSWER_BYTES: usize = 64 * 1024;
/// How long the CRI reader has to answer: its own deadline (8 s) and a margin.
pub const CRI_TIMEOUT: Duration = Duration::from_secs(9);
/// The reader's answer format this agent reads.
pub const CRI_ANSWER_VERSION: u32 = 1;
/// The CRI's running state of a container.
pub const CONTAINER_RUNNING: &str = "CONTAINER_RUNNING";
/// The CRI's ready state of a pod sandbox.
pub const SANDBOX_READY: &str = "SANDBOX_READY";

/// Why a caller of the pod socket gets no result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalKind {
    /// The connection's peer could not be identified (no pidfd).
    CallerUnidentified,
    /// The process that connected has exited, or its pid moved.
    CallerGone,
    /// The caller's cgroup is not exactly one pod container's.
    NotAPodContainer,
    /// The CRI reader did not answer, or not in its format.
    CriUnavailable,
    /// The CRI's answer disagrees with the cgroup, or the pod is not running.
    CriDisagrees,
    /// A running container's image has no manifest digest.
    NoManifestDigest,
    /// The node carries no allowlist: every pod is refused.
    NoAllowlist,
    /// The allowlist cannot be read as `occam-k8s-allowlist/v1`.
    AllowlistInvalid,
    /// A running container of the pod is not in the allowlist.
    PodNotAllowed,
    /// The caller's allowlist entry does not mount the pod socket read-only.
    SocketNotInAllowlist,
    /// The join secret has not been claimed yet.
    JoinNotClaimed,
    /// The join secret is not readable as one.
    JoinInvalid,
    /// `k8s_binding::pod_nonce` refused the pod.
    BindingRefused,
}

impl RefusalKind {
    /// The code a refusal is answered with, in `refusal`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CallerUnidentified => "caller_unidentified",
            Self::CallerGone => "caller_gone",
            Self::NotAPodContainer => "not_a_pod_container",
            Self::CriUnavailable => "cri_unavailable",
            Self::CriDisagrees => "cri_disagrees",
            Self::NoManifestDigest => "no_manifest_digest",
            Self::NoAllowlist => "no_allowlist",
            Self::AllowlistInvalid => "allowlist_invalid",
            Self::PodNotAllowed => "pod_not_allowed",
            Self::SocketNotInAllowlist => "socket_not_in_allowlist",
            Self::JoinNotClaimed => "join_not_claimed",
            Self::JoinInvalid => "join_invalid",
            Self::BindingRefused => "binding_refused",
        }
    }

    /// The HTTP status it is answered with: 503 for what may pass on a retry,
    /// 500 for the node's own configuration, 403 for the caller.
    #[must_use]
    pub const fn status(self) -> u16 {
        match self {
            Self::CriUnavailable | Self::JoinNotClaimed => 503,
            Self::AllowlistInvalid | Self::JoinInvalid => 500,
            Self::CallerUnidentified
            | Self::CallerGone
            | Self::NotAPodContainer
            | Self::CriDisagrees
            | Self::NoManifestDigest
            | Self::NoAllowlist
            | Self::PodNotAllowed
            | Self::SocketNotInAllowlist
            | Self::BindingRefused => 403,
        }
    }
}

/// A refusal: its kind and one sentence for the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodRefusal {
    /// What was refused.
    pub kind: RefusalKind,
    /// Why, in one sentence.
    pub detail: String,
}

impl PodRefusal {
    fn new(kind: RefusalKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for PodRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.detail, self.kind.as_str())
    }
}

// ---- the process ----

/// The pid of the `Pid:` line of a pidfd's fdinfo, when it names a live
/// process: `-1` (the process was reaped), `0`, an absent or malformed line
/// give `None`. `NSpid:` is not read.
#[must_use]
pub fn pid_of_fdinfo(text: &str) -> Option<u32> {
    let line = text.lines().find(|l| l.starts_with("Pid:"))?;
    let pid: i64 = line["Pid:".len()..].trim().parse().ok()?;
    u32::try_from(pid).ok().filter(|p| *p > 0)
}

/// The pidfd the kernel captured when the peer connected (`SO_PEERPIDFD`).
///
/// # Errors
///
/// The kernel's refusal: no such option before Linux 6.5, `ESRCH` for a peer
/// that has already been reaped.
pub fn peer_pidfd(stream: &impl AsFd) -> std::io::Result<OwnedFd> {
    nix::sys::socket::getsockopt(stream, nix::sys::socket::sockopt::PeerPidfd).map_err(std::io::Error::from)
}

/// The fdinfo file of the agent's own descriptor `pidfd`.
fn fdinfo_path(pidfd: &OwnedFd) -> String {
    format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd())
}

fn read_pid(pidfd: &OwnedFd) -> Result<u32, PodRefusal> {
    pid_of_read(std::fs::read_to_string(fdinfo_path(pidfd)))
}

/// The live pid of one read of a pidfd's fdinfo.
fn pid_of_read(read: std::io::Result<String>) -> Result<u32, PodRefusal> {
    let text = read
        .map_err(|e| PodRefusal::new(RefusalKind::CallerUnidentified, format!("the caller's pidfd could not be read: {e}")))?;
    pid_of_fdinfo(&text).ok_or_else(gone)
}

fn gone() -> PodRefusal {
    PodRefusal::new(RefusalKind::CallerGone, "the process that connected has exited")
}

/// The live pid the pidfd names.
///
/// # Errors
///
/// `CallerGone` when the process has exited, `CallerUnidentified` when the
/// fdinfo cannot be read.
pub fn live_pid(pidfd: &OwnedFd) -> Result<u32, PodRefusal> {
    read_pid(pidfd)
}

/// The cgroup file of the process that connected on `stream`: its pid read
/// from the pidfd, `/proc/<pid>/cgroup` read, the pid read again and required
/// equal, so that the file read was the live caller's and not a process that
/// took its pid since.
///
/// # Errors
///
/// `CallerUnidentified` without a pidfd, `CallerGone` when the process exited
/// before or during the read.
pub fn caller_cgroup(stream: &impl AsFd) -> Result<String, PodRefusal> {
    let pidfd = peer_pidfd(stream).map_err(|e| unidentified(&e))?;
    live_cgroup(&pidfd)
}

fn unidentified(e: &std::io::Error) -> PodRefusal {
    PodRefusal::new(
        RefusalKind::CallerUnidentified,
        format!("the caller could not be identified (SO_PEERPIDFD: {e})"),
    )
}

/// The cgroup file of the live process `pidfd` names: its pid read, its
/// `/proc/<pid>/cgroup` read, its pid read again and required equal.
///
/// # Errors
///
/// `CallerGone` when the process exited before or during the read.
pub fn live_cgroup(pidfd: &OwnedFd) -> Result<String, PodRefusal> {
    let path = fdinfo_path(pidfd);
    cgroup_between_reads(
        || std::fs::read_to_string(&path),
        |pid| std::fs::read_to_string(format!("/proc/{pid}/cgroup")),
    )
}

/// The rule of [`live_cgroup`] over its two readers: `fdinfo` reads the
/// pidfd's fdinfo (twice), `cgroup_of` the cgroup file of a pid. The pid is
/// read, its cgroup read, the pid read again and required to be the same
/// live pid: a pid that changed, or became `-1` (reaped) between the two
/// reads, means the file read may be another process's.
///
/// # Errors
///
/// `CallerUnidentified` when the fdinfo cannot be read, `CallerGone` when
/// the process exited before or during the read.
pub fn cgroup_between_reads(
    mut fdinfo: impl FnMut() -> std::io::Result<String>,
    cgroup_of: impl FnOnce(u32) -> std::io::Result<String>,
) -> Result<String, PodRefusal> {
    let pid = pid_of_read(fdinfo())?;
    let cgroup = cgroup_of(pid).map_err(|_| gone())?;
    if pid_of_read(fdinfo())? != pid {
        return Err(gone());
    }
    Ok(cgroup)
}

// ---- the container ----

/// The pod container a cgroup names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CgroupContainer {
    /// The pod's UID, canonical (lowercase, with `-`).
    pub pod_uid: String,
    /// The container's id, 64 lowercase hexadecimal characters.
    pub container_id: String,
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Whether `s` is a canonical lowercase UUID, `8-4-4-4-12`.
#[must_use]
pub fn is_canonical_uuid(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    parts.len() == 5 && [8, 4, 4, 4, 12].iter().zip(&parts).all(|(n, p)| is_lower_hex(p, *n))
}

const QOS_CLASSES: [&str; 2] = ["burstable", "besteffort"];

/// The pod container of the systemd driver's path components after
/// `kubepods.slice`, or `None`.
fn systemd_container(rest: &[&str]) -> Option<CgroupContainer> {
    let (qos, pod, scope) = match rest {
        [pod, scope] => (None, *pod, *scope),
        [qos_slice, pod, scope] => {
            let qos = qos_slice.strip_prefix("kubepods-")?.strip_suffix(".slice")?;
            (Some(qos), *pod, *scope)
        }
        _ => return None,
    };
    if qos.is_some_and(|q| !QOS_CLASSES.contains(&q)) {
        return None;
    }
    let pod_prefix = qos.map_or_else(|| "kubepods-pod".to_owned(), |q| format!("kubepods-{q}-pod"));
    let escaped = pod.strip_prefix(pod_prefix.as_str())?.strip_suffix(".slice")?;
    if escaped.contains('-') {
        return None;
    }
    let pod_uid = escaped.replace('_', "-");
    let container_id = scope.strip_prefix("cri-containerd-")?.strip_suffix(".scope")?;
    (is_canonical_uuid(&pod_uid) && is_lower_hex(container_id, 64)).then(|| CgroupContainer {
        pod_uid,
        container_id: container_id.to_owned(),
    })
}

/// The pod container of the cgroupfs driver's path components after
/// `kubepods`, or `None`.
fn cgroupfs_container(rest: &[&str]) -> Option<CgroupContainer> {
    let (pod, id) = match rest {
        [pod, id] => (*pod, *id),
        [qos, pod, id] if QOS_CLASSES.contains(qos) => (*pod, *id),
        _ => return None,
    };
    let pod_uid = pod.strip_prefix("pod")?;
    (is_canonical_uuid(pod_uid) && is_lower_hex(id, 64)).then(|| CgroupContainer {
        pod_uid: pod_uid.to_owned(),
        container_id: id.to_owned(),
    })
}

/// The one pod container a `/proc/<pid>/cgroup` file names (cgroup v2: one
/// line `0::<path>`), under the systemd driver
/// (`/kubepods.slice[/kubepods-<qos>.slice]/kubepods[-<qos>]-pod<uid with _>.slice/cri-containerd-<id>.scope`)
/// or the cgroupfs driver (`/kubepods[/<qos>]/pod<uid>/<id>`).
///
/// # Errors
///
/// `NotAPodContainer` for anything else: another line count, cgroup v1, a
/// system service, a pod's slice without its container, a child cgroup under
/// a container, an id or a UID not in their canonical form.
pub fn container_of_cgroup(text: &str) -> Result<CgroupContainer, PodRefusal> {
    let refused = || PodRefusal::new(RefusalKind::NotAPodContainer, "the caller is not a process of a pod's container");
    let lines: Vec<&str> = text.strip_suffix('\n').unwrap_or(text).split('\n').collect();
    let [line] = lines.as_slice() else {
        return Err(refused());
    };
    let path = line.strip_prefix("0::/").ok_or_else(refused)?;
    let parts: Vec<&str> = path.split('/').collect();
    let found = match parts.split_first() {
        Some((&"kubepods.slice", rest)) => systemd_container(rest),
        Some((&"kubepods", rest)) => cgroupfs_container(rest),
        _ => None,
    };
    found.ok_or_else(refused)
}

// ---- the pod, from the CRI reader ----

/// The reader's answer (`occam-k8s-cri-reader.py`, version 1).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CriAnswer {
    /// The answer's format, [`CRI_ANSWER_VERSION`].
    pub version: u32,
    /// The container asked about.
    pub container_id: String,
    /// Its pod sandbox.
    pub sandbox: CriSandbox,
    /// Every container of the sandbox, the caller among them.
    pub containers: Vec<CriContainer>,
}

/// A pod sandbox as the CRI reports it.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CriSandbox {
    /// The sandbox id.
    pub id: String,
    /// `SANDBOX_READY` or `SANDBOX_NOTREADY`.
    pub state: String,
    /// The pod's namespace (the Kubernetes server's).
    pub namespace: String,
    /// The pod's name (the Kubernetes server's).
    pub name: String,
    /// The pod's UID (the Kubernetes server's).
    pub uid: String,
}

/// A container as the CRI reports it.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CriContainer {
    /// The container id.
    pub id: String,
    /// The container's name in the pod.
    pub name: String,
    /// `CONTAINER_RUNNING`, `CONTAINER_EXITED`, ...
    pub state: String,
    /// The image reference the CRI reports (`ContainerStatus.image_ref`).
    pub image_ref: Option<String>,
    /// The kubelet's `io.kubernetes.pod.uid` label.
    pub pod_uid: String,
}

/// What the agent knows of the pod once the CRI agrees with the cgroup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodFacts {
    /// The pod's namespace (declared by the server).
    pub namespace: String,
    /// The pod's UID (declared by the server).
    pub pod_uid: String,
    /// The pod's name (declared by the server).
    pub pod_name: String,
    /// The calling container's name.
    pub caller: String,
    /// Every running container: its name and its manifest digest.
    pub running: Vec<(String, String)>,
}

/// The manifest digest of an image reference: `<repository>@sha256:<64
/// lowercase hex>` gives `sha256:<hex>`; a bare `sha256:` image id (a
/// configuration digest), a tag, upper case, another algorithm or two `@`
/// give `None`.
#[must_use]
pub fn manifest_digest(image_ref: &str) -> Option<&str> {
    let (repository, digest) = image_ref.split_once('@')?;
    if repository.is_empty() || repository.chars().any(char::is_whitespace) || digest.contains('@') {
        return None;
    }
    k8s_binding::is_image_digest(digest).then_some(digest)
}

/// The pod, once the CRI's answer agrees with the cgroup: the answer is about
/// the caller's container, its sandbox is the cgroup's pod and ready, the
/// caller runs, every container carries the pod's UID, and every running
/// container's image has a manifest digest.
///
/// # Errors
///
/// `CriDisagrees` on the first disagreement, `NoManifestDigest` for an image
/// without a digest.
pub fn check_answer(cgroup: &CgroupContainer, answer: &CriAnswer) -> Result<PodFacts, PodRefusal> {
    let disagrees = |why: &str| PodRefusal::new(RefusalKind::CriDisagrees, format!("the CRI disagrees with the caller's cgroup: {why}"));
    if answer.version != CRI_ANSWER_VERSION {
        return Err(disagrees("an answer of another version"));
    }
    if answer.container_id != cgroup.container_id {
        return Err(disagrees("an answer about another container"));
    }
    let sandbox = &answer.sandbox;
    if sandbox.uid != cgroup.pod_uid {
        return Err(disagrees("the sandbox is another pod's"));
    }
    if sandbox.state != SANDBOX_READY {
        return Err(disagrees("the pod's sandbox is not ready"));
    }
    if sandbox.namespace.is_empty() {
        return Err(disagrees("the pod has no namespace"));
    }
    let Some(caller) = answer.containers.iter().find(|c| c.id == cgroup.container_id) else {
        return Err(disagrees("the calling container is not among the pod's"));
    };
    if caller.state != CONTAINER_RUNNING {
        return Err(disagrees("the calling container is not running"));
    }
    if answer.containers.iter().any(|c| c.pod_uid != sandbox.uid) {
        return Err(disagrees("a container is labelled with another pod's UID"));
    }
    let mut running = Vec::new();
    for c in answer.containers.iter().filter(|c| c.state == CONTAINER_RUNNING) {
        let digest = c.image_ref.as_deref().and_then(manifest_digest).ok_or_else(|| {
            PodRefusal::new(
                RefusalKind::NoManifestDigest,
                format!("the image of container {:?} has no manifest digest (repository@sha256:<64 hex>)", c.name),
            )
        })?;
        running.push((c.name.clone(), digest.to_owned()));
    }
    Ok(PodFacts {
        namespace: sandbox.namespace.clone(),
        pod_uid: sandbox.uid.clone(),
        pod_name: sandbox.name.clone(),
        caller: caller.name.clone(),
        running,
    })
}

/// Read the CRI reader's answer from its bytes.
///
/// # Errors
///
/// `CriUnavailable` for an answer past [`MAX_CRI_ANSWER_BYTES`], not JSON, an
/// `{"error"}` answer, or not the version-1 shape (an unknown key included).
pub fn parse_reader_reply(bytes: &[u8]) -> Result<CriAnswer, PodRefusal> {
    let unavailable = |why: String| PodRefusal::new(RefusalKind::CriUnavailable, format!("the CRI reader: {why}"));
    if bytes.len() > MAX_CRI_ANSWER_BYTES {
        return Err(unavailable(format!("an answer larger than {MAX_CRI_ANSWER_BYTES} bytes")));
    }
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| unavailable("an answer that is not JSON".to_owned()))?;
    if let Some(error) = value.get("error") {
        let text = error.as_str().unwrap_or("an error without a text");
        return Err(unavailable(format!("refused: {text}")));
    }
    serde_json::from_value(value).map_err(|e| unavailable(format!("an answer not of version {CRI_ANSWER_VERSION}: {e}")))
}

/// Whatever describes a container's pod: the reader's socket, or a test's
/// fixture.
#[async_trait::async_trait]
pub trait CriReader: Send + Sync {
    /// The pod of container `container_id` (64 lowercase hex), as the CRI
    /// reports it.
    async fn describe(&self, container_id: &str) -> Result<CriAnswer, PodRefusal>;
}

/// The production reader: one request on the reader's Unix socket.
pub struct SocketCriReader {
    /// The reader's socket, `/run/occam-cri/cri.sock` in a node.
    pub path: String,
    /// How long the reader has to answer: [`CRI_TIMEOUT`] in production.
    pub timeout: Duration,
}

impl SocketCriReader {
    /// The reader at `path`, given [`CRI_TIMEOUT`].
    #[must_use]
    pub const fn new(path: String) -> Self {
        Self {
            path,
            timeout: CRI_TIMEOUT,
        }
    }
}

#[async_trait::async_trait]
impl CriReader for SocketCriReader {
    async fn describe(&self, container_id: &str) -> Result<CriAnswer, PodRefusal> {
        let unavailable = |why: String| PodRefusal::new(RefusalKind::CriUnavailable, format!("the CRI reader: {why}"));
        let ask = async {
            let mut stream = tokio::net::UnixStream::connect(&self.path)
                .await
                .map_err(|e| unavailable(format!("{} not reached: {e}", self.path)))?;
            let mut request = serde_json::json!({ "container_id": container_id }).to_string();
            request.push('\n');
            stream
                .write_all(request.as_bytes())
                .await
                .map_err(|e| unavailable(format!("the request not sent: {e}")))?;
            let _ = stream.shutdown().await;
            let mut answer = Vec::new();
            (&mut stream)
                .take(u64::try_from(MAX_CRI_ANSWER_BYTES).unwrap_or(u64::MAX) + 1)
                .read_to_end(&mut answer)
                .await
                .map_err(|e| unavailable(format!("the answer not read: {e}")))?;
            parse_reader_reply(&answer)
        };
        tokio::time::timeout(self.timeout, ask)
            .await
            .map_err(|_| unavailable(format!("no answer within {} ms", self.timeout.as_millis())))?
    }
}

// ---- the allowlist ----

/// The part of the allowlist the agent reads: the NRI plugin reads it whole
/// and refuses a malformed file at admission; the agent needs the entries'
/// names, digests and hostPath mounts. Unknown keys are left to the plugin.
///
/// Since K8S-7 (2026-10-18) it also reads the optional `secret_volumes`
/// section and a mount's `name` and `secret_volume`, for the CSI socket
/// (`pod_secrets`); an allowlist written before reads as it did.
#[derive(Debug, Deserialize)]
pub struct Allowlist {
    schema: String,
    containers: Vec<AllowEntry>,
    /// The secret volumes (K8S-7), none in an allowlist written before.
    #[serde(default)]
    pub secret_volumes: Vec<SecretVolumeDef>,
}

/// One entry of the allowlist, as the agent reads it.
#[derive(Debug, Deserialize)]
pub struct AllowEntry {
    container_name: String,
    image_digest: String,
    /// Its mounts.
    pub mounts: Vec<AllowMount>,
}

/// One mount of an entry, as the agent reads it.
#[derive(Debug, Deserialize)]
pub struct AllowMount {
    /// The mount's kind (`hostPath`, `csi`, ...).
    pub kind: String,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    read_only: Option<bool>,
    /// The pod volume's name (K8S-7: a `csi` mount names its volume).
    #[serde(default)]
    pub name: Option<String>,
    /// The secret volume a `csi` mount carries (K8S-7).
    #[serde(default)]
    pub secret_volume: Option<String>,
}

/// A secret volume of the allowlist (K8S-7): the secrets it carries, by
/// their names, files and modes, and the namespaces and service accounts
/// that only narrow who receives it (C-K-32). The NRI plugin validates the
/// section whole at load (`internal/allowlist/load.go`); the agent reads it
/// as strictly for its keys: an unknown key, one in another case or twice
/// makes the whole allowlist unreadable, as it does for the plugin, so that a
/// restriction misspelled (`namespace`, `Namespaces`) never reads as none.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretVolumeDef {
    /// Its id, the SecretProviderClass's `secretVolume`.
    pub id: String,
    /// Its secrets.
    pub secrets: Vec<SecretFileDef>,
    /// The namespaces it is restricted to, when any.
    #[serde(default)]
    pub namespaces: Option<Vec<String>>,
    /// The `<namespace>/<name>` service accounts it is restricted to, when any.
    #[serde(default)]
    pub service_accounts: Option<Vec<String>>,
}

/// One secret of a secret volume: its own name, the file it is written to
/// and that file's mode. Read strictly, as [`SecretVolumeDef`].
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretFileDef {
    /// Its name in the service.
    pub name: String,
    /// Its file in the volume.
    pub path: String,
    /// That file's mode.
    pub mode: String,
}

impl Allowlist {
    /// The entries, for the CSI socket's mount check.
    #[must_use]
    pub fn entries(&self) -> &[AllowEntry] {
        &self.containers
    }
}

/// Read an allowlist from its bytes.
///
/// # Errors
///
/// `AllowlistInvalid` past [`MAX_ALLOWLIST_BYTES`], not JSON of that shape,
/// or another `schema`.
pub fn parse_allowlist(bytes: &[u8]) -> Result<Allowlist, PodRefusal> {
    let invalid = |why: String| PodRefusal::new(RefusalKind::AllowlistInvalid, format!("the node's allowlist: {why}"));
    if bytes.len() > MAX_ALLOWLIST_BYTES {
        return Err(invalid(format!("larger than {MAX_ALLOWLIST_BYTES} bytes")));
    }
    let list: Allowlist = serde_json::from_slice(bytes).map_err(|e| invalid(format!("not readable: {e}")))?;
    if list.schema != ALLOWLIST_SCHEMA {
        return Err(invalid(format!("schema {:?} is not {ALLOWLIST_SCHEMA:?}", list.schema)));
    }
    Ok(list)
}

/// The first `limit + 1` bytes of the file at `path`: enough for the reader
/// that follows to refuse a file past its bound, never the whole of a larger
/// one in memory.
fn read_at_most(path: &str, limit: usize) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(u64::try_from(limit).map_or(u64::MAX, |l| l.saturating_add(1)))
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// The largest decision file read: the NRI plugin's `source.MaxSourceBytes`.
pub const MAX_DECISION_BYTES: usize = 4 << 10;

/// The agent's decision as `current.json` carries it (the writer is
/// `k8s_policy::source_document`, the plugin's reader `source.ReadCurrent`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DecisionDocument {
    schema: String,
    kind: String,
    // Read so that a decision without them is refused, as the plugin
    // refuses it; the plugin alone compares epochs.
    #[serde(rename = "epoch")]
    _epoch: i64,
    #[serde(rename = "policy")]
    _policy: String,
    #[serde(rename = "policy_digest")]
    _policy_digest: String,
    allowlist_sha256: Option<String>,
}

/// The allowlist the NRI plugin enforces, which a pod's admission reads too
/// (K8S-5b with K8S-6): `root_path`'s on a node that pins no signer
/// (`decision_dir` `None`); on a node that pins one, the allowlist the
/// agent's decision in `decision_dir` names, the root's only on a decision
/// of kind `root`. Until the merge of K8S-5b, the pod identity read the
/// root's on every node, and judged a pod of a pinned node by an allowlist
/// the plugin no longer enforced.
///
/// # Errors
///
/// `NoAllowlist` while the agent has written no decision, or when the
/// allowlist it selects is absent; `AllowlistInvalid` for a decision that
/// does not read, of another schema or kind, naming a file that is not
/// there or whose bytes do not hash to its name, or an allowlist that does
/// not read.
pub fn applied_allowlist(root_path: &str, decision_dir: Option<&str>) -> Result<Allowlist, PodRefusal> {
    applied_allowlist_with_sha(root_path, decision_dir).map(|(list, _)| list)
}

/// [`applied_allowlist`], with the SHA-256 of the bytes the NRI plugin hashes
/// for the allowlist it enforces (K8S-7): the root's file on a node that pins
/// no signer or under a decision of kind `root`, the signed file otherwise,
/// whose bytes hash to its name. The CSI socket writes it into a secret
/// volume's marker, which the plugin compares with the allowlist it loaded
/// (`internal/source/source.go`: a signed allowlist's `SHA256` is the one the
/// decision names).
///
/// # Errors
///
/// As [`applied_allowlist`].
pub fn applied_allowlist_with_sha(root_path: &str, decision_dir: Option<&str>) -> Result<(Allowlist, [u8; 32]), PodRefusal> {
    let Some(dir) = decision_dir else {
        return load_allowlist_with_sha(root_path);
    };
    let invalid = |why: String| PodRefusal::new(RefusalKind::AllowlistInvalid, format!("the agent's decision: {why}"));
    let current = std::path::Path::new(dir).join(crate::k8s_policy::CURRENT_FILE);
    let bytes = match read_at_most(&current.to_string_lossy(), MAX_DECISION_BYTES) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(PodRefusal::new(
                RefusalKind::NoAllowlist,
                format!(
                    "the node pins a tenant policy key and the agent has not delivered the signed allowlist yet ({}): every pod is refused",
                    current.display()
                ),
            ));
        }
        Err(e) => return Err(invalid(format!("{}: {e}", current.display()))),
    };
    if bytes.len() > MAX_DECISION_BYTES {
        return Err(invalid(format!("larger than {MAX_DECISION_BYTES} bytes")));
    }
    let decision: DecisionDocument =
        serde_json::from_slice(&bytes).map_err(|e| invalid(format!("not readable: {e}")))?;
    if decision.schema != crate::k8s_policy::SOURCE_SCHEMA {
        return Err(invalid(format!("schema {:?} is not {:?}", decision.schema, crate::k8s_policy::SOURCE_SCHEMA)));
    }
    match (decision.kind.as_str(), decision.allowlist_sha256) {
        ("root", None) => load_allowlist_with_sha(root_path),
        ("signed", Some(sha))
            if sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) =>
        {
            use sha2::Digest as _;
            let file = crate::k8s_policy::allowlist_file(std::path::Path::new(dir), &sha);
            let bytes = read_at_most(&file.to_string_lossy(), MAX_ALLOWLIST_BYTES)
                .map_err(|e| invalid(format!("the signed allowlist {}: {e}", file.display())))?;
            let got = crate::k8s_policy::allowlist_sha256(&bytes);
            if got != sha {
                return Err(invalid(format!("the signed allowlist {} hashes to {got}", file.display())));
            }
            parse_allowlist(&bytes).map(|list| (list, sha2::Sha256::digest(&bytes).into()))
        }
        (kind, sha) => Err(invalid(format!("kind {kind:?} with allowlist_sha256 {sha:?}"))),
    }
}

/// Read the allowlist at `path`; an absent file is `NoAllowlist`.
///
/// # Errors
///
/// `NoAllowlist` when there is no file, `AllowlistInvalid` otherwise.
pub fn load_allowlist(path: &str) -> Result<Allowlist, PodRefusal> {
    load_allowlist_with_sha(path).map(|(list, _)| list)
}

/// [`load_allowlist`], with the SHA-256 of the bytes read (K8S-7): the hash
/// of what was parsed, never of JSON written again, so that the NRI plugin,
/// which hashes the same file, finds the same value.
///
/// # Errors
///
/// As [`load_allowlist`].
pub fn load_allowlist_with_sha(path: &str) -> Result<(Allowlist, [u8; 32]), PodRefusal> {
    use sha2::Digest as _;
    match read_at_most(path, MAX_ALLOWLIST_BYTES) {
        Ok(bytes) => parse_allowlist(&bytes).map(|list| (list, sha2::Sha256::digest(&bytes).into())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(PodRefusal::new(
            RefusalKind::NoAllowlist,
            format!("the node carries no allowlist ({path}): every pod is refused"),
        )),
        Err(e) => Err(PodRefusal::new(RefusalKind::AllowlistInvalid, format!("the node's allowlist {path}: {e}"))),
    }
}

/// The entries of `list` naming the container `name` with the image `digest`.
fn entries_of<'a>(list: &'a Allowlist, name: &'a str, digest: &'a str) -> impl Iterator<Item = &'a AllowEntry> + 'a {
    list.containers
        .iter()
        .filter(move |e| e.container_name == name && e.image_digest == digest)
}

/// The pod's image set when the allowlist admits it: every running
/// container's name and digest an entry's, and an entry of the caller's name
/// and digest mounting [`POD_SOCKET_DIR`] as a read-only hostPath. The set is
/// the running digests, sorted, each once.
///
/// # Errors
///
/// `PodNotAllowed` for the first running container no entry names,
/// `SocketNotInAllowlist` when the caller's entries do not mount the socket.
pub fn check_allowlist(list: &Allowlist, facts: &PodFacts) -> Result<Vec<String>, PodRefusal> {
    for (name, digest) in &facts.running {
        if entries_of(list, name, digest).next().is_none() {
            return Err(PodRefusal::new(
                RefusalKind::PodNotAllowed,
                format!("container {name:?} with image {digest} is not in the node's allowlist"),
            ));
        }
    }
    let caller_digest = facts
        .running
        .iter()
        .find(|(name, _)| *name == facts.caller)
        .map(|(_, d)| d.as_str())
        .unwrap_or_default();
    let mounts_socket = entries_of(list, &facts.caller, caller_digest).any(|e| {
        e.mounts
            .iter()
            .any(|m| m.kind == "hostPath" && m.path.as_deref() == Some(POD_SOCKET_DIR) && m.read_only == Some(true))
    });
    if !mounts_socket {
        return Err(PodRefusal::new(
            RefusalKind::SocketNotInAllowlist,
            format!("the calling container's allowlist entry does not mount {POD_SOCKET_DIR} as a read-only hostPath"),
        ));
    }
    let mut images: Vec<String> = facts.running.iter().map(|(_, d)| d.clone()).collect();
    images.sort();
    images.dedup();
    Ok(images)
}

// ---- the cluster ----

const BEGIN_CERTIFICATE: &str = "-----BEGIN CERTIFICATE-----";
const END_CERTIFICATE: &str = "-----END CERTIFICATE-----";

/// The cluster id: `k8s_binding::cluster_id` of the DER of the join secret's
/// FIRST certificate (the cluster CA, `occam.k8s_join`'s format), its base64
/// the PEM's standard alphabet. Only the certificate is read here: the
/// format's other rules are `occam.k8s_join`'s, the one implementation.
///
/// # Errors
///
/// `JoinNotClaimed` when the secret has no `END` line yet (still being
/// written), `JoinInvalid` without a certificate or with one that is not DER.
pub fn cluster_id_from_join(bytes: &[u8]) -> Result<[u8; k8s_binding::CLUSTER_ID_LEN], PodRefusal> {
    let lines = text_lines(bytes, "the join secret")?;
    if !lines.contains(&"END") {
        return Err(PodRefusal::new(RefusalKind::JoinNotClaimed, "the join secret is not complete yet"));
    }
    first_certificate_cluster_id(&lines, "the join secret")
}

/// The cluster id of the cluster CA `k8s_join.py exec-k3s` pinned for the
/// agent's life when k3s started (K8S-2, `/run/occam/k8s-join/cluster-ca.pem`:
/// the join secret's PEM certificates, no `END` line), its first
/// certificate's, as [`cluster_id_from_join`] reads a join secret's.
///
/// # Errors
///
/// `JoinInvalid` without a certificate or with one that is not DER.
pub fn cluster_id_from_pin(bytes: &[u8]) -> Result<[u8; k8s_binding::CLUSTER_ID_LEN], PodRefusal> {
    first_certificate_cluster_id(&text_lines(bytes, "the pinned cluster CA")?, "the pinned cluster CA")
}

/// `bytes` as text lines, at most [`MAX_JOIN_BYTES`].
fn text_lines<'a>(bytes: &'a [u8], what: &str) -> Result<Vec<&'a str>, PodRefusal> {
    let invalid = |why: &str| PodRefusal::new(RefusalKind::JoinInvalid, format!("{what}: {why}"));
    if bytes.len() > MAX_JOIN_BYTES {
        return Err(invalid("larger than 64 KiB"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| invalid("not text"))?;
    Ok(text.split('\n').collect())
}

/// The cluster id of the first PEM certificate of `lines`.
fn first_certificate_cluster_id(lines: &[&str], what: &str) -> Result<[u8; k8s_binding::CLUSTER_ID_LEN], PodRefusal> {
    let invalid = |why: &str| PodRefusal::new(RefusalKind::JoinInvalid, format!("{what}: {why}"));
    let begin = lines.iter().position(|l| *l == BEGIN_CERTIFICATE).ok_or_else(|| invalid("no certificate"))?;
    let end = lines[begin..]
        .iter()
        .position(|l| *l == END_CERTIFICATE)
        .ok_or_else(|| invalid("a certificate without its end line"))?;
    let body: String = lines[begin + 1..begin + end].concat();
    let der = occam_shared::crypto::base64_standard_decode(&body).map_err(|_| invalid("a certificate that is not base64"))?;
    if der.first() != Some(&0x30) {
        return Err(invalid("a certificate that is not DER"));
    }
    Ok(k8s_binding::cluster_id(&der))
}

/// Read the join secret at `path`.
///
/// # Errors
///
/// `JoinNotClaimed` when there is no file yet, else [`cluster_id_from_join`]'s.
pub fn cluster_id_at(path: &str) -> Result<[u8; k8s_binding::CLUSTER_ID_LEN], PodRefusal> {
    match read_at_most(path, MAX_JOIN_BYTES) {
        Ok(bytes) => cluster_id_from_join(&bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(PodRefusal::new(
            RefusalKind::JoinNotClaimed,
            "the join secret has not been claimed yet",
        )),
        Err(e) => Err(PodRefusal::new(RefusalKind::JoinInvalid, format!("the join secret: {e}"))),
    }
}

/// The cluster id a pod's identity names (K8S-2, the review of 2026-10-20):
/// with `pin_path` (`OCCAM_POD_JOIN_PIN`), the CA `k8s_join.py exec-k3s`
/// pinned for the agent's life, the one k3s and the kubelet trust, never a
/// join secret refreshed since with another CA (which k3s refuses at its
/// next start: until then the pod runs in the pinned cluster); without it,
/// the join secret's, as before K8S-2.
///
/// # Errors
///
/// `JoinNotClaimed` when nothing is pinned yet (k3s has not started since
/// the agent started, so no pod of its run exists), `JoinInvalid` for a pin
/// that cannot be read or holds no certificate, else [`cluster_id_at`]'s.
pub fn cluster_id_of_node(join_path: &str, pin_path: Option<&str>) -> Result<[u8; k8s_binding::CLUSTER_ID_LEN], PodRefusal> {
    let Some(pin) = pin_path else {
        return cluster_id_at(join_path);
    };
    match read_at_most(pin, MAX_JOIN_BYTES) {
        Ok(bytes) => cluster_id_from_pin(&bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(PodRefusal::new(
            RefusalKind::JoinNotClaimed,
            "no cluster CA is pinned yet: k3s has not started since the agent started",
        )),
        Err(e) => Err(PodRefusal::new(RefusalKind::JoinInvalid, format!("the pinned cluster CA: {e}"))),
    }
}

// ---- the whole identification ----

/// A pod identified: what the result names and the nonce it carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodIdentity {
    /// What the CRI said of the pod, held to the cgroup.
    pub facts: PodFacts,
    /// The image set bound: the running containers' manifest digests.
    pub images: Vec<String>,
    /// The cluster id.
    pub cluster_id: [u8; k8s_binding::CLUSTER_ID_LEN],
    /// The pod nonce as an EAT carries it: base64url, 43 characters.
    pub eat_nonce: String,
}

/// Everything after the caller's cgroup: the CRI, the allowlist (the one
/// [`applied_allowlist`] selects from `allowlist_path` and `decision_dir`),
/// the cluster id ([`cluster_id_of_node`]: the pin at `join_pin_path` when
/// one is named, else the join secret) and the pod nonce, in that order.
///
/// # Errors
///
/// The first [`PodRefusal`].
pub async fn identify(
    cgroup_text: &str,
    cri: &dyn CriReader,
    allowlist_path: &str,
    decision_dir: Option<&str>,
    join_path: &str,
    join_pin_path: Option<&str>,
    pod_key_spki: &[u8],
) -> Result<PodIdentity, PodRefusal> {
    let container = container_of_cgroup(cgroup_text)?;
    let answer = cri.describe(&container.container_id).await?;
    let facts = check_answer(&container, &answer)?;
    let images = check_allowlist(&applied_allowlist(allowlist_path, decision_dir)?, &facts)?;
    let cluster_id = cluster_id_of_node(join_path, join_pin_path)?;
    let image_refs: Vec<&str> = images.iter().map(String::as_str).collect();
    let nonce = k8s_binding::pod_nonce(
        &cluster_id,
        &k8s_binding::Pod {
            namespace: &facts.namespace,
            uid: &facts.pod_uid,
            key_spki_der: pod_key_spki,
            images: &image_refs,
        },
    )
    .map_err(|e| PodRefusal::new(RefusalKind::BindingRefused, format!("the pod nonce: {e}")))?;
    Ok(PodIdentity {
        facts,
        images,
        cluster_id,
        eat_nonce: occam_shared::crypto::base64url_encode(&nonce),
    })
}

#[cfg(test)]
pub mod test_doubles {
    //! A CRI reader answering from the composed fixtures (K8S-ENG-04: tests only).

    use super::{CriAnswer, CriReader, PodRefusal, RefusalKind};

    /// The fixture answer `deployment/k8s-node/testdata/cri/reader-answer.json`.
    #[must_use]
    pub fn fixture_answer() -> CriAnswer {
        serde_json::from_str(include_str!("../../../deployment/k8s-node/testdata/cri/reader-answer.json"))
            .expect("the fixture is the reader's answer")
    }

    /// Answers `answer` for any container, or refuses as unavailable.
    pub struct FixtureCriReader(pub Option<CriAnswer>);

    #[async_trait::async_trait]
    impl CriReader for FixtureCriReader {
        async fn describe(&self, _container_id: &str) -> Result<CriAnswer, PodRefusal> {
            self.0
                .clone()
                .ok_or_else(|| PodRefusal::new(RefusalKind::CriUnavailable, "the CRI reader: not reached"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_doubles::{fixture_answer, FixtureCriReader};
    use super::*;

    const TESTDATA: &str = "../../deployment/k8s-node/testdata";

    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write as _;
        bytes.iter().fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
    }

    fn identity_vectors() -> serde_json::Value {
        serde_json::from_str(include_str!("../../../deployment/k8s-node/testdata/pod-identity.json"))
            .expect("pod-identity.json")
    }

    fn fixture_key() -> Vec<u8> {
        let hex = identity_vectors()["pod_key_spki_hex"].as_str().expect("a key").to_owned();
        (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex")).collect()
    }

    fn testdata(rel: &str) -> String {
        format!("{}/{TESTDATA}/{rel}", env!("CARGO_MANIFEST_DIR"))
    }

    fn caller() -> CgroupContainer {
        container_of_cgroup(include_str!("../../../deployment/k8s-node/testdata/cgroup/systemd-besteffort.txt"))
            .expect("the fixture cgroup")
    }

    fn running_answer() -> CriAnswer {
        fixture_answer()
    }

    #[test]
    fn the_cgroup_names_the_container_under_both_drivers() {
        let v = identity_vectors();
        let want_uid = v["pod_uid"].as_str().unwrap();
        for (file, text) in [
            ("systemd-besteffort", include_str!("../../../deployment/k8s-node/testdata/cgroup/systemd-besteffort.txt")),
            ("systemd-guaranteed", include_str!("../../../deployment/k8s-node/testdata/cgroup/systemd-guaranteed.txt")),
            ("cgroupfs-burstable", include_str!("../../../deployment/k8s-node/testdata/cgroup/cgroupfs-burstable.txt")),
        ] {
            let got = container_of_cgroup(text).unwrap_or_else(|e| panic!("{file}: {e}"));
            let want = &v["cgroups"][format!("cgroup/{file}.txt")];
            assert_eq!(got.pod_uid, want["pod_uid"].as_str().unwrap(), "{file}");
            assert_eq!(got.pod_uid, want_uid, "{file}");
            assert_eq!(got.container_id, want["container_id"].as_str().unwrap(), "{file}");
        }
    }

    #[test]
    fn a_cgroup_outside_a_pod_container_is_refused() {
        let v = identity_vectors();
        let refused = v["refused_cgroups"].as_array().expect("refused cgroups");
        assert!(refused.len() >= 10, "the fixture holds its refused cgroups");
        for case in refused {
            let text = case["cgroup"].as_str().unwrap();
            let got = container_of_cgroup(text);
            assert_eq!(
                got.as_ref().map_err(|e| e.kind.as_str()),
                Err(case["refusal"].as_str().unwrap()),
                "{text:?}"
            );
        }
    }

    #[test]
    fn fdinfo_gives_the_live_pid_only() {
        assert_eq!(pid_of_fdinfo("pos:\t0\nflags:\t02000002\nmnt_id:\t15\nino:\t1057\nPid:\t1234\nNSpid:\t1234\n"), Some(1234));
        for dead in ["Pid:\t-1\nNSpid:\t-1\n", "Pid:\t0\n", "pos:\t0\nflags:\t02\n", "NSpid:\t1234\n", "Pid:\tabc\n", "Pid:\t4294967296\n"] {
            assert_eq!(pid_of_fdinfo(dead), None, "{dead:?}");
        }
    }

    #[tokio::test]
    async fn the_peer_is_identified_by_its_pidfd() {
        let (a, _b) = tokio::net::UnixStream::pair().expect("a socket pair");
        let pidfd = peer_pidfd(&a).expect("SO_PEERPIDFD (Linux 6.5 or later)");
        assert_eq!(live_pid(&pidfd).expect("a live pid"), std::process::id());
        let cgroup = caller_cgroup(&a).expect("this process's cgroup");
        assert_eq!(cgroup, std::fs::read_to_string("/proc/self/cgroup").expect("own cgroup"));
        assert_eq!(live_cgroup(&pidfd).expect("the live cgroup"), cgroup);
    }

    /// The pid is read again after the cgroup file: a process reaped, or a
    /// pid reused by another process, between the two reads is refused. The
    /// integration test below cannot reach this branch on WSL's 6.6 kernel,
    /// where `SO_PEERPIDFD` on a reaped peer answers `EINVAL`; a newer
    /// kernel (the TD's 6.17) may hand a pidfd for it, whose second read is
    /// this one.
    #[test]
    fn the_pid_is_read_again_after_the_cgroup() {
        let run = |reads: [&str; 2]| {
            let mut reads = reads.into_iter();
            let mut asked = Vec::new();
            let got = cgroup_between_reads(
                || Ok(format!("pos:\t0\nflags:\t02000002\n{}\n", reads.next().expect("two reads at most"))),
                |pid| {
                    asked.push(pid);
                    Ok(format!("0::/cgroup-of-{pid}\n"))
                },
            );
            (got.map_err(|e| e.kind), asked)
        };
        assert_eq!(run(["Pid:\t1234", "Pid:\t1234"]), (Ok("0::/cgroup-of-1234\n".to_owned()), vec![1234]));
        assert_eq!(run(["Pid:\t1234", "Pid:\t5678"]), (Err(RefusalKind::CallerGone), vec![1234]), "a pid that moved");
        assert_eq!(run(["Pid:\t1234", "Pid:\t-1"]), (Err(RefusalKind::CallerGone), vec![1234]), "reaped during the read");
        assert_eq!(run(["Pid:\t-1", "Pid:\t1234"]), (Err(RefusalKind::CallerGone), vec![]), "reaped before");
        let missing = cgroup_between_reads(|| Ok("Pid:\t1234\n".to_owned()), |_| Err(std::io::ErrorKind::NotFound.into()));
        assert_eq!(missing.map_err(|e| e.kind), Err(RefusalKind::CallerGone), "the cgroup file gone");
        let unread = cgroup_between_reads(|| Err(std::io::ErrorKind::PermissionDenied.into()), |_| Ok(String::new()));
        assert_eq!(unread.map_err(|e| e.kind), Err(RefusalKind::CallerUnidentified), "the fdinfo unreadable");
    }

    #[test]
    fn a_caller_that_exited_is_refused() {
        let dir = std::env::temp_dir().join(format!("occam-k8s6-gone-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a directory");
        let path = dir.join("s.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
        let status = std::process::Command::new("python3")
            .args(["-I", "-c", "import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])"])
            .arg(&path)
            .status()
            .expect("python3 runs");
        assert!(status.success());
        let (stream, _) = listener.accept().expect("the connection the child left");
        let got = caller_cgroup(&stream).map_err(|e| e.kind);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            matches!(got, Err(RefusalKind::CallerGone | RefusalKind::CallerUnidentified)),
            "{got:?}"
        );
    }

    /// One change to the fixture answer.
    type Alteration = Box<dyn Fn(&mut CriAnswer)>;

    #[test]
    fn the_cri_answer_must_agree_with_the_cgroup() {
        let cg = caller();
        assert!(check_answer(&cg, &running_answer()).is_ok());
        let caller_id = cg.container_id.clone();
        let cases: Vec<(&str, Alteration)> = vec![
            ("another version", Box::new(|a| a.version = 2)),
            ("another container", Box::new(|a| a.container_id = "0".repeat(64))),
            ("another sandbox uid", Box::new(|a| {
                // Every container relabelled too: only the cgroup can tell.
                let other = "11111111-2222-3333-4444-555555555555";
                a.sandbox.uid = other.into();
                a.containers.iter_mut().for_each(|c| c.pod_uid = other.into());
            })),
            ("the sandbox not ready", Box::new(|a| a.sandbox.state = "SANDBOX_NOTREADY".into())),
            ("no namespace", Box::new(|a| a.sandbox.namespace = String::new())),
            ("the caller missing", Box::new({
                let id = caller_id.clone();
                move |a| a.containers.retain(|c| c.id != id)
            })),
            ("the caller exited", Box::new({
                let id = caller_id;
                move |a| a.containers.iter_mut().filter(|c| c.id == id).for_each(|c| c.state = "CONTAINER_EXITED".into())
            })),
            ("a container of another pod", Box::new(|a| a.containers[0].pod_uid = "11111111-2222-3333-4444-555555555555".into())),
        ];
        for (name, alter) in cases {
            let mut a = running_answer();
            alter(&mut a);
            let got = check_answer(&cg, &a).map(|_| ()).map_err(|e| e.kind);
            assert_eq!(got, Err(RefusalKind::CriDisagrees), "{name}");
        }
    }

    #[test]
    fn the_image_set_is_the_running_containers_manifest_digests() {
        let facts = check_answer(&caller(), &running_answer()).expect("the fixture pod");
        let list = load_allowlist(&testdata("allowlist-pod.json")).expect("the fixture allowlist");
        let images = check_allowlist(&list, &facts).expect("admitted");
        let want: Vec<String> = identity_vectors()["images"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(images, want);
        assert_eq!(facts.running.len(), 3, "three running containers, the exited init container left out");
        assert!(!facts.running.iter().any(|(n, _)| n == "init-weights"));
    }

    #[test]
    fn an_image_without_a_manifest_digest_is_refused() {
        for case in identity_vectors()["image_refs"].as_array().unwrap() {
            let r = case["image_ref"].as_str().unwrap();
            assert_eq!(manifest_digest(r), case["manifest_digest"].as_str(), "{r}");
        }
        let mut a = running_answer();
        let id = caller().container_id;
        for c in a.containers.iter_mut().filter(|c| c.id == id) {
            c.image_ref = Some(format!("sha256:{}", "c3".repeat(32)));
        }
        let got = check_answer(&caller(), &a).map(|_| ()).map_err(|e| e.kind);
        assert_eq!(got, Err(RefusalKind::NoManifestDigest));
    }

    fn allow(json: &str) -> Allowlist {
        parse_allowlist(json.as_bytes()).expect("an allowlist")
    }

    fn entry(name: &str, digest: &str, socket: Option<bool>) -> serde_json::Value {
        let mut mounts = vec![serde_json::json!({"destination": "/tmp", "kind": "emptyDir", "name": "t", "read_only": false})];
        if let Some(ro) = socket {
            mounts.push(serde_json::json!({"destination": POD_SOCKET_DIR, "kind": "hostPath", "path": POD_SOCKET_DIR, "read_only": ro}));
        }
        serde_json::json!({"id": name, "container_name": name, "image_digest": digest, "mounts": mounts})
    }

    #[test]
    fn a_pod_outside_the_allowlist_is_refused() {
        let facts = check_answer(&caller(), &running_answer()).expect("the fixture pod");
        let (a1, b2) = (format!("sha256:{}", "a1".repeat(32)), format!("sha256:{}", "b2".repeat(32)));
        let doc = |entries: Vec<serde_json::Value>| {
            serde_json::json!({"schema": ALLOWLIST_SCHEMA, "containers": entries}).to_string()
        };
        let full = || vec![entry("app", &a1, Some(true)), entry("sidecar", &b2, None), entry("metrics", &b2, None)];
        assert!(check_allowlist(&allow(&doc(full())), &facts).is_ok());
        let kind = |entries: Vec<serde_json::Value>| check_allowlist(&allow(&doc(entries)), &facts).map(|_| ()).map_err(|e| e.kind);
        let mut no_metrics = full();
        no_metrics.pop();
        assert_eq!(kind(no_metrics), Err(RefusalKind::PodNotAllowed), "a container name not listed");
        let mut wrong_digest = full();
        wrong_digest[1] = entry("sidecar", &a1, None);
        assert_eq!(kind(wrong_digest), Err(RefusalKind::PodNotAllowed), "a digest not listed");
        let mut upper = full();
        upper[2] = entry("METRICS", &b2, None);
        assert_eq!(kind(upper), Err(RefusalKind::PodNotAllowed), "a name compared exactly");
        let mut writable = full();
        writable[0] = entry("app", &a1, Some(false));
        assert_eq!(kind(writable), Err(RefusalKind::SocketNotInAllowlist), "the socket mounted writable");
        let mut absent = full();
        absent[0] = entry("app", &a1, None);
        assert_eq!(kind(absent), Err(RefusalKind::SocketNotInAllowlist), "the socket not mounted");
        let mut elsewhere = full();
        elsewhere[0]["mounts"].as_array_mut().unwrap().retain(|m| m["kind"] != "hostPath");
        elsewhere[0]["mounts"].as_array_mut().unwrap().push(serde_json::json!({
            "destination": POD_SOCKET_DIR, "kind": "hostPath", "path": "/run/elsewhere", "read_only": true
        }));
        assert_eq!(kind(elsewhere), Err(RefusalKind::SocketNotInAllowlist), "a read-only hostPath to another path");
        let c3 = format!("sha256:{}", "c3".repeat(32));
        let mut other_digest = full();
        other_digest[0] = entry("app", &a1, None);
        let mut with_socket = entry("app", &c3, Some(true));
        with_socket["id"] = serde_json::json!("app-next");
        other_digest.push(with_socket);
        assert_eq!(
            kind(other_digest),
            Err(RefusalKind::SocketNotInAllowlist),
            "the socket mounted by an entry of the caller's name and another digest"
        );
        assert_eq!(
            load_allowlist(&testdata("no-such-allowlist.json")).map(|_| ()).map_err(|e| e.kind),
            Err(RefusalKind::NoAllowlist)
        );
        let at_most = |len: usize| {
            let mut padded = doc(full()).into_bytes();
            assert!(padded.len() < len);
            padded.resize(len, b' ');
            parse_allowlist(&padded).map(|_| ()).map_err(|e| e.kind)
        };
        assert_eq!(at_most(MAX_ALLOWLIST_BYTES), Ok(()), "an allowlist of exactly 1 MiB is read");
        assert_eq!(
            at_most(MAX_ALLOWLIST_BYTES + 1),
            Err(RefusalKind::AllowlistInvalid),
            "an allowlist past 1 MiB is refused, valid JSON or not"
        );
        for bad in [r#"{"schema": "occam-k8s-allowlist/v2", "containers": []}"#, "not json", r#"{"schema": "occam-k8s-allowlist/v1"}"#] {
            assert_eq!(parse_allowlist(bad.as_bytes()).map(|_| ()).map_err(|e| e.kind), Err(RefusalKind::AllowlistInvalid), "{bad}");
        }
    }

    #[test]
    fn the_agent_reads_the_allowlist_nri_reads() {
        for doc in [
            include_str!("../../occam-nri/testdata/allowlist-valid.json"),
            include_str!("../../../deployment/k8s-node/testdata/allowlist-pod.json"),
        ] {
            parse_allowlist(doc.as_bytes()).expect("the NRI plugin's allowlist reads here too");
        }
        let go = include_str!("../../occam-nri/internal/allowlist/allowlist.go");
        assert!(
            go.contains(&format!("const DefaultPath = \"{DEFAULT_ALLOWLIST_PATH}\"")),
            "the agent and the NRI plugin read one file"
        );
        assert!(go.contains(&format!("const Schema = \"{ALLOWLIST_SCHEMA}\"")));
    }

    /// A pod of a node that pins a tenant policy key is judged by the
    /// allowlist the NRI plugin enforces (K8S-5b with K8S-6): the one the
    /// agent's decision names, written by the agent's own writer
    /// (`k8s_policy::write_decision`), never the root's on its own. The
    /// finding of the lot's fourth verification (2026-10-18): the pod
    /// identity read the root's on every node.
    #[test]
    fn a_pinned_node_judges_a_pod_by_the_allowlist_the_plugin_enforces() {
        use crate::k8s_policy::{write_decision, Decision, CURRENT_FILE};
        let dir = std::env::temp_dir().join(format!("occam-k8s5b-pod-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a directory");
        let decisions = dir.join("k8s-policy");
        let d = decisions.to_string_lossy().into_owned();
        let facts = check_answer(&caller(), &running_answer()).expect("the fixture pod");
        let admits = std::fs::read(testdata("allowlist-pod.json")).expect("the fixture allowlist");
        // A root allowlist that refuses the pod: every digest changed.
        let refusing: String = String::from_utf8(admits.clone()).unwrap().replace("sha256:", "sha256:0");
        let refusing_root = dir.join("root.json");
        std::fs::write(&refusing_root, refusing.as_bytes()).expect("written");
        let refusing_root = refusing_root.to_string_lossy().into_owned();
        let admitting_root = testdata("allowlist-pod.json");
        let judge = |root: &str, dir: Option<&str>| {
            applied_allowlist(root, dir).and_then(|l| check_allowlist(&l, &facts)).map(|_| ()).map_err(|e| e.kind)
        };

        // Not pinned: the root's, as before K8S-5b.
        assert_eq!(judge(&admitting_root, None), Ok(()));
        assert_eq!(judge(&refusing_root, None), Err(RefusalKind::PodNotAllowed));
        // Pinned, no decision yet: every pod refused, the root's admitting or not.
        assert_eq!(judge(&admitting_root, Some(&d)), Err(RefusalKind::NoAllowlist));
        // A signed decision that admits the pod, over a root that refuses it.
        let signed = |epoch: i64, allowlist: Vec<u8>| Decision::Signed {
            epoch,
            policy: "image-0123456789ab".into(),
            policy_digest: [0xab; 32],
            allowlist,
        };
        write_decision(&decisions, &signed(4, admits.clone())).expect("written");
        assert_eq!(judge(&refusing_root, Some(&d)), Ok(()), "the signed allowlist, not the root's");
        // A signed decision that refuses the pod, over a root that admits it.
        write_decision(&decisions, &signed(5, refusing.clone().into_bytes())).expect("written");
        assert_eq!(judge(&admitting_root, Some(&d)), Err(RefusalKind::PodNotAllowed), "the root's used over the signed one");
        // A root decision: the root's, by the agent's decision.
        let root = Decision::Root { epoch: 6, policy: "image-0123456789ab".into(), policy_digest: [0xab; 32] };
        write_decision(&decisions, &root).expect("written");
        assert_eq!(judge(&admitting_root, Some(&d)), Ok(()));
        assert_eq!(judge(&refusing_root, Some(&d)), Err(RefusalKind::PodNotAllowed));
        // A signed file whose bytes do not hash to its name.
        write_decision(&decisions, &signed(7, admits.clone())).expect("written");
        let file = crate::k8s_policy::allowlist_file(&decisions, &crate::k8s_policy::allowlist_sha256(&admits));
        std::fs::write(&file, refusing.as_bytes()).expect("altered");
        assert_eq!(judge(&admitting_root, Some(&d)), Err(RefusalKind::AllowlistInvalid), "bytes not held to their name");
        std::fs::remove_file(&file).expect("removed");
        assert_eq!(judge(&admitting_root, Some(&d)), Err(RefusalKind::AllowlistInvalid), "a decision naming a file not there");
        // A decision that does not read as the agent's.
        for bad in [
            "{}",
            r#"{"schema":"occam-k8s-allowlist-source/v2","kind":"root","epoch":1,"policy":"p","policy_digest":"ab","allowlist_sha256":null}"#,
            r#"{"schema":"occam-k8s-allowlist-source/v1","kind":"root","epoch":1,"policy":"p","policy_digest":"ab","allowlist_sha256":null,"extra":1}"#,
            r#"{"schema":"occam-k8s-allowlist-source/v1","kind":"signed","epoch":1,"policy":"p","policy_digest":"ab","allowlist_sha256":null}"#,
            r#"{"schema":"occam-k8s-allowlist-source/v1","kind":"signed","epoch":1,"policy":"p","policy_digest":"ab","allowlist_sha256":"../etc/x"}"#,
            r#"{"schema":"occam-k8s-allowlist-source/v1","kind":"other","epoch":1,"policy":"p","policy_digest":"ab","allowlist_sha256":null}"#,
        ] {
            std::fs::write(decisions.join(CURRENT_FILE), bad).expect("written");
            assert_eq!(judge(&admitting_root, Some(&d)), Err(RefusalKind::AllowlistInvalid), "{bad}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_cluster_id_is_the_join_secrets_first_certificate() {
        let join = include_bytes!("../../../deployment/k8s-node/testdata/join/two-certs.join");
        let got = cluster_id_from_join(join).expect("a join secret");
        let want = identity_vectors()["cluster_id"].as_str().unwrap().to_owned();
        assert_eq!(hex(&got), want);
        let text = std::str::from_utf8(join).unwrap();
        let without = text.split("-----BEGIN CERTIFICATE-----").next().unwrap().to_owned() + "END\n";
        assert_eq!(cluster_id_from_join(without.as_bytes()).map_err(|e| e.kind), Err(RefusalKind::JoinInvalid));
        let padded = |len: usize| {
            let mut bytes = join.to_vec();
            assert!(bytes.len() < len);
            bytes.resize(len, b'\n');
            cluster_id_from_join(&bytes).map(|id| hex(&id)).map_err(|e| e.kind)
        };
        assert_eq!(padded(MAX_JOIN_BYTES), Ok(want), "a join secret of exactly 64 KiB is read");
        assert_eq!(padded(MAX_JOIN_BYTES + 1), Err(RefusalKind::JoinInvalid), "a join secret past 64 KiB is refused");
        let one = |der: &[u8]| {
            let pem = format!(
                "{BEGIN_CERTIFICATE}\n{}\n{END_CERTIFICATE}\nEND\n",
                occam_shared::crypto::base64_standard_encode(der)
            );
            cluster_id_from_join(pem.as_bytes()).map(|id| hex(&id)).map_err(|e| e.kind)
        };
        assert_eq!(one(&[0x30_u8, 0x00][..]), Ok(hex(&k8s_binding::cluster_id(&[0x30, 0x00]))), "a DER SEQUENCE is read");
        assert_eq!(one(&b"ABCD"[..]), Err(RefusalKind::JoinInvalid), "a certificate whose bytes are not DER is refused");
        let incomplete = text.trim_end_matches("END\n");
        assert_eq!(cluster_id_from_join(incomplete.as_bytes()).map_err(|e| e.kind), Err(RefusalKind::JoinNotClaimed));
        assert_eq!(
            cluster_id_at(&testdata("join/none.join")).map_err(|e| e.kind),
            Err(RefusalKind::JoinNotClaimed)
        );
    }

    /// K8S-2 (the review of 2026-10-20): once k3s has started, a pod's
    /// cluster id is the pinned CA's, not a refreshed join secret's; nothing
    /// pinned yet is a 503 (no pod of this agent's run exists); without a
    /// pin path, the join secret's, as before.
    #[test]
    fn the_cluster_id_comes_from_the_pin_once_k3s_started() {
        let join = testdata("join/two-certs.join");
        let from_join = hex(&cluster_id_at(&join).expect("the join secret"));
        assert_eq!(
            cluster_id_of_node(&join, None).map(|id| hex(&id)).map_err(|e| e.kind),
            Ok(from_join.clone()),
            "no pin path: the join secret's"
        );
        let dir = std::env::temp_dir().join(format!("occam-k8s2-pin-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a directory");
        let pin = dir.join("cluster-ca.pem").to_string_lossy().into_owned();
        let _ = std::fs::remove_file(&pin);
        let none = cluster_id_of_node(&join, Some(&pin)).map_err(|e| e.kind);
        assert_eq!(none, Err(RefusalKind::JoinNotClaimed), "nothing pinned read as the join secret");
        assert_eq!(RefusalKind::JoinNotClaimed.status(), 503);
        let other_der = [0x30_u8, 0x03, 0x02, 0x01, 0x07];
        let other = format!(
            "{BEGIN_CERTIFICATE}\n{}\n{END_CERTIFICATE}\n",
            occam_shared::crypto::base64_standard_encode(&other_der)
        );
        std::fs::write(&pin, &other).expect("the pin");
        let got = cluster_id_of_node(&join, Some(&pin)).map(|id| hex(&id)).map_err(|e| e.kind);
        assert_eq!(got, Ok(hex(&k8s_binding::cluster_id(&other_der))), "the refreshed join secret's CA taken");
        assert_ne!(got, Ok(from_join));
        std::fs::write(&pin, "not a certificate\n").expect("the pin");
        assert_eq!(cluster_id_of_node(&join, Some(&pin)).map_err(|e| e.kind), Err(RefusalKind::JoinInvalid));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `identify` names the pinned cluster when a pin path is given (K8S-2):
    /// the fixture pod's nonce under another cluster than the join secret's.
    #[tokio::test]
    async fn the_pin_is_where_identify_reads_the_cluster() {
        let key = fixture_key();
        let dir = std::env::temp_dir().join(format!("occam-k8s2-identify-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a directory");
        let pin = dir.join("cluster-ca.pem");
        let other_der = [0x30_u8, 0x03, 0x02, 0x01, 0x07];
        std::fs::write(
            &pin,
            format!("{BEGIN_CERTIFICATE}\n{}\n{END_CERTIFICATE}\n", occam_shared::crypto::base64_standard_encode(&other_der)),
        )
        .expect("the pin");
        let got = identify(
            include_str!("../../../deployment/k8s-node/testdata/cgroup/systemd-besteffort.txt"),
            &FixtureCriReader(Some(fixture_answer())),
            &testdata("allowlist-pod.json"),
            None,
            &testdata("join/two-certs.join"),
            Some(&pin.to_string_lossy()),
            &key,
        )
        .await
        .expect("the fixture pod is identified");
        assert_eq!(got.cluster_id, k8s_binding::cluster_id(&other_der), "the join secret's cluster named");
        assert_ne!(got.eat_nonce, identity_vectors()["eat_nonce"].as_str().unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn the_pod_nonce_is_the_vectors() {
        let v = identity_vectors();
        let key = fixture_key();
        let got = identify(
            include_str!("../../../deployment/k8s-node/testdata/cgroup/systemd-besteffort.txt"),
            &FixtureCriReader(Some(fixture_answer())),
            &testdata("allowlist-pod.json"),
            None,
            &testdata("join/two-certs.join"),
            None,
            &key,
        )
        .await
        .expect("the fixture pod is identified");
        assert_eq!(got.eat_nonce, v["eat_nonce"].as_str().unwrap());
        assert_eq!(got.eat_nonce.len(), k8s_binding::EAT_NONCE_CHARS);
        assert!(occam_shared::relying_party_nonce::check(&got.eat_nonce).is_ok());
        assert_eq!(got.facts.namespace, v["namespace"].as_str().unwrap());
        assert_eq!(got.facts.pod_uid, v["pod_uid"].as_str().unwrap());
        assert_eq!(got.facts.pod_name, v["pod_name"].as_str().unwrap());
        let images: Vec<&str> = got.images.iter().map(String::as_str).collect();
        let direct = k8s_binding::pod_nonce(
            &got.cluster_id,
            &k8s_binding::Pod { namespace: &got.facts.namespace, uid: &got.facts.pod_uid, key_spki_der: &key, images: &images },
        )
        .expect("the binding");
        assert_eq!(occam_shared::crypto::base64url_encode(&direct), got.eat_nonce);
        let refused = identify(
            include_str!("../../../deployment/k8s-node/testdata/cgroup/systemd-besteffort.txt"),
            &FixtureCriReader(None),
            &testdata("allowlist-pod.json"),
            None,
            &testdata("join/two-certs.join"),
            None,
            &key,
        )
        .await;
        assert_eq!(refused.map(|_| ()).map_err(|e| e.kind), Err(RefusalKind::CriUnavailable));
    }

    fn serve_once(answer: Vec<u8>, delay: Duration) -> (String, tokio::task::JoinHandle<Vec<u8>>) {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "occam-k8s6-cri-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a directory");
        let path = dir.join("cri.sock").to_string_lossy().into_owned();
        let listener = tokio::net::UnixListener::bind(&path).expect("bind");
        let handle = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.expect("accept");
            let mut request = Vec::new();
            let _ = s.read_to_end(&mut request).await;
            tokio::time::sleep(delay).await;
            let _ = s.write_all(&answer).await;
            request
        });
        (path, handle)
    }

    #[tokio::test]
    async fn the_cri_reader_client_is_bounded() {
        let good = serde_json::to_vec(&serde_json::json!({
            "version": 1, "container_id": "x", "containers": [],
            "sandbox": {"id": "s", "state": "SANDBOX_READY", "namespace": "n", "name": "p", "uid": "u"}
        }))
        .unwrap();
        let (path, h) = serve_once(good.clone(), Duration::ZERO);
        let got = SocketCriReader::new(path).describe(&"ab".repeat(32)).await.expect("an answer");
        assert_eq!(got.sandbox.namespace, "n");
        let request = h.await.expect("the server");
        assert_eq!(request, format!("{{\"container_id\":\"{}\"}}\n", "ab".repeat(32)).into_bytes());
        let mut huge = good.clone();
        huge.extend(std::iter::repeat_n(b' ', MAX_CRI_ANSWER_BYTES));
        let mut unknown: serde_json::Value = serde_json::from_slice(&good).unwrap();
        unknown["extra"] = serde_json::json!(1);
        for (name, answer) in [
            ("over 64 KiB", huge),
            ("not JSON", b"not json".to_vec()),
            ("an unknown key", serde_json::to_vec(&unknown).unwrap()),
            ("an error answer", br#"{"version": 1, "error": "crictl failed"}"#.to_vec()),
        ] {
            let (path, _h) = serve_once(answer, Duration::ZERO);
            let got = SocketCriReader::new(path).describe("x").await.map(|_| ()).map_err(|e| e.kind);
            assert_eq!(got, Err(RefusalKind::CriUnavailable), "{name}");
        }
        let got = SocketCriReader::new(testdata("no-such.sock")).describe("x").await.map(|_| ()).map_err(|e| e.kind);
        assert_eq!(got, Err(RefusalKind::CriUnavailable), "no reader");
    }

    /// A reader that answers nothing is given up on at its deadline, which
    /// is [`CRI_TIMEOUT`] in production (`SocketCriReader::new`), shorter here
    /// on a real clock: the paused clock advanced to the client's deadline
    /// before the reader's sleep was even registered, whatever the deadline.
    #[tokio::test]
    async fn a_silent_cri_reader_is_unavailable_after_its_deadline() {
        assert_eq!(SocketCriReader::new(String::new()).timeout, Duration::from_secs(9));
        let (path, _h) = serve_once(Vec::new(), Duration::from_secs(3));
        let started = std::time::Instant::now();
        let reader = SocketCriReader { path, timeout: Duration::from_millis(300) };
        let got = reader.describe("x").await.map(|_| ()).map_err(|e| (e.kind, e.detail));
        assert_eq!(
            got,
            Err((RefusalKind::CriUnavailable, "the CRI reader: no answer within 300 ms".to_owned()))
        );
        assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
    }

    #[test]
    fn each_refusal_has_its_code_and_status() {
        let all = [
            (RefusalKind::CallerUnidentified, "caller_unidentified", 403),
            (RefusalKind::CallerGone, "caller_gone", 403),
            (RefusalKind::NotAPodContainer, "not_a_pod_container", 403),
            (RefusalKind::CriUnavailable, "cri_unavailable", 503),
            (RefusalKind::CriDisagrees, "cri_disagrees", 403),
            (RefusalKind::NoManifestDigest, "no_manifest_digest", 403),
            (RefusalKind::NoAllowlist, "no_allowlist", 403),
            (RefusalKind::AllowlistInvalid, "allowlist_invalid", 500),
            (RefusalKind::PodNotAllowed, "pod_not_allowed", 403),
            (RefusalKind::SocketNotInAllowlist, "socket_not_in_allowlist", 403),
            (RefusalKind::JoinNotClaimed, "join_not_claimed", 503),
            (RefusalKind::JoinInvalid, "join_invalid", 500),
            (RefusalKind::BindingRefused, "binding_refused", 403),
        ];
        for (kind, code, status) in all {
            assert_eq!((kind.as_str(), kind.status()), (code, status));
        }
    }
}
