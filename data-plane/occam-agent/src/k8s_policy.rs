//! The signed Kubernetes allowlist, handed to a node's NRI plugin (lot K8S-5b).
//!
//! A confidential Kubernetes node admits only the containers an allowlist
//! describes (`data-plane/occam-nri`). In v1 that allowlist is the node's
//! measured root's; since K8S-5b the tenant may sign one into the policy that
//! governs the node's image (`occam_shared::policy_set`, trailer `0xFE 0x06`,
//! Q-K-04). This task reads it and hands it to the plugin:
//!
//! 1. it asks `GET /v1/policy-set` ([`occam_shared::policy_set_wire`]) every
//!    heartbeat interval, over the agent's mTLS;
//! 2. it trusts nothing the service serves ([`decide`]): the set's tenant is
//!    the node's, its key is the one the node pins by its RFC 7638 thumbprint
//!    in its measured root (`OCCAM_K8S_POLICY_SIGNER` of
//!    `/etc/occam-k8s/k8s-policy.env`), the tenant's signature verifies over
//!    the parts with [`occam_shared::policy_set::verify_set`], the epoch is
//!    not below the node's own floor (the measured `OCCAM_K8S_POLICY_MIN_EPOCH`
//!    and the highest epoch seen since this agent started, the shared
//!    [`EpochFloor`], K8S-POL-05), and the policy is chosen by the NAME the
//!    node's measured identity gives (`OCCAM_NODE_ID` `occam-image-<id>[-...]`
//!    is governed by `image-<id>`), never by what the service says;
//! 3. it writes the decision where the plugin reads it, `/run/occam/k8s-policy`
//!    (the agent's `RuntimeDirectory`, a tmpfs inside the TEE, gone when the
//!    agent stops): the allowlist's bytes as `allowlist-<sha256>.json`, FIRST,
//!    then `current.json` (`occam-k8s-allowlist-source/v1`), each by a rename,
//!    so that the plugin never reads a `current.json` naming a file not there.
//!
//! A policy without a signed allowlist is the agent's explicit decision that
//! the root's allowlist applies (`"kind":"root"`): the plugin never falls back
//! to the root's on its own while a signer is pinned. A refusal keeps the
//! decision written before it (the newest that verified) and is logged once
//! per reason; a node that pins a signer and has never had a decision refuses
//! every container (the plugin's rule).
//!
//! What it does not do: it judges no container (the plugin does), and the
//! first load of a boot may be an older set the tenant signed, at an epoch not
//! below the measured minimum, served by an operator between the node and the
//! control plane - until a newer one reaches it. Each boot is a new node
//! (K8S-REV-03); the measured minimum is to be set to the epoch in force when
//! the image is built.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use occam_shared::k8s_allowlist;
use occam_shared::policy_set::{policy_digest, verify_set, EpochFloor, PolicySetError};
use occam_shared::policy_set_store::key_thumbprint;
use occam_shared::policy_set_wire::{SignedSetWire, WireError, AGENT_PATH, MAX_WIRE_BYTES};
use uuid::Uuid;

/// The thumbprint of the tenant key the node pins, from its measured root.
pub const SIGNER_ENV: &str = "OCCAM_K8S_POLICY_SIGNER";

/// The lowest epoch the node accepts, from its measured root.
pub const MIN_EPOCH_ENV: &str = "OCCAM_K8S_POLICY_MIN_EPOCH";

/// Where the decision is written: the plugin's `source.DefaultDir`.
pub const OUT_DIR: &str = "/run/occam/k8s-policy";

/// The file that names the decision: the plugin's `source.CurrentFile`.
pub const CURRENT_FILE: &str = "current.json";

/// The schema of [`CURRENT_FILE`]: the plugin's `source.SourceSchema`.
pub const SOURCE_SCHEMA: &str = "occam-k8s-allowlist-source/v1";

/// An image's node id: `occam-image-<12 lowercase hex>` (the builder's
/// `node_id`), with `-<instance>` since each VM is its own node
/// (`image-init.sh`).
pub const NODE_PREFIX: &str = "occam-image-";

/// The policy that governs an image: `image-<id>` (`occam.image.policy_name`).
pub const POLICY_PREFIX: &str = "image-";

/// How many signed allowlist files are kept beside the current one.
pub const KEEP: usize = 8;

/// What the node pins and where it asks, from its measured configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct K8sPolicyConfig {
    /// The RFC 7638 thumbprint of the tenant's policy key.
    pub signer: String,
    /// The lowest epoch accepted.
    pub min_epoch: i64,
    /// The policy that governs this node: `image-<id>`.
    pub policy: String,
    /// The node's tenant.
    pub tenant_id: Uuid,
    /// The control plane.
    pub cp_endpoint: String,
    /// Where the decision is written.
    pub out_dir: PathBuf,
    /// How often the set is asked for.
    pub refresh: Duration,
}

/// The policy an image's node id is governed by, or `None` for a node id that
/// is not an image's.
#[must_use]
pub fn image_policy_name(node_id: &str) -> Option<String> {
    let rest = node_id.strip_prefix(NODE_PREFIX)?;
    let (id, instance) = rest.split_at_checked(12)?;
    if !id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    match instance.strip_prefix('-') {
        None if instance.is_empty() => {}
        Some(i) if !i.is_empty() && i.bytes().all(|b| b.is_ascii_alphanumeric()) => {}
        _ => return None,
    }
    Some(format!("{POLICY_PREFIX}{id}"))
}

/// Whether the node pins a signer: `OCCAM_K8S_POLICY_SIGNER` set and not
/// empty, the one rule [`config_from`] and the pod socket's choice of
/// allowlist (`pod_identity::applied_allowlist`) read, so that the pod
/// identity judges a pod by the allowlist the NRI plugin enforces.
#[must_use]
pub fn signer_pinned(env: impl Fn(&str) -> Option<String>) -> bool {
    env(SIGNER_ENV).is_some_and(|s| !s.is_empty())
}

/// The node's configuration, read through `env`: `None` for a node that pins
/// no signer (`OCCAM_K8S_POLICY_SIGNER` absent or empty: the root's allowlist
/// alone, as before K8S-5b).
///
/// # Errors
///
/// A text naming what is wrong: a signer that is not a thumbprint (43
/// base64url characters), a minimum epoch that is not an integer of at least
/// 0, no tenant, a node id that is not an image's.
pub fn config_from(
    env: impl Fn(&str) -> Option<String>,
    node_id: &str,
    tenant: Option<Uuid>,
    cp_endpoint: &str,
    heartbeat_secs: u64,
) -> Result<Option<K8sPolicyConfig>, String> {
    if !signer_pinned(&env) {
        return Ok(None);
    }
    let signer = env(SIGNER_ENV).unwrap_or_default();
    if signer.len() != 43 || !signer.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err(format!("{SIGNER_ENV} is not an RFC 7638 thumbprint (43 base64url characters)"));
    }
    let min_epoch = match env(MIN_EPOCH_ENV).as_deref() {
        None | Some("") => 0,
        Some(v) => v
            .parse::<i64>()
            .ok()
            .filter(|e| *e >= 0)
            .ok_or_else(|| format!("{MIN_EPOCH_ENV} {v:?} is not an integer of at least 0"))?,
    };
    let tenant_id = tenant.ok_or_else(|| format!("{SIGNER_ENV} is set and the agent has no tenant"))?;
    let policy = image_policy_name(node_id)
        .ok_or_else(|| format!("{SIGNER_ENV} is set and node id {node_id:?} is not an image's"))?;
    Ok(Some(K8sPolicyConfig {
        signer,
        min_epoch,
        policy,
        tenant_id,
        cp_endpoint: cp_endpoint.to_owned(),
        out_dir: PathBuf::from(OUT_DIR),
        refresh: Duration::from_secs(heartbeat_secs.max(1)),
    }))
}

/// What the node decided, from a set that verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// The policy carries a signed allowlist: the plugin loads it.
    Signed {
        /// The set's epoch.
        epoch: i64,
        /// The policy's name.
        policy: String,
        /// The policy's digest (`policy_set::policy_digest`).
        policy_digest: [u8; 32],
        /// The allowlist's bytes.
        allowlist: Vec<u8>,
    },
    /// The policy carries none: the root's allowlist applies, by this decision.
    Root {
        /// The set's epoch.
        epoch: i64,
        /// The policy's name.
        policy: String,
        /// The policy's digest.
        policy_digest: [u8; 32],
    },
}

/// Why a served set was not used. Each names what to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The answer cannot be read.
    Wire(WireError),
    /// The set is another tenant's.
    OtherTenant,
    /// The set's key is not the one the node pins.
    UnpinnedSigner {
        /// The served key's thumbprint, when it has one.
        got: Option<String>,
    },
    /// The signature does not verify over the set.
    Signature(PolicySetError),
    /// The epoch is below the node's floor.
    Rollback {
        /// The floor.
        floor: i64,
        /// The epoch offered.
        offered: i64,
    },
    /// No policy of the node's name.
    NoPolicy(String),
    /// The node's policy is retired.
    Retired(String),
    /// The signed allowlist is not one.
    Allowlist(String),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Wire(e) => write!(f, "{e}"),
            Self::OtherTenant => f.write_str("the signed policy set served is another tenant's"),
            Self::UnpinnedSigner { got } => write!(
                f,
                "the signed policy set served is signed by key {}, not the key this node pins: \
                 sign the set with the tenant key the image was built for",
                got.as_deref().unwrap_or("(not a P-256 point)")
            ),
            Self::Signature(e) => write!(f, "the signed policy set served does not verify: {e}"),
            Self::Rollback { floor, offered } => write!(
                f,
                "the signed policy set served is at epoch {offered}, below {floor}, the lowest this \
                 node accepts: an older set is being replayed"
            ),
            Self::NoPolicy(name) => write!(
                f,
                "the signed policy set holds no policy {name:?}: register the image's policy and sign the set"
            ),
            Self::Retired(name) => write!(f, "policy {name:?} is retired: it admits nothing"),
            Self::Allowlist(reason) => write!(f, "the signed allowlist cannot be loaded: {reason}"),
        }
    }
}

/// Decide what the node runs under, from a served set, trusting none of it.
///
/// # Errors
///
/// [`Refusal`], in this order: the answer, the tenant, the pinned key, the
/// signature, the floor, the policy, its retirement, the allowlist's shape.
pub fn decide(wire: SignedSetWire, cfg: &K8sPolicyConfig, floor: &EpochFloor) -> Result<Decision, Refusal> {
    let parts = wire.into_parts().map_err(Refusal::Wire)?;
    if parts.tenant_id != cfg.tenant_id {
        return Err(Refusal::OtherTenant);
    }
    let thumbprint = key_thumbprint(&parts.public_key);
    if thumbprint.as_deref() != Some(cfg.signer.as_str()) {
        return Err(Refusal::UnpinnedSigner { got: thumbprint });
    }
    verify_set(&parts.public_key, parts.tenant_id, parts.epoch, &parts.policies, &parts.signature)
        .map_err(Refusal::Signature)?;
    floor.raise(parts.tenant_id, cfg.min_epoch);
    floor.admit(parts.tenant_id, parts.epoch).map_err(|e| match e {
        PolicySetError::Rollback { seen, offered } => Refusal::Rollback { floor: seen, offered },
        other => Refusal::Signature(other),
    })?;
    let policy = parts
        .policies
        .into_iter()
        .find(|p| p.name == cfg.policy)
        .ok_or_else(|| Refusal::NoPolicy(cfg.policy.clone()))?;
    if policy.retired {
        return Err(Refusal::Retired(policy.name));
    }
    let digest = policy_digest(&policy).map_err(Refusal::Signature)?;
    if policy.k8s_allowlist.is_empty() {
        return Ok(Decision::Root { epoch: parts.epoch, policy: policy.name, policy_digest: digest });
    }
    if let Some(reason) = k8s_allowlist::problem(&policy.k8s_allowlist) {
        return Err(Refusal::Allowlist(reason));
    }
    Ok(Decision::Signed {
        epoch: parts.epoch,
        policy: policy.name,
        policy_digest: digest,
        allowlist: policy.k8s_allowlist,
    })
}

fn hex(bytes: &[u8]) -> String {
    occam_shared::policy_whitelist::to_hex(bytes)
}

/// The SHA-256 of a signed allowlist, lowercase hex: its file's name.
#[must_use]
pub fn allowlist_sha256(allowlist: &[u8]) -> String {
    hex(&occam_shared::crypto::sha256(allowlist))
}

/// The file a signed allowlist is written to, in `dir`.
#[must_use]
pub fn allowlist_file(dir: &Path, sha256: &str) -> PathBuf {
    dir.join(format!("allowlist-{sha256}.json"))
}

/// [`CURRENT_FILE`]'s fields, in their written order.
#[derive(serde::Serialize)]
struct SourceDocument<'a> {
    schema: &'static str,
    kind: &'static str,
    epoch: i64,
    policy: &'a str,
    policy_digest: String,
    allowlist_sha256: Option<String>,
}

/// The bytes of [`CURRENT_FILE`] for a decision: one JSON line.
#[must_use]
pub fn source_document(d: &Decision) -> Vec<u8> {
    let doc = match d {
        Decision::Signed { epoch, policy, policy_digest, allowlist } => SourceDocument {
            schema: SOURCE_SCHEMA,
            kind: "signed",
            epoch: *epoch,
            policy,
            policy_digest: hex(policy_digest),
            allowlist_sha256: Some(allowlist_sha256(allowlist)),
        },
        Decision::Root { epoch, policy, policy_digest } => SourceDocument {
            schema: SOURCE_SCHEMA,
            kind: "root",
            epoch: *epoch,
            policy,
            policy_digest: hex(policy_digest),
            allowlist_sha256: None,
        },
    };
    let mut out = serde_json::to_vec(&doc).unwrap_or_default();
    out.push(b'\n');
    out
}

/// Write `bytes` to `path` through a temporary file in the same directory and
/// a rename, mode 0644.
fn write_atomically(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp = path.with_file_name(format!(".{name}.tmp"));
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    set_mode(&tmp, 0o644)?;
    std::fs::rename(&tmp, path)
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> std::io::Result<()> {
    Ok(())
}

/// Write a decision into `dir`: a signed allowlist's file first, then
/// [`CURRENT_FILE`], each by a rename; then keep the [`KEEP`] newest
/// allowlist files, never removing the one the decision names.
///
/// # Errors
///
/// The file system's.
pub fn write_decision(dir: &Path, d: &Decision) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    set_mode(dir, 0o755)?;
    let keep = match d {
        Decision::Signed { allowlist, .. } => {
            let sha = allowlist_sha256(allowlist);
            let file = allowlist_file(dir, &sha);
            write_atomically(&file, allowlist)?;
            Some(file)
        }
        Decision::Root { .. } => None,
    };
    write_atomically(&dir.join(CURRENT_FILE), &source_document(d))?;
    prune(dir, keep.as_deref())
}

/// Remove the allowlist files past the [`KEEP`] newest, never `keep`.
fn prune(dir: &Path, keep: Option<&Path>) -> std::io::Result<()> {
    let mut files: Vec<(std::time::SystemTime, PathBuf)> = std::fs::read_dir(dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.extension().is_some_and(|e| e == "json")
                && p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("allowlist-"))
        })
        .filter(|p| Some(p.as_path()) != keep)
        .map(|p| (std::fs::metadata(&p).and_then(|m| m.modified()).unwrap_or(std::time::UNIX_EPOCH), p))
        .collect();
    files.sort_by_key(|f| std::cmp::Reverse(f.0));
    let room = KEEP.saturating_sub(usize::from(keep.is_some()));
    for (_, old) in files.into_iter().skip(room) {
        std::fs::remove_file(old)?;
    }
    Ok(())
}

/// Ask the control plane for the tenant's signed set, its body read with a
/// cap of [`MAX_WIRE_BYTES`].
///
/// # Errors
///
/// A text naming the failure: no answer, a refusal (its code and message), a
/// body past the cap, a body that is not the wire form.
pub async fn fetch(client: &reqwest::Client, cp_endpoint: &str) -> Result<SignedSetWire, String> {
    let url = format!("{cp_endpoint}{AGENT_PATH}");
    let mut response = client.get(&url).send().await.map_err(|e| format!("GET {AGENT_PATH}: {e}"))?;
    let status = response.status();
    if response.content_length().is_some_and(|n| n > MAX_WIRE_BYTES as u64) {
        return Err(format!("GET {AGENT_PATH}: the answer is larger than {MAX_WIRE_BYTES} bytes"));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| format!("GET {AGENT_PATH}: {e}"))? {
        if body.len() + chunk.len() > MAX_WIRE_BYTES {
            return Err(format!("GET {AGENT_PATH}: the answer is larger than {MAX_WIRE_BYTES} bytes"));
        }
        body.extend_from_slice(&chunk);
    }
    if !status.is_success() {
        let refusal = serde_json::from_slice::<occam_shared::ErrorResponse>(&body)
            .map_or_else(|_| String::new(), |e| format!(" {}: {}", e.error_code, e.message));
        return Err(format!("GET {AGENT_PATH} answered {status}{refusal}"));
    }
    serde_json::from_slice(&body).map_err(|e| format!("GET {AGENT_PATH}: the answer is not a signed policy set: {e}"))
}

/// The task: ask, decide, write when the decision changed.
pub struct K8sPolicyTask {
    client: reqwest::Client,
    cfg: K8sPolicyConfig,
    floor: EpochFloor,
    last: Option<Vec<u8>>,
    last_refusal: Option<String>,
    shutdown: tokio::sync::watch::Receiver<bool>,
}

impl K8sPolicyTask {
    /// A task for `cfg`, over the agent's mTLS client.
    #[must_use]
    pub fn new(client: reqwest::Client, cfg: K8sPolicyConfig, shutdown: tokio::sync::watch::Receiver<bool>) -> Self {
        Self { client, cfg, floor: EpochFloor::default(), last: None, last_refusal: None, shutdown }
    }

    /// One round: the set asked for, decided on, and written if it changed.
    pub async fn tick(&mut self) {
        let wire = match fetch(&self.client, &self.cfg.cp_endpoint).await {
            Ok(w) => w,
            Err(e) => {
                tracing::warn!(error = %e, "k8s allowlist: the signed policy set was not read; the decision in force is kept");
                return;
            }
        };
        match decide(wire, &self.cfg, &self.floor) {
            Ok(d) => {
                self.last_refusal = None;
                let doc = source_document(&d);
                if self.last.as_deref() == Some(doc.as_slice()) {
                    return;
                }
                if let Err(e) = write_decision(&self.cfg.out_dir, &d) {
                    tracing::error!(error = %e, dir = %self.cfg.out_dir.display(), "k8s allowlist: the decision was not written");
                    return;
                }
                let (kind, epoch, sha) = match &d {
                    Decision::Signed { epoch, allowlist, .. } => ("signed", *epoch, allowlist_sha256(allowlist)),
                    Decision::Root { epoch, .. } => ("root", *epoch, String::new()),
                };
                tracing::info!(kind, epoch, policy = %self.cfg.policy, allowlist_sha256 = %sha, "k8s allowlist: decision written for the NRI plugin");
                self.last = Some(doc);
            }
            Err(r) => {
                let reason = r.to_string();
                if self.last_refusal.as_deref() != Some(reason.as_str()) {
                    tracing::error!(refusal = %reason, "k8s allowlist: the signed policy set served was refused; the decision in force is kept");
                    self.last_refusal = Some(reason);
                }
            }
        }
    }

    /// Run until shutdown, one round every refresh interval.
    pub async fn run(&mut self) {
        loop {
            self.tick().await;
            tokio::select! {
                () = tokio::time::sleep(self.cfg.refresh) => {}
                _ = self.shutdown.changed() => return,
            }
            if *self.shutdown.borrow() {
                return;
            }
        }
    }
}

/// Start the task when the node pins a signer; `None` otherwise. A
/// configuration that cannot be read is logged and starts nothing, so that
/// no decision is ever written and the plugin refuses every container.
pub fn spawn(
    config: &crate::config::AgentConfig,
    client: reqwest::Client,
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> Option<tokio::task::JoinHandle<()>> {
    match config_from(
        |k| std::env::var(k).ok(),
        &config.node_id,
        config.tenant_id,
        &config.cp_endpoint,
        config.heartbeat_interval_secs,
    ) {
        Ok(None) => None,
        Ok(Some(cfg)) => {
            tracing::info!(policy = %cfg.policy, signer = %cfg.signer, min_epoch = cfg.min_epoch, "k8s allowlist: the signed allowlist is read for the NRI plugin");
            let mut task = K8sPolicyTask::new(client, cfg, shutdown);
            Some(tokio::spawn(async move { task.run().await }))
        }
        Err(e) => {
            tracing::error!(error = %e, "k8s allowlist: not started; the NRI plugin refuses every container");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use occam_shared::measurement::Measurement;
    use occam_shared::policy_set::{set_signing_input, SignablePolicy};
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::{Signature, SigningKey};

    const TENANT: Uuid = Uuid::from_u128(0x1111_1111_1111_1111_1111_1111_1111_1111);
    const SMALL: &[u8] = br#"{"schema":"occam-k8s-allowlist/v1"}"#;
    const SOURCE_GO: &str = include_str!("../../occam-nri/internal/source/source.go");

    fn key(byte: u8) -> SigningKey {
        SigningKey::from_bytes(&[byte; 32].into()).expect("a scalar")
    }

    fn sec1(k: &SigningKey) -> Vec<u8> {
        k.verifying_key().to_sec1_point(false).as_bytes().to_vec()
    }

    fn policy(name: &str, allowlist: &[u8]) -> SignablePolicy {
        SignablePolicy {
            name: name.to_owned(),
            tee_types: vec!["SEV_SNP".to_owned()],
            mrenclave: vec![Measurement::from([0xAB; 48])],
            tcb_policy: "standard".to_owned(),
            require_split_secret: true,
            attestation_ttl_secs: 3600,
            cert_ttl_secs: 14400,
            k8s_allowlist: allowlist.to_vec(),
            ..SignablePolicy::default()
        }
    }

    fn cfg(signer: &SigningKey) -> K8sPolicyConfig {
        K8sPolicyConfig {
            signer: key_thumbprint(&sec1(signer)).expect("a P-256 point"),
            min_epoch: 0,
            policy: "image-0123456789ab".to_owned(),
            tenant_id: TENANT,
            cp_endpoint: "http://unused".to_owned(),
            out_dir: PathBuf::from("unused"),
            refresh: Duration::from_secs(60),
        }
    }

    /// A set of `policies` at `epoch`, signed by `k`, as api-gw serves it.
    fn served(k: &SigningKey, tenant: Uuid, epoch: i64, policies: &[SignablePolicy]) -> SignedSetWire {
        let sig: Signature = k.sign(&set_signing_input(tenant, epoch, policies).expect("encodes"));
        SignedSetWire::of(tenant, epoch, &sec1(k), &sig.to_bytes(), policies)
    }

    fn env(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |k| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| (*v).to_owned())
    }

    const THUMB: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    /// K8S-5b: a node that pins no signer starts nothing; a pin that is not a
    /// thumbprint, a minimum epoch that is not an integer of at least 0, no
    /// tenant, a node id not an image's are each refused; an image's node id,
    /// with or without its instance, is governed by `image-<id>`.
    #[test]
    fn config_reads_the_measured_pin() {
        let node = "occam-image-0123456789ab-5e7e34af";
        let t = Some(TENANT);
        assert_eq!(config_from(env(&[]), node, t, "https://cp", 60), Ok(None));
        assert_eq!(config_from(env(&[(SIGNER_ENV, "")]), node, t, "https://cp", 60), Ok(None));
        let ok = config_from(env(&[(SIGNER_ENV, THUMB), (MIN_EPOCH_ENV, "7")]), node, t, "https://cp", 60)
            .expect("read")
            .expect("pinned");
        assert_eq!((ok.policy.as_str(), ok.min_epoch, ok.tenant_id), ("image-0123456789ab", 7, TENANT));
        assert_eq!((ok.out_dir, ok.refresh), (PathBuf::from(OUT_DIR), Duration::from_secs(60)));
        let without_min = config_from(env(&[(SIGNER_ENV, THUMB)]), node, t, "https://cp", 60).expect("read");
        assert_eq!(without_min.expect("pinned").min_epoch, 0);
        for bad in [
            config_from(env(&[(SIGNER_ENV, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]), node, t, "x", 60),
            config_from(env(&[(SIGNER_ENV, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")]), node, t, "x", 60),
            config_from(env(&[(SIGNER_ENV, THUMB), (MIN_EPOCH_ENV, "-1")]), node, t, "x", 60),
            config_from(env(&[(SIGNER_ENV, THUMB), (MIN_EPOCH_ENV, "seven")]), node, t, "x", 60),
            config_from(env(&[(SIGNER_ENV, THUMB)]), node, None, "x", 60),
            config_from(env(&[(SIGNER_ENV, THUMB)]), "N_host_0123", t, "x", 60),
        ] {
            assert!(bad.is_err(), "{bad:?}");
        }
        assert_eq!(image_policy_name("occam-image-0123456789ab").as_deref(), Some("image-0123456789ab"));
        assert_eq!(image_policy_name(node).as_deref(), Some("image-0123456789ab"));
        for not in [
            "occam-image-0123456789AB",
            "occam-image-0123456789a",
            "occam-image-0123456789ab-",
            "occam-image-0123456789ab_x",
            "occam-image-0123456789abc",
            "image-0123456789ab",
        ] {
            assert_eq!(image_policy_name(not), None, "{not}");
        }
    }

    /// K8S-5b: the prefixes are the builder's (`node_id`), the image's `/init`
    /// (`OCCAM_NODE_ID` with its instance) and the SDK's (`policy_name`), and
    /// the two variables are the ones the k8s-node recipe writes: read in
    /// their sources, so that a renaming on either side fails here.
    #[test]
    fn the_image_prefixes_are_the_builders_and_the_sdks() {
        let build = include_str!("../../../deployment/image/builder/build.py");
        let init = include_str!("../../../deployment/image/image-init.sh");
        let image = include_str!("../../../clients/occam-sdk-python/occam/image.py");
        let recipe = include_str!("../../../clients/occam-sdk-python/occam/k8s_node.py");
        let asset = include_str!("../../../deployment/k8s-node/k8s-policy.env");
        assert!(build.contains(&format!("return f\"{NODE_PREFIX}{{image_id}}\"")), "build.py's node_id");
        assert!(init.contains(&format!("OCCAM_NODE_ID=\"{NODE_PREFIX}${{IMAGE_ID}}-${{INSTANCE}}\"")), "image-init.sh");
        assert!(image.contains(&format!("return f\"{POLICY_PREFIX}{{image_id}}\"")), "occam.image.policy_name");
        for var in [SIGNER_ENV, MIN_EPOCH_ENV] {
            assert!(recipe.contains(&format!("= \"{var}\"")), "k8s_node.py renders {var}");
            assert!(asset.contains(&format!("\n{var}=")), "k8s-policy.env carries {var}");
        }
    }

    /// K8S-5b: a set the pinned key signed gives the policy's allowlist, its
    /// epoch and the digest of that policy; a policy without one gives the
    /// root's allowlist, as the agent's decision.
    #[test]
    fn decide_accepts_the_pinned_tenants_set() {
        let k = key(0x42);
        let mine = policy("image-0123456789ab", SMALL);
        let set = [policy("prod", b""), mine.clone()];
        let d = decide(served(&k, TENANT, 5, &set), &cfg(&k), &EpochFloor::default()).expect("accepted");
        assert_eq!(
            d,
            Decision::Signed {
                epoch: 5,
                policy: mine.name.clone(),
                policy_digest: policy_digest(&mine).expect("digests"),
                allowlist: SMALL.to_vec(),
            }
        );
        let root = policy("image-0123456789ab", b"");
        let d = decide(served(&k, TENANT, 5, std::slice::from_ref(&root)), &cfg(&k), &EpochFloor::default()).expect("accepted");
        assert_eq!(
            d,
            Decision::Root { epoch: 5, policy: root.name.clone(), policy_digest: policy_digest(&root).expect("digests") }
        );
    }

    /// K8S-5b: each way an operator between the node and the tenant can lie is
    /// refused: another tenant's set; a set validly signed by a key that is not
    /// the pinned one (the operator's own); the allowlist altered in transit;
    /// no policy of the node's name (the name compared whole); the policy
    /// retired; an allowlist the plugin could not load.
    #[test]
    fn decide_refuses_each_way_the_operator_can_lie() {
        let k = key(0x42);
        let floor = EpochFloor::default;
        let mine = || policy("image-0123456789ab", SMALL);
        let other_tenant = Uuid::from_u128(7);
        assert_eq!(decide(served(&k, other_tenant, 5, &[mine()]), &cfg(&k), &floor()), Err(Refusal::OtherTenant));
        let operator = key(0x43);
        let got = key_thumbprint(&sec1(&operator));
        assert_eq!(
            decide(served(&operator, TENANT, 5, &[mine()]), &cfg(&k), &floor()),
            Err(Refusal::UnpinnedSigner { got })
        );
        let mut altered = served(&k, TENANT, 5, &[mine()]);
        altered.policies[0].k8s_allowlist =
            Some(occam_shared::crypto::base64url_encode(br#"{"schema":"occam-k8s-allowlist/v1","x":1}"#));
        assert_eq!(
            decide(altered, &cfg(&k), &floor()),
            Err(Refusal::Signature(PolicySetError::SignatureMismatch))
        );
        let prefixed = policy("image-0123456789ab-old", SMALL);
        assert_eq!(
            decide(served(&k, TENANT, 5, &[prefixed]), &cfg(&k), &floor()),
            Err(Refusal::NoPolicy("image-0123456789ab".to_owned()))
        );
        let mut retired = mine();
        retired.retired = true;
        assert_eq!(
            decide(served(&k, TENANT, 5, &[retired]), &cfg(&k), &floor()),
            Err(Refusal::Retired("image-0123456789ab".to_owned()))
        );
        let bad = policy("image-0123456789ab", br#"{"schema":"other"}"#);
        assert!(matches!(decide(served(&k, TENANT, 5, &[bad]), &cfg(&k), &floor()), Err(Refusal::Allowlist(_))));
        let mut wire = served(&k, TENANT, 5, &[mine()]);
        wire.version = 2;
        assert!(matches!(decide(wire, &cfg(&k), &floor()), Err(Refusal::Wire(WireError::Version(2)))));
    }

    /// K8S-5b, K8S-POL-05: the node's floor never lowers. Epoch 8 then 7 is the
    /// replay, refused naming both; a measured minimum of 9 refuses 8 even
    /// first; an equal epoch is accepted; the floor is per tenant.
    #[test]
    fn the_floor_never_lowers() {
        let k = key(0x42);
        let set = [policy("image-0123456789ab", SMALL)];
        let floor = EpochFloor::default();
        decide(served(&k, TENANT, 8, &set), &cfg(&k), &floor).expect("8");
        decide(served(&k, TENANT, 8, &set), &cfg(&k), &floor).expect("8 again");
        assert_eq!(
            decide(served(&k, TENANT, 7, &set), &cfg(&k), &floor),
            Err(Refusal::Rollback { floor: 8, offered: 7 })
        );
        let measured = K8sPolicyConfig { min_epoch: 9, ..cfg(&k) };
        assert_eq!(
            decide(served(&k, TENANT, 8, &set), &measured, &EpochFloor::default()),
            Err(Refusal::Rollback { floor: 9, offered: 8 })
        );
        decide(served(&k, TENANT, 9, &set), &measured, &EpochFloor::default()).expect("9 at a minimum of 9");
        let other = Uuid::from_u128(9);
        let theirs = K8sPolicyConfig { tenant_id: other, ..cfg(&k) };
        decide(served(&k, other, 1, &set), &theirs, &floor).expect("another tenant's floor is its own");
        assert!(Refusal::Rollback { floor: 8, offered: 7 }.to_string().contains("older set is being replayed"));
    }

    /// K8S-5b, K8S-POL-05: the signature is verified before the epoch enters
    /// the floor. The pinned key is public, so anyone between the node and the
    /// tenant can serve it with a forged signature at a huge epoch; were that
    /// epoch admitted first, every genuine set after it would read as a replay
    /// and the allowlist would stay frozen until the agent restarts.
    #[test]
    fn a_forged_set_moves_no_floor() {
        let k = key(0x42);
        let set = [policy("image-0123456789ab", SMALL)];
        let floor = EpochFloor::default();
        for epoch in [1000, i64::MAX] {
            let mut forged = served(&k, TENANT, epoch, &set);
            let mut sig = occam_shared::crypto::base64url_decode(&forged.signature).expect("base64url");
            sig[10] ^= 0x01;
            forged.signature = occam_shared::crypto::base64url_encode(&sig);
            assert_eq!(
                decide(forged, &cfg(&k), &floor),
                Err(Refusal::Signature(PolicySetError::SignatureMismatch)),
                "epoch {epoch}"
            );
        }
        decide(served(&k, TENANT, 5, &set), &cfg(&k), &floor).expect("the genuine set at 5, the floor unmoved");
        assert_eq!(
            decide(served(&k, TENANT, 4, &set), &cfg(&k), &floor),
            Err(Refusal::Rollback { floor: 5, offered: 4 })
        );
    }

    fn signed_decision() -> Decision {
        Decision::Signed { epoch: 12, policy: "image-0123456789ab".to_owned(), policy_digest: [0xAB; 32], allowlist: SMALL.to_vec() }
    }

    fn root_decision() -> Decision {
        Decision::Root { epoch: 12, policy: "image-0123456789ab".to_owned(), policy_digest: [0xAB; 32] }
    }

    /// K8S-5b: what the agent writes is what the plugin's tests read, byte for
    /// byte (`data-plane/occam-nri/testdata/source-*.json`), and the directory,
    /// the current file, the allowlist file's name and the schema are the
    /// plugin's constants, read in its source.
    #[test]
    fn the_source_documents_are_the_plugins_fixtures() {
        assert_eq!(
            String::from_utf8(source_document(&signed_decision())).expect("UTF-8"),
            include_str!("../../occam-nri/testdata/source-signed.json")
        );
        assert_eq!(
            String::from_utf8(source_document(&root_decision())).expect("UTF-8"),
            include_str!("../../occam-nri/testdata/source-root.json")
        );
        for (name, value) in [("DefaultDir", OUT_DIR), ("CurrentFile", CURRENT_FILE), ("SourceSchema", SOURCE_SCHEMA)] {
            assert!(SOURCE_GO.contains(&format!("{name} = \"{value}\"")), "source.go's {name} is not {value:?}");
        }
        assert!(SOURCE_GO.contains("\"allowlist-\"+sha+\".json\""), "source.go names a signed allowlist otherwise");
    }

    /// K8S-5b: the allowlist is written whole under its own digest before
    /// `current.json` names it, no temporary file is left, a second decision
    /// replaces the first, and the pruning keeps [`KEEP`] files and never the
    /// current one. The order is also held in the source.
    #[test]
    fn write_decision_writes_the_allowlist_before_current() {
        let dir = std::env::temp_dir().join(format!("occam-k8s-policy-{}", Uuid::new_v4().simple()));
        write_decision(&dir, &signed_decision()).expect("written");
        let sha = allowlist_sha256(SMALL);
        assert_eq!(std::fs::read(allowlist_file(&dir, &sha)).expect("the allowlist"), SMALL);
        assert_eq!(std::fs::read(dir.join(CURRENT_FILE)).expect("current"), source_document(&signed_decision()));
        for i in 0..12_u8 {
            let mut allowlist = SMALL.to_vec();
            allowlist.extend(std::iter::repeat_n(b' ', usize::from(i) + 1));
            let d = Decision::Signed { epoch: 12 + i64::from(i), policy: "p".to_owned(), policy_digest: [i; 32], allowlist };
            write_decision(&dir, &d).expect("written");
            std::thread::sleep(Duration::from_millis(15));
        }
        let names: Vec<String> = std::fs::read_dir(&dir)
            .expect("lists")
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(names.iter().all(|n| !n.starts_with('.')), "a temporary file left: {names:?}");
        assert_eq!(names.iter().filter(|n| n.starts_with("allowlist-")).count(), KEEP, "{names:?}");
        write_decision(&dir, &root_decision()).expect("written");
        assert_eq!(std::fs::read(dir.join(CURRENT_FILE)).expect("current"), source_document(&root_decision()));
        let src = include_str!("k8s_policy.rs");
        let body = &src[src.find("pub fn write_decision").expect("the writer")..];
        let first = body.find("write_atomically(&file, allowlist)").expect("the allowlist written");
        let then = body.find("write_atomically(&dir.join(CURRENT_FILE)").expect("current written");
        assert!(first < then, "current.json written before the allowlist it names");
        std::fs::remove_dir_all(&dir).expect("cleaned");
    }

    /// K8S-5b: the route is read and parsed; a refusal's code is in the error;
    /// a body past [`MAX_WIRE_BYTES`] is refused.
    #[tokio::test]
    async fn fetch_reads_the_route_with_a_cap() {
        let k = key(0x42);
        let wire = served(&k, TENANT, 3, &[policy("image-0123456789ab", SMALL)]);
        let cp = crate::test_http::serve(vec![(AGENT_PATH, "200 OK", serde_json::to_string(&wire).expect("JSON"))]).await;
        let client = reqwest::Client::new();
        assert_eq!(fetch(&client, &cp.url).await, Ok(wire));
        assert_eq!(cp.asked(), [AGENT_PATH]);
        let refused = crate::test_http::serve(vec![(
            AGENT_PATH,
            "409 Conflict",
            crate::test_http::service_body(occam_shared::OccamErrorCode::PolicyViolation, "not signed"),
        )])
        .await;
        let err = fetch(&client, &refused.url).await.expect_err("a 409");
        assert!(err.contains("409") && err.contains("OCCAM_ERR_009") && err.contains("not signed"), "{err}");
        let big = crate::test_http::serve(vec![(AGENT_PATH, "200 OK", " ".repeat(MAX_WIRE_BYTES + 1))]).await;
        let err = fetch(&client, &big.url).await.expect_err("too large");
        assert!(err.contains("larger than"), "{err}");
    }
}
