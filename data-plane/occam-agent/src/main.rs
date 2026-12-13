//! # oCCAM Data Plane Agent
//!
//! Single binary that runs on each TEE node as a Kubernetes DaemonSet.
//! Responsible for:
//! - Self-attestation and enrollment with the Control Plane
//! - Periodic re-attestation heartbeats
//! - GPU evidence beside the quote for a composite type read from the
//!   measured profile (B300-06): a collector behind a trait, NVML's in the
//!   running system (`gpu_nvml::NvmlCollector`, B300-16b), none in an
//!   initramfs (`gpu_collector::WithoutNvml`); after the first passing
//!   result that carried the GPUs' evidence, the GPUs' ready state, then the
//!   weights key, within a bound (`heartbeat::loop_task`, B300-16b)
//! - PCK certificate caching
//! - Revocation stream monitoring
//!
//! ## Security Invariants
//! - Certificates and private keys are NEVER written to disk (memory only)
//! - Private keys are NEVER logged
//! - Swap must be disabled on the node
//! - All secrets are zeroized on drop (`ZeroizeOnDrop`)
#![deny(clippy::all)]
#![deny(clippy::pedantic)]
// Lint policy, matching occam-shared:
//
// `nursery` is warn, not deny. Clippy's own documentation calls the group
// lints "still under development" and its contents change between releases,
// so denying it turns every clippy upgrade into a build break unrelated to
// this crate.
//
// `doc_markdown` wants backticks around every identifier in prose. The doc
// comments here are prose dense with protocol names (HMAC-SHA256, SEV-SNP,
// MRENCLAVE, OKMS); it accounted for the majority of clippy's output in
// occam-shared and no reader benefits from the churn.
#![warn(clippy::nursery)]
#![allow(clippy::doc_markdown)]
#![deny(unsafe_code)]
#![deny(missing_docs)]
#![deny(rust_2018_idioms)]
// Allow common patterns that pedantic lints flag but are idiomatic Rust.
#![allow(clippy::module_name_repetitions)]
#![allow(dead_code)]

mod bootstrap;
mod config;
mod gpu_collector;
mod gpu_nvml;
mod gpu_ready;
mod heartbeat;
mod http_limits;
mod k8s_policy;
mod k8s_secret;
mod k8s_wg;
mod local_http;
mod okms_source;
mod pck_cache;
mod pod_identity;
mod pod_secrets;
mod pod_socket;
mod quote_engine;
mod secrets;
mod split_value;
#[cfg(test)]
mod test_http;
mod workload_socket;

use std::sync::Arc;

// For `CertificateDer::pem_slice_iter`, in build_mtls_client.
use rustls::pki_types::pem::PemObject as _;

use occam_shared::telemetry;
use tokio::sync::watch;

use crate::bootstrap::attestation::AttestationClient;
use crate::bootstrap::cert_store::CertStore;
use crate::bootstrap::enrollment::EnrollmentClient;
use crate::config::AgentConfig;

/// Exit status for "this machine has no TEE, and will not acquire one".
///
/// `sysexits.h` EX_CONFIG - "something was found in an unconfigured or
/// misconfigured state". Reused rather than invented so that
/// `systemd-analyze exit-status 78` explains it.
///
/// The unit lists this in `RestartPreventExitStatus`, which is the whole
/// point: every other failure here is worth retrying, and this one is not.
/// Kept next to the unit's copy by
/// `the_unit_refuses_to_restart_on_the_no_tee_status` below - two files that
/// must agree, and the only way to make them agree is to compare them.
const NO_TEE_EXIT_CODE: i32 = 78;

/// Exit status of `--claim-once` when a configured secret was not written.
///
/// `sysexits.h` EX_TEMPFAIL. The caller is an initramfs hook that cannot
/// mount the root filesystem without the key, and "the control plane or the
/// share releaser did not answer" is the case it retries; 78 (no secret was
/// configured at all) is the case it must not.
const CLAIM_FAILED_EXIT_CODE: i32 = 75;

/// What `--claim-once` exits with once its claim is over: 0 when every
/// configured secret was written, else [`CLAIM_FAILED_EXIT_CODE`] - a
/// share releaser or a control plane that did not answer, or an attestation
/// that did not pass, which the initramfs retries (CLAIM-75, 2026-10-15).
const fn claim_once_exit_code(claimed: bool) -> i32 {
    if claimed {
        0
    } else {
        CLAIM_FAILED_EXIT_CODE
    }
}

/// What the agent exits with when its enrolment failed, neither under a
/// retired policy (77) nor on a refused credential (79): CLAIM-75,
/// 2026-10-15.
///
/// Under `--claim-once` a transient failure - the control plane unreachable,
/// a 5xx or a 429, `EnrollmentClient::failure_is_transient` - is
/// [`CLAIM_FAILED_EXIT_CODE`], so that the initramfs, which retries only 75,
/// tries again. It exited 1 until then, so one enrolment the control plane
/// did not answer at boot halted the guest with its disks locked: the one
/// exit 1 of `--claim-once` that depends on the network, and the reading of
/// `disk-bound-check.sh` check 5 on the reference host, 2026-10-15 (`occam-agent
/// --claim-once exited 1: not a transient failure, not retrying`, the
/// agent's own line not read). A refusal (a 4xx other than 429) stays 1,
/// final there.
/// The daemon exits 1 either way: systemd restarts it on anything but the
/// final statuses.
const fn enrolment_failed_exit_code(claim_once: bool, transient: bool) -> i32 {
    if claim_once && transient {
        CLAIM_FAILED_EXIT_CODE
    } else {
        1
    }
}

/// Exit status when the enrolment, a renewal or an attestation was refused
/// because the policy that governs this enclave is retired (403
/// `OCCAM_ERR_017`, 2026-10-05; the attestation since A-017).
///
/// `sysexits.h` `EX_NOPERM` - "you did not have sufficient permission to
/// perform the operation". Final: a retirement is never undone, so the unit
/// lists it in `RestartPreventExitStatus` (held by
/// `the_unit_does_not_restart_under_a_retired_policy`), and the disk-bound
/// initramfs, which retries only 75, halts on it. Until then the bootstrap
/// exited 1 and systemd enrolled again every `RestartSec`, each attempt
/// refused, audited and logged, for as long as nobody looked; a refused
/// renewal was retried at every heartbeat until the certificate expired, and
/// a refused attestation until the renewal (A-017). enrollment-svc refuses
/// an enclave bound to a retired policy, found by its node, and a new node
/// whose measurement only retired policies list: the way back is another
/// policy (attached to the enclave, or listing the measurement), then
/// `systemctl restart occam-agent`.
const POLICY_RETIRED_EXIT_CODE: i32 = 77;

/// Exit status of a definitive admission refusal: the tenant's enrolment
/// credential was refused, or the credential file is unusable (2026-10-05);
/// or this node is revoked, 403 `OCCAM_ERR_010` at an enrolment or a renewal
/// (ISS-8, GitHub issue #8, 2026-10-16).
///
/// Not 78, which says the machine has no TEE (`NO_TEE_EXIT_CODE`), nor 77,
/// a retired policy: its own number so that a supervisor, a guest's init and
/// an operator reading `systemctl status` tell the three apart (review of
/// 2026-10-05). Final, like the other two: the unit lists it in
/// `RestartPreventExitStatus` (held by
/// `the_unit_does_not_restart_on_a_refused_credential`), the disk-bound
/// root's supervisor powers off on it, and a guest's initramfs retries only
/// 75. A retry would be refused the same way: the guest has no other
/// credential, and a revoked node stays refused until an administrator
/// reinstates it. The way back is a valid credential in
/// `OCCAM_ENROLMENT_CREDENTIAL_FILE`, or the node reinstated, then a restart.
///
/// The revoked node shares the credential's number by the user's decision of
/// 2026-10-16: 79 is already in `RestartPreventExitStatus` of the package's
/// unit and of the image builder's, so neither the unit, the installer nor
/// the builder changes (the builder's bytes move every image id). The name
/// stays, for the tests and the watched cases that hold it; the log line
/// says which of the two it was (`refusal = "enclave_revoked"`). A
/// revocation heard at run time - the revocation stream, a refused
/// heartbeat - still exits 1, on purpose: a certificate revoked without its
/// enclave (one certificate, a tenant CA rotated after a compromise) is
/// recovered by enrolling again, and when the enclave is revoked that
/// restart meets `OCCAM_ERR_010` and exits here.
const CREDENTIAL_REFUSED_EXIT_CODE: i32 = 79;

/// Whether this run is `--claim-once`: enrol, attest, claim the configured
/// secrets, write them, forget the identity, exit.
///
/// The mode an initramfs needs to unlock a disk bound to attestation (option
/// C of the disk-binding plan, decided 2026-09-23): the root filesystem is not
/// mounted yet, so there is no service manager to keep a daemon alive and no
/// reason for one - the daemon starts again from the unlocked root.
fn claim_once_requested(args: impl IntoIterator<Item = String>) -> bool {
    args.into_iter().skip(1).any(|a| a == "--claim-once")
}

/// Why `--claim-once` will not run with `config`, if it will not: checked
/// before enrolment, so that a misconfigured initramfs costs no enclave row,
/// and answered `NO_TEE_EXIT_CODE`, which the initramfs does not retry.
///
/// A weights key first (B300-16b, AI-REL-02): the initramfs never claims
/// `<image id>-weights`, which only the running system's agent claims, after
/// its first passing composite result; the builder never writes one into
/// the initramfs's `node.env`. Then no secret at all.
const fn claim_once_refusal(config: &AgentConfig) -> Option<&'static str> {
    if config.weights_secret.is_some() {
        return Some(
            "--claim-once with the weights key: the initramfs never claims <image id>-weights (AI-REL-02). Not retrying.",
        );
    }
    if config.secrets.is_empty() {
        return Some("--claim-once with no OCCAM_SECRETS: there is nothing to claim. Not retrying.");
    }
    None
}

/// The secrets claimed before the heartbeat loop (B300-16b, AI-REL-02):
/// `config.secrets`, never the weights key, which `config` set aside and
/// only the heartbeat loop claims, after the first passing result that
/// carried every GPU's evidence. Filtered here too, so that a configuration
/// assembled otherwise still cannot have the claim at start release it.
fn secrets_claimed_at_start(config: &AgentConfig) -> Vec<(String, String)> {
    config
        .secrets
        .iter()
        .filter(|pair| config.weights_secret.as_ref() != Some(*pair))
        .cloned()
        .collect()
}

/// The GPU collector of this run (B300-16b): NVML's for the running system
/// of a composite TEE type, its count the measured profile's; none for an
/// initramfs (`--claim-once`) or a CPU type (`gpu_collector::uses_nvml`).
fn gpu_collector_for(
    config: &AgentConfig,
    tee_type: occam_shared::TeeType,
    claim_once: bool,
) -> Arc<dyn gpu_collector::GpuEvidenceCollector> {
    match config.gpu_count {
        Some(declared) if gpu_collector::uses_nvml(tee_type, claim_once) => {
            Arc::new(gpu_nvml::NvmlCollector::new(declared))
        }
        _ => Arc::new(gpu_collector::WithoutNvml),
    }
}

/// What the pod socket is served with (K8S-6), as the configuration names
/// it: `OCCAM_POD_SOCKET`, `OCCAM_POD_CRI_READER`, `OCCAM_POD_JOIN` and
/// `OCCAM_POD_ALLOWLIST` (its default the NRI plugin's path).
#[derive(Debug, PartialEq, Eq)]
struct PodWiring {
    /// Where the pod socket listens.
    socket: String,
    /// The CRI reader's socket.
    cri_reader: String,
    /// The join secret the agent claimed.
    join: String,
    /// The cluster CA pinned since the agent started (K8S-2).
    join_pin: Option<String>,
    /// The allowlist of the node's measured root.
    allowlist: String,
    /// The agent's Kubernetes allowlist decision, on a node that pins a
    /// tenant policy key (K8S-5b).
    decision_dir: Option<String>,
}

/// The pod socket's wiring: `Ok(None)` when `OCCAM_POD_SOCKET` is unset,
/// `Err(the socket's path)` when the CRI reader or the join secret is not
/// named beside it (every request would be refused: the socket is not
/// served at all). Pure, so that a test holds each variable to its use.
fn pod_wiring(config: &AgentConfig) -> Result<Option<PodWiring>, String> {
    let Some(socket) = config.pod_socket.clone() else {
        return Ok(None);
    };
    let (Some(cri_reader), Some(join)) = (config.pod_cri_reader.clone(), config.pod_join_file.clone()) else {
        return Err(socket);
    };
    Ok(Some(PodWiring {
        socket,
        cri_reader,
        join,
        join_pin: config.pod_join_pin_file.clone(),
        allowlist: config.pod_allowlist.clone(),
        decision_dir: config.pod_decision_dir.clone(),
    }))
}

/// The pod socket's dependencies for `wiring`, the agent's own issuer
/// given.
fn pod_deps(wiring: &PodWiring, issuer: Arc<dyn workload_socket::ResultIssuer>) -> pod_socket::PodDeps {
    pod_socket::PodDeps {
        issuer,
        cri: Arc::new(pod_identity::SocketCriReader::new(wiring.cri_reader.clone())),
        allowlist_path: wiring.allowlist.clone(),
        decision_dir: wiring.decision_dir.clone(),
        join_path: wiring.join.clone(),
        join_pin_path: wiring.join_pin.clone(),
    }
}

/// The pod socket's task (K8S-6), when `OCCAM_POD_SOCKET` names a path and
/// its two companions are set; `None`, with an ERROR line, otherwise.
fn pod_socket_task(
    config: &AgentConfig,
    issuer: impl FnOnce() -> Arc<dyn workload_socket::ResultIssuer>,
    shutdown: watch::Receiver<bool>,
) -> Option<tokio::task::JoinHandle<()>> {
    let wiring = match pod_wiring(config) {
        Ok(Some(wiring)) => wiring,
        Ok(None) => return None,
        Err(path) => {
            tracing::error!(
                path = %path,
                "pod socket NOT served: OCCAM_POD_CRI_READER and OCCAM_POD_JOIN are required beside OCCAM_POD_SOCKET"
            );
            return None;
        }
    };
    match pod_socket::bind(&wiring.socket) {
        Ok(listener) => {
            let deps = Arc::new(pod_deps(&wiring, issuer()));
            Some(tokio::spawn(pod_socket::serve(listener, wiring.socket, deps, shutdown)))
        }
        Err(e) => {
            tracing::error!(path = %wiring.socket, error = %e, "pod socket NOT served");
            None
        }
    }
}

/// What the CSI socket is served with (K8S-7), as the configuration names
/// it: `OCCAM_CSI_SOCKET`, `OCCAM_CSI_SOCKET_GROUP`, the allowlist of
/// `OCCAM_POD_ALLOWLIST` and the image id read from the join entry.
#[derive(Debug, PartialEq, Eq)]
struct CsiWiring {
    /// Where the CSI socket listens.
    socket: String,
    /// Its group, when one is named.
    group: Option<String>,
    /// The allowlist of the node's measured root.
    allowlist: String,
    /// On a node that pins a tenant policy key (K8S-5b), where the agent
    /// writes its allowlist decision: the CSI socket then decides on the
    /// allowlist that decision names, the one the NRI plugin enforces.
    decision_dir: Option<String>,
    /// This node's image id, the prefix of its pod secrets' stored names.
    image_id: String,
}

/// The CSI socket's dependencies from its wiring (K8S-7): pure, so that the
/// allowlist and the decision directory `main` hands it are held by a test.
fn csi_deps(
    wiring: &CsiWiring,
    audit: Arc<dyn pod_secrets::RequestAudit>,
    source: Arc<dyn pod_secrets::SecretSource>,
    enclave: Arc<dyn pod_secrets::EnclaveOf>,
) -> pod_secrets::CsiDeps {
    pod_secrets::CsiDeps {
        audit,
        source,
        enclave,
        allowlist_path: wiring.allowlist.clone(),
        decision_dir: wiring.decision_dir.clone(),
        image_id: wiring.image_id.clone(),
    }
}

/// The image id the pod secrets are stored under: the one `OCCAM_SECRETS`
/// pair whose path is `OCCAM_POD_JOIN` and whose name is
/// `<12 hex>-k8s-join` (K8S-7). Pure, tested alone.
fn pod_secret_prefix(config: &AgentConfig) -> Option<String> {
    let join = config.pod_join_file.as_deref()?;
    config
        .secrets
        .iter()
        .filter(|(_, path)| path == join)
        .find_map(|(name, _)| occam_shared::k8s_pod_secret::image_id_of_join(name))
        .map(ToOwned::to_owned)
}

/// The CSI socket's wiring: `Ok(None)` when `OCCAM_CSI_SOCKET` is unset,
/// `Err(the socket's path)` when no join entry names the image id (every
/// stored name would be unknown: the socket is not served at all).
fn csi_wiring(config: &AgentConfig) -> Result<Option<CsiWiring>, String> {
    let Some(socket) = config.csi_socket.clone() else {
        return Ok(None);
    };
    let Some(image_id) = pod_secret_prefix(config) else {
        return Err(socket);
    };
    Ok(Some(CsiWiring {
        socket,
        group: config.csi_socket_group.clone(),
        allowlist: config.pod_allowlist.clone(),
        decision_dir: config.pod_decision_dir.clone(),
        image_id,
    }))
}

/// The CSI socket's task (K8S-7), when `OCCAM_CSI_SOCKET` names a path and
/// the join entry names the image; `None`, with an ERROR line, otherwise.
fn csi_socket_task(
    config: &AgentConfig,
    deps: impl FnOnce(&CsiWiring) -> pod_secrets::CsiDeps,
    shutdown: watch::Receiver<bool>,
) -> Option<tokio::task::JoinHandle<()>> {
    let wiring = match csi_wiring(config) {
        Ok(Some(wiring)) => wiring,
        Ok(None) => return None,
        Err(path) => {
            tracing::error!(
                path = %path,
                "CSI socket NOT served: OCCAM_POD_JOIN must name the path of an OCCAM_SECRETS pair <image id>-k8s-join"
            );
            return None;
        }
    };
    match pod_secrets::bind(&wiring.socket, wiring.group.as_deref()) {
        Ok(listener) => {
            let deps = Arc::new(deps(&wiring));
            Some(tokio::spawn(pod_secrets::serve(listener, wiring.socket, deps, shutdown)))
        }
        Err(e) => {
            tracing::error!(path = %wiring.socket, error = %e, "CSI socket NOT served");
            None
        }
    }
}

/// How one secret not obtained reads on the CSI socket (K8S-7): a control
/// plane the claim could not reach is `Unavailable` (`503
/// release_unavailable`, the driver retries), anything else a refusal (`403
/// release_refused`: the release answers every condition with one `403`, by
/// design, so the agent cannot tell them apart).
fn pod_secret_source_error(name: &str, e: &occam_shared::AgentError) -> pod_secrets::SourceError {
    if matches!(e, occam_shared::AgentError::ControlPlaneUnreachable) {
        pod_secrets::SourceError::Unavailable(format!("{name}: {e}"))
    } else {
        pod_secrets::SourceError::Refused(format!("{name}: {e}"))
    }
}

/// The agent's own source of a pod's secrets (K8S-7): the claim the
/// configured secrets use (`claim_jwt`, `SecretClient::claim`), all or
/// nothing; each value held to the tenant's signature and its name's floor
/// (`k8s_secret::Guard::admit_pod`, S-PODSIG) before it is returned.
struct AgentPodSecretSource {
    config: Arc<AgentConfig>,
    cert_store: Arc<CertStore>,
    attestation_client: Arc<AttestationClient>,
    engine: Arc<dyn quote_engine::QuoteEngine>,
    http_client: reqwest::Client,
}

#[async_trait::async_trait]
impl pod_secrets::SecretSource for AgentPodSecretSource {
    async fn claim_all(
        &self,
        stored: &[String],
    ) -> Result<Vec<zeroize::Zeroizing<Vec<u8>>>, pod_secrets::SourceError> {
        use pod_secrets::SourceError;
        let enclave_id = self
            .cert_store
            .enclave_id()
            .await
            .ok_or_else(|| SourceError::Unavailable("this agent has no enclave identity".to_owned()))?;
        let encryption_key = self.cert_store.encryption_private_key().await.ok_or_else(|| {
            SourceError::Unavailable("this agent enrolled without an encryption key".to_owned())
        })?;
        let pubkey = crate::bootstrap::enrollment::encryption_public_point(&encryption_key).ok();
        let xwing = self.cert_store.encryption_xwing_key().await;
        let xwing_pubkey = xwing.as_ref().map(occam_shared::secret_wrap::XWingSecretKey::public_key);
        let mlkem = self.cert_store.encryption_mlkem1024p384_key().await;
        let mlkem_pubkey = mlkem.as_ref().map(occam_shared::secret_wrap::MlKem1024P384SecretKey::public_key);
        let attester = ResultSource {
            config: &self.config,
            attestation_client: &self.attestation_client,
            engine: self.engine.as_ref(),
            enclave_id,
            pubkey: pubkey.as_deref(),
            xwing_pubkey: xwing_pubkey.as_deref(),
            mlkem1024p384_pubkey: mlkem_pubkey.as_deref(),
        };
        let client = crate::secrets::SecretClient::new(
            self.http_client.clone(),
            &self.config.cp_endpoint,
            self.config.share_releaser_url.as_deref(),
        )
        .with_source(self.config.secret_source)
        .with_okms(self.config.okms.clone())
        .with_commitments(self.config.secret_commitments.clone())
        .with_split_values(self.config.split_values.clone());
        let shared = if one_token_serves_every_claim(&self.config) {
            Some(attester.fresh_jwt(None).await.ok_or_else(|| {
                SourceError::Unavailable("no passing attestation to claim with".to_owned())
            })?)
        } else {
            None
        };
        let mut out = Vec::with_capacity(stored.len());
        for name in stored {
            let Some((jwt, nonce)) = claim_jwt(&attester, &client, shared.as_ref(), name).await else {
                return Err(SourceError::Unavailable(format!("no passing attestation to claim {name} with")));
            };
            // S-PODSIG: a pod's secret is held to the tenant's signature for
            // this image and its name, and to the name's floor, before the
            // provider sees anything; its payload alone leaves.
            match client
                .claim_keys_with_nonce(name, &jwt, nonce.as_deref(), &encryption_key, xwing.as_ref(), mlkem.as_ref())
                .await
            {
                Ok(secret) => match self.config.k8s_secrets.admit_pod(name, &secret) {
                    Ok(payload) => out.push(payload),
                    Err(reason) => return Err(pod_secrets::SourceError::Refused(reason)),
                },
                Err(e) => return Err(pod_secret_source_error(name, &e)),
            }
        }
        Ok(out)
    }
}

#[tokio::main]
// Over clippy's 100 lines (124 before the workload socket was wired in on
// 2026-09-24). Startup is a fixed sequence - telemetry,
// config, preflight, TEE detection, engine, enrolment, heartbeat - where each
// step exits the process on failure. Cutting it into helpers would scatter
// the `process::exit` calls across the module and hide the order, which is
// the only thing this function encodes.
#[allow(clippy::too_many_lines)]
async fn main() {
    // ---- rustls' process default: oCCAM's provider (PQ-3) ----
    occam_shared::tls_provider::install_process_default();
    // ---- Initialize telemetry ----
    telemetry::init_telemetry("occam_agent");
    tracing::info!("oCCAM Data Plane Agent starting");

    // ---- Load configuration ----
    let config = match AgentConfig::from_env() {
        Ok(c) => Arc::new(c),
        Err(e) => {
            tracing::error!(error = %e, "Failed to load configuration");
            std::process::exit(1);
        }
    };
    tracing::info!(
        region = %config.region,
        tenant_id = ?config.tenant_id,
        node_id = %config.node_id,
        "Configuration loaded"
    );
    let claim_once = claim_once_requested(std::env::args());
    if let Some(refusal) = claim_once.then(|| claim_once_refusal(&config)).flatten() {
        // Before enrolment, so a misconfigured initramfs costs no enclave row.
        tracing::error!("{refusal}");
        std::process::exit(NO_TEE_EXIT_CODE);
    }

    // ---- Pre-startup checks ----
    if config.skip_preflight {
        tracing::warn!("Preflight checks SKIPPED (dev mode)");
    } else if let Err(e) = run_preflight_checks(&config) {
        tracing::error!(error = %e, "Pre-startup checks failed");
        std::process::exit(1);
    }

    // ---- Detect TEE type ----
    let tee_type = config.tee_type_override.map_or_else(
        || match quote_engine::detect_tee_type() {
            Ok(Some(t)) => {
                tracing::info!(tee_type = %t, "Auto-detected TEE type");
                t
            }
            Ok(None) => exit_without_a_tee(),
            Err(e) => exit_on_a_contradicted_tee(&e),
        },
        |t| {
            tracing::info!(tee_type = %t, "Using configured TEE type override");
            t
        },
    );

    // ---- Create quote engine ----
    let engine: Arc<dyn quote_engine::QuoteEngine> =
        match quote_engine::create_quote_engine(tee_type) {
            Ok(e) => Arc::from(e),
            Err(e) => {
                tracing::error!(error = %e, "Failed to create quote engine");
                std::process::exit(1);
            }
        };

    // ---- Initialize certificate store ----
    let cert_store = Arc::new(CertStore::new());

    // ---- The tenant's enrolment credential (2026-10-05) ----
    //
    // Read once, before anything is enrolled: a file present and unusable is
    // a configuration error, final; an absent file is an enrolment without a
    // credential, which the control plane admits or refuses.
    let credential = match bootstrap::credential::load(&config.enrolment_credential_file) {
        Ok(bootstrap::credential::Loaded::Present(c)) => {
            tracing::info!(
                credential_id = %c.id(),
                path = %config.enrolment_credential_file,
                "Enrolment credential loaded"
            );
            Some(c)
        }
        Ok(bootstrap::credential::Loaded::Absent) => {
            tracing::info!(
                path = %config.enrolment_credential_file,
                "No enrolment credential: enrolling without one; a tenant that requires one refuses it"
            );
            None
        }
        Err(e) => exit_on_a_refused_credential(&format!("the credential file is unusable: {e}")),
    };

    // ---- Bootstrap: Enrollment ----
    let enrollment_client = match EnrollmentClient::new(&config) {
        Ok(c) => Arc::new(c.with_credential(credential)),
        Err(e) => {
            tracing::error!(error = %e, "Failed to create enrollment client");
            std::process::exit(1);
        }
    };

    tracing::info!("Starting bootstrap enrollment");
    match enrollment_client
        .enroll(&config, engine.as_ref(), &cert_store)
        .await
    {
        Ok((enclave_id, tenant_id)) => {
            tracing::info!(
                enclave_id = %enclave_id,
                tenant_id = %tenant_id,
                "Bootstrap enrollment successful"
            );
        }
        Err(e) => {
            if let Some(refusal) = enrollment_client.policy_retired() {
                exit_under_a_retired_policy(&refusal);
            }
            if let Some(refusal) = enrollment_client.credential_refused() {
                exit_on_a_refused_credential(&refusal);
            }
            if let Some(refusal) = enrollment_client.node_revoked() {
                exit_on_a_revoked_node(&refusal, &config.node_id);
            }
            let transient = enrollment_client.failure_is_transient();
            tracing::error!(error = %e, transient, "Bootstrap enrollment FAILED");
            std::process::exit(enrolment_failed_exit_code(claim_once, transient));
        }
    }

    // ---- Shutdown signal ----
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // ---- Build mTLS HTTP client for heartbeat ----
    let MtlsClients {
        requests: heartbeat_http_client,
        stream: revocation_http_client,
    } = match build_mtls_client(&cert_store).await {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "Failed to build mTLS HTTP client");
            std::process::exit(1);
        }
    };

    // ---- Build attestation client (reuses mTLS client) ----
    let attestation_client = Arc::new(
        AttestationClient::new(heartbeat_http_client.clone(), &config.cp_endpoint)
            .with_gpu_collector(gpu_collector_for(&config, tee_type, claim_once)),
    );
    // A composite type, from the measured profile (B300-06, Q-27): said once,
    // with what collects the GPUs' evidence and what the service does with
    // the type today.
    if occam_shared::gpu_evidence::admits_gpu_evidence(tee_type) {
        tracing::warn!(
            tee_type = %tee_type,
            gpu_count = ?config.gpu_count,
            gpu_collector = attestation_client.gpu_collector_name(),
            weights_key = config.weights_secret.as_ref().map_or("none", |(name, _)| name.as_str()),
            "Composite TEE type: every attestation asks the GPU collector for the evidence of \
             OCCAM_GPU_COUNT GPUs; one that reads none sends no co_attestation, which the \
             control plane answers with a CPU-only result (no GPU claims, B300-10): only a \
             result whose GPUs NVIDIA NRAS verified carries them. The GPUs' ready state, then the weights \
             key, come after the first passing result that carried every GPU's evidence \
             (B300-16b): without it the weights stay locked."
        );
    }

    // ---- Claim the configured secrets ----
    //
    // Before the heartbeat loop, and deliberately: a workload waiting on its
    // secret should not have to wait a heartbeat interval for it, and a
    // failure here is worth seeing next to the enrolment that preceded it
    // rather than interleaved with attestation traffic.
    //
    // This takes its own attestation rather than reusing one, because there
    // is not one to reuse yet - and because a secret should be released
    // against a fresh verdict, not against whatever the loop last obtained.
    //
    // A GPU image's weights key is not among them (B300-16b): `config` set it
    // aside, and the heartbeat loop claims it after the first passing result
    // that carried the GPUs' evidence.
    let start_secrets = secrets_claimed_at_start(&config);
    let claimed = start_secrets.is_empty()
        || claim_configured_secrets(
            &config,
            &start_secrets,
            &cert_store,
            &attestation_client,
            engine.as_ref(),
            &heartbeat_http_client,
        )
        .await;

    // ---- A retired policy heard while claiming (A-017, 2026-10-05) ----
    //
    // The claim's attestations are the agent's first: refused under a
    // retired policy, it exits 77 now, in either mode, rather than going on
    // to a heartbeat loop - or, with --claim-once, to a 75 the initramfs
    // retries - that every answer would refuse the same way.
    if let Some(refusal) = retired_policy(&enrollment_client, &attestation_client) {
        cert_store.clear().await;
        exit_under_a_retired_policy(&refusal);
    }

    // ---- --claim-once stops here ----
    //
    // The identity is cleared before exiting, as a graceful shutdown would:
    // the key the enrolment committed decrypts every secret released to it,
    // and the process that holds it is about to be replaced by the daemon
    // started from the root this unlocks.
    if claim_once {
        cert_store.clear().await;
        if claimed {
            tracing::info!("--claim-once: every configured secret was written");
            std::process::exit(0);
        }
        tracing::error!("--claim-once: at least one configured secret was not written");
        std::process::exit(claim_once_exit_code(claimed));
    }

    // ---- Workload socket, when asked for ----
    //
    // A failure to bind is logged and not fatal: the node is still worth
    // attesting, and a restart loop over a socket path helps nobody.
    let socket_handle = config.agent_socket.clone().and_then(|path| {
        match workload_socket::bind(&path, config.agent_socket_group.as_deref()) {
            Ok(listener) => {
                let issuer = Arc::new(workload_socket::AgentIssuer {
                    config: Arc::clone(&config),
                    cert_store: Arc::clone(&cert_store),
                    client: Arc::clone(&attestation_client),
                    engine: Arc::clone(&engine),
                });
                Some(tokio::spawn(workload_socket::serve(
                    listener,
                    path,
                    issuer,
                    shutdown_rx.clone(),
                )))
            }
            Err(e) => {
                tracing::error!(path = %path, error = %e, "workload socket NOT served");
                None
            }
        }
    });

    // ---- Pod socket, when the k8s-node recipe asks for it (K8S-6) ----
    //
    // Never under --claim-once (this is after its exit). As for the workload
    // socket, a failure is logged and not fatal; without the CRI reader or
    // the join secret's path the socket is not served at all, since every
    // request would be refused.
    let pod_socket_handle = pod_socket_task(&config, || {
        Arc::new(workload_socket::AgentIssuer {
            config: Arc::clone(&config),
            cert_store: Arc::clone(&cert_store),
            client: Arc::clone(&attestation_client),
            engine: Arc::clone(&engine),
        })
    }, shutdown_rx.clone());
    // ---- WireGuard admission socket, when asked for (K8S-10) ----
    //
    // A confidential Kubernetes node's drop-in sets OCCAM_K8S_WG_SOCKET:
    // occam-k8s-wg asks its own EAT there and has its peers' verified. As the
    // workload socket, a failure to bind is logged and not fatal; never under
    // --claim-once, which exited above.
    let k8s_wg_handle = config.k8s_wg_socket.clone().and_then(|path| {
        let verifier = match k8s_wg::PeerVerifier::new(&config) {
            Ok(v) => Arc::new(v),
            Err(e) => {
                tracing::error!(path = %path, error = %e, "WireGuard admission socket NOT served");
                return None;
            }
        };
        match workload_socket::bind(&path, config.k8s_wg_socket_group.as_deref()) {
            Ok(listener) => {
                let issuer = Arc::new(workload_socket::AgentIssuer {
                    config: Arc::clone(&config),
                    cert_store: Arc::clone(&cert_store),
                    client: Arc::clone(&attestation_client),
                    engine: Arc::clone(&engine),
                });
                Some(tokio::spawn(k8s_wg::serve(
                    listener,
                    path,
                    issuer,
                    verifier,
                    config.node_id.clone(),
                    shutdown_rx.clone(),
                )))
            }
            Err(e) => {
                tracing::error!(path = %path, error = %e, "WireGuard admission socket NOT served");
                None
            }
        }
    });

    // ---- The signed Kubernetes allowlist, for the NRI plugin (K8S-5b) ----
    //
    // In the running system only, never with --claim-once (which exited
    // above), and only on a node whose measured root pins a signer: the task
    // reads the tenant's signed set, verifies it under that key and writes the
    // node's decision where the plugin reads it.
    let k8s_policy_handle = k8s_policy::spawn(&config, heartbeat_http_client.clone(), shutdown_rx.clone());

    // ---- CSI socket, when the k8s-node recipe asks for it (K8S-7) ----
    //
    // Never under --claim-once (this is after its exit). A failure is logged
    // and not fatal; without the join entry naming the image id the socket
    // is not served at all, since no stored name could be formed.
    let csi_socket_handle = csi_socket_task(
        &config,
        |wiring| {
            csi_deps(
                wiring,
                Arc::new(pod_secrets::ControlPlaneAudit {
                    http: heartbeat_http_client.clone(),
                    cp_endpoint: config.cp_endpoint.clone(),
                }),
                Arc::new(AgentPodSecretSource {
                    config: Arc::clone(&config),
                    cert_store: Arc::clone(&cert_store),
                    attestation_client: Arc::clone(&attestation_client),
                    engine: Arc::clone(&engine),
                    http_client: heartbeat_http_client.clone(),
                }),
                Arc::clone(&cert_store) as Arc<dyn pod_secrets::EnclaveOf>,
            )
        },
        shutdown_rx.clone(),
    );

    // ---- Start heartbeat loop ----
    let mut heartbeat_loop = heartbeat::loop_task::HeartbeatLoop::new(
        Arc::clone(&config),
        Arc::clone(&cert_store),
        Arc::clone(&enrollment_client),
        Arc::clone(&engine),
        Arc::clone(&attestation_client),
        heartbeat_http_client,
        shutdown_rx.clone(),
        shutdown_tx.clone(),
    );

    let mut heartbeat_handle = tokio::spawn(async move {
        heartbeat_loop.run().await;
    });

    // ---- Start revocation watcher ----
    let mut revocation_watcher = heartbeat::revocation_watcher::RevocationWatcher::new(
        &config.cp_endpoint,
        Arc::clone(&cert_store),
        revocation_http_client,
        shutdown_rx,
        shutdown_tx.clone(),
    );

    let mut revocation_handle = tokio::spawn(async move {
        revocation_watcher.run().await;
    });

    // ---- Wait for a shutdown signal, from the OS or from within ----
    //
    // Waiting only on SIGTERM/SIGINT is what produced the zombie: when the
    // heartbeat loop found the agent revoked, it stopped looping and the
    // process stayed up, holding no identity and sending nothing, while its
    // liveness probe kept passing.
    tracing::info!("oCCAM Agent fully initialized - waiting for shutdown signal");
    let mut internal_stop = shutdown_tx.subscribe();
    // The two tasks the agent cannot run without are waited on too (Fable
    // audit of 2026-11-01): until then a heartbeat loop or a revocation
    // watcher that ended or panicked without signalling the stop left the
    // process up and exiting zero at the next SIGTERM, attesting nothing
    // while its unit read as running. Either ending is a stop from within,
    // so the exit code is non-zero and the supervisor restarts it.
    let mut heartbeat_done = false;
    let mut revocation_done = false;
    let stopped_from_within = tokio::select! {
        () = wait_for_shutdown() => false,
        _ = internal_stop.changed() => true,
        ended = &mut heartbeat_handle => {
            heartbeat_done = true;
            log_task_end("heartbeat loop", ended.err());
            true
        }
        ended = &mut revocation_handle => {
            revocation_done = true;
            log_task_end("revocation watcher", ended.err());
            true
        }
    };

    // ---- Graceful shutdown ----
    if stopped_from_within && retired_policy(&enrollment_client, &attestation_client).is_some() {
        tracing::error!(
            exit_status = POLICY_RETIRED_EXIT_CODE,
            "Stopping because the policy that governs this enclave is retired - not \
             restarted: attach another policy to its enclave or list its measurement \
             in a policy in force, then restart the agent"
        );
    } else if stopped_from_within && enrollment_client.credential_refused().is_some() {
        tracing::error!(
            exit_status = CREDENTIAL_REFUSED_EXIT_CODE,
            "Stopping because this guest's enrolment credential was refused - not restarted: \
             give it a valid credential, then restart the agent"
        );
    } else if stopped_from_within && enrollment_client.node_revoked().is_some() {
        tracing::error!(
            refusal = "enclave_revoked",
            node_id = %config.node_id,
            exit_status = CREDENTIAL_REFUSED_EXIT_CODE,
            "Stopping because a renewal was refused: this node was revoked (OCCAM_ERR_010) - \
             not restarted: an administrator reinstates the node, then restart the agent, or \
             enrol it as a new node with a valid enrolment credential"
        );
    } else if stopped_from_within {
        tracing::error!(
            "Stopping because the agent can no longer operate - will exit non-zero so the supervisor restarts it"
        );
    } else {
        tracing::info!("Shutdown signal received - initiating graceful shutdown");
    }
    let _ = shutdown_tx.send(true);

    // Wait for background tasks to finish.
    let _ = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        // A JoinHandle the select above saw finish is not awaited again.
        if !heartbeat_done {
            let _ = heartbeat_handle.await;
        }
        if !revocation_done {
            let _ = revocation_handle.await;
        }
        if let Some(h) = socket_handle {
            let _ = h.await;
        }
        if let Some(h) = csi_socket_handle {
            let _ = h.await;
        }
        if let Some(h) = pod_socket_handle {
            let _ = h.await;
        }
        if let Some(h) = k8s_policy_handle {
            let _ = h.await;
        }
        if let Some(h) = k8s_wg_handle {
            let _ = h.await;
        }
    })
    .await;

    // Clear secrets from memory.
    cert_store.clear().await;
    tracing::info!("oCCAM Agent shut down cleanly - all secrets zeroized");

    // A stop that came from inside is a failure, and the exit code has to say
    // so: `Restart=on-failure` in the systemd unit does nothing for a process
    // that exits zero. Either the agent was revoked, or it re-enrolled and
    // needs a restart to pick up the new identity - both want the supervisor
    // to act, and neither is a clean shutdown. A renewal refused under a
    // retired policy is the exception (2026-10-05), and so is an attestation
    // (A-017): enrollment-svc finds the enclave by its node and refuses the
    // restarted agent the same way, so the status is the one the unit does
    // not restart.
    if stopped_from_within {
        if retired_policy(&enrollment_client, &attestation_client).is_some() {
            std::process::exit(POLICY_RETIRED_EXIT_CODE);
        }
        if enrollment_client.credential_refused().is_some() {
            std::process::exit(CREDENTIAL_REFUSED_EXIT_CODE);
        }
        if enrollment_client.node_revoked().is_some() {
            std::process::exit(CREDENTIAL_REFUSED_EXIT_CODE);
        }
        std::process::exit(1);
    }
}

/// The line a task the agent needs leaves when it ends before the stop.
fn log_task_end(task: &str, panic: Option<tokio::task::JoinError>) {
    if let Some(e) = panic {
        tracing::error!(task, error = %e, "a task the agent needs panicked: stopping");
    } else {
        tracing::error!(task, "a task the agent needs ended: stopping");
    }
}

/// Run pre-startup safety checks.
///
/// Verifies:
/// 1. Swap is disabled (memory safety for secrets)
/// 2. TEE device is available
fn run_preflight_checks(config: &AgentConfig) -> Result<(), occam_shared::AgentError> {
    tracing::info!("Running pre-startup checks");

    // Check 1: Verify swap is disabled.
    check_swap_disabled()?;

    // Check 2: Verify TEE device exists (if type is known).
    if let Some(tee_type) = config.tee_type_override {
        check_tee_device(tee_type)?;
    }

    tracing::info!("All pre-startup checks passed");
    Ok(())
}

/// Verify that swap is disabled on this node.
///
/// Reads `/proc/swaps` on Linux. On non-Linux platforms (dev/CI),
/// this check is mocked and always passes.
fn check_swap_disabled() -> Result<(), occam_shared::AgentError> {
    // On Linux, read /proc/swaps to check for active swap partitions.
    #[cfg(target_os = "linux")]
    {
        match std::fs::read_to_string("/proc/swaps") {
            Ok(contents) => {
                // /proc/swaps has a header line. If there are more lines,
                // swap is enabled.
                let swap_lines: Vec<&str> = contents.lines().skip(1).collect();
                if swap_lines.is_empty() {
                    tracing::info!("Swap check passed: no swap partitions active");
                    Ok(())
                } else {
                    tracing::error!(
                        swap_count = swap_lines.len(),
                        "SECURITY: Swap is enabled - secrets could be paged to disk"
                    );
                    Err(occam_shared::AgentError::SwapEnabled)
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "Cannot read /proc/swaps - assuming swap is disabled");
                Ok(())
            }
        }
    }

    // On non-Linux (Windows, macOS - dev only), skip the check.
    #[cfg(not(target_os = "linux"))]
    {
        tracing::warn!("Swap check skipped: not running on Linux (dev/CI mode)");
        Ok(())
    }
}

/// Verify that the TEE device file exists.
fn check_tee_device(tee_type: occam_shared::TeeType) -> Result<(), occam_shared::AgentError> {
    let device = match tee_type {
        occam_shared::TeeType::SevSnp | occam_shared::TeeType::SevSnpWithNvidiaGpu => {
            // Guest interface only. /dev/sev is the HOST device, created by
            // the ccp module on any EPYC with a PSP, so accepting it made
            // every EPYC host look like a confidential guest.
            "/dev/sev-guest"
        }
        occam_shared::TeeType::Tdx | occam_shared::TeeType::TdxWithNvidiaGpu => "/dev/tdx_guest",
        _ => {
            tracing::debug!(tee_type = %tee_type, "No device check for this TEE type");
            return Ok(());
        }
    };

    if std::path::Path::new(device).exists() {
        tracing::info!(device, "TEE device check passed");
        Ok(())
    } else {
        // On non-Linux, the device will never exist - warn but continue.
        if cfg!(target_os = "linux") {
            tracing::error!(device, "TEE device not found");
            Err(occam_shared::AgentError::TeeDeviceUnavailable {
                device: device.to_string(),
            })
        } else {
            tracing::warn!(
                device,
                "TEE device not found (non-Linux - continuing in dev mode)"
            );
            Ok(())
        }
    }
}

/// Claim each configured secret and write it where the workload will read it.
///
/// Failures are logged and do not stop the agent. A node whose workload cannot
/// get its secret is still a node worth attesting - and the alternative, a
/// `process::exit`, would put the agent in the restart loop this codebase
/// removed today for a different reason.
///
/// # Where the secret goes
///
/// A file, mode `0400`, owned by the agent's user. That contradicts nothing in
/// this module's header: the invariant there is that *this agent's* keys never
/// touch disk, and it holds. A released secret has to reach the workload
/// somehow, and the alternative - a local socket protocol - is a larger design
/// than this is ready for. (The workload socket, `workload_socket`, serves
/// results for a Relying Party's nonce, not secrets.)
///
/// The path is expected to be under `/run`, which is tmpfs. That matters more
/// than it looks: `run_preflight_checks` refuses to start the agent while swap
/// is active, so a secret written there cannot be paged to a disk. A path
/// somewhere else will work and will not have that property.
///
/// Returns whether every configured secret was written - what `--claim-once`
/// exits on. The daemon ignores it and keeps its old behaviour: log, carry on.
///
/// With `OCCAM_SHARE_RELEASER_URL` set, each secret is claimed with its own
/// attestation, taken for a nonce the releaser issued (`GET /nonce`), because
/// the releaser accepts a result once. Without it, one attestation serves all.
///
/// `secrets` are the pairs to claim: `config.secrets` at start, the weights
/// key alone from the heartbeat loop (B300-16b). The loop itself is
/// [`claim_secrets_with`], which the refresh of K8S-2 shares.
async fn claim_configured_secrets(
    config: &AgentConfig,
    secrets: &[(String, String)],
    cert_store: &CertStore,
    attestation_client: &AttestationClient,
    engine: &dyn quote_engine::QuoteEngine,
    http_client: &reqwest::Client,
) -> bool {
    claim_secrets_with(config, secrets, cert_store, attestation_client, engine, http_client, SecretWrite::Create)
        .await
        .all_written()
}

/// How a claimed secret reaches its file (K8S-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SecretWrite {
    /// Created or truncated in place, mode `0400` ([`write_secret_file`]):
    /// the claim at start and the weights key, as before K8S-2.
    Create,
    /// Written beside the file and renamed over it, only when the bytes
    /// changed ([`replace_secret_file_if_changed`]), the file kept when the
    /// claim fails: the secrets the heartbeat loop claims again, which a
    /// reader (k3s, the network component) may be reading at that moment.
    ReplaceIfChanged,
}

/// What one claim of several secrets came to (K8S-2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ClaimOutcome {
    /// Files written with a new value.
    written: usize,
    /// Released with the bytes already in place (refresh), or an optional
    /// secret not configured now: nothing written.
    unchanged: usize,
    /// Not released, or not written: the file, if any, left as it was.
    failed: usize,
    /// The paths of the secrets counted in `failed`, in the order claimed:
    /// what the heartbeat loop counts an API key list's failed refreshes on
    /// (S-LOW1212, `heartbeat::loop_task`'s `ApiKeyListBound`).
    failed_paths: Vec<String>,
}

impl ClaimOutcome {
    /// Every secret released and in place: what `--claim-once` exits on.
    const fn all_written(&self) -> bool {
        self.failed == 0
    }

    /// One secret not released or not written, at `path`.
    fn fail(&mut self, path: &str) {
        self.failed += 1;
        self.failed_paths.push(path.to_owned());
    }
}

/// The secrets the heartbeat loop claims again (K8S-2, K8S-JOIN-04): the
/// claim at start's loop, each file replaced only when its bytes changed and
/// kept when its claim fails ([`SecretWrite::ReplaceIfChanged`]).
async fn refresh_configured_secrets(
    config: &AgentConfig,
    secrets: &[(String, String)],
    cert_store: &CertStore,
    attestation_client: &AttestationClient,
    engine: &dyn quote_engine::QuoteEngine,
    http_client: &reqwest::Client,
) -> ClaimOutcome {
    claim_secrets_with(config, secrets, cert_store, attestation_client, engine, http_client, SecretWrite::ReplaceIfChanged)
        .await
}

/// The one claim loop (K8S-2 made it a function of its own): each of
/// `secrets` claimed and written as `write` says.
async fn claim_secrets_with(
    config: &AgentConfig,
    secrets: &[(String, String)],
    cert_store: &CertStore,
    attestation_client: &AttestationClient,
    engine: &dyn quote_engine::QuoteEngine,
    http_client: &reqwest::Client,
    write: SecretWrite,
) -> ClaimOutcome {
    let none_claimed = ClaimOutcome {
        failed: secrets.len(),
        failed_paths: secrets.iter().map(|(_, path)| path.clone()).collect(),
        ..ClaimOutcome::default()
    };
    let Some(enclave_id) = cert_store.enclave_id().await else {
        tracing::error!("cannot claim secrets: this agent has no enclave identity");
        return none_claimed;
    };
    let Some(encryption_key) = cert_store.encryption_private_key().await else {
        tracing::error!(
            "cannot claim secrets: this agent enrolled without an encryption \
             key, so a release could only come back in the clear"
        );
        return none_claimed;
    };

    // The quote commits to the key the secrets will be wrapped to, and the
    // result names it: the share releaser wraps its half to that key only.
    let pubkey = crate::bootstrap::enrollment::encryption_public_point(&encryption_key).ok();
    // And the X-Wing key beside it (2026-10-24, lot PQ-2): the quote commits
    // to both, a release to an enclave that registered it comes back in v2.
    let xwing = cert_store.encryption_xwing_key().await;
    let xwing_pubkey = xwing.as_ref().map(occam_shared::secret_wrap::XWingSecretKey::public_key);
    // And the MLKEM1024-P384 key (2026-12-02, lot PQ-4-KEM): a release to an
    // enclave that registered it comes back in v3.
    let mlkem = cert_store.encryption_mlkem1024p384_key().await;
    let mlkem_pubkey = mlkem.as_ref().map(occam_shared::secret_wrap::MlKem1024P384SecretKey::public_key);
    let attester = ResultSource {
        config,
        attestation_client,
        engine,
        enclave_id,
        pubkey: pubkey.as_deref(),
        xwing_pubkey: xwing_pubkey.as_deref(),
        mlkem1024p384_pubkey: mlkem_pubkey.as_deref(),
    };

    let client = crate::secrets::SecretClient::new(
        http_client.clone(),
        &config.cp_endpoint,
        config.share_releaser_url.as_deref(),
    )
    .with_source(config.secret_source)
    .with_okms(config.okms.clone())
    .with_commitments(config.secret_commitments.clone())
    .with_split_values(config.split_values.clone());

    // One attestation for every secret when nobody checks a nonce: they are
    // all released to the same enclave at the same moment, and a control-plane
    // nonce is spent per attestation. With a releaser, one per secret, each for
    // a nonce of the releaser's: it spends its nonce on the first token that
    // passes, so a second secret claimed with the same token would be refused.
    // Under okms, one per secret too, each for a nonce of OKMS's.
    let shared_jwt = if one_token_serves_every_claim(config) {
        let Some(jwt) = attester.fresh_jwt(None).await else {
            return none_claimed;
        };
        Some(jwt)
    } else {
        None
    };

    // In a refresh, a failure keeps the file in place: the value claimed at
    // start, or at the last refresh, stays what the node reads.
    let kept = if write == SecretWrite::ReplaceIfChanged { " - the previous value kept" } else { "" };
    let mut outcome = ClaimOutcome::default();
    for (name, path) in secrets {
        let Some((jwt, nonce)) = claim_jwt(&attester, &client, shared_jwt.as_ref(), name).await else {
            outcome.fail(path);
            continue;
        };
        // K8S-SIGNED: a join or network secret is held to the tenant's
        // signature and the node's floor before anything is written; the
        // payload alone reaches its file.
        let claimed = client
            .claim_keys_with_nonce(name, &jwt, nonce.as_deref(), &encryption_key, xwing.as_ref(), mlkem.as_ref())
            .await
            .and_then(|v| config.k8s_secrets.admit(name, v).map_err(|reason| occam_shared::AgentError::BootstrapFailed { reason }));
        match claimed {
            Ok(secret) => match write_claimed(write, path, &secret) {
                Ok(true) if write == SecretWrite::Create => {
                    outcome.written += 1;
                    tracing::info!(secret = %name, path = %path, "secret written");
                }
                Ok(true) => {
                    outcome.written += 1;
                    tracing::info!(secret = %name, path = %path, "secret refreshed: a new value written");
                }
                Ok(false) => {
                    outcome.unchanged += 1;
                    tracing::debug!(secret = %name, path = %path, "secret refreshed: unchanged");
                }
                Err(e) => {
                    outcome.fail(path);
                    tracing::error!(secret = %name, path = %path, error = %e, "could not write secret{kept}");
                }
            },
            // An optional secret that is not there is the normal state of,
            // say, the next disk key between rotations: said, not failed.
            Err(e) if config.optional_secrets.iter().any(|o| o == name) => {
                outcome.unchanged += 1;
                tracing::info!(secret = %name, error = %e, "optional secret not released - not configured now");
            }
            Err(e) => {
                outcome.fail(path);
                tracing::error!(secret = %name, error = %e, "could not claim secret{kept}");
            }
        }
    }
    outcome
}

/// `secret` written at `path` as `write` says: whether a new value was
/// written.
fn write_claimed(write: SecretWrite, path: &str, secret: &[u8]) -> std::io::Result<bool> {
    match write {
        SecretWrite::Create => write_secret_file(path, secret).map(|()| true),
        SecretWrite::ReplaceIfChanged => replace_secret_file_if_changed(path, secret),
    }
}

/// Whether one attestation serves every claim: no share releaser and no
/// OKMS checks a nonce. Each of those spends its nonce on the first result
/// that passes, so each claim then takes its own attestation.
fn one_token_serves_every_claim(config: &AgentConfig) -> bool {
    config.share_releaser_url.is_none() && config.secret_source != crate::config::SecretSource::Okms
}

/// The token one secret is claimed with, and the nonce it was taken for:
/// the shared one (no nonce) when nobody checks a nonce, else a fresh
/// attestation for a nonce of the releaser's, or of OKMS's under the okms
/// source, which spends it on the first token that passes. One rule, for
/// the configured secrets and a pod's (K8S-7).
async fn claim_jwt(
    attester: &ResultSource<'_>,
    client: &crate::secrets::SecretClient,
    shared: Option<&String>,
    name: &str,
) -> Option<(String, Option<String>)> {
    match shared {
        Some(jwt) => Some((jwt.clone(), None)),
        None => match client.claim_nonce(name).await {
            Ok(nonce) => attester.fresh_jwt(nonce.as_deref()).await.map(|jwt| (jwt, nonce)),
            Err(e) => {
                tracing::error!(secret = %name, error = %e, "cannot claim: no nonce from the share releaser or OKMS");
                None
            }
        },
    }
}

/// Everything one enclave needs to obtain a fresh Attestation Result.
struct ResultSource<'a> {
    config: &'a AgentConfig,
    attestation_client: &'a AttestationClient,
    engine: &'a dyn quote_engine::QuoteEngine,
    enclave_id: uuid::Uuid,
    /// The SEC1 point the quote commits to, so the result names it.
    pubkey: Option<&'a [u8]>,
    /// The X-Wing key the quote commits to beside it (2026-10-24, lot PQ-2).
    xwing_pubkey: Option<&'a [u8]>,
    /// The MLKEM1024-P384 key the quote commits to beside them (2026-12-02,
    /// lot PQ-4-KEM).
    mlkem1024p384_pubkey: Option<&'a [u8]>,
}

impl ResultSource<'_> {
    /// The token of a fresh, passing result, for `rp_nonce` when one is given.
    ///
    /// `None`, with the reason logged, when the attestation failed, did not
    /// pass, or passed without a token - a release is granted against the
    /// token, so each of the three leaves nothing to claim with.
    async fn fresh_jwt(&self, rp_nonce: Option<&str>) -> Option<String> {
        match self
            .attestation_client
            .attest_with_keys(
                self.config,
                self.enclave_id,
                self.engine,
                self.pubkey,
                crate::bootstrap::attestation::PqKeys {
                    xwing: self.xwing_pubkey,
                    mlkem1024p384: self.mlkem1024p384_pubkey,
                },
                rp_nonce,
            )
            .await
        {
            Ok(r) if r.success => {
                if r.jwt.is_none() {
                    tracing::error!(
                        "cannot claim secrets: the control plane issued no token for this \
                         attestation, and the token is what a release is granted against"
                    );
                }
                r.jwt
            }
            Ok(r) => {
                tracing::error!(
                    tcb_status = %r.tcb_status,
                    fail_code = crate::bootstrap::attestation::refusal_code(r.fail_code.as_deref()),
                    "cannot claim secrets: the attestation did not pass"
                );
                None
            }
            Err(e) => {
                tracing::error!(error = %e, "cannot claim secrets: attestation failed");
                None
            }
        }
    }
}

/// Write `bytes` to `path` readable by nobody but this user.
///
/// The mode is set with `OpenOptions` rather than after the fact: creating the
/// file `0644` and chmod-ing it leaves a window, short and real, in which
/// anything on the node can read the secret.
fn write_secret_file(path: &str, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    if let Some(parent) = std::path::Path::new(path).parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o400)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// Replace the secret at `path` with `bytes` when they differ from what it
/// holds (K8S-2): `Ok(false)`, nothing written, when they are equal; else
/// written `0400` to `<path>.refresh` (an earlier one removed first) and
/// renamed over `path`, so that a reader sees the old file or the new one,
/// never half of either, and `Ok(true)`. An error leaves `path` as it was.
fn replace_secret_file_if_changed(path: &str, bytes: &[u8]) -> std::io::Result<bool> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    match std::fs::read(path).map(zeroize::Zeroizing::new) {
        Ok(current) if current.as_slice() == bytes => return Ok(false),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    if let Some(parent) = std::path::Path::new(path).parent() {
        std::fs::create_dir_all(parent)?;
    }
    let staged = format!("{path}.refresh");
    match std::fs::remove_file(&staged) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(&staged)
        .and_then(|mut f| {
            f.write_all(bytes)?;
            f.sync_all()
        })
        .and_then(|()| std::fs::rename(&staged, path));
    if let Err(e) = written {
        let _ = std::fs::remove_file(&staged);
        return Err(e);
    }
    Ok(true)
}

/// Build the mTLS HTTP client the agent uses for the rest of its life.
///
/// The certificate it presents is NOT fixed here: rustls asks the cert
/// store's [`bootstrap::cert_store::IdentityResolver`] at every handshake, so
/// a renewal (a new identity stored) reaches the wire without rebuilding this
/// client or restarting the process.
///
/// Two clients over one TLS configuration: `requests` for every call that
/// expects an answer, bounded by [`http_limits::bounded`], and `stream` for
/// the revocation stream, whose response never ends and which
/// [`http_limits::streaming`] bounds at the connection only.
///
/// SECURITY: The private key stays in the in-memory cert store, never on disk.
async fn build_mtls_client(
    cert_store: &CertStore,
) -> Result<MtlsClients, occam_shared::AgentError> {
    if cert_store.cert_der().await.is_none() {
        return Err(occam_shared::AgentError::BootstrapFailed {
            reason: "No certificate in store - enrollment must complete first".to_string(),
        });
    }

    let ca_chain_pem = cert_store.ca_chain_pem().await.ok_or_else(|| {
        occam_shared::AgentError::BootstrapFailed {
            reason: "No CA chain in store - enrollment must complete first".to_string(),
        }
    })?;

    // The server is trusted as before: the public roots reqwest's
    // `rustls-tls` feature loads (webpki-roots - the ingress certificate is a
    // public one) plus the CA chain the control plane sent, a PEM bundle
    // (tenant CA, then root), which a private deployment's server
    // certificate chains to. The chain presented to the SERVER - leaf, tenant
    // CA, root, so that a proxy configured with the root alone can build the
    // path - is the resolver's, in `cert_store::certified_key`.
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut added = 0usize;
    for der in rustls::pki_types::CertificateDer::pem_slice_iter(&ca_chain_pem) {
        let der = der.map_err(|e| occam_shared::AgentError::BootstrapFailed {
            reason: format!("Failed to parse the CA chain as a PEM bundle: {e}"),
        })?;
        roots.add(der).map_err(|e| occam_shared::AgentError::BootstrapFailed {
            reason: format!("A CA certificate the control plane sent is not a trust anchor: {e}"),
        })?;
        added += 1;
    }
    if added == 0 {
        return Err(occam_shared::AgentError::BootstrapFailed {
            reason: "The control plane sent an empty CA chain".to_string(),
        });
    }

    let tls = mtls_client_tls_config(roots, cert_store.resolver())?;

    // No idle connection is kept. A connection is authenticated by the
    // certificate of its handshake, and at a renewal the control plane revokes
    // the certificate it supersedes: a pooled connection opened before the
    // renewal would go on presenting a revoked serial. Every request opens its
    // own handshake - a heartbeat every few minutes - and so presents the
    // resolver's current certificate, provided that handshake is a full one:
    // see `mtls_client_tls_config` for why no session is resumed.
    //
    // Both clients carry time limits (`http_limits`, 2026-10-05): until then
    // neither had any, and a control plane that accepted a connection and
    // never answered froze the heartbeat loop for ever.
    let requests = http_limits::bounded(reqwest::Client::builder())
        .use_preconfigured_tls(tls.clone())
        .pool_max_idle_per_host(0)
        .build()
        .map_err(|e| client_build_failed(&e))?;
    let stream = http_limits::streaming(reqwest::Client::builder())
        .use_preconfigured_tls(tls)
        .pool_max_idle_per_host(0)
        .build()
        .map_err(|e| client_build_failed(&e))?;

    tracing::info!("mTLS HTTP clients built (key material in memory only)");
    Ok(MtlsClients { requests, stream })
}

/// The agent's two mTLS clients; see [`build_mtls_client`].
struct MtlsClients {
    /// Heartbeat, attestation, secret claims: request and answer bounded.
    requests: reqwest::Client,
    /// The revocation stream: connection bounded, response open-ended.
    stream: reqwest::Client,
}

/// A client that would not build, with its cause.
///
/// SECURITY-adjacent diagnosability: reqwest's Display here is the word
/// "builder error". Everything that says why is in the source chain, which
/// cost an afternoon once already on a KMS error of exactly this shape.
fn client_build_failed(e: &reqwest::Error) -> occam_shared::AgentError {
    let cause = std::error::Error::source(e).map_or_else(String::new, ToString::to_string);
    occam_shared::AgentError::BootstrapFailed {
        reason: format!("Failed to build mTLS HTTP client: {e}: {cause}"),
    }
}

/// The TLS configuration of the agent's mTLS client: the server trusted
/// through `roots`, the client certificate asked of `resolver` at every
/// handshake, and **no TLS session resumption**.
///
/// # Why no resumption (2026-10-01)
///
/// A resumed session keeps the client certificate of the handshake that first
/// opened it: the client sends none, and the server - nginx in front of
/// api-gw - goes on reporting the old one. rustls resumes by default, so after
/// a renewal each new connection resumed a session opened under the
/// certificate the renewal had just revoked. api-gw answered 401 three times,
/// the agent cleared its identity and exited. On the lab guest systemd
/// restarted it and it enrolled again 11 s later: two certificates in
/// `agent_certificates` for every renewal. The disk-bound node, whose init
/// powers off when the agent exits, went down at its first renewal. Both
/// measured on the reference host, 2026-09-30 16:06 and 2026-10-01 06:03 UTC. The
/// resolver of 2026-09-25 put the new certificate in every *full* handshake,
/// and no handshake after the first one was full.
///
/// A full handshake per request, one heartbeat a minute, costs nothing that
/// matters.
///
/// # On oCCAM's provider (PQ-3, 2026-10-24)
///
/// `occam_shared::tls_provider`: rustls on aws-lc-rs, X25519MLKEM768 offered
/// first, then X25519 and P-256. Until then this client was on `ring`, which
/// offers no hybrid group. The hybrid group is used only when the server
/// offers it too: the ingress's own group list decides (Q-PQ-5).
///
/// # Errors
///
/// `BootstrapFailed` when the provider offers no protocol version.
fn mtls_client_tls_config(
    roots: rustls::RootCertStore,
    resolver: Arc<crate::bootstrap::cert_store::IdentityResolver>,
) -> Result<rustls::ClientConfig, occam_shared::AgentError> {
    let mut tls =
        rustls::ClientConfig::builder_with_provider(occam_shared::tls_provider::shared())
            .with_safe_default_protocol_versions()
            .map_err(|e| occam_shared::AgentError::BootstrapFailed {
                reason: format!("No TLS protocol version available: {e}"),
            })?
            .with_root_certificates(roots)
            .with_client_cert_resolver(resolver);
    tls.resumption = rustls::client::Resumption::disabled();
    Ok(tls)
}

/// Wait for a shutdown signal (SIGTERM / SIGINT on Unix, Ctrl+C on all platforms).
async fn wait_for_shutdown() {
    // Cross-platform shutdown signal handling.
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).expect("Failed to register SIGTERM");
        let mut sigint = signal(SignalKind::interrupt()).expect("Failed to register SIGINT");
        tokio::select! {
            _ = sigterm.recv() => {
                tracing::info!("Received SIGTERM");
            }
            _ = sigint.recv() => {
                tracing::info!("Received SIGINT");
            }
        }
    }

    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c()
            .await
            .expect("Failed to register Ctrl+C handler");
        tracing::info!("Received Ctrl+C");
    }
}

/// No TEE device and no override: exit 78, not 1, and the systemd unit refuses
/// to restart on it.
///
/// This is not a transient fault: a machine without a TEE device will not grow
/// one, and `Restart=on-failure` turned that into the same line every five
/// seconds for as long as anybody left it running. Watched twice on
/// 2026-09-17, on two different hosts, by an operator who had installed the
/// agent beside the control plane rather than inside the guest - which is an
/// easy mistake, since `/dev/sev` exists on an SNP *host* and `/dev/sev-guest`
/// only in the VM.
///
/// 78 is sysexits.h `EX_CONFIG`: "something was found in an unconfigured or
/// misconfigured state". Reusing it rather than inventing a number means
/// `systemd-analyze exit-status 78` explains it without this repository having
/// to.
fn exit_without_a_tee() -> ! {
    tracing::error!(
        "No TEE device detected and no override configured. This machine \
         has no TEE: the agent belongs on the confidential guest, not on \
         its host - /dev/sev is the host's PSP device, /dev/sev-guest is \
         the one this needs. Not restarting."
    );
    std::process::exit(NO_TEE_EXIT_CODE);
}

/// Exit when a TEE device is present and the CPU contradicts it
/// (`quote_engine::detect_tee_type`, since 2026-09-28).
///
/// The same status as [`exit_without_a_tee`], and for the same reason: the
/// contradiction is a property of the machine, a restart finds it again, and
/// `RestartPreventExitStatus` should stop the loop. The message names the
/// device and what contradicts it; `OCCAM_TEE_TYPE` overrides detection for
/// an operator who knows better.
fn exit_on_a_contradicted_tee(e: &occam_shared::AgentError) -> ! {
    tracing::error!(
        error = %e,
        "A TEE device is present but the CPU contradicts it, so this machine \
         is not the platform the device claims. Not enrolling, not restarting."
    );
    std::process::exit(NO_TEE_EXIT_CODE);
}

/// The control plane's refusal under a retired policy, wherever the agent
/// heard it: at enrolment or a renewal, or at an attestation (A-017).
///
/// What the agent exits [`POLICY_RETIRED_EXIT_CODE`] on. Two clients, one
/// answer: each keeps the refusal it was given (`EnrollmentClient` since
/// 2026-10-05, `AttestationClient` since A-017, the same day), and both read
/// it with `enrollment::retired_policy_refusal`.
fn retired_policy(enrollment: &EnrollmentClient, attestation: &AttestationClient) -> Option<String> {
    enrollment
        .policy_retired()
        .or_else(|| attestation.policy_retired())
}

/// Exit when the enrolment, or a secret claim's attestation (A-017), was
/// refused under a retired policy ([`POLICY_RETIRED_EXIT_CODE`]): every
/// retry would be refused the same way, so the agent says so once and is not
/// restarted.
fn exit_under_a_retired_policy(refusal: &str) -> ! {
    tracing::error!(
        refusal,
        "The policy that governs this enclave is retired: the control plane admits, \
         attests and releases nothing under it, and a retirement is never undone. Not \
         retrying, not restarting. To admit this node again, attach another policy to \
         its enclave or list its measurement in a policy in force; then restart the agent."
    );
    std::process::exit(POLICY_RETIRED_EXIT_CODE);
}

/// Exit with [`CREDENTIAL_REFUSED_EXIT_CODE`], saying why: the control plane
/// refused this guest's enrolment credential, or its file is unusable.
fn exit_on_a_refused_credential(refusal: &str) -> ! {
    tracing::error!(
        refusal,
        "The enrolment credential was refused, or cannot be used: absent where the tenant \
         requires one, unknown, revoked, expired, outside its measurements, exhausted, or a \
         file owned or readable too widely. Not retrying, not restarting. Give this guest a \
         valid credential the tenant issued (OCCAM_ENROLMENT_CREDENTIAL_FILE, 0600 for the \
         agent's user or root:<its group> 0640), then restart the agent."
    );
    std::process::exit(CREDENTIAL_REFUSED_EXIT_CODE);
}

/// Exit with [`CREDENTIAL_REFUSED_EXIT_CODE`] when the control plane refused
/// this node as revoked (403 `OCCAM_ERR_010`, ISS-8, GitHub issue #8,
/// 2026-10-16), saying why and the way out: every enrolment of a revoked
/// node is refused until an administrator reinstates it, so systemd
/// restarting the agent every 5 s, as it did until then, only asked again.
fn exit_on_a_revoked_node(answer: &str, node_id: &str) -> ! {
    tracing::error!(
        refusal = "enclave_revoked",
        answer,
        node_id,
        exit_status = CREDENTIAL_REFUSED_EXIT_CODE,
        "The control plane refused this node: the enclave of this node id was revoked by its \
         tenant (403 OCCAM_ERR_010), and a revoked node stays refused at every enrolment. Not \
         retrying, not restarting: a restart is refused the same way. To admit this machine \
         again, an administrator reinstates the node (POST /api/v1/enclaves/{{id}}/reinstate), \
         then restart the agent; or enrol it as a new node, under another node id, with a valid \
         enrolment credential. Revoking an enclave stops one node: to keep an image out, \
         withdraw its measurement or retire its policy."
    );
    std::process::exit(CREDENTIAL_REFUSED_EXIT_CODE);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A refused credential has its own status (2026-10-05): not 77, a
    /// retired policy, not 78, no TEE, not 75, try again.
    #[test]
    fn a_refused_credential_has_its_own_exit_status() {
        for other in [0, 1, CLAIM_FAILED_EXIT_CODE, NO_TEE_EXIT_CODE, POLICY_RETIRED_EXIT_CODE] {
            assert_ne!(CREDENTIAL_REFUSED_EXIT_CODE, other);
        }
    }

    /// The unit does not restart an agent whose credential was refused:
    /// every restart would be refused, audited and logged again.
    #[test]
    fn the_unit_does_not_restart_on_a_refused_credential() {
        let unit = include_str!("../pkg/occam-agent.service");
        let wanted = format!("RestartPreventExitStatus={CREDENTIAL_REFUSED_EXIT_CODE}");
        assert!(
            unit.lines().any(|l| l.trim() == wanted),
            "occam-agent.service does not carry `{wanted}`"
        );
    }

    // ── A renewal reaches the wire (2026-10-01) ──────────────────────────

    /// A CA and its key.
    fn ca() -> (rcgen::Certificate, rcgen::Issuer<'static, rcgen::KeyPair>) {
        let key = rcgen::KeyPair::generate().expect("CA key");
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("CA params");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).expect("CA");
        (cert, rcgen::Issuer::new(params, key))
    }

    /// A leaf for `name`, signed by `ca`, and its key.
    fn leaf(name: &str, ca_key: &rcgen::Issuer<'static, rcgen::KeyPair>) -> (rcgen::Certificate, rcgen::KeyPair) {
        let key = rcgen::KeyPair::generate().expect("leaf key");
        let cert = rcgen::CertificateParams::new(vec![name.to_owned()])
            .expect("leaf params")
            .signed_by(&key, ca_key)
            .expect("leaf");
        (cert, key)
    }

    /// An agent identity, `leaf` and its key under `ca`, as enrolment stores it.
    fn identity(
        ca: &rcgen::Certificate,
        leaf: &rcgen::Certificate,
        key: &rcgen::KeyPair,
    ) -> crate::bootstrap::cert_store::StoredIdentity {
        crate::bootstrap::cert_store::StoredIdentity {
            identity: occam_shared::MtlsIdentity {
                cert_der: leaf.der().to_vec(),
                private_key: key.serialize_der(),
                encryption_private_key: None,
                encryption_xwing_seed: None,
                encryption_mlkem1024p384_seed: None,
            },
            enclave_id: uuid::Uuid::new_v4(),
            ca_chain_pem: ca.pem().into_bytes(),
            issued_at: std::time::Instant::now(),
            validity: std::time::Duration::from_secs(4 * 3600),
        }
    }

    /// What a server saw on each connection: the client leaf (`None` for
    /// none) and the key exchange group negotiated.
    type SeenLeaves = Vec<(Option<Vec<u8>>, Option<rustls::NamedGroup>)>;

    /// A server that requires a client certificate under `client_ca` and,
    /// like nginx, resumes sessions - rustls's server default - on oCCAM's
    /// provider. It accepts `n` connections and returns what it saw on each,
    /// and the CA a client must trust it under.
    fn resuming_mtls_server(
        client_ca: &rcgen::Certificate,
        n: usize,
    ) -> (std::net::SocketAddr, rcgen::Certificate, std::thread::JoinHandle<SeenLeaves>) {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use std::io::Write as _;

        let (server_ca, server_ca_key) = ca();
        let (server_leaf, server_key) = leaf("localhost", &server_ca_key);
        let mut client_roots = rustls::RootCertStore::empty();
        client_roots.add(CertificateDer::from(client_ca.der().to_vec())).expect("client CA");
        let provider = occam_shared::tls_provider::shared();
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(client_roots),
            Arc::clone(&provider),
        )
        .build()
        .expect("client verifier");
        let config = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("versions")
                .with_client_cert_verifier(verifier)
                .with_single_cert(
                    vec![CertificateDer::from(server_leaf.der().to_vec())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
                )
                .expect("server certificate"),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("address");
        let server = std::thread::spawn(move || {
            (0..n)
                .map(|_| {
                    let (tcp, _) = listener.accept().expect("accept");
                    let conn = rustls::ServerConnection::new(Arc::clone(&config)).expect("server connection");
                    let mut tls = rustls::StreamOwned::new(conn, tcp);
                    // Completes the handshake; the session tickets go out
                    // ahead of this byte.
                    tls.write_all(b"x").expect("write");
                    tls.flush().expect("flush");
                    let seen = tls.conn.peer_certificates().and_then(|c| c.first()).map(|c| c.as_ref().to_vec());
                    let group = tls.conn.negotiated_key_exchange_group().map(rustls::crypto::SupportedKxGroup::name);
                    tls.conn.send_close_notify();
                    let _ = tls.flush();
                    (seen, group)
                })
                .collect()
        });
        (addr, server_ca, server)
    }

    /// One connection with the agent's TLS configuration, held until the
    /// server's byte - and the session tickets before it - has been read.
    fn connect(addr: std::net::SocketAddr, config: &Arc<rustls::ClientConfig>) {
        use std::io::Read as _;
        let tcp = std::net::TcpStream::connect(addr).expect("connect");
        let name = rustls::pki_types::ServerName::try_from("localhost").expect("server name");
        let conn = rustls::ClientConnection::new(Arc::clone(config), name).expect("client connection");
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        let mut byte = [0_u8; 1];
        tls.read_exact(&mut byte).expect("the server's byte");
    }

    /// The defect of 2026-09-30: rustls resumed the first connection's
    /// session, a resumed session carries the first certificate, and nginx
    /// saw the certificate the renewal had just revoked - three 401s, and the
    /// agent exited. After a renewal the next connection must present the
    /// renewed certificate.
    #[tokio::test]
    async fn a_renewed_certificate_is_the_one_the_next_connection_presents() {
        let (client_ca, client_ca_key) = ca();
        let (first, first_key) = leaf("first", &client_ca_key);
        let (renewed, renewed_key) = leaf("renewed", &client_ca_key);
        let (addr, server_ca, server) = resuming_mtls_server(&client_ca, 2);

        let mut server_roots = rustls::RootCertStore::empty();
        server_roots
            .add(rustls::pki_types::CertificateDer::from(server_ca.der().to_vec()))
            .expect("server CA");
        let store = CertStore::new();
        let config = Arc::new(mtls_client_tls_config(server_roots, store.resolver()).expect("TLS config"));

        store.store(identity(&client_ca, &first, &first_key)).await;
        connect(addr, &config);
        store.store(identity(&client_ca, &renewed, &renewed_key)).await;
        connect(addr, &config);

        let seen = server.join().expect("server thread");
        assert_eq!(seen[0].0.as_deref(), Some(first.der().as_ref()), "the first connection did not present the first certificate");
        assert_eq!(
            seen[1].0.as_deref(),
            Some(renewed.der().as_ref()),
            "after the renewal the server still saw the old certificate: the session was resumed"
        );
    }

    /// The agent's mTLS client offers exactly oCCAM's groups, the hybrid
    /// X25519MLKEM768 first (PQ-3, 2026-10-24); its renewal resolver and its
    /// refusal to resume are those of 2026-10-01, held by the test above.
    ///
    /// To watch it fail: build `mtls_client_tls_config` on `ring`, or on
    /// rustls' default aws-lc-rs provider (P-384 offered too).
    #[test]
    fn the_mtls_client_offers_the_hybrid_group_first() {
        let config = mtls_client_tls_config(rustls::RootCertStore::empty(), CertStore::new().resolver()).expect("TLS config");
        let groups: Vec<rustls::NamedGroup> = config.crypto_provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(groups, occam_shared::tls_provider::KX_GROUPS.to_vec());
        assert_eq!(groups[0], rustls::NamedGroup::X25519MLKEM768, "the hybrid group is not offered first");
    }

    /// Against a server on oCCAM's provider, both of the agent's connections
    /// - before and after a renewal - are hybrid post-quantum, and the
    /// renewed certificate is still the one presented.
    ///
    /// To watch it fail: build `mtls_client_tls_config` on `ring`.
    #[tokio::test]
    async fn the_agents_mtls_handshakes_negotiate_x25519mlkem768() {
        let (client_ca, client_ca_key) = ca();
        let (first, first_key) = leaf("first", &client_ca_key);
        let (renewed, renewed_key) = leaf("renewed", &client_ca_key);
        let (addr, server_ca, server) = resuming_mtls_server(&client_ca, 2);
        let mut server_roots = rustls::RootCertStore::empty();
        server_roots
            .add(rustls::pki_types::CertificateDer::from(server_ca.der().to_vec()))
            .expect("server CA");
        let store = CertStore::new();
        let config = Arc::new(mtls_client_tls_config(server_roots, store.resolver()).expect("TLS config"));

        store.store(identity(&client_ca, &first, &first_key)).await;
        connect(addr, &config);
        store.store(identity(&client_ca, &renewed, &renewed_key)).await;
        connect(addr, &config);

        let seen = server.join().expect("server thread");
        for (n, (_, group)) in seen.iter().enumerate() {
            assert_eq!(*group, Some(rustls::NamedGroup::X25519MLKEM768), "connection {n} was not hybrid post-quantum");
        }
        assert_eq!(seen[1].0.as_deref(), Some(renewed.der().as_ref()), "the renewed certificate was not presented");
    }

    fn argv(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn claim_once_refuses_the_weights_key() {
        let mut config = crate::test_http::agent_config("http://127.0.0.1:9");
        assert_eq!(
            claim_once_refusal(&config),
            Some("--claim-once with no OCCAM_SECRETS: there is nothing to claim. Not retrying.")
        );
        config.secrets = vec![("abcdef012345-root".to_owned(), "/run/occam-image/secrets/root".to_owned())];
        assert_eq!(claim_once_refusal(&config), None);
        config.weights_secret = Some((
            "abcdef012345-weights".to_owned(),
            crate::config::WEIGHTS_KEY_PATH.to_owned(),
        ));
        let refusal = claim_once_refusal(&config).expect("the weights key is refused");
        assert!(refusal.contains("never claims <image id>-weights") && refusal.contains("AI-REL-02"), "{refusal}");
    }

    /// The configuration of a composite image, read as `from_env` reads
    /// it.
    fn composite_image_config(tee: &'static str) -> AgentConfig {
        AgentConfig::from_vars(move |name: &str| {
            let value = match name {
                "OCCAM_CP_ENDPOINT" => "http://127.0.0.1:9",
                "OCCAM_REGION" => "eu-west-gra",
                "OCCAM_NODE_ID" => "node",
                "OCCAM_TEE_TYPE" => tee,
                "OCCAM_GPU_COUNT" => "2",
                "OCCAM_SECRETS" => "abcdef012345-weights=/run/occam/secrets/weights,abcdef012345-db=/run/occam/secrets/db",
                _ => return None,
            };
            Some(value.to_owned())
        })
        .expect("a GPU image's agent")
    }

    /// The claim at start never takes the weights key (B300-16b,
    /// AI-REL-02): under either composite type, the secrets it claims are
    /// the image's others, and a weights key found among `config.secrets`
    /// is still left out.
    #[test]
    fn the_claim_at_start_never_takes_the_weights_key() {
        let db = ("abcdef012345-db".to_owned(), "/run/occam/secrets/db".to_owned());
        for tee in ["SEV_SNP_WITH_NVIDIA_GPU", "TDX_WITH_NVIDIA_GPU"] {
            let mut config = composite_image_config(tee);
            let weights = config.weights_secret.clone().expect("the weights key set aside");
            assert_eq!(secrets_claimed_at_start(&config), std::slice::from_ref(&db), "{tee}");
            config.secrets.push(weights);
            assert_eq!(secrets_claimed_at_start(&config), std::slice::from_ref(&db), "{tee}: put back among the secrets");
        }
        let mut config = crate::test_http::agent_config("http://127.0.0.1:9");
        config.secrets = vec![
            ("abcdef012345-model".to_owned(), crate::config::WEIGHTS_KEY_PATH.to_owned()),
            db,
        ];
        assert_eq!(secrets_claimed_at_start(&config), config.secrets, "a CPU image claims all its secrets");
    }

    /// Fable audit of 2026-11-01: `main` waits on the heartbeat loop and the
    /// revocation watcher as well as on the stop, either ending being a stop
    /// from within (a non-zero exit); a handle the wait saw finish is not
    /// awaited again. Read out of the production code.
    #[test]
    fn main_stops_when_a_task_it_needs_ends() {
        let source = include_str!("main.rs").replace("\r\n", "\n");
        let production = source.split("\n#[cfg(test)]\nmod tests {").next().expect("the production code");
        let start = production.find("let stopped_from_within = tokio::select! {").expect("the wait");
        let block = &production[start..start + production[start..].find("\n    };\n").expect("its end")];
        for arm in [
            "() = wait_for_shutdown() => false,",
            "_ = internal_stop.changed() => true,",
            "ended = &mut heartbeat_handle => {",
            "ended = &mut revocation_handle => {",
        ] {
            assert_eq!(block.matches(arm).count(), 1, "{arm}");
        }
        assert_eq!(block.matches(concat!("            true\n", "        }")).count(), 2, "a task's end read as a clean stop");
        assert!(production.contains(concat!("if !heartbeat_done {\n", "            let _ = heartbeat_handle.await;")));
        assert!(production.contains(concat!("if !revocation_done {\n", "            let _ = revocation_handle.await;")));
    }

    /// K8S-10: `main` serves the WireGuard admission socket only under
    /// `config.k8s_wg_socket`, after `--claim-once` has exited, with the
    /// agent's own node name and the shutdown signal: read out of the
    /// production code.
    #[test]
    fn the_k8s_wg_socket_is_spawned_only_when_configured() {
        let source = include_str!("main.rs").replace("\r\n", "\n");
        let production = source.split("\n#[cfg(test)]\nmod tests {").next().expect("the production code");
        let start = production
            .find("let k8s_wg_handle = config.k8s_wg_socket.clone().and_then(|path| {")
            .expect("the socket under its setting");
        let claim_once = production.find("    if claim_once {\n").expect("the --claim-once exit");
        assert!(claim_once < start, "the socket is set up only after --claim-once has exited");
        let block = &production[start..start + production[start..].find("\n    });\n").expect("its block")];
        let words: String = block.split_whitespace().collect::<Vec<_>>().join(" ");
        for wanted in [
            "workload_socket::bind(&path, config.k8s_wg_socket_group.as_deref())",
            "tokio::spawn(k8s_wg::serve( listener, path, issuer, verifier, config.node_id.clone(), shutdown_rx.clone(), ))",
            "k8s_wg::PeerVerifier::new(&config)",
        ] {
            assert!(words.contains(wanted), "{wanted} missing from: {words}");
        }
        assert_eq!(production.matches("k8s_wg::serve(").count(), 1, "one place serves it");
        assert!(production.contains("if let Some(h) = k8s_wg_handle {"), "its task is awaited at shutdown");
    }

    /// The key mode `customer` (2026-10-30): every secret client of the
    /// production code takes the configured source, so a `customer` image's
    /// agent never asks oCCAM for a value it does not hold.
    #[test]
    fn every_secret_client_takes_the_configured_source() {
        let source = include_str!("main.rs").replace("\r\n", "\n");
        let production = source.split("\n#[cfg(test)]\nmod tests {").next().expect("the production code");
        let words: String = production.split_whitespace().collect::<Vec<_>>().join(" ");
        let made = words.matches("crate::secrets::SecretClient::new(").count();
        assert_eq!(made, 2, "the secret clients of main.rs");
        for wanted in [
            "config.share_releaser_url.as_deref(), ) .with_source(config.secret_source) \
             .with_okms(config.okms.clone()) \
             .with_commitments(config.secret_commitments.clone()) \
             .with_split_values(config.split_values.clone());",
            "self.config.share_releaser_url.as_deref(), ) .with_source(self.config.secret_source) \
             .with_okms(self.config.okms.clone()) \
             .with_commitments(self.config.secret_commitments.clone()) \
             .with_split_values(self.config.split_values.clone());",
        ] {
            assert!(words.contains(wanted), "{wanted} missing");
        }
    }

    /// The key mode okms: every secret client of the production code takes
    /// the configured OKMS, so an okms image's agent asks the customer's
    /// OKMS for every claim, its configured secrets and a pod's alike; and
    /// every claim presents the nonce its attestation was taken for.
    #[test]
    fn okms_key_every_secret_client_takes_the_configured_okms() {
        let source = include_str!("main.rs").replace("\r\n", "\n");
        let production = source.split("\n#[cfg(test)]\nmod tests {").next().expect("the production code");
        let words: String = production.split_whitespace().collect::<Vec<_>>().join(" ");
        let made = words.matches("crate::secrets::SecretClient::new(").count();
        assert_eq!(words.matches(".with_okms(").count(), made, "a secret client without the OKMS");
        assert_eq!(words.matches(".with_okms(config.okms.clone())").count(), 1, "the configured secrets' client");
        assert_eq!(words.matches(".with_okms(self.config.okms.clone())").count(), 1, "the pod secrets' client");
        assert_eq!(words.matches(".claim_keys(").count(), 0, "a claim that drops its nonce");
        assert_eq!(words.matches(".claim_keys_with_nonce(name, &jwt, nonce.as_deref(),").count(), 2);
        assert_eq!(words.matches("let Some((jwt, nonce)) = claim_jwt(&attester, &client,").count(), 2);
        assert!(words.contains("attester.fresh_jwt(nonce.as_deref()).await.map(|jwt| (jwt, nonce))"));
        // The nonce is asked for the name, so a name without a blob is
        // refused before OKMS is asked one.
        assert!(words.contains("None => match client.claim_nonce(name).await {"));
        assert_eq!(words.matches("one_token_serves_every_claim(").count(), 3, "its two uses and its definition");
        assert!(words.contains(
            "config.share_releaser_url.is_none() && config.secret_source != crate::config::SecretSource::Okms"
        ));
    }

    /// `main` claims at start what `secrets_claimed_at_start` gives, and
    /// nothing else: its one statement, read out of this file's production
    /// code (the test above holds the function, this one its call).
    #[test]
    fn main_claims_at_start_what_secrets_claimed_at_start_gives() {
        let source = include_str!("main.rs").replace("\r\n", "\n");
        let production = source.split("\n#[cfg(test)]\nmod tests {").next().expect("the production code");
        let start = production.find("let start_secrets = ").expect("the claim at start");
        let statement: String = production[start..]
            .split(".await;")
            .next()
            .expect("its statement")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(
            statement,
            concat!(
                "let start_secrets = secrets_claimed_at_start(&config); ",
                "let claimed = start_secrets.is_empty() || claim_configured_secrets( &config, ",
                "&start_secrets, &cert_store, &attestation_client, engine.as_ref(), ",
                "&heartbeat_http_client, )",
            )
        );
        assert_eq!(production.matches("claim_configured_secrets(").count(), 2, "the definition and the claim at start");
    }

    /// K8S-5b: `main` starts the signed allowlist's task after the
    /// `--claim-once` exit (an initramfs never writes a decision), before the
    /// heartbeat loop takes the mTLS client, on a clone of that client: read
    /// out of the production code.
    #[test]
    fn the_k8s_task_runs_in_the_running_system_only() {
        let source = include_str!("main.rs").replace("\r\n", "\n");
        let production = source.split("\n#[cfg(test)]\nmod tests {").next().expect("the production code");
        let exit = production.find(concat!("    if claim_once {\n", "        cert_store.clear().await;")).expect("the claim-once exit");
        let spawn = production
            .find("let k8s_policy_handle = k8s_policy::spawn(&config, heartbeat_http_client.clone(), shutdown_rx.clone());")
            .expect("the task started with a clone of the mTLS client");
        let heartbeat = production.find("heartbeat::loop_task::HeartbeatLoop::new(").expect("the heartbeat loop");
        assert!(exit < spawn && spawn < heartbeat, "the task is started outside the running system's window");
        assert_eq!(production.matches("k8s_policy::spawn(").count(), 1);
    }

    /// `main` stops `--claim-once` on what `claim_once_refusal` answers,
    /// exit 78, before the preflight and the enrolment (B300-16b, AI-REL-02):
    /// read out of the production code, since the function alone being right
    /// says nothing of its call (the lot's second review replaced the
    /// condition with `None` and every other test stayed green).
    #[test]
    fn main_refuses_claim_once_on_what_claim_once_refusal_gives() {
        let source = include_str!("main.rs").replace("\r\n", "\n");
        let production = source.split("\n#[cfg(test)]\nmod tests {").next().expect("the production code");
        let start = production
            .find("let claim_once = claim_once_requested(std::env::args());")
            .expect("--claim-once read in main");
        let end = start
            + production[start..]
                .find("// ---- Pre-startup checks ----")
                .expect("the preflight after it");
        let statement: String = production[start..end]
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .flat_map(str::split_whitespace)
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(
            statement,
            concat!(
                "let claim_once = claim_once_requested(std::env::args()); ",
                "if let Some(refusal) = claim_once.then(|| claim_once_refusal(&config)).flatten() { ",
                "tracing::error!(\"{refusal}\"); std::process::exit(NO_TEE_EXIT_CODE); }",
            )
        );
        assert_eq!(production.matches("claim_once_refusal(").count(), 2, "the definition and main's call");
        let enrol = production.find(".enroll(&config,").expect("the enrolment");
        assert!(end < enrol, "the refusal comes before the enrolment");
        assert_eq!(NO_TEE_EXIT_CODE, 78);
    }

    /// `main` hands the attestation client the collector `gpu_collector_for`
    /// chooses, from the TEE type in force and the `--claim-once` read from
    /// the arguments (B300-16b): read out of the production code, since the
    /// function alone being right says nothing of its call (the lot's third
    /// review replaced the call with `WithoutNvml`, then `claim_once` with
    /// `false`, and every other test stayed green).
    #[test]
    fn main_hands_the_client_what_gpu_collector_for_chooses() {
        let source = include_str!("main.rs").replace("\r\n", "\n");
        let production = source.split("\n#[cfg(test)]\nmod tests {").next().expect("the production code");
        let start = production.find("let attestation_client = ").expect("the attestation client");
        let statement: String = production[start..]
            .split(");\n")
            .next()
            .expect("its statement")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(
            statement,
            concat!(
                "let attestation_client = Arc::new( ",
                "AttestationClient::new(heartbeat_http_client.clone(), &config.cp_endpoint) ",
                ".with_gpu_collector(gpu_collector_for(&config, tee_type, claim_once)),",
            )
        );
        assert_eq!(production.matches("gpu_collector_for(").count(), 2, "the definition and main's call");
        assert_eq!(production.matches(".with_gpu_collector(").count(), 1, "one client, one collector");
        assert_eq!(production.matches("AttestationClient::new(").count(), 1, "one attestation client");
        // `claim_once` is bound once, to what the arguments say, and never
        // rebound or shadowed before the client is built.
        let binding = "let claim_once = claim_once_requested(std::env::args());";
        assert_eq!(production.matches(binding).count(), 1, "--claim-once read once");
        assert_eq!(production.matches("claim_once =").count(), 1, "and never assigned again");
        assert_eq!(production.matches("let mut claim_once").count(), 0);
        assert_eq!(production.matches("let tee_type ").count(), 1, "one TEE type in force");
        let read = production.find(binding).expect("the binding");
        let tee = production.find("let tee_type ").expect("the TEE type");
        assert!(read < start && tee < start, "both read before the client is built");
    }

    /// The collector of a run (B300-16b): NVML's for a composite type's
    /// running system, none for its initramfs nor for a CPU type.
    #[test]
    fn the_collector_is_nvml_s_for_a_composite_running_system_only() {
        use gpu_collector::GpuEvidenceCollector as _;
        use occam_shared::TeeType;
        let mut config = crate::test_http::agent_config("http://127.0.0.1:9");
        config.gpu_count = Some(2);
        let nvml = gpu_nvml::NvmlCollector::new(2);
        let none = gpu_collector::WithoutNvml;
        for tee in [TeeType::SevSnpWithNvidiaGpu, TeeType::TdxWithNvidiaGpu] {
            assert_eq!(gpu_collector_for(&config, tee, false).name(), nvml.name(), "{tee}");
            assert_eq!(gpu_collector_for(&config, tee, true).name(), none.name(), "{tee}: an initramfs");
        }
        config.gpu_count = None;
        for tee in [TeeType::SevSnp, TeeType::Tdx] {
            assert_eq!(gpu_collector_for(&config, tee, false).name(), none.name(), "{tee}");
        }
    }

    #[test]
    fn claim_once_is_read_from_the_arguments_and_nowhere_else() {
        assert!(claim_once_requested(argv(&["occam-agent", "--claim-once"])));
        assert!(!claim_once_requested(argv(&["occam-agent"])));
        // argv[0] is the program: a binary installed as `--claim-once` is not
        // the flag, and the daemon must not silently become a one-shot.
        assert!(!claim_once_requested(argv(&["--claim-once"])));
        assert!(!claim_once_requested(argv(&["occam-agent", "--claim-once=yes"])));
    }

    #[test]
    fn the_two_exit_statuses_an_initramfs_tells_apart_differ() {
        // The hook retries 75 and gives up on 78; equal, it would retry a
        // misconfiguration forever or give up on a control plane still booting.
        assert_ne!(CLAIM_FAILED_EXIT_CODE, NO_TEE_EXIT_CODE);
        assert_ne!(CLAIM_FAILED_EXIT_CODE, 0);
    }

    /// A retired policy exits with a status of its own: not 1, which the
    /// unit restarts, not 75, which the disk-bound initramfs retries, and
    /// not 78, which says the machine has no TEE.
    #[test]
    fn a_retired_policy_has_its_own_exit_status() {
        for other in [0, 1, CLAIM_FAILED_EXIT_CODE, NO_TEE_EXIT_CODE] {
            assert_ne!(POLICY_RETIRED_EXIT_CODE, other);
        }
    }

    /// The unit does not restart an agent refused under a retired policy:
    /// every restart would enrol, be refused and audited again, every
    /// `RestartSec`, for as long as nobody looked (2026-10-05).
    #[test]
    fn the_unit_does_not_restart_under_a_retired_policy() {
        let unit = include_str!("../pkg/occam-agent.service");
        let wanted = format!("RestartPreventExitStatus={POLICY_RETIRED_EXIT_CODE}");
        assert!(
            unit.lines().any(|l| l.trim() == wanted),
            "occam-agent.service does not carry `{wanted}`, so an agent refused under \
             a retired policy is restarted and refused again every RestartSec seconds"
        );
    }

    /// A retired policy heard at an attestation is the exit-77 refusal, like
    /// one heard at enrolment (A-017, 2026-10-05): here api-gw's answer -
    /// `403`, `OCCAM_ERR_017`, the refusal as `message` - over a socket,
    /// through the real `attest`.
    #[tokio::test]
    async fn a_retired_policy_heard_at_an_attestation_is_the_exit_77_refusal() {
        use crate::test_http::{agent_config, attestation_nonce, attestation_retired_message, serve, service_body};
        let refusal = attestation_retired_message();
        let cp = serve(vec![
            ("/v1/nonce", "200 OK", attestation_nonce()),
            (
                "/v1/attest",
                "403 Forbidden",
                service_body(occam_shared::types::OccamErrorCode::PolicyRetired, &refusal),
            ),
        ])
        .await;
        let enrolment = EnrollmentClient::with_client(reqwest::Client::new(), &cp.url);
        let attestation = AttestationClient::new(reqwest::Client::new(), &cp.url);
        assert_eq!(retired_policy(&enrolment, &attestation), None);
        let engine = crate::quote_engine::MockQuoteEngine::new(occam_shared::TeeType::SevSnp);
        attestation
            .attest(&agent_config(&cp.url), uuid::Uuid::new_v4(), &engine, None, None)
            .await
            .expect_err("refused");
        assert_eq!(
            retired_policy(&enrolment, &attestation).as_deref(),
            Some(refusal.as_str())
        );
    }

    // These two tests asserted `is_ok()` unconditionally, with comments
    // explaining that the checks pass "on non-Linux (Windows CI)". True
    // there - and false on every machine the agent actually runs on, where
    // a missing TEE device and an active swap area are both refusals, which
    // is the entire point of a preflight check.
    //
    // They had never executed: the crate did not compile until 2026-09-02,
    // so nothing had ever run them anywhere, let alone on Linux. Now they
    // assert against the environment instead of against a CI runner.

    #[test]
    fn test_check_swap_disabled_matches_proc_swaps() {
        let result = check_swap_disabled();

        #[cfg(target_os = "linux")]
        {
            // Ok if and only if no swap area is active. An unreadable
            // /proc/swaps is treated as "no swap" by the function under
            // test, and the same assumption is made here.
            let swap_active = std::fs::read_to_string("/proc/swaps")
                .is_ok_and(|s| s.lines().skip(1).any(|l| !l.trim().is_empty()));
            assert_eq!(
                result.is_ok(),
                !swap_active,
                "swap_active={swap_active} but check returned {result:?}"
            );
        }

        #[cfg(not(target_os = "linux"))]
        assert!(result.is_ok(), "the check is skipped off Linux");
    }

    #[test]
    fn test_check_tee_device_matches_the_filesystem() {
        let result = check_tee_device(occam_shared::TeeType::Tdx);

        #[cfg(target_os = "linux")]
        {
            let present = std::path::Path::new("/dev/tdx_guest").exists();
            assert_eq!(
                result.is_ok(),
                present,
                "/dev/tdx_guest present={present} but check returned {result:?}"
            );
        }

        #[cfg(not(target_os = "linux"))]
        assert!(result.is_ok(), "device checks are advisory off Linux");
    }

    #[test]
    fn test_check_tee_device_gpu_type() {
        // GPU-only TEE types should pass without device check.
        let result = check_tee_device(occam_shared::TeeType::NvidiaB300Cc);
        assert!(result.is_ok());
    }

    /// The unit refuses to restart on exactly the status the agent exits with.
    ///
    /// Two files, one number. If they drift, nothing reports it: the agent
    /// exits cleanly, systemd restarts it anyway, and the only symptom is the
    /// same error line every `RestartSec` seconds - which is what this was
    /// added to stop, and which looks like the agent trying rather than like
    /// a misconfiguration.
    ///
    /// The unit is read from the source tree rather than from /lib/systemd,
    /// so this checks what the package ships and not what happens to be
    /// installed on the machine running the tests.
    #[test]
    fn the_unit_refuses_to_restart_on_the_no_tee_status() {
        let unit = include_str!("../pkg/occam-agent.service");
        let wanted = format!("RestartPreventExitStatus={NO_TEE_EXIT_CODE}");
        assert!(
            unit.lines().any(|l| l.trim() == wanted),
            "occam-agent.service does not carry `{wanted}`, so a machine with \
             no TEE will log the same refusal every RestartSec seconds"
        );
    }

    // ── CLAIM-75 (2026-10-15): --claim-once exits 75 on what is transient ──

    /// An address nothing listens on: a port bound, then released.
    fn unreachable_url() -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("address");
        drop(listener);
        format!("http://{addr}")
    }

    /// An enrolment against `cp`, failed, and what `--claim-once` exits
    /// with on it.
    async fn claim_once_exit_after_enrolling_against(cp: &str) -> i32 {
        let config = crate::test_http::agent_config(cp);
        let engine = crate::quote_engine::MockQuoteEngine::new(occam_shared::TeeType::SevSnp);
        let client = EnrollmentClient::with_client(reqwest::Client::new(), cp);
        let failed = client.enroll(&config, &engine, &CertStore::new()).await;
        assert!(failed.is_err(), "the enrolment against {cp} was to fail");
        assert_eq!(client.policy_retired(), None);
        assert_eq!(client.credential_refused(), None);
        enrolment_failed_exit_code(true, client.failure_is_transient())
    }

    /// The enrolment nonce, as enrollment-svc answers it.
    fn enrolment_nonce() -> String {
        serde_json::to_string(&occam_shared::types::EnrollNonceResponse {
            nonce: vec![7; occam_shared::enrolment_nonce::NONCE_LEN],
            expires_in: 300,
        })
        .expect("serialises")
    }

    /// A control plane that does not answer the enrolment - no connection,
    /// a 5xx on the nonce or on `/v1/enroll` - is transient: `--claim-once`
    /// exits 75, which the initramfs retries. It exited 1 until CLAIM-75,
    /// and `disk-bound-init.sh` and `image-init.sh` halted the boot on it
    /// (`disk-bound-check.sh` check 5, the reference host, 2026-10-15).
    #[tokio::test]
    async fn claim_once_exits_75_when_the_enrolment_is_not_answered() {
        use occam_shared::types::OccamErrorCode as Code;
        use crate::test_http::{serve, service_body};

        assert_eq!(claim_once_exit_after_enrolling_against(&unreachable_url()).await, 75, "unreachable");

        for status in ["503 Service Unavailable", "502 Bad Gateway", "429 Too Many Requests"] {
            let cp = serve(vec![("/v1/enroll/nonce", status, "{}".to_owned())]).await;
            assert_eq!(claim_once_exit_after_enrolling_against(&cp.url).await, 75, "the nonce answered {status}");
        }

        for (status, body) in [
            ("503 Service Unavailable", service_body(Code::KmsUnavailable, "unavailable")),
            ("503 Service Unavailable", service_body(Code::AuditUnavailable, "unavailable")),
            ("502 Bad Gateway", "<html>bad gateway</html>".to_owned()),
            ("504 Gateway Timeout", String::new()),
            ("429 Too Many Requests", service_body(Code::RateLimited, "slow down")),
        ] {
            let cp = serve(vec![
                ("/v1/enroll/nonce", "200 OK", enrolment_nonce()),
                ("/v1/enroll", status, body),
            ])
            .await;
            assert_eq!(claim_once_exit_after_enrolling_against(&cp.url).await, 75, "/v1/enroll answered {status}");
        }
    }

    /// A refusal of the enrolment stays final under `--claim-once` (1), and
    /// the daemon exits 1 on any failed enrolment, systemd restarting it.
    #[tokio::test]
    async fn a_refused_enrolment_is_not_retried_by_the_initramfs() {
        use occam_shared::types::OccamErrorCode as Code;
        use crate::test_http::{serve, service_body};

        let cp = serve(vec![("/v1/enroll/nonce", "400 Bad Request", "{}".to_owned())]).await;
        assert_eq!(claim_once_exit_after_enrolling_against(&cp.url).await, 1, "the nonce refused");

        for (status, body) in [
            ("403 Forbidden", service_body(Code::MrenclaveNotWhitelisted, "not whitelisted")),
            ("400 Bad Request", service_body(Code::MalformedQuote, "bad quote")),
            ("403 Forbidden", "{}".to_owned()),
        ] {
            let cp = serve(vec![
                ("/v1/enroll/nonce", "200 OK", enrolment_nonce()),
                ("/v1/enroll", status, body),
            ])
            .await;
            assert_eq!(claim_once_exit_after_enrolling_against(&cp.url).await, 1, "/v1/enroll answered {status}");
        }

        assert_eq!(enrolment_failed_exit_code(false, true), 1, "the daemon");
        assert_eq!(enrolment_failed_exit_code(false, false), 1, "the daemon");
        assert_eq!(enrolment_failed_exit_code(true, false), 1);
    }

    /// The claim itself: a share releaser nothing listens on, or a control
    /// plane answering 503 to the attestation's nonce, leaves a secret
    /// unwritten, and `--claim-once` exits 75 on it.
    #[tokio::test]
    async fn claim_once_exits_75_when_the_releaser_or_the_control_plane_does_not_answer() {
        let dir = std::env::temp_dir().join(format!("occam-claim75-{}", uuid::Uuid::new_v4()));
        let secret = dir.join("disk-data").to_string_lossy().into_owned();
        let encryption_key = rcgen::KeyPair::generate().expect("encryption key");
        let store = CertStore::new();
        store
            .store(crate::bootstrap::cert_store::StoredIdentity {
                identity: occam_shared::MtlsIdentity {
                    cert_der: vec![0xDE, 0xAD],
                    private_key: vec![0xBE, 0xEF],
                    encryption_private_key: Some(encryption_key.serialize_der()),
                    encryption_xwing_seed: None,
                    encryption_mlkem1024p384_seed: None,
                },
                enclave_id: uuid::Uuid::new_v4(),
                ca_chain_pem: Vec::new(),
                issued_at: std::time::Instant::now(),
                validity: std::time::Duration::from_secs(3600),
            })
            .await;
        let engine = crate::quote_engine::MockQuoteEngine::new(occam_shared::TeeType::SevSnp);
        let http = reqwest::Client::new();

        // The share releaser stopped: no nonce from it, nothing claimed.
        let cp = crate::test_http::serve(vec![]).await;
        let mut config = crate::test_http::agent_config(&cp.url);
        config.secrets = vec![("disk-data".to_owned(), secret.clone())];
        config.share_releaser_url = Some(unreachable_url());
        let attestation = AttestationClient::new(http.clone(), &cp.url);
        let claimed =
            claim_configured_secrets(&config, &config.secrets, &store, &attestation, &engine, &http).await;
        assert!(!claimed, "nothing was to be claimed with the releaser down");
        assert_eq!(claim_once_exit_code(claimed), 75, "the releaser unreachable");
        assert!(cp.asked().is_empty(), "no attestation without the releaser's nonce: {:?}", cp.asked());

        // The control plane answering 503 to the attestation.
        let cp = crate::test_http::serve(vec![("/v1/nonce", "503 Service Unavailable", "{}".to_owned())]).await;
        let mut config = crate::test_http::agent_config(&cp.url);
        config.secrets = vec![("disk-data".to_owned(), secret.clone())];
        let attestation = AttestationClient::new(http.clone(), &cp.url);
        let claimed =
            claim_configured_secrets(&config, &config.secrets, &store, &attestation, &engine, &http).await;
        assert!(!claimed, "nothing was to be claimed under a 503");
        assert_eq!(claim_once_exit_code(claimed), 75, "the control plane's 503");
        assert!(!std::path::Path::new(&secret).exists(), "no secret written");

        assert_eq!(claim_once_exit_code(true), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `main` exits a failed enrolment with what `enrolment_failed_exit_code`
    /// gives, from the client's own reading, and a failed claim with
    /// `claim_once_exit_code`: read out of the production code, since the
    /// functions being right says nothing of their calls.
    #[test]
    fn main_exits_a_failed_enrolment_and_claim_through_the_two_functions() {
        let source = include_str!("main.rs").replace("\r\n", "\n");
        let production = source.split("\n#[cfg(test)]\nmod tests {").next().expect("the production code");
        let start = production.find("\"Bootstrap enrollment FAILED\"").expect("the enrolment failure");
        let branch = &production[start..start + 200];
        assert!(
            branch.contains("std::process::exit(enrolment_failed_exit_code(claim_once, transient));"),
            "the enrolment failure no longer exits through enrolment_failed_exit_code: {branch}"
        );
        assert_eq!(
            production.matches("let transient = enrollment_client.failure_is_transient();").count(),
            1
        );
        assert_eq!(production.matches("enrolment_failed_exit_code(").count(), 2, "the definition and main's call");
        assert_eq!(production.matches("std::process::exit(claim_once_exit_code(claimed));").count(), 1);
        assert_eq!(production.matches("std::process::exit(CLAIM_FAILED_EXIT_CODE)").count(), 0);
    }

    // ── A revoked node exits 79 (ISS-8, GitHub issue #8, 2026-10-16) ─────

    /// Through the real `EnrollmentClient::enroll`, a 403 `OCCAM_ERR_010` is
    /// read as a revoked node, neither a refused credential nor a retired
    /// policy, and never as transient: under `--claim-once` it can never be
    /// 75, which the initramfs retries. Its status is the definitive
    /// admission refusal's, none of the others.
    #[tokio::test]
    async fn a_revoked_node_is_read_final_and_never_75() {
        use occam_shared::types::OccamErrorCode as Code;
        use crate::test_http::{serve, service_body, REVOKED_MESSAGE};

        let cp = serve(vec![
            ("/v1/enroll/nonce", "200 OK", enrolment_nonce()),
            ("/v1/enroll", "403 Forbidden", service_body(Code::EnclaveRevoked, REVOKED_MESSAGE)),
        ])
        .await;
        let config = crate::test_http::agent_config(&cp.url);
        let engine = crate::quote_engine::MockQuoteEngine::new(occam_shared::TeeType::SevSnp);
        let client = EnrollmentClient::with_client(reqwest::Client::new(), &cp.url);
        client
            .enroll(&config, &engine, &CertStore::new())
            .await
            .expect_err("a revoked node was enrolled");
        assert_eq!(client.node_revoked().as_deref(), Some(REVOKED_MESSAGE));
        assert_eq!(client.credential_refused(), None);
        assert_eq!(client.policy_retired(), None);
        assert!(!client.failure_is_transient(), "a revoked node read as transient");
        assert_ne!(
            enrolment_failed_exit_code(true, client.failure_is_transient()),
            CLAIM_FAILED_EXIT_CODE,
            "a revoked node retried by the initramfs"
        );
        for other in [0, 1, CLAIM_FAILED_EXIT_CODE, POLICY_RETIRED_EXIT_CODE, NO_TEE_EXIT_CODE] {
            assert_ne!(CREDENTIAL_REFUSED_EXIT_CODE, other);
        }
    }

    /// `main` exits a revoked node 79: at the bootstrap, after the
    /// credential's check and before the transient reading (so
    /// `--claim-once` too), through `exit_on_a_revoked_node`, which logs
    /// `refusal = "enclave_revoked"` and exits the definitive status; and
    /// when the heartbeat loop stopped the agent on a renewal refused so.
    /// Read out of the production code, as the exits beside it are.
    #[test]
    fn main_exits_79_on_a_revoked_node() {
        let source = include_str!("main.rs").replace("\r\n", "\n");
        let production = source.split("\n#[cfg(test)]\nmod tests {").next().expect("the production code");
        let bootstrap = format!(
            "if let Some(refusal) = enrollment_client.node_revoked() {{\n{}exit_on_a_revoked_node(&refusal, &config.node_id);",
            " ".repeat(16)
        );
        assert_eq!(production.matches(&bootstrap).count(), 1, "the bootstrap does not exit a revoked node");
        let at = production.find(&bootstrap).expect("the bootstrap's check");
        let enrolled = production.find(".enroll(&config, engine.as_ref(), &cert_store)").expect("the bootstrap enrolment");
        let transient = production
            .find("let transient = enrollment_client.failure_is_transient();")
            .expect("the transient reading");
        assert!(enrolled < at && at < transient, "the revoked node is not checked between the enrolment and the transient reading");

        let start = production.find("fn exit_on_a_revoked_node(").expect("the exit function");
        let body = &production[start..];
        let body = &body[..body.find("\n}\n").expect("its end")];
        assert!(body.contains("refusal = \"enclave_revoked\""), "{body}");
        assert!(body.contains("std::process::exit(CREDENTIAL_REFUSED_EXIT_CODE);"), "{body}");

        assert_eq!(
            production.matches("enrollment_client.node_revoked().is_some()").count(),
            2,
            "the shutdown's log and its exit"
        );
        let exits = format!(
            "if enrollment_client.node_revoked().is_some() {{\n{}std::process::exit(CREDENTIAL_REFUSED_EXIT_CODE);",
            " ".repeat(12)
        );
        assert_eq!(
            production.matches(&exits).count(),
            1,
            "the agent stopped on a revoked node does not exit 79"
        );
    }

    // ── K8S-6 (2026-10-18): the pod socket wired from its variables ──

    /// An issuer no pod-socket wiring test may reach.
    struct NoIssuer;

    #[async_trait::async_trait]
    impl workload_socket::ResultIssuer for NoIssuer {
        async fn issue(&self, _nonce: &str) -> Result<workload_socket::Issued, workload_socket::Refusal> {
            panic!("a wiring test reached the issuer");
        }
    }

    /// A configuration with the pod socket's variables `pairs`.
    fn pod_config(pairs: Vec<(&'static str, String)>) -> AgentConfig {
        AgentConfig::from_vars(move |name: &str| {
            let base = [("OCCAM_CP_ENDPOINT", "http://127.0.0.1:9"), ("OCCAM_REGION", "eu-west-gra"), ("OCCAM_NODE_ID", "n")];
            base.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| (*v).to_owned())
                .or_else(|| pairs.iter().find(|(k, _)| *k == name).map(|(_, v)| v.clone()))
        })
        .expect("a configuration")
    }

    /// Each pod-socket variable reaches its own use (K8S-6, K8S-POD-01):
    /// the allowlist from `OCCAM_POD_ALLOWLIST`, the join secret from
    /// `OCCAM_POD_JOIN`, the CRI reader from `OCCAM_POD_CRI_READER`; nothing
    /// served without the socket, and an error without either companion.
    /// Until the review of 2026-10-18 nothing held `main`'s wiring: the
    /// allowlist and the join secret swapped, every agent test stayed green.
    #[tokio::test]
    async fn the_pod_socket_is_wired_from_its_variables() {
        let all = || {
            vec![
                ("OCCAM_POD_SOCKET", "/run/occam-pod/pod.sock".to_owned()),
                ("OCCAM_POD_CRI_READER", "/nonexistent/occam-cri/cri.sock".to_owned()),
                ("OCCAM_POD_JOIN", "/run/occam/secrets/k8s-join".to_owned()),
                ("OCCAM_POD_ALLOWLIST", "/etc/occam/other.json".to_owned()),
                ("OCCAM_POD_JOIN_PIN", "/run/occam/k8s-join/cluster-ca.pem".to_owned()),
            ]
        };
        let wiring = pod_wiring(&pod_config(all())).expect("complete").expect("asked");
        assert_eq!(
            wiring,
            PodWiring {
                socket: "/run/occam-pod/pod.sock".to_owned(),
                cri_reader: "/nonexistent/occam-cri/cri.sock".to_owned(),
                join: "/run/occam/secrets/k8s-join".to_owned(),
                join_pin: Some("/run/occam/k8s-join/cluster-ca.pem".to_owned()),
                allowlist: "/etc/occam/other.json".to_owned(),
                decision_dir: None,
            }
        );
        let deps = pod_deps(&wiring, Arc::new(NoIssuer));
        assert_eq!(deps.allowlist_path, "/etc/occam/other.json");
        assert_eq!(deps.decision_dir, None);
        // K8S-5b: on a node that pins a tenant policy key, the pod socket
        // reads the agent's decision, where the NRI plugin reads it.
        let mut pinned = all();
        pinned.push((k8s_policy::SIGNER_ENV, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned()));
        let pinned = pod_deps(&pod_wiring(&pod_config(pinned)).expect("complete").expect("asked"), Arc::new(NoIssuer));
        assert_eq!(pinned.decision_dir.as_deref(), Some(k8s_policy::OUT_DIR));
        assert_eq!(pinned.allowlist_path, "/etc/occam/other.json");
        assert_eq!(deps.join_path, "/run/occam/secrets/k8s-join");
        // K8S-2: the cluster id from the pin exec-k3s writes.
        assert_eq!(deps.join_pin_path.as_deref(), Some("/run/occam/k8s-join/cluster-ca.pem"));
        let refused = deps.cri.describe(&"ab".repeat(32)).await.map(|_| ()).expect_err("no reader there");
        assert!(refused.detail.contains("/nonexistent/occam-cri/cri.sock"), "{}", refused.detail);

        let defaulted = pod_wiring(&pod_config(all().into_iter().filter(|(k, _)| *k != "OCCAM_POD_ALLOWLIST").collect()))
            .expect("complete")
            .expect("asked");
        assert_eq!(defaulted.allowlist, pod_identity::DEFAULT_ALLOWLIST_PATH);
        assert_eq!(pod_wiring(&pod_config(Vec::new())), Ok(None));
        for missing in ["OCCAM_POD_CRI_READER", "OCCAM_POD_JOIN"] {
            let config = pod_config(all().into_iter().filter(|(k, _)| *k != missing).collect());
            assert_eq!(pod_wiring(&config), Err("/run/occam-pod/pod.sock".to_owned()), "{missing}");
        }
    }

    /// `pod_socket_task` serves the socket the configuration names, and
    /// binds nothing when a companion is missing (K8S-6). Until the review
    /// of 2026-10-18 a task that never served it kept every test green.
    #[tokio::test]
    async fn the_pod_socket_task_serves_the_named_socket() {
        let dir = std::env::temp_dir().join(format!("occam-k8s6-main-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a directory");
        let socket = dir.join("pod.sock").to_string_lossy().into_owned();
        let pairs = |with_join: bool| {
            let mut pairs = vec![
                ("OCCAM_POD_SOCKET", socket.clone()),
                ("OCCAM_POD_CRI_READER", dir.join("cri.sock").to_string_lossy().into_owned()),
            ];
            if with_join {
                pairs.push(("OCCAM_POD_JOIN", dir.join("join").to_string_lossy().into_owned()));
            }
            pairs
        };
        let (tx, rx) = watch::channel(false);

        let none = pod_socket_task(&pod_config(pairs(false)), || -> Arc<dyn workload_socket::ResultIssuer> { Arc::new(NoIssuer) }, rx.clone());
        assert!(none.is_none(), "served without the join secret");
        assert!(!std::path::Path::new(&socket).exists(), "bound without the join secret");

        let handle = pod_socket_task(&pod_config(pairs(true)), || -> Arc<dyn workload_socket::ResultIssuer> { Arc::new(NoIssuer) }, rx)
            .expect("the socket served");
        tokio::net::UnixStream::connect(&socket).await.expect("the pod socket answers a connection");
        tx.send(true).expect("shutdown");
        tokio::time::timeout(std::time::Duration::from_secs(10), handle)
            .await
            .expect("the task ends on shutdown")
            .expect("the task");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A pod secret not obtained (K8S-7): the control plane out of reach is
    /// the CSI socket's `503 release_unavailable`, which the driver retries;
    /// a release refused, or a secret that does not unwrap, its `403
    /// release_refused`.
    #[test]
    fn a_pod_secret_out_of_reach_is_unavailable_and_a_refusal_refused() {
        use pod_secrets::SourceError;
        let name = "a55837b7cf68-pod-db-password";
        assert!(matches!(
            pod_secret_source_error(name, &occam_shared::AgentError::ControlPlaneUnreachable),
            SourceError::Unavailable(m) if m.starts_with(name)
        ));
        let refused = occam_shared::AgentError::BootstrapFailed { reason: "the control plane refused".to_owned() };
        assert!(matches!(pod_secret_source_error(name, &refused), SourceError::Refused(m) if m.starts_with(name)));
    }

    struct NoAudit;

    #[async_trait::async_trait]
    impl pod_secrets::RequestAudit for NoAudit {
        async fn record(&self, _req: &occam_shared::k8s_pod_secret::PodSecretRequest) -> Result<(), pod_secrets::AuditError> {
            Err(pod_secrets::AuditError::Refused(0))
        }
    }

    struct NoSource;

    #[async_trait::async_trait]
    impl pod_secrets::SecretSource for NoSource {
        async fn claim_all(&self, _stored: &[String]) -> Result<Vec<zeroize::Zeroizing<Vec<u8>>>, pod_secrets::SourceError> {
            Err(pod_secrets::SourceError::Unavailable("a test double".to_owned()))
        }
    }

    struct NoEnclave;

    #[async_trait::async_trait]
    impl pod_secrets::EnclaveOf for NoEnclave {
        async fn enclave_id(&self) -> Option<uuid::Uuid> {
            None
        }
    }

    /// The CSI socket's wiring (K8S-7): nothing without `OCCAM_CSI_SOCKET`;
    /// an error without the join entry at `OCCAM_POD_JOIN`'s path; the image
    /// id read from that entry's name, the group and the allowlist given.
    #[test]
    fn csi_wiring_and_pod_secret_prefix() {
        let join = "/run/occam/secrets/k8s-join";
        let all = |secrets: &str| {
            vec![
                ("OCCAM_CSI_SOCKET", "/run/occam-csi/agent.sock".to_owned()),
                ("OCCAM_CSI_SOCKET_GROUP", "occam-csi".to_owned()),
                ("OCCAM_POD_JOIN", join.to_owned()),
                ("OCCAM_POD_ALLOWLIST", "/etc/occam/other.json".to_owned()),
                ("OCCAM_SECRETS", secrets.to_owned()),
            ]
        };
        let good = format!("a55837b7cf68-root=/run/occam/secrets/root,a55837b7cf68-k8s-join={join}");
        let wiring = csi_wiring(&pod_config(all(&good))).expect("complete").expect("asked");
        assert_eq!(
            wiring,
            CsiWiring {
                socket: "/run/occam-csi/agent.sock".to_owned(),
                group: Some("occam-csi".to_owned()),
                allowlist: "/etc/occam/other.json".to_owned(),
                decision_dir: None,
                image_id: "a55837b7cf68".to_owned(),
            }
        );
        // K8S-7 with K8S-5b: on a node that pins a tenant policy key, the
        // CSI socket reads the agent's decision, as the pod socket does.
        let mut pinned = all(&good);
        pinned.push((k8s_policy::SIGNER_ENV, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned()));
        let pinned = csi_wiring(&pod_config(pinned)).expect("complete").expect("asked");
        assert_eq!(pinned.decision_dir.as_deref(), Some(k8s_policy::OUT_DIR));
        let deps = csi_deps(&pinned, Arc::new(NoAudit), Arc::new(NoSource), Arc::new(NoEnclave));
        assert_eq!(deps.allowlist_path, "/etc/occam/other.json");
        assert_eq!(deps.decision_dir.as_deref(), Some(k8s_policy::OUT_DIR));
        assert_eq!(deps.image_id, "a55837b7cf68");
        assert_eq!(csi_deps(&wiring, Arc::new(NoAudit), Arc::new(NoSource), Arc::new(NoEnclave)).decision_dir, None);
        assert_eq!(pod_secret_prefix(&pod_config(all(&good))).as_deref(), Some("a55837b7cf68"));
        assert_eq!(csi_wiring(&pod_config(Vec::new())), Ok(None));
        let other_path = format!("a55837b7cf68-k8s-join=/run/occam/secrets/elsewhere,b55837b7cf68-k8s-join={join}");
        assert_eq!(
            pod_secret_prefix(&pod_config(all(&other_path))).as_deref(),
            Some("b55837b7cf68"),
            "the entry at OCCAM_POD_JOIN's path, not the first named -k8s-join"
        );
        for bad in [
            "a55837b7cf68-k8s-join=/run/occam/secrets/elsewhere".to_owned(),
            format!("a55837b7cf68-root={join}"),
            format!("x-k8s-join={join}"),
        ] {
            assert_eq!(csi_wiring(&pod_config(all(&bad))), Err("/run/occam-csi/agent.sock".to_owned()), "{bad}");
        }
        let no_join: Vec<_> = all(&good).into_iter().filter(|(k, _)| *k != "OCCAM_POD_JOIN").collect();
        assert_eq!(csi_wiring(&pod_config(no_join)), Err("/run/occam-csi/agent.sock".to_owned()));
    }

    /// `main` wires the CSI socket after `--claim-once` has exited, with the
    /// configuration's group through the socket's `bind`, and waits for it
    /// at shutdown; the configured secrets and a pod's are claimed with one
    /// rule, `claim_jwt` (K8S-7).
    #[test]
    fn the_csi_socket_is_wired_after_claim_once() {
        let src = include_str!("main.rs");
        let main = &src[src.find("async fn main()").expect("main")..src.find("async fn claim_configured_secrets").expect("the claim")];
        let at = |needle: &str| main.find(needle).unwrap_or_else(|| panic!("{needle} in main"));
        assert!(at("---- --claim-once stops here ----") < at("let csi_socket_handle = csi_socket_task("));
        assert!(at("let csi_socket_handle = csi_socket_task(") < at("let mut heartbeat_loop"));
        assert!(main.contains("if let Some(h) = csi_socket_handle {"), "its handle awaited at shutdown");
        // The production code only: this test's own text names the call too,
        // which kept the assertion green with the group dropped (watched
        // MISSED on 2026-10-18 while it read the whole file).
        let code = &src[..src.find("\nmod tests {").expect("the tests")];
        assert!(code.contains("match pod_secrets::bind(&wiring.socket, wiring.group.as_deref())"), "bound with the group");
        assert_eq!(code.matches("claim_jwt(&attester, &client, ").count(), 2, "one rule for both claims");
        let claim = &src[src.find("async fn claim_configured_secrets").unwrap()..src.find("/// The token one secret is claimed with").unwrap()];
        assert!(claim.contains("claim_jwt(&attester, &client, shared_jwt.as_ref(), name)"));
    }

    // ---- K8S-2 (2026-10-20): the secrets claimed again ----------------

    /// A scratch directory of the test's own, beside the test binary.
    fn k8s2_scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::current_exe()
            .expect("test binary path")
            .parent()
            .expect("deps directory")
            .join(format!("occam-agent-k8s2-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch directory");
        dir
    }

    /// A refreshed file is replaced only when its bytes change, by a rename
    /// (a new inode, mode `0400`), never written in place, and no staged
    /// file is left; a staged file an earlier attempt left is replaced.
    #[test]
    fn replace_secret_file_if_changed_replaces_atomically_and_only_on_change() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let dir = k8s2_scratch("replace");
        let path = dir.join("k8s-join");
        let p = path.to_string_lossy().into_owned();
        write_secret_file(&p, b"value one").expect("the claim at start");
        let first = std::fs::metadata(&path).expect("metadata");
        assert!(!replace_secret_file_if_changed(&p, b"value one").expect("same bytes"), "rewritten unchanged");
        let same = std::fs::metadata(&path).expect("metadata");
        assert_eq!((same.ino(), same.mtime_nsec(), same.mtime()), (first.ino(), first.mtime_nsec(), first.mtime()));
        std::fs::write(format!("{p}.refresh"), b"left by an earlier attempt").expect("a staged file");
        assert!(replace_secret_file_if_changed(&p, b"value two").expect("new bytes"), "not written");
        let after = std::fs::metadata(&path).expect("metadata");
        assert_ne!(after.ino(), first.ino(), "written in place, not renamed over");
        assert_eq!(std::fs::read(&path).expect("read"), b"value two");
        assert_eq!(after.permissions().mode() & 0o777, 0o400);
        assert!(!std::path::Path::new(&format!("{p}.refresh")).exists(), "a staged file left");
        let absent = dir.join("absent").to_string_lossy().into_owned();
        assert!(replace_secret_file_if_changed(&absent, b"x").expect("a new file"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The store of a claim: an encryption key in the cert store, and the
    /// SEC1 point a release is wrapped to.
    async fn k8s2_store() -> (CertStore, Vec<u8>) {
        let encryption_key = rcgen::KeyPair::generate().expect("encryption key");
        let der = encryption_key.serialize_der();
        let point = crate::bootstrap::enrollment::encryption_public_point(&der).expect("its point");
        let store = CertStore::new();
        store
            .store(crate::bootstrap::cert_store::StoredIdentity {
                identity: occam_shared::MtlsIdentity {
                    cert_der: vec![0xDE, 0xAD],
                    private_key: vec![0xBE, 0xEF],
                    encryption_private_key: Some(der),
                    encryption_xwing_seed: None,
                    encryption_mlkem1024p384_seed: None,
                },
                enclave_id: uuid::Uuid::new_v4(),
                ca_chain_pem: Vec::new(),
                issued_at: std::time::Instant::now(),
                validity: std::time::Duration::from_secs(3600),
            })
            .await;
        (store, point)
    }

    /// A control plane passing the attestation and answering a release
    /// `status`, the value wrapped to `point`.
    async fn k8s2_control_plane(status: &'static str, point: &[u8], value: &[u8]) -> crate::test_http::Stub {
        let passing = serde_json::json!({
            "success": true, "attestation_id": uuid::Uuid::nil(), "tcb_status": "UpToDate",
            "jwt": "header.payload.signature", "ttl_secs": 3600,
        })
        .to_string();
        let wrapped = occam_shared::secret_wrap::wrap(point, value).expect("wrap");
        crate::test_http::serve(vec![
            ("/v1/nonce", "200 OK", crate::test_http::attestation_nonce()),
            ("/v1/attest", "200 OK", passing),
            ("/v1/secrets/", status, serde_json::json!({ "wrapped": wrapped }).to_string()),
        ])
        .await
    }

    /// The key mode okms, the real claim loop: two secrets give two OKMS
    /// nonces, two attestations (each carrying its nonce as the Relying
    /// Party nonce) and two decrypts; the second value, whose measured
    /// commitment is another value's, is left unwritten and the outcome
    /// failed. oCCAM is never asked to release anything.
    #[tokio::test]
    async fn okms_key_the_claim_loop_takes_one_nonce_and_one_attestation_per_secret() {
        let f = crate::okms_source::test_fixture();
        let accepted = f["accepted"].as_array().expect("accepted");
        // Two vectors sealed to one recipient under one key id.
        let (a, b) = accepted
            .iter()
            .enumerate()
            .find_map(|(i, x)| {
                accepted[i + 1..]
                    .iter()
                    .find(|y| y["recipient"] == x["recipient"] && y["key_id"] == x["key_id"])
                    .map(|y| (x, y))
            })
            .expect("two vectors of one recipient");
        let s = |v: &serde_json::Value, k: &str| v[k].as_str().unwrap_or_else(|| panic!("{k}")).to_owned();
        let kid = s(a, "key_id");
        let key = crate::okms_source::test_recipient(&f, &s(a, "recipient"));
        let dir = k8s2_scratch("okms-loop");
        let (path_a, path_b) = (
            dir.join("a").to_string_lossy().into_owned(),
            dir.join("b").to_string_lossy().into_owned(),
        );
        let der = rcgen::KeyPair::generate().expect("encryption key").serialize_der();
        let store = CertStore::new();
        store
            .store(crate::bootstrap::cert_store::StoredIdentity {
                identity: occam_shared::MtlsIdentity {
                    cert_der: vec![0xDE, 0xAD],
                    private_key: vec![0xBE, 0xEF],
                    encryption_private_key: Some(der),
                    encryption_xwing_seed: Some(*key.seed()),
                    encryption_mlkem1024p384_seed: None,
                },
                enclave_id: uuid::Uuid::new_v4(),
                ca_chain_pem: Vec::new(),
                issued_at: std::time::Instant::now(),
                validity: std::time::Duration::from_secs(3600),
            })
            .await;
        let passing = serde_json::json!({
            "success": true, "attestation_id": uuid::Uuid::nil(), "tcb_status": "UpToDate",
            "jwt": "header.payload.signature", "ttl_secs": 3600,
        })
        .to_string();
        let cp = crate::test_http::serve(vec![
            ("/v1/nonce", "200 OK", crate::test_http::attestation_nonce()),
            ("/v1/attest", "200 OK", passing),
        ])
        .await;
        let nonce_path: &'static str = Box::leak(format!("/v1/servicekey/{kid}/nonce").into_boxed_str());
        let decrypt_path: &'static str = Box::leak(format!("/v1/servicekey/{kid}/decrypt").into_boxed_str());
        let nonce_of = |v: &serde_json::Value| serde_json::json!({ "nonce": v["nonce"], "expires_in": 300 }).to_string();
        let okms = crate::test_http::serve(vec![
            (nonce_path, "200 OK", nonce_of(a)),
            (nonce_path, "200 OK", nonce_of(b)),
            (decrypt_path, "200 OK", a["answer"].to_string()),
            (decrypt_path, "200 OK", b["answer"].to_string()),
        ])
        .await;
        let (name_a, name_b) = (s(a, "secret_name"), s(b, "secret_name"));
        let mut config = crate::test_http::agent_config(&cp.url);
        config.secret_source = crate::config::SecretSource::Okms;
        config.okms = Some(crate::config::OkmsConfig {
            url: okms.url.clone(),
            key_id: kid.clone(),
            blobs: [(name_a.clone(), "blob-a".to_owned()), (name_b.clone(), "blob-b".to_owned())].into_iter().collect(),
            ca: Vec::new(),
        });
        // The second's commitment is the first's value's: a substituted key.
        config.secret_commitments = occam_shared::key_commitment::Commitments::parse(&format!(
            "{name_a}={},{name_b}={}",
            s(a, "commitment"),
            s(a, "commitment")
        ))
        .expect("list");
        let pairs = vec![(name_a.clone(), path_a.clone()), (name_b.clone(), path_b.clone())];
        let engine = crate::quote_engine::MockQuoteEngine::new(occam_shared::TeeType::SevSnp);
        let http = reqwest::Client::new();
        let attestation = AttestationClient::new(http.clone(), &cp.url);
        let outcome =
            claim_secrets_with(&config, &pairs, &store, &attestation, &engine, &http, SecretWrite::Create).await;
        assert_eq!(outcome, ClaimOutcome { written: 1, unchanged: 0, failed: 1, failed_paths: vec![path_b.clone()] });
        assert_eq!(
            std::fs::read(&path_a).expect("the first written"),
            crate::okms_source::test_unhex(&s(a, "plaintext_hex"))
        );
        assert!(!std::path::Path::new(&path_b).exists(), "a substituted value written");
        assert_eq!(okms.asked(), vec![nonce_path, decrypt_path, nonce_path, decrypt_path]);
        let attests = cp.bodies_of("/v1/attest");
        assert_eq!(attests.len(), 2, "one attestation per secret");
        assert_eq!(attests[0]["nonce"], a["nonce"], "the first attestation carries OKMS's first nonce");
        assert_eq!(attests[1]["nonce"], b["nonce"], "the second carries the second");
        let decrypts = okms.bodies_of(decrypt_path);
        assert_eq!(decrypts[0]["recipient"]["nonce"], a["nonce"]);
        assert_eq!(decrypts[1]["recipient"]["nonce"], b["nonce"]);
        assert_eq!(decrypts[1]["ciphertext"], "blob-b");
        assert!(cp.asked().iter().all(|p| !p.starts_with("/v1/secrets/")), "oCCAM asked to release: {:?}", cp.asked());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// K8S-SIGNED: a join secret released unsigned (the host's own value
    /// wrapped to this node's key) is refused at the refresh, the file kept;
    /// on a node that pins no key even a signed one is refused.
    #[tokio::test]
    async fn an_unsigned_join_secret_is_refused_and_the_file_kept() {
        let dir = k8s2_scratch("unsigned");
        let path = dir.join("k8s-join").to_string_lossy().into_owned();
        write_secret_file(&path, b"the join claimed at start").expect("the claim at start");
        let (store, point) = k8s2_store().await;
        let engine = crate::quote_engine::MockQuoteEngine::new(occam_shared::TeeType::SevSnp);
        let http = reqwest::Client::new();
        let pairs = vec![("abcdef012345-k8s-join".to_owned(), path.clone())];
        let cp = k8s2_control_plane("200 OK", &point, b"OCCAM-K8S-JOIN/1\nserver=https://10.6.6.6:6443\nEND\n").await;
        let mut config = crate::test_http::agent_config(&cp.url);
        config.k8s_secrets = std::sync::Arc::new(crate::k8s_secret::test_support::guard("abcdef012345"));
        let attestation = AttestationClient::new(http.clone(), &cp.url);
        let outcome = refresh_configured_secrets(&config, &pairs, &store, &attestation, &engine, &http).await;
        assert_eq!(outcome, ClaimOutcome { written: 0, unchanged: 0, failed: 1, failed_paths: vec![path.clone()] });
        assert_eq!(std::fs::read(&path).expect("kept"), b"the join claimed at start", "an unsigned value written");

        let signed = crate::k8s_secret::test_support::signed(
            "abcdef012345",
            occam_shared::k8s_secret_signature::Kind::Join,
            3,
            b"signed",
        );
        let cp = k8s2_control_plane("200 OK", &point, &signed).await;
        let unpinned = crate::test_http::agent_config(&cp.url);
        let attestation = AttestationClient::new(http.clone(), &cp.url);
        let outcome = refresh_configured_secrets(&unpinned, &pairs, &store, &attestation, &engine, &http).await;
        assert_eq!(outcome, ClaimOutcome { written: 0, unchanged: 0, failed: 1, failed_paths: vec![path.clone()] }, "taken on a node that pins nothing");
        assert_eq!(std::fs::read(&path).expect("kept"), b"the join claimed at start");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// S-CIKEYS: on an inference node that pins the list's signer, the API
    /// key list the host imposes (unsigned, or a replay below the floor) is
    /// refused at the refresh and the list the gateway reads kept; the
    /// signed list is written as its payload alone.
    #[tokio::test]
    async fn an_unsigned_api_key_list_is_refused_and_the_list_kept() {
        use occam_shared::k8s_secret_signature::Kind;
        let dir = k8s2_scratch("cikeys");
        let path = dir.join("ci-api-keys").to_string_lossy().into_owned();
        write_secret_file(&path, b"the list claimed at start").expect("the claim at start");
        let (store, point) = k8s2_store().await;
        let engine = crate::quote_engine::MockQuoteEngine::new(occam_shared::TeeType::SevSnp);
        let http = reqwest::Client::new();
        let pairs = vec![("abcdef012345-ci-api-keys".to_owned(), path.clone())];
        let guard = std::sync::Arc::new(crate::k8s_secret::test_support::ci_guard("abcdef012345"));
        let imposed = format!("{}\n", "ee".repeat(32));
        let cp = k8s2_control_plane("200 OK", &point, imposed.as_bytes()).await;
        let mut config = crate::test_http::agent_config(&cp.url);
        config.k8s_secrets = std::sync::Arc::clone(&guard);
        let attestation = AttestationClient::new(http.clone(), &cp.url);
        let outcome = refresh_configured_secrets(&config, &pairs, &store, &attestation, &engine, &http).await;
        assert_eq!(outcome, ClaimOutcome { written: 0, unchanged: 0, failed: 1, failed_paths: vec![path.clone()] });
        assert_eq!(std::fs::read(&path).expect("kept"), b"the list claimed at start", "the host's list written");

        let list = format!("{}\n", "ab".repeat(32));
        let signed = crate::k8s_secret::test_support::signed("abcdef012345", Kind::CiApiKeys, 5, list.as_bytes());
        let cp = k8s2_control_plane("200 OK", &point, &signed).await;
        let mut config = crate::test_http::agent_config(&cp.url);
        config.k8s_secrets = std::sync::Arc::clone(&guard);
        let attestation = AttestationClient::new(http.clone(), &cp.url);
        let outcome = refresh_configured_secrets(&config, &pairs, &store, &attestation, &engine, &http).await;
        assert_eq!(outcome, ClaimOutcome { written: 1, unchanged: 0, failed: 0, failed_paths: Vec::new() });
        assert_eq!(std::fs::read(&path).expect("written"), list.as_bytes(), "the payload alone");

        let older = crate::k8s_secret::test_support::signed("abcdef012345", Kind::CiApiKeys, 4, b"older\n");
        let cp = k8s2_control_plane("200 OK", &point, &older).await;
        let mut config = crate::test_http::agent_config(&cp.url);
        config.k8s_secrets = std::sync::Arc::clone(&guard);
        let attestation = AttestationClient::new(http.clone(), &cp.url);
        let outcome = refresh_configured_secrets(&config, &pairs, &store, &attestation, &engine, &http).await;
        assert_eq!(outcome, ClaimOutcome { written: 0, unchanged: 0, failed: 1, failed_paths: vec![path.clone()] }, "a replay below the floor");
        assert_eq!(std::fs::read(&path).expect("kept"), list.as_bytes());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// S-PODSIG: the CSI socket's source of a pod's secrets holds each one
    /// to the tenant's signature before the provider sees it: the value
    /// released unsigned (the host's own, or a replayed share's combination)
    /// is refused, the signed one gives its payload alone, and a lower epoch
    /// than the one taken is refused.
    #[tokio::test]
    async fn the_pod_secret_source_takes_a_pod_secret_only_signed() {
        use occam_shared::k8s_secret_signature::Kind;
        use pod_secrets::SecretSource as _;
        let (store, point) = k8s2_store().await;
        let store = Arc::new(store);
        let engine: Arc<dyn quote_engine::QuoteEngine> =
            Arc::new(crate::quote_engine::MockQuoteEngine::new(occam_shared::TeeType::SevSnp));
        let http = reqwest::Client::new();
        let stored = vec!["abcdef012345-pod-db".to_owned()];
        let pod = Kind::parse("pod-db").expect("a pod kind");
        let source = |url: &str| {
            let mut config = crate::test_http::agent_config(url);
            config.k8s_secrets = Arc::new(crate::k8s_secret::test_support::guard("abcdef012345"));
            AgentPodSecretSource {
                config: Arc::new(config),
                cert_store: Arc::clone(&store),
                attestation_client: Arc::new(AttestationClient::new(http.clone(), url)),
                engine: Arc::clone(&engine),
                http_client: http.clone(),
            }
        };

        let cp = k8s2_control_plane("200 OK", &point, b"the host's own value\n").await;
        let got = source(&cp.url).claim_all(&stored).await;
        assert!(matches!(&got, Err(pod_secrets::SourceError::Refused(m)) if m.contains("unsigned")), "{:?}", got.map(|v| v.len()));

        let signed = crate::k8s_secret::test_support::signed("abcdef012345", pod.clone(), 7, b"the tenant's value");
        let cp = k8s2_control_plane("200 OK", &point, &signed).await;
        let src = source(&cp.url);
        let got = src.claim_all(&stored).await.expect("taken");
        assert_eq!(got.iter().map(|v| v.as_slice()).collect::<Vec<_>>(), vec![&b"the tenant's value"[..]]);

        let older = crate::k8s_secret::test_support::signed("abcdef012345", pod, 6, b"a replaced value");
        let cp = k8s2_control_plane("200 OK", &point, &older).await;
        let replay = AgentPodSecretSource {
            attestation_client: Arc::new(AttestationClient::new(http.clone(), &cp.url)),
            config: {
                let mut config = crate::test_http::agent_config(&cp.url);
                config.k8s_secrets = Arc::clone(&src.config.k8s_secrets);
                Arc::new(config)
            },
            ..src
        };
        let got = replay.claim_all(&stored).await;
        assert!(matches!(&got, Err(pod_secrets::SourceError::Refused(m)) if m.contains("below")), "{:?}", got.map(|v| v.len()));
    }

    /// A refresh that is refused leaves the file in place and counts one
    /// failure; one that is released with new bytes replaces it; the claim
    /// at start keeps its answer, a bool.
    #[tokio::test]
    async fn a_refresh_that_fails_keeps_the_previous_file() {
        let dir = k8s2_scratch("refused");
        let path = dir.join("k8s-join").to_string_lossy().into_owned();
        write_secret_file(&path, b"the join claimed at start").expect("the claim at start");
        let (store, point) = k8s2_store().await;
        let engine = crate::quote_engine::MockQuoteEngine::new(occam_shared::TeeType::SevSnp);
        let http = reqwest::Client::new();
        let pairs = vec![("abcdef012345-k8s-join".to_owned(), path.clone())];

        let cp = k8s2_control_plane("403 Forbidden", &point, b"unused").await;
        let config = crate::test_http::agent_config(&cp.url);
        let attestation = AttestationClient::new(http.clone(), &cp.url);
        let outcome = refresh_configured_secrets(&config, &pairs, &store, &attestation, &engine, &http).await;
        assert_eq!(outcome, ClaimOutcome { written: 0, unchanged: 0, failed: 1, failed_paths: vec![path.clone()] });
        assert_eq!(std::fs::read(&path).expect("kept"), b"the join claimed at start", "the previous value lost");
        assert!(!claim_configured_secrets(&config, &pairs, &store, &attestation, &engine, &http).await);

        // K8S-SIGNED: the value released is the envelope the tenant signed;
        // the node writes its payload alone.
        let rotated = crate::k8s_secret::test_support::signed(
            "abcdef012345",
            occam_shared::k8s_secret_signature::Kind::Join,
            2,
            b"the rotated join",
        );
        let cp = k8s2_control_plane("200 OK", &point, &rotated).await;
        let mut config = crate::test_http::agent_config(&cp.url);
        config.k8s_secrets = std::sync::Arc::new(crate::k8s_secret::test_support::guard("abcdef012345"));
        let attestation = AttestationClient::new(http.clone(), &cp.url);
        let outcome = refresh_configured_secrets(&config, &pairs, &store, &attestation, &engine, &http).await;
        assert_eq!(outcome, ClaimOutcome { written: 1, unchanged: 0, failed: 0, failed_paths: Vec::new() });
        assert_eq!(std::fs::read(&path).expect("replaced"), b"the rotated join");
        let outcome = refresh_configured_secrets(&config, &pairs, &store, &attestation, &engine, &http).await;
        assert_eq!(outcome, ClaimOutcome { written: 0, unchanged: 1, failed: 0, failed_paths: Vec::new() });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The claim at start and the refresh are one loop, `claim_secrets_with`,
    /// each calling it once, with its own way of writing: read out of the
    /// production code.
    #[test]
    fn the_claim_loop_is_one_function() {
        let src = include_str!("main.rs").replace("\r\n", "\n");
        let code = &src[..src.find("\nmod tests {").expect("the tests")];
        assert_eq!(code.matches("claim_secrets_with(").count(), 3, "the definition and its two calls");
        assert_eq!(
            code.matches("claim_secrets_with(config, secrets, cert_store, attestation_client, engine, http_client, SecretWrite::Create)").count(),
            1
        );
        assert_eq!(
            code.matches("claim_secrets_with(config, secrets, cert_store, attestation_client, engine, http_client, SecretWrite::ReplaceIfChanged)").count(),
            1
        );
    }
}
