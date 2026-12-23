//! Agent configuration - loaded from environment variables.
//!
//! SECURITY: No secrets in configuration. Secrets come from TEE attestation only.

use occam_shared::TeeType;
use uuid::Uuid;

/// Agent configuration loaded at startup.
#[derive(Debug, Clone)]
pub struct AgentConfig {
    /// Control Plane enrollment endpoint (e.g. `https://cp.occam.internal`).
    pub cp_endpoint: String,
    /// OVHcloud region identifier (e.g. `eu-west-1`).
    pub region: String,
    /// Tenant identifier (optional - auto-provisioned by CP if absent).
    pub tenant_id: Option<Uuid>,
    /// Kubernetes node identifier (hostname or downward API).
    pub node_id: String,
    /// TEE type override (`OCCAM_TEE_TYPE`). If `None`, the agent
    /// auto-detects, and detection only ever yields a CPU type.
    ///
    /// The two composite types, `SEV_SNP_WITH_NVIDIA_GPU` and
    /// `TDX_WITH_NVIDIA_GPU`, come from here only (B300-06, decision Q-27):
    /// written by `occam-image` into the measured `node.env` and `agent.env`
    /// from a launch profile that carries a `gpu` object, never detected.
    pub tee_type_override: Option<TeeType>,
    /// The number of GPUs the measured launch profile declares
    /// (`OCCAM_GPU_COUNT`, B300-06): set exactly when `tee_type_override` is
    /// a composite type, 1 to [`MAX_GPU_COUNT`], never detected. An
    /// attestation that carries GPU evidence carries one evidence per GPU
    /// declared here, or none (AI-EVD-03).
    pub gpu_count: Option<u8>,
    /// Heartbeat interval fallback in seconds (CP may override via response).
    pub heartbeat_interval_secs: u64,
    /// Whether to skip pre-startup checks (dev/test only).
    pub skip_preflight: bool,
    /// Optional path to the Control Plane CA certificate (PEM).
    /// If set, used as the trust anchor instead of system roots.
    /// Read from `OCCAM_CA_CERT_PATH`.
    pub ca_cert_path: Option<String>,
    /// Secrets to claim once attested, as `name=path` pairs.
    ///
    /// Empty when `OCCAM_SECRETS` is unset, which is every deployment that has
    /// not asked for this. Each path is written `0400`, owned by the agent's
    /// user, and is expected to be on a tmpfs - `/run/occam/secrets/…` is the
    /// intended shape. The agent already refuses to start with swap active
    /// (`run_preflight_checks`), so a secret there cannot reach a disk.
    pub secrets: Vec<(String, String)>,
    /// The names in `secrets` that may be absent: written `name?=path`.
    ///
    /// For a secret that exists only some of the time - the next disk key
    /// while a rotation is in progress (2026-09-24). Its absence is logged and
    /// is not a failure, so the measured configuration of an image names it
    /// once and never has to change, and so neither does its measurement.
    /// Every other secret must be written or the claim fails.
    pub optional_secrets: Vec<String>,
    /// The weights key of a GPU image, `(<image id>-weights, WEIGHTS_KEY_PATH)`,
    /// set aside from `secrets` (B300-16b, AI-REL-02): never claimed at start
    /// nor by `--claim-once`, but by the heartbeat loop once a passing
    /// result carried every declared GPU's evidence, after the GPUs' ready
    /// state is set. `Some` only under a composite TEE type, for the entry of
    /// `OCCAM_SECRETS` the builder writes at [`WEIGHTS_KEY_PATH`]
    /// ([`defer_weights_key`]).
    pub weights_secret: Option<(String, String)>,
    /// The secrets the heartbeat loop claims again while the agent runs
    /// (K8S-2, K8S-JOIN-04, 2026-10-20): the pairs of `secrets` whose path
    /// `OCCAM_REFRESH_SECRETS` names, empty when it is unset or empty. A
    /// confidential Kubernetes node's drop-in names the join secret and the
    /// network secret, so that a token rotated by the tenant, or a network
    /// secret stored again after a deployment of oCCAM, reaches a running
    /// node at its next claim; no other image names any. A refreshed file is
    /// replaced (written beside it, then renamed over it) only when its bytes
    /// changed, and kept when the claim fails ([`refresh_from`]).
    pub refresh_secrets: Vec<(String, String)>,
    /// Seconds between two claims of `refresh_secrets`
    /// (`OCCAM_SECRET_REFRESH_SECS`, [`MIN_SECRET_REFRESH_SECS`] to
    /// [`MAX_SECRET_REFRESH_SECS`], [`DEFAULT_SECRET_REFRESH_SECS`] when
    /// unset). Each claim costs an attestation, and a release entry and a
    /// release receipt per secret.
    pub secret_refresh_secs: u64,
    /// The service holding the other share of a split secret.
    ///
    /// `None` unless `OCCAM_SHARE_RELEASER_URL` is set. Without it a secret the
    /// control plane marks `is_share` is refused rather than handed over
    /// half-formed - see `secrets::claim`.
    pub share_releaser_url: Option<String>,
    /// Where a claimed secret's value comes from (`OCCAM_SECRET_SOURCE`,
    /// the key mode `customer` of 2026-10-30): oCCAM's release, recombined
    /// with the releaser's share when the value is split
    /// ([`SecretSource::ControlPlane`], unset or `occam`), or the customer's
    /// releaser alone, which holds the whole value and oCCAM none
    /// ([`SecretSource::CustomerReleaser`], `releaser`, which requires
    /// `OCCAM_SHARE_RELEASER_URL`). Read by [`secret_source_from`].
    pub secret_source: SecretSource,
    /// The customer's OKMS (`OCCAM_OKMS_URL`, `OCCAM_OKMS_KEY_ID`,
    /// `OCCAM_OKMS_BLOBS`, the key mode `okms`): `Some` exactly when
    /// `secret_source` is [`SecretSource::Okms`] ([`okms_from`],
    /// [`secret_source_with_okms`], [`okms_rules`]).
    pub okms: Option<OkmsConfig>,
    /// The commitment of each value the image builder knew
    /// (`OCCAM_SECRET_COMMITMENTS`, S-KEYCOMMIT, 2026-11-07): a claimed value
    /// whose commitment differs is refused before it is written anywhere
    /// (`secrets::SecretClient::claim_keys`). Empty when the measured
    /// environment carries no list ([`commitments_from`]).
    pub secret_commitments: occam_shared::key_commitment::Commitments,
    /// The rule a confidential Kubernetes node holds its join and network
    /// secrets to (K8S-SIGNED, 2026-11-08): signed by the tenant key the node
    /// pins (`OCCAM_K8S_POLICY_SIGNER`), for its image, above the floor it
    /// keeps in memory and in `OCCAM_K8S_SECRET_STATE_DIR`
    /// (`k8s_secret::Guard`). Shared by every claim of the process, so that
    /// the floor holds across the claim at start and each refresh.
    pub k8s_secrets: std::sync::Arc<crate::k8s_secret::Guard>,
    /// The rule a value no commitment names is held to on an image or node
    /// that pins the tenant's key (`OCCAM_SPLIT_SIGNER`, S-SPLITCOMMIT,
    /// 2026-12-13): signed by that key for its stored name, above the floor
    /// this process keeps in memory (`split_value::Guard`). Without the pin
    /// (an image or node built before) every value passes as before. Shared by
    /// every claim of the process, so that the floor holds across them.
    pub split_values: std::sync::Arc<crate::split_value::Guard>,
    /// Where the workload socket listens (`workload_socket`), if anywhere.
    ///
    /// `None` unless `OCCAM_AGENT_SOCKET` is set and not empty: the socket
    /// hands a fresh result to any process in its group, so a deployment
    /// asks for it. `/run/occam/agent.sock` is the intended shape.
    pub agent_socket: Option<String>,
    /// The group given the socket, by name or number
    /// (`OCCAM_AGENT_SOCKET_GROUP`). `None` leaves the agent's own group.
    pub agent_socket_group: Option<String>,
    /// Where the pod socket listens (`pod_socket`, K8S-6), if anywhere.
    ///
    /// `None` unless `OCCAM_POD_SOCKET` is set and not empty: the k8s-node
    /// recipe's drop-in sets it to `/run/occam-pod/pod.sock`, in the
    /// directory its `RuntimeDirectory=occam-pod` creates.
    pub pod_socket: Option<String>,
    /// The CRI reader's socket (`OCCAM_POD_CRI_READER`), which the pod socket
    /// asks to describe a caller's pod. Required with `pod_socket`.
    pub pod_cri_reader: Option<String>,
    /// The join secret the agent claims (`OCCAM_POD_JOIN`), whose first
    /// certificate is the cluster id. Required with `pod_socket`.
    pub pod_join_file: Option<String>,
    /// The cluster CA `k8s_join.py exec-k3s` pinned for the agent's life
    /// (`OCCAM_POD_JOIN_PIN`, K8S-2): when set, a pod's cluster id is read
    /// there, never in a join secret refreshed since with another CA.
    pub pod_join_pin_file: Option<String>,
    /// The node's allowlist (`OCCAM_POD_ALLOWLIST`), by default the NRI
    /// plugin's `/etc/occam-k8s/k8s-allowlist.json` (K8S-9).
    pub pod_allowlist: String,
    /// On a node that pins a tenant policy key (`OCCAM_K8S_POLICY_SIGNER`
    /// set, K8S-5b), where the agent writes its Kubernetes allowlist decision
    /// (`k8s_policy::OUT_DIR`): the pod socket then judges a pod by the
    /// allowlist that decision names, the one the NRI plugin enforces, and
    /// never by `pod_allowlist` alone. `None` on a node that pins none.
    pub pod_decision_dir: Option<String>,
    /// Where the WireGuard admission socket listens (`k8s_wg`, K8S-10), if
    /// anywhere: `OCCAM_K8S_WG_SOCKET`, `None` when unset or empty. A
    /// confidential Kubernetes node's drop-in sets `/run/occam/k8s-wg.sock`;
    /// no other image asks for it.
    pub k8s_wg_socket: Option<String>,
    /// The group given that socket (`OCCAM_K8S_WG_SOCKET_GROUP`), by name or
    /// number: `occam-k8s` on a node. `None` leaves the agent's own group.
    pub k8s_wg_socket_group: Option<String>,
    /// The node's floor for the decision plane's own SEV-SNP TCB
    /// (`OCCAM_DP_SNP_MIN_TCB`, `bl,tee,snp,ucode[,fmc]`, S-RELDPTCB),
    /// applied to the signer evidence a WireGuard peer's EAT is verified
    /// with (`k8s_wg`). Read from the node's measured configuration only (the
    /// k8s-node recipe writes it in `/etc/occam-k8s/k8s-policy.env`), never
    /// from the network. `None` when unset or empty: no TCB level held, said
    /// once at start; a value that does not parse stops the agent.
    pub dp_snp_min_tcb: Option<occam_verify::signer_evidence::TcbFloor>,
    /// Where the CSI socket listens (`pod_secrets`, K8S-7), if anywhere.
    ///
    /// `None` unless `OCCAM_CSI_SOCKET` is set and not empty: the k8s-node
    /// recipe's drop-in `52-occam-k8s-csi-socket.conf` sets it to
    /// `/run/occam-csi/agent.sock`, in the directory its
    /// `RuntimeDirectory=occam-csi` creates. Served only with
    /// `OCCAM_POD_JOIN` beside it, the join entry naming the image id.
    pub csi_socket: Option<String>,
    /// The group given the CSI socket (`OCCAM_CSI_SOCKET_GROUP`), by name or
    /// number: `occam-csi` in the recipe, which only the provider's unit
    /// joins. `None` leaves the agent's own group.
    pub csi_socket_group: Option<String>,
    /// Where the tenant's enrolment credential is read from
    /// (`OCCAM_ENROLMENT_CREDENTIAL_FILE`, 2026-10-05), by default
    /// `/etc/occam/enrolment.credential`. One path, set by whatever delivered
    /// the file outside the measurement: the installer, cloud-init, a guest's
    /// init from its credentials disk. An absent file is not an error: the
    /// agent enrols without a credential and the control plane decides.
    pub enrolment_credential_file: String,
}

impl AgentConfig {
    /// Load configuration from environment variables.
    ///
    /// # Errors
    /// Returns an error if required environment variables are missing or malformed.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_vars(|name| std::env::var(name).ok())
    }

    /// Load configuration from the variables `var` gives (the environment,
    /// in [`AgentConfig::from_env`]; a map, in the tests, which hold the
    /// whole reading of `OCCAM_SECRETS` under a TEE type through it:
    /// B300-16b).
    ///
    /// # Errors
    /// Returns an error if required variables are missing or malformed.
    pub fn from_vars(var: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let cp_endpoint = var("OCCAM_CP_ENDPOINT").ok_or(ConfigError::Missing("OCCAM_CP_ENDPOINT"))?;

        let region = var("OCCAM_REGION").ok_or(ConfigError::Missing("OCCAM_REGION"))?;

        let tenant_id = var("OCCAM_TENANT_ID")
            .map(|s| {
                s.parse::<Uuid>()
                    .map_err(|_| ConfigError::Invalid("OCCAM_TENANT_ID", "not a valid UUID"))
            })
            .transpose()?;

        let node_id = var("OCCAM_NODE_ID").unwrap_or_else(|| {
            hostname::get().map_or_else(
                |_| format!("node-{}", Uuid::new_v4()),
                |h| h.to_string_lossy().into_owned(),
            )
        });

        let (tee_type_override, gpu_count) = tee_type_and_gpu_count(&var)?;

        let heartbeat_interval_secs = var("OCCAM_HEARTBEAT_INTERVAL_SECS")
            .and_then(|s| s.parse().ok())
            .unwrap_or(60);

        let skip_preflight = var("OCCAM_SKIP_PREFLIGHT")
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

        let ca_cert_path = var("OCCAM_CA_CERT_PATH");

        // `name=path,name?=path` - see `parse_secrets`. A GPU image's weights
        // key set aside, to be claimed after the first passing composite
        // result (B300-16b, AI-REL-02).
        let (secrets, optional_secrets, weights_secret) =
            secrets_from(tee_type_override, var("OCCAM_SECRETS").as_deref())?;

        // K8S-2: the pairs claimed again while the agent runs, and how often.
        let (refresh_secrets, secret_refresh_secs) = refresh_from(
            &secrets,
            weights_secret.as_ref(),
            var(REFRESH_VAR).as_deref(),
            var(REFRESH_SECS_VAR).as_deref(),
        )?;

        let share_releaser_url = var("OCCAM_SHARE_RELEASER_URL");
        let (okms, secret_source) = okms_and_source(&var, share_releaser_url.as_deref())?;
        // S-KEYCOMMIT: the commitments the image builder measured.
        let secret_commitments = commitments_from(
            &secrets,
            weights_secret.as_ref(),
            var(occam_shared::key_commitment::VAR).as_deref(),
            var(occam_shared::key_commitment::UNCOMMITTED_VAR).as_deref(),
        )?;
        let uncommitted = var(occam_shared::key_commitment::UNCOMMITTED_VAR);
        okms_rules(secret_source, okms.as_ref(), tee_type_override, &secrets, var(REFRESH_VAR).as_deref(), &secret_commitments, uncommitted.as_deref())?;
        // K8S-SIGNED: the join and network secrets' signature and floor.
        let k8s_secrets = std::sync::Arc::new(crate::k8s_secret::Guard::from_vars(&var, &node_id));
        // S-SPLITCOMMIT: an uncommitted value signed by the pinned tenant key.
        let split_values = std::sync::Arc::new(crate::split_value::Guard::from_vars(
            &var,
            weights_secret.as_ref().map(|(name, _)| name.as_str()),
        )?);
        let agent_socket = non_empty(var("OCCAM_AGENT_SOCKET"));
        let agent_socket_group = non_empty(var("OCCAM_AGENT_SOCKET_GROUP"));
        let pod_socket = non_empty(var("OCCAM_POD_SOCKET"));
        let pod_cri_reader = non_empty(var("OCCAM_POD_CRI_READER"));
        let pod_join_file = non_empty(var("OCCAM_POD_JOIN"));
        let pod_join_pin_file = non_empty(var("OCCAM_POD_JOIN_PIN"));
        let pod_allowlist = non_empty(var("OCCAM_POD_ALLOWLIST"))
            .unwrap_or_else(|| crate::pod_identity::DEFAULT_ALLOWLIST_PATH.to_owned());
        let pod_decision_dir =
            crate::k8s_policy::signer_pinned(&var).then(|| crate::k8s_policy::OUT_DIR.to_owned());
        let k8s_wg_socket = non_empty(var("OCCAM_K8S_WG_SOCKET"));
        let k8s_wg_socket_group = non_empty(var("OCCAM_K8S_WG_SOCKET_GROUP"));
        let dp_snp_min_tcb = dp_snp_min_tcb_from(var(DP_SNP_MIN_TCB_VAR).as_deref())?;
        let csi_socket = non_empty(var("OCCAM_CSI_SOCKET"));
        let csi_socket_group = non_empty(var("OCCAM_CSI_SOCKET_GROUP"));
        let enrolment_credential_file =
            non_empty(var(occam_shared::enrolment_credential::FILE_ENV))
                .unwrap_or_else(|| occam_shared::enrolment_credential::DEFAULT_FILE.to_owned());

        Ok(Self {
            cp_endpoint,
            region,
            tenant_id,
            node_id,
            tee_type_override,
            gpu_count,
            heartbeat_interval_secs,
            skip_preflight,
            ca_cert_path,
            secrets,
            optional_secrets,
            weights_secret,
            refresh_secrets,
            secret_refresh_secs,
            share_releaser_url,
            secret_source,
            okms,
            secret_commitments,
            k8s_secrets,
            split_values,
            agent_socket,
            agent_socket_group,
            pod_socket,
            pod_cri_reader,
            pod_join_file,
            pod_join_pin_file,
            pod_allowlist,
            pod_decision_dir,
            k8s_wg_socket,
            k8s_wg_socket_group,
            dp_snp_min_tcb,
            csi_socket,
            csi_socket_group,
            enrolment_credential_file,
        })
    }
}

/// The key mode okms: the customer's OKMS read whole or refused
/// ([`okms_from`]), then `OCCAM_SECRET_SOURCE` beside it and the releaser
/// URL ([`secret_source_with_okms`]).
///
/// # Errors
///
/// As those two.
fn okms_and_source(
    var: &impl Fn(&str) -> Option<String>,
    share_releaser_url: Option<&str>,
) -> Result<(Option<OkmsConfig>, SecretSource), ConfigError> {
    let okms = okms_from(
        var(OKMS_URL_VAR).as_deref(),
        var(OKMS_CA_VAR).as_deref(),
        var(OKMS_KEY_ID_VAR).as_deref(),
        var(OKMS_BLOBS_VAR).as_deref(),
    )?;
    let secret_source = secret_source_with_okms(
        var(SECRET_SOURCE_VAR).as_deref(),
        share_releaser_url,
        okms.as_ref(),
    )?;
    // Contract 4: any OCCAM_OKMS_ variable SET under another source is
    // refused, an empty one included (image-init.sh refuses the line in
    // node.env whatever its value; the agent reads the same rule).
    if secret_source != SecretSource::Okms {
        if let Some(set) = [OKMS_URL_VAR, OKMS_CA_VAR, OKMS_KEY_ID_VAR, OKMS_BLOBS_VAR].into_iter().find(|v| var(v).is_some()) {
            return Err(ConfigError::Invalid(
                set,
                "an OCCAM_OKMS_ variable is set (even empty) while OCCAM_SECRET_SOURCE is not okms: only okms sets one",
            ));
        }
    }
    Ok((okms, secret_source))
}

/// The variable of the node's floor for the decision plane's SEV-SNP TCB
/// (S-RELDPTCB).
pub const DP_SNP_MIN_TCB_VAR: &str = "OCCAM_DP_SNP_MIN_TCB";

/// `OCCAM_DP_SNP_MIN_TCB` read (S-RELDPTCB): unset or empty is no floor, a
/// value is a level per generation, `Turin=0,0,1,71;Genoa=0,0,30,0`, or one
/// `bl,tee,snp,ucode[,fmc]` held to any, said at start
/// ([`occam_verify::signer_evidence::TcbFloor::parse`], the form of the
/// SDK's `--min-dp-snp-tcb` and of the service's `OCCAM_SNP_MIN_TCB`).
///
/// # Errors
///
/// [`ConfigError::Invalid`] for a value that does not parse: the agent does
/// not start on a floor it cannot read, never read as no floor.
pub fn dp_snp_min_tcb_from(raw: Option<&str>) -> Result<Option<occam_verify::signer_evidence::TcbFloor>, ConfigError> {
    match raw.map(str::trim) {
        None | Some("") => Ok(None),
        Some(spec) => occam_verify::signer_evidence::TcbFloor::parse(spec).map(Some).ok_or(ConfigError::Invalid(
            DP_SNP_MIN_TCB_VAR,
            "not GENERATION=bl,tee,snp,ucode[,fmc] entries separated by ;, each number from 0 to 255",
        )),
    }
}

/// The measured commitments (S-KEYCOMMIT, 2026-11-07), read beside the
/// configured secrets: `commit` is `OCCAM_SECRET_COMMITMENTS`
/// (`name=hex,...`, [`occam_shared::key_commitment::Commitments::parse`]),
/// `uncommitted` `OCCAM_SECRETS_UNCOMMITTED` (`name,...`, the secrets a build
/// declared without a value, which the host can substitute: said in the
/// image's manifest).
///
/// Both unset (or empty) is no list at all: an agent installed outside the
/// image builder (the installer, the disk-bound node), whose configuration
/// carries none, claims as before. Either set turns the rule on: every
/// configured secret, the weights key included, is named by exactly one of
/// the two, and neither names a secret that is not configured. The image
/// builder writes them in the measured `node.env` and `agent.env`, so a host
/// cannot remove them.
///
/// # Errors
///
/// A list that does not parse, a name of `uncommitted` that is not a valid
/// name or is given twice, a configured secret named by neither or by both,
/// and a name that no configured secret has.
pub fn commitments_from(
    secrets: &[(String, String)],
    weights: Option<&(String, String)>,
    commit: Option<&str>,
    uncommitted: Option<&str>,
) -> Result<occam_shared::key_commitment::Commitments, ConfigError> {
    use occam_shared::key_commitment::{name_is_valid, Commitments, ListRefusal, UNCOMMITTED_VAR, VAR};
    let commit = commit.filter(|s| !s.is_empty());
    let uncommitted = uncommitted.filter(|s| !s.is_empty());
    if commit.is_none() && uncommitted.is_none() {
        return Ok(Commitments::default());
    }
    let commitments = match commit {
        None => Commitments::default(),
        Some(raw) => Commitments::parse(raw).map_err(|r| {
            ConfigError::Invalid(
                VAR,
                match r {
                    ListRefusal::Empty => "the list is empty",
                    ListRefusal::EntryShape => "each entry must be name=hex, comma-separated",
                    ListRefusal::Name => "a name is not 1 to 192 of A-Z a-z 0-9 . _ -",
                    ListRefusal::Hex => "a commitment is not 64 lowercase hex characters",
                    ListRefusal::Duplicate => "a name is given twice",
                },
            )
        })?,
    };
    let mut declared: Vec<&str> = Vec::new();
    for name in uncommitted.map(|u| u.split(',')).into_iter().flatten() {
        if !name_is_valid(name) {
            return Err(ConfigError::Invalid(UNCOMMITTED_VAR, "each entry must be a secret's name, comma-separated"));
        }
        if declared.contains(&name) {
            return Err(ConfigError::Invalid(UNCOMMITTED_VAR, "a name is given twice"));
        }
        declared.push(name);
    }
    let configured: Vec<&str> = secrets.iter().chain(weights).map(|(n, _)| n.as_str()).collect();
    for name in &configured {
        match (commitments.contains(name), declared.contains(name)) {
            (true, true) => {
                return Err(ConfigError::Invalid(
                    UNCOMMITTED_VAR,
                    "a secret is both committed and declared uncommitted",
                ));
            }
            (false, false) => {
                return Err(ConfigError::Invalid(
                    VAR,
                    "a configured secret has no commitment and is not declared uncommitted: \
                     a value the host could substitute, refused",
                ));
            }
            _ => {}
        }
    }
    if commitments.names().chain(declared.iter().copied()).any(|n| !configured.contains(&n)) {
        return Err(ConfigError::Invalid(VAR, "a commitment names a secret OCCAM_SECRETS does not configure"));
    }
    Ok(commitments)
}

/// The variable that names where a claimed secret's value comes from
/// (2026-10-30): [`AgentConfig::secret_source`].
pub const SECRET_SOURCE_VAR: &str = "OCCAM_SECRET_SOURCE";

/// Where a claimed secret's value comes from (the key mode `customer`,
/// 2026-10-30).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SecretSource {
    /// oCCAM releases the value, or one share of it that the customer's
    /// releaser completes (`is_share`): the modes `whole` and `split`.
    #[default]
    ControlPlane,
    /// The customer's releaser holds the whole value and releases it, wrapped
    /// to this enclave's quote-bound key, on a result it verified itself;
    /// oCCAM is never asked to release anything and stores no value: the
    /// mode `customer`.
    CustomerReleaser,
    /// The customer's OKMS holds the key that encrypted each value at build
    /// (the blobs of `OCCAM_OKMS_BLOBS`) and decrypts one only toward an
    /// attested recipient, wrapped to this enclave's X-Wing key; oCCAM
    /// stores no value and is never asked to release one: the mode `okms`
    /// (docs/specs/okms-attested-release.html, SKR-OCC-03).
    Okms,
}

/// `OCCAM_SECRET_SOURCE` read beside `OCCAM_SHARE_RELEASER_URL`: unset,
/// empty or `occam` is [`SecretSource::ControlPlane`], `releaser`
/// [`SecretSource::CustomerReleaser`].
///
/// # Errors
///
/// Any other value, and `releaser` without a releaser URL: a value the agent
/// cannot obtain is a misconfigured image, said at start rather than at the
/// first claim.
pub fn secret_source_from(raw: Option<&str>, releaser_url: Option<&str>) -> Result<SecretSource, ConfigError> {
    secret_source_with_okms(raw, releaser_url, None)
}

// =============================================================================
// The key mode okms (docs/specs/okms-attested-release.html, SKR-OCC-03)
// =============================================================================

/// The customer's OKMS, its base address (`node.env`, `agent.env`).
pub const OKMS_URL_VAR: &str = "OCCAM_OKMS_URL";
/// The OKMS key that encrypted this image's keys, a lowercase UUID.
pub const OKMS_KEY_ID_VAR: &str = "OCCAM_OKMS_KEY_ID";
/// The blobs OKMS returned at build, `name=blob,name=blob`.
pub const OKMS_BLOBS_VAR: &str = "OCCAM_OKMS_BLOBS";
/// The trust anchors of the agent's OKMS client (2026-11-21, the user's
/// decision: the most robust option): the DER certificates the owner named
/// at build, base64url, `a,b`. Required for an https OKMS, refused for http;
/// the agent trusts these and never the public roots.
pub const OKMS_CA_VAR: &str = "OCCAM_OKMS_CA";
/// At most this many trust anchors in `OCCAM_OKMS_CA`.
pub const OKMS_CA_MAX_ANCHORS: usize = 4;
/// The longest trust anchor, in bytes of DER.
pub const OKMS_CA_DER_MAX: usize = 8192;

/// The longest `OCCAM_OKMS_URL`, in characters.
pub const OKMS_URL_MAX: usize = 512;
/// The longest blob, in characters.
pub const OKMS_BLOB_MAX: usize = 8192;
/// The longest `OCCAM_OKMS_BLOBS`, in characters.
pub const OKMS_BLOBS_MAX: usize = 65536;

const OKMS_NEEDS_ITS_VARIABLES: &str = "okms needs OCCAM_OKMS_URL, OCCAM_OKMS_KEY_ID and OCCAM_OKMS_BLOBS: \
     the customer's OKMS releases the keys";

/// The customer's OKMS as the measured environment names it: where to ask,
/// with which key, and the blob of each secret this image's builder had
/// OKMS encrypt.
#[derive(Clone, PartialEq, Eq)]
pub struct OkmsConfig {
    /// The base address, trailing slashes trimmed: every request is
    /// `<url>/v1/servicekey/<key id>/<op>`.
    pub url: String,
    /// The key id, a lowercase UUID (its 36 ASCII bytes enter HPKE's `info`).
    pub key_id: String,
    /// Each secret's blob, by its stored name.
    pub blobs: std::collections::BTreeMap<String, String>,
    /// The measured trust anchors (`OCCAM_OKMS_CA`, DER), the only ones the
    /// OKMS client trusts: one or more for an https OKMS, none for http.
    pub ca: Vec<Vec<u8>>,
}

impl std::fmt::Debug for OkmsConfig {
    /// The blobs' names, never a blob: an opaque ciphertext, but nothing a
    /// log needs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OkmsConfig")
            .field("url", &self.url)
            .field("key_id", &self.key_id)
            .field("blobs", &self.blobs.keys().collect::<Vec<_>>())
            .field("ca_anchors", &self.ca.len())
            .finish()
    }
}

/// Whether `raw` is a lowercase UUID, 36 bytes, hyphens at 8, 13, 18, 23.
#[must_use]
pub fn okms_key_id_is_valid(raw: &str) -> bool {
    let b = raw.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                *c == b'-'
            } else {
                c.is_ascii_digit() || (b'a'..=b'f').contains(c)
            }
        })
}

/// `OCCAM_OKMS_URL` read, the rule of the shared fixture's `url_cases`
/// (written by `tools/testdata/okms-attested-decrypt-vectors.py`): `http`
/// or `https` in lower case, a host of dot-separated labels, an optional
/// port 1 to 65535 without a leading zero, an optional path of
/// `A-Za-z0-9._~/-` with no `.` or `..` segment, nothing else, at most 512
/// characters; the trailing slashes trimmed. `None` when the rule is broken.
#[must_use]
pub fn okms_url_normalized(raw: &str) -> Option<String> {
    if raw.len() > OKMS_URL_MAX {
        return None;
    }
    let rest = raw.strip_prefix("https://").or_else(|| raw.strip_prefix("http://"))?;
    let host_end = rest.find([':', '/']).unwrap_or(rest.len());
    // A host of dot-separated labels, each 1 or more of A-Za-z0-9- starting
    // and ending with a letter or a digit: no empty label (no "..", no
    // leading or trailing dot), no IPv6 literal, no underscore.
    let host_ok = !rest[..host_end].is_empty()
        && rest[..host_end].split('.').all(|label| {
            let l = label.as_bytes();
            !l.is_empty()
                && l[0].is_ascii_alphanumeric()
                && l[l.len() - 1].is_ascii_alphanumeric()
                && l.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
        });
    if !host_ok {
        return None;
    }
    let mut tail = &rest[host_end..];
    if let Some(after) = tail.strip_prefix(':') {
        let port_end = after.find('/').unwrap_or(after.len());
        let port = &after[..port_end];
        // 1 to 65535, written without a leading zero.
        if port.is_empty() || port.len() > 5 || port.starts_with('0') || !port.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        if !(1..=65535).contains(&port.parse::<u32>().ok()?) {
            return None;
        }
        tail = &after[port_end..];
    }
    // A path of A-Za-z0-9._~/- none of whose segments is "." or "..".
    let path_ok = tail.is_empty()
        || (tail.starts_with('/')
            && tail.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'~' | b'/' | b'-'))
            && !tail.split('/').any(|seg| seg == "." || seg == ".."));
    if !path_ok {
        return None;
    }
    Some(raw.trim_end_matches('/').to_owned())
}

/// Whether `raw` is a blob: 1 to 8192 of `A-Za-z0-9._-`, never parsed.
#[must_use]
pub fn okms_blob_is_valid(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= OKMS_BLOB_MAX
        && raw.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// `OCCAM_OKMS_BLOBS` read: `name=blob(,name=blob)*`, each name a stored
/// name as `OCCAM_SECRET_COMMITMENTS` names it, given once, the whole value
/// at most 65536 characters. `None` when a rule is broken.
#[must_use]
pub fn okms_blobs_parsed(raw: &str) -> Option<std::collections::BTreeMap<String, String>> {
    if raw.is_empty() || raw.len() > OKMS_BLOBS_MAX {
        return None;
    }
    let mut out = std::collections::BTreeMap::new();
    for entry in raw.split(',') {
        let mut parts = entry.split('=');
        let (Some(name), Some(blob), None) = (parts.next(), parts.next(), parts.next()) else {
            return None;
        };
        if !occam_shared::key_commitment::name_is_valid(name) || !okms_blob_is_valid(blob) {
            return None;
        }
        if out.insert(name.to_owned(), blob.to_owned()).is_some() {
            return None;
        }
    }
    Some(out)
}

/// `OCCAM_OKMS_CA` read, the rule of the shared fixture's `ca_line_cases`:
/// 1 to 4 entries separated by commas, each the canonical base64url without
/// padding of 1 to 8192 bytes whose first is 0x30 (a DER SEQUENCE), none
/// twice. The text rule only: whether rustls takes each as a trust anchor is
/// [`crate::okms_source::okms_roots`]'s. `None` when the rule is broken.
#[must_use]
pub fn okms_ca_parsed(raw: &str) -> Option<Vec<Vec<u8>>> {
    if raw.is_empty() {
        return None;
    }
    let entries: Vec<&str> = raw.split(',').collect();
    if entries.len() > OKMS_CA_MAX_ANCHORS {
        return None;
    }
    let mut out: Vec<Vec<u8>> = Vec::with_capacity(entries.len());
    for e in entries {
        if e.is_empty() || !e.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')) {
            return None;
        }
        let der = occam_shared::crypto::base64url_decode(e).ok()?;
        if der.is_empty() || der.len() > OKMS_CA_DER_MAX || der[0] != 0x30 || out.contains(&der) {
            return None;
        }
        out.push(der);
    }
    Some(out)
}

/// The `OCCAM_OKMS_*` variables read together: `None` when none of the
/// URL, key id and blobs is set (or each is empty), the configuration when
/// all three are set and valid, with the measured trust anchors
/// (`OCCAM_OKMS_CA`) an https URL needs and an http one refuses.
///
/// # Errors
///
/// One set without the others, or one that breaks its rule.
pub fn okms_from(
    url: Option<&str>,
    ca: Option<&str>,
    key_id: Option<&str>,
    blobs: Option<&str>,
) -> Result<Option<OkmsConfig>, ConfigError> {
    let (url, key_id, blobs) = (
        url.filter(|s| !s.is_empty()),
        key_id.filter(|s| !s.is_empty()),
        blobs.filter(|s| !s.is_empty()),
    );
    let (url, key_id, blobs) = match (url, key_id, blobs) {
        (None, None, None) => return Ok(None),
        (Some(u), Some(k), Some(b)) => (u, k, b),
        (None, ..) => return Err(ConfigError::Invalid(OKMS_URL_VAR, OKMS_NEEDS_ITS_VARIABLES)),
        (_, None, _) => return Err(ConfigError::Invalid(OKMS_KEY_ID_VAR, OKMS_NEEDS_ITS_VARIABLES)),
        (_, _, None) => return Err(ConfigError::Invalid(OKMS_BLOBS_VAR, OKMS_NEEDS_ITS_VARIABLES)),
    };
    let url = okms_url_normalized(url).ok_or(ConfigError::Invalid(
        OKMS_URL_VAR,
        "not http(s)://host[:port][/path] of A-Za-z0-9._~/- (no user, query, fragment), at most 512 characters",
    ))?;
    if !okms_key_id_is_valid(key_id) {
        return Err(ConfigError::Invalid(OKMS_KEY_ID_VAR, "not a lowercase UUID"));
    }
    let blobs = okms_blobs_parsed(blobs).ok_or(ConfigError::Invalid(
        OKMS_BLOBS_VAR,
        "not name=blob,name=blob (each name once, each blob 1 to 8192 of A-Za-z0-9._-), at most 65536 characters",
    ))?;
    // The measured trust anchors (2026-11-21): an https OKMS is reached under
    // the CA the image names and no other; an http one (a fake) has none, a
    // line set even empty refused (image-init.sh refuses the line too).
    let ca = if url.starts_with("https://") {
        let raw = ca.filter(|s| !s.is_empty()).ok_or(ConfigError::Invalid(
            OKMS_CA_VAR,
            "an https OKMS needs OCCAM_OKMS_CA: the agent trusts no public root for its OKMS",
        ))?;
        let anchors = okms_ca_parsed(raw).ok_or(ConfigError::Invalid(
            OKMS_CA_VAR,
            "not 1 to 4 comma-separated canonical base64url DER certificates (each 1 to 8192 bytes, none twice)",
        ))?;
        if crate::okms_source::okms_roots(&anchors).is_none() {
            return Err(ConfigError::Invalid(OKMS_CA_VAR, "an anchor is not a certificate rustls takes as a trust anchor"));
        }
        anchors
    } else {
        if ca.is_some() {
            return Err(ConfigError::Invalid(OKMS_CA_VAR, "set for an http OKMS: only an https OKMS has a measured CA"));
        }
        Vec::new()
    };
    Ok(Some(OkmsConfig { url, key_id: key_id.to_owned(), blobs, ca }))
}

/// `OCCAM_SECRET_SOURCE` read beside the releaser URL and the OKMS
/// configuration: [`secret_source_from`]'s rules, and `okms`
/// ([`SecretSource::Okms`]), which needs `okms` and refuses a releaser URL.
/// An OKMS configuration under any other source is refused: only
/// `OCCAM_SECRET_SOURCE=okms` sets one.
///
/// # Errors
///
/// As [`secret_source_from`], and the okms rules above.
pub fn secret_source_with_okms(
    raw: Option<&str>,
    releaser_url: Option<&str>,
    okms: Option<&OkmsConfig>,
) -> Result<SecretSource, ConfigError> {
    let source = match raw.map(str::trim) {
        None | Some("" | "occam") => SecretSource::ControlPlane,
        Some("releaser") if releaser_url.is_some_and(|u| !u.trim().is_empty()) => SecretSource::CustomerReleaser,
        Some("releaser") => {
            return Err(ConfigError::Invalid(
                SECRET_SOURCE_VAR,
                "releaser needs OCCAM_SHARE_RELEASER_URL: the customer's releaser holds the whole value",
            ));
        }
        Some("okms") => {
            if okms.is_none() {
                return Err(ConfigError::Invalid(SECRET_SOURCE_VAR, OKMS_NEEDS_ITS_VARIABLES));
            }
            if releaser_url.is_some_and(|u| !u.trim().is_empty()) {
                return Err(ConfigError::Invalid(
                    "OCCAM_SHARE_RELEASER_URL",
                    "set under OCCAM_SECRET_SOURCE=okms: OKMS releases the keys, no releaser holds one",
                ));
            }
            return Ok(SecretSource::Okms);
        }
        Some(_) => return Err(ConfigError::Invalid(SECRET_SOURCE_VAR, "occam, releaser or okms")),
    };
    if okms.is_some() {
        return Err(ConfigError::Invalid(
            OKMS_URL_VAR,
            "an OCCAM_OKMS_ variable is set while OCCAM_SECRET_SOURCE is not okms: only okms sets one",
        ));
    }
    Ok(source)
}

/// The rules of the okms source that read the rest of the configuration
/// (SKR-OCC-03, SKR-OCC-11): no composite TEE type (no GPU image in v1), no
/// secret claimed again while the agent runs, and every configured secret,
/// optional ones included, with a blob and a commitment, none declared
/// uncommitted. Nothing to check under another source.
///
/// # Errors
///
/// The first rule broken.
pub fn okms_rules(
    source: SecretSource,
    okms: Option<&OkmsConfig>,
    tee: Option<TeeType>,
    secrets: &[(String, String)],
    refresh_raw: Option<&str>,
    commitments: &occam_shared::key_commitment::Commitments,
    uncommitted_raw: Option<&str>,
) -> Result<(), ConfigError> {
    if source != SecretSource::Okms {
        return Ok(());
    }
    let Some(okms) = okms else {
        return Err(ConfigError::Invalid(SECRET_SOURCE_VAR, OKMS_NEEDS_ITS_VARIABLES));
    };
    if tee.is_some_and(|t| t.has_gpu()) {
        return Err(ConfigError::Invalid(
            "OCCAM_TEE_TYPE",
            "a GPU type under OCCAM_SECRET_SOURCE=okms: not built for a GPU image",
        ));
    }
    if refresh_raw.is_some_and(|r| !r.trim().is_empty()) {
        return Err(ConfigError::Invalid(
            REFRESH_VAR,
            "set under OCCAM_SECRET_SOURCE=okms: a value OKMS released is claimed once",
        ));
    }
    if uncommitted_raw.is_some_and(|u| !u.is_empty()) {
        return Err(ConfigError::Invalid(
            occam_shared::key_commitment::UNCOMMITTED_VAR,
            "set under OCCAM_SECRET_SOURCE=okms: every value OKMS releases is committed at build",
        ));
    }
    for (name, _) in secrets {
        if !okms.blobs.contains_key(name) {
            return Err(ConfigError::Invalid(OKMS_BLOBS_VAR, "a secret OCCAM_SECRETS configures has no blob"));
        }
        if !commitments.contains(name) {
            return Err(ConfigError::Invalid(
                occam_shared::key_commitment::VAR,
                "a secret OCCAM_SECRETS configures has no commitment under OCCAM_SECRET_SOURCE=okms",
            ));
        }
    }
    Ok(())
}

/// `None` for an unset variable and for one set to the empty string, so
/// `OCCAM_AGENT_SOCKET=` in an env file means off rather than a socket at "".
fn non_empty(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

/// The `name=path` pairs to claim, and the names among them that are optional.
type ParsedSecrets = (Vec<(String, String)>, Vec<String>);

/// `name=path,name?=path` - the pairs to claim, and which names are optional.
///
/// A malformed entry is an error rather than a skip: an operator who asked for
/// a secret and gets no secret and no message has to work out which of the two
/// happened.
fn parse_secrets(raw: &str) -> Result<ParsedSecrets, ConfigError> {
    let mut pairs = Vec::new();
    let mut optional = Vec::new();
    for entry in raw.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let (name, path) = entry
            .split_once('=')
            .map(|(n, p)| (n.trim(), p.trim()))
            .filter(|(n, p)| !n.is_empty() && !p.is_empty())
            .ok_or(ConfigError::Invalid(
                "OCCAM_SECRETS",
                "each entry must be name=path or name?=path, comma-separated",
            ))?;
        let name = match name.strip_suffix('?') {
            Some(bare) if !bare.is_empty() => {
                optional.push(bare.to_owned());
                bare
            }
            Some(_) => {
                return Err(ConfigError::Invalid(
                    "OCCAM_SECRETS",
                    "a secret name cannot be only '?'",
                ));
            }
            None => name,
        };
        pairs.push((name.to_owned(), path.to_owned()));
    }
    Ok((pairs, optional))
}

/// Where the running system's agent of a GPU image writes the weights key,
/// `<image id>-weights` (B300-16b): the image builder's `WEIGHTS_KEY`
/// (`deployment/image/builder/build.py`), which the opener of the weights
/// volume reads; held to it by
/// `tests::the_weights_key_is_the_builder_s`.
pub const WEIGHTS_KEY_PATH: &str = "/run/occam/secrets/weights";

/// The suffix of the weights key's name, `<image id>-weights` (the
/// builder's `secret_names`).
const WEIGHTS_KEY_SUFFIX: &str = "-weights";

/// The secrets claimed at start, and the weights key set aside (B300-16b,
/// AI-REL-02).
type DeferredSecrets = (Vec<(String, String)>, Option<(String, String)>);

/// `OCCAM_SECRETS` read under the TEE type `tee`: the pairs claimed at
/// start, the optional names among them, and a GPU image's weights key set
/// aside ([`defer_weights_key`]). Unset is no secret at all.
///
/// # Errors
///
/// A malformed entry ([`parse_secrets`]), or a weights entry the builder
/// never writes ([`defer_weights_key`]).
fn secrets_from(tee: Option<TeeType>, raw: Option<&str>) -> Result<ConfiguredSecrets, ConfigError> {
    let (pairs, optional) = raw.map_or_else(|| Ok((Vec::new(), Vec::new())), parse_secrets)?;
    let (secrets, weights) = defer_weights_key(tee, pairs, &optional)?;
    Ok((secrets, optional, weights))
}

/// The secrets claimed at start, the optional names, the weights key set
/// aside (B300-16b).
type ConfiguredSecrets = (Vec<(String, String)>, Vec<String>, Option<(String, String)>);

/// `pairs` with the weights key of a GPU image taken out (B300-16b,
/// AI-REL-02): under a composite TEE type, the entry written at
/// [`WEIGHTS_KEY_PATH`], claimed by the heartbeat loop after the first
/// passing composite result and never at start. Under any other type, and
/// auto-detection, `pairs` unchanged: a CPU image whose application secret
/// is written there keeps claiming it at start, as before.
///
/// # Errors
///
/// Under a composite type, an entry at [`WEIGHTS_KEY_PATH`] whose name does
/// not end in `-weights`, one marked optional, or two entries there: the
/// builder writes exactly one, `<image id>-weights`, required.
fn defer_weights_key(
    tee: Option<TeeType>,
    pairs: Vec<(String, String)>,
    optional: &[String],
) -> Result<DeferredSecrets, ConfigError> {
    if !tee.is_some_and(occam_shared::gpu_evidence::admits_gpu_evidence) {
        return Ok((pairs, None));
    }
    let (weights, rest): (Vec<_>, Vec<_>) =
        pairs.into_iter().partition(|(_, path)| path == WEIGHTS_KEY_PATH);
    let mut weights = weights.into_iter();
    let first = weights.next();
    if weights.next().is_some() {
        return Err(ConfigError::Invalid(
            "OCCAM_SECRETS",
            "two entries at /run/occam/secrets/weights: a GPU image has one weights key",
        ));
    }
    if let Some((name, _)) = &first {
        if !name.ends_with(WEIGHTS_KEY_SUFFIX) || name.len() == WEIGHTS_KEY_SUFFIX.len() {
            return Err(ConfigError::Invalid(
                "OCCAM_SECRETS",
                "the entry at /run/occam/secrets/weights must be <image id>-weights",
            ));
        }
        if optional.iter().any(|o| o == name) {
            return Err(ConfigError::Invalid(
                "OCCAM_SECRETS",
                "the weights key cannot be optional: without it the weights stay locked",
            ));
        }
    }
    Ok((rest, first))
}

/// The fewest seconds between two claims of the refreshed secrets (K8S-2):
/// each claim is an attestation, and a release entry and a release receipt
/// per secret, which the release receipts' table keeps for ever.
pub const MIN_SECRET_REFRESH_SECS: u64 = 300;

/// The most seconds between two claims of the refreshed secrets (K8S-2): a
/// rotated join token reaches a running node within this.
pub const MAX_SECRET_REFRESH_SECS: u64 = 86_400;

/// The default interval of the refreshed secrets (K8S-2), the k8s-node
/// recipe's (`53-occam-k8s-refresh.conf`, held to these bounds by the
/// recipe's tests).
pub const DEFAULT_SECRET_REFRESH_SECS: u64 = 3600;

/// The variable naming the refreshed secrets' paths (K8S-2).
const REFRESH_VAR: &str = "OCCAM_REFRESH_SECRETS";

/// The variable naming their interval (K8S-2).
const REFRESH_SECS_VAR: &str = "OCCAM_SECRET_REFRESH_SECS";

/// The secrets the heartbeat loop claims again (K8S-2): the pairs of
/// `secrets`, in their order, whose path the comma-separated `paths`
/// names, and the interval `secs` gives. Unset or empty `paths` is none.
///
/// # Errors
///
/// A path that is not absolute, named twice, the weights key's
/// ([`WEIGHTS_KEY_PATH`] or the entry set aside as `weights`: a key the
/// GPUs' ready state gates is claimed once, never again), or no entry of
/// `OCCAM_SECRETS` writes; an interval that is not a decimal count of
/// seconds within [`MIN_SECRET_REFRESH_SECS`] and
/// [`MAX_SECRET_REFRESH_SECS`].
fn refresh_from(
    secrets: &[(String, String)],
    weights: Option<&(String, String)>,
    paths: Option<&str>,
    secs: Option<&str>,
) -> Result<(Vec<(String, String)>, u64), ConfigError> {
    let every = match secs.map(str::trim).filter(|s| !s.is_empty()) {
        None => DEFAULT_SECRET_REFRESH_SECS,
        Some(text) => match text.parse::<u64>() {
            Ok(n)
                if text.bytes().all(|b| b.is_ascii_digit())
                    && (MIN_SECRET_REFRESH_SECS..=MAX_SECRET_REFRESH_SECS).contains(&n) =>
            {
                n
            }
            _ => {
                return Err(ConfigError::Invalid(
                    REFRESH_SECS_VAR,
                    "must be a decimal count of seconds, 300 to 86400",
                ))
            }
        },
    };
    let mut named: Vec<&str> = Vec::new();
    for path in paths.unwrap_or_default().split(',').map(str::trim).filter(|p| !p.is_empty()) {
        if !path.starts_with('/') {
            return Err(ConfigError::Invalid(REFRESH_VAR, "each path must be absolute"));
        }
        if path == WEIGHTS_KEY_PATH || weights.is_some_and(|(_, w)| w == path) {
            return Err(ConfigError::Invalid(
                REFRESH_VAR,
                "the weights key is claimed once, after the GPUs' ready state, never again",
            ));
        }
        if named.contains(&path) {
            return Err(ConfigError::Invalid(REFRESH_VAR, "a path is named twice"));
        }
        if !secrets.iter().any(|(_, p)| p == path) {
            return Err(ConfigError::Invalid(REFRESH_VAR, "a path no entry of OCCAM_SECRETS writes"));
        }
        named.push(path);
    }
    let refreshed = secrets.iter().filter(|(_, p)| named.contains(&p.as_str())).cloned().collect();
    Ok((refreshed, every))
}

/// Parse a TEE type string into the enum.
///
/// The CPU types keep their aliases, in any case. The two composite types
/// are read in their canonical spelling only, as `image-init.sh` reads them
/// in the same measured file (B300-06): an image whose `/init` halts on a
/// lowercase composite must not boot an agent that accepts it. Every other
/// type (the GPU-alone `NVIDIA_*_CC`, `AMD_MI300X`) is refused here: no
/// agent attests one.
fn parse_tee_type(s: &str) -> Result<TeeType, ConfigError> {
    match s {
        "SEV_SNP_WITH_NVIDIA_GPU" => return Ok(TeeType::SevSnpWithNvidiaGpu),
        "TDX_WITH_NVIDIA_GPU" => return Ok(TeeType::TdxWithNvidiaGpu),
        _ => {}
    }
    match s.to_uppercase().as_str() {
        "SEV_SNP" | "SEV-SNP" | "SEVSNP" => Ok(TeeType::SevSnp),
        "TDX" => Ok(TeeType::Tdx),
        _ => Err(ConfigError::Invalid(
            "OCCAM_TEE_TYPE",
            "must be SEV_SNP, TDX, SEV_SNP_WITH_NVIDIA_GPU or TDX_WITH_NVIDIA_GPU",
        )),
    }
}

/// The variable naming the TEE type, which the image builder writes into
/// the measured `node.env` (`deployment/image/builder/build.py`,
/// `_tee_type_lines`) and `deployment/image/image-init.sh` reads.
const TEE_TYPE_VAR: &str = "OCCAM_TEE_TYPE";

/// The variable naming a composite enclave's GPU count (B300-06), written
/// by the same builder line beside the composite type and read by the same
/// `/init`: three readers of one name, held together by
/// `tests::the_variable_names_are_the_builder_s_and_image_init_s`. A
/// misspelling here would have the agent of every GPU image refuse to start
/// (a composite type without its count), and `/init` stop with it.
const GPU_COUNT_VAR: &str = "OCCAM_GPU_COUNT";

/// The TEE type and the GPU count, read through `var` (the environment, in
/// [`AgentConfig::from_env`]; a map, in the tests).
fn tee_type_and_gpu_count(
    var: impl Fn(&str) -> Option<String>,
) -> Result<(Option<TeeType>, Option<u8>), ConfigError> {
    let tee = var(TEE_TYPE_VAR).map(|s| parse_tee_type(&s)).transpose()?;
    let count = gpu_count(tee, var(GPU_COUNT_VAR).as_deref())?;
    Ok((tee, count))
}

/// The most GPUs a measured launch profile may declare: `image-init.sh`'s
/// bound on `OCCAM_GPU_COUNT`, which is the transport's
/// (`occam_shared::gpu_evidence::MAX_EVIDENCES`, D12).
pub const MAX_GPU_COUNT: u8 = 16;

const _: () = assert!(MAX_GPU_COUNT as usize == occam_shared::gpu_evidence::MAX_EVIDENCES);

/// `OCCAM_GPU_COUNT` read against the TEE type, with `image-init.sh`'s rules
/// (B300-06): a composite type needs a count, 1 to [`MAX_GPU_COUNT`], written
/// in decimal without a sign, a space or a leading zero; any other type, and
/// auto-detection, refuse one, empty included.
fn gpu_count(tee: Option<TeeType>, raw: Option<&str>) -> Result<Option<u8>, ConfigError> {
    let composite = tee.is_some_and(occam_shared::gpu_evidence::admits_gpu_evidence);
    match (composite, raw) {
        (false, None) => Ok(None),
        (false, Some(_)) => Err(ConfigError::Invalid(
            "OCCAM_GPU_COUNT",
            "set without a composite OCCAM_TEE_TYPE",
        )),
        (true, None) => Err(ConfigError::Invalid(
            "OCCAM_GPU_COUNT",
            "a composite OCCAM_TEE_TYPE needs OCCAM_GPU_COUNT, 1 to 16",
        )),
        (true, Some(text)) => {
            let decimal = !text.is_empty()
                && !text.starts_with('0')
                && text.bytes().all(|b| b.is_ascii_digit());
            match text.parse::<u8>() {
                Ok(n) if decimal && (1..=MAX_GPU_COUNT).contains(&n) => Ok(Some(n)),
                _ => Err(ConfigError::Invalid(
                    "OCCAM_GPU_COUNT",
                    "must be a decimal count of 1 to 16, without a sign, a space or a leading zero",
                )),
            }
        }
    }
}

/// Configuration errors.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// Required environment variable is missing.
    #[error("Missing required environment variable: {0}")]
    Missing(&'static str),
    /// Environment variable has an invalid value.
    #[error("Invalid value for {0}: {1}")]
    Invalid(&'static str, &'static str),
}

/// Resolve hostname portably - mock on non-Unix.
mod hostname {
    /// Result of hostname resolution.
    pub struct OsString(String);

    impl OsString {
        /// Convert to lossy string.
        pub fn to_string_lossy(&self) -> std::borrow::Cow<'_, str> {
            std::borrow::Cow::Borrowed(&self.0)
        }
    }

    /// Get the system hostname.
    ///
    /// # Errors
    /// Returns an error if the hostname cannot be determined.
    pub fn get() -> Result<OsString, std::io::Error> {
        // Attempt to read hostname from environment (works on Linux + Windows).
        if let Ok(name) = std::env::var("HOSTNAME") {
            return Ok(OsString(name));
        }
        if let Ok(name) = std::env::var("COMPUTERNAME") {
            return Ok(OsString(name));
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "hostname not available",
        ))
    }
}

#[cfg(test)]
mod tests {
    const C0: &str = "891db3907e286aa4f7128a72ca1b5db10548921d67769cbb32638e8aeaa43e80";

    fn pairs(names: &[&str]) -> Vec<(String, String)> {
        names.iter().map(|n| ((*n).to_owned(), format!("/run/x/{n}"))).collect()
    }

    /// S-KEYCOMMIT: no list at all is the agent of before (the installer's,
    /// the disk-bound node's); a list turns the rule on.
    #[test]
    fn keycommit_no_list_is_no_rule() {
        use super::commitments_from;
        let got = commitments_from(&pairs(&["a-root"]), None, None, None).expect("no list");
        assert!(got.is_empty());
        let got = commitments_from(&pairs(&["a-root"]), None, Some(""), Some("")).expect("empty is unset");
        assert!(got.is_empty());
    }

    /// S-KEYCOMMIT: every configured secret is committed or declared
    /// uncommitted, exactly once, and nothing else is named.
    #[test]
    fn keycommit_every_configured_secret_is_named_once() {
        use super::{commitments_from, ConfigError};
        use occam_shared::key_commitment::{UNCOMMITTED_VAR, VAR};
        let two = pairs(&["i-root", "i-data"]);
        let list = format!("i-root={C0},i-data={C0}");
        let got = commitments_from(&two, None, Some(&list), None).expect("both committed");
        assert!(got.contains("i-root") && got.contains("i-data"));
        let one = format!("i-root={C0}");
        assert!(matches!(
            commitments_from(&two, None, Some(&one), None),
            Err(ConfigError::Invalid(VAR, _))
        ));
        let got = commitments_from(&two, None, Some(&one), Some("i-data")).expect("one declared uncommitted");
        assert!(got.contains("i-root") && !got.contains("i-data"));
        assert!(matches!(
            commitments_from(&two, None, Some(&list), Some("i-data")),
            Err(ConfigError::Invalid(UNCOMMITTED_VAR, _))
        ));
        assert!(matches!(
            commitments_from(&two, None, Some(&format!("{list},i-other={C0}")), None),
            Err(ConfigError::Invalid(VAR, _))
        ));
        assert!(commitments_from(&two, None, Some(&list), Some("i-other")).is_err());
        assert!(commitments_from(&two, None, Some(&one), Some("i-data,i-data")).is_err());
        assert!(commitments_from(&two, None, Some(&one), Some("i/data")).is_err());
        // Only uncommitted names: the rule is on all the same.
        assert!(commitments_from(&two, None, None, Some("i-root")).is_err());
        assert!(commitments_from(&two, None, None, Some("i-root,i-data")).expect("declared").is_empty());
        // A malformed list stops the agent at start.
        assert!(matches!(
            commitments_from(&two, None, Some("i-root=zz"), None),
            Err(ConfigError::Invalid(VAR, _))
        ));
    }

    /// S-KEYCOMMIT: the weights key, set aside from `secrets`, is a
    /// configured secret too.
    #[test]
    fn keycommit_the_weights_key_is_held_too() {
        use super::commitments_from;
        let w = ("i-weights".to_owned(), "/run/occam/secrets/weights".to_owned());
        assert!(commitments_from(&[], Some(&w), Some(&format!("i-weights={C0}")), None).is_ok());
        assert!(commitments_from(&pairs(&["i-app"]), Some(&w), Some(&format!("i-app={C0}")), None).is_err());
    }

    /// S-KEYCOMMIT: `from_vars` reads both variables by the shared names.
    #[test]
    fn keycommit_from_vars_reads_the_measured_list() {
        use super::AgentConfig;
        let vars = |commit: Option<String>| {
            move |name: &str| match name {
                "OCCAM_CP_ENDPOINT" => Some("https://cp.example".to_owned()),
                "OCCAM_REGION" => Some("eu-west-gra".to_owned()),
                "OCCAM_SECRETS" => Some("i-root=/run/r".to_owned()),
                "OCCAM_SECRET_COMMITMENTS" => commit.clone(),
                _ => None,
            }
        };
        let c = AgentConfig::from_vars(vars(Some(format!("i-root={C0}")))).expect("committed");
        assert!(c.secret_commitments.contains("i-root"));
        assert!(AgentConfig::from_vars(vars(Some(format!("i-data={C0}")))).is_err());
        assert!(AgentConfig::from_vars(vars(None)).expect("no list").secret_commitments.is_empty());
    }

    /// S-SPLITCOMMIT: `from_vars` reads the measured pin by its shared name;
    /// none is an image built before, one that is not a thumbprint stops the
    /// agent at start.
    #[test]
    fn split_signed_from_vars_reads_the_measured_pin() {
        use super::{AgentConfig, ConfigError};
        use occam_shared::split_signature::SIGNER_VAR;
        let vars = |pin: Option<&'static str>| {
            move |name: &str| match name {
                "OCCAM_CP_ENDPOINT" => Some("https://cp.example".to_owned()),
                "OCCAM_REGION" => Some("eu-west-gra".to_owned()),
                n if n == SIGNER_VAR => pin.map(ToOwned::to_owned),
                _ => None,
            }
        };
        assert!(!AgentConfig::from_vars(vars(None)).expect("no pin").split_values.is_pinned());
        let c = AgentConfig::from_vars(vars(Some("rKmOdXNY1Ia3cWBDzZtnU3YtaMxHT1n9WDSWYVLSwx8"))).expect("a pin");
        assert!(c.split_values.is_pinned());
        assert!(matches!(AgentConfig::from_vars(vars(Some("not-a-thumbprint"))), Err(ConfigError::Invalid(v, _)) if v == SIGNER_VAR));
    }

    /// The key mode `customer` (2026-10-30): `OCCAM_SECRET_SOURCE` read
    /// beside the releaser URL; `releaser` without one, and any other value,
    /// refused at start.
    #[test]
    fn the_secret_source_is_read_beside_the_releaser() {
        use super::{secret_source_from, ConfigError, SecretSource, SECRET_SOURCE_VAR};
        let url = Some("http://10.0.2.2:8099");
        assert_eq!(secret_source_from(None, None).ok(), Some(SecretSource::ControlPlane));
        assert_eq!(secret_source_from(Some(""), url).ok(), Some(SecretSource::ControlPlane));
        assert_eq!(secret_source_from(Some("occam"), url).ok(), Some(SecretSource::ControlPlane));
        assert_eq!(
            secret_source_from(Some("releaser"), url).ok(),
            Some(SecretSource::CustomerReleaser)
        );
        for (raw, releaser) in [
            ("releaser", None),
            ("releaser", Some(" ")),
            ("Releaser", url),
            ("customer", url),
            ("oCCAM", url),
        ] {
            assert!(
                matches!(
                    secret_source_from(Some(raw), releaser),
                    Err(ConfigError::Invalid(SECRET_SOURCE_VAR, _))
                ),
                "{raw:?} with {releaser:?}"
            );
        }
    }

    /// `from_vars` reads the source beside the releaser URL: a `customer`
    /// image's agent asks the releaser alone, any other the control plane,
    /// and `releaser` without a URL stops the agent at start.
    #[test]
    fn from_vars_reads_the_secret_source() {
        use super::{AgentConfig, SecretSource};
        let vars = |source: Option<&'static str>, url: Option<&'static str>| {
            move |name: &str| match name {
                "OCCAM_CP_ENDPOINT" => Some("https://cp.example".to_owned()),
                "OCCAM_REGION" => Some("eu-west-gra".to_owned()),
                "OCCAM_SECRET_SOURCE" => source.map(ToOwned::to_owned),
                "OCCAM_SHARE_RELEASER_URL" => url.map(ToOwned::to_owned),
                _ => None,
            }
        };
        let customer = AgentConfig::from_vars(vars(Some("releaser"), Some("http://10.0.2.2:8099")))
            .expect("a customer image's agent");
        assert_eq!(customer.secret_source, SecretSource::CustomerReleaser);
        let split = AgentConfig::from_vars(vars(None, Some("http://10.0.2.2:8099"))).expect("a split image's");
        assert_eq!(split.secret_source, SecretSource::ControlPlane);
        assert!(AgentConfig::from_vars(vars(Some("releaser"), None)).is_err());
    }

    /// The variable's name is the builder's (`deployment/image/builder/build.py`
    /// writes `OCCAM_SECRET_SOURCE=releaser` into node.env and agent.env of a
    /// `customer` image).
    #[test]
    fn the_secret_source_variable_is_the_builder_s() {
        let builder = include_str!("../../../deployment/image/builder/build.py");
        assert!(
            builder.contains(&format!("{}=releaser", super::SECRET_SOURCE_VAR)),
            "build.py does not write {}=releaser",
            super::SECRET_SOURCE_VAR
        );
    }

    // ---- the key mode okms --------------------------------------------------

    const OKMS_FIXTURE: &str = include_str!("../../../control-plane/shared/tests/fixtures/okms_attested_decrypt.json");
    const OKMS_KEY: &str = "6f1c2b3a-4d5e-4f60-8a71-92b3c4d5e6f7";
    const OKMS_URL: &str = "https://eu-west-rbx.okms.ovh.net/api/2f3e4d5c-6b7a-4980-a1b2-c3d4e5f60718";

    fn okms_fixture() -> serde_json::Value {
        serde_json::from_str(OKMS_FIXTURE).expect("the fixture is JSON")
    }

    /// A real CA of the test PKI (tools/testdata/okms-test-ca.py), as one
    /// OCCAM_OKMS_CA entry: the base64url of its DER.
    fn okms_test_ca(pem: &str) -> String {
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).map(str::trim).collect();
        occam_shared::crypto::base64url_encode(&occam_shared::crypto::base64_standard_decode(&body).expect("PEM body"))
    }
    const OKMS_CA_A: &str = include_str!("../../../control-plane/shared/tests/fixtures/okms_test_ca_a.pem");
    const OKMS_CA_B: &str = include_str!("../../../control-plane/shared/tests/fixtures/okms_test_ca_b.pem");

    /// An okms image's measured environment, `over` replacing or removing
    /// (`None`) a variable.
    type Over = Vec<(&'static str, Option<String>)>;

    fn okms_vars(over: Over) -> impl Fn(&str) -> Option<String> {
        let mut map: std::collections::BTreeMap<&'static str, Option<String>> = [
            ("OCCAM_CP_ENDPOINT", Some("https://cp.example".to_owned())),
            ("OCCAM_REGION", Some("eu-west-gra".to_owned())),
            ("OCCAM_TEE_TYPE", Some("SEV_SNP".to_owned())),
            ("OCCAM_SECRETS", Some("i-root=/run/r,i-data=/run/d".to_owned())),
            ("OCCAM_SECRET_COMMITMENTS", Some(format!("i-root={C0},i-data={C0}"))),
            ("OCCAM_OKMS_URL", Some(OKMS_URL.to_owned())),
            ("OCCAM_OKMS_CA", Some(okms_test_ca(OKMS_CA_A))),
            ("OCCAM_OKMS_KEY_ID", Some(OKMS_KEY.to_owned())),
            ("OCCAM_OKMS_BLOBS", Some("i-root=fakeokms1.a.b.c,i-data=fakeokms1.d.e.f".to_owned())),
            ("OCCAM_SECRET_SOURCE", Some("okms".to_owned())),
        ]
        .into_iter()
        .collect();
        for (k, v) in over {
            map.insert(k, v);
        }
        move |name: &str| map.get(name).cloned().flatten()
    }

    #[test]
    fn okms_key_an_okms_image_s_environment_is_read() {
        let c = AgentConfig::from_vars(okms_vars(vec![])).expect("an okms image's agent");
        assert_eq!(c.secret_source, SecretSource::Okms);
        let okms = c.okms.expect("the OKMS configuration");
        assert_eq!(okms.url, OKMS_URL);
        assert_eq!(okms.key_id, OKMS_KEY);
        assert_eq!(okms.blobs.get("i-root").map(String::as_str), Some("fakeokms1.a.b.c"));
        assert_eq!(okms.blobs.get("i-data").map(String::as_str), Some("fakeokms1.d.e.f"));
        // The measured trust anchor, its DER (2026-11-21).
        assert_eq!(
            okms.ca,
            vec![occam_shared::crypto::base64url_decode(&okms_test_ca(OKMS_CA_A)).expect("DER")]
        );
        // Two anchors, in their order.
        let two = format!("{},{}", okms_test_ca(OKMS_CA_A), okms_test_ca(OKMS_CA_B));
        let c2 = AgentConfig::from_vars(okms_vars(vec![("OCCAM_OKMS_CA", Some(two))])).expect("two anchors");
        assert_eq!(c2.okms.expect("okms").ca.len(), 2);
        // An http OKMS (a fake) without a CA is read, its anchors none.
        let http = AgentConfig::from_vars(okms_vars(vec![
            ("OCCAM_OKMS_URL", Some("http://10.0.2.2:8130".to_owned())),
            ("OCCAM_OKMS_CA", None),
        ]))
        .expect("an http fake");
        { let left = &http.okms.expect("okms").ca; assert!(left.is_empty(), "not empty: {left:?}"); }
        // The Debug form names the blobs, never prints one.
        let shown = format!("{okms:?}");
        assert!(shown.contains("i-root") && !shown.contains("fakeokms1"), "{shown}");
        // Trailing slashes trimmed.
        let c = AgentConfig::from_vars(okms_vars(vec![("OCCAM_OKMS_URL", Some(format!("{OKMS_URL}//")))]))
            .expect("trailing slashes");
        assert_eq!(c.okms.expect("okms").url, OKMS_URL);
    }

    #[test]
    fn okms_key_each_rule_of_the_okms_source_refuses() {
        let refused: Vec<(&str, &str, Over)> = vec![
            ("no blobs", "OCCAM_OKMS_BLOBS", vec![("OCCAM_OKMS_BLOBS", None)]),
            ("no url", "OCCAM_OKMS_URL", vec![("OCCAM_OKMS_URL", None)]),
            ("no key id", "OCCAM_OKMS_KEY_ID", vec![("OCCAM_OKMS_KEY_ID", None)]),
            ("none of the three", "OCCAM_SECRET_SOURCE", vec![("OCCAM_OKMS_BLOBS", None), ("OCCAM_OKMS_URL", None), ("OCCAM_OKMS_KEY_ID", None)]),
            ("an upper-case key id", "OCCAM_OKMS_KEY_ID", vec![("OCCAM_OKMS_KEY_ID", Some(OKMS_KEY.to_uppercase()))]),
            ("an ftp url", "OCCAM_OKMS_URL", vec![("OCCAM_OKMS_URL", Some("ftp://okms.example".to_owned()))]),
            ("a blob of another alphabet", "OCCAM_OKMS_BLOBS", vec![("OCCAM_OKMS_BLOBS", Some("i-root=a+b,i-data=c".to_owned()))]),
            ("a releaser URL", "OCCAM_SHARE_RELEASER_URL", vec![("OCCAM_SHARE_RELEASER_URL", Some("http://10.0.2.2:8099".to_owned()))]),
            ("a composite type", "OCCAM_TEE_TYPE", vec![
                ("OCCAM_TEE_TYPE", Some("SEV_SNP_WITH_NVIDIA_GPU".to_owned())),
                ("OCCAM_GPU_COUNT", Some("8".to_owned())),
            ]),
            ("a refresh", "OCCAM_REFRESH_SECRETS", vec![("OCCAM_REFRESH_SECRETS", Some("/run/r".to_owned()))]),
            ("a secret without its blob", "OCCAM_OKMS_BLOBS", vec![("OCCAM_OKMS_BLOBS", Some("i-root=fakeokms1.a.b.c".to_owned()))]),
            ("an optional secret without its blob", "OCCAM_OKMS_BLOBS", vec![
                ("OCCAM_SECRETS", Some("i-root=/run/r,i-data=/run/d,i-next?=/run/n".to_owned())),
                ("OCCAM_SECRET_COMMITMENTS", Some(format!("i-root={C0},i-data={C0},i-next={C0}"))),
            ]),
            ("a secret without its commitment", "OCCAM_SECRETS_UNCOMMITTED", vec![
                ("OCCAM_SECRET_COMMITMENTS", Some(format!("i-root={C0}"))),
                ("OCCAM_SECRETS_UNCOMMITTED", Some("i-data".to_owned())),
            ]),
            ("no commitment at all", "OCCAM_SECRET_COMMITMENTS", vec![("OCCAM_SECRET_COMMITMENTS", None)]),
            // The measured trust anchors (2026-11-21).
            ("an https OKMS without its CA", "OCCAM_OKMS_CA", vec![("OCCAM_OKMS_CA", None)]),
            ("an https OKMS with an empty CA", "OCCAM_OKMS_CA", vec![("OCCAM_OKMS_CA", Some(String::new()))]),
            ("a CA line of another alphabet", "OCCAM_OKMS_CA", vec![("OCCAM_OKMS_CA", Some("MA+B".to_owned()))]),
            ("a CA that is no certificate", "OCCAM_OKMS_CA", vec![("OCCAM_OKMS_CA", Some("MAAA".to_owned()))]),
            ("an http OKMS with a CA", "OCCAM_OKMS_CA", vec![("OCCAM_OKMS_URL", Some("http://10.0.2.2:8130".to_owned()))]),
            ("an http OKMS with an empty CA line", "OCCAM_OKMS_CA", vec![
                ("OCCAM_OKMS_URL", Some("http://10.0.2.2:8130".to_owned())),
                ("OCCAM_OKMS_CA", Some(String::new())),
            ]),
            ("an uncommitted list", "OCCAM_SECRETS_UNCOMMITTED", vec![
                ("OCCAM_SECRETS", Some("i-root=/run/r,i-data=/run/d,i-app=/run/a".to_owned())),
                ("OCCAM_OKMS_BLOBS", Some("i-root=a,i-data=b,i-app=c".to_owned())),
                ("OCCAM_SECRETS_UNCOMMITTED", Some("i-app".to_owned())),
            ]),
        ];
        // Each case is refused on its own variable, not merely refused: a
        // rule dropped lets the case fall through to another rule, which
        // names another variable (the uncommitted rule's two cases among
        // them: without it, OCCAM_SECRET_COMMITMENTS is named).
        for (what, want, over) in refused {
            let got = AgentConfig::from_vars(okms_vars(over));
            assert!(
                matches!(got, Err(ConfigError::Invalid(v, _)) if v == want),
                "{what}: refused on {want} expected, got {got:?}"
            );
        }
    }

    #[test]
    fn okms_key_an_okms_variable_under_another_source_is_refused() {
        for source in [None, Some("occam"), Some("releaser")] {
            for var in ["OCCAM_OKMS_URL", "OCCAM_OKMS_CA", "OCCAM_OKMS_KEY_ID", "OCCAM_OKMS_BLOBS"] {
                // The other two removed: one OKMS line alone, as a host would add.
                let mut over: Over =
                    vec![("OCCAM_SECRET_SOURCE", source.map(ToOwned::to_owned))];
                if source == Some("releaser") {
                    over.push(("OCCAM_SHARE_RELEASER_URL", Some("http://10.0.2.2:8099".to_owned())));
                }
                for other in ["OCCAM_OKMS_URL", "OCCAM_OKMS_CA", "OCCAM_OKMS_KEY_ID", "OCCAM_OKMS_BLOBS"] {
                    if other != var {
                        over.push((other, None));
                    }
                }
                assert!(
                    AgentConfig::from_vars(okms_vars(over.clone())).is_err(),
                    "{var} alone admitted under {source:?}"
                );
                // Set but empty: refused too, on that very variable (contract
                // 4, the rule image-init.sh applies to the line).
                let mut empty = over;
                empty.push((var, Some(String::new())));
                assert!(
                    matches!(AgentConfig::from_vars(okms_vars(empty)), Err(ConfigError::Invalid(v, _)) if v == var),
                    "{var} set empty admitted under {source:?}"
                );
            }
            // All three, a whole OKMS configuration, under another source.
            let mut over: Over =
                vec![("OCCAM_SECRET_SOURCE", source.map(ToOwned::to_owned))];
            if source == Some("releaser") {
                over.push(("OCCAM_SHARE_RELEASER_URL", Some("http://10.0.2.2:8099".to_owned())));
            }
            assert!(
                matches!(AgentConfig::from_vars(okms_vars(over)), Err(ConfigError::Invalid(OKMS_URL_VAR, _))),
                "a whole OKMS configuration admitted under {source:?}"
            );
        }
        // Without any OKMS line the other sources read as before.
        let c = AgentConfig::from_vars(okms_vars(vec![
            ("OCCAM_SECRET_SOURCE", None),
            ("OCCAM_OKMS_URL", None),
            ("OCCAM_OKMS_CA", None),
            ("OCCAM_OKMS_KEY_ID", None),
            ("OCCAM_OKMS_BLOBS", None),
        ]))
        .expect("a whole image's agent");
        assert_eq!(c.secret_source, SecretSource::ControlPlane);
        assert!(c.okms.is_none());
    }

    #[test]
    fn okms_key_the_source_names_okms_in_its_refusal() {
        assert!(matches!(
            secret_source_from(Some("okms"), None),
            Err(ConfigError::Invalid(SECRET_SOURCE_VAR, m)) if m.starts_with("okms needs OCCAM_OKMS_URL, OCCAM_OKMS_KEY_ID and OCCAM_OKMS_BLOBS")
        ));
        assert!(matches!(
            secret_source_from(Some("vault"), None),
            Err(ConfigError::Invalid(SECRET_SOURCE_VAR, "occam, releaser or okms"))
        ));
        let okms = okms_from(Some(OKMS_URL), Some(&okms_test_ca(OKMS_CA_A)), Some(OKMS_KEY), Some("i-root=x"))
            .expect("reads")
            .expect("some");
        assert_eq!(secret_source_with_okms(Some("okms"), None, Some(&okms)).ok(), Some(SecretSource::Okms));
        assert!(secret_source_with_okms(Some("okms"), Some("http://10.0.2.2:8099"), Some(&okms)).is_err());
        assert!(secret_source_with_okms(Some("okms"), Some(" "), Some(&okms)).is_ok());
        // An OKMS configuration under any other source, refused by this
        // function itself (okms_and_source's check of a set variable comes
        // after it and would hide its loss in from_vars).
        for other in [None, Some("occam")] {
            assert!(
                matches!(secret_source_with_okms(other, None, Some(&okms)), Err(ConfigError::Invalid(OKMS_URL_VAR, _))),
                "an OKMS configuration admitted under {other:?}"
            );
        }
        assert!(matches!(
            secret_source_with_okms(Some("releaser"), Some("http://10.0.2.2:8099"), Some(&okms)),
            Err(ConfigError::Invalid(OKMS_URL_VAR, _))
        ));
    }

    #[test]
    fn okms_key_the_fixtures_key_id_cases() {
        let f = okms_fixture();
        let cases = f["key_id_cases"].as_array().expect("key_id_cases");
        assert!(!cases.is_empty(), "cases is empty");
        for c in cases {
            let v = c["value"].as_str().expect("value");
            assert_eq!(okms_key_id_is_valid(v), c["ok"].as_bool().expect("ok"), "{v:?}");
        }
    }

    #[test]
    fn okms_key_the_fixtures_url_cases() {
        let f = okms_fixture();
        let cases = f["url_cases"].as_array().expect("url_cases");
        assert!(!cases.is_empty(), "cases is empty");
        for c in cases {
            let v = c["value"].as_str().expect("value");
            let got = okms_url_normalized(v);
            if c["ok"].as_bool().expect("ok") {
                assert_eq!(got.as_deref(), c["normalized"].as_str(), "{v:?}");
            } else {
                assert_eq!(got, None, "{v:?}");
            }
        }
    }

    #[test]
    fn okms_key_the_fixtures_blob_cases() {
        let f = okms_fixture();
        let cases = f["blob_cases"].as_array().expect("blob_cases");
        assert!(!cases.is_empty(), "cases is empty");
        for c in cases {
            let v = c["value"].as_str().expect("value");
            assert_eq!(okms_blob_is_valid(v), c["ok"].as_bool().expect("ok"), "{v:?}");
        }
    }

    #[test]
    fn okms_key_the_fixtures_blobs_line_cases() {
        let f = okms_fixture();
        let cases = f["blobs_line_cases"].as_array().expect("blobs_line_cases");
        assert!(!cases.is_empty(), "cases is empty");
        for c in cases {
            let v = c["value"].as_str().expect("value");
            let got = okms_blobs_parsed(v);
            if c["ok"].as_bool().expect("ok") {
                let want: std::collections::BTreeMap<String, String> =
                    serde_json::from_value(c["parsed"].clone()).expect("parsed");
                assert_eq!(got, Some(want), "{v:?}");
            } else {
                assert_eq!(got, None, "{}", &v[..v.len().min(60)]);
            }
        }
    }

    #[test]
    fn okms_key_the_fixtures_ca_line_cases() {
        let f = okms_fixture();
        let cases = f["ca_line_cases"].as_array().expect("ca_line_cases");
        assert!(cases.len() >= 18);
        for c in cases {
            let v = c["value"].as_str().expect("value");
            let got = okms_ca_parsed(v);
            if c["ok"].as_bool().expect("ok") {
                let want: Vec<String> = serde_json::from_value(c["der_hex"].clone()).expect("der_hex");
                let got_hex: Vec<String> = got
                    .expect("admitted")
                    .iter()
                    .map(|d| {
                        d.iter().fold(String::new(), |mut s, b| {
                            use std::fmt::Write as _;
                            let _ = write!(s, "{b:02x}");
                            s
                        })
                    })
                    .collect();
                assert_eq!(got_hex, want, "{}", &v[..v.len().min(60)]);
            } else {
                assert_eq!(got, None, "{}", &v[..v.len().min(60)]);
            }
        }
    }

    /// The four literals of the okms mode are the builder's
    /// (`deployment/image/builder/build.py` writes them into node.env and
    /// agent.env of an okms image). Fails until lot A's builder carries them.
    #[test]
    fn okms_key_the_okms_variables_are_the_builder_s() {
        let builder = include_str!("../../../deployment/image/builder/build.py");
        for literal in [
            format!("{SECRET_SOURCE_VAR}=okms"),
            format!("\"{OKMS_URL_VAR}\""),
            format!("\"{OKMS_KEY_ID_VAR}\""),
            format!("\"{OKMS_BLOBS_VAR}\""),
            format!("\"{OKMS_CA_VAR}\""),
        ] {
            assert!(builder.contains(&literal), "build.py does not carry {literal}");
        }
    }

    use super::*;

    #[test]
    fn test_parse_tee_type_sgx_is_refused() {
        // Intel SGX was removed on 2026-10-02.
        assert!(parse_tee_type("SGX").is_err());
        assert!(parse_tee_type("sgx").is_err());
    }

    #[test]
    fn test_parse_tee_type_sev_snp() {
        assert_eq!(parse_tee_type("SEV_SNP").unwrap(), TeeType::SevSnp);
        assert_eq!(parse_tee_type("sev-snp").unwrap(), TeeType::SevSnp);
    }

    #[test]
    fn test_parse_tee_type_tdx() {
        assert_eq!(parse_tee_type("TDX").unwrap(), TeeType::Tdx);
    }

    #[test]
    fn a_trailing_question_mark_makes_a_secret_optional_and_is_not_part_of_its_name() {
        let (pairs, optional) =
            parse_secrets("disk-data=/run/a, disk-data-next?=/run/b").expect("parses");
        assert_eq!(
            pairs,
            vec![
                ("disk-data".to_owned(), "/run/a".to_owned()),
                ("disk-data-next".to_owned(), "/run/b".to_owned()),
            ]
        );
        assert_eq!(optional, vec!["disk-data-next".to_owned()]);
    }

    #[test]
    fn a_malformed_secret_entry_is_refused_not_skipped() {
        assert!(parse_secrets("disk-data").is_err());
        assert!(parse_secrets("?=/run/a").is_err());
        assert!(parse_secrets("disk-data=").is_err());
        assert_eq!(parse_secrets("").expect("empty is empty").0.len(), 0);
    }

    #[test]
    fn an_empty_socket_setting_means_no_socket() {
        assert_eq!(non_empty(None), None);
        assert_eq!(non_empty(Some(String::new())), None);
        assert_eq!(non_empty(Some("  ".to_owned())), None);
        assert_eq!(
            non_empty(Some("/run/occam/agent.sock".to_owned())).as_deref(),
            Some("/run/occam/agent.sock")
        );
    }

    /// K8S-10: the WireGuard admission socket is opt-in, a path only when
    /// `OCCAM_K8S_WG_SOCKET` names one, and its group read beside it.
    #[test]
    fn the_k8s_wg_socket_is_opt_in() {
        let base = |extra: &[(&str, &str)]| {
            let extra: Vec<(String, String)> = extra.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
            AgentConfig::from_vars(move |name| match name {
                "OCCAM_CP_ENDPOINT" => Some("https://cp.test.invalid".to_owned()),
                "OCCAM_REGION" => Some("eu-west-gra".to_owned()),
                "OCCAM_NODE_ID" => Some("node".to_owned()),
                other => extra.iter().find(|(k, _)| k == other).map(|(_, v)| v.clone()),
            })
            .expect("a configuration")
        };
        let none = base(&[]);
        assert_eq!((none.k8s_wg_socket, none.k8s_wg_socket_group), (None, None));
        let empty = base(&[("OCCAM_K8S_WG_SOCKET", ""), ("OCCAM_K8S_WG_SOCKET_GROUP", " ")]);
        assert_eq!((empty.k8s_wg_socket, empty.k8s_wg_socket_group), (None, None));
        let set = base(&[
            ("OCCAM_K8S_WG_SOCKET", "/run/occam/k8s-wg.sock"),
            ("OCCAM_K8S_WG_SOCKET_GROUP", "occam-k8s"),
        ]);
        assert_eq!(set.k8s_wg_socket.as_deref(), Some("/run/occam/k8s-wg.sock"));
        assert_eq!(set.k8s_wg_socket_group.as_deref(), Some("occam-k8s"));
        assert_eq!(set.agent_socket, None, "the workload socket is another setting");
    }

    /// S-RELDPTCB: the node's floor for the decision plane's TCB, read from
    /// `OCCAM_DP_SNP_MIN_TCB` by `from_vars`: unset or empty is none, a floor
    /// is read, a malformed value stops the agent, never read as no floor.
    #[test]
    fn s_reldptcb_the_dp_floor_is_read_from_the_measured_configuration() {
        use occam_verify::signer_evidence::{TcbFloor, TcbLevel};
        let with = |value: Option<&'static str>| {
            AgentConfig::from_vars(move |name| match name {
                "OCCAM_CP_ENDPOINT" => Some("https://cp.test.invalid".to_owned()),
                "OCCAM_REGION" => Some("eu-west-gra".to_owned()),
                "OCCAM_NODE_ID" => Some("node".to_owned()),
                "OCCAM_DP_SNP_MIN_TCB" => value.map(str::to_owned),
                _ => None,
            })
        };
        assert_eq!(with(None).expect("no floor").dp_snp_min_tcb, None);
        assert_eq!(with(Some(" ")).expect("empty").dp_snp_min_tcb, None);
        assert_eq!(
            with(Some("0,0,1,71")).expect("a floor").dp_snp_min_tcb,
            Some(TcbFloor::Any(TcbLevel { fmc: None, bl: 0, tee: 0, snp: 1, ucode: 71 }))
        );
        assert_eq!(
            with(Some("0,0,1,71,2")).expect("a floor").dp_snp_min_tcb,
            Some(TcbFloor::Any(TcbLevel { fmc: Some(2), bl: 0, tee: 0, snp: 1, ucode: 71 }))
        );
        assert_eq!(
            with(Some("Turin=0,0,1,71;Genoa=0,0,30,0")).expect("a floor").dp_snp_min_tcb,
            TcbFloor::parse("Turin=0,0,1,71;Genoa=0,0,30,0")
        );
        for bad in ["0,0,1", "0,0,1,256", "x", "+0,0,1,71", "0,0,1,71,0,0", "Venice=0,0,1,71"] {
            match with(Some(bad)) {
                Err(ConfigError::Invalid(var, _)) => assert_eq!(var, "OCCAM_DP_SNP_MIN_TCB", "{bad}"),
                other => panic!("{bad}: {:?}", other.map(|c| c.dp_snp_min_tcb)),
            }
        }
    }

    #[test]
    fn test_parse_tee_type_invalid() {
        assert!(parse_tee_type("INVALID").is_err());
    }

    /// The composite types, as `image-init.sh` reads them in the same
    /// measured file: the canonical spelling and nothing else (B300-06). The
    /// CPU types keep their aliases; the GPU-alone types stay refused.
    #[test]
    fn the_composite_types_are_read_in_their_canonical_spelling_only() {
        assert_eq!(
            parse_tee_type("SEV_SNP_WITH_NVIDIA_GPU").expect("canonical"),
            TeeType::SevSnpWithNvidiaGpu
        );
        assert_eq!(
            parse_tee_type("TDX_WITH_NVIDIA_GPU").expect("canonical"),
            TeeType::TdxWithNvidiaGpu
        );
        for refused in [
            "sev_snp_with_nvidia_gpu",
            "tdx_with_nvidia_gpu",
            "SEV_SNP_WITH_GPU",
            "SEV_SNP_WITH_NVIDIA_GPU ",
            " TDX_WITH_NVIDIA_GPU",
            "SEV_SNP_WITH_NVIDIA_GPU,TDX",
            "NVIDIA_B300_CC",
            "NVIDIA_H100_CC",
            "AMD_MI300X",
        ] {
            assert!(parse_tee_type(refused).is_err(), "{refused:?} was accepted");
        }
        assert_eq!(parse_tee_type("SEV_SNP").expect("cpu"), TeeType::SevSnp);
        assert_eq!(parse_tee_type("sev-snp").expect("cpu alias"), TeeType::SevSnp);
        assert_eq!(parse_tee_type("tdx").expect("cpu alias"), TeeType::Tdx);
    }

    /// `OCCAM_GPU_COUNT` against the type, with the cases of
    /// `tools/test-image-init.sh`'s `gpu_config_case` (B300-06).
    #[test]
    fn the_gpu_count_follows_the_measured_profile() {
        let snp = Some(TeeType::SevSnpWithNvidiaGpu);
        let tdx = Some(TeeType::TdxWithNvidiaGpu);
        assert_eq!(gpu_count(snp, Some("2")).expect("two"), Some(2));
        assert_eq!(gpu_count(tdx, Some("8")).expect("eight"), Some(8));
        assert_eq!(gpu_count(snp, Some("1")).expect("one"), Some(1));
        assert_eq!(gpu_count(snp, Some("16")).expect("sixteen"), Some(16));
        for refused in [
            None,
            Some(""),
            Some("0"),
            Some("17"),
            Some("100"),
            Some("02"),
            Some("two"),
            Some(" 2"),
            Some("2 "),
            Some("+2"),
            Some("-2"),
            Some("256"),
            Some("$(echo 2)"),
        ] {
            assert!(gpu_count(snp, refused).is_err(), "{refused:?} was accepted under a composite");
        }
        assert!(gpu_count(Some(TeeType::SevSnp), Some("2")).is_err(), "a count on a CPU type");
        assert!(gpu_count(Some(TeeType::Tdx), Some("")).is_err(), "an empty count on a CPU type");
        assert!(gpu_count(None, Some("2")).is_err(), "a count with auto-detection");
        assert_eq!(gpu_count(Some(TeeType::Tdx), None).expect("no count"), None);
        assert_eq!(gpu_count(None, None).expect("no count"), None);
    }

    /// The bound is `image-init.sh`'s and the transport's: 16 admitted, 17
    /// refused, and the measured `/init` compares with the same number.
    #[test]
    fn the_count_bound_is_image_init_s_and_the_transport_s() {
        assert_eq!(usize::from(MAX_GPU_COUNT), occam_shared::gpu_evidence::MAX_EVIDENCES);
        let init = include_str!("../../../deployment/image/image-init.sh");
        assert!(init.contains(r#""$GPU_COUNT" -le 16"#), "image-init.sh's bound moved");
        let snp = Some(TeeType::SevSnpWithNvidiaGpu);
        assert_eq!(gpu_count(snp, Some("16")).expect("the bound"), Some(16));
        assert!(gpu_count(snp, Some("17")).is_err(), "one past the bound");
    }

    /// The composite type and its count read from the variables the builder
    /// writes and `/init` reads, by name, through the reader `from_env` uses
    /// (B300-06): until then no test reached the names, and one misspelt
    /// went unseen.
    #[test]
    fn the_variable_names_are_the_builder_s_and_image_init_s() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                pairs.iter().find(|(k, _)| *k == name).map(|(_, v)| (*v).to_owned())
            }
        };
        let read = tee_type_and_gpu_count(env(&[
            ("OCCAM_TEE_TYPE", "SEV_SNP_WITH_NVIDIA_GPU"),
            ("OCCAM_GPU_COUNT", "8"),
        ]))
        .expect("a composite with its count");
        assert_eq!(read, (Some(TeeType::SevSnpWithNvidiaGpu), Some(8)));
        let read = tee_type_and_gpu_count(env(&[
            ("OCCAM_TEE_TYPE", "TDX_WITH_NVIDIA_GPU"),
            ("OCCAM_GPU_COUNT", "1"),
        ]))
        .expect("a TDX composite with its count");
        assert_eq!(read, (Some(TeeType::TdxWithNvidiaGpu), Some(1)));
        assert!(
            tee_type_and_gpu_count(env(&[("OCCAM_TEE_TYPE", "SEV_SNP_WITH_NVIDIA_GPU")])).is_err(),
            "a composite without its count"
        );
        assert!(
            tee_type_and_gpu_count(env(&[("OCCAM_TEE_TYPE", "TDX"), ("OCCAM_GPU_COUNT", "2")]))
                .is_err(),
            "a count beside a CPU type"
        );
        assert_eq!(
            tee_type_and_gpu_count(env(&[("OCCAM_TEE_TYPE", "TDX")])).expect("a CPU type"),
            (Some(TeeType::Tdx), None)
        );
        assert_eq!(tee_type_and_gpu_count(env(&[])).expect("detection"), (None, None));

        let build = include_str!("../../../deployment/image/builder/build.py");
        let init = include_str!("../../../deployment/image/image-init.sh");
        let written = format!("f\"{TEE_TYPE_VAR}={{tee}}_WITH_NVIDIA_GPU\", f\"{GPU_COUNT_VAR}={{int(");
        assert!(build.contains(&written), "build.py no longer writes {written}");
        for read in [
            format!("cfg {TEE_TYPE_VAR})"),
            format!("'^{GPU_COUNT_VAR}='"),
            format!("cfg {GPU_COUNT_VAR})"),
        ] {
            assert!(init.contains(&read), "image-init.sh no longer reads {read}");
        }
    }

    // -- B300-16b: the weights key, set aside ------------------------------

    const COMPOSITES: [TeeType; 2] = [TeeType::SevSnpWithNvidiaGpu, TeeType::TdxWithNvidiaGpu];

    /// `OCCAM_SECRETS` as the builder writes it for a GPU image, read
    /// through `parse_secrets` then `defer_weights_key` under `tee`.
    fn deferred(tee: Option<TeeType>, raw: &str) -> Result<DeferredSecrets, ConfigError> {
        let (pairs, optional) = parse_secrets(raw)?;
        defer_weights_key(tee, pairs, &optional)
    }

    fn pair(name: &str, path: &str) -> (String, String) {
        (name.to_owned(), path.to_owned())
    }

    /// Under either composite type, the entry at the weights key's path is
    /// set aside, never claimed at start; the other secrets stay
    /// (B300-16b, AI-REL-02).
    #[test]
    fn the_weights_key_of_a_composite_image_is_deferred() {
        for tee in COMPOSITES {
            let (secrets, weights) = deferred(
                Some(tee),
                "abcdef012345-weights=/run/occam/secrets/weights,abcdef012345-db=/run/occam/secrets/db",
            )
            .expect("a GPU image's secrets");
            assert_eq!(secrets, [pair("abcdef012345-db", "/run/occam/secrets/db")], "{tee}");
            assert_eq!(
                weights,
                Some(pair("abcdef012345-weights", WEIGHTS_KEY_PATH)),
                "{tee}"
            );
        }
    }

    /// Under a CPU type, and with auto-detection, the same entry is an
    /// ordinary secret, claimed at start as before: a CPU image whose
    /// application secret is written there keeps its behaviour.
    #[test]
    fn the_same_entry_under_a_cpu_type_is_claimed_at_once() {
        let raw = "abcdef012345-weights=/run/occam/secrets/weights,abcdef012345-db=/run/occam/secrets/db";
        for tee in [Some(TeeType::SevSnp), Some(TeeType::Tdx), None] {
            let (secrets, weights) = deferred(tee, raw).expect("a CPU image's secrets");
            assert_eq!(weights, None, "{tee:?}");
            assert_eq!(
                secrets,
                [
                    pair("abcdef012345-weights", WEIGHTS_KEY_PATH),
                    pair("abcdef012345-db", "/run/occam/secrets/db"),
                ],
                "{tee:?}"
            );
        }
        let (secrets, weights) =
            deferred(Some(TeeType::SevSnp), "abcdef012345-model=/run/occam/secrets/weights")
                .expect("an application secret named model");
        assert_eq!((secrets.len(), weights), (1, None));
    }

    /// Under a composite type, an entry at the weights key's path that the
    /// builder never writes is refused: another name, two entries, one
    /// marked optional. An entry named `...-weights` elsewhere is an
    /// ordinary secret.
    #[test]
    fn an_incoherent_weights_entry_is_refused() {
        let tee = Some(TeeType::SevSnpWithNvidiaGpu);
        for refused in [
            "abcdef012345-db=/run/occam/secrets/weights",
            "-weights=/run/occam/secrets/weights",
            "a-weights=/run/occam/secrets/weights,b-weights=/run/occam/secrets/weights",
            "abcdef012345-weights?=/run/occam/secrets/weights",
        ] {
            assert!(deferred(tee, refused).is_err(), "{refused:?} was accepted");
        }
        let (secrets, weights) = deferred(
            tee,
            "abcdef012345-foo-weights=/run/occam/secrets/foo-weights",
        )
        .expect("a secret named -weights elsewhere");
        assert_eq!(weights, None);
        assert_eq!(
            secrets,
            [pair("abcdef012345-foo-weights", "/run/occam/secrets/foo-weights")]
        );
    }

    /// The variables of a GPU image's agent, as the builder writes them,
    /// under the TEE type `tee` and its count, if any.
    fn image_vars(tee: &'static str, count: Option<&'static str>) -> impl Fn(&str) -> Option<String> {
        move |name: &str| {
            let value = match name {
                "OCCAM_CP_ENDPOINT" => "https://cp.example",
                "OCCAM_REGION" => "eu-west-gra",
                "OCCAM_NODE_ID" => "node",
                "OCCAM_TEE_TYPE" => tee,
                "OCCAM_GPU_COUNT" => count?,
                "OCCAM_SECRETS" => concat!(
                    "abcdef012345-weights=/run/occam/secrets/weights,",
                    "abcdef012345-db=/run/occam/secrets/db,abcdef012345-tls?=/run/occam/secrets/tls",
                ),
                _ => return None,
            };
            Some(value.to_owned())
        }
    }

    /// The whole configuration read under either composite type sets the
    /// weights key aside: not among the secrets claimed at start, kept as
    /// `weights_secret`, the optional names unchanged (B300-16b, AI-REL-02).
    /// The wiring of `from_env`, which reads the environment through
    /// `from_vars`: until then only `defer_weights_key` was tested, and a
    /// configuration that never called it went unseen.
    #[test]
    fn the_configuration_of_a_composite_image_sets_the_weights_key_aside() {
        for tee in ["SEV_SNP_WITH_NVIDIA_GPU", "TDX_WITH_NVIDIA_GPU"] {
            let config = AgentConfig::from_vars(image_vars(tee, Some("8"))).expect("a GPU image's agent");
            assert_eq!(
                config.secrets,
                [
                    pair("abcdef012345-db", "/run/occam/secrets/db"),
                    pair("abcdef012345-tls", "/run/occam/secrets/tls"),
                ],
                "{tee}"
            );
            assert_eq!(config.weights_secret, Some(pair("abcdef012345-weights", WEIGHTS_KEY_PATH)), "{tee}");
            assert_eq!(config.optional_secrets, ["abcdef012345-tls"], "{tee}");
            assert_eq!(config.gpu_count, Some(8), "{tee}");
        }
    }

    /// The same variables under a CPU type: the entry is an ordinary
    /// secret, claimed at start, and no weights key is set aside.
    #[test]
    fn the_configuration_of_a_cpu_image_claims_the_entry_at_start() {
        for tee in ["SEV_SNP", "TDX"] {
            let config = AgentConfig::from_vars(image_vars(tee, None)).expect("a CPU image's agent");
            assert_eq!(config.weights_secret, None, "{tee}");
            assert_eq!(
                config.secrets,
                [
                    pair("abcdef012345-weights", WEIGHTS_KEY_PATH),
                    pair("abcdef012345-db", "/run/occam/secrets/db"),
                    pair("abcdef012345-tls", "/run/occam/secrets/tls"),
                ],
                "{tee}"
            );
        }
    }

    /// The path and the name are the builder's: its `WEIGHTS_KEY` and its
    /// `<image id>-weights`, and the `OCCAM_SECRETS` line its own test
    /// expects of a GPU image's agent.env, read here, sets the key aside.
    #[test]
    fn the_weights_key_is_the_builder_s() {
        let build = include_str!("../../../deployment/image/builder/build.py");
        let written = format!("WEIGHTS_KEY = \"{WEIGHTS_KEY_PATH}\"");
        assert!(build.contains(&written), "build.py no longer writes {written}");
        let named = format!("names[\"weights\"] = f\"{{image_id}}{WEIGHTS_KEY_SUFFIX}\"");
        assert!(build.contains(&named), "build.py no longer names {named}");

        let builder_test = include_str!("../../../deployment/image/builder/test_build_pure.py");
        let line = concat!(
            "\"OCCAM_SECRETS=abcdef012345-weights=/run/occam/secrets/weights,\"\n",
            "        \"abcdef012345-db=/run/occam/secrets/db,abcdef012345-tls?=/run/occam/secrets/tls\\n\")",
        );
        assert!(
            builder_test.replace("\r\n", "\n").contains(line),
            "the builder's test no longer expects that OCCAM_SECRETS line"
        );
        let raw = concat!(
            "abcdef012345-weights=/run/occam/secrets/weights,",
            "abcdef012345-db=/run/occam/secrets/db,abcdef012345-tls?=/run/occam/secrets/tls",
        );
        for tee in COMPOSITES {
            let (secrets, weights) = deferred(Some(tee), raw).expect("the builder's line");
            assert_eq!(weights, Some(pair("abcdef012345-weights", WEIGHTS_KEY_PATH)), "{tee}");
            assert_eq!(
                secrets,
                [
                    pair("abcdef012345-db", "/run/occam/secrets/db"),
                    pair("abcdef012345-tls", "/run/occam/secrets/tls"),
                ],
                "{tee}"
            );
        }
    }

    /// The pod socket's variables (K8S-6): unset or empty read as off, the
    /// allowlist defaulting to the NRI plugin's path.
    #[test]
    fn the_pod_socket_variables() {
        let read = |pairs: &'static [(&'static str, &'static str)]| {
            AgentConfig::from_vars(move |name: &str| {
                let base = [("OCCAM_CP_ENDPOINT", "http://127.0.0.1:9"), ("OCCAM_REGION", "eu-west-gra"), ("OCCAM_NODE_ID", "n")];
                base.iter()
                    .chain(pairs.iter())
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| (*v).to_owned())
            })
            .expect("a configuration")
        };
        let off = read(&[]);
        assert_eq!((off.pod_socket, off.pod_cri_reader, off.pod_join_file), (None, None, None));
        assert_eq!(off.pod_allowlist, crate::pod_identity::DEFAULT_ALLOWLIST_PATH);
        let empty = read(&[("OCCAM_POD_SOCKET", " "), ("OCCAM_POD_CRI_READER", ""), ("OCCAM_POD_JOIN", ""), ("OCCAM_POD_ALLOWLIST", "")]);
        assert_eq!((empty.pod_socket, empty.pod_cri_reader, empty.pod_join_file), (None, None, None));
        assert_eq!(empty.pod_allowlist, crate::pod_identity::DEFAULT_ALLOWLIST_PATH);
        let on = read(&[
            ("OCCAM_POD_SOCKET", "/run/occam-pod/pod.sock"),
            ("OCCAM_POD_CRI_READER", "/run/occam-cri/cri.sock"),
            ("OCCAM_POD_JOIN", "/run/occam/secrets/k8s-join"),
            ("OCCAM_POD_ALLOWLIST", "/etc/occam/other.json"),
        ]);
        assert_eq!(on.pod_socket.as_deref(), Some("/run/occam-pod/pod.sock"));
        assert_eq!(on.pod_cri_reader.as_deref(), Some("/run/occam-cri/cri.sock"));
        assert_eq!(on.pod_join_file.as_deref(), Some("/run/occam/secrets/k8s-join"));
        assert_eq!(on.pod_join_pin_file, None, "K8S-2: no pin named, none read");
        let pinned = read(&[("OCCAM_POD_JOIN_PIN", "/run/occam/k8s-join/cluster-ca.pem")]);
        assert_eq!(pinned.pod_join_pin_file.as_deref(), Some("/run/occam/k8s-join/cluster-ca.pem"));
        assert_eq!(read(&[("OCCAM_POD_JOIN_PIN", " ")]).pod_join_pin_file, None);
        assert_eq!(on.pod_allowlist, "/etc/occam/other.json");
        // K8S-5b: a node that pins a tenant policy key judges a pod by the
        // agent's decision, where the NRI plugin reads it (source.DefaultDir);
        // an empty pin is no pin, as `k8s_policy::config_from` reads it.
        assert_eq!(on.pod_decision_dir, None);
        assert_eq!(read(&[(crate::k8s_policy::SIGNER_ENV, "")]).pod_decision_dir, None);
        let pinned = read(&[(crate::k8s_policy::SIGNER_ENV, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]);
        assert_eq!(pinned.pod_decision_dir.as_deref(), Some("/run/occam/k8s-policy"));
        assert!(
            include_str!("../../occam-nri/internal/source/source.go")
                .contains(&format!("const DefaultDir = {:?}", pinned.pod_decision_dir.as_deref().unwrap_or_default())),
            "the pod identity and the NRI plugin read one decision directory"
        );
    }

    /// The CSI socket's variables (K8S-7): unset or empty read as off.
    #[test]
    fn the_csi_socket_variables_are_read() {
        let read = |pairs: &'static [(&'static str, &'static str)]| {
            AgentConfig::from_vars(move |name: &str| {
                let base = [("OCCAM_CP_ENDPOINT", "http://127.0.0.1:9"), ("OCCAM_REGION", "eu-west-gra"), ("OCCAM_NODE_ID", "n")];
                base.iter()
                    .chain(pairs.iter())
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| (*v).to_owned())
            })
            .expect("a configuration")
        };
        let off = read(&[]);
        assert_eq!((off.csi_socket, off.csi_socket_group), (None, None));
        let empty = read(&[("OCCAM_CSI_SOCKET", " "), ("OCCAM_CSI_SOCKET_GROUP", "")]);
        assert_eq!((empty.csi_socket, empty.csi_socket_group), (None, None));
        let on = read(&[("OCCAM_CSI_SOCKET", "/run/occam-csi/agent.sock"), ("OCCAM_CSI_SOCKET_GROUP", "occam-csi")]);
        assert_eq!(on.csi_socket.as_deref(), Some("/run/occam-csi/agent.sock"));
        assert_eq!(on.csi_socket_group.as_deref(), Some("occam-csi"));
    }

    // ---- K8S-2 (2026-10-20): the secrets claimed again ----------------

    const JOIN: &str = "/run/occam/secrets/k8s-join";
    const NET: &str = "/run/occam/secrets/k8s-net";
    const NODE_SECRETS: &str = "abcdef012345-db=/run/occam/secrets/db,\
        abcdef012345-k8s-join=/run/occam/secrets/k8s-join,abcdef012345-k8s-net=/run/occam/secrets/k8s-net";

    /// A node's agent configuration, read as `from_env` reads it, `extra`
    /// before the base.
    fn node_config(extra: &'static [(&'static str, &'static str)]) -> Result<AgentConfig, ConfigError> {
        AgentConfig::from_vars(move |name: &str| {
            let base = [
                ("OCCAM_CP_ENDPOINT", "http://127.0.0.1:9"),
                ("OCCAM_REGION", "eu-west-gra"),
                ("OCCAM_NODE_ID", "n"),
                ("OCCAM_SECRETS", NODE_SECRETS),
            ];
            extra.iter().chain(base.iter()).find(|(k, _)| *k == name).map(|(_, v)| (*v).to_owned())
        })
    }

    fn invalid(r: Result<AgentConfig, ConfigError>) -> (&'static str, &'static str) {
        match r {
            Err(ConfigError::Invalid(var, why)) => (var, why),
            other => panic!("not refused: {other:?}"),
        }
    }

    /// The refreshed secrets are the pairs of `OCCAM_SECRETS` whose path
    /// `OCCAM_REFRESH_SECRETS` names, in `OCCAM_SECRETS`' order, matched by
    /// path, never by name; none when it is unset or empty.
    #[test]
    fn refresh_secrets_are_the_pairs_their_paths_name() {
        let config = node_config(&[("OCCAM_REFRESH_SECRETS", " /run/occam/secrets/k8s-net , /run/occam/secrets/k8s-join")])
            .expect("a node's configuration");
        assert_eq!(
            config.refresh_secrets,
            vec![
                ("abcdef012345-k8s-join".to_owned(), JOIN.to_owned()),
                ("abcdef012345-k8s-net".to_owned(), NET.to_owned()),
            ]
        );
        assert_eq!(config.secrets.len(), 3, "the claim at start is unchanged");
        assert_eq!(config.secret_refresh_secs, DEFAULT_SECRET_REFRESH_SECS);
        { let left = &node_config(&[]).expect("unset").refresh_secrets; assert!(left.is_empty(), "not empty: {left:?}"); }
        { let left = &node_config(&[("OCCAM_REFRESH_SECRETS", " ")]).expect("empty").refresh_secrets; assert!(left.is_empty(), "not empty: {left:?}"); }
        // A name is not a path.
        assert_eq!(invalid(node_config(&[("OCCAM_REFRESH_SECRETS", "abcdef012345-k8s-join")])).0, "OCCAM_REFRESH_SECRETS");
    }

    /// A path no entry writes, a relative path and a path named twice are
    /// refused, each with its own reason.
    #[test]
    fn a_refresh_path_no_secret_writes_is_refused() {
        assert_eq!(
            invalid(node_config(&[("OCCAM_REFRESH_SECRETS", "/run/occam/secrets/other")])),
            ("OCCAM_REFRESH_SECRETS", "a path no entry of OCCAM_SECRETS writes")
        );
        assert_eq!(
            invalid(node_config(&[("OCCAM_REFRESH_SECRETS", "run/occam/secrets/k8s-join")])),
            ("OCCAM_REFRESH_SECRETS", "each path must be absolute")
        );
        assert_eq!(
            invalid(node_config(&[("OCCAM_REFRESH_SECRETS", "/run/occam/secrets/k8s-join,/run/occam/secrets/k8s-join")])),
            ("OCCAM_REFRESH_SECRETS", "a path is named twice")
        );
    }

    /// The weights key is never refreshed: neither the entry a composite
    /// type sets aside, nor an entry at its path under a CPU type, where it
    /// stays among the secrets claimed at start.
    #[test]
    fn the_weights_key_is_never_refreshed() {
        let why = "the weights key is claimed once, after the GPUs' ready state, never again";
        let composite = node_config(&[
            ("OCCAM_TEE_TYPE", "SEV_SNP_WITH_NVIDIA_GPU"),
            ("OCCAM_GPU_COUNT", "2"),
            ("OCCAM_SECRETS", "abcdef012345-weights=/run/occam/secrets/weights"),
            ("OCCAM_REFRESH_SECRETS", "/run/occam/secrets/weights"),
        ]);
        assert_eq!(invalid(composite), ("OCCAM_REFRESH_SECRETS", why));
        let cpu = node_config(&[
            ("OCCAM_SECRETS", "abcdef012345-weights=/run/occam/secrets/weights"),
            ("OCCAM_REFRESH_SECRETS", "/run/occam/secrets/weights"),
        ]);
        assert_eq!(invalid(cpu), ("OCCAM_REFRESH_SECRETS", why));
        let set_aside = ("abcdef012345-weights".to_owned(), "/run/elsewhere/weights".to_owned());
        let pairs = vec![("abcdef012345-weights".to_owned(), "/run/elsewhere/weights".to_owned())];
        assert!(matches!(
            refresh_from(&pairs, Some(&set_aside), Some("/run/elsewhere/weights"), None),
            Err(ConfigError::Invalid("OCCAM_REFRESH_SECRETS", w)) if w == why
        ));
    }

    /// The interval: 3600 s by default, 300 to 86400 s, in decimal.
    #[test]
    fn the_refresh_interval_is_bounded() {
        let secs = |v: &str| refresh_from(&[], None, None, Some(v)).map(|(_, s)| s);
        assert_eq!(refresh_from(&[], None, None, None).map(|(_, s)| s).ok(), Some(3600));
        assert_eq!(secs("300").ok(), Some(300));
        assert_eq!(secs("86400").ok(), Some(86_400));
        for bad in ["299", "86401", "0", "abc", "+600", "-1", "6e2"] {
            assert!(
                matches!(secs(bad), Err(ConfigError::Invalid("OCCAM_SECRET_REFRESH_SECS", _))),
                "{bad} admitted"
            );
        }
        assert_eq!((MIN_SECRET_REFRESH_SECS, MAX_SECRET_REFRESH_SECS), (300, 86_400));
    }
}
