//! Types fondamentaux oCCAM - TEE, enclaves, policies, GPU.

use serde::{Deserialize, Serialize};
use std::fmt;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

// =============================================================================
// TEE Types
// =============================================================================

/// The system tenant, one per region.
///
/// The owner of the audit entries that concern no tenant: an administrator's
/// session, the air-gap switch, a regional key rotated, and since 2026-10-05
/// an enrolment refused on a credential id no row names. Declared here, not
/// in api-gw alone, so enrollment-svc files its entries under the same id.
pub const SYSTEM_TENANT_ID: Uuid = Uuid::from_u128(1);

/// Type de Trusted Execution Environment supporte par oCCAM.
///
/// Intel SGX was removed on 2026-10-02 (the user's decision): there is no
/// `Sgx` variant, so a stored or submitted `"SGX"` is an unknown TEE type and
/// is refused where it is read (`policy_rules::parse_tee_type`). Its verifier
/// was never run against an SGX quote.
///
/// `NVIDIA_H100_CC`, `NVIDIA_H200_CC`, `NVIDIA_B100_CC` and `NVIDIA_B200_CC`
/// were removed the same way by lot B300-07/08 (the user's decision of
/// 2026-10-13, extending Q-17): a stored or submitted value of one of them is
/// an unknown TEE type, refused where it is read. Six values stay: `SEV_SNP`
/// and `TDX`, verified; the two composites, admitted with GPU evidence
/// NVIDIA's NRAS verified (B300-13); and `NVIDIA_B300_CC` and `AMD_MI300X`,
/// which the service refuses (`tee_type_refusal`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TeeType {
    /// AMD Secure Encrypted Virtualization - Secure Nested Paging
    SevSnp,
    /// Intel Trust Domain Extensions
    Tdx,
    /// NVIDIA B300 Confidential Computing (Blackwell)
    NvidiaB300Cc,
    /// AMD MI300X (attestation via SEV-SNP VM)
    AmdMi300x,
    /// SEV-SNP CPU + NVIDIA GPU co-attestation
    SevSnpWithNvidiaGpu,
    /// TDX CPU + NVIDIA GPU co-attestation
    TdxWithNvidiaGpu,
}

impl fmt::Display for TeeType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SevSnp => write!(f, "SEV_SNP"),
            Self::Tdx => write!(f, "TDX"),
            Self::NvidiaB300Cc => write!(f, "NVIDIA_B300_CC"),
            Self::AmdMi300x => write!(f, "AMD_MI300X"),
            Self::SevSnpWithNvidiaGpu => write!(f, "SEV_SNP_WITH_NVIDIA_GPU"),
            Self::TdxWithNvidiaGpu => write!(f, "TDX_WITH_NVIDIA_GPU"),
        }
    }
}

impl TeeType {
    /// Retourne `true` si ce TEE type inclut un GPU.
    #[must_use]
    pub const fn has_gpu(&self) -> bool {
        matches!(
            self,
            Self::NvidiaB300Cc | Self::SevSnpWithNvidiaGpu | Self::TdxWithNvidiaGpu
        )
    }

    /// Retourne `true` si ce TEE type est un CPU TEE pur.
    #[must_use]
    pub const fn is_cpu_only(&self) -> bool {
        matches!(self, Self::SevSnp | Self::Tdx)
    }

    /// A GPU alone, with no CPU TEE around it: its report commits to no
    /// nonce this service chose (the GPU verifier reads no `user_data`), so a
    /// verdict on it is bound to nothing and replays for ever. Verified only
    /// inside a co-attestation (`SEV_SNP_WITH_NVIDIA_GPU`,
    /// `TDX_WITH_NVIDIA_GPU`), where the CPU report carries the binding
    /// (audit H7, 2026-10-03). One type since lot B300-07/08, which removed
    /// the other four.
    #[must_use]
    pub const fn is_gpu_only(&self) -> bool {
        matches!(self, Self::NvidiaB300Cc)
    }

    /// The CPU TEE whose quote attests this type (B300-13, 2026-10-14):
    /// `SEV_SNP` for `SEV_SNP` and `SEV_SNP_WITH_NVIDIA_GPU`, `TDX` for `TDX`
    /// and `TDX_WITH_NVIDIA_GPU`, `None` for every other type, none of which
    /// is attested by a CPU quote this service verifies.
    ///
    /// The one mapping from a composite to its CPU half: enrollment-svc asks
    /// `/verify` for it (a composite node enrols on its CPU quote, AI-EVD-04
    /// and AI-EVD-05), and verifier-svc verifies a composite's quote with
    /// the verifier it names. One arm per variant, no wildcard: a type added
    /// stops this crate compiling until someone says what attests it.
    #[must_use]
    pub const fn cpu_tee(self) -> Option<Self> {
        match self {
            Self::SevSnp | Self::SevSnpWithNvidiaGpu => Some(Self::SevSnp),
            Self::Tdx | Self::TdxWithNvidiaGpu => Some(Self::Tdx),
            Self::NvidiaB300Cc | Self::AmdMi300x => None,
        }
    }
}

/// The TEE types this service lists as verified.
///
/// Their evidence is verified against a pinned manufacturer root. The
/// discovery document's `tee_types_verified` is read from here (AI-VER-11,
/// lot B300-09), where it was a literal. A composite type joins this list only on an observation
/// log of a composite result produced on hardware (AI-ENG-11, lot B300-17);
/// until then the two composites are under `tee_types_gpu_not_observed`
/// (`gpu_evidence::COMPOSITES`) and every other type under
/// `tee_types_refused` (`tee_type_refusal::REFUSED`). A test holds each type
/// to exactly one of the three lists.
pub const TEE_TYPES_VERIFIED: [TeeType; 2] = [TeeType::SevSnp, TeeType::Tdx];

// =============================================================================
// Enclave Status - machine a etats
// =============================================================================

/// Statut d'une enclave dans le cycle de vie attestation.
///
/// ```text
/// ENROLLED ──(attestation OK)──> VERIFIED ──(heartbeat perdu)──> STALE
///    ^                               |                               |
///    └──────(re-attest OK)───────────┘        (grace period)         |
///                                                                    v
///                                      ADMIN / TCB advisory ──> REVOKED (terminal)
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EnclaveStatus {
    /// Agent enregistre, premiere attestation en attente.
    Enrolled,
    /// Attestation validee, enclave active.
    Verified,
    /// Heartbeat perdu, grace period active.
    Stale,
    /// Revoquee - etat terminal.
    Revoked,
}

impl fmt::Display for EnclaveStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Enrolled => write!(f, "enrolled"),
            Self::Verified => write!(f, "verified"),
            Self::Stale => write!(f, "stale"),
            Self::Revoked => write!(f, "revoked"),
        }
    }
}

// =============================================================================
// TCB Status
// =============================================================================

/// Statut du Trusted Computing Base apres verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TcbStatus {
    /// TCB a jour - toutes les versions OK.
    UpToDate,
    /// Mise a jour logicielle recommandee mais pas critique.
    SwHardeningNeeded,
    /// Mise a jour de configuration necessaire.
    ConfigurationNeeded,
    /// SW hardening + configuration necessaire.
    ConfigurationAndSwHardeningNeeded,
    /// TCB obsolete - mise a jour requise.
    OutOfDate,
    /// TCB revoque - enclave compromise.
    Revoked,
    /// Statut inconnu - le fabricant en publie un et nous ne l'avons pas
    /// obtenu (PCS injoignable, cle absente, reponse illisible).
    ///
    /// C'est une PANNE, pas un etat du materiel, et aucune politique autre
    /// que `Permissive` ne l'accepte.
    Unknown,
    /// Le fabricant ne publie aucun statut TCB pour cette plateforme.
    ///
    /// AMD n'a pas d'equivalent du `/tcb?fmspc=` d'Intel : un VCEK est emis
    /// pour un TCB donne, ce qui n'affirme pas que ce TCB soit a jour. Il n'y
    /// a donc rien a recuperer, et `Unknown` disait le contraire.
    ///
    /// La confusion coutait cher et a ete mesuree le 2026-09-20 : une enclave
    /// SEV-SNP reelle, verifiee jusqu'a la racine AMD, refusee par la
    /// politique `standard` livree dans `tpl-sev-snp` avec le motif
    /// "TCB status not acceptable per policy". Aucune attestation SEV-SNP ne
    /// pouvait passer une politique autre que `permissive` - sur le seul
    /// chemin materiel qui fonctionne.
    ///
    /// Ce qui contraint reellement une plateforme SNP est ailleurs et reste
    /// applique : `reported_tcb <= current_tcb`, et le plancher operateur
    /// `OCCAM_SNP_MIN_TCB` contre le `committed_tcb`.
    NotPublished,
}

impl fmt::Display for TcbStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UpToDate => write!(f, "UpToDate"),
            Self::SwHardeningNeeded => write!(f, "SWHardeningNeeded"),
            Self::ConfigurationNeeded => write!(f, "ConfigurationNeeded"),
            Self::ConfigurationAndSwHardeningNeeded => {
                write!(f, "ConfigurationAndSWHardeningNeeded")
            }
            Self::OutOfDate => write!(f, "OutOfDate"),
            Self::Revoked => write!(f, "Revoked"),
            Self::Unknown => write!(f, "Unknown"),
            Self::NotPublished => write!(f, "NotPublished"),
        }
    }
}

/// Politique TCB - niveau de tolerance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TcbPolicy {
    /// Seul `UpToDate` accepte.
    Strict,
    /// `UpToDate` + `SwHardeningNeeded` acceptes.
    Standard,
    /// Notification uniquement (dev/staging).
    Permissive,
}

impl TcbPolicy {
    /// Verifie si un statut TCB est acceptable selon cette politique.
    #[must_use]
    pub const fn accepts(&self, status: TcbStatus) -> bool {
        match self {
            // `NotPublished` est refuse ici, et c'est deliberе.
            //
            // `Strict` veut dire "le TCB doit etre prouve a jour". Sur une
            // plateforme dont le fabricant ne publie aucun statut, cette
            // preuve n'existe pas, et la reponse vraie a la demande est un
            // refus. Un operateur qui coche `strict` sur AMD doit apprendre
            // qu'il demande l'impossible.
            //
            // Ce n'est PAS le piege `SINGLE_SOCKET` : celui-la etait le
            // defaut, donc il rejetait tout le monde en silence. `Strict` est
            // un choix explicite.
            Self::Strict => matches!(status, TcbStatus::UpToDate),
            // `NotPublished` passe ici, et c'est ce qui rend SEV-SNP
            // utilisable sous la politique par defaut.
            //
            // Il ne s'agit pas d'un assouplissement : il n'y a rien a
            // assouplir, aucun statut n'existe pour cette plateforme. Ce qui
            // la contraint est le plancher `OCCAM_SNP_MIN_TCB` et la
            // comparaison reported/current dans `snp_verifier`, tous deux
            // inchanges. `Unknown` reste refuse, parce qu'il signale une
            // panne de recuperation et non une absence de source.
            Self::Standard => matches!(
                status,
                TcbStatus::UpToDate | TcbStatus::SwHardeningNeeded | TcbStatus::NotPublished
            ),
            Self::Permissive => !matches!(status, TcbStatus::Revoked),
        }
    }
}

// =============================================================================
// GPU Types
// =============================================================================

/// A GPU model a policy may list (`gpu_allowed_models`).
///
/// `B300` alone since lot B300-07/08 (the user's decision of 2026-10-13,
/// C-71): H100, H200, B100, B200 and MI300X were removed, so a stored or
/// submitted value naming one is refused where it is read
/// (`policy_rules::gpu_policy_of`), never dropped (C-24): a policy that lost
/// an entry of its list would admit more than its author wrote. No mapping
/// from the `hwmodel` NVIDIA's evidence carries to this enum exists before a
/// real B300 report is read (C-58, B300-13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GpuModel {
    /// NVIDIA B300 (Blackwell)
    B300,
}

impl fmt::Display for GpuModel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::B300 => write!(f, "B300"),
        }
    }
}

/// Mode d'isolation GPU.
///
/// MIG was removed by lot B300-07/08 (D3, AI-GPU-06): NVIDIA Secure AI does
/// not support it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum GpuIsolationMode {
    /// GPU entier dedie a un seul tenant.
    Dedicated,
    /// Cluster multi-GPU pour un seul workload.
    MultiGpu {
        /// Nombre de GPU dans le cluster.
        count: u8,
        /// Identifiants opaques des GPU.
        gpu_ids: Vec<String>,
    },
}

/// Genre d'isolation GPU, sans le detail d'execution.
///
/// Une policy autorise un genre, jamais un detail choisi par la plateforme
/// au demarrage. Tant que `GpuPolicySpec` portait des `GpuIsolationMode`
/// entiers, l'appelant devait inventer ce detail, que le store jetait - et la
/// colonne `gpu_isolation_modes TEXT[]` ne peut de toute facon porter que ce
/// genre-la.
///
/// Two kinds since lot B300-07/08, which removed MIG (D3, AI-GPU-06,
/// AI-POL-07): a stored or submitted `mig` is an unknown kind, refused on
/// write and on read. The kind of an attested set is its count
/// ([`GpuIsolationKind::of_count`]): one GPU is `dedicated`, two or more
/// `multi_gpu`.
///
/// Les chaines sont celles sous lesquelles `GpuIsolationMode` se serialise
/// deja (`tag = "mode"`, `rename_all = "snake_case"`), donc la colonne, le
/// JSON d'une policy et le JSON d'un report nomment un mode de la meme
/// facon : la regle « une seule fonction » appliquee a un nom.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GpuIsolationKind {
    /// GPU entier dedie a un seul tenant.
    Dedicated,
    /// Cluster multi-GPU, quel que soit le nombre de GPU.
    MultiGpu,
}

impl GpuIsolationKind {
    /// Le genre d'un mode observe.
    #[must_use]
    pub const fn of(mode: &GpuIsolationMode) -> Self {
        match mode {
            GpuIsolationMode::Dedicated => Self::Dedicated,
            GpuIsolationMode::MultiGpu { .. } => Self::MultiGpu,
        }
    }

    /// The kind of a set of `count` attested GPUs: one is `dedicated`, two or
    /// more `multi_gpu`, none has no kind (lot B300-07/08). The honest
    /// reading once MIG is gone: the evidence says how many GPUs an enclave
    /// holds, not how a platform partitioned them.
    #[must_use]
    pub const fn of_count(count: usize) -> Option<Self> {
        match count {
            0 => None,
            1 => Some(Self::Dedicated),
            _ => Some(Self::MultiGpu),
        }
    }

    /// La forme stockee et serialisee - il n'y en a qu'une.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dedicated => "dedicated",
            Self::MultiGpu => "multi_gpu",
        }
    }

    /// Relit une forme stockee, ou rend `None`.
    ///
    /// Tolerante a la casse et aux separateurs, parce que les lignes
    /// ecrites avant le 2026-09-13 portent `Dedicated` et `MultiGpu` : ce
    /// sont les memes genres, pas des genres inconnus. `MIG`, `mig`, en toute
    /// casse, rend `None` depuis le lot B300-07/08 (D3).
    ///
    /// Une valeur reellement inconnue rend `None` et le lecteur la refuse,
    /// plutot que de l'ignorer : une entree illisible silencieusement
    /// ecartee rend la policy **plus permissive** que ce qui y est ecrit.
    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        let normalised: String = s
            .chars()
            .filter(|c| !matches!(c, '_' | '-' | ' '))
            .flat_map(char::to_lowercase)
            .collect();
        match normalised.as_str() {
            "dedicated" => Some(Self::Dedicated),
            "multigpu" => Some(Self::MultiGpu),
            _ => None,
        }
    }
}

impl fmt::Display for GpuIsolationKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for GpuIsolationKind {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for GpuIsolationKind {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse_str(&raw)
            .ok_or_else(|| serde::de::Error::custom(format!("unknown GPU isolation mode: {raw}")))
    }
}

// =============================================================================
// Enclave & Enrollment
// =============================================================================

/// Requete d'enrollment d'un agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollRequest {
    /// Quote TEE de l'agent (auto-attestation).
    pub quote: Vec<u8>,
    /// Identifiant du tenant (optionnel - auto-provisionne par le CP si absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<Uuid>,
    /// Identifiant du noeud K8s.
    pub node_id: String,
    /// Type de TEE detecte.
    pub tee_type: TeeType,
    /// Certificate Signing Request (DER).
    pub csr: Vec<u8>,
    /// Uncompressed SEC1 P-256 point a released secret is wrapped to.
    ///
    /// Optional: an agent that registers none receives secrets in the clear
    /// over TLS, as every agent did before 2026-09-08.
    ///
    /// SECURITY: this key is covered by the enrolment binding - see
    /// [`crate::enrolment_binding`] - so an attacker who alters the request
    /// to substitute their own key makes the quote stop matching. Without
    /// that, wrapping would only prove the secret reached whoever registered
    /// the key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption_pubkey: Option<Vec<u8>>,
    /// The enclave's X-Wing public key (1216 bytes), registered beside the
    /// P-256 point since 2026-10-24 (lot PQ-2): a release wraps to it with
    /// [`crate::secret_wrap`] v2, never v1 then.
    ///
    /// SECURITY: covered with the P-256 key by the enrolment binding v3
    /// ([`crate::enrolment_binding::enrolment_binding_v3`]), each key
    /// length-prefixed. Absent for an agent of before, whose binding stays v2.
    /// Requires `encryption_pubkey`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption_pubkey_xwing: Option<Vec<u8>>,
    /// The enclave's MLKEM1024-P384 public key (1665 bytes), registered
    /// beside the P-256 and X-Wing keys since 2026-12-02 (lot PQ-4-KEM, the
    /// user's decision "ML-KEM-1024 instead of 768"): a release wraps to it
    /// with [`crate::secret_wrap`] v3, never v2 or v1 then.
    ///
    /// SECURITY: covered with the other keys by the enrolment binding v4
    /// ([`crate::enrolment_binding::enrolment_binding_v4`]), each key
    /// length-prefixed. Absent for an agent of before, whose binding stays v3
    /// or v2. Requires `encryption_pubkey`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption_pubkey_mlkem1024p384: Option<Vec<u8>>,
    /// Bootstrap token signe HMAC-SHA256 - requis pour l'auto-provisioning.
    ///
    /// Format : "<payload_b64url>.<sig_hex>" ou le payload encode au moins
    /// l'expiration. Verifie cote serveur avec la cle d'env
    /// `OCCAM_BOOTSTRAP_HMAC_KEY`. Absent en cas de tenant explicite.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap_token: Option<String>,
    /// The 32 bytes `POST /v1/enroll/nonce` returned, which the quote commits
    /// to through [`crate::enrolment_binding::enrolment_user_data_v2`].
    ///
    /// `Option` so that an agent older than 2026-09-29, which does not send
    /// it, is refused with a message saying why (400) rather than with a
    /// deserialisation error: enrollment-svc requires it since that day, and
    /// spends it once the quote has verified. See [`crate::enrolment_nonce`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrolment_nonce: Option<Vec<u8>>,
    /// The tenant's enrolment credential, proved (2026-10-05): its id and the
    /// agent's signature over
    /// [`crate::enrolment_credential::authorization_input`] of the binding v2
    /// the quote commits to. The tenant of the enrolment is the credential's,
    /// never a header's.
    ///
    /// `Option`, with `serde(default)`, so that an agent older than this
    /// field is judged by its tenant's setting (`enrolment_credential_required`)
    /// with a reason (403 `OCCAM_ERR_018`), never refused by deserialisation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrolment_authorization: Option<EnrolmentAuthorization>,
    /// The recovery of an admitted node whose certificate expired
    /// (R-AGENTRECOVER, 2026-12-21, [`crate::enrolment_recovery`]): its last
    /// certificate and the proof of its key over the binding the quote
    /// commits to, on `POST /v1/enroll` instead of a credential. Never with
    /// `enrolment_authorization` or `bootstrap_token` (400).
    ///
    /// `Option`, with `serde(default)`, so that every request of before reads
    /// as it did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrolment_recovery: Option<EnrolmentRecovery>,
}

/// A recovery presented (R-AGENTRECOVER, 2026-12-21): the certificate and the
/// proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrolmentRecovery {
    /// The agent's last certificate, DER, as this control plane issued it -
    /// a JSON array of integers like every byte field of the enrolment API.
    pub certificate: Vec<u8>,
    /// ECDSA P-256 / SHA-256 with that certificate's key, DER, over
    /// `enrolment_recovery::recovery_input(serial, enrolment_binding_for(nonce,
    /// csr, encryption keys...))`.
    pub signature: Vec<u8>,
}

/// An enrolment credential proved: which one, and the proof of possession.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrolmentAuthorization {
    /// The credential's id, as the tenant registered it.
    pub credential_id: Uuid,
    /// ECDSA P-256 / SHA-256 over `authorization_input(credential_id,
    /// enrolment_binding_v2(nonce, csr, encryption_pubkey))`, DER - a JSON
    /// array of integers like every byte field of the enrolment API.
    pub signature: Vec<u8>,
}

/// Reponse de `POST /enroll/nonce` (enrollment-svc), relayee telle quelle par
/// `POST /v1/enroll/nonce` (api-gw). One type for the service that writes it
/// and the agent that reads it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollNonceResponse {
    /// The nonce, 32 bytes - a JSON array of integers, like every byte field
    /// of the enrolment API. Send it back as `EnrollRequest.enrolment_nonce`.
    pub nonce: Vec<u8>,
    /// Seconds it stays usable: [`crate::enrolment_nonce::TTL_SECS`].
    pub expires_in: u64,
}

/// Reponse d'enrollment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollResponse {
    /// Identifiant unique de l'enclave.
    pub enclave_id: Uuid,
    /// Identifiant du tenant assigne (utile quand auto-provisionne).
    pub tenant_id: Uuid,
    /// Certificat X.509 signe (DER).
    pub certificate: Vec<u8>,
    /// Chaine CA a faire confiance, en **PEM**: CA du tenant puis racine.
    ///
    /// Ce champ a ete documente "(DER)" jusqu'au 2026-09-15 alors que
    /// `PkiManager::ca_chain_pem` y a toujours ecrit un bundle PEM. L'agent a
    /// suivi la documentation, appele `reqwest::Certificate::from_der`
    /// dessus, et echoue a construire son client mTLS. Du DER ne peut pas
    /// porter deux certificats: le PEM est le bon format ici, c'est la
    /// description qui etait fausse.
    ///
    /// Depuis le 2026-10-06 (rotation d'AC de tenant), c'est la chaine de
    /// l'AC qui a signe CE certificat, prise avec la signature
    /// (`IssuedCertificate::ca_chain_pem` d'enrollment-svc), et non plus
    /// celle de l'AC vivante relue apres coup.
    pub ca_cert: Vec<u8>,
    /// Duree de vie du certificat en secondes.
    pub cert_ttl: u32,
}

/// Corps de `POST /api/v1/policies/{id}/evaluate`.
///
/// Type de transport distinct de `VerificationResult`, dont le doc-comment
/// interdit la serialisation parce qu'il porte des mesures sensibles. Les
/// mesures voyagent donc en hexadecimal, explicitement, et `policy-engine`
/// les reconvertit - plutot que de deriver `Serialize` sur une structure qui
/// dit ne jamais devoir sortir.
///
/// The GPUs of a composite attestation travel in `gpus` since lot B300-13b
/// (2026-10-20): the verifier's appraisal of each GPU, projected by
/// `GpuAppraisal::policy_facts`, so that a policy's GPU part judges the GPUs
/// the verifier accepted. Until then the request carried no GPU, and
/// policy-engine judged an empty list: `gpu_required` refused every
/// composite, eight GPUs verified included, and no other GPU constraint ever
/// applied. Built and tested in WSL; not built on the server, not deployed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyEvaluationRequest {
    /// Type de TEE verifie.
    pub tee_type: TeeType,
    /// The measurement (SEV-SNP `MEASUREMENT`, TDX `MRTD`, a GPU's SHA-256)
    /// in hex, at its full length: 96 characters for SEV-SNP and TDX since
    /// 2026-09-28, 64 for a 32-byte value ([`crate::Measurement::from_hex`]
    /// reads both).
    pub mrenclave_hex: String,
    /// The signer (MRSIGNER, SEV-SNP `ID_KEY_DIGEST`, TDX `MROWNER`) in hex,
    /// 64 or 96 characters, as for `mrenclave_hex`.
    pub mrsigner_hex: String,
    /// ISV SVN.
    pub isvsvn: u16,
    /// Statut TCB issu de la verification.
    pub tcb_status: TcbStatus,
    /// The GPUs the verifier accepted, one fact per GPU in the order sent
    /// (lot B300-13b): `Some`, never empty, for a composite whose GPUs were
    /// verified; `None` for a CPU type and for a composite's CPU-only result
    /// (no GPU evidence, AI-EVD-06). Absent from the wire when `None`, so
    /// that a CPU evaluation's body keeps its bytes, and a body without the
    /// key reads as `None`. policy-engine refuses with a 400 a `Some` that is
    /// empty, under a CPU type, longer than `gpu_evidence::MAX_EVIDENCES` or
    /// naming one index twice.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpus: Option<Vec<crate::gpu_appraisal::GpuPolicyFact>>,
    /// The result's TCB posture (TCB-POSTURE P8): the verifier's
    /// `tcb_posture`, read by api-gw as it reads it into `cpu_claims`, so
    /// that a policy's posture requirement judges the posture the result
    /// carries. `None` when the verifier answered none. Absent from the wire
    /// when `None`, so a body without a posture keeps its bytes, and a body
    /// without the key reads as `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcb_posture: Option<crate::tcb_baseline::TcbPosture>,
}

/// Resultat d'evaluation d'une policy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyResult {
    /// Policy acceptee ou non.
    pub pass: bool,
    /// Identifiant de la policy evaluee.
    pub policy_id: Uuid,
    /// Raison d'echec (generique, sans details internes).
    pub fail_reason: Option<String>,
    /// The outcome of the policy's report-only TCB posture requirement
    /// (TCB-POSTURE P8b, `tcb_posture_requirement::compliance`): met or not
    /// and why, never a refusal. `None` under every other requirement.
    /// Absent from the wire when `None`, so an answer without one keeps its
    /// bytes, and an answer without the key reads as `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub posture_compliance: Option<crate::tcb_posture_requirement::PostureCompliance>,
}

/// The signed policy a result was decided under - the `policy` claim.
///
/// Every value here is one a Relying Party can check against its own pins,
/// and that is the point: the policy, its tenant key and its epoch are read
/// from a database the operator can write, and the decision plane cannot
/// detect a rollback across a restart or a key registered in the tenant's
/// place. It can make both visible. See `occam_shared::policy_set`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPolicyClaim {
    /// The id the service stores the policy under.
    pub id: Uuid,
    /// The policy's name, its identity in the signed document.
    pub name: String,
    /// SHA-256, hex, of the policy as signed (`policy_set::policy_digest`).
    /// `tools/sign-whitelist.py sign-policies` prints it at signing time.
    pub digest: String,
    /// The epoch of the signed set. Pin a minimum to catch a replayed set.
    pub set_epoch: i64,
    /// RFC 7638 thumbprint of the tenant key that signed the set. Pin it to
    /// catch a key registered in the tenant's place.
    pub signer: String,
}

/// Whether a tenant's attestation was decided under a signed policy set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignedPolicyMode {
    /// The tenant has registered no key: the previous rule applies, and the
    /// result says `policy: null`.
    Unsigned,
    /// The tenant has a key: only a signed policy decides.
    Signed,
}

/// Answer of `policy-engine`'s `POST /api/v1/policies/signed-evaluate`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedPolicyOutcome {
    /// Which rule applied.
    pub mode: SignedPolicyMode,
    /// The verdict. Meaningless when `mode` is `Unsigned`.
    pub pass: bool,
    /// Why not, when not.
    pub fail_reason: Option<String>,
    /// The policy that decided, when one did.
    pub policy: Option<SignedPolicyClaim>,
    /// The deciding policy's report-only posture outcome (TCB-POSTURE P8b),
    /// as [`PolicyResult::posture_compliance`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub posture_compliance: Option<crate::tcb_posture_requirement::PostureCompliance>,
    /// The deciding policy's `attestation_ttl_secs` as the tenant SIGNED it
    /// (S-EVALROW2, the core security audit of 2026-12-12): read from the
    /// verified policy whose digest `policy` names, never from the
    /// `policies` row read again, so that api-gw issues the result with the
    /// lifetime the tenant signed. `None` when no policy decided. Absent from
    /// the wire when `None`, like `posture_compliance`: an answer without
    /// the key reads as `None`, and api-gw then falls back to the row, as
    /// before this field (an older policy-engine during a roll-out).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation_ttl_secs: Option<u32>,
}

/// Requete heartbeat.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeartbeatRequest {
    /// Identifiant de l'enclave.
    pub enclave_id: Uuid,
    /// Statut actuel de l'enclave.
    pub status: EnclaveStatus,
}

/// Reponse heartbeat.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeartbeatResponse {
    /// Heartbeat accepte.
    pub ok: bool,
    /// Prochaine attestation dans N secondes (CP pilote le rythme).
    pub next_attest_in_secs: u32,
}

// =============================================================================
// Policy Spec
// =============================================================================

/// Specification complete d'une policy d'attestation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicySpec {
    /// Nom de la policy.
    pub name: String,
    /// Types de TEE autorises.
    pub tee_types: Vec<TeeType>,
    /// Whitelist de MRENCLAVE: 48-byte (SHA-384, SEV-SNP, TDX) or 32-byte
    /// (SHA-256: a GPU measurement, a legacy row) measurements, each serialised as a hex string. Until
    /// 2026-09-28 `Vec<[u8; 32]>`, serialised as arrays of numbers.
    pub mrenclave_whitelist: Vec<crate::Measurement>,
    /// Whitelist de MRSIGNER, 32 or 48 bytes each, hex strings.
    pub mrsigner_whitelist: Vec<crate::Measurement>,
    /// ISV SVN minimum requis.
    pub min_isvsvn: Option<u16>,
    /// Politique TCB.
    pub tcb_policy: TcbPolicy,
    /// Duree de validite d'une attestation en secondes.
    pub attestation_ttl_secs: u32,
    /// Duree de validite du certificat agent en secondes.
    pub cert_ttl_secs: u32,
    /// Refuser de stocker un secret entier pour ce tenant.
    ///
    /// Le partage 2-sur-2 existe et fonctionne depuis le 2026-09-17, et il
    /// etait facultatif : un client qui depose un secret entier se remet
    /// exactement dans la position que ce partage existe pour quitter.
    /// Ce champ le rend obligatoire cote service, ce qui est la difference
    /// entre une propriete offerte et une propriete imposee.
    ///
    /// Le service ne peut pas verifier qu'une valeur *est* une part : une
    /// part et un secret sont les memes octets. Il refuse ce qui n'est pas
    /// *declare* comme une part, ce qui deplace la charge sur un appelant
    /// qui doit mentir explicitement plutot que d'oublier.
    ///
    /// Absent, il vaut [`default_require_split_secret`] : la meme fonction que
    /// `POST /policies` d'api-gw, pour que les deux ecrivains de la table
    /// `policies` ne disent pas deux choses differentes du meme silence.
    #[serde(default = "default_require_split_secret")]
    pub require_split_secret: bool,
    /// Pass only a measurement whose whitelist row records a dm-verity root
    /// hash, checked on the measured command line at registration and covered
    /// by gate 1 (`occam_shared::measured_root`, 2026-09-25).
    ///
    /// Absent, it is [`default_require_measured_root`] - `false`, so no
    /// existing policy, stored or signed, changes.
    #[serde(default = "default_require_measured_root")]
    pub require_measured_root: bool,
    /// Politique GPU (optionnelle).
    pub gpu_policy: Option<GpuPolicySpec>,
}

/// What a policy writer stores when `require_measured_root` is not given.
///
/// `false`, and in one place, on the model of [`default_require_split_secret`]:
/// api-gw's `POST /policies`, policy-engine's own API (through
/// [`PolicySpec`]), the column default in the schema's migration, the
/// dashboard's editor and the SDK's
/// `tenant_signing.DEFAULT_REQUIRE_MEASURED_ROOT` follow it. `false` is also
/// what keeps the signed policy-set encoding of every existing policy
/// unchanged: `occam_shared::policy_set` writes the field only when it is
/// `true`.
#[must_use]
pub const fn default_require_measured_root() -> bool {
    false
}

/// What a policy writer stores when `gpu_dev_mode_refused` is not given.
///
/// `true` (AI-POL-03, AI-GPU-01, lot B300-07/08): a GPU in NVIDIA's
/// `devtools` mode is refused unless the policy says otherwise. In a signed
/// policy set the field is the trailer `0xFE 0x03`, written only when it is
/// `false` (`occam_shared::policy_set`, D4), so no existing digest moved.
/// api-gw's `POST /policies`, the column default in the schema's migration, the
/// dashboard's editor and the SDK follow it; the OpenAPI conformance suite
/// reads the documented default from this function.
#[must_use]
pub const fn default_gpu_dev_mode_refused() -> bool {
    true
}

/// What a policy writer stores when `gpu_constrained` is not given.
///
/// `false` (D4, lot B300-07/08): the GPU constraints of a policy apply only
/// under `gpu_required` unless this is set, which applies them to a result
/// that carries GPU evidence without requiring one (AI-POL-01). In a signed
/// set it is the trailer `0xFE 0x05`, written only when it is `true` and
/// `gpu_required` is not.
#[must_use]
pub const fn default_gpu_constrained() -> bool {
    false
}

/// What a policy writer stores when `gpu_min_count` is not given.
///
/// `0`, no minimum (AI-POL-06, lot B300-07/08); the policy of an HGX node
/// sets it to 8. In a signed set it is the trailer `0xFE 0x04` followed by
/// one byte, written only when it is not `0`.
#[must_use]
pub const fn default_gpu_min_count() -> u8 {
    0
}

/// What a policy writer stores when `require_split_secret` is not given.
///
/// `true` since 2026-09-24, and in one place: api-gw's `POST /policies`,
/// policy-engine's own API (through [`PolicySpec`]) and the column default in
/// the schema's migration all follow it. Until that day api-gw said `true` while
/// policy-engine did not even write the field, so the same silence meant a
/// split secret on one path and a whole one on the other. The OpenAPI
/// conformance suite in api-gw's `rest/mod.rs` reads the documented default
/// from this function.
#[must_use]
pub const fn default_require_split_secret() -> bool {
    true
}

/// Specification de la politique GPU.
///
/// `clippy::struct_excessive_bools` is allowed deliberately: this is a
/// policy record whose fields map one-to-one onto operator-facing switches
/// (CC mode required, SPDM required, co-attestation required, …). Folding
/// them into a bitflag or an enum would make the API less legible, not more,
/// and each one is serialised by name in the REST payload.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuPolicySpec {
    /// GPU requis pour cette policy.
    ///
    /// A `Some(GpuPolicySpec)` with `required` false is a policy whose
    /// `gpu_constrained` column is set (D4, lot B300-07/08): its constraints
    /// apply to every GPU a result carries, and a result without one passes.
    pub required: bool,
    /// Modeles de GPU autorises.
    pub allowed_models: Vec<GpuModel>,
    /// CC mode obligatoire.
    pub cc_mode_required: bool,
    /// Version minimale du driver NVIDIA.
    pub min_driver_version: Option<String>,
    /// Versions de firmware autorisees.
    pub allowed_firmware_versions: Vec<String>,
    /// Genres d'isolation autorises. Vide = tous.
    ///
    /// Un genre, pas un mode complet : voir `GpuIsolationKind`. La colonne
    /// `gpu_isolation_modes TEXT[]` porte exactement ces chaines.
    pub isolation_modes: Vec<GpuIsolationKind>,
    /// Co-attestation CPU+GPU obligatoire.
    ///
    /// Ignored by the evaluator since lot B300-07/08 (Q-16, AI-POL-05): GPU
    /// evidence is always bound to the CPU quote. Under a GPU part a writer
    /// refuses `false` (`policy_rules::validate_policy_spec`); a stored row
    /// is never rewritten.
    pub co_attestation_required: bool,
    /// SPDM obligatoire.
    ///
    /// Ignored by the evaluator since lot B300-07/08 (Q-16, AI-POL-05): GPU
    /// evidence is always verified in signature. Refused `false` under a GPU
    /// part, as `co_attestation_required`.
    pub spdm_required: bool,
    /// The fewest GPUs a result that carries GPUs may carry (a result
    /// without one is `required`'s, AI-POL-01), `0` for no minimum, at most
    /// `policy_rules::GPU_MIN_COUNT_MAX` (AI-POL-06, lot B300-07/08).
    #[serde(default = "default_gpu_min_count")]
    pub min_count: u8,
    /// Refuse a GPU in NVIDIA's `devtools` mode (AI-POL-03, lot B300-07/08).
    #[serde(default = "default_gpu_dev_mode_refused")]
    pub dev_mode_refused: bool,
}

// =============================================================================
// Attestation Result (contenu du JWT)
// =============================================================================

/// Claims CPU dans le JWT Attestation Result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CpuClaims {
    /// Type de TEE CPU.
    pub tee: TeeType,
    /// Statut TCB.
    pub tcb_status: TcbStatus,
    /// Measurement opaque (pas le MRENCLAVE brut).
    pub measurement: String,
    /// Les quatre niveaux TCB que le rapport SEV-SNP porte, quand il y en a un.
    ///
    /// `None` pour TDX, dont les rapports n'ont pas cette forme.
    ///
    /// SECURITY: c'est ce qui rend `tcb_status` auditable au lieu d'opposable.
    /// Un mot unique oblige la partie de confiance a croire la politique de ce
    /// service ; les valeurs lui permettent d'appliquer la sienne. Le service
    /// publie par ailleurs, dans ses propres reserves, que `tcb_status` n'est
    /// pas evalue contre le collateral constructeur - sans ces champs, un
    /// lecteur n'avait aucun moyen d'en juger par lui-meme.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snp_tcb: Option<SnpTcbLevels>,
    /// What Intel's verdict rests on, for TDX (2026-10-02): the
    /// platform family and SVNs the quote carries, the TCB info document the
    /// verdict was read from, the published level the platform matched - with
    /// its date and Intel's advisories - the TDX module and the Quoting
    /// Enclave. `None` for SEV-SNP, and for a result from a verifier older
    /// than this field. Same reason as `snp_tcb`: the values let a Relying
    /// Party apply its own policy instead of taking one word on trust.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intel_tcb: Option<IntelTcbClaims>,
    /// A TDX result's measurement registers, lower-case hex (2026-10-02).
    /// `measurement` is their digest (`occam_shared::tdx_td_measurement`):
    /// these say which register a mismatch is in. `None` for SEV-SNP and
    /// from an older verifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tdx: Option<TdxRegisterClaims>,
    /// The firmware's posture against oCCAM's bulletin baseline
    /// (TCB-POSTURE, 2026-11-30, `crate::tcb_baseline`): computed by
    /// verifier-svc, copied here by api-gw, deciding nothing (warn only).
    /// Absent (never `null`) from a result of a verifier older than the
    /// field, so every result of before, the frozen ones among them, keeps
    /// its bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcb_posture: Option<crate::tcb_baseline::TcbPosture>,
    /// What a SEV-SNP report says of its host's memory and power counters,
    /// with its warnings (S-PLATINFO, 2026-12-23, `crate::snp_platform`):
    /// read by verifier-svc, copied by api-gw, deciding nothing. Absent
    /// (never `null`) on TDX and from an older verifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snp_platform: Option<crate::snp_platform::SnpPlatform>,
}

/// The registers of a TD report - see `CpuClaims::tdx`.
///
/// `measurement` covers `mrtd`, `rtmr0`, `rtmr1` and `rtmr2`; `rtmr3` is the
/// register the running TD may extend itself, carried for the Relying Party
/// and covered by nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TdxRegisterClaims {
    /// `MRTD`, the firmware, 96 hex.
    pub mrtd: String,
    /// `RTMR0`, the launch configuration, 96 hex.
    pub rtmr0: String,
    /// `RTMR1`, the kernel, 96 hex.
    pub rtmr1: String,
    /// `RTMR2`, the command line and initrd, 96 hex.
    pub rtmr2: String,
    /// `RTMR3`, extended at run time by the TD itself; in no measurement.
    pub rtmr3: String,
}

/// What an Intel TCB verdict rests on - see `CpuClaims::intel_tcb`.
///
/// Every value is one the verifier read and checked, nothing is computed for
/// display: the FMSPC, PCE and SGX SVNs (Intel's name for the platform
/// components, which TDX levels grade too) from the PCK certificate validated to
/// the pinned Intel root, `tee_tcb_svn` from the TD report, the rest from
/// Intel's signed documents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntelTcbClaims {
    /// The platform family the PCK certificate names, lower-case hex.
    pub fmspc: String,
    /// The PCE identifier, lower-case hex.
    pub pce_id: String,
    /// The PCE SVN the PCK certificate was issued for.
    pub pce_svn: u16,
    /// The sixteen SGX TCB component SVNs of the PCK certificate.
    pub sgx_tcb_components: Vec<u8>,
    /// TDX: the TD report's `TEE_TCB_SVN`, lower-case hex - `[0]` is the TDX
    /// module's SVN, `[1]` its major version. Always set by the TDX verifier;
    /// still optional so the claim kept its shape when SGX, which had none,
    /// was removed (2026-10-02).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tee_tcb_svn: Option<String>,
    /// The Intel TCB info document the platform verdict was read from.
    pub tcb_info: IntelTcbInfoRef,
    /// The published level the platform matched, and Intel's word for it.
    pub level: IntelTcbLevel,
    /// TDX: the module's identity level, when the module has a major version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tdx_module: Option<IntelTdxModule>,
    /// The Quoting Enclave identity's verdict on the QE report.
    pub qe_status: TcbStatus,
}

/// The Intel TCB info document a verdict was read from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntelTcbInfoRef {
    /// `TDX` - Intel also publishes `SGX` documents, which this service has
    /// not read since SGX was removed (2026-10-02).
    pub id: String,
    /// When Intel issued it, RFC 3339 as Intel wrote it.
    pub issue_date: String,
    /// When it stops being current; the verifier refuses it past this.
    pub next_update: String,
    /// Intel's TCB evaluation data number: which round of its TCB recovery
    /// the document reflects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcb_evaluation_data_number: Option<u32>,
}

/// One published Intel TCB level, as matched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntelTcbLevel {
    /// Intel's verdict for the level, verbatim (`UpToDate`, `OutOfDate`, …).
    pub status: String,
    /// The level's `tcbDate`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcb_date: Option<String>,
    /// Intel security advisories the level is affected by (`INTEL-SA-…`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advisory_ids: Vec<String>,
}

/// The TDX module's identity level, as matched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntelTdxModule {
    /// The module's major version, `TEE_TCB_SVN[1]`.
    pub version: u8,
    /// The module's SVN, `TEE_TCB_SVN[0]`.
    pub svn: u8,
    /// Intel's verdict for the module's level, verbatim.
    pub status: String,
    /// The level's `tcbDate`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcb_date: Option<String>,
}

/// Un niveau TCB SEV-SNP: les patch levels qu'AMD versionne - quatre sur
/// Milan et Genoa, cinq sur Turin, qui ajoute le FMC.
///
/// La forme filaire fait huit octets et sa disposition differe selon la
/// generation - Turin place les champs autrement que Milan et Genoa. Cette
/// structure est la forme deja decodee, pour que personne n'ait a refaire ce
/// choix en lisant un jeton.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnpTcbVersion {
    /// FMC SPL, `TCB_VERSION[0]` - Turin only.
    ///
    /// Present only on a part with an FMC component, and absent from the
    /// token otherwise (never `null`, never `0`), so that a Milan or Genoa
    /// result keeps the four-field shape it always had. Until 2026-10-05 the
    /// verifier compared and floored Turin's FMC level and the token did not
    /// carry it: a Relying Party could not apply its own floor to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fmc: Option<u8>,
    /// Bootloader SPL.
    pub bl: u8,
    /// TEE SPL.
    pub tee: u8,
    /// SNP firmware SPL.
    pub snp: u8,
    /// Microcode SPL.
    pub ucode: u8,
}

/// Les quatre niveaux TCB d'un rapport SEV-SNP.
///
/// Ils ne disent pas la meme chose et les confondre est une erreur de fond:
///
/// - `reported` - le niveau pour lequel le VCEK a ete derive. Une affirmation
///   sur *ce rapport*.
/// - `current` - le niveau auquel la plateforme tourne maintenant.
/// - `committed` - le plancher sous lequel le firmware s'engage a ne jamais
///   redescendre. Le seul des quatre qui borne l'avenir, donc le seul contre
///   lequel un plancher d'operateur a un sens.
/// - `launch` - le niveau auquel cet invite a demarre.
///
/// Mesure sur un EPYC 9135 Turin le 2026-09-15: `reported` portait
/// `ucode = 0` la ou la plateforme etait a `71`. Un plancher applique a
/// `reported` aurait refuse une machine parfaitement saine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnpTcbLevels {
    /// Niveau pour lequel le VCEK a ete derive.
    pub reported: SnpTcbVersion,
    /// Niveau auquel la plateforme tourne.
    pub current: SnpTcbVersion,
    /// Plancher engage par le firmware.
    pub committed: SnpTcbVersion,
    /// Niveau au demarrage de cet invite.
    pub launch: SnpTcbVersion,
    /// The TCB level of the VCEK that verified the report's signature: the
    /// level of the key that signed (F-SIGNTCB, 2026-11-12).
    ///
    /// verifier-svc tries the `current` VCEK, then the `reported` one
    /// (`vcek_tcb_candidates`), so this is one of those two levels; which one
    /// the report alone does not say. The signer writes `committed`, so a key
    /// of an old level can claim any committed level it likes: a Relying
    /// Party's floor held to `committed` alone lets such a report through,
    /// held to this level too it does not (`occam.verify.require_snp_tcb`).
    ///
    /// Absent from the token (never `null`) when the service that issued the
    /// result predates the field, so that every result of before keeps its
    /// bytes, the frozen ones among them; a reader then knows nothing of the
    /// signing key and says so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing: Option<SnpTcbVersion>,
}

/// One GPU of a composite Attestation Result, under EAT profile v3.
///
/// Lot B300-09, 2026-10-14 (AI-EAT-01). A result of a CPU type, and every result
/// named by profile v2, writes `gpu_claims` `null` (D5); a composite result,
/// issued only when every GPU was accepted, writes one of these per GPU in
/// the order the agent sent its evidence. Built in one place, api-gw's
/// `jwt::gpu_claims`.
///
/// The fields are written in this order, which a fixture freezes
/// (`tests/fixtures/composite_result_v3.json`). `driver_version` and
/// `vbios_version` are written `null` when NRAS gave none, never skipped.
/// Unknown keys are not refused: api-gw's secret release reads presented
/// results back into `AttestationClaims`, and a later field must not make it
/// refuse them.
///
/// Not carried, the user's decision of 2026-10-14: the GPU's product model
/// (`hwmodel` names the chip, which several products share, C-58), its CC
/// mode and its devtools mode (no claim of NRAS is read for them, C-33); EAT
/// profile v3's `not_asserted` names all three. No hardware identity either
/// (AI-SEC-06): `gpu_id` is opaque.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuClaims {
    /// The index the agent declared for the GPU (NVML's).
    pub index: u8,
    /// An opaque identifier per enclave and index,
    /// `occam_shared::gpu_binding::gpu_id`: a version 8 UUID, never the GPU's
    /// hardware identity or serial number (AI-SEC-06).
    pub gpu_id: Uuid,
    /// NRAS's `hwmodel`, verbatim: the chip's name as NRAS gives it
    /// (`GB100` in NVIDIA's published Blackwell vectors; a B300's not yet
    /// observed, Q-19).
    pub hwmodel: String,
    /// NRAS's `x-nvidia-gpu-driver-version`, `null` when NRAS gave none.
    pub driver_version: Option<String>,
    /// NRAS's `x-nvidia-gpu-vbios-version`, `null` when NRAS gave none.
    pub vbios_version: Option<String>,
    /// The GPU's TCB status: `UpToDate`, the only status of an accepted GPU
    /// (`gpu_tcb::Accepted`).
    pub tcb_status: TcbStatus,
    /// The route that gave the verdict: `nras` (route A) today.
    pub verdict_source: crate::gpu_appraisal::GpuVerdictSource,
    /// The device certificate's OCSP status: `good`.
    pub ocsp_status: crate::gpu_tcb::OcspStatus,
    /// The driver RIM verified and the measurements equal its references.
    pub rim_driver_ok: bool,
    /// The VBIOS RIM verified and the measurements equal its references.
    pub rim_vbios_ok: bool,
}

/// Claims complets du JWT Attestation Result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationClaims {
    /// Issuer (URL du CP regional).
    pub iss: String,
    /// Subject (enclave_id).
    pub sub: String,
    /// JWT ID (pour revocation via blacklist).
    pub jti: Uuid,
    /// Issued at (Unix timestamp).
    pub iat: i64,
    /// Not before (Unix timestamp), RFC 7519 §4.1.5. Equal to `iat`: a result
    /// is valid from the moment it is signed, and says so, so that a Relying
    /// Party enforcing `nbf` does not have to infer it from `iat`. Written on
    /// every result since 2026-09-28.
    ///
    /// `default` on read only: a result issued before that day carries none,
    /// and reads as `0` - no lower bound, which is what an absent `nbf` means.
    #[serde(default)]
    pub nbf: i64,
    /// Expiration (Unix timestamp).
    pub exp: i64,
    /// Region du CP.
    pub region: String,
    /// Type de TEE.
    pub tee_type: TeeType,
    /// Identifiant de l'enclave.
    pub enclave_id: Uuid,
    /// Identifiant du tenant.
    pub tenant_id: Uuid,
    /// Claims CPU.
    pub cpu_claims: CpuClaims,
    /// Claims GPU (optionnel).
    pub gpu_claims: Option<Vec<GpuClaims>>,
    /// Resultat de la policy.
    pub policy_result: String,
    /// Identifiant de la policy.
    pub policy_id: Uuid,
    /// The signed policy this result was decided under, when the tenant has
    /// opted into signed policies. Absent otherwise - which a Relying Party
    /// that requires signed policies must treat as a refusal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<SignedPolicyClaim>,
    /// The enclave's encryption public key - uncompressed SEC1 P-256,
    /// base64url - present only when the attestation QUOTE committed to it
    /// (`occam_shared::attest_binding::attest_user_data_with_key`) and the
    /// service checked that commitment.
    ///
    /// What a share releaser wraps its share to, and the reason it can: signed
    /// in the measured decision plane and bound by the hardware, it is a key
    /// the operator cannot substitute. Absent for an agent that sent no key;
    /// a releaser that requires wrapping refuses such a result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enclave_encryption_key: Option<String>,
    /// The enclave's X-Wing public key (1216 bytes, base64url), present only
    /// when the attestation quote committed to it beside the P-256 key
    /// (`occam_shared::attest_binding::committed_keys`) and the service held
    /// it to the key registered at enrolment (2026-10-24, lot PQ-2).
    ///
    /// A share releaser wraps to it with `secret_wrap` v2 whenever it is
    /// present, never v1 then. Absent for an agent of before; the claim is
    /// skipped when absent, so a result without it keeps its bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enclave_encryption_key_xwing: Option<String>,
    /// The enclave's MLKEM1024-P384 public key (1665 bytes, base64url),
    /// present only when the attestation quote committed to it beside the
    /// other keys (`occam_shared::attest_binding::committed_keys`) and the
    /// service held it to the key registered at enrolment (2026-12-02, lot
    /// PQ-4-KEM).
    ///
    /// A share releaser wraps to it with `secret_wrap` v3 whenever it is
    /// present, never v2 or v1 then. Absent for an agent of before; the claim
    /// is skipped when absent, so a result without it keeps its bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enclave_encryption_key_mlkem1024p384: Option<String>,
    /// Audience : les Relying Parties auxquels ce resultat est destine.
    ///
    /// SECURITY : son absence n'etait pas qu'un manque d'interoperabilite.
    /// Un token sans `aud` est valide partout, donc un resultat obtenu pour
    /// un service peut etre rejoue contre un autre. RFC 7519 §4.1.3 : un
    /// verificateur qui ne se trouve pas dans `aud` doit rejeter le token.
    pub aud: Vec<String>,
    /// Nonce fourni par le Relying Party, reemis tel quel.
    ///
    /// SECURITY : c'est ce qui lie le resultat a *une* demande. Sans lui,
    /// un token encore valide est rejouable jusqu'a son `exp`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,

    // ── Profil EAT (RFC 9711) ───────────────────────────────────────────
    //
    // Le token restait un JWT maison : Azure, GCP et Intel Trust Authority
    // publient chacun un profil EAT, et un Relying Party ecrit pour l'un
    // d'eux ne pouvait rien faire du notre. Les trois claims ci-dessous sont
    // le minimum qui rend le token lisible par un verificateur EAT, sans
    // casser ceux qui lisent deja les claims proprietaires : rien n'est
    // retire, seulement ajoute.
    //
    // Ce n'est pas encore un profil publie. Tant que l'URL ci-dessous ne
    // sert pas un document, dire « aligne EAT », jamais « conforme EAT ».
    /// `eat_profile` - identifie le profil, RFC 9711 §4.3.2.
    pub eat_profile: String,
    /// `ueid` - Universal Entity ID, l'identite stable de l'attesteur.
    /// RFC 9711 §4.2.1. Ici l'`enclave_id`, prefixe du type RAND (0x01).
    pub ueid: String,
    /// `eat_nonce` - RFC 9711 §4.1. Meme valeur que `nonce`, sous le nom
    /// que la RFC impose.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eat_nonce: Option<String>,
    /// `eat_nonce_bound` - written `true`, and only then, when the quote this
    /// result was decided on committed to `eat_nonce`: attestation binding v2
    /// (`occam_shared::attest_binding::with_relying_party_nonce`, S-NONCEROW,
    /// the user's decision of 2026-12-13), checked against the quote's
    /// `REPORT_DATA` before the result was signed. The result's freshness
    /// toward its Relying Party then rests on the TEE's signature, not on the
    /// `attestation_nonces` row the operator can rewrite.
    ///
    /// Absent (never `false` on the wire) for a result without a nonce and for
    /// one whose quote did not commit to it (an agent of before, binding v1):
    /// a Relying Party that requires the binding refuses such a result. Skipped
    /// when false, so every result of before keeps its bytes; `default` on
    /// read, so a result of before reads as not bound.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub eat_nonce_bound: bool,
}

// =============================================================================
// Audit
// =============================================================================

/// Type d'acteur pour l'audit log.
///
/// The caller's **kind**, beside `actor_id`, which names it. `user` and
/// `client` were added on 2026-10-05 (audit of 2026-10-03, low): until then a
/// tenant user's or a tenant client's action was recorded as `admin`, the
/// only kind a person could have. api-gw chooses it from the verified
/// identity (`AuthIdentity::audit_actor_type`); the `audit_log.actor_type`
/// CHECK lists the same five spellings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ActorType {
    /// Administrateur humain : a token carrying the `occam-admin` realm role.
    Admin,
    /// A person of a tenant without the administrator role.
    User,
    /// A tenant's machine client: a service-account (`client_credentials`)
    /// token, such as `occam-automation`'s, or an OKMS-signed machine token.
    Client,
    /// Agent DP.
    Agent,
    /// Action systeme automatique.
    System,
}

impl fmt::Display for ActorType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Admin => write!(f, "admin"),
            Self::User => write!(f, "user"),
            Self::Client => write!(f, "client"),
            Self::Agent => write!(f, "agent"),
            Self::System => write!(f, "system"),
        }
    }
}

/// Action auditee.
///
/// Serde rename attributes match the dot-notation used by the `Display` impl
/// and stored in the database, so that round-trip serialization works correctly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditAction {
    /// Enrollment d'un agent.
    #[serde(rename = "enrollment.completed")]
    EnrollmentCompleted,
    /// Enrollment refuse.
    #[serde(rename = "enrollment.rejected")]
    EnrollmentRejected,
    /// Attestation reussie.
    #[serde(rename = "attestation.completed")]
    AttestationCompleted,
    /// Attestation echouee.
    #[serde(rename = "attestation.failed")]
    AttestationFailed,
    /// Certificat renouvele.
    #[serde(rename = "cert.renewed")]
    CertRenewed,
    /// A known node enrolled again with its certificate far from expiry and
    /// the enclave not stale: a reboot or a fresh process, not a renewal. It
    /// gets a new certificate all the same (since 2026-09-15 a restarted agent
    /// is never locked out of its own identity). Until 2026-09-24 this was
    /// written as `cert.renewed`, so a disk-bound node's normal boots - two
    /// enrolments each - read as a renewal storm in the audit log.
    #[serde(rename = "cert.reissued")]
    CertReissued,
    /// Enclave revoquee.
    #[serde(rename = "enclave.revoked")]
    EnclaveRevoked,
    /// Certificat d'agent revoque individuellement.
    ///
    /// Distinct de [`AuditAction::EnclaveRevoked`], et la distinction est le
    /// point : revoquer un certificat ne revoque pas l'enclave, qui reste
    /// enrolee et obtiendra un nouveau certificat au prochain renouvellement.
    /// Enregistrer l'un sous le nom de l'autre dans un journal chaine par MAC
    /// serait une fausse entree signee, ce qui est pire qu'aucune entree.
    #[serde(rename = "cert.revoked")]
    CertRevoked,
    /// Policy creee.
    #[serde(rename = "policy.created")]
    PolicyCreated,
    /// Policy mise a jour.
    #[serde(rename = "policy.updated")]
    PolicyUpdated,
    /// Policy supprimee.
    #[serde(rename = "policy.deleted")]
    PolicyDeleted,
    /// A policy is about to be retired (2026-10-05): `POST
    /// /policies/{id}/retire`, written before `retired_at` is set. A policy
    /// already retired writes no entry, since nothing happens.
    #[serde(rename = "policy.retired")]
    PolicyRetired,
    /// Rotation de cle PKI.
    #[serde(rename = "pki.rotation")]
    PkiRotation,
    /// A regional root rotation is about to happen (S-ROOTROT, 2026-11-12):
    /// `POST /api/v1/pki/root/rotate`, stored before the key is created.
    #[serde(rename = "pki.root_rotation")]
    PkiRootRotation,
    /// A retired regional root is about to stop being trusted (S-ROOTROT):
    /// `POST /api/v1/pki/root/retire`, stored before its trust ends.
    #[serde(rename = "pki.root_retired")]
    PkiRootRetired,
    /// Export audit demande.
    #[serde(rename = "audit.export_requested")]
    AuditExportRequested,
    /// Tenant cree (provisionnement KMS inclus).
    #[serde(rename = "tenant.created")]
    TenantCreated,
    /// Tenant supprime (soft-delete).
    #[serde(rename = "tenant.deleted")]
    TenantDeleted,
    /// Mode air-gap active (blocage fetches externes).
    #[serde(rename = "settings.air_gap.enabled")]
    AirGapEnabled,
    /// Mode air-gap desactive (fetches externes re-actives).
    #[serde(rename = "settings.air_gap.disabled")]
    AirGapDisabled,
    /// Session admin demarree (login Keycloak).
    #[serde(rename = "admin.session.started")]
    AdminSessionStarted,
    /// Cle KMS tournee (nouveau materiel cryptographique genere).
    #[serde(rename = "kms.key.rotated")]
    KeyRotated,
    /// Cle KMS detruite, dans OKMS et dans le registre.
    ///
    /// Irreversible: tout ce qui etait chiffre sous cette cle devient
    /// illisible. L'entree d'audit est ecrite avant la suppression, pour
    /// qu'une destruction qui echoue a mi-chemin laisse quand meme une
    /// trace de la tentative.
    #[serde(rename = "kms.key.deleted")]
    KeyDeleted,
    /// Records d'attestation purges pour un tenant.
    #[serde(rename = "attestation.records_purged")]
    AttestationRecordsPurged,
    /// Token JWT d'attestation accede par un operateur.
    #[serde(rename = "attestation.jwt_accessed")]
    AttestationJwtAccessed,
    /// Audit log purge (toutes les entrees du tenant supprimees).
    #[serde(rename = "audit.logs_purged")]
    AuditLogsPurged,
    /// Re-attestation demandee pour une enclave.
    #[serde(rename = "enclave.re_attest_requested")]
    ReAttestationRequested,
    /// Cles KMS provisionnees pour un tenant existant.
    #[serde(rename = "tenant.keys_provisioned")]
    TenantKeysProvisioned,
    /// A tenant marked deleted put back in service by an administrator
    /// (`POST /tenants/{id}/restore`, ADMIN-CLEAN, 2026-10-23), written
    /// before the row changes; refused when one of its OKMS keys is gone.
    #[serde(rename = "tenant.restored")]
    TenantRestored,
    /// An administrator's purge of a tenant requested (`POST
    /// /tenants/{id}/purge`, lot TENANT-PURGE, 2026-11-02), under the system
    /// tenant, before the job exists.
    #[serde(rename = "tenant.purge_requested")]
    TenantPurgeRequested,
    /// One step of a tenant's purge, or one OKMS key or Keycloak identity it
    /// destroys, under the system tenant, before the step acts.
    #[serde(rename = "tenant.purge_step")]
    TenantPurgeStep,
    /// A tenant's purge in mode `archive` completed: its rows kept, nothing
    /// usable left. Under the system tenant, before the row is marked.
    #[serde(rename = "tenant.archived")]
    TenantArchived,
    /// A tenant's purge in mode `delete` completed: its rows deleted but its
    /// audit trail. Under the system tenant, before the row is marked.
    #[serde(rename = "tenant.purged")]
    TenantPurged,
    /// A tenant's OAuth client requested from the dashboard's "Create API
    /// access" (`POST /api-clients/{id}`, lot API-ACCESS,
    /// 2026-11-29), under the system tenant, before Keycloak is asked.
    #[serde(rename = "tenant.api_client_created")]
    TenantApiClientCreated,
    /// A tenant's OAuth client's secret regenerated from the dashboard
    /// (`POST /api-clients/{id}/secret`), under the system tenant,
    /// before Keycloak is asked.
    #[serde(rename = "tenant.api_client_secret_rotated")]
    TenantApiClientSecretRotated,
    /// MRENCLAVE ajoute a la whitelist du tenant.
    #[serde(rename = "enrollment.mrenclave_added")]
    MrenclaveAdded,
    /// MRENCLAVE retire de la whitelist du tenant.
    ///
    /// Decide ce qui pourra s'enroler ensuite, pas ce qui tourne deja: les
    /// agents enroles gardent leur certificat. Revoquer une enclave est une
    /// autre operation.
    #[serde(rename = "enrollment.mrenclave_removed")]
    MrenclaveRemoved,
    /// Policy attachee a une enclave.
    ///
    /// `attest.rs` n'evalue une policy que si `enclaves.policy_id` est non
    /// NULL. Attacher est donc ce qui met l'evaluation en service pour cette
    /// enclave, et une policy qui ne correspond pas fait echouer les
    /// attestations suivantes: le verdict ferme.
    #[serde(rename = "enclave.policy_assigned")]
    EnclavePolicyAssigned,
    /// Policy detachee d'une enclave.
    ///
    /// Variante distincte de l'attachement pour une raison precise: detacher
    /// eteint l'evaluation. C'est un assouplissement, et un filtre sur le
    /// journal doit pouvoir le retrouver sans lire le detail de chaque ligne.
    #[serde(rename = "enclave.policy_cleared")]
    EnclavePolicyCleared,
    /// Une enclave revoquee a ete supprimee.
    ///
    /// Distincte de `EnclaveRevoked` : la revocation est la decision, celle-ci
    /// n'est que le menage qui la suit. L'entree d'audit porte ce que la
    /// suppression a detruit - attestations et nonces - et rappelle ce qu'elle
    /// a laisse : la revocation elle-meme, qu'un Relying Party interroge encore.
    #[serde(rename = "enclave.deleted")]
    EnclaveDeleted,

    /// La cle publique de signature de liste blanche d'un tenant a ete posee
    /// ou changee - porte l'epoque de cle et si c'etait la premiere.
    ///
    /// Journalise en `warn` a cote, parce que c'est le moment ou la porte 2
    /// devient opposable a oCCAM : apres une premiere inscription, ce service
    /// ne peut plus changer la cle seul.
    #[serde(rename = "enrollment.whitelist_key_registered")]
    WhitelistKeyRegistered,

    /// Un ensemble de mesures signe par le client a ete accepte.
    #[serde(rename = "enrollment.whitelist_set_signed")]
    WhitelistSetSigned,

    /// Un ensemble de policies signe par le client a ete accepte (phase 3,
    /// piece A) : desormais seule une policy de cet ensemble decide.
    #[serde(rename = "policy.set_signed")]
    PolicySetSigned,

    /// La porte 2 a ete exigee, ou cesse de l'etre, pour un tenant.
    #[serde(rename = "enrollment.whitelist_signature_requirement")]
    WhitelistSignatureRequirement,

    /// Collateral externe recupere avec succes (AMD KDS, Intel PCS, NVIDIA RIM).
    #[serde(rename = "collateral.fetched")]
    CollateralFetched,
    /// Recuperation de collateral externe echouee (service indisponible ou erreur).
    #[serde(rename = "collateral.fetch_failed")]
    CollateralFetchFailed,
    /// A secret, or a share of one, was released to an enclave. Its details
    /// name the secret, the policy, the Attestation Result and the kind.
    #[serde(rename = "secret.released")]
    SecretReleased,
    /// A secret or share was stored (or replaced) under a policy. Its details
    /// name the secret and the policy, never the value. Unaudited until
    /// 2026-09-28.
    #[serde(rename = "secret.stored")]
    SecretStored,
    /// A secret or share was deleted. Unaudited until 2026-09-28.
    #[serde(rename = "secret.deleted")]
    SecretDeleted,
    /// An administrator reinstated a revoked node: the next enrolment of its
    /// `node_id` is admitted again (2026-09-28). A revoked node was refused
    /// at enrolment from that day; before it, it re-enrolled as a new enclave
    /// on its next boot. The revoked enclave itself stays revoked - its
    /// certificates and results with it; what is lifted is the refusal of the
    /// node. Its details name the node.
    #[serde(rename = "enclave.node_reinstated")]
    NodeReinstated,
    /// Agent certificate rows past their retention (90 days after expiry, or
    /// after the revocation of an expired certificate) are about to be
    /// deleted, per tenant, since 2026-09-28.
    #[serde(rename = "pki.certificates_purged")]
    CertificatesPurged,
    /// An enclave row's two measurement columns, stored in the clear before
    /// 2026-09-19 (`measurement_format` 1), are about to be sealed under the
    /// tenant's key (format 2), per tenant, by enrollment-svc at start-up.
    /// The measurements themselves do not change, only their storage; the
    /// details name the count, never a value.
    #[serde(rename = "enclave.measurements_resealed")]
    EnclaveMeasurementsResealed,
    /// A policy's MRSIGNER whitelist, stored in the clear before 2026-09-10
    /// (`whitelist_format` 1), is about to be sealed under the tenant's key,
    /// both lists rewritten to the current format, per tenant, by
    /// policy-engine at start-up. The entries do not change, so neither does
    /// any signed policy-set digest; the details name the count.
    #[serde(rename = "policy.whitelists_resealed")]
    PolicyWhitelistsResealed,
    /// An enrolment credential is about to be registered (2026-10-05). The
    /// details name its id, label, expiry, bound, scope and whether the tenant
    /// signed it, and the SHA-256 of its public key - never the key.
    #[serde(rename = "enrolment_credential.created")]
    EnrolmentCredentialCreated,
    /// An enrolment credential is about to be revoked (2026-10-05); the
    /// details say whether the enclaves it admitted are revoked with it.
    #[serde(rename = "enrolment_credential.revoked")]
    EnrolmentCredentialRevoked,
    /// An enrolment credential is about to be re-signed under the tenant's
    /// current key (review of 2026-10-05: after a key rotation). The details
    /// name its id and the SHA-256 of the key it now verifies under.
    #[serde(rename = "enrolment_credential.resigned")]
    EnrolmentCredentialResigned,
    /// A tenant's `enrolment_credential_required` is about to change
    /// (2026-10-05): the details carry the old and the new value.
    #[serde(rename = "tenant.enrolment_policy_changed")]
    TenantEnrolmentPolicyChanged,
    /// A tenant's `require_secret_wrap_v2` is about to be turned on
    /// (2026-10-24, lot PQ-2): the details carry the change, `force` and the
    /// tenant's enclaves with no X-Wing key.
    #[serde(rename = "tenant.secret_wrap_policy_changed")]
    TenantSecretWrapPolicyChanged,
    /// An enrolment admitted with no credential, into the tenant a header
    /// named, during the transition (2026-10-05 to the cutover): what the
    /// hardening report counts before a tenant turns the requirement on.
    #[serde(rename = "enrollment.legacy_tenant_asserted")]
    EnrollmentLegacyTenantAsserted,
    /// A firmware publication, about to be stored (2026-10-05, F-FW).
    ///
    /// `PUT /api/v1/firmware/{sha256}`, filed under the system tenant; the
    /// details name the SHA-256, the name, the TEE, the size, the version,
    /// the profiles and the build recipe, never the bytes.
    #[serde(rename = "firmware.published")]
    FirmwarePublished,
    /// A firmware's unpublication, about to be decided (2026-11-28,
    /// FW-RETIRE).
    ///
    /// `DELETE /api/v1/firmware/{sha256}`, filed under the system tenant
    /// before anything is read; the details name the SHA-256 and whether the
    /// rows naming no firmware were acknowledged. It describes the request,
    /// so a refused unpublication leaves one too.
    #[serde(rename = "firmware.unpublished")]
    FirmwareUnpublished,
    /// A tenant's `auto_revoke_stale_after_secs` is about to change
    /// (2026-10-06, F-AUTOREV).
    ///
    /// The details carry the old and the new value (`off` for NULL), whether
    /// the caller forced it, and how many enclaves the new value revokes at
    /// the next sweep. The sweep's own revocations are `enclave.revoked`.
    #[serde(rename = "tenant.stale_revocation_changed")]
    TenantStaleRevocationChanged,
    /// A pod's secret volume about to be released by a node's agent (K8S-7,
    /// 2026-10-18), written by api-gw's `/v1/k8s/pod-secret-requests` before
    /// the agent claims anything, and for a refusal the node decided.
    ///
    /// The details name the pod as the Kubernetes server declared it, the
    /// secret volume, the stored names, the allowlist's SHA-256 and the
    /// node's decision. Each secret claimed next writes its own
    /// `secret.released`.
    #[serde(rename = "secret.pod_release_requested")]
    SecretPodReleaseRequested,
    /// A decision-plane launch bundle's publication, about to be recorded
    /// (2026-10-30, lot TRANSPARENCY).
    ///
    /// `PUT /api/v1/decision-plane/bundles/{measurement}`, filed under the
    /// system tenant; the details name the measurement, the manifest's
    /// SHA-256, the commit and the URL.
    #[serde(rename = "decision_plane.bundle_recorded")]
    DecisionPlaneBundleRecorded,
    /// A decision-plane bundle record, about to be superseded by another
    /// publication of the same measurement (Fable audit of 2026-11-01):
    /// `POST /api/v1/decision-plane/bundles/{measurement}/supersede`, filed
    /// under the system tenant; the details name the new record, the one it
    /// supersedes and the reason.
    #[serde(rename = "decision_plane.bundle_superseded")]
    DecisionPlaneBundleSuperseded,
    /// The key mode of a policy's image, about to be declared (2026-10-30,
    /// lot TRANSPARENCY): `PUT /api/v1/policies/{id}/key-mode`, filed under
    /// the policy's tenant; the details name the policy and the mode.
    #[serde(rename = "policy.key_mode_declared")]
    PolicyKeyModeDeclared,
    /// The key mode in force of a policy, about to be superseded by another
    /// (Fable audit of 2026-11-01): `POST
    /// /api/v1/policies/{id}/key-mode/supersede`, filed under the policy's
    /// tenant; the details name the policy, the mode now in force, the one
    /// it supersedes and the reason.
    #[serde(rename = "policy.key_mode_superseded")]
    PolicyKeyModeSuperseded,
    /// What a policy's image is, about to be declared (ROLE-KIND,
    /// 2026-11-02): `PUT /api/v1/policies/{id}/image-kind`, filed under the
    /// policy's tenant; the details name the policy and the kind.
    #[serde(rename = "policy.image_kind_declared")]
    PolicyImageKindDeclared,
    /// A platform's TCB posture verdict, about to change between two of its
    /// results (TCB-POSTURE P3, 2026-11-30): written by api-gw's
    /// `/v1/attest` before the record, filed under the system tenant (a
    /// platform hosts several tenants); the details name the platform id,
    /// the verdict before and after, the baseline revision and the
    /// attestation.
    #[serde(rename = "platform.posture_changed")]
    PlatformPostureChanged,
    /// The daily bulletin watch's report, about to be stored (TCB-POSTURE
    /// Q9, 2026-12-01): `POST /api/v1/tcb/watch`, filed under the system
    /// tenant; the details name the report's SHA-256 and its predecessor's
    /// (the watch's chain, anchored here), its state and its counts.
    #[serde(rename = "tcb_watch.reported")]
    TcbWatchReported,
    /// The bulletin watch's mail settings, about to change (TCB-POSTURE Q9c,
    /// 2026-12-01): `PUT` or `DELETE /api/v1/tcb/watch/mail`, filed under
    /// the system tenant; the details name the settings row, the
    /// recipients and the sender masked (`s***@domain`), the SMTP host,
    /// port and TLS mode, and what became of the password (`set`, `kept`,
    /// `cleared`, `none`), never the password itself.
    #[serde(rename = "tcb_watch.mail_settings_changed")]
    TcbWatchMailSettingsChanged,
    /// A test mail of the bulletin watch, about to be sent (TCB-POSTURE
    /// Q9c, 2026-12-01): `POST /api/v1/tcb/watch/mail/test`, filed under the
    /// system tenant; the details name the settings row, the recipients
    /// masked and the SMTP host and port.
    #[serde(rename = "tcb_watch.mail_test_requested")]
    TcbWatchMailTestRequested,
    /// The bulletin watch's structured records, about to be stored (TCB-POSTURE
    /// Q9d, 2026-12-01): `POST /api/v1/tcb/watch/bulletins`, filed under the
    /// system tenant; the details name the count and each record's SHA-256.
    #[serde(rename = "tcb_watch.bulletins_reported")]
    TcbWatchBulletinsReported,
    /// A bulletin's capture, about to be sealed and stored (TCB-POSTURE Q9d):
    /// `PUT /api/v1/tcb/watch/captures/{sha256}`, under the system tenant;
    /// the details name its SHA-256, subject, source, URL and size.
    #[serde(rename = "tcb_watch.capture_stored")]
    TcbWatchCaptureStored,
    /// A capture's text or fields, about to be served (TCB-POSTURE Q9d): `GET
    /// /api/v1/tcb/watch/captures/{sha256}/read`, under the system tenant.
    #[serde(rename = "tcb_watch.capture_read")]
    TcbWatchCaptureRead,
    /// A capture's bytes, about to be served as a download (TCB-POSTURE Q9d):
    /// `GET /api/v1/tcb/watch/captures/{sha256}/download`, under the system
    /// tenant.
    #[serde(rename = "tcb_watch.capture_downloaded")]
    TcbWatchCaptureDownloaded,
    /// The captures' retention, about to run (TCB-POSTURE Q9d): `POST
    /// /api/v1/tcb/watch/captures/purge`, under the system tenant; the details
    /// name the retention and how many subjects are kept.
    #[serde(rename = "tcb_watch.captures_purged")]
    TcbWatchCapturesPurged,
    /// An administrator's workflow click on a bulletin (TCB-POSTURE Q9d): `POST
    /// /api/v1/tcb/vulnerabilities/{id}/status`, under the system tenant; the
    /// details name the bulletin, the status before and after, and the note's
    /// length (the note itself is in the row).
    #[serde(rename = "tcb_bulletin.status_changed")]
    TcbBulletinStatusChanged,
    /// A run of the certificate watch, about to be stored (O-TLSEXPIRE,
    /// 2026-12-21): `POST /api/v1/ops/certificates/report`, filed under the
    /// system tenant; the details name the report's SHA-256, its status,
    /// when it ran and its counts.
    #[serde(rename = "cert_watch.reported")]
    CertWatchReported,
    /// An administrator's request to the certificate watch, about to be
    /// stored (O-TLSEXPIRE): `POST /api/v1/ops/certificates/requests`, under
    /// the system tenant; the details name the request, its kind (`renew`,
    /// `check`) and the Certificate a renewal names.
    #[serde(rename = "cert_watch.requested")]
    CertWatchRequested,
    /// The certificate watch's answer to a request, about to be stored
    /// (O-TLSEXPIRE): `POST /api/v1/ops/certificates/requests/{id}/outcome`,
    /// under the system tenant; the details name the request, the outcome
    /// and the detail's length (the detail is in the row).
    #[serde(rename = "cert_watch.request_answered")]
    CertWatchRequestAnswered,
}

impl fmt::Display for AuditAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::EnrollmentCompleted => "enrollment.completed",
            Self::EnrollmentRejected => "enrollment.rejected",
            Self::AttestationCompleted => "attestation.completed",
            Self::AttestationFailed => "attestation.failed",
            Self::CertRenewed => "cert.renewed",
            Self::CertReissued => "cert.reissued",
            Self::EnclaveRevoked => "enclave.revoked",
            Self::CertRevoked => "cert.revoked",
            Self::PolicyCreated => "policy.created",
            Self::PolicyUpdated => "policy.updated",
            Self::PolicyDeleted => "policy.deleted",
            Self::PolicyRetired => "policy.retired",
            Self::PkiRotation => "pki.rotation",
            Self::PkiRootRotation => "pki.root_rotation",
            Self::PkiRootRetired => "pki.root_retired",
            Self::AuditExportRequested => "audit.export_requested",
            Self::TenantCreated => "tenant.created",
            Self::TenantDeleted => "tenant.deleted",
            Self::AirGapEnabled => "settings.air_gap.enabled",
            Self::AirGapDisabled => "settings.air_gap.disabled",
            Self::AdminSessionStarted => "admin.session.started",
            Self::KeyRotated => "kms.key.rotated",
            Self::KeyDeleted => "kms.key.deleted",
            Self::AttestationRecordsPurged => "attestation.records_purged",
            Self::AttestationJwtAccessed => "attestation.jwt_accessed",
            Self::AuditLogsPurged => "audit.logs_purged",
            Self::ReAttestationRequested => "enclave.re_attest_requested",
            Self::TenantKeysProvisioned => "tenant.keys_provisioned",
            Self::TenantRestored => "tenant.restored",
            Self::TenantPurgeRequested => "tenant.purge_requested",
            Self::TenantPurgeStep => "tenant.purge_step",
            Self::TenantArchived => "tenant.archived",
            Self::TenantPurged => "tenant.purged",
            Self::TenantApiClientCreated => "tenant.api_client_created",
            Self::TenantApiClientSecretRotated => "tenant.api_client_secret_rotated",
            Self::MrenclaveAdded => "enrollment.mrenclave_added",
            Self::MrenclaveRemoved => "enrollment.mrenclave_removed",
            Self::EnclavePolicyAssigned => "enclave.policy_assigned",
            Self::EnclavePolicyCleared => "enclave.policy_cleared",
            Self::EnclaveDeleted => "enclave.deleted",
            Self::WhitelistKeyRegistered => "enrollment.whitelist_key_registered",
            Self::WhitelistSetSigned => "enrollment.whitelist_set_signed",
            Self::PolicySetSigned => "policy.set_signed",
            Self::WhitelistSignatureRequirement => {
                "enrollment.whitelist_signature_requirement"
            }
            Self::CollateralFetched => "collateral.fetched",
            Self::CollateralFetchFailed => "collateral.fetch_failed",
            Self::SecretReleased => "secret.released",
            Self::SecretStored => "secret.stored",
            Self::SecretDeleted => "secret.deleted",
            Self::NodeReinstated => "enclave.node_reinstated",
            Self::CertificatesPurged => "pki.certificates_purged",
            Self::EnclaveMeasurementsResealed => "enclave.measurements_resealed",
            Self::PolicyWhitelistsResealed => "policy.whitelists_resealed",
            Self::EnrolmentCredentialCreated => "enrolment_credential.created",
            Self::EnrolmentCredentialRevoked => "enrolment_credential.revoked",
            Self::EnrolmentCredentialResigned => "enrolment_credential.resigned",
            Self::TenantEnrolmentPolicyChanged => "tenant.enrolment_policy_changed",
            Self::TenantSecretWrapPolicyChanged => "tenant.secret_wrap_policy_changed",
            Self::EnrollmentLegacyTenantAsserted => "enrollment.legacy_tenant_asserted",
            Self::FirmwarePublished => "firmware.published",
            Self::FirmwareUnpublished => "firmware.unpublished",
            Self::TenantStaleRevocationChanged => "tenant.stale_revocation_changed",
            Self::SecretPodReleaseRequested => "secret.pod_release_requested",
            Self::DecisionPlaneBundleRecorded => "decision_plane.bundle_recorded",
            Self::DecisionPlaneBundleSuperseded => "decision_plane.bundle_superseded",
            Self::PolicyKeyModeDeclared => "policy.key_mode_declared",
            Self::PolicyKeyModeSuperseded => "policy.key_mode_superseded",
            Self::PolicyImageKindDeclared => "policy.image_kind_declared",
            Self::PlatformPostureChanged => "platform.posture_changed",
            Self::TcbWatchReported => "tcb_watch.reported",
            Self::TcbWatchMailSettingsChanged => "tcb_watch.mail_settings_changed",
            Self::TcbWatchMailTestRequested => "tcb_watch.mail_test_requested",
            Self::TcbWatchBulletinsReported => "tcb_watch.bulletins_reported",
            Self::TcbWatchCaptureStored => "tcb_watch.capture_stored",
            Self::TcbWatchCaptureRead => "tcb_watch.capture_read",
            Self::TcbWatchCaptureDownloaded => "tcb_watch.capture_downloaded",
            Self::TcbWatchCapturesPurged => "tcb_watch.captures_purged",
            Self::TcbBulletinStatusChanged => "tcb_bulletin.status_changed",
            Self::CertWatchReported => "cert_watch.reported",
            Self::CertWatchRequested => "cert_watch.requested",
            Self::CertWatchRequestAnswered => "cert_watch.request_answered",
        };
        write!(f, "{s}")
    }
}

/// Raison de revocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationReason {
    /// Revoquee par un administrateur.
    AdminRevoked,
    /// TCB obsolete.
    TcbOutOfDate,
    /// TCB revoque.
    TcbRevoked,
    /// Heartbeat perdu au-dela de la grace period.
    StaleHeartbeat,
    /// Violation de policy.
    PolicyViolation,
    /// An agent certificate replaced by a renewal or a re-issue, revoked by
    /// enrollment-svc so it stops being admitted at the mTLS serial check.
    ///
    /// Since 2026-09-28. Until then those certificates were revoked as
    /// `admin_revoked`, because the CHECK on `agent_certificates` admitted
    /// only the five values above, and only `revoked_by` told them apart from
    /// an operator's revocation. It names a certificate's fate, not an
    /// enclave's: an enclave is never "superseded", and a revocation request
    /// should not ask for it.
    Superseded,
}

impl fmt::Display for RevocationReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AdminRevoked => write!(f, "admin_revoked"),
            Self::TcbOutOfDate => write!(f, "tcb_out_of_date"),
            Self::TcbRevoked => write!(f, "tcb_revoked"),
            Self::StaleHeartbeat => write!(f, "stale_heartbeat"),
            Self::PolicyViolation => write!(f, "policy_violation"),
            Self::Superseded => write!(f, "superseded"),
        }
    }
}

// =============================================================================
// KMS Key References
// =============================================================================

/// Reference vers une cle dans le KMS OVHcloud.
///
/// SECURITY: Ce struct ne contient JAMAIS de materiel cryptographique.
/// Uniquement un identifiant opaque vers le KMS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRef(String);

impl KeyRef {
    /// Short tenant ID (first 8 hex chars) for OKMS key names (max 32 chars).
    fn short_tid(tenant_id: Uuid) -> String {
        tenant_id.simple().to_string()[..8].to_string()
    }

    /// La region telle qu'elle entre dans un nom de cle : en minuscules.
    ///
    /// # Pourquoi une normalisation et pas une convention
    ///
    /// La region arrive de deux sources qui ne s'accordent pas. `OCCAM_REGION`
    /// vaut `eu-west-gra` - c'est ce que portent `REGION_eu-west-gra_JWT_SIGN`
    /// et l'AC de tenant. `tenants.home_region` vaut `EU-WEST-GRA`, parce que
    /// c'est la chaine qu'un operateur a tapee a la creation du tenant.
    ///
    /// Le 2026-09-22 les deux ont servi le meme jour : la cle PKI d'un tenant
    /// est nee `T_eu-west-gra_…` et ses cles d'audit et de liste blanche
    /// `T_EU-WEST-GRA_…`. Quatre fois dans la journee, la meme divergence a
    /// produit un nom qu'une moitie du produit ecrivait et que l'autre
    /// n'allait pas chercher.
    ///
    /// Une convention ne suffit pas : elle demande que chaque appelant choisisse
    /// la bonne source, et c'est precisement ce qui a rate. Ici il n'y a plus de
    /// choix a faire - les deux sources produisent le meme nom.
    ///
    /// Sans effet sur les cles existantes : `OCCAM_REGION` est deja en
    /// minuscules sur ce deploiement, donc toutes les cles regionales et l'AC de
    /// tenant gardent exactement le nom qu'elles ont.
    fn region(region: &str) -> String {
        region.to_ascii_lowercase()
    }

    // ── Regional keys ───────────────────────────────────────────────

    /// Cle de signature JWT pour une region.
    /// Format: `REGION_<region>_JWT_SIGN`
    #[must_use]
    pub fn jwt_signing(region: &str) -> Self {
        Self(format!("REGION_{}_JWT_SIGN", Self::region(region)))
    }

    /// Cle de chiffrement du PCK cache pour une region.
    /// Format: `REGION_<region>_PCK_ENC`
    #[must_use]
    pub fn pck_cache(region: &str) -> Self {
        Self(format!("REGION_{}_PCK_ENC", Self::region(region)))
    }

    /// Cle de chiffrement du RIM cache pour une region.
    /// Format: `REGION_<region>_RIM_ENC`
    #[must_use]
    pub fn rim_cache(region: &str) -> Self {
        Self(format!("REGION_{}_RIM_ENC", Self::region(region)))
    }

    // ── Tenant keys (per physical machine) ──────────────────────────

    /// Clé CA PKI EC-P256 pour un tenant.
    ///
    /// Format: `T_<region>_<tid8>_PKI`
    ///
    /// Includes region because certificate issuance is region-scoped: each
    /// region has its own CA key so that cross-region certificate chains are
    /// distinguishable.
    ///
    /// Clé ECDSA P-256 de la racine PKI régionale.
    ///
    /// Une seule par région : c'est l'ancre qu'un Relying Party épingle. Les
    /// AC de tenant sont des intermédiaires signés par elle, donc ajouter un
    /// tenant n'ajoute pas une ancre à épingler.
    /// Format : `REGION_<region>_ROOT_PKI`, comme [`Self::rim_cache`].
    ///
    /// Le prefixe etait `R_` jusqu'au 2026-09-22, seul de sa famille a
    /// l'etre - toutes les autres cles regionales disent `REGION_`. Signale
    /// depuis l'UI, ou l'inventaire montrait les deux formes cote a cote.
    ///
    /// **Ce nom ne peut pas etre change seul.** `PkiManager` le RECALCULE a
    /// chaque signature d'AC de tenant, donc le renommer sur une installation
    /// vivante ferait chercher un nom absent, creer une nouvelle racine, et
    /// signer les AC avec une cle que le certificat racine stocke ne porte
    /// pas : toutes les chaines d'agent cesseraient de se verifier. D'ou
    /// [`Self::pki_root_legacy`] et [`crate::kms_client::resolve_pki_root`],
    /// qui vont chercher l'ancien nom quand le nouveau n'existe pas.
    #[must_use]
    pub fn pki_root(region: &str) -> Self {
        Self(format!("REGION_{}_ROOT_PKI", Self::region(region)))
    }

    /// L'ancien nom de la racine PKI regionale, anterieur au 2026-09-22.
    ///
    /// Presente uniquement pour etre RETROUVEE. Rien ne doit la creer : une
    /// installation neuve prend [`Self::pki_root`], une installation existante
    /// garde la cle qu'elle a, et les deux passent par
    /// [`crate::kms_client::resolve_pki_root`].
    ///
    /// Elle disparaitra le jour ou une rotation de racine aura ete faite -
    /// c'est une operation qui reemet toutes les AC de tenant, pas un
    /// renommage, et ce produit ne la propose pas encore.
    #[must_use]
    pub fn pki_root_legacy(region: &str) -> Self {
        Self(format!("R_{}_ROOT_PKI", Self::region(region)))
    }

    /// The OKMS key of the regional root at `epoch` (S-ROOTROT, 2026-11-12).
    ///
    /// Epoch 1 is [`Self::pki_root`], `REGION_<region>_ROOT_PKI`, the name
    /// every root had before a root could be rotated, unchanged; a root still
    /// under the pre-2026-09-22 name `R_…` is found by
    /// [`crate::kms_client::resolve_pki_root`] and keeps it, since its row
    /// names its key. A rotation (`POST /api/v1/pki/root/rotate`) never gives
    /// an existing name new material - audit H6 - it creates the NEXT epoch's
    /// key: `REGION_<region>_E<n>_ROOT_PKI` for `n ≥ 2`. The suffix stays
    /// `_PKI`, so [`Self::rotation_refusal`] refuses to rotate it in place.
    #[must_use]
    pub fn pki_root_at(region: &str, epoch: u32) -> Self {
        if epoch < 2 {
            Self::pki_root(region)
        } else {
            Self(format!("REGION_{}_E{epoch}_ROOT_PKI", Self::region(region)))
        }
    }

    /// Clé ECDSA P-256 de l'AC d'un tenant : celle de l'époque 1,
    /// [`Self::pki_ca_at`] `(…, 1)`.
    #[must_use]
    pub fn pki_ca(tenant_id: Uuid, region: &str) -> Self {
        Self::pki_ca_at(tenant_id, region, 1)
    }

    /// The OKMS key of a tenant CA at `epoch` (2026-10-06).
    ///
    /// Epoch 1 is `T_<region>_<tid8>_PKI`, the name every tenant CA had
    /// before a CA could be rotated, unchanged. A rotation
    /// (`POST /api/v1/pki/rotate`) never gives an existing name new
    /// material - audit H6 refuses that - it creates the NEXT epoch's key:
    /// `T_<region>_<tid8>_E<n>_PKI` for `n ≥ 2`. The suffix stays `_PKI`, so
    /// [`Self::rotation_refusal`] refuses to rotate the new key in place
    /// exactly as it refuses the first.
    #[must_use]
    pub fn pki_ca_at(tenant_id: Uuid, region: &str, epoch: u32) -> Self {
        if epoch <= 1 {
            Self(format!("T_{}_{}_PKI", Self::region(region), Self::short_tid(tenant_id)))
        } else {
            Self(format!(
                "T_{}_{}_E{epoch}_PKI",
                Self::region(region),
                Self::short_tid(tenant_id)
            ))
        }
    }

    /// Clé de chiffrement AES-256 pour un tenant.
    ///
    /// Format: `T_<tid8>_ENC` - **la forme historique**.
    ///
    /// Region-free, and the reason was real: a tenant's encryption key is global
    /// across regions so that encrypted data can be decrypted by any
    /// region-local service that handles that tenant. A name built from the
    /// *service's* region would have broken that; a name built from the
    /// *tenant's* does not, which is what [`Self::tenant_encryption_in`] does
    /// and why the region could be added at all.
    ///
    /// Kept to READ what was sealed before 2026-09-22. Nothing new should be
    /// sealed under it.
    ///
    /// There was a `_named` variant carrying region and host. It had no caller
    /// and was deleted on 2026-09-22 along with the PKI and audit ones: the
    /// family existed only to be called by mistake, and on the PKI side it was -
    /// `tenants.rs` wrote a name OKMS never held, for two years of commits,
    /// because the name was never read back to resolve anything.
    #[must_use]
    pub fn tenant_encryption(tenant_id: Uuid) -> Self {
        Self(format!("T_{}_ENC", Self::short_tid(tenant_id)))
    }

    /// Clé HMAC-SHA-256 pour la chaîne d'intégrité de l'audit log d'un tenant.
    ///
    /// Format: `T_<tid8>_HMAC`
    ///
    /// Intentionally **region-free** for the same reason as `tenant_encryption`:
    /// audit chain verification is per-tenant and must work from any region.
    #[must_use]
    pub fn audit_hmac(tenant_id: Uuid) -> Self {
        Self(format!("T_{}_HMAC", Self::short_tid(tenant_id)))
    }

    /// La cle HMAC de la liste blanche d'un tenant - porte 1.
    ///
    /// Distincte de [`Self::audit_hmac`] et pour la meme raison que les tags
    /// de domaine de `whitelist_integrity` le sont : une cle qui sert a deux
    /// usages laisse un MAC d'un usage etre rejoue dans l'autre. Deux usages,
    /// deux cles, deux domaines.
    ///
    /// Sans region, comme `audit_hmac` : la verification d'une liste blanche
    /// est par tenant et doit marcher depuis n'importe quelle region.
    #[must_use]
    pub fn whitelist_hmac(tenant_id: Uuid) -> Self {
        Self(format!("T_{}_WLMAC", Self::short_tid(tenant_id)))
    }

    /// Cle de chiffrement AES-256 d'un tenant, forme regionale.
    ///
    /// Format : `T_<region>_<tid8>_ENC`. La `region` est celle du **tenant**
    /// (`tenants.home_region`) et jamais celle du service : deux services de
    /// regions differentes qui traitent le meme tenant doivent calculer le meme
    /// nom, sinon l'un chiffre ce que l'autre ne peut pas lire.
    ///
    /// C'est la forme canonique depuis le 2026-09-22. [`Self::tenant_encryption`]
    /// reste pour LIRE ce qui a ete scelle avant - voir la migration dans
    /// `product-documentation`. Les deux coexistent tant qu'il reste une ligne
    /// sous l'ancienne.
    #[must_use]
    pub fn tenant_encryption_in(tenant_id: Uuid, region: &str) -> Self {
        Self(format!("T_{}_{}_ENC", Self::region(region), Self::short_tid(tenant_id)))
    }

    /// Cle HMAC-SHA-256 de la chaine d'audit d'un tenant, forme regionale.
    ///
    /// Format : `T_<region>_<tid8>_HMAC`, region du tenant. Voir
    /// [`Self::tenant_encryption_in`] pour pourquoi ce n'est pas celle du
    /// service.
    ///
    /// **La chaine d'audit n'est pas re-MACee** par la migration : chaque ligne
    /// porte la reference de la cle sous laquelle elle a ete scellee, et les
    /// anciennes restent verifiables sous [`Self::audit_hmac`]. Re-MACer un
    /// journal immuable le ferait prouver que rien n'a change depuis que nous
    /// l'avons re-MACe, ce qui n'est pas ce qu'il est cense prouver.
    #[must_use]
    pub fn audit_hmac_in(tenant_id: Uuid, region: &str) -> Self {
        Self(format!("T_{}_{}_HMAC", Self::region(region), Self::short_tid(tenant_id)))
    }

    /// Cle HMAC de la liste blanche d'un tenant - porte 1, forme regionale.
    ///
    /// Format : `T_<region>_<tid8>_WLMAC`, region du tenant.
    #[must_use]
    pub fn whitelist_hmac_in(tenant_id: Uuid, region: &str) -> Self {
        Self(format!("T_{}_{}_WLMAC", Self::region(region), Self::short_tid(tenant_id)))
    }

    /// Creates a `KeyRef` from a raw key name (e.g. loaded from the DB registry).
    #[must_use]
    pub fn from_name(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    /// Retourne la reference brute de la cle.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Why this key is not rotated through `POST /kms/keys/{name}/rotate`.
    ///
    /// Every key this product creates has its current material pinned
    /// somewhere OKMS does not see, so new material under the same name breaks
    /// something at once (audit H6, 2026-10-03): a PKI key is named by its
    /// certificate and by every certificate it issued, so the next agent leaf
    /// would be signed by a key its issuer certificate does not name and every
    /// agent of the tenant would fail mTLS within one certificate lifetime;
    /// the result-signing key is pinned by every Relying Party; a MAC key has
    /// every row MACed under it; an envelope key's previous version may or
    /// may not stay usable for decryption, which has not been measured on
    /// OKMS. Decided by the name's suffix, which is how every constructor
    /// above writes it; a name none of them writes is not a key this product
    /// knows how to rotate either.
    #[must_use]
    pub fn rotation_refusal(&self) -> &'static str {
        let n = self.0.as_str();
        if n.ends_with("_PKI") {
            "a PKI key: its CA certificate and every certificate it issued name its current public key, \
             so new material would break every agent's mTLS within one certificate lifetime"
        } else if n.ends_with("_JWT_SIGN") {
            "the region's signing key: its public key is pinned by every Relying Party and every client"
        } else if n.ends_with("_HMAC") || n.ends_with("_WLMAC") {
            "a MAC key: every row MACed under its current material would stop verifying"
        } else if n.ends_with("_ENC") {
            "an envelope key: whether OKMS keeps its previous version usable for decryption has not been \
             measured, and everything it wraps would depend on it"
        } else {
            "not a key this product creates, so not one it knows how to rotate"
        }
    }
}

impl fmt::Display for KeyRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

// =============================================================================
// Key types for KMS provisioning
// =============================================================================

/// Type de cle a creer dans le KMS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyType {
    /// ECDSA P-256 - pour signatures JWT et PKI CA.
    EcP256,
    /// AES-256-GCM - pour chiffrement tenant et cache.
    Aes256,
    /// Cle symetrique 256 bits de la chaine d'audit.
    ///
    /// Provisionnee comme une cle OKMS `oct` avec les operations
    /// `["encrypt", "decrypt"]` - OKMS n'offre aucune operation MAC. Elle ne
    /// calcule donc pas le HMAC : elle **enveloppe** la cle de chaine, que
    /// `audit-svc` deballe une fois et utilise localement
    /// (`occam_shared::audit_mac`). Le nom de la variante est conserve parce
    /// qu'il decrit ce que la cle protege.
    HmacSha256,
}

impl fmt::Display for KeyType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EcP256 => write!(f, "EC_P256"),
            Self::Aes256 => write!(f, "AES_256"),
            Self::HmacSha256 => write!(f, "HMAC_SHA256"),
        }
    }
}

// =============================================================================
// Secrets - ZeroizeOnDrop
// =============================================================================

/// Materiel cryptographique en memoire - efface automatiquement au drop.
///
/// SECURITY: Ne jamais logger, cloner sans justification, ou ecrire sur disque.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    /// Cree un nouveau secret a partir de bytes.
    #[must_use]
    pub const fn new(data: Vec<u8>) -> Self {
        Self(data)
    }

    /// Acces en lecture seule au contenu.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Longueur du secret.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    /// Retourne `true` si le secret est vide.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SECURITY: ne jamais afficher le contenu
        write!(f, "SecretBytes([REDACTED, {} bytes])", self.0.len())
    }
}

/// Identite mTLS d'un agent - cert + cle privee en memoire.
///
/// SECURITY: ZeroizeOnDrop - jamais sur disque, jamais dans les logs.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MtlsIdentity {
    /// Certificat X.509 (DER).
    pub cert_der: Vec<u8>,
    /// Cle privee de l'agent (ephemere, en memoire uniquement).
    pub private_key: Vec<u8>,
    /// PKCS#8 DER of the P-256 key a released secret is wrapped to.
    ///
    /// Separate from `private_key` on purpose: that one is an ECDSA signing
    /// key used for mTLS, and reusing a signing key for ECDH is the kind of
    /// cross-algorithm reuse that is discouraged even where it is not known
    /// to be broken. Two keys cost one extra keypair per enrolment.
    ///
    /// SECURITY: in memory only, like `private_key`, and redacted by the
    /// `Debug` implementation below. No serde attribute, because
    /// `MtlsIdentity` deliberately derives neither `Serialize` nor
    /// `Deserialize` - a struct holding two private keys should not be one
    /// `to_string` away from a log line.
    pub encryption_private_key: Option<Vec<u8>>,
    /// The 32-byte seed of the X-Wing key a released secret is wrapped to
    /// with `secret_wrap` v2 (2026-10-24, lot PQ-2): its public half was
    /// registered beside the P-256 one, bound with it by the enrolment
    /// binding v3. In memory only, zeroized on drop, redacted by `Debug`.
    pub encryption_xwing_seed: Option<[u8; 32]>,
    /// The 32-byte seed of the MLKEM1024-P384 key a released secret is
    /// wrapped to with `secret_wrap` v3 (2026-12-02, lot PQ-4-KEM): its public
    /// half was registered beside the others, bound with them by the
    /// enrolment binding v4. In memory only, redacted by `Debug`.
    pub encryption_mlkem1024p384_seed: Option<[u8; 32]>,
}

impl fmt::Debug for MtlsIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SECURITY: ne jamais afficher le contenu
        write!(
            f,
            "MtlsIdentity(cert: {} bytes, key: [REDACTED])",
            self.cert_der.len()
        )
    }
}

// =============================================================================
// Error Responses (minimales - jamais de details internes)
// =============================================================================

/// Code d'erreur metier unifie oCCAM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OccamErrorCode {
    /// Quote malformee.
    #[serde(rename = "OCCAM_ERR_001")]
    MalformedQuote,
    /// Cert mTLS expire ou revoque.
    #[serde(rename = "OCCAM_ERR_002")]
    CertExpiredOrRevoked,
    /// Tenant mismatch.
    #[serde(rename = "OCCAM_ERR_003")]
    TenantMismatch,
    /// Role insuffisant.
    #[serde(rename = "OCCAM_ERR_004")]
    InsufficientRole,
    /// Enclave inconnue.
    #[serde(rename = "OCCAM_ERR_005")]
    EnclaveNotFound,
    /// Enclave deja enrollee.
    #[serde(rename = "OCCAM_ERR_006")]
    AlreadyEnrolled,
    /// MRENCLAVE non whiteliste.
    #[serde(rename = "OCCAM_ERR_007")]
    MrenclaveNotWhitelisted,
    /// TCB non conforme.
    #[serde(rename = "OCCAM_ERR_008")]
    TcbNonCompliant,
    /// Violation de policy.
    #[serde(rename = "OCCAM_ERR_009")]
    PolicyViolation,
    /// Enclave revoquee.
    #[serde(rename = "OCCAM_ERR_010")]
    EnclaveRevoked,
    /// Rate limited.
    #[serde(rename = "OCCAM_ERR_011")]
    RateLimited,
    /// KMS indisponible (transitoire).
    #[serde(rename = "OCCAM_ERR_012")]
    KmsUnavailable,
    /// Paire de clés KMS déjà existante pour ce tenant - enrollment dupliqué détecté.
    #[serde(rename = "OCCAM_ERR_013")]
    DuplicateKmsKey,
    /// The request body is invalid - a malformed field, or a combination the
    /// product refuses to persist.
    ///
    /// Added 2026-09-07. There was no code for this at all, so a handler
    /// rejecting a bad body had to borrow one that meant something else:
    /// `PolicyViolation` says an attestation failed a policy, not that a
    /// tenant sent an unusable policy. A caller branching on `errorCode`
    /// could not tell the two apart.
    #[serde(rename = "OCCAM_ERR_014")]
    ValidationFailed,
    /// The addressed resource does not exist, or belongs to another tenant.
    ///
    /// Added 2026-09-09. There was no generic not-found code, so three tenant
    /// routes and the secret delete answered `EnclaveNotFound` for something
    /// that is not an enclave - a client branching on `error_code` could not
    /// tell which kind of thing was absent.
    ///
    /// SECURITY: "does not exist" and "belongs to another tenant" are the
    /// same answer on purpose. Distinguishing them turns this endpoint into a
    /// way to enumerate other tenants' resource ids.
    #[serde(rename = "OCCAM_ERR_015")]
    ResourceNotFound,

    /// The action was not performed: its audit entry could not be stored
    /// (`occam_shared::audit_client::AuditClient::require`), answered 503.
    /// An audit entry is mandatory since 2026-09-28, written before the
    /// action it describes; retrying later is safe, since nothing happened.
    #[serde(rename = "OCCAM_ERR_016")]
    AuditUnavailable,

    /// The policy is retired (2026-10-05, `occam_shared::policy_retirement`):
    /// an enrolment or renewal under it, a secret stored under it, or a
    /// change to it is refused. A new policy is what admits a value again.
    #[serde(rename = "OCCAM_ERR_017")]
    PolicyRetired,

    /// The enrolment's credential was refused, or none was presented to a
    /// tenant that requires one (2026-10-05, `occam_shared::enrolment_credential`).
    /// One message whatever the cause - the cause is in the log and the
    /// audit entry, not in the answer - and final for the agent: it exits
    /// with a status its unit does not restart.
    #[serde(rename = "OCCAM_ERR_018")]
    EnrolmentCredentialRefused,
}

impl fmt::Display for OccamErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = match self {
            Self::MalformedQuote => "OCCAM_ERR_001",
            Self::CertExpiredOrRevoked => "OCCAM_ERR_002",
            Self::TenantMismatch => "OCCAM_ERR_003",
            Self::InsufficientRole => "OCCAM_ERR_004",
            Self::EnclaveNotFound => "OCCAM_ERR_005",
            Self::AlreadyEnrolled => "OCCAM_ERR_006",
            Self::MrenclaveNotWhitelisted => "OCCAM_ERR_007",
            Self::TcbNonCompliant => "OCCAM_ERR_008",
            Self::PolicyViolation => "OCCAM_ERR_009",
            Self::EnclaveRevoked => "OCCAM_ERR_010",
            Self::RateLimited => "OCCAM_ERR_011",
            Self::KmsUnavailable => "OCCAM_ERR_012",
            Self::DuplicateKmsKey => "OCCAM_ERR_013",
            Self::ValidationFailed => "OCCAM_ERR_014",
            Self::ResourceNotFound => "OCCAM_ERR_015",
            Self::AuditUnavailable => "OCCAM_ERR_016",
            Self::PolicyRetired => "OCCAM_ERR_017",
            Self::EnrolmentCredentialRefused => "OCCAM_ERR_018",
        };
        write!(f, "{code}")
    }
}

/// Reponse d'erreur API - toujours minimale.
///
/// SECURITY: Jamais de stack trace, MRENCLAVE, details KMS, ou tenant_id d'un autre tenant.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorResponse {
    /// Code d'erreur metier.
    pub error_code: OccamErrorCode,
    /// Message generique pour le client.
    pub message: String,
    /// Request ID pour correlation audit.
    pub request_id: Uuid,
}

// =============================================================================
// Configuration region
// =============================================================================

/// Configuration d'une region oCCAM.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegionConfig {
    /// Identifiant de la region (ex: "eu-west-1").
    pub region: String,
    /// Endpoint du KMS OVHcloud.
    pub kms_endpoint: String,
    /// Endpoint de la base de donnees.
    pub database_url: String,
    /// Types de TEE CPU supportes dans cette region.
    pub cpu_tee_types: Vec<TeeType>,
    /// Modeles de GPU supportes dans cette region.
    pub gpu_models: Vec<GpuModel>,
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {

    /// Every TEE type, by a match with no wildcard: a type added stops this
    /// test compiling until it is placed in one discovery list.
    fn every_tee_type() -> Vec<super::TeeType> {
        use super::TeeType;
        let all = [
            TeeType::SevSnp,
            TeeType::Tdx,
            TeeType::NvidiaB300Cc,
            TeeType::AmdMi300x,
            TeeType::SevSnpWithNvidiaGpu,
            TeeType::TdxWithNvidiaGpu,
        ];
        for t in all {
            match t {
                TeeType::SevSnp
                | TeeType::Tdx
                | TeeType::NvidiaB300Cc
                | TeeType::AmdMi300x
                | TeeType::SevSnpWithNvidiaGpu
                | TeeType::TdxWithNvidiaGpu => {}
            }
        }
        all.to_vec()
    }

    /// AI-VER-11, lot B300-09: each TEE type is in exactly one of the three
    /// lists the discovery document serves (verified, composites not yet
    /// observed, refused), a verified type is its own CPU half, and no
    /// composite is listed as verified before an observation log (AI-ENG-11).
    #[test]
    fn every_tee_type_is_in_exactly_one_discovery_list() {
        use super::{TeeType, TEE_TYPES_VERIFIED};
        use crate::gpu_evidence::COMPOSITES;
        use crate::tee_type_refusal::REFUSED;
        for t in every_tee_type() {
            let lists = [TEE_TYPES_VERIFIED.contains(&t), COMPOSITES.contains(&t), REFUSED.contains(&t)];
            assert_eq!(lists.iter().filter(|in_it| **in_it).count(), 1, "{t}: {lists:?}");
        }
        for t in TEE_TYPES_VERIFIED {
            assert_eq!(t.cpu_tee(), Some(t), "{t} is verified as its own CPU half");
        }
        for t in COMPOSITES {
            assert!(
                !TEE_TYPES_VERIFIED.contains(&t),
                "{t}: a composite is listed as verified only on an observation log (AI-ENG-11)"
            );
        }
        assert_eq!(TEE_TYPES_VERIFIED, [TeeType::SevSnp, TeeType::Tdx]);
    }

    /// B300-13: `cpu_tee` over every variant, the table written here: a
    /// composite is attested by its own CPU half, each CPU type by itself,
    /// and nothing else by a CPU quote.
    #[test]
    fn cpu_tee_is_the_cpu_half() {
        use super::TeeType;
        let table = [
            (TeeType::SevSnp, Some(TeeType::SevSnp)),
            (TeeType::Tdx, Some(TeeType::Tdx)),
            (TeeType::NvidiaB300Cc, None),
            (TeeType::AmdMi300x, None),
            (TeeType::SevSnpWithNvidiaGpu, Some(TeeType::SevSnp)),
            (TeeType::TdxWithNvidiaGpu, Some(TeeType::Tdx)),
        ];
        for (tee, half) in table {
            assert_eq!(tee.cpu_tee(), half, "{tee}");
        }
    }

    /// The distinction `Unknown` used to swallow.
    ///
    /// Measured on 2026-09-20: a real SEV-SNP enclave, verified to the AMD
    /// root, refused by the `standard` policy that `tpl-sev-snp` ships with,
    /// `fail_reason = "TCB status not acceptable per policy"`. AMD publishes
    /// no TCB-status service, so `Unknown` was the only value the SNP path
    /// could ever produce, and `Standard` refuses it - no SEV-SNP attestation
    /// could pass any policy but `permissive`, on the only hardware path this
    /// product has working.
    ///
    /// The two claims are now separate and this test is what keeps them so.
    #[test]
    fn not_published_passes_standard_and_unknown_still_does_not() {
        assert!(
            TcbPolicy::Standard.accepts(TcbStatus::NotPublished),
            "no manufacturer publishes a status for this platform; there is nothing to be out of date about"
        );
        assert!(
            !TcbPolicy::Standard.accepts(TcbStatus::Unknown),
            "Unknown means a status exists and was not obtained - a fault, and the reason the Intel path fails closed without a PCS key"
        );
    }

    /// `Strict` refuses `NotPublished`, deliberately.
    ///
    /// "The TCB must be proven current" is unanswerable where the manufacturer
    /// publishes no statement, and a refusal is the true answer to the
    /// request. This is not the `SINGLE_SOCKET` trap: that one was the
    /// default, so it rejected everyone silently. `Strict` is an explicit
    /// choice, and an operator who makes it on AMD should learn that they are
    /// asking for something that cannot exist.
    #[test]
    fn strict_refuses_not_published_because_the_proof_does_not_exist() {
        assert!(!TcbPolicy::Strict.accepts(TcbStatus::NotPublished));
        assert!(TcbPolicy::Strict.accepts(TcbStatus::UpToDate));
    }

    /// Permissive is the only one that lets a collateral fault through, and
    /// still never lets a revocation through.
    #[test]
    fn permissive_accepts_both_absences_and_no_revocation() {
        assert!(TcbPolicy::Permissive.accepts(TcbStatus::NotPublished));
        assert!(TcbPolicy::Permissive.accepts(TcbStatus::Unknown));
        assert!(!TcbPolicy::Permissive.accepts(TcbStatus::Revoked));
    }

    /// The wire spelling, which lands in `attestation_records.tcb_status` and
    /// in the attestation result JWT. A rename here is a breaking change for
    /// every Relying Party, so it is asserted rather than assumed.
    #[test]
    fn not_published_spells_itself_the_same_way_everywhere() {
        assert_eq!(TcbStatus::NotPublished.to_string(), "NotPublished");
        assert_eq!(
            serde_json::to_string(&TcbStatus::NotPublished).unwrap(),
            "\"NotPublished\""
        );
    }

    /// Every `RevocationReason` must spell itself the way the database allows.
    ///
    /// `revocation_list.reason` carries a CHECK constraint naming these five
    /// strings exactly, and `enclaves.revoke_reason` is copied into it by a
    /// trigger. On 2026-09-19 the revoke handler formatted this enum with
    /// `{:?}` instead of `Display`, wrote `AdminRevoked`, and every revocation
    /// failed with a constraint violation on a table the failing statement did
    /// not name - so `POST /enclaves/{id}/revoke` had never once succeeded and
    /// nothing said so.
    ///
    /// This is the cheap half of the fix. Renaming a variant now breaks a test
    /// instead of breaking revocation in production, and the list below is the
    /// constraint transcribed, so the two can be compared by eye.
    #[test]
    fn a_revocation_reason_spells_itself_the_way_the_check_constraint_does() {
        // the schema's migration: the two named CHECKs,
        // `revocation_list_reason_allowed` and
        // `agent_certificates_revoke_reason_allowed`, which list the same six.
        let allowed = [
            "admin_revoked",
            "tcb_out_of_date",
            "tcb_revoked",
            "stale_heartbeat",
            "policy_violation",
            "superseded",
        ];

        let every = [
            RevocationReason::AdminRevoked,
            RevocationReason::TcbOutOfDate,
            RevocationReason::TcbRevoked,
            RevocationReason::StaleHeartbeat,
            RevocationReason::PolicyViolation,
            RevocationReason::Superseded,
        ];
        // Exhaustive, so a seventh variant fails to compile here until it is
        // in both lists above - and in the schema's two CHECKs.
        for r in &every {
            match r {
                RevocationReason::AdminRevoked
                | RevocationReason::TcbOutOfDate
                | RevocationReason::TcbRevoked
                | RevocationReason::StaleHeartbeat
                | RevocationReason::PolicyViolation
                | RevocationReason::Superseded => {}
            }
        }
        assert_eq!(every.len(), allowed.len());

        for (reason, expected) in every.iter().zip(allowed.iter()) {
            assert_eq!(&reason.to_string(), expected);
            // The wire form (serde) is the stored form (Display).
            assert_eq!(
                serde_json::to_value(reason).expect("a unit variant serialises"),
                serde_json::json!(expected)
            );
        }

        // And the form that caused it, so nobody reintroduces it believing the
        // two are interchangeable.
        assert_eq!(
            format!("{:?}", RevocationReason::AdminRevoked),
            "AdminRevoked"
        );
        assert!(!allowed.contains(&format!("{:?}", RevocationReason::AdminRevoked).as_str()));
    }

    /// The schema admits every `RevocationReason` and nothing else, in both
    /// tables that store one (their CREATE TABLE in the migration). `superseded` was added
    /// to the enum and the two CHECKs on 2026-09-28; a CHECK that lagged the
    /// enum would fail the revocation that writes the new value.
    #[test]
    fn both_revocation_checks_admit_exactly_the_revocation_reasons() {
        let allowed: Vec<String> = [
            RevocationReason::AdminRevoked,
            RevocationReason::TcbOutOfDate,
            RevocationReason::TcbRevoked,
            RevocationReason::StaleHeartbeat,
            RevocationReason::PolicyViolation,
            RevocationReason::Superseded,
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        let schema = crate::schema_fixture::SCHEMA;
        for name in [
            "revocation_list_reason_allowed",
            "agent_certificates_revoke_reason_allowed",
        ] {
            let mut checks = 0;
            for (at, _) in schema.match_indices(name) {
                // A `DROP CONSTRAINT IF EXISTS <name>;` or a comment naming it
                // is not a definition.
                let Some(body) = schema[at + name.len()..].trim_start().strip_prefix("CHECK") else {
                    continue;
                };
                let open = body.find('(').expect("a CHECK has a parenthesis");
                let mut depth = 0_u32;
                let mut end = open;
                for (i, c) in body[open..].char_indices() {
                    if c == '(' {
                        depth += 1;
                    } else if c == ')' {
                        depth -= 1;
                        if depth == 0 {
                            end = open + i;
                            break;
                        }
                    }
                }
                let check = &body[open..=end];
                for expected in &allowed {
                    assert!(check.contains(&format!("'{expected}'")), "{name} lacks {expected}: {check}");
                }
                assert_eq!(check.matches('\'').count(), 2 * allowed.len(), "{name}: {check}");
                checks += 1;
            }
            assert_eq!(checks, 1, "{name}: one, in its CREATE TABLE");
        }
    }

    /// The `CHECK (...)` bodies of every definition of constraint `name` in
    /// `schema` - a `DROP CONSTRAINT IF EXISTS <name>` or a comment naming it
    /// is not one.
    fn named_checks<'s>(schema: &'s str, name: &str) -> Vec<&'s str> {
        let mut found = Vec::new();
        for (at, _) in schema.match_indices(name) {
            let Some(body) = schema[at + name.len()..].trim_start().strip_prefix("CHECK") else {
                continue;
            };
            let Some(open) = body.find('(') else {
                continue;
            };
            let mut depth = 0_u32;
            for (i, c) in body[open..].char_indices() {
                if c == '(' {
                    depth += 1;
                } else if c == ')' {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        found.push(&body[open..=open + i]);
                        break;
                    }
                }
            }
        }
        found
    }

    /// A Turin TCB level carries its FMC SPL; a Milan or Genoa one keeps the
    /// four fields it always had - no `fmc: null`, no `fmc: 0` - so no token
    /// of those parts changes shape (2026-10-05). An old four-field level
    /// still reads, with no FMC.
    #[test]
    fn the_fmc_level_is_carried_on_turin_only() {
        let genoa = SnpTcbVersion { fmc: None, bl: 9, tee: 0, snp: 23, ucode: 72 };
        assert_eq!(
            serde_json::to_value(genoa).expect("serialises"),
            serde_json::json!({"bl": 9, "tee": 0, "snp": 23, "ucode": 72})
        );
        let turin = SnpTcbVersion { fmc: Some(0), ..genoa };
        assert_eq!(
            serde_json::to_value(turin).expect("serialises"),
            serde_json::json!({"fmc": 0, "bl": 9, "tee": 0, "snp": 23, "ucode": 72})
        );
        let old: SnpTcbVersion =
            serde_json::from_value(serde_json::json!({"bl": 9, "tee": 0, "snp": 23, "ucode": 72}))
                .expect("a four-field level still reads");
        assert_eq!(old, genoa);
        let back: SnpTcbVersion =
            serde_json::from_value(serde_json::to_value(turin).expect("serialises")).expect("reads");
        assert_eq!(back, turin);
    }

    /// F-SIGNTCB: the signing key's level is written as `signing` when the
    /// verifier names it, and absent (never `null`) when it does not, so a
    /// result of a service that predates the field keeps its bytes; a level
    /// set without it still reads, with no signing level.
    #[test]
    fn the_signing_level_is_written_only_when_known() {
        let level = SnpTcbVersion { fmc: None, bl: 9, tee: 0, snp: 23, ucode: 72 };
        let old_shape = SnpTcbLevels {
            reported: level,
            current: level,
            committed: level,
            launch: level,
            signing: None,
        };
        let wire = serde_json::to_value(old_shape).expect("serialises");
        assert!(wire.get("signing").is_none(), "absent, not null: {wire}");
        assert_eq!(
            serde_json::to_string(&old_shape).expect("serialises"),
            concat!(
                r#"{"reported":{"bl":9,"tee":0,"snp":23,"ucode":72},"current":{"bl":9,"tee":0,"snp":23,"ucode":72},"#,
                r#""committed":{"bl":9,"tee":0,"snp":23,"ucode":72},"launch":{"bl":9,"tee":0,"snp":23,"ucode":72}}"#
            )
        );
        let read: SnpTcbLevels = serde_json::from_value(wire).expect("an old result still reads");
        assert_eq!(read, old_shape);

        let signed = SnpTcbLevels { signing: Some(SnpTcbVersion { ucode: 10, ..level }), ..old_shape };
        let wire = serde_json::to_value(signed).expect("serialises");
        assert_eq!(wire["signing"], serde_json::json!({"bl": 9, "tee": 0, "snp": 23, "ucode": 10}));
        let back: SnpTcbLevels = serde_json::from_value(wire).expect("reads");
        assert_eq!(back, signed);
    }

    /// `audit_log.actor_type` admits every `ActorType` and nothing else, in
    /// its CREATE TABLE in the migration. `user` and `client` were added on
    /// 2026-10-05: a CHECK lagging
    /// the enum would refuse the entry, and an audit entry being mandatory,
    /// the action of every tenant user and client with it.
    #[test]
    fn the_actor_type_check_admits_exactly_the_actor_types() {
        let every = [
            ActorType::Admin,
            ActorType::User,
            ActorType::Client,
            ActorType::Agent,
            ActorType::System,
        ];
        // Exhaustive, so a sixth variant fails to compile here until it is in
        // the list above and in the CHECK.
        for a in &every {
            match a {
                ActorType::Admin
                | ActorType::User
                | ActorType::Client
                | ActorType::Agent
                | ActorType::System => {}
            }
        }
        for a in &every {
            // The wire form (serde) is the stored form (Display).
            assert_eq!(
                serde_json::to_value(a).expect("a unit variant serialises"),
                serde_json::json!(a.to_string())
            );
        }
        let schema = crate::schema_fixture::SCHEMA;
        let checks = named_checks(schema, "audit_log_actor_type_allowed");
        assert_eq!(checks.len(), 1, "one, in its CREATE TABLE");
        for check in checks {
            for a in &every {
                assert!(check.contains(&format!("'{a}'")), "the CHECK lacks {a}: {check}");
            }
            assert_eq!(check.matches('\'').count(), 2 * every.len(), "{check}");
        }
    }

    use super::*;

    #[test]
    fn isolation_kind_round_trips_through_its_stored_form() {
        for kind in [GpuIsolationKind::Dedicated, GpuIsolationKind::MultiGpu] {
            assert_eq!(GpuIsolationKind::parse_str(kind.as_str()), Some(kind));
        }
    }

    /// The rows written before 2026-09-13 hold the spellings
    /// `pg_store::isolation_mode_to_str` produced, which name the same kinds
    /// and still read back. MIG is the exception since lot B300-07/08 (D3,
    /// AI-POL-07): refused at read in every spelling, so that a row still
    /// naming it fails its read rather than losing the entry, which would
    /// make the policy more permissive.
    #[test]
    fn mig_is_refused_at_read_since_d3() {
        assert_eq!(
            GpuIsolationKind::parse_str("Dedicated"),
            Some(GpuIsolationKind::Dedicated)
        );
        assert_eq!(
            GpuIsolationKind::parse_str("MultiGpu"),
            Some(GpuIsolationKind::MultiGpu)
        );
        for mig in ["mig", "MIG", "Mig", "m-i-g"] {
            assert_eq!(GpuIsolationKind::parse_str(mig), None, "{mig}");
        }
        assert!(serde_json::from_str::<GpuIsolationKind>("\"mig\"").is_err());
    }

    /// Lot B300-07/08: the kind of an attested set is its count.
    #[test]
    fn the_isolation_kind_of_a_set_is_its_count() {
        assert_eq!(GpuIsolationKind::of_count(0), None);
        assert_eq!(GpuIsolationKind::of_count(1), Some(GpuIsolationKind::Dedicated));
        assert_eq!(GpuIsolationKind::of_count(2), Some(GpuIsolationKind::MultiGpu));
        assert_eq!(GpuIsolationKind::of_count(16), Some(GpuIsolationKind::MultiGpu));
    }

    /// The six TEE types the user kept on 2026-10-13 (lot B300-07/08), and
    /// the four removed refused by serde and by the policy reader, in any
    /// case: an unknown type, as SGX has been since 2026-10-02.
    #[test]
    fn the_tee_types_are_the_six_the_user_kept() {
        let kept = [
            TeeType::SevSnp,
            TeeType::Tdx,
            TeeType::NvidiaB300Cc,
            TeeType::AmdMi300x,
            TeeType::SevSnpWithNvidiaGpu,
            TeeType::TdxWithNvidiaGpu,
        ];
        // Exhaustive: a seventh variant fails to compile here.
        for t in &kept {
            match t {
                TeeType::SevSnp
                | TeeType::Tdx
                | TeeType::NvidiaB300Cc
                | TeeType::AmdMi300x
                | TeeType::SevSnpWithNvidiaGpu
                | TeeType::TdxWithNvidiaGpu => {}
            }
        }
        let names: Vec<String> = kept
            .iter()
            .map(|t| serde_json::to_value(t).unwrap().as_str().unwrap().to_owned())
            .collect();
        assert_eq!(
            names,
            [
                "SEV_SNP",
                "TDX",
                "NVIDIA_B300_CC",
                "AMD_MI300X",
                "SEV_SNP_WITH_NVIDIA_GPU",
                "TDX_WITH_NVIDIA_GPU"
            ]
        );
        for removed in ["NVIDIA_H100_CC", "NVIDIA_H200_CC", "NVIDIA_B100_CC", "NVIDIA_B200_CC"] {
            assert!(serde_json::from_value::<TeeType>(serde_json::json!(removed)).is_err(), "{removed}");
            assert!(crate::policy_rules::parse_tee_type(removed).is_err(), "{removed}");
            let lower = removed.to_ascii_lowercase();
            assert!(crate::policy_rules::parse_tee_type(&lower).is_err(), "{lower}");
        }
        assert_eq!(kept.iter().filter(|t| t.is_gpu_only()).count(), 1);
        assert!(TeeType::NvidiaB300Cc.is_gpu_only());
    }

    #[test]
    fn an_unknown_isolation_mode_is_refused_not_ignored() {
        assert_eq!(GpuIsolationKind::parse_str("passthrough"), None);
        assert_eq!(GpuIsolationKind::parse_str(""), None);
        assert!(serde_json::from_str::<GpuIsolationKind>("\"passthrough\"").is_err());
    }

    /// A policy and a report must name a mode identically, or a policy that
    /// allows `mig` would not match a report that is in MIG.
    #[test]
    fn a_kind_serialises_as_the_report_tags_the_mode() {
        let kind = serde_json::to_string(&GpuIsolationKind::MultiGpu).unwrap();
        assert_eq!(kind, "\"multi_gpu\"");

        let mode = serde_json::to_value(GpuIsolationMode::MultiGpu {
            count: 2,
            gpu_ids: vec!["a".to_owned(), "b".to_owned()],
        })
        .unwrap();
        assert_eq!(mode["mode"], "multi_gpu");
        assert_eq!(
            GpuIsolationKind::parse_str(mode["mode"].as_str().unwrap()),
            Some(GpuIsolationKind::MultiGpu)
        );
    }

    #[test]
    fn the_kind_of_a_mode_ignores_its_runtime_detail() {
        let multi = GpuIsolationMode::MultiGpu {
            count: 8,
            gpu_ids: vec!["a".to_owned(); 8],
        };
        assert_eq!(GpuIsolationKind::of(&multi), GpuIsolationKind::MultiGpu);
        assert_eq!(
            GpuIsolationKind::of(&GpuIsolationMode::Dedicated),
            GpuIsolationKind::Dedicated
        );
    }

    /// `Display` and the serde rename are the same string written twice.
    ///
    /// They are not interchangeable spellings of a label: `Display` is what
    /// reaches the database (`audit-svc/src/pg_engine.rs` binds
    /// `action.to_string()`), and the serde rename is what leaves the API and
    /// what the dashboard keys its severity map on. If the two ever disagree
    /// for a variant, rows are stored under one name and filtered under
    /// another, and the entry simply stops being findable.
    ///
    /// This is the repository's recurring defect class - two ends that must
    /// agree, with nothing holding them together - so it gets a check rather
    /// than a convention.
    ///
    /// What the compiler forces, and what it cannot.
    ///
    /// It forces the `Display` arm - that is how `KeyDeleted` was caught, and
    /// again `CertRevoked` on 2026-09-19. It cannot force the list below: a
    /// variant added to the enum and to `Display` but never listed here would
    /// leave this test green while covering one case fewer.
    ///
    /// So the list is held to the enum by
    /// `every_audit_action_variant_is_listed_in_the_display_test`, which reads
    /// this file's own source rather than trusting anybody to remember. The
    /// same trick keeps a removed constant out of `collateral_client.rs`.
    #[test]
    fn display_is_the_serde_name_for_every_audit_action() {
        for action in [
            AuditAction::EnrollmentCompleted,
            AuditAction::EnrollmentRejected,
            AuditAction::AttestationCompleted,
            AuditAction::AttestationFailed,
            AuditAction::CertRenewed,
            AuditAction::CertReissued,
            AuditAction::EnclaveRevoked,
            AuditAction::CertRevoked,
            AuditAction::PolicyCreated,
            AuditAction::PolicyUpdated,
            AuditAction::PolicyDeleted,
            AuditAction::PolicyRetired,
            AuditAction::PkiRotation,
            AuditAction::PkiRootRotation,
            AuditAction::PkiRootRetired,
            AuditAction::AuditExportRequested,
            AuditAction::TenantCreated,
            AuditAction::TenantDeleted,
            AuditAction::AirGapEnabled,
            AuditAction::AirGapDisabled,
            AuditAction::AdminSessionStarted,
            AuditAction::KeyRotated,
            AuditAction::KeyDeleted,
            AuditAction::AttestationRecordsPurged,
            AuditAction::AttestationJwtAccessed,
            AuditAction::AuditLogsPurged,
            AuditAction::ReAttestationRequested,
            AuditAction::TenantKeysProvisioned,
            AuditAction::TenantRestored,
            AuditAction::TenantPurgeRequested,
            AuditAction::TenantPurgeStep,
            AuditAction::TenantArchived,
            AuditAction::TenantPurged,
            AuditAction::TenantApiClientCreated,
            AuditAction::TenantApiClientSecretRotated,
            AuditAction::MrenclaveAdded,
            AuditAction::MrenclaveRemoved,
            AuditAction::EnclavePolicyAssigned,
            AuditAction::EnclavePolicyCleared,
            AuditAction::EnclaveDeleted,
            AuditAction::WhitelistKeyRegistered,
            AuditAction::WhitelistSetSigned,
            AuditAction::PolicySetSigned,
            AuditAction::WhitelistSignatureRequirement,
            AuditAction::CollateralFetched,
            AuditAction::CollateralFetchFailed,
            AuditAction::SecretReleased,
            AuditAction::SecretStored,
            AuditAction::SecretDeleted,
            AuditAction::NodeReinstated,
            AuditAction::CertificatesPurged,
            AuditAction::EnclaveMeasurementsResealed,
            AuditAction::PolicyWhitelistsResealed,
            AuditAction::EnrolmentCredentialCreated,
            AuditAction::EnrolmentCredentialRevoked,
            AuditAction::EnrolmentCredentialResigned,
            AuditAction::TenantEnrolmentPolicyChanged,
            AuditAction::TenantSecretWrapPolicyChanged,
            AuditAction::EnrollmentLegacyTenantAsserted,
            AuditAction::FirmwarePublished,
            AuditAction::FirmwareUnpublished,
            AuditAction::TenantStaleRevocationChanged,
            AuditAction::SecretPodReleaseRequested,
            AuditAction::DecisionPlaneBundleRecorded,
            AuditAction::DecisionPlaneBundleSuperseded,
            AuditAction::PolicyKeyModeDeclared,
            AuditAction::PolicyKeyModeSuperseded,
            AuditAction::PolicyImageKindDeclared,
            AuditAction::PlatformPostureChanged,
            AuditAction::TcbWatchReported,
            AuditAction::TcbWatchMailSettingsChanged,
            AuditAction::TcbWatchMailTestRequested,
            AuditAction::TcbWatchBulletinsReported,
            AuditAction::TcbWatchCaptureStored,
            AuditAction::TcbWatchCaptureRead,
            AuditAction::TcbWatchCaptureDownloaded,
            AuditAction::TcbWatchCapturesPurged,
            AuditAction::TcbBulletinStatusChanged,
            AuditAction::CertWatchReported,
            AuditAction::CertWatchRequested,
            AuditAction::CertWatchRequestAnswered,
        ] {
            let wire = serde_json::to_value(&action)
                .expect("an audit action is a unit variant and always serialises");
            let wire = wire
                .as_str()
                .expect("a unit variant serialises to a JSON string");

            assert_eq!(
                action.to_string(),
                wire,
                "{action:?} is stored as one string and served as another"
            );

            // And the wire name must parse back, or a filter built from a
            // listed action cannot match the row that action wrote.
            let parsed: AuditAction = serde_json::from_value(serde_json::json!(wire))
                .expect("the name serde writes is a name serde reads");
            assert_eq!(parsed, action);
        }
    }

    /// The list in the test above names every variant of the enum.
    ///
    /// Counted from this file's own source, because Rust cannot enumerate an
    /// enum's variants and a hand-written list is exactly the thing that gets
    /// forgotten. `CertRevoked` was added to the enum on 2026-09-19 and the
    /// compiler caught the missing `Display` arm; nothing would have caught
    /// the missing test entry.
    ///
    /// Counts `#[serde(rename` inside the `AuditAction` block against the
    /// `AuditAction::` mentions inside the array literal above. Both are
    /// literal-counting rather than parsing, which is enough: the failure mode
    /// being guarded against is a forgotten line, not a clever one.
    #[test]
    fn every_audit_action_variant_is_listed_in_the_display_test() {
        const SOURCE: &str = include_str!("types.rs");

        let enum_start = SOURCE
            .find("pub enum AuditAction {")
            .expect("the enum is declared in this file");
        let enum_body = &SOURCE[enum_start..];
        let enum_end = enum_body
            .find("\n}\n")
            .expect("the enum declaration is closed");
        let variants = enum_body[..enum_end]
            .matches("#[serde(rename = \"")
            .count();

        let list_start = SOURCE
            .find("fn display_is_the_serde_name_for_every_audit_action()")
            .expect("the test is declared in this file");
        let list_body = &SOURCE[list_start..];
        let list_end = list_body
            .find("] {")
            .expect("the array literal is closed");
        let listed = list_body[..list_end].matches("AuditAction::").count();

        assert_eq!(
            listed, variants,
            "the enum has {variants} variants and \
             display_is_the_serde_name_for_every_audit_action lists {listed}. \
             A variant missing from that list is a wire name nothing checks."
        );
    }

    /// policy-engine's own API reads this struct. Until 2026-09-24 its insert
    /// did not write the field, and its serde default was `false` while
    /// api-gw's was `true`: the same absent field meant a split secret on one
    /// path and a whole one on the other. Both now read
    /// `default_require_split_secret`, and this holds the struct to it.
    #[test]
    fn an_absent_require_split_secret_is_the_shared_default() {
        let spec: super::PolicySpec = serde_json::from_str(
            r#"{"name":"p","tee_types":[],"mrenclave_whitelist":[],"mrsigner_whitelist":[],
                "min_isvsvn":null,"tcb_policy":"standard","attestation_ttl_secs":3600,
                "cert_ttl_secs":14400,"gpu_policy":null}"#,
        )
        .expect("a policy spec without require_split_secret");
        assert!(spec.require_split_secret, "absent must mean a split secret is required");
        assert_eq!(spec.require_split_secret, super::default_require_split_secret());
    }

    /// A policy written before `require_measured_root` existed reads as not
    /// requiring one, which is what keeps its verdict and its signed digest.
    #[test]
    fn an_absent_require_measured_root_is_the_shared_default() {
        let spec: super::PolicySpec = serde_json::from_str(
            r#"{"name":"p","tee_types":[],"mrenclave_whitelist":[],"mrsigner_whitelist":[],
                "min_isvsvn":null,"tcb_policy":"standard","attestation_ttl_secs":3600,
                "cert_ttl_secs":14400,"gpu_policy":null}"#,
        )
        .expect("a policy spec without require_measured_root");
        assert!(!spec.require_measured_root, "absent must mean no measured root is required");
        assert_eq!(spec.require_measured_root, super::default_require_measured_root());
    }

    /// Since 2026-09-28 a whitelist entry is a hex string of 64 or 96
    /// characters, read whole: no truncation, no other length.
    #[test]
    fn a_policy_spec_whitelist_is_hex_at_either_length() {
        let body = format!(
            r#"{{"name":"p","tee_types":[],"mrenclave_whitelist":["{}","{}"],
                "mrsigner_whitelist":[],"min_isvsvn":null,"tcb_policy":"standard",
                "attestation_ttl_secs":3600,"cert_ttl_secs":14400,"gpu_policy":null}}"#,
            "ab".repeat(48),
            "cd".repeat(32)
        );
        let spec: super::PolicySpec = serde_json::from_str(&body).expect("two measurements");
        assert_eq!(spec.mrenclave_whitelist[0].len(), 48);
        assert_eq!(spec.mrenclave_whitelist[1].len(), 32);
        let bad = body.replace(&"cd".repeat(32), &"cd".repeat(31));
        assert!(serde_json::from_str::<super::PolicySpec>(&bad).is_err());
    }

    /// A result's claims, as JSON, with `nbf` or without it.
    fn result_claims_json(nbf: Option<i64>) -> serde_json::Value {
        let mut claims = serde_json::json!({
            "iss": "https://cp.test.invalid", "sub": "s",
            "jti": "00000000-0000-0000-0000-000000000001",
            "iat": 1_800_000_000_i64, "exp": 1_800_003_600_i64,
            "region": "eu-west-gra", "tee_type": "SEV_SNP",
            "enclave_id": "00000000-0000-0000-0000-000000000002",
            "tenant_id": "00000000-0000-0000-0000-000000000003",
            "cpu_claims": {"tee": "SEV_SNP", "tcb_status": "NotPublished", "measurement": "ab"},
            "gpu_claims": null, "policy_result": "pass",
            "policy_id": "00000000-0000-0000-0000-000000000004",
            "aud": ["https://rp.test.invalid"],
            "eat_profile": "https://cp.test.invalid/eat/profile/v2", "ueid": "01"
        });
        if let Some(nbf) = nbf {
            claims["nbf"] = serde_json::json!(nbf);
        }
        claims
    }

    /// `nbf` (2026-09-28) is written on every result and read back as
    /// written; a result issued before it existed still reads, as no lower
    /// bound - `0`, never a refusal to parse, which would have refused every
    /// secret release for one token lifetime after the deploy.
    #[test]
    fn nbf_round_trips_and_its_absence_reads_as_no_lower_bound() {
        let claims: super::AttestationClaims =
            serde_json::from_value(result_claims_json(Some(1_800_000_000))).expect("claims with nbf");
        assert_eq!(claims.nbf, 1_800_000_000);
        let written = serde_json::to_value(&claims).expect("claims serialise");
        assert_eq!(written["nbf"], 1_800_000_000_i64);
        assert_eq!(written["nbf"], written["iat"]);

        let old: super::AttestationClaims =
            serde_json::from_value(result_claims_json(None)).expect("claims issued before nbf");
        assert_eq!(old.nbf, 0);
        assert_eq!(serde_json::to_value(&old).expect("serialise")["nbf"], 0);
    }
}

#[cfg(test)]
mod rotation_refusal_tests {
    //! Audit H6, 2026-10-03: no product key is rotated in place.
    use super::KeyRef;
    use uuid::Uuid;

    #[test]
    fn every_product_key_is_refused_with_its_own_reason() {
        let t = Uuid::new_v4();
        let pki = KeyRef::pki_ca(t, "eu-west-gra").rotation_refusal();
        let root = KeyRef::pki_root("eu-west-gra").rotation_refusal();
        let jwt = KeyRef::jwt_signing("eu-west-gra").rotation_refusal();
        let mac = KeyRef::audit_hmac_in(t, "eu-west-gra").rotation_refusal();
        let wl = KeyRef::whitelist_hmac_in(t, "eu-west-gra").rotation_refusal();
        let enc = KeyRef::tenant_encryption_in(t, "eu-west-gra").rotation_refusal();
        let pck = KeyRef::pck_cache("eu-west-gra").rotation_refusal();
        assert!(pki.contains("PKI") && root.contains("PKI"));
        assert!(jwt.contains("signing key"));
        assert!(mac.contains("MAC") && wl.contains("MAC"));
        assert!(enc.contains("envelope") && pck.contains("envelope"));
        assert!(KeyRef::from_name("customer-thing").rotation_refusal().contains("not a key"));
    }

    /// A tenant CA rotation creates the next epoch's key (2026-10-06): epoch
    /// 1 keeps the name every tenant CA had, the others carry `_E<n>`, and
    /// every one of them is still a PKI key that is never rotated in place.
    #[test]
    fn a_rotated_tenant_ca_key_is_a_new_name_and_still_refused_in_place() {
        let t = Uuid::from_u128(0xa1b2_c3d4_e5f6_4a7b_8c9d_0e1f_2a3b_4c5d);
        assert_eq!(KeyRef::pki_ca_at(t, "EU-WEST-GRA", 1), KeyRef::pki_ca(t, "eu-west-gra"));
        assert_eq!(KeyRef::pki_ca_at(t, "eu-west-gra", 1).as_str(), "T_eu-west-gra_a1b2c3d4_PKI");
        assert_eq!(KeyRef::pki_ca_at(t, "eu-west-gra", 2).as_str(), "T_eu-west-gra_a1b2c3d4_E2_PKI");
        assert_eq!(KeyRef::pki_ca_at(t, "eu-west-gra", 10).as_str(), "T_eu-west-gra_a1b2c3d4_E10_PKI");
        assert_ne!(KeyRef::pki_ca_at(t, "eu-west-gra", 2), KeyRef::pki_ca_at(t, "eu-west-gra", 3));
        for epoch in [1, 2, 99] {
            let key = KeyRef::pki_ca_at(t, "eu-west-gra", epoch);
            assert_eq!(key.rotation_refusal(), KeyRef::pki_ca(t, "eu-west-gra").rotation_refusal());
        }
    }

    /// S-ROOTROT: a root rotation creates the next epoch's root key.
    ///
    /// Epoch 1 keeps the name every root had, the others carry `_E<n>`, the region
    /// is lowered as in every regional name, and each is a PKI key never
    /// rotated in place.
    ///
    /// To watch it fail: drop the epoch from the `n ≥ 2` name.
    #[test]
    fn s_rootrot_a_rotated_root_key_is_a_new_name_and_the_first_keeps_its_own() {
        assert_eq!(KeyRef::pki_root_at("EU-WEST-GRA", 1), KeyRef::pki_root("eu-west-gra"));
        assert_eq!(KeyRef::pki_root_at("eu-west-gra", 1).as_str(), "REGION_eu-west-gra_ROOT_PKI");
        assert_eq!(KeyRef::pki_root_at("eu-west-gra", 2).as_str(), "REGION_eu-west-gra_E2_ROOT_PKI");
        assert_eq!(KeyRef::pki_root_at("EU-WEST-GRA", 10).as_str(), "REGION_eu-west-gra_E10_ROOT_PKI");
        assert_ne!(KeyRef::pki_root_at("eu-west-gra", 2), KeyRef::pki_root_at("eu-west-gra", 3));
        assert_ne!(KeyRef::pki_root_at("eu-west-gra", 2), KeyRef::pki_root_legacy("eu-west-gra"));
        for epoch in [1, 2, 99] {
            assert_eq!(
                KeyRef::pki_root_at("eu-west-gra", epoch).rotation_refusal(),
                KeyRef::pki_root("eu-west-gra").rotation_refusal()
            );
        }
    }
}
