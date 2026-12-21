//! Erreurs typees oCCAM - thiserror pour les crates library.
//!
//! SECURITY: Les erreurs ne doivent JAMAIS contenir de materiel cryptographique
//! (quote raw, MRENCLAVE, cles, details KMS internes).

use thiserror::Error;
use uuid::Uuid;

use crate::types::{OccamErrorCode, TcbStatus};

/// Erreurs d'attestation - verifier-svc.
#[derive(Error, Debug)]
pub enum AttestationError {
    /// Echec de verification de la quote.
    #[error("Quote verification failed for enclave {enclave_id}: {reason}")]
    QuoteVerificationFailed {
        /// Identifiant de l'enclave.
        enclave_id: Uuid,
        /// Raison generique (sans details internes).
        reason: String,
        // SECURITY: ne jamais inclure le quote raw dans l'erreur
    },

    /// Chaine de certificats PCK invalide.
    #[error("PCK certificate chain invalid: {0}")]
    InvalidPckChain(String),

    /// Statut TCB inacceptable: refused by the verifier before any policy.
    #[error("TCB status unacceptable: {status}")]
    UnacceptableTcbStatus {
        /// Statut TCB observe.
        status: TcbStatus,
        /// Why, for the customer (2026-12-08): its cause and Intel's level,
        /// sent beside `OCCAM_ERR_008` as `tcb_refusal`.
        refusal: Box<crate::tcb_refusal::TcbRefusal>,
    },

    /// Violation de policy.
    #[error("Policy violation: enclave {enclave_id} failed policy {policy_id}")]
    PolicyViolation {
        /// Identifiant de l'enclave.
        enclave_id: Uuid,
        /// Identifiant de la policy.
        policy_id: Uuid,
        // SECURITY: detail de la regle qui a echoue -> audit log uniquement
    },

    /// Echec d'operation KMS.
    #[error("KMS operation failed (key_ref: {key_ref})")]
    KmsFailure {
        /// Reference de la cle KMS.
        key_ref: String,
        /// Erreur source.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    /// Binding de co-attestation CPU+GPU invalide.
    #[error("Co-attestation binding invalid: CPU and GPU reports are not cryptographically bound")]
    InvalidCoAttestationBinding,

    /// Nonce expire (replay detecte).
    #[error("Nonce expired or replayed")]
    NonceExpired,

    /// Format de quote non reconnu.
    #[error("Unknown quote format")]
    UnknownQuoteFormat,

    /// Service de cache PCK indisponible.
    #[error("PCK cache unavailable")]
    PckCacheUnavailable,

    /// Erreur interne.
    #[error("Internal attestation error")]
    Internal(#[from] anyhow::Error),
}

/// Erreurs d'enrollment - enrollment-svc.
#[derive(Error, Debug)]
pub enum EnrollmentError {
    /// MRENCLAVE de l'agent non whiteliste.
    #[error("MRENCLAVE not whitelisted for tenant {tenant_id}")]
    MrenclaveNotWhitelisted {
        /// Identifiant du tenant.
        tenant_id: Uuid,
        // SECURITY: ne pas inclure le MRENCLAVE dans l'erreur
    },

    /// Agent deja enrolle.
    #[error("Agent already enrolled: enclave {enclave_id}")]
    AlreadyEnrolled {
        /// Identifiant de l'enclave existante.
        enclave_id: Uuid,
    },

    /// Echec de verification de la quote d'auto-attestation.
    #[error("Agent self-attestation failed: {reason}")]
    SelfAttestationFailed {
        /// Raison generique.
        reason: String,
    },

    /// Echec de signature du certificat via KMS.
    #[error("Certificate signing failed via KMS")]
    CertSigningFailed(#[source] Box<dyn std::error::Error + Send + Sync>),

    /// Tenant non trouve ou suspendu.
    #[error("Tenant {tenant_id} not found or suspended")]
    TenantUnavailable {
        /// Identifiant du tenant.
        tenant_id: Uuid,
    },

    /// Echec d'attestation sous-jacent.
    #[error("Attestation error during enrollment")]
    AttestationError(#[from] AttestationError),

    /// Erreur de base de donnees.
    #[error("Database error during enrollment")]
    DatabaseError(#[source] Box<dyn std::error::Error + Send + Sync>),

    /// The enclave was revoked while its enrolment was being processed: the
    /// renewal wrote nothing and no certificate is returned.
    #[error("Enclave {enclave_id} is revoked")]
    EnclaveRevoked {
        /// The revoked enclave.
        enclave_id: Uuid,
    },

    /// Tentative de créer des clés KMS qui existent déjà pour ce tenant.
    /// Indique une corruption d'état ou une tentative d'enrollment dupliqué.
    #[error("KMS key pair already exists for tenant {tenant_id}")]
    DuplicateKmsKey {
        /// Identifiant du tenant concerné.
        tenant_id: Uuid,
    },

    /// The enrolment's server nonce is absent, malformed, not ours, or
    /// outside its lifetime (2026-09-29). Checked before the quote is
    /// verified; answered 400 `ValidationFailed` with `reason` as the message,
    /// which names no secret - it says which of those it was.
    #[error("Enrolment nonce refused: {reason}")]
    NonceRefused {
        /// What was wrong with it, for the caller.
        reason: String,
    },

    /// The enrolment's server nonce was already spent: a replayed enrolment,
    /// or a retry of one whose answer was lost (2026-09-29). Answered 403
    /// with `OCCAM_ERR_002`, the status and code `POST /v1/attest` answers a
    /// nonce it will not accept.
    #[error("Enrolment nonce already spent")]
    NonceReplayed,

    /// The enclave is bound to a retired policy, or the measurement is
    /// listed by retired policies only (2026-10-05,
    /// `occam_shared::policy_retirement`). No certificate is issued or
    /// renewed; answered 403 `OCCAM_ERR_017`. `reason` names the policy and
    /// stays in the service's log: the answer carries a generic sentence.
    #[error("Enrolment refused under a retired policy: {reason}")]
    PolicyRetired {
        /// [`crate::policy_retirement::refusal`] or the selection's own
        /// sentence.
        reason: String,
    },

    /// The enrolment's credential was refused, or none was presented to a
    /// tenant that requires one (2026-10-05, `crate::enrolment_credential`).
    /// Answered 403 `OCCAM_ERR_018` with one message whatever the cause;
    /// `cause` ([`crate::enrolment_credential::Refusal::cause`]) stays in the
    /// log and the audit entry, so the answer is no oracle.
    #[error("Enrolment credential refused: {cause}")]
    CredentialRefused {
        /// The refusal's cause, as the audit entry writes it.
        cause: &'static str,
    },

    /// The request names a tenant (`X-Tenant-Id` or the body's `tenant_id`)
    /// other than its enrolment credential's (2026-10-05): a configuration
    /// the operator fixes. Answered 400 `OCCAM_ERR_014`, with a message that
    /// names neither tenant.
    #[error("The request names another tenant than its enrolment credential")]
    CredentialTenantMismatch,

    /// A renewal over mTLS (`POST /v1/enroll/renew`, 2026-10-05) whose quote
    /// does not derive the presented certificate's enclave - another tenant,
    /// another node, another measurement. Answered 403 `OCCAM_ERR_003`: a
    /// rebuilt image enrols anew, with its credential.
    #[error("The renewal's quote is not the certificate's enclave")]
    RenewalNotThisEnclave,

    /// A recovery by attestation refused (R-AGENTRECOVER, 2026-12-21,
    /// `crate::enrolment_recovery`): the certificate presented, its proof,
    /// or the enclave it names. Answered 403 `OCCAM_ERR_002` with one message
    /// starting `recovery refused:` whatever the cause, which stays in the log
    /// and the audit entry; never `OCCAM_ERR_018`, which the agent treats as
    /// final: a refused recovery is followed by an enrolment with the
    /// credential.
    #[error("Enrolment recovery refused: {cause}")]
    RecoveryRefused {
        /// [`crate::enrolment_recovery::RecoveryRefusal::cause`].
        cause: &'static str,
    },

    /// A recovery sent with an enrolment credential or a bootstrap token, or
    /// on the renewal route (R-AGENTRECOVER): one authorisation per request.
    /// Answered 400 `OCCAM_ERR_014`.
    #[error("enrolment_recovery is sent alone: without enrolment_authorization or bootstrap_token, on POST /v1/enroll only")]
    RecoveryNotAlone,

    /// Erreur interne.
    #[error("Internal enrollment error")]
    Internal(#[from] anyhow::Error),
}

/// Erreurs de policy - policy-engine.
#[derive(Error, Debug)]
pub enum PolicyError {
    /// Policy non trouvee.
    #[error("Policy {policy_id} not found")]
    NotFound {
        /// Identifiant de la policy.
        policy_id: Uuid,
    },

    /// Policy invalide (validation echouee).
    #[error("Policy validation failed: {reason}")]
    ValidationFailed {
        /// Raison de l'echec.
        reason: String,
    },

    /// Conflit de nom (unicite tenant+name).
    #[error("Policy name already exists for this tenant")]
    NameConflict,

    /// Erreur d'evaluation Rego.
    #[error("Rego evaluation error: {0}")]
    RegoEvaluation(String),

    /// Erreur de base de donnees.
    #[error("Database error")]
    DatabaseError(#[source] Box<dyn std::error::Error + Send + Sync>),

    /// Erreur interne.
    #[error("Internal policy error")]
    Internal(#[from] anyhow::Error),
}

/// Erreurs de l'audit service.
#[derive(Error, Debug)]
pub enum AuditError {
    /// Erreur de chiffrement des details.
    #[error("Encryption failed for audit entry")]
    EncryptionFailed(#[source] Box<dyn std::error::Error + Send + Sync>),

    /// Rupture de chaine HMAC detectee.
    #[error("HMAC chain integrity violation at seq {seq}")]
    HmacChainBroken {
        /// Numero de sequence ou la rupture est detectee.
        seq: u64,
    },

    /// Erreur d'export.
    #[error("Audit export failed: {reason}")]
    ExportFailed {
        /// Raison de l'echec.
        reason: String,
    },

    /// Erreur de base de donnees.
    #[error("Database error")]
    DatabaseError(#[source] Box<dyn std::error::Error + Send + Sync>),

    /// Erreur interne.
    #[error("Internal audit error")]
    Internal(#[from] anyhow::Error),
}

/// Erreurs JWT - emission et validation.
#[derive(Error, Debug)]
pub enum JwtError {
    /// JWT expire.
    #[error("JWT expired")]
    Expired,

    /// JTI blackliste (revoque).
    #[error("JWT revoked (JTI blacklisted)")]
    Revoked,

    /// Signature invalide.
    #[error("JWT signature invalid")]
    InvalidSignature,

    /// Claims invalides.
    #[error("JWT claims invalid: {reason}")]
    InvalidClaims {
        /// Raison generique.
        reason: String,
    },

    /// Echec de signature KMS.
    #[error("JWT signing failed via KMS")]
    SigningFailed(#[source] Box<dyn std::error::Error + Send + Sync>),

    /// Erreur interne.
    #[error("Internal JWT error")]
    Internal(#[from] anyhow::Error),
}

/// Erreurs de l'agent Data Plane.
#[derive(Error, Debug)]
pub enum AgentError {
    /// Bootstrap echoue.
    #[error("Bootstrap failed: {reason}")]
    BootstrapFailed {
        /// Raison generique.
        reason: String,
    },

    /// Generation de quote echouee.
    #[error("Quote generation failed for TEE {tee_type}: {reason}")]
    QuoteGenerationFailed {
        /// Type de TEE.
        tee_type: String,
        /// Raison generique.
        reason: String,
    },

    /// Device TEE non disponible.
    #[error("TEE device not available: {device}")]
    TeeDeviceUnavailable {
        /// Chemin du device.
        device: String,
    },

    /// Swap detecte sur le noeud.
    #[error("Swap is enabled on this node - refusing to start")]
    SwapEnabled,

    /// Control Plane injoignable.
    #[error("Control plane unreachable")]
    ControlPlaneUnreachable,

    /// Certificat expire.
    #[error("mTLS certificate expired")]
    CertExpired,

    /// The control plane answered 401 to this agent's certificate: it is
    /// revoked, or no longer recognised.
    #[error("the control plane refused this agent's certificate")]
    CredentialRefused,

    /// Erreur interne.
    #[error("Internal agent error")]
    Internal(#[from] anyhow::Error),
}

/// Erreur KMS generique.
#[derive(Error, Debug)]
pub enum KmsError {
    /// Cle non trouvee.
    #[error("Key not found: {key_ref}")]
    KeyNotFound {
        /// Reference de la cle.
        key_ref: String,
    },

    /// Permission refusee.
    #[error("KMS permission denied for key: {key_ref}")]
    PermissionDenied {
        /// Reference de la cle.
        key_ref: String,
    },

    /// Service indisponible.
    #[error("KMS service unavailable")]
    Unavailable,

    /// Erreur de chiffrement.
    #[error("Encryption operation failed")]
    EncryptionFailed(#[source] Box<dyn std::error::Error + Send + Sync>),

    /// Erreur de dechiffrement.
    #[error("Decryption operation failed")]
    DecryptionFailed(#[source] Box<dyn std::error::Error + Send + Sync>),

    /// Erreur de signature.
    #[error("Signing operation failed")]
    SigningFailed(#[source] Box<dyn std::error::Error + Send + Sync>),

    /// Erreur interne.
    #[error("Internal KMS error")]
    Internal(#[from] anyhow::Error),
}

// =============================================================================
// Conversion erreur -> ErrorResponse (API minimale)
// =============================================================================

impl AttestationError {
    /// A refusal of the platform's TCB, its status the refusal's own.
    #[must_use]
    pub fn tcb_refused(refusal: crate::tcb_refusal::TcbRefusal) -> Self {
        Self::UnacceptableTcbStatus {
            status: refusal.status,
            refusal: Box::new(refusal),
        }
    }

    /// A refusal of the platform's TCB with no detail beyond its cause.
    #[must_use]
    pub fn tcb_refused_for(status: TcbStatus, cause: crate::tcb_refusal::TcbRefusalCause) -> Self {
        Self::tcb_refused(crate::tcb_refusal::TcbRefusal::new(status, cause))
    }

    /// The refusal of the platform's TCB this error carries, if it is one.
    #[must_use]
    pub fn tcb_refusal(&self) -> Option<&crate::tcb_refusal::TcbRefusal> {
        match self {
            Self::UnacceptableTcbStatus { refusal, .. } => Some(refusal),
            _ => None,
        }
    }

    /// Convertit en code d'erreur API.
    #[must_use]
    pub const fn error_code(&self) -> OccamErrorCode {
        match self {
            Self::QuoteVerificationFailed { .. }
            | Self::UnknownQuoteFormat
            | Self::InvalidPckChain(_)
            | Self::InvalidCoAttestationBinding
            | Self::NonceExpired => OccamErrorCode::MalformedQuote,
            Self::UnacceptableTcbStatus { .. } => OccamErrorCode::TcbNonCompliant,
            Self::PolicyViolation { .. } => OccamErrorCode::PolicyViolation,
            Self::KmsFailure { .. } | Self::PckCacheUnavailable | Self::Internal(_) => {
                OccamErrorCode::KmsUnavailable
            }
        }
    }
}

impl EnrollmentError {
    /// Convertit en code d'erreur API.
    #[must_use]
    pub const fn error_code(&self) -> OccamErrorCode {
        match self {
            Self::MrenclaveNotWhitelisted { .. } => OccamErrorCode::MrenclaveNotWhitelisted,
            Self::AlreadyEnrolled { .. } => OccamErrorCode::AlreadyEnrolled,
            Self::SelfAttestationFailed { .. } | Self::AttestationError(_) => {
                OccamErrorCode::MalformedQuote
            }
            // A renewal presented by another enclave's certificate is a tenant
            // mismatch too (2026-10-05).
            Self::TenantUnavailable { .. } | Self::RenewalNotThisEnclave => OccamErrorCode::TenantMismatch,
            Self::DuplicateKmsKey { .. } => OccamErrorCode::DuplicateKmsKey,
            // The exact code since 2026-09-28, when a revoked node started being
            // refused at enrolment; it was OCCAM_ERR_002 before.
            Self::EnclaveRevoked { .. } => OccamErrorCode::EnclaveRevoked,
            // Since 2026-09-29. A refused nonce is a request the caller can
            // fix (ask for a new one); a spent one is the answer `/v1/attest`
            // gives a nonce it will not take.
            // A credential of another tenant than the request names: a request
            // the caller can fix as well (2026-10-05).
            Self::NonceRefused { .. } | Self::CredentialTenantMismatch | Self::RecoveryNotAlone => {
                OccamErrorCode::ValidationFailed
            }
            // A refused recovery (R-AGENTRECOVER, 2026-12-21): the certificate
            // presented is expired or refused, the code a spent nonce gets.
            Self::NonceReplayed | Self::RecoveryRefused { .. } => OccamErrorCode::CertExpiredOrRevoked,
            Self::PolicyRetired { .. } => OccamErrorCode::PolicyRetired,
            Self::CredentialRefused { .. } => OccamErrorCode::EnrolmentCredentialRefused,
            Self::CertSigningFailed(_) | Self::DatabaseError(_) | Self::Internal(_) => {
                OccamErrorCode::KmsUnavailable
            }
        }
    }
}
