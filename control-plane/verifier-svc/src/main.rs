//! # oCCAM Verifier Service
//!
//! TEE quote verification service implementing RATS RFC 9334.
//! Verifies AMD SEV-SNP and Intel TDX quotes, and, since B300-13
//! (2026-10-14), the two composite types SEV_SNP_WITH_NVIDIA_GPU and
//! TDX_WITH_NVIDIA_GPU: the CPU quote by its own verifier, then the GPU
//! evidence by NVIDIA's NRAS (route A, `nras`), whose answer is verified and
//! read into `occam_shared::gpu_tcb`'s verdict before any policy. A composite
//! without GPU evidence is verified as its CPU half alone, a CPU-only result
//! (B300-10, the user's decision of 2026-10-14, AI-EVD-06; refused
//! `gpu_evidence::missing` from B300-13 that morning until then); GPU evidence under any other type is refused,
//! never ignored. AMD_MI300X stays refused (`occam_shared::tee_type_refusal`,
//! B300-03b) and a GPU alone too (audit H7). The composites were refused
//! from B300-03b (2026-10-13) until B300-13; B300-03 (2026-10-12) removed
//! the GPU, RIM and co-attestation code nothing reached. Intel SGX was
//! removed on 2026-10-02 (the user's decision); its verifier was never run
//! against an SGX quote.
//!
//! Route B (`local_route`, B300-22, 2026-10-15) verifies the GPUs itself,
//! without NRAS: the evidence through `occam-nvidia-evidence` (`gpu_local`,
//! B300-21b), NVIDIA's RIMs and OCSP answers fetched or read from the cache
//! (`nvidia_collateral`), the same `gpu_tcb` verdict. Which route runs is the
//! deployment's `OCCAM_GPU_ROUTE` (`nras` unless `local`), read once at the
//! start (`occam_shared::gpu_appraisal::route_from_env`), which refuses any
//! other value. The start of the service reads both pinned NVIDIA roots
//! through the crate.
//!
//! ## Security invariants
//!
//! - Never log raw quote bytes.
//! - Never include MRENCLAVE in error messages returned to clients.
//! - All verification failures are explicit (fail-secure).
//! - PCK cache entries are encrypted via KMS (AES-256-GCM).
#![deny(clippy::all, clippy::pedantic, unsafe_code)]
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
#![deny(missing_docs, rust_2018_idioms)]
#![allow(clippy::redundant_pub_crate, clippy::module_name_repetitions)]
#![allow(dead_code)]

mod anchors;
mod chain;
mod collateral_client;
mod crl;
mod gpu_local;
mod intel_collateral;
mod intel_tcb;
mod local_route;
mod nras;
mod nvidia_collateral;
mod pck_cache;
mod pck_ext;
mod qe_cert_data;
mod settings_store;
mod snp_verifier;
mod tdx_verifier;
mod x509_util;

use std::sync::Arc;

use async_trait::async_trait;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

use occam_shared::audit_client::{
    AuditClient, AuditEntry, AuditUnavailable, AUDIT_UNAVAILABLE_MESSAGE,
};
use occam_shared::kms_client::KmsClient;
use occam_shared::types::{ActorType, AuditAction, OccamErrorCode, TcbStatus, TeeType};
use occam_shared::{AttestationError, Measurement};

use crate::collateral_client::{HttpCollateralFetcher, RuntimeSwitchFetcher};
use crate::intel_collateral::IntelCollateral;
use crate::pck_cache::PckCache;
use crate::settings_store::{AirGapSwitch, SystemSettings};
use crate::snp_verifier::SnpVerifier;
use crate::tdx_verifier::TdxVerifier;

// =============================================================================
// QuoteVerifier trait
// =============================================================================

/// Result of a successful TEE quote verification.
///
/// Contains measured values extracted from the quote. SECURITY: this struct
/// is internal only -- fields like `mrenclave` must never appear in client
/// error messages.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationResult {
    /// TCB status determined during verification.
    pub tcb_status: TcbStatus,
    /// The workload's measurement, whole: TDX `MRTD` or SEV-SNP
    /// `MEASUREMENT` (48 bytes). Until 2026-09-28 this was a
    /// `[u8; 32]` and the two SHA-384 values were cut to their first half
    /// (`docs/architecture/measurement-length.md`); the GPU path that wrote
    /// a SHA-256 (32) here was removed on 2026-10-12 (B300-03).
    pub mrenclave: Measurement,
    /// The signer identity, whole: TDX `MROWNER` (48) or SEV-SNP
    /// `ID_KEY_DIGEST` (48).
    pub mrsigner: Measurement,
    /// ISV SVN (Security Version Number) extracted from the quote.
    pub isv_svn: u16,
    /// User-data field embedded in the quote (up to 64 bytes).
    pub user_data: Vec<u8>,
    /// TEE type that was verified.
    pub tee_type: TeeType,
    /// Timestamp when verification was performed.
    pub verified_at: DateTime<Utc>,
    /// Request-scoped identifier for audit correlation.
    pub request_id: Uuid,
    /// The four TCB levels a SEV-SNP report carries. `None` for TDX, whose
    /// reports have no equivalent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snp_tcb: Option<occam_shared::types::SnpTcbLevels>,
    /// The host's memory and power counters as a SEV-SNP report states them
    /// (S-PLATINFO). `None` for TDX.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snp_platform: Option<occam_shared::snp_platform::SnpPlatform>,
    /// What Intel's verdict rests on, for TDX (2026-10-02). `None`
    /// for SEV-SNP, and when the verdict rests on no published level.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intel_tcb: Option<occam_shared::types::IntelTcbClaims>,
    /// A TDX quote's MRTD and RTMR0-3 (2026-10-02); `mrenclave` is their
    /// digest. `None` for every other TEE.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tdx_registers: Option<occam_shared::types::TdxRegisterClaims>,
    /// A composite's GPUs, accepted by route A (B300-13, 2026-10-14): the
    /// composite type, the route and each GPU's summary. `None` for a CPU
    /// type; `tee_type` above stays the CPU type its quote was verified as.
    /// (`enclave_tee_type`, the composite a CPU half was verified for, was a
    /// field here from B300-03 until B300-03b refused the composites.)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu: Option<nras::GpuAppraisal>,
    /// The composite type of an attestation that sent no GPU evidence and
    /// whose CPU quote alone was verified (B300-10, the user's decision of
    /// 2026-10-14, AI-EVD-06): the answer's `tee_type`, `tee_type` above the
    /// CPU half. `None` otherwise; with GPUs, `gpu.composite` names it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_only_composite: Option<TeeType>,
    /// The firmware's posture against the bulletin baseline embedded in
    /// occam-shared (TCB-POSTURE, 2026-11-30, warn only): computed by the
    /// CPU verifier from the levels it decoded, decides nothing here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcb_posture: Option<occam_shared::tcb_baseline::TcbPosture>,
    /// The platform's id (TCB-POSTURE, `tcb_baseline::snp_platform_id`,
    /// `tdx_platform_id`): an operator's key, stored by api-gw in
    /// `attestation_records.platform_id`, never in a token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_id: Option<String>,
}

/// Context carried through the full verification call chain.
///
/// Inspired by Go's `context.Context` pattern: a single typed struct that
/// threads request identity and observability infrastructure through every
/// verification layer without coupling verifiers to the HTTP handler.
///
/// `Arc<AuditClient>` (rather than a reference) avoids lifetime parameter
/// complications with `#[async_trait]` generated code.
#[derive(Clone)]
pub struct VerifyContext {
    /// Request-scoped identifier for audit correlation.
    pub request_id: Uuid,
    /// Owning tenant - `None` when the caller does not provide tenant context.
    pub tenant_id: Option<Uuid>,
    /// Enclave being attested - included in audit entries when present.
    pub enclave_id: Option<Uuid>,
    /// Audit client (shared via `Arc` for cheap cross-layer cloning). Every
    /// entry is `require`d: one that cannot be stored fails the verification.
    pub audit_client: Arc<AuditClient>,
}

impl VerifyContext {
    /// Store a `verifier-svc` entry about collateral, before the collateral
    /// (or its absence) is acted on. Mandatory since 2026-09-28, and since
    /// 2026-10-09 (S-AUDDUP) the only kind of entry this service writes:
    /// the attestation's `attestation.completed` or `attestation.failed` is
    /// the caller's.
    ///
    /// Written only with a tenant context, as it always was: without one
    /// there is no tenant to file it under, and `Ok` is answered.
    ///
    /// # Errors
    ///
    /// [`audit_unavailable`] when the entry was not stored. The caller
    /// returns it, so the verification fails closed and the `/verify`
    /// handler answers 503 `OCCAM_ERR_016`.
    pub async fn require_collateral_audit(
        &self,
        action: AuditAction,
        details: String,
    ) -> Result<(), AttestationError> {
        let Some(tenant_id) = self.tenant_id else {
            return Ok(());
        };
        self.audit_client
            .require(AuditEntry {
                tenant_id,
                actor: ActorType::System,
                actor_id: "verifier-svc".to_string(),
                action,
                enclave_id: self.enclave_id,
                details_plaintext: details.into_bytes(),
            })
            .await
            .map_err(|_| audit_unavailable())
    }
}

/// A digest read out of a quote, as the [`Measurement`] every consumer
/// compares.
///
/// Every caller hands it a fixed-size field of 32 or 48 bytes, so a refusal
/// here is a programming error rather than a property of the quote; it is
/// still an error, not a panic, and it fails the verification closed.
///
/// # Errors
///
/// `AttestationError::Internal` for a length other than 32 or 48.
pub(crate) fn quote_digest(bytes: &[u8]) -> Result<Measurement, AttestationError> {
    Measurement::from_bytes(bytes).map_err(|e| {
        AttestationError::Internal(anyhow::anyhow!(
            "a quote digest of {} bytes is not a measurement: {e}",
            bytes.len()
        ))
    })
}

/// Trait implemented by all TEE-specific quote verifiers.
///
/// Designed for testability: production verifiers perform real cryptographic
/// checks while mock implementations allow deterministic unit testing.
#[async_trait]
pub trait QuoteVerifier: Send + Sync {
    /// Verify a TEE quote and return the extracted measurements.
    ///
    /// # Errors
    ///
    /// Returns `AttestationError` on any verification failure. The error
    /// is deliberately generic to avoid leaking internal TEE state to
    /// callers.
    async fn verify_quote(
        &self,
        quote: &[u8],
        user_data: &[u8],
        ctx: &VerifyContext,
    ) -> Result<VerificationResult, AttestationError>;
}

// =============================================================================
// Application state
// =============================================================================

/// Shared application state threaded through Axum handlers.
pub struct AppState<K: KmsClient> {
    /// AMD SEV-SNP verifier.
    pub snp: SnpVerifier<K>,
    /// Intel TDX verifier.
    pub tdx: TdxVerifier,
    /// Route A (B300-13, 2026-10-14): NVIDIA's NRAS, which verifies a
    /// composite attestation's GPU evidence once its CPU quote has verified,
    /// under the air-gap switch every collateral fetch obeys. The NVIDIA GPU
    /// verifier and the co-attestation verifier of before B300-03 were
    /// fields here, reached by nothing.
    pub(crate) nras: nras::NrasClient<nras::HttpNrasTransport>,
    /// Route B (B300-22, 2026-10-15): this service's own verification of a
    /// composite attestation's GPUs, NVIDIA's RIMs and OCSP answers fetched
    /// under the same air-gap switch and kept in `nvidia_collateral_cache`.
    pub(crate) local: local_route::LocalClient<
        nvidia_collateral::HttpCollateralTransport,
        nvidia_collateral::PgCollateralStore,
    >,
    /// The route the deployment selects (`OCCAM_GPU_ROUTE`, B300-22): the
    /// one [`verify_request`] hands a composite's GPUs to.
    pub(crate) gpu_route: occam_shared::gpu_appraisal::GpuVerdictSource,
    /// Region identifier (e.g. "eu-west-1").
    pub region: String,
    /// Audit client (Arc so it can be shared into VerifyContext). It writes
    /// collateral entries only, each `require`d before the collateral is
    /// acted on: the attestation's own entry is the caller's since
    /// 2026-10-09 (S-AUDDUP, see `answer_verified`).
    pub audit_client: Arc<AuditClient>,
    /// Air-gap mode - when enabled, all external collateral fetches are blocked.
    ///
    /// This used to be a bare `Arc<AtomicBool>` living only in this process,
    /// seeded from `COLLATERAL_FETCH_DISABLED` and stored nowhere, with three
    /// replicas behind one Service: a toggle reached one of them, the other
    /// two went on fetching from the internet, and a restart reverted all
    /// three. It is now one row in `system_settings` that every replica reads;
    /// the `AtomicBool` `RuntimeSwitchFetcher` checks is still there, inside,
    /// and is still the only thing on the fetch path. See `settings_store` for
    /// which value wins and for the staleness window.
    pub air_gap: Arc<AirGapSwitch>,
    /// The database pool, for `/readyz`: the one the air-gap switch and the
    /// PCK cache's shared L2 read through (`PgPool` is an `Arc`, so this is
    /// the same pool, not a second set of connections).
    pub db: sqlx::PgPool,
}

// =============================================================================
// API types
// =============================================================================

/// Request body for `POST /verify`.
///
/// `actor_id` went with this service's outcome entries, its only reader
/// (S-AUDDUP, 2026-10-09). serde ignores a field it does not know, so a
/// caller that still sends one is read as before.
#[derive(Debug, Deserialize)]
pub struct VerifyRequest {
    /// Raw quote bytes (base64 in JSON, deserialized to bytes).
    pub quote: Vec<u8>,
    /// Type of TEE that produced the quote.
    pub tee_type: TeeType,
    /// Optional user-data that should match the quote's report data.
    #[serde(default)]
    pub user_data: Vec<u8>,
    /// The GPU evidence api-gw received, as the agent sent it
    /// (`occam_shared::gpu_evidence::CoAttestation`, B300-05, 2026-10-13):
    /// one type for the agent, api-gw and this service, unknown keys refused.
    /// Required under a composite type and refused under any other (B300-13,
    /// [`verify_with`]): decoded again (`gpu_evidence::decode`), then sent to
    /// NRAS once the CPU quote has verified (route A, `nras`). The bundle it
    /// replaces (`CoAttestationBundle`, removed by lot B300-07/08) was carried
    /// by no caller.
    pub co_attestation: Option<occam_shared::gpu_evidence::CoAttestation>,
    /// The GPU nonce api-gw derived from the server nonce it issued and the
    /// enclave (`gpu_binding::gpu_nonce_hex`, 64 lowercase hex characters),
    /// sent beside `co_attestation` (C-08): the nonce NRAS is sent and every
    /// one of its tokens must carry (AI-BIND-06), never one an evidence
    /// declares. The two travel together.
    #[serde(default)]
    pub gpu_nonce: Option<String>,
    /// Tenant identifier. With one, the collateral entries this verification
    /// writes are filed under it (`VerifyContext::require_collateral_audit`);
    /// without one, as enrollment-svc's own quote checks send, none is
    /// written. The attestation's own entry is the caller's, never this
    /// service's (S-AUDDUP, 2026-10-09).
    pub tenant_id: Option<uuid::Uuid>,
    /// Enclave identifier - named in those collateral entries when present.
    pub enclave_id: Option<uuid::Uuid>,
}

/// Response body for `POST /verify`.
#[derive(Debug, Serialize)]
pub struct VerifyResponse {
    /// Whether verification succeeded.
    pub success: bool,
    /// TCB status (always present).
    pub tcb_status: TcbStatus,
    /// The enclave's TEE type: the composite for a composite whose GPUs
    /// route A accepted (B300-13, 2026-10-14), else the type verified. What
    /// api-gw's policy evaluation and the result read. (A composite was
    /// answered here as such, its CPU half alone verified, from B300-03 to
    /// B300-03b, then refused until B300-13.)
    pub tee_type: TeeType,
    /// Request ID for audit correlation.
    pub request_id: Uuid,
    /// Timestamp of verification.
    pub verified_at: DateTime<Utc>,
    /// Opaque measurement identifier (NOT raw MRENCLAVE).
    pub measurement_id: String,
    /// Opaque signer identifier (NOT raw MRSIGNER / id_key_digest).
    pub signer_id: String,
    /// The four TCB levels, for SEV-SNP.
    ///
    /// Public on purpose, unlike `mrenclave`: a measurement identifies the
    /// workload and is opaque here by design, while a TCB level is a property
    /// of the platform that a relying party needs in order to apply its own
    /// policy instead of trusting this service's single word.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snp_tcb: Option<occam_shared::types::SnpTcbLevels>,
    /// The host's memory and power counters as a SEV-SNP report states them
    /// (S-PLATINFO). `None` for TDX.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snp_platform: Option<occam_shared::snp_platform::SnpPlatform>,
    /// What Intel's verdict rests on, for TDX - public for the same
    /// reason as `snp_tcb`: platform facts a relying party applies its own
    /// policy to (2026-10-02).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub intel_tcb: Option<occam_shared::types::IntelTcbClaims>,
    /// A TDX quote's registers, which `measurement_id` digests (2026-10-02).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tdx_registers: Option<occam_shared::types::TdxRegisterClaims>,
    /// The TEE type the CPU verifier verified (B300-03, 2026-10-12):
    /// `SEV_SNP` or `TDX`, equal to `tee_type` but for a composite (B300-13).
    /// Additive: api-gw reads the body as a JSON value and enrollment-svc's
    /// reader ignores a key it does not know; lot B300-09 reads it for
    /// `cpu_claims.tee`.
    pub cpu_tee_type: TeeType,
    /// A composite's GPUs as route A accepted them (B300-13): the composite,
    /// `source` `nras`, and per GPU its position, declared index, `hwmodel`,
    /// driver and VBIOS versions (AI-VER-09). Absent for a CPU type, so a
    /// CPU attestation's answer keeps its keys.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpu: Option<nras::GpuAppraisal>,
    /// The CPU firmware's posture against the bulletin baseline
    /// (TCB-POSTURE, 2026-11-30), which api-gw copies into
    /// `cpu_claims.tcb_posture` and never computes. Absent when the verifier
    /// computed none, so an answer of before keeps its keys.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcb_posture: Option<occam_shared::tcb_baseline::TcbPosture>,
    /// The platform's id (TCB-POSTURE P3): api-gw stores it beside the
    /// attestation record, for the operator's view; never put in a result.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform_id: Option<String>,
}

/// Minimal error response -- never leaks internal state.
#[derive(Debug, Serialize)]
struct ErrorBody {
    /// Human-readable error class.
    error: String,
    /// Request ID for audit correlation.
    request_id: Uuid,
    /// Machine-readable class of the failure, for the caller's record.
    ///
    /// The `error` string above stays generic on purpose - it must not become
    /// an oracle. That reasoning is about what an untrusted caller learns, and
    /// this endpoint has no untrusted callers: it is internal, behind
    /// `OCCAM_INTERNAL_TOKEN`, and its only caller is api-gw, which returns
    /// its own generic message to the agent regardless of what it reads here.
    ///
    /// What the generic body cost instead was the operator. Every failed
    /// attestation was recorded as `fail / "Verification failed"`, so a floor
    /// set too high, an invalid signature and a rejected nonce were the same
    /// row. On 2026-09-16 a deliberately impossible `OCCAM_SNP_MIN_TCB` was
    /// refused exactly as designed, and the only place that said so was this
    /// service's own log - the history in front of the operator said nothing.
    ///
    /// A code, not a message: `OCCAM_ERR_008` says which class without
    /// carrying the values that produced it.
    error_code: String,
    /// The sentence of a GPU verdict (B300-13): a refusal of
    /// `occam_shared::gpu_tcb` or of NRAS's answer (`nras_refusal`), and
    /// nothing else, which api-gw records as the attestation's `fail_reason`
    /// under its own code (`fail_code::FailCode::is_gpu_verdict`). Every
    /// other refusal stays in this service's log. The sentence carries a
    /// GPU's position and fixed words, never a byte or a string of the
    /// evidence or of NRAS's answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    gpu_refusal: Option<String>,
    /// The route whose verdict `gpu_refusal` is (lot B300-09): `nras` beside
    /// a GPU verdict's sentence, absent otherwise. api-gw writes it into the
    /// attestation's audit details (AI-EAT-06): the route the deployment
    /// selects, `nras` or, since B300-22, `local`.
    #[serde(skip_serializing_if = "Option::is_none")]
    gpu_verdict_source: Option<occam_shared::gpu_appraisal::GpuVerdictSource>,
    /// Why the platform's TCB was refused, beside `OCCAM_ERR_008` and
    /// nothing else (2026-12-08): the status, its cause and Intel's level
    /// (`occam_shared::tcb_refusal`). Its callers hand it to the customer:
    /// enrollment-svc as the answer's sentence, api-gw as the record's
    /// reason. It is the manufacturer's verdict on the caller's own
    /// platform, never a value of this service but the SEV-SNP floor.
    #[serde(skip_serializing_if = "Option::is_none")]
    tcb_refusal: Option<occam_shared::tcb_refusal::TcbRefusal>,
}

// =============================================================================
// Handlers
// =============================================================================

/// Liveness probe (`GET /healthz`): the process is running and serving.
///
/// Deliberately checks nothing else: a liveness probe that fails on a
/// database outage gets the pod restarted, which does not bring the database
/// back.
async fn health() -> impl IntoResponse {
    (StatusCode::OK, Json(serde_json::json!({"status": "ok"})))
}

/// How long `/readyz` waits for `SELECT 1` before answering 503.
///
/// Under the kubelet's default one-second probe timeout, so a database that
/// hangs rather than refuses is reported by this handler, with a log line,
/// instead of by the kubelet giving up on a request that never answered.
/// Without it the pool's own ten-second `acquire_timeout` would decide.
const READYZ_DB_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(800);

/// Readiness probe (`GET /readyz`): can this replica appraise evidence the
/// way the fleet has agreed to?
///
/// Routed to [`health`] until 2026-09-28, so it was a constant 200.
///
/// What it checks is the database, and only the database. This service
/// depends on four things: the database, OKMS, audit-svc and the
/// manufacturers' collateral services. The database is the one whose loss
/// makes a replica diverge from its peers: the air-gap setting is read from
/// it, and once the lease runs out the replica assumes air-gap and stops
/// fetching collateral that the other replicas still fetch; the PCK cache's
/// shared L2 is there too. The other three are deliberately not probed:
/// OKMS for api-gw's reason (a blip would take every replica out at once,
/// and the routes that need it fail closed on their own); audit-svc because
/// it has its own `/readyz` and one outage should not be reported as two;
/// and Intel PCS and AMD KDS because they are on the internet, are
/// legitimately cut off in air-gap mode, and are needed only on a cache miss.
async fn readyz<K: KmsClient + 'static>(State(state): State<Arc<AppState<K>>>) -> StatusCode {
    let probe = sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(&state.db);
    match tokio::time::timeout(READYZ_DB_TIMEOUT, probe).await {
        Ok(Ok(_)) => StatusCode::OK,
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "readiness: database unreachable");
            StatusCode::SERVICE_UNAVAILABLE
        }
        Err(_) => {
            tracing::warn!(
                timeout = ?READYZ_DB_TIMEOUT,
                "readiness: database did not answer in time"
            );
            StatusCode::SERVICE_UNAVAILABLE
        }
    }
}

/// Quote verification endpoint (`POST /verify`).
///
/// Routes to the appropriate TEE-specific verifier based on `tee_type`
/// ([`verify_request`]). The two answers are `answer_verified` and
/// `answer_failed` since 2026-09-28; neither writes an audit entry since
/// 2026-10-09 (S-AUDDUP).
async fn verify_handler<K: KmsClient + 'static>(
    State(state): State<Arc<AppState<K>>>,
    Json(req): Json<VerifyRequest>,
) -> impl IntoResponse {
    let request_id = Uuid::new_v4();
    // Wall time of the whole appraisal, collateral fetches included - a
    // cache miss reaching AMD KDS is the case the histogram exists to show.
    let started = std::time::Instant::now();

    let ctx = VerifyContext {
        request_id,
        tenant_id: req.tenant_id,
        enclave_id: req.enclave_id,
        audit_client: Arc::clone(&state.audit_client),
    };

    // SECURITY: never log raw quote bytes
    tracing::info!(
        request_id = %request_id,
        tee_type = %req.tee_type,
        quote_len = req.quote.len(),
        has_co_attestation = req.co_attestation.is_some(),
        "Verification request received"
    );

    let result = verify_request(&state, &req, &ctx).await;

    // Labels are the TEE type and the verdict only: no tenant id, no
    // enclave id, no measurement. Bounded cardinality, nothing that
    // identifies a customer.
    let elapsed = started.elapsed().as_secs_f64();
    occam_shared::metrics::record_attestation(
        &req.tee_type.to_string(),
        if result.is_ok() { "pass" } else { "fail" },
        elapsed,
    );

    match result {
        Ok(vr) => answer_verified(request_id, elapsed, &vr),
        Err(e) => answer_failed(request_id, &e, state.gpu_route).await,
    }
}

/// The dispatch of `POST /verify`: one arm per TEE type, after three guards.
///
/// A function of its own, out of the handler, so that tests reach the
/// dispatch without a socket; the dispatch itself is [`verify_with`].
///
/// The composites' GPUs go to the route the deployment selects
/// ([`SelectedRoute`], B300-22): route A (NRAS) or route B (`local_route`).
async fn verify_request<K: KmsClient>(
    state: &AppState<K>,
    req: &VerifyRequest,
    ctx: &VerifyContext,
) -> Result<VerificationResult, AttestationError> {
    let gpu = SelectedRoute { route: state.gpu_route, nras: &state.nras, local: &state.local };
    verify_with(&state.snp, &state.tdx, &gpu, req, ctx).await
}

/// The GPU route the deployment selected (B300-22): every call goes to
/// `nras` or to `local` as `route` says, never to the other.
pub(crate) struct SelectedRoute<'a, A: nras::GpuRoute, B: nras::GpuRoute> {
    /// The deployment's setting (`OCCAM_GPU_ROUTE`).
    pub(crate) route: occam_shared::gpu_appraisal::GpuVerdictSource,
    /// Route A.
    pub(crate) nras: &'a A,
    /// Route B.
    pub(crate) local: &'a B,
}

#[async_trait]
impl<A: nras::GpuRoute, B: nras::GpuRoute> nras::GpuRoute for SelectedRoute<'_, A, B> {
    fn source(&self) -> occam_shared::gpu_appraisal::GpuVerdictSource {
        match self.route {
            occam_shared::gpu_appraisal::GpuVerdictSource::Nras => self.nras.source(),
            occam_shared::gpu_appraisal::GpuVerdictSource::Local => self.local.source(),
        }
    }

    async fn appraise(
        &self,
        evidences: &[occam_shared::gpu_evidence::DecodedEvidence],
        arch: nras::NrasArch,
        gpu_nonce_hex: &str,
        ctx: &VerifyContext,
    ) -> Result<nras::AcceptedGpus, AttestationError> {
        match self.route {
            occam_shared::gpu_appraisal::GpuVerdictSource::Nras => {
                self.nras.appraise(evidences, arch, gpu_nonce_hex, ctx).await
            }
            occam_shared::gpu_appraisal::GpuVerdictSource::Local => {
                self.local.appraise(evidences, arch, gpu_nonce_hex, ctx).await
            }
        }
    }
}

/// [`verify_request`]'s dispatch over the verifiers it is given: the
/// service's own `AppState::snp`, `AppState::tdx` and `AppState::nras`, or
/// test doubles, so that a test reaches the success path of every arm
/// without a genuine quote whose collateral is current, and sees which
/// verifier each type reaches (B300-03, 2026-10-12; B300-13, 2026-10-14).
///
/// The guards come first, in this order: a quote larger than any genuine
/// one ([`quote_too_large`], S-QUOTESIZE, 2026-12-12); a request with no
/// `user_data` ([`binds_nothing`]); `co_attestation` without `gpu_nonce` or the reverse
/// ([`evidence_halves_apart`]); GPU evidence under a type that is not a
/// composite ([`gpu_evidence_not_admitted`]), refused rather than ignored,
/// which the SEV-SNP and TDX arms did with a bundle until B300-03. Then:
/// the CPU types to their verifier; a GPU alone refused (audit H7);
/// AMD_MI300X refused ([`tee_type_refused`], B300-03b); a composite to
/// [`verify_composite`] over its CPU half's verifier and route A. A
/// composite was refused here from B300-03b (2026-10-13) until B300-13,
/// and verified as its CPU half alone for one day before (B300-03).
async fn verify_with<S: QuoteVerifier, T: QuoteVerifier, G: nras::GpuRoute>(
    snp: &S,
    tdx: &T,
    gpu: &G,
    req: &VerifyRequest,
    ctx: &VerifyContext,
) -> Result<VerificationResult, AttestationError> {
    match req.tee_type {
        _ if quote_too_large(req) => Err(quote_too_large_refused(req.quote.len())),
        _ if binds_nothing(req) => Err(empty_user_data_refused()),
        _ if evidence_halves_apart(req) => Err(evidence_halves_refused()),
        tee if carries_gpu_evidence(req) && !occam_shared::gpu_evidence::admits_gpu_evidence(tee) => {
            Err(gpu_evidence_not_admitted())
        }
        TeeType::SevSnp => snp.verify_quote(&req.quote, &req.user_data, ctx).await,
        TeeType::Tdx => tdx.verify_quote(&req.quote, &req.user_data, ctx).await,
        TeeType::NvidiaB300Cc => Err(gpu_alone_refused(req.tee_type)),
        TeeType::AmdMi300x => Err(tee_type_refused(req.tee_type)),
        TeeType::SevSnpWithNvidiaGpu => verify_composite(snp, gpu, req, ctx).await,
        TeeType::TdxWithNvidiaGpu => verify_composite(tdx, gpu, req, ctx).await,
    }
}

/// A composite attestation (B300-13, 2026-10-14): its GPU evidence decoded
/// against the GPU nonce api-gw derived, its CPU quote verified by `cpu`
/// (its CPU half's verifier, `TeeType::cpu_tee`), then, and only then, its
/// GPUs by `gpu` (the route the deployment selects, route A or route B since
/// B300-22), whose verdict is `gpu_tcb`'s before any policy. No GPU route is
/// called for a quote that does not verify.
///
/// Without GPU evidence (neither `co_attestation` nor `gpu_nonce`: the
/// dispatch refuses one without the other first) its CPU quote alone is
/// verified, NRAS not asked: a CPU-only composite result
/// ([`verify_cpu_only_composite`], B300-10, the user's decision of
/// 2026-10-14, AI-EVD-06). From B300-13 to B300-10 it was refused with
/// `gpu_evidence::missing`'s sentence, neither verifier asked.
async fn verify_composite<C: QuoteVerifier, G: nras::GpuRoute>(
    cpu: &C,
    gpu: &G,
    req: &VerifyRequest,
    ctx: &VerifyContext,
) -> Result<VerificationResult, AttestationError> {
    let (Some(co), Some(gpu_nonce)) = (&req.co_attestation, &req.gpu_nonce) else {
        return verify_cpu_only_composite(cpu, req, ctx).await;
    };
    let (arch, evidences) = occam_shared::gpu_evidence::decode(co, gpu_nonce).map_err(|refusal| {
        AttestationError::QuoteVerificationFailed {
            enclave_id: Uuid::nil(),
            reason: format!("co_attestation is not what api-gw admitted: {refusal}"),
        }
    })?;
    let mut vr = cpu.verify_quote(&req.quote, &req.user_data, ctx).await?;
    let gpus = gpu.appraise(&evidences, nras::NrasArch::from(arch), gpu_nonce, ctx).await?;
    // The verdict's facts read from the acceptance itself (lot B300-09):
    // `GpuAppraisal::accepted` is the only producer of the answer's `gpu`.
    vr.gpu = Some(nras::GpuAppraisal::accepted(req.tee_type, gpu.source(), gpus.accepted, gpus.gpus));
    Ok(vr)
}

/// A composite attestation without GPU evidence (B300-10, the user's
/// decision of 2026-10-14, AI-EVD-06): its CPU quote verified by `cpu`, its
/// CPU half's verifier, and nothing else; answered under the composite
/// (`cpu_only_composite`) with `cpu_tee_type` the CPU half and no `gpu`.
/// api-gw then issues a CPU-only result (`gpu_claims` null, EAT profile v2),
/// which only a policy's `gpu_required` and a secret's
/// `require_gpu_evidence` refuse: what lets a GPU image's initramfs, which
/// attests without a driver, unlock its root and `/data` and never its
/// weights.
async fn verify_cpu_only_composite<C: QuoteVerifier>(
    cpu: &C,
    req: &VerifyRequest,
    ctx: &VerifyContext,
) -> Result<VerificationResult, AttestationError> {
    let mut vr = cpu.verify_quote(&req.quote, &req.user_data, ctx).await?;
    vr.cpu_only_composite = Some(req.tee_type);
    Ok(vr)
}

/// The answer to a verification that succeeded: the result, and no audit
/// entry of its own.
///
/// The attestation's entry is the caller's since 2026-10-09 (S-AUDDUP).
/// api-gw's `/v1/attest`, the only caller that sends a tenant context,
/// stores its `attestation.completed` or `attestation.failed` - by the
/// verdict it records, with the attestation's id - before it records or
/// answers anything, and answers 503 `OCCAM_ERR_016` without it. Until
/// then this answer stored an `attestation.completed` of its own first
/// (required since 2026-09-28, sent without waiting before), so every
/// attestation was on file twice, and one the policy refused read
/// `attestation.completed` then `attestation.failed` (measured on
/// the reference host on 2026-10-09: 10 attestations, 20 `attestation.completed`).
/// enrollment-svc's own quote checks send no tenant context, and it writes
/// its own entry for the enrolment they are part of. What this service
/// still writes is a collateral entry
/// (`VerifyContext::require_collateral_audit`).
///
/// `tee_type` is the composite of a composite whose GPUs route A accepted
/// (B300-13) or of one verified without GPU evidence (B300-10,
/// `cpu_only_composite`), else the type verified; `cpu_tee_type` is always the CPU type
/// the quote was verified as, and `gpu` the composite's GPUs. From B300-03
/// (2026-10-12) to B300-03b (2026-10-13) `tee_type` named the composite of
/// an enclave verified as its CPU half alone. enrollment-svc reads `success`
/// and the two identifiers.
fn answer_verified(
    request_id: Uuid,
    elapsed: f64,
    vr: &VerificationResult,
) -> axum::response::Response {
    tracing::info!(
        request_id = %request_id,
        tee_type = %vr.tee_type,
        tcb_status = %vr.tcb_status,
        elapsed_secs = elapsed,
        "Verification succeeded"
    );

    // base64url (no padding) of the WHOLE digest: 43 characters for
    // a 32-byte value, 64 for a 48-byte SEV-SNP or TDX one. The
    // readers (enrollment-svc `verifier_client`, api-gw
    // `measurement_hex`) take the length from the decoded bytes.
    let measurement_id = occam_shared::crypto::base64url_encode(vr.mrenclave.as_bytes());
    let signer_id = occam_shared::crypto::base64url_encode(vr.mrsigner.as_bytes());

    let resp = VerifyResponse {
        success: true,
        tcb_status: vr.tcb_status,
        tee_type: vr.gpu.as_ref().map_or_else(|| vr.cpu_only_composite.unwrap_or(vr.tee_type), |g| g.composite),
        request_id: vr.request_id,
        verified_at: vr.verified_at,
        measurement_id,
        signer_id,
        snp_tcb: vr.snp_tcb,
        snp_platform: vr.snp_platform.clone(),
        intel_tcb: vr.intel_tcb.clone(),
        tdx_registers: vr.tdx_registers.clone(),
        cpu_tee_type: vr.tee_type,
        gpu: vr.gpu.clone(),
        tcb_posture: vr.tcb_posture.clone(),
        platform_id: vr.platform_id.clone(),
    };
    (
        StatusCode::OK,
        Json(serde_json::to_value(resp).unwrap_or_default()),
    )
        .into_response()
}

/// The answer to a verification that failed: 400 with the failure's code,
/// and the sentence of a GPU verdict for api-gw to record (`gpu_refusal`,
/// B300-13).
///
/// A verification that failed *because* a collateral entry could not be
/// stored (`is_audit_unavailable`) is answered 503 `OCCAM_ERR_016` instead:
/// that is no verdict on the quote, and api-gw answers it 503 in turn, with
/// nothing recorded (`verifier_audit_refused`). One NRAS could not answer
/// (`nras::is_nras_unavailable`: unreachable, NRAS past 5 s or its keys past
/// 2 s, another attestation's fetch of the keys past 1 s, a 408, 429 or 5xx,
/// a 401 to 407 or 415 denying this service's key, account, URL or headers,
/// another 4xx but 400, 413 and 422, air-gap, the breaker open) is answered
/// 503 `OCCAM_ERR_012` (D7, AI-VER-04), which api-gw answers 503 too, nothing
/// recorded (`verifier_unavailable`).
///
/// No audit entry of its own, for the reason `answer_verified` gives: the
/// refusal's `attestation.failed` is the caller's since 2026-10-09
/// (S-AUDDUP). Until then this answer stored one first, and answered 503
/// when it could not.
///
/// `source` is the GPU route the deployment selects (B300-22): the route a
/// GPU verdict's sentence is named with.
#[allow(
    clippy::unused_async,
    reason = "S-AUDDUP took its only await; occam-shared's fail_code test finds this function by its async signature, and a change to occam-shared moves the agent's measurement"
)]
async fn answer_failed(
    request_id: Uuid,
    e: &AttestationError,
    source: occam_shared::gpu_appraisal::GpuVerdictSource,
) -> axum::response::Response {
    // SECURITY: log the internal error for ops, return generic message
    // to the caller.
    //
    // `error = %e` is the point of that first half, and it was
    // missing: only the code was logged. OCCAM_ERR_001 covers five
    // distinct variants (errors.rs:330) - QuoteVerificationFailed,
    // UnknownQuoteFormat, InvalidPckChain,
    // InvalidCoAttestationBinding, NonceExpired - so the line
    // claimed to serve ops while telling them almost nothing. On
    // 2026-09-14 that cost half an hour of guessing on the first
    // genuine SEV-SNP report this project ever received.
    //
    // The response stays generic; this is the server's own log.
    tracing::warn!(
        request_id = %request_id,
        error_code = %wire_code(e),
        error = %e,
        "Verification failed"
    );

    if is_audit_unavailable(e) {
        return audit_unavailable_response(request_id);
    }
    if nras::is_nras_unavailable(e) || nvidia_collateral::is_cache_unavailable(e) {
        return nras_unavailable_response(request_id);
    }

    let body = ErrorBody {
        error: "Verification failed".to_string(),
        request_id,
        error_code: e.error_code().to_string(),
        gpu_refusal: gpu_refusal_of(e),
        gpu_verdict_source: gpu_verdict_source_of(e, source),
        tcb_refusal: e.tcb_refusal().cloned(),
    };
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::to_value(body).unwrap_or_default()),
    )
        .into_response()
}

// =============================================================================
// Mandatory audit (2026-09-28)
// =============================================================================

/// The attestation error for an audit entry that could not be stored.
///
/// Carried as `AttestationError::Internal` around the [`AuditUnavailable`]
/// marker, because `AttestationError` lives in `occam_shared::errors` and has
/// no variant for it yet; [`is_audit_unavailable`] reads it back, and the
/// `/verify` handler answers it 503 `OCCAM_ERR_016` rather than the 400 every
/// other failure gets.
#[must_use]
pub(crate) fn audit_unavailable() -> AttestationError {
    AttestationError::Internal(anyhow::Error::new(AuditUnavailable))
}

/// Whether this verification failed because an audit entry was not stored.
#[must_use]
pub(crate) fn is_audit_unavailable(e: &AttestationError) -> bool {
    matches!(e, AttestationError::Internal(inner) if inner.downcast_ref::<AuditUnavailable>().is_some())
}

/// The code this error is logged under: `error_code()`, except for an audit
/// entry that could not be stored.
fn wire_code(e: &AttestationError) -> OccamErrorCode {
    if is_audit_unavailable(e) {
        OccamErrorCode::AuditUnavailable
    } else {
        e.error_code()
    }
}

/// The sentence a refusal carries to api-gw (B300-13): a GPU verdict's,
/// recognised by its code (`fail_code::FailCode::is_gpu_verdict`), and no
/// other refusal's.
fn gpu_refusal_of(e: &AttestationError) -> Option<String> {
    match e {
        AttestationError::QuoteVerificationFailed { reason, .. }
            if occam_shared::fail_code::classify(reason).is_gpu_verdict() =>
        {
            Some(reason.clone())
        }
        _ => None,
    }
}

/// The route of the GPU verdict a refusal carries to api-gw (lot B300-09):
/// `source`, the route the deployment selects (B300-22), exactly when
/// [`gpu_refusal_of`] gives a sentence, `None` otherwise.
fn gpu_verdict_source_of(
    e: &AttestationError,
    source: occam_shared::gpu_appraisal::GpuVerdictSource,
) -> Option<occam_shared::gpu_appraisal::GpuVerdictSource> {
    gpu_refusal_of(e).map(|_| source)
}

/// The message of a verification NRAS could not answer.
const GPU_VERIFIER_UNAVAILABLE: &str = "GPU verifier unavailable";

/// 503 `OCCAM_ERR_012` (B300-13, D7): NRAS could not answer, or route B's
/// collateral cache could not be read (B300-22), so there is no verdict on
/// the GPUs and nothing to record; distinct from the audit's 503.
fn nras_unavailable_response(request_id: Uuid) -> axum::response::Response {
    let body = ErrorBody {
        error: GPU_VERIFIER_UNAVAILABLE.to_string(),
        request_id,
        error_code: OccamErrorCode::KmsUnavailable.to_string(),
        gpu_refusal: None,
        gpu_verdict_source: None,
        tcb_refusal: None,
    };
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::to_value(body).unwrap_or_default()),
    )
        .into_response()
}

/// 503 `OCCAM_ERR_016`: nothing was answered because its audit entry could
/// not be stored.
fn audit_unavailable_response(request_id: Uuid) -> axum::response::Response {
    let body = ErrorBody {
        error: AUDIT_UNAVAILABLE_MESSAGE.to_string(),
        request_id,
        error_code: OccamErrorCode::AuditUnavailable.to_string(),
        gpu_refusal: None,
        gpu_verdict_source: None,
        tcb_refusal: None,
    };
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::to_value(body).unwrap_or_default()),
    )
        .into_response()
}

// =============================================================================
// Admin handlers - air-gap mode toggle
// =============================================================================

/// Response body for air-gap admin endpoints.
///
/// `air_gap_mode` and `message` are the two fields api-gw deserialises, and
/// they keep their meaning. The two after them are new and additive: serde
/// ignores fields it does not know, so an older api-gw reads this body exactly
/// as it did before.
#[derive(Debug, Serialize)]
struct AirGapStatus {
    /// Whether air-gap mode is currently active on this replica.
    air_gap_mode: bool,
    /// Human-readable message.
    message: &'static str,
    /// Whether this answer is backed by a successful read of the stored
    /// setting. `false` means the database did not answer and what is being
    /// reported is this replica's last known value, which the lease will turn
    /// into air-gap if it stays unreadable.
    persisted: bool,
    /// Seconds since this replica last read the stored setting successfully.
    /// Zero right after a read; growing means the database is not answering.
    lease_age_secs: i64,
}

/// Message for an active air-gap.
const AIR_GAP_ON: &str = "Air-gap mode ACTIVE - no external collateral fetches";
/// Message for an inactive air-gap.
const AIR_GAP_OFF: &str = "Air-gap mode INACTIVE - external collateral fetches enabled";
/// Message when the setting could not be written.
const AIR_GAP_NOT_STORED: &str =
    "The air-gap setting could not be written, so nothing changed on any replica";

/// Build the standard body from the switch's current state.
fn air_gap_status<K: KmsClient>(state: &AppState<K>, persisted: bool) -> AirGapStatus {
    let enabled = state.air_gap.is_enabled();
    AirGapStatus {
        air_gap_mode: enabled,
        message: if enabled { AIR_GAP_ON } else { AIR_GAP_OFF },
        persisted,
        lease_age_secs: state.air_gap.lease_age_secs(),
    }
}

/// `GET /admin/air-gap` - return current air-gap mode state.
///
/// Read-through: this asks the database rather than reporting the cached
/// value, because it is an operator-facing endpoint called rarely and the
/// question being asked is "what is the fleet's setting", not "what is this
/// pod's copy of it". When the read fails, the cached value is returned with
/// `persisted: false` and its age, rather than an error - an operator
/// diagnosing an outage needs to see what this replica is still enforcing.
async fn get_air_gap_handler<K: KmsClient + 'static>(
    State(state): State<Arc<AppState<K>>>,
) -> impl IntoResponse {
    let persisted = match state.air_gap.refresh().await {
        Ok(_) => true,
        Err(e) => {
            tracing::warn!(
                error = %e,
                "could not read the stored air-gap setting; reporting this replica's own value"
            );
            // Not knowing must never read as "not air-gapped" for longer than
            // the lease, and the poll loop is not the only place that rule is
            // applied: a read here that fails counts as one that failed.
            if state.air_gap.enforce_lease() {
                tracing::error!(
                    "SECURITY: the air-gap setting has been unreadable for longer than the \
                     lease. Assuming air-gap: external collateral fetches are now BLOCKED on \
                     this replica."
                );
            }
            false
        }
    };
    (StatusCode::OK, Json(air_gap_status(&state, persisted)))
}

/// One external service this verifier knows about.
///
/// `consulted` is the field that matters and the reason this type exists.
/// A view that lists URLs without saying which ones are actually called
/// reads as a set of active controls, and some of these are not: the AMD
/// VCEK CRL was listed here as `consulted: false` for a day after the
/// verifier started fetching it, which is the same defect pointing the other
/// way: a control that is enforced and reads as absent.
///
/// `products` exists for the same reason at a smaller scale. A URL template
/// reading `/vcek/v1/{product}/...` tells a reader nothing about which
/// processors are covered, and the page named exactly one generation, in a
/// footnote about `fmcSPL`.
#[derive(Debug, Serialize)]
pub struct CollateralEndpoint {
    /// Manufacturer: `Intel`, `AMD` or `NVIDIA`.
    pub manufacturer: &'static str,
    /// What this endpoint serves.
    pub service_name: String,
    /// The URL, or the template with its parameters where one is per-request.
    pub url: String,
    /// Specification this is built against.
    pub spec_version: &'static str,
    /// Where that specification lives.
    pub spec_url: &'static str,
    /// TEE types whose verification uses it.
    pub tee_types: Vec<&'static str>,
    /// Whether this verifier actually calls it during a verification.
    pub consulted: bool,
    /// The values `{product}` can actually take, where the URL has one.
    ///
    /// Empty for an endpoint with no product segment. For AMD this comes from
    /// `snp_verifier::supported_amd_products`, swept out of the same match
    /// the fetcher resolves with, so the list on the page cannot name a
    /// generation the code cannot reach - or omit one it can.
    pub products: Vec<&'static str>,
    /// Why it is not consulted, or what gates it. `None` when it simply is.
    pub note: Option<String>,
}

/// What this verifier is configured against, as the code has it.
#[derive(Debug, Serialize)]
pub struct CollateralReport {
    /// Air-gap state: `true` blocks every external fetch.
    pub air_gap_mode: bool,
    /// Every endpoint, consulted or not.
    pub endpoints: Vec<CollateralEndpoint>,
}

/// Every collateral endpoint this verifier will reach for, as a list.
///
/// A table of constants with one computed field - the AMD product list is
/// swept from the verifier's own match rather than written down again - and
/// nothing else. It was ninety lines inside `get_collateral_handler`, which
/// made that handler look like it did something complicated; it assembles a
/// list and returns it.
///
/// Takes what it cannot know: whether an Intel PCS subscription key is
/// configured - it is optional, and only changes a sentence - which AMD
/// products the verifier supports, and whether an NRAS service key is
/// configured (optional too).
// Over clippy's 100 since the Intel collateral endpoints joined the table
// (68658d0): one struct literal per endpoint, no control flow. Splitting a
// list of constants across functions would make it harder to read as the
// list it is, which is the reason it was extracted in the first place.
#[allow(clippy::too_many_lines)]
fn collateral_endpoints(
    intel_key: Option<&str>,
    amd_products: &[&'static str],
    nras_key: bool,
    route: occam_shared::gpu_appraisal::GpuVerdictSource,
) -> Vec<CollateralEndpoint> {
    let nras_route = route == occam_shared::gpu_appraisal::GpuVerdictSource::Nras;
    vec![
        CollateralEndpoint {
            manufacturer: "AMD",
            service_name: "AMD KDS - VCEK".to_string(),
            url: format!(
                "{}/{{product}}/{{chip_id}}?fmcSPL=&blSPL=&teeSPL=&snpSPL=&ucodeSPL=",
                collateral_client::AMD_KDS_BASE
            ),
            spec_version: "57230 rev 1.05",
            spec_url: "https://docs.amd.com/v/u/en-US/57230",
            tee_types: vec!["SEV_SNP"],
            consulted: true,
            products: amd_products.to_vec(),
            note: Some(
                "fmcSPL is sent for Turin only; the TCB field layout differs by generation"
                    .to_string(),
            ),
        },
        CollateralEndpoint {
            manufacturer: "AMD",
            service_name: "AMD KDS - ARK/ASK chain".to_string(),
            url: format!("{}/{{product}}/cert_chain", collateral_client::AMD_KDS_BASE),
            spec_version: "57230 rev 1.05",
            spec_url: "https://docs.amd.com/v/u/en-US/57230",
            tee_types: vec!["SEV_SNP"],
            consulted: true,
            products: amd_products.to_vec(),
            note: Some(
                "the ASK is taken from here; the ARK is pinned in this binary and never \
                 taken from the network"
                    .to_string(),
            ),
        },
        CollateralEndpoint {
            manufacturer: "AMD",
            service_name: "AMD KDS - VCEK CRL".to_string(),
            url: format!("{}/{{product}}/crl", collateral_client::AMD_KDS_BASE),
            spec_version: "57230 rev 1.05",
            spec_url: "https://docs.amd.com/v/u/en-US/57230",
            tee_types: vec!["SEV_SNP"],
            consulted: true,
            products: amd_products.to_vec(),
            note: Some(
                "fetched, signature-checked against the certificates in the validated \
                 chain, and cached for 6h. A serial on the list refuses the attestation; \
                 a list that cannot be fetched does not, because KDS answers 429 under \
                 very little load"
                    .to_string(),
            ),
        },
        CollateralEndpoint {
            manufacturer: "Intel",
            service_name: "Intel PCS - TCB info".to_string(),
            url: format!(
                "{}/{{product}}/certification/v4/tcb?fmspc={{fmspc}}",
                collateral_client::INTEL_PCS_HOST
            ),
            spec_version: "v4",
            spec_url: INTEL_PCS_SPEC,
            tee_types: vec!["TDX"],
            consulted: true,
            products: vec!["tdx"],
            note: Some(format!(
                "Intel's signed verdict per platform family. The FMSPC and the TCB are read \
                 from the PCK certificate the quote carries; the document's signature is \
                 checked against the pinned Intel root and its nextUpdate enforced, and for \
                 TDX the TDX module is matched too. Cached 1 h once verified. {}",
                intel_key_note(intel_key)
            )),
        },
        CollateralEndpoint {
            manufacturer: "Intel",
            service_name: "Intel PCS - QE identity".to_string(),
            url: format!(
                "{}/{{product}}/certification/v4/qe/identity",
                collateral_client::INTEL_PCS_HOST
            ),
            spec_version: "v4",
            spec_url: INTEL_PCS_SPEC,
            tee_types: vec!["TDX"],
            consulted: true,
            products: vec!["tdx"],
            note: Some(
                "whether the enclave that signed the QE report is Intel's Quoting Enclave \
                 (MRSIGNER, ISVPRODID, masked MISCSELECT and ATTRIBUTES) and how current it \
                 is. A mismatch refuses the attestation. Cached 1 h once verified"
                    .to_string(),
            ),
        },
        CollateralEndpoint {
            manufacturer: "Intel",
            service_name: "Intel PCS - PCK CRL".to_string(),
            url: format!(
                "{}/sgx/certification/v4/pckcrl?ca={{product}}&encoding=der",
                collateral_client::INTEL_PCS_HOST
            ),
            spec_version: "v4",
            spec_url: INTEL_PCS_SPEC,
            tee_types: vec!["TDX"],
            consulted: true,
            products: vec!["platform", "processor"],
            note: Some(
                "the list of the CA that issued the quote's PCK certificate, signature-checked \
                 against that CA and cached 6 h. A listed serial refuses the attestation; a list \
                 that cannot be fetched does not - the same trade as the AMD list"
                    .to_string(),
            ),
        },
        CollateralEndpoint {
            manufacturer: "Intel",
            service_name: "Intel SGX Root CA CRL".to_string(),
            url: collateral_client::INTEL_ROOT_CA_CRL_URL.to_string(),
            spec_version: "v4",
            spec_url: INTEL_PCS_SPEC,
            tee_types: vec!["TDX"],
            consulted: true,
            products: Vec::new(),
            note: Some(
                "whether the root has revoked the PCK CA; checked against the root pinned in \
                 this binary, never against the copy a quote carries. Cached 6 h, fail-open on \
                 fetch"
                    .to_string(),
            ),
        },
        CollateralEndpoint {
            manufacturer: "Intel",
            service_name: "Intel PCS - PCK certificate".to_string(),
            url: format!(
                "{}/sgx/certification/v4/pckcert",
                collateral_client::INTEL_PCS_HOST
            ),
            spec_version: "v4",
            spec_url: INTEL_PCS_SPEC,
            tee_types: vec!["TDX"],
            consulted: false,
            products: Vec::new(),
            note: Some(
                "not called by this verifier: every Intel ECDSA quote carries its PCK \
                 certificate chain (certification data type 5), validated to the pinned Intel \
                 root, and that certificate carries the FMSPC and TCB the TCB info is matched \
                 on. It is the TDX HOST that fetches it: its quote library (QPL) asks \
                 Intel PCS, or a PCCS, when the QGS builds a quote - measured on a Xeon Gold \
                 6542Y on 2026-10-01, with no subscription key"
                    .to_string(),
            ),
        },
        // Until 2026-10-12 this entry named the RIM service at a URL no
        // fetch had ever reached, with a note true before audit H7 only. It
        // names NRAS since B300-03, and NRAS is called since B300-13
        // (2026-10-14): route A.
        CollateralEndpoint {
            manufacturer: "NVIDIA",
            service_name: "NVIDIA NRAS - GPU attestation (route A)".to_string(),
            url: nras::NRAS_ATTEST_URL.to_string(),
            spec_version: "v4 (claims 4.0)",
            spec_url: NVIDIA_ATTESTATION_SPEC,
            tee_types: vec!["SEV_SNP_WITH_NVIDIA_GPU", "TDX_WITH_NVIDIA_GPU"],
            consulted: nras_route,
            products: Vec::new(),
            note: Some(format!(
                "{}called for every composite attestation carrying GPU evidence, once its CPU \
                 quote has verified; never cached. Unreachable, past 5 s (its \
                 keys past 2 s), a 408, 429 or 5xx, a 401 to 407 or 415 denying this service's \
                 key, account, URL or headers, or air-gap mode: 503 OCCAM_ERR_012, nothing \
                 recorded, and three in a row open a breaker for 60 s, one per replica, shared \
                 by every tenant. A 400, 413 or 422 is NRAS refusing the evidence; another 4xx \
                 is a 503 the breaker does not count. Its tokens are verified against its \
                 published keys and its claims read into the GPU verdict before any policy. {}",
                if nras_route { "" } else { "not called: OCCAM_GPU_ROUTE=local selects route B. When route A is selected, " },
                if nras_key {
                    "OCCAM_NRAS_SERVICE_KEY is set and sent as Authorization: Bearer."
                } else {
                    "No service key is sent (OCCAM_NRAS_SERVICE_KEY unset; NRAS answered without one on 2026-10-12)."
                }
            )),
        },
        CollateralEndpoint {
            manufacturer: "NVIDIA",
            service_name: "NVIDIA NRAS - signing keys (JWKS)".to_string(),
            url: nras::NRAS_JWKS_URL.to_string(),
            spec_version: "RFC 7517",
            spec_url: NVIDIA_ATTESTATION_SPEC,
            tee_types: vec!["SEV_SNP_WITH_NVIDIA_GPU", "TDX_WITH_NVIDIA_GPU"],
            consulted: nras_route,
            products: Vec::new(),
            note: Some(
                "the keys NRAS signs its tokens with: a token's key must be carried by its \
                 x5c[0], issued by x5c[1]; NVIDIA publishes no root for NRAS, so trust rests \
                 on TLS to NRAS and on iss. Kept 1 h, fetched again once on an unknown kid, at \
                 most every 10 s"
                    .to_string(),
            ),
        },
        // Route B (B300-22, 2026-10-15): this service's own verification,
        // selected by OCCAM_GPU_ROUTE=local.
        CollateralEndpoint {
            manufacturer: "NVIDIA",
            service_name: "NVIDIA RIM Service - reference integrity manifests (route B)".to_string(),
            url: format!("{}{{rim_id}}", occam_shared::gpu_appraisal::NVIDIA_RIM_SERVICE_URL),
            spec_version: "TCG RIM (SWID), XML-DSig C14N 1.1 ecdsa-sha384",
            spec_url: NVIDIA_ATTESTATION_SPEC,
            tee_types: vec!["SEV_SNP_WITH_NVIDIA_GPU", "TDX_WITH_NVIDIA_GPU"],
            consulted: !nras_route,
            products: Vec::new(),
            note: Some(format!(
                "{}the driver's and the VBIOS's RIM of each GPU, by identifier, 3 s each, the \
                 signature and its chain to the pinned NVIDIA CoRIM signing Root CA verified, \
                 the measurements compared; kept in nvidia_collateral_cache until the earliest \
                 notAfter of its chain and verified again on every read; a 404 asked again. In \
                 air-gap mode nothing is fetched, a RIM not cached refuses (gpu_tcb_unknown)",
                if nras_route { "not called: OCCAM_GPU_ROUTE is nras. When route B is selected, " } else { "" }
            )),
        },
        CollateralEndpoint {
            manufacturer: "NVIDIA",
            service_name: "NVIDIA OCSP - certificate status (route B)".to_string(),
            url: occam_shared::gpu_appraisal::NVIDIA_OCSP_URL.to_string(),
            spec_version: "RFC 6960, RFC 8954 nonce",
            spec_url: NVIDIA_ATTESTATION_SPEC,
            tee_types: vec!["SEV_SNP_WITH_NVIDIA_GPU", "TDX_WITH_NVIDIA_GPU"],
            consulted: !nras_route,
            products: Vec::new(),
            note: Some(format!(
                "{}the status of every certificate of a device chain but its leaf and its root, \
                 and of a RIM's chain but its root, with a fresh nonce, 3 s each; kept until \
                 its nextUpdate and verified again on every read. certificateHold refuses on its \
                 own (Q-13); no answer that verifies refuses (gpu_tcb_unknown, Q-14). In air-gap \
                 mode nothing is fetched",
                if nras_route { "not called: OCCAM_GPU_ROUTE is nras. When route B is selected, " } else { "" }
            )),
        },
    ]
}

/// NVIDIA's attestation documentation, where NRAS's API and claims are.
const NVIDIA_ATTESTATION_SPEC: &str = "https://docs.nvidia.com/attestation/";

/// Intel PCS v4 API documentation - where each endpoint's parameters and
/// headers are listed, and where the subscription header is listed on none
/// of the ones this verifier calls.
const INTEL_PCS_SPEC: &str =
    "https://api.portal.trustedservices.intel.com/content/documentation.html";

/// The sentence the operator page carries about the subscription key.
///
/// It said "INTEL_PCS_SUBSCRIPTION_KEY is not set, so no fetch is attempted,
/// no SGX or TDX collateral is retrieved, and no TCB status is claimed" until
/// 2026-09-23, and every clause was this service describing its own guard as
/// though it were Intel's requirement.
const fn intel_key_note(intel_key: Option<&str>) -> &'static str {
    if intel_key.is_some() {
        "INTEL_PCS_SUBSCRIPTION_KEY is set and sent as Ocp-Apim-Subscription-Key."
    } else {
        "No subscription key is needed and none is sent (measured 2026-09-23: 200 without one)."
    }
}

/// `GET /admin/collateral` - what this verifier actually calls.
///
/// The control plane used to answer this from a seed row in
/// `collateral_endpoints`, which no verifier has ever read. Two independent
/// values, one displayed and one compiled, free to drift with nothing to
/// notice. This is the single source: the same constants the fetchers use.
async fn get_collateral_handler<K: KmsClient + 'static>(
    State(state): State<Arc<AppState<K>>>,
) -> impl IntoResponse {
    // One reading of the variable, in `collateral_client`, so this page and
    // the fetcher cannot disagree about whether Intel is consulted.
    let intel_key = collateral_client::intel_pcs_key_from_env();

    // Swept from the verifier's own match, not written down again here.
    let amd_products = crate::snp_verifier::supported_amd_products();

    let endpoints = collateral_endpoints(
        intel_key.as_deref(),
        &amd_products,
        state.nras.transport().has_service_key(),
        state.gpu_route,
    );

    (
        StatusCode::OK,
        Json(CollateralReport {
            air_gap_mode: state.air_gap.is_enabled(),
            endpoints,
        }),
    )
}

/// Write the setting and answer, for both toggle endpoints.
///
/// Stored first, honoured second. On this replica the change is immediate; the
/// other two adopt it within one poll interval - 15 s by default, see
/// `settings_store`. It now survives a restart, which is the whole point: the
/// previous implementation lost it on every rollout and said nothing.
///
/// A failed write answers 503 and changes nothing, not even locally. One
/// replica flipped while the stored setting says otherwise, with the operator
/// told "enabled", is the exact state this replaces; a refusal the operator
/// can retry is better than a divergence they cannot see.
async fn toggle_air_gap<K: KmsClient + 'static>(
    state: &Arc<AppState<K>>,
    enabled: bool,
) -> axum::response::Response {
    match state.air_gap.set(enabled, "admin-api").await {
        Ok(()) => {
            if enabled {
                tracing::warn!(
                    "SECURITY: Air-gap mode ENABLED by operator and stored - \
                     Intel PCS / AMD KDS fetches are now BLOCKED on this replica, \
                     and on every other replica within one poll interval"
                );
            } else {
                tracing::info!(
                    "Air-gap mode DISABLED by operator and stored - \
                     Intel PCS / AMD KDS fetches re-enabled"
                );
            }
            (StatusCode::OK, Json(air_gap_status(state, true))).into_response()
        }
        Err(e) => {
            tracing::error!(
                error = %e,
                requested = enabled,
                "could not store the air-gap setting; refusing the toggle rather than \
                 changing this replica alone"
            );
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(AirGapStatus {
                    air_gap_mode: state.air_gap.is_enabled(),
                    message: AIR_GAP_NOT_STORED,
                    persisted: false,
                    lease_age_secs: state.air_gap.lease_age_secs(),
                }),
            )
                .into_response()
        }
    }
}

/// A GPU report on its own, refused (audit H7, 2026-10-03).
///
/// It reached `GpuVerifier::verify_quote`, which reads no `user_data`, so its
/// verdict was bound to no nonce of this service and a report replayed for
/// ever; and `/v1/enroll` and `/v1/attest` passed a GPU type straight
/// through, so the path documented as unreachable was reached. A GPU is
/// attested here only inside a co-attestation, where the CPU report carries
/// the binding.
///
/// GPU evidence inside a co-attestation is verified since B300-13 (route
/// A, NRAS), as the sentence below, frozen by B300-02, says it would be.
fn gpu_alone_refused(tee_type: TeeType) -> AttestationError {
    debug_assert!(tee_type.is_gpu_only());
    AttestationError::QuoteVerificationFailed {
        enclave_id: Uuid::nil(),
        reason: format!(
            "{tee_type} alone is not attested: a GPU report binds no nonce of this service; \
             send it inside a co-attestation (SEV_SNP_WITH_NVIDIA_GPU or TDX_WITH_NVIDIA_GPU)"
        ),
    }
}

/// The largest quote `/verify` reads, in bytes (S-QUOTESIZE, the core
/// security audit of 2026-12-12).
///
/// The route's body may reach axum's 2 MiB, and a TDX quote's certification
/// data was bounded only by the quote's end, so an enrolled agent could hand
/// the certificate parser a PCK "leaf" of hundreds of kilobytes before any
/// signature was checked, a cost that grows faster than its size. Measured
/// with Python on 2026-12-12 on every genuine quote and report in
/// `tests/fixtures/`: the TDX quotes are 4974 to 5243 bytes (versions 4 and
/// 5, the live Xeon 6527P's 5243), the SEV-SNP reports 1184. 32 KiB is six
/// times the largest; `qe_cert_data::MAX_CERTIFICATION_DATA_LEN` bounds the
/// certification data inside it. api-gw's `/v1/attest` is not changed: its
/// refusals are recorded attestations with frozen audit bytes, and this
/// bound, one hop later, refuses the same quotes before they are parsed.
const MAX_QUOTE_LEN: usize = 32 * 1024;

/// Whether a `/verify` request's quote is larger than [`MAX_QUOTE_LEN`].
const fn quote_too_large(req: &VerifyRequest) -> bool {
    req.quote.len() > MAX_QUOTE_LEN
}

/// The refusal of a `/verify` request whose quote is larger than
/// [`MAX_QUOTE_LEN`], before any verifier reads it.
fn quote_too_large_refused(len: usize) -> AttestationError {
    AttestationError::QuoteVerificationFailed {
        enclave_id: Uuid::nil(),
        reason: format!(
            "the quote is {len} bytes, more than the {MAX_QUOTE_LEN} this verifier reads \
             (a genuine quote is under 6 KiB)"
        ),
    }
}

/// Whether a `/verify` request carries no `user_data`, so its quote would be
/// checked against nothing this service chose.
///
/// The SEV-SNP and TDX verifiers skip the `REPORT_DATA` comparison on an
/// empty block (`if !user_data.is_empty() && !binds(..)`): the
/// `/collateral/snp` path relies on that, since it verifies a peer guest's
/// report whose `REPORT_DATA` is a key binding checked by its caller. Over
/// `/verify` an empty block made any genuine quote - replayed, or another
/// workload's - verify (audit of 2026-10-03, medium). Both production
/// callers always send one: enrollment-svc refuses an empty block itself
/// (`verifier_client.rs`), api-gw's attest path sends `attest_user_data`.
/// Refused here, at the network boundary, since 2026-10-05.
const fn binds_nothing(req: &VerifyRequest) -> bool {
    req.user_data.is_empty()
}

/// The refusal of a `/verify` request with no `user_data`.
fn empty_user_data_refused() -> AttestationError {
    AttestationError::QuoteVerificationFailed {
        enclave_id: Uuid::nil(),
        reason: String::from(
            "user_data is empty: a quote is verified only against the block it must commit to",
        ),
    }
}

/// Whether a `/verify` request carries GPU evidence (B300-03, 2026-10-12):
/// a `co_attestation`, or a `gpu_nonce` (B300-05, 2026-10-13).
///
/// Since B300-13 (2026-10-14) a composite type requires it and every other
/// type is refused with it ([`gpu_evidence_not_admitted`]), never passing
/// over it in silence as the SEV-SNP and TDX arms did with a bundle until
/// B300-03. api-gw's `verify_body` writes the two keys only for a request
/// carrying evidence, which only a composite enclave may send;
/// enrollment-svc's `verifier_client` writes three keys.
const fn carries_gpu_evidence(req: &VerifyRequest) -> bool {
    req.co_attestation.is_some() || req.gpu_nonce.is_some()
}

/// Whether a request carries one of `co_attestation` and `gpu_nonce`
/// without the other (B300-13): the evidence is verified against that nonce
/// and nothing else, so the two travel together.
const fn evidence_halves_apart(req: &VerifyRequest) -> bool {
    req.co_attestation.is_some() != req.gpu_nonce.is_some()
}

/// The refusal of a request whose evidence and GPU nonce are apart.
fn evidence_halves_refused() -> AttestationError {
    AttestationError::QuoteVerificationFailed {
        enclave_id: Uuid::nil(),
        reason: String::from("co_attestation and gpu_nonce travel together: a request carries both or neither"),
    }
}

/// The refusal of GPU evidence under a type that is not a composite
/// (B300-13; refused under every type, as not verified by this build, from
/// B300-03 until then).
///
/// `QuoteVerificationFailed`, so `OCCAM_ERR_001` and the `fail_code`
/// `quote_rejected`, like the dispatch's other guards: no new rule. api-gw
/// refuses such a request itself before the nonce is spent (`not_composite`).
fn gpu_evidence_not_admitted() -> AttestationError {
    AttestationError::QuoteVerificationFailed {
        enclave_id: Uuid::nil(),
        reason: String::from(
            "GPU evidence is accepted only under SEV_SNP_WITH_NVIDIA_GPU or TDX_WITH_NVIDIA_GPU",
        ),
    }
}

/// The refusal of a TEE type this service neither enrols nor attests
/// (B300-03b, 2026-10-13): `AMD_MI300X`, which has no verifier of its
/// evidence. The two composites were refused here too until B300-13
/// (2026-10-14). The sentence is `occam_shared::tee_type_refusal`'s, the one
/// enrollment-svc answers and api-gw records.
///
/// `QuoteVerificationFailed`, so `OCCAM_ERR_001` like every refusal of this
/// dispatch. api-gw records an attestation of such an enclave before it asks
/// this service, with the code `tee_type_refused`; enrollment-svc refuses
/// such an enrolment before it does. This arm is the boundary for every
/// other caller of `/verify`.
fn tee_type_refused(tee_type: TeeType) -> AttestationError {
    occam_shared::tee_type_refusal::refusal(tee_type).map_or(
        // Unreachable through `verify_with`, which sends only the refused
        // types here; an error rather than a panic all the same.
        AttestationError::UnknownQuoteFormat,
        |reason| AttestationError::QuoteVerificationFailed { enclave_id: Uuid::nil(), reason },
    )
}

/// Body of `POST /collateral/snp`.
#[derive(Debug, Deserialize)]
pub struct SnpCollateralRequest {
    /// The raw SEV-SNP report, as a JSON byte array like `/verify`'s `quote`.
    pub report: Vec<u8>,
}

/// Answer of `POST /collateral/snp`.
#[derive(Debug, Serialize)]
pub struct SnpCollateralResponse {
    /// The VCEK, DER, base64url.
    pub vcek: String,
    /// ASK then ARK, PEM, as AMD KDS served them.
    pub cert_chain: String,
    /// The verified report's `MEASUREMENT`, 96 lowercase hex characters.
    /// `api-gw` keeps it for the operator's listing of decision-plane
    /// signers and never serves it: a Relying Party reads the measurement
    /// from the signed report itself.
    pub measurement: String,
    /// The verified report's `REPORT_DATA`, 128 lowercase hex characters.
    /// `api-gw` admits another decision-plane guest's key only if this
    /// commits to it (`result_signer_binding`) and the measurement above is
    /// its own (audit H1, 2026-10-03).
    pub report_data: String,
    /// The verified report's firmware posture against the embedded bulletin
    /// baseline, as `/verify` computes it for a result (TCB-POSTURE P3b):
    /// `api-gw` publishes its guests' beside the floor. Warn only; `null`
    /// when none was computed.
    pub tcb_posture: Option<occam_shared::tcb_baseline::TcbPosture>,
}

/// `POST /collateral/snp` - the VCEK and chain that verify a report.
///
/// See [`SnpVerifier::collateral_for`]: the report is verified first, and a
/// report that does not verify gets no collateral. Behind the internal token
/// like `/verify`; the only caller is `api-gw`'s `tee` result signer.
async fn snp_collateral_handler<K: KmsClient + 'static>(
    State(state): State<Arc<AppState<K>>>,
    Json(req): Json<SnpCollateralRequest>,
) -> impl IntoResponse {
    let ctx = VerifyContext {
        request_id: Uuid::new_v4(),
        tenant_id: None,
        enclave_id: None,
        audit_client: Arc::clone(&state.audit_client),
    };
    let refused = |code: StatusCode, e: &dyn std::fmt::Display, error_code: String| {
        // The reason in the server's log, a generic body to the caller - the
        // same split as `/verify`, and for the same reason.
        tracing::warn!(request_id = %ctx.request_id, error = %e, "SEV-SNP collateral refused");
        (
            code,
            Json(ErrorBody {
                error: "Verification failed".to_string(),
                request_id: ctx.request_id,
                error_code,
                gpu_refusal: None,
                gpu_verdict_source: None,
                tcb_refusal: None,
            }),
        )
            .into_response()
    };
    match state.snp.collateral_for(&req.report, &ctx).await {
        Ok(snp_verifier::SnpCollateral { vcek, chain, measurement, report_data, tcb_posture }) => match String::from_utf8(chain) {
            // PEM, or nothing: a Relying Party parses it with a PEM loader,
            // and a DER chain passed through as text would fail there as a
            // broken chain rather than here as what it is.
            Ok(pem) if pem.contains("-----BEGIN CERTIFICATE-----") => (
                StatusCode::OK,
                Json(SnpCollateralResponse {
                    vcek: occam_shared::crypto::base64url_encode(&vcek),
                    cert_chain: pem,
                    measurement,
                    report_data,
                    tcb_posture,
                }),
            )
                .into_response(),
            _ => refused(
                StatusCode::INTERNAL_SERVER_ERROR,
                &"the cached ASK/ARK chain is not PEM",
                occam_shared::OccamErrorCode::KmsUnavailable.to_string(),
            ),
        },
        Err(e) => {
            let code = e.error_code().to_string();
            refused(StatusCode::UNPROCESSABLE_ENTITY, &e, code)
        }
    }
}

/// `POST /admin/air-gap/enable` - block all external collateral fetches.
async fn enable_air_gap_handler<K: KmsClient + 'static>(
    State(state): State<Arc<AppState<K>>>,
) -> impl IntoResponse {
    toggle_air_gap(&state, true).await
}

/// `POST /admin/air-gap/disable` - re-enable external collateral fetches.
async fn disable_air_gap_handler<K: KmsClient + 'static>(
    State(state): State<Arc<AppState<K>>>,
) -> impl IntoResponse {
    toggle_air_gap(&state, false).await
}

// =============================================================================
// Server bootstrap
// =============================================================================

/// Build the Axum router with all routes.
///
/// SECURITY: `/verify` and the air-gap toggle require the Control-Plane
/// bearer token; the health probes do not, because kubelet cannot present
/// one. The air-gap endpoints were previously open, so anything able to
/// talk to this pod could disable collateral fetching for the whole
/// region - which, on the GPU path, used to mean silently disabling
/// firmware verification.
pub fn build_router<K: KmsClient + 'static>(
    state: Arc<AppState<K>>,
    accept: occam_shared::internal_auth::AcceptList,
) -> Router {
    let public = Router::new()
        .route("/healthz", get(health))
        .route("/metrics", get(occam_shared::metrics::metrics_handler))
        .route("/readyz", get(readyz::<K>));

    let protected = Router::new()
        .route("/verify", post(verify_handler::<K>))
        .route("/collateral/snp", post(snp_collateral_handler::<K>))
        // Admin: air-gap mode toggle (internal CP use only)
        .route("/admin/collateral", get(get_collateral_handler::<K>))
        .route("/admin/air-gap", get(get_air_gap_handler::<K>))
        .route("/admin/air-gap/enable", post(enable_air_gap_handler::<K>))
        .route("/admin/air-gap/disable", post(disable_air_gap_handler::<K>))
        .layer(axum::middleware::from_fn_with_state(
            accept,
            occam_shared::internal_auth::require_internal_token,
        ));

    public.merge(protected).with_state(state)
}

/// The GPU route (B300-22): `OCCAM_GPU_ROUTE`, nras unless local, read once
/// at the start; any other value stops the start rather than run a route
/// nobody chose. Route B's root is read through the crate that pins it, and
/// an unusable root stops the start only when route B is selected: under
/// route A it would refuse no request.
fn select_gpu_route() -> anyhow::Result<occam_shared::gpu_appraisal::GpuVerdictSource> {
    let gpu_route = occam_shared::gpu_appraisal::route_from_env().map_err(|e| anyhow::anyhow!("{e}"))?;
    tracing::info!(route = %gpu_route, "GPU route selected (OCCAM_GPU_ROUTE): composite attestations' GPUs go to it");
    match anchors::nvidia_device_root_sha256() {
        Ok(der_sha256) => tracing::info!(der_sha256, "NVIDIA device root pinned for route B"),
        Err(e) if gpu_route == occam_shared::gpu_appraisal::GpuVerdictSource::Local => {
            anyhow::bail!("the pinned NVIDIA device root is unusable and route B is selected: {e}")
        }
        Err(e) => tracing::error!(error = %e, "the pinned NVIDIA device root is unusable: route B would refuse every GPU"),
    }
    Ok(gpu_route)
}

/// Route B (B300-22): NVIDIA's RIM service and OCSP responder under the
/// air-gap flag every collateral fetch reads, the cache in the database.
fn local_route_client(
    air_gap_mode: &Arc<std::sync::atomic::AtomicBool>,
    db: &sqlx::PgPool,
) -> anyhow::Result<
    local_route::LocalClient<nvidia_collateral::HttpCollateralTransport, nvidia_collateral::PgCollateralStore>,
> {
    let transport = nvidia_collateral::HttpCollateralTransport::new(Arc::clone(air_gap_mode))
        .map_err(|e| anyhow::anyhow!("failed to build the NVIDIA collateral HTTP client: {e}"))?;
    let store = nvidia_collateral::PgCollateralStore::new(db.clone());
    let collateral = nvidia_collateral::NvidiaCollateral::new(transport, store, Arc::clone(air_gap_mode));
    local_route::LocalClient::new(collateral, nras::Clocks::system())
        .map_err(|e| anyhow::anyhow!("the pinned NVIDIA CoRIM signing root is unusable: {e}"))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    occam_shared::tls_provider::install_process_default();
    occam_shared::telemetry::init_telemetry("occam_verifier_svc");

    // No default. It names every regional and tenant key, and a default of
    // "GRA" provisioned REGION_gra_* keys in OKMS on 2026-09-23. See
    // occam_shared::region.
    let region = occam_shared::region::from_env().map_err(|e| anyhow::anyhow!("{e}"))?;
    let bind_addr = std::env::var("BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8444".to_string());

    tracing::info!(region = %region, bind_addr = %bind_addr, "Starting verifier-svc");

    let gpu_route = select_gpu_route()?;

    // SECURITY: refuse to start without the Control-Plane token. This
    // service has no other authentication, so without it every route except
    // the health probes is reachable by anything able to talk to the pod.
    if occam_shared::internal_auth::internal_token().is_none() {
        anyhow::bail!(occam_shared::internal_auth::MISSING_TOKEN_MESSAGE);
    }
    // S-DBROLES (2026-11-13): this service's callers' tokens, by their
    // SHA-256, one variable per caller (occam_shared::internal_auth); none
    // accepted, no start.
    let accept = match occam_shared::internal_auth::AcceptList::from_env(
        occam_shared::service_identity::Service::VerifierSvc,
    ) {
        Ok(a) => a,
        Err(e) => anyhow::bail!(e),
    };
    tracing::info!(callers = ?accept.callers(), "internal callers accepted");

    // KMS client for PCK cache encryption.
    //
    // SECURITY: no fallback. Until 2026-09 both arms of this selection
    // instantiated MockKmsClient - including the one that logged
    // "Using OvhKmsClient" - so the caches documented as AES-256-GCM held
    // plaintext in every deployment. `AppState<K>` is generic, and with the
    // mock now absent from the product there is exactly one concrete type.
    let Ok(kms_endpoint) = std::env::var("KMS_ENDPOINT") else {
        anyhow::bail!(occam_shared::kms_client::MISSING_KMS_MESSAGE);
    };
    tracing::info!(endpoint = %kms_endpoint, "KMS ready for cache encryption");
    let kms = Arc::new(occam_shared::kms_client::OvhKmsClient::new(
        &kms_endpoint,
        &region,
    )?);

    // ── database ────────────────────────────────────────────────────────
    //
    // New to this service on 2026-09-19, and the chart already passed
    // OCCAM_DB_HOST and OCCAM_DB_SECRET to it for a pool that did not exist.
    // Two things need it: the air-gap setting, which has to be the same on
    // every replica and survive a restart, and the shared L2 of the PCK cache,
    // whose table `pck_cache` had been declared, granted and indexed since the
    // beginning with no code writing a single row into it.
    //
    // The same construction as audit-svc and enrollment-svc: the server is
    // verified (S-DEPLOYPW, 2026-11-18), verify-full against the CA file
    // OCCAM_DB_CA_CERT names, whatever the URL carries.
    // Its own role since S-DBROLES (2026-11-13): occam_shared::service_identity.
    let database_url = occam_shared::service_identity::database_url(occam_shared::service_identity::Service::VerifierSvc);
    // The search path is pinned at connection (2026-10-07, S-SPATH): the
    // application role owns the database and could put a schema of its own
    // ahead of `public`; see `occam_shared::db_session`.
    let connect_opts = occam_shared::db_session::connect_options(&database_url)?;
    tracing::info!(host = %connect_opts.get_host(), "Connecting to database...");
    let db = PgPoolOptions::new()
        .max_connections(10)
        .acquire_timeout(std::time::Duration::from_secs(10))
        .connect_with(connect_opts)
        .await?;
    tracing::info!("database pool ready");

    let pck = Arc::new(PckCache::with_database(
        Arc::clone(&kms),
        &region,
        db.clone(),
    ));

    // Air-gap mode: the stored setting decides, and COLLATERAL_FETCH_DISABLED
    // is the initial value of a fresh install. The full rule, and the four
    // cases it covers, are in `settings_store`.
    //
    // SECURITY: no fallback if the row cannot be read. Starting from the
    // environment variable when the database is unreachable is exactly the
    // reversion this replaces - the operator's toggle silently undone, with
    // the pod reporting itself healthy. A verifier that cannot learn whether
    // the fleet is air-gapped must not serve.
    let env_requests_air_gap = std::env::var(settings_store::FETCH_DISABLED_VAR).is_ok();
    let air_gap = Arc::new(
        AirGapSwitch::bind(SystemSettings::new(db.clone()), env_requests_air_gap)
            .await
            .map_err(|e| {
                anyhow::anyhow!(
                    "could not read the stored air-gap setting, so this verifier cannot know \
                     whether external collateral fetches are permitted: {e}"
                )
            })?,
    );
    let air_gap_mode = air_gap.flag();

    // One reader per replica, polling the row. Detached on purpose: it has no
    // result to await and its failure mode - the lease expiring - is handled
    // inside the loop, not by whoever spawned it.
    tokio::spawn(Arc::clone(&air_gap).run_refresher());

    // Collateral fetcher: RuntimeSwitchFetcher wraps HttpCollateralFetcher and
    // checks air_gap_mode before every request.
    // A client that cannot be built is a hard startup failure: see below.
    let fetcher: Arc<dyn crate::collateral_client::CollateralFetcher> =
        match HttpCollateralFetcher::new() {
            Ok(f) => {
                tracing::info!(
                    intel_pcs = collateral_client::INTEL_PCS_HOST,
                    amd_kds = "https://kdsintf.amd.com/vcek/v1",
                    air_gap = air_gap.is_enabled(),
                    "RuntimeSwitchFetcher ready (all calls from verifier-svc CP)"
                );
                Arc::new(RuntimeSwitchFetcher::new(f, Arc::clone(&air_gap_mode)))
            }
            Err(e) => {
                // SECURITY: no fallback. NopCollateralFetcher answers every
                // request with "nothing", which means no PCK certificate
                // and no VCEK - i.e. silently no verification at
                // all. A service that cannot build its HTTP client cannot
                // appraise evidence and must not pretend otherwise.
                anyhow::bail!(
                    "failed to build the collateral HTTP client, so Intel PCS and AMD KDS are both unreachable and no evidence could be appraised: {e}"
                );
            }
        };

    // One Intel collateral cache for TDX, over the air-gap-aware
    // fetcher.
    let intel = Arc::new(IntelCollateral::new(Arc::clone(&fetcher)));

    // Route A (B300-13): NVIDIA's NRAS, under the same air-gap flag as every
    // collateral fetch, with its optional service key. A client that cannot
    // be built is a hard startup failure, for the reason the collateral
    // fetcher's is.
    let nras_transport =
        nras::HttpNrasTransport::new(Arc::clone(&air_gap_mode), nras::nras_service_key_from_env()?)
            .map_err(|e| anyhow::anyhow!("failed to build the NRAS HTTP client: {e}"))?;
    tracing::info!(
        url = nras::NRAS_ATTEST_URL,
        service_key = if nras_transport.has_service_key() { "configured" } else { "unset" },
        "NRAS client ready (route A): composite attestations carrying GPU evidence call it"
    );
    let nras = nras::NrasClient::new(nras_transport, nras::Clocks::system());

    let local = local_route_client(&air_gap_mode, &db)?;

    let state = Arc::new(AppState {
        snp: SnpVerifier::with_fetcher(Arc::clone(&pck), Arc::clone(&fetcher)),
        tdx: TdxVerifier::new(Arc::clone(&intel)),
        nras,
        local,
        gpu_route,
        region,
        audit_client: Arc::new(AuditClient::in_cluster()),
        air_gap,
        db,
    });

    let app = build_router(state, accept);

    let bind_addr: std::net::SocketAddr = bind_addr.parse()?;
    occam_shared::tls::serve_tls(bind_addr, app).await?;

    Ok(())
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use occam_shared::audit_client::AUDIT_ACCEPTED_STATUS;
    use occam_shared::gpu_appraisal::GpuVerdictSource;
    use occam_shared::kms_client::MockKmsClient;

    pub(super) fn mock_state() -> Arc<AppState<MockKmsClient>> {
        mock_state_with_audit(AuditClient::accept_all())
    }

    /// [`mock_state`] with the given audit double.
    fn mock_state_with_audit(audit: AuditClient) -> Arc<AppState<MockKmsClient>> {
        mock_state_over(
            audit,
            unreachable_pool(std::time::Duration::from_millis(250)),
        )
    }

    /// A pool whose every query fails, the way a database outage makes it
    /// fail: `connect_lazy` opens nothing at construction, and the first
    /// query dials 127.0.0.1:1 and is refused until `acquire_timeout`.
    fn unreachable_pool(acquire_timeout: std::time::Duration) -> sqlx::PgPool {
        PgPoolOptions::new()
            .acquire_timeout(acquire_timeout)
            .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
            .expect("a connection string that is never reached")
    }

    /// [`mock_state`] with the given audit double and database pool.
    fn mock_state_over(audit: AuditClient, db: sqlx::PgPool) -> Arc<AppState<MockKmsClient>> {
        let kms = Arc::new(MockKmsClient::new());
        let region = "test-region";
        let pck = Arc::new(PckCache::new(Arc::clone(&kms), region));

        let intel = Arc::new(crate::intel_collateral::IntelCollateral::new(Arc::new(
            crate::collateral_client::NopCollateralFetcher,
        )));

        Arc::new(AppState {
            snp: SnpVerifier::new(Arc::clone(&pck)),
            tdx: TdxVerifier::new(Arc::clone(&intel)),
            // An NRAS under air-gap: the tests that reach route A bring their
            // own fake (`nras::test_support`).
            nras: nras::NrasClient::new(
                nras::HttpNrasTransport::new(Arc::new(std::sync::atomic::AtomicBool::new(true)), None)
                    .expect("an HTTP client"),
                nras::Clocks::system(),
            ),
            // Route B under air-gap, over the pool below: the tests that
            // reach it bring their own doubles (`local_route::test_support`).
            local: local_route::LocalClient::new(
                nvidia_collateral::NvidiaCollateral::new(
                    nvidia_collateral::HttpCollateralTransport::new(Arc::new(std::sync::atomic::AtomicBool::new(true)))
                        .expect("an HTTP client"),
                    nvidia_collateral::PgCollateralStore::new(db.clone()),
                    Arc::new(std::sync::atomic::AtomicBool::new(true)),
                ),
                nras::Clocks::system(),
            )
            .expect("the pinned RIM root"),
            gpu_route: GpuVerdictSource::Nras,
            region: region.to_string(),
            audit_client: Arc::new(audit),
            // A switch inside its lease, over a pool that will never connect:
            // the state of a replica that has just read the setting and whose
            // database has since gone away.
            air_gap: Arc::new(crate::settings_store::switch_for_tests(false, 0, 60)),
            db,
        })
    }

    /// The status line `GET path` receives from `app` over a real socket, so
    /// the assertion covers the route table as well as the handler: the
    /// defect this replaces was a route, `/readyz` pointed at `health`.
    async fn status_line(app: Router, path: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a loopback port");
        let addr = listener.local_addr().expect("the bound address");
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect to the test server");
        let request =
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream
            .write_all(request.as_bytes())
            .await
            .expect("write the request");
        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .await
            .expect("read the response");
        server.abort();
        String::from_utf8_lossy(&response)
            .lines()
            .next()
            .unwrap_or_default()
            .to_string()
    }

    /// Through the production router: `/readyz` reports a database outage,
    /// `/healthz` does not.
    #[tokio::test]
    async fn readyz_is_503_when_the_database_cannot_be_reached_and_healthz_is_not() {
        let app = || {
            build_router(
                mock_state(),
                occam_shared::internal_auth::AcceptList::api_gw("test-token-at-least-32-chars-long"),
            )
        };
        let ready = status_line(app(), "/readyz").await;
        assert!(
            ready.starts_with("HTTP/1.1 503"),
            "/readyz answered {ready:?}"
        );
        let live = status_line(app(), "/healthz").await;
        assert!(
            live.starts_with("HTTP/1.1 200"),
            "/healthz answered {live:?}"
        );
    }

    /// The pool's own wait would be 30 s here; the probe must answer within
    /// its own bound, or the kubelet's timeout decides without a log line.
    #[tokio::test]
    async fn readyz_answers_within_its_own_timeout() {
        let state = mock_state_over(
            AuditClient::accept_all(),
            unreachable_pool(std::time::Duration::from_secs(30)),
        );
        let started = std::time::Instant::now();
        assert_eq!(readyz(State(state)).await, StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "readyz waited {:?}, past its {READYZ_DB_TIMEOUT:?} bound",
            started.elapsed()
        );
    }

    // `mock_state` builds a `SystemSettings` over a sqlx pool, and a sqlx
    // pool needs a Tokio runtime to exist at all - so every test that touches
    // the state has to be async. These two were plain `#[test]` before the
    // durable air-gap switch put a pool inside the state, and they became
    // impossible at that moment without anything saying so.
    #[tokio::test]
    async fn test_router_builds_successfully() {
        let state = mock_state();
        let _router = build_router(state, occam_shared::internal_auth::AcceptList::api_gw("test-token-at-least-32-chars-long"));
        // Router construction should not panic
    }

    /// The Intel URLs the Settings page shows are the ones the fetcher calls.
    ///
    /// `collateral_endpoints` writes each path as a template for the page, and
    /// `IntelDocument::url` / `IntelCrl::url` write them again for the
    /// request: two spellings of one fact. Filled with real values - the Xeon
    /// 6527P quote of 2026-09-30 has FMSPC 70a06d070000 and a Platform-CA PCK - each
    /// template must give the fetcher's URL byte for byte, or the page
    /// describes a request nobody makes.
    #[test]
    fn the_intel_urls_settings_shows_are_the_ones_fetched() {
        use crate::collateral_client::{IntelCrl, IntelDocument};
        use crate::intel_tcb::IntelTee;
        use crate::pck_ext::PckCa;

        let endpoints = collateral_endpoints(None, &[], false, GpuVerdictSource::Nras);
        let shown = |name: &str| -> String {
            endpoints
                .iter()
                .find(|e| e.service_name == name)
                .unwrap_or_else(|| panic!("no endpoint named {name}"))
                .url
                .clone()
        };
        let fill = |template: String, pairs: &[(&str, &str)]| {
            pairs.iter().fold(template, |t, (k, v)| t.replace(k, v))
        };

        let family = [0x70, 0xa0, 0x6d, 0x07, 0x00, 0x00];
        assert_eq!(
            fill(shown("Intel PCS - TCB info"), &[("{product}", "tdx"), ("{fmspc}", "70a06d070000")]),
            IntelDocument::TcbInfo { tee: IntelTee::Tdx, fmspc: family }.url()
        );
        assert_eq!(
            fill(shown("Intel PCS - QE identity"), &[("{product}", "tdx")]),
            IntelDocument::QeIdentity { tee: IntelTee::Tdx }.url()
        );
        assert_eq!(
            fill(shown("Intel PCS - PCK CRL"), &[("{product}", "platform")]),
            IntelCrl::Pck(PckCa::Platform).url()
        );
        assert_eq!(shown("Intel SGX Root CA CRL"), IntelCrl::Root.url());
    }

    /// The NVIDIA entries of `GET /admin/collateral` (B300-13, 2026-10-14):
    /// NRAS and its keys, each at the URL the client calls, consulted under
    /// route A, for the two composites, and the service key said configured
    /// or not; route B's two (B300-22) not consulted then. Until B300-13 one
    /// entry named NRAS not consulted (B300-03); until 2026-10-12 it named
    /// the RIM service at a URL no fetch had reached, with a note true before
    /// audit H7 only (`has_gpu()`).
    #[test]
    fn the_nvidia_collateral_entries_say_nras_and_its_keys_are_consulted() {
        let endpoints = collateral_endpoints(None, &[], false, GpuVerdictSource::Nras);
        let all_nvidia: Vec<_> = endpoints.iter().filter(|e| e.manufacturer == "NVIDIA").collect();
        assert_eq!(all_nvidia.len(), 4, "NRAS and its keys, the RIM service and OCSP");
        assert!(all_nvidia[2..].iter().all(|e| !e.consulted), "route B's entries under route A");
        let nvidia = &all_nvidia[..2];
        let (attest, keys) = (nvidia[0], nvidia[1]);
        assert_eq!(attest.url, nras::NRAS_ATTEST_URL);
        assert_eq!(attest.url, "https://nras.attestation.nvidia.com/v4/attest/gpu");
        assert_eq!(keys.url, nras::NRAS_JWKS_URL);
        assert_eq!(keys.url, "https://nras.attestation.nvidia.com/.well-known/jwks.json");
        for entry in [attest, keys] {
            assert!(entry.consulted, "{}: called by this build", entry.service_name);
            assert_eq!(entry.tee_types, ["SEV_SNP_WITH_NVIDIA_GPU", "TDX_WITH_NVIDIA_GPU"]);
            { let left = &entry.products; assert!(left.is_empty(), "not empty: {left:?}"); }
        }
        let note = attest.note.as_deref().unwrap_or_default();
        for word in ["never cached", "503 OCCAM_ERR_012", "breaker", "unset", "5 s", "2 s", "401", "415", "422", "every tenant"] {
            assert!(note.contains(word), "the note does not say {word:?}: {note}");
        }
        let keyed = collateral_endpoints(None, &[], true, GpuVerdictSource::Nras);
        let keyed_note = keyed.iter().find(|e| e.url == nras::NRAS_ATTEST_URL).and_then(|e| e.note.clone());
        assert!(keyed_note.unwrap_or_default().contains("Authorization: Bearer"));
        for e in &endpoints {
            for text in [e.url.as_str(), e.service_name.as_str(), e.note.as_deref().unwrap_or_default()] {
                assert!(!text.contains("rim.certificates.nvidia.com"), "{}: {text}", e.service_name);
                assert!(!text.contains("has_gpu"), "{}: {text}", e.service_name);
            }
        }
    }

    #[test]
    fn test_verify_request_deserialization() {
        let json = serde_json::json!({
            "quote": [0, 1, 2, 3],
            "tee_type": "TDX",
            "user_data": [10, 20, 30]
        });
        let req: VerifyRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.tee_type, TeeType::Tdx);
        assert_eq!(req.quote, vec![0, 1, 2, 3]);
        assert_eq!(req.user_data, vec![10, 20, 30]);
        assert!(req.co_attestation.is_none());
    }

    /// SGX was removed on 2026-10-02: a request naming it is not a request
    /// this service can answer, and serde refuses it before any verifier runs.
    #[test]
    fn a_request_naming_sgx_is_refused_since_its_removal() {
        let json = serde_json::json!({
            "quote": [0, 1, 2, 3],
            "tee_type": "SGX",
            "user_data": [10, 20, 30]
        });
        assert!(serde_json::from_value::<VerifyRequest>(json).is_err());
    }

    #[test]
    fn test_verify_response_serialization() {
        let resp = VerifyResponse {
            success: true,
            tcb_status: TcbStatus::UpToDate,
            tee_type: TeeType::Tdx,
            request_id: Uuid::nil(),
            verified_at: Utc::now(),
            measurement_id: "test_measurement".to_string(),
            signer_id: "test_signer".to_string(),
            // Added to the struct when the four SEV-SNP TCB levels started
            // travelling in the token, and never added here. `None` is the
            // right value for a TDX response: there is no SNP TCB to report.
            snp_tcb: None,
            intel_tcb: None,
            tdx_registers: None,
            cpu_tee_type: TeeType::Tdx,
            gpu: None,
            tcb_posture: None,
            platform_id: None,
            snp_platform: None,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert!(json.get("gpu").is_none(), "a CPU answer carries no gpu key");
        assert!(json.get("tcb_posture").is_none(), "absent, not null");
        assert!(json.get("platform_id").is_none(), "absent, not null");
        assert_eq!(json["success"], true);
        assert_eq!(json["measurement_id"], "test_measurement");
    }

    #[test]
    fn test_error_body_never_contains_mrenclave() {
        let body = ErrorBody {
            error: "Verification failed".to_string(),
            request_id: Uuid::new_v4(),
            error_code: occam_shared::OccamErrorCode::TcbNonCompliant.to_string(),
            gpu_refusal: None,
        gpu_verdict_source: None,
        tcb_refusal: None,
        };
        let json = serde_json::to_string(&body).unwrap();
        // SECURITY: error body must never contain measurement details
        assert!(!json.contains("mrenclave"));
        assert!(!json.contains("MRENCLAVE"));
    }

    /// The code is what the caller records, so its absence is a regression
    /// that would otherwise only show up as an unexplained `fail` row months
    /// later. Asserted on the serialised body, because that is what leaves
    /// the process.
    #[test]
    fn the_error_body_carries_a_machine_readable_code() {
        let body = ErrorBody {
            error: "Verification failed".to_string(),
            request_id: Uuid::new_v4(),
            error_code: occam_shared::OccamErrorCode::TcbNonCompliant.to_string(),
            gpu_refusal: None,
        gpu_verdict_source: None,
        tcb_refusal: None,
        };
        let json: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&body).unwrap()).unwrap();
        assert!(
            json["error_code"].as_str().is_some_and(|c| !c.is_empty()),
            "the body must carry a non-empty error_code"
        );
        // And the human string stays generic: the code says which class, the
        // message must not say which values produced it.
        assert_eq!(json["error"], "Verification failed");
    }

    /// A toggle that could not be stored must answer an error and leave this
    /// replica alone. `mock_state`'s pool never connects, so the write fails
    /// the way a database outage makes it fail.
    ///
    /// This is the property the whole change rests on: before it, the handler
    /// set an in-process boolean and answered 200, which is how an operator
    /// came to believe a fleet was air-gapped when one replica of three was.
    #[tokio::test]
    async fn a_toggle_that_cannot_be_stored_answers_503_and_changes_nothing() {
        let state = mock_state();
        assert!(!state.air_gap.is_enabled());

        let response = toggle_air_gap(&state, true).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            !state.air_gap.is_enabled(),
            "the flag must not move when the stored setting did not"
        );
    }

    /// The body api-gw deserialises is `{air_gap_mode, message}` and nothing
    /// else is required of it. The two fields added alongside are additive;
    /// this asserts the two old ones are still there and still named that,
    /// because renaming either would make api-gw's `GET /settings/air-gap`
    /// answer "verifier-svc unreachable" while the verifier was answering 200.
    #[tokio::test]
    async fn the_status_body_keeps_the_two_fields_api_gw_reads() {
        let state = mock_state();
        let json = serde_json::to_value(air_gap_status(&state, true)).unwrap();
        assert_eq!(json["air_gap_mode"], false);
        assert!(json["message"].as_str().is_some_and(|m| !m.is_empty()));
        assert_eq!(json["persisted"], true);
        assert!(json["lease_age_secs"].is_i64());
    }

    // ── Mandatory audit (2026-09-28) ─────────────────────────────────────

    /// A `VerifyRequest` with a tenant context, as api-gw's `/v1/attest`
    /// sends one: a collateral entry its verification writes is filed under
    /// that tenant.
    fn audited_request(quote: &[u8]) -> VerifyRequest {
        serde_json::from_value(serde_json::json!({
            "quote": quote,
            "tee_type": "TDX",
            "user_data": [1, 2, 3],
            "tenant_id": Uuid::from_u128(1),
            "enclave_id": Uuid::from_u128(2),
        }))
        .unwrap()
    }

    async fn body_json(response: axum::response::Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    /// What an audit-svc stand-in has been sent, in order.
    pub(crate) type Received = Arc<std::sync::Mutex<Vec<serde_json::Value>>>;

    /// An audit-svc stand-in on a loopback port, and the client that posts to
    /// it. It keeps every entry it is sent and answers as audit-svc's
    /// `create_audit_entry` does once an entry is stored, so an entry
    /// `require`d of it is stored.
    pub(crate) async fn audit_svc_stand_in() -> (AuditClient, Received) {
        let received = Received::default();
        let sink = Arc::clone(&received);
        let app = Router::new().route(
            "/internal/audit",
            post(move |Json(entry): Json<serde_json::Value>| {
                let sink = Arc::clone(&sink);
                async move {
                    sink.lock().expect("not poisoned").push(entry);
                    StatusCode::from_u16(AUDIT_ACCEPTED_STATUS).expect("a status")
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a loopback port");
        let addr = listener.local_addr().expect("the bound address");
        tokio::spawn(async move { axum::serve(listener, app).await });
        (AuditClient::with_url(format!("http://{addr}/internal/audit")), received)
    }

    /// The actions an audit-svc stand-in has been sent, in order.
    fn actions(received: &Received) -> Vec<String> {
        received
            .lock()
            .expect("not poisoned")
            .iter()
            .map(|entry| entry["action"].as_str().unwrap_or_default().to_owned())
            .collect()
    }

    /// One entry per attestation (S-AUDDUP, 2026-10-09): a quote refused
    /// through the real handler is answered 400 and sends audit-svc nothing,
    /// the refusal's `attestation.failed` being api-gw's; and it is the same
    /// 400 when audit-svc refuses everything. Until that day this service
    /// stored an `attestation.failed` of its own first, and answered 503 when
    /// it could not.
    ///
    /// The collateral entry sent first is the control: the stand-in is
    /// reached and keeps what it is sent, so the record unchanged afterwards
    /// is not a stand-in nobody could reach.
    #[tokio::test]
    async fn a_refused_quote_is_answered_400_and_sends_no_entry() {
        let (audit, received) = audit_svc_stand_in().await;
        let ctx = VerifyContext {
            request_id: Uuid::new_v4(),
            tenant_id: Some(Uuid::from_u128(1)),
            enclave_id: None,
            audit_client: Arc::new(audit.clone()),
        };
        ctx.require_collateral_audit(AuditAction::CollateralFetched, "source:test".to_owned())
            .await
            .expect("the stand-in stores what it is sent");
        let control = [AuditAction::CollateralFetched.to_string()];
        assert_eq!(actions(&received), control);

        let answer = verify_handler(
            State(mock_state_with_audit(audit)),
            Json(audited_request(&[0, 1, 2, 3])),
        )
        .await
        .into_response();
        assert_eq!(answer.status(), StatusCode::BAD_REQUEST);
        // Time for an entry sent without being waited for to arrive.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(actions(&received), control, "the refusal sent an entry of its own");

        let refused = verify_handler(
            State(mock_state_with_audit(AuditClient::refuse_all())),
            Json(audited_request(&[0, 1, 2, 3])),
        )
        .await
        .into_response();
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
        let body = body_json(refused).await;
        assert_eq!(body["error"], "Verification failed", "{body}");
        assert_ne!(body["error_code"], "OCCAM_ERR_016", "{body}");
    }

    /// A collateral entry that cannot be stored fails the verification, and
    /// the handler answers that failure 503 - not the 400 of a bad quote,
    /// and not a success. A collateral entry is the one kind this service
    /// still writes (S-AUDDUP, 2026-10-09), and api-gw reads that 503 as no
    /// verdict, recording nothing (`verifier_audit_refused`).
    #[tokio::test]
    async fn a_collateral_entry_that_cannot_be_stored_fails_the_verification() {
        let ctx = VerifyContext {
            request_id: Uuid::new_v4(),
            tenant_id: Some(Uuid::from_u128(1)),
            enclave_id: None,
            audit_client: Arc::new(AuditClient::refuse_all()),
        };
        let err = ctx
            .require_collateral_audit(AuditAction::CollateralFetched, "source:test".to_owned())
            .await
            .expect_err("an unstored collateral entry must fail the verification");
        assert!(is_audit_unavailable(&err), "got {err:?}");
        assert_eq!(wire_code(&err), OccamErrorCode::AuditUnavailable);

        let response = answer_failed(Uuid::new_v4(), &err, GpuVerdictSource::Nras).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body_json(response).await["error_code"], "OCCAM_ERR_016");

        // Without a tenant context nothing is written, as before.
        let untenanted = VerifyContext { tenant_id: None, ..ctx };
        untenanted
            .require_collateral_audit(AuditAction::CollateralFetched, "source:test".to_owned())
            .await
            .expect("no tenant context, no entry to require");
    }

    /// One entry per attestation (S-AUDDUP, 2026-10-09): no source of this
    /// crate names an outcome action. An attestation's `attestation.completed`
    /// or `attestation.failed` is api-gw's, stored before it records or
    /// answers anything; this service stored one of its own beside it until
    /// that day, so every attestation was on file twice. Its tests are read
    /// too: they build the two names rather than write them, so this one does
    /// not find itself.
    #[test]
    fn no_source_of_this_crate_names_an_outcome_action() {
        let main = include_str!("main.rs");
        let sources = [
            ("main.rs", main),
            ("anchors.rs", include_str!("anchors.rs")),
            ("chain.rs", include_str!("chain.rs")),
            ("collateral_client.rs", include_str!("collateral_client.rs")),
            ("crl.rs", include_str!("crl.rs")),
            ("gpu_local.rs", include_str!("gpu_local.rs")),
            ("intel_collateral.rs", include_str!("intel_collateral.rs")),
            ("intel_tcb.rs", include_str!("intel_tcb.rs")),
            ("local_route.rs", include_str!("local_route.rs")),
            ("nras.rs", include_str!("nras.rs")),
            ("nvidia_collateral.rs", include_str!("nvidia_collateral.rs")),
            ("pck_cache.rs", include_str!("pck_cache.rs")),
            ("pck_ext.rs", include_str!("pck_ext.rs")),
            ("qe_cert_data.rs", include_str!("qe_cert_data.rs")),
            ("settings_store.rs", include_str!("settings_store.rs")),
            ("snp_verifier.rs", include_str!("snp_verifier.rs")),
            ("tdx_verifier.rs", include_str!("tdx_verifier.rs")),
            ("x509_util.rs", include_str!("x509_util.rs")),
        ];
        // Every module is read: one added without its line above fails here.
        for line in main.lines() {
            let declared = line.strip_prefix("mod ").and_then(|rest| rest.strip_suffix(';'));
            if let Some(module) = declared {
                assert!(
                    sources.iter().any(|(file, _)| file.strip_suffix(".rs") == Some(module)),
                    "mod {module} is not read here"
                );
            }
        }
        let outcomes =
            ["Completed", "Failed"].map(|verdict| format!("AuditAction::Attestation{verdict}"));
        for (file, text) in sources {
            for outcome in &outcomes {
                assert!(!text.contains(outcome.as_str()), "{file} names {outcome}");
            }
        }
    }

    /// Nothing but the marker is read as `AuditUnavailable`.
    #[test]
    fn only_the_audit_marker_is_audit_unavailable() {
        assert!(is_audit_unavailable(&audit_unavailable()));
        let other = AttestationError::Internal(anyhow::anyhow!("AMD KDS request failed"));
        assert!(!is_audit_unavailable(&other));
        assert_eq!(wire_code(&other), other.error_code());
    }
}

#[cfg(test)]
mod gpu_alone_tests {
    use super::*;

    /// Audit H7: the GPU-only type is refused with its name and the way out;
    /// no CPU type is GPU-only. One GPU-only type since lot B300-07/08, which
    /// removed the other four (the user's decision of 2026-10-13).
    #[test]
    fn a_gpu_alone_is_refused_and_says_how_to_attest_it() {
        let t = TeeType::NvidiaB300Cc;
        assert!(t.is_gpu_only());
        let AttestationError::QuoteVerificationFailed { reason, .. } = gpu_alone_refused(t) else {
            panic!("not a verification failure");
        };
        assert!(reason.contains(&t.to_string()) && reason.contains("co-attestation"), "{reason}");
        for t in [TeeType::SevSnp, TeeType::Tdx, TeeType::SevSnpWithNvidiaGpu, TeeType::TdxWithNvidiaGpu, TeeType::AmdMi300x] {
            assert!(!t.is_gpu_only(), "{t}");
        }
    }

    /// Audit of 2026-10-03 (medium, 2026-10-05): a `/verify` request with no
    /// `user_data` is refused, whatever its TEE type, and one with a block is
    /// passed to its verifier. The verifiers' own skip on an empty block
    /// stays, for `/collateral/snp`.
    #[test]
    fn an_empty_user_data_is_refused_before_any_verifier() {
        for tee in ["SEV_SNP", "TDX", "SEV_SNP_WITH_NVIDIA_GPU", "TDX_WITH_NVIDIA_GPU"] {
            let empty: VerifyRequest = serde_json::from_value(serde_json::json!({
                "quote": [1, 2, 3],
                "tee_type": tee,
                "user_data": [],
            }))
            .unwrap();
            assert!(binds_nothing(&empty), "{tee}");
            let mut bound = empty;
            bound.user_data = vec![7; 64];
            assert!(!binds_nothing(&bound), "{tee}");
        }
        let AttestationError::QuoteVerificationFailed { reason, .. } = empty_user_data_refused() else {
            panic!("not a verification failure");
        };
        assert!(reason.contains("user_data is empty"), "{reason}");
    }
}

/// The dispatch of every TEE type (B300-03, B300-03b), and since B300-13
/// (2026-10-14) the composites verified with route A: the CPU quote by its
/// own verifier first, then the GPU evidence by NRAS (a fake that serves
/// answers `tools/testdata/nras-fake-vectors.py` signed), a composite
/// without evidence refused, evidence under any other type refused.
/// Written on the workstation, built and tested in WSL, not built on the
/// server. Until B300-13 these tests held the composites refused with
/// `tee_type_refusal`'s sentence, and GPU evidence refused under every type
/// with "GPU evidence is not verified by this build: co_attestation is
/// refused, never ignored".
#[cfg(test)]
mod composite_tests {
    use super::*;
    use occam_shared::gpu_appraisal::GpuVerdictSource;
    use crate::nras::test_support::{fake, fake_answer, fake_now, fixed_clocks, Answer, FakeTransport, FAKE_JWKS};
    use crate::nras::{NrasClient, Transient};

    /// The refusal of evidence under a type that is not a composite,
    /// written here, not read from the code.
    const NOT_ADMITTED: &str = "GPU evidence is accepted only under SEV_SNP_WITH_NVIDIA_GPU or TDX_WITH_NVIDIA_GPU";
    /// The refusal of evidence and a GPU nonce apart, written here.
    const HALVES: &str = "co_attestation and gpu_nonce travel together: a request carries both or neither";

    /// The one type this service refuses with `tee_type_refusal`'s sentence
    /// since B300-13 (the composites joined it from B300-03b until then).
    const REFUSED_HERE: [TeeType; 1] = [TeeType::AmdMi300x];

    fn ctx() -> VerifyContext {
        VerifyContext {
            request_id: Uuid::from_u128(9),
            tenant_id: None,
            enclave_id: None,
            audit_client: Arc::new(AuditClient::accept_all()),
        }
    }

    /// A type as serde writes it on the wire.
    fn wire(t: TeeType) -> String {
        serde_json::to_value(t)
            .expect("JSON")
            .as_str()
            .expect("a type is written as a string")
            .to_owned()
    }

    /// A request as api-gw sends one: four bytes of quote, a 64-byte block.
    fn request(tee: &str, user_data: &[u8], bundle: Option<serde_json::Value>) -> VerifyRequest {
        let mut body = serde_json::json!({
            "quote": [0, 1, 2, 3],
            "tee_type": tee,
            "user_data": user_data,
        });
        if let Some(bundle) = bundle {
            body["co_attestation"] = bundle;
        }
        serde_json::from_value(body).expect("a request serde reads")
    }

    /// A `co_attestation` serde accepts (B300-05's form), with one evidence
    /// that would verify nothing.
    fn minimal_bundle() -> serde_json::Value {
        serde_json::json!({
            "gpu_evidence": [{
                "index": 0,
                "report": "AA",
                "cert_chain": "AA",
                "nonce": "0".repeat(64),
                "arch": "BLACKWELL",
            }],
        })
    }

    /// The case of `gpu_evidence.json` the fake NRAS answers for: NVIDIA's
    /// two Blackwell GB100 reports.
    fn blackwell_case() -> serde_json::Value {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../shared/tests/fixtures/gpu_evidence.json"))
                .expect("the fixture is JSON");
        fixture["accepted"]
            .as_array()
            .expect("accepted")
            .iter()
            .find(|c| c["name"] == "blackwell_gb100_two_gpus")
            .expect("the Blackwell case")
            .clone()
    }

    /// The exact body api-gw sends with that case's evidence, under `tee`.
    fn composite_request(tee: TeeType) -> VerifyRequest {
        let case = blackwell_case();
        let mut req: VerifyRequest =
            serde_json::from_str(case["verify_body"].as_str().expect("the body api-gw sends"))
                .expect("this service reads api-gw's body");
        assert_eq!(req.gpu_nonce.as_deref(), case["gpu_nonce_hex"].as_str());
        assert_eq!(case["gpu_nonce_hex"], fake()["gpu_nonce_hex"], "the fake NRAS answers this case");
        req.tee_type = tee;
        req
    }

    /// A fake NRAS answering `answer`, at the fake's time.
    fn nras_with(answer: Answer) -> NrasClient<FakeTransport> {
        let (clocks, _) = fixed_clocks(fake_now());
        NrasClient::new(FakeTransport::new(answer, FAKE_JWKS.as_bytes()), clocks)
    }

    /// A fake NRAS the dispatch must not reach: its calls are counted.
    fn idle_nras() -> NrasClient<FakeTransport> {
        nras_with(Answer::Fault(Transient::Connect))
    }

    /// A SEV-SNP result as the verifier writes one, with its four levels.
    fn snp_result() -> VerificationResult {
        let level = occam_shared::types::SnpTcbVersion { fmc: None, bl: 7, tee: 0, snp: 22, ucode: 213 };
        VerificationResult {
            tcb_status: TcbStatus::UpToDate,
            mrenclave: Measurement::from_bytes(&[0xab; 48]).expect("48 bytes"),
            mrsigner: Measurement::from_bytes(&[0xcd; 48]).expect("48 bytes"),
            isv_svn: 3,
            user_data: vec![7; 64],
            tee_type: TeeType::SevSnp,
            verified_at: DateTime::parse_from_rfc3339("2026-10-12T10:00:00Z")
                .expect("a date")
                .with_timezone(&Utc),
            request_id: Uuid::from_u128(5),
            snp_tcb: Some(occam_shared::types::SnpTcbLevels {
                reported: level,
                current: level,
                committed: level,
                launch: level,
                signing: Some(level),
            }),
            intel_tcb: None,
            tdx_registers: None,
            gpu: None,
            cpu_only_composite: None,
            tcb_posture: None,
            platform_id: None,
            snp_platform: None,
        }
    }

    async fn body_of(response: axum::response::Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("a body");
        serde_json::from_slice(&bytes).expect("JSON")
    }

    /// A CPU verifier double for [`verify_with`]: it answers [`snp_result`]
    /// under the type it stands for, with the block it was handed, or
    /// refuses when told to, and records every quote and block it is asked
    /// to verify.
    struct Answers {
        tee: TeeType,
        refuses: bool,
        asked: std::sync::Mutex<Vec<(Vec<u8>, Vec<u8>)>>,
    }

    impl Answers {
        const fn new(tee: TeeType) -> Self {
            Self { tee, refuses: false, asked: std::sync::Mutex::new(Vec::new()) }
        }

        const fn refusing(tee: TeeType) -> Self {
            Self { tee, refuses: true, asked: std::sync::Mutex::new(Vec::new()) }
        }

        fn asked(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
            self.asked.lock().expect("the lock").clone()
        }
    }

    #[async_trait]
    impl QuoteVerifier for Answers {
        async fn verify_quote(
            &self,
            quote: &[u8],
            user_data: &[u8],
            _ctx: &VerifyContext,
        ) -> Result<VerificationResult, AttestationError> {
            self.asked.lock().expect("the lock").push((quote.to_vec(), user_data.to_vec()));
            if self.refuses {
                return Err(AttestationError::QuoteVerificationFailed {
                    enclave_id: Uuid::nil(),
                    reason: "Report data mismatch".to_owned(),
                });
            }
            let mut vr = snp_result();
            vr.tee_type = self.tee;
            if self.tee != TeeType::SevSnp {
                vr.snp_tcb = None;
            }
            vr.user_data = user_data.to_vec();
            Ok(vr)
        }
    }

    /// AMD_MI300X is refused with `tee_type_refusal`'s sentence, whatever a
    /// verifier would have answered, and no verifier is asked. Until
    /// B300-13 the two composites were refused here too, and until
    /// B300-03b AMD_MI300X reached the SEV-SNP verifier and was answered
    /// `SEV_SNP`.
    #[tokio::test]
    async fn a_refused_type_is_refused_with_its_sentence_and_no_verifier_is_asked() {
        for t in REFUSED_HERE {
            let snp = Answers::new(TeeType::SevSnp);
            let tdx = Answers::new(TeeType::Tdx);
            let gpu = idle_nras();
            let got = verify_with(&snp, &tdx, &gpu, &request(&wire(t), &[7; 64], None), &ctx()).await;
            let Err(AttestationError::QuoteVerificationFailed { enclave_id, reason }) = got else {
                panic!("{t}: not refused: {got:?}");
            };
            assert_eq!(enclave_id, Uuid::nil(), "{t}");
            let want = occam_shared::tee_type_refusal::refusal(t).expect("a refused type has a sentence");
            assert_eq!(reason, want, "{t}");
            assert!(occam_shared::tee_type_refusal::is_refusal(&reason), "{t}: {reason}");
            assert!(snp.asked().is_empty(), "{t}: the SEV-SNP verifier was asked");
            assert!(tdx.asked().is_empty(), "{t}: the TDX verifier was asked");
            assert_eq!(gpu.transport().attests(), 0, "{t}: NRAS was asked");
        }
    }

    /// S-QUOTESIZE (core security audit of 2026-12-12): a quote larger than
    /// [`MAX_QUOTE_LEN`] is refused before any verifier reads it, under every
    /// type; one at the bound reaches its verifier, and so does each genuine
    /// TDX quote of `tests/fixtures/intel/` (5243 bytes the largest).
    #[tokio::test]
    async fn s_quotesize_a_quote_past_the_bound_reaches_no_verifier() {
        const GENUINE: [&[u8]; 3] = [
            include_bytes!("../tests/fixtures/intel/live/tdx-quote-v4-gnr-6527p.dat"),
            include_bytes!("../tests/fixtures/intel/v5/tdx-quote-v5-emr.dat"),
            include_bytes!("../tests/fixtures/intel/pcs/tdx-quote-v4-spr-e4.dat"),
        ];
        for tee in ["SEV_SNP", "TDX", "SEV_SNP_WITH_NVIDIA_GPU", "TDX_WITH_NVIDIA_GPU"] {
            let snp = Answers::new(TeeType::SevSnp);
            let tdx = Answers::new(TeeType::Tdx);
            let gpu = idle_nras();
            let mut req = request(tee, &[7; 64], None);
            req.quote = vec![0; MAX_QUOTE_LEN + 1];
            let got = verify_with(&snp, &tdx, &gpu, &req, &ctx()).await;
            let Err(AttestationError::QuoteVerificationFailed { reason, .. }) = got else {
                panic!("{tee}: an oversized quote was not refused: {got:?}");
            };
            assert!(reason.contains("more than"), "{tee}: {reason}");
            assert!(snp.asked().is_empty() && tdx.asked().is_empty(), "{tee}: a verifier was asked");

            for quote in GENUINE.iter().map(|q| q.to_vec()).chain([vec![0; MAX_QUOTE_LEN]]) {
                req.quote = quote;
                verify_with(&snp, &tdx, &gpu, &req, &ctx())
                    .await
                    .unwrap_or_else(|e| panic!("{tee}: a quote within the bound was refused: {e}"));
            }
        }
    }

    /// The success path of the dispatch for the two CPU types: the result is
    /// their own verifier's, only that verifier was asked, with the request's
    /// quote and block, and `/verify` answers `tee_type` and `cpu_tee_type`
    /// both as the type verified.
    #[tokio::test]
    async fn the_dispatch_answers_a_cpu_type_with_its_own_verifiers_result() {
        for (tee, verified) in [("SEV_SNP", TeeType::SevSnp), ("TDX", TeeType::Tdx)] {
            let snp = Answers::new(TeeType::SevSnp);
            let tdx = Answers::new(TeeType::Tdx);
            let gpu = idle_nras();
            let vr = verify_with(&snp, &tdx, &gpu, &request(tee, &[7; 64], None), &ctx())
                .await
                .unwrap_or_else(|e| panic!("{tee}: the double answers a result, refused: {e}"));
            assert_eq!(vr.tee_type, verified, "{tee}: the type verified");
            assert!(vr.gpu.is_none(), "{tee}");
            let (asked, idle) = if verified == TeeType::SevSnp { (&snp, &tdx) } else { (&tdx, &snp) };
            assert_eq!(asked.asked(), vec![(vec![0_u8, 1, 2, 3], vec![7_u8; 64])], "{tee}");
            assert!(idle.asked().is_empty(), "{tee}: the other CPU verifier was asked");
            assert_eq!(gpu.transport().attests(), 0, "{tee}: NRAS was asked");

            let body = body_of(answer_verified(Uuid::from_u128(1), 0.0, &vr)).await;
            assert_eq!(body["success"], true, "{body}");
            assert_eq!(body["tee_type"], tee, "{body}");
            assert_eq!(body["cpu_tee_type"], tee, "{body}");
        }
    }

    /// The refusal arm of the dispatch (audit H7): a GPU-only type is
    /// answered exactly `gpu_alone_refused` of its own type, and no verifier
    /// is asked, NRAS included.
    #[tokio::test]
    async fn the_dispatch_refuses_a_gpu_alone_without_asking_any_verifier() {
        // One GPU-only type since lot B300-07/08.
        let t = TeeType::NvidiaB300Cc;
        let snp = Answers::new(TeeType::SevSnp);
        let tdx = Answers::new(TeeType::Tdx);
        let gpu = idle_nras();
        let got = verify_with(&snp, &tdx, &gpu, &request(&wire(t), &[7; 64], None), &ctx()).await;
        let Err(AttestationError::QuoteVerificationFailed { enclave_id, reason }) = got else {
            panic!("{t}: not refused as a GPU alone: {got:?}");
        };
        let AttestationError::QuoteVerificationFailed { enclave_id: want_id, reason: want } =
            gpu_alone_refused(t)
        else {
            panic!("{t}: gpu_alone_refused is no verification failure");
        };
        assert_eq!((enclave_id, reason), (want_id, want), "{t}");
        assert!(snp.asked().is_empty(), "{t}: the SEV-SNP verifier was asked");
        assert!(tdx.asked().is_empty(), "{t}: the TDX verifier was asked");
        assert_eq!(gpu.transport().attests(), 0, "{t}: NRAS was asked");
    }

    /// The same routing through the service's own verifiers
    /// (`verify_request` over `mock_state`, whose collateral fetchers fetch
    /// nothing), on a genuine TDX quote: each CPU type gets the answer its
    /// own verifier gives when called directly, the two verifiers answering
    /// the quote differently, and AMD_MI300X its refusal, which is neither
    /// verifier's answer. One quote for both: the SEV-SNP verifier refuses
    /// it before reading `OCCAM_SNP_REQUIRE_SINGLE_SOCKET`, which other tests
    /// of this binary set and read.
    #[tokio::test]
    async fn the_service_verifiers_answer_each_cpu_type_and_never_a_refused_type() {
        const QUOTE: &[u8] = include_bytes!("../tests/fixtures/intel/live/tdx-quote-v4-gnr-6527p.dat");
        const USER_DATA: &[u8] = include_bytes!("../tests/fixtures/intel/live/user-data.bin");
        fn said(outcome: Result<VerificationResult, AttestationError>) -> String {
            match outcome {
                Ok(vr) => format!("verified {}", vr.tee_type),
                Err(e) => format!("{e:?}"),
            }
        }
        fn ask(tee: &str) -> VerifyRequest {
            let body = serde_json::json!({ "quote": QUOTE, "tee_type": tee, "user_data": USER_DATA });
            serde_json::from_value(body).expect("a request serde reads")
        }
        let state = super::tests::mock_state();
        let by_snp = said(state.snp.verify_quote(QUOTE, USER_DATA, &ctx()).await);
        let by_tdx = said(state.tdx.verify_quote(QUOTE, USER_DATA, &ctx()).await);
        assert_ne!(by_snp, by_tdx, "the two verifiers answer this quote alike");
        for (tee, own) in [("SEV_SNP", &by_snp), ("TDX", &by_tdx)] {
            let got = said(verify_request(&state, &ask(tee), &ctx()).await);
            assert_eq!(&got, own, "{tee}: not the answer of its own verifier");
        }
        for t in REFUSED_HERE {
            let got = said(verify_request(&state, &ask(&wire(t)), &ctx()).await);
            assert_eq!(got, said(Err(tee_type_refused(t))), "{t}");
            assert!(got != by_snp && got != by_tdx, "{t}: a verifier's answer");
        }
    }

    /// What the dispatch does with every TEE type sent without GPU evidence:
    /// a table written here, one row per variant, independent of the
    /// dispatch's own arms, driven through it with the doubles.
    #[tokio::test]
    async fn every_tee_type_is_dispatched_as_this_table_says() {
        #[derive(Debug, PartialEq, Eq)]
        enum Outcome {
            /// Verified by `AppState::snp`.
            BySnp,
            /// Verified by `AppState::tdx`.
            ByTdx,
            /// Refused as a GPU alone (audit H7).
            GpuAlone,
            /// Refused by `tee_type_refusal` (B300-03b).
            Refused,
        }
        // No wildcard: a TEE type added to occam-shared stops this test
        // compiling until its row is written below.
        const fn every_variant_has_a_row(t: TeeType) {
            match t {
                TeeType::SevSnp
                | TeeType::Tdx
                | TeeType::NvidiaB300Cc
                | TeeType::AmdMi300x
                | TeeType::SevSnpWithNvidiaGpu
                | TeeType::TdxWithNvidiaGpu => {}
            }
        }
        let table = [
            (TeeType::SevSnp, Outcome::BySnp),
            (TeeType::Tdx, Outcome::ByTdx),
            (TeeType::NvidiaB300Cc, Outcome::GpuAlone),
            (TeeType::AmdMi300x, Outcome::Refused),
            // B300-10 (AI-EVD-06): a composite without GPU evidence is
            // verified as its CPU half alone (refused for want of it, from
            // B300-13 until then).
            (TeeType::SevSnpWithNvidiaGpu, Outcome::BySnp),
            (TeeType::TdxWithNvidiaGpu, Outcome::ByTdx),
        ];
        for (tee, want) in table {
            every_variant_has_a_row(tee);
            let snp = Answers::new(TeeType::SevSnp);
            let tdx = Answers::new(TeeType::Tdx);
            let gpu = idle_nras();
            let outcome = verify_with(&snp, &tdx, &gpu, &request(&wire(tee), &[7; 64], None), &ctx()).await;
            let (by_snp, by_tdx) = (!snp.asked().is_empty(), !tdx.asked().is_empty());
            assert_eq!(gpu.transport().attests(), 0, "{tee}: NRAS asked without evidence");
            let got = match outcome {
                Ok(_) if by_snp && !by_tdx => Outcome::BySnp,
                Ok(_) if by_tdx && !by_snp => Outcome::ByTdx,
                Err(AttestationError::QuoteVerificationFailed { reason, .. })
                    if !by_snp && !by_tdx && occam_shared::tee_type_refusal::is_refusal(&reason) =>
                {
                    Outcome::Refused
                }
                Err(AttestationError::QuoteVerificationFailed { reason, .. })
                    if !by_snp && !by_tdx && reason.contains(" alone is not attested") =>
                {
                    Outcome::GpuAlone
                }
                other => panic!("{tee}: an outcome no row names: {other:?}"),
            };
            assert_eq!(got, want, "{tee}");
            assert_eq!(
                occam_shared::tee_type_refusal::is_refused(tee),
                matches!(want, Outcome::GpuAlone | Outcome::Refused),
                "{tee}: the discovery document's refused list and the dispatch disagree"
            );
        }
    }

    /// The `/verify` answer of a CPU result, key by key: the nine keys,
    /// `cpu_tee_type` the one added on 2026-10-12, each old key's value as
    /// before, and no `gpu` key (B300-13 adds it to a composite's answer
    /// only). B300-02 froze the body api-gw sends, not this one; a key may
    /// be added, none may go.
    #[tokio::test]
    async fn the_verify_answer_of_a_cpu_result_keeps_its_keys_and_gains_cpu_tee_type() {
        let vr = snp_result();
        let body = body_of(answer_verified(Uuid::from_u128(1), 0.0, &vr)).await;
        let keys: std::collections::BTreeSet<&str> =
            body.as_object().expect("an object").keys().map(String::as_str).collect();
        let expected: std::collections::BTreeSet<&str> = [
            "success",
            "tcb_status",
            "tee_type",
            "request_id",
            "verified_at",
            "measurement_id",
            "signer_id",
            "snp_tcb",
            "cpu_tee_type",
        ]
        .into_iter()
        .collect();
        assert_eq!(keys, expected, "{body}");
        assert_eq!(body["success"], true);
        assert_eq!(body["tcb_status"], serde_json::to_value(TcbStatus::UpToDate).expect("JSON"));
        assert_eq!(body["tee_type"], "SEV_SNP");
        assert_eq!(body["cpu_tee_type"], "SEV_SNP");
        assert_eq!(body["request_id"], Uuid::from_u128(5).to_string());
        assert_eq!(body["verified_at"], serde_json::to_value(vr.verified_at).expect("JSON"));
        assert_eq!(body["measurement_id"], occam_shared::crypto::base64url_encode(&[0xab; 48]));
        assert_eq!(body["signer_id"], occam_shared::crypto::base64url_encode(&[0xcd; 48]));
        assert_eq!(body["snp_tcb"], serde_json::to_value(vr.snp_tcb).expect("JSON"));
    }

    /// TCB-POSTURE: a result carrying a posture and a platform id is
    /// answered with both, as computed; one without either keeps the nine
    /// keys above (the test before this one).
    #[tokio::test]
    async fn the_verify_answer_carries_the_posture_and_the_platform_id() {
        let mut vr = snp_result();
        let levels = vr.snp_tcb.expect("levels");
        let posture =
            occam_shared::tcb_baseline::snp_posture(occam_shared::tcb_baseline::embedded(), Some("Turin"), &levels);
        vr.tcb_posture = Some(posture.clone());
        vr.platform_id = Some("ab".repeat(32));
        vr.snp_platform = Some(occam_shared::snp_platform::read(4, 0));
        let body = body_of(answer_verified(Uuid::from_u128(1), 0.0, &vr)).await;
        assert_eq!(body["tcb_posture"], serde_json::to_value(&posture).expect("JSON"));
        assert_eq!(body["platform_id"], "ab".repeat(32));
        assert_eq!(body["snp_platform"]["warnings"], serde_json::json!(["ecc_disabled", "rapl_enabled"]));
    }

    /// B300-13: a composite whose quote its CPU verifier verifies and whose
    /// GPUs NRAS accepts is answered as the composite: `tee_type` the
    /// composite, `cpu_tee_type` the CPU type, `gpu` route A's two GB100
    /// summaries. Its CPU verifier is asked the request's quote and block,
    /// the other is not, and NRAS is asked once, with the body the client
    /// builds from the evidence api-gw admitted and the GPU nonce it derived.
    #[tokio::test]
    async fn a_composite_with_nras_verified_evidence_is_answered_as_the_composite() {
        for (composite, cpu) in
            [(TeeType::SevSnpWithNvidiaGpu, TeeType::SevSnp), (TeeType::TdxWithNvidiaGpu, TeeType::Tdx)]
        {
            let req = composite_request(composite);
            let snp = Answers::new(TeeType::SevSnp);
            let tdx = Answers::new(TeeType::Tdx);
            let gpu = nras_with(Answer::Body(fake_answer("accepted")));
            let vr = verify_with(&snp, &tdx, &gpu, &req, &ctx())
                .await
                .unwrap_or_else(|e| panic!("{composite}: refused: {e}"));
            assert_eq!(vr.tee_type, cpu, "{composite}: the type its quote was verified as");
            let (asked, idle) = if cpu == TeeType::SevSnp { (&snp, &tdx) } else { (&tdx, &snp) };
            assert_eq!(asked.asked(), vec![(req.quote.clone(), req.user_data.clone())], "{composite}");
            assert!(idle.asked().is_empty(), "{composite}: the other CPU verifier was asked");
            assert_eq!(gpu.transport().attests(), 1, "{composite}");
            let (arch, evidences) = occam_shared::gpu_evidence::decode(
                req.co_attestation.as_ref().expect("evidence"),
                req.gpu_nonce.as_deref().expect("a nonce"),
            )
            .expect("the case decodes");
            let sent: serde_json::Value =
                serde_json::from_slice(&gpu.transport().bodies.lock().expect("the lock")[0]).expect("JSON");
            assert_eq!(
                sent,
                nras::request_body(req.gpu_nonce.as_deref().expect("a nonce"), arch.into(), &evidences),
                "{composite}: the body NRAS was sent"
            );
            assert_eq!(sent["arch"], "BLACKWELL");

            let body = body_of(answer_verified(Uuid::from_u128(1), 0.0, &vr)).await;
            assert_eq!(body["tee_type"], wire(composite), "{body}");
            assert_eq!(body["cpu_tee_type"], wire(cpu), "{body}");
            assert_eq!(body["gpu"]["composite"], wire(composite), "{body}");
            assert_eq!(body["gpu"]["source"], "nras", "{body}");
            // Lot B300-09: the verdict's facts, read from the acceptance.
            assert_eq!(body["gpu"]["tcb_status"], "UpToDate", "{body}");
            assert_eq!(body["gpu"]["ocsp_status"], "good", "{body}");
            assert_eq!(body["gpu"]["rims_verified"], true, "{body}");
            let gpus = body["gpu"]["gpus"].as_array().expect("the GPUs");
            assert_eq!(gpus.len(), 2, "{body}");
            for (i, g) in gpus.iter().enumerate() {
                assert_eq!(g["position"], i, "{body}");
                assert_eq!(g["index"], i, "{body}");
                assert_eq!(g["hwmodel"], "GB100", "{body}");
            }
        }
    }

    /// B300-10, the user's decision of 2026-10-14 (AI-EVD-06), which
    /// reopened B300-13's of that morning: a composite without GPU evidence
    /// is verified as its CPU half alone, by its CPU half's verifier, NRAS
    /// not asked, and answered under the composite with `cpu_tee_type` the
    /// CPU half and no `gpu`: a CPU-only result. The evidence and the GPU
    /// nonce still travel together.
    #[tokio::test]
    async fn a_composite_without_evidence_is_verified_as_its_cpu_half_alone() {
        for (t, cpu) in [(TeeType::SevSnpWithNvidiaGpu, TeeType::SevSnp), (TeeType::TdxWithNvidiaGpu, TeeType::Tdx)] {
            let snp = Answers::new(TeeType::SevSnp);
            let tdx = Answers::new(TeeType::Tdx);
            let gpu = idle_nras();
            let req = request(&wire(t), &[7; 64], None);
            let vr = verify_with(&snp, &tdx, &gpu, &req, &ctx())
                .await
                .unwrap_or_else(|e| panic!("{t}: refused: {e}"));
            assert_eq!(vr.tee_type, cpu, "{t}: the type its quote was verified as");
            assert_eq!(vr.cpu_only_composite, Some(t), "{t}");
            assert!(vr.gpu.is_none(), "{t}");
            let (asked, idle) = if cpu == TeeType::SevSnp { (&snp, &tdx) } else { (&tdx, &snp) };
            assert_eq!(asked.asked(), vec![(req.quote.clone(), req.user_data.clone())], "{t}");
            assert!(idle.asked().is_empty(), "{t}: the other CPU verifier was asked");
            assert_eq!(gpu.transport().attests(), 0, "{t}: NRAS was asked");
            let body = body_of(answer_verified(Uuid::from_u128(1), 0.0, &vr)).await;
            assert_eq!(body["tee_type"], wire(t), "{body}");
            assert_eq!(body["cpu_tee_type"], wire(cpu), "{body}");
            assert!(body.get("gpu").is_none_or(serde_json::Value::is_null), "{body}");

            let mut no_nonce = composite_request(t);
            no_nonce.gpu_nonce = None;
            let mut no_evidence = composite_request(t);
            no_evidence.co_attestation = None;
            for half in [no_nonce, no_evidence] {
                let got = verify_with(&snp, &tdx, &gpu, &half, &ctx()).await;
                let Err(AttestationError::QuoteVerificationFailed { reason, .. }) = got else {
                    panic!("{t}: one half of the evidence admitted: {got:?}");
                };
                assert!(reason.contains("travel together"), "{t}: {reason}");
            }
        }
    }

    /// B300-13: NRAS is never called for a composite whose CPU quote does
    /// not verify; the CPU verifier's refusal is the answer.
    #[tokio::test]
    async fn nras_is_not_called_for_a_quote_that_does_not_verify() {
        for (composite, cpu) in
            [(TeeType::SevSnpWithNvidiaGpu, TeeType::SevSnp), (TeeType::TdxWithNvidiaGpu, TeeType::Tdx)]
        {
            let snp = Answers::refusing(TeeType::SevSnp);
            let tdx = Answers::refusing(TeeType::Tdx);
            let gpu = nras_with(Answer::Body(fake_answer("accepted")));
            let got = verify_with(&snp, &tdx, &gpu, &composite_request(composite), &ctx()).await;
            let Err(AttestationError::QuoteVerificationFailed { reason, .. }) = got else {
                panic!("{composite}: not refused: {got:?}");
            };
            assert_eq!(reason, "Report data mismatch", "{composite}");
            let asked = if cpu == TeeType::SevSnp { &snp } else { &tdx };
            assert_eq!(asked.asked().len(), 1, "{composite}: its CPU verifier was not asked");
            assert_eq!(gpu.transport().attests(), 0, "{composite}: NRAS was asked");
        }
    }

    /// B300-13: `co_attestation` without `gpu_nonce`, and the reverse, are
    /// refused under every type; evidence under a type that is not a
    /// composite is refused with its own sentence; an empty block is refused
    /// first; nothing is asked. Replaces B300-03's refusal of evidence under
    /// every type and B300-05's of a GPU nonce alone.
    #[tokio::test]
    async fn evidence_halves_and_evidence_under_a_cpu_type_are_refused() {
        let refused = |got: Result<VerificationResult, AttestationError>| match got {
            Err(AttestationError::QuoteVerificationFailed { enclave_id, reason }) if enclave_id.is_nil() => reason,
            other => panic!("not refused: {other:?}"),
        };
        for tee in [
            "SEV_SNP",
            "TDX",
            "AMD_MI300X",
            "NVIDIA_B300_CC",
            "SEV_SNP_WITH_NVIDIA_GPU",
            "TDX_WITH_NVIDIA_GPU",
        ] {
            let snp = Answers::new(TeeType::SevSnp);
            let tdx = Answers::new(TeeType::Tdx);
            let gpu = idle_nras();
            let co_only = request(tee, &[7; 64], Some(minimal_bundle()));
            assert!(carries_gpu_evidence(&co_only) && evidence_halves_apart(&co_only), "{tee}");
            assert_eq!(refused(verify_with(&snp, &tdx, &gpu, &co_only, &ctx()).await), HALVES, "{tee}");
            let mut nonce_only = request(tee, &[7; 64], None);
            nonce_only.gpu_nonce = Some("0".repeat(64));
            assert_eq!(refused(verify_with(&snp, &tdx, &gpu, &nonce_only, &ctx()).await), HALVES, "{tee}");
            let mut empty = request(tee, &[], Some(minimal_bundle()));
            empty.gpu_nonce = Some("0".repeat(64));
            let first = refused(verify_with(&snp, &tdx, &gpu, &empty, &ctx()).await);
            assert!(first.contains("user_data is empty"), "{tee}: {first}");
            let mut both = request(tee, &[7; 64], Some(minimal_bundle()));
            // Not the nonce the evidence declares: the decoding refuses it.
            both.gpu_nonce = Some("1".repeat(64));
            let got = verify_with(&snp, &tdx, &gpu, &both, &ctx()).await;
            if occam_shared::gpu_evidence::admits_gpu_evidence(both.tee_type) {
                // Admitted to the composite path, then refused by the decoding
                // of an evidence that verifies nothing, before any verifier.
                let reason = refused(got);
                assert!(reason.starts_with("co_attestation is not what api-gw admitted"), "{tee}: {reason}");
            } else {
                assert_eq!(refused(got), NOT_ADMITTED, "{tee}");
            }
            assert!(snp.asked().is_empty() && tdx.asked().is_empty(), "{tee}: a CPU verifier was asked");
            assert_eq!(gpu.transport().attests(), 0, "{tee}: NRAS was asked");
        }
        // The exact body api-gw sends with GPU evidence, under SEV_SNP.
        let snp = Answers::new(TeeType::SevSnp);
        let tdx = Answers::new(TeeType::Tdx);
        let gpu = idle_nras();
        let req = composite_request(TeeType::SevSnp);
        assert_eq!(refused(verify_with(&snp, &tdx, &gpu, &req, &ctx()).await), NOT_ADMITTED);
        assert!(snp.asked().is_empty() && gpu.transport().attests() == 0);
    }

    /// B300-21b, B300-13: a set route B admits (NVIDIA's published Blackwell
    /// GSP report under its own nonce) is refused under a CPU type, and under
    /// a composite goes to NRAS (route A), never to route B: the dispatch
    /// sends NRAS that set, and NRAS's answer for another set is refused.
    #[tokio::test]
    async fn a_set_route_b_admits_goes_to_nras_under_a_composite_and_is_refused_under_a_cpu_type() {
        let (co, nonce) = crate::gpu_local::test_support::blackwell_gsp();
        let at = DateTime::parse_from_rfc3339("2026-10-14T00:00:00Z").expect("a date").with_timezone(&Utc);
        let admitted = crate::gpu_local::appraise_set(&co, Some(&nonce), at).expect("route B admits the set");
        assert_eq!(admitted.len(), 1);
        for tee in [TeeType::SevSnpWithNvidiaGpu, TeeType::TdxWithNvidiaGpu, TeeType::SevSnp, TeeType::Tdx] {
            let mut req = request(&wire(tee), &[7; 64], None);
            req.co_attestation = Some(co.clone());
            req.gpu_nonce = Some(nonce.clone());
            let snp = Answers::new(TeeType::SevSnp);
            let tdx = Answers::new(TeeType::Tdx);
            let gpu = nras_with(Answer::Body(fake_answer("accepted")));
            let got = verify_with(&snp, &tdx, &gpu, &req, &ctx()).await;
            let Err(AttestationError::QuoteVerificationFailed { enclave_id, reason }) = got else {
                panic!("{tee}: not refused: {got:?}");
            };
            assert_eq!(enclave_id, Uuid::nil(), "{tee}");
            if occam_shared::gpu_evidence::admits_gpu_evidence(tee) {
                assert_eq!(gpu.transport().attests(), 1, "{tee}: NRAS not asked");
                let (_, evidences) = occam_shared::gpu_evidence::decode(&co, &nonce).expect("decodes");
                let sent: serde_json::Value =
                    serde_json::from_slice(&gpu.transport().bodies.lock().expect("the lock")[0]).expect("JSON");
                assert_eq!(sent, nras::request_body(&nonce, nras::NrasArch::Blackwell, &evidences), "{tee}");
                // One GPU sent, the fake's answer holds two tokens.
                assert_eq!(reason, occam_shared::nras_refusal::NrasRefusal::Form.to_string(), "{tee}");
            } else {
                assert_eq!(reason, NOT_ADMITTED, "{tee}");
                assert!(snp.asked().is_empty() && tdx.asked().is_empty(), "{tee}: a CPU verifier was asked");
                assert_eq!(gpu.transport().attests(), 0, "{tee}: NRAS was asked");
            }
        }
    }

    /// B300-13: a GPU verdict's sentence reaches the error body as
    /// `gpu_refusal`, with `OCCAM_ERR_001`; no other refusal's does; NRAS
    /// unavailable is 503 `OCCAM_ERR_012`, distinct from the audit's 503.
    #[tokio::test]
    async fn a_gpu_refusal_reaches_the_error_body_and_nothing_else_does() {
        let gpu_sentence = occam_shared::gpu_tcb::Refused::Gpu {
            index: 1,
            refusal: occam_shared::gpu_tcb::GpuTcbRefusal::Revoked(occam_shared::gpu_tcb::GpuCertificate::Device),
        }
        .to_string();
        let nras_sentence = occam_shared::nras_refusal::NrasRefusal::Submods.to_string();
        for sentence in [gpu_sentence, nras_sentence] {
            let e = AttestationError::QuoteVerificationFailed { enclave_id: Uuid::nil(), reason: sentence.clone() };
            let response = answer_failed(Uuid::nil(), &e, GpuVerdictSource::Nras).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let body = body_of(response).await;
            assert_eq!(body["gpu_refusal"], sentence.as_str(), "{body}");
            assert_eq!(body["error_code"], "OCCAM_ERR_001", "{body}");
            assert_eq!(body["error"], "Verification failed", "{body}");
        }
        for other in [
            "MRENCLAVE not in whitelist".to_owned(),
            "Report data mismatch".to_owned(),
            occam_shared::gpu_evidence::missing(TeeType::SevSnpWithNvidiaGpu).expect("a composite"),
            NOT_ADMITTED.to_owned(),
        ] {
            let e = AttestationError::QuoteVerificationFailed { enclave_id: Uuid::nil(), reason: other.clone() };
            let body = body_of(answer_failed(Uuid::nil(), &e, GpuVerdictSource::Nras).await).await;
            assert!(body.get("gpu_refusal").is_none(), "{other}: {body}");
        }
        let unavailable = answer_failed(Uuid::nil(), &nras::nras_unavailable(), GpuVerdictSource::Nras).await;
        assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = body_of(unavailable).await;
        assert_eq!(body["error_code"], "OCCAM_ERR_012", "{body}");
        assert!(body.get("gpu_refusal").is_none(), "{body}");
        let audit = answer_failed(Uuid::nil(), &audit_unavailable(), GpuVerdictSource::Nras).await;
        assert_eq!(body_of(audit).await["error_code"], "OCCAM_ERR_016");
        assert!(!nras::is_nras_unavailable(&audit_unavailable()));
        assert!(!is_audit_unavailable(&nras::nras_unavailable()));
    }

    /// 2026-12-08: a TCB refusal carries its `tcb_refusal` beside
    /// `OCCAM_ERR_008`, so the customer reads the status and its cause; no
    /// other refusal carries one.
    #[tokio::test]
    async fn a_tcb_refusal_reaches_the_error_body_with_its_cause() {
        use occam_shared::tcb_refusal::{TcbRefusal, TcbRefusalCause};
        let refusal = TcbRefusal::new(occam_shared::TcbStatus::OutOfDate, TcbRefusalCause::IntelVerdict);
        let e = AttestationError::tcb_refused(refusal.clone());
        let response = answer_failed(Uuid::nil(), &e, GpuVerdictSource::Nras).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = body_of(response).await;
        assert_eq!(body["error_code"], "OCCAM_ERR_008", "{body}");
        assert_eq!(body["error"], "Verification failed", "{body}");
        let carried: TcbRefusal = serde_json::from_value(body["tcb_refusal"].clone()).expect("tcb_refusal");
        assert_eq!(carried, refusal);
        assert_eq!(body["tcb_refusal"]["cause"], "intel_verdict", "{body}");

        let other = AttestationError::QuoteVerificationFailed { enclave_id: Uuid::nil(), reason: "x".to_owned() };
        let body = body_of(answer_failed(Uuid::nil(), &other, GpuVerdictSource::Nras).await).await;
        assert!(body.get("tcb_refusal").is_none(), "{body}");
    }

    /// B300-13: a composite whose GPUs NRAS refuses is refused with
    /// `gpu_tcb`'s sentence, carried to api-gw; one NRAS cannot answer is a
    /// 503 `OCCAM_ERR_012`, through the real dispatch and answer.
    #[tokio::test]
    async fn a_composite_refused_by_nras_carries_its_sentence_and_an_outage_is_a_503() {
        let req = composite_request(TeeType::SevSnpWithNvidiaGpu);
        let (snp, tdx) = (Answers::new(TeeType::SevSnp), Answers::new(TeeType::Tdx));
        let gpu = nras_with(Answer::Body(fake_answer("device_ocsp_revoked")));
        let err = verify_with(&snp, &tdx, &gpu, &req, &ctx()).await.expect_err("revoked");
        let body = body_of(answer_failed(Uuid::nil(), &err, GpuVerdictSource::Nras).await).await;
        let reason = body["gpu_refusal"].as_str().expect("the sentence carried").to_owned();
        assert_eq!(occam_shared::fail_code::classify(&reason), occam_shared::fail_code::FailCode::GpuRevoked);

        let gpu = nras_with(Answer::Fault(Transient::Status(503)));
        let err = verify_with(&snp, &tdx, &gpu, &req, &ctx()).await.expect_err("unavailable");
        assert!(nras::is_nras_unavailable(&err), "{err}");
        assert_eq!(answer_failed(Uuid::nil(), &err, GpuVerdictSource::Nras).await.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    /// Route B's entries of `GET /admin/collateral` (B300-22): the RIM
    /// service and NVIDIA's OCSP responder, at the URLs the client calls,
    /// consulted exactly when `OCCAM_GPU_ROUTE=local`, NRAS's two then not;
    /// each note saying the cache, its duration and air-gap mode.
    #[test]
    fn route_b_collateral_entries_follow_the_route() {
        let local = collateral_endpoints(None, &[], false, GpuVerdictSource::Local);
        let nvidia: Vec<_> = local.iter().filter(|e| e.manufacturer == "NVIDIA").collect();
        assert_eq!(nvidia.len(), 4);
        assert!(!nvidia[0].consulted && !nvidia[1].consulted, "NRAS under route B");
        let (rim, ocsp) = (nvidia[2], nvidia[3]);
        assert_eq!(rim.url, "https://rim.attestation.nvidia.com/v1/rim/{rim_id}");
        assert_eq!(ocsp.url, "https://ocsp.ndis.nvidia.com");
        for entry in [rim, ocsp] {
            assert!(entry.consulted, "{}", entry.service_name);
            let note = entry.note.as_deref().unwrap_or_default();
            for word in ["nvidia_collateral_cache", "air-gap", "verified again on every read", "3 s"] {
                assert!(note.contains(word) || (word == "nvidia_collateral_cache" && note.contains("nextUpdate")), "{}: {word}: {note}", entry.service_name);
            }
            assert!(!note.starts_with("not called"), "{note}");
        }
        assert!(ocsp.note.as_deref().unwrap_or_default().contains("certificateHold"));
        let nras_route = collateral_endpoints(None, &[], false, GpuVerdictSource::Nras);
        for e in nras_route.iter().filter(|e| e.service_name.contains("route B")) {
            assert!(e.note.as_deref().unwrap_or_default().starts_with("not called: OCCAM_GPU_ROUTE is nras"), "{}", e.service_name);
        }
    }

    /// A double of a GPU route: it answers as it is told and counts its calls.
    struct CountingRoute {
        source: GpuVerdictSource,
        calls: std::sync::atomic::AtomicUsize,
    }

    #[async_trait]
    impl nras::GpuRoute for CountingRoute {
        fn source(&self) -> GpuVerdictSource {
            self.source
        }

        async fn appraise(
            &self,
            _: &[occam_shared::gpu_evidence::DecodedEvidence],
            _: nras::NrasArch,
            _: &str,
            _: &VerifyContext,
        ) -> Result<nras::AcceptedGpus, AttestationError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(AttestationError::QuoteVerificationFailed { enclave_id: Uuid::nil(), reason: "counted".to_owned() })
        }
    }

    /// The route the deployment selects is the one called, never the other,
    /// and the one a result and a refusal are named with (B300-22); a CPU
    /// type with GPU evidence is refused before either; the setting is read
    /// by `route_from_env`, which refuses a value it does not know.
    #[tokio::test]
    async fn the_selected_route_is_the_one_called() {
        for route in [GpuVerdictSource::Nras, GpuVerdictSource::Local] {
            let nras_double = CountingRoute { source: GpuVerdictSource::Nras, calls: 0.into() };
            let local_double = CountingRoute { source: GpuVerdictSource::Local, calls: 0.into() };
            let selected = SelectedRoute { route, nras: &nras_double, local: &local_double };
            assert_eq!(nras::GpuRoute::source(&selected), route);
            let (snp, tdx) = (Answers::new(TeeType::SevSnp), Answers::new(TeeType::Tdx));
            let req = composite_request(TeeType::SevSnpWithNvidiaGpu);
            let got = verify_with(&snp, &tdx, &selected, &req, &ctx()).await;
            assert!(got.is_err(), "{route}: the double refuses");
            let counts = (
                nras_double.calls.load(std::sync::atomic::Ordering::SeqCst),
                local_double.calls.load(std::sync::atomic::Ordering::SeqCst),
            );
            assert_eq!(counts, if route == GpuVerdictSource::Nras { (1, 0) } else { (0, 1) }, "{route}");
            // Under a CPU type, GPU evidence is refused before either route.
            let cpu = composite_request(TeeType::SevSnp);
            let got = verify_with(&snp, &tdx, &selected, &cpu, &ctx()).await;
            assert!(
                matches!(&got, Err(AttestationError::QuoteVerificationFailed { reason, .. }) if reason == NOT_ADMITTED),
                "{got:?}"
            );
            assert_eq!(nras_double.calls.load(std::sync::atomic::Ordering::SeqCst) + local_double.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        }
        assert!(occam_shared::gpu_appraisal::route_from(Some("bogus")).is_err(), "a start refuses it");
    }

    /// Route B through the dispatch (B300-22): NVIDIA's published GB100 GSP
    /// report under its own nonce, NVIDIA's captured OCSP answers and the
    /// test RIMs on its reference values: the answer names the composite,
    /// route B (`local`) and the chip, and a refusal of route B is named
    /// `local` in the error body.
    #[tokio::test]
    async fn route_b_answers_a_composite_as_local() {
        use crate::local_route::test_support::{add_test_ocsp, captured_ocsp, route, serving};
        let (co, nonce) = crate::gpu_local::test_support::blackwell_gsp();
        let mut req = request(&wire(TeeType::SevSnpWithNvidiaGpu), &[7; 64], None);
        req.co_attestation = Some(co);
        req.gpu_nonce = Some(nonce);
        let store = captured_ocsp().await;
        add_test_ocsp(&store, "signer-good.der", "ca-good.der").await;
        let local = route(serving("driver.xml", "vbios.xml"), store, false);
        let (snp, tdx) = (Answers::new(TeeType::SevSnp), Answers::new(TeeType::Tdx));
        let idle = idle_nras();
        let selected = SelectedRoute { route: GpuVerdictSource::Local, nras: &idle, local: &local };
        let vr = verify_with(&snp, &tdx, &selected, &req, &ctx()).await.expect("accepted by route B");
        let body = body_of(answer_verified(Uuid::from_u128(1), 0.0, &vr)).await;
        assert_eq!(body["tee_type"], "SEV_SNP_WITH_NVIDIA_GPU", "{body}");
        assert_eq!(body["gpu"]["source"], "local", "{body}");
        assert_eq!(body["gpu"]["tcb_status"], "UpToDate", "{body}");
        assert_eq!(body["gpu"]["gpus"][0]["hwmodel"], "GB100", "{body}");
        // Refused by route B: the sentence, named `local`.
        let store = captured_ocsp().await;
        add_test_ocsp(&store, "signer-hold.der", "ca-good.der").await;
        let local = route(serving("driver.xml", "vbios.xml"), store, false);
        let selected = SelectedRoute { route: GpuVerdictSource::Local, nras: &idle, local: &local };
        let err = verify_with(&snp, &tdx, &selected, &req, &ctx()).await.expect_err("on hold");
        let body = body_of(answer_failed(Uuid::nil(), &err, GpuVerdictSource::Local).await).await;
        assert_eq!(body["gpu_verdict_source"], "local", "{body}");
        assert!(body["gpu_refusal"].as_str().is_some_and(|r| r.contains("certificateHold")), "{body}");
    }

    /// Lot B300-09 (AI-EAT-06): an error body names the route of the GPU
    /// verdict it carries, `nras`, exactly when it carries one: never beside
    /// another refusal, nor in NRAS's 503 or the audit's 503.
    #[tokio::test]
    async fn a_gpu_refusal_names_its_route() {
        let req = composite_request(TeeType::SevSnpWithNvidiaGpu);
        let (snp, tdx) = (Answers::new(TeeType::SevSnp), Answers::new(TeeType::Tdx));
        let gpu = nras_with(Answer::Body(fake_answer("device_ocsp_revoked")));
        let err = verify_with(&snp, &tdx, &gpu, &req, &ctx()).await.expect_err("revoked");
        let body = body_of(answer_failed(Uuid::nil(), &err, GpuVerdictSource::Nras).await).await;
        assert!(body["gpu_refusal"].is_string(), "{body}");
        assert_eq!(body["gpu_verdict_source"], "nras", "{body}");
        for other in ["MRENCLAVE not in whitelist", "Report data mismatch"] {
            let e = AttestationError::QuoteVerificationFailed { enclave_id: Uuid::nil(), reason: other.to_owned() };
            let body = body_of(answer_failed(Uuid::nil(), &e, GpuVerdictSource::Nras).await).await;
            assert!(body.get("gpu_verdict_source").is_none(), "{other}: {body}");
        }
        for e in [nras::nras_unavailable(), audit_unavailable()] {
            let body = body_of(answer_failed(Uuid::nil(), &e, GpuVerdictSource::Nras).await).await;
            assert!(body.get("gpu_verdict_source").is_none(), "{e}: {body}");
        }
    }
}

/// The refusal of a GPU report alone, as it reads on 2026-10-12, frozen before
/// the B300 work (B300-02): written from `gpu_alone_refused` (one space after
/// the semicolon, where its line continues), seen green on 5913b93a, never
/// edited. On `NVIDIA_B300_CC`, never `NVIDIA_B100_CC`, which decision Q-17
/// removes.
///
/// Contract change, the user's decision of 2026-10-13 (lot B300-07/08, C-62):
/// `NVIDIA_H100_CC` is no TEE type any more, so its case is removed, said in
/// the CHANGELOG; the expected sentence of `NVIDIA_B300_CC` is the same
/// bytes. The loop over one case is gone with it (`clippy::single_element_loop`
/// is denied); the assertion is the loop's body as it was.
#[cfg(test)]
mod frozen_gpu_alone_tests {
    use super::*;

    #[test]
    fn the_gpu_alone_refusal_is_this_sentence() {
        let (tee, name) = (TeeType::NvidiaB300Cc, "NVIDIA_B300_CC");
        let AttestationError::QuoteVerificationFailed { enclave_id, reason } = gpu_alone_refused(tee) else {
            panic!("not a verification failure");
        };
        assert_eq!(enclave_id, Uuid::nil());
        assert_eq!(
            reason,
            format!(
                "{name} alone is not attested: a GPU report binds no nonce of this service; send it inside a co-attestation (SEV_SNP_WITH_NVIDIA_GPU or TDX_WITH_NVIDIA_GPU)"
            )
        );
    }
}

/// S-DBROLES (2026-11-13): verifier-svc's own database role, `occam_verifier`,
/// runs the service's real queries on the schema's migrations applied in a
/// scratch database, and is refused the tables it is not granted.
#[cfg(test)]
mod db_role_tests {
    use std::sync::Arc;

    use occam_shared::kms_client::MockKmsClient;
    use occam_shared::service_identity::Service;
    use occam_shared::service_roles_fixture::{is_permission_denied, test_url, ScratchDb};
    use occam_shared::types::{TcbStatus, TeeType};

    use crate::nvidia_collateral::{CollateralStore, Kind, PgCollateralStore};
    use crate::pck_cache::{PckCache, PckCacheEntry};
    use crate::settings_store::SystemSettings;

    /// Every table the service touches, through its own code, as its role:
    /// `system_settings` (seed, upsert, read), `pck_cache` (L2 write, read,
    /// the last-used UPDATE, the prune's DELETE), `nvidia_collateral_cache`
    /// (upsert, read, the eviction's DELETE). Then a table of another
    /// service, refused.
    ///
    /// To watch it fail: drop a privilege of `occam_verifier` from the
    /// schema's service-roles block.
    #[tokio::test]
    #[ignore = "pg_integration: needs OCCAM_TEST_DATABASE_URL (a superuser)"]
    async fn pg_integration_the_verifier_runs_as_its_own_role() {
        let Some(url) = test_url() else { return };
        let db = ScratchDb::new(&url).await;
        let pool = db.pool_as(Service::VerifierSvc).await;

        let settings = SystemSettings::new(pool.clone());
        assert!(settings.seed_if_absent("air_gap_mode", "false", "test").await.expect("seed"));
        settings.set("air_gap_mode", "true", "test").await.expect("the upsert");
        assert_eq!(settings.get("air_gap_mode").await.expect("read").as_deref(), Some("true"));

        let cache = PckCache::with_database(Arc::new(MockKmsClient::new()), "eu-west-gra", pool.clone());
        let entry = PckCacheEntry {
            pck_cert: vec![1],
            intermediate_cert: vec![2],
            tcb_status: TcbStatus::UpToDate,
            tcb_svn: vec![1],
            cached_at: chrono::Utc::now(),
            platform_id_hash: [7; 32],
            tee_type: TeeType::SevSnp,
        };
        cache.put(&entry).await.expect("the L2 write");
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM pck_cache").fetch_one(&db.admin).await.expect("count");
        assert_eq!(rows, 1, "the L2 write did not land as occam_verifier");
        let fresh = PckCache::with_database(Arc::new(MockKmsClient::new()), "eu-west-gra", pool.clone());
        assert!(fresh.get(&[7; 32]).await.expect("read").is_some(), "the L2 read as occam_verifier");
        let _ = fresh.prune_expired().await;

        let store = PgCollateralStore::new(pool.clone());
        let now = chrono::Utc::now().timestamp();
        store.put(Kind::Rim, "a", b"one", now + 60).await;
        store.put(Kind::Rim, "a", b"two", now + 60).await;
        assert_eq!(store.get(Kind::Rim, "a", now).await.expect("read").as_deref(), Some(&b"two"[..]));

        for refused in [
            "SELECT 1 FROM tenants LIMIT 1",
            "SELECT 1 FROM policies LIMIT 1",
            "SELECT 1 FROM audit_log LIMIT 1",
            "DELETE FROM system_settings",
        ] {
            let r = sqlx::query(refused).execute(&pool).await;
            assert!(is_permission_denied(&r), "occam_verifier ran `{refused}`: {r:?}");
        }
        pool.close().await;
        db.drop().await;
    }
}
