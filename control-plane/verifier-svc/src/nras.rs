//! Route A: GPU evidence verified by NVIDIA's Remote Attestation Service
//! (NRAS), and its answer read into a TCB verdict (B300-13, 2026-10-14).
//!
//! # What this module is
//!
//! The one product reading of NRAS's answer (decision D17: the client lives
//! in verifier-svc). A composite attestation (`SEV_SNP_WITH_NVIDIA_GPU`,
//! `TDX_WITH_NVIDIA_GPU`) whose CPU quote has verified sends its GPU
//! evidence, decoded by `occam_shared::gpu_evidence::decode`, to
//! [`NRAS_ATTEST_URL`] ([`request_body`]), with the GPU nonce api-gw derived
//! (`gpu_binding::gpu_nonce_hex`, never one an evidence declares). NRAS
//! answers a detached EAT: an overall token and one token per GPU, each
//! signed ES384 by a key it publishes at [`NRAS_JWKS_URL`].
//!
//! NRAS's answer is a fact about NVIDIA's service (CLAUDE.md, *The
//! corollary*), so this is a port, not a reading of ours: every rule below
//! cites the NVIDIA source it ports, NVIDIA/attestation-sdk at `11b2bfeb`
//! (libnvat 2.0.0) and nvtrust's `nras_utils.py`, the same citations
//! `tools/nras-eat-check.py` (the capture tool's gate, not a second
//! implementation) gives.
//!
//! 1. The answer is `[["JWT", overall], {"GPU-0": token, ...}]`, one GPU
//!    token per evidence sent, in the order of `evidence_list` (NRAS
//!    release notes v1.1.0): else [`NrasRefusal::Form`].
//! 2. Each token: header `alg` `ES384` and a `kid` (`nv_jwt.cpp:85-92`); the
//!    `kid` among NRAS's published keys, fetched again once when it is not
//!    (`nv_jwt.cpp:195-216`); the key is `x5c[0]` of that JWK, whose public
//!    key must be the JWK's `x`, `y`, and `x5c[0]` issued by `x5c[1]` when
//!    there is one; no root is pinned, NVIDIA pins none for NRAS
//!    (`nv_jwt.cpp:265-299`, C-18 of the specification: trust rests on TLS
//!    to NRAS and on `iss`); `x5c[0]` within its validity period; then the
//!    ES384 signature, `R || S` (RFC 7518 section 3.4), over
//!    `header.payload`.
//! 3. Each token: `iss` is NRAS's (`nv_jwt.cpp:188-191`); `nbf` and `exp`
//!    with NVIDIA's 60 s of skew (`nv_jwt.h:41`); `eat_nonce` is this
//!    attestation's GPU nonce, in the overall token and in every GPU token
//!    (AI-BIND-06); `x-nvidia-ver` (overall) and
//!    `x-nvidia-gpu-claims-version` (each GPU) `4.0`.
//! 4. The overall token's `submods` holds, for `GPU-0` to `GPU-(n-1)` and
//!    nothing else, `["DIGEST", ["SHA-256", hex]]`, the SHA-256 of that GPU
//!    token's text (`verify.cpp:140-173`, `nras_utils.py:23-34`).
//!
//! A refusal of these is NRAS's answer not verifying, not a fact about a
//! GPU: `occam_shared::nras_refusal`, code `nras_answer_unverified`.
//!
//! # From NRAS's claims to the facts of a GPU
//!
//! Each GPU token's claims are then mapped onto `gpu_tcb::GpuTcbFacts`,
//! failing closed: only a value seen in a real NRAS answer or cited from
//! NVIDIA counts as a success ([`gpu_facts`]), and `gpu_tcb::verdict_of_all`
//! decides before any policy (Q-13, Q-14). A GPU refused has `gpu_tcb`'s
//! sentence and one of its four codes. Two rules of this route:
//!
//! - A RIM NRAS did not try to fetch (its claims `null`, `fetched` `null`) is
//!   given to the verdict as `RimFacts::NotObtained`, and when that is what
//!   decides the verdict, the answer is refused instead
//!   ([`NrasRefusal::ClaimUnexplained`]): a null an earlier failure of that
//!   GPU explains (the capture's VBIOS RIM after its driver RIM's `404`)
//!   decides nothing, and one nothing explains is not an outage of NVIDIA's
//!   RIM service. The `404` itself, error `5009` `RIM_BUNDLE_NOT_FOUND`, is
//!   `RimFacts::NotPublished`.
//! - Every GPU accepted while `x-nvidia-overall-att-result` is not `true`
//!   refuses the answer ([`NrasRefusal::OverallFalse`]): NRAS's own verdict
//!   contradicts the claims it signed. A GPU refused while NRAS says `true`
//!   is refused all the same: this route is never laxer than NRAS, and may
//!   be stricter.
//!
//! The declared architecture is crossed with `hwmodel` (AI-EVD-01, C-57):
//! a report whose chip is not the architecture's (`GB` for Blackwell, `GH`
//! for Hopper) is a report not read as its evidence declares it.
//!
//! # Outages, the breaker, the audit
//!
//! NRAS unreachable, a timeout, `408`, `429` or `5xx`, its keys unreachable,
//! air-gap mode: a transient fault ([`NrasUnavailable`]), answered 503
//! `OCCAM_ERR_012` by `/verify` and by api-gw, nothing recorded, never a
//! verdict, and no verdict cached to bridge it (AI-VER-04, Q-15). A `401`,
//! `402`, `403`, `404`, `405`, `406`, `407` or `415` is about this service's
//! request, never the evidence's body (a service key missing or refused, a
//! quota on the account, a route moved, a header): the same 503, logged as
//! an error naming `OCCAM_NRAS_SERVICE_KEY` ([`Transient::Denied`]). A
//! `400`, `413` or `422` is NRAS refusing this request's evidence:
//! [`NrasRefusal::Status`]. Any other `4xx` is a 503 too, NRAS having
//! answered something this client does not know ([`Transient::Unexpected`]).
//!
//! The route stays inside api-gw's budget for its call to `/verify` (10 s,
//! `build_internal_http_client(10)`; AI-NFR-01's 10 s for route A): NRAS
//! [`ATTEST_TIMEOUT`], the wait for the keys' lock [`KEYS_LOCK_WAIT`] and a
//! JWKS fetch [`JWKS_TIMEOUT`], 8 s in all ([`ROUTE_BUDGET`]), each enforced
//! here whatever the transport, so that a slow NRAS is a fault counted here,
//! never an answer api-gw has already given up on. After
//! [`BREAKER_THRESHOLD`] faults in a row (NRAS's, its keys', a denial of this
//! service's request, or a call abandoned before its outcome was known) the
//! breaker opens for [`BREAKER_OPEN`], answering the same 503 without
//! calling NRAS, then lets one trial through (decision D7: the agent backs
//! off only on a failed heartbeat, so the service does not hammer a service
//! that is down, or one that refuses this service's key). What a tenant's
//! evidence can make NRAS answer (`400`, `413`, `422`, another `4xx`) is
//! never counted, and neither is a wait for another attestation's fetch of
//! the keys past [`KEYS_LOCK_WAIT`], which is no fault of NRAS. The breaker
//! is one per verifier-svc replica, shared by every tenant: a fault NRAS
//! gives one tenant's evidence (a `5xx`, an answer past [`ATTEST_TIMEOUT`])
//! counts for all (Runbook 16).
//!
//! Every call to NRAS and to its JWKS writes its `collateral.*` audit entry
//! before its answer is used (AI-VER-13), as AMD KDS's and Intel PCS's do.
//!
//! A refusal's WARN line, `NRAS: the GPU evidence is refused`, carries
//! beside its sentence what NRAS said of each GPU it could not verify
//! (NRAS-DETAILS, 2026-10-21): each GPU token's `x-nvidia-error-details`,
//! its code, HTTP status, message and description (for `5009`, the RIM id
//! NRAS looked for), read only from tokens that verified ([`error_details`],
//! [`NrasErrorDetails`]), each text bounded. Never in the refusal's
//! sentence, which names no string NRAS wrote: on 2026-10-21 only NVIDIA's
//! `nvattest`, run in the TD, named the RIM id of the B300 host's refusal.
//!
//! # What it does not do
//!
//! Route B (`local_route`, B300-22) is the other implementation of
//! [`GpuRoute`], selected instead of this one by `OCCAM_GPU_ROUTE=local`. No
//! `gpu_claims` in the result (B300-09); no GPU field of a policy evaluated
//! (B300-07). The NRAS service key (`OCCAM_NRAS_SERVICE_KEY`, optional: the
//! capture of 2026-10-12 was served without one) comes since B300-17 from
//! the Secret `occam-nras-service-key`: through the chart in the pods, through
//! the credentials disk in the decision-plane guests, where the measured
//! `/etc/occam/credential-names` admits its name and never carries its value.
//!
//! Written on the workstation on 2026-10-14; built and tested in WSL, not
//! built on the server, never called against NRAS.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use occam_shared::gpu_evidence::{DecodedEvidence, GpuArch};
use occam_shared::gpu_tcb::{
    distinct_devices, verdict_of_all, Accepted, CertificateFacts, ChainState, Check, GpuTcbFacts, GpuTcbRefusal,
    Measurements, OcspStatus, ReportFacts, Refused, Rim, RimFacts, Unknown,
};
use occam_shared::nras_refusal::{NrasRefusal, Token};
use occam_shared::types::AuditAction;
use occam_shared::AttestationError;
use p384::ecdsa::signature::Verifier as _;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use x509_cert::der::{Decode, Encode};
use x509_cert::Certificate;

use crate::VerifyContext;

/// NRAS's GPU attestation route, claims 4.0 (the URL NVIDIA's SDK 2.0.0
/// calls, and the one the capture of 2026-10-12 was answered on). Declared in
/// `occam_shared::gpu_appraisal` since lot B300-09, so that the discovery
/// document names the URL this route calls.
pub(crate) use occam_shared::gpu_appraisal::NRAS_ATTEST_URL;
/// The answer's GPU summaries and the answer itself, one wire type with
/// api-gw since lot B300-09 (`occam_shared::gpu_appraisal`).
pub(crate) use occam_shared::gpu_appraisal::{GpuAppraisal, GpuSummary};
use occam_shared::gpu_appraisal::GpuVerdictSource;

/// The route this module is: `nras` in the verifier's answer, a result's
/// `gpu_claims[].verdict_source` and the audit details. Route B (lot
/// B300-22) is to write its own.
pub(crate) const SOURCE: GpuVerdictSource = GpuVerdictSource::Nras;
/// Where NRAS publishes its signing keys (fetched by the capture of
/// 2026-10-12 the same minute as its answer).
pub(crate) const NRAS_JWKS_URL: &str = "https://nras.attestation.nvidia.com/.well-known/jwks.json";
/// The `iss` of every NRAS token: the base URL asked (`nv_jwt.cpp:188-191`).
pub(crate) const NRAS_ISSUER: &str = "https://nras.attestation.nvidia.com";
/// The claims version asked and required: 4.0, NVIDIA's SDK 2.0.0's.
pub(crate) const CLAIMS_VERSION: &str = "4.0";
/// NVIDIA's skew on `nbf` and `exp` (`nv_jwt.h:41`).
const SKEW_SECS: i64 = 60;
/// How long the published keys are kept before they are fetched again.
const JWKS_TTL: Duration = Duration::from_secs(3600);
/// The shortest interval between two fetches of the keys on an unknown
/// `kid`, so that a token naming a key nobody publishes cannot make every
/// attestation fetch them.
const JWKS_REFETCH_MIN: Duration = Duration::from_secs(10);
/// The largest answer read from NRAS: a refusal past it, never a truncation.
const MAX_ANSWER_BYTES: usize = 1 << 20;
/// The largest JWKS read (the one of 2026-10-12 is 178 KB, 72 keys).
const MAX_JWKS_BYTES: usize = 1 << 20;
/// The longest `hwmodel`, driver or VBIOS version carried into a result.
const MAX_CLAIM_TEXT: usize = 64;
/// How many transient faults in a row open the breaker.
pub(crate) const BREAKER_THRESHOLD: u32 = 3;
/// How long the breaker stays open before one trial call.
pub(crate) const BREAKER_OPEN: Duration = Duration::from_secs(60);
/// The connection timeout of a call to NRAS or to its keys.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// The longest a call to NRAS's attestation route may take, its connection
/// included: past it, a transient fault.
pub(crate) const ATTEST_TIMEOUT: Duration = Duration::from_secs(5);
/// The longest an attestation waits for another one's fetch of the keys.
pub(crate) const KEYS_LOCK_WAIT: Duration = Duration::from_secs(1);
/// The longest a fetch of NRAS's keys may take (the JWKS of 2026-10-12 is
/// 178 KB).
pub(crate) const JWKS_TIMEOUT: Duration = Duration::from_secs(2);
/// The longest route A may spend on NRAS for one attestation: under api-gw's
/// 10 s for the whole of `/verify`, with 2 s left to the CPU quote.
pub(crate) const ROUTE_BUDGET: Duration = Duration::from_secs(
    ATTEST_TIMEOUT.as_secs() + KEYS_LOCK_WAIT.as_secs() + JWKS_TIMEOUT.as_secs(),
);
/// The revocation reason of a hold, as RFC 5280 section 5.3.1 names it.
/// Not seen in an NRAS answer by this project: any other reason of a
/// `revoked` status is a revocation, which refuses too (under another code).
const CERTIFICATE_HOLD: &str = "certificateHold";
/// NRAS's error code for a RIM NVIDIA does not publish (GPU 0 of the
/// capture of 2026-10-12: `RIM_BUNDLE_NOT_FOUND`, `404 NOT_FOUND`).
const RIM_BUNDLE_NOT_FOUND: i64 = 5009;

/// The names of the claims this route reads: the closed list a refusal's
/// sentence may name, never a string NRAS wrote. Each is the capture's.
mod claim {
    pub(super) const ISS: &str = "iss";
    pub(super) const NBF: &str = "nbf";
    pub(super) const EXP: &str = "exp";
    pub(super) const EAT_NONCE: &str = "eat_nonce";
    pub(super) const VER: &str = "x-nvidia-ver";
    pub(super) const OVERALL: &str = "x-nvidia-overall-att-result";
    pub(super) const SUBMODS: &str = "submods";
    pub(super) const GPU_CLAIMS_VERSION: &str = "x-nvidia-gpu-claims-version";
    pub(super) const HWMODEL: &str = "hwmodel";
    /// The GPU's device identity (its device certificate's serial number in
    /// decimal), read to refuse one device presented twice (audit of
    /// 2026-10-28, P-1).
    pub(super) const UEID: &str = "ueid";
    pub(super) const DRIVER_VERSION: &str = "x-nvidia-gpu-driver-version";
    pub(super) const VBIOS_VERSION: &str = "x-nvidia-gpu-vbios-version";
    pub(super) const REPORT_PARSED: &str = "x-nvidia-gpu-attestation-report-parsed";
    pub(super) const ARCH_CHECK: &str = "x-nvidia-gpu-arch-check";
    pub(super) const REPORT_SIGNATURE: &str = "x-nvidia-gpu-attestation-report-signature-verified";
    pub(super) const REPORT_NONCE: &str = "x-nvidia-gpu-attestation-report-nonce-match";
    pub(super) const REPORT_FWID: &str = "x-nvidia-gpu-attestation-report-cert-chain-fwid-match";
    pub(super) const DEVICE_CHAIN: &str = "x-nvidia-gpu-attestation-report-cert-chain";
    pub(super) const MEASRES: &str = "measres";
    pub(super) const INDEX_NO_CONFLICT: &str = "x-nvidia-gpu-vbios-index-no-conflict";
    pub(super) const MISMATCH: &str = "x-nvidia-mismatch-opaque-data-records";
    pub(super) const ERROR_DETAILS: &str = "x-nvidia-error-details";
    pub(super) const WARNING: &str = "x-nvidia-attestation-warning";
    pub(super) const CERT_STATUS: &str = "x-nvidia-cert-status";
    pub(super) const OCSP_STATUS: &str = "x-nvidia-cert-ocsp-status";
    pub(super) const OCSP_VALID: &str = "x-nvidia-cert-ocsp-response-valid";
    pub(super) const OCSP_NONCE: &str = "x-nvidia-cert-ocsp-nonce-matches";
    pub(super) const REVOCATION_REASON: &str = "x-nvidia-cert-revocation-reason";
}

/// The claims of one RIM, the driver's or the VBIOS's.
struct RimClaims {
    rim: Rim,
    fetched: &'static str,
    chain: &'static str,
    schema: &'static str,
    signature: &'static str,
    version: &'static str,
    measurements: &'static str,
}

/// The driver RIM's claims.
const DRIVER_RIM: RimClaims = RimClaims {
    rim: Rim::Driver,
    fetched: "x-nvidia-gpu-driver-rim-fetched",
    chain: "x-nvidia-gpu-driver-rim-cert-chain",
    schema: "x-nvidia-gpu-driver-rim-schema-validated",
    signature: "x-nvidia-gpu-driver-rim-signature-verified",
    version: "x-nvidia-gpu-driver-rim-version-match",
    measurements: "x-nvidia-gpu-driver-rim-measurements-available",
};

/// The VBIOS RIM's claims.
const VBIOS_RIM: RimClaims = RimClaims {
    rim: Rim::Vbios,
    fetched: "x-nvidia-gpu-vbios-rim-fetched",
    chain: "x-nvidia-gpu-vbios-rim-cert-chain",
    schema: "x-nvidia-gpu-vbios-rim-schema-validated",
    signature: "x-nvidia-gpu-vbios-rim-signature-verified",
    version: "x-nvidia-gpu-vbios-rim-version-match",
    measurements: "x-nvidia-gpu-vbios-rim-measurements-available",
};

// =============================================================================
// The request
// =============================================================================

/// The architecture NRAS is told the GPUs are (`arch`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NrasArch {
    /// NVIDIA Hopper: reachable from the tests on the capture of 2026-10-12
    /// only, `/v1/attest` taking Blackwell evidence alone (the user's
    /// decision of 2026-10-13).
    Hopper,
    /// NVIDIA Blackwell, an HGX B300's.
    Blackwell,
}

impl NrasArch {
    /// The name NRAS reads.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Hopper => "HOPPER",
            Self::Blackwell => "BLACKWELL",
        }
    }

    /// How a chip of this architecture starts its `hwmodel` at NRAS: the
    /// capture's Hopper GPUs read `GH100` (C-57).
    pub(crate) const fn chip_prefix(self) -> &'static str {
        match self {
            Self::Hopper => "GH",
            Self::Blackwell => "GB",
        }
    }
}

impl From<GpuArch> for NrasArch {
    fn from(arch: GpuArch) -> Self {
        match arch {
            GpuArch::Blackwell => Self::Blackwell,
        }
    }
}

/// The body NRAS is sent: NRAS's `GPUAttestationRequestV4`, `nonce` the GPU
/// nonce in lowercase hex, `evidence_list` each evidence's report and PEM
/// chain in standard base64 with padding, in the order sent (NRAS names its
/// tokens `GPU-0` to `GPU-(n-1)` by that order), `claims_version` 4.0.
pub(crate) fn request_body(gpu_nonce_hex: &str, arch: NrasArch, evidences: &[DecodedEvidence]) -> Value {
    let list: Vec<Value> = evidences
        .iter()
        .map(|e| {
            serde_json::json!({
                "evidence": occam_shared::crypto::base64_standard_encode(&e.report),
                "certificate": occam_shared::crypto::base64_standard_encode(&e.cert_chain),
            })
        })
        .collect();
    serde_json::json!({
        "nonce": gpu_nonce_hex,
        "arch": arch.as_str(),
        "evidence_list": list,
        "claims_version": CLAIMS_VERSION,
    })
}

// =============================================================================
// The transport
// =============================================================================

/// A fault that is no verdict: NRAS or its keys could not be obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Transient {
    /// Air-gap mode: nothing leaves the service.
    AirGap,
    /// No connection could be made, or it broke.
    Connect,
    /// The call did not complete in time.
    Timeout,
    /// NRAS answered `408`, `429` or a `5xx`.
    Status(u16),
    /// NRAS denied this service's request (`401`, `402`, `403`, `404`,
    /// `405`, `406`, `407`, `415`; any `4xx` of the keys' `GET`): a service
    /// key missing or refused, a quota, a route moved, a header. The
    /// operator's fault, never the evidence's.
    Denied(u16),
    /// NRAS answered the attestation route a `4xx` this client does not
    /// know: no verdict, and not counted by the breaker, since the body a
    /// tenant's evidence fills may have provoked it.
    Unexpected(u16),
    /// The breaker is open: NRAS was not called.
    BreakerOpen,
    /// NRAS's keys could not be read as a JWKS.
    Jwks,
}

impl Transient {
    /// A word for the log and the audit entry: never a string NRAS wrote.
    pub(crate) const fn kind(self) -> &'static str {
        match self {
            Self::AirGap => "air_gap",
            Self::Connect => "connect",
            Self::Timeout => "timeout",
            Self::Status(_) => "status",
            Self::Denied(_) => "denied",
            Self::Unexpected(_) => "unexpected",
            Self::BreakerOpen => "breaker_open",
            Self::Jwks => "jwks_unreadable",
        }
    }

    /// The audit entry's detail: the kind, and NRAS's status when it
    /// answered one.
    fn detail(self) -> String {
        match self {
            Self::Status(status) | Self::Denied(status) | Self::Unexpected(status) => {
                format!("error:{} http:{status}", self.kind())
            }
            _ => format!("error:{}", self.kind()),
        }
    }

    /// Whether the breaker counts it as a fault: every fault of NRAS, of
    /// its keys or of this service's request, never an answer a tenant's
    /// evidence may have provoked.
    pub(crate) const fn counts(self) -> bool {
        !matches!(self, Self::Unexpected(_))
    }
}

/// What NRAS answered a request it took.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NrasHttp {
    /// `2xx`, the answer's bytes.
    Answered(Vec<u8>),
    /// An answer past [`MAX_ANSWER_BYTES`], not read further.
    Oversized,
    /// A `400`, `413` or `422`: NRAS refused this request's evidence.
    Refused(u16),
}

/// How a status of NRAS is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StatusClass {
    /// `2xx`.
    Answered,
    /// `408`, `429`, `5xx`, and anything else that is not a `4xx`.
    Transient,
    /// `401` to `407` and `415`: this service's credentials, account, URL,
    /// method or headers, none of them filled by a tenant's evidence.
    Denied,
    /// `400`, `413`, `422`: NRAS refused this request's evidence.
    Refused,
    /// Any other `4xx`: an answer this client does not know.
    Unexpected,
}

/// The class of an HTTP status from NRAS: `408` and `429` are transient like
/// a `5xx` (a quota is not a verdict); `400`, `413` and `422` are NRAS
/// refusing the evidence (its syntax, its size, its content), a verdict on
/// the request of one node; `401` to `407` and `415` are NRAS denying this
/// service's request (its key, its account, its URL, its method, its
/// headers), never a verdict on the evidence; any other `4xx` is unexpected,
/// neither a verdict nor a fault this service can name.
pub(crate) const fn status_class(status: u16) -> StatusClass {
    match status {
        200..=299 => StatusClass::Answered,
        400 | 413 | 422 => StatusClass::Refused,
        408 | 429 => StatusClass::Transient,
        401..=407 | 415 => StatusClass::Denied,
        400..=499 => StatusClass::Unexpected,
        _ => StatusClass::Transient,
    }
}

/// What a status of NRAS's attestation route is when it carries no answer
/// to read: `None` for a `2xx`.
pub(crate) const fn attest_status(status: u16) -> Option<Result<NrasHttp, Transient>> {
    match status_class(status) {
        StatusClass::Answered => None,
        StatusClass::Refused => Some(Ok(NrasHttp::Refused(status))),
        StatusClass::Denied => Some(Err(Transient::Denied(status))),
        StatusClass::Unexpected => Some(Err(Transient::Unexpected(status))),
        StatusClass::Transient => Some(Err(Transient::Status(status))),
    }
}

/// What a status of NRAS's keys route is when it carries no keys: `None`
/// for a `2xx`. No status of a `GET` of published keys is a verdict, and
/// none depends on a tenant's evidence: every `4xx` is a denial, counted.
pub(crate) const fn jwks_status(status: u16) -> Option<Transient> {
    match status_class(status) {
        StatusClass::Answered => None,
        StatusClass::Refused | StatusClass::Denied | StatusClass::Unexpected => Some(Transient::Denied(status)),
        StatusClass::Transient => Some(Transient::Status(status)),
    }
}

/// How this service reaches NRAS: HTTPS in production, a fake in tests.
#[async_trait]
pub(crate) trait NrasTransport: Send + Sync {
    /// `POST` the body to NRAS's attestation route.
    async fn attest(&self, body: &[u8]) -> Result<NrasHttp, Transient>;
    /// `GET` NRAS's published keys.
    async fn jwks(&self) -> Result<Vec<u8>, Transient>;
}

/// The NRAS service key, `OCCAM_NRAS_SERVICE_KEY`, sent as
/// `Authorization: Bearer` when set. Optional: NRAS's OpenAPI does not
/// require it, and the capture of 2026-10-12 was served without one. Blank
/// counts as absent, the rule `intel_pcs_key_from_env` applies. Its value
/// comes from the Secret `occam-nras-service-key`: through the chart in the
/// pods, through the credentials disk in the decision-plane guests
/// (B300-17, D17).
///
/// # Errors
///
/// When the value is not a bearer token ([`service_key_of`]); the error
/// names the variable, never the value.
pub(crate) fn nras_service_key_from_env() -> anyhow::Result<Option<String>> {
    service_key_of(std::env::var("OCCAM_NRAS_SERVICE_KEY").ok())
}

/// The service key a raw value gives: surrounding whitespace dropped (a
/// file ending in a newline), blank absent, and otherwise RFC 6750's
/// `b64token` (`[A-Za-z0-9-._~+/]+=*`), or a refusal that stops the service
/// at its start rather than a header reqwest cannot build, which would read
/// as NRAS unreachable on every call (B300-17). The deployment checks the
/// same rule first (`deployment/control-plane/06-deploy.sh`, `decision-plane-guest.sh`).
///
/// # Errors
///
/// When the value is not a `b64token`; the message never carries it.
pub(crate) fn service_key_of(raw: Option<String>) -> anyhow::Result<Option<String>> {
    let Some(raw) = raw else { return Ok(None) };
    let key = raw.trim();
    if key.is_empty() {
        return Ok(None);
    }
    let body = key.trim_end_matches('=');
    let token = !body.is_empty()
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/'));
    if !token {
        anyhow::bail!(
            "OCCAM_NRAS_SERVICE_KEY is not a bearer token (RFC 6750 b64token, [A-Za-z0-9-._~+/]+=*); \
             its value is not printed"
        );
    }
    Ok(Some(key.to_owned()))
}

/// NRAS over HTTPS, under the air-gap switch every collateral fetch obeys.
pub(crate) struct HttpNrasTransport {
    client: reqwest::Client,
    air_gap: Arc<AtomicBool>,
    service_key: Option<String>,
}

impl fmt::Debug for HttpNrasTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpNrasTransport")
            .field("service_key", &if self.service_key.is_some() { "<configured>" } else { "<unset>" })
            .finish_non_exhaustive()
    }
}

impl HttpNrasTransport {
    /// A transport over rustls, HTTPS only, 2 s to connect,
    /// [`ATTEST_TIMEOUT`] in all for an attestation and [`JWKS_TIMEOUT`] for
    /// the keys (the client bounds both too, whatever the transport).
    ///
    /// `air_gap` is the same flag `RuntimeSwitchFetcher` reads.
    ///
    /// # Errors
    ///
    /// When the HTTP client cannot be built.
    pub(crate) fn new(air_gap: Arc<AtomicBool>, service_key: Option<String>) -> anyhow::Result<Self> {
        let client = occam_shared::http::with_bundled_roots(reqwest::Client::builder())
            .tls_backend_rustls()
            .https_only(true)
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(ATTEST_TIMEOUT)
            .build()?;
        Ok(Self { client, air_gap, service_key })
    }

    /// Whether the service key is configured.
    pub(crate) const fn has_service_key(&self) -> bool {
        self.service_key.is_some()
    }

    /// The request NRAS is sent, built and not sent: the key only as
    /// `Authorization: Bearer`.
    fn attest_request(&self, body: &[u8]) -> Result<reqwest::Request, reqwest::Error> {
        let mut builder = self
            .client
            .post(NRAS_ATTEST_URL)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(reqwest::header::ACCEPT, "application/json")
            .body(body.to_vec());
        if let Some(key) = &self.service_key {
            builder = builder.bearer_auth(key);
        }
        builder.build()
    }
}

/// A `reqwest` fault as a transient one.
fn transient_of(e: &reqwest::Error) -> Transient {
    if e.is_timeout() {
        Transient::Timeout
    } else {
        Transient::Connect
    }
}

/// The body of an answer, read up to `cap` bytes: `None` past it.
async fn read_capped(mut response: reqwest::Response, cap: usize) -> Result<Option<Vec<u8>>, Transient> {
    let mut out = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| transient_of(&e))? {
        if out.len() + chunk.len() > cap {
            return Ok(None);
        }
        out.extend_from_slice(&chunk);
    }
    Ok(Some(out))
}

#[async_trait]
impl NrasTransport for HttpNrasTransport {
    async fn attest(&self, body: &[u8]) -> Result<NrasHttp, Transient> {
        if self.air_gap.load(Ordering::Relaxed) {
            return Err(Transient::AirGap);
        }
        let request = self.attest_request(body).map_err(|e| transient_of(&e))?;
        let response = self.client.execute(request).await.map_err(|e| transient_of(&e))?;
        match attest_status(response.status().as_u16()) {
            None => Ok(read_capped(response, MAX_ANSWER_BYTES)
                .await?
                .map_or(NrasHttp::Oversized, NrasHttp::Answered)),
            Some(outcome) => outcome,
        }
    }

    async fn jwks(&self) -> Result<Vec<u8>, Transient> {
        if self.air_gap.load(Ordering::Relaxed) {
            return Err(Transient::AirGap);
        }
        let response = self
            .client
            .get(NRAS_JWKS_URL)
            .header(reqwest::header::ACCEPT, "application/json")
            .timeout(JWKS_TIMEOUT)
            .send()
            .await
            .map_err(|e| transient_of(&e))?;
        if let Some(fault) = jwks_status(response.status().as_u16()) {
            return Err(fault);
        }
        read_capped(response, MAX_JWKS_BYTES).await?.ok_or(Transient::Jwks)
    }
}

// =============================================================================
// NRAS's keys
// =============================================================================

/// A key NRAS publishes, as read.
#[derive(Debug, Clone)]
pub(crate) enum KeyEntry {
    /// A key whose certificate carries it and was issued by its `x5c[1]`.
    Usable(UsableKey),
    /// A key no token may name; why, for the log.
    Unusable(&'static str),
}

/// A usable key and the validity period of its certificate.
#[derive(Debug, Clone)]
pub(crate) struct UsableKey {
    key: p384::ecdsa::VerifyingKey,
    not_before: i64,
    not_after: i64,
}

/// NRAS's keys by `kid`.
pub(crate) type Keys = HashMap<String, KeyEntry>;

/// Read a JWKS: every key with a `kid`, usable or not. `None` for a document
/// that is not `{"keys": [...]}`.
pub(crate) fn parse_jwks(bytes: &[u8]) -> Option<Keys> {
    let doc: Value = serde_json::from_slice(bytes).ok()?;
    let keys = doc.get("keys")?.as_array()?;
    Some(
        keys.iter()
            .filter_map(|jwk| {
                let kid = jwk.get("kid")?.as_str()?;
                Some((kid.to_owned(), parse_jwk(jwk)))
            })
            .collect(),
    )
}

/// One JWK as a key a token may name, or why not (`nv_jwt.cpp:265-299`).
fn parse_jwk(jwk: &Value) -> KeyEntry {
    let text = |name: &str| jwk.get(name).and_then(Value::as_str);
    if text("kty") != Some("EC") || text("crv") != Some("P-384") {
        return KeyEntry::Unusable("not an EC P-384 key");
    }
    let coordinate = |name: &str| {
        text(name)
            .and_then(|t| occam_shared::crypto::base64url_decode(t).ok())
            .filter(|b| b.len() == 48)
    };
    let (Some(x), Some(y)) = (coordinate("x"), coordinate("y")) else {
        return KeyEntry::Unusable("no usable x, y");
    };
    let chain: Vec<Vec<u8>> = jwk
        .get("x5c")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .map(|c| c.as_str().and_then(|t| occam_shared::crypto::base64_standard_decode(t).ok()))
                .collect::<Option<Vec<_>>>()
                .unwrap_or_default()
        })
        .unwrap_or_default();
    let Some(Ok(leaf)) = chain.first().map(|der| Certificate::from_der(der)) else {
        return KeyEntry::Unusable("no x5c[0] certificate");
    };
    let spki = leaf.tbs_certificate.subject_public_key_info.subject_public_key.raw_bytes();
    let mut point = Vec::with_capacity(97);
    point.push(0x04);
    point.extend_from_slice(&x);
    point.extend_from_slice(&y);
    if spki != point.as_slice() {
        return KeyEntry::Unusable("x5c[0] does not carry the JWK's x, y");
    }
    let Ok(key) = p384::ecdsa::VerifyingKey::from_sec1_bytes(spki) else {
        return KeyEntry::Unusable("x5c[0]'s key is not a P-384 point");
    };
    if let Some(issuer_der) = chain.get(1) {
        let Ok(issuer) = Certificate::from_der(issuer_der) else {
            return KeyEntry::Unusable("x5c[1] is not a certificate");
        };
        if !issued_by(&leaf, &issuer) {
            return KeyEntry::Unusable("x5c[0] is not issued by x5c[1]");
        }
    }
    let validity = &leaf.tbs_certificate.validity;
    let seconds = |t: x509_cert::time::Time| i64::try_from(t.to_unix_duration().as_secs()).unwrap_or(i64::MAX);
    KeyEntry::Usable(UsableKey {
        key,
        not_before: seconds(validity.not_before),
        not_after: seconds(validity.not_after),
    })
}

/// Whether `issuer` issued `leaf`: its name, and its signature over the
/// leaf's TBS under the algorithm the leaf names inside and outside it
/// (RSA PKCS#1 with SHA-256 or SHA-384, ECDSA with SHA-256 or SHA-384).
fn issued_by(leaf: &Certificate, issuer: &Certificate) -> bool {
    if leaf.tbs_certificate.issuer != issuer.tbs_certificate.subject
        || leaf.signature_algorithm.oid != leaf.tbs_certificate.signature.oid
    {
        return false;
    }
    let Ok(tbs) = leaf.tbs_certificate.to_der() else { return false };
    let Some(signature) = leaf.signature.as_bytes() else { return false };
    let algorithm: &dyn ring::signature::VerificationAlgorithm =
        match leaf.signature_algorithm.oid.to_string().as_str() {
            crate::chain::OID_RSA_PKCS1_SHA256 => &ring::signature::RSA_PKCS1_2048_8192_SHA256,
            crate::chain::OID_RSA_PKCS1_SHA384 => &ring::signature::RSA_PKCS1_2048_8192_SHA384,
            crate::chain::OID_ECDSA_SHA384 => &ring::signature::ECDSA_P384_SHA384_ASN1,
            crate::chain::OID_ECDSA_SHA256 => &ring::signature::ECDSA_P256_SHA256_ASN1,
            _ => return false,
        };
    let key = issuer.tbs_certificate.subject_public_key_info.subject_public_key.raw_bytes();
    ring::signature::UnparsedPublicKey::new(algorithm, key).verify(&tbs, signature).is_ok()
}

// =============================================================================
// The answer: tokens, then claims
// =============================================================================

/// The tokens of an answer whose signatures verified: their payloads, and
/// the GPU tokens' texts, which `submods` digests.
#[derive(Debug, Clone)]
pub(crate) struct VerifiedTokens {
    overall: Map<String, Value>,
    gpus: Vec<Map<String, Value>>,
    gpu_texts: Vec<String>,
}

/// A compact JWT, split: the signing input, the header, the payload and the
/// signature's bytes.
type SplitToken<'a> = (&'a str, Map<String, Value>, Map<String, Value>, Vec<u8>);

/// A compact JWT, split ([`SplitToken`]). `None` for anything else.
fn split_token(text: &str) -> Option<SplitToken<'_>> {
    let (signing_input, signature) = text.rsplit_once('.')?;
    let (header, payload) = signing_input.split_once('.')?;
    let object = |segment: &str| -> Option<Map<String, Value>> {
        let bytes = occam_shared::crypto::base64url_decode(segment).ok()?;
        match serde_json::from_slice(&bytes).ok()? {
            Value::Object(map) => Some(map),
            _ => None,
        }
    };
    Some((
        signing_input,
        object(header)?,
        object(payload)?,
        occam_shared::crypto::base64url_decode(signature).ok()?,
    ))
}

/// The `kid` of a token's header, when it parses: what the JWKS is asked
/// for before the answer is verified.
fn token_kid(text: &str) -> Option<String> {
    let (_, header, _, _) = split_token(text)?;
    header.get("kid")?.as_str().map(str::to_owned)
}

/// One token, verified (rule 2): its header, its key, its signature.
fn verify_token(token: Token, text: &str, keys: &Keys, now: i64) -> Result<Map<String, Value>, NrasRefusal> {
    let (signing_input, header, payload, signature) = split_token(text).ok_or(NrasRefusal::Form)?;
    if header.get("alg").and_then(Value::as_str) != Some("ES384") {
        return Err(NrasRefusal::Algorithm(token));
    }
    let kid = header.get("kid").and_then(Value::as_str).ok_or(NrasRefusal::Algorithm(token))?;
    let usable = match keys.get(kid) {
        None => return Err(NrasRefusal::KeyUnknown(token)),
        Some(KeyEntry::Unusable(why)) => {
            tracing::warn!(why, "NRAS: a token names a published key that cannot be used");
            return Err(NrasRefusal::KeyCertificate(token));
        }
        Some(KeyEntry::Usable(usable)) => usable,
    };
    if !(usable.not_before <= now && now <= usable.not_after) {
        return Err(NrasRefusal::KeyCertificate(token));
    }
    let signature = p384::ecdsa::Signature::from_slice(&signature).map_err(|_| NrasRefusal::Signature(token))?;
    usable
        .key
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|_| NrasRefusal::Signature(token))?;
    Ok(payload)
}

/// Rule 1 and rule 2: the answer's form, and every token's signature.
pub(crate) fn verify_signatures(raw: &[u8], keys: &Keys, n: usize, now: i64) -> Result<VerifiedTokens, NrasRefusal> {
    let answer: Value = serde_json::from_slice(raw).map_err(|_| NrasRefusal::Form)?;
    let Some([head, gpus]) = answer.as_array().map(Vec::as_slice) else {
        return Err(NrasRefusal::Form);
    };
    let Some([kind, overall_text]) = head.as_array().map(Vec::as_slice) else {
        return Err(NrasRefusal::Form);
    };
    let (Some("JWT"), Some(overall_text), Some(gpus)) = (kind.as_str(), overall_text.as_str(), gpus.as_object())
    else {
        return Err(NrasRefusal::Form);
    };
    if n == 0 || gpus.len() != n {
        return Err(NrasRefusal::Form);
    }
    let gpu_texts: Vec<String> = (0..n)
        .map(|i| gpus.get(&format!("GPU-{i}")).and_then(Value::as_str).map(str::to_owned))
        .collect::<Option<_>>()
        .ok_or(NrasRefusal::Form)?;
    let overall = verify_token(Token::Overall, overall_text, keys, now)?;
    let gpus = gpu_texts
        .iter()
        .enumerate()
        .map(|(i, text)| verify_token(Token::Gpu(i), text, keys, now))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(VerifiedTokens { overall, gpus, gpu_texts })
}

/// A claim of a token that must be there, `null` included.
fn required<'a>(payload: &'a Map<String, Value>, token: Token, name: &'static str) -> Result<&'a Value, NrasRefusal> {
    payload.get(name).ok_or(NrasRefusal::ClaimAbsent { token, claim: name })
}

/// Rule 3 on one token: `iss`, the window, `eat_nonce`, the claims version.
fn check_common(
    token: Token,
    payload: &Map<String, Value>,
    gpu_nonce_hex: &str,
    now: i64,
    version_claim: &'static str,
) -> Result<(), NrasRefusal> {
    if required(payload, token, claim::ISS)?.as_str() != Some(NRAS_ISSUER) {
        return Err(NrasRefusal::Issuer(token));
    }
    let nbf = required(payload, token, claim::NBF)?.as_i64().ok_or(NrasRefusal::Window(token))?;
    let exp = required(payload, token, claim::EXP)?.as_i64().ok_or(NrasRefusal::Window(token))?;
    if !(nbf.saturating_sub(SKEW_SECS) <= now && now < exp.saturating_add(SKEW_SECS)) {
        return Err(NrasRefusal::Window(token));
    }
    if required(payload, token, claim::EAT_NONCE)?.as_str() != Some(gpu_nonce_hex) {
        return Err(NrasRefusal::Nonce(token));
    }
    if required(payload, token, version_claim)?.as_str() != Some(CLAIMS_VERSION) {
        return Err(NrasRefusal::ClaimsVersion(token));
    }
    Ok(())
}

/// Lowercase hex.
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// Rules 3 and 4: every token's common claims, then `submods`.
pub(crate) fn check_claims(tokens: &VerifiedTokens, gpu_nonce_hex: &str, now: i64) -> Result<(), NrasRefusal> {
    check_common(Token::Overall, &tokens.overall, gpu_nonce_hex, now, claim::VER)?;
    for (i, payload) in tokens.gpus.iter().enumerate() {
        check_common(Token::Gpu(i), payload, gpu_nonce_hex, now, claim::GPU_CLAIMS_VERSION)?;
    }
    let submods = required(&tokens.overall, Token::Overall, claim::SUBMODS)?
        .as_object()
        .ok_or(NrasRefusal::Submods)?;
    if submods.len() != tokens.gpu_texts.len() {
        return Err(NrasRefusal::Submods);
    }
    for (i, text) in tokens.gpu_texts.iter().enumerate() {
        let want = hex(&Sha256::digest(text.as_bytes()));
        let entry = submods.get(&format!("GPU-{i}")).ok_or(NrasRefusal::Submods)?;
        let holds = entry.as_array().is_some_and(|e| {
            matches!(e.as_slice(), [kind, digest] if kind == "DIGEST"
                && digest.as_array().is_some_and(|d| matches!(d.as_slice(),
                    [alg, value] if alg == "SHA-256" && value.as_str() == Some(want.as_str()))))
        });
        if !holds {
            return Err(NrasRefusal::Submods);
        }
    }
    if let Some(warning) = tokens.overall.get(claim::WARNING).filter(|w| !w.is_null()) {
        tracing::info!(warning = %warning, "NRAS: x-nvidia-attestation-warning");
    }
    Ok(())
}

// =============================================================================
// The facts of a GPU
// =============================================================================

/// A claim that is a boolean or `null`.
fn flag(payload: &Map<String, Value>, gpu: usize, name: &'static str) -> Result<Option<bool>, NrasRefusal> {
    match required(payload, Token::Gpu(gpu), name)? {
        Value::Null => Ok(None),
        Value::Bool(b) => Ok(Some(*b)),
        _ => Err(NrasRefusal::ClaimMalformed { gpu, claim: name }),
    }
}

/// A check that holds only when NRAS says `true`; `false` and `null` fail.
const fn check_of(value: Option<bool>) -> Check {
    match value {
        Some(true) => Check::Holds,
        Some(false) | None => Check::Fails,
    }
}

/// A claim that is a string or `null`.
fn text<'a>(payload: &'a Map<String, Value>, gpu: usize, name: &'static str) -> Result<Option<&'a str>, NrasRefusal> {
    match required(payload, Token::Gpu(gpu), name)? {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s.as_str())),
        _ => Err(NrasRefusal::ClaimMalformed { gpu, claim: name }),
    }
}

/// A text carried into the result: printable ASCII, at most
/// [`MAX_CLAIM_TEXT`] characters, or the claim is malformed.
fn summary_text(payload: &Map<String, Value>, gpu: usize, name: &'static str) -> Result<Option<String>, NrasRefusal> {
    match text(payload, gpu, name)? {
        None => Ok(None),
        Some(s) if !s.is_empty() && s.len() <= MAX_CLAIM_TEXT && s.bytes().all(|b| b.is_ascii_graphic() || b == b' ') => {
            Ok(Some(s.to_owned()))
        }
        Some(_) => Err(NrasRefusal::ClaimMalformed { gpu, claim: name }),
    }
}

/// A certificate's chain and OCSP status from NRAS's object of six claims.
///
/// `x-nvidia-cert-status` `valid` is a valid chain, `expired` an expired
/// one, anything else (`null` included) one that does not verify. OCSP
/// `good` counts only from an answer that verified with its nonce
/// (`…-ocsp-response-valid` and `…-ocsp-nonce-matches` true); `revoked` is a
/// revocation whatever else holds, a hold when its reason is
/// [`CERTIFICATE_HOLD`]; anything else is no answer. A claim of the object
/// absent reads as `null`: no success can come of it.
fn certificate_facts(payload: &Map<String, Value>, gpu: usize, name: &'static str) -> Result<CertificateFacts, NrasRefusal> {
    let object = match required(payload, Token::Gpu(gpu), name)? {
        Value::Null => return Ok(CertificateFacts { chain: ChainState::DoesNotVerify, ocsp: OcspStatus::Absent }),
        Value::Object(o) => o,
        _ => return Err(NrasRefusal::ClaimMalformed { gpu, claim: name }),
    };
    let inner_text = |key: &str| object.get(key).and_then(Value::as_str);
    let inner_flag = |key: &str| object.get(key).and_then(Value::as_bool);
    let chain = match inner_text(claim::CERT_STATUS) {
        Some("valid") => ChainState::Valid,
        Some("expired") => ChainState::Expired,
        _ => ChainState::DoesNotVerify,
    };
    let ocsp = match inner_text(claim::OCSP_STATUS) {
        Some("good") if inner_flag(claim::OCSP_VALID) == Some(true) && inner_flag(claim::OCSP_NONCE) == Some(true) => {
            OcspStatus::Good
        }
        Some("revoked") if inner_text(claim::REVOCATION_REASON) == Some(CERTIFICATE_HOLD) => OcspStatus::OnHold,
        Some("revoked") => OcspStatus::Revoked,
        _ => OcspStatus::Absent,
    };
    Ok(CertificateFacts { chain, ocsp })
}

/// One RIM: obtained, not published (NRAS's `5009` for the only RIM it
/// failed to fetch), not obtained, or not attempted (its claims `null`),
/// the last given as `NotObtained` and flagged.
fn rim_facts(
    payload: &Map<String, Value>,
    gpu: usize,
    claims: &RimClaims,
    not_published: bool,
) -> Result<(RimFacts, bool), NrasRefusal> {
    match flag(payload, gpu, claims.fetched)? {
        Some(true) => Ok((
            RimFacts::Obtained {
                certificate: certificate_facts(payload, gpu, claims.chain)?,
                schema: check_of(flag(payload, gpu, claims.schema)?),
                signature: check_of(flag(payload, gpu, claims.signature)?),
                version: check_of(flag(payload, gpu, claims.version)?),
                reference_values: check_of(flag(payload, gpu, claims.measurements)?),
            },
            false,
        )),
        Some(false) if not_published => Ok((RimFacts::NotPublished, false)),
        Some(false) => Ok((RimFacts::NotObtained, false)),
        None => Ok((RimFacts::NotObtained, true)),
    }
}

/// What a GPU's token says, as `gpu_tcb` facts, which of its RIMs NRAS did
/// not try to fetch (driver, VBIOS), and its summary.
pub(crate) fn gpu_facts(
    payload: &Map<String, Value>,
    gpu: usize,
    index: u8,
    arch: NrasArch,
) -> Result<(GpuTcbFacts, [bool; 2], GpuSummary), NrasRefusal> {
    let device = certificate_facts(payload, gpu, claim::DEVICE_CHAIN)?;
    let hwmodel = summary_text(payload, gpu, claim::HWMODEL)?;
    let parsed = flag(payload, gpu, claim::REPORT_PARSED)?;
    let arch_check = flag(payload, gpu, claim::ARCH_CHECK)?;
    let signature = check_of(flag(payload, gpu, claim::REPORT_SIGNATURE)?);
    let nonce = check_of(flag(payload, gpu, claim::REPORT_NONCE)?);
    let fwid = check_of(flag(payload, gpu, claim::REPORT_FWID)?);
    let read_as_declared = parsed == Some(true)
        && arch_check == Some(true)
        && hwmodel.as_deref().is_some_and(|h| h.starts_with(arch.chip_prefix()));
    let report = if read_as_declared { ReportFacts::Read { signature, nonce, fwid } } else { ReportFacts::NotRead };

    let error_code = payload
        .get(claim::ERROR_DETAILS)
        .and_then(|d| d.get("code"))
        .and_then(Value::as_i64);
    let fetched_false = [&DRIVER_RIM, &VBIOS_RIM]
        .iter()
        .map(|c| flag(payload, gpu, c.fetched))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|f| *f == Some(false))
        .count();
    let not_published = error_code == Some(RIM_BUNDLE_NOT_FOUND) && fetched_false == 1;
    let (driver_rim, driver_unattempted) = rim_facts(payload, gpu, &DRIVER_RIM, not_published)?;
    let (vbios_rim, vbios_unattempted) = rim_facts(payload, gpu, &VBIOS_RIM, not_published)?;

    let measres = text(payload, gpu, claim::MEASRES)?;
    let no_conflict = flag(payload, gpu, claim::INDEX_NO_CONFLICT)?;
    let mismatch_empty = match required(payload, Token::Gpu(gpu), claim::MISMATCH)? {
        Value::Null => true,
        Value::Array(records) => records.is_empty(),
        _ => return Err(NrasRefusal::ClaimMalformed { gpu, claim: claim::MISMATCH }),
    };
    let measurements = match measres {
        Some("success") if no_conflict == Some(true) && mismatch_empty => Measurements::Equal,
        None if no_conflict != Some(false) && mismatch_empty => Measurements::NotCompared,
        _ => Measurements::Differ,
    };

    let summary = GpuSummary {
        position: gpu,
        index,
        hwmodel,
        driver_version: summary_text(payload, gpu, claim::DRIVER_VERSION)?,
        vbios_version: summary_text(payload, gpu, claim::VBIOS_VERSION)?,
    };
    Ok((
        GpuTcbFacts { device, report, driver_rim, vbios_rim, measurements },
        [driver_unattempted, vbios_unattempted],
        summary,
    ))
}

/// Why NRAS's answer gives no GPU verdict: the answer itself, or a GPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NrasOutcome {
    /// The answer does not verify: no GPU fact is read from it.
    Route(NrasRefusal),
    /// A GPU is refused by `gpu_tcb`'s verdict.
    Gpu(Refused),
}

impl fmt::Display for NrasOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Route(r) => r.fmt(f),
            Self::Gpu(r) => r.fmt(f),
        }
    }
}

/// Every GPU accepted, and what each said of itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NrasVerdict {
    accepted: Accepted,
    gpus: Vec<GpuSummary>,
}

impl NrasVerdict {
    /// The summaries, in the order sent.
    pub(crate) fn gpus(&self) -> &[GpuSummary] {
        &self.gpus
    }
}

/// A GPU token's `ueid`: a non-empty string, else the claim's refusal.
fn ueid(payload: &Map<String, Value>, gpu: usize) -> Result<&str, NrasRefusal> {
    match required(payload, Token::Gpu(gpu), claim::UEID)? {
        Value::String(text) if !text.is_empty() => Ok(text),
        _ => Err(NrasRefusal::ClaimMalformed { gpu, claim: claim::UEID }),
    }
}

/// The verdict of verified tokens: each GPU's facts, `gpu_tcb`'s verdict on
/// them all, then NRAS's own overall result.
pub(crate) fn appraise_claims(tokens: &VerifiedTokens, indices: &[u8], arch: NrasArch) -> Result<NrasVerdict, NrasOutcome> {
    let overall = match required(&tokens.overall, Token::Overall, claim::OVERALL).map_err(NrasOutcome::Route)? {
        Value::Bool(b) => *b,
        _ => false,
    };
    let mut facts = Vec::with_capacity(tokens.gpus.len());
    let mut unattempted = Vec::with_capacity(tokens.gpus.len());
    let mut gpus = Vec::with_capacity(tokens.gpus.len());
    let mut devices = Vec::with_capacity(tokens.gpus.len());
    for (position, payload) in tokens.gpus.iter().enumerate() {
        let index = indices.get(position).copied().unwrap_or(u8::MAX);
        let (f, nulls, summary) = gpu_facts(payload, position, index, arch).map_err(NrasOutcome::Route)?;
        facts.push(f);
        unattempted.push(nulls);
        gpus.push(summary);
        devices.push(ueid(payload, position).map_err(NrasOutcome::Route)?);
    }
    // Every GPU accepted, then one device each (P-1): NRAS's `ueid` of each
    // GPU token, the device certificate's serial number.
    let verdict = verdict_of_all(&facts).and_then(|accepted| distinct_devices(&devices).map(|()| accepted));
    match verdict {
        Err(Refused::Gpu { index, refusal: GpuTcbRefusal::Unknown(Unknown::RimNotObtained(rim)) })
            if unattempted.get(index).is_some_and(|nulls| nulls[usize::from(rim == Rim::Vbios)]) =>
        {
            let claims = if rim == Rim::Driver { &DRIVER_RIM } else { &VBIOS_RIM };
            Err(NrasOutcome::Route(NrasRefusal::ClaimUnexplained { gpu: index, claim: claims.fetched }))
        }
        Err(refused) => Err(NrasOutcome::Gpu(refused)),
        Ok(_) if !overall => Err(NrasOutcome::Route(NrasRefusal::OverallFalse)),
        Ok(accepted) => Ok(NrasVerdict { accepted, gpus }),
    }
}

/// NRAS's answer, verified and read: rules 1 to 4, then the GPUs' verdict.
///
/// `indices` are the indices the GPUs declared, in the order sent (their
/// number is the number of tokens expected); `now` the Unix time every
/// window is read at.
pub(crate) fn verify_answer(
    raw: &[u8],
    keys: &Keys,
    gpu_nonce_hex: &str,
    indices: &[u8],
    arch: NrasArch,
    now: i64,
) -> Result<NrasVerdict, NrasOutcome> {
    verify_answer_detailed(raw, keys, gpu_nonce_hex, indices, arch, now).0
}

/// [`verify_answer`], and what NRAS said of each GPU it could not verify
/// (its `x-nvidia-error-details`), read only from tokens whose signatures,
/// issuer, window and nonce verified: an answer that does not verify gives
/// none, so that a forged or replayed string is never logged as NRAS's.
pub(crate) fn verify_answer_detailed(
    raw: &[u8],
    keys: &Keys,
    gpu_nonce_hex: &str,
    indices: &[u8],
    arch: NrasArch,
    now: i64,
) -> (Result<NrasVerdict, NrasOutcome>, Vec<NrasErrorDetails>) {
    let tokens = match verify_signatures(raw, keys, indices.len(), now) {
        Ok(tokens) => tokens,
        Err(refusal) => return (Err(NrasOutcome::Route(refusal)), Vec::new()),
    };
    if let Err(refusal) = check_claims(&tokens, gpu_nonce_hex, now) {
        return (Err(NrasOutcome::Route(refusal)), Vec::new());
    }
    let details = error_details(&tokens, indices);
    (appraise_claims(&tokens, indices, arch), details)
}

/// The most characters of one text of NRAS's error details a log line
/// carries; a longer text is cut there and ends with `...`.
pub(crate) const ERROR_DETAIL_MAX_CHARS: usize = 240;

/// What NRAS said of one GPU it could not verify: its token's
/// `x-nvidia-error-details` (NRAS-DETAILS, 2026-10-21), the fields libnvat
/// reads and logs (`verify.cpp`, `handle_nras_error_claim` at
/// attestation-sdk `11b2bfeb`: the code, the HTTP status, the message, the
/// description), each text bounded by [`ERROR_DETAIL_MAX_CHARS`] and its
/// control characters replaced by spaces. A diagnostic for the operator
/// only: never part of a refusal's sentence, which names no string NRAS
/// wrote (its `fail_code` read by fixed prefixes, `gpu_tcb`'s sentences
/// frozen), and NRAS's texts carry no secret (the capture's: a RIM id).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NrasErrorDetails {
    /// The GPU's position in the evidence list.
    pub(crate) position: usize,
    /// The index the GPU declared.
    pub(crate) index: u8,
    /// NRAS's error code (`5009` for a RIM NVIDIA does not publish).
    pub(crate) code: Option<i64>,
    /// NRAS's `httpStatus` (`404 NOT_FOUND`).
    pub(crate) http_status: Option<String>,
    /// NRAS's `message` (`RIM_BUNDLE_NOT_FOUND`).
    pub(crate) message: Option<String>,
    /// NRAS's `description` (the RIM bundle's id).
    pub(crate) description: Option<String>,
}

/// A text of NRAS's error details, bounded for a log line.
fn bounded_detail(value: Option<&Value>) -> Option<String> {
    let text = value?.as_str()?;
    let mut out: String =
        text.chars().take(ERROR_DETAIL_MAX_CHARS).map(|c| if c.is_control() { ' ' } else { c }).collect();
    if text.chars().nth(ERROR_DETAIL_MAX_CHARS).is_some() {
        out.push_str("...");
    }
    Some(out)
}

/// Every GPU token's `x-nvidia-error-details` that is an object, in the
/// order sent.
pub(crate) fn error_details(tokens: &VerifiedTokens, indices: &[u8]) -> Vec<NrasErrorDetails> {
    tokens
        .gpus
        .iter()
        .enumerate()
        .filter_map(|(position, payload)| {
            let details = payload.get(claim::ERROR_DETAILS)?.as_object()?;
            Some(NrasErrorDetails {
                position,
                index: indices.get(position).copied().unwrap_or(u8::MAX),
                code: details.get("code").and_then(Value::as_i64),
                http_status: bounded_detail(details.get("httpStatus")),
                message: bounded_detail(details.get("message")),
                description: bounded_detail(details.get("description")),
            })
        })
        .collect()
}

impl fmt::Display for NrasErrorDetails {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = |t: &Option<String>| t.as_deref().unwrap_or("-").to_owned();
        let code = self.code.map_or_else(|| "-".to_owned(), |c| c.to_string());
        write!(
            f,
            "GPU {} (index {}): code {} http {} {}: {}",
            self.position,
            self.index,
            code,
            text(&self.http_status),
            text(&self.message),
            text(&self.description)
        )
    }
}

/// The details of every GPU, one per GPU separated by `; `, or `none`.
pub(crate) fn error_details_line(details: &[NrasErrorDetails]) -> String {
    if details.is_empty() {
        return "none".to_owned();
    }
    details.iter().map(ToString::to_string).collect::<Vec<_>>().join("; ")
}

// =============================================================================
// The client
// =============================================================================

/// A verification that NRAS could not answer: the marker `/verify` answers
/// 503 `OCCAM_ERR_012` (D7), distinct from the audit's 503 `OCCAM_ERR_016`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NrasUnavailable;

impl fmt::Display for NrasUnavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NVIDIA's NRAS could not be reached: no GPU verdict, retry later")
    }
}

impl std::error::Error for NrasUnavailable {}

/// The error of a verification NRAS could not answer.
pub(crate) fn nras_unavailable() -> AttestationError {
    AttestationError::Internal(anyhow::Error::new(NrasUnavailable))
}

/// Whether a verification failed because NRAS could not answer.
pub(crate) fn is_nras_unavailable(e: &AttestationError) -> bool {
    matches!(e, AttestationError::Internal(inner) if inner.downcast_ref::<NrasUnavailable>().is_some())
}

/// The breaker of D7: [`BREAKER_THRESHOLD`] transient faults in a row open
/// it for [`BREAKER_OPEN`], then one trial goes through.
///
/// Every call is safe to cancel: the client holds it under a [`CallGuard`],
/// which counts a call dropped before its outcome was recorded (the caller
/// gone, api-gw's timeout) as a transient fault. A trial so dropped opens
/// the breaker again for [`BREAKER_OPEN`] instead of refusing every call
/// until a restart; calls so dropped while it is closed open it after
/// [`BREAKER_THRESHOLD`], as NRAS's own timeouts do.
#[derive(Debug, Default)]
pub(crate) struct Breaker {
    failures: u32,
    open_until: Option<Instant>,
    trial_out: bool,
}

impl Breaker {
    /// Whether a call may go out at `now`.
    pub(crate) fn allow(&mut self, now: Instant) -> bool {
        match self.open_until {
            None => true,
            Some(until) if now < until => false,
            Some(_) if self.trial_out => false,
            Some(_) => {
                self.trial_out = true;
                true
            }
        }
    }

    /// A call answered (a verdict or a refusal): closed again.
    pub(crate) fn success(&mut self) {
        *self = Self::default();
    }

    /// A transient fault at `now`.
    pub(crate) fn failure(&mut self, now: Instant) {
        self.failures = self.failures.saturating_add(1);
        self.trial_out = false;
        if self.failures >= BREAKER_THRESHOLD {
            self.open_until = Some(now + BREAKER_OPEN);
        }
    }

    /// A trial that ended with no outcome on NRAS's health: released, so
    /// that the next call past the open period is a trial again; the count
    /// and the open period untouched.
    pub(crate) const fn release(&mut self) {
        self.trial_out = false;
    }
}

/// One call to NRAS, held from the breaker's admission until its outcome is
/// recorded ([`Self::answered`], [`Self::failed`] or [`Self::released`]):
/// dropped still armed (the request's future cancelled, or a panic), it
/// records a transient fault, which also releases an open breaker's trial.
struct CallGuard<'a, T: NrasTransport> {
    client: &'a NrasClient<T>,
    armed: bool,
    /// Whether the breaker let this call through as its one trial.
    trial: bool,
}

impl<T: NrasTransport> CallGuard<'_, T> {
    /// NRAS and its keys answered (a verdict or a refusal follows).
    fn answered(&mut self) {
        self.armed = false;
        self.client.with_breaker(Breaker::success);
    }

    /// NRAS or its keys could not be obtained.
    fn failed(&mut self) {
        self.armed = false;
        self.client.with_breaker(|b| b.failure((self.client.clocks.mono)()));
    }

    /// NRAS gave no answer to read: a fault when [`Transient::counts`] says
    /// so, else NRAS answered (a status a tenant's evidence may provoke).
    fn faulted(&mut self, t: Transient) {
        if t.counts() {
            self.failed();
        } else {
            self.answered();
        }
    }

    /// The call ended with no outcome on NRAS's health (another
    /// attestation's fetch of the keys held them past [`KEYS_LOCK_WAIT`]):
    /// nothing counted, nothing reset; a trial is released.
    fn released(&mut self) {
        self.armed = false;
        if self.trial {
            self.client.with_breaker(Breaker::release);
        }
    }
}

impl<T: NrasTransport> Drop for CallGuard<'_, T> {
    fn drop(&mut self) {
        if self.armed {
            tracing::warn!("NRAS: a call was abandoned before its outcome was known; counted as a fault");
            self.client.with_breaker(|b| b.failure((self.client.clocks.mono)()));
        }
    }
}

/// The two clocks the client reads: Unix seconds for the tokens' windows,
/// a monotonic one for the cache and the breaker. Injected for the tests.
#[derive(Clone)]
pub(crate) struct Clocks {
    /// Unix time, in seconds.
    pub(crate) unix: Arc<dyn Fn() -> i64 + Send + Sync>,
    /// A monotonic instant.
    pub(crate) mono: Arc<dyn Fn() -> Instant + Send + Sync>,
}

impl Clocks {
    /// The system's clocks.
    pub(crate) fn system() -> Self {
        Self { unix: Arc::new(|| chrono::Utc::now().timestamp()), mono: Arc::new(Instant::now) }
    }
}

/// Why NRAS's keys could not be had.
enum KeysError {
    /// NRAS's keys could not be fetched or read: a fault of NRAS, counted by
    /// the breaker. Carries what to answer: the 503 of NRAS unavailable, or
    /// the audit's refusal of the fetch's entry.
    Fault(AttestationError),
    /// Another attestation's fetch held the keys past [`KEYS_LOCK_WAIT`]:
    /// no fault of NRAS, so nothing counted (that fetch counts its own).
    Busy,
    /// The keys were fetched and the audit refused their entry.
    Audit(AttestationError),
}

/// NRAS's keys as last fetched.
#[derive(Default)]
struct JwksState {
    keys: Keys,
    fetched_at: Option<Instant>,
}

/// What a GPU route answers the dispatch (lot B300-09): the verdict that
/// accepted every GPU, which `GpuAppraisal::accepted` reads the verdict's
/// facts from, and one summary per GPU, in the order sent. Until B300-09 the
/// route returned the summaries alone and the verdict stopped here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AcceptedGpus {
    /// `gpu_tcb`'s acceptance of every GPU.
    pub(crate) accepted: Accepted,
    /// One summary per GPU, in the order sent.
    pub(crate) gpus: Vec<GpuSummary>,
}

/// A GPU verifier the dispatch hands a composite's evidence to: route A
/// ([`NrasClient`]) or route B (`local_route::LocalClient`, B300-22).
#[async_trait]
pub(crate) trait GpuRoute: Send + Sync {
    /// The route, as a result's `gpu_claims[].verdict_source` names it.
    fn source(&self) -> GpuVerdictSource;

    /// Verify the GPUs of a composite attestation whose CPU quote has
    /// verified, or refuse.
    async fn appraise(
        &self,
        evidences: &[DecodedEvidence],
        arch: NrasArch,
        gpu_nonce_hex: &str,
        ctx: &VerifyContext,
    ) -> Result<AcceptedGpus, AttestationError>;
}

/// Route A's client: the transport, NRAS's keys, the breaker, the clocks.
pub(crate) struct NrasClient<T: NrasTransport> {
    transport: T,
    jwks: tokio::sync::Mutex<JwksState>,
    breaker: Mutex<Breaker>,
    clocks: Clocks,
}

impl<T: NrasTransport> NrasClient<T> {
    /// A client over `transport`, reading `clocks`.
    pub(crate) fn new(transport: T, clocks: Clocks) -> Self {
        Self { transport, jwks: tokio::sync::Mutex::new(JwksState::default()), breaker: Mutex::new(Breaker::default()), clocks }
    }

    /// The transport, for the start line.
    pub(crate) const fn transport(&self) -> &T {
        &self.transport
    }

    /// Run `f` on the breaker.
    fn with_breaker<R>(&self, f: impl FnOnce(&mut Breaker) -> R) -> R {
        let mut breaker = self.breaker.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&mut breaker)
    }

    /// Whether the breaker lets a call out now: `Some(true)` for its one
    /// trial, `Some(false)` while it is closed, `None` while it is open.
    fn admit(&self) -> Option<bool> {
        let now = (self.clocks.mono)();
        self.with_breaker(|b| {
            let trial = b.open_until.is_some();
            b.allow(now).then_some(trial)
        })
    }

    /// NRAS's keys, with every `kid` of `raw` among them when NRAS publishes
    /// it: fetched when none were, when they are older than [`JWKS_TTL`], or
    /// once more on an unknown `kid` when the last fetch is older than
    /// [`JWKS_REFETCH_MIN`] (`nv_jwt.cpp:195-216`). Each fetch writes its
    /// collateral entry before the keys are used.
    async fn keys_for(&self, raw: &[u8], ctx: &VerifyContext) -> Result<Keys, KeysError> {
        let kids: Vec<String> = serde_json::from_slice::<Value>(raw)
            .ok()
            .map(|answer| {
                let mut texts: Vec<String> = Vec::new();
                if let Some(t) = answer.pointer("/0/1").and_then(Value::as_str) {
                    texts.push(t.to_owned());
                }
                if let Some(gpus) = answer.get(1).and_then(Value::as_object) {
                    texts.extend(gpus.values().filter_map(Value::as_str).map(str::to_owned));
                }
                texts.iter().filter_map(|t| token_kid(t)).collect()
            })
            .unwrap_or_default();
        let Ok(mut state) = tokio::time::timeout(KEYS_LOCK_WAIT, self.jwks.lock()).await else {
            tracing::warn!("NRAS: another attestation's fetch of the keys outlasted the wait");
            return Err(KeysError::Busy);
        };
        let now = (self.clocks.mono)();
        let since_fetch = state.fetched_at.map(|at| now.saturating_duration_since(at));
        let expired = since_fetch.is_none_or(|a| a >= JWKS_TTL);
        let unknown = kids.iter().any(|k| !state.keys.contains_key(k));
        if expired || (unknown && since_fetch.is_some_and(|a| a >= JWKS_REFETCH_MIN)) {
            let fetched = tokio::time::timeout(JWKS_TIMEOUT, self.transport.jwks())
                .await
                .unwrap_or(Err(Transient::Timeout));
            match fetched {
                Ok(bytes) => {
                    let Some(keys) = parse_jwks(&bytes) else {
                        let audited = ctx
                            .require_collateral_audit(
                                AuditAction::CollateralFetchFailed,
                                format!("source:NVIDIA_NRAS_JWKS error:{}", Transient::Jwks.kind()),
                            )
                            .await;
                        return Err(KeysError::Fault(audited.err().unwrap_or_else(nras_unavailable)));
                    };
                    ctx.require_collateral_audit(
                        AuditAction::CollateralFetched,
                        format!("source:NVIDIA_NRAS_JWKS keys:{}", keys.len()),
                    )
                    .await
                    .map_err(KeysError::Audit)?;
                    state.keys = keys;
                    state.fetched_at = Some(now);
                }
                Err(t) => {
                    if let Transient::Denied(status) = t {
                        tracing::error!(
                            http = status,
                            "NRAS denied this service's fetch of its keys: check the URL and the account"
                        );
                    } else {
                        tracing::warn!(kind = t.kind(), "NRAS: its keys could not be fetched");
                    }
                    let audited = ctx
                        .require_collateral_audit(
                            AuditAction::CollateralFetchFailed,
                            format!("source:NVIDIA_NRAS_JWKS {}", t.detail()),
                        )
                        .await;
                    return Err(KeysError::Fault(audited.err().unwrap_or_else(nras_unavailable)));
                }
            }
        }
        Ok(state.keys.clone())
    }
}

/// The log line of a call to NRAS that gave no answer: an error when NRAS
/// denied this service's request, which only the operator can fix.
fn log_attest_fault(t: Transient, gpus: usize) {
    if let Transient::Denied(status) = t {
        tracing::error!(
            http = status,
            gpus,
            "NRAS denied this service's request (OCCAM_NRAS_SERVICE_KEY missing or refused, \
             a quota on the account, or the route moved): no GPU verdict until it is fixed"
        );
    } else if let Transient::Unexpected(status) = t {
        tracing::error!(
            http = status,
            gpus,
            "NRAS answered a status this client does not know: no GPU verdict, not counted by the breaker"
        );
    } else {
        tracing::warn!(kind = t.kind(), gpus, "NRAS could not be reached");
    }
}

/// A refusal of route A, as the dispatch answers it: `OCCAM_ERR_001`, its
/// sentence for api-gw to record (`gpu_refusal`).
const fn refused(sentence: String) -> AttestationError {
    AttestationError::QuoteVerificationFailed { enclave_id: Uuid::nil(), reason: sentence }
}

#[async_trait]
impl<T: NrasTransport> GpuRoute for NrasClient<T> {
    fn source(&self) -> GpuVerdictSource {
        SOURCE
    }

    async fn appraise(
        &self,
        evidences: &[DecodedEvidence],
        arch: NrasArch,
        gpu_nonce_hex: &str,
        ctx: &VerifyContext,
    ) -> Result<AcceptedGpus, AttestationError> {
        let n = evidences.len();
        let body = serde_json::to_vec(&request_body(gpu_nonce_hex, arch, evidences))
            .map_err(|e| AttestationError::Internal(anyhow::anyhow!("NRAS request body: {e}")))?;
        let Some(trial) = self.admit() else {
            tracing::warn!("NRAS: the breaker is open; no call made");
            occam_shared::metrics::record_gpu_verdict("nras", "transient");
            return Err(nras_unavailable());
        };
        // Held until NRAS and its keys have answered or failed: every arm
        // below records the outcome before its next await but the audit of
        // an answer, and a call dropped before then counts as a fault.
        let mut call = CallGuard { client: self, armed: true, trial };
        let started = Instant::now();
        let answered = tokio::time::timeout(ATTEST_TIMEOUT, self.transport.attest(&body))
            .await
            .unwrap_or(Err(Transient::Timeout));
        let elapsed = started.elapsed().as_secs_f64();
        let raw = match answered {
            Err(t) => {
                call.faulted(t);
                occam_shared::metrics::record_nras_latency(elapsed, "transient");
                log_attest_fault(t, n);
                ctx.require_collateral_audit(
                    AuditAction::CollateralFetchFailed,
                    format!("source:NVIDIA_NRAS gpus:{n} {}", t.detail()),
                )
                .await?;
                occam_shared::metrics::record_gpu_verdict("nras", "transient");
                return Err(nras_unavailable());
            }
            Ok(NrasHttp::Refused(status)) => {
                call.answered();
                occam_shared::metrics::record_nras_latency(elapsed, "refused");
                ctx.require_collateral_audit(
                    AuditAction::CollateralFetchFailed,
                    format!("source:NVIDIA_NRAS gpus:{n} http:{status}"),
                )
                .await?;
                occam_shared::metrics::record_gpu_verdict("nras", "refused");
                return Err(refused(NrasRefusal::Status(status).to_string()));
            }
            Ok(NrasHttp::Oversized) => {
                call.answered();
                occam_shared::metrics::record_nras_latency(elapsed, "refused");
                ctx.require_collateral_audit(
                    AuditAction::CollateralFetchFailed,
                    format!("source:NVIDIA_NRAS gpus:{n} error:oversized"),
                )
                .await?;
                occam_shared::metrics::record_gpu_verdict("nras", "refused");
                return Err(refused(NrasRefusal::Form.to_string()));
            }
            Ok(NrasHttp::Answered(raw)) => {
                occam_shared::metrics::record_nras_latency(elapsed, "answered");
                ctx.require_collateral_audit(
                    AuditAction::CollateralFetched,
                    format!("source:NVIDIA_NRAS gpus:{n} http:200"),
                )
                .await
                .inspect_err(|_| call.answered())?;
                raw
            }
        };
        // The keys are NRAS's too: their fault counts on the breaker like
        // the attestation's, so that NRAS answering while its keys do not
        // is not called again on every heartbeat. A wait for another
        // attestation's fetch is no fault of NRAS: not counted, not reset.
        let keys = match self.keys_for(&raw, ctx).await {
            Ok(keys) => {
                call.answered();
                keys
            }
            Err(KeysError::Fault(e)) => {
                call.failed();
                occam_shared::metrics::record_gpu_verdict("nras", "transient");
                return Err(e);
            }
            Err(KeysError::Busy) => {
                call.released();
                occam_shared::metrics::record_gpu_verdict("nras", "transient");
                return Err(nras_unavailable());
            }
            Err(KeysError::Audit(e)) => {
                call.answered();
                return Err(e);
            }
        };
        let indices: Vec<u8> = evidences.iter().map(|e| e.index).collect();
        let (verdict, details) = verify_answer_detailed(&raw, &keys, gpu_nonce_hex, &indices, arch, (self.clocks.unix)());
        match verdict {
            Ok(verdict) => {
                occam_shared::metrics::record_gpu_verdict("nras", "accepted");
                tracing::info!(
                    gpus = n,
                    tcb_status = %verdict.accepted.tcb_status(),
                    "NRAS: every GPU accepted"
                );
                Ok(AcceptedGpus { accepted: verdict.accepted, gpus: verdict.gpus })
            }
            Err(outcome) => {
                occam_shared::metrics::record_gpu_verdict("nras", "refused");
                let nras = error_details_line(&details);
                tracing::warn!(reason = %outcome, nras_error_details = %nras, "NRAS: the GPU evidence is refused");
                Err(refused(outcome.to_string()))
            }
        }
    }
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
pub(crate) mod test_support {
    //! A fake NRAS for this module's tests and the dispatch's: an answer and
    //! a JWKS served from bytes, every call counted, every body kept.

    use super::*;

    /// The fake NRAS of `tools/testdata/nras-fake-vectors.py`.
    pub(crate) const FAKE_ANSWERS: &str = include_str!("../tests/fixtures/nvidia/nras-fake/answers.json");
    /// Its JWKS.
    pub(crate) const FAKE_JWKS: &str = include_str!("../tests/fixtures/nvidia/nras-fake/jwks.json");

    /// Route A's verdict on the NRAS capture of 2026-10-12 (its 8 Hopper
    /// GPUs, at its own time), as the sentence it refuses with: what route B
    /// is held to on the same GPUs (B300-22).
    pub(crate) fn capture_verdict() -> String {
        let raw = include_str!(
            "../../nvidia-evidence/tests/fixtures/nvidia/nras-capture-20261012/response-20261012T083922Z.raw"
        );
        let jwks =
            include_str!("../../nvidia-evidence/tests/fixtures/nvidia/nras-capture-20261012/jwks-20261012T083922Z.json");
        let request: Value = serde_json::from_str(include_str!(
            "../../nvidia-evidence/tests/fixtures/nvidia/nras-capture-20261012/request-20261012T083922Z.json"
        ))
        .expect("JSON");
        let keys = parse_jwks(jwks.as_bytes()).expect("the capture's JWKS");
        let nonce = request["nonce"].as_str().expect("nonce");
        // The answer's own Date, 2026-10-12T08:39:24Z.
        let Err(refusal) =
            verify_answer(raw.as_bytes(), &keys, nonce, &[0, 1, 2, 3, 4, 5, 6, 7], NrasArch::Hopper, 1_791_794_364)
        else {
            panic!("the capture refuses GPU 0")
        };
        refusal.to_string()
    }

    /// The fake's answers document.
    pub(crate) fn fake() -> Value {
        serde_json::from_str(FAKE_ANSWERS).expect("the fake answers are JSON")
    }

    /// The fake's fixed time.
    pub(crate) fn fake_now() -> i64 {
        fake()["now"].as_i64().expect("now")
    }

    /// The raw answer named `name`.
    pub(crate) fn fake_answer(name: &str) -> Vec<u8> {
        fake()["answers"][name]["raw"]
            .as_str()
            .unwrap_or_else(|| panic!("no fake answer {name}"))
            .as_bytes()
            .to_vec()
    }

    /// What the fake transport answers `attest`.
    #[derive(Clone)]
    pub(crate) enum Answer {
        /// These bytes, `200`.
        Body(Vec<u8>),
        /// This transient fault.
        Fault(Transient),
        /// This refusal.
        Refused(u16),
    }

    /// A transport that answers from memory and counts its calls.
    pub(crate) struct FakeTransport {
        pub(crate) answer: Mutex<Answer>,
        pub(crate) jwks: Mutex<Result<Vec<u8>, Transient>>,
        pub(crate) attests: std::sync::atomic::AtomicUsize,
        pub(crate) jwks_fetches: std::sync::atomic::AtomicUsize,
        pub(crate) bodies: Mutex<Vec<Vec<u8>>>,
    }

    impl FakeTransport {
        /// Answer `answer`, publish `jwks`.
        pub(crate) fn new(answer: Answer, jwks: &[u8]) -> Self {
            Self {
                answer: Mutex::new(answer),
                jwks: Mutex::new(Ok(jwks.to_vec())),
                attests: std::sync::atomic::AtomicUsize::new(0),
                jwks_fetches: std::sync::atomic::AtomicUsize::new(0),
                bodies: Mutex::new(Vec::new()),
            }
        }

        /// How many times `attest` was called.
        pub(crate) fn attests(&self) -> usize {
            self.attests.load(Ordering::SeqCst)
        }

        /// How many times `jwks` was called.
        pub(crate) fn jwks_fetches(&self) -> usize {
            self.jwks_fetches.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl NrasTransport for FakeTransport {
        async fn attest(&self, body: &[u8]) -> Result<NrasHttp, Transient> {
            self.attests.fetch_add(1, Ordering::SeqCst);
            self.bodies.lock().expect("the lock").push(body.to_vec());
            let answer = self.answer.lock().expect("the lock").clone();
            match answer {
                Answer::Body(b) => Ok(NrasHttp::Answered(b)),
                Answer::Fault(t) => Err(t),
                Answer::Refused(s) => Ok(NrasHttp::Refused(s)),
            }
        }

        async fn jwks(&self) -> Result<Vec<u8>, Transient> {
            self.jwks_fetches.fetch_add(1, Ordering::SeqCst);
            self.jwks.lock().expect("the lock").clone()
        }
    }

    /// Clocks fixed at Unix `unix`, the monotonic one advanced by hand.
    pub(crate) fn fixed_clocks(unix: i64) -> (Clocks, Arc<std::sync::atomic::AtomicU64>) {
        let base = Instant::now();
        let offset = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let seen = Arc::clone(&offset);
        let clocks = Clocks {
            unix: Arc::new(move || unix),
            mono: Arc::new(move || base + Duration::from_secs(seen.load(Ordering::SeqCst))),
        };
        (clocks, offset)
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{fake, fake_answer, fake_now, fixed_clocks, Answer, FakeTransport, FAKE_JWKS};
    use super::*;
    use occam_shared::audit_client::AuditClient;
    use occam_shared::fail_code::{classify, FailCode};
    use occam_shared::gpu_tcb::{GpuCertificate, Unverified};

    const CAPTURE_DIR: &str = "../nvidia-evidence/tests/fixtures/nvidia/nras-capture-20261012";
    const CAPTURE_RAW: &str =
        include_str!("../../nvidia-evidence/tests/fixtures/nvidia/nras-capture-20261012/response-20261012T083922Z.raw");
    const CAPTURE_JWKS: &str =
        include_str!("../../nvidia-evidence/tests/fixtures/nvidia/nras-capture-20261012/jwks-20261012T083922Z.json");
    const CAPTURE_REQUEST: &str =
        include_str!("../../nvidia-evidence/tests/fixtures/nvidia/nras-capture-20261012/request-20261012T083922Z.json");
    /// The answer's own `Date`, 2026-10-12T08:39:24Z, its tokens' `iat`.
    const CAPTURE_NOW: i64 = 1_791_794_364;
    /// The capture's kid.
    const CAPTURE_KID: &str = "nv-eat-kid-prod-20261011224935752-e8859644-5e97-461e-8b8e-f7a4cf6ca57a";

    fn capture_nonce() -> String {
        let request: Value = serde_json::from_str(CAPTURE_REQUEST).expect("JSON");
        request["nonce"].as_str().expect("nonce").to_owned()
    }

    fn capture_keys() -> Keys {
        parse_jwks(CAPTURE_JWKS.as_bytes()).expect("the capture's JWKS")
    }

    fn fake_keys() -> Keys {
        parse_jwks(FAKE_JWKS.as_bytes()).expect("the fake JWKS")
    }

    fn fake_nonce() -> String {
        fake()["gpu_nonce_hex"].as_str().expect("nonce").to_owned()
    }

    /// The capture's eight indices, 0 to 7.
    const EIGHT: [u8; 8] = [0, 1, 2, 3, 4, 5, 6, 7];
    /// The fake's two GPUs.
    const TWO: [u8; 2] = [0, 1];

    /// The capture's tokens, verified.
    fn capture_tokens() -> VerifiedTokens {
        verify_signatures(CAPTURE_RAW.as_bytes(), &capture_keys(), 8, CAPTURE_NOW).expect("the capture verifies")
    }

    /// A raw answer with one byte of one token's signature changed.
    fn with_token(raw: &[u8], which: Token, change: impl FnOnce(&str) -> String) -> Vec<u8> {
        let mut answer: Value = serde_json::from_slice(raw).expect("JSON");
        let slot = match which {
            Token::Overall => &mut answer[0][1],
            Token::Gpu(i) => &mut answer[1][format!("GPU-{i}")],
        };
        let changed = change(slot.as_str().expect("a token"));
        *slot = Value::String(changed);
        serde_json::to_vec(&answer).expect("JSON")
    }

    /// The token text with the last byte of its signature flipped.
    fn flip_signature(token: &str) -> String {
        let (input, sig) = token.rsplit_once('.').expect("a JWT");
        let mut bytes = occam_shared::crypto::base64url_decode(sig).expect("base64url");
        bytes[95] ^= 0x01;
        format!("{input}.{}", occam_shared::crypto::base64url_encode(&bytes))
    }

    /// A token with its header replaced, signature kept.
    fn with_header(token: &str, header: &Value) -> String {
        let (_, rest) = token.split_once('.').expect("a JWT");
        format!("{}.{rest}", occam_shared::crypto::base64url_encode(&serde_json::to_vec(header).expect("JSON")))
    }

    fn gpu_sentence(index: usize, refusal: GpuTcbRefusal) -> String {
        Refused::Gpu { index, refusal }.to_string()
    }

    /// The real capture: every route check holds, and GPU 0 is refused as
    /// NVIDIA publishing no driver RIM for its version (5009), never as an
    /// outage of the RIM service and never on its VBIOS RIM, which NRAS did
    /// not try (its claims null). The facts and the summaries of the eight
    /// GPUs as read.
    #[test]
    fn the_capture_of_2026_10_12_verifies_and_gpu_0s_driver_rim_is_not_published() {
        let got = verify_answer(CAPTURE_RAW.as_bytes(), &capture_keys(), &capture_nonce(), &EIGHT, NrasArch::Hopper, CAPTURE_NOW);
        let want = gpu_sentence(0, GpuTcbRefusal::Unknown(Unknown::RimNotPublished(Rim::Driver)));
        assert_eq!(got.as_ref().map_err(ToString::to_string).err(), Some(want.clone()));
        assert_eq!(classify(&want), FailCode::GpuTcbUnknown);
        let tokens = capture_tokens();
        check_claims(&tokens, &capture_nonce(), CAPTURE_NOW).expect("every route check holds");
        let (facts, nulls, summary) = gpu_facts(&tokens.gpus[0], 0, 0, NrasArch::Hopper).expect("GPU 0's claims");
        assert_eq!(facts.device, CertificateFacts { chain: ChainState::Valid, ocsp: OcspStatus::Good });
        assert_eq!(facts.report, ReportFacts::Read { signature: Check::Holds, nonce: Check::Holds, fwid: Check::Holds });
        assert_eq!(facts.driver_rim, RimFacts::NotPublished);
        assert_eq!(facts.vbios_rim, RimFacts::NotObtained);
        assert_eq!(nulls, [false, true], "the VBIOS RIM was not tried");
        assert_eq!(facts.measurements, Measurements::NotCompared);
        for (i, payload) in tokens.gpus.iter().enumerate() {
            let (_, _, s) = gpu_facts(payload, i, u8::try_from(i).expect("eight"), NrasArch::Hopper).expect("claims");
            assert_eq!(
                (s.hwmodel.as_deref(), s.driver_version.as_deref(), s.vbios_version.as_deref()),
                (Some("GH100"), Some("590.12"), Some("96.00.A5.00.01")),
                "GPU {i}"
            );
        }
        assert_eq!(summary.position, 0);
    }

    /// The body this client builds from the capture's evidences, decoded and
    /// encoded again, is the one NRAS answered on 2026-10-12: the same JSON,
    /// standard base64 with padding, claims 4.0, the order kept.
    #[test]
    fn the_request_this_client_builds_is_the_one_nras_answered() {
        let request: Value = serde_json::from_str(CAPTURE_REQUEST).expect("JSON");
        let evidences: Vec<DecodedEvidence> = request["evidence_list"]
            .as_array()
            .expect("evidence_list")
            .iter()
            .enumerate()
            .map(|(i, e)| DecodedEvidence {
                index: u8::try_from(i).expect("eight"),
                report: occam_shared::crypto::base64_standard_decode(e["evidence"].as_str().expect("evidence"))
                    .expect("standard base64"),
                cert_chain: occam_shared::crypto::base64_standard_decode(
                    e["certificate"].as_str().expect("certificate"),
                )
                .expect("standard base64"),
            })
            .collect();
        assert_eq!(evidences.len(), 8);
        assert_eq!(request_body(&capture_nonce(), NrasArch::Hopper, &evidences), request);
    }

    /// The same answer read as Blackwell's: GH100 is no Blackwell chip, so
    /// GPU 0's report counts as not read as declared (AI-EVD-01, C-57).
    #[test]
    fn the_capture_read_as_blackwell_is_refused_as_reports_not_read() {
        let got = verify_answer(CAPTURE_RAW.as_bytes(), &capture_keys(), &capture_nonce(), &EIGHT, NrasArch::Blackwell, CAPTURE_NOW);
        let want = gpu_sentence(0, GpuTcbRefusal::Unverified(Unverified::ReportNotRead));
        assert_eq!(got.map_err(|o| o.to_string()).err(), Some(want.clone()));
        assert_eq!(classify(&want), FailCode::GpuEvidenceUnverified);
    }

    /// A byte of the overall token's signature changed, then of GPU 3's:
    /// each refused naming its token, under `nras_answer_unverified`.
    #[test]
    fn a_flipped_signature_byte_is_refused_naming_its_token() {
        for which in [Token::Overall, Token::Gpu(3)] {
            let raw = with_token(CAPTURE_RAW.as_bytes(), which, flip_signature);
            let got = verify_answer(&raw, &capture_keys(), &capture_nonce(), &EIGHT, NrasArch::Hopper, CAPTURE_NOW);
            assert_eq!(got.err(), Some(NrasOutcome::Route(NrasRefusal::Signature(which))), "{which}");
            assert_eq!(
                classify(&NrasRefusal::Signature(which).to_string()),
                FailCode::NrasAnswerUnverified
            );
        }
    }

    /// A header other than ES384 is refused for its algorithm before any
    /// key or signature is read.
    #[test]
    fn a_header_other_than_es384_is_refused_first() {
        let header = serde_json::json!({ "kid": CAPTURE_KID, "alg": "ES256" });
        let raw = with_token(CAPTURE_RAW.as_bytes(), Token::Overall, |t| with_header(t, &header));
        let got = verify_answer(&raw, &capture_keys(), &capture_nonce(), &EIGHT, NrasArch::Hopper, CAPTURE_NOW);
        assert_eq!(got.err(), Some(NrasOutcome::Route(NrasRefusal::Algorithm(Token::Overall))));
        let no_kid = serde_json::json!({ "alg": "ES384" });
        let raw = with_token(CAPTURE_RAW.as_bytes(), Token::Gpu(2), |t| with_header(t, &no_kid));
        let got = verify_answer(&raw, &capture_keys(), &capture_nonce(), &EIGHT, NrasArch::Hopper, CAPTURE_NOW);
        assert_eq!(got.err(), Some(NrasOutcome::Route(NrasRefusal::Algorithm(Token::Gpu(2)))));
    }

    /// The published key must be carried by its certificate, which must be
    /// issued by `x5c[1]`: the capture's key (an RSA intermediate signing
    /// it, sha256WithRSAEncryption) is usable; its certificate with a byte
    /// of its signature changed is not; the fake's JWK whose `x5c[0]` does
    /// not carry its `x`, `y` is not; the fake's key with NVIDIA's device
    /// root in place of its `x5c[1]` is not. Each one named by a token is
    /// refused as a key with no usable certificate.
    #[test]
    fn the_key_certificate_must_carry_the_jwk_and_be_issued_by_x5c1() {
        assert!(matches!(capture_keys().get(CAPTURE_KID), Some(KeyEntry::Usable(_))));
        let jwks: Value = serde_json::from_str(CAPTURE_JWKS).expect("JSON");
        let mut forged = jwks;
        for key in forged["keys"].as_array_mut().expect("keys") {
            if key["kid"] == CAPTURE_KID {
                let leaf = key["x5c"][0].as_str().expect("x5c[0]");
                let mut der = occam_shared::crypto::base64_standard_decode(leaf).expect("base64");
                let last = der.len() - 1;
                der[last] ^= 0x01;
                key["x5c"][0] = Value::String(occam_shared::crypto::base64_standard_encode(&der));
            }
        }
        let keys = parse_jwks(&serde_json::to_vec(&forged).expect("JSON")).expect("a JWKS");
        assert!(matches!(keys.get(CAPTURE_KID), Some(KeyEntry::Unusable(_))));
        let got = verify_answer(CAPTURE_RAW.as_bytes(), &keys, &capture_nonce(), &EIGHT, NrasArch::Hopper, CAPTURE_NOW);
        assert_eq!(got.err(), Some(NrasOutcome::Route(NrasRefusal::KeyCertificate(Token::Overall))));

        let fake_jwks: Value = serde_json::from_str(FAKE_JWKS).expect("JSON");
        let kid = fake()["kid"].as_str().expect("kid").to_owned();
        let mismatch = fake()["kid_x5c_not_the_jwk"].as_str().expect("kid").to_owned();
        let keys = fake_keys();
        assert!(matches!(keys.get(&kid), Some(KeyEntry::Usable(_))));
        assert!(matches!(keys.get(&mismatch), Some(KeyEntry::Unusable(_))));
        let mut renamed = fake_jwks.clone();
        renamed["keys"] = serde_json::json!([fake_jwks["keys"][1].clone()]);
        renamed["keys"][0]["kid"] = Value::String(kid.clone());
        let keys = parse_jwks(&serde_json::to_vec(&renamed).expect("JSON")).expect("a JWKS");
        let got = verify_answer(&fake_answer("accepted"), &keys, &fake_nonce(), &TWO, NrasArch::Blackwell, fake_now());
        assert_eq!(got.err(), Some(NrasOutcome::Route(NrasRefusal::KeyCertificate(Token::Overall))));

        // x5c[1] carries the key that signed x5c[0], under another name
        // than x5c[0]'s issuer: not its issuer.
        let other_name = fake()["kid_x5c1_other_name"].as_str().expect("kid").to_owned();
        assert!(matches!(fake_keys().get(&other_name), Some(KeyEntry::Unusable(_))));
        let mut named = fake_jwks.clone();
        named["keys"] = serde_json::json!([fake_jwks["keys"][2].clone()]);
        named["keys"][0]["kid"] = Value::String(kid.clone());
        let named_keys = parse_jwks(&serde_json::to_vec(&named).expect("JSON")).expect("a JWKS");
        let got = verify_answer(&fake_answer("accepted"), &named_keys, &fake_nonce(), &TWO, NrasArch::Blackwell, fake_now());
        assert_eq!(got.err(), Some(NrasOutcome::Route(NrasRefusal::KeyCertificate(Token::Overall))));

        let nvidia_root = occam_nvidia_evidence::anchors::device_root().expect("the pinned root").to_der().expect("DER");
        let mut other_issuer = fake_jwks;
        other_issuer["keys"][0]["x5c"][1] = Value::String(occam_shared::crypto::base64_standard_encode(&nvidia_root));
        let keys = parse_jwks(&serde_json::to_vec(&other_issuer).expect("JSON")).expect("a JWKS");
        assert!(matches!(keys.get(&kid), Some(KeyEntry::Unusable(_))));
    }

    /// The key's certificate is read at the time given: before its
    /// notBefore (2026-10-11T22:39:10Z) the key is refused. The token's
    /// window carries NVIDIA's 60 s of skew on each side, no more.
    #[test]
    fn the_key_certificate_window_and_the_token_window_hold() {
        let at = |now: i64| {
            verify_answer(CAPTURE_RAW.as_bytes(), &capture_keys(), &capture_nonce(), &EIGHT, NrasArch::Hopper, now).err()
        };
        // 2026-10-11T00:00:00Z.
        assert_eq!(at(1_791_676_800), Some(NrasOutcome::Route(NrasRefusal::KeyCertificate(Token::Overall))));
        let exp = capture_tokens().overall[claim::EXP].as_i64().expect("exp");
        let nbf = capture_tokens().overall[claim::NBF].as_i64().expect("nbf");
        assert_eq!(at(exp + 61), Some(NrasOutcome::Route(NrasRefusal::Window(Token::Overall))));
        assert_eq!(at(exp + 60), Some(NrasOutcome::Route(NrasRefusal::Window(Token::Overall))));
        assert!(!matches!(at(exp + 59), Some(NrasOutcome::Route(_))), "exp + 59 is inside the skew");
        assert_eq!(at(nbf - 61), Some(NrasOutcome::Route(NrasRefusal::Window(Token::Overall))));
        assert!(!matches!(at(nbf - 60), Some(NrasOutcome::Route(_))), "nbf - 60 is inside the skew");

        // Past the key certificate's notAfter the key is refused before any
        // claim is read: the fake's leaf ends two days after its tokens'
        // `iat`, long after their `exp`, so a key read past its notAfter
        // would be refused for the window instead.
        let keys = fake_keys();
        let Some(KeyEntry::Usable(usable)) = keys.get(fake()["kid"].as_str().expect("kid")) else {
            panic!("the fake's key is usable");
        };
        let not_after = usable.not_after;
        assert_eq!(not_after, fake_now() + 2 * 86_400, "the fake leaf's notAfter");
        let fake_at = |now: i64| {
            verify_answer(&fake_answer("accepted"), &keys, &fake_nonce(), &TWO, NrasArch::Blackwell, now).err()
        };
        assert_eq!(fake_at(not_after + 1), Some(NrasOutcome::Route(NrasRefusal::KeyCertificate(Token::Overall))));
        assert_eq!(fake_at(not_after), Some(NrasOutcome::Route(NrasRefusal::Window(Token::Overall))));
    }

    /// Rules 3 and 4 on the capture's decoded payloads, each changed in one
    /// place (their signatures are not what these test).
    #[test]
    fn claims_are_checked_on_the_real_payloads() {
        let nonce = capture_nonce();
        let base = capture_tokens();
        let check = |t: &VerifiedTokens| check_claims(t, &nonce, CAPTURE_NOW);
        assert_eq!(check(&base), Ok(()));

        let mut t = base.clone();
        t.gpus[5].insert(claim::EAT_NONCE.to_owned(), Value::String("ab".repeat(32)));
        assert_eq!(check(&t), Err(NrasRefusal::Nonce(Token::Gpu(5))));

        let mut t = base.clone();
        t.overall.insert(claim::ISS.to_owned(), Value::String("https://nras.example.invalid".to_owned()));
        assert_eq!(check(&t), Err(NrasRefusal::Issuer(Token::Overall)));

        let mut t = base.clone();
        t.gpus[2].insert(claim::GPU_CLAIMS_VERSION.to_owned(), Value::String("3.0".to_owned()));
        assert_eq!(check(&t), Err(NrasRefusal::ClaimsVersion(Token::Gpu(2))));

        let mut t = base.clone();
        let two = t.overall[claim::SUBMODS]["GPU-2"].clone();
        t.overall[claim::SUBMODS]["GPU-3"] = two;
        assert_eq!(check(&t), Err(NrasRefusal::Submods));

        let mut t = base.clone();
        t.overall[claim::SUBMODS].as_object_mut().expect("submods").remove("GPU-7");
        assert_eq!(check(&t), Err(NrasRefusal::Submods));

        let mut t = base.clone();
        t.overall.remove(claim::VER);
        assert_eq!(check(&t), Err(NrasRefusal::ClaimAbsent { token: Token::Overall, claim: claim::VER }));

        let mut t = base;
        t.gpus[1].insert("x-nvidia-unknown-claim".to_owned(), Value::Bool(false));
        t.overall.insert("x-nvidia-unknown-claim".to_owned(), Value::Bool(false));
        assert_eq!(check(&t), Ok(()), "an unknown claim is ignored");

        // Seven tokens expected for the capture's eight.
        assert_eq!(
            verify_signatures(CAPTURE_RAW.as_bytes(), &capture_keys(), 7, CAPTURE_NOW).err(),
            Some(NrasRefusal::Form)
        );
    }

    /// Every answer of the fake NRAS gives the code the script that signed
    /// it wrote, and the accepted one two GB100 summaries.
    #[test]
    fn the_fake_answers_map_to_their_verdicts() {
        let keys = fake_keys();
        let answers = fake()["answers"].as_object().expect("answers").clone();
        assert!(answers.len() >= 43, "{}", answers.len());
        for (name, case) in &answers {
            let raw = case["raw"].as_str().expect("raw").as_bytes();
            let got = verify_answer(raw, &keys, &fake_nonce(), &TWO, NrasArch::Blackwell, fake_now());
            let code = case["code"].as_str().expect("code");
            match got {
                Ok(verdict) => {
                    assert_eq!(code, "accepted", "{name}");
                    assert_eq!(verdict.gpus().len(), 2);
                    for s in verdict.gpus() {
                        assert_eq!(s.hwmodel.as_deref(), Some("GB100"), "{name}");
                    }
                }
                Err(outcome) => assert_eq!(classify(&outcome.to_string()).as_str(), code, "{name}: {outcome}"),
            }
        }
        let verify = |name: &str| {
            verify_answer(&fake_answer(name), &keys, &fake_nonce(), &TWO, NrasArch::Blackwell, fake_now()).err()
        };
        let gpu = |index: usize, refusal| Some(NrasOutcome::Gpu(Refused::Gpu { index, refusal }));
        assert_eq!(verify("device_ocsp_revoked"), gpu(1, GpuTcbRefusal::Revoked(GpuCertificate::Device)));
        assert_eq!(verify("device_ocsp_on_hold"), gpu(1, GpuTcbRefusal::OnHold(GpuCertificate::Device)));
        assert_eq!(
            verify("device_ocsp_response_invalid"),
            gpu(0, GpuTcbRefusal::Unknown(Unknown::OcspAbsent(GpuCertificate::Device)))
        );
        assert_eq!(verify("driver_rim_ocsp_revoked"), gpu(0, GpuTcbRefusal::Revoked(GpuCertificate::DriverRim)));
        assert_eq!(verify("measres_fail"), gpu(0, GpuTcbRefusal::Unverified(Unverified::MeasurementsDiffer)));
        assert_eq!(verify("measres_null"), gpu(0, GpuTcbRefusal::Unknown(Unknown::MeasurementsNotCompared)));
        assert_eq!(verify("hwmodel_gh100"), gpu(0, GpuTcbRefusal::Unverified(Unverified::ReportNotRead)));
        assert_eq!(verify("report_nonce_mismatch"), gpu(0, GpuTcbRefusal::Unverified(Unverified::ReportNonce)));
        assert_eq!(verify("report_signature_false"), gpu(0, GpuTcbRefusal::Unverified(Unverified::ReportSignature)));
        assert_eq!(verify("eat_nonce_other"), Some(NrasOutcome::Route(NrasRefusal::Nonce(Token::Gpu(1)))));
        assert_eq!(verify("claims_version_3"), Some(NrasOutcome::Route(NrasRefusal::ClaimsVersion(Token::Gpu(0)))));
        assert_eq!(
            verify("claim_absent"),
            Some(NrasOutcome::Route(NrasRefusal::ClaimAbsent { token: Token::Gpu(1), claim: claim::MEASRES }))
        );
        assert_eq!(verify("submods_missing_gpu1"), Some(NrasOutcome::Route(NrasRefusal::Submods)));
    }

    /// One answer per rule of the mapping from NRAS's claims to a GPU's
    /// facts, each refused exactly as `gpu_tcb` refuses the fact it gives:
    /// a `null` never holds, a chain status other than `valid` never valid,
    /// an OCSP `good` without its nonce never good, `measres` `success`
    /// never equal beside a conflict or a mismatch, `null` never compared
    /// beside one, FWID, the architecture check, a RIM's schema, signature,
    /// version and reference values each required, `5009` read as not
    /// published only for the one RIM NRAS failed to fetch, an overall
    /// result that is not a boolean never true.
    #[test]
    fn every_rule_of_the_claims_mapping_refuses_its_own_variant() {
        let keys = fake_keys();
        let verify = |name: &str| {
            verify_answer(&fake_answer(name), &keys, &fake_nonce(), &TWO, NrasArch::Blackwell, fake_now()).err()
        };
        let gpu = |refusal| Some(NrasOutcome::Gpu(Refused::Gpu { index: 0, refusal }));
        let unverified = |u| gpu(GpuTcbRefusal::Unverified(u));
        let unknown = |u| gpu(GpuTcbRefusal::Unknown(u));
        let cases = [
            ("report_signature_null", unverified(Unverified::ReportSignature)),
            ("report_nonce_null", unverified(Unverified::ReportNonce)),
            ("fwid_false", unverified(Unverified::ReportFwid)),
            ("fwid_null", unverified(Unverified::ReportFwid)),
            ("arch_check_false", unverified(Unverified::ReportNotRead)),
            ("report_not_parsed", unverified(Unverified::ReportNotRead)),
            ("device_cert_status_null", unverified(Unverified::ChainDoesNotVerify(GpuCertificate::Device))),
            ("device_cert_status_unrecognised", unverified(Unverified::ChainDoesNotVerify(GpuCertificate::Device))),
            ("device_cert_expired", unverified(Unverified::ChainExpired(GpuCertificate::Device))),
            ("device_ocsp_nonce_false", unknown(Unknown::OcspAbsent(GpuCertificate::Device))),
            ("device_ocsp_status_null", unknown(Unknown::OcspAbsent(GpuCertificate::Device))),
            ("driver_rim_schema_false", unverified(Unverified::RimSchema(Rim::Driver))),
            ("driver_rim_schema_null_fetched_true", unverified(Unverified::RimSchema(Rim::Driver))),
            ("driver_rim_signature_null", unverified(Unverified::RimSignature(Rim::Driver))),
            ("driver_rim_version_false", unverified(Unverified::RimVersion(Rim::Driver))),
            ("vbios_rim_signature_false", unverified(Unverified::RimSignature(Rim::Vbios))),
            ("vbios_rim_measurements_false", unknown(Unknown::RimReferenceValuesAbsent(Rim::Vbios))),
            ("vbios_rim_measurements_null", unknown(Unknown::RimReferenceValuesAbsent(Rim::Vbios))),
            ("vbios_rim_ocsp_on_hold", gpu(GpuTcbRefusal::OnHold(GpuCertificate::VbiosRim))),
            ("measres_success_with_mismatch", unverified(Unverified::MeasurementsDiffer)),
            ("measres_success_no_conflict_false", unverified(Unverified::MeasurementsDiffer)),
            ("measres_success_no_conflict_null", unverified(Unverified::MeasurementsDiffer)),
            ("measres_null_no_conflict_false", unverified(Unverified::MeasurementsDiffer)),
            ("measres_null_with_mismatch", unverified(Unverified::MeasurementsDiffer)),
            ("rim_5009_both_fetched_false", unknown(Unknown::RimNotObtained(Rim::Driver))),
            ("overall_not_bool", Some(NrasOutcome::Route(NrasRefusal::OverallFalse))),
        ];
        let answers = fake()["answers"].as_object().expect("answers").clone();
        for (name, want) in cases {
            assert!(answers.contains_key(name), "no fake answer {name}");
            assert_eq!(verify(name), want, "{name}");
        }
    }

    /// A RIM NRAS did not try decides nothing when an earlier failure
    /// explains it (GPU 1's driver RIM not published), and refuses the
    /// answer when it would decide, never as a RIM service that gave no
    /// answer.
    #[test]
    fn a_rim_nras_did_not_attempt_never_decides() {
        let keys = fake_keys();
        let verify = |name: &str| {
            verify_answer(&fake_answer(name), &keys, &fake_nonce(), &TWO, NrasArch::Blackwell, fake_now()).err()
        };
        assert_eq!(
            verify("driver_rim_not_published_vbios_null"),
            Some(NrasOutcome::Gpu(Refused::Gpu {
                index: 1,
                refusal: GpuTcbRefusal::Unknown(Unknown::RimNotPublished(Rim::Driver))
            }))
        );
        let unexplained = verify("vbios_null_unexplained").expect("refused");
        assert_eq!(
            unexplained,
            NrasOutcome::Route(NrasRefusal::ClaimUnexplained { gpu: 0, claim: "x-nvidia-gpu-vbios-rim-fetched" })
        );
        assert_eq!(classify(&unexplained.to_string()), FailCode::NrasAnswerUnverified);
        let outage = gpu_sentence(0, GpuTcbRefusal::Unknown(Unknown::RimNotObtained(Rim::Vbios)));
        assert_ne!(unexplained.to_string(), outage);
    }

    /// NRAS saying false while every GPU's claims verify refuses the answer;
    /// NRAS saying true of a GPU this route refuses refuses it all the same.
    #[test]
    fn an_overall_false_that_every_gpu_contradicts_is_refused() {
        let keys = fake_keys();
        let verify = |raw: &[u8]| verify_answer(raw, &keys, &fake_nonce(), &TWO, NrasArch::Blackwell, fake_now());
        assert_eq!(
            verify(&fake_answer("overall_false_all_good")).err(),
            Some(NrasOutcome::Route(NrasRefusal::OverallFalse))
        );
        assert!(verify(&fake_answer("accepted")).is_ok());
        // eat_nonce_other carries `true` overall and a GPU this route refuses.
        assert!(verify(&fake_answer("eat_nonce_other")).is_err());
    }

    fn ctx(audit: AuditClient, tenant: bool) -> VerifyContext {
        VerifyContext {
            request_id: Uuid::from_u128(1),
            tenant_id: tenant.then(|| Uuid::from_u128(2)),
            enclave_id: None,
            audit_client: Arc::new(audit),
        }
    }

    /// The fake's evidence, decoded as verifier-svc decodes it.
    fn fake_evidences() -> Vec<DecodedEvidence> {
        let evidence: Value = serde_json::from_str(include_str!("../../shared/tests/fixtures/gpu_evidence.json"))
            .expect("JSON");
        let case = evidence["accepted"]
            .as_array()
            .expect("accepted")
            .iter()
            .find(|c| c["name"] == "blackwell_gb100_two_gpus")
            .expect("the case")
            .clone();
        let co: occam_shared::gpu_evidence::CoAttestation =
            serde_json::from_value(case["body"]["co_attestation"].clone()).expect("a co_attestation");
        occam_shared::gpu_evidence::decode(&co, case["gpu_nonce_hex"].as_str().expect("nonce"))
            .expect("the case decodes")
            .1
    }

    /// 503, 429, 408 and a timeout are transient (503 `OCCAM_ERR_012`, no
    /// verdict); after three in a row the breaker answers without a call;
    /// after its 60 s one trial goes out. A 400, 413 or 422 is NRAS refusing
    /// the evidence: a refusal, not transient. A 401 to 407 or a 415 is NRAS
    /// denying this service's request (its key, its account, its URL, its
    /// headers): the same 503 as an outage, counted by the breaker, never a
    /// refusal of the evidence. Any other 4xx is unexpected: a 503 the
    /// breaker does not count. No status of the keys' `GET` is a verdict.
    #[tokio::test]
    async fn transient_answers_are_503_and_the_breaker_opens_after_three() {
        assert_eq!(status_class(503), StatusClass::Transient);
        assert_eq!(status_class(429), StatusClass::Transient);
        assert_eq!(status_class(408), StatusClass::Transient);
        assert_eq!(status_class(200), StatusClass::Answered);
        for status in [400, 413, 422] {
            assert_eq!(status_class(status), StatusClass::Refused, "{status}");
            assert_eq!(attest_status(status), Some(Ok(NrasHttp::Refused(status))), "{status}");
            assert_eq!(jwks_status(status), Some(Transient::Denied(status)), "{status}: no status of the keys is a verdict");
        }
        for status in [401, 402, 403, 404, 405, 406, 407, 415] {
            assert_eq!(status_class(status), StatusClass::Denied, "{status}");
            assert_eq!(attest_status(status), Some(Err(Transient::Denied(status))), "{status}");
            assert_eq!(jwks_status(status), Some(Transient::Denied(status)), "{status}");
            assert!(Transient::Denied(status).counts(), "{status}");
        }
        for status in [409, 410, 411, 412, 414, 416, 417, 418, 421, 423, 425, 426, 428, 431, 451, 499] {
            assert_eq!(status_class(status), StatusClass::Unexpected, "{status}");
            assert_eq!(attest_status(status), Some(Err(Transient::Unexpected(status))), "{status}");
            assert_eq!(jwks_status(status), Some(Transient::Denied(status)), "{status}: the keys' GET carries no evidence");
            assert!(!Transient::Unexpected(status).counts(), "{status}");
        }
        for fault in [Transient::Status(503), Transient::Status(429), Transient::Timeout, Transient::Connect, Transient::Jwks] {
            assert!(fault.counts(), "{fault:?}");
        }
        assert_eq!(attest_status(503), Some(Err(Transient::Status(503))));
        assert_eq!(jwks_status(503), Some(Transient::Status(503)));
        assert_eq!(attest_status(200), None);
        assert_eq!(jwks_status(204), None);
        assert_eq!(Transient::Denied(401).detail(), "error:denied http:401");
        assert_eq!(Transient::Unexpected(409).detail(), "error:unexpected http:409");
        assert_eq!(Transient::Status(503).detail(), "error:status http:503");
        assert_eq!(Transient::Timeout.detail(), "error:timeout");

        let (denied_clocks, _) = fixed_clocks(fake_now());
        let denied = NrasClient::new(
            FakeTransport::new(Answer::Fault(Transient::Denied(401)), FAKE_JWKS.as_bytes()),
            denied_clocks,
        );
        let tenant = ctx(AuditClient::accept_all(), true);
        for status in [401, 403, 404] {
            *denied.transport().answer.lock().expect("the lock") = Answer::Fault(Transient::Denied(status));
            let err = denied
                .appraise(&fake_evidences(), NrasArch::Blackwell, &fake_nonce(), &tenant)
                .await
                .expect_err("denied");
            assert!(is_nras_unavailable(&err), "{status} read as a verdict: {err}");
        }
        assert_eq!(denied.transport().attests(), 3);
        denied
            .appraise(&fake_evidences(), NrasArch::Blackwell, &fake_nonce(), &tenant)
            .await
            .expect_err("open");
        assert_eq!(denied.transport().attests(), 3, "a key NRAS refuses is sent again on every heartbeat");

        let (clocks, offset) = fixed_clocks(fake_now());
        let client = NrasClient::new(
            FakeTransport::new(Answer::Fault(Transient::Status(503)), FAKE_JWKS.as_bytes()),
            clocks,
        );
        let c = ctx(AuditClient::accept_all(), true);
        for fault in [Transient::Status(503), Transient::Status(429), Transient::Timeout] {
            *client.transport().answer.lock().expect("the lock") = Answer::Fault(fault);
            let err = client
                .appraise(&fake_evidences(), NrasArch::Blackwell, &fake_nonce(), &c)
                .await
                .expect_err("transient");
            assert!(is_nras_unavailable(&err), "{fault:?}: {err}");
        }
        assert_eq!(client.transport().attests(), 3);
        let err = client.appraise(&fake_evidences(), NrasArch::Blackwell, &fake_nonce(), &c).await.expect_err("open");
        assert!(is_nras_unavailable(&err));
        assert_eq!(client.transport().attests(), 3, "the open breaker called NRAS");
        offset.store(BREAKER_OPEN.as_secs() + 1, Ordering::SeqCst);
        *client.transport().answer.lock().expect("the lock") = Answer::Body(fake_answer("accepted"));
        let gpus = client
            .appraise(&fake_evidences(), NrasArch::Blackwell, &fake_nonce(), &c)
            .await
            .expect("the trial is answered and accepted");
        assert_eq!(gpus.gpus.len(), 2);
        assert_eq!(client.transport().attests(), 4);

        *client.transport().answer.lock().expect("the lock") = Answer::Refused(400);
        let err = client.appraise(&fake_evidences(), NrasArch::Blackwell, &fake_nonce(), &c).await.expect_err("400");
        assert!(!is_nras_unavailable(&err));
        let AttestationError::QuoteVerificationFailed { reason, .. } = &err else { panic!("{err}") };
        assert_eq!(reason, &NrasRefusal::Status(400).to_string());

        let mut breaker = Breaker::default();
        let t0 = Instant::now();
        for _ in 0..2 {
            breaker.failure(t0);
            assert!(breaker.allow(t0), "below the threshold");
        }
        breaker.failure(t0);
        assert!(!breaker.allow(t0 + Duration::from_secs(BREAKER_OPEN.as_secs() - 1)));
        assert!(breaker.allow(t0 + BREAKER_OPEN), "one trial");
        assert!(!breaker.allow(t0 + BREAKER_OPEN), "one trial only");
        breaker.success();
        assert!(breaker.allow(t0 + BREAKER_OPEN));
    }

    /// What a tenant's evidence can make NRAS answer is never counted by the
    /// breaker every tenant of the replica shares: three `400`, `413` or
    /// `422` in a row (each a refusal of that node's evidence) or three
    /// `4xx` this client does not know (each a 503, no verdict) leave it
    /// closed, and the next attestation still calls NRAS.
    #[tokio::test]
    async fn answers_a_tenants_evidence_can_provoke_leave_the_breaker_closed() {
        let c = ctx(AuditClient::accept_all(), true);
        for status in [400, 413, 422] {
            let (clocks, _) = fixed_clocks(fake_now());
            let client = NrasClient::new(FakeTransport::new(Answer::Refused(status), FAKE_JWKS.as_bytes()), clocks);
            for round in 0..BREAKER_THRESHOLD {
                let err = client
                    .appraise(&fake_evidences(), NrasArch::Blackwell, &fake_nonce(), &c)
                    .await
                    .expect_err("refused");
                let AttestationError::QuoteVerificationFailed { reason, .. } = &err else {
                    panic!("{status}, round {round}: {err}")
                };
                assert_eq!(reason, &NrasRefusal::Status(status).to_string());
            }
            *client.transport().answer.lock().expect("the lock") = Answer::Body(fake_answer("accepted"));
            let gpus = client
                .appraise(&fake_evidences(), NrasArch::Blackwell, &fake_nonce(), &c)
                .await
                .unwrap_or_else(|e| panic!("{status}: the breaker opened on refusals of one node's evidence: {e}"));
            assert_eq!(gpus.gpus.len(), 2);
            assert_eq!(client.transport().attests(), 4, "{status}");
        }
        for status in [409, 410, 418, 451, 499] {
            let (clocks, _) = fixed_clocks(fake_now());
            let client = NrasClient::new(
                FakeTransport::new(Answer::Fault(Transient::Unexpected(status)), FAKE_JWKS.as_bytes()),
                clocks,
            );
            for round in 0..BREAKER_THRESHOLD {
                let err = client
                    .appraise(&fake_evidences(), NrasArch::Blackwell, &fake_nonce(), &c)
                    .await
                    .expect_err("unexpected");
                assert!(is_nras_unavailable(&err), "{status}, round {round}: read as a verdict: {err}");
            }
            *client.transport().answer.lock().expect("the lock") = Answer::Body(fake_answer("accepted"));
            client
                .appraise(&fake_evidences(), NrasArch::Blackwell, &fake_nonce(), &c)
                .await
                .unwrap_or_else(|e| panic!("{status}: the breaker opened on unexpected answers: {e}"));
            assert_eq!(client.transport().attests(), 4, "{status}");
        }
    }

    /// A transport whose `attest` never answers.
    struct Hanging;

    #[async_trait]
    impl NrasTransport for Hanging {
        async fn attest(&self, _body: &[u8]) -> Result<NrasHttp, Transient> {
            std::future::pending::<Result<NrasHttp, Transient>>().await
        }

        async fn jwks(&self) -> Result<Vec<u8>, Transient> {
            Ok(FAKE_JWKS.as_bytes().to_vec())
        }
    }

    /// The trial of an open breaker dropped before NRAS answers (api-gw's
    /// timeout, the client gone) counts as a fault: the breaker opens again
    /// for [`BREAKER_OPEN`], then lets the next trial through, instead of
    /// refusing every call until verifier-svc restarts.
    #[tokio::test]
    async fn an_abandoned_trial_opens_the_breaker_again_and_never_for_good() {
        let (clocks, offset) = fixed_clocks(fake_now());
        let client = NrasClient::new(Hanging, clocks);
        let c = ctx(AuditClient::accept_all(), false);
        let now = || (client.clocks.mono)();
        for _ in 0..BREAKER_THRESHOLD {
            client.with_breaker(|b| b.failure(now()));
        }
        let mut at = 0;
        for round in 0..2 {
            at += BREAKER_OPEN.as_secs() + 1;
            offset.store(at, Ordering::SeqCst);
            let trial = tokio::time::timeout(
                Duration::from_millis(50),
                client.appraise(&fake_evidences(), NrasArch::Blackwell, &fake_nonce(), &c),
            )
            .await;
            assert!(trial.is_err(), "round {round}: the trial went out, hung and was dropped");
            assert!(!client.with_breaker(|b| b.allow(now())), "round {round}: the abandoned trial counts as a fault");
        }
        offset.store(at + BREAKER_OPEN.as_secs(), Ordering::SeqCst);
        assert!(client.with_breaker(|b| b.allow(now())), "never open for good");
        assert!(!client.with_breaker(|b| b.allow(now())), "one trial at a time");
    }

    /// A transport that answers the fake's accepted answer and its keys
    /// after the delays given, on tokio's clock.
    struct Slow {
        attest_after: Duration,
        jwks_after: Duration,
        attests: std::sync::atomic::AtomicUsize,
    }

    impl Slow {
        fn new(attest_after: Duration, jwks_after: Duration) -> Self {
            Self { attest_after, jwks_after, attests: std::sync::atomic::AtomicUsize::new(0) }
        }
    }

    #[async_trait]
    impl NrasTransport for Slow {
        async fn attest(&self, _body: &[u8]) -> Result<NrasHttp, Transient> {
            self.attests.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(self.attest_after).await;
            Ok(NrasHttp::Answered(fake_answer("accepted")))
        }

        async fn jwks(&self) -> Result<Vec<u8>, Transient> {
            tokio::time::sleep(self.jwks_after).await;
            Ok(FAKE_JWKS.as_bytes().to_vec())
        }
    }

    /// api-gw's whole budget for its call to `/verify`, read out of its
    /// `main.rs`: the client it calls verifier-svc with.
    fn api_gw_verify_budget() -> Duration {
        let main = include_str!("../../api-gw/src/main.rs");
        let marker = "let http_client = occam_shared::http::build_internal_http_client(";
        assert_eq!(main.matches(marker).count(), 1, "api-gw's internal client is built once");
        let rest = &main[main.find(marker).expect("the marker") + marker.len()..];
        let secs: u64 = rest[..rest.find(')').expect("the call closes")].trim().parse().expect("a number of seconds");
        Duration::from_secs(secs)
    }

    /// The route's own bounds fit api-gw's: NRAS slower than api-gw's 10 s,
    /// or its keys slower than their bound, is a fault this client counts
    /// within its budget, answered 503 before api-gw gives up, and three of
    /// them open the breaker, so that a slow NRAS is not called on every
    /// heartbeat (D7) and never makes api-gw answer for a verdict it lost.
    #[tokio::test(start_paused = true)]
    async fn a_slow_nras_is_a_fault_within_the_budget_and_opens_the_breaker() {
        let budget = api_gw_verify_budget();
        assert_eq!(budget, Duration::from_secs(10));
        assert!(
            ROUTE_BUDGET + Duration::from_secs(2) <= budget,
            "route A's {ROUTE_BUDGET:?} leaves less than 2 s of api-gw's {budget:?} to the CPU quote"
        );
        assert_eq!(ROUTE_BUDGET, ATTEST_TIMEOUT + KEYS_LOCK_WAIT + JWKS_TIMEOUT);
        let c = ctx(AuditClient::accept_all(), false);

        let past = budget + Duration::from_secs(1);
        let (clocks, _) = fixed_clocks(fake_now());
        let slow = NrasClient::new(Slow::new(past, Duration::ZERO), clocks);
        for round in 0..BREAKER_THRESHOLD {
            let t0 = tokio::time::Instant::now();
            let err = slow
                .appraise(&fake_evidences(), NrasArch::Blackwell, &fake_nonce(), &c)
                .await
                .expect_err("a slow NRAS");
            assert!(is_nras_unavailable(&err), "round {round}: {err}");
            assert!(t0.elapsed() <= ATTEST_TIMEOUT, "round {round}: {:?} past the attestation's bound", t0.elapsed());
        }
        assert_eq!(slow.transport().attests.load(Ordering::SeqCst), 3);
        let t0 = tokio::time::Instant::now();
        let err = slow.appraise(&fake_evidences(), NrasArch::Blackwell, &fake_nonce(), &c).await.expect_err("open");
        assert!(is_nras_unavailable(&err));
        assert_eq!(t0.elapsed(), Duration::ZERO, "the open breaker waited");
        assert_eq!(slow.transport().attests.load(Ordering::SeqCst), 3, "the open breaker called NRAS");

        let (clocks, _) = fixed_clocks(fake_now());
        let slow_keys = NrasClient::new(Slow::new(Duration::ZERO, past), clocks);
        for round in 0..BREAKER_THRESHOLD {
            let t0 = tokio::time::Instant::now();
            let err = slow_keys
                .appraise(&fake_evidences(), NrasArch::Blackwell, &fake_nonce(), &c)
                .await
                .expect_err("slow keys");
            assert!(is_nras_unavailable(&err), "round {round}: {err}");
            assert!(t0.elapsed() <= ROUTE_BUDGET, "round {round}: {:?} past the route's budget", t0.elapsed());
            assert!(t0.elapsed() >= JWKS_TIMEOUT, "round {round}: the keys' bound not waited");
        }
        slow_keys.appraise(&fake_evidences(), NrasArch::Blackwell, &fake_nonce(), &c).await.expect_err("open");
        assert_eq!(
            slow_keys.transport().attests.load(Ordering::SeqCst),
            3,
            "NRAS called on every heartbeat while its keys time out"
        );

        let (clocks, _) = fixed_clocks(fake_now());
        let in_time = NrasClient::new(Slow::new(ATTEST_TIMEOUT.saturating_sub(Duration::from_millis(1)), Duration::ZERO), clocks);
        let gpus = in_time
            .appraise(&fake_evidences(), NrasArch::Blackwell, &fake_nonce(), &c)
            .await
            .expect("an answer within the bound is read");
        assert_eq!(gpus.gpus.len(), 2);
    }

    /// One attestation fetching NRAS's keys holds them; another waits for
    /// them at most [`KEYS_LOCK_WAIT`], then answers 503. That wait is no
    /// fault of NRAS: the breaker neither counts it nor forgets the faults
    /// counted before it (the holder counts its own fetch).
    #[tokio::test(start_paused = true)]
    async fn a_wait_for_the_keys_is_bounded_and_no_fault_of_nras() {
        let c = ctx(AuditClient::accept_all(), false);
        let (clocks, _) = fixed_clocks(fake_now());
        let client = NrasClient::new(Slow::new(Duration::ZERO, JWKS_TIMEOUT.saturating_sub(Duration::from_millis(100))), clocks);
        let (evidences, nonce) = (fake_evidences(), fake_nonce());
        let fetching = client.appraise(&evidences, NrasArch::Blackwell, &nonce, &c);
        let waiting = async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let t0 = tokio::time::Instant::now();
            let got = client.appraise(&evidences, NrasArch::Blackwell, &nonce, &c).await;
            (got, t0.elapsed(), client.with_breaker(|b| b.failures))
        };
        let (fetched, (waited, elapsed, failures)) = tokio::join!(fetching, waiting);
        assert_eq!(fetched.expect("the holder's keys arrive within their bound").gpus.len(), 2);
        let err = waited.expect_err("the keys held past the wait");
        assert!(is_nras_unavailable(&err), "{err}");
        assert!(
            elapsed >= KEYS_LOCK_WAIT && elapsed < KEYS_LOCK_WAIT + Duration::from_millis(50),
            "{elapsed:?}: the wait for the keys is not KEYS_LOCK_WAIT"
        );
        assert_eq!(failures, 0, "a wait for another attestation's fetch counted as NRAS's fault");

        let (clocks, _) = fixed_clocks(fake_now());
        let failing = NrasClient::new(Slow::new(Duration::ZERO, JWKS_TIMEOUT + Duration::from_secs(1)), clocks);
        for round in 0..BREAKER_THRESHOLD - 1 {
            let err = failing
                .appraise(&fake_evidences(), NrasArch::Blackwell, &fake_nonce(), &c)
                .await
                .expect_err("keys past their bound");
            assert!(is_nras_unavailable(&err), "round {round}: {err}");
        }
        let fetching = failing.appraise(&evidences, NrasArch::Blackwell, &nonce, &c);
        let waiting = async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            failing.appraise(&evidences, NrasArch::Blackwell, &nonce, &c).await
        };
        let (fetched, waited) = tokio::join!(fetching, waiting);
        assert!(is_nras_unavailable(&fetched.expect_err("the holder's keys time out")));
        assert!(is_nras_unavailable(&waited.expect_err("the waiter's wait ends")));
        assert!(
            !failing.with_breaker(|b| b.allow((failing.clocks.mono)())),
            "the wait reset the faults NRAS's keys had made"
        );
    }

    /// Calls dropped before their outcome was known (api-gw's timeout, the
    /// caller gone) count as faults while the breaker is closed too: three
    /// open it.
    #[tokio::test]
    async fn every_abandoned_call_counts_and_three_open_the_breaker() {
        let (clocks, _) = fixed_clocks(fake_now());
        let client = NrasClient::new(Hanging, clocks);
        let c = ctx(AuditClient::accept_all(), false);
        let now = || (client.clocks.mono)();
        for round in 0..BREAKER_THRESHOLD {
            assert!(client.with_breaker(|b| b.allow(now())), "round {round}: open too early");
            let dropped = tokio::time::timeout(
                Duration::from_millis(50),
                client.appraise(&fake_evidences(), NrasArch::Blackwell, &fake_nonce(), &c),
            )
            .await;
            assert!(dropped.is_err(), "round {round}: the call went out, hung and was dropped");
        }
        assert!(!client.with_breaker(|b| b.allow(now())), "three abandoned calls left the breaker closed");
    }

    /// An unknown `kid` makes the client fetch the keys once more, then
    /// refuses; within [`JWKS_REFETCH_MIN`] of a fetch it does not fetch.
    #[tokio::test]
    async fn an_unknown_kid_is_fetched_again_once_then_refused() {
        let (clocks, offset) = fixed_clocks(fake_now());
        let empty = br#"{"keys":[]}"#;
        let client = NrasClient::new(FakeTransport::new(Answer::Body(fake_answer("accepted")), empty), clocks);
        let c = ctx(AuditClient::accept_all(), false);
        let refusal = |e: &AttestationError| match e {
            AttestationError::QuoteVerificationFailed { reason, .. } => reason.clone(),
            other => panic!("{other}"),
        };
        let err = client.appraise(&fake_evidences(), NrasArch::Blackwell, &fake_nonce(), &c).await.expect_err("unknown");
        assert_eq!(refusal(&err), NrasRefusal::KeyUnknown(Token::Overall).to_string());
        assert_eq!(client.transport().jwks_fetches(), 1, "the first fetch");
        offset.store(5, Ordering::SeqCst);
        client.appraise(&fake_evidences(), NrasArch::Blackwell, &fake_nonce(), &c).await.expect_err("unknown");
        assert_eq!(client.transport().jwks_fetches(), 1, "fetched again within the minimum interval");
        offset.store(30, Ordering::SeqCst);
        client.appraise(&fake_evidences(), NrasArch::Blackwell, &fake_nonce(), &c).await.expect_err("unknown");
        assert_eq!(client.transport().jwks_fetches(), 2, "not fetched again once on an unknown kid");
        // NRAS now publishes the key: the next unknown kid past the interval
        // fetches it and the answer verifies.
        *client.transport().jwks.lock().expect("the lock") = Ok(FAKE_JWKS.as_bytes().to_vec());
        offset.store(60, Ordering::SeqCst);
        let gpus = client.appraise(&fake_evidences(), NrasArch::Blackwell, &fake_nonce(), &c).await.expect("accepted");
        assert_eq!(gpus.gpus.len(), 2);
        assert_eq!(client.transport().jwks_fetches(), 3);
        client.appraise(&fake_evidences(), NrasArch::Blackwell, &fake_nonce(), &c).await.expect("accepted");
        assert_eq!(client.transport().jwks_fetches(), 3, "a known kid fetches nothing");
    }

    /// Air-gap mode: the HTTPS transport refuses both calls before any
    /// request (nothing listens, nothing is resolved).
    #[tokio::test]
    async fn air_gap_calls_nothing() {
        let transport = HttpNrasTransport::new(Arc::new(AtomicBool::new(true)), None).expect("a client");
        assert_eq!(transport.attest(b"{}").await, Err(Transient::AirGap));
        assert_eq!(transport.jwks().await, Err(Transient::AirGap));
    }

    /// The collateral entry is required before NRAS's answer is used: with
    /// audit-svc refusing and a tenant context, the verification fails as
    /// an audit outage, never with a verdict; without a tenant context no
    /// entry is required.
    #[tokio::test]
    async fn the_collateral_entry_comes_before_the_answer_is_used() {
        let (clocks, _) = fixed_clocks(fake_now());
        let client = NrasClient::new(FakeTransport::new(Answer::Body(fake_answer("accepted")), FAKE_JWKS.as_bytes()), clocks);
        let err = client
            .appraise(&fake_evidences(), NrasArch::Blackwell, &fake_nonce(), &ctx(AuditClient::refuse_all(), true))
            .await
            .expect_err("no entry, no verdict");
        assert!(crate::is_audit_unavailable(&err), "{err}");
        assert_eq!(client.transport().jwks_fetches(), 0, "the keys were fetched before the entry");
        let gpus = client
            .appraise(&fake_evidences(), NrasArch::Blackwell, &fake_nonce(), &ctx(AuditClient::refuse_all(), false))
            .await
            .expect("no tenant context, no entry required");
        assert_eq!(gpus.gpus.len(), 2);
    }

    /// NRAS-DETAILS: what NRAS said of each GPU it could not verify is read
    /// from verified tokens only, one per GPU that carries it, in the order
    /// sent: the capture's eight 5009s with their RIM id, the fake's one on
    /// GPU 1; none from an answer whose signature or nonce does not verify,
    /// and none from an answer without the claim.
    #[test]
    fn nras_error_details_are_read_per_gpu_from_verified_tokens_only() {
        let (verdict, details) = verify_answer_detailed(
            CAPTURE_RAW.as_bytes(),
            &capture_keys(),
            &capture_nonce(),
            &EIGHT,
            NrasArch::Hopper,
            CAPTURE_NOW,
        );
        assert!(verdict.is_err());
        assert_eq!(details.len(), 8);
        for (position, d) in details.iter().enumerate() {
            assert_eq!(d.position, position);
            assert_eq!(usize::from(d.index), position);
            assert_eq!(d.code, Some(5009));
            assert_eq!(d.http_status.as_deref(), Some("404 NOT_FOUND"));
            assert_eq!(d.message.as_deref(), Some("RIM_BUNDLE_NOT_FOUND"));
            assert_eq!(
                d.description.as_deref(),
                Some("RIM Bundle NV_GPU_DRIVER_GH100_590.12 Not Found in RIM Service, please contact administrator.")
            );
        }
        let keys = fake_keys();
        let fake_detailed = |raw: &[u8], indices: &[u8]| {
            verify_answer_detailed(raw, &keys, &fake_nonce(), indices, NrasArch::Blackwell, fake_now())
        };
        let (_, one) = fake_detailed(&fake_answer("driver_rim_not_published_vbios_null"), &[3, 5]);
        assert_eq!(one.len(), 1, "{one:?}");
        assert_eq!((one[0].position, one[0].index), (1, 5));
        assert_eq!(
            one[0].to_string(),
            "GPU 1 (index 5): code 5009 http 404 NOT_FOUND RIM_BUNDLE_NOT_FOUND: \
             RIM Bundle NV_GPU_DRIVER_GB100_580.95.05 Not Found in RIM Service, please contact administrator."
        );
        let (accepted, none) = fake_detailed(&fake_answer("accepted"), &TWO);
        assert!(accepted.is_ok());
        { let left = &none; assert!(left.is_empty(), "not empty: {left:?}"); }
        let forged = with_token(&fake_answer("driver_rim_not_published_vbios_null"), Token::Gpu(1), flip_signature);
        assert!(fake_detailed(&forged, &TWO).1.is_empty(), "a token that does not verify gives no detail");
        let (_, replayed) = verify_answer_detailed(
            &fake_answer("driver_rim_not_published_vbios_null"),
            &keys,
            &"0".repeat(64),
            &TWO,
            NrasArch::Blackwell,
            fake_now(),
        );
        assert!(replayed.is_empty(), "an answer to another nonce gives no detail");
    }

    /// NRAS-DETAILS: each text is cut at [`ERROR_DETAIL_MAX_CHARS`]
    /// characters (`...` added only when cut), its control characters made
    /// spaces so that a detail stays on one log line; a field absent or not
    /// a string is `-`; no detail at all is `none`.
    #[test]
    fn an_nras_error_detail_is_bounded_and_on_one_line() {
        let long = "x".repeat(ERROR_DETAIL_MAX_CHARS + 60);
        let cut = bounded_detail(Some(&Value::String(long))).expect("a text");
        assert_eq!(cut, format!("{}...", "x".repeat(ERROR_DETAIL_MAX_CHARS)));
        let exact = "é".repeat(ERROR_DETAIL_MAX_CHARS);
        assert_eq!(bounded_detail(Some(&Value::String(exact.clone()))).as_deref(), Some(exact.as_str()));
        assert_eq!(bounded_detail(Some(&Value::String("a\nb\tc\rd".to_owned()))).as_deref(), Some("a b c d"));
        assert_eq!(bounded_detail(Some(&serde_json::json!(5009))), None);
        assert_eq!(bounded_detail(None), None);
        let bare = NrasErrorDetails {
            position: 0,
            index: 2,
            code: None,
            http_status: None,
            message: None,
            description: None,
        };
        assert_eq!(bare.to_string(), "GPU 0 (index 2): code - http - -: -");
        assert_eq!(error_details_line(&[]), "none");
        assert_eq!(
            error_details_line(&[bare.clone(), NrasErrorDetails { position: 1, ..bare }]),
            "GPU 0 (index 2): code - http - -: -; GPU 1 (index 2): code - http - -: -"
        );
    }

    /// The log lines of this thread, captured in memory.
    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("the capture").extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// NRAS-DETAILS: route A's refusal logs NRAS's error details in its
    /// WARN line, per GPU, while the refusal's sentence (the `fail_reason`
    /// api-gw records) names none of NRAS's strings and keeps its code.
    #[tokio::test]
    async fn the_refusal_logs_nras_error_details_and_its_sentence_names_none() {
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let (clocks, _) = fixed_clocks(fake_now());
        let client = NrasClient::new(
            FakeTransport::new(Answer::Body(fake_answer("driver_rim_not_published_vbios_null")), FAKE_JWKS.as_bytes()),
            clocks,
        );
        let err = client
            .appraise(&fake_evidences(), NrasArch::Blackwell, &fake_nonce(), &ctx(AuditClient::accept_all(), true))
            .await
            .expect_err("GPU 1's driver RIM is not published");
        let log = String::from_utf8_lossy(&captured.0.lock().expect("the capture")).into_owned();
        let line = log
            .lines()
            .find(|l| l.contains("NRAS: the GPU evidence is refused"))
            .unwrap_or_else(|| panic!("no refusal line in {log}"));
        assert!(line.contains(" WARN "), "{line}");
        assert!(
            line.contains(
                "nras_error_details=GPU 1 (index 1): code 5009 http 404 NOT_FOUND RIM_BUNDLE_NOT_FOUND: \
                 RIM Bundle NV_GPU_DRIVER_GB100_580.95.05 Not Found in RIM Service"
            ),
            "{line}"
        );
        assert!(!line.contains("GPU 0 (index"), "GPU 0 carried no detail: {line}");
        let AttestationError::QuoteVerificationFailed { reason, .. } = err else {
            panic!("a refusal: {err}")
        };
        assert!(!reason.contains("NV_GPU") && !reason.contains("RIM_BUNDLE"), "{reason}");
        assert_eq!(classify(&reason), FailCode::GpuTcbUnknown, "{reason}");
    }

    /// The service key: blank is absent, `Debug` never prints it, and it is
    /// sent only as `Authorization: Bearer` (the request built, not sent).
    #[test]
    fn the_service_key_is_sent_only_as_bearer_and_never_debugged() {
        let flag = Arc::new(AtomicBool::new(false));
        let keyed = HttpNrasTransport::new(Arc::clone(&flag), Some("s3cr3t-key".to_owned())).expect("a client");
        let printed = format!("{keyed:?}");
        assert!(printed.contains("<configured>") && !printed.contains("s3cr3t"), "{printed}");
        let request = keyed.attest_request(b"{}").expect("a request");
        assert_eq!(request.url().as_str(), NRAS_ATTEST_URL);
        let auth = request.headers().get(reqwest::header::AUTHORIZATION).expect("a key sent");
        assert_eq!(auth.to_str().expect("ASCII"), "Bearer s3cr3t-key");
        for (name, value) in request.headers() {
            if name != reqwest::header::AUTHORIZATION {
                assert!(!value.to_str().unwrap_or_default().contains("s3cr3t"), "{name}");
            }
        }
        assert!(!String::from_utf8_lossy(request.body().and_then(reqwest::Body::as_bytes).unwrap_or_default())
            .contains("s3cr3t"));
        let bare = HttpNrasTransport::new(flag, None).expect("a client");
        assert!(format!("{bare:?}").contains("<unset>"));
        assert!(bare.attest_request(b"{}").expect("a request").headers().get(reqwest::header::AUTHORIZATION).is_none());
    }

    /// B300-17: the value the Secret gives is trimmed (a file ending in a
    /// newline), blank is absent, and anything but RFC 6750's `b64token`
    /// stops the service at its start with a message that names the
    /// variable and never carries the value.
    #[test]
    fn b300_17_the_service_key_is_trimmed_checked_and_never_echoed() {
        let some = |v: &str| service_key_of(Some(v.to_owned())).expect("accepted");
        assert_eq!(service_key_of(None).expect("absent"), None);
        assert_eq!(some(""), None);
        assert_eq!(some(" \n\t"), None);
        assert_eq!(some("nvapi-AbC_09.~+/x==\n"), Some("nvapi-AbC_09.~+/x==".to_owned()));
        assert_eq!(some("  k3y  "), Some("k3y".to_owned()));
        for bad in ["s3cr3t key", "s3cr3t\r\nX-Injected: 1", "s3cr3t\"", "==", "s3cr3t=x", "s3cr3t\u{e9}", "s3cr3t:x"] {
            let err = service_key_of(Some(bad.to_owned())).expect_err(bad).to_string();
            assert!(err.contains("OCCAM_NRAS_SERVICE_KEY"), "{err}");
            assert!(!err.contains("s3cr3t"), "the value leaked: {err}");
        }
        let flag = Arc::new(AtomicBool::new(false));
        let keyed = HttpNrasTransport::new(flag, some("nvapi-AbC_09.~+/x==\n")).expect("a client");
        let request = keyed.attest_request(b"{}").expect("a request");
        assert_eq!(
            request.headers().get(reqwest::header::AUTHORIZATION).expect("a key sent").to_str().expect("ASCII"),
            "Bearer nvapi-AbC_09.~+/x=="
        );
    }

    /// B300-17: the key leaves the transport only as the bearer header. In
    /// this module's production code `self.service_key` is read on three
    /// lines (whether it is set, for `Debug` and `has_service_key`, and the
    /// header), the header line follows its binding, and no other source of
    /// verifier-svc reads the variable or the value: no log line, no audit
    /// detail, no answer can carry it.
    #[test]
    fn b300_17_the_service_key_leaves_the_transport_only_as_bearer() {
        // A checkout with CRLF line ends (core.autocrlf) reads the same.
        let src = include_str!("nras.rs").replace("\r\n", "\n");
        let production = &src[..src.find("#[cfg(test)]\nmod tests {").expect("the test module")];
        let reads: Vec<&str> =
            production.lines().map(str::trim).filter(|l| l.contains("self.service_key")).collect();
        assert_eq!(
            reads,
            [
                r#".field("service_key", &if self.service_key.is_some() { "<configured>" } else { "<unset>" })"#,
                "self.service_key.is_some()",
                "if let Some(key) = &self.service_key {",
            ],
            "a new read of the key"
        );
        let lines: Vec<&str> = production.lines().map(str::trim).collect();
        let at = lines.iter().position(|l| *l == "if let Some(key) = &self.service_key {").expect("the binding");
        assert_eq!(lines[at + 1], "builder = builder.bearer_auth(key);");
        assert_eq!(lines[at + 2], "}");
        assert_eq!(production.matches("bearer_auth(").count(), 1, "one bearer header");
        assert_eq!(production.matches("std::env::var(\"OCCAM_NRAS_SERVICE_KEY\")").count(), 1);
        let main = include_str!("main.rs").replace("\r\n", "\n");
        assert_eq!(main.matches("nras_service_key_from_env").count(), 1, "read once, into the transport");
        assert_eq!(
            main.lines().filter(|l| l.contains("service_key = ")).collect::<Vec<_>>(),
            [r#"        service_key = if nras_transport.has_service_key() { "configured" } else { "unset" },"#],
            "the start's log line says whether, never what"
        );
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        for entry in std::fs::read_dir(&dir).expect("src") {
            let path = entry.expect("an entry").path();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_owned();
            if name == "nras.rs" || name == "main.rs" || path.extension().is_none_or(|e| e != "rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("a source");
            assert!(
                !text.contains("OCCAM_NRAS_SERVICE_KEY") && !text.contains("service_key"),
                "{name} reads the NRAS service key"
            );
        }
    }

    /// P-1 (audit of 2026-10-28): two GPU tokens carrying one `ueid` are one
    /// device presented twice, refused under `gpu_tcb`'s vocabulary once
    /// every GPU's claims verify; a token without `ueid`, or with one that
    /// is not a string, is refused for that claim. The fake's tokens are
    /// verified first, then their payloads changed, as no signature could.
    #[test]
    fn p1_one_device_presented_twice_is_refused_on_its_ueid() {
        let tokens = || {
            verify_signatures(&fake_answer("accepted"), &fake_keys(), 2, fake_now()).expect("the fake verifies")
        };
        let accepted = tokens();
        assert_ne!(accepted.gpus[0].get("ueid"), accepted.gpus[1].get("ueid"), "the fake's two GPUs differ");
        appraise_claims(&accepted, &TWO, NrasArch::Blackwell).expect("two devices, accepted");

        let mut repeated = tokens();
        let first = repeated.gpus[0]["ueid"].clone();
        repeated.gpus[1].insert("ueid".to_owned(), first);
        let refused = match appraise_claims(&repeated, &TWO, NrasArch::Blackwell) {
            Err(NrasOutcome::Gpu(refused)) => refused,
            other => panic!("not a GPU refusal: {other:?}"),
        };
        assert_eq!(refused, Refused::DeviceRepeated { index: 1, first: 0 });
        assert_eq!(classify(&refused.to_string()), FailCode::GpuEvidenceUnverified);

        for (what, value) in [("absent", None), ("a number", Some(Value::from(7))), ("empty", Some(Value::from("")))] {
            let mut t = tokens();
            match value {
                None => {
                    t.gpus[1].remove("ueid");
                }
                Some(v) => {
                    t.gpus[1].insert("ueid".to_owned(), v);
                }
            }
            let got = appraise_claims(&t, &TWO, NrasArch::Blackwell);
            assert!(matches!(got, Err(NrasOutcome::Route(_))), "{what}: {got:?}");
        }
    }

    /// NRAS's answer captured by `tools/capture-gpu-vector.sh` on a GPU host
    /// (phase 1), in `verifier-svc/tests/fixtures/nvidia/live/`: verified
    /// at its manifest's `verify_at` against its own JWKS snapshot, every
    /// route check required to hold, its GPU verdict printed. Run with
    /// `-- --ignored nras_live_vector` once a vector is committed.
    #[test]
    #[ignore = "needs a vector captured on a GPU host by tools/capture-gpu-vector.sh (phase 1)"]
    fn nras_live_vector() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nvidia/live");
        assert!(dir.is_dir(), "no live vector captured yet (phase 1): {}", dir.display());
        let read = |name: &str| std::fs::read(dir.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
        let manifest: Value = serde_json::from_slice(&read("manifest.json")).expect("the manifest");
        let request: Value = serde_json::from_slice(&read("request.json")).expect("the request");
        let at = chrono::DateTime::parse_from_rfc3339(manifest["verify_at"].as_str().expect("verify_at"))
            .expect("a time")
            .timestamp();
        let n = request["evidence_list"].as_array().expect("evidence_list").len();
        let arch = if request["arch"] == "HOPPER" { NrasArch::Hopper } else { NrasArch::Blackwell };
        let indices: Vec<u8> = (0..n).map(|i| u8::try_from(i).expect("at most 16")).collect();
        let keys = parse_jwks(&read("jwks.json")).expect("a JWKS");
        let nonce = request["nonce"].as_str().expect("nonce");
        let tokens = verify_signatures(&read("response.raw"), &keys, n, at).expect("the signatures verify");
        check_claims(&tokens, nonce, at).expect("every route check holds");
        let verdict = appraise_claims(&tokens, &indices, arch);
        println!("{} ({CAPTURE_DIR} is the 2026-10-12 one): {verdict:?}", dir.display());
    }
}
