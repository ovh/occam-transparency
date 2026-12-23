//! Agent attestation submission endpoint.
//!
//! ```text
//! POST /v1/attest - submit a TEE quote for verification and recording
//! ```
//!
//! Called by the agent after enrollment (and periodically thereafter).
//! No bearer-token authentication required - the enclave_id in the body
//! acts as the agent identity.  The CP verifies the quote via verifier-svc,
//! stores an audit entry, then writes an `attestation_records` row and
//! updates `enclaves.status`. No entry, no record and no result (503,
//! `OCCAM_ERR_016`) since 2026-09-28. That entry is the attestation's only
//! one since 2026-10-09 (S-AUDDUP): verifier-svc stored its own outcome
//! entry beside it until then. An attestation whose deciding policy is
//! retired is recorded `fail` and answered `403 OCCAM_ERR_017`, which the
//! agent exits 77 on (2026-10-05, A-017; `attestation_answer`).
//!
//! GPU evidence (B300-05, 2026-10-13): a request may carry
//! `co_attestation`, checked by `occam_shared::gpu_evidence` before the
//! server nonce is spent (`checked_gpu_evidence`: 400 `OCCAM_ERR_014`,
//! nothing recorded, nothing audited), then bound: the quote must commit to
//! the evidence through `gpu_binding::attest_user_data_with_gpu`
//! (`expected_binding`). The steps, in order: the identity, the Relying
//! Party nonce, the declared binding (S-NONCEROW, `declared_binding`), the
//! GPU evidence, the server nonce spent, the key, the binding, the enclave,
//! then the verifier unless decided before it
//! (`decided_before_the_verifier`). Only the two composite types admit
//! evidence, and since B300-13 (2026-10-14) verifier-svc verifies it: the
//! CPU quote, then the GPUs by NVIDIA's NRAS (route A), whose refusal's
//! sentence it answers (`gpu_refusal`) and this route records. A composite
//! attestation without evidence goes to the verifier, which verifies its CPU
//! quote alone: its result is a CPU-only one, `gpu_claims` null and EAT
//! profile v2 (B300-10, the user's decision of 2026-10-14, AI-EVD-06; from
//! B300-13 that morning it was recorded refused before the verifier,
//! `gpu_evidence_missing`). NRAS unavailable is a 503 with nothing recorded
//! (`verifier_unavailable`).
//!
//! The result of a composite attestation (lot B300-09, 2026-10-14) names EAT
//! profile v3 and carries `gpu_claims`, one per GPU, built by
//! `jwt::into_composite` from the verifier's `gpu` answer, which
//! `composite_part` first holds to the evidence sent; `cpu_claims.tee` is the
//! CPU type the quote was verified as (C-03). A CPU result is built as before,
//! v2 and `gpu_claims` `null`. The attestation's audit entry names the number
//! of GPUs and the verdict's source (`attestation_audit_details_gpu`).
//!
//! The policy judges those same GPUs (lot B300-13b, 2026-10-20): the handler
//! holds the verifier's `gpu` answer to the evidence sent once, with
//! `composite_part`, before step 2b, and hands what it holds both to the
//! policy evaluation (`PolicyEvaluationRequest::gpus`, built by
//! `evaluation_request_with_gpus`) and to the result. Until that lot the
//! evaluation carried no GPU, so a policy's GPU part judged none.

use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::post;
use axum::{Json, Router};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use occam_shared::audit_client::AuditEntry;
use occam_shared::fail_code::FailCode;
use occam_shared::gpu_appraisal::{GpuAppraisal, GpuVerdictSource};
use occam_shared::types::{
    ActorType, AuditAction, PolicyEvaluationRequest, PolicyResult, SignedPolicyClaim,
    SignedPolicyMode, SignedPolicyOutcome, TcbStatus, TeeType,
};
use occam_shared::OccamErrorCode;

use crate::jwt::{build_claims_template, emit_result, into_composite};
use crate::middleware::auth::{ActorKind, AuthIdentity};
use crate::AppState;

use super::error_response;

/// Lifetime of an Attestation Result, in seconds, when no policy decided.
///
/// This is the revocation window: until a JTI blacklist exists, a relying
/// party that caches a result trusts it until it expires and nothing can tell
/// it otherwise. Size it as if it were the only control, because it is.
///
/// Until 2026-09-24 this was the lifetime of **every** result, and a policy's
/// `attestation_ttl_secs` - which the API accepts, stores, validates and the
/// tenant signs - reached nothing. It is now the fallback of
/// [`result_ttl_secs`]: `occam_shared::policy_rules::DEFAULT_ATTESTATION_TTL_SECS`,
/// which the discovery document and the EAT profile publish as
/// `result_lifetime.default_secs` (2026-10-06; until then this was a literal
/// here and another in the profile).
const ATTESTATION_TTL_SECS: u32 = occam_shared::policy_rules::DEFAULT_ATTESTATION_TTL_SECS;

/// The lifetime of a result, from the governing policy's
/// `attestation_ttl_secs` when a policy decided.
///
/// `None` - no policy decided, or its value could not be read - gives
/// [`ATTESTATION_TTL_SECS`]. A value outside
/// `occam_shared::policy_rules::ATTESTATION_TTL_SECS` - a minute to a day, the
/// range a policy write is held to, and `result_lifetime`'s `min_secs` and
/// `max_secs` in the published documents - is clamped into it, a zero or
/// negative one (which the column type allows and the API does not) included.
/// A minute, because below it a result expires before a Relying Party on a
/// slow link has fetched the JWKS to check it; a day, because a longer
/// revocation window is no window, and a row stored before 2026-09-28 asking
/// for more gets a day rather than a refusal of an attestation that passed.
/// This is the one place the choice is made: the JWT's `exp` and
/// `AttestResponse.ttl_secs` both come from its answer.
#[must_use]
pub fn result_ttl_secs(policy_ttl: Option<i32>) -> u32 {
    let bounds = occam_shared::policy_rules::ATTESTATION_TTL_SECS;
    policy_ttl.map_or(ATTESTATION_TTL_SECS, |t| {
        u32::try_from(t)
            .unwrap_or(0)
            .clamp(*bounds.start(), *bounds.end())
    })
}

/// The lifetime a signed decision was issued under, in the form
/// [`result_ttl_secs`] takes (S-EVALROW2, 2026-12-12): the deciding policy's
/// `attestation_ttl_secs` as the tenant signed it, which policy-engine read
/// from the verified policy and carried in
/// `SignedPolicyOutcome::attestation_ttl_secs`. `None` when the answer
/// carried none. A value no `i32` holds is a value above a day, and
/// [`result_ttl_secs`] clamps it to a day as it clamps a row's.
#[must_use]
#[allow(clippy::single_option_map, reason = "the handler's arm and its tests name the Option, the absence being the old answer")]
fn signed_policy_ttl(signed_ttl: Option<u32>) -> Option<i32> {
    signed_ttl.map(|t| i32::try_from(t).unwrap_or(i32::MAX))
}

/// `policies.attestation_ttl_secs` of the policy that decided, if one did.
///
/// Scoped to the tenant, like every other read on this path. `Ok(None)`
/// when no policy decided (the nil id) or the row is gone: the fallback
/// lifetime. A read that FAILS is an `Err`, which the handler answers 503
/// (`rest::read_unavailable`, `OCCAM_ERR_012`), nothing issued (Fable audit
/// of 2026-11-01): until then it was logged and answered `None`, so a policy
/// that asked for a minute got a result living the default hour, its
/// shorter revocation window silently lost.
///
/// The unsigned path's read. A signed decision does not come here
/// (S-EVALROW2, the core security audit of 2026-12-12): its lifetime is the
/// one the tenant signed, which policy-engine reads from the verified policy
/// and carries in `SignedPolicyOutcome::attestation_ttl_secs`
/// ([`signed_policy_ttl`]). Until then the signed path read this row again
/// after the set was verified, and a database that answered this statement
/// otherwise than the signed-set loader's (a view keyed on the statement, a
/// row rewritten between the two reads) gave the result a lifetime the
/// tenant never signed, up to a day. Only an answer without the field (a
/// policy-engine older than that fix, during a roll-out) still reads the row.
async fn governing_policy_ttl(state: &AppState, tenant_id: Uuid, policy_id: Uuid) -> Result<Option<i32>, sqlx::Error> {
    if policy_id.is_nil() {
        return Ok(None);
    }
    sqlx::query_scalar::<_, i32>(
        "SELECT attestation_ttl_secs FROM policies WHERE id = $1 AND tenant_id = $2",
    )
    .bind(policy_id)
    .bind(tenant_id)
    .fetch_optional(&state.db)
    .await
}

// ═══════════════════════════════════════════════════════════════════════════
// Public types
// ═══════════════════════════════════════════════════════════════════════════

/// Request body sent by the agent when submitting a quote for attestation.
#[derive(Debug, Deserialize)]
pub struct AttestRequest {
    /// Enclave identifier (returned during enrollment).
    pub enclave_id: Uuid,
    /// Raw TEE quote bytes.
    pub quote: Vec<u8>,
    /// TEE type that produced the quote.
    pub tee_type: TeeType,
    /// The nonce this service issued, from `POST /v1/nonce`.
    ///
    /// SECURITY: **required.** The periodic quote used to put the enclave id
    /// in `user_data` and nothing else, so every cycle produced identical
    /// bytes - and a quote is not a secret. Captured once, it could be
    /// resubmitted to obtain a fresh Attestation Result, which made a result
    /// mean "this enclave was healthy at some point" rather than "is healthy
    /// now".
    ///
    /// Optional-but-checked-when-present would be worth nothing: an attacker
    /// replaying a quote simply omits the field. So a request without it is
    /// refused, and the field is not `Option`.
    pub server_nonce: String,

    /// Optional user-data embedded in the quote (e.g. SHA256 of the CSR).
    ///
    /// **Not what the quote is verified against.** The binding the verifier
    /// checks is computed from `server_nonce` and `enclave_id`, so a caller
    /// cannot choose what is compared - the same mistake the enrolment path
    /// made until 2026-09-07, where the control plane verified the quote with
    /// an empty `user_data` and threw the agent's binding away. Kept for the
    /// audit record and for callers that still send it.
    #[serde(default)]
    pub user_data: Vec<u8>,
    /// Nonce supplied by the relying party, echoed into the result's `nonce`
    /// and `eat_nonce` claims. Without one, a result stays replayable until it
    /// expires.
    ///
    /// Bounded since 2026-10-06 (`occam_shared::relying_party_nonce`): 11 to
    /// 86 characters of base64url without padding, the canonical encoding of
    /// 8 to 64 bytes. Any other is refused 400 before the server nonce is
    /// spent (`relying_party_nonce_refusal`); until then any string was
    /// signed into the result as sent.
    #[serde(default)]
    pub nonce: Option<String>,
    /// The binding the quote commits to (S-NONCEROW, the user's decision of
    /// 2026-12-13): absent or 1, binding v1, `SHA256(server_nonce ‖
    /// enclave_id)`, which leaves `nonce` out of what the hardware signs; 2,
    /// binding v2 (`occam_shared::attest_binding::with_relying_party_nonce`),
    /// which commits the quote to `nonce` too. Sent 2 by an agent that relays
    /// a Relying Party nonce, absent otherwise. Judged before the server nonce
    /// is spent ([`declared_binding`]): v2 without `nonce`, an unknown value,
    /// and v1 with `nonce` under `OCCAM_UNBOUND_RP_NONCE=refuse` are refused
    /// 400. Only a v2 result says `eat_nonce_bound`.
    #[serde(default)]
    pub binding_version: Option<u8>,
    /// The enclave's encryption public key, uncompressed SEC1 P-256,
    /// base64url - the key it generated at enrolment.
    ///
    /// When present, the quote must commit to it
    /// (`attest_binding::attest_user_data_with_key`), and the result names it
    /// in `enclave_encryption_key`, so a share releaser can wrap to a key the
    /// operator cannot substitute. Optional so that an agent built before
    /// 2026-09-24 still attests, under the zero tail it always sent, and gets
    /// a result that names no key.
    ///
    /// Since 2026-09-28 it must also be the key the enclave registered at
    /// enrolment (`enclaves.encryption_pubkey`): any other is refused 400
    /// before the quote is verified (`committed_key_agrees`).
    #[serde(default)]
    pub encryption_pubkey: Option<String>,
    /// The enclave's X-Wing public key (1216 bytes, base64url), sent beside
    /// `encryption_pubkey` by an agent that registered one (2026-10-24, lot
    /// PQ-2). The quote then commits to both
    /// (`attest_binding::committed_keys`), it must be the X-Wing key the
    /// enclave registered at enrolment (`enclaves.encryption_pubkey_xwing`),
    /// and the result names it in `enclave_encryption_key_xwing`, which a
    /// share releaser wraps to with `secret_wrap` v2. Refused without
    /// `encryption_pubkey`.
    #[serde(default)]
    pub encryption_pubkey_xwing: Option<String>,
    /// The enclave's MLKEM1024-P384 public key (1665 bytes, base64url), sent
    /// beside `encryption_pubkey` by an agent that registered one
    /// (2026-12-02, lot PQ-4-KEM). The quote then commits to every key
    /// (`attest_binding::committed_keys`, set v2), it must be the key the
    /// enclave registered at enrolment (`enclaves.encryption_pubkey_mlkem1024p384`),
    /// and the result names it in `enclave_encryption_key_mlkem1024p384`,
    /// which a share releaser wraps to with `secret_wrap` v3. Refused without
    /// `encryption_pubkey`.
    #[serde(default)]
    pub encryption_pubkey_mlkem1024p384: Option<String>,
    /// The evidence of the enclave's GPUs (B300-05, AI-EVD-04), absent for a
    /// CPU agent.
    ///
    /// Checked before the server nonce is spent (`checked_gpu_evidence`,
    /// `occam_shared::gpu_evidence::check`): refused under a type that is not
    /// one of the two composites, without `encryption_pubkey` (D13), and
    /// outside the bounds of D12; a refusal is a 400 `OCCAM_ERR_014`. With
    /// evidence, the tail of the quote's binding changes
    /// (`expected_binding`). Until B300-05 a request carrying this key was
    /// read as if it did not (serde dropped it). Sent to verifier-svc since
    /// B300-13 (`verify_body`), which has NRAS verify it; a composite
    /// attestation without it is a CPU-only one since B300-10 (AI-EVD-06).
    #[serde(default)]
    pub co_attestation: Option<occam_shared::gpu_evidence::CoAttestation>,
}

/// The encryption key a request says its quote commits to, checked as a
/// point before anything is compared against it.
///
/// `Ok(None)` when the request names none. A key that does not decode, or is
/// not an uncompressed P-256 point, is an error rather than a silent fallback
/// to the unkeyed binding: that fallback would let a caller strip the key and
/// still attest, and a result naming no key is exactly what the releaser
/// must refuse.
fn requested_encryption_key(req: &AttestRequest) -> Result<Option<Vec<u8>>, &'static str> {
    let Some(b64) = req.encryption_pubkey.as_deref() else {
        return Ok(None);
    };
    let raw = occam_shared::crypto::base64url_decode(b64)
        .map_err(|_| "encryption_pubkey is not base64url")?;
    if raw.len() != occam_shared::secret_wrap::PUBKEY_LEN || raw[0] != 0x04 {
        return Err("encryption_pubkey is not an uncompressed SEC1 point");
    }
    occam_shared::secret_wrap::validate_recipient_key(&raw)
        .map_err(|_| "encryption_pubkey is not a point on P-256")?;
    Ok(Some(raw))
}

/// The X-Wing key a request says its quote commits to (2026-10-24, lot
/// PQ-2), checked before anything is compared against it: `Ok(None)` when the
/// request names none; refused when it does not decode, is not an X-Wing
/// public key, or comes without the P-256 key the set it belongs to starts
/// with.
fn requested_xwing_key(req: &AttestRequest) -> Result<Option<Vec<u8>>, &'static str> {
    let Some(b64) = req.encryption_pubkey_xwing.as_deref() else {
        return Ok(None);
    };
    if req.encryption_pubkey.is_none() {
        return Err("encryption_pubkey_xwing was sent without encryption_pubkey");
    }
    let raw = occam_shared::crypto::base64url_decode(b64)
        .map_err(|_| "encryption_pubkey_xwing is not base64url")?;
    occam_shared::secret_wrap::validate_recipient_key_v2(&raw)
        .map_err(|_| "encryption_pubkey_xwing is not a 1216-byte X-Wing public key")?;
    Ok(Some(raw))
}

/// The MLKEM1024-P384 key a request says its quote commits to (2026-12-02,
/// lot PQ-4-KEM), checked as [`requested_xwing_key`] checks the X-Wing key.
fn requested_mlkem1024p384_key(req: &AttestRequest) -> Result<Option<Vec<u8>>, &'static str> {
    let Some(b64) = req.encryption_pubkey_mlkem1024p384.as_deref() else {
        return Ok(None);
    };
    if req.encryption_pubkey.is_none() {
        return Err("encryption_pubkey_mlkem1024p384 was sent without encryption_pubkey");
    }
    let raw = occam_shared::crypto::base64url_decode(b64)
        .map_err(|_| "encryption_pubkey_mlkem1024p384 is not base64url")?;
    occam_shared::secret_wrap::validate_recipient_key_v3(&raw)
        .map_err(|_| "encryption_pubkey_mlkem1024p384 is not a 1665-byte MLKEM1024-P384 public key")?;
    Ok(Some(raw))
}

/// The answer to a request whose Relying Party nonce no result may carry:
/// 400 `OCCAM_ERR_014`, the message `occam_shared::relying_party_nonce`'s
/// refusal, which states the bound and never repeats the nonce. `None` when
/// the request carries no nonce, or one within the bound.
///
/// Until 2026-10-06 any string was signed into `eat_nonce` and `nonce` as it
/// was sent: the agent bounded what it relayed, and nothing bounded the
/// service.
fn relying_party_nonce_refusal(req: &AttestRequest) -> Option<axum::response::Response> {
    let refusal = occam_shared::relying_party_nonce::check(req.nonce.as_deref()?).err()?;
    tracing::warn!(
        enclave_id = %req.enclave_id,
        refusal = refusal.as_str(),
        "attest: refused a Relying Party nonce outside its bound"
    );
    Some(error_response(
        StatusCode::BAD_REQUEST,
        OccamErrorCode::ValidationFailed,
        &refusal.to_string(),
    ))
}

/// The binding a request's quote commits to, judged before the server nonce
/// is spent (S-NONCEROW): `occam_shared::attest_binding::declared` of its
/// `binding_version`, whether it carries a Relying Party nonce, and the
/// deployment's `OCCAM_UNBOUND_RP_NONCE`. A refusal is a 400
/// `OCCAM_ERR_014` with the binding's sentence, nothing spent, recorded or
/// audited (no attestation took place), like [`relying_party_nonce_refusal`].
fn declared_binding(
    req: &AttestRequest,
    unbound: occam_shared::attest_binding::UnboundNonce,
) -> Result<occam_shared::attest_binding::Binding, Box<axum::response::Response>> {
    occam_shared::attest_binding::declared(req.binding_version, req.nonce.is_some(), unbound).map_err(|refused| {
        tracing::warn!(
            enclave_id = %req.enclave_id,
            binding_version = ?req.binding_version,
            refusal = ?refused,
            "attest: refused the declared binding before spending the nonce"
        );
        Box::new(error_response(
            StatusCode::BAD_REQUEST,
            OccamErrorCode::ValidationFailed,
            refused.sentence(),
        ))
    })
}

/// The body `POST /v1/attest` sends verifier-svc's `/verify`: the quote, the
/// TEE type, the binding this service computed (`expected_binding`, never the
/// caller's `user_data`), the tenant and the enclave. A function since
/// 2026-10-12 (B300-02) so that its bytes are tested; the `json!` object is
/// the one the handler built inline until then, unchanged.
///
/// With GPU evidence (B300-05), and only then, two keys more: the
/// `co_attestation` as received, and `gpu_nonce`, the GPU nonce this
/// service derives from the nonce it issued and the enclave
/// (`gpu_binding::gpu_nonce_hex`), never one copied from an evidence (C-08).
/// A CPU attestation's body keeps its five keys, byte for byte. Sent since
/// B300-13 (2026-10-14), for a composite enclave with its evidence.
fn verify_body(req: &AttestRequest, expected_binding: &[u8; 64], tenant_id: Uuid) -> serde_json::Value {
    let mut body = serde_json::json!({
        "quote": req.quote,
        "tee_type": req.tee_type,
        // The binding, not the caller's field. See `expected_binding`.
        "user_data": expected_binding.to_vec(),
        "tenant_id": tenant_id,
        "enclave_id": req.enclave_id,
    });
    if let Some(co) = &req.co_attestation {
        body["co_attestation"] = serde_json::json!(co);
        body["gpu_nonce"] = serde_json::json!(occam_shared::gpu_binding::gpu_nonce_hex(
            req.server_nonce.as_bytes(),
            req.enclave_id
        ));
    }
    body
}

/// The GPU evidence of a request, checked against the rules of
/// `occam_shared::gpu_evidence` (B300-05): `Ok(None)` without
/// `co_attestation`, `Ok(Some)` the admitted set and its digest, `Err` the
/// 400 `OCCAM_ERR_014` that states the rule, the position and the bound
/// (boxed: clippy's `result_large_err`, as [`verify_quote`]'s).
///
/// Called before the server nonce is spent, like
/// [`relying_party_nonce_refusal`]: a refused set costs the agent no nonce,
/// and is neither recorded nor audited (no attestation took place). The log
/// line names the rule, never a byte of the evidence.
fn checked_gpu_evidence(
    req: &AttestRequest,
) -> Result<Option<occam_shared::gpu_evidence::Checked>, Box<axum::response::Response>> {
    let Some(co) = req.co_attestation.as_ref() else {
        return Ok(None);
    };
    occam_shared::gpu_evidence::check(
        co,
        req.tee_type,
        req.encryption_pubkey.is_some(),
        req.server_nonce.as_bytes(),
        req.enclave_id,
    )
    .map(Some)
    .map_err(|refused| {
        tracing::warn!(
            enclave_id = %req.enclave_id,
            refusal = refused.as_str(),
            "attest: refused the GPU evidence before spending the nonce"
        );
        Box::new(error_response(
            StatusCode::BAD_REQUEST,
            OccamErrorCode::ValidationFailed,
            &refused.to_string(),
        ))
    })
}

/// The 64 bytes the quote must commit to, which `/verify` compares with its
/// `REPORT_DATA` (C-08, AI-BIND-04): computed here from the nonce this
/// service issued and spent, never taken from the request.
///
/// Without GPU evidence, `attest_user_data`, or `attest_user_data_with_key`
/// with a key, as before B300-05. With evidence and a key,
/// `gpu_binding::attest_user_data_with_gpu` over the digest of the admitted
/// set. Evidence without a key is refused (D13), never bound as a CPU
/// attestation: [`checked_gpu_evidence`] refuses it first, and this refuses
/// it again rather than fall back.
///
/// The checked set is passed beside the request, so the two are compared
/// first: a request carrying `co_attestation` with no checked set (a caller
/// that dropped it between the check and the binding), or a checked set
/// for a request without one, is [`BindingRefusal::EvidenceNotWired`],
/// never the CPU binding.
fn expected_binding(
    req: &AttestRequest,
    key: Option<&[u8]>,
    gpu: Option<&occam_shared::gpu_evidence::Checked>,
) -> Result<[u8; 64], BindingRefusal> {
    if req.co_attestation.is_some() != gpu.is_some() {
        return Err(BindingRefusal::EvidenceNotWired);
    }
    let (nonce, enclave) = (req.server_nonce.as_bytes(), req.enclave_id);
    match (gpu, key) {
        (None, None) => Ok(occam_shared::attest_binding::attest_user_data(nonce, enclave)),
        (None, Some(key)) => Ok(occam_shared::attest_binding::attest_user_data_with_key(nonce, enclave, key)),
        (Some(gpu), Some(key)) => Ok(occam_shared::gpu_binding::attest_user_data_with_gpu(
            nonce,
            enclave,
            key,
            gpu.digest(),
        )),
        (Some(_), None) => Err(BindingRefusal::Evidence(occam_shared::gpu_evidence::Refusal::KeyMissing)),
    }
}

/// [`expected_binding`] under the binding the request declared (S-NONCEROW):
/// binding v1's block unchanged, or under binding v2 the same block with its
/// head replaced by `attest_binding::with_relying_party_nonce` over the
/// request's Relying Party nonce (`attest_binding::bind`, the function the
/// agent builds its quote with). A sister of [`expected_binding`], whose tests
/// keep its signature and its bytes.
fn expected_binding_under(
    binding: occam_shared::attest_binding::Binding,
    req: &AttestRequest,
    key: Option<&[u8]>,
    gpu: Option<&occam_shared::gpu_evidence::Checked>,
) -> Result<[u8; 64], BindingRefusal> {
    expected_binding(req, key, gpu).map(|block| {
        occam_shared::attest_binding::bind(
            binding,
            block,
            req.server_nonce.as_bytes(),
            req.enclave_id,
            req.nonce.as_deref(),
        )
    })
}

/// Why [`expected_binding`] computes no binding.
#[derive(Debug, PartialEq, Eq)]
enum BindingRefusal {
    /// The evidence's own refusal: evidence without a key (D13). A `400`.
    Evidence(occam_shared::gpu_evidence::Refusal),
    /// The request and the checked set disagree on whether there is GPU
    /// evidence: a defect of the caller, not of the request, so a `500`.
    /// Refused rather than bound as a CPU attestation (AI-BIND-04).
    EvidenceNotWired,
}

/// The details of an attestation's audit entry: its record's id, nothing
/// else. A function since 2026-10-12 (B300-02), so that its text is tested;
/// the `format!` the handler wrote inline until then, unchanged.
fn attestation_audit_details(attestation_id: Uuid) -> String {
    format!("attestation_id:{attestation_id}")
}

/// The details of an attestation's audit entry, with its GPUs for a
/// composite (lot B300-09, AI-EAT-06): `None` is a CPU attestation's, the
/// details of [`attestation_audit_details`] unchanged (frozen); `Some((n,
/// source))` adds the number of GPU evidences the agent sent and the route
/// of their verdict, `none` when no route gave one (no evidence, the quote
/// refused first, an outage). Still one entry per attestation (S-AUDDUP).
fn attestation_audit_details_gpu(attestation_id: Uuid, gpu: Option<(usize, Option<GpuVerdictSource>)>) -> String {
    let details = attestation_audit_details(attestation_id);
    match gpu {
        None => details,
        Some((n, source)) => {
            format!("{details} gpus:{n} gpu_verdict_source:{}", source.map_or("none", GpuVerdictSource::as_str))
        }
    }
}

/// The GPU part of an attestation's audit entry (lot B300-09, AI-EAT-06):
/// `None` for a CPU type, whose details stay the frozen ones; for a composite
/// the number of GPU evidences the agent sent (0 when it sent none) and the
/// route of the verdict the verifier answered, read by [`gpu_verdict_source`].
fn composite_audit(
    tee_type: TeeType,
    co_attestation: Option<&occam_shared::gpu_evidence::CoAttestation>,
    verify_json: &serde_json::Value,
) -> Option<(usize, Option<GpuVerdictSource>)> {
    occam_shared::gpu_evidence::COMPOSITES
        .contains(&tee_type)
        .then(|| (co_attestation.map_or(0, |co| co.gpu_evidence.len()), gpu_verdict_source(verify_json)))
}

/// The route of the GPUs' verdict the verifier answered (lot B300-09): its
/// `gpu.source` on an acceptance, its `gpu_verdict_source` beside a GPU
/// refusal, `None` otherwise.
fn gpu_verdict_source(verify_json: &serde_json::Value) -> Option<GpuVerdictSource> {
    verify_json
        .pointer("/gpu/source")
        .or_else(|| verify_json.get("gpu_verdict_source"))
        .and_then(|v| serde_json::from_value(v.clone()).ok())
}

/// The GPUs of a verified composite attestation, held to what was sent (lot
/// B300-09): `Ok(None)` for a CPU type whose answer names no GPU, and since
/// B300-10 for a composite that sent no GPU evidence and was answered none (a
/// CPU-only result, AI-EVD-06); `Ok(Some)` the verifier's `gpu` answer for a
/// composite; `Err` the rule it breaks. A result is issued on no error: a CPU
/// type answered with GPUs, a composite whose CPU half is not the one
/// verified, a composite that sent evidence and was answered no GPU, an
/// answer that does not read, for another type, or GPUs other than the
/// evidence sent (indices and positions, in the order sent).
///
/// `sent` is the indices of the evidence the agent sent, in its order
/// (`sent_indices`).
fn composite_part(
    tee_type: TeeType,
    verify_json: &serde_json::Value,
    sent: Option<&[u8]>,
) -> Result<Option<GpuAppraisal>, &'static str> {
    let gpu = verify_json.get("gpu").filter(|g| !g.is_null());
    if !occam_shared::gpu_evidence::COMPOSITES.contains(&tee_type) {
        return if gpu.is_some() { Err("the verifier answered GPUs for a CPU type") } else { Ok(None) };
    }
    let cpu = verify_json.get("cpu_tee_type").and_then(|v| serde_json::from_value::<TeeType>(v.clone()).ok());
    if cpu != tee_type.cpu_tee() {
        return Err("the verifier verified another CPU type than the composite's");
    }
    // A composite that sent no GPU evidence and was answered no GPU: a
    // CPU-only result (B300-10, the user's decision of 2026-10-14,
    // AI-EVD-06), its CPU half verified. Evidence sent and no GPU answered
    // is refused below.
    if gpu.is_none() && sent.is_none() {
        return Ok(None);
    }
    let gpu = gpu.ok_or("the verifier answered no GPU for a composite type")?;
    let appraisal: GpuAppraisal =
        serde_json::from_value(gpu.clone()).map_err(|_| "the verifier's GPU answer does not read")?;
    if appraisal.composite != tee_type {
        return Err("the verifier's GPUs are for another type");
    }
    let indices: Vec<u8> = appraisal.gpus.iter().map(|g| g.index).collect();
    let in_order = appraisal.gpus.iter().enumerate().all(|(i, g)| g.position == i);
    if Some(indices.as_slice()) != sent || !in_order {
        return Err("the verifier's GPUs are not the evidence sent, in its order");
    }
    Ok(Some(appraisal))
}

/// The indices each GPU evidence of the request declares, in the order sent
/// (lot B300-09): what `composite_part` holds the verifier's GPUs to. Read
/// from the request alone, never from the verifier's answer, and the declared
/// index, never the position: a composite at indices 2 and 5 is `[2, 5]`.
/// The handler maps it over the request's `co_attestation`, `None` without.
fn sent_indices(co: &occam_shared::gpu_evidence::CoAttestation) -> Vec<u8> {
    co.gpu_evidence.iter().map(|e| e.index).collect()
}

/// Response returned to the agent after attestation.
#[derive(Debug, Serialize)]
pub struct AttestResponse {
    /// Whether the attestation passed.
    pub success: bool,
    /// Unique identifier of the new attestation record.
    pub attestation_id: Uuid,
    /// TCB status returned by the verifier.
    pub tcb_status: TcbStatus,
    /// Signed JWT attestation result (if issued).
    pub jwt: Option<String>,
    /// Lifetime of that result, in seconds.
    pub ttl_secs: u32,
    /// The stable code of the refusal, `None` when it passed: the record's
    /// `fail_code` (`occam_shared::fail_code`, F-CODES, 2026-10-06).
    ///
    /// The code alone, never the sentence: `fail_reason` stays in the record,
    /// which the tenant reads through the API. A refusal under a retired
    /// policy is not answered here but `403 OCCAM_ERR_017`, its record coded
    /// `policy_retired`.
    pub fail_code: Option<FailCode>,
}

// ═══════════════════════════════════════════════════════════════════════════
// Router
// ═══════════════════════════════════════════════════════════════════════════

/// Register the `/v1/attest` route. Authentication (agent mTLS) is applied
/// by the caller via the `agent_auth` middleware stack in `main.rs`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/attest", post(attest_handler))
        .route("/v1/nonce", post(issue_nonce))
}

/// How long an issued nonce stays usable.
///
/// Short on purpose: it exists to bound the window between asking and
/// submitting, which is one round trip plus a quote generation. Minutes, not
/// hours - a nonce that lives as long as a result would not narrow anything.
const NONCE_TTL_SECS: i64 = 300;

/// Deletes up to 500 nonces that expired more than an hour ago.
const NONCE_SWEEP_SQL: &str = "DELETE FROM attestation_nonces WHERE ctid IN ( \
     SELECT ctid FROM attestation_nonces \
      WHERE expires_at < NOW() - INTERVAL '1 hour' LIMIT 500)";

/// What `POST /v1/nonce` returns.
#[derive(Debug, Serialize)]
pub struct NonceResponse {
    /// base64url of 32 random bytes. Put `SHA256(nonce || enclave_id)` in the
    /// quote's `report_data` - or better, call
    /// `occam_shared::attest_binding::attest_binding`, which is the function
    /// this service verifies with.
    pub nonce: String,
    /// Seconds until it expires.
    pub expires_in: i64,
}

/// `POST /v1/nonce` - issue a single-use nonce for one enclave.
///
/// mTLS only, and bound to the certificate's enclave: a nonce issued to one
/// enclave cannot carry another's quote. That pairing is checked here, in the
/// row, and in the binding - belt, braces and cryptography, because this is
/// the mechanism the freshness of every result now rests on.
async fn issue_nonce(
    State(state): State<AppState>,
    Extension(identity): Extension<AuthIdentity>,
) -> impl IntoResponse {
    // Only an enrolled agent, and only for its own enclave. A human token
    // reaching this would be able to mint freshness for somebody else's
    // workload.
    let ActorKind::Agent { enclave_id } = identity.actor else {
        tracing::warn!("nonce: rejected non-agent identity");
        return error_response(
            StatusCode::FORBIDDEN,
            OccamErrorCode::CertExpiredOrRevoked,
            "Only enrolled agents may request a nonce",
        );
    };

    let mut raw = [0u8; occam_shared::attest_binding::NONCE_LEN];
    if occam_shared::crypto::fill_random(&mut raw).is_err() {
        // Fail closed. A predictable nonce is worse than no nonce, because it
        // looks like the mechanism is working.
        tracing::error!("no randomness available to issue a nonce");
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            OccamErrorCode::KmsUnavailable,
            "could not issue a nonce",
        );
    }
    let nonce = occam_shared::crypto::base64url_encode(&raw);
    let expires_at = Utc::now() + chrono::Duration::seconds(NONCE_TTL_SECS);

    let stored = sqlx::query(
        "INSERT INTO attestation_nonces (nonce, tenant_id, enclave_id, expires_at) \
         VALUES ($1, $2, $3, $4)",
    )
    .bind(&nonce)
    .bind(identity.tenant_id)
    .bind(enclave_id)
    .bind(expires_at)
    .execute(&state.db)
    .await;

    if let Err(e) = stored {
        tracing::error!(error = %e, "could not store an issued nonce");
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            OccamErrorCode::KmsUnavailable,
            "could not issue a nonce",
        );
    }

    // Sweep a bounded batch of long-expired nonces on the way. Nothing needs
    // one after its lifetime - the attestation record keeps the history -
    // and until 2026-09-27 none was ever deleted but with its enclave: one
    // row per attestation cycle, for ever. Best effort: a failed sweep costs
    // nothing but the next one.
    if let Err(e) = sqlx::query(NONCE_SWEEP_SQL).execute(&state.db).await {
        tracing::warn!(error = %e, "could not sweep expired nonces; the next issue will try again");
    }

    (
        StatusCode::OK,
        Json(NonceResponse { nonce, expires_in: NONCE_TTL_SECS }),
    )
        .into_response()
}

/// Spend a nonce, or refuse.
///
/// One `UPDATE` with every condition in its `WHERE` clause, so two concurrent
/// submissions of the same nonce cannot both see it unspent. That is what
/// makes "exactly once" true **across replicas** rather than within one
/// process - the flaw the co-attestation nonce store still has, keeping its
/// state in memory.
///
/// `Ok(false)` for every reason the nonce is refused: unknown, expired,
/// already spent, or issued to a different enclave. Undifferentiated on
/// purpose, like the secret release: distinguishing them would let a caller
/// probe which nonces exist.
///
/// `Err` when the database did not answer (Q-NONCE503, 2026-11-13): the
/// nonce is neither spent nor refused, and the caller answers 503, never a
/// refusal. Until that day this was `false` too, answered `403` "Nonce is not
/// usable", which the agent reads as a definitive refusal of its evidence.
async fn consume_nonce(state: &AppState, nonce: &str, enclave_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "UPDATE attestation_nonces SET consumed_at = NOW() \
         WHERE nonce = $1 AND enclave_id = $2 \
           AND consumed_at IS NULL AND expires_at > NOW()",
    )
    .bind(nonce)
    .bind(enclave_id)
    .execute(&state.db)
    .await
    .map(|done| done.rows_affected() == 1)
}

// ═══════════════════════════════════════════════════════════════════════════
// Handler
// ═══════════════════════════════════════════════════════════════════════════

/// `POST /v1/attest` - verify a TEE quote and persist the attestation record.
///
/// SECURITY: requires authenticated agent identity (mTLS cert CN). The
/// `enclave_id` in the request body must match the one bound to the cert.
// Over clippy's 100 lines: 187 until 2026-09-28, about twenty more since
// the no-policy refusal and the committed-key check. One attestation is a single database
// transaction with six ordered steps - lookup, verify, audit (first since
// 2026-09-28), record, update the enclave, respond - and every early return
// has to leave that transaction in a defined state. Splitting it would put
// the rollback paths in a different function from the commit.
#[allow(clippy::too_many_lines)]
async fn attest_handler(
    State(state): State<AppState>,
    Extension(identity): Extension<AuthIdentity>,
    Json(req): Json<AttestRequest>,
) -> impl IntoResponse {
    // Started before the first refusal, so a rejected attestation records how
    // long it took to reject. `Instant` and not `Utc::now()`: this is a
    // duration, and a clock that steps backwards mid-request would otherwise
    // produce a negative one.
    let started = std::time::Instant::now();
    // SECURITY: only agent (mTLS) identities may submit attestations, and
    // the enclave_id must match the cert.
    let cert_enclave_id = match &identity.actor {
        ActorKind::Agent { enclave_id } => *enclave_id,
        ActorKind::Human { .. } => {
            tracing::warn!("attest: rejected non-agent identity");
            return error_response(
                StatusCode::FORBIDDEN,
                OccamErrorCode::CertExpiredOrRevoked,
                "Only enrolled agents may submit attestations",
            );
        }
    };
    if cert_enclave_id != req.enclave_id {
        tracing::warn!(
            cert_enclave = %cert_enclave_id,
            body_enclave = %req.enclave_id,
            "attest: enclave_id mismatch between cert and body"
        );
        return error_response(
            StatusCode::FORBIDDEN,
            OccamErrorCode::CertExpiredOrRevoked,
            "Enclave identity mismatch",
        );
    }

    // The Relying Party's nonce is signed into the result as sent, so it is
    // held to its bound first (2026-10-06): a refused one costs the agent no
    // server nonce.
    if let Some(refused) = relying_party_nonce_refusal(&req) {
        return refused;
    }

    // The binding the quote commits to (S-NONCEROW): v2 puts the Relying
    // Party nonce in what the hardware signs. Judged before the server nonce
    // is spent; a v1 request carrying a Relying Party nonce is refused once
    // the deployment sets OCCAM_UNBOUND_RP_NONCE=refuse.
    let binding = match declared_binding(&req, crate::rest::well_known::unbound_rp_nonce()) {
        Ok(binding) => binding,
        Err(refused) => return *refused,
    };

    // GPU evidence is checked before the nonce is spent too (B300-05): its
    // type, the key it needs (D13), its bounds (D12), its order, its
    // architecture and its declared nonce. Nothing recorded on a refusal.
    let gpu = match checked_gpu_evidence(&req) {
        Ok(gpu) => gpu,
        Err(refused) => return *refused,
    };

    // Spend the nonce before anything else expensive happens.
    //
    // SECURITY: this is what makes a result mean "healthy now". The quote
    // commits to SHA256(nonce || enclave_id), the nonce is accepted exactly
    // once, and the acceptance is a single UPDATE whose WHERE clause holds
    // every condition - so two concurrent submissions of one nonce cannot
    // both succeed, across replicas and not merely within a process.
    let spent = match consume_nonce(&state, &req.server_nonce, cert_enclave_id).await {
        Ok(spent) => spent,
        // Q-NONCE503: a database that cannot say whether the nonce is fresh
        // has not said that it is (nothing is attested), and has not said
        // that it is not either: a 503 the agent retries, not a refusal.
        Err(e) => return crate::rest::read_unavailable("attestation nonce", &e),
    };
    if !spent {
        // Undifferentiated: unknown, expired, already spent, or issued to
        // another enclave all answer the same, like the secret release.
        // Distinguishing them would let a caller probe which nonces exist.
        tracing::warn!(
            enclave_id = %cert_enclave_id,
            "attest: nonce refused - unknown, expired, spent, or another enclave's"
        );
        return error_response(
            StatusCode::FORBIDDEN,
            OccamErrorCode::CertExpiredOrRevoked,
            "Nonce is not usable",
        );
    }

    // What the quote is actually verified against, computed here rather than
    // taken from the body.
    //
    // `req.user_data` is recorded and never trusted: letting the caller
    // choose the compared value is the defect the enrolment path had until
    // 2026-09-07, where the control plane passed an empty `user_data` and
    // discarded the binding the agent had computed correctly all along.
    // The 64-byte block, not the 32-byte binding.
    //
    // The quote engine writes `SHA256(user_data)` into `report_data` and the
    // verifier recomputes `SHA256(user_data)`, so the two ends must hash the
    // same bytes, padding included. Passing the bare binding here made them
    // hash different inputs and refused every genuine report as
    // `Report data mismatch` - measured on real SEV-SNP hardware on
    // 2026-09-15, after the signature had already verified against AMD's VCEK
    // and the chain against a pinned ARK. The identical defect was fixed on
    // the enrolment path that same morning; it survived here because the fix
    // went to the instance and not to the class.
    //
    // With an encryption key in the request, the tail of the block must be
    // its SHA-256: the quote then vouches for the key the result will name,
    // and a key the request swapped in fails as a report-data mismatch.
    //
    // With GPU evidence (B300-05), the tail commits to the key and to the
    // digest of the evidence received: a report swapped, replayed from
    // another attestation, or moved between two GPUs fails as a report-data
    // mismatch too (AI-BIND-04). `req.enclave_id` is `cert_enclave_id`,
    // checked above.
    let encryption_key = match requested_encryption_key(&req) {
        Ok(k) => k,
        Err(why) => {
            tracing::warn!(enclave_id = %req.enclave_id, why, "attest: refused an unusable encryption key");
            return error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, why);
        }
    };
    // The X-Wing key (2026-10-24, lot PQ-2): the quote commits to the set of
    // both keys (`committed_keys`), passed where the key alone was; without
    // an X-Wing key the set is the P-256 key byte for byte.
    let xwing_key = match requested_xwing_key(&req) {
        Ok(k) => k,
        Err(why) => {
            tracing::warn!(enclave_id = %req.enclave_id, why, "attest: refused an unusable X-Wing key");
            return error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, why);
        }
    };
    // The MLKEM1024-P384 key (2026-12-02, lot PQ-4-KEM): the quote commits
    // to the set v2 of every key when it is sent.
    let mlkem_key = match requested_mlkem1024p384_key(&req) {
        Ok(k) => k,
        Err(why) => {
            tracing::warn!(enclave_id = %req.enclave_id, why, "attest: refused an unusable MLKEM1024-P384 key");
            return error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, why);
        }
    };
    let committed = encryption_key.as_deref().map(|p256| {
        occam_shared::attest_binding::committed_keys(p256, xwing_key.as_deref(), mlkem_key.as_deref())
    });
    let expected_binding = match expected_binding_under(binding, &req, committed.as_deref(), gpu.as_ref()) {
        Ok(binding) => binding,
        Err(BindingRefusal::Evidence(refused)) => {
            return error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, &refused.to_string());
        }
        Err(BindingRefusal::EvidenceNotWired) => {
            tracing::error!(
                enclave_id = %req.enclave_id,
                "attest: the GPU evidence checked before the nonce did not reach the binding; refused"
            );
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::ValidationFailed,
                "GPU evidence was not bound: refused rather than bound as a CPU attestation",
            );
        }
    };

    // Step 1 - look up the enclave to get tenant_id (and verify it's active).
    // Scope query to the authenticated tenant to prevent cross-tenant lookups.
    let enclave: Result<Option<EnclaveRow>, sqlx::Error> = sqlx::query_as(
        "SELECT id, tenant_id, node_id, tee_type, policy_id, encryption_pubkey, \
                encryption_pubkey_xwing, encryption_pubkey_mlkem1024p384 FROM enclaves \
         WHERE id = $1 AND tenant_id = $2 AND status != 'revoked'",
    )
    .bind(req.enclave_id)
    .bind(identity.tenant_id)
    .fetch_optional(&state.db)
    .await;
    // Never "Enclave not found" on a failed read (F-EMPTYLIST).
    let enclave = match enclave {
        Ok(enclave) => enclave,
        Err(e) => return crate::rest::read_unavailable("enclave", &e),
    };

    let Some(enclave) = enclave else {
        tracing::warn!(enclave_id = %req.enclave_id, "attest: enclave not found or revoked");
        return error_response(
            StatusCode::NOT_FOUND,
            OccamErrorCode::EnclaveNotFound,
            "Enclave not found",
        );
    };

    // The key this quote commits to must be the one the enclave registered,
    // which its enrolment quote committed to (known gap 08, closed
    // 2026-09-28). Until then any valid point was accepted here, so a result
    // could name a key other than the one a release wraps to.
    if !committed_key_agrees(encryption_key.as_deref(), enclave.encryption_pubkey.as_deref()) {
        tracing::warn!(enclave_id = %req.enclave_id, "attest: encryption_pubkey is not the enclave's registered key");
        return error_response(
            StatusCode::BAD_REQUEST,
            OccamErrorCode::ValidationFailed,
            KEY_NOT_REGISTERED,
        );
    }
    // The X-Wing key (2026-10-24), against the one its enrolment quote
    // committed to (binding v3), and REQUIRED when the enclave registered
    // one (Fable audit of 2026-11-01): until then a request that left it out
    // was admitted, and its result, naming the P-256 key alone, was released
    // to in secret_wrap v1, a downgrade from the post-quantum wrap the
    // enclave enrolled for.
    if !xwing_key_agrees(xwing_key.as_deref(), enclave.encryption_pubkey_xwing.as_deref()) {
        tracing::warn!(enclave_id = %req.enclave_id, "attest: encryption_pubkey_xwing is not the enclave's registered key");
        return error_response(
            StatusCode::BAD_REQUEST,
            OccamErrorCode::ValidationFailed,
            XWING_KEY_NOT_REGISTERED,
        );
    }
    // The MLKEM1024-P384 key (2026-12-02), held the same way: REQUIRED when
    // the enclave registered one, or the result would name the weaker keys
    // alone and a release would go back in v2, a downgrade.
    if !xwing_key_agrees(mlkem_key.as_deref(), enclave.encryption_pubkey_mlkem1024p384.as_deref()) {
        tracing::warn!(
            enclave_id = %req.enclave_id,
            "attest: encryption_pubkey_mlkem1024p384 is not the enclave's registered key"
        );
        return error_response(
            StatusCode::BAD_REQUEST,
            OccamErrorCode::ValidationFailed,
            MLKEM1024P384_KEY_NOT_REGISTERED,
        );
    }

    // The quote is verified as the TEE the enclave ENROLLED as, never as
    // whatever this request names (audit H7, 2026-10-03): the type chooses
    // the verifier, and a request naming a weaker one picked its own check.
    if req.tee_type.to_string() != enclave.tee_type {
        tracing::warn!(
            enclave_id = %req.enclave_id,
            requested = %req.tee_type,
            enrolled = %enclave.tee_type,
            "attest: the request names another TEE type than the enclave enrolled as"
        );
        return error_response(
            StatusCode::BAD_REQUEST,
            OccamErrorCode::ValidationFailed,
            "tee_type is not the TEE type this enclave enrolled as",
        );
    }

    let tenant_id = enclave.tenant_id;
    let quote_size = i32::try_from(req.quote.len()).unwrap_or(i32::MAX);

    // Decided before the verifier (`decided_before_the_verifier`): a TEE
    // type this service refuses (B300-03b, 2026-10-13: AMD_MI300X, and the
    // two composites until B300-13), with `tee_type_refusal`'s sentence and
    // the code `tee_type_refused`. Recorded `fail`, its audit entry stored
    // first like any refusal, and the verifier is not asked (it refuses it
    // too, as `quote_rejected`). A composite attestation without GPU
    // evidence was decided here too from B300-13 to B300-10 (both
    // 2026-10-14, `gpu_evidence_missing`); since B300-10 it goes to the
    // verifier and its result is a CPU-only one (AI-EVD-06).
    let type_refusal = decided_before_the_verifier(req.tee_type);

    // Step 2 - forward quote to verifier-svc, unless the type is refused.
    let (verifier_passed, verify_json) = if type_refusal.is_some() {
        tracing::warn!(
            enclave_id = %req.enclave_id,
            tee_type = %req.tee_type,
            "attest: this service refuses the enclave's TEE type; the verifier is not asked"
        );
        (false, serde_json::Value::Null)
    } else {
        match verify_quote(&state, &req, &expected_binding, tenant_id).await {
            Ok(answer) => answer,
            Err(refused) => return *refused,
        }
    };

    let tcb_status_str = verify_json
        .get("tcb_status")
        .and_then(|v| v.as_str())
        .unwrap_or("Unknown");
    let tcb_status: TcbStatus =
        serde_json::from_value(serde_json::Value::String(tcb_status_str.to_string()))
            .unwrap_or(TcbStatus::Unknown);

    // Step 2b - apply the tenant's policy, then issue the result.
    //
    // A policy verdict of `fail` fails the attestation. A policy-engine that
    // cannot decide - unreachable, or answering 503 because OKMS is - issues
    // no result either, but answers 503 with nothing recorded and the
    // enclave's status unchanged (2026-10-05, `EngineFailure`): an outage is
    // not a verdict, and until then an OKMS 429 marked the enclave stale.
    // An attestation whose policy was not applied has not been checked
    // against anything the tenant asked for. This is the
    // first time a whitelist or a TCB policy reaches a real attestation -
    // policy-engine had no caller until now.
    let mut verify_success = verifier_passed;
    // The GPUs the verifier accepted, held to the evidence this request sent
    // (lot B300-09), once: the policy judges them below and the result
    // claims them (lot B300-13b), so the two cannot see different GPUs. A
    // verifier's answer that breaks a rule is judged as no GPU by the policy
    // and issues no result (`result_claims`).
    let accepted_gpus =
        accepted_gpus_of(verify_success, req.tee_type, req.co_attestation.as_ref(), &verify_json);
    // A refused TEE type is decided already, like an enclave no policy
    // decides (`unsigned_decision`): neither policy path runs below.
    let mut policy: Option<(Uuid, PolicyResult)> = type_refusal;
    let mut signed_policy: Option<SignedPolicyClaim> = None;
    // The lifetime the tenant signed, when a signed policy decided
    // (S-EVALROW2): never the `policies` row read again.
    let mut signed_ttl: Option<u32> = None;

    // Phase 3, piece A: a tenant that has registered a policy key is decided
    // ONLY by the policy it signed - selected by the measurement in the quote,
    // never by `enclaves.policy_id`, which the operator can write. A tenant
    // without a key keeps the rule below, and its result carries no `policy`
    // claim at all - omitted by `skip_serializing_if`, not written as `null`.
    let mut decided_by_signed_policy = false;
    if verify_success {
        match evaluate_signed_policy(&state, tenant_id, &verify_json, held_gpus(&accepted_gpus)).await {
            Ok(outcome) if outcome.mode == SignedPolicyMode::Signed => {
                decided_by_signed_policy = true;
                let policy_id = outcome.policy.as_ref().map_or(Uuid::nil(), |p| p.id);
                if !outcome.pass {
                    tracing::warn!(
                        enclave_id = %req.enclave_id,
                        reason = outcome.fail_reason.as_deref().unwrap_or("(none given)"),
                        "attest: the tenant's signed policy refused the attestation"
                    );
                    verify_success = false;
                }
                policy = Some((
                    policy_id,
                    PolicyResult {
                        pass: outcome.pass,
                        policy_id,
                        fail_reason: outcome.fail_reason,
                        posture_compliance: outcome.posture_compliance,
                    },
                ));
                signed_ttl = outcome.attestation_ttl_secs;
                signed_policy = outcome.policy;
            }
            Ok(_) => {}
            Err(EngineFailure::Unavailable) => return policy_engine_unavailable(req.enclave_id),
            Err(EngineFailure::Failed) => verify_success = false,
        }
    }

    if verify_success && !decided_by_signed_policy {
        match unsigned_decision(enclave.policy_id) {
            // Refused since 2026-09-28: an enclave of a tenant that signs no
            // policy set and bound to no policy passed as `no-policy`, a
            // result checked against nothing the tenant asked for. Recorded
            // like a policy refusal - `fail`, the reason in `fail_reason`,
            // `policy_id` NULL - and answered like one: 200, no result.
            Err(refusal) => {
                tracing::warn!(
                    enclave_id = %req.enclave_id,
                    reason = NO_POLICY_REASON,
                    "attest: no policy applies to this enclave; refused"
                );
                verify_success = false;
                policy = Some(refusal);
            }
            Ok(policy_id) => match evaluate_policy(&state, tenant_id, policy_id, &verify_json, held_gpus(&accepted_gpus)).await {
                Ok(outcome) => {
                    if !outcome.pass {
                        // The reason, not just the verdict. policy-engine
                        // computes one for every refusal - "MRENCLAVE not in
                        // whitelist", "TEE type not allowed by policy" - and
                        // until 2026-09-16 it was dropped here, dropped again
                        // by the engine's own log line, and never written to
                        // the record. The first policy refusal in this
                        // product's history said nothing anywhere about why.
                        tracing::warn!(
                            enclave_id = %req.enclave_id,
                            policy_id = %policy_id,
                            reason = outcome.fail_reason.as_deref().unwrap_or("(none given)"),
                            "attest: policy refused the attestation"
                        );
                        verify_success = false;
                    }
                    policy = Some((policy_id, outcome));
                }
                Err(EngineFailure::Unavailable) => return policy_engine_unavailable(req.enclave_id),
                Err(EngineFailure::Failed) => verify_success = false,
            }
        }
    }

    // The result's lifetime: the deciding policy's, bounded, or the fallback.
    // Computed once, so the JWT's `exp` and the response's `ttl_secs` cannot
    // disagree. A signed decision's is the one the tenant signed, carried by
    // policy-engine from the verified policy (S-EVALROW2); only an unsigned
    // decision, or an answer without it, reads the row.
    let policy_ttl = match policy.as_ref() {
        Some(_) if verify_success && signed_ttl.is_some() => signed_policy_ttl(signed_ttl),
        Some((policy_id, _)) if verify_success => match governing_policy_ttl(&state, tenant_id, *policy_id).await {
            Ok(ttl) => ttl,
            Err(e) => return crate::rest::read_unavailable("policy's attestation_ttl_secs", &e),
        },
        _ => None,
    };
    let ttl_secs = result_ttl_secs(policy_ttl);

    let issued = if verify_success {
        // The GPUs the policy judged (lot B300-13b): a mismatch with the
        // evidence sent issues no result (lot B300-09).
        issue_result(
            &state,
            ResultInputs {
                enclave_id: req.enclave_id,
                tenant_id,
                tee_type: req.tee_type,
                tcb_status,
                verify_json: &verify_json,
                gpu: accepted_gpus,
                policy: policy.clone(),
                signed_policy: signed_policy.clone(),
                encryption_key: encryption_key.as_deref(),
                encryption_key_xwing: xwing_key.as_deref(),
                encryption_key_mlkem1024p384: mlkem_key.as_deref(),
                nonce: req.nonce.clone(),
                // Binding v2 only: the quote verified above committed to
                // this nonce (S-NONCEROW).
                nonce_bound: binding == occam_shared::attest_binding::Binding::V2,
                ttl_secs,
            },
        )
        .await
    } else {
        None
    };

    let result_str = if verify_success { "pass" } else { "fail" };
    // The policy's refusal or the verifier's, whichever refused - or that no
    // policy verdict came back (2026-10-06) - and its code, which the agent
    // is answered. See `recorded_refusal`.
    let (fail_reason, fail_code) = recorded_refusal(
        verify_success,
        verifier_passed,
        policy.as_ref(),
        &verify_json,
    );

    // Recorded whether the attestation passed or failed. A refusal is exactly
    // when knowing which policy refused matters.
    //
    // A signed set that refused before selecting anything - it no longer
    // verifies, or no policy of it covers the measurement - names no policy,
    // and the outcome carries the nil UUID. Written as is, that violates the
    // foreign key to `policies(id)`: the INSERT failed, the refusal became a
    // 500 "Failed to persist attestation", nothing recorded why, and the agent
    // logged "Control plane unreachable". Measured on the reference host, 2026-09-23,
    // the first time a tampered signed policy was presented. So the column
    // gets NULL and the reason still reaches `fail_reason`.
    let (record_policy_id, record_policy_result) = match policy.as_ref() {
        Some((id, outcome)) => ((!id.is_nil()).then_some(*id), serde_json::to_value(outcome).ok()),
        None => (None, None),
    };

    // Steps 3+4 - insert attestation record and update enclave in a single transaction
    // to prevent inconsistent state if the service crashes between the two writes.
    let attestation_id = Uuid::new_v4();
    let now = Utc::now();

    let mut tx = match state.db.begin().await {
        Ok(t) => t,
        Err(e) => {
            tracing::error!(error = %e, "attest: failed to begin transaction");
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Failed to persist attestation",
            );
        }
    };

    // Lock the enclave row and look again: was it revoked while this request
    // was being verified?
    //
    // Step 1 read the status without a lock, and the verifier, policy-engine
    // and signing calls take hundreds of milliseconds - seconds on a KDS
    // miss. A revocation in that window blacklisted the results that existed,
    // not this one, and the handler still answered 200 with a fresh result:
    // a revoked enclave held a valid Attestation Result for its whole TTL.
    // With the row locked, a revocation either commits first and is seen
    // here, or waits for this commit and then blacklists this result too.
    let locked: Result<Option<String>, sqlx::Error> =
        sqlx::query_scalar("SELECT status FROM enclaves WHERE id = $1 FOR UPDATE")
            .bind(req.enclave_id)
            .fetch_optional(&mut *tx)
            .await;
    match locked {
        Ok(status) if still_attestable(status.as_deref()) => {}
        Ok(_) => {
            tracing::warn!(enclave_id = %req.enclave_id, "attest: enclave revoked during attestation; no result issued");
            return error_response(
                StatusCode::FORBIDDEN,
                OccamErrorCode::CertExpiredOrRevoked,
                "Enclave revoked",
            );
        }
        Err(e) => {
            tracing::error!(error = %e, "attest: failed to lock the enclave row");
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Failed to persist attestation",
            );
        }
    }

    // Before steps 3+4 - the audit entry, stored before the record and the
    // result.
    //
    // Since 2026-09-28 an audit entry is mandatory: when audit-svc does not
    // store it, nothing is recorded, the enclave's status does not move, and
    // no result is returned - the transaction is dropped uncommitted. Until
    // then it was written after the commit, fire-and-forget. Placed after the
    // lock, so the entry is not written for an enclave already revoked; the
    // lock is held for the audit round trip, which a concurrent revocation
    // waits out. The nonce is spent either way: the agent asks for another.
    //
    // The attestation's only entry since 2026-10-09 (S-AUDDUP). verifier-svc
    // stored one of its own before answering until then - an
    // `attestation.completed` for a quote that verified, an
    // `attestation.failed` for one that did not - so every attestation was
    // on file twice, and one the policy refused read `attestation.completed`
    // then `attestation.failed` (measured on the reference host that day).
    let audit_action = if verify_success {
        AuditAction::AttestationCompleted
    } else {
        AuditAction::AttestationFailed
    };
    // A composite's entry names its GPUs and their verdict's route (lot
    // B300-09, AI-EAT-06); a CPU attestation's keeps its details.
    let gpu_audit = composite_audit(req.tee_type, req.co_attestation.as_ref(), &verify_json);
    if state
        .audit_client
        .require(AuditEntry {
            tenant_id,
            actor: ActorType::Agent,
            actor_id: enclave.node_id.clone(),
            action: audit_action,
            enclave_id: Some(req.enclave_id),
            details_plaintext: attestation_audit_details_gpu(attestation_id, gpu_audit).into_bytes(),
        })
        .await
        .is_err()
    {
        return crate::rest::audit_unavailable();
    }

    // TCB-POSTURE (P3, 2026-11-30): the platform and the posture the verifier
    // answered, kept beside the record; and, when this enclave's verdict on
    // this platform differs from its newest recorded one there (or it has
    // none), a `platform.posture_changed` entry first, under the system
    // tenant (a platform hosts several tenants). Read per enclave since
    // 2026-12-06: a posture is judged on the guest's own launch TCB, so two
    // enclaves of one platform can hold two verdicts, and a previous verdict
    // read per platform made the entry alternate on every attestation of
    // either. Under the enclave's row lock, as the entry above, which
    // serialises one enclave's attestations: one entry per change.
    let (platform_id, tcb_posture) = recorded_posture(&verify_json);
    if let (Some(pid), Some(posture)) = (platform_id.as_deref(), tcb_posture.as_ref()) {
        let previous: Result<Option<Option<String>>, sqlx::Error> = sqlx::query_scalar(PREVIOUS_POSTURE_VERDICT_SQL)
            .bind(pid)
            .bind(req.enclave_id)
            .fetch_optional(&mut *tx)
            .await;
        match previous {
            Ok(previous) => {
                let previous = previous.flatten();
                if posture_changed(previous.as_deref(), posture.verdict)
                    && state
                        .audit_client
                        .require(AuditEntry {
                            tenant_id: occam_shared::types::SYSTEM_TENANT_ID,
                            actor: ActorType::Agent,
                            actor_id: enclave.node_id,
                            action: AuditAction::PlatformPostureChanged,
                            enclave_id: Some(req.enclave_id),
                            details_plaintext: posture_change_details(
                                pid,
                                previous.as_deref(),
                                posture,
                                attestation_id,
                            )
                            .into_bytes(),
                        })
                        .await
                        .is_err()
                {
                    return crate::rest::audit_unavailable();
                }
            }
            // A failed read is a 503 (`rest::read_unavailable`), which the
            // agent backs off on, never a 500: nothing was recorded.
            Err(e) => return crate::rest::read_unavailable("enclave's previous posture", &e),
        }
    }
    let tcb_posture_json = tcb_posture.as_ref().and_then(|p| serde_json::to_value(p).ok());
    // TCB-POSTURE P8b: the outcome of the deciding policy's report-only
    // posture requirement, as policy-engine judged it, kept on the record
    // (never in the token, whose payload is frozen) and logged below.
    let posture_compliance = recorded_compliance(policy.as_ref());
    let posture_compliance_json = posture_compliance.as_ref().and_then(|c| serde_json::to_value(c).ok());

    // Appended as $15 rather than inserted in the middle: sqlx binds are
    // positional, and a column placed mid-statement silently shifts every
    // placeholder after it.
    //
    // Saturating into an i32 because the column is INTEGER. A request that
    // somehow took longer than 24 days records the ceiling rather than
    // wrapping to a negative, which would sort to the top of a list an
    // operator reads to find slow attestations.
    let latency_ms = i32::try_from(started.elapsed().as_millis()).unwrap_or(i32::MAX);

    let insert_result = sqlx::query(
        "INSERT INTO attestation_records \
         (id, enclave_id, tenant_id, result, tcb_status, fail_reason, \
          quote_size, tee_type, attested_at, jwt, jwt_jti, jwt_expires_at, \
          policy_id, policy_result, latency_ms, platform_id, tcb_posture, posture_compliance) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)",
    )
    .bind(attestation_id)
    .bind(req.enclave_id)
    .bind(tenant_id)
    .bind(result_str)
    .bind(tcb_status_str)
    .bind(&fail_reason)
    .bind(quote_size)
    .bind(format!("{}", req.tee_type))
    .bind(now)
    .bind(issued.as_ref().map(|r| r.jwt.clone()))
    .bind(issued.as_ref().map(|r| r.jti))
    .bind(issued.as_ref().map(|r| r.expires_at))
    .bind(record_policy_id)
    .bind(record_policy_result)
    .bind(latency_ms)
    .bind(&platform_id)
    .bind(tcb_posture_json)
    // TCB-POSTURE P8b, appended last for the same reason: NULL unless the
    // deciding policy reports its posture requirement.
    .bind(posture_compliance_json)
    .execute(&mut *tx)
    .await;

    if let Err(e) = insert_result {
        tracing::error!(error = %e, "attest: failed to insert attestation_record");
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            OccamErrorCode::KmsUnavailable,
            "Failed to persist attestation",
        );
    }

    // Step 4 - update enclave status and link the attestation record.
    let new_status = if verify_success { "verified" } else { "stale" };
    // Checked, not discarded: a failed UPDATE aborts the transaction, and a
    // COMMIT on an aborted transaction rolls back without an error - the
    // result would have been returned while its record was never stored.
    let updated = sqlx::query(
        "UPDATE enclaves \
         SET status = $1, last_attestation_at = $2, last_attestation_id = $3, updated_at = $2 \
         WHERE id = $4 AND status != 'revoked'",
    )
    .bind(new_status)
    .bind(now)
    .bind(attestation_id)
    .bind(req.enclave_id)
    .execute(&mut *tx)
    .await;
    match updated {
        Ok(r) if r.rows_affected() == 1 => {}
        Ok(_) => {
            tracing::warn!(enclave_id = %req.enclave_id, "attest: enclave revoked before the status update; no result issued");
            return error_response(
                StatusCode::FORBIDDEN,
                OccamErrorCode::CertExpiredOrRevoked,
                "Enclave revoked",
            );
        }
        Err(e) => {
            tracing::error!(error = %e, "attest: failed to update the enclave status");
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Failed to persist attestation",
            );
        }
    }

    if let Err(e) = tx.commit().await {
        tracing::error!(error = %e, "attest: failed to commit attestation transaction");
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            OccamErrorCode::KmsUnavailable,
            "Failed to persist attestation",
        );
    }

    // Step 6 - return result to agent.
    tracing::info!(
        enclave_id = %req.enclave_id,
        attestation_id = %attestation_id,
        success = verify_success,
        tcb_status = %tcb_status_str,
        "Attestation recorded"
    );
    // TCB-POSTURE P8b: one WARN line per recorded attestation whose
    // report-only posture requirement was not met; nothing when it was met,
    // to keep the logs quiet (the record says it either way).
    if let Some(line) = compliance_log_line(posture_compliance.as_ref()) {
        tracing::warn!(
            attestation_id = %attestation_id,
            enclave_id = %req.enclave_id,
            %tenant_id,
            policy_id = ?record_policy_id,
            baseline_revision = ?posture_compliance.as_ref().and_then(|c| c.baseline_revision),
            reason = %line,
            "attest: TCB posture requirement not met (report only, not refused)"
        );
    }

    // Recorded like any verdict above; answered 403 `OCCAM_ERR_017` instead
    // when the deciding policy is retired, so the agent can stop (A-017).
    attestation_answer(
        policy.as_ref(),
        (
            StatusCode::OK,
            Json(AttestResponse {
                success: verify_success,
                attestation_id,
                tcb_status,
                jwt: issued.map(|r| r.jwt),
                ttl_secs,
                fail_code,
            }),
        ),
    )
}

/// The outcome of the deciding policy's report-only TCB posture requirement
/// (TCB-POSTURE P8b): policy-engine's `posture_compliance`, as it answered,
/// for `attestation_records.posture_compliance`. `None` without a deciding
/// policy (a refusal before the policy, a type refused) and under any other
/// requirement. Only a `report` outcome is kept: an engine answering
/// another mode is not one this build reads.
fn recorded_compliance(
    policy: Option<&(Uuid, PolicyResult)>,
) -> Option<occam_shared::tcb_posture_requirement::PostureCompliance> {
    policy
        .and_then(|(_, outcome)| outcome.posture_compliance.clone())
        .filter(|c| c.mode == occam_shared::tcb_posture_requirement::MODE_REPORT)
}

/// The reason the WARN line of a report-only requirement not met carries
/// (TCB-POSTURE P8b), `None` when there is no line to write: no outcome, or
/// an outcome met.
fn compliance_log_line(
    compliance: Option<&occam_shared::tcb_posture_requirement::PostureCompliance>,
) -> Option<String> {
    let c = compliance.filter(|c| !c.met)?;
    Some(c.reason.clone().unwrap_or_else(|| "(none given)".to_owned()))
}

/// Whether verifier-svc could not verify because NVIDIA's NRAS could not
/// answer (B300-13, D7, AI-VER-04): 503 with `OCCAM_ERR_012`, the answer
/// verifier-svc gives a composite attestation whose GPUs it could not have
/// verified (NRAS unreachable or past verifier-svc's bounds, 5 s for NRAS
/// and 2 s for its keys, a 408, 429 or 5xx, a 401 to 407 or 415 denying
/// verifier-svc's key, account, URL or headers, another 4xx but 400, 413 and
/// 422, air-gap mode, its breaker open). No verdict: answered 503 here too, nothing recorded, the
/// enclave's status unchanged, the agent backing off as on any 503.
fn verifier_unavailable(status: StatusCode, body: &serde_json::Value) -> bool {
    status == StatusCode::SERVICE_UNAVAILABLE
        && body.get("error_code").and_then(serde_json::Value::as_str)
            == Some(OccamErrorCode::KmsUnavailable.to_string().as_str())
}

/// The answer to an attestation whose GPUs verifier-svc could not have
/// verified (B300-13): 503 `OCCAM_ERR_012`, `Retry-After` the policy
/// engine's, nothing recorded.
fn gpu_verifier_unavailable(enclave_id: Uuid) -> axum::response::Response {
    tracing::warn!(%enclave_id, "attest: the GPU verifier (NRAS) could not answer; 503, nothing recorded");
    let mut resp = error_response(
        StatusCode::SERVICE_UNAVAILABLE,
        OccamErrorCode::KmsUnavailable,
        "The GPU evidence could not be verified now; retry later",
    );
    resp.headers_mut().insert(
        axum::http::header::RETRY_AFTER,
        axum::http::HeaderValue::from(GPU_VERIFIER_RETRY_AFTER_SECS),
    );
    resp
}

/// The `Retry-After` of [`gpu_verifier_unavailable`]: the policy engine's,
/// a delay verifier-svc's breaker (60 s) outlasts, so an agent retrying sees
/// the same 503 without a call to NRAS until it closes.
const GPU_VERIFIER_RETRY_AFTER_SECS: u64 = POLICY_ENGINE_RETRY_AFTER_SECS;

/// Whether verifier-svc refused to verify because an audit entry of its own
/// could not be stored: 503 with `OCCAM_ERR_016`. Since 2026-10-09
/// (S-AUDDUP) that is a collateral entry, the only kind it writes: the
/// attestation's entry is this route's.
///
/// That is not a verdict on the quote. Read as one - any non-2xx made the
/// attestation `fail` - it would record a refusal and mark a healthy enclave
/// stale because audit-svc was down. It is answered like an unreachable
/// verifier instead: 503, no record, no status change (2026-09-28, when
/// verifier-svc's entries became mandatory too).
fn verifier_audit_refused(status: StatusCode, body: &serde_json::Value) -> bool {
    status == StatusCode::SERVICE_UNAVAILABLE
        && body.get("error_code").and_then(serde_json::Value::as_str)
            == Some(OccamErrorCode::AuditUnavailable.to_string().as_str())
}

/// Step 2 of `/v1/attest`: the quote sent to verifier-svc, and its answer,
/// whether it verified and the body as read. `Err` is the response the
/// attestation ends with (boxed: clippy's `result_large_err`), nothing
/// recorded: the verifier unreachable or its
/// answer unreadable, or a collateral entry it could not store
/// ([`verifier_audit_refused`]).
///
/// With the tenant context, under which verifier-svc files the collateral
/// entries a verification writes. It writes no entry for the attestation
/// itself since 2026-10-09 (S-AUDDUP), so no `actor_id` is sent: that entry
/// was its only reader. Out of the handler since B300-03b (2026-10-13), which
/// skips it for a refused TEE type.
async fn verify_quote(
    state: &AppState,
    req: &AttestRequest,
    expected_binding: &[u8; 64],
    tenant_id: Uuid,
) -> Result<(bool, serde_json::Value), Box<axum::response::Response>> {
    let verify_url = format!("{}/verify", state.verifier_svc_url);
    let verify_body = verify_body(req, expected_binding, tenant_id);

    let verify_resp = match state
        .http_client
        .post(&verify_url)
        .json(&verify_body)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, "attest: verifier-svc unreachable");
            return Err(Box::new(error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                OccamErrorCode::KmsUnavailable,
                "Verifier service unavailable",
            )));
        }
    };

    let verify_status = verify_resp.status();
    let verify_json: serde_json::Value = match verify_resp.json().await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(error = %e, "attest: failed to parse verifier response");
            return Err(Box::new(error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Failed to parse verifier response",
            )));
        }
    };
    if verifier_audit_refused(verify_status, &verify_json) {
        tracing::error!(enclave_id = %req.enclave_id, "attest: verifier-svc could not store a collateral audit entry; nothing recorded");
        return Err(Box::new(crate::rest::audit_unavailable()));
    }
    if verifier_unavailable(verify_status, &verify_json) {
        return Err(Box::new(gpu_verifier_unavailable(req.enclave_id)));
    }
    Ok((verify_status.is_success(), verify_json))
}

/// The verdict recorded before the verifier is asked, `None` when the
/// verifier decides: the sentence of `occam_shared::tee_type_refusal::refusal`
/// for a TEE type this service refuses (B300-03b, 2026-10-13: AMD_MI300X),
/// code `tee_type_refused`. The nil policy id, which the record writes as
/// NULL, as [`unsigned_decision`]'s refusal does.
///
/// From B300-13 to B300-10 (both 2026-10-14) a composite attestation that
/// sent no GPU evidence was decided here too, with
/// `occam_shared::gpu_evidence::missing`'s sentence and the code
/// `gpu_evidence_missing`. Since B300-10 (the user's decision of that day,
/// AI-EVD-06) the verifier verifies it as its CPU half and its result is a
/// CPU-only one (`gpu_claims` null, EAT profile v2); only a policy's
/// `gpu_required` and a secret's `require_gpu_evidence` refuse it.
fn decided_before_the_verifier(tee: TeeType) -> Option<(Uuid, PolicyResult)> {
    let refusal_of_type = occam_shared::tee_type_refusal::refusal(tee)?;
    Some((
        Uuid::nil(),
        PolicyResult {
            pass: false,
            policy_id: Uuid::nil(),
            fail_reason: Some(refusal_of_type),
            posture_compliance: None,
        },
    ))
}

/// Whether an enclave whose row reads `status` may still receive a result.
/// A missing row (deleted meanwhile) may not.
fn still_attestable(status: Option<&str>) -> bool {
    status.is_some_and(|s| s != "revoked")
}

/// The refusal of an attestation whose deciding policy is retired, when it
/// is one (A-017, 2026-10-05).
///
/// Read from the verdict, on both paths, with the function that recognises
/// every refusal under a retired policy
/// (`occam_shared::policy_retirement::is_retirement_refusal`): policy-engine's
/// `evaluate`, which the signed and the unsigned path both reach, refuses
/// first under a retired policy with `policy_retirement::refusal`'s sentence,
/// and a signed set whose only policies listing the measurement are retired
/// refuses with `policy_set::SelectError::Retired`, which starts with the
/// same words. `policies.retired_at` is not read a second time here.
///
/// `None` for a verdict that passed, a refusal of any other kind, and no
/// verdict at all (the quote did not verify).
fn retired_refusal(decided: Option<&(Uuid, PolicyResult)>) -> Option<&str> {
    let (_, verdict) = decided?;
    let reason = verdict.fail_reason.as_deref()?;
    (!verdict.pass && occam_shared::policy_retirement::is_retirement_refusal(reason))
        .then_some(reason)
}

/// The answer to an attestation once it is recorded: `recorded`, the `200`
/// with its [`AttestResponse`], or `403 OCCAM_ERR_017` under a retired policy.
///
/// Until 2026-10-05 a refusal under a retired policy was that `200` with
/// `success: false`, which the agent cannot tell from a refusal it should
/// outlive: it went on attesting, one failed and recorded attestation per
/// heartbeat, until its renewal was refused `403 OCCAM_ERR_017` - up to
/// about three and a half hours later with the default four-hour
/// certificate, renewed 30 minutes before it expires (production-readiness
/// A-017). The status and the code are
/// enrollment-svc's for an enrolment or a renewal under a retired policy, so
/// the agent reads the three answers with one function and exits 77 on each.
/// The message is the verdict's sentence ([`retired_refusal`]), which names
/// the tenant's own policy - as the `409`s of a `PUT` of it or a secret
/// stored under it do - to the tenant's own enclave, authenticated by its
/// certificate. (enrollment-svc answers a generic sentence and keeps the name
/// in its log: its route also takes enrolments no certificate authenticates.)
/// The attestation is recorded either way: `fail`, with that reason, the
/// enclave `stale`. `recorded` is built by the handler, so its
/// `StatusCode::OK` stays where `tools/check-status-drift.py` reads a
/// handler's success status.
fn attestation_answer(
    decided: Option<&(Uuid, PolicyResult)>,
    recorded: impl IntoResponse,
) -> axum::response::Response {
    retired_refusal(decided).map_or_else(
        || recorded.into_response(),
        |reason| error_response(StatusCode::FORBIDDEN, OccamErrorCode::PolicyRetired, reason),
    )
}

// ═══════════════════════════════════════════════════════════════════════════
// Internal row types
// ═══════════════════════════════════════════════════════════════════════════

/// Row fetched from the `enclaves` table during lookup.
#[derive(sqlx::FromRow)]
struct EnclaveRow {
    #[allow(dead_code)]
    id: Uuid,
    tenant_id: Uuid,
    node_id: String,
    /// What the enclave enrolled as; the quote is verified as that.
    tee_type: String,
    /// Policy this enclave must satisfy. `None` means none is bound.
    policy_id: Option<Uuid>,
    /// The encryption key its enrolment quote committed to, when it
    /// registered one: what [`committed_key_agrees`] holds a quote's key to.
    encryption_pubkey: Option<Vec<u8>>,
    /// The X-Wing key its enrolment quote committed to beside it (binding
    /// v3, 2026-10-24), held to the request's the same way.
    encryption_pubkey_xwing: Option<Vec<u8>>,
    /// The MLKEM1024-P384 key its enrolment quote committed to (binding v4,
    /// 2026-12-02), held to the request's the same way.
    encryption_pubkey_mlkem1024p384: Option<Vec<u8>>,
}

/// Why an attestation is refused when no policy decides it: the tenant signs
/// no policy set and the enclave is bound to no policy (2026-09-28).
///
/// The sentence is `occam_shared::fail_code`'s, whose rules give it the code
/// `no_policy_applies` (2026-10-06).
pub const NO_POLICY_REASON: &str = occam_shared::fail_code::NO_POLICY_APPLIES;

/// Why an attestation failed, as its record says it and with the code the
/// agent is answered: both `None` when it passed.
///
/// The reason is the deciding policy's refusal; else the verifier's: the
/// sentence of a GPU verdict it answered as `gpu_refusal` (B300-13: a
/// refusal of `gpu_tcb` or of NRAS's answer, recognised by its code), or
/// its generic message with its machine code (`fail_code::verifier_reason`);
/// else - the verifier passed and no policy verdict came back -
/// `fail_code::POLICY_NOT_EVALUATED`. The code is `fail_code::of_record` of
/// that reason, the one the API serves beside the record (F-CODES).
///
/// This read the verifier's `error` alone until 2026-09-16. A policy refusal
/// happens after a verification that SUCCEEDED, so that field is absent and
/// the row was written `fail` with no reason, no policy and no verdict: an
/// operator saw an enclave go stale with nothing anywhere saying why, the
/// first time a policy was ever evaluated against a real attestation. The
/// verifier's body is generic on purpose - it must not become an oracle -
/// and its `error_code` is the part worth keeping: without it a floor set too
/// high, an invalid signature and a rejected nonce wrote the same row. The
/// third case was still written with no reason until 2026-10-06: the policy
/// engine refusing the evaluation or answering what this service could not
/// read (`EngineFailure::Failed`).
fn recorded_refusal(
    passed: bool,
    verifier_passed: bool,
    decided: Option<&(Uuid, PolicyResult)>,
    verify_json: &serde_json::Value,
) -> (Option<String>, Option<FailCode>) {
    let reason = match (passed, decided) {
        (true, _) => None,
        (false, Some((_, verdict))) => verdict.fail_reason.clone(),
        (false, None) if verifier_passed => {
            Some(occam_shared::fail_code::POLICY_NOT_EVALUATED.to_owned())
        }
        (false, None) => gpu_refusal(verify_json).or_else(|| tcb_refusal_reason(verify_json)).or_else(|| {
            occam_shared::fail_code::verifier_reason(
                verify_json.get("error_code").and_then(serde_json::Value::as_str),
                verify_json.get("error").and_then(serde_json::Value::as_str),
            )
        }),
    };
    let code = occam_shared::fail_code::of_record(passed, reason.as_deref());
    (reason, code)
}

/// The sentence of a GPU verdict verifier-svc answered (B300-13): its
/// `gpu_refusal`, when it is one of the GPU verdicts' sentences
/// (`fail_code::FailCode::is_gpu_verdict`), and `None` otherwise, so that no
/// other sentence of the verifier reaches a record.
fn gpu_refusal(verify_json: &serde_json::Value) -> Option<String> {
    verify_json
        .get("gpu_refusal")
        .and_then(serde_json::Value::as_str)
        .filter(|s| occam_shared::fail_code::classify(s).is_gpu_verdict())
        .map(str::to_owned)
}

/// The reason of a TCB refusal that says why (2026-12-08): verifier-svc's
/// `tcb_refusal` beside `OCCAM_ERR_008`, recorded with its sentence
/// (`TcbRefusal::recorded_reason`, still `platform_tcb_rejected`); `None`
/// for any other answer, which keeps the generic reason.
fn tcb_refusal_reason(verify_json: &serde_json::Value) -> Option<String> {
    if verify_json.get("error_code").and_then(serde_json::Value::as_str) != Some("OCCAM_ERR_008") {
        return None;
    }
    let refusal: occam_shared::tcb_refusal::TcbRefusal =
        serde_json::from_value(verify_json.get("tcb_refusal")?.clone()).ok()?;
    Some(refusal.recorded_reason())
}

/// The refusal of a request whose encryption key is not the enclave's own.
const KEY_NOT_REGISTERED: &str =
    "encryption_pubkey is not the key this enclave registered at enrolment";

/// The refusal of a request whose X-Wing key is not the enclave's own
/// (2026-10-24, lot PQ-2).
const XWING_KEY_NOT_REGISTERED: &str =
    "encryption_pubkey_xwing is not the X-Wing key this enclave registered at enrolment";

/// The refusal of a request whose MLKEM1024-P384 key is not the enclave's
/// own (2026-12-02, lot PQ-4-KEM).
const MLKEM1024P384_KEY_NOT_REGISTERED: &str =
    "encryption_pubkey_mlkem1024p384 is not the MLKEM1024-P384 key this enclave registered at enrolment";

/// What decides an attestation for a tenant that signs no policy set: the
/// policy the enclave is bound to, or - bound to none - a refusal, as the
/// verdict to record.
///
/// Until 2026-09-28 an unbound enclave passed, its result reading
/// `no-policy`: a signed statement that the workload was checked, against
/// nothing. The refusal carries the nil policy id, which the record writes as
/// NULL, exactly like a signed set that selected no policy.
#[allow(
    clippy::result_large_err,
    reason = "the Err is the verdict to record, built once per attestation and moved \
              into `policy`; PolicyResult grew past the lint's 128 bytes with \
              TCB-POSTURE P8b's posture_compliance, and boxing it would only add an \
              allocation to the refusal path"
)]
fn unsigned_decision(bound: Option<Uuid>) -> Result<Uuid, (Uuid, PolicyResult)> {
    bound.ok_or_else(|| {
        (
            Uuid::nil(),
            PolicyResult {
                pass: false,
                policy_id: Uuid::nil(),
                fail_reason: Some(NO_POLICY_REASON.to_owned()),
                posture_compliance: None,
            },
        )
    })
}

/// Whether the encryption key an attestation commits to is the enclave's own.
///
/// `committed` is the key a quote commits to
/// (`attest_binding::attest_user_data_with_key`), which the result then names
/// as `enclave_encryption_key`; `registered` is `enclaves.encryption_pubkey`,
/// which the enrolment quote committed to (`enrolment_binding`). No committed
/// key agrees with anything - the result names none, and a release wraps to
/// the registered key. A committed key agrees only with an equal, non-empty
/// registered one. Used by the attestation here and by the secret release, so
/// both ends of known gap 08 (closed 2026-09-28) apply one rule.
#[must_use]
pub fn committed_key_agrees(committed: Option<&[u8]>, registered: Option<&[u8]>) -> bool {
    committed.is_none_or(|key| registered.is_some_and(|r| !r.is_empty() && r == key))
}

/// Whether the X-Wing key an attestation commits to, or a result names, is
/// the enclave's own (Fable audit of 2026-11-01): [`committed_key_agrees`],
/// and moreover an enclave that registered an X-Wing key must name it. No
/// key agrees only with no registered key; the P-256 key keeps its rule,
/// since every release names one or the other.
#[must_use]
pub fn xwing_key_agrees(committed: Option<&[u8]>, registered: Option<&[u8]>) -> bool {
    registered
        .filter(|r| !r.is_empty())
        .map_or_else(|| committed.is_none(), |r| committed == Some(r))
}

// ═══════════════════════════════════════════════════════════════════════════
// Helpers
// ═══════════════════════════════════════════════════════════════════════════

// ═══════════════════════════════════════════════════════════════════════════
// Attestation Result issuance
// ═══════════════════════════════════════════════════════════════════════════

/// Everything issuing a result produced, for the record and the response.
struct IssuedResult {
    /// The compact JWS.
    jwt: String,
    /// Its `jti`, so revocation has something to blacklist.
    jti: Uuid,
    /// Its `exp`.
    expires_at: chrono::DateTime<Utc>,
    /// The policy that was applied, if the enclave is bound to one.
    policy_id: Option<Uuid>,
    /// The policy verdict, as JSON, for `attestation_records.policy_result`.
    policy_result: Option<serde_json::Value>,
}

/// Ask `policy-engine` to evaluate the verifier's result.
///
/// Returns `Ok(None)` when the enclave is bound to no policy - which is a
/// real configuration, not an error.
///
/// SECURITY: every failure of this call is a failure of the attestation.
/// policy-engine unreachable, a malformed answer, a measurement that will not
/// decode - all of them mean the policy was not applied, and an attestation
/// whose policy was not applied must not pass. Returning `Err` here is what
/// makes that happen; the caller turns it into a failed attestation.
/// A measurement from the verifier's answer, as lowercase hex.
///
/// The verifier's **public** response carries `measurement_id` and
/// `signer_id`, base64url of the raw digests. It deliberately does not carry
/// `mrenclave` or `mrsigner`: `verifier-svc/src/main.rs` says those "must
/// never appear in client responses", and the public type has not had them
/// since.
///
/// Both readers here asked for `mrenclave` anyway. The visible symptom was an
/// attestation token whose `cpu_claims.measurement` was the empty string - a
/// result that says a workload passed without saying which workload - because
/// the lookup failed and fell through to `unwrap_or_default`. The invisible
/// one was worse: `evaluate_policy` refuses an attestation outright when it
/// cannot read the measurements, so any enclave with a policy attached would
/// have failed every attestation with "verifier response carries no usable
/// measurements". No enclave had one, so nothing ever ran that branch.
///
/// Reading it in one place, from the field the producer actually sends, is
/// the point: two call sites asking the same wrong question is how this
/// lasted.
///
/// Since 2026-09-28 the value is the **whole** digest, 48 bytes (SEV-SNP,
/// TDX) or 32 (a SHA-256 value), and it is read through `occam_shared::Measurement`: any
/// other length is a malformed verifier answer and yields `None`, which the
/// callers turn into a refusal. The verifier kept the first 32 bytes of a
/// 48-byte measurement until then (`docs/architecture/measurement-length.md`).
fn measurement_hex(verify_json: &serde_json::Value, field: &str) -> Option<String> {
    let encoded = verify_json.get(field)?.as_str()?;
    let bytes = occam_shared::crypto::base64url_decode(encoded).ok()?;
    match occam_shared::Measurement::from_bytes(&bytes) {
        Ok(m) => Some(m.to_hex()),
        Err(e) => {
            tracing::error!(
                field,
                error = %e,
                "attest: the verifier's measurement is not a 32- or 48-byte digest"
            );
            None
        }
    }
}

/// The `cpu_claims` of a result, from the verifier's answer: `measurement` is
/// the full digest in hex - 96 characters for SEV-SNP and TDX, 64 for a
/// 32-byte value (EAT profile v2). `None` when the answer carries no usable measurement:
/// a result that says a workload passed without naming it is not issued.
/// `tee_type` is the CPU type: a composite's result passes its CPU half
/// (`TeeType::cpu_tee`, C-03, lot B300-09), so that `cpu_claims.tee` says
/// what the quote was verified as.
fn cpu_claims(
    verify_json: &serde_json::Value,
    tee_type: TeeType,
    tcb_status: TcbStatus,
) -> Option<occam_shared::CpuClaims> {
    Some(occam_shared::CpuClaims {
        tee: tee_type,
        tcb_status,
        measurement: measurement_hex(verify_json, "measurement_id")?,
        // Absent for TDX, whose reports carry no equivalent block.
        //
        // Carried so `tcb_status` is auditable rather than merely asserted: a
        // single word makes a relying party trust this service's policy, and
        // the levels let it apply its own. That matters more here than
        // elsewhere, because the service publishes in its own caveats that
        // an SEV-SNP tcb_status is `NotPublished` - AMD publishes no TCB
        // status (`well_known::caveats`, an object since 2026-09-24, where it
        // was the sentence "not evaluated against manufacturer collateral") -
        // and until these fields existed, a reader had no way to judge that.
        snp_tcb: verify_json
            .get("snp_tcb")
            .and_then(|v| serde_json::from_value(v.clone()).ok()),
        // What Intel's verdict rests on, for TDX (2026-10-02): the
        // same reason as `snp_tcb`, and until this field the enclave page
        // could say "Up to date" and nothing about what Intel had matched.
        intel_tcb: verify_json
            .get("intel_tcb")
            .and_then(|v| serde_json::from_value(v.clone()).ok()),
        // A TDX result's registers (2026-10-02): `measurement` is their
        // digest, these say which one a mismatch is in.
        tdx: verify_json
            .get("tdx_registers")
            .and_then(|v| serde_json::from_value(v.clone()).ok()),
        // The firmware's posture against the bulletin baseline (TCB-POSTURE,
        // 2026-11-30): verifier-svc's, copied as answered and never computed
        // here, so that a verifier answer without it (every frozen payload's)
        // gives a result without the key. It decides only through a
        // policy's posture requirement (P8), which policy-engine judges on
        // the same reading. A malformed block is dropped whole.
        tcb_posture: verified_posture(verify_json),
        // The host's memory and power counters as its report states them
        // (S-PLATINFO): the verifier's reading, copied. A warning, no verdict.
        snp_platform: verify_json
            .get("snp_platform")
            .and_then(|v| serde_json::from_value(v.clone()).ok()),
    })
}

/// The verifier's `tcb_posture`, read once the same way for the result's
/// `cpu_claims`, the attestation record and the policy evaluation
/// (TCB-POSTURE P8): copied as answered, never computed here; `None` when the
/// answer carries none or a block that does not read as one (dropped whole).
fn verified_posture(verify_json: &serde_json::Value) -> Option<occam_shared::tcb_baseline::TcbPosture> {
    verify_json
        .get("tcb_posture")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
}

/// What an attestation record keeps of the verifier's posture (TCB-POSTURE
/// P3): the platform id when it is 64 lowercase hex characters, the posture
/// when it reads as one. Either is `None` otherwise, and the record keeps
/// nothing of it; neither decides anything.
fn recorded_posture(
    verify_json: &serde_json::Value,
) -> (Option<String>, Option<occam_shared::tcb_baseline::TcbPosture>) {
    let platform_id = verify_json
        .get("platform_id")
        .and_then(serde_json::Value::as_str)
        .filter(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)))
        .map(str::to_owned);
    (platform_id, verified_posture(verify_json))
}

/// The verdict of an enclave's newest record on a platform that carries a
/// posture (TCB-POSTURE P3), read by `idx_attestations_enclave_time`. Per
/// enclave and platform, never per platform alone: the verdict is judged on
/// the guest's launch TCB, so two enclaves of one platform may differ, and
/// the newest record of the platform is then the other enclave's.
pub const PREVIOUS_POSTURE_VERDICT_SQL: &str = "SELECT tcb_posture->>'verdict' FROM attestation_records \
     WHERE platform_id = $1 AND enclave_id = $2 AND tcb_posture IS NOT NULL \
     ORDER BY attested_at DESC LIMIT 1";

/// Whether an enclave's posture on its platform changed: its first posture
/// there counts as one (from none), so the audit log says where each started.
fn posture_changed(previous: Option<&str>, now: occam_shared::tcb_baseline::PostureVerdict) -> bool {
    previous != Some(now.as_str())
}

/// The details of a `platform.posture_changed` entry: the platform, the
/// verdict before (`none` for the first) and after, the bulletins behind,
/// the baseline revision, the generation and the attestation.
fn posture_change_details(
    platform_id: &str,
    previous: Option<&str>,
    posture: &occam_shared::tcb_baseline::TcbPosture,
    attestation_id: Uuid,
) -> String {
    let behind: Vec<&str> = posture
        .advisories
        .iter()
        .filter(|a| a.status == occam_shared::tcb_baseline::AdvisoryStatus::Behind)
        .map(|a| a.id.as_str())
        .collect();
    format!(
        "platform_id:{platform_id} from:{} to:{} behind:{} baseline_revision:{} generation:{} attestation_id:{attestation_id}",
        previous.unwrap_or("none"),
        posture.verdict.as_str(),
        if behind.is_empty() { "none".to_owned() } else { behind.join(",") },
        posture.baseline.as_ref().map_or_else(|| "none".to_owned(), |b| b.revision.to_string()),
        posture.generation.as_deref().unwrap_or("none"),
    )
}

/// The evaluation request, from the verifier's answer, without GPUs: a CPU
/// attestation's request, whose bytes stay those of before lot B300-13b.
/// Delegates to [`evaluation_request_with_gpus`].
fn evaluation_request(verify_json: &serde_json::Value) -> Option<PolicyEvaluationRequest> {
    evaluation_request_with_gpus(verify_json, None)
}

/// The GPUs the verifier accepted, held to the evidence this request sent
/// ([`composite_part`], lot B300-09), read once before the policy (lot
/// B300-13b): none when the verifier did not pass. The handler hands the
/// value to both policy evaluations ([`held_gpus`]) and to the result
/// (`ResultInputs::gpu`), so that the policy and the result cannot see
/// different GPUs, and so that no result is built from GPUs this function
/// did not hold.
fn accepted_gpus_of(
    verifier_passed: bool,
    tee_type: TeeType,
    co_attestation: Option<&occam_shared::gpu_evidence::CoAttestation>,
    verify_json: &serde_json::Value,
) -> Result<Option<GpuAppraisal>, &'static str> {
    if !verifier_passed {
        return Ok(None);
    }
    let sent = co_attestation.map(sent_indices);
    composite_part(tee_type, verify_json, sent.as_deref())
}

/// The GPUs [`composite_part`] held, `None` when it held none or refused the
/// verifier's answer (lot B300-13b): what the policy judges.
fn held_gpus<'a>(gpu: &'a Result<Option<GpuAppraisal>, &'static str>) -> Option<&'a GpuAppraisal> {
    gpu.as_ref().ok().and_then(Option::as_ref)
}

/// The evaluation request, from the verifier's answer and the GPUs
/// [`composite_part`] held (lot B300-13b): one fact per GPU, projected by
/// `GpuAppraisal::policy_facts`, the one projection, so that the policy
/// judges the GPUs the result claims. Shared by both calls to
/// `policy-engine`, so the signed and the legacy path judge the same facts.
fn evaluation_request_with_gpus(
    verify_json: &serde_json::Value,
    gpus: Option<&GpuAppraisal>,
) -> Option<PolicyEvaluationRequest> {
    let (Some(mrenclave_hex), Some(mrsigner_hex)) = (
        measurement_hex(verify_json, "measurement_id"),
        measurement_hex(verify_json, "signer_id"),
    ) else {
        tracing::error!("attest: verifier response carries no usable measurements");
        return None;
    };
    Some(PolicyEvaluationRequest {
        tee_type: serde_json::from_value(verify_json.get("tee_type").cloned().unwrap_or_default())
            .unwrap_or(TeeType::SevSnp),
        mrenclave_hex,
        mrsigner_hex,
        isvsvn: verify_json
            .get("isv_svn")
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| u16::try_from(v).ok())
            .unwrap_or(0),
        tcb_status: serde_json::from_value(
            verify_json.get("tcb_status").cloned().unwrap_or_default(),
        )
        .unwrap_or(TcbStatus::Unknown),
        gpus: gpus.map(GpuAppraisal::policy_facts),
        // The posture the result carries (TCB-POSTURE P8), so that a
        // policy's posture requirement judges it; absent from the body when
        // the verifier answered none.
        tcb_posture: verified_posture(verify_json),
    })
}

/// Why `policy-engine` gave no verdict (2026-10-05).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EngineFailure {
    /// Nothing was decided: the engine answered 503 - OKMS unavailable, so
    /// the tenant's policy could not be read - or could not be reached. The
    /// agent is answered 503 and retries at its next cycle; no record is
    /// written and the enclave's status does not move. Until 2026-10-05 an
    /// OKMS 429 failed the attestation and marked a healthy enclave `stale`
    /// (audit of 2026-10-03, *Moyennes*).
    Unavailable,
    /// Any other failure - a 500, a 404, an answer not understood, a
    /// verifier answer without measurements: the attestation fails closed,
    /// as before.
    Failed,
}

/// How a non-2xx answer of `policy-engine` is read: a 503 is
/// [`EngineFailure::Unavailable`], anything else [`EngineFailure::Failed`].
fn engine_failure(status: StatusCode) -> EngineFailure {
    if status == StatusCode::SERVICE_UNAVAILABLE {
        EngineFailure::Unavailable
    } else {
        EngineFailure::Failed
    }
}

/// `Retry-After` of [`policy_engine_unavailable`], in seconds: the value the
/// other transient `503` `OCCAM_ERR_012` of this gateway carry (audit H4).
/// The agent ignores it and retries at its next cycle; a client of the API
/// is told the same thing every other `OCCAM_ERR_012` tells it.
const POLICY_ENGINE_RETRY_AFTER_SECS: u64 = 10;

/// The answer to an attestation `policy-engine` could not decide: 503
/// `OCCAM_ERR_012` with `Retry-After`, no attestation record, the enclave's
/// status untouched - as an unreachable verifier is answered. The nonce is
/// spent, and nothing is on file for the attempt: the attestation's entry is
/// stored only with a verdict to record, and verifier-svc writes none of its
/// own since 2026-10-09 (S-AUDDUP). Until then its `attestation.completed`
/// put on file a verification with no `attestation_records` row.
fn policy_engine_unavailable(enclave_id: Uuid) -> axum::response::Response {
    tracing::warn!(%enclave_id, "attest: policy-engine could not decide (OKMS or the engine unavailable); 503, nothing recorded");
    let mut resp = error_response(
        StatusCode::SERVICE_UNAVAILABLE,
        OccamErrorCode::KmsUnavailable,
        "The policy could not be evaluated now; retry later",
    );
    resp.headers_mut().insert(
        axum::http::header::RETRY_AFTER,
        axum::http::HeaderValue::from(POLICY_ENGINE_RETRY_AFTER_SECS),
    );
    resp
}

/// The log line of a non-2xx answer of `policy-engine`, and how it is read.
/// A 503 is an outage, not a refusal: it is logged at `warn` and left to
/// [`policy_engine_unavailable`] to explain; anything else is an `error`.
fn engine_answer_failure(status: StatusCode, route: &'static str) -> EngineFailure {
    let failure = engine_failure(status);
    if failure == EngineFailure::Unavailable {
        tracing::warn!(%status, route, "attest: policy-engine could not decide (503)");
    } else {
        tracing::error!(%status, route, "attest: policy-engine refused the evaluation");
    }
    failure
}

/// Ask `policy-engine` to decide under the tenant's signed policy set.
///
/// `Ok` with `mode: unsigned` when the tenant has registered no key;
/// `Err(Unavailable)` when the engine is unreachable or answers 503, which
/// the handler answers 503 without a record; `Err(Failed)` otherwise, which
/// fails the attestation closed, as on the legacy path.
async fn evaluate_signed_policy(
    state: &AppState,
    tenant_id: Uuid,
    verify_json: &serde_json::Value,
    gpus: Option<&GpuAppraisal>,
) -> Result<SignedPolicyOutcome, EngineFailure> {
    let body = evaluation_request_with_gpus(verify_json, gpus).ok_or(EngineFailure::Failed)?;
    let url = format!("{}/api/v1/policies/signed-evaluate", state.policy_engine_url);
    let resp = state
        .http_client
        .post(&url)
        .header("X-Tenant-Id", tenant_id.to_string())
        .json(&body)
        .send()
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "attest: policy-engine unreachable (signed policy)");
            EngineFailure::Unavailable
        })?;
    if !resp.status().is_success() {
        return Err(engine_answer_failure(resp.status(), "signed-evaluate"));
    }
    resp.json::<SignedPolicyOutcome>().await.map_err(|e| {
        tracing::error!(error = %e, "attest: signed policy answer not understood");
        EngineFailure::Failed
    })
}

async fn evaluate_policy(
    state: &AppState,
    tenant_id: Uuid,
    policy_id: Uuid,
    verify_json: &serde_json::Value,
    gpus: Option<&GpuAppraisal>,
) -> Result<PolicyResult, EngineFailure> {
    let body = evaluation_request_with_gpus(verify_json, gpus).ok_or(EngineFailure::Failed)?;

    let url = format!(
        "{}/api/v1/policies/{policy_id}/evaluate",
        state.policy_engine_url
    );
    let resp = state
        .http_client
        .post(&url)
        .header("X-Tenant-Id", tenant_id.to_string())
        .json(&body)
        .send()
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "attest: policy-engine unreachable");
            EngineFailure::Unavailable
        })?;

    if !resp.status().is_success() {
        return Err(engine_answer_failure(resp.status(), "evaluate"));
    }
    resp.json::<PolicyResult>().await.map_err(|e| {
        tracing::error!(error = %e, "attest: policy-engine answer not understood");
        EngineFailure::Failed
    })
}

/// The facts an Attestation Result is built from.
///
/// A struct rather than eight parameters, because unlike the HMAC message
/// next door these carry no meaningful order - mixing two of them up would be
/// a bug the type system can catch here and could not there.
struct ResultInputs<'a> {
    /// The enclave the result is about.
    enclave_id: Uuid,
    /// Its tenant.
    tenant_id: Uuid,
    /// The TEE that produced the quote.
    tee_type: TeeType,
    /// TCB status the verifier reported.
    tcb_status: TcbStatus,
    /// The verifier's raw answer, for the measurement.
    verify_json: &'a serde_json::Value,
    /// A composite's GPUs as [`composite_part`] held them (lot B300-09):
    /// `Ok(None)` for a CPU type, `Ok(Some)` for a composite, `Err` no
    /// result.
    gpu: Result<Option<GpuAppraisal>, &'static str>,
    /// The policy applied, and its verdict.
    policy: Option<(Uuid, PolicyResult)>,
    /// The signed policy that decided, for the `policy` claim.
    signed_policy: Option<SignedPolicyClaim>,
    /// The enclave encryption key the quote committed to, when it did.
    encryption_key: Option<&'a [u8]>,
    /// The enclave's X-Wing key the quote committed to beside it, when it
    /// did (2026-10-24, lot PQ-2).
    encryption_key_xwing: Option<&'a [u8]>,
    /// The enclave's MLKEM1024-P384 key the quote committed to beside them,
    /// when it did (2026-12-02, lot PQ-4-KEM).
    encryption_key_mlkem1024p384: Option<&'a [u8]>,
    /// Nonce echoed from the request.
    nonce: Option<String>,
    /// Whether the quote, verified before this result is built, committed to
    /// `nonce` (binding v2, S-NONCEROW): the result's `eat_nonce_bound`.
    nonce_bound: bool,
    /// Lifetime of the result, from [`result_ttl_secs`].
    ttl_secs: u32,
}

/// The claims of the Attestation Result, before it is signed: the template,
/// the type, the CPU claims, the deciding policy, the key, and for a
/// composite its GPUs (lot B300-09). `None`, logged, when no result may be
/// issued: no usable measurement, no deciding policy, or a composite whose
/// GPUs [`composite_part`] or `jwt::into_composite` refuses.
///
/// A CPU type is built exactly as before (v2, `gpu_claims` `null`); a
/// composite's `cpu_claims` are those of its CPU half (`TeeType::cpu_tee`,
/// C-03) and `jwt::into_composite` adds its `gpu_claims` and profile v3. A
/// composite without GPUs (no evidence sent, B300-10, AI-EVD-06) is a
/// CPU-only result: the composite type, its CPU half in `cpu_claims`,
/// `gpu_claims` `null` and profile v2, whose `not_asserted` already says the
/// GPU state is not verified.
fn result_claims(
    issuer: &str,
    region: &str,
    audience: &[String],
    inputs: &ResultInputs<'_>,
) -> Option<occam_shared::types::AttestationClaims> {
    let enclave_id = inputs.enclave_id;
    let mut claims = build_claims_template(
        issuer,
        region,
        enclave_id,
        inputs.tenant_id,
        i64::from(inputs.ttl_secs),
        audience,
        inputs.nonce.clone(),
    );

    claims.tee_type = inputs.tee_type;
    let gpu = match &inputs.gpu {
        Ok(gpu) => gpu.as_ref(),
        Err(why) => {
            tracing::error!(%enclave_id, why, "attest: no result issued - the verifier's GPU answer is refused");
            return None;
        }
    };
    // A composite's CPU claims name the CPU type its quote was verified as,
    // with its GPUs or, a CPU-only result, without (B300-10).
    let cpu_tee = if occam_shared::gpu_evidence::COMPOSITES.contains(&inputs.tee_type) {
        inputs.tee_type.cpu_tee()?
    } else {
        inputs.tee_type
    };
    // Was `measurement_hex(..).unwrap_or_default()`: a malformed answer gave a
    // result whose measurement was the empty string. No result instead.
    let Some(cpu) = cpu_claims(inputs.verify_json, cpu_tee, inputs.tcb_status) else {
        tracing::error!(%enclave_id, "attest: no result issued - the verifier named no usable measurement");
        return None;
    };
    claims.cpu_claims = cpu;
    // Every result names the policy that decided it. `no-policy` was written
    // here until 2026-09-28; the handler now refuses before reaching this
    // point (`unsigned_decision`), and this refuses again rather than sign one.
    let Some((policy_id, outcome)) = &inputs.policy else {
        tracing::error!(%enclave_id, "attest: no result issued - no policy decided");
        return None;
    };
    claims.policy_id = *policy_id;
    claims.policy_result = if outcome.pass { "pass" } else { "fail" }.to_string();
    claims.policy.clone_from(&inputs.signed_policy);
    // Only reached with a verified quote, and the quote was verified against
    // the keyed binding whenever a key was sent - so this names a key the
    // hardware vouched for, in a result the measured decision plane signs.
    claims.enclave_encryption_key = inputs.encryption_key.map(occam_shared::crypto::base64url_encode);
    claims.enclave_encryption_key_xwing = inputs.encryption_key_xwing.map(occam_shared::crypto::base64url_encode);
    claims.enclave_encryption_key_mlkem1024p384 =
        inputs.encryption_key_mlkem1024p384.map(occam_shared::crypto::base64url_encode);
    // Only reached with a quote verified against binding v2 when this is
    // true (S-NONCEROW): the hardware signed the Relying Party's nonce. Never
    // written without a nonce to vouch for.
    claims.eat_nonce_bound = inputs.nonce_bound && claims.eat_nonce.is_some();
    if let Some(gpu) = gpu {
        if let Err(refused) = into_composite(&mut claims, issuer, gpu) {
            tracing::error!(%enclave_id, %refused, "attest: no result issued - the composite's GPU claims are refused");
            return None;
        }
    }
    Some(claims)
}

/// Build and sign the Attestation Result.
///
/// This is the product's output. `jwt: None` was hard-coded here, and
/// `emit_attestation_jwt` had no call site at all - it was dead code behind
/// `#![allow(dead_code)]`, which is why `GET /attestations/:id/jwt` read a
/// column nothing ever wrote and answered 404 every time.
async fn issue_result(state: &AppState, inputs: ResultInputs<'_>) -> Option<IssuedResult> {
    let claims = result_claims(&state.issuer, &state.region, &state.attestation_audience, &inputs)?;
    let policy = inputs.policy;

    let jti = claims.jti;
    let expires_at = chrono::DateTime::from_timestamp(claims.exp, 0).unwrap_or_else(Utc::now);

    match emit_result(&state.result_signer, &claims).await {
        Ok(jwt) => Some(IssuedResult {
            jwt,
            jti,
            expires_at,
            policy_id: policy.as_ref().map(|(id, _)| *id),
            policy_result: policy
                .as_ref()
                .and_then(|(_, o)| serde_json::to_value(o).ok()),
        }),
        Err(e) => {
            // SECURITY: no result is better than an unsigned one. The record
            // is still written, so the failed issuance is visible.
            tracing::error!(error = %e, "attest: could not sign the attestation result");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The verifier's `measurement_id` at each length it can send.
    fn verifier_answer(measurement: &[u8]) -> serde_json::Value {
        serde_json::json!({
            "measurement_id": occam_shared::crypto::base64url_encode(measurement),
            "signer_id": occam_shared::crypto::base64url_encode(&[0x11; 48]),
            "tee_type": "SEV_SNP",
            "tcb_status": "NotPublished",
        })
    }

    /// Profile v2: an SEV-SNP result names the whole 48-byte measurement, 96
    /// hex characters, and the policy-engine request carries the same value.
    #[test]
    fn an_snp_result_carries_the_full_96_hex_measurement() {
        let answer = verifier_answer(&[0xAB; 48]);
        let cpu = cpu_claims(&answer, TeeType::SevSnp, TcbStatus::NotPublished).unwrap();
        assert_eq!(cpu.measurement, "ab".repeat(48));
        assert_eq!(cpu.measurement.len(), 96);
        let request = evaluation_request(&answer).unwrap();
        assert_eq!(request.mrenclave_hex, "ab".repeat(48));
        assert_eq!(request.mrsigner_hex, "11".repeat(48));
    }

    /// A TDX answer's `intel_tcb` reaches the result's `cpu_claims` whole,
    /// and a malformed one is dropped rather than half-read (2026-10-02). The
    /// JSON is the shape verifier-svc's `VerifyResponse` serialises, with the
    /// values Intel's documents give the Xeon 6527P quote of 2026-09-30
    /// (`verifier-svc/tests/fixtures/intel/live/`).
    #[test]
    fn a_tdx_result_carries_intel_tcb_and_drops_a_malformed_one() {
        let mut answer = verifier_answer(&[0xAB; 48]);
        answer["intel_tcb"] = serde_json::json!({
            "fmspc": "70a06d070000", "pce_id": "0000", "pce_svn": 13,
            "sgx_tcb_components": [8, 8, 2, 2, 7, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0],
            "tee_tcb_svn": "09030800000000000000000000000000",
            "tcb_info": { "id": "TDX", "issue_date": "2026-09-30T10:28:38Z",
                          "next_update": "2026-10-30T10:28:38Z", "tcb_evaluation_data_number": 20 },
            "level": { "status": "UpToDate", "tcb_date": "2025-08-13T00:00:00Z" },
            "tdx_module": { "version": 3, "svn": 9, "status": "UpToDate", "tcb_date": "2025-08-13T00:00:00Z" },
            "qe_status": "UpToDate"
        });
        let cpu = cpu_claims(&answer, TeeType::Tdx, TcbStatus::UpToDate).unwrap();
        let d = cpu.intel_tcb.expect("intel_tcb carried into cpu_claims");
        assert_eq!(d.fmspc, "70a06d070000");
        assert_eq!(d.level.status, "UpToDate");
        assert_eq!(d.tdx_module.as_ref().map(|m| (m.version, m.svn)), Some((3, 9)));
        assert!(cpu.snp_tcb.is_none());
        // And on the wire, next to the measurement, as a Relying Party reads it.
        let wire = serde_json::to_value(occam_shared::CpuClaims { intel_tcb: Some(d), ..cpu }).unwrap();
        assert_eq!(wire["intel_tcb"]["tcb_info"]["tcb_evaluation_data_number"], 20);

        answer["intel_tcb"] = serde_json::json!({ "fmspc": 7 });
        assert!(cpu_claims(&answer, TeeType::Tdx, TcbStatus::UpToDate).unwrap().intel_tcb.is_none());
        let snp = verifier_answer(&[0xAB; 48]);
        assert!(cpu_claims(&snp, TeeType::SevSnp, TcbStatus::NotPublished).unwrap().intel_tcb.is_none());
    }

    /// F-SIGNTCB: the signing VCEK's level verifier-svc names reaches
    /// `cpu_claims.snp_tcb.signing` as it was answered, and an answer without
    /// it (a verifier-svc of before) gives a result without the key.
    #[test]
    fn the_signing_level_reaches_the_result_and_is_absent_when_not_answered() {
        let level = |ucode: u8| serde_json::json!({ "fmc": 0, "bl": 9, "tee": 0, "snp": 23, "ucode": ucode });
        let mut answer = verifier_answer(&[0xAB; 48]);
        answer["snp_tcb"] = serde_json::json!({
            "reported": level(10), "current": level(71), "committed": level(71), "launch": level(71),
            "signing": level(10)
        });
        let cpu = cpu_claims(&answer, TeeType::SevSnp, TcbStatus::NotPublished).unwrap();
        let signing = cpu.snp_tcb.and_then(|l| l.signing).expect("the signing level carried");
        assert_eq!((signing.fmc, signing.ucode), (Some(0), 10));
        let wire = serde_json::to_value(&cpu).unwrap();
        assert_eq!(wire["snp_tcb"]["signing"], level(10));

        answer["snp_tcb"]
            .as_object_mut()
            .expect("an object")
            .remove("signing");
        let cpu = cpu_claims(&answer, TeeType::SevSnp, TcbStatus::NotPublished).unwrap();
        assert!(cpu.snp_tcb.expect("levels").signing.is_none());
        let wire = serde_json::to_value(&cpu).unwrap();
        assert!(wire["snp_tcb"].get("signing").is_none(), "absent, not null");
    }

    /// S-PLATINFO: the platform and its warnings reach the result as the
    /// verifier answered them; an answer without them, or with a block that
    /// does not read, gives a result without the key.
    #[test]
    fn the_platforms_warnings_reach_the_result_and_are_absent_when_not_answered() {
        let mut answer = verifier_answer(&[0xAB; 48]);
        let wire = |answer: &serde_json::Value| {
            serde_json::to_value(cpu_claims(answer, TeeType::SevSnp, TcbStatus::NotPublished).unwrap()).unwrap()
        };
        assert!(wire(&answer).get("snp_platform").is_none(), "absent, not null");
        let said = serde_json::json!({ "ecc": true, "rapl_disabled": false, "warnings": ["rapl_enabled"] });
        answer["snp_platform"] = said.clone();
        assert_eq!(wire(&answer)["snp_platform"], said);
        answer["snp_platform"]["warnings"] = serde_json::json!(["x"]);
        assert!(wire(&answer).get("snp_platform").is_none());
    }

    /// TCB-POSTURE: the verifier's `tcb_posture` reaches `cpu_claims` as it
    /// was answered, field for field; an answer without it gives a result
    /// without the key (absent, not null), and a malformed one is dropped.
    #[test]
    fn the_posture_reaches_the_result_as_answered_and_is_absent_otherwise() {
        let mut answer = verifier_answer(&[0xAB; 48]);
        let posture = serde_json::json!({
            "baseline": { "revision": 1, "digest": "ab".repeat(32) },
            "generation": "Turin",
            "level": "lowest_of_committed_launch_signing",
            "verdict": "behind",
            "advisories": [ { "id": "AMD-SB-3059", "status": "behind", "missing": { "snp": 8 } } ]
        });
        answer["tcb_posture"] = posture.clone();
        let cpu = cpu_claims(&answer, TeeType::SevSnp, TcbStatus::NotPublished).unwrap();
        let wire = serde_json::to_value(&cpu).unwrap();
        assert_eq!(wire["tcb_posture"], posture);

        answer.as_object_mut().expect("an object").remove("tcb_posture");
        let wire = serde_json::to_value(cpu_claims(&answer, TeeType::SevSnp, TcbStatus::NotPublished).unwrap()).unwrap();
        assert!(wire.get("tcb_posture").is_none(), "absent, not null");

        answer["tcb_posture"] = serde_json::json!({ "verdict": "fine" });
        let cpu = cpu_claims(&answer, TeeType::SevSnp, TcbStatus::NotPublished).unwrap();
        assert!(cpu.tcb_posture.is_none(), "a malformed posture is dropped");
    }

    /// TCB-POSTURE P3: the record keeps a platform id of 64 lowercase hex
    /// characters and a posture that reads as one, and nothing else.
    #[test]
    fn the_record_keeps_a_well_formed_platform_id_and_posture_only() {
        let mut answer = verifier_answer(&[0xAB; 48]);
        assert_eq!(recorded_posture(&answer), (None, None));
        answer["platform_id"] = serde_json::json!("ab".repeat(32));
        answer["tcb_posture"] = serde_json::json!({
            "baseline": null, "level": "intel_tcb_level", "verdict": "current", "advisories": []
        });
        let (pid, posture) = recorded_posture(&answer);
        assert_eq!(pid.as_deref(), Some("ab".repeat(32).as_str()));
        assert_eq!(posture.expect("a posture").verdict, occam_shared::tcb_baseline::PostureVerdict::Current);
        for bad in ["AB".repeat(32), "ab".repeat(31), format!("{}g", "a".repeat(63)), "ab".repeat(33)] {
            answer["platform_id"] = serde_json::json!(bad);
            assert_eq!(recorded_posture(&answer).0, None, "{bad}");
        }
        answer["tcb_posture"] = serde_json::json!({ "verdict": "current" });
        assert!(recorded_posture(&answer).1.is_none(), "a malformed posture is not kept");
    }

    /// TCB-POSTURE P3: a platform's first posture and every change of
    /// verdict are audited; the same verdict again is not. The details name
    /// the platform, both verdicts, the bulletins behind, the revision, the
    /// generation and the attestation.
    #[test]
    fn a_posture_change_is_audited_with_its_details() {
        use occam_shared::tcb_baseline::PostureVerdict;
        assert!(posture_changed(None, PostureVerdict::Current));
        assert!(posture_changed(Some("current"), PostureVerdict::Behind));
        assert!(posture_changed(Some("behind"), PostureVerdict::Unknown));
        assert!(!posture_changed(Some("behind"), PostureVerdict::Behind));
        let posture: occam_shared::tcb_baseline::TcbPosture = serde_json::from_value(serde_json::json!({
            "baseline": { "revision": 7, "digest": "cd".repeat(32) },
            "generation": "Turin",
            "level": "lowest_of_committed_launch_signing",
            "verdict": "behind",
            "advisories": [
                { "id": "AMD-SB-3059", "status": "behind", "missing": { "snp": 8 } },
                { "id": "AMD-SB-9", "status": "met" },
                { "id": "AMD-SB-10", "status": "behind", "missing": { "ucode": 99 } }
            ]
        }))
        .expect("a posture");
        let id = Uuid::from_u128(9);
        assert_eq!(
            posture_change_details(&"ab".repeat(32), Some("current"), &posture, id),
            format!(
                "platform_id:{} from:current to:behind behind:AMD-SB-3059,AMD-SB-10 baseline_revision:7 \
                 generation:Turin attestation_id:{id}",
                "ab".repeat(32)
            )
        );
        let mut none = posture;
        none.baseline = None;
        none.generation = None;
        none.advisories.clear();
        none.verdict = PostureVerdict::Unknown;
        assert_eq!(
            posture_change_details("x", None, &none, id),
            format!("platform_id:x from:none to:unknown behind:none baseline_revision:none generation:none attestation_id:{id}")
        );
    }

    /// TCB-POSTURE P3: the handler's wiring, read in its source (it runs
    /// only against a database): the posture's entry is filed under the
    /// system tenant, between the attestation's entry and the record, and the
    /// record binds the platform and the posture as its last two columns.
    #[test]
    fn the_handler_audits_a_posture_change_before_the_record_and_stores_both() {
        let src = include_str!("attest.rs");
        let handler = &src[..src.find("#[cfg(test)]").expect("the tests")];
        let attestation_entry = handler.find("action: audit_action,").expect("the attestation's entry");
        let change = handler.find("action: AuditAction::PlatformPostureChanged,").expect("the change's entry");
        let insert = handler.find("INSERT INTO attestation_records").expect("the record");
        assert!(attestation_entry < change && change < insert, "entry, change, record");
        let around = &handler[change.saturating_sub(400)..change];
        assert!(around.contains("tenant_id: occam_shared::types::SYSTEM_TENANT_ID,"), "{around}");
        assert!(around.contains("posture_changed(previous.as_deref(), posture.verdict)"), "{around}");
        // TCB-POSTURE P8b appended `posture_compliance` after them ($18).
        assert!(handler.contains("latency_ms, platform_id, tcb_posture, posture_compliance) \\"));
        assert!(handler.contains("$14, $15, $16, $17, $18)"));
        let binds = &handler[insert..];
        let latency = binds.find(".bind(latency_ms)").expect("latency");
        let pid = binds.find(".bind(&platform_id)").expect("the platform id bound");
        let posture = binds.find(".bind(tcb_posture_json)").expect("the posture bound");
        assert!(latency < pid && pid < posture, "bound in column order");
        assert!(handler.contains("let (platform_id, tcb_posture) = recorded_posture(&verify_json);"));
    }

    /// The previous verdict is the enclave's own on that platform: read per
    /// platform alone, two enclaves of one platform holding two verdicts
    /// (each judged on its launch TCB) made `platform.posture_changed`
    /// alternate on every attestation. The handler binds the platform, then
    /// the enclave.
    #[test]
    fn the_previous_verdict_is_read_for_the_enclave_on_its_platform() {
        assert!(
            PREVIOUS_POSTURE_VERDICT_SQL.contains("WHERE platform_id = $1 AND enclave_id = $2 AND tcb_posture IS NOT NULL"),
            "{PREVIOUS_POSTURE_VERDICT_SQL}"
        );
        let src = include_str!("attest.rs");
        let handler = &src[..src.find("#[cfg(test)]").expect("the tests")];
        let read = handler.find("sqlx::query_scalar(PREVIOUS_POSTURE_VERDICT_SQL)").expect("the read");
        let binds = &handler[read..read + 160];
        let pid = binds.find(".bind(pid)").expect("the platform bound");
        let enclave = binds.find(".bind(req.enclave_id)").expect("the enclave bound");
        assert!(pid < enclave, "{binds}");
    }

    /// That read failing is a 503 through `rest::read_unavailable`, as every
    /// failed read of this crate, and not a 500: read in the handler's
    /// source, between the read and the record.
    #[test]
    fn a_previous_posture_that_cannot_be_read_is_a_503() {
        let src = include_str!("attest.rs");
        let handler = &src[..src.find("#[cfg(test)]").expect("the tests")];
        let read = handler.find("sqlx::query_scalar(PREVIOUS_POSTURE_VERDICT_SQL)").expect("the read");
        let record = handler.find("INSERT INTO attestation_records").expect("the record");
        let between = &handler[read..record];
        assert!(
            between.contains("Err(e) => return crate::rest::read_unavailable(\"enclave's previous posture\", &e),"),
            "{between}"
        );
        assert!(!between.contains("INTERNAL_SERVER_ERROR"), "{between}");
    }

    /// A TDX answer's `tdx_registers` reach `cpu_claims.tdx` (2026-10-02):
    /// `measurement` is their digest, and these say which register a
    /// mismatch is in. A malformed block is dropped whole; SEV-SNP has none.
    #[test]
    fn a_tdx_result_carries_its_registers_and_drops_a_malformed_block() {
        let mut answer = verifier_answer(&[0xAB; 48]);
        answer["tdx_registers"] = serde_json::json!({
            "mrtd": "26".repeat(48), "rtmr0": "59".repeat(48), "rtmr1": "23".repeat(48),
            "rtmr2": "f8".repeat(48), "rtmr3": "00".repeat(48)
        });
        let cpu = cpu_claims(&answer, TeeType::Tdx, TcbStatus::UpToDate).unwrap();
        let r = cpu.tdx.as_ref().expect("tdx_registers carried into cpu_claims.tdx");
        assert_eq!(r.rtmr1, "23".repeat(48));
        assert_eq!(cpu.measurement, "ab".repeat(48), "the measurement is still the verifier's digest");
        let wire = serde_json::to_value(&cpu).unwrap();
        assert_eq!(wire["tdx"]["rtmr2"], "f8".repeat(48));

        answer["tdx_registers"] = serde_json::json!({ "mrtd": 7 });
        assert!(cpu_claims(&answer, TeeType::Tdx, TcbStatus::UpToDate).unwrap().tdx.is_none());
        let snp = verifier_answer(&[0xAB; 48]);
        let snp = cpu_claims(&snp, TeeType::SevSnp, TcbStatus::NotPublished).unwrap();
        assert!(serde_json::to_value(&snp).unwrap().get("tdx").is_none(), "absent, not null");
    }

    /// 32 bytes stay 32 (a SHA-256 value is whole at 32 - a GPU measurement
    /// today, SGX's until it was removed on 2026-10-02); any other length is
    /// no measurement at all, so neither an evaluation nor a result is built.
    #[test]
    fn a_measurement_of_neither_32_nor_48_bytes_is_refused() {
        let short = verifier_answer(&[0xCD; 32]);
        assert_eq!(
            cpu_claims(&short, TeeType::NvidiaB300Cc, TcbStatus::UpToDate).unwrap().measurement,
            "cd".repeat(32)
        );
        for bad in [vec![], vec![1u8; 31], vec![1; 33], vec![1; 47], vec![1; 64]] {
            let answer = verifier_answer(&bad);
            assert!(cpu_claims(&answer, TeeType::SevSnp, TcbStatus::UpToDate).is_none());
            assert!(evaluation_request(&answer).is_none());
        }
    }

    #[test]
    fn no_deciding_policy_gives_the_fallback() {
        assert_eq!(result_ttl_secs(None), ATTESTATION_TTL_SECS);
    }

    #[test]
    fn a_policy_in_range_governs_the_lifetime() {
        assert_eq!(result_ttl_secs(Some(900)), 900);
        assert_eq!(result_ttl_secs(Some(7200)), 7200);
        // A policy asking for the fallback's value gets it because it asked,
        // not because it was ignored - the 900 above is what tells the two apart.
        assert_eq!(result_ttl_secs(Some(3600)), 3600);
    }

    #[test]
    fn the_bounds_are_inclusive() {
        assert_eq!(result_ttl_secs(Some(60)), 60);
        assert_eq!(result_ttl_secs(Some(86_400)), 86_400);
    }

    #[test]
    fn a_policy_outside_the_bounds_is_clamped_not_ignored() {
        assert_eq!(result_ttl_secs(Some(59)), 60);
        assert_eq!(result_ttl_secs(Some(0)), 60);
        assert_eq!(result_ttl_secs(Some(-5)), 60);
        assert_eq!(result_ttl_secs(Some(31_536_000)), 86_400);
        assert_eq!(result_ttl_secs(Some(i32::MAX)), 86_400);
    }

    #[test]
    fn the_fallback_is_itself_within_the_bounds() {
        assert!(occam_shared::policy_rules::ATTESTATION_TTL_SECS.contains(&ATTESTATION_TTL_SECS));
    }

    /// B300-13b: the evaluation request of a composite carries the GPUs held,
    /// one fact per GPU by the shared projection; without GPUs it is the CPU
    /// request, byte for byte.
    ///
    /// To watch it fail: write `gpus: None` or `gpus: Some(Vec::new())` in
    /// `evaluation_request_with_gpus`.
    #[test]
    fn evaluation_request_with_gpus_carries_the_held_appraisal() {
        let answer = verifier_answer(&[0xAB; 48]);
        let appraisal = crate::jwt::composite_tests::appraisal(&[2, 5]);
        let with = evaluation_request_with_gpus(&answer, Some(&appraisal)).expect("a request");
        assert_eq!(with.gpus, Some(appraisal.policy_facts()));
        assert_eq!(with.gpus.as_ref().map(|g| (g[0].index, g[1].index)), Some((2, 5)));
        let without = evaluation_request_with_gpus(&answer, None).expect("a request");
        assert_eq!(without.gpus, None);
        assert_eq!(
            serde_json::to_vec(&without).expect("serialises"),
            serde_json::to_vec(&evaluation_request(&answer).expect("a request")).expect("serialises"),
        );
        assert!(serde_json::to_value(&without).expect("serialises").get("gpus").is_none(), "absent, not null");
    }

    /// TCB-POSTURE P8: the evaluation request carries the posture the result
    /// carries, read by the same function, so that the policy and the result
    /// cannot see different postures; without one it is absent from the body
    /// (a CPU request's bytes kept), and a malformed one is none.
    ///
    /// To watch it fail: write `tcb_posture: None` in
    /// `evaluation_request_with_gpus`.
    #[test]
    fn tcb_posture_p8_the_evaluation_request_carries_the_results_posture() {
        let mut answer = verifier_answer(&[0xAB; 48]);
        let plain = serde_json::to_vec(&evaluation_request(&answer).expect("a request")).expect("serialises");
        assert!(!String::from_utf8_lossy(&plain).contains("tcb_posture"), "absent, not null");
        answer["tcb_posture"] = serde_json::json!({
            "baseline": { "revision": 2, "digest": "ab".repeat(32) },
            "generation": "Turin",
            "level": "lowest_of_committed_launch_signing",
            "verdict": "behind",
            "advisories": [ { "id": "AMD-SB-3059", "status": "behind", "missing": { "snp": 8 } } ]
        });
        let request = evaluation_request(&answer).expect("a request");
        let cpu = cpu_claims(&answer, TeeType::SevSnp, TcbStatus::NotPublished).unwrap();
        assert_eq!(request.tcb_posture, cpu.tcb_posture, "the policy judges the result's posture");
        assert_eq!(
            request.tcb_posture.as_ref().map(|p| p.verdict),
            Some(occam_shared::tcb_baseline::PostureVerdict::Behind)
        );
        answer["tcb_posture"] = serde_json::json!({ "verdict": "fine" });
        assert!(evaluation_request(&answer).expect("a request").tcb_posture.is_none());
    }

    /// TCB-POSTURE P8b: the record keeps the deciding policy's report
    /// outcome as policy-engine answered it, and nothing without one; the
    /// WARN line is written for a requirement not met only.
    ///
    /// To watch it fail: make `recorded_compliance` answer `None`, or
    /// `compliance_log_line` answer for a met outcome.
    #[test]
    fn tcb_posture_p8b_the_record_keeps_the_report_outcome_and_warns_when_not_met() {
        use occam_shared::tcb_posture_requirement::PostureCompliance;
        let outcome = |met: bool| PostureCompliance {
            mode: "report".to_owned(),
            met,
            reason: (!met).then(|| "TCB posture requirement not met: advisory AMD-SB-3059 is behind".to_owned()),
            baseline_revision: Some(2),
        };
        let decided = |c: Option<PostureCompliance>| {
            let id = Uuid::from_u128(7);
            (id, PolicyResult { pass: true, policy_id: id, fail_reason: None, posture_compliance: c })
        };
        assert_eq!(recorded_compliance(None), None);
        assert_eq!(recorded_compliance(Some(&decided(None))), None);
        assert_eq!(recorded_compliance(Some(&decided(Some(outcome(false))))), Some(outcome(false)));
        let mut other = outcome(false);
        other.mode = "current".to_owned();
        assert_eq!(recorded_compliance(Some(&decided(Some(other)))), None, "only a report outcome is kept");
        assert_eq!(compliance_log_line(None), None);
        assert_eq!(compliance_log_line(Some(&outcome(true))), None, "a met outcome writes no line");
        let line = compliance_log_line(Some(&outcome(false))).expect("a line");
        assert!(line.contains("AMD-SB-3059"), "{line}");
        // The record's column is bound last, $18, after the posture.
        let source = include_str!("attest.rs").replace("\r\n", "\n");
        assert!(source.contains(
            "latency_ms, platform_id, tcb_posture, posture_compliance) \\\n         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)"
        ));
        assert!(source.contains("    .bind(tcb_posture_json)\n    // TCB-POSTURE P8b, appended last"));
        // The signed path keeps the outcome the signed route answered.
        assert!(source.contains(
            "fail_reason: outcome.fail_reason,\n                        posture_compliance: outcome.posture_compliance,"
        ));
    }

    /// B300-13b: only an appraisal `composite_part` held is judged; a refused
    /// answer or no GPU is none.
    ///
    /// To watch it fail: read the verifier's `gpu` answer instead of what
    /// `composite_part` held, or treat a refusal as a held appraisal.
    #[test]
    fn held_gpus_reads_only_a_held_appraisal() {
        let appraisal = crate::jwt::composite_tests::appraisal(&[0, 7]);
        let held: Result<Option<GpuAppraisal>, &'static str> = Ok(Some(appraisal.clone()));
        assert_eq!(held_gpus(&held), Some(&appraisal));
        assert_eq!(held_gpus(&Ok(None)), None);
        assert_eq!(held_gpus(&Err("the verifier's GPUs are not the evidence sent, in its order")), None);
    }

    /// B300-13b: the handler holds the verifier's GPUs once, before the
    /// policy, through [`accepted_gpus_of`] and on the verifier's verdict,
    /// and hands the same value to both evaluations and to the result. Read
    /// in `attest_handler`'s source, as CLAIM-75's tests read `main`: a
    /// second hold (`composite_part` called in the handler), the hold asked
    /// on another verdict than the verifier's, a `None` handed to either
    /// evaluation, or a result built from another value would let the policy
    /// and the result see different GPUs, or a result claim GPUs nothing
    /// held.
    ///
    /// To watch it fail: pass `!verify_success` to `accepted_gpus_of`, pass
    /// `None` to `evaluate_signed_policy` or to `evaluate_policy`, or call
    /// `composite_part` again where the result is built.
    #[test]
    fn the_handler_judges_and_claims_the_same_gpus() {
        let source = include_str!("attest.rs").replace("\r\n", "\n");
        let body = source
            .split("\nasync fn attest_handler(")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("attest_handler is in the file");
        assert_eq!(body.matches("composite_part(").count(), 0, "the GPUs held in the handler itself");
        let call = "accepted_gpus_of(verify_success, req.tee_type, req.co_attestation.as_ref(), &verify_json);";
        assert_eq!(body.matches("accepted_gpus_of(").count(), 1, "the GPUs held once");
        assert_eq!(body.matches(call).count(), 1, "the GPUs held on another verdict or request");
        let verdict = "let mut verify_success = verifier_passed;";
        let passed = body.find(verdict).expect("the verifier's verdict") + verdict.len();
        let held = body.find(call).expect("held");
        assert!(passed < held, "the GPUs held before the verifier's verdict is read");
        assert!(
            !body[passed..held].contains("verify_success ="),
            "the verdict the GPUs are held on is not the verifier's"
        );
        let signed = body
            .find("evaluate_signed_policy(&state, tenant_id, &verify_json, held_gpus(&accepted_gpus))")
            .expect("the signed evaluation judges the held GPUs");
        let legacy = body
            .find("evaluate_policy(&state, tenant_id, policy_id, &verify_json, held_gpus(&accepted_gpus))")
            .expect("the legacy evaluation judges the held GPUs");
        assert!(held < signed && signed < legacy, "the GPUs held after a policy judged");
        let inputs = body.find("ResultInputs {").expect("the result is built");
        assert!(legacy < inputs);
        assert!(body[inputs..].contains("gpu: accepted_gpus,"), "the result claims another value");
    }

    /// B300-13b: the GPUs are held only on the verifier's pass, and to the
    /// evidence the request sent: a verifier that did not pass holds none,
    /// whatever its answer carries, so that neither policy nor result sees
    /// GPUs of a refused verification; one that passed holds what
    /// `composite_part` admits, the indices read from the request and never
    /// from the verifier's answer.
    ///
    /// To watch it fail: invert or drop the `verifier_passed` guard of
    /// `accepted_gpus_of`, or read the indices sent from the verifier's
    /// answer.
    #[test]
    fn accepted_gpus_are_held_only_on_the_verifiers_pass() {
        let gpu = crate::jwt::composite_tests::appraisal(&[0, 7]);
        let mut answer = verifier_answer(&[0xAB; 48]);
        answer["cpu_tee_type"] = serde_json::json!("SEV_SNP");
        answer["gpu"] = serde_json::to_value(&gpu).expect("serialises");
        let evidence = |index: u8| occam_shared::gpu_evidence::GpuEvidence {
            index,
            report: "AA".into(),
            cert_chain: "AA".into(),
            nonce: "00".repeat(32),
            arch: "BLACKWELL".into(),
        };
        let sent = occam_shared::gpu_evidence::CoAttestation { gpu_evidence: vec![evidence(0), evidence(7)] };
        let composite = TeeType::SevSnpWithNvidiaGpu;
        assert_eq!(accepted_gpus_of(true, composite, Some(&sent), &answer), Ok(Some(gpu)));
        assert_eq!(accepted_gpus_of(false, composite, Some(&sent), &answer), Ok(None), "GPUs of a refused verification");
        assert_eq!(
            accepted_gpus_of(true, composite, None, &answer),
            Err("the verifier's GPUs are not the evidence sent, in its order"),
            "the indices sent read from elsewhere than the request"
        );
        let cpu = verifier_answer(&[0xAB; 48]);
        assert_eq!(accepted_gpus_of(true, TeeType::SevSnp, None, &cpu), Ok(None));
    }

    /// A policy-engine on 127.0.0.1 that records the path and the JSON body
    /// of every request it is sent, and answers the two evaluation routes as
    /// for a tenant without a signed set and a passing policy (lot B300-13b).
    async fn recording_policy_engine() -> (String, std::sync::Arc<std::sync::Mutex<Vec<(String, serde_json::Value)>>>) {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let record = std::sync::Arc::clone(&seen);
        let app = Router::new().fallback(move |uri: axum::http::Uri, Json(body): Json<serde_json::Value>| {
            let record = std::sync::Arc::clone(&record);
            async move {
                let path = uri.path().to_owned();
                let signed = path.ends_with("/signed-evaluate");
                record.lock().expect("the record").push((path, body));
                if signed {
                    Json(serde_json::json!({ "mode": "unsigned", "pass": false, "fail_reason": null, "policy": null }))
                } else {
                    Json(serde_json::json!({ "pass": true, "policy_id": Uuid::nil(), "fail_reason": null }))
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("a local port binds");
        let url = format!("http://{}", listener.local_addr().expect("a bound address"));
        tokio::spawn(async move { axum::serve(listener, app).await });
        (url, seen)
    }

    /// B300-13b: what policy-engine is actually sent. Both evaluations,
    /// signed and legacy, put on the wire the facts the shared projection
    /// gives of the GPUs held (`GpuAppraisal::policy_facts`), each GPU by its
    /// declared index, and no `gpus` key without GPUs: the request a stub
    /// policy-engine on 127.0.0.1 received, read back. Until this test the
    /// sister function was held alone, and either evaluation could have
    /// sent `None` with every test green.
    ///
    /// To watch it fail: pass `None` to `evaluation_request_with_gpus` in
    /// `evaluate_signed_policy` or in `evaluate_policy`.
    #[tokio::test]
    async fn both_evaluations_send_policy_engine_the_held_gpus() {
        let (url, seen) = recording_policy_engine().await;
        let mut state = crate::rest::tests::test_state();
        state.policy_engine_url = url;
        let (tenant, policy) = (Uuid::from_u128(7), Uuid::from_u128(9));
        let answer = verifier_answer(&[0xAB; 48]);
        let appraisal = crate::jwt::composite_tests::appraisal(&[2, 5]);
        let held: Result<Option<GpuAppraisal>, &'static str> = Ok(Some(appraisal.clone()));
        evaluate_signed_policy(&state, tenant, &answer, held_gpus(&held)).await.expect("the signed path answered");
        evaluate_policy(&state, tenant, policy, &answer, held_gpus(&held)).await.expect("the legacy path answered");
        evaluate_signed_policy(&state, tenant, &answer, None).await.expect("the signed path answered");
        evaluate_policy(&state, tenant, policy, &answer, None).await.expect("the legacy path answered");

        let seen = seen.lock().expect("the record").clone();
        let (signed, legacy) = ("/api/v1/policies/signed-evaluate".to_owned(), format!("/api/v1/policies/{policy}/evaluate"));
        let paths: Vec<String> = seen.iter().map(|(p, _)| p.clone()).collect();
        assert_eq!(paths, vec![signed.clone(), legacy.clone(), signed, legacy]);
        let facts = serde_json::to_value(appraisal.policy_facts()).expect("serialises");
        assert_eq!(facts.as_array().map(Vec::len), Some(2));
        assert_eq!(seen[0].1.get("gpus"), Some(&facts), "the signed evaluation was sent other GPUs");
        assert_eq!(seen[1].1.get("gpus"), Some(&facts), "the legacy evaluation was sent other GPUs");
        assert_eq!(seen[0].1["gpus"][1]["index"], 5, "a GPU sent by its position");
        assert_eq!(seen[2].1.get("gpus"), None, "a CPU evaluation's body moved");
        assert_eq!(seen[3].1.get("gpus"), None, "a CPU evaluation's body moved");
    }
}

#[cfg(test)]
mod relying_party_nonce_tests {
    use super::{relying_party_nonce_refusal, AttestRequest};
    use axum::http::StatusCode;
    use occam_shared::relying_party_nonce::{MAX_CHARS, MIN_CHARS};
    use occam_shared::{ErrorResponse, OccamErrorCode};

    /// The vectors `occam_shared::relying_party_nonce`, the agent and the SDK
    /// are held to, and the body an agent sends (`attest_request`).
    const FIXTURE: &str = include_str!("../../../shared/tests/fixtures/relying_party_nonce.json");

    fn fixture() -> serde_json::Value {
        serde_json::from_str(FIXTURE).expect("the fixture is JSON")
    }

    /// The agent's real body, with `nonce` replaced by `nonce`, as this
    /// service's extractor parses it.
    fn request_with(nonce: &serde_json::Value) -> AttestRequest {
        let mut body = fixture()["attest_request"]["body"].clone();
        body["nonce"] = nonce.clone();
        serde_json::from_value(body).expect("api-gw reads the agent's body")
    }

    /// Every vector, in the body an agent sends: an accepted nonce passes,
    /// any other is answered 400 `OCCAM_ERR_014` with a message that states
    /// the bound (2026-10-06).
    #[tokio::test]
    async fn an_out_of_bounds_nonce_in_the_agents_body_is_a_400_naming_the_bound() {
        let v = fixture();
        let vectors = v["vectors"].as_array().expect("vectors");
        assert!(vectors.len() >= 20, "the fixture holds its vectors");
        for case in vectors {
            let answer = relying_party_nonce_refusal(&request_with(&case["nonce"]));
            if case["refusal"].is_null() {
                assert!(answer.is_none(), "refused: {case}");
                continue;
            }
            let answer = answer.unwrap_or_else(|| panic!("accepted: {case}"));
            assert_eq!(answer.status(), StatusCode::BAD_REQUEST, "{case}");
            let body = axum::body::to_bytes(answer.into_body(), 1 << 16)
                .await
                .expect("a body");
            let parsed: ErrorResponse =
                serde_json::from_slice(&body).expect("the shared ErrorResponse");
            assert_eq!(parsed.error_code, OccamErrorCode::ValidationFailed, "{case}");
            assert!(parsed.message.contains("11 to 86 characters"), "{}", parsed.message);
            assert!(parsed.message.contains("8 to 64 bytes"), "{}", parsed.message);
        }
    }

    /// No nonce, absent or `null`, is no refusal: the result then carries
    /// none, and a Relying Party that requires one refuses it.
    #[test]
    fn a_request_without_a_nonce_is_not_refused_for_it() {
        let mut body = fixture()["attest_request"]["body"].clone();
        body.as_object_mut().expect("an object").remove("nonce");
        let absent: AttestRequest = serde_json::from_value(body).expect("no nonce parses");
        assert!(absent.nonce.is_none());
        assert!(relying_party_nonce_refusal(&absent).is_none());
        let null = request_with(&serde_json::Value::Null);
        assert!(null.nonce.is_none());
        assert!(relying_party_nonce_refusal(&null).is_none());
    }

    /// The OpenAPI document states the bound the handler applies.
    #[test]
    fn the_openapi_document_states_the_nonces_bound() {
        let spec: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../product-documentation/attestation-service/reference/openapi.json"
        ))
        .expect("openapi.json is JSON");
        let nonce = &spec["components"]["schemas"]["AttestRequest"]["properties"]["nonce"];
        assert_eq!(nonce["minLength"].as_u64(), u64::try_from(MIN_CHARS).ok());
        assert_eq!(nonce["maxLength"].as_u64(), u64::try_from(MAX_CHARS).ok());
        let pattern = format!("^[A-Za-z0-9_-]{{{MIN_CHARS},{MAX_CHARS}}}$");
        assert_eq!(nonce["pattern"].as_str(), Some(pattern.as_str()));
    }
}

/// The deciding policy's lifetime, read or refused (Fable audit of
/// 2026-11-01).
#[cfg(test)]
mod policy_ttl_tests {
    use super::*;
    use occam_shared::audit_client::AuditClient;

    /// FABLE-LOT8: a read of the policy's lifetime that fails is an error,
    /// never the default lifetime; no policy is `Ok(None)` without a read.
    #[tokio::test]
    async fn a_failed_read_of_the_policys_lifetime_is_an_error() {
        let state = crate::rest::mrenclaves::test_state::with_audit(AuditClient::accept_all());
        let read = governing_policy_ttl(&state, Uuid::from_u128(1), Uuid::from_u128(2)).await;
        assert!(read.is_err(), "an unreachable database answered {read:?}, not an error");
        let none = governing_policy_ttl(&state, Uuid::from_u128(1), Uuid::nil()).await;
        assert!(matches!(none, Ok(None)), "no policy decided: no read, {none:?}");
    }

    /// FABLE-LOT8: the handler answers that error 503 through
    /// `read_unavailable` before any result is issued (read in the handler,
    /// which needs a database and a verifier to run).
    #[test]
    fn the_handler_refuses_a_lifetime_it_could_not_read() {
        let src = include_str!("attest.rs").replace("\r\n", "\n");
        let call = src
            .find("Some((policy_id, _)) if verify_success => match governing_policy_ttl(&state, tenant_id, *policy_id).await {")
            .expect("the handler reads the deciding policy's lifetime");
        let tail = &src[call..];
        let refused = tail
            .find("Err(e) => return crate::rest::read_unavailable(\"policy's attestation_ttl_secs\", &e),")
            .expect("a failed read is answered 503");
        let issued = tail.find("issue_result(").expect("the result issued after");
        assert!(refused < issued, "refused before any result is issued");
    }

    /// S-EVALROW2 (the core security audit of 2026-12-12): a signed
    /// decision's lifetime is the one policy-engine carried from the verified
    /// policy, bounded as a row's, and never the `policies` row read again.
    /// The handler keeps what the signed answer carried and takes it before
    /// the row's arm (read in the handler, which needs a database and a
    /// verifier to run); the conversion keeps every value `result_ttl_secs`
    /// would give the same row.
    ///
    /// To watch it fail: drop `signed_ttl.is_some()`'s arm from the
    /// handler's lifetime, or keep `None` for the signed answer's lifetime.
    #[test]
    fn s_evalrow2_a_signed_decision_takes_the_signed_lifetime_not_the_row() {
        let src = include_str!("attest.rs").replace("\r\n", "\n");
        let kept = src
            .find("                signed_ttl = outcome.attestation_ttl_secs;\n                signed_policy = outcome.policy;\n")
            .expect("the signed answer's lifetime is kept");
        let lifetime = src
            .find("    let policy_ttl = match policy.as_ref() {\n")
            .expect("the handler computes the result's lifetime");
        let signed_arm = src
            .find("        Some(_) if verify_success && signed_ttl.is_some() => signed_policy_ttl(signed_ttl),\n")
            .expect("a signed decision takes the signed lifetime");
        let row_arm = src
            .find("        Some((policy_id, _)) if verify_success => match governing_policy_ttl(")
            .expect("an unsigned decision reads the row");
        assert!(kept < lifetime, "the signed lifetime kept before the result's lifetime is computed");
        assert!(lifetime < signed_arm && signed_arm < row_arm, "the signed arm comes first");

        assert_eq!(signed_policy_ttl(None), None);
        for ttl in [60_u32, 120, 3600, 7200, 86_400] {
            let as_row = i32::try_from(ttl).expect("in range");
            assert_eq!(signed_policy_ttl(Some(ttl)), Some(as_row));
            assert_eq!(result_ttl_secs(signed_policy_ttl(Some(ttl))), result_ttl_secs(Some(as_row)));
        }
        assert_eq!(result_ttl_secs(signed_policy_ttl(Some(0))), 60, "a zero clamped as a row's");
        assert_eq!(result_ttl_secs(signed_policy_ttl(Some(u32::MAX))), 86_400, "above a day clamped to a day");
    }

    /// S-EVALROW2: policy-engine's answer is read with its lifetime, and an
    /// answer without it (a policy-engine of before) reads as none, so the
    /// row is read as before. Through the client the handler calls, against
    /// a stub on 127.0.0.1.
    #[tokio::test]
    async fn s_evalrow2_the_signed_answer_is_read_with_its_lifetime() {
        for (answer, expected) in [
            (
                serde_json::json!({ "mode": "signed", "pass": true, "fail_reason": null, "policy": null, "attestation_ttl_secs": 120 }),
                Some(120_u32),
            ),
            (serde_json::json!({ "mode": "signed", "pass": true, "fail_reason": null, "policy": null }), None),
        ] {
            let app = axum::Router::new().fallback(move || {
                let answer = answer.clone();
                async move { axum::Json(answer) }
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("a local port binds");
            let url = format!("http://{}", listener.local_addr().expect("a bound address"));
            tokio::spawn(async move { axum::serve(listener, app).await });
            let mut state = crate::rest::tests::test_state();
            state.policy_engine_url = url;
            let outcome = evaluate_signed_policy(&state, Uuid::from_u128(7), &verifier_answer_for_ttl(), None)
                .await
                .expect("the signed path answered");
            assert_eq!(outcome.attestation_ttl_secs, expected);
        }
    }

    /// A verifier's passing answer for a 48-byte measurement, as the
    /// handler hands it to the evaluation.
    fn verifier_answer_for_ttl() -> serde_json::Value {
        serde_json::json!({
            "measurement_id": occam_shared::crypto::base64url_encode(&[0xAB; 48]),
            "signer_id": occam_shared::crypto::base64url_encode(&[0x11; 48]),
            "tee_type": "SEV_SNP",
            "tcb_status": "NotPublished",
        })
    }
}

/// Q-NONCE503 (2026-11-13): a database that does not answer while the
/// nonce is spent is an error, answered 503, never a refused nonce.
#[cfg(test)]
mod nonce_outage_tests {
    use super::*;
    use occam_shared::audit_client::AuditClient;

    #[tokio::test]
    async fn an_unreachable_database_is_an_error_and_not_a_refused_nonce() {
        let state = crate::rest::mrenclaves::test_state::with_audit(AuditClient::accept_all());
        let spent = consume_nonce(&state, "a-nonce", Uuid::from_u128(1)).await;
        assert!(spent.is_err(), "an unreachable database answered {spent:?}, not an error");
    }
}

#[cfg(test)]
mod no_policy_tests {
    use super::{committed_key_agrees, unsigned_decision, xwing_key_agrees, NO_POLICY_REASON};
    use uuid::Uuid;

    /// An unsigned tenant's enclave bound to no policy is refused, with a
    /// reason, and no policy id to record; one bound to a policy is decided
    /// by it, as before.
    #[test]
    fn an_unbound_enclave_of_an_unsigned_tenant_is_refused_with_its_reason() {
        let (id, verdict) = unsigned_decision(None).expect_err("no policy must refuse");
        assert!(id.is_nil(), "the record writes a nil id as NULL");
        assert!(!verdict.pass);
        assert_eq!(verdict.fail_reason.as_deref(), Some(NO_POLICY_REASON));
        let bound = Uuid::from_u128(7);
        assert_eq!(unsigned_decision(Some(bound)).expect("bound decides"), bound);
    }

    /// The key a quote commits to must be the registered one; no committed
    /// key is not a mismatch.
    #[test]
    fn a_committed_key_must_equal_the_registered_one() {
        let key = [4u8; 65];
        let other = [5u8; 65];
        assert!(committed_key_agrees(Some(&key[..]), Some(&key[..])));
        assert!(!committed_key_agrees(Some(&key[..]), Some(&other[..])));
        assert!(!committed_key_agrees(Some(&key[..]), None));
        assert!(!committed_key_agrees(Some(&key[..]), Some(&[][..])));
        assert!(committed_key_agrees(None, Some(&key[..])));
        assert!(committed_key_agrees(None, None));
    }

    /// Fable audit of 2026-11-01: an enclave that registered an X-Wing key
    /// must commit to it; leaving it out is a downgrade to secret_wrap v1.
    #[test]
    fn a_registered_x_wing_key_must_be_named() {
        let key = [7u8; 1216];
        let other = [8u8; 1216];
        assert!(xwing_key_agrees(Some(&key[..]), Some(&key[..])));
        assert!(!xwing_key_agrees(Some(&key[..]), Some(&other[..])));
        assert!(!xwing_key_agrees(Some(&key[..]), None));
        assert!(!xwing_key_agrees(Some(&key[..]), Some(&[][..])));
        assert!(!xwing_key_agrees(None, Some(&key[..])), "the X-Wing key left out, admitted");
        assert!(xwing_key_agrees(None, None));
        assert!(xwing_key_agrees(None, Some(&[][..])));
    }
}

#[cfg(test)]
mod in_flight_revocation_tests {
    use super::still_attestable;

    /// A revocation that commits while an attestation is being verified must
    /// stop the result: the handler re-reads the locked row and refuses.
    #[test]
    fn a_revoked_or_vanished_enclave_gets_no_result() {
        assert!(!still_attestable(Some("revoked")));
        assert!(!still_attestable(None));
        assert!(still_attestable(Some("enrolled")));
        assert!(still_attestable(Some("verified")));
        assert!(still_attestable(Some("stale")));
    }
}

#[cfg(test)]
mod verifier_audit_tests {
    use super::verifier_audit_refused;
    use axum::http::StatusCode;
    use occam_shared::{ErrorResponse, OccamErrorCode};

    /// The body as verifier-svc writes it: the shared `ErrorResponse`,
    /// serialised, not a hand-written copy of its field names.
    fn body(code: OccamErrorCode) -> serde_json::Value {
        serde_json::to_value(ErrorResponse {
            error_code: code,
            message: "m".to_owned(),
            request_id: uuid::Uuid::nil(),
        })
        .expect("an ErrorResponse serialises")
    }

    /// Only verifier-svc's audit refusal is read as one. Any other failure
    /// stays a failed verification, as before 2026-09-28.
    #[test]
    fn only_a_503_carrying_the_audit_code_is_an_audit_refusal() {
        let refused = body(OccamErrorCode::AuditUnavailable);
        assert!(verifier_audit_refused(StatusCode::SERVICE_UNAVAILABLE, &refused));
        assert!(!verifier_audit_refused(StatusCode::BAD_REQUEST, &refused));
        assert!(!verifier_audit_refused(StatusCode::OK, &refused));
        assert!(!verifier_audit_refused(
            StatusCode::SERVICE_UNAVAILABLE,
            &body(OccamErrorCode::KmsUnavailable)
        ));
        assert!(!verifier_audit_refused(
            StatusCode::SERVICE_UNAVAILABLE,
            &serde_json::json!({})
        ));
    }
}

#[cfg(test)]
mod engine_failure_tests {
    use super::{engine_failure, policy_engine_unavailable, EngineFailure};
    use axum::http::StatusCode;

    /// Only a 503 of policy-engine - OKMS unavailable - is "nothing
    /// decided"; a 500, a 404 or a 400 still fails the attestation closed
    /// (2026-10-05).
    #[test]
    fn only_a_503_of_the_policy_engine_leaves_the_attestation_undecided() {
        assert_eq!(engine_failure(StatusCode::SERVICE_UNAVAILABLE), EngineFailure::Unavailable);
        for status in [
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::NOT_FOUND,
            StatusCode::BAD_REQUEST,
            StatusCode::CONFLICT,
        ] {
            assert_eq!(engine_failure(status), EngineFailure::Failed, "{status}");
        }
        assert_eq!(
            policy_engine_unavailable(uuid::Uuid::nil()).status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    /// The `503` an undecided attestation is answered carries `Retry-After`,
    /// like every other transient `OCCAM_ERR_012` of the gateway (2026-10-05).
    #[test]
    fn an_undecided_attestation_is_answered_with_retry_after() {
        let resp = policy_engine_unavailable(uuid::Uuid::nil());
        let retry = resp
            .headers()
            .get(axum::http::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok());
        assert_eq!(retry, Some("10"));
    }
}

#[cfg(test)]
mod nonce_sweep_tests {
    /// Expired nonces are swept, in bounded batches, and only long-expired
    /// ones: a nonce inside its lifetime is never touched.
    #[test]
    fn the_nonce_sweep_takes_only_long_expired_rows_in_bounded_batches() {
        let sql = super::NONCE_SWEEP_SQL;
        assert!(sql.contains("expires_at < NOW() - INTERVAL '1 hour'"), "{sql}");
        assert!(sql.contains("LIMIT 500"), "{sql}");
    }
}

#[cfg(test)]
mod retired_policy_tests {
    use super::{attestation_answer, retired_refusal, unsigned_decision, AttestResponse};
    use axum::http::StatusCode;
    use axum::Json;
    use occam_shared::types::{PolicyResult, TcbStatus};
    use occam_shared::{ErrorResponse, OccamErrorCode};
    use uuid::Uuid;

    /// What policy-engine's `evaluate` refuses with under a retired policy:
    /// `policy_retirement::refusal`'s sentence, the one every path writes.
    fn retired_reason() -> String {
        occam_shared::policy_retirement::refusal("prod", Some(chrono::Utc::now()))
            .expect("a retired policy refuses")
    }

    /// A verdict of policy `17`.
    fn verdict(pass: bool, fail_reason: Option<String>) -> (Uuid, PolicyResult) {
        let policy_id = Uuid::from_u128(17);
        (policy_id, PolicyResult { pass, policy_id, fail_reason, posture_compliance: None })
    }

    /// The answer a recorded refusal got until 2026-10-05, as the handler
    /// builds it (its code since 2026-10-06).
    fn recorded() -> (StatusCode, Json<AttestResponse>) {
        (
            StatusCode::OK,
            Json(AttestResponse {
                success: false,
                attestation_id: Uuid::from_u128(1),
                tcb_status: TcbStatus::NotPublished,
                jwt: None,
                ttl_secs: super::ATTESTATION_TTL_SECS,
                fail_code: occam_shared::fail_code::of_record(false, Some("MRENCLAVE not in whitelist")),
            }),
        )
    }

    /// A refusal under a retired policy is recognised on both paths - the
    /// unsigned evaluation's sentence and the signed selection's - and no
    /// other verdict is: another refusal, no policy, no reason, a pass, no
    /// verdict at all (A-017, 2026-10-05).
    #[test]
    fn a_retirement_refusal_is_recognised_on_both_paths_and_nothing_else_is() {
        let reason = retired_reason();
        let unsigned = verdict(false, Some(reason.clone()));
        assert_eq!(retired_refusal(Some(&unsigned)), Some(reason.as_str()));

        // A signed set whose only policies listing the measurement are
        // retired: policy-engine's `signed-evaluate` refuses with the
        // selection's error and names no policy.
        let selection = occam_shared::policy_set::SelectError::Retired(vec!["prod".to_owned()]).to_string();
        let signed = (
            Uuid::nil(),
            PolicyResult { pass: false, policy_id: Uuid::nil(), fail_reason: Some(selection.clone()), posture_compliance: None },
        );
        assert_eq!(retired_refusal(Some(&signed)), Some(selection.as_str()));

        for other in [
            verdict(false, Some("MRENCLAVE not in whitelist".to_owned())),
            verdict(false, None),
            unsigned_decision(None).expect_err("no policy refuses"),
            verdict(true, Some(reason)),
        ] {
            assert_eq!(retired_refusal(Some(&other)), None, "{other:?}");
        }
        assert_eq!(retired_refusal(None), None);
    }

    /// Under a retired policy the answer is the service's error body - `403`,
    /// `OCCAM_ERR_017`, the refusal as `message` - which the agent reads and
    /// exits 77 on; any other recorded verdict is the `200` it always was.
    #[tokio::test]
    async fn an_attestation_under_a_retired_policy_is_answered_403_policy_retired() {
        let reason = retired_reason();
        let refused = attestation_answer(Some(&verdict(false, Some(reason.clone()))), recorded());
        assert_eq!(refused.status(), StatusCode::FORBIDDEN);
        let body = axum::body::to_bytes(refused.into_body(), 1 << 16)
            .await
            .expect("a body");
        let parsed: ErrorResponse = serde_json::from_slice(&body).expect("the shared ErrorResponse");
        assert_eq!(parsed.error_code, OccamErrorCode::PolicyRetired);
        assert_eq!(parsed.message, reason);
        let wire: serde_json::Value = serde_json::from_slice(&body).expect("JSON");
        assert_eq!(wire["error_code"], "OCCAM_ERR_017");

        let other = verdict(false, Some("MRENCLAVE not in whitelist".to_owned()));
        let ordinary = attestation_answer(Some(&other), recorded());
        assert_eq!(ordinary.status(), StatusCode::OK);
        let body = axum::body::to_bytes(ordinary.into_body(), 1 << 16)
            .await
            .expect("a body");
        let wire: serde_json::Value = serde_json::from_slice(&body).expect("JSON");
        assert_eq!(wire["success"], false);
        assert!(wire.get("error_code").is_none(), "{wire}");
        assert_eq!(attestation_answer(None, recorded()).status(), StatusCode::OK);
    }
}

#[cfg(test)]
mod refusal_code_tests {
    use super::{recorded_refusal, unsigned_decision, AttestResponse, NO_POLICY_REASON};
    use occam_shared::fail_code::{FailCode, POLICY_NOT_EVALUATED, VERIFIER_REFUSAL};
    use occam_shared::types::{PolicyResult, TcbStatus};
    use uuid::Uuid;

    /// A verdict of policy `17`.
    fn verdict(pass: bool, fail_reason: Option<&str>) -> (Uuid, PolicyResult) {
        let policy_id = Uuid::from_u128(17);
        (policy_id, PolicyResult { pass, policy_id, fail_reason: fail_reason.map(str::to_owned), posture_compliance: None })
    }

    /// The verifier's answer to a quote it refused, as `answer_failed` writes it.
    fn verifier_refused(error_code: &str) -> serde_json::Value {
        serde_json::json!({
            "error": VERIFIER_REFUSAL,
            "error_code": error_code,
            "request_id": Uuid::nil(),
        })
    }

    /// Each way an attestation fails is recorded with its reason and answered
    /// with that reason's code; a pass with neither (F-CODES, 2026-10-06).
    #[test]
    fn each_refusal_is_recorded_and_answered_with_its_code() {
        let verified = serde_json::json!({ "measurement_id": "x", "tcb_status": "NotPublished" });
        let pass = verdict(true, None);
        assert_eq!(recorded_refusal(true, true, Some(&pass), &verified), (None, None));

        let whitelist = verdict(false, Some("MRENCLAVE not in whitelist"));
        assert_eq!(
            recorded_refusal(false, true, Some(&whitelist), &verified),
            (Some("MRENCLAVE not in whitelist".to_owned()), Some(FailCode::MeasurementNotWhitelisted))
        );

        let unbound = unsigned_decision(None).expect_err("no policy refuses");
        assert_eq!(
            recorded_refusal(false, true, Some(&unbound), &verified),
            (Some(NO_POLICY_REASON.to_owned()), Some(FailCode::NoPolicyApplies))
        );

        // The policy engine answered nothing usable: recorded since
        // 2026-10-06, with no reason before.
        assert_eq!(
            recorded_refusal(false, true, None, &verified),
            (Some(POLICY_NOT_EVALUATED.to_owned()), Some(FailCode::PolicyNotEvaluated))
        );

        // The verifier refused: its message with its code.
        let (reason, code) = recorded_refusal(false, false, None, &verifier_refused("OCCAM_ERR_008"));
        assert_eq!(reason.as_deref(), Some("Verification failed (OCCAM_ERR_008)"));
        assert_eq!(code, Some(FailCode::PlatformTcbRejected));

        // 2026-12-08: a TCB refusal that says why is recorded with its
        // sentence, under the same code.
        let tcb = occam_shared::tcb_refusal::TcbRefusal::new(
            TcbStatus::OutOfDate,
            occam_shared::tcb_refusal::TcbRefusalCause::IntelVerdict,
        );
        let mut said = verifier_refused("OCCAM_ERR_008");
        said["tcb_refusal"] = serde_json::to_value(&tcb).expect("json");
        let (reason, code) = recorded_refusal(false, false, None, &said);
        assert_eq!(reason, Some(tcb.recorded_reason()));
        assert_eq!(code, Some(FailCode::PlatformTcbRejected));
        // Under any other code the field is not read.
        said["error_code"] = serde_json::json!("OCCAM_ERR_001");
        let (reason, _) = recorded_refusal(false, false, None, &said);
        assert_eq!(reason.as_deref(), Some("Verification failed (OCCAM_ERR_001)"));

        // A verdict that refuses without a reason is still a refusal.
        let silent = verdict(false, None);
        assert_eq!(
            recorded_refusal(false, true, Some(&silent), &verified),
            (None, Some(FailCode::Unclassified))
        );
    }

    /// The agent's answer carries the code - present and null on a pass -
    /// and never the sentence.
    #[test]
    fn the_agent_is_answered_the_code_and_not_the_sentence() {
        let whitelist = verdict(false, Some("MRENCLAVE not in whitelist"));
        let (_, code) = recorded_refusal(false, true, Some(&whitelist), &serde_json::json!({}));
        let answer = |success, fail_code| AttestResponse {
            success,
            attestation_id: Uuid::nil(),
            tcb_status: TcbStatus::NotPublished,
            jwt: None,
            ttl_secs: super::ATTESTATION_TTL_SECS,
            fail_code,
        };
        let refused = serde_json::to_value(answer(false, code)).expect("an answer serialises");
        assert_eq!(refused["fail_code"], "measurement_not_whitelisted");
        assert!(refused.get("fail_reason").is_none(), "{refused}");
        let passed = serde_json::to_value(answer(true, None)).expect("an answer serialises");
        assert!(passed.get("fail_code").is_some_and(serde_json::Value::is_null), "{passed}");
    }
}

/// A TEE type this service refuses (B300-03b, 2026-10-13), and a composite
/// attestation without GPU evidence (B300-13, 2026-10-14): written on the
/// workstation, built and tested in WSL, not built on the server.
#[cfg(test)]
mod refused_tee_type_tests {
    use super::*;
    use super::{decided_before_the_verifier, gpu_refusal, recorded_refusal, verifier_unavailable};
    use axum::http::StatusCode;
    use occam_shared::fail_code::FailCode;
    use occam_shared::types::TeeType;
    use uuid::Uuid;

    /// A verifier's answer for an SEV-SNP quote of measurement 0xAB x 48.
    fn verifier_answer(measurement: &[u8]) -> serde_json::Value {
        serde_json::json!({
            "measurement_id": occam_shared::crypto::base64url_encode(measurement),
            "signer_id": occam_shared::crypto::base64url_encode(&[0x11; 48]),
            "tee_type": "SEV_SNP",
            "tcb_status": "NotPublished",
        })
    }

    /// An enclave of type AMD_MI300X is decided before the verifier is
    /// asked, with or without evidence: `fail`, the nil policy (recorded
    /// NULL), the sentence of `tee_type_refusal` as its reason and
    /// `tee_type_refused` as its code; SEV_SNP, TDX and the GPU-only types
    /// (refused by verifier-svc as a GPU alone, never enrolled) get no such
    /// verdict. The two composites were decided so too until B300-13.
    #[test]
    fn a_refused_tee_type_is_recorded_with_its_sentence_and_the_code_tee_type_refused() {
        let tee = TeeType::AmdMi300x;
        let decided = decided_before_the_verifier(tee).expect("a refused type is decided");
        assert_eq!(decided.0, Uuid::nil(), "{tee}");
        assert!(!decided.1.pass, "{tee}");
        assert_eq!(decided.1.policy_id, Uuid::nil(), "{tee}");
        let want = occam_shared::tee_type_refusal::refusal(tee).expect("a refused type");
        assert_eq!(
            recorded_refusal(false, false, Some(&decided), &serde_json::Value::Null),
            (Some(want), Some(FailCode::TeeTypeRefused)),
            "{tee}"
        );
        for tee in [TeeType::SevSnp, TeeType::Tdx, TeeType::NvidiaB300Cc] {
            assert!(decided_before_the_verifier(tee).is_none(), "{tee}");
        }
    }

    /// B300-10, the user's decision of 2026-10-14 (AI-EVD-06), which
    /// reopened B300-13's of that morning: a composite attestation without
    /// GPU evidence is no longer decided before the verifier; it goes to the
    /// verifier like one with evidence, and its result is a CPU-only one.
    /// Nothing in the route writes `gpu_evidence::missing`'s sentence any
    /// more: the code `gpu_evidence_missing` stays in the vocabulary for the
    /// records of 2026-10-14.
    #[test]
    fn a_composite_without_evidence_goes_to_the_verifier() {
        for tee in [TeeType::SevSnpWithNvidiaGpu, TeeType::TdxWithNvidiaGpu] {
            assert!(decided_before_the_verifier(tee).is_none(), "{tee}: the verifier decides");
        }
        let source = include_str!("attest.rs").replace("\r\n", "\n");
        let production = source.split("\n#[cfg(test)]").next().unwrap_or(&source);
        assert!(!production.contains("gpu_evidence::missing("), "the route writes gpu_evidence_missing again");
    }

    /// B300-13: the sentence of a GPU verdict verifier-svc answers as
    /// `gpu_refusal` is recorded with its code; one that is not a GPU
    /// verdict's falls back to the verifier's message and code.
    #[test]
    fn a_gpu_refusal_of_the_verifier_is_recorded_with_its_sentence() {
        let sentence = occam_shared::gpu_tcb::Refused::Gpu {
            index: 0,
            refusal: occam_shared::gpu_tcb::GpuTcbRefusal::OnHold(occam_shared::gpu_tcb::GpuCertificate::Device),
        }
        .to_string();
        let answer = |gpu: &str| {
            serde_json::json!({
                "error": "Verification failed",
                "error_code": "OCCAM_ERR_001",
                "request_id": Uuid::nil(),
                "gpu_refusal": gpu,
            })
        };
        assert_eq!(
            recorded_refusal(false, false, None, &answer(&sentence)),
            (Some(sentence.clone()), Some(FailCode::GpuCertificateOnHold))
        );
        let nras = occam_shared::nras_refusal::NrasRefusal::OverallFalse.to_string();
        assert_eq!(
            recorded_refusal(false, false, None, &answer(&nras)).1,
            Some(FailCode::NrasAnswerUnverified)
        );
        for not_gpu in ["MRENCLAVE not in whitelist", "Report data mismatch"] {
            assert_eq!(gpu_refusal(&answer(not_gpu)), None, "{not_gpu}");
            assert_eq!(
                recorded_refusal(false, false, None, &answer(not_gpu)),
                (Some("Verification failed (OCCAM_ERR_001)".to_owned()), Some(FailCode::QuoteRejected))
            );
        }
    }

    /// B300-13: verifier-svc's 503 `OCCAM_ERR_012` (NRAS could not answer)
    /// is an outage, not a verdict; its 400 is a verdict; its 503
    /// `OCCAM_ERR_016` is the audit's, read by `verifier_audit_refused`.
    #[test]
    fn an_unavailable_gpu_verifier_is_a_503_and_not_a_verdict() {
        let body = |code: &str| serde_json::json!({ "error": "x", "error_code": code, "request_id": Uuid::nil() });
        assert!(verifier_unavailable(StatusCode::SERVICE_UNAVAILABLE, &body("OCCAM_ERR_012")));
        assert!(!verifier_unavailable(StatusCode::BAD_REQUEST, &body("OCCAM_ERR_012")));
        assert!(!verifier_unavailable(StatusCode::BAD_REQUEST, &body("OCCAM_ERR_001")));
        assert!(!verifier_unavailable(StatusCode::SERVICE_UNAVAILABLE, &body("OCCAM_ERR_016")));
        assert!(super::verifier_audit_refused(StatusCode::SERVICE_UNAVAILABLE, &body("OCCAM_ERR_016")));
        let answer = super::gpu_verifier_unavailable(Uuid::nil());
        assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
        let retry = answer.headers().get(axum::http::header::RETRY_AFTER).and_then(|v| v.to_str().ok());
        assert_eq!(retry, Some("10"));
    }

    /// Lot B300-09: the verifier's GPUs are held to the evidence sent before
    /// a result is built from them.
    #[test]
    fn composite_part_holds_the_verifier_to_what_was_sent() {
        let gpu = crate::jwt::composite_tests::appraisal(&[0, 7]);
        let answer = |gpu: Option<serde_json::Value>, cpu: &str| {
            let mut a = verifier_answer(&[0xAB; 48]);
            a["cpu_tee_type"] = serde_json::json!(cpu);
            if let Some(g) = gpu {
                a["gpu"] = g;
            }
            a
        };
        let wire = serde_json::to_value(&gpu).expect("serialises");
        let composite = TeeType::SevSnpWithNvidiaGpu;
        let (cpu_type, no_gpu, unreadable_answer, other_type, not_sent, other_cpu) = (
            Err("the verifier answered GPUs for a CPU type"),
            Err("the verifier answered no GPU for a composite type"),
            Err("the verifier's GPU answer does not read"),
            Err("the verifier's GPUs are for another type"),
            Err("the verifier's GPUs are not the evidence sent, in its order"),
            Err("the verifier verified another CPU type than the composite's"),
        );
        assert_eq!(composite_part(TeeType::SevSnp, &answer(None, "SEV_SNP"), None), Ok(None));
        assert_eq!(composite_part(TeeType::SevSnp, &answer(Some(wire.clone()), "SEV_SNP"), None), cpu_type);
        assert_eq!(composite_part(composite, &answer(None, "SEV_SNP"), Some(&[0, 7])), no_gpu);
        let mut other = wire.clone();
        other["composite"] = serde_json::json!("TDX_WITH_NVIDIA_GPU");
        assert_eq!(composite_part(composite, &answer(Some(other), "SEV_SNP"), Some(&[0, 7])), other_type);
        assert_eq!(composite_part(composite, &answer(Some(wire.clone()), "SEV_SNP"), Some(&[7, 0])), not_sent);
        assert_eq!(composite_part(composite, &answer(Some(wire.clone()), "SEV_SNP"), Some(&[0])), not_sent);
        assert_eq!(composite_part(composite, &answer(Some(wire.clone()), "SEV_SNP"), None), not_sent);
        let mut moved = wire.clone();
        moved["gpus"][1]["position"] = serde_json::json!(0);
        assert_eq!(composite_part(composite, &answer(Some(moved), "SEV_SNP"), Some(&[0, 7])), not_sent);
        assert_eq!(composite_part(composite, &answer(Some(wire.clone()), "TDX"), Some(&[0, 7])), other_cpu);
        let mut unreadable = wire.clone();
        unreadable["ocsp_status"] = serde_json::json!("fine");
        assert_eq!(composite_part(composite, &answer(Some(unreadable), "SEV_SNP"), Some(&[0, 7])), unreadable_answer);
        assert_eq!(composite_part(composite, &answer(Some(wire), "SEV_SNP"), Some(&[0, 7])), Ok(Some(gpu)));
    }

    /// B300-10 (the user's decision of 2026-10-14, AI-EVD-06): a composite
    /// that sent no GPU evidence and was answered no GPU is a CPU-only
    /// result. `composite_part` gives it no GPU part, and the result names
    /// the composite, its CPU half in `cpu_claims`, `gpu_claims` null and EAT
    /// profile v2, its audit entry `gpus:0 gpu_verdict_source:none`. Evidence
    /// sent and no GPU answered is still refused, and so is a CPU half other
    /// than the composite's.
    #[test]
    fn a_composite_without_evidence_is_a_cpu_only_result() {
        let issuer = "https://cp.test.invalid/api";
        for (composite, cpu, other) in [
            (TeeType::SevSnpWithNvidiaGpu, TeeType::SevSnp, "TDX"),
            (TeeType::TdxWithNvidiaGpu, TeeType::Tdx, "SEV_SNP"),
        ] {
            let mut answer = verifier_answer(&[0xAB; 48]);
            answer["tee_type"] = serde_json::json!(composite);
            answer["cpu_tee_type"] = serde_json::json!(cpu);
            assert_eq!(composite_part(composite, &answer, None), Ok(None), "{composite}");
            assert_eq!(
                composite_part(composite, &answer, Some(&[0])),
                Err("the verifier answered no GPU for a composite type"),
                "{composite}: evidence sent and no GPU answered"
            );
            let mut wrong = answer.clone();
            wrong["cpu_tee_type"] = serde_json::json!(other);
            assert_eq!(
                composite_part(composite, &wrong, None),
                Err("the verifier verified another CPU type than the composite's"),
                "{composite}"
            );
            let c = result_claims(issuer, "test", &[], &inputs(composite, &answer, composite_part(composite, &answer, None)))
                .expect("a CPU-only result");
            assert_eq!((c.tee_type, c.cpu_claims.tee), (composite, cpu));
            assert!(c.gpu_claims.is_none(), "{composite}");
            assert_eq!(c.eat_profile, crate::jwt::eat_profile_uri(issuer), "{composite}: profile v2");
            assert_eq!(
                attestation_audit_details_gpu(Uuid::from_u128(5), composite_audit(composite, None, &answer)),
                "attestation_id:00000000-0000-0000-0000-000000000005 gpus:0 gpu_verdict_source:none"
            );
        }
    }

    /// The inputs of a result for `tee` from `answer`, under policy 0x11.
    fn inputs<'a>(
        tee: TeeType,
        answer: &'a serde_json::Value,
        gpu: Result<Option<GpuAppraisal>, &'static str>,
    ) -> ResultInputs<'a> {
        ResultInputs {
            enclave_id: Uuid::from_u128(9),
            tenant_id: Uuid::from_u128(3),
            tee_type: tee,
            tcb_status: TcbStatus::NotPublished,
            verify_json: answer,
            gpu,
            policy: Some((
                Uuid::from_u128(0x11),
                PolicyResult { pass: true, policy_id: Uuid::from_u128(0x11), fail_reason: None, posture_compliance: None },
            )),
            signed_policy: None,
            encryption_key: None,
            encryption_key_xwing: None,
            encryption_key_mlkem1024p384: None,
            nonce: None,
            nonce_bound: false,
            ttl_secs: 3600,
        }
    }

    /// PQ-2 (2026-10-24): a result names the X-Wing key the quote committed
    /// to beside the P-256 key, and names none when the request sent none.
    #[test]
    fn a_result_names_the_x_wing_key_it_was_given() {
        let answer = verifier_answer(&[0xAB; 48]);
        let (p, x) = ([4u8; 65], vec![0x5au8; 1216]);
        let mut with = inputs(TeeType::SevSnp, &answer, Ok(None));
        with.encryption_key = Some(&p);
        with.encryption_key_xwing = Some(&x);
        let c = result_claims("https://cp.test.invalid/api", "test", &[], &with).expect("a result");
        assert_eq!(
            c.enclave_encryption_key_xwing.as_deref(),
            Some(occam_shared::crypto::base64url_encode(&x).as_str())
        );
        assert_eq!(c.enclave_encryption_key.as_deref(), Some(occam_shared::crypto::base64url_encode(&p).as_str()));
        let mut without = inputs(TeeType::SevSnp, &answer, Ok(None));
        without.encryption_key = Some(&p);
        let c = result_claims("https://cp.test.invalid/api", "test", &[], &without).expect("a result");
        assert!(c.enclave_encryption_key_xwing.is_none());
        let wire = serde_json::to_value(&c).expect("serialises");
        assert!(wire.get("enclave_encryption_key_xwing").is_none(), "an absent claim is skipped");
    }

    /// Lot B300-09 (C-03): a composite's claims name the composite and,
    /// in `cpu_claims.tee`, its CPU half, with its GPUs under v3; a CPU
    /// type's are as before; a composite whose GPUs are refused gets none.
    #[test]
    fn result_claims_of_a_composite_have_the_cpu_type_in_cpu_claims() {
        let issuer = "https://cp.test.invalid/api";
        let answer = verifier_answer(&[0xAB; 48]);
        for (composite, cpu) in
            [(TeeType::SevSnpWithNvidiaGpu, TeeType::SevSnp), (TeeType::TdxWithNvidiaGpu, TeeType::Tdx)]
        {
            let mut gpu = crate::jwt::composite_tests::appraisal(&[0, 7]);
            gpu.composite = composite;
            let c = result_claims(issuer, "test", &[], &inputs(composite, &answer, Ok(Some(gpu.clone())))).expect("a result");
            assert_eq!(c.tee_type, composite);
            assert_eq!(c.cpu_claims.tee, cpu, "{composite}");
            assert_eq!(c.gpu_claims.as_ref().map(Vec::len), Some(2), "{composite}");
            assert_eq!(c.eat_profile, crate::jwt::eat_profile_v3_uri(issuer));
            let mut refused = gpu;
            refused.rims_verified = false;
            assert!(result_claims(issuer, "test", &[], &inputs(composite, &answer, Ok(Some(refused)))).is_none());
            assert!(result_claims(issuer, "test", &[], &inputs(composite, &answer, Err("refused"))).is_none());
        }
        for tee in [TeeType::SevSnp, TeeType::Tdx] {
            let c = result_claims(issuer, "test", &[], &inputs(tee, &answer, Ok(None))).expect("a result");
            assert_eq!((c.tee_type, c.cpu_claims.tee), (tee, tee));
            assert!(c.gpu_claims.is_none());
            assert_eq!(c.eat_profile, crate::jwt::eat_profile_uri(issuer));
            let want = cpu_claims(&answer, tee, TcbStatus::NotPublished).expect("claims");
            assert_eq!(
                serde_json::to_value(&c.cpu_claims).expect("JSON"),
                serde_json::to_value(&want).expect("JSON")
            );
        }
    }

    /// Lot B300-09 (AI-EAT-06): a composite attestation's one entry names its
    /// GPUs and their verdict's route; a CPU attestation's is the frozen one.
    #[test]
    fn a_composite_attestations_audit_details_name_its_gpus_and_source() {
        let id = Uuid::from_u128(5);
        assert_eq!(attestation_audit_details_gpu(id, None), attestation_audit_details(id));
        assert_eq!(
            attestation_audit_details_gpu(id, Some((2, Some(GpuVerdictSource::Nras)))),
            "attestation_id:00000000-0000-0000-0000-000000000005 gpus:2 gpu_verdict_source:nras"
        );
        assert_eq!(
            attestation_audit_details_gpu(id, Some((0, None))),
            "attestation_id:00000000-0000-0000-0000-000000000005 gpus:0 gpu_verdict_source:none"
        );
        let accepted = serde_json::json!({ "gpu": { "source": "nras" } });
        let refused = serde_json::json!({ "gpu_refusal": "x", "gpu_verdict_source": "nras" });
        assert_eq!(gpu_verdict_source(&accepted), Some(GpuVerdictSource::Nras));
        assert_eq!(gpu_verdict_source(&refused), Some(GpuVerdictSource::Nras));
        assert_eq!(gpu_verdict_source(&serde_json::Value::Null), None);
        assert_eq!(gpu_verdict_source(&serde_json::json!({ "error_code": "OCCAM_ERR_001" })), None);
        // The tuple the handler passes: the number of evidences sent and the
        // verdict's route for a composite, nothing for a CPU type.
        let evidence = |index: u8| occam_shared::gpu_evidence::GpuEvidence {
            index,
            report: "AA".into(),
            cert_chain: "AA".into(),
            nonce: "00".repeat(32),
            arch: "BLACKWELL".into(),
        };
        let two = occam_shared::gpu_evidence::CoAttestation { gpu_evidence: vec![evidence(0), evidence(3)] };
        assert_eq!(
            composite_audit(TeeType::SevSnpWithNvidiaGpu, Some(&two), &accepted),
            Some((2, Some(GpuVerdictSource::Nras)))
        );
        assert_eq!(
            composite_audit(TeeType::TdxWithNvidiaGpu, Some(&two), &refused),
            Some((2, Some(GpuVerdictSource::Nras)))
        );
        assert_eq!(
            composite_audit(TeeType::TdxWithNvidiaGpu, None, &serde_json::Value::Null),
            Some((0, None))
        );
        assert_eq!(composite_audit(TeeType::SevSnp, Some(&two), &accepted), None);
        assert_eq!(composite_audit(TeeType::Tdx, None, &accepted), None);
        // The handler writes the composite's details, and holds the GPUs to
        // what was sent before it issues a result.
        let source = include_str!("attest.rs").replace("\r\n", "\n");
        let handler = body_of(&source, "async fn attest_handler(");
        assert!(handler.contains("details_plaintext: attestation_audit_details_gpu(attestation_id, gpu_audit).into_bytes(),"));
        assert!(handler.contains(
            "let gpu_audit = composite_audit(req.tee_type, req.co_attestation.as_ref(), &verify_json);"
        ));
        // Held once, before the policy, since lot B300-13b: the result
        // claims the value the policy judged, held to the evidence the
        // request sent by `accepted_gpus_of`, whose own test reads what it
        // holds.
        assert!(handler.contains(
            "accepted_gpus_of(verify_success, req.tee_type, req.co_attestation.as_ref(), &verify_json);"
        ));
        assert!(handler.contains("gpu: accepted_gpus,"));
    }

    /// Lot B300-09: what the verifier's GPUs are held to is the request's
    /// declared indices, in the order sent, never their positions: a
    /// composite at non-contiguous indices keeps its result.
    #[test]
    fn sent_indices_are_the_declared_indices_in_the_order_sent() {
        let evidence = |index: u8| occam_shared::gpu_evidence::GpuEvidence {
            index,
            report: "AA".into(),
            cert_chain: "AA".into(),
            nonce: "00".repeat(32),
            arch: "BLACKWELL".into(),
        };
        let set = |indices: &[u8]| occam_shared::gpu_evidence::CoAttestation {
            gpu_evidence: indices.iter().copied().map(evidence).collect(),
        };
        assert_eq!(sent_indices(&set(&[7, 0])), vec![7, 0]);
        assert_eq!(sent_indices(&set(&[2, 5])), vec![2, 5]);
        assert_eq!(sent_indices(&set(&[0, 7])), vec![0, 7]);
        // Through the guard: GPUs at indices 2 and 5 are a result, and the
        // same GPUs held to their positions would not be.
        let gpu = crate::jwt::composite_tests::appraisal(&[2, 5]);
        let mut answer = verifier_answer(&[0xAB; 48]);
        answer["cpu_tee_type"] = serde_json::json!("SEV_SNP");
        answer["gpu"] = serde_json::to_value(&gpu).expect("serialises");
        let declared = sent_indices(&set(&[2, 5]));
        assert_eq!(
            composite_part(TeeType::SevSnpWithNvidiaGpu, &answer, Some(&declared)),
            Ok(Some(gpu))
        );
        assert!(composite_part(TeeType::SevSnpWithNvidiaGpu, &answer, Some(&[0, 1])).is_err());
    }

    /// The body of the function `signature` opens in this file, up to the
    /// first line that closes an item.
    fn body_of<'a>(source: &'a str, signature: &str) -> &'a str {
        let start = source
            .find(signature)
            .unwrap_or_else(|| panic!("no `{signature}` in the source"));
        let rest = &source[start..];
        rest.find("\n}").map_or(rest, |end| &rest[..end])
    }

    /// The handler decides a refused type (and from B300-13 to B300-10 a
    /// composite without evidence) before it asks the verifier, and starts its policy verdict
    /// from that decision: read from its source, since the handler needs a
    /// database no unit test has. Holds the wiring the tests above cannot
    /// see, and that the verifier's 503 `OCCAM_ERR_012` is read in
    /// `verify_quote` (B300-13).
    #[test]
    fn the_handler_decides_a_refused_type_before_it_asks_the_verifier() {
        let source = include_str!("attest.rs").replace("\r\n", "\n");
        let handler = body_of(&source, "async fn attest_handler(");
        let decided = handler
            .find("let type_refusal = decided_before_the_verifier(req.tee_type);")
            .expect("the handler does not decide the type");
        let skipped = handler
            .find("let (verifier_passed, verify_json) = if type_refusal.is_some() {")
            .expect("the handler does not skip the verifier for a refused type");
        let asked = handler
            .find("verify_quote(&state, &req, &expected_binding, tenant_id)")
            .expect("the handler does not ask the verifier");
        assert!(decided < skipped && skipped < asked, "the order: {decided} {skipped} {asked}");
        assert!(
            handler.contains("let mut policy: Option<(Uuid, PolicyResult)> = type_refusal;"),
            "the verdict does not start from the type's refusal"
        );
        assert!(handler.contains("let mut verify_success = verifier_passed;"));
        let asking = body_of(&source, "async fn verify_quote(");
        assert!(
            asking.contains("if verifier_unavailable(verify_status, &verify_json) {"),
            "verify_quote does not read the GPU verifier's outage"
        );
    }
}

/// The bytes of 2026-10-12, frozen before the B300 work (B300-02).
///
/// Each expected string below was written from the declarations - the field
/// order of `AttestationClaims` and `CpuClaims` and their serde attributes in
/// `occam_shared::types`, `serde_json` writing a `json!` object's keys sorted
/// (no `preserve_order` in `Cargo.lock`) - and seen green on 5913b93a, but
/// for the two that call `verify_body` and `attestation_audit_details`, the
/// handler's inline code moved into functions that day and seen green on the
/// move. They are never edited: a lot that has to change one changes a contract, which
/// takes the user's decision and a CHANGELOG note, never a quiet rewrite of
/// the expectation. A function these tests call keeps its signature; an input
/// a later lot needs goes into a sister function the old one delegates to, so
/// that the CPU path keeps its bytes and its test.
///
/// What is never edited is the expected bytes. The construction of an input
/// is not: when a struct a test builds by a literal grows (`SignedPolicyClaim`
/// here, which derives no `Default`), the literal gains one line, the new
/// field at its default, and nothing else in the test moves; if the expected
/// bytes then differ, the contract changed.
#[cfg(test)]
mod frozen_bytes_tests {
    use super::cpu_claims;
    use crate::jwt::build_claims_template;
    use occam_shared::attest_binding::{attest_user_data, attest_user_data_with_key};
    use occam_shared::quote_report_data;
    use occam_shared::types::{SignedPolicyClaim, TcbStatus, TeeType};
    use uuid::Uuid;

    const FROZEN_SEV_SNP_PAYLOAD: &str = concat!(
        "{\"iss\":\"https://cp.test.invalid/api\",",
        "\"sub\":\"0192f3a1-7c2e-7d40-9b1a-3c5d7e9f1a2b\",",
        "\"jti\":\"00000000-0000-0000-0000-000000000001\",",
        "\"iat\":1800000000,",
        "\"nbf\":1800000000,",
        "\"exp\":1800003600,",
        "\"region\":\"eu-west-gra\",",
        "\"tee_type\":\"SEV_SNP\",",
        "\"enclave_id\":\"0192f3a1-7c2e-7d40-9b1a-3c5d7e9f1a2b\",",
        "\"tenant_id\":\"00000000-0000-0000-0000-000000000003\",",
        "\"cpu_claims\":{\"tee\":\"SEV_SNP\",\"tcb_status\":\"NotPublished\",",
        "\"measurement\":\"abababababababababababababababababababababababababababababababababababababababababababababababab\",",
        "\"snp_tcb\":{\"reported\":{\"fmc\":0,\"bl\":9,\"tee\":0,\"snp\":23,\"ucode\":72},\"current\":{\"fmc\":0,\"bl\":9,\"tee\":0,\"snp\":23,\"ucode\":73},",
        "\"committed\":{\"fmc\":0,\"bl\":9,\"tee\":0,\"snp\":23,\"ucode\":71},\"launch\":{\"fmc\":0,\"bl\":9,\"tee\":0,\"snp\":23,\"ucode\":70}}},",
        "\"gpu_claims\":null,",
        "\"policy_result\":\"pass\",",
        "\"policy_id\":\"00000000-0000-0000-0000-000000000011\",",
        "\"policy\":{\"id\":\"00000000-0000-0000-0000-000000000011\",\"name\":\"prod\",",
        "\"digest\":\"7e6610d83c67380f20bbef6ce0a1648f41ed8654cbd4ebe08f57c765dd04d717\",",
        "\"set_epoch\":7,\"signer\":\"thumb\"},",
        "\"enclave_encryption_key\":\"BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU\",",
        "\"aud\":[\"https://rp.test.invalid\"],",
        "\"nonce\":\"cnAtbm9uY2U\",",
        "\"eat_profile\":\"https://cp.test.invalid/api/eat/profile/v2\",",
        "\"ueid\":\"010192f3a17c2e7d409b1a3c5d7e9f1a2b\",",
        "\"eat_nonce\":\"cnAtbm9uY2U\"}",
    );

    const FROZEN_TDX_PAYLOAD: &str = concat!(
        "{\"iss\":\"https://cp.test.invalid/api\",",
        "\"sub\":\"0192f3a1-7c2e-7d40-9b1a-3c5d7e9f1a2b\",",
        "\"jti\":\"00000000-0000-0000-0000-000000000001\",",
        "\"iat\":1800000000,",
        "\"nbf\":1800000000,",
        "\"exp\":1800003600,",
        "\"region\":\"eu-west-gra\",",
        "\"tee_type\":\"TDX\",",
        "\"enclave_id\":\"0192f3a1-7c2e-7d40-9b1a-3c5d7e9f1a2b\",",
        "\"tenant_id\":\"00000000-0000-0000-0000-000000000003\",",
        "\"cpu_claims\":{\"tee\":\"TDX\",\"tcb_status\":\"UpToDate\",",
        "\"measurement\":\"abababababababababababababababababababababababababababababababababababababababababababababababab\",",
        "\"intel_tcb\":{\"fmspc\":\"70a06d070000\",\"pce_id\":\"0000\",\"pce_svn\":13,",
        "\"sgx_tcb_components\":[8,8,2,2,7,1,0,2,0,0,0,0,0,0,0,0],",
        "\"tee_tcb_svn\":\"09030800000000000000000000000000\",",
        "\"tcb_info\":{\"id\":\"TDX\",\"issue_date\":\"2026-09-30T10:28:38Z\",",
        "\"next_update\":\"2026-10-30T10:28:38Z\",\"tcb_evaluation_data_number\":20},",
        "\"level\":{\"status\":\"UpToDate\",\"tcb_date\":\"2025-08-13T00:00:00Z\",\"advisory_ids\":[\"INTEL-SA-00837\"]},",
        "\"tdx_module\":{\"version\":3,\"svn\":9,\"status\":\"UpToDate\",\"tcb_date\":\"2025-08-13T00:00:00Z\"},",
        "\"qe_status\":\"UpToDate\"},",
        "\"tdx\":{\"mrtd\":\"262626262626262626262626262626262626262626262626262626262626262626262626262626262626262626262626\",",
        "\"rtmr0\":\"595959595959595959595959595959595959595959595959595959595959595959595959595959595959595959595959\",",
        "\"rtmr1\":\"232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323\",",
        "\"rtmr2\":\"f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8\",",
        "\"rtmr3\":\"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\"}},",
        "\"gpu_claims\":null,",
        "\"policy_result\":\"pass\",",
        "\"policy_id\":\"00000000-0000-0000-0000-000000000012\",",
        "\"aud\":[\"https://rp.test.invalid\"],",
        "\"eat_profile\":\"https://cp.test.invalid/api/eat/profile/v2\",",
        "\"ueid\":\"010192f3a17c2e7d409b1a3c5d7e9f1a2b\"}",
    );

    /// The enclave of the vectors, the one of
    /// `shared/tests/fixtures/relying_party_nonce.json`.
    const ENCLAVE: Uuid = Uuid::from_u128(0x0192_f3a1_7c2e_7d40_9b1a_3c5d_7e9f_1a2b);

    /// The P-256 generator, uncompressed, base64url: the fixture's key.
    const KEY_B64URL: &str =
        "BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU";

    /// A result's claims as `issue_result` builds them, with the clock and
    /// the `jti` fixed: the template, then the type, the CPU claims from the
    /// verifier's answer, the deciding policy, the signed policy and the key.
    fn claims(
        tee: TeeType,
        answer: &serde_json::Value,
        tcb: TcbStatus,
        policy_id: Uuid,
        signed: Option<SignedPolicyClaim>,
        key: Option<&str>,
        nonce: Option<&str>,
    ) -> occam_shared::types::AttestationClaims {
        let mut c = build_claims_template(
            "https://cp.test.invalid/api",
            "eu-west-gra",
            ENCLAVE,
            Uuid::from_u128(3),
            3600,
            &["https://rp.test.invalid".to_owned()],
            nonce.map(str::to_owned),
        );
        c.jti = Uuid::from_u128(1);
        c.iat = 1_800_000_000;
        c.nbf = 1_800_000_000;
        c.exp = 1_800_003_600;
        c.tee_type = tee;
        c.cpu_claims = cpu_claims(answer, tee, tcb).expect("the answer names a measurement");
        c.policy_id = policy_id;
        c.policy_result = "pass".to_owned();
        c.policy = signed;
        c.enclave_encryption_key = key.map(str::to_owned);
        c
    }

    fn level(ucode: u8) -> serde_json::Value {
        serde_json::json!({ "fmc": 0, "bl": 9, "tee": 0, "snp": 23, "ucode": ucode })
    }

    /// An SEV-SNP result under a signed policy, with a nonce and a key:
    /// exactly these bytes, `"gpu_claims":null` written (profile v2).
    #[test]
    fn a_sev_snp_results_payload_is_frozen() {
        let answer = serde_json::json!({
            "measurement_id": occam_shared::crypto::base64url_encode(&[0xAB; 48]),
            "signer_id": occam_shared::crypto::base64url_encode(&[0x11; 48]),
            "tee_type": "SEV_SNP",
            "tcb_status": "NotPublished",
            "snp_tcb": { "reported": level(72), "current": level(73), "committed": level(71), "launch": level(70) },
        });
        let signed = SignedPolicyClaim {
            id: Uuid::from_u128(0x11),
            name: "prod".to_owned(),
            digest: "7e6610d83c67380f20bbef6ce0a1648f41ed8654cbd4ebe08f57c765dd04d717".to_owned(),
            set_epoch: 7,
            signer: "thumb".to_owned(),
        };
        let c = claims(
            TeeType::SevSnp,
            &answer,
            TcbStatus::NotPublished,
            Uuid::from_u128(0x11),
            Some(signed),
            Some(KEY_B64URL),
            Some("cnAtbm9uY2U"),
        );
        assert_eq!(serde_json::to_string(&c).expect("claims serialise"), FROZEN_SEV_SNP_PAYLOAD);
    }

    /// A TDX result under an unsigned policy, without a nonce or a key:
    /// `policy`, `enclave_encryption_key`, `nonce` and `eat_nonce` absent,
    /// `"gpu_claims":null` written.
    #[test]
    fn a_tdx_results_payload_is_frozen() {
        let answer = serde_json::json!({
            "measurement_id": occam_shared::crypto::base64url_encode(&[0xAB; 48]),
            "signer_id": occam_shared::crypto::base64url_encode(&[0x11; 48]),
            "tee_type": "TDX",
            "tcb_status": "UpToDate",
            "intel_tcb": {
                "fmspc": "70a06d070000", "pce_id": "0000", "pce_svn": 13,
                "sgx_tcb_components": [8, 8, 2, 2, 7, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0],
                "tee_tcb_svn": "09030800000000000000000000000000",
                "tcb_info": { "id": "TDX", "issue_date": "2026-09-30T10:28:38Z",
                              "next_update": "2026-10-30T10:28:38Z", "tcb_evaluation_data_number": 20 },
                "level": { "status": "UpToDate", "tcb_date": "2025-08-13T00:00:00Z",
                           "advisory_ids": ["INTEL-SA-00837"] },
                "tdx_module": { "version": 3, "svn": 9, "status": "UpToDate", "tcb_date": "2025-08-13T00:00:00Z" },
                "qe_status": "UpToDate"
            },
            "tdx_registers": {
                "mrtd": "26".repeat(48), "rtmr0": "59".repeat(48), "rtmr1": "23".repeat(48),
                "rtmr2": "f8".repeat(48), "rtmr3": "00".repeat(48)
            },
        });
        let c = claims(TeeType::Tdx, &answer, TcbStatus::UpToDate, Uuid::from_u128(0x12), None, None, None);
        assert_eq!(serde_json::to_string(&c).expect("claims serialise"), FROZEN_TDX_PAYLOAD);
    }

    /// The server nonce of the vectors: the base64url TEXT of the bytes 0x01
    /// to 0x20, which is what is hashed (`attest_binding`), never its
    /// decoded bytes.
    const NONCE_TEXT: &str = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA";

    // Computed on 2026-10-12 by `python tools/testdata/b300-frozen-vectors.py`,
    // written from the documentation of attest_binding.rs ("What is bound")
    // and quote_report_data.rs with hashlib only, sharing no code with
    // occam_shared nor with the SDK.
    const KNOWN_USER_DATA_HEX: &str = concat!(
        "b49a74ec77d6f4a364cd03e502ed492aea7c0fde6162050ab8099c6c7ff68010",
        "0000000000000000000000000000000000000000000000000000000000000000",
    );
    const KNOWN_USER_DATA_KEY_HEX: &str = concat!(
        "b49a74ec77d6f4a364cd03e502ed492aea7c0fde6162050ab8099c6c7ff68010",
        "698bea63dc44a344663ff1429aea10842df27b6b991ef25866b2c6c02cdcc5be",
    );
    const KNOWN_REPORT_DATA_HEX: &str = concat!(
        "10c02a67e163de216ec73cc38ead20b8becc1896384514f5398a7b9067328e49",
        "0000000000000000000000000000000000000000000000000000000000000000",
    );
    const KNOWN_REPORT_DATA_KEY_HEX: &str = concat!(
        "734da171b6c08e10b71ba51dd67b5a461aafd9d812c7e5560f4dd34a94b78833",
        "0000000000000000000000000000000000000000000000000000000000000000",
    );

    /// The attestation binding and the `REPORT_DATA` it becomes, without and
    /// with a key, are the independently computed vectors; and it is the
    /// nonce's text that is hashed, not its decoded bytes (AI-BIND-03).
    #[test]
    fn the_attestation_binding_vectors_are_the_independent_ones() {
        let key = occam_shared::crypto::base64url_decode(KEY_B64URL).expect("base64url");
        let plain = attest_user_data(NONCE_TEXT.as_bytes(), ENCLAVE);
        let keyed = attest_user_data_with_key(NONCE_TEXT.as_bytes(), ENCLAVE, &key);
        assert_eq!(hex::encode(plain), KNOWN_USER_DATA_HEX);
        assert_eq!(hex::encode(keyed), KNOWN_USER_DATA_KEY_HEX);
        assert_eq!(hex::encode(quote_report_data::for_user_data(&plain)), KNOWN_REPORT_DATA_HEX);
        assert_eq!(hex::encode(quote_report_data::for_user_data(&keyed)), KNOWN_REPORT_DATA_KEY_HEX);
        assert!(quote_report_data::binds(&quote_report_data::for_user_data(&plain), &plain));
        assert!(quote_report_data::binds(&quote_report_data::for_user_data(&keyed), &keyed));
        assert!(!quote_report_data::binds(&quote_report_data::for_user_data(&plain), &keyed));
        let decoded = occam_shared::crypto::base64url_decode(NONCE_TEXT).expect("base64url");
        assert_eq!(decoded, (1u8..=32).collect::<Vec<u8>>());
        assert_ne!(attest_user_data(&decoded, ENCLAVE), plain, "the text is hashed, not the bytes");
    }

    const FROZEN_VERIFY_BODY_SEV_SNP: &str = concat!(
        "{\"enclave_id\":\"0192f3a1-7c2e-7d40-9b1a-3c5d7e9f1a2b\",",
        "\"quote\":[2,0,0,0],",
        "\"tee_type\":\"SEV_SNP\",",
        "\"tenant_id\":\"00000000-0000-0000-0000-000000000003\",",
        "\"user_data\":[189,124,123,110,68,217,146,125,159,118,117,89,96,250,90,129,161,247,164,172,71,193,158,207,19,108,2,201,135,194,139,3,105,139,234,99,220,68,163,68,102,63,241,66,154,234,16,132,45,242,123,107,153,30,242,88,102,178,198,192,44,220,197,190]}",
    );

    const FROZEN_VERIFY_BODY_TDX: &str = concat!(
        "{\"enclave_id\":\"0192f3a1-7c2e-7d40-9b1a-3c5d7e9f1a2b\",",
        "\"quote\":[2,0,0,0],",
        "\"tee_type\":\"TDX\",",
        "\"tenant_id\":\"00000000-0000-0000-0000-000000000003\",",
        "\"user_data\":[189,124,123,110,68,217,146,125,159,118,117,89,96,250,90,129,161,247,164,172,71,193,158,207,19,108,2,201,135,194,139,3,105,139,234,99,220,68,163,68,102,63,241,66,154,234,16,132,45,242,123,107,153,30,242,88,102,178,198,192,44,220,197,190]}",
    );

    /// The agent's real body (the fixture api-gw and the agent are both held
    /// to), its `user_data` replaced by 64 bytes 0xFF that must not reach the
    /// verifier.
    fn fixture_request() -> super::AttestRequest {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../shared/tests/fixtures/relying_party_nonce.json"
        ))
        .expect("the fixture is JSON");
        let mut body = fixture["attest_request"]["body"].clone();
        body["user_data"] = serde_json::json!(vec![0xFFu8; 64]);
        serde_json::from_value(body).expect("api-gw reads the agent's body")
    }

    /// What `/verify` is sent for a CPU attestation: these five keys, sorted
    /// on the wire, `user_data` the binding this service computed and not the
    /// caller's field. A composite attestation adds its own fields only in a
    /// branch an evidence of a GPU takes.
    #[test]
    fn the_verify_body_of_a_cpu_attestation_is_these_five_keys_and_no_other() {
        let mut req = fixture_request();
        let key = occam_shared::crypto::base64url_decode(req.encryption_pubkey.as_deref().expect("a key"))
            .expect("base64url");
        let binding = attest_user_data_with_key(req.server_nonce.as_bytes(), req.enclave_id, &key);
        let tenant = Uuid::from_u128(3);
        let body = super::verify_body(&req, &binding, tenant);
        assert_eq!(serde_json::to_string(&body).expect("serialises"), FROZEN_VERIFY_BODY_SEV_SNP);
        assert_ne!(body["user_data"], serde_json::json!(req.user_data), "the caller's user_data is not sent");
        req.tee_type = TeeType::Tdx;
        let body = super::verify_body(&req, &binding, tenant);
        assert_eq!(serde_json::to_string(&body).expect("serialises"), FROZEN_VERIFY_BODY_TDX);
    }

    /// An attestation's audit entry says which record, and nothing else.
    #[test]
    fn the_attestation_audit_details_are_the_attestation_id_alone() {
        assert_eq!(
            super::attestation_audit_details(Uuid::from_u128(5)),
            "attestation_id:00000000-0000-0000-0000-000000000005"
        );
    }
}

/// A composite result's payload (lot B300-09, 2026-10-14): the bytes of
/// `shared/tests/fixtures/composite_result_v3.json`, written by
/// `tools/testdata/composite-result-vectors.py` outside the Rust, which the
/// SDK, occam-verify and the dashboard read too. Not frozen: a new contract,
/// held to one fixture. `frozen_bytes_tests` above is untouched.
#[cfg(test)]
mod composite_bytes_tests {
    use super::{composite_part, result_claims, ResultInputs};
    use occam_shared::types::{AttestationClaims, PolicyResult, SignedPolicyClaim, TcbStatus, TeeType};
    use uuid::Uuid;

    const FIXTURE: &str = include_str!("../../../shared/tests/fixtures/composite_result_v3.json");

    fn fixture() -> serde_json::Value {
        serde_json::from_str(FIXTURE).expect("the fixture is JSON")
    }

    fn level(ucode: u8) -> serde_json::Value {
        serde_json::json!({ "fmc": 0, "bl": 9, "tee": 0, "snp": 23, "ucode": ucode })
    }

    /// The fixture's claims, built by `result_claims` as the handler builds
    /// them, with the clock and the `jti` fixed afterwards.
    fn built() -> AttestationClaims {
        let f = fixture();
        let answer = serde_json::json!({
            "measurement_id": occam_shared::crypto::base64url_encode(&[0xAB; 48]),
            "signer_id": occam_shared::crypto::base64url_encode(&[0x11; 48]),
            "tee_type": "SEV_SNP_WITH_NVIDIA_GPU",
            "cpu_tee_type": "SEV_SNP",
            "tcb_status": "NotPublished",
            "snp_tcb": { "reported": level(72), "current": level(73), "committed": level(71), "launch": level(70) },
            "gpu": f["verifier_gpu"],
        });
        let key = occam_shared::crypto::base64url_decode(
            "BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU",
        )
        .expect("base64url");
        let inputs = ResultInputs {
            enclave_id: f["enclave_id"].as_str().and_then(|s| s.parse().ok()).expect("an enclave"),
            tenant_id: Uuid::from_u128(3),
            tee_type: TeeType::SevSnpWithNvidiaGpu,
            tcb_status: TcbStatus::NotPublished,
            verify_json: &answer,
            gpu: composite_part(TeeType::SevSnpWithNvidiaGpu, &answer, Some(&[0, 7])),
            policy: Some((
                Uuid::from_u128(0x11),
                PolicyResult { pass: true, policy_id: Uuid::from_u128(0x11), fail_reason: None, posture_compliance: None },
            )),
            signed_policy: Some(SignedPolicyClaim {
                id: Uuid::from_u128(0x11),
                name: "prod".to_owned(),
                digest: "7e6610d83c67380f20bbef6ce0a1648f41ed8654cbd4ebe08f57c765dd04d717".to_owned(),
                set_epoch: 7,
                signer: "thumb".to_owned(),
            }),
            encryption_key: Some(&key),
            encryption_key_xwing: None,
            encryption_key_mlkem1024p384: None,
            nonce: f["nonce"].as_str().map(str::to_owned),
            nonce_bound: false,
            ttl_secs: 3600,
        };
        let audience = [f["audience"].as_str().expect("an audience").to_owned()];
        let mut c = result_claims(f["issuer"].as_str().expect("an issuer"), "eu-west-gra", &audience, &inputs)
            .expect("a composite result");
        c.jti = Uuid::from_u128(1);
        c.iat = 1_800_000_000;
        c.nbf = 1_800_000_000;
        c.exp = 1_800_003_600;
        c
    }

    /// The payload a composite result is signed over is the fixture's, byte
    /// for byte: the composite type, `cpu_claims.tee` its CPU half, two GPU
    /// claims in the order sent with their opaque identifiers, profile v3.
    #[test]
    fn a_composite_results_payload_is_the_fixtures_bytes() {
        let f = fixture();
        assert_eq!(
            serde_json::to_string(&built()).expect("claims serialise"),
            f["payload"].as_str().expect("the payload")
        );
    }

    /// What api-gw's secret release reads back (`AttestationClaims`, as a
    /// presented result is read): the composite payload with its two GPU
    /// claims, and the frozen CPU payload with none.
    #[test]
    fn a_composite_result_is_read_back_by_the_release_path() {
        let f = fixture();
        let read: AttestationClaims =
            serde_json::from_str(f["payload"].as_str().expect("the payload")).expect("the release path reads it");
        let gpus = read.gpu_claims.expect("two GPU claims");
        assert_eq!(gpus.len(), 2);
        assert_eq!(serde_json::to_value(&gpus).expect("JSON"), f["gpus"]);
        let mut extra: serde_json::Value = serde_json::from_str(f["payload"].as_str().expect("the payload")).expect("JSON");
        extra["gpu_claims"][0]["a_later_key"] = serde_json::json!(1);
        let read: AttestationClaims = serde_json::from_value(extra).expect("an unknown key is not refused");
        assert_eq!(read.gpu_claims.map(|g| g.len()), Some(2));
        let mut cpu = built();
        cpu.tee_type = TeeType::SevSnp;
        cpu.gpu_claims = None;
        let wire = serde_json::to_string(&cpu).expect("serialises");
        assert!(wire.contains("\"gpu_claims\":null"), "{wire}");
        let read: AttestationClaims = serde_json::from_str(&wire).expect("a CPU payload reads");
        assert!(read.gpu_claims.is_none());
    }
}

/// GPU evidence on `/v1/attest` (B300-05, 2026-10-13): the body sent to the
/// verifier with evidence, the binding with and without it, and the tamper
/// cases it must miss, read from `shared/tests/fixtures/gpu_evidence.json`.
/// Written on the workstation, built and tested in WSL, not built on the
/// server. `frozen_bytes_tests` above is untouched: its CPU body keeps its
/// five keys.
#[cfg(test)]
mod gpu_evidence_tests {
    use super::{checked_gpu_evidence, expected_binding, verify_body, AttestRequest, BindingRefusal};
    use occam_shared::gpu_evidence::{Checked, Refusal};
    use occam_shared::quote_report_data;
    use uuid::Uuid;

    /// The vectors of `occam_shared::gpu_evidence`, written by
    /// `tools/testdata/gpu-evidence-vectors.py`.
    const FIXTURE: &str = include_str!("../../../shared/tests/fixtures/gpu_evidence.json");
    /// The agent's CPU body, whose `user_data` is the keyed CPU binding
    /// computed outside the Rust.
    const RP_FIXTURE: &str = include_str!("../../../shared/tests/fixtures/relying_party_nonce.json");

    fn fixture() -> serde_json::Value {
        serde_json::from_str(FIXTURE).expect("the fixture is JSON")
    }

    fn accepted(name: &str) -> serde_json::Value {
        fixture()["accepted"]
            .as_array()
            .expect("accepted")
            .iter()
            .find(|c| c["name"] == name)
            .unwrap_or_else(|| panic!("no accepted case {name}"))
            .clone()
    }

    fn request(body: &serde_json::Value) -> AttestRequest {
        serde_json::from_value(body.clone()).expect("api-gw reads the agent's body")
    }

    fn key(req: &AttestRequest) -> Vec<u8> {
        occam_shared::crypto::base64url_decode(req.encryption_pubkey.as_deref().expect("a key")).expect("base64url")
    }

    fn admitted(req: &AttestRequest) -> Checked {
        checked_gpu_evidence(req)
            .unwrap_or_else(|_| panic!("refused"))
            .expect("the request carries evidence")
    }

    fn text<'v>(v: &'v serde_json::Value, key: &str) -> &'v str {
        v[key].as_str().unwrap_or_else(|| panic!("{key} is a string in the fixture"))
    }

    /// The binding of a request as the handler computes it.
    fn binding_of(req: &AttestRequest) -> [u8; 64] {
        let checked = checked_gpu_evidence(req).unwrap_or_else(|_| panic!("refused"));
        expected_binding(req, Some(&key(req)), checked.as_ref()).expect("a key")
    }

    /// What `/verify` is sent with evidence: the five keys of a CPU
    /// attestation, `co_attestation` as received and the GPU nonce this
    /// service derives, exactly the fixture's bytes; `user_data` the binding
    /// computed here, never the caller's field.
    #[test]
    fn the_verify_body_of_a_composite_attestation_is_the_fixtures() {
        let f = fixture();
        let tenant = Uuid::parse_str(text(&f, "tenant_id")).expect("a UUID");
        for case in f["accepted"].as_array().expect("accepted") {
            let mut req = request(&case["body"]);
            req.user_data = vec![0xFF; 64];
            let binding = binding_of(&req);
            assert_eq!(hex::encode(binding), text(case, "user_data_hex"), "{}", case["name"]);
            let body = verify_body(&req, &binding, tenant);
            assert_eq!(
                serde_json::to_string(&body).expect("serialises"),
                text(case, "verify_body"),
                "{}",
                case["name"]
            );
            assert_eq!(body["gpu_nonce"], case["gpu_nonce_hex"]);
            assert_ne!(body["user_data"], serde_json::json!(req.user_data), "the caller's user_data is not sent");
            // C-08: the GPU nonce sent is the one derived here, never the one
            // an evidence declares, even when `verify_body` is handed a
            // request whose declared nonces are another enclave's.
            let mut forged = request(&case["body"]);
            let other = occam_shared::gpu_binding::gpu_nonce_hex(forged.server_nonce.as_bytes(), Uuid::from_u128(1));
            assert_ne!(serde_json::json!(other), case["gpu_nonce_hex"]);
            for e in &mut forged.co_attestation.as_mut().expect("evidence").gpu_evidence {
                e.nonce.clone_from(&other);
            }
            let body = verify_body(&forged, &binding, tenant);
            assert_eq!(body["gpu_nonce"], case["gpu_nonce_hex"], "{}: a declared nonce sent", case["name"]);
        }
    }

    /// Without evidence the binding is today's, keyed or not; with evidence
    /// and a key it is the composite one of the fixture; evidence without a
    /// key is refused (D13), never bound as a CPU attestation.
    #[test]
    fn expected_binding_is_todays_without_evidence_and_the_composite_with_it() {
        let rp: serde_json::Value = serde_json::from_str(RP_FIXTURE).expect("JSON");
        let cpu = request(&rp["attest_request"]["body"]);
        assert!(cpu.co_attestation.is_none());
        assert!(checked_gpu_evidence(&cpu).unwrap_or_else(|_| panic!("refused")).is_none());
        let (nonce, enclave) = (cpu.server_nonce.as_bytes(), cpu.enclave_id);
        assert_eq!(
            expected_binding(&cpu, None, None),
            Ok(occam_shared::attest_binding::attest_user_data(nonce, enclave))
        );
        let keyed = expected_binding(&cpu, Some(&key(&cpu)), None).expect("a key");
        assert_eq!(keyed.to_vec(), cpu.user_data, "the keyed CPU binding computed outside the Rust");

        let case = accepted("blackwell_gb100_two_gpus");
        let gpu = request(&case["body"]);
        let checked = admitted(&gpu);
        let composite = expected_binding(&gpu, Some(&key(&gpu)), Some(&checked)).expect("a key");
        assert_eq!(hex::encode(composite), text(&case, "user_data_hex"));
        assert_eq!(composite[..32], keyed[..32], "the head is the CPU binding of the same nonce and enclave");
        assert_ne!(composite[32..], keyed[32..], "the tail is never the CPU-only keyed tail");
        assert_eq!(
            expected_binding(&gpu, None, Some(&checked)),
            Err(BindingRefusal::Evidence(Refusal::KeyMissing))
        );
        // The checked set dropped between the check and the binding: never
        // the CPU binding of the same request, keyed or not.
        assert_eq!(
            expected_binding(&gpu, Some(&key(&gpu)), None),
            Err(BindingRefusal::EvidenceNotWired)
        );
        assert_eq!(expected_binding(&gpu, None, None), Err(BindingRefusal::EvidenceNotWired));
        // A checked set passed for a request that carries none.
        assert_eq!(
            expected_binding(&cpu, Some(&key(&cpu)), Some(&checked)),
            Err(BindingRefusal::EvidenceNotWired)
        );
    }

    /// AI-BIND-04 and AI-SEC-02, offline: a quote whose `REPORT_DATA`
    /// commits to the fixture's evidence and key binds that request and no
    /// tampered one: a report byte flipped, the two reports swapped under
    /// their indices, a byte moved from a report to its chain, an index
    /// changed (still ascending), another key,
    /// another server nonce, another enclave. Each tampered request passes
    /// the transport's checks first (its nonce re-derived where it must
    /// be): only the binding can miss it.
    #[test]
    fn every_tamper_of_the_evidence_or_the_key_misses_the_quotes_report_data() {
        let case = accepted("blackwell_gb100_two_gpus");
        let original = request(&case["body"]);
        let report_data = quote_report_data::for_user_data(&binding_of(&original));
        assert_eq!(hex::encode(report_data), text(&case, "report_data_hex"));
        assert!(quote_report_data::binds(&report_data, &binding_of(&original)));

        let b64 = |bytes: &[u8]| occam_shared::crypto::base64url_encode(bytes);
        let raw = |text: &str| occam_shared::crypto::base64url_decode(text).expect("base64url");
        let renonce = |req: &mut AttestRequest| {
            let nonce = occam_shared::gpu_binding::gpu_nonce_hex(req.server_nonce.as_bytes(), req.enclave_id);
            for e in &mut req.co_attestation.as_mut().expect("evidence").gpu_evidence {
                e.nonce.clone_from(&nonce);
            }
        };
        let mut tampered: Vec<(&str, AttestRequest)> = Vec::new();

        let mut flipped = request(&case["body"]);
        let ev = &mut flipped.co_attestation.as_mut().expect("evidence").gpu_evidence;
        let mut report = raw(&ev[0].report);
        report[100] ^= 0x01;
        ev[0].report = b64(&report);
        tampered.push(("a report byte flipped", flipped));

        let mut swapped = request(&case["body"]);
        let ev = &mut swapped.co_attestation.as_mut().expect("evidence").gpu_evidence;
        let (head, tail) = ev.split_at_mut(1);
        std::mem::swap(&mut head[0].report, &mut tail[0].report);
        tampered.push(("the two reports swapped", swapped));

        let mut moved = request(&case["body"]);
        let ev = &mut moved.co_attestation.as_mut().expect("evidence").gpu_evidence;
        let mut report = raw(&ev[0].report);
        let mut chain = raw(&ev[0].cert_chain);
        chain.insert(0, report.pop().expect("a byte"));
        ev[0].report = b64(&report);
        ev[0].cert_chain = b64(&chain);
        tampered.push(("a byte moved from the report to the chain", moved));

        // The order stays ascending and the nonce unchanged, so the
        // transport admits it: only a digest over the declared index misses
        // it (one over the position would bind it as the original).
        let mut reindexed = request(&case["body"]);
        let ev = &mut reindexed.co_attestation.as_mut().expect("evidence").gpu_evidence;
        assert_eq!(ev[1].index, 1);
        ev[1].index = 2;
        tampered.push(("an index changed", reindexed));

        let mut other_key = request(&case["body"]);
        let mut k = key(&other_key);
        k[64] ^= 0x01;
        other_key.encryption_pubkey = Some(b64(&k));
        tampered.push(("another key", other_key));

        let mut other_nonce = request(&case["body"]);
        other_nonce.server_nonce = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8".to_owned();
        renonce(&mut other_nonce);
        tampered.push(("another server nonce", other_nonce));

        let mut other_enclave = request(&case["body"]);
        other_enclave.enclave_id = Uuid::from_u128(1);
        renonce(&mut other_enclave);
        tampered.push(("another enclave", other_enclave));

        for (why, req) in &tampered {
            let binding = binding_of(req);
            assert!(!quote_report_data::binds(&report_data, &binding), "{why}: bound by the original quote");
        }
    }

    /// The OpenAPI document states the bounds `occam_shared::gpu_evidence`
    /// applies, and `AttestRequest` names `co_attestation`.
    #[test]
    fn the_openapi_document_states_the_gpu_evidence_bounds() {
        use occam_shared::gpu_evidence::{ARCHS, MAX_CHAIN_CHARS, MAX_EVIDENCES, MAX_REPORT_CHARS, NONCE_HEX_LEN};
        let spec: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../product-documentation/attestation-service/reference/openapi.json"
        ))
        .expect("openapi.json is JSON");
        let schemas = &spec["components"]["schemas"];
        let ev = &schemas["GpuEvidence"];
        let props = &ev["properties"];
        assert_eq!(props["report"]["maxLength"].as_u64(), u64::try_from(MAX_REPORT_CHARS).ok());
        assert_eq!(props["cert_chain"]["maxLength"].as_u64(), u64::try_from(MAX_CHAIN_CHARS).ok());
        assert_eq!(props["arch"]["enum"], serde_json::json!(ARCHS));
        let nonce_pattern = format!("^[0-9a-f]{{{NONCE_HEX_LEN}}}$");
        assert_eq!(props["nonce"]["pattern"].as_str(), Some(nonce_pattern.as_str()));
        assert_eq!(props["index"]["maximum"].as_u64(), Some(255));
        assert_eq!(ev["additionalProperties"], serde_json::json!(false));
        let co = &schemas["CoAttestation"];
        assert_eq!(co["additionalProperties"], serde_json::json!(false));
        let list = &co["properties"]["gpu_evidence"];
        assert_eq!(list["minItems"].as_u64(), Some(1));
        assert_eq!(list["maxItems"].as_u64(), u64::try_from(MAX_EVIDENCES).ok());
        assert!(schemas["AttestRequest"]["properties"]["co_attestation"].is_object());
    }
}

/// PQ-2 (2026-10-24): the X-Wing key of an attestation request, and the
/// binding the quote must commit to with it.
#[cfg(test)]
mod xwing_key_tests {
    use super::*;

    fn request(xwing: Option<serde_json::Value>, with_p256: bool) -> AttestRequest {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../shared/tests/fixtures/relying_party_nonce.json"
        ))
        .expect("the fixture is JSON");
        let mut body = fixture["attest_request"]["body"].clone();
        if !with_p256 {
            body.as_object_mut().expect("an object").remove("encryption_pubkey");
        }
        if let Some(x) = xwing {
            body["encryption_pubkey_xwing"] = x;
        }
        serde_json::from_value(body).expect("api-gw reads the agent's body")
    }

    fn xwing_key() -> Vec<u8> {
        occam_shared::secret_wrap::XWingSecretKey::from_seed([0x31; 32]).public_key()
    }

    fn b64(bytes: &[u8]) -> serde_json::Value {
        serde_json::json!(occam_shared::crypto::base64url_encode(bytes))
    }

    #[test]
    fn an_x_wing_key_is_read_and_its_refusals_name_the_field() {
        assert_eq!(requested_xwing_key(&request(None, true)), Ok(None));
        assert_eq!(
            requested_xwing_key(&request(Some(b64(&xwing_key())), true)),
            Ok(Some(xwing_key()))
        );
        let refusals = [
            (
                request(Some(b64(&xwing_key())), false),
                "encryption_pubkey_xwing was sent without encryption_pubkey",
            ),
            (request(Some(serde_json::json!("+++")), true), "encryption_pubkey_xwing is not base64url"),
            (
                request(Some(b64(&xwing_key()[..1215])), true),
                "encryption_pubkey_xwing is not a 1216-byte X-Wing public key",
            ),
            (
                request(Some(b64(&[0xffu8; 1216])), true),
                "encryption_pubkey_xwing is not a 1216-byte X-Wing public key",
            ),
        ];
        for (req, why) in refusals {
            assert_eq!(requested_xwing_key(&req), Err(why));
        }
    }

    #[test]
    fn the_quote_commits_to_both_keys_and_to_the_p256_key_alone_without_x_wing() {
        let req = request(Some(b64(&xwing_key())), true);
        let p256 = requested_encryption_key(&req).expect("a key").expect("present");
        let x = xwing_key();
        let set = occam_shared::attest_binding::committed_keys(&p256, Some(&x), None);
        let with = expected_binding(&req, Some(&set), None).expect("a binding");
        assert_eq!(
            with,
            occam_shared::attest_binding::attest_user_data_with_key(
                req.server_nonce.as_bytes(),
                req.enclave_id,
                &set
            )
        );
        let alone = expected_binding(&req, Some(&p256), None).expect("a binding");
        assert_ne!(with, alone, "an X-Wing key that moves nothing in the quote is bound to nothing");
        assert_eq!(occam_shared::attest_binding::committed_keys(&p256, None, None), p256);
    }

    /// The handler's wiring, read in its source: the binding is computed over
    /// the key set, the X-Wing key held to the registered one, and handed to
    /// the result. Each line once, outside the tests.
    #[test]
    fn the_handler_binds_holds_and_names_the_x_wing_key() {
        let source = include_str!("attest.rs");
        let production = source.split("#[cfg(test)]").next().expect("the production part");
        for line in [
            "occam_shared::attest_binding::committed_keys(p256, xwing_key.as_deref(), mlkem_key.as_deref())",
            // Since S-NONCEROW through its sister, under the declared binding.
            "expected_binding_under(binding, &req, committed.as_deref(), gpu.as_ref())",
            "xwing_key_agrees(xwing_key.as_deref(), enclave.encryption_pubkey_xwing.as_deref())",
            "encryption_key_xwing: xwing_key.as_deref(),",
            "claims.enclave_encryption_key_xwing = inputs.encryption_key_xwing.map(",
        ] {
            assert_eq!(production.matches(line).count(), 1, "{line}");
        }
    }

    fn mlkem_request(key: Option<serde_json::Value>, with_p256: bool) -> AttestRequest {
        let mut req = request(None, with_p256);
        req.encryption_pubkey_mlkem1024p384 =
            key.map(|v| v.as_str().expect("a string").to_owned());
        req
    }

    fn mlkem_key() -> Vec<u8> {
        occam_shared::secret_wrap::MlKem1024P384SecretKey::from_seed([0x32; 32]).public_key()
    }

    /// PQ-4-KEM (2026-12-02): the MLKEM1024-P384 key is read, checked and
    /// refused as the X-Wing key is.
    #[test]
    fn the_mlkem1024_p384_key_is_read_and_refused_for_its_reason() {
        assert_eq!(requested_mlkem1024p384_key(&mlkem_request(None, true)), Ok(None));
        assert_eq!(
            requested_mlkem1024p384_key(&mlkem_request(Some(b64(&mlkem_key())), true)),
            Ok(Some(mlkem_key()))
        );
        let refusals = [
            (
                mlkem_request(Some(b64(&mlkem_key())), false),
                "encryption_pubkey_mlkem1024p384 was sent without encryption_pubkey",
            ),
            (mlkem_request(Some(serde_json::json!("+++")), true), "encryption_pubkey_mlkem1024p384 is not base64url"),
            (
                mlkem_request(Some(b64(&mlkem_key()[..1664])), true),
                "encryption_pubkey_mlkem1024p384 is not a 1665-byte MLKEM1024-P384 public key",
            ),
            (
                mlkem_request(Some(b64(&xwing_key())), true),
                "encryption_pubkey_mlkem1024p384 is not a 1665-byte MLKEM1024-P384 public key",
            ),
        ];
        for (req, why) in refusals {
            assert_eq!(requested_mlkem1024p384_key(&req), Err(why));
        }
    }

    /// The handler's wiring for the MLKEM1024-P384 key, read in its source.
    #[test]
    fn the_handler_binds_holds_and_names_the_mlkem1024_p384_key() {
        let source = include_str!("attest.rs");
        let production = source.split("#[cfg(test)]").next().expect("the production part");
        for line in [
            "let mlkem_key = match requested_mlkem1024p384_key(&req) {",
            "xwing_key_agrees(mlkem_key.as_deref(), enclave.encryption_pubkey_mlkem1024p384.as_deref())",
            "encryption_key_mlkem1024p384: mlkem_key.as_deref(),",
            "inputs.encryption_key_mlkem1024p384.map(occam_shared::crypto::base64url_encode);",
        ] {
            assert_eq!(production.matches(line).count(), 1, "{line}");
        }
    }
}

/// S-NONCEROW (the user's decision of 2026-12-13): the Relying Party nonce in
/// the quote. A request declares binding v2 with a nonce; this service then
/// verifies the quote against the v2 block, and only that result says
/// `eat_nonce_bound`. An agent of before (binding v1) still attests while
/// `OCCAM_UNBOUND_RP_NONCE` is `accept`, its result without the claim, and is
/// refused once the switch says `refuse`.
#[cfg(test)]
mod nonce_binding_tests {
    use super::{declared_binding, expected_binding_under, result_claims, AttestRequest, ResultInputs};
    use axum::http::StatusCode;
    use occam_shared::attest_binding::{Binding, UnboundNonce};
    use occam_shared::types::{PolicyResult, TcbStatus, TeeType};
    use uuid::Uuid;

    /// The v2 vectors (`tools/testdata/attest-binding-v2-vectors.py`).
    const FIXTURE: &str = include_str!("../../../shared/tests/fixtures/attest_binding_v2.json");

    /// The body an agent sends with a Relying Party nonce: binding v2.
    fn v2_body() -> serde_json::Value {
        let v: serde_json::Value = serde_json::from_str(FIXTURE).expect("the fixture is JSON");
        v["attest_request"]["body"].clone()
    }

    fn request(body: serde_json::Value) -> AttestRequest {
        serde_json::from_value(body).expect("api-gw reads the agent's body")
    }

    fn refusal(req: &AttestRequest, unbound: UnboundNonce) -> Option<StatusCode> {
        declared_binding(req, unbound).err().map(|r| r.status())
    }

    #[test]
    fn a_v2_request_with_a_nonce_is_binding_v2_under_both_settings() {
        let req = request(v2_body());
        assert_eq!(req.binding_version, Some(2));
        for unbound in [UnboundNonce::Accept, UnboundNonce::Refuse] {
            assert_eq!(declared_binding(&req, unbound).ok(), Some(Binding::V2));
        }
    }

    /// An agent of before: no `binding_version`, a Relying Party nonce.
    /// Accepted as v1 by default, refused 400 once the switch says refuse.
    #[test]
    fn an_old_agents_nonce_is_accepted_unbound_until_the_switch_refuses_it() {
        let mut body = v2_body();
        body.as_object_mut().expect("an object").remove("binding_version");
        let req = request(body);
        assert_eq!(declared_binding(&req, UnboundNonce::Accept).ok(), Some(Binding::V1));
        assert_eq!(refusal(&req, UnboundNonce::Refuse), Some(StatusCode::BAD_REQUEST));
        // Without a Relying Party nonce there is nothing to bind: v1 under both.
        let mut body = v2_body();
        body.as_object_mut().expect("an object").remove("binding_version");
        body.as_object_mut().expect("an object").remove("nonce");
        let req = request(body);
        assert_eq!(declared_binding(&req, UnboundNonce::Refuse).ok(), Some(Binding::V1));
    }

    #[test]
    fn v2_without_a_nonce_and_an_unknown_version_are_refused() {
        let mut body = v2_body();
        body.as_object_mut().expect("an object").remove("nonce");
        assert_eq!(refusal(&request(body), UnboundNonce::Accept), Some(StatusCode::BAD_REQUEST));
        let mut body = v2_body();
        body["binding_version"] = serde_json::json!(3);
        assert_eq!(refusal(&request(body), UnboundNonce::Accept), Some(StatusCode::BAD_REQUEST));
    }

    /// The block the quote is verified against under v2 is the fixture's,
    /// computed outside the Rust; under v1 it is the keyed v1 block, and the
    /// two differ: a v2 quote never verifies as v1, nor the reverse.
    #[test]
    fn the_expected_v2_block_is_the_fixtures() {
        let body = v2_body();
        let req = request(body.clone());
        let key = occam_shared::crypto::base64url_decode(req.encryption_pubkey.as_deref().expect("a key"))
            .expect("base64url");
        let want: Vec<u8> = serde_json::from_value(body["user_data"].clone()).expect("bytes");
        let v2 = expected_binding_under(Binding::V2, &req, Some(&key), None).expect("a block");
        assert_eq!(v2.to_vec(), want);
        let v1 = expected_binding_under(Binding::V1, &req, Some(&key), None).expect("a block");
        assert_eq!(
            v1,
            occam_shared::attest_binding::attest_user_data_with_key(req.server_nonce.as_bytes(), req.enclave_id, &key)
        );
        assert_ne!(v1[..32], v2[..32], "the head moves");
        assert_eq!(v1[32..], v2[32..], "the tail is v1's");
    }

    fn answer() -> serde_json::Value {
        let level = serde_json::json!({ "fmc": 0, "bl": 9, "tee": 0, "snp": 23, "ucode": 72 });
        serde_json::json!({
            "measurement_id": occam_shared::crypto::base64url_encode(&[0xAB; 48]),
            "signer_id": occam_shared::crypto::base64url_encode(&[0x11; 48]),
            "tee_type": "SEV_SNP",
            "tcb_status": "NotPublished",
            "snp_tcb": { "reported": level, "current": level, "committed": level, "launch": level },
        })
    }

    fn inputs<'a>(answer: &'a serde_json::Value, nonce: Option<&str>, nonce_bound: bool) -> ResultInputs<'a> {
        ResultInputs {
            enclave_id: Uuid::from_u128(9),
            tenant_id: Uuid::from_u128(3),
            tee_type: TeeType::SevSnp,
            tcb_status: TcbStatus::NotPublished,
            verify_json: answer,
            gpu: Ok(None),
            policy: Some((
                Uuid::from_u128(0x11),
                PolicyResult { pass: true, policy_id: Uuid::from_u128(0x11), fail_reason: None, posture_compliance: None },
            )),
            signed_policy: None,
            encryption_key: None,
            encryption_key_xwing: None,
            encryption_key_mlkem1024p384: None,
            nonce: nonce.map(str::to_owned),
            nonce_bound,
            ttl_secs: 3600,
        }
    }

    fn wire(c: &occam_shared::types::AttestationClaims) -> serde_json::Value {
        serde_json::from_str(&serde_json::to_string(c).expect("serialises")).expect("JSON")
    }

    /// `eat_nonce_bound` is written `true` on a v2 result with a nonce, and
    /// never otherwise: absent from a v1 result (an agent of before) and from
    /// a result without a nonce, so their bytes are those of before.
    #[test]
    fn only_a_v2_result_with_a_nonce_says_eat_nonce_bound() {
        let a = answer();
        let issuer = "https://cp.test.invalid/api";
        let bound = result_claims(issuer, "test", &[], &inputs(&a, Some("cnAtbm9uY2U"), true)).expect("a result");
        assert!(bound.eat_nonce_bound);
        assert_eq!(wire(&bound)["eat_nonce_bound"], serde_json::json!(true));
        assert_eq!(wire(&bound)["eat_nonce"], "cnAtbm9uY2U");
        let unbound = result_claims(issuer, "test", &[], &inputs(&a, Some("cnAtbm9uY2U"), false)).expect("a result");
        assert!(wire(&unbound).get("eat_nonce_bound").is_none(), "an agent of before claims no binding");
        let no_nonce = result_claims(issuer, "test", &[], &inputs(&a, None, true)).expect("a result");
        assert!(wire(&no_nonce).get("eat_nonce_bound").is_none(), "no nonce, nothing bound");
        // The claim reads back; a result of before reads as not bound.
        let back: occam_shared::types::AttestationClaims =
            serde_json::from_value(wire(&unbound)).expect("reads back");
        assert!(!back.eat_nonce_bound);
    }

    /// The handler's wiring, read in its source: the binding judged once,
    /// before the server nonce is spent, under the deployment's switch; the
    /// quote verified against the declared binding's block; the result's
    /// claim from that same binding.
    #[test]
    fn the_handler_judges_the_binding_before_the_nonce_and_claims_it_from_the_verified_block() {
        let source = include_str!("attest.rs").replace("\r\n", "\n");
        let body = source
            .split("\nasync fn attest_handler(")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("attest_handler is in the file");
        let judged = "let binding = match declared_binding(&req, crate::rest::well_known::unbound_rp_nonce()) {";
        assert_eq!(body.matches("declared_binding(").count(), 1, "judged once");
        assert_eq!(body.matches(judged).count(), 1, "judged under the deployment's switch");
        let spent = body.find("consume_nonce(").expect("the nonce is spent");
        assert!(body.find(judged).expect("judged") < spent, "judged before the nonce is spent");
        assert_eq!(body.matches("expected_binding_under(binding, &req,").count(), 1, "verified under it");
        assert_eq!(body.matches("expected_binding(").count(), 0, "never the v1 block alone");
        assert_eq!(
            body.matches("nonce_bound: binding == occam_shared::attest_binding::Binding::V2,").count(),
            1,
            "the claim from the binding the quote was verified under"
        );
    }
}
