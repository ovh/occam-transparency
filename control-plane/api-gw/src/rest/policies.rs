//! Policy management endpoints.
//!
//! ```text
//! GET    /policies              - list all policies for the tenant
//! POST   /policies              - create a new policy
//! GET    /policies/:id         - get a single policy
//! PUT    /policies/:id         - update a policy
//! DELETE /policies/:id         - delete a policy
//! POST   /policies/:id/validate - dry-run validate a policy against sample data
//! POST   /policies/:id/retire   - retire a policy (2026-10-05), one-way
//! ```
//!
//! A policy anything references cannot be deleted, so a tenant **retires**
//! it: `retired_at` is set once, the row and its history stay, and the
//! policy admits, decides and releases nothing from then on
//! (`occam_shared::policy_retirement`). Retired policies stay in the listing,
//! marked (`retired_at`, `active: false`): they are still part of the signed
//! set, and the reason an enclave is refused. A retired policy is frozen -
//! `PUT` answers 409 `OCCAM_ERR_017`.
//!
//! **Tenant scoping:** every query carries an explicit
//! `WHERE tenant_id = $n`. Row-Level Security is *not* what enforces this:
//! the schema enables RLS on four tables and then neutralises it with
//! `ALTER ROLE occam BYPASSRLS`, and `SET LOCAL app.tenant_id` - asserted in
//! six doc-comments before 2026-09-06 - exists nowhere in the code. The
//! isolation is hand-written and has no safety net; see known-gaps step 06.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use occam_shared::audit_client::AuditEntry;
use occam_shared::GpuIsolationKind;
use occam_shared::{AuditAction, OccamErrorCode};

use crate::middleware::auth::{AuditActor, AuthIdentity};
use crate::middleware::tenant_ctx::TenantCtx;
use crate::AppState;

use super::error_response;

/// Paginated list response wrapper.
#[derive(Debug, Serialize)]
pub struct PaginatedResponse<T> {
    pub data: Vec<T>,
    pub total: i64,
    pub offset: i64,
    pub limit: i64,
}

/// Pagination parameters.
#[derive(Debug, Deserialize)]
pub struct ListParams {
    /// Page offset (0-based).
    #[serde(default)]
    pub offset: i64,
    /// Maximum number of items to return (capped to 100).
    #[serde(default = "default_limit")]
    pub limit: i64,
    /// Narrow an admin's fleet-wide listing to one tenant.
    ///
    /// Ignored for everyone else - see `rest::scope::listing_scope`.
    pub tenant_id: Option<Uuid>,
}

/// Default page size.
pub const fn default_limit() -> i64 {
    50
}

/// Policy response returned to clients.
///
/// `clippy::struct_excessive_bools` is allowed for the same reason it is on
/// `occam_shared::GpuPolicySpec`: this is a policy record whose fields map
/// one-to-one onto operator-facing switches - CC mode required, SPDM
/// required, co-attestation required. Folding them into a bitflag or an
/// enum would make the API less legible, not more, and each one is
/// serialised by name in the REST payload.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Serialize)]
pub struct PolicyResponse {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub tee_types: Vec<String>,
    /// First element of `tee_types` - convenience field for the UI.
    pub tee_type: String,
    pub tcb_policy: String,
    pub attestation_ttl_secs: i32,
    pub cert_ttl_secs: i32,
    /// Whether a whole secret may be stored for this tenant.
    pub require_split_secret: bool,
    /// Whether an attestation passes only for a measurement registered with a
    /// verified dm-verity root hash (`occam_shared::measured_root`).
    pub require_measured_root: bool,
    pub gpu_required: bool,
    pub gpu_allowed_models: Option<Vec<String>>,
    /// Whether the GPU must report Confidential Computing mode on.
    pub gpu_cc_mode_required: bool,
    /// Ignored by the evaluator since lot B300-07/08 (Q-16): GPU evidence is
    /// always bound to the CPU quote. Must be true when a GPU constraint
    /// applies.
    pub gpu_co_attestation_required: bool,
    /// Ignored by the evaluator since lot B300-07/08 (Q-16): GPU evidence is
    /// always verified in signature. Must be true when a GPU constraint
    /// applies.
    pub gpu_spdm_required: bool,
    /// VBIOS versions accepted, compared as numbers. Absent or empty = any.
    pub gpu_allowed_firmwares: Option<Vec<String>>,
    /// Isolation kinds accepted (`dedicated`, `multi_gpu`). Empty = any.
    pub gpu_isolation_modes: Vec<GpuIsolationKind>,
    /// Minimum NVIDIA driver version, compared component by component.
    pub gpu_min_driver_version: Option<String>,
    /// The GPU constraints apply without requiring a GPU (lot B300-07/08).
    pub gpu_constrained: bool,
    /// The fewest GPUs a result that carries GPUs may carry, `0` for none
    /// (lot B300-07/08, AI-POL-01).
    pub gpu_min_count: i32,
    /// A GPU in `devtools` mode is refused (lot B300-07/08).
    pub gpu_dev_mode_refused: bool,
    /// Minimum enclave security version. `null` = no floor.
    pub min_isvsvn: Option<i32>,
    /// Approved measurements, lowercase hex.
    ///
    /// `null` on the list endpoint and populated on `GET /policies/{id}`:
    /// reading these back costs a KMS decrypt per policy, which is one call
    /// for the editor loading a policy and a hundred for a page of fifty.
    /// `null` therefore means "not returned here", which is a different
    /// statement from `[]` - a policy whose whitelists are genuinely empty
    /// is one the evaluator refuses, not a wildcard, so the two must not
    /// look alike.
    ///
    /// They used to be `[]` in every response, which made the dashboard's
    /// edit flow impossible: `PUT` replaces the whitelists, so a caller that
    /// loaded a policy and saved it back sent the empty lists it had been
    /// given.
    pub mrenclave_whitelist: Option<Vec<String>>,
    /// Approved signing identities, same encoding and same `null` rule.
    pub mrsigner_whitelist: Option<Vec<String>>,
    pub min_tcb_status: Option<String>,
    /// `false` once the policy is retired (2026-10-05), `true` before. It
    /// was `true` for every policy until then, documented as "active until
    /// deleted".
    pub active: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// When the policy was retired, `null` while it is in force
    /// (2026-10-05, `POST /policies/{id}/retire`).
    pub retired_at: Option<DateTime<Utc>>,
    /// The SHA-256 (lowercase hex) of the Kubernetes allowlist signed into
    /// this policy, `null` when it has none (lot K8S-5b).
    pub k8s_allowlist_sha256: Option<String>,
    /// The Kubernetes allowlist itself, the canonical JSON text as stored:
    /// `null` on the list endpoint (as the whitelists, "not returned here"),
    /// the text on `GET /policies/{id}` when the policy has one (lot K8S-5b).
    pub k8s_allowlist: Option<String>,
    /// What the policy requires of a result's TCB posture (TCB-POSTURE P8):
    /// `none`, `current`, `advisories`, or `report` (P8b: judged as
    /// `current` or as the advisories named, recorded, never refusing).
    pub tcb_posture_required: String,
    /// The advisories each required `met`, sorted; `[]` unless
    /// `tcb_posture_required` is `advisories`, or `report` naming some.
    pub tcb_posture_advisories: Vec<String>,
}

/// Request body for creating a policy.
///
/// Same `struct_excessive_bools` note as `PolicyResponse` above.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Deserialize)]
pub struct CreatePolicyRequest {
    pub name: String,
    /// The tenant this policy belongs to.
    ///
    /// Required from an administrator and ignored from anyone else, who gets
    /// their own. See `creation_tenant` for why an administrator has to say.
    #[serde(default)]
    pub tenant_id: Option<Uuid>,
    #[serde(default)]
    pub tee_types: Vec<String>,
    /// Approved measurements, lowercase or uppercase hex: 96 characters for
    /// SEV-SNP and TDX (the full SHA-384, since 2026-09-28), 64 for a 32-byte
    /// value.
    ///
    /// The guide has documented this field since the doc set was written, and
    /// until 2026-09-07 there was nothing here to receive it: serde dropped
    /// it silently, the handler bound an empty array, and the resulting
    /// policy named no permitted measurement - the exact shape the
    /// production evaluator refuses. A tenant got a 201 and a policy under
    /// which every attestation failed.
    #[serde(default)]
    pub mrenclave_whitelist: Vec<String>,
    /// Approved signing identities, same encoding.
    #[serde(default)]
    pub mrsigner_whitelist: Vec<String>,
    /// Minimum acceptable enclave security version, `ISVSVN`.
    ///
    /// The production evaluator has always enforced this - `pg_store.rs`
    /// refuses an attestation whose `isvsvn` is below it. What was missing is
    /// any way for a tenant to set it: this handler's INSERT did not mention
    /// the column, so it stayed NULL and the floor applied to no policy
    /// created through the documented API.
    ///
    /// The same defect as the measurement whitelists, one field over, and
    /// found the same way - by checking whether the thing the evaluator reads
    /// is a thing the API can write.
    #[serde(default)]
    pub min_isvsvn: Option<i32>,

    #[serde(default = "default_tcb_policy")]
    pub tcb_policy: String,
    #[serde(default = "default_attestation_ttl")]
    pub attestation_ttl_secs: i32,
    #[serde(default = "default_cert_ttl")]
    pub cert_ttl_secs: i32,
    /// Refuse a secret stored under this policy that is not declared a share.
    ///
    /// **Absent on `POST` means `true`** since 2026-09-24
    /// ([`default_require_split_secret`]), and **absent on `PUT` means the
    /// stored value is kept** - see [`CreatePolicyRequest::split_on_create`]
    /// and the `COALESCE` in `update_policy`.
    ///
    /// It defaulted to `false` until then, on the reasoning that turning it on
    /// is a decision. The trouble is who ends up making it: a tenant who never
    /// read about the split stored whole secrets, and a release by this
    /// service alone then yielded the secret - exactly the position the 2-of-2
    /// split exists to leave. The anti-host property needs no key from the
    /// tenant, so it is on unless the tenant says otherwise.
    ///
    /// `Option` rather than `bool` so that the two verbs can differ. `PUT`
    /// replaces a policy, and a replacement that silently turned the
    /// requirement on for a policy written before this default would start
    /// refusing what it used to accept, and invalidate the policy set the
    /// tenant signed over the old value, without anyone having asked.
    #[serde(default)]
    pub require_split_secret: Option<bool>,
    /// Pass an attestation only if the tenant's whitelist row for the quote's
    /// measurement records a dm-verity root hash - one
    /// `POST /enclaves/mrenclaves/compute?root_hash=` found on the measured
    /// command line - and gate 1 covers it.
    ///
    /// Absent on `POST` means [`default_require_measured_root`], `false`;
    /// absent on `PUT` keeps the stored value, the same two readings as
    /// `require_split_secret` and for the same reason: a `PUT` from a client
    /// that predates the field must not clear it under a signed policy.
    #[serde(default)]
    pub require_measured_root: Option<bool>,
    #[serde(default)]
    pub gpu_required: bool,
    pub gpu_allowed_models: Option<Vec<String>>,
    /// Whether the GPU must report Confidential Computing mode on.
    ///
    /// This field and the five below it are the rest of what
    /// `policy-engine::gpu_policy` evaluates. The evaluator has seven
    /// checks; until 2026-09-13 this API could express two of them, so a
    /// tenant requiring SPDM, a driver floor or Dedicated-only GPUs had no
    /// way to say so and the columns kept whatever the schema defaulted to.
    ///
    /// The same defect as `min_isvsvn` above, and as the whitelists before
    /// it: a rule the evaluator enforces and the API cannot write.
    #[serde(default = "default_gpu_cc_mode_required")]
    pub gpu_cc_mode_required: bool,
    /// Ignored by the evaluator since lot B300-07/08 (Q-16, AI-POL-05): GPU
    /// evidence is always bound to the CPU quote. Refused `false` (400) when a
    /// GPU constraint applies; a stored row is never rewritten.
    #[serde(default = "default_gpu_co_attestation_required")]
    pub gpu_co_attestation_required: bool,
    /// Ignored by the evaluator since lot B300-07/08 (Q-16, AI-POL-05): GPU
    /// evidence is always verified in signature. Refused `false` (400) when a
    /// GPU constraint applies, so a body with a GPU part sends `true`.
    #[serde(default)]
    pub gpu_spdm_required: bool,
    /// VBIOS versions accepted, compared as hexadecimal numbers
    /// (`96.00.5e.00.01` is `96.00.5E.00.01`). Absent or empty = any.
    pub gpu_allowed_firmwares: Option<Vec<String>>,
    /// Isolation kinds accepted: `dedicated`, `multi_gpu`. Empty = any.
    ///
    /// A kind, read from the count of attested GPUs (one is `dedicated`).
    /// An unknown string is refused by serde rather than dropped, `mig`
    /// included since lot B300-07/08 (D3).
    #[serde(default)]
    pub gpu_isolation_modes: Vec<GpuIsolationKind>,
    /// Minimum NVIDIA driver version (e.g. `595.58.03`), compared component
    /// by component.
    pub gpu_min_driver_version: Option<String>,
    /// Apply the GPU constraints without requiring a GPU (lot B300-07/08,
    /// D4). Absent on `POST` means `false`; absent on `PUT` keeps the stored
    /// value.
    #[serde(default)]
    pub gpu_constrained: Option<bool>,
    /// The fewest GPUs a result that carries GPUs may carry, `0` to `16`
    /// (lot B300-07/08, AI-POL-01).
    /// Absent on `POST` means `0`; absent on `PUT` keeps the stored value.
    #[serde(default)]
    pub gpu_min_count: Option<i32>,
    /// Refuse a GPU in `devtools` mode (lot B300-07/08). Absent on `POST`
    /// means `true`; absent on `PUT` keeps the stored value.
    #[serde(default)]
    pub gpu_dev_mode_refused: Option<bool>,
    /// The Kubernetes allowlist signed into this policy (lot K8S-5b, Q-K-04):
    /// the canonical `occam-k8s-allowlist/v1` JSON text, stored and signed as
    /// the bytes sent (`occam.tenant_signing.canonical_k8s_allowlist` writes
    /// it). Absent or `""` on `POST` is none; absent on `PUT` keeps the stored
    /// value, `""` clears it. Checked by `occam_shared::k8s_allowlist::problem`
    /// (at most 1 MiB, a JSON object of its schema), a 400 otherwise.
    #[serde(default)]
    pub k8s_allowlist: Option<String>,
    /// What the policy requires of a result's TCB posture (TCB-POSTURE P8, a
    /// contract change): `none`, `current` (refuse a posture `behind` or
    /// `unknown`, and a result without one), `advisories` (refuse unless
    /// each of `tcb_posture_advisories` is listed `met`) or `report` (P8b:
    /// judged as `current`, or as the advisories when it names some, the
    /// outcome recorded on the attestation record and never a refusal). Absent on `POST`
    /// means `none`; absent on `PUT` keeps the stored requirement. Read by
    /// `occam_shared::tcb_posture_requirement::TcbPostureRequirement::from_columns`,
    /// a 400 otherwise.
    #[serde(default)]
    pub tcb_posture_required: Option<String>,
    /// The advisories `tcb_posture_required: "advisories"` names, 1 to 32
    /// ids of letters, digits, `.`, `_` and `-`; 0 to 32 under `report`;
    /// empty or absent otherwise.
    /// Refused without `tcb_posture_required`.
    #[serde(default)]
    pub tcb_posture_advisories: Option<Vec<String>>,
}

pub fn default_tcb_policy() -> String {
    "standard".to_string()
}
pub const fn default_attestation_ttl() -> i32 {
    3600
}
pub const fn default_cert_ttl() -> i32 {
    // Mirrors `policies.cert_ttl_secs DEFAULT 14400`, and both were 86400
    // until 2026-09-17.
    //
    // The value did not matter while the field was inert. It does now that
    // `enrollment-svc` issues against it: leaving it at a day would have put
    // every enclave with a policy back on the 24-hour certificate the same
    // afternoon the deployment default came down to four hours - the wiring
    // would have undone the change it shipped beside.
    //
    // Existing rows keep whatever they were written with. Rewriting them
    // would be changing an operator's stated intent without being asked, and
    // a policy whose value is not the one the operator set is the same defect
    // as a policy whose value is ignored.
    14_400
}
// What `POST /policies` stores when `require_split_secret` is absent: the
// shared `occam_shared::default_require_split_secret`, brought in under the
// name the rest of this module and the conformance suite use.
pub use occam_shared::default_require_split_secret;
// Likewise for `require_measured_root`: `false`, from the one shared function.
pub use occam_shared::default_require_measured_root;
/// Mirrors `policies.gpu_cc_mode_required DEFAULT TRUE`.
///
/// A serde default that disagreed with the column default would mean a
/// policy created without the field behaving differently depending on
/// whether the row was written by this handler or by policy-engine.
pub const fn default_gpu_cc_mode_required() -> bool {
    true
}
/// Mirrors `policies.gpu_co_attestation_req DEFAULT TRUE`.
pub const fn default_gpu_co_attestation_required() -> bool {
    true
}
// The three GPU switches of lot B300-07/08, from the shared functions the
// column defaults and the conformance suite read.
pub use occam_shared::{default_gpu_constrained, default_gpu_dev_mode_refused, default_gpu_min_count};

/// The three GPU switches lot B300-07/08 added, as a row stores them or as a
/// write will (D4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GpuSwitches {
    /// `gpu_constrained`.
    constrained: bool,
    /// `gpu_min_count`.
    min_count: i16,
    /// `gpu_dev_mode_refused`.
    dev_mode_refused: bool,
}

impl GpuSwitches {
    /// What a `POST` that names none of them stores.
    fn defaults() -> Self {
        Self {
            constrained: default_gpu_constrained(),
            min_count: i16::from(default_gpu_min_count()),
            dev_mode_refused: default_gpu_dev_mode_refused(),
        }
    }
}

/// The GPU part of a write, checked: its switches as they will be stored, its
/// models parsed and their stored spelling.
struct CheckedGpu {
    switches: GpuSwitches,
    models: Vec<occam_shared::GpuModel>,
    stored_models: Option<Vec<String>>,
}

/// Request body for updating a policy.
///
/// The same body as `CreatePolicyRequest`, and now literally the same type.
/// It was a second struct with the same eleven fields and the same doc
/// comments copied across, which meant every field added to one had to be
/// remembered in the other - `min_isvsvn` and the GPU switches each had to
/// be added twice, and a field added to only one would make `PUT` silently
/// drop what `POST` accepted.
///
/// The OpenAPI document still declares both schemas, because a caller reads
/// them as two separate request bodies.
pub type UpdatePolicyRequest = CreatePolicyRequest;

/// Validation result returned by the validate endpoint.
#[derive(Debug, Serialize)]
pub struct ValidationResult {
    /// Whether the policy is valid.
    pub valid: bool,
    /// Validation errors (empty when valid).
    pub errors: Vec<String>,
}

/// The body limit of the policy routes (K8S-5b, 2026-10-18), in bytes.
///
/// A policy may carry a Kubernetes allowlist of up to
/// [`occam_shared::k8s_allowlist::MAX_BYTES`] (1 MiB), and it travels as a
/// JSON string: the worst a standard JSON encoder writes is three bytes for
/// one (Python's default `ensure_ascii`, which the SDK's HTTP client uses,
/// writes a two-byte character as the six bytes of `\uXXXX` and a four-byte
/// one as twelve; `\"` and `\\` are two for one). Under the global
/// [`crate::DEFAULT_BODY_LIMIT`] of 256 KiB an allowlist of about a quarter of
/// its announced size was a `413` from the transport (found by the lot's
/// verification). So: three times the allowlist's limit, and the 256 KiB the
/// rest of a policy had before. The ingress admits it (`proxy-body-size`
/// "8m", charts/occam/values.yaml), which
/// `a_policy_with_the_largest_allowlist_fits_the_policy_routes` holds.
pub const POLICY_BODY_LIMIT: usize =
    3 * occam_shared::k8s_allowlist::MAX_BYTES + crate::DEFAULT_BODY_LIMIT;

/// Register policy routes, with their own body limit, [`POLICY_BODY_LIMIT`]
/// (inside the global cap, which it overrides for these routes only).
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/policies", get(list_policies).post(create_policy))
        .route(
            "/policies/{id}",
            get(get_policy).put(update_policy).delete(delete_policy),
        )
        .route("/policies/{id}/validate", post(validate_policy))
        .route("/policies/{id}/retire", post(retire_policy))
        .layer(axum::extract::DefaultBodyLimit::max(POLICY_BODY_LIMIT))
}

/// `GET /policies` - list policies for the authenticated tenant.
async fn list_policies(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: axum::Extension<AuthIdentity>,
    Query(params): Query<ListParams>,
) -> impl IntoResponse {
    // See attestations.rs: `?limit=-1` is a 500 without the lower bound.
    let limit = params.limit.clamp(1, 100);
    let offset = params.offset.max(0);
    // `None` means every tenant. `to_response` is synchronous and
    // decrypts nothing, so a listing that spans tenants needs no
    // per-row key - unlike the audit listing, where assuming one key
    // would have decrypted nothing.
    let scope =
        crate::rest::scope::listing_scope(Some(&identity), tenant_ctx.tenant_id, params.tenant_id);

    let total: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM policies WHERE ($1::uuid IS NULL OR tenant_id = $1)")
            .bind(scope)
            .fetch_one(&state.db)
            .await
            .unwrap_or((0,));

    let result: Result<Vec<PolicyRow>, _> = sqlx::query_as(
        "SELECT id, tenant_id, name, tee_types, tcb_policy, attestation_ttl_secs, cert_ttl_secs, \
         require_split_secret, require_measured_root, \
         gpu_required, gpu_allowed_models, gpu_cc_mode_required, gpu_co_attestation_req, \
         gpu_spdm_required, gpu_allowed_firmwares, gpu_isolation_modes, \
         gpu_min_driver_version, min_isvsvn, \
         gpu_constrained, gpu_min_count, gpu_dev_mode_refused, \
         mrenclave_whitelist_enc, mrsigner_whitelist_enc, whitelist_format, \
         created_at, updated_at, retired_at, \
         encode(sha256(k8s_allowlist), 'hex') AS k8s_allowlist_sha256, tcb_posture_required, tcb_posture_advisories \
         FROM policies \
         WHERE ($1::uuid IS NULL OR tenant_id = $1) \
         ORDER BY created_at DESC \
         LIMIT $2 OFFSET $3",
    )
    .bind(scope)
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.db)
    .await;

    match result {
        Ok(rows) => {
            let policies: Result<Vec<PolicyResponse>, _> =
                rows.into_iter().map(to_response).collect();
            match policies {
                Ok(data) => (
                    StatusCode::OK,
                    Json(PaginatedResponse {
                        data,
                        total: total.0,
                        offset,
                        limit,
                    }),
                )
                    .into_response(),
                Err((status, code, message)) => error_response(status, code, &message),
            }
        }
        Err(e) => {
            tracing::error!(error = %e, "list_policies query failed");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Internal error",
            )
        }
    }
}


/// Encrypt one serialised whitelist with the tenant's key.
async fn encrypt_whitelist(
    state: &AppState,
    tenant_id: Uuid,
    plaintext: &[u8],
) -> Result<Vec<u8>, (StatusCode, OccamErrorCode, String)> {
    if plaintext.is_empty() {
        // Nothing to encrypt, and an empty ciphertext is what the reader
        // treats as an empty list. Calling the KMS to encrypt zero bytes
        // would store a non-empty ciphertext that decrypts to nothing, which
        // reads the same but costs a KMS round trip on every policy.
        return Ok(Vec::new());
    }
    let region = match state.tenant_regions.of(tenant_id).await {
        Ok(Some(region)) => region,
        Ok(None) => {
            tracing::error!(tenant_id = %tenant_id, "policies: unknown tenant, refusing to seal");
            return Err((
                StatusCode::NOT_FOUND,
                OccamErrorCode::ValidationFailed,
                "No such tenant".to_owned(),
            ));
        }
        // Never "No such tenant" on a failed read (Fable audit of 2026-11-01).
        Err(e) => {
            tracing::error!(tenant_id = %tenant_id, error = %e, "policies: the tenant's region could not be read");
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                OccamErrorCode::KmsUnavailable,
                "Could not read the tenant".to_owned(),
            ));
        }
    };
    occam_shared::tenant_crypto::seal(&*state.kms, tenant_id, &region, plaintext)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "KMS encrypt failed for a policy whitelist");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                OccamErrorCode::KmsUnavailable,
                "the whitelist could not be encrypted".to_owned(),
            )
        })
}

/// Read a row's two whitelists back as hex, in whichever shape the row is in.
///
/// The shape comes from `occam_shared::policy_whitelist::stored_shape`, the
/// same function `policy-engine` reads with. A format this build does not
/// know is an error, not a fall back to plaintext: reading ciphertext as
/// digests produces a whitelist of garbage, and a policy of garbage refuses
/// every attestation for a reason nobody can find.
async fn decode_whitelists(
    state: &AppState,
    tenant_id: Uuid,
    row: &PolicyRow,
) -> Result<(Vec<String>, Vec<String>), (StatusCode, OccamErrorCode, String)> {
    use occam_shared::policy_whitelist as wl;

    let Some(shape) = wl::stored_shape(row.whitelist_format) else {
        tracing::error!(
            policy_id = %row.id,
            format = row.whitelist_format,
            "policies.whitelist_format is a value this build does not know"
        );
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            OccamErrorCode::ValidationFailed,
            "this policy is stored in a format this release cannot read".to_owned(),
        ));
    };

    let mrenclave = read_whitelist(
        state,
        tenant_id,
        &row.mrenclave_whitelist_enc,
        shape.mrenclave_encrypted,
        row.whitelist_format,
    )
    .await?;
    let mrsigner = read_whitelist(
        state,
        tenant_id,
        &row.mrsigner_whitelist_enc,
        shape.mrsigner_encrypted,
        row.whitelist_format,
    )
    .await?;
    Ok((mrenclave, mrsigner))
}

/// One stored whitelist column, as lowercase hex at each entry's full length.
///
/// `format` is the row's `whitelist_format`: 1 and 2 are 32-byte
/// concatenations, 3 (2026-09-28) is length-prefixed and the only one that
/// holds a 48-byte measurement.
async fn read_whitelist(
    state: &AppState,
    tenant_id: Uuid,
    stored: &[u8],
    encrypted: bool,
    format: i16,
) -> Result<Vec<String>, (StatusCode, OccamErrorCode, String)> {
    use occam_shared::policy_whitelist as wl;

    if stored.is_empty() {
        return Ok(Vec::new());
    }

    let plaintext = if encrypted {
        let region = match state.tenant_regions.of(tenant_id).await {
            Ok(region) => region.unwrap_or_default(),
            Err(e) => {
                tracing::error!(tenant_id = %tenant_id, error = %e, "policies: the tenant's region could not be read");
                return Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    OccamErrorCode::KmsUnavailable,
                    "the tenant could not be read".to_owned(),
                ));
            }
        };
        // `unwrap_or_default` ici et pas un refus : `open` retombe de toute
        // facon sur le nom historique, donc une region vide degrade la lecture
        // en un aller-retour de plus, jamais en une politique illisible.
        occam_shared::tenant_crypto::open(&*state.kms, tenant_id, &region, stored)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "KMS decrypt failed for a policy whitelist");
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    OccamErrorCode::KmsUnavailable,
                    "the whitelist could not be decrypted".to_owned(),
                )
            })?
            .as_bytes()
            .to_vec()
    } else {
        stored.to_vec()
    };

    let digests = wl::deserialize(&plaintext, format).map_err(|e| {
        tracing::error!(error = %e, "a stored whitelist is malformed");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            OccamErrorCode::ValidationFailed,
            "this policy's whitelist is malformed in storage".to_owned(),
        )
    })?;

    Ok(digests.iter().map(occam_shared::Measurement::to_hex).collect())
}


/// The columns a policy write actually sets.
///
/// One struct and one function rather than two calls in each handler: it
/// keeps `create_policy` under clippy's line limit, and more usefully it
/// means the two handlers cannot validate different subsets of the same body -
/// which is how `min_isvsvn` came to be enforced by the evaluator and
/// settable by neither handler.
struct PolicyColumns {
    mrenclave_enc: Vec<u8>,
    mrsigner_enc: Vec<u8>,
    min_isvsvn: Option<i16>,
    /// The TEE types in the spelling the evaluator parses, not the caller's.
    tee_types: Vec<String>,
    /// `gpu_allowed_models` in its canonical spelling (`B300`), as given.
    gpu_allowed_models: Option<Vec<String>>,
    /// The three GPU switches as this write leaves them (lot B300-07/08).
    gpu: GpuSwitches,
    /// The Kubernetes allowlist this write stores (lot K8S-5b): on a `POST`
    /// the bytes or `None`; on a `PUT` `None` keeps the stored value and
    /// `Some(empty)` clears it.
    k8s_allowlist: Option<Vec<u8>>,
    /// The TCB posture requirement this write stores (TCB-POSTURE P8): on a
    /// `POST` always `Some`; on a `PUT` `None` keeps the stored one.
    tcb_posture: Option<occam_shared::tcb_posture_requirement::TcbPostureRequirement>,
}

/// Validate and encode everything a policy write stores.
///
/// The validation is `occam_shared::policy_rules::validate_policy_spec` -
/// the function `policy-engine` has always validated with, and which this
/// path did not call. The how-to guide lists its rules as the ones a policy
/// creation is held to; until 2026-09-13 they applied to the internal
/// writer only, so through the documented API a policy could carry a
/// negative TTL, no TEE type, or co-attestation without SPDM.
///
/// `stored` is the row's three GPU switches on a `PUT`, `None` on a `POST`:
/// the rules see the values the row will hold, so a `PUT` that omits
/// `gpu_constrained` on a constrained policy is still held to the GPU rules
/// (lot B300-07/08).
async fn policy_columns(
    state: &AppState,
    tenant_id: Uuid,
    body: &CreatePolicyRequest,
    stored: Option<GpuSwitches>,
) -> Result<PolicyColumns, (StatusCode, OccamErrorCode, String)> {
    use occam_shared::policy_whitelist as wl;

    if body.mrenclave_whitelist.is_empty() && body.mrsigner_whitelist.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            OccamErrorCode::ValidationFailed,
            "a policy must name at least one approved measurement or signing \
             identity: an empty whitelist is refused at evaluation, not treated \
             as a wildcard"
                .to_owned(),
        ));
    }

    let (mrenclave, mrsigner) = parse_whitelists(body)?;
    let min_isvsvn = encode_min_isvsvn(body.min_isvsvn)?;

    let tee_types = canonical_tee_types(&body.tee_types)?;
    let gpu = body.checked_gpu(stored)?;
    let k8s_allowlist = if stored.is_some() { body.allowlist_on_update() } else { body.allowlist_on_create() }
        .map_err(|e| (StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, e))?;
    let tcb_posture = body
        .posture_on_write(stored.is_none())
        .map_err(|e| (StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, e))?;
    let spec = body.to_spec(&tee_types, mrenclave.clone(), mrsigner.clone(), min_isvsvn, &gpu)?;
    occam_shared::policy_rules::validate_policy_spec(&spec).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            OccamErrorCode::ValidationFailed,
            e.to_string(),
        )
    })?;

    let mrenclave_enc =
        encrypt_whitelist(state, tenant_id, &wl::serialize(&mrenclave)).await?;
    let mrsigner_enc = encrypt_whitelist(state, tenant_id, &wl::serialize(&mrsigner)).await?;

    Ok(PolicyColumns {
        mrenclave_enc,
        mrsigner_enc,
        min_isvsvn,
        tee_types,
        gpu_allowed_models: gpu.stored_models,
        gpu: gpu.switches,
        k8s_allowlist,
        tcb_posture,
    })
}

/// A policy's MRENCLAVE and MRSIGNER whitelists, in that order.
type Whitelists = (Vec<occam_shared::Measurement>, Vec<occam_shared::Measurement>);

/// The two whitelists of a body, each entry at its full length.
///
/// 64 hex characters (SHA-256, a 32-byte value) or 96 (SHA-384, SEV-SNP and TDX), through
/// `occam_shared::policy_whitelist::parse_hex_digests`, the one parser. Until
/// 2026-09-28 a 96-character entry was refused as "not yet supported", so no
/// policy could name an SEV-SNP or TDX measurement at its real length.
fn parse_whitelists(
    body: &CreatePolicyRequest,
) -> Result<Whitelists, (StatusCode, OccamErrorCode, String)> {
    let parse = |list: &[String], field: &str| {
        occam_shared::policy_whitelist::parse_hex_digests(list).map_err(|(i, e)| {
            (
                StatusCode::BAD_REQUEST,
                OccamErrorCode::ValidationFailed,
                format!("{field}[{i}]: {e}"),
            )
        })
    };
    Ok((
        parse(&body.mrenclave_whitelist, "mrenclave_whitelist")?,
        parse(&body.mrsigner_whitelist, "mrsigner_whitelist")?,
    ))
}

/// The TEE types a request names, in the spelling the evaluator reads.
///
/// The strings used to be stored exactly as sent. `policy-engine` parses
/// them with a table of SCREAMING_SNAKE_CASE names and **drops** whatever
/// does not match, so `sev-snp` or a typo produced a policy that named no
/// hardware and matched nothing - with a 201 and no warning. Parsing here
/// turns that into a 400.
///
/// Since 2026-10-11 the hyphen form a policy is read in (`SEV-SNP`) is
/// accepted too, through [`crate::rest::stored_tee_type`], so that a body read
/// with `GET` can be sent back with `PUT` (F-POLRT). What is stored does not
/// change: the underscore form.
fn canonical_tee_types(
    raw: &[String],
) -> Result<Vec<String>, (StatusCode, OccamErrorCode, String)> {
    raw.iter()
        .map(|s| {
            occam_shared::policy_rules::parse_tee_type(&crate::rest::stored_tee_type(s))
                .map(occam_shared::policy_rules::tee_type_to_str)
                .map_err(|_| {
                    (
                        StatusCode::BAD_REQUEST,
                        OccamErrorCode::ValidationFailed,
                        format!("{s:?} is not a TEE type this service knows"),
                    )
                })
        })
        .collect()
}

impl CreatePolicyRequest {
    /// The split requirement a **new** policy is written with.
    ///
    /// The caller's value when it gave one, [`default_require_split_secret`]
    /// otherwise. Only `create_policy` calls this; `update_policy` binds the
    /// `Option` itself so that absence keeps the stored value.
    #[must_use]
    pub(crate) fn split_on_create(&self) -> bool {
        self.require_split_secret
            .unwrap_or(default_require_split_secret())
    }

    /// The measured-root requirement a **new** policy is written with: the
    /// caller's value, [`default_require_measured_root`] otherwise. As for
    /// [`Self::split_on_create`], `update_policy` binds the `Option` itself.
    #[must_use]
    pub(crate) fn measured_root_on_create(&self) -> bool {
        self.require_measured_root
            .unwrap_or(default_require_measured_root())
    }

    /// The Kubernetes allowlist a **new** policy is written with (lot
    /// K8S-5b): `None` when the body sends none or `""`, its bytes otherwise,
    /// or the reason they cannot be one.
    pub(crate) fn allowlist_on_create(&self) -> Result<Option<Vec<u8>>, String> {
        match self.k8s_allowlist.as_deref() {
            None | Some("") => Ok(None),
            Some(text) => checked_allowlist(text).map(Some),
        }
    }

    /// The Kubernetes allowlist a `PUT` writes (lot K8S-5b): `None` keeps the
    /// stored value (the field absent), `Some(empty)` clears it (`""`), the
    /// bytes otherwise, or the reason they cannot be one.
    pub(crate) fn allowlist_on_update(&self) -> Result<Option<Vec<u8>>, String> {
        match self.k8s_allowlist.as_deref() {
            None => Ok(None),
            Some("") => Ok(Some(Vec::new())),
            Some(text) => checked_allowlist(text).map(Some),
        }
    }

    /// The TCB posture requirement a write stores (TCB-POSTURE P8), through
    /// `TcbPostureRequirement::from_columns`, the one reading: on a `POST`
    /// (`create`) absent is `none`; on a `PUT` absent is `None`, which keeps
    /// the stored requirement. `tcb_posture_advisories` without
    /// `tcb_posture_required` is refused, so that a `PUT` never leaves a pair
    /// it did not check.
    pub(crate) fn posture_on_write(
        &self,
        create: bool,
    ) -> Result<Option<occam_shared::tcb_posture_requirement::TcbPostureRequirement>, String> {
        use occam_shared::tcb_posture_requirement::TcbPostureRequirement;
        match (self.tcb_posture_required.as_deref(), self.tcb_posture_advisories.as_deref()) {
            (None, None) => Ok(create.then_some(TcbPostureRequirement::None)),
            (None, Some(_)) => {
                Err("tcb_posture_advisories is accepted only with tcb_posture_required".to_owned())
            }
            (Some(mode), advisories) => {
                TcbPostureRequirement::from_columns(mode, advisories.unwrap_or_default()).map(Some)
            }
        }
    }

    /// The GPU part of this body, checked (lot B300-07/08).
    ///
    /// Each model is parsed whenever the list is given, a GPU part or not,
    /// and refused with its position when the service does not know it:
    /// until that lot an unknown model was dropped, which widened the policy
    /// (C-24). It is stored in its canonical spelling (`b300` as `B300`), as
    /// the TEE types are. The three switches are this body's where it gives
    /// them, `stored` (a `PUT`) or the defaults (a `POST`) where it does not;
    /// `gpu_min_count` outside `0` to `16` is a 400.
    fn checked_gpu(
        &self,
        stored: Option<GpuSwitches>,
    ) -> Result<CheckedGpu, (StatusCode, OccamErrorCode, String)> {
        let refused = |message: String| (StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, message);
        let models = self
            .gpu_allowed_models
            .iter()
            .flatten()
            .enumerate()
            .map(|(i, m)| {
                occam_shared::policy_rules::parse_gpu_model(m).ok_or_else(|| {
                    refused(format!(
                        "gpu_allowed_models[{i}]: {m:?} is not a GPU model this service knows: {}",
                        occam_shared::GpuModel::B300
                    ))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let stored_models = self
            .gpu_allowed_models
            .as_ref()
            .map(|_| models.iter().map(ToString::to_string).collect());
        let base = stored.unwrap_or_else(GpuSwitches::defaults);
        let max = occam_shared::policy_rules::GPU_MIN_COUNT_MAX;
        let min_count = match self.gpu_min_count {
            None => base.min_count,
            Some(n) => i16::try_from(n)
                .ok()
                .filter(|n| (0..=i16::from(max)).contains(n))
                .ok_or_else(|| refused(format!("gpu_min_count must be between 0 and {max}; got {n}")))?,
        };
        Ok(CheckedGpu {
            switches: GpuSwitches {
                constrained: self.gpu_constrained.unwrap_or(base.constrained),
                min_count,
                dev_mode_refused: self.gpu_dev_mode_refused.unwrap_or(base.dev_mode_refused),
            },
            models,
            stored_models,
        })
    }

    /// The shared `PolicySpec` this body describes, for validation.
    ///
    /// Only ever used to validate: the write itself binds the request's own
    /// fields. Building it is what lets both writers of the table share one
    /// set of rules instead of one of them having none. The GPU part exists
    /// when `gpu_required` or the switch `gpu_constrained` the row will hold
    /// is set (`policy_rules::gpu_constraints_apply`, lot B300-07/08).
    fn to_spec(
        &self,
        tee_types: &[String],
        mrenclave_whitelist: Vec<occam_shared::Measurement>,
        mrsigner_whitelist: Vec<occam_shared::Measurement>,
        min_isvsvn: Option<i16>,
        gpu: &CheckedGpu,
    ) -> Result<occam_shared::PolicySpec, (StatusCode, OccamErrorCode, String)> {
        let ttl = |v: i32, field: &str| {
            u32::try_from(v).map_err(|_| {
                (
                    StatusCode::BAD_REQUEST,
                    OccamErrorCode::ValidationFailed,
                    format!("{field} must not be negative"),
                )
            })
        };

        let applies =
            occam_shared::policy_rules::gpu_constraints_apply(self.gpu_required, gpu.switches.constrained);
        let gpu_policy = applies.then(|| occam_shared::GpuPolicySpec {
            required: self.gpu_required,
            allowed_models: gpu.models.clone(),
            cc_mode_required: self.gpu_cc_mode_required,
            min_driver_version: self.gpu_min_driver_version.clone(),
            allowed_firmware_versions: self.gpu_allowed_firmwares.clone().unwrap_or_default(),
            isolation_modes: self.gpu_isolation_modes.clone(),
            co_attestation_required: self.gpu_co_attestation_required,
            spdm_required: self.gpu_spdm_required,
            // Checked to 0..=16 by `checked_gpu`.
            min_count: u8::try_from(gpu.switches.min_count).unwrap_or(u8::MAX),
            dev_mode_refused: gpu.switches.dev_mode_refused,
        });

        Ok(occam_shared::PolicySpec {
            name: self.name.clone(),
            tee_types: tee_types
                .iter()
                .filter_map(|t| occam_shared::policy_rules::parse_tee_type(t).ok())
                .collect(),
            mrenclave_whitelist,
            mrsigner_whitelist,
            // `encode_min_isvsvn` already refused anything negative, so
            // this cannot truncate; `try_from` rather than `as` so that a
            // future change to that range fails loudly instead of wrapping.
            min_isvsvn: min_isvsvn.map(|v| u16::try_from(v).unwrap_or(0)),
            tcb_policy: parse_tcb_policy(&self.tcb_policy)?,
            attestation_ttl_secs: ttl(self.attestation_ttl_secs, "attestation_ttl_secs")?,
            cert_ttl_secs: ttl(self.cert_ttl_secs, "cert_ttl_secs")?,
            // Validation only, so the create-time reading is the right one
            // and no rule in `PolicySpec` validation depends on this field.
            require_split_secret: self.split_on_create(),
            require_measured_root: self.measured_root_on_create(),
            gpu_policy,
        })
    }
}



/// The bytes of a Kubernetes allowlist sent as text, held to
/// `occam_shared::k8s_allowlist::problem` (lot K8S-5b): stored as sent, never
/// parsed into a value and written again.
fn checked_allowlist(text: &str) -> Result<Vec<u8>, String> {
    let bytes = text.as_bytes();
    occam_shared::k8s_allowlist::problem(bytes).map_or_else(|| Ok(bytes.to_vec()), |reason| Err(format!("k8s_allowlist: {reason}")))
}

/// The SHA-256 of an allowlist's bytes, as the response names it.
fn allowlist_sha256(bytes: &[u8]) -> String {
    occam_shared::policy_whitelist::to_hex(&occam_shared::crypto::sha256(bytes))
}

/// A policy's `tcb_policy`, or the 400 that names the accepted values.
///
/// Read with serde, the reading `occam_shared::TcbPolicy` declares
/// (`rename_all = "lowercase"`), so the three spellings accepted here are
/// exactly the three the column's CHECK admits and the three policy-engine's
/// `parse_tcb_policy` (`pg_store.rs`) reads by name. Until 2026-10-05
/// anything else was validated as `standard` and then refused by that CHECK: `"Strict"` or a typo got a 500 and no reason
/// (audit of 2026-10-03). Not case-folded: the stored string is part of what
/// a tenant signs (`occam_shared::policy_set`), and a value silently
/// rewritten would no longer be the one it signed.
fn parse_tcb_policy(
    raw: &str,
) -> Result<occam_shared::TcbPolicy, (StatusCode, OccamErrorCode, String)> {
    serde_json::from_value(serde_json::Value::String(raw.to_owned())).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            OccamErrorCode::ValidationFailed,
            format!(
                "tcb_policy {raw:?} is not one of \"strict\", \"standard\", \"permissive\" \
                 (lowercase, as stored)"
            ),
        )
    })
}

/// The stored form of a policy's `ISVSVN` floor, or a refusal.
///
/// The column is a `SMALLINT`, so the range is `0..=32767`. Checked here
/// rather than at evaluation: the evaluator already refuses a negative
/// minimum, but it does so by failing every attestation under that policy,
/// with a reason the tenant cannot act on. A bad value is a bad request.
fn encode_min_isvsvn(
    value: Option<i32>,
) -> Result<Option<i16>, (StatusCode, OccamErrorCode, String)> {
    value.map_or(Ok(None), |v| {
        i16::try_from(v).ok().filter(|v| *v >= 0).map(Some).ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                OccamErrorCode::ValidationFailed,
                format!("min_isvsvn must be between 0 and {}, got {v}", i16::MAX),
            )
        })
    })
}

/// A write to a tenant's policies, as the signed-set guard names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PolicyWrite {
    /// `POST /policies`.
    Create,
    /// `PUT /policies/:id`.
    Update,
    /// `POST /policies/:id/retire`, of a policy still in force.
    Retire,
    /// `DELETE /policies/:id`.
    Delete,
}

impl PolicyWrite {
    /// Why the write is refused for a tenant that signs its policies.
    ///
    /// Each names what makes the change and signs the set again at once.
    const fn refusal(self) -> &'static str {
        match self {
            Self::Create => concat!(
                "This tenant signs its policies: a new policy leaves the stored set ",
                "unsigned, and every attestation of the tenant is refused until the set is ",
                "signed again. Add it to your policies file and run ",
                "examples/resign_policies.py --apply <name> where the tenant key is: it ",
                "creates the policy and signs the set at once. A caller that signs the set ",
                "itself right after sends acknowledge_unsigned=true."
            ),
            Self::Update => concat!(
                "This tenant signs its policies: changing one leaves the stored set ",
                "unsigned, and every attestation of the tenant is refused until the set is ",
                "signed again. Change it in your policies file and run ",
                "examples/resign_policies.py --apply <name> where the tenant key is: it ",
                "updates the policy and signs the set at once. A caller that signs the set ",
                "itself right after sends acknowledge_unsigned=true."
            ),
            Self::Retire => concat!(
                "This tenant signs its policies: retiring one changes the signed set, and ",
                "every attestation of the tenant is refused until the set is signed again. ",
                "Run examples/retire_policy.py where the tenant key is: it retires the ",
                "policy and signs the set at once. A caller that signs the set itself right ",
                "after sends acknowledge_unsigned=true."
            ),
            Self::Delete => concat!(
                "This tenant signs its policies: deleting one leaves the stored set ",
                "unsigned, and every attestation of the tenant is refused until the set is ",
                "signed again. Retire the policy (examples/retire_policy.py), or run ",
                "examples/resign_policies.py --delete <name> where the tenant key is: it ",
                "deletes the policy and signs the set at once. A caller that signs the set ",
                "itself right after sends acknowledge_unsigned=true."
            ),
        }
    }
}

/// Whether a write must be refused.
///
/// The tenant signs its policies and the caller does not say it signs the
/// set again at once. On the reference host (2026-10-05) a retired policy of
/// `OCCAM_CP` was deleted from the dashboard, and every attestation of the
/// tenant was refused for an hour, until the set was signed again; a new or
/// changed policy does the same.
const fn write_needs_resign(tenant_signs: bool, acknowledged: bool) -> bool {
    tenant_signs && !acknowledged
}

/// Whether the tenant signs its policies.
///
/// A signing key registered - from then on the evaluator refuses every
/// attestation of the tenant unless the stored set verifies, as the
/// dashboard's `retireMode` reads it - or a signature at the epoch in force.
pub async fn tenant_signs_policies(state: &AppState, tenant_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM tenants t WHERE t.id = $1 \
           AND (t.whitelist_pubkey IS NOT NULL \
                OR EXISTS (SELECT 1 FROM policy_set_signatures s \
                            WHERE s.tenant_id = t.id AND s.epoch = t.policy_set_epoch)))",
    )
    .bind(tenant_id)
    .fetch_one(&state.db)
    .await
}

/// The query of a write to a tenant's policies (2026-10-05).
#[derive(Debug, Default, Deserialize)]
struct SignedSetParams {
    /// The caller signs the policy set again at once.
    ///
    /// The SDK's tools that sign after writing send it.
    #[serde(default)]
    acknowledge_unsigned: bool,
}

impl SignedSetParams {
    /// The answer to a write that must not go on, or `None`.
    ///
    /// 409 when it would leave the tenant's signed set unsigned, 500 when
    /// whether the tenant signs cannot be read.
    async fn refusal(
        self,
        state: &AppState,
        owner: Uuid,
        write: PolicyWrite,
    ) -> Option<axum::response::Response> {
        self.check(state, owner, write).await.err().map(|r| *r)
    }

    /// [`Self::refusal`], with what the write may go on under: `Ok(true)`
    /// when the tenant signs its policies and the caller acknowledged the
    /// set it leaves unsigned (ADMIN-CLEAN: said in the retirement's entry).
    async fn check(
        self,
        state: &AppState,
        owner: Uuid,
        write: PolicyWrite,
    ) -> Result<bool, Box<axum::response::Response>> {
        match tenant_signs_policies(state, owner).await {
            Ok(signs) if write_needs_resign(signs, self.acknowledge_unsigned) => {
                Err(Box::new(error_response(
                    StatusCode::CONFLICT,
                    OccamErrorCode::PolicyViolation,
                    write.refusal(),
                )))
            }
            Ok(signs) => Ok(signs),
            Err(e) => {
                tracing::error!(error = %e, ?write, "the tenant's signing state could not be read");
                Err(Box::new(error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    OccamErrorCode::KmsUnavailable,
                    "Internal error",
                )))
            }
        }
    }
}

/// The details of a retirement's entry (ADMIN-CLEAN, 2026-10-23).
///
/// `policy_id:<id>` as every policy entry, then ` signed_set_changed:true`
/// when the tenant signs its policies: the stored set no longer matches its
/// signature, and every attestation of the tenant is refused until it signs
/// again (its own tools sign right after; an operator's retirement leaves
/// that to the tenant). Then ` forced_by_operator:true` when an
/// administrator retired a policy of another tenant than its own.
pub fn retirement_details(policy_id: Uuid, signs: bool, forced: bool) -> String {
    let mut details = format!("policy_id:{policy_id}");
    if signs {
        details.push_str(" signed_set_changed:true");
    }
    if forced {
        details.push_str(" forced_by_operator:true");
    }
    details
}

/// `POST /policies` - create a new policy.
async fn create_policy(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Query(params): Query<SignedSetParams>,
    Json(body): Json<CreatePolicyRequest>,
) -> impl IntoResponse {
    let id = Uuid::new_v4();
    let tenant_id = match crate::rest::scope::creation_tenant(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
        body.tenant_id,
    ) {
        Ok(t) => t,
        Err(message) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                OccamErrorCode::ValidationFailed,
                message,
            )
        }
    };
    if let Some(refusal) = params.refusal(&state, tenant_id, PolicyWrite::Create).await {
        return refusal;
    }
    let now = Utc::now();

    let columns = match policy_columns(&state, tenant_id, &body, None).await {
        Ok(c) => c,
        Err((status, code, message)) => return error_response(status, code, &message),
    };

    // The entry before the INSERT, and no INSERT without it (2026-09-28: an
    // audit entry is mandatory). The id is drawn above, so the entry can name
    // the row it describes; a create then refused as a duplicate name leaves
    // an entry for a request, followed by the 409.
    // The caller's own identity, in the entry and in `created_by`: both
    // were the literal "dashboard" for every caller until 2026-10-05.
    let actor = crate::middleware::auth::audit_actor(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
    );
    // The tenant's ceilings (SEC-QUOTA-1): its policies and, with an
    // allowlist, its allowlist bytes, counted here before the entry,
    // without a lock, and again under the tenant's locks in the transaction
    // of the INSERT.
    let allowlist = columns
        .k8s_allowlist
        .as_deref()
        .map(|list| crate::rest::quota::Adding::Allowlist { policy: id, bytes: list.len() });
    if let Err(refusal) = crate::rest::quota::precheck(&state.db, tenant_id, crate::rest::quota::Adding::Policy).await {
        return *refusal;
    }
    if let Some(adding) = allowlist {
        if let Err(refusal) = crate::rest::quota::precheck(&state.db, tenant_id, adding).await {
            return *refusal;
        }
    }
    if require_policy_entry(&state, actor.clone(), tenant_id, AuditAction::PolicyCreated, id)
        .await
        .is_err()
    {
        return crate::rest::audit_unavailable();
    }
    // The locks only now, the entry accepted: nothing but the database is
    // asked between them and the commit.
    let mut tx = match state.db.begin().await {
        Ok(tx) => tx,
        Err(e) => return crate::rest::read_unavailable("tenant's policies", &e),
    };
    if let Err(refusal) = crate::rest::quota::check(&mut tx, tenant_id, crate::rest::quota::Adding::Policy).await {
        return *refusal;
    }
    if let Some(adding) = allowlist {
        if let Err(refusal) = crate::rest::quota::check(&mut tx, tenant_id, adding).await {
            return *refusal;
        }
    }

    let result = match insert_policy_row(&mut *tx, NewPolicyRow {
        id,
        tenant_id,
        body: &body,
        columns: &columns,
        created_by: &actor.id,
        now,
    })
    .await
    {
        Ok(row) => tx.commit().await.map(|()| row),
        Err(e) => Err(e),
    };

    match result {
        Ok(_) => {
            let resp = created_response(id, tenant_id, body, &columns, now);
            (StatusCode::CREATED, Json(resp)).into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "create_policy query failed");
            if is_unique_violation(&e) {
                return error_response(
                    StatusCode::CONFLICT,
                    OccamErrorCode::PolicyViolation,
                    "Policy name already exists for this tenant",
                );
            }
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Internal error",
            )
        }
    }
}

/// The body `POST /policies` answers with, echoing what was just written.
///
/// Split out of `create_policy` because that handler crossed clippy's
/// hundred-line limit. It echoes rather than re-reads: these are the values
/// the caller sent a moment ago, and reading the whitelists back would cost
/// two KMS decrypts to learn them.
fn created_response(
    id: Uuid,
    tenant_id: Uuid,
    body: CreatePolicyRequest,
    columns: &PolicyColumns,
    now: DateTime<Utc>,
) -> PolicyResponse {
    let tee_types: Vec<String> = columns
        .tee_types
        .iter()
        .map(|t| normalize_tee_type(t))
        .collect();
    let tee_type = tee_types
        .first()
        .cloned()
        .unwrap_or_else(|| "unknown".to_string());
    // Read before the literal below starts moving fields out of `body`.
    let require_split_secret = body.split_on_create();
    let require_measured_root = body.measured_root_on_create();
    let k8s_allowlist = columns.k8s_allowlist.as_deref().map(|b| String::from_utf8_lossy(b).into_owned());
    let k8s_allowlist_sha256 = columns.k8s_allowlist.as_deref().map(allowlist_sha256);
    let posture = columns.tcb_posture.clone().unwrap_or_default();

    PolicyResponse {
        id,
        tenant_id,
        name: body.name,
        description: None,
        tee_types,
        tee_type,
        tcb_policy: body.tcb_policy,
        attestation_ttl_secs: body.attestation_ttl_secs,
        cert_ttl_secs: body.cert_ttl_secs,
        require_split_secret,
        require_measured_root,
        gpu_required: body.gpu_required,
        gpu_allowed_models: columns.gpu_allowed_models.clone(),
        gpu_cc_mode_required: body.gpu_cc_mode_required,
        gpu_co_attestation_required: body.gpu_co_attestation_required,
        gpu_spdm_required: body.gpu_spdm_required,
        gpu_allowed_firmwares: body.gpu_allowed_firmwares,
        gpu_isolation_modes: body.gpu_isolation_modes,
        gpu_min_driver_version: body.gpu_min_driver_version,
        gpu_constrained: columns.gpu.constrained,
        gpu_min_count: i32::from(columns.gpu.min_count),
        gpu_dev_mode_refused: columns.gpu.dev_mode_refused,
        min_isvsvn: columns.min_isvsvn.map(i32::from),
        mrenclave_whitelist: Some(body.mrenclave_whitelist),
        mrsigner_whitelist: Some(body.mrsigner_whitelist),
        min_tcb_status: None,
        active: true,
        created_at: now,
        updated_at: now,
        retired_at: None,
        k8s_allowlist_sha256,
        k8s_allowlist,
        tcb_posture_required: posture.mode().to_owned(),
        tcb_posture_advisories: posture.advisories().to_vec(),
    }
}

/// `GET /policies/:id` - get a single policy.
async fn get_policy(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Path(id): Path<Uuid>,
) -> impl IntoResponse {
    // The same rule as the listing, and for the same reason. a20c7c8 widened
    // the listings and left every policy mutation scoped to the caller's own
    // tenant. An admin token carries the system tenant, which owns no
    // policies, so an administrator could see every policy in the fleet and
    // act on none of them.
    let scope = crate::rest::scope::listing_scope(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
        None,
    );
    let result: Result<Option<PolicyRow>, _> = sqlx::query_as(
        "SELECT id, tenant_id, name, tee_types, tcb_policy, attestation_ttl_secs, cert_ttl_secs, \
         require_split_secret, require_measured_root, \
         gpu_required, gpu_allowed_models, gpu_cc_mode_required, gpu_co_attestation_req, \
         gpu_spdm_required, gpu_allowed_firmwares, gpu_isolation_modes, \
         gpu_min_driver_version, min_isvsvn, \
         gpu_constrained, gpu_min_count, gpu_dev_mode_refused, \
         mrenclave_whitelist_enc, mrsigner_whitelist_enc, whitelist_format, \
         created_at, updated_at, retired_at, \
         encode(sha256(k8s_allowlist), 'hex') AS k8s_allowlist_sha256, tcb_posture_required, tcb_posture_advisories, k8s_allowlist \
         FROM policies \
         WHERE id = $1 AND ($2::uuid IS NULL OR tenant_id = $2)",
    )
    .bind(id)
    .bind(scope)
    .fetch_optional(&state.db)
    .await;

    match result {
        Ok(Some(row)) => {
            // The whitelists are read back here and nowhere else. This is
            // the request the editor makes before it lets someone change a
            // policy, and `PUT` replaces both lists - so a caller that could
            // not read them could only ever save them away.
            // The row's owner, not the caller. Whitelists are encrypted under
            // the tenant's own key, so an administrator reading another
            // tenant's policy must decrypt with that tenant's key - the same
            // per-row rule the audit log needed on 2026-09-15.
            let whitelists = decode_whitelists(&state, row.tenant_id, &row).await;
            let (mrenclave, mrsigner) = match whitelists {
                Ok(pair) => pair,
                Err((status, code, message)) => return error_response(status, code, &message),
            };
            // The allowlist's text too (lot K8S-5b), here only, as the
            // whitelists: the editor shows what is signed.
            let k8s_allowlist = row.k8s_allowlist.as_deref().map(|b| String::from_utf8_lossy(b).into_owned());
            match to_response(row) {
                Ok(mut resp) => {
                    resp.mrenclave_whitelist = Some(mrenclave);
                    resp.mrsigner_whitelist = Some(mrsigner);
                    resp.k8s_allowlist = k8s_allowlist;
                    (StatusCode::OK, Json(resp)).into_response()
                }
                Err((status, code, message)) => error_response(status, code, &message),
            }
        }
        Ok(None) => error_response(
            StatusCode::NOT_FOUND,
            OccamErrorCode::PolicyViolation,
            "Policy not found",
        ),
        Err(e) => {
            tracing::error!(error = %e, "get_policy query failed");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Internal error",
            )
        }
    }
}

/// Store a policy's audit entry, **before** the write it describes.
///
/// Until 2026-09-28 the three policy writes recorded their entry after the
/// statement and fire-and-forget, with empty details. `Err` now means the
/// caller does not write; the details name the policy, which every one of the
/// three knows before its statement runs.
async fn require_policy_entry(
    state: &AppState,
    actor: AuditActor,
    owner: Uuid,
    action: AuditAction,
    policy_id: Uuid,
) -> Result<(), occam_shared::audit_client::AuditUnavailable> {
    require_policy_entry_with(state, actor, owner, action, format!("policy_id:{policy_id}")).await
}

/// [`require_policy_entry`] with its details given (the retirement's,
/// [`retirement_details`], ADMIN-CLEAN).
async fn require_policy_entry_with(
    state: &AppState,
    actor: AuditActor,
    owner: Uuid,
    action: AuditAction,
    details: String,
) -> Result<(), occam_shared::audit_client::AuditUnavailable> {
    state
        .audit_client
        .require(AuditEntry {
            tenant_id: owner,
            actor: actor.kind,
            actor_id: actor.id,
            action,
            enclave_id: None,
            details_plaintext: details.into_bytes(),
        })
        .await
}

/// One policy as the cleanup plan reads it (`rest::cleanup`, ADMIN-CLEAN,
/// 2026-10-23): its measurements decrypted with [`read_whitelist`], the
/// reader of `GET /policies/{id}`, or `None` when they could not be read
/// (the plan then proposes nothing about the policy).
pub struct PolicyMeasurements {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub name: String,
    pub retired: bool,
    pub mrenclaves: Option<Vec<String>>,
}

/// A policy row as [`policy_measurements`] reads it: id, tenant, name,
/// `retired_at`, the stored whitelist and its format.
type PolicyWhitelistRow = (Uuid, Uuid, String, Option<DateTime<Utc>>, Vec<u8>, i16);

/// Every policy of `scope` (`None`: every tenant), with its measurements.
///
/// A whitelist OKMS could not open now is an error of the whole read (Fable
/// audit of 2026-11-01): read as `None` it made the policy "undecided" in
/// the cleanup plan, a plan that changed with an outage. A whitelist stored
/// malformed, or in a format this build does not read, stays `None`: a fact
/// of the row, which the plan reports and decides nothing on.
///
/// # Errors
///
/// The database's, or OKMS unavailable, as text.
pub async fn policy_measurements(
    state: &AppState,
    scope: Option<Uuid>,
) -> Result<Vec<PolicyMeasurements>, String> {
    let rows: Vec<PolicyWhitelistRow> = sqlx::query_as(
        "SELECT id, tenant_id, name, retired_at, mrenclave_whitelist_enc, whitelist_format \
         FROM policies WHERE ($1::uuid IS NULL OR tenant_id = $1) ORDER BY tenant_id, name",
    )
    .bind(scope)
    .fetch_all(&state.db)
    .await
    .map_err(|e| e.to_string())?;
    let mut out = Vec::with_capacity(rows.len());
    for (id, tenant_id, name, retired_at, stored, format) in rows {
        let mrenclaves = match occam_shared::policy_whitelist::stored_shape(format) {
            Some(shape) => {
                match read_whitelist(state, tenant_id, &stored, shape.mrenclave_encrypted, format).await {
                    Ok(list) => Some(list),
                    Err((StatusCode::SERVICE_UNAVAILABLE, _, why)) => return Err(why),
                    Err(_) => None,
                }
            }
            None => None,
        };
        out.push(PolicyMeasurements { id, tenant_id, name, retired: retired_at.is_some(), mrenclaves });
    }
    Ok(out)
}

/// The tenant owning policy `id`, within `scope` (`None`: any tenant, for an
/// administrator). `Ok(None)` when no such policy is visible to the caller.
async fn policy_owner(
    state: &AppState,
    id: Uuid,
    scope: Option<Uuid>,
) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT tenant_id FROM policies WHERE id = $1 AND ($2::uuid IS NULL OR tenant_id = $2)",
    )
    .bind(id)
    .bind(scope)
    .fetch_optional(&state.db)
    .await
}

/// The owner of a policy a `PUT` may change, or the answer that says why not:
/// 404 when the caller cannot see it, 409 `OCCAM_ERR_017` when it is retired
/// (2026-10-05). A retired policy decides nothing, so a change to it could
/// only make the tenant's definition and the stored row disagree; the UPDATE
/// also carries `retired_at IS NULL`, for a retirement between this read and
/// the write. The refusal is boxed: a `Response` is 128 bytes and
/// `clippy::result_large_err` refuses it in an `Err`, as in `secrets.rs`.
///
/// With the owner, the row's three GPU switches (lot B300-07/08): a `PUT`
/// that omits one keeps it, and is validated with it.
async fn writable_policy_owner(
    state: &AppState,
    id: Uuid,
    scope: Option<Uuid>,
) -> Result<(Uuid, GpuSwitches), Box<axum::response::Response>> {
    // Never "Policy not found" on a failed read (F-EMPTYLIST).
    let row = writable_policy_row(&state.db, id, scope)
        .await
        .map_err(|e| Box::new(crate::rest::read_unavailable("policy", &e)))?;
    let Some((owner, name, retired_at, constrained, min_count, dev_mode_refused)) = row else {
        return Err(Box::new(error_response(
            StatusCode::NOT_FOUND,
            OccamErrorCode::PolicyViolation,
            "Policy not found",
        )));
    };
    if let Some(reason) = occam_shared::policy_retirement::refusal(&name, retired_at) {
        return Err(Box::new(error_response(
            StatusCode::CONFLICT,
            OccamErrorCode::PolicyRetired,
            &format!("{reason}. A retired policy cannot be changed"),
        )));
    }
    Ok((owner, GpuSwitches { constrained, min_count, dev_mode_refused }))
}

/// `POST /policies/:id/retire` - retire a policy, once and for good
/// (2026-10-05).
///
/// The audit entry (`policy.retired`) is stored first and nothing changes
/// without it. Idempotent: a policy already retired answers 200 with its
/// state, writes no entry and keeps its first `retired_at` - nothing
/// happened. One-way: no route clears `retired_at`, and the schema's trigger
/// refuses any statement that would. A tenant that signs its policies must
/// then sign its set again with the policy marked `"retired": true`: until
/// it does, the stored set matches no signature and every attestation of the
/// tenant is refused, as after any policy change.
async fn retire_policy(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Path(id): Path<Uuid>,
    Query(params): Query<SignedSetParams>,
) -> impl IntoResponse {
    let scope = crate::rest::scope::listing_scope(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
        None,
    );
    let current = match retirement_state(&state, id, scope).await {
        Ok(Some(row)) => row,
        Ok(None) => {
            return error_response(StatusCode::NOT_FOUND, OccamErrorCode::PolicyViolation, "Policy not found")
        }
        Err(e) => {
            tracing::error!(error = %e, "retire_policy: lookup failed");
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Internal error",
            );
        }
    };
    if current.retired_at.is_some() {
        return policy_body(current);
    }
    let signs = match params.check(&state, current.tenant_id, PolicyWrite::Retire).await {
        Ok(signs) => signs,
        Err(refusal) => return *refusal,
    };
    let actor = crate::middleware::auth::audit_actor(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
    );
    let forced = crate::rest::scope::is_operator_on_other_tenant(
        identity.as_ref().map(|e| &e.0),
        current.tenant_id,
    );
    if require_policy_entry_with(
        &state,
        actor,
        current.tenant_id,
        AuditAction::PolicyRetired,
        retirement_details(id, signs, forced),
    )
    .await
    .is_err()
    {
        return crate::rest::audit_unavailable();
    }
    // `retired_at IS NULL`: a concurrent retirement keeps its own time, and
    // this one reads it back below.
    let written = sqlx::query(
        "UPDATE policies SET retired_at = NOW() \
         WHERE id = $1 AND tenant_id = $2 AND retired_at IS NULL",
    )
    .bind(id)
    .bind(current.tenant_id)
    .execute(&state.db)
    .await;
    match written {
        Err(e) => {
            tracing::error!(error = %e, "retire_policy: UPDATE failed");
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Internal error",
            );
        }
        // One row: this call retired it. None: a concurrent call did first,
        // and its time is the one read back (review of 2026-10-05).
        Ok(done) if done.rows_affected() == 1 => {
            tracing::info!(policy_id = %id, tenant_id = %current.tenant_id, "policy retired");
        }
        Ok(_) => {
            tracing::info!(
                policy_id = %id,
                tenant_id = %current.tenant_id,
                "policy already retired by a concurrent request"
            );
        }
    }
    match retirement_state(&state, id, Some(current.tenant_id)).await {
        Ok(Some(row)) => policy_body(row),
        _ => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            OccamErrorCode::KmsUnavailable,
            "Internal error",
        ),
    }
}

/// One policy row as `retire_policy` answers it, without its whitelists.
async fn retirement_state(
    state: &AppState,
    id: Uuid,
    scope: Option<Uuid>,
) -> Result<Option<PolicyRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, tenant_id, name, tee_types, tcb_policy, attestation_ttl_secs, cert_ttl_secs, \
         require_split_secret, require_measured_root, \
         gpu_required, gpu_allowed_models, gpu_cc_mode_required, gpu_co_attestation_req, \
         gpu_spdm_required, gpu_allowed_firmwares, gpu_isolation_modes, \
         gpu_min_driver_version, min_isvsvn, \
         gpu_constrained, gpu_min_count, gpu_dev_mode_refused, \
         mrenclave_whitelist_enc, mrsigner_whitelist_enc, whitelist_format, \
         created_at, updated_at, retired_at, \
         encode(sha256(k8s_allowlist), 'hex') AS k8s_allowlist_sha256, tcb_posture_required, tcb_posture_advisories \
         FROM policies \
         WHERE id = $1 AND ($2::uuid IS NULL OR tenant_id = $2)",
    )
    .bind(id)
    .bind(scope)
    .fetch_optional(&state.db)
    .await
}

/// 200 with a policy's body, its whitelists `null` (not returned here).
fn policy_body(row: PolicyRow) -> axum::response::Response {
    match to_response(row) {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err((status, code, message)) => error_response(status, code, &message),
    }
}

/// Render the updated policy, with the whitelists echoed back.
///
/// Split out of `update_policy`, which was otherwise a single function holding
/// a scope check, an ownership query, a column build, an UPDATE and a response
/// shape. Its audit entry is written there, before the UPDATE (2026-09-28).
///
/// The whitelists come from the request rather than from the row: they are the
/// values just written, and reading them back means two KMS decrypts to learn
/// what the caller already told us.
fn updated_policy_response(row: PolicyRow, body: UpdatePolicyRequest) -> axum::response::Response {
    match to_response(row) {
        Ok(mut resp) => {
            resp.mrenclave_whitelist = Some(body.mrenclave_whitelist);
            resp.mrsigner_whitelist = Some(body.mrsigner_whitelist);
            // The text just written, `null` when the `PUT` kept or cleared it
            // (its SHA-256, from the row, says which).
            resp.k8s_allowlist = body.k8s_allowlist.filter(|t| !t.is_empty());
            (StatusCode::OK, Json(resp)).into_response()
        }
        Err((status, code, message)) => error_response(status, code, &message),
    }
}

/// `PUT /policies/:id` - update a policy.
async fn update_policy(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Path(id): Path<Uuid>,
    Query(params): Query<SignedSetParams>,
    Json(body): Json<UpdatePolicyRequest>,
) -> impl IntoResponse {
    let now = Utc::now();

    // The same rule as the listing: an admin may update any tenant's policy,
    // everyone else stays inside their own.
    let scope = crate::rest::scope::listing_scope(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
        None,
    );

    // Who owns the policy, resolved before anything is encrypted.
    //
    // The whitelists are encrypted under the owning tenant's key, and this
    // used to encrypt under the CALLER's. For a tenant updating its own
    // policy those are the same value and it worked; for an administrator
    // they are not, and the update would have written ciphertext under the
    // system tenant's key into another tenant's row - unreadable afterwards
    // by the tenant, by the policy engine, and by every later read of that
    // policy. The same per-row key rule the audit log needed on 2026-09-15.
    let (owner_tenant, stored_gpu) = match writable_policy_owner(&state, id, scope).await {
        Ok(found) => found,
        Err(refusal) => return *refusal,
    };
    if let Some(refusal) = params.refusal(&state, owner_tenant, PolicyWrite::Update).await {
        return refusal;
    }

    // The whitelists are part of the update, and were not until
    // 2026-09-07: the statement did not mention the two columns at all,
    // so a tenant correcting a measurement after a rebuild - which the
    // guide describes as the most common operation there is - changed
    // nothing and got a 200 back.
    let columns = match policy_columns(&state, owner_tenant, &body, Some(stored_gpu)).await {
        Ok(c) => c,
        Err((status, code, message)) => return error_response(status, code, &message),
    };

    // The entry before the UPDATE, and no UPDATE without it (2026-09-28).
    let actor = crate::middleware::auth::audit_actor(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
    );
    // An allowlist written counts toward the tenant's allowlist bytes
    // (SEC-QUOTA-1), the one it replaces excepted: counted here before the
    // entry, without a lock, and again under the tenant's lock in the
    // transaction of the UPDATE. Absent or cleared, it adds nothing.
    let allowlist = columns.k8s_allowlist.as_deref().map_or(0, <[u8]>::len);
    let adding = crate::rest::quota::Adding::Allowlist { policy: id, bytes: allowlist };
    if let Err(refusal) = crate::rest::quota::precheck(&state.db, owner_tenant, adding).await {
        return *refusal;
    }
    if require_policy_entry(&state, actor, owner_tenant, AuditAction::PolicyUpdated, id)
        .await
        .is_err()
    {
        return crate::rest::audit_unavailable();
    }
    // The lock only now, the entry accepted: nothing but the database is
    // asked between it and the commit.
    let mut tx = match state.db.begin().await {
        Ok(tx) => tx,
        Err(e) => return crate::rest::read_unavailable("tenant's policies", &e),
    };
    if let Err(refusal) = crate::rest::quota::check(&mut tx, owner_tenant, adding).await {
        return *refusal;
    }

    let result = match update_policy_row(&mut *tx, id, scope, &body, &columns, now).await {
        Ok(row) => tx.commit().await.map(|()| row),
        Err(e) => Err(e),
    };

    match result {
        Ok(Some(row)) => updated_policy_response(row, body),
        Ok(None) => error_response(
            StatusCode::NOT_FOUND,
            OccamErrorCode::PolicyViolation,
            "Policy not found",
        ),
        Err(e) => {
            tracing::error!(error = %e, "update_policy query failed");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Internal error",
            )
        }
    }
}

/// What the `INSERT` of `create_policy` writes, in one place with its
/// statement so that a database test runs the very binds the handler does
/// (lot B300-07/08: the three GPU switches had none).
struct NewPolicyRow<'a> {
    id: Uuid,
    tenant_id: Uuid,
    body: &'a CreatePolicyRequest,
    columns: &'a PolicyColumns,
    created_by: &'a str,
    now: DateTime<Utc>,
}

/// The `INSERT` of `POST /policies`, its binds positional: a column added in
/// the middle would write every following value into the wrong column
/// without erroring, so new columns go last.
async fn insert_policy_row<'e, E>(db: E, row: NewPolicyRow<'_>) -> Result<IdRow, sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    sqlx::query_as(
        "INSERT INTO policies \
          (id, tenant_id, name, tee_types, mrenclave_whitelist_enc, mrsigner_whitelist_enc, \
           tcb_policy, attestation_ttl_secs, cert_ttl_secs, gpu_required, gpu_allowed_models, \
           created_by, created_at, updated_at, min_isvsvn, gpu_cc_mode_required, \
           gpu_co_attestation_req, gpu_spdm_required, gpu_allowed_firmwares, \
           gpu_isolation_modes, gpu_min_driver_version, whitelist_format, \
           require_split_secret, require_measured_root, \
           gpu_constrained, gpu_min_count, gpu_dev_mode_refused, k8s_allowlist, \
           tcb_posture_required, tcb_posture_advisories) \
         VALUES ($1, $2, $3, $4::TEXT[], $5, $6, $7, $8, $9, $10, $11::TEXT[], $12, $13, $14, \
                 $15, $16, $17, $18, $19::TEXT[], $20::TEXT[], $21, $22, $23, $24, \
                 $25, $26, $27, $28, $29, $30::TEXT[]) \
         RETURNING id",
    )
    .bind(row.id)
    .bind(row.tenant_id)
    .bind(&row.body.name)
    .bind(&row.columns.tee_types)
    .bind(&row.columns.mrenclave_enc)
    .bind(&row.columns.mrsigner_enc)
    .bind(&row.body.tcb_policy)
    .bind(row.body.attestation_ttl_secs)
    .bind(row.body.cert_ttl_secs)
    .bind(row.body.gpu_required)
    .bind(&row.columns.gpu_allowed_models)
    .bind(row.created_by)
    .bind(row.now)
    .bind(row.now)
    .bind(row.columns.min_isvsvn)
    .bind(row.body.gpu_cc_mode_required)
    .bind(row.body.gpu_co_attestation_required)
    .bind(row.body.gpu_spdm_required)
    .bind(&row.body.gpu_allowed_firmwares)
    .bind(stored_isolation_modes(&row.body.gpu_isolation_modes))
    .bind(&row.body.gpu_min_driver_version)
    .bind(occam_shared::policy_whitelist::CURRENT_FORMAT)
    // Appended last, matching the placeholder appended last. Both
    // statements bind positionally, so a column inserted in the middle
    // would write every following value into the wrong column without
    // erroring.
    .bind(row.body.split_on_create())
    .bind(row.body.measured_root_on_create())
    // Lot B300-07/08, appended last for the same reason.
    .bind(row.columns.gpu.constrained)
    .bind(row.columns.gpu.min_count)
    .bind(row.columns.gpu.dev_mode_refused)
    // Lot K8S-5b, appended last for the same reason: NULL for none.
    .bind(&row.columns.k8s_allowlist)
    // TCB-POSTURE P8, appended last for the same reason: `none` and `{}`
    // unless the body names a requirement.
    .bind(row.columns.tcb_posture.as_ref().map_or(occam_shared::tcb_posture_requirement::MODE_NONE, |p| p.mode()))
    .bind(row.columns.tcb_posture.as_ref().map_or_else(Vec::new, |p| p.advisories().to_vec()))
    .fetch_one(db)
    .await
}

/// The `UPDATE` of `PUT /policies/:id`, beside its binds for the same reason
/// as [`insert_policy_row`]. `columns` is what `policy_columns` checked, the
/// three GPU switches resolved against the row's (lot B300-07/08).
async fn update_policy_row<'e, E>(
    db: E,
    id: Uuid,
    scope: Option<Uuid>,
    body: &UpdatePolicyRequest,
    columns: &PolicyColumns,
    now: DateTime<Utc>,
) -> Result<Option<PolicyRow>, sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    sqlx::query_as(
        "UPDATE policies SET name = $1, tee_types = $2::TEXT[], tcb_policy = $3, \
         attestation_ttl_secs = $4, cert_ttl_secs = $5, gpu_required = $6, \
         gpu_allowed_models = $7::TEXT[], updated_at = $8, \
         mrenclave_whitelist_enc = $11, mrsigner_whitelist_enc = $12, \
         min_isvsvn = $13, gpu_cc_mode_required = $14, gpu_co_attestation_req = $15, \
         gpu_spdm_required = $16, gpu_allowed_firmwares = $17::TEXT[], \
         gpu_isolation_modes = $18::TEXT[], gpu_min_driver_version = $19, \
         whitelist_format = $20, \
         require_split_secret = COALESCE($21, require_split_secret), \
         require_measured_root = COALESCE($22, require_measured_root), \
         gpu_constrained = $23, gpu_min_count = $24, gpu_dev_mode_refused = $25, \
         k8s_allowlist = CASE WHEN $26::bytea IS NULL THEN k8s_allowlist \
                              WHEN octet_length($26::bytea) = 0 THEN NULL ELSE $26::bytea END, \
         tcb_posture_required = COALESCE($27, tcb_posture_required), \
         tcb_posture_advisories = COALESCE($28::TEXT[], tcb_posture_advisories) \
         WHERE id = $9 AND ($10::uuid IS NULL OR tenant_id = $10) AND retired_at IS NULL \
         RETURNING id, tenant_id, name, tee_types, tcb_policy, attestation_ttl_secs, \
         cert_ttl_secs, require_split_secret, require_measured_root, gpu_required, gpu_allowed_models, \
         gpu_cc_mode_required, \
         gpu_co_attestation_req, gpu_spdm_required, gpu_allowed_firmwares, \
         gpu_isolation_modes, gpu_min_driver_version, min_isvsvn, \
         gpu_constrained, gpu_min_count, gpu_dev_mode_refused, \
         mrenclave_whitelist_enc, mrsigner_whitelist_enc, whitelist_format, \
         created_at, updated_at, retired_at, \
         encode(sha256(k8s_allowlist), 'hex') AS k8s_allowlist_sha256, tcb_posture_required, tcb_posture_advisories",
    )
    .bind(&body.name)
    .bind(&columns.tee_types)
    .bind(&body.tcb_policy)
    .bind(body.attestation_ttl_secs)
    .bind(body.cert_ttl_secs)
    .bind(body.gpu_required)
    .bind(&columns.gpu_allowed_models)
    .bind(now)
    .bind(id)
    .bind(scope)
    .bind(&columns.mrenclave_enc)
    .bind(&columns.mrsigner_enc)
    .bind(columns.min_isvsvn)
    .bind(body.gpu_cc_mode_required)
    .bind(body.gpu_co_attestation_required)
    .bind(body.gpu_spdm_required)
    .bind(&body.gpu_allowed_firmwares)
    .bind(stored_isolation_modes(&body.gpu_isolation_modes))
    .bind(&body.gpu_min_driver_version)
    .bind(occam_shared::policy_whitelist::CURRENT_FORMAT)
    // Appended last, matching the placeholder appended last. Both
    // statements bind positionally, so a column inserted in the middle
    // would write every following value into the wrong column without
    // erroring.
    //
    // An `Option<bool>`: `NULL` makes the `COALESCE` above keep the stored
    // value, so a `PUT` that omits the field never flips a policy written
    // before `default_require_split_secret` became `true`.
    .bind(body.require_split_secret)
    // Same rule for `require_measured_root`: absent keeps the stored value.
    .bind(body.require_measured_root)
    // The three GPU switches (lot B300-07/08) as `checked_gpu` resolved
    // them: the body's value, else the row's (`writable_policy_owner`), the
    // values the write was validated with. No `COALESCE` for them: the
    // resolution is one function, and the database writes what was checked.
    .bind(columns.gpu.constrained)
    .bind(columns.gpu.min_count)
    .bind(columns.gpu.dev_mode_refused)
    // Lot K8S-5b: NULL keeps the stored allowlist (the field absent), empty
    // bytes clear it (`""`), resolved by the `CASE` above.
    .bind(&columns.k8s_allowlist)
    // TCB-POSTURE P8: both NULL keep the stored requirement (the fields
    // absent), both set replace it: `posture_on_write` checked the pair, and
    // the schema's `policies_tcb_posture_check` holds it.
    .bind(columns.tcb_posture.as_ref().map(occam_shared::tcb_posture_requirement::TcbPostureRequirement::mode))
    .bind(columns.tcb_posture.as_ref().map(|p| p.advisories().to_vec()))
    .fetch_optional(db)
    .await
}

/// A policy's owner, name, retirement and three GPU switches, as
/// `writable_policy_owner` reads them before a `PUT`.
type WritableRow = (Uuid, String, Option<DateTime<Utc>>, bool, i16, bool);

/// The read behind `writable_policy_owner`, apart so that a database test
/// runs it (lot B300-07/08).
async fn writable_policy_row(
    db: &sqlx::PgPool,
    id: Uuid,
    scope: Option<Uuid>,
) -> Result<Option<WritableRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT tenant_id, name, retired_at, gpu_constrained, gpu_min_count, gpu_dev_mode_refused \
         FROM policies WHERE id = $1 AND ($2::uuid IS NULL OR tenant_id = $2)",
    )
    .bind(id)
    .bind(scope)
    .fetch_optional(db)
    .await
}

/// `DELETE /policies/:id` - delete a policy.
///
/// 409 for a tenant that signs its policies, unless the caller re-signs
/// ([`write_needs_resign`]).
async fn delete_policy(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Path(id): Path<Uuid>,
    Query(params): Query<SignedSetParams>,
) -> impl IntoResponse {
    // The same rule as the listing, and for the same reason. a20c7c8 widened
    // the listings and left every policy mutation scoped to the caller's own
    // tenant. An admin token carries the system tenant, which owns no
    // policies, so an administrator could see every policy in the fleet and
    // act on none of them.
    let scope = crate::rest::scope::listing_scope(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
        None,
    );
    // The owner first, because the entry is filed under it and has to be
    // stored before the DELETE (2026-09-28). The DELETE used to learn it from
    // its own `RETURNING`, which is too late. It is then scoped to that owner,
    // so it removes the row the entry names or nothing.
    let owner = match policy_owner(&state, id, scope).await {
        Ok(Some(owner)) => owner,
        Ok(None) => {
            return error_response(
                StatusCode::NOT_FOUND,
                OccamErrorCode::PolicyViolation,
                "Policy not found",
            )
        }
        Err(e) => {
            tracing::error!(error = %e, "delete_policy: owner lookup failed");
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Internal error",
            );
        }
    };
    if let Some(refusal) = params.refusal(&state, owner, PolicyWrite::Delete).await {
        return refusal;
    }
    let actor = crate::middleware::auth::audit_actor(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
    );
    if require_policy_entry(&state, actor, owner, AuditAction::PolicyDeleted, id)
        .await
        .is_err()
    {
        return crate::rest::audit_unavailable();
    }

    let result: Result<Option<(Uuid,)>, _> = sqlx::query_as(
        "DELETE FROM policies WHERE id = $1 AND tenant_id = $2 RETURNING id",
    )
    .bind(id)
    .bind(owner)
    .fetch_optional(&state.db)
    .await;

    match result {
        Ok(Some(_)) => StatusCode::NO_CONTENT.into_response(),
        Ok(None) => error_response(
            StatusCode::NOT_FOUND,
            OccamErrorCode::PolicyViolation,
            "Policy not found",
        ),
        Err(e) if is_foreign_key_violation(&e) => {
            // enclaves.policy_id, attestation_records.policy_id and
            // released_secrets.policy_id all REFERENCE policies(id) with no
            // ON DELETE clause, so Postgres raises 23503. Only 23505 was
            // special-cased, and everything else fell through to a 500
            // reporting KMS_UNAVAILABLE - so the trash button on any policy
            // actually in use failed with a message blaming the KMS.
            tracing::warn!(error = %e, "delete_policy refused: the policy is still referenced");
            error_response(
                StatusCode::CONFLICT,
                OccamErrorCode::PolicyViolation,
                "This policy is still in use - by an enclave, an attestation record or a \
                  stored secret. Detach it from the enclaves that carry it first; the records \
                  and secrets that reference it cannot be detached and are the reason a policy \
                  that has ever been evaluated is not deletable.",
            )
        }
        Err(e) => {
            tracing::error!(error = %e, "delete_policy query failed");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Internal error",
            )
        }
    }
}

/// `POST /policies/:id/validate` - dry-run validate a policy.
async fn validate_policy(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Path(id): Path<Uuid>,
) -> impl IntoResponse {
    // The same rule as the listing, and for the same reason. a20c7c8 widened
    // the listings and left every policy mutation scoped to the caller's own
    // tenant. An admin token carries the system tenant, which owns no
    // policies, so an administrator could see every policy in the fleet and
    // act on none of them.
    let scope = crate::rest::scope::listing_scope(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
        None,
    );
    let result: Result<Option<PolicyRow>, _> = sqlx::query_as(
        "SELECT id, tenant_id, name, tee_types, tcb_policy, attestation_ttl_secs, cert_ttl_secs, \
         require_split_secret, require_measured_root, \
         gpu_required, gpu_allowed_models, gpu_cc_mode_required, gpu_co_attestation_req, \
         gpu_spdm_required, gpu_allowed_firmwares, gpu_isolation_modes, \
         gpu_min_driver_version, min_isvsvn, \
         gpu_constrained, gpu_min_count, gpu_dev_mode_refused, \
         mrenclave_whitelist_enc, mrsigner_whitelist_enc, whitelist_format, \
         created_at, updated_at, retired_at, \
         encode(sha256(k8s_allowlist), 'hex') AS k8s_allowlist_sha256, tcb_posture_required, tcb_posture_advisories \
         FROM policies \
         WHERE id = $1 AND ($2::uuid IS NULL OR tenant_id = $2)",
    )
    .bind(id)
    .bind(scope)
    .fetch_optional(&state.db)
    .await;

    match result {
        Ok(Some(row)) => {
            let errors = validate_row(&row);
            let valid = errors.is_empty();
            (StatusCode::OK, Json(ValidationResult { valid, errors })).into_response()
        }
        Ok(None) => error_response(
            StatusCode::NOT_FOUND,
            OccamErrorCode::PolicyViolation,
            "Policy not found",
        ),
        Err(e) => {
            tracing::error!(error = %e, "validate_policy query failed");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Internal error",
            )
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Internal types and helpers
// ═══════════════════════════════════════════════════════════════════════════

/// Simple row carrying only an `id` - used for RETURNING clauses.
#[derive(sqlx::FromRow)]
struct IdRow {
    id: Uuid,
}

/// Raw database row for the `policies` table.
///
/// The GPU booleans are `Option` because their columns are nullable with a
/// default: a row written by something that did not name the column holds
/// NULL, and decoding NULL into `bool` is a decode error at runtime rather
/// than a compile error. `gpu_required` is left as it was.
#[allow(
    clippy::struct_excessive_bools,
    reason = "one field per column of the row; each boolean is a policy switch read by name"
)]
#[derive(sqlx::FromRow)]
struct PolicyRow {
    id: Uuid,
    tenant_id: Uuid,
    name: String,
    tee_types: Vec<String>,
    tcb_policy: String,
    attestation_ttl_secs: i32,
    cert_ttl_secs: i32,
    require_split_secret: bool,
    require_measured_root: bool,
    gpu_required: bool,
    gpu_allowed_models: Option<Vec<String>>,
    gpu_cc_mode_required: Option<bool>,
    gpu_co_attestation_req: Option<bool>,
    gpu_spdm_required: Option<bool>,
    gpu_allowed_firmwares: Option<Vec<String>>,
    gpu_isolation_modes: Option<Vec<String>>,
    gpu_min_driver_version: Option<String>,
    min_isvsvn: Option<i16>,
    /// Lot B300-07/08: `NOT NULL DEFAULT`, so read as stored.
    gpu_constrained: bool,
    gpu_min_count: i16,
    gpu_dev_mode_refused: bool,
    mrenclave_whitelist_enc: Vec<u8>,
    mrsigner_whitelist_enc: Vec<u8>,
    whitelist_format: i16,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    /// `NULL` while the policy is in force (2026-10-05).
    retired_at: Option<DateTime<Utc>>,
    /// Lot K8S-5b: the allowlist's SHA-256, selected by every read.
    k8s_allowlist_sha256: Option<String>,
    /// Lot K8S-5b: the allowlist's bytes, selected by `get_policy` alone.
    #[sqlx(default)]
    k8s_allowlist: Option<Vec<u8>>,
    /// TCB-POSTURE P8: selected by every read, `NOT NULL DEFAULT`.
    tcb_posture_required: String,
    tcb_posture_advisories: Vec<String>,
}

/// Turn a row into the response body, without the whitelists.
///
/// Not a `From` impl because it can fail: an isolation mode the build does
/// not recognise is refused rather than dropped. Dropping it would show the
/// tenant a shorter allowed list than the one stored, and - since `PUT`
/// replaces the list - saving that back would widen the policy to something
/// nobody asked for.
fn to_response(row: PolicyRow) -> Result<PolicyResponse, (StatusCode, OccamErrorCode, String)> {
    let tee_types: Vec<String> = row
        .tee_types
        .iter()
        .map(|t| normalize_tee_type(t))
        .collect();
    let tee_type = tee_types
        .first()
        .cloned()
        .unwrap_or_else(|| "unknown".to_string());

    let gpu_isolation_modes = row
        .gpu_isolation_modes
        .unwrap_or_default()
        .iter()
        .map(|s| {
            GpuIsolationKind::parse_str(s).ok_or_else(|| {
                tracing::error!(
                    policy_id = %row.id,
                    "policies.gpu_isolation_modes holds a mode this build does not know"
                );
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    OccamErrorCode::ValidationFailed,
                    "this policy names a GPU isolation mode this release cannot read".to_owned(),
                )
            })
        })
        .collect::<Result<Vec<_>, _>>()?;

    Ok(PolicyResponse {
        id: row.id,
        tenant_id: row.tenant_id,
        name: row.name,
        description: None,
        tee_types,
        tee_type,
        tcb_policy: row.tcb_policy,
        attestation_ttl_secs: row.attestation_ttl_secs,
        cert_ttl_secs: row.cert_ttl_secs,
        require_split_secret: row.require_split_secret,
        require_measured_root: row.require_measured_root,
        gpu_required: row.gpu_required,
        gpu_allowed_models: row.gpu_allowed_models,
        gpu_cc_mode_required: row.gpu_cc_mode_required.unwrap_or(true),
        gpu_co_attestation_required: row.gpu_co_attestation_req.unwrap_or(true),
        gpu_spdm_required: row.gpu_spdm_required.unwrap_or(false),
        gpu_allowed_firmwares: row.gpu_allowed_firmwares,
        gpu_isolation_modes,
        gpu_min_driver_version: row.gpu_min_driver_version,
        gpu_constrained: row.gpu_constrained,
        gpu_min_count: i32::from(row.gpu_min_count),
        gpu_dev_mode_refused: row.gpu_dev_mode_refused,
        min_isvsvn: row.min_isvsvn.map(i32::from),
        mrenclave_whitelist: None,
        mrsigner_whitelist: None,
        min_tcb_status: None,
        active: row.retired_at.is_none(),
        created_at: row.created_at,
        updated_at: row.updated_at,
        retired_at: row.retired_at,
        k8s_allowlist_sha256: row.k8s_allowlist_sha256,
        k8s_allowlist: None,
        tcb_posture_required: row.tcb_posture_required,
        tcb_posture_advisories: row.tcb_posture_advisories,
    })
}

/// Validate the consistency of a policy row.
fn validate_row(row: &PolicyRow) -> Vec<String> {
    let mut errors = Vec::new();

    if row.name.is_empty() {
        errors.push("Policy name must not be empty".to_string());
    }
    if row.tee_types.is_empty() {
        errors.push("At least one TEE type must be specified".to_string());
    }
    // TCB-POSTURE P8: the stored requirement read by the one reading.
    if let Err(e) = occam_shared::tcb_posture_requirement::TcbPostureRequirement::from_columns(
        &row.tcb_posture_required,
        &row.tcb_posture_advisories,
    ) {
        errors.push(e);
    }
    if row.attestation_ttl_secs <= 0 {
        errors.push("attestation_ttl_secs must be > 0".to_string());
    }
    // Not just positive: above the floor that keeps the MRENCLAVE whitelist
    // checked.
    //
    // A certificate at or under the renewal window is "near expiry" from the
    // moment it is issued, so every re-enrolment takes the renewal branch -
    // which runs *before* the whitelist check. The whitelist is then
    // permanently bypassed for any enclave that has enrolled once.
    // `enrollment-svc` refuses to start on a deployment-wide TTL below this;
    // a per-policy one reaches the same state without passing that check, so
    // it is refused here instead of discovered later.
    //
    // Refused rather than clamped: a policy whose stated TTL is not the one in
    // force is a policy that lies, and the operator asked for a number.
    // `clamp_policy_cert_ttl` in enrollment-svc exists for rows written before
    // this check, and warns when it fires.
    let min_ttl = occam_shared::cert_lifetime::minimum_ttl_secs();
    if row.cert_ttl_secs <= 0 {
        errors.push("cert_ttl_secs must be > 0".to_string());
    } else if u32::try_from(row.cert_ttl_secs).is_ok_and(|t| t < min_ttl) {
        errors.push(format!(
            "cert_ttl_secs must be at least {min_ttl}: below that, every \
             re-enrolment counts as a renewal and the MRENCLAVE whitelist \
             stops being checked"
        ));
    }

    errors
}

/// The stored spelling of a set of isolation kinds.
///
/// `None` rather than an empty array when nothing is named: the column is
/// nullable and the evaluator reads an empty list as "any kind", so the two
/// are the same statement and writing NULL keeps it to one.
fn stored_isolation_modes(kinds: &[GpuIsolationKind]) -> Option<Vec<String>> {
    if kinds.is_empty() {
        return None;
    }
    Some(kinds.iter().map(|k| k.as_str().to_owned()).collect())
}

/// Normalise DB tee_type strings (SCREAMING_SNAKE_CASE) to hyphen form the frontend expects.
fn normalize_tee_type(s: &str) -> String {
    crate::rest::wire_tee_type(s)
}

/// Check whether a `sqlx::Error` is a foreign-key violation.
///
/// Three tables reference `policies(id)` with no `ON DELETE` clause, so
/// deleting a policy anything has used raises this. It is a refusal the
/// caller can act on, not an internal failure, and reporting it as one sent
/// operators looking at the KMS.
fn is_foreign_key_violation(e: &sqlx::Error) -> bool {
    if let sqlx::Error::Database(db_err) = e {
        // PostgreSQL foreign key violation SQLSTATE: 23503
        return db_err.code().is_some_and(|c| c == "23503");
    }
    false
}

/// Check whether a `sqlx::Error` is a unique constraint violation.
pub fn is_unique_violation(e: &sqlx::Error) -> bool {
    if let sqlx::Error::Database(db_err) = e {
        // PostgreSQL unique violation SQLSTATE: 23505
        return db_err.code().is_some_and(|c| c == "23505");
    }
    false
}


#[cfg(test)]
mod tests {
    use super::*;

    fn body(json: &str) -> CreatePolicyRequest {
        serde_json::from_str(json).expect("a valid policy body")
    }

    /// F-POLRT: every TEE type, as a policy is read (`normalize_tee_type`,
    /// the hyphen form), is accepted when the policy is written back, and
    /// stored in the underscore form - as is the underscore form itself.
    ///
    /// To watch it fail: parse `s` itself in `canonical_tee_types`, not its
    /// stored spelling.
    #[test]
    fn a_tee_type_read_back_is_accepted_on_write() {
        use occam_shared::TeeType;
        for tee in [
            TeeType::SevSnp,
            TeeType::Tdx,
            TeeType::NvidiaB300Cc,
            TeeType::AmdMi300x,
            TeeType::SevSnpWithNvidiaGpu,
            TeeType::TdxWithNvidiaGpu,
        ] {
            let stored = tee.to_string();
            let read = normalize_tee_type(&stored);
            assert_eq!(
                canonical_tee_types(std::slice::from_ref(&read)).ok(),
                Some(vec![stored.clone()]),
                "{read}"
            );
            assert_eq!(canonical_tee_types(std::slice::from_ref(&stored)).ok(), Some(vec![stored]));
        }
        assert_eq!(canonical_tee_types(&["sev-snp".to_owned()]).ok(), Some(vec!["SEV_SNP".to_owned()]));
        // Still refused: a word that is not a TEE type in either spelling.
        assert!(canonical_tee_types(&["SEV SNP".to_owned()]).is_err());
        assert!(canonical_tee_types(&["SGX".to_owned()]).is_err());
        // The four types removed by lot B300-07/08 (the user's decision of
        // 2026-10-13), in both spellings.
        for removed in ["NVIDIA_H100_CC", "NVIDIA_H200_CC", "NVIDIA_B100_CC", "NVIDIA_B200_CC"] {
            assert!(canonical_tee_types(&[removed.to_owned()]).is_err(), "{removed}");
            assert!(canonical_tee_types(&[normalize_tee_type(removed)]).is_err(), "{removed}");
        }
    }

    /// K8S-5b: the allowlist field read on each verb. On a `POST`, absent and
    /// `""` are none and a text its bytes as sent; on a `PUT`, absent keeps
    /// the stored value (`None`), `""` clears it (`Some(empty)`); a text with
    /// a problem is a 400 naming it, on both, through `policy_columns`'s one
    /// call.
    #[test]
    fn the_allowlist_field_reads_absent_empty_and_text() {
        let text = r#"{"schema":"occam-k8s-allowlist/v1"}"#;
        let with = |v: &str| body(&format!(r#"{{"name":"p","k8s_allowlist":{v}}}"#));
        let absent = body(r#"{"name":"p"}"#);
        assert_eq!(absent.allowlist_on_create(), Ok(None));
        assert_eq!(with("\"\"").allowlist_on_create(), Ok(None));
        assert_eq!(with(&serde_json::to_string(text).unwrap()).allowlist_on_create(), Ok(Some(text.as_bytes().to_vec())));
        assert_eq!(absent.allowlist_on_update(), Ok(None), "absent keeps");
        assert_eq!(with("\"\"").allowlist_on_update(), Ok(Some(Vec::new())), "empty clears");
        assert_eq!(with(&serde_json::to_string(text).unwrap()).allowlist_on_update(), Ok(Some(text.as_bytes().to_vec())));
        for bad in [r#""[]""#, r#""{\"schema\":\"x\"}""#] {
            let create = with(bad).allowlist_on_create().expect_err("refused on create");
            let update = with(bad).allowlist_on_update().expect_err("refused on update");
            assert!(create.starts_with("k8s_allowlist: the Kubernetes allowlist"), "{create}");
            assert_eq!(create, update);
        }
        let src = include_str!("policies.rs");
        assert!(
            src.contains(concat!(
                "let k8s_allowlist = if stored.is_some() { body.allowlist_on_update() } else { body.allowlist_on_create() }\n",
                "        .map_err(|e| (StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, e))?;"
            )),
            "policy_columns reads the allowlist through the two readers and answers 400"
        );
    }

    /// C-24: a model the service does not know is a 400 naming it and its
    /// position, never dropped.
    #[test]
    fn an_unknown_gpu_model_is_a_400_naming_it() {
        for removed in ["H100", "H200", "B100", "B200", "MI300X"] {
            let b = body(&format!(r#"{{"name":"p","gpu_required":true,"gpu_allowed_models":["B300","{removed}"]}}"#));
            let Err((status, code, msg)) = b.checked_gpu(None) else {
                panic!("{removed} accepted");
            };
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(code, OccamErrorCode::ValidationFailed);
            assert!(msg.contains(removed) && msg.starts_with("gpu_allowed_models[1]"), "{msg}");
        }
    }

    /// A model is stored in its canonical spelling whether the policy has a
    /// GPU part or not, and an absent list stays absent.
    #[test]
    fn a_model_is_stored_in_its_canonical_spelling() {
        for required in [true, false] {
            let b = body(&format!(r#"{{"name":"p","gpu_required":{required},"gpu_allowed_models":["b300"]}}"#));
            let checked = b.checked_gpu(None).expect("b300 is known");
            assert_eq!(checked.stored_models, Some(vec!["B300".to_owned()]), "{required}");
        }
        assert_eq!(body(r#"{"name":"p"}"#).checked_gpu(None).expect("no list").stored_models, None);
    }

    /// D3: `mig` is not an isolation kind a body may name.
    #[test]
    fn mig_is_refused_on_write() {
        for mig in ["mig", "MIG"] {
            let raw = format!(r#"{{"name":"p","gpu_isolation_modes":["dedicated","{mig}"]}}"#);
            assert!(serde_json::from_str::<CreatePolicyRequest>(&raw).is_err(), "{mig}");
        }
        assert!(serde_json::from_str::<CreatePolicyRequest>(r#"{"name":"p","gpu_isolation_modes":["multi_gpu"]}"#).is_ok());
    }

    /// The three GPU switches: absent on `POST`, the shared defaults; absent
    /// on `PUT`, the stored values; given, the body's. A count out of range
    /// is a 400.
    #[test]
    fn the_three_gpu_switches_default_on_post_and_are_kept_on_put() {
        let absent = body(r#"{"name":"p"}"#);
        assert_eq!((absent.gpu_constrained, absent.gpu_min_count, absent.gpu_dev_mode_refused), (None, None, None));
        let created = absent.checked_gpu(None).expect("defaults").switches;
        assert_eq!(
            created,
            GpuSwitches {
                constrained: default_gpu_constrained(),
                min_count: i16::from(default_gpu_min_count()),
                dev_mode_refused: default_gpu_dev_mode_refused(),
            }
        );
        assert_eq!(created, GpuSwitches { constrained: false, min_count: 0, dev_mode_refused: true });
        let stored = GpuSwitches { constrained: true, min_count: 8, dev_mode_refused: false };
        assert_eq!(absent.checked_gpu(Some(stored)).expect("kept").switches, stored);
        let given = body(r#"{"name":"p","gpu_constrained":false,"gpu_min_count":16,"gpu_dev_mode_refused":true}"#);
        assert_eq!(
            given.checked_gpu(Some(stored)).expect("given").switches,
            GpuSwitches { constrained: false, min_count: 16, dev_mode_refused: true }
        );
        for bad in [-1, 17, 70_000] {
            let b = body(&format!(r#"{{"name":"p","gpu_min_count":{bad}}}"#));
            assert!(b.checked_gpu(None).is_err(), "{bad}");
        }
    }

    /// `PUT` resolves the three GPU switches against the row's
    /// (`writable_policy_owner`), never against the `POST` defaults: a
    /// constrained policy written back without `gpu_constrained` is validated
    /// and stored constrained (lot B300-07/08). The resolution itself is
    /// `checked_gpu`'s test above; this holds the handler's call to it, which
    /// no test without a database reaches.
    #[test]
    fn a_put_resolves_its_gpu_switches_against_the_row() {
        let src = include_str!("policies.rs");
        let start = src.find("async fn update_policy(").expect("update_policy is here");
        let end = start + src[start..].find("\n}\n").expect("its end");
        let handler = &src[start..end];
        assert!(
            handler.contains(concat!("let (owner_tenant, stored_gpu) = ", "match writable_policy_owner(")),
            "update_policy no longer reads the row's switches"
        );
        assert!(
            handler.contains(concat!("policy_columns(&state, owner_tenant, &body, ", "Some(stored_gpu)).await")),
            "update_policy validates without the row's switches"
        );
        assert_eq!(handler.matches("policy_columns(").count(), 1, "a second resolution in update_policy");
        assert!(
            handler.contains(concat!("update_policy_row(&mut *tx, id, scope, ", "&body, &columns, now)")),
            "update_policy writes something other than what it checked"
        );
    }

    /// A constrained policy is held to the GPU rules (AI-POL-05), including
    /// on a `PUT` that omits `gpu_constrained` from a row that stores it.
    #[test]
    fn a_constrained_policy_is_validated_as_a_gpu_policy() {
        let validate = |b: &CreatePolicyRequest, stored: Option<GpuSwitches>| {
            let gpu = b.checked_gpu(stored)?;
            let spec = b.to_spec(&["SEV_SNP_WITH_NVIDIA_GPU".to_owned()], vec![occam_shared::Measurement::from([0xAB; 48])], vec![], None, &gpu)?;
            occam_shared::policy_rules::validate_policy_spec(&spec)
                .map_err(|e| (StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, e.to_string()))
        };
        let constrained = body(r#"{"name":"p","gpu_constrained":true,"gpu_spdm_required":false}"#);
        assert!(validate(&constrained, None).is_err());
        let fixed = body(r#"{"name":"p","gpu_constrained":true,"gpu_spdm_required":true}"#);
        assert!(validate(&fixed, None).is_ok());
        // A PUT without the field on a constrained row: the row's switch.
        let put = body(r#"{"name":"p","gpu_spdm_required":false}"#);
        assert!(validate(&put, None).is_ok(), "a CPU policy may store spdm false");
        let stored = GpuSwitches { constrained: true, min_count: 0, dev_mode_refused: true };
        assert!(validate(&put, Some(stored)).is_err(), "the stored switch makes it a GPU policy");
    }

    #[test]
    fn a_new_policy_requires_a_split_secret_unless_told_otherwise() {
        // The anti-host default: absent on POST means the whole secret is
        // refused. Read through `split_on_create`, the one reading the INSERT
        // and the 201 body both use.
        let absent = body(r#"{"name":"p"}"#);
        assert_eq!(absent.require_split_secret, None);
        assert!(absent.split_on_create());
        assert_eq!(absent.split_on_create(), default_require_split_secret());
    }

    #[test]
    fn a_tenant_can_still_say_no() {
        let off = body(r#"{"name":"p","require_split_secret":false}"#);
        assert!(!off.split_on_create());
        let on = body(r#"{"name":"p","require_split_secret":true}"#);
        assert!(on.split_on_create());
    }

    #[test]
    fn a_put_that_omits_the_field_binds_null_and_keeps_the_stored_value() {
        // `update_policy` binds the Option as-is into
        // `COALESCE($21, require_split_secret)`. `None` is what makes an
        // older policy keep `false` across a PUT written before the field
        // existed; `Some(false)` must survive as an explicit choice.
        let put: UpdatePolicyRequest = body(r#"{"name":"p"}"#);
        assert_eq!(put.require_split_secret, None);
        let put: UpdatePolicyRequest = body(r#"{"name":"p","require_split_secret":false}"#);
        assert_eq!(put.require_split_secret, Some(false));
    }

    /// A 96-hex SEV-SNP measurement is accepted and stored whole: parsed to
    /// 48 bytes, written in format 3 as `0x30 ‖ digest`, and read back as the
    /// same 96 characters. 64 hex still means 32 bytes; any other length is a
    /// 400 naming the entry.
    #[test]
    fn a_96_hex_measurement_is_accepted_and_stored_whole() {
        use occam_shared::policy_whitelist as wl;
        let snp = "ab".repeat(48);
        let short = "cd".repeat(32);
        let b = body(&format!(
            r#"{{"name":"p","mrenclave_whitelist":["{snp}","{short}"],"mrsigner_whitelist":[]}}"#
        ));
        let (mrenclave, mrsigner) = parse_whitelists(&b).expect("64 and 96 hex are both accepted");
        { let left = &mrsigner; assert!(left.is_empty(), "not empty: {left:?}"); }
        assert_eq!(mrenclave[0].len(), 48);
        assert_eq!(mrenclave[1].len(), 32);

        let stored = wl::serialize(&mrenclave);
        assert_eq!(stored.len(), 1 + 48 + 1 + 32);
        assert_eq!(stored[0], 0x30);
        assert_eq!(&stored[1..49], &[0xAB; 48][..]);
        let read = wl::deserialize(&stored, wl::CURRENT_FORMAT).unwrap();
        let hex: Vec<String> = read.iter().map(occam_shared::Measurement::to_hex).collect();
        assert_eq!(hex, vec![snp, short]);

        for bad in ["ab".repeat(47), "ab".repeat(33), "ab".repeat(64)] {
            let b = body(&format!(r#"{{"name":"p","mrenclave_whitelist":["{bad}"]}}"#));
            let (status, _, msg) = parse_whitelists(&b).unwrap_err();
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert!(msg.starts_with("mrenclave_whitelist[0]"), "{msg}");
        }
    }

    /// Off unless asked for on `POST`, kept as stored on a `PUT` that says
    /// nothing - `COALESCE($22, require_measured_root)` - and settable both
    /// ways when given.
    #[test]
    fn a_measured_root_is_required_only_when_asked_for() {
        let absent = body(r#"{"name":"p"}"#);
        assert_eq!(absent.require_measured_root, None);
        assert!(!absent.measured_root_on_create());
        assert_eq!(absent.measured_root_on_create(), default_require_measured_root());

        let on = body(r#"{"name":"p","require_measured_root":true}"#);
        assert!(on.measured_root_on_create());
        assert_eq!(on.require_measured_root, Some(true));
        let off: UpdatePolicyRequest = body(r#"{"name":"p","require_measured_root":false}"#);
        assert_eq!(off.require_measured_root, Some(false));
    }

    fn row(retired_at: Option<DateTime<Utc>>) -> PolicyRow {
        PolicyRow {
            id: Uuid::nil(),
            tenant_id: Uuid::nil(),
            name: "prod".to_owned(),
            tee_types: vec!["SEV_SNP".to_owned()],
            tcb_policy: "standard".to_owned(),
            attestation_ttl_secs: 3600,
            cert_ttl_secs: 14_400,
            require_split_secret: true,
            require_measured_root: false,
            gpu_required: false,
            gpu_allowed_models: None,
            gpu_cc_mode_required: None,
            gpu_co_attestation_req: None,
            gpu_spdm_required: None,
            gpu_allowed_firmwares: None,
            gpu_isolation_modes: None,
            gpu_min_driver_version: None,
            min_isvsvn: None,
            gpu_constrained: false,
            gpu_min_count: 0,
            gpu_dev_mode_refused: true,
            mrenclave_whitelist_enc: Vec::new(),
            mrsigner_whitelist_enc: Vec::new(),
            whitelist_format: occam_shared::policy_whitelist::CURRENT_FORMAT,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            retired_at,
            k8s_allowlist_sha256: None,
            k8s_allowlist: None,
            tcb_posture_required: "none".to_owned(),
            tcb_posture_advisories: Vec::new(),
        }
    }

    /// A retired policy is listed, marked: `retired_at` names when, and
    /// `active` is false - it was `true` for every policy until 2026-10-05.
    /// One in force carries `retired_at: null`, the key present.
    #[test]
    fn a_retired_policy_is_served_marked_and_one_in_force_is_active() {
        let at = Utc::now();
        let retired = serde_json::to_value(to_response(row(Some(at))).unwrap()).unwrap();
        assert_eq!(retired["active"], serde_json::json!(false));
        assert_eq!(
            retired["retired_at"].as_str().map(|s| s.parse::<DateTime<Utc>>().unwrap()),
            Some(at)
        );
        let live = serde_json::to_value(to_response(row(None)).unwrap()).unwrap();
        assert_eq!(live["active"], serde_json::json!(true));
        // TCB-POSTURE P8: the requirement is named as stored, on every read.
        assert_eq!(live["tcb_posture_required"], serde_json::json!("none"));
        assert_eq!(live["tcb_posture_advisories"], serde_json::json!([]));
        assert!(live.get("retired_at").is_some_and(serde_json::Value::is_null));
    }
}

/// TCB-POSTURE P8: the requirement a body writes, read by the one reading.
#[cfg(test)]
mod tcb_posture_p8_tests {
    use super::*;
    use occam_shared::tcb_posture_requirement::TcbPostureRequirement;

    fn body(json: serde_json::Value) -> CreatePolicyRequest {
        serde_json::from_value(json).expect("a body")
    }

    /// Absent on `POST` is `none`, absent on `PUT` keeps (`None`); a mode
    /// with or without its advisories is read by `from_columns`; advisories
    /// without a mode, and every pair `from_columns` refuses, are a 400's
    /// reason.
    #[test]
    fn tcb_posture_p8_a_body_writes_what_the_one_reading_admits() {
        let silent = body(serde_json::json!({"name": "p"}));
        assert_eq!(silent.posture_on_write(true), Ok(Some(TcbPostureRequirement::None)));
        assert_eq!(silent.posture_on_write(false), Ok(None), "a PUT without the fields keeps the stored one");
        let current = body(serde_json::json!({"name": "p", "tcb_posture_required": "current"}));
        assert_eq!(current.posture_on_write(false), Ok(Some(TcbPostureRequirement::Current)));
        let none = body(serde_json::json!({"name": "p", "tcb_posture_required": "none", "tcb_posture_advisories": []}));
        assert_eq!(none.posture_on_write(false), Ok(Some(TcbPostureRequirement::None)), "a PUT clearing it");
        let named = body(serde_json::json!({
            "name": "p", "tcb_posture_required": "advisories", "tcb_posture_advisories": ["B-2", "A-1"],
        }));
        assert_eq!(
            named.posture_on_write(true),
            Ok(Some(TcbPostureRequirement::Advisories(vec!["A-1".to_owned(), "B-2".to_owned()])))
        );
        for bad in [
            serde_json::json!({"name": "p", "tcb_posture_advisories": ["A-1"]}),
            serde_json::json!({"name": "p", "tcb_posture_advisories": []}),
            serde_json::json!({"name": "p", "tcb_posture_required": "advisories"}),
            serde_json::json!({"name": "p", "tcb_posture_required": "current", "tcb_posture_advisories": ["A-1"]}),
            serde_json::json!({"name": "p", "tcb_posture_required": "Current"}),
            serde_json::json!({"name": "p", "tcb_posture_required": "advisories", "tcb_posture_advisories": ["A 1"]}),
        ] {
            assert!(body(bad.clone()).posture_on_write(true).is_err(), "{bad} admitted");
        }
    }
}

/// TCB-POSTURE P8b: `report` with or without advisories, read by the one
/// reading.
#[cfg(test)]
mod tcb_posture_p8b_tests {
    use super::*;
    use occam_shared::tcb_posture_requirement::TcbPostureRequirement;

    /// A body names `report` alone or with advisories (sorted); an id the
    /// one reading refuses is a 400's reason, as under `advisories`.
    ///
    /// To watch it fail: drop the `MODE_REPORT` arm of `from_columns`.
    #[test]
    fn tcb_posture_p8b_a_body_writes_report() {
        let body = |json: serde_json::Value| -> CreatePolicyRequest { serde_json::from_value(json).expect("a body") };
        assert_eq!(
            body(serde_json::json!({"name": "p", "tcb_posture_required": "report"})).posture_on_write(true),
            Ok(Some(TcbPostureRequirement::Report(Vec::new())))
        );
        assert_eq!(
            body(serde_json::json!({"name": "p", "tcb_posture_required": "report", "tcb_posture_advisories": ["B-2", "A-1"]}))
                .posture_on_write(false),
            Ok(Some(TcbPostureRequirement::Report(vec!["A-1".to_owned(), "B-2".to_owned()])))
        );
        for bad in [
            serde_json::json!({"name": "p", "tcb_posture_required": "report", "tcb_posture_advisories": ["A 1"]}),
            serde_json::json!({"name": "p", "tcb_posture_required": "report", "tcb_posture_advisories": ["A-1", "A-1"]}),
            serde_json::json!({"name": "p", "tcb_posture_required": "Report"}),
        ] {
            assert!(body(bad.clone()).posture_on_write(true).is_err(), "{bad} admitted");
        }
    }
}

/// `tcb_policy` is refused at write with its reason (audit of 2026-10-03).
#[cfg(test)]
mod tcb_policy_tests {
    use super::*;

    fn spec_for(
        tcb_policy: &str,
    ) -> Result<occam_shared::PolicySpec, (StatusCode, OccamErrorCode, String)> {
        let body: CreatePolicyRequest = serde_json::from_str(&format!(
            r#"{{"name":"p","tcb_policy":{}}}"#,
            serde_json::Value::String(tcb_policy.to_owned())
        ))
        .expect("a valid policy body");
        let gpu = body.checked_gpu(None)?;
        body.to_spec(&["SEV_SNP".to_owned()], Vec::new(), Vec::new(), None, &gpu)
    }

    /// `"Strict"` and a typo were validated as `standard` and then refused
    /// by the column's CHECK: a 500 with no reason. Now a 400 naming the
    /// three accepted values, before anything is encrypted or written.
    #[test]
    fn an_unknown_tcb_policy_is_a_400_with_its_reason() {
        for bad in ["Strict", "STANDARD", "stricter", ""] {
            let (status, code, msg) = spec_for(bad).expect_err(bad);
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad:?}");
            assert_eq!(code, OccamErrorCode::ValidationFailed, "{bad:?}");
            assert!(msg.contains(r#""strict", "standard", "permissive""#), "{msg}");
            assert!(!msg.contains("  "), "one clean sentence: {msg:?}");
        }
    }

    /// The three spellings the CHECK admits, each read as itself.
    #[test]
    fn the_three_stored_spellings_are_accepted() {
        use occam_shared::TcbPolicy;
        for (raw, expected) in [
            ("strict", TcbPolicy::Strict),
            ("standard", TcbPolicy::Standard),
            ("permissive", TcbPolicy::Permissive),
        ] {
            assert_eq!(spec_for(raw).expect(raw).tcb_policy, expected);
        }
    }
}

#[cfg(test)]
mod signed_set_guard_tests {
    use super::{write_needs_resign, PolicyWrite};

    /// A signing tenant's set is changed only by a caller that re-signs.
    ///
    /// A tenant that signs nothing is not concerned, and every refusal
    /// names what does the write and signs at once.
    #[test]
    fn a_signed_tenants_set_is_changed_only_by_a_caller_that_re_signs() {
        assert!(write_needs_resign(true, false));
        assert!(!write_needs_resign(true, true));
        assert!(!write_needs_resign(false, false));
        for (write, tool) in [
            (PolicyWrite::Create, "resign_policies.py --apply"),
            (PolicyWrite::Update, "resign_policies.py --apply"),
            (PolicyWrite::Retire, "retire_policy.py"),
            (PolicyWrite::Delete, "resign_policies.py --delete"),
        ] {
            let refusal = write.refusal();
            assert!(refusal.contains(tool), "{write:?} names {tool}");
            assert!(refusal.contains("acknowledge_unsigned=true"), "{write:?} names the flag");
        }
    }

    /// Every write asks the guard before it stores its audit entry.
    ///
    /// The verdict above is only a function: this holds each handler to
    /// asking it, which no test with a database does in this crate.
    #[test]
    fn every_policy_write_asks_the_guard_before_its_audit_entry() {
        let source = include_str!("policies.rs");
        for (handler, write) in [
            ("create_policy", "PolicyWrite::Create"),
            ("update_policy", "PolicyWrite::Update"),
            ("retire_policy", "PolicyWrite::Retire"),
            ("delete_policy", "PolicyWrite::Delete"),
        ] {
            let body = source
                .split(&format!("\nasync fn {handler}("))
                .nth(1)
                .and_then(|rest| rest.split("\n}\n").next())
                .unwrap_or_else(|| panic!("{handler} is in the file"));
            // `params.check` is the guard with the tenant's signing state
            // returned (the retirement's entry says it, ADMIN-CLEAN).
            let guard = body
                .find("params.refusal(&state, ")
                .or_else(|| body.find("params.check(&state, "))
                .unwrap_or_else(|| panic!("{handler} asks the guard"));
            assert!(body[guard..].contains(write), "{handler} names {write}");
            let entry = body
                .find("require_policy_entry(")
                .or_else(|| body.find("require_policy_entry_with("))
                .unwrap_or_else(|| panic!("{handler} requires its entry"));
            assert!(guard < entry, "{handler} asks the guard before its entry");
        }
    }
}

/// The GPU part of a signed policy as it is encoded on 2026-10-12, frozen
/// before the B300 work (B300-02). The vectors were computed outside both
/// halves - not from `occam_shared::policy_set` nor from
/// `occam.tenant_signing` - and the customer half
/// (`clients/occam-sdk-python/tests/test_tenant_signing.py`) and
/// `tools/test-sign-policies.py` carry the same constants and look for them
/// here. Placed in api-gw so that `occam-shared` and the agent are not
/// touched. Never edited: a later field is a trailer written only off its
/// default, and these digests are what proves that no stored one moved.
///
/// Never edited means the expected bytes. Lot B300-07/08 derived `Default`
/// on `SignablePolicy` and `SignableGpu` and gave `SignableGpu` three fields
/// whose default writes no trailer; the two `SignableGpu` literals in `gpu`
/// and `gpu_bare` end with `..Default::default()` since, and nothing else
/// here moved. The literal in `policy` still names every field of
/// `SignablePolicy`, which gained none (`clippy::needless_update` refuses the
/// update syntax on a literal that names them all).
///
/// "gpu" gives its two booleans different values (`co_attestation_required`
/// true, `spdm_required` false), so swapping them is seen, and its models in
/// the reverse of their sorted order, so a missing sort is seen.
#[cfg(test)]
mod frozen_gpu_part_tests {
    use occam_shared::policy_set::{encode_policy, policy_digest, set_signing_input, SignableGpu, SignablePolicy};
    use occam_shared::Measurement;
    use uuid::Uuid;

    const TENANT: Uuid = Uuid::from_u128(0x1111_1111_1111_1111_1111_1111_1111_1111);

    // Computed on 2026-10-12 by `python tools/testdata/b300-frozen-vectors.py`,
    // written from the format in the documentation of
    // control-plane/shared/src/policy_set.rs with hashlib and struct only,
    // sharing no code with occam_shared nor with occam.tenant_signing; it
    // reproduces KNOWN_DIGEST_PROD_HEX and KNOWN_DIGEST_CANARY_HEX first.
    const KNOWN_GPU_POLICY_HEX: &str = concat!(
        "0000000367707500000001000000175345565f534e505f574954485f4e56494449415f4750550000000130ababababab",
        "ababababababababababababababababababababababababababababababababababababababababababab0000000000",
        "00000000087374616e646172640100000e10000038400100000002000000044232303000000004483130300101000000",
        "0a3533352e3132392e3033000000010000000e39362e30302e35452e30302e3031000000010000000964656469636174",
        "65640100",
    );

    const KNOWN_GPU_BARE_POLICY_HEX: &str = concat!(
        "000000086770752d6261726500000001000000135444585f574954485f4e56494449415f4750550000000130abababab",
        "abababababababababababababababababababababababababababababababababababababababababababab00000000",
        "0000000000087374616e646172640000000e10000038400100000000000000000000000000000000",
    );

    const KNOWN_DIGEST_GPU_HEX: &str = "cfaaed186f8199c991aa7056e37a3aa41b0d4812df844fc8a0e097eaa5db09c1";

    const KNOWN_DIGEST_GPU_BARE_HEX: &str = "67d7c88f177d8accba0c7af9d87d0df0ac9a7d876596e3e7e5434618bb422f77";

    const KNOWN_SIGNING_INPUT_GPU_HEX: &str = concat!(
        "6f6363616d2f706f6c6963792d7365742f65636473612d703235362f7632001111111111111111111111111111111100",
        "00000000000007000000040000000663616e61727900000001000000075345565f534e500000000220efefefefefefef",
        "efefefefefefefefefefefefefefefefefefefefefefefefef30cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
        "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd000000000000000000087374616e646172640000000e",
        "1000003840000000000367707500000001000000175345565f534e505f574954485f4e56494449415f47505500000001",
        "30ababababababababababababababababababababababababababababababababababababababababababababababab",
        "ab000000000000000000087374616e646172640100000e10000038400100000002000000044232303000000004483130",
        "3001010000000a3533352e3132392e3033000000010000000e39362e30302e35452e30302e3031000000010000000964",
        "65646963617465640100000000086770752d6261726500000001000000135444585f574954485f4e56494449415f4750",
        "550000000130abababababababababababababababababababababababababababababababababababababababababab",
        "abababababab000000000000000000087374616e646172640000000e1000003840010000000000000000000000000000",
        "00000000000470726f6400000001000000075345565f534e500000000130abababababababababababababababababab",
        "abababababababababababababababababababababababababababababab000000000000000000087374616e64617264",
        "0000000e100000384000",
    );

    /// `policy_set.rs`'s `KNOWN_SIGNING_INPUT_HEX` (2026-09-28): the set of
    /// "prod" and "canary" alone, which the helpers below rebuild.
    const KNOWN_SIGNING_INPUT_PROD_CANARY_HEX: &str = concat!(
        "6f6363616d2f706f6c6963792d7365742f65636473612d703235362f7632001111111111111111111111111111111100",
        "00000000000007000000020000000663616e61727900000001000000075345565f534e500000000220efefefefefefef",
        "efefefefefefefefefefefefefefefefefefefefefefefefef30cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
        "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd000000000000000000087374616e646172640000000e",
        "1000003840000000000470726f6400000001000000075345565f534e500000000130abababababababababababababab",
        "abababababababababababababababababababababababababababababababababab000000000000000000087374616e",
        "646172640000000e100000384000",
    );

    fn policy(name: &str, tee: &str, mrenclave: Vec<Measurement>, split: bool, gpu: Option<SignableGpu>) -> SignablePolicy {
        SignablePolicy {
            name: name.to_owned(),
            tee_types: vec![tee.to_owned()],
            mrenclave,
            mrsigner: vec![],
            min_isvsvn: 0,
            tcb_policy: "standard".to_owned(),
            require_split_secret: split,
            require_measured_root: false,
            retired: false,
            attestation_ttl_secs: 3600,
            cert_ttl_secs: 14400,
            gpu,
            // K8S-5b: a field added to `SignablePolicy` (the allowlist, empty
            // here, which writes no trailer). Construction of an input only:
            // no expected byte of this module changes.
            ..SignablePolicy::default()
        }
    }

    fn gpu() -> SignablePolicy {
        policy(
            "gpu",
            "SEV_SNP_WITH_NVIDIA_GPU",
            vec![Measurement::from([0xAB; 48])],
            true,
            Some(SignableGpu {
                allowed_models: vec!["H100".to_owned(), "B200".to_owned()],
                cc_mode_required: true,
                min_driver_version: Some("535.129.03".to_owned()),
                allowed_firmware_versions: vec!["96.00.5E.00.01".to_owned()],
                isolation_modes: vec!["dedicated".to_owned()],
                co_attestation_required: true,
                spdm_required: false,
                ..Default::default()
            }),
        )
    }

    fn gpu_bare() -> SignablePolicy {
        policy(
            "gpu-bare",
            "TDX_WITH_NVIDIA_GPU",
            vec![Measurement::from([0xAB; 48])],
            false,
            Some(SignableGpu {
                allowed_models: vec![],
                cc_mode_required: false,
                min_driver_version: None,
                allowed_firmware_versions: vec![],
                isolation_modes: vec![],
                co_attestation_required: false,
                spdm_required: false,
                ..Default::default()
            }),
        )
    }

    fn prod() -> SignablePolicy {
        policy("prod", "SEV_SNP", vec![Measurement::from([0xAB; 48])], false, None)
    }

    fn canary() -> SignablePolicy {
        policy(
            "canary",
            "SEV_SNP",
            vec![Measurement::from([0xCD; 48]), Measurement::from([0xEF; 32])],
            false,
            None,
        )
    }

    #[test]
    fn the_gpu_part_of_a_signed_policy_encodes_as_it_did_on_2026_10_12() {
        assert_eq!(hex::encode(encode_policy(&gpu()).expect("encodes")), KNOWN_GPU_POLICY_HEX);
        assert_eq!(hex::encode(policy_digest(&gpu()).expect("digests")), KNOWN_DIGEST_GPU_HEX);
        assert_eq!(hex::encode(encode_policy(&gpu_bare()).expect("encodes")), KNOWN_GPU_BARE_POLICY_HEX);
        assert_eq!(hex::encode(policy_digest(&gpu_bare()).expect("digests")), KNOWN_DIGEST_GPU_BARE_HEX);
        assert_eq!(
            hex::encode(set_signing_input(TENANT, 7, &[prod(), canary()]).expect("encodes")),
            KNOWN_SIGNING_INPUT_PROD_CANARY_HEX,
            "the helpers rebuild policy_set.rs's vector set"
        );
        assert_eq!(
            hex::encode(set_signing_input(TENANT, 7, &[prod(), canary(), gpu(), gpu_bare()]).expect("encodes")),
            KNOWN_SIGNING_INPUT_GPU_HEX
        );
    }
}

/// The `INSERT`, the read before a `PUT` and the `UPDATE` of a policy's three
/// GPU switches on a real PostgreSQL (lot B300-07/08), through the functions
/// the handlers call and the one row reader the loader and policy-engine
/// share (`GpuColumns::from_row`).
///
/// ```sh
/// OCCAM_TEST_DATABASE_URL=postgres://postgres:PASSWORD@localhost:5432/occam \
///     cargo test -p occam-api-gw --bins -- --ignored policies::pg_integration
/// ```
#[cfg(test)]
mod pg_integration {
    use super::*;
    use occam_shared::policy_rules::{gpu_policy_of, GpuColumns};
    use sqlx::postgres::PgPoolOptions;

    const SCHEMA: &str = include_str!("../../../database/occam_database.sql");

    async fn fixture() -> (sqlx::PgPool, String) {
        let url = std::env::var("OCCAM_TEST_DATABASE_URL")
            .expect("OCCAM_TEST_DATABASE_URL: this test was asked for and has no database");
        let schema = format!("occam_policies_it_{}", Uuid::new_v4().simple());
        let admin = PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connects");
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}"))).execute(&admin).await.expect("a schema");
        occam_shared::schema_fixture::ensure_uuid_ossp(&admin).await;
        admin.close().await;
        let on_connect = schema.clone();
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .after_connect(move |conn, _meta| {
                let schema = on_connect.clone();
                Box::pin(async move {
                    sqlx::query(sqlx::AssertSqlSafe(format!("SET search_path TO {schema}, public"))).execute(conn).await?;
                    Ok(())
                })
            })
            .connect(&url)
            .await
            .expect("connects");
        let (current,): (String,) =
            sqlx::query_as("SELECT current_schema()").fetch_one(&pool).await.expect("current_schema()");
        assert_eq!(current, schema, "search_path did not take; refusing to apply DDL");
        for stmt in occam_shared::schema_fixture::ddl(SCHEMA) {
            sqlx::query(sqlx::AssertSqlSafe(&*stmt))
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("applying `{}...`: {e}", &stmt[..60.min(stmt.len())]));
        }
        (pool, schema)
    }

    async fn a_tenant(pool: &sqlx::PgPool) -> Uuid {
        let id = Uuid::new_v4();
        let suffix = id.simple().to_string();
        sqlx::query(
            "INSERT INTO tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref) \
             VALUES ($1, $2, 'eu-west-gra', $3, $4)",
        )
        .bind(id)
        .bind(format!("t-{suffix}"))
        .bind(format!("T_{suffix}_ENC"))
        .bind(format!("T_{suffix}_CA_PKI"))
        .execute(pool)
        .await
        .expect("the tenants INSERT matches the tenants table");
        id
    }

    /// What `policy_columns` returns, without the KMS: the whitelists are
    /// opaque bytes to these statements.
    fn columns(body: &CreatePolicyRequest, stored: Option<GpuSwitches>) -> PolicyColumns {
        let gpu = body.checked_gpu(stored).expect("the switches check");
        PolicyColumns {
            mrenclave_enc: vec![0xAB; 48],
            mrsigner_enc: vec![],
            min_isvsvn: None,
            tee_types: vec!["SEV_SNP".to_owned()],
            gpu_allowed_models: gpu.stored_models,
            gpu: gpu.switches,
            k8s_allowlist: if stored.is_some() { body.allowlist_on_update() } else { body.allowlist_on_create() }
                .expect("the allowlist checks"),
            tcb_posture: body.posture_on_write(stored.is_none()).expect("the posture requirement checks"),
        }
    }

    /// TCB-POSTURE P8b: `report` is stored with or without advisories; a
    /// database converged under P8 (both CHECKs without `report`) is
    /// converged again by replaying the schema, which then admits it and
    /// still refuses advisories under `current`, and a second replay changes
    /// nothing; `attestation_records.posture_compliance` holds an object and
    /// refuses anything else.
    ///
    /// To watch it fail: drop the P8b block of the schema's converge, or
    /// its `'report'` in either CHECK.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL database: set OCCAM_TEST_DATABASE_URL"]
    async fn pg_integration_tcb_posture_p8b_report_is_stored_converged_and_recorded() {
        let (pool, schema) = fixture().await;
        let tenant = a_tenant(&pool).await;
        // The P8b part of the schema's convergence block, as a live database
        // replays it: the fixture applies tables, indexes and added columns
        // only (`schema_fixture::ddl`), never a `DO` block.
        let replay = |pool: sqlx::PgPool| async move {
            let start = SCHEMA
                .find("    -- TCB-POSTURE P8b (2026-12-01): `report` admitted by both CHECKs.")
                .expect("the P8b convergence");
            let end = start + SCHEMA[start..].find("    -- Only the default moves.").expect("its end");
            let block = format!("DO $$ BEGIN\n{}END $$", &SCHEMA[start..end]);
            sqlx::query(sqlx::AssertSqlSafe(block)).execute(&pool).await.expect("the P8b convergence runs");
        };
        // A database as P8 left it: both CHECKs without `report`.
        for stmt in [
            "ALTER TABLE policies DROP CONSTRAINT policies_tcb_posture_required_mode",
            "ALTER TABLE policies ADD CONSTRAINT policies_tcb_posture_required_mode \
             CHECK (tcb_posture_required IN ('none', 'current', 'advisories'))",
            "ALTER TABLE policies DROP CONSTRAINT policies_tcb_posture_check",
            "ALTER TABLE policies ADD CONSTRAINT policies_tcb_posture_check \
             CHECK ((tcb_posture_required = 'advisories') = (cardinality(tcb_posture_advisories) > 0))",
        ] {
            sqlx::query(stmt).execute(&pool).await.expect("the P8 form");
        }
        let post = serde_json::json!({
            "name": "reported", "tee_types": ["SEV_SNP"], "tcb_posture_required": "report",
        });
        let insert = |pool: sqlx::PgPool, id: Uuid, body: serde_json::Value| async move {
            let body: CreatePolicyRequest = serde_json::from_value(body).expect("a body");
            insert_policy_row(&pool, NewPolicyRow {
                id,
                tenant_id: tenant,
                body: &body,
                columns: &columns(&body, None),
                created_by: "test",
                now: Utc::now(),
            })
            .await
        };
        let id = Uuid::new_v4();
        let Err(refused) = insert(pool.clone(), id, post.clone()).await else {
            panic!("the P8 CHECK admitted report");
        };
        assert!(refused.to_string().contains("policies_tcb_posture_required_mode"), "{refused}");

        replay(pool.clone()).await;
        let defs: Vec<(String,)> = sqlx::query_as(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = 'policies'::regclass \
             AND conname IN ('policies_tcb_posture_required_mode', 'policies_tcb_posture_check') ORDER BY conname",
        )
        .fetch_all(&pool)
        .await
        .expect("the CHECKs read");
        assert_eq!(defs.len(), 2);
        assert!(defs.iter().all(|(d,)| d.contains("'report'")), "{defs:?}");
        replay(pool.clone()).await;
        let again: Vec<(String,)> = sqlx::query_as(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = 'policies'::regclass \
             AND conname IN ('policies_tcb_posture_required_mode', 'policies_tcb_posture_check') ORDER BY conname",
        )
        .fetch_all(&pool)
        .await
        .expect("the CHECKs read");
        assert_eq!(again, defs, "a second replay changed a CHECK");

        insert(pool.clone(), id, post).await.expect("report stored");
        let read = sqlx::query_as::<_, (String, Vec<String>)>(
            "SELECT tcb_posture_required, tcb_posture_advisories FROM policies WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("the columns read");
        assert_eq!(read, ("report".to_owned(), Vec::new()));
        let named = serde_json::json!({
            "name": "reported-named", "tee_types": ["SEV_SNP"], "tcb_posture_required": "report",
            "tcb_posture_advisories": ["AMD-SB-3059"],
        });
        insert(pool.clone(), Uuid::new_v4(), named).await.expect("report with advisories stored");
        let refused = sqlx::query(
            "UPDATE policies SET tcb_posture_required = 'current', tcb_posture_advisories = ARRAY['X'] WHERE id = $1",
        )
        .bind(id)
        .execute(&pool)
        .await
        .expect_err("advisories under current admitted");
        assert!(refused.to_string().contains("policies_tcb_posture_check"), "{refused}");

        p8b_record_column(&pool, tenant).await;
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE"))).execute(&pool).await.expect("drops the schema");
    }

    /// TCB-POSTURE P8b: `attestation_records.posture_compliance` holds an
    /// object and refuses anything else.
    async fn p8b_record_column(pool: &sqlx::PgPool, tenant: Uuid) {
        let pool = pool.clone();
        let enclave = Uuid::new_v4();
        sqlx::query("INSERT INTO enclaves (id, tenant_id, node_id, region, tee_type) VALUES ($1, $2, 'n', 'eu-west-gra', 'SEV_SNP')")
            .bind(enclave)
            .bind(tenant)
            .execute(&pool)
            .await
            .expect("an enclave");
        let record = |pool: sqlx::PgPool, value: serde_json::Value| async move {
            sqlx::query(
                "INSERT INTO attestation_records (id, enclave_id, tenant_id, result, tcb_status, tee_type, \
                 posture_compliance) VALUES ($1, $2, $3, 'pass', 'NotPublished', 'SEV_SNP', $4)",
            )
            .bind(Uuid::new_v4())
            .bind(enclave)
            .bind(tenant)
            .bind(value)
            .execute(&pool)
            .await
        };
        record(pool.clone(), serde_json::json!({"mode": "report", "met": false, "reason": "x", "baseline_revision": 2}))
            .await
            .expect("an outcome stored");
        let refused = record(pool.clone(), serde_json::json!("not met")).await.expect_err("a string stored");
        assert!(refused.to_string().contains("attestation_records_posture_compliance_object"), "{refused}");
    }

    /// TCB-POSTURE P8: a `POST` stores the requirement given (`none` when
    /// absent), a `PUT` without the two fields keeps it, one naming them
    /// replaces both, and every read selects both; the schema's CHECK
    /// refuses an inconsistent pair a writer of the database sends.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL database: set OCCAM_TEST_DATABASE_URL"]
    async fn pg_integration_tcb_posture_p8_the_requirement_is_stored_kept_and_replaced() {
        let (pool, schema) = fixture().await;
        let tenant = a_tenant(&pool).await;
        let read = |pool: sqlx::PgPool, id: Uuid| async move {
            sqlx::query_as::<_, (String, Vec<String>)>(
                "SELECT tcb_posture_required, tcb_posture_advisories FROM policies WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .expect("the columns read")
        };
        let plain = Uuid::new_v4();
        let silent: CreatePolicyRequest =
            serde_json::from_value(serde_json::json!({"name": "plain", "tee_types": ["SEV_SNP"]})).expect("a body");
        insert_policy_row(&pool, NewPolicyRow {
            id: plain,
            tenant_id: tenant,
            body: &silent,
            columns: &columns(&silent, None),
            created_by: "test",
            now: Utc::now(),
        })
        .await
        .expect("the INSERT runs");
        assert_eq!(read(pool.clone(), plain).await, ("none".to_owned(), Vec::new()), "absent is none");

        let id = Uuid::new_v4();
        let post: CreatePolicyRequest = serde_json::from_value(serde_json::json!({
            "name": "prod", "tee_types": ["SEV_SNP"], "tcb_posture_required": "advisories",
            "tcb_posture_advisories": ["INTEL-SA-01036", "AMD-SB-3059"],
        }))
        .expect("a body");
        insert_policy_row(&pool, NewPolicyRow {
            id,
            tenant_id: tenant,
            body: &post,
            columns: &columns(&post, None),
            created_by: "test",
            now: Utc::now(),
        })
        .await
        .expect("the INSERT runs");
        let named = ("advisories".to_owned(), vec!["AMD-SB-3059".to_owned(), "INTEL-SA-01036".to_owned()]);
        assert_eq!(read(pool.clone(), id).await, named, "stored sorted");

        let switches = GpuSwitches::defaults();
        let silent_put: CreatePolicyRequest =
            serde_json::from_value(serde_json::json!({"name": "prod", "tee_types": ["SEV_SNP"]})).expect("a body");
        let row = update_policy_row(&pool, id, Some(tenant), &silent_put, &columns(&silent_put, Some(switches)), Utc::now())
            .await
            .expect("the UPDATE runs")
            .expect("the row");
        assert_eq!((row.tcb_posture_required.clone(), row.tcb_posture_advisories.clone()), named, "a PUT without them kept them");

        let current: CreatePolicyRequest = serde_json::from_value(serde_json::json!({
            "name": "prod", "tee_types": ["SEV_SNP"], "tcb_posture_required": "current",
        }))
        .expect("a body");
        update_policy_row(&pool, id, Some(tenant), &current, &columns(&current, Some(switches)), Utc::now())
            .await
            .expect("the UPDATE runs")
            .expect("the row");
        assert_eq!(read(pool.clone(), id).await, ("current".to_owned(), Vec::new()), "both replaced");

        let refused = sqlx::query("UPDATE policies SET tcb_posture_advisories = ARRAY['X'] WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .expect_err("the CHECK admitted advisories under current");
        assert!(refused.to_string().contains("policies_tcb_posture_check"), "{refused}");

        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE"))).execute(&pool).await.expect("drops the schema");
    }

    async fn stored(pool: &sqlx::PgPool, id: Uuid) -> GpuColumns {
        let row = sqlx::query("SELECT * FROM policies WHERE id = $1").bind(id).fetch_one(pool).await.expect("the row");
        GpuColumns::from_row(&row).expect("the GPU columns read")
    }

    /// A `POST` stores the three switches it was given, each in its own
    /// column (two of them deliberately off their defaults, and unlike each
    /// other, so that two binds swapped show); a `PUT` without them keeps
    /// the row's, read by `writable_policy_row`; a `PUT` naming them writes
    /// them, and one turning the policy back into a CPU policy leaves it
    /// without a GPU part.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL database: set OCCAM_TEST_DATABASE_URL"]
    async fn a_policy_keeps_its_gpu_switches_through_a_post_and_a_put() {
        let (pool, schema) = fixture().await;
        let tenant = a_tenant(&pool).await;
        let id = Uuid::new_v4();
        let post: CreatePolicyRequest = serde_json::from_str(
            r#"{"name":"hgx","tee_types":["SEV_SNP"],"gpu_constrained":true,"gpu_min_count":3,
                "gpu_dev_mode_refused":false,"gpu_allowed_models":["b300"],"gpu_spdm_required":true}"#,
        )
        .expect("a body");
        let created = columns(&post, None);
        insert_policy_row(&pool, NewPolicyRow {
            id,
            tenant_id: tenant,
            body: &post,
            columns: &created,
            created_by: "test",
            now: Utc::now(),
        })
        .await
        .expect("the INSERT runs");
        let row = stored(&pool, id).await;
        assert_eq!((row.required, row.constrained, row.min_count, row.dev_mode_refused), (false, true, 3, false));
        assert_eq!(row.allowed_models.as_deref(), Some(&["B300".to_owned()][..]), "the canonical spelling");
        assert!(gpu_policy_of(&row).expect("readable").is_some(), "a constrained row has a GPU part");

        let (owner, name, retired, constrained, min_count, dev_mode_refused) =
            writable_policy_row(&pool, id, Some(tenant)).await.expect("reads").expect("the row");
        assert_eq!((owner, name.as_str(), retired), (tenant, "hgx", None));
        let row_switches = GpuSwitches { constrained, min_count, dev_mode_refused };
        assert_eq!(row_switches, GpuSwitches { constrained: true, min_count: 3, dev_mode_refused: false });
        assert!(writable_policy_row(&pool, id, Some(Uuid::new_v4())).await.expect("reads").is_none());

        let silent: CreatePolicyRequest = serde_json::from_str(
            r#"{"name":"hgx","tee_types":["SEV_SNP"],"gpu_allowed_models":["B300"],"gpu_spdm_required":true}"#,
        )
        .expect("a body");
        let kept = columns(&silent, Some(row_switches));
        let answered = update_policy_row(&pool, id, Some(tenant), &silent, &kept, Utc::now())
            .await
            .expect("the UPDATE runs")
            .expect("the row");
        assert_eq!(
            (answered.gpu_constrained, answered.gpu_min_count, answered.gpu_dev_mode_refused),
            (true, 3, false),
            "the answer"
        );
        let row = stored(&pool, id).await;
        assert_eq!((row.constrained, row.min_count, row.dev_mode_refused), (true, 3, false), "a PUT without them kept them");

        let cpu: CreatePolicyRequest = serde_json::from_str(
            r#"{"name":"hgx","tee_types":["SEV_SNP"],"gpu_required":false,"gpu_constrained":false,
                "gpu_min_count":0,"gpu_dev_mode_refused":true}"#,
        )
        .expect("a body");
        let back = columns(&cpu, Some(row_switches));
        update_policy_row(&pool, id, Some(tenant), &cpu, &back, Utc::now())
            .await
            .expect("the UPDATE runs")
            .expect("the row");
        let row = stored(&pool, id).await;
        assert_eq!((row.constrained, row.min_count, row.dev_mode_refused), (false, 0, true));
        assert!(matches!(gpu_policy_of(&row), Ok(None)), "the CPU body leaves no GPU part");

        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE"))).execute(&pool).await.expect("drops the schema");
    }

    /// K8S-5b: a `POST` stores the allowlist's bytes; a `PUT` without the
    /// field keeps them, one with `""` sets the column to NULL (never empty
    /// bytes, which its CHECK refuses), one with a text replaces them; the
    /// SHA-256 every read selects is the bytes'.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL database: set OCCAM_TEST_DATABASE_URL"]
    async fn the_allowlist_is_stored_kept_cleared_and_shown() {
        let (pool, schema) = fixture().await;
        let tenant = a_tenant(&pool).await;
        let id = Uuid::new_v4();
        let text = r#"{"schema":"occam-k8s-allowlist/v1"}"#;
        let post: CreatePolicyRequest = serde_json::from_value(serde_json::json!({
            "name": "image-0123456789ab", "tee_types": ["SEV_SNP"], "k8s_allowlist": text,
        }))
        .expect("a body");
        insert_policy_row(&pool, NewPolicyRow {
            id,
            tenant_id: tenant,
            body: &post,
            columns: &columns(&post, None),
            created_by: "test",
            now: Utc::now(),
        })
        .await
        .expect("the INSERT runs");
        let stored = |pool: sqlx::PgPool| async move {
            sqlx::query_scalar::<_, Option<Vec<u8>>>("SELECT k8s_allowlist FROM policies WHERE id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .expect("the column reads")
        };
        assert_eq!(stored(pool.clone()).await, Some(text.as_bytes().to_vec()));
        let sha = allowlist_sha256(text.as_bytes());

        let switches = GpuSwitches::defaults();
        let silent: CreatePolicyRequest =
            serde_json::from_value(serde_json::json!({"name": "image-0123456789ab", "tee_types": ["SEV_SNP"]}))
                .expect("a body");
        let row = update_policy_row(&pool, id, Some(tenant), &silent, &columns(&silent, Some(switches)), Utc::now())
            .await
            .expect("the UPDATE runs")
            .expect("the row");
        assert_eq!(row.k8s_allowlist_sha256.as_deref(), Some(sha.as_str()), "a PUT without the field kept it");
        assert_eq!(stored(pool.clone()).await, Some(text.as_bytes().to_vec()));

        let cleared: CreatePolicyRequest = serde_json::from_value(serde_json::json!({
            "name": "image-0123456789ab", "tee_types": ["SEV_SNP"], "k8s_allowlist": "",
        }))
        .expect("a body");
        let row = update_policy_row(&pool, id, Some(tenant), &cleared, &columns(&cleared, Some(switches)), Utc::now())
            .await
            .expect("the UPDATE runs")
            .expect("the row");
        assert_eq!(row.k8s_allowlist_sha256, None);
        assert_eq!(stored(pool.clone()).await, None, "\"\" sets NULL, never empty bytes");

        let other = r#"{"schema":"occam-k8s-allowlist/v1","layout":{}}"#;
        let replaced: CreatePolicyRequest = serde_json::from_value(serde_json::json!({
            "name": "image-0123456789ab", "tee_types": ["SEV_SNP"], "k8s_allowlist": other,
        }))
        .expect("a body");
        let row = update_policy_row(&pool, id, Some(tenant), &replaced, &columns(&replaced, Some(switches)), Utc::now())
            .await
            .expect("the UPDATE runs")
            .expect("the row");
        assert_eq!(row.k8s_allowlist_sha256, Some(allowlist_sha256(other.as_bytes())));
        let response = to_response(row).expect("the row answers");
        assert_eq!(response.k8s_allowlist, None, "the text is get_policy's only");

        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE"))).execute(&pool).await.expect("drops the schema");
    }
}

/// The retirement entry of ADMIN-CLEAN (2026-10-23).
#[cfg(test)]
mod retirement_details_tests {
    use super::retirement_details;
    use uuid::Uuid;

    #[test]
    fn a_retirement_says_when_it_changes_a_signed_set_and_who_forced_it() {
        let id = Uuid::from_u128(1);
        let base = format!("policy_id:{id}");
        assert_eq!(retirement_details(id, false, false), base);
        assert_eq!(retirement_details(id, true, false), format!("{base} signed_set_changed:true"));
        assert_eq!(
            retirement_details(id, true, true),
            format!("{base} signed_set_changed:true forced_by_operator:true")
        );
        assert_eq!(retirement_details(id, false, true), format!("{base} forced_by_operator:true"));
    }

    /// `retire_policy` writes its entry with these details, from the guard's
    /// answer and the caller (read in its source).
    #[test]
    fn the_retirement_entry_carries_the_guard_and_the_operator() {
        let source = include_str!("policies.rs").replace("\r\n", "\n");
        let body = source
            .split("\nasync fn retire_policy(")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("retire_policy is in the file");
        assert!(body.contains("Ok(signs) => signs,"), "the guard's answer is kept");
        assert!(body.contains("is_operator_on_other_tenant("), "the operator is read");
        assert!(body.contains("retirement_details(id, signs, forced),"), "both reach the entry");
    }
}
