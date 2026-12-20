//! Conditional secret release.
//!
//! ```text
//! GET    /api/v1/secrets                  list the names, never the values
//! PUT    /api/v1/secrets/{name}           store a secret (human, JWT)
//! POST   /api/v1/secrets/{name}/release   release it against an Attestation Result
//! DELETE /api/v1/secrets/{name}           remove it (human, JWT)
//! ```
//!
//! The `/api/v1` prefix comes from the `nest` in `main.rs`, so the routes
//! declared below are relative.
//!
//! ## Why this exists
//!
//! Until now oCCAM produced a verdict and unlocked nothing. Every competitor
//! closes that loop - Azure SKR, AWS KMS condition keys, GCP WIP→STS→IAM, CoCo
//! KBS - and so does the free `snpguard-server` IONOS points its customers at,
//! which releases the volume key. A service that answers "yes, this workload
//! is what it claims" and stops there is a component, not a product.
//!
//! ## The check
//!
//! A caller presents an Attestation Result. It is released only if **all** of
//! these hold:
//!
//! 1. the JWT verifies under this control plane's own signing key, or, in
//!    `tee` mode, under another decision-plane guest's key admitted on its
//!    evidence (`result_signer::peer_key`, audit H1: that guest's report
//!    verified to AMD's root, its measurement this guest's own, its
//!    `REPORT_DATA` committing to the key);
//! 2. it has not expired;
//! 3. its `aud` contains this control plane;
//! 4. its `jti` is not on the revocation list;
//! 5. its `tenant_id` owns the secret;
//! 6. its `policy_result` is `pass`, against **the policy the secret names**;
//! 7. for a tenant that has registered a policy key, its `policy` claim names
//!    that same policy as a signed one (`signed_policy_allows`; an unreadable
//!    key state assumes the stricter rule);
//! 8. when it names an `enclave_encryption_key`, that key is the enclave's
//!    registered one, the key the release wraps to (`protect_for_enclave`,
//!    since 2026-09-28 - known gap 08);
//! 9. the caller may present this result ([`caller_may_present`], step 3b):
//!    an agent only its own enclave's, a tenant's user or client only a
//!    result of its own tenant (2026-10-05, audit of 2026-10-03), an
//!    administrator any;
//! 10. when the secret's policy requires a split secret
//!     (`require_split_secret`), what is stored is a share
//!     ([`release_kind_allowed`], 2026-10-05): the requirement is read at
//!     release, from the policy as it is now, and not only when the secret
//!     was stored;
//! 11. the secret's policy is not retired (2026-10-05,
//!     `occam_shared::policy_retirement`): checked at release, so a result
//!     issued under the policy before its retirement releases nothing either.
//!     A retired policy also takes no new secret (`PUT`, 409 `OCCAM_ERR_017`).
//! 12. when the result names a signed policy, that policy is still the one in
//!     force ([`signed_policy_refusal`], 2026-10-05): the tenant's epoch in
//!     force is the result's `set_epoch`, not below the floor recorded for the
//!     tenant (`epoch_in_force` refuses it, 2026-10-06) nor this process's,
//!     and the policy row as it is now encodes to the result's `digest`
//!     (`occam_shared::policy_set_store::claim_still_in_force`). Until then
//!     the release read the row as stored and re-verified nothing: an edit
//!     of the policy by the table's owner within a result's TTL - clearing
//!     `retired_at` after a signed retirement, dropping
//!     `require_split_secret` - was not caught. One policy row and the
//!     tenant's epoch, not the whole set. Conditions 10 and 13 are then held
//!     to that signed policy as well ([`signed_release_refusal`],
//!     S-EVALROW2, 2026-12-12): until then they read `require_split_secret`
//!     and `gpu_min_count` only from the release row's own JOIN, a second
//!     statement the digest never covered.
//! 13. when the secret requires GPU evidence (`require_gpu_evidence`, B300-10,
//!     AI-REL-01), the result is of a composite type and carries `gpu_claims`,
//!     at least as many as the deciding policy's `gpu_min_count` and at least
//!     one ([`gpu_evidence_refusal`]). A composite result carries GPU claims
//!     only when NVIDIA's NRAS verified every GPU of it (B300-09, B300-13); a
//!     composite attestation without GPU evidence is a CPU-only result
//!     (AI-EVD-06, B300-10), which this condition refuses. Checked after 12,
//!     against the release row's `gpu_min_count` and, under a signed policy,
//!     against the signed one too (S-EVALROW2): the row read is not the one
//!     the result's digest covers. `occam-image register` sets the requirement on
//!     a GPU image's weights key, so that the image's initramfs, which
//!     attests without a driver, unlocks the root and `/data` and never the
//!     weights: the two-step release. A store never lowers it (D16,
//!     [`gpu_requirement_on_store`]).
//! 14. the result was not issued before its policy's row last changed
//!     (`policies.updated_at`, compared at the second,
//!     [`issued_before_the_policy_changed`]; S-LOW1212, X-f110d9990d, the
//!     core security audit of 2026-12-12): every UPDATE of the row moves it
//!     (`trg_policies_updated_at`), the tenant's `PUT /policies/{id}` above
//!     all. Until 2026-12-13 a tenant that does not sign its policies
//!     tightened one and the results issued under the old rules kept
//!     releasing until they expired. The agent attests again within a
//!     minute; a result presented by a Relying Party must be taken again.
//! 15. when the result names a signed policy, its `signer` is the thumbprint
//!     of the tenant's key in force now (`claim_signed_by_key_in_force`,
//!     checked in [`signed_policy_refusal`]; S-LOW1212, X-c56b894219): a key
//!     rotation moves neither the epoch nor the rows, and until 2026-12-13 a
//!     result issued under the set the retired key signed kept releasing.
//!
//! Its `iss` is checked too, in `verify_attestation`, since audit H1
//! (2026-10-03). And `protect_for_enclave` refuses an enclave the tenant does
//! not have.
//!
//! Point 6 is the one that makes this conditional rather than decorative: a
//! valid attestation for some other policy releases nothing. Every refusal
//! returns the same 403 with no detail - which condition failed is not the
//! caller's business, and saying would turn this into an oracle. (A database
//! or KMS fault is a 503, not a 403.) This list said "six conditions" until
//! 2026-09-24, and eight until 2026-10-05, when it reached twelve; thirteen
//! since B300-10 (2026-10-14), fifteen since 2026-12-13 (S-LOW1212).
//!
//! A caller of another tenant gets that same 403 for every name - a name its
//! own tenant holds, a name the result's tenant holds, a name nobody holds -
//! so the endpoint says nothing about another tenant's secrets. Until
//! 2026-10-05 a user of tenant B presenting a result of tenant A was answered
//! as A would be: B could trigger A's releases (audited under A's enclave)
//! and learn which of A's names exist.
//!
//! ## How the secret leaves
//!
//! The plaintext is wrapped (`occam_shared::secret_wrap`, in
//! `build_release_response_keys`) to the keys the presented result names -
//! the ones its quote committed to, each equal to the key the enclave
//! registered at enrolment - and returned as `wrapped`, so it survives a
//! compromised transport: v2 to the X-Wing key when the result names one,
//! v1 to the P-256 key otherwise (refused when v2 is required). Since
//! 2026-10-28 (audit L-2) a result that names no key releases nothing:
//! until then the wrap was chosen on the database's keys alone, and an
//! enclave that registered none got `value_b64`, in the clear over TLS. This
//! paragraph said the plaintext was "returned over TLS, not re-wrapped" until
//! 2026-09-24; that has not been true since the wrap landed.
//!
//! ## The receipt
//!
//! Every release that answers 200 carries `receipt` (DEMO-RECEIPT,
//! 2026-10-17): a compact JWS, `typ` `occam-release-receipt+jwt`, signed with
//! the key that signs this service's results (`crate::result_signer`: in
//! `tee` mode the key born in the decision-plane guest and bound to its
//! SEV-SNP report), whose claims are `occam_shared::release_receipt`'s: the
//! enclave, the `jti` of the result the secret was released on, that result's
//! TEE type and measurement, a commitment to the secret's name, and whether a
//! share or the whole secret went. Nothing secret. The order is fixed: the
//! receipt is signed after the wrap and before the audit entry (a receipt
//! that cannot be signed releases nothing and records nothing, a 503); the
//! entry is stored next, as before, and the bytes leave only once it is; the
//! receipt is stored in `release_receipts` after the entry, for the public
//! demo feed, and a failed store is logged and released anyway (the receipt
//! is in the answer; an insert made mandatory after the entry would make the
//! entry lie, one made before it would leave a signed statement of a release
//! that did not happen). A token whose `typ` is a receipt's is refused as an
//! Attestation Result ([`is_release_receipt`]): the two share a key, never a
//! meaning.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use occam_shared::audit_client::AuditEntry;
use occam_shared::types::{AttestationClaims, AuditAction};
use occam_shared::OccamErrorCode;

use crate::middleware::auth::AuthIdentity;
use crate::middleware::tenant_ctx::TenantCtx;
use crate::AppState;

use super::error_response;

/// Register the secret-release routes.
pub fn routes() -> Router<AppState> {
    Router::new()
        // Paths are relative: main.rs mounts this router with
        // .nest("/api/v1", …). Writing them absolute here served the whole
        // module at /api/v1/api/v1/secrets/… - the release endpoint was
        // unreachable, and nothing noticed because no test exercises a route.
        .route("/secrets", get(list_secrets))
        .route("/secrets/{name}", put(store_secret).delete(delete_secret))
        .route("/secrets/{name}/release", post(release_secret))
}

/// The release endpoint, on the path an enclave can actually reach.
///
/// Until 2026-09-16 the only route to it was under `/api/v1`, which is served
/// by the browser Ingress and asks for no client certificate. An enclave holds
/// exactly one credential - the certificate it was issued at enrolment - and
/// an Attestation Result is deliberately not an API credential: it is issued
/// for a Relying Party audience, and the gateway requires its own, so that a
/// result cannot be replayed as a token for its tenant.
///
/// So the flagship feature of this service could be exercised by an operator
/// and by nobody else. A key that reaches a workload only through a human is
/// not key release, it is a manual procedure with extra steps. Measured on
/// 2026-09-16: the release worked and the refusal worked, both driven by an
/// admin token, because the enclave could not make the call.
///
/// Mounted beside `/v1/heartbeat` and `/v1/attest`, behind the same client
/// certificate verification. Same handler, so the fifteen conditions of the
/// module documentation are the same on both paths; condition 9 is the
/// caller binding, which on this path holds an agent to its own enclave.
pub fn agent_routes() -> Router<AppState> {
    Router::new().route("/v1/secrets/{name}/release", post(release_secret))
}

// ═══════════════════════════════════════════════════════════════════════════
// Types
// ═══════════════════════════════════════════════════════════════════════════

/// One stored secret, without its value.
#[derive(Debug, Serialize)]
pub struct SecretSummary {
    /// The tenant that owns it.
    ///
    /// Present because an admin listing spans tenants, and a list of
    /// bare names with no owner is harder to read than no list at all.
    pub tenant_id: Uuid,
    /// The name the tenant stored it under.
    pub name: String,
    /// The policy an attestation must pass for this to be released.
    pub policy_id: Uuid,
    /// When it was first stored.
    pub created_at: chrono::DateTime<Utc>,
    /// When it was last overwritten. Equal to `created_at` if never.
    pub updated_at: chrono::DateTime<Utc>,
    /// Whether a release requires a result whose GPUs NVIDIA's NRAS verified
    /// (release condition 13, B300-10, AI-REL-01). Always serialised, false
    /// included: set by `occam-image register` on a GPU image's weights key,
    /// and never lowered by a store (D16).
    pub require_gpu_evidence: bool,
    /// Whether what is stored is one share of a split secret, as the store
    /// declared it (ADMIN-CLEAN, 2026-10-23: the dashboard and
    /// `tools/clean-unused.py` say that deleting it removes this service's
    /// share only, the other being the customer's). Always serialised.
    pub is_share: bool,
}

/// Response of `GET /api/v1/secrets`: one page, in the shape of every paged
/// list of this API.
#[derive(Debug, Serialize)]
pub struct SecretList {
    /// This page of the secrets, by tenant then name.
    pub data: Vec<SecretSummary>,
    /// Every secret the listing covers, whatever the page.
    pub total: i64,
    /// Rows skipped before this page.
    pub offset: i64,
    /// Rows this page was held to.
    pub limit: i64,
}

/// Rows a page of `GET /secrets` returns when the caller names no `limit`:
/// its maximum, since the listing answered every row until it paged, so a
/// caller reading one answer loses as little as a page allows.
pub const SECRET_LIST_LIMIT: i64 = 500;

/// The most rows one page of `GET /secrets` returns, whatever `limit` asks.
pub const SECRET_LIST_MAX: i64 = 500;

/// How many secrets the listing covers.
const SECRET_COUNT: &str = "SELECT count(*) FROM released_secrets WHERE ($1::uuid IS NULL OR tenant_id = $1)";

/// One page of the listing. `(tenant_id, name)` is unique in the table
/// (`released_secrets_unique_per_tenant`), so the order is total and a page
/// never repeats or skips a row that was there throughout the read.
/// `ciphertext` is deliberately not selected.
const SECRET_PAGE: &str = "SELECT tenant_id, name, policy_id, created_at, updated_at, require_gpu_evidence, \
     is_share FROM released_secrets WHERE ($1::uuid IS NULL OR tenant_id = $1) \
     ORDER BY tenant_id, name LIMIT $2 OFFSET $3";

/// Row behind `SecretSummary`. `ciphertext` is deliberately not selected.
#[derive(sqlx::FromRow)]
struct SecretRow {
    tenant_id: Uuid,
    name: String,
    policy_id: Uuid,
    created_at: chrono::DateTime<Utc>,
    updated_at: chrono::DateTime<Utc>,
    require_gpu_evidence: bool,
    is_share: bool,
}

/// Body of `PUT /api/v1/secrets/:name`.
#[derive(Debug, Deserialize)]
pub struct StoreSecretRequest {
    /// The secret, base64url-encoded. Never logged.
    pub value_b64: String,
    /// The policy an attestation must satisfy to obtain it.
    pub policy_id: Uuid,
    /// The tenant this secret belongs to.
    ///
    /// Required from an administrator and ignored from anyone else, who gets
    /// their own. See `rest::scope::creation_tenant` for why an administrator
    /// has to say.
    #[serde(default)]
    pub tenant_id: Option<Uuid>,
    /// Whether `value_b64` is one share of a split secret rather than the
    /// secret itself.
    ///
    /// The splitting happens on the customer's side, never here. A service
    /// that received the whole secret in order to split it has held the whole
    /// secret, and the point of splitting is that it never does - see
    /// [`occam_shared::secret_split`], and `tools/split-secret.py`, which is
    /// the customer-side half.
    ///
    /// This service cannot check the claim: a share and a secret are the same
    /// bytes. It records what it was told, and says so on release, so that
    /// nobody has to work out afterwards which of the two they are holding.
    #[serde(default)]
    pub is_share: bool,
    /// Whether a release requires a result whose GPUs NVIDIA's NRAS verified
    /// (release condition 13, B300-10, AI-REL-01).
    ///
    /// Absent keeps what is stored (`false` for a new secret); `true` raises
    /// the requirement; `false` over a stored `true` is refused `409` (D16,
    /// [`gpu_requirement_on_store`]): a store never lowers it, so that a
    /// re-store from the dashboard, which never sends the field, keeps it.
    /// `occam-image register` sends `true` for a GPU image's weights key
    /// (`<id>-weights`).
    #[serde(default)]
    pub require_gpu_evidence: Option<bool>,
    /// Whether the caller accepts that a secret stored whole can be opened by
    /// this control plane's operator without any attestation (WHOLE-ACK,
    /// 2026-10-30, the user's decision).
    ///
    /// A whole secret is sealed under the tenant's OKMS key, which OKMS opens
    /// for the control plane's client certificate, and that certificate is on
    /// the operator's host: the enclave protects the verdict, not this
    /// secret (`docs/architecture/security-model.md`, *Two promises, kept
    /// apart*). So a whole store (`is_share` false) is refused unless this is
    /// `true`, and `true` on a share is refused too: a share alone is
    /// nothing to the operator ([`whole_store_refusal`]). Absent is `false`.
    /// Not written into the `secret.stored` entry, whose bytes are frozen:
    /// since this rule, an entry saying `is_share:false` is one whose store
    /// carried the acknowledgement.
    #[serde(default)]
    pub acknowledge_operator_access: bool,
}

/// Body of `POST /api/v1/secrets/:name/release`.
#[derive(Debug, Deserialize)]
pub struct ReleaseRequest {
    /// The Attestation Result being presented.
    pub attestation_jwt: String,
}

/// A released secret, in one of two forms.
///
/// Exactly one of `wrapped` and `value_b64` is present, and which one depends
/// on whether the enclave registered an encryption key at enrolment:
///
/// - **`wrapped`** - encrypted to a P-256 key whose private half exists only
///   in the enclave, so the plaintext never exists anywhere the operator can
///   reach. This is what Azure SKR and AWS Nitro do, and the form to prefer.
/// - **`value_b64`** - the secret in the clear, protected by TLS alone.
///   Whatever terminates or intercepts that session sees it, and so does
///   whatever later reads a proxy buffer or a log.
///
/// A caller that requires the strong form should check for `wrapped` and
/// refuse the response otherwise, rather than reading whichever field is
/// present. `value_b64` existed because every agent enrolled before
/// 2026-09-08 registered no key; since 2026-10-28 (audit L-2) the release
/// refuses a result that commits to no key, so no release answers it. The
/// field stays in the shape until a contract change removes it.
#[derive(Debug, Serialize)]
pub struct ReleaseResponse {
    /// Encrypted to the enclave's registered key. See
    /// [`occam_shared::secret_wrap`] for the scheme and a reference
    /// implementation of the decryption: v2 (`{"v": 2, "enc", "ct"}`, HPKE
    /// with X-Wing) whenever the enclave registered an X-Wing key, never v1
    /// then; v1 (`{"v": 1, "epk", "nonce", "ct"}`, ECIES over P-256)
    /// otherwise (2026-10-24, lot PQ-2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wrapped: Option<occam_shared::secret_wrap::Wrapped>,
    /// The secret in the clear, base64url. Present only when the enclave
    /// registered no encryption key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_b64: Option<String>,
    /// The enclave it was released to, echoed for the caller's audit trail.
    pub enclave_id: Uuid,
    /// The policy that authorised it.
    pub policy_id: Uuid,
    /// Whether what was returned is one share of a split secret.
    ///
    /// When true, the bytes above are useless alone: the recipient must XOR
    /// them with the share the customer kept - [`occam_shared::secret_split`] -
    /// and the customer hands theirs over on the strength of the EAT this
    /// service signed, which they verify themselves.
    ///
    /// Always serialised, including when false. A share and a secret are
    /// indistinguishable bytes, so a recipient that has to infer which it got
    /// from the presence of a field will one day infer wrong; `false` said out
    /// loud is the difference between an answer and a silence.
    pub is_share: bool,
    /// The release receipt (DEMO-RECEIPT, 2026-10-17): a compact JWS signed
    /// by the result key, `occam_shared::release_receipt`. Present on every
    /// 200 of a service of that lot or later; absent only from an older one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt: Option<String>,
}

// ═══════════════════════════════════════════════════════════════════════════
// Handlers
// ═══════════════════════════════════════════════════════════════════════════

/// `GET /api/v1/secrets` - the names a tenant has stored.
///
/// Names, the policy each is bound to, and timestamps. **Never the
/// ciphertext**, and obviously never the value: an operator needs to know
/// that `db-master-key` exists and which policy releases it, and nothing on
/// this page needs the bytes.
///
/// It exists because the dashboard could store and delete a secret and had
/// no way to see one - a page whose only honest state was "you tell me the
/// name". Storing is idempotent (`ON CONFLICT DO UPDATE`), so without a list
/// there was also no way to tell creating from silently overwriting.
///
/// One page: `limit` rows ([`SECRET_LIST_LIMIT`] when absent, at most
/// [`SECRET_LIST_MAX`]) after `offset`, with `total`, as the certificates,
/// the revocations and the enrolment credentials page (`scope::PageFilter`).
/// It answered every row in one body until then, up to a tenant's ceiling of
/// 10 000 and every tenant's for an administrator.
async fn list_secrets(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: axum::Extension<AuthIdentity>,
    Query(params): Query<crate::rest::scope::PageFilter>,
) -> impl IntoResponse {
    // `None` means every tenant. Only names and the linked policy are
    // returned here - never a value - so widening this to the fleet
    // exposes which secrets exist, not what they are.
    let scope =
        crate::rest::scope::listing_scope(Some(&identity), tenant_ctx.tenant_id, params.tenant_id);

    let (limit, offset) = params.bounds(SECRET_LIST_LIMIT, SECRET_LIST_MAX);

    let total: Result<i64, sqlx::Error> = sqlx::query_scalar(SECRET_COUNT).bind(scope).fetch_one(&state.db).await;
    let page: Result<Vec<SecretRow>, sqlx::Error> =
        sqlx::query_as(SECRET_PAGE).bind(scope).bind(limit).bind(offset).fetch_all(&state.db).await;

    match page.and_then(|rows| total.map(|total| (rows, total))) {
        Ok((rows, total)) => {
            let data: Vec<SecretSummary> = rows
                .into_iter()
                .map(|r| SecretSummary {
                    tenant_id: r.tenant_id,
                    name: r.name,
                    policy_id: r.policy_id,
                    created_at: r.created_at,
                    updated_at: r.updated_at,
                    require_gpu_evidence: r.require_gpu_evidence,
                    is_share: r.is_share,
                })
                .collect();
            (StatusCode::OK, Json(SecretList { data, total, offset, limit })).into_response()
        }
        // A read that fails is a 503, never an empty list (F-EMPTYLIST);
        // this listing answered 500 until 2026-10-30.
        Err(e) => crate::rest::read_unavailable("secrets", &e),
    }
}

/// `PUT /api/v1/secrets/:name` - store a secret under a policy.
///
/// The value is encrypted with the tenant's OKMS key before it touches the
/// database, so a database dump yields ciphertext.
// Over clippy's 100 lines since 2026-09-27: each guard added by the audit
// of that day is a refusal in sequence, and splitting them apart would
// hide the order they run in.
#[allow(clippy::too_many_lines)]
async fn store_secret(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Path(name): Path<String>,
    Json(req): Json<StoreSecretRequest>,
) -> impl IntoResponse {
    // S-SECNAME (2026-11-10): the name goes verbatim into the audit details,
    // space-delimited, and into logs. Decided on the path alone, first,
    // before any read, seal, entry or write.
    if let Some(reason) = secret_name_refusal(&name) {
        return error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, reason);
    }

    // A secret is encrypted under its tenant's key and released only to that
    // tenant's enclaves. Stored under the system tenant - which is what an
    // administrator's own context is - it is reachable by nothing.
    let tenant_id = match crate::rest::scope::creation_tenant(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
        req.tenant_id,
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

    // WHOLE-ACK (2026-10-30): a whole secret only with the caller's
    // acknowledgement that the operator can open it, the acknowledgement
    // only on a whole secret. Decided on the request alone, before any read,
    // seal, entry or write, so that a refused store leaves no trace.
    if let Some(reason) = whole_store_refusal(req.is_share, req.acknowledge_operator_access) {
        return error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, reason);
    }

    // A policy may refuse whole secrets.
    //
    // The 2-of-2 split is the answer to a competitor whose whole argument is
    // that they hold no key: a release by oCCAM alone yields bytes that are
    // nothing. It has worked since 2026-09-17 and it was optional, which left
    // a customer storing a whole secret exactly where that argument places
    // them. `policies.require_split_secret` turns the property from offered
    // into enforced.
    //
    // Checked before the KMS call, so a refused secret is never encrypted and
    // never reaches the database.
    //
    // SECURITY: fails closed. A database error here returns 500 rather than
    // falling through - a guard that stops guarding when the database hiccups
    // is not a guard. A policy that is not this tenant's is refused: the
    // foreign key carries no tenant, so until 2026-09-27 a secret could be
    // bound to another tenant's policy, which that tenant could then never
    // delete (and the split requirement was skipped on the way).
    //
    // A retired policy takes no new secret (2026-10-05): nothing under it is
    // ever released, so storing one would be a secret nobody can obtain.
    match sqlx::query_as::<_, (bool, String, Option<chrono::DateTime<chrono::Utc>>)>(
        "SELECT require_split_secret, name, retired_at FROM policies WHERE id = $1 AND tenant_id = $2",
    )
    .bind(req.policy_id)
    .bind(tenant_id)
    .fetch_optional(&state.db)
    .await
    {
        Ok(Some((_, policy_name, retired_at))) if retired_at.is_some() => {
            let reason = occam_shared::policy_retirement::refusal(&policy_name, retired_at)
                .unwrap_or_default();
            return error_response(StatusCode::CONFLICT, OccamErrorCode::PolicyRetired, &reason);
        }
        Ok(Some((true, _, _))) if !req.is_share => {
            return error_response(
                StatusCode::BAD_REQUEST,
                OccamErrorCode::ValidationFailed,
                "This policy requires a split secret. Split it on your own \
                 machine with occam-secret split (the SDK), store the share oCCAM \
                 keeps with is_share=true, and serve the other from your own \
                 releaser. A secret stored whole here can be released by this \
                 service alone, which is what the split exists to prevent.",
            );
        }
        Ok(Some(_)) => {}
        Ok(None) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                OccamErrorCode::ValidationFailed,
                "No such policy for this tenant",
            );
        }
        // A read that fails is a 503, never a verdict (F-EMPTYLIST).
        Err(e) => return crate::rest::read_unavailable("policy", &e),
    }

    // TRANSPARENCY (2026-10-30): a policy whose image was declared in the
    // customer key mode takes no secret: oCCAM stores none of that image's
    // values, and one stored here the operator could read and the cVM would
    // never ask for. Read before the KMS call and the entry; fails closed.
    match sqlx::query_scalar::<_, bool>(crate::rest::key_mode::IS_CUSTOMER_SQL)
        .bind(req.policy_id)
        .fetch_one(&state.db)
        .await
    {
        Ok(false) => {}
        Ok(true) => {
            return error_response(
                StatusCode::CONFLICT,
                OccamErrorCode::ValidationFailed,
                crate::rest::key_mode::CUSTOMER_STORE_REFUSAL,
            );
        }
        // A read that fails is a 503, never a verdict (fails closed).
        Err(e) => return crate::rest::read_unavailable("policy's key mode", &e),
    }

    // D16 (B300-10): a store never lowers `require_gpu_evidence`. Read before
    // the KMS call and the audit entry, so that a refused store is never
    // encrypted, recorded or written; the upsert below holds the same rule
    // against a concurrent store that raised it in between. Fails closed, as
    // the policy read above.
    let stored_gpu_requirement = match sqlx::query_scalar::<_, bool>(STORED_GPU_REQUIREMENT_SQL)
        .bind(tenant_id)
        .bind(&name)
        .fetch_optional(&state.db)
        .await
    {
        Ok(stored) => stored,
        // A read that fails is a 503, never a verdict (F-EMPTYLIST).
        Err(e) => return crate::rest::read_unavailable("stored secret", &e),
    };
    if gpu_requirement_on_store(stored_gpu_requirement, req.require_gpu_evidence).is_err() {
        return gpu_requirement_lowered();
    }

    let Ok(plaintext) = occam_shared::crypto::base64url_decode(&req.value_b64) else {
        return error_response(
            StatusCode::BAD_REQUEST,
            OccamErrorCode::MalformedQuote,
            "value_b64 is not base64url",
        );
    };

    // La region du TENANT, pas celle du service. Sans tenant connu on ne devine
    // pas : sceller sous un nom construit avec une region par defaut produirait
    // des octets que rien ne saurait rouvrir, et l'echec n'apparaitrait qu'a la
    // lecture.
    let region = match state.tenant_regions.of(tenant_id).await {
        Ok(Some(region)) => region,
        Ok(None) => {
            tracing::error!(tenant_id = %tenant_id, "secrets: unknown tenant, refusing to seal");
            return error_response(
                StatusCode::NOT_FOUND,
                OccamErrorCode::ValidationFailed,
                "No such tenant",
            );
        }
        // Never "No such tenant" on a failed read (Fable audit of 2026-11-01).
        Err(e) => return crate::rest::read_unavailable("tenant", &e),
    };
    // Bound to this tenant and this name (S-DBAD): stored under another
    // name, the ciphertext does not open.
    let Ok(ciphertext) = occam_shared::column_binding::seal_for_tenant(
        &*state.kms,
        tenant_id,
        &region,
        occam_shared::column_binding::RELEASED_SECRETS_CIPHERTEXT,
        &[
            occam_shared::column_binding::Field::Uuid(tenant_id),
            occam_shared::column_binding::Field::Text(&name),
        ],
        &plaintext,
    )
    .await
    else {
        tracing::error!(tenant_id = %tenant_id, "secrets: KMS encrypt failed");
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            OccamErrorCode::KmsUnavailable,
            "KMS unavailable",
        );
    };

    // TRANSPARENCY (2026-10-30, the lot's verification): the key mode read
    // again and the row written in one transaction, under the lock a
    // declaration takes for its count and INSERT
    // (`crate::rest::key_mode::LOCK_SQL`), so that a `customer` declaration
    // made since the read above is seen here, and none is made between this
    // read and the row. Since the Fable audit of 2026-11-01 the lock is
    // taken and both refusals decided again BEFORE the entry: the
    // `secret.stored` entry was written first, and a store refused after it
    // (a customer declaration, a GPU requirement raised meanwhile) left an
    // entry describing a secret that was never stored. The name's own lock
    // serialises the stores of one secret, so the requirement read here is
    // the one the upsert meets.
    let mut tx = match state.db.begin().await {
        Ok(tx) => tx,
        Err(e) => return crate::rest::read_unavailable("policy's key mode", &e),
    };
    if let Err(e) = sqlx::query(crate::rest::key_mode::LOCK_SQL).bind(req.policy_id).execute(&mut *tx).await {
        return crate::rest::read_unavailable("policy's key mode", &e);
    }
    if let Err(e) = sqlx::query(STORE_NAME_LOCK_SQL).bind(tenant_id).bind(&name).execute(&mut *tx).await {
        return crate::rest::read_unavailable("stored secret", &e);
    }
    match sqlx::query_scalar::<_, bool>(crate::rest::key_mode::IS_CUSTOMER_SQL)
        .bind(req.policy_id)
        .fetch_one(&mut *tx)
        .await
    {
        Ok(false) => {}
        Ok(true) => {
            return error_response(
                StatusCode::CONFLICT,
                OccamErrorCode::ValidationFailed,
                crate::rest::key_mode::CUSTOMER_STORE_REFUSAL,
            );
        }
        Err(e) => return crate::rest::read_unavailable("policy's key mode", &e),
    }
    let stored_gpu_requirement = match sqlx::query_scalar::<_, bool>(STORED_GPU_REQUIREMENT_SQL)
        .bind(tenant_id)
        .bind(&name)
        .fetch_optional(&mut *tx)
        .await
    {
        Ok(stored) => stored,
        Err(e) => return crate::rest::read_unavailable("stored secret", &e),
    };
    let Ok(require_gpu_evidence) =
        gpu_requirement_on_store(stored_gpu_requirement, req.require_gpu_evidence)
    else {
        return gpu_requirement_lowered();
    };
    // The tenant's ceiling of secrets (SEC-QUOTA-1), counted here before
    // the entry, without the tenant's lock: a secret stored again under its
    // name adds nothing. The lock is taken after the entry, below, so that
    // the tenant's other stores do not wait for it, each on a connection,
    // while audit-svc answers.
    if let Err(refusal) =
        crate::rest::quota::precheck(&mut *tx, tenant_id, crate::rest::quota::Adding::Secret(&name)).await
    {
        return *refusal;
    }

    // Written before the row, like every audited action since 2026-09-28:
    // without its entry the secret is not stored.
    if require_secret_entry(
        &state,
        identity.as_ref().map(|e| &e.0),
        tenant_id,
        AuditAction::SecretStored,
        stored_audit_details_gpu(&name, req.policy_id, req.is_share, require_gpu_evidence),
    )
    .await
    .is_err()
    {
        return crate::rest::audit_unavailable();
    }
    // The count again, under the tenant's lock, held from here to the
    // commit. Two stores of new names that cross the ceiling together are
    // both past the first count: the one refused here leaves an entry that
    // describes its request.
    if let Err(refusal) = crate::rest::quota::check(&mut tx, tenant_id, crate::rest::quota::Adding::Secret(&name)).await {
        return *refusal;
    }

    let result = match sqlx::query(STORE_SECRET_SQL)
        .bind(tenant_id)
        .bind(&name)
        .bind(req.policy_id)
        .bind(&ciphertext)
        .bind(req.is_share)
        .bind(req.require_gpu_evidence)
        .execute(&mut *tx)
        .await
    {
        Ok(done) if done.rows_affected() == 0 => Ok(done),
        Ok(done) => tx.commit().await.map(|()| done),
        Err(e) => Err(e),
    };

    match result {
        Err(e) => {
            tracing::error!(error = %e, "secrets: store failed");
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Could not store the secret",
            );
        }
        // The upsert's own guard (D16): a concurrent store raised the
        // requirement after the read above. The entry already stored
        // describes this request, as an entry written before its action does.
        Ok(done) if done.rows_affected() == 0 => return gpu_requirement_lowered(),
        Ok(_) => {}
    }

    // The name is recorded, never the value.
    tracing::info!(tenant_id = %tenant_id, name = %name, "Secret stored");
    (StatusCode::NO_CONTENT, ()).into_response()
}

/// The stored secret's GPU requirement, read before a store (D16).
const STORED_GPU_REQUIREMENT_SQL: &str =
    "SELECT require_gpu_evidence FROM released_secrets WHERE tenant_id = $1 AND name = $2";

/// The lock a store of one secret takes, in its transaction (Fable audit of
/// 2026-11-01): the stores of one `(tenant, name)` run one after another, so
/// the requirement read under it is the one the upsert meets, and a store
/// refused after its entry cannot happen. An advisory lock: a name not
/// stored yet has no row to lock.
const STORE_NAME_LOCK_SQL: &str =
    "SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text || '/' || $2, 7244))";

/// The store's upsert. `$6` is the request's `require_gpu_evidence`, NULL
/// when absent: a new row takes it or `false`; an existing row keeps its
/// value when it is NULL, and the `WHERE` of `DO UPDATE` leaves a row that
/// requires GPU evidence untouched when `$6` is `false` (D16), so that
/// `rows_affected` is 0 and the store is refused `409`. `occam` holds UPDATE
/// on `released_secrets`, which an upsert needs (the lesson of 2026-09-27;
/// `gpu_requirement_tests::the_secret_upsert_is_granted` reads the GRANT).
const STORE_SECRET_SQL: &str = "INSERT INTO released_secrets \
         (tenant_id, name, policy_id, ciphertext, is_share, require_gpu_evidence) \
     VALUES ($1, $2, $3, $4, $5, COALESCE($6::boolean, FALSE)) \
     ON CONFLICT (tenant_id, name) DO UPDATE \
     SET ciphertext = EXCLUDED.ciphertext, policy_id = EXCLUDED.policy_id, \
         is_share = EXCLUDED.is_share, \
         require_gpu_evidence = COALESCE($6::boolean, released_secrets.require_gpu_evidence), \
         updated_at = NOW() \
     WHERE $6::boolean IS NOT FALSE OR NOT released_secrets.require_gpu_evidence";

/// The refusal of a whole store without the acknowledgement (WHOLE-ACK).
const WHOLE_STORE_UNACKNOWLEDGED: &str = "A secret stored whole (is_share false) is sealed under \
     your tenant's OKMS key, which this control plane's operator can open without any \
     attestation: the enclave protects the verdict, not this secret. Store a 2-of-2 share \
     instead (split it on your own machine with occam-secret split or occam.secret_split, \
     store the share oCCAM keeps with is_share true, and serve the other from your own \
     releaser), or send acknowledge_operator_access true to accept that the operator can \
     read it.";

/// The refusal of the acknowledgement on a share (WHOLE-ACK).
const SHARE_STORE_ACKNOWLEDGED: &str = "acknowledge_operator_access is for a secret stored \
     whole only: a share (is_share true) is nothing to the operator without the share you \
     keep. Leave the field out.";

/// Why a store is refused for its acknowledgement of operator access, or
/// `None` (WHOLE-ACK, 2026-10-30, the user's decision): a whole secret
/// (`is_share` false) only with `acknowledge_operator_access`, the
/// acknowledgement only on a whole secret. The same symmetry as the SDK's
/// `occam.image.key_mode_refusal`, which refuses `--key-mode whole` without
/// `--acknowledge-operator-access` before a build; this one is the service's,
/// so that no client can store a whole secret without saying it accepts what
/// that means. The one rule: `released_secrets` has no other writer than
/// [`store_secret`]. A policy's `require_split_secret` still refuses a whole
/// secret, acknowledged or not.
const fn whole_store_refusal(is_share: bool, acknowledged: bool) -> Option<&'static str> {
    match (is_share, acknowledged) {
        (false, false) => Some(WHOLE_STORE_UNACKNOWLEDGED),
        (true, true) => Some(SHARE_STORE_ACKNOWLEDGED),
        (false, true) | (true, false) => None,
    }
}

/// The longest secret name a store admits (S-SECNAME). The longest name
/// oCCAM's own tools write is a pod's secret, `<12 hex>-pod-<NAME>` with
/// NAME of up to 128 characters (`occam_shared::k8s_pod_secret`): 145. An
/// application secret is `<12 hex>-NAME` (the builder's
/// `_APP_SECRET_PART`, 128 at most): 141.
pub const SECRET_NAME_MAX_LEN: usize = 192;

/// Whether `b` is in the alphabet of a secret name: `A-Z a-z 0-9 . _ -`.
const fn is_secret_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
}

/// The refusal of a store under a name that is not a secret name.
const SECRET_NAME_REFUSED: &str = "A secret's name is 1 to 192 characters of A-Z a-z 0-9 . _ -, \
     starting with a letter or a digit: it is written into the audit trail, whose entries \
     separate their fields with spaces. Names a store refuses are released and deleted as \
     before.";

/// Why a store is refused for its secret's name, or `None` (S-SECNAME,
/// 2026-11-10): 1 to [`SECRET_NAME_MAX_LEN`] bytes of `A-Z a-z 0-9 . _ -`,
/// the first a letter or a digit (so never `.` or `..`). The union of every
/// name oCCAM's tools write: an image's keys `<12 hex>-root`, `-data`,
/// `-data-next`, `-weights`, `-k8s-join`, `-k8s-net`, `-ci-api-keys`, an
/// application secret `<12 hex>-NAME` and a pod's `<12 hex>-pod-NAME`
/// (NAME the builder's and `k8s_pod_secret::is_secret_name`'s rule, the
/// same alphabet), and the names a person types in the dashboard. Asked at
/// store time only: a row stored under another name before this rule is
/// still released and deleted, its name written into an entry by
/// [`audit_name`].
fn secret_name_refusal(name: &str) -> Option<&'static str> {
    let bytes = name.as_bytes();
    let admitted = !bytes.is_empty()
        && bytes.len() <= SECRET_NAME_MAX_LEN
        && bytes[0].is_ascii_alphanumeric()
        && bytes.iter().all(|b| is_secret_name_byte(*b));
    if admitted {
        None
    } else {
        Some(SECRET_NAME_REFUSED)
    }
}

/// A secret's name as an audit entry writes it (S-SECNAME): unchanged when
/// every byte is of the name alphabet, so that every name a store admits
/// keeps its bytes (the frozen entries among them); otherwise each byte
/// outside it written `%XX` (upper-case hex, `%` itself included), so that a
/// name stored before the rule cannot write a field of its own into the
/// entry.
pub fn audit_name(name: &str) -> std::borrow::Cow<'_, str> {
    use std::fmt::Write as _;
    if name.bytes().all(is_secret_name_byte) {
        return std::borrow::Cow::Borrowed(name);
    }
    let mut out = String::with_capacity(name.len() * 3);
    for b in name.bytes() {
        if is_secret_name_byte(b) {
            out.push(char::from(b));
        } else {
            // Writing to a String cannot fail.
            let _ = write!(out, "%{b:02X}");
        }
    }
    std::borrow::Cow::Owned(out)
}

/// A store that would lower a secret's `require_gpu_evidence` (D16).
#[derive(Debug, PartialEq, Eq)]
struct GpuRequirementLowered;

/// The `require_gpu_evidence` a store leaves (D16, B300-10): `stored` is the
/// row's value (`None`: no such secret yet), `requested` the request's
/// (`None`: the field absent). Absent keeps what is stored, `false` for a new
/// secret; `true` raises it; `false` over a stored `true` is refused. The
/// rule the upsert ([`STORE_SECRET_SQL`]) applies again in its `WHERE`.
fn gpu_requirement_on_store(
    stored: Option<bool>,
    requested: Option<bool>,
) -> Result<bool, GpuRequirementLowered> {
    match (stored, requested) {
        (Some(true), Some(false)) => Err(GpuRequirementLowered),
        (_, Some(requested)) => Ok(requested),
        (stored, None) => Ok(stored.unwrap_or(false)),
    }
}

/// The answer to a store refused by D16.
fn gpu_requirement_lowered() -> axum::response::Response {
    error_response(
        StatusCode::CONFLICT,
        OccamErrorCode::ValidationFailed,
        "This secret requires GPU evidence (require_gpu_evidence): a store cannot lift the \
         requirement. Delete the secret and store it again to lift it; both are audited.",
    )
}

/// The entry of a secret stored or deleted, written before the action.
///
/// Names the caller from its identity, and the secret by name - never its
/// value.
async fn require_secret_entry(
    state: &AppState,
    identity: Option<&AuthIdentity>,
    tenant_id: Uuid,
    action: AuditAction,
    details: String,
) -> Result<(), occam_shared::audit_client::AuditUnavailable> {
    state
        .audit_client
        .require(AuditEntry {
            tenant_id,
            actor: crate::middleware::auth::audit_actor_type(identity),
            actor_id: identity.map_or_else(|| "unknown".to_owned(), |i| i.actor.audit_id()),
            action,
            enclave_id: None,
            details_plaintext: details.into_bytes(),
        })
        .await
}

/// `DELETE /api/v1/secrets/:name`.
async fn delete_secret(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Query(filter): Query<crate::rest::scope::TenantFilter>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    // `listing_scope` is the right helper for a *listing* and the wrong one
    // for a delete by name.
    //
    // For an administrator it answers `None`, which in a listing means "every
    // tenant" and is correct. Bound into `($1::uuid IS NULL OR tenant_id = $1)`
    // on a DELETE, the predicate disappears and the statement becomes
    // `DELETE FROM released_secrets WHERE name = $2` - every tenant's secret
    // of that name, from one click. This handler was narrow before and deleted
    // nothing an administrator could see; widening it went straight past the
    // correct answer to the opposite failure.
    //
    // The page made it invisible rather than obvious: the listing is
    // fleet-wide for an admin, `SecretSummary.tenant_id` is fetched and never
    // rendered, and the cards are keyed by name alone, so two tenants'
    // `db-master-key` rows are indistinguishable on screen.
    //
    // The invariant restored here: this statement is never executed with a
    // NULL tenant. Either the caller named one, or exactly one row matches and
    // that row's tenant is used, or it is refused as ambiguous.
    let scope = crate::rest::scope::listing_scope(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
        filter.tenant_id,
    );

    let owners: Vec<Uuid> = match sqlx::query_scalar(
        "SELECT tenant_id FROM released_secrets \
         WHERE name = $2 AND ($1::uuid IS NULL OR tenant_id = $1) \
         ORDER BY tenant_id",
    )
    .bind(scope)
    .bind(&name)
    .fetch_all(&state.db)
    .await
    {
        Ok(owners) => owners,
        // Never "No such secret" on a failed read (F-EMPTYLIST).
        Err(e) => return crate::rest::read_unavailable("secret's owner", &e),
    };

    let owner = match owners.as_slice() {
        [] => {
            return error_response(
                StatusCode::NOT_FOUND,
                OccamErrorCode::EnclaveNotFound,
                "No such secret",
            )
        }
        [single] => *single,
        many => {
            // Only reachable for an administrator who named no tenant. Picking
            // one would be a coin toss over another tenant's data; deleting
            // all of them is what this used to do.
            return error_response(
                StatusCode::CONFLICT,
                OccamErrorCode::ValidationFailed,
                &format!(
                    "{} tenants hold a secret named `{name}`. Name one with ?tenant_id= - \
                     deleting by name alone would remove all of them.",
                    many.len()
                ),
            );
        }
    };

    // Without its entry, nothing is deleted. A 404 can still follow it, when
    // the row went between the SELECT above and this DELETE.
    if require_secret_entry(
        &state,
        identity.as_ref().map(|e| &e.0),
        owner,
        AuditAction::SecretDeleted,
        format!("secret:{}", audit_name(&name)),
    )
    .await
    .is_err()
    {
        return crate::rest::audit_unavailable();
    }

    let result = sqlx::query("DELETE FROM released_secrets WHERE tenant_id = $1 AND name = $2")
        .bind(owner)
        .bind(&name)
        .execute(&state.db)
        .await;

    match result {
        Ok(done) if done.rows_affected() > 0 => (StatusCode::NO_CONTENT, ()).into_response(),
        Ok(_) => error_response(
            StatusCode::NOT_FOUND,
            OccamErrorCode::EnclaveNotFound,
            "No such secret",
        ),
        Err(e) => {
            tracing::error!(error = %e, "secrets: delete failed");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Could not delete the secret",
            )
        }
    }
}


/// Decide how a released secret is protected, and build the response.
///
/// Extracted from `release_secret` because it pushed that function past
/// clippy's 100 lines, and because the decision is worth reading on its own:
/// it is the difference between "we released a secret" and "we released a
/// secret only the enclave can read".
///
/// Returns `Err(Box<Response>)` for a refusal, already rendered. Boxed because
/// `axum::response::Response` is 128 bytes and `clippy::result_large_err`
/// refuses to let every success carry a failure's worth of stack - the same
/// shape `mrenclaves.rs` uses for `GuestParamsResult`. **Every failure
/// path here fails closed rather than degrading to the cleartext form.** A
/// transient database fault must not silently downgrade the guarantee, and an
/// enclave that registered a key must never receive a plaintext it did not
/// ask for.
async fn protect_for_enclave(
    state: &AppState,
    claims: &AttestationClaims,
    policy_id: Uuid,
    plaintext: &[u8],
    is_share: bool,
) -> Result<ReleaseResponse, Box<axum::response::Response>> {
    // The key is trustworthy because the enrolment quote committed to it:
    // `enrolment_binding` is SHA256(csr ‖ encryption_pubkey), so a key
    // substituted in transit makes the quote stop matching. Without that
    // binding this would only prove the secret reached whoever registered a
    // key, which is why the two landed together.
    // The X-Wing key and the tenant's v2 requirement with it (2026-10-24,
    // lot PQ-2), in the same statement: a release that read them apart could
    // judge one enclave's keys against another moment's requirement.
    let registered: Result<Option<RegisteredKeys>, _> = sqlx::query_as(REGISTERED_KEYS_SQL)
        .bind(claims.enclave_id)
        .bind(claims.tenant_id)
        .fetch_optional(&state.db)
        .await;

    let keys = match registered {
        Ok(Some(keys)) => keys,
        Ok(None) => {
            // The attestation named an enclave this tenant does not have.
            // Same undifferentiated 403 as every other refusal.
            tracing::warn!("secrets: release for an enclave outside the tenant");
            return Err(Box::new(error_response(
                StatusCode::FORBIDDEN,
                OccamErrorCode::CertExpiredOrRevoked,
                "Attestation does not authorise this secret",
            )));
        }
        Err(e) => {
            tracing::error!(error = %e, "secrets: encryption key lookup failed");
            return Err(Box::new(error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                OccamErrorCode::KmsUnavailable,
                "Could not determine how to protect the secret",
            )));
        }
    };

    // The key the result names - the one the attestation QUOTE committed to -
    // must be the key this release wraps to (known gap 08, closed
    // 2026-09-28). `attest` refuses a mismatch since the same day; this
    // catches a result issued before that, or by another guest. And since
    // 2026-10-28 (audit L-2) the release wraps to the keys the RESULT names
    // and to nothing the database alone holds: a writer of `enclaves` could
    // otherwise point the release at a key of its own for a result that
    // committed to none. Refused like every other condition: one
    // undifferentiated 403, the reason in the log.
    let v2_required = occam_shared::secret_wrap::v2_required(
        keys.require_secret_wrap_v2,
        Utc::now().timestamp(),
        occam_shared::secret_wrap::v2_cutover_unix(),
    );
    // PQ-4-KEM (2026-12-02): the tenant's v3 floor, its setting alone.
    let v3_required = occam_shared::secret_wrap::v3_required(keys.require_secret_wrap_v3);
    let committed = match release_wrap_keys(
        claims.enclave_encryption_key.as_deref(),
        claims.enclave_encryption_key_xwing.as_deref(),
        claims.enclave_encryption_key_mlkem1024p384.as_deref(),
        &keys,
        v2_required,
        v3_required,
    ) {
        Ok(committed) => committed,
        Err(refusal) => {
            tracing::warn!(
                enclave_id = %claims.enclave_id,
                reason = refusal.reason(),
                "secrets: nothing released"
            );
            return Err(Box::new(error_response(
                StatusCode::FORBIDDEN,
                OccamErrorCode::CertExpiredOrRevoked,
                "Attestation does not authorise this secret",
            )));
        }
    };

    build_release_response_keys(
        committed.p256.as_deref(),
        committed.xwing.as_deref(),
        committed.mlkem1024p384.as_deref(),
        claims.enclave_id,
        policy_id,
        plaintext,
        is_share,
    )
    .map_err(|()| {
        // The key was validated at enrolment, so a wrap failing here is a
        // surprise. Fail closed: an enclave that registered a key must never
        // receive a plaintext it did not ask for.
        tracing::error!("secrets: wrapping failed for a key accepted at enrolment");
        Box::new(error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            OccamErrorCode::KmsUnavailable,
            "Could not protect the secret",
        ))
    })
}

/// The enclave's registered keys and its tenant's v2 and v3 requirements,
/// read by the release in one statement (2026-10-24, lot PQ-2; the
/// MLKEM1024-P384 key and the v3 floor 2026-12-02, lot PQ-4-KEM).
#[derive(sqlx::FromRow)]
struct RegisteredKeys {
    encryption_pubkey: Option<Vec<u8>>,
    encryption_pubkey_xwing: Option<Vec<u8>>,
    encryption_pubkey_mlkem1024p384: Option<Vec<u8>>,
    require_secret_wrap_v2: bool,
    require_secret_wrap_v3: bool,
}

/// The release's read of the enclave's keys, scoped to the result's tenant:
/// no row for an enclave of another tenant.
const REGISTERED_KEYS_SQL: &str = "SELECT e.encryption_pubkey, e.encryption_pubkey_xwing, \
            e.encryption_pubkey_mlkem1024p384, t.require_secret_wrap_v2, t.require_secret_wrap_v3 \
     FROM enclaves e JOIN tenants t ON t.id = e.tenant_id \
     WHERE e.id = $1 AND e.tenant_id = $2";

/// Whether the key a result names (`enclave_encryption_key`, base64url of the
/// SEC1 point, when the quote committed to one) is the enclave's registered
/// key. A value that does not decode names no key anybody registered and is
/// refused. The rule itself is `attest::committed_key_agrees`, shared with
/// the attestation, so the two ends cannot drift apart.
fn result_key_is_registered(named_b64: Option<&str>, registered: Option<&[u8]>) -> bool {
    match named_b64.map(occam_shared::crypto::base64url_decode) {
        None => super::attest::committed_key_agrees(None, registered),
        Some(Ok(named)) => super::attest::committed_key_agrees(Some(named.as_slice()), registered),
        Some(Err(_)) => false,
    }
}

/// The keys a release wraps to: those the result names, each equal to the
/// enclave's registered key (audit of 2026-10-28, L-2).
#[derive(Debug, PartialEq, Eq)]
struct CommittedKeys {
    /// The P-256 key, when the result names one.
    p256: Option<Vec<u8>>,
    /// The X-Wing key, when the result names one.
    xwing: Option<Vec<u8>>,
    /// The MLKEM1024-P384 key, when the result names one (2026-12-02).
    mlkem1024p384: Option<Vec<u8>>,
}

/// Why [`release_wrap_keys`] gives no key to wrap to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WrapRefusal {
    /// A key the result names is not the enclave's registered one, or does
    /// not decode.
    NotRegistered,
    /// The result names no key: nothing it committed to can receive a
    /// secret, and a key the database alone holds is never used.
    NoneCommitted,
    /// The result names a P-256 key only, and secret_wrap v2 is required.
    V2Required,
    /// The enclave registered an X-Wing key and the result names none: a
    /// v1 wrap would be a downgrade (Fable audit of 2026-11-01).
    XWingOmitted,
    /// The result names no MLKEM1024-P384 key, and secret_wrap v3 is
    /// required (2026-12-02, lot PQ-4-KEM).
    V3Required,
    /// The enclave registered an MLKEM1024-P384 key and the result names
    /// none: a v2 or v1 wrap would be a downgrade (2026-12-02).
    MlKem1024P384Omitted,
}

impl WrapRefusal {
    const fn reason(self) -> &'static str {
        match self {
            Self::NotRegistered => "a key the result names is not the enclave's registered key",
            Self::NoneCommitted => "the result commits to no encryption key",
            Self::V2Required => "secret_wrap v2 is required and the result names no X-Wing key",
            Self::XWingOmitted => "the enclave registered an X-Wing key and the result names none",
            Self::V3Required => "secret_wrap v3 is required and the result names no MLKEM1024-P384 key",
            Self::MlKem1024P384Omitted => {
                "the enclave registered an MLKEM1024-P384 key and the result names none"
            }
        }
    }
}

/// The one choice of the keys a release wraps to (L-2): the result names an
/// X-Wing key, v2 to it; a P-256 key only, v1 to it unless v2 is required
/// (Q-PQ-4); none, refused. Every key named must be the registered one. The
/// version itself stays [`occam_shared::secret_wrap::wrap_for`]'s, handed
/// these keys and no others. Until that day the wrap was chosen on the
/// database's keys, so a result naming none was wrapped to whatever
/// `enclaves` held, and released in the clear when it held nothing.
///
/// Since 2026-12-02 (lot PQ-4-KEM) the MLKEM1024-P384 key the same way: v3
/// to it when the result names it, refused without it under the tenant's v3
/// floor, and refused when the enclave registered one the result leaves out.
fn release_wrap_keys(
    named_b64: Option<&str>,
    named_xwing_b64: Option<&str>,
    named_mlkem_b64: Option<&str>,
    registered: &RegisteredKeys,
    v2_required: bool,
    v3_required: bool,
) -> Result<CommittedKeys, WrapRefusal> {
    if !result_key_is_registered(named_b64, registered.encryption_pubkey.as_deref())
        || !result_key_is_registered(named_xwing_b64, registered.encryption_pubkey_xwing.as_deref())
        || !result_key_is_registered(named_mlkem_b64, registered.encryption_pubkey_mlkem1024p384.as_deref())
    {
        return Err(WrapRefusal::NotRegistered);
    }
    let decode = |named: Option<&str>| named.and_then(|b64| occam_shared::crypto::base64url_decode(b64).ok());
    let committed = CommittedKeys {
        p256: decode(named_b64),
        xwing: decode(named_xwing_b64),
        mlkem1024p384: decode(named_mlkem_b64),
    };
    if committed.p256.is_none() && committed.xwing.is_none() && committed.mlkem1024p384.is_none() {
        return Err(WrapRefusal::NoneCommitted);
    }
    // PQ-4-KEM: under the tenant's v3 floor nothing goes without an
    // MLKEM1024-P384 key, the one the result names.
    if v3_required
        && !occam_shared::secret_wrap::release_allowed(
            v2_required,
            v3_required,
            committed.xwing.as_deref(),
            committed.mlkem1024p384.as_deref(),
        )
    {
        return Err(WrapRefusal::V3Required);
    }
    // Q-PQ-4 (the user's decision of 2026-10-24): under the tenant's v2
    // requirement, or from the cutover, nothing goes without an X-Wing or an
    // MLKEM1024-P384 key, here the one the result names.
    if !occam_shared::secret_wrap::release_allowed(
        v2_required,
        v3_required,
        committed.xwing.as_deref(),
        committed.mlkem1024p384.as_deref(),
    ) {
        return Err(WrapRefusal::V2Required);
    }
    // An enclave that registered an MLKEM1024-P384 key is released to only
    // on a result that names it (2026-12-02), the attestation's rule.
    if named_mlkem_b64.is_none()
        && !super::attest::xwing_key_agrees(None, registered.encryption_pubkey_mlkem1024p384.as_deref())
    {
        return Err(WrapRefusal::MlKem1024P384Omitted);
    }
    // An enclave that registered an X-Wing key is released to only on a
    // result that names it (Fable audit of 2026-11-01), the rule the
    // attestation applies (`attest::xwing_key_agrees`).
    if named_xwing_b64.is_none()
        && !super::attest::xwing_key_agrees(None, registered.encryption_pubkey_xwing.as_deref())
    {
        return Err(WrapRefusal::XWingOmitted);
    }
    Ok(committed)
}

/// Which form the secret goes back in, given the enclave's registered key.
///
/// Separated from the lookup above so that it can be tested: the lookup needs
/// a database and this needs nothing, and it was the shape of the combined
/// function that left the wrapping path with no behavioural test at all.
///
/// `Err(())` means the key was present and unusable, which the caller renders
/// as a 503 rather than falling back to the cleartext form.
#[cfg(test)]
fn build_release_response(
    encryption_pubkey: Option<&[u8]>,
    enclave_id: Uuid,
    policy_id: Uuid,
    plaintext: &[u8],
    is_share: bool,
) -> Result<ReleaseResponse, ()> {
    build_release_response_keys(encryption_pubkey, None, None, enclave_id, policy_id, plaintext, is_share)
}

/// [`build_release_response`] with the enclave's X-Wing key beside the P-256
/// one (2026-10-24, lot PQ-2): the version is
/// [`occam_shared::secret_wrap::wrap_for`]'s, v2 whenever an X-Wing key is
/// registered, never v1 then; v3 whenever an MLKEM1024-P384 key is
/// (2026-12-02, lot PQ-4-KEM), never v2 or v1 then.
fn build_release_response_keys(
    encryption_pubkey: Option<&[u8]>,
    encryption_pubkey_xwing: Option<&[u8]>,
    encryption_pubkey_mlkem1024p384: Option<&[u8]>,
    enclave_id: Uuid,
    policy_id: Uuid,
    plaintext: &[u8],
    is_share: bool,
) -> Result<ReleaseResponse, ()> {
    let wrapped = occam_shared::secret_wrap::wrap_for(
        encryption_pubkey,
        encryption_pubkey_xwing,
        encryption_pubkey_mlkem1024p384,
        plaintext,
    )
    .map_err(|_| ())?;
    if wrapped.is_none() {
        // No key registered: the compatibility path, and loud about it.
        tracing::warn!(
            %enclave_id,
            "secrets: released in the clear - the enclave registered no encryption key"
        );
    }
    let value_b64 = wrapped
        .is_none()
        .then(|| occam_shared::crypto::base64url_encode(plaintext));
    Ok(ReleaseResponse {
        wrapped,
        value_b64,
        enclave_id,
        policy_id,
        is_share,
        receipt: None,
    })
}

/// A released secret's row and what its policy says of it, read in one
/// statement (a tuple until B300-10).
#[derive(sqlx::FromRow)]
struct ReleaseRow {
    policy_id: Uuid,
    ciphertext: Vec<u8>,
    is_share: bool,
    /// The policy's split requirement (condition 10).
    require_split_secret: bool,
    /// The policy's name and `retired_at` (condition 11, 2026-10-05).
    policy_name: String,
    retired_at: Option<chrono::DateTime<chrono::Utc>>,
    /// The secret's GPU requirement (condition 13, B300-10).
    require_gpu_evidence: bool,
    /// The fewest GPUs the deciding policy admits (condition 13): the policy
    /// joined is the secret's, which condition 6 holds equal to the result's.
    gpu_min_count: i16,
    /// When the policy's row last changed (condition 14, S-LOW1212): every
    /// UPDATE of `policies` moves it (`trg_policies_updated_at`).
    policy_updated_at: chrono::DateTime<chrono::Utc>,
}

/// The release's one read (conditions 5, 6, 10, 11, 13 and 14): the secret's row
/// and its policy's, an INNER JOIN on the secret's own tenant, so that a
/// secret whose policy is gone, or is another tenant's, releases nothing.
/// Read by column name into [`ReleaseRow`]; `pg_integration::the_release_reads_what_was_stored`
/// runs it against the reference schema, as a role holding only its grants.
const RELEASE_SECRET_SQL: &str = "SELECT s.policy_id, s.ciphertext, s.is_share, \
            p.require_split_secret, p.name AS policy_name, p.retired_at, \
            s.require_gpu_evidence, p.gpu_min_count, p.updated_at AS policy_updated_at \
     FROM released_secrets s \
     JOIN policies p ON p.id = s.policy_id AND p.tenant_id = s.tenant_id \
     WHERE s.tenant_id = $1 AND s.name = $2";

/// The secret `name` of `tenant` and what its policy says of it: `Ok(None)`
/// when there is none to release (a refusal), `Err` when the read failed,
/// which is an outage and never a refusal (a column missing from the
/// database among its causes).
async fn fetch_release_row(
    db: &sqlx::PgPool,
    tenant: Uuid,
    name: &str,
) -> Result<Option<ReleaseRow>, sqlx::Error> {
    sqlx::query_as(RELEASE_SECRET_SQL).bind(tenant).bind(name).fetch_optional(db).await
}

/// Condition 14 (S-LOW1212, X-f110d9990d): whether a result issued at `iat`
/// (seconds, the JWT's) predates the last change of its policy's row.
///
/// Compared at the second: `iat` has no finer resolution, so `updated_at` is
/// truncated to its second first, and a result issued in the same second as
/// the change is not refused (it may have been decided under the new row).
/// The two clocks are not one: `iat` is the decision-plane guest's,
/// `updated_at` the database's `NOW()`.
const fn issued_before_the_policy_changed(iat: i64, policy_updated_at: chrono::DateTime<chrono::Utc>) -> bool {
    iat < policy_updated_at.timestamp()
}

/// `POST /api/v1/secrets/:name/release` - release a secret against an
/// Attestation Result.
///
/// SECURITY: every refusal answers the same 403. Which of the conditions
/// (fifteen - see the module doc) failed is not the caller's business, and distinguishing them would let an
/// attacker probe policies, tenants and secret names one request at a time.
/// A fault is no refusal: a read of the secret's row that fails is a 503, as
/// the module doc says (the handler answered it 403 until B300-10's review).
// Over clippy's 100 lines since 2026-09-27: each guard added by the audit
// of that day is a refusal in sequence, and splitting them apart would
// hide the order they run in.
#[allow(clippy::too_many_lines)]
async fn release_secret(
    State(state): State<AppState>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Path(name): Path<String>,
    Json(req): Json<ReleaseRequest>,
) -> impl IntoResponse {
    let refused = || {
        error_response(
            StatusCode::FORBIDDEN,
            OccamErrorCode::CertExpiredOrRevoked,
            "Attestation does not authorise this secret",
        )
    };

    // 1-3. The token verifies, is live, and is addressed to us.
    let Some(claims) = verify_attestation(&state, &req.attestation_jwt).await else {
        return refused();
    };

    // 3b. The caller may present this result (`caller_may_present`).
    //
    // An agent may only present its OWN Attestation Result.
    //
    // This check exists only on the mTLS path and could not exist before it.
    // The other conditions stop at the tenant: they establish that the
    // result is genuine, live, addressed here, unrevoked, and that the secret
    // belongs to the same tenant and names the policy the result passed. They
    // do not ask who is holding it. Between two enclaves of one tenant that is
    // a real difference - a result is served by `GET /attestations/:id/jwt`
    // and stored in cleartext, so the quieter enclave could obtain the noisier
    // one's secrets by presenting its result.
    //
    // When the caller is an agent we know exactly which enclave it is, from
    // the certificate the ingress verified, so the result must be that
    // enclave's. A human or Relying Party acting for the tenant legitimately
    // presents a result that is not their own, which is how this endpoint was
    // used before the agent could reach it - but only a result of ITS tenant
    // (2026-10-05). Until then nothing compared the caller's tenant with the
    // result's: the secret is looked up under the result's tenant, so a user
    // of tenant B holding a result of tenant A released A's secrets and
    // enumerated A's names.
    let caller = identity.as_ref().map(|e| &e.0);
    if !caller_may_present(caller, claims.tenant_id, claims.enclave_id) {
        tracing::warn!(
            caller = %caller.map_or_else(|| "none".to_owned(), |i| i.actor.audit_id()),
            presented_tenant = %claims.tenant_id,
            presented_enclave = %claims.enclave_id,
            name = %name,
            "secrets: the caller may not present this attestation"
        );
        return refused();
    }

    // 4. Not revoked.
    if let Some(refusal) = revocation_refusal(&state, claims.jti, refused).await {
        return refusal;
    }

    // 5-6. The secret exists for this tenant, and its policy is the one the
    // attestation passed. The policy's split requirement is read in the same
    // statement (condition 10): an INNER JOIN on the secret's own tenant, so
    // a secret whose policy is gone, or is another tenant's, releases nothing.
    // api-gw's role holds SELECT on both tables (the schema's migration). The secret's
    // GPU requirement and the policy's `gpu_min_count` (condition 13, B300-10)
    // come from the same statement (`RELEASE_SECRET_SQL`).
    //
    // A read that fails is a 503 (`read_unavailable`, F-EMPTYLIST), never the
    // uniform 403: an outage says nothing of the secret, its policy or the
    // result, and answered as a refusal it made every release of the
    // deployment look refused (B300-10 added two columns to this read, which
    // a database not migrated to them lacked).
    let ReleaseRow {
        policy_id,
        ciphertext,
        is_share,
        require_split_secret: require_split,
        policy_name,
        retired_at,
        require_gpu_evidence,
        gpu_min_count,
        policy_updated_at,
    } = match fetch_release_row(&state.db, claims.tenant_id, &name).await {
        Ok(Some(row)) => row,
        Ok(None) => return refused(),
        Err(e) => return crate::rest::read_unavailable("secret", &e),
    };
    // 5b. A retired policy releases nothing (2026-10-05), even to a result
    // issued under it before the retirement and not yet expired.
    if let Some(reason) = occam_shared::policy_retirement::refusal(&policy_name, retired_at) {
        tracing::warn!(tenant_id = %claims.tenant_id, name = %name, %reason, "secrets: release refused");
        return refused();
    }
    if policy_id != claims.policy_id || claims.policy_result != "pass" {
        tracing::warn!(
            tenant_id = %claims.tenant_id,
            name = %name,
            "secrets: attestation passed a different policy, or did not pass"
        );
        return refused();
    }
    // 14. A result issued before its policy's row last changed releases
    // nothing (S-LOW1212, X-f110d9990d, the core security audit of
    // 2026-12-12): until then a tenant that does not sign its policies
    // tightened one (a measurement removed, `tcb_policy` raised) and every
    // result issued under the old rules kept releasing its secrets until it
    // expired; a signed tenant's edit was already caught by 12.
    if issued_before_the_policy_changed(claims.iat, policy_updated_at) {
        tracing::warn!(
            tenant_id = %claims.tenant_id,
            name = %name,
            iat = claims.iat,
            policy_updated_at = %policy_updated_at,
            "secrets: the result was issued before its policy last changed"
        );
        return refused();
    }

    // 10. A policy that requires a split secret releases only a share. The
    // store refuses a whole secret under such a policy, but a policy hardened
    // afterwards (`PUT` with `require_split_secret: true`) left every whole
    // secret already stored under it releasable until 2026-10-05: the
    // requirement held at storage only.
    if !release_kind_allowed(require_split, is_share) {
        tracing::warn!(
            tenant_id = %claims.tenant_id,
            name = %name,
            "secrets: the policy requires a split secret and this one is stored whole"
        );
        return refused();
    }

    if !signed_policy_allows(&state, &claims, policy_id, &name).await {
        return refused();
    }

    let region = match state.tenant_regions.of(claims.tenant_id).await {
        Ok(Some(region)) => region,
        Ok(None) => {
            tracing::error!(tenant_id = %claims.tenant_id, "secrets: unknown tenant, cannot open");
            return refused();
        }
        // A failed read is a 503, never the release's refusal (F-EMPTYLIST).
        Err(e) => return crate::rest::read_unavailable("tenant", &e),
    };

    // 12. The signed policy the result names is still the one in force.
    let signed_now = match signed_policy_refusal(&state, &claims, &region, &name, refused).await {
        Ok(policy) => policy,
        Err(refusal) => return *refusal,
    };
    // 10 and 13 again under that signed policy (S-EVALROW2, 2026-12-12): its
    // `require_split_secret` and its GPU minimum as the tenant signed them,
    // from the policy whose digest 12 matched, not from the release row's
    // JOIN, a statement of its own the database can answer otherwise. In
    // addition to the row's checks, never in place of them.
    if let Some(reason) = signed_now
        .as_ref()
        .and_then(|policy| signed_release_refusal(policy, is_share, require_gpu_evidence, &claims))
    {
        tracing::warn!(tenant_id = %claims.tenant_id, name = %name, %reason, "secrets: release refused");
        return refused();
    }
    // 13. A secret that requires GPU evidence is released only on a result
    // whose GPUs NRAS verified, as many as the deciding policy's minimum
    // (B300-10, AI-REL-01), as the release row reads it; under a signed
    // policy the signed minimum is held just above as well.
    if let Some(reason) = gpu_evidence_refusal(require_gpu_evidence, gpu_min_count, &claims) {
        tracing::warn!(tenant_id = %claims.tenant_id, name = %name, %reason, "secrets: release refused");
        return refused();
    }
    // Bound to this tenant and this name (S-DBAD); an unbound blob (the form
    // written before 2026-12-11, or one placed by a writer of the database)
    // is refused, and the release with it.
    let Ok(plaintext) = occam_shared::column_binding::open_for_tenant(
        &*state.kms,
        claims.tenant_id,
        &region,
        occam_shared::column_binding::RELEASED_SECRETS_CIPHERTEXT,
        &[
            occam_shared::column_binding::Field::Uuid(claims.tenant_id),
            occam_shared::column_binding::Field::Text(&name),
        ],
        &ciphertext,
    )
    .await
    else {
        tracing::error!("secrets: KMS decrypt failed");
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            OccamErrorCode::KmsUnavailable,
            "KMS unavailable",
        );
    };

    match protect_for_enclave(&state, &claims, policy_id, plaintext.as_bytes(), is_share).await {
        Ok(mut response) => {
            // The receipt, signed before the entry: a receipt that cannot be
            // signed (OKMS only; the TEE signer cannot fail) releases nothing
            // and records nothing. Signed by the key that signs results, under
            // its own `typ` (DEMO-RECEIPT).
            let receipt_claims =
                release_receipt_claims(&state.issuer, Utc::now().timestamp(), Uuid::new_v4(), &name, is_share, &claims);
            let receipt = match crate::jwt::emit_release_receipt(&state.result_signer, &receipt_claims).await {
                Ok(token) => token,
                Err(e) => {
                    tracing::error!(
                        error = %e,
                        tenant_id = %claims.tenant_id,
                        name = %name,
                        "secret NOT released: its receipt could not be signed"
                    );
                    return error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        OccamErrorCode::KmsUnavailable,
                        "the release receipt could not be signed",
                    );
                }
            };
            // Recorded after the wrap, which can still refuse, and before the
            // bytes leave: `response` holds the share or the secret, and it
            // is returned only once its `secret.released` entry is stored
            // (2026-09-28: an audit entry is mandatory). Until then a release
            // audit-svc did not store was logged and sent anyway. On a refusal
            // `response` is dropped here and the caller gets `OCCAM_ERR_016`;
            // nothing was released, so retrying is safe.
            //
            // It was an `attestation.completed` with no details before
            // 2026-09-27, written before the wrap: the trail could not say
            // which secret went to which enclave under which policy.
            let released_by = crate::middleware::auth::audit_actor(caller, claims.tenant_id);
            if state
                .audit_client
                .require(AuditEntry {
                    tenant_id: claims.tenant_id,
                    // Who asked (audit of 2026-10-28, L-3): an agent its
                    // enclave, an administrator or a client its `sub`. Until
                    // that day every entry named the enclave as its actor,
                    // an administrator's release included; the enclave the
                    // secret went to is `enclave_id`.
                    actor: released_by.kind,
                    actor_id: released_by.id,
                    action: AuditAction::SecretReleased,
                    enclave_id: Some(claims.enclave_id),
                    details_plaintext: release_audit_details_gpu(
                        &name,
                        policy_id,
                        claims.jti,
                        is_share,
                        &caller.map_or_else(|| "none".to_owned(), |i| i.actor.audit_id()),
                        release_gpu_count(&claims),
                    )
                    .into_bytes(),
                })
                .await
                .is_err()
            {
                tracing::error!(
                    tenant_id = %claims.tenant_id,
                    enclave_id = %claims.enclave_id,
                    name = %name,
                    "secret NOT released: its audit entry could not be stored"
                );
                return crate::rest::audit_unavailable();
            }
            // Stored after the entry, for the public demo feed: a failure is
            // logged and the release goes on, the receipt being in the answer.
            if let Err(e) = store_receipt(&state.db, &receipt_claims, state.result_signer.kid(), &receipt).await {
                tracing::error!(
                    error = %e,
                    result_jti = %claims.jti,
                    receipt_jti = %receipt_claims.jti,
                    "secrets: the release receipt could not be stored; released with it in the answer"
                );
            }
            response.receipt = Some(receipt);
            tracing::info!(
                tenant_id = %claims.tenant_id,
                enclave_id = %claims.enclave_id,
                name = %name,
                "Secret released"
            );
            (StatusCode::OK, Json(response)).into_response()
        }
        Err(response) => *response,
    }
}

/// The details of a `secret.released` entry: which secret, under which
/// policy, on which Attestation Result, whole or a share, and who asked -
/// the caller's own identity, the enclave id of an agent or the `sub` of a
/// user or client (since 2026-10-05; the entry's actor is that caller too
/// since 2026-10-28, L-3, and the enclave the secret went to its
/// `enclave_id`). Never its value.
fn release_audit_details(
    name: &str,
    policy_id: Uuid,
    jti: Uuid,
    is_share: bool,
    caller: &str,
) -> String {
    format!(
        "name:{} policy:{policy_id} jti:{jti} kind:{} by:{caller}",
        audit_name(name),
        if is_share { "share" } else { "whole" }
    )
}

/// The details of a `secret.stored` entry: which secret, under which policy,
/// whole or a share. Never its value. A function since 2026-10-12 (B300-02),
/// so that its text is tested; the `format!` the handler wrote inline until
/// then, unchanged.
fn stored_audit_details(name: &str, policy_id: Uuid, is_share: bool) -> String {
    format!("secret:{} policy_id:{policy_id} is_share:{is_share}", audit_name(name))
}

/// The details of a `secret.released` entry, with the GPUs of the result for
/// a release on GPU evidence (B300-10, AI-REL-06): `gpus` `None` (a result
/// without GPU claims) is [`release_audit_details`] unchanged, its bytes
/// frozen; `Some(n)` adds ` gpu_evidence:true gpus:<n>`, so that the trail
/// tells a key released on the CPU alone from one released on the CPU and
/// its GPUs.
fn release_audit_details_gpu(
    name: &str,
    policy_id: Uuid,
    jti: Uuid,
    is_share: bool,
    caller: &str,
    gpus: Option<usize>,
) -> String {
    let details = release_audit_details(name, policy_id, jti, is_share, caller);
    match gpus {
        None => details,
        Some(n) => format!("{details} gpu_evidence:true gpus:{n}"),
    }
}

/// How many GPUs a release on `claims` names in its `secret.released` entry
/// (B300-10, AI-REL-06): the count of the result's `gpu_claims`, `None` for a
/// result without any (a CPU result, a CPU-only composite one, an empty
/// list), whose entry keeps the frozen bytes of [`release_audit_details`].
fn release_gpu_count(claims: &AttestationClaims) -> Option<usize> {
    claims.gpu_claims.as_ref().filter(|g| !g.is_empty()).map(Vec::len)
}

/// What a release on `claims` signs in its receipt (DEMO-RECEIPT): the
/// enclave and tenant of the result, its `jti`, its TEE type and
/// `cpu_claims.measurement`, and its GPUs as the `secret.released` entry
/// counts them ([`release_gpu_count`]).
fn receipt_input<'a>(
    issuer: &'a str,
    iat: i64,
    jti: Uuid,
    name: &'a str,
    is_share: bool,
    claims: &'a AttestationClaims,
) -> occam_shared::release_receipt::Input<'a> {
    occam_shared::release_receipt::Input {
        issuer,
        iat,
        jti,
        tenant_id: claims.tenant_id,
        enclave_id: claims.enclave_id,
        result_jti: claims.jti,
        tee_type: claims.tee_type,
        measurement: &claims.cpu_claims.measurement,
        name,
        is_share,
        gpus: release_gpu_count(claims),
    }
}

/// The claims of the receipt a release on `claims` signs: the name and the
/// kind of what is released, at `iat`, under the receipt's own `jti`. The one
/// call the handler makes, so that a test holds its arguments to the
/// handler's own `name` and `is_share` (DEMO-RECEIPT).
fn release_receipt_claims(
    issuer: &str,
    iat: i64,
    jti: Uuid,
    name: &str,
    is_share: bool,
    claims: &AttestationClaims,
) -> occam_shared::release_receipt::Claims {
    occam_shared::release_receipt::claims(&receipt_input(issuer, iat, jti, name, is_share, claims))
}

/// The receipt's row. `release_receipts` is append-only by grant
/// (`SELECT, INSERT` for `occam`): no upsert, no update.
const INSERT_RECEIPT_SQL: &str = "INSERT INTO release_receipts \
     (id, tenant_id, enclave_id, result_jti, kid, issued_at, receipt) \
     VALUES ($1, $2, $3, $4, $5, $6, $7)";

/// Store a receipt for the demo feed, under the `kid` that signed it.
async fn store_receipt(
    db: &sqlx::PgPool,
    claims: &occam_shared::release_receipt::Claims,
    kid: &str,
    receipt: &str,
) -> Result<(), sqlx::Error> {
    let issued_at = chrono::DateTime::from_timestamp(claims.iat, 0).unwrap_or_else(Utc::now);
    sqlx::query(INSERT_RECEIPT_SQL)
        .bind(claims.jti)
        .bind(claims.tenant_id)
        .bind(claims.enclave_id)
        .bind(claims.result_jti)
        .bind(kid)
        .bind(issued_at)
        .bind(receipt)
        .execute(db)
        .await
        .map(|_| ())
}

/// Whether a JWS header is a release receipt's: such a token is never an
/// Attestation Result, though the same key signs both.
fn is_release_receipt(header: &serde_json::Value) -> bool {
    header.get("typ").and_then(serde_json::Value::as_str) == Some(occam_shared::release_receipt::TYP)
}

/// The details of a `secret.stored` entry, with the secret's GPU requirement
/// (B300-10): `false` is [`stored_audit_details`] unchanged, its bytes
/// frozen; `true` adds ` require_gpu_evidence:true`.
fn stored_audit_details_gpu(name: &str, policy_id: Uuid, is_share: bool, require_gpu_evidence: bool) -> String {
    let details = stored_audit_details(name, policy_id, is_share);
    if require_gpu_evidence {
        format!("{details} require_gpu_evidence:true")
    } else {
        details
    }
}

/// Why a secret that requires GPU evidence is not released on `claims`
/// (condition 13, B300-10, AI-REL-01), `None` when it may be: always for a
/// secret without the requirement. With it, the result must be of a
/// composite type, carry `gpu_claims`, and count at least
/// `max(1, gpu_min_count)` of them, `gpu_min_count` being the deciding
/// policy's (a value no `u16` holds refuses). A composite result carries GPU
/// claims only when NVIDIA's NRAS verified every GPU it sent (B300-09,
/// B300-13); a CPU-only composite result (AI-EVD-06) carries none. The
/// reason goes to the log only: the caller gets the uniform 403.
fn gpu_evidence_refusal(require: bool, gpu_min_count: i16, claims: &AttestationClaims) -> Option<&'static str> {
    if !require {
        return None;
    }
    if !occam_shared::gpu_evidence::COMPOSITES.contains(&claims.tee_type) {
        return Some("the secret requires GPU evidence and the result is not of a composite type");
    }
    // At least one GPU, whatever the minimum: none is refused here, so the
    // minimum below need not be raised to one.
    let gpus = claims.gpu_claims.as_ref().map_or(0, Vec::len);
    if gpus == 0 {
        return Some("the secret requires GPU evidence and the result carries no GPU claims");
    }
    let minimum = usize::from(u16::try_from(gpu_min_count).unwrap_or(u16::MAX));
    if gpus < minimum {
        return Some("the secret requires GPU evidence and the result carries fewer GPUs than the deciding policy's gpu_min_count");
    }
    None
}

/// Whether `caller` may present an Attestation Result issued for enclave
/// `result_enclave` of tenant `result_tenant` (condition 9).
///
/// - An agent: only its own enclave's result. Its enclave id comes from the
///   certificate the ingress verified.
/// - An administrator: any, as everywhere else in this API.
/// - Anyone else - a tenant's user, its `occam-automation` client, a Relying
///   Party's token: only a result of its own tenant.
/// - No identity: never. Both routes are behind `authenticate`, which always
///   inserts one; a handler reached without it is misconfigured, and that
///   must narrow, not widen (as `scope::listing_scope` does).
fn caller_may_present(
    caller: Option<&AuthIdentity>,
    result_tenant: Uuid,
    result_enclave: Uuid,
) -> bool {
    use crate::middleware::auth::ActorKind;
    caller.is_some_and(|id| match id.actor {
        ActorKind::Agent { enclave_id } => enclave_id == result_enclave,
        ActorKind::Human { .. } => id.is_admin || id.tenant_id == result_tenant,
    })
}

/// Whether a secret may be released under its policy's split requirement
/// (condition 10): a policy with `require_split_secret` releases only what
/// was stored as a share. The rule `store_secret` applies at storage, applied
/// again at release, so that hardening a policy covers the secrets already
/// stored under it.
const fn release_kind_allowed(require_split_secret: bool, is_share: bool) -> bool {
    !require_split_secret || is_share
}

/// `None` when the result is not revoked; otherwise the answer to give. An
/// unreadable list is a 503 and never a pass: unable to check is not the same
/// as not revoked.
async fn revocation_refusal(
    state: &AppState,
    jti: Uuid,
    refused: impl FnOnce() -> axum::response::Response,
) -> Option<axum::response::Response> {
    let revoked: Result<Option<(Uuid,)>, _> =
        sqlx::query_as("SELECT jti FROM revocation_list WHERE jti = $1")
            .bind(jti)
            .fetch_optional(&state.db)
            .await;
    match revoked {
        Ok(None) => None,
        Ok(Some(_)) => {
            tracing::warn!(jti = %jti, "secrets: refused a revoked attestation");
            Some(refused())
        }
        Err(e) => {
            tracing::error!(error = %e, "secrets: revocation list unreadable");
            Some(error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                OccamErrorCode::KmsUnavailable,
                "Revocation list unavailable",
            ))
        }
    }
}

/// Phase 3, piece A. A tenant that has registered a key has chosen to be
/// decided by the policies it signs, so a secret is released only under a
/// result that names a SIGNED policy - the one the secret is bound to. This
/// is the one rule the decision plane enforces without a Relying Party in
/// the loop, because a release does not go through one. A result issued
/// under the legacy rule, or before the key existed, carries no `policy`
/// claim and releases nothing for such a tenant.
async fn signed_policy_allows(
    state: &AppState,
    claims: &AttestationClaims,
    policy_id: Uuid,
    name: &str,
) -> bool {
    // The column OR a registered chain (audit H2, 2026-10-03): a column set
    // to NULL under a registered key must not make the tenant read unsigned.
    let tenant_has_key: bool = sqlx::query_scalar(
        "SELECT whitelist_pubkey IS NOT NULL \
             OR EXISTS (SELECT 1 FROM whitelist_keys k WHERE k.tenant_id = tenants.id) \
           FROM tenants WHERE id = $1",
    )
    .bind(claims.tenant_id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()
    .unwrap_or(true); // unreadable: assume the stricter rule
    if tenant_has_key && claims.policy.as_ref().is_none_or(|p| p.id != policy_id) {
        tracing::warn!(
            tenant_id = %claims.tenant_id,
            name = %name,
            "secrets: the tenant signs its policies and this result names no signed policy"
        );
        return false;
    }
    true
}

/// The highest policy-set epoch a release has seen per tenant, for the life
/// of this process (`occam_shared::policy_set::EpochFloor`, policy-engine's
/// rule): an epoch the table's owner rewrote back below it is a rollback.
///
/// Raised at start to the floors recorded in the database
/// ([`seed_release_epoch_floor`], 2026-10-06).
static RELEASE_EPOCH_FLOOR: std::sync::LazyLock<occam_shared::policy_set::EpochFloor> =
    std::sync::LazyLock::new(occam_shared::policy_set::EpochFloor::default);

/// Raise [`RELEASE_EPOCH_FLOOR`] to the floors recorded in the database,
/// once, before the first request (2026-10-06).
///
/// Through the one seeding (`occam_shared::policy_set_store::seed_epoch_floor`),
/// as policy-engine raises its own. Until then this floor started empty at
/// every start - every decision-plane guest at every `after-deploy`. Every
/// release also reads the recorded floor through `epoch_in_force`; this
/// keeps the one recorded at start even if the table is lowered afterwards.
/// Never fatal: a failure is logged.
pub async fn seed_release_epoch_floor(pool: &sqlx::PgPool) {
    match occam_shared::policy_set_store::seed_epoch_floor(pool, &RELEASE_EPOCH_FLOOR).await {
        Ok(tenants) => tracing::info!(
            tenants,
            "release policy-set epoch floor raised to the floors recorded in policy_set_epoch_floor"
        ),
        Err(e) => tracing::error!(
            error = %e,
            "release policy-set epoch floor not raised at start; every release still reads the recorded floor"
        ),
    }
}

/// Condition 12 (2026-10-05): a result that names a signed policy releases
/// only while that policy is still the one in force - the tenant's epoch in
/// force is the result's own, not below the floor recorded for the tenant
/// (`epoch_in_force` refuses it, 2026-10-06) nor below
/// [`RELEASE_EPOCH_FLOOR`], and the policy row as it is now encodes to the
/// result's digest
/// (`occam_shared::policy_set_store::claim_still_in_force`, the one reading
/// of that rule). And since 2026-12-13 (S-LOW1212, X-c56b894219) the claim's
/// `signer` is the thumbprint of the tenant's key in force now
/// (`claim_signed_by_key_in_force`): after a key rotation, a result issued
/// under the set the retired key signed releases nothing.
///
/// `Ok` lets the release go on, with the signed policy whose digest matched
/// (S-EVALROW2: the release then holds conditions 10 and 13 to it too,
/// [`signed_release_refusal`]); `Ok(None)` for a result naming no signed
/// policy, which [`signed_policy_allows`] has already refused for a tenant
/// with a key. A database or OKMS fault is a 503, as everywhere in this
/// handler; a row that cannot be read as the tenant signs it is the uniform
/// 403. Both are the `Err`, boxed as [`protect_for_enclave`]'s
/// (`clippy::result_large_err`).
///
/// It costs one `tenants` read, one read of the key chain (`signature_state`:
/// the tenant's column and its `whitelist_keys` links) and one `policies` row
/// with at most its two whitelists, whose openings `policy_set_store` caches for a minute; the
/// whole set is not re-verified here - policy-engine verified it when the
/// result was issued, and the epoch is what says nothing was re-signed since.
async fn signed_policy_refusal(
    state: &AppState,
    claims: &AttestationClaims,
    region: &str,
    name: &str,
    refused: impl FnOnce() -> axum::response::Response,
) -> Result<Option<occam_shared::policy_set::SignablePolicy>, Box<axum::response::Response>> {
    use occam_shared::policy_set_store::{
        claim_signed_by_key_in_force, claim_still_in_force, epoch_in_force, load_signable_policy, signature_state,
    };

    let Some(claim) = claims.policy.as_ref() else {
        return Ok(None);
    };
    let unavailable = || {
        error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            OccamErrorCode::KmsUnavailable,
            "Policy store unavailable",
        )
    };
    let epoch_now = match epoch_in_force(&state.db, claims.tenant_id).await {
        Ok(epoch) => epoch,
        Err(e) if e.is_transient() => {
            tracing::error!(error = %e, "secrets: the policy-set epoch could not be read; nothing released");
            return Err(Box::new(unavailable()));
        }
        Err(e) => {
            tracing::warn!(tenant_id = %claims.tenant_id, name = %name, error = %e, "secrets: release refused");
            return Err(Box::new(refused()));
        }
    };
    if let Err(e) = RELEASE_EPOCH_FLOOR.admit(claims.tenant_id, epoch_now) {
        tracing::warn!(tenant_id = %claims.tenant_id, name = %name, error = %e, "secrets: release refused");
        return Err(Box::new(refused()));
    }
    // 12b. The key that signed the set the result names is the tenant's key
    // in force now (S-LOW1212, X-c56b894219, the core security audit of
    // 2026-12-12): a rotation moves neither the epoch nor the rows, so a
    // result issued under the set the retired key signed released the
    // tenant's secrets until it expired. One read of the key chain, through
    // the reader every signed path uses (`signature_state`).
    let key_now = match signature_state(&state.db, claims.tenant_id).await {
        Ok(signature) => signature.public_key,
        Err(e) if e.is_transient() => {
            tracing::error!(error = %e, "secrets: the tenant's key could not be read; nothing released");
            return Err(Box::new(unavailable()));
        }
        Err(e) => {
            tracing::warn!(tenant_id = %claims.tenant_id, name = %name, error = %e, "secrets: release refused");
            return Err(Box::new(refused()));
        }
    };
    if !claim_signed_by_key_in_force(claim, key_now.as_deref()) {
        tracing::warn!(
            tenant_id = %claims.tenant_id,
            name = %name,
            "secrets: the result names a set signed by a key that is no longer the tenant's key in force"
        );
        return Err(Box::new(refused()));
    }
    let policy_now =
        match load_signable_policy(&state.db, &*state.kms, claims.tenant_id, region, claim.id).await {
            Ok(policy) => policy,
            Err(e) if e.is_transient() => {
                tracing::warn!(error = %e, "secrets: the signed policy could not be re-read; nothing released");
                return Err(Box::new(unavailable()));
            }
            Err(e) => {
                tracing::warn!(tenant_id = %claims.tenant_id, name = %name, error = %e, "secrets: release refused");
                return Err(Box::new(refused()));
            }
        };
    if claim_still_in_force(claim, epoch_now, policy_now.as_ref()) {
        return Ok(policy_now);
    }
    tracing::warn!(
        tenant_id = %claims.tenant_id,
        name = %name,
        claimed_epoch = claim.set_epoch,
        epoch_now,
        "secrets: the signed policy the result names is no longer the one in force"
    );
    Err(Box::new(refused()))
}

/// Conditions 10 and 13 under the signed policy whose digest condition 12
/// matched (S-EVALROW2, the core security audit of 2026-12-12): its
/// `require_split_secret` and its GPU part's `min_count` as the tenant
/// signed them. `None` lets the release go on.
///
/// The release row's JOIN reads the same two columns in a statement of its
/// own, which the digest check never held: a database that answers that
/// statement otherwise than the signed policy's re-read (a view keyed on the
/// statement, a row rewritten between the two) released a whole value of
/// its choosing under a policy the tenant signed split-only. This is held
/// in addition to the row's checks: in a database that answers truly both
/// read the same values, so this refuses nothing the row's checks let
/// through. A policy without a GPU part signs no minimum, read as 0
/// (the row's own minimum is still held by condition 13).
fn signed_release_refusal(
    policy: &occam_shared::policy_set::SignablePolicy,
    is_share: bool,
    require_gpu_evidence: bool,
    claims: &AttestationClaims,
) -> Option<&'static str> {
    if !release_kind_allowed(policy.require_split_secret, is_share) {
        return Some("the signed policy requires a split secret and this one is stored whole");
    }
    let signed_min = policy.gpu.as_ref().map_or(0, |gpu| gpu.min_count);
    gpu_evidence_refusal(require_gpu_evidence, i16::from(signed_min), claims)
}

// ═══════════════════════════════════════════════════════════════════════════
// Attestation Result verification
// ═══════════════════════════════════════════════════════════════════════════

/// Verify an Attestation Result and return its claims.
///
/// Checks the ES256 signature under the key that signed it - this control
/// plane's own ([`crate::result_signer`]), or in `tee` mode another live
/// decision-plane guest's, by the result's `kid` - the expiry, and the
/// audience. Returns `None` on any failure - the caller turns
/// that into a single, undifferentiated refusal.
async fn verify_attestation(state: &AppState, jwt: &str) -> Option<AttestationClaims> {
    use p256::ecdsa::signature::Verifier as _;

    let mut parts = jwt.split('.');
    let (header_b64, payload_b64, sig_b64) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }

    let signing_input = format!("{header_b64}.{payload_b64}");
    let signature_raw = occam_shared::crypto::base64url_decode(sig_b64).ok()?;
    // JWS carries r‖s, 64 bytes for P-256.
    let signature = p256::ecdsa::Signature::from_slice(&signature_raw).ok()?;

    // The key the result names. Each decision-plane guest signs with its own,
    // and the Service sends this request to whichever guest it picks: a
    // result signed by another live guest is verified under THAT guest's key -
    // admitted on its evidence, never on its row (audit H1, 2026-10-03):
    // verifier-svc verifies the report to the AMD root, its measurement must
    // be this guest's own and its REPORT_DATA must commit to the key. An
    // `okms` control plane trusts its own key alone.
    let header: serde_json::Value =
        serde_json::from_slice(&occam_shared::crypto::base64url_decode(header_b64).ok()?).ok()?;
    // A receipt is signed by the same key and is not a result (DEMO-RECEIPT).
    if is_release_receipt(&header) {
        tracing::warn!("secrets: a release receipt presented as an Attestation Result");
        return None;
    }
    let kid = header.get("kid").and_then(serde_json::Value::as_str)?;
    let public_key = if kid == state.result_signer.kid() {
        state.result_signer.public_key_sec1().await.ok()?
    } else if let crate::result_signer::ResultSigner::Tee(tee) = state.result_signer.as_ref() {
        match tee
            .peer_key(&state.db, &state.http_client, &state.verifier_svc_url, kid)
            .await
        {
            Ok(key) => key,
            Err(reason) => {
                tracing::warn!(%kid, %reason, "secrets: result signed by a key not admitted on its evidence");
                return None;
            }
        }
    } else {
        tracing::warn!(%kid, "secrets: attestation signed by a key this control plane does not hold");
        return None;
    };
    let verifying_key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&public_key).ok()?;
    verifying_key
        .verify(signing_input.as_bytes(), &signature)
        .ok()?;

    let payload = occam_shared::crypto::base64url_decode(payload_b64).ok()?;
    let claims: AttestationClaims = serde_json::from_slice(&payload).ok()?;

    if claims.exp <= Utc::now().timestamp() {
        tracing::warn!(jti = %claims.jti, "secrets: attestation has expired");
        return None;
    }
    // An empty audience would mean "anybody", which is what `aud` exists to
    // prevent. A token not addressed to this control plane is not ours to act
    // on, even if it verifies.
    if !claims.aud.contains(&state.issuer) {
        tracing::warn!(jti = %claims.jti, "secrets: attestation is addressed elsewhere");
        return None;
    }
    // Issued by this control plane: a result is never released here on the
    // word of another issuer that happens to name this one in `aud`.
    if claims.iss != state.issuer {
        tracing::warn!(jti = %claims.jti, "secrets: attestation issued by another issuer");
        return None;
    }

    Some(claims)
}

/// Unused today, kept so the admin routes can be gated on a human identity
/// the same way the rest of the API is.
#[allow(dead_code)]
type AdminIdentity = AuthIdentity;

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use occam_shared::secret_wrap;
    use p256::elliptic_curve::sec1::ToSec1Point as _;
    use p256::SecretKey;

    /// An enclave's encryption keypair, fixed so the test needs no RNG.
    fn enclave_key() -> SecretKey {
        SecretKey::from_bytes(&[0x5cu8; 32].into()).expect("a valid P-256 scalar")
    }

    fn point(sk: &SecretKey) -> Vec<u8> {
        sk.public_key().to_sec1_point(false).as_bytes().to_vec()
    }

    const SECRET: &[u8] = b"the disk key nobody else may read";

    #[test]
    fn a_registered_key_gets_a_secret_only_that_enclave_can_read() {
        // The property the whole feature exists for, end to end through the
        // handler's own decision: what the API returns decrypts with the
        // enclave's private key, and with nothing else.
        let sk = enclave_key();
        let response = build_release_response(
            Some(&point(&sk)),
            Uuid::nil(),
            Uuid::nil(),
            SECRET,
            false,
        )
        .expect("wrapping a valid key succeeds");

        assert!(
            response.value_b64.is_none(),
            "a wrapped response must not also carry the cleartext"
        );
        let Some(secret_wrap::Wrapped::V1(wrapped)) = response.wrapped else {
            panic!("a P-256 key alone gets the v1 form");
        };
        assert_eq!(
            secret_wrap::unwrap(&sk, &wrapped).expect("the enclave can read it").as_slice(),
            SECRET
        );

        let someone_else = SecretKey::from_bytes(&[0x11u8; 32].into()).expect("valid scalar");
        assert!(
            secret_wrap::unwrap(&someone_else, &wrapped).is_err(),
            "another key must not read it"
        );
    }

    #[test]
    fn the_plaintext_is_not_in_the_wrapped_response() {
        // Asserted on the serialised body rather than the struct, because the
        // body is what leaves the process.
        let sk = enclave_key();
        let response =
            build_release_response(Some(&point(&sk)), Uuid::nil(), Uuid::nil(), SECRET, false)
                .expect("wraps");
        let body = serde_json::to_string(&response).expect("serialises");
        assert!(!body.contains("disk key"));
        assert!(!body.as_bytes().windows(SECRET.len()).any(|w| w == SECRET));
        assert!(!body.contains("value_b64"), "the field is skipped when absent");
    }

    #[test]
    fn no_registered_key_falls_back_to_the_cleartext_form() {
        // The compatibility path: every agent enrolled before 2026-09-08.
        // It has to keep working, and it has to be distinguishable - a caller
        // requiring the strong form checks for `wrapped` and refuses.
        for absent in [None, Some(&[][..])] {
            let response = build_release_response(absent, Uuid::nil(), Uuid::nil(), SECRET, false)
                .expect("the cleartext path does not fail");
            assert!(response.wrapped.is_none());
            let value = response.value_b64.expect("the cleartext form is present");
            assert_eq!(
                occam_shared::crypto::base64url_decode(&value).expect("base64url"),
                SECRET
            );
        }
    }

    #[test]
    fn an_unusable_key_fails_closed_rather_than_returning_the_cleartext() {
        // The failure that matters most. A key that cannot be wrapped to must
        // not silently downgrade the guarantee - the enclave asked for
        // wrapping and a plaintext it did not ask for is worse than an error.
        for junk in [vec![0u8; 65], vec![4u8; 10], vec![0xffu8; 65]] {
            let outcome = build_release_response(Some(&junk), Uuid::nil(), Uuid::nil(), SECRET, false);
            assert!(
                outcome.is_err(),
                "an unusable key must not produce a response at all"
            );
        }
    }

    #[test]
    fn two_releases_of_one_secret_are_not_byte_identical() {
        // A fresh ephemeral key per release. Without it, anyone watching the
        // responses learns that the same secret was released twice.
        let sk = enclave_key();
        let a = build_release_response(Some(&point(&sk)), Uuid::nil(), Uuid::nil(), SECRET, false)
            .expect("wraps");
        let b = build_release_response(Some(&point(&sk)), Uuid::nil(), Uuid::nil(), SECRET, false)
            .expect("wraps");
        let (Some(secret_wrap::Wrapped::V1(a)), Some(secret_wrap::Wrapped::V1(b))) = (a.wrapped, b.wrapped) else {
            panic!("two v1 forms");
        };
        assert_ne!(a.ct, b.ct);
        assert_ne!(a.epk, b.epk);
    }

    fn xwing() -> secret_wrap::XWingSecretKey {
        secret_wrap::XWingSecretKey::from_seed([0x2f; 32])
    }

    /// PQ-2 (2026-10-24): an enclave that registered an X-Wing key gets v2,
    /// which only that key opens, never v1 although it registered a P-256
    /// key too.
    #[test]
    fn an_x_wing_key_gets_v2_never_v1() {
        let (sk, x) = (enclave_key(), xwing());
        let response = build_release_response_keys(
            Some(&point(&sk)),
            Some(&x.public_key()),
            None,
            Uuid::nil(),
            Uuid::nil(),
            SECRET,
            false,
        )
        .expect("wraps");
        assert!(response.value_b64.is_none());
        let Some(secret_wrap::Wrapped::V2(wrapped)) = response.wrapped else {
            panic!("an X-Wing key gets the v2 form");
        };
        assert_eq!(secret_wrap::unwrap_v2(&x, &wrapped).expect("opens").as_slice(), SECRET);
        let body = serde_json::to_value(build_release_response_keys(
            Some(&point(&sk)),
            Some(&x.public_key()),
            None,
            Uuid::nil(),
            Uuid::nil(),
            SECRET,
            false,
        ).expect("wraps")).expect("serialises");
        assert_eq!(body["wrapped"]["v"], 2);
        assert!(body["wrapped"].get("epk").is_none(), "{body}");
    }

    /// PQ-4-KEM (2026-12-02): an enclave that registered an MLKEM1024-P384
    /// key gets v3, which only that key opens, never v2 or v1.
    #[test]
    fn an_mlkem1024_p384_key_gets_v3_never_v2() {
        let (sk, x) = (enclave_key(), xwing());
        let k = secret_wrap::MlKem1024P384SecretKey::from_seed([0x30; 32]);
        let response = build_release_response_keys(
            Some(&point(&sk)),
            Some(&x.public_key()),
            Some(&k.public_key()),
            Uuid::nil(),
            Uuid::nil(),
            SECRET,
            false,
        )
        .expect("wraps");
        assert!(response.value_b64.is_none());
        let Some(secret_wrap::Wrapped::V3(wrapped)) = response.wrapped.clone() else {
            panic!("an MLKEM1024-P384 key gets the v3 form");
        };
        assert_eq!(secret_wrap::unwrap_v3(&k, &wrapped).expect("opens").as_slice(), SECRET);
        let body = serde_json::to_value(response).expect("serialises");
        assert_eq!(body["wrapped"]["v"], 3);
        assert!(build_release_response_keys(
            Some(&point(&sk)),
            Some(&x.public_key()),
            Some(&[0xffu8; 1665]),
            Uuid::nil(),
            Uuid::nil(),
            SECRET,
            false
        )
        .is_err(), "an unusable MLKEM1024-P384 key fails closed");
    }

    /// PQ-2: a registered X-Wing key that does not parse fails closed: never
    /// v1, never the clear form.
    #[test]
    fn an_unusable_x_wing_key_fails_closed() {
        let sk = enclave_key();
        assert!(build_release_response_keys(
            Some(&point(&sk)),
            Some(&[0xffu8; 1216]),
            None,
            Uuid::nil(),
            Uuid::nil(),
            SECRET,
            false
        )
        .is_err());
    }

    /// PQ-2 and L-2: the release reads the keys and the tenant's v2
    /// requirement, has `release_wrap_keys` choose the keys the result names
    /// (the requirement held there), and wraps with those and no others.
    /// Read from its source: the read needs a database (its own pg test).
    #[test]
    fn the_release_holds_the_v2_requirement_before_it_wraps() {
        let source = include_str!("secrets.rs").replace("\r\n", "\n");
        let start = source.find("async fn protect_for_enclave(").expect("the function");
        let body = &source[start..start + source[start..].find("\n}\n").expect("its end")];
        let at = |needle: &str| body.find(needle).unwrap_or_else(|| panic!("not in protect_for_enclave: {needle}"));
        let read = at("sqlx::query_as(REGISTERED_KEYS_SQL)");
        let required = at("keys.require_secret_wrap_v2,");
        let chosen = at("let committed = match release_wrap_keys(");
        let wrap = at("build_release_response_keys(");
        assert!(read < required && required < chosen && chosen < wrap);
        let squashed = body.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(squashed.contains(
            "release_wrap_keys( claims.enclave_encryption_key.as_deref(), claims.enclave_encryption_key_xwing.as_deref(), claims.enclave_encryption_key_mlkem1024p384.as_deref(), &keys, v2_required, v3_required, )"
        ));
        assert!(squashed.contains(
            "build_release_response_keys( committed.p256.as_deref(), committed.xwing.as_deref(), committed.mlkem1024p384.as_deref(), claims.enclave_id,"
        ));
        assert!(squashed.contains(
            "let v3_required = occam_shared::secret_wrap::v3_required(keys.require_secret_wrap_v3);"
        ));
        assert!(!body.contains("keys.encryption_pubkey"), "the release reads a registered key outside release_wrap_keys");
    }
}

/// L-2 (audit of 2026-10-28): the release wraps to the keys the result
/// names, each the registered one, and to nothing the database alone holds.
#[cfg(test)]
mod release_wrap_key_tests {
    use super::{CommittedKeys, RegisteredKeys, WrapRefusal};

    const P256: [u8; 65] = [4; 65];
    const XWING: [u8; 1216] = [7; 1216];
    const MLKEM: [u8; 1665] = [9; 1665];

    fn registered(p256: bool, xwing: bool) -> RegisteredKeys {
        RegisteredKeys {
            encryption_pubkey: p256.then(|| P256.to_vec()),
            encryption_pubkey_xwing: xwing.then(|| XWING.to_vec()),
            encryption_pubkey_mlkem1024p384: None,
            require_secret_wrap_v2: false,
            require_secret_wrap_v3: false,
        }
    }

    fn with_mlkem(mut keys: RegisteredKeys) -> RegisteredKeys {
        keys.encryption_pubkey_mlkem1024p384 = Some(MLKEM.to_vec());
        keys
    }

    /// Two-key calls of before, the MLKEM1024-P384 key named nowhere and no
    /// v3 floor.
    fn release_wrap_keys(
        p: Option<&str>,
        x: Option<&str>,
        keys: &RegisteredKeys,
        v2: bool,
    ) -> Result<CommittedKeys, WrapRefusal> {
        super::release_wrap_keys(p, x, None, keys, v2, false)
    }

    /// PQ-4-KEM (2026-12-02): the MLKEM1024-P384 key named is wrapped to; a
    /// registered one left out, or none under the v3 floor, releases
    /// nothing; one that is not the registered key neither.
    #[test]
    fn the_mlkem1024_p384_key_is_held_as_the_x_wing_key_is() {
        let (p, x, k) = (b64(&P256), b64(&XWING), b64(&MLKEM));
        let all = with_mlkem(registered(true, true));
        assert_eq!(
            super::release_wrap_keys(Some(&p), Some(&x), Some(&k), &all, true, true),
            Ok(CommittedKeys {
                p256: Some(P256.to_vec()),
                xwing: Some(XWING.to_vec()),
                mlkem1024p384: Some(MLKEM.to_vec()),
            })
        );
        assert_eq!(
            super::release_wrap_keys(Some(&p), Some(&x), None, &all, false, false),
            Err(WrapRefusal::MlKem1024P384Omitted)
        );
        assert_eq!(
            super::release_wrap_keys(Some(&p), Some(&x), None, &registered(true, true), false, true),
            Err(WrapRefusal::V3Required)
        );
        assert_eq!(
            super::release_wrap_keys(Some(&p), Some(&x), Some(&b64(&[8; 1665])), &all, false, false),
            Err(WrapRefusal::NotRegistered)
        );
        assert_eq!(
            super::release_wrap_keys(Some(&p), Some(&x), Some(&k), &registered(true, true), false, false),
            Err(WrapRefusal::NotRegistered)
        );
        // The v2 floor is met by an MLKEM1024-P384 key alone.
        assert_eq!(
            super::release_wrap_keys(Some(&p), None, Some(&k), &with_mlkem(registered(true, false)), true, false),
            Ok(CommittedKeys { p256: Some(P256.to_vec()), xwing: None, mlkem1024p384: Some(MLKEM.to_vec()) })
        );
    }

    fn b64(bytes: &[u8]) -> String {
        occam_shared::crypto::base64url_encode(bytes)
    }

    #[test]
    fn the_keys_wrapped_to_are_those_the_result_names() {
        let (p, x) = (b64(&P256), b64(&XWING));
        // X-Wing named: v2 to it, the P-256 key beside it when named too.
        assert_eq!(
            release_wrap_keys(Some(&p), Some(&x), &registered(true, true), true),
            Ok(CommittedKeys { p256: Some(P256.to_vec()), xwing: Some(XWING.to_vec()), mlkem1024p384: None })
        );
        assert_eq!(
            release_wrap_keys(None, Some(&x), &registered(true, true), false),
            Ok(CommittedKeys { p256: None, xwing: Some(XWING.to_vec()), mlkem1024p384: None })
        );
        // P-256 only, and the enclave registered no X-Wing key: v1 to it.
        assert_eq!(
            release_wrap_keys(Some(&p), None, &registered(true, false), false),
            Ok(CommittedKeys { p256: Some(P256.to_vec()), xwing: None, mlkem1024p384: None })
        );
    }

    /// Fable audit of 2026-11-01: a result naming the P-256 key alone, for
    /// an enclave that registered an X-Wing key, releases nothing: v1 there
    /// would be a downgrade. It was released in v1 until then.
    #[test]
    fn a_registered_x_wing_key_left_out_releases_nothing() {
        let p = b64(&P256);
        assert_eq!(
            release_wrap_keys(Some(&p), None, &registered(true, true), false),
            Err(WrapRefusal::XWingOmitted)
        );
    }

    #[test]
    fn a_result_naming_no_key_or_only_p256_under_v2_releases_nothing() {
        let p = b64(&P256);
        for held in [registered(true, true), registered(true, false), registered(false, false)] {
            assert_eq!(release_wrap_keys(None, None, &held, false), Err(WrapRefusal::NoneCommitted));
        }
        assert_eq!(release_wrap_keys(Some(&p), None, &registered(true, true), true), Err(WrapRefusal::V2Required));
        assert_eq!(
            release_wrap_keys(Some(&b64(&[5; 65])), None, &registered(true, false), false),
            Err(WrapRefusal::NotRegistered)
        );
        assert_eq!(
            release_wrap_keys(None, Some(&b64(&XWING)), &registered(true, false), false),
            Err(WrapRefusal::NotRegistered)
        );
    }
}

/// L-3 (audit of 2026-10-28): the `secret.released` entry names who asked,
/// read from the caller's identity, and the enclave as its `enclave_id`.
/// Read from the source: the handler needs a database.
#[cfg(test)]
mod release_actor_tests {
    #[test]
    fn the_release_entry_names_the_caller_as_its_actor() {
        let source = include_str!("secrets.rs").replace("\r\n", "\n");
        let start = source.find("async fn release_secret(").expect("the handler");
        let body = &source[start..start + source[start..].find("\n}\n").expect("its end")];
        let at = |needle: &str| body.find(needle).unwrap_or_else(|| panic!("not in release_secret: {needle}"));
        let actor = at("let released_by = crate::middleware::auth::audit_actor(caller, claims.tenant_id);");
        let entry = at(".require(AuditEntry {");
        assert!(actor < entry);
        assert!(body.contains("actor: released_by.kind,"));
        assert!(body.contains("actor_id: released_by.id,"));
        assert!(body.contains("enclave_id: Some(claims.enclave_id),"));
        assert!(!body.contains("ActorType::Agent"), "an actor written as the enclave whoever asked");
        assert_eq!(body.matches("let caller = identity.as_ref().map(|e| &e.0);").count(), 1, "the caller bound once");
    }
}

#[cfg(test)]
mod committed_key_tests {
    use super::result_key_is_registered;

    /// A release wraps only to the key the result's quote committed to: a
    /// result naming another key, or a value that is no key, releases
    /// nothing. A result naming none passes this check; since 2026-10-28
    /// (L-2) `release_wrap_keys` refuses it.
    #[test]
    fn a_result_naming_another_key_releases_nothing() {
        let registered = [4u8; 65];
        let named = occam_shared::crypto::base64url_encode(&registered);
        let other = occam_shared::crypto::base64url_encode(&[5u8; 65]);
        assert!(result_key_is_registered(Some(&named), Some(&registered[..])));
        assert!(!result_key_is_registered(Some(&other), Some(&registered[..])));
        assert!(!result_key_is_registered(Some(&named), None));
        assert!(!result_key_is_registered(Some("not base64url!"), Some(&registered[..])));
        assert!(result_key_is_registered(None, Some(&registered[..])));
        assert!(result_key_is_registered(None, None));
    }
}

#[cfg(test)]
mod release_audit_tests {
    use super::release_audit_details;
    use uuid::Uuid;

    #[test]
    fn a_release_is_recorded_with_what_was_released() {
        let p = Uuid::from_u128(1);
        let j = Uuid::from_u128(2);
        let d = release_audit_details("disk-data", p, j, true, "f3b1c2d4-occam-automation");
        assert!(d.contains("name:disk-data"), "{d}");
        assert!(d.contains("by:f3b1c2d4-occam-automation"), "{d}");
        assert!(d.contains(&format!("policy:{p}")), "{d}");
        assert!(d.contains(&format!("jti:{j}")), "{d}");
        assert!(d.contains("kind:share"), "{d}");
    }
}

/// Conditions 9 and 10 (audit of 2026-10-03, fixed 2026-10-05).
#[cfg(test)]
mod caller_and_split_tests {
    use super::{caller_may_present, release_kind_allowed};
    use crate::middleware::auth::{ActorKind, AuthIdentity};
    use uuid::Uuid;

    fn human(tenant: Uuid, is_admin: bool) -> AuthIdentity {
        AuthIdentity {
            tenant_id: tenant,
            actor: ActorKind::Human { subject: "someone".to_owned(), client: false },
            is_admin,
        }
    }

    /// A user of tenant B presenting tenant A's result is refused, whatever
    /// the name: the secret is looked up under the result's tenant, so
    /// without this a user of B released A's secrets and enumerated A's
    /// names.
    #[test]
    fn a_user_of_another_tenant_may_not_present_a_result() {
        let (a, b, enclave) = (Uuid::from_u128(0xa), Uuid::from_u128(0xb), Uuid::from_u128(7));
        assert!(caller_may_present(Some(&human(a, false)), a, enclave), "its own tenant");
        assert!(
            !caller_may_present(Some(&human(b, false)), a, enclave),
            "a result of another tenant must be refused"
        );
        assert!(caller_may_present(Some(&human(b, true)), a, enclave), "an administrator");
        assert!(!caller_may_present(None, a, enclave), "no identity narrows");
    }

    /// The agent rule, unchanged: its own enclave's result only, whatever
    /// tenant the result names.
    #[test]
    fn an_agent_may_present_only_its_own_result() {
        let (tenant, own, other) = (Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3));
        let agent = AuthIdentity {
            tenant_id: tenant,
            actor: ActorKind::Agent { enclave_id: own },
            is_admin: false,
        };
        assert!(caller_may_present(Some(&agent), tenant, own));
        assert!(!caller_may_present(Some(&agent), tenant, other));
    }

    /// A policy hardened after a whole secret was stored under it releases
    /// that secret no more.
    #[test]
    fn a_whole_secret_under_a_split_policy_is_not_released() {
        assert!(!release_kind_allowed(true, false), "whole under a split policy");
        assert!(release_kind_allowed(true, true), "a share under a split policy");
        assert!(release_kind_allowed(false, false), "whole, no requirement");
        assert!(release_kind_allowed(false, true), "a share, no requirement");
    }
}

/// The details of the two secret entries, as they read on 2026-10-12, frozen
/// before the B300 work (B300-02): written from the `format!` that builds
/// each, seen green on 5913b93a (the stored entry's on the move of its
/// `format!` into `stored_audit_details` that day), never edited. An entry of a release that
/// needs more (a GPU verdict, AI-REL-06) gets it from a sister function, so
/// that these keep their bytes.
#[cfg(test)]
mod frozen_audit_details_tests {
    use super::release_audit_details;
    use uuid::Uuid;

    #[test]
    fn a_release_entry_is_exactly_these_fields() {
        let (p, j) = (Uuid::from_u128(1), Uuid::from_u128(2));
        assert_eq!(
            release_audit_details("disk-data", p, j, true, "f3b1c2d4-occam-automation"),
            "name:disk-data policy:00000000-0000-0000-0000-000000000001 jti:00000000-0000-0000-0000-000000000002 kind:share by:f3b1c2d4-occam-automation"
        );
        assert_eq!(
            release_audit_details("db-password", p, j, false, "0192f3a1-7c2e-7d40-9b1a-3c5d7e9f1a2b"),
            "name:db-password policy:00000000-0000-0000-0000-000000000001 jti:00000000-0000-0000-0000-000000000002 kind:whole by:0192f3a1-7c2e-7d40-9b1a-3c5d7e9f1a2b"
        );
    }

    #[test]
    fn a_stored_entry_is_exactly_these_fields() {
        assert_eq!(
            super::stored_audit_details("db-password", Uuid::from_u128(1), false),
            "secret:db-password policy_id:00000000-0000-0000-0000-000000000001 is_share:false"
        );
        assert_eq!(
            super::stored_audit_details("disk-data", Uuid::from_u128(1), true),
            "secret:disk-data policy_id:00000000-0000-0000-0000-000000000001 is_share:true"
        );
    }
}

/// Condition 13 and D16 (B300-10, AI-REL-01, AI-REL-06): a secret that
/// requires GPU evidence is released only on a composite result carrying
/// enough GPU claims, a store never lowers the requirement, and the two
/// entries name the GPU part through sister functions of the frozen ones.
#[cfg(test)]
mod gpu_requirement_tests {
    use super::{
        gpu_evidence_refusal, gpu_requirement_on_store, issued_before_the_policy_changed, release_audit_details,
        release_audit_details_gpu, release_gpu_count, signed_release_refusal, stored_audit_details, stored_audit_details_gpu, GpuRequirementLowered,
        SecretSummary, SECRET_PAGE, STORE_SECRET_SQL,
    };
    use occam_shared::types::{AttestationClaims, TeeType};
    use uuid::Uuid;

    const FIXTURE: &str = include_str!("../../../shared/tests/fixtures/composite_result_v3.json");
    const SCHEMA: &str = occam_shared::schema_fixture::SCHEMA;

    /// The composite result of the shared fixture (2 GPUs, indices 0 and 7),
    /// read as the release reads a result: `AttestationClaims` from its JSON.
    fn composite() -> AttestationClaims {
        let f: serde_json::Value = serde_json::from_str(FIXTURE).expect("the fixture is JSON");
        let payload = f["payload"].as_str().expect("the payload is a JSON text");
        serde_json::from_str(payload).expect("the fixture's payload reads as AttestationClaims")
    }

    fn with_gpus(n: usize) -> AttestationClaims {
        let mut c = composite();
        let one = c.gpu_claims.as_ref().expect("the fixture has GPUs")[0].clone();
        c.gpu_claims = Some(vec![one; n]);
        c
    }

    #[test]
    fn condition_13_refuses_a_result_without_gpu_claims() {
        let mut none = composite();
        none.gpu_claims = None;
        let mut empty = composite();
        empty.gpu_claims = Some(vec![]);
        for (label, c) in [("null", &none), ("empty", &empty)] {
            assert_eq!(
                gpu_evidence_refusal(true, 0, c),
                Some("the secret requires GPU evidence and the result carries no GPU claims"),
                "{label}"
            );
        }
        // A secret without the requirement is released as before, whatever
        // the result carries.
        for c in [&none, &empty, &composite()] {
            assert_eq!(gpu_evidence_refusal(false, 8, c), None);
        }
        let mut cpu = composite();
        cpu.tee_type = TeeType::SevSnp;
        cpu.gpu_claims = None;
        assert_eq!(gpu_evidence_refusal(false, 0, &cpu), None);
    }

    /// S-EVALROW2 (the core security audit of 2026-12-12): under a signed
    /// policy, conditions 10 and 13 hold to the policy whose digest
    /// condition 12 matched, whatever the release row's JOIN read: a whole
    /// secret under a policy signed split-only, and fewer GPUs than the
    /// signed minimum, are refused; a share, or a policy signed without the
    /// requirement, goes on. The release calls it after 12, in addition to
    /// the row's checks.
    ///
    /// To watch it fail: read `false` for `policy.require_split_secret`, or
    /// `0` for the signed minimum, in `signed_release_refusal`.
    #[test]
    fn s_evalrow2_the_signed_policy_holds_conditions_10_and_13() {
        use occam_shared::policy_set::{SignableGpu, SignablePolicy};
        let split = SignablePolicy { require_split_secret: true, ..SignablePolicy::default() };
        let cpu = {
            let mut c = composite();
            c.tee_type = TeeType::SevSnp;
            c.gpu_claims = None;
            c
        };
        assert_eq!(
            signed_release_refusal(&split, false, false, &cpu),
            Some("the signed policy requires a split secret and this one is stored whole"),
            "a whole secret under a policy signed split-only"
        );
        assert_eq!(signed_release_refusal(&split, true, false, &cpu), None, "a share under it");
        let whole = SignablePolicy::default();
        assert_eq!(signed_release_refusal(&whole, false, false, &cpu), None, "no requirement signed");

        let three = SignablePolicy {
            gpu: Some(SignableGpu { min_count: 3, ..SignableGpu::default() }),
            ..SignablePolicy::default()
        };
        assert_eq!(
            signed_release_refusal(&three, true, true, &with_gpus(2)),
            Some("the secret requires GPU evidence and the result carries fewer GPUs than the deciding policy's gpu_min_count"),
            "fewer GPUs than the signed minimum"
        );
        assert_eq!(signed_release_refusal(&three, true, true, &with_gpus(3)), None, "as many as signed");
        assert_eq!(signed_release_refusal(&three, true, false, &with_gpus(2)), None, "a secret without the requirement");
        assert_eq!(signed_release_refusal(&whole, true, true, &with_gpus(1)), None, "no GPU part signed: no minimum");
        let source = include_str!("secrets.rs").replace("\r\n", "\n");
        let release = &source[source.find("async fn release_secret(").expect("the handler")..];
        let twelve = release.find("match signed_policy_refusal(&state, &claims, &region, &name, refused).await {").expect("12");
        let signed = release.find("signed_release_refusal(policy, is_share, require_gpu_evidence, &claims)").expect("the signed rules");
        let opened = release.find("occam_shared::column_binding::open_for_tenant(").expect("the secret opened");
        assert!(twelve < signed && signed < opened, "after 12, before the secret is opened");
    }

    #[test]
    fn condition_13_counts_against_the_deciding_policys_minimum() {
        let two = with_gpus(2);
        assert!(gpu_evidence_refusal(true, 3, &two).is_some(), "2 GPUs under a minimum of 3");
        assert_eq!(gpu_evidence_refusal(true, 2, &two), None, "2 GPUs under a minimum of 2");
        assert_eq!(gpu_evidence_refusal(true, 0, &two), None, "no minimum: at least one");
        assert_eq!(gpu_evidence_refusal(true, 1, &with_gpus(1)), None);
        assert_eq!(gpu_evidence_refusal(true, 0, &with_gpus(1)), None);
        assert_eq!(
            gpu_evidence_refusal(true, 16, &with_gpus(15)),
            Some("the secret requires GPU evidence and the result carries fewer GPUs than the deciding policy's gpu_min_count")
        );
        assert_eq!(gpu_evidence_refusal(true, 16, &with_gpus(16)), None);
        assert!(gpu_evidence_refusal(true, -1, &with_gpus(16)).is_some(), "a minimum no u16 holds refuses");
    }

    #[test]
    fn condition_13_refuses_gpu_claims_under_a_cpu_type() {
        for cpu in [TeeType::SevSnp, TeeType::Tdx] {
            let mut c = composite();
            c.tee_type = cpu;
            assert_eq!(
                gpu_evidence_refusal(true, 0, &c),
                Some("the secret requires GPU evidence and the result is not of a composite type"),
                "{cpu}"
            );
        }
        let mut tdx = composite();
        tdx.tee_type = TeeType::TdxWithNvidiaGpu;
        assert_eq!(gpu_evidence_refusal(true, 2, &tdx), None, "the other composite");
    }

    /// The real wire shape: the fixture's payload, two GPUs at indices 0 and
    /// 7, profile v3.
    #[test]
    fn condition_13_on_the_composite_fixture() {
        let c = composite();
        assert!(c.eat_profile.ends_with("/eat/profile/v3"), "{}", c.eat_profile);
        assert_eq!(c.gpu_claims.as_ref().map(|g| g.iter().map(|x| x.index).collect::<Vec<_>>()), Some(vec![0, 7]));
        assert_eq!(gpu_evidence_refusal(true, 2, &c), None);
        assert!(gpu_evidence_refusal(true, 3, &c).is_some());
    }

    #[test]
    fn a_store_never_lowers_the_gpu_requirement() {
        assert_eq!(gpu_requirement_on_store(None, None), Ok(false), "a new secret, nothing said");
        assert_eq!(gpu_requirement_on_store(None, Some(true)), Ok(true));
        assert_eq!(gpu_requirement_on_store(None, Some(false)), Ok(false));
        assert_eq!(gpu_requirement_on_store(Some(true), None), Ok(true), "a re-store that says nothing keeps it");
        assert_eq!(gpu_requirement_on_store(Some(true), Some(false)), Err(GpuRequirementLowered));
        assert_eq!(gpu_requirement_on_store(Some(true), Some(true)), Ok(true));
        assert_eq!(gpu_requirement_on_store(Some(false), Some(true)), Ok(true), "raised");
        assert_eq!(gpu_requirement_on_store(Some(false), None), Ok(false));
        assert_eq!(gpu_requirement_on_store(Some(false), Some(false)), Ok(false));
    }

    #[test]
    fn the_entries_name_the_gpu_part() {
        let (p, j) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let frozen = release_audit_details("acme-weights", p, j, true, "caller");
        assert_eq!(release_audit_details_gpu("acme-weights", p, j, true, "caller", None), frozen);
        assert_eq!(
            release_audit_details_gpu("acme-weights", p, j, true, "caller", Some(2)),
            format!("{frozen} gpu_evidence:true gpus:2")
        );
        let stored = stored_audit_details("acme-weights", p, true);
        assert_eq!(stored_audit_details_gpu("acme-weights", p, true, false), stored);
        assert_eq!(
            stored_audit_details_gpu("acme-weights", p, true, true),
            format!("{stored} require_gpu_evidence:true")
        );
    }

    /// The count the release entry names (AI-REL-06): the fixture's two GPUs,
    /// and `None`, the frozen bytes, for a result without GPU claims, an
    /// empty list and a CPU result.
    #[test]
    fn the_release_entry_counts_the_results_gpus() {
        assert_eq!(release_gpu_count(&composite()), Some(2), "the composite fixture");
        assert_eq!(release_gpu_count(&with_gpus(16)), Some(16));
        let mut empty = composite();
        empty.gpu_claims = Some(vec![]);
        assert_eq!(release_gpu_count(&empty), None, "an empty list");
        let mut cpu_only = composite();
        cpu_only.gpu_claims = None;
        assert_eq!(release_gpu_count(&cpu_only), None, "a CPU-only composite result");
        let mut cpu = composite();
        cpu.tee_type = TeeType::SevSnp;
        cpu.gpu_claims = None;
        assert_eq!(release_gpu_count(&cpu), None, "a CPU result");
        let (p, j) = (Uuid::from_u128(1), Uuid::from_u128(2));
        assert_eq!(
            release_audit_details_gpu("acme-weights", p, j, true, "caller", release_gpu_count(&composite())),
            format!("{} gpu_evidence:true gpus:2", release_audit_details("acme-weights", p, j, true, "caller"))
        );
    }

    /// PostgreSQL needs UPDATE for an upsert (the lesson of 2026-09-27): the
    /// GRANT of `released_secrets` to api-gw's role holds it, and the schema
    /// declares the column the upsert writes.
    #[test]
    fn the_secret_upsert_is_granted() {
        assert!(STORE_SECRET_SQL.contains("ON CONFLICT (tenant_id, name) DO UPDATE"));
        let held = occam_shared::schema_fixture::granted(SCHEMA, "occam_api_gw", "released_secrets");
        for needed in ["SELECT", "INSERT", "UPDATE"] {
            assert!(held.contains(needed), "{needed} in {held:?}");
        }
        assert!(occam_shared::schema_fixture::create_table(SCHEMA, "released_secrets")
            .contains("\n    require_gpu_evidence boolean DEFAULT false NOT NULL,\n"));
    }

    /// The body of `fn name(` in this file's production code.
    fn body_of<'a>(source: &'a str, name: &str) -> &'a str {
        let at = source.find(name).unwrap_or_else(|| panic!("{name} not found"));
        let rest = &source[at..];
        rest.find("\n}").map_or(rest, |end| &rest[..end])
    }

    /// The release handler asks condition 13 after condition 12 (so that
    /// under a signed policy the minimum read is the one the result's digest
    /// covers) and before the secret is opened, with the secret's own
    /// requirement and the policy's minimum as `fetch_release_row` read them
    /// (that read runs against the reference schema in
    /// `pg_integration::the_release_reads_what_was_stored`): read from its
    /// source, since the handler needs a database no unit test has. Neither
    /// value is bound a second time between the read and the call, and a
    /// failed read is a 503, not the refusal.
    #[test]
    fn condition_13_is_asked_after_condition_12_and_before_the_secret_is_opened() {
        let source = include_str!("secrets.rs").replace("\r\n", "\n");
        let release = body_of(&source, "async fn release_secret(");
        let at = |needle: &str| release.find(needle).unwrap_or_else(|| panic!("not in release_secret: {needle}"));
        let read = at("match fetch_release_row(&state.db, claims.tenant_id, &name).await {");
        let twelve = at("signed_policy_refusal(&state, &claims, &region, &name, refused).await");
        let thirteen = at("gpu_evidence_refusal(require_gpu_evidence, gpu_min_count, &claims)");
        let opened = at("occam_shared::column_binding::open_for_tenant(");
        assert!(read < twelve && twelve < thirteen && thirteen < opened, "the order: {read} {twelve} {thirteen} {opened}");
        // The `secret.released` entry names the result's GPUs (AI-REL-06):
        // the count handed to the sister function is `release_gpu_count`'s,
        // after the secret is opened, never a constant.
        let entry = at("details_plaintext: release_audit_details_gpu(");
        assert!(opened < entry, "the entry after the secret is opened: {opened} {entry}");
        assert_eq!(release.matches("release_audit_details_gpu(").count(), 1, "one release entry");
        let call = &release[entry..entry + release[entry..].find(".into_bytes()").expect("the entry's bytes")];
        let args: Vec<&str> = call.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
        assert_eq!(args.last(), Some(&")"), "the call closes: {args:?}");
        assert_eq!(
            args.get(args.len().saturating_sub(2)),
            Some(&"release_gpu_count(&claims),"),
            "the GPU count is release_gpu_count's: {args:?}"
        );
        assert!(release.contains("Ok(None) => return refused(),"), "no row is the refusal");
        assert!(
            release.contains("Err(e) => return crate::rest::read_unavailable(\"secret\", &e),"),
            "a failed read is a 503"
        );
        // The handler's code, comments removed: each value is named twice,
        // where the read's row is taken apart and where condition 13 is asked;
        // require_gpu_evidence a third time, handed to the signed policy's own
        // check after condition 12 (S-EVALROW2).
        let code: String = release
            .lines()
            .map(|l| l.split("//").next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n");
        let named = |token: &str| {
            code.match_indices(token)
                .filter(|(i, _)| {
                    let before = code[..*i].chars().next_back();
                    let after = code[i + token.len()..].chars().next();
                    !before.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '.')
                        && !after.is_some_and(|c| c.is_alphanumeric() || c == '_')
                })
                .count()
        };
        assert_eq!(named("require_gpu_evidence"), 3, "require_gpu_evidence bound or read again in the handler");
        assert_eq!(named("gpu_min_count"), 2, "gpu_min_count bound or read again in the handler");
    }

    /// S-LOW1212 (X-f110d9990d): condition 14 is asked in the handler, on
    /// the result's `iat` and the `updated_at` the release row read, after
    /// the read and before the secret is opened. Read from the source; the
    /// comparison itself runs against a real row in
    /// `pg_integration::pg_integration_a_policy_edit_ends_the_results_issued_before_it`.
    ///
    /// To watch it fail: `tools/watch-new-tests-fail.py --only S-LOW1212:`.
    #[test]
    fn s_low1212_condition_14_is_asked_before_the_secret_is_opened() {
        let source = include_str!("secrets.rs").replace("\r\n", "\n");
        let release = body_of(&source, "async fn release_secret(");
        let at = |needle: &str| release.find(needle).unwrap_or_else(|| panic!("not in release_secret: {needle}"));
        let read = at("match fetch_release_row(&state.db, claims.tenant_id, &name).await {");
        let fourteen = at("if issued_before_the_policy_changed(claims.iat, policy_updated_at) {");
        let opened = at("occam_shared::column_binding::open_for_tenant(");
        assert!(read < fourteen && fourteen < opened, "the order: {read} {fourteen} {opened}");
        assert!(
            release[fourteen..].lines().take(9).any(|l| l.trim() == "return refused();"),
            "condition 14 refuses"
        );
    }

    /// S-LOW1212 (X-c56b894219): the release holds a signed claim's `signer`
    /// to the tenant's key in force, read through `signature_state`, after
    /// the epoch and before the policy row is re-read; a key that cannot be
    /// read is a 503, never a release. Read from the source; the check itself
    /// runs against a rotated chain in occam-shared's
    /// `pg_integration_a_rotated_key_ends_the_claims_its_predecessor_signed`.
    ///
    /// To watch it fail: `tools/watch-new-tests-fail.py --only S-LOW1212:`.
    #[test]
    fn s_low1212_a_signed_claim_is_held_to_the_key_in_force() {
        let source = include_str!("secrets.rs").replace("\r\n", "\n");
        let refusal = body_of(&source, "async fn signed_policy_refusal(");
        let at = |needle: &str| refusal.find(needle).unwrap_or_else(|| panic!("not in signed_policy_refusal: {needle}"));
        let epoch = at("RELEASE_EPOCH_FLOOR.admit(claims.tenant_id, epoch_now)");
        let key = at("let key_now = match signature_state(&state.db, claims.tenant_id).await {");
        let check = at("if !claim_signed_by_key_in_force(claim, key_now.as_deref()) {");
        let row = at("load_signable_policy(&state.db, &*state.kms, claims.tenant_id, region, claim.id)");
        assert!(epoch < key && key < check && check < row, "the order: {epoch} {key} {check} {row}");
        assert!(
            refusal[key..check].contains("Err(e) if e.is_transient() => {") && refusal[key..check].contains("unavailable()"),
            "a key that cannot be read is a 503"
        );
        assert!(
            refusal[check..row].contains("return Err(Box::new(refused()));"),
            "a claim of another key is refused"
        );
    }

    /// S-LOW1212 (X-f110d9990d): condition 14 at the second. A result issued
    /// in the second its policy changed, or later, is not refused; one issued
    /// a second before is.
    #[test]
    fn s_low1212_a_result_of_the_second_its_policy_changed_is_not_refused() {
        let changed = chrono::DateTime::from_timestamp(1_760_000_000, 999_000_000).expect("a time");
        assert!(!issued_before_the_policy_changed(1_760_000_000, changed), "the same second refused");
        assert!(!issued_before_the_policy_changed(1_760_000_001, changed));
        assert!(issued_before_the_policy_changed(1_759_999_999, changed), "a second before admitted");
    }

    /// The store reads the stored requirement and applies D16 before it
    /// seals the value or records its entry, and binds the request's own
    /// value (NULL when absent) into the upsert.
    #[test]
    fn the_store_applies_d16_before_it_seals_or_records() {
        let source = include_str!("secrets.rs").replace("\r\n", "\n");
        let store = body_of(&source, "async fn store_secret(");
        let at = |needle: &str| store.find(needle).unwrap_or_else(|| panic!("not in store_secret: {needle}"));
        let d16 = at("gpu_requirement_on_store(stored_gpu_requirement, req.require_gpu_evidence)");
        assert!(d16 < at("occam_shared::column_binding::seal_for_tenant(") && d16 < at("require_secret_entry("));
        // Fable audit of 2026-11-01: decided again under the name's lock,
        // in the transaction, before the entry.
        let lock = at("sqlx::query(STORE_NAME_LOCK_SQL).bind(tenant_id).bind(&name).execute(&mut *tx)");
        let again = lock
            + store[lock..]
                .find("gpu_requirement_on_store(stored_gpu_requirement, req.require_gpu_evidence)")
                .expect("D16 decided again under the lock");
        assert!(store[lock..again].contains(".fetch_optional(&mut *tx)"), "read again in the transaction");
        assert!(again < at("require_secret_entry("), "D16 decided again after the entry");
        assert!(super::STORE_NAME_LOCK_SQL.contains("pg_advisory_xact_lock(") && super::STORE_NAME_LOCK_SQL.contains("$2"));
        assert!(at("stored_audit_details_gpu(&name, req.policy_id, req.is_share, require_gpu_evidence)") > d16);
        assert!(at(".bind(req.require_gpu_evidence)") > at("sqlx::query(STORE_SECRET_SQL)"));
        assert!(store.contains("Ok(done) if done.rows_affected() == 0 => return gpu_requirement_lowered(),"));
    }

    #[test]
    fn the_listing_says_whether_gpu_evidence_is_required() {
        for flag in [false, true] {
            let summary = SecretSummary {
                tenant_id: Uuid::nil(),
                name: "acme-weights".to_owned(),
                policy_id: Uuid::nil(),
                created_at: chrono::DateTime::UNIX_EPOCH,
                updated_at: chrono::DateTime::UNIX_EPOCH,
                require_gpu_evidence: flag,
                is_share: !flag,
            };
            let json = serde_json::to_value(&summary).expect("serialises");
            assert_eq!(json["require_gpu_evidence"], serde_json::Value::Bool(flag));
            // ADMIN-CLEAN (2026-10-23): whether it is a share, false said too.
            assert_eq!(json["is_share"], serde_json::Value::Bool(!flag));
        }
    }

    /// The listing reads `is_share` from the row (ADMIN-CLEAN).
    #[test]
    fn the_listing_reads_whether_it_is_a_share() {
        let source = include_str!("secrets.rs").replace("\r\n", "\n");
        let list = body_of(&source, "async fn list_secrets(");
        assert!(SECRET_PAGE.contains("is_share FROM released_secrets"), "the SELECT reads is_share");
        assert!(list.contains("query_as(SECRET_PAGE)"), "the listing reads that SELECT");
        assert!(list.contains("is_share: r.is_share,"), "the summary carries the row's");
    }
}

/// The store's upsert against a real PostgreSQL (B300-10, D16).
/// The release receipt (DEMO-RECEIPT, 2026-10-17): what a release signs, in
/// which order, and that a receipt is never taken for a result.
#[cfg(test)]
mod receipt_tests {
    use super::{is_release_receipt, receipt_input, release_receipt_claims, ReleaseResponse, INSERT_RECEIPT_SQL};
    use occam_shared::release_receipt;
    use occam_shared::types::{AttestationClaims, TeeType};
    use uuid::Uuid;

    const COMPOSITE: &str = include_str!("../../../shared/tests/fixtures/composite_result_v3.json");
    const RECEIPTS: &str = include_str!("../../../shared/tests/fixtures/release_receipt.json");
    const SCHEMA: &str = occam_shared::schema_fixture::SCHEMA;

    /// The composite result of the shared fixture (two GPUs), as the release
    /// reads a result.
    fn composite() -> AttestationClaims {
        let f: serde_json::Value = serde_json::from_str(COMPOSITE).expect("the fixture is JSON");
        serde_json::from_str(f["payload"].as_str().expect("a payload")).expect("AttestationClaims")
    }

    /// The receipt names the result it was released on: its enclave, its
    /// tenant, its `jti`, its type, its `cpu_claims.measurement` and its GPUs,
    /// and a CPU result or one without GPU claims names none.
    #[test]
    fn the_receipt_names_the_result_it_was_released_on() {
        let c = composite();
        let jti = Uuid::from_u128(0xfeed);
        let input = receipt_input("https://cp.test.invalid/api", 7, jti, "f00dfeedcafe-weights", true, &c);
        assert_eq!(input.enclave_id, c.enclave_id);
        assert_eq!(input.tenant_id, c.tenant_id);
        assert_ne!(c.tenant_id, c.enclave_id, "the fixture tells the two apart");
        assert_eq!(input.result_jti, c.jti);
        assert_ne!(input.result_jti, jti, "the result's jti, not the receipt's");
        assert_eq!(input.jti, jti);
        assert_eq!(input.tee_type, TeeType::SevSnpWithNvidiaGpu);
        assert_eq!(input.measurement, c.cpu_claims.measurement);
        assert_eq!(input.measurement, "ab".repeat(48));
        assert_eq!(input.gpus, Some(2));
        assert_eq!((input.issuer, input.iat, input.name, input.is_share), ("https://cp.test.invalid/api", 7, "f00dfeedcafe-weights", true));
        let claims = release_receipt::claims(&input);
        assert_eq!(claims.result_jti, c.jti);
        assert_eq!(claims.gpus, Some(2));

        let mut none = composite();
        none.gpu_claims = None;
        assert_eq!(receipt_input("i", 0, jti, "n", false, &none).gpus, None);
        let mut empty = composite();
        empty.gpu_claims = Some(vec![]);
        assert_eq!(receipt_input("i", 0, jti, "n", false, &empty).gpus, None);
        let mut cpu = composite();
        cpu.tee_type = TeeType::SevSnp;
        cpu.gpu_claims = None;
        let cpu_input = receipt_input("i", 0, jti, "n", false, &cpu);
        assert_eq!((cpu_input.tee_type, cpu_input.gpus), (TeeType::SevSnp, None));
    }

    /// A receipt's header is a receipt's and a result's is not, and a
    /// receipt's payload does not read as `AttestationClaims`.
    #[test]
    fn a_release_receipt_is_not_an_attestation_result() {
        let f: serde_json::Value = serde_json::from_str(RECEIPTS).expect("the fixture is JSON");
        for v in f["accepted"].as_array().expect("accepted vectors") {
            let header: serde_json::Value = serde_json::from_str(v["header"].as_str().expect("a header")).expect("JSON");
            assert!(is_release_receipt(&header), "{header}");
            let payload = v["payload"].as_str().expect("a payload");
            assert!(serde_json::from_str::<AttestationClaims>(payload).is_err(), "{payload}");
        }
        let result: serde_json::Value = serde_json::from_str(r#"{"alg":"ES256","kid":"kid-1","typ":"JWT"}"#).expect("JSON");
        assert!(!is_release_receipt(&result));
        assert!(!is_release_receipt(&serde_json::json!({"alg": "ES256", "kid": "kid-1"})));
    }

    /// The body of `fn name(` in this file, up to its closing brace at column 0.
    fn body_of<'a>(source: &'a str, name: &str) -> &'a str {
        let at = source.find(name).unwrap_or_else(|| panic!("{name} not found"));
        let rest = &source[at..];
        rest.find("\n}").map_or(rest, |end| &rest[..end])
    }

    /// The handler signs the receipt before the audit entry, stores it after
    /// the entry, and only then puts it in the answer it returns; the
    /// verification of a presented result refuses a receipt before it reads
    /// the payload. Read from the source: the handler needs a database.
    #[test]
    fn the_receipt_is_signed_before_the_audit_entry_and_stored_after_it() {
        let source = include_str!("secrets.rs").replace("\r\n", "\n");
        let release = body_of(&source, "async fn release_secret(");
        let at = |needle: &str| release.find(needle).unwrap_or_else(|| panic!("not in release_secret: {needle}"));
        let signed = at("crate::jwt::emit_release_receipt(&state.result_signer, &receipt_claims)");
        let entry = at(".require(AuditEntry {");
        let stored = at("store_receipt(&state.db, &receipt_claims, state.result_signer.kid(), &receipt)");
        let answered = at("response.receipt = Some(receipt);");
        let returned = at("(StatusCode::OK, Json(response)).into_response()");
        assert!(signed < entry && entry < stored && stored < answered && answered < returned, "{signed} {entry} {stored} {answered} {returned}");
        assert_eq!(release.matches("store_receipt(").count(), 1, "one store");
        assert_eq!(release.matches("emit_release_receipt(").count(), 1, "one signature");
        let refused = at("\"the release receipt could not be signed\"");
        assert!(signed < refused && refused < entry, "a receipt not signed is answered before the entry");

        let verify = body_of(&source, "async fn verify_attestation(");
        let at = |needle: &str| verify.find(needle).unwrap_or_else(|| panic!("not in verify_attestation: {needle}"));
        let typ = at("if is_release_receipt(&header) {");
        assert!(typ < at("let claims: AttestationClaims = serde_json::from_slice(&payload).ok()?;"));
        assert!(typ < at("let kid = header.get(\"kid\")"));
    }

    /// The handler signs the name and the kind of what it releases, now:
    /// its one call of `release_receipt_claims` is handed the handler's own
    /// `name` (the path's), the `is_share` of the row it wraps with, the
    /// current time and a fresh `jti`, and neither name is bound again before
    /// it. Read from the source: the handler needs a database.
    #[test]
    fn the_handler_signs_its_own_name_kind_and_time() {
        let source = include_str!("secrets.rs").replace("\r\n", "\n");
        let release = body_of(&source, "async fn release_secret(");
        let call = "release_receipt_claims(&state.issuer, Utc::now().timestamp(), Uuid::new_v4(), &name, is_share, &claims)";
        assert_eq!(release.matches(call).count(), 1, "the receipt's claims are not built from the handler's own values");
        assert_eq!(release.matches("release_receipt_claims(").count(), 1, "one receipt per release");
        assert!(release.contains("    Path(name): Path<String>,\n"), "name is the path's");
        assert!(release.contains("protect_for_enclave(&state, &claims, policy_id, plaintext.as_bytes(), is_share)"), "the kind wrapped");
        for rebound in ["let name", "let is_share", "let mut name", "let mut is_share", "let claims =", "let mut claims"] {
            assert!(!release.contains(rebound), "rebound in release_secret: {rebound}");
        }
    }

    /// `release_receipt_claims` signs what it is handed: the issuer, the
    /// time, the receipt's `jti`, the name's commitment and the kind.
    #[test]
    fn the_receipt_claims_are_those_handed() {
        let c = composite();
        let jti = Uuid::from_u128(0xbeef);
        for (name, is_share, kind) in [("abc-root", true, release_receipt::Kind::Share), ("abc-data", false, release_receipt::Kind::Whole)] {
            let got = release_receipt_claims("https://cp.test.invalid/api", 1_760_000_000, jti, name, is_share, &c);
            assert_eq!(got.kind, kind, "{name}");
            assert_eq!(got.secret_name_sha256, release_receipt::name_commitment(name), "{name}");
            assert_eq!((got.iss.as_str(), got.iat, got.jti), ("https://cp.test.invalid/api", 1_760_000_000, jti), "{name}");
            assert_eq!(got.result_jti, c.jti, "{name}");
        }
    }

    /// The answer carries `receipt` when there is one and omits the key
    /// otherwise; `is_share` is written either way.
    #[test]
    fn the_response_carries_its_receipt() {
        let mut response = ReleaseResponse {
            wrapped: None,
            value_b64: Some("AA".to_owned()),
            enclave_id: Uuid::nil(),
            policy_id: Uuid::nil(),
            is_share: false,
            receipt: Some("h.p.s".to_owned()),
        };
        let with = serde_json::to_value(&response).expect("serialises");
        assert_eq!(with["receipt"], "h.p.s");
        assert_eq!(with["is_share"], false);
        response.receipt = None;
        let without = serde_json::to_value(&response).expect("serialises");
        assert!(without.get("receipt").is_none(), "{without}");
        assert_eq!(without["is_share"], false);
    }

    /// `release_receipts` is append-only: the one statement that writes it is
    /// an INSERT, and the schema grants `occam` SELECT and INSERT on it, no
    /// UPDATE, no DELETE.
    #[test]
    fn the_receipt_is_appended_never_updated() {
        use occam_shared::schema_fixture::{granted, grantees, set};
        assert!(INSERT_RECEIPT_SQL.starts_with("INSERT INTO release_receipts"), "{INSERT_RECEIPT_SQL}");
        assert!(!INSERT_RECEIPT_SQL.contains("ON CONFLICT"), "{INSERT_RECEIPT_SQL}");
        // S-DBROLES: api-gw's own role alone, SELECT and INSERT, no more.
        assert_eq!(grantees(SCHEMA, "release_receipts"), set(&["occam_api_gw"]));
        assert_eq!(granted(SCHEMA, "occam_api_gw", "release_receipts"), set(&["SELECT", "INSERT"]));
    }
}

#[cfg(test)]
mod pg_integration {
    use super::{fetch_release_row, issued_before_the_policy_changed, store_receipt, ReleaseRow, STORE_SECRET_SQL};
    use sqlx::postgres::PgPoolOptions;
    use uuid::Uuid;

    const SCHEMA: &str = occam_shared::schema_fixture::SCHEMA;

    /// The tables the release reads, whose grants to api-gw's role the role
    /// under test holds.
    const TABLES: [&str; 2] = ["policies", "released_secrets"];

    /// The GRANT statements that give `role` what api-gw's role holds on
    /// `tables` by the migration.
    fn grants(tables: &[&str], role: &str) -> Vec<String> {
        occam_shared::schema_fixture::grant_statements(SCHEMA, "occam_api_gw", tables, role)
    }

    async fn run(pool: &sqlx::PgPool, sql: &str) {
        sqlx::query(sqlx::AssertSqlSafe(sql)).execute(pool).await.unwrap_or_else(|e| panic!("{sql}: {e}"));
    }

    /// The v2 or v3 requirement's one-way trigger (`version` "v2" or "v3"),
    /// read out of the migration: the fixture's DDL is tables, constraints
    /// and indexes only.
    async fn wrap_trigger(admin: &sqlx::PgPool, schema: &str, version: &str) {
        let function = occam_shared::schema_fixture::function(schema, &format!("tenants_wrap_{version}_requirement_is_final"));
        let head = format!("CREATE TRIGGER trg_tenants_wrap_{version}_requirement_is_final ");
        let trigger = occam_shared::schema_fixture::statements(schema)
            .into_iter()
            .find(|s| s.starts_with(&head))
            .expect("the trigger is in the migration");
        for statement in [function, trigger] {
            sqlx::raw_sql(sqlx::AssertSqlSafe(statement)).execute(admin).await.expect("the trigger applies");
        }
    }

    /// The v3 floor (2026-12-02, lot PQ-4-KEM), as the role the release runs
    /// as: set, read back, final; and the table refuses an MLKEM1024-P384 key
    /// that is not 1665 bytes.
    async fn v3_floor_is_final(app: &sqlx::PgPool, tenant: Uuid, enclave: Uuid) -> Result<(), Box<dyn std::error::Error>> {
        sqlx::query("UPDATE tenants SET require_secret_wrap_v3 = true WHERE id = $1")
            .bind(tenant)
            .execute(app)
            .await?;
        let keys = sqlx::query_as::<_, super::RegisteredKeys>(super::REGISTERED_KEYS_SQL)
            .bind(enclave)
            .bind(tenant)
            .fetch_optional(app)
            .await?
            .ok_or("no row for the enclave")?;
        if !keys.require_secret_wrap_v3 {
            return Err("the v3 requirement read back as false".into());
        }
        if sqlx::query("UPDATE tenants SET require_secret_wrap_v3 = false WHERE id = $1")
            .bind(tenant)
            .execute(app)
            .await
            .is_ok()
        {
            return Err("the v3 requirement was turned off".into());
        }
        if sqlx::query("UPDATE enclaves SET encryption_pubkey_mlkem1024p384 = $1 WHERE id = $2")
            .bind(vec![0x01u8; 1216])
            .bind(enclave)
            .execute(app)
            .await
            .is_ok()
        {
            return Err("the table took an MLKEM1024-P384 key of 1216 bytes".into());
        }
        Ok(())
    }

    /// One connection whose `search_path` is the scratch schema, and whose
    /// role is `role` when one is given.
    async fn pool_in(url: &str, schema: &str, role: Option<&str>) -> sqlx::PgPool {
        let schema = schema.to_owned();
        let role = role.map(str::to_owned);
        PgPoolOptions::new()
            .max_connections(1)
            .after_connect(move |conn, _meta| {
                let schema = schema.clone();
                let role = role.clone();
                Box::pin(async move {
                    sqlx::query(sqlx::AssertSqlSafe(format!("SET search_path TO {schema}, public"))).execute(&mut *conn).await?;
                    if let Some(role) = role {
                        sqlx::query(sqlx::AssertSqlSafe(format!("SET ROLE {role}"))).execute(&mut *conn).await?;
                    }
                    Ok(())
                })
            })
            .connect(url)
            .await
            .expect("the database accepts a connection")
    }

    /// A policy row of `tenant`, with the columns the release reads set.
    async fn a_policy(admin: &sqlx::PgPool, tenant: Uuid, name: &str, split: bool, min_count: i16, retired: bool) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO policies (tenant_id, name, tee_types, mrenclave_whitelist_enc, mrsigner_whitelist_enc, \
             created_by, require_split_secret, gpu_min_count, retired_at) \
             VALUES ($1, $2, ARRAY['SEV_SNP_WITH_NVIDIA_GPU'], '\\x00', '\\x00', 'test', $3, $4, \
             CASE WHEN $5 THEN NOW() END) RETURNING id",
        )
        .bind(tenant)
        .bind(name)
        .bind(split)
        .bind(min_count)
        .bind(retired)
        .fetch_one(admin)
        .await
        .expect("the policies INSERT matches the policies table")
    }

    /// A secret row of `tenant` under `policy`, through the store's own upsert.
    async fn a_secret(admin: &sqlx::PgPool, tenant: Uuid, name: &str, policy: Uuid, share: bool, require: bool) {
        sqlx::query(STORE_SECRET_SQL)
            .bind(tenant)
            .bind(name)
            .bind(policy)
            .bind(name.as_bytes().to_vec())
            .bind(share)
            .bind(Some(require))
            .execute(admin)
            .await
            .expect("the store's upsert runs");
    }

    /// A database missing a column the read names, one column at a time: the
    /// release's read fails, it does not come back empty.
    async fn unconverged_reads_fail(admin: &sqlx::PgPool, app: &sqlx::PgPool, tenant: Uuid) -> Result<(), String> {
        run(admin, "ALTER TABLE released_secrets DROP COLUMN require_gpu_evidence").await;
        if fetch_release_row(app, tenant, "weights").await.is_ok() {
            return Err("a read without require_gpu_evidence did not fail".to_owned());
        }
        run(admin, "ALTER TABLE released_secrets ADD COLUMN require_gpu_evidence BOOLEAN NOT NULL DEFAULT FALSE").await;
        run(admin, "ALTER TABLE policies DROP COLUMN gpu_min_count").await;
        if fetch_release_row(app, tenant, "weights").await.is_ok() {
            return Err("a read without gpu_min_count did not fail".to_owned());
        }
        Ok(())
    }

    /// The release's read (`RELEASE_SECRET_SQL`, through `fetch_release_row`)
    /// against the migration's schema, as a role holding only api-gw's
    /// grants on the two tables: each column of [`ReleaseRow`] comes back as
    /// stored (two secrets whose values all differ, so that two columns
    /// swapped or one read as a constant show), no row for another tenant or
    /// for a secret under another tenant's policy, and a database missing a
    /// column (no `require_gpu_evidence`, then no `gpu_min_count`) is an
    /// error, which the handler answers 503, never `Ok(None)`, its 403.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL superuser: set OCCAM_TEST_DATABASE_URL"]
    async fn the_release_reads_what_was_stored() {
        let url = std::env::var("OCCAM_TEST_DATABASE_URL")
            .expect("OCCAM_TEST_DATABASE_URL: this test was asked for and has no database");
        let scratch = format!("occam_release_it_{}", Uuid::new_v4().simple());
        let bootstrap = PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connects");
        run(&bootstrap, &format!("CREATE SCHEMA {scratch}")).await;
        bootstrap.close().await;

        let admin = pool_in(&url, &scratch, None).await;
        let current: String =
            sqlx::query_scalar("SELECT current_schema()").fetch_one(&admin).await.expect("current_schema()");
        assert_eq!(current, scratch, "search_path did not take; refusing to apply DDL");
        for statement in occam_shared::schema_fixture::ddl(SCHEMA) {
            run(&admin, &statement).await;
        }
        run(&admin, &format!("CREATE ROLE {scratch} NOLOGIN")).await;
        run(&admin, &format!("GRANT USAGE ON SCHEMA {scratch} TO {scratch}")).await;
        for grant in grants(&TABLES, &scratch) {
            run(&admin, &grant).await;
        }
        let (tenant, other) = (Uuid::new_v4(), Uuid::new_v4());
        for t in [tenant, other] {
            run(&admin, &format!(
                "INSERT INTO tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref) \
                 VALUES ('{t}', 'release-{t}', 'eu-west-gra', 'E-{t}', 'P-{t}')"
            ))
            .await;
        }
        let gpu = a_policy(&admin, tenant, "image-gpu", true, 3, false).await;
        let cpu = a_policy(&admin, tenant, "image-cpu", false, 5, true).await;
        let foreign = a_policy(&admin, other, "image-gpu", true, 7, false).await;
        a_secret(&admin, tenant, "weights", gpu, true, true).await;
        a_secret(&admin, tenant, "root", cpu, false, false).await;
        a_secret(&admin, tenant, "elsewhere", foreign, true, true).await;

        let app = pool_in(&url, &scratch, Some(&scratch)).await;
        let outcome = async {
            let read = |t, n: &'static str| {
                let app = app.clone();
                async move { fetch_release_row(&app, t, n).await }
            };
            let weights = read(tenant, "weights").await?.ok_or("no row for the weights")?;
            let ReleaseRow {
                policy_id,
                ciphertext,
                is_share,
                require_split_secret,
                policy_name,
                retired_at,
                require_gpu_evidence,
                gpu_min_count,
                policy_updated_at,
            } = weights;
            if policy_updated_at.timestamp() <= 0 {
                return Err(format!("the policy's updated_at read back as {policy_updated_at}").into());
            }
            let got = (policy_id, ciphertext, is_share, require_split_secret, policy_name, retired_at.is_some());
            if got != (gpu, b"weights".to_vec(), true, true, "image-gpu".to_owned(), false) {
                return Err(format!("the weights read back as {got:?}").into());
            }
            if (require_gpu_evidence, gpu_min_count) != (true, 3) {
                return Err(format!("the weights' GPU part read back as {require_gpu_evidence}, {gpu_min_count}").into());
            }
            let root = read(tenant, "root").await?.ok_or("no row for the root")?;
            let got = (
                root.policy_id,
                root.is_share,
                root.require_split_secret,
                root.retired_at.is_some(),
                root.require_gpu_evidence,
                root.gpu_min_count,
            );
            if got != (cpu, false, false, true, false, 5) {
                return Err(format!("the root read back as {got:?}").into());
            }
            if read(other, "weights").await?.is_some() {
                return Err("another tenant read this tenant's secret".into());
            }
            if read(tenant, "elsewhere").await?.is_some() {
                return Err("a secret under another tenant's policy was read".into());
            }
            Ok::<(), Box<dyn std::error::Error>>(())
        }
        .await;
        let unconverged = unconverged_reads_fail(&admin, &app, tenant).await;
        app.close().await;
        run(&admin, &format!("DROP SCHEMA {scratch} CASCADE")).await;
        run(&admin, &format!("DROP OWNED BY {scratch}")).await;
        run(&admin, &format!("DROP ROLE {scratch}")).await;
        if let Err(e) = outcome {
            panic!("{e}");
        }
        if let Err(e) = unconverged {
            panic!("{e}");
        }
    }

    /// `update_updated_at()` and `trg_policies_updated_at`, read out of the
    /// migration: the fixture's DDL has no trigger, and every UPDATE of
    /// `policies` moves `updated_at` only through it.
    async fn policies_updated_at_trigger(admin: &sqlx::PgPool, schema: &str) {
        let function = occam_shared::schema_fixture::function(schema, "update_updated_at");
        let trigger = occam_shared::schema_fixture::statements(schema)
            .into_iter()
            .find(|s| s.starts_with("CREATE TRIGGER trg_policies_updated_at "))
            .expect("the trigger is in the migration");
        for statement in [function, trigger] {
            sqlx::raw_sql(sqlx::AssertSqlSafe(statement)).execute(admin).await.expect("the trigger applies");
        }
    }

    /// S-LOW1212 (X-f110d9990d of the core security audit of 2026-12-12),
    /// as a role holding only api-gw's grants: the release row carries the
    /// policy's `updated_at`; a result issued in the second the row was
    /// read is not refused by condition 14; the tenant's edit of the policy
    /// (an UPDATE that names no `updated_at`, which the migration's trigger
    /// moves) a second later makes that result refused, and a result issued
    /// in the second of the edit is not.
    ///
    /// To watch it fail: `tools/watch-new-tests-fail.py --only S-LOW1212:`.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL superuser: set OCCAM_TEST_DATABASE_URL"]
    async fn pg_integration_a_policy_edit_ends_the_results_issued_before_it() {
        let url = std::env::var("OCCAM_TEST_DATABASE_URL")
            .expect("OCCAM_TEST_DATABASE_URL: this test was asked for and has no database");
        let scratch = format!("occam_release_edit_{}", Uuid::new_v4().simple());
        let bootstrap = PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connects");
        run(&bootstrap, &format!("CREATE SCHEMA {scratch}")).await;
        bootstrap.close().await;

        let admin = pool_in(&url, &scratch, None).await;
        let current: String =
            sqlx::query_scalar("SELECT current_schema()").fetch_one(&admin).await.expect("current_schema()");
        assert_eq!(current, scratch, "search_path did not take; refusing to apply DDL");
        for statement in occam_shared::schema_fixture::ddl(SCHEMA) {
            run(&admin, &statement).await;
        }
        policies_updated_at_trigger(&admin, SCHEMA).await;
        run(&admin, &format!("CREATE ROLE {scratch} NOLOGIN")).await;
        run(&admin, &format!("GRANT USAGE ON SCHEMA {scratch} TO {scratch}")).await;
        for grant in grants(&TABLES, &scratch) {
            run(&admin, &grant).await;
        }
        let tenant = Uuid::new_v4();
        run(&admin, &format!(
            "INSERT INTO tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref) \
             VALUES ('{tenant}', 'release-{tenant}', 'eu-west-gra', 'E-{tenant}', 'P-{tenant}')"
        ))
        .await;
        let policy = a_policy(&admin, tenant, "image-cpu", false, 0, false).await;
        a_secret(&admin, tenant, "root", policy, false, false).await;

        let app = pool_in(&url, &scratch, Some(&scratch)).await;
        let outcome = async {
            let before = fetch_release_row(&app, tenant, "root").await?.ok_or("no row for the root")?.policy_updated_at;
            let issued = before.timestamp();
            if issued_before_the_policy_changed(issued, before) {
                return Err("a result of the second the row was read is refused".into());
            }
            // The edit a second later, as api-gw's role: the trigger moves
            // `updated_at`, the statement does not name it.
            tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
            sqlx::query("UPDATE policies SET require_split_secret = true WHERE id = $1")
                .bind(policy)
                .execute(&app)
                .await?;
            let after = fetch_release_row(&app, tenant, "root").await?.ok_or("no row after the edit")?.policy_updated_at;
            if after <= before {
                return Err(format!("the edit did not move updated_at: {before} then {after}").into());
            }
            if !issued_before_the_policy_changed(issued, after) {
                return Err(format!("a result issued at {issued} still releases after the edit at {after}").into());
            }
            if issued_before_the_policy_changed(after.timestamp(), after) {
                return Err("a result of the edit's second is refused".into());
            }
            Ok::<(), Box<dyn std::error::Error>>(())
        }
        .await;
        app.close().await;
        run(&admin, &format!("DROP SCHEMA {scratch} CASCADE")).await;
        run(&admin, &format!("DROP OWNED BY {scratch}")).await;
        run(&admin, &format!("DROP ROLE {scratch}")).await;
        if let Err(e) = outcome {
            panic!("{e}");
        }
    }

    /// PQ-2 (2026-10-24): the release's read of the enclave's keys and its
    /// tenant's v2 requirement (`REGISTERED_KEYS_SQL`) against the
    /// migration's schema, as a role holding only api-gw's grants on the two
    /// tables: each column as stored, no row for an
    /// enclave of another tenant, and the requirement one-way.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL superuser: set OCCAM_TEST_DATABASE_URL"]
    async fn the_release_reads_the_enclaves_keys_and_the_tenants_requirement() {
        let url = std::env::var("OCCAM_TEST_DATABASE_URL")
            .expect("OCCAM_TEST_DATABASE_URL: this test was asked for and has no database");
        let scratch = format!("occam_keys_it_{}", Uuid::new_v4().simple());
        let bootstrap = PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connects");
        run(&bootstrap, &format!("CREATE SCHEMA {scratch}")).await;
        bootstrap.close().await;

        let admin = pool_in(&url, &scratch, None).await;
        let current: String =
            sqlx::query_scalar("SELECT current_schema()").fetch_one(&admin).await.expect("current_schema()");
        assert_eq!(current, scratch, "search_path did not take; refusing to apply DDL");
        for statement in occam_shared::schema_fixture::ddl(SCHEMA) {
            run(&admin, &statement).await;
        }
        wrap_trigger(&admin, SCHEMA, "v2").await;
        wrap_trigger(&admin, SCHEMA, "v3").await;
        run(&admin, &format!("CREATE ROLE {scratch} NOLOGIN")).await;
        run(&admin, &format!("GRANT USAGE ON SCHEMA {scratch} TO {scratch}")).await;
        for grant in grants(&["tenants", "enclaves"], &scratch) {
            run(&admin, &grant).await;
        }
        let (tenant, other) = (Uuid::new_v4(), Uuid::new_v4());
        for t in [tenant, other] {
            run(&admin, &format!(
                "INSERT INTO tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref) \
                 VALUES ('{t}', 'keys-{t}', 'eu-west-gra', 'E-{t}', 'P-{t}')"
            ))
            .await;
        }
        let enclave = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO enclaves (id, tenant_id, node_id, region, tee_type, encryption_pubkey, encryption_pubkey_xwing, \
             encryption_pubkey_mlkem1024p384) \
             VALUES ($1, $2, 'n', 'eu-west-gra', 'SEV_SNP', $3, $4, $5)",
        )
        .bind(enclave)
        .bind(tenant)
        .bind(vec![0x04u8; 65])
        .bind(vec![0x5au8; 1216])
        .bind(vec![0x6bu8; 1665])
        .execute(&admin)
        .await
        .expect("the enclaves INSERT matches the table");

        let app = pool_in(&url, &scratch, Some(&scratch)).await;
        let outcome = async {
            let read = |e: Uuid, t: Uuid| {
                let app = app.clone();
                async move {
                    sqlx::query_as::<_, super::RegisteredKeys>(super::REGISTERED_KEYS_SQL)
                        .bind(e)
                        .bind(t)
                        .fetch_optional(&app)
                        .await
                }
            };
            let keys = read(enclave, tenant).await?.ok_or("no row for the enclave")?;
            let got = (keys.encryption_pubkey, keys.encryption_pubkey_xwing, keys.encryption_pubkey_mlkem1024p384,
                       keys.require_secret_wrap_v2, keys.require_secret_wrap_v3);
            if got != (Some(vec![0x04; 65]), Some(vec![0x5a; 1216]), Some(vec![0x6b; 1665]), false, false) {
                return Err(format!("the keys read back as {got:?}").into());
            }
            if read(enclave, other).await?.is_some() {
                return Err("another tenant read this enclave's keys".into());
            }
            sqlx::query("UPDATE tenants SET require_secret_wrap_v2 = true WHERE id = $1")
                .bind(tenant)
                .execute(&app)
                .await?;
            let keys = read(enclave, tenant).await?.ok_or("no row for the enclave")?;
            if !keys.require_secret_wrap_v2 {
                return Err("the requirement read back as false".into());
            }
            if sqlx::query("UPDATE tenants SET require_secret_wrap_v2 = false WHERE id = $1")
                .bind(tenant)
                .execute(&app)
                .await
                .is_ok()
            {
                return Err("the v2 requirement was turned off".into());
            }
            v3_floor_is_final(&app, tenant, enclave).await?;
            Ok::<(), Box<dyn std::error::Error>>(())
        }
        .await;
        app.close().await;
        run(&admin, &format!("DROP SCHEMA {scratch} CASCADE")).await;
        run(&admin, &format!("DROP OWNED BY {scratch}")).await;
        run(&admin, &format!("DROP ROLE {scratch}")).await;
        if let Err(e) = outcome {
            panic!("{e}");
        }
    }

    /// DEMO-RECEIPT: the receipt's row through `store_receipt` itself, against
    /// the migration's schema, as a role holding only api-gw's GRANT on
    /// `release_receipts` (read as the migration writes it): every column read
    /// back as written (values that all differ, so that two columns swapped
    /// show), a second row of the same id refused, and no UPDATE nor DELETE
    /// allowed: the table is append-only.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL superuser: set OCCAM_TEST_DATABASE_URL"]
    async fn the_receipt_is_stored_with_its_grants_alone() {
        let url = std::env::var("OCCAM_TEST_DATABASE_URL")
            .expect("OCCAM_TEST_DATABASE_URL: this test was asked for and has no database");
        let scratch = format!("occam_receipt_it_{}", Uuid::new_v4().simple());
        let bootstrap = PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connects");
        run(&bootstrap, &format!("CREATE SCHEMA {scratch}")).await;
        bootstrap.close().await;

        let admin = pool_in(&url, &scratch, None).await;
        let current: String =
            sqlx::query_scalar("SELECT current_schema()").fetch_one(&admin).await.expect("current_schema()");
        assert_eq!(current, scratch, "search_path did not take; refusing to apply DDL");
        for statement in occam_shared::schema_fixture::ddl(SCHEMA) {
            run(&admin, &statement).await;
        }
        run(&admin, &format!("CREATE ROLE {scratch} NOLOGIN")).await;
        run(&admin, &format!("GRANT USAGE ON SCHEMA {scratch} TO {scratch}")).await;
        for grant in grants(&["release_receipts"], &scratch) {
            run(&admin, &grant).await;
        }
        let tenant = Uuid::new_v4();
        run(&admin, &format!(
            "INSERT INTO tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref) \
             VALUES ('{tenant}', 'receipt-{tenant}', 'eu-west-gra', 'E-{tenant}', 'P-{tenant}')"
        ))
        .await;

        let app = pool_in(&url, &scratch, Some(&scratch)).await;
        let outcome = async {
            let claims = occam_shared::release_receipt::claims(&occam_shared::release_receipt::Input {
                issuer: "https://cp.test.invalid/api",
                iat: 1_792_224_000,
                jti: Uuid::new_v4(),
                tenant_id: tenant,
                enclave_id: Uuid::new_v4(),
                result_jti: Uuid::new_v4(),
                tee_type: occam_shared::types::TeeType::SevSnp,
                measurement: "ab",
                name: "aa76c16f3689-root",
                is_share: true,
                gpus: None,
            });
            store_receipt(&app, &claims, "the-kid", "the.receipt.token").await?;
            let row: (Uuid, Uuid, Uuid, Uuid, String, chrono::DateTime<chrono::Utc>, String) = sqlx::query_as(
                "SELECT id, tenant_id, enclave_id, result_jti, kid, issued_at, receipt FROM release_receipts",
            )
            .fetch_one(&app)
            .await?;
            let expected = (
                claims.jti,
                tenant,
                claims.enclave_id,
                claims.result_jti,
                "the-kid".to_owned(),
                chrono::DateTime::from_timestamp(1_792_224_000, 0).ok_or("a time")?,
                "the.receipt.token".to_owned(),
            );
            if row != expected {
                return Err(format!("read back {row:?}, written {expected:?}").into());
            }
            if store_receipt(&app, &claims, "the-kid", "the.receipt.token").await.is_ok() {
                return Err("a second row of one id was stored".into());
            }
            for refused in ["UPDATE release_receipts SET kid = 'other'", "DELETE FROM release_receipts"] {
                match sqlx::query(refused).execute(&app).await {
                    Err(e) if e.to_string().contains("permission denied") => {}
                    other => return Err(format!("{refused}: {other:?}").into()),
                }
            }
            Ok::<(), Box<dyn std::error::Error>>(())
        }
        .await;
        app.close().await;
        run(&admin, &format!("DROP SCHEMA {scratch} CASCADE")).await;
        run(&admin, &format!("DROP OWNED BY {scratch}")).await;
        run(&admin, &format!("DROP ROLE {scratch}")).await;
        if let Err(e) = outcome {
            panic!("{e}");
        }
    }

    /// One store through the real upsert: the rows it touched and the
    /// requirement the row holds afterwards.
    async fn store(
        conn: &mut sqlx::PgConnection,
        tenant: Uuid,
        policy: Uuid,
        name: &str,
        require: Option<bool>,
    ) -> (u64, bool) {
        let done = sqlx::query(STORE_SECRET_SQL)
            .bind(tenant)
            .bind(name)
            .bind(policy)
            .bind(vec![1u8])
            .bind(false)
            .bind(require)
            .execute(&mut *conn)
            .await
            .expect("the upsert runs");
        let (now,): (bool,) =
            sqlx::query_as("SELECT require_gpu_evidence FROM released_secrets WHERE tenant_id = $1 AND name = $2")
                .bind(tenant)
                .bind(name)
                .fetch_one(&mut *conn)
                .await
                .expect("the row");
        (done.rows_affected(), now)
    }

    #[tokio::test]
    #[ignore = "needs a PostgreSQL database: set OCCAM_TEST_DATABASE_URL"]
    async fn a_re_put_never_lowers_require_gpu_evidence() {
        let url = std::env::var("OCCAM_TEST_DATABASE_URL")
            .expect("OCCAM_TEST_DATABASE_URL: this test was asked for and has no database");
        let pool = PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connects");
        let mut conn = pool.acquire().await.expect("a connection");
        let scratch = format!("occam_secrets_it_{}", Uuid::new_v4().simple());
        for statement in [
            format!("CREATE SCHEMA {scratch}"),
            format!("SET search_path TO {scratch}"),
            "CREATE TABLE released_secrets (tenant_id UUID NOT NULL, name TEXT NOT NULL, policy_id UUID NOT NULL, \
             ciphertext BYTEA NOT NULL, is_share BOOLEAN NOT NULL DEFAULT FALSE, \
             require_gpu_evidence BOOLEAN NOT NULL DEFAULT FALSE, updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), \
             UNIQUE (tenant_id, name))"
                .to_owned(),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(&*statement)).execute(&mut *conn).await.unwrap_or_else(|e| panic!("{statement}: {e}"));
        }
        let (t, p) = (Uuid::new_v4(), Uuid::new_v4());
        let c = &mut *conn;
        assert_eq!(store(c, t, p, "weights", Some(true)).await, (1, true), "inserted with the requirement");
        assert_eq!(store(c, t, p, "weights", None).await, (1, true), "a re-store that says nothing keeps it");
        assert_eq!(store(c, t, p, "weights", Some(false)).await, (0, true), "false over true touches nothing");
        assert_eq!(store(c, t, p, "root", None).await, (1, false), "a new secret, nothing said");
        assert_eq!(store(c, t, p, "root", Some(true)).await, (1, true), "raised");
        assert_eq!(store(c, t, p, "data", Some(false)).await, (1, false));
        assert_eq!(store(c, t, p, "data", Some(false)).await, (1, false), "false over false is a store");
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {scratch} CASCADE")))
            .execute(&mut *conn)
            .await
            .expect("drops the scratch schema");
    }
}

/// WHOLE-ACK (2026-10-30): a whole store only with the acknowledgement of
/// operator access, the acknowledgement only on a whole store, decided
/// before anything is read, sealed, recorded or written.
/// S-SECNAME (2026-11-10): a store refuses a name outside the secret-name
/// rule before anything else, and an entry cannot be given a field by a
/// name stored before the rule.
#[cfg(test)]
mod secret_name_tests {
    use super::{audit_name, release_audit_details, secret_name_refusal, stored_audit_details, SECRET_NAME_MAX_LEN};
    use uuid::Uuid;

    /// Every name oCCAM's tools write, and the dashboard's examples.
    #[test]
    fn every_name_the_tools_write_is_admitted() {
        let pod = format!("a55837b7cf68-pod-{}", "n".repeat(128));
        let app = format!("a55837b7cf68-{}", "A".repeat(128));
        for name in [
            "a55837b7cf68-root",
            "a55837b7cf68-data",
            "a55837b7cf68-data-next",
            "a55837b7cf68-weights",
            "a55837b7cf68-k8s-join",
            "a55837b7cf68-k8s-net",
            "a55837b7cf68-ci-api-keys",
            "a55837b7cf68-pod-db-password",
            "a55837b7cf68-db.password_2",
            "db-password",
            "disk-data",
            "observe-refusals-0a1b2c3d",
            "0",
            pod.as_str(),
            app.as_str(),
        ] {
            assert_eq!(secret_name_refusal(name), None, "{name}");
        }
        assert_eq!(secret_name_refusal(&"a".repeat(SECRET_NAME_MAX_LEN)), None);
    }

    /// Empty, too long, a first byte not alphanumeric, a byte outside the
    /// alphabet: a space, a colon, a line break, `%`, `/`, a non-ASCII
    /// letter, a NUL.
    #[test]
    fn a_name_outside_the_rule_is_refused() {
        let long = "a".repeat(SECRET_NAME_MAX_LEN + 1);
        for name in [
            "",
            long.as_str(),
            ".",
            "..",
            "-root",
            "_x",
            "db password",
            "db policy:00000000-0000-0000-0000-000000000000",
            "a:b",
            "a\nb",
            "a\rb",
            "a%20b",
            "a/b",
            "caf\u{e9}",
            "a\0",
            "a\tb",
        ] {
            assert!(secret_name_refusal(name).is_some(), "{name:?} admitted");
        }
    }

    /// A name the rule admits is written as it is; another has each byte
    /// outside the alphabet as `%XX`, so no space or colon reaches the
    /// entry, and two names never read the same.
    #[test]
    fn an_entry_writes_a_legacy_name_without_a_field_of_its_own() {
        assert_eq!(audit_name("db-password"), "db-password");
        assert!(matches!(audit_name("a55837b7cf68-root"), std::borrow::Cow::Borrowed(_)));
        assert_eq!(audit_name("x policy:evil"), "x%20policy%3Aevil");
        assert_eq!(audit_name("a%20b"), "a%2520b");
        assert_eq!(audit_name("a\nb"), "a%0Ab");
        assert_eq!(audit_name("caf\u{e9}"), "caf%C3%A9");
        let (p, j) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let forged = "x jti:00000000-0000-0000-0000-000000000009 kind:whole by:admin";
        let release = release_audit_details(forged, p, j, true, "caller");
        assert_eq!(release.split(' ').count(), 5, "{release}");
        assert!(release.ends_with(" kind:share by:caller"));
        let stored = stored_audit_details(forged, p, true);
        assert_eq!(stored.split(' ').count(), 3, "{stored}");
        assert!(stored.starts_with("secret:x%20jti%3A"));
    }

    /// The store asks the rule first, on the path, and answers 400
    /// `OCCAM_ERR_014` before the tenant, the acknowledgement, a read, the
    /// seal, the entry or the write; the delete and the release ask nothing
    /// (a legacy row stays reachable) and every entry spells the name through
    /// `audit_name`, the purge's too.
    #[test]
    fn the_store_refuses_the_name_first_and_every_entry_spells_it() {
        let source = include_str!("secrets.rs").replace("\r\n", "\n");
        let body = |head: &str| {
            let start = source.find(head).unwrap_or_else(|| panic!("{head}"));
            let end = start + source[start..].find("\n}\n").expect("its end");
            source[start..end].to_owned()
        };
        let store = body("async fn store_secret(");
        let at = |needle: &str| store.find(needle).unwrap_or_else(|| panic!("not in store_secret: {needle}"));
        let refusal = at("if let Some(reason) = secret_name_refusal(&name) {");
        let answer = &store[refusal..];
        let answer = &answer[answer.find("return ").expect("its answer")..];
        assert!(answer.starts_with("return error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, reason);"));
        for later in [
            "crate::rest::scope::creation_tenant(",
            "whole_store_refusal(req.is_share, req.acknowledge_operator_access)",
            "FROM policies WHERE id = $1",
            "occam_shared::column_binding::seal_for_tenant(",
            "require_secret_entry(",
            "sqlx::query(STORE_SECRET_SQL)",
        ] {
            assert!(refusal < at(later), "the name is decided after {later}");
        }
        for handler in ["async fn delete_secret(", "async fn release_secret("] {
            assert!(!body(handler).contains("secret_name_refusal"), "{handler} refuses a stored name");
        }
        assert!(body("async fn delete_secret(").contains("format!(\"secret:{}\", audit_name(&name))"));
        assert!(body("fn release_audit_details(").contains("audit_name(name)"));
        assert!(body("fn stored_audit_details(").contains("audit_name(name)"));
        let purge = include_str!("tenant_purge.rs").replace("\r\n", "\n");
        assert!(purge.contains("format!(\"secret:{}\", crate::rest::secrets::audit_name(&name))"));
        assert!(!purge.contains("format!(\"secret:{name}\")"));
    }
}

#[cfg(test)]
mod whole_ack_tests {
    use super::{whole_store_refusal, StoreSecretRequest, SHARE_STORE_ACKNOWLEDGED, WHOLE_STORE_UNACKNOWLEDGED};

    #[test]
    fn a_whole_store_needs_the_acknowledgement() {
        assert_eq!(whole_store_refusal(false, false), Some(WHOLE_STORE_UNACKNOWLEDGED));
        assert_eq!(whole_store_refusal(false, true), None);
        assert_eq!(whole_store_refusal(true, false), None);
    }

    #[test]
    fn the_acknowledgement_on_a_share_is_refused() {
        assert_eq!(whole_store_refusal(true, true), Some(SHARE_STORE_ACKNOWLEDGED));
    }

    /// The sentences say why and how to avoid it, and name the field.
    #[test]
    fn the_refusals_say_why_and_how() {
        for needle in [
            "without any attestation",
            "2-of-2 share",
            "is_share true",
            "acknowledge_operator_access true",
            "OKMS key",
        ] {
            assert!(WHOLE_STORE_UNACKNOWLEDGED.contains(needle), "{needle}");
        }
        assert!(!WHOLE_STORE_UNACKNOWLEDGED.contains("  "), "a lost line continuation");
        assert!(SHARE_STORE_ACKNOWLEDGED.starts_with("acknowledge_operator_access is for a secret stored whole only"));
        assert!(!SHARE_STORE_ACKNOWLEDGED.contains("  "), "a lost line continuation");
    }

    /// The field's name on the wire, absent read as false.
    #[test]
    fn the_request_reads_the_acknowledgement() {
        let pid = "00000000-0000-0000-0000-000000000001";
        let absent: StoreSecretRequest =
            serde_json::from_str(&format!(r#"{{"value_b64":"AA","policy_id":"{pid}"}}"#)).expect("reads");
        assert!(!absent.acknowledge_operator_access);
        let given: StoreSecretRequest = serde_json::from_str(&format!(
            r#"{{"value_b64":"AA","policy_id":"{pid}","acknowledge_operator_access":true}}"#
        ))
        .expect("reads");
        assert!(given.acknowledge_operator_access);
    }

    /// The handler asks it first, on the request's two fields, and answers
    /// its refusal 400 `OCCAM_ERR_014` before the policy is read, the value
    /// sealed, the entry recorded or the row written.
    #[test]
    fn the_store_refuses_before_it_reads_seals_records_or_writes() {
        let source = include_str!("secrets.rs").replace("\r\n", "\n");
        let start = source.find("async fn store_secret(").expect("the handler");
        let end = start + source[start..].find("\n}\n").expect("its end");
        let store = &source[start..end];
        let at = |needle: &str| store.find(needle).unwrap_or_else(|| panic!("not in store_secret: {needle}"));
        let refusal = at("if let Some(reason) = whole_store_refusal(req.is_share, req.acknowledge_operator_access) {");
        let answer = store[refusal..].find("return ").map(|i| &store[refusal + i..]).expect("its answer");
        assert!(
            answer.starts_with("return error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, reason);"),
            "the refusal is answered 400 OCCAM_ERR_014 with its sentence"
        );
        for later in [
            "FROM policies WHERE id = $1",
            "sqlx::query_scalar::<_, bool>(STORED_GPU_REQUIREMENT_SQL)",
            "occam_shared::column_binding::seal_for_tenant(",
            "require_secret_entry(",
            "sqlx::query(STORE_SECRET_SQL)",
        ] {
            assert!(refusal < at(later), "the acknowledgement is decided after {later}");
        }
    }
}

/// TRANSPARENCY (2026-10-30): a listing that cannot be read is a 503, never
/// a 500 nor an empty list (F-EMPTYLIST); it answered 500 until that day.
#[cfg(test)]
mod listing_tests {
    use super::*;
    use crate::rest::mrenclaves::test_state::with_audit;
    use occam_shared::audit_client::AuditClient;

    #[tokio::test]
    async fn a_listing_that_cannot_be_read_is_a_503() {
        let identity = AuthIdentity {
            tenant_id: uuid::Uuid::from_u128(1),
            actor: crate::middleware::auth::ActorKind::Human { subject: "u".to_owned(), client: false },
            is_admin: false,
        };
        let answer = list_secrets(
            State(with_audit(AuditClient::accept_all())),
            axum::Extension(TenantCtx { tenant_id: uuid::Uuid::from_u128(1) }),
            axum::Extension(identity),
            Query(crate::rest::scope::PageFilter { tenant_id: None, limit: None, offset: 0 }),
        )
        .await
        .into_response();
        assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    /// The listing answers one page in the shape of every paged list:
    /// `data`, `total`, `offset`, `limit`, and nothing else.
    #[test]
    fn a_page_of_secrets_says_its_total_offset_and_limit() {
        let page = SecretList { data: Vec::new(), total: 1203, offset: 500, limit: 500 };
        assert_eq!(
            serde_json::to_string(&page).expect("serialises"),
            r#"{"data":[],"total":1203,"offset":500,"limit":500}"#
        );
    }

    /// One page, held to the shared bounds, in an order that is total: the
    /// table's unique `(tenant_id, name)`. To watch it fail: drop `OFFSET $3`
    /// or order by `name` alone.
    #[test]
    fn the_secret_listing_reads_one_page_in_a_stable_order() {
        assert!(SECRET_PAGE.ends_with("ORDER BY tenant_id, name LIMIT $2 OFFSET $3"), "{SECRET_PAGE}");
        assert!(!SECRET_PAGE.contains("ciphertext"), "the listing never selects the ciphertext");
        let source = include_str!("secrets.rs").replace("\r\n", "\n");
        let start = source.find("async fn list_secrets(").expect("the handler");
        let body = &source[start..start + source[start..].find("\n}\n").expect("its end")];
        assert!(body.contains("Query(params): Query<crate::rest::scope::PageFilter>"), "the shared page filter");
        assert!(body.contains("params.bounds(SECRET_LIST_LIMIT, SECRET_LIST_MAX)"), "the shared bounds");
        assert!(body.contains("query_as(SECRET_PAGE).bind(scope).bind(limit).bind(offset)"), "bound in order");
        assert!(body.contains("query_scalar(SECRET_COUNT).bind(scope)"), "the total under the same scope");
        assert!(body.contains("crate::rest::read_unavailable(\"secrets\", &e)"), "a failed read is a 503");
        let predicate = "WHERE ($1::uuid IS NULL OR tenant_id = $1)";
        assert!(SECRET_COUNT.ends_with(predicate), "{SECRET_COUNT}");
        assert!(SECRET_PAGE.contains(&format!("{predicate} ORDER BY")), "the count and the page share one predicate");
    }
}
