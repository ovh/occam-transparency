//! Enclave management endpoints.
//!
//! ```text
//! GET    /enclaves              - list all enclaves for the tenant
//! GET    /enclaves/:id         - enclave detail
//! POST   /enclaves/:id/revoke  - revoke an enclave
//! POST   /enclaves/:id/reinstate - readmit the revoked enclave's node
//!                                (administrator only)
//! POST   /enclaves/:id/re-attest - trigger re-attestation
//! GET    /enclaves/:id/history - attestation history for this enclave
//! PUT    /enclaves/:id/policy  - attach or detach the policy evaluated at
//!                                attestation time
//! ```
//!
//! # Why the policy endpoint exists
//!
//! `attest.rs` evaluates a policy only when `enclaves.policy_id` is non-NULL.
//! The column has existed since the first schema and both listing queries
//! join on it, but **nothing ever wrote it**: no endpoint, no screen, no
//! seed. So the branch at `attest.rs:404` has never been taken in production
//! and no policy this product can create has ever been evaluated against a
//! real attestation. Policies could be written, validated and dry-run, and
//! then applied to nothing.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use uuid::Uuid;

use occam_shared::audit_client::AuditEntry;
use occam_shared::enclave_revocation::{self, EnclaveRevocation, Grounds};
use occam_shared::enclave_role::EnclaveRole;
use occam_shared::fail_code::FailCode;
use occam_shared::{AuditAction, EnclaveStatus, OccamErrorCode, RevocationReason};

use crate::middleware::auth::{AuditActor, AuthIdentity};
use crate::middleware::tenant_ctx::TenantCtx;
use crate::AppState;

use super::enclave_roles::K8sJoins;
use super::key_custody::{KeyCustodies, KeyCustody};
use super::error_response;
use super::mrenclaves::{result_measurement, NEWEST_PASS_JOIN};

/// Pagination parameters - offset-based, consistent with other list endpoints.
#[derive(Debug, Deserialize)]
pub struct ListParams {
    #[serde(default)]
    pub offset: i64,
    #[serde(default = "default_limit")]
    pub limit: i64,
    /// Narrow an admin's fleet-wide listing to one tenant.
    ///
    /// Ignored for everyone else - see `rest::scope::listing_scope`.
    pub tenant_id: Option<Uuid>,
    /// Substring match on `node_id`, case-insensitive.
    pub search: Option<String>,
    /// Exact TEE type, in either spelling - `SEV-SNP` and `SEV_SNP` both work.
    pub tee_type: Option<String>,
    /// Exact status: `enrolled`, `verified`, `stale`, `revoked`.
    pub status: Option<String>,
    /// The key mode DECLARED for the enclave's policy (the attached one,
    /// else the one that decided its last attestation, as `key_custody`
    /// reads it), in force by `rest::key_mode`'s one rule: `whole`, `split`,
    /// `customer`, or `undeclared` for an enclave whose policy declares none
    /// or that has no policy (ENCLAVE-PAGE, 2026-11-28). Any other value is
    /// refused 400.
    pub key_mode: Option<String>,
    /// The verdict of the enclave's newest PASSING record's `tcb_posture`
    /// (TCB-POSTURE P3b): `current`, `behind`, `unknown`, or `not_assessed`
    /// for an enclave whose newest pass carries none (or that never
    /// passed), the one rule of the gauge `occam_enclaves_by_posture`
    /// ([`NEWEST_PASS_POSTURE_JOIN`]). Any other value is refused 400.
    pub tcb_posture: Option<String>,
    /// Column to order by. An unrecognised name falls back to `created_at`.
    pub sort_by: Option<String>,
    /// `asc`, or descending for anything else.
    pub sort_order: Option<String>,
}

const fn default_limit() -> i64 {
    50
}

/// What `GET /enclaves/{id}/history` reads from its query string: the page
/// and the period, and none of the enclave listing's filters.
#[derive(Debug, Deserialize)]
pub struct HistoryParams {
    #[serde(default)]
    pub offset: i64,
    #[serde(default = "default_limit")]
    pub limit: i64,
    /// Only the records attested at or after this instant (RFC 3339,
    /// inclusive): `attestations::period` reads it, as the listing's.
    pub from: Option<String>,
    /// Only the records attested before this instant (RFC 3339, exclusive).
    pub to: Option<String>,
}

/// An enclave's history: `$1` the enclave, `$2` rows from row `$3`, `$4` the
/// tenant scope (NULL: every tenant), `$5` and `$6` the period, `attested_at`
/// from `$5` and before `$6`, compared to the bare column so that
/// `(enclave_id, attested_at DESC)` serves the bounds and the order.
const HISTORY_SQL: &str = "SELECT id, enclave_id, \
     (result = 'pass') AS passed, \
     tcb_status, attested_at AS created_at, latency_ms, fail_reason, tcb_posture, posture_compliance \
     FROM attestation_records \
     WHERE enclave_id = $1 AND ($4::uuid IS NULL OR tenant_id = $4) \
       AND ($5::timestamptz IS NULL OR attested_at >= $5) \
       AND ($6::timestamptz IS NULL OR attested_at < $6) \
     ORDER BY attested_at DESC \
     LIMIT $2 OFFSET $3";

/// Paginated response envelope expected by the dashboard frontend.
#[derive(Debug, Serialize)]
pub struct PaginatedResponse<T> {
    pub data: Vec<T>,
    pub total: i64,
    pub offset: i64,
    pub limit: i64,
}

/// Enclave record returned by list / detail endpoints.
#[derive(Debug, Serialize, Deserialize)]
pub struct EnclaveResponse {
    pub id: Uuid,
    pub tenant_id: Uuid,
    /// Human-readable name (node_id).
    pub name: String,
    pub node_id: String,
    /// What the enclave is: `k8s_node`, `cvm_image`, `cvm_ch_image`,
    /// `cvm_nova_image`, `cvm_nova`, `cvm_agent`, `disk_bound_node`, `lab` or
    /// `unknown` (ENC-ROLE, 2026-10-21; `cvm_image`, `cvm` until then, and
    /// `cvm_nova` and `cvm_nova_image`, an occam-image cVM launched by
    /// OpenStack Nova, since 2026-11-26; `cvm_agent`, a confidential VM of the
    /// customer's own image with the agent installed, on any hypervisor, since
    /// 2026-11-29; `cvm_ch_image`, an occam-image cVM whose measurement is a
    /// Cloud Hypervisor launch's, since 2026-12-01). Each says the platform
    /// and its protection. **Derived from the node name, the tenant's secrets
    /// and its whitelist, not attested**: `occam_shared::enclave_role`, read
    /// when listed, a label for a person and never a fact a decision rests on.
    pub role: EnclaveRole,
    pub tee_type: String,
    pub status: EnclaveStatus,
    pub region: String,
    pub tcb_status: String,
    pub last_attestation: Option<DateTime<Utc>>,
    /// Policy currently assigned to this enclave (nullable).
    pub policy_id: Option<Uuid>,
    /// Name of the assigned policy (nullable - joined from policies table).
    pub policy_name: Option<String>,
    /// The policy that decided this enclave's **last attestation**, whether it
    /// was attached (`policy_id`) or selected by the quote's measurement
    /// under tenant-signed policies, where nothing is attached. Since
    /// 2026-09-24: until then a signed tenant's verified enclave showed
    /// `policy_name: null`, and the dashboard said "nothing is evaluated"
    /// while its signed policy decided every attestation.
    pub evaluated_policy_id: Option<Uuid>,
    /// Name of [`Self::evaluated_policy_id`].
    pub evaluated_policy_name: Option<String>,
    /// The measurement the enclave's newest PASSING Attestation Result names
    /// (`cpu_claims.measurement`, lowercase hex), null when it never passed
    /// (2026-11-09). The value this service verified on the hardware's
    /// report and signed, read from the stored result's payload, its
    /// signature not checked again here: a Relying Party verifies the
    /// result itself. Not a secret: the tenant reads it in its own results
    /// and whitelist, and a listing is scoped to the caller's tenant.
    pub measurement: Option<String>,
    /// How the enclave's keys and secrets are held: `customer`, `split`,
    /// `whole` or `none`, with the counts and the declared mode (lot 9,
    /// 2026-11-01). **Derived from its policy's declared key mode and the
    /// secrets stored under it, not attested**: `rest::key_custody`, read
    /// when listed, a label for a person and never a fact a decision rests on.
    pub key_custody: KeyCustody,
    /// The firmware posture of the enclave's newest PASSING record
    /// (`attestation_records.tcb_posture`, the result's
    /// `cpu_claims.tcb_posture` as verifier-svc computed it), null when it
    /// never passed or its newest pass carries none (TCB-POSTURE P3b). Warn
    /// only; read from the stored record and recomputed nowhere: the record
    /// the gauge `occam_enclaves_by_posture` counts.
    pub tcb_posture: Option<occam_shared::tcb_baseline::TcbPosture>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Request body for the revoke endpoint.
#[derive(Debug, Deserialize)]
pub struct RevokeRequest {
    pub reason: RevocationReason,
}

/// Why a caller may not give `superseded` (see [`RevokeRequest::refusal`]).
pub const SUPERSEDED_REFUSAL: &str = "`superseded` is set by the service when a renewal replaces a \
     certificate; give the reason the revocation is for";

impl RevokeRequest {
    /// The refusal of a reason no caller may give: `superseded` is what
    /// enrollment-svc writes when a renewal replaces a certificate (since
    /// 2026-09-28), and a revocation filed under it by hand would read, in the
    /// public lookup, as a routine renewal.
    pub fn refusal(&self) -> Option<axum::response::Response> {
        (self.reason == RevocationReason::Superseded).then(|| {
            error_response(
                StatusCode::BAD_REQUEST,
                OccamErrorCode::ValidationFailed,
                SUPERSEDED_REFUSAL,
            )
        })
    }
}

/// Request body for `PUT /enclaves/:id/policy`.
#[derive(Debug, Deserialize)]
pub struct SetPolicyRequest {
    /// The policy to evaluate at attestation time, or `null` to detach.
    ///
    /// # Why this is a double option
    ///
    /// `Option<Uuid>` alone does not express what this endpoint needs. serde's
    /// derive fills a missing `Option` field with `None` without being asked,
    /// so `{}` and `{"policy_id": null}` deserialised identically - and the
    /// second detaches the policy. A client that dropped the field, or a
    /// serialiser configured to omit nulls, would have turned policy
    /// evaluation off for an enclave and the result reads as an enclave that
    /// passes everything rather than as an error.
    ///
    /// The comment above this field used to assert the opposite. The test
    /// `omitting_the_field_is_not_the_same_as_sending_null` was written from
    /// that assertion and failed on first run, which is the only reason the
    /// assumption was caught.
    ///
    /// The outer layer therefore distinguishes three states:
    /// `None` - the field was absent, which is refused;
    /// `Some(None)` - an explicit `null`, which detaches;
    /// `Some(Some(id))` - attach that policy.
    ///
    /// `clippy::option_option` says to use a custom enum, and it is right in
    /// general and wrong here: this is what serde gives you for a tri-state
    /// JSON field, and the type is what `explicit_option` below is written
    /// against. A bespoke enum would need its own Deserialize doing the same
    /// thing, which is a second place for the absent/null distinction to be
    /// got wrong - and getting it wrong is the defect this field exists
    /// because of.
    #[allow(clippy::option_option)]
    #[serde(default, deserialize_with = "explicit_option")]
    pub policy_id: Option<Option<Uuid>>,
}

/// Distinguish an absent field from an explicit `null`.
///
/// `#[serde(default)]` supplies the outer `None` when the key is missing;
/// this is called only when the key is present, so it wraps whatever was
/// there - `null` included - in `Some`. Generic since 2026-10-06, when
/// `stale_revocation`'s PUT needed the same three states for a number.
///
/// # Errors
///
/// The deserializer's, for a value that is neither a `T` nor `null`.
#[allow(clippy::option_option)] // See the field this deserialises.
pub fn explicit_option<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// Attestation history entry.
#[derive(Debug, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub id: Uuid,
    pub enclave_id: Uuid,
    /// Legacy bool field - kept for backwards compatibility.
    pub passed: bool,
    /// UI-facing status: `"success"` or `"failure"`.
    pub status: String,
    pub tcb_status: String,
    /// Legacy timestamp field - kept for backwards compatibility.
    pub created_at: DateTime<Utc>,
    /// UI-facing timestamp (alias of `created_at`).
    pub timestamp: DateTime<Utc>,
    /// Attestation latency in milliseconds, as `POST /v1/attest` recorded it;
    /// null only for records written before the column existed.
    pub latency_ms: Option<i64>,
    /// Why the attestation failed, as recorded: the policy's refusal, or the
    /// verifier's generic message with its error code. `None` when it passed,
    /// and on an older failure recorded with no reason - the policy engine
    /// giving no usable verdict was one until 2026-10-06.
    ///
    /// Stored since 2026-09-16 and returned by no route until 2026-09-26: a
    /// tenant refused for a measured root it had not registered had to read
    /// PostgreSQL to learn why.
    pub fail_reason: Option<String>,
    /// The stable code of the refusal, which a client branches on instead of
    /// the sentence (F-CODES, 2026-10-06).
    ///
    /// `occam_shared::fail_code::of_record`, computed when read, as on
    /// `GET /attestations`: `None` when it passed, `unclassified` for a
    /// refusal recorded with no reason or with one no rule names.
    pub fail_code: Option<FailCode>,
    /// The record's firmware posture (`attestation_records.tcb_posture`), as
    /// `GET /attestations` carries it: null on a refusal by the verifier and
    /// on a record of before (TCB-POSTURE P3b). Warn only.
    pub tcb_posture: Option<occam_shared::tcb_baseline::TcbPosture>,
    /// The outcome of the deciding policy's report-only TCB posture
    /// requirement (`attestation_records.posture_compliance`, TCB-POSTURE
    /// P8b), as `GET /attestations` carries it: null without one. Never a
    /// refusal.
    pub posture_compliance: Option<occam_shared::tcb_posture_requirement::PostureCompliance>,
}

/// Register enclave routes.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/enclaves", get(list_enclaves))
        .route("/enclaves/{id}", get(get_enclave).delete(delete_enclave))
        .route("/enclaves/{id}/revoke", post(revoke_enclave))
        .route("/enclaves/{id}/reinstate", post(reinstate_node))
        .route("/enclaves/{id}/re-attest", post(re_attest_enclave))
        .route("/enclaves/{id}/history", get(enclave_history))
        .route(
            "/enclaves/{id}/measurement",
            get(super::enclave_measurement::enclave_measurement),
        )
        .route("/enclaves/{id}/policy", put(set_enclave_policy))
}

/// `GET /enclaves` - list enclaves for the authenticated tenant.
/// The three free-text filters, in the form the query expects.
struct ListFilters {
    /// `node_id LIKE`, with the wildcards already around it.
    search: Option<String>,
    /// Canonicalised to the database's spelling.
    tee_type: Option<String>,
    /// Lowercased, as the column stores it.
    status: Option<String>,
}

/// The `key_mode` filter's values: the three declared modes and the absence
/// of a declaration.
pub const KEY_MODE_FILTERS: [&str; 4] = ["whole", "split", "customer", "undeclared"];

/// The `key_mode` filter, trimmed and lowercased, or the 400's message.
///
/// `None` for an absent or empty value: no filter.
///
/// # Errors
///
/// A value that is none of [`KEY_MODE_FILTERS`]: a filter the listing cannot
/// apply would otherwise read as "no enclave of that mode".
pub fn key_mode_filter(raw: Option<&str>) -> Result<Option<&'static str>, String> {
    let Some(value) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let lower = value.to_ascii_lowercase();
    KEY_MODE_FILTERS
        .into_iter()
        .find(|m| *m == lower)
        .map(Some)
        .ok_or_else(|| format!("key_mode {value:?}: whole, split, customer or undeclared"))
}

/// The SQL predicate of the `key_mode` filter bound as `$n`: the mode in
/// force of the policy `key_custody` reads (attached, else evaluated),
/// through `rest::key_mode`'s one rule. Needs the `ar` join of the
/// enclave's last attestation.
fn key_mode_predicate(n: u8) -> String {
    let mode = super::key_mode::in_force_key_mode_sql!("COALESCE(e.policy_id, ar.policy_id)");
    format!("(${n}::text IS NULL OR (${n} = 'undeclared' AND {mode} IS NULL) OR {mode} = ${n})")
}

/// The `tcb_posture` filter's values: the three verdicts and
/// `not_assessed`, the gauge's word for an enclave whose newest pass carries
/// no posture.
pub const POSTURE_FILTERS: [&str; 4] = ["current", "behind", "unknown", "not_assessed"];

/// The `tcb_posture` filter, trimmed, or the 400's message.
///
/// `None` for an absent or empty value: no filter. The case is the API's:
/// `Behind` is refused, as `GET /attestations?tcb_posture=` refuses it.
///
/// # Errors
///
/// A value that is none of [`POSTURE_FILTERS`].
pub fn posture_filter(raw: Option<&str>) -> Result<Option<&'static str>, String> {
    let Some(value) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    POSTURE_FILTERS
        .into_iter()
        .find(|v| *v == value)
        .map(Some)
        .ok_or_else(|| format!("tcb_posture {value:?}: current, behind, unknown or not_assessed"))
}

/// The enclave's newest PASSING record's posture, as `pp.tcb_posture`
/// (TCB-POSTURE P3b): the record `occam_shared::metrics`'s
/// `ENCLAVES_BY_POSTURE_SQL` reads for the gauge and the cockpit's counts,
/// by the same `WHERE` and `ORDER BY` (a test holds the two together), so
/// that a count and the list it links to select the same record.
pub const NEWEST_PASS_POSTURE_JOIN: &str = "LEFT JOIN LATERAL (\
     SELECT r.tcb_posture FROM attestation_records r \
      WHERE r.enclave_id = e.id AND r.result = 'pass' \
      ORDER BY r.attested_at DESC LIMIT 1) pp ON TRUE";

/// The SQL predicate of the `tcb_posture` filter bound as `$n`, on
/// [`NEWEST_PASS_POSTURE_JOIN`]: the gauge's `COALESCE(verdict,
/// 'not_assessed')`.
pub fn posture_predicate(n: u8) -> String {
    format!("(${n}::text IS NULL OR COALESCE(pp.tcb_posture->>'verdict', 'not_assessed') = ${n})")
}

/// Trim, drop the empties, and canonicalise what the database spells its own
/// way.
///
/// Pure, and extracted from `list_enclaves` for that reason: it is the part of
/// that handler that can be got wrong silently. The wire form of a TEE type is
/// `SEV-SNP` and the column is CHECK-constrained to `SEV_SNP`, so a filter
/// forwarded verbatim matches nothing and reads on screen as "no enclaves of
/// that type" - a filter that works and a filter that silently excludes
/// everything look identical.
///
/// `search` is matched against `node_id` alone: it is the one field a person
/// reading this page can see and type.
fn normalise_filters(params: &ListParams) -> ListFilters {
    ListFilters {
        search: params
            .search
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("%{s}%")),
        tee_type: params
            .tee_type
            .as_deref()
            .map(|t| t.trim().to_uppercase().replace('-', "_"))
            .filter(|s| !s.is_empty()),
        status: params
            .status
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase),
    }
}

/// The listing's `total`: the rows its filters select, before the page is
/// cut. A count that fails is the error, and the listing answers it 503
/// (`read_unavailable`, F-EMPTYLIST): until 2026-12-05 it was read as 0, so a
/// page whose rows were read and whose count was not answered `total: 0`
/// with a 200.
///
/// Out of `list_enclaves` for clippy's 100-line limit, which the `key_mode`
/// filter pushed it past. The last attestation's join since that day: the
/// filter reads the policy that decided it when none is attached.
async fn count_enclaves(
    state: &AppState,
    scope: Option<Uuid>,
    search: Option<&str>,
    tee_type: Option<&str>,
    status: Option<&str>,
    key_mode: Option<&'static str>,
    posture: Option<&'static str>,
) -> Result<(i64,), sqlx::Error> {
    let count_sql = format!(
        "SELECT COUNT(*) FROM enclaves e \
         LEFT JOIN attestation_records ar ON ar.id = e.last_attestation_id \
         {NEWEST_PASS_POSTURE_JOIN} \
         WHERE ($1::uuid IS NULL OR e.tenant_id = $1) \
           AND ($2::text IS NULL OR e.node_id ILIKE $2) \
           AND ($3::text IS NULL OR e.tee_type = $3) \
           AND ($4::text IS NULL OR e.status = $4) \
           AND {} AND {}",
        key_mode_predicate(5),
        posture_predicate(6)
    );
    sqlx::query_as(sqlx::AssertSqlSafe(&*count_sql))
        .bind(scope)
        .bind(search)
        .bind(tee_type)
        .bind(status)
        .bind(key_mode)
        .bind(posture)
        .fetch_one(&state.db)
        .await
}

async fn list_enclaves(
    State(state): State<AppState>,
    Query(params): Query<ListParams>,
    request: axum::extract::Request,
) -> impl IntoResponse {
    let Some(ctx) = request.extensions().get::<TenantCtx>() else {
        return error_response(
            StatusCode::UNAUTHORIZED,
            OccamErrorCode::TenantMismatch,
            "Missing tenant context",
        );
    };
    // `None` means every tenant: an admin token carries the system
    // tenant, which owns nothing, so scoping it to its own tenant is
    // what made this page empty while an enclave was enrolled.
    let scope = crate::rest::scope::listing_scope(
        request.extensions().get::<AuthIdentity>(),
        ctx.tenant_id,
        params.tenant_id,
    );

    let limit = params.limit.clamp(1, 100);
    let offset = params.offset.max(0);

    // The filters and the sort were sent by the page and declared nowhere.
    //
    // `buildOffsetQuery` has always emitted `search`, `status`, `tee_type`,
    // `sort_by` and `sort_order`; `ListParams` declared none of them, serde
    // dropped them silently, and neither statement had a matching predicate.
    // So typing a name or picking "Revoked" changed the react-query key, ran a
    // refetch with a spinner, rendered a filter badge and a "Clear filters"
    // button - and returned the identical unfiltered rows with `total`
    // unchanged. A control that looks like it worked is worse than one that is
    // visibly missing.
    //
    let ListFilters { search, tee_type, status } = normalise_filters(&params);
    let (key_mode, posture) = match key_mode_filter(params.key_mode.as_deref())
        .and_then(|m| posture_filter(params.tcb_posture.as_deref()).map(|p| (m, p)))
    {
        Ok(both) => both,
        Err(message) => {
            return error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, &message)
        }
    };

    let total =
        match count_enclaves(&state, scope, search.as_deref(), tee_type.as_deref(), status.as_deref(), key_mode, posture)
            .await
        {
            Ok(total) => total,
            Err(e) => return super::read_unavailable("enclaves", &e),
        };

    // SECURITY: an ORDER BY cannot be a bound parameter, so the column is
    // chosen from a fixed set and never interpolated from the request. An
    // unrecognised value falls back to the previous ordering rather than
    // erroring: a sort the server does not know is a cosmetic disagreement,
    // not a reason to fail a listing.
    let order_column = match params.sort_by.as_deref() {
        Some("name" | "node_id") => "e.node_id",
        Some("tee_type") => "e.tee_type",
        Some("status") => "e.status",
        Some("tcb_status") => "ar.tcb_status",
        Some("last_attestation" | "last_attested") => "e.last_attestation_at",
        _ => "e.created_at",
    };
    let direction = if params.sort_order.as_deref() == Some("asc") {
        "ASC"
    } else {
        "DESC"
    };

    // `e.id` breaks ties so paging is stable: without it two rows with the
    // same sort value can swap between pages and one of them is never seen.
    let list_sql = format!(
        "SELECT e.id, e.tenant_id, e.node_id, e.region, e.tee_type, e.status, \
         e.last_attestation_at, e.created_at, e.updated_at, \
         e.policy_id, \
         ar.tcb_status, \
         p.name AS policy_name, \
         ar.policy_id AS evaluated_policy_id, \
         pe.name AS evaluated_policy_name, \
         lp.jwt AS passed_jwt, \
         pp.tcb_posture AS passed_posture \
         FROM enclaves e \
         LEFT JOIN attestation_records ar ON ar.id = e.last_attestation_id \
         {NEWEST_PASS_JOIN} \
         {NEWEST_PASS_POSTURE_JOIN} \
         LEFT JOIN policies p ON p.id = e.policy_id \
         LEFT JOIN policies pe ON pe.id = ar.policy_id \
         WHERE ($1::uuid IS NULL OR e.tenant_id = $1) \
           AND ($4::text IS NULL OR e.node_id ILIKE $4) \
           AND ($5::text IS NULL OR e.tee_type = $5) \
           AND ($6::text IS NULL OR e.status = $6) \
           AND {key_mode_sql} \
           AND {posture_sql} \
         ORDER BY {order_column} {direction} NULLS LAST, e.id \
         LIMIT $2 OFFSET $3",
        key_mode_sql = key_mode_predicate(7),
        posture_sql = posture_predicate(8)
    );

    let result: Result<Vec<EnclaveRow>, _> = sqlx::query_as(sqlx::AssertSqlSafe(&*list_sql))
        .bind(scope)
        .bind(limit)
        .bind(offset)
        .bind(&search)
        .bind(&tee_type)
        .bind(&status)
        .bind(key_mode)
        .bind(posture)
        .fetch_all(&state.db)
        .await;

    match result {
        Ok(rows) => match responses(&state, rows).await {
            Ok(data) => {
                let total = total.0;
                (StatusCode::OK, Json(PaginatedResponse { data, total, offset, limit })).into_response()
            }
            Err(e) => super::read_unavailable("enclaves' roles and key custody", &e),
        },
        Err(e) => {
            tracing::error!(error = %e, "list_enclaves query failed");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Internal error",
            )
        }
    }
}

/// `GET /enclaves/:id` - single enclave detail.
async fn get_enclave(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    request: axum::extract::Request,
) -> impl IntoResponse {
    let Some(ctx) = request.extensions().get::<TenantCtx>() else {
        return error_response(
            StatusCode::UNAUTHORIZED,
            OccamErrorCode::TenantMismatch,
            "Missing tenant context",
        );
    };
    // The same rule as the listing, and for the same reason. a20c7c8 widened
    // the listings and deliberately left the detail endpoints narrow, which
    // produced the half-state reported on 2026-09-15: an administrator sees
    // an enclave in the table and gets "Enclave not found" on opening it.
    // Admin tokens carry the system tenant, which owns nothing.
    //
    // `None` as the requested tenant: a detail lookup already addresses one
    // row by its id, so there is nothing to narrow. An admin may read any
    // tenant's enclave; everyone else stays inside their own.
    //
    // Reads only. `revoke_enclave` and `re_attest_enclave` below still scope
    // to the caller's own tenant: letting an admin token act on another
    // tenant's enclave is a different decision from letting it look.
    let scope = crate::rest::scope::listing_scope(
        request.extensions().get::<AuthIdentity>(),
        ctx.tenant_id,
        None,
    );

    let detail_sql = format!(
        "SELECT e.id, e.tenant_id, e.node_id, e.region, e.tee_type, e.status, \
         e.last_attestation_at, e.created_at, e.updated_at, \
         e.policy_id, \
         ar.tcb_status, \
         p.name AS policy_name, \
         ar.policy_id AS evaluated_policy_id, \
         pe.name AS evaluated_policy_name, \
         lp.jwt AS passed_jwt, \
         pp.tcb_posture AS passed_posture \
         FROM enclaves e \
         LEFT JOIN attestation_records ar ON ar.id = e.last_attestation_id \
         {NEWEST_PASS_JOIN} \
         {NEWEST_PASS_POSTURE_JOIN} \
         LEFT JOIN policies p ON p.id = e.policy_id \
         LEFT JOIN policies pe ON pe.id = ar.policy_id \
         WHERE e.id = $1 AND ($2::uuid IS NULL OR e.tenant_id = $2)"
    );
    let result: Result<Option<EnclaveRow>, _> = sqlx::query_as(sqlx::AssertSqlSafe(&*detail_sql))
    .bind(id)
    .bind(scope)
    .fetch_optional(&state.db)
    .await;

    match result {
        Ok(Some(row)) => {
            let resp = match responses(&state, vec![row]).await {
                Ok(mut one) => one.remove(0),
                Err(e) => return super::read_unavailable("enclave's role and key custody", &e),
            };
            (StatusCode::OK, Json(resp)).into_response()
        }
        Ok(None) => error_response(
            StatusCode::NOT_FOUND,
            OccamErrorCode::EnclaveNotFound,
            "Enclave not found",
        ),
        Err(e) => {
            tracing::error!(error = %e, "get_enclave query failed");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Internal error",
            )
        }
    }
}

/// `DELETE /enclaves/:id` - remove a **revoked** enclave.
///
/// # What this deletes, and what it deliberately does not
///
/// Asked for from the UI: an operator wants a revoked enclave out of the list.
/// The naive version of this is a security defect, so the split is explicit.
///
/// **Deleted** - the operational half: the enclave row, its attestation
/// records, its spent and unspent nonces, and any certificate that was **not**
/// revoked.
///
/// **Kept** - the proof that this identity is revoked: rows in
/// `revocation_list`, certificates whose `revoked_at` is set, and the audit
/// trail. Those are what
/// `GET /.well-known/revocations/{jti}` and
/// `GET /.well-known/revocations/certificates/{serial}` answer from, and
/// removing them would make a revoked Attestation Result come back
/// `not_listed` - which is the word for *never revoked*. Deleting an enclave
/// would then un-revoke it, which is the opposite of what revoking meant.
/// The two tables lost their foreign key to `enclaves` for exactly this, on
/// the model of `audit_log.enclave_id`, which has never had one.
///
/// # Only a revoked enclave
///
/// A live enclave is refused with 409. Deleting one would leave an agent
/// holding a valid certificate for an identity the control plane no longer
/// knows - it would keep attesting until the certificate expired, against a
/// row that is gone. Revoke first: that is the decision, this is the tidying.
async fn delete_enclave(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Path(id): Path<Uuid>,
) -> impl IntoResponse {
    // `None` pour la troisieme : une suppression par chemin ne porte pas de
    // tenant_id, donc un admin agit sur l'enclave nommee et un non-admin reste
    // dans la sienne.
    let scope = crate::rest::scope::listing_scope(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
        None,
    );

    let found: Option<(Uuid, String)> = match sqlx::query_as(
        "SELECT tenant_id, status FROM enclaves \
         WHERE id = $1 AND ($2::uuid IS NULL OR tenant_id = $2)",
    )
    .bind(id)
    .bind(scope)
    .fetch_optional(&state.db)
    .await
    {
        Ok(found) => found,
        // Never "No such enclave" on a failed read (F-EMPTYLIST).
        Err(e) => return crate::rest::read_unavailable("enclave", &e),
    };

    let Some((tenant_id, status)) = found else {
        return error_response(
            StatusCode::NOT_FOUND,
            OccamErrorCode::ValidationFailed,
            "No such enclave, or not yours",
        );
    };

    if status != "revoked" {
        return error_response(
            StatusCode::CONFLICT,
            OccamErrorCode::ValidationFailed,
            "Only a revoked enclave can be deleted. Revoke it first: an agent holding a valid \
             certificate for a deleted identity would go on attesting against a row that is gone.",
        );
    }

    // Audited BEFORE the deletion, like `delete_kms_key`: a delete that fails
    // halfway still leaves the attempt on record, and the entry names what
    // survives so nobody reads this as an erasure. Since 2026-09-28 nothing is
    // deleted when the entry was not stored.
    if state
        .audit_client
        .require(AuditEntry {
            tenant_id,
            actor: crate::middleware::auth::audit_actor_type(identity.as_ref().map(|e| &e.0)),
            actor_id: crate::middleware::auth::audit_actor_id(
                identity.as_ref().map(|e| &e.0),
                tenant_ctx.tenant_id,
            ),
            action: AuditAction::EnclaveDeleted,
            enclave_id: Some(id),
            details_plaintext:
                b"deleted: enclave row, attestation records, nonces, unrevoked certificates; kept: revocation_list, revoked certificates, this trail"
                    .to_vec(),
        })
        .await
        .is_err()
    {
        return crate::rest::audit_unavailable();
    }

    match purge_enclave(&state, id).await {
        Ok(()) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "id": id,
                "deleted": true,
                "revocation_retained": true,
            })),
        )
            .into_response(),
        Err(e) => {
            tracing::error!(enclave_id = %id, error = %e, "enclave deletion failed");
            error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                OccamErrorCode::KmsUnavailable,
                "Could not delete the enclave",
            )
        }
    }
}

/// The deletion itself, in one transaction and in dependency order.
///
/// Explicit statements rather than `ON DELETE CASCADE`, so what is destroyed is
/// visible to somebody reading this function instead of hidden in a foreign
/// key. The `WHERE revoked_at IS NULL` on the certificates is the whole care of
/// this design: a revoked certificate's row **is** its revocation.
async fn purge_enclave(state: &AppState, id: Uuid) -> Result<(), sqlx::Error> {
    let mut tx = state.db.begin().await?;

    sqlx::query("DELETE FROM attestation_nonces WHERE enclave_id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;

    sqlx::query("DELETE FROM attestation_records WHERE enclave_id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;

    sqlx::query("DELETE FROM agent_certificates WHERE enclave_id = $1 AND revoked_at IS NULL")
        .bind(id)
        .execute(&mut *tx)
        .await?;

    sqlx::query("DELETE FROM enclaves WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;

    tx.commit().await
}

/// `POST /enclaves/:id/revoke` - revoke an enclave.
async fn revoke_enclave(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Path(id): Path<Uuid>,
    Json(body): Json<RevokeRequest>,
) -> impl IntoResponse {
    if let Some(refused) = body.refusal() {
        return refused;
    }
    // SECURITY: an admin acts on, or reads, any tenant's enclave; everyone
    // else stays inside their own. 4173710 widened the detail read and
    // deliberately left these narrow. That was wrong, and not by a little: an
    // admin token carries the system tenant, which owns nothing, so the narrow
    // form did not confine an admin to its own tenant, it left an
    // administrator unable to revoke, re-attest or read the history of **any**
    // enclave at all. Reported from the UI the same day, as OCCAM_ERR_005 on a
    // re-attest.
    //
    // A mutation is audited with the acting identity either way, which is what
    // makes a cross-tenant administrative action accountable rather than
    // merely possible.
    let identity = identity.as_ref().map(|e| &e.0);
    let scope = crate::rest::scope::listing_scope(identity, tenant_ctx.tenant_id, None);
    let actor = crate::middleware::auth::audit_actor(identity, tenant_ctx.tenant_id);

    match revoke(&state, id, scope, body.reason, &actor).await {
        Ok(Some(_)) => (
            StatusCode::OK,
            // Always true since 2026-09-28: no revocation happens unaudited.
            Json(serde_json::json!({"revoked": true, "audited": true})),
        )
            .into_response(),
        Ok(None) => error_response(
            StatusCode::NOT_FOUND,
            OccamErrorCode::EnclaveNotFound,
            "Enclave not found or already revoked",
        ),
        Err(RevokeError::AuditUnavailable) => crate::rest::audit_unavailable(),
        Err(RevokeError::Database(e)) => {
            tracing::error!(error = %e, "revoke_enclave query failed");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Internal error",
            )
        }
    }
}

/// `POST /enclaves/:id/reinstate` - readmit a revoked enclave's node.
///
/// # Why this exists
///
/// Since 2026-09-28 a revocation refuses the NODE, not only the enclave: every
/// `UPDATE enclaves SET status = 'revoked'` records `(tenant_id, node_id)` in
/// `node_revocations` (a trigger), and enrollment-svc refuses that node's
/// enrolments while the record is outstanding. Until then a revoked node came
/// back as a new enclave on its next boot. This is the one way to lift the
/// refusal, and it is deliberate: an administrator, audited, naming the
/// revoked enclave.
///
/// # What it does and does not do
///
/// It marks every outstanding revocation of that node reinstated, so its next
/// enrolment is admitted - as a **new** enclave. It does not un-revoke
/// anything: the revoked enclave, its certificates and its Attestation Results
/// stay revoked, and the public revocation lookups keep answering `revoked`.
/// It works on an enclave that has since been deleted too: the record outlives
/// the row, which is why it is a table of its own.
///
/// # Who
///
/// An administrator, for any tenant. A tenant cannot reinstate its own node:
/// the refusal protects the tenant from a node it revoked, and lifting it is
/// the operator's decision to own in the audit trail.
///
/// 404 when no revocation of this enclave is on record - never revoked, or
/// revoked before the table existed and deleted before the deploy - and 409
/// when the node is already reinstated.
async fn reinstate_node(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Path(id): Path<Uuid>,
) -> impl IntoResponse {
    let identity = identity.as_ref().map(|e| &e.0);
    if !identity.is_some_and(|i| i.is_admin) {
        return error_response(
            StatusCode::FORBIDDEN,
            OccamErrorCode::InsufficientRole,
            "Admin privilege required to reinstate a revoked node",
        );
    }
    let actor = crate::middleware::auth::audit_actor(identity, tenant_ctx.tenant_id);

    match reinstate(&state, id, &actor).await {
        Ok(Reinstatement::Done {
            tenant_id,
            node_id,
            reinstated,
        }) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "enclave_id": id,
                "tenant_id": tenant_id,
                "node_id": node_id,
                "revocations_reinstated": reinstated,
                // The enclave stays revoked; only its node's refusal is lifted.
                "enclave_revoked": true,
                "audited": true,
            })),
        )
            .into_response(),
        Ok(Reinstatement::NotRevoked) => error_response(
            StatusCode::NOT_FOUND,
            OccamErrorCode::EnclaveNotFound,
            "No revocation of this enclave is on record",
        ),
        Ok(Reinstatement::AlreadyReinstated) => error_response(
            StatusCode::CONFLICT,
            OccamErrorCode::ValidationFailed,
            "This enclave's node is already reinstated",
        ),
        Err(RevokeError::AuditUnavailable) => crate::rest::audit_unavailable(),
        Err(RevokeError::Database(e)) => {
            tracing::error!(enclave_id = %id, error = %e, "reinstate_node query failed");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Internal error",
            )
        }
    }
}

/// What [`reinstate`] found and did.
#[derive(Debug, PartialEq, Eq)]
pub enum Reinstatement {
    /// No revocation of this enclave is on record.
    NotRevoked,
    /// Every revocation of its node is already reinstated.
    AlreadyReinstated,
    /// The node's outstanding revocations were reinstated.
    Done {
        /// The node's tenant.
        tenant_id: Uuid,
        /// The node, as `enclaves.node_id` spells it.
        node_id: String,
        /// How many outstanding revocations were marked reinstated.
        reinstated: u64,
    },
}

/// The `UPDATE` that reinstates a node: every outstanding revocation of its
/// `(tenant_id, node_id)`, not only the named enclave's, or a node revoked
/// twice under the old rule would stay refused by the other record. Three
/// binds, `$1..$3` in order. `occam` holds UPDATE on `node_revocations`
/// (read the GRANT after its CREATE TABLE); it is a plain UPDATE, no upsert.
pub const REINSTATE_NODE_UPDATE: &str = "UPDATE node_revocations \
     SET reinstated_at = NOW(), reinstated_by = $3 \
     WHERE tenant_id = $1 AND node_id = $2 AND reinstated_at IS NULL";

/// Reinstate the node of revoked enclave `id`, audited first.
///
/// In order: the record is read, the audit entry is **stored**, then the
/// `UPDATE`. An entry that is not stored reinstates nothing
/// ([`RevokeError::AuditUnavailable`]), as for a revocation.
///
/// # Errors
///
/// [`RevokeError::Database`] when a query fails, [`RevokeError::AuditUnavailable`]
/// when the entry was not stored. Nothing is reinstated in either case.
pub async fn reinstate(
    state: &AppState,
    id: Uuid,
    actor: &AuditActor,
) -> Result<Reinstatement, RevokeError> {
    let record: Option<(Uuid, String)> =
        sqlx::query_as("SELECT tenant_id, node_id FROM node_revocations WHERE enclave_id = $1")
            .bind(id)
            .fetch_optional(&state.db)
            .await?;
    let Some((tenant_id, node_id)) = record else {
        return Ok(Reinstatement::NotRevoked);
    };
    let outstanding: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM node_revocations \
         WHERE tenant_id = $1 AND node_id = $2 AND reinstated_at IS NULL",
    )
    .bind(tenant_id)
    .bind(&node_id)
    .fetch_one(&state.db)
    .await?;
    if outstanding == 0 {
        return Ok(Reinstatement::AlreadyReinstated);
    }

    state
        .audit_client
        .require(AuditEntry {
            tenant_id,
            actor: actor.kind.clone(),
            actor_id: actor.id.clone(),
            action: AuditAction::NodeReinstated,
            enclave_id: Some(id),
            details_plaintext: format!("node_id={node_id} outstanding={outstanding}").into_bytes(),
        })
        .await
        .map_err(|_| RevokeError::AuditUnavailable)?;

    let done = sqlx::query(REINSTATE_NODE_UPDATE)
        .bind(tenant_id)
        .bind(&node_id)
        .bind(&actor.id)
        .execute(&state.db)
        .await?;
    tracing::warn!(
        enclave_id = %id,
        tenant_id = %tenant_id,
        node_id = %node_id,
        reinstated = done.rows_affected(),
        actor = %actor.id,
        "Revoked node reinstated: its next enrolment will be admitted as a new enclave"
    );
    Ok(Reinstatement::Done {
        tenant_id,
        node_id,
        reinstated: done.rows_affected(),
    })
}

/// What one revocation did, for the route that asked to answer with.
#[derive(Debug)]
pub struct Revocation {
    /// The enclave's owner, as the `UPDATE` matched it.
    pub tenant_id: Uuid,
    /// Outstanding Attestation Results put on `revocation_list`; always
    /// `Some` since 2026-12-12 (S-LOW1212), the list written in the
    /// revocation's transaction.
    pub results_blacklisted: Option<u64>,
}

/// Why [`revoke`] revoked nothing.
#[derive(Debug)]
pub enum RevokeError {
    /// A query failed: the revocation's transaction (the row, its agent
    /// certificates, its results' `jti`) was not committed.
    Database(sqlx::Error),
    /// audit-svc did not store the `enclave.revoked` entry, so the enclave
    /// was not touched. The caller answers [`crate::rest::audit_unavailable`].
    AuditUnavailable,
}

impl std::fmt::Display for RevokeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Database(e) => write!(f, "{e}"),
            Self::AuditUnavailable => {
                f.write_str(occam_shared::audit_client::AUDIT_UNAVAILABLE_MESSAGE)
            }
        }
    }
}

impl From<sqlx::Error> for RevokeError {
    fn from(e: sqlx::Error) -> Self {
        Self::Database(e)
    }
}

/// Revoke an enclave: the one entry point behind every api-gw route that revokes.
///
/// `POST /enclaves/:id/revoke`, `DELETE /pki/certs/:cert_id`, a credential
/// revoked with `revoke_enclaves=true` and a tenant's deletion all revoke an
/// enclave. Until 2026-09-24 the first two were two implementations, and the
/// second set the status and nothing else: no `revoke_reason`, no `jti` on
/// `revocation_list` - so every Relying Party holding a cached result went on
/// trusting it - no event on the revocation streams, and an audit entry naming
/// `"dashboard"` with empty details. Both were correct from where each stood.
///
/// In order: the owner is read, the audit entry is **stored**, then
/// `occam_shared::enclave_revocation::revoke` - the row, its agent
/// certificates (S-ENCREVCERT, 2026-12-12), the outstanding results, in one
/// transaction (S-LOW1212, 2026-12-12), then the metric; the one write, which
/// enrollment-svc's sweep of enclaves stale too long calls too (2026-10-06) -
/// then this replica's stream event. Since 2026-09-28 an audit entry is
/// mandatory: when audit-svc does not store it, nothing is revoked and the
/// answer is [`RevokeError::AuditUnavailable`]. Until then the entry came
/// last, and a revocation could stand with its entry missing. A failure of any
/// of the transaction's statements revokes nothing and is
/// [`RevokeError::Database`]; until 2026-12-12 a failure of the results'
/// listing was logged after the row had committed, and never retried.
///
/// The entry therefore describes the request - the reason - and not how many
/// results the blacklist then withdrew, which is known only afterwards and is
/// logged. An `UPDATE` that matches nothing after the entry (a concurrent
/// revocation) leaves an entry with no effect: the accepted side.
///
/// `Ok(None)` is "no such enclave, not yours, or already revoked" - one answer
/// for three, so that a tenant cannot probe for identifiers it does not own.
///
/// # Errors
///
/// [`RevokeError::Database`] when a query of the revocation fails,
/// [`RevokeError::AuditUnavailable`] when the entry was not stored. Nothing
/// has been revoked in either case.
pub async fn revoke(
    state: &AppState,
    id: Uuid,
    scope: Option<Uuid>,
    reason: RevocationReason,
    actor: &AuditActor,
) -> Result<Option<Revocation>, RevokeError> {
    // Display, not Debug. `{:?}` gives `AdminRevoked`; the column feeds a
    // trigger that copies it into `revocation_list.reason`, which is CHECK
    // constrained to `admin_revoked` / `tcb_out_of_date` / ... So every
    // revocation failed with a constraint violation on a table this
    // statement does not name, and the handler reported its own query as
    // the failure. POST /enclaves/{id}/revoke had never once succeeded.
    let reason_str = reason.to_string();

    // The owner first: the entry is filed under it - an administrator carries
    // the system tenant, which owns nothing - and it has to be stored before
    // the row is touched.
    let owner: Option<Uuid> = sqlx::query_scalar(
        "SELECT tenant_id FROM enclaves \
         WHERE id = $1 AND ($2::uuid IS NULL OR tenant_id = $2) AND status != 'revoked'",
    )
    .bind(id)
    .bind(scope)
    .fetch_optional(&state.db)
    .await?;
    let Some(owner) = owner else {
        return Ok(None);
    };

    state
        .audit_client
        .require(AuditEntry {
            tenant_id: owner,
            actor: actor.kind.clone(),
            actor_id: actor.id.clone(),
            action: AuditAction::EnclaveRevoked,
            enclave_id: Some(id),
            details_plaintext: format!("reason={reason_str}").into_bytes(),
        })
        .await
        .map_err(|_| RevokeError::AuditUnavailable)?;

    // Pinned to the owner the entry names, so the row revoked is the one the
    // trail says. `revoked_by` on the `jti` rows is the acting identity; until
    // 2026-09-24 it was the caller's tenant id, which for an administrator is
    // the system tenant.
    let Some(done) = enclave_revocation::revoke(
        &state.db,
        &EnclaveRevocation {
            enclave_id: id,
            owner,
            reason: reason.clone(),
            grounds: Grounds::Requested,
            revoked_by: &actor.id,
            region: &state.region,
        },
    )
    .await?
    else {
        return Ok(None);
    };

    let _ = state.revocation_tx.send(crate::RevocationEvent {
        // Taken from the row rather than from the request context: the
        // UPDATE already matched on tenant_id, so this is the owner as the
        // database sees it.
        tenant_id: done.tenant_id,
        enclave_id: id,
        reason,
        revoked_at: Utc::now(),
    });

    Ok(Some(Revocation {
        tenant_id: done.tenant_id,
        results_blacklisted: done.results_blacklisted,
    }))
}

/// `POST /enclaves/:id/re-attest` - trigger a re-attestation.
async fn re_attest_enclave(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    request: axum::extract::Request,
) -> impl IntoResponse {
    let Some(ctx) = request.extensions().get::<TenantCtx>() else {
        return error_response(
            StatusCode::UNAUTHORIZED,
            OccamErrorCode::TenantMismatch,
            "Missing tenant context",
        );
    };
    // SECURITY: an admin acts on, or reads, any tenant's enclave; everyone
    // else stays inside their own. 4173710 widened the detail read and
    // deliberately left these narrow. That was wrong, and not by a little: an
    // admin token carries the system tenant, which owns nothing, so the narrow
    // form did not confine an admin to its own tenant, it left an
    // administrator unable to revoke, re-attest or read the history of **any**
    // enclave at all. Reported from the UI the same day, as OCCAM_ERR_005 on a
    // re-attest.
    //
    // A mutation is audited with the acting identity either way, which is what
    // makes a cross-tenant administrative action accountable rather than
    // merely possible.
    let scope = crate::rest::scope::listing_scope(
        request.extensions().get::<AuthIdentity>(),
        ctx.tenant_id,
        None,
    );

    let actor_id = crate::middleware::auth::audit_actor_id(
        request.extensions().get::<AuthIdentity>(),
        ctx.tenant_id,
    );
    let actor_type =
        crate::middleware::auth::audit_actor_type(request.extensions().get::<AuthIdentity>());

    // The owner is read first because the entry is filed under it and is
    // stored before the status changes (2026-09-28: an audit entry is
    // mandatory; until then it was written after the UPDATE, fire-and-forget).
    let owner: Result<Option<Uuid>, _> = sqlx::query_scalar(
        "SELECT tenant_id FROM enclaves \
         WHERE id = $1 AND ($2::uuid IS NULL OR tenant_id = $2) AND status IN ('verified', 'stale')",
    )
    .bind(id)
    .bind(scope)
    .fetch_optional(&state.db)
    .await;

    let result: Result<Option<RevokedRow>, _> = match owner {
        Ok(Some(owner)) => {
            if state
                .audit_client
                .require(AuditEntry {
                    // The enclave's owner as the database sees it, not the
                    // caller's context: an admin carries the system tenant,
                    // which owns nothing, so filing the entry against it would
                    // encrypt it under the wrong key and hide it from the
                    // tenant whose enclave was acted on.
                    tenant_id: owner,
                    actor: actor_type,
                    actor_id,
                    action: AuditAction::ReAttestationRequested,
                    enclave_id: Some(id),
                    details_plaintext: vec![],
                })
                .await
                .is_err()
            {
                return crate::rest::audit_unavailable();
            }
            // Pinned to the owner the entry names.
            sqlx::query_as(
                "UPDATE enclaves SET status = 'enrolled' \
                 WHERE id = $1 AND tenant_id = $2 AND status IN ('verified', 'stale') \
                 RETURNING id, tenant_id",
            )
            .bind(id)
            .bind(owner)
            .fetch_optional(&state.db)
            .await
        }
        other => other.map(|_| None),
    };

    match result {
        Ok(Some(_)) => (
            StatusCode::ACCEPTED,
            Json(serde_json::json!({"re_attest_requested": true})),
        )
            .into_response(),
        Ok(None) => error_response(
            StatusCode::NOT_FOUND,
            OccamErrorCode::EnclaveNotFound,
            "Enclave not found or in terminal state",
        ),
        Err(e) => {
            tracing::error!(error = %e, "re_attest_enclave query failed");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Internal error",
            )
        }
    }
}

/// `GET /enclaves/:id/history` - attestation history for one enclave.
async fn enclave_history(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Path(id): Path<Uuid>,
    Query(params): Query<HistoryParams>,
) -> impl IntoResponse {
    let scope = crate::rest::scope::listing_scope(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
        None,
    );
    let limit = params.limit.clamp(1, 100);
    let offset = params.offset.max(0);
    // A bound that is no instant is refused, never ignored: an ignored one
    // would answer the newest records under a period that names others.
    let period = match super::attestations::period(params.from.as_deref(), params.to.as_deref()) {
        Ok(period) => period,
        Err(why) => {
            return error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, &why);
        }
    };

    let result: Result<Vec<HistoryRow>, _> = sqlx::query_as(HISTORY_SQL)
        .bind(id)
        .bind(limit)
        .bind(offset)
        .bind(scope)
        .bind(period.from)
        .bind(period.to)
        .fetch_all(&state.db)
        .await;

    match result {
        Ok(rows) => {
            let entries: Vec<HistoryEntry> = rows.into_iter().map(Into::into).collect();
            (StatusCode::OK, Json(entries)).into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "enclave_history query failed");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Internal error",
            )
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Internal row types
// ═══════════════════════════════════════════════════════════════════════════

/// Row returned by the re-attest query.
///
/// The revocation's row is `occam_shared::enclave_revocation::revoke`'s
/// since 2026-10-06; its owner, which the audit entry is filed under (an
/// admin acts from the system tenant, which owns nothing), comes back in
/// `Revoked::tenant_id`.
#[derive(sqlx::FromRow)]
struct RevokedRow {
    #[allow(dead_code)]
    id: Uuid,
    tenant_id: Uuid,
}

#[derive(sqlx::FromRow)]
struct EnclaveRow {
    id: Uuid,
    tenant_id: Uuid,
    node_id: String,
    region: String,
    tee_type: String,
    status: String,
    last_attestation_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    policy_id: Option<Uuid>,
    tcb_status: Option<String>,
    policy_name: Option<String>,
    evaluated_policy_id: Option<Uuid>,
    evaluated_policy_name: Option<String>,
    passed_jwt: Option<String>,
    /// [`NEWEST_PASS_POSTURE_JOIN`]'s record's posture.
    passed_posture: Option<sqlx::types::Json<serde_json::Value>>,
}

/// The responses of `rows`, each with its derived role, the tenants' k8s
/// join secrets read in one query (ENC-ROLE), and its derived key custody,
/// the policies' declarations and secret counts read in one query (lot 9).
///
/// # Errors
///
/// The queries', which the caller answers as a failed read (503): a failed
/// read is never every enclave `unknown`, nor every custody `none`.
async fn responses(state: &AppState, rows: Vec<EnclaveRow>) -> Result<Vec<EnclaveResponse>, sqlx::Error> {
    let tenants: Vec<Uuid> = rows.iter().map(|r| r.tenant_id).collect();
    let joins = K8sJoins::read(&state.db, &tenants).await?;
    let policies: Vec<Uuid> = rows
        .iter()
        .filter_map(|r| super::key_custody::policy_of(r.policy_id, r.evaluated_policy_id))
        .collect();
    let custodies = KeyCustodies::read(&state.db, &policies).await?;
    Ok(rows.into_iter().map(|row| row.into_response(&joins, &custodies)).collect())
}

impl EnclaveRow {
    /// The response, its `role` derived from the node id and `joins`, the
    /// tenant's k8s join secrets, and its `key_custody` from `custodies`:
    /// no other way to build one, so no handler can list an enclave without
    /// its role or its custody.
    fn into_response(self, joins: &K8sJoins, custodies: &KeyCustodies) -> EnclaveResponse {
        let row = self;
        let measurement = row.passed_jwt.as_deref().and_then(result_measurement);
        EnclaveResponse {
            key_custody: custodies.custody(row.policy_id, row.evaluated_policy_id),
            id: row.id,
            tenant_id: row.tenant_id,
            role: joins.role(row.tenant_id, Some(&row.node_id), measurement.as_deref()),
            name: row.node_id.clone(),
            node_id: row.node_id,
            region: row.region,
            tee_type: normalize_tee_type(&row.tee_type),
            status: parse_enclave_status(&row.status),
            tcb_status: row.tcb_status.unwrap_or_else(|| "Unknown".to_string()),
            last_attestation: row.last_attestation_at,
            policy_id: row.policy_id,
            policy_name: row.policy_name,
            evaluated_policy_id: row.evaluated_policy_id,
            evaluated_policy_name: row.evaluated_policy_name,
            measurement,
            tcb_posture: posture_of(row.passed_posture),
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

#[derive(sqlx::FromRow)]
struct HistoryRow {
    id: Uuid,
    enclave_id: Uuid,
    passed: bool,
    tcb_status: String,
    created_at: DateTime<Utc>,
    latency_ms: Option<i32>,
    fail_reason: Option<String>,
    tcb_posture: Option<sqlx::types::Json<serde_json::Value>>,
    posture_compliance: Option<sqlx::types::Json<serde_json::Value>>,
}

/// A stored posture, read; `None` when absent or when it does not read as
/// one (a record is never refused for its warning).
fn posture_of(
    stored: Option<sqlx::types::Json<serde_json::Value>>,
) -> Option<occam_shared::tcb_baseline::TcbPosture> {
    stored.and_then(|v| serde_json::from_value(v.0).ok())
}

impl From<HistoryRow> for HistoryEntry {
    fn from(row: HistoryRow) -> Self {
        let status = if row.passed { "success" } else { "failure" }.to_string();
        let timestamp = row.created_at;
        let fail_code = occam_shared::fail_code::of_record(row.passed, row.fail_reason.as_deref());
        Self {
            id: row.id,
            enclave_id: row.enclave_id,
            passed: row.passed,
            status,
            tcb_status: row.tcb_status,
            created_at: row.created_at,
            timestamp,
            // Read from the record. It was a literal None, so every history
            // entry said "not measured" while attest.rs measured and stored
            // it - seen following the SDK kit on 2026-09-25, where
            // enclave_history() showed null on records seconds old.
            latency_ms: row.latency_ms.map(i64::from),
            fail_reason: row.fail_reason,
            fail_code,
            tcb_posture: posture_of(row.tcb_posture),
            // TCB-POSTURE P8b: as stored; one that does not read is none.
            posture_compliance: row.posture_compliance.and_then(|v| serde_json::from_value(v.0).ok()),
        }
    }
}

/// Normalize DB tee_type (SCREAMING_SNAKE_CASE) to frontend format (SCREAMING-KEBAB-CASE).
/// E.g. "SEV_SNP" → "SEV-SNP", "TDX_WITH_NVIDIA_GPU" → "TDX-WITH-NVIDIA-GPU"
fn normalize_tee_type(s: &str) -> String {
    crate::rest::wire_tee_type(s)
}

pub fn parse_enclave_status(s: &str) -> EnclaveStatus {
    serde_json::from_value(serde_json::Value::String(s.to_string()))
        .unwrap_or(EnclaveStatus::Enrolled)
}

/// `PUT /enclaves/:id/policy` - choose the policy evaluated at attestation.
///
/// # What this switches on
///
/// `attest.rs` runs the policy engine only when this column is non-NULL, so
/// this is the operation that puts evaluation into service for an enclave.
/// The consequence is immediate and closed: from the next attestation, a
/// report that does not satisfy the policy is refused and no Attestation
/// Result is issued. Attaching the wrong policy takes a healthy enclave out
/// of service, which is why the dashboard asks before doing it.
///
/// # Why the policy's tenant is checked
///
/// `evaluate_policy` calls the policy engine with the **enclave's** tenant,
/// and the engine's `get(tenant_id, policy_id)` is tenant-scoped. A policy
/// belonging to another tenant is therefore not "a policy that happens to be
/// elsewhere": the lookup returns 404, `evaluate_policy` answers
/// `Err(EngineFailure::Failed)`,
/// and `verify_success` becomes false for **every** attestation from then on.
/// The enclave would fail forever with nothing in its own record explaining
/// why. Refusing the write is the only place that state can be prevented.
///
/// The check is in the `UPDATE` itself and not only in the `SELECT` before
/// it, which since 2026-09-28 reads the owner the audit entry is filed under:
/// the statement is what actually enforces it, so a policy deleted between
/// the two cannot slip through. [`policy_not_attached`] exists to produce a
/// useful message.
async fn set_enclave_policy(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Path(id): Path<Uuid>,
    Json(body): Json<SetPolicyRequest>,
) -> impl IntoResponse {
    // Absent is refused; `null` detaches. See `SetPolicyRequest::policy_id`.
    let Some(requested) = body.policy_id else {
        return error_response(
            StatusCode::BAD_REQUEST,
            OccamErrorCode::ValidationFailed,
            "policy_id is required. Send null to detach the policy - omitting the field \
             would make a client bug indistinguishable from turning enforcement off.",
        );
    };
    // An admin acts on any tenant's enclave; everyone else stays in their
    // own. Scoping directly to `tenant_ctx.tenant_id` would leave an admin
    // unable to act on anything at all, since an admin token carries the
    // system tenant and the system tenant owns no enclaves.
    let scope = crate::rest::scope::listing_scope(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
        None,
    );

    // The owner, and whether this policy may go on it, read before anything
    // is written: the entry is filed under the owner and stored before the
    // column changes (2026-09-28: an audit entry is mandatory; until then it
    // was written after the UPDATE, fire-and-forget). This read only decides
    // whether there is something to audit - the UPDATE below still enforces
    // both conditions itself.
    let owner: Result<Option<Uuid>, _> = sqlx::query_scalar(
        "SELECT e.tenant_id FROM enclaves e \
         WHERE e.id = $1 AND ($3::uuid IS NULL OR e.tenant_id = $3) \
           AND ($2::uuid IS NULL OR EXISTS ( \
                 SELECT 1 FROM policies p \
                 WHERE p.id = $2 AND p.tenant_id = e.tenant_id AND p.retired_at IS NULL))",
    )
    .bind(id)
    .bind(requested)
    .bind(scope)
    .fetch_optional(&state.db)
    .await;

    let result: Result<Option<(Uuid,)>, _> = match owner {
        Ok(Some(owner)) => {
            // Audited against the owner, not the caller: an administrator
            // changing another tenant's enforcement must leave the record
            // where that tenant reads it.
            let (action, detail) = requested.map_or_else(
                || (AuditAction::EnclavePolicyCleared, "policy:none".to_string()),
                |pid| (AuditAction::EnclavePolicyAssigned, format!("policy:{pid}")),
            );
            if state
                .audit_client
                .require(AuditEntry {
                    tenant_id: owner,
                    actor: crate::middleware::auth::audit_actor_type(identity.as_ref().map(|e| &e.0)),
                    actor_id: crate::middleware::auth::audit_actor_id(
                        identity.as_ref().map(|e| &e.0),
                        tenant_ctx.tenant_id,
                    ),
                    action,
                    enclave_id: Some(id),
                    details_plaintext: detail.into_bytes(),
                })
                .await
                .is_err()
            {
                return crate::rest::audit_unavailable();
            }
            sqlx::query_as(
                "UPDATE enclaves SET policy_id = $2, updated_at = NOW() \
                 WHERE id = $1 AND tenant_id = $3 \
                   AND ($2::uuid IS NULL OR EXISTS ( \
                         SELECT 1 FROM policies p \
                         WHERE p.id = $2 AND p.tenant_id = enclaves.tenant_id \
                           AND p.retired_at IS NULL)) \
                 RETURNING tenant_id",
            )
            .bind(id)
            .bind(requested)
            .bind(owner)
            .fetch_optional(&state.db)
            .await
        }
        other => other.map(|_| None),
    };

    match result {
        Ok(Some(_)) => {
            tracing::info!(
                enclave_id = %id,
                policy_id = ?requested,
                "enclave policy set - evaluation takes effect at the next attestation"
            );

            (
                StatusCode::OK,
                Json(serde_json::json!({ "policy_id": requested })),
            )
                .into_response()
        }
        Ok(None) => policy_not_attached(&state, requested, scope).await,
        Err(e) => {
            tracing::error!(error = %e, "set_enclave_policy query failed");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Internal error",
            )
        }
    }
}

/// What [`policy_not_attached`] reads of the requested policy: whether it is
/// retired, and only within the caller's tenant (`$2`), or anywhere for an
/// administrator (`$2` NULL). S-POLLEAK (2026-11-07): until then the read
/// had no tenant filter, and a tenant learnt from the answer whether a
/// policy id existed in another tenant (400) and whether it was retired
/// (409).
pub const POLICY_STATE_SQL: &str =
    "SELECT retired_at IS NOT NULL FROM policies WHERE id = $1 AND ($2::uuid IS NULL OR tenant_id = $2)";

/// Why `set_enclave_policy` attached nothing, when its queries matched no row.
///
/// Two causes, and an administrator needs to know which: an enclave that is
/// not there, or a policy in another tenant. The second is the one that
/// looks like a working configuration. A tenant (`scope` its own id) is told
/// about its own policies only: another tenant's policy is the same 404 as
/// no policy at all (S-POLLEAK).
async fn policy_not_attached(
    state: &AppState,
    requested: Option<Uuid>,
    scope: Option<Uuid>,
) -> axum::response::Response {
    // `Some(retired)` when the policy exists, in the caller's tenant or,
    // for an administrator, anywhere.
    let policy_state = match requested {
        None => None,
        Some(pid) => match sqlx::query_scalar::<_, bool>(POLICY_STATE_SQL)
            .bind(pid)
            .bind(scope)
            .fetch_optional(&state.db)
            .await
        {
            Ok(state) => state,
            // Never "no such policy" on a failed read (F-EMPTYLIST).
            Err(e) => return crate::rest::read_unavailable("policy", &e),
        },
    };
    not_attached_answer(policy_state, scope)
}

/// The answer of [`policy_not_attached`] once the policy was read.
fn not_attached_answer(policy_state: Option<bool>, scope: Option<Uuid>) -> axum::response::Response {
    // A retired policy is attached to nothing (2026-10-05): it would refuse
    // every attestation. The policy's name is not given.
    if policy_state == Some(true) {
        return error_response(
            StatusCode::CONFLICT,
            OccamErrorCode::PolicyRetired,
            // `REFUSAL_PREFIX` first, like every refusal under a retired
            // policy; not `refusal()`, whose sentence names the policy.
            &format!(
                "{}: it admits and decides nothing, so it is attached to no enclave.",
                occam_shared::policy_retirement::REFUSAL_PREFIX
            ),
        );
    }
    // Only an administrator's read reaches another tenant's policy. A
    // tenant's own live policy means its enclave was not found.
    if policy_state.is_some() && scope.is_none() {
        error_response(
            StatusCode::BAD_REQUEST,
            OccamErrorCode::ValidationFailed,
            "That policy belongs to another tenant. Attaching it would make every \
             attestation from this enclave fail, because the policy engine is asked \
             for it under the enclave's tenant and would not find it.",
        )
    } else {
        error_response(
            StatusCode::NOT_FOUND,
            OccamErrorCode::EnclaveNotFound,
            "No such enclave, or no such policy",
        )
    }
}

/// Fable audit of 2026-11-01 (F-EMPTYLIST): an enclave or a policy that
/// cannot be read is a 503, never "No such enclave".
#[cfg(test)]
mod failed_read_tests {
    use super::*;
    use crate::rest::mrenclaves::test_state::{status_and_code, with_audit};

    #[tokio::test]
    async fn an_enclave_unread_is_a_503_not_a_404() {
        let state = with_audit(occam_shared::audit_client::AuditClient::accept_all());
        let ctx = axum::Extension(TenantCtx { tenant_id: Uuid::from_u128(7) });
        let answer = delete_enclave(State(state.clone()), ctx, None, Path(Uuid::from_u128(1))).await.into_response();
        assert_eq!(status_and_code(answer).await, (StatusCode::SERVICE_UNAVAILABLE, "OCCAM_ERR_012".to_owned()));
        let answer = policy_not_attached(&state, Some(Uuid::from_u128(2)), Some(Uuid::from_u128(7))).await;
        assert_eq!(status_and_code(answer).await, (StatusCode::SERVICE_UNAVAILABLE, "OCCAM_ERR_012".to_owned()));
    }

    /// The review of 2026-12-05: a count that cannot be read is the
    /// listing's 503, never `total: 0`. The count is the listing's first
    /// read, so with no database the answer is its `read_unavailable`.
    ///
    /// To watch it fail: give `count_enclaves` its `.unwrap_or((0,))` back
    /// (the listing then goes on to the page's read and answers its 500).
    #[tokio::test]
    async fn a_count_unread_is_a_503_not_a_total_of_zero() {
        let state = with_audit(occam_shared::audit_client::AuditClient::accept_all());
        let failed = count_enclaves(&state, None, None, None, None, None, None).await;
        assert!(failed.is_err(), "a failed count is an error, not 0");
        let mut request = axum::extract::Request::new(axum::body::Body::empty());
        request.extensions_mut().insert(TenantCtx { tenant_id: Uuid::from_u128(7) });
        let params: ListParams = serde_json::from_value(serde_json::json!({})).expect("no filter");
        let answer = list_enclaves(State(state), Query(params), request).await.into_response();
        assert_eq!(status_and_code(answer).await, (StatusCode::SERVICE_UNAVAILABLE, "OCCAM_ERR_012".to_owned()));
    }
}

/// ENCLAVE-PAGE (2026-11-28): the listing's `key_mode` filter.
#[cfg(test)]
mod key_mode_filter_tests {
    use super::*;

    /// The four values in any case, trimmed; empty is no filter; anything
    /// else refused with the values named.
    #[test]
    fn the_key_mode_filter_takes_four_values_and_refuses_the_rest() {
        assert_eq!(key_mode_filter(None), Ok(None));
        assert_eq!(key_mode_filter(Some("  ")), Ok(None));
        for value in KEY_MODE_FILTERS {
            assert_eq!(key_mode_filter(Some(value)), Ok(Some(value)));
            assert_eq!(key_mode_filter(Some(&format!(" {} ", value.to_uppercase()))), Ok(Some(value)));
        }
        for bad in ["none", "wholes", "operator", "split,whole"] {
            let message = key_mode_filter(Some(bad)).expect_err("refused");
            assert!(message.contains("undeclared") && message.contains(bad), "{message}");
        }
    }

    /// The three declared modes are `rest::key_mode::KEY_MODES`, the fourth
    /// the absence; the predicate reads the policy `key_custody` reads
    /// (attached, else evaluated) through the one rule, at the parameter
    /// it is given, in both the count and the page.
    #[test]
    fn the_predicate_reads_the_custody_policy_through_the_one_rule() {
        assert_eq!(&KEY_MODE_FILTERS[..3], &super::super::key_mode::KEY_MODES[..]);
        assert_eq!(KEY_MODE_FILTERS[3], "undeclared");
        let p = key_mode_predicate(7);
        assert!(p.starts_with("($7::text IS NULL OR ($7 = 'undeclared' AND "), "{p}");
        assert!(p.contains("x.policy_id = COALESCE(e.policy_id, ar.policy_id)"), "{p}");
        assert!(p.contains("k.policy_id = COALESCE(e.policy_id, ar.policy_id)"), "{p}");
        assert!(p.ends_with(" = $7)"), "{p}");
        let source = include_str!("enclaves.rs");
        assert!(source.contains("key_mode_predicate(5)") && source.contains("key_mode_predicate(7)"));
        // Read with its whitespace folded, so that neither the indentation nor a
        // checkout's line endings are part of what is held.
        let flat = source.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(flat.contains(
            "LEFT JOIN attestation_records ar ON ar.id = e.last_attestation_id \\ {NEWEST_PASS_POSTURE_JOIN} \\ WHERE ($1::uuid IS NULL"
        ));
    }
}

#[cfg(test)]
mod history_tests {
    use super::{HistoryEntry, HistoryRow};
    use occam_shared::fail_code::FailCode;

    #[test]
    fn a_history_entry_carries_the_recorded_latency() {
        let row = |latency_ms| HistoryRow {
            id: uuid::Uuid::nil(),
            enclave_id: uuid::Uuid::nil(),
            passed: true,
            tcb_status: "NotPublished".to_string(),
            created_at: chrono::Utc::now(),
            latency_ms,
            fail_reason: None,
            tcb_posture: None,
            posture_compliance: None,
        };
        assert_eq!(HistoryEntry::from(row(Some(42))).latency_ms, Some(42));
        assert_eq!(HistoryEntry::from(row(None)).latency_ms, None);
    }

    /// The stored reason reaches the entry, and a pass carries none. attest.rs
    /// wrote it from 2026-09-16 and no route read it until 2026-09-26.
    #[test]
    fn a_history_entry_carries_the_refusal_reason() {
        const REASON: &str = "the measurement's root filesystem was not established \
                              as dm-verity-measured at registration";
        let row = |passed, fail_reason: Option<&str>| HistoryRow {
            id: uuid::Uuid::nil(),
            enclave_id: uuid::Uuid::nil(),
            passed,
            tcb_status: "NotPublished".to_string(),
            created_at: chrono::Utc::now(),
            latency_ms: Some(7),
            fail_reason: fail_reason.map(str::to_owned),
            tcb_posture: None,
            posture_compliance: None,
        };
        let failed = HistoryEntry::from(row(false, Some(REASON)));
        assert_eq!(failed.status, "failure");
        assert_eq!(failed.fail_reason.as_deref(), Some(REASON));
        let passed = HistoryEntry::from(row(true, None));
        assert_eq!(passed.fail_reason, None);
        // On the wire it is present and null on a pass, not omitted: the
        // OpenAPI document declares it as a nullable property of every entry.
        let json = serde_json::to_value(&passed).unwrap();
        assert!(json.get("fail_reason").is_some_and(serde_json::Value::is_null));
    }

    /// The code of the stored reason reaches the entry beside it, computed
    /// when read: the rule's on a refusal, `unclassified` on one recorded
    /// without a reason, none on a pass (F-CODES, 2026-10-06).
    #[test]
    fn a_history_entry_carries_the_code_of_its_refusal() {
        let row = |passed, fail_reason: Option<&str>| HistoryRow {
            id: uuid::Uuid::nil(),
            enclave_id: uuid::Uuid::nil(),
            passed,
            tcb_status: "NotPublished".to_string(),
            created_at: chrono::Utc::now(),
            latency_ms: Some(7),
            fail_reason: fail_reason.map(str::to_owned),
            tcb_posture: None,
            posture_compliance: None,
        };
        let tcb = HistoryEntry::from(row(false, Some("TCB status not acceptable per policy")));
        assert_eq!(tcb.fail_code, Some(FailCode::TcbStatusNotAccepted));
        let json = serde_json::to_value(&tcb).unwrap();
        assert_eq!(json["fail_code"], "tcb_status_not_accepted");
        let bare = HistoryEntry::from(row(false, None));
        assert_eq!(bare.fail_code, Some(FailCode::Unclassified));
        let passed = HistoryEntry::from(row(true, None));
        assert_eq!(passed.fail_code, None);
        let json = serde_json::to_value(&passed).unwrap();
        assert!(json.get("fail_code").is_some_and(serde_json::Value::is_null), "{json}");
    }
}

#[cfg(test)]
mod revoke_request_tests {
    use super::{RevokeRequest, SUPERSEDED_REFUSAL};
    use occam_shared::RevocationReason;

    /// One sentence, as the caller reads it: the first version kept a run of
    /// spaces where a line continuation had been lost (2026-09-28).
    #[test]
    fn the_superseded_refusal_is_one_clean_sentence() {
        assert!(!SUPERSEDED_REFUSAL.contains("  ") && !SUPERSEDED_REFUSAL.contains('\n'));
        assert!(SUPERSEDED_REFUSAL.contains("certificate; give"));
    }

    /// `superseded` is the service's own reason for a certificate a renewal
    /// replaced; a caller giving it is refused, every other reason is taken.
    #[test]
    fn superseded_is_not_a_reason_a_caller_may_give() {
        let given = |reason| RevokeRequest { reason }.refusal();
        assert!(given(RevocationReason::Superseded).is_some());
        for reason in [
            RevocationReason::AdminRevoked,
            RevocationReason::TcbOutOfDate,
            RevocationReason::TcbRevoked,
            RevocationReason::StaleHeartbeat,
            RevocationReason::PolicyViolation,
        ] {
            assert!(given(reason).is_none());
        }
    }
}

#[cfg(test)]
mod policy_assignment_tests {
    use super::SetPolicyRequest;

    /// Detaching has to be said, not implied by silence.
    ///
    /// `policy_id` carries no `#[serde(default)]` on purpose. A body that
    /// omits the field is refused, and only an explicit `null` detaches.
    /// Without that distinction a client with a bug - a form that forgets to
    /// include the field, a serialiser that drops nulls - would silently turn
    /// policy evaluation off for an enclave, and the result reads as an
    /// enclave that passes everything rather than as an error.
    /// The two must stay distinguishable, and this test is why they are.
    ///
    /// It was written asserting that serde refuses a missing `Option` field.
    /// It does not - the derive fills one with `None` unasked - so `{}` and
    /// `{"policy_id": null}` parsed identically and the second detaches the
    /// policy. A client that dropped the field would have turned enforcement
    /// off for an enclave, and the result reads as an enclave that passes
    /// everything rather than as an error. The double option is what makes
    /// the difference visible; the handler refuses the absent case.
    #[test]
    fn omitting_the_field_is_not_the_same_as_sending_null() {
        let explicit: SetPolicyRequest = serde_json::from_str(r#"{"policy_id": null}"#)
            .expect("an explicit null is a valid detach");
        assert_eq!(
            explicit.policy_id,
            Some(None),
            "an explicit null must arrive as a present field holding nothing"
        );

        let omitted: SetPolicyRequest =
            serde_json::from_str("{}").expect("an absent field parses; the handler refuses it");
        assert_eq!(
            omitted.policy_id, None,
            "an absent field must be distinguishable from an explicit null"
        );

        assert_ne!(
            explicit.policy_id, omitted.policy_id,
            "if these collapse, a client that drops the field silently disables enforcement"
        );
    }

    /// A uuid round-trips as the policy to attach.
    #[test]
    fn a_policy_id_is_read_as_given() {
        let id = "3f2a9c14-7b58-4e21-9f0d-6c8b1a2d4e59";
        let body: SetPolicyRequest = serde_json::from_str(&format!(r#"{{"policy_id": "{id}"}}"#))
            .expect("a uuid is a valid policy_id");
        assert_eq!(
            body.policy_id.flatten().map(|u| u.to_string()).as_deref(),
            Some(id)
        );
    }

    /// Reinstating is a plain UPDATE of one node's outstanding revocations,
    /// on a table whose grant allows it.
    #[test]
    fn reinstating_is_a_plain_update_of_one_nodes_outstanding_revocations() {
        let sql = super::REINSTATE_NODE_UPDATE;
        assert!(sql.starts_with("UPDATE node_revocations"), "{sql}");
        assert!(!sql.contains("ON CONFLICT"), "an upsert needs a grant `occam` may lack");
        for pinned in ["tenant_id = $1", "node_id = $2", "reinstated_at IS NULL", "reinstated_by = $3"] {
            assert!(sql.contains(pinned), "{sql} lacks {pinned}");
        }
        // The grant the statement and the trigger need, read from the schema
        // rather than assumed: a superuser test run cannot see a grant.
        let schema = occam_shared::schema_fixture::SCHEMA;
        assert_eq!(
            occam_shared::schema_fixture::granted(schema, "occam_api_gw", "node_revocations"),
            occam_shared::schema_fixture::set(&["SELECT", "INSERT", "UPDATE"])
        );
    }

    /// The two audit actions are distinct on the wire.
    ///
    /// Detaching turns evaluation off - an assouplissement. Recording it under
    /// the same name as an attachment would make it unfindable in the log
    /// without reading the detail of every line, which is the state the
    /// MRENCLAVE pair was split to avoid.
    #[test]
    fn attaching_and_detaching_are_separate_audit_actions() {
        use occam_shared::AuditAction;
        assert_eq!(
            AuditAction::EnclavePolicyAssigned.to_string(),
            "enclave.policy_assigned"
        );
        assert_eq!(
            AuditAction::EnclavePolicyCleared.to_string(),
            "enclave.policy_cleared"
        );
        assert_ne!(
            AuditAction::EnclavePolicyAssigned.to_string(),
            AuditAction::EnclavePolicyCleared.to_string()
        );
    }
}

#[cfg(test)]
mod role_tests {
    use super::{EnclaveRow, K8sJoins, KeyCustodies};

    fn row(node_id: &str) -> EnclaveRow {
        EnclaveRow {
            id: uuid::Uuid::nil(),
            tenant_id: uuid::Uuid::nil(),
            node_id: node_id.to_string(),
            region: "eu-west-gra".to_string(),
            tee_type: "SEV_SNP".to_string(),
            status: "verified".to_string(),
            last_attestation_at: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            policy_id: None,
            tcb_status: None,
            policy_name: None,
            evaluated_policy_id: None,
            evaluated_policy_name: None,
            passed_jwt: None,
            passed_posture: None,
        }
    }

    /// The listing and the detail carry each enclave's role, derived by the
    /// shared rule from its node id and its tenant's join secrets (ENC-ROLE).
    #[test]
    fn an_enclave_carries_its_derived_role() {
        const IMAGE_NODE: &str = "N_occam-image-0123456789ab-89abcdef_7ae8d0156fe927a1f7fe4cab0c0f88ac";
        let joins = K8sJoins::from_rows([(uuid::Uuid::nil(), "0123456789ab-k8s-join".to_string())]);
        let none = K8sJoins::default();
        let cases = [
            (IMAGE_NODE, &joins, "k8s_node"),
            (IMAGE_NODE, &none, "cvm_image"),
            ("N_occam-disk-bound-node_7ae8d0156fe927a1f7fe4cab0c0f88ac", &joins, "disk_bound_node"),
            ("N_occam-tdx-lab_7ae8d0156fe927a1f7fe4cab0c0f88ac", &joins, "lab"),
            ("N_occam-openstack-vm-snp-1-0123456789ab_7ae8d0156fe927a1f7fe4cab0c0f88ac", &joins, "cvm_nova"),
            ("N_occam-nova-image-0123456789ab-89abcdef_7ae8d0156fe927a1f7fe4cab0c0f88ac", &joins, "cvm_nova_image"),
            ("N_occam-vm-krillbox-1-0123456789ab_7ae8d0156fe927a1f7fe4cab0c0f88ac", &joins, "cvm_agent"),
            ("N_node-42_21077b78eb2286cb1a9435339bf8fb2c", &joins, "unknown"),
        ];
        for (node, joins, want) in cases {
            let json = serde_json::to_value(row(node).into_response(joins, &KeyCustodies::default())).unwrap();
            assert_eq!(json["role"], want, "{node}");
        }
        // CH-ROLE (2026-12-01): the same image node whose newest passing
        // result names one of its tenant's Cloud Hypervisor values.
        let m = "b3".repeat(48);
        let ch = K8sJoins::from_fact_rows([(uuid::Uuid::nil(), m.clone(), "cloud_hypervisor".to_string())]);
        let payload = serde_json::json!({ "cpu_claims": { "measurement": m } }).to_string();
        let mut r = row(IMAGE_NODE);
        r.passed_jwt = Some(format!("e30.{}.c2ln", occam_shared::crypto::base64url_encode(payload.as_bytes())));
        let json = serde_json::to_value(r.into_response(&ch, &KeyCustodies::default())).unwrap();
        assert_eq!((json["role"].as_str(), json["measurement"].as_str()), (Some("cvm_ch_image"), Some(m.as_str())));
        let json = serde_json::to_value(row(IMAGE_NODE).into_response(&ch, &KeyCustodies::default())).unwrap();
        assert_eq!(json["role"], "cvm_image", "never passed: no measurement, no Cloud Hypervisor fact");
    }

    /// The listing and the detail carry the measurement the enclave's newest
    /// passing result names, lowercase, and null when it never passed
    /// (2026-11-09).
    #[test]
    fn an_enclave_carries_the_measurement_of_its_newest_passing_result() {
        const NODE: &str = "N_node-42_21077b78eb2286cb1a9435339bf8fb2c";
        let payload = serde_json::json!({ "cpu_claims": { "measurement": "AB".repeat(48) } }).to_string();
        let jwt = format!("e30.{}.c2ln", occam_shared::crypto::base64url_encode(payload.as_bytes()));
        let (joins, custodies) = (K8sJoins::default(), KeyCustodies::default());
        let mut r = row(NODE);
        r.passed_jwt = Some(jwt);
        let json = serde_json::to_value(r.into_response(&joins, &custodies)).unwrap();
        assert_eq!(json["measurement"], "ab".repeat(48));
        let json = serde_json::to_value(row(NODE).into_response(&joins, &custodies)).unwrap();
        assert!(json["measurement"].is_null(), "never passed: null, never omitted");
    }

    /// The listing and the detail carry each enclave's key custody, read
    /// from its attached policy, else from the one that decided its last
    /// attestation (lot 9).
    #[test]
    fn an_enclave_carries_its_derived_key_custody() {
        const NODE: &str = "N_node-42_21077b78eb2286cb1a9435339bf8fb2c";
        let (attached, evaluated) = (uuid::Uuid::from_bytes([1; 16]), uuid::Uuid::from_bytes([2; 16]));
        let custodies = KeyCustodies::from_rows([
            (attached, Some("customer".to_string()), 0, 0),
            (evaluated, Some("split".to_string()), 1, 2),
        ]);
        let joins = K8sJoins::default();
        let mut r = row(NODE);
        r.evaluated_policy_id = Some(evaluated);
        let json = serde_json::to_value(r.into_response(&joins, &custodies)).unwrap();
        assert_eq!(json["key_custody"]["mode"], "whole");
        assert_eq!(json["key_custody"]["policy_id"], evaluated.to_string());
        assert_eq!(json["key_custody"]["whole_secrets"], 1);
        assert_eq!(json["key_custody"]["share_secrets"], 2);
        assert_eq!(json["key_custody"]["derived_not_attested"], true);
        let mut r = row(NODE);
        r.policy_id = Some(attached);
        r.evaluated_policy_id = Some(evaluated);
        let json = serde_json::to_value(r.into_response(&joins, &custodies)).unwrap();
        assert_eq!(json["key_custody"]["mode"], "customer");
        assert_eq!(json["key_custody"]["declared_mode"], "customer");
        let json = serde_json::to_value(row(NODE).into_response(&joins, &custodies)).unwrap();
        assert_eq!(json["key_custody"]["mode"], "none");
        assert_eq!(json["key_custody"]["policy_id"], serde_json::Value::Null);
    }
}

/// S-POLLEAK (the review of 2026-11-07): `PUT /enclaves/{id}/policy` told a
/// tenant whether a policy id existed in another tenant (400) and whether it
/// was retired (409). A tenant now gets the 404 of no policy for both.
#[cfg(test)]
mod polleak_tests {
    use super::*;
    use crate::rest::mrenclaves::test_state::{status_and_code, with_audit};

    const TENANT: Uuid = Uuid::from_u128(7);

    /// The answer once the policy is read: an administrator is told which
    /// cause; a tenant is told about its own retired policy and nothing else.
    #[tokio::test]
    async fn a_tenant_learns_nothing_of_another_tenants_policy() {
        let status = |r: axum::response::Response| r.status();
        assert_eq!(status(not_attached_answer(Some(false), None)), StatusCode::BAD_REQUEST);
        assert_eq!(status(not_attached_answer(Some(true), None)), StatusCode::CONFLICT);
        assert_eq!(status(not_attached_answer(None, None)), StatusCode::NOT_FOUND);
        // A tenant's read finds only its own: a live one means the enclave
        // was not found, a retired one is its own to know.
        assert_eq!(status(not_attached_answer(Some(false), Some(TENANT))), StatusCode::NOT_FOUND);
        assert_eq!(status(not_attached_answer(Some(true), Some(TENANT))), StatusCode::CONFLICT);
        assert_eq!(status(not_attached_answer(None, Some(TENANT))), StatusCode::NOT_FOUND);
        let (_, code) = status_and_code(not_attached_answer(Some(false), Some(TENANT))).await;
        let (_, none) = status_and_code(not_attached_answer(None, Some(TENANT))).await;
        assert_eq!(code, none, "another tenant's policy told apart from none");
    }

    /// The read is scoped by the caller's tenant in the statement itself.
    #[test]
    fn the_policy_read_is_scoped_to_the_callers_tenant() {
        assert!(POLICY_STATE_SQL.contains("AND ($2::uuid IS NULL OR tenant_id = $2)"));
    }

    /// The whole path on a real PostgreSQL: another tenant's retired and
    /// live policies answer a tenant 404, as no policy does; an
    /// administrator is still told which.
    ///
    /// ```sh
    /// OCCAM_TEST_DATABASE_URL=postgres://postgres@<host>:5432/postgres \
    ///     cargo test -p occam-api-gw --bins -- --ignored polleak_tests
    /// ```
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the doc comment"]
    async fn pg_another_tenants_policy_is_a_404_for_a_tenant() {
        use sqlx::postgres::PgPoolOptions;
        const SCHEMA: &str = occam_shared::schema_fixture::SCHEMA;
        let url = std::env::var("OCCAM_TEST_DATABASE_URL")
            .expect("OCCAM_TEST_DATABASE_URL: this test was asked for and has no database");
        let name = format!("occam_polleak_{}", Uuid::new_v4().simple());
        let admin = PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connects");
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&admin).await.expect("a database");
        let base = url.rsplit_once('/').map_or(url.as_str(), |(b, _)| b).to_owned();
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&format!("{base}/{name}"))
            .await
            .expect("connects to the new database");
        for stmt in occam_shared::schema_fixture::ddl(SCHEMA) {
            sqlx::query(sqlx::AssertSqlSafe(&*stmt)).execute(&pool).await.unwrap_or_else(|e| panic!("{e}: {stmt}"));
        }
        let mut policy_of = Vec::new();
        for (tenant, retired) in [(Uuid::new_v4(), true), (Uuid::new_v4(), false), (TENANT, true)] {
            let s = tenant.simple().to_string();
            sqlx::query(
                "INSERT INTO tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref) \
                 VALUES ($1, $2, 'eu-west-gra', $3, $4) ON CONFLICT (id) DO NOTHING",
            )
            .bind(tenant)
            .bind(format!("t-{s}"))
            .bind(format!("T_{s}_ENC"))
            .bind(format!("T_{s}_PKI"))
            .execute(&pool)
            .await
            .expect("the tenant");
            let id: Uuid = sqlx::query_scalar(
                "INSERT INTO policies (tenant_id, name, tee_types, mrenclave_whitelist_enc, \
                 mrsigner_whitelist_enc, created_by, retired_at) \
                 VALUES ($1, 'p', ARRAY['SEV_SNP'], $2, $2, 'test', CASE WHEN $3 THEN NOW() END) RETURNING id",
            )
            .bind(tenant)
            .bind(vec![0_u8])
            .bind(retired)
            .fetch_one(&pool)
            .await
            .expect("a policy");
            policy_of.push(id);
        }
        let mut state = with_audit(occam_shared::audit_client::AuditClient::accept_all());
        state.db = pool.clone();
        let ask = |pid: Uuid, scope: Option<Uuid>| {
            let state = state.clone();
            async move { status_and_code(policy_not_attached(&state, Some(pid), scope).await).await }
        };
        let (absent_status, absent_code) = ask(Uuid::new_v4(), Some(TENANT)).await;
        assert_eq!(absent_status, StatusCode::NOT_FOUND);
        for other in [policy_of[0], policy_of[1]] {
            assert_eq!(
                ask(other, Some(TENANT)).await,
                (absent_status, absent_code.clone()),
                "another tenant's policy told apart from none"
            );
        }
        assert_eq!(ask(policy_of[2], Some(TENANT)).await.0, StatusCode::CONFLICT, "its own retired policy");
        assert_eq!(ask(policy_of[0], None).await.0, StatusCode::CONFLICT, "the administrator's view");
        assert_eq!(ask(policy_of[1], None).await.0, StatusCode::BAD_REQUEST, "the administrator's view");
        pool.close().await;
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!("DROP DATABASE IF EXISTS {name}"))).execute(&admin).await;
    }
}

/// TCB-POSTURE P3b: the listing's posture, read from the newest passing
/// record the gauge counts, and its `tcb_posture` filter.
#[cfg(test)]
mod posture_tests {
    use super::*;

    /// The four values exactly, trimmed; empty is no filter; anything else
    /// refused with the values named.
    #[test]
    fn the_posture_filter_takes_four_values_and_refuses_the_rest() {
        assert_eq!(posture_filter(None), Ok(None));
        assert_eq!(posture_filter(Some("  ")), Ok(None));
        for value in POSTURE_FILTERS {
            assert_eq!(posture_filter(Some(value)), Ok(Some(value)));
            assert_eq!(posture_filter(Some(&format!(" {value} "))), Ok(Some(value)));
        }
        for bad in ["Behind", "vulnerable", "current,behind", "none"] {
            let message = posture_filter(Some(bad)).expect_err("refused");
            assert!(message.contains("not_assessed") && message.contains(bad), "{message}");
        }
        assert_eq!(&POSTURE_FILTERS[..3], &["current", "behind", "unknown"]);
    }

    /// The join reads the record the gauge reads: its `WHERE` and its
    /// `ORDER BY`, aliases aside; the predicate the gauge's `COALESCE`.
    #[test]
    fn the_join_reads_the_record_the_gauge_counts() {
        let gauge = occam_shared::metrics::ENCLAVES_BY_POSTURE_SQL.replace("ar.", "r.");
        let gauge = gauge.split_whitespace().collect::<Vec<_>>().join(" ");
        let join = NEWEST_PASS_POSTURE_JOIN.split_whitespace().collect::<Vec<_>>().join(" ");
        let core = "WHERE r.enclave_id = e.id AND r.result = 'pass' ORDER BY r.attested_at DESC LIMIT 1)";
        assert!(gauge.contains(core), "{gauge}");
        assert!(join.contains(core), "{join}");
        assert!(gauge.contains("COALESCE(p.verdict, 'not_assessed')"), "{gauge}");
        assert!(gauge.contains("r.tcb_posture->>'verdict' AS verdict"), "{gauge}");
        let p = posture_predicate(8);
        assert_eq!(p, "($8::text IS NULL OR COALESCE(pp.tcb_posture->>'verdict', 'not_assessed') = $8)");
        let source = include_str!("enclaves.rs");
        let production = source.split("mod posture_tests").next().unwrap_or_default();
        assert!(production.contains("posture_predicate(6)") && production.contains("posture_predicate(8)"));
        assert_eq!(production.matches("pp.tcb_posture AS passed_posture").count(), 2, "the listing and the detail");
    }

    fn row(passed_posture: Option<serde_json::Value>) -> EnclaveRow {
        EnclaveRow {
            id: Uuid::from_u128(1),
            tenant_id: Uuid::from_u128(2),
            node_id: "node-1".to_owned(),
            region: "eu-west-gra".to_owned(),
            tee_type: "SEV_SNP".to_owned(),
            status: "verified".to_owned(),
            last_attestation_at: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            policy_id: None,
            tcb_status: None,
            policy_name: None,
            evaluated_policy_id: None,
            evaluated_policy_name: None,
            passed_jwt: None,
            passed_posture: passed_posture.map(sqlx::types::Json),
        }
    }

    /// The stored posture reaches the response, present and null when none,
    /// and a stored value that does not read is null, never a refusal.
    #[test]
    fn the_response_carries_the_newest_pass_posture() {
        let behind = serde_json::json!({"baseline": null, "generation": "Turin",
            "level": "lowest_of_committed_launch_signing", "verdict": "behind",
            "advisories": [{"id": "AMD-SB-3059", "status": "behind", "missing": {"snp": 8}}]});
        let none = row(None).into_response(&K8sJoins::default(), &KeyCustodies::default());
        assert!(none.tcb_posture.is_none());
        let json = serde_json::to_value(&none).expect("json");
        assert!(json.get("tcb_posture").is_some_and(serde_json::Value::is_null), "{json}");
        let got = row(Some(behind.clone())).into_response(&K8sJoins::default(), &KeyCustodies::default());
        let p = got.tcb_posture.expect("a posture");
        assert_eq!(p.verdict, occam_shared::tcb_baseline::PostureVerdict::Behind);
        assert_eq!(serde_json::to_value(&p).expect("json"), behind);
        let junk = row(Some(serde_json::json!({"verdict": "vulnerable"})))
            .into_response(&K8sJoins::default(), &KeyCustodies::default());
        assert!(junk.tcb_posture.is_none());
    }

    /// The history takes `?from=` and `?to=` and reads them with the
    /// listing's one function, refusing a bad one before the query; its
    /// statement bounds `attested_at` itself, `from` inclusive and `to`
    /// exclusive, and binds both. Read in the handler's source, since the
    /// handler runs only against a database.
    ///
    /// To watch it fail: drop `.bind(period.to)` from the handler.
    #[test]
    fn the_history_is_bounded_by_the_period_asked() {
        let params: super::HistoryParams = serde_json::from_value(serde_json::json!({
            "from": "2026-03-01T10:00:00Z", "to": "2026-03-01T12:00:00Z"
        }))
        .expect("the history's parameters");
        assert_eq!((params.offset, params.limit), (0, 50));
        assert_eq!(params.from.as_deref(), Some("2026-03-01T10:00:00Z"));
        assert_eq!(params.to.as_deref(), Some("2026-03-01T12:00:00Z"));
        for needed in [
            "AND ($5::timestamptz IS NULL OR attested_at >= $5)",
            "AND ($6::timestamptz IS NULL OR attested_at < $6)",
            "ORDER BY attested_at DESC LIMIT $2 OFFSET $3",
        ] {
            let sql = super::HISTORY_SQL.split_whitespace().collect::<Vec<_>>().join(" ");
            assert!(sql.contains(needed), "{needed:?} is not in {sql}");
        }
        let src = include_str!("enclaves.rs");
        let start = src.find("async fn enclave_history(").expect("the handler");
        let body = &src[start..];
        let body = &body[..body.find("\n}").expect("the handler's end")];
        let compact: String = body.split_whitespace().collect();
        for needed in [
            "Query(params):Query<HistoryParams>",
            "super::attestations::period(params.from.as_deref(),params.to.as_deref())",
            "StatusCode::BAD_REQUEST,OccamErrorCode::ValidationFailed,&why",
            "sqlx::query_as(HISTORY_SQL).bind(id).bind(limit).bind(offset).bind(scope).bind(period.from).bind(period.to).fetch_all(",
        ] {
            assert!(compact.contains(needed), "the history's handler lacks {needed}");
        }
    }

    /// A history entry carries its record's posture, present and null on a
    /// record without one.
    #[test]
    fn a_history_entry_carries_its_posture() {
        let at = Utc::now();
        let entry = |p: Option<serde_json::Value>| {
            HistoryEntry::from(HistoryRow {
                id: Uuid::nil(),
                enclave_id: Uuid::nil(),
                passed: true,
                tcb_status: "NotPublished".to_owned(),
                created_at: at,
                latency_ms: None,
                fail_reason: None,
                tcb_posture: p.map(sqlx::types::Json),
                posture_compliance: None,
            })
        };
        let current = serde_json::json!({"baseline": null, "level": "intel_tcb_level",
            "verdict": "current", "advisories": []});
        assert_eq!(
            entry(Some(current)).tcb_posture.map(|p| p.verdict),
            Some(occam_shared::tcb_baseline::PostureVerdict::Current)
        );
        let json = serde_json::to_value(entry(None)).expect("json");
        assert!(json.get("tcb_posture").is_some_and(serde_json::Value::is_null), "{json}");
        let source = include_str!("enclaves.rs");
        assert!(source.contains("latency_ms, fail_reason, tcb_posture \\"), "the history reads the column");
    }
}
