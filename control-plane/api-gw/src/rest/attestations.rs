//! Attestation history and JWT retrieval endpoints.
//!
//! ```text
//! GET    /attestations         - list attestation records for the tenant
//! DELETE /attestations         - purge ALL attestation records for the tenant
//! GET    /attestations/:id    - single attestation record detail
//! GET    /attestations/:id/jwt - retrieve the signed JWT for an attestation
//! ```
//!
//! **RLS:** All queries are scoped to the calling tenant via
//! `SET app.tenant_id`.
//!
//! A record carries `fail_code` beside `fail_reason` since 2026-10-06
//! (F-CODES): `occam_shared::fail_code`, computed when read, and the listing
//! filters on it (`?fail_code=`). Written on the workstation, not built.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use occam_shared::audit_client::AuditEntry;
use occam_shared::enclave_role::EnclaveRole;
use occam_shared::fail_code::FailCode;
use occam_shared::tcb_baseline::PostureVerdict;
use occam_shared::{ActorType, AuditAction, OccamErrorCode, TcbStatus};

use crate::middleware::auth::AuthIdentity;
use crate::middleware::tenant_ctx::TenantCtx;
use crate::AppState;

use super::enclave_roles::{EnclaveMeasurements, K8sJoins};
use super::error_response;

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
    /// Substring match on the enclave's `node_id`, case-insensitive.
    pub search: Option<String>,
    /// Exact TEE type, in either spelling - `SEV-SNP` and `SEV_SNP` both work.
    pub tee_type: Option<String>,
    /// Outcome: `pass` or `fail`. `success` / `failure` are accepted too,
    /// because that is what the dashboard's own status vocabulary uses.
    pub status: Option<String>,
    /// Column to order by. An unrecognised name falls back to `attested_at`.
    pub sort_by: Option<String>,
    /// `asc`, or descending for anything else.
    pub sort_order: Option<String>,
    /// Refusals of one kind: a [`FailCode`], spelled as `fail_code` is
    /// (`measurement_not_whitelisted`, `unclassified`, …). Only a failed
    /// record has a code, so this lists refusals alone. Anything that is not
    /// a code is a 400, never an ignored filter: a filter dropped in silence
    /// shows every record under a heading that says it shows some.
    pub fail_code: Option<String>,
    /// Records of one TCB posture verdict (TCB-POSTURE P3, 2026-11-30):
    /// `current`, `behind` or `unknown`, read from the record's stored
    /// `tcb_posture`. A record without one (before the field, a refusal by
    /// the verifier) matches none. Anything else is a 400.
    pub tcb_posture: Option<String>,
    /// Records whose posture names this bulletin or advisory `behind`
    /// (`AMD-SB-3059`, `INTEL-SA-01234`; TCB-POSTURE P3). 1 to 64 characters
    /// of `A-Z a-z 0-9 -`, else a 400.
    pub advisory: Option<String>,
    /// The records of one enclave, by its id (TCB-POSTURE P3b). Read as text
    /// and parsed here, so that a value that is not a UUID is this service's
    /// 400 `OCCAM_ERR_014`, not the query extractor's.
    pub enclave_id: Option<String>,
    /// Records by the outcome of a report-only TCB posture requirement
    /// (TCB-POSTURE P8b): `non_compliant` (judged and not met, never a
    /// refusal for that) or `compliant` (judged and met). A record without
    /// an outcome (no such requirement, a record of before) matches
    /// neither. Anything else is a 400.
    pub posture_compliance: Option<String>,
    /// Only the records attested at or after this instant (RFC 3339,
    /// inclusive). Read as text and parsed by [`period`], so that a value
    /// that is no instant is this service's 400 `OCCAM_ERR_014` naming the
    /// field, never a filter dropped in silence.
    pub from: Option<String>,
    /// Only the records attested before this instant (RFC 3339, exclusive),
    /// so that two periods that share a bound share no record.
    pub to: Option<String>,
}

/// The period a reading of attestation records asks for, on `attested_at`:
/// `from` inclusive, `to` exclusive, either absent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Period {
    /// The first instant read.
    pub from: Option<DateTime<Utc>>,
    /// The first instant no longer read.
    pub to: Option<DateTime<Utc>>,
}

/// The period `?from=` and `?to=` name, for the listing and for an enclave's
/// history: one reading of both, so the two routes cannot disagree on a bound.
///
/// Each is an RFC 3339 instant with its offset (`Z` or `+02:00`), trimmed; an
/// absent or empty one bounds nothing. The 400 is the audit export's
/// sentence (`audit::export_window_refusal`), with what a query string adds:
/// an unencoded `+` reaches the service as a space.
///
/// # Errors
///
/// The 400's message: a bound that is no RFC 3339 instant, named, or a
/// `from` that is not before `to` (a period that can hold no record is a
/// mistake of the caller's, not an empty history).
pub(super) fn period(from: Option<&str>, to: Option<&str>) -> Result<Period, String> {
    let instant = |field: &str, value: Option<&str>| -> Result<Option<DateTime<Utc>>, String> {
        value
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|text| {
                DateTime::parse_from_rfc3339(text)
                    .map(|at| at.with_timezone(&Utc))
                    .map_err(|_| {
                        format!(
                            "{field} is not an RFC 3339 date-time (e.g. 2026-10-05T00:00:00Z; in a \
                             query string the + of an offset is written %2B): {text:?}"
                        )
                    })
            })
            .transpose()
    };
    let period = Period {
        from: instant("from", from)?,
        to: instant("to", to)?,
    };
    match (period.from, period.to) {
        (Some(from), Some(to)) if from >= to => Err("from must be before to".to_owned()),
        _ => Ok(period),
    }
}

/// Default page size.
const fn default_limit() -> i64 {
    50
}

/// Paginated list response wrapper.
#[derive(Debug, Serialize)]
pub struct PaginatedResponse<T> {
    pub data: Vec<T>,
    pub total: i64,
    pub offset: i64,
    pub limit: i64,
}

/// Attestation record returned by the API.
#[derive(Debug, Serialize)]
pub struct AttestationResponse {
    /// Attestation record identifier.
    pub id: Uuid,
    /// Enclave that was attested.
    pub enclave_id: Uuid,
    /// Enclave display name (node_id).
    pub enclave_name: Option<String>,
    /// What the attested enclave is: `k8s_node`, `cvm_image`, `cvm_ch_image`,
    /// `cvm_nova_image`, `cvm_nova`, `cvm_agent`, `disk_bound_node`, `lab` or
    /// `unknown` (ENC-ROLE, 2026-10-21; `cvm_nova_image` since 2026-11-26,
    /// `cvm_agent` since 2026-11-29, `cvm_ch_image` since 2026-12-01),
    /// `unknown` too when the enclave no longer exists. The enclave's role,
    /// read from its newest passing result's measurement, not this record's.
    /// **Derived from the node name, the tenant's secrets and its whitelist,
    /// not attested**: `occam_shared::enclave_role`, read
    /// when listed, and in no signed result.
    pub role: EnclaveRole,
    /// Owning tenant.
    pub tenant_id: Uuid,
    /// TEE type used (hyphen-normalised, e.g. "SEV-SNP").
    pub tee_type: String,
    /// Whether the attestation passed.
    pub passed: bool,
    /// TCB status at time of attestation.
    pub tcb_status: TcbStatus,
    /// Policy that was evaluated (optional).
    pub policy_id: Option<Uuid>,
    /// Region where the enclave runs.
    pub region: Option<String>,
    /// Timestamp.
    pub created_at: DateTime<Utc>,
    /// How long the attestation took, in milliseconds.
    ///
    /// `None` for records written before 2026-09-19, when the column was
    /// added - distinct from `Some(0)`, which would claim it was instant.
    /// The console has shown a Latency column since long before the field
    /// existed, reading `0` for every row.
    pub latency_ms: Option<i32>,
    /// Why the attestation failed, as `POST /v1/attest` recorded it: the
    /// policy's refusal ("MRENCLAVE not in whitelist", "the measurement's root
    /// filesystem was not established as dm-verity-measured at
    /// registration", …) or the verifier's generic message with its error
    /// code. `None` when it passed, and on an older failure recorded with no
    /// reason - the policy engine giving no usable verdict was one until
    /// 2026-10-06 (`fail_code::POLICY_NOT_EVALUATED` since).
    ///
    /// Stored since 2026-09-16 and returned by no route until 2026-09-26, so a
    /// refused tenant had to read PostgreSQL to learn why. The text is a
    /// sentence the verifier or the policy engine wrote - never quote bytes,
    /// never key material - and the record is scoped to its tenant like every
    /// other field here.
    pub fail_reason: Option<String>,
    /// The stable code of the refusal, the value a client branches on
    /// instead of the sentence (F-CODES, 2026-10-06).
    ///
    /// `occam_shared::fail_code::of_record`, computed when read: `None` when
    /// it passed, `unclassified` for a refusal recorded with no reason or with
    /// one no rule names.
    pub fail_code: Option<FailCode>,
    /// The result's `cpu_claims.tcb_posture` as verifier-svc computed it
    /// (TCB-POSTURE P3, 2026-11-30): the firmware against oCCAM's bulletin
    /// baseline, warn only. Present and `null` on a record without one (a
    /// refusal by the verifier, a record of before). The platform id the
    /// record also keeps is the operator's and is not listed here.
    pub tcb_posture: Option<occam_shared::tcb_baseline::TcbPosture>,
    /// The outcome of the deciding policy's report-only TCB posture
    /// requirement (TCB-POSTURE P8b): `{mode: "report", met, reason,
    /// baseline_revision}`, as policy-engine judged it. Never a refusal: a
    /// record that passed with `met: false` is non-compliant and recorded,
    /// not refused. Present and `null` without one (no such requirement, a
    /// record of before). Not in the signed result token.
    pub posture_compliance: Option<occam_shared::tcb_posture_requirement::PostureCompliance>,
}

/// JWT response for a specific attestation.
#[derive(Debug, Serialize)]
pub struct AttestationJwtResponse {
    /// The signed JWT Attestation Result (ES256).
    pub jwt: String,
    /// Expiration timestamp.
    pub expires_at: Option<DateTime<Utc>>,
}

/// Register attestation routes.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/attestations",
            get(list_attestations).delete(purge_attestations),
        )
        .route("/attestations/{id}", get(get_attestation))
        .route("/attestations/{id}/jwt", get(get_attestation_jwt))
}

/// The column a sort key names, chosen from a fixed set.
///
/// SECURITY: never interpolated from the request - an `ORDER BY` cannot be a
/// bound parameter, so the set of strings reachable here is the whole defence.
///
/// Lifted out of `list_attestations` on 2026-09-19 because adding `latency_ms`
/// pushed that function to 103 lines. Being its own function is better anyway:
/// the mapping is the part worth reading on its own, and the `allow` below now
/// covers three lines instead of a hundred.
#[allow(
    clippy::match_same_arms,
    reason = "`timestamp` and the wildcard both give ar.attested_at, and the \
              duplication is the point: the arm records that `timestamp` is \
              mapped deliberately rather than falling through. It fell through \
              until 2026-09-19 and nobody knew, so it worked by coincidence - \
              and would have stopped working, silently, the first time somebody \
              changed the default."
)]
// Not `const`: matching on `&str` needs `PartialEq` at compile time, which
// is not const yet. The `const` here was written by anticipation of a lint
// that cannot apply, and cost a build to find out.
fn order_column(sort_by: Option<&str>) -> &'static str {
    match sort_by {
        Some("enclave" | "enclave_name") => "e.node_id",
        Some("tee_type") => "ar.tee_type",
        Some("status" | "result") => "ar.result",
        Some("tcb_status") => "ar.tcb_status",
        // The statement appends `NULLS LAST` to every column, so records
        // written before this one existed sort to the end. Writing it here too
        // produced `NULLS LAST DESC NULLS LAST`, a syntax error: every sort by
        // latency answered 500 until 2026-09-27.
        Some("latency_ms" | "latency") => "ar.latency_ms",
        Some("timestamp" | "created_at") => "ar.attested_at",
        _ => "ar.attested_at",
    }
}

/// The code of the record `ar`, as SQL: `occam_shared::fail_code::classify`
/// applied by the database, so that a page and its total count only the
/// refusals asked for (F-CODES, 2026-10-06).
///
/// `$1` and `$2` are `fail_code::sql_rules`, the prefixes and their codes in
/// table order: the first prefix that starts `ar.fail_reason` gives the code,
/// and none - a NULL reason included - gives `unclassified`. `starts_with`
/// compares bytes, as `str::starts_with` does; `LIKE` would read the `_` of
/// `OCCAM_ERR_001` as a wildcard. A macro, like `purgeable_predicate!`, so
/// the listing and the database test carry this text and not two copies.
macro_rules! code_of_record {
    () => {
        "COALESCE((SELECT r.code \
           FROM unnest($1::text[], $2::text[]) WITH ORDINALITY AS r(prefix, code, ord) \
          WHERE starts_with(ar.fail_reason, r.prefix) \
          ORDER BY r.ord LIMIT 1), 'unclassified')"
    };
}

/// The listing's predicate, which the count and the page both run, so the
/// total cannot describe other rows than the page.
///
/// `$3` the tenant scope (NULL: every tenant), `$4` the node-id pattern, `$5`
/// the TEE type, `$6` the result, `$7` a refusal code, which only a failed
/// record has (`fail_code::of_record`), `$8` a posture verdict and `$9` a
/// bulletin or advisory the posture names `behind` (TCB-POSTURE P3; a record
/// without a posture matches neither), `$10` an enclave id (P3b), `$11` a
/// report-only posture outcome, `false` for non-compliant and `true` for
/// compliant (P8b; a record without one matches neither; `false` is the
/// predicate of `idx_attestations_posture_non_compliant`), `$12` and `$13`
/// the [`Period`], `attested_at` from `$12` and before `$13`, compared to the
/// bare column so that the indexes ending in `attested_at DESC` serve it.
/// Bound by [`listing_binds`].
macro_rules! listing_predicate {
    () => {
        concat!(
            "WHERE ($3::uuid IS NULL OR ar.tenant_id = $3) \
               AND ($4::text IS NULL OR e.node_id ILIKE $4) \
               AND ($5::text IS NULL OR ar.tee_type = $5) \
               AND ($6::text IS NULL OR ar.result = $6) \
               AND ($7::text IS NULL OR (ar.result = 'fail' AND ",
            code_of_record!(),
            " = $7)) \
               AND ($8::text IS NULL OR ar.tcb_posture->>'verdict' = $8) \
               AND ($9::text IS NULL OR ar.tcb_posture->'advisories' @> \
                    jsonb_build_array(jsonb_build_object('id', $9::text, 'status', 'behind'))) \
               AND ($10::uuid IS NULL OR ar.enclave_id = $10) \
               AND ($11::text IS NULL OR (ar.posture_compliance->>'met') = $11) \
               AND ($12::timestamptz IS NULL OR ar.attested_at >= $12) \
               AND ($13::timestamptz IS NULL OR ar.attested_at < $13) "
        )
    };
}

/// `listing_predicate!`, for the page.
const LISTING_WHERE: &str = listing_predicate!();

/// The listing's total, under `listing_predicate!`.
const LISTING_COUNT_SQL: &str = concat!(
    "SELECT COUNT(*) FROM attestation_records ar \
     LEFT JOIN enclaves e ON e.id = ar.enclave_id ",
    listing_predicate!()
);

/// The listing's page: [`LISTING_WHERE`], the order [`order_column`] chose,
/// `$14` rows from row `$15`.
fn page_sql(order_column: &str, direction: &str) -> String {
    format!(
        "SELECT ar.id, ar.enclave_id, ar.tenant_id, ar.tee_type, \
         (ar.result = 'pass') AS passed, \
         ar.tcb_status, ar.policy_id, ar.attested_at AS created_at, \
         ar.latency_ms, ar.fail_reason, ar.tcb_posture, ar.posture_compliance, \
         e.node_id AS enclave_name, e.region \
         FROM attestation_records ar \
         LEFT JOIN enclaves e ON e.id = ar.enclave_id \
         {LISTING_WHERE} ORDER BY {order_column} {direction} NULLS LAST, ar.id \
         LIMIT $14 OFFSET $15"
    )
}

/// The listing's filters, in the form the statements bind them.
#[derive(Debug, PartialEq, Eq)]
struct ListingFilters {
    /// `node_id ILIKE`, with the wildcards around it.
    search: Option<String>,
    /// The database's spelling of the TEE type.
    tee_type: Option<String>,
    /// `pass` or `fail`, as the column stores them.
    result: Option<String>,
    /// A refusal code.
    fail_code: Option<FailCode>,
    /// A posture verdict (TCB-POSTURE P3).
    tcb_posture: Option<PostureVerdict>,
    /// A bulletin or advisory named `behind`.
    advisory: Option<String>,
    /// One enclave's records (P3b).
    enclave_id: Option<Uuid>,
    /// A report-only posture outcome (P8b): `Some(false)` non-compliant,
    /// `Some(true)` compliant.
    posture_met: Option<bool>,
    /// The period asked for, on `attested_at`.
    period: Period,
}

/// Trim, drop the empties, canonicalise what the database spells its own
/// way, and refuse a `fail_code` that names no code.
///
/// Same story as the enclave listing: the page has always sent `search`,
/// `tee_type`, `status` and a sort, `ListParams` declared none of them, and
/// no predicate existed. Picking "Intel SGX" (an option until SGX was removed
/// on 2026-10-02) narrowed nothing while the purge modal beside it printed
/// `total` as the number about to be deleted.
///
/// # Errors
///
/// The 400's message, when `fail_code` is not one of [`FailCode::ALL`], or
/// another filter is not a value of its kind ([`period`]'s included).
fn listing_filters(params: &ListParams) -> Result<ListingFilters, String> {
    let period = period(params.from.as_deref(), params.to.as_deref())?;
    let fail_code = params
        .fail_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|text| FailCode::parse(text).ok_or_else(unknown_fail_code))
        .transpose()?;
    let tcb_posture = params
        .tcb_posture
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|text| {
            PostureVerdict::parse(text).ok_or_else(|| "tcb_posture must be one of: current, behind, unknown".to_owned())
        })
        .transpose()?;
    let advisory = params
        .advisory
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|text| {
            if text.len() <= 64 && text.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') {
                Ok(text.to_owned())
            } else {
                Err("advisory must be 1 to 64 characters of A-Z, a-z, 0-9 and -".to_owned())
            }
        })
        .transpose()?;
    let enclave_id = params
        .enclave_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|text| Uuid::parse_str(text).map_err(|_| "enclave_id must be a UUID".to_owned()))
        .transpose()?;
    let posture_met = params
        .posture_compliance
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|text| match text {
            "non_compliant" => Ok(false),
            "compliant" => Ok(true),
            _ => Err("posture_compliance must be one of: non_compliant, compliant".to_owned()),
        })
        .transpose()?;
    Ok(ListingFilters {
        // `search` matches the enclave's node_id - the name the table shows.
        search: params
            .search
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("%{s}%")),
        // Canonicalised: the wire form is `SEV-SNP`, the column holds `SEV_SNP`.
        tee_type: params
            .tee_type
            .as_deref()
            .map(|t| t.trim().to_uppercase().replace('-', "_"))
            .filter(|s| !s.is_empty()),
        // The page offers pass / fail; the column stores `pass` / `fail`.
        result: params
            .status
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| match s.to_lowercase().as_str() {
                "success" | "passed" | "pass" => "pass".to_string(),
                "failure" | "failed" | "fail" => "fail".to_string(),
                other => other.to_string(),
            }),
        fail_code,
        tcb_posture,
        advisory,
        enclave_id,
        posture_met,
        period,
    })
}

/// The message of a `fail_code` that is no code: the codes there are.
fn unknown_fail_code() -> String {
    let codes: Vec<&str> = FailCode::ALL.into_iter().map(FailCode::as_str).collect();
    format!("fail_code must be one of: {}", codes.join(", "))
}

/// The listing's first thirteen binds, in the one order [`LISTING_COUNT_SQL`]
/// and [`page_sql`] number them: the rules, the scope, then the filters.
///
/// One function for both statements and for the database test, so a bind
/// moved in one place cannot shift a parameter in the other.
fn listing_binds<'q, O>(
    query: sqlx::query::QueryAs<'q, sqlx::Postgres, O, sqlx::postgres::PgArguments>,
    rules: &'q (Vec<String>, Vec<String>),
    scope: Option<Uuid>,
    filters: &'q ListingFilters,
) -> sqlx::query::QueryAs<'q, sqlx::Postgres, O, sqlx::postgres::PgArguments> {
    query
        .bind(&rules.0)
        .bind(&rules.1)
        .bind(scope)
        .bind(&filters.search)
        .bind(&filters.tee_type)
        .bind(&filters.result)
        .bind(filters.fail_code.map(FailCode::as_str))
        .bind(filters.tcb_posture.map(PostureVerdict::as_str))
        .bind(&filters.advisory)
        .bind(filters.enclave_id)
        .bind(filters.posture_met.map(|met| if met { "true" } else { "false" }))
        .bind(filters.period.from)
        .bind(filters.period.to)
}

/// `GET /attestations` - list attestation records for the authenticated tenant.
async fn list_attestations(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: axum::Extension<AuthIdentity>,
    Query(params): Query<ListParams>,
) -> impl IntoResponse {
    // .max(1) matters: without it `?limit=-1` reaches Postgres as
    // `LIMIT -1` and becomes a 500. enclaves.rs already clamps both ends.
    let limit = params.limit.clamp(1, 100);
    let offset = params.offset.max(0);
    // `None` means every tenant.
    let scope =
        crate::rest::scope::listing_scope(Some(&identity), tenant_ctx.tenant_id, params.tenant_id);
    let filters = match listing_filters(&params) {
        Ok(f) => f,
        Err(why) => {
            return error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, &why);
        }
    };
    // The table the database classifies with: `fail_code`'s own, bound.
    let rules = occam_shared::fail_code::sql_rules();

    let total: (i64,) = match listing_binds(sqlx::query_as(LISTING_COUNT_SQL), &rules, scope, &filters)
        .fetch_one(&state.db)
        .await
    {
        Ok(total) => total,
        // Never a total of zero on a failed read (F-EMPTYLIST).
        Err(e) => return crate::rest::read_unavailable("attestations", &e),
    };

    let order_column = order_column(params.sort_by.as_deref());
    let direction = if params.sort_order.as_deref() == Some("asc") {
        "ASC"
    } else {
        "DESC"
    };

    let list_sql = page_sql(order_column, direction);
    let result: Result<Vec<AttestationRow>, _> =
        listing_binds(sqlx::query_as(sqlx::AssertSqlSafe(&*list_sql)), &rules, scope, &filters)
            .bind(limit)
            .bind(offset)
            .fetch_all(&state.db)
            .await;

    match result {
        Ok(rows) => {
            let tenants: Vec<Uuid> = rows.iter().map(|r| r.tenant_id).collect();
            let joins = match K8sJoins::read(&state.db, &tenants).await {
                Ok(joins) => joins,
                Err(e) => return super::read_unavailable("enclaves' roles", &e),
            };
            let enclaves: Vec<Uuid> = rows.iter().map(|r| r.enclave_id).collect();
            let passes = match EnclaveMeasurements::read(&state.db, &enclaves).await {
                Ok(passes) => passes,
                Err(e) => return super::read_unavailable("enclaves' roles", &e),
            };
            let items: Vec<AttestationResponse> =
                rows.into_iter().map(|row| row.into_response(&joins, &passes)).collect();
            (
                StatusCode::OK,
                Json(PaginatedResponse {
                    data: items,
                    total: total.0,
                    offset,
                    limit,
                }),
            )
                .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "list_attestations query failed");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Internal error",
            )
        }
    }
}

/// `GET /attestations/:id` - single attestation detail.
async fn get_attestation(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<crate::middleware::auth::AuthIdentity>>,
    Path(id): Path<Uuid>,
) -> impl IntoResponse {
    // The same rule as the listing. a20c7c8 widened the listings for admin
    // tokens and left the single-record reads narrow, so an administrator
    // could see an attestation in the table and get a 404 opening it.
    let tenant_id = crate::rest::scope::listing_scope(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
        None,
    );
    let result: Result<Option<AttestationRow>, _> = sqlx::query_as(
        "SELECT ar.id, ar.enclave_id, ar.tenant_id, ar.tee_type, \
         (ar.result = 'pass') AS passed, \
         ar.tcb_status, ar.policy_id, ar.attested_at AS created_at, \
         ar.latency_ms, ar.fail_reason, ar.tcb_posture, ar.posture_compliance, \
         e.node_id AS enclave_name, e.region \
         FROM attestation_records ar \
         LEFT JOIN enclaves e ON e.id = ar.enclave_id \
         WHERE ar.id = $1 AND ($2::uuid IS NULL OR ar.tenant_id = $2)",
    )
    .bind(id)
    .bind(tenant_id)
    .fetch_optional(&state.db)
    .await;

    match result {
        Ok(Some(row)) => {
            let joins = match K8sJoins::read(&state.db, &[row.tenant_id]).await {
                Ok(joins) => joins,
                Err(e) => return super::read_unavailable("enclave's role", &e),
            };
            let passes = match EnclaveMeasurements::read(&state.db, &[row.enclave_id]).await {
                Ok(passes) => passes,
                Err(e) => return super::read_unavailable("enclave's role", &e),
            };
            let resp: AttestationResponse = row.into_response(&joins, &passes);
            (StatusCode::OK, Json(resp)).into_response()
        }
        Ok(None) => error_response(
            StatusCode::NOT_FOUND,
            OccamErrorCode::EnclaveNotFound,
            "Attestation not found",
        ),
        Err(e) => {
            tracing::error!(error = %e, "get_attestation query failed");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Internal error",
            )
        }
    }
}

/// `GET /attestations/:id/jwt` - retrieve the signed JWT for an attestation.
async fn get_attestation_jwt(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<crate::middleware::auth::AuthIdentity>>,
    Path(id): Path<Uuid>,
) -> impl IntoResponse {
    // The same rule as the listing. a20c7c8 widened the listings for admin
    // tokens and left the single-record reads narrow, so an administrator
    // could see an attestation in the table and get a 404 opening it.
    let tenant_id = crate::rest::scope::listing_scope(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
        None,
    );
    let result: Result<Option<JwtRow>, _> = sqlx::query_as(
        "SELECT jwt AS jwt_token, jwt_expires_at AS expires_at, tenant_id \
         FROM attestation_records \
         WHERE id = $1 AND ($2::uuid IS NULL OR tenant_id = $2) AND jwt IS NOT NULL",
    )
    .bind(id)
    .bind(tenant_id)
    .fetch_optional(&state.db)
    .await;

    match result {
        Ok(Some(row)) => {
            // The read is the action: the token is not returned unless its
            // access is on record (2026-09-28: an audit entry is mandatory).
            if state
                .audit_client
                .require(AuditEntry {
                    tenant_id: row.tenant_id,
                    actor: crate::middleware::auth::audit_actor_type(identity.as_ref().map(|e| &e.0)),
                    actor_id: crate::middleware::auth::audit_actor_id(
                        identity.as_ref().map(|e| &e.0),
                        tenant_ctx.tenant_id,
                    ),
                    action: AuditAction::AttestationJwtAccessed,
                    enclave_id: None,
                    details_plaintext: format!("attestation_id:{id}").into_bytes(),
                })
                .await
                .is_err()
            {
                return crate::rest::audit_unavailable();
            }
            let resp = AttestationJwtResponse {
                jwt: row.jwt_token,
                expires_at: row.expires_at,
            };
            (StatusCode::OK, Json(resp)).into_response()
        }
        Ok(None) => error_response(
            StatusCode::NOT_FOUND,
            OccamErrorCode::EnclaveNotFound,
            "Attestation JWT not found",
        ),
        Err(e) => {
            tracing::error!(error = %e, "get_attestation_jwt query failed");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Internal error",
            )
        }
    }
}

/// The tenants a purge is recorded with: each one whose records are to go, and
/// the named tenant of a scoped purge even when nothing went.
fn purge_record_tenants(mut by_tenant: Vec<(Uuid, i64)>, scope: Option<Uuid>) -> Vec<(Uuid, i64)> {
    if let Some(t) = scope {
        if !by_tenant.iter().any(|(id, _)| *id == t) {
            by_tenant.push((t, 0));
        }
    }
    by_tenant.sort_unstable();
    by_tenant
}

/// How long a refused attestation survives a purge, in days.
///
/// A refusal has no Attestation Result, so nothing else keeps it; seven days
/// covers the time between an incident and somebody asking why.
pub const REFUSAL_RETENTION_DAYS: i32 = 7;

/// What a purge deletes: neither a record whose Attestation Result is still
/// live (revocation is built from it), nor a refusal younger than
/// `REFUSAL_RETENTION_DAYS` (`$2`). `$1` is the scope.
///
/// A macro so that [`PURGEABLE_SQL`], which counts before, and [`PURGE_SQL`],
/// which deletes after, carry one predicate and not two copies of it.
macro_rules! purgeable_predicate {
    () => {
        "($1::uuid IS NULL OR tenant_id = $1) \
            AND (jwt_jti IS NULL OR jwt_expires_at IS NULL OR jwt_expires_at <= NOW()) \
            AND NOT (result = 'fail' AND attested_at > NOW() - make_interval(days => $2)) \
         "
    };
}

/// What a purge is about to delete, per tenant, read **before** it deletes:
/// each of those tenants gets its entry first (2026-09-28: an audit entry is
/// mandatory).
const PURGEABLE_SQL: &str = concat!(
    "SELECT tenant_id, COUNT(*) FROM attestation_records WHERE ",
    purgeable_predicate!(),
    "GROUP BY tenant_id"
);

/// The purge, confined to the tenants whose entries were stored (`$3`): a
/// tenant whose first purgeable record appeared after the count keeps it,
/// rather than losing records without an entry. Answers how many went per
/// tenant.
const PURGE_SQL: &str = concat!(
    "WITH gone AS ( DELETE FROM attestation_records WHERE tenant_id = ANY($3) AND ",
    purgeable_predicate!(),
    "RETURNING tenant_id) SELECT tenant_id, COUNT(*) FROM gone GROUP BY tenant_id"
);

/// Store one `attestation.records_purged` entry per tenant the purge is about
/// to touch, before it touches any.
///
/// The entries describe the request - how many records are to go - because
/// what actually went is known only after the delete. A failure part-way
/// leaves entries for a purge that then did not happen: the accepted side.
async fn require_purge_entries(
    state: &AppState,
    to_go: &[(Uuid, i64)],
    scope: Option<Uuid>,
    actor: &ActorType,
    actor_id: &str,
) -> Result<(), occam_shared::audit_client::AuditUnavailable> {
    let scope_label = scope.map_or_else(|| "all".to_string(), |s| s.to_string());
    for (t, n) in purge_record_tenants(to_go.to_vec(), scope) {
        state
            .audit_client
            .require(AuditEntry {
                tenant_id: t,
                actor: actor.clone(),
                actor_id: actor_id.to_owned(),
                action: AuditAction::AttestationRecordsPurged,
                enclave_id: None,
                details_plaintext: format!("requested: delete:{n} scope:{scope_label}")
                    .into_bytes(),
            })
            .await?;
    }
    Ok(())
}

/// `DELETE /attestations` - delete all attestation records for the authenticated tenant.
///
/// SECURITY: admin-gated. This destroys the tenant's entire attestation
/// history in one unconfirmed call, and it was reachable by any
/// authenticated tenant user while the equivalent `DELETE /audit` next door
/// required admin. Same blast radius, so the same gate.
// Over clippy's 100 lines since 2026-09-27: each guard added by the audit
// of that day is a refusal in sequence, and splitting them apart would
// hide the order they run in.
#[allow(clippy::too_many_lines)]
async fn purge_attestations(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: axum::Extension<crate::middleware::auth::AuthIdentity>,
    Query(filter): Query<crate::rest::scope::TenantFilter>,
) -> impl IntoResponse {
    if !identity.is_admin {
        return error_response(
            StatusCode::FORBIDDEN,
            OccamErrorCode::TenantMismatch,
            "Admin privilege required to purge attestation records",
        );
    }
    // Purges what the page shows, like the audit purge. An admin token
    // carries the system tenant, which owns no records, so this deleted
    // nothing and reported success.
    //
    // `?tenant_id=` narrows it to one tenant since 2026-10-25 (the user's
    // request: purge the history of a selection), the listing's and the
    // audit purge's rule (`listing_scope`): without it, every tenant's.
    let tenant_id =
        crate::rest::scope::listing_scope(Some(&identity), tenant_ctx.tenant_id, filter.tenant_id);

    // SECURITY: a record whose Attestation Result is still live is not a log
    // line, it is the only evidence revocation runs on.
    //
    // `revoke_enclave` builds the blacklist by selecting `jwt_jti` out of this
    // table for results that have not expired, and `secrets.rs` step 4 gates
    // every release on `revocation_list.jti` alone - there is no enclave-status
    // check anywhere in the release path. So purging an unexpired record
    // deletes the only copy of the jti that revocation would have blacklisted.
    // Afterwards Revoke inserts zero rows, logs `jti_blacklisted = 0`, answers
    // `{"revoked": true}`, and the dashboard tells the operator that results
    // already issued are no longer honoured - while the enclave goes on
    // releasing secrets with its outstanding result until that result expires.
    //
    // Retaining them is not a partial purge dressed up as a full one: the rows
    // held back are exactly the ones that still carry authority, they are
    // counted and reported so the caller can see what stayed, and they become
    // purgeable the moment they expire. Deleting them would be destroying live
    // security state, which is not what "clear the history" means to anyone
    // who clicks it.
    //
    // Refusals of the last `REFUSAL_RETENTION_DAYS` are kept too. A failed
    // record carries no Attestation Result, so the rule above alone made it
    // the first thing every purge removed, while passes were kept - and a
    // refusal is often the only record of why an enclave stopped working.
    // On 2026-09-27 the refusal watched the day before was gone this way.
    //
    // Counted first, and every tenant about to lose records gets its entry
    // before anything is deleted; the delete is then confined to those
    // tenants. Recorded once per tenant, under that tenant; audit-svc never
    // purges these records. It used to be one record under the admin's own
    // context, the system tenant, whose region `system` names no key: it
    // could not be sealed and was dropped.
    let to_go: Vec<(Uuid, i64)> = match sqlx::query_as(PURGEABLE_SQL)
        .bind(tenant_id)
        .bind(REFUSAL_RETENTION_DAYS)
        .fetch_all(&state.db)
        .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::error!(error = %e, "purge_attestations: counting failed; nothing deleted");
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Internal error",
            );
        }
    };
    if require_purge_entries(
        &state,
        &to_go,
        tenant_id,
        &identity.audit_actor_type(),
        &identity.actor.audit_id(),
    )
    .await
    .is_err()
    {
        return crate::rest::audit_unavailable();
    }
    let audited: Vec<Uuid> = to_go.iter().map(|(t, _)| *t).collect();

    let result: Result<Vec<(Uuid, i64)>, sqlx::Error> = sqlx::query_as(PURGE_SQL)
        .bind(tenant_id)
        .bind(REFUSAL_RETENTION_DAYS)
        .bind(audited.as_slice())
        .fetch_all(&state.db)
        .await;

    // Counted after the delete, so it reports what is actually still there
    // rather than what was predicted to survive.
    let (retained, retained_refusals): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*) FILTER (WHERE result <> 'fail'), \
                COUNT(*) FILTER (WHERE result = 'fail') \
           FROM attestation_records \
          WHERE ($1::uuid IS NULL OR tenant_id = $1)",
    )
    .bind(tenant_id)
    .fetch_one(&state.db)
    .await
    .unwrap_or((0, 0));

    match result {
        Ok(by_tenant) => {
            let deleted: i64 = by_tenant.iter().map(|(_, n)| n).sum();
            tracing::info!(
                ?tenant_id,
                deleted,
                retained,
                retained_refusals,
                "Attestation records purged - records carrying a live Attestation Result are kept, because revocation is built from them"
            );
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "deleted": deleted,
                    "retained_live": retained,
                    "retained_refusals": retained_refusals,
                    // Always true since 2026-09-28: nothing is purged unaudited.
                    "purge_recorded": true,
                })),
            )
                .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "purge_attestations failed");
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

/// Raw database row for `attestation_records`.
#[derive(sqlx::FromRow)]
struct AttestationRow {
    id: Uuid,
    enclave_id: Uuid,
    tenant_id: Uuid,
    tee_type: String,
    passed: bool,
    tcb_status: String,
    policy_id: Option<Uuid>,
    created_at: DateTime<Utc>,
    enclave_name: Option<String>,
    region: Option<String>,
    latency_ms: Option<i32>,
    fail_reason: Option<String>,
    /// The stored posture (TCB-POSTURE P3); a value that does not read as
    /// one is listed as none.
    tcb_posture: Option<sqlx::types::Json<serde_json::Value>>,
    /// The stored report-only posture outcome (P8b); a value that does not
    /// read as one is listed as none.
    posture_compliance: Option<sqlx::types::Json<serde_json::Value>>,
}

impl AttestationRow {
    /// The response, its `role` the enclave's, derived from its node id,
    /// `joins`, the tenant's facts, and `passes`, the measurement of the
    /// enclave's newest passing result: no other way to build one, so no
    /// handler can list a record without its role.
    fn into_response(self, joins: &K8sJoins, passes: &EnclaveMeasurements) -> AttestationResponse {
        let row = self;
        let fail_code = occam_shared::fail_code::of_record(row.passed, row.fail_reason.as_deref());
        AttestationResponse {
            id: row.id,
            enclave_id: row.enclave_id,
            role: joins.role(row.tenant_id, row.enclave_name.as_deref(), passes.of(row.enclave_id)),
            enclave_name: row.enclave_name,
            tenant_id: row.tenant_id,
            tee_type: normalize_tee_type(&row.tee_type),
            passed: row.passed,
            tcb_status: parse_tcb_status(&row.tcb_status),
            policy_id: row.policy_id,
            region: row.region,
            created_at: row.created_at,
            latency_ms: row.latency_ms,
            fail_reason: row.fail_reason,
            fail_code,
            tcb_posture: row.tcb_posture.and_then(|v| serde_json::from_value(v.0).ok()),
            posture_compliance: row.posture_compliance.and_then(|v| serde_json::from_value(v.0).ok()),
        }
    }
}

/// Raw row for JWT retrieval from `attestation_records`.
#[derive(sqlx::FromRow)]
struct JwtRow {
    jwt_token: String,
    expires_at: Option<DateTime<Utc>>,
    /// The record's owner, read so the access can be audited against it.
    ///
    /// The entry used to be filed against the caller's tenant, which stopped
    /// being a single value when an administrator gained fleet-wide reach: an
    /// admin reading another tenant's token would have recorded the access in
    /// a tenant that never saw it.
    tenant_id: Uuid,
}

// ═══════════════════════════════════════════════════════════════════════════
// Helpers
// ═══════════════════════════════════════════════════════════════════════════

/// Normalise a TEE type string from the database to the hyphen form the
/// frontend expects (e.g. `"SEV_SNP"` → `"SEV-SNP"`).
fn normalize_tee_type(s: &str) -> String {
    crate::rest::wire_tee_type(s)
}

/// Parse a TCB status string from the database.
fn parse_tcb_status(s: &str) -> TcbStatus {
    serde_json::from_value(serde_json::Value::String(s.to_string())).unwrap_or(TcbStatus::Unknown)
}

#[cfg(test)]
mod purge_tests {
    use super::{purge_record_tenants, PURGE_SQL, REFUSAL_RETENTION_DAYS};
    use uuid::Uuid;

    /// A fleet-wide purge is recorded with each tenant it touched, a scoped
    /// one with its tenant even when nothing went - never with the system
    /// tenant, whose entries cannot be sealed.
    #[test]
    fn a_purge_is_recorded_with_the_tenants_it_touched() {
        let a: Uuid = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d".parse().unwrap();
        let b: Uuid = "2f667f88-0000-4000-8000-000000000001".parse().unwrap();
        let mut want = vec![(a, 3), (b, 2)];
        want.sort_unstable();
        assert_eq!(purge_record_tenants(vec![(a, 3), (b, 2)], None), want);
        assert_eq!(purge_record_tenants(vec![], Some(a)), vec![(a, 0)]);
        { let left = &purge_record_tenants(vec![], None); assert!(left.is_empty(), "not empty: {left:?}"); }
    }

    /// The purge takes `?tenant_id=` and scopes itself by it through
    /// `listing_scope` (2026-10-25: purge one tenant's history), like the
    /// listing and the audit purge: an administrator's narrows to that
    /// tenant, anyone else's stays its own. Read in the handler's source,
    /// since the handler runs only against a database.
    #[test]
    fn the_purge_is_scoped_by_the_tenant_filter() {
        let src = include_str!("attestations.rs");
        let start = src.find("async fn purge_attestations(").expect("the handler");
        let body = &src[start..];
        let end = body.find("\n}\n").expect("the handler's end");
        let body = &body[..end];
        assert!(
            body.contains("Query(filter): Query<crate::rest::scope::TenantFilter>"),
            "the purge reads no tenant filter"
        );
        let compact: String = body.split_whitespace().collect();
        assert!(
            compact.contains("listing_scope(Some(&identity),tenant_ctx.tenant_id,filter.tenant_id)"),
            "the purge's scope ignores the tenant filter"
        );
    }

    /// The purge must keep recent refusals: they have no Attestation Result,
    /// so the live-result rule alone deleted them first.
    #[test]
    fn a_purge_keeps_the_refusals_of_the_last_seven_days() {
        assert_eq!(REFUSAL_RETENTION_DAYS, 7);
        assert!(
            PURGE_SQL.contains(
                "AND NOT (result = 'fail' AND attested_at > NOW() - make_interval(days => $2))"
            ),
            "the purge no longer spares recent refusals: {PURGE_SQL}"
        );
        assert!(
            PURGE_SQL.contains("jwt_expires_at <= NOW()"),
            "the purge no longer spares live results: {PURGE_SQL}"
        );
    }
}

#[cfg(test)]
mod response_tests {
    use super::{AttestationResponse, AttestationRow, EnclaveMeasurements, K8sJoins};
    use occam_shared::fail_code::FailCode;

    /// A record's response, under no join secret.
    fn respond(row: AttestationRow) -> AttestationResponse {
        row.into_response(&K8sJoins::default(), &EnclaveMeasurements::default())
    }

    /// The reason attest.rs records reaches the API, and a pass carries none.
    /// Until 2026-09-26 neither SELECT read the column, and a tenant refused
    /// by its own policy saw `passed: false` and nothing else.
    #[test]
    fn an_attestation_record_carries_the_refusal_reason() {
        const REASON: &str = "the policy-set signature does not verify over the policies as stored";
        let row = |passed, fail_reason: Option<&str>| AttestationRow {
            id: uuid::Uuid::nil(),
            enclave_id: uuid::Uuid::nil(),
            tenant_id: uuid::Uuid::nil(),
            tee_type: "SEV_SNP".to_string(),
            passed,
            tcb_status: "NotPublished".to_string(),
            policy_id: None,
            created_at: chrono::Utc::now(),
            enclave_name: None,
            region: None,
            latency_ms: Some(180),
            fail_reason: fail_reason.map(str::to_owned),
            tcb_posture: None,
            posture_compliance: None,
        };
        let failed = respond(row(false, Some(REASON)));
        assert!(!failed.passed);
        assert_eq!(failed.fail_reason.as_deref(), Some(REASON));
        let passed = respond(row(true, None));
        assert_eq!(passed.fail_reason, None);
        // Present and null on a pass, not omitted.
        let json = serde_json::to_value(&passed).unwrap();
        assert!(json.get("fail_reason").is_some_and(serde_json::Value::is_null));
        let json = serde_json::to_value(&failed).unwrap();
        assert_eq!(json["fail_reason"], REASON);
    }

    /// The record carries its enclave's role, derived by the shared rule from
    /// the node id and the tenant's join secrets; a record whose enclave was
    /// deleted is `unknown` (ENC-ROLE).
    #[test]
    fn an_attestation_record_carries_its_enclaves_derived_role() {
        const NODE: &str = "N_occam-image-0123456789ab-89abcdef_7ae8d0156fe927a1f7fe4cab0c0f88ac";
        let with_node = |node: Option<&str>| AttestationRow {
            enclave_name: node.map(str::to_owned),
            ..record(true, None)
        };
        let joins = K8sJoins::from_rows([(uuid::Uuid::nil(), "0123456789ab-k8s-join".to_string())]);
        let k8s = with_node(Some(NODE)).into_response(&joins, &EnclaveMeasurements::default());
        assert_eq!(serde_json::to_value(&k8s).unwrap()["role"], "k8s_node");
        let cvm = respond(with_node(Some(NODE)));
        assert_eq!(serde_json::to_value(&cvm).unwrap()["role"], "cvm_image");
        let lab = respond(with_node(Some("N_occam-snp-guest_7ae8d0156fe927a1f7fe4cab0c0f88ac")));
        assert_eq!(serde_json::to_value(&lab).unwrap()["role"], "lab");
        let agent = respond(with_node(Some("N_occam-vm-krillbox-1-0123456789ab_7ae8d0156fe927a1f7fe4cab0c0f88ac")));
        assert_eq!(serde_json::to_value(&agent).unwrap()["role"], "cvm_agent");
        let gone = with_node(None).into_response(&joins, &EnclaveMeasurements::default());
        assert_eq!(serde_json::to_value(&gone).unwrap()["role"], "unknown");
        // CH-ROLE (2026-12-01): the record's enclave's newest passing
        // measurement is one of its tenant's Cloud Hypervisor values: the
        // record carries `cvm_ch_image`, a failed record of it too.
        let m = "b3".repeat(48);
        let ch = K8sJoins::from_fact_rows([(uuid::Uuid::nil(), m.clone(), "cloud_hypervisor".to_string())]);
        let payload = serde_json::json!({ "cpu_claims": { "measurement": m } }).to_string();
        let jwt = format!("e30.{}.c2ln", occam_shared::crypto::base64url_encode(payload.as_bytes()));
        let passes = EnclaveMeasurements::from_rows([(uuid::Uuid::nil(), Some(jwt))]);
        let failed = AttestationRow { enclave_name: Some(NODE.to_owned()), ..record(false, Some("refused")) };
        assert_eq!(failed.enclave_id, uuid::Uuid::nil(), "the fixture's enclave");
        let r = failed.into_response(&ch, &passes);
        assert_eq!(serde_json::to_value(&r).unwrap()["role"], "cvm_ch_image");
        let r = with_node(Some(NODE)).into_response(&ch, &EnclaveMeasurements::default());
        assert_eq!(serde_json::to_value(&r).unwrap()["role"], "cvm_image", "never passed");
    }

    /// A record of `passed`, recorded with `fail_reason`.
    fn record(passed: bool, fail_reason: Option<&str>) -> AttestationRow {
        AttestationRow {
            id: uuid::Uuid::nil(),
            enclave_id: uuid::Uuid::nil(),
            tenant_id: uuid::Uuid::nil(),
            tee_type: "SEV_SNP".to_string(),
            passed,
            tcb_status: "NotPublished".to_string(),
            policy_id: None,
            created_at: chrono::Utc::now(),
            enclave_name: None,
            region: None,
            latency_ms: Some(180),
            fail_reason: fail_reason.map(str::to_owned),
            tcb_posture: None,
            posture_compliance: None,
        }
    }

    /// TCB-POSTURE P8b: the stored report outcome reaches the record as
    /// stored, a pass with `met: false` included; one that does not read,
    /// and none, give `null` (present, not omitted).
    ///
    /// To watch it fail: list `posture_compliance: None` in `into_response`.
    #[test]
    fn tcb_posture_p8b_an_attestation_record_carries_its_report_outcome() {
        let stored = serde_json::json!({ "mode": "report", "met": false,
            "reason": "TCB posture requirement not met: advisory AMD-SB-3059 is behind", "baseline_revision": 2 });
        let with = |c: Option<serde_json::Value>| AttestationRow {
            posture_compliance: c.map(sqlx::types::Json),
            ..record(true, None)
        };
        let json = serde_json::to_value(respond(with(Some(stored.clone())))).unwrap();
        assert_eq!(json["posture_compliance"], stored);
        assert_eq!(json["passed"], serde_json::json!(true), "non-compliant, recorded, not refused");
        assert!(json["fail_code"].is_null());
        for none in [None, Some(serde_json::json!({ "met": "no" }))] {
            let json = serde_json::to_value(respond(with(none))).unwrap();
            assert!(json.get("posture_compliance").is_some_and(serde_json::Value::is_null), "{json}");
        }
    }

    /// TCB-POSTURE: the stored posture reaches the record as stored; one that
    /// does not read, and none, give `null` (present, not omitted).
    #[test]
    fn an_attestation_record_carries_its_stored_posture() {
        let stored = serde_json::json!({ "baseline": null, "generation": "Turin",
            "level": "lowest_of_committed_launch_signing", "verdict": "behind",
            "advisories": [{ "id": "AMD-SB-3059", "status": "behind", "missing": { "snp": 8 } }] });
        let with = |p: Option<serde_json::Value>| AttestationRow {
            tcb_posture: p.map(sqlx::types::Json),
            ..record(true, None)
        };
        let json = serde_json::to_value(respond(with(Some(stored.clone())))).unwrap();
        assert_eq!(json["tcb_posture"], stored);
        for none in [None, Some(serde_json::json!({ "verdict": "behind" }))] {
            let json = serde_json::to_value(respond(with(none))).unwrap();
            assert!(json.get("tcb_posture").is_some_and(serde_json::Value::is_null), "{json}");
        }
    }

    /// The code of the stored reason reaches the API beside it, computed when
    /// read: none on a pass (present and null), the rule's on a refusal, and
    /// `unclassified` on a refusal recorded without a reason (F-CODES).
    #[test]
    fn an_attestation_record_carries_the_code_of_its_refusal() {
        let failed = respond(record(false, Some("MRENCLAVE not in whitelist")));
        assert_eq!(failed.fail_code, Some(FailCode::MeasurementNotWhitelisted));
        let json = serde_json::to_value(&failed).unwrap();
        assert_eq!(json["fail_code"], "measurement_not_whitelisted");
        assert_eq!(json["fail_reason"], "MRENCLAVE not in whitelist");

        let tcb = respond(record(false, Some("Verification failed (OCCAM_ERR_008)")));
        assert_eq!(tcb.fail_code, Some(FailCode::PlatformTcbRejected));
        let bare = respond(record(false, None));
        assert_eq!(bare.fail_code, Some(FailCode::Unclassified));

        let passed = respond(record(true, None));
        assert_eq!(passed.fail_code, None);
        let json = serde_json::to_value(&passed).unwrap();
        assert!(json.get("fail_code").is_some_and(serde_json::Value::is_null), "{json}");
    }
}

#[cfg(test)]
mod listing_tests {
    use super::{listing_filters, page_sql, ListParams, LISTING_COUNT_SQL, LISTING_WHERE};
    use occam_shared::fail_code::FailCode;

    /// The query string `?fail_code=…`, as axum's `Query` reads it.
    fn asking(fail_code: Option<&str>) -> ListParams {
        serde_json::from_value(serde_json::json!({ "fail_code": fail_code }))
            .expect("the listing's parameters")
    }

    /// A listing names a code as the API spells it, trimmed, or is refused
    /// with the codes there are; an absent or empty one filters nothing.
    #[test]
    fn a_listing_names_a_refusal_code_or_is_refused() {
        let got = listing_filters(&asking(Some("measurement_not_whitelisted"))).expect("a code");
        assert_eq!(got.fail_code, Some(FailCode::MeasurementNotWhitelisted));
        let got = listing_filters(&asking(Some(" unclassified "))).expect("a code, trimmed");
        assert_eq!(got.fail_code, Some(FailCode::Unclassified));
        for nothing in [None, Some(""), Some("   ")] {
            let got = listing_filters(&asking(nothing)).expect("no filter");
            assert_eq!(got.fail_code, None, "{nothing:?}");
        }
        for refused in [
            "MRENCLAVE not in whitelist",
            "Measurement_Not_Whitelisted",
            "measurement-not-whitelisted",
            "OCCAM_ERR_001",
        ] {
            let why = listing_filters(&asking(Some(refused))).expect_err("not a code");
            assert!(why.contains("quote_rejected") && why.contains("unclassified"), "{why}");
        }
    }

    /// TCB-POSTURE: `?tcb_posture=` names a verdict, trimmed, or is refused;
    /// `?advisory=` an identifier of `A-Z a-z 0-9 -` of at most 64
    /// characters, or is refused; absent or empty, neither filters.
    #[test]
    fn a_listing_names_a_posture_and_an_advisory_or_is_refused() {
        use occam_shared::tcb_baseline::PostureVerdict;
        let ask = |k: &str, v: Option<&str>| -> super::ListParams {
            serde_json::from_value(serde_json::json!({ k: v })).expect("the listing's parameters")
        };
        let got = listing_filters(&ask("tcb_posture", Some(" behind "))).expect("a verdict");
        assert_eq!(got.tcb_posture, Some(PostureVerdict::Behind));
        for nothing in [None, Some(""), Some("  ")] {
            assert_eq!(listing_filters(&ask("tcb_posture", nothing)).expect("none").tcb_posture, None);
            assert_eq!(listing_filters(&ask("advisory", nothing)).expect("none").advisory, None);
        }
        for refused in ["Behind", "vulnerable", "current,behind"] {
            let why = listing_filters(&ask("tcb_posture", Some(refused))).expect_err("not a verdict");
            assert!(why.contains("current, behind, unknown"), "{why}");
        }
        let got = listing_filters(&ask("advisory", Some("AMD-SB-3059"))).expect("an advisory");
        assert_eq!(got.advisory.as_deref(), Some("AMD-SB-3059"));
        let long = "A".repeat(65);
        for refused in ["AMD SB 3059", "AMD-SB-3059'", "%", long.as_str()] {
            let why = listing_filters(&ask("advisory", Some(refused))).expect_err("not an advisory");
            assert!(why.contains("1 to 64 characters"), "{why}");
        }
        assert_eq!(
            listing_filters(&ask("advisory", Some(&"A".repeat(64)))).expect("64 characters").advisory,
            Some("A".repeat(64))
        );
    }

    /// TCB-POSTURE P8b: `?posture_compliance=` names `non_compliant` or
    /// `compliant`, trimmed, or is refused; absent or empty, it filters
    /// nothing.
    #[test]
    fn tcb_posture_p8b_a_listing_names_a_posture_compliance_or_is_refused() {
        let ask = |v: Option<&str>| -> ListParams {
            serde_json::from_value(serde_json::json!({ "posture_compliance": v })).expect("the listing's parameters")
        };
        assert_eq!(listing_filters(&ask(Some(" non_compliant "))).expect("a value").posture_met, Some(false));
        assert_eq!(listing_filters(&ask(Some("compliant"))).expect("a value").posture_met, Some(true));
        for nothing in [None, Some(""), Some("  ")] {
            assert_eq!(listing_filters(&ask(nothing)).expect("none").posture_met, None);
        }
        for refused in ["noncompliant", "Non_Compliant", "false", "met"] {
            let why = listing_filters(&ask(Some(refused))).expect_err("not a value");
            assert!(why.contains("non_compliant, compliant"), "{why}");
        }
    }

    /// TCB-POSTURE P3b: `?enclave_id=` names a UUID, trimmed, or is refused;
    /// absent or empty, it filters nothing.
    #[test]
    fn a_listing_names_an_enclave_or_is_refused() {
        let ask = |v: Option<&str>| -> ListParams {
            serde_json::from_value(serde_json::json!({ "enclave_id": v })).expect("the listing's parameters")
        };
        let id = uuid::Uuid::from_u128(7);
        let got = listing_filters(&ask(Some(&format!(" {id} ")))).expect("an id");
        assert_eq!(got.enclave_id, Some(id));
        for nothing in [None, Some(""), Some("  ")] {
            assert_eq!(listing_filters(&ask(nothing)).expect("none").enclave_id, None);
        }
        for refused in ["node-a", "7", "00000000-0000-0000-0000-00000000000g"] {
            let why = listing_filters(&ask(Some(refused))).expect_err("not an id");
            assert_eq!(why, "enclave_id must be a UUID");
        }
    }

    /// `?from=` and `?to=` name RFC 3339 instants, trimmed, read in UTC
    /// whatever their offset, or are refused with the field named; absent or
    /// empty, neither bounds anything; a `from` that is not before `to` is
    /// refused, and so is the space an unencoded `+` becomes.
    ///
    /// To watch it fail: return `Ok(Period::default())` from `period`.
    #[test]
    fn a_listing_names_a_period_or_is_refused() {
        use chrono::TimeZone;
        let ask = |from: Option<&str>, to: Option<&str>| -> ListParams {
            serde_json::from_value(serde_json::json!({ "from": from, "to": to })).expect("the listing's parameters")
        };
        let at = |h: u32| chrono::Utc.with_ymd_and_hms(2026, 3, 1, h, 0, 0).single().expect("an instant");
        let got = listing_filters(&ask(Some(" 2026-03-01T10:00:00Z "), Some("2026-03-01T14:00:00+02:00")))
            .expect("a period")
            .period;
        assert_eq!((got.from, got.to), (Some(at(10)), Some(at(12))));
        let got = listing_filters(&ask(Some("2026-03-01T10:00:00.5Z"), None)).expect("from alone").period;
        assert_eq!(got.from, Some(at(10) + chrono::Duration::milliseconds(500)));
        assert_eq!(got.to, None);
        let got = listing_filters(&ask(None, Some("2026-03-01T12:00:00Z"))).expect("to alone").period;
        assert_eq!((got.from, got.to), (None, Some(at(12))));
        for nothing in [None, Some(""), Some("  ")] {
            let got = listing_filters(&ask(nothing, nothing)).expect("no period").period;
            assert_eq!(got, super::Period::default(), "{nothing:?}");
        }
        for refused in ["2026-03-01", "2026-03-01T10:00:00", "2026-03-01T10:00:00 02:00", "yesterday", "1772359200"] {
            let why = listing_filters(&ask(Some(refused), None)).expect_err("not an instant");
            assert!(why.starts_with("from is not an RFC 3339 date-time"), "{why}");
            assert!(why.contains(refused), "{why}");
            let why = listing_filters(&ask(None, Some(refused))).expect_err("not an instant");
            assert!(why.starts_with("to is not an RFC 3339 date-time"), "{why}");
        }
        for (from, to) in [
            ("2026-03-01T12:00:00Z", "2026-03-01T10:00:00Z"),
            ("2026-03-01T12:00:00Z", "2026-03-01T12:00:00Z"),
            ("2026-03-01T12:00:00Z", "2026-03-01T13:00:00+02:00"),
        ] {
            let why = listing_filters(&ask(Some(from), Some(to))).expect_err("an empty period");
            assert_eq!(why, "from must be before to");
        }
    }

    /// The count and the page run one predicate; its code filter admits only
    /// failed records, and classifies them as `fail_code::classify` does -
    /// first prefix in table order, `unclassified` otherwise, compared by
    /// bytes rather than with `LIKE`.
    #[test]
    fn the_count_and_the_page_run_one_predicate_that_lists_refusals_only() {
        assert!(LISTING_COUNT_SQL.ends_with(LISTING_WHERE), "{LISTING_COUNT_SQL}");
        let page = page_sql("ar.attested_at", "DESC");
        assert!(page.contains(LISTING_WHERE), "{page}");
        assert!(page.ends_with("LIMIT $14 OFFSET $15"), "{page}");
        for needed in [
            "AND ($12::timestamptz IS NULL OR ar.attested_at >= $12)",
            "AND ($13::timestamptz IS NULL OR ar.attested_at < $13)",
        ] {
            assert!(LISTING_WHERE.contains(needed), "{needed:?} is not in {LISTING_WHERE}");
        }
        assert!(LISTING_WHERE.contains("AND ($10::uuid IS NULL OR ar.enclave_id = $10)"), "{LISTING_WHERE}");
        assert!(
            LISTING_WHERE.contains("AND ($11::text IS NULL OR (ar.posture_compliance->>'met') = $11)"),
            "{LISTING_WHERE}"
        );
        for needed in [
            "AND ($7::text IS NULL OR (ar.result = 'fail' AND COALESCE(",
            "FROM unnest($1::text[], $2::text[]) WITH ORDINALITY AS r(prefix, code, ord)",
            "WHERE starts_with(ar.fail_reason, r.prefix)",
            "ORDER BY r.ord LIMIT 1), 'unclassified') = $7))",
        ] {
            assert!(LISTING_WHERE.contains(needed), "{needed:?} is not in {LISTING_WHERE}");
        }
        assert!(!LISTING_WHERE.contains("LIKE r."), "{LISTING_WHERE}");
    }
}

/// The listing's SQL on a real PostgreSQL: the database gives a reason the
/// code `fail_code::classify` gives, and the count and the page, bound by
/// [`listing_binds`] as the handler binds them, filter by it (2026-10-06).
///
/// ```sh
/// OCCAM_TEST_DATABASE_URL=postgres://postgres:PASSWORD@localhost:5432/occam \
///     cargo test -p occam-api-gw --bins -- --ignored attestations::pg_integration
/// ```
#[cfg(test)]
mod pg_integration {
    use super::*;
    use occam_shared::fail_code::{classify, sql_rules, RULES};
    use sqlx::postgres::PgPoolOptions;

    /// `code_of_record!`, the expression the listing runs.
    const CODE_OF_RECORD: &str = code_of_record!();

    async fn connect() -> sqlx::PgPool {
        let url = std::env::var("OCCAM_TEST_DATABASE_URL")
            .expect("OCCAM_TEST_DATABASE_URL: this test was asked for and has no database");
        PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connects")
    }

    async fn run(conn: &mut sqlx::PgConnection, statement: &str) {
        sqlx::query(sqlx::AssertSqlSafe(statement))
            .execute(&mut *conn)
            .await
            .unwrap_or_else(|e| panic!("{statement}: {e}"));
    }

    /// Every rule's prefix, with something after it and one character short
    /// of it, and sentences no rule names: the database and `classify` agree
    /// on each, and on a NULL reason.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL database: set OCCAM_TEST_DATABASE_URL"]
    async fn the_database_gives_a_reason_the_code_classify_gives() {
        let pool = connect().await;
        let mut reasons: Vec<String> = Vec::new();
        for r in RULES {
            reasons.push(r.prefix.to_owned());
            reasons.push(format!("{} (and what follows)", r.prefix));
            let mut short = r.prefix.to_owned();
            short.pop();
            reasons.push(short);
        }
        for other in [
            "",
            "Verification failed",
            "Verification failed (OCCAM_ERR_009)",
            "OCCAMXERRX001",
            "OCCAM%ERR%001",
            "note: MRENCLAVE not in whitelist",
            "mrenclave not in whitelist",
            "MRENCLAVE not in whitelist \u{2014} \u{e9}",
        ] {
            reasons.push(other.to_owned());
        }
        let rules = sql_rules();
        let sql = format!(
            "SELECT ar.fail_reason, {CODE_OF_RECORD} \
             FROM unnest($3::text[]) WITH ORDINALITY AS ar(fail_reason, n) ORDER BY ar.n"
        );
        let got: Vec<(String, String)> = sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
            .bind(&rules.0)
            .bind(&rules.1)
            .bind(&reasons)
            .fetch_all(&pool)
            .await
            .expect("the classification runs");
        assert_eq!(got.len(), reasons.len());
        for ((reason, code), sent) in got.iter().zip(&reasons) {
            assert_eq!(reason, sent, "the rows came back in another order");
            assert_eq!(code, classify(reason).as_str(), "{reason:?}");
        }
        let null = format!("SELECT {CODE_OF_RECORD} FROM (SELECT NULL::text AS fail_reason) ar");
        let (code,): (String,) = sqlx::query_as(sqlx::AssertSqlSafe(&*null))
            .bind(&rules.0)
            .bind(&rules.1)
            .fetch_one(&pool)
            .await
            .expect("a NULL reason is classified");
        assert_eq!(code, FailCode::Unclassified.as_str());
    }

    /// The count and the page, as the handler binds them, on scratch tables
    /// holding the columns they read: each filter, the code's included, and
    /// the two together, count exactly the rows of the page.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL database: set OCCAM_TEST_DATABASE_URL"]
    async fn the_listing_filters_by_code_under_the_handlers_binds() {
        let pool = connect().await;
        let mut conn = pool.acquire().await.expect("a connection");
        let scratch = format!("occam_att_it_{}", Uuid::new_v4().simple());
        run(&mut conn, &format!("CREATE SCHEMA {scratch}")).await;
        run(&mut conn, &format!("SET search_path TO {scratch}")).await;
        run(&mut conn, "CREATE TABLE enclaves (id UUID PRIMARY KEY, node_id TEXT NOT NULL, region TEXT)")
            .await;
        run(
            &mut conn,
            "CREATE TABLE attestation_records (id UUID PRIMARY KEY, enclave_id UUID NOT NULL, \
             tenant_id UUID NOT NULL, result TEXT NOT NULL, tcb_status TEXT NOT NULL, \
             fail_reason TEXT, tee_type TEXT NOT NULL, policy_id UUID, latency_ms INTEGER, \
             attested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), tcb_posture JSONB, posture_compliance JSONB)",
        )
        .await;
        let outcome = exercise(&mut conn).await;
        run(&mut conn, "RESET search_path").await;
        run(&mut conn, &format!("DROP SCHEMA {scratch} CASCADE")).await;
        outcome.expect("every listing counted and paged the rows its filters name");
    }

    /// TCB-POSTURE: a third tenant's three passes, one behind on
    /// AMD-SB-3059, one current, one without a posture; the tenant.
    async fn posture_records(conn: &mut sqlx::PgConnection, enclave: Uuid) -> Result<Uuid, String> {
        let tenant = Uuid::new_v4();
        let behind = serde_json::json!({"baseline": null, "level": "lowest_of_committed_launch_signing",
            "verdict": "behind", "advisories": [{"id": "AMD-SB-3059", "status": "behind", "missing": {"snp": 8}}]});
        let current = serde_json::json!({"baseline": null, "level": "lowest_of_committed_launch_signing",
            "verdict": "current", "advisories": [{"id": "AMD-SB-1", "status": "met"}]});
        for posture in [Some(behind), Some(current), None] {
            sqlx::query(
                "INSERT INTO attestation_records (id, enclave_id, tenant_id, result, tcb_status, \
                 tee_type, tcb_posture) VALUES ($1, $2, $3, 'pass', 'NotPublished', 'SEV_SNP', $4)",
            )
            .bind(Uuid::new_v4())
            .bind(enclave)
            .bind(tenant)
            .bind(posture)
            .execute(&mut *conn)
            .await
            .map_err(|e| format!("posture record: {e}"))?;
        }
        Ok(tenant)
    }

    /// TCB-POSTURE P8b: a fourth tenant's four passes, two non-compliant,
    /// one compliant, one without an outcome; the tenant.
    async fn compliance_records(conn: &mut sqlx::PgConnection, enclave: Uuid) -> Result<Uuid, String> {
        let tenant = Uuid::new_v4();
        let not_met = serde_json::json!({"mode": "report", "met": false,
            "reason": "TCB posture requirement not met: advisory AMD-SB-3059 is behind", "baseline_revision": 2});
        let met = serde_json::json!({"mode": "report", "met": true, "reason": null, "baseline_revision": 2});
        // Two not met and one met, so that a filter selecting the other
        // outcome counts otherwise (the watch case MISSED with one of each).
        for compliance in [Some(not_met.clone()), Some(not_met), Some(met), None] {
            sqlx::query(
                "INSERT INTO attestation_records (id, enclave_id, tenant_id, result, tcb_status, \
                 tee_type, posture_compliance) VALUES ($1, $2, $3, 'pass', 'NotPublished', 'SEV_SNP', $4)",
            )
            .bind(Uuid::new_v4())
            .bind(enclave)
            .bind(tenant)
            .bind(compliance)
            .execute(&mut *conn)
            .await
            .map_err(|e| format!("compliance record: {e}"))?;
        }
        Ok(tenant)
    }

    /// A fifth tenant's five records, one at each hour 0 to 4 of a day long
    /// past (so that no other fixture's record, attested now, is in a period
    /// of these), the one at hour 2 a refusal; the tenant, and hour `n`.
    async fn period_records(
        conn: &mut sqlx::PgConnection,
        enclave: Uuid,
    ) -> Result<(Uuid, impl Fn(i64) -> DateTime<Utc>), String> {
        let tenant = Uuid::new_v4();
        let day: DateTime<Utc> = "2020-03-01T00:00:00Z".parse().map_err(|e| format!("the day: {e}"))?;
        let hour = move |n: i64| day + chrono::Duration::hours(n);
        for n in 0..5_i64 {
            sqlx::query(
                "INSERT INTO attestation_records (id, enclave_id, tenant_id, result, tcb_status, \
                 tee_type, attested_at) VALUES ($1, $2, $3, $4, 'NotPublished', 'SEV_SNP', $5)",
            )
            .bind(Uuid::new_v4())
            .bind(enclave)
            .bind(tenant)
            .bind(if n == 2 { "fail" } else { "pass" })
            .bind(hour(n))
            .execute(&mut *conn)
            .await
            .map_err(|e| format!("period record: {e}"))?;
        }
        Ok((tenant, hour))
    }

    /// TCB-POSTURE P3b: a second enclave, with one pass of `tenant`; its id.
    async fn other_enclave_record(conn: &mut sqlx::PgConnection, tenant: Uuid) -> Result<Uuid, String> {
        let other = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO attestation_records (id, enclave_id, tenant_id, result, tcb_status, \
             tee_type) VALUES ($1, $2, $3, 'pass', 'NotPublished', 'SEV_SNP')",
        )
        .bind(Uuid::new_v4())
        .bind(other)
        .bind(tenant)
        .execute(&mut *conn)
        .await
        .map_err(|e| format!("other enclave: {e}"))?;
        Ok(other)
    }

    /// The rows: tenant A's refusals of three kinds, two without a code, two
    /// passes (one carrying a reason, which a pass never has a code for), and
    /// tenant B's refusal.
    async fn exercise(conn: &mut sqlx::PgConnection) -> Result<(), String> {
        let (tenant_a, tenant_b, enclave) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        sqlx::query("INSERT INTO enclaves (id, node_id, region) VALUES ($1, 'node-a', 'eu-west-gra')")
            .bind(enclave)
            .execute(&mut *conn)
            .await
            .map_err(|e| format!("enclave: {e}"))?;
        let records: [(Uuid, &str, Option<&str>); 7] = [
            (tenant_a, "fail", Some("MRENCLAVE not in whitelist")),
            (tenant_a, "fail", Some("Verification failed (OCCAM_ERR_008)")),
            (tenant_a, "fail", None),
            (tenant_a, "fail", Some("a sentence no rule names")),
            (tenant_a, "pass", None),
            (tenant_a, "pass", Some("MRENCLAVE not in whitelist")),
            (tenant_b, "fail", Some("MRENCLAVE not in whitelist")),
        ];
        for (tenant, result, reason) in records {
            sqlx::query(
                "INSERT INTO attestation_records (id, enclave_id, tenant_id, result, tcb_status, \
                 fail_reason, tee_type) VALUES ($1, $2, $3, $4, 'NotPublished', $5, 'SEV_SNP')",
            )
            .bind(Uuid::new_v4())
            .bind(enclave)
            .bind(tenant)
            .bind(result)
            .bind(reason)
            .execute(&mut *conn)
            .await
            .map_err(|e| format!("record: {e}"))?;
        }
        let tenant_c = posture_records(&mut *conn, enclave).await?;
        let other = other_enclave_record(&mut *conn, tenant_b).await?;
        let tenant_d = compliance_records(&mut *conn, enclave).await?;
        let filters = |result: Option<&str>, search: Option<&str>, code: Option<FailCode>| ListingFilters {
            search: search.map(str::to_owned),
            tee_type: search.map(|_| "SEV_SNP".to_owned()),
            result: result.map(str::to_owned),
            fail_code: code,
            tcb_posture: None,
            advisory: None,
            enclave_id: None,
            posture_met: None,
            period: Period::default(),
        };
        let posture = |verdict: Option<PostureVerdict>, advisory: Option<&str>| ListingFilters {
            tcb_posture: verdict,
            advisory: advisory.map(str::to_owned),
            ..filters(None, None, None)
        };
        let cases = [
            (Some(tenant_a), filters(None, None, Some(FailCode::MeasurementNotWhitelisted)), 1),
            (Some(tenant_a), filters(None, None, Some(FailCode::Unclassified)), 2),
            (Some(tenant_a), filters(None, None, Some(FailCode::PlatformTcbRejected)), 1),
            (Some(tenant_a), filters(None, None, None), 6),
            (None, filters(None, None, Some(FailCode::MeasurementNotWhitelisted)), 2),
            (Some(tenant_a), filters(Some("pass"), None, Some(FailCode::MeasurementNotWhitelisted)), 0),
            (Some(tenant_a), filters(None, Some("%node-a%"), Some(FailCode::MeasurementNotWhitelisted)), 1),
            (Some(tenant_a), filters(None, Some("%node-b%"), None), 0),
            (Some(tenant_c), posture(None, None), 3),
            (Some(tenant_c), posture(Some(PostureVerdict::Behind), None), 1),
            (Some(tenant_c), posture(Some(PostureVerdict::Current), None), 1),
            (Some(tenant_c), posture(Some(PostureVerdict::Unknown), None), 0),
            (Some(tenant_c), posture(None, Some("AMD-SB-3059")), 1),
            (Some(tenant_c), posture(None, Some("AMD-SB-9999")), 0),
            // A bulletin the current record meets is not named `behind`.
            (Some(tenant_c), posture(None, Some("AMD-SB-1")), 0),
            (Some(tenant_a), posture(Some(PostureVerdict::Behind), None), 0),
            // P3b: one enclave's records; the other enclave's none.
            (Some(tenant_c), ListingFilters { enclave_id: Some(enclave), ..filters(None, None, None) }, 3),
            (None, ListingFilters { enclave_id: Some(other), ..filters(None, None, None) }, 1),
            (Some(tenant_a), ListingFilters { enclave_id: Some(other), ..filters(None, None, None) }, 0),
            // P8b: the report outcome; a record without one matches neither.
            (Some(tenant_d), filters(None, None, None), 4),
            (Some(tenant_d), ListingFilters { posture_met: Some(false), ..filters(None, None, None) }, 2),
            (Some(tenant_d), ListingFilters { posture_met: Some(true), ..filters(None, None, None) }, 1),
            (Some(tenant_d), ListingFilters { posture_met: Some(false), ..filters(Some("fail"), None, None) }, 0),
            (Some(tenant_c), ListingFilters { posture_met: Some(false), ..filters(None, None, None) }, 0),
        ];
        listed_as_expected(&mut *conn, &cases).await?;
        exercise_period(conn, enclave, tenant_a).await
    }

    /// The period, under the handler's binds: `from` inclusive, `to`
    /// exclusive, either alone, on a tenant's records at hours 0 to 4; with
    /// another filter; and `stranger`'s records, attested now, in none of it.
    ///
    /// To watch it fail: write `ar.attested_at <= $13` in `listing_predicate!`.
    async fn exercise_period(conn: &mut sqlx::PgConnection, enclave: Uuid, stranger: Uuid) -> Result<(), String> {
        let (tenant, hour) = period_records(&mut *conn, enclave).await?;
        let within = |from: Option<i64>, to: Option<i64>| ListingFilters {
            search: None,
            tee_type: None,
            result: None,
            fail_code: None,
            tcb_posture: None,
            advisory: None,
            enclave_id: None,
            posture_met: None,
            period: Period { from: from.map(&hour), to: to.map(&hour) },
        };
        let cases = [
            (Some(tenant), within(None, None), 5),
            (Some(tenant), within(Some(1), None), 4),
            (Some(tenant), within(None, Some(3)), 3),
            (Some(tenant), within(Some(1), Some(3)), 2),
            (Some(tenant), within(Some(4), Some(5)), 1),
            (Some(tenant), within(Some(5), None), 0),
            (Some(tenant), ListingFilters { result: Some("fail".to_owned()), ..within(Some(1), Some(4)) }, 1),
            (Some(tenant), ListingFilters { enclave_id: Some(enclave), ..within(Some(2), Some(4)) }, 2),
            (Some(stranger), within(Some(0), Some(5)), 0),
        ];
        listed_as_expected(conn, &cases).await
    }

    /// Each case's count and page, bound as the handler binds them, are the
    /// rows expected, every one of the code its filter names.
    async fn listed_as_expected(
        conn: &mut sqlx::PgConnection,
        cases: &[(Option<Uuid>, ListingFilters, i64)],
    ) -> Result<(), String> {
        let rules = sql_rules();
        let page = page_sql("ar.attested_at", "DESC");
        for (scope, filter, expected) in cases {
            let (count,): (i64,) = listing_binds(sqlx::query_as(LISTING_COUNT_SQL), &rules, *scope, filter)
                .fetch_one(&mut *conn)
                .await
                .map_err(|e| format!("count {filter:?}: {e}"))?;
            let listed: Vec<AttestationRow> = listing_binds(sqlx::query_as(sqlx::AssertSqlSafe(&*page)), &rules, *scope, filter)
                .bind(100_i64)
                .bind(0_i64)
                .fetch_all(&mut *conn)
                .await
                .map_err(|e| format!("page {filter:?}: {e}"))?;
            let codes: Vec<Option<FailCode>> = listed
                .into_iter()
                .map(|row| row.into_response(&K8sJoins::default(), &EnclaveMeasurements::default()).fail_code)
                .collect();
            let every_code_wanted = filter
                .fail_code
                .is_none_or(|want| codes.iter().all(|got| *got == Some(want)));
            if count != *expected || i64::try_from(codes.len()) != Ok(*expected) || !every_code_wanted {
                return Err(format!("{scope:?} {filter:?}: count {count}, page {codes:?}, expected {expected}"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod order_column_tests {
    /// The statement appends `{direction} NULLS LAST` to what this returns,
    /// so no column may carry a modifier of its own.
    #[test]
    fn every_sort_column_is_a_bare_column() {
        for key in [
            None,
            Some("enclave"),
            Some("tee_type"),
            Some("status"),
            Some("tcb_status"),
            Some("latency_ms"),
            Some("latency"),
            Some("timestamp"),
            Some("anything"),
        ] {
            let col = super::order_column(key);
            assert!(!col.contains(' '), "{key:?} sorts by `{col}`, not a bare column");
        }
    }
}
