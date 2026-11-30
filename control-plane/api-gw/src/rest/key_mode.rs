//! The key mode an image's policy was registered under, declared once.
//!
//! ```text
//! GET  /api/v1/policies/:id/key-mode            - the tenant, or an administrator
//! PUT  /api/v1/policies/:id/key-mode            - the tenant, or an administrator; audited
//! POST /api/v1/policies/:id/key-mode/supersede  - the tenant, or an administrator; audited
//! ```
//!
//! # Why (2026-10-30, lot TRANSPARENCY; a default for the user to confirm)
//!
//! `occam-image register` builds an image in one of three key modes
//! (`docs/architecture/customer-key-mode.md`): `whole` (oCCAM stores each
//! key, which the operator can open), `split` (oCCAM stores one share) and
//! `customer` (oCCAM stores no value). The service could not tell a customer
//! image from a whole one whose secrets were deleted: both are a policy with
//! nothing stored. `register` now declares the mode of the image's policy,
//! and the dashboard reads it here.
//!
//! # What it is, and what it is not
//!
//! **Declared, not attested**, and outside the signed policy set: it is what
//! the tenant's tool said, and an operator could write it too. What the
//! service enforces from it narrows, never widens: a policy declared
//! `customer` takes no secret (`PUT /secrets/{name}` answers 409,
//! [`CUSTOMER_STORE_REFUSAL`]), and is declared so only while it holds none.
//! Written once per policy (SELECT and INSERT, by grant): the same mode again
//! is 200 `created: false`, another one 409.
//!
//! # A declaration superseded (Fable audit of 2026-11-01)
//!
//! Any principal of the tenant may declare, and a declaration was for ever:
//! a `customer` written by mistake (or by another tool of the tenant before
//! `occam-image register` ran) left the image's policy refusing every secret
//! with no way back short of a new image. `POST .../key-mode/supersede`
//! (the tenant or an administrator, a reason of 1 to 512 characters) appends
//! a row to `policy_key_mode_supersessions`, audited
//! `policy.key_mode_superseded` first; the mode in force is the newest
//! supersession's, else the declaration's. Nothing is updated or deleted
//! (SELECT and INSERT, by grant), so every earlier mode stays readable. A
//! supersession is refused while the policy holds a secret, whatever the two
//! modes: a mode describes where an image's keys are kept, and changing it
//! under stored keys would describe them wrongly. It takes the same
//! per-policy lock ([`LOCK_SQL`]) as the declaration and the secret store.
//!
//! Written on the workstation on 2026-10-30: built and tested in WSL, not
//! built on the server, not deployed.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use occam_shared::audit_client::AuditEntry;
use occam_shared::{AuditAction, OccamErrorCode};

use crate::middleware::auth::{AuditActor, AuthIdentity};
use crate::middleware::tenant_ctx::TenantCtx;
use crate::rest::error_response;
use crate::AppState;

/// The three key modes, as `occam.image.KEY_MODES` names them.
pub const KEY_MODES: [&str; 3] = ["whole", "split", "customer"];

/// The refusal of a secret under a policy declared `customer`.
pub const CUSTOMER_STORE_REFUSAL: &str = concat!(
    "This policy's image was registered in the customer key mode: oCCAM stores ",
    "no value of its keys, which the customer's releaser holds. A secret stored ",
    "here could be read by the operator and would never be asked for by the cVM."
);

/// The ONE rule of a policy's key mode in force, as SQL: the newest
/// supersession's mode, else the declaration's (the newest by `declared_at`,
/// a policy's one row since `policy_id` is its key), `NULL` when nothing is
/// declared. `$id` is the SQL expression naming the policy (`$1`, `p.id`).
/// Every reader takes it from here: [`POLICY_SQL`], [`IS_CUSTOMER_SQL`] and
/// `rest::key_custody::CUSTODY_SQL` (lot 9 read the declaration alone, which
/// lot 8's supersession would have left behind).
macro_rules! in_force_key_mode_sql {
    ($id:literal) => {
        concat!(
            "COALESCE((SELECT x.key_mode FROM policy_key_mode_supersessions x WHERE x.policy_id = ",
            $id,
            " ORDER BY x.superseded_at DESC LIMIT 1), ",
            "(SELECT k.key_mode FROM policy_key_modes k WHERE k.policy_id = ",
            $id,
            " ORDER BY k.declared_at DESC LIMIT 1))"
        )
    };
}
pub(crate) use in_force_key_mode_sql;

/// The policy, its tenant and whether it is retired; the mode in force, if
/// any ([`in_force_key_mode_sql`]), when it was declared, and when it was
/// last superseded.
const POLICY_SQL: &str = concat!(
    "SELECT p.tenant_id, p.name, p.retired_at, ",
    in_force_key_mode_sql!("p.id"),
    " AS key_mode, k.declared_at, s.superseded_at ",
    "FROM policies p LEFT JOIN policy_key_modes k ON k.policy_id = p.id ",
    "LEFT JOIN LATERAL (SELECT x.key_mode, x.superseded_at FROM policy_key_mode_supersessions x ",
    "WHERE x.policy_id = p.id ORDER BY x.superseded_at DESC LIMIT 1) s ON TRUE ",
    "WHERE p.id = $1 AND ($2::uuid IS NULL OR p.tenant_id = $2)"
);
/// How many secrets the policy holds.
const SECRETS_SQL: &str = "SELECT COUNT(*) FROM released_secrets WHERE policy_id = $1";
/// The declaration: `ON CONFLICT DO NOTHING`, INSERT only.
const INSERT_SQL: &str = concat!(
    "INSERT INTO policy_key_modes (policy_id, tenant_id, key_mode, declared_by) ",
    "VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING RETURNING declared_at"
);
/// The transaction lock both writers of a policy's secrets-or-mode take
/// (2026-10-30, the lot's verification): this declaration's count and INSERT,
/// and `rest::secrets`'s re-check and upsert. Without it a store arriving
/// between the count and the INSERT passed its own check (no declaration yet)
/// and left a secret under a `customer` policy. An advisory lock needs no
/// privilege on any table; `7243` names this lock among the database's.
pub const LOCK_SQL: &str = "SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text, 7243))";
/// Whether the mode IN FORCE of a policy is `customer` (the newest
/// supersession's, else the declaration's): `rest::secrets` asks it. `false`
/// when nothing is declared.
pub const IS_CUSTOMER_SQL: &str = concat!("SELECT COALESCE(", in_force_key_mode_sql!("$1"), ", '') = 'customer'");
/// A supersession, appended: no `ON CONFLICT`, INSERT only.
const SUPERSEDE_SQL: &str = concat!(
    "INSERT INTO policy_key_mode_supersessions (policy_id, tenant_id, key_mode, reason, superseded_by) ",
    "VALUES ($1, $2, $3, $4, $5) RETURNING superseded_at"
);

/// The schema's grants on the two tables, as the tests hold them.
#[cfg(test)]
const GRANTS: [&str; 2] = [
    "GRANT SELECT, INSERT ON policy_key_modes TO occam;",
    "GRANT SELECT, INSERT ON policy_key_mode_supersessions TO occam;",
];

/// The answer of both routes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyKeyMode {
    /// The policy.
    pub policy_id: Uuid,
    /// Its tenant.
    pub tenant_id: Uuid,
    /// `whole`, `split` or `customer`, the mode IN FORCE (the newest
    /// supersession's, else the declaration's); `null` when nothing was
    /// declared (an image registered before 2026-10-30, or a policy that is
    /// no image's).
    pub key_mode: Option<String>,
    /// When it was declared.
    pub declared_at: Option<DateTime<Utc>>,
    /// When the declaration was last superseded (Fable audit of
    /// 2026-11-01); `null` when it never was.
    pub superseded_at: Option<DateTime<Utc>>,
    /// Always `true` when `key_mode` is set: the tenant's tool said so; the
    /// service attests nothing of it.
    pub declared_not_attested: bool,
    /// Whether this request wrote the declaration (`PUT` only; `false` on `GET`).
    pub created: bool,
}

/// The body of `PUT /api/v1/policies/{id}/key-mode`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclareKeyMode {
    /// `whole`, `split` or `customer`.
    pub key_mode: String,
}

/// The body of `POST /api/v1/policies/{id}/key-mode/supersede`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupersedeKeyMode {
    /// The mode now in force: `whole`, `split` or `customer`, not the one in
    /// force already.
    pub key_mode: String,
    /// Why: 1 to 512 characters, no control character, kept in the row and
    /// in the `policy.key_mode_superseded` entry.
    pub reason: String,
}

/// The routes, under `/api/v1`. `:id`, the name every policy route uses at
/// that position.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/policies/{id}/key-mode", get(get_key_mode).put(declare_key_mode))
        .route("/policies/{id}/key-mode/supersede", axum::routing::post(supersede_key_mode))
}

type PolicyRow = (
    Uuid,
    String,
    Option<DateTime<Utc>>,
    Option<String>,
    Option<DateTime<Utc>>,
    Option<DateTime<Utc>>,
);

/// Why a declaration is refused, from what is stored, or `None`.
fn declaration_problem(requested: &str, declared: Option<&str>, secrets: i64) -> Option<(StatusCode, String)> {
    if !KEY_MODES.contains(&requested) {
        return Some((StatusCode::BAD_REQUEST, format!("key_mode {requested:?}: whole, split or customer")));
    }
    if let Some(d) = declared {
        if d != requested {
            return Some((
                StatusCode::CONFLICT,
                format!("this policy is declared {d}: a key mode is declared once, an image's keys do not change mode"),
            ));
        }
    }
    if requested == "customer" && secrets > 0 && declared.is_none() {
        return Some((
            StatusCode::CONFLICT,
            format!(
                "this policy holds {secrets} secret(s): an image in the customer key mode has none stored. \
                 Delete them first"
            ),
        ));
    }
    None
}

/// Why a declaration is refused once its mode differs from the one stored
/// (if any), in order: a retired policy (409 `OCCAM_ERR_017`), then
/// [`declaration_problem`] (`OCCAM_ERR_014`). The handler's one call, so that
/// the retirement guard is held by a test with no database.
fn declaration_refusal(
    requested: &str,
    name: &str,
    retired_at: Option<DateTime<Utc>>,
    declared: Option<&str>,
    secrets: i64,
) -> Option<(StatusCode, OccamErrorCode, String)> {
    if let Some(reason) = occam_shared::policy_retirement::refusal(name, retired_at) {
        return Some((StatusCode::CONFLICT, OccamErrorCode::PolicyRetired, reason));
    }
    declaration_problem(requested, declared, secrets).map(|(status, m)| (status, OccamErrorCode::ValidationFailed, m))
}

/// Why a supersession's body is refused (400), before anything is read: a
/// mode not one of three, or a reason not 1 to 512 characters on one line.
fn supersession_body_problem(req: &SupersedeKeyMode) -> Option<String> {
    if !KEY_MODES.contains(&req.key_mode.as_str()) {
        return Some(format!("key_mode {:?}: whole, split or customer", req.key_mode));
    }
    crate::rest::dp_bundle::reason_problem(&req.reason)
}

/// Why a supersession is refused, from what is stored, in order: a mode not
/// one of three or a malformed reason (400), a retired policy (409
/// `OCCAM_ERR_017`), nothing declared (404 `OCCAM_ERR_015`: declare it with
/// `PUT`), the mode already in force (409), a secret stored (409).
fn supersession_refusal(
    req: &SupersedeKeyMode,
    name: &str,
    retired_at: Option<DateTime<Utc>>,
    in_force: Option<&str>,
    secrets: i64,
) -> Option<(StatusCode, OccamErrorCode, String)> {
    if let Some(problem) = supersession_body_problem(req) {
        return Some((StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, problem));
    }
    if let Some(reason) = occam_shared::policy_retirement::refusal(name, retired_at) {
        return Some((StatusCode::CONFLICT, OccamErrorCode::PolicyRetired, reason));
    }
    let Some(current) = in_force else {
        return Some((
            StatusCode::NOT_FOUND,
            OccamErrorCode::ResourceNotFound,
            "no key mode is declared for this policy: declare it with PUT, nothing is superseded".to_owned(),
        ));
    };
    if current == req.key_mode {
        return Some((
            StatusCode::CONFLICT,
            OccamErrorCode::ValidationFailed,
            format!("this policy's key mode is {current} already: nothing to supersede"),
        ));
    }
    if secrets > 0 {
        return Some((
            StatusCode::CONFLICT,
            OccamErrorCode::ValidationFailed,
            format!(
                "this policy holds {secrets} secret(s): a key mode is superseded only while no secret is stored, \
                 since it describes where the image's keys are kept. Delete them first"
            ),
        ));
    }
    None
}

/// The `policy.key_mode_superseded` entry, under the policy's tenant: the
/// mode now in force, the one it supersedes, and why.
fn supersession_entry(
    tenant: Uuid,
    actor: &AuditActor,
    policy: Uuid,
    name: &str,
    mode: &str,
    previous: &str,
    reason: &str,
) -> AuditEntry {
    AuditEntry {
        tenant_id: tenant,
        actor: actor.kind.clone(),
        actor_id: actor.id.clone(),
        action: AuditAction::PolicyKeyModeSuperseded,
        enclave_id: None,
        details_plaintext: format!("policy:{policy} name:{name} key_mode:{mode} supersedes:{previous} reason:{reason}")
            .into_bytes(),
    }
}

/// The `policy.key_mode_declared` entry, under the policy's tenant.
fn declaration_entry(tenant: Uuid, actor: &AuditActor, policy: Uuid, name: &str, mode: &str) -> AuditEntry {
    AuditEntry {
        tenant_id: tenant,
        actor: actor.kind.clone(),
        actor_id: actor.id.clone(),
        action: AuditAction::PolicyKeyModeDeclared,
        enclave_id: None,
        details_plaintext: format!("policy:{policy} name:{name} key_mode:{mode}").into_bytes(),
    }
}

async fn policy_row(state: &AppState, id: Uuid, scope: Option<Uuid>) -> Result<Option<PolicyRow>, sqlx::Error> {
    sqlx::query_as(POLICY_SQL).bind(id).bind(scope).fetch_optional(&state.db).await
}

fn not_found() -> Response {
    error_response(StatusCode::NOT_FOUND, OccamErrorCode::PolicyViolation, "Policy not found")
}

fn body(id: Uuid, row: &PolicyRow, created: bool) -> Response {
    let (tenant_id, _, _, key_mode, declared_at, superseded_at) = row.clone();
    (
        StatusCode::OK,
        Json(PolicyKeyMode {
            policy_id: id,
            tenant_id,
            declared_not_attested: key_mode.is_some(),
            key_mode,
            declared_at,
            superseded_at,
            created,
        }),
    )
        .into_response()
}

/// `GET /api/v1/policies/{id}/key-mode`. 404 for a policy not the caller's;
/// 503 when it cannot be read.
async fn get_key_mode(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Path(id): Path<Uuid>,
) -> Response {
    let scope = crate::rest::scope::listing_scope(identity.as_ref().map(|e| &e.0), tenant_ctx.tenant_id, None);
    match policy_row(&state, id, scope).await {
        Ok(Some(row)) => body(id, &row, false),
        Ok(None) => not_found(),
        Err(e) => crate::rest::read_unavailable("policy's key mode", &e),
    }
}

/// `PUT /api/v1/policies/{id}/key-mode` - declare it, once. 400 a mode not
/// one of three; 404 no such policy of the caller's; 409 a retired policy,
/// another mode already declared, or `customer` over stored secrets; 503 a
/// read that failed or no audit entry (`OCCAM_ERR_016`).
async fn declare_key_mode(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Path(id): Path<Uuid>,
    Json(req): Json<DeclareKeyMode>,
) -> Response {
    if !KEY_MODES.contains(&req.key_mode.as_str()) {
        return error_response(
            StatusCode::BAD_REQUEST,
            OccamErrorCode::ValidationFailed,
            &format!("key_mode {:?}: whole, split or customer", req.key_mode),
        );
    }
    let scope = crate::rest::scope::listing_scope(identity.as_ref().map(|e| &e.0), tenant_ctx.tenant_id, None);
    let row = match policy_row(&state, id, scope).await {
        Ok(Some(row)) => row,
        Ok(None) => return not_found(),
        Err(e) => return crate::rest::read_unavailable("policy's key mode", &e),
    };
    let (tenant, name, retired_at, declared, _, _) = row.clone();
    if declared.as_deref() == Some(req.key_mode.as_str()) {
        return body(id, &row, false);
    }
    // The count and the INSERT under the lock `rest::secrets` takes too.
    let mut tx = match state.db.begin().await {
        Ok(tx) => tx,
        Err(e) => return crate::rest::read_unavailable("policy's secrets", &e),
    };
    if let Err(e) = sqlx::query(LOCK_SQL).bind(id).execute(&mut *tx).await {
        return crate::rest::read_unavailable("policy's secrets", &e);
    }
    let secrets: i64 = match sqlx::query_scalar(SECRETS_SQL).bind(id).fetch_one(&mut *tx).await {
        Ok(n) => n,
        Err(e) => return crate::rest::read_unavailable("policy's secrets", &e),
    };
    if let Some((status, code, message)) =
        declaration_refusal(&req.key_mode, &name, retired_at, declared.as_deref(), secrets)
    {
        return error_response(status, code, &message);
    }
    let actor = crate::middleware::auth::audit_actor(identity.as_ref().map(|e| &e.0), tenant_ctx.tenant_id);
    if state
        .audit_client
        .require(declaration_entry(tenant, &actor, id, &name, &req.key_mode))
        .await
        .is_err()
    {
        return crate::rest::audit_unavailable();
    }
    let inserted: Result<Option<(DateTime<Utc>,)>, _> = match sqlx::query_as(INSERT_SQL)
        .bind(id)
        .bind(tenant)
        .bind(&req.key_mode)
        .bind(&actor.id)
        .fetch_optional(&mut *tx)
        .await
    {
        Ok(row) => tx.commit().await.map(|()| row),
        Err(e) => Err(e),
    };
    match inserted {
        Ok(Some((at,))) => {
            tracing::info!(policy_id = %id, key_mode = %req.key_mode, "policy key mode declared");
            body(id, &(tenant, name, retired_at, Some(req.key_mode.clone()), Some(at), None), true)
        }
        // A concurrent declaration: read it back, the same mode or a 409.
        Ok(None) => match policy_row(&state, id, Some(tenant)).await {
            Ok(Some(now)) if now.3.as_deref() == Some(req.key_mode.as_str()) => body(id, &now, false),
            Ok(Some(now)) => error_response(
                StatusCode::CONFLICT,
                OccamErrorCode::ValidationFailed,
                &format!("this policy is declared {} by a concurrent request", now.3.unwrap_or_default()),
            ),
            Ok(None) => not_found(),
            Err(e) => crate::rest::read_unavailable("policy's key mode", &e),
        },
        Err(e) => {
            tracing::error!(error = %e, "policy key mode: the declaration was not stored");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "The key mode could not be stored",
            )
        }
    }
}

/// `POST /api/v1/policies/{id}/key-mode/supersede` - the mode in force
/// replaced by another, appended (Fable audit of 2026-11-01). 400 a mode not
/// one of three or a malformed reason; 404 no such policy of the caller's, or
/// nothing declared; 409 a retired policy, the mode in force already, or a
/// secret stored; 503 a read that failed or no audit entry
/// (`OCCAM_ERR_016`). The count, the entry and the INSERT under the lock
/// [`LOCK_SQL`] the declaration and the secret store take too.
async fn supersede_key_mode(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Path(id): Path<Uuid>,
    Json(req): Json<SupersedeKeyMode>,
) -> Response {
    if let Some(problem) = supersession_body_problem(&req) {
        return error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, &problem);
    }
    let scope = crate::rest::scope::listing_scope(identity.as_ref().map(|e| &e.0), tenant_ctx.tenant_id, None);
    let mut tx = match state.db.begin().await {
        Ok(tx) => tx,
        Err(e) => return crate::rest::read_unavailable("policy's key mode", &e),
    };
    if let Err(e) = sqlx::query(LOCK_SQL).bind(id).execute(&mut *tx).await {
        return crate::rest::read_unavailable("policy's key mode", &e);
    }
    let row: PolicyRow = match sqlx::query_as(POLICY_SQL).bind(id).bind(scope).fetch_optional(&mut *tx).await {
        Ok(Some(row)) => row,
        Ok(None) => return not_found(),
        Err(e) => return crate::rest::read_unavailable("policy's key mode", &e),
    };
    let secrets: i64 = match sqlx::query_scalar(SECRETS_SQL).bind(id).fetch_one(&mut *tx).await {
        Ok(n) => n,
        Err(e) => return crate::rest::read_unavailable("policy's secrets", &e),
    };
    let (tenant, name, retired_at, in_force, declared_at, _) = row;
    if let Some((status, code, message)) = supersession_refusal(&req, &name, retired_at, in_force.as_deref(), secrets) {
        return error_response(status, code, &message);
    }
    let previous = in_force.unwrap_or_default();
    let actor = crate::middleware::auth::audit_actor(identity.as_ref().map(|e| &e.0), tenant_ctx.tenant_id);
    if state
        .audit_client
        .require(supersession_entry(tenant, &actor, id, &name, &req.key_mode, &previous, &req.reason))
        .await
        .is_err()
    {
        return crate::rest::audit_unavailable();
    }
    let inserted: Result<(DateTime<Utc>,), _> = match sqlx::query_as(SUPERSEDE_SQL)
        .bind(id)
        .bind(tenant)
        .bind(&req.key_mode)
        .bind(&req.reason)
        .bind(&actor.id)
        .fetch_one(&mut *tx)
        .await
    {
        Ok(row) => tx.commit().await.map(|()| row),
        Err(e) => Err(e),
    };
    match inserted {
        Ok((at,)) => {
            tracing::warn!(policy_id = %id, key_mode = %req.key_mode, supersedes = %previous, "policy key mode superseded");
            body(id, &(tenant, name, retired_at, Some(req.key_mode.clone()), declared_at, Some(at)), true)
        }
        Err(e) => {
            tracing::error!(error = %e, "policy key mode: the supersession was not stored");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "The key mode's supersession could not be stored",
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TRANSPARENCY: the modes are the SDK's.
    #[test]
    fn the_modes_are_the_sdks() {
        let sdk = include_str!("../../../../clients/occam-sdk-python/occam/image.py");
        assert!(sdk.contains("KEY_MODES = (\"whole\", \"split\", \"customer\")"));
        let schema = include_str!("../../../database/occam_database.sql");
        assert!(schema.contains("CHECK (key_mode IN ('whole', 'split', 'customer'))"));
    }

    /// TRANSPARENCY: one mode, once; customer only over no secret.
    #[test]
    fn a_key_mode_is_declared_once_and_customer_only_over_no_secret() {
        assert_eq!(declaration_problem("whole", None, 3), None);
        assert_eq!(declaration_problem("customer", None, 0), None);
        assert_eq!(declaration_problem("customer", Some("customer"), 0), None);
        assert_eq!(declaration_problem("Customer", None, 0).map(|p| p.0), Some(StatusCode::BAD_REQUEST));
        assert_eq!(declaration_problem("split", Some("whole"), 0).map(|p| p.0), Some(StatusCode::CONFLICT));
        let over = declaration_problem("customer", None, 1).expect("refused");
        assert_eq!(over.0, StatusCode::CONFLICT);
        assert!(over.1.contains("holds 1 secret"));
    }

    /// TRANSPARENCY: the entry names the policy and the mode under its tenant.
    #[test]
    fn the_entry_names_the_policy_and_the_mode() {
        let (t, p) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let actor = AuditActor { kind: occam_shared::ActorType::User, id: "u".to_owned() };
        let e = declaration_entry(t, &actor, p, "image-abc", "customer");
        assert_eq!((e.tenant_id, e.action), (t, AuditAction::PolicyKeyModeDeclared));
        assert_eq!(
            String::from_utf8(e.details_plaintext).expect("utf-8"),
            format!("policy:{p} name:image-abc key_mode:customer")
        );
    }

    /// TRANSPARENCY: the secret store asks the key mode and refuses a
    /// customer policy 409 before the value is decoded, sealed or audited
    /// (read in `rest::secrets`, whose handler needs a database to run).
    #[test]
    fn the_store_refuses_a_customer_policy_before_any_seal() {
        let src = include_str!("secrets.rs");
        let asked = src.find("crate::rest::key_mode::IS_CUSTOMER_SQL").expect("the store asks the key mode");
        let tail = &src[asked..];
        let refused = tail.find("        Ok(true) => {").expect("a customer policy has its own arm");
        let conflict = tail.find("StatusCode::CONFLICT").expect("answered 409");
        let message = tail.find("crate::rest::key_mode::CUSTOMER_STORE_REFUSAL").expect("with the refusal");
        let failed = tail
            .find("Err(e) => return crate::rest::read_unavailable(\"policy's key mode\", &e),")
            .expect("a failed read is a 503 (OCCAM_ERR_012), fails closed");
        let decoded = tail.find("base64url_decode(&req.value_b64)").expect("the value decoded after");
        assert!(refused < conflict && conflict < message && message < failed && failed < decoded);
        assert!(tail[..refused].contains("        Ok(false) => {}"), "only false goes on");
        let store = src.find("async fn store_secret(").expect("the handler");
        assert!(store < asked, "inside the store handler");
    }

    /// TRANSPARENCY: the store reads the key mode again under the
    /// declaration's lock, in the transaction that writes the row, and
    /// commits only there (the race of the lot's verification). Since the
    /// Fable audit of 2026-11-01 the lock and the second read come BEFORE
    /// the `secret.stored` entry, so no entry describes a refused store.
    #[test]
    fn the_store_rechecks_under_the_declarations_lock() {
        let src = include_str!("secrets.rs").replace("\r\n", "\n");
        let store = src.find("async fn store_secret(").expect("the handler");
        let entry = src[store..].find("AuditAction::SecretStored,").expect("the entry") + store;
        let opened = src[store..].find("let mut tx = match state.db.begin().await {").expect("a transaction") + store;
        assert!(opened < entry, "the transaction and its rechecks after the entry");
        let tail = &src[opened..];
        let entry_in_tail = entry - opened;
        let begin = tail.find("let mut tx = match state.db.begin().await {").expect("a transaction");
        let lock = tail.find("sqlx::query(crate::rest::key_mode::LOCK_SQL).bind(req.policy_id).execute(&mut *tx)")
            .expect("the declaration's lock, on the policy, in the transaction");
        let again = tail.find("crate::rest::key_mode::IS_CUSTOMER_SQL").expect("the mode read again");
        let in_tx = tail[again..].find(".fetch_one(&mut *tx)").expect("in the transaction") + again;
        let refused = tail.find("crate::rest::key_mode::CUSTOMER_STORE_REFUSAL").expect("refused again");
        let upsert = tail.find("sqlx::query(STORE_SECRET_SQL)").expect("the row");
        let upsert_in_tx = tail[upsert..].find(".execute(&mut *tx)").expect("in the transaction") + upsert;
        let commit = tail.find("tx.commit().await").expect("committed");
        assert!(begin < lock && lock < again && again < in_tx && in_tx < refused && refused < upsert);
        assert!(refused < entry_in_tail && entry_in_tail < upsert, "refused again before the entry, the row after it");
        assert!(upsert < upsert_in_tx && upsert_in_tx < commit);
        assert!(!tail[..commit].contains(".execute(&state.db)"), "no write outside the transaction");
        // The declaration takes the same lock, on the same policy, around its
        // count and its INSERT.
        let decl = include_str!("key_mode.rs").replace("\r\n", "\n");
        let h = decl.find("async fn declare_key_mode(").expect("the declaration");
        let d = &decl[h..];
        let dl = d.find("sqlx::query(LOCK_SQL).bind(id).execute(&mut *tx)").expect("the declaration locks");
        let dc = d.find("sqlx::query_scalar(SECRETS_SQL).bind(id).fetch_one(&mut *tx)").expect("counts in the tx");
        let di = d.find("sqlx::query_as(INSERT_SQL)").expect("inserts");
        let dii = d[di..].find(".fetch_optional(&mut *tx)").expect("in the tx") + di;
        assert!(dl < dc && dc < di && di < dii);
        assert!(LOCK_SQL.contains("pg_advisory_xact_lock(") && LOCK_SQL.contains("$1::uuid::text"));
    }

    /// TRANSPARENCY: a retired policy is refused 409 `OCCAM_ERR_017` before
    /// any other rule, whatever the mode asked.
    #[test]
    fn a_retired_policy_is_refused_before_any_other_rule() {
        let at = Some(Utc::now());
        for (mode, declared, secrets) in [("whole", None, 0), ("customer", None, 2), ("split", Some("whole"), 0)] {
            let r = declaration_refusal(mode, "image-abc", at, declared, secrets).expect("refused");
            assert_eq!((r.0, r.1), (StatusCode::CONFLICT, OccamErrorCode::PolicyRetired), "{mode}");
            assert!(r.2.contains("image-abc"), "{}", r.2);
        }
        assert_eq!(declaration_refusal("whole", "image-abc", None, None, 3), None);
        let over = declaration_refusal("customer", "p", None, None, 1).expect("refused");
        assert_eq!((over.0, over.1), (StatusCode::CONFLICT, OccamErrorCode::ValidationFailed));
    }

    /// TRANSPARENCY: INSERT only, under the grant alone.
    #[test]
    fn the_statements_need_no_more_than_the_grant() {
        assert!(INSERT_SQL.contains("ON CONFLICT DO NOTHING") && !INSERT_SQL.contains("DO UPDATE"));
        let schema = include_str!("../../../database/occam_database.sql");
        let granted: Vec<&str> = schema
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with("GRANT") && l.contains(" ON policy_key_modes "))
            .collect();
        let supersessions: Vec<&str> = schema
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with("GRANT") && l.contains(" ON policy_key_mode_supersessions "))
            .collect();
        // S-DBROLES: and api-gw's own role, the same privileges, no more.
        assert_eq!(
            [granted, supersessions].concat(),
            [
                GRANTS[0],
                "GRANT SELECT, INSERT ON policy_key_modes TO occam_api_gw;",
                GRANTS[1],
                "GRANT SELECT, INSERT ON policy_key_mode_supersessions TO occam_api_gw;",
            ]
        );
        assert!(IS_CUSTOMER_SQL.ends_with("= 'customer'"));
        assert!(!SUPERSEDE_SQL.contains("ON CONFLICT"), "a supersession is appended, never merged");
    }

    fn supersede(mode: &str, reason: &str) -> SupersedeKeyMode {
        SupersedeKeyMode { key_mode: mode.to_owned(), reason: reason.to_owned() }
    }

    /// FABLE-LOT8: a supersession replaces the mode in force by another,
    /// only while no secret is stored, never on a retired policy, never
    /// before a declaration, and always with its reason.
    #[test]
    fn a_supersession_replaces_the_mode_in_force_only_over_no_secret() {
        let ok = supersede("whole", "customer declared by mistake");
        assert_eq!(supersession_refusal(&ok, "image-abc", None, Some("customer"), 0), None);
        assert_eq!(supersession_refusal(&supersede("customer", "r"), "p", None, Some("split"), 0), None);
        let code = |r: Option<(StatusCode, OccamErrorCode, String)>| r.map(|(s, c, _)| (s, c));
        // The mode, then the reason.
        assert_eq!(
            code(supersession_refusal(&supersede("Whole", "r"), "p", None, Some("customer"), 0)),
            Some((StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed))
        );
        for bad in ["", "two\nlines", &"x".repeat(513)] {
            assert_eq!(
                code(supersession_refusal(&supersede("whole", bad), "p", None, Some("customer"), 0)),
                Some((StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed)),
                "{bad:?}"
            );
        }
        assert_eq!(supersession_refusal(&supersede("whole", &"x".repeat(512)), "p", None, Some("customer"), 0), None);
        // A retired policy before anything stored.
        assert_eq!(
            code(supersession_refusal(&ok, "p", Some(Utc::now()), Some("customer"), 3)),
            Some((StatusCode::CONFLICT, OccamErrorCode::PolicyRetired))
        );
        // Nothing declared: 404, declare it.
        let none = supersession_refusal(&ok, "p", None, None, 0).expect("refused");
        assert_eq!((none.0, none.1), (StatusCode::NOT_FOUND, OccamErrorCode::ResourceNotFound));
        assert!(none.2.contains("declare it with PUT"), "{}", none.2);
        // The mode in force already.
        let same = supersession_refusal(&supersede("customer", "r"), "p", None, Some("customer"), 0).expect("refused");
        assert_eq!((same.0, same.1), (StatusCode::CONFLICT, OccamErrorCode::ValidationFailed));
        // Any secret stored, whichever the two modes.
        for (to, from) in [("whole", "customer"), ("customer", "whole"), ("split", "whole")] {
            let held = supersession_refusal(&supersede(to, "r"), "p", None, Some(from), 1).expect("refused");
            assert_eq!((held.0, held.1), (StatusCode::CONFLICT, OccamErrorCode::ValidationFailed), "{from} to {to}");
            assert!(held.2.contains("holds 1 secret"), "{}", held.2);
        }
    }

    /// FABLE-LOT8: the entry names the policy, the mode now in force, the one
    /// it supersedes and the reason, under the policy's tenant.
    #[test]
    fn the_supersession_entry_names_both_modes_and_the_reason() {
        let (t, p) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let actor = AuditActor { kind: occam_shared::ActorType::User, id: "u".to_owned() };
        let e = supersession_entry(t, &actor, p, "image-abc", "whole", "customer", "by mistake");
        assert_eq!((e.tenant_id, e.action), (t, AuditAction::PolicyKeyModeSuperseded));
        assert_eq!(
            String::from_utf8(e.details_plaintext).expect("utf-8"),
            format!("policy:{p} name:image-abc key_mode:whole supersedes:customer reason:by mistake")
        );
    }

    /// FABLE-LOT8: the mode in force is the newest supersession's, else the
    /// declaration's, in both readers: the route's and the secret store's.
    #[test]
    fn the_mode_in_force_is_the_newest_supersessions() {
        let rule = in_force_key_mode_sql!("$1");
        let first = rule.find("FROM policy_key_mode_supersessions").expect("the supersession");
        let then = rule.find("FROM policy_key_modes k").expect("the declaration");
        assert!(rule.starts_with("COALESCE((SELECT x.key_mode"), "{rule}");
        assert!(first < then, "the supersession first, the declaration only when there is none");
        assert!(rule.contains("x.superseded_at DESC LIMIT 1") && rule.contains("k.declared_at DESC LIMIT 1"));
        // Every reader takes the one rule, on its own policy expression.
        assert!(IS_CUSTOMER_SQL.contains(rule), "{IS_CUSTOMER_SQL}");
        assert!(POLICY_SQL.contains(in_force_key_mode_sql!("p.id")), "{POLICY_SQL}");
        assert!(
            crate::rest::key_custody::CUSTODY_SQL.contains(concat!(in_force_key_mode_sql!("p.id"), " AS declared_mode")),
            "key custody reads the mode in force"
        );
    }

    /// FABLE-LOT8: the supersession counts the secrets, writes its entry and
    /// appends its row under the per-policy lock, in one transaction.
    #[test]
    fn the_supersession_runs_under_the_policys_lock() {
        let src = include_str!("key_mode.rs").replace("\r\n", "\n");
        let h = src.find("async fn supersede_key_mode(").expect("the handler");
        let d = &src[h..];
        let lock = d.find("sqlx::query(LOCK_SQL).bind(id).execute(&mut *tx)").expect("locks");
        let read = d.find("sqlx::query_as(POLICY_SQL).bind(id).bind(scope).fetch_optional(&mut *tx)").expect("reads in the tx");
        let count = d.find("sqlx::query_scalar(SECRETS_SQL).bind(id).fetch_one(&mut *tx)").expect("counts in the tx");
        let refusal = d.find("supersession_refusal(&req, &name, retired_at, in_force.as_deref(), secrets)").expect("judged");
        let entry = d.find(".require(supersession_entry(").expect("audited");
        let insert = d.find("sqlx::query_as(SUPERSEDE_SQL)").expect("appended");
        let in_tx = d[insert..].find(".fetch_one(&mut *tx)").expect("in the tx") + insert;
        let commit = d.find("tx.commit().await").expect("committed");
        assert!(lock < read && read < count && count < refusal && refusal < entry && entry < insert);
        assert!(insert < in_tx && in_tx < commit);
    }
}

/// The handlers, driven with no database.
#[cfg(test)]
mod handler_tests {
    use super::*;
    use crate::middleware::auth::ActorKind;
    use crate::rest::mrenclaves::test_state::{status_and_code, with_audit};
    use occam_shared::audit_client::AuditClient;

    /// TRANSPARENCY: a mode not one of three is a 400 before anything is read.
    #[tokio::test]
    async fn an_unknown_mode_is_refused_before_any_read() {
        let identity = axum::Extension(AuthIdentity {
            tenant_id: Uuid::from_u128(1),
            actor: ActorKind::Human { subject: "u".to_owned(), client: false },
            is_admin: false,
        });
        let r = declare_key_mode(
            State(with_audit(AuditClient::refuse_all())),
            axum::Extension(TenantCtx { tenant_id: Uuid::from_u128(1) }),
            Some(identity),
            Path(Uuid::from_u128(2)),
            Json(DeclareKeyMode { key_mode: "both".to_owned() }),
        )
        .await;
        assert_eq!(status_and_code(r).await, (StatusCode::BAD_REQUEST, "OCCAM_ERR_014".to_owned()));
    }

    /// FABLE-LOT8: a supersession with a mode not one of three, or without
    /// its reason, is a 400 before anything is read.
    #[tokio::test]
    async fn a_malformed_supersession_is_refused_before_any_read() {
        for (mode, reason) in [("both", "r"), ("whole", "")] {
            let r = supersede_key_mode(
                State(with_audit(AuditClient::refuse_all())),
                axum::Extension(TenantCtx { tenant_id: Uuid::from_u128(1) }),
                None,
                Path(Uuid::from_u128(2)),
                Json(SupersedeKeyMode { key_mode: mode.to_owned(), reason: reason.to_owned() }),
            )
            .await;
            assert_eq!(status_and_code(r).await, (StatusCode::BAD_REQUEST, "OCCAM_ERR_014".to_owned()), "{mode} {reason:?}");
        }
    }

    /// TRANSPARENCY: a read that fails is a 503, never a null mode.
    #[tokio::test]
    async fn a_read_that_fails_is_a_503() {
        let r = get_key_mode(
            State(with_audit(AuditClient::accept_all())),
            axum::Extension(TenantCtx { tenant_id: Uuid::from_u128(1) }),
            None,
            Path(Uuid::from_u128(2)),
        )
        .await;
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}

/// The declaration's guards as the handler wires them, on a real PostgreSQL
/// (the lot's verification of 2026-10-30 found the retired-policy 409, the
/// count handed to the rule and the audit entry before the INSERT held by no
/// test: the handler reads the database before any of them).
///
/// ```sh
/// OCCAM_TEST_DATABASE_URL=postgres://postgres@<host>:5432/postgres \
///     cargo test -p occam-api-gw --bins -- --ignored key_mode::pg_integration
/// ```
#[cfg(test)]
mod pg_integration {
    use super::*;
    use crate::middleware::auth::ActorKind;
    use occam_shared::audit_client::AuditClient;
    use sqlx::postgres::PgPoolOptions;

    const SCHEMA: &str = include_str!("../../../database/occam_database.sql");

    async fn fixture() -> sqlx::PgPool {
        let url = std::env::var("OCCAM_TEST_DATABASE_URL")
            .expect("OCCAM_TEST_DATABASE_URL: this test was asked for and has no database");
        let schema = format!("occam_key_mode_it_{}", Uuid::new_v4().simple());
        let admin = PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connects");
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}"))).execute(&admin).await.expect("a schema");
        occam_shared::schema_fixture::ensure_uuid_ossp(&admin).await;
        admin.close().await;
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .after_connect(move |conn, _meta| {
                let schema = schema.clone();
                Box::pin(async move {
                    sqlx::query(sqlx::AssertSqlSafe(format!("SET search_path TO {schema}, public"))).execute(conn).await?;
                    Ok(())
                })
            })
            .connect(&url)
            .await
            .expect("connects");
        for stmt in occam_shared::schema_fixture::ddl(SCHEMA) {
            sqlx::query(sqlx::AssertSqlSafe(&*stmt))
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("applying `{}...`: {e}", &stmt[..60.min(stmt.len())]));
        }
        pool
    }

    /// A tenant and one policy of it.
    async fn a_policy(pool: &sqlx::PgPool) -> (Uuid, Uuid) {
        let tenant = Uuid::new_v4();
        let suffix = tenant.simple().to_string();
        sqlx::query(concat!(
            "INSERT INTO tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref) ",
            "VALUES ($1, $2, 'eu-west-gra', $3, $4)"
        ))
        .bind(tenant)
        .bind(format!("t-{suffix}"))
        .bind(format!("T_{suffix}_ENC"))
        .bind(format!("T_{suffix}_CA_PKI"))
        .execute(pool)
        .await
        .expect("the tenant");
        let policy: Uuid = sqlx::query_scalar(concat!(
            "INSERT INTO policies (tenant_id, name, tee_types, mrenclave_whitelist_enc, mrsigner_whitelist_enc, created_by) ",
            "VALUES ($1, 'image-abc', ARRAY['SEV_SNP'], $2, $2, 'test') RETURNING id"
        ))
        .bind(tenant)
        .bind(vec![0_u8])
        .fetch_one(pool)
        .await
        .expect("the policy");
        (tenant, policy)
    }

    async fn declare(
        pool: &sqlx::PgPool,
        audit: AuditClient,
        tenant: Uuid,
        policy: Uuid,
        mode: &str,
    ) -> (StatusCode, serde_json::Value) {
        let mut state = crate::rest::tests::test_state();
        state.db = pool.clone();
        state.audit_client = audit;
        let identity = axum::Extension(AuthIdentity {
            tenant_id: tenant,
            actor: ActorKind::Human { subject: "u".to_owned(), client: false },
            is_admin: false,
        });
        let r = declare_key_mode(
            State(state),
            axum::Extension(TenantCtx { tenant_id: tenant }),
            Some(identity),
            Path(policy),
            Json(DeclareKeyMode { key_mode: mode.to_owned() }),
        )
        .await;
        let status = r.status();
        let bytes = axum::body::to_bytes(r.into_body(), 64 * 1024).await.expect("a body");
        (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
    }

    async fn declared(pool: &sqlx::PgPool, policy: Uuid) -> Option<String> {
        sqlx::query_scalar("SELECT key_mode FROM policy_key_modes WHERE policy_id = $1")
            .bind(policy)
            .fetch_optional(pool)
            .await
            .expect("read back")
    }

    async fn supersede(
        pool: &sqlx::PgPool,
        audit: AuditClient,
        tenant: Uuid,
        policy: Uuid,
        mode: &str,
    ) -> (StatusCode, serde_json::Value) {
        let mut state = crate::rest::tests::test_state();
        state.db = pool.clone();
        state.audit_client = audit;
        let identity = axum::Extension(AuthIdentity {
            tenant_id: tenant,
            actor: ActorKind::Human { subject: "u".to_owned(), client: false },
            is_admin: false,
        });
        let r = supersede_key_mode(
            State(state),
            axum::Extension(TenantCtx { tenant_id: tenant }),
            Some(identity),
            Path(policy),
            Json(SupersedeKeyMode { key_mode: mode.to_owned(), reason: "declared by mistake".to_owned() }),
        )
        .await;
        let status = r.status();
        let bytes = axum::body::to_bytes(r.into_body(), 64 * 1024).await.expect("a body");
        (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
    }

    async fn is_customer(pool: &sqlx::PgPool, policy: Uuid) -> bool {
        sqlx::query_scalar(IS_CUSTOMER_SQL).bind(policy).fetch_one(pool).await.expect("asked")
    }

    /// FABLE-LOT8: pg: a `customer` declared by mistake is superseded by
    /// `whole`; the store then takes a secret (`IS_CUSTOMER_SQL` false), the
    /// declaration's row untouched, and a stored secret refuses the next
    /// supersession. Nothing declared is a 404; no entry, nothing appended.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL database: set OCCAM_TEST_DATABASE_URL"]
    async fn a_customer_declaration_is_superseded_while_no_secret_is_stored() {
        let pool = fixture().await;
        let (tenant, policy) = a_policy(&pool).await;
        let (status, body) = supersede(&pool, AuditClient::accept_all(), tenant, policy, "whole").await;
        assert_eq!((status, body["error_code"].as_str()), (StatusCode::NOT_FOUND, Some("OCCAM_ERR_015")), "{body}");
        let (status, body) = declare(&pool, AuditClient::accept_all(), tenant, policy, "customer").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(is_customer(&pool, policy).await);
        let (status, body) = supersede(&pool, AuditClient::refuse_all(), tenant, policy, "whole").await;
        assert_eq!((status, body["error_code"].as_str()), (StatusCode::SERVICE_UNAVAILABLE, Some("OCCAM_ERR_016")));
        assert!(is_customer(&pool, policy).await, "nothing appended without its entry");
        let (status, body) = supersede(&pool, AuditClient::accept_all(), tenant, policy, "whole").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["key_mode"].as_str(), Some("whole"), "{body}");
        assert!(body["superseded_at"].is_string(), "{body}");
        assert!(!is_customer(&pool, policy).await, "the store reads the mode in force");
        assert_eq!(declared(&pool, policy).await.as_deref(), Some("customer"), "the declaration's row untouched");
        // The route reads the mode in force too, and the same mode again is no supersession.
        let (status, _) = declare(&pool, AuditClient::accept_all(), tenant, policy, "whole").await;
        assert_eq!(status, StatusCode::OK, "the mode in force declared again is a no-op");
        let (status, _) = supersede(&pool, AuditClient::accept_all(), tenant, policy, "whole").await;
        assert_eq!(status, StatusCode::CONFLICT);
        sqlx::query("INSERT INTO released_secrets (tenant_id, name, policy_id, ciphertext) VALUES ($1, 'abc-root', $2, $3)")
            .bind(tenant)
            .bind(policy)
            .bind(vec![1_u8])
            .execute(&pool)
            .await
            .expect("a secret");
        let (status, body) = supersede(&pool, AuditClient::accept_all(), tenant, policy, "customer").await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.to_string().contains("holds 1 secret"), "{body}");
        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM policy_key_mode_supersessions WHERE policy_id = $1")
            .bind(policy)
            .fetch_one(&pool)
            .await
            .expect("counted");
        assert_eq!(rows, 1, "one supersession appended");
    }

    /// TRANSPARENCY: pg: a retired policy is refused 409 `OCCAM_ERR_017`,
    /// nothing written.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL database: set OCCAM_TEST_DATABASE_URL"]
    async fn a_retired_policy_is_refused() {
        let pool = fixture().await;
        let (tenant, policy) = a_policy(&pool).await;
        sqlx::query("UPDATE policies SET retired_at = NOW() WHERE id = $1")
            .bind(policy)
            .execute(&pool)
            .await
            .expect("retired");
        let (status, body) = declare(&pool, AuditClient::accept_all(), tenant, policy, "customer").await;
        assert_eq!((status, body["error_code"].as_str()), (StatusCode::CONFLICT, Some("OCCAM_ERR_017")), "{body}");
        assert_eq!(declared(&pool, policy).await, None);
    }

    /// TRANSPARENCY: pg: `customer` over a stored secret is refused 409, the
    /// count read by the handler; a policy declared once keeps its mode.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL database: set OCCAM_TEST_DATABASE_URL"]
    async fn customer_over_a_stored_secret_is_refused() {
        let pool = fixture().await;
        let (tenant, policy) = a_policy(&pool).await;
        sqlx::query("INSERT INTO released_secrets (tenant_id, name, policy_id, ciphertext) VALUES ($1, 'abc-root', $2, $3)")
            .bind(tenant)
            .bind(policy)
            .bind(vec![1_u8])
            .execute(&pool)
            .await
            .expect("a secret");
        let (status, body) = declare(&pool, AuditClient::accept_all(), tenant, policy, "customer").await;
        assert_eq!((status, body["error_code"].as_str()), (StatusCode::CONFLICT, Some("OCCAM_ERR_014")), "{body}");
        assert!(body.to_string().contains("holds 1 secret"), "{body}");
        assert_eq!(declared(&pool, policy).await, None);
        let (status, body) = declare(&pool, AuditClient::accept_all(), tenant, policy, "whole").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!((body["created"].as_bool(), declared(&pool, policy).await.as_deref()), (Some(true), Some("whole")));
        let (status, body) = declare(&pool, AuditClient::accept_all(), tenant, policy, "whole").await;
        assert_eq!((status, body["created"].as_bool()), (StatusCode::OK, Some(false)), "{body}");
        let (status, body) = declare(&pool, AuditClient::accept_all(), tenant, policy, "split").await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
    }

    /// TRANSPARENCY: pg: without its audit entry nothing is declared (503
    /// `OCCAM_ERR_016`).
    #[tokio::test]
    #[ignore = "needs a PostgreSQL database: set OCCAM_TEST_DATABASE_URL"]
    async fn no_declaration_without_its_entry() {
        let pool = fixture().await;
        let (tenant, policy) = a_policy(&pool).await;
        let (status, body) = declare(&pool, AuditClient::refuse_all(), tenant, policy, "customer").await;
        assert_eq!(
            (status, body["error_code"].as_str()),
            (StatusCode::SERVICE_UNAVAILABLE, Some("OCCAM_ERR_016")),
            "{body}"
        );
        assert_eq!(declared(&pool, policy).await, None);
    }

    /// TRANSPARENCY: pg: the lock is per policy: a second transaction on the
    /// same policy waits, one on another policy does not.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL database: set OCCAM_TEST_DATABASE_URL"]
    async fn the_lock_is_one_per_policy() {
        let pool = fixture().await;
        let (_, locked) = a_policy(&pool).await;
        let (_, other) = a_policy(&pool).await;
        let mut holder = pool.begin().await.expect("the holder");
        sqlx::query(LOCK_SQL).bind(locked).execute(&mut *holder).await.expect("the holder locks the policy");
        let mut same = pool.begin().await.expect("a second transaction");
        sqlx::query("SET LOCAL lock_timeout = '300ms'").execute(&mut *same).await.expect("timeout");
        let waited = sqlx::query(LOCK_SQL).bind(locked).execute(&mut *same).await;
        let code = waited
            .err()
            .and_then(|e| e.as_database_error().and_then(|d| d.code().map(std::borrow::Cow::into_owned)));
        assert_eq!(code.as_deref(), Some("55P03"), "the same policy waits");
        same.rollback().await.expect("rolled back");
        let mut elsewhere = pool.begin().await.expect("a third transaction");
        sqlx::query("SET LOCAL lock_timeout = '300ms'").execute(&mut *elsewhere).await.expect("timeout");
        sqlx::query(LOCK_SQL).bind(other).execute(&mut *elsewhere).await.expect("another policy does not wait");
        elsewhere.rollback().await.expect("rolled back");
        holder.rollback().await.expect("rolled back");
    }
}
