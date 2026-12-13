//! Enrolment credentials - the tenant admits an enrolment (2026-10-05).
//!
//! ```text
//! GET    /enrolment-credentials                 - the tenant's credentials
//! POST   /enrolment-credentials                 - register one (its public key)
//! DELETE /enrolment-credentials/:id             - revoke it [?revoke_enclaves=true]
//! PUT    /enrolment-credentials/:id/signature   - re-sign it under the tenant's current key
//! GET    /tenants/:id/enrolment-policy          - whether the tenant requires one
//! PUT    /tenants/:id/enrolment-policy          - require one (one-way)
//! ```
//!
//! # What this closes
//!
//! Until 2026-10-05 the tenant an agent enrolled into was the one its
//! `X-Tenant-Id` named, and a measurement anyone can reproduce was a
//! credential for every tenant whose whitelist held it (audit of 2026-10-03,
//! medium). A credential is a P-256 key the tenant draws **on its own
//! machine**: only the public half is registered here, the private half
//! reaches the guest outside its measurement, and the agent proves
//! possession over the binding its quote commits to
//! (`occam_shared::enrolment_credential`). Nothing this route stores can
//! enrol.
//!
//! # What the tenant signs, and what the operator can still do
//!
//! For a tenant that signs (a key on its chain, gate 2), registration needs
//! the tenant's signature over the credential (id, key, expiry, bound,
//! scope), verified here and **again at every enrolment** by enrollment-svc:
//! a row the operator wrote or changed admits nothing. **After a key
//! rotation** a credential signed under the outgoing key admits nothing
//! either, until the tenant re-signs it (`PUT …/signature`, review of
//! 2026-10-05): the same input, signed under the new key, which is all the
//! route accepts; the hardening report counts the credentials still waiting.
//! Revocation needs no
//! signature - it only restricts - and is final: a trigger refuses to clear
//! it, as it refuses to lower `nodes_admitted` or to turn a tenant's
//! requirement off, against any statement the application's database role
//! runs. The table's owner (a superuser) is outside that, as it is for
//! retirement and the signed epoch; `limitations.md` says so.
//!
//! # Issuance never happens in a browser
//!
//! The dashboard lists and revokes; it never draws or signs a key (the
//! user's decision of 2026-10-02 for signed withdrawals, applied here): the
//! SDK's `occam-credential issue` does, on the tenant's machine.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, put};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use occam_shared::audit_client::AuditEntry;
use occam_shared::enrolment_credential::{
    self, StoredCredential, MAX_LIFETIME_SECS, MAX_SIGNATURE_LEN, PUBLIC_KEY_LEN,
};
use occam_shared::{AuditAction, Measurement, OccamErrorCode, RevocationReason};

use crate::middleware::auth::AuthIdentity;
use crate::middleware::tenant_ctx::TenantCtx;
use crate::rest::error_response;
use crate::AppState;

/// At most this many measurements in one credential's scope.
const MAX_SCOPE: usize = 64;

/// Register the routes (mounted under `/api/v1`).
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/enrolment-credentials", get(list).post(create))
        .route("/enrolment-credentials/{id}", delete(revoke))
        .route("/enrolment-credentials/{id}/signature", put(resign))
        .route("/tenants/{id}/enrolment-policy", get(get_policy).put(put_policy))
}

/// A credential as the API shows it. No private material exists here to
/// show; the public key itself is not echoed either, only its SHA-256, which
/// is what the audit entries name.
#[derive(Debug, Serialize)]
pub struct EnrolmentCredential {
    /// The id the tenant chose, which it signed.
    pub id: Uuid,
    /// The tenant it admits into.
    pub tenant_id: Uuid,
    /// A name for people; not signed.
    pub label: String,
    /// SHA-256 of the uncompressed public key, hex.
    pub public_key_sha256: String,
    /// Past this instant nothing is admitted.
    pub expires_at: DateTime<Utc>,
    /// Distinct nodes it may admit; `null` for no bound.
    pub max_nodes: Option<i32>,
    /// The measurements it admits, hex; empty for the tenant's whitelist.
    pub measurements: Vec<String>,
    /// Whether the tenant signed it.
    pub signed: bool,
    /// Distinct nodes it admitted so far.
    pub nodes_admitted: i32,
    /// The last enrolment it admitted.
    pub last_used_at: Option<DateTime<Utc>>,
    /// When it was registered, and by whom.
    pub created_at: DateTime<Utc>,
    /// The identity that registered it.
    pub created_by: String,
    /// When it was revoked, `null` while it is not.
    pub revoked_at: Option<DateTime<Utc>>,
    /// Who revoked it.
    pub revoked_by: Option<String>,
    /// `active`, `exhausted`, `expired` or `revoked`.
    pub status: &'static str,
}

/// One row, as every reader here selects it.
type Row = (
    Uuid,
    Uuid,
    String,
    Vec<u8>,
    DateTime<Utc>,
    Option<i32>,
    Vec<Vec<u8>>,
    bool,
    i32,
    Option<DateTime<Utc>>,
    DateTime<Utc>,
    String,
    Option<DateTime<Utc>>,
    Option<String>,
);

const SELECT_COLUMNS: &str = "SELECT id, tenant_id, label, public_key, expires_at, max_nodes, \
     measurements, tenant_signature IS NOT NULL, nodes_admitted, last_used_at, created_at, \
     created_by, revoked_at, revoked_by FROM enrolment_credentials";

/// The status a row is in, now: the one reading the listing and the
/// dashboard use.
fn status_of(row: &Row, now: DateTime<Utc>) -> &'static str {
    if row.12.is_some() {
        "revoked"
    } else if row.4 <= now {
        "expired"
    } else if row.5.is_some_and(|max| row.8 >= max) {
        "exhausted"
    } else {
        "active"
    }
}

fn view(row: Row, now: DateTime<Utc>) -> EnrolmentCredential {
    let status = status_of(&row, now);
    EnrolmentCredential {
        id: row.0,
        tenant_id: row.1,
        label: row.2,
        public_key_sha256: hex::encode(Sha256::digest(&row.3)),
        expires_at: row.4,
        max_nodes: row.5,
        measurements: row.6.iter().map(hex::encode).collect(),
        signed: row.7,
        nodes_admitted: row.8,
        last_used_at: row.9,
        created_at: row.10,
        created_by: row.11,
        revoked_at: row.12,
        revoked_by: row.13,
        status,
    }
}

/// Rows a page of the listing returns when the caller names no `limit`
/// (API-4, review of 2026-12-05): the 500 it always answered, so an older
/// caller reading one answer sees what it saw.
pub const CREDENTIAL_LIST_LIMIT: i64 = 500;

/// The most rows one page of the listing returns.
pub const CREDENTIAL_LIST_MAX: i64 = 500;

/// `GET /enrolment-credentials`.
async fn list(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Query(q): Query<crate::rest::scope::PageFilter>,
) -> Response {
    let scope = crate::rest::scope::listing_scope(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
        q.tenant_id,
    );
    let (limit, offset) = q.bounds(CREDENTIAL_LIST_LIMIT, CREDENTIAL_LIST_MAX);
    let total: Result<i64, _> =
        sqlx::query_scalar("SELECT count(*) FROM enrolment_credentials WHERE ($1::uuid IS NULL OR tenant_id = $1)")
            .bind(scope)
            .fetch_one(&state.db)
            .await;
    let rows: Result<Vec<Row>, _> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT_COLUMNS} WHERE ($1::uuid IS NULL OR tenant_id = $1) ORDER BY created_at DESC, id LIMIT $2 OFFSET $3"
    )))
    .bind(scope)
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.db)
    .await;
    match rows.and_then(|rows| total.map(|total| (rows, total))) {
        Ok((rows, total)) => {
            let now = Utc::now();
            let out: Vec<EnrolmentCredential> = rows.into_iter().map(|r| view(r, now)).collect();
            // `{"data": [...], "total", "offset", "limit"}`, the shape of
            // every paged list of this API (API-4).
            (
                StatusCode::OK,
                Json(serde_json::json!({ "data": out, "total": total, "offset": offset, "limit": limit })),
            )
                .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "listing enrolment credentials failed");
            error_response(StatusCode::SERVICE_UNAVAILABLE, OccamErrorCode::KmsUnavailable, "Could not read the enrolment credentials")
        }
    }
}

/// Body of `POST /enrolment-credentials`.
#[derive(Debug, Deserialize)]
pub struct CreateCredential {
    /// For an administrator acting on a tenant.
    #[serde(default)]
    pub tenant_id: Option<Uuid>,
    /// The credential id, chosen by the tenant so it can sign it first.
    pub id: Uuid,
    /// The uncompressed SEC1 P-256 public key, hex (130 characters).
    pub public_key: String,
    /// A name for people, 128 characters at most. Not signed.
    #[serde(default)]
    pub label: String,
    /// Required, in the future, at most a year away.
    pub expires_at: DateTime<Utc>,
    /// Distinct nodes it may admit; omitted for no bound.
    #[serde(default)]
    pub max_nodes: Option<u32>,
    /// The measurements it admits, hex; omitted for the tenant's whitelist.
    #[serde(default)]
    pub measurements: Vec<String>,
    /// The tenant's signature over `tenant_signing_input`, hex, DER or r||s:
    /// required when the tenant has a signing key.
    #[serde(default)]
    pub tenant_signature: Option<String>,
}

/// A credential request, checked: what the INSERT writes.
struct Checked {
    public_key: Vec<u8>,
    measurements: Vec<Measurement>,
    max_nodes: Option<u32>,
    signature: Option<Vec<u8>>,
}

/// The shape checks, before anything is read: the key is a point, the
/// expiry is in the future and within a year, the bound is positive, the
/// scope holds whole measurements.
fn check_shape(body: &CreateCredential, now: DateTime<Utc>) -> Result<Checked, String> {
    let public_key = hex::decode(body.public_key.trim())
        .ok()
        .filter(|k| k.len() == PUBLIC_KEY_LEN)
        .filter(|k| p256::ecdsa::VerifyingKey::from_sec1_bytes(k).is_ok())
        .ok_or("public_key is not an uncompressed P-256 point in hex (130 characters, 04…)")?;
    if body.expires_at.timestamp_subsec_nanos() != 0 {
        // One value, one reading (review of 2026-10-05): the tenant signs
        // whole Unix seconds, and a stored fraction was read back rounded.
        return Err("expires_at is whole seconds (…T10:00:00Z): the tenant signs Unix seconds".to_owned());
    }
    let lifetime = (body.expires_at - now).num_seconds();
    if lifetime <= 0 {
        return Err("expires_at is in the past: a credential has an expiry, in the future".to_owned());
    }
    if lifetime > MAX_LIFETIME_SECS {
        return Err("expires_at is more than 365 days away: issue a new credential before then".to_owned());
    }
    if body.max_nodes == Some(0) {
        return Err("max_nodes is at least 1; omit it for no bound".to_owned());
    }
    if body.label.chars().count() > 128 {
        return Err("label is 128 characters at most".to_owned());
    }
    if body.measurements.len() > MAX_SCOPE {
        return Err(format!("at most {MAX_SCOPE} measurements"));
    }
    let measurements = body
        .measurements
        .iter()
        .map(|m| Measurement::from_hex(m.trim()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("a measurement is not 64 or 96 hex characters: {e}"))?;
    let signature = body
        .tenant_signature
        .as_deref()
        .map(|s| hex::decode(s.trim()).map_err(|_| "tenant_signature is not hex".to_owned()))
        .transpose()?;
    Ok(Checked {
        public_key,
        measurements,
        max_nodes: body.max_nodes,
        signature,
    })
}

/// The tenant's signing key, from its chain (`whitelist_key_chain`), never
/// the column alone.
///
/// Either cause of a chain that gives no key - its query failed, or it was
/// read and does not hold (`KeyReadError`, 2026-10-07) - is the text the
/// callers log and answer 503 with, as both were before the type told them
/// apart: nothing is registered or re-signed against a key nobody checked.
async fn tenant_key(state: &AppState, tenant_id: Uuid) -> Result<Option<Vec<u8>>, String> {
    let column: Option<(Option<Vec<u8>>,)> =
        sqlx::query_as("SELECT whitelist_pubkey FROM tenants WHERE id = $1")
            .bind(tenant_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| format!("reading the tenant: {e}"))?;
    let Some((column,)) = column else {
        return Err("no such tenant".to_owned());
    };
    occam_shared::whitelist_key_chain::read_trusted_key(&state.db, tenant_id, column.as_deref())
        .await
        .map(|k| k.map(|(key, _)| key))
        .map_err(|e| e.to_string())
}

/// `POST /enrolment-credentials` - register a credential's public key.
// Over clippy's 100 lines: each refusal in the order it is decided - shape,
// tenant, signature, audit, insert - and the order is the property.
#[allow(clippy::too_many_lines)]
async fn create(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Json(body): Json<CreateCredential>,
) -> Response {
    let bad = |m: &str| error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, m);
    let identity = identity.as_ref().map(|e| &e.0);
    let tenant_id = match crate::rest::scope::creation_tenant(identity, tenant_ctx.tenant_id, body.tenant_id) {
        Ok(t) => t,
        Err(m) => return bad(m),
    };
    let now = Utc::now();
    let checked = match check_shape(&body, now) {
        Ok(c) => c,
        Err(m) => return bad(&m),
    };
    let key = match tenant_key(&state, tenant_id).await {
        Ok(k) => k,
        Err(m) => {
            tracing::error!(%tenant_id, error = %m, "enrolment credential: the tenant key is unreadable");
            return error_response(StatusCode::SERVICE_UNAVAILABLE, OccamErrorCode::KmsUnavailable, "Could not read the tenant's signing key");
        }
    };
    let input = match enrolment_credential::tenant_signing_input(
        tenant_id,
        body.id,
        &checked.public_key,
        body.expires_at.timestamp(),
        checked.max_nodes,
        &checked.measurements,
    ) {
        Ok(i) => i,
        Err(e) => return bad(&e.to_string()),
    };
    // For a tenant that signs, nothing unsigned is registered: enrollment-svc
    // would refuse it at every enrolment anyway, and an operator could
    // otherwise park a row there. An unsigned tenant's signature, if given,
    // is kept: it verifies once the tenant registers that key.
    if let Some(key) = &key {
        let Some(sig) = &checked.signature else {
            return bad("This tenant signs: tenant_signature is required (occam-credential issue --key tenant.pem).");
        };
        if enrolment_credential::verify(key, &input, sig).is_err() {
            return error_response(
                StatusCode::FORBIDDEN,
                OccamErrorCode::ValidationFailed,
                "tenant_signature does not verify under the tenant's key over this credential",
            );
        }
    }
    let actor = crate::middleware::auth::audit_actor(identity, tenant_ctx.tenant_id);
    let key_digest = hex::encode(Sha256::digest(&checked.public_key));
    let max_label = checked.max_nodes.map_or_else(|| "none".to_owned(), |n| n.to_string());
    // The tenant's two ceilings of credentials (SEC-QUOTA-1), the live ones
    // and all of them (a revoked or expired credential keeps its row):
    // counted here before the entry, without a lock, and again under the
    // tenant's locks in the transaction of the INSERT.
    let ceilings = [crate::rest::quota::Adding::LiveCredential, crate::rest::quota::Adding::Credential];
    for adding in ceilings {
        if let Err(refusal) = crate::rest::quota::precheck(&state.db, tenant_id, adding).await {
            return *refusal;
        }
    }
    if state
        .audit_client
        .require(AuditEntry {
            tenant_id,
            actor: actor.kind.clone(),
            actor_id: actor.id.clone(),
            action: AuditAction::EnrolmentCredentialCreated,
            enclave_id: None,
            details_plaintext: format!(
                "id={} label={:?} expires_at={} max_nodes={max_label} measurements={} signed={} public_key_sha256={key_digest}",
                body.id,
                body.label,
                body.expires_at.to_rfc3339(),
                checked.measurements.len(),
                checked.signature.is_some(),
            )
            .into_bytes(),
        })
        .await
        .is_err()
    {
        return crate::rest::audit_unavailable();
    }
    let measurements: Vec<Vec<u8>> = checked.measurements.iter().map(|m| m.as_bytes().to_vec()).collect();
    let max_nodes = checked.max_nodes.map(|n| i32::try_from(n).unwrap_or(i32::MAX));
    // The locks only now, the entry accepted: nothing but the database is
    // asked between them and the commit.
    let mut tx = match state.db.begin().await {
        Ok(tx) => tx,
        Err(e) => return crate::rest::read_unavailable("tenant's enrolment credentials", &e),
    };
    for adding in ceilings {
        if let Err(refusal) = crate::rest::quota::check(&mut tx, tenant_id, adding).await {
            return *refusal;
        }
    }
    let inserted = sqlx::query(
        "INSERT INTO enrolment_credentials \
         (id, tenant_id, public_key, label, expires_at, max_nodes, measurements, tenant_signature, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(body.id)
    .bind(tenant_id)
    .bind(&checked.public_key)
    .bind(&body.label)
    .bind(body.expires_at)
    .bind(max_nodes)
    .bind(&measurements)
    .bind(&checked.signature)
    .bind(&actor.id)
    .execute(&mut *tx)
    .await;
    let inserted = match inserted {
        Ok(_) => tx.commit().await,
        Err(e) => Err(e),
    };
    if let Err(e) = inserted {
        if crate::rest::policies::is_unique_violation(&e) {
            return error_response(
                StatusCode::CONFLICT,
                OccamErrorCode::ValidationFailed,
                "A credential with this id or this public key is already registered: draw a new key and id",
            );
        }
        tracing::error!(error = %e, "enrolment credential not stored");
        return error_response(StatusCode::SERVICE_UNAVAILABLE, OccamErrorCode::KmsUnavailable, "Could not store the enrolment credential");
    }
    tracing::info!(%tenant_id, credential_id = %body.id, "enrolment credential registered");
    match one(&state, body.id, Some(tenant_id)).await {
        Ok(Some(row)) => (StatusCode::CREATED, Json(view(row, Utc::now()))).into_response(),
        _ => (StatusCode::CREATED, Json(serde_json::json!({"id": body.id, "tenant_id": tenant_id}))).into_response(),
    }
}

/// A credential as enrollment-svc judges it
/// (`enrolment_credential::stored_from_row`, the one reading), within
/// `scope`.
async fn stored(state: &AppState, id: Uuid, scope: Option<Uuid>) -> Result<Option<StoredCredential>, String> {
    let row: Option<enrolment_credential::StoredRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{} WHERE id = $1 AND ($2::uuid IS NULL OR tenant_id = $2)",
        enrolment_credential::STORED_SELECT
    )))
    .bind(id)
    .bind(scope)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| e.to_string())?;
    row.map(enrolment_credential::stored_from_row).transpose()
}

/// How many of the tenant's live credentials would be refused at their next
/// enrolment under `key`.
///
/// Live is unrevoked and unexpired; `key` is the tenant's current one. After
/// a rotation, these are the credentials still to re-sign. Read by the
/// hardening report.
///
/// # Errors
///
/// A read that failed, or a row that cannot be read.
pub async fn not_signed_under(state: &AppState, tenant_id: Uuid, key: &[u8]) -> Result<i64, String> {
    let rows: Vec<enrolment_credential::StoredRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{} WHERE tenant_id = $1 AND revoked_at IS NULL AND expires_at > NOW()",
        enrolment_credential::STORED_SELECT
    )))
    .bind(tenant_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| format!("SELECT enrolment_credentials: {e}"))?;
    let mut waiting = 0_i64;
    for row in rows {
        let c = enrolment_credential::stored_from_row(row)?;
        let holds = c
            .tenant_signature
            .as_deref()
            .is_some_and(|sig| enrolment_credential::tenant_signature_holds(&c, key, sig));
        if !holds {
            waiting += 1;
        }
    }
    Ok(waiting)
}

async fn one(state: &AppState, id: Uuid, scope: Option<Uuid>) -> Result<Option<Row>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT_COLUMNS} WHERE id = $1 AND ($2::uuid IS NULL OR tenant_id = $2)"
    )))
    .bind(id)
    .bind(scope)
    .fetch_optional(&state.db)
    .await
}

/// Query of the revocation.
#[derive(Debug, Deserialize)]
pub struct RevokeQuery {
    /// Revoke every enclave the credential admitted, too: the answer to a
    /// credential that was stolen.
    #[serde(default)]
    pub revoke_enclaves: bool,
}

/// The revocation that only restricts: `revoked_at` set once, never cleared
/// (the trigger holds it). `occam` holds UPDATE on these two columns and
/// `nodes_admitted`, `last_used_at`, nothing else.
pub const CREDENTIAL_REVOKE_UPDATE: &str = "UPDATE enrolment_credentials \
     SET revoked_at = NOW(), revoked_by = $2 WHERE id = $1 AND revoked_at IS NULL";

/// `DELETE /enrolment-credentials/:id` - revoke a credential.
///
/// Live enclaves it admitted keep running and renew over mTLS, which needs
/// no credential; no new enrolment or reboot is admitted with it. With
/// `revoke_enclaves=true`, every enclave it admitted is revoked through the
/// one revocation path (`enclaves::revoke`: stream event, sticky node
/// revocation, one audit entry each). Idempotent on the credential.
async fn revoke(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Path(id): Path<Uuid>,
    Query(q): Query<RevokeQuery>,
) -> Response {
    let identity = identity.as_ref().map(|e| &e.0);
    let scope = crate::rest::scope::listing_scope(identity, tenant_ctx.tenant_id, None);
    let unavailable = |what: &str, e: &dyn std::fmt::Display| {
        tracing::error!(credential_id = %id, error = %e, "{what}");
        error_response(StatusCode::SERVICE_UNAVAILABLE, OccamErrorCode::KmsUnavailable, "Could not revoke the enrolment credential")
    };
    let row = match one(&state, id, scope).await {
        Ok(Some(r)) => r,
        Ok(None) => return error_response(StatusCode::NOT_FOUND, OccamErrorCode::ResourceNotFound, "No such enrolment credential"),
        Err(e) => return unavailable("reading the credential", &e),
    };
    let owner = row.1;
    let actor = crate::middleware::auth::audit_actor(identity, tenant_ctx.tenant_id);
    if row.12.is_none() {
        if state
            .audit_client
            .require(AuditEntry {
                tenant_id: owner,
                actor: actor.kind.clone(),
                actor_id: actor.id.clone(),
                action: AuditAction::EnrolmentCredentialRevoked,
                enclave_id: None,
                details_plaintext: format!("id={id} revoke_enclaves={}", q.revoke_enclaves).into_bytes(),
            })
            .await
            .is_err()
        {
            return crate::rest::audit_unavailable();
        }
        if let Err(e) = sqlx::query(CREDENTIAL_REVOKE_UPDATE)
            .bind(id)
            .bind(&actor.id)
            .execute(&state.db)
            .await
        {
            return unavailable("revoking the credential", &e);
        }
    }
    let mut enclaves_revoked = 0_u64;
    if q.revoke_enclaves {
        // Every certificate of an enclave the credential admitted names it,
        // renewals included, and none is recorded once the UPDATE above has
        // committed (S-CREDREVOKE, 2026-12-12: enrollment-svc's
        // `AGENT_CERTIFICATE_INSERT`). Until then only the first certificate
        // named it, the retention sweep deleted that row 90 days after it
        // expired, and an enrolment in flight was recorded after this read.
        let admitted: Result<Vec<Uuid>, _> = sqlx::query_scalar(
            "SELECT DISTINCT enclave_id FROM agent_certificates WHERE enrolment_credential_id = $1",
        )
        .bind(id)
        .fetch_all(&state.db)
        .await;
        let admitted = match admitted {
            Ok(a) => a,
            Err(e) => return unavailable("listing the enclaves it admitted", &e),
        };
        for enclave in admitted {
            match crate::rest::enclaves::revoke(&state, enclave, Some(owner), RevocationReason::AdminRevoked, &actor).await {
                Ok(Some(_)) => enclaves_revoked += 1,
                Ok(None) => {}
                Err(crate::rest::enclaves::RevokeError::AuditUnavailable) => return crate::rest::audit_unavailable(),
                Err(e) => return unavailable("revoking an enclave it admitted", &e),
            }
        }
    }
    match one(&state, id, Some(owner)).await {
        Ok(Some(row)) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "credential": view(row, Utc::now()),
                "enclaves_revoked": enclaves_revoked,
            })),
        )
            .into_response(),
        Ok(None) => error_response(StatusCode::NOT_FOUND, OccamErrorCode::ResourceNotFound, "No such enrolment credential"),
        Err(e) => unavailable("reading the credential back", &e),
    }
}

/// Body of `PUT /enrolment-credentials/:id/signature`.
#[derive(Debug, Deserialize)]
pub struct ResignCredential {
    /// The tenant's signature over `tenant_signing_input` of the credential
    /// as stored, under its **current** key; hex, DER or r||s.
    pub tenant_signature: String,
}

/// The re-signing: the signature column only, on an unrevoked row.
///
/// `occam` holds UPDATE on `tenant_signature` for this alone; a signature
/// written by anyone else verifies under no key of the tenant's chain, and
/// enrollment-svc re-verifies it at every enrolment.
pub const CREDENTIAL_RESIGN_UPDATE: &str =
    "UPDATE enrolment_credentials SET tenant_signature = $2 WHERE id = $1 AND revoked_at IS NULL";

/// Why a re-signing is refused, or `None` when it may be written.
///
/// It may when the signature is the tenant's, under `key`, over the
/// credential as stored.
fn resign_refusal(
    stored: &StoredCredential,
    key: Option<&[u8]>,
    signature: &[u8],
) -> Option<(StatusCode, &'static str)> {
    if stored.revoked {
        return Some((StatusCode::CONFLICT, "This credential is revoked: a revocation is final, and nothing re-signs it"));
    }
    let Some(key) = key else {
        return Some((
            StatusCode::CONFLICT,
            "This tenant has no signing key: its credentials are not signed, and nothing is to be re-signed",
        ));
    };
    if signature.len() < 64 || signature.len() > MAX_SIGNATURE_LEN {
        return Some((StatusCode::BAD_REQUEST, "tenant_signature is 64 to 72 bytes: DER or r||s"));
    }
    if !enrolment_credential::tenant_signature_holds(stored, key, signature) {
        return Some((
            StatusCode::FORBIDDEN,
            "tenant_signature does not verify under the tenant's current key over this credential as stored",
        ));
    }
    None
}

/// `PUT /enrolment-credentials/:id/signature` - re-sign a credential.
///
/// After a key rotation (or a first key registered) the tenant signs the
/// same input under its current key: id, public key, expiry, bound and scope
/// as stored, which this route verifies before it writes. It changes
/// nothing a credential admits; it only makes an existing one admissible
/// again under the new key. Audited `enrolment_credential.resigned` first.
async fn resign(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Path(id): Path<Uuid>,
    Json(body): Json<ResignCredential>,
) -> Response {
    let identity = identity.as_ref().map(|e| &e.0);
    let scope = crate::rest::scope::listing_scope(identity, tenant_ctx.tenant_id, None);
    let unavailable = |what: &str, e: &dyn std::fmt::Display| {
        tracing::error!(credential_id = %id, error = %e, "{what}");
        error_response(StatusCode::SERVICE_UNAVAILABLE, OccamErrorCode::KmsUnavailable, "Could not re-sign the enrolment credential")
    };
    let Ok(signature) = hex::decode(body.tenant_signature.trim()) else {
        return error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, "tenant_signature is not hex");
    };
    let current = match stored(&state, id, scope).await {
        Ok(Some(c)) => c,
        Ok(None) => return error_response(StatusCode::NOT_FOUND, OccamErrorCode::ResourceNotFound, "No such enrolment credential"),
        Err(e) => return unavailable("reading the credential", &e),
    };
    let key = match tenant_key(&state, current.tenant_id).await {
        Ok(k) => k,
        Err(e) => return unavailable("reading the tenant's signing key", &e),
    };
    if let Some((status, why)) = resign_refusal(&current, key.as_deref(), &signature) {
        return error_response(status, OccamErrorCode::ValidationFailed, why);
    }
    let actor = crate::middleware::auth::audit_actor(identity, tenant_ctx.tenant_id);
    let key_digest = key.as_deref().map(|k| hex::encode(Sha256::digest(k))).unwrap_or_default();
    if state
        .audit_client
        .require(AuditEntry {
            tenant_id: current.tenant_id,
            actor: actor.kind.clone(),
            actor_id: actor.id.clone(),
            action: AuditAction::EnrolmentCredentialResigned,
            enclave_id: None,
            details_plaintext: format!("id={id} tenant_key_sha256={key_digest}").into_bytes(),
        })
        .await
        .is_err()
    {
        return crate::rest::audit_unavailable();
    }
    match sqlx::query(CREDENTIAL_RESIGN_UPDATE).bind(id).bind(&signature).execute(&state.db).await {
        Ok(done) if done.rows_affected() == 1 => {}
        Ok(_) => {
            return error_response(StatusCode::CONFLICT, OccamErrorCode::ValidationFailed, "The credential was revoked meanwhile");
        }
        Err(e) => return unavailable("writing the signature", &e),
    }
    match one(&state, id, Some(current.tenant_id)).await {
        Ok(Some(row)) => (StatusCode::OK, Json(view(row, Utc::now()))).into_response(),
        Ok(None) => error_response(StatusCode::NOT_FOUND, OccamErrorCode::ResourceNotFound, "No such enrolment credential"),
        Err(e) => unavailable("reading the credential back", &e),
    }
}

/// A tenant's enrolment requirement, as the API shows it.
#[derive(Debug, Serialize)]
pub struct EnrolmentPolicy {
    /// The tenant.
    pub tenant_id: Uuid,
    /// The tenant's setting (`tenants.enrolment_credential_required`).
    pub enrolment_credential_required: bool,
    /// Whether an enrolment needs a credential now: the setting, or the
    /// cutover (`occam_shared::enrolment_credential::required`).
    pub effective_required: bool,
    /// From this instant every tenant requires one.
    pub cutover: DateTime<Utc>,
    /// Certificates issued without a credential, in the last default
    /// certificate lifetime (four hours): agents that would be refused at
    /// their next renewal if the requirement were turned on now. Turning it
    /// on is refused (409) while this is not zero, unless forced.
    pub legacy_certificates_recent: i64,
    /// The same over the last seven days: zero for every tenant before the
    /// cutover, or its agents stop at their next renewal then.
    pub legacy_certificates_7d: i64,
}

/// Body of `PUT /tenants/:id/enrolment-policy`.
#[derive(Debug, Deserialize)]
pub struct PutEnrolmentPolicy {
    /// `true` to require a credential. `false` is refused once it is true:
    /// the requirement is one-way.
    pub enrolment_credential_required: bool,
    /// Turn it on although agents enrolled without a credential renewed in
    /// the last four hours. Audited as forced.
    #[serde(default)]
    pub force: bool,
}

/// The tenant whose policy is read or written: its own, or any for an
/// administrator; `None` for anyone else's.
///
/// The rule of every `/tenants/:id/…` setting: `stale_revocation` reads and
/// writes its setting by it too (2026-10-06).
#[must_use]
pub fn policy_tenant(identity: Option<&AuthIdentity>, own: Uuid, requested: Uuid) -> Option<Uuid> {
    (identity.is_some_and(|i| i.is_admin) || requested == own).then_some(requested)
}

async fn read_policy(state: &AppState, tenant_id: Uuid) -> Result<Option<EnrolmentPolicy>, sqlx::Error> {
    let row: Option<(bool, i64, i64)> = sqlx::query_as(
        "SELECT t.enrolment_credential_required, \
                (SELECT count(*) FROM agent_certificates c WHERE c.tenant_id = t.id \
                    AND c.issued_via = 'legacy' AND c.issued_at > NOW() - ($2::bigint * INTERVAL '1 second')), \
                (SELECT count(*) FROM agent_certificates c WHERE c.tenant_id = t.id \
                    AND c.issued_via = 'legacy' AND c.issued_at > NOW() - INTERVAL '7 days') \
           FROM tenants t WHERE t.id = $1",
    )
    .bind(tenant_id)
    .bind(i64::from(occam_shared::cert_lifetime::DEFAULT_TTL_SECS))
    .fetch_optional(&state.db)
    .await?;
    let cutover_unix = enrolment_credential::cutover_unix();
    let cutover = DateTime::from_timestamp(cutover_unix, 0).unwrap_or_default();
    Ok(row.map(|(setting, recent, week)| EnrolmentPolicy {
        tenant_id,
        enrolment_credential_required: setting,
        effective_required: enrolment_credential::required(setting, Utc::now().timestamp(), cutover_unix),
        cutover,
        legacy_certificates_recent: recent,
        legacy_certificates_7d: week,
    }))
}

/// `GET /tenants/:id/enrolment-policy`.
async fn get_policy(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Path(id): Path<Uuid>,
) -> Response {
    let not_found = || error_response(StatusCode::NOT_FOUND, OccamErrorCode::ResourceNotFound, "No such tenant");
    let Some(tenant_id) = policy_tenant(identity.as_ref().map(|e| &e.0), tenant_ctx.tenant_id, id) else {
        return not_found();
    };
    match read_policy(&state, tenant_id).await {
        Ok(Some(p)) => (StatusCode::OK, Json(p)).into_response(),
        Ok(None) => not_found(),
        Err(e) => {
            tracing::error!(error = %e, "reading the enrolment policy failed");
            error_response(StatusCode::SERVICE_UNAVAILABLE, OccamErrorCode::KmsUnavailable, "Could not read the enrolment policy")
        }
    }
}

/// `PUT /tenants/:id/enrolment-policy` - require an enrolment credential.
///
/// One-way: `false` once `true` is refused 409 (and by the trigger). Turning
/// it on is refused 409 while certificates were issued without a credential
/// in the last four hours - agents that renew through `/v1/enroll` and would
/// be refused at their next renewal - unless `force` is set, which the
/// entry records.
async fn put_policy(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Path(id): Path<Uuid>,
    Json(body): Json<PutEnrolmentPolicy>,
) -> Response {
    let identity = identity.as_ref().map(|e| &e.0);
    let not_found = || error_response(StatusCode::NOT_FOUND, OccamErrorCode::ResourceNotFound, "No such tenant");
    let Some(tenant_id) = policy_tenant(identity, tenant_ctx.tenant_id, id) else {
        return not_found();
    };
    let unavailable = |e: &dyn std::fmt::Display| {
        tracing::error!(error = %e, "writing the enrolment policy failed");
        error_response(StatusCode::SERVICE_UNAVAILABLE, OccamErrorCode::KmsUnavailable, "Could not write the enrolment policy")
    };
    let current = match read_policy(&state, tenant_id).await {
        Ok(Some(p)) => p,
        Ok(None) => return not_found(),
        Err(e) => return unavailable(&e),
    };
    if current.enrolment_credential_required == body.enrolment_credential_required {
        return (StatusCode::OK, Json(current)).into_response();
    }
    if !body.enrolment_credential_required {
        return error_response(
            StatusCode::CONFLICT,
            OccamErrorCode::ValidationFailed,
            "The requirement is one-way: a tenant that requires an enrolment credential cannot stop requiring it",
        );
    }
    if current.legacy_certificates_recent > 0 && !body.force {
        return error_response(
            StatusCode::CONFLICT,
            OccamErrorCode::ValidationFailed,
            &format!(
                "{} certificate(s) were issued without a credential in the last four hours: those agents \
                 renew through /v1/enroll and would be refused at their next renewal. Give them a credential \
                 and an agent that renews over mTLS first, or pass force=true.",
                current.legacy_certificates_recent
            ),
        );
    }
    let actor = crate::middleware::auth::audit_actor(identity, tenant_ctx.tenant_id);
    if state
        .audit_client
        .require(AuditEntry {
            tenant_id,
            actor: actor.kind.clone(),
            actor_id: actor.id.clone(),
            action: AuditAction::TenantEnrolmentPolicyChanged,
            enclave_id: None,
            details_plaintext: format!(
                "enrolment_credential_required: false -> true force={} legacy_recent={}",
                body.force, current.legacy_certificates_recent
            )
            .into_bytes(),
        })
        .await
        .is_err()
    {
        return crate::rest::audit_unavailable();
    }
    if let Err(e) = sqlx::query("UPDATE tenants SET enrolment_credential_required = true WHERE id = $1")
        .bind(tenant_id)
        .execute(&state.db)
        .await
    {
        return unavailable(&e);
    }
    match read_policy(&state, tenant_id).await {
        Ok(Some(p)) => (StatusCode::OK, Json(p)).into_response(),
        Ok(None) => not_found(),
        Err(e) => unavailable(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(public_key: &str, expires_in_secs: i64) -> CreateCredential {
        CreateCredential {
            tenant_id: None,
            id: Uuid::new_v4(),
            public_key: public_key.to_owned(),
            label: "lab".to_owned(),
            // Whole seconds: check_shape refuses a fraction (review of
            // 2026-10-05), and Utc::now() carries one.
            expires_at: chrono::DateTime::from_timestamp(Utc::now().timestamp() + expires_in_secs, 0)
                .expect("an instant"),
            max_nodes: Some(1),
            measurements: vec!["ab".repeat(48)],
            tenant_signature: None,
        }
    }

    fn a_point() -> String {
        let key = p256::ecdsa::SigningKey::from_slice(&[3; 32]).expect("a scalar");
        hex::encode(key.verifying_key().to_sec1_point(false).as_bytes())
    }

    /// The shape refusals: a key that is not a point, an expiry past or more
    /// than a year away, a zero bound, a cut measurement.
    #[test]
    fn a_malformed_credential_request_is_refused_before_anything_is_read() {
        let now = Utc::now();
        assert!(check_shape(&body(&a_point(), 3_600), now).is_ok());
        assert!(check_shape(&body(&"04".repeat(65), 3_600), now).is_err(), "not on the curve");
        assert!(check_shape(&body(&a_point(), -1), now).is_err(), "expired");
        assert!(check_shape(&body(&a_point(), MAX_LIFETIME_SECS + 60), now).is_err(), "more than a year");
        let mut zero = body(&a_point(), 3_600);
        zero.max_nodes = Some(0);
        assert!(check_shape(&zero, now).is_err(), "max_nodes 0");
        let mut cut = body(&a_point(), 3_600);
        cut.measurements = vec!["ab".repeat(40)];
        assert!(check_shape(&cut, now).is_err(), "a 40-byte measurement");
        // A fraction of a second: signed truncated, read back another way.
        let mut fraction = body(&a_point(), 3_600);
        fraction.expires_at = chrono::DateTime::from_timestamp(now.timestamp() + 3_600, 600_000_000).expect("an instant");
        assert!(check_shape(&fraction, now).is_err(), "a fraction of a second");
    }

    /// The re-signing writes the signature column alone, never on a revoked
    /// row, and only what verifies under the tenant's current key over the
    /// row as stored (review of 2026-10-05).
    #[test]
    fn a_re_signing_is_the_tenants_current_key_over_the_stored_row() {
        use p256::ecdsa::signature::Signer as _;
        assert!(CREDENTIAL_RESIGN_UPDATE.contains("SET tenant_signature = $2 WHERE id = $1 AND revoked_at IS NULL"));
        let tenant = p256::ecdsa::SigningKey::from_slice(&[5; 32]).expect("a scalar");
        let tenant_pub = tenant.verifying_key().to_sec1_point(false).as_bytes().to_vec();
        let outgoing = p256::ecdsa::SigningKey::from_slice(&[6; 32]).expect("a scalar");
        let cred = p256::ecdsa::SigningKey::from_slice(&[3; 32]).expect("a scalar");
        let stored = StoredCredential {
            id: Uuid::new_v4(),
            tenant_id: Uuid::new_v4(),
            public_key: cred.verifying_key().to_sec1_point(false).as_bytes().to_vec(),
            expires_at: 1_900_000_000,
            max_nodes: Some(1),
            measurements: vec![Measurement::from_bytes(&[0xAB; 48]).expect("48")],
            tenant_signature: None,
            revoked: false,
        };
        let input = enrolment_credential::tenant_signing_input(
            stored.tenant_id,
            stored.id,
            &stored.public_key,
            stored.expires_at,
            stored.max_nodes,
            &stored.measurements,
        )
        .expect("input");
        let sign = |k: &p256::ecdsa::SigningKey| -> Vec<u8> {
            let s: p256::ecdsa::Signature = k.sign(&input);
            s.to_der().as_bytes().to_vec()
        };
        assert_eq!(resign_refusal(&stored, Some(&tenant_pub), &sign(&tenant)), None);
        assert_eq!(
            resign_refusal(&stored, Some(&tenant_pub), &sign(&outgoing)).map(|r| r.0),
            Some(StatusCode::FORBIDDEN),
            "the outgoing key re-signed"
        );
        assert_eq!(resign_refusal(&stored, None, &sign(&tenant)).map(|r| r.0), Some(StatusCode::CONFLICT));
        let mut revoked = stored.clone();
        revoked.revoked = true;
        assert_eq!(resign_refusal(&revoked, Some(&tenant_pub), &sign(&tenant)).map(|r| r.0), Some(StatusCode::CONFLICT));
        let mut widened = stored;
        widened.max_nodes = None;
        assert_eq!(
            resign_refusal(&widened, Some(&tenant_pub), &sign(&tenant)).map(|r| r.0),
            Some(StatusCode::FORBIDDEN),
            "a signature over another row accepted"
        );
    }

    /// The one-way revocation, as written: only the two columns api-gw's role
    /// may update for it, and never a revoked row again.
    #[test]
    fn the_revocation_writes_only_granted_columns_and_never_twice() {
        assert!(CREDENTIAL_REVOKE_UPDATE.contains("SET revoked_at = NOW(), revoked_by = $2"));
        assert!(CREDENTIAL_REVOKE_UPDATE.contains("AND revoked_at IS NULL"));
        let schema = occam_shared::schema_fixture::SCHEMA;
        let held = occam_shared::schema_fixture::granted(schema, "occam_api_gw", "enrolment_credentials");
        assert!(held.contains("UPDATE(revoked_at)") && held.contains("UPDATE(revoked_by)"), "{held:?}");
        assert!(!held.contains("UPDATE"), "a table-wide UPDATE: {held:?}");
    }

    /// Another tenant's policy is not found, never readable; an
    /// administrator reaches any.
    #[test]
    fn a_tenant_reads_only_its_own_enrolment_policy() {
        use crate::middleware::auth::ActorKind;
        let own = Uuid::new_v4();
        let other = Uuid::new_v4();
        let who = |is_admin| AuthIdentity {
            tenant_id: own,
            actor: ActorKind::Human { subject: "t".to_owned(), client: false },
            is_admin,
        };
        assert_eq!(policy_tenant(Some(&who(false)), own, own), Some(own));
        assert_eq!(policy_tenant(Some(&who(false)), own, other), None);
        assert_eq!(policy_tenant(Some(&who(true)), own, other), Some(other));
        assert_eq!(policy_tenant(None, own, other), None);
    }

    #[test]
    fn the_status_reads_revoked_then_expired_then_exhausted() {
        let now = Utc::now();
        let row = |revoked: bool, expired: bool, admitted: i32| -> Row {
            (
                Uuid::nil(),
                Uuid::nil(),
                String::new(),
                vec![],
                if expired { now - chrono::Duration::seconds(1) } else { now + chrono::Duration::hours(1) },
                Some(1),
                vec![],
                false,
                admitted,
                None,
                now,
                String::new(),
                revoked.then_some(now),
                None,
            )
        };
        assert_eq!(status_of(&row(false, false, 0), now), "active");
        assert_eq!(status_of(&row(false, false, 1), now), "exhausted");
        assert_eq!(status_of(&row(false, true, 0), now), "expired");
        assert_eq!(status_of(&row(true, true, 1), now), "revoked");
    }
}
