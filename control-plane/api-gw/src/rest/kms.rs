//! KMS key registry endpoint.
//!
//! ```text
//! GET    /kms/keys               - list provisioned keys from the registry
//! POST   /kms/keys/{name}/rotate - new material, same key
//! DELETE /kms/keys/{name}        - destroy it, in OKMS and in the registry
//! ```
//!
//! **Design:** the DB table `kms_keys` is the single source of truth for the UI.
//! Keys are inserted at provisioning time (regional bootstrap + tenant creation).
//! No live KMS call is made by this endpoint.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Serialize;
use uuid::Uuid;

/// What an insert into the `kms_keys` registry returned, logged when it
/// failed (Q-KMSREG, 2026-11-13). The registry is what the inventory, the
/// purge and `finish-key-migration.sh` read: a row missing for a key OKMS
/// holds (the cause of KMS-DELETED) used to leave no trace, each of the seven
/// writers dropping the error with `let _ =`. The write stays best effort,
/// as it was: provisioning or a start is not stopped by the registry.
pub fn log_registry_write(written: Result<sqlx::postgres::PgQueryResult, sqlx::Error>, key: &str) {
    if let Err(e) = written {
        tracing::error!(key, error = %e, "could not record the key in the kms_keys registry; the inventory will lack it");
    }
}

#[cfg(test)]
mod registry_write_tests {
    /// Q-KMSREG: none of the registry's writers drops its result unread.
    #[test]
    fn no_kms_keys_write_drops_its_result() {
        for (name, src) in [("main.rs", include_str!("../main.rs")), ("tenants.rs", include_str!("tenants.rs"))] {
            let src = src.replace("\r\n", "\n");
            let writes = src.matches("\"INSERT INTO kms_keys (name").count();
            assert!(writes > 0, "{name}: no registry write found");
            let logged = src.matches("crate::rest::kms::log_registry_write(\n").count();
            assert_eq!(logged, writes, "{name}: {writes} registry writes, {logged} through log_registry_write");
            assert!(!src.contains("let _ = sqlx::query("), "{name}: a query whose result is dropped unread");
        }
    }
}

use occam_shared::audit_client::AuditEntry;
use occam_shared::audit_mac::MacScheme;
use occam_shared::types::KeyRef;
use occam_shared::{AuditAction, ErrorResponse, OccamErrorCode};

use crate::middleware::auth::AuthIdentity;
use crate::AppState;

/// KMS key as returned by `GET /kms/keys`.
#[derive(Debug, Serialize)]
pub struct KmsKeyResponse {
    /// OKMS UUID if known, otherwise the internal registry UUID.
    pub id: String,
    /// Canonical key name (e.g. `REGION_GRA_JWT_SIGN`).
    pub name: String,
    /// Logical key type: `"signing"`, `"encryption"`, `"wrapping"`, or `"sealing"`.
    pub key_type: String,
    /// Cryptographic algorithm (e.g. `"EC-P256"`, `"AES-256-GCM"`).
    pub algorithm: String,
    /// Scope: `"region"` for shared keys, `"tenant"` for per-tenant keys.
    pub scope: String,
    /// Owning tenant UUID (tenant-scoped keys only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    /// Owning tenant name (tenant-scoped keys only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_name: Option<String>,
    /// KMS region (e.g. `"GRA"`).
    pub region: String,
    /// Key status: `"active"`, `"disabled"`, or `"pending_deletion"`.
    pub status: String,
    /// Registration timestamp (ISO 8601).
    pub created_at: String,
    /// Last-used timestamp - not tracked server-side.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
    /// Usage counter - not tracked server-side.
    pub usage_count: i64,
    /// Key version - always 1 for OKMS keys.
    pub version: i64,
    /// Rotation period in days, if configured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rotation_period_days: Option<i64>,
    /// Next scheduled rotation (ISO 8601), if configured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_rotation_at: Option<String>,
}

/// DB row returned by the registry query.
#[derive(sqlx::FromRow)]
struct KmsKeyRow {
    row_id: String,
    name: String,
    okms_id: Option<String>,
    okms_type: String,
    scope: String,
    tenant_id: Option<String>,
    tenant_name: Option<String>,
    region: String,
    status: String,
    created_at: chrono::DateTime<chrono::Utc>,
}

/// KMS service info as returned by `GET /kms/info`.
#[derive(Debug, Serialize)]
pub struct KmsInfoResponse {
    /// KMS region (e.g. `"GRA"`).
    pub region: String,
    /// KMS endpoint URL, present only when `KMS_ENDPOINT` is configured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint_url: Option<String>,
}

/// Register KMS routes.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/kms/keys", get(list_kms_keys))
        .route("/kms/info", get(get_kms_info))
        .route("/kms/keys/{key_name}/rotate", post(rotate_kms_key))
        .route("/kms/keys/{key_name}", delete(delete_kms_key))
}

/// `GET /kms/info` - return KMS service configuration (region + endpoint URL).
async fn get_kms_info(State(state): State<AppState>) -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(KmsInfoResponse {
            region: state.region.clone(),
            endpoint_url: state.kms_endpoint,
        }),
    )
        .into_response()
}

/// `GET /kms/keys` - return KMS keys from the DB registry.
///
/// Reads from `kms_keys` (joined with `tenants` for tenant names).
/// Does **not** query the KMS directly.
///
/// Admin callers see all keys; non-admin callers see only their tenant-scoped
/// keys plus all region-scoped (shared) keys.
async fn list_kms_keys(
    State(state): State<AppState>,
    identity: axum::Extension<AuthIdentity>,
) -> impl IntoResponse {
    let read: Result<Vec<KmsKeyRow>, sqlx::Error> = if identity.is_admin {
        sqlx::query_as(
            "SELECT k.id::text         AS row_id,
                    k.name,
                    k.okms_id,
                    k.okms_type,
                    k.scope,
                    k.tenant_id::text  AS tenant_id,
                    t.name             AS tenant_name,
                    k.region,
                    k.status,
                    k.created_at
             FROM kms_keys k
             LEFT JOIN tenants t ON t.id = k.tenant_id
             ORDER BY k.scope DESC, k.created_at ASC",
        )
        .fetch_all(&state.db)
        .await
    } else {
        sqlx::query_as(
            "SELECT k.id::text         AS row_id,
                    k.name,
                    k.okms_id,
                    k.okms_type,
                    k.scope,
                    k.tenant_id::text  AS tenant_id,
                    t.name             AS tenant_name,
                    k.region,
                    k.status,
                    k.created_at
             FROM kms_keys k
             LEFT JOIN tenants t ON t.id = k.tenant_id
             WHERE k.scope = 'region' OR k.tenant_id = $1
             ORDER BY k.scope DESC, k.created_at ASC",
        )
        .bind(identity.tenant_id)
        .fetch_all(&state.db)
        .await
    };
    // A failed read is a 503, never `[]` (F-EMPTYLIST).
    let rows = match read {
        Ok(rows) => rows,
        Err(e) => return crate::rest::read_unavailable("KMS keys", &e),
    };

    let response: Vec<KmsKeyResponse> = rows
        .into_iter()
        .map(|row| {
            let (key_type, algorithm) = derive_key_type_algorithm(&row.name, &row.okms_type);
            // Prefer the real OKMS UUID; fall back to the internal registry UUID.
            let id = row.okms_id.unwrap_or(row.row_id);
            KmsKeyResponse {
                id,
                name: row.name,
                key_type: key_type.to_string(),
                algorithm: algorithm.to_string(),
                scope: row.scope,
                tenant_id: row.tenant_id,
                tenant_name: row.tenant_name,
                region: row.region,
                status: row.status,
                created_at: row.created_at.to_rfc3339(),
                last_used_at: None,
                usage_count: 0,
                version: 1,
                rotation_period_days: None,
                next_rotation_at: None,
            }
        })
        .collect();

    (StatusCode::OK, Json(response)).into_response()
}

/// Fable audit of 2026-11-01 (F-EMPTYLIST): the key's owner unread is a
/// 503, never "Cannot rotate this key".
#[cfg(test)]
mod failed_read_tests {
    use super::*;
    use crate::rest::mrenclaves::test_state::{status_and_code, with_audit};

    #[tokio::test]
    async fn a_key_owner_unread_is_a_503_not_a_403() {
        let tenant = axum::Extension(AuthIdentity {
            tenant_id: Uuid::from_u128(7),
            actor: crate::middleware::auth::ActorKind::Human { subject: "u".to_owned(), client: false },
            is_admin: false,
        });
        let state = with_audit(occam_shared::audit_client::AuditClient::accept_all());
        let answer = rotate_kms_key(State(state), tenant, Path("T_x_ENC".to_owned())).await.into_response();
        assert_eq!(status_and_code(answer).await, (StatusCode::SERVICE_UNAVAILABLE, "OCCAM_ERR_012".to_owned()));
    }
}

/// `POST /kms/keys/:key_name/rotate` - refused, with the reason (409).
///
/// It rotated any key the caller owned in place, without a guard: a tenant's
/// CA key, so that the next agent certificates were signed by material their
/// issuer certificate does not name and the tenant's whole fleet failed mTLS
/// within one certificate lifetime; or the region's signing key, pinned by
/// every Relying Party (audit H6, 2026-10-03). Every key this product creates
/// is pinned somewhere OKMS does not see, so none is rotated here:
/// [`KeyRef::rotation_refusal`] says why for each. The ownership check stays
/// first, so the answer tells a caller nothing about a key that is not
/// theirs. The regional root is rotated at startup; a tenant CA is rotated
/// by `POST /pki/rotate` since 2026-10-06, which creates a **new** key under
/// the next epoch's name and a new CA (`occam_shared::ca_rotation`) - never
/// new material under this name, which this refusal keeps for every key,
/// the new ones included.
async fn rotate_kms_key(
    State(state): State<AppState>,
    identity: axum::Extension<AuthIdentity>,
    Path(key_name): Path<String>,
) -> impl IntoResponse {
    // Non-admin callers may only rotate keys belonging to their own tenant.
    if !identity.is_admin {
        let owner: Option<(Option<Uuid>, String)> =
            match sqlx::query_as("SELECT tenant_id, scope FROM kms_keys WHERE name = $1")
                .bind(&key_name)
                .fetch_optional(&state.db)
                .await
            {
                Ok(owner) => owner,
                // A 503, never "Cannot rotate this key" (F-EMPTYLIST).
                Err(e) => return crate::rest::read_unavailable("key", &e),
            };
        match owner {
            Some((Some(tid), _)) if tid == identity.tenant_id => { /* allowed */ }
            _ => {
                return (
                    StatusCode::FORBIDDEN,
                    Json(ErrorResponse {
                        error_code: OccamErrorCode::TenantMismatch,
                        message: "Cannot rotate this key".to_string(),
                        request_id: Uuid::new_v4(),
                    }),
                )
                    .into_response();
            }
        }
    }

    // Nothing is asked of OKMS and nothing changes, so no audit entry is
    // owed: the refusal is the whole of what happens.
    let reason = KeyRef::from_name(key_name.clone()).rotation_refusal();
    tracing::warn!(key_name = %key_name, reason, "KMS key rotation refused");
    (
        StatusCode::CONFLICT,
        Json(ErrorResponse {
            error_code: OccamErrorCode::ValidationFailed,
            message: format!("Rotating {key_name} in place is not offered: {reason}"),
            request_id: Uuid::new_v4(),
        }),
    )
        .into_response()
}

/// `DELETE /kms/keys/{key_name}` - destroy a key in OKMS and in the registry.
///
/// Admin only, and refused while anything still points at the key.
///
/// SECURITY: this destroys data, not access. Everything encrypted under a
/// tenant's key - its policies, its secrets, its entire audit trail -
/// becomes unreadable, and nothing in this product can bring it back.
/// Rotation exists for the cases where new material is what is wanted.
///
/// Two guards, because the confirmation dialog in the dashboard is not one:
/// a caller holding an admin token does not have to go through the dashboard.
///
/// 1. Keys a tenant still uses are refused - and **the stored reference is
///    not enough to know that**, which is the correction of 2026-09-21.
///
///    `tenants.pki_ca_key_ref` holds the long form
///    `T_<REGION>_<host8>_<tid8>_PKI` that `create_tenant` wrote, while
///    `PkiManager` recomputes `KeyRef::pki_ca(tenant, region)` - the short
///    `T_<region>_<tid8>_PKI` - and never reads the column. Measured on a live
///    deployment: OKMS held the short name, `kms_keys` and `tenants` held the
///    long one, and this guard matched only the column. So it refused a name
///    nothing uses and **would have allowed the deletion of the CA that signs
///    every agent certificate for that tenant**.
///
///    The names are therefore recomputed here from `KeyRef`, the one place
///    that defines them, rather than compared against whatever a column
///    happens to hold. Four per tenant: PKI CA, encryption, audit HMAC and the
///    whitelist MAC key. Losing any of them is unrecoverable in a different
///    way, and none of the four was fully covered before.
/// 2. Regional keys are refused. They are shared by every tenant in the
///    region and provisioned by the deployment, not by the dashboard.
///
/// The audit entry is written **before** the destruction, so a delete that
/// fails halfway still leaves the attempt on record.
/// The tenant that would lose something if this key were destroyed, if any.
///
/// Two passes, and the second is the one that matters. The stored references
/// (`encryption_key_ref`, `pki_ca_key_ref`) cover historical names no
/// constructor reproduces any more. But a column can name something other than
/// the key actually in use: `tenants.pki_ca_key_ref` holds the long form
/// `create_tenant` wrote while `PkiManager` recomputes the short
/// `KeyRef::pki_ca` and never reads the column - measured on a live deployment,
/// where OKMS held one name and the database the other. So the names are also
/// recomputed from `KeyRef`, which is the one place that defines them.
///
/// Four per tenant, because losing any of them is unrecoverable in its own
/// way: the PKI CA that signs every agent certificate, the encryption key that
/// opens the tenant's stored data, the audit chain key, and the whitelist MAC
/// key gate 1 verifies against.
//
// Both guards answer `Err` when the database does not: a guard in front of an
// irreversible OKMS deletion fails closed. Until 2026-09-27 each query error
// read as "nothing uses it", and a pool timeout at the wrong moment deleted a
// key everything of a tenant was sealed under.
async fn tenant_still_using(state: &AppState, key_name: &str) -> Result<Option<Uuid>, sqlx::Error> {
    let stored: Option<(Uuid,)> = sqlx::query_as(
        "SELECT id FROM tenants WHERE encryption_key_ref = $1 OR pki_ca_key_ref = $1 LIMIT 1",
    )
    .bind(key_name)
    .fetch_optional(&state.db)
    .await?;

    if let Some((tid,)) = stored {
        return Ok(Some(tid));
    }

    // Ce que le tenant emploie VRAIMENT, demande a la base plutot que recalcule.
    //
    // La premiere version recalculait `audit_hmac(tid)` et `whitelist_hmac(tid)` -
    // les formes historiques - et les declarait utilisees. Le 2026-09-22, une
    // fois les deux cles re-scellees sous leur nom regional, elle a refuse de
    // supprimer les anciennes en affirmant que « tout ce qui est chiffre
    // dessous deviendrait illisible », alors qu'elles n'enveloppaient plus rien
    // depuis une heure. Un garde-fou qui protege ce qu'une migration vient
    // d'abandonner empeche exactement le menage qu'elle rend possible.
    //
    // Trois tables disent quelle cle enveloppe quoi, et elles sont ecrites par
    // le code qui s'en sert. Une cle qu'aucune ne nomme n'enveloppe rien.
    let refs: Vec<(String,)> = sqlx::query_as(
        "SELECT key_ref FROM audit_chain_keys WHERE key_ref = $1 UNION ALL SELECT key_ref FROM whitelist_mac_keys WHERE key_ref = $1 UNION ALL SELECT key_ref FROM pki_certificates WHERE key_ref = $1 AND superseded_at IS NULL",
    )
    .bind(key_name)
    .fetch_all(&state.db)
    .await?;

    if !refs.is_empty() {
        let owner: Option<(Uuid,)> = sqlx::query_as(
            "SELECT tenant_id FROM audit_chain_keys WHERE key_ref = $1 UNION ALL SELECT tenant_id FROM whitelist_mac_keys WHERE key_ref = $1 UNION ALL SELECT tenant_id FROM pki_certificates WHERE key_ref = $1 AND tenant_id IS NOT NULL AND superseded_at IS NULL LIMIT 1",
        )
        .bind(key_name)
        .fetch_optional(&state.db)
        .await?;
        return Ok(owner.map(|(t,)| t));
    }

    // `_ENC` reste recalculee, et c'est la difference qui compte : aucune table
    // ne stocke son nom, le code le reconstruit a chaque chiffrement, et des
    // lignes sont scellees dessous. La supprimer les rendrait illisibles pour
    // de bon - ce que le message de refus annonce, et qui n'etait vrai que
    // d'elle.
    let tenants: Vec<(Uuid, String)> = sqlx::query_as("SELECT id, home_region FROM tenants")
        .fetch_all(&state.db)
        .await?;

    Ok(tenants
        .into_iter()
        .find(|(tid, region)| {
            [
                KeyRef::tenant_encryption(*tid),
                KeyRef::tenant_encryption_in(*tid, region),
            ]
            .iter()
            .any(|k| k.as_str() == key_name)
        })
        .map(|(tid, _)| tid))
}

/// Whether an audit entry of `$1` still carries a MAC of scheme `$2`.
///
/// Bound with [`MacScheme::KmsJweDigest`]: those entries were MACed by OKMS
/// under the tenant's historical `T_<tid8>_HMAC` key itself, not under the
/// chain key that key wraps, and `verify_legacy` checks them under that name
/// (audit-svc `pg_engine.rs`). Re-sealing the chain key under its regional
/// name does not touch them.
const LEGACY_AUDIT_MAC_ROWS_SQL: &str =
    "SELECT EXISTS (SELECT 1 FROM audit_log WHERE tenant_id = $1 AND mac_scheme = $2)";

/// The tenant whose historical audit MAC key `key_name` is, if any:
/// `KeyRef::audit_hmac`, the one place the name is defined, recomputed for
/// each tenant rather than parsed out of the name.
fn legacy_audit_mac_tenant(key_name: &str, tenants: &[Uuid]) -> Option<Uuid> {
    tenants
        .iter()
        .copied()
        .find(|tid| KeyRef::audit_hmac(*tid).as_str() == key_name)
}

/// The tenant that still needs `key_name` to verify its oldest audit entries.
///
/// `tenant_still_using` does not see it: once the chain key is re-sealed
/// under its regional name, no table names `T_<tid8>_HMAC` any more, and the
/// guard let it go - while every entry MACed before 2026-09-19
/// (`mac_scheme = 1`; 7,791 on the reference host when the audit of 2026-10-03
/// counted) can only be checked under it. Deleting it makes them
/// unverifiable for good, which is what the trail exists to prevent. Refused
/// while one such entry remains; an entry removed by a purge no longer needs
/// it.
///
/// Fails closed like the other guards: a query error is an `Err`.
async fn legacy_audit_mac_still_needed(
    state: &AppState,
    key_name: &str,
) -> Result<Option<Uuid>, sqlx::Error> {
    let tenants: Vec<(Uuid,)> = sqlx::query_as("SELECT id FROM tenants")
        .fetch_all(&state.db)
        .await?;
    let tenants: Vec<Uuid> = tenants.into_iter().map(|(t,)| t).collect();
    let Some(tid) = legacy_audit_mac_tenant(key_name, &tenants) else {
        return Ok(None);
    };
    let (needed,): (bool,) = sqlx::query_as(LEGACY_AUDIT_MAC_ROWS_SQL)
        .bind(tid)
        .bind(MacScheme::KmsJweDigest.as_i16())
        .fetch_one(&state.db)
        .await?;
    Ok(needed.then_some(tid))
}

// Over clippy's 100 lines since 2026-09-27: each guard added by the audit
// of that day is a refusal in sequence, and splitting them apart would
// hide the order they run in.
#[allow(clippy::too_many_lines)]
async fn delete_kms_key(
    State(state): State<AppState>,
    identity: axum::Extension<AuthIdentity>,
    Path(key_name): Path<String>,
) -> impl IntoResponse {
    fn refuse(code: StatusCode, err: OccamErrorCode, message: String) -> axum::response::Response {
        (
            code,
            Json(ErrorResponse {
                error_code: err,
                message,
                request_id: Uuid::new_v4(),
            }),
        )
            .into_response()
    }

    if !identity.is_admin {
        return refuse(
            StatusCode::FORBIDDEN,
            OccamErrorCode::TenantMismatch,
            "Admin privilege required to delete a KMS key".to_string(),
        );
    }

    let row: Option<(String,)> = sqlx::query_as("SELECT scope FROM kms_keys WHERE name = $1")
        .bind(&key_name)
        .fetch_optional(&state.db)
        .await
        .unwrap_or(None);

    let Some((scope,)) = row else {
        return refuse(
            StatusCode::NOT_FOUND,
            OccamErrorCode::ResourceNotFound,
            format!("KMS key {key_name} is not in the registry"),
        );
    };

    let unavailable = |e: &sqlx::Error| {
        tracing::error!(error = %e, key_name = %key_name, "delete key: an in-use check failed; not deleting");
        refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            OccamErrorCode::KmsUnavailable,
            format!("could not establish that {key_name} is unused; nothing was deleted"),
        )
    };

    if scope == "region" {
        let provisioning = match region_still_provisioning(&state, &key_name).await {
            Ok(r) => r,
            Err(e) => return unavailable(&e),
        };
        if let Some(region) = provisioning {
            return refuse(
                StatusCode::CONFLICT,
                OccamErrorCode::ValidationFailed,
                format!("{key_name} is one of the keys the deployment provisions for region {region}, shared by every tenant in it. Refusing to delete it."),
            );
        }
    }

    let using = match tenant_still_using(&state, &key_name).await {
        Ok(t) => t,
        Err(e) => return unavailable(&e),
    };
    if let Some(tid) = using {
        return refuse(
            StatusCode::CONFLICT,
            OccamErrorCode::ValidationFailed,
            format!("tenant {tid} still uses {key_name}. Everything encrypted under it would become unreadable. Detach or delete the tenant first."),
        );
    }

    let legacy = match legacy_audit_mac_still_needed(&state, &key_name).await {
        Ok(t) => t,
        Err(e) => return unavailable(&e),
    };
    if let Some(tid) = legacy {
        return refuse(
            StatusCode::CONFLICT,
            OccamErrorCode::ValidationFailed,
            format!("tenant {tid} still has audit entries MACed under {key_name} (mac_scheme 1, before 2026-09-19); they can only be verified under this key, and deleting it makes them unverifiable for good. Refusing to delete it while one remains."),
        );
    }

    // Before the destruction, and no destruction without it (2026-09-28: an
    // audit entry is mandatory; until then this entry was fire-and-forget and,
    // filed under the system tenant, always lost).
    if state
        .audit_client
        .require(AuditEntry {
            tenant_id: state.system_tenant_id,
            actor: identity.audit_actor_type(),
            actor_id: identity.actor.audit_id(),
            action: AuditAction::KeyDeleted,
            enclave_id: None,
            details_plaintext: format!("key_deleted: key_name={key_name}").into_bytes(),
        })
        .await
        .is_err()
    {
        return crate::rest::audit_unavailable();
    }

    let key_ref = KeyRef::from_name(key_name.clone());
    match state.kms.delete_key(&key_ref).await {
        Ok(()) | Err(occam_shared::errors::KmsError::KeyNotFound { .. }) => {
            // A key absent from OKMS but present in the registry is exactly
            // what this endpoint should clean up, so the row goes either way.
            if let Err(e) = sqlx::query("DELETE FROM kms_keys WHERE name = $1")
                .bind(&key_name)
                .execute(&state.db)
                .await
            {
                tracing::error!(
                    key_name = %key_name,
                    error = %e,
                    "KMS key destroyed but the registry row survived"
                );
                return refuse(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    OccamErrorCode::KmsUnavailable,
                    format!("{key_name} was destroyed in the KMS but could not be removed from the registry; the listing will show a key that no longer exists"),
                );
            }
            tracing::warn!(key_name = %key_name, "KMS key deleted by an administrator");
            (
                StatusCode::OK,
                Json(serde_json::json!({ "key_name": key_name, "status": "deleted" })),
            )
                .into_response()
        }
        Err(e) => {
            tracing::error!(key_name = %key_name, error = %e, "KMS key deletion failed");
            refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                OccamErrorCode::KmsUnavailable,
                format!("the KMS refused to delete {key_name}; the registry row was kept"),
            )
        }
    }
}

/// The region that still provisions `key_name`, or `None` if nothing does.
///
/// The regional half of [`tenant_still_using`], and it exists for the same
/// reason: a name in `kms_keys` is not evidence that anything uses the key. The
/// check used to be `scope == "region"` and nothing else, which was true while
/// a region's regional keys were a fixed set that only ever grew.
///
/// A root rotation breaks that. The retired root keeps `scope = 'region'`,
/// nothing provisions it any more, and under the old rule it could never be
/// deleted - an orphan the product created, refused to use, and refused to
/// remove. Measured 2026-09-22 on `R_eu-west-gra_ROOT_PKI`, retired that
/// morning.
///
/// So the set is recomputed from the code that builds it, exactly as
/// `tenant_still_using` recomputes the tenant's; the root keys are read from
/// the root rows themselves ([`root_key_is_protected`]), since S-ROOTROT
/// gives each epoch's root a key name of its own.
async fn region_still_provisioning(
    state: &AppState,
    key_name: &str,
) -> Result<Option<String>, sqlx::Error> {
    let rows: Vec<(String,)> =
        sqlx::query_as("SELECT DISTINCT region FROM kms_keys WHERE region IS NOT NULL")
            .fetch_all(&state.db)
            .await?;

    for region in provisioning_regions(rows.into_iter().map(|(r,)| r)) {
        let fixed = [
            KeyRef::jwt_signing(&region),
            KeyRef::pck_cache(&region),
            KeyRef::rim_cache(&region),
        ];
        if fixed.iter().any(|k| k.as_str() == key_name) {
            return Ok(Some(region));
        }
        // The root keys: read from the rows, never recomputed from a name.
        let roots: Vec<(String, bool)> = sqlx::query_as(ROOT_KEYS_OF_REGION)
            .bind(&region)
            .fetch_all(&state.db)
            .await?;
        let resolved = if roots.is_empty() {
            // No root recorded yet (a region being provisioned): the name
            // the PKI is about to create its root under.
            Some(occam_shared::kms_client::resolve_pki_root(state.kms.as_ref(), &region).await)
        } else {
            None
        };
        if root_key_is_protected(&roots, resolved.as_ref().map(KeyRef::as_str), key_name) {
            return Ok(Some(region));
        }
    }
    Ok(None)
}

/// Every root row of a region: its key, and whether the root is the live one
/// or a retired one still trusted (its overlap not ended by
/// `POST /api/v1/pki/root/retire`). A root retired before S-ROOTROT has no
/// `trusted_until` (NULL): not trusted, and `false`, never NULL, which the
/// `bool` it is read into cannot hold (every deletion then failed on the
/// read; found writing its database test on 2026-12-08).
const ROOT_KEYS_OF_REGION: &str = "SELECT key_ref, (superseded_at IS NULL OR COALESCE(trusted_until > NOW(), false)) \
     FROM pki_certificates WHERE region = $1 AND kind = 'root'";

/// Whether `key_name` is a root key the region still needs.
///
/// Until 2026-11-17 this was `resolve_pki_root`, which knows the epoch-1
/// names only. After a root rotation (S-ROOTROT, epoch 2 and later, key
/// `REGION_<r>_E<n>_ROOT_PKI`) it protected the RETIRED root's key, whose
/// deletion the rotation's runbook prescribes, and not the LIVE root's, which
/// an administrator could then delete: no tenant CA could be signed until
/// another rotation (the security analysis of 2026-11-17).
///
/// `roots` is every root row of the region with whether it is live or still
/// trusted; a key is protected while such a row names it. A retired root's
/// key falls out once its retirement is recorded. `resolved` is the name
/// `resolve_pki_root` answers, consulted only for a region with no root row.
fn root_key_is_protected(roots: &[(String, bool)], resolved: Option<&str>, key_name: &str) -> bool {
    if roots.is_empty() {
        return resolved == Some(key_name);
    }
    roots
        .iter()
        .any(|(key, in_use)| *in_use && key == key_name)
}

#[cfg(test)]
mod root_key_guard_tests {
    use super::{root_key_is_protected, ROOT_KEYS_OF_REGION};

    const OLD: &str = "REGION_eu-west-gra_ROOT_PKI";
    const NEW: &str = "REGION_eu-west-gra_E2_ROOT_PKI";

    fn rows(old_in_use: bool) -> Vec<(String, bool)> {
        vec![(OLD.to_owned(), old_in_use), (NEW.to_owned(), true)]
    }

    #[test]
    fn after_a_rotation_the_live_root_key_is_protected_and_the_retired_one_is_not() {
        // The overlap: both roots trusted, both keys kept.
        assert!(root_key_is_protected(&rows(true), None, NEW));
        assert!(root_key_is_protected(&rows(true), None, OLD));
        // The old root retired: its key may go, the live one may not. The
        // name `resolve_pki_root` would answer (the old one, still in OKMS)
        // decides nothing once a row exists.
        assert!(root_key_is_protected(&rows(false), Some(OLD), NEW), "the live root's key left unprotected");
        assert!(!root_key_is_protected(&rows(false), Some(OLD), OLD), "the retired root's key still refused");
        assert!(!root_key_is_protected(&rows(false), None, "REGION_eu-west-gra_E3_ROOT_PKI"));
    }

    #[test]
    fn a_region_with_no_root_row_protects_the_name_about_to_be_created() {
        assert!(root_key_is_protected(&[], Some(OLD), OLD));
        assert!(!root_key_is_protected(&[], Some(OLD), NEW));
        assert!(!root_key_is_protected(&[], None, OLD));
    }

    /// The guard reads the rows: the statement names the root rows of the
    /// region and their trust, and the guard asks them.
    #[test]
    fn the_guard_reads_the_root_rows() {
        assert!(ROOT_KEYS_OF_REGION.contains("kind = 'root'"));
        assert!(ROOT_KEYS_OF_REGION.contains("superseded_at IS NULL OR COALESCE(trusted_until > NOW(), false)"));
        let src = include_str!("kms.rs").replace("\r\n", "\n");
        let body = &src[src
            .find("async fn region_still_provisioning")
            .expect("the guard")..];
        let body = &body[..body.find("\n}\n").expect("its end")];
        assert!(body.contains("query_as(ROOT_KEYS_OF_REGION)"), "the root rows not read");
        assert!(body.contains("root_key_is_protected(&roots,"), "the rows not asked");
    }

    /// The guard's rows read from a real database, as `occam_api_gw` (its
    /// grant on `pki_certificates`): a root rotation's overlap protects both
    /// keys, the old root retired protects only the live one, a root retired
    /// before S-ROOTROT (no `trusted_until`) is read as not trusted, and
    /// another region's root is not this region's.
    ///
    /// To watch it fail: drop the `COALESCE` of `ROOT_KEYS_OF_REGION` (the
    /// NULL row is then not decoded), or its `superseded_at IS NULL OR`.
    #[tokio::test]
    #[ignore = "pg_integration: needs OCCAM_TEST_DATABASE_URL (a superuser)"]
    async fn pg_integration_the_root_rows_protect_the_live_key_only() {
        use occam_shared::service_identity::Service;
        use occam_shared::service_roles_fixture::{test_url, ScratchDb};
        const PRE: &str = "REGION_eu-west-gra_ROOT_PKI_PRE_ROOTROT";
        const OTHER: &str = "REGION_eu-west-sbg_ROOT_PKI";
        let Some(url) = test_url() else { return };
        let db = ScratchDb::new(&url).await;
        // (region, key, superseded, trusted_until), in seconds from now, NULL
        // where absent: the live root, the one it superseded (its overlap
        // open), one retired before S-ROOTROT, and another region's live root.
        let day = 86_400.0_f64;
        let rows: [(&str, &str, Option<f64>, Option<f64>); 4] = [
            ("eu-west-gra", NEW, None, None),
            ("eu-west-gra", OLD, Some(-day), Some(7.0 * day)),
            ("eu-west-gra", PRE, Some(-70.0 * day), None),
            ("eu-west-sbg", OTHER, None, None),
        ];
        for (region, key, superseded, trusted) in rows {
            sqlx::query(
                "INSERT INTO pki_certificates (kind, region, key_ref, subject_dn, key_id, cert_der, not_before, not_after, \
                 superseded_at, trusted_until) VALUES ('root', $1, $2, 'CN=test', '\\x01', '\\x02', NOW(), \
                 NOW() + INTERVAL '10 years', NOW() + make_interval(secs => $3::float8), \
                 NOW() + make_interval(secs => $4::float8))",
            )
            .bind(region)
            .bind(key)
            .bind(superseded)
            .bind(trusted)
            .execute(&db.admin)
            .await
            .expect("a root row");
        }
        let pool = db.pool_as(Service::ApiGw).await;
        let read = |region: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query_as::<_, (String, bool)>(ROOT_KEYS_OF_REGION)
                    .bind(region)
                    .fetch_all(&pool)
                    .await
                    .expect("the root rows read as occam_api_gw")
            }
        };
        let rows = read("eu-west-gra").await;
        assert_eq!(rows.len(), 3, "{rows:?}");
        assert!(root_key_is_protected(&rows, None, NEW), "the live root's key unprotected: {rows:?}");
        assert!(root_key_is_protected(&rows, None, OLD), "the overlap's old key unprotected: {rows:?}");
        assert!(!root_key_is_protected(&rows, None, PRE), "a root retired before S-ROOTROT still protected");
        assert!(!root_key_is_protected(&rows, None, OTHER), "another region's root protected here");
        // The old root retired (`POST /pki/root/retire` ends its trust).
        sqlx::query("UPDATE pki_certificates SET trusted_until = NOW() - INTERVAL '1 second' WHERE key_ref = $1")
            .bind(OLD)
            .execute(&db.admin)
            .await
            .expect("the retirement");
        let rows = read("eu-west-gra").await;
        assert!(root_key_is_protected(&rows, Some(OLD), NEW), "the live root's key unprotected after the retirement");
        assert!(!root_key_is_protected(&rows, Some(OLD), OLD), "the retired root's key still refused");
        let sbg = read("eu-west-sbg").await;
        assert!(root_key_is_protected(&sbg, None, OTHER));
        assert!(!root_key_is_protected(&sbg, None, NEW));
        db.drop().await;
    }
}

/// The regions that can still provision regional keys, out of the ones the
/// registry mentions.
///
/// The registry alone is not the answer, and that was the defect: the list of
/// live regions came from `kms_keys` itself, so a row created under a wrong
/// region protected itself. On 2026-09-23 four `REGION_gra_*` keys, provisioned
/// by a decision-plane guest built without its region, were refused deletion
/// as "the keys the deployment provisions for region GRA" - the mistake cited
/// as the reason to keep it.
///
/// Since `occam_shared::region` no service starts in a region that is not an
/// OKMS region name, so no service provisions for one. A region that fails
/// that rule protects nothing; the rest are lowered, which is how every key
/// name carries them, and deduplicated.
fn provisioning_regions(registry: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out: Vec<String> = registry
        .into_iter()
        .filter_map(|r| occam_shared::region::validate(&r).ok())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Derive logical key type and algorithm from the key name and OKMS type.
fn derive_key_type_algorithm(name: &str, okms_type: &str) -> (&'static str, &'static str) {
    if okms_type == "EC" {
        ("signing", "EC-P256")
    } else if name.contains("HMAC") || name.contains("WLMAC") {
        // `WLMAC` ne contient pas `HMAC` - la cle de MAC des listes blanches
        // tombait donc dans le cas par defaut et s'affichait « encryption /
        // AES-256-GCM ». Les deux scellent une cle HMAC-SHA256 que le service
        // deroule et utilise localement, OKMS n'ayant pas d'operation MAC.
        ("sealing", "HMAC-SHA256")
    } else if name.contains("PCK") {
        ("wrapping", "AES-256-GCM")
    } else {
        ("encryption", "AES-256-GCM")
    }
}

#[cfg(test)]
mod legacy_audit_mac_tests {
    use super::{legacy_audit_mac_tenant, LEGACY_AUDIT_MAC_ROWS_SQL};
    use occam_shared::audit_mac::MacScheme;
    use occam_shared::types::KeyRef;
    use uuid::Uuid;

    /// The historical audit MAC key is recognised as its tenant's, and the
    /// regional name that replaced it is not: that one is guarded by the
    /// table that names it (`audit_chain_keys`).
    #[test]
    fn the_historical_audit_mac_key_is_recognised_as_its_tenants() {
        let a = Uuid::from_u128(0xa1b2_c3d4_0000_0000_0000_0000_0000_0001);
        let b = Uuid::from_u128(0x1234_5678_0000_0000_0000_0000_0000_0002);
        let tenants = [a, b];
        assert_eq!(legacy_audit_mac_tenant(KeyRef::audit_hmac(b).as_str(), &tenants), Some(b));
        assert_eq!(
            legacy_audit_mac_tenant(KeyRef::audit_hmac_in(b, "eu-west-gra").as_str(), &tenants),
            None
        );
        assert_eq!(legacy_audit_mac_tenant(KeyRef::tenant_encryption(a).as_str(), &tenants), None);
        assert_eq!(legacy_audit_mac_tenant("T_a1b2c3d4_HMAC", &[]), None);
    }

    /// The guard asks about the tenant's legacy rows, bound to the scheme
    /// those rows carry.
    #[test]
    fn the_guard_asks_for_legacy_rows_of_that_tenant() {
        assert_eq!(MacScheme::KmsJweDigest.as_i16(), 1);
        for pinned in ["FROM audit_log", "tenant_id = $1", "mac_scheme = $2"] {
            assert!(LEGACY_AUDIT_MAC_ROWS_SQL.contains(pinned), "{LEGACY_AUDIT_MAC_ROWS_SQL}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::provisioning_regions;

    /// The case that was refused: rows created under `GRA` must not make
    /// `GRA` a region anything provisions for.
    #[test]
    fn a_region_no_service_can_run_in_protects_nothing() {
        let got = provisioning_regions(["GRA".to_owned(), "eu-west-gra".to_owned()]);
        assert_eq!(got, vec!["eu-west-gra".to_owned()]);
    }

    #[test]
    fn spellings_of_one_region_are_one_region() {
        let got = provisioning_regions(["EU-WEST-GRA".to_owned(), "eu-west-gra".to_owned()]);
        assert_eq!(got, vec!["eu-west-gra".to_owned()]);
    }

    #[test]
    fn every_valid_region_in_the_registry_stays_protected() {
        let got = provisioning_regions(["eu-west-gra".to_owned(), "ca-east-bhs".to_owned()]);
        assert_eq!(got, vec!["ca-east-bhs".to_owned(), "eu-west-gra".to_owned()]);
    }
}

#[cfg(test)]
mod audit_before_rotation_tests {
    use super::rotate_kms_key;
    use crate::rest::collateral_endpoints::tests::{admin, state};
    use async_trait::async_trait;
    use axum::extract::{Path, State};
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use occam_shared::audit_client::AuditClient;
    use occam_shared::errors::KmsError;
    use occam_shared::kms_client::{KmsClient, KmsKeyEntry, MockKmsClient};
    use occam_shared::types::{KeyRef, KeyType, SecretBytes};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// A KMS that counts rotations and hands everything else to
    /// `MockKmsClient`, which records nothing.
    #[derive(Default)]
    struct CountingKms {
        rotations: AtomicUsize,
    }

    #[async_trait]
    impl KmsClient for CountingKms {
        async fn rotate_key(&self, k: &KeyRef) -> Result<(), KmsError> {
            self.rotations.fetch_add(1, Ordering::SeqCst);
            MockKmsClient.rotate_key(k).await
        }

        async fn sign(&self, k: &KeyRef, d: &[u8]) -> Result<Vec<u8>, KmsError> {
            MockKmsClient.sign(k, d).await
        }
        async fn verify(&self, k: &KeyRef, d: &[u8], sig: &[u8]) -> Result<bool, KmsError> {
            MockKmsClient.verify(k, d, sig).await
        }
        async fn encrypt(&self, k: &KeyRef, p: &[u8]) -> Result<Vec<u8>, KmsError> {
            MockKmsClient.encrypt(k, p).await
        }
        async fn decrypt(&self, k: &KeyRef, c: &[u8]) -> Result<SecretBytes, KmsError> {
            MockKmsClient.decrypt(k, c).await
        }
        async fn get_public_key(&self, k: &KeyRef) -> Result<Vec<u8>, KmsError> {
            MockKmsClient.get_public_key(k).await
        }
        async fn hmac(&self, k: &KeyRef, d: &[u8]) -> Result<Vec<u8>, KmsError> {
            MockKmsClient.hmac(k, d).await
        }
        async fn hmac_verify(&self, k: &KeyRef, d: &[u8], m: &[u8]) -> Result<bool, KmsError> {
            MockKmsClient.hmac_verify(k, d, m).await
        }
        async fn key_exists(&self, k: &KeyRef) -> Result<bool, KmsError> {
            MockKmsClient.key_exists(k).await
        }
        async fn create_key(&self, k: &KeyRef, t: KeyType) -> Result<bool, KmsError> {
            MockKmsClient.create_key(k, t).await
        }
        async fn list_keys(&self) -> Result<Vec<KmsKeyEntry>, KmsError> {
            MockKmsClient.list_keys().await
        }
        async fn get_key_id(&self, k: &KeyRef) -> Result<Option<String>, KmsError> {
            MockKmsClient.get_key_id(k).await
        }
        async fn delete_key(&self, k: &KeyRef) -> Result<(), KmsError> {
            MockKmsClient.delete_key(k).await
        }
    }

    /// Rotate `key` as an administrator - the path that reads no database -
    /// with `audit` as the audit double; answers the response and how many
    /// rotations reached the KMS.
    async fn rotate(audit: AuditClient, key: &str) -> (axum::response::Response, usize) {
        let kms = Arc::new(CountingKms::default());
        let state = state(audit, "", Arc::clone(&kms) as Arc<dyn KmsClient>);
        let response = rotate_kms_key(State(state), axum::Extension(admin()), Path(key.to_owned()))
            .await
            .into_response();
        (response, kms.rotations.load(Ordering::SeqCst))
    }

    async fn message(response: axum::response::Response) -> String {
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("the body reads");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("the body is JSON");
        json["message"].as_str().unwrap_or_default().to_owned()
    }

    /// Audit H6, 2026-10-03: no key is rotated in place, a tenant CA least
    /// of all - 409 with the reason, and nothing reaches OKMS.
    #[tokio::test]
    async fn a_tenant_ca_key_is_refused_and_okms_is_not_asked() {
        let (response, rotations) = rotate(AuditClient::accept_all(), "T_eu-west-gra_a1b2c3d4_PKI").await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(rotations, 0, "the KMS was asked to rotate a CA key");
        let m = message(response).await;
        assert!(m.contains("PKI") && m.contains("mTLS"), "{m}");
    }

    /// Every family is refused the same way, the envelope key of the old
    /// test included, and a refusal needs no audit entry: nothing happens.
    #[tokio::test]
    async fn an_envelope_key_is_refused_even_with_the_audit_down() {
        let (response, rotations) = rotate(AuditClient::refuse_all(), "T_test_00000000_ENC").await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(rotations, 0);
        assert!(message(response).await.contains("envelope"));
    }
}

/// F-EMPTYLIST: a database that does not answer is a 503, not an empty list
/// of keys, for an administrator and for a tenant alike.
#[cfg(test)]
mod read_failure_tests {
    use super::list_kms_keys;
    use crate::middleware::auth::{ActorKind, AuthIdentity};
    use crate::rest::collateral_endpoints::tests::{assert_unavailable, without_database};
    use axum::extract::State;
    use axum::response::IntoResponse as _;

    fn caller(is_admin: bool) -> AuthIdentity {
        AuthIdentity {
            tenant_id: uuid::Uuid::from_u128(7),
            actor: ActorKind::Human { subject: "caller-under-test".to_owned(), client: false },
            is_admin,
        }
    }

    /// To watch it fail: put `.unwrap_or_default()` back on either read.
    #[tokio::test]
    async fn the_keys_are_unavailable_when_the_database_does_not_answer() {
        for is_admin in [true, false] {
            let response = list_kms_keys(State(without_database()), axum::Extension(caller(is_admin)))
                .await
                .into_response();
            assert_unavailable(response).await;
        }
    }
}
