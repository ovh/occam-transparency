//! Tenant management endpoints.
//!
//! ```text
//! POST   /tenants          - create a new tenant (provisions KMS keys)
//! GET    /tenants           - list all tenants (admin only)
//! GET    /tenants/:id       - get tenant details
//! DELETE /tenants/:id       - soft-delete a tenant
//! POST   /tenants/:id/restore - restore a tenant marked deleted (admin only)
//! ```

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use occam_shared::audit_client::AuditEntry;
use occam_shared::types::{AuditAction, KeyRef, KeyType};

use crate::middleware::auth::{AuditActor, AuthIdentity};
use crate::AppState;

/// One row of the tenant detail query, in `SELECT` order.
///
/// Named rather than written inline: seven positional columns give no clue
/// which `String` is the region and which is the KMS key reference.
type TenantDetailRow = (
    Uuid,
    String,
    String,
    String,
    String,
    String,
    chrono::DateTime<chrono::Utc>,
);

/// Build a 403 Forbidden response.
fn forbidden() -> axum::response::Response {
    (
        StatusCode::FORBIDDEN,
        Json(occam_shared::ErrorResponse {
                error_code: occam_shared::OccamErrorCode::InsufficientRole,
                message: "Forbidden".to_owned(),
                request_id: uuid::Uuid::new_v4(),
            }),
    )
        .into_response()
}

/// Request body for creating a new tenant (= physical machine).
#[derive(Debug, Deserialize)]
pub struct CreateTenantRequest {
    /// Tenant name - typically the hostname (e.g. "acme-prod").
    pub name: String,
    /// Home region for this tenant, an OKMS region name such as `eu-west-gra`.
    ///
    /// Optional, and absent means **this control plane's own region** - never
    /// a literal. It defaulted to `"GRA"` until 2026-09-23, so a tenant created
    /// without it got `T_gra_…` keys outside the naming convention. A value
    /// that is not a region name is refused: see `occam_shared::region`.
    #[serde(default)]
    pub region: Option<String>,
    /// Node ID / hostname. **Accepted and ignored since 2026-09-22.**
    ///
    /// It used to appear in the tenant's KMS key names, which was wrong on its
    /// own terms: a tenant's keys are not per-host, and a tenant CA signs for
    /// every node the tenant runs. Worse, the name it produced was never read
    /// back - nothing resolves a key through `tenants.pki_ca_key_ref` - so it
    /// named a key OKMS held and no code ever used.
    ///
    /// Kept in the request so an existing client does not break on an unknown
    /// field, and documented as inert rather than quietly dropped, because a
    /// field that silently stops mattering is how a caller ends up believing it
    /// still controls something.
    #[serde(default)]
    pub node_id: Option<String>,
}

/// Tenant response.
#[derive(Debug, Serialize)]
pub struct TenantResponse {
    /// Tenant UUID - pass this to agents via `--tenant-id`.
    pub id: Uuid,
    /// Tenant name.
    pub name: String,
    /// Home region.
    pub region: String,
    /// Tenant status.
    pub status: String,
    /// KMS key references provisioned for this tenant.
    pub kms_keys: KmsKeys,
    /// Creation timestamp.
    pub created_at: String,
}

/// KMS key references for a tenant.
#[derive(Debug, Serialize)]
pub struct KmsKeys {
    /// PKI CA key reference (signs agent certificates).
    pub pki_ca: String,
    /// Encryption key reference (encrypts tenant data at rest).
    pub encryption: String,
    /// HMAC key reference (audit log integrity).
    pub audit_hmac: String,
}

/// The query of `GET /tenants`.
#[derive(Debug, Default, Deserialize)]
pub struct TenantListParams {
    /// List the tenants marked deleted too (administrator only; ignored for
    /// anyone else, whose listing is its own tenant). ADMIN-CLEAN,
    /// 2026-10-23.
    #[serde(default)]
    pub include_deleted: bool,
}

/// Register tenant routes.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/tenants", post(create_tenant).get(list_tenants))
        .route("/tenants/{id}", get(get_tenant).delete(delete_tenant))
        .route("/tenants/{id}/provision-keys", post(provision_tenant_keys))
        .route("/tenants/{id}/restore", post(restore_tenant))
        .route("/region/keys", get(region_keys))
}

/// `POST /tenants` - create a new tenant with KMS key provisioning.
// 101 lines against clippy's 100 - one over. Creating a tenant provisions
// two KMS keys and a database row that must agree; the sequence is short
// enough to read and has no seam worth cutting for a single line. Step 0,
// the audit entry written first (2026-09-28), is a helper call and adds six.
#[allow(clippy::too_many_lines)]
async fn create_tenant(
    State(state): State<AppState>,
    identity: axum::Extension<AuthIdentity>,
    Json(req): Json<CreateTenantRequest>,
) -> impl IntoResponse {
    if !identity.is_admin {
        return forbidden();
    }
    if req.name.is_empty() || req.name.len() > 128 {
        return (
            StatusCode::BAD_REQUEST,
            Json(occam_shared::ErrorResponse {
                error_code: occam_shared::OccamErrorCode::ValidationFailed,
                message: "name must be 1-128 characters".to_owned(),
                request_id: uuid::Uuid::new_v4(),
            }),
        )
            .into_response();
    }

    // The region names the tenant's four keys, so it is validated here, by the
    // same rule every service applies to OCCAM_REGION at startup, and never
    // defaulted to a literal.
    let region = match req.region.as_deref() {
        None => state.region.clone(),
        Some(r) => match occam_shared::region::validate(r) {
            Ok(r) => r,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(occam_shared::ErrorResponse {
                        error_code: occam_shared::OccamErrorCode::ValidationFailed,
                        message: e.to_string(),
                        request_id: uuid::Uuid::new_v4(),
                    }),
                )
                    .into_response();
            }
        },
    };

    let tenant_id = Uuid::new_v4();
    // ENC and HMAC use the region-free names, because those are the
    // names every consumer builds.
    //
    // `tenant_encryption_named` and `audit_hmac_named` were used here
    // and nowhere else: no code has ever looked a key up by those
    // names. policies.rs, secrets.rs and audit-svc all construct
    // `T_<tid8>_ENC` and `T_<tid8>_HMAC`. So every tenant created
    // through this API owned keys nobody could find, and the first
    // symptom was silent: audit-svc answered 500 on every entry,
    // enrollment-svc logged it as non-fatal, and audit_log stayed
    // empty while a real enclave enrolled. Measured 2026-09-15 -
    //
    //     Key not found in OKMS list, looked up as T_475aeb15_ENC
    //     created as                         T_GRA_occamsnp_475aeb15_ENC
    //
    // The HMAC key is not stored in the tenants table at all, so
    // audit-svc has no alternative to constructing it: the region-free
    // name is the only one that can work. The ENC name *is* stored,
    // which is how a name ends up both recorded and recomputed with
    // nothing forcing the two to agree.
    //
    // The PKI name was `pki_ca_named` - `T_<region>_<host8>_<tid8>_PKI` -
    // until 2026-09-22, and the comment that justified it said the name was
    // "resolved through `tenants.pki_ca_key_ref` rather than rebuilt, so it
    // works". That was false, and the false sentence is why it survived:
    // `pki_ca_key_ref` is only ever WRITTEN and DISPLAYED. Nothing resolves a
    // key through it. `PkiManager::create_ca` recomputes
    // `KeyRef::pki_ca(tenant, region)`, so the long name named a key OKMS
    // never held, while the key that does exist was absent from the inventory.
    //
    // Worse, the two creation paths disagreed with each other:
    // `enrollment-svc`'s `pg_stores.rs` already wrote the short form, so which
    // name a tenant carried depended on which service created it. Reported
    // from the UI, where `T_EU-WEST-GRA_testsnpy_6b416169_PKI` sat beside
    // `T_6b416169_ENC` - a host segment in a tenant CA's name, and a region in
    // upper case where the root has it in lower.
    //
    // A tenant CA is not per-host. There is no reason for a node id here, and
    // `pki_ca_named` is gone rather than left for the next caller to find.
    //
    // What this writes is still a PLACEHOLDER, and saying so is the honest part.
    // No CA exists yet at tenant creation, so the name can only be computed -
    // from `req.region`, while `PkiManager` will compute its own from
    // `OCCAM_REGION`. The two are different inputs and nothing makes them agree:
    // on 2026-09-22 this produced `T_EU-WEST-GRA_6b416169_PKI` beside a signing
    // key named `T_eu-west-gra_6b416169_PKI`.
    //
    // The convergent schema settled it at each deploy until 2026-12-11, by
    // READING `pki_certificates.key_ref` - written by the code that owns the
    // name - and copying it here; that repair went with it, every database
    // being at the target. What keeps the two equal since: the region is
    // lowercased below, `KeyRef::pki_ca` is the one spelling, and a rotation
    // writes the column itself (enrollment-svc's `ROTATION_TENANT_KEY`).
    // La region en minuscules des l'entree. `KeyRef::region` normalise deja les
    // noms de cle, mais laisser la colonne porter `EU-WEST-GRA` garderait deux
    // orthographes d'un meme identifiant dans la base - et c'est de la que sont
    // venus les quatre defauts du 2026-09-22, pas du formatage des noms.
    let pki_ref = KeyRef::pki_ca(tenant_id, &region);
    // Les quatre cles d'un tenant portent desormais sa region. Un tenant cree
    // a partir d'aujourd'hui n'a donc aucune cle sous l'ancienne forme, et une
    // installation neuve n'en produit aucune - ce qui est le seul moyen d'en
    // finir avec `T_<tid8>_ENC` sans re-chiffrer des milliers de lignes.
    let enc_ref = KeyRef::tenant_encryption_in(tenant_id, &region);
    let hmac_ref = KeyRef::audit_hmac_in(tenant_id, &region);
    let wlmac_ref = KeyRef::whitelist_hmac_in(tenant_id, &region);

    // 0. The entry, before anything exists (2026-09-28: an audit entry is
    // mandatory, and no tenant is created without its own).
    //
    // Filed under the SYSTEM tenant, not the new one, and that is forced:
    // `audit_log.tenant_id` references `tenants(id)`, and audit-svc seals an
    // entry under its tenant's own keys - neither the row nor the keys exist
    // until the steps below. It therefore names the new id, and says
    // "requested": a creation that then fails leaves this entry and no tenant.
    let actor = crate::middleware::auth::audit_actor(Some(&identity), identity.tenant_id);
    if require_creation_entry(&state, &actor, tenant_id, &req.name, &region, &pki_ref, &enc_ref)
        .await
        .is_err()
    {
        return crate::rest::audit_unavailable();
    }

    // 1. Insert tenant in DB.
    let result = sqlx::query(
        "INSERT INTO tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(tenant_id)
    .bind(&req.name)
    .bind(&region)
    .bind(enc_ref.as_str())
    .bind(pki_ref.as_str())
    .execute(&state.db)
    .await;

    if let Err(e) = result {
        return tenant_insert_refusal(&e, &req.name);
    }

    // 2. Provision KMS keys and register them in the DB.
    let keys = vec![
        (&pki_ref, KeyType::EcP256, "PKI CA"),
        (&enc_ref, KeyType::Aes256, "encryption"),
        (&hmac_ref, KeyType::HmacSha256, "audit HMAC"),
        // La cle de MAC des listes blanches, porte 1. Elle etait absente des
        // deux listes : `whitelist_integrity::load_or_create_key` la creait au
        // premier enrolement, ce qui marche et laisse un tenant neuf sans elle
        // jusque-la - donc absente de l'inventaire, donc invisible a une revue
        // de clefs faite le jour de la creation.
        (&wlmac_ref, KeyType::HmacSha256, "whitelist MAC"),
    ];

    // The keys that failed are named in the answer. Until 2026-09-27 the
    // answer was 201 "active" with every key listed, whether OKMS had created
    // them or not: every seal for the tenant then failed, its audit trail
    // included, while the caller had been told the tenant was ready.
    let mut keys_failed: Vec<String> = Vec::new();
    for (key_ref, key_type, desc) in &keys {
        if let Err(e) = state.kms.create_key(key_ref, *key_type).await {
            keys_failed.push(key_ref.as_str().to_owned());
            tracing::error!(
                tenant_id = %tenant_id,
                key_ref = %key_ref,
                error = %e,
                "Failed to provision {desc} key - tenant created but KMS incomplete"
            );
            // Don't fail the whole request - tenant is in DB, keys can be retried.
        } else {
            tracing::info!(tenant_id = %tenant_id, key_ref = %key_ref, "Provisioned {desc} key");
        }
        // Register reference in DB regardless of creation outcome (idempotent).
        let okms_id = state.kms.get_key_id(key_ref).await.ok().flatten();
        let okms_type = match key_type {
            KeyType::EcP256 => "EC",
            KeyType::Aes256 | KeyType::HmacSha256 => "oct",
        };
        crate::rest::kms::log_registry_write(
            sqlx::query(
                "INSERT INTO kms_keys (name, okms_id, okms_type, scope, tenant_id, region) \
                 VALUES ($1, $2, $3, 'tenant', $4, $5) \
                 ON CONFLICT (name) DO UPDATE \
                   SET okms_id   = COALESCE(EXCLUDED.okms_id, kms_keys.okms_id), \
                       tenant_id = EXCLUDED.tenant_id, \
                       status    = 'active'",
            )
            .bind(key_ref.as_str())
            .bind(&okms_id)
            .bind(okms_type)
            .bind(tenant_id)
            .bind(&region)
            .execute(&state.db)
            .await,
            key_ref.as_str(),
        );
    }

    tracing::info!(tenant_id = %tenant_id, name = %req.name, "Tenant created");

    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "id": tenant_id,
            "name": req.name,
            "region": region,
            "status": "active",
            "kms_keys": {
                "pki_ca": pki_ref.as_str(),
                "encryption": enc_ref.as_str(),
                "audit_hmac": hmac_ref.as_str(),
            },
            "keys_complete": keys_failed.is_empty(),
            "keys_failed": keys_failed,
            "message": creation_message(tenant_id, &keys_failed),
        })),
    )
        .into_response()
}

/// Store the `tenant.created` entry under the system tenant, before the
/// tenant exists - see step 0 of [`create_tenant`] for why it cannot be filed
/// under the new tenant. On `Err` the caller answers `OCCAM_ERR_016` and
/// creates nothing.
async fn require_creation_entry(
    state: &AppState,
    actor: &AuditActor,
    tenant_id: Uuid,
    name: &str,
    region: &str,
    pki_ref: &KeyRef,
    enc_ref: &KeyRef,
) -> Result<(), occam_shared::audit_client::AuditUnavailable> {
    state
        .audit_client
        .require(AuditEntry {
            tenant_id: state.system_tenant_id,
            actor: actor.kind.clone(),
            actor_id: actor.id.clone(),
            action: AuditAction::TenantCreated,
            enclave_id: None,
            details_plaintext: format!(
                "Tenant creation requested: id={tenant_id} name={name} region={region} \
                 pki_key={pki_ref} enc_key={enc_ref}"
            )
            .into_bytes(),
        })
        .await
}

/// What the creation answer tells the caller to do next.
fn creation_message(tenant_id: Uuid, keys_failed: &[String]) -> String {
    if keys_failed.is_empty() {
        format!("Tenant created. Use --tenant-id {tenant_id} when enrolling agents.")
    } else {
        format!(
            "Tenant created, but {} of its OKMS keys could not be created ({}). Nothing can be \
             sealed for it until POST /api/v1/tenants/{tenant_id}/provision-keys succeeds.",
            keys_failed.len(),
            keys_failed.join(", ")
        )
    }
}

/// The row of `GET /tenants`, in `SELECT` order.
pub type TenantListRow = (
    Uuid,
    String,
    String,
    String,
    String,
    String,
    chrono::DateTime<chrono::Utc>,
    Option<chrono::DateTime<chrono::Utc>>,
    Option<String>,
);

/// What `GET /tenants` reads for an identity: the one query, which
/// `rest::api_clients`' proof runs too for a client it just made (the
/// tenants that client's token would list).
pub fn list_query(
    identity: &AuthIdentity,
    include_deleted: bool,
) -> sqlx::query::QueryAs<'static, sqlx::Postgres, TenantListRow, sqlx::postgres::PgArguments> {
    if identity.is_admin {
        // `?include_deleted=true` (ADMIN-CLEAN, 2026-10-23): the tenants
        // marked deleted too, for the dashboard's "Show deleted" and its
        // Restore. An administrator's only: a tenant's own listing is its row.
        sqlx::query_as(
            "SELECT id, name, home_region, status, encryption_key_ref, pki_ca_key_ref, created_at, \
             deleted_at, purge_mode FROM tenants WHERE ($1 OR status != 'deleted') AND name != '__system__' \
             ORDER BY created_at DESC",
        )
        .bind(include_deleted)
    } else {
        sqlx::query_as(
            "SELECT id, name, home_region, status, encryption_key_ref, pki_ca_key_ref, created_at, \
             deleted_at, purge_mode FROM tenants WHERE status != 'deleted' AND id = $1 ORDER BY created_at DESC",
        )
        .bind(identity.tenant_id)
    }
}

/// `GET /tenants` - list all tenants (admin) or just the caller's tenant.
async fn list_tenants(
    State(state): State<AppState>,
    identity: axum::Extension<AuthIdentity>,
    axum::extract::Query(params): axum::extract::Query<TenantListParams>,
) -> impl IntoResponse {
    // The two key-reference columns are read here, and not only by the detail
    // handler, because the dashboard's tenant list renders them. It reads
    // `tenant.kms_keys.pki_ca` off these rows; this projection had no such
    // field, so every tenant showed a dash where its OKMS references belong.
    // Same shape of client/server disagreement as the `{tenants: …}` against
    // `{data: …}` one found the same week. References, never key material.
    // (The row is `TenantListRow`, the query `list_query`.)
    //
    // `__system__` is excluded here, and it is not a customer tenant.
    //
    // It exists because `audit_log.tenant_id` is NOT NULL with a foreign key
    // to `tenants(id)`, so a system-level audit entry - the air-gap toggle, a
    // KMS key operation, a collateral endpoint change - needs a tenant row to
    // point at. `middleware/auth.rs` also scopes an admin token carrying no
    // `tenant_id` claim to it. Deleting the row would fail every one of those
    // writes on a constraint violation, so it stays.
    //
    // What it must not do is appear as something an operator could pick: it
    // owns no enclave, no policy and no key, and choosing it is never right.
    // The dashboard already knew that and filtered it in exactly ONE place,
    // `PolicyEditor.tsx` - so it was hidden from the policy form and visible
    // in the tenant list and every other dropdown. A filter applied in one of
    // N places is the shape this repository has a standing rule against, and
    // the answer belongs on the server, where every client gets the same one.
    let read: Result<Vec<TenantListRow>, sqlx::Error> =
        list_query(&identity, params.include_deleted).fetch_all(&state.db).await;
    // A failed read is a 503, never `{"data": []}` (F-EMPTYLIST).
    let rows = match read {
        Ok(rows) => rows,
        Err(e) => return crate::rest::read_unavailable("tenants", &e),
    };

    let tenants: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|(id, name, region, status, enc_ref, pki_ref, created_at, deleted_at, purge_mode)| {
            // audit_hmac is derived from the tenant id rather than stored,
            // through the same `KeyRef` constructor the detail handler uses -
            // one rule, two callers, not two spellings of it.
            let hmac_ref = KeyRef::audit_hmac_in(id, &region);
            serde_json::json!({
                "id": id,
                "name": name,
                "region": region,
                "status": status,
                "kms_keys": {
                    "pki_ca": pki_ref,
                    "encryption": enc_ref,
                    "audit_hmac": hmac_ref.as_str(),
                },
                "created_at": created_at.to_rfc3339(),
                "deleted_at": deleted_at.map(|t| t.to_rfc3339()),
                // `archive` or `delete` once an administrator purged it
                // (lot TENANT-PURGE): never restored.
                "purge_mode": purge_mode,
            })
        })
        .collect();

    // The envelope is `data`, not `tenants`.
    //
    // Three things describe this response and two of them said `data`: the
    // client types it `PaginatedResponse<Tenant>` and reads `r.data`, and
    // `openapi.json` declares it through `paginated("Tenant", "TenantList")`.
    // Only the handler said `tenants`, so `r.data` was `undefined` at all
    // three call sites. In `PolicyEditor` the resulting TypeError is caught by
    // a `.catch(() => {})`, leaving the tenant select empty, `tenantId` empty,
    // the Create button permanently disabled and the page displaying "create a
    // tenant first" to operators who already had one: **no policy could be
    // created from the dashboard at all**, by anyone.
    //
    // The conformance suite compares paths, enums, defaults and example
    // hygiene - never a handler's serialised body - so nothing caught it.
    //
    // `total` is the row count and `offset`/`limit` are reported as the whole
    // set because this handler does not paginate. Stating them is not
    // decoration: a client that pages on them must see numbers that describe
    // what it actually received.
    //
    // Built through the shared `PaginatedResponse` rather than a `json!`
    // literal, so the field names are checked by the compiler instead of by
    // whoever reads them next. A literal is how the two spellings diverged.
    let total = i64::try_from(tenants.len()).unwrap_or(i64::MAX);
    (
        StatusCode::OK,
        Json(crate::rest::enclaves::PaginatedResponse {
            data: tenants,
            total,
            offset: 0,
            limit: total,
        }),
    )
        .into_response()
}

/// `GET /tenants/:id` - get tenant details.
async fn get_tenant(
    State(state): State<AppState>,
    identity: axum::Extension<AuthIdentity>,
    Path(tenant_id): Path<Uuid>,
) -> impl IntoResponse {
    if !identity.is_admin && identity.tenant_id != tenant_id {
        return forbidden();
    }
    let row: Option<TenantDetailRow> = match sqlx::query_as(
        "SELECT id, name, home_region, status, encryption_key_ref, pki_ca_key_ref, created_at \
             FROM tenants WHERE id = $1",
    )
    .bind(tenant_id)
    .fetch_optional(&state.db)
    .await
    {
        Ok(row) => row,
        // Never "not found" on a failed read (F-EMPTYLIST).
        Err(e) => return crate::rest::read_unavailable("tenant", &e),
    };

    match row {
        Some((id, name, region, status, enc_ref, pki_ref, created_at)) => {
            // Count enclaves for this tenant.
            let enclave_count: (i64,) = match sqlx::query_as(
                "SELECT COUNT(*) FROM enclaves WHERE tenant_id = $1 AND status != 'revoked'",
            )
            .bind(tenant_id)
            .fetch_one(&state.db)
            .await
            {
                Ok(count) => count,
                // Never a count of zero on a failed read (F-EMPTYLIST).
                Err(e) => return crate::rest::read_unavailable("tenant's enclaves", &e),
            };

            let hmac_ref = KeyRef::audit_hmac_in(tenant_id, &region);

            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "id": id,
                    "name": name,
                    "region": region,
                    "status": status,
                    "kms_keys": {
                        "pki_ca": pki_ref,
                        "encryption": enc_ref,
                        "audit_hmac": hmac_ref.as_str(),
                    },
                    "enclaves": enclave_count.0,
                    "created_at": created_at.to_rfc3339(),
                })),
            )
                .into_response()
        }
        None => (
            StatusCode::NOT_FOUND,
            Json(occam_shared::ErrorResponse {
                error_code: occam_shared::OccamErrorCode::ResourceNotFound,
                message: "Tenant not found".to_owned(),
                request_id: uuid::Uuid::new_v4(),
            }),
        )
            .into_response(),
    }
}

/// Revoke every enclave of a tenant that is not revoked yet. Answers how many
/// were revoked and how many could not be, or `None` when the enclaves could
/// not even be listed.
pub async fn revoke_tenant_enclaves(
    state: &AppState,
    tenant_id: Uuid,
    actor: &AuditActor,
) -> Option<(u64, u64)> {
    let ids: Vec<Uuid> = match sqlx::query_scalar(
        "SELECT id FROM enclaves WHERE tenant_id = $1 AND status != 'revoked'",
    )
    .bind(tenant_id)
    .fetch_all(&state.db)
    .await
    {
        Ok(ids) => ids,
        Err(e) => {
            tracing::error!(%tenant_id, error = %e, "delete tenant: could not list its enclaves; none revoked");
            return None;
        }
    };
    let (mut revoked, mut failed) = (0_u64, 0_u64);
    for id in ids {
        match crate::rest::enclaves::revoke(
            state,
            id,
            Some(tenant_id),
            occam_shared::types::RevocationReason::AdminRevoked,
            actor,
        )
        .await
        {
            Ok(Some(_)) => revoked += 1,
            Ok(None) => {}
            Err(e) => {
                failed += 1;
                tracing::error!(%tenant_id, enclave_id = %id, error = %e, "delete tenant: an enclave could not be revoked");
            }
        }
    }
    Some((revoked, failed))
}

/// The enrolment credentials a deletion revokes: the tenant's, not revoked.
const LIVE_CREDENTIALS_SQL: &str =
    "SELECT id FROM enrolment_credentials WHERE tenant_id = $1 AND revoked_at IS NULL ORDER BY id";

/// Revoke every enrolment credential of a deleted tenant (Fable audit of
/// 2026-11-01): until then they stayed valid, and a restore brought back a
/// tenant whose old credentials still admitted new nodes. Each revocation
/// is the one the route makes (`enrolment_credentials::CREDENTIAL_REVOKE_UPDATE`,
/// its `enrolment_credential.revoked` entry first, under the tenant, as
/// `DELETE /enrolment-credentials/{id}` files it); a revocation is never
/// cleared, so a restore does not bring them back. Returns how many were
/// revoked and how many could not be, or `None` when they could not be
/// listed.
///
/// `keys_lost`: a purge whose tenant's OKMS keys are gone (the job's
/// `acknowledge_keys_lost`) files each entry under the system tenant, the
/// tenant named in its details, as every other step of such a purge does
/// (`tenant_purge::tenant_entry`): audit-svc cannot write under a tenant
/// whose keys are gone, and the mandatory entry refused every revocation
/// (seen in production on 2026-12-11, 25 credentials of one tenant).
pub async fn revoke_tenant_credentials(
    state: &AppState,
    tenant_id: Uuid,
    actor: &AuditActor,
    keys_lost: bool,
) -> Option<(u64, u64)> {
    let ids: Vec<Uuid> = match sqlx::query_scalar(LIVE_CREDENTIALS_SQL).bind(tenant_id).fetch_all(&state.db).await {
        Ok(ids) => ids,
        Err(e) => {
            tracing::error!(%tenant_id, error = %e, "delete tenant: could not list its enrolment credentials; none revoked");
            return None;
        }
    };
    let (mut revoked, mut failed) = (0_u64, 0_u64);
    for id in ids {
        let entry = AuditEntry {
            tenant_id: if keys_lost { occam_shared::types::SYSTEM_TENANT_ID } else { tenant_id },
            actor: actor.kind.clone(),
            actor_id: actor.id.clone(),
            action: AuditAction::EnrolmentCredentialRevoked,
            enclave_id: None,
            details_plaintext: if keys_lost {
                format!("id={id} revoke_enclaves=false tenant_deleted=true tenant={tenant_id} keys_lost=true").into_bytes()
            } else {
                format!("id={id} revoke_enclaves=false tenant_deleted=true").into_bytes()
            },
        };
        if state.audit_client.require(entry).await.is_err() {
            failed += 1;
            tracing::error!(%tenant_id, credential_id = %id, "delete tenant: no audit entry, the credential is not revoked");
            continue;
        }
        match sqlx::query(crate::rest::enrolment_credentials::CREDENTIAL_REVOKE_UPDATE)
            .bind(id)
            .bind(&actor.id)
            .execute(&state.db)
            .await
        {
            Ok(_) => revoked += 1,
            Err(e) => {
                failed += 1;
                tracing::error!(%tenant_id, credential_id = %id, error = %e, "delete tenant: a credential could not be revoked");
            }
        }
    }
    Some((revoked, failed))
}

/// `DELETE /tenants/:id` - soft-delete a tenant (admin only).
async fn delete_tenant(
    State(state): State<AppState>,
    identity: axum::Extension<AuthIdentity>,
    Path(tenant_id): Path<Uuid>,
) -> impl IntoResponse {
    if !identity.is_admin {
        return forbidden();
    }
    // The entry before the UPDATE, and no deletion without it (2026-09-28: an
    // audit entry is mandatory).
    //
    // Filed under the system tenant, where an administrator's actions go
    // (`auth.rs`), and no longer under the tenant being deleted: written
    // first, under that tenant, it would need the tenant to exist and hold
    // its keys - so a tenant whose keys were never created could not be
    // deleted at all, and an unknown id would answer 503 instead of 404. It
    // names the tenant and says "requested"; a 404 can follow it.
    if state
        .audit_client
        .require(AuditEntry {
            tenant_id: state.system_tenant_id,
            actor: identity.audit_actor_type(),
            actor_id: identity.actor.audit_id(),
            action: AuditAction::TenantDeleted,
            enclave_id: None,
            details_plaintext: format!("Tenant soft-delete requested: id={tenant_id}").into_bytes(),
        })
        .await
        .is_err()
    {
        return crate::rest::audit_unavailable();
    }
    let result = sqlx::query(
        "UPDATE tenants SET status = 'deleted', deleted_at = NOW() WHERE id = $1 AND status = 'active'",
    )
    .bind(tenant_id)
    .execute(&state.db)
    .await;

    match result {
        Ok(r) if r.rows_affected() > 0 => {
            tracing::info!(tenant_id = %tenant_id, "Tenant soft-deleted");
            // Its enclaves are revoked through the one revocation function:
            // results blacklisted, the event pushed, each audited. Until
            // 2026-09-27 they went on attesting and releasing the tenant's
            // secrets after the tenant was deleted.
            let actor = crate::middleware::auth::audit_actor(Some(&identity), identity.tenant_id);
            let outcome = revoke_tenant_enclaves(&state, tenant_id, &actor).await;
            let credentials = revoke_tenant_credentials(&state, tenant_id, &actor, false).await;
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "status": "deleted",
                    // null when the enclaves could not be listed: nothing
                    // was revoked and the operator has to look.
                    "enclaves_revoked": outcome.map(|(r, _)| r),
                    "enclaves_not_revoked": outcome.map(|(_, f)| f),
                    // The same for its enrolment credentials (2026-11-01).
                    "enrolment_credentials_revoked": credentials.map(|(r, _)| r),
                    "enrolment_credentials_not_revoked": credentials.map(|(_, f)| f),
                })),
            )
                .into_response()
        }
        Ok(_) => (
            StatusCode::NOT_FOUND,
            Json(occam_shared::ErrorResponse {
                error_code: occam_shared::OccamErrorCode::ResourceNotFound,
                message: "Tenant not found or already deleted".to_owned(),
                request_id: uuid::Uuid::new_v4(),
            }),
        )
            .into_response(),
        Err(e) => {
            tracing::error!(error = %e, "Failed to delete tenant");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(occam_shared::ErrorResponse {
                error_code: occam_shared::OccamErrorCode::KmsUnavailable,
                message: "Failed to delete tenant".to_owned(),
                request_id: uuid::Uuid::new_v4(),
            }),
            )
                .into_response()
        }
    }
}

/// What a restore does not put back, said in every answer of `POST
/// /tenants/{id}/restore` (ADMIN-CLEAN, the user's decision of 2026-10-23).
///
/// A soft-delete changes the tenant row and revokes its enclaves; a purge
/// (`tools/clean-zombies.py --purge-tenant`) also deletes its secrets,
/// retires its policies, withdraws its measurements and deletes its OAuth
/// client and dashboard users. The restore changes the row back and nothing
/// else: none of those come back with it.
pub const RESTORE_NOT_RESTORED: &str = "The tenant is active again, under its own OKMS keys. \
     Nothing a deletion or a purge removed comes back: its enclaves stay revoked (its nodes \
     enrol again, with a new enrolment credential: the deletion revoked every one it held), and \
     the secrets, policies (retired for good), measurements and OAuth \
     client a purge deleted are not restored. Recreate the client with \
     tools/onboard-customer.py --tenant <name>, which finds the tenant by its name.";

/// The answer to a tenant `INSERT` that failed (2026-11-13).
///
/// A name already taken, by a live or a deleted tenant (`tenants.name` is
/// `UNIQUE` and a deleted tenant keeps its row), is a `409` that says so:
/// the id and the key references are drawn fresh, so the name is the one
/// unique value a request can collide on. Anything else is a database that
/// did not answer, a `503`. Until that day both were a `500` labelled
/// `OCCAM_ERR_012` (KMS unavailable), "Failed to create tenant", which
/// `tools/observe-refusals.py` met recreating a tenant purged on 2026-10-14.
fn tenant_insert_refusal(e: &sqlx::Error, name: &str) -> axum::response::Response {
    if crate::rest::policies::is_unique_violation(e) {
        tracing::warn!(name, "tenant creation refused: the name is taken");
        return crate::rest::error_response(
            StatusCode::CONFLICT,
            occam_shared::OccamErrorCode::ValidationFailed,
            &format!(
                "A tenant named {name:?} exists, possibly deleted (a deleted tenant keeps its name): \
                 choose another name, or restore it with POST /api/v1/tenants/{{id}}/restore"
            ),
        );
    }
    crate::rest::read_unavailable("tenants table (insert)", e)
}

/// Why a restore must not go on, or `None` (ADMIN-CLEAN): only a tenant
/// marked `deleted` is restored, and only while OKMS still holds every key
/// it was created with, so that what it sealed is still readable and its
/// audit trail still verifies. A tenant whose key was destroyed
/// (`clean-zombies.py --purge-okms-keys`, F-TENANTKEYS) is never put back
/// on new keys: that would be another tenant under the same name.
fn restore_refusal(status: &str, missing_keys: &[String]) -> Option<(StatusCode, String)> {
    if status != "deleted" {
        return Some((
            StatusCode::CONFLICT,
            format!("The tenant is {status}, not deleted: there is nothing to restore"),
        ));
    }
    if !missing_keys.is_empty() {
        return Some((
            StatusCode::CONFLICT,
            format!(
                "OKMS no longer holds {} of the tenant's keys ({}): what it sealed cannot be \
                 read again, so it is not restored. Create a new tenant instead",
                missing_keys.len(),
                missing_keys.join(", ")
            ),
        ));
    }
    None
}

/// Why a purged tenant is not restored (lot TENANT-PURGE): an archive or a
/// deletion is final, the trigger `trg_tenants_purge_is_final` holds it in
/// the database too.
fn purged_refusal(purge_mode: Option<&str>) -> Option<(StatusCode, String)> {
    let mode = purge_mode?;
    Some((
        StatusCode::CONFLICT,
        format!(
            "The tenant was purged (mode {mode}): its keys are destroyed and a purge is final, \
             so it is never restored. Create a new tenant instead"
        ),
    ))
}

/// One row of the restore's read: name, region, status, purge mode.
type RestoreRow = (String, String, String, Option<String>);

/// The tenant's keys OKMS does not hold, among the four `provision-keys`
/// names (the CA's at its latest epoch, the encryption, audit HMAC and
/// whitelist MAC keys of its region). `None` when OKMS or the database does
/// not answer: a restore then stops, never on a guess.
async fn missing_tenant_keys(state: &AppState, tenant_id: Uuid, region: &str) -> Option<Vec<String>> {
    let pki_ref = provisioned_ca_key_of(state, tenant_id, region).await?;
    let refs = [
        pki_ref,
        KeyRef::tenant_encryption_in(tenant_id, region),
        KeyRef::audit_hmac_in(tenant_id, region),
        KeyRef::whitelist_hmac_in(tenant_id, region),
    ];
    let mut missing = Vec::new();
    for key_ref in &refs {
        match state.kms.key_exists(key_ref).await {
            Ok(true) => {}
            Ok(false) => missing.push(key_ref.as_str().to_owned()),
            Err(e) => {
                tracing::error!(%tenant_id, key = key_ref.as_str(), error = %e, "restore: OKMS did not answer");
                return None;
            }
        }
    }
    Some(missing)
}

/// `POST /tenants/:id/restore` - put a tenant marked deleted back in
/// service (administrator only; ADMIN-CLEAN, 2026-10-23).
///
/// Until then the only way back was SQL (`UPDATE tenants SET
/// status='active', deleted_at=NULL`), unaudited. Refused 409 for a tenant
/// that is not `deleted` and for one whose OKMS keys are not all present
/// ([`restore_refusal`]); 503 when OKMS cannot be asked. The `tenant.restored`
/// entry, under the system tenant as the deletion's, is stored before the
/// row changes. The answer says what is not restored
/// ([`RESTORE_NOT_RESTORED`]).
async fn restore_tenant(
    State(state): State<AppState>,
    identity: axum::Extension<AuthIdentity>,
    Path(tenant_id): Path<Uuid>,
) -> impl IntoResponse {
    if !identity.is_admin {
        return forbidden();
    }
    let row: Result<Option<RestoreRow>, sqlx::Error> = sqlx::query_as(
        "SELECT name, home_region, status, purge_mode FROM tenants WHERE id = $1 AND name != '__system__'",
    )
    .bind(tenant_id)
    .fetch_optional(&state.db)
    .await;
    let (name, region, status, purge_mode) = match row {
        Ok(Some(r)) => r,
        Ok(None) => {
            return crate::rest::error_response(
                StatusCode::NOT_FOUND,
                occam_shared::OccamErrorCode::ResourceNotFound,
                "Tenant not found",
            )
        }
        Err(e) => return crate::rest::read_unavailable("tenant", &e),
    };
    // A purged tenant first (lot TENANT-PURGE): archived or deleted, it is
    // never restored, whatever its keys.
    if let Some((code, message)) = purged_refusal(purge_mode.as_deref()) {
        return crate::rest::error_response(code, occam_shared::OccamErrorCode::ValidationFailed, &message);
    }
    // The status first: a tenant that is not deleted costs no OKMS call.
    if let Some((code, message)) = restore_refusal(&status, &[]) {
        return crate::rest::error_response(code, occam_shared::OccamErrorCode::ValidationFailed, &message);
    }
    let Some(missing) = missing_tenant_keys(&state, tenant_id, &region).await else {
        return crate::rest::error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            occam_shared::OccamErrorCode::KmsUnavailable,
            "Whether the tenant's keys are still in OKMS could not be read: nothing was restored",
        );
    };
    if let Some((code, message)) = restore_refusal(&status, &missing) {
        return crate::rest::error_response(code, occam_shared::OccamErrorCode::ValidationFailed, &message);
    }
    if state
        .audit_client
        .require(AuditEntry {
            tenant_id: state.system_tenant_id,
            actor: identity.audit_actor_type(),
            actor_id: identity.actor.audit_id(),
            action: AuditAction::TenantRestored,
            enclave_id: None,
            details_plaintext: format!("Tenant restore requested: id={tenant_id} name={name}")
                .into_bytes(),
        })
        .await
        .is_err()
    {
        return crate::rest::audit_unavailable();
    }
    let done = sqlx::query(
        "UPDATE tenants SET status = 'active', deleted_at = NULL \
         WHERE id = $1 AND status = 'deleted' AND purge_mode IS NULL",
    )
    .bind(tenant_id)
    .execute(&state.db)
    .await;
    match done {
        Ok(r) if r.rows_affected() == 1 => {
            tracing::warn!(%tenant_id, %name, "tenant restored by an administrator");
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "id": tenant_id,
                    "name": name,
                    "status": "active",
                    "not_restored": RESTORE_NOT_RESTORED,
                })),
            )
                .into_response()
        }
        Ok(_) => crate::rest::error_response(
            StatusCode::CONFLICT,
            occam_shared::OccamErrorCode::ValidationFailed,
            "The tenant is no longer deleted: a concurrent request restored it",
        ),
        Err(e) => {
            tracing::error!(error = %e, %tenant_id, "restore: UPDATE failed");
            crate::rest::error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                occam_shared::OccamErrorCode::KmsUnavailable,
                "Failed to restore the tenant",
            )
        }
    }
}

#[cfg(test)]
mod restore_tests {
    use super::*;

    #[test]
    fn only_a_deleted_tenant_is_restored() {
        for status in ["active", "suspended", "pending_deletion"] {
            let (code, message) = restore_refusal(status, &[]).expect("refused");
            assert_eq!(code, StatusCode::CONFLICT);
            assert!(message.contains(status), "{message}");
        }
        assert!(restore_refusal("deleted", &[]).is_none());
    }

    #[test]
    fn a_purged_tenant_is_never_restored() {
        for mode in ["archive", "delete"] {
            let (code, message) = purged_refusal(Some(mode)).expect("refused");
            assert_eq!(code, StatusCode::CONFLICT);
            assert!(message.contains(mode) && message.contains("never restored"), "{message}");
        }
        assert!(purged_refusal(None).is_none());
    }

    #[test]
    fn a_tenant_whose_key_is_gone_is_not_restored() {
        let missing = vec!["T_eu-west-gra_0000abcd_ENC".to_owned()];
        let (code, message) = restore_refusal("deleted", &missing).expect("refused");
        assert_eq!(code, StatusCode::CONFLICT);
        assert!(message.contains("T_eu-west-gra_0000abcd_ENC"), "{message}");
        // A tenant that is not deleted is refused for that first, whatever
        // its keys.
        assert!(restore_refusal("active", &missing).expect("refused").1.contains("not deleted"));
    }

    #[test]
    fn the_answer_says_what_is_not_restored() {
        for needle in ["secrets", "policies", "measurements", "OAuth", "onboard-customer.py", "revoked", "enrolment credential"] {
            assert!(RESTORE_NOT_RESTORED.contains(needle), "{needle}");
        }
    }

    /// Fable audit of 2026-11-01 (F-EMPTYLIST): a tenant that cannot be read
    /// is a 503, never "not found".
    #[tokio::test]
    async fn a_tenant_unread_is_a_503_not_a_404() {
        use crate::rest::mrenclaves::test_state::{status_and_code, with_audit};
        let admin = axum::Extension(AuthIdentity {
            tenant_id: Uuid::nil(),
            actor: crate::middleware::auth::ActorKind::Human { subject: "op".to_owned(), client: false },
            is_admin: true,
        });
        let state = with_audit(occam_shared::audit_client::AuditClient::accept_all());
        let answer = get_tenant(State(state), admin, Path(Uuid::from_u128(7))).await.into_response();
        assert_eq!(status_and_code(answer).await, (StatusCode::SERVICE_UNAVAILABLE, "OCCAM_ERR_012".to_owned()));
    }

    /// Fable audit of 2026-11-01: a deletion revokes the tenant's enrolment
    /// credentials after its enclaves, each with its entry before its row,
    /// through the route's own UPDATE, and lists only the unrevoked ones of
    /// that tenant. Read in the source: the handler needs a database.
    #[test]
    fn a_deletion_revokes_the_tenants_enrolment_credentials() {
        let source = include_str!("tenants.rs").replace("\r\n", "\n");
        let delete = source
            .split("\nasync fn delete_tenant(")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("delete_tenant is in the file");
        let enclaves = delete.find("revoke_tenant_enclaves(&state, tenant_id, &actor)").expect("enclaves revoked");
        let credentials = delete.find("revoke_tenant_credentials(&state, tenant_id, &actor, false)").expect("credentials revoked");
        assert!(enclaves < credentials);
        let helper = source
            .split("\npub async fn revoke_tenant_credentials(")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("revoke_tenant_credentials is in the file");
        let entry = helper.find("action: AuditAction::EnrolmentCredentialRevoked,").expect("an entry");
        let require = helper.find("state.audit_client.require(entry)").expect("required");
        let update = helper.find("enrolment_credentials::CREDENTIAL_REVOKE_UPDATE").expect("the route's UPDATE");
        assert!(entry < require && require < update, "the entry, required, before the row");
        assert!(helper.contains("continue;"), "a credential without its entry revoked anyway");
        assert!(LIVE_CREDENTIALS_SQL.contains("tenant_id = $1 AND revoked_at IS NULL"));
    }

    /// The handler, read in its source: the keys asked before the entry,
    /// the entry before the row changes, and only a deleted row changed.
    #[test]
    fn the_restore_asks_the_keys_then_its_entry_then_changes_the_row() {
        let source = include_str!("tenants.rs").replace("\r\n", "\n");
        let body = source
            .split("\nasync fn restore_tenant(")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("restore_tenant is in the file");
        let at = |needle: &str| body.find(needle).unwrap_or_else(|| panic!("not in restore_tenant: {needle}"));
        let keys = at("missing_tenant_keys(&state, tenant_id, &region)");
        let entry = at("action: AuditAction::TenantRestored,");
        let update = at("WHERE id = $1 AND status = 'deleted' AND purge_mode IS NULL");
        assert!(keys < entry && entry < update, "keys, then the entry, then the row");
        assert!(at("purged_refusal(purge_mode.as_deref())") < keys, "a purged tenant refused before OKMS is asked");
        assert!(at("restore_refusal(&status, &missing)") < entry, "a missing key refuses before the entry");
    }

    fn tenant_user() -> axum::Extension<AuthIdentity> {
        axum::Extension(AuthIdentity {
            tenant_id: Uuid::from_u128(7),
            actor: crate::middleware::auth::ActorKind::Human { subject: "u".to_owned(), client: false },
            is_admin: false,
        })
    }

    /// A tenant's own user is refused before anything is read.
    #[tokio::test]
    async fn only_an_administrator_restores() {
        let state = crate::rest::mrenclaves::test_state::with_audit(
            occam_shared::audit_client::AuditClient::accept_all(),
        );
        let response = restore_tenant(State(state), tenant_user(), Path(Uuid::from_u128(7)))
            .await
            .into_response();
        assert_eq!(
            crate::rest::mrenclaves::test_state::status_and_code(response).await,
            (StatusCode::FORBIDDEN, "OCCAM_ERR_004".to_owned()),
        );
    }
}

/// Inscrit (ou rafraichit) une cle de tenant dans l'inventaire `kms_keys`.
///
/// Extraite de `provision_tenant_keys`, que l'ajout de la quatrieme cle a fait
/// passer a 101 lignes - une de trop pour `clippy::too_many_lines`. La limite a
/// bien choisi l'endroit : cette moitie-la parle a la base et pas au KMS, et se
/// lit seule sans avoir a suivre la boucle.
async fn register_key_in_inventory(
    state: &AppState,
    key_ref: &KeyRef,
    key_type: KeyType,
    tenant_id: Uuid,
    region: &str,
) {
    let okms_id = state.kms.get_key_id(key_ref).await.ok().flatten();
    let okms_type = match key_type {
        KeyType::EcP256 => "EC",
        KeyType::Aes256 | KeyType::HmacSha256 => "oct",
    };
    crate::rest::kms::log_registry_write(
        sqlx::query(
            "INSERT INTO kms_keys (name, okms_id, okms_type, scope, tenant_id, region) \
             VALUES ($1, $2, $3, 'tenant', $4, $5) \
             ON CONFLICT (name) DO UPDATE \
               SET okms_id   = COALESCE(EXCLUDED.okms_id, kms_keys.okms_id), \
                   tenant_id = EXCLUDED.tenant_id, \
                   status    = 'active'",
        )
        .bind(key_ref.as_str())
        .bind(&okms_id)
        .bind(okms_type)
        .bind(tenant_id)
        .bind(region)
        .execute(&state.db)
        .await,
        key_ref.as_str(),
    );
}

/// The epoch of the tenant's latest CA, retired ones included (2026-10-06):
/// the epoch `PkiManager::tenant_ca` signs at, and re-creates the CA at
/// after a root rotation. The region is compared in lower case, as
/// `KeyRef` spells it: `tenants.home_region` may carry it in upper case.
const LATEST_TENANT_CA_EPOCH: &str = "SELECT max(epoch) FROM pki_certificates \
     WHERE tenant_id = $1 AND kind = 'tenant_ca' AND lower(region) = lower($2)";

/// The tenant CA key `provision-keys` creates when it is missing and names
/// in `tenants.pki_ca_key_ref`: the key of the tenant's latest CA epoch
/// (`LATEST_TENANT_CA_EPOCH`), epoch 1's while it has no CA.
///
/// It was `KeyRef::pki_ca` -- epoch 1's -- until 2026-10-06. After a
/// rotation (`POST /pki/rotate`) that pointed the column back at the key
/// the rotation retired, until the next deploy's schema replay (the
/// convergent schema of then) put it back, and re-created that key in OKMS
/// if it had been deleted.
fn provisioned_ca_key(tenant_id: Uuid, region: &str, latest_epoch: Option<i32>) -> KeyRef {
    let epoch = latest_epoch.and_then(|e| u32::try_from(e).ok()).unwrap_or(1);
    KeyRef::pki_ca_at(tenant_id, region, epoch)
}

/// [`provisioned_ca_key`] with the epoch read from the database, `None`
/// (logged) when it does not answer: the repair then stops rather than
/// guess a name.
async fn provisioned_ca_key_of(state: &AppState, tenant_id: Uuid, region: &str) -> Option<KeyRef> {
    match sqlx::query_scalar::<_, Option<i32>>(LATEST_TENANT_CA_EPOCH)
        .bind(tenant_id)
        .bind(region)
        .fetch_one(&state.db)
        .await
    {
        Ok(latest) => Some(provisioned_ca_key(tenant_id, region, latest)),
        Err(e) => {
            tracing::error!(tenant_id = %tenant_id, error = %e, "provision-keys: the tenant's CA epoch could not be read; nothing provisioned");
            None
        }
    }
}

/// `POST /tenants/:id/provision-keys` - create missing KMS keys for an existing tenant.
///
/// Computes the canonical T_* key refs from the tenant record - the CA's at
/// the tenant's latest CA epoch ([`provisioned_ca_key`]) - creates them in
/// the KMS if they don't already exist, and updates the DB with the correct refs.
async fn provision_tenant_keys(
    State(state): State<AppState>,
    identity: axum::Extension<AuthIdentity>,
    Path(tenant_id): Path<Uuid>,
) -> impl IntoResponse {
    if !identity.is_admin && identity.tenant_id != tenant_id {
        return forbidden();
    }
    // Fetch tenant name to derive node_id for key naming.
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT name, home_region FROM tenants WHERE id = $1 AND status != 'deleted'",
    )
    .bind(tenant_id)
    .fetch_optional(&state.db)
    .await
    .unwrap_or(None);

    // `name` n'est plus lu : il servait a deriver un `node_id` pour le nom des
    // cles, et une cle de tenant n'a jamais eu de raison d'en porter un - voir
    // `create_tenant`. La colonne reste dans le SELECT parce que la retirer
    // changerait le tuple sans rien gagner.
    let Some((_name, region)) = row else {
        return (
            StatusCode::NOT_FOUND,
            Json(occam_shared::ErrorResponse {
                error_code: occam_shared::OccamErrorCode::ResourceNotFound,
                message: "Tenant not found".to_owned(),
                request_id: uuid::Uuid::new_v4(),
            }),
        )
            .into_response();
    };

    // Same spelling as create_tenant above, and for the same reason:
    // re-provisioning must produce the names the consumers build, or it
    // re-creates the problem it exists to repair. `node_id` is no longer
    // needed - see the comment there for why a tenant CA never wanted one.
    // The CA key is the latest epoch's since 2026-10-06 (`provisioned_ca_key`).
    let Some(pki_ref) = provisioned_ca_key_of(&state, tenant_id, &region).await else {
        return crate::rest::error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            occam_shared::OccamErrorCode::KmsUnavailable,
            "The tenant's keys could not be provisioned",
        );
    };
    // Les quatre cles d'un tenant portent desormais sa region. Un tenant cree
    // a partir d'aujourd'hui n'a donc aucune cle sous l'ancienne forme, et une
    // installation neuve n'en produit aucune - ce qui est le seul moyen d'en
    // finir avec `T_<tid8>_ENC` sans re-chiffrer des milliers de lignes.
    let enc_ref = KeyRef::tenant_encryption_in(tenant_id, &region);
    let hmac_ref = KeyRef::audit_hmac_in(tenant_id, &region);
    let wlmac_ref = KeyRef::whitelist_hmac_in(tenant_id, &region);

    // The entry before any key is created or any row written (2026-09-28: an
    // audit entry is mandatory).
    //
    // Filed under the SYSTEM tenant, not this one, and that is forced: this
    // route is the repair for a tenant whose keys failed at creation, and
    // audit-svc seals an entry under its tenant's own audit HMAC key. Filed
    // under a tenant that lacks it, the entry would be refused, and so would
    // the only request that can create the key. It names the tenant and the
    // four keys requested; each one's outcome is in the answer.
    if state
        .audit_client
        .require(AuditEntry {
            tenant_id: state.system_tenant_id,
            actor: identity.audit_actor_type(),
            actor_id: identity.actor.audit_id(),
            action: AuditAction::TenantKeysProvisioned,
            enclave_id: None,
            details_plaintext: format!(
                "keys requested for tenant={tenant_id}: {pki_ref} {enc_ref} {hmac_ref} {wlmac_ref}"
            )
            .into_bytes(),
        })
        .await
        .is_err()
    {
        return crate::rest::audit_unavailable();
    }

    let mut results = Vec::new();

    for (key_ref, key_type, desc) in &[
        (&pki_ref, KeyType::EcP256, "PKI CA"),
        (&enc_ref, KeyType::Aes256, "encryption"),
        (&hmac_ref, KeyType::HmacSha256, "audit HMAC"),
        (&wlmac_ref, KeyType::HmacSha256, "whitelist MAC"),
    ] {
        match state.kms.create_key(key_ref, *key_type).await {
            Ok(true) => {
                tracing::info!(tenant_id = %tenant_id, key_ref = %key_ref, "Provisioned {desc} key");
                results.push(serde_json::json!({"key": key_ref.as_str(), "status": "created"}));
            }
            Ok(false) => {
                tracing::info!(tenant_id = %tenant_id, key_ref = %key_ref, "Key already exists: {desc}");
                results
                    .push(serde_json::json!({"key": key_ref.as_str(), "status": "already_exists"}));
            }
            Err(e) => {
                tracing::error!(tenant_id = %tenant_id, key_ref = %key_ref, error = %e, "Failed to provision {desc} key");
                // SECURITY: the KMS error text stays in the log. A tenant learns that
                // this key failed, not what our client said about why.
                tracing::error!(key = key_ref.as_str(), error = %e, "key provisioning failed");
                results.push(serde_json::json!({"key": key_ref.as_str(), "status": "error"}));
            }
        }
        register_key_in_inventory(&state, key_ref, *key_type, tenant_id, &region).await;
    }

    // Update DB with canonical key refs. Logged when it fails (Q-KMSREG):
    // the keys exist either way, the answer below names them.
    if let Err(e) = sqlx::query(
        "UPDATE tenants SET encryption_key_ref = $1, pki_ca_key_ref = $2 WHERE id = $3",
    )
    .bind(enc_ref.as_str())
    .bind(pki_ref.as_str())
    .bind(tenant_id)
    .execute(&state.db)
    .await
    {
        tracing::error!(tenant_id = %tenant_id, error = %e, "could not record the tenant's canonical key references");
    }

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "tenant_id": tenant_id,
            "keys": results,
            "pki_ca": pki_ref.as_str(),
            "encryption": enc_ref.as_str(),
            "audit_hmac": hmac_ref.as_str(),
        })),
    )
        .into_response()
}

/// `GET /region/keys` - list regional KMS key refs and their purpose.
async fn region_keys(State(state): State<AppState>) -> impl IntoResponse {
    let region = &state.region;
    let keys = serde_json::json!({
        "region": region,
        "regional_keys": [
            {
                "ref": KeyRef::jwt_signing(region).as_str().to_string(),
                "key_type": "EC-P256",
                "purpose": "JWT signing - attestation result tokens (ES256)"
            },
            {
                "ref": KeyRef::pck_cache(region).as_str().to_string(),
                "key_type": "AES-256",
                "purpose": "PCK cache encryption - Intel DCAP provisioning cache"
            },
            {
                "ref": KeyRef::rim_cache(region).as_str().to_string(),
                "key_type": "AES-256",
                "purpose": "RIM cache encryption - Reference Integrity Manifests"
            }
        ]
    });
    (StatusCode::OK, Json(keys)).into_response()
}

#[cfg(test)]
mod creation_message_tests {
    use super::creation_message;
    use uuid::Uuid;

    #[test]
    fn a_tenant_whose_keys_failed_is_not_announced_ready() {
        let t = Uuid::from_u128(1);
        let m = creation_message(t, &["T_eu-west-gra_00000000_ENC".to_owned()]);
        assert!(m.contains("could not be created"), "{m}");
        assert!(m.contains("provision-keys"), "{m}");
        assert!(creation_message(t, &[]).starts_with("Tenant created. Use"));
    }
}

/// No tenant created and none deleted without its entry (2026-09-28).
///
/// The state is `mrenclaves::test_state`'s: a database that cannot be
/// reached, so a handler that went past the entry answers 500, never
/// `OCCAM_ERR_016`.
#[cfg(test)]
mod audit_refusal_tests {
    use super::*;
    use crate::middleware::auth::ActorKind;
    use crate::rest::mrenclaves::test_state;
    use occam_shared::audit_client::AuditClient;

    fn admin() -> axum::Extension<AuthIdentity> {
        axum::Extension(AuthIdentity {
            tenant_id: Uuid::nil(),
            actor: ActorKind::Human { subject: "admin".to_owned(), client: false },
            is_admin: true,
        })
    }

    async fn create(audit: AuditClient) -> (StatusCode, String) {
        let request = CreateTenantRequest {
            name: "audit-refusal".to_owned(),
            region: None,
            node_id: None,
        };
        let response = create_tenant(State(test_state::with_audit(audit)), admin(), Json(request))
            .await
            .into_response();
        test_state::status_and_code(response).await
    }

    /// Refused before the INSERT and before any OKMS key is created.
    #[tokio::test]
    async fn a_tenant_whose_entry_is_refused_is_not_created() {
        assert_eq!(
            create(AuditClient::refuse_all()).await,
            (StatusCode::SERVICE_UNAVAILABLE, "OCCAM_ERR_016".to_owned()),
        );
    }

    /// The control: with the entry stored, the INSERT is attempted and fails
    /// on the unreachable database, a 503 `OCCAM_ERR_012` since 2026-11-13
    /// (`tenant_insert_refusal`; a 500 until then), never the audit's 016.
    #[tokio::test]
    async fn with_the_entry_stored_the_creation_reaches_the_database() {
        assert_eq!(
            create(AuditClient::accept_all()).await,
            (StatusCode::SERVICE_UNAVAILABLE, "OCCAM_ERR_012".to_owned()),
            "the INSERT was attempted"
        );
    }

    /// Refused before the soft-delete, so no enclave is revoked either.
    #[tokio::test]
    async fn a_tenant_whose_deletion_entry_is_refused_is_not_deleted() {
        let response = delete_tenant(
            State(test_state::with_audit(AuditClient::refuse_all())),
            admin(),
            Path(Uuid::new_v4()),
        )
        .await
        .into_response();
        assert_eq!(
            test_state::status_and_code(response).await,
            (StatusCode::SERVICE_UNAVAILABLE, "OCCAM_ERR_016".to_owned()),
        );
    }
}

/// No audit entry of this API names its caller by a label (audit of
/// 2026-10-03, fixed 2026-10-05). Ten mandatory entries - tenant creation and
/// deletion, its keys, a measurement approved, a policy written, the
/// whitelist key, both signed sets, gate 2 required - carried the literal
/// `"dashboard"` for every caller, and `created_by` of every policy too: the
/// trail could not say who did anything. Each now names the caller's own
/// identity (`AuthIdentity`'s `sub`, or the enclave id of an agent).
///
/// Read over the sources of every handler module present on 2026-10-05 (a
/// module added later belongs in `SOURCES`), so that a handler writing a
/// literal is caught here and not by the next audit. The needles are built at
/// run time, so this file does not match itself.
///
/// A tripwire, not a proof: it scans for two literal shapes, `actor_id: "`
/// and `.bind("dashboard")`, in `rest/` only. `String::from("…")`, a
/// `const` label, or a handler outside `rest/` (`middleware/`, another
/// service) passes it.
///
/// The second test holds the actor **type** the same way: until 2026-10-05
/// every entry here recorded `actor: ActorType::Admin`, a tenant user's and a
/// tenant client's included, since `ActorType` had no variant for either.
/// The type now comes from the identity (`AuthIdentity::audit_actor_type`:
/// `admin`, `user`, `client` or `agent`), and no handler may write it as a
/// constant administrator.
#[cfg(test)]
mod actor_literal_tests {
    const SOURCES: &[(&str, &str)] = &[
        ("agent.rs", include_str!("agent.rs")),
        ("attest.rs", include_str!("attest.rs")),
        ("attestations.rs", include_str!("attestations.rs")),
        ("audit.rs", include_str!("audit.rs")),
        ("auth.rs", include_str!("auth.rs")),
        ("collateral_endpoints.rs", include_str!("collateral_endpoints.rs")),
        ("dashboard.rs", include_str!("dashboard.rs")),
        ("enclaves.rs", include_str!("enclaves.rs")),
        ("enrollment_proxy.rs", include_str!("enrollment_proxy.rs")),
        ("hardening.rs", include_str!("hardening.rs")),
        ("heartbeat.rs", include_str!("heartbeat.rs")),
        ("kms.rs", include_str!("kms.rs")),
        ("mod.rs", include_str!("mod.rs")),
        ("mrenclaves.rs", include_str!("mrenclaves.rs")),
        ("pki.rs", include_str!("pki.rs")),
        ("policies.rs", include_str!("policies.rs")),
        ("policy_signature.rs", include_str!("policy_signature.rs")),
        ("revocations.rs", include_str!("revocations.rs")),
        ("scope.rs", include_str!("scope.rs")),
        ("secrets.rs", include_str!("secrets.rs")),
        // 2026-10-06 (F-AUTOREV): the tenant's stale revocation setting.
        ("stale_revocation.rs", include_str!("stale_revocation.rs")),
        ("tenants.rs", include_str!("tenants.rs")),
        ("well_known.rs", include_str!("well_known.rs")),
        ("whitelist_signature.rs", include_str!("whitelist_signature.rs")),
        ("mrenclaves/tdx.rs", include_str!("mrenclaves/tdx.rs")),
    ];

    #[test]
    fn no_audit_entry_names_its_caller_by_a_literal() {
        let quote = '"';
        let literal_actor = format!("actor_id: {quote}");
        let literal_creator = format!(".bind({quote}dashboard{quote})");
        for (file, source) in SOURCES {
            for (n, line) in source.lines().enumerate() {
                let code = line.split("//").next().unwrap_or_default();
                assert!(
                    !code.contains(&literal_actor) && !code.contains(&literal_creator),
                    "rest/{file}:{}: an audit actor written as a literal: {}",
                    n + 1,
                    line.trim()
                );
            }
        }
    }

    /// No handler records a constant administrator as the actor type: it is
    /// read from the caller's identity, so a tenant user is `user` and a
    /// tenant client `client` (audit of 2026-10-03, low; fixed 2026-10-05).
    #[test]
    fn no_audit_entry_writes_its_actor_type_as_admin() {
        let constant_admin = ["actor: ", "ActorType", "::Admin"].concat();
        for (file, source) in SOURCES {
            for (n, line) in source.lines().enumerate() {
                let code = line.split("//").next().unwrap_or_default();
                assert!(
                    !code.contains(&constant_admin),
                    "rest/{file}:{}: an audit actor type written as a constant: {}",
                    n + 1,
                    line.trim()
                );
            }
        }
    }
}

/// The CA key `provision-keys` names (S-CAROT, 2026-10-06): the latest
/// epoch's, epoch 1's without a CA, whatever the case of the region.
#[cfg(test)]
mod provisioned_ca_key_tests {
    use super::{provisioned_ca_key, LATEST_TENANT_CA_EPOCH};
    use occam_shared::types::KeyRef;
    use uuid::Uuid;

    #[test]
    fn the_provisioned_ca_key_is_the_latest_epochs_and_the_first_without_one() {
        let t = Uuid::from_u128(0xa1b2_c3d4_e5f6_4a7b_8c9d_0e1f_2a3b_4c5d);
        let first = KeyRef::pki_ca(t, "eu-west-gra");
        assert_eq!(provisioned_ca_key(t, "eu-west-gra", None), first);
        assert_eq!(provisioned_ca_key(t, "eu-west-gra", Some(1)), first);
        assert_eq!(
            provisioned_ca_key(t, "eu-west-gra", Some(3)).as_str(),
            "T_eu-west-gra_a1b2c3d4_E3_PKI"
        );
        // `tenants.home_region` as an operator typed it names the key the
        // service's region names.
        assert_eq!(
            provisioned_ca_key(t, "EU-WEST-GRA", Some(3)),
            KeyRef::pki_ca_at(t, "eu-west-gra", 3)
        );
    }

    /// Every CA of the tenant counts, the retired ones too: the next
    /// creation never hands back a name a rotation retired.
    #[test]
    fn the_epoch_is_read_over_every_ca_of_the_tenant() {
        let sql = LATEST_TENANT_CA_EPOCH.split_whitespace().collect::<Vec<_>>().join(" ");
        assert_eq!(
            sql,
            "SELECT max(epoch) FROM pki_certificates WHERE tenant_id = $1 \
             AND kind = 'tenant_ca' AND lower(region) = lower($2)"
        );
    }
}

/// F-EMPTYLIST: a database that does not answer is a 503, not an empty list
/// of tenants, for an administrator and for a tenant alike.
#[cfg(test)]
mod read_failure_tests {
    use super::{list_tenants, TenantListParams};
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
    async fn the_tenants_are_unavailable_when_the_database_does_not_answer() {
        for is_admin in [true, false] {
            let response = list_tenants(
                State(without_database()),
                axum::Extension(caller(is_admin)),
                axum::extract::Query(TenantListParams::default()),
            )
                .await
                .into_response();
            assert_unavailable(response).await;
        }
    }
}

/// A tenant `INSERT` that failed (2026-11-13): a name taken is a `409`
/// saying so, anything else a `503`, never the `500` "KMS unavailable" it
/// was.
#[cfg(test)]
mod insert_refusal_tests {
    use super::tenant_insert_refusal;
    use crate::rest::collateral_endpoints::tests::assert_unavailable;
    use axum::http::StatusCode;
    use sqlx::postgres::PgPoolOptions;
    use uuid::Uuid;

    const SCHEMA: &str = occam_shared::schema_fixture::SCHEMA;

    #[tokio::test]
    async fn a_database_that_does_not_answer_is_a_503() {
        assert_unavailable(tenant_insert_refusal(&sqlx::Error::PoolTimedOut, "acme")).await;
    }

    /// The `UNIQUE` on `tenants.name`, a deleted tenant's row included,
    /// answered `409` naming the name and the restore route.
    #[tokio::test]
    #[ignore = "pg_integration: needs OCCAM_TEST_DATABASE_URL"]
    async fn pg_integration_a_taken_name_is_a_409() {
        let url = std::env::var("OCCAM_TEST_DATABASE_URL").expect("OCCAM_TEST_DATABASE_URL");
        let schema = format!("occam_tenant_insert_it_{}", Uuid::new_v4().simple());
        let admin = PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connects");
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}"))).execute(&admin).await.expect("a schema");
        admin.close().await;
        let pool = PgPoolOptions::new()
            .max_connections(2)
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
            sqlx::query(sqlx::AssertSqlSafe(&*stmt)).execute(&pool).await.expect("the schema");
        }
        let insert = |id: Uuid| {
            let s = id.simple().to_string();
            sqlx::query(concat!(
                "INSERT INTO tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref) ",
                "VALUES ($1, 'taken', 'eu-west-gra', $2, $3)"
            ))
            .bind(id)
            .bind(format!("T_{s}_ENC"))
            .bind(format!("T_{s}_CA_PKI"))
        };
        let first = Uuid::new_v4();
        insert(first).execute(&pool).await.expect("the first tenant");
        sqlx::query("UPDATE tenants SET status = 'deleted', deleted_at = NOW() WHERE id = $1")
            .bind(first)
            .execute(&pool)
            .await
            .expect("deleted");
        let e = insert(Uuid::new_v4()).execute(&pool).await.expect_err("the name is taken");
        let response = tenant_insert_refusal(&e, "taken");
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 16).await.expect("a body");
        let body: occam_shared::ErrorResponse = serde_json::from_slice(&bytes).expect("the error shape");
        assert_eq!(body.error_code, occam_shared::OccamErrorCode::ValidationFailed);
        assert!(body.message.contains("\"taken\"") && body.message.contains("/restore"), "{}", body.message);
    }
}
