//! An administrator's purge of a tenant (lot TENANT-PURGE, the user's
//! request of 2026-11-02).
//!
//! ```text
//! GET  /tenants/:id/inventory - what the tenant holds, by kind (the modal)
//! POST /tenants/:id/purge     - start (or resume) a purge job
//! GET  /tenants/:id/purge     - the newest purge job of the tenant
//! ```
//!
//! # The three ways a tenant goes
//!
//! - **Disable** (restorable): `DELETE /tenants/{id}`, unchanged, undone by
//!   `POST /tenants/{id}/restore`.
//! - **Archive** (`mode: "archive"`, irreversible, history kept): the tenant
//!   is soft-deleted, its enclaves revoked (`occam_shared::enclave_revocation`,
//!   through `rest::enclaves::revoke`), its agent certificates and enrolment
//!   credentials revoked, its secrets deleted, its policies retired
//!   (`policy_retirement`), its measurements withdrawn, its audit trail
//!   archived under the system tenant's key by audit-svc, its OKMS keys
//!   destroyed and their registry rows removed, its dashboard users and its
//!   OAuth clients' service accounts deleted from Keycloak (the clients
//!   themselves, which then get no token, by the next deploy: the purge
//!   client may touch the members of `occam-customer-users` only,
//!   `crate::keycloak_purge`). Its rows stay, `purge_mode` `archive`.
//! - **Delete** (`mode: "delete"`): everything of Archive, then its rows
//!   deleted by the database function `tenant_purge_rows` (SECURITY DEFINER:
//!   `occam` gains no DELETE on any append-only table), but its audit log,
//!   which stays readable; its row stays too (the audit log references it),
//!   renamed `__purged__<id>` so that the name is free, `purge_mode`
//!   `delete`. Since S-PURGEGUARD (2026-11-07) the function runs only for
//!   the database role `occam_purge` ([`PURGE_DB_ROLE`]), whose password
//!   only the api-gw pods hold (`OCCAM_PURGE_DB_PASSWORD`, the Secret
//!   `occam-db-purge`): the guard's four facts are all `occam`'s to write,
//!   so they could not be what keeps another service out. A replica without
//!   the credential leaves the step for a pod, as the Keycloak step does.
//!   It never deletes what proves a revocation or holds a floor
//!   (`revocation_list`, revoked `agent_certificates`, `node_revocations`,
//!   the two epoch floors) nor the release receipts, and records each run
//!   in `tenant_row_purges`.
//!
//! # Measurements and policies of a signing tenant
//!
//! A tenant that signs its whitelist or its policy set cannot have either
//! rewritten by the operator: the service has no key of its. The purge
//! withdraws every measurement and retires every policy anyway, the
//! documented narrowing (`forced_by_operator:true` in each entry, as
//! `DELETE /enclaves/mrenclaves/{hex}` and `POST /policies/{id}/retire` write
//! for an administrator): the stored sets then match no signature, so every
//! enrolment and attestation of the tenant is refused, which is what a
//! purge wants. Nothing is widened.
//!
//! # The job
//!
//! One row of `tenant_purge_jobs`, run by [`run_forever`] on every api-gw
//! replica, a step at a time ([`Step`]). Each step is idempotent (it acts
//! on what is left), stores its audit entry first and acts only with it, and
//! records what it did in `steps`; the job's `step` is the next one. A
//! worker claims a job by its lease (`lease_until`, `FOR UPDATE SKIP
//! LOCKED`), so a crash or a restart resumes it. A step that fails is tried
//! again a minute later, up to [`MAX_ATTEMPTS`] times, then the job is
//! `failed`; `POST /purge` again resumes it. The Keycloak step needs the
//! purge credential, which only the api-gw pods hold: a replica without it
//! never claims a job that stands at that step ([`steps_not_here`], the
//! same for the rows' deletion), so a pod claims it at its next poll.
//!
//! Until 2026-12-06 every replica claimed every job, and one without the
//! credential left the step for a minute ([`StepError::Wait`], which stays
//! for a credential gone between the claim and the step). The first purge
//! run against the deployed service, that day, stood at the Keycloak step
//! for as long as it was watched: a guest that left the job polls every
//! five seconds counted from the moment it left it, so one of its polls
//! falls just after the minute's lease ends, ahead of the one pod that
//! could run the step.
//!
//! # Refused
//!
//! [`purge_refusal`], the one rule: the system tenant, a tenant
//! `OCCAM_PROTECTED_TENANT_IDS` names (the deployment's own,
//! `OCCAM_AUTOMATION_TENANT_ID`, set by the deploy), the public demo's tenant
//! (the constant and `OCCAM_DEMO_TENANT_ID`), a confirmation that is not the
//! tenant's name, a tenant purged already in that mode or deleted, another
//! running job, and a tenant with an enclave not revoked that attested in
//! the last [`RECENT_WINDOW_SECS`] (an hour) unless `force_recent`.

use std::collections::BTreeMap;
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use occam_shared::audit_client::AuditEntry;
use occam_shared::types::{ActorType, AuditAction, KeyRef, SYSTEM_TENANT_ID};
use occam_shared::OccamErrorCode;

use crate::middleware::auth::{AuditActor, AuthIdentity};
use crate::rest::error_response;
use crate::AppState;

/// An enclave that attested within this many seconds counts as in use: its
/// tenant is purged only with `force_recent`.
pub const RECENT_WINDOW_SECS: i64 = 3600;

/// The public demo's tenant (`occam-aisummit-demo`), never purged: the
/// constant `tools/clean-zombies.py` keeps too.
pub const DEMO_TENANT_ID: Uuid = Uuid::from_u128(0xd1df_a88f_6807_4c43_a136_3d1a_0b72_1078);

/// A failing step is tried this many times before the job is `failed`.
pub const MAX_ATTEMPTS: i32 = 20;

/// How long a worker holds a job between two of its steps.
const LEASE_SECS: i64 = 120;

/// How long a job waits after a failed step.
const RETRY_SECS: i64 = 60;

/// How long a replica keeps a job it reached a step of that it cannot run:
/// not at all. It claimed the job at an earlier step and ran up to this one;
/// it will not claim it here again ([`steps_not_here`]), so the lease ends
/// at once and a replica that can run the step claims it at its next poll.
/// With the minute this was until 2026-12-06, the second purge run against
/// the deployed service waited 65 s at the Keycloak step, a guest having
/// run the nine steps before it.
const HANDOVER_SECS: i64 = 0;

/// How many items of a kind the inventory names (all are counted).
pub const INVENTORY_ITEMS: i64 = 50;

/// The purge's two modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PurgeMode {
    /// Everything revoked, deleted, retired or destroyed; the rows kept.
    Archive,
    /// Archive, then the rows deleted but the audit log.
    Delete,
}

impl PurgeMode {
    /// The stored spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Archive => "archive",
            Self::Delete => "delete",
        }
    }

    /// The mode a stored spelling names.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "archive" => Some(Self::Archive),
            "delete" => Some(Self::Delete),
            _ => None,
        }
    }
}

/// The steps of a purge, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// `status = 'deleted'`: nothing of the tenant authenticates any more.
    SoftDelete,
    /// Every enclave revoked, through `rest::enclaves::revoke`.
    RevokeEnclaves,
    /// Every agent certificate revoked.
    RevokeCertificates,
    /// Every enrolment credential revoked.
    RevokeCredentials,
    /// Every stored secret deleted.
    DeleteSecrets,
    /// Every policy retired.
    RetirePolicies,
    /// Every measurement withdrawn from the whitelist.
    WithdrawMeasurements,
    /// The audit trail archived under the system tenant's key (audit-svc).
    ArchiveAudit,
    /// The tenant's OKMS keys destroyed and their registry rows removed.
    DestroyKeys,
    /// Its dashboard users and its OAuth clients' service accounts deleted
    /// from Keycloak.
    DeleteIdentities,
    /// Its rows deleted, but the audit log (mode `delete` only).
    DeleteRows,
    /// The row marked purged, and the final entry.
    Finish,
}

/// Every step, in order.
pub const STEPS: [Step; 12] = [
    Step::SoftDelete,
    Step::RevokeEnclaves,
    Step::RevokeCertificates,
    Step::RevokeCredentials,
    Step::DeleteSecrets,
    Step::RetirePolicies,
    Step::WithdrawMeasurements,
    Step::ArchiveAudit,
    Step::DestroyKeys,
    Step::DeleteIdentities,
    Step::DeleteRows,
    Step::Finish,
];

impl Step {
    /// The stored spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SoftDelete => "soft_delete",
            Self::RevokeEnclaves => "revoke_enclaves",
            Self::RevokeCertificates => "revoke_certificates",
            Self::RevokeCredentials => "revoke_credentials",
            Self::DeleteSecrets => "delete_secrets",
            Self::RetirePolicies => "retire_policies",
            Self::WithdrawMeasurements => "withdraw_measurements",
            Self::ArchiveAudit => "archive_audit",
            Self::DestroyKeys => "destroy_keys",
            Self::DeleteIdentities => "delete_identities",
            Self::DeleteRows => "delete_rows",
            Self::Finish => "finish",
        }
    }

    /// The step a stored spelling names.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        STEPS.iter().copied().find(|step| step.as_str() == s)
    }

    /// Whether a purge of `mode` runs this step.
    #[must_use]
    pub const fn runs_in(self, mode: PurgeMode) -> bool {
        !matches!((self, mode), (Self::DeleteRows, PurgeMode::Archive))
    }

    /// The steps a purge of `mode` runs, in order.
    #[must_use]
    pub fn of(mode: PurgeMode) -> Vec<Self> {
        STEPS.iter().copied().filter(|s| s.runs_in(mode)).collect()
    }

    /// The step after this one in `mode`, `None` after the last.
    #[must_use]
    pub fn next(self, mode: PurgeMode) -> Option<Self> {
        let steps = Self::of(mode);
        let at = steps.iter().position(|s| *s == self)?;
        steps.get(at + 1).copied()
    }
}

/// What [`purge_refusal`] reads of a tenant.
#[derive(Debug, Clone, Default)]
pub struct PurgeFacts {
    /// The tenant.
    pub tenant_id: Uuid,
    /// Its name.
    pub name: String,
    /// Its `purge_mode`, when purged.
    pub purge_mode: Option<String>,
    /// The mode of its running job, when one runs.
    pub running: Option<PurgeMode>,
    /// Its enclaves, not revoked, that attested within [`RECENT_WINDOW_SECS`].
    pub recent_enclaves: i64,
    /// Tenants never purged: the deployment's own and the demo's.
    pub protected: Vec<Uuid>,
}

/// Why a purge of `mode` must not start, or `None`: the one rule.
#[must_use]
pub fn purge_refusal(
    facts: &PurgeFacts,
    mode: PurgeMode,
    confirm_name: &str,
    force_recent: bool,
) -> Option<(StatusCode, String)> {
    let conflict = |m: String| Some((StatusCode::CONFLICT, m));
    if facts.tenant_id == SYSTEM_TENANT_ID || facts.name == "__system__" {
        return conflict("The system tenant is never purged".to_owned());
    }
    if facts.tenant_id == DEMO_TENANT_ID || facts.protected.contains(&facts.tenant_id) {
        return conflict(
            "This tenant is the deployment's own or the public demo's: it is never purged".to_owned(),
        );
    }
    if confirm_name != facts.name {
        return Some((
            StatusCode::BAD_REQUEST,
            "confirm_name must be the tenant's name, typed exactly".to_owned(),
        ));
    }
    match (facts.purge_mode.as_deref(), mode) {
        (Some("delete"), _) => return conflict("The tenant was deleted already: nothing is left".to_owned()),
        (Some("archive"), PurgeMode::Archive) => {
            return conflict("The tenant is archived already (it may still be deleted)".to_owned())
        }
        _ => {}
    }
    if let Some(running) = facts.running {
        if running != mode {
            return conflict(format!(
                "A purge in mode {} is running for this tenant: wait for it",
                running.as_str()
            ));
        }
    }
    if facts.recent_enclaves > 0 && !force_recent {
        return conflict(format!(
            "{} enclave(s) of this tenant attested within the last hour: they are in use. Send \
             force_recent=true to purge it anyway",
            facts.recent_enclaves
        ));
    }
    None
}

/// The tenants `OCCAM_PROTECTED_TENANT_IDS` names (comma-separated UUIDs),
/// with the demo tenant this replica serves.
#[must_use]
pub fn protected_tenants() -> Vec<Uuid> {
    let mut out: Vec<Uuid> = std::env::var("OCCAM_PROTECTED_TENANT_IDS")
        .unwrap_or_default()
        .split(',')
        .filter_map(|s| Uuid::parse_str(s.trim()).ok())
        .collect();
    if let Some(demo) = crate::rest::demo_feed::installed_tenant() {
        out.push(demo);
    }
    out.push(DEMO_TENANT_ID);
    out
}

/// Register the purge routes.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/tenants/{id}/inventory", get(inventory))
        .route("/tenants/{id}/purge", get(job_status).post(start_purge))
}

fn forbidden() -> axum::response::Response {
    error_response(StatusCode::FORBIDDEN, OccamErrorCode::InsufficientRole, "Forbidden")
}

// ── the inventory ──────────────────────────────────────────────────────

/// One kind of what a tenant holds.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct InventoryKind {
    /// The kind (`okms_keys`, `enclaves`, ...).
    pub kind: &'static str,
    /// How many, `None` when it could not be read (then `error` says why).
    pub count: Option<i64>,
    /// At most [`INVENTORY_ITEMS`] of them, named.
    pub items: Vec<Item>,
    /// More than the items listed.
    pub truncated: bool,
    /// What each mode does to this kind.
    pub fate: &'static str,
    /// Why the kind was not read (Keycloak or OKMS not reachable from this
    /// replica); never an empty list for a failed read.
    pub error: Option<String>,
}

/// One named item of a kind.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Item {
    /// Its name or identifier.
    pub name: String,
    /// Its state, in a few words.
    pub detail: String,
}

/// The kinds read from the database: kind, fate, the inner query naming
/// each item `(name, detail)`, `$1` the tenant.
pub const DB_KINDS: [(&str, &str, &str); 8] = [
    (
        "enclaves",
        "revoked (archive), deleted (delete)",
        "SELECT node_id AS name, status || ' ' || tee_type AS detail FROM enclaves WHERE tenant_id = $1",
    ),
    (
        "agent_certificates",
        "revoked (archive), deleted (delete)",
        "SELECT encode(serial, 'hex') AS name, CASE WHEN revoked_at IS NULL THEN 'valid' ELSE 'revoked' END \
         AS detail FROM agent_certificates WHERE tenant_id = $1",
    ),
    (
        "enrolment_credentials",
        "revoked (archive), deleted (delete)",
        "SELECT id::text AS name, CASE WHEN revoked_at IS NULL THEN 'usable ' ELSE 'revoked ' END || label \
         AS detail FROM enrolment_credentials WHERE tenant_id = $1",
    ),
    (
        "secrets",
        "deleted",
        "SELECT name, CASE WHEN is_share THEN 'one share' ELSE 'whole' END AS detail \
         FROM released_secrets WHERE tenant_id = $1",
    ),
    (
        "policies",
        "retired (archive), deleted (delete)",
        "SELECT name, CASE WHEN retired_at IS NULL THEN 'in force' ELSE 'retired' END AS detail \
         FROM policies WHERE tenant_id = $1",
    ),
    (
        "measurements",
        "withdrawn",
        "SELECT encode(mrenclave, 'hex') AS name, 'approved ' || to_char(created_at, 'YYYY-MM-DD') AS detail \
         FROM mrenclave_whitelist WHERE tenant_id = $1",
    ),
    (
        "attestation_records",
        "kept (archive), deleted (delete)",
        "SELECT id::text AS name, result AS detail FROM attestation_records WHERE tenant_id = $1",
    ),
    (
        "audit_entries",
        "kept, readable by an administrator (archived under the system tenant's key)",
        "SELECT seq::text AS name, action AS detail FROM audit_log WHERE tenant_id = $1",
    ),
];

/// The query of one kind: its items (named first, then by name) and the
/// count of all of them, in one statement.
#[must_use]
pub fn kind_sql(inner: &str) -> String {
    format!(
        "SELECT x.name, x.detail, count(*) OVER () AS total FROM ({inner}) x \
         ORDER BY x.name LIMIT {INVENTORY_ITEMS}"
    )
}

/// A kind from the rows [`kind_sql`] answered.
#[must_use]
pub fn kind_of(kind: &'static str, fate: &'static str, rows: Vec<(String, String, i64)>) -> InventoryKind {
    let count = rows.first().map_or(0, |r| r.2);
    let items: Vec<Item> = rows.into_iter().map(|(name, detail, _)| Item { name, detail }).collect();
    let truncated = count > i64::try_from(items.len()).unwrap_or(i64::MAX);
    InventoryKind { kind, count: Some(count), items, truncated, fate, error: None }
}

/// Whether `name` is one of `tenant`'s OKMS keys by the naming rule
/// (`T_[<region>_]<tid8>_(ENC|HMAC|WLMAC|[E<n>_]PKI)`, `KeyRef`'s), never a
/// regional or another tenant's key.
#[must_use]
pub fn is_tenant_key(name: &str, tenant: Uuid) -> bool {
    let legacy = KeyRef::tenant_encryption(tenant);
    let Some(tid8) = legacy.as_str().strip_prefix("T_").and_then(|r| r.strip_suffix("_ENC")) else {
        return false;
    };
    let Some(rest) = name.strip_prefix("T_") else {
        return false;
    };
    let role_ok = |role: &str| {
        matches!(role, "ENC" | "HMAC" | "WLMAC" | "PKI")
            || role
                .strip_prefix('E')
                .and_then(|r| r.strip_suffix("_PKI"))
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    };
    // T_<tid8>_<role>, or T_<region>_<tid8>_<role>, region `[a-z0-9-]+`.
    if let Some(role) = rest.strip_prefix(tid8).and_then(|r| r.strip_prefix('_')) {
        return role_ok(role);
    }
    let marker = format!("_{tid8}_");
    let Some(at) = rest.find(&marker) else {
        return false;
    };
    let (region, role) = (&rest[..at], &rest[at + marker.len()..]);
    !region.is_empty()
        && region.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && role_ok(role)
}

/// The OKMS key names a purge of `tenant` destroys, from its registry rows
/// and the names `KeyRef` builds for its region (both forms, every CA epoch
/// up to `max_ca_epoch`), each held to [`is_tenant_key`].
#[must_use]
pub fn candidate_keys(tenant: Uuid, region: &str, registry: &[String], max_ca_epoch: u32) -> Vec<String> {
    let mut names: Vec<String> = vec![
        KeyRef::tenant_encryption_in(tenant, region).as_str().to_owned(),
        KeyRef::tenant_encryption(tenant).as_str().to_owned(),
        KeyRef::audit_hmac_in(tenant, region).as_str().to_owned(),
        KeyRef::audit_hmac(tenant).as_str().to_owned(),
        KeyRef::whitelist_hmac_in(tenant, region).as_str().to_owned(),
        KeyRef::whitelist_hmac(tenant).as_str().to_owned(),
    ];
    for epoch in 1..=max_ca_epoch.max(1) {
        names.push(KeyRef::pki_ca_at(tenant, region, epoch).as_str().to_owned());
    }
    names.extend(registry.iter().cloned());
    names.retain(|n| is_tenant_key(n, tenant));
    names.sort();
    names.dedup();
    names
}

/// `GET /tenants/:id/inventory` - what the tenant holds (administrator only).
async fn inventory(
    State(state): State<AppState>,
    identity: axum::Extension<AuthIdentity>,
    Path(tenant_id): Path<Uuid>,
) -> axum::response::Response {
    if !identity.is_admin {
        return forbidden();
    }
    let facts = match read_facts(&state, tenant_id).await {
        Ok(Some(f)) => f,
        Ok(None) => {
            return error_response(StatusCode::NOT_FOUND, OccamErrorCode::ResourceNotFound, "Tenant not found")
        }
        Err(e) => return crate::rest::read_unavailable("tenant", &e),
    };
    let mut kinds = Vec::new();
    match okms_kind(&state, tenant_id).await {
        Ok(k) => kinds.push(k),
        Err(e) => return crate::rest::read_unavailable("tenant's OKMS keys", &e),
    }
    for (kind, fate, inner) in DB_KINDS {
        let rows: Result<Vec<(String, String, i64)>, sqlx::Error> =
            sqlx::query_as(sqlx::AssertSqlSafe(&*kind_sql(inner))).bind(tenant_id).fetch_all(&state.db).await;
        match rows {
            Ok(rows) => kinds.push(kind_of(kind, fate, rows)),
            Err(e) => return crate::rest::read_unavailable(kind, &e),
        }
    }
    kinds.extend(keycloak_kinds(tenant_id).await);
    // The refusal a purge of either mode would meet, its name confirmed.
    let refusals: BTreeMap<&str, Option<String>> = [PurgeMode::Archive, PurgeMode::Delete]
        .into_iter()
        .map(|m| (m.as_str(), purge_refusal(&facts, m, &facts.name, false).map(|(_, why)| why)))
        .collect();
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "tenant": {
                "id": tenant_id,
                "name": facts.name,
                "status": facts.status,
                "purge_mode": facts.purge_mode,
            },
            "kinds": kinds,
            "recent_enclaves": facts.recent_enclaves,
            "recent_window_secs": RECENT_WINDOW_SECS,
            "refusals": refusals,
        })),
    )
        .into_response()
}

/// What the inventory says of an OKMS key listing that fills a page (G37).
const LISTING_CUT: &str =
    "OKMS's key listing fills a page and may be cut: a key of this tenant that is in neither the registry nor this page is not shown";

/// The tenant's OKMS keys: its registry rows and, by the naming rule, the
/// keys OKMS lists. The registry is the database's (a failure is a 503); an
/// OKMS that does not answer leaves the registry's names and says so.
async fn okms_kind(state: &AppState, tenant_id: Uuid) -> Result<InventoryKind, sqlx::Error> {
    let registry: Vec<(String, String)> = sqlx::query_as(
        "SELECT name, okms_type || ' ' || status FROM kms_keys WHERE tenant_id = $1 ORDER BY name",
    )
    .bind(tenant_id)
    .fetch_all(&state.db)
    .await?;
    let mut items: BTreeMap<String, String> =
        registry.into_iter().map(|(n, d)| (n, format!("registry: {d}"))).collect();
    let mut error = None;
    match state.kms.key_listing().await {
        Ok(listed) => {
            if listed.partial {
                error = Some(LISTING_CUT.to_owned());
            }
            for k in listed.entries.into_iter().filter(|k| is_tenant_key(&k.name, tenant_id)) {
                items.insert(k.name, format!("OKMS: {} {}", k.key_type, k.state));
            }
        }
        Err(e) => error = Some(format!("OKMS did not list its keys ({e}): the registry's names only")),
    }
    let count = i64::try_from(items.len()).unwrap_or(i64::MAX);
    Ok(InventoryKind {
        kind: "okms_keys",
        count: Some(count),
        items: items.into_iter().map(|(name, detail)| Item { name, detail }).collect(),
        truncated: false,
        fate: "destroyed in OKMS and their registry rows removed (archive, delete)",
        error,
    })
}

/// The tenant's OAuth clients and dashboard users, when this replica holds
/// the purge credential; otherwise both kinds say they were not read.
async fn keycloak_kinds(tenant_id: Uuid) -> Vec<InventoryKind> {
    const CLIENT_FATE: &str =
        "its service account deleted from Keycloak, the client removed at the next deploy (archive, delete)";
    const USER_FATE: &str = "deleted from Keycloak (archive, delete)";
    let unread = |kind: &'static str, fate: &'static str, why: String| InventoryKind {
        kind,
        count: None,
        items: vec![],
        truncated: false,
        fate,
        error: Some(why),
    };
    let Some(cfg) = crate::keycloak_purge::config() else {
        let why = "not read: this replica holds no Keycloak purge credential (the api-gw pods do)".to_owned();
        return vec![unread("oauth_clients", CLIENT_FATE, why.clone()), unread("dashboard_users", USER_FATE, why)];
    };
    let admin = match crate::keycloak_purge::Admin::connect(cfg).await {
        Ok(a) => a,
        Err(e) => {
            let why = format!("not read: {e}");
            return vec![unread("oauth_clients", CLIENT_FATE, why.clone()), unread("dashboard_users", USER_FATE, why)];
        }
    };
    // One listing: what Keycloak lets the purge client see of the tenant (the
    // members of the customer group), persons and service accounts alike.
    let all = match admin.users_of(tenant_id).await {
        Ok(all) => all,
        Err(e) => {
            let why = format!("not read: {e}");
            return vec![unread("oauth_clients", CLIENT_FATE, why.clone()), unread("dashboard_users", USER_FATE, why)];
        }
    };
    let accounts = crate::keycloak_purge::tenant_service_accounts(&all, tenant_id);
    let clients = InventoryKind {
        kind: "oauth_clients",
        count: Some(i64::try_from(accounts.len()).unwrap_or(i64::MAX)),
        items: accounts
            .iter()
            .filter_map(crate::keycloak_purge::customer_client_of)
            .map(|c| Item { name: c.to_owned(), detail: "confidential client".to_owned() })
            .collect(),
        truncated: false,
        fate: CLIENT_FATE,
        error: None,
    };
    let mine = crate::keycloak_purge::tenant_users(&all, tenant_id);
    let users = InventoryKind {
        kind: "dashboard_users",
        count: Some(i64::try_from(mine.len()).unwrap_or(i64::MAX)),
        items: mine.into_iter().map(|u| Item { name: u.username, detail: "person".to_owned() }).collect(),
        truncated: false,
        fate: USER_FATE,
        error: None,
    };
    vec![clients, users]
}

/// The tenant's row and what the refusal reads.
#[derive(Debug, Clone)]
struct TenantRow {
    name: String,
    status: String,
    purge_mode: Option<String>,
}

/// [`PurgeFacts`] with the status the inventory shows.
struct Facts {
    status: String,
    inner: PurgeFacts,
}

impl std::ops::Deref for Facts {
    type Target = PurgeFacts;
    fn deref(&self) -> &PurgeFacts {
        &self.inner
    }
}

/// What the refusal reads, `Ok(None)` for no such tenant.
async fn read_facts(state: &AppState, tenant_id: Uuid) -> Result<Option<Facts>, sqlx::Error> {
    let row: Option<(String, String, Option<String>)> =
        sqlx::query_as("SELECT name, status, purge_mode FROM tenants WHERE id = $1")
            .bind(tenant_id)
            .fetch_optional(&state.db)
            .await?;
    let Some((name, status, purge_mode)) = row else {
        return Ok(None);
    };
    let row = TenantRow { name, status, purge_mode };
    let running: Option<String> =
        sqlx::query_scalar("SELECT mode FROM tenant_purge_jobs WHERE tenant_id = $1 AND state = 'running'")
            .bind(tenant_id)
            .fetch_optional(&state.db)
            .await?;
    let recent: i64 = sqlx::query_scalar(RECENT_ENCLAVES_SQL)
        .bind(tenant_id)
        .bind(RECENT_WINDOW_SECS)
        .fetch_one(&state.db)
        .await?;
    Ok(Some(Facts {
        status: row.status,
        inner: PurgeFacts {
            tenant_id,
            name: row.name,
            purge_mode: row.purge_mode,
            running: running.as_deref().and_then(PurgeMode::parse),
            recent_enclaves: recent,
            protected: protected_tenants(),
        },
    }))
}

/// The enclaves, not revoked, that attested within `$2` seconds.
pub const RECENT_ENCLAVES_SQL: &str = "SELECT count(*) FROM enclaves WHERE tenant_id = $1 \
     AND status <> 'revoked' AND last_attestation_at > NOW() - make_interval(secs => $2)";

// ── the job ────────────────────────────────────────────────────────────

/// The body of `POST /tenants/:id/purge`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PurgeRequest {
    /// `archive` or `delete`.
    pub mode: PurgeMode,
    /// The tenant's name, typed by the person.
    pub confirm_name: String,
    /// Purge although an enclave attested within the last hour.
    #[serde(default)]
    pub force_recent: bool,
    /// The tenant's OKMS keys are gone (mode `delete` only): its audit
    /// trail, which nothing can open any more, is deleted instead of
    /// archived, once audit-svc has OKMS confirm that every key is absent.
    #[serde(default)]
    pub acknowledge_keys_lost: bool,
}

/// One stored job.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct JobRow {
    /// Its id.
    pub id: Uuid,
    /// The tenant.
    pub tenant_id: Uuid,
    /// Its mode.
    pub mode: String,
    /// running, failed or done.
    pub state: String,
    /// The next step.
    pub step: String,
    /// What each step did.
    pub steps: serde_json::Value,
    /// The last failure.
    pub last_error: Option<String>,
    /// Failed attempts.
    pub attempts: i32,
    /// Who asked (an audit id).
    pub requested_by: String,
    /// When.
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// Last change.
    pub updated_at: chrono::DateTime<chrono::Utc>,
    /// When it ended.
    pub finished_at: Option<chrono::DateTime<chrono::Utc>>,
    /// The request acknowledged that the tenant's OKMS keys are gone.
    pub keys_lost_acknowledged: bool,
}

const JOB_COLUMNS: &str = "id, tenant_id, mode, state, step, steps, last_error, attempts, \
     requested_by, created_at, updated_at, finished_at, keys_lost_acknowledged";

/// The refusal of `acknowledge_keys_lost`, or `None`: only with mode
/// `delete` (an archive keeps the trail, which needs the keys), and never
/// different from the running job's own (a job keeps what it was started
/// with).
#[must_use]
pub fn keys_lost_refusal(
    mode: PurgeMode,
    acknowledge_keys_lost: bool,
    running_acknowledged: Option<bool>,
) -> Option<(StatusCode, String)> {
    if acknowledge_keys_lost && mode != PurgeMode::Delete {
        return Some((
            StatusCode::BAD_REQUEST,
            "acknowledge_keys_lost is accepted with mode delete only".to_owned(),
        ));
    }
    match running_acknowledged {
        Some(running) if running != acknowledge_keys_lost => Some((
            StatusCode::CONFLICT,
            format!("The running purge of this tenant was started with acknowledge_keys_lost={running}: wait for it"),
        )),
        _ => None,
    }
}

/// The answer describing a job: every step of its mode, with its state.
#[must_use]
pub fn job_view(job: &JobRow) -> serde_json::Value {
    let mode = PurgeMode::parse(&job.mode).unwrap_or(PurgeMode::Archive);
    let current = Step::parse(&job.step);
    let mut reached = false;
    let steps: Vec<serde_json::Value> = Step::of(mode)
        .into_iter()
        .map(|s| {
            if Some(s) == current {
                reached = true;
            }
            let record = job.steps.get(s.as_str());
            let state = if record.is_some() && !(Some(s) == current && job.state != "done") {
                "done"
            } else if Some(s) == current && job.state == "running" {
                "running"
            } else if Some(s) == current && job.state == "failed" {
                "failed"
            } else if reached || current.is_none() {
                "pending"
            } else {
                "done"
            };
            serde_json::json!({
                "name": s.as_str(),
                "state": state,
                "count": record.and_then(|r| r.get("count")).cloned().unwrap_or(serde_json::Value::Null),
                "detail": record.and_then(|r| r.get("detail")).cloned().unwrap_or(serde_json::Value::Null),
            })
        })
        .collect();
    serde_json::json!({
        "id": job.id,
        "tenant_id": job.tenant_id,
        "mode": job.mode,
        "state": job.state,
        "step": job.step,
        "steps": steps,
        "last_error": job.last_error,
        "attempts": job.attempts,
        "requested_by": job.requested_by,
        "created_at": job.created_at.to_rfc3339(),
        "updated_at": job.updated_at.to_rfc3339(),
        "finished_at": job.finished_at.map(|t| t.to_rfc3339()),
        "keys_lost_acknowledged": job.keys_lost_acknowledged,
    })
}

/// `GET /tenants/:id/purge` - the tenant's newest purge job.
async fn job_status(
    State(state): State<AppState>,
    identity: axum::Extension<AuthIdentity>,
    Path(tenant_id): Path<Uuid>,
) -> axum::response::Response {
    if !identity.is_admin {
        return forbidden();
    }
    let job: Result<Option<JobRow>, sqlx::Error> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {JOB_COLUMNS} FROM tenant_purge_jobs WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 1"
    )))
    .bind(tenant_id)
    .fetch_optional(&state.db)
    .await;
    match job {
        Ok(Some(job)) => (StatusCode::OK, Json(job_view(&job))).into_response(),
        Ok(None) => error_response(
            StatusCode::NOT_FOUND,
            OccamErrorCode::ResourceNotFound,
            "No purge was asked for this tenant",
        ),
        Err(e) => crate::rest::read_unavailable("tenant's purge job", &e),
    }
}

/// `POST /tenants/:id/purge` - start a purge job, or resume the tenant's
/// failed one of the same mode (administrator only).
async fn start_purge(
    State(state): State<AppState>,
    identity: axum::Extension<AuthIdentity>,
    Path(tenant_id): Path<Uuid>,
    Json(req): Json<PurgeRequest>,
) -> axum::response::Response {
    if !identity.is_admin {
        return forbidden();
    }
    let facts = match read_facts(&state, tenant_id).await {
        Ok(Some(f)) => f,
        Ok(None) => {
            return error_response(StatusCode::NOT_FOUND, OccamErrorCode::ResourceNotFound, "Tenant not found")
        }
        Err(e) => return crate::rest::read_unavailable("tenant", &e),
    };
    if let Some((status, why)) = purge_refusal(&facts, req.mode, &req.confirm_name, req.force_recent) {
        let code = if status == StatusCode::BAD_REQUEST {
            OccamErrorCode::ValidationFailed
        } else {
            OccamErrorCode::PolicyViolation
        };
        return error_response(status, code, &why);
    }
    if let Some((status, why)) = keys_lost_refusal(req.mode, req.acknowledge_keys_lost, None) {
        return error_response(status, OccamErrorCode::ValidationFailed, &why);
    }
    // The same mode running: this request is a repetition, answered with it.
    if facts.running == Some(req.mode) {
        return match newest_job(&state, tenant_id).await {
            Ok(Some(job)) => {
                if let Some((status, why)) =
                    keys_lost_refusal(req.mode, req.acknowledge_keys_lost, Some(job.keys_lost_acknowledged))
                {
                    return error_response(status, OccamErrorCode::PolicyViolation, &why);
                }
                (StatusCode::OK, Json(job_view(&job))).into_response()
            }
            Ok(None) => crate::rest::read_unavailable("tenant's purge job", &"no job"),
            Err(e) => crate::rest::read_unavailable("tenant's purge job", &e),
        };
    }
    let actor = crate::middleware::auth::audit_actor(Some(&identity), identity.tenant_id);
    if state
        .audit_client
        .require(AuditEntry {
            tenant_id: state.system_tenant_id,
            actor: actor.kind.clone(),
            actor_id: actor.id.clone(),
            action: AuditAction::TenantPurgeRequested,
            enclave_id: None,
            details_plaintext: format!(
                "Tenant purge requested: id={tenant_id} name={} mode={} force_recent={} acknowledge_keys_lost={}",
                facts.name,
                req.mode.as_str(),
                req.force_recent,
                req.acknowledge_keys_lost
            )
            .into_bytes(),
        })
        .await
        .is_err()
    {
        return crate::rest::audit_unavailable();
    }
    let job = write_job(&state, tenant_id, &req, &actor.id).await;
    match job {
        Ok(job) => {
            tracing::warn!(%tenant_id, mode = req.mode.as_str(), job = %job.id, "tenant purge started");
            (StatusCode::ACCEPTED, Json(job_view(&job))).into_response()
        }
        // The partial unique index: another request started one meanwhile.
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => error_response(
            StatusCode::CONFLICT,
            OccamErrorCode::PolicyViolation,
            "A purge of this tenant started meanwhile: read it with GET",
        ),
        Err(e) => {
            tracing::error!(error = %e, %tenant_id, "the purge job could not be written");
            error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                OccamErrorCode::KmsUnavailable,
                "The purge job could not be written: nothing was purged",
            )
        }
    }
}

/// The job a purge request runs: a failed job of its mode, started with the
/// same acknowledgement, resumed at its step; else a new one.
async fn write_job(
    state: &AppState,
    tenant_id: Uuid,
    req: &PurgeRequest,
    actor_id: &str,
) -> Result<JobRow, sqlx::Error> {
    // A failed job of this mode, started with the same acknowledgement, is
    // resumed at its step; else a new one (a job keeps what it was started
    // with).
    let resumed: Result<Option<JobRow>, sqlx::Error> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE tenant_purge_jobs SET state = 'running', last_error = NULL, attempts = 0, \
         lease_until = NULL, updated_at = NOW(), force_recent = force_recent OR $3 \
         WHERE id = (SELECT id FROM tenant_purge_jobs WHERE tenant_id = $1 AND mode = $2 \
                     AND state = 'failed' AND keys_lost_acknowledged = $4 ORDER BY created_at DESC LIMIT 1) \
         RETURNING {JOB_COLUMNS}"
    )))
    .bind(tenant_id)
    .bind(req.mode.as_str())
    .bind(req.force_recent)
    .bind(req.acknowledge_keys_lost)
    .fetch_optional(&state.db)
    .await;
    match resumed {
        Ok(Some(job)) => Ok(job),
        Ok(None) => sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "INSERT INTO tenant_purge_jobs (tenant_id, mode, step, force_recent, requested_by, keys_lost_acknowledged) \
             VALUES ($1, $2, $3, $4, $5, $6) RETURNING {JOB_COLUMNS}"
        )))
        .bind(tenant_id)
        .bind(req.mode.as_str())
        .bind(Step::SoftDelete.as_str())
        .bind(req.force_recent)
        .bind(actor_id)
        .bind(req.acknowledge_keys_lost)
        .fetch_one(&state.db)
        .await,
        Err(e) => Err(e),
    }
}

async fn newest_job(state: &AppState, tenant_id: Uuid) -> Result<Option<JobRow>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {JOB_COLUMNS} FROM tenant_purge_jobs WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 1"
    )))
    .bind(tenant_id)
    .fetch_optional(&state.db)
    .await
}

// ── the worker ─────────────────────────────────────────────────────────

/// What a step did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StepOutcome {
    /// How many items it acted on.
    pub count: i64,
    /// What it says of them.
    pub detail: String,
}

/// Why a step did not complete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepError {
    /// Counted against [`MAX_ATTEMPTS`]; tried again a minute later.
    Failed(String),
    /// Not this replica's to run (the Keycloak step on a guest): left for
    /// another, not counted.
    Wait(String),
}

impl From<sqlx::Error> for StepError {
    fn from(e: sqlx::Error) -> Self {
        Self::Failed(format!("database: {e}"))
    }
}

/// The database role the `delete` mode's row deletion runs as
/// (S-PURGEGUARD, 2026-11-07): the only role `tenant_purge_rows` may run
/// for, created by the schema and given its password by the deploy
/// (`ensure_purge_db_roles`, the Secret `occam-db-purge`).
pub const PURGE_DB_ROLE: &str = "occam_purge";

/// The one call of the `delete` mode's row deletion.
pub const DELETE_ROWS_SQL: &str = "SELECT purged_table, purged FROM tenant_purge_rows($1)";

/// Why a replica without the purge role's credential leaves the step.
pub const PURGE_DB_WAIT: &str =
    "waiting for an api-gw replica holding the purge database credential (the pods: OCCAM_PURGE_DB_PASSWORD)";

/// The purge role's connection, from `OCCAM_PURGE_DB_PASSWORD` and
/// `OCCAM_DB_HOST` (default `localhost`), never `occam`'s: `None` without a
/// password, which is the decision-plane guests' case. The password is set
/// apart from the URL, so no character of it needs escaping.
///
/// # Errors
///
/// None returned: a URL that does not parse answers `None`.
pub fn purge_connect_options_from(
    var: impl Fn(&str) -> Option<String>,
) -> Option<sqlx::postgres::PgConnectOptions> {
    let password = var("OCCAM_PURGE_DB_PASSWORD").filter(|s| !s.trim().is_empty())?;
    let host = var("OCCAM_DB_HOST")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "localhost".to_owned());
    let url = format!("postgres://{PURGE_DB_ROLE}@{host}:5432/occam?sslmode=verify-full");
    occam_shared::db_session::verified(&url, var(occam_shared::db_session::CA_CERT_ENV).as_deref())
        .ok()
        .map(|o| o.password(password.trim()))
}

/// The purge role's pool, made once per process and lazily (no connection
/// until the step runs); `None` on a replica without the credential.
fn purge_pool() -> Option<&'static sqlx::PgPool> {
    static POOL: std::sync::OnceLock<Option<sqlx::PgPool>> = std::sync::OnceLock::new();
    POOL.get_or_init(|| {
        purge_connect_options_from(|k| std::env::var(k).ok()).map(|options| {
            sqlx::postgres::PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(Duration::from_secs(10))
                .connect_lazy_with(options)
        })
    })
    .as_ref()
}

/// The steps a replica cannot run, by what it holds: the Keycloak step
/// without the Keycloak purge credential, the rows' deletion without the
/// purge database credential. A decision-plane guest holds neither.
#[must_use]
pub fn steps_not_here(keycloak_credential: bool, purge_db_credential: bool) -> Vec<String> {
    let mut out = Vec::new();
    if !keycloak_credential {
        out.push(Step::DeleteIdentities.as_str().to_owned());
    }
    if !purge_db_credential {
        out.push(Step::DeleteRows.as_str().to_owned());
    }
    out
}

/// Claims the oldest running job whose lease passed and whose step this
/// replica can run (`$2`: [`steps_not_here`]).
pub const CLAIM_SQL: &str = "UPDATE tenant_purge_jobs SET lease_until = NOW() + make_interval(secs => $1), \
     updated_at = NOW() \
     WHERE id = (SELECT id FROM tenant_purge_jobs WHERE state = 'running' \
                 AND (lease_until IS NULL OR lease_until < NOW()) \
                 AND NOT (step = ANY($2)) \
                 ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED) \
     RETURNING id, tenant_id, mode, state, step, steps, last_error, attempts, \
     requested_by, created_at, updated_at, finished_at, keys_lost_acknowledged";

/// Runs the purge jobs on this replica, forever: one at a time, a step at a
/// time, every five seconds when idle.
pub async fn run_forever(state: AppState) {
    loop {
        match claim(&state).await {
            Ok(Some(job)) => run_job(&state, job).await,
            Ok(None) => tokio::time::sleep(Duration::from_secs(5)).await,
            Err(e) => {
                tracing::warn!(error = %e, "tenant purge: no job claimed");
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        }
    }
}

async fn claim(state: &AppState) -> Result<Option<JobRow>, sqlx::Error> {
    sqlx::query_as(CLAIM_SQL)
        .bind(LEASE_SECS)
        .bind(steps_not_here(crate::keycloak_purge::config().is_some(), purge_pool().is_some()))
        .fetch_optional(&state.db)
        .await
}

/// Runs a claimed job from its step to its end, or to the first step that
/// does not complete.
async fn run_job(state: &AppState, job: JobRow) {
    let Some(mode) = PurgeMode::parse(&job.mode) else {
        tracing::error!(job = %job.id, mode = %job.mode, "tenant purge: unknown mode");
        return;
    };
    let actor = AuditActor { kind: ActorType::Admin, id: job.requested_by.clone() };
    let mut step = Step::parse(&job.step);
    while let Some(s) = step {
        let outcome = run_step(state, &job, mode, s, &actor).await;
        let recorded = match outcome {
            Ok(done) => record_done(state, &job, mode, s, &done).await,
            Err(StepError::Wait(why)) => record_wait(state, &job, &why).await,
            Err(StepError::Failed(why)) => {
                tracing::error!(job = %job.id, tenant = %job.tenant_id, step = s.as_str(), error = %why, "tenant purge: a step failed");
                record_failure(state, &job, &why).await
            }
        };
        match recorded {
            Ok(Some(next)) => step = Some(next),
            Ok(None) => return,
            Err(e) => {
                tracing::error!(job = %job.id, error = %e, "tenant purge: the job could not be updated");
                return;
            }
        }
    }
}

/// Records a step done; answers the next step, `None` when the job ended.
async fn record_done(
    state: &AppState,
    job: &JobRow,
    mode: PurgeMode,
    step: Step,
    done: &StepOutcome,
) -> Result<Option<Step>, sqlx::Error> {
    let record = serde_json::json!({
        "state": "done",
        "count": done.count,
        "detail": done.detail,
        "at": chrono::Utc::now().to_rfc3339(),
    });
    let next = step.next(mode);
    sqlx::query(
        "UPDATE tenant_purge_jobs SET steps = steps || jsonb_build_object($2::text, $3::jsonb), \
         step = $4, state = CASE WHEN $5 THEN 'done' ELSE state END, \
         finished_at = CASE WHEN $5 THEN NOW() ELSE finished_at END, \
         last_error = NULL, lease_until = NOW() + make_interval(secs => $6), updated_at = NOW() \
         WHERE id = $1",
    )
    .bind(job.id)
    .bind(step.as_str())
    .bind(record)
    .bind(next.unwrap_or(step).as_str())
    .bind(next.is_none())
    .bind(LEASE_SECS)
    .execute(&state.db)
    .await?;
    Ok(next)
}

async fn record_wait(state: &AppState, job: &JobRow, why: &str) -> Result<Option<Step>, sqlx::Error> {
    sqlx::query(
        "UPDATE tenant_purge_jobs SET last_error = $2, \
         lease_until = NOW() + make_interval(secs => $3), updated_at = NOW() WHERE id = $1",
    )
    .bind(job.id)
    .bind(why)
    .bind(HANDOVER_SECS)
    .execute(&state.db)
    .await?;
    Ok(None)
}

async fn record_failure(state: &AppState, job: &JobRow, why: &str) -> Result<Option<Step>, sqlx::Error> {
    sqlx::query(
        "UPDATE tenant_purge_jobs SET last_error = $2, attempts = attempts + 1, \
         state = CASE WHEN attempts + 1 >= $4 THEN 'failed' ELSE state END, \
         lease_until = NOW() + make_interval(secs => $3), updated_at = NOW() WHERE id = $1",
    )
    .bind(job.id)
    .bind(why)
    .bind(RETRY_SECS)
    .bind(MAX_ATTEMPTS)
    .execute(&state.db)
    .await?;
    Ok(None)
}

/// Stores `entry`; nothing is done without it.
async fn require(state: &AppState, entry: AuditEntry) -> Result<(), StepError> {
    state
        .audit_client
        .require(entry)
        .await
        .map_err(|_| StepError::Failed(occam_shared::audit_client::AUDIT_UNAVAILABLE_MESSAGE.to_owned()))
}

/// The step's own entry, under the system tenant.
fn step_entry(state: &AppState, job: &JobRow, actor: &AuditActor, what: &str) -> AuditEntry {
    AuditEntry {
        tenant_id: state.system_tenant_id,
        actor: actor.kind.clone(),
        actor_id: actor.id.clone(),
        action: AuditAction::TenantPurgeStep,
        enclave_id: None,
        details_plaintext: format!("job={} tenant={} mode={} {what}", job.id, job.tenant_id, job.mode)
            .into_bytes(),
    }
}

/// An entry under the tenant itself (the steps before its trail is
/// archived), as the route that acts on one item writes it; under the system
/// tenant when the job acknowledged the tenant's keys lost, since nothing
/// could seal it under the tenant (the details name the tenant either way).
fn tenant_entry(job: &JobRow, actor: &AuditActor, action: AuditAction, details: String) -> AuditEntry {
    AuditEntry {
        tenant_id: if job.keys_lost_acknowledged { SYSTEM_TENANT_ID } else { job.tenant_id },
        actor: actor.kind.clone(),
        actor_id: actor.id.clone(),
        action,
        enclave_id: None,
        details_plaintext: if job.keys_lost_acknowledged {
            format!("{details} tenant_purged=true tenant={} keys_lost=true", job.tenant_id).into_bytes()
        } else {
            format!("{details} tenant_purged=true").into_bytes()
        },
    }
}

/// Runs one step. Every step acts on what is left, so a step run twice does
/// nothing the second time.
#[allow(clippy::too_many_lines)]
async fn run_step(
    state: &AppState,
    job: &JobRow,
    mode: PurgeMode,
    step: Step,
    actor: &AuditActor,
) -> Result<StepOutcome, StepError> {
    let tenant = job.tenant_id;
    if tenant == SYSTEM_TENANT_ID {
        return Err(StepError::Failed("the system tenant is never purged".to_owned()));
    }
    match step {
        Step::SoftDelete => {
            require(state, step_entry(state, job, actor, "step=soft_delete")).await?;
            let done = sqlx::query(
                "UPDATE tenants SET status = 'deleted', deleted_at = COALESCE(deleted_at, NOW()) \
                 WHERE id = $1 AND status <> 'deleted'",
            )
            .bind(tenant)
            .execute(&state.db)
            .await?;
            Ok(StepOutcome { count: i64::try_from(done.rows_affected()).unwrap_or(0), detail: "tenant soft-deleted".to_owned() })
        }
        Step::RevokeEnclaves => {
            require(state, step_entry(state, job, actor, "step=revoke_enclaves")).await?;
            match crate::rest::tenants::revoke_tenant_enclaves(state, tenant, actor).await {
                Some((revoked, 0)) => Ok(StepOutcome { count: i64::try_from(revoked).unwrap_or(0), detail: "enclaves revoked".to_owned() }),
                Some((_, failed)) => Err(StepError::Failed(format!("{failed} enclave(s) not revoked"))),
                None => Err(StepError::Failed("the enclaves could not be listed".to_owned())),
            }
        }
        Step::RevokeCertificates => {
            require(state, step_entry(state, job, actor, "step=revoke_certificates")).await?;
            let serials: Vec<(Vec<u8>, Uuid)> = sqlx::query_as(
                "SELECT serial, enclave_id FROM agent_certificates WHERE tenant_id = $1 AND revoked_at IS NULL",
            )
            .bind(tenant)
            .fetch_all(&state.db)
            .await?;
            let mut count = 0;
            for (serial, enclave) in serials {
                let mut entry = tenant_entry(
                    job,
                    actor,
                    AuditAction::CertRevoked,
                    format!("serial={} reason=admin_revoked", crate::rest::serial_to_hex(&serial)),
                );
                entry.enclave_id = Some(enclave);
                require(state, entry).await?;
                let done = sqlx::query(
                    "UPDATE agent_certificates SET revoked_at = NOW(), revoke_reason = 'admin_revoked', \
                     revoked_by = $3 WHERE serial = $1 AND tenant_id = $2 AND revoked_at IS NULL",
                )
                .bind(&serial)
                .bind(tenant)
                .bind(&actor.id)
                .execute(&state.db)
                .await?;
                count += i64::try_from(done.rows_affected()).unwrap_or(0);
            }
            Ok(StepOutcome { count, detail: "agent certificates revoked".to_owned() })
        }
        Step::RevokeCredentials => {
            require(state, step_entry(state, job, actor, "step=revoke_credentials")).await?;
            match crate::rest::tenants::revoke_tenant_credentials(state, tenant, actor, job.keys_lost_acknowledged).await {
                Some((revoked, 0)) => Ok(StepOutcome { count: i64::try_from(revoked).unwrap_or(0), detail: "enrolment credentials revoked".to_owned() }),
                Some((_, failed)) => Err(StepError::Failed(format!("{failed} enrolment credential(s) not revoked"))),
                None => Err(StepError::Failed("the enrolment credentials could not be listed".to_owned())),
            }
        }
        Step::DeleteSecrets => {
            require(state, step_entry(state, job, actor, "step=delete_secrets")).await?;
            let names: Vec<String> =
                sqlx::query_scalar("SELECT name FROM released_secrets WHERE tenant_id = $1 ORDER BY name")
                    .bind(tenant)
                    .fetch_all(&state.db)
                    .await?;
            let mut count = 0;
            for name in names {
                require(state, tenant_entry(job, actor, AuditAction::SecretDeleted, format!("secret:{}", crate::rest::secrets::audit_name(&name)))).await?;
                let done = sqlx::query("DELETE FROM released_secrets WHERE tenant_id = $1 AND name = $2")
                    .bind(tenant)
                    .bind(&name)
                    .execute(&state.db)
                    .await?;
                count += i64::try_from(done.rows_affected()).unwrap_or(0);
            }
            Ok(StepOutcome { count, detail: "secrets deleted".to_owned() })
        }
        Step::RetirePolicies => {
            require(state, step_entry(state, job, actor, "step=retire_policies")).await?;
            let signs = crate::rest::policies::tenant_signs_policies(state, tenant).await?;
            let ids: Vec<Uuid> =
                sqlx::query_scalar("SELECT id FROM policies WHERE tenant_id = $1 AND retired_at IS NULL")
                    .bind(tenant)
                    .fetch_all(&state.db)
                    .await?;
            let mut count = 0;
            for id in ids {
                let details = crate::rest::policies::retirement_details(id, signs, true);
                require(state, tenant_entry(job, actor, AuditAction::PolicyRetired, details)).await?;
                let done = sqlx::query(
                    "UPDATE policies SET retired_at = NOW() WHERE id = $1 AND tenant_id = $2 AND retired_at IS NULL",
                )
                .bind(id)
                .bind(tenant)
                .execute(&state.db)
                .await?;
                count += i64::try_from(done.rows_affected()).unwrap_or(0);
            }
            Ok(StepOutcome { count, detail: format!("policies retired (signed set changed: {signs})") })
        }
        Step::WithdrawMeasurements => {
            require(state, step_entry(state, job, actor, "step=withdraw_measurements")).await?;
            let signs = crate::rest::mrenclaves::signs_whitelist(state, tenant).await;
            let values: Vec<Vec<u8>> =
                sqlx::query_scalar("SELECT mrenclave FROM mrenclave_whitelist WHERE tenant_id = $1")
                    .bind(tenant)
                    .fetch_all(&state.db)
                    .await?;
            let mut count = 0;
            for value in values {
                let details = crate::rest::mrenclaves::removal_details(&hex::encode(&value), signs, true);
                require(state, tenant_entry(job, actor, AuditAction::MrenclaveRemoved, details)).await?;
                let done = sqlx::query("DELETE FROM mrenclave_whitelist WHERE tenant_id = $1 AND mrenclave = $2")
                    .bind(tenant)
                    .bind(&value)
                    .execute(&state.db)
                    .await?;
                count += i64::try_from(done.rows_affected()).unwrap_or(0);
            }
            Ok(StepOutcome { count, detail: "measurements withdrawn".to_owned() })
        }
        Step::ArchiveAudit => {
            require(state, step_entry(state, job, actor, "step=archive_audit")).await?;
            archive_audit(state, tenant, job.keys_lost_acknowledged).await
        }
        Step::DestroyKeys => {
            require(state, step_entry(state, job, actor, "step=destroy_keys")).await?;
            destroy_keys(state, job, actor).await
        }
        Step::DeleteIdentities => {
            let Some(cfg) = crate::keycloak_purge::config() else {
                return Err(StepError::Wait(
                    "waiting for an api-gw replica holding the Keycloak purge credential (the pods)".to_owned(),
                ));
            };
            require(state, step_entry(state, job, actor, "step=delete_identities")).await?;
            delete_identities(state, job, actor, cfg).await
        }
        Step::DeleteRows => {
            if mode != PurgeMode::Delete {
                return Ok(StepOutcome::default());
            }
            let Some(purge_db) = purge_pool() else {
                return Err(StepError::Wait(PURGE_DB_WAIT.to_owned()));
            };
            require(state, step_entry(state, job, actor, "step=delete_rows")).await?;
            let rows: Vec<(String, i64)> = sqlx::query_as(DELETE_ROWS_SQL)
                .bind(tenant)
                .fetch_all(purge_db)
                .await?;
            let count = rows.iter().map(|(_, n)| n).sum();
            let detail = rows
                .iter()
                .filter(|(_, n)| *n > 0)
                .map(|(t, n)| format!("{t}:{n}"))
                .collect::<Vec<_>>()
                .join(" ");
            Ok(StepOutcome { count, detail })
        }
        Step::Finish => finish(state, job, mode, actor).await,
    }
}

/// audit-svc archives the tenant's trail ([`Step::ArchiveAudit`]).
async fn archive_audit(state: &AppState, tenant: Uuid, keys_lost: bool) -> Result<StepOutcome, StepError> {
    let url = archive_url(&state.audit_svc_url, tenant, keys_lost);
    let answer = state
        .http_client
        .post(&url)
        .timeout(Duration::from_secs(300))
        .send()
        .await
        .map_err(|e| StepError::Failed(format!("audit-svc did not answer: {}", e.without_url())))?;
    let status = answer.status();
    let body: serde_json::Value = answer.json().await.unwrap_or_default();
    if !status.is_success() {
        let why = body.get("error").and_then(|v| v.as_str()).unwrap_or("no reason given");
        return Err(StepError::Failed(format!("audit-svc refused the archive ({status}): {why}")));
    }
    let data = body.get("data").cloned().unwrap_or_default();
    let rows = data.get("rows_resealed").and_then(serde_json::Value::as_i64).unwrap_or(0);
    let keys = data.get("data_keys").and_then(serde_json::Value::as_i64).unwrap_or(0);
    let chain = data.get("chain_key").and_then(serde_json::Value::as_bool).unwrap_or(false);
    if keys_lost {
        return Ok(StepOutcome {
            count: 0,
            detail: "audit trail deleted: the tenant's OKMS keys were gone, OKMS confirmed each absent".to_owned(),
        });
    }
    Ok(StepOutcome {
        count: rows,
        detail: format!("audit trail archived: {rows} format-1 entries re-sealed, {keys} data key(s), chain key {chain}"),
    })
}

/// audit-svc's archive route for a tenant, `?keys_lost=true` when the job
/// acknowledged the tenant's keys lost (the trail deleted, not archived).
#[must_use]
pub fn archive_url(audit_svc_url: &str, tenant: Uuid, keys_lost: bool) -> String {
    let base = format!("{audit_svc_url}/internal/tenants/{tenant}/audit-archive");
    if keys_lost { format!("{base}?keys_lost=true") } else { base }
}

/// The tenant's keys destroyed ([`Step::DestroyKeys`]): only once its audit
/// trail is archived, only names [`is_tenant_key`] admits, never one whose
/// eight-hex prefix another tenant still in use shares.
async fn destroy_keys(state: &AppState, job: &JobRow, actor: &AuditActor) -> Result<StepOutcome, StepError> {
    let tenant = job.tenant_id;
    let archived: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM audit_tenant_archives WHERE tenant_id = $1)")
            .bind(tenant)
            .fetch_one(&state.db)
            .await?;
    if !archived {
        return Err(StepError::Failed("the tenant's audit trail is not archived: no key destroyed".to_owned()));
    }
    let region: String = sqlx::query_scalar("SELECT home_region FROM tenants WHERE id = $1")
        .bind(tenant)
        .fetch_one(&state.db)
        .await?;
    let tid8 = KeyRef::tenant_encryption(tenant)
        .as_str()
        .trim_start_matches("T_")
        .trim_end_matches("_ENC")
        .to_owned();
    let sharing: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM tenants WHERE id <> $1 AND replace(id::text, '-', '') LIKE $2 || '%' \
         AND purge_mode IS NULL",
    )
    .bind(tenant)
    .bind(&tid8)
    .fetch_all(&state.db)
    .await?;
    if !sharing.is_empty() {
        return Err(StepError::Failed(format!(
            "the tenant's key prefix {tid8} is shared with tenant(s) {}: its keys are the same names, so none \
             is destroyed (do it by hand, knowing whose they are)",
            sharing.join(", ")
        )));
    }
    let registry: Vec<String> = sqlx::query_scalar("SELECT name FROM kms_keys WHERE tenant_id = $1")
        .bind(tenant)
        .fetch_all(&state.db)
        .await?;
    let epochs: Option<i32> = sqlx::query_scalar("SELECT max(epoch) FROM pki_certificates WHERE tenant_id = $1")
        .bind(tenant)
        .fetch_one(&state.db)
        .await
        .unwrap_or(None);
    let max_epoch = epochs.and_then(|e| u32::try_from(e).ok()).unwrap_or(1).max(1);
    let mut destroyed = Vec::new();
    for name in candidate_keys(tenant, &region, &registry, max_epoch) {
        let key = KeyRef::from_name(name.clone());
        let present = state
            .kms
            .key_exists(&key)
            .await
            .map_err(|e| StepError::Failed(format!("OKMS did not say whether {name} exists: {e}")))?;
        if present {
            require(
                state,
                AuditEntry {
                    tenant_id: state.system_tenant_id,
                    actor: actor.kind.clone(),
                    actor_id: actor.id.clone(),
                    action: AuditAction::KeyDeleted,
                    enclave_id: None,
                    details_plaintext: format!("key={name} tenant={tenant} job={} tenant_purged=true", job.id).into_bytes(),
                },
            )
            .await?;
            match state.kms.delete_key(&key).await {
                Ok(()) => destroyed.push(name.clone()),
                // Gone between the question and the deletion: not destroyed
                // by this step, so not counted (CJ-3, 2026-12-07).
                Err(occam_shared::errors::KmsError::KeyNotFound { .. }) => {}
                Err(e) => return Err(StepError::Failed(format!("OKMS did not destroy {name}: {e}"))),
            }
        }
        sqlx::query("DELETE FROM kms_keys WHERE name = $1 AND (tenant_id = $2 OR tenant_id IS NULL)")
            .bind(&name)
            .bind(tenant)
            .execute(&state.db)
            .await?;
    }
    // A registry row of the tenant not named by the rule is left, and said.
    let left: Vec<String> = sqlx::query_scalar("SELECT name FROM kms_keys WHERE tenant_id = $1")
        .bind(tenant)
        .fetch_all(&state.db)
        .await?;
    if !left.is_empty() {
        return Err(StepError::Failed(format!(
            "registry rows of the tenant outside its key names, not touched: {}",
            left.join(", ")
        )));
    }
    Ok(StepOutcome {
        count: i64::try_from(destroyed.len()).unwrap_or(0),
        detail: if destroyed.is_empty() { "no key left in OKMS".to_owned() } else { destroyed.join(" ") },
    })
}

/// The tenant's OAuth clients (their service accounts) and dashboard users
/// ([`Step::DeleteIdentities`]).
async fn delete_identities(
    state: &AppState,
    job: &JobRow,
    actor: &AuditActor,
    cfg: crate::keycloak_purge::Config,
) -> Result<StepOutcome, StepError> {
    let kc = |e: crate::keycloak_purge::KcError| StepError::Failed(e.to_string());
    let admin = crate::keycloak_purge::Admin::connect(cfg).await.map_err(kc)?;
    let all = admin.users_of(job.tenant_id).await.map_err(kc)?;
    let accounts = crate::keycloak_purge::tenant_service_accounts(&all, job.tenant_id);
    let users = crate::keycloak_purge::tenant_users(&all, job.tenant_id);
    let mut gone = Vec::new();
    // A customer client goes by its service account (the purge client may
    // touch no client, 2026-11-02): without it the client gets no token, and
    // the next deploy deletes the client itself.
    for a in &accounts {
        let client = crate::keycloak_purge::customer_client_of(a).unwrap_or(&a.username).to_owned();
        require(state, step_entry(state, job, actor, &format!("keycloak_client={client}"))).await?;
        admin.delete_user(&a.id).await.map_err(kc)?;
        gone.push(client);
    }
    for u in &users {
        require(state, step_entry(state, job, actor, &format!("keycloak_user={}", u.username))).await?;
        admin.delete_user(&u.id).await.map_err(kc)?;
        gone.push(u.username.clone());
    }
    Ok(StepOutcome {
        count: i64::try_from(gone.len()).unwrap_or(0),
        detail: if gone.is_empty() { "none".to_owned() } else { gone.join(" ") },
    })
}

/// The row marked and the final entry ([`Step::Finish`]).
async fn finish(state: &AppState, job: &JobRow, mode: PurgeMode, actor: &AuditActor) -> Result<StepOutcome, StepError> {
    let (action, what) = match mode {
        PurgeMode::Archive => (AuditAction::TenantArchived, "archived"),
        PurgeMode::Delete => (AuditAction::TenantPurged, "purged"),
    };
    require(
        state,
        AuditEntry {
            tenant_id: state.system_tenant_id,
            actor: actor.kind.clone(),
            actor_id: actor.id.clone(),
            action,
            enclave_id: None,
            details_plaintext: format!("Tenant {what}: id={} job={} mode={}", job.tenant_id, job.id, mode.as_str())
                .into_bytes(),
        },
    )
    .await?;
    sqlx::query(FINISH_SQL)
        .bind(job.tenant_id)
        .bind(mode.as_str())
        .execute(&state.db)
        .await?;
    Ok(StepOutcome { count: 1, detail: format!("tenant {what}") })
}

/// The tenant's row marked purged; in mode `delete` its name is freed
/// (`__purged__<id>`, the name kept in `metadata.purged_name`).
pub const FINISH_SQL: &str = "UPDATE tenants SET purge_mode = $2, purged_at = COALESCE(purged_at, NOW()), \
     metadata = CASE WHEN $2 = 'delete' AND name NOT LIKE '\\_\\_purged\\_\\_%' \
                     THEN COALESCE(metadata, '{}'::jsonb) || jsonb_build_object('purged_name', name) \
                     ELSE metadata END, \
     name = CASE WHEN $2 = 'delete' THEN '__purged__' || id::text ELSE name END \
     WHERE id = $1 AND status = 'deleted'";

#[cfg(test)]
mod claim_tests {
    use super::*;

    #[test]
    fn a_replica_claims_only_the_steps_it_can_run() {
        assert!(steps_not_here(true, true).is_empty(), "a pod claims every step");
        assert_eq!(steps_not_here(false, false), ["delete_identities", "delete_rows"], "a guest");
        assert_eq!(steps_not_here(false, true), ["delete_identities"]);
        assert_eq!(steps_not_here(true, false), ["delete_rows"]);
        // The two steps that wait for a credential are the two the claim
        // leaves out: a third step that waits needs its line in
        // `steps_not_here`.
        let source = include_str!("tenant_purge.rs");
        let body = source.split("\nmod claim_tests").next().unwrap_or_default();
        assert_eq!(body.matches("return Err(StepError::Wait(").count(), 2, "the steps that wait");
        assert!(CLAIM_SQL.contains("AND NOT (step = ANY($2))"));
        // A purge whose keys are lost revokes the credentials with their
        // entries under the system tenant (2026-12-11: 25 credentials
        // refused, the entry impossible under the tenant itself).
        assert!(body.contains("revoke_tenant_credentials(state, tenant, actor, job.keys_lost_acknowledged)"));
        // The claim returns what a job row is read with: a column of
        // `JOB_COLUMNS` missing from its RETURNING stopped every claim in
        // production on 2026-12-11 ("no column found for name:
        // keys_lost_acknowledged"), the jobs left at their first step.
        let returning = CLAIM_SQL.split("RETURNING").nth(1).unwrap_or_default();
        let words = |t: &str| {
            t.split(|c: char| c == ',' || c.is_whitespace())
                .filter(|w| !w.is_empty())
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        assert_eq!(words(returning), words(JOB_COLUMNS), "the claim's RETURNING is JOB_COLUMNS");
        // A step left for another replica is left at once: the replica that
        // leaves it never claims it again, so no minute is owed.
        let wait = body.split("async fn record_wait").nth(1).unwrap_or_default();
        let wait = wait.split("async fn record_failure").next().unwrap_or_default();
        assert!(wait.contains(".bind(HANDOVER_SECS)") && !wait.contains("RETRY_SECS"), "record_wait's lease");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: Uuid = Uuid::from_u128(0xabcd_ef01_2222_4333_8444_5555_6666_7777);

    fn facts() -> PurgeFacts {
        PurgeFacts { tenant_id: T, name: "acme".to_owned(), ..PurgeFacts::default() }
    }

    fn identity(is_admin: bool) -> axum::Extension<AuthIdentity> {
        axum::Extension(AuthIdentity {
            tenant_id: T,
            actor: crate::middleware::auth::ActorKind::Human { subject: "op".to_owned(), client: false },
            is_admin,
        })
    }

    fn body() -> PurgeRequest {
        PurgeRequest {
            mode: PurgeMode::Archive,
            confirm_name: "acme".to_owned(),
            force_recent: false,
            acknowledge_keys_lost: false,
        }
    }

    /// Only an administrator reads an inventory, a job or starts a purge;
    /// an administrator facing an unreachable database gets a 503, never a
    /// purge started on a guess.
    #[tokio::test]
    async fn only_an_administrator_and_never_on_a_failed_read() {
        use crate::rest::mrenclaves::test_state::{status_and_code, with_audit};
        let state = || with_audit(occam_shared::audit_client::AuditClient::accept_all());
        let forbidden = (StatusCode::FORBIDDEN, "OCCAM_ERR_004".to_owned());
        let r = inventory(State(state()), identity(false), Path(T)).await;
        assert_eq!(status_and_code(r).await, forbidden);
        let r = job_status(State(state()), identity(false), Path(T)).await;
        assert_eq!(status_and_code(r).await, forbidden);
        let r = start_purge(State(state()), identity(false), Path(T), Json(body())).await;
        assert_eq!(status_and_code(r).await, forbidden);
        let unread = (StatusCode::SERVICE_UNAVAILABLE, "OCCAM_ERR_012".to_owned());
        let r = start_purge(State(state()), identity(true), Path(T), Json(body())).await;
        assert_eq!(status_and_code(r).await, unread);
        let r = inventory(State(state()), identity(true), Path(T)).await;
        assert_eq!(status_and_code(r).await, unread);
        let r = job_status(State(state()), identity(true), Path(T)).await;
        assert_eq!(status_and_code(r).await, unread);
    }

    #[test]
    fn the_system_and_protected_tenants_are_never_purged() {
        let mut f = facts();
        f.tenant_id = SYSTEM_TENANT_ID;
        assert_eq!(purge_refusal(&f, PurgeMode::Archive, "acme", false).unwrap().0, StatusCode::CONFLICT);
        let mut f = facts();
        f.name = "__system__".to_owned();
        assert!(purge_refusal(&f, PurgeMode::Archive, "__system__", true).is_some());
        let mut f = facts();
        f.tenant_id = DEMO_TENANT_ID;
        assert!(purge_refusal(&f, PurgeMode::Delete, "acme", true).unwrap().1.contains("never purged"));
        let mut f = facts();
        f.protected = vec![T];
        assert!(purge_refusal(&f, PurgeMode::Delete, "acme", true).unwrap().1.contains("never purged"));
        assert!(purge_refusal(&facts(), PurgeMode::Archive, "acme", false).is_none());
    }

    #[test]
    fn the_name_must_be_typed_exactly() {
        for typed in ["", "Acme", "acme ", "acm"] {
            let (code, why) = purge_refusal(&facts(), PurgeMode::Archive, typed, false).expect("refused");
            assert_eq!(code, StatusCode::BAD_REQUEST, "{typed:?}");
            assert!(why.contains("confirm_name"), "{why}");
        }
    }

    #[test]
    fn a_purge_is_final_and_an_archive_may_become_a_deletion() {
        let mut f = facts();
        f.purge_mode = Some("archive".to_owned());
        assert!(purge_refusal(&f, PurgeMode::Archive, "acme", false).is_some());
        assert!(purge_refusal(&f, PurgeMode::Delete, "acme", false).is_none());
        f.purge_mode = Some("delete".to_owned());
        for mode in [PurgeMode::Archive, PurgeMode::Delete] {
            assert!(purge_refusal(&f, mode, "acme", true).is_some());
        }
    }

    #[test]
    fn another_running_mode_and_a_recent_enclave_are_refused() {
        let mut f = facts();
        f.running = Some(PurgeMode::Archive);
        assert!(purge_refusal(&f, PurgeMode::Delete, "acme", false).unwrap().1.contains("running"));
        assert!(purge_refusal(&f, PurgeMode::Archive, "acme", false).is_none(), "the same mode is a repetition");
        let mut f = facts();
        f.recent_enclaves = 2;
        let (code, why) = purge_refusal(&f, PurgeMode::Archive, "acme", false).expect("refused");
        assert_eq!(code, StatusCode::CONFLICT);
        assert!(why.contains("force_recent"), "{why}");
        assert!(purge_refusal(&f, PurgeMode::Archive, "acme", true).is_none());
    }

    #[test]
    fn the_steps_run_in_order_and_delete_rows_only_in_delete() {
        assert!(!Step::of(PurgeMode::Archive).contains(&Step::DeleteRows));
        let delete: Vec<&str> = Step::of(PurgeMode::Delete).into_iter().map(Step::as_str).collect();
        assert_eq!(delete.len(), STEPS.len());
        let at = |name: &str| delete.iter().position(|s| *s == name).unwrap();
        // The tenant-filed entries before the archive; the archive before the
        // keys; the keys before the rows; finish last.
        for before in ["revoke_enclaves", "revoke_certificates", "revoke_credentials", "delete_secrets", "retire_policies", "withdraw_measurements"] {
            assert!(at(before) < at("archive_audit"), "{before}");
        }
        assert!(at("archive_audit") < at("destroy_keys"));
        assert!(at("destroy_keys") < at("delete_rows"));
        assert_eq!(delete.first(), Some(&"soft_delete"));
        assert_eq!(delete.last(), Some(&"finish"));
        assert_eq!(Step::Finish.next(PurgeMode::Archive), None);
        assert_eq!(Step::DeleteIdentities.next(PurgeMode::Archive), Some(Step::Finish));
        assert_eq!(Step::DeleteIdentities.next(PurgeMode::Delete), Some(Step::DeleteRows));
        for s in STEPS {
            assert_eq!(Step::parse(s.as_str()), Some(s));
        }
    }

    #[test]
    fn only_the_tenants_own_key_names_are_destroyed() {
        let tid8 = &T.simple().to_string()[..8];
        for good in [
            format!("T_{tid8}_ENC"),
            format!("T_eu-west-gra_{tid8}_ENC"),
            format!("T_eu-west-gra_{tid8}_HMAC"),
            format!("T_eu-west-gra_{tid8}_WLMAC"),
            format!("T_eu-west-gra_{tid8}_PKI"),
            format!("T_eu-west-gra_{tid8}_E3_PKI"),
        ] {
            assert!(is_tenant_key(&good, T), "{good}");
        }
        for bad in [
            "REGION_eu-west-gra_ROOT_PKI".to_owned(),
            "R_eu-west-gra_ROOT_PKI".to_owned(),
            format!("T_eu-west-gra_{}_ENC", &SYSTEM_TENANT_ID.simple().to_string()[..8]),
            "T_eu-west-gra_00000000_ENC".to_owned(),
            format!("T_eu-west-gra_{tid8}_SIGN"),
            format!("T_EU-WEST-GRA_{tid8}_ENC"),
            format!("T__{tid8}_ENC"),
            format!("T_eu-west-gra_{tid8}_E_PKI"),
            format!("X_eu-west-gra_{tid8}_ENC"),
        ] {
            assert!(!is_tenant_key(&bad, T), "{bad}");
        }
        let names = candidate_keys(T, "eu-west-gra", &["REGION_eu-west-gra_ROOT_PKI".to_owned()], 2);
        assert!(names.iter().all(|n| is_tenant_key(n, T)), "{names:?}");
        assert!(names.contains(&format!("T_eu-west-gra_{tid8}_E2_PKI")), "{names:?}");
        assert!(!names.iter().any(|n| n.starts_with("REGION_")));
    }

    #[test]
    fn a_kind_counts_all_and_lists_some() {
        let rows = vec![("a".to_owned(), "x".to_owned(), 70), ("b".to_owned(), "y".to_owned(), 70)];
        let k = kind_of("secrets", "deleted", rows);
        assert_eq!(k.count, Some(70));
        assert!(k.truncated);
        assert_eq!(k.items.len(), 2);
        let k = kind_of("secrets", "deleted", vec![]);
        assert_eq!(k.count, Some(0));
        assert!(!k.truncated);
        assert!(kind_sql("SELECT 1").contains("count(*) OVER ()"));
    }

    fn job(keys_lost_acknowledged: bool) -> JobRow {
        let now = chrono::Utc::now();
        JobRow {
            id: Uuid::nil(),
            tenant_id: T,
            mode: "delete".to_owned(),
            state: "running".to_owned(),
            step: "revoke_certificates".to_owned(),
            steps: serde_json::json!({}),
            last_error: None,
            attempts: 0,
            requested_by: "op".to_owned(),
            created_at: now,
            updated_at: now,
            finished_at: None,
            keys_lost_acknowledged,
        }
    }

    #[test]
    fn keys_lost_is_accepted_with_delete_only_and_as_the_running_job_has_it() {
        let refused = keys_lost_refusal(PurgeMode::Archive, true, None);
        assert_eq!(refused.map(|(s, _)| s), Some(StatusCode::BAD_REQUEST), "an archive needs the keys");
        assert!(keys_lost_refusal(PurgeMode::Archive, false, None).is_none());
        assert!(keys_lost_refusal(PurgeMode::Delete, true, None).is_none());
        assert!(keys_lost_refusal(PurgeMode::Delete, true, Some(true)).is_none());
        assert!(keys_lost_refusal(PurgeMode::Delete, false, Some(false)).is_none());
        for (asked, running) in [(true, false), (false, true)] {
            let refused = keys_lost_refusal(PurgeMode::Delete, asked, Some(running));
            assert_eq!(refused.map(|(s, _)| s), Some(StatusCode::CONFLICT), "{asked} against {running}");
        }
    }

    #[test]
    fn with_keys_lost_a_tenant_entry_is_filed_under_the_system_tenant_and_names_the_tenant() {
        let actor = AuditActor { kind: ActorType::Admin, id: "op".to_owned() };
        let plain = tenant_entry(&job(false), &actor, AuditAction::SecretDeleted, "secret:x".to_owned());
        assert_eq!(plain.tenant_id, T);
        assert_eq!(plain.details_plaintext, b"secret:x tenant_purged=true".to_vec());
        let lost = tenant_entry(&job(true), &actor, AuditAction::SecretDeleted, "secret:x".to_owned());
        assert_eq!(lost.tenant_id, SYSTEM_TENANT_ID, "nothing seals under the tenant's lost keys");
        assert_eq!(
            String::from_utf8(lost.details_plaintext).unwrap(),
            format!("secret:x tenant_purged=true tenant={T} keys_lost=true")
        );
    }

    #[test]
    fn the_archive_call_asks_for_the_deletion_only_when_the_job_acknowledged_it() {
        let t = Uuid::nil();
        assert_eq!(archive_url("http://a", t, false), format!("http://a/internal/tenants/{t}/audit-archive"));
        assert_eq!(archive_url("http://a", t, true), format!("http://a/internal/tenants/{t}/audit-archive?keys_lost=true"));
    }

    #[test]
    fn a_job_view_names_every_step_of_its_mode() {
        let now = chrono::Utc::now();
        let job = JobRow {
            id: Uuid::nil(),
            tenant_id: T,
            mode: "archive".to_owned(),
            state: "running".to_owned(),
            step: "archive_audit".to_owned(),
            steps: serde_json::json!({"soft_delete": {"count": 1, "detail": "tenant soft-deleted"}}),
            last_error: None,
            attempts: 0,
            requested_by: "op".to_owned(),
            created_at: now,
            updated_at: now,
            finished_at: None,
            keys_lost_acknowledged: false,
        };
        let view = job_view(&job);
        let steps = view["steps"].as_array().unwrap();
        assert_eq!(steps.len(), Step::of(PurgeMode::Archive).len());
        assert_eq!(steps[0]["state"], "done");
        assert_eq!(steps[0]["count"], 1);
        let current = steps.iter().find(|s| s["name"] == "archive_audit").unwrap();
        assert_eq!(current["state"], "running");
        assert_eq!(steps.last().unwrap()["state"], "pending");
    }

    /// The function the `delete` mode calls refuses unless the purge has
    /// reached it, and no service role holds DELETE on an append-only table.
    #[test]
    fn the_rows_go_only_through_the_guarded_function() {
        use occam_shared::schema_fixture::{function, granted, grantees, set};
        const SCHEMA: &str = occam_shared::schema_fixture::SCHEMA;
        let body = function(SCHEMA, "tenant_purge_rows");
        for guard in [
            "t.status = 'deleted'",
            "audit_tenant_archives",
            "kms_keys k WHERE k.tenant_id = p_tenant",
            "j.mode = 'delete' AND j.state = 'running'",
        ] {
            assert!(body.contains(guard), "{guard}");
        }
        assert!(!body.contains("DELETE FROM public.audit_log"), "the audit log is kept");
        assert!(!body.contains("DELETE FROM public.tenants "), "the row is kept");
        assert!(
            body.contains("SECURITY DEFINER\n    SET search_path TO 'pg_catalog', 'public', 'pg_temp'\n    AS $$\nDECLARE"),
            "{body}"
        );
        assert_eq!(granted(SCHEMA, "occam_api_gw", "tenant_purge_jobs"), set(&["SELECT", "INSERT", "UPDATE"]));
        for table in ["revocation_list", "whitelist_signatures", "policy_set_signatures", "release_receipts", "enrolment_credentials"] {
            for role in grantees(SCHEMA, table) {
                assert!(!granted(SCHEMA, &role, table).contains("DELETE"), "{role} may delete from {table}");
            }
        }
    }

    /// S-PURGEGUARD (2026-11-07): the function runs for the purge role
    /// alone (PUBLIC's EXECUTE revoked, no service role granted it), the
    /// function checks the session's role itself, its record is written by
    /// it alone, and nothing that proves a revocation or holds a floor is
    /// among what it deletes.
    #[test]
    fn the_purge_role_alone_runs_it_and_the_proofs_stay() {
        const SCHEMA: &str = occam_shared::schema_fixture::SCHEMA;
        let body = occam_shared::schema_fixture::function(SCHEMA, "tenant_purge_rows");
        assert!(body.contains("IF NOT pg_has_role(session_user, 'occam_purge', 'MEMBER') THEN"));
        let on_it: Vec<String> = occam_shared::schema_fixture::statements(SCHEMA)
            .into_iter()
            .filter(|s| (s.starts_with("GRANT ") || s.starts_with("REVOKE ")) && s.contains(" ON FUNCTION tenant_purge_rows("))
            .collect();
        assert_eq!(
            on_it,
            [
                "REVOKE ALL ON FUNCTION tenant_purge_rows(p_tenant uuid) FROM PUBLIC;",
                "GRANT ALL ON FUNCTION tenant_purge_rows(p_tenant uuid) TO occam_purge;",
            ]
        );
        assert!(occam_shared::schema_fixture::grantees(SCHEMA, "tenant_row_purges").is_empty());
        for kept in [
            "revocation_list",
            "node_revocations",
            "release_receipts",
            "whitelist_epoch_floor",
            "policy_set_epoch_floor",
        ] {
            assert!(!body.contains(&format!("DELETE FROM public.{kept} ")), "{kept} is deleted");
            assert!(!body.contains(&format!("DELETE FROM {kept} ")), "{kept} is deleted");
        }
        assert!(body.contains("DELETE FROM public.agent_certificates WHERE tenant_id = p_tenant AND revoked_at IS NULL;"));
        assert!(body.contains("INSERT INTO public.tenant_row_purges"));
        assert_eq!(PURGE_DB_ROLE, "occam_purge");
    }

    /// S-PURGETEMP (2026-11-10): every SECURITY DEFINER function of the
    /// schema lists `pg_temp` last in its search path and names every
    /// relation it reads or writes with its schema: unlisted, the caller's
    /// temporary schema is searched first, and a temporary table shadowed
    /// the guard.
    #[test]
    fn every_definer_function_qualifies_its_relations_and_lists_pg_temp_last() {
        const SCHEMA: &str = occam_shared::schema_fixture::SCHEMA;
        let mut found = 0;
        for function in occam_shared::schema_fixture::statements(SCHEMA)
            .into_iter()
            .filter(|s| s.starts_with("CREATE FUNCTION ") && s.contains(" SECURITY DEFINER\n"))
        {
            found += 1;
            let at = function.find("AS $$").expect("its body");
            let head = &function[..at];
            assert!(head.contains("SET search_path TO 'pg_catalog', 'public', 'pg_temp'\n"), "{head}");
            let body = &function[at..];
            // A common table expression's name is not a relation of a schema.
            let ctes: Vec<String> = body
                .match_indices("WITH ")
                .map(|(i, _)| body[i + 5..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect())
                .collect();
            for word in ["FROM ", "INTO ", "JOIN ", "UPDATE "] {
                for (i, _) in body.match_indices(word) {
                    let next = &body[i + word.len()..];
                    let ident: String = next.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.').collect();
                    if ident.is_empty()
                        || ctes.contains(&ident)
                        || ident.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                    {
                        continue; // a keyword (`DELETE FROM` is followed by the name; `RETURNING`, ...)
                    }
                    assert!(ident.starts_with("public."), "unqualified `{word}{ident}` in a SECURITY DEFINER function");
                }
            }
        }
        assert!(found >= 2, "the schema's definer functions were not found ({found})");
    }

    /// The purge role's connection: only with its own password, as
    /// `occam_purge`, never as `occam`, through the pinned search path.
    #[test]
    fn the_purge_connection_is_the_purge_roles_own() {
        let none = |_: &str| None::<String>;
        assert!(purge_connect_options_from(none).is_none(), "no password, no pool");
        let only_app = |k: &str| (k == "OCCAM_DB_PASSWORD").then(|| "app".to_owned());
        assert!(purge_connect_options_from(only_app).is_none(), "the application's password used");
        let blank = |k: &str| (k == "OCCAM_PURGE_DB_PASSWORD").then(|| "  ".to_owned());
        assert!(purge_connect_options_from(blank).is_none());
        let set = |k: &str| match k {
            "OCCAM_PURGE_DB_PASSWORD" => Some("ab12".to_owned()),
            "OCCAM_DB_HOST" => Some("db.invalid".to_owned()),
            "OCCAM_DB_CA_CERT" => Some("/etc/occam/db-ca/ca.crt".to_owned()),
            _ => None,
        };
        // S-DEPLOYPW: without the database's CA, no pool; with it, the server
        // verified whatever else is set.
        let no_ca = |k: &str| if k == "OCCAM_DB_CA_CERT" { None } else { set(k) };
        assert!(purge_connect_options_from(no_ca).is_none(), "a pool that verifies no server");
        let options = purge_connect_options_from(set).expect("a pool");
        assert!(matches!(options.get_ssl_mode(), sqlx::postgres::PgSslMode::VerifyFull));
        assert!(format!("{options:?}").contains("/etc/occam/db-ca/ca.crt"), "the CA is not the one given");
        assert_eq!(options.get_username(), PURGE_DB_ROLE);
        assert_eq!(options.get_host(), "db.invalid");
        assert_eq!(options.get_database(), Some("occam"));
        assert!(options.get_options().is_some_and(|o| o.contains("search_path=public")));
    }
}

/// The database half of a purge on a real PostgreSQL: the guarded function
/// of mode `delete`, the final rule of a purge, the row's last update.
///
/// ```sh
/// OCCAM_TEST_DATABASE_URL=postgres://postgres@<host>:5432/postgres \
///     cargo test -p occam-api-gw --bins -- --ignored tenant_purge::pg_integration
/// ```
///
/// Each test makes a database of its own (the function pins its search
/// path to `pg_catalog, public`, as every SECURITY DEFINER function must) and drops it.
#[cfg(test)]
mod pg_integration {
    use super::*;
    use sqlx::postgres::PgPoolOptions;

    const SCHEMA: &str = occam_shared::schema_fixture::SCHEMA;

    /// The migration's statement that starts with `head`.
    fn piece(head: &str) -> String {
        occam_shared::schema_fixture::statements(SCHEMA)
            .into_iter()
            .find(|s| s.starts_with(head))
            .unwrap_or_else(|| panic!("{head}"))
    }

    async fn fixture() -> (sqlx::PgPool, sqlx::PgPool, String) {
        let url = std::env::var("OCCAM_TEST_DATABASE_URL")
            .expect("OCCAM_TEST_DATABASE_URL: this test was asked for and has no database");
        let name = format!("occam_tpurge_{}", Uuid::new_v4().simple());
        let admin = PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connects");
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&admin).await.expect("a database");
        let base = url.rsplit_once('/').map_or(url.as_str(), |(b, _)| b).to_owned();
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&format!("{base}/{name}"))
            .await
            .expect("connects to the new database");
        for stmt in occam_shared::schema_fixture::ddl(SCHEMA) {
            sqlx::query(sqlx::AssertSqlSafe(&*stmt))
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("applying `{}...`: {e}", &stmt[..60.min(stmt.len())]));
        }
        // The purge role, cluster-wide, as the admin migration creates it:
        // tests running at once race on its creation, and the loser's
        // duplicate is the role existing.
        let role = occam_shared::schema_fixture::statements(occam_shared::schema_fixture::ADMIN)
            .into_iter()
            .find(|s| s.starts_with("CREATE ROLE occam_purge "))
            .expect("the admin migration creates the purge role");
        let role_block = format!(
            "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'occam_purge') THEN {role} END IF; END $$"
        );
        if let Err(e) = sqlx::raw_sql(sqlx::AssertSqlSafe(&*role_block)).execute(&pool).await {
            let code = e.as_database_error().and_then(|d| d.code().map(std::borrow::Cow::into_owned));
            assert!(matches!(code.as_deref(), Some("42710" | "23505")), "the purge role: {e}");
        }
        for block in [
            piece("CREATE FUNCTION tenants_purge_is_final()"),
            piece("CREATE TRIGGER trg_tenants_purge_is_final "),
            piece("CREATE FUNCTION tenant_purge_rows("),
        ] {
            sqlx::raw_sql(sqlx::AssertSqlSafe(&*block)).execute(&pool).await.unwrap_or_else(|e| panic!("{e}: {block}"));
        }
        (pool, admin, name)
    }

    async fn drop_db(pool: sqlx::PgPool, admin: sqlx::PgPool, name: String) {
        pool.close().await;
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!("DROP DATABASE IF EXISTS {name}"))).execute(&admin).await;
    }

    async fn a_tenant(pool: &sqlx::PgPool) -> Uuid {
        let tenant = Uuid::new_v4();
        let s = tenant.simple().to_string();
        sqlx::query(
            "INSERT INTO tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref) \
             VALUES ($1, $2, 'eu-west-gra', $3, $4)",
        )
        .bind(tenant)
        .bind(format!("t-{s}"))
        .bind(format!("T_{s}_ENC"))
        .bind(format!("T_{s}_PKI"))
        .execute(pool)
        .await
        .expect("the tenant");
        sqlx::query(
            "INSERT INTO policies (tenant_id, name, tee_types, mrenclave_whitelist_enc, \
             mrsigner_whitelist_enc, created_by) VALUES ($1, 'image-abc', ARRAY['SEV_SNP'], $2, $2, 'test')",
        )
        .bind(tenant)
        .bind(vec![0_u8])
        .execute(pool)
        .await
        .expect("a policy");
        sqlx::query("INSERT INTO mrenclave_whitelist (tenant_id, mrenclave) VALUES ($1, $2)")
            .bind(tenant)
            .bind(vec![7_u8; 48])
            .execute(pool)
            .await
            .expect("a measurement");
        sqlx::query(
            "INSERT INTO audit_log (tenant_id, actor_type, actor_id, action, details_enc, details_size, \
             prev_hmac, hmac, region) VALUES ($1, 'admin', 'op', 'tenant.deleted', $2, 1, $2, $2, 'eu-west-gra')",
        )
        .bind(tenant)
        .bind(vec![1_u8])
        .execute(pool)
        .await
        .expect("an audit entry");
        tenant
    }

    async fn count(pool: &sqlx::PgPool, table: &str, tenant: Uuid) -> i64 {
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {table} WHERE tenant_id = $1")))
            .bind(tenant)
            .fetch_one(pool)
            .await
            .expect("a count")
    }

    async fn purge_rows(pool: &sqlx::PgPool, tenant: Uuid) -> Result<Vec<(String, i64)>, sqlx::Error> {
        sqlx::query_as("SELECT purged_table, purged FROM tenant_purge_rows($1)")
            .bind(tenant)
            .fetch_all(pool)
            .await
    }

    async fn exec(pool: &sqlx::PgPool, sql: &str, tenant: Uuid) {
        sqlx::query(sqlx::AssertSqlSafe(sql)).bind(tenant).execute(pool).await.unwrap_or_else(|e| panic!("{e}: {sql}"));
    }

    /// The rows that prove a revocation or hold a floor, and a release
    /// receipt: one of each for `tenant`, and two agent certificates, one
    /// revoked and one not.
    async fn seed_proofs(pool: &sqlx::PgPool, tenant: Uuid) {
        for sql in [
            "INSERT INTO revocation_list (enclave_id, tenant_id, reason, revoked_by, region) \
             VALUES (gen_random_uuid(), $1, 'admin_revoked', 'op', 'eu-west-gra')",
            "INSERT INTO node_revocations (enclave_id, tenant_id, node_id) VALUES (gen_random_uuid(), $1, 'N_x_0')",
            "INSERT INTO release_receipts (id, tenant_id, enclave_id, result_jti, kid, issued_at, receipt) \
             VALUES (gen_random_uuid(), $1, gen_random_uuid(), gen_random_uuid(), 'k', NOW(), 'r')",
            "INSERT INTO whitelist_epoch_floor (tenant_id, epoch) VALUES ($1, 3)",
            "INSERT INTO policy_set_epoch_floor (tenant_id, epoch) VALUES ($1, 4)",
            "INSERT INTO agent_certificates (serial, enclave_id, tenant_id, region, subject_dn, not_before, \
             not_after, revoked_at, revoke_reason, revoked_by) VALUES (decode(md5(random()::text), 'hex'), gen_random_uuid(), \
             $1, 'eu-west-gra', 'CN=x', NOW(), NOW(), NOW(), 'admin_revoked', 'op')",
            "INSERT INTO agent_certificates (serial, enclave_id, tenant_id, region, subject_dn, not_before, \
             not_after) VALUES (decode(md5(random()::text), 'hex'), gen_random_uuid(), $1, 'eu-west-gra', 'CN=y', NOW(), NOW())",
        ] {
            exec(pool, sql, tenant).await;
        }
    }

    /// What a purge never deletes is there, one row each, and the
    /// certificate not revoked is gone.
    async fn assert_proofs_kept(pool: &sqlx::PgPool, tenant: Uuid) {
        for table in [
            "revocation_list",
            "node_revocations",
            "release_receipts",
            "whitelist_epoch_floor",
            "policy_set_epoch_floor",
            "agent_certificates",
        ] {
            assert_eq!(count(pool, table, tenant).await, 1, "{table} after the purge");
        }
        let revoked: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM agent_certificates WHERE tenant_id = $1 AND revoked_at IS NOT NULL",
        )
        .bind(tenant)
        .fetch_one(pool)
        .await
        .expect("a count");
        assert_eq!(revoked, 1, "the revoked certificate went, or the other stayed");
    }

    /// Stages, as whoever `conn` is, the four facts the guard reads.
    async fn stage_the_four_facts(conn: &mut sqlx::PgConnection, tenant: Uuid) {
        for sql in [
            "UPDATE tenants SET status = 'deleted', deleted_at = NOW() WHERE id = $1",
            "INSERT INTO audit_tenant_archives (tenant_id, rows_resealed, data_keys, chain_key) VALUES ($1, 0, 1, true)",
            "INSERT INTO tenant_purge_jobs (tenant_id, mode, step, requested_by) VALUES ($1, 'delete', 'delete_rows', 'x')",
            "DELETE FROM kms_keys WHERE tenant_id = $1",
        ] {
            sqlx::query(sqlx::AssertSqlSafe(sql)).bind(tenant).execute(&mut *conn).await.unwrap_or_else(|e| panic!("{e}: {sql}"));
        }
    }

    /// S-PURGEGUARD (2026-11-07): a role holding exactly api-gw's and
    /// audit-svc's grants on the four tables of the guard (the services
    /// together, the legacy `occam` of before) writes every one of its four
    /// facts and still deletes nothing: no EXECUTE, and with EXECUTE granted
    /// back by mistake the function refuses its session. A login member of `occam_purge` (what
    /// api-gw's pods connect as) deletes, the proofs stay, and the run is
    /// recorded under its name.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn pg_occam_cannot_satisfy_the_guard() {
        let (pool, admin, name) = fixture().await;
        let tenant = a_tenant(&pool).await;
        seed_proofs(&pool, tenant).await;
        let app = format!("{name}_app");
        let purger = format!("{name}_purge");
        let mut setup = vec![
            format!("CREATE ROLE {app} NOLOGIN"),
            format!("CREATE ROLE {purger} NOLOGIN IN ROLE occam_purge"),
        ];
        let guarded = ["tenants", "kms_keys", "audit_tenant_archives", "tenant_purge_jobs"];
        for service in ["occam_api_gw", "occam_audit"] {
            setup.extend(occam_shared::schema_fixture::grant_statements(SCHEMA, service, &guarded, &app));
        }
        // The function's own grants, as the migration writes them: PUBLIC's
        // EXECUTE revoked, the purge role's granted.
        setup.push(piece("REVOKE ALL ON FUNCTION tenant_purge_rows("));
        setup.push(piece("GRANT ALL ON FUNCTION tenant_purge_rows("));
        for stmt in &setup {
            sqlx::query(sqlx::AssertSqlSafe(stmt.trim_end_matches(';'))).execute(&pool).await.unwrap_or_else(|e| panic!("{e}: {stmt}"));
        }
        // The purge record: no service role holds anything on it, so this
        // test's role holds nothing either.
        let mut conn = pool.acquire().await.expect("a connection");
        sqlx::query(sqlx::AssertSqlSafe(format!("SET SESSION AUTHORIZATION {app}"))).execute(&mut *conn).await.expect("as occam");
        stage_the_four_facts(&mut conn, tenant).await;
        let refused = sqlx::query(DELETE_ROWS_SQL).bind(tenant).execute(&mut *conn).await;
        let e = refused.expect_err("occam ran tenant_purge_rows");
        assert!(e.to_string().contains("permission denied for function"), "{e}");
        sqlx::query("RESET SESSION AUTHORIZATION").execute(&mut *conn).await.expect("reset");
        // EXECUTE granted back by mistake: the function's own check refuses.
        sqlx::query(sqlx::AssertSqlSafe(format!("GRANT EXECUTE ON FUNCTION tenant_purge_rows(UUID) TO {app}")))
            .execute(&mut *conn)
            .await
            .expect("granted");
        sqlx::query(sqlx::AssertSqlSafe(format!("SET SESSION AUTHORIZATION {app}"))).execute(&mut *conn).await.expect("as occam");
        let e = sqlx::query(DELETE_ROWS_SQL).bind(tenant).execute(&mut *conn).await.expect_err("occam purged");
        assert!(e.to_string().contains("only the purge role deletes"), "{e}");
        let written = sqlx::query("INSERT INTO tenant_row_purges (tenant_id, purged_by, purged) VALUES ($1, 'x', '{}')")
            .bind(tenant)
            .execute(&mut *conn)
            .await;
        assert!(written.is_err(), "occam wrote the purge record");
        sqlx::query("RESET SESSION AUTHORIZATION").execute(&mut *conn).await.expect("reset");
        assert_eq!(count(&pool, "policies", tenant).await, 1, "a row went for occam");
        // The purge role's member deletes, and the proofs stay.
        sqlx::query(sqlx::AssertSqlSafe(format!("SET SESSION AUTHORIZATION {purger}"))).execute(&mut *conn).await.expect("as purge");
        let gone: Vec<(String, i64)> = sqlx::query_as(DELETE_ROWS_SQL)
            .bind(tenant)
            .fetch_all(&mut *conn)
            .await
            .expect("the purge role deletes");
        sqlx::query("RESET SESSION AUTHORIZATION").execute(&mut *conn).await.expect("reset");
        drop(conn);
        assert!(gone.iter().any(|(t, n)| t == "policies" && *n == 1), "{gone:?}");
        assert_eq!(count(&pool, "policies", tenant).await, 0);
        assert_proofs_kept(&pool, tenant).await;
        let by: String = sqlx::query_scalar("SELECT purged_by FROM tenant_row_purges WHERE tenant_id = $1")
            .bind(tenant)
            .fetch_one(&pool)
            .await
            .expect("the run recorded");
        assert_eq!(by, purger);
        for stmt in [
            format!("DROP OWNED BY {app}"),
            format!("DROP OWNED BY {purger}"),
        ] {
            let _ = sqlx::query(sqlx::AssertSqlSafe(&*stmt)).execute(&pool).await;
        }
        pool.close().await;
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!("DROP DATABASE IF EXISTS {name}"))).execute(&admin).await;
        for stmt in [format!("DROP ROLE IF EXISTS {app}"), format!("DROP ROLE IF EXISTS {purger}")] {
            let _ = sqlx::query(sqlx::AssertSqlSafe(&*stmt)).execute(&admin).await;
        }
    }

    /// S-PURGETEMP (2026-11-10): the purge role's own session stages the
    /// guard's four facts in TEMPORARY tables named like the real ones, for
    /// a live tenant; the function reads the real tables and refuses.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn pg_temporary_tables_do_not_satisfy_the_guard() {
        let (pool, admin, name) = fixture().await;
        let tenant = a_tenant(&pool).await;
        let purger = format!("{name}_purge");
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE ROLE {purger} NOLOGIN IN ROLE occam_purge")))
            .execute(&pool)
            .await
            .expect("a member of the purge role");
        sqlx::query(sqlx::AssertSqlSafe(format!("GRANT EXECUTE ON FUNCTION tenant_purge_rows(UUID) TO {purger}")))
            .execute(&pool)
            .await
            .expect("execute");
        sqlx::query(sqlx::AssertSqlSafe(format!("GRANT TEMPORARY ON DATABASE {name} TO {purger}"))).execute(&pool).await.expect("temp");
        let mut conn = pool.acquire().await.expect("a connection");
        sqlx::query(sqlx::AssertSqlSafe(format!("SET SESSION AUTHORIZATION {purger}"))).execute(&mut *conn).await.expect("as purge");
        for sql in [
            "CREATE TEMPORARY TABLE tenants (id UUID, status TEXT)",
            "CREATE TEMPORARY TABLE audit_tenant_archives (tenant_id UUID)",
            "CREATE TEMPORARY TABLE kms_keys (tenant_id UUID)",
            "CREATE TEMPORARY TABLE tenant_purge_jobs (tenant_id UUID, mode TEXT, state TEXT)",
        ] {
            sqlx::query(sqlx::AssertSqlSafe(sql)).execute(&mut *conn).await.unwrap_or_else(|e| panic!("{e}: {sql}"));
        }
        for sql in [
            "INSERT INTO tenants VALUES ($1, 'deleted')",
            "INSERT INTO audit_tenant_archives VALUES ($1)",
            "INSERT INTO tenant_purge_jobs VALUES ($1, 'delete', 'running')",
        ] {
            sqlx::query(sqlx::AssertSqlSafe(sql)).bind(tenant).execute(&mut *conn).await.unwrap_or_else(|e| panic!("{e}: {sql}"));
        }
        let refused = sqlx::query(DELETE_ROWS_SQL).bind(tenant).execute(&mut *conn).await;
        let e = refused.expect_err("temporary tables satisfied the guard");
        assert!(e.to_string().contains("is not ready for the deletion"), "{e}");
        sqlx::query("RESET SESSION AUTHORIZATION").execute(&mut *conn).await.expect("reset");
        drop(conn);
        assert_eq!(count(&pool, "policies", tenant).await, 1, "a live tenant's rows went");
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!("DROP OWNED BY {purger}"))).execute(&pool).await;
        pool.close().await;
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!("DROP DATABASE IF EXISTS {name}"))).execute(&admin).await;
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!("DROP ROLE IF EXISTS {purger}"))).execute(&admin).await;
    }

    /// `tenant_purge_rows` refuses until the tenant is deleted, its trail
    /// archived, its keys gone and a `delete` job runs; then it deletes the
    /// tenant's rows and keeps its audit log, its row and the other tenants'.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn pg_the_rows_go_only_when_the_purge_reached_them() {
        let (pool, admin, name) = fixture().await;
        let tenant = a_tenant(&pool).await;
        let other = a_tenant(&pool).await;
        seed_proofs(&pool, tenant).await;
        assert!(purge_rows(&pool, tenant).await.is_err(), "an active tenant's rows went");
        exec(&pool, "UPDATE tenants SET status = 'deleted', deleted_at = NOW() WHERE id = $1", tenant).await;
        assert!(purge_rows(&pool, tenant).await.is_err(), "no archive, and the rows went");
        exec(
            &pool,
            "INSERT INTO audit_tenant_archives (tenant_id, rows_resealed, data_keys, chain_key) VALUES ($1, 0, 1, true)",
            tenant,
        )
        .await;
        exec(
            &pool,
            "INSERT INTO tenant_purge_jobs (tenant_id, mode, step, requested_by) VALUES ($1, 'archive', 'finish', 'op')",
            tenant,
        )
        .await;
        assert!(purge_rows(&pool, tenant).await.is_err(), "an archive job, and the rows went");
        exec(&pool, "UPDATE tenant_purge_jobs SET state = 'done' WHERE tenant_id = $1", tenant).await;
        exec(
            &pool,
            "INSERT INTO tenant_purge_jobs (tenant_id, mode, step, requested_by) VALUES ($1, 'delete', 'delete_rows', 'op')",
            tenant,
        )
        .await;
        exec(
            &pool,
            "INSERT INTO kms_keys (name, okms_type, scope, tenant_id, region) \
             VALUES ('T_x_ENC', 'oct', 'tenant', $1, 'eu-west-gra')",
            tenant,
        )
        .await;
        assert!(purge_rows(&pool, tenant).await.is_err(), "a key left, and the rows went");
        exec(&pool, "DELETE FROM kms_keys WHERE tenant_id = $1", tenant).await;
        let gone = purge_rows(&pool, tenant).await.expect("the rows go");
        assert!(gone.iter().any(|(t, n)| t == "policies" && *n == 1), "{gone:?}");
        assert!(gone.iter().any(|(t, n)| t == "mrenclave_whitelist" && *n == 1), "{gone:?}");
        assert_eq!(count(&pool, "policies", tenant).await, 0);
        assert_eq!(count(&pool, "mrenclave_whitelist", tenant).await, 0);
        assert_eq!(count(&pool, "audit_log", tenant).await, 1, "the audit log is kept");
        assert_proofs_kept(&pool, tenant).await;
        assert_eq!(count(&pool, "policies", other).await, 1, "another tenant's rows went");
        let row: i64 = sqlx::query_scalar("SELECT count(*) FROM tenants WHERE id = $1")
            .bind(tenant)
            .fetch_one(&pool)
            .await
            .expect("a count");
        assert_eq!(row, 1, "the tenant's row is kept");
        drop_db(pool, admin, name).await;
    }

    /// The row's last update marks it, frees its name in mode `delete`, and
    /// the purge is final: no restore, no return to an archive.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn pg_a_purge_is_final() {
        let (pool, admin, name) = fixture().await;
        let tenant = a_tenant(&pool).await;
        sqlx::query(FINISH_SQL).bind(tenant).bind("archive").execute(&pool).await.expect("runs");
        let mode: Option<String> = sqlx::query_scalar("SELECT purge_mode FROM tenants WHERE id = $1")
            .bind(tenant)
            .fetch_one(&pool)
            .await
            .expect("read");
        assert_eq!(mode, None, "an active tenant was marked purged");
        exec(&pool, "UPDATE tenants SET status = 'deleted' WHERE id = $1", tenant).await;
        sqlx::query(FINISH_SQL).bind(tenant).bind("archive").execute(&pool).await.expect("archived");
        for refused in [
            "UPDATE tenants SET status = 'active' WHERE id = $1",
            "UPDATE tenants SET purge_mode = NULL WHERE id = $1",
        ] {
            // The trigger's own refusal: the CHECK alone also refuses a
            // purged tenant made active, which hid a trigger without that
            // rule (its watch case MISSED until this read the message).
            let e = sqlx::query(refused).bind(tenant).execute(&pool).await.expect_err(refused);
            assert!(e.to_string().contains("the purge is final"), "{refused}: {e}");
        }
        let before: String = sqlx::query_scalar("SELECT name FROM tenants WHERE id = $1")
            .bind(tenant)
            .fetch_one(&pool)
            .await
            .expect("read");
        sqlx::query(FINISH_SQL).bind(tenant).bind("delete").execute(&pool).await.expect("deleted for good");
        let (now, kept): (String, Option<String>) =
            sqlx::query_as("SELECT name, metadata->>'purged_name' FROM tenants WHERE id = $1")
                .bind(tenant)
                .fetch_one(&pool)
                .await
                .expect("read");
        assert_eq!(now, format!("__purged__{tenant}"));
        assert_eq!(kept.as_deref(), Some(before.as_str()));
        assert!(
            sqlx::query("UPDATE tenants SET purge_mode = 'archive' WHERE id = $1")
                .bind(tenant)
                .execute(&pool)
                .await
                .is_err(),
            "a deletion went back to an archive"
        );
        drop_db(pool, admin, name).await;
    }
}
