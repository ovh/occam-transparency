//! Which measurements and enclaves run on a published firmware, and the
//! unpublication of a superseded one (FW-RETIRE, 2026-11-28, the user's
//! request).
//!
//! ```text
//! GET    /api/v1/firmware/:sha256/usage   - who uses it (a tenant: its own)
//! DELETE /api/v1/firmware/:sha256         - administrator: unpublish it
//! ```
//!
//! # What "uses" means, read from data the service already holds
//!
//! 1. the whitelist rows whose `source_ref` names this firmware's SHA-256
//!    (`mrenclaves::firmware_sha256_of`, the one reader of what `/compute`
//!    writes: TDX rows since 2026-10-02, SEV-SNP rows since 2026-11-28);
//! 2. the enclaves, not revoked, whose newest PASSING result names one of
//!    those measurements (`mrenclaves::NEWEST_PASS_JOIN`, the count the
//!    measurement listing and the cleanup plan read);
//! 3. apart, never guessed: the rows that name NO firmware and whose TEE is
//!    this firmware's (a SEV-SNP `build` row computed before 2026-11-28, read
//!    by its sentence; any other row by the TEE of the enclaves that run it).
//!    One of them may have been computed with this firmware, or with
//!    another: the service cannot tell, and says so. A row naming no
//!    firmware whose TEE nothing tells is counted, not listed.
//!
//! # In service
//!
//! A firmware is in service while a launch profile names it (its `profiles`,
//! which a re-publication replaces) or while it is the newest published for
//! its TEE: the last firmware of a TEE is never unpublished.
//!
//! # Unpublishing
//!
//! Refused (409, naming why) while the firmware is in service, while any
//! whitelist row of any tenant names it, and while rows naming no firmware
//! of its TEE exist unless the request acknowledges them
//! (`?acknowledge_not_recorded=true`). The order the documentation gives:
//! the replacements attest, the old measurements are withdrawn, then the
//! firmware is unpublished. The DELETE carries the first two conditions in
//! its own `WHERE`, so a row written between the read and the delete stops
//! it. Audited first (`firmware.unpublished`, under the system tenant).
//!
//! Written on the workstation on 2026-11-28: built and tested in WSL, not
//! built on the server, not deployed.

use std::collections::{BTreeSet, HashMap};

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use occam_shared::audit_client::AuditEntry;
use occam_shared::{AuditAction, OccamErrorCode};

use crate::middleware::auth::{AuditActor, AuthIdentity};
use crate::middleware::tenant_ctx::TenantCtx;
use crate::rest::error_response;
use crate::rest::firmware::{published_entry, FirmwareEntry};
use crate::rest::mrenclaves::{
    firmware_sha256_of, result_measurement, to_hex, FIRMWARE_SHA256_MARKER, NEWEST_PASS_JOIN,
};
use crate::AppState;

/// Whether this firmware is the newest published for its TEE.
pub const NEWEST_SQL: &str = "SELECT NOT EXISTS (SELECT 1 FROM published_firmware n \
     WHERE n.tee_type = f.tee_type AND n.published_at > f.published_at) \
     FROM published_firmware f WHERE f.sha256 = $1";

/// The whitelist rows that name this firmware (`$2`, its SHA-256 in
/// lowercase hex; `$3`, the marker), and those that name no firmware at all;
/// the rows naming another firmware are left out by the database.
///
/// # The reading is [`firmware_sha256_of`]'s, restated in SQL
///
/// `substring(source_ref from strpos(source_ref, $3) + char_length($3) for
/// 65)` is the 65 characters after the FIRST marker (`strpos` answers the
/// first occurrence, as `split_once` does). A row names `$2` when a marker
/// exists and those characters are `$2` followed by the end of the text or a
/// character that is no hexadecimal digit of either case; it names a
/// firmware at all when they are 64 lowercase hexadecimal characters
/// followed likewise. In PostgreSQL's regular expressions `$` is the end of
/// the text only and a bracket expression matches a newline, as the Rust
/// reads them; 64 characters of `[0-9a-f]` are 64 bytes, so counting
/// characters here and bytes there reads the same rows. `$2` goes into a
/// pattern: it is the hex of a SHA-256 this service encoded, never a
/// caller's text.
///
/// Until 2026-12-05 both statements looked for the marker and the hex with
/// one `strpos`, the firmware named ANYWHERE in the text: a row naming two firmwares
/// was held by the unpublication's guard for the second while the usage
/// showed it under the first. `pg_integration_the_sql_reads_a_row_as_the_reader_does`
/// holds both statements to the Rust over `mrenclaves::FIRMWARE_NAMING_CASES`.
pub const ROWS_SQL: &str = "SELECT tenant_id, mrenclave, source, source_ref, created_at \
     FROM mrenclave_whitelist WHERE ($1::uuid IS NULL OR tenant_id = $1) \
       AND (source_ref IS NULL OR strpos(source_ref, $3::text) = 0 \
            OR substring(source_ref from strpos(source_ref, $3::text) + char_length($3::text) for 65) \
               ~ ('^' || $2::text || '([^0-9A-Fa-f]|$)') \
            OR substring(source_ref from strpos(source_ref, $3::text) + char_length($3::text) for 65) \
               !~ '^[0-9a-f]{64}([^0-9A-Fa-f]|$)') \
     ORDER BY tenant_id, created_at DESC";

/// The enclaves, not revoked, and their newest passing result.
pub const ENCLAVES_SQL_HEAD: &str = "SELECT e.id, e.tenant_id, e.node_id, e.status, e.tee_type, lp.jwt FROM enclaves e";

/// The unpublication, guarded: no launch profile names it, a newer firmware
/// of its TEE exists, and no whitelist row names it (`$2` its SHA-256 in
/// lowercase hex, `$3` the marker: [`ROWS_SQL`]'s reading of "names it",
/// which is [`firmware_sha256_of`]'s). A row written between the read and
/// this statement leaves the firmware in place (0 rows).
pub const UNPUBLISH_SQL: &str = "DELETE FROM published_firmware f WHERE f.sha256 = $1 \
       AND cardinality(f.profiles) = 0 \
       AND EXISTS (SELECT 1 FROM published_firmware n \
                    WHERE n.tee_type = f.tee_type AND n.published_at > f.published_at) \
       AND NOT EXISTS (SELECT 1 FROM mrenclave_whitelist w \
                        WHERE strpos(w.source_ref, $3::text) > 0 \
                          AND substring(w.source_ref from strpos(w.source_ref, $3::text) + char_length($3::text) for 65) \
                              ~ ('^' || $2::text || '([^0-9A-Fa-f]|$)')) \
     RETURNING f.name";

/// What a SEV-SNP `build` row's sentence starts with (`mrenclaves::provenance`):
/// such a row naming no firmware was computed by a service older than
/// 2026-11-28, with SOME SEV-SNP firmware.
const SNP_BUILD_PREFIX: &str = "computed by api-gw: firmware ";

/// A caller who is not an administrator.
const ADMIN_ONLY: &str = concat!(
    "Unpublishing a firmware is reserved to an administrator: it is served to ",
    "every tenant and every Relying Party."
);
/// A path that is not an address.
const ADDRESS_FORM: &str = "a firmware is addressed by its SHA-256: 64 hexadecimal characters";
/// Nothing published at that address.
const NOT_PUBLISHED: &str = concat!(
    "No firmware with this SHA-256 is published by this control plane. ",
    "GET /.well-known/firmware lists the ones that are."
);
/// The guarded DELETE changed nothing although the read allowed it.
const RACED: &str = concat!(
    "the firmware was not unpublished: a launch profile, a newer firmware or a ",
    "whitelist row changed while the request was decided. Read its usage again."
);

/// Where a firmware stands, as the Firmware tab shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FirmwareStatus {
    /// A launch profile names it, or it is the newest of its TEE.
    InService,
    /// Superseded, and a whitelist row still names it.
    SupersededInUse,
    /// Superseded, and no whitelist row names it.
    SupersededUnused,
}

impl FirmwareStatus {
    /// Every value, in the documentation's order.
    pub const ALL: [Self; 3] = [Self::InService, Self::SupersededInUse, Self::SupersededUnused];

    /// The wire spelling, as serde writes it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InService => "in_service",
            Self::SupersededInUse => "superseded_in_use",
            Self::SupersededUnused => "superseded_unused",
        }
    }
}

/// One whitelist row in a firmware's usage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UsageMeasurement {
    /// The row's tenant.
    pub tenant_id: Uuid,
    /// The measurement, lowercase hex.
    pub measurement: String,
    /// `build` or `observed`; `null` for a row written before provenance.
    pub source: Option<String>,
    /// The sentence the service wrote for the row.
    pub source_ref: Option<String>,
    /// When the row was approved.
    pub approved_at: DateTime<Utc>,
    /// The tenant's policies, not retired, listing this measurement (an
    /// image's is `image-<id>`); `null` when they could not be read (a
    /// tenant whose sealed whitelists cannot be opened now).
    pub policies: Option<Vec<String>>,
    /// The enclaves, not revoked, whose newest passing result names it.
    pub enclaves_using: i64,
}

/// One enclave running a measurement of a firmware's usage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UsageEnclave {
    /// The enclave.
    pub enclave_id: Uuid,
    /// Its tenant.
    pub tenant_id: Uuid,
    /// Its node id.
    pub node_id: String,
    /// `enrolled`, `verified` or `stale`.
    pub status: String,
    /// Its TEE type, as stored.
    pub tee_type: String,
    /// The measurement its newest passing result names.
    pub measurement: String,
}

/// Whether the firmware may be unpublished now, for an administrator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnpublishVerdict {
    /// `DELETE /firmware/{sha256}` would be accepted as it stands (without
    /// `acknowledge_not_recorded`).
    pub allowed: bool,
    /// Accepted only with `?acknowledge_not_recorded=true`: rows naming no
    /// firmware of its TEE exist and nothing else stops it.
    pub needs_acknowledgement: bool,
    /// Why not, as the 409 would say it; `null` when allowed.
    pub refusal: Option<String>,
}

/// The answer of `GET /api/v1/firmware/{sha256}/usage`.
#[derive(Debug, Clone, Serialize)]
pub struct FirmwareUsage {
    /// The firmware, as `GET /.well-known/firmware` lists it.
    pub firmware: FirmwareEntry,
    /// Where it stands: [`FirmwareStatus`]. For a tenant's caller, read on
    /// its own rows.
    pub status: FirmwareStatus,
    /// It is the newest published firmware of its TEE.
    pub newest_for_tee: bool,
    /// The whitelist rows that name it.
    pub measurements: Vec<UsageMeasurement>,
    /// The enclaves running one of those measurements.
    pub enclaves: Vec<UsageEnclave>,
    /// The rows of its TEE that name no firmware: computed with this
    /// firmware or another, which the service cannot tell.
    pub not_recorded_measurements: Vec<UsageMeasurement>,
    /// The enclaves running one of those.
    pub not_recorded_enclaves: Vec<UsageEnclave>,
    /// Rows naming no firmware whose TEE nothing tells (no SEV-SNP build
    /// sentence, no enclave running them): counted, not listed.
    pub not_recorded_unattributed: i64,
    /// For an administrator, whether the DELETE would be accepted; `null`
    /// for a tenant's caller, who reads its own rows only.
    pub unpublish: Option<UnpublishVerdict>,
}

/// The answer of `DELETE /api/v1/firmware/{sha256}`.
#[derive(Debug, Serialize)]
pub struct UnpublishFirmwareResponse {
    /// The SHA-256 that is no longer served.
    pub sha256: String,
    /// Its name.
    pub name: String,
    /// Always `true`: a refusal is a 409.
    pub unpublished: bool,
}

/// The query of `DELETE /api/v1/firmware/{sha256}`.
#[derive(Debug, Default, Deserialize)]
pub struct UnpublishQuery {
    /// The administrator read the rows naming no firmware of its TEE and
    /// knows none was computed with this firmware.
    #[serde(default)]
    pub acknowledge_not_recorded: bool,
}

/// How one whitelist row relates to the firmware.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RowClass {
    /// It names this firmware.
    Recorded,
    /// It names none, and its TEE is this firmware's.
    NotRecorded,
    /// It names none, and nothing tells its TEE.
    Unattributed,
    /// It names another firmware, or none and another TEE.
    Other,
}

/// A TEE type as stored, its CPU half, one spelling: `SEV-SNP` and
/// `SEV_SNP_WITH_NVIDIA_GPU` are `SEV_SNP`.
fn cpu_tee(stored: &str) -> String {
    let t = stored.replace('-', "_").to_ascii_uppercase();
    t.strip_suffix("_WITH_NVIDIA_GPU").map_or_else(|| t.clone(), str::to_owned)
}

/// The one rule (module doc): a row and the TEEs of the enclaves running its
/// measurement, against this firmware.
fn classify(source_ref: Option<&str>, this_sha: &str, fw_tee: &str, running: &[String]) -> RowClass {
    match source_ref.and_then(firmware_sha256_of) {
        Some(sha) if sha == this_sha => RowClass::Recorded,
        Some(_) => RowClass::Other,
        None => {
            let tee = if source_ref.is_some_and(|s| s.starts_with(SNP_BUILD_PREFIX)) {
                Some("SEV_SNP".to_owned())
            } else {
                running.first().map(|t| cpu_tee(t))
            };
            match tee {
                Some(t) if t == cpu_tee(fw_tee) => RowClass::NotRecorded,
                Some(_) => RowClass::Other,
                None => RowClass::Unattributed,
            }
        }
    }
}

/// Where the firmware stands, from what was read.
#[must_use]
const fn status_of(in_service: bool, recorded_rows: usize) -> FirmwareStatus {
    if in_service {
        FirmwareStatus::InService
    } else if recorded_rows > 0 {
        FirmwareStatus::SupersededInUse
    } else {
        FirmwareStatus::SupersededUnused
    }
}

/// Why an unpublication is refused, or `None`, in the order a person fixes
/// it: the profiles, then the newest, then the rows, then the rows naming no
/// firmware (which only an acknowledgement passes).
fn unpublish_refusal(
    profiles: &[String],
    newest_for_tee: bool,
    tee: &str,
    recorded: &[UsageMeasurement],
    enclaves: usize,
    not_recorded: usize,
    acknowledged: bool,
) -> Option<String> {
    if !profiles.is_empty() {
        let names = profiles.join(", ");
        return Some(format!(
            "in service: the launch profiles {names} name this firmware. Publish their new firmware with these profiles and this one again without them first"
        ));
    }
    if newest_for_tee {
        return Some(format!(
            "in service: it is the newest published {tee} firmware. A firmware is unpublished only once a newer one of its TEE is published"
        ));
    }
    if !recorded.is_empty() {
        let mut tenants: Vec<String> = recorded.iter().map(|m| m.tenant_id.to_string()).collect();
        tenants.sort_unstable();
        tenants.dedup();
        let shown: Vec<String> = recorded.iter().take(5).map(|m| m.measurement.chars().take(16).collect()).collect();
        return Some(format!(
            "still used: {} whitelist rows of {} tenants ({}) name it, run by {enclaves} enclaves (measurements {}...). Let their replacements attest, withdraw these measurements, then unpublish",
            recorded.len(),
            tenants.len(),
            tenants.join(", "),
            shown.join(", ")
        ));
    }
    if not_recorded > 0 && !acknowledged {
        return Some(format!(
            "{not_recorded} {tee} whitelist rows name no firmware (computed before the firmware was recorded): one may have been computed with this one. Read them in GET /api/v1/firmware/{{sha256}}/usage, then send acknowledge_not_recorded=true"
        ));
    }
    None
}

/// A SHA-256 named in a path: 64 hexadecimal characters, either case.
fn parse_address(text: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    hex::decode_to_slice(text, &mut out).ok()?;
    Some(out)
}

/// One enclave as [`ENCLAVES_SQL_HEAD`] reads it.
#[derive(Debug, sqlx::FromRow)]
struct EnclaveRow {
    id: Uuid,
    tenant_id: Uuid,
    node_id: String,
    status: String,
    tee_type: String,
    jwt: String,
}

/// One whitelist row as [`ROWS_SQL`] reads it.
type WhitelistRow = (Uuid, Vec<u8>, Option<String>, Option<String>, DateTime<Utc>);

/// Every read, then the answer; `scope` `None` for the whole fleet. `None`
/// when nothing is published at `address`.
async fn read_usage(
    state: &AppState,
    address: [u8; 32],
    scope: Option<Uuid>,
    administrator: bool,
    acknowledged: bool,
) -> Result<Option<FirmwareUsage>, String> {
    let Some(firmware) = published_entry(&state.db, &state.issuer, &address).await.map_err(|e| e.to_string())?
    else {
        return Ok(None);
    };
    let newest: bool = sqlx::query_scalar(NEWEST_SQL)
        .bind(address.as_slice())
        .fetch_one(&state.db)
        .await
        .map_err(|e| e.to_string())?;
    let rows: Vec<WhitelistRow> = sqlx::query_as(ROWS_SQL)
        .bind(scope)
        .bind(&firmware.sha256)
        .bind(FIRMWARE_SHA256_MARKER)
        .fetch_all(&state.db)
        .await
        .map_err(|e| e.to_string())?;
    let sql = format!(
        "{ENCLAVES_SQL_HEAD} {NEWEST_PASS_JOIN} WHERE ($1::uuid IS NULL OR e.tenant_id = $1) \
         AND e.status <> 'revoked' AND lp.jwt IS NOT NULL ORDER BY e.tenant_id, e.node_id"
    );
    let enclaves: Vec<EnclaveRow> = sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
        .bind(scope)
        .fetch_all(&state.db)
        .await
        .map_err(|e| e.to_string())?;

    let mut running: HashMap<(Uuid, String), Vec<UsageEnclave>> = HashMap::new();
    for e in enclaves {
        let Some(m) = result_measurement(&e.jwt) else { continue };
        running.entry((e.tenant_id, m.clone())).or_default().push(UsageEnclave {
            enclave_id: e.id,
            tenant_id: e.tenant_id,
            node_id: e.node_id,
            status: e.status,
            tee_type: e.tee_type,
            measurement: m,
        });
    }

    let mut usage = Assembled::default();
    let mut tenants: BTreeSet<Uuid> = BTreeSet::new();
    for (tenant_id, bytes, source, source_ref, approved_at) in rows {
        let measurement = to_hex(&bytes);
        let users = running.get(&(tenant_id, measurement.clone())).cloned().unwrap_or_default();
        let tees: Vec<String> = users.iter().map(|u| u.tee_type.clone()).collect();
        let class = classify(source_ref.as_deref(), &firmware.sha256, &firmware.tee_type, &tees);
        let row = UsageMeasurement {
            tenant_id,
            measurement,
            source,
            source_ref,
            approved_at,
            policies: None,
            enclaves_using: i64::try_from(users.len()).unwrap_or(i64::MAX),
        };
        match class {
            RowClass::Recorded => {
                tenants.insert(tenant_id);
                usage.recorded.push(row);
                usage.recorded_enclaves.extend(users);
            }
            RowClass::NotRecorded => {
                tenants.insert(tenant_id);
                usage.not_recorded.push(row);
                usage.not_recorded_enclaves.extend(users);
            }
            RowClass::Unattributed => usage.unattributed += 1,
            RowClass::Other => {}
        }
    }
    fill_policies(state, &tenants, &mut usage).await;
    let in_service = !firmware.profiles.is_empty() || newest;
    let unpublish = administrator.then(|| verdict(&firmware, newest, &usage, acknowledged));
    Ok(Some(FirmwareUsage {
        status: status_of(in_service, usage.recorded.len()),
        newest_for_tee: newest,
        measurements: usage.recorded,
        enclaves: usage.recorded_enclaves,
        not_recorded_measurements: usage.not_recorded,
        not_recorded_enclaves: usage.not_recorded_enclaves,
        not_recorded_unattributed: usage.unattributed,
        unpublish,
        firmware,
    }))
}

/// The policy names, per tenant read; a tenant whose sealed whitelists
/// cannot be opened leaves its rows' `policies` null, never empty.
async fn fill_policies(state: &AppState, tenants: &BTreeSet<Uuid>, usage: &mut Assembled) {
    for tenant in tenants {
        let Ok(policies) = crate::rest::policies::policy_measurements(state, Some(*tenant)).await else {
            continue;
        };
        for row in usage.recorded.iter_mut().chain(usage.not_recorded.iter_mut()) {
            if row.tenant_id != *tenant {
                continue;
            }
            let names: Vec<String> = policies
                .iter()
                .filter(|p| !p.retired)
                .filter(|p| {
                    p.mrenclaves
                        .as_ref()
                        .is_some_and(|l| l.iter().any(|x| x.eq_ignore_ascii_case(&row.measurement)))
                })
                .map(|p| p.name.clone())
                .collect();
            row.policies = Some(names);
        }
    }
}

/// The administrator's verdict: as it stands, and with the acknowledgement.
fn verdict(firmware: &FirmwareEntry, newest: bool, usage: &Assembled, acknowledged: bool) -> UnpublishVerdict {
    let refusal = |ack: bool| {
        unpublish_refusal(
            &firmware.profiles,
            newest,
            &firmware.tee_type,
            &usage.recorded,
            usage.recorded_enclaves.len(),
            usage.not_recorded.len(),
            ack,
        )
    };
    let (plain, acked) = (refusal(false), refusal(true));
    UnpublishVerdict {
        allowed: plain.is_none() || (acknowledged && acked.is_none()),
        needs_acknowledgement: plain.is_some() && acked.is_none(),
        refusal: if acknowledged { acked } else { plain },
    }
}

/// The groups [`read_usage`] fills.
#[derive(Default)]
struct Assembled {
    recorded: Vec<UsageMeasurement>,
    recorded_enclaves: Vec<UsageEnclave>,
    not_recorded: Vec<UsageMeasurement>,
    not_recorded_enclaves: Vec<UsageEnclave>,
    unattributed: i64,
}

/// `GET /api/v1/firmware/{sha256}/usage`.
///
/// An administrator reads every tenant's rows (or the tenant `?tenant_id=`
/// names); a tenant's caller its own. 404 for nothing published, 400 for a
/// path that is not a SHA-256, 503 when a read fails.
pub async fn firmware_usage(
    State(state): State<AppState>,
    tenant_ctx: Extension<TenantCtx>,
    identity: Extension<AuthIdentity>,
    Path(sha256_hex): Path<String>,
    Query(params): Query<crate::rest::scope::TenantFilter>,
) -> Response {
    let Some(address) = parse_address(&sha256_hex) else {
        return error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, ADDRESS_FORM);
    };
    let scope = crate::rest::scope::listing_scope(Some(&identity), tenant_ctx.tenant_id, params.tenant_id);
    // The verdict is the fleet's: an administrator narrowed to one tenant
    // reads that tenant's rows, so no verdict is given then.
    let administrator = identity.is_admin && scope.is_none();
    match read_usage(&state, address, scope, administrator, false).await {
        Ok(Some(usage)) => (StatusCode::OK, Json(usage)).into_response(),
        Ok(None) => error_response(StatusCode::NOT_FOUND, OccamErrorCode::ResourceNotFound, NOT_PUBLISHED),
        Err(e) => crate::rest::read_unavailable("firmware's usage", &e),
    }
}

/// `DELETE /api/v1/firmware/{sha256}` - unpublish a superseded firmware.
/// Administrators only.
///
/// Checked in this order: the caller (403), the path (400); then the audit
/// entry, filed under the system tenant, and nothing without it (503
/// `OCCAM_ERR_016`); then what is published and who uses it (404, 409 naming
/// why: [`unpublish_refusal`]); then the guarded DELETE (409 when something
/// changed meanwhile).
pub async fn unpublish_firmware(
    State(state): State<AppState>,
    identity: Extension<AuthIdentity>,
    Path(sha256_hex): Path<String>,
    Query(q): Query<UnpublishQuery>,
) -> Response {
    if !identity.is_admin {
        return error_response(StatusCode::FORBIDDEN, OccamErrorCode::InsufficientRole, ADMIN_ONLY);
    }
    let Some(address) = parse_address(&sha256_hex) else {
        return error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, ADDRESS_FORM);
    };
    let actor = crate::middleware::auth::audit_actor(Some(&identity.0), identity.tenant_id);
    let entry = unpublication_entry(state.system_tenant_id, &actor, &address, q.acknowledge_not_recorded);
    if state.audit_client.require(entry).await.is_err() {
        return crate::rest::audit_unavailable();
    }
    let usage = match read_usage(&state, address, None, true, q.acknowledge_not_recorded).await {
        Ok(Some(usage)) => usage,
        Ok(None) => {
            return error_response(StatusCode::NOT_FOUND, OccamErrorCode::ResourceNotFound, NOT_PUBLISHED)
        }
        Err(e) => return crate::rest::read_unavailable("firmware's usage", &e),
    };
    if let Some(refusal) = usage.unpublish.as_ref().and_then(|v| (!v.allowed).then(|| v.refusal.clone())) {
        let message = refusal.unwrap_or_else(|| RACED.to_owned());
        return error_response(StatusCode::CONFLICT, OccamErrorCode::ValidationFailed, &message);
    }
    let deleted: Result<Option<String>, _> = sqlx::query_scalar(UNPUBLISH_SQL)
        .bind(address.as_slice())
        .bind(&usage.firmware.sha256)
        .bind(FIRMWARE_SHA256_MARKER)
        .fetch_optional(&state.db)
        .await;
    match deleted {
        Ok(Some(name)) => {
            tracing::warn!(
                sha256 = %usage.firmware.sha256,
                name = %name,
                "firmware unpublished: no longer served under /.well-known/firmware"
            );
            (
                StatusCode::OK,
                Json(UnpublishFirmwareResponse { sha256: usage.firmware.sha256, name, unpublished: true }),
            )
                .into_response()
        }
        Ok(None) => error_response(StatusCode::CONFLICT, OccamErrorCode::ValidationFailed, RACED),
        Err(e) => {
            tracing::error!(error = %e, "firmware unpublication: the row was not deleted");
            error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                OccamErrorCode::KmsUnavailable,
                "The firmware could not be unpublished now. Retry.",
            )
        }
    }
}

/// The `firmware.unpublished` entry, under the system tenant: what was
/// asked, before anything is read.
fn unpublication_entry(system_tenant: Uuid, actor: &AuditActor, address: &[u8; 32], acknowledged: bool) -> AuditEntry {
    AuditEntry {
        tenant_id: system_tenant,
        actor: actor.kind.clone(),
        actor_id: actor.id.clone(),
        action: AuditAction::FirmwareUnpublished,
        enclave_id: None,
        details_plaintext: format!(
            "firmware:{} acknowledge_not_recorded:{acknowledged}",
            hex::encode(address)
        )
        .into_bytes(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const THIS: &str = "1eb00a4ec5e48a4ffe2719be46e721289759a4cc7c322956f79dccd20e034d7a";
    const OTHER: &str = "9bc9ce1faaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn snp_ref(sha: Option<&str>) -> String {
        sha.map_or_else(
            || "computed by api-gw: firmware 4194304 bytes, 2 x EPYC-v4, sev_features 0x1, covers OVMF".to_owned(),
            |s| format!("computed by api-gw: firmware 4194304 bytes, OVMF sha256 {s}, 2 x EPYC-v4"),
        )
    }

    fn measurement(tenant: u128, m: &str) -> UsageMeasurement {
        UsageMeasurement {
            tenant_id: Uuid::from_u128(tenant),
            measurement: m.to_owned(),
            source: Some("build".to_owned()),
            source_ref: None,
            approved_at: DateTime::UNIX_EPOCH,
            policies: None,
            enclaves_using: 1,
        }
    }

    /// FW-RETIRE: a row naming this firmware is recorded, another firmware
    /// other; a SEV-SNP build sentence without a SHA-256 is not recorded for a
    /// SEV-SNP firmware and other for a TDX one; an observed row takes the
    /// TEE of the enclaves running it, and with none is unattributed.
    #[test]
    fn a_row_is_classified_by_its_firmware_then_its_tee() {
        let none: &[String] = &[];
        assert_eq!(classify(Some(&snp_ref(Some(THIS))), THIS, "SEV_SNP", none), RowClass::Recorded);
        assert_eq!(classify(Some(&snp_ref(Some(OTHER))), THIS, "SEV_SNP", none), RowClass::Other);
        assert_eq!(classify(Some(&snp_ref(None)), THIS, "SEV_SNP", none), RowClass::NotRecorded);
        assert_eq!(classify(Some(&snp_ref(None)), THIS, "TDX", none), RowClass::Other);
        let snp = ["SEV-SNP".to_owned()];
        let gpu = ["SEV_SNP_WITH_NVIDIA_GPU".to_owned()];
        let tdx = ["TDX".to_owned()];
        assert_eq!(classify(Some("observed on the lab"), THIS, "SEV_SNP", &snp), RowClass::NotRecorded);
        assert_eq!(classify(None, THIS, "SEV_SNP", &gpu), RowClass::NotRecorded);
        assert_eq!(classify(None, THIS, "SEV_SNP", &tdx), RowClass::Other);
        assert_eq!(classify(None, THIS, "SEV_SNP", none), RowClass::Unattributed);
    }

    /// In service first, then used, then unused.
    #[test]
    fn the_status_follows_service_then_use() {
        assert_eq!(status_of(true, 3), FirmwareStatus::InService);
        assert_eq!(status_of(false, 1), FirmwareStatus::SupersededInUse);
        assert_eq!(status_of(false, 0), FirmwareStatus::SupersededUnused);
        for s in FirmwareStatus::ALL {
            assert_eq!(serde_json::to_value(s).expect("serialises"), s.as_str());
        }
    }

    /// Each refusal in its order, the acknowledgement passing only the rows
    /// that name no firmware.
    #[test]
    fn an_unpublication_is_refused_in_order() {
        let profiles = vec!["snp-epyc-v4-2c-2g".to_owned()];
        let used = vec![measurement(1, &"ab".repeat(48))];
        let r = |p: &[String], newest, rec: &[UsageMeasurement], nr, ack| {
            unpublish_refusal(p, newest, "SEV_SNP", rec, 2, nr, ack)
        };
        assert!(r(&profiles, true, &used, 3, true).is_some_and(|m| m.contains("launch profiles snp-epyc-v4-2c-2g")));
        assert!(r(&[], true, &used, 3, true).is_some_and(|m| m.contains("newest published SEV_SNP")));
        let used_msg = r(&[], false, &used, 3, true).expect("used");
        assert!(used_msg.contains("1 whitelist rows of 1 tenants") && used_msg.contains("run by 2 enclaves"), "{used_msg}");
        assert!(used_msg.contains(&Uuid::from_u128(1).to_string()));
        assert!(r(&[], false, &[], 3, false).is_some_and(|m| m.contains("acknowledge_not_recorded=true")));
        assert_eq!(r(&[], false, &[], 3, true), None);
        assert_eq!(r(&[], false, &[], 0, false), None);
    }

    /// The CPU half of a stored TEE type, one spelling.
    #[test]
    fn a_tee_type_is_read_as_its_cpu_half() {
        assert_eq!(cpu_tee("SEV-SNP"), "SEV_SNP");
        assert_eq!(cpu_tee("TDX_WITH_NVIDIA_GPU"), "TDX");
        assert_eq!(cpu_tee("SEV_SNP"), "SEV_SNP");
    }

    /// The statements carry what the module says they do: the DELETE is
    /// guarded by the profiles, a newer firmware and the rows, and the rows'
    /// read leaves out only the rows naming another firmware. Both read
    /// "names it" from the 65 characters after the FIRST marker, never from
    /// the firmware's hex found anywhere in the text (the review of
    /// 2026-12-05).
    #[test]
    fn the_statements_carry_their_guards() {
        let flat = |sql: &str| sql.split_whitespace().collect::<Vec<_>>().join(" ");
        let names_it = |c: &str| {
            format!(
                "substring({c} from strpos({c}, $3::text) + char_length($3::text) for 65) ~ ('^' || $2::text || '([^0-9A-Fa-f]|$)')"
            )
        };
        let (unpublish, rows) = (flat(UNPUBLISH_SQL), flat(ROWS_SQL));
        for needle in [
            "cardinality(f.profiles) = 0".to_owned(),
            "n.published_at > f.published_at".to_owned(),
            format!("NOT EXISTS (SELECT 1 FROM mrenclave_whitelist w WHERE strpos(w.source_ref, $3::text) > 0 AND {})", names_it("w.source_ref")),
        ] {
            assert!(unpublish.contains(&needle), "{needle}");
        }
        assert!(rows.contains(&format!(
            "(source_ref IS NULL OR strpos(source_ref, $3::text) = 0 OR {} OR substring(source_ref from strpos(source_ref, $3::text) + char_length($3::text) for 65) !~ '^[0-9a-f]{{64}}([^0-9A-Fa-f]|$)')",
            names_it("source_ref")
        )));
        for sql in [UNPUBLISH_SQL, ROWS_SQL] {
            assert!(!sql.contains("$2) > 0") && !sql.contains("|| $3"), "the hex anywhere in the text: {sql}");
        }
        assert!(snp_ref(None).starts_with(SNP_BUILD_PREFIX));
        assert!(SNP_BUILD_PREFIX.starts_with(crate::rest::mrenclaves::SERVICE_SOURCE_REF_PREFIX));
    }

    /// The review of 2026-12-05: a row naming two firmwares is the first
    /// one's alone, for the usage view as for the guard (`ROWS_SQL` and
    /// `UNPUBLISH_SQL` read it as `firmware_sha256_of` does, held on a
    /// database by `pg_integration_the_sql_reads_a_row_as_the_reader_does`).
    #[test]
    fn a_row_naming_two_firmwares_is_the_first_ones() {
        let none: &[String] = &[];
        let both = format!("OVMF sha256 {OTHER} OVMF sha256 {THIS}");
        assert_eq!(classify(Some(&both), THIS, "SEV_SNP", none), RowClass::Other);
        assert_eq!(classify(Some(&both), OTHER, "SEV_SNP", none), RowClass::Recorded);
    }

    /// The entry is the system tenant's and names the firmware.
    #[test]
    fn the_entry_names_the_firmware_under_the_system_tenant() {
        let system = Uuid::new_v4();
        let actor = AuditActor { kind: occam_shared::ActorType::Admin, id: "op".to_owned() };
        let entry = unpublication_entry(system, &actor, &[0xab; 32], true);
        assert_eq!((entry.tenant_id, entry.action), (system, AuditAction::FirmwareUnpublished));
        let details = String::from_utf8(entry.details_plaintext).expect("utf-8");
        assert_eq!(details, format!("firmware:{} acknowledge_not_recorded:true", "ab".repeat(32)));
    }

    /// The answer writes every key, `null` included: the dashboard reads
    /// each by name.
    #[test]
    fn the_usage_answer_writes_every_key() {
        let fw = FirmwareEntry {
            sha256: THIS.to_owned(),
            name: "x".to_owned(),
            tee_type: "SEV_SNP".to_owned(),
            size: 1,
            version: "v".to_owned(),
            build_recipe: "r".to_owned(),
            profiles: vec![],
            published_at: DateTime::UNIX_EPOCH,
            download_uri: "u".to_owned(),
        };
        let usage = FirmwareUsage {
            firmware: fw,
            status: FirmwareStatus::SupersededUnused,
            newest_for_tee: false,
            measurements: vec![measurement(1, "aa")],
            enclaves: vec![],
            not_recorded_measurements: vec![],
            not_recorded_enclaves: vec![],
            not_recorded_unattributed: 0,
            unpublish: None,
        };
        let json = serde_json::to_value(&usage).expect("serialises");
        for key in [
            "firmware", "status", "newest_for_tee", "measurements", "enclaves", "not_recorded_measurements",
            "not_recorded_enclaves", "not_recorded_unattributed", "unpublish",
        ] {
            assert!(json.get(key).is_some(), "{key} missing");
        }
        assert_eq!(json["measurements"][0]["policies"], serde_json::Value::Null);
        assert_eq!(json["status"], "superseded_unused");
    }
}

/// The handlers with no database: who is refused, in which order, and that
/// nothing is read before the audit entry is stored.
#[cfg(test)]
mod handler_tests {
    use super::*;
    use crate::middleware::auth::ActorKind;
    use crate::rest::mrenclaves::test_state::{status_and_code, with_audit};
    use occam_shared::audit_client::AuditClient;

    fn caller(is_admin: bool) -> Extension<AuthIdentity> {
        Extension(AuthIdentity {
            tenant_id: Uuid::nil(),
            actor: ActorKind::Human { subject: "op".to_owned(), client: false },
            is_admin,
        })
    }

    async fn unpublish(audit: AuditClient, is_admin: bool, address: &str) -> (StatusCode, String) {
        let response = unpublish_firmware(
            State(with_audit(audit)),
            caller(is_admin),
            Path(address.to_owned()),
            Query(UnpublishQuery::default()),
        )
        .await;
        status_and_code(response).await
    }

    /// FW-RETIRE: a tenant is refused first, then a path that is not an
    /// address, both before the entry (a refusing audit client would 503).
    #[tokio::test]
    async fn a_tenant_and_a_bad_path_are_refused_before_the_entry() {
        assert_eq!(
            unpublish(AuditClient::refuse_all(), false, &"ab".repeat(32)).await,
            (StatusCode::FORBIDDEN, "OCCAM_ERR_004".to_owned())
        );
        assert_eq!(
            unpublish(AuditClient::refuse_all(), true, "ab").await,
            (StatusCode::BAD_REQUEST, "OCCAM_ERR_014".to_owned())
        );
    }

    /// No entry, nothing read: 503 `OCCAM_ERR_016`; with it, the read is
    /// attempted (the test database is unreachable: another 503).
    #[tokio::test]
    async fn nothing_is_read_before_the_entry() {
        assert_eq!(
            unpublish(AuditClient::refuse_all(), true, &"ab".repeat(32)).await,
            (StatusCode::SERVICE_UNAVAILABLE, "OCCAM_ERR_016".to_owned())
        );
        let (status, code) = unpublish(AuditClient::accept_all(), true, &"ab".repeat(32)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_ne!(code, "OCCAM_ERR_016");
    }
}

/// The statements as `occam_api_gw` holds the tables, on the real schema.
///
/// ```sh
/// OCCAM_TEST_DATABASE_URL=postgres://postgres@localhost:55422/postgres \
///     cargo test -p occam-api-gw --bins -- --ignored firmware_usage::pg_integration
/// ```
#[cfg(test)]
mod pg_integration {
    use super::*;
    use occam_shared::service_identity::Service;
    use occam_shared::service_roles_fixture::{test_url, ScratchDb};

    async fn publish(db: &sqlx::PgPool, sha: [u8; 32], name: &str, profiles: &[&str], at: &str) {
        sqlx::query(
            "INSERT INTO published_firmware (sha256, name, tee_type, image, version, build_recipe, profiles, published_by, published_at) \
             VALUES ($1, $2, 'SEV_SNP', '\\x00', 'v', 'r', $3, 'test', $4::timestamptz)",
        )
        .bind(sha.as_slice())
        .bind(name)
        .bind(profiles.iter().map(|p| (*p).to_owned()).collect::<Vec<_>>())
        .bind(at)
        .execute(db)
        .await
        .expect("a firmware");
    }

    /// FW-RETIRE: as `occam_api_gw`, the newest read, the rows' read and the
    /// guarded DELETE: refused while a row names the firmware, while it is
    /// the newest, while a profile names it; accepted once none holds.
    #[tokio::test]
    #[ignore = "pg_integration: needs OCCAM_TEST_DATABASE_URL (a superuser)"]
    async fn pg_integration_the_unpublication_is_guarded_in_sql() {
        let Some(url) = test_url() else { return };
        let db = ScratchDb::new(&url).await;
        let tenant = Uuid::new_v4();
        let s = tenant.simple().to_string();
        sqlx::query(
            "INSERT INTO tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref) \
             VALUES ($1, $2, 'GRA', $3, $4)",
        )
        .bind(tenant)
        .bind(format!("t-{s}"))
        .bind(format!("T_{s}_ENC"))
        .bind(format!("T_{s}_PKI"))
        .execute(&db.admin)
        .await
        .expect("the tenant");
        let (old, new) = ([0x11_u8; 32], [0x22_u8; 32]);
        publish(&db.admin, old, "fw-old", &["snp-epyc-v4-2c-2g"], "2026-10-01T00:00:00Z").await;
        let old_hex = hex::encode(old);
        sqlx::query(
            "INSERT INTO mrenclave_whitelist (tenant_id, mrenclave, source, source_ref) VALUES ($1, $2, 'build', $3), ($1, $4, 'build', $5)",
        )
        .bind(tenant)
        .bind(vec![0xaa_u8; 48])
        .bind(format!("computed by api-gw: firmware 1 bytes, OVMF sha256 {old_hex}, 2 x EPYC-v4"))
        .bind(vec![0xbb_u8; 48])
        .bind("computed by api-gw: firmware 1 bytes, 2 x EPYC-v4")
        .execute(&db.admin)
        .await
        .expect("two rows");

        let pool = db.pool_as(Service::ApiGw).await;
        let delete = |p: &sqlx::PgPool| {
            let p = p.clone();
            let n = old_hex.clone();
            async move {
                sqlx::query_scalar::<_, String>(UNPUBLISH_SQL)
                    .bind(old.as_slice())
                    .bind(n)
                    .bind(FIRMWARE_SHA256_MARKER)
                    .fetch_optional(&p)
                    .await
                    .expect("the DELETE as occam_api_gw")
            }
        };
        let newest: bool = sqlx::query_scalar(NEWEST_SQL).bind(old.as_slice()).fetch_one(&pool).await.expect("newest");
        assert!(newest, "the only firmware is the newest");
        let rows: Vec<WhitelistRow> = sqlx::query_as(ROWS_SQL)
            .bind(None::<Uuid>)
            .bind(&old_hex)
            .bind(FIRMWARE_SHA256_MARKER)
            .fetch_all(&pool)
            .await
            .expect("the rows as occam_api_gw");
        assert_eq!(rows.len(), 2, "the row naming it and the row naming none");
        assert_eq!(delete(&pool).await, None, "refused: a profile, the newest, a row");

        publish(&db.admin, new, "fw-new", &["snp-epyc-v4-2c-2g"], "2026-11-01T00:00:00Z").await;
        sqlx::query("UPDATE published_firmware SET profiles = '{}' WHERE sha256 = $1")
            .bind(old.as_slice())
            .execute(&pool)
            .await
            .expect("the profiles moved as occam_api_gw");
        assert_eq!(delete(&pool).await, None, "refused: a row names it");
        sqlx::query("DELETE FROM mrenclave_whitelist WHERE tenant_id = $1 AND mrenclave = $2")
            .bind(tenant)
            .bind(vec![0xaa_u8; 48])
            .execute(&db.admin)
            .await
            .expect("the row withdrawn");
        assert_eq!(delete(&pool).await.as_deref(), Some("fw-old"), "accepted once nothing holds it");
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM published_firmware")
            .fetch_one(&db.admin)
            .await
            .expect("count");
        assert_eq!(left, 1, "the newer firmware stays");
        pool.close().await;
        db.drop().await;
    }

    /// The review of 2026-12-05: both statements read a row exactly as
    /// `firmware_sha256_of` does, over the one table of strings
    /// (`mrenclaves::FIRMWARE_NAMING_CASES`), as `occam_api_gw`. For each
    /// string alone on the whitelist and each of three firmwares: the rows'
    /// read returns it when the reader says it names that firmware or none,
    /// and the guarded DELETE (nothing else holding the firmware) is stopped
    /// when, and only when, the reader says it names that firmware.
    ///
    /// To watch it fail: put `strpos(w.source_ref, $3::text || $2::text) > 0`
    /// back as `UNPUBLISH_SQL`'s whole row condition (the row naming two
    /// firmwares then holds the second).
    #[tokio::test]
    #[ignore = "pg_integration: needs OCCAM_TEST_DATABASE_URL (a superuser)"]
    async fn pg_integration_the_sql_reads_a_row_as_the_reader_does() {
        let Some(url) = test_url() else { return };
        let db = ScratchDb::new(&url).await;
        let tenant = Uuid::new_v4();
        let s = tenant.simple().to_string();
        sqlx::query(
            "INSERT INTO tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref) \
             VALUES ($1, $2, 'GRA', $3, $4)",
        )
        .bind(tenant)
        .bind(format!("t-{s}"))
        .bind(format!("T_{s}_ENC"))
        .bind(format!("T_{s}_PKI"))
        .execute(&db.admin)
        .await
        .expect("the tenant");
        let (a, b, zero) = ([0x9b_u8; 32], [0xc4_u8; 32], [0_u8; 32]);
        let newer = [0xee_u8; 32];
        let pool = db.pool_as(Service::ApiGw).await;
        let cases = crate::rest::mrenclaves::firmware_naming_cases(&hex::encode(a), &hex::encode(b));
        let mut held = 0;
        for (text, names) in &cases {
            assert_eq!(firmware_sha256_of(text), *names, "the table and the reader: {text:?}");
            sqlx::query("DELETE FROM mrenclave_whitelist WHERE tenant_id = $1")
                .bind(tenant)
                .execute(&db.admin)
                .await
                .expect("the whitelist emptied");
            sqlx::query("INSERT INTO mrenclave_whitelist (tenant_id, mrenclave, source, source_ref) VALUES ($1, $2, 'build', $3)")
                .bind(tenant)
                .bind(vec![0xaa_u8; 48])
                .bind(text)
                .execute(&db.admin)
                .await
                .expect("the row");
            for firmware in [a, b, zero] {
                let fw_hex = hex::encode(firmware);
                sqlx::query("DELETE FROM published_firmware").execute(&db.admin).await.expect("no firmware");
                publish(&db.admin, firmware, "fw-read", &[], "2026-10-01T00:00:00Z").await;
                publish(&db.admin, newer, "fw-newer", &[], "2026-11-01T00:00:00Z").await;
                let rows: Vec<WhitelistRow> = sqlx::query_as(ROWS_SQL)
                    .bind(Some(tenant))
                    .bind(&fw_hex)
                    .bind(FIRMWARE_SHA256_MARKER)
                    .fetch_all(&pool)
                    .await
                    .expect("the rows as occam_api_gw");
                let names_it = names.as_deref() == Some(fw_hex.as_str());
                assert_eq!(rows.len() == 1, names_it || names.is_none(), "ROWS_SQL, {fw_hex}: {text:?}");
                let deleted: Option<String> = sqlx::query_scalar(UNPUBLISH_SQL)
                    .bind(firmware.as_slice())
                    .bind(&fw_hex)
                    .bind(FIRMWARE_SHA256_MARKER)
                    .fetch_optional(&pool)
                    .await
                    .expect("the DELETE as occam_api_gw");
                assert_eq!(deleted.is_none(), names_it, "UNPUBLISH_SQL, {fw_hex}: {text:?}");
                held += usize::from(names_it);
            }
        }
        assert!(held >= 7, "the table holds a firmware in {held} cases only");
        // A row with no `source_ref` names none: read, and holding nothing.
        sqlx::query("DELETE FROM mrenclave_whitelist WHERE tenant_id = $1").bind(tenant).execute(&db.admin).await.expect("emptied");
        sqlx::query("INSERT INTO mrenclave_whitelist (tenant_id, mrenclave) VALUES ($1, $2)")
            .bind(tenant)
            .bind(vec![0xaa_u8; 48])
            .execute(&db.admin)
            .await
            .expect("a row without a reference");
        let rows: Vec<WhitelistRow> = sqlx::query_as(ROWS_SQL)
            .bind(Some(tenant))
            .bind(hex::encode(newer))
            .bind(FIRMWARE_SHA256_MARKER)
            .fetch_all(&pool)
            .await
            .expect("the rows as occam_api_gw");
        assert_eq!(rows.len(), 1, "a row without a reference names no firmware");
        pool.close().await;
        db.drop().await;
    }
}
