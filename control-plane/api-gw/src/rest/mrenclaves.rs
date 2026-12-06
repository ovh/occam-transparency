//! The MRENCLAVE whitelist - which measurements a tenant will enrol.
//!
//! ```text
//! GET    /enclaves/mrenclaves          - list the approved measurements
//! POST   /enclaves/mrenclaves          - approve a value someone supplies
//! POST   /enclaves/mrenclaves/compute  - approve an image, digest computed here
//! DELETE /enclaves/mrenclaves/:hex     - withdraw one
//! ```
//!
//! # Why this exists
//!
//! `enrollment.rs` refuses an agent whose measurement is not on this list, and
//! says an administrator populates it "out-of-band". Out of band meant an
//! `INSERT` typed into psql: no endpoint, no screen, nothing. Enrolling a
//! rebuilt image required a database session, and reinstalling a deployment
//! required remembering to put the row back - which is exactly what happened
//! on 2026-09-15.
//!
//! # What the API adds beyond convenience
//!
//! **A length check.** The column is `BYTEA NOT NULL` with no constraint, so
//! it accepts anything, including nothing. A zero-length measurement in a
//! whitelist is a row that looks like an approval and constrains nothing; one
//! was inserted here by pasting a placeholder literally, and only a
//! `length(mrenclave) <> 32` sweep found it. This endpoint takes 96 hex
//! characters (SHA-384, SEV-SNP and TDX, since 2026-09-28) or 64 (SHA-256, a
//! 32-byte value) and refuses everything else, and the schema carries the
//! matching CHECK (`length(mrenclave) IN (32, 48)`) so the API is not the only
//! thing standing between the table and a bad row.
//!
//! **An audit trail.** `AuditAction::MrenclaveAdded` has existed, unused,
//! since the enum was written. Approving a measurement decides which software
//! this tenant will ever attest; it belongs in the log next to the enrolments
//! it authorises.
//!
//! # What it does not fix
//!
//! On `POST /enclaves/mrenclaves` the value is still whatever the operator
//! pastes. On 2026-09-15 that was the measurement the machine itself reported,
//! which makes the whitelist prove continuity rather than conformity - it says
//! "the same image as before", not "an approved image".
//!
//! `POST /enclaves/mrenclaves/compute` closes the half an endpoint can close.
//! It takes the image rather than a number, computes the digest here, and
//! writes `source = build` on its own authority - so `build` stops being a
//! label a caller may apply to a value nobody checked. What it cannot close is
//! the other half: that the image is the one a reproducible build produced.
//! This service can say "this firmware measures to this value"; only a build
//! pipeline can say "this firmware is the one we meant".
//!
//! # The measured root (2026-09-25, not built since 2026-09-25)
//!
//! `?root_hash=` on `/compute` says "this image's root filesystem is checked
//! by dm-verity against this root hash". The service checks the one part of
//! that it can see: the measured command line carries exactly the token
//! `roothash=<root_hash>` (`occam_shared::measured_root`). It then records the
//! root hash on the row under a MAC that covers it (gate 1, scheme 2), and a
//! policy with `require_measured_root` can pass the measurement. It does not
//! see - and does not claim - that the initrd enforces dm-verity with that
//! hash: it is sent the initrd's SHA-256, not the initrd. `POST
//! /enclaves/mrenclaves` cannot set a root hash at all.
//!
//! # TDX (2026-10-02, written, not built since 2026-10-02)
//!
//! `?tee_type=TDX` computes a TD measurement instead - MRTD and RTMR0-2 from
//! the TDVF, the memory, the kernel's Authenticode SHA-384, the initrd's
//! SHA-384, the command line and the ACPI blobs' digests - and writes it
//! `source = build` the same way. See `mrenclaves/tdx.rs`.

use std::collections::HashMap;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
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

mod cloud_hypervisor;
mod tdx;

/// Where a reference measurement came from.
///
/// The distinction this type exists to keep is between a value computed from
/// an image before it ran anywhere, and one read off a machine that had
/// already booted. Only the first constrains what the machine runs; the
/// second proves the machine has not changed since somebody looked at it.
/// On a screen the two are indistinguishable, which is exactly why the
/// system has to record which one it was told.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum MeasurementSource {
    /// Computed from the image before deployment. `source_ref` names the
    /// artefact it was computed from.
    Build,
    /// Read off a node that had already attested. Honest, and circular.
    Observed,
    /// Carried over from elsewhere; provenance not established.
    Imported,
}

impl MeasurementSource {
    /// The stored spelling. Matches the `mrenclave_whitelist_source` CHECK.
    const fn as_str(self) -> &'static str {
        match self {
            Self::Build => "build",
            Self::Observed => "observed",
            Self::Imported => "imported",
        }
    }
}

/// One approved measurement.
#[derive(Debug, Serialize)]
pub struct MrenclaveEntry {
    /// Owning tenant.
    pub tenant_id: Uuid,
    /// The measurement, lowercase hex.
    pub mrenclave: String,
    /// When it was approved.
    pub created_at: DateTime<Utc>,
    /// How the value was obtained, or `None` for rows approved before the
    /// column existed. `None` is reported as-is rather than guessed at: those
    /// rows were almost certainly `observed`, and "almost certainly" written
    /// into a provenance field is how a guess becomes a fact.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// What the value was computed from, when `source` is `build`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_ref: Option<String>,
    /// The dm-verity root hash the measured command line names, lowercase
    /// hex - written only by `/compute?root_hash=` after checking the
    /// `roothash=` token. Always present, `null` when none was established:
    /// a missing key would read as "not reported" rather than "none".
    ///
    /// Reported as stored. Gate 1 covers it and is verified where it matters,
    /// when a policy with `require_measured_root` decides; this listing is for
    /// an operator and does not open the tenant's MAC key for every row.
    pub root_hash: Option<String>,
    /// How many enclaves of this tenant, not revoked, passed their most recent
    /// attestation with this measurement - read from the Attestation Result
    /// each of them was last issued (`cpu_claims.measurement`).
    ///
    /// Absent when it could not be established (the query failed). Absent is
    /// not 0: 0 says no live enclave last attested with it, and an operator
    /// deleting a measurement on the strength of a 0 that was really "not
    /// read" is the incident of 2026-09-24 this field exists for.
    ///
    /// What it does not count: an enclave that enrolled and never attested, or
    /// whose last attestation failed - neither holds a result naming a
    /// measurement. The enrolment-time measurement (`enclaves.mrenclave_enc`)
    /// is OKMS ciphertext since 2026-09-19 and is deliberately not decrypted
    /// for a listing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enclaves_using: Option<i64>,
    /// The enclaves counted in `enclaves_using` whose status is `stale`: no
    /// heartbeat for `OCCAM_HEARTBEAT_STALE_AFTER_SECS` (300 s by default).
    /// Present, possibly empty, exactly when `enclaves_using` is; absent when
    /// it could not be read.
    ///
    /// Why it is listed and not subtracted: a stale enclave is either a node
    /// switched off - the disk-bound node between two boots, whose next boot
    /// needs this measurement - or one superseded by a rebuild, whose node id
    /// changed with the measurement and whose row will never move again.
    /// Nothing this service holds tells the two apart: the only link between
    /// an enclave and its successor is the hostname in `node_id`, which the
    /// agent declares and no quote attests. So the count keeps them, and only
    /// the tenant, looking at this list, can say which are dead. Until
    /// 2026-09-28 they were counted and not shown, and withdrawing the rows
    /// of two rebuilt images took a revocation found by hand.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stale_enclaves: Option<Vec<StaleEnclave>>,
}

/// One enclave counted by `enclaves_using` whose status is `stale`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StaleEnclave {
    /// The enclave, as `DELETE /enclaves/{id}` takes it.
    pub id: Uuid,
    /// `N_<hostname>_<hash>`; the hostname is the agent's own claim.
    pub node_id: String,
    /// Its last attestation, the one that named this measurement.
    pub last_attestation: Option<DateTime<Utc>>,
}

/// Body of `POST /enclaves/mrenclaves`.
#[derive(Debug, Deserialize)]
pub struct AddMrenclaveRequest {
    /// The measurement, 64 hex characters. Case-insensitive.
    pub mrenclave: String,
    /// The tenant this approval belongs to.
    ///
    /// Required from an administrator and ignored from anyone else. A
    /// whitelist entry in the wrong tenant approves nothing and blocks
    /// nothing, which is worse than a refusal.
    #[serde(default)]
    pub tenant_id: Option<Uuid>,
    /// Where this value came from.
    ///
    /// Defaults to `observed`, because that is what an unannotated approval
    /// has always been: somebody read the measurement off a running node and
    /// pasted it in. Defaulting to `build` would let the weaker case wear the
    /// stronger label by saying nothing, which is the failure this field is
    /// here to prevent.
    #[serde(default = "default_source")]
    pub source: MeasurementSource,
    /// What the measurement was computed from - an image digest, a build id,
    /// a tag. Required when `source` is `build`: a claim of provenance with
    /// nothing to check it against is not a provenance claim.
    #[serde(default)]
    pub source_ref: Option<String>,
}

/// Query of `POST /enclaves/mrenclaves/compute`.
///
/// The firmware is the request **body**, raw. It is not a field here and not
/// base64 in JSON: an OVMF is four mebibytes, base64 would carry five and a
/// half of them for nothing, and the encoding would be one more thing that can
/// be wrong between a customer and a digest.
///
/// `tee_type` picks the computation; each refuses the other's parameters by
/// name (`tdx::foreign_parameter`).
#[derive(Debug, Default, Deserialize)]
pub struct ComputeMrenclaveQuery {
    /// `SEV_SNP` (the default) or `TDX`.
    #[serde(default)]
    pub tee_type: Option<String>,
    /// SEV-SNP: the launcher modelled, `qemu` (the default) or
    /// `cloud-hypervisor` (lot CH-1: Cloud Hypervisor v55.0 and an IGVM
    /// stage0, the body the raw stage0; `mrenclaves/cloud_hypervisor.rs`).
    /// Refused with TDX.
    #[serde(default)]
    pub vmm: Option<String>,
    /// Number of virtual processors. One VMSA page enters the digest per vCPU,
    /// so a guest launched with a different count measures differently.
    /// Required for SEV-SNP (refused when absent, by `parse_guest_params`);
    /// refused for TDX.
    #[serde(default)]
    pub vcpus: Option<usize>,
    /// QEMU's `-cpu` value - `EPYC-v4`, `EPYC-Milan`, `EPYC-Turin`. It decides
    /// the CPU signature in the save areas, which is part of the measurement.
    /// For SEV-SNP, this or `vcpu_sig` (exactly one); refused for TDX.
    #[serde(default)]
    pub vcpu_type: Option<String>,
    /// The CPU signature itself, CPUID leaf 1 EAX as a decimal integer
    /// (NOVA-IMG, 2026-11-26): for a guest QEMU starts with `-cpu host`
    /// (OpenStack Nova's host-passthrough), whose save areas carry the
    /// host's own family, model and stepping, which no model name of
    /// `vcpu_type` gives. For SEV-SNP, this or `vcpu_type`; refused for TDX.
    #[serde(default)]
    pub vcpu_sig: Option<u32>,
    /// The `SEV_FEATURES` mask. QEMU's default is `1`, which is what this
    /// assumes when it is absent.
    #[serde(default)]
    pub sev_features: Option<u64>,
    /// `SHA256` of the kernel passed to `-kernel`, hex.
    ///
    /// Supplying it asks for a **measured direct boot** digest, which covers
    /// the kernel, the initrd and the command line. Omitting all three asks for
    /// the firmware-only digest of a `-bios` boot - a value that constrains no
    /// kernel, no initrd and no agent.
    #[serde(default)]
    pub kernel_sha256: Option<String>,
    /// `SHA256` of the initrd passed to `-initrd`, hex. Absent is not the same
    /// as an empty initrd and measures differently.
    #[serde(default)]
    pub initrd_sha256: Option<String>,
    /// The command line passed to `-append`, byte for byte. A trailing space
    /// is a different measurement. Required for TDX, without the
    /// `" initrd=initrd"` the firmware appends.
    #[serde(default)]
    pub cmdline: Option<String>,
    /// TDX: the TD's memory as QEMU's `-m`, with its unit (`8G`).
    #[serde(default)]
    pub memory: Option<String>,
    /// TDX: the Authenticode SHA-384 of the kernel file, 96 hex.
    #[serde(default)]
    pub kernel_authenticode_sha384: Option<String>,
    /// TDX: SHA-384 of the initrd, 96 hex.
    #[serde(default)]
    pub initrd_sha384: Option<String>,
    /// TDX: SHA-384 of QEMU's `etc/table-loader` blob, 96 hex.
    #[serde(default)]
    pub acpi_table_loader_sha384: Option<String>,
    /// TDX: SHA-384 of QEMU's RSDP blob, 96 hex.
    #[serde(default)]
    pub acpi_rsdp_sha384: Option<String>,
    /// TDX: SHA-384 of QEMU's `etc/acpi/tables` blob, 96 hex.
    #[serde(default)]
    pub acpi_tables_sha384: Option<String>,
    /// The dm-verity root hash this image's command line names, 64 hex
    /// characters, case-insensitive (stored lowercase).
    ///
    /// Optional. Given, it requires a kernel and a `cmdline` carrying exactly
    /// one `roothash=` token equal to it in lowercase, or the request is
    /// refused and nothing is stored. See `occam_shared::measured_root` for
    /// what this establishes and what it does not. Taken by both TEEs: for
    /// `tee_type=TDX` (2026-10-03) the token is read from the `-append`
    /// string, the kernel being always measured (`mrenclaves/tdx.rs`).
    #[serde(default)]
    pub root_hash: Option<String>,
    /// The tenant this approval belongs to. Required from an administrator,
    /// ignored from anyone else - the same rule as `AddMrenclaveRequest`.
    #[serde(default)]
    pub tenant_id: Option<Uuid>,
}

/// See `AddMrenclaveRequest::source`.
const fn default_source() -> MeasurementSource {
    MeasurementSource::Observed
}

/// Row as stored.
#[derive(sqlx::FromRow)]
struct MrenclaveRow {
    tenant_id: Uuid,
    mrenclave: Vec<u8>,
    created_at: DateTime<Utc>,
    source: Option<String>,
    source_ref: Option<String>,
    root_hash: Option<String>,
}

/// Decode 64 or 96 hex characters into a measurement, at its full length.
///
/// 64 is a SHA-256 (a 32-byte value), 96 a SHA-384 (SEV-SNP, TDX) - the whole value since
/// 2026-09-28, where the verifier and this table used to keep the first 32
/// bytes of the latter. Decoded by `occam_shared::Measurement`, the one
/// parser. Refuses anything else, and the reason it refuses is part of the
/// message: an operator pasting a measurement that came back rejected needs
/// to know whether it was the length or a stray character.
fn parse_mrenclave(hex: &str) -> Result<Vec<u8>, String> {
    let hex = hex.trim();
    // Characters first, so a stray one is named as such whatever the length.
    if let Some(bad) = hex.chars().find(|c| !c.is_ascii_hexdigit()) {
        return Err(format!("`{bad}` is not hexadecimal"));
    }
    occam_shared::Measurement::from_hex(hex)
        .map(|m| m.as_bytes().to_vec())
        .map_err(|_| {
            format!(
                "a measurement is 96 hex characters (SHA-384, SEV-SNP and TDX) or 64 \
                 (SHA-256, a 32-byte value); this one has {}",
                hex.len()
            )
        })
}

/// Lowercase hex, the form every other surface here uses.
pub fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(64), |mut acc, b| {
        let _ = write!(acc, "{b:02x}");
        acc
    })
}

/// `GET /enclaves/mrenclaves` - the approved measurements.
async fn list_mrenclaves(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Query(filter): Query<crate::rest::scope::TenantFilter>,
) -> impl IntoResponse {
    let scope = crate::rest::scope::listing_scope(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
        filter.tenant_id,
    );

    let read: Result<Vec<MrenclaveRow>, sqlx::Error> = sqlx::query_as(
        "SELECT tenant_id, mrenclave, created_at, source, source_ref, root_hash \
         FROM mrenclave_whitelist \
         WHERE ($1::uuid IS NULL OR tenant_id = $1) ORDER BY created_at DESC",
    )
    .bind(scope)
    .fetch_all(&state.db)
    .await;
    // A failed read is a 503, never `{"data": []}`: an empty whitelist reads
    // as "nothing approved" (F-EMPTYLIST).
    let rows = match read {
        Ok(rows) => rows,
        Err(e) => return crate::rest::read_unavailable("approved measurements", &e),
    };

    let usage = enclave_usage(&state, scope).await;

    let data: Vec<MrenclaveEntry> = rows
        .into_iter()
        .map(|r| {
            let mrenclave = to_hex(&r.mrenclave);
            let used = usage.as_ref().map(|counts| {
                counts
                    .get(&(r.tenant_id, mrenclave.clone()))
                    .cloned()
                    .unwrap_or_default()
            });
            let (enclaves_using, stale_enclaves) = used.map(|u| (u.count, u.stale)).unzip();
            MrenclaveEntry {
                tenant_id: r.tenant_id,
                mrenclave,
                created_at: r.created_at,
                source: r.source,
                source_ref: r.source_ref,
                root_hash: r.root_hash,
                enclaves_using,
                stale_enclaves,
            }
        })
        .collect();

    (StatusCode::OK, Json(serde_json::json!({ "data": data }))).into_response()
}

/// The newest PASSING Attestation Result of the enclave `e`, as `lp.jwt`
/// (null when it never passed): a `LEFT JOIN LATERAL` the enclave listing
/// and [`enclave_usage`] share, so both read one measurement for an enclave.
///
/// Not its last result (F-CLEANUP, 2026-11-09): until then the count read
/// `enclaves.last_attestation_id` and kept it only when it passed, so an
/// enclave refused a few minutes (the decision plane restarting, a set left
/// unsigned) used nothing, and the cleanup of 2026-11-08 retired two
/// policies in service. Served by `idx_attestations_enclave_pass`.
pub const NEWEST_PASS_JOIN: &str = "LEFT JOIN LATERAL (\
     SELECT r.jwt FROM attestation_records r \
      WHERE r.enclave_id = e.id AND r.result = 'pass' AND r.jwt IS NOT NULL \
      ORDER BY r.attested_at DESC LIMIT 1) lp ON TRUE";

/// Live enclaves per `(tenant, measurement)`, from their newest PASSING
/// Attestation Result ([`NEWEST_PASS_JOIN`]).
///
/// Also read by the cleanup plan (`rest::cleanup`, ADMIN-CLEAN): one count
/// of a measurement's use for the listing and the plan.
///
/// `None` when the query fails, so the listing says "not established" rather
/// than 0. The result is the one this service signed and stored; its
/// signature is not re-verified here, because this is a count for an operator
/// about to delete a row, not evidence for a Relying Party.
pub async fn enclave_usage(
    state: &AppState,
    scope: Option<Uuid>,
) -> Option<HashMap<(Uuid, String), Usage>> {
    let sql = format!(
        "SELECT e.tenant_id, lp.jwt, e.id, e.node_id, e.status, e.last_attestation_at \
         FROM enclaves e {NEWEST_PASS_JOIN} \
         WHERE ($1::uuid IS NULL OR e.tenant_id = $1) \
           AND e.status <> 'revoked' AND lp.jwt IS NOT NULL"
    );
    let rows: Result<Vec<UsageRow>, _> = sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
    .bind(scope)
    .fetch_all(&state.db)
    .await;
    match rows {
        Ok(rows) => Some(count_by_measurement(rows.into_iter().map(|r| {
            // Not `stale`: clippy's similar_names reads it as `state`.
            let listed = (r.status == "stale").then_some(StaleEnclave {
                id: r.id,
                node_id: r.node_id,
                last_attestation: r.last_attestation_at,
            });
            (r.tenant_id, result_measurement(&r.jwt), listed)
        }))),
        Err(e) => {
            tracing::error!(error = %e, "list_mrenclaves: enclave usage could not be read");
            None
        }
    }
}

/// Per tenant, the enclaves, not revoked, whose measurement no passing
/// result names (enrolled and never passed, or a result without one): the
/// cleanup plan proposes nothing a measurement decides while one exists
/// (F-CLEANUP). `None` when the query fails.
pub async fn unread_enclaves(state: &AppState, scope: Option<Uuid>) -> Option<HashMap<Uuid, i64>> {
    let sql = format!(
        "SELECT e.tenant_id, lp.jwt FROM enclaves e {NEWEST_PASS_JOIN} \
         WHERE ($1::uuid IS NULL OR e.tenant_id = $1) AND e.status <> 'revoked'"
    );
    let rows: Result<Vec<(Uuid, Option<String>)>, _> =
        sqlx::query_as(sqlx::AssertSqlSafe(&*sql)).bind(scope).fetch_all(&state.db).await;
    match rows {
        Ok(rows) => Some(count_unread(rows)),
        Err(e) => {
            tracing::error!(error = %e, "cleanup: the enclaves without a readable measurement could not be read");
            None
        }
    }
}

/// [`unread_enclaves`]'s count: an enclave whose newest passing result is
/// absent or names no measurement counts for its tenant.
fn count_unread(rows: Vec<(Uuid, Option<String>)>) -> HashMap<Uuid, i64> {
    let mut out: HashMap<Uuid, i64> = HashMap::new();
    for (tenant, jwt) in rows {
        if jwt.as_deref().and_then(result_measurement).is_none() {
            *out.entry(tenant).or_default() += 1;
        }
    }
    out
}

/// One enclave whose newest passing result [`enclave_usage`] reads.
#[derive(sqlx::FromRow)]
struct UsageRow {
    tenant_id: Uuid,
    jwt: String,
    id: Uuid,
    node_id: String,
    status: String,
    last_attestation_at: Option<DateTime<Utc>>,
}

/// What one measurement of one tenant is used by.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Usage {
    /// Every enclave counted, the stale ones included.
    pub count: i64,
    /// The counted enclaves whose status is `stale`.
    stale: Vec<StaleEnclave>,
}

/// `cpu_claims.measurement` of a compact Attestation Result, lowercase.
///
/// Reads the payload only; see [`enclave_usage`] for why the signature is not
/// checked. `None` for anything that is not a three-part JWS with that claim
/// as a non-empty string - an empty measurement is what a result carried when
/// the verifier's field was misread, and it matches no whitelist row.
pub fn result_measurement(jwt: &str) -> Option<String> {
    let mut parts = jwt.split('.');
    let (_, payload, _) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let bytes = occam_shared::crypto::base64url_decode(payload).ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let m = claims
        .get("cpu_claims")?
        .get("measurement")?
        .as_str()?
        .to_ascii_lowercase();
    (!m.is_empty()).then_some(m)
}

/// Count enclaves per `(tenant, measurement)`, and list the stale ones among
/// them. An enclave whose result names no measurement counts for none. Keyed
/// by tenant because two tenants running the same image hold the same value,
/// and each row is one tenant's.
fn count_by_measurement(
    rows: impl Iterator<Item = (Uuid, Option<String>, Option<StaleEnclave>)>,
) -> HashMap<(Uuid, String), Usage> {
    let mut usage: HashMap<(Uuid, String), Usage> = HashMap::new();
    for (tenant, measurement, stale) in rows {
        if let Some(m) = measurement {
            let u = usage.entry((tenant, m)).or_default();
            u.count += 1;
            u.stale.extend(stale);
        }
    }
    usage
}

/// `POST /enclaves/mrenclaves` - approve a measurement.
async fn add_mrenclave(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Json(body): Json<AddMrenclaveRequest>,
) -> impl IntoResponse {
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

    let bytes = match parse_mrenclave(&body.mrenclave) {
        Ok(b) => b,
        Err(message) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                OccamErrorCode::ValidationFailed,
                &message,
            )
        }
    };

    // A `build` claim without a reference is not a claim.
    //
    // `build` is the label that says "this value came from the image, not
    // from the machine". Accepting it with nothing naming the artefact would
    // make the stronger case free to assert and impossible to check, which is
    // worse than not recording provenance at all - it would put a reassuring
    // word on the same circular registration.
    let source_ref = body.source_ref.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if body.source == MeasurementSource::Build && source_ref.is_none() {
        return error_response(
            StatusCode::BAD_REQUEST,
            OccamErrorCode::ValidationFailed,
            "source \"build\" requires source_ref naming what the measurement \
             was computed from (an image digest, a build id, a tag)",
        );
    }
    // The service's own sentences are the service's alone: before the entry,
    // before any write.
    if let Some(message) = source_ref.and_then(caller_source_ref_refusal) {
        return error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, message);
    }

    // The entry before the write, and no write without it (2026-09-28: an
    // audit entry is mandatory). Until then it was written only when a row
    // was added, which needs the write's answer; the price of writing first
    // is that re-approving a value already approved also leaves an entry -
    // one that describes a request, which `"added": false` then qualifies.
    let actor = crate::middleware::auth::audit_actor(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
    );
    // The tenant's ceiling of measurements (SEC-QUOTA-1), counted here
    // before the entry, without a lock, and again under the tenant's lock in
    // the transaction of the write (`store_registered`): a value registered
    // again adds nothing.
    if let Err(refusal) =
        crate::rest::quota::precheck(&state.db, tenant_id, crate::rest::quota::Adding::Measurement(&bytes)).await
    {
        return *refusal;
    }
    let entry = approval_entry(tenant_id, actor, &bytes, body.source, source_ref, None);
    if state.audit_client.require(entry).await.is_err() {
        return crate::rest::audit_unavailable();
    }

    let result = store_registered(&state, tenant_id, &bytes, body.source.as_str(), source_ref).await;

    match result {
        Ok(rows_written) => {
            if rows_written > 0 {
                tracing::warn!(
                    %tenant_id,
                    mrenclave = %to_hex(&bytes),
                    source = body.source.as_str(),
                    source_ref = source_ref.unwrap_or("-"),
                    "MRENCLAVE approved - this tenant will now enrol agents reporting it"
                );
            }
            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "tenant_id": tenant_id,
                    "mrenclave": to_hex(&bytes),
                    "added": rows_written > 0,
                    "source": body.source.as_str(),
                    "source_ref": source_ref,
                })),
            )
                .into_response()
        }
        // `store_registered` a deja journalise la cause reelle - l'erreur sqlx
        // ou le KMS injoignable - et rendu la reponse. La reemballer ici
        // n'ajouterait qu'une seconde ligne de journal disant moins que la
        // premiere, et `Response` ne s'affiche pas de toute facon.
        Err(rendered) => *rendered,
    }
}

/// Decode 64 hex characters into a SHA-256.
fn parse_sha256(hex: &str, field: &str) -> Result<[u8; 32], String> {
    let hex = hex.trim();
    if hex.len() != 64 {
        return Err(format!(
            "{field} must be 64 hex characters, got {}",
            hex.len()
        ));
    }
    let mut out = [0u8; 32];
    // The remainder is provably empty: the length was checked to be exactly
    // 64 immediately above, so `.0` is all 32 pairs and `out` is filled.
    for (i, pair) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let text = std::str::from_utf8(pair).map_err(|_| format!("{field} is not hex"))?;
        out[i] = u8::from_str_radix(text, 16).map_err(|_| format!("{field} is not hex"))?;
    }
    Ok(out)
}

/// `POST /enclaves/mrenclaves/compute` - approve an image, not a number.
///
/// The firmware is the raw request body; the launch parameters are the query.
/// The service computes the digest itself and stores it with `source = build`
/// **on its own authority**, so `build` stops being a word a caller may attach
/// to a value nobody checked. The caller cannot choose the source here; that
/// is the whole difference from `POST /enclaves/mrenclaves`.
///
/// # What it establishes, and what it does not
///
/// It establishes that *this firmware, launched this way, measures to this
/// value*. The arithmetic behind that was cross-checked against
/// `sev-snp-measure` step by step and against an EPYC 9135's own report on
/// 2026-09-20 - see `occam_shared::snp_measurement`.
///
/// It does not establish that the firmware is the one a reproducible build
/// produced. Nothing reachable from an HTTP endpoint can: the service is
/// handed bytes and can only say what they measure to. An operator who
/// uploads a firmware they did not build has moved the circularity, not
/// removed it - which is why the response names the inputs rather than
/// implying an endorsement.
///
/// Omitting `kernel_sha256` asks for the digest of a `-bios` boot, which
/// covers the firmware alone and therefore constrains no kernel, no initrd
/// and no agent. That is a valid thing to want and a bad thing to want by
/// accident, so the response says which of the two it computed.
/// The query fields that decide the guest's shape, parsed and refused one by
/// one.
///
/// Lifted out of `compute_mrenclave` on 2026-09-20 because that handler was
/// 153 lines against clippy's 100 - a `deny(clippy::pedantic)` error that no
/// amount of reading on the authoring workstation would have found, since no
/// cargo command runs there. It is a real seam and not a line-count dodge:
/// everything here reads the query and nothing touches the firmware bytes,
/// the database or the response body.
///
/// Each field is refused on its own so the caller is told which one is wrong.
/// A single "bad parameters" would send somebody re-checking all four.
/// The three values `parse_guest_params` resolves out of the query.
///
/// A struct rather than a tuple because clippy's `type_complexity` was right:
/// `Result<(Option<[u8; 32]>, Option<[u8; 32]>, u32), Response>` is a
/// signature nobody reads twice, and two of its three members have the same
/// type, so a caller destructuring positionally can swap kernel and initrd
/// with nothing to notice.
struct GuestParams {
    /// SHA-256 of the kernel, when a measured direct boot was asked for.
    kernel: Option<[u8; 32]>,
    /// SHA-256 of the initrd. Only meaningful alongside a kernel.
    initrd: Option<[u8; 32]>,
    /// Number of virtual processors.
    vcpus: usize,
    /// The CPUID signature the VMSA save areas depend on.
    vcpu_sig: u32,
}

/// The refusal is boxed because `axum::response::Response` is large, and
/// clippy's `result_large_err` is right that every caller pays for it in the
/// happy path. Boxing moves that cost onto the path that is already failing.
type GuestParamsResult = Result<GuestParams, Box<axum::response::Response>>;

fn parse_guest_params(q: &ComputeMrenclaveQuery) -> GuestParamsResult {
    let refuse = |m: &str| {
        Box::new(error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, m))
    };
    // The TDX parameters, refused by name: this digest would not read them.
    tdx::foreign_parameter(q, tdx::ComputeTee::SevSnp).map_err(|m| refuse(m.as_str()))?;
    // Required since the struct also carries TDX queries, where they are
    // refused. Until 2026-10-02 serde required them and axum's query
    // rejection answered their absence in plain text.
    let Some(vcpus) = q.vcpus else {
        return Err(refuse(
            "vcpus is required for SEV_SNP: one VMSA page enters the digest per vCPU",
        ));
    };
    // An initrd with no kernel is refused rather than ignored. The reference
    // implementation ignores a kernel it cannot place and returns a digest for
    // a guest that boots something else; a digest for the wrong guest,
    // delivered as a success, is the failure this whole path exists to avoid.
    if q.initrd_sha256.is_some() && q.kernel_sha256.is_none() {
        return Err(refuse(
            "initrd_sha256 without kernel_sha256: an initrd is measured only \
             as part of a direct boot",
        ));
    }
    let kernel = match q.kernel_sha256.as_deref().map(|h| parse_sha256(h, "kernel_sha256")) {
        Some(Ok(k)) => Some(k),
        Some(Err(m)) => {
            return Err(Box::new(error_response(
                StatusCode::BAD_REQUEST,
                OccamErrorCode::ValidationFailed,
                &m,
            )))
        }
        None => None,
    };
    let initrd = match q.initrd_sha256.as_deref().map(|h| parse_sha256(h, "initrd_sha256")) {
        Some(Ok(k)) => Some(k),
        Some(Err(m)) => {
            return Err(Box::new(error_response(
                StatusCode::BAD_REQUEST,
                OccamErrorCode::ValidationFailed,
                &m,
            )))
        }
        None => None,
    };

    let vcpu_sig = vcpu_signature(q).map_err(refuse)?;

    Ok(GuestParams { kernel, initrd, vcpus, vcpu_sig })
}

/// The CPU signature of the save areas, from exactly one of `vcpu_type` (a
/// QEMU model name) and `vcpu_sig` (CPUID leaf 1 EAX, for `-cpu host`), or
/// the refusal's text. A zero signature is refused: no processor reports it,
/// and it is what a caller that read nothing would send.
fn vcpu_signature(q: &ComputeMrenclaveQuery) -> Result<u32, &'static str> {
    match (q.vcpu_type.as_deref(), q.vcpu_sig) {
        (Some(_), Some(_)) => Err("vcpu_type and vcpu_sig together: send one, the model name QEMU \
                                   was given as -cpu or, for -cpu host, the host's CPUID leaf 1 EAX"),
        (None, None) => Err("vcpu_type or vcpu_sig is required for SEV_SNP: QEMU's -cpu value, for \
                             example EPYC-v4, or for -cpu host the host's CPUID leaf 1 EAX"),
        (None, Some(0)) => Err("vcpu_sig 0 is no CPU signature: send the host's CPUID leaf 1 EAX"),
        (None, Some(sig)) => Ok(sig),
        (Some(t), None) => occam_shared::snp_vmsa::cpu_sig_for_model(t).ok_or(
            "unknown vcpu_type. The save areas depend on it, so there is no \
             safe default to fall back to - send the value QEMU was given as \
             -cpu, for example EPYC-v4, EPYC-Milan or EPYC-Turin, or vcpu_sig \
             for -cpu host",
        ),
    }
}

/// How `source_ref` names the vCPUs' signature: the model name given, or
/// `sig 0x<8 hex>` for `vcpu_sig`.
fn vcpu_label(q: &ComputeMrenclaveQuery) -> String {
    q.vcpu_sig.map_or_else(
        || q.vcpu_type.clone().unwrap_or_default(),
        |sig| format!("sig {sig:#010x}"),
    )
}

/// The root hash `?root_hash=` asks to record, checked against the measured
/// command line - `Ok(None)` when none was asked for.
///
/// Refused, with the reason: without a kernel (there is no measured command
/// line in a `-bios` boot), when it is not 64 hex characters, and unless
/// `cmdline` carries exactly one `roothash=` token equal to it in lowercase.
/// The rules are `occam_shared::measured_root`'s, the module the guest's
/// init follows too.
fn checked_root_hash(q: &ComputeMrenclaveQuery, cmdline: &str) -> Result<Option<String>, String> {
    let Some(given) = q.root_hash.as_deref() else {
        return Ok(None);
    };
    if q.kernel_sha256.is_none() {
        return Err("root_hash without kernel_sha256: a root hash is read from the measured \
                    command line, and only a measured direct boot has one"
            .to_owned());
    }
    let root_hash =
        occam_shared::measured_root::parse_root_hash(given).map_err(|e| e.to_string())?;
    occam_shared::measured_root::cmdline_carries(cmdline, &root_hash)
        .map_err(|e| e.to_string())?;
    Ok(Some(root_hash))
}

/// [`checked_root_hash`], its refusal rendered as the 400 this route answers.
///
/// Out of `compute_mrenclave` for clippy's 100-line limit, like
/// `parse_guest_params`, and boxed for the same reason.
fn root_hash_or_refusal(
    q: &ComputeMrenclaveQuery,
    cmdline: &str,
    tenant_id: Uuid,
) -> Result<Option<String>, Box<axum::response::Response>> {
    checked_root_hash(q, cmdline).map_err(|message| {
        tracing::info!(%tenant_id, reason = %message, "root_hash refused");
        Box::new(error_response(
            StatusCode::BAD_REQUEST,
            OccamErrorCode::ValidationFailed,
            &message,
        ))
    })
}

/// The `mrenclave.added` entry both approval routes write, **before** the
/// row (2026-09-28: an audit entry is mandatory).
///
/// One function for `POST /enclaves/mrenclaves` and `/compute`, whose two
/// hand-written formats were already the same string: `mrenclave:<hex>
/// source:<source>`, then ` ref:<source_ref>` and ` root_hash:<hash>` when
/// present.
///
/// Until 2026-09-28 the entry was written only after a row was added, and a
/// failure to store it was ignored because the measurement was already in the
/// database. Written first, it describes the approval requested: a repeat of
/// one already approved leaves an entry too, and the answer's `"added":
/// false` says nothing changed.
fn approval_entry(
    tenant_id: Uuid,
    actor: AuditActor,
    measurement: &[u8],
    source: MeasurementSource,
    source_ref: Option<&str>,
    root_hash: Option<&str>,
) -> AuditEntry {
    AuditEntry {
        tenant_id,
        actor: actor.kind,
        actor_id: actor.id,
        action: AuditAction::MrenclaveAdded,
        enclave_id: None,
        details_plaintext: format!(
            "mrenclave:{} source:{}{}{}",
            to_hex(measurement),
            source.as_str(),
            source_ref.map_or_else(String::new, |r| format!(" ref:{r}")),
            root_hash.map_or_else(String::new, |h| format!(" root_hash:{h}"))
        )
        .into_bytes(),
    }
}

/// The 201 body.
///
/// Out of the handler on 2026-09-20 for clippy's 100-line limit, and it earns
/// its own function anyway: every field here is part of the route's contract
/// and the conformance suite in `rest/mod.rs` checks the shape against
/// `openapi.json`. One place to change when that contract changes.
#[allow(clippy::too_many_arguments, reason = "\
    Eight values that are each part of the response contract. Grouping them \
    into a struct would mean a type that exists only to be destructured one \
    line later, and the conformance suite already names the fields.")]
fn computed_response(
    tenant_id: uuid::Uuid,
    stored: &[u8],
    digest_full: &str,
    added: bool,
    source_ref: &str,
    covers: &str,
    root_hash: Option<&str>,
    measurement: &occam_shared::snp_measurement::Measurement,
) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "tenant_id": tenant_id,
            "mrenclave": to_hex(stored),
            "digest_full": digest_full,
            "added": added,
            "source": MeasurementSource::Build.as_str(),
            "source_ref": source_ref,
            "covers": covers,
            // `null` when none was asked for. When present it is the value
            // the row now records, checked against the `roothash=` token.
            "root_hash": root_hash,
            // Every intermediate value, one line per group of pages, in the
            // format tools/snp-digest-steps.py prints from sev-snp-measure. A
            // caller who disagrees with the result can diff the two and the
            // first differing line names the stage - which a single number
            // cannot.
            "transcript": measurement.transcript(),
        })),
    )
        .into_response()
}

/// What a `build` row's `source_ref` writes before the SHA-256 of the
/// firmware the measurement was computed with, SEV-SNP and TDX alike
/// (`tdx::source_ref`): `OVMF sha256 <64 lowercase hex>`. The SEV-SNP sentence
/// carried the firmware's size alone until 2026-11-28; a row written before
/// names no firmware, and [`firmware_sha256_of`] answers `None` for it.
pub const FIRMWARE_SHA256_MARKER: &str = "OVMF sha256 ";

/// What every `source_ref` this service writes itself opens with: the three
/// `/compute` sentences ([`provenance`], `tdx::source_ref`,
/// `cloud_hypervisor::source_ref`). The listings read a row's launch from
/// what follows it (`enclave_role::CLOUD_HYPERVISOR_SOURCE_REF_PREFIX`,
/// `firmware_usage`'s SEV-SNP sentence), so a caller's own text may not open
/// with it ([`caller_source_ref_refusal`]).
pub const SERVICE_SOURCE_REF_PREFIX: &str = "computed by api-gw:";

/// The 400 of a caller's `source_ref` that reads as one the service wrote.
const CALLER_SOURCE_REF_REFUSED: &str = "source_ref may not contain \"OVMF sha256 \" nor start with \
     \"computed by api-gw:\": the service writes both itself, for a measurement it computed \
     (POST /enclaves/mrenclaves/compute), and reads them back to link a row to its firmware \
     and its launch. Name the artefact another way (an image digest, a build id, a tag)";

/// Why `POST /enclaves/mrenclaves` refuses a caller's `source_ref` (trimmed),
/// or `None`.
///
/// A row's `source_ref` is read back by the service: [`firmware_sha256_of`]
/// links it to a published firmware (the enclave's page, a firmware's usage,
/// the guard of its unpublication), and a sentence opening with
/// [`SERVICE_SOURCE_REF_PREFIX`] is read as one `/compute` wrote (the
/// enclave's role, a SEV-SNP row naming no firmware). Until 2026-12-05 a
/// tenant could type either: a row naming two firmwares was classified under
/// the first by the usage view while the unpublication's guard matched the
/// second, so an administrator was told the firmware could be unpublished
/// and every attempt answered 409. `/compute` writes its sentences itself
/// and never comes through here. Rows already stored are not rewritten: the
/// SQL of `firmware_usage` reads them exactly as [`firmware_sha256_of`] does.
fn caller_source_ref_refusal(source_ref: &str) -> Option<&'static str> {
    (source_ref.contains(FIRMWARE_SHA256_MARKER) || source_ref.starts_with(SERVICE_SOURCE_REF_PREFIX))
        .then_some(CALLER_SOURCE_REF_REFUSED)
}

/// The SHA-256 of the firmware a `source_ref` names, lowercase hex, or
/// `None` when it names none (an `observed` row, a SEV-SNP row written
/// before 2026-11-28, a sentence of another writer).
///
/// The one reader of what [`provenance`] and `tdx::source_ref` write, both
/// in this crate: the enclave's measurement route links the enclave to its
/// published firmware through it (`rest::enclave_measurement`).
///
/// The rule, which `firmware_usage::ROWS_SQL` and `UNPUBLISH_SQL` restate
/// in SQL and a test holds to this function over one table of strings
/// (`FIRMWARE_NAMING_CASES`): the FIRST marker in the text, then exactly
/// 64 characters of lowercase hexadecimal, then the end of the text or a
/// character that is no hexadecimal digit of either case. Anything else
/// names no firmware, a second marker further on included.
#[must_use]
pub fn firmware_sha256_of(source_ref: &str) -> Option<String> {
    let (_, after) = source_ref.split_once(FIRMWARE_SHA256_MARKER)?;
    let hex = after.get(..64)?;
    let ends = after[64..].chars().next().is_none_or(|c| !c.is_ascii_hexdigit());
    let lower_hex = hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    (ends && lower_hex).then(|| hex.to_owned())
}

/// Strings and the firmware each names (`"-"`: none), `{A}` and `{B}` standing
/// for two SHA-256 in lowercase hex and `{AU}` for the first in upper case:
/// the one table [`firmware_sha256_of`] and the SQL of `firmware_usage` are
/// both held to ([`firmware_naming_cases`] expands it).
#[cfg(test)]
pub const FIRMWARE_NAMING_CASES: [(&str, &str); 16] = [
    ("computed by api-gw: firmware 1 bytes, OVMF sha256 {A}, 2 x EPYC-v4", "A"),
    ("computed by api-gw: TDX, OVMF sha256 {B}, memory 8G", "B"),
    ("OVMF sha256 {A}", "A"),
    ("OVMF sha256 {A} and more", "A"),
    // Two markers: the first decides, whatever the second names.
    ("OVMF sha256 {A} OVMF sha256 {B}", "A"),
    ("OVMF sha256 {B}, then OVMF sha256 {A}", "B"),
    ("OVMF sha256 0000000000000000000000000000000000000000000000000000000000000000 OVMF sha256 {B}", "0"),
    // A first marker that names nothing hides a well-formed second one.
    ("OVMF sha256 none, OVMF sha256 {A}", "-"),
    ("OVMF sha256 {AU}", "-"),
    ("OVMF sha256 {AU}, OVMF sha256 {A}", "-"),
    // 65 hexadecimal digits, of either case, are not a SHA-256.
    ("OVMF sha256 {A}a, x", "-"),
    ("OVMF sha256 {A}F", "-"),
    // 63, and a character of several bytes inside the 64.
    ("OVMF sha256 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde", "-"),
    ("OVMF sha256 \u{e9}123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0", "-"),
    ("computed by api-gw: firmware 4194304 bytes, 2 x EPYC-v4, sev_features 0x1, covers OVMF", "-"),
    ("observed on the lab", "-"),
];

/// [`FIRMWARE_NAMING_CASES`] for the firmwares `a` and `b` (lowercase hex):
/// each string, and the SHA-256 [`firmware_sha256_of`] must read from it.
#[cfg(test)]
pub fn firmware_naming_cases(a: &str, b: &str) -> Vec<(String, Option<String>)> {
    FIRMWARE_NAMING_CASES
        .iter()
        .map(|(text, names)| {
            let text = text.replace("{AU}", &a.to_uppercase()).replace("{A}", a).replace("{B}", b);
            let names = match *names {
                "A" => Some(a.to_owned()),
                "B" => Some(b.to_owned()),
                "0" => Some("0".repeat(64)),
                _ => None,
            };
            (text, names)
        })
        .collect()
}

/// What this measurement covers, and the sentence recording how it was
/// obtained.
///
/// `covers` is the distinction that matters most on this route and the one
/// two 48-byte digests cannot express between them: a measured direct boot
/// binds the kernel, the initrd and therefore the agent, while a firmware-only
/// boot binds none of them. Both are 48 bytes and nothing downstream can tell
/// them apart, so the answer is recorded here in words.
///
/// `source_ref` is written by the service from what it was actually given. An
/// operator cannot supply it: the whole point of this route is that the
/// provenance is derived rather than asserted.
fn provenance(
    q: &ComputeMrenclaveQuery,
    firmware_len: usize,
    firmware_sha256: &str,
    guest: &occam_shared::snp_measurement::GuestShape<'_>,
    root_hash: Option<&str>,
) -> (&'static str, String) {
    // A root hash is accepted only with a kernel (`checked_root_hash`), so the
    // first arm never describes a firmware-only boot.
    let covers = if root_hash.is_some() {
        occam_shared::measured_root::COVERS_WITH_ROOT
    } else if guest.direct_boot.is_some() {
        "OVMF, kernel, initrd, cmdline, VMSA"
    } else {
        "OVMF and VMSA only - no kernel, no initrd, no agent"
    };
    let source_ref = format!(
        "computed by api-gw: firmware {firmware_len} bytes, {FIRMWARE_SHA256_MARKER}{firmware_sha256}, {} x {}, sev_features {:#x}, covers {covers}",
        guest.vcpus,
        vcpu_label(q),
        guest.sev_features
    );
    (covers, source_ref)
}

/// Write the approval, and report how many rows it actually created.
///
/// `ON CONFLICT DO NOTHING` makes a repeat call a no-op, which is what lets a
/// provisioning script re-run without a special case. The row count is
/// returned rather than the driver's result type so the caller says
/// `rows_written > 0` and not `r.rows_affected() > 0` - the same claim with
/// one fewer thing to know.
/// Le MAC de la porte 1 pour une ligne de liste blanche.
///
/// Calcule ici et non dans les fonctions d'insertion, parce que l'appelant est
/// le seul a savoir rendre un refus HTTP : une cle que OKMS ne deroule pas est
/// un 503, pas une ligne ecrite sans MAC.
///
/// **Aucun chemin n'insere sans MAC.** Une ligne de schema 0 ne peut naitre
/// que d'une base anterieure a cette version, jamais de ce code : c'est ce qui
/// permet a `enrollment-svc` de traiter le schema 0 comme une anomalie
/// datable plutot que comme un etat courant.
///
/// The scheme comes back with the MAC, from
/// `whitelist_integrity::authenticate_row`: scheme 3 for every row written
/// since 2026-09-28 - the length-prefixed MAC over the full measurement and,
/// when the row records one, its root hash. The caller binds both, so no
/// writer here can store a root hash under a MAC that does not cover it.
async fn row_mac(
    state: &AppState,
    tenant_id: uuid::Uuid,
    mrenclave: &[u8],
    source: &str,
    source_ref: Option<&str>,
    root_hash: Option<&str>,
) -> Result<
    (
        occam_shared::whitelist_integrity::RowMacScheme,
        [u8; occam_shared::whitelist_integrity::ROW_MAC_LEN],
    ),
    Box<axum::response::Response>,
> {
    let refuse = |what: &str| {
        tracing::error!(tenant_id = %tenant_id, reason = what, "whitelist MAC unavailable");
        Box::new(error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            OccamErrorCode::KmsUnavailable,
            "Could not authenticate the whitelist entry",
        ))
    };

    let digest = occam_shared::Measurement::from_bytes(mrenclave)
        .map_err(|_| refuse("not a 32- or 48-byte measurement"))?;

    let key = occam_shared::whitelist_integrity::load_or_create_key(
        &state.db,
        &*state.kms,
        tenant_id,
    )
    .await
    .map_err(|e| {
        tracing::error!(tenant_id = %tenant_id, error = %e, "whitelist MAC key unavailable");
        refuse("key unavailable")
    })?;

    Ok(occam_shared::whitelist_integrity::authenticate_row(
        &key,
        tenant_id,
        &digest,
        Some(source),
        source_ref,
        root_hash,
    ))
}

/// Ecrit une mesure enregistree a la main, MAC compris.
///
/// Symetrique de [`store_computed`] : le MAC est calcule ici plutot que chez
/// l'appelant, pour qu'aucun chemin d'ecriture ne puisse oublier de le poser -
/// c'est la propriete dont `enrollment-svc` depend pour traiter un
/// `mac_scheme = 0` comme une anomalie datable et non comme un etat courant.
async fn store_registered(
    state: &AppState,
    tenant_id: uuid::Uuid,
    mrenclave: &[u8],
    source: &str,
    source_ref: Option<&str>,
) -> Result<u64, Box<axum::response::Response>> {
    // Never a root hash here: this path takes a caller's number, and only
    // `/compute` has the command line to check a root hash against.
    let (scheme, mac) = row_mac(state, tenant_id, mrenclave, source, source_ref, None).await?;
    let mut tx = counted_tx(state, tenant_id, mrenclave).await?;

    // `DO UPDATE ... WHERE mac_scheme = 0` et non `DO NOTHING`, corrige le
    // 2026-09-21 : sans cela, reenregistrer une mesure deja presente ne faisait
    // rien, et le chemin de migration que la documentation decrivait -
    // « re-register the measurement to authenticate it » - n'existait pas.
    // Une ligne anterieure a la porte 1 restait non authentifiee pour
    // toujours. Trouve en regardant une base vivante, pas en relisant.
    //
    // Le `WHERE` est la moitie qui compte. Il borne la mise a jour aux lignes
    // de schema 0, donc :
    //   - une ligne ancienne est promue, avec la provenance que l'appelant
    //     affirme maintenant - c'est un administrateur authentifie qui
    //     approuve cette mesure, et c'est exactement ce qu'il demande ;
    //   - une ligne deja authentifiee n'est PAS reecrite. Sans ce garde-fou,
    //     une seconde approbation changerait `source` sous une ligne que la
    //     porte 1 protege, ce qui reviendrait a offrir par l'API l'attaque que
    //     la porte refuse en base.
    let rows = sqlx::query(
        "INSERT INTO mrenclave_whitelist \
           (tenant_id, mrenclave, source, source_ref, mac, mac_scheme) \
         VALUES ($1, $2, $3, $4, $5, $6) \
         ON CONFLICT (tenant_id, mrenclave) DO UPDATE \
            SET mac        = EXCLUDED.mac, \
                mac_scheme = EXCLUDED.mac_scheme, \
                source     = EXCLUDED.source, \
                source_ref = EXCLUDED.source_ref \
          WHERE mrenclave_whitelist.mac_scheme = 0",
    )
    .bind(tenant_id)
    .bind(mrenclave)
    .bind(source)
    .bind(source_ref)
    .bind(mac.as_slice())
    .bind(scheme.as_i16())
    .execute(&mut *tx)
    .await
    .map(|r| r.rows_affected())
    .map_err(|e| {
        tracing::error!(error = %e, "failed to store a registered measurement");
        Box::new(error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            OccamErrorCode::KmsUnavailable,
            "Could not store the measurement",
        ))
    })?;
    committed(tx, rows).await
}

async fn store_computed(
    state: &AppState,
    tenant_id: uuid::Uuid,
    stored: &[u8],
    source_ref: &str,
    root_hash: Option<&str>,
) -> Result<u64, Box<axum::response::Response>> {
    let (scheme, mac) = row_mac(
        state,
        tenant_id,
        stored,
        MeasurementSource::Build.as_str(),
        Some(source_ref),
        root_hash,
    )
    .await?;
    let mut tx = counted_tx(state, tenant_id, stored).await?;

    // `DO UPDATE ... WHERE mac_scheme = 0` et non `DO NOTHING`, corrige le
    // 2026-09-21 : sans cela, reenregistrer une mesure deja presente ne faisait
    // rien, et le chemin de migration que la documentation decrivait -
    // « re-register the measurement to authenticate it » - n'existait pas.
    // Une ligne anterieure a la porte 1 restait non authentifiee pour
    // toujours. Trouve en regardant une base vivante, pas en relisant.
    //
    // Le `WHERE` est la moitie qui compte. Il borne la mise a jour aux lignes
    // de schema 0, donc :
    //   - une ligne ancienne est promue, avec la provenance que l'appelant
    //     affirme maintenant - c'est un administrateur authentifie qui
    //     approuve cette mesure, et c'est exactement ce qu'il demande ;
    //   - une ligne deja authentifiee n'est PAS reecrite. Sans ce garde-fou,
    //     une seconde approbation changerait `source` sous une ligne que la
    //     porte 1 protege, ce qui reviendrait a offrir par l'API l'attaque que
    //     la porte refuse en base.
    //
    // One exception since 2026-09-25: a row that records no root hash gains
    // one from a `/compute?root_hash=` that checked it. It is rewritten
    // whole - `source = build`, this call's `source_ref`, a scheme-2 MAC over
    // all of it - because every value is one this handler derived itself
    // from an image that measures to exactly this row's value; nothing in it
    // is a caller's assertion. A row that already records a root hash is
    // never rewritten, and no path here ever removes one.
    let rows = sqlx::query(
        "INSERT INTO mrenclave_whitelist \
           (tenant_id, mrenclave, source, source_ref, mac, mac_scheme, root_hash) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) \
         ON CONFLICT (tenant_id, mrenclave) DO UPDATE \
            SET mac        = EXCLUDED.mac, \
                mac_scheme = EXCLUDED.mac_scheme, \
                source     = EXCLUDED.source, \
                source_ref = EXCLUDED.source_ref, \
                root_hash  = EXCLUDED.root_hash \
          WHERE mrenclave_whitelist.mac_scheme = 0 \
             OR (EXCLUDED.root_hash IS NOT NULL AND mrenclave_whitelist.root_hash IS NULL)",
    )
    .bind(tenant_id)
    .bind(stored)
    .bind(MeasurementSource::Build.as_str())
    .bind(source_ref)
    .bind(mac.as_slice())
    .bind(scheme.as_i16())
    .bind(root_hash)
    .execute(&mut *tx)
    .await
    .map(|r| r.rows_affected())
    .map_err(|e| {
        tracing::error!(error = %e, "failed to store a computed measurement");
        Box::new(error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            OccamErrorCode::KmsUnavailable,
            "Could not store the measurement",
        ))
    })?;
    committed(tx, rows).await
}

/// The transaction of a whitelist write, the tenant's ceiling of
/// measurements counted in it under the tenant's lock (SEC-QUOTA-1). Begun
/// once the row's MAC is computed, so that neither the key's load nor the
/// audit entry is waited for under the lock: the write and the commit are
/// all that follow.
async fn counted_tx(
    state: &AppState,
    tenant_id: uuid::Uuid,
    value: &[u8],
) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, Box<axum::response::Response>> {
    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|e| Box::new(crate::rest::read_unavailable("tenant's whitelist", &e)))?;
    crate::rest::quota::check(&mut tx, tenant_id, crate::rest::quota::Adding::Measurement(value)).await?;
    Ok(tx)
}

/// `rows`, once `tx` is committed: a commit that fails stores nothing, and
/// answers as a write that failed.
async fn committed(tx: sqlx::Transaction<'_, sqlx::Postgres>, rows: u64) -> Result<u64, Box<axum::response::Response>> {
    tx.commit().await.map(|()| rows).map_err(|e| {
        tracing::error!(error = %e, "failed to commit a measurement");
        Box::new(error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            OccamErrorCode::KmsUnavailable,
            "Could not store the measurement",
        ))
    })
}

/// The guest `/compute` measures, owned, so that it can be sent to the
/// blocking pool and handed back for `provenance`.
struct OwnedGuest {
    /// The OVMF image. `Bytes`, so moving it copies no firmware.
    firmware: Bytes,
    /// Number of virtual processors.
    vcpus: usize,
    /// The CPUID signature the VMSA save areas depend on.
    vcpu_sig: u32,
    /// The `SEV_FEATURES` mask.
    sev_features: u64,
    /// SHA-256 of the kernel, for a measured direct boot.
    kernel: Option<[u8; 32]>,
    /// SHA-256 of the initrd, only alongside a kernel.
    initrd: Option<[u8; 32]>,
    /// The kernel command line, byte for byte.
    cmdline: String,
}

impl OwnedGuest {
    /// The borrowed form `occam_shared::snp_measurement` reads. Built in one
    /// place, so the guest measured and the guest described are one guest.
    fn shape(&self) -> occam_shared::snp_measurement::GuestShape<'_> {
        occam_shared::snp_measurement::GuestShape {
            firmware: &self.firmware,
            vcpus: self.vcpus,
            vcpu_sig: self.vcpu_sig,
            sev_features: self.sev_features,
            direct_boot: self.kernel.map(|kernel_sha256| {
                occam_shared::snp_measurement::DirectBoot {
                    kernel_sha256,
                    initrd_sha256: self.initrd,
                    cmdline: self.cmdline.as_str(),
                }
            }),
        }
    }
}

/// What `measure_off_runtime` hands back: the guest, and its digest.
/// The guest, its measurement, and the firmware's SHA-256 in lowercase hex
/// (hashed on the blocking pool with the measurement, for `source_ref`).
type Measured = (OwnedGuest, occam_shared::snp_measurement::Measurement, String);

/// The launch digest, computed on tokio's blocking pool.
///
/// Folding a firmware image page by page, and one VMSA page per vCPU up to
/// `MAX_VCPUS`, is CPU work with no await point in it. Run on an async
/// worker, as it was until 2026-09-28, it held that worker for the whole
/// computation, and every other request queued on it - heartbeats and
/// attestations included - waited behind one upload. The guest goes to the
/// pool and comes back with its digest, so the caller can still describe it.
async fn measure_off_runtime(
    owned: OwnedGuest,
    tenant_id: Uuid,
) -> Result<Measured, Box<axum::response::Response>> {
    let joined = tokio::task::spawn_blocking(move || {
        let result = occam_shared::snp_measurement::launch_measurement(&owned.shape());
        let firmware_sha256 = hex::encode(occam_shared::crypto::sha256(&owned.firmware));
        (owned, result, firmware_sha256)
    })
    .await;
    match joined {
        Ok((owned, Ok(measurement), firmware_sha256)) => Ok((owned, measurement, firmware_sha256)),
        Ok((_, Err(e), _)) => {
            // The error text names the firmware, the section or the parameter
            // that is wrong. It is returned rather than flattened, because a
            // caller who uploaded the wrong .fd needs to be told which of
            // "this is not an OVMF", "it carries no SEV metadata" and "it has
            // no SNP_KERNEL_HASHES section to record your kernel" applies.
            tracing::info!(%tenant_id, error = %e, "measurement refused");
            Err(Box::new(error_response(
                StatusCode::BAD_REQUEST,
                OccamErrorCode::ValidationFailed,
                &e.to_string(),
            )))
        }
        Err(e) => {
            // The computation panicked, or the runtime is shutting down. No
            // digest, and nothing stored.
            tracing::error!(%tenant_id, error = %e, "the measurement task did not complete");
            Err(Box::new(error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::ValidationFailed,
                "The measurement could not be computed",
            )))
        }
    }
}

async fn compute_mrenclave(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Query(q): Query<ComputeMrenclaveQuery>,
    firmware: Bytes,
) -> impl IntoResponse {
    let tenant_id = match crate::rest::scope::creation_tenant(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
        q.tenant_id,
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
    // Who the approval's audit entry names, on both routes below: the
    // caller's own identity, never the "dashboard" of every entry until
    // 2026-10-05.
    let actor = crate::middleware::auth::audit_actor(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
    );

    if firmware.is_empty() {
        return error_response(
            StatusCode::BAD_REQUEST,
            OccamErrorCode::ValidationFailed,
            "the request body must be the OVMF image, raw. It is not base64 \
             and not a JSON field: send the .fd file as the body with \
             Content-Type: application/octet-stream",
        );
    }

    // The TEE, then the launcher (CH-1): a `vmm` the TEE has no model for is
    // refused before anything is computed.
    let route = tdx::compute_tee(&q)
        .and_then(|tee| cloud_hypervisor::vmm(&q, tee).map(|vmm| (tee, vmm)));
    match route {
        Ok((tdx::ComputeTee::SevSnp, cloud_hypervisor::Vmm::Qemu)) => {}
        Ok((tdx::ComputeTee::SevSnp, cloud_hypervisor::Vmm::CloudHypervisor)) => {
            return cloud_hypervisor::compute(&state, tenant_id, actor, &q, firmware).await
        }
        Ok((tdx::ComputeTee::Tdx, _)) => {
            return tdx::compute(&state, tenant_id, actor, &q, firmware).await
        }
        Err(m) => {
            return error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, &m)
        }
    }

    let GuestParams { kernel, initrd, vcpus, vcpu_sig } = match parse_guest_params(&q) {
        Ok(v) => v,
        Err(refusal) => return *refusal,
    };

    let cmdline = q.cmdline.clone().unwrap_or_default();

    // Checked before any digest is computed or anything stored: a refusal
    // here writes nothing.
    let root_hash = match root_hash_or_refusal(&q, &cmdline, tenant_id) {
        Ok(h) => h,
        Err(refusal) => return *refusal,
    };
    let root = root_hash.as_deref();
    let owned = OwnedGuest {
        firmware,
        vcpus,
        vcpu_sig,
        sev_features: q.sev_features.unwrap_or(1),
        kernel,
        initrd,
        cmdline,
    };
    let (owned, measurement, firmware_sha256) = match measure_off_runtime(owned, tenant_id).await {
        Ok(done) => done,
        Err(refusal) => return *refusal,
    };
    let guest = owned.shape();

    // All 48 bytes, since 2026-09-28: the verifier hands the services the
    // whole SHA-384, so the whole SHA-384 is what the whitelist holds. Until
    // then both kept the first 32 bytes. `digest_full` is kept, equal to
    // `mrenclave`, for one release (`docs/architecture/measurement-length.md`).
    let full = measurement.hex();
    let stored = whitelist_value(&measurement);

    let (covers, source_ref) = provenance(&q, owned.firmware.len(), &firmware_sha256, &guest, root);

    match approve_computed(&state, tenant_id, actor, &stored, &source_ref, covers, root).await {
        Ok(rows_written) => {
            computed_response(
                tenant_id,
                &stored,
                &full,
                rows_written > 0,
                &source_ref,
                covers,
                root,
                &measurement,
            )
        }
        Err(rendered) => *rendered,
    }
}

/// The `/compute` approval: its audit entry, then its row, and no row without
/// the entry (2026-09-28) - a refused entry answers `OCCAM_ERR_016` and
/// nothing is written, the MAC key included. Out of `compute_mrenclave` for
/// clippy's 100-line limit, which the entry pushed that handler past.
async fn approve_computed(
    state: &AppState,
    tenant_id: Uuid,
    actor: AuditActor,
    stored: &[u8],
    source_ref: &str,
    covers: &str,
    root_hash: Option<&str>,
) -> Result<u64, Box<axum::response::Response>> {
    let entry = approval_entry(
        tenant_id,
        actor,
        stored,
        MeasurementSource::Build,
        Some(source_ref),
        root_hash,
    );
    // The tenant's ceiling of measurements (SEC-QUOTA-1), as `add_mrenclave`
    // counts it: here before the entry, without a lock, and again under the
    // tenant's lock in the transaction of the write (`store_computed`).
    crate::rest::quota::precheck(&state.db, tenant_id, crate::rest::quota::Adding::Measurement(stored)).await?;
    if state.audit_client.require(entry).await.is_err() {
        return Err(Box::new(crate::rest::audit_unavailable()));
    }
    let rows_written = store_computed(state, tenant_id, stored, source_ref, root_hash).await?;
    if rows_written > 0 {
        tracing::warn!(
            %tenant_id,
            mrenclave = %to_hex(stored),
            covers,
            root_hash = root_hash.unwrap_or("-"),
            "measurement computed from an image and approved"
        );
    }
    Ok(rows_written)
}

/// The value `/compute` writes into the whitelist: the whole launch digest,
/// 48 bytes. One line, and a function so that a test holds it to 48.
fn whitelist_value(measurement: &occam_shared::snp_measurement::Measurement) -> Vec<u8> {
    measurement.digest.to_vec()
}

/// `DELETE /enclaves/mrenclaves/:hex` - withdraw a measurement.
///
/// Already-enrolled agents keep their certificates: this decides what may
/// enrol next, not what is running now. Revoking an enclave is the other
/// operation and is not this one.
///
/// # One tenant, always
///
/// An administrator must pass `?tenant_id=`. Without it this used to delete
/// the value from **every** tenant holding it - two tenants running one image
/// hold the same measurement in two rows - and audit one owner, whichever row
/// PostgreSQL returned first, so the other tenants' approvals vanished with no
/// line in their trail. Every caller in this repository already names the
/// tenant (the dashboard passes the row's `tenant_id`, the SDK and the
/// Terraform provider send it), so the refusal breaks none of them. A
/// database error is a 500; it was a 404, "not on the whitelist", which is a
/// statement about the whitelist nobody had read.
async fn remove_mrenclave(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Query(filter): Query<crate::rest::scope::TenantFilter>,
    Path(hex): Path<String>,
) -> impl IntoResponse {
    let identity = identity.as_ref().map(|e| &e.0);
    // A non-admin gets their own tenant whatever they asked for; an
    // administrator gets what they named, and `None` when they named nothing.
    let scope =
        crate::rest::scope::listing_scope(identity, tenant_ctx.tenant_id, filter.tenant_id);
    let tenant_id = match removal_tenant(scope) {
        Ok(t) => t,
        Err(message) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                OccamErrorCode::ValidationFailed,
                message,
            )
        }
    };

    let bytes = match parse_mrenclave(&hex) {
        Ok(b) => b,
        Err(message) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                OccamErrorCode::ValidationFailed,
                &message,
            )
        }
    };

    // The entry before the DELETE, and no DELETE without it (2026-09-28).
    // Since ADMIN-CLEAN (2026-10-23) it also says when the removal changes a
    // whitelist the tenant signs (gate 2), and when an administrator removed
    // another tenant's value: the operator narrowing a signing tenant's set,
    // which then refuses the tenant's enrolments until it signs again.
    let actor = crate::middleware::auth::audit_actor(identity, tenant_ctx.tenant_id);
    let signs = signs_whitelist(&state, tenant_id).await;
    let forced = crate::rest::scope::is_operator_on_other_tenant(identity, tenant_id);
    let details = removal_details(&to_hex(&bytes), signs, forced);
    if require_removal(&state, tenant_id, details, &actor).await.is_err() {
        return crate::rest::audit_unavailable();
    }

    let row: Result<Option<(Uuid,)>, _> = sqlx::query_as(
        "DELETE FROM mrenclave_whitelist \
         WHERE tenant_id = $1 AND mrenclave = $2 RETURNING tenant_id",
    )
    .bind(tenant_id)
    .bind(&bytes)
    .fetch_optional(&state.db)
    .await;

    match row {
        Ok(Some((owner,))) => {
            tracing::warn!(
                tenant_id = %owner,
                mrenclave = %to_hex(&bytes),
                "MRENCLAVE withdrawn - no new agent reporting it will enrol"
            );
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "removed": true,
                    "mrenclave": to_hex(&bytes),
                    // Always true since 2026-09-28: a removal whose entry
                    // was not stored is refused before the DELETE.
                    "audited": true,
                })),
            )
                .into_response()
        }
        Ok(None) => error_response(
            StatusCode::NOT_FOUND,
            OccamErrorCode::ResourceNotFound,
            "That measurement is not on the whitelist",
        ),
        Err(e) => {
            tracing::error!(error = %e, %tenant_id, "remove_mrenclave query failed");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Internal error",
            )
        }
    }
}

/// Which one tenant a measurement removal acts on.
///
/// `scope` is what [`crate::rest::scope::listing_scope`] answered: `None`
/// only for an administrator who named no tenant, which a listing reads as
/// "all of them" and a deletion must not.
fn removal_tenant(scope: Option<Uuid>) -> Result<Uuid, &'static str> {
    scope.ok_or(
        "An administrator must name the tenant whose measurement this is: pass \
         ?tenant_id=. Two tenants running the same image hold the same value.",
    )
}

/// Store the entry for a measurement removal, **before** the removal.
///
/// Filed under the owner, not the caller: an administrator withdrawing
/// another tenant's approval must leave the record where that tenant can read
/// it. The owner is the tenant the DELETE is scoped to, so it is known before
/// the statement runs.
///
/// Until 2026-09-28 this was written after the DELETE and a failure was only
/// logged and reported as `"audited": false` - the measurement was withdrawn
/// either way. Now `Err` means the caller does not delete. Written first, the
/// entry describes the removal requested: one for a value not on the
/// whitelist is followed by a 404.
async fn require_removal(
    state: &AppState,
    owner: Uuid,
    details: String,
    actor: &AuditActor,
) -> Result<(), occam_shared::audit_client::AuditUnavailable> {
    state
        .audit_client
        .require(AuditEntry {
            tenant_id: owner,
            actor: actor.kind.clone(),
            actor_id: actor.id.clone(),
            action: AuditAction::MrenclaveRemoved,
            enclave_id: None,
            details_plaintext: details.into_bytes(),
        })
        .await
}

/// Whether the tenant requires a signed whitelist (gate 2), `None` when the
/// row could not be read (ADMIN-CLEAN). Read for the removal's entry only:
/// the removal itself is decided as before.
pub async fn signs_whitelist(state: &AppState, tenant_id: Uuid) -> Option<bool> {
    sqlx::query_scalar("SELECT require_signed_whitelist FROM tenants WHERE id = $1")
        .bind(tenant_id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()
}

/// The details of a measurement removal's entry (ADMIN-CLEAN, 2026-10-23).
///
/// `mrenclave:<hex>` as before, then ` signed_whitelist_changed:true` when
/// the tenant requires a signed whitelist (`unknown` when that could not be
/// read): the set the tenant signed no longer matches, and its enrolments
/// are refused until it signs again (its own tools sign right after; an
/// operator's removal leaves that to the tenant). Then
/// ` forced_by_operator:true` when an administrator removed a value of
/// another tenant than its own.
pub fn removal_details(hex: &str, signs: Option<bool>, forced: bool) -> String {
    let mut details = format!("mrenclave:{hex}");
    match signs {
        Some(true) => details.push_str(" signed_whitelist_changed:true"),
        Some(false) => {}
        None => details.push_str(" signed_whitelist_changed:unknown"),
    }
    if forced {
        details.push_str(" forced_by_operator:true");
    }
    details
}

/// Register the whitelist routes.
/// How large a firmware this endpoint accepts.
///
/// An OVMF is four mebibytes. The rest of this API is capped at 256 KiB, and
/// the attestation paths at 2 MiB, so this route needs a limit of its own --
/// without one it answers 413 on every real image, which reads as a broken
/// endpoint rather than as a limit.
///
/// Eight mebibytes leaves room for a debug build without inviting an upload
/// nobody intended. The cap is on this route alone, applied by a layer closer
/// to the handler than the API-wide one, so nothing else gains it.
/// How large an uploaded firmware may be.
///
/// **The ingress must admit at least this much.** nginx defaults to 1 MiB and
/// a real OVMF is 4, so until 2026-09-21 this route was unreachable from
/// outside the cluster: nginx answered 413 before axum saw a byte, with an
/// HTML body a JSON client could not report. The matching value is
/// `nginx.ingress.kubernetes.io/proxy-body-size` in charts/occam/values.yaml,
/// and nothing derives one from the other - they are two numbers in two
/// languages that have to agree, named in each other's comments because that
/// is the most this arrangement allows.
///
/// One number for both routes that take an OVMF as their body: this one and
/// `PUT /api/v1/firmware/{sha256}` (`rest::firmware`, 2026-10-05), so the
/// firmware a customer computes against is never one the publication could
/// not have taken.
pub const FIRMWARE_BODY_LIMIT: usize = 8 * 1024 * 1024;

pub fn routes() -> Router<AppState> {
    // Its own router so the body limit lands on this route and no other.
    // `/compute` is declared before `/:hex` for readability only: matchit
    // prefers a static segment over a parameter whatever the order.
    let compute = Router::new()
        .route(
            "/enclaves/mrenclaves/compute",
            axum::routing::post(compute_mrenclave),
        )
        .layer(axum::extract::DefaultBodyLimit::max(FIRMWARE_BODY_LIMIT));

    Router::new()
        .route(
            "/enclaves/mrenclaves",
            get(list_mrenclaves).post(add_mrenclave),
        )
        .route(
            "/enclaves/mrenclaves/{hex}",
            axum::routing::delete(remove_mrenclave),
        )
        .merge(compute)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 64 or 96 hex characters, and nothing else.
    ///
    /// The empty case is the one that matters: a zero-length measurement was
    /// inserted into this table by pasting a placeholder literally, and it sat
    /// there looking like an approval while constraining nothing.
    #[test]
    fn only_a_full_measurement_is_accepted() {
        let good = "61f50382855709dad87c4cb80247c9eb33b9596486df3aea57cfe765a2d5526a";
        let parsed = parse_mrenclave(good).expect("64 hex characters parse");
        assert_eq!(parsed.len(), occam_shared::Measurement::SHA256_LEN);
        assert_eq!(to_hex(&parsed), good, "hex round-trips lowercase");

        // Uppercase is the same measurement.
        assert_eq!(
            parse_mrenclave(&good.to_uppercase()).expect("case does not matter"),
            parsed
        );

        for bad in [
            "",
            "61f5",
            &good[..63],
            &format!("{good}00"),
            &good.replace('6', "z"),
            // Between the two lengths, and past the longer one.
            &format!("{good}{}", &good[..30]),
            &format!("{good}{good}"),
        ] {
            assert!(
                parse_mrenclave(bad).is_err(),
                "{bad:?} must not become a whitelist entry"
            );
        }
    }

    /// A SEV-SNP measurement is taken at its full 48 bytes and read back as
    /// the same 96 characters - not refused, and not cut to 32.
    #[test]
    fn a_96_hex_measurement_is_accepted_whole() {
        let snp = "becf7ee1".repeat(12);
        let parsed = parse_mrenclave(&snp).expect("96 hex characters parse");
        assert_eq!(parsed.len(), occam_shared::Measurement::SHA384_LEN);
        assert_eq!(to_hex(&parsed), snp);
        assert_eq!(parse_mrenclave(&snp.to_uppercase()).unwrap(), parsed);
    }

    /// `/compute` stores the whole 48-byte launch digest, and answers it as
    /// `mrenclave` equal to `digest_full` (`measurement.hex()`).
    #[test]
    fn compute_stores_all_48_bytes() {
        let measurement = occam_shared::snp_measurement::Measurement {
            digest: [0x5a; 48],
            steps: Vec::new(),
        };
        let stored = whitelist_value(&measurement);
        assert_eq!(stored.len(), 48, "the whole SHA-384, not its first 32 bytes");
        assert_eq!(stored.as_slice(), &measurement.digest[..]);
        assert_eq!(to_hex(&stored), measurement.hex(), "mrenclave == digest_full");
        assert_eq!(to_hex(&stored).len(), 96);
    }

    /// An administrator who names no tenant is refused, not given the fleet.
    ///
    /// `listing_scope` answers `None` for that caller, which a listing reads as
    /// every tenant. The removal read it the same way until 2026-09-24 and
    /// deleted the value from every tenant holding it while auditing one.
    #[test]
    fn an_admin_removal_without_a_tenant_is_refused() {
        use crate::middleware::auth::ActorKind;
        use crate::rest::scope::listing_scope;

        let own = Uuid::new_v4();
        let named = Uuid::new_v4();
        let admin = AuthIdentity {
            tenant_id: own,
            actor: ActorKind::Human {
                subject: "admin".to_string(),
                client: false,
            },
            is_admin: true,
        };
        let user = AuthIdentity {
            is_admin: false,
            ..admin.clone()
        };

        let refused = removal_tenant(listing_scope(Some(&admin), own, None));
        assert!(
            refused.is_err_and(|m| m.contains("tenant_id")),
            "an admin naming no tenant must be told to name one"
        );
        assert_eq!(
            removal_tenant(listing_scope(Some(&admin), own, Some(named))),
            Ok(named),
            "an admin acts on the tenant it named"
        );
        assert_eq!(
            removal_tenant(listing_scope(Some(&user), own, None)),
            Ok(own),
            "a tenant acts on its own measurement without naming itself"
        );
        assert_eq!(
            removal_tenant(listing_scope(Some(&user), own, Some(named))),
            Ok(own),
            "and cannot reach another tenant's by naming it"
        );
    }

    /// A compact JWS with `payload` as its middle part and dummy header and
    /// signature: `result_measurement` reads the payload and nothing else.
    fn jws(payload: &serde_json::Value) -> String {
        format!(
            "eyJhbGciOiJFUzI1NiJ9.{}.c2ln",
            occam_shared::crypto::base64url_encode(payload.to_string().as_bytes())
        )
    }

    /// The claim is read where `attest.rs` writes it, and nothing else passes.
    ///
    /// The payload is in the shape `CpuClaims` serialises - nested under
    /// `cpu_claims` - not flat: the SDK read it flat until 2026-09-24 and lost
    /// it on every genuine result.
    #[test]
    fn the_measurement_is_read_from_cpu_claims() {
        let m = "475c3f69aa55709dad87c4cb80247c9eb33b9596486df3aea57cfe765a2d5526";
        let good = jws(&serde_json::json!({
            "cpu_claims": {"tee": "SEV_SNP", "tcb_status": "NotPublished",
                           "measurement": m.to_uppercase()}
        }));
        assert_eq!(result_measurement(&good).as_deref(), Some(m), "lowercased");

        for bad in [
            jws(&serde_json::json!({"measurement": m})),
            jws(&serde_json::json!({"cpu_claims": {"measurement": ""}})),
            jws(&serde_json::json!({"cpu_claims": {"measurement": 7}})),
            "not-a-jwt".to_owned(),
            format!("{good}.extra"),
            "a.!!!.c".to_owned(),
        ] {
            assert_eq!(result_measurement(&bad), None, "{bad:?} names no measurement");
        }
    }

    /// Counted per tenant, an unreadable result counts for nothing, and a
    /// stale enclave is counted AND listed.
    ///
    /// Counted because it may be a node switched off whose next boot needs the
    /// measurement; listed because it may be a node superseded by a rebuild,
    /// which only the tenant can tell. On 2026-09-28 two such rows could be
    /// withdrawn only after their enclaves were found and revoked by hand.
    #[test]
    fn usage_is_counted_per_tenant_and_measurement() {
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        let aa = "aa".repeat(32);
        let bb = "bb".repeat(48);
        let gone = StaleEnclave {
            id: Uuid::new_v4(),
            node_id: "N_occam-disk-bound-node_d0bb5932b7762a05ec39e2961128f66c".to_owned(),
            last_attestation: None,
        };
        let usage = count_by_measurement(
            vec![
                (a, Some(aa.clone()), None),
                (a, Some(aa.clone()), Some(gone.clone())),
                (b, Some(aa.clone()), None),
                (a, None, Some(StaleEnclave { id: Uuid::new_v4(), ..gone.clone() })),
                (b, Some(bb.clone()), None),
            ]
            .into_iter(),
        );
        assert_eq!(
            usage.get(&(a, aa.clone())),
            Some(&Usage { count: 2, stale: vec![gone] }),
            "the stale enclave is in the count and in the list"
        );
        assert_eq!(
            usage.get(&(b, aa)),
            Some(&Usage { count: 1, stale: vec![] }),
            "another tenant's enclave is counted in its own tenant"
        );
        assert_eq!(usage.get(&(b, bb)), Some(&Usage { count: 1, stale: vec![] }));
        assert_eq!(usage.len(), 3, "the unreadable result is in no bucket, stale or not");
    }

    /// A compact result whose payload carries `cpu_claims.measurement`.
    fn result_naming(m: &str) -> String {
        let payload = serde_json::json!({ "cpu_claims": { "measurement": m } }).to_string();
        format!("e30.{}.c2ln", occam_shared::crypto::base64url_encode(payload.as_bytes()))
    }

    /// F-CLEANUP: an enclave that never passed, or whose newest passing
    /// result names no measurement, counts as unread for its tenant; one
    /// whose result names one does not.
    #[test]
    fn an_enclave_without_a_measurement_is_counted_unread() {
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        assert_eq!(result_measurement(&result_naming("AB")), Some("ab".to_owned()));
        let unread = count_unread(vec![
            (a, Some(result_naming("aa"))),
            (a, None),
            (a, Some(result_naming(""))),
            (b, Some(result_naming("bb"))),
        ]);
        assert_eq!(unread.get(&a), Some(&2));
        assert_eq!(unread.get(&b), None);
    }

    /// F-CLEANUP: the use count and the enclave listing read an enclave's
    /// newest PASSING result, never its last one (which a refusal moves).
    #[test]
    fn the_measurement_is_read_from_the_newest_passing_result() {
        for needle in ["r.enclave_id = e.id", "r.result = 'pass'", "ORDER BY r.attested_at DESC LIMIT 1"] {
            assert!(NEWEST_PASS_JOIN.contains(needle), "{needle}");
        }
        let src = include_str!("mrenclaves.rs");
        let usage = &src[src.find("pub async fn enclave_usage(").expect("enclave_usage")..];
        let usage = &usage[..usage.find("\n}").expect("its end")];
        assert!(usage.contains("{NEWEST_PASS_JOIN}"), "enclave_usage reads the newest passing result");
        assert!(!usage.contains("last_attestation_id"), "enclave_usage never reads the last result");
        let listing = include_str!("enclaves.rs");
        assert!(listing.matches("{NEWEST_PASS_JOIN}").count() >= 2, "the listing and the detail read it too");
    }

    fn compute_query(kernel: bool, root_hash: Option<&str>) -> ComputeMrenclaveQuery {
        ComputeMrenclaveQuery {
            vcpus: Some(1),
            vcpu_type: Some("EPYC-v4".to_owned()),
            kernel_sha256: kernel.then(|| "11".repeat(32)),
            root_hash: root_hash.map(str::to_owned),
            ..ComputeMrenclaveQuery::default()
        }
    }

    const ROOT: &str = "2f1c0a9e8b7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a3928170615e4d3";

    /// The review of 2026-12-05: what the three `/compute` writers write
    /// opens with the service's prefix, and is exactly what
    /// `POST /enclaves/mrenclaves` refuses from a caller (they never come
    /// through that route).
    #[test]
    fn the_services_sentences_are_what_a_caller_is_refused() {
        let firmware = vec![0_u8; 16];
        let guest = occam_shared::snp_measurement::GuestShape {
            firmware: &firmware,
            vcpus: 2,
            vcpu_sig: occam_shared::snp_vmsa::cpu_sig(23, 1, 2),
            sev_features: 1,
            direct_boot: None,
        };
        let (_, qemu) = provenance(&compute_query(false, None), firmware.len(), &"9b".repeat(32), &guest, None);
        for written in [
            qemu.as_str(),
            tdx::SOURCE_REF_MARKER,
            occam_shared::enclave_role::CLOUD_HYPERVISOR_SOURCE_REF_PREFIX,
        ] {
            assert!(written.starts_with(SERVICE_SOURCE_REF_PREFIX), "{written}");
            assert!(caller_source_ref_refusal(written).is_some(), "{written}");
        }
        assert_eq!(caller_source_ref_refusal("sha256:9f2c (occam-guest-1.0.0.qcow2)"), None);
    }

    /// The one table of strings, read by the Rust reader: the first marker
    /// decides, and only 64 lowercase hexadecimal characters followed by the
    /// end or a character that is no hexadecimal digit name a firmware.
    /// `firmware_usage`'s `pg_integration` applies the same table to its SQL.
    #[test]
    fn the_naming_table_is_what_the_reader_reads() {
        let (a, b) = ("9b".repeat(32), "c4".repeat(32));
        let cases = firmware_naming_cases(&a, &b);
        assert_eq!(cases.len(), FIRMWARE_NAMING_CASES.len());
        for (text, names) in &cases {
            assert_eq!(firmware_sha256_of(text), *names, "{text:?}");
        }
        for wanted in [Some(a), Some(b), Some("0".repeat(64)), None] {
            assert!(cases.iter().any(|(_, n)| *n == wanted), "no case naming {wanted:?}");
        }
    }

    /// ENCLAVE-PAGE (2026-11-28): a SEV-SNP `build` row names the firmware's
    /// SHA-256 as a TDX row does, under the one marker, and
    /// `firmware_sha256_of` reads it back; a row written before (its size
    /// alone), an `observed` sentence, upper case, 63 or 65 hex characters
    /// name no firmware.
    #[test]
    fn a_build_row_names_its_firmware_and_it_is_read_back() {
        let firmware = vec![0_u8; 16];
        let guest = occam_shared::snp_measurement::GuestShape {
            firmware: &firmware,
            vcpus: 2,
            vcpu_sig: occam_shared::snp_vmsa::cpu_sig(23, 1, 2),
            sev_features: 1,
            direct_boot: None,
        };
        let sha = "9b".repeat(32);
        let (_, sref) = provenance(&compute_query(false, None), firmware.len(), &sha, &guest, None);
        assert!(sref.starts_with("computed by api-gw: firmware 16 bytes, OVMF sha256 9b9b"), "{sref}");
        assert_eq!(firmware_sha256_of(&sref), Some(sha.clone()));
        let before = "computed by api-gw: firmware 4194304 bytes, 2 x EPYC-v4, sev_features 0x1, covers OVMF";
        assert_eq!(firmware_sha256_of(before), None);
        assert_eq!(firmware_sha256_of("observed on the lab"), None);
        assert_eq!(firmware_sha256_of(&format!("OVMF sha256 {}", sha.to_uppercase())), None);
        assert_eq!(firmware_sha256_of(&format!("OVMF sha256 {}", &sha[..63])), None);
        assert_eq!(firmware_sha256_of(&format!("OVMF sha256 {sha}a, x")), None);
        assert_eq!(firmware_sha256_of(&format!("OVMF sha256 {sha}, x")), Some(sha));
    }

    /// NOVA-IMG: the save areas' CPU signature comes from exactly one of a
    /// model name and the signature itself (`-cpu host`); the signature of a
    /// model given as `vcpu_sig` is that model's, so both name one guest.
    #[test]
    fn the_vcpu_signature_is_a_model_or_the_signature_itself_never_both() {
        let epyc_v4 = occam_shared::snp_vmsa::cpu_sig(23, 1, 2);
        assert_eq!(vcpu_signature(&compute_query(true, None)), Ok(epyc_v4));
        let by_sig = ComputeMrenclaveQuery { vcpu_type: None, vcpu_sig: Some(epyc_v4), ..compute_query(true, None) };
        assert_eq!(vcpu_signature(&by_sig), Ok(epyc_v4));
        let turin_host = occam_shared::snp_vmsa::cpu_sig(26, 2, 1);
        // The vectors the SDK's vcpu_sig and the host script's awk are held to.
        assert_eq!((epyc_v4, turin_host), (0x0080_0F12, 0x00B0_0F21));
        assert_eq!(occam_shared::snp_vmsa::cpu_sig(25, 17, 0), 0x00A1_0F10);
        let host = ComputeMrenclaveQuery { vcpu_type: None, vcpu_sig: Some(turin_host), ..compute_query(true, None) };
        assert_eq!(vcpu_signature(&host), Ok(turin_host));
        assert_eq!(vcpu_label(&host), format!("sig {turin_host:#010x}"));
        assert_eq!(vcpu_label(&compute_query(true, None)), "EPYC-v4");
        let both = ComputeMrenclaveQuery { vcpu_sig: Some(epyc_v4), ..compute_query(true, None) };
        assert!(vcpu_signature(&both).is_err_and(|m| m.contains("together")));
        let neither = ComputeMrenclaveQuery { vcpu_type: None, ..compute_query(true, None) };
        assert!(vcpu_signature(&neither).is_err_and(|m| m.contains("vcpu_type or vcpu_sig")));
        let zero = ComputeMrenclaveQuery { vcpu_type: None, vcpu_sig: Some(0), ..compute_query(true, None) };
        assert!(vcpu_signature(&zero).is_err_and(|m| m.contains("vcpu_sig 0")));
        let unknown = ComputeMrenclaveQuery { vcpu_type: Some("EPYC-Rome-v9".to_owned()), ..compute_query(true, None) };
        assert!(vcpu_signature(&unknown).is_err_and(|m| m.contains("unknown vcpu_type")));
    }

    /// No `root_hash`, no check and no root: every existing caller is
    /// answered exactly as before.
    #[test]
    fn without_root_hash_nothing_is_checked() {
        assert_eq!(checked_root_hash(&compute_query(true, None), "console=ttyS0"), Ok(None));
        assert_eq!(checked_root_hash(&compute_query(false, None), ""), Ok(None));
    }

    /// Accepted only with a kernel and the exact token, stored lowercase;
    /// every refusal names its reason.
    #[test]
    fn a_root_hash_is_recorded_only_when_the_measured_cmdline_names_it() {
        let cmdline = format!("console=ttyS0 rdinit=/init roothash={ROOT}");
        assert_eq!(
            checked_root_hash(&compute_query(true, Some(&ROOT.to_uppercase())), &cmdline),
            Ok(Some(ROOT.to_owned())),
            "case-insensitive on the query, lowercase as stored"
        );

        let no_kernel = checked_root_hash(&compute_query(false, Some(ROOT)), &cmdline);
        assert!(no_kernel.is_err_and(|m| m.contains("kernel_sha256")));

        let absent = checked_root_hash(&compute_query(true, Some(ROOT)), "console=ttyS0");
        assert!(absent.is_err_and(|m| m.contains("roothash=")));

        let other = ROOT.replace('2', "3");
        let different =
            checked_root_hash(&compute_query(true, Some(&other)), &cmdline);
        assert!(different.is_err());

        let short = checked_root_hash(&compute_query(true, Some(&ROOT[..10])), &cmdline);
        assert!(short.is_err_and(|m| m.contains("64")));
    }

    /// Surrounding whitespace is a paste artefact, not a different value.
    #[test]
    fn a_pasted_measurement_may_carry_whitespace() {
        let good = "61f50382855709dad87c4cb80247c9eb33b9596486df3aea57cfe765a2d5526a";
        assert_eq!(
            parse_mrenclave(&format!("  {good}\n")).expect("trimmed"),
            parse_mrenclave(good).expect("plain")
        );
    }
}

#[cfg(test)]
mod mrenclave_hex_tests {
    /// 64 bytes with a two-byte character at an odd offset: the length check
    /// passes, and slicing by byte index used to panic.
    #[test]
    fn a_multibyte_character_is_refused_not_panicked_on() {
        assert!(super::parse_mrenclave(&format!("a\u{e9}{}", "a".repeat(61))).is_err());
    }
}

/// A handler state for the tests that prove an action does not happen without
/// its audit entry (2026-09-28), shared with `tenants.rs`.
///
/// The same state as `rest::mod`'s test router, except for the audit client
/// and for the pool's acquire timeout. The pool points at a host that does
/// not exist and never connects, so a handler that reached its database
/// write would answer 500 (after 200 ms rather than sqlx's default 30 s) -
/// never `OCCAM_ERR_016`. A 503 with that code therefore says the handler
/// stopped at the entry, before the action.
#[cfg(test)]
pub mod test_state {
    use std::sync::Arc;
    use std::time::Duration;

    use occam_shared::audit_client::AuditClient;
    use occam_shared::kms_client::MockKmsClient;
    use occam_shared::types::KeyRef;

    fn unreachable_pool() -> sqlx::PgPool {
        sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(200))
            .connect_lazy("postgres://unused/unused")
            .expect("a lazy pool does not connect")
    }

    /// A state whose audit client is `audit`, and whose database cannot be
    /// reached.
    pub fn with_audit(audit: AuditClient) -> crate::AppState {
        crate::AppState {
            db: unreachable_pool(),
            kms: Arc::new(MockKmsClient::new()),
            tenant_regions: Arc::new(occam_shared::tenant_region::TenantRegions::new(
                unreachable_pool(),
            )),
            region: "test".to_owned(),
            issuer: "https://cp.test.invalid".to_owned(),
            revocation_streams: std::sync::Arc::default(),
            result_signer: Arc::new(crate::result_signer::ResultSigner::Okms {
                kms: Arc::new(MockKmsClient::new()),
                key_ref: KeyRef::jwt_signing("test"),
            }),
            revocation_tx: tokio::sync::broadcast::channel(8).0,
            keycloak_jwks_url: String::new(),
            keycloak_issuer: String::new(),
            keycloak_audiences: vec![],
            audit_client: audit,
            http_client: reqwest::Client::new(),
            keycloak_http: reqwest::Client::new(),
            audit_svc_url: String::new(),
            verifier_svc_url: String::new(),
            policy_engine_url: String::new(),
            attestation_audience: vec!["https://cp.test.invalid".to_owned()],
            kms_endpoint: None,
            system_tenant_id: uuid::Uuid::nil(),
            dp_bundle_url_prefix: None,
        }
    }

    /// The status and the `error_code` of a handler's answer.
    pub async fn status_and_code(
        response: axum::response::Response,
    ) -> (axum::http::StatusCode, String) {
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("the body is readable");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("a JSON error body");
        let code = json
            .get("error_code")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned();
        (status, code)
    }
}

/// No approval and no withdrawal without its entry (2026-09-28).
#[cfg(test)]
mod audit_refusal_tests {
    use super::*;
    use crate::middleware::auth::ActorKind;
    use occam_shared::audit_client::AuditClient;
    use occam_shared::ActorType;

    fn tenant_user(tenant_id: Uuid) -> axum::Extension<AuthIdentity> {
        axum::Extension(AuthIdentity {
            tenant_id,
            actor: ActorKind::Human { subject: "test".to_owned(), client: false },
            is_admin: false,
        })
    }

    const MEASUREMENT: &str = "61f50382855709dad87c4cb80247c9eb33b9596486df3aea57cfe765a2d5526a";

    async fn withdraw(audit: AuditClient) -> (StatusCode, String) {
        let tenant = Uuid::new_v4();
        let response = remove_mrenclave(
            State(test_state::with_audit(audit)),
            axum::Extension(TenantCtx { tenant_id: tenant }),
            Some(tenant_user(tenant)),
            Query(crate::rest::scope::TenantFilter { tenant_id: None }),
            Path(MEASUREMENT.to_owned()),
        )
        .await
        .into_response();
        test_state::status_and_code(response).await
    }

    /// A withdrawal whose entry audit-svc refuses is answered 503
    /// `OCCAM_ERR_016`, and the DELETE is never reached. It used to run
    /// first and report `"audited": false` afterwards.
    #[tokio::test]
    async fn a_withdrawal_whose_entry_is_refused_deletes_nothing() {
        assert_eq!(
            withdraw(AuditClient::refuse_all()).await,
            (StatusCode::SERVICE_UNAVAILABLE, "OCCAM_ERR_016".to_owned()),
            "refused at the entry, before the DELETE"
        );
    }

    /// The control for the test above: with the entry stored, the same
    /// request goes past it and fails on the unreachable database instead.
    /// That is what makes a 503 `OCCAM_ERR_016` mean "stopped before the
    /// action" rather than "this handler answers that anyway".
    #[tokio::test]
    async fn with_the_entry_stored_the_withdrawal_reaches_the_database() {
        let (status, code) = withdraw(AuditClient::accept_all()).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "the DELETE was attempted");
        assert_ne!(code, "OCCAM_ERR_016");
    }

    /// An approval that cannot count the tenant's measurements stops there:
    /// 503 `OCCAM_ERR_012`, before its entry (audit-svc, which refuses here,
    /// is never asked: it would answer `OCCAM_ERR_016`) and before the row.
    ///
    /// Until the tenant's ceiling was counted first (SEC-QUOTA-1) this test
    /// read the entry's refusal, `OCCAM_ERR_016`, with no database behind
    /// it. The count needs one, so the order of the entry and the INSERT is
    /// now held by `the_approval_entry_is_required_before_the_row_is_written`.
    /// To watch it fail: answer `audit_unavailable()` when the count fails.
    #[tokio::test]
    async fn an_approval_that_cannot_count_the_tenant_s_measurements_writes_nothing() {
        let tenant = Uuid::new_v4();
        let body: AddMrenclaveRequest =
            serde_json::from_value(serde_json::json!({ "mrenclave": MEASUREMENT }))
                .expect("a valid request");
        let response = add_mrenclave(
            State(test_state::with_audit(AuditClient::refuse_all())),
            axum::Extension(TenantCtx { tenant_id: tenant }),
            Some(tenant_user(tenant)),
            Json(body),
        )
        .await
        .into_response();
        assert_eq!(
            test_state::status_and_code(response).await,
            (StatusCode::SERVICE_UNAVAILABLE, "OCCAM_ERR_012".to_owned()),
            "refused at the count, before the entry and the INSERT"
        );
    }

    /// The review of 2026-12-05: a caller's `source_ref` that names a
    /// firmware under the service's marker, or opens as a sentence `/compute`
    /// writes, is refused 400 before the count of the tenant's measurements,
    /// the entry and any write; an ordinary reference goes on to the count.
    ///
    /// To watch it fail: drop the `caller_source_ref_refusal` call from
    /// `add_mrenclave`.
    #[tokio::test]
    async fn a_callers_source_ref_cannot_read_as_the_services() {
        async fn approve(source: &str, source_ref: &str) -> (StatusCode, String) {
            let tenant = Uuid::new_v4();
            let body: AddMrenclaveRequest = serde_json::from_value(serde_json::json!({
                "mrenclave": MEASUREMENT, "source": source, "source_ref": source_ref,
            }))
            .expect("a valid request");
            let response = add_mrenclave(
                State(test_state::with_audit(AuditClient::refuse_all())),
                axum::Extension(TenantCtx { tenant_id: tenant }),
                Some(tenant_user(tenant)),
                Json(body),
            )
            .await
            .into_response();
            test_state::status_and_code(response).await
        }
        let sha = "9b".repeat(32);
        let refused = (StatusCode::BAD_REQUEST, "OCCAM_ERR_014".to_owned());
        for source_ref in [
            format!("OVMF sha256 {} OVMF sha256 {sha}", "0".repeat(64)),
            format!("my image, OVMF sha256 {sha}"),
            "OVMF sha256 anything".to_owned(),
            "computed by api-gw: Cloud Hypervisor v55.0 SEV-SNP launch".to_owned(),
            "  computed by api-gw: firmware 4194304 bytes  ".to_owned(),
            "computed by api-gw:".to_owned(),
        ] {
            for source in ["build", "observed"] {
                assert_eq!(approve(source, &source_ref).await, refused, "{source} {source_ref:?}");
            }
        }
        // Past the refusal the handler counts the tenant's measurements
        // (its ceiling) before the entry: with no database here, a 503
        // `OCCAM_ERR_012`, which is how this test sees the reference go on.
        let at_the_count = (StatusCode::SERVICE_UNAVAILABLE, "OCCAM_ERR_012".to_owned());
        for source_ref in ["sha256:9f2c (occam-guest-1.0.0.qcow2)", "ovmf sha256 of my build", "not computed by api-gw: mine"] {
            assert_eq!(approve("build", source_ref).await, at_the_count, "{source_ref:?}");
        }
        assert!(CALLER_SOURCE_REF_REFUSED.contains(FIRMWARE_SHA256_MARKER));
        assert!(CALLER_SOURCE_REF_REFUSED.contains(SERVICE_SOURCE_REF_PREFIX));
    }

    /// Both approval routes require their entry before they write the row,
    /// and answer `audit_unavailable` without it: read from the sources,
    /// since the handlers count the tenant's measurements in a database
    /// first. To watch it fail: move `store_registered(` above the entry.
    #[test]
    fn the_approval_entry_is_required_before_the_row_is_written() {
        let file = include_str!("mrenclaves.rs");
        for (handler, write) in [
            ("async fn add_mrenclave(", concat!("store_", "registered(&state, tenant_id")),
            ("async fn approve_computed(", concat!("store_", "computed(state, tenant_id")),
        ] {
            let start = file.find(handler).unwrap_or_else(|| panic!("{handler} not found"));
            let body = &file[start..start + file[start..].find("\n}\n").expect("its end")];
            let entry = body.find(".require(entry).await.is_err()").unwrap_or_else(|| panic!("{handler}: no entry"));
            let refused = body[entry..].find("audit_unavailable()").unwrap_or_else(|| panic!("{handler}: no refusal"));
            let written = body.find(write).unwrap_or_else(|| panic!("{handler}: no {write}"));
            assert_eq!(body.matches(write).count(), 1, "{handler}: a second write");
            assert!(entry + refused < written, "{handler}: the row is written before its entry is required");
        }
    }

    /// Both approval routes write the same details, and `/compute`'s names
    /// its reference and its root hash.
    #[test]
    fn the_approval_entry_names_what_was_approved() {
        let tenant = Uuid::new_v4();
        let bytes = parse_mrenclave(MEASUREMENT).expect("parses");
        let pasted = approval_entry(
            tenant,
            AuditActor {
                kind: ActorType::Client,
                id: "f3b1c2d4-occam-automation".to_owned(),
            },
            &bytes,
            MeasurementSource::Observed,
            None,
            None,
        );
        assert_eq!(pasted.action, AuditAction::MrenclaveAdded);
        // The caller's own identity, never a label (audit 2026-10-03).
        assert_eq!(pasted.actor_id, "f3b1c2d4-occam-automation");
        // And the caller's own type: a tenant client is not an administrator.
        assert_eq!(pasted.actor, ActorType::Client);
        assert_eq!(
            String::from_utf8(pasted.details_plaintext).expect("utf-8"),
            format!("mrenclave:{MEASUREMENT} source:observed")
        );
        let computed = approval_entry(
            tenant,
            AuditActor {
                kind: ActorType::User,
                id: "op".to_owned(),
            },
            &bytes,
            MeasurementSource::Build,
            Some("r"),
            Some("ab"),
        );
        assert_eq!(
            String::from_utf8(computed.details_plaintext).expect("utf-8"),
            format!("mrenclave:{MEASUREMENT} source:build ref:r root_hash:ab")
        );
    }
}

/// F-EMPTYLIST: a database that does not answer is a 503, not an empty
/// whitelist.
#[cfg(test)]
mod read_failure_tests {
    use super::list_mrenclaves;
    use crate::middleware::tenant_ctx::TenantCtx;
    use crate::rest::collateral_endpoints::tests::{admin, assert_unavailable, without_database};
    use crate::rest::scope::TenantFilter;
    use axum::extract::{Query, State};
    use axum::response::IntoResponse as _;

    /// To watch it fail: put `.unwrap_or_default()` back on the whitelist's
    /// read.
    #[tokio::test]
    async fn the_measurements_are_unavailable_when_the_database_does_not_answer() {
        let response = list_mrenclaves(
            State(without_database()),
            axum::Extension(TenantCtx { tenant_id: uuid::Uuid::nil() }),
            Some(axum::Extension(admin())),
            Query(TenantFilter { tenant_id: None }),
        )
        .await
        .into_response();
        assert_unavailable(response).await;
    }
}

/// The removal entry of ADMIN-CLEAN (2026-10-23): a change to a signed
/// whitelist and an operator acting on another tenant both said.
#[cfg(test)]
mod removal_details_tests {
    use super::removal_details;

    #[test]
    fn a_removal_says_when_it_changes_a_signed_whitelist_and_who_forced_it() {
        assert_eq!(removal_details("ab", Some(false), false), "mrenclave:ab");
        assert_eq!(
            removal_details("ab", Some(true), false),
            "mrenclave:ab signed_whitelist_changed:true"
        );
        assert_eq!(
            removal_details("ab", None, false),
            "mrenclave:ab signed_whitelist_changed:unknown"
        );
        assert_eq!(
            removal_details("ab", Some(true), true),
            "mrenclave:ab signed_whitelist_changed:true forced_by_operator:true"
        );
        assert_eq!(removal_details("ab", Some(false), true), "mrenclave:ab forced_by_operator:true");
    }

    /// `remove_mrenclave` writes its entry with these details (read in its
    /// source): the tenant's gate 2 and the caller.
    #[test]
    fn the_removal_entry_carries_gate_two_and_the_operator() {
        let source = include_str!("mrenclaves.rs").replace("\r\n", "\n");
        let body = source
            .split("\nasync fn remove_mrenclave(")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("remove_mrenclave is in the file");
        assert!(body.contains("let signs = signs_whitelist(&state, tenant_id).await;"));
        assert!(body.contains("is_operator_on_other_tenant(identity, tenant_id)"));
        assert!(body.contains("removal_details(&to_hex(&bytes), signs, forced)"));
        assert!(body.contains("require_removal(&state, tenant_id, details, &actor)"));
    }
}
