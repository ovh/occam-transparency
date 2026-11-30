//! `GET /api/v1/enclaves/{id}/measurement` - what an enclave's measurement
//! is, where it was approved from, and which published firmware it was
//! computed with (ENCLAVE-PAGE, 2026-11-28, the user's request for the
//! enclave's details page).
//!
//! # What it reads, all of it data the service already holds
//!
//! 1. the measurement the enclave's newest PASSING Attestation Result names
//!    (`cpu_claims.measurement`, the listing's `measurement`, read with
//!    `mrenclaves::result_measurement` from the same `NEWEST_PASS_JOIN`);
//! 2. the tenant's whitelist row of that value (`mrenclave_whitelist`): its
//!    `source` (`build`, `observed`), `source_ref`, root hash and approval
//!    time;
//! 3. the firmware's SHA-256 a `build` row's `source_ref` names
//!    (`mrenclaves::firmware_sha256_of`, the one reader of what `/compute`
//!    writes: TDX rows since 2026-10-02, SEV-SNP rows since 2026-11-28);
//! 4. the published firmware of that SHA-256 (`published_firmware`, through
//!    `firmware::published_entry`, the listing's own shape).
//!
//! # What it is not
//!
//! A label for a person: no decision reads it. The whitelist row is what the
//! tenant approved; that the firmware the hardware ran is this one is what
//! the measurement itself says, and a Relying Party checks that by
//! recomputing it from the published bytes, never from this answer. A
//! failed read is a 503, never a firmware said absent.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

use occam_shared::OccamErrorCode;

use crate::middleware::auth::AuthIdentity;
use crate::middleware::tenant_ctx::TenantCtx;
use crate::AppState;

use super::error_response;
use super::firmware::{published_entry, FirmwareEntry};
use super::mrenclaves::{firmware_sha256_of, result_measurement, NEWEST_PASS_JOIN};

/// Why the answer names a firmware, or why it does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FirmwareLink {
    /// The row names a firmware this control plane publishes: `firmware`.
    Published,
    /// The row names a firmware's SHA-256 nothing published has:
    /// `firmware_sha256` alone.
    NotPublished,
    /// The row names no firmware: an `observed` row, or a SEV-SNP `build`
    /// row written before 2026-11-28, which recorded the firmware's size
    /// alone.
    NotRecorded,
    /// The measurement is on no whitelist row of the tenant (withdrawn
    /// since the enclave passed).
    NotWhitelisted,
    /// The enclave never passed: no measurement is known.
    NoMeasurement,
}

impl FirmwareLink {
    /// Every value, in the documentation's order.
    pub const ALL: [Self; 5] = [
        Self::Published,
        Self::NotPublished,
        Self::NotRecorded,
        Self::NotWhitelisted,
        Self::NoMeasurement,
    ];

    /// The wire spelling, as serde writes it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Published => "published",
            Self::NotPublished => "not_published",
            Self::NotRecorded => "not_recorded",
            Self::NotWhitelisted => "not_whitelisted",
            Self::NoMeasurement => "no_measurement",
        }
    }
}

/// The answer of `GET /api/v1/enclaves/{id}/measurement`.
#[derive(Debug, Serialize)]
pub struct EnclaveMeasurement {
    /// The enclave.
    pub enclave_id: Uuid,
    /// Its tenant, whose whitelist was read.
    pub tenant_id: Uuid,
    /// The measurement its newest passing result names, lowercase hex;
    /// `null` when it never passed.
    pub measurement: Option<String>,
    /// Whether the tenant's whitelist holds that value now.
    pub whitelisted: bool,
    /// The row's provenance: `build` (computed by this service from the
    /// image) or `observed` (reported by a machine); `null` without a row,
    /// or for a row written before provenance was recorded.
    pub source: Option<String>,
    /// The sentence the service wrote for the row: what it was computed
    /// from, and what it covers.
    pub source_ref: Option<String>,
    /// The dm-verity root hash the row records, lowercase hex.
    pub root_hash: Option<String>,
    /// When the row was approved.
    pub approved_at: Option<DateTime<Utc>>,
    /// The SHA-256 of the firmware the row was computed with, lowercase
    /// hex; `null` when the row names none.
    pub firmware_sha256: Option<String>,
    /// That firmware, as `GET /.well-known/firmware` lists it, when this
    /// control plane publishes it.
    pub firmware: Option<FirmwareEntry>,
    /// Why `firmware` is there, or why not: [`FirmwareLink`].
    pub firmware_link: FirmwareLink,
}

/// The tenant's whitelist row of a measurement, the columns shown.
#[derive(Debug, Clone, sqlx::FromRow)]
struct WhitelistRow {
    source: Option<String>,
    source_ref: Option<String>,
    root_hash: Option<String>,
    created_at: DateTime<Utc>,
}

/// The enclave, scoped as `GET /enclaves/{id}` is, with its newest passing
/// result.
#[derive(Debug, sqlx::FromRow)]
struct EnclaveRow {
    id: Uuid,
    tenant_id: Uuid,
    passed_jwt: Option<String>,
}

/// The whitelist row of `(tenant, measurement)`. `SELECT` on the table is
/// api-gw's (the service-roles block of the schema).
const ROW_SQL: &str = "SELECT source, source_ref, root_hash, created_at \
     FROM mrenclave_whitelist WHERE tenant_id = $1 AND mrenclave = $2";

/// The link, from what was read: the one rule (module doc).
#[must_use]
const fn firmware_link(measurement: bool, row_found: bool, sha256: Option<&str>, published: bool) -> FirmwareLink {
    if !measurement {
        FirmwareLink::NoMeasurement
    } else if !row_found {
        FirmwareLink::NotWhitelisted
    } else if sha256.is_none() {
        FirmwareLink::NotRecorded
    } else if published {
        FirmwareLink::Published
    } else {
        FirmwareLink::NotPublished
    }
}

/// `GET /api/v1/enclaves/{id}/measurement`.
///
/// 404 for an enclave the caller cannot read (the same scope as
/// `GET /enclaves/{id}`: an administrator reads any tenant's); 503 when a
/// read fails.
pub async fn enclave_measurement(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    request: axum::extract::Request,
) -> Response {
    let Some(ctx) = request.extensions().get::<TenantCtx>() else {
        return error_response(StatusCode::UNAUTHORIZED, OccamErrorCode::TenantMismatch, "Missing tenant context");
    };
    let scope = crate::rest::scope::listing_scope(request.extensions().get::<AuthIdentity>(), ctx.tenant_id, None);
    let sql = format!(
        "SELECT e.id, e.tenant_id, lp.jwt AS passed_jwt FROM enclaves e {NEWEST_PASS_JOIN} \
         WHERE e.id = $1 AND ($2::uuid IS NULL OR e.tenant_id = $2)"
    );
    let enclave: Result<Option<EnclaveRow>, _> = sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
        .bind(id)
        .bind(scope)
        .fetch_optional(&state.db)
        .await;
    let enclave = match enclave {
        Ok(Some(e)) => e,
        Ok(None) => {
            return error_response(StatusCode::NOT_FOUND, OccamErrorCode::EnclaveNotFound, "Enclave not found")
        }
        Err(e) => return super::read_unavailable("enclave's measurement", &e),
    };
    match describe(&state, enclave).await {
        Ok(answer) => (StatusCode::OK, Json(answer)).into_response(),
        Err(e) => super::read_unavailable("enclave's whitelist row and firmware", &e),
    }
}

/// The answer for one enclave: its row, then its firmware.
async fn describe(state: &AppState, enclave: EnclaveRow) -> Result<EnclaveMeasurement, sqlx::Error> {
    let measurement = enclave.passed_jwt.as_deref().and_then(result_measurement);
    let bytes = measurement.as_deref().and_then(|m| hex::decode(m).ok());
    let row: Option<WhitelistRow> = match &bytes {
        Some(b) => {
            sqlx::query_as(ROW_SQL)
                .bind(enclave.tenant_id)
                .bind(b.as_slice())
                .fetch_optional(&state.db)
                .await?
        }
        None => None,
    };
    let sha256 = row.as_ref().and_then(|r| r.source_ref.as_deref()).and_then(firmware_sha256_of);
    let address = sha256.as_deref().and_then(|s| {
        let mut out = [0_u8; 32];
        hex::decode_to_slice(s, &mut out).ok().map(|()| out)
    });
    let firmware = match address {
        Some(a) => published_entry(&state.db, &state.issuer, &a).await?,
        None => None,
    };
    let link = firmware_link(measurement.is_some(), row.is_some(), sha256.as_deref(), firmware.is_some());
    Ok(EnclaveMeasurement {
        enclave_id: enclave.id,
        tenant_id: enclave.tenant_id,
        whitelisted: row.is_some(),
        source: row.as_ref().and_then(|r| r.source.clone()),
        source_ref: row.as_ref().and_then(|r| r.source_ref.clone()),
        root_hash: row.as_ref().and_then(|r| r.root_hash.clone()),
        approved_at: row.as_ref().map(|r| r.created_at),
        measurement,
        firmware_sha256: sha256,
        firmware,
        firmware_link: link,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ENCLAVE-PAGE: each state of the link from what was read, in the
    /// order the rule asks: no measurement first, then no row, then no
    /// firmware named, then published or not.
    #[test]
    fn the_firmware_link_follows_what_was_read() {
        let sha = "ab".repeat(32);
        assert_eq!(firmware_link(false, true, Some(&sha), true), FirmwareLink::NoMeasurement);
        assert_eq!(firmware_link(true, false, Some(&sha), true), FirmwareLink::NotWhitelisted);
        assert_eq!(firmware_link(true, false, None, false), FirmwareLink::NotWhitelisted);
        assert_eq!(firmware_link(true, true, None, true), FirmwareLink::NotRecorded);
        assert_eq!(firmware_link(true, true, Some(&sha), true), FirmwareLink::Published);
        assert_eq!(firmware_link(true, true, Some(&sha), false), FirmwareLink::NotPublished);
    }

    /// The wire spelling is what serde writes, for every value.
    #[test]
    fn the_link_is_written_as_as_str_says() {
        for link in FirmwareLink::ALL {
            assert_eq!(serde_json::to_value(link).expect("serialises"), link.as_str());
        }
    }

    /// The answer's keys, all written, `null` included: the dashboard reads
    /// each by name.
    #[test]
    fn the_answer_writes_every_key() {
        let answer = EnclaveMeasurement {
            enclave_id: Uuid::nil(),
            tenant_id: Uuid::nil(),
            measurement: None,
            whitelisted: false,
            source: None,
            source_ref: None,
            root_hash: None,
            approved_at: None,
            firmware_sha256: None,
            firmware: None,
            firmware_link: FirmwareLink::NoMeasurement,
        };
        let json = serde_json::to_value(&answer).expect("serialises");
        let keys: Vec<&str> = json.as_object().expect("an object").keys().map(String::as_str).collect();
        for key in [
            "enclave_id", "tenant_id", "measurement", "whitelisted", "source", "source_ref",
            "root_hash", "approved_at", "firmware_sha256", "firmware", "firmware_link",
        ] {
            assert!(keys.contains(&key), "{key} missing from {keys:?}");
        }
        assert_eq!(json["firmware_link"], "no_measurement");
    }

    /// The route reads the row by the tenant and the measurement, and the
    /// firmware through the listing's own reader: one shape for both.
    #[test]
    fn the_route_reads_the_row_and_the_published_firmware() {
        assert!(ROW_SQL.contains("WHERE tenant_id = $1 AND mrenclave = $2"));
        assert!(include_str!("enclaves.rs").contains("enclave_measurement::enclave_measurement"));
    }
}
