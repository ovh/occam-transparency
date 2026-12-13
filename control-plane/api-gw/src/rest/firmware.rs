//! The firmware launch measurements are computed against, served here.
//!
//! ```text
//! GET /.well-known/firmware            - public: every published firmware
//! GET /.well-known/firmware/:sha256    - public: its bytes, content-addressed
//! PUT /api/v1/firmware/:sha256         - administrator: publish one (raw body)
//! DELETE /api/v1/firmware/:sha256      - administrator: unpublish a superseded one
//! GET /api/v1/firmware/:sha256/usage   - the measurements and enclaves using it
//! ```
//!
//! The last two are `rest::firmware_usage` (FW-RETIRE, 2026-11-28).
//!
//! # Why this exists
//!
//! A launch measurement starts with the firmware: SEV-SNP's covers the OVMF
//! pages, TDX's MRTD the TDVF. Until 2026-10-05 a customer who wanted to
//! compute one, or to check the operator's, obtained that firmware "from the
//! operator", out of band (`docs/production-readiness.md`, F-FW): a launch
//! profile named its SHA-256 and a path on a host the customer does not
//! reach. The control plane now serves it, to anyone, without a credential,
//! next to the key set and the revocation lookups.
//!
//! # What a download proves, and what it does not
//!
//! The address is the SHA-256, so whoever downloads checks what it received
//! by hashing it - and this service hashes it too when it reads it from the
//! table: a row whose bytes no longer hash to their key is answered 500 and
//! never served. The bytes it verified last are kept in memory and served
//! again without a read (review of 2026-10-05), and a client that already
//! holds them gets a 304 to its `If-None-Match`. That is integrity, not
//! provenance. That the bytes are the ones a build of the published recipe
//! gives is established by rebuilding them (`build_recipe` in the listing)
//! and comparing the hashes, which a customer can do and this service cannot
//! do for them.
//!
//! # Storage
//!
//! PostgreSQL, `published_firmware`; its COMMENT in the schema says why. The
//! public API is served by the decision-plane guests as well as by the pods,
//! and the database is the one store both reach. A row is written once but
//! for its `profiles` column, by grant; since 2026-11-28 api-gw may delete
//! one, through `rest::firmware_usage`'s guarded DELETE only (a superseded
//! firmware no whitelist row names).
//!
//! Written on the workstation on 2026-10-05: not built, not tested, not
//! deployed.

use std::sync::Mutex;

use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderName, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use occam_shared::audit_client::AuditEntry;
use occam_shared::{AuditAction, OccamErrorCode, TeeType};

use crate::middleware::auth::{AuditActor, AuthIdentity};
use crate::rest::error_response;
use crate::AppState;

/// Where the listing is served, at the root and under the issuer's path.
pub const FIRMWARE_PATH: &str = "/.well-known/firmware";

/// The longest name, and the column's CHECK (`{0,63}` after the first).
const NAME_MAX: usize = 64;
/// The longest `version`, in characters: the column's CHECK.
const VERSION_MAX: usize = 200;
/// The longest `build_recipe`, in characters: the column's CHECK.
const RECIPE_MAX: usize = 2000;
/// How many launch profiles one firmware may name.
const PROFILES_MAX: usize = 16;
/// The longest launch profile name.
const PROFILE_NAME_MAX: usize = 64;

/// A download never changes: its URL is its hash.
const DOWNLOAD_CACHE: &str = "public, max-age=31536000, immutable";
/// The listing changes when a firmware is published or its profiles are.
const LISTING_CACHE: &str = "public, max-age=300";

/// A path that is not an address.
const ADDRESS_FORM: &str =
    "a firmware is addressed by its SHA-256: 64 hexadecimal characters";
/// A download of nothing published.
const NOT_PUBLISHED: &str = concat!(
    "No firmware with this SHA-256 is published by this control plane. ",
    "GET /.well-known/firmware lists the ones that are."
);
/// The table could not be read.
const UNREADABLE: &str = "The published firmware cannot be read now. Retry.";
/// A row whose bytes no longer hash to their key.
const NOT_ITS_HASH: &str = concat!(
    "The stored firmware does not hash to its address, so it is not served. ",
    "The operator must publish it again."
);
/// A caller who is not an administrator.
const ADMIN_ONLY: &str = concat!(
    "Publishing a firmware is reserved to an administrator: it is served to ",
    "every tenant and every Relying Party."
);
/// No body.
const EMPTY_BODY: &str = concat!(
    "the request body must be the firmware, raw: send the .fd file as the body ",
    "with Content-Type: application/octet-stream"
);
/// Two publications of one name or one firmware at the same moment.
const RACED: &str = concat!(
    "another publication of this name or these bytes was stored at the same ",
    "time: read GET /.well-known/firmware and retry"
);

/// Every published firmware, newest first; the size without reading the bytes.
const LIST_SQL: &str = concat!(
    "SELECT sha256, name, tee_type, octet_length(image)::bigint AS size, version, ",
    "build_recipe, profiles, published_at FROM published_firmware ",
    "ORDER BY published_at DESC, name"
);

/// One published firmware by its SHA-256, without its bytes: the listing's
/// columns, for the enclave's measurement route (`rest::enclave_measurement`).
const BY_SHA256_SQL: &str = concat!(
    "SELECT sha256, name, tee_type, octet_length(image)::bigint AS size, version, ",
    "build_recipe, profiles, published_at FROM published_firmware WHERE sha256 = $1"
);

/// The published firmware whose SHA-256 is `sha256`, as the listing shows
/// it, or `None` when nothing of that hash is published.
///
/// # Errors
///
/// The query's, which the caller answers as a failed read (503).
pub async fn published_entry(
    db: &sqlx::PgPool,
    issuer: &str,
    sha256: &[u8; 32],
) -> Result<Option<FirmwareEntry>, sqlx::Error> {
    let row: Option<FirmwareRow> = sqlx::query_as(BY_SHA256_SQL)
        .bind(sha256.as_slice())
        .fetch_optional(db)
        .await?;
    Ok(row.map(|r| r.entry(issuer)))
}

/// Whether one firmware is published, and its name for the file name: no
/// image read, which a conditional request does not need.
const NAME_SQL: &str = "SELECT name FROM published_firmware WHERE sha256 = $1";

/// The bytes of one firmware, read when this process does not hold them.
const IMAGE_SQL: &str = "SELECT image FROM published_firmware WHERE sha256 = $1";

/// How many verified images a process keeps: every firmware published at
/// once, a superseded one not yet unpublished included (S-LOW1212,
/// F-feb1be3269 of the audit of 2026-12-12). Two until then, so with a third
/// published, downloads taken in turn read and hashed every image again. At
/// most eight images of about four mebibytes, held only once downloaded.
const CACHE_ENTRIES: usize = 8;

/// The rows a publication could collide with: these bytes, or this name.
const EXISTING_SQL: &str = concat!(
    "SELECT sha256, name, tee_type, octet_length(image)::bigint AS size, version, ",
    "build_recipe, profiles, published_at FROM published_firmware ",
    "WHERE sha256 = $1 OR name = $2"
);

/// A publication: `ON CONFLICT DO NOTHING`, which needs INSERT only.
///
/// The table grants UPDATE on `profiles` alone, and an upsert needs UPDATE on
/// the table (the regression of 2026-09-27). A conflict returns no row, which
/// is answered 409.
const PUBLISH_INSERT: &str = concat!(
    "INSERT INTO published_firmware ",
    "(sha256, name, tee_type, image, version, build_recipe, profiles, published_by) ",
    "VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ",
    "ON CONFLICT DO NOTHING RETURNING published_at"
);

/// The one change a re-publication makes: the profile list.
const PROFILES_UPDATE: &str =
    "UPDATE published_firmware SET profiles = $2 WHERE sha256 = $1";

/// The schema's grants on the table, as the migration writes them and the
/// tests hold them: api-gw's role alone (S-DBROLES), DELETE included
/// (FW-RETIRE, 2026-11-28), UPDATE on the profiles only.
#[cfg(test)]
const GRANTS: [&str; 2] = [
    "GRANT SELECT,INSERT,DELETE ON TABLE published_firmware TO occam_api_gw;",
    "GRANT UPDATE(profiles) ON TABLE published_firmware TO occam_api_gw;",
];

/// One published firmware, as `GET /.well-known/firmware` lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FirmwareEntry {
    /// SHA-256 of the bytes, lowercase hex: the address of the download.
    pub sha256: String,
    /// A name for people, unique: `amdsev-release-6abc1c0658`.
    pub name: String,
    /// `SEV_SNP` or `TDX`.
    pub tee_type: String,
    /// The size in bytes.
    pub size: i64,
    /// Which firmware it is: an edk2 revision, a package's version.
    pub version: String,
    /// How to rebuild or obtain the same bytes, to compare their SHA-256.
    pub build_recipe: String,
    /// The launch profiles whose `ovmf.sha256` names this firmware.
    pub profiles: Vec<String>,
    /// When it was published.
    pub published_at: DateTime<Utc>,
    /// Where its bytes are served: absolute, under the issuer.
    pub download_uri: String,
}

/// The answer of `PUT /api/v1/firmware/{sha256}`.
#[derive(Debug, Serialize)]
pub struct PublishFirmwareResponse {
    /// The firmware, as the listing now shows it.
    pub firmware: FirmwareEntry,
    /// Whether this request published it; `false` when it already was.
    pub created: bool,
    /// Whether this request replaced its profile list.
    pub profiles_updated: bool,
}

/// The query of `PUT /api/v1/firmware/{sha256}`; the body is the firmware.
///
/// Every field is an `Option` so that a missing one is refused by name, in
/// the API's JSON error body, rather than by axum's plain-text rejection.
#[derive(Debug, Default, Deserialize)]
pub struct PublishFirmwareQuery {
    /// Lowercase letters, digits, `.`, `_` and `-`, 64 at most.
    #[serde(default)]
    pub name: Option<String>,
    /// `SEV_SNP` or `TDX`.
    #[serde(default)]
    pub tee_type: Option<String>,
    /// An edk2 revision, a distribution package's version.
    #[serde(default)]
    pub version: Option<String>,
    /// How to rebuild or obtain the same bytes.
    #[serde(default)]
    pub build_recipe: Option<String>,
    /// The launch profiles that use it, comma-separated.
    #[serde(default)]
    pub profiles: Option<String>,
}

/// A row, without its bytes.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
struct FirmwareRow {
    sha256: Vec<u8>,
    name: String,
    tee_type: String,
    size: i64,
    version: String,
    build_recipe: String,
    profiles: Vec<String>,
    published_at: DateTime<Utc>,
}

impl FirmwareRow {
    /// The listing's form, its download under `issuer`.
    fn entry(self, issuer: &str) -> FirmwareEntry {
        let sha256 = hex::encode(&self.sha256);
        FirmwareEntry {
            download_uri: format!("{}{FIRMWARE_PATH}/{sha256}", issuer.trim_end_matches('/')),
            sha256,
            name: self.name,
            tee_type: self.tee_type,
            size: self.size,
            version: self.version,
            build_recipe: self.build_recipe,
            profiles: self.profiles,
            published_at: self.published_at,
        }
    }
}

/// A publication, every field checked.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PublishRequest {
    name: String,
    tee: TeeType,
    version: String,
    build_recipe: String,
    /// Sorted, without duplicates: the order a profile list is compared in.
    profiles: Vec<String>,
}

/// What a publication does, from the rows it could collide with.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// Nothing of this name and nothing of these bytes: insert.
    Create,
    /// These bytes, described the same way: nothing to write.
    Unchanged(FirmwareRow),
    /// These bytes, described the same way but for the profiles.
    Profiles(FirmwareRow),
    /// A collision, and why.
    Conflict(String),
}

/// The public routes, at the root.
///
/// Mounted beside the key set and the revocation lookups, outside every
/// authentication layer: a customer computing a measurement holds no account
/// here. Literal paths, so that `tools/check-status-drift.py` reads them.
pub fn public_routes() -> Router<AppState> {
    Router::new()
        .route("/.well-known/firmware", get(list_firmware))
        .route("/.well-known/firmware/{sha256}", get(download_firmware))
}

/// The same routes under the issuer's path, which `download_uri` names.
pub fn public_routes_under(prefix: &str) -> Router<AppState> {
    Router::new()
        .route(&format!("{prefix}{FIRMWARE_PATH}"), get(list_firmware))
        .route(&format!("{prefix}{FIRMWARE_PATH}/{{sha256}}"), get(download_firmware))
}

/// The administrator's route, under `/api/v1`, with the upload's body limit.
///
/// `FIRMWARE_BODY_LIMIT` is the one `/compute` takes an OVMF under, and the
/// ingress admits it (`proxy-body-size`, charts/occam/values.yaml).
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/firmware/{sha256}",
            put(publish_firmware).delete(crate::rest::firmware_usage::unpublish_firmware),
        )
        .route("/firmware/{sha256}/usage", get(crate::rest::firmware_usage::firmware_usage))
        .layer(axum::extract::DefaultBodyLimit::max(
            crate::rest::mrenclaves::FIRMWARE_BODY_LIMIT,
        ))
}

/// `GET /.well-known/firmware` - every published firmware, newest first.
///
/// `{"data": [...]}` like every list of this API. 503 when the table cannot
/// be read: an empty list would say that nothing is published.
async fn list_firmware(State(state): State<AppState>) -> Response {
    let rows: Result<Vec<FirmwareRow>, _> = sqlx::query_as(LIST_SQL).fetch_all(&state.db).await;
    match rows {
        Ok(rows) => {
            let data: Vec<FirmwareEntry> =
                rows.into_iter().map(|r| r.entry(&state.issuer)).collect();
            (
                StatusCode::OK,
                crate::jwks::public_cors(),
                [(header::CACHE_CONTROL, LISTING_CACHE)],
                Json(serde_json::json!({ "data": data })),
            )
                .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "firmware listing: published_firmware unreadable");
            public_error(StatusCode::SERVICE_UNAVAILABLE, OccamErrorCode::KmsUnavailable, UNREADABLE)
        }
    }
}

/// The images this process verified last, each hashed to its address.
///
/// Until the review of 2026-10-05 every download read the four mebibytes
/// from the table and hashed them again, on a route no rate limit covers and
/// that the two-vCPU decision-plane guests serve. A firmware's bytes never
/// change under their address, so the copy verified once is served again;
/// whether the firmware is published is still asked of the table, without
/// the image, first: an unpublished firmware (FW-RETIRE) is a 404 even while
/// this process still holds its bytes. At
/// most [`CACHE_ENTRIES`] images, the oldest dropped first; one image read
/// from the table at a time ([`MISS_TURN`]).
struct ServedCache {
    entries: Vec<([u8; 32], Bytes)>,
}

impl ServedCache {
    /// An empty cache.
    const fn new() -> Self {
        Self { entries: Vec::new() }
    }

    /// The bytes held for `address`, if any.
    fn get(&self, address: &[u8; 32]) -> Option<Bytes> {
        self.entries
            .iter()
            .find(|(held, _)| held == address)
            .map(|(_, image)| image.clone())
    }

    /// Keep `image`, which hashed to `address`: once, the oldest dropped when full.
    fn put(&mut self, address: [u8; 32], image: Bytes) {
        self.entries.retain(|(held, _)| *held != address);
        if self.entries.len() >= CACHE_ENTRIES {
            self.entries.remove(0);
        }
        self.entries.push((address, image));
    }
}

/// This process's [`ServedCache`].
static SERVED: Mutex<ServedCache> = Mutex::new(ServedCache::new());

/// The turn to read an image from the table (S-LOW1212): concurrent
/// downloads of an image this process does not hold read and hash it once,
/// the others served the copy it kept.
static MISS_TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The verified bytes this process holds for `address`.
///
/// None when the lock is poisoned too: the table answers instead.
fn cached(address: &[u8; 32]) -> Option<Bytes> {
    SERVED.lock().ok()?.get(address)
}

/// Keep bytes that hashed to `address`; nothing when the lock is poisoned.
fn remember(address: [u8; 32], image: Bytes) {
    let Ok(mut served) = SERVED.lock() else {
        return;
    };
    served.put(address, image);
}

/// `GET /.well-known/firmware/{sha256}` - the bytes, once they hash to it.
///
/// `application/octet-stream`, cacheable for ever (the URL is the hash), with
/// `ETag` and `Repr-Digest` (RFC 9530) naming the SHA-256. 404 for a hash
/// nothing published, 400 for a path that is not one.
///
/// Since the review of 2026-10-05, 304 with no body to an `If-None-Match`
/// naming the `ETag`, and the bytes this process verified last served from
/// memory. The table is asked first whether the firmware is published: a
/// precondition is ignored on a request that would not be answered 2xx (RFC
/// 9110, section 13.2.1), so a hash nothing published is 404 even then.
async fn download_firmware(
    State(state): State<AppState>,
    Path(sha256_hex): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(address) = parse_address(&sha256_hex) else {
        return public_error(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, ADDRESS_FORM);
    };
    let name = match published_name(&state, address).await {
        Ok(name) => name,
        Err(refusal) => return *refusal,
    };
    let hex_address = hex::encode(address);
    if none_match(&headers, &hex_address) {
        return not_modified(&hex_address);
    }
    let image = match served_image(&state, address).await {
        Ok(image) => image,
        Err(refusal) => return *refusal,
    };
    let file_name = if valid_name(&name) { name } else { hex_address.clone() };
    (
        StatusCode::OK,
        crate::jwks::public_cors(),
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_owned()),
            (header::CACHE_CONTROL, DOWNLOAD_CACHE.to_owned()),
            (header::ETAG, entity_tag(&hex_address)),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{file_name}.fd\"")),
            (HeaderName::from_static("repr-digest"), format!("sha-256=:{}:", standard_base64(&address))),
        ],
        Body::from(image),
    )
        .into_response()
}

/// The name of the firmware published at `address`, or the 404 or the 503.
///
/// No image is read: a conditional request needs only to know that the
/// firmware is published.
async fn published_name(state: &AppState, address: [u8; 32]) -> Result<String, Box<Response>> {
    let row: Result<Option<String>, _> = sqlx::query_scalar::<_, String>(NAME_SQL)
        .bind(address.as_slice())
        .fetch_optional(&state.db)
        .await;
    match row {
        Ok(Some(name)) => Ok(name),
        Ok(None) => Err(Box::new(not_published())),
        Err(e) => Err(Box::new(unreadable(&e))),
    }
}

/// The bytes at `address`: the copy this process verified, or the stored ones.
///
/// Stored bytes are hashed again before they are kept and served
/// ([`rehash`]), one image at a time ([`MISS_TURN`]), the cache asked again
/// once the turn is taken.
async fn served_image(state: &AppState, address: [u8; 32]) -> Result<Bytes, Box<Response>> {
    if let Some(image) = cached(&address) {
        return Ok(image);
    }
    let _turn = MISS_TURN.lock().await;
    if let Some(image) = cached(&address) {
        return Ok(image);
    }
    let row: Result<Option<Vec<u8>>, _> = sqlx::query_scalar::<_, Vec<u8>>(IMAGE_SQL)
        .bind(address.as_slice())
        .fetch_optional(&state.db)
        .await;
    let image = match row {
        Ok(Some(image)) => image,
        Ok(None) => return Err(Box::new(not_published())),
        Err(e) => return Err(Box::new(unreadable(&e))),
    };
    let image = Bytes::from(rehash(address, image).await?);
    remember(address, image.clone());
    Ok(image)
}

/// The `ETag` of a download: its SHA-256, quoted.
fn entity_tag(hex_address: &str) -> String {
    format!("\"{hex_address}\"")
}

/// Whether `If-None-Match` names this download's entity tag.
///
/// RFC 9110, section 13.1.2: `*`, or a list of tags compared weakly - `W/`
/// ignored - with [`entity_tag`]. A value that is not visible ASCII names
/// nothing.
fn none_match(headers: &HeaderMap, hex_address: &str) -> bool {
    let tag = entity_tag(hex_address);
    headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .any(|listed| listed == "*" || listed.strip_prefix("W/").unwrap_or(listed) == tag)
}

/// 304 to a client that holds the bytes already, with no body.
///
/// It carries the `ETag` and the `Cache-Control` a 200 would (RFC 9110,
/// section 15.4.5), and the CORS pair of the public GETs.
fn not_modified(hex_address: &str) -> Response {
    (
        StatusCode::NOT_MODIFIED,
        crate::jwks::public_cors(),
        [
            (header::CACHE_CONTROL, DOWNLOAD_CACHE.to_owned()),
            (header::ETAG, entity_tag(hex_address)),
        ],
        (),
    )
        .into_response()
}

/// The 404 of a download of nothing published.
fn not_published() -> Response {
    public_error(StatusCode::NOT_FOUND, OccamErrorCode::ResourceNotFound, NOT_PUBLISHED)
}

/// The 503 of a download whose table could not be read, logged.
fn unreadable(e: &sqlx::Error) -> Response {
    tracing::error!(error = %e, "firmware download: published_firmware unreadable");
    public_error(StatusCode::SERVICE_UNAVAILABLE, OccamErrorCode::KmsUnavailable, UNREADABLE)
}

/// The stored bytes, hashed again on the blocking pool, or the refusal.
///
/// Never served under an address they do not hash to: a row written by hand,
/// or damaged, is refused here rather than handed to a customer who might
/// skip the check. Four mebibytes are hashed off the async workers, the
/// lesson of `/compute` (2026-09-28).
async fn rehash(address: [u8; 32], image: Vec<u8>) -> Result<Vec<u8>, Box<Response>> {
    let hashed =
        tokio::task::spawn_blocking(move || (occam_shared::crypto::sha256(&image), image)).await;
    match hashed {
        Ok((digest, image)) if digest == address => Ok(image),
        Ok((digest, _)) => {
            tracing::error!(
                address = %hex::encode(address),
                stored = %hex::encode(digest),
                "firmware download: the stored bytes do not hash to their address; NOT served"
            );
            Err(Box::new(public_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                NOT_ITS_HASH,
            )))
        }
        Err(e) => {
            tracing::error!(error = %e, "firmware download: the hash did not complete");
            Err(Box::new(public_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                UNREADABLE,
            )))
        }
    }
}

/// `PUT /api/v1/firmware/{sha256}` - publish a firmware. Administrators only.
///
/// The body is the firmware, raw; the path is its SHA-256, which the body
/// must hash to; the query describes it. Checked in this order, each refusal
/// naming its reason and writing nothing: the caller (403), the path, the
/// query and the body (400) - the body must be an OVMF that carries SEV
/// metadata (`SEV_SNP`) or TDVF metadata (`TDX`), read with the product's
/// own parsers. Then the audit entry, filed under the system tenant, and no
/// write without it (503 `OCCAM_ERR_016`).
///
/// A firmware is published once, under one name: the same bytes and the same
/// description answer 200 with `created: false`; a description that differs
/// only by its profiles replaces them (`profiles_updated: true`); any other
/// difference, or a name already given to other bytes, is 409.
async fn publish_firmware(
    State(state): State<AppState>,
    identity: axum::Extension<AuthIdentity>,
    Path(sha256_hex): Path<String>,
    Query(q): Query<PublishFirmwareQuery>,
    image: Bytes,
) -> Response {
    let refuse = |m: &str| error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, m);
    if !identity.is_admin {
        return error_response(StatusCode::FORBIDDEN, OccamErrorCode::InsufficientRole, ADMIN_ONLY);
    }
    let Some(address) = parse_address(&sha256_hex) else {
        return refuse(ADDRESS_FORM);
    };
    let req = match parse_publish_query(&q) {
        Ok(req) => req,
        Err(message) => return refuse(&message),
    };
    if image.is_empty() {
        return refuse(EMPTY_BODY);
    }
    let image = match check_upload(address, req.tee, image).await {
        Ok(image) => image,
        Err(refusal) => return *refusal,
    };

    // The entry before anything is read or written, and nothing without it
    // (2026-09-28). It describes the request: a publication that turns out
    // to change nothing, or to collide, leaves an entry too.
    let actor = crate::middleware::auth::audit_actor(Some(&identity.0), identity.tenant_id);
    let entry = publication_entry(state.system_tenant_id, &actor, &req, &address, image.len());
    if state.audit_client.require(entry).await.is_err() {
        return crate::rest::audit_unavailable();
    }

    let existing: Result<Vec<FirmwareRow>, _> = sqlx::query_as(EXISTING_SQL)
        .bind(address.as_slice())
        .bind(&req.name)
        .fetch_all(&state.db)
        .await;
    let existing = match existing {
        Ok(rows) => rows,
        Err(e) => {
            tracing::error!(error = %e, "firmware publication: published_firmware unreadable");
            return error_response(StatusCode::SERVICE_UNAVAILABLE, OccamErrorCode::KmsUnavailable, UNREADABLE);
        }
    };
    let done = match decide(existing, &req, &address) {
        Outcome::Conflict(message) => {
            Err(Box::new(error_response(StatusCode::CONFLICT, OccamErrorCode::ValidationFailed, &message)))
        }
        Outcome::Unchanged(row) => Ok((row, false, false)),
        Outcome::Profiles(row) => replace_profiles(&state, &req, address, row)
            .await
            .map(|row| (row, false, true)),
        Outcome::Create => create(&state, &actor, &req, address, &image)
            .await
            .map(|row| (row, true, false)),
    };
    match done {
        Ok((row, created, profiles_updated)) => (
            StatusCode::OK,
            Json(PublishFirmwareResponse {
                firmware: row.entry(&state.issuer),
                created,
                profiles_updated,
            }),
        )
            .into_response(),
        Err(refusal) => *refusal,
    }
}

/// The upload, hashed and read on the blocking pool, or the 400.
async fn check_upload(address: [u8; 32], tee: TeeType, image: Bytes) -> Result<Bytes, Box<Response>> {
    let checked = tokio::task::spawn_blocking(move || {
        let problem = upload_problem(&address, &occam_shared::crypto::sha256(&image), tee, &image);
        (image, problem)
    })
    .await;
    match checked {
        Ok((image, None)) => Ok(image),
        Ok((_, Some(message))) => {
            tracing::info!(reason = %message, "firmware publication refused");
            Err(Box::new(error_response(
                StatusCode::BAD_REQUEST,
                OccamErrorCode::ValidationFailed,
                &message,
            )))
        }
        Err(e) => {
            tracing::error!(error = %e, "firmware publication: the upload check did not complete");
            Err(Box::new(error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::ValidationFailed,
                "The firmware could not be checked",
            )))
        }
    }
}

/// Insert a firmware nothing collided with; the row as stored.
async fn create(
    state: &AppState,
    actor: &AuditActor,
    req: &PublishRequest,
    address: [u8; 32],
    image: &[u8],
) -> Result<FirmwareRow, Box<Response>> {
    let inserted: Result<Option<(DateTime<Utc>,)>, _> = sqlx::query_as(PUBLISH_INSERT)
        .bind(address.as_slice())
        .bind(&req.name)
        .bind(req.tee.to_string())
        .bind(image)
        .bind(&req.version)
        .bind(&req.build_recipe)
        .bind(&req.profiles)
        .bind(&actor.id)
        .fetch_optional(&state.db)
        .await;
    match inserted {
        Ok(Some((published_at,))) => {
            tracing::warn!(
                sha256 = %hex::encode(address),
                name = %req.name,
                tee = %req.tee,
                size = image.len(),
                "firmware published: served to every caller of /.well-known/firmware"
            );
            Ok(FirmwareRow {
                sha256: address.to_vec(),
                name: req.name.clone(),
                tee_type: req.tee.to_string(),
                size: i64::try_from(image.len()).unwrap_or(i64::MAX),
                version: req.version.clone(),
                build_recipe: req.build_recipe.clone(),
                profiles: req.profiles.clone(),
                published_at,
            })
        }
        Ok(None) => Err(Box::new(error_response(
            StatusCode::CONFLICT,
            OccamErrorCode::ValidationFailed,
            RACED,
        ))),
        Err(e) => {
            tracing::error!(error = %e, "firmware publication: the row was not stored");
            Err(Box::new(error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "The firmware could not be stored",
            )))
        }
    }
}

/// Replace the profile list of a firmware published the same way otherwise.
async fn replace_profiles(
    state: &AppState,
    req: &PublishRequest,
    address: [u8; 32],
    row: FirmwareRow,
) -> Result<FirmwareRow, Box<Response>> {
    let updated = sqlx::query(PROFILES_UPDATE)
        .bind(address.as_slice())
        .bind(&req.profiles)
        .execute(&state.db)
        .await;
    match updated {
        Ok(done) if done.rows_affected() == 1 => {
            tracing::warn!(
                sha256 = %hex::encode(address),
                profiles = %req.profiles.join(","),
                "published firmware: profile list replaced"
            );
            Ok(FirmwareRow { profiles: req.profiles.clone(), ..row })
        }
        Ok(_) => Err(Box::new(error_response(
            StatusCode::CONFLICT,
            OccamErrorCode::ValidationFailed,
            RACED,
        ))),
        Err(e) => {
            tracing::error!(error = %e, "firmware publication: the profiles were not replaced");
            Err(Box::new(error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "The profiles could not be stored",
            )))
        }
    }
}

/// The `firmware.published` entry, filed under the system tenant.
///
/// The firmware is the deployment's, not a tenant's: every tenant and every
/// Relying Party is served it. The details name what was asked - never the
/// bytes.
fn publication_entry(
    system_tenant: Uuid,
    actor: &AuditActor,
    req: &PublishRequest,
    address: &[u8; 32],
    size: usize,
) -> AuditEntry {
    let PublishRequest { name, tee, version, build_recipe, profiles } = req;
    let (sha256, profiles) = (hex::encode(address), profiles.join(","));
    AuditEntry {
        tenant_id: system_tenant,
        actor: actor.kind.clone(),
        actor_id: actor.id.clone(),
        action: AuditAction::FirmwarePublished,
        enclave_id: None,
        details_plaintext: format!(
            "firmware:{sha256} name:{name} tee:{tee} size:{size} version:{version} profiles:{profiles} build_recipe:{build_recipe}"
        )
        .into_bytes(),
    }
}

/// What a publication does, given the rows of its name or of its bytes.
fn decide(existing: Vec<FirmwareRow>, req: &PublishRequest, address: &[u8; 32]) -> Outcome {
    let (same_bytes, others): (Vec<FirmwareRow>, Vec<FirmwareRow>) = existing
        .into_iter()
        .partition(|r| r.sha256.as_slice() == address.as_slice());
    if let Some(other) = others.iter().find(|r| r.name == req.name) {
        let (name, theirs) = (&req.name, hex::encode(&other.sha256));
        return Outcome::Conflict(format!(
            "the name {name} already names another firmware (sha256 {theirs}): a name is given once, choose another"
        ));
    }
    let Some(row) = same_bytes.into_iter().next() else {
        return Outcome::Create;
    };
    if let Some(field) = differing_field(&row, req) {
        let name = &row.name;
        return Outcome::Conflict(format!(
            "these bytes are published as {name} with another {field}: a firmware's description is written once, and only its profiles can be replaced"
        ));
    }
    let mut stored = row.profiles.clone();
    stored.sort_unstable();
    stored.dedup();
    if stored == req.profiles {
        Outcome::Unchanged(row)
    } else {
        Outcome::Profiles(row)
    }
}

/// The first field of the description a re-publication would change.
fn differing_field(row: &FirmwareRow, req: &PublishRequest) -> Option<&'static str> {
    [
        ("name", row.name == req.name),
        ("tee_type", row.tee_type == req.tee.to_string()),
        ("version", row.version == req.version),
        ("build_recipe", row.build_recipe == req.build_recipe),
    ]
    .into_iter()
    .find_map(|(field, same)| (!same).then_some(field))
}

/// Why an upload is refused, or `None`.
fn upload_problem(address: &[u8; 32], digest: &[u8; 32], tee: TeeType, image: &[u8]) -> Option<String> {
    if digest != address {
        let (got, named) = (hex::encode(digest), hex::encode(address));
        return Some(format!(
            "the body's SHA-256 is {got}, the path names {named}: send the file whose hash the path names"
        ));
    }
    firmware_problem(tee, image)
}

/// Why `image` is not a firmware for `tee`, read with the product's parsers.
///
/// A fact about edk2's format, so no second reading of it here: the GUIDed
/// table and the SEV metadata through `occam_shared::ovmf_table` - what
/// `/compute` measures with - and the TDVF metadata through
/// `occam_shared::tdx_launch`. Only that the file is a firmware for that
/// TEE; whether it is the one a recipe builds is the customer's comparison.
fn firmware_problem(tee: TeeType, image: &[u8]) -> Option<String> {
    match tee {
        TeeType::SevSnp => match occam_shared::ovmf_table::OvmfTable::parse(image) {
            Ok(table) if table.sev_metadata().is_some_and(|s| !s.is_empty()) => None,
            Ok(_) => Some("this OVMF carries no SEV metadata: it cannot launch a SEV-SNP guest".to_owned()),
            Err(e) => Some(format!("not a SEV-SNP firmware: {e}")),
        },
        TeeType::Tdx => match occam_shared::tdx_launch::tdvf_sections(image) {
            Ok(sections) if !sections.is_empty() => None,
            Ok(_) => Some("this firmware's TDX metadata lists no section: not a TDVF".to_owned()),
            Err(e) => Some(format!("not a TDX firmware: {e}")),
        },
        other => Some(format!("tee_type {other}: a firmware is published for SEV_SNP or TDX")),
    }
}

/// The query, checked field by field, each refusal naming its field.
fn parse_publish_query(q: &PublishFirmwareQuery) -> Result<PublishRequest, String> {
    let name = q.name.as_deref().map_or("", str::trim);
    if !valid_name(name) {
        return Err(format!(
            "name {name:?}: 1 to {NAME_MAX} characters, lowercase letters, digits, '.', '_' and '-', starting with a letter or a digit"
        ));
    }
    let tee = parse_tee(q.tee_type.as_deref())?;
    let version = text_field(q.version.as_deref(), "version", VERSION_MAX)?;
    let build_recipe = text_field(q.build_recipe.as_deref(), "build_recipe", RECIPE_MAX)?;
    let profiles = parse_profiles(q.profiles.as_deref())?;
    Ok(PublishRequest {
        name: name.to_owned(),
        tee,
        version,
        build_recipe,
        profiles,
    })
}

/// `SEV_SNP` or `TDX`, spelled as `TeeType` serialises - one vocabulary.
fn parse_tee(raw: Option<&str>) -> Result<TeeType, String> {
    let raw = raw.map_or("", str::trim);
    let tee: TeeType = serde_json::from_value(serde_json::Value::String(raw.to_owned()))
        .map_err(|_| format!("tee_type {raw:?}: SEV_SNP or TDX"))?;
    if tee.is_cpu_only() {
        Ok(tee)
    } else {
        Err(format!(
            "tee_type {tee}: a firmware is published for SEV_SNP or TDX, the TEEs whose launch it starts"
        ))
    }
}

/// A required one-line text, trimmed, at most `max` characters.
fn text_field(value: Option<&str>, field: &str, max: usize) -> Result<String, String> {
    let value = value.map_or("", str::trim);
    let len = value.chars().count();
    if len == 0 {
        return Err(format!("{field} is required"));
    }
    if len > max {
        return Err(format!("{field} is {len} characters, at most {max}"));
    }
    if value.chars().any(char::is_control) {
        return Err(format!("{field} carries a control character: one line of text"));
    }
    Ok(value.to_owned())
}

/// The comma-separated profile names, sorted, each once.
fn parse_profiles(raw: Option<&str>) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = raw
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
        .collect();
    if let Some(bad) = out
        .iter()
        .find(|p| !identifier(p, PROFILE_NAME_MAX, b".-"))
    {
        return Err(format!(
            "profile {bad:?}: a launch profile's name, lowercase letters, digits, '.' and '-'"
        ));
    }
    out.sort_unstable();
    out.dedup();
    if out.len() > PROFILES_MAX {
        return Err(format!("{} profiles, at most {PROFILES_MAX}", out.len()));
    }
    Ok(out)
}

/// A firmware name, as the column's CHECK admits it.
fn valid_name(name: &str) -> bool {
    identifier(name, NAME_MAX, b"._-")
}

/// Lowercase letters and digits, then those and `extra`, `max` bytes at most.
fn identifier(s: &str, max: usize, extra: &[u8]) -> bool {
    let bytes = s.as_bytes();
    let plain = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    bytes.first().is_some_and(plain)
        && bytes.len() <= max
        && bytes.iter().all(|c| plain(c) || extra.contains(c))
}

/// A SHA-256 named in a path: 64 hexadecimal characters, either case.
fn parse_address(text: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    hex::decode_to_slice(text, &mut out).ok()?;
    Some(out)
}

/// Standard base64, padded (RFC 4648 section 4): the shared base64url,
/// re-spelled.
///
/// `Repr-Digest` carries a structured-field byte sequence, which is standard
/// base64. Re-spelled rather than a second encoder: the two alphabets differ
/// in two characters and the padding.
fn standard_base64(bytes: &[u8]) -> String {
    let mut out: String = occam_shared::crypto::base64url_encode(bytes)
        .chars()
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    while !out.len().is_multiple_of(4) {
        out.push('=');
    }
    out
}

/// A public error: the API's body, and the CORS pair every public GET sends.
fn public_error(status: StatusCode, code: OccamErrorCode, message: &str) -> Response {
    (
        status,
        crate::jwks::public_cors(),
        Json(occam_shared::ErrorResponse {
            error_code: code,
            message: message.to_owned(),
            request_id: Uuid::new_v4(),
        }),
    )
        .into_response()
}

/// The synthetic firmware the test modules below build.
#[cfg(test)]
mod tests_support {
    use occam_shared::ovmf_table::{FOOTER_GUID, OVMF_SEV_META_DATA_GUID};

    /// A GUID and a two-byte length: what every table entry spends.
    const OVERHEAD: usize = 18;

    /// The tail of an OVMF image after its padding: the table's entries, its
    /// length, the footer GUID and a 32-byte reset vector.
    pub fn table_tail(entries: &[u8]) -> Vec<u8> {
        let declared = u16::try_from(entries.len() + OVERHEAD).expect("a small table");
        let mut out = entries.to_vec();
        out.extend_from_slice(&declared.to_le_bytes());
        out.extend_from_slice(&FOOTER_GUID);
        out.extend_from_slice(&[0_u8; 32]);
        out
    }

    /// The smallest image `OvmfTable::parse` reads as carrying SEV metadata.
    ///
    /// The layout of `ovmf_table`'s own tests: padding, an `ASEV` block of one
    /// `SNP_SEC_MEM` section, one table entry pointing back at the block (its
    /// offset counted from the end of the image), then [`table_tail`].
    pub fn sev_ovmf() -> Vec<u8> {
        let mut block = b"ASEV".to_vec();
        for word in [28_u32, 1, 1, 0x0080_0000, 0x1000, 1] {
            block.extend_from_slice(&word.to_le_bytes());
        }
        let entry_len = 4 + OVERHEAD;
        let offset = u32::try_from(block.len() + entry_len + OVERHEAD + 32).expect("small");
        let mut entry = offset.to_le_bytes().to_vec();
        entry.extend_from_slice(&u16::try_from(entry_len).expect("small").to_le_bytes());
        entry.extend_from_slice(&OVMF_SEV_META_DATA_GUID);
        let mut image = vec![0x90_u8; 64];
        image.extend_from_slice(&block);
        image.extend_from_slice(&table_tail(&entry));
        image
    }
}

#[cfg(test)]
mod tests {
    use super::tests_support::{sev_ovmf, table_tail};
    use super::*;

    fn query(name: &str, tee: &str, profiles: &str) -> PublishFirmwareQuery {
        PublishFirmwareQuery {
            name: Some(name.to_owned()),
            tee_type: Some(tee.to_owned()),
            version: Some("edk2 6abc1c0658".to_owned()),
            build_recipe: Some("sudo ./deployment/snp/build-amdsev-ovmf.sh".to_owned()),
            profiles: Some(profiles.to_owned()),
        }
    }

    fn request(profiles: &[&str]) -> PublishRequest {
        PublishRequest {
            name: "amdsev-release-6abc1c0658".to_owned(),
            tee: TeeType::SevSnp,
            version: "edk2 6abc1c0658".to_owned(),
            build_recipe: "sudo ./deployment/snp/build-amdsev-ovmf.sh".to_owned(),
            profiles: profiles.iter().map(|p| (*p).to_owned()).collect(),
        }
    }

    fn row(sha256: [u8; 32], req: &PublishRequest) -> FirmwareRow {
        FirmwareRow {
            sha256: sha256.to_vec(),
            name: req.name.clone(),
            tee_type: req.tee.to_string(),
            size: 4_194_304,
            version: req.version.clone(),
            build_recipe: req.build_recipe.clone(),
            profiles: req.profiles.clone(),
            published_at: DateTime::<Utc>::from_timestamp(1_790_000_000, 0).expect("a time"),
        }
    }

    /// 64 hex characters in either case, and nothing else, without a panic.
    #[test]
    fn an_address_is_64_hexadecimal_characters() {
        let good = "1eb00a4ec5e48a4ffe2719be46e721289759a4cc7c322956f79dccd20e034d7a";
        let parsed = parse_address(good).expect("64 hex");
        assert_eq!(hex::encode(parsed), good);
        assert_eq!(parse_address(&good.to_uppercase()), Some(parsed));
        for bad in [
            "",
            &good[..63],
            &format!("{good}0"),
            &good.replace('e', "g"),
            &format!("\u{e9}{}", &good[2..]),
        ] {
            assert_eq!(parse_address(bad), None, "{bad:?} is not an address");
        }
    }

    /// The name rule is the column's CHECK, written in the schema as such.
    #[test]
    fn a_name_is_what_the_column_admits() {
        for good in ["amdsev-release-6abc1c0658", "ubuntu-25.10-ovmf-2025.02-8ubuntu3", "a", "0_x"] {
            assert!(valid_name(good), "{good}");
        }
        let long = "a".repeat(NAME_MAX + 1);
        for bad in ["", "-a", ".a", "Amdsev", "a b", "a/b", "\u{e9}", long.as_str()] {
            assert!(!valid_name(bad), "{bad:?}");
        }
        assert!(valid_name(&"a".repeat(NAME_MAX)));
        let schema = occam_shared::schema_fixture::SCHEMA;
        assert!(schema.contains("CHECK ((name ~ '^[a-z0-9][a-z0-9._-]{0,63}$'::text))"));
    }

    /// A good query parses, its profiles sorted and each once.
    #[test]
    fn a_publication_query_parses_into_one_description() {
        let req = parse_publish_query(&query(
            "amdsev-release-6abc1c0658",
            " SEV_SNP ",
            "snp-epyc-v4-2c-2g, lab-8c,snp-epyc-v4-2c-2g,",
        ))
        .expect("a good query");
        assert_eq!(req.tee, TeeType::SevSnp);
        assert_eq!(req.profiles, ["lab-8c", "snp-epyc-v4-2c-2g"]);
        let tdx = parse_publish_query(&query("u2510", "TDX", "")).expect("no profile is allowed");
        assert_eq!(tdx.tee, TeeType::Tdx);
        { let left = &tdx.profiles; assert!(left.is_empty(), "not empty: {left:?}"); }
    }

    /// Each field is refused by name; the GPU types and SGX are not TEEs a
    /// firmware is published for.
    #[test]
    fn a_publication_query_is_refused_field_by_field() {
        let refused = |q: PublishFirmwareQuery, field: &str| {
            let message = parse_publish_query(&q).expect_err("refused");
            assert!(message.contains(field), "{message:?} must name {field}");
        };
        refused(query("Bad Name", "SEV_SNP", ""), "name");
        refused(PublishFirmwareQuery { name: None, ..query("x", "SEV_SNP", "") }, "name");
        refused(query("x", "SGX", ""), "tee_type");
        // NVIDIA_H100_CC is an unknown type since lot B300-07/08, and
        // NVIDIA_B300_CC a known one with no firmware.
        refused(query("x", "NVIDIA_H100_CC", ""), "tee_type");
        refused(query("x", "NVIDIA_B300_CC", ""), "tee_type");
        refused(query("x", "sev_snp", ""), "tee_type");
        refused(PublishFirmwareQuery { version: None, ..query("x", "TDX", "") }, "version");
        refused(
            PublishFirmwareQuery { version: Some("a\nb".to_owned()), ..query("x", "TDX", "") },
            "version",
        );
        refused(
            PublishFirmwareQuery {
                build_recipe: Some("r".repeat(RECIPE_MAX + 1)),
                ..query("x", "TDX", "")
            },
            "build_recipe",
        );
        refused(query("x", "TDX", "Profile"), "profile");
        let many: Vec<String> = (0..=PROFILES_MAX).map(|i| format!("p{i}")).collect();
        refused(query("x", "TDX", &many.join(",")), "profiles");
    }

    /// The product's parsers decide: an OVMF with SEV metadata is a SEV-SNP
    /// firmware and not a TDVF; a table without it is no SEV-SNP firmware;
    /// arbitrary bytes are neither.
    #[test]
    fn a_firmware_is_read_by_the_products_own_parsers() {
        let image = sev_ovmf();
        assert_eq!(firmware_problem(TeeType::SevSnp, &image), None);
        assert!(firmware_problem(TeeType::Tdx, &image).is_some_and(|m| m.contains("TDX")));

        let mut bare = vec![0x90_u8; 64];
        bare.extend_from_slice(&table_tail(&[]));
        assert!(firmware_problem(TeeType::SevSnp, &bare).is_some_and(|m| m.contains("SEV metadata")));

        let noise = vec![0x5a_u8; 4096];
        assert!(firmware_problem(TeeType::SevSnp, &noise).is_some());
        assert!(firmware_problem(TeeType::Tdx, &noise).is_some());
        assert!(firmware_problem(TeeType::NvidiaB300Cc, &image).is_some());
    }

    /// The body must hash to the path, and the refusal names both hashes.
    #[test]
    fn the_body_must_hash_to_the_path() {
        let image = sev_ovmf();
        let digest = occam_shared::crypto::sha256(&image);
        assert_eq!(upload_problem(&digest, &digest, TeeType::SevSnp, &image), None);
        let other = [0x11_u8; 32];
        let message = upload_problem(&other, &digest, TeeType::SevSnp, &image).expect("refused");
        assert!(message.contains(&hex::encode(digest)) && message.contains(&hex::encode(other)));
    }

    /// Nothing there: create. The same: nothing. Other profiles: replace
    /// them. Another description, or the name of other bytes: 409.
    #[test]
    fn a_publication_is_decided_by_what_is_stored() {
        let sha = [0xab_u8; 32];
        let req = request(&["snp-epyc-v4-2c-2g"]);
        assert_eq!(decide(vec![], &req, &sha), Outcome::Create);

        let same = row(sha, &req);
        assert_eq!(decide(vec![same.clone()], &req, &sha), Outcome::Unchanged(same.clone()));

        let fewer = request(&[]);
        assert_eq!(decide(vec![same.clone()], &fewer, &sha), Outcome::Profiles(same.clone()));

        let renamed = PublishRequest { name: "other".to_owned(), ..req.clone() };
        assert!(matches!(
            decide(vec![same.clone()], &renamed, &sha),
            Outcome::Conflict(m) if m.contains("another name")
        ));

        let reversioned = PublishRequest { version: "edk2 0000".to_owned(), ..req.clone() };
        assert!(matches!(
            decide(vec![same], &reversioned, &sha),
            Outcome::Conflict(m) if m.contains("another version")
        ));

        let elsewhere = row([0xcd_u8; 32], &req);
        assert!(matches!(
            decide(vec![elsewhere], &req, &sha),
            Outcome::Conflict(m) if m.contains("already names another firmware")
        ));
    }

    /// The download is under the issuer, its hash in lowercase.
    #[test]
    fn the_listing_names_its_download_under_the_issuer() {
        let req = request(&[]);
        let entry = row([0xab_u8; 32], &req).entry("https://cp.example/api/");
        assert_eq!(
            entry.download_uri,
            format!("https://cp.example/api/.well-known/firmware/{}", "ab".repeat(32))
        );
        assert_eq!(entry.sha256, "ab".repeat(32));
    }

    /// `Repr-Digest`'s byte sequence is standard base64, padded.
    #[test]
    fn the_digest_header_is_standard_base64() {
        let digest = occam_shared::crypto::sha256(b"abc");
        assert_eq!(standard_base64(&digest), "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=");
        assert_eq!(standard_base64(b"a"), "YQ==");
    }

    /// `If-None-Match` names a download by its tag: exactly, weakly, in a
    /// list, over two header lines, or as `*` - and not by another tag, the
    /// bare hash, or the hash in capitals (review of 2026-10-05).
    #[test]
    fn if_none_match_names_the_download_by_its_tag() {
        let address = "ab".repeat(32);
        let names = |values: &[&str]| {
            let mut headers = HeaderMap::new();
            for value in values {
                headers.append(header::IF_NONE_MATCH, value.parse().expect("a header value"));
            }
            none_match(&headers, &address)
        };
        let strong = format!("\"{address}\"");
        let weak = format!("W/\"{address}\"");
        let listed = format!("\"other\", {weak}");
        let capitals = format!("\"{}\"", address.to_uppercase());
        assert!(names(&[strong.as_str()]));
        assert!(names(&[weak.as_str()]));
        assert!(names(&[listed.as_str()]));
        assert!(names(&["\"other\"", strong.as_str()]));
        assert!(names(&["*"]));
        assert!(!names(&[]));
        assert!(!names(&["\"other\""]));
        assert!(!names(&[address.as_str()]));
        assert!(!names(&[capitals.as_str()]));
    }

    /// A 304 carries what a cache revalidates with, and no body.
    #[tokio::test]
    async fn a_304_carries_the_tag_and_the_cache_policy_of_the_200() {
        let address = "ab".repeat(32);
        let response = not_modified(&address);
        assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(response.headers()[header::ETAG], entity_tag(&address).as_str());
        assert_eq!(response.headers()[header::CACHE_CONTROL], DOWNLOAD_CACHE);
        assert_eq!(response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("the body is readable");
        assert!(body.is_empty(), "a 304 has no body");
    }

    /// The cache answers only for the address it holds, keeps each once, and
    /// never more than `CACHE_ENTRIES`, the oldest dropped first.
    #[test]
    fn the_served_cache_answers_by_address_and_stays_bounded() {
        let mut cache = ServedCache::new();
        let (a, b, c) = ([0xaa_u8; 32], [0xbb_u8; 32], [0xcc_u8; 32]);
        cache.put(a, Bytes::from_static(b"A"));
        assert_eq!(cache.get(&a), Some(Bytes::from_static(b"A")));
        assert_eq!(cache.get(&b), None, "another firmware's bytes are never served");
        cache.put(a, Bytes::from_static(b"A"));
        cache.put(b, Bytes::from_static(b"B"));
        assert_eq!(cache.entries.len(), 2, "each address once");
        for i in 0..CACHE_ENTRIES {
            let fill = u8::try_from(i).expect("a few entries");
            cache.put([fill; 32], Bytes::from_static(b"F"));
        }
        cache.put(c, Bytes::from_static(b"C"));
        assert_eq!(cache.entries.len(), CACHE_ENTRIES);
        assert_eq!(cache.get(&a), None, "the oldest is dropped first");
        assert_eq!(cache.get(&b), None, "the oldest is dropped first");
        assert_eq!(cache.get(&c), Some(Bytes::from_static(b"C")));
    }

    /// S-LOW1212 (F-feb1be3269 of the audit of 2026-12-12): a third
    /// firmware published at once (a superseded one not yet unpublished)
    /// evicts none, so downloads taken in turn are served from memory.
    #[test]
    fn three_firmwares_published_at_once_are_all_held() {
        let mut cache = ServedCache::new();
        let addresses = [[0x11_u8; 32], [0x22_u8; 32], [0x33_u8; 32], [0x44_u8; 32]];
        for address in addresses {
            cache.put(address, Bytes::copy_from_slice(&address[..1]));
        }
        for address in addresses {
            assert_eq!(cache.get(&address), Some(Bytes::copy_from_slice(&address[..1])), "evicted");
        }
    }

    /// S-LOW1212: a download that misses takes the one turn, then asks the
    /// cache again, so concurrent misses of one image read it once.
    #[test]
    fn a_miss_reads_the_table_once_per_image() {
        let src = include_str!("firmware.rs");
        let start = src.find("async fn served_image(").expect("served_image");
        let end = src[start..].find("let row: Result<Option<Vec<u8>>, _>").expect("the read") + start;
        let before_read = &src[start..end];
        let turn = before_read.find("let _turn = MISS_TURN.lock().await;").expect("the turn is taken before the read");
        assert!(before_read[turn..].contains("if let Some(image) = cached(&address) {"), "the cache is asked again once the turn is taken");
    }

    /// The statements need no more than the schema grants, and the schema
    /// grants no more than they need: no upsert, UPDATE on the profiles
    /// alone, DELETE to api-gw's own role only (FW-RETIRE).
    #[test]
    fn the_statements_need_no_more_than_the_grant() {
        assert!(PUBLISH_INSERT.contains("ON CONFLICT DO NOTHING"));
        assert!(!PUBLISH_INSERT.contains("DO UPDATE"));
        assert!(PROFILES_UPDATE.starts_with("UPDATE published_firmware SET profiles = $2 WHERE"));
        let schema = occam_shared::schema_fixture::SCHEMA;
        let granted: Vec<&str> = schema
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with("GRANT") && l.contains(" ON TABLE published_firmware "))
            .collect();
        assert_eq!(granted, GRANTS, "exactly these grants, api-gw's alone");
    }

    /// The entry is the system tenant's and names the firmware, never its bytes.
    #[test]
    fn the_entry_names_the_firmware_under_the_system_tenant() {
        let system = Uuid::new_v4();
        let actor = AuditActor { kind: occam_shared::ActorType::Admin, id: "op".to_owned() };
        let req = request(&["snp-epyc-v4-2c-2g"]);
        let entry = publication_entry(system, &actor, &req, &[0xab; 32], 4_194_304);
        assert_eq!(entry.tenant_id, system);
        assert_eq!(entry.action, AuditAction::FirmwarePublished);
        assert_eq!(entry.actor_id, "op");
        let details = String::from_utf8(entry.details_plaintext).expect("utf-8");
        let head = format!(
            "firmware:{} name:amdsev-release-6abc1c0658 tee:SEV_SNP size:4194304",
            "ab".repeat(32)
        );
        assert!(details.starts_with(&head), "{details}");
        assert!(details.contains("profiles:snp-epyc-v4-2c-2g"));
    }

    /// The real firmware passes the check its publication makes.
    ///
    /// ```sh
    /// OCCAM_SNP_OVMF=/opt/AMDSEV/ovmf/Build/AmdSev/RELEASE_GCC/FV/OVMF.fd \
    /// OCCAM_TDX_OVMF=/path/to/ubuntu-25.10/OVMF.fd \
    ///     cargo test -p occam-api-gw --bins -- --ignored the_real_firmware
    /// ```
    #[test]
    #[ignore = "needs the real firmware: OCCAM_SNP_OVMF and OCCAM_TDX_OVMF"]
    fn the_real_firmware_passes_its_publication_check() {
        for (var, tee) in [("OCCAM_SNP_OVMF", TeeType::SevSnp), ("OCCAM_TDX_OVMF", TeeType::Tdx)] {
            let path = std::env::var(var).unwrap_or_else(|_| panic!("{var}: the path of the firmware"));
            let image = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
            assert_eq!(firmware_problem(tee, &image), None, "{path}");
        }
    }
}

/// The handler, driven with no database: who is refused, in which order,
/// and that nothing is read before the audit entry is stored.
#[cfg(test)]
mod handler_tests {
    use super::tests_support::sev_ovmf;
    use super::*;
    use crate::middleware::auth::ActorKind;
    use crate::rest::mrenclaves::test_state::{status_and_code, with_audit};
    use occam_shared::audit_client::AuditClient;

    fn caller(is_admin: bool) -> axum::Extension<AuthIdentity> {
        axum::Extension(AuthIdentity {
            tenant_id: Uuid::nil(),
            actor: ActorKind::Human { subject: "op".to_owned(), client: false },
            is_admin,
        })
    }

    async fn publish(
        audit: AuditClient,
        is_admin: bool,
        address: String,
        image: Vec<u8>,
    ) -> (StatusCode, String) {
        let q = PublishFirmwareQuery {
            name: Some("amdsev-release-6abc1c0658".to_owned()),
            tee_type: Some("SEV_SNP".to_owned()),
            version: Some("edk2 6abc1c0658".to_owned()),
            build_recipe: Some("sudo ./deployment/snp/build-amdsev-ovmf.sh".to_owned()),
            profiles: None,
        };
        let response = publish_firmware(
            State(with_audit(audit)),
            caller(is_admin),
            Path(address),
            Query(q),
            Bytes::from(image),
        )
        .await;
        status_and_code(response).await
    }

    fn sev_image() -> (String, Vec<u8>) {
        let image = sev_ovmf();
        (hex::encode(occam_shared::crypto::sha256(&image)), image)
    }

    /// A tenant is refused before anything else, even with a valid body.
    #[tokio::test]
    async fn a_tenant_cannot_publish() {
        let (address, image) = sev_image();
        assert_eq!(
            publish(AuditClient::refuse_all(), false, address, image).await,
            (StatusCode::FORBIDDEN, "OCCAM_ERR_004".to_owned())
        );
    }

    /// A body that is not the named file, not a firmware, or empty, is a 400
    /// before the entry - a refusing audit client would answer 503.
    #[tokio::test]
    async fn a_body_that_is_not_the_named_firmware_is_refused_first() {
        let (address, image) = sev_image();
        assert_eq!(
            publish(AuditClient::refuse_all(), true, "00".repeat(32), image).await,
            (StatusCode::BAD_REQUEST, "OCCAM_ERR_014".to_owned())
        );
        let noise = vec![0x5a_u8; 4096];
        let noise_address = hex::encode(occam_shared::crypto::sha256(&noise));
        assert_eq!(
            publish(AuditClient::refuse_all(), true, noise_address, noise).await,
            (StatusCode::BAD_REQUEST, "OCCAM_ERR_014".to_owned())
        );
        assert_eq!(
            publish(AuditClient::refuse_all(), true, address, Vec::new()).await,
            (StatusCode::BAD_REQUEST, "OCCAM_ERR_014".to_owned())
        );
    }

    /// No entry, nothing read and nothing written: 503 `OCCAM_ERR_016`.
    #[tokio::test]
    async fn a_publication_whose_entry_is_refused_touches_nothing() {
        let (address, image) = sev_image();
        assert_eq!(
            publish(AuditClient::refuse_all(), true, address, image).await,
            (StatusCode::SERVICE_UNAVAILABLE, "OCCAM_ERR_016".to_owned())
        );
    }

    /// The control: with the entry stored, the same request goes on to the
    /// database, which the test state cannot reach - another answer.
    #[tokio::test]
    async fn with_the_entry_stored_the_publication_reaches_the_database() {
        let (address, image) = sev_image();
        let (status, code) = publish(AuditClient::accept_all(), true, address, image).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "the pre-read was attempted");
        assert_ne!(code, "OCCAM_ERR_016");
    }

    /// A precondition is answered only for a published firmware (review of
    /// 2026-10-05): the table is asked first, so with it unreachable an
    /// `If-None-Match` naming the tag gets the 503 - a 304 here would say a
    /// firmware nobody may have published is current. A path that is not an
    /// address is a 400 before anything is asked.
    #[tokio::test]
    async fn a_precondition_is_not_answered_before_the_firmware_is_known() {
        let address = "ab".repeat(32);
        let mut headers = HeaderMap::new();
        headers.insert(header::IF_NONE_MATCH, entity_tag(&address).parse().expect("a header value"));
        let state = with_audit(AuditClient::accept_all());
        let answer = download_firmware(State(state.clone()), Path(address), headers).await;
        assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
        let not_an_address = download_firmware(State(state), Path("ab".to_owned()), HeaderMap::new()).await;
        assert_eq!(not_an_address.status(), StatusCode::BAD_REQUEST);
    }
}

/// The handlers' statements as the legacy `occam` role holds the table: by
/// its grants alone, which give no DELETE (api-gw's own role's DELETE is
/// `rest::firmware_usage::pg_integration`'s).
///
/// A test run as the superuser cannot see a grant (CLAUDE.md, 2026-09-27):
/// this one creates the table from the schema in a scratch schema, and a
/// role holding exactly the schema's GRANT lines, and runs every statement
/// of the handlers under `SET ROLE` - then the two it must not be able to.
///
/// ```sh
/// OCCAM_TEST_DATABASE_URL=postgres://postgres:PASSWORD@localhost:5432/occam \
///     cargo test -p occam-api-gw --bins -- --ignored firmware::pg_integration
/// ```
#[cfg(test)]
mod pg_integration {
    use super::tests_support::sev_ovmf;
    use super::*;
    use sqlx::postgres::PgPoolOptions;

    const SCHEMA_SQL: &str = occam_shared::schema_fixture::SCHEMA;

    /// The table, its keys and its indexes, exactly as the migration writes
    /// them.
    fn create_table() -> Vec<String> {
        occam_shared::schema_fixture::table_ddl(SCHEMA_SQL, "published_firmware")
    }

    async fn run(conn: &mut sqlx::PgConnection, statement: &str) {
        sqlx::query(sqlx::AssertSqlSafe(statement))
            .execute(&mut *conn)
            .await
            .unwrap_or_else(|e| panic!("{statement}: {e}"));
    }

    async fn insert(
        conn: &mut sqlx::PgConnection,
        sha: &[u8],
        image: &[u8],
    ) -> Result<Option<(DateTime<Utc>,)>, sqlx::Error> {
        sqlx::query_as(PUBLISH_INSERT)
            .bind(sha)
            .bind("amdsev-release-test")
            .bind("SEV_SNP")
            .bind(image)
            .bind("edk2 test")
            .bind("a recipe")
            .bind(vec!["snp-epyc-v4-2c-2g".to_owned()])
            .bind("op")
            .fetch_optional(&mut *conn)
            .await
    }

    #[tokio::test]
    #[ignore = "needs a PostgreSQL superuser: set OCCAM_TEST_DATABASE_URL"]
    async fn the_statements_run_under_the_grants_alone() {
        let url = std::env::var("OCCAM_TEST_DATABASE_URL")
            .expect("OCCAM_TEST_DATABASE_URL: this test was asked for and has no database");
        let scratch = format!("occam_fw_it_{}", Uuid::new_v4().simple());
        let pool = PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connects");
        let mut conn = pool.acquire().await.expect("a connection");
        run(&mut conn, &format!("CREATE SCHEMA {scratch}")).await;
        run(&mut conn, &format!("SET search_path TO {scratch}")).await;
        for statement in create_table() {
            run(&mut conn, &statement).await;
        }
        run(&mut conn, &format!("CREATE ROLE {scratch} NOLOGIN")).await;
        run(&mut conn, &format!("GRANT USAGE ON SCHEMA {scratch} TO {scratch}")).await;
        for grant in &GRANTS {
            run(&mut conn, &grant.replace("TO occam_api_gw;", &format!("TO {scratch}"))).await;
        }
        run(&mut conn, &format!("SET ROLE {scratch}")).await;
        let outcome = exercise(&mut conn).await;
        run(&mut conn, "RESET ROLE").await;
        run(&mut conn, &format!("DROP SCHEMA {scratch} CASCADE")).await;
        run(&mut conn, &format!("DROP OWNED BY {scratch}")).await;
        run(&mut conn, &format!("DROP ROLE {scratch}")).await;
        outcome.expect("every statement ran under the grants, and the forbidden ones did not");
    }

    /// The handlers' statements, then the two the grants must refuse.
    async fn exercise(conn: &mut sqlx::PgConnection) -> Result<(), String> {
        let image = sev_ovmf();
        let sha = occam_shared::crypto::sha256(&image);
        let first = insert(conn, &sha, &image).await.map_err(|e| format!("insert: {e}"))?;
        let again = insert(conn, &sha, &image).await.map_err(|e| format!("insert again: {e}"))?;
        if first.is_none() || again.is_some() {
            return Err(format!("insert answered {first:?}, then {again:?}"));
        }
        let listed: Vec<FirmwareRow> =
            sqlx::query_as(LIST_SQL).fetch_all(&mut *conn).await.map_err(|e| format!("list: {e}"))?;
        let size = i64::try_from(image.len()).unwrap_or_default();
        if listed.len() != 1 || listed.first().map(|r| r.size) != Some(size) {
            return Err(format!("list: {listed:?}"));
        }
        let name = sqlx::query_scalar::<_, String>(NAME_SQL)
            .bind(sha.as_slice())
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| format!("name: {e}"))?;
        let bytes = sqlx::query_scalar::<_, Vec<u8>>(IMAGE_SQL)
            .bind(sha.as_slice())
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| format!("download: {e}"))?;
        if name != "amdsev-release-test" || bytes != image {
            return Err(format!("download: name {name}, the bytes stored {}", bytes == image));
        }
        let existing: Vec<FirmwareRow> = sqlx::query_as(EXISTING_SQL)
            .bind(sha.as_slice())
            .bind("amdsev-release-test")
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| format!("pre-read: {e}"))?;
        let updated = sqlx::query(PROFILES_UPDATE)
            .bind(sha.as_slice())
            .bind(Vec::<String>::new())
            .execute(&mut *conn)
            .await
            .map_err(|e| format!("profiles: {e}"))?;
        if existing.len() != 1 || updated.rows_affected() != 1 {
            return Err(format!("pre-read {existing:?}, profiles updated {}", updated.rows_affected()));
        }
        // DELETE is api-gw's (FW-RETIRE): only a column outside the profiles
        // is refused.
        let forbidden = "UPDATE published_firmware SET version = 'x'";
        match sqlx::query(forbidden).execute(&mut *conn).await {
            Err(e) if e.to_string().contains("permission denied") => {}
            other => return Err(format!("{forbidden}: {other:?}, not a permission error")),
        }
        Ok(())
    }
}
