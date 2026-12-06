//! PKI management endpoints.
//!
//! ```text
//! GET    /pki/ca                  - the tenant's live CA, and the CAs a planned
//!                                   rotation retired that are still trusted
//! GET    /pki/certs               - list agent certificates (also /pki/certificates)
//! GET    /pki/certificates        - alias for /pki/certs
//! DELETE /pki/certs/:cert_id     - revoke an ENCLAVE, by enclave id (see below)
//! POST   /pki/certificates/:serial/revoke - revoke ONE certificate
//! POST   /pki/rotate              - rotate the tenant CA: a new key and a new CA
//!                                   (2026-10-06; it answered 501 until then)
//! GET    /pki/root                - the region's roots still trusted (S-ROOTROT)
//! POST   /pki/root/rotate         - rotate the regional root, administrator only
//! POST   /pki/root/retire         - end a retired root's trust, administrator only
//! ```
//!
//! **`DELETE /pki/certs/:cert_id` and `POST /pki/certificates/:serial/revoke`
//! are not the same operation, and the names mislead.** The `DELETE` takes an
//! *enclave* id and revokes the enclave - every certificate that enclave holds
//! or will hold, for ever. The `POST` takes a *certificate* serial and revokes
//! that one certificate, leaving the enclave enrolled and its current
//! certificate working. The second is what you want after a re-enrolment left
//! a superseded certificate alive; the first is what you want when you no
//! longer trust the node.
//!
//! **Tenant scoping:** every query carries an explicit
//! `WHERE tenant_id = $n`. Row-Level Security is *not* what enforces this:
//! the schema enables RLS on four tables and then neutralises it with
//! `ALTER ROLE occam BYPASSRLS`, and `SET LOCAL app.tenant_id` - asserted in
//! six doc-comments before 2026-09-06 - exists nowhere in the code. The
//! isolation is hand-written and has no safety net; see known-gaps step 06.
//!
//! **SECURITY:** Certificate material (CA cert, agent certs) is returned
//! as DER-encoded bytes. Private keys never leave the KMS.

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

use occam_shared::audit_client::AuditEntry;
use occam_shared::ca_rotation::{self, CaEpoch, RotateRequest, RotationMode};
use occam_shared::root_rotation::{self, RootEpoch};
use occam_shared::{AuditAction, OccamErrorCode, RevocationReason};

use crate::middleware::auth::AuthIdentity;
use crate::middleware::tenant_ctx::TenantCtx;
use crate::rest::enclaves::RevokeError;
use crate::AppState;

use super::error_response;

/// The tenant's CAs, as `GET /pki/ca` publishes them (2026-10-06).
///
/// `ca_cert`, `key_id` and `expires_at` describe the **live** CA, the one
/// every certificate is issued under, as they did before a CA could be
/// rotated. `previous` lists the CAs a planned rotation retired whose
/// certificates may still be presented, each until its `trusted_until`; a
/// CA a compromise retired is never in it.
#[derive(Debug, Serialize)]
pub struct CaCertResponse {
    /// Base64url-encoded DER of the live CA certificate.
    pub ca_cert: String,
    /// The live CA's OKMS key reference - `T_<region>_<tid8>_PKI`, or
    /// `T_<region>_<tid8>_E<n>_PKI` after a rotation: a name, never key material.
    pub key_id: String,
    /// The live CA certificate's `notAfter`.
    pub expires_at: DateTime<Utc>,
    /// The live CA's epoch: 1 until the tenant's first rotation.
    pub epoch: u32,
    /// The live CA's subject: what a certificate it issued names as issuer.
    pub subject: String,
    /// The retired CAs still trusted, newest first: empty until a planned
    /// rotation, and once their last certificate has expired.
    pub previous: Vec<CaEpoch>,
    /// PEM: the live CA, each CA of `previous`, then every regional root
    /// still trusted, the live one first - what a party verifying this
    /// tenant's agent certificates needs beside the root it pins. More than
    /// one root only between a root rotation and the old root's retirement
    /// (S-ROOTROT).
    pub bundle_pem: String,
}

/// The region's roots still trusted, as `GET /pki/root` publishes them
/// (S-ROOTROT, 2026-11-12): the live one, then each a root rotation retired
/// whose `trusted_until` has not passed, newest first.
#[derive(Debug, Serialize)]
pub struct RootsResponse {
    /// The region.
    pub region: String,
    /// The live root: what every tenant CA is signed by from now on.
    pub current: RootEpoch,
    /// The retired roots still trusted, newest first.
    pub previous: Vec<RootEpoch>,
    /// PEM, the live root then each of `previous`: what the ingress's
    /// `ca.crt` holds, and what a Relying Party pinning the root trusts
    /// through a rotation.
    pub bundle_pem: String,
}

/// One issued agent certificate, as the listing returns it: one row of
/// `agent_certificates`.
///
/// Until 2026-09-28 this listed `enclaves`, one row per enclave, and
/// `serial_number` was the enclave id in hex - a value
/// `POST /pki/certificates/{serial}/revoke` answers 400 to. A certificate
/// superseded by a re-enrolment, the object most worth revoking, did not
/// appear at all.
#[derive(Debug, Serialize)]
pub struct CertificateResponse {
    /// The row's id in `agent_certificates`. **Not** an enclave id: the
    /// enclave is [`Self::enclave_id`].
    pub id: Uuid,
    /// The certificate's serial in canonical form - uppercase hex, no
    /// separators, no leading zero octets - which is what
    /// `POST /pki/certificates/{serial}/revoke` and
    /// `/.well-known/revocations/certificates/{serial}` take, and what
    /// `openssl x509 -noout -serial` prints.
    pub serial_number: String,
    /// The enclave the certificate was issued to: what
    /// `DELETE /pki/certs/{cert_id}` and `POST /enclaves/{id}/revoke` take.
    pub enclave_id: Uuid,
    /// The tenant that owns it. An administrator's listing spans tenants.
    pub tenant_id: Uuid,
    /// The subject as issued, `CN=<enclave_id>,O=<tenant_id>`.
    pub subject: String,
    /// The subject of the tenant CA that issued it (2026-10-06; always
    /// `occam-pki` before): the CA recorded with the certificate, or, for a
    /// certificate recorded before that, the tenant's first CA - the only
    /// one there was. `unknown` when the recorded CA cannot be found.
    pub issuer: String,
    /// That CA's epoch: 1 until the tenant's first CA rotation. `null` when
    /// the recorded CA cannot be found. After a planned rotation, the
    /// certificates still listed under the previous epoch are the ones their
    /// agents have not renewed yet.
    pub ca_epoch: Option<u32>,
    /// The certificate's `notBefore`.
    pub not_before: DateTime<Utc>,
    /// The certificate's `notAfter`.
    pub not_after: DateTime<Utc>,
    /// When the PKI recorded it.
    pub issued_at: DateTime<Utc>,
    /// **Always null.** The agent certificate's DER is not stored anywhere
    /// (`agent_certificates` keeps the serial, not the certificate), so there
    /// is nothing to hash.
    ///
    /// This field used to carry `format!("sha256:{}", enclave_id)` - a
    /// UUID with a hash algorithm's name in front of it, rendered by the
    /// dashboard under the heading "Fingerprint". Somebody comparing that
    /// to the digest of a certificate they hold would have found a
    /// mismatch and had no way to know the field was never a digest.
    pub fingerprint: Option<String>,
    /// Always `attestation`.
    pub r#type: String,
    /// `revoked`, `expired` or `active` - see [`certificate_status`].
    pub status: String,
    /// When it was revoked; `null` when it was not.
    pub revoked_at: Option<DateTime<Utc>>,
    /// Why, in the wire spelling of `RevocationReason` - `superseded` for the
    /// certificate a renewal replaced; `null` when it was not revoked.
    pub revoke_reason: Option<String>,
}

/// A certificate's status in the listing: revoked before expired, because a
/// revoked certificate stays revoked after its `notAfter`, and expired before
/// active.
fn certificate_status(
    revoked_at: Option<DateTime<Utc>>,
    not_after: DateTime<Utc>,
    now: DateTime<Utc>,
) -> &'static str {
    if revoked_at.is_some() {
        "revoked"
    } else if not_after < now {
        "expired"
    } else {
        "active"
    }
}

impl CertificateResponse {
    fn from_row(row: CertRow, now: DateTime<Utc>) -> Self {
        // The rule api-gw's admission applies to the same row
        // (`middleware::revocation`): the recorded CA, or epoch 1's for a row
        // recorded before `issuer_ca_id` existed.
        let issuer = ca_rotation::recorded_issuer(
            row.tenant_id,
            row.issuer_ca_id,
            row.issuer_subject.as_deref(),
        );
        let ca_epoch = row
            .issuer_ca_id
            .map_or(Some(1), |_| row.issuer_epoch.and_then(|e| u32::try_from(e).ok()));
        Self {
            id: row.id,
            serial_number: super::serial_to_hex(&row.serial),
            enclave_id: row.enclave_id,
            tenant_id: row.tenant_id,
            status: certificate_status(row.revoked_at, row.not_after, now).to_owned(),
            subject: row.subject_dn,
            issuer: issuer.unwrap_or_else(|| "unknown".to_owned()),
            ca_epoch,
            not_before: row.not_before,
            not_after: row.not_after,
            issued_at: row.issued_at,
            fingerprint: None,
            r#type: "attestation".to_owned(),
            revoked_at: row.revoked_at,
            revoke_reason: row.revoke_reason,
        }
    }
}

/// Register PKI routes.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/pki/ca", get(get_ca_cert))
        .route("/pki/certs", get(list_certs))
        .route("/pki/certificates", get(list_certs))
        .route("/pki/certs/{cert_id}", delete(revoke_cert))
        .route(
            "/pki/certificates/{serial}/revoke",
            post(revoke_agent_certificate),
        )
        .route("/pki/rotate", post(rotate_pki))
        .route("/pki/root", get(get_roots))
        .route("/pki/root/rotate", post(rotate_root))
        .route("/pki/root/retire", post(retire_root))
}

/// One `pki_certificates` row as [`CA_PUBLISHED`] reads it: whether it is
/// the live CA, then its certificate, key, subject, `notBefore`, `notAfter`,
/// epoch and trust horizon.
type CaRow = (
    bool,
    Vec<u8>,
    String,
    String,
    DateTime<Utc>,
    DateTime<Utc>,
    i32,
    Option<DateTime<Utc>>,
);

/// The tenant's live CA, and the CAs a planned rotation retired that are
/// still trusted (`$3` is `RotationMode::Planned`'s reason, `$4`
/// `RootRotationMode::Planned`'s: since S-ROOTROT a planned root rotation
/// keeps the tenant CA it re-issued trusted, under the old root, until its
/// last certificate expires or the old root is retired): the live one first,
/// then newest first. A CA retired by a compromise is never published.
///
/// Until 2026-10-06 this read any `tenant_ca` row of the tenant, live or
/// not, and `fetch_optional` took whichever came first: after the root
/// rotation of 2026-09-22 it could serve a CA the retired root had signed.
const CA_PUBLISHED: &str = "SELECT superseded_at IS NULL, cert_der, key_ref, subject_dn, \
     not_before, not_after, epoch, trusted_until \
     FROM pki_certificates \
     WHERE region = $1 AND tenant_id = $2 AND kind = 'tenant_ca' \
       AND (superseded_at IS NULL OR (superseded_reason IN ($3, $4) AND trusted_until > NOW())) \
     ORDER BY superseded_at IS NULL DESC, epoch DESC, created_at DESC";

/// The region's roots still trusted (S-ROOTROT), which end the published
/// bundle: the live one first, then the retired ones whose horizon has not
/// passed, newest first. The ingress's `ca.crt` (`deployment/control-plane/06-deploy.sh`
/// `create_agent_ca_secret`) holds the same set, by the same predicate.
const ROOTS_PUBLISHED: &str = "SELECT superseded_at IS NULL, cert_der, key_ref, subject_dn, \
     not_before, not_after, epoch, trusted_until \
     FROM pki_certificates \
     WHERE region = $1 AND kind = 'root' AND (superseded_at IS NULL OR trusted_until > NOW()) \
     ORDER BY superseded_at IS NULL DESC, created_at DESC";

/// One root row as [`ROOTS_PUBLISHED`] reads it: [`CaRow`]'s shape.
type RootRow = CaRow;

/// What `GET /pki/ca` answers from [`CA_PUBLISHED`]'s rows and the root:
/// `Ok(None)` when the tenant has no live CA (no agent of it enrolled yet,
/// or a root rotation retired it and no issuance has re-created it).
///
/// # Errors
///
/// A certificate that cannot be written as PEM (a DER too long for it).
fn published_cas(
    rows: Vec<CaRow>,
    roots_der: &[Vec<u8>],
) -> Result<Option<CaCertResponse>, x509_cert::der::pem::Error> {
    let mut rows = rows.into_iter();
    let Some((true, cert_der, key_id, subject, _, expires_at, epoch, _)) = rows.next() else {
        return Ok(None);
    };
    let mut bundle_pem = pem_certificate(&cert_der)?;
    let mut previous = Vec::new();
    // At most one live row: `ux_pki_ca_per_tenant`. The others are retired.
    for (_, der, key_ref, retired_subject, not_before, not_after, retired_epoch, trusted_until) in rows {
        bundle_pem.push_str(&pem_certificate(&der)?);
        previous.push(CaEpoch {
            epoch: u32::try_from(retired_epoch).unwrap_or_default(),
            key_ref,
            subject: retired_subject,
            not_before,
            not_after,
            trusted_until,
            ca_cert: occam_shared::crypto::base64url_encode(&der),
        });
    }
    for root in roots_der {
        bundle_pem.push_str(&pem_certificate(root)?);
    }
    Ok(Some(CaCertResponse {
        ca_cert: occam_shared::crypto::base64url_encode(&cert_der),
        key_id,
        expires_at,
        epoch: u32::try_from(epoch).unwrap_or_default(),
        subject,
        previous,
        bundle_pem,
    }))
}

/// A DER certificate as PEM, LF line endings.
fn pem_certificate(der: &[u8]) -> Result<String, x509_cert::der::pem::Error> {
    x509_cert::der::pem::encode_string("CERTIFICATE", x509_cert::der::pem::LineEnding::LF, der)
}

/// `GET /pki/ca` - the tenant's CAs (2026-10-06): the live one every
/// certificate is issued under, and the ones a planned rotation retired
/// whose certificates may still be presented. See [`CaCertResponse`].
///
/// This used to return `kms.get_public_key(...)` - the CA's bare public key,
/// base64-encoded under the field name `ca_cert`, with an `expires_at` of
/// "now plus a year" that corresponded to nothing. There was no certificate to
/// return, because none had ever been built. It now reads the real one, and
/// answers 404 when enrolment has not yet created it rather than inventing a
/// substitute.
async fn get_ca_cert(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Query(filter): Query<crate::rest::scope::TenantFilter>,
) -> impl IntoResponse {
    // An admin token carries the system tenant, which has no CA, so this
    // answered "no CA" to the one caller most likely to be looking. Naming a
    // tenant is how an administrator asks for a specific one.
    let tenant_id = crate::rest::scope::listing_scope(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
        filter.tenant_id,
    );

    // A tenant CA belongs to exactly one tenant, so this has to name one.
    //
    // `listing_scope` answers None for an admin, which on a listing means
    // "every tenant" and is right. Here it left the predicate matching every
    // tenant's tenant_ca row while `fetch_optional` took whichever came first:
    // an administrator saw one unidentified tenant's CA key id and expiry
    // presented as *the* tenant CA, with a "Rotate CA key" button beside it.
    let Some(tenant_id) = tenant_id else {
        return error_response(
            StatusCode::BAD_REQUEST,
            OccamErrorCode::ValidationFailed,
            "A CA belongs to one tenant. Name it with ?tenant_id= - there is no \
             fleet-wide tenant CA to return.",
        );
    };

    let rows: Result<Vec<CaRow>, sqlx::Error> = sqlx::query_as(CA_PUBLISHED)
        .bind(&state.region)
        .bind(tenant_id)
        .bind(RotationMode::Planned.superseded_reason())
        .bind(root_rotation::RootRotationMode::Planned.superseded_reason())
        .fetch_all(&state.db)
        .await;
    let root: Result<Vec<RootRow>, sqlx::Error> = sqlx::query_as(ROOTS_PUBLISHED)
        .bind(&state.region)
        .fetch_all(&state.db)
        .await;

    let (rows, root) = match (rows, root) {
        (Ok(rows), Ok(root)) => (rows, root),
        (Err(e), _) | (_, Err(e)) => {
            tracing::error!(error = %e, "get_ca_cert: database lookup failed");
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                OccamErrorCode::KmsUnavailable,
                "Certificate store unavailable",
            );
        }
    };
    let roots: Vec<Vec<u8>> = root.into_iter().map(|r| r.1).collect();
    match published_cas(rows, &roots) {
        Ok(Some(resp)) => (StatusCode::OK, Json(resp)).into_response(),
        Ok(None) => error_response(
            StatusCode::NOT_FOUND,
            OccamErrorCode::EnclaveNotFound,
            "No CA certificate for this tenant yet",
        ),
        Err(e) => {
            tracing::error!(error = %e, "get_ca_cert: a stored CA certificate could not be written as PEM");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Internal error",
            )
        }
    }
}

/// `GET /pki/certs` and `GET /pki/certificates` - the issued agent
/// certificates, newest first, one page: `limit` rows ([`CERT_LIST_LIMIT`]
/// when absent, at most [`CERT_LIST_MAX`]) after `offset` (API-4, review of
/// 2026-12-05). Still a bare array: a caller pages until a page is shorter
/// than its `limit`.
///
/// # What changed on 2026-09-28
///
/// This selected from `enclaves`, one row per enclave, and filled
/// `serial_number` with the enclave id: `POST /pki/certificates/{serial}/revoke`
/// answered 400 to it, and the certificate a re-enrolment superseded - still
/// valid for the rest of its TTL, and the one object worth revoking - was not
/// listed at all. It now reads `agent_certificates`, one row per certificate
/// issued, revoked and superseded ones included, and `serial_number` is the
/// serial that route takes.
///
/// `id` changed meaning with it: it is the certificate row's id, no longer an
/// enclave id. A caller that sent `id` to `DELETE /pki/certs/{cert_id}` (the
/// dashboard did) must send `enclave_id` instead; `id` now answers 404 there.
///
/// Tenant scoping is the explicit predicate on `agent_certificates.tenant_id`,
/// as everywhere in this module. `occam` holds `SELECT` on the table.
async fn list_certs(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: axum::Extension<AuthIdentity>,
    Query(params): Query<crate::rest::scope::PageFilter>,
) -> impl IntoResponse {
    // `None` means every tenant. The certificate issued to the enclave
    // that enrolled on 2026-09-15 was invisible here for exactly this
    // reason: it belongs to a tenant, and an admin token does not.
    let scope =
        crate::rest::scope::listing_scope(Some(&identity), tenant_ctx.tenant_id, params.tenant_id);
    let now = Utc::now();
    let (limit, offset) = params.bounds(CERT_LIST_LIMIT, CERT_LIST_MAX);

    let result: Result<Vec<CertRow>, _> = sqlx::query_as(CERT_LIST)
        .bind(scope)
        .bind(limit)
        .bind(offset)
        .fetch_all(&state.db)
        .await;

    match result {
        Ok(rows) => {
            let certs: Vec<CertificateResponse> = rows
                .into_iter()
                .map(|row| CertificateResponse::from_row(row, now))
                .collect();
            (StatusCode::OK, Json(certs)).into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "list_certs query failed");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Internal error",
            )
        }
    }
}

/// Rows a page of the listing returns when the caller names no `limit`.
/// Every enrolment and every renewal issues one, so the history is long: it
/// is read page by page (`offset`).
pub const CERT_LIST_LIMIT: i64 = 100;

/// The most rows one page returns, whatever `limit` asks.
pub const CERT_LIST_MAX: i64 = 500;

/// The listing: each certificate with the CA recorded as having issued it
/// (2026-10-06), whose subject and epoch the answer names. `occam` holds
/// SELECT on both tables.
const CERT_LIST: &str = "SELECT c.id, c.serial, c.enclave_id, c.tenant_id, c.subject_dn, \
            c.not_before, c.not_after, c.issued_at, c.revoked_at, c.revoke_reason, \
            c.issuer_ca_id, p.subject_dn AS issuer_subject, p.epoch AS issuer_epoch \
     FROM agent_certificates c \
     LEFT JOIN pki_certificates p ON p.id = c.issuer_ca_id \
     WHERE ($1::uuid IS NULL OR c.tenant_id = $1) \
     ORDER BY c.issued_at DESC, c.id \
     LIMIT $2 OFFSET $3";

/// `DELETE /pki/certs/:cert_id` - revoke an **enclave**, by enclave id.
///
/// Despite the path this revokes the enclave, exactly as
/// `POST /enclaves/:id/revoke` does, through the same function
/// ([`crate::rest::enclaves::revoke`]) and with the reason
/// [`CERT_ROUTE_REVOCATION_REASON`], since this route takes no body to carry
/// one. Until 2026-09-24 it was its own `UPDATE`: the status and nothing else,
/// so it left `revoke_reason` NULL, put no outstanding result on
/// `revocation_list`, sent nothing on the revocation streams and audited
/// `"dashboard"` with empty details. An enclave revoked here went on being
/// trusted by every Relying Party holding one of its results until it expired.
async fn revoke_cert(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Path(cert_id): Path<Uuid>,
) -> impl IntoResponse {
    // The same rule as the listing. Narrow, this reached nothing an
    // administrator could see.
    let identity = identity.as_ref().map(|e| &e.0);
    let scope = crate::rest::scope::listing_scope(identity, tenant_ctx.tenant_id, None);
    let actor = crate::middleware::auth::audit_actor(identity, tenant_ctx.tenant_id);

    let reason = CERT_ROUTE_REVOCATION_REASON;
    match crate::rest::enclaves::revoke(&state, cert_id, scope, reason, &actor).await {
        Ok(Some(_)) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "revoked": true,
                "cert_id": cert_id,
                // Always true since 2026-09-28: no revocation happens unaudited.
                "audited": true,
            })),
        )
            .into_response(),
        Ok(None) => error_response(
            StatusCode::NOT_FOUND,
            OccamErrorCode::EnclaveNotFound,
            "Certificate not found or already revoked",
        ),
        Err(RevokeError::AuditUnavailable) => crate::rest::audit_unavailable(),
        Err(RevokeError::Database(e)) => {
            tracing::error!(error = %e, "revoke_cert query failed");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Internal error",
            )
        }
    }
}

/// The reason `DELETE /pki/certs/:cert_id` revokes with.
///
/// The route has no body, and an operator deleting a node's certificate from
/// the PKI page is an administrative revocation.
pub const CERT_ROUTE_REVOCATION_REASON: RevocationReason = RevocationReason::AdminRevoked;

/// `POST /pki/certificates/:serial/revoke` - revoke one issued certificate.
///
/// # Why this exists when enclave revocation already did
///
/// Revoking an enclave is the big hammer: the node is no longer trusted and
/// nothing it holds should work again. It could not express the smaller and
/// much commoner case. Re-enrolment re-issues unconditionally, so a restarted
/// agent leaves its previous certificate alive and usable for the rest of its
/// TTL - four hours by default - and `revocation_list` is keyed on
/// `enclave_id`, which the superseded certificate and its replacement **both**
/// carry. The two were indistinguishable to every authorisation check, so
/// there was no way to cut the old one short without cutting the new one short
/// too.
///
/// `agent_certificates` makes a certificate nameable, and this makes it
/// revocable. The enclave stays enrolled; its current certificate keeps
/// working; the named one stops being admitted within
/// `crate::middleware::revocation`'s cache TTL, ten seconds.
///
/// # The trap, which cost this repository a working feature once already
///
/// `reason` is written with **`Display`**, never `Debug`. `{:?}` gives
/// `AdminRevoked`; the column is CHECK-constrained to `admin_revoked` and the
/// four others. `POST /enclaves/{id}/revoke` wrote the `Debug` form for months
/// and had therefore never once succeeded - and because the enclave version of
/// this write feeds a trigger, the violation surfaced on a table the failing
/// statement does not name, so the handler reported its own query as the
/// failure. There is no trigger on this table, but the CHECK is the same shape
/// and the mistake is the same one.
///
/// # What this deliberately does not do
///
/// * **No `revocation_list` row.** That table is the enclave revocation feed -
///   the dashboard panel and the SSE stream read it - and an entry there says
///   an enclave was revoked. Writing one here would put a false statement in
///   front of an operator.
/// * **No SSE event.** `RevocationEvent` names an enclave and a reason and
///   nothing else; a subscriber receiving one concludes the enclave is gone.
/// * **No `record_revocation` metric.** That series counts enclave revocations
///   by reason. Folding a second, much more frequent kind of event into it
///   would silently change what every existing alert on it means.
/// * **No `enclave.revoked` entry.** The audit entry is `cert.revoked`,
///   since the enclave is precisely what is *not* revoked here. Since
///   2026-09-28 it is stored before the row changes, and the certificate is
///   not revoked when audit-svc does not store it (503, `OCCAM_ERR_016`).
async fn revoke_agent_certificate(
    State(state): State<AppState>,
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: Option<axum::Extension<AuthIdentity>>,
    Path(serial_hex): Path<String>,
    Json(body): Json<super::enclaves::RevokeRequest>,
) -> impl IntoResponse {
    if let Some(refused) = body.refusal() {
        return refused;
    }
    let Some(serial) = super::serial_from_hex(&serial_hex) else {
        return error_response(
            StatusCode::BAD_REQUEST,
            OccamErrorCode::ValidationFailed,
            "The serial must be hexadecimal, at most 20 octets - the form \
             `openssl x509 -noout -serial` prints. Leading zero octets are not \
             part of the value and are ignored.",
        );
    };

    // SECURITY: an admin acts on any tenant's certificate; everyone else stays
    // inside their own. The same rule, and the same helper, as the enclave
    // revoke - where writing the narrow form left an administrator unable to
    // revoke anything at all, because an admin token carries the system tenant
    // and the system tenant owns nothing.
    let scope = crate::rest::scope::listing_scope(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
        None,
    );

    // Display, not Debug. See the doc comment.
    let reason = body.reason.to_string();
    let actor = crate::middleware::auth::audit_actor_id(
        identity.as_ref().map(|e| &e.0),
        tenant_ctx.tenant_id,
    );

    let result = match revocable_certificate(&state, &serial, scope).await {
        Ok(Some((enclave_id, tenant_id))) => {
            // `CertRevoked`, never `EnclaveRevoked`: the enclave is still
            // enrolled and will be issued a new certificate at its next
            // renewal. Recording the wrong one in a MAC-chained log produces a
            // signed statement that an enclave was revoked when it was not -
            // and the signature makes it harder to doubt, not easier.
            //
            // The reason and the actor also go in `revoke_reason` and
            // `revoked_by` on the row; they are repeated here because the
            // audit log is the record that survives a row being deleted.
            //
            // Stored BEFORE the row changes, and the row does not change
            // without it (2026-09-28: an audit entry is mandatory; until then
            // it was written after the UPDATE, fire-and-forget).
            if state
                .audit_client
                .require(AuditEntry {
                    tenant_id,
                    actor: crate::middleware::auth::audit_actor_type(identity.as_ref().map(|e| &e.0)),
                    actor_id: actor.clone(),
                    action: AuditAction::CertRevoked,
                    enclave_id: Some(enclave_id),
                    details_plaintext: format!(
                        "serial={} reason={reason}",
                        super::serial_to_hex(&serial)
                    )
                    .into_bytes(),
                })
                .await
                .is_err()
            {
                return crate::rest::audit_unavailable();
            }
            mark_certificate_revoked(&state, &serial, tenant_id, &reason, &actor).await
        }
        other => other,
    };

    match result {
        Ok(Some((enclave_id, tenant_id))) => {
            tracing::info!(
                serial = %super::serial_to_hex(&serial),
                %enclave_id,
                %tenant_id,
                %reason,
                %actor,
                "Certificate revoked - it stops being admitted within the \
                 revocation cache TTL; the enclave stays enrolled"
            );
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "revoked": true,
                    "serial": super::serial_to_hex(&serial),
                    "enclave_id": enclave_id,
                })),
            )
                .into_response()
        }
        // One answer for three conditions - no such certificate, another
        // tenant's, already revoked - because distinguishing them would let a
        // tenant probe for serials it does not own.
        Ok(None) => error_response(
            StatusCode::NOT_FOUND,
            OccamErrorCode::EnclaveNotFound,
            "Certificate not found, not yours, or already revoked",
        ),
        Err(e) => {
            tracing::error!(
                error = %e,
                serial = %super::serial_to_hex(&serial),
                "revoke_agent_certificate query failed"
            );
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::KmsUnavailable,
                "Internal error",
            )
        }
    }
}

/// The certificate `serial` names, if it is in `scope` and not revoked yet:
/// its enclave and its owner, which the `cert.revoked` entry is filed under.
///
/// Read before anything is written, because the entry is stored first
/// (2026-09-28). [`mark_certificate_revoked`] repeats `revoked_at IS NULL`, so
/// a concurrent revocation between the two answers 404 and leaves an entry
/// with no effect - the accepted side.
async fn revocable_certificate(
    state: &AppState,
    serial: &[u8],
    scope: Option<Uuid>,
) -> Result<Option<(Uuid, Uuid)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT enclave_id, tenant_id FROM agent_certificates \
         WHERE serial = $1 AND ($2::uuid IS NULL OR tenant_id = $2) \
           AND revoked_at IS NULL",
    )
    .bind(serial)
    .bind(scope)
    .fetch_optional(&state.db)
    .await
}

/// Revoke the certificate, once its entry is stored.
///
/// Four binds, $1..$4, in the order they appear. `revoked_at IS NULL` in the
/// predicate makes this idempotent in the safe direction: a second revoke of
/// the same certificate matches nothing and answers 404 rather than rewriting
/// the reason and the instant of the first one, which is the record a dispute
/// would turn on. `tenant_id = $4` is the owner the entry names.
async fn mark_certificate_revoked(
    state: &AppState,
    serial: &[u8],
    tenant_id: Uuid,
    reason: &str,
    actor: &str,
) -> Result<Option<(Uuid, Uuid)>, sqlx::Error> {
    sqlx::query_as(
        "UPDATE agent_certificates \
         SET revoked_at = NOW(), revoke_reason = $2, revoked_by = $3 \
         WHERE serial = $1 AND tenant_id = $4 AND revoked_at IS NULL \
         RETURNING enclave_id, tenant_id",
    )
    .bind(serial)
    .bind(reason)
    .bind(actor)
    .bind(tenant_id)
    .fetch_optional(&state.db)
    .await
}

/// `POST /pki/rotate` - rotate a tenant's CA (2026-10-06): a new key in OKMS
/// and a new CA certificate signed by the regional root, the previous CA
/// retired. Body `{"mode": "planned" | "compromise", "from_epoch": <n>}`
/// (`occam_shared::ca_rotation` says what each mode does). `from_epoch`
/// (2026-10-07) is the epoch of the CA the caller rotates from, as
/// `GET /pki/ca` names it: the relay below gives up after 30 s, so a 502
/// can hide a rotation that committed, and the same request sent again
/// must not rotate a second time. enrollment-svc compares it with the live
/// CA, and answers a mismatch 409 naming the epoch in force.
///
/// # Who may
///
/// An administrator, for the tenant it names with `?tenant_id=` (400
/// without: there is no fleet-wide CA); a tenant's own user or machine
/// client, for its own CA only (403 when `tenant_id` names another tenant).
/// The tenant already revokes its own enclaves and certificates one by one,
/// and a compromise of its CA is its incident to answer without waiting for
/// the operator. Both modes, for both; the `pki.rotation` entry names who.
///
/// # What happens where
///
/// api-gw decides the tenant and the caller and relays the request to
/// enrollment-svc (`occam_shared::ca_rotation::ROTATE_PATH`), which alone
/// holds the PKI: it reads the plan, stores the `pki.rotation` entry -
/// nothing happens without it, 503 `OCCAM_ERR_016` - then creates the key
/// and the CA and retires the previous one in one transaction. Its answer,
/// a `RotateResponse`, is relayed unchanged: 404 for a tenant with no CA
/// yet, 409 when the live CA is not at `from_epoch` or another rotation
/// committed first, 503 when OKMS or the store did not answer. Nothing is
/// changed by any refusal.
///
/// # History
///
/// Until 2026-09-13 this answered 202 having rotated nothing, with the
/// current key as `new_key_id` and a `pki.rotation` entry for an event that
/// had not happened; from then until 2026-10-06 it answered 501. Rotating a
/// key in place stays refused (audit H6: `POST /kms/keys/{name}/rotate`
/// answers 409): a rotation is a new key and a new CA, never new material
/// under a name certificates already pin.
async fn rotate_pki(
    tenant_ctx: axum::Extension<TenantCtx>,
    identity: axum::Extension<AuthIdentity>,
    Query(filter): Query<crate::rest::scope::TenantFilter>,
    body: Bytes,
) -> Response {
    let Ok(request) = serde_json::from_slice::<RotateRequest>(&body) else {
        return error_response(
            StatusCode::BAD_REQUEST,
            OccamErrorCode::ValidationFailed,
            r#"The body is {"mode": "planned" or "compromise", "from_epoch": the epoch of the CA you rotate from, as GET /api/v1/pki/ca names it}, and nothing else"#,
        );
    };
    let tenant_id = match rotation_tenant(&identity, tenant_ctx.tenant_id, filter.tenant_id) {
        Ok(tenant_id) => tenant_id,
        Err(refused) => return *refused,
    };
    let Some(actor_type) = ca_rotation::actor_type_header(&identity.audit_actor_type()) else {
        return error_response(
            StatusCode::FORBIDDEN,
            OccamErrorCode::InsufficientRole,
            "A CA is rotated by a person or a machine client, not by an agent",
        );
    };
    crate::rest::enrollment_proxy::relay_ca_rotation(
        tenant_id,
        actor_type,
        &identity.actor.audit_id(),
        &request,
    )
    .await
}

/// Whose CA a rotation is for: the tenant an administrator names, or the
/// caller's own. See [`rotate_pki`].
fn rotation_tenant(
    identity: &AuthIdentity,
    own_tenant: Uuid,
    requested: Option<Uuid>,
) -> Result<Uuid, Box<Response>> {
    if identity.is_admin {
        return requested.ok_or_else(|| {
            Box::new(error_response(
                StatusCode::BAD_REQUEST,
                OccamErrorCode::ValidationFailed,
                "An administrator names the tenant whose CA rotates, with ?tenant_id=",
            ))
        });
    }
    match requested {
        Some(other) if other != own_tenant => Err(Box::new(error_response(
            StatusCode::FORBIDDEN,
            OccamErrorCode::TenantMismatch,
            "A tenant rotates its own CA only",
        ))),
        _ => Ok(own_tenant),
    }
}

/// The roots [`ROOTS_PUBLISHED`] read, as `GET /pki/root` answers them:
/// `Ok(None)` when the region has no live root yet.
///
/// # Errors
///
/// A certificate that cannot be written as PEM.
fn published_roots(region: &str, rows: Vec<RootRow>) -> Result<Option<RootsResponse>, x509_cert::der::pem::Error> {
    let as_epoch = |(_, der, key_ref, subject, not_before, not_after, epoch, trusted_until): RootRow| RootEpoch {
        epoch: u32::try_from(epoch).unwrap_or_default(),
        key_ref,
        subject,
        not_before,
        not_after,
        trusted_until,
        sha256: root_rotation::fingerprint(&der),
        root_cert: occam_shared::crypto::base64url_encode(&der),
    };
    let mut rows = rows.into_iter();
    let Some(first) = rows.next().filter(|r| r.0) else {
        return Ok(None);
    };
    let mut bundle_pem = pem_certificate(&first.1)?;
    let mut previous = Vec::new();
    for row in rows {
        bundle_pem.push_str(&pem_certificate(&row.1)?);
        previous.push(as_epoch(row));
    }
    Ok(Some(RootsResponse {
        region: region.to_owned(),
        current: as_epoch(first),
        previous,
        bundle_pem,
    }))
}

/// `GET /pki/root` - the region's roots still trusted (S-ROOTROT,
/// 2026-11-12): the live one, and each a rotation retired that is not
/// retired yet. What an administrator reads before a rotation
/// (`from_epoch`) and before a retirement (`epoch`), and what a Relying
/// Party pinning the root fetches. Any authenticated caller: a root is
/// public.
async fn get_roots(State(state): State<AppState>) -> Response {
    let rows: Result<Vec<RootRow>, sqlx::Error> = sqlx::query_as(ROOTS_PUBLISHED)
        .bind(&state.region)
        .fetch_all(&state.db)
        .await;
    let rows = match rows {
        Ok(rows) => rows,
        Err(e) => {
            tracing::error!(error = %e, "get_roots: database lookup failed");
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                OccamErrorCode::KmsUnavailable,
                "Certificate store unavailable",
            );
        }
    };
    match published_roots(&state.region, rows) {
        Ok(Some(resp)) => (StatusCode::OK, Json(resp)).into_response(),
        Ok(None) => error_response(
            StatusCode::NOT_FOUND,
            OccamErrorCode::ResourceNotFound,
            "No regional root yet: it is created at the first enrolment",
        ),
        Err(e) => {
            tracing::error!(error = %e, "get_roots: a stored root could not be written as PEM");
            error_response(StatusCode::INTERNAL_SERVER_ERROR, OccamErrorCode::KmsUnavailable, "Internal error")
        }
    }
}

/// The refusal of a root operation to anyone but an administrator.
fn root_admin_only(identity: &AuthIdentity) -> Option<Response> {
    (!identity.is_admin).then(|| {
        error_response(
            StatusCode::FORBIDDEN,
            OccamErrorCode::InsufficientRole,
            "The regional root is every tenant's anchor: an administrator rotates or retires it",
        )
    })
}

/// `POST /pki/root/rotate` - rotate the regional root (S-ROOTROT,
/// 2026-11-12), administrator only. Body
/// `{"mode": "planned" | "compromise", "from_epoch": <n>}`, `from_epoch`
/// the live root's epoch as `GET /pki/root` names it.
///
/// api-gw relays it to enrollment-svc (`root_rotation::ROTATE_PATH`), which
/// stores the `pki.root_rotation` entry first - nothing happens without it,
/// 503 `OCCAM_ERR_016` - then creates the next epoch's root key and root,
/// re-issues every live tenant CA under it at its epoch with its key and
/// subject, and retires the old ones in one transaction: the old root stays
/// trusted (`GET /pki/root`, `GET /pki/ca`'s bundle, the ingress's `ca.crt`
/// once rewritten) until `POST /pki/root/retire`. A compromise also revokes
/// every certificate of the region. 404 for a region with no root yet, 409
/// when the live root is not at `from_epoch` or another rotation committed
/// first, 503 when OKMS or the store did not answer; nothing is changed by
/// any refusal.
async fn rotate_root(identity: axum::Extension<AuthIdentity>, body: Bytes) -> Response {
    if let Some(refused) = root_admin_only(&identity) {
        return refused;
    }
    let Ok(request) = serde_json::from_slice::<root_rotation::RotateRequest>(&body) else {
        return error_response(
            StatusCode::BAD_REQUEST,
            OccamErrorCode::ValidationFailed,
            r#"The body is {"mode": "planned" or "compromise", "from_epoch": the epoch of the live root, as GET /api/v1/pki/root names it}, and nothing else"#,
        );
    };
    crate::rest::enrollment_proxy::relay_root_rotation(root_rotation::ROTATE_PATH, &identity.actor.audit_id(), &request)
        .await
}

/// `POST /pki/root/retire` - end the trust of a root a rotation retired
/// (S-ROOTROT, 2026-11-12), administrator only. Body `{"epoch": <n>}`.
///
/// enrollment-svc stores the `pki.root_retired` entry first, then, under the
/// root rows' lock, ends the trust of the root and of every tenant CA it
/// signed - refused (409) while it is the live root, while it is no longer
/// trusted, and while an unrevoked, unexpired agent certificate still chains
/// to it. The ingress drops it at the next `deployment/control-plane/06-deploy.sh --agent-ca`.
async fn retire_root(identity: axum::Extension<AuthIdentity>, body: Bytes) -> Response {
    if let Some(refused) = root_admin_only(&identity) {
        return refused;
    }
    let Ok(request) = serde_json::from_slice::<root_rotation::RetireRequest>(&body) else {
        return error_response(
            StatusCode::BAD_REQUEST,
            OccamErrorCode::ValidationFailed,
            r#"The body is {"epoch": the epoch of the retired root, as GET /api/v1/pki/root names it}, and nothing else"#,
        );
    };
    crate::rest::enrollment_proxy::relay_root_rotation(root_rotation::RETIRE_PATH, &identity.actor.audit_id(), &request)
        .await
}

// ═══════════════════════════════════════════════════════════════════════════
// Internal row types
// ═══════════════════════════════════════════════════════════════════════════

/// Simple row carrying only an `id`.
#[derive(sqlx::FromRow)]
struct IdRow {
    id: Uuid,
}

/// One `agent_certificates` row, as the listing reads it ([`CERT_LIST`]).
#[derive(sqlx::FromRow)]
struct CertRow {
    id: Uuid,
    /// As DER carries it: big-endian, leading zeros stripped.
    serial: Vec<u8>,
    enclave_id: Uuid,
    tenant_id: Uuid,
    subject_dn: String,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
    issued_at: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
    revoke_reason: Option<String>,
    /// The CA row recorded as its issuer; `None` before 2026-10-06.
    issuer_ca_id: Option<Uuid>,
    /// That CA's subject, when the row is found.
    issuer_subject: Option<String>,
    /// That CA's epoch, when the row is found.
    issuer_epoch: Option<i32>,
}

// ═══════════════════════════════════════════════════════════════════════════
// Helpers
// ═══════════════════════════════════════════════════════════════════════════

#[cfg(test)]
mod tests {
    use super::*;

    /// The body-less route revokes as an administrator, with a reason.
    ///
    /// It wrote no reason at all until 2026-09-24, so `enclaves.revoke_reason`
    /// was NULL and the trigger's `COALESCE` supplied `admin_revoked` to
    /// `revocation_list` behind its back. The value is now said, and it must
    /// be one `revocation_list.reason`'s CHECK accepts.
    #[test]
    fn the_certificate_route_revokes_as_an_administrator() {
        assert_eq!(CERT_ROUTE_REVOCATION_REASON, RevocationReason::AdminRevoked);
        assert_eq!(CERT_ROUTE_REVOCATION_REASON.to_string(), "admin_revoked");
    }

    /// The listing reads one page, in an order two rows issued at the same
    /// instant cannot change between two pages (a row would be read twice
    /// and another never). To watch it fail: drop `OFFSET $3` or `, c.id`.
    #[test]
    fn the_certificate_listing_reads_one_page_in_a_stable_order() {
        assert!(CERT_LIST.ends_with("ORDER BY c.issued_at DESC, c.id LIMIT $2 OFFSET $3"), "{CERT_LIST}");
        const { assert!(CERT_LIST_LIMIT <= CERT_LIST_MAX) };
    }

    fn at(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(secs, 0).expect("a representable instant")
    }

    fn row(serial: Vec<u8>, revoked: bool) -> CertRow {
        CertRow {
            id: Uuid::from_u128(1),
            serial,
            enclave_id: Uuid::from_u128(0xE),
            tenant_id: Uuid::from_u128(0x7),
            subject_dn: "CN=0000000e,O=00000007".to_owned(),
            not_before: at(1_000),
            not_after: at(2_000),
            issued_at: at(1_000),
            revoked_at: revoked.then(|| at(1_500)),
            revoke_reason: revoked.then(|| RevocationReason::Superseded.to_string()),
            issuer_ca_id: None,
            issuer_subject: None,
            issuer_epoch: None,
        }
    }

    /// The serial the listing shows is one the revoke route accepts, and names
    /// the same octets - including one whose high bit is set, which DER pads
    /// with a zero octet the table does not store.
    ///
    /// The listing's `serial_number` was the enclave id until 2026-09-28, and
    /// the revoke route answered 400 to every value it showed.
    #[test]
    fn the_listed_serial_is_the_one_the_revoke_route_takes() {
        for serial in [
            vec![0x7F, 0x11, 0x22, 0x33],
            vec![0x80, 0x01],
            (1..=20).collect::<Vec<u8>>(),
        ] {
            let listed = CertificateResponse::from_row(row(serial.clone(), false), at(1_200));
            let parsed = crate::rest::serial_from_hex(&listed.serial_number)
                .expect("the revoke route parses the listed serial");
            assert_eq!(parsed, serial, "{} names another certificate", listed.serial_number);
        }
    }

    /// `id` is the certificate's row and `enclave_id` the enclave, which is
    /// what the enclave revocation routes take.
    #[test]
    fn a_listed_certificate_names_its_enclave_apart_from_its_own_id() {
        let listed = CertificateResponse::from_row(row(vec![0x7F], false), at(1_200));
        assert_eq!(listed.id, Uuid::from_u128(1));
        assert_eq!(listed.enclave_id, Uuid::from_u128(0xE));
        assert_eq!(listed.tenant_id, Uuid::from_u128(0x7));
        let body = serde_json::to_value(listed).expect("serialises");
        let mut keys: Vec<&str> = body
            .as_object()
            .expect("an object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "ca_epoch",
                "enclave_id",
                "fingerprint",
                "id",
                "issued_at",
                "issuer",
                "not_after",
                "not_before",
                "revoke_reason",
                "revoked_at",
                "serial_number",
                "status",
                "subject",
                "tenant_id",
                "type",
            ]
        );
    }

    /// A superseded certificate is listed, as revoked, with its reason - the
    /// object a listing over `enclaves` could not show.
    #[test]
    fn a_superseded_certificate_is_listed_as_revoked() {
        let listed = CertificateResponse::from_row(row(vec![0x7F], true), at(1_200));
        assert_eq!(listed.status, "revoked");
        assert_eq!(listed.revoke_reason.as_deref(), Some("superseded"));
        assert_eq!(listed.revoked_at, Some(at(1_500)));
    }

    /// A listed certificate names the CA that issued it (2026-10-06): the
    /// recorded one, epoch 1's for a row recorded before `issuer_ca_id`
    /// existed - the rule the admission applies - and `unknown` when the
    /// recorded CA cannot be found.
    #[test]
    fn a_listed_certificate_names_the_ca_that_issued_it() {
        let tenant = Uuid::from_u128(0x7);
        let legacy = CertificateResponse::from_row(row(vec![0x7F], false), at(1_200));
        assert_eq!(legacy.issuer, ca_rotation::tenant_ca_subject_dn(tenant, 1));
        assert_eq!(legacy.ca_epoch, Some(1));

        let second = ca_rotation::tenant_ca_subject_dn(tenant, 2);
        let mut recorded = row(vec![0x7E], false);
        recorded.issuer_ca_id = Some(Uuid::from_u128(0xCA));
        recorded.issuer_subject = Some(second.clone());
        recorded.issuer_epoch = Some(2);
        let recorded = CertificateResponse::from_row(recorded, at(1_200));
        assert_eq!((recorded.issuer, recorded.ca_epoch), (second, Some(2)));

        let mut lost = row(vec![0x7D], false);
        lost.issuer_ca_id = Some(Uuid::from_u128(0xCA));
        let lost = CertificateResponse::from_row(lost, at(1_200));
        assert_eq!((lost.issuer.as_str(), lost.ca_epoch), ("unknown", None));
    }

    fn person(is_admin: bool, tenant: Uuid) -> AuthIdentity {
        AuthIdentity {
            tenant_id: tenant,
            actor: crate::middleware::auth::ActorKind::Human {
                subject: "ops-1".to_owned(),
                client: false,
            },
            is_admin,
        }
    }

    /// Who may rotate whose CA (2026-10-06): an administrator, the tenant it
    /// names and never no tenant; anyone else, its own tenant only.
    #[test]
    fn who_may_rotate_a_tenant_ca() {
        let (own, other) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let admin = person(true, own);
        let tenant = person(false, own);

        assert_eq!(rotation_tenant(&admin, own, Some(other)).ok(), Some(other));
        assert_eq!(
            rotation_tenant(&admin, own, None).map_err(|r| r.status()).err(),
            Some(StatusCode::BAD_REQUEST),
            "an administrator rotated a CA without naming whose"
        );
        assert_eq!(rotation_tenant(&tenant, own, None).ok(), Some(own));
        assert_eq!(rotation_tenant(&tenant, own, Some(own)).ok(), Some(own));
        assert_eq!(
            rotation_tenant(&tenant, own, Some(other)).map_err(|r| r.status()).err(),
            Some(StatusCode::FORBIDDEN),
            "a tenant rotated another tenant's CA"
        );
    }

    /// A rotation refused by api-gw is refused before anything is relayed:
    /// a body that is not one mode and one epoch - a mode alone among them
    /// since 2026-10-07 - an administrator naming no tenant, a tenant
    /// naming another, and an agent identity.
    #[tokio::test]
    async fn a_refused_rotation_is_answered_by_api_gw_and_relays_nothing() {
        let own = Uuid::from_u128(1);
        let ask = |identity: AuthIdentity, tenant_id: Option<Uuid>, body: &'static str| {
            rotate_pki(
                axum::Extension(TenantCtx { tenant_id: own }),
                axum::Extension(identity),
                Query(crate::rest::scope::TenantFilter { tenant_id }),
                Bytes::from_static(body.as_bytes()),
            )
        };
        let planned = r#"{"mode":"planned","from_epoch":1}"#;
        for body in [
            "",
            "{}",
            r#"{"mode":"planned"}"#,
            r#"{"mode":"later","from_epoch":1}"#,
            r#"{"mode":"planned","from_epoch":1,"force":true}"#,
        ] {
            let refused = ask(person(false, own), None, body).await;
            assert_eq!(refused.status(), StatusCode::BAD_REQUEST, "{body:?} was relayed");
        }
        assert_eq!(ask(person(true, own), None, planned).await.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            ask(person(false, own), Some(Uuid::from_u128(2)), planned).await.status(),
            StatusCode::FORBIDDEN
        );
        let agent = AuthIdentity {
            tenant_id: own,
            actor: crate::middleware::auth::ActorKind::Agent {
                enclave_id: Uuid::from_u128(3),
            },
            is_admin: false,
        };
        assert_eq!(ask(agent, None, planned).await.status(), StatusCode::FORBIDDEN);
    }

    /// `GET /pki/ca`'s answer from its rows: the live CA first, then each
    /// CA a planned rotation retired that is still trusted, and a bundle in
    /// that order ending with the root. No live row: no CA to publish.
    #[test]
    fn the_published_cas_are_the_live_one_then_the_retired_ones_still_trusted() {
        let tenant = Uuid::from_u128(0x7);
        let ca = |live: bool, der: u8, epoch: i32, until: Option<i64>| -> CaRow {
            (
                live,
                vec![0x30, 0x01, der],
                format!("key-{epoch}"),
                ca_rotation::tenant_ca_subject_dn(tenant, u32::try_from(epoch).unwrap()),
                at(1_000),
                at(9_000),
                epoch,
                until.map(at),
            )
        };
        let published = published_cas(
            vec![ca(true, 0xB2, 2, None), ca(false, 0xB1, 1, Some(5_000))],
            &[vec![0x30_u8, 0x01, 0xA0]],
        )
        .expect("PEM")
        .expect("a live CA");
        assert_eq!((published.epoch, published.key_id.as_str()), (2, "key-2"));
        assert_eq!(published.subject, ca_rotation::tenant_ca_subject_dn(tenant, 2));
        assert_eq!(published.ca_cert, occam_shared::crypto::base64url_encode(&[0x30, 0x01, 0xB2]));
        assert_eq!(published.previous.len(), 1);
        assert_eq!(published.previous[0].epoch, 1);
        assert_eq!(published.previous[0].trusted_until, Some(at(5_000)));
        let order: Vec<String> = [[0x30_u8, 0x01, 0xB2], [0x30, 0x01, 0xB1], [0x30, 0x01, 0xA0]]
            .iter()
            .map(|der| pem_certificate(der).expect("PEM"))
            .collect();
        assert_eq!(published.bundle_pem, order.concat(), "live, then retired, then the root");

        assert!(published_cas(vec![], &[]).expect("PEM").is_none());
        assert!(
            published_cas(vec![ca(false, 0xB1, 1, Some(5_000))], &[])
                .expect("PEM")
                .is_none(),
            "a retired CA published as the live one"
        );
    }

    /// The query publishes the live CA and the CAs a planned rotation
    /// retired while they are trusted, and nothing else.
    #[test]
    fn the_ca_query_publishes_only_the_live_ca_and_the_trusted_retired_ones() {
        let sql = CA_PUBLISHED.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            sql.contains(
                "WHERE region = $1 AND tenant_id = $2 AND kind = 'tenant_ca' \
                 AND (superseded_at IS NULL OR (superseded_reason IN ($3, $4) AND trusted_until > NOW()))"
            ),
            "{sql}"
        );
        assert!(sql.ends_with("ORDER BY superseded_at IS NULL DESC, epoch DESC, created_at DESC"), "{sql}");
        assert_eq!(RotationMode::Planned.superseded_reason(), "ca_rotation");
        assert_eq!(root_rotation::RootRotationMode::Planned.superseded_reason(), "root_rotation");
    }

    /// S-ROOTROT: the bundle of `GET /pki/ca` ends with every root still
    /// trusted, the live one first - a leaf issued under the old root and
    /// one under the new both find their anchor in it.
    ///
    /// To watch it fail: push only the first root in `published_cas`.
    #[test]
    fn s_rootrot_the_ca_bundle_ends_with_every_trusted_root() {
        let tenant = Uuid::from_u128(0x7);
        let live = (
            true,
            vec![0x30_u8, 0x01, 0xB2],
            "key-1".to_owned(),
            ca_rotation::tenant_ca_subject_dn(tenant, 1),
            at(1_000),
            at(9_000),
            1,
            None,
        );
        let roots = [vec![0x30_u8, 0x01, 0xA2], vec![0x30_u8, 0x01, 0xA1]];
        let published = published_cas(vec![live], &roots).expect("PEM").expect("a live CA");
        let order: Vec<String> = [[0x30_u8, 0x01, 0xB2], [0x30, 0x01, 0xA2], [0x30, 0x01, 0xA1]]
            .iter()
            .map(|der| pem_certificate(der).expect("PEM"))
            .collect();
        assert_eq!(published.bundle_pem, order.concat(), "the CA, then each trusted root");
    }

    /// S-ROOTROT: `GET /pki/root` publishes the live root first and every
    /// retired root whose horizon has not passed, by the predicate the
    /// ingress's `ca.crt` uses; no live root, no answer.
    ///
    /// To watch it fail: drop `trusted_until > NOW()` from the query.
    #[test]
    fn s_rootrot_the_roots_published_are_the_live_one_then_the_trusted_retired_ones() {
        let sql = ROOTS_PUBLISHED.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            sql.contains("WHERE region = $1 AND kind = 'root' AND (superseded_at IS NULL OR trusted_until > NOW())"),
            "{sql}"
        );
        assert!(sql.ends_with("ORDER BY superseded_at IS NULL DESC, created_at DESC"), "{sql}");
        let deploy = include_str!("../../../../deployment/control-plane/06-deploy.sh");
        assert!(
            deploy.contains("WHERE kind='root' AND (superseded_at IS NULL OR trusted_until > NOW())"),
            "the ingress's ca.crt is not read by the same predicate"
        );
        let root = |live: bool, der: u8, epoch: i32| -> RootRow {
            (
                live,
                vec![0x30, 0x01, der],
                format!("REGION_x_E{epoch}_ROOT_PKI"),
                root_rotation::root_subject_dn("eu-west-gra", u32::try_from(epoch).unwrap()),
                at(1_000),
                at(9_000),
                epoch,
                (!live).then(|| at(5_000)),
            )
        };
        let published = published_roots("eu-west-gra", vec![root(true, 0xA2, 2), root(false, 0xA1, 1)])
            .expect("PEM")
            .expect("a live root");
        assert_eq!(published.current.epoch, 2);
        assert_eq!(published.previous.len(), 1);
        assert_eq!(published.previous[0].trusted_until, Some(at(5_000)));
        assert_eq!(published.current.sha256, root_rotation::fingerprint(&[0x30, 0x01, 0xA2]));
        assert!(published_roots("eu-west-gra", vec![root(false, 0xA1, 1)]).expect("PEM").is_none());
        assert!(published_roots("eu-west-gra", vec![]).expect("PEM").is_none());
    }

    #[test]
    fn revoked_outranks_expired_which_outranks_active() {
        assert_eq!(certificate_status(Some(at(1)), at(10), at(20)), "revoked");
        assert_eq!(certificate_status(None, at(10), at(20)), "expired");
        assert_eq!(certificate_status(None, at(10), at(5)), "active");
    }
}
