//! REST route declarations for `/api/v1/`.
//!
//! Every sub-module registers its own routes; this module composes them
//! into the top-level API router.

pub mod agent;
// A tenant's API access from the dashboard (lot API-ACCESS, 2026-11-29):
// served by the pods only.
pub mod api_clients;
pub mod attest;
pub mod attestations;
pub mod audit;
pub mod auth;
pub mod cleanup;
// S-DBAD (2026-12-11): the unbound rows of api-gw's sealed columns rewritten.
pub mod collateral_endpoints;
pub mod dashboard;
pub mod dp_bundle;
pub mod demo_feed;
pub mod demo_page;
pub mod enclave_measurement;
pub mod enclave_roles;
pub mod enclaves;
pub mod enrolment_credentials;
pub mod enrollment_proxy;
pub mod firmware;
pub mod firmware_usage;
pub mod hardening;
pub mod heartbeat;
// What an image's policy was declared to be (ROLE-KIND, 2026-11-02): the
// enclave role's second fact beside the join secret.
pub mod image_kind;
// A Kubernetes pod's secret volume recorded before a node's agent claims it
// (K8S-7, 2026-10-18): an agent route, audited first.
pub mod k8s_pod_secrets;
pub mod key_custody;
pub mod key_mode;
pub mod kms;
pub mod mrenclaves;
pub mod whitelist_signature;
pub mod policy_signature;
pub mod policy_set_agent;
pub mod pki;
pub mod policies;
pub mod quota;
pub mod revocations;
pub mod scope;
pub mod secrets;
pub mod stale_revocation;
// A tenant's requirement of secret_wrap v2 (2026-10-24, lot PQ-2, Q-PQ-4).
pub mod secret_wrap_policy;
// The certificate watch, for the dashboard (2026-12-21, O-TLSEXPIRE).
pub mod ops_certificates;
pub mod tenant_purge;
pub mod tcb_baseline_next;
pub mod tcb_bulletins;
pub mod tcb_captures;
pub mod tcb_posture;
pub mod tcb_watch;
pub mod tcb_watch_mail;
pub mod tenants;
pub mod transparency_page;
pub mod well_known;

use axum::Router;

/// The spelling of a TEE type on the wire.
///
/// The database stores `SEV_SNP`, `NVIDIA_B300_CC` and friends - the schema
/// CHECK-constrains the column to the underscore form - and every client is
/// keyed on the hyphen form.
///
/// This lived as three identical private copies, in `attestations.rs`,
/// `enclaves.rs` and `policies.rs`. `dashboard.rs` was the fourth place that
/// needed one and had none, so the TEE distribution chart and every badge on
/// the home page received `SEV_SNP`: `TEE_COLORS['SEV_SNP']` is `undefined`,
/// so every slice of the pie rendered the same default colour, and
/// `TeeTypeBadge` fell through to a variant that does not exist and rendered
/// with no colour classes at all. Only `SGX` (removed since, on 2026-10-02) and
/// `TDX` looked right, because those two spellings happen to coincide.
///
/// One function, because the alternative was demonstrated: copying it three
/// times is what let the fourth site forget.
#[must_use]
pub fn wire_tee_type(s: &str) -> String {
    s.replace('_', "-")
}

/// The inverse of [`wire_tee_type`]: a TEE type as a client sends it back.
///
/// A policy read through this API names its TEE types in the hyphen form
/// (`SEV-SNP`), and the write path parsed only the stored underscore form, so
/// a body read with `GET` and sent back with `PUT` was refused 400 (F-POLRT,
/// found by the review of the API document on 2026-10-10). Both spellings are
/// accepted on the way in since 2026-10-11, and stored in the underscore form
/// as before. In api-gw, not in `occam_shared::policy_rules::parse_tee_type`,
/// which the agent builds from: a change there moves the agent's measurement.
#[must_use]
pub fn stored_tee_type(s: &str) -> String {
    s.trim().replace('-', "_")
}

use crate::AppState;

/// Build the authenticated `/api/v1` router.
///
/// Each handler receives [`AppState`] via `State` and the [`TenantCtx`]
/// via request extensions (set by the tenant context middleware).
/// The tenant API's error body, and the only shape it returns.
///
/// This lived in seven modules, byte-identical in each, which is how sixteen
/// other places came to answer with a bare `{"error": "..."}` instead: there
/// was no single thing to reach for. A client could not branch on
/// `error_code`, and a failure from one of those routes left it nothing to
/// quote in a support request, because only this shape carries a
/// `request_id`.
///
/// SECURITY: the message is generic by design. It never contains a
/// measurement, a policy rule, a KMS reference or an upstream error string -
/// a verifier that explains why a quote failed is an oracle for building one
/// that passes, and the same reasoning covers why a tenant does not get to
/// read our KMS client's error text.
pub fn error_response(
    status: axum::http::StatusCode,
    code: occam_shared::OccamErrorCode,
    message: &str,
) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    (
        status,
        axum::Json(occam_shared::ErrorResponse {
            error_code: code,
            message: message.to_string(),
            request_id: uuid::Uuid::new_v4(),
        }),
    )
        .into_response()
}

/// The answer when an action's audit entry could not be stored: 503,
/// `OCCAM_ERR_016`, and the action was not performed.
///
/// Every handler writes its entry with `AuditClient::require` **before** the
/// action and returns this on `Err` (the user's decision of 2026-09-28: an
/// audit entry is mandatory). Retrying is safe: nothing happened.
pub fn audit_unavailable() -> axum::response::Response {
    error_response(
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        occam_shared::OccamErrorCode::AuditUnavailable,
        occam_shared::audit_client::AUDIT_UNAVAILABLE_MESSAGE,
    )
}

/// The answer when a listing could not be read: 503, `OCCAM_ERR_012`, and
/// never an empty list.
///
/// Until 2026-10-11 five listings - the tenants, the approved measurements,
/// the revocations, the KMS keys and the dashboard's counts - answered a failed
/// read with 200 and nothing in it (`unwrap_or_default`), which a client cannot
/// tell from having nothing: a tenant with no revocation, a fleet with no
/// enclave (F-EMPTYLIST, found by the review of 2026-10-10). The error is
/// logged here with what was being read; the client is told only that.
pub fn read_unavailable(what: &str, error: &dyn std::fmt::Display) -> axum::response::Response {
    tracing::error!(error = %error, "reading the {what} failed");
    error_response(
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        occam_shared::OccamErrorCode::KmsUnavailable,
        &format!("Could not read the {what}"),
    )
}

/// The longest serial RFC 5280 allows a conforming CA to issue.
const MAX_SERIAL_OCTETS: usize = 20;

/// A certificate serial, from the hexadecimal an operator or a Relying Party
/// types, to the bytes `agent_certificates.serial` holds.
///
/// # Why this is one function and not two parsings
///
/// A serial reaches this API in exactly two places - the admin revoke path and
/// the public lookup - and both must agree with what enrollment-svc stored,
/// which is the INTEGER's DER content octets: big-endian, positive, **leading
/// zero octets stripped**. `openssl x509 -noout -serial` and nginx's
/// `$ssl_client_serial` print that same form, so a caller who copies either
/// gets a match.
///
/// The stripping is the part that has to be here rather than at each call
/// site. One certificate in 128 has a leading zero octet in the twenty bytes
/// drawn for it, and DER drops it; a caller who pads the value back to twenty
/// bytes - which is a perfectly reasonable thing to do - would otherwise miss
/// its own certificate and be told `not_listed` about a revocation that
/// exists. Stripping here makes the padded and unpadded spellings the same
/// question.
///
/// Accepted: upper or lower case, optional `0x`, optional `:` separators (the
/// form `openssl x509 -text` prints), surrounding whitespace. Refused: an odd
/// number of hex digits, a non-hex character, an empty or all-zero value, and
/// anything longer than [`MAX_SERIAL_OCTETS`] - a serial no CA here could have
/// issued is not a serial to go looking for.
pub fn serial_from_hex(input: &str) -> Option<Vec<u8>> {
    let cleaned: String = input
        .trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X")
        .chars()
        .filter(|c| *c != ':')
        .collect();
    if cleaned.is_empty() || !cleaned.len().is_multiple_of(2) {
        return None;
    }
    let bytes = hex::decode(&cleaned).ok()?;

    // Leading zero octets are not part of the value. `position` rather than
    // `trim_start_matches`-style slicing so an all-zero input is `None` - zero
    // is not a legal serial and no row can carry it.
    let first = bytes.iter().position(|b| *b != 0)?;
    let value = bytes.get(first..)?.to_vec();
    if value.len() > MAX_SERIAL_OCTETS {
        return None;
    }
    Some(value)
}

/// The canonical printing of a serial: uppercase hex, no separators, no
/// padding. The inverse of [`serial_from_hex`] on anything that round-trips.
pub fn serial_to_hex(serial: &[u8]) -> String {
    hex::encode_upper(serial)
}

pub fn api_routes() -> Router<AppState> {
    Router::new()
        .merge(auth::routes())
        .merge(dashboard::routes())
        .merge(enclaves::routes())
        .merge(kms::routes())
        .merge(policies::routes())
        .merge(attestations::routes())
        .merge(audit::routes())
        .merge(pki::routes())
        .merge(revocations::routes())
        .merge(secrets::routes())
        .merge(tenants::routes())
        .merge(tenant_purge::routes())
        .merge(api_clients::routes())
        .merge(hardening::routes())
        .merge(collateral_endpoints::routes())
        .merge(mrenclaves::routes())
        .merge(whitelist_signature::routes())
        .merge(policy_signature::routes())
        .merge(enrolment_credentials::routes())
        .merge(firmware::routes())
        .merge(stale_revocation::routes())
        .merge(secret_wrap_policy::routes())
        .merge(cleanup::routes())
        .merge(dp_bundle::routes())
        .merge(key_mode::routes())
        .merge(image_kind::routes())
        .merge(tcb_posture::routes())
        .merge(tcb_watch::routes())
        .merge(tcb_watch_mail::routes())
        .merge(tcb_bulletins::routes())
        .merge(tcb_captures::routes())
        .merge(tcb_baseline_next::routes())
        .merge(ops_certificates::routes())
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use occam_shared::audit_client::AuditClient;
    use occam_shared::kms_client::MockKmsClient;
    use occam_shared::types::KeyRef;
    use std::sync::Arc;
    use tower::ServiceExt as _;

    /// Build the tenant router **mounted the way `main.rs` mounts it**.
    ///
    /// The `.nest("/api/v1", …)` is the point of this helper, not an
    /// incidental detail: `api_routes()` declares relative paths, so a test
    /// that queried it directly would ask `/api/v1/tenants` of a router
    /// serving `/tenants` and report every path missing. The first version of
    /// this file did exactly that - the same absolute-versus-relative
    /// confusion as the bug it was written to catch, made an hour later in
    /// the test meant to catch it.
    ///
    /// `connect_lazy` never opens a socket, so this needs no database: the
    /// tests below stop at routing and never reach a handler.
    fn router() -> axum::Router {
        axum::Router::new()
            .nest("/api/v1", api_routes())
            .with_state(test_state())
    }

    /// The agent group, mounted at the root as `main.rs` mounts it.
    ///
    /// These paths are reached with a client certificate and not a JWT, which
    /// is why they are a separate router here as well: mounting them under
    /// `/api/v1` in a test would assert the opposite of what the ingress does.
    fn agent_router() -> axum::Router {
        secrets::agent_routes().merge(k8s_pod_secrets::agent_routes()).with_state(test_state())
    }

    /// The public router, mounted at the root as `main.rs` mounts it.
    ///
    /// `.well-known` and the EAT profile are deliberately outside `/api/v1`:
    /// a Relying Party discovers the service before it holds any credential.
    fn public_router() -> axum::Router {
        well_known::routes().with_state(test_state())
    }

    /// A state nothing in these tests actually reaches. Public to the
    /// crate's tests for the demo feed's (DEMO-5), which build their router
    /// on it.
    pub fn test_state() -> crate::AppState {
        crate::AppState {
            db: sqlx::postgres::PgPoolOptions::new()
                .connect_lazy("postgres://unused/unused")
                .expect("a lazy pool does not connect"),
            kms: Arc::new(MockKmsClient::new()),
            tenant_regions: Arc::new(occam_shared::tenant_region::TenantRegions::new(
                sqlx::postgres::PgPoolOptions::new()
                    .connect_lazy("postgres://unused/unused")
                    .expect("a lazy pool does not connect"),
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
            audit_client: AuditClient::accept_all(),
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

    /// Does a path exist on the tenant router, whatever its verbs are?
    ///
    /// Asked with `PATCH`, which no oCCAM route declares. axum answers **405**
    /// when the path matched and the method did not, and **404** when nothing
    /// matched at all - so this separates "the route is registered" from "the
    /// route is not there" without touching a handler, a database or a KMS.
    async fn path_exists(path: &str) -> bool {
        let response = router()
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri(path)
                    .body(Body::empty())
                    .expect("request builds"),
            )
            .await
            .expect("the router answers");
        response.status() != StatusCode::NOT_FOUND
    }

    /// Every path the API reference documents under `/api/v1`.
    ///
    /// This list was first written with 27 entries and was wrong: the eight
    /// paths it omitted were the ones whose `.route(` call is wrapped over
    /// several lines, so the `grep` used to build it never saw them. Checking
    /// the count against the router is therefore part of the test - a list
    /// that only contains what was easy to find protects nothing.
    ///
    /// Kept in this shape on purpose: it is the same list as
    /// `product-documentation/attestation-service/reference/api-reference.md`,
    /// and a route renamed on one side without the other now fails a test
    /// rather than being discovered by a customer.
    const DOCUMENTED_PATHS: &[&str] = &[
        "/api/v1/tenants",
        "/api/v1/tenants/00000000-0000-0000-0000-000000000000",
        "/api/v1/tenants/00000000-0000-0000-0000-000000000000/provision-keys",
        "/api/v1/tenants/00000000-0000-0000-0000-000000000000/hardening",
        "/api/v1/enclaves",
        "/api/v1/enclaves/00000000-0000-0000-0000-000000000000",
        "/api/v1/enclaves/00000000-0000-0000-0000-000000000000/history",
        // 2026-11-28 (ENCLAVE-PAGE): its whitelist row and its firmware.
        "/api/v1/enclaves/00000000-0000-0000-0000-000000000000/measurement",
        "/api/v1/enclaves/00000000-0000-0000-0000-000000000000/re-attest",
        "/api/v1/enclaves/00000000-0000-0000-0000-000000000000/revoke",
        "/api/v1/enclaves/00000000-0000-0000-0000-000000000000/reinstate",
        "/api/v1/enclaves/00000000-0000-0000-0000-000000000000/policy",
        "/api/v1/enclaves/mrenclaves",
        "/api/v1/enclaves/mrenclaves/compute",
        "/api/v1/enclaves/mrenclaves/7a1c000000000000000000000000000000000000000000000000000000000000",
        "/api/v1/whitelist/signature",
        "/api/v1/whitelist/signature/required",
        "/api/v1/whitelist/key",
        "/api/v1/policies/signature",
        "/api/v1/policies",
        "/api/v1/policies/00000000-0000-0000-0000-000000000000",
        "/api/v1/policies/00000000-0000-0000-0000-000000000000/validate",
        // 2026-10-05: a policy anything references cannot be deleted; it is
        // retired.
        "/api/v1/policies/00000000-0000-0000-0000-000000000000/retire",
        "/api/v1/attestations",
        "/api/v1/attestations/00000000-0000-0000-0000-000000000000",
        "/api/v1/attestations/00000000-0000-0000-0000-000000000000/jwt",
        "/api/v1/secrets",
        "/api/v1/secrets/my-secret",
        "/api/v1/secrets/my-secret/release",
        "/api/v1/audit",
        "/api/v1/audit/verify",
        "/api/v1/audit/export",
        "/api/v1/audit/export.csv",
        "/api/v1/audit/export/00000000-0000-0000-0000-000000000000",
        "/api/v1/pki/ca",
        "/api/v1/pki/certs",
        "/api/v1/pki/certs/00000000-0000-0000-0000-000000000000",
        "/api/v1/pki/certificates",
        "/api/v1/pki/certificates/7f112233445566778899aabbccddeeff00112233/revoke",
        "/api/v1/pki/rotate",
        // S-ROOTROT (2026-11-12): the regional root, its rotation and its
        // retirement.
        "/api/v1/pki/root",
        "/api/v1/pki/root/rotate",
        "/api/v1/pki/root/retire",
        "/api/v1/kms/info",
        "/api/v1/kms/keys",
        "/api/v1/kms/keys/jwt-signing/rotate",
        // `DELETE /kms/keys/:key_name`, routed since 2026-09-22 and in neither
        // this list nor the count until 2026-09-24 - a route absent from both
        // passed `the_documented_list_covers_every_route`.
        "/api/v1/kms/keys/R_eu-west-gra_ROOT_PKI",
        "/api/v1/region/keys",
        "/api/v1/dashboard/stats",
        "/api/v1/settings/air-gap",
        "/api/v1/settings/air-gap/enable",
        "/api/v1/settings/air-gap/disable",
        "/api/v1/settings/collateral-endpoints",
        "/api/v1/revocations",
        "/api/v1/revocations/stream",
        "/api/v1/auth/session",
        // 2026-10-05: the tenant's enrolment credentials, and whether it
        // requires one.
        "/api/v1/enrolment-credentials",
        "/api/v1/enrolment-credentials/00000000-0000-0000-0000-000000000000",
        // Review of 2026-10-05: re-signed under the key after a rotation.
        "/api/v1/enrolment-credentials/00000000-0000-0000-0000-000000000000/signature",
        "/api/v1/tenants/00000000-0000-0000-0000-000000000000/enrolment-policy",
        // 2026-10-05: an administrator publishes the firmware launch
        // measurements are computed against; it is served under
        // /.well-known/firmware (PUBLIC_PATHS).
        "/api/v1/firmware/1eb00a4ec5e48a4ffe2719be46e721289759a4cc7c322956f79dccd20e034d7a",
        // 2026-11-28 (FW-RETIRE): who runs on a firmware; its DELETE is on
        // the path above.
        "/api/v1/firmware/1eb00a4ec5e48a4ffe2719be46e721289759a4cc7c322956f79dccd20e034d7a/usage",
        // 2026-10-06: the tenant's opt-in revocation of its enclaves left
        // stale too long (F-AUTOREV).
        "/api/v1/tenants/00000000-0000-0000-0000-000000000000/stale-revocation",
        // 2026-10-23 (ADMIN-CLEAN): a deleted tenant restored, and the
        // cleanup plan the dashboard and tools/clean-unused.py read.
        "/api/v1/tenants/00000000-0000-0000-0000-000000000000/restore",
        "/api/v1/cleanup",
        // 2026-10-24 (lot PQ-2): the tenant's requirement of secret_wrap v2.
        "/api/v1/tenants/00000000-0000-0000-0000-000000000000/secret-wrap-policy",
        // 2026-10-30 (lot TRANSPARENCY): the decision-plane bundles an
        // administrator records, served publicly under
        // /.well-known/decision-plane-bundle, and a policy's key mode.
        "/api/v1/decision-plane/bundles",
        "/api/v1/decision-plane/bundles/3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c",
        "/api/v1/policies/00000000-0000-0000-0000-000000000000/key-mode",
        "/api/v1/policies/00000000-0000-0000-0000-000000000000/key-mode/supersede",
        "/api/v1/policies/00000000-0000-0000-0000-000000000000/image-kind",
        // 2026-11-01 (the Fable audit of that day): a bundle record
        // superseded, appended, never rewritten.
        "/api/v1/decision-plane/bundles/3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c/supersede",
        // 2026-11-02 (lot TENANT-PURGE): what a tenant holds, and its purge.
        "/api/v1/tenants/00000000-0000-0000-0000-000000000000/inventory",
        "/api/v1/tenants/00000000-0000-0000-0000-000000000000/purge",
        // 2026-11-29 (API-ACCESS): a tenant's API access, served by the pods.
        "/api/v1/api-clients/00000000-0000-0000-0000-000000000000",
        "/api/v1/api-clients/00000000-0000-0000-0000-000000000000/secret",
        // 2026-11-30 (TCB-POSTURE P3): the fleet's firmware posture.
        "/api/v1/tcb/posture",
        // 2026-12-01 (TCB-POSTURE Q9): the bulletin watch's status, posted
        // by the host's timer and read by the cockpit.
        "/api/v1/tcb/watch",
        // 2026-12-01 (TCB-POSTURE Q9c): the watch's mail settings, set in
        // the cockpit, and their test.
        "/api/v1/tcb/watch/mail",
        "/api/v1/tcb/watch/mail/test",
        // 2026-12-01 (TCB-POSTURE Q9d): the bulletins, their exposure and
        // workflow, their captures, the baseline's next revision.
        "/api/v1/tcb/vulnerabilities",
        "/api/v1/tcb/vulnerabilities/AMD-SB-3059",
        "/api/v1/tcb/vulnerabilities/AMD-SB-3059/status",
        "/api/v1/tcb/watch/bulletins",
        "/api/v1/tcb/watch/captures/0000000000000000000000000000000000000000000000000000000000000000",
        "/api/v1/tcb/watch/captures/0000000000000000000000000000000000000000000000000000000000000000/read",
        "/api/v1/tcb/watch/captures/0000000000000000000000000000000000000000000000000000000000000000/download",
        "/api/v1/tcb/watch/captures/purge",
        "/api/v1/tcb/baseline/next",
        "/api/v1/tcb/baseline/next/file",
        "/api/v1/tcb/baseline/next/diff",
        // 2026-12-21 (O-TLSEXPIRE): the certificate watch, its report, the
        // dashboard's requests and the watch's answers.
        "/api/v1/ops/certificates",
        "/api/v1/ops/certificates/report",
        "/api/v1/ops/certificates/requests",
        "/api/v1/ops/certificates/requests/00000000-0000-0000-0000-000000000000/outcome",
    ];

    /// The number of distinct paths `api_routes()` declares under `/api/v1`.
    ///
    /// Counted from the source with a parser that handles a multi-line
    /// `.route(` call, on 2026-09-07 and again on 2026-09-16 when the
    /// MRENCLAVE whitelist added two, the policy assignment a third and
    /// the CSV download a fourth and the revocation listing a fifth, and
    /// again on 2026-09-19 when audit chain verification became reachable by
    /// an operator at all, and once more the same day when a *certificate*
    /// became revocable on its own - `POST /pki/certificates/{serial}/revoke`,
    /// which is not the same operation as `DELETE /pki/certs/{cert_id}`
    /// however much the two paths look alike: that one takes an enclave id and
    /// revokes the enclave. 50 on 2026-09-24: `GET /tenants/{id}/hardening`,
    /// and `DELETE /kms/keys/{keyName}`, routed since 2026-09-22 and counted
    /// by nobody until `openapi.json` documented it.
    /// It is asserted rather than derived
    /// because axum's `Router` does not expose its routing table, so nothing
    /// can enumerate it at runtime. Adding a route therefore fails this test
    /// until the reference and the list above are updated too - which is the
    /// only coupling available between a handler and its documentation.
    /// 52 on 2026-10-05: `POST /policies/{id}/retire`. 55 the same day: the
    /// enrolment credentials (`/enrolment-credentials`, `/{id}`) and
    /// `/tenants/{id}/enrolment-policy`. 56 the same day:
    /// `/enrolment-credentials/{id}/signature` (the re-signing after a key
    /// rotation, review of 2026-10-05). 57 the same day: `PUT
    /// /firmware/{sha256}`, the publication of a firmware (F-FW). 58 on
    /// 2026-10-06: `/tenants/{id}/stale-revocation` (F-AUTOREV). 60 on
    /// 2026-10-23 (ADMIN-CLEAN): `POST /tenants/{id}/restore` and `GET
    /// /cleanup`. 61 on 2026-10-24 (lot PQ-2):
    /// `/tenants/{id}/secret-wrap-policy`. 64 on 2026-10-30 (lot
    /// TRANSPARENCY): `/decision-plane/bundles`, `/{measurement}` and
    /// `/policies/{id}/key-mode`. 65 on 2026-11-01 (the Fable audit):
    /// `/decision-plane/bundles/{measurement}/supersede`. 66 the same day
    /// (lot 8 of that audit): `/policies/{id}/key-mode/supersede`. 67 on
    /// 2026-11-02 (ROLE-KIND): `/policies/{id}/image-kind`; 69 the same day
    /// (lot TENANT-PURGE): `/tenants/{id}/inventory` and `/tenants/{id}/purge`.
    /// 72 on 2026-11-12 (S-ROOTROT): `/pki/root`, `/pki/root/rotate` and
    /// `/pki/root/retire`. 73 on 2026-11-28 (ENCLAVE-PAGE):
    /// `/enclaves/{id}/measurement`. 74 the same day (FW-RETIRE):
    /// `/firmware/{sha256}/usage`. 76 on 2026-11-29 (API-ACCESS):
    /// `/api-clients/{id}` and `/api-clients/{id}/secret`. 77 on
    /// 2026-11-30 (TCB-POSTURE P3): `/tcb/posture`. 78 on 2026-12-01
    /// (TCB-POSTURE Q9): `/tcb/watch`. 80 the same day (TCB-POSTURE Q9c):
    /// `/tcb/watch/mail` and `/tcb/watch/mail/test`. 91 the same day
    /// (TCB-POSTURE Q9d): `/tcb/vulnerabilities`, `/{bulletin}`,
    /// `/{bulletin}/status`, `/tcb/watch/bulletins`,
    /// `/tcb/watch/captures/{capture}`, `/read`, `/download`,
    /// `/tcb/watch/captures/purge`, `/tcb/baseline/next`, `/next/file`,
    /// `/next/diff`. 95 on 2026-12-21 (O-TLSEXPIRE): `/ops/certificates`,
    /// `/report`, `/requests`, `/requests/{id}/outcome`.
    const TENANT_ROUTE_COUNT: usize = 95;

    #[test]
    fn the_documented_list_covers_every_route() {
        assert_eq!(
            DOCUMENTED_PATHS.len(),
            TENANT_ROUTE_COUNT,
            "a route was added or removed without updating the API reference at product-documentation/attestation-service/reference/api-reference.md"
        );
    }

    #[tokio::test]
    async fn every_documented_path_is_registered() {
        let mut missing = Vec::new();
        for path in DOCUMENTED_PATHS {
            if !path_exists(path).await {
                missing.push(*path);
            }
        }
        assert!(
            missing.is_empty(),
            "these paths are documented and not served: {missing:#?}"
        );
    }

    #[tokio::test]
    async fn the_secret_release_route_is_not_double_prefixed() {
        // Its own test, because this is the bug that motivated the file.
        // rest/secrets.rs declared absolute paths while main.rs mounts the
        // module with .nest("/api/v1", …), so conditional secret release -
        // the product's headline feature - was served at
        // /api/v1/api/v1/secrets/… and was unreachable. It compiled, clippy
        // passed, and 280 tests passed, because none of them asked the
        // router a question.
        assert!(
            path_exists("/api/v1/secrets/k/release").await,
            "release must answer on /api/v1/secrets/{{name}}/release"
        );
        assert!(
            !path_exists("/api/v1/api/v1/secrets/k/release").await,
            "the doubled prefix must not resolve"
        );
    }

    #[tokio::test]
    async fn the_enclave_can_reach_the_release_route() {
        // The path an agent calls, and the reason it exists.
        //
        // Release was served only under /api/v1, which the browser Ingress
        // handles without asking for a client certificate. An enclave holds
        // exactly one credential - the certificate issued at enrolment - and
        // an Attestation Result is deliberately not an API credential. So the
        // product's headline feature could be exercised by an operator and by
        // nobody else, and that was found by trying it rather than by reading
        // the code, on 2026-09-16.
        //
        // The ingress path that makes this reachable is `/v1/secrets` with
        // pathType: Prefix in the agent Ingress, beside /v1/heartbeat. A route
        // that answers here and an Ingress that does not send the client
        // certificate headers would be the same outage with a different cause,
        // so the chart carries a comment pointing back at this test.
        let response = agent_router()
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri("/v1/secrets/k/release")
                    .body(Body::empty())
                    .expect("request builds"),
            )
            .await
            .expect("the router answers");
        assert_ne!(
            response.status(),
            StatusCode::NOT_FOUND,
            "an enclave must be able to reach /v1/secrets/{{name}}/release"
        );
    }

    /// The discovery document names the result signer and an evidence URI,
    /// and in `okms` mode that URI answers 404 **with a body that says why**.
    ///
    /// A 404 alone would read as a route that does not exist; an empty 200
    /// would read as evidence that failed to load. The body is what tells a
    /// Relying Party "this service's results are signed by a key its operator
    /// holds", which is the fact it needs.
    #[tokio::test]
    async fn without_a_tee_signer_the_evidence_uri_says_there_is_none() {
        let response = public_router()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(well_known::SIGNER_EVIDENCE_PATH)
                    .body(Body::empty())
                    .expect("request builds"),
            )
            .await
            .expect("the router answers");
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body = axum::body::to_bytes(response.into_body(), 1 << 16)
            .await
            .expect("a body");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("JSON");
        assert_eq!(json["result_signer"], "okms");
        assert_eq!(json["error_code"], "OCCAM_ERR_015");

        let response = public_router()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/.well-known/attestation-service")
                    .body(Body::empty())
                    .expect("request builds"),
            )
            .await
            .expect("the router answers");
        let body = axum::body::to_bytes(response.into_body(), 1 << 16)
            .await
            .expect("a body");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("JSON");
        assert_eq!(json["result_signer"], "okms");
        assert_eq!(
            json["signer_evidence_uri"],
            format!("https://cp.test.invalid{}", well_known::SIGNER_EVIDENCE_PATH)
        );
        // And where the firmware is (2026-10-05), under the issuer.
        assert_eq!(
            json["firmware_uri"],
            format!("https://cp.test.invalid{}", firmware::FIRMWARE_PATH)
        );
    }

    /// A Relying Party nonce outside its bound is refused by the real
    /// handler before the server nonce is spent (2026-10-06): an agent's
    /// body with a padded nonce is answered 400 `OCCAM_ERR_014` naming the
    /// bound. Spending the server nonce needs the database, which this state
    /// cannot reach: a handler that asked it first would answer 403 "Nonce is
    /// not usable" instead.
    #[tokio::test]
    async fn an_out_of_bounds_nonce_is_refused_before_the_server_nonce_is_spent() {
        let enclave_id = uuid::Uuid::from_u128(7);
        let identity = crate::middleware::auth::AuthIdentity {
            tenant_id: uuid::Uuid::from_u128(1),
            actor: crate::middleware::auth::ActorKind::Agent { enclave_id },
            is_admin: false,
        };
        let body = serde_json::json!({
            "enclave_id": enclave_id,
            "quote": [2, 0, 0, 0],
            "tee_type": "SEV_SNP",
            "server_nonce": "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc",
            "nonce": "AAAAAAAAAAA=",
        });
        let response = attest::routes()
            .layer(axum::Extension(identity))
            .with_state(test_state())
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/attest")
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .expect("request builds"),
            )
            .await
            .expect("the router answers");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 16)
            .await
            .expect("a body");
        let refused: occam_shared::ErrorResponse =
            serde_json::from_slice(&bytes).expect("the shared ErrorResponse");
        assert_eq!(refused.error_code, occam_shared::OccamErrorCode::ValidationFailed);
        assert!(refused.message.contains("11 to 86 characters"), "{}", refused.message);
    }

    /// The vectors of `occam_shared::gpu_evidence` (B300-05).
    fn gpu_fixture() -> serde_json::Value {
        serde_json::from_str(include_str!("../../../shared/tests/fixtures/gpu_evidence.json"))
            .expect("the fixture is JSON")
    }

    /// A state whose database refuses at once (a closed local port), so that
    /// a request that reaches the server nonce is answered 403 "Nonce is not
    /// usable" without waiting on a name lookup.
    fn refusing_state() -> crate::AppState {
        let mut state = test_state();
        state.db = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_secs(10))
            .connect_lazy("postgres://occam@127.0.0.1:9/unused")
            .expect("a lazy pool does not connect");
        state
    }

    /// `body` sent to `/v1/attest` through `crate::attest_endpoint()` under
    /// `crate::with_global_body_cap`, the two body limits composed as
    /// `build_router` composes them, as the agent of the fixture's enclave.
    /// The route alone would not do: axum's default limit is 2 MiB too, so a
    /// route that lost its own layer would still pass, while in the router
    /// it would fall under the global 256 KiB cap.
    async fn attest_as_the_fixtures_enclave(body: String) -> (StatusCode, Vec<u8>) {
        let enclave_id = uuid::Uuid::from_u128(0x0192_f3a1_7c2e_7d40_9b1a_3c5d_7e9f_1a2b);
        let identity = crate::middleware::auth::AuthIdentity {
            tenant_id: uuid::Uuid::from_u128(3),
            actor: crate::middleware::auth::ActorKind::Agent { enclave_id },
            is_admin: false,
        };
        let response = crate::with_global_body_cap(crate::attest_endpoint())
            .layer(axum::Extension(identity))
            .with_state(refusing_state())
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/attest")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .expect("request builds"),
            )
            .await
            .expect("the router answers");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.expect("a body");
        (status, bytes.to_vec())
    }

    fn error_of(bytes: &[u8]) -> occam_shared::ErrorResponse {
        serde_json::from_slice(bytes).expect("the shared ErrorResponse")
    }

    /// B300-05: every refused `co_attestation` of the fixture is a 400
    /// `OCCAM_ERR_014` whose message is the rule's sentence, answered before
    /// the server nonce is spent (spending it needs the database this state
    /// refuses: a handler that asked it first would answer 503, Q-NONCE503); a body
    /// serde cannot read is a 422; an admitted one reaches the nonce.
    #[tokio::test]
    async fn a_co_attestation_refusal_is_a_400_before_the_server_nonce_is_spent() {
        let f = gpu_fixture();
        let refused = f["refused"].as_array().expect("refused");
        assert!(refused.len() >= 30);
        for case in refused {
            let body = &case["body"];
            let co: occam_shared::gpu_evidence::CoAttestation =
                serde_json::from_value(body["co_attestation"].clone()).expect("readable");
            let tee: occam_shared::types::TeeType =
                serde_json::from_value(body["tee_type"].clone()).expect("a type");
            let has_key = body.get("encryption_pubkey").is_some_and(|k| !k.is_null());
            let nonce = body["server_nonce"].as_str().expect("a nonce");
            let enclave = uuid::Uuid::parse_str(body["enclave_id"].as_str().expect("an id")).expect("a UUID");
            let refusal = occam_shared::gpu_evidence::check(&co, tee, has_key, nonce.as_bytes(), enclave)
                .expect_err("the fixture refuses it");
            assert_eq!(refusal.as_str(), case["refusal"].as_str().expect("a name"), "{}", case["name"]);
            let (status, bytes) = attest_as_the_fixtures_enclave(body.to_string()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{}", case["name"]);
            let error = error_of(&bytes);
            assert_eq!(error.error_code, occam_shared::OccamErrorCode::ValidationFailed, "{}", case["name"]);
            assert_eq!(error.message, refusal.to_string(), "{}", case["name"]);
        }
        for case in f["unreadable"].as_array().expect("unreadable") {
            let (status, _) = attest_as_the_fixtures_enclave(case["body"].to_string()).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{}", case["name"]);
        }
        for case in f["accepted"].as_array().expect("accepted") {
            let (status, bytes) = attest_as_the_fixtures_enclave(case["body"].to_string()).await;
            // Q-NONCE503: the refusing state's database cannot spend the
            // nonce, a 503 since 2026-11-13 (403 before).
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{}", case["name"]);
            let error = error_of(&bytes);
            assert_eq!(error.error_code, occam_shared::OccamErrorCode::KmsUnavailable, "{}", case["name"]);
            assert_eq!(error.message, "Could not read the attestation nonce", "{}", case["name"]);
        }
    }

    /// D12 and AI-NFR-04: the 2 MiB limit of `/v1/attest` is unchanged, and
    /// the largest set the bounds admit (16 evidences of 12 288 and 9 216
    /// bytes, about 460 KB) fits it with room, past the 256 KiB every other
    /// route keeps (the global cap is composed over the route here, as in
    /// `build_router`): a body of exactly the limit reaches the server
    /// nonce, one byte more is a 413.
    #[tokio::test]
    async fn the_largest_admitted_co_attestation_fits_the_attest_route_and_more_than_2_mib_is_413() {
        use occam_shared::gpu_evidence::{MAX_CHAIN_BYTES, MAX_EVIDENCES, MAX_REPORT_BYTES};
        assert_eq!(crate::LARGE_BODY_LIMIT, 2 * 1024 * 1024);
        let f = gpu_fixture();
        let synthetic = f["accepted"]
            .as_array()
            .expect("accepted")
            .iter()
            .find(|c| c["name"] == "synthetic_two_gpus")
            .expect("the synthetic case")
            .clone();
        let mut body = synthetic["body"].clone();
        let nonce = synthetic["gpu_nonce_hex"].clone();
        let bytes_of = |len: usize, f: &dyn Fn(usize) -> usize| -> String {
            occam_shared::crypto::base64url_encode(
                &(0..len).map(|j| u8::try_from(f(j) % 256).expect("a byte")).collect::<Vec<u8>>(),
            )
        };
        let evidences: Vec<serde_json::Value> = (0..MAX_EVIDENCES)
            .map(|i| {
                serde_json::json!({
                    "index": i,
                    "report": bytes_of(MAX_REPORT_BYTES, &|j| i * 7 + j),
                    "cert_chain": bytes_of(MAX_CHAIN_BYTES, &|j| i + 3 * j),
                    "nonce": nonce,
                    "arch": "BLACKWELL",
                })
            })
            .collect();
        body["co_attestation"] = serde_json::json!({ "gpu_evidence": evidences });
        let mut text = body.to_string();
        assert!(text.len() > 256 * 1024 && text.len() < 600 * 1024, "{} bytes", text.len());
        while text.len() < crate::LARGE_BODY_LIMIT {
            text.push(' ');
        }
        let (status, bytes) = attest_as_the_fixtures_enclave(text.clone()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{}", String::from_utf8_lossy(&bytes));
        assert_eq!(error_of(&bytes).message, "Could not read the attestation nonce");
        text.push(' ');
        let (status, _) = attest_as_the_fixtures_enclave(text).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    }

    /// `body` POSTed to `path` through `crate::build_router` itself, under a
    /// Keycloak RS256 bearer of `middleware::auth::test_keycloak` (an
    /// identity the authentication layer admits without a database; an
    /// OKMS-signed ES256 one until that branch went, audit L-1 of
    /// 2026-10-28), from an address of
    /// its own so that no other test's requests share its rate-limit bucket.
    async fn post_through_the_whole_router(
        state: &crate::AppState,
        bearer: &str,
        path: &str,
        body: String,
    ) -> (StatusCode, Vec<u8>) {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {bearer}"))
            .body(Body::from(body))
            .expect("request builds");
        request.extensions_mut().insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [192, 0, 2, 205],
            40_005,
        ))));
        // An agent route refuses a bearer since the Fable audit of
        // 2026-11-01; this test is about the body limits behind it.
        request.extensions_mut().insert(crate::middleware::auth::AdmitBearerOnAgentRoute);
        let response = crate::build_router(state.clone())
            .oneshot(request)
            .await
            .expect("the router answers");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.expect("a body");
        (status, bytes.to_vec())
    }

    /// D12 and AI-NFR-04, as `build_router` composes the limits (B300-05):
    /// on `/v1/attest` a body of exactly 2 MiB is read (`{}` and padding,
    /// refused 422 by the JSON reader for its missing fields, so the whole
    /// body was read) and one byte more is a 413; on `/v1/heartbeat`, a
    /// route that reads a JSON body and keeps the global cap, the same at
    /// 256 KiB. Both requests pass the authentication layer under a
    /// Keycloak bearer of the test Keycloak (a person's identity: the
    /// handlers would refuse it, but the body is read first). The test above
    /// holds the two functions composed by hand; this one holds
    /// `build_router`'s own use of them.
    #[tokio::test]
    async fn both_body_limits_hold_through_build_router() {
        let mut state = test_state();
        crate::middleware::auth::test_keycloak::serve(&mut state).await;
        let bearer =
            crate::middleware::auth::test_keycloak::token(uuid::Uuid::from_u128(5), "body-limit-test", 600);
        let padded = |len: usize| -> String {
            let mut text = String::from("{}");
            while text.len() < len {
                text.push(' ');
            }
            text
        };
        for (path, limit) in [
            ("/v1/attest", crate::LARGE_BODY_LIMIT),
            ("/v1/heartbeat", crate::DEFAULT_BODY_LIMIT),
        ] {
            let (status, bytes) =
                post_through_the_whole_router(&state, &bearer, path, padded(limit)).await;
            assert_eq!(
                status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "{path} at {limit} bytes: {}",
                String::from_utf8_lossy(&bytes)
            );
            let (status, bytes) =
                post_through_the_whole_router(&state, &bearer, path, padded(limit + 1)).await;
            assert_eq!(
                status,
                StatusCode::PAYLOAD_TOO_LARGE,
                "{path} at {} bytes: {}",
                limit + 1,
                String::from_utf8_lossy(&bytes)
            );
        }
        assert_eq!(crate::DEFAULT_BODY_LIMIT, 256 * 1024);
    }

    /// `body` sent with `method` to `uri` on the policy routes, their body
    /// limits composed as `build_router` composes them: the global cap
    /// outside, the routes' own inside. The tenant context is given here,
    /// since its middleware reads the database; the handlers' JSON extractor
    /// reads the body before anything else they do.
    async fn send_to_the_policy_routes(method: Method, uri: &str, body: String) -> (StatusCode, Vec<u8>) {
        let router = crate::with_global_body_cap(policies::routes())
            .layer(axum::Extension(crate::middleware::tenant_ctx::TenantCtx {
                tenant_id: uuid::Uuid::from_u128(5),
            }))
            .with_state(test_state());
        let response = router
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .expect("request builds"),
            )
            .await
            .expect("the router answers");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.expect("a body");
        (status, bytes.to_vec())
    }

    /// `text` as a JSON string the way Python's `json.dumps` writes it by
    /// default (`ensure_ascii`), the SDK's HTTP client among its users: every
    /// character outside printable ASCII as `\uXXXX`, a four-byte one as its
    /// surrogate pair. The worst a standard encoder writes, three bytes for
    /// one.
    fn json_string_ensure_ascii(text: &str) -> String {
        use std::fmt::Write as _;
        let mut out = String::with_capacity(text.len() * 3 + 2);
        out.push('"');
        for c in text.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                c if c.is_ascii() && !c.is_ascii_control() => out.push(c),
                c => {
                    let mut units = [0_u16; 2];
                    for unit in c.encode_utf16(&mut units) {
                        write!(out, "\\u{unit:04x}").expect("a String takes it");
                    }
                }
            }
        }
        out.push('"');
        out
    }

    /// K8S-5b: the policy routes read a body of their own limit,
    /// `policies::POLICY_BODY_LIMIT` (three times the allowlist's 1 MiB and
    /// the 256 KiB of before), past the global cap: on `POST /policies` and
    /// `PUT /policies/{id}` a body of exactly that limit is read (`{}` and
    /// padding, refused 422 by the JSON reader for its missing name, so the
    /// whole body was read) and one byte more is a 413. Until the lot's
    /// verification these routes kept the global 256 KiB, and an allowlist
    /// of about a quarter of its announced size was refused by the transport.
    #[tokio::test]
    async fn the_policy_routes_take_their_own_body_limit() {
        assert_eq!(
            policies::POLICY_BODY_LIMIT,
            3 * occam_shared::k8s_allowlist::MAX_BYTES + crate::DEFAULT_BODY_LIMIT
        );
        let padded = |len: usize| -> String {
            let mut text = String::from("{}");
            while text.len() < len {
                text.push(' ');
            }
            text
        };
        let put = format!("/policies/{}", uuid::Uuid::from_u128(7));
        for (method, uri) in [(Method::POST, "/policies"), (Method::PUT, put.as_str())] {
            let limit = policies::POLICY_BODY_LIMIT;
            let (status, bytes) = send_to_the_policy_routes(method.clone(), uri, padded(limit)).await;
            assert_eq!(
                status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "{method} {uri} at {limit} bytes: {}",
                String::from_utf8_lossy(&bytes)
            );
            let (status, bytes) = send_to_the_policy_routes(method.clone(), uri, padded(limit + 1)).await;
            assert_eq!(
                status,
                StatusCode::PAYLOAD_TOO_LARGE,
                "{method} {uri} at {} bytes: {}",
                limit + 1,
                String::from_utf8_lossy(&bytes)
            );
        }
    }

    /// K8S-5b: an allowlist at its limit, `k8s_allowlist::MAX_BYTES` of
    /// two-byte characters (the worst case for an encoder that escapes them),
    /// written as Python's default encoder writes it, with the 256 KiB the
    /// rest of a policy had before, fits `POST /policies`: the body is read
    /// (422, the name missing), not refused 413. The allowlist read back from
    /// the body is a valid one of exactly the limit, and the ingress admits
    /// the routes' limit (`proxy-body-size` "8m" in the chart's values).
    #[tokio::test]
    async fn a_policy_with_the_largest_allowlist_fits_the_policy_routes() {
        use occam_shared::k8s_allowlist::{problem, MAX_BYTES};
        const VALUES: &str = include_str!("../../../../charts/occam/values.yaml");
        let head = r#"{"schema":"occam-k8s-allowlist/v1","pad":""#;
        let tail = "\"}";
        let fill = MAX_BYTES - head.len() - tail.len();
        let mut allowlist = String::from(head);
        if fill % 2 == 1 {
            allowlist.push('a');
        }
        allowlist.push_str(&"\u{e9}".repeat(fill / 2));
        allowlist.push_str(tail);
        assert_eq!(allowlist.len(), MAX_BYTES);
        assert_eq!(problem(allowlist.as_bytes()), None);

        let mut body = format!("{{\"k8s_allowlist\":{}}}", json_string_ensure_ascii(&allowlist));
        assert!(body.len() > 3 * MAX_BYTES - 1024, "{} bytes: not the worst case", body.len());
        assert!(
            body.len() + crate::DEFAULT_BODY_LIMIT <= policies::POLICY_BODY_LIMIT,
            "{} bytes and the 256 KiB of the rest of a policy exceed {}",
            body.len(),
            policies::POLICY_BODY_LIMIT
        );
        let read: serde_json::Value = serde_json::from_str(&body).expect("the body is JSON");
        assert_eq!(read["k8s_allowlist"].as_str(), Some(allowlist.as_str()));
        while body.len() < policies::POLICY_BODY_LIMIT {
            body.push(' ');
        }
        let (status, bytes) = send_to_the_policy_routes(Method::POST, "/policies", body).await;
        let answer = String::from_utf8_lossy(&bytes);
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
        assert!(answer.contains("name"), "{answer}");

        assert!(
            VALUES.contains("nginx.ingress.kubernetes.io/proxy-body-size: \"8m\""),
            "the ingress's body limit moved: hold POLICY_BODY_LIMIT to it again"
        );
        const { assert!(policies::POLICY_BODY_LIMIT <= 8 << 20) };
    }

    #[tokio::test]
    async fn the_eat_profile_uri_in_a_token_is_actually_served() {
        // RFC 9711 section 7 wants a dereferenceable profile URI. Until
        // 2026-09-07 the claim named https://occam.ovhcloud.com/eat/profile/v1
        // and nothing served it, so the profile was a promise nobody could
        // check. This asserts the two halves still agree: the path a result
        // advertises under its issuer, and the path this service answers on.
        let issuer = "https://cp.test.invalid";
        let claimed = crate::jwt::eat_profile_uri(issuer);
        assert_eq!(claimed, format!("{issuer}{}", crate::jwt::EAT_PROFILE_PATH));

        let path = claimed
            .strip_prefix(issuer)
            .expect("the profile URI is issuer-relative by construction");
        let response = public_router()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(path)
                    .body(Body::empty())
                    .expect("request builds"),
            )
            .await
            .expect("the router answers");
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "the profile URI a token advertises must resolve on this service"
        );
    }

    /// Does a path exist on the **whole** router, as `main.rs` assembles it?
    ///
    /// Asked with `PATCH`, as `path_exists` does, but against
    /// `build_router` - so the answer covers mounting, not just one module's
    /// declarations. An authenticated route answers **401** here rather than
    /// 405, because its auth layer wraps the method router and runs first;
    /// that is still not a 404, which is the only thing this asks.
    async fn served_by_the_whole_router(path: &str) -> bool {
        whole_router_status(path).await != StatusCode::NOT_FOUND
    }

    /// The raw status the whole router answers a `PATCH` probe with.
    async fn whole_router_status(path: &str) -> StatusCode {
        let response = crate::build_router(test_state())
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri(path)
                    .body(Body::empty())
                    .expect("request builds"),
            )
            .await
            .expect("the router answers");
        response.status()
    }

    /// The agent API, exactly as the reference documents it.
    ///
    /// These are the routes an enrolled agent uses, and the reason they get
    /// their own test is that the auth bypass the 360 review found first
    /// lived here: `/v1/attest` read the enclave identity from the request
    /// body instead of the client certificate. A route that silently stops
    /// being mounted is the quiet version of the same class of problem.
    ///
    /// `/v1/secrets/{name}/release` joined them on 2026-09-16. It is the same
    /// handler as the operator path under `/api/v1`, and it exists because
    /// that one is served by an Ingress that asks for no client certificate -
    /// so the single credential an enclave holds was useless for the single
    /// call this service exists to make.
    const AGENT_PATHS: &[&str] = &[
        "/v1/enroll",
        // The server nonce an enrolment quote commits to (2026-09-29).
        "/v1/enroll/nonce",
        // A renewal authenticated by the certificate it renews (2026-10-05).
        "/v1/enroll/renew",
        "/v1/attest",
        "/v1/nonce",
        "/v1/heartbeat",
        "/v1/events/revocations",
        "/v1/secrets/my-secret/release",
        // The tenant's signed policy set, read by a confidential Kubernetes
        // node's agent for its signed allowlist (K8S-5b, 2026-10-17).
        "/v1/policy-set",
        // A pod's secret volume, recorded before the node claims it (K8S-7).
        "/v1/k8s/pod-secret-requests",
    ];

    /// The unauthenticated surface. Everything a Relying Party or an operator
    /// reaches before holding any credential.
    ///
    /// `/.well-known/revocations/{jti}` and
    /// `/.well-known/revocations/certificates/{serial}` are on this list and
    /// not on `DOCUMENTED_PATHS` because they are deliberately *outside*
    /// `/api/v1`: a
    /// Relying Party holds one of our tokens and no account, so a revocation
    /// check that needed a tenant credential would be unreachable exactly by
    /// the caller it exists for. It moved from `jwks.rs` to
    /// `rest::revocations` when it learned to say when and why; asserting the
    /// mount here is what catches that move going wrong.
    const PUBLIC_PATHS: &[&str] = &[
        "/healthz",
        "/readyz",
        "/metrics",
        "/.well-known/jwks.json",
        "/.well-known/attestation-service",
        "/.well-known/revocations/00000000-0000-0000-0000-000000000000",
        "/.well-known/revocations/certificates/7f112233445566778899aabbccddeeff00112233",
        "/eat/profile/v2",
        // The profile a composite result names (lot B300-09, 2026-10-14).
        "/eat/profile/v3",
        // Superseded on 2026-09-28 and still served for the results issued
        // before; see `well_known::eat_profile_v1`.
        "/eat/profile/v1",
        // The firmware launch measurements are computed against, and its
        // bytes by their SHA-256 (2026-10-05): a customer computing a
        // measurement holds no account here.
        "/.well-known/firmware",
        "/.well-known/firmware/1eb00a4ec5e48a4ffe2719be46e721289759a4cc7c322956f79dccd20e034d7a",
        // Where the launch bundle of the decision plane in service is
        // (2026-10-30, lot TRANSPARENCY): a Relying Party holds no account.
        "/.well-known/decision-plane-bundle",
        // The public demo's feed (DEMO-5, 2026-10-14): the demo tenant's
        // enclaves and attestations, read by a page that holds no account.
        // Mounted whether or not a demo tenant is configured (404 without).
        "/demo/v1/feed",
        // The public demo's page (DEMO-3, 2026-10-14): one HTML file compiled
        // into the binary, with and without the trailing slash.
        "/demo",
        "/demo/",
        // The public transparency page (2026-10-31): one HTML file compiled
        // into the binary, read by anyone who checks the decision plane.
        "/transparency",
        "/transparency/",
    ];

    #[tokio::test]
    async fn the_agent_api_is_mounted() {
        let mut missing = Vec::new();
        for path in AGENT_PATHS {
            if !served_by_the_whole_router(path).await {
                missing.push(*path);
            }
        }
        assert!(
            missing.is_empty(),
            "the agent API is documented and not served: {missing:#?}"
        );
    }

    /// The paths of the agent Ingress of the chart, `(path, pathType)`: the
    /// Ingress named `...-api-gw-agent`, up to the end of its document.
    fn agent_ingress_paths(chart: &str) -> Vec<(String, String)> {
        let start = chart.find("}}-api-gw-agent").expect("the chart has the agent Ingress");
        let rest = &chart[start..];
        let block = &rest[..rest.find("\n---").unwrap_or(rest.len())];
        let mut paths = Vec::new();
        let mut lines = block.lines();
        while let Some(line) = lines.next() {
            if let Some(path) = line.trim().strip_prefix("- path: ") {
                let kind = lines
                    .next()
                    .and_then(|l| l.trim().strip_prefix("pathType: "))
                    .unwrap_or_else(|| panic!("{path} has no pathType on the next line"));
                paths.push((path.to_owned(), kind.to_owned()));
            }
        }
        paths
    }

    /// Every path of the agent Ingress is a Prefix (2026-11-03). Traefik's
    /// ingress-nginx provider sets no router priority, so Traefik ranks a
    /// route by the length of its rule: an Exact path, `Path("/v1/x")`, is
    /// shorter than the public Ingress's Prefix /v1,
    /// `(Path("/v1") || PathPrefix("/v1/"))`, and lost to it, its upstream
    /// carrying no client certificate (every agent answered 503 through
    /// Traefik on the reference host). A Prefix of a longer path is the longer rule
    /// under Traefik and the longer match under ingress-nginx alike.
    #[test]
    fn every_agent_path_is_a_prefix_traefik_ranks_above_the_public_v1() {
        const CHART: &str = include_str!("../../../../charts/occam/templates/control-plane/api-gw.yaml");
        let paths = agent_ingress_paths(CHART);
        assert!(paths.len() >= 8, "{paths:?}");
        // Traefik's two rules (`buildRule` and `buildPrefixRule` of
        // pkg/provider/kubernetes/ingress-nginx/translator.go at v3.7.16).
        let exact = |p: &str| format!("Path({p:?})");
        let prefix = |p: &str| format!("(Path({p:?}) || PathPrefix({:?}))", format!("{p}/"));
        let public = prefix("/v1");
        for (path, kind) in &paths {
            assert_eq!(kind, "Prefix", "{path} is {kind} on the agent Ingress: Traefik would rank /v1 above it");
            assert!(path.starts_with("/v1/"), "{path}");
            assert!(prefix(path).len() > public.len(), "{path}");
        }
        // The reason: written Exact, most of them would rank below /v1 (a tie,
        // as /v1/k8s/pod-secret-requests's 35 characters, is no rule either).
        let below = paths.iter().filter(|(path, _)| exact(path).len() <= public.len()).count();
        assert_eq!(below, paths.len(), "the reason no longer holds for every path: {paths:?}");
    }

    /// How many routes `build_router` puts behind the agent's authentication,
    /// counted in its source: the groups merged into `agent_endpoints` in
    /// `main.rs`, up to its `middleware::auth::authenticate` layer, then the
    /// `.route(` calls of each group's function. axum exposes no routing
    /// table (`TENANT_ROUTE_COUNT` says the same of `/api/v1`), so the source
    /// of the composition is the only reading of the router that is not a
    /// list kept by hand. A group from a module this table does not carry
    /// fails the test, naming it: a new group is never counted as none.
    fn authenticated_agent_routes_in_source() -> usize {
        const MAIN: &str = include_str!("../main.rs");
        const MODULES: &[(&str, &str)] = &[
            ("heartbeat", include_str!("heartbeat.rs")),
            ("attest", include_str!("attest.rs")),
            ("revocations", include_str!("revocations.rs")),
            ("secrets", include_str!("secrets.rs")),
            ("policy_set_agent", include_str!("policy_set_agent.rs")),
            ("k8s_pod_secrets", include_str!("k8s_pod_secrets.rs")),
            ("enrollment_proxy", include_str!("enrollment_proxy.rs")),
        ];
        assert!(
            MAIN.contains("fn attest_endpoint() -> Router<AppState> {")
                && MAIN.contains("    rest::attest::routes().layer(DefaultBodyLimit::max(LARGE_BODY_LIMIT))"),
            "attest_endpoint is no longer rest::attest::routes() under its body limit"
        );
        let start = MAIN.find("let agent_endpoints = ").expect("main.rs composes agent_endpoints");
        let block = &MAIN[start..];
        let block = &block[..block
            .find("middleware::auth::authenticate")
            .expect("agent_endpoints is behind the authentication")];
        let block = block.replace(".merge(attest_endpoint)", ".merge(rest::attest::routes())");
        let mut groups = Vec::new();
        let mut routes = 0;
        for (at, _) in block.match_indices("rest::") {
            let call = &block[at + "rest::".len()..];
            let call = &call[..call.find("()").expect("a group is a call without arguments")];
            let (module, function) = call.split_once("::").expect("rest::<module>::<function>()");
            let Some(&(_, source)) = MODULES.iter().find(|(name, _)| *name == module) else {
                panic!("agent_endpoints merges rest::{module}: add its source to this test");
            };
            let head = format!("pub fn {function}() -> Router<");
            let body = &source[source.find(&head).unwrap_or_else(|| panic!("rest::{module} has no {head}"))..];
            let body = &body[..body.find("\n}").expect("the function ends at column 0")];
            routes += body.matches(".route(").count();
            groups.push(call.to_owned());
        }
        assert!(groups.contains(&"heartbeat::routes".to_owned()), "{groups:?}");
        routes
    }

    /// The agent API as `openapi.json` documents it: every path under `/v1/`,
    /// with whether its operations name the agent's mTLS (`agentMtls`).
    fn openapi_agent_paths() -> Vec<(String, bool)> {
        let spec: serde_json::Value = serde_json::from_str(OPENAPI).expect("openapi.json is valid JSON");
        let paths = spec
            .get("paths")
            .and_then(serde_json::Value::as_object)
            .expect("openapi.json has a paths object");
        let mut documented = Vec::new();
        for (path, item) in paths {
            if !path.starts_with("/v1/") {
                continue;
            }
            let mtls: Vec<bool> = item
                .as_object()
                .expect("a path item is an object")
                .values()
                .filter(|op| op.get("responses").is_some())
                .map(|op| {
                    op.get("security")
                        .and_then(serde_json::Value::as_array)
                        .is_some_and(|reqs| reqs.iter().any(|req| req.get("agentMtls").is_some()))
                })
                .collect();
            assert!(!mtls.is_empty(), "{path}: no operation");
            assert!(mtls.iter().all(|m| *m == mtls[0]), "{path}: its operations disagree on agentMtls");
            documented.push((path.clone(), mtls[0]));
        }
        documented
    }

    /// Whether the concrete `path` is an instance of the OpenAPI `template`.
    fn fits(template: &str, path: &str) -> bool {
        let segments: Vec<&str> = template.split('/').collect();
        let given: Vec<&str> = path.split('/').collect();
        let parameter = |segment: &str| segment.starts_with('{');
        segments.len() == given.len()
            && segments
                .iter()
                .zip(&given)
                .all(|(segment, value)| segment == value || (parameter(segment) && !value.is_empty()))
    }

    /// The agent Ingress of the chart lists exactly the agent routes
    /// `build_router` puts behind `middleware::auth::authenticate` (K8S-5b,
    /// 2026-10-18). nginx asks for the agent's certificate, passes it on and
    /// proves itself to api-gw (H5) on that Ingress only: an authenticated
    /// agent route the chart does not list falls to the public Ingress's
    /// `/v1` prefix, where api-gw sees no agent identity and every request is
    /// a 401 (`/v1/secrets` on 2026-09-16, `/v1/policy-set` until the lot's
    /// verification, which `the_agent_api_is_mounted`, asking the router
    /// alone, could not see). And a public agent route (`/v1/enroll`, an
    /// agent without a certificate yet) listed there would be asked for one.
    ///
    /// The routes are not this test's list. Three readings are held to one
    /// another: `openapi.json`'s `/v1/` paths (written by `gen-openapi.py`,
    /// each `agentMtls` or not), the router's answer to a `PATCH` on each
    /// (401 from the authentication layer, 405 from the method router of a
    /// public route), and the number of `.route(` calls `agent_endpoints`
    /// composes in `main.rs` (`authenticated_agent_routes_in_source`). A
    /// route added behind the authentication changes that number, so it
    /// fails here until `openapi.json` documents it, and then until the
    /// chart lists it; `AGENT_PATHS` is held to the document path for path.
    /// The chart carries one entry per authenticated route, no more.
    #[tokio::test]
    async fn the_agent_ingress_lists_exactly_the_authenticated_agent_routes() {
        const CHART: &str = include_str!("../../../../charts/occam/templates/control-plane/api-gw.yaml");
        let documented = openapi_agent_paths();
        let unlisted: Vec<&str> = documented
            .iter()
            .map(|(template, _)| template.as_str())
            .filter(|template| !AGENT_PATHS.iter().any(|path| fits(template, path)))
            .collect();
        let undocumented: Vec<&str> = AGENT_PATHS
            .iter()
            .copied()
            .filter(|path| !documented.iter().any(|(template, _)| fits(template, path)))
            .collect();
        assert!(
            unlisted.is_empty() && undocumented.is_empty() && documented.len() == AGENT_PATHS.len(),
            "AGENT_PATHS and openapi.json's /v1/ paths differ: not in AGENT_PATHS {unlisted:?}, \
             not documented {undocumented:?}"
        );
        let mut authenticated = Vec::new();
        let mut public = Vec::new();
        for (template, mtls) in &documented {
            let probe = concrete(template);
            let behind = match whole_router_status(&probe).await {
                StatusCode::UNAUTHORIZED => true,
                StatusCode::METHOD_NOT_ALLOWED => false,
                other => panic!("{template}: a PATCH answered {other}"),
            };
            assert_eq!(behind, *mtls, "{template}: the router and openapi.json disagree on its authentication");
            if behind {
                authenticated.push(probe);
            } else {
                public.push(probe);
            }
        }
        assert_eq!(
            authenticated_agent_routes_in_source(),
            authenticated.len(),
            "agent_endpoints in main.rs composes another number of authenticated routes than \
             openapi.json documents ({authenticated:?}): document the route, then list it in the chart"
        );
        let ingress = agent_ingress_paths(CHART);
        let covers = |path: &str, (listed, kind): &(String, String)| match kind.as_str() {
            "Exact" => path == listed,
            "Prefix" => path == listed || path.starts_with(&format!("{listed}/")),
            other => panic!("{listed}: pathType {other}"),
        };
        let mut wrong = Vec::new();
        for path in &authenticated {
            let entries = ingress.iter().filter(|entry| covers(path, entry)).count();
            if entries != 1 {
                wrong.push(format!("{path}: authenticated, on {entries} entries of the agent Ingress"));
            }
        }
        for path in &public {
            if ingress.iter().any(|entry| covers(path, entry)) {
                wrong.push(format!("{path}: public, on the agent Ingress"));
            }
        }
        for entry in &ingress {
            if !authenticated.iter().any(|path| covers(path, entry)) {
                wrong.push(format!("{}: on the agent Ingress, no authenticated agent route", entry.0));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
        assert_eq!(
            ingress.len(),
            authenticated.len(),
            "one entry of the agent Ingress per authenticated agent route: {ingress:?}"
        );
        assert_eq!(public, ["/v1/enroll", "/v1/enroll/nonce"]);
    }

    #[tokio::test]
    async fn the_public_surface_is_mounted() {
        // 405 exactly, and not merely "not a 404" (2026-10-05). Every public
        // path declares `GET` alone and no authentication layer, so a `PATCH`
        // that reaches it is a 405 - while a path nobody mounted falls to the
        // fallback, which answers **401**, not 404 (see
        // `the_two_apis_do_not_leak_into_each_other`). Asked "not a 404",
        // this test passed with every public route unmounted: it was found
        // writing the firmware's watch cases, when unmounting
        // `/.well-known/firmware` could not make it fail.
        let mut missing = Vec::new();
        for path in PUBLIC_PATHS {
            let status = whole_router_status(path).await;
            if status != StatusCode::METHOD_NOT_ALLOWED {
                missing.push((*path, status));
            }
        }
        assert!(
            missing.is_empty(),
            "these need no credential and are not served (a PATCH must answer 405): {missing:#?}"
        );
    }

    #[tokio::test]
    async fn the_two_apis_do_not_leak_into_each_other() {
        // The agent API is merged at the root and the tenant API is nested
        // under /api/v1. Either one appearing under the other's prefix would
        // mean a caller reaching it with the wrong credential - an agent
        // certificate against a tenant route, or a bearer token against
        // /v1/attest. This is the assertion the double-prefix bug would have
        // failed in the other direction.
        // The /api/v1 direction is asked of `router()`, not of the whole
        // router, and that distinction is a real axum behaviour worth
        // recording: `api_v1` is nested *and* carries `.layer(authenticate)`,
        // so the layer wraps the nested router's fallback too. Every path
        // under /api/v1 therefore answers 401 before reaching the inner 404,
        // matched or not - this assertion failed the first time it was
        // written for exactly that reason, and no probe through the whole
        // router can tell "absent" from "unauthenticated" there. `router()`
        // mounts the same nest without the layer, so its 404 is real.
        assert!(
            !path_exists("/api/v1/v1/attest").await,
            "the agent API must not be reachable under /api/v1"
        );
        // What the gateway actually does with an unmatched path, measured
        // rather than assumed: it answers **401, not 404**.
        //
        // `agent_endpoints` carries `.layer(authenticate)`, and a
        // `Router::layer` wraps the router's fallback as well as its routes;
        // `merge` then propagates that fallback outward. So the authentication
        // middleware runs for every request that matched nothing at all.
        //
        // This is left as it is, for two reasons. It costs nothing - with no
        // `authorization` header `try_jwt_bearer` returns on its first `?`,
        // so there is no JWKS fetch and no amplification for an
        // unauthenticated caller. And a uniform 401 means **the API surface
        // is not enumerable**: a scanner cannot tell a route that exists from
        // one that does not.
        //
        // That last property is the one worth asserting, and it is stronger
        // than "not a 404": a tenant route reached at the root must be
        // *indistinguishable* from a path nobody ever declared. If /tenants
        // ever started answering 405, or 200, this fails.
        let absent = whole_router_status("/no-such-route-at-all").await;
        assert_eq!(
            absent,
            StatusCode::UNAUTHORIZED,
            "an unmatched path answers 401 (see above); a 404 here means the fallback stopped being layered and these assertions need rewriting"
        );
        for path in ["/tenants", "/secrets/k/release", "/enclaves"] {
            let status = whole_router_status(path).await;
            assert_eq!(
                status,
                absent,
                "{path} answered {status} at the root but a path nobody declared answers {absent} - the tenant API must be indistinguishable from nonexistent outside /api/v1"
            );
        }
    }

    /// The OpenAPI document, embedded so a test can hold it to the router.
    ///
    /// `product-documentation/.../openapi.json` is the machine-readable
    /// contract the API reference used to say did not exist. Embedding it here
    /// is what makes it a contract rather than a description: every path in it
    /// is asked of the router below, so a route renamed on one side fails a
    /// build instead of being discovered by a customer.
    ///
    /// JSON rather than YAML on purpose. `serde_json` is already a
    /// dependency, so the check costs no new crate - and the obvious YAML
    /// choice, `serde_yaml`, is unmaintained. OpenAPI 3.1 is equally valid in
    /// either encoding.
    const OPENAPI: &str = include_str!(
        "../../../../product-documentation/attestation-service/reference/openapi.json"
    );

    /// Replace `{param}` templates with something concrete a router matches.
    fn concrete(path: &str) -> String {
        path.split('/')
            .map(|seg| {
                if seg.starts_with('{') {
                    "00000000-0000-0000-0000-000000000000"
                } else {
                    seg
                }
            })
            .collect::<Vec<_>>()
            .join("/")
    }

    /// Every path the OpenAPI document declares, from the document itself.
    fn openapi_paths() -> Vec<String> {
        let spec: serde_json::Value =
            serde_json::from_str(OPENAPI).expect("openapi.json is valid JSON");
        let paths = spec
            .get("paths")
            .and_then(serde_json::Value::as_object)
            .expect("openapi.json has a paths object");
        assert!(!paths.is_empty(), "the document declares no paths at all");
        paths.keys().cloned().collect()
    }

    #[tokio::test]
    async fn the_pod_secret_route_is_documented_and_served_to_agents() {
        // K8S-7 (2026-10-18). The whole router cannot tell this agent route
        // from an unmounted path: both answer 401, the authentication layer
        // wrapping the fallback (see `the_public_surface_is_mounted`), so
        // `the_openapi_document_matches_the_router` passed with the route
        // gone (watched MISSED). The agent routes alone have no such layer,
        // so a mounted path answers a `PATCH` 405 and a missing one 404.
        let path = occam_shared::k8s_pod_secret::REQUESTS_PATH;
        assert!(
            openapi_paths().iter().any(|p| p == path),
            "openapi.json documents {path}"
        );
        let response = agent_router()
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri(path)
                    .body(Body::empty())
                    .expect("request builds"),
            )
            .await
            .expect("the router answers");
        assert_eq!(
            response.status(),
            StatusCode::METHOD_NOT_ALLOWED,
            "the agent routes serve POST {path}"
        );
    }

    #[tokio::test]
    async fn the_openapi_document_matches_the_router() {
        // Two probes, because the two halves of the router answer differently.
        //
        // Under /api/v1 the nested router carries .layer(authenticate), which
        // wraps its fallback too, so every path there answers 401 whether it
        // exists or not - `served_by_the_whole_router` cannot tell them apart.
        // `path_exists` mounts the same nest without the layer, so its 404 is
        // real. At the root, an unmatched path does reach a 404, so the whole
        // router is the right thing to ask.
        let mut missing = Vec::new();
        for path in openapi_paths() {
            let probe = concrete(&path);
            let served = if probe.starts_with("/api/v1/") {
                path_exists(&probe).await
            } else {
                served_by_the_whole_router(&probe).await
            };
            if !served {
                missing.push(path);
            }
        }
        assert!(
            missing.is_empty(),
            "these paths are in openapi.json and not served: {missing:#?}"
        );
    }

    #[test]
    fn the_openapi_document_covers_every_tenant_route() {
        // The spec's /api/v1 half must be exactly the tenant surface. The
        // test above catches a path in the document that the router does not
        // serve; this one catches the opposite - a route that exists and was
        // never written down, which is the direction a customer discovers by
        // finding an undocumented endpoint in a packet capture.
        let documented = openapi_paths()
            .into_iter()
            .filter(|p| p.starts_with("/api/v1/"))
            .count();
        assert_eq!(
            documented, TENANT_ROUTE_COUNT,
            "openapi.json documents {documented} tenant paths and the router \
             declares {TENANT_ROUTE_COUNT}"
        );
    }

    #[tokio::test]
    async fn a_path_nobody_declared_is_a_404() {
        // The control case. Without it the assertions above would pass on a
        // router that answered 405 to everything.
        assert!(!path_exists("/api/v1/there-is-no-such-thing").await);
        assert!(!path_exists("/api/v1/enclaves/x/y/z/nope").await);
    }

    /// The status `router()` answers `method` on `path` with.
    async fn status_of(method: Method, path: &str) -> StatusCode {
        router()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .body(Body::empty())
                    .expect("request builds"),
            )
            .await
            .expect("the router answers")
            .status()
    }

    #[tokio::test]
    async fn the_hardening_report_is_served_and_read_only() {
        // Served: a verb it does not declare is a 405, which only a matched
        // path answers. Read-only: every writing verb is that 405 - a report
        // of what protects the tenant from the host is not something the
        // host's API should let anyone set.
        let path = "/api/v1/tenants/00000000-0000-0000-0000-000000000000/hardening";
        for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
            assert_eq!(
                status_of(method.clone(), path).await,
                StatusCode::METHOD_NOT_ALLOWED,
                "{method} {path} must be refused as a method, not served or unrouted"
            );
        }
        // The control: nothing below the report is routed, so the 405s above
        // are this route's and not a wildcard's.
        assert!(!path_exists(&format!("{path}/anything")).await);
    }

    /// The status the whole router answers `method` on `path` with, for `state`.
    async fn whole_router_answers(state: crate::AppState, method: Method, path: &str) -> StatusCode {
        crate::build_router(state)
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .body(Body::empty())
                    .expect("request builds"),
            )
            .await
            .expect("the router answers")
            .status()
    }

    /// The firmware is read-only where it is public, and published only
    /// through the authenticated API (2026-10-05).
    ///
    /// A writing verb on a public firmware path is a 405 - the path matched,
    /// the verb did not - never a route that writes without a credential; the
    /// publication under `/api/v1` answers `PUT` and nothing else.
    #[tokio::test]
    async fn the_firmware_is_read_only_where_it_is_public() {
        let one = format!("/.well-known/firmware/{}", "ab".repeat(32));
        for path in ["/.well-known/firmware", one.as_str()] {
            for method in [Method::POST, Method::PUT, Method::DELETE] {
                assert_eq!(
                    whole_router_answers(test_state(), method.clone(), path).await,
                    StatusCode::METHOD_NOT_ALLOWED,
                    "{method} {path}"
                );
            }
        }
        // DELETE is routed there since 2026-11-28 (FW-RETIRE, the guarded
        // unpublication of a superseded firmware): GET and POST stay 405.
        let publish = format!("/api/v1/firmware/{}", "ab".repeat(32));
        for method in [Method::GET, Method::POST] {
            assert_eq!(
                status_of(method.clone(), &publish).await,
                StatusCode::METHOD_NOT_ALLOWED,
                "{method} {publish}"
            );
        }
    }

    /// Under an issuer with a path, that path serves the firmware too: the
    /// listing's `download_uri` is built from the issuer.
    #[tokio::test]
    async fn the_firmware_is_served_under_the_issuers_path() {
        let mut state = test_state();
        state.issuer = "https://cp.test.invalid/api".to_owned();
        let one = format!("/api/.well-known/firmware/{}", "ab".repeat(32));
        for path in ["/api/.well-known/firmware", one.as_str()] {
            assert_eq!(
                whole_router_answers(state.clone(), Method::PATCH, path).await,
                StatusCode::METHOD_NOT_ALLOWED,
                "{path} must be routed"
            );
        }
    }
    // ═══════════════════════════════════════════════════════════════════════
    // OpenAPI conformance
    // ═══════════════════════════════════════════════════════════════════════
    //
    // Modelled on the OVPN product's `test_openapi_conformance.py`, which is
    // the standard this doc set is held to. The point of every test below is
    // the same: a specification nobody checks is a description, and a
    // description drifts. These make it a contract.

    /// The HTTP methods an OpenAPI path item can carry.
    const HTTP_VERBS: &[&str] = &["get", "post", "put", "patch", "delete"];

    fn spec() -> serde_json::Value {
        serde_json::from_str(OPENAPI).expect("openapi.json is valid JSON")
    }

    /// Every `(path, verb, operation)` in the document.
    fn operations() -> Vec<(String, String, serde_json::Value)> {
        let s = spec();
        let mut out = Vec::new();
        for (path, item) in s["paths"].as_object().expect("paths is an object") {
            for verb in HTTP_VERBS {
                if let Some(op) = item.get(*verb) {
                    out.push((path.clone(), (*verb).to_owned(), op.clone()));
                }
            }
        }
        assert!(!out.is_empty(), "the document declares no operations");
        out
    }

    fn schema(name: &str) -> serde_json::Value {
        spec()["components"]["schemas"][name].clone()
    }

    /// The `enum` member list of a named schema, as strings.
    fn schema_enum(name: &str) -> Vec<String> {
        schema(name)["enum"]
            .as_array()
            .unwrap_or_else(|| panic!("schema {name} has no enum"))
            .iter()
            .map(|v| v.as_str().expect("enum members are strings").to_owned())
            .collect()
    }

    /// What serde actually writes for a value.
    fn wire<T: serde::Serialize>(v: &T) -> String {
        serde_json::to_value(v)
            .expect("serialises")
            .as_str()
            .expect("these enums serialise as strings")
            .to_owned()
    }

    #[test]
    fn the_document_is_a_well_formed_openapi_3_1_spec() {
        let s = spec();
        assert_eq!(s["openapi"], "3.1.0");
        for field in ["title", "version", "description", "summary"] {
            assert!(
                s["info"][field]
                    .as_str()
                    .is_some_and(|v| !v.trim().is_empty()),
                "info.{field} is missing or empty"
            );
        }
        assert!(s["servers"].as_array().is_some_and(|a| !a.is_empty()));
        assert!(s["components"]["schemas"]
            .as_object()
            .is_some_and(|o| !o.is_empty()));
    }

    #[test]
    fn every_operation_has_a_unique_operation_id() {
        let mut seen = std::collections::HashSet::new();
        for (path, verb, op) in operations() {
            let id = op["operationId"]
                .as_str()
                .unwrap_or_else(|| panic!("{verb} {path} has no operationId"));
            assert!(
                seen.insert(id.to_owned()),
                "operationId {id} is used more than once; a generated client \
                 would produce two methods with the same name"
            );
        }
    }

    #[test]
    fn every_operation_is_described() {
        // Both fields, not just one. A summary alone gives a reader the verb
        // and nothing about what it costs them - which is where every
        // interesting property of this API lives.
        for (path, verb, op) in operations() {
            for field in ["summary", "description"] {
                assert!(
                    op[field].as_str().is_some_and(|v| !v.trim().is_empty()),
                    "{verb} {path} has no {field}"
                );
            }
        }
    }

    #[test]
    fn every_successful_response_carries_an_example() {
        // Except 204, which has no body. An example is what turns a schema
        // into something a reader can paste, and it is the field most often
        // skipped.
        for (path, verb, op) in operations() {
            for (code, response) in op["responses"].as_object().expect("responses") {
                if !code.starts_with('2') || code == "204" {
                    continue;
                }
                let content = response["content"]
                    .as_object()
                    .unwrap_or_else(|| panic!("{verb} {path} {code} has no content"));
                assert!(
                    content.values().any(|c| c.get("example").is_some()),
                    "{verb} {path} {code} has no example"
                );
            }
        }
    }

    #[test]
    fn authenticated_operations_document_401_and_public_ones_do_not() {
        for (path, verb, op) in operations() {
            let public = op
                .get("security")
                .and_then(|s| s.as_array())
                .is_some_and(std::vec::Vec::is_empty);
            let has_401 = op["responses"].get("401").is_some();
            if public {
                assert!(
                    !has_401,
                    "{verb} {path} declares no security and documents a 401, \
                     which tells a reader to send a credential that is not read"
                );
            } else {
                assert!(
                    has_401,
                    "{verb} {path} needs a credential and documents no 401"
                );
            }
        }
    }

    #[test]
    fn member_paths_document_a_404() {
        // A path with an id in it can name something that is not there, or
        // belongs to another tenant - which this API answers identically, on
        // purpose.
        //
        // Three exemptions, and all three are the same idea: a 404 is itself
        // information, and on these routes it is information worth denying.
        //
        // - `PUT /secrets/{name}` creates, so the name does not have to exist.
        // - `/.well-known/revocations/{jti}` answers `revoked: false` for a
        //   jti it has never seen. A 404 would tell an unauthenticated caller
        //   which Attestation Results exist.
        // - `POST /secrets/{name}/release` answers **403 for every failure**,
        //   a missing secret included. Its own SECURITY comment gives the
        //   reason: distinguishing the ten conditions would let an attacker
        //   probe policies, tenants and secret names one request at a time.
        //   This test found the omission and the specification was right -
        //   which is the outcome a rule with written exemptions is for.
        const EXEMPT: &[(&str, &str)] = &[
            // Answers 409 for every key, owned or not, known or not, since
            // audit H6 (2026-10-03): it never looks the key up in OKMS, so it
            // has no 404 to give, and a caller who does not own the key gets
            // 403 first.
            ("/api/v1/kms/keys/{keyName}/rotate", "post"),
            ("/api/v1/secrets/{name}", "put"),
            ("/.well-known/revocations/{jti}", "get"),
            ("/api/v1/secrets/{name}/release", "post"),
            // The same handler, on the path an enclave can reach. Mounted on
            // 2026-09-16 and added to the specification with it; this list was
            // not extended, so the rule started failing on a route that has
            // exactly the reason for exemption the line above it has. Listing
            // the two paths separately is deliberate - they are two entries in
            // the document, and an exemption that matched by suffix would
            // quietly cover a future route nobody meant to exempt.
            ("/v1/secrets/{name}/release", "post"),
            // The certificate lookup, for the same reason as the jti one and
            // one more that is specific to it: `agent_certificates` holds
            // *every* certificate this PKI has issued, not only the revoked
            // ones, so a 404 for an unknown serial would answer "is this one
            // of yours" to anybody who asks. `not_listed` is the answer for a
            // serial we never issued and for one we issued and have not
            // revoked, and the two are byte for byte identical.
            ("/.well-known/revocations/certificates/{serial}", "get"),
            // A PUT that publishes: the firmware does not have to exist, and
            // its address is the hash of the body it carries (2026-10-05).
            ("/api/v1/firmware/{sha256}", "put"),
            // A PUT that records: the bundle of a measurement need not have
            // been recorded before, the record is what it creates
            // (2026-10-30, lot TRANSPARENCY).
            ("/api/v1/decision-plane/bundles/{measurement}", "put"),
            // An enclave's attestation history answers 200 with an empty list
            // for an id it holds no record of, the tenant's or another's
            // (`enclaves::enclave_history`): it has no 404 to give. The
            // specification documented one until the review of 2026-10-10.
            ("/api/v1/enclaves/{id}/history", "get"),
            // A capture's presence answers 200 `held: false` for a digest it
            // does not hold, and its PUT creates it (TCB-POSTURE Q9d).
            ("/api/v1/tcb/watch/captures/{capture}", "get"),
            ("/api/v1/tcb/watch/captures/{capture}", "put"),
        ];
        for (path, verb, op) in operations() {
            if !path.contains('{') || EXEMPT.contains(&(path.as_str(), verb.as_str())) {
                continue;
            }
            assert!(
                op["responses"].get("404").is_some(),
                "{verb} {path} addresses one resource and documents no 404"
            );
        }
    }

    #[test]
    fn every_tag_used_is_declared() {
        let declared: std::collections::HashSet<String> = spec()["tags"]
            .as_array()
            .expect("tags")
            .iter()
            .map(|t| t["name"].as_str().expect("tag name").to_owned())
            .collect();
        for (path, verb, op) in operations() {
            for tag in op["tags"].as_array().expect("every operation is tagged") {
                let tag = tag.as_str().expect("tag is a string");
                assert!(
                    declared.contains(tag),
                    "{verb} {path} uses the undeclared tag {tag}, so it would \
                     render in a group with no description"
                );
            }
        }
    }

    #[test]
    fn the_documented_enums_are_what_serde_writes() {
        use occam_shared::types::{EnclaveStatus, TcbStatus, TeeType};

        // Each list is checked for exhaustiveness by a match below, so adding
        // a variant to one of these enums fails this test rather than quietly
        // producing a value the spec does not mention.
        let tee = [
            TeeType::SevSnp,
            TeeType::Tdx,
            TeeType::NvidiaB300Cc,
            TeeType::AmdMi300x,
            TeeType::SevSnpWithNvidiaGpu,
            TeeType::TdxWithNvidiaGpu,
        ];
        for t in &tee {
            match t {
                TeeType::SevSnp
                | TeeType::Tdx
                | TeeType::NvidiaB300Cc
                | TeeType::AmdMi300x
                | TeeType::SevSnpWithNvidiaGpu
                | TeeType::TdxWithNvidiaGpu => {}
            }
        }
        assert_eq!(
            schema_enum("TeeType"),
            tee.iter().map(wire).collect::<Vec<_>>(),
            "TeeType uses SCREAMING_SNAKE_CASE; the spec must say exactly that"
        );

        let tcb = [
            TcbStatus::UpToDate,
            TcbStatus::SwHardeningNeeded,
            TcbStatus::ConfigurationNeeded,
            TcbStatus::ConfigurationAndSwHardeningNeeded,
            TcbStatus::OutOfDate,
            TcbStatus::Revoked,
            TcbStatus::Unknown,
            TcbStatus::NotPublished,
        ];
        for t in &tcb {
            match t {
                TcbStatus::UpToDate
                | TcbStatus::SwHardeningNeeded
                | TcbStatus::ConfigurationNeeded
                | TcbStatus::ConfigurationAndSwHardeningNeeded
                | TcbStatus::OutOfDate
                | TcbStatus::Revoked
                | TcbStatus::Unknown
                | TcbStatus::NotPublished => {}
            }
        }
        assert_eq!(
            schema_enum("TcbStatus"),
            tcb.iter().map(wire).collect::<Vec<_>>(),
            "TcbStatus has no rename_all, so it is PascalCase on the wire - \
             the docs said SWHardeningNeeded, which serde never writes"
        );

        let statuses = [
            EnclaveStatus::Enrolled,
            EnclaveStatus::Verified,
            EnclaveStatus::Stale,
            EnclaveStatus::Revoked,
        ];
        for s in &statuses {
            match s {
                EnclaveStatus::Enrolled
                | EnclaveStatus::Verified
                | EnclaveStatus::Stale
                | EnclaveStatus::Revoked => {}
            }
        }
        assert_eq!(
            schema_enum("EnclaveStatus"),
            statuses.iter().map(wire).collect::<Vec<_>>()
        );
    }

    /// The derived enclave roles of the listings (ENC-ROLE, 2026-10-21): the
    /// spec's enum is what serde writes, every role in `EnclaveRole::ALL`.
    #[test]
    fn the_documented_enclave_roles_are_what_serde_writes() {
        use occam_shared::enclave_role::EnclaveRole;

        for r in EnclaveRole::ALL {
            match r {
                EnclaveRole::K8sNode
                | EnclaveRole::CvmImage
                | EnclaveRole::CvmChImage
                | EnclaveRole::CvmNovaImage
                | EnclaveRole::CvmNova
                | EnclaveRole::CvmAgent
                | EnclaveRole::DiskBoundNode
                | EnclaveRole::Lab
                | EnclaveRole::Unknown => {}
            }
        }
        assert_eq!(
            schema_enum("EnclaveRole"),
            EnclaveRole::ALL.iter().map(wire).collect::<Vec<_>>()
        );
    }

    /// The derived key custody of the enclave listing (lot 9, 2026-11-01):
    /// the spec's enum is what serde writes, every mode in
    /// `KeyCustodyMode::ALL`.
    #[test]
    fn the_documented_key_custody_modes_are_what_serde_writes() {
        use crate::rest::key_custody::KeyCustodyMode;

        for m in KeyCustodyMode::ALL {
            match m {
                KeyCustodyMode::Customer
                | KeyCustodyMode::Split
                | KeyCustodyMode::Whole
                | KeyCustodyMode::None => {}
            }
        }
        assert_eq!(
            schema_enum("KeyCustodyMode"),
            KeyCustodyMode::ALL.iter().map(wire).collect::<Vec<_>>()
        );
    }

    /// The firmware link of an enclave's measurement (ENCLAVE-PAGE,
    /// 2026-11-28): the spec's enum is what serde writes, every value in
    /// `FirmwareLink::ALL`.
    #[test]
    fn the_documented_firmware_links_are_what_serde_writes() {
        use crate::rest::enclave_measurement::FirmwareLink;

        for l in FirmwareLink::ALL {
            match l {
                FirmwareLink::Published
                | FirmwareLink::NotPublished
                | FirmwareLink::NotRecorded
                | FirmwareLink::NotWhitelisted
                | FirmwareLink::NoMeasurement => {}
            }
        }
        assert_eq!(
            schema_enum("FirmwareLink"),
            FirmwareLink::ALL.iter().map(wire).collect::<Vec<_>>()
        );
    }

    /// Where a published firmware stands (FW-RETIRE, 2026-11-28): the
    /// spec's enum is what serde writes, every value in
    /// `FirmwareStatus::ALL`.
    #[test]
    fn the_documented_firmware_statuses_are_what_serde_writes() {
        use crate::rest::firmware_usage::FirmwareStatus;

        for s in FirmwareStatus::ALL {
            match s {
                FirmwareStatus::InService | FirmwareStatus::SupersededInUse | FirmwareStatus::SupersededUnused => {}
            }
        }
        assert_eq!(
            schema_enum("FirmwareStatus"),
            FirmwareStatus::ALL.iter().map(wire).collect::<Vec<_>>()
        );
    }

    /// Split out of the test above when `superseded` (2026-09-28) took it
    /// over clippy's hundred-line limit: the same check, for the reasons.
    #[test]
    fn the_documented_revocation_reasons_are_what_serde_writes() {
        use occam_shared::types::RevocationReason;

        let reasons = [
            RevocationReason::AdminRevoked,
            RevocationReason::TcbOutOfDate,
            RevocationReason::TcbRevoked,
            RevocationReason::StaleHeartbeat,
            RevocationReason::PolicyViolation,
            RevocationReason::Superseded,
        ];
        for r in &reasons {
            match r {
                RevocationReason::AdminRevoked
                | RevocationReason::TcbOutOfDate
                | RevocationReason::TcbRevoked
                | RevocationReason::StaleHeartbeat
                | RevocationReason::PolicyViolation
                | RevocationReason::Superseded => {}
            }
        }
        assert_eq!(
            schema_enum("RevocationReason"),
            reasons.iter().map(wire).collect::<Vec<_>>()
        );
    }

    /// The refusal codes are documented as serde writes them, in
    /// `FailCode::ALL`'s order, wherever a code is served or filtered on.
    ///
    /// The two record schemas, the agent's answer and the listing's filter
    /// all point at that one enum (F-CODES, 2026-10-06). `ALL` itself is held
    /// to the enum's variants by occam-shared's own test.
    #[test]
    fn the_documented_fail_codes_are_what_serde_writes() {
        use occam_shared::fail_code::FailCode;

        assert_eq!(
            schema_enum("FailCode"),
            FailCode::ALL.iter().map(wire).collect::<Vec<_>>(),
            "a client branches on these words: the document and serde must agree"
        );
        let code_ref = serde_json::json!("#/components/schemas/FailCode");
        let doc = spec();
        for name in ["Attestation", "HistoryEntry", "AttestResponse"] {
            let property = &doc["components"]["schemas"][name]["properties"]["fail_code"];
            let refs: Vec<&serde_json::Value> = property["oneOf"]
                .as_array()
                .unwrap_or_else(|| panic!("{name}.fail_code is not a nullable FailCode: {property}"))
                .iter()
                .filter_map(|v| v.get("$ref"))
                .collect();
            assert_eq!(refs, [&code_ref], "{name}.fail_code: {property}");
        }
        let listing = &doc["paths"]["/api/v1/attestations"]["get"]["parameters"];
        let filter = listing
            .as_array()
            .and_then(|params| params.iter().find(|p| p["name"] == "fail_code"))
            .unwrap_or_else(|| panic!("GET /attestations documents no fail_code filter: {listing}"));
        assert_eq!(filter["schema"]["$ref"], code_ref, "{filter}");
    }

    /// The public revocation answer says the same two words in the document
    /// and on the wire.
    ///
    /// Its own test rather than a line in the one above, which is already at
    /// clippy's hundred-line limit - the isolation-mode test was split out
    /// for the same reason.
    ///
    /// This enum is the only place the product tells a third party "we have
    /// not revoked this" without telling it "this is good", and the whole
    /// distinction lives in the two strings. A rename on one side and not the
    /// other would leave a Relying Party matching on a value it never
    /// receives - which, written the obvious way, fails open.
    #[test]
    fn the_public_revocation_verdict_is_spelled_the_same_on_both_sides() {
        use super::revocations::RevocationVerdict;

        let verdicts = [RevocationVerdict::Revoked, RevocationVerdict::NotListed];
        // Exhaustive by construction: a third variant stops compiling here
        // before it can reach a Relying Party undocumented.
        for v in &verdicts {
            match v {
                RevocationVerdict::Revoked | RevocationVerdict::NotListed => {}
            }
        }
        assert_eq!(
            schema_enum("RevocationVerdict"),
            verdicts.iter().map(wire).collect::<Vec<_>>(),
            "the document and serde must agree on the two words a Relying \
             Party branches on"
        );
        // And the boolean beside it is derived from the verdict, never
        // written next to it.
        assert!(RevocationVerdict::Revoked.is_revoked());
        assert!(!RevocationVerdict::NotListed.is_revoked());
    }

    /// The document, the serialiser and the database CHECK must agree on how
    /// a measurement's provenance is spelled.
    ///
    /// Three copies of one vocabulary: this enum, the `enum` in the spec, and
    /// `mrenclave_whitelist_source` in the schema's migration. A divergence
    /// here is not a validation error - the INSERT fails on a constraint
    /// naming a value the API believed was legal, which reads as a database
    /// fault. All three are compared below.
    #[test]
    fn the_spec_and_serde_spell_a_measurement_source_the_same_way() {
        use super::mrenclaves::MeasurementSource;

        let sources = [
            MeasurementSource::Build,
            MeasurementSource::Observed,
            MeasurementSource::Imported,
        ];
        // Exhaustive by construction: adding a variant stops compiling here
        // before it can reach the document out of step with it.
        for s in &sources {
            match s {
                MeasurementSource::Build
                | MeasurementSource::Observed
                | MeasurementSource::Imported => {}
            }
        }
        assert_eq!(
            schema_enum("MeasurementSource"),
            sources.iter().map(wire).collect::<Vec<_>>()
        );
        let table = occam_shared::schema_fixture::create_table(occam_shared::schema_fixture::SCHEMA, "mrenclave_whitelist");
        let check = table
            .lines()
            .find(|l| l.trim_start().starts_with("CONSTRAINT mrenclave_whitelist_source "))
            .expect("the CHECK on the source");
        assert_eq!(check.matches("::text").count(), sources.len(), "{check}");
        for s in &sources {
            assert!(check.contains(&format!("'{}'::text", wire(s))), "{check} lacks {}", wire(s));
        }

        // And the default the document advertises is the one the code applies.
        // `observed` is the weaker claim on purpose; a default of `build`
        // would let an unannotated approval wear the stronger label.
        assert_eq!(
            schema("AddMrenclaveRequest")["properties"]["source"]["default"].as_str(),
            Some(wire(&MeasurementSource::Observed).as_str())
        );
    }

    /// Split out of the test above, which crossed clippy's hundred-line
    /// limit when this was added to it.
    #[test]
    fn a_policy_and_a_report_spell_an_isolation_mode_the_same_way() {
        // If those two spellings ever diverge, a policy allowing `multi_gpu`
        // stops matching a set of GPUs - so the spec, the serialiser and the
        // report tag are compared here together. Two kinds since lot
        // B300-07/08 removed MIG (D3).
        let kinds = [
            occam_shared::GpuIsolationKind::Dedicated,
            occam_shared::GpuIsolationKind::MultiGpu,
        ];
        for k in &kinds {
            match k {
                occam_shared::GpuIsolationKind::Dedicated | occam_shared::GpuIsolationKind::MultiGpu => {}
            }
        }
        assert_eq!(
            schema_enum("GpuIsolationKind"),
            kinds.iter().map(wire).collect::<Vec<_>>()
        );
        let report_tag = serde_json::to_value(occam_shared::GpuIsolationMode::Dedicated)
            .expect("a mode serialises");
        assert_eq!(
            report_tag["mode"].as_str(),
            Some(occam_shared::GpuIsolationKind::Dedicated.as_str()),
            "a policy and a report must spell an isolation mode the same way"
        );
    }

    /// The GPU models a policy may list are documented as serde writes them:
    /// `B300` alone since lot B300-07/08 (the user's decision of 2026-10-13),
    /// and every policy schema's `gpu_allowed_models` names that enum.
    #[test]
    fn the_documented_gpu_models_are_what_serde_writes() {
        let models = [occam_shared::GpuModel::B300];
        for m in &models {
            match m {
                occam_shared::GpuModel::B300 => {}
            }
        }
        assert_eq!(schema_enum("GpuModel"), models.iter().map(wire).collect::<Vec<_>>());
        let s = spec();
        for schema in ["Policy", "CreatePolicyRequest", "UpdatePolicyRequest"] {
            assert_eq!(
                s["components"]["schemas"][schema]["properties"]["gpu_allowed_models"]["items"]["$ref"],
                "#/components/schemas/GpuModel",
                "{schema}"
            );
        }
    }

    /// A tenant CA rotation's two modes (2026-10-06) are documented as serde
    /// writes them, and the request schema refuses any other field, as
    /// `RotateRequest`'s `deny_unknown_fields` does.
    #[test]
    fn the_documented_rotation_modes_are_what_serde_writes() {
        use occam_shared::ca_rotation::RotationMode;

        let modes = [RotationMode::Planned, RotationMode::Compromise];
        for m in &modes {
            match m {
                RotationMode::Planned | RotationMode::Compromise => {}
            }
        }
        assert_eq!(
            schema_enum("RotationMode"),
            modes.iter().map(wire).collect::<Vec<_>>()
        );
        assert_eq!(
            schema("RotateCaRequest")["additionalProperties"],
            serde_json::Value::Bool(false)
        );
    }

    #[test]
    fn every_error_code_the_enum_can_emit_is_documented() {
        use occam_shared::OccamErrorCode;
        let all = [
            OccamErrorCode::MalformedQuote,
            OccamErrorCode::CertExpiredOrRevoked,
            OccamErrorCode::TenantMismatch,
            OccamErrorCode::InsufficientRole,
            OccamErrorCode::EnclaveNotFound,
            OccamErrorCode::AlreadyEnrolled,
            OccamErrorCode::MrenclaveNotWhitelisted,
            OccamErrorCode::TcbNonCompliant,
            OccamErrorCode::PolicyViolation,
            OccamErrorCode::EnclaveRevoked,
            OccamErrorCode::RateLimited,
            OccamErrorCode::KmsUnavailable,
            OccamErrorCode::DuplicateKmsKey,
            OccamErrorCode::ValidationFailed,
            OccamErrorCode::ResourceNotFound,
            OccamErrorCode::AuditUnavailable,
            OccamErrorCode::PolicyRetired,
            OccamErrorCode::EnrolmentCredentialRefused,
        ];
        for c in &all {
            match c {
                OccamErrorCode::MalformedQuote
                | OccamErrorCode::CertExpiredOrRevoked
                | OccamErrorCode::TenantMismatch
                | OccamErrorCode::InsufficientRole
                | OccamErrorCode::EnclaveNotFound
                | OccamErrorCode::AlreadyEnrolled
                | OccamErrorCode::MrenclaveNotWhitelisted
                | OccamErrorCode::TcbNonCompliant
                | OccamErrorCode::PolicyViolation
                | OccamErrorCode::EnclaveRevoked
                | OccamErrorCode::RateLimited
                | OccamErrorCode::KmsUnavailable
                | OccamErrorCode::DuplicateKmsKey
                | OccamErrorCode::ValidationFailed
                | OccamErrorCode::ResourceNotFound
                | OccamErrorCode::AuditUnavailable
                | OccamErrorCode::PolicyRetired
                | OccamErrorCode::EnrolmentCredentialRefused => {}
            }
        }
        let documented = spec()["components"]["schemas"]["Error"]["properties"]["error_code"]
            ["enum"]
            .as_array()
            .expect("error_code has an enum")
            .iter()
            .map(|v| v.as_str().expect("string").to_owned())
            .collect::<Vec<_>>();
        // Display and the serde rename are written out separately in
        // types.rs, so compare against Display: if the two ever disagree the
        // enum ships a code that serialises one way and prints another.
        assert_eq!(
            documented,
            all.iter()
                .map(std::string::ToString::to_string)
                .collect::<Vec<_>>(),
            "the Error schema must list every code the service can emit"
        );
    }

    /// API-4 (review of 2026-12-05): the three listings that used to be a
    /// fixed window page now, and so does the secrets' (which answered every
    /// row in one body); the document states each one's default
    /// and maximum as the handler applies them. To watch it fail: change
    /// one constant, or one `page_params` call of `tools/gen-openapi.py`.
    #[test]
    fn the_capped_listings_document_their_page_bounds() {
        let s = spec();
        for (path, default, max) in [
            ("/api/v1/pki/certs", super::pki::CERT_LIST_LIMIT, super::pki::CERT_LIST_MAX),
            ("/api/v1/pki/certificates", super::pki::CERT_LIST_LIMIT, super::pki::CERT_LIST_MAX),
            ("/api/v1/revocations", super::revocations::REVOCATION_LIST_LIMIT, super::revocations::REVOCATION_LIST_MAX),
            (
                "/api/v1/enrolment-credentials",
                super::enrolment_credentials::CREDENTIAL_LIST_LIMIT,
                super::enrolment_credentials::CREDENTIAL_LIST_MAX,
            ),
            ("/api/v1/secrets", super::secrets::SECRET_LIST_LIMIT, super::secrets::SECRET_LIST_MAX),
        ] {
            let params = s["paths"][path]["get"]["parameters"].as_array().expect("query parameters");
            let limit = &params.iter().find(|p| p["name"] == "limit").unwrap_or_else(|| panic!("{path}: no limit"))["schema"];
            assert_eq!(limit["default"].as_i64(), Some(default), "{path}");
            assert_eq!(limit["maximum"].as_i64(), Some(max), "{path}");
            assert!(params.iter().any(|p| p["name"] == "offset"), "{path}: no offset");
        }
        for schema in ["RevocationList", "EnrolmentCredentialList", "SecretList"] {
            let required = &s["components"]["schemas"][schema]["required"];
            for key in ["data", "total", "offset", "limit"] {
                assert!(required.as_array().expect("required").iter().any(|k| k == key), "{schema}: {key}");
            }
        }
        // The SDK pages with 100 rows: within every maximum.
        const { assert!(super::pki::CERT_LIST_MAX >= 100 && super::revocations::REVOCATION_LIST_MAX >= 100) };
        const { assert!(super::enrolment_credentials::CREDENTIAL_LIST_MAX >= 100) };
        const { assert!(super::secrets::SECRET_LIST_MAX >= 100) };
    }

    #[test]
    fn the_documented_defaults_are_the_code_s_defaults() {
        // Read from the serde default functions themselves rather than
        // retyped, which is the only version of this test worth having.
        let s = spec();
        let limit = &s["paths"]["/api/v1/policies"]["get"]["parameters"];
        let documented_limit = limit
            .as_array()
            .expect("query parameters")
            .iter()
            .find(|p| p["name"] == "limit")
            .expect("limit is documented")["schema"]["default"]
            .as_i64()
            .expect("a number");
        assert_eq!(documented_limit, super::policies::default_limit());

        // The audit trail pages by its own default and cap (100 and 200), and
        // the document said 50 until 2026-09-29.
        let audit_limit = s["paths"]["/api/v1/audit"]["get"]["parameters"]
            .as_array()
            .expect("query parameters")
            .iter()
            .find(|p| p["name"] == "limit")
            .expect("the audit limit is documented")["schema"]
            .clone();
        assert_eq!(audit_limit["default"].as_u64(), Some(super::audit::default_limit()));
        assert_eq!(audit_limit["maximum"].as_u64(), Some(super::audit::AUDIT_LIMIT_MAX));

        let policy = &s["components"]["schemas"]["CreatePolicyRequest"]["properties"];
        assert_eq!(
            policy["attestation_ttl_secs"]["default"].as_i64(),
            Some(i64::from(super::policies::default_attestation_ttl()))
        );
        assert_eq!(
            policy["cert_ttl_secs"]["default"].as_i64(),
            Some(i64::from(super::policies::default_cert_ttl()))
        );
        let tcb_policy = super::policies::default_tcb_policy();
        assert_eq!(
            s["components"]["schemas"]["TcbPolicy"]["default"].as_str(),
            Some(tcb_policy.as_str())
        );
        // No default for the region, and the spec must not invent one: the
        // code falls back to the service's own region, which no document can
        // state. It said "GRA" until 2026-09-23.
        assert!(
            s["components"]["schemas"]["CreateTenantRequest"]["properties"]["region"]
                .get("default")
                .is_none(),
            "CreateTenantRequest.region has no default: absent means the service's region"
        );

        // These two default to *true*, which is the unusual direction for a
        // boolean and therefore the one worth pinning: a spec that said
        // `false` would describe a policy that requires neither CC mode nor
        // co-attestation unless asked, which is not what the column does.
        assert_eq!(
            policy["gpu_cc_mode_required"]["default"].as_bool(),
            Some(super::policies::default_gpu_cc_mode_required())
        );
        assert_eq!(
            policy["gpu_co_attestation_required"]["default"].as_bool(),
            Some(super::policies::default_gpu_co_attestation_required())
        );
        // `true` since 2026-09-24, and the one default here that is an
        // anti-host property: a spec still saying `false` would tell a tenant
        // that a policy created without the field accepts whole secrets.
        assert_eq!(
            policy["require_split_secret"]["default"].as_bool(),
            Some(super::policies::default_require_split_secret())
        );
        // `PUT` keeps the stored value when the field is absent, so the
        // update schema must document no default at all.
        assert!(
            s["components"]["schemas"]["UpdatePolicyRequest"]["properties"]
                ["require_split_secret"]
                .get("default")
                .is_none(),
            "UpdatePolicyRequest.require_split_secret has no default: absent keeps the stored value"
        );
        // `false` since the field exists (2026-09-25), from the one shared
        // function; and, like the split, no default on `PUT`.
        assert_eq!(
            policy["require_measured_root"]["default"].as_bool(),
            Some(super::policies::default_require_measured_root())
        );
        assert!(
            s["components"]["schemas"]["UpdatePolicyRequest"]["properties"]
                ["require_measured_root"]
                .get("default")
                .is_none(),
            "UpdatePolicyRequest.require_measured_root has no default: absent keeps the stored value"
        );
        // Lot B300-07/08: the three GPU switches, documented with the shared
        // defaults on POST and with none on PUT, where absent keeps the
        // stored value.
        assert_eq!(
            policy["gpu_dev_mode_refused"]["default"].as_bool(),
            Some(super::policies::default_gpu_dev_mode_refused())
        );
        assert_eq!(
            policy["gpu_constrained"]["default"].as_bool(),
            Some(super::policies::default_gpu_constrained())
        );
        assert_eq!(
            policy["gpu_min_count"]["default"].as_u64(),
            Some(u64::from(super::policies::default_gpu_min_count()))
        );
        assert_eq!(
            policy["gpu_min_count"]["maximum"].as_u64(),
            Some(u64::from(occam_shared::policy_rules::GPU_MIN_COUNT_MAX))
        );
        for field in ["gpu_dev_mode_refused", "gpu_constrained", "gpu_min_count"] {
            assert!(
                s["components"]["schemas"]["UpdatePolicyRequest"]["properties"][field]
                    .get("default")
                    .is_none(),
                "UpdatePolicyRequest.{field} has no default: absent keeps the stored value"
            );
        }
    }

    /// `result_lifetime` is one value wherever a reader meets it
    /// (2026-10-06): served by the discovery document and the EAT profile as
    /// `well_known::result_lifetime` writes it, with no `token_lifetime_secs`
    /// beside it (a literal 3600 until then); stated by the OpenAPI
    /// document's `ResultLifetime` schema and both examples; and the bounds
    /// the policy and result schemas document are its range.
    #[tokio::test]
    async fn the_result_lifetime_is_one_value_in_every_document() {
        let code = well_known::result_lifetime();
        for path in ["/.well-known/attestation-service", "/eat/profile/v2"] {
            let response = public_router()
                .oneshot(
                    Request::builder()
                        .method(Method::GET)
                        .uri(path)
                        .body(Body::empty())
                        .expect("request builds"),
                )
                .await
                .expect("the router answers");
            let body = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .expect("a body");
            let served: serde_json::Value = serde_json::from_slice(&body).expect("JSON");
            assert_eq!(served["result_lifetime"], code, "{path}");
            assert!(served.get("token_lifetime_secs").is_none(), "{path}");
        }
        let s = spec();
        let documented = &s["components"]["schemas"]["ResultLifetime"]["properties"];
        let example = |path: &str| {
            s["paths"][path]["get"]["responses"]["200"]["content"]["application/json"]["example"]
                ["result_lifetime"]
                .clone()
        };
        for key in ["min_secs", "max_secs", "default_secs"] {
            assert_eq!(documented[key]["const"], code[key], "ResultLifetime.{key}");
            assert_eq!(example("/.well-known/attestation-service")[key], code[key], "discovery {key}");
            assert_eq!(example("/eat/profile/v2")[key], code[key], "profile {key}");
        }
        let range = (code["min_secs"].clone(), code["max_secs"].clone());
        for (schema, field) in [
            ("CreatePolicyRequest", "attestation_ttl_secs"),
            ("UpdatePolicyRequest", "attestation_ttl_secs"),
            ("AttestResponse", "ttl_secs"),
        ] {
            let p = &s["components"]["schemas"][schema]["properties"][field];
            assert_eq!((p["minimum"].clone(), p["maximum"].clone()), range, "{schema}.{field}");
        }
    }

    #[test]
    fn no_response_carries_a_secret_except_the_one_that_exists_to() {
        // The shape of OVPN's psk-absent-from-every-response test, and the
        // reason to have it is the same: a secret that leaks into a schema
        // leaks into every generated client, every rendered doc page and
        // every example somebody copies.
        //
        // `releaseSecret` is the single exemption, because returning the
        // secret is what the endpoint is for.
        const SECRET_FIELDS: &[&str] = &["value_b64", "private_key", "plaintext", "psk"];

        for (path, verb, op) in operations() {
            let id = op["operationId"].as_str().unwrap_or_default().to_owned();
            if id == "releaseSecret" {
                continue;
            }
            let rendered = op["responses"].to_string();
            for field in SECRET_FIELDS {
                assert!(
                    !rendered.contains(field),
                    "{verb} {path} ({id}) mentions {field} in a response"
                );
            }
        }

        // And it must be marked write-only where it is accepted, so a
        // generator does not put it in a response model.
        assert_eq!(
            schema("StoreSecretRequest")["properties"]["value_b64"]["writeOnly"],
            serde_json::Value::Bool(true),
            "the stored secret must be writeOnly"
        );
    }

    #[test]
    fn no_example_anywhere_contains_a_plausible_secret() {
        // Separate from the test above on purpose. A schema can be clean
        // while an example pastes a real-looking key next to it, and the
        // example is the part a reader copies. The release endpoint's own
        // example uses a placeholder rather than base64.
        let rendered = OPENAPI.to_lowercase();
        for marker in [
            "begin rsa private key",
            "begin private key",
            "begin ec private key",
        ] {
            assert!(
                !rendered.contains(marker),
                "an example in openapi.json contains {marker}"
            );
        }
        // The release endpoint documents two response forms, and the example
        // must show the protected one. Illustrating the cleartext form would
        // make the compatibility path look like the intended one, which is
        // the opposite of what the release guide says.
        let doc = spec();
        let example = &doc["paths"]["/api/v1/secrets/{name}/release"]["post"]["responses"]["200"]
            ["content"]["application/json"]["example"];
        assert!(
            example["wrapped"].is_object(),
            "the release example must show the wrapped form"
        );
        assert!(
            example["value_b64"].is_null(),
            "the release example must not show a cleartext secret"
        );

        // And wherever a cleartext secret does appear in an example anywhere
        // in the document, it has to be a placeholder rather than base64 that
        // reads as real key material.
        let needle = "value_b64\":\"";
        for (path, verb, op) in operations() {
            let rendered = op.to_string();
            if let Some(i) = rendered.find(needle) {
                let tail = &rendered[i + needle.len()..];
                assert!(
                    tail.starts_with('<'),
                    "{verb} {path} shows a value_b64 that is not a placeholder"
                );
            }
        }
    }

    // ── The documents of 2026-10-12, frozen before the B300 work (B300-02) ──
    //
    // The discovery document and the EAT profile v2, as the public router
    // serves them for `test_state` (issuer https://cp.test.invalid, region
    // `test`, signer `okms`). Each value was written from
    // `well_known.rs` and seen green on 5913b93a; never edited. Held key by
    // key on today's keys, each to exactly its value: a key may be added (P4),
    // none removed or changed. `version` (the crate's, which a release moves)
    // and `tee_types_refused` (decision Q-17 removes NVIDIA_B100_CC) are held
    // by the unfrozen test after them, not here.

    /// `GET path` on the public router: the status, the two headers, the body.
    async fn served(path: &str) -> (StatusCode, String, String, serde_json::Value) {
        let response = public_router()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(path)
                    .body(Body::empty())
                    .expect("request builds"),
            )
            .await
            .expect("the router answers");
        let status = response.status();
        let header = |name: axum::http::header::HeaderName| {
            response
                .headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_owned()
        };
        let content_type = header(axum::http::header::CONTENT_TYPE);
        let cache_control = header(axum::http::header::CACHE_CONTROL);
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .expect("a body");
        (status, content_type, cache_control, serde_json::from_slice(&body).expect("JSON"))
    }

    #[tokio::test]
    async fn the_discovery_document_is_frozen_but_for_version_and_the_refused_types() {
        let (status, content_type, cache_control, doc) =
            served("/.well-known/attestation-service").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(content_type, "application/json");
        assert_eq!(cache_control, "public, max-age=3600");
        let frozen = serde_json::json!({
            "name": "oCCAM Attestation Service",
            "issuer": "https://cp.test.invalid",
            "region": "test",
            "jwks_uri": "https://cp.test.invalid/.well-known/jwks.json",
            "revocation_uri": "https://cp.test.invalid/.well-known/revocations/{jti}",
            "eat_profile": "https://cp.test.invalid/eat/profile/v2",
            "jwt_algorithm": "ES256",
            "result_signer": "okms",
            "signer_evidence_uri": "https://cp.test.invalid/.well-known/signer-evidence",
            "signer_evidence_by_kid_uri": "https://cp.test.invalid/.well-known/signer-evidence?kid={kid}",
            "firmware_uri": "https://cp.test.invalid/.well-known/firmware",
            "audience": ["https://cp.test.invalid"],
            "tee_types_verified": ["SEV_SNP", "TDX"],
            // Contract change, the user's decision of 2026-10-13 (B300-03b): the
            // three types listed here on 2026-10-12 are refused since.
            "tee_types_unverified_gpu": [],
            "result_lifetime": well_known::result_lifetime(),
            "caveats": well_known::caveats("okms"),
            // Contract change, the user's decision of 2026-11-25: the public
            // repository, not this private one.
            "documentation": "https://github.com/ovh/occam-sdk"
        });
        for (key, value) in frozen.as_object().expect("an object") {
            assert_eq!(&doc[key], value, "discovery {key}");
        }
        assert_eq!(doc["version"].as_str(), Some(env!("CARGO_PKG_VERSION")));
    }

    /// TCB-POSTURE P3b: the decision plane's own posture is a key of the
    /// discovery document, `null` in `okms` mode; under `tee` each guest
    /// with its posture, this guest first.
    #[tokio::test]
    async fn the_discovery_document_names_the_decision_planes_posture() {
        let (_, _, _, doc) = served("/.well-known/attestation-service").await;
        assert!(doc.get("decision_plane_tcb_posture").is_some_and(serde_json::Value::is_null), "{doc}");
        let posture: occam_shared::tcb_baseline::TcbPosture = serde_json::from_value(serde_json::json!({
            "baseline": null, "generation": "Turin", "level": "lowest_of_committed_launch_signing",
            "verdict": "behind", "advisories": [{"id": "AMD-SB-3059", "status": "behind", "missing": {"snp": 8}}]
        }))
        .expect("a posture");
        let guests = [
            crate::result_signer::GuestPosture { kid: "a".into(), this_guest: true, tcb_posture: Some(posture) },
            crate::result_signer::GuestPosture { kid: "b".into(), this_guest: false, tcb_posture: None },
        ];
        let got = well_known::decision_plane_posture_document(Some(&guests));
        assert_eq!(got["guests"][0]["kid"], "a");
        assert_eq!(got["guests"][0]["this_guest"], true);
        assert_eq!(got["guests"][0]["tcb_posture"]["verdict"], "behind");
        assert!(got["guests"][1]["tcb_posture"].is_null(), "{got}");
        assert_eq!(got["floor"], "snp_tcb_floor");
        assert_eq!(got["judged_against"], "tcb_baseline");
        assert!(well_known::decision_plane_posture_document(None).is_null());
    }

    #[tokio::test]
    async fn the_eat_profile_v2_is_frozen() {
        let (status, content_type, cache_control, profile) = served("/eat/profile/v2").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(content_type, "application/json");
        assert_eq!(cache_control, "public, max-age=3600");
        let frozen = serde_json::json!({
            "profile": "https://cp.test.invalid/eat/profile/v2",
            "specification": "RFC 9711",
            "serialization": "JWT",
            "signing_algorithm": "ES256",
            "signature_encoding": "raw r||s, 64 bytes, base64url (not DER)",
            "key_discovery": "https://cp.test.invalid/.well-known/jwks.json",
            "nesting": false,
            "encryption": false,
            "unrecognized_claims": "must be ignored",
            "claims_required": ["iss", "sub", "jti", "iat", "nbf", "exp", "aud", "ueid", "eat_profile"],
            "claims_recommended": ["eat_nonce", "policy_result", "tee_type", "region", "tenant_id"],
            "ueid_type": "0x01 RAND, followed by the enclave UUID",
            "measurement": {
                "claim": "cpu_claims.measurement",
                "encoding": "lowercase hex of the whole digest",
                "length": concat!(
                    "96 hex characters (48 bytes, SHA-384) for SEV_SNP and TDX; ",
                    "64 (32 bytes, SHA-256) for a 32-byte value, today a GPU measurement"
                ),
                "comparison": "exact: equal only when the length and every byte are",
                "changes_from_v1": concat!(
                    "under v1 this was the first 32 bytes (64 hex) of a ",
                    "48-byte SEV-SNP or TDX measurement"
                )
            },
            "supersedes": "https://cp.test.invalid/eat/profile/v1",
            "result_lifetime": well_known::result_lifetime(),
            "revocation": {
                "uri": "https://cp.test.invalid/.well-known/revocations/{jti}",
                "note": concat!(
                    "the token lifetime is also the revocation window: a Relying Party that ",
                    "does not consult this list keeps accepting a revoked result until exp"
                )
            },
            "not_asserted": well_known::not_asserted("okms"),
            // Contract change, the user's decision of 2026-11-25 (as above).
            "documentation": "https://github.com/ovh/occam-sdk"
        });
        for (key, value) in frozen.as_object().expect("an object") {
            assert_eq!(&profile[key], value, "profile {key}");
        }
    }

    /// S-NONCEROW (the user's decision of 2026-12-13): the discovery document
    /// says what `eat_nonce_bound` means and what this deployment does with a
    /// Relying Party nonce the quote does not commit to (`accept` until
    /// `OCCAM_UNBOUND_RP_NONCE` says otherwise), and both EAT profiles
    /// describe the claim. Keys added; the frozen tests above are untouched.
    #[tokio::test]
    async fn the_discovery_and_the_profiles_describe_eat_nonce_bound() {
        let (_, _, _, doc) = served("/.well-known/attestation-service").await;
        assert_eq!(doc["eat_nonce_binding"], well_known::eat_nonce_binding());
        assert_eq!(doc["eat_nonce_binding"]["claim"], "eat_nonce_bound");
        assert_eq!(doc["eat_nonce_binding"]["unbound_nonce"], "accept");
        assert_eq!(
            well_known::eat_nonce_binding_for(occam_shared::attest_binding::UnboundNonce::Refuse)["unbound_nonce"],
            "refuse"
        );
        for path in ["/eat/profile/v2", "/eat/profile/v3"] {
            let (_, _, _, profile) = served(path).await;
            assert_eq!(profile["eat_nonce_bound"], well_known::eat_nonce_binding(), "{path}");
        }
        let s = spec();
        let documented = &s["components"]["schemas"]["DiscoveryDocument"]["properties"];
        assert!(documented.get("eat_nonce_binding").is_some(), "the OpenAPI document names the key");
        let request = &s["components"]["schemas"]["AttestRequest"]["properties"];
        assert!(request.get("binding_version").is_some(), "the OpenAPI document names binding_version");
    }

    /// TCB-POSTURE (P2): the discovery document names the floor this process
    /// reads and the embedded baseline, and both EAT profiles describe
    /// `cpu_claims.tcb_posture`. Keys added; the frozen tests above are
    /// untouched and still pass.
    #[tokio::test]
    async fn the_discovery_names_the_floor_and_the_baseline_and_the_profiles_the_posture() {
        let (_, _, _, doc) = served("/.well-known/attestation-service").await;
        assert_eq!(
            doc["snp_tcb_floor"],
            well_known::snp_tcb_floor_of(std::env::var("OCCAM_SNP_MIN_TCB").ok().as_deref())
        );
        let b = occam_shared::tcb_baseline::embedded().expect("the embedded baseline loads");
        assert_eq!(doc["tcb_baseline"]["digest"], b.digest);
        assert_eq!(doc["tcb_baseline"]["revision"], b.revision);
        assert_eq!(doc["tcb_baseline"]["right_firmware"], serde_json::to_value(b.right_firmware()).expect("JSON"));
        assert_eq!(doc["tcb_baseline"]["amd"], serde_json::to_value(&b.amd).expect("JSON"));
        // TDX-POSTURE: the Intel entries, the FMSPCs they cover and the right
        // TCB per FMSPC, published as the AMD ones are.
        assert_eq!(doc["tcb_baseline"]["intel_tdx"], serde_json::to_value(&b.intel_tdx).expect("JSON"));
        assert_eq!(doc["tcb_baseline"]["tdx_platforms"], serde_json::to_value(&b.tdx_platforms).expect("JSON"));
        assert_eq!(doc["tcb_baseline"]["right_tdx"], serde_json::to_value(b.right_tdx()).expect("JSON"));
        assert!(!b.intel_tdx.is_empty(), "revision 3 holds Intel entries");
        for path in ["/eat/profile/v2", "/eat/profile/v3"] {
            let (_, _, _, profile) = served(path).await;
            assert_eq!(profile["tcb_posture"], well_known::tcb_posture_description(), "{path}");
            assert_eq!(profile["snp_platform"], well_known::snp_platform_description(), "{path}");
        }
        let s = spec();
        let documented = &s["components"]["schemas"]["DiscoveryDocument"]["properties"];
        assert!(documented.get("snp_tcb_floor").is_some() && documented.get("tcb_baseline").is_some());
        let example = &s["paths"]["/.well-known/attestation-service"]["get"]["responses"]["200"]["content"]
            ["application/json"]["example"];
        assert_eq!(example["tcb_baseline"]["right_firmware"], doc["tcb_baseline"]["right_firmware"]);
        assert_eq!(example["tcb_baseline"]["digest"], doc["tcb_baseline"]["digest"], "the example's digest is the file's");
        let described = &s["components"]["schemas"]["EatProfile"]["properties"]["tcb_posture"]["required"];
        let description = well_known::tcb_posture_description();
        let mut keys: Vec<&str> = description.as_object().expect("an object").keys().map(String::as_str).collect();
        let mut documented: Vec<&str> =
            described.as_array().expect("a list").iter().filter_map(serde_json::Value::as_str).collect();
        documented.sort_unstable();
        keys.sort_unstable();
        assert_eq!(documented, keys, "the profile's tcb_posture keys, documented");
    }

    /// TCB-POSTURE (P3): `GET /api/v1/tcb/posture` is documented with the
    /// view's schema, and the claim's schema names the struct's fields.
    #[test]
    fn the_posture_view_and_claim_are_documented() {
        let s = spec();
        assert!(s["paths"]["/api/v1/tcb/posture"]["get"].is_object());
        let claim = &s["components"]["schemas"]["TcbPosture"]["properties"];
        for key in ["baseline", "generation", "level", "verdict", "advisories"] {
            assert!(claim.get(key).is_some(), "{key}");
        }
        assert!(s["components"]["schemas"]["Attestation"]["properties"].get("tcb_posture").is_some());
    }

    /// TCB-POSTURE (P2): the floor's publication, on the one parser: null
    /// unset or blank, the components of a floor that parses, null
    /// components for one that does not (which the verifier refuses all on).
    #[test]
    fn the_published_floor_is_the_verifiers_reading() {
        assert!(well_known::snp_tcb_floor_of(None).is_null());
        assert!(well_known::snp_tcb_floor_of(Some("  ")).is_null());
        let f = well_known::snp_tcb_floor_of(Some(" 0,0,1,71 "));
        assert_eq!(f["configured"], "0,0,1,71");
        assert_eq!(f["components"], serde_json::json!({ "bl": 0, "tee": 0, "snp": 1, "ucode": 71 }));
        let f = well_known::snp_tcb_floor_of(Some("3,2,8,98,1"));
        assert_eq!(f["components"]["fmc"], 1);
        assert!(f["by_generation"].is_null(), "one level: no level per generation");
        let f = well_known::snp_tcb_floor_of(Some("1,2,3"));
        assert_eq!(f["configured"], "1,2,3");
        assert!(f["components"].is_null() && f["by_generation"].is_null());
        // 2026-12-14: a level per generation, published by generation.
        let f = well_known::snp_tcb_floor_of(Some("Turin=0,0,1,71;Siena=0,0,30,0"));
        assert!(f["components"].is_null());
        assert_eq!(
            f["by_generation"],
            serde_json::json!({
                "Turin": { "bl": 0, "tee": 0, "snp": 1, "ucode": 71 },
                "Siena": { "bl": 0, "tee": 0, "snp": 30, "ucode": 0 }
            })
        );
        assert!(f["generations_not_named"].as_str().is_some_and(|t| t.contains("snp_generation_not_admitted")));
    }

    /// NOT frozen: decision Q-17 (2026-10-12) removes `NVIDIA_B100_CC`, and the
    /// lot that applies it rewrites this test citing that decision. Rewritten
    /// by B300-03b (2026-10-13, the user's decision of that day), the refused
    /// list then the five GPU-only types, AMD_MI300X and the two composites;
    /// and by B300-13 (2026-10-14, the user's decision of that day): the
    /// refused list is the five GPU-only types and AMD_MI300X, in the enum's
    /// order, the two composites under the new key
    /// `tee_types_gpu_not_observed`, `tee_types_unverified_gpu` still empty
    /// (its frozen expectation unchanged). Rewritten again by lot B300-07/08
    /// (the user's decision of 2026-10-13, extending Q-17): `NVIDIA_H100_CC`,
    /// `NVIDIA_H200_CC`, `NVIDIA_B100_CC` and `NVIDIA_B200_CC` are no TEE
    /// types any more, so the refused list is `NVIDIA_B300_CC` and
    /// AMD_MI300X. And the four lists the discovery document serves are the
    /// ones the OpenAPI document's example shows (AI-VER-11).
    #[tokio::test]
    async fn the_refused_types_are_the_gpu_alone_types_and_mi300x_and_match_the_openapi_example() {
        let (_, _, _, doc) = served("/.well-known/attestation-service").await;
        assert_eq!(
            doc["tee_types_refused"],
            serde_json::json!(["NVIDIA_B300_CC", "AMD_MI300X"])
        );
        assert_eq!(
            doc["tee_types_gpu_not_observed"],
            serde_json::json!(["SEV_SNP_WITH_NVIDIA_GPU", "TDX_WITH_NVIDIA_GPU"])
        );
        assert_eq!(doc["tee_types_unverified_gpu"], serde_json::json!([]));
        let s = spec();
        let example = &s["paths"]["/.well-known/attestation-service"]["get"]["responses"]["200"]
            ["content"]["application/json"]["example"];
        for key in [
            "tee_types_verified",
            "tee_types_unverified_gpu",
            "tee_types_gpu_not_observed",
            "tee_types_refused",
        ] {
            assert!(doc[key].is_array(), "{key}");
            assert_eq!(doc[key], example[key], "{key}: the served list and the OpenAPI example");
        }
    }

    // ── EAT profile v3 and the discovery's GPU keys (lot B300-09) ──
    //
    // Not frozen: keys added beside the frozen ones (D6, P4), held here.

    /// The profile a composite result names resolves on this service, with
    /// v2's headers, at the root and under the issuer's path.
    #[tokio::test]
    async fn the_eat_profile_v3_uri_in_a_composite_token_is_actually_served() {
        let issuer = "https://cp.test.invalid";
        let claimed = crate::jwt::eat_profile_v3_uri(issuer);
        assert_eq!(claimed, format!("{issuer}{}", crate::jwt::EAT_PROFILE_V3_PATH));
        let path = claimed.strip_prefix(issuer).expect("issuer-relative by construction");
        let (status, content_type, cache_control, profile) = served(path).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(content_type, "application/json");
        assert_eq!(cache_control, "public, max-age=3600");
        assert_eq!(profile["profile"], claimed);
        let mut state = test_state();
        state.issuer = "https://cp.test.invalid/api".to_owned();
        assert_eq!(
            whole_router_answers(state, Method::PATCH, "/api/eat/profile/v3").await,
            StatusCode::METHOD_NOT_ALLOWED,
            "served under the issuer's path"
        );
    }

    /// The served v3 extends v2, applies to the two composites, requires the
    /// GPU claims, bounds them as an attestation does, documents exactly the
    /// keys a `GpuClaims` serialises, says what it does not assert, and is
    /// the document the OpenAPI example shows.
    #[tokio::test]
    async fn the_eat_profile_v3_says_what_it_does_not_assert() {
        let (_, _, _, v3) = served("/eat/profile/v3").await;
        assert_eq!(v3["profile"], "https://cp.test.invalid/eat/profile/v3");
        assert_eq!(v3["extends"], "https://cp.test.invalid/eat/profile/v2");
        let composites: Vec<String> =
            occam_shared::gpu_evidence::COMPOSITES.iter().map(ToString::to_string).collect();
        assert_eq!(v3["applies_to"], serde_json::json!(composites));
        for claim in ["tee_type", "cpu_claims", "gpu_claims", "eat_profile", "nbf"] {
            assert!(v3["claims_required"].as_array().expect("a list").iter().any(|c| c == claim), "{claim}");
        }
        assert_eq!(v3["gpu_claims"]["max_items"], occam_shared::gpu_evidence::MAX_EVIDENCES);
        assert_eq!(v3["gpu_claims"]["min_items"], 1);
        let a_claim = crate::jwt::gpu_claims(
            uuid::Uuid::nil(),
            &crate::jwt::composite_tests::appraisal(&[0]),
        )
        .expect("a claim");
        let mut written: Vec<String> = serde_json::to_value(&a_claim[0])
            .expect("JSON")
            .as_object()
            .expect("an object")
            .keys()
            .cloned()
            .collect();
        let mut documented: Vec<String> =
            v3["gpu_claims"]["items"].as_object().expect("an object").keys().cloned().collect();
        written.sort();
        documented.sort();
        assert_eq!(documented, written, "every key of a GPU claim documented, and no other");
        let okms = well_known::not_asserted_v3("okms");
        assert_eq!(v3["not_asserted"], serde_json::json!(okms));
        for needle in ["NVSwitch", "NVLink", "HBM", "CC mode and devtools mode", "product model", "verified the GPU evidence itself"] {
            assert!(okms.iter().any(|line| line.contains(needle)), "{needle}");
        }
        assert!(okms.contains(&"that the verifier itself runs in a TEE"));
        let tee = well_known::not_asserted_v3("tee");
        assert!(tee.iter().any(|line| line.contains("check its signer evidence")));
        assert!(!tee.contains(&"that the verifier itself runs in a TEE"));
        assert_eq!(v3["gpu_verification"], well_known::gpu_verification());
        assert_eq!(v3["result_lifetime"], well_known::result_lifetime());
        assert_eq!(v3["measurement"], served("/eat/profile/v2").await.3["measurement"], "v2's object");
        let s = spec();
        let example = &s["paths"]["/eat/profile/v3"]["get"]["responses"]["200"]["content"]["application/json"]["example"];
        let keys = |v: &serde_json::Value| {
            let mut k: Vec<String> = v.as_object().expect("an object").keys().cloned().collect();
            k.sort();
            k
        };
        assert_eq!(keys(example), keys(&v3), "the OpenAPI example's keys are the served document's");
        assert_eq!(example["not_asserted"], v3["not_asserted"], "the OpenAPI example's not_asserted");
        assert_eq!(example["gpu_claims"], v3["gpu_claims"], "the OpenAPI example's gpu_claims");
        assert_eq!(example["gpu_verification"], v3["gpu_verification"]);
    }

    /// The discovery document names the v3 profile beside v2's and says how
    /// a composite's GPUs are verified; `gpu_spdm_signature` stays, frozen.
    #[tokio::test]
    async fn the_discovery_document_names_the_gpu_profile_and_how_gpus_are_verified() {
        let (_, _, _, doc) = served("/.well-known/attestation-service").await;
        assert_eq!(doc["eat_profile_gpu"], "https://cp.test.invalid/eat/profile/v3");
        assert_eq!(doc["eat_profile"], "https://cp.test.invalid/eat/profile/v2");
        let gv = &doc["caveats"]["gpu_verification"];
        assert_eq!(gv["applies_to"], doc["tee_types_gpu_not_observed"]);
        assert_eq!(gv["route"], "nras");
        assert_eq!(gv["verifier"], occam_shared::gpu_appraisal::NRAS_ATTEST_URL);
        for key in ["what_this_service_checks", "what_nras_checks", "dependency", "air_gap", "gpu_spdm_signature_note"] {
            assert!(gv[key].as_str().is_some_and(|s| !s.is_empty()), "{key}");
        }
        assert!(gv["sent_to_nvidia"].as_str().is_some_and(|s| s.contains("never workload data")));
        assert_eq!(doc["caveats"]["gpu_spdm_signature"], "not verified");
        let s = spec();
        let example = &s["paths"]["/.well-known/attestation-service"]["get"]["responses"]["200"]["content"]
            ["application/json"]["example"];
        assert!(
            example["eat_profile_gpu"].as_str().is_some_and(|u| u.ends_with(crate::jwt::EAT_PROFILE_V3_PATH)),
            "the OpenAPI example names the v3 profile"
        );
        assert_eq!(example["caveats"]["gpu_verification"], *gv, "the OpenAPI example's gpu_verification");
        let documented = &s["components"]["schemas"]["DiscoveryDocument"]["properties"];
        assert!(documented.get("eat_profile_gpu").is_some());
        assert!(documented["caveats"]["properties"].get("gpu_verification").is_some());
    }

    /// TRANSPARENCY (2026-10-30): the discovery document names where the
    /// decision plane's launch bundle is recorded and the release log, two
    /// keys added (no frozen key moves), `release_log` null when unset; the
    /// OpenAPI example and schema carry both.
    #[tokio::test]
    async fn the_discovery_document_names_the_bundle_and_the_release_log() {
        let (_, _, _, doc) = served("/.well-known/attestation-service").await;
        assert_eq!(doc["decision_plane_bundle"], "https://cp.test.invalid/.well-known/decision-plane-bundle");
        assert!(doc.get("release_log").is_some_and(serde_json::Value::is_null), "{doc}");
        let s = spec();
        let example = &s["paths"]["/.well-known/attestation-service"]["get"]["responses"]["200"]["content"]
            ["application/json"]["example"];
        assert!(example["decision_plane_bundle"].as_str().is_some_and(|u| u.ends_with(dp_bundle::BUNDLE_PATH)));
        let documented = &s["components"]["schemas"]["DiscoveryDocument"]["properties"];
        assert!(documented.get("decision_plane_bundle").is_some() && documented.get("release_log").is_some());
    }

    /// B300-10 (the user's decision of 2026-10-14, AI-EVD-06): the discovery
    /// document says what a composite attestation without GPU evidence
    /// gives, a CPU-only result, in a key added to `gpu_verification` (no
    /// frozen key moves), the same in the OpenAPI example.
    #[tokio::test]
    async fn the_discovery_document_says_a_composite_without_evidence_is_cpu_only() {
        let (_, _, _, doc) = served("/.well-known/attestation-service").await;
        let gv = &doc["caveats"]["gpu_verification"];
        let without = gv["without_gpu_evidence"].as_str().expect("the key is written");
        for needle in ["CPU half alone", "CPU-only", "gpu_claims null", "eat_profile v2", "require_gpu_evidence"] {
            assert!(without.contains(needle), "{needle}: {without}");
        }
        assert!(gv["dependency"].as_str().is_some_and(|s| s.contains("that carries GPU evidence")));
        let s = spec();
        let documented = &s["components"]["schemas"]["DiscoveryDocument"]["properties"]["caveats"]["properties"]
            ["gpu_verification"];
        assert!(
            documented["required"].as_array().is_some_and(|r| r.iter().any(|k| k == "without_gpu_evidence")),
            "the OpenAPI document lists the key"
        );
    }
}
