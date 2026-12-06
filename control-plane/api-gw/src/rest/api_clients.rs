//! A tenant's API access, from the dashboard (lot API-ACCESS, 2026-11-29,
//! the user's decision).
//!
//! ```text
//! GET  /api-clients/{id}         - its customer client(s), never a secret
//! POST /api-clients/{id}         - create it: 201, the secret once
//! POST /api-clients/{id}/secret  - regenerate its secret: 200, once
//! ```
//!
//! Administrators only. The work is `crate::keycloak_onboard`'s, with the
//! Keycloak credential the api-gw PODS alone hold: a decision-plane guest has
//! none and answers 503, and the ingress sends the prefix `/api/v1/api-clients`
//! to the pods' Service (`occam-api-gw-pods`, as `/agent`), whatever routing
//! the guests have. Why a route of the pods and not a job the pods pick up,
//! as the purge's Keycloak step is: the secret is shown once, in the answer;
//! a job would have to store it until the dashboard read it back.
//!
//! What `tools/onboard-customer.py` proves, proved here before the secret is
//! answered: a `client_credentials` token of the new client, judged by this
//! gateway's own verification ([`crate::middleware::auth::verify_keycloak_bearer`]),
//! carries the tenant, `occam-api` in `aud` and no `occam-admin`, and the
//! tenant listing for that identity ([`crate::rest::tenants::list_query`])
//! lists that tenant and no other. A client this route made that fails it is
//! deleted again. A proof that could not be MADE (the token endpoint or
//! Keycloak's keys unobtainable, the tenant listing unread) is not a proof
//! that failed ([`Proof`]): the answer says so and says to ask again, and
//! never that the client is not the tenant's. Each action stores its audit
//! entry first; no secret in an entry, a log line or an error, and no
//! database error in an answer.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use uuid::Uuid;

use occam_shared::audit_client::AuditEntry;
use occam_shared::types::AuditAction;
use occam_shared::OccamErrorCode;

use crate::keycloak_onboard as onboard;
use crate::keycloak_purge::Admin;
use crate::middleware::auth::AuthIdentity;
use crate::AppState;

/// The prefix the ingress sends to the pods (held to the chart by a test).
pub const PREFIX: &str = "/api/v1/api-clients";

/// Register the routes (relative to `/api/v1`).
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api-clients/{id}", get(status).post(create))
        .route("/api-clients/{id}/secret", post(rotate))
}

/// Why nothing was done, as an answer.
fn refused(status: StatusCode, code: OccamErrorCode, message: &str) -> Response {
    crate::rest::error_response(status, code, message)
}

/// The sentence of a replica without the credential.
pub const NOT_HERE: &str = "API access is made by the control plane's api-gw pods only, and this replica holds no \
     onboarding credential (a decision-plane guest, or a deploy that made none): the ingress sends \
     /api/v1/api-clients to the pods; deploy again if it already does";

fn keycloak_down(e: &dyn std::fmt::Display) -> Response {
    tracing::error!(error = %e, "Keycloak, for a tenant's API access");
    refused(
        StatusCode::SERVICE_UNAVAILABLE,
        OccamErrorCode::KmsUnavailable,
        &format!("Keycloak could not do it: {e}"),
    )
}

/// The tenant as the routes need it: name, region, status, its enrolment
/// credential setting.
struct Tenant {
    id: Uuid,
    name: String,
    region: String,
    status: String,
    credential_required: bool,
}

/// The checks every route makes first: an administrator, this replica's
/// credential, an active tenant. The Keycloak session and the tenant.
async fn prelude(state: &AppState, identity: &AuthIdentity, tenant_id: Uuid) -> Result<(Admin, Tenant), Box<Response>> {
    if !identity.is_admin {
        return Err(Box::new(refused(StatusCode::FORBIDDEN, OccamErrorCode::InsufficientRole, "Forbidden")));
    }
    let Some(cfg) = onboard::config() else {
        return Err(Box::new(refused(StatusCode::SERVICE_UNAVAILABLE, OccamErrorCode::KmsUnavailable, NOT_HERE)));
    };
    let row: Result<Option<(String, String, String, bool)>, sqlx::Error> = sqlx::query_as(
        "SELECT name, home_region, status, enrolment_credential_required FROM tenants \
         WHERE id = $1 AND name != '__system__'",
    )
    .bind(tenant_id)
    .fetch_optional(&state.db)
    .await;
    let tenant = match row {
        Ok(Some((name, region, status, credential_required))) => {
            Tenant { id: tenant_id, name, region, status, credential_required }
        }
        Ok(None) => {
            return Err(Box::new(refused(StatusCode::NOT_FOUND, OccamErrorCode::ResourceNotFound, "No such tenant")))
        }
        Err(e) => return Err(Box::new(crate::rest::read_unavailable("tenant", &e))),
    };
    if tenant.status != "active" {
        return Err(Box::new(refused(
            StatusCode::CONFLICT,
            OccamErrorCode::ValidationFailed,
            &format!("tenant {} is {}: API access is made for an active tenant only", tenant.id, tenant.status),
        )));
    }
    let admin = Admin::connect(cfg).await.map_err(|e| Box::new(keycloak_down(&e)))?;
    Ok((admin, tenant))
}

/// `GET /api-clients/{id}`: the client the button would make, and
/// the customer clients the tenant has (never a secret).
async fn status(
    State(state): State<AppState>,
    identity: axum::Extension<AuthIdentity>,
    Path(tenant_id): Path<Uuid>,
) -> Response {
    let (admin, tenant) = match prelude(&state, &identity, tenant_id).await {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let wanted = onboard::client_id_for(&tenant.name);
    match onboard::clients_of(&admin, tenant.id, wanted.as_deref()).await {
        Ok((clients, taken)) => Json(serde_json::json!({
            "tenant_id": tenant.id,
            "client_id": wanted,
            "client_id_taken": taken,
            "exists": !clients.is_empty(),
            "clients": clients,
        }))
        .into_response(),
        Err(e) => keycloak_down(&e),
    }
}

/// What the proof of a client concluded.
///
/// Until 2026-12-05 there were two cases, and a proof that could not be made
/// was answered as one that failed: after a regeneration (the old secret
/// dead already, the new one not answered) the 503 said the client "is not a
/// customer client of" its tenant, with the database's error text in it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Proof {
    /// It is a customer client of the tenant.
    Proved,
    /// It is not: the problems, a verdict on the client.
    Wrong(Vec<String>),
    /// No verdict could be reached now (Keycloak or the database did not
    /// answer): what was missing, with nothing of the error's own text but
    /// Keycloak's status. Asking again recovers.
    NotNow(String),
}

/// The sentence [`crate::middleware::auth::verify_keycloak_bearer`] answers
/// when Keycloak's keys could not be obtained: no verdict on the token. A
/// test holds it to that function's source.
const KEYS_UNAVAILABLE: &str = "Keycloak's keys could not be obtained to verify it (503)";

/// A token Keycloak did not give: no answer or a 5xx is no verdict; a 4xx
/// is Keycloak refusing the client's own secret.
fn token_failure(e: &crate::keycloak_purge::KcError) -> Proof {
    if onboard::creation_uncertain(e) {
        Proof::NotNow(format!("no client_credentials token: {e}"))
    } else {
        Proof::Wrong(vec![format!("no client_credentials token: {e}")])
    }
}

/// A token api-gw's verification did not pass: refused is a verdict, keys
/// that could not be obtained are not.
fn bearer_failure(why: &'static str) -> Proof {
    if why == KEYS_UNAVAILABLE {
        Proof::NotNow(format!("its token: {why}"))
    } else {
        Proof::Wrong(vec![format!("its token: {why}")])
    }
}

/// The tenant listing that could not be read: no verdict. The error goes to
/// the log, never into the answer.
fn listing_failure(e: &sqlx::Error) -> Proof {
    tracing::error!(error = %e, "API access: the tenant listing for the new client's token could not be read");
    Proof::NotNow("the tenant listing for its token could not be read".to_owned())
}

/// The proof: the new client's token as api-gw judges it, then what it
/// would list.
async fn prove(state: &AppState, admin: &Admin, client_id: &str, secret: &str, tenant: Uuid) -> Proof {
    let token = match admin.client_token(client_id, secret, &state.keycloak_issuer).await {
        Ok(t) => t,
        Err(e) => return token_failure(&e),
    };
    let identity = match crate::middleware::auth::verify_keycloak_bearer(&token, state).await {
        Ok(i) => i,
        Err(why) => return bearer_failure(why),
    };
    let listed: Vec<Uuid> = match crate::rest::tenants::list_query(&identity, false).fetch_all(&state.db).await {
        Ok(rows) => rows.into_iter().map(|r| r.0).collect(),
        Err(e) => return listing_failure(&e),
    };
    let wrong = onboard::proof_problems(&onboard::unverified_claims(&token), identity.is_admin, tenant, &listed);
    if wrong.is_empty() {
        Proof::Proved
    } else {
        Proof::Wrong(wrong)
    }
}

/// The 503 of a creation whose proof could not be made: the client was
/// taken back (`gone`), nothing is said against it, a retry recovers.
fn created_not_proved_now(client_id: &str, why: &str, gone: &str) -> String {
    format!(
        "{client_id} was created and could not be proved now ({why}); {gone}. Nothing says it was wrong: \
         create the API access again"
    )
}

/// The 503 of a regeneration whose proof could not be made: the previous
/// secret is dead, the new one is not answered, another regeneration
/// recovers.
fn rotated_not_proved_now(client_id: &str, why: &str) -> String {
    format!(
        "{client_id}'s secret was regenerated (the previous one no longer works) and the new one could not \
         be proved now ({why}), so it is not answered. Nothing says the client is wrong: regenerate the \
         secret again"
    )
}

/// The answer that carries a secret: the client, the secret once, the
/// onboarding document. Never cached.
fn with_secret(status: StatusCode, state: &AppState, tenant: &Tenant, client_id: &str, secret: &str) -> Response {
    let doc = onboard::onboarding(
        &state.keycloak_issuer,
        (tenant.id, &tenant.name, &tenant.region),
        client_id,
        occam_shared::enrolment_credential::required(
            tenant.credential_required,
            chrono::Utc::now().timestamp(),
            occam_shared::enrolment_credential::cutover_unix(),
        ),
        chrono::Utc::now(),
    );
    let mut r = (
        status,
        Json(serde_json::json!({
            "client_id": client_id,
            "client_secret": secret,
            "onboarding": doc,
        })),
    )
        .into_response();
    r.headers_mut().insert(axum::http::header::CACHE_CONTROL, axum::http::HeaderValue::from_static("no-store"));
    r
}

async fn audited(state: &AppState, identity: &AuthIdentity, action: AuditAction, details: String) -> bool {
    state
        .audit_client
        .require(AuditEntry {
            tenant_id: state.system_tenant_id,
            actor: identity.audit_actor_type(),
            actor_id: identity.actor.audit_id(),
            action,
            enclave_id: None,
            details_plaintext: details.into_bytes(),
        })
        .await
        .is_ok()
}

/// `POST /api-clients/{id}`: create the tenant's client.
async fn create(
    State(state): State<AppState>,
    identity: axum::Extension<AuthIdentity>,
    Path(tenant_id): Path<Uuid>,
) -> Response {
    let (admin, tenant) = match prelude(&state, &identity, tenant_id).await {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let Some(client_id) = onboard::client_id_for(&tenant.name) else {
        return refused(
            StatusCode::CONFLICT,
            OccamErrorCode::ValidationFailed,
            &format!(
                "the tenant name {:?} gives no client id (none, or one of the deployment's own): \
                 make it with tools/onboard-customer.py --client-id occam-<name>",
                tenant.name
            ),
        );
    };
    let (clients, taken) = match onboard::clients_of(&admin, tenant.id, Some(&client_id)).await {
        Ok(v) => v,
        Err(e) => return keycloak_down(&e),
    };
    if let Some(c) = clients.first() {
        return refused(
            StatusCode::CONFLICT,
            OccamErrorCode::ValidationFailed,
            &format!(
                "tenant {} has an API client already, {}: POST {PREFIX}/{}/secret gives it a new secret",
                tenant.id, c.client_id, tenant.id
            ),
        );
    }
    if taken {
        return refused(
            StatusCode::CONFLICT,
            OccamErrorCode::ValidationFailed,
            &format!(
                "a client {client_id} exists that is not this tenant's (made by hand, or another tenant's): \
                 make this one with tools/onboard-customer.py --client-id occam-<another name>"
            ),
        );
    }
    if !audited(
        &state,
        &identity,
        AuditAction::TenantApiClientCreated,
        format!("API client creation requested: tenant={} client_id={client_id}", tenant.id),
    )
    .await
    {
        return crate::rest::audit_unavailable();
    }
    let (uuid, secret) = match onboard::make(&admin, &client_id, tenant.id, &tenant.name).await {
        Ok(v) => v,
        Err(onboard::MakeError::After(uuid, why)) => {
            let gone = take_back(&admin, &uuid).await;
            return keycloak_down(&format!("{client_id} created, then: {why}; {gone}"));
        }
        // Sent, and its Keycloak id never learnt: looked up again and
        // deleted, so that this creation can be asked again.
        Err(onboard::MakeError::Unknown(why)) => {
            let gone = take_back_unknown(&admin, &client_id, tenant.id).await;
            return keycloak_down(&format!("{client_id}'s creation was sent, then: {why}; {gone}"));
        }
        Err(e) => return keycloak_down(&e),
    };
    match prove(&state, &admin, &client_id, &secret, tenant.id).await {
        Proof::Proved => {}
        Proof::Wrong(wrong) => {
            let gone = take_back(&admin, &uuid).await;
            return refused(
                StatusCode::SERVICE_UNAVAILABLE,
                OccamErrorCode::KmsUnavailable,
                &format!("{client_id} is not a customer client of {}, {gone}: {}", tenant.id, wrong.join("; ")),
            );
        }
        Proof::NotNow(why) => {
            let gone = take_back(&admin, &uuid).await;
            return refused(
                StatusCode::SERVICE_UNAVAILABLE,
                OccamErrorCode::KmsUnavailable,
                &created_not_proved_now(&client_id, &why, &gone),
            );
        }
    }
    tracing::info!(tenant_id = %tenant.id, client_id = %client_id, "API client created and proved");
    with_secret(StatusCode::CREATED, &state, &tenant, &client_id, &secret)
}

async fn take_back(admin: &Admin, uuid: &str) -> String {
    match onboard::delete(admin, uuid).await {
        Ok(()) => "it was deleted again".to_owned(),
        Err(e) => format!("it could NOT be deleted ({e}): remove it in Keycloak"),
    }
}

/// After a creation whose Keycloak id was never learnt
/// (`onboard::MakeError::Unknown`): what became of the client.
async fn take_back_unknown(admin: &Admin, client_id: &str, tenant: Uuid) -> String {
    match onboard::delete_unknown(admin, client_id, tenant).await {
        Ok(true) => "it existed and was deleted again: create the API access again".to_owned(),
        Ok(false) => "Keycloak lists no such client: create the API access again".to_owned(),
        Err(e) => format!("whether it exists could NOT be settled ({e}): look for it in Keycloak and remove it"),
    }
}

/// `POST /api-clients/{id}/secret`: a new secret for the tenant's one
/// client; the previous one stops working at once.
async fn rotate(
    State(state): State<AppState>,
    identity: axum::Extension<AuthIdentity>,
    Path(tenant_id): Path<Uuid>,
) -> Response {
    let (admin, tenant) = match prelude(&state, &identity, tenant_id).await {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let (clients, _) = match onboard::clients_of(&admin, tenant.id, None).await {
        Ok(v) => v,
        Err(e) => return keycloak_down(&e),
    };
    let client = match clients.as_slice() {
        [] => {
            return refused(
                StatusCode::NOT_FOUND,
                OccamErrorCode::ResourceNotFound,
                &format!("tenant {} has no API client: POST {PREFIX}/{} makes one", tenant.id, tenant.id),
            )
        }
        [one] => one.clone(),
        many => {
            let ids: Vec<&str> = many.iter().map(|c| c.client_id.as_str()).collect();
            return refused(
                StatusCode::CONFLICT,
                OccamErrorCode::ValidationFailed,
                &format!(
                    "tenant {} has {} API clients ({}): rotate one with tools/onboard-customer.py --client-id \
                     <id> --rotate-secret",
                    tenant.id,
                    many.len(),
                    ids.join(", ")
                ),
            );
        }
    };
    if !audited(
        &state,
        &identity,
        AuditAction::TenantApiClientSecretRotated,
        format!("API client secret rotation requested: tenant={} client_id={}", tenant.id, client.client_id),
    )
    .await
    {
        return crate::rest::audit_unavailable();
    }
    let secret = match onboard::regenerate(&admin, &client.uuid).await {
        Ok(s) => s,
        Err(e) => return keycloak_down(&e),
    };
    match prove(&state, &admin, &client.client_id, &secret, tenant.id).await {
        Proof::Proved => {}
        Proof::Wrong(wrong) => {
            return refused(
                StatusCode::SERVICE_UNAVAILABLE,
                OccamErrorCode::KmsUnavailable,
                &format!(
                    "{}'s secret was regenerated (the previous one no longer works), and the client is not a \
                     customer client of {}: {} - look at it in Keycloak, or run tools/onboard-customer.py",
                    client.client_id,
                    tenant.id,
                    wrong.join("; ")
                ),
            );
        }
        Proof::NotNow(why) => {
            return refused(
                StatusCode::SERVICE_UNAVAILABLE,
                OccamErrorCode::KmsUnavailable,
                &rotated_not_proved_now(&client.client_id, &why),
            );
        }
    }
    tracing::info!(tenant_id = %tenant.id, client_id = %client.client_id, "API client secret rotated and proved");
    with_secret(StatusCode::OK, &state, &tenant, &client.client_id, &secret)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rest::collateral_endpoints::tests::{admin, state};
    use occam_shared::audit_client::AuditClient;
    use occam_shared::kms_client::MockKmsClient;
    use std::sync::Arc;
    use tower::ServiceExt as _;

    fn router(state: AppState, identity: AuthIdentity) -> axum::Router {
        axum::Router::new()
            .nest("/api/v1", routes())
            .layer(axum::Extension(identity))
            .with_state(state)
    }

    fn not_admin() -> AuthIdentity {
        AuthIdentity { is_admin: false, ..admin() }
    }

    async fn call(router: axum::Router, method: &str, path: &str) -> (StatusCode, serde_json::Value) {
        let r = router
            .oneshot(axum::http::Request::builder().method(method).uri(path).body(axum::body::Body::empty()).unwrap())
            .await
            .unwrap();
        let status = r.status();
        let body = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
        (status, serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null))
    }

    fn test_state() -> AppState {
        state(AuditClient::accept_all(), "", Arc::new(MockKmsClient::new()))
    }

    const T: &str = "/api/v1/api-clients/00000000-0000-4000-8000-000000000007";

    /// The review of 2026-12-05: a proof that could not be made is no
    /// verdict. Keycloak not answering or answering 5xx for the token, its
    /// keys unobtainable, the tenant listing unread: `NotNow`. Keycloak
    /// refusing the client's secret (4xx), api-gw refusing its token: `Wrong`,
    /// as before.
    #[test]
    fn a_proof_that_could_not_be_made_is_not_a_proof_that_failed() {
        use crate::keycloak_purge::KcError;
        let not_now = |p: &Proof| matches!(p, Proof::NotNow(_));
        assert!(not_now(&token_failure(&KcError::Unavailable("timed out".to_owned()))));
        assert!(not_now(&token_failure(&KcError::Refused { what: "the new client's token", status: 503 })));
        assert_eq!(
            token_failure(&KcError::Refused { what: "the new client's token", status: 401 }),
            Proof::Wrong(vec!["no client_credentials token: Keycloak refused the new client's token: HTTP 401".to_owned()])
        );
        assert!(not_now(&bearer_failure(KEYS_UNAVAILABLE)));
        assert_eq!(
            bearer_failure("api-gw's token verification refuses it (401)"),
            Proof::Wrong(vec!["its token: api-gw's token verification refuses it (401)".to_owned()])
        );
        // The sentence is the one the verification answers for keys it
        // could not obtain, and for nothing else.
        let auth = include_str!("../middleware/auth.rs");
        assert_eq!(auth.matches(KEYS_UNAVAILABLE).count(), 1);
        assert!(auth.contains(&format!("BearerRefusal::KeysUnavailable => \"{KEYS_UNAVAILABLE}\"")));
    }

    /// The database's error is logged, never answered; and neither answer
    /// of a proof not made says the client is not the tenant's: both say to
    /// ask again.
    #[test]
    fn a_proof_not_made_answers_no_database_error_and_says_to_ask_again() {
        let secret_text = "connection to 10.0.0.5:5432 refused for role occam_api_gw";
        let Proof::NotNow(why) = listing_failure(&sqlx::Error::Protocol(secret_text.to_owned())) else {
            panic!("an unread listing is no verdict");
        };
        assert_eq!(why, "the tenant listing for its token could not be read");
        let created = created_not_proved_now("occam-acme", &why, "it was deleted again");
        let rotated = rotated_not_proved_now("occam-acme", &why);
        for answer in [&created, &rotated] {
            assert!(!answer.contains("is not a customer client"), "{answer}");
            assert!(!answer.contains("5432") && !answer.contains("occam_api_gw"), "{answer}");
            assert!(answer.contains(&why), "{answer}");
        }
        assert!(created.contains("it was deleted again") && created.ends_with("create the API access again"));
        assert!(rotated.contains("the previous one no longer works") && rotated.ends_with("regenerate the secret again"));
        // `prove` gives the database's error to `listing_failure` alone.
        let source = include_str!("api_clients.rs");
        let production = source.split("#[cfg(test)]").next().unwrap_or_default();
        assert!(production.contains("Err(e) => return listing_failure(&e),"));
        assert!(!production.contains("could not be read: {e}"));
    }

    #[tokio::test]
    async fn a_tenant_refuses_each_route_403() {
        for (method, path) in [("GET", T.to_owned()), ("POST", T.to_owned()), ("POST", format!("{T}/secret"))] {
            let (status, body) = call(router(test_state(), not_admin()), method, &path).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}");
            assert_eq!(body["error_code"], "OCCAM_ERR_004");
        }
    }

    #[tokio::test]
    async fn a_replica_without_the_credential_answers_503_naming_the_pods() {
        // The test process sets no OCCAM_KEYCLOAK_ONBOARD_CLIENT_SECRET: a
        // decision-plane guest's case.
        assert!(onboard::config().is_none());
        for (method, path) in [("GET", T.to_owned()), ("POST", T.to_owned()), ("POST", format!("{T}/secret"))] {
            let (status, body) = call(router(test_state(), admin()), method, &path).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{method} {path}");
            assert_eq!(body["message"], NOT_HERE);
        }
    }

    #[test]
    fn the_chart_sends_the_prefix_to_the_pods() {
        const CHART: &str = include_str!("../../../../charts/occam/templates/control-plane/api-gw.yaml");
        const VALUES: &str = include_str!("../../../../charts/occam/values.yaml");
        const RELEASE: &str = include_str!("../../../../deployment/control-plane/lib/deploy-release.sh");
        assert!(
            CHART.contains(&format!("eq .path \"{PREFIX}\"")),
            "the api-gw Ingress does not send {PREFIX} to the pods' Service"
        );
        assert!(VALUES.contains(&format!("- path: {PREFIX}")), "values.yaml lists no {PREFIX} path");
        assert!(RELEASE.contains(&format!("path={PREFIX}\"")), "the deploy passes no {PREFIX} path");
        assert!(
            CHART.contains("name: OCCAM_KEYCLOAK_ONBOARD_CLIENT_SECRET") && CHART.contains("name: occam-tenant-onboard-keycloak"),
            "the api-gw pods do not read the onboarding credential"
        );
    }

    #[test]
    fn the_guests_never_carry_the_onboarding_credential() {
        const BUILD: &str = include_str!("../../../../deployment/snp/build-decision-plane-initrd.sh");
        const GUEST: &str = include_str!("../../../../deployment/snp/decision-plane-guest.sh");
        for (name, text) in [("build-decision-plane-initrd.sh", BUILD), ("decision-plane-guest.sh", GUEST)] {
            assert!(!text.contains("ONBOARD"), "{name} names the onboarding credential");
            assert!(!text.contains("occam-tenant-onboard"), "{name} names the onboarding client");
        }
    }
}
