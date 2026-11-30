//! Collateral endpoints settings - external manufacturer API configuration.
//!
//! ```text
//! GET  /settings/collateral-endpoints   - list configured manufacturer endpoints + air-gap state
//! GET  /settings/air-gap                - current air-gap mode (proxied from verifier-svc)
//! POST /settings/air-gap/enable         - enable air-gap mode  (proxied to verifier-svc)
//! POST /settings/air-gap/disable        - disable air-gap mode (proxied to verifier-svc)
//! ```
//!
//! **Caller** : Control Plane only (not agent-facing). The endpoints are served
//! over the admin/dashboard REST API so operators can see which external
//! manufacturer services this deployment is configured against.
//!
//! **They do not control anything, and this doc said they did until
//! 2026-09-15.** The rows come from a seed in the schema; `verifier-svc` uses
//! compile-time constants - `AMD_KDS_BASE` in its `collateral_client` - and
//! never reads this table. The API is `GET`-only, so nobody can repoint
//! collateral through it either; the risk is narrower than the wrong word
//! suggested, but it is not nothing: the displayed URL and the used URL are
//! two independent values that can drift without anything noticing.
//!
//! The fix for that class is one source, not two, and it is in place: this
//! handler forwards `verifier-svc`'s `GET /admin/collateral`, built from the
//! same constants its fetchers use. The seed table is read by nobody. The view
//! is still documentation and not configuration - nothing here repoints a
//! fetch - but it is documentation of what is actually called.
//!
//! It was wrong about Intel until 2026-09-23 in the verifier's own words: one
//! row, "consulted" only with a subscription key. No Intel endpoint needs one,
//! and the verifier now lists five Intel rows, four of them consulted.
//!
//! **No tenant isolation** - these are system-level settings.
//!
//! ## Air-gap proxy
//!
//! The air-gap toggle endpoints proxy the request to `verifier-svc` via the
//! internal `http_client` + `verifier_svc_url` from `AppState`.
//! The verifier-svc `RuntimeSwitchFetcher` takes effect immediately.

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use occam_shared::audit_client::AuditEntry;
use occam_shared::AuditAction;

use crate::middleware::auth::AuthIdentity;
use crate::AppState;

/// Build a 403 Forbidden response for non-admin callers.
fn forbidden() -> axum::response::Response {
    (
        StatusCode::FORBIDDEN,
        Json(occam_shared::ErrorResponse {
            error_code: occam_shared::OccamErrorCode::InsufficientRole,
            message: "Admin privilege required".to_owned(),
            request_id: uuid::Uuid::new_v4(),
        }),
    )
        .into_response()
}

// ─── Response types ───────────────────────────────────────────────────────────

/// Air-gap status from verifier-svc.
#[derive(Debug, Deserialize)]
struct VerifierAirGapStatus {
    air_gap_mode: bool,
    #[allow(dead_code)]
    message: String,
}

/// Response for air-gap toggle endpoints.
#[derive(Debug, Serialize)]
pub struct AirGapResponse {
    pub air_gap_mode: bool,
    pub message: String,
}

// ─── DB row type ──────────────────────────────────────────────────────────────

// ─── Handlers ─────────────────────────────────────────────────────────────────

/// `GET /settings/collateral-endpoints`
///
/// Returns the list of configured external manufacturer endpoints from DB
/// plus the current air-gap mode state fetched from verifier-svc.
async fn get_collateral_endpoints(State(state): State<AppState>) -> impl IntoResponse {
    // Asked of verifier-svc, not of the database.
    //
    // This used to read the `collateral_endpoints` seed rows, which no
    // verifier has ever consulted: the URLs it calls are constants in its own
    // `collateral_client`. Two independent values, one displayed and one
    // compiled, free to drift with nothing to notice. The verifier is the only
    // one that knows what it calls, so it is the one asked.
    let url = format!("{}/admin/collateral", state.verifier_svc_url);
    let answer = state
        .http_client
        .get(&url)
        .send()
        .await
        .ok()
        .filter(|r| r.status().is_success());

    let Some(report) = answer else {
        tracing::error!(url = %url, "verifier-svc did not answer for collateral endpoints");
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(occam_shared::ErrorResponse {
                error_code: occam_shared::OccamErrorCode::KmsUnavailable,
                message: "The verifier did not report its collateral endpoints".to_owned(),
                request_id: uuid::Uuid::new_v4(),
            }),
        )
            .into_response();
    };

    // Forwarded verbatim, as `serde_json::Value`. A mirror struct here would
    // be a second definition of one wire shape, which is the drift this change
    // exists to remove - in a smaller form, but the same one.
    match report.json::<serde_json::Value>().await {
        Ok(report) => (StatusCode::OK, Json(report)).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "verifier-svc collateral answer did not parse");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(occam_shared::ErrorResponse {
                    error_code: occam_shared::OccamErrorCode::KmsUnavailable,
                    message: "The verifier's collateral answer could not be read".to_owned(),
                    request_id: uuid::Uuid::new_v4(),
                }),
            )
                .into_response()
        }
    }
}

/// `GET /settings/air-gap` - current air-gap mode (proxied from verifier-svc).
///
/// When verifier-svc does not answer, or answers something that does not
/// read, the mode is unknown, and that is what this says: 503,
/// `OCCAM_ERR_012`. Until 2026-10-11 it answered 200 with `air_gap_mode:
/// false` and "verifier-svc unreachable" in the message, so a client reading
/// the field was told the mode was off when nobody knew (F-AIRGAPSTATE, found
/// by the review of 2026-10-10).
async fn get_air_gap(State(state): State<AppState>) -> axum::response::Response {
    match fetch_air_gap_status(&state).await {
        Some((air_gap_mode, message)) => {
            (StatusCode::OK, Json(AirGapResponse { air_gap_mode, message })).into_response()
        }
        None => crate::rest::error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            occam_shared::OccamErrorCode::KmsUnavailable,
            "The verifier did not report the air-gap mode: it is unknown",
        ),
    }
}

/// `POST /settings/air-gap/enable` - block all external collateral fetches.
///
/// Admin-only: toggles a system-wide setting affecting every tenant.
async fn enable_air_gap(
    State(state): State<AppState>,
    identity: axum::Extension<AuthIdentity>,
) -> impl IntoResponse {
    if !identity.is_admin {
        return forbidden();
    }
    proxy_air_gap_toggle(
        &state,
        "enable",
        AuditAction::AirGapEnabled,
        crate::middleware::auth::audit_actor(Some(&identity), identity.tenant_id),
    )
    .await
}

/// `POST /settings/air-gap/disable` - re-enable external collateral fetches.
///
/// Admin-only: toggles a system-wide setting affecting every tenant.
async fn disable_air_gap(
    State(state): State<AppState>,
    identity: axum::Extension<AuthIdentity>,
) -> impl IntoResponse {
    if !identity.is_admin {
        return forbidden();
    }
    proxy_air_gap_toggle(
        &state,
        "disable",
        AuditAction::AirGapDisabled,
        crate::middleware::auth::audit_actor(Some(&identity), identity.tenant_id),
    )
    .await
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// Fetch air-gap status from verifier-svc `GET /admin/air-gap`: the mode and
/// its message, or `None` when verifier-svc did not answer or its answer did
/// not read.
async fn fetch_air_gap_status(state: &AppState) -> Option<(bool, String)> {
    let url = format!("{}/admin/air-gap", state.verifier_svc_url);
    match state.http_client.get(&url).send().await {
        Ok(resp) if resp.status().is_success() => match resp.json::<VerifierAirGapStatus>().await {
            Ok(status) => Some((status.air_gap_mode, status.message)),
            Err(e) => {
                tracing::warn!(error = %e, "verifier-svc's air-gap status did not read");
                None
            }
        },
        _ => {
            tracing::warn!("Could not reach verifier-svc for air-gap status");
            None
        }
    }
}

/// Proxy air-gap toggle to verifier-svc `POST /admin/air-gap/{action}`.
///
/// The entry is stored **before** verifier-svc is asked, and nothing is asked
/// when it was not (2026-09-28: an audit entry is mandatory). It therefore
/// records the request, not its outcome: the resulting mode is known only
/// once verifier-svc has switched, which is too late to refuse. Until that
/// day the entry was written after the switch, fire-and-forget, under the
/// system tenant, and every one of them had been lost.
async fn proxy_air_gap_toggle(
    state: &AppState,
    action: &str,
    audit_action: AuditAction,
    actor: crate::middleware::auth::AuditActor,
) -> axum::response::Response {
    // System-level entry: the switch affects every tenant.
    if state
        .audit_client
        .require(AuditEntry {
            tenant_id: state.system_tenant_id,
            actor: actor.kind,
            actor_id: actor.id,
            action: audit_action,
            enclave_id: None,
            details_plaintext: format!("Air-gap {action} requested").into_bytes(),
        })
        .await
        .is_err()
    {
        return crate::rest::audit_unavailable();
    }

    let url = format!("{}/admin/air-gap/{action}", state.verifier_svc_url);
    match state.http_client.post(&url).send().await {
        Ok(resp) => {
            let status = resp.status();
            match resp.json::<VerifierAirGapStatus>().await {
                Ok(body) => {
                    tracing::info!(
                        action = action,
                        air_gap_mode = body.air_gap_mode,
                        "Air-gap mode toggled via admin API"
                    );
                    (
                        status,
                        Json(AirGapResponse {
                            air_gap_mode: body.air_gap_mode,
                            message: body.message,
                        }),
                    )
                        .into_response()
                }
                // The API's error shape, with its `request_id`, since
                // 2026-10-11: a bare `json!` here carried none to quote.
                Err(_) => crate::rest::error_response(
                    StatusCode::BAD_GATEWAY,
                    occam_shared::OccamErrorCode::KmsUnavailable,
                    "Invalid response from verifier-svc",
                ),
            }
        }
        Err(e) => {
            tracing::error!("Failed to reach verifier-svc for air-gap toggle: {e}");
            crate::rest::error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                occam_shared::OccamErrorCode::KmsUnavailable,
                "verifier-svc unreachable",
            )
        }
    }
}

// ─── Router ───────────────────────────────────────────────────────────────────

/// Register collateral endpoints settings routes.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/settings/collateral-endpoints",
            get(get_collateral_endpoints),
        )
        .route("/settings/air-gap", get(get_air_gap))
        .route("/settings/air-gap/enable", post(enable_air_gap))
        .route("/settings/air-gap/disable", post(disable_air_gap))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::middleware::auth::ActorKind;
    use occam_shared::audit_client::AuditClient;
    use occam_shared::kms_client::{KmsClient, MockKmsClient};
    use occam_shared::types::KeyRef;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};

    /// A state for driving a handler that reaches no database: `audit` is the
    /// audit double under test, `verifier_url` where verifier-svc is said to
    /// be, `kms` the KMS.
    ///
    /// The same fields as `rest::tests::test_state`, which is private to that
    /// module; a field added to `AppState` has to be added to both.
    /// `connect_lazy` opens no socket, and the HTTP client ignores any proxy
    /// in the environment, so a local stub is reached directly.
    pub fn state(
        audit: AuditClient,
        verifier_url: &str,
        kms: Arc<dyn KmsClient>,
    ) -> AppState {
        let lazy = || {
            sqlx::postgres::PgPoolOptions::new()
                .connect_lazy("postgres://unused/unused")
                .expect("a lazy pool does not connect")
        };
        AppState {
            db: lazy(),
            kms,
            tenant_regions: Arc::new(occam_shared::tenant_region::TenantRegions::new(lazy())),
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
            http_client: reqwest::Client::builder()
                .no_proxy()
                .build()
                .expect("a plain client builds"),
            keycloak_http: reqwest::Client::new(),
            audit_svc_url: String::new(),
            verifier_svc_url: verifier_url.to_owned(),
            policy_engine_url: String::new(),
            attestation_audience: vec!["https://cp.test.invalid".to_owned()],
            kms_endpoint: None,
            system_tenant_id: uuid::Uuid::nil(),
            dp_bundle_url_prefix: None,
        }
    }

    /// An administrator, as `middleware::auth` would hand one to a handler.
    pub fn admin() -> AuthIdentity {
        AuthIdentity {
            tenant_id: uuid::Uuid::nil(),
            actor: ActorKind::Human { subject: "admin-under-test".to_owned(), client: false },
            is_admin: true,
        }
    }

    /// Assert the answer is the audit refusal: 503 and `OCCAM_ERR_016`.
    pub async fn assert_audit_refusal(response: axum::response::Response) {
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("the body reads");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("the body is JSON");
        assert_eq!(json["error_code"], "OCCAM_ERR_016", "{json}");
    }

    /// A state whose database does not answer: a lazy pool on a port nothing
    /// listens on, given up after 250 ms, and a verifier-svc nobody reaches.
    /// The listings' tests (F-EMPTYLIST) read through it.
    pub fn without_database() -> AppState {
        let mut state = state(AuditClient::accept_all(), "http://127.0.0.1:1", Arc::new(MockKmsClient::new()));
        state.db = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(250))
            .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
            .expect("a connection string that is never reached");
        state
    }

    /// Assert the answer says the dependency did not answer: 503,
    /// `OCCAM_ERR_012`, a `request_id` to quote, and nothing else in the body
    /// (no `data`, no `air_gap_mode`: no value a client could take for an
    /// answer).
    pub async fn assert_unavailable(response: axum::response::Response) {
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("the body reads");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("the body is JSON");
        assert_eq!(json["error_code"], "OCCAM_ERR_012", "{json}");
        assert!(
            json["request_id"].as_str().is_some_and(|id| uuid::Uuid::parse_str(id).is_ok()),
            "no request_id to quote: {json}"
        );
        let mut keys: Vec<&str> = json.as_object().expect("an object").keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["error_code", "message", "request_id"], "{json}");
    }

    /// A verifier-svc that counts the connections it is sent and answers each
    /// air-gap request with `air_gap_mode: true`.
    async fn verifier_stub() -> (String, Arc<AtomicUsize>) {
        verifier_stub_answering(r#"{"air_gap_mode":true,"message":"stub"}"#).await
    }

    /// A verifier-svc that counts the connections it is sent and answers each
    /// with `body`, 200.
    ///
    /// It reads the request before answering: a server that replies without
    /// reading can have its socket closed with a RST, which is how the SDK's
    /// stub flaked on Windows until 2026-09-24.
    async fn verifier_stub_answering(body: &'static str) -> (String, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a local port binds");
        let url = format!("http://{}", listener.local_addr().expect("a bound address"));
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                // The request head ends with an empty line; the POST carries
                // no body.
                let (reader, mut writer) = socket.split();
                let mut reader = tokio::io::BufReader::new(reader);
                let mut line = String::new();
                while reader.read_line(&mut line).await.is_ok_and(|n| n > 0) && line != "\r\n" {
                    line.clear();
                }
                let answer = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = writer.write_all(answer.as_bytes()).await;
                let _ = writer.shutdown().await;
            }
        });
        (url, hits)
    }

    /// The air-gap switch is not thrown when its entry is not stored.
    ///
    /// Until 2026-09-28 the switch was asked of verifier-svc first and audited
    /// after, fire-and-forget, under the system tenant - and every one of
    /// those entries had been lost. Now audit-svc refusing the entry must
    /// leave verifier-svc unasked: the stub counts zero connections.
    #[tokio::test]
    async fn the_air_gap_is_not_switched_without_its_audit_entry() {
        let (url, hits) = verifier_stub().await;
        let state = state(AuditClient::refuse_all(), &url, Arc::new(MockKmsClient::new()));

        let response = enable_air_gap(State(state), axum::Extension(admin()))
            .await
            .into_response();

        assert_audit_refusal(response).await;
        // Time for a connection the handler might have opened to be accepted.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(hits.load(Ordering::SeqCst), 0, "verifier-svc was asked anyway");
    }

    /// The control for the test above: with the entry stored, the same call
    /// reaches the stub. Without it, a stub nobody could reach would make the
    /// refusal test pass for the wrong reason.
    #[tokio::test]
    async fn the_air_gap_is_switched_once_its_audit_entry_is_stored() {
        let (url, hits) = verifier_stub().await;
        let state = state(AuditClient::accept_all(), &url, Arc::new(MockKmsClient::new()));

        let response = enable_air_gap(State(state), axum::Extension(admin()))
            .await
            .into_response();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    /// F-AIRGAPSTATE: a verifier that does not answer leaves the mode
    /// unknown, and the answer says so - 503, not `air_gap_mode: false`.
    ///
    /// To watch it fail: answer `fetch_air_gap_status`'s `None` with a 200.
    #[tokio::test]
    async fn the_air_gap_mode_is_unknown_when_the_verifier_does_not_answer() {
        let state = state(AuditClient::accept_all(), "http://127.0.0.1:1", Arc::new(MockKmsClient::new()));
        assert_unavailable(get_air_gap(State(state)).await).await;
    }

    /// The same when verifier-svc answers 200 with something that does not
    /// read as its status.
    #[tokio::test]
    async fn the_air_gap_mode_is_unknown_when_the_verifier_answer_does_not_read() {
        let (url, hits) = verifier_stub_answering("not a status").await;
        let state = state(AuditClient::accept_all(), &url, Arc::new(MockKmsClient::new()));
        assert_unavailable(get_air_gap(State(state)).await).await;
        assert_eq!(hits.load(Ordering::SeqCst), 1, "the verifier was not asked");
    }

    /// The control: a verifier that answers gives its mode, 200.
    #[tokio::test]
    async fn the_air_gap_mode_is_the_verifiers_when_it_answers() {
        let (url, _) = verifier_stub().await;
        let state = state(AuditClient::accept_all(), &url, Arc::new(MockKmsClient::new()));
        let response = get_air_gap(State(state)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("the body reads");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("the body is JSON");
        assert_eq!(json["air_gap_mode"], true, "{json}");
        assert_eq!(json["message"], "stub", "{json}");
    }
}
