//! One log line per error the gateway answers, under the `request_id` it gave
//! the caller (S-REQLOG, 2026-10-11).
//!
//! Every error body of this API carries a `request_id` (`ErrorResponse`), and
//! the pages tell a customer to quote it to support. Until 2026-10-11 nothing in
//! api-gw logged it: `rest::error_response`, `middleware::auth` and some thirty
//! hand-written bodies each drew a fresh UUID and returned it, so the id a
//! customer quoted found no line (enrollment-svc logged its own; api-gw did
//! not). Found by the review of the customer documentation on 2026-10-10.
//! Logging at each of those sites would have left the next one silent, so it is
//! done once, here, on the way out: a response with an error status whose body
//! is the error shape is logged, and passed on byte for byte.
//!
//! What a line says: the request id, the status, the error code and the
//! message from the body - the message is the one the caller was given,
//! generic by design (`rest::error_response`) - and the request's method and
//! path, never its query string, which carries values a caller chose. A 5xx is
//! logged at `warn`, a 4xx at `info`, a 429 at `debug`: the rate limiter
//! already logs each of its refusals at `warn`, and a flood of them would
//! otherwise double in the log.
//!
//! What is not logged: a response without the error shape (axum's plain-text
//! 413, 415 and 422, a 404 for no route), which names no request id to look up,
//! and a body whose size is not known exactly or exceeds [`MAX_READ_BODY`],
//! which is passed on unread.

use axum::body::{Body, HttpBody as _};
use axum::extract::Request;
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::Response;

/// The largest error body read for its `request_id`. An error body of this API
/// is a few hundred bytes; a larger one is passed on unread.
pub const MAX_READ_BODY: u64 = 16 * 1024;

/// What one error line carries from the body.
#[derive(Debug, PartialEq, Eq)]
pub struct ErrorLine {
    /// The `request_id` the caller was given.
    pub request_id: String,
    /// `OCCAM_ERR_nnn`, or empty when the body named none.
    pub error_code: String,
    /// The message the caller was given, or empty.
    pub message: String,
}

/// The error shape's fields from a response body, or `None` when the body is
/// not that shape: not JSON, or no string `request_id`.
#[must_use]
pub fn error_line(body: &[u8]) -> Option<ErrorLine> {
    let json: serde_json::Value = serde_json::from_slice(body).ok()?;
    let request_id = json.get("request_id")?.as_str()?.to_owned();
    let field = |name: &str| {
        json.get(name)
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    Some(ErrorLine {
        request_id,
        error_code: field("error_code"),
        message: field("message"),
    })
}

/// Run the request; log the response when it is an error with the error shape.
pub async fn log_error_responses(request: Request, next: Next) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let response = next.run(request).await;
    let status = response.status();
    if !(status.is_client_error() || status.is_server_error()) {
        return response;
    }
    if response
        .body()
        .size_hint()
        .exact()
        .is_none_or(|size| size > MAX_READ_BODY)
    {
        return response;
    }
    let (parts, body) = response.into_parts();
    match axum::body::to_bytes(body, usize::try_from(MAX_READ_BODY).unwrap_or(usize::MAX)).await {
        Ok(bytes) => {
            if let Some(line) = error_line(&bytes) {
                log(status, &method, &path, &line);
            }
            Response::from_parts(parts, Body::from(bytes))
        }
        Err(e) => {
            // A body that announced its exact size and could not be read: it
            // is gone, so the caller gets the status with an empty body, and
            // the log says so.
            tracing::warn!(error = %e, %method, path, status = status.as_u16(), "an error body could not be read");
            Response::from_parts(parts, Body::empty())
        }
    }
}

fn log(status: StatusCode, method: &Method, path: &str, line: &ErrorLine) {
    let code = status.as_u16();
    if status == StatusCode::TOO_MANY_REQUESTS {
        tracing::debug!(request_id = %line.request_id, status = code, error_code = %line.error_code, %method, path, error_message = %line.message, "error answered");
    } else if status.is_server_error() {
        tracing::warn!(request_id = %line.request_id, status = code, error_code = %line.error_code, %method, path, error_message = %line.message, "error answered");
    } else {
        tracing::info!(request_id = %line.request_id, status = code, error_code = %line.error_code, %method, path, error_message = %line.message, "error answered");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use axum::Router;
    use std::sync::{Arc, Mutex};
    use tower::ServiceExt as _;

    const REQUEST_ID: &str = "0f9e8d7c-6b5a-4938-8271-605f4e3d2c1b";

    /// The log lines written while it is held, captured in memory.
    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("the capture").extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Captured {
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().expect("the capture")).into_owned()
        }
    }

    /// Every event of this thread, from `debug` up, into a [`Captured`].
    fn capture() -> (Captured, tracing::subscriber::DefaultGuard) {
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .finish();
        (captured, tracing::subscriber::set_default(subscriber))
    }

    fn error_body() -> serde_json::Value {
        serde_json::json!({
            "error_code": "OCCAM_ERR_015",
            "message": "No such thing",
            "request_id": REQUEST_ID,
        })
    }

    /// A router answering `/missing` with the error shape (404), `/broken`
    /// with it (503), `/plain` with a plain-text 413 and `/fine` with a 200
    /// whose body looks like the error shape, behind the layer.
    fn router() -> Router {
        Router::new()
            .route(
                "/missing",
                get(|| async { (StatusCode::NOT_FOUND, axum::Json(error_body())) }),
            )
            .route(
                "/broken",
                get(|| async { (StatusCode::SERVICE_UNAVAILABLE, axum::Json(error_body())) }),
            )
            .route("/plain", get(|| async { (StatusCode::PAYLOAD_TOO_LARGE, "too large") }))
            .route("/fine", get(|| async { axum::Json(error_body()) }))
            .layer(axum::middleware::from_fn(log_error_responses))
    }

    async fn call(path: &str) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        let response = router()
            .oneshot(
                Request::builder()
                    .uri(format!("{path}?secret=do-not-log"))
                    .body(Body::empty())
                    .expect("the request builds"),
            )
            .await
            .expect("the router answers");
        let status = response.status();
        let headers = response.headers().clone();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("the body reads");
        (status, headers, body.to_vec())
    }

    #[test]
    fn the_error_shape_is_read_and_nothing_else() {
        let body = serde_json::to_vec(&error_body()).expect("serialises");
        assert_eq!(
            error_line(&body),
            Some(ErrorLine {
                request_id: REQUEST_ID.to_owned(),
                error_code: "OCCAM_ERR_015".to_owned(),
                message: "No such thing".to_owned(),
            })
        );
        assert_eq!(error_line(br#"{"error_code":"OCCAM_ERR_015","message":"m"}"#), None);
        assert_eq!(error_line(br#"{"request_id":7}"#), None);
        assert_eq!(error_line(b"too large"), None);
    }

    /// An error with the error shape is logged under its request id, with its
    /// status, code, method and path and without the query string, and is
    /// passed on byte for byte.
    ///
    /// To watch it fail: return `response` before reading it, for every
    /// status.
    #[tokio::test]
    async fn an_error_answered_is_logged_under_its_request_id() {
        let (captured, _guard) = capture();
        let (status, headers, body) = call("/missing").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body, serde_json::to_vec(&error_body()).expect("serialises"));
        assert_eq!(
            headers.get("content-type").map(axum::http::HeaderValue::as_bytes),
            Some(&b"application/json"[..])
        );
        let log = captured.text();
        let line = log
            .lines()
            .find(|l| l.contains("error answered"))
            .unwrap_or_else(|| panic!("no line for the error: {log:?}"));
        for needle in [REQUEST_ID, "status=404", "OCCAM_ERR_015", "method=GET", "/missing", "INFO"] {
            assert!(line.contains(needle), "{needle:?} not in {line:?}");
        }
        assert!(!log.contains("do-not-log"), "the query string reached the log: {log:?}");
    }

    /// A 5xx is logged at `warn`.
    #[tokio::test]
    async fn a_server_error_is_logged_as_a_warning() {
        let (captured, _guard) = capture();
        let (status, _, _) = call("/broken").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let log = captured.text();
        assert!(
            log.lines().any(|l| l.contains("error answered") && l.contains("WARN") && l.contains(REQUEST_ID)),
            "{log:?}"
        );
    }

    /// A success is not read, and a body without the error shape is passed on
    /// as it was and logged by nobody here.
    #[tokio::test]
    async fn a_success_or_a_plain_error_is_passed_on_unlogged() {
        let (captured, _guard) = capture();
        let (status, _, body) = call("/fine").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, serde_json::to_vec(&error_body()).expect("serialises"));
        let (status, _, body) = call("/plain").await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(body, b"too large");
        assert!(!captured.text().contains("error answered"), "{:?}", captured.text());
    }

    /// The gateway's own router logs the errors it answers: a request with no
    /// credential is refused 401 by the authentication layer, and that refusal's
    /// request id is in the log.
    ///
    /// To watch it fail: take the layer out of `build_router`.
    #[tokio::test]
    async fn the_gateway_logs_an_error_it_answers() {
        let (captured, _guard) = capture();
        let state = crate::rest::collateral_endpoints::tests::state(
            occam_shared::audit_client::AuditClient::accept_all(),
            "http://127.0.0.1:1",
            Arc::new(occam_shared::kms_client::MockKmsClient::new()),
        );
        let response = crate::build_router(state)
            .oneshot(
                Request::builder()
                    .uri("/api/v1/tenants")
                    .body(Body::empty())
                    .expect("the request builds"),
            )
            .await
            .expect("the router answers");
        // 401 from the authentication layer; 429 if the process-wide rate
        // limiter, which every test of this binary shares, has seen too many
        // requests from this address. Both are refusals with the error shape.
        assert!(
            matches!(response.status(), StatusCode::UNAUTHORIZED | StatusCode::TOO_MANY_REQUESTS),
            "{}",
            response.status()
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("the body reads");
        let line = error_line(&body).expect("the 401 has the error shape");
        let log = captured.text();
        assert!(
            log.lines().any(|l| l.contains("error answered") && l.contains(&line.request_id)),
            "the 401's request id {} is not in the log: {log:?}",
            line.request_id
        );
    }
}
