//! The gateway's refusals: one stable code each, the contract of
//! `docs/specs/confidential-inference-wire.md` sections 2 and 5.
//!
//! A refusal is answered either in the clear (before a request is opened) or
//! inside the envelope (after), always with the same body shape,
//! `{"error": {"code", "message"}}`. No message repeats anything a client
//! sent (CI-OPS-01).

use std::borrow::Cow;

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

/// One refusal: a status, a stable code, a sentence, and a `Retry-After`
/// for a 429.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// The HTTP status.
    pub status: u16,
    /// The stable code of the wire contract.
    pub code: &'static str,
    /// One sentence for people.
    pub message: Cow<'static, str>,
    /// Seconds, for a 429.
    pub retry_after: Option<u64>,
    /// An RFC 9457 problem type: answered as `application/problem+json`.
    pub problem: Option<&'static str>,
}

/// RFC 9458 section 5.3: the key configuration the request names is not
/// one the gateway holds.
pub const OHTTP_KEY_PROBLEM: &str = "https://iana.org/assignments/http-problem-types#ohttp-key";

impl Refusal {
    /// A refusal with a constant sentence.
    #[must_use]
    pub const fn new(status: u16, code: &'static str, message: &'static str) -> Self {
        Self {
            status,
            code,
            message: Cow::Borrowed(message),
            retry_after: None,
            problem: None,
        }
    }

    /// A refusal whose sentence is built (it never carries client data).
    #[must_use]
    pub const fn owned(status: u16, code: &'static str, message: String) -> Self {
        Self {
            status,
            code,
            message: Cow::Owned(message),
            retry_after: None,
            problem: None,
        }
    }

    /// The same refusal, answered as this problem type.
    #[must_use]
    pub const fn problem(mut self, problem: &'static str) -> Self {
        self.problem = Some(problem);
        self
    }

    /// The same refusal, with `Retry-After`.
    #[must_use]
    pub const fn retry_after(mut self, secs: u64) -> Self {
        self.retry_after = Some(secs);
        self
    }

    /// The JSON body: `{"error": {"code", "message"}}`.
    #[must_use]
    pub fn body(&self) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "error": { "code": self.code, "message": self.message }
        }))
        .unwrap_or_default()
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let (body, content_type) = self.problem.map_or_else(
            || (self.body(), "application/json"),
            |problem| {
                // RFC 9457's members, and the gateway's code and sentence.
                let body = serde_json::to_vec(&serde_json::json!({
                    "type": problem,
                    "title": self.message,
                    "status": self.status,
                    "error": { "code": self.code, "message": self.message },
                }))
                .unwrap_or_default();
                (body, "application/problem+json")
            },
        );
        let mut response = (status, body).into_response();
        let headers = response.headers_mut();
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if let Some(secs) = self.retry_after {
            if let Ok(v) = HeaderValue::from_str(&secs.to_string()) {
                headers.insert(header::RETRY_AFTER, v);
            }
        }
        response
    }
}

// The refusals in the clear (section 2).

/// Any path but the three routes.
pub const NOT_FOUND: Refusal = Refusal::new(
    404,
    "not_found",
    "this gateway serves GET /ci/v1/keys, POST /ci/v1/attestation and POST /ci/v1/ohttp",
);
/// A known path with another method.
pub const METHOD_NOT_ALLOWED: Refusal = Refusal::new(405, "method_not_allowed", "this method is not served on this path");
/// `POST /ci/v1/attestation` without `application/json`.
pub const CONTENT_TYPE_JSON: Refusal =
    Refusal::new(415, "content_type", "POST /ci/v1/attestation takes Content-Type: application/json");
/// `POST /ci/v1/ohttp` without `message/ohttp-req`.
pub const CONTENT_TYPE_OHTTP: Refusal =
    Refusal::new(415, "content_type", "POST /ci/v1/ohttp takes Content-Type: message/ohttp-req");
/// A body over the route's bound.
pub const BODY_TOO_LARGE: Refusal = Refusal::new(413, "body_too_large", "the body is larger than this route accepts");
/// A body that did not arrive within `config::BODY_READ_SECS` (audit L-6).
pub const BODY_TIMEOUT: Refusal =
    Refusal::new(408, "body_timeout", "the body did not arrive within 30 s of the headers");
/// The attestation body is not `{"nonce": "..."}`.
pub const BODY_MALFORMED: Refusal =
    Refusal::new(400, "body_malformed", "the body must be {\"nonce\": \"...\"} and nothing else");
/// The attestation queue is full.
pub const BUSY_QUEUE: Refusal =
    Refusal::new(429, "busy", "too many attestations are waiting: try again later");
/// Too many encapsulated requests in flight.
pub const BUSY_IN_FLIGHT: Refusal =
    Refusal::new(429, "busy", "too many encapsulated requests are in flight: try again later");
/// Something that should not happen, said so.
pub const INTERNAL: Refusal = Refusal::new(500, "internal", "the gateway could not complete this request");
/// The agent answered 403: the attestation did not pass.
pub const ATTESTATION_NOT_PASSED: Refusal =
    Refusal::new(503, "attestation_not_passed", "the attestation of this VM did not pass");
/// No answer from the agent in time.
pub const AGENT_TIMEOUT: Refusal =
    Refusal::new(504, "agent_timeout", "the agent did not answer within 70 s");
/// An encapsulated request too short to be one.
pub const OHTTP_MALFORMED: Refusal =
    Refusal::new(400, "ohttp_malformed", "the body is shorter than an encapsulated request");
/// Another suite than the one.
pub const OHTTP_SUITE_REFUSED: Refusal = Refusal::new(
    422,
    "ohttp_suite_refused",
    "the only suite accepted is X-Wing (MLKEM768-X25519), HKDF-SHA256, AES-256-GCM",
);
/// No such key.
pub const OHTTP_KEY_UNKNOWN: Refusal =
    Refusal::new(400, "ohttp_key_unknown", "no key of this key_id is served: fetch GET /ci/v1/keys")
        .problem(OHTTP_KEY_PROBLEM);
/// A key erased at the end of its grace window.
pub const OHTTP_KEY_EXPIRED: Refusal = Refusal::new(
    400,
    "ohttp_key_expired",
    "this key passed its acceptance window and was erased: fetch GET /ci/v1/keys",
)
.problem(OHTTP_KEY_PROBLEM);
/// The request did not open.
pub const OHTTP_DECRYPT_FAILED: Refusal =
    Refusal::new(400, "ohttp_decrypt_failed", "the request did not open under this key");

// The refusals inside the envelope (section 5).

/// The same encapsulated request twice.
pub const REPLAY: Refusal =
    Refusal::new(409, "replay", "this encapsulated request was already opened under this key");
/// The previous key's replay memory is full.
pub const REPLAY_WINDOW_FULL: Refusal =
    Refusal::new(503, "replay_window_full", "this key accepts no more requests: use the current key");
/// Not a known-length Binary HTTP request.
pub const BHTTP_MALFORMED: Refusal =
    Refusal::new(400, "bhttp_malformed", "the request is not a known-length Binary HTTP request");
/// A method and path not relayed.
pub const ROUTE_NOT_ALLOWED: Refusal = Refusal::new(
    404,
    "route_not_allowed",
    "relayed: POST /v1/chat/completions, POST /v1/completions, POST /v1/embeddings, GET /v1/models",
);
/// No API key, or not one `Bearer <key>` the gateway reads (CI-2c).
pub const API_KEY_MISSING: Refusal = Refusal::new(
    401,
    "api_key_missing",
    "this gateway requires an API key: send Authorization: Bearer <key>",
);
/// An API key whose fingerprint is not on the gateway's list (CI-2c).
pub const API_KEY_REFUSED: Refusal = Refusal::new(401, "api_key_refused", "this API key is not one this gateway accepts");
/// The list of API keys cannot be read or is refused: no request is served
/// (CI-2c, fail closed).
pub const API_KEYS_UNAVAILABLE: Refusal = Refusal::new(
    503,
    "api_keys_unavailable",
    "this gateway's list of API keys cannot be read: no request is served",
);
/// The inference server could not be reached.
pub const UPSTREAM_UNAVAILABLE: Refusal =
    Refusal::new(502, "upstream_unavailable", "the inference server could not be reached");
/// The inference server did not answer in time.
pub const UPSTREAM_TIMEOUT: Refusal =
    Refusal::new(504, "upstream_timeout", "the inference server did not answer in time");
/// The inference server's answer is too large.
pub const UPSTREAM_TOO_LARGE: Refusal =
    Refusal::new(502, "upstream_response_too_large", "the inference server's answer is larger than relayed");
/// The inference server streamed an answer nobody asked to stream.
pub const UPSTREAM_STREAMED: Refusal = Refusal::new(
    502,
    "upstream_streamed",
    "the inference server answered a stream to a request that did not ask for one",
);
/// The inference server's stream was cut before it ended (CI-2d): the
/// final chunk of a streamed answer, as an `event: error`.
pub const UPSTREAM_STREAM_INTERRUPTED: Refusal = Refusal::new(
    502,
    "upstream_stream_interrupted",
    "the inference server's stream was cut before it ended",
);

/// `agent_unavailable`, with what went wrong (never client data).
#[must_use]
pub fn agent_unavailable(why: &str) -> Refusal {
    Refusal::owned(502, "agent_unavailable", format!("the agent's workload socket: {why}"))
}

/// `nonce_refused`, with the Relying Party nonce's own sentence (it names
/// the bound, never the nonce).
#[must_use]
pub fn nonce_refused(refusal: occam_shared::relying_party_nonce::Refusal) -> Refusal {
    Refusal::owned(422, "nonce_refused", refusal.to_string())
}

/// `rate_limited`, with its wait.
#[must_use]
pub const fn rate_limited(retry_after: u64) -> Refusal {
    Refusal::new(429, "rate_limited", "more than 3 attestations from this address in 60 s").retry_after(retry_after)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_body_is_the_code_and_the_message_only() {
        let body: serde_json::Value = serde_json::from_slice(&REPLAY.body()).expect("JSON");
        assert_eq!(
            body,
            serde_json::json!({"error": {"code": "replay", "message": REPLAY.message}})
        );
    }

    #[test]
    fn a_key_the_gateway_does_not_hold_is_the_ohttp_key_problem() {
        for refusal in [OHTTP_KEY_UNKNOWN, OHTTP_KEY_EXPIRED] {
            let code = refusal.code;
            let response = refusal.into_response();
            assert_eq!(response.status(), 400, "{code}");
            assert_eq!(response.headers()[header::CONTENT_TYPE], "application/problem+json");
        }
        assert_eq!(OHTTP_KEY_PROBLEM, "https://iana.org/assignments/http-problem-types#ohttp-key");
        assert_eq!(OHTTP_DECRYPT_FAILED.problem, None, "a request that does not open is not a key problem");
    }

    #[test]
    fn a_rate_limit_answers_retry_after() {
        let response = rate_limited(17).into_response();
        assert_eq!(response.status(), 429);
        assert_eq!(response.headers()[header::RETRY_AFTER], "17");
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
    }
}
