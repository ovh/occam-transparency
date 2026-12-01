//! Shared test helpers for enrollment-svc.
//!
//! Compiled only under `cfg(test)`.
//!
//! These live here rather than inside one module's `mod tests` because both
//! `enrollment.rs` (service-level) and `main.rs` (HTTP-level) need them, and
//! duplicating an environment guard is how two copies end up disagreeing
//! about which variables they clean up.

use std::sync::{Mutex, MutexGuard, OnceLock};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

/// Serialises every test that touches process environment variables.
///
/// `std::env::set_var` and `remove_var` are process-global, and `cargo test`
/// runs tests on many threads by default. Without this, a test that sets
/// `OCCAM_ALLOW_AUTO_PROVISION` can have it removed underneath it by another
/// test's guard dropping - so the auto-provisioning gate reads it as absent
/// and the test fails, intermittently and only when the suite is run in a
/// certain order.
///
/// The previous guard carried a comment saying such tests "must run on a
/// single thread with `--test-threads=1`". Nothing enforced that, and
/// nothing ever ran the suite at all until 2026-09-02, so the constraint
/// was never tested either. A lock enforces it without asking anyone to
/// remember a flag.
fn env_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

/// RAII guard for tweaking process env vars during a single test.
///
/// Holds [`env_lock`] for its whole lifetime, so two tests can never have
/// overlapping environment mutations. Restores nothing on drop beyond
/// removing the keys it set - that is enough here, since no test in this
/// crate depends on a pre-existing value of these variables.
pub struct EnvGuard {
    keys: Vec<&'static str>,
    // Declared after `keys` so it is released last; a poisoned lock is
    // recovered rather than propagating a panic from one failing test into
    // every other one.
    _lock: MutexGuard<'static, ()>,
}

impl EnvGuard {
    /// Hold the lock with the given variables **removed**.
    ///
    /// For tests whose subject is the absence of a variable. They need the
    /// lock just as much as the setters do: a test asserting "the flag is
    /// unset" fails whenever a concurrent test has set it, and clearing the
    /// variable without the lock is what broke
    /// `test_auto_provisioning_does_not_whitelist_mrenclave` - it wiped the
    /// flag out from under a test that was holding the guard.
    pub fn unset(keys: &[&'static str]) -> Self {
        let lock = env_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for k in keys {
            std::env::remove_var(k);
        }
        Self {
            keys: keys.to_vec(),
            _lock: lock,
        }
    }

    /// The router admitting `token` as api-gw's (S-DBROLES): its SHA-256 in
    /// `OCCAM_INTERNAL_ACCEPT_API_GW`, as the chart sets it, and every other
    /// accept variable removed, for the lifetime of the guard.
    pub fn api_gw_token(token: &str) -> Self {
        let digest = occam_shared::internal_auth::token_digest(token).iter().fold(String::new(), |mut s, b| {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
            s
        });
        let guard = Self::set(&[("OCCAM_INTERNAL_ACCEPT_API_GW", digest.as_str())]);
        std::env::remove_var("OCCAM_INTERNAL_ACCEPT_LEGACY");
        guard
    }

    /// Set the given variables for the lifetime of the guard.
    pub fn set(pairs: &[(&'static str, &str)]) -> Self {
        let lock = env_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (k, v) in pairs {
            std::env::set_var(k, v);
        }
        Self {
            keys: pairs.iter().map(|(k, _)| *k).collect(),
            _lock: lock,
        }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for k in &self.keys {
            std::env::remove_var(k);
        }
    }
}

/// Build a bootstrap token the service will accept, signed with `key`: an
/// `exp` far in the future and a fresh random `jti`, so two calls are two
/// tokens and neither is already spent.
///
/// Format: `<payload_b64url>.<sig_hex>`, HMAC-SHA256 over the raw payload.
///
/// Until 2026-09-28 the payload was `{"exp":99999999999}` alone, and this
/// comment said the service did not enforce it. It does now, and it also
/// requires a `jti` it spends on first use: that old payload is refused
/// (`bootstrap token has no jti`), which is the transition rule.
#[must_use]
pub fn make_bootstrap_token(key: &[u8]) -> String {
    let payload = format!(r#"{{"exp":99999999999,"jti":"{}"}}"#, uuid::Uuid::new_v4());
    sign_bootstrap_payload(key, payload.as_bytes())
}

/// Sign an arbitrary bootstrap-token payload with `key`, for the tests of
/// what the service does with a well-signed payload it must still refuse.
#[must_use]
pub fn sign_bootstrap_payload(key: &[u8], payload: &[u8]) -> String {
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload);
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(payload);
    let sig = mac.finalize().into_bytes();
    format!("{}.{}", payload_b64, hex::encode(sig))
}

/// The secret every test service issues and checks enrolment nonces under,
/// standing in for `OCCAM_INTERNAL_TOKEN`.
pub const TEST_NONCE_SECRET: &[u8] = b"test-internal-token-0123456789abcdef";

/// [`TEST_NONCE_SECRET`], in the form `EnrollmentService::new` takes.
#[must_use]
pub fn test_nonce_secret() -> zeroize::Zeroizing<Vec<u8>> {
    zeroize::Zeroizing::new(TEST_NONCE_SECRET.to_vec())
}

/// A nonce a test service accepts, issued now: what `POST /enroll/nonce`
/// would have answered. Fresh at each call, like an agent's per attempt.
#[must_use]
pub fn fresh_enrolment_nonce() -> Vec<u8> {
    let now = u64::try_from(chrono::Utc::now().timestamp()).expect("a clock after 1970");
    occam_shared::enrolment_nonce::issue(TEST_NONCE_SECRET, now).to_vec()
}

/// An error body in the shape verifier-svc's `answer_failed`,
/// `nras_unavailable_response` and `audit_unavailable_response` write
/// (`ErrorBody`: `error`, `request_id`, `error_code`, and the two GPU fields
/// of B300-13 and B300-09). ISS-3, 2026-10-15.
#[must_use]
pub fn verifier_error_body(error: &str, code: &str) -> String {
    serde_json::json!({
        "error": error,
        "request_id": STUB_VERIFIER_REQUEST_ID,
        "error_code": code,
        "gpu_refusal": null,
        "gpu_verdict_source": null,
    })
    .to_string()
}

/// The `request_id` of every [`verifier_error_body`]: verifier-svc's own,
/// which must never reach the agent.
pub const STUB_VERIFIER_REQUEST_ID: &str = "6f1c3a52-7b0e-4c1e-9a55-1d2f0c3b4a59";

/// A verifier-svc on 127.0.0.1 answering `POST /verify` with `status` and
/// `body`, whatever the request; its base URL, for `VerifierClient::new`.
pub async fn stub_verifier(status: u16, body: String) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a local port");
    let addr = listener.local_addr().expect("its address");
    let app = axum::Router::new().route(
        "/verify",
        axum::routing::post(move || {
            let body = body.clone();
            async move {
                (
                    axum::http::StatusCode::from_u16(status).expect("a status"),
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    body,
                )
            }
        }),
    );
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("the stub serves");
    });
    format!("http://{addr}")
}

/// A base URL nothing listens on: a port bound, then let go, so a
/// connection to it is refused.
#[must_use]
pub fn refused_base_url() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a local port");
    let addr = listener.local_addr().expect("its address");
    drop(listener);
    format!("http://{addr}")
}

/// 2026-11-01T00:00:00Z, thirty days before the enrolment-credential
/// cutover (`occam_shared::enrolment_credential::DEFAULT_CUTOVER_UNIX`,
/// 2026-12-01): the clock every test service judges the cutover against
/// unless it says otherwise (DATEFIX, 2026-12-01). Until that day the tests
/// read the wall clock, and 48 of them, written for the transition, failed
/// the morning the cutover came.
pub fn before_the_cutover_unix() -> i64 {
    occam_shared::enrolment_credential::DEFAULT_CUTOVER_UNIX - 30 * 86_400
}

/// 2026-12-01T00:00:00Z, the cutover's first second: the clock of a test
/// that holds what changes from that day.
pub fn at_the_cutover_unix() -> i64 {
    occam_shared::enrolment_credential::DEFAULT_CUTOVER_UNIX
}
