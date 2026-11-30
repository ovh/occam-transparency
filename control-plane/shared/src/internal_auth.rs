//! Authentication for Control-Plane service-to-service traffic.
//!
//! Until 2026-09 `audit-svc`, `policy-engine` and `verifier-svc` had no
//! authentication middleware at all. The consequences were not subtle:
//!
//! * `GET /api/v1/audit?tenant_id=<any>` returned **decrypted** entries for
//!   any tenant, and `POST /internal/audit` accepted forged entries that
//!   chained correctly, so `verify_chain` would then validate them.
//! * `policy-engine` took its tenant from an `X-Tenant-Id` header, so the
//!   MRENCLAVE and MRSIGNER whitelists - the values that decide whether an
//!   attestation passes - were rewritable by anything that could reach the
//!   pod.
//! * `verifier-svc`'s `/admin/air-gap/{enable,disable}` was open.
//!
//! ## One token per calling service (S-DBROLES, 2026-11-13)
//!
//! From 2026-09 to 2026-11-13 this was ONE bearer token shared by the five
//! services: it answered "did this come from a control-plane service?" and
//! nothing more, so a foothold in the verifier could call the policy engine
//! or purge an audit log as api-gw (the logic and security review of
//! 2026-11-07). Now:
//!
//! * each service sends its own token, `OCCAM_INTERNAL_TOKEN`
//!   ([`internal_token`], attached by [`crate::http::build_internal_http_client`]);
//! * each callee holds, for each of its callers
//!   ([`crate::service_identity::Service::callers`]), the SHA-256 of that
//!   caller's token in `OCCAM_INTERNAL_ACCEPT_<CALLER>` (`API_GW`,
//!   `ENROLLMENT_SVC`, `POLICY_ENGINE`, `VERIFIER_SVC`), and accepts a
//!   request only when the SHA-256 of its bearer token equals one of them
//!   ([`AcceptList::from_env`], [`require_internal_token`]). A callee holds
//!   digests, never a caller's token: reading a callee's environment gives
//!   nothing to send.
//!
//! The request is logged with the caller it was admitted as, and a refusal
//! with none.
//!
//! ### The switch
//!
//! A deployment upgraded from the shared token keeps, until its
//! decision-plane guests are rebuilt, guests that send the old token. Each
//! callee that the guests call (audit-svc, enrollment-svc) is also given
//! `OCCAM_INTERNAL_ACCEPT_LEGACY`, the old token's digest, admitted under the
//! caller name `legacy`; the chart sets it while `internalAuth.acceptLegacy`
//! is true, and the operator turns that off once `after-deploy` has rebuilt
//! the guests (`docs/operations/deployment.md`, *One database role and one
//! token per service*). The guests' own verifier and policy engine are
//! called by their api-gw alone, which a rebuild changes together.
//!
//! ## What this is not
//!
//! It carries no tenant claim: the internal APIs still take `tenant_id` as a
//! parameter, and a compromised caller can still ask for any tenant within
//! the routes its callee serves. Which ROUTES a caller may reach is not
//! narrowed either: enrollment-svc's token opens every route of audit-svc
//! that api-gw's does. Both would need a claim per route; written in the row.
//!
//! ## Fail-closed
//!
//! A service whose `OCCAM_INTERNAL_TOKEN` is unset refuses to start, and a
//! callee with no accepted digest at all ([`AcceptList::from_env`] answers
//! `None`) refuses to start too. There is no "nothing configured, allow
//! everything" mode, because that is the state being fixed.

use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use subtle::ConstantTimeEq;

use crate::service_identity::Service;

/// Environment variable holding the token this service SENDS.
pub const INTERNAL_TOKEN_ENV: &str = "OCCAM_INTERNAL_TOKEN";

/// Prefix of the variables naming the digest of each caller's token, which a
/// callee ACCEPTS: `OCCAM_INTERNAL_ACCEPT_API_GW`, and so on.
pub const ACCEPT_ENV_PREFIX: &str = "OCCAM_INTERNAL_ACCEPT_";

/// The caller name a request admitted by the shared token of before is
/// logged under, during the switch.
pub const LEGACY_CALLER: &str = "legacy";

/// Minimum accepted token length, in characters.
///
/// 32 characters of base64 is ~192 bits. The point is to reject a token
/// that someone set to `changeme` while wiring the chart.
const MIN_TOKEN_LEN: usize = 32;

/// The message a service fails with when the token is missing or too short.
pub const MISSING_TOKEN_MESSAGE: &str = "\
OCCAM_INTERNAL_TOKEN is not set, or is shorter than 32 characters. \
Each Control-Plane service authenticates to the others with a bearer token \
of its own (S-DBROLES); without it this service cannot call them, and a \
service that accepts calls would accept them from anything able to reach \
its pod. deployment/control-plane/06-deploy.sh creates one Secret per service \
(occam-internal-auth-<service>).";

/// The message a callee fails with when it accepts no caller at all.
pub const NO_ACCEPTED_CALLER_MESSAGE: &str = "\
No OCCAM_INTERNAL_ACCEPT_<CALLER> variable holds a SHA-256 (64 lowercase hex \
characters) of a caller's token. This service would answer nobody, or, \
without the check, anybody: it refuses to start. deployment/control-plane/06-deploy.sh writes \
the digests of each callee's callers into the chart (S-DBROLES).";

/// The configured internal token, if it is present and long enough.
///
/// Returns `None` rather than an empty string so that a caller cannot
/// accidentally treat "unset" as "matches the empty token".
#[must_use]
pub fn internal_token() -> Option<String> {
    let value = std::env::var(INTERNAL_TOKEN_ENV).ok()?;
    let value = value.trim().to_string();
    if value.len() < MIN_TOKEN_LEN {
        return None;
    }
    Some(value)
}

/// The SHA-256 of a token, in lowercase hex: what a callee's accept list
/// holds for it, and what `deployment/control-plane/06-deploy.sh` writes (`sha256sum`).
#[must_use]
pub fn token_digest(token: &str) -> [u8; 32] {
    crate::crypto::sha256(token.as_bytes())
}

/// The environment variable a callee reads `caller`'s digest from.
#[must_use]
pub fn accept_env(caller: Service) -> String {
    format!("{ACCEPT_ENV_PREFIX}{}", caller.name().replace('-', "_").to_ascii_uppercase())
}

/// The digests a callee accepts, each with the caller it admits.
#[derive(Clone, Debug, Default)]
pub struct AcceptList {
    entries: Vec<(&'static str, [u8; 32])>,
}

impl AcceptList {
    /// The accept list of `callee`, from its environment: one digest per
    /// caller of [`Service::callers`] whose variable is set, and the legacy
    /// digest when `OCCAM_INTERNAL_ACCEPT_LEGACY` is set. A variable that is
    /// set and not 64 lowercase hex characters is an error, never skipped.
    ///
    /// # Errors
    ///
    /// The name of a malformed variable, or [`NO_ACCEPTED_CALLER_MESSAGE`]
    /// when no caller is accepted.
    pub fn from_env(callee: Service) -> Result<Self, String> {
        let mut entries = Vec::new();
        let named = callee
            .callers()
            .iter()
            .map(|c| (c.name(), accept_env(*c)))
            .chain(std::iter::once((LEGACY_CALLER, format!("{ACCEPT_ENV_PREFIX}LEGACY"))));
        for (caller, var) in named {
            let Ok(value) = std::env::var(&var) else { continue };
            let value = value.trim();
            if value.is_empty() {
                continue;
            }
            let digest = parse_digest(value).ok_or_else(|| {
                format!("{var} is not a SHA-256 in lowercase hex (64 characters): refusing to start")
            })?;
            entries.push((caller, digest));
        }
        if entries.iter().all(|(c, _)| *c == LEGACY_CALLER) && !entries.is_empty() {
            // The legacy digest alone is a deployment half-written: say so,
            // but it admits what it admitted before.
            tracing::warn!("only the legacy shared token is accepted: no caller of its own is configured");
        }
        if entries.is_empty() {
            return Err(NO_ACCEPTED_CALLER_MESSAGE.to_owned());
        }
        Ok(Self { entries })
    }

    /// An accept list of the given tokens, for tests and for a service that
    /// builds it otherwise.
    #[must_use]
    pub fn of_tokens(entries: &[(&'static str, &str)]) -> Self {
        Self { entries: entries.iter().map(|(c, t)| (*c, token_digest(t))).collect() }
    }

    /// A list admitting `token` as api-gw's alone: the tests of the four
    /// callees' routers, whose requests stand for api-gw's.
    #[cfg(any(test, feature = "test-mocks"))]
    #[must_use]
    pub fn api_gw(token: &str) -> Self {
        Self { entries: vec![(Service::ApiGw.name(), token_digest(token))] }
    }

    /// The callers this list admits, in order.
    #[must_use]
    pub fn callers(&self) -> Vec<&'static str> {
        self.entries.iter().map(|(c, _)| *c).collect()
    }

    /// The caller `presented` is the token of, compared in constant time
    /// against every entry (no early exit: which entry matched is not
    /// leaked by the time taken).
    #[must_use]
    pub fn admit(&self, presented: &str) -> Option<&'static str> {
        let digest = token_digest(presented);
        let mut found = None;
        for (caller, expected) in &self.entries {
            if bool::from(digest.ct_eq(expected)) && found.is_none() {
                found = Some(*caller);
            }
        }
        found
    }
}

/// 64 lowercase hex characters as 32 bytes.
fn parse_digest(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in value.as_bytes().chunks(2).enumerate() {
        let s = std::str::from_utf8(chunk).ok()?;
        out[i] = u8::from_str_radix(s, 16).ok()?;
    }
    Some(out)
}

/// The caller a request was admitted as, put in its extensions by
/// [`require_internal_token`] for a handler that wants to name it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InternalCaller(pub &'static str);

/// Middleware requiring `Authorization: Bearer <a caller's token>`.
///
/// Apply with
/// `router.layer(axum::middleware::from_fn_with_state(accept, require_internal_token))`.
///
/// SECURITY: the token is hashed and the digest compared in constant time
/// with each accepted one: neither a token's prefix nor which caller's it
/// is leaks through timing, and the callee never holds a caller's token.
pub async fn require_internal_token(
    axum::extract::State(accept): axum::extract::State<AcceptList>,
    mut request: Request,
    next: Next,
) -> Response {
    let presented = request
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");

    let Some(caller) = (!presented.is_empty()).then(|| accept.admit(presented)).flatten() else {
        tracing::warn!(
            path = %request.uri().path(),
            "rejected internal request without a valid Control-Plane token"
        );
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(crate::ErrorResponse {
                error_code: crate::OccamErrorCode::CertExpiredOrRevoked,
                message: "Control-Plane authentication required".to_string(),
                request_id: uuid::Uuid::new_v4(),
            }),
        )
            .into_response();
    };
    tracing::debug!(path = %request.uri().path(), caller, "internal request admitted");
    request.extensions_mut().insert(InternalCaller(caller));
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use std::sync::{Mutex, OnceLock};

    use axum::body::Body;
    use axum::routing::get;
    use axum::Router;
    use tower_service::Service as _;

    use super::*;

    /// Serialises the tests that mutate process-wide environment variables.
    ///
    /// `set_var` and `remove_var` are process-global and `cargo test`
    /// runs on many threads, so without this one test clears the
    /// variable while the other is reading it.
    fn env_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    fn hex_of(d: [u8; 32]) -> String {
        use std::fmt::Write as _;
        d.iter().fold(String::with_capacity(64), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
    }

    #[test]
    fn token_must_be_long_enough() {
        let _guard = env_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        std::env::set_var(INTERNAL_TOKEN_ENV, "short");
        assert!(internal_token().is_none());

        let long = "a".repeat(MIN_TOKEN_LEN);
        std::env::set_var(INTERNAL_TOKEN_ENV, &long);
        assert_eq!(internal_token().as_deref(), Some(long.as_str()));

        std::env::remove_var(INTERNAL_TOKEN_ENV);
        assert!(internal_token().is_none());
    }

    #[test]
    fn token_is_trimmed() {
        let _guard = env_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let long = "b".repeat(MIN_TOKEN_LEN);
        std::env::set_var(INTERNAL_TOKEN_ENV, format!("  {long}\n"));
        assert_eq!(internal_token().as_deref(), Some(long.as_str()));
        std::env::remove_var(INTERNAL_TOKEN_ENV);
    }

    /// The digest is the one `sha256sum` prints for the token's bytes, which
    /// is how `deployment/control-plane/06-deploy.sh` writes it (`printf %s TOKEN | sha256sum`).
    /// Vector: `printf %s abc | sha256sum`.
    #[test]
    fn the_digest_is_sha256sums() {
        assert_eq!(
            hex_of(token_digest("abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(accept_env(Service::ApiGw), "OCCAM_INTERNAL_ACCEPT_API_GW");
        assert_eq!(accept_env(Service::EnrollmentSvc), "OCCAM_INTERNAL_ACCEPT_ENROLLMENT_SVC");
    }

    /// S-DBROLES: a callee's accept list reads its callers' variables and no
    /// other service's; a malformed digest stops it; none at all stops it.
    #[test]
    fn a_callee_reads_its_callers_digests_and_no_one_elses() {
        let _guard = env_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let vars = ["API_GW", "ENROLLMENT_SVC", "POLICY_ENGINE", "VERIFIER_SVC", "AUDIT_SVC", "LEGACY"];
        let clear = || {
            for v in vars {
                std::env::remove_var(format!("{ACCEPT_ENV_PREFIX}{v}"));
            }
        };
        clear();
        let tokens: Vec<(String, String)> =
            vars.iter().map(|v| ((*v).to_owned(), format!("{}-token-of-at-least-32-characters", v.to_lowercase()))).collect();
        for (v, t) in &tokens {
            std::env::set_var(format!("{ACCEPT_ENV_PREFIX}{v}"), hex_of(token_digest(t)));
        }
        let token_of = |v: &str| tokens.iter().find(|(n, _)| n == v).map(|(_, t)| t.clone()).expect("a token");

        let policy = AcceptList::from_env(Service::PolicyEngine).expect("one caller");
        assert_eq!(policy.callers(), vec!["api-gw", LEGACY_CALLER]);
        assert_eq!(policy.admit(&token_of("API_GW")), Some("api-gw"));
        for other in ["ENROLLMENT_SVC", "POLICY_ENGINE", "VERIFIER_SVC", "AUDIT_SVC"] {
            assert_eq!(policy.admit(&token_of(other)), None, "the policy engine admits {other}");
        }
        let verifier = AcceptList::from_env(Service::VerifierSvc).expect("two callers");
        assert_eq!(verifier.callers(), vec!["api-gw", "enrollment-svc", LEGACY_CALLER]);
        assert_eq!(verifier.admit(&token_of("POLICY_ENGINE")), None);
        let audit = AcceptList::from_env(Service::AuditSvc).expect("four callers");
        assert_eq!(audit.callers(), vec!["api-gw", "enrollment-svc", "policy-engine", "verifier-svc", LEGACY_CALLER]);
        assert_eq!(audit.admit(&token_of("AUDIT_SVC")), None, "audit-svc admits itself");
        assert_eq!(audit.admit(&token_of("LEGACY")), Some(LEGACY_CALLER));
        assert_eq!(audit.admit(""), None);

        std::env::set_var(format!("{ACCEPT_ENV_PREFIX}API_GW"), "ABCDEF");
        assert!(AcceptList::from_env(Service::EnrollmentSvc).is_err(), "a malformed digest skipped");
        let upper = hex_of(token_digest(&token_of("API_GW"))).to_ascii_uppercase();
        std::env::set_var(format!("{ACCEPT_ENV_PREFIX}API_GW"), upper);
        assert!(AcceptList::from_env(Service::EnrollmentSvc).is_err(), "upper-case hex admitted");
        clear();
        assert_eq!(AcceptList::from_env(Service::AuditSvc).err().as_deref(), Some(NO_ACCEPTED_CALLER_MESSAGE));
        // A caller's own token as the digest's value is not a digest.
        std::env::set_var(format!("{ACCEPT_ENV_PREFIX}API_GW"), token_of("API_GW"));
        assert!(AcceptList::from_env(Service::PolicyEngine).is_err());
        clear();
    }

    /// The middleware admits a caller's token, names it, and refuses another
    /// service's, a missing one and the digest itself presented as a token.
    #[tokio::test]
    async fn the_middleware_admits_only_a_listed_callers_token() {
        let accept = AcceptList::of_tokens(&[("api-gw", "api-gw-token-of-at-least-32-characters")]);
        let digest = hex_of(token_digest("api-gw-token-of-at-least-32-characters"));
        let app = Router::new()
            .route(
                "/x",
                get(|axum::Extension(InternalCaller(c)): axum::Extension<InternalCaller>| async move { c }),
            )
            .layer(axum::middleware::from_fn_with_state(accept, require_internal_token));
        let call = |auth: Option<String>| {
            let mut b = Request::builder().uri("/x");
            if let Some(a) = auth {
                b = b.header("authorization", a);
            }
            let mut svc = app.clone();
            async move { svc.call(b.body(Body::empty()).expect("a request")).await }
        };
        let ok = call(Some("Bearer api-gw-token-of-at-least-32-characters".into())).await.expect("served");
        assert_eq!(ok.status(), StatusCode::OK);
        let body = axum::body::to_bytes(ok.into_body(), 1024).await.expect("a body");
        assert_eq!(&body[..], b"api-gw");
        for refused in [
            None,
            Some("Bearer verifier-token-of-at-least-32-characters".to_owned()),
            Some(format!("Bearer {digest}")),
            Some("Bearer ".to_owned()),
            Some("api-gw-token-of-at-least-32-characters".to_owned()),
        ] {
            let r = call(refused.clone()).await.expect("served");
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{refused:?}");
        }
    }
}
