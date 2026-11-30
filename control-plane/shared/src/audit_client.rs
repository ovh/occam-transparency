//! Audit client for CP services: an action happens only once its entry is
//! stored.
//!
//! Sends audit entries to `audit-svc` via HTTP POST. [`AuditClient::require`]
//! is the only way to write one, and it says whether audit-svc stored it.
//! Callers write the entry **before** the action it describes, and do not
//! perform the action when it was not stored: the caller answers
//! [`AUDIT_UNAVAILABLE_MESSAGE`] (`OCCAM_ERR_016`, 503) and nothing changes.
//!
//! # Why this changed (2026-09-28)
//!
//! Until then `record` was fire-and-forget: "audit writes must never break the
//! happy path". That day every entry filed under the system tenant was found
//! to have been lost since the product existed - an administrator's session,
//! the air-gap switch, regional keys rotated or deleted - each request
//! answering 204 while audit-svc refused the seal. Nothing noticed, because
//! nothing could: the path that lost the entry was built not to tell. The
//! user decided that day that an audit entry is mandatory. The cost is stated
//! plainly: while audit-svc is down, nothing audited can happen - no
//! administration, no enrolment, no attestation result.
//!
//! An entry written before its action can describe an action that then
//! failed. That is the accepted side: no action exists without its entry,
//! and an entry without its effect is visible, where an effect without its
//! entry is not.

use reqwest::Client;
use serde::Serialize;
use uuid::Uuid;

use crate::http::build_internal_http_client;
use crate::types::{ActorType, AuditAction};

/// Internal URL of the audit-svc `/internal/audit` endpoint.
/// Uses HTTPS because audit-svc serves TLS (ephemeral self-signed cert).
const AUDIT_SVC_URL: &str = "https://occam-audit-svc.occam-system.svc:8447/internal/audit";

/// What a caller answers when [`AuditClient::require`] fails, with
/// `OCCAM_ERR_016` and 503. The action did not happen.
pub const AUDIT_UNAVAILABLE_MESSAGE: &str =
    "The action was not performed: its audit entry could not be stored";

// =============================================================================
// AuditEntry - mirrors audit-svc CreateAuditEntryRequest
// =============================================================================

/// Payload sent to audit-svc for each auditable event.
///
/// The `details_plaintext` field is encrypted by audit-svc before storage;
/// it **must not** contain already-encrypted bytes.
#[derive(Debug, Clone, Serialize)]
pub struct AuditEntry {
    /// Tenant that owns this audit entry.
    pub tenant_id: Uuid,
    /// Type of actor that triggered the action.
    pub actor: ActorType,
    /// Opaque identifier of the actor (user ID, enclave ID, `"system"`…).
    pub actor_id: String,
    /// The audited action.
    pub action: AuditAction,
    /// Related enclave, if applicable.
    pub enclave_id: Option<Uuid>,
    /// Plaintext details - encrypted by audit-svc before persistence.
    pub details_plaintext: Vec<u8>,
}

/// The entry was not stored, so the action it describes must not happen.
///
/// Carries nothing: the reason is already in the log, and a caller has one
/// thing to do with it - refuse, with [`AUDIT_UNAVAILABLE_MESSAGE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditUnavailable;

impl std::fmt::Display for AuditUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(AUDIT_UNAVAILABLE_MESSAGE)
    }
}

impl std::error::Error for AuditUnavailable {}

// =============================================================================
// AuditClient
// =============================================================================

/// Lightweight HTTP client for posting audit entries to `audit-svc`.
///
/// Cloning is cheap (`reqwest::Client` is internally `Arc`-backed). There is
/// no `new` and no `Default`, on purpose: every construction names where its
/// entries go, so a test cannot reach the real URL by accident and a
/// production path cannot get a double.
#[derive(Clone, Debug)]
pub struct AuditClient {
    http: Client,
    url: String,
    /// A test double's fixed answer: `Some(true)` stores every entry,
    /// `Some(false)` refuses every one. Never compiled into a production
    /// binary.
    #[cfg(any(test, feature = "test-mocks"))]
    fixed: Option<bool>,
}

impl AuditClient {
    /// The in-cluster audit-svc.
    ///
    /// TLS is validated against the system trust store by default.
    /// Set `OCCAM_INSECURE_TLS=1` to skip validation (local dev only).
    #[must_use]
    pub fn in_cluster() -> Self {
        Self {
            http: build_internal_http_client(10),
            url: AUDIT_SVC_URL.to_string(),
            #[cfg(any(test, feature = "test-mocks"))]
            fixed: None,
        }
    }

    /// An audit-svc at `url` (integration tests against a real one).
    ///
    /// # Panics
    ///
    /// When reqwest cannot build a client, which only a broken TLS backend does.
    #[must_use]
    pub fn with_url(url: impl Into<String>) -> Self {
        Self {
            http: crate::http::with_bundled_roots(Client::builder()).build().expect("a client on the bundled roots"),
            url: url.into(),
            #[cfg(any(test, feature = "test-mocks"))]
            fixed: None,
        }
    }

    /// A double that stores every entry. Tests only.
    ///
    /// # Panics
    ///
    /// When reqwest cannot build a client, which only a broken TLS backend does.
    #[cfg(any(test, feature = "test-mocks"))]
    #[must_use]
    pub fn accept_all() -> Self {
        Self { http: crate::http::with_bundled_roots(Client::builder()).build().expect("a client"), url: String::new(), fixed: Some(true) }
    }

    /// A double that stores nothing, for the tests that prove an action does
    /// not happen without its entry. Tests only.
    ///
    /// # Panics
    ///
    /// When reqwest cannot build a client, which only a broken TLS backend does.
    #[cfg(any(test, feature = "test-mocks"))]
    #[must_use]
    pub fn refuse_all() -> Self {
        Self { http: crate::http::with_bundled_roots(Client::builder()).build().expect("a client"), url: String::new(), fixed: Some(false) }
    }

    /// Store the entry, **before** the action it describes.
    ///
    /// `Ok` only when audit-svc answered [`AUDIT_ACCEPTED_STATUS`] - the
    /// status its `POST /internal/audit` handler returns once the entry is
    /// chained and persisted. Any other status, and any transport error, is
    /// logged and answers [`AuditUnavailable`]: the caller then does not
    /// perform the action. Never retries.
    ///
    /// # Errors
    ///
    /// [`AuditUnavailable`] when the entry was not stored.
    pub async fn require(&self, entry: AuditEntry) -> Result<(), AuditUnavailable> {
        #[cfg(any(test, feature = "test-mocks"))]
        if let Some(stored) = self.fixed {
            return if stored { Ok(()) } else { Err(AuditUnavailable) };
        }
        match self.http.post(&self.url).json(&entry).send().await {
            Ok(resp) if is_accepted(resp.status().as_u16()) => Ok(()),
            Ok(resp) => {
                tracing::error!(
                    status = resp.status().as_u16(),
                    action = %entry.action,
                    tenant_id = %entry.tenant_id,
                    "audit-svc did not store the entry; the action is refused",
                );
                Err(AuditUnavailable)
            }
            Err(e) => {
                tracing::error!(
                    error = %e,
                    action = %entry.action,
                    tenant_id = %entry.tenant_id,
                    "audit-svc unreachable; the action is refused",
                );
                Err(AuditUnavailable)
            }
        }
    }
}

/// The status `audit-svc`'s `create_audit_entry` answers when the entry is
/// stored (`StatusCode::CREATED` in `control-plane/audit-svc/src/main.rs`).
///
/// Two numbers in two crates that have to agree; a 200 or a 202 would mean
/// something audit-svc does not say, so neither counts.
pub const AUDIT_ACCEPTED_STATUS: u16 = 201;

/// Whether an HTTP status from audit-svc means the entry was stored.
#[must_use]
const fn is_accepted(status: u16) -> bool {
    status == AUDIT_ACCEPTED_STATUS
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only audit-svc's own success status counts as stored.
    ///
    /// A 200 or a 202 from something in front of audit-svc - a proxy, a
    /// stub, a future handler that queues - does not say the entry is in the
    /// chain, and a caller that goes ahead on one would act without a record.
    #[test]
    fn only_201_means_the_entry_was_stored() {
        assert!(is_accepted(201));
        for status in [200, 202, 204, 400, 401, 409, 500, 502, 503] {
            assert!(!is_accepted(status), "{status} must not count as audited");
        }
    }

    fn entry() -> AuditEntry {
        AuditEntry {
            tenant_id: Uuid::nil(),
            actor: ActorType::Admin,
            actor_id: "t".to_owned(),
            action: AuditAction::AdminSessionStarted,
            enclave_id: None,
            details_plaintext: Vec::new(),
        }
    }

    /// An unreachable audit-svc refuses: the case every production path
    /// swallowed until 2026-09-28.
    #[tokio::test]
    async fn an_unreachable_audit_service_refuses_the_action() {
        let client = AuditClient::with_url("http://127.0.0.1:9/internal/audit");
        assert_eq!(client.require(entry()).await, Err(AuditUnavailable));
    }

    #[tokio::test]
    async fn the_doubles_answer_as_named() {
        assert_eq!(AuditClient::accept_all().require(entry()).await, Ok(()));
        assert_eq!(AuditClient::refuse_all().require(entry()).await, Err(AuditUnavailable));
    }
}
