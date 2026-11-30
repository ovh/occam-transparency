//! Three answers `PolicyError` has no variant for, carried inside
//! `PolicyError::Internal` as typed errors and recognised by
//! `policy_error_to_response`.
//!
//! Two since 2026-10-05, the third since 2026-10-06:
//!
//! - [`OkmsUnavailable`]: OKMS did not answer - a 429 still refused after the
//!   client's retries, a timeout, a transport fault. That is not a verdict on
//!   the tenant's policy. Until this module it was a 500 on the legacy path
//!   and a `pass: false` on the signed one, and api-gw read both as a failed
//!   attestation: the enclave went `stale` because OKMS was busy (audit of
//!   2026-10-03, *Moyennes*). It is now a 503 `OCCAM_ERR_012`, which api-gw
//!   answers as a 503 with no record and no status change, and the agent
//!   retries at its next cycle.
//! - [`DatabaseUnavailable`]: a query the signed set is read with failed -
//!   the pool timed out, the connection dropped, PostgreSQL refused the
//!   statement, a `policy_set_epoch_floor` the schema replay has not created
//!   yet among them. The same 503, for the same reason; until the review of
//!   2026-10-06 it was a `pass: false` whose reason was the query's error.
//!   Written on the workstation, not built.
//! - [`Retired`]: a `PUT` of a retired policy, refused 409 `OCCAM_ERR_017`
//!   with `occam_shared::policy_retirement::refusal`'s sentence, as api-gw's
//!   own `PUT /policies/{id}` does.
//!
//! Typed errors in `Internal`, not new `PolicyError` variants: that enum is
//! in occam-shared, and a change there moves the agent's binary and with it
//! the lab, disk-bound and decision-plane measurements. Not built since
//! 2026-10-05.

use occam_shared::{KmsError, PolicyError};

/// What the 503 says. Fixed text: nothing read from a row reaches it.
pub const OKMS_UNAVAILABLE_MESSAGE: &str =
    "OKMS is unavailable; the policy could not be read, retry later";

/// OKMS could not be used; nothing was decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OkmsUnavailable;

impl std::fmt::Display for OkmsUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(OKMS_UNAVAILABLE_MESSAGE)
    }
}

impl std::error::Error for OkmsUnavailable {}

/// What the 503 of a database fault says. Fixed text, like
/// [`OKMS_UNAVAILABLE_MESSAGE`]: the query's own error stays in the log.
pub const DATABASE_UNAVAILABLE_MESSAGE: &str =
    "The database did not answer; the signed policy set could not be read, retry later";

/// The database could not be read; nothing was decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DatabaseUnavailable;

impl std::fmt::Display for DatabaseUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(DATABASE_UNAVAILABLE_MESSAGE)
    }
}

impl std::error::Error for DatabaseUnavailable {}

/// A write refused because the policy is retired. Its text is
/// `policy_retirement::refusal`'s, followed by the sentence api-gw adds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Retired {
    /// `occam_shared::policy_retirement::refusal`'s sentence.
    pub reason: String,
}

impl std::fmt::Display for Retired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}. A retired policy cannot be changed", self.reason)
    }
}

impl std::error::Error for Retired {}

/// The `PolicyError` of an OKMS outage.
#[must_use]
pub fn okms_unavailable() -> PolicyError {
    PolicyError::Internal(anyhow::Error::new(OkmsUnavailable))
}

/// The `PolicyError` of a database fault while the signed set was read.
#[must_use]
pub fn database_unavailable() -> PolicyError {
    PolicyError::Internal(anyhow::Error::new(DatabaseUnavailable))
}

/// The `PolicyError` of a write to a retired policy.
#[must_use]
pub fn retired(reason: String) -> PolicyError {
    PolicyError::Internal(anyhow::Error::new(Retired { reason }))
}

/// A KMS failure as a `PolicyError`: an outage is [`okms_unavailable`],
/// anything else - a ciphertext that does not open, a key refused - stays
/// the 500 it was, since retrying it changes nothing.
#[must_use]
pub fn from_kms(e: &KmsError, what: &str) -> PolicyError {
    if matches!(e, KmsError::Unavailable) {
        tracing::warn!(operation = what, "OKMS unavailable; answering 503");
        okms_unavailable()
    } else {
        tracing::error!(operation = what, error = %e, "KMS operation failed");
        PolicyError::Internal(anyhow::anyhow!("KMS operation failed"))
    }
}

/// Whether `err` is an OKMS outage.
#[must_use]
pub fn is_okms_unavailable(err: &PolicyError) -> bool {
    matches!(err, PolicyError::Internal(e) if e.is::<OkmsUnavailable>())
}

/// Whether `err` is a database fault [`database_unavailable`] raised.
#[must_use]
pub fn is_database_unavailable(err: &PolicyError) -> bool {
    matches!(err, PolicyError::Internal(e) if e.is::<DatabaseUnavailable>())
}

/// The retirement refusal `err` carries, if it is one.
#[must_use]
pub fn retired_reason(err: &PolicyError) -> Option<String> {
    match err {
        PolicyError::Internal(e) => e.downcast_ref::<Retired>().map(ToString::to_string),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An outage is told apart from every other KMS failure, and from a
    /// plain internal error with the same words in it.
    #[test]
    fn an_okms_outage_is_told_apart_from_a_failed_decrypt() {
        assert!(is_okms_unavailable(&from_kms(&KmsError::Unavailable, "decrypt")));
        let refused = KmsError::PermissionDenied { key_ref: "k".to_owned() };
        assert!(!is_okms_unavailable(&from_kms(&refused, "decrypt")));
        let lookalike = PolicyError::Internal(anyhow::anyhow!("{OKMS_UNAVAILABLE_MESSAGE}"));
        assert!(!is_okms_unavailable(&lookalike));
        assert!(retired_reason(&okms_unavailable()).is_none());
    }

    /// A database fault is its own answer: neither an OKMS outage, whose
    /// text would send an operator to the wrong service, nor a plain
    /// internal error carrying its words (review of 2026-10-06).
    ///
    /// To watch it fail: let `is_okms_unavailable` take a database fault too.
    #[test]
    fn a_database_fault_is_told_apart_from_an_okms_outage() {
        let fault = database_unavailable();
        assert!(is_database_unavailable(&fault));
        assert!(!is_okms_unavailable(&fault), "a database fault reads as an OKMS outage");
        assert!(!is_database_unavailable(&okms_unavailable()));
        let lookalike = PolicyError::Internal(anyhow::anyhow!("{DATABASE_UNAVAILABLE_MESSAGE}"));
        assert!(!is_database_unavailable(&lookalike));
        assert!(retired_reason(&fault).is_none());
    }

    /// The retirement refusal keeps the shared sentence, recognisable by
    /// its prefix.
    #[test]
    fn a_retired_write_carries_the_shared_refusal() {
        let reason = occam_shared::policy_retirement::refusal("prod", Some(chrono::Utc::now()))
            .expect("a retired policy refuses");
        let text = retired_reason(&retired(reason)).expect("a retirement refusal");
        assert!(occam_shared::policy_retirement::is_retirement_refusal(&text), "{text}");
        assert!(text.ends_with("A retired policy cannot be changed"), "{text}");
        assert!(!is_okms_unavailable(&retired("x".to_owned())));
    }
}
