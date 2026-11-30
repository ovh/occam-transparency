//! A retired policy, and the one refusal every path gives under it
//! (2026-10-05).
//!
//! # Why a policy is retired rather than deleted
//!
//! `enclaves.policy_id`, `attestation_records.policy_id` and
//! `released_secrets.policy_id` reference `policies(id)` with no `ON DELETE`,
//! by design: the history of what decided an attestation is kept. So a policy
//! that has decided anything cannot be deleted (`DELETE /policies/{id}` is a
//! 409), and its whitelist may not be emptied (a policy that names nothing is
//! refused at write). A tenant had no way to end one: on the reference host, `prod`
//! held only an old lab measurement after the lab moved to `snp-lab`, and
//! `withdraw_measurement.py` stopped on it.
//!
//! `policies.retired_at` ends a policy and keeps its row. It is set once, by
//! `POST /policies/{id}/retire` (audited first), and never cleared: the
//! schema's trigger `trg_policies_retirement_is_final` refuses an UPDATE that
//! clears or moves it, and a new policy - under another name - is what a
//! tenant creates to admit a value again. For a tenant that signs its
//! policies, retirement is in the signed set (`policy_set`, trailer `0x02`),
//! so the operator can neither retire silently nor bring a retired policy
//! back.
//!
//! # What a retired policy refuses
//!
//! Everything it would otherwise allow:
//!
//! - an attestation it would decide - `policy-engine`'s `evaluate`, the one
//!   evaluator both the signed and the unsigned path reach, checks this first;
//! - an enrolment or a renewal of an enclave bound to it, or of a measurement
//!   that only retired policies list (enrollment-svc);
//! - the release of a secret bound to it, and the storing of a new one
//!   (api-gw `secrets`);
//! - any further `PUT` of it: a retired policy decides nothing, so editing it
//!   could only make the tenant's file and the stored row disagree.
//!
//! Every one of those calls [`refusal`], so the sentence a tenant reads is
//! the same wherever it is refused. Standalone (std and chrono). Not built
//! since 2026-10-05.

use chrono::{DateTime, Utc};

/// The words every refusal under a retired policy starts with, so a log
/// search or a client can recognise one whatever path gave it.
pub const REFUSAL_PREFIX: &str = "the policy is retired";

/// Why nothing may happen under policy `name`, or `None` when it is in force.
///
/// `retired_at` is `policies.retired_at` as read. `None` is a policy in
/// force; any time at all, past or future, is a retired one - the column is
/// written once, with the database's `NOW()`, and a time in the future can
/// only be a row someone wrote by hand, which is no reason to admit anything.
#[must_use]
pub fn refusal(name: &str, retired_at: Option<DateTime<Utc>>) -> Option<String> {
    // `?` rather than `retired_at.map(…)`: a body that only maps over its
    // argument is clippy's `single_option_map`, which would have every
    // caller unwrap the Option first.
    let at = retired_at?;
    Some(format!(
        "{REFUSAL_PREFIX} ({name:?}, since {}): it admits, decides and releases nothing; \
         create another policy to admit this value",
        at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    ))
}

/// Whether `reason` is a refusal written by [`refusal`].
#[must_use]
pub fn is_retirement_refusal(reason: &str) -> bool {
    reason.starts_with(REFUSAL_PREFIX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-10-05T09:30:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    /// A policy in force refuses nothing; a retired one refuses with its
    /// name and the time, in one sentence, recognisable by its prefix.
    #[test]
    fn a_retired_policy_refuses_and_one_in_force_does_not() {
        assert_eq!(refusal("prod", None), None);
        let reason = refusal("prod", Some(at())).expect("a retired policy refuses");
        assert!(is_retirement_refusal(&reason), "{reason}");
        assert!(reason.contains("\"prod\""), "{reason}");
        assert!(reason.contains("2026-10-05T09:30:00Z"), "{reason}");
        assert!(!reason.contains("  "), "one clean sentence: {reason:?}");
        assert!(!is_retirement_refusal("MRENCLAVE not in whitelist"));
    }

    /// A time in the future is still retired: the column is never written
    /// ahead, and a row that says so is not a reason to admit anything.
    #[test]
    fn a_retirement_dated_in_the_future_still_refuses() {
        let later = Utc::now()
            .checked_add_signed(chrono::Duration::days(365))
            .expect("a year from now is representable");
        assert!(refusal("p", Some(later)).is_some());
    }
}
