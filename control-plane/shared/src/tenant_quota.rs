//! How much one tenant may store (SEC-QUOTA-1, the customer-readiness review
//! of 2026-12-05).
//!
//! # Why
//!
//! Nothing bounded what a tenant stores but the rate limiter (600 requests a
//! minute per credential): a policy carries up to three MiB, a Kubernetes
//! allowlist one, a secret 256 KiB, and the one database is shared by every
//! tenant on a volume of 20 GiB. A compromised customer credential, or a
//! script in a loop, could fill it, and once it is full every tenant loses
//! attestation, secret release and enrolment: each audited action writes its
//! audit entry first.
//!
//! # The rule
//!
//! Each kind of stored object has a ceiling per tenant, a constant here.
//! api-gw (`rest::quota`) counts what the tenant holds twice: once before
//! the audit entry, without a lock, so that a tenant at its ceiling is
//! refused with no entry written; and once in the transaction that writes,
//! after the entry, under an advisory lock per tenant and kind, so that two
//! concurrent writes cannot both pass a count of `limit - 1`. Both refuse
//! `409 OCCAM_ERR_014` with [`refusal`]'s sentence. The lock is taken only
//! once nothing but the database stands between it and the commit (no call
//! to audit-svc or to the key service is made under it), and a write waits
//! for it at most [`LOCK_WAIT_MS`]: a tenant's concurrent writes cannot
//! hold the service's database connections while another service answers
//! slowly. Replacing an object (a secret stored again under its name, a
//! measurement registered again) adds nothing and is never refused.
//!
//! Enrolment credentials have two ceilings, because a credential is never
//! deleted (a revoked or expired one keeps its row, which the nodes it
//! admitted name): the live ones, and all of them. Nothing a tenant does
//! frees a row of the second; it is high enough that only a loop reaches it.
//!
//! # The values
//!
//! Generous on purpose: far above what any tenant holds (an image registered
//! by `occam-image` makes one policy, two or three secrets and one
//! measurement; a confidential Kubernetes pool one policy and its
//! allowlist), and low enough that one tenant at every ceiling stays well
//! inside the volume. There is no per-tenant override yet: a tenant that
//! needs more is a change of these constants, said in the changelog.

/// The most policies one tenant holds, retired ones included (a retired
/// policy keeps its row).
pub const MAX_POLICIES: i64 = 2_000;

/// The most secrets one tenant stores (`released_secrets` rows).
pub const MAX_SECRETS: i64 = 10_000;

/// The most measurements on one tenant's whitelist (`mrenclave_whitelist`
/// rows).
pub const MAX_MEASUREMENTS: i64 = 20_000;

/// The most live enrolment credentials one tenant holds: unrevoked and
/// unexpired. A revoked or expired credential keeps its row and no longer
/// counts.
pub const MAX_LIVE_ENROLMENT_CREDENTIALS: i64 = 1_000;

/// The most enrolment credentials one tenant ever holds, revoked and
/// expired ones included.
///
/// No route deletes a credential's row, so without this ceiling a loop of
/// create then revoke stores rows without end while staying under
/// [`MAX_LIVE_ENROLMENT_CREDENTIALS`].
pub const MAX_ENROLMENT_CREDENTIALS: i64 = 20_000;

// A tenant reaches its live ceiling long before the one nothing frees.
const _: () = assert!(MAX_ENROLMENT_CREDENTIALS >= 10 * MAX_LIVE_ENROLMENT_CREDENTIALS);

/// How long a write waits for its tenant's lock, in milliseconds, before it
/// is answered `503`. The lock is held for a count, a write and a commit.
pub const LOCK_WAIT_MS: i64 = 2_000;

/// The most bytes of Kubernetes allowlists one tenant's policies hold, all
/// policies together (one allowlist is at most
/// [`crate::k8s_allowlist::MAX_BYTES`], 1 MiB).
pub const MAX_ALLOWLIST_BYTES: i64 = 64 * 1024 * 1024;

/// A kind of object a tenant stores, with its ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Policies.
    Policies,
    /// Secrets.
    Secrets,
    /// Whitelisted measurements.
    Measurements,
    /// Live enrolment credentials.
    LiveEnrolmentCredentials,
    /// Bytes of Kubernetes allowlists.
    AllowlistBytes,
    /// Enrolment credentials, revoked and expired ones included.
    EnrolmentCredentials,
}

impl Kind {
    /// Every kind, for the tests that hold each one.
    pub const ALL: [Self; 6] = [
        Self::Policies,
        Self::Secrets,
        Self::Measurements,
        Self::LiveEnrolmentCredentials,
        Self::AllowlistBytes,
        Self::EnrolmentCredentials,
    ];

    /// The ceiling of this kind.
    #[must_use]
    pub const fn limit(self) -> i64 {
        match self {
            Self::Policies => MAX_POLICIES,
            Self::Secrets => MAX_SECRETS,
            Self::Measurements => MAX_MEASUREMENTS,
            Self::LiveEnrolmentCredentials => MAX_LIVE_ENROLMENT_CREDENTIALS,
            Self::AllowlistBytes => MAX_ALLOWLIST_BYTES,
            Self::EnrolmentCredentials => MAX_ENROLMENT_CREDENTIALS,
        }
    }

    /// What the refusal calls it.
    #[must_use]
    pub const fn noun(self) -> &'static str {
        match self {
            Self::Policies => "policies",
            Self::Secrets => "secrets",
            Self::Measurements => "whitelisted measurements",
            Self::LiveEnrolmentCredentials => "live enrolment credentials",
            Self::AllowlistBytes => "bytes of Kubernetes allowlists",
            Self::EnrolmentCredentials => "enrolment credentials (revoked and expired ones included)",
        }
    }

    /// The second key of this kind's advisory lock, beside the tenant's id:
    /// one lock per tenant and kind, distinct from every other advisory
    /// lock of the schema's users.
    #[must_use]
    pub const fn lock_key(self) -> i64 {
        match self {
            Self::Policies => 0x5155_4f54_4101,
            Self::Secrets => 0x5155_4f54_4102,
            Self::Measurements => 0x5155_4f54_4103,
            Self::LiveEnrolmentCredentials => 0x5155_4f54_4104,
            Self::AllowlistBytes => 0x5155_4f54_4105,
            Self::EnrolmentCredentials => 0x5155_4f54_4106,
        }
    }
}

/// Why a write is refused, or `None`.
///
/// The tenant holds `held` of `kind`, and the write adds `adding` (1 for an
/// object, its size for allowlist bytes). The sentence names the kind, what
/// is held and the ceiling, and what frees room.
#[must_use]
pub fn refusal(kind: Kind, held: i64, adding: i64) -> Option<String> {
    let limit = kind.limit();
    if held.saturating_add(adding) <= limit {
        return None;
    }
    let noun = kind.noun();
    let free = match kind {
        Kind::Policies => "Delete policies this tenant no longer uses",
        Kind::Secrets => "Delete secrets this tenant no longer uses",
        Kind::Measurements => "Withdraw measurements this tenant no longer admits",
        Kind::LiveEnrolmentCredentials => "Revoke credentials this tenant no longer issues nodes with",
        Kind::AllowlistBytes => "Clear or shorten allowlists of policies this tenant no longer uses",
        // A credential's row is never deleted: nothing the tenant does
        // frees room, and the sentence does not pretend otherwise.
        Kind::EnrolmentCredentials => {
            return Some(format!(
                "This tenant holds {held} {noun}, and this write would bring it to {}: the most one tenant may \
                 hold is {limit}. A revoked or expired credential keeps its row, so revoking frees no room: \
                 ask the operator to raise the ceiling.",
                held.saturating_add(adding)
            ));
        }
    };
    Some(format!(
        "This tenant holds {held} {noun}, and this write would bring it to {}: the most one tenant may hold is \
         {limit}. {free}, or ask the operator to raise the ceiling.",
        held.saturating_add(adding)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// At the ceiling a write that adds nothing passes and one that adds
    /// one is refused, the sentence naming the kind and both numbers.
    #[test]
    fn the_ceiling_is_reached_and_not_passed() {
        for kind in Kind::ALL {
            let limit = kind.limit();
            assert_eq!(refusal(kind, limit - 1, 1), None, "{kind:?}");
            assert_eq!(refusal(kind, limit, 0), None, "{kind:?}");
            let refused = refusal(kind, limit, 1).unwrap_or_else(|| panic!("{kind:?}: one past the ceiling passed"));
            assert!(refused.contains(kind.noun()), "{refused}");
            assert!(refused.contains(&limit.to_string()), "{refused}");
            assert!(refused.contains(&(limit + 1).to_string()), "{refused}");
            assert!(refused.contains("ask the operator to raise the ceiling"), "{refused}");
        }
        // No route deletes a credential: its refusal names no way to free room.
        let every = refusal(Kind::EnrolmentCredentials, MAX_ENROLMENT_CREDENTIALS, 1).expect("refused");
        assert!(every.contains("revoking frees no room"), "{every}");
        let live = refusal(Kind::LiveEnrolmentCredentials, MAX_LIVE_ENROLMENT_CREDENTIALS, 1).expect("refused");
        assert!(live.contains("Revoke credentials"), "{live}");
        assert!(refusal(Kind::Policies, i64::MAX, 1).is_some(), "an overflow passed");
    }

    /// The values the documentation states, and one allowlist always fits.
    #[test]
    fn the_ceilings_are_the_documented_ones() {
        assert_eq!(
            Kind::ALL.map(Kind::limit),
            [2_000, 10_000, 20_000, 1_000, 64 * 1024 * 1024, 20_000]
        );
        assert_eq!(LOCK_WAIT_MS, 2_000);
        assert!(MAX_ALLOWLIST_BYTES >= 32 * i64::try_from(crate::k8s_allowlist::MAX_BYTES).expect("1 MiB"));
    }

    /// One advisory lock per kind.
    #[test]
    fn each_kind_has_its_own_lock() {
        let mut keys = Kind::ALL.map(Kind::lock_key).to_vec();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), Kind::ALL.len());
    }
}
