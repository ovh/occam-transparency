//! Which tenant a listing covers.
//!
//! # Why this is a module and not three lines per handler
//!
//! Every listing in this API filtered `WHERE tenant_id = $1` from the
//! caller's own tenant context, with no branch for an administrator. An
//! admin token carries no tenant claim, so `middleware::auth` scopes it to
//! the system tenant - a tenant that owns nothing and that nothing creates.
//! The result, observed on 2026-09-15: a real SEV-SNP enclave enrolled, its
//! certificate was issued, its rejection was audited, and the dashboard
//! showed empty pages for enclaves, certificates, policies, secrets,
//! attestations and audit alike. Nothing was missing; the administrator was
//! looking at the wrong tenant.
//!
//! `middleware::auth` had already written the rule this breaks:
//!
//! > Handlers that need to enumerate across tenants must check `is_admin`
//! > and use explicit cross-tenant queries; they MUST NOT trust `tenant_id`
//! > alone.
//!
//! Five modules out of six ignored it. Putting the decision in one function
//! is the fix for the class rather than for six instances: a handler that
//! wants to widen its scope has to call this, and this is the only place
//! the rule is written down.
//!
//! # How a handler uses it
//!
//! ```ignore
//! let scope = listing_scope(request.extensions().get::<AuthIdentity>(), ctx.tenant_id, params.tenant_id);
//! sqlx::query_as("SELECT ... WHERE ($1::uuid IS NULL OR tenant_id = $1) ...")
//!     .bind(scope)
//! ```
//!
//! `None` means every tenant, and the `IS NULL` predicate is what turns that
//! into "no filter" without building two query strings.

use serde::Deserialize;
use uuid::Uuid;

use crate::middleware::auth::AuthIdentity;

/// Query string of a listing that takes no other parameter.
///
/// Handlers with their own `ListParams` add the field there instead;
/// this exists so the ones without pagination do not each invent a
/// one-field struct with its own spelling of the same thing.
#[derive(Debug, Deserialize)]
pub struct TenantFilter {
    /// Narrow an admin's fleet-wide listing to one tenant.
    ///
    /// Ignored for everyone else - see [`listing_scope`].
    pub tenant_id: Option<Uuid>,
}

/// Query string of a listing that answers one page of at most a stated
/// number of rows (API-4, review of 2026-12-05): the certificates, the
/// durable revocations and the enrolment credentials. Until then each was a
/// fixed window onto its newest rows (100, 100, 500), with no way to reach
/// an older one and nothing saying the list was cut. The stored secrets page
/// through it too: that listing answered every row in one body.
#[derive(Debug, Deserialize)]
pub struct PageFilter {
    /// Narrow an admin's fleet-wide listing to one tenant.
    ///
    /// Ignored for everyone else - see [`listing_scope`].
    pub tenant_id: Option<Uuid>,
    /// Rows to return; the listing's default when absent, cut to its maximum.
    pub limit: Option<i64>,
    /// Rows to skip.
    #[serde(default)]
    pub offset: i64,
}

impl PageFilter {
    /// The `(limit, offset)` to bind: `limit` within `1..=max` (`default`
    /// when absent), `offset` at least 0.
    #[must_use]
    pub fn bounds(&self, default: i64, max: i64) -> (i64, i64) {
        (self.limit.unwrap_or(default).clamp(1, max), self.offset.max(0))
    }
}

/// The tenant a listing should be restricted to, or `None` for all of them.
///
/// - A non-admin always gets their own tenant, whatever they asked for. The
///   `requested` value is not consulted, so passing `?tenant_id=` cannot
///   widen anyone's view.
/// - An admin gets what they asked for, and the whole fleet when they asked
///   for nothing.
///
/// SECURITY: `is_admin` is derived only from a verified realm role in
/// `middleware::auth`, never from the absence of a claim - that inversion
/// was itself a privilege-escalation bug in this codebase. A missing
/// `AuthIdentity` is treated as non-admin, so a handler that forgets to
/// register the extension narrows rather than widens.
#[must_use]
pub fn listing_scope(
    identity: Option<&AuthIdentity>,
    own_tenant: Uuid,
    requested: Option<Uuid>,
) -> Option<Uuid> {
    if identity.is_some_and(|i| i.is_admin) {
        requested
    } else {
        Some(own_tenant)
    }
}

/// Which tenant a newly created resource belongs to.
///
/// A policy or a secret without a tenant is not usable: both are encrypted
/// under that tenant's key, and only that tenant's enclaves can reach them.
///
/// Until 2026-09-15 this was always the caller's own tenant. For an
/// administrator that is the system tenant, which owns nothing and which no
/// enclave belongs to, so Create produced a row that
/// appeared in the fleet-wide list and could never be attached to anything.
/// It looked like it worked.
///
/// An administrator must therefore name the tenant. Refusing is deliberate:
/// defaulting to "the first active tenant" would put a policy somewhere
/// nobody chose, and this repository has spent a day on rules nobody could
/// see.
pub fn creation_tenant(
    identity: Option<&AuthIdentity>,
    own_tenant: Uuid,
    requested: Option<Uuid>,
) -> Result<Uuid, &'static str> {
    if identity.is_some_and(|i| i.is_admin) {
        requested.ok_or(
            "An administrator must name the tenant this belongs to. \
             Pass tenant_id, or create it from that tenant's own context.",
        )
    } else {
        // A non-admin's own tenant, whatever they asked for: a tenant must not
        // be able to create a policy in somebody else's account.
        Ok(own_tenant)
    }
}

/// Whether the caller is an administrator acting on a tenant that is not
/// its own (ADMIN-CLEAN, 2026-10-23): the operator, not the tenant. An
/// audit entry of a removal or a retirement that changes a set the tenant
/// signs says so (`forced_by_operator:true`), since the tenant then has to
/// sign again. A tenant's own caller, and an administrator scoped to the
/// owner, are never one.
#[must_use]
pub fn is_operator_on_other_tenant(identity: Option<&AuthIdentity>, owner: Uuid) -> bool {
    identity.is_some_and(|i| i.is_admin && i.tenant_id != owner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::middleware::auth::ActorKind;

    /// A page's bounds: the default when no `limit` is named, never more
    /// than the maximum nor fewer than one row, never a negative offset.
    /// To watch it fail: drop the `clamp` of `PageFilter::bounds`.
    #[test]
    fn a_page_is_held_to_its_default_and_its_maximum() {
        let page = |limit, offset| PageFilter { tenant_id: None, limit, offset };
        assert_eq!(page(None, 0).bounds(100, 500), (100, 0));
        assert_eq!(page(Some(250), 300).bounds(100, 500), (250, 300));
        assert_eq!(page(Some(10_000), 0).bounds(100, 500), (500, 0), "a limit past the maximum");
        assert_eq!(page(Some(0), 0).bounds(100, 500), (1, 0));
        assert_eq!(page(Some(-5), -7).bounds(100, 500), (1, 0), "a negative limit or offset");
    }

    #[test]
    fn only_an_administrator_on_another_tenant_is_the_operator() {
        let own = Uuid::new_v4();
        let other = Uuid::new_v4();
        assert!(is_operator_on_other_tenant(Some(&identity(true, own)), other));
        assert!(!is_operator_on_other_tenant(Some(&identity(true, own)), own));
        assert!(!is_operator_on_other_tenant(Some(&identity(false, own)), other));
        assert!(!is_operator_on_other_tenant(None, other));
    }

    /// The message reads as one sentence: a continuation lost to an editor
    /// left fourteen spaces in it, then a line break, on 2026-09-28.
    #[test]
    fn the_admin_refusal_is_one_clean_sentence() {
        let admin = identity(true, Uuid::new_v4());
        let msg = creation_tenant(Some(&admin), Uuid::new_v4(), None).unwrap_err();
        assert!(!msg.contains("  ") && !msg.contains('\n'), "{msg:?}");
        assert!(msg.contains("belongs to. Pass tenant_id"), "{msg:?}");
    }

    fn identity(is_admin: bool, tenant: Uuid) -> AuthIdentity {
        AuthIdentity {
            tenant_id: tenant,
            actor: ActorKind::Human {
                subject: "test".to_string(),
                client: false,
            },
            is_admin,
        }
    }

    /// The three cases, and the one that matters is the last.
    #[test]
    fn a_non_admin_cannot_widen_its_own_scope() {
        let own = Uuid::new_v4();
        let other = Uuid::new_v4();

        let admin = identity(true, own);
        assert_eq!(
            listing_scope(Some(&admin), own, None),
            None,
            "an admin asking for nothing sees the fleet"
        );
        assert_eq!(
            listing_scope(Some(&admin), own, Some(other)),
            Some(other),
            "an admin may narrow to any tenant"
        );

        let user = identity(false, own);
        assert_eq!(
            listing_scope(Some(&user), own, None),
            Some(own),
            "a non-admin sees their own"
        );
        assert_eq!(
            listing_scope(Some(&user), own, Some(other)),
            Some(own),
            "a non-admin asking for another tenant still sees only their own"
        );
        assert_eq!(
            listing_scope(Some(&user), own, None),
            Some(own),
            "and never the fleet"
        );
    }

    /// A handler that forgets the extension must narrow, not widen.
    #[test]
    fn a_missing_identity_is_not_an_admin() {
        let own = Uuid::new_v4();
        let other = Uuid::new_v4();
        assert_eq!(listing_scope(None, own, None), Some(own));
        assert_eq!(
            listing_scope(None, own, Some(other)),
            Some(own),
            "no identity must never become an unfiltered listing"
        );
    }
}
