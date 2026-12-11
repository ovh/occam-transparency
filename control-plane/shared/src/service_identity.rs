//! Which control-plane service this is: its database role, who may call it,
//! and how it opens its database (S-DBROLES, the logic and security review
//! of 2026-11-07).
//!
//! # Why
//!
//! Until S-DBROLES the five services logged in to PostgreSQL as one role,
//! `occam`, holding the union of what any of them runs, and authenticated
//! each other with one shared bearer token. A foothold in the verifier could
//! then write a tenant's policies in the database, and call the policy
//! engine or audit-svc as api-gw. Now:
//!
//! - each service logs in as a role of its own ([`Service::db_role`]),
//!   granted only what that service's SQL runs, by the GRANTs of
//!   `control-plane/database/migrations/` (created NOLOGIN by
//!   `admin/v0001.sql`), which `tools/check-db-roles.py` holds to the code
//!   both ways;
//! - each calling service sends a token of its own, and each callee accepts
//!   only its callers' ([`Service::callers`], `crate::internal_auth`).
//!
//! # What it does not do
//!
//! The role `occam` of before is retired by the deploy
//! (`retire_legacy_db_role`, S-DBROLES): dropped, the database
//! owned by `postgres`; the migrations grant it nothing. A role does not
//! narrow a statement to a tenant: tenant isolation is still the `WHERE
//! tenant_id` of each query.

/// One of the five control-plane services.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Service {
    /// The public API, and in a decision-plane guest the verdict's signer.
    ApiGw,
    /// The quote and GPU evidence verifier.
    VerifierSvc,
    /// Enrolment, renewal and the tenant PKI.
    EnrollmentSvc,
    /// Policy evaluation.
    PolicyEngine,
    /// The audit log.
    AuditSvc,
}

impl Service {
    /// The five, in the order the tables of this module list them.
    pub const ALL: [Self; 5] = [
        Self::ApiGw,
        Self::VerifierSvc,
        Self::EnrollmentSvc,
        Self::PolicyEngine,
        Self::AuditSvc,
    ];

    /// The name a caller is known by in an accept list and in the logs.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ApiGw => "api-gw",
            Self::VerifierSvc => "verifier-svc",
            Self::EnrollmentSvc => "enrollment-svc",
            Self::PolicyEngine => "policy-engine",
            Self::AuditSvc => "audit-svc",
        }
    }

    /// The PostgreSQL role this service logs in as. Created NOLOGIN by the
    /// schema, given LOGIN and the password of its Secret
    /// (`occam-db-<…>`) by `deployment/control-plane/06-deploy.sh` (`ensure_service_db_roles`).
    #[must_use]
    pub const fn db_role(self) -> &'static str {
        match self {
            Self::ApiGw => "occam_api_gw",
            Self::VerifierSvc => "occam_verifier",
            Self::EnrollmentSvc => "occam_enrollment",
            Self::PolicyEngine => "occam_policy",
            Self::AuditSvc => "occam_audit",
        }
    }

    /// The services that call this one over the internal API, and so the
    /// only ones whose token it accepts. Read in each caller's code
    /// (`build_internal_http_client` and `AuditClient::in_cluster` users)
    /// on 2026-11-13; api-gw is called by no service.
    #[must_use]
    pub const fn callers(self) -> &'static [Self] {
        match self {
            Self::AuditSvc => &[Self::ApiGw, Self::EnrollmentSvc, Self::PolicyEngine, Self::VerifierSvc],
            Self::VerifierSvc => &[Self::ApiGw, Self::EnrollmentSvc],
            Self::PolicyEngine | Self::EnrollmentSvc => &[Self::ApiGw],
            Self::ApiGw => &[],
        }
    }

    /// The service of `name`, as [`Self::name`] writes it.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.name() == name)
    }
}

/// The URL `service` opens its pool with.
///
/// `DATABASE_URL` when set, else its own role on `OCCAM_DB_HOST` (default
/// `localhost`) with the password of `OCCAM_DB_PASSWORD` (or
/// `OCCAM_DB_SECRET`, the name two charts used), `sslmode=verify-full`
/// (which `db_session::connect_options` imposes whatever a URL says). The one
/// construction of the five `main`s: it named the role `occam` in each until
/// S-DBROLES.
///
/// The password is percent-encoded: the deploy's passwords are hex, an
/// operator's may not be.
#[must_use]
pub fn database_url(service: Service) -> String {
    if let Ok(url) = std::env::var("DATABASE_URL") {
        return url;
    }
    let host = std::env::var("OCCAM_DB_HOST").unwrap_or_else(|_| "localhost".to_owned());
    let password = std::env::var("OCCAM_DB_PASSWORD")
        .or_else(|_| std::env::var("OCCAM_DB_SECRET"))
        .unwrap_or_default();
    url_for(service, &host, &password)
}

/// [`database_url`]'s fallback, for a host and a password.
#[must_use]
pub fn url_for(service: Service, host: &str, password: &str) -> String {
    let encoded: String = password
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    format!("postgres://{}:{encoded}@{host}:5432/occam?sslmode=verify-full", service.db_role())
}

#[cfg(test)]
mod tests {
    use super::{url_for, Service};

    /// The roles and names are those the admin migration creates, the
    /// schema's migration grants, the deploy script and
    /// `tools/check-db-roles.py` write: read in each.
    #[test]
    fn the_roles_are_the_ones_the_schema_and_the_deploy_write() {
        let admin = crate::schema_fixture::statements(crate::schema_fixture::ADMIN);
        let schema = crate::schema_fixture::statements(crate::schema_fixture::SCHEMA);
        let deploy = include_str!("../../../deployment/control-plane/lib/deploy-database.sh");
        let tool = include_str!("../../../tools/check-db-roles.py");
        for s in Service::ALL {
            let role = s.db_role();
            assert!(admin.contains(&format!("CREATE ROLE {role} NOLOGIN NOINHERIT;")), "the admin migration does not create {role}");
            assert!(schema.iter().any(|g| g.starts_with("GRANT ") && g.ends_with(&format!(" TO {role};"))), "the schema grants {role} nothing");
            assert!(deploy.contains(&format!("{}:{role}", s.name())), "deployment/control-plane/lib/deploy-database.sh does not name {role}");
            assert!(tool.contains(&format!("\"{}\": (\"control-plane/{}/src\", \"{role}\")", s.name(), s.name())));
            assert_eq!(Service::from_name(s.name()), Some(s));
        }
        assert_eq!(Service::from_name("occam"), None);
    }

    /// S-DBROLES: each callee accepts exactly the services whose code calls
    /// it. The deploy script builds the accept lists from the same table
    /// (`INTERNAL_CALLERS`), held to this one here.
    #[test]
    fn each_callee_accepts_exactly_its_callers() {
        use Service::{ApiGw, AuditSvc, EnrollmentSvc, PolicyEngine, VerifierSvc};
        assert_eq!(AuditSvc.callers(), &[ApiGw, EnrollmentSvc, PolicyEngine, VerifierSvc]);
        assert_eq!(VerifierSvc.callers(), &[ApiGw, EnrollmentSvc]);
        assert_eq!(PolicyEngine.callers(), &[ApiGw]);
        assert_eq!(EnrollmentSvc.callers(), &[ApiGw]);
        { let left = &ApiGw.callers(); assert!(left.is_empty(), "not empty: {left:?}"); }
        let deploy = include_str!("../../../deployment/control-plane/lib/deploy-database.sh").replace("\r\n", "\n");
        let start = deploy.find("# >>> internal-callers").expect("the deploy's table");
        let table = &deploy[start..deploy.find("# <<< internal-callers").expect("its end")];
        for callee in Service::ALL {
            let callers: Vec<&str> = callee.callers().iter().map(|c| c.name()).collect();
            let line = format!("    [{}]=\"{}\"", callee.name(), callers.join(" "));
            if callers.is_empty() {
                assert!(!table.contains(&format!("[{}]=", callee.name())), "{} accepts nobody", callee.name());
            } else {
                assert!(table.contains(&line), "deployment/control-plane/lib/deploy-database.sh's INTERNAL_CALLERS lacks `{line}`");
            }
        }
    }

    /// The fallback names the service's role, never `occam`, and a password
    /// that is not URL-safe does not move the host.
    #[test]
    fn the_fallback_url_names_the_services_role() {
        assert_eq!(
            url_for(Service::VerifierSvc, "db", "00ff"),
            "postgres://occam_verifier:00ff@db:5432/occam?sslmode=verify-full"
        );
        let url = url_for(Service::AuditSvc, "db", "a@b:c/d");
        assert_eq!(url, "postgres://occam_audit:a%40b%3Ac%2Fd@db:5432/occam?sslmode=verify-full");
        let parsed: sqlx::postgres::PgConnectOptions = url.parse().expect("a URL");
        assert_eq!(parsed.get_host(), "db");
        assert_eq!(parsed.get_username(), "occam_audit");
    }

    /// Every `main` opens its pool with [`super::database_url`] for itself,
    /// and none writes `postgres://occam:` any more.
    #[test]
    fn every_main_opens_its_pool_as_its_own_role() {
        for (service, main) in [
            (Service::ApiGw, include_str!("../../api-gw/src/main.rs")),
            (Service::VerifierSvc, include_str!("../../verifier-svc/src/main.rs")),
            (Service::EnrollmentSvc, include_str!("../../enrollment-svc/src/main.rs")),
            (Service::PolicyEngine, include_str!("../../policy-engine/src/main.rs")),
            (Service::AuditSvc, include_str!("../../audit-svc/src/main.rs")),
        ] {
            let variant = format!("{service:?}");
            let call = format!("occam_shared::service_identity::database_url(occam_shared::service_identity::Service::{variant})");
            assert!(main.contains(&call), "{} does not open its pool as its own role", service.name());
            assert!(!main.contains("postgres://occam:"), "{} still names the role occam", service.name());
        }
    }
}
