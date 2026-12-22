//! How every service opens its database sessions: the search path pinned at
//! connection (2026-10-07, `docs/production-readiness.md` S-SPATH).
//!
//! # Why
//!
//! The services name their tables without a schema - `tenants`,
//! `policy_set_epoch_floor`, `whitelist_epoch_floor`, `whitelist_keys`,
//! `policy_set_signatures`, `audit_log` - so a session's `search_path` decides
//! which table each statement reads. The application role `occam` owns the
//! database (CNPG's `owner: occam`): it may `CREATE SCHEMA`, and as an
//! ordinary role it may set its own defaults
//! (`ALTER ROLE occam IN DATABASE occam SET search_path = …`, or, as the
//! owner, `ALTER DATABASE occam SET …`). PostgreSQL's default path is
//! `"$user", public`, so `CREATE SCHEMA occam` alone put a schema of the
//! role's own ahead of `public` in every session it opened. A table there of
//! the same name shadowed the one the schema owns, and with it every
//! protection that rests on a grant alone: the append-only tables, the two
//! epoch floors, gate 2's key chain (review of lot S-FLOOR by Fable,
//! 2026-10-06, finding 2; the convergent schema of then, *WHO THE REPLAY
//! TRUSTS*, in git history).
//!
//! # What [`connect_options`] does
//!
//! It reads `DATABASE_URL` as before - every parameter but `sslmode`
//! honoured - and appends `search_path=public` to the startup packet's
//! `options`, after whatever the URL's own `options` or the `PGOPTIONS`
//! environment variable put there:
//!
//! - sqlx-postgres 0.8.6 writes each pair given to
//!   `PgConnectOptions::options` as `-c k=v`, appended to the string already
//!   held (`src/options/mod.rs`, `fn options`, line 426); the URL's own
//!   `options` parameter is read into that string by the parse
//!   (`src/options/parse.rs`, line 92), and `PGOPTIONS` by
//!   `new_without_pgpass`, which the parse starts from. So the pin is the
//!   last switch whatever the URL says.
//! - PostgreSQL applies the startup packet's `-c` switches in order, the
//!   last setting of a name winning (`src/backend/utils/init/postinit.c`,
//!   `process_startup_options`, through `process_postgres_switches` in
//!   `src/backend/tcop/postgres.c`), at source `PGC_S_CLIENT`.
//! - `ALTER ROLE … IN DATABASE`, `ALTER ROLE` and `ALTER DATABASE` defaults
//!   are applied afterwards (`process_settings`) at `PGC_S_DATABASE_USER`,
//!   `PGC_S_USER` and `PGC_S_DATABASE`, all below `PGC_S_CLIENT` in
//!   `GucSource` (`src/include/utils/guc.h`), and `set_config_option`
//!   ignores a setting whose source ranks below the one already in force
//!   (`src/backend/utils/misc/guc.c`). A role's own defaults therefore
//!   cannot move a pinned session.
//!
//! `public` alone: PostgreSQL searches `pg_catalog` first when it is not
//! listed, and `public` belongs to the superuser that ran the migrations
//! (`admin/v0001.sql`), with CREATE taken from PUBLIC, so nothing
//! the application role can create is on the path of a service's statement.
//!
//! # What it does not cover
//!
//! The database superuser; a database restored from a backup taken before;
//! the role, as the database's owner, which can still `DROP DATABASE`, rename
//! it, or change another database-wide setting (a statement timeout, a
//! connection limit) - a denial of service, not a substitution of tables; a
//! session opened anywhere but here (`psql`, a tool, a test). Nothing here
//! takes the database's ownership from a role: the deploy's
//! `retire_legacy_db_role` makes `postgres` its owner.
//!
//! Written on 2026-10-07 on the workstation; not built, not deployed.
//!
//! # The server is verified (2026-11-18, S-DEPLOYPW)
//!
//! Every session is opened `sslmode=verify-full` against the database's own
//! CA, whatever the URL says: [`connect_options`] sets the mode after the
//! parse and names the CA file of `OCCAM_DB_CA_CERT` ([`CA_CERT_ENV`]), and
//! refuses to build options without one. Until then the services asked for
//! `prefer`, which a position between a service and the database turns into
//! a session in the clear by refusing the TLS request, the role's password
//! exchange and every row with it; `require` would have encrypted to
//! whoever answered.
//!
//! - The CA is `CloudNativePG`'s for the cluster (the Secret `<cluster>-ca`,
//!   key `ca.crt`): the pods mount that one key, the decision-plane guests
//!   get it on their credentials disk as `db-ca.crt`. On the guests the file
//!   comes from the host, as every credential does: the check holds against
//!   the network between a guest and the database, not against the host.
//! - The server certificate names `<cluster>-rw.<namespace>.svc` among
//!   others (`GetClusterAltDNSNames`, read in the operator's sources on
//!   2026-11-18), the name `OCCAM_DB_HOST` carries in the chart and on the
//!   guests.
//! - The operator renews its CA certificate with the same key
//!   (`renewCASecret`, read the same day), and rustls anchors on a CA's name
//!   and key, so a copy of the CA read before a renewal still verifies; a CA
//!   whose key changes (a cluster created again) needs the new file, on the
//!   guests a new credentials disk.
//! - sqlx 0.8.6 adds the file to the webpki roots it compiles in
//!   (`sqlx-core/src/net/tls/tls_rustls.rs`), it does not replace them: a
//!   certificate a public CA issued for the database's name would pass too.
//!   No public CA issues one for a `.svc` name.
//!
//! Built and tested in WSL on 2026-11-18; not built on the server, not
//! deployed, never run against the cluster's database.

use sqlx::postgres::{PgConnectOptions, PgSslMode};

/// The one schema a service session resolves unqualified names in, after
/// `pg_catalog`. The replay's own sessions use the same path.
pub const SEARCH_PATH: &str = "public";

/// The variable naming the PEM file of the database's CA.
pub const CA_CERT_ENV: &str = "OCCAM_DB_CA_CERT";

/// What a service without the database's CA is told.
pub const CA_MISSING: &str = "OCCAM_DB_CA_CERT is not set: the database's server certificate is verified \
     (sslmode=verify-full) against the CA file it names, and no session is opened without it";

/// `database_url` as the connection options of a service's pool.
///
/// The search path is pinned to [`SEARCH_PATH`] by the last switch of the
/// startup packet, and the server verified against the CA file
/// `OCCAM_DB_CA_CERT` names (`verify-full`, whatever `sslmode` the URL
/// carries).
///
/// The one way every service opens its pool: api-gw, audit-svc,
/// enrollment-svc, policy-engine and verifier-svc call it (a test of this
/// module reads their `main.rs`).
///
/// # Errors
///
/// The URL's parse error, as `database_url.parse::<PgConnectOptions>()`
/// gives it; [`CA_MISSING`] without the variable; the CA file named when it
/// is not a file. Nothing is connected here.
pub fn connect_options(database_url: &str) -> Result<PgConnectOptions, sqlx::Error> {
    let ca = std::env::var(CA_CERT_ENV).ok();
    let options = verified(database_url, ca.as_deref())?;
    let path = ca.as_deref().map_or("", str::trim);
    if !std::path::Path::new(path).is_file() {
        return Err(sqlx::Error::Configuration(
            format!("{CA_CERT_ENV}={path}: not a file, so the database's server certificate cannot be verified").into(),
        ));
    }
    Ok(options)
}

/// [`connect_options`] for a CA file given by the caller, which is not read
/// here: the purge roles' pools take theirs from the reader of their other
/// variables.
///
/// # Errors
///
/// The URL's parse error; [`CA_MISSING`] for no CA or a blank one.
pub fn verified(database_url: &str, ca_cert: Option<&str>) -> Result<PgConnectOptions, sqlx::Error> {
    let ca_cert = ca_cert
        .map(str::trim)
        .filter(|path| !path.is_empty())
        .ok_or_else(|| sqlx::Error::Configuration(CA_MISSING.into()))?;
    Ok(pinned(database_url)?.ssl_mode(PgSslMode::VerifyFull).ssl_root_cert(ca_cert))
}

/// The search path's pin alone, the URL's `sslmode` kept.
fn pinned(database_url: &str) -> Result<PgConnectOptions, sqlx::Error> {
    let options: PgConnectOptions = database_url.parse()?;
    Ok(options.options([("search_path", SEARCH_PATH)]))
}

/// How long a readiness probe waits for `SELECT 1` ([`database_ready`]).
///
/// Below the kubelet's one-second default (the chart sets no
/// `timeoutSeconds`), so that an outage is answered, and logged, by the
/// service instead of by the kubelet giving up on it.
pub const READYZ_DB_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(800);

/// Whether the database behind `db` answers `SELECT 1` within
/// [`READYZ_DB_TIMEOUT`]; when it does not, the reason is logged.
///
/// api-gw's `/readyz` since 2026-12-22 (G44): it asked the pool directly,
/// whose own wait is ten seconds, so an outage took the pod out of service
/// with no line saying why. The four other services still hold a copy each.
pub async fn database_ready(db: &sqlx::PgPool) -> bool {
    let probe = sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(db);
    match tokio::time::timeout(READYZ_DB_TIMEOUT, probe).await {
        Ok(Ok(_)) => true,
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "readiness: database unreachable");
            false
        }
        Err(_) => {
            tracing::warn!(timeout = ?READYZ_DB_TIMEOUT, "readiness: database did not answer in time");
            false
        }
    }
}

/// The pin without the server's verification, for the database tests: their
/// throwaway `PostgreSQL` has no certificate. Never compiled into a service.
///
/// # Errors
///
/// The URL's parse error.
#[cfg(any(test, feature = "test-mocks"))]
pub fn unverified_for_tests(database_url: &str) -> Result<PgConnectOptions, sqlx::Error> {
    pinned(database_url)
}

#[cfg(test)]
mod tests {
    use super::{verified, CA_MISSING, SEARCH_PATH};
    use sqlx::postgres::PgSslMode;

    /// A CA file's path, never read by these tests.
    const CA: Option<&str> = Some("/etc/occam/db-ca/ca.crt");

    /// The options as a service gets them, the CA given.
    fn connect_options(url: &str) -> Result<sqlx::postgres::PgConnectOptions, sqlx::Error> {
        verified(url, CA)
    }

    /// S-DEPLOYPW: the server is verified whatever the URL asks for, a URL
    /// that asks for no TLS at all included.
    ///
    /// To watch it fail: drop `.ssl_mode(PgSslMode::VerifyFull)`.
    #[test]
    fn the_server_is_verified_whatever_the_url_says() {
        for mode in ["disable", "allow", "prefer", "require", "verify-ca", "verify-full"] {
            let url = format!("postgres://occam@db.invalid:5432/occam?sslmode={mode}");
            let options = connect_options(&url).expect("a well-formed URL");
            assert!(matches!(options.get_ssl_mode(), PgSslMode::VerifyFull), "sslmode={mode} was honoured");
        }
        let plain = connect_options("postgres://occam@db.invalid/occam").expect("a well-formed URL");
        assert!(matches!(plain.get_ssl_mode(), PgSslMode::VerifyFull), "no sslmode: the default kept");
    }

    /// The CA given is the one the options name, and a URL's own
    /// `sslrootcert` does not replace it.
    ///
    /// To watch it fail: drop `.ssl_root_cert(ca_cert)`.
    #[test]
    fn the_ca_named_is_the_one_given() {
        let own = connect_options("postgres://occam@db.invalid/occam?sslrootcert=/tmp/another.pem")
            .expect("a well-formed URL");
        for options in [connect_options("postgres://occam@db.invalid/occam").expect("a URL"), own] {
            let written = format!("{options:?}");
            assert!(written.contains("/etc/occam/db-ca/ca.crt"), "the CA is not in the options: {written}");
            assert!(!written.contains("/tmp/another.pem"), "the URL's own CA was kept: {written}");
        }
    }

    /// Without a CA, or with a blank one, no options: a service does not
    /// start on a session it cannot verify.
    ///
    /// To watch it fail: build the options when the CA is absent.
    #[test]
    fn no_options_without_the_ca() {
        for ca in [None, Some(""), Some("  ")] {
            let refused = verified("postgres://occam@db.invalid/occam", ca).expect_err("options without a CA");
            assert!(refused.to_string().contains(CA_MISSING), "{ca:?}: {refused}");
        }
        // A space around the path is not part of it.
        let options = verified("postgres://occam@db.invalid/occam", Some(" /ca.pem\n")).expect("a path");
        assert!(format!("{options:?}").contains("\"/ca.pem\""), "{options:?}");
    }

    /// The services' own reader refuses without the variable or its file
    /// (unless the test run itself names a CA file).
    #[test]
    fn the_environments_reader_refuses_without_a_file() {
        if std::env::var(super::CA_CERT_ENV).is_ok_and(|path| std::path::Path::new(path.trim()).is_file()) {
            return;
        }
        assert!(super::connect_options("postgres://occam@db.invalid/occam").is_err());
    }

    /// The pin, as the startup packet carries it.
    const PIN: &str = "-c search_path=public";

    /// What the options string starts with before the pin: `PGOPTIONS`, when
    /// the environment of the test run sets it, which sqlx reads first.
    fn environment_prefix() -> Option<String> {
        std::env::var("PGOPTIONS").ok().filter(|v| !v.is_empty())
    }

    /// A URL with no `options` of its own: the startup packet carries the
    /// pin, and nothing else unless `PGOPTIONS` is set where the test runs.
    ///
    /// To watch it fail: drop `.options(…)` from `connect_options`.
    #[test]
    fn a_plain_url_carries_the_pin() {
        let options = connect_options("postgres://occam@db.invalid:5432/occam?sslmode=disable")
            .expect("a well-formed URL");
        let expected = environment_prefix().map_or_else(|| PIN.to_owned(), |prefix| format!("{prefix} {PIN}"));
        assert_eq!(options.get_options(), Some(expected.as_str()));
        assert_eq!(SEARCH_PATH, "public");
        // Nothing else of the URL is changed by the pin.
        assert_eq!(options.get_host(), "db.invalid");
        assert_eq!(options.get_port(), 5432);
        assert_eq!(options.get_database(), Some("occam"));
    }

    /// A URL whose own `options` ask for another search path - in both of
    /// the spellings sqlx reads - keeps them, and the pin comes after them:
    /// the last `-c search_path` of the packet is the one PostgreSQL keeps.
    ///
    /// To watch it fail: build the options with the pin first, then parse
    /// the URL's own over it.
    #[test]
    fn the_pin_comes_after_the_urls_own_options() {
        for url in [
            "postgres://occam@db.invalid/occam?options=-c%20search_path%3Docc_shadow",
            "postgres://occam@db.invalid/occam?options%5Bsearch_path%5D=occ_shadow",
        ] {
            let options = connect_options(url).expect("a well-formed URL");
            let written = options.get_options().expect("the URL's options and the pin");
            assert!(written.contains("-c search_path=occ_shadow"), "{url}: the URL's own option was not read: {written}");
            assert!(written.ends_with(&format!(" {PIN}")), "{url}: the pin is not the last switch: {written}");
            let last = written
                .split("-c ")
                .filter_map(|switch| switch.trim().strip_prefix("search_path="))
                .last();
            assert_eq!(last, Some(SEARCH_PATH), "{url}: {written}");
        }
    }

    /// A URL that does not parse is the parse's error, as before.
    #[test]
    fn a_malformed_url_is_refused_as_the_parse_refuses_it() {
        assert!(connect_options("not a url").is_err());
    }

    /// The five services, each with the `main.rs` that opens its pool.
    const MAINS: [(&str, &str); 5] = [
        ("api-gw", include_str!("../../api-gw/src/main.rs")),
        ("audit-svc", include_str!("../../audit-svc/src/main.rs")),
        ("enrollment-svc", include_str!("../../enrollment-svc/src/main.rs")),
        ("policy-engine", include_str!("../../policy-engine/src/main.rs")),
        ("verifier-svc", include_str!("../../verifier-svc/src/main.rs")),
    ];

    /// The lines of `source` outside its `#[cfg(test)] mod … { … }` blocks.
    ///
    /// A block is the attribute, then a `mod` line ending in `{`, then every
    /// line up to the first `}` at the start of a line. A `#[cfg(test)]` on
    /// anything else - `mod testutil;` - removes only itself.
    fn production(source: &str) -> String {
        let mut kept = Vec::new();
        let mut lines = source.lines().peekable();
        while let Some(line) = lines.next() {
            let opens_a_test_module = line.trim() == "#[cfg(test)]"
                && lines
                    .peek()
                    .is_some_and(|next| next.trim_start().starts_with("mod ") && next.trim_end().ends_with('{'));
            if opens_a_test_module {
                for inner in lines.by_ref() {
                    if inner.trim_end() == "}" {
                        break;
                    }
                }
            } else {
                kept.push(line);
            }
        }
        kept.join("\n")
    }

    /// Every service opens its pool from [`connect_options`], once, and
    /// none of them builds its connection options or a pool any other way
    /// outside its tests.
    ///
    /// To watch it fail: put one main back to
    /// `database_url.parse::<PgConnectOptions>()`.
    #[test]
    fn every_service_opens_its_pool_through_connect_options() {
        for (service, source) in MAINS {
            let production = production(source);
            assert_eq!(
                production.matches("occam_shared::db_session::connect_options(").count(),
                1,
                "{service}: its main opens its pool from occam_shared::db_session::connect_options, once"
            );
            assert!(
                production.contains("let connect_opts = occam_shared::db_session::connect_options("),
                "{service}: the options of its pool are not the pinned ones"
            );
            assert_eq!(
                production.matches(".connect_with(").count(),
                1,
                "{service}: one pool, opened with connect_with"
            );
            assert!(production.contains(".connect_with(connect_opts)"), "{service}: the pool is not opened with the pinned options");
            for other in [
                "PgConnectOptions",
                ".connect(",
                ".connect_lazy(",
                "PgPool::connect",
                "PgConnection::connect",
                "unverified_for_tests",
                "ssl_mode(",
            ] {
                assert!(
                    !production.contains(other),
                    "{service}: `{other}` outside its tests opens a session the pin does not reach"
                );
            }
        }
        // The reader is checked too: a `production` that kept nothing would
        // pass anything.
        let (_, gateway) = MAINS[0];
        assert!(production(gateway).contains("async fn main()"), "the scan dropped api-gw's main");
        assert!(!production(MAINS[4].1).contains("connect_lazy(\"postgres://unused"), "a test pool was kept");
    }
}
