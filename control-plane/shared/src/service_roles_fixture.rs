//! A scratch database built by the migrations, and a pool as one service's
//! own role (S-DBROLES).
//!
//! What a service's `pg_integration` tests run their real queries through,
//! so that a grant the service lacks fails a test and not a request. A test
//! run as the superuser cannot see a grant (CLAUDE.md, 2026-09-27).
//!
//! Test-only (`test-mocks`). Needs `OCCAM_TEST_DATABASE_URL` naming a
//! superuser on a throwaway PostgreSQL (16; no extension since
//! 2026-12-11); see CLAUDE.md, *The database round-trip tests*.
//!
//! The build is the Up sections of `control-plane/database/migrations/`
//! (`admin/v0001.sql`, then `v0001.sql`) as the deploy's migrator runs them,
//! in one simple-query batch (`sqlx::raw_sql`, one implicit transaction) on
//! a database created for the test and owned by `occam`, as CNPG creates
//! it: the roles, the grants, the triggers and the ownership of `public` are
//! the real ones, not a copy. The roles are cluster-wide: the admin
//! migration's `CREATE ROLE` lines run first, each tolerating a role another
//! test made, and each test gives the five service roles LOGIN and a
//! password of its own, so tests running at once only race on the same
//! values.

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;

use crate::service_identity::Service;

/// The schema's migration (`crate::schema_fixture::SCHEMA`).
pub const SCHEMA: &str = crate::schema_fixture::SCHEMA;

/// The password every test gives the five roles. Not a secret: a
/// throwaway database, reachable only by the test's superuser URL.
pub const TEST_PASSWORD: &str = "s-dbroles-test-only";

/// The scratch database: its name, the superuser pool on it, and the URL
/// the role pools are opened from.
pub struct ScratchDb {
    /// The database's name.
    pub name: String,
    /// A pool on it as the test's superuser, to seed rows and to look.
    pub admin: PgPool,
    url: String,
    server: PgPool,
}

/// The superuser URL of the tests, `None` (and a line saying so) when unset.
#[must_use]
pub fn test_url() -> Option<String> {
    match std::env::var("OCCAM_TEST_DATABASE_URL") {
        Ok(u) if !u.trim().is_empty() => Some(u),
        _ => {
            println!("SKIPPED: OCCAM_TEST_DATABASE_URL is not set, so this test executed no SQL at all.");
            None
        }
    }
}

/// A role that may already exist, created by another test at the same
/// instant: `duplicate_object` (42710) and the catalog's unique violation
/// (23505) both mean it exists, which is all this asks.
async fn tolerate_race(pool: &PgPool, sql: &str) {
    if let Err(e) = sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).execute(pool).await {
        let code = e.as_database_error().and_then(|d| d.code().map(std::borrow::Cow::into_owned));
        assert!(matches!(code.as_deref(), Some("42710" | "23505" | "XX000" | "40P01")), "{sql}: {e}");
    }
}

impl ScratchDb {
    /// A new database owned by `occam`, the migrations run on it as the
    /// superuser, and the five service roles given LOGIN.
    ///
    /// # Panics
    ///
    /// When the server refuses any of it: a test with no database is a
    /// failure, never a pass.
    pub async fn new(url: &str) -> Self {
        let server = PgPoolOptions::new().max_connections(1).connect(url).await.expect("the test server");
        let name = format!("sdbroles_{}", uuid::Uuid::new_v4().simple());
        tolerate_race(
            &server,
            "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'occam') THEN CREATE ROLE occam LOGIN; END IF; END $$",
        )
        .await;
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name} OWNER occam")))
            .execute(&server)
            .await
            .expect("a scratch database");
        let base = url.rsplit_once('/').map_or(url, |(b, _)| b);
        let db_url = format!("{base}/{name}");
        let admin = PgPoolOptions::new().max_connections(2).connect(&db_url).await.expect("the scratch database");
        // The admin migration's roles, made first under the race tolerance:
        // they are cluster-wide, and two tests building at once race there.
        let admin_statements = crate::schema_fixture::statements(crate::schema_fixture::ADMIN);
        for create in admin_statements.iter().filter(|s| s.starts_with("CREATE ROLE ")) {
            let role = create.split_whitespace().nth(2).expect("CREATE ROLE <name>");
            tolerate_race(
                &admin,
                &format!(
                    "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN {}; END IF; END $$",
                    create.trim_end_matches(';')
                ),
            )
            .await;
        }
        // The rest of the admin migration, then the schema's: one batch, one
        // implicit transaction, so a batch that fails leaves nothing.
        let batch = admin_statements
            .iter()
            .filter(|s| !s.starts_with("CREATE ROLE "))
            .cloned()
            .chain(crate::schema_fixture::statements(SCHEMA))
            .collect::<Vec<_>>()
            .join("\n");
        let mut last = None;
        // Ten tries, waiting a little longer each time: five back to back
        // lost to "tuple concurrently updated" (XX000, a GRANT to a role
        // every build names) when the whole workspace's database tests ran
        // at once in WSL on 2026-12-11, one test in 120, twice in a row.
        for attempt in 1..=10_u64 {
            match sqlx::raw_sql(sqlx::AssertSqlSafe(batch.as_str())).execute(&admin).await {
                Ok(_) => {
                    last = None;
                    break;
                }
                // Cluster-wide catalogs (roles, their grants) touched by two
                // builds at once: retried, the failed batch having rolled
                // back whole.
                Err(e) if e.as_database_error().and_then(sqlx::error::DatabaseError::code).as_deref().is_some_and(|c| matches!(c, "XX000" | "40P01" | "23505" | "42710")) => {
                    last = Some(e.to_string());
                    tokio::time::sleep(std::time::Duration::from_millis(37 * attempt)).await;
                }
                Err(e) => panic!("the migrations did not run: {e}"),
            }
        }
        assert!(last.is_none(), "the migrations did not run after retries: {last:?}");
        for s in Service::ALL {
            tolerate_race(
                &admin,
                &format!("ALTER ROLE {} LOGIN PASSWORD '{TEST_PASSWORD}'", s.db_role()),
            )
            .await;
        }
        Self { name, admin, url: db_url, server }
    }

    /// A pool on the scratch database logged in as `service`'s own role,
    /// opened as the service opens its own (`db_session`:
    /// the search path pinned to `public`), but for the server's
    /// verification: this database has no certificate.
    ///
    /// # Panics
    ///
    /// When the role cannot log in.
    pub async fn pool_as(&self, service: Service) -> PgPool {
        let options: PgConnectOptions = crate::db_session::unverified_for_tests(&self.url)
            .expect("a URL")
            .username(service.db_role())
            .password(TEST_PASSWORD);
        PgPoolOptions::new()
            .max_connections(2)
            .connect_with(options)
            .await
            .unwrap_or_else(|e| panic!("{} cannot log in: {e}", service.db_role()))
    }

    /// How many roles `service`'s role is a member of: 0, the schema's
    /// service-roles block revoking any membership (a membership in
    /// `occam` would give it `occam`'s grants through SET ROLE).
    ///
    /// # Panics
    ///
    /// When the catalog cannot be read.
    pub async fn memberships(&self, service: Service) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM pg_auth_members WHERE member = $1::regrole")
            .bind(service.db_role())
            .fetch_one(&self.admin)
            .await
            .expect("pg_auth_members")
    }

    /// Drop the scratch database.
    pub async fn drop(self) {
        self.admin.close().await;
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!("DROP DATABASE IF EXISTS {} WITH (FORCE)", self.name)))
            .execute(&self.server)
            .await;
    }
}

/// Whether `result` is PostgreSQL's `insufficient_privilege` (42501).
#[must_use]
pub fn is_permission_denied<T>(result: &Result<T, sqlx::Error>) -> bool {
    matches!(result, Err(e) if e.as_database_error().and_then(sqlx::error::DatabaseError::code).as_deref() == Some("42501"))
}
