//! The database's migrations as the tests read and apply them, in one place.
//!
//! Test-only (2026-10-07): compiled for occam-shared's own tests and, through
//! the `test-mocks` feature, for the crates that enable it from their
//! `[dev-dependencies]`. Since 2026-12-11 the schema is
//! `control-plane/database/migrations/` (sql-migrate files, `admin/v0001.sql`
//! then `v0001.sql`, `v0002.sql`, ...), the convergent `occam_database.sql`
//! it replaced being in git history: [`SCHEMA`] is every schema migration in
//! order and [`ADMIN`] the admin one, [`statements`] their Up sections cut
//! into statements as sql-migrate cuts them (a
//! `StatementBegin`/`StatementEnd` block whole, any other statement at the
//! `;` that ends a line), and [`ddl`] the part a database test builds its
//! tables from. The readers below ([`create_table`], [`function`],
//! [`granted`]) are what a test of a grant, a constraint or a function holds
//! the schema to: the migration is pg_dump's text (2026-12-11), one GRANT per
//! role and table, so a test reads the privileges a role holds, never a line
//! it hopes is there.

use std::collections::BTreeSet;

/// The schema's migrations, in the order sql-migrate applies them.
///
/// `v0001.sql` (every table, constraint, index, function, trigger, grant and
/// seed row of a new deployment), `v0002.sql` (lot G: comments, bounds,
/// forms, storage, BRIN), `v0003.sql` (S-DBAD's closure: two column
/// grants revoked), `v0004.sql` (O-TLSEXPIRE: the certificate watch's
/// three tables), `v0005.sql` (R-AGENTRECOVER: `issued_via` admits
/// `recovery`) and `v0006.sql` (G39: `audit_log`'s index on its tenant and
/// sequence). A new migration is added here; the test
/// `every_migration_of_the_directory_is_in_the_schema` refuses one left out.
pub const SCHEMA: &str = concat!(
    include_str!("../../database/migrations/v0001.sql"),
    "\n",
    include_str!("../../database/migrations/v0002.sql"),
    "\n",
    include_str!("../../database/migrations/v0003.sql"),
    "\n",
    include_str!("../../database/migrations/v0004.sql"),
    "\n",
    include_str!("../../database/migrations/v0005.sql"),
    "\n",
    include_str!("../../database/migrations/v0006.sql"),
);

/// How many schema migrations [`SCHEMA`] holds.
pub const SCHEMA_MIGRATIONS: usize = 6;

/// The superuser's migration, `admin/v0001.sql`: the roles, the schema
/// `keycloak`, `public` owned by the superuser.
pub const ADMIN: &str = include_str!("../../database/migrations/admin/v0001.sql");

/// The Up sections of one migration or of several in a row: each after its
/// `-- +migrate Up`, before its `-- +migrate Down`, in order.
///
/// # Panics
///
/// When the text has no Up marker.
#[must_use]
pub fn up(migrations: &str) -> String {
    const UP: &str = "-- +migrate Up";
    let text = migrations.replace("\r\n", "\n");
    assert!(text.contains(UP), "a migration has an Up section");
    let mut out = String::new();
    let mut rest = text.as_str();
    while let Some(start) = rest.find(UP) {
        let body = &rest[start + UP.len()..];
        let end = body.find("-- +migrate Down").unwrap_or(body.len());
        out.push_str(&body[..end]);
        out.push('\n');
        rest = &body[end..];
    }
    out
}

/// The functions a table's CHECK calls (lot G: `text_elements_at_most`),
/// each as `CREATE OR REPLACE FUNCTION`, so that the tables of [`ddl`] and
/// [`table_ddl`] can be built, once or table by table, in any schema.
fn check_functions(migration: &str, checks: &[String]) -> Vec<String> {
    statements(migration)
        .into_iter()
        .filter_map(|s| {
            let rest = s.strip_prefix("CREATE FUNCTION ")?;
            let name = rest.split('(').next()?;
            let called = format!("{name}(");
            checks
                .iter()
                .any(|c| c.contains(" CHECK (") && c.contains(&called))
                .then(|| format!("CREATE OR REPLACE FUNCTION {rest}"))
        })
        .collect()
}

/// The statements of a migration's Up section, in order, as sql-migrate runs
/// them.
///
/// A `StatementBegin`/`StatementEnd` block whole, any other statement
/// ending at the `;` that ends its line, comment lines between statements
/// dropped.
#[must_use]
pub fn statements(migration: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut buf: Vec<&str> = Vec::new();
    let mut in_block = false;
    let text = up(migration);
    for line in text.lines() {
        let t = line.trim();
        if t == "-- +migrate StatementBegin" {
            in_block = true;
            continue;
        }
        if t == "-- +migrate StatementEnd" {
            in_block = false;
            out.push(buf.join("\n"));
            buf.clear();
            continue;
        }
        if !in_block && buf.is_empty() && (t.is_empty() || t.starts_with("--")) {
            continue;
        }
        buf.push(line);
        if !in_block && t.ends_with(';') {
            out.push(buf.join("\n"));
            buf.clear();
        }
    }
    out
}

/// The statements a database test builds its tables from, in file order.
///
/// The functions a CHECK calls first (as `CREATE OR REPLACE`), then the
/// tables, their constraints and identity columns (`ALTER TABLE`) and their
/// indexes. Not the other functions, the triggers, rule, comments, grants
/// or seed rows: a test that needs one of them applies it itself (or uses
/// `service_roles_fixture`, which runs the migrations whole). Unqualified,
/// as the migration writes them, so they land in the first schema of the
/// session's `search_path`.
#[must_use]
pub fn ddl(migration: &str) -> Vec<String> {
    let tables: Vec<String> = statements(migration)
        .into_iter()
        .filter(|s| {
            s.starts_with("CREATE TABLE ")
                || s.starts_with("ALTER TABLE ")
                || s.starts_with("CREATE INDEX ")
                || s.starts_with("CREATE UNIQUE INDEX ")
        })
        .collect();
    let mut out = check_functions(migration, &tables);
    out.extend(tables);
    out
}

/// The `CREATE TABLE name (...)` statement of the migration, as written.
///
/// # Panics
///
/// When the table is not there.
#[must_use]
pub fn create_table(migration: &str, name: &str) -> String {
    let head = format!("CREATE TABLE {name} (");
    statements(migration)
        .into_iter()
        .find(|s| s.starts_with(&head))
        .unwrap_or_else(|| panic!("no CREATE TABLE {name} in the migration"))
}

/// Every statement of the migration about `table`: its `CREATE TABLE`, its
/// `ALTER TABLE` constraints, its indexes, its triggers and its grants.
#[must_use]
pub fn table_statements(migration: &str, table: &str) -> Vec<String> {
    let create = format!("CREATE TABLE {table} (");
    let alter = format!("ALTER TABLE ONLY {table}\n");
    let on = format!(" ON {table} ");
    let on_table = format!(" ON TABLE {table} TO ");
    statements(migration)
        .into_iter()
        .filter(|s| s.starts_with(&create) || s.starts_with(&alter) || s.contains(&on) || s.contains(&on_table))
        .collect()
}

/// The statements that build `table` alone, for a test that creates it in
/// a scratch schema of its own.
///
/// The functions its CHECKs call (as `CREATE OR REPLACE`), its `CREATE
/// TABLE`, its constraints but the foreign keys (whose tables the test does
/// not create) and its indexes.
///
/// # Panics
///
/// When the table is not there.
#[must_use]
pub fn table_ddl(migration: &str, table: &str) -> Vec<String> {
    let create = format!("CREATE TABLE {table} (");
    let alter = format!("ALTER TABLE ONLY {table}\n");
    let index = format!(" ON {table} USING ");
    let table_statements: Vec<String> = statements(migration)
        .into_iter()
        .filter(|s| {
            s.starts_with(&create)
                || (s.starts_with(&alter) && !s.contains(" FOREIGN KEY "))
                || ((s.starts_with("CREATE INDEX ") || s.starts_with("CREATE UNIQUE INDEX ")) && s.contains(&index))
        })
        .collect();
    assert!(table_statements.first().is_some_and(|s| s.starts_with(&create)), "no CREATE TABLE {table} in the migration");
    let mut out = check_functions(migration, &table_statements);
    out.extend(table_statements);
    out
}

/// The GRANT statements that give `to` on each of `tables` what `from`
/// holds there by the migration, one statement a table it holds anything on.
#[must_use]
pub fn grant_statements(migration: &str, from: &str, tables: &[&str], to: &str) -> Vec<String> {
    tables
        .iter()
        .filter_map(|table| {
            let held = granted(migration, from, table);
            (!held.is_empty())
                .then(|| format!("GRANT {} ON TABLE {table} TO {to}", held.into_iter().collect::<Vec<_>>().join(",")))
        })
        .collect()
}

/// The `CREATE FUNCTION name(...)` statement of the migration, its body
/// included.
///
/// # Panics
///
/// When the function is not there.
#[must_use]
pub fn function(migration: &str, name: &str) -> String {
    let head = format!("CREATE FUNCTION {name}(");
    statements(migration)
        .into_iter()
        .find(|s| s.starts_with(&head))
        .unwrap_or_else(|| panic!("no CREATE FUNCTION {name} in the migration"))
}

/// The privileges `role` holds on `table` by the migrations' GRANTs and
/// REVOKEs, in order.
///
/// Each as pg_dump writes it: `SELECT`, `INSERT`, `UPDATE`, `DELETE`, and a
/// column grant as `UPDATE(column)`. Empty when it holds none.
#[must_use]
pub fn granted(migration: &str, role: &str, table: &str) -> BTreeSet<String> {
    let to = format!(" ON TABLE {table} TO {role};");
    let from = format!(" ON TABLE {table} FROM {role};");
    let mut out = BTreeSet::new();
    for s in statements(migration) {
        if let Some(privileges) = s.strip_prefix("GRANT ").and_then(|r| r.strip_suffix(&to)) {
            out.extend(privileges.split(',').map(|p| p.trim().to_owned()));
        } else if let Some(privileges) = s.strip_prefix("REVOKE ").and_then(|r| r.strip_suffix(&from)) {
            for p in privileges.split(',') {
                out.remove(p.trim());
            }
        }
    }
    out
}

/// The roles that hold any privilege on `table` by the migrations' GRANTs
/// and REVOKEs.
#[must_use]
pub fn grantees(migration: &str, table: &str) -> BTreeSet<String> {
    let on = format!(" ON TABLE {table} TO ");
    let roles: BTreeSet<String> = statements(migration)
        .into_iter()
        .filter(|s| s.starts_with("GRANT "))
        .filter_map(|s| s.split_once(&on).map(|(_, r)| r.trim_end_matches(';').to_owned()))
        .collect();
    roles.into_iter().filter(|role| !granted(migration, role, table).is_empty()).collect()
}

/// `privileges` as the set [`granted`] answers, for an equality.
#[must_use]
pub fn set(privileges: &[&str]) -> BTreeSet<String> {
    privileges.iter().map(|p| (*p).to_owned()).collect()
}

#[cfg(test)]
mod tests {
    use super::{create_table, ddl, function, granted, grantees, set, statements, table_ddl, up, ADMIN, SCHEMA, SCHEMA_MIGRATIONS};

    /// A block between StatementBegin and StatementEnd stays whole, a `;`
    /// inside a line or a string literal does not cut a statement, and the
    /// Down section is never read.
    #[test]
    fn statements_are_cut_as_sql_migrate_cuts_them() {
        let sql = "-- header\n-- +migrate Up\nCREATE TABLE t (\n    a text DEFAULT 'x;y',\n    b text\n);\n\n\
                   COMMENT ON TABLE t IS 'one; two';\n\n-- +migrate StatementBegin\nCREATE FUNCTION f() RETURNS int\n    AS $$\nBEGIN\n    RETURN 1;\nEND;\n$$;\n-- +migrate StatementEnd\n\
                   -- +migrate Down\nDROP TABLE t;\n";
        let got = statements(sql);
        assert_eq!(got.len(), 3, "{got:#?}");
        assert!(got[0].starts_with("CREATE TABLE t (") && got[0].ends_with(");"), "{}", got[0]);
        assert_eq!(got[1], "COMMENT ON TABLE t IS 'one; two';");
        assert!(got[2].starts_with("CREATE FUNCTION f()") && got[2].ends_with("$$;"), "{}", got[2]);
        assert!(!up(sql).contains("DROP TABLE"));
    }

    /// The structure of the real migration: every table, its constraints
    /// and indexes, and none of the rest.
    #[test]
    fn the_ddl_of_the_migration_is_its_tables_constraints_and_indexes() {
        let all = statements(SCHEMA);
        let ddl = ddl(SCHEMA);
        let tables = ddl.iter().filter(|s| s.starts_with("CREATE TABLE ")).count();
        assert_eq!(tables, all.iter().filter(|s| s.starts_with("CREATE TABLE ")).count());
        assert!(tables > 40, "{tables} tables");
        for s in &ddl {
            assert_eq!(s.matches('(').count(), s.matches(')').count(), "{s}");
            assert!(s.ends_with(';'), "{s}");
            assert!(!s.contains("GRANT ") && !s.starts_with("CREATE FUNCTION") && !s.starts_with("INSERT"), "{s}");
        }
        // The one function a CHECK calls comes first, replaceable.
        let functions: Vec<&String> = ddl.iter().filter(|s| s.starts_with("CREATE OR REPLACE FUNCTION")).collect();
        assert_eq!(functions.len(), 1, "{functions:#?}");
        assert!(functions[0].starts_with("CREATE OR REPLACE FUNCTION text_elements_at_most("), "{}", functions[0]);
        assert!(ddl[0].starts_with("CREATE OR REPLACE FUNCTION"), "{}", ddl[0]);
        assert!(ddl.iter().any(|s| s.contains("ADD GENERATED BY DEFAULT AS IDENTITY")), "audit_log's identity");
        assert!(create_table(SCHEMA, "collateral_endpoints").ends_with("\n);"));
        assert!(create_table(SCHEMA, "mrenclave_whitelist").contains("\n    mac bytea,\n"), "the whitelist's row MAC");
    }

    /// [`SCHEMA`] is every schema migration of the directory, in order: a
    /// file added without its `include_str!` is refused here, and the Up
    /// sections of both are read (v0001's tables, v0002's bounds).
    #[test]
    fn every_migration_of_the_directory_is_in_the_schema() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../database/migrations");
        let files = std::fs::read_dir(&dir)
            .expect("the migrations directory")
            .filter_map(Result::ok)
            .filter(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                let path = std::path::Path::new(&name);
                name.starts_with('v') && path.extension().is_some_and(|x| x.eq_ignore_ascii_case("sql"))
            })
            .count();
        assert_eq!(files, SCHEMA_MIGRATIONS, "a migration of {} is not in SCHEMA", dir.display());
        assert_eq!(SCHEMA.matches("\n-- +migrate Up\n").count(), SCHEMA_MIGRATIONS);
        let all = statements(SCHEMA);
        assert!(all.iter().any(|s| s.starts_with("CREATE TABLE tenants (")));
        assert!(all.iter().any(|s| s.contains("ADD CONSTRAINT released_secrets_ciphertext_length CHECK")));
        // v0004's Down drops its tables (v0005's Up drops and re-adds a
        // constraint, so "DROP CONSTRAINT" is no longer the Down's alone).
        assert!(!up(SCHEMA).contains("DROP TABLE cert_watch_reports"), "no Down section is read");
        let secrets = table_ddl(SCHEMA, "policies");
        assert!(secrets[0].starts_with("CREATE OR REPLACE FUNCTION text_elements_at_most("), "{}", secrets[0]);
        assert!(secrets.iter().any(|s| s.contains("policies_tee_types_elements")));
    }

    /// The readers find what the migrations grant, column grants included,
    /// less what a later one revokes (v0003 revokes `UPDATE(wrapped_dek)`,
    /// which v0001 granted), and nothing they do not.
    #[test]
    fn the_grants_are_read_per_role_and_table() {
        let v0001 = include_str!("../../database/migrations/v0001.sql");
        assert_eq!(granted(v0001, "occam_audit", "audit_data_keys"), set(&["SELECT", "INSERT", "UPDATE(wrapped_dek)"]));
        assert_eq!(granted(SCHEMA, "occam_audit", "audit_data_keys"), set(&["SELECT", "INSERT"]));
        assert!(granted(SCHEMA, "occam_verifier", "audit_data_keys").is_empty());
        assert!(grantees(SCHEMA, "audit_log").contains("occam_api_gw"));
        assert!(!grantees(SCHEMA, "audit_log").contains("occam"), "the legacy role holds nothing");
        assert!(function(SCHEMA, "tenant_purge_rows").contains("SECURITY DEFINER"));
        assert!(ADMIN.contains("CREATE ROLE occam_api_gw NOLOGIN NOINHERIT;"));
    }
}
