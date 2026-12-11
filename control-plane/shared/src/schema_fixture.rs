//! The database's migrations as the tests read and apply them, in one place.
//!
//! Test-only (2026-10-07): compiled for occam-shared's own tests and, through
//! the `test-mocks` feature, for the crates that enable it from their
//! `[dev-dependencies]`. Since 2026-12-11 the schema is
//! `control-plane/database/migrations/` (sql-migrate files, `admin/v0001.sql`
//! then `v0001.sql`), the convergent `occam_database.sql` it replaced being
//! in git history: [`SCHEMA`] and [`ADMIN`] are those files, [`statements`]
//! their Up section cut into statements as sql-migrate cuts it (a
//! `StatementBegin`/`StatementEnd` block whole, any other statement at the
//! `;` that ends a line), and [`ddl`] the part a database test builds its
//! tables from. The readers below ([`create_table`], [`function`],
//! [`granted`]) are what a test of a grant, a constraint or a function holds
//! the schema to: the migration is pg_dump's text (2026-12-11), one GRANT per
//! role and table, so a test reads the privileges a role holds, never a line
//! it hopes is there.

use std::collections::BTreeSet;

/// The schema's migration, `v0001.sql`: every table, constraint, index,
/// function, trigger, grant and seed row of a new deployment.
pub const SCHEMA: &str = include_str!("../../database/migrations/v0001.sql");

/// The superuser's migration, `admin/v0001.sql`: the roles, the schema
/// `keycloak`, `public` owned by the superuser.
pub const ADMIN: &str = include_str!("../../database/migrations/admin/v0001.sql");

/// The Up section of a migration: after `-- +migrate Up`, before
/// `-- +migrate Down`.
///
/// # Panics
///
/// When the migration has no Up marker.
#[must_use]
pub fn up(migration: &str) -> String {
    let text = migration.replace("\r\n", "\n");
    let start = text.find("-- +migrate Up").expect("a migration has an Up section");
    let body = &text[start + "-- +migrate Up".len()..];
    body.split("-- +migrate Down").next().unwrap_or_default().to_owned()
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
/// The tables, their constraints and identity columns (`ALTER TABLE`) and
/// their indexes. Not the functions, triggers, rule, comments, grants or
/// seed rows: a test that needs one of them applies it itself (or uses
/// `service_roles_fixture`, which runs the migrations whole). Unqualified,
/// as the migration writes them, so they land in the first schema of the
/// session's `search_path`.
#[must_use]
pub fn ddl(migration: &str) -> Vec<String> {
    statements(migration)
        .into_iter()
        .filter(|s| {
            s.starts_with("CREATE TABLE ")
                || s.starts_with("ALTER TABLE ")
                || s.starts_with("CREATE INDEX ")
                || s.starts_with("CREATE UNIQUE INDEX ")
        })
        .collect()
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
/// Its `CREATE TABLE`, its constraints but the foreign keys (whose tables
/// the test does not create) and its indexes.
///
/// # Panics
///
/// When the table is not there.
#[must_use]
pub fn table_ddl(migration: &str, table: &str) -> Vec<String> {
    let create = format!("CREATE TABLE {table} (");
    let alter = format!("ALTER TABLE ONLY {table}\n");
    let index = format!(" ON {table} USING ");
    let out: Vec<String> = statements(migration)
        .into_iter()
        .filter(|s| {
            s.starts_with(&create)
                || (s.starts_with(&alter) && !s.contains(" FOREIGN KEY "))
                || ((s.starts_with("CREATE INDEX ") || s.starts_with("CREATE UNIQUE INDEX ")) && s.contains(&index))
        })
        .collect();
    assert!(out.first().is_some_and(|s| s.starts_with(&create)), "no CREATE TABLE {table} in the migration");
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

/// The privileges `role` holds on `table` by the migration's GRANTs, each
/// as pg_dump writes it: `SELECT`, `INSERT`, `UPDATE`, `DELETE`, and a
/// column grant as `UPDATE(column)`. Empty when it holds none.
#[must_use]
pub fn granted(migration: &str, role: &str, table: &str) -> BTreeSet<String> {
    let tail = format!(" ON TABLE {table} TO {role};");
    let mut out = BTreeSet::new();
    for s in statements(migration) {
        let Some(privileges) = s.strip_prefix("GRANT ").and_then(|r| r.strip_suffix(&tail)) else {
            continue;
        };
        out.extend(privileges.split(',').map(|p| p.trim().to_owned()));
    }
    out
}

/// The roles that hold any privilege on `table` by the migration's GRANTs.
#[must_use]
pub fn grantees(migration: &str, table: &str) -> BTreeSet<String> {
    let on = format!(" ON TABLE {table} TO ");
    statements(migration)
        .into_iter()
        .filter(|s| s.starts_with("GRANT "))
        .filter_map(|s| s.split_once(&on).map(|(_, r)| r.trim_end_matches(';').to_owned()))
        .collect()
}

/// `privileges` as the set [`granted`] answers, for an equality.
#[must_use]
pub fn set(privileges: &[&str]) -> BTreeSet<String> {
    privileges.iter().map(|p| (*p).to_owned()).collect()
}

#[cfg(test)]
mod tests {
    use super::{create_table, ddl, function, granted, grantees, set, statements, up, ADMIN, SCHEMA};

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
        assert!(ddl.iter().any(|s| s.contains("ADD GENERATED BY DEFAULT AS IDENTITY")), "audit_log's identity");
        assert!(create_table(SCHEMA, "collateral_endpoints").ends_with("\n);"));
        assert!(create_table(SCHEMA, "mrenclave_whitelist").contains("\n    mac bytea,\n"), "the whitelist's row MAC");
    }

    /// The readers find what the migration grants, column grants included,
    /// and nothing it does not.
    #[test]
    fn the_grants_are_read_per_role_and_table() {
        assert_eq!(granted(SCHEMA, "occam_audit", "audit_data_keys"), set(&["SELECT", "INSERT", "UPDATE(wrapped_dek)"]));
        assert!(granted(SCHEMA, "occam_verifier", "audit_data_keys").is_empty());
        assert!(grantees(SCHEMA, "audit_log").contains("occam_api_gw"));
        assert!(!grantees(SCHEMA, "audit_log").contains("occam"), "the legacy role holds nothing");
        assert!(function(SCHEMA, "tenant_purge_rows").contains("SECURITY DEFINER"));
        assert!(ADMIN.contains("CREATE ROLE occam_api_gw NOLOGIN NOINHERIT;"));
    }
}
