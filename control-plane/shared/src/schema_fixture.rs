//! The reference schema as the database tests apply it, in one place.
//!
//! Test-only (2026-10-07): compiled for occam-shared's own tests and, through
//! the `test-mocks` feature, for the crates that enable it from their
//! `[dev-dependencies]`. occam-shared, policy-engine and enrollment-svc each
//! carried a copy of [`ddl`], and each collapsed a statement onto one line
//! after removing only the comment *lines*: the first `--` comment written
//! after a column (`collateral_endpoints`) then commented out the rest of its
//! table. Their database tests, run for the first time on the reference host on
//! 2026-10-07, all failed on "syntax error at end of input"; occam-shared's
//! failed first on [`ensure_uuid_ossp`]'s race. The copies also left out
//! every column a convergence block adds (`mrenclave_whitelist.mac` among
//! them), which [`ddl`] now replays too.

use sqlx::PgPool;

/// `line` without its `--` comment, when that comment is outside a string
/// literal. A doubled quote inside a literal toggles twice, so it needs no
/// case of its own.
fn without_comment(line: &str) -> &str {
    let mut quoted = false;
    let mut dash = false;
    for (i, c) in line.char_indices() {
        match c {
            '\'' => {
                quoted = !quoted;
                dash = false;
            }
            '-' if !quoted => {
                if dash {
                    return &line[..i - 1];
                }
                dash = true;
            }
            _ => dash = false,
        }
    }
    line
}

/// The statement of `fragment` worth applying, if any: a `CREATE TABLE` or
/// `CREATE [UNIQUE] INDEX … IF NOT EXISTS`, or an `ALTER TABLE … ADD COLUMN
/// IF NOT EXISTS` - the last taken from inside the `DO $$ BEGIN` of the
/// convergence block that holds it, which is how a column added after its
/// table shipped reaches a live database.
fn worth_applying(fragment: &str) -> Option<String> {
    let upper = fragment.to_ascii_uppercase();
    if upper.starts_with("CREATE TABLE IF NOT EXISTS")
        || upper.starts_with("CREATE INDEX IF NOT EXISTS")
        || upper.starts_with("CREATE UNIQUE INDEX IF NOT EXISTS")
    {
        return Some(fragment.to_owned());
    }
    let at = upper.find("ALTER TABLE ")?;
    upper[at..]
        .contains(" ADD COLUMN IF NOT EXISTS ")
        .then(|| fragment[at..].to_owned())
}

/// The statements of `schema` a database test applies, in file order,
/// comments removed and whitespace collapsed: its tables and indexes, and
/// the columns its convergence blocks add.
///
/// An allow-list on purpose: the reference also carries roles, grants,
/// triggers and `DO $$ … $$` blocks that the replay performs itself, and a
/// split on `;` cuts those into fragments a deny-list would let through as
/// garbage. Every column a convergence block adds is nullable or has a
/// default, as a live table requires, so replaying them is safe.
#[must_use]
pub fn ddl(schema: &str) -> Vec<String> {
    let code = schema
        .lines()
        .map(without_comment)
        .collect::<Vec<_>>()
        .join("\n");
    code.split(';')
        .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter_map(|s| worth_applying(&s))
        .collect()
}

/// Creates `uuid-ossp` unless it exists, as the tests' superuser.
///
/// Fixtures running at once on a fresh database race: `CREATE EXTENSION IF
/// NOT EXISTS` is not atomic, and the loser sees `unique_violation` on
/// `pg_extension` (five occam-shared tests at once, the reference host, 2026-10-07).
/// The extension then exists, which is all a fixture asks of it.
///
/// # Panics
///
/// On any other failure.
pub async fn ensure_uuid_ossp(admin: &PgPool) {
    if let Err(e) = sqlx::query(r#"CREATE EXTENSION IF NOT EXISTS "uuid-ossp""#)
        .execute(admin)
        .await
    {
        let raced = e
            .as_database_error()
            .is_some_and(|d| d.code().as_deref() == Some("23505"));
        assert!(raced, "uuid-ossp is available: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::{ddl, without_comment};

    const SCHEMA: &str = include_str!("../../database/occam_database.sql");

    /// A comment after a column, holding a `;` and a quote, is dropped
    /// without taking the rest of its table; a `--` inside a literal stays.
    #[test]
    fn a_comment_at_the_end_of_a_column_does_not_eat_its_table() {
        let sql = "-- a whole comment line; with a semicolon\n\
                   CREATE TABLE IF NOT EXISTS t (\n\
                   \x20   a TEXT, -- e.g. \"x\"; the tenant's\n\
                   \x20   b TEXT DEFAULT '--' -- why\n\
                   );\n\
                   DO $$ BEGIN RAISE NOTICE 'x;y'; END $$;\n\
                   CREATE INDEX IF NOT EXISTS i ON t (a);\n";
        assert_eq!(
            ddl(sql),
            vec![
                "CREATE TABLE IF NOT EXISTS t ( a TEXT, b TEXT DEFAULT '--' )".to_owned(),
                "CREATE INDEX IF NOT EXISTS i ON t (a)".to_owned(),
            ]
        );
        assert_eq!(without_comment("x INT -- note"), "x INT ");
        assert_eq!(without_comment("y TEXT DEFAULT 'a--b'"), "y TEXT DEFAULT 'a--b'");
        assert_eq!(without_comment("z INT DEFAULT -1"), "z INT DEFAULT -1");
    }

    /// A column a convergence block adds is replayed, taken out of its
    /// `DO $$ BEGIN`; the block's other statements are not.
    #[test]
    fn a_column_added_by_a_convergence_block_is_replayed() {
        let sql = "CREATE TABLE IF NOT EXISTS t (a INT);\n\
                   DO $$\n\
                   BEGIN\n\
                   \x20   ALTER TABLE t ADD COLUMN IF NOT EXISTS b TEXT;\n\
                   \x20   ALTER TABLE t DROP CONSTRAINT IF EXISTS c;\n\
                   \x20   ALTER TABLE t ADD CONSTRAINT c CHECK (a > 0);\n\
                   END $$;\n";
        assert_eq!(
            ddl(sql),
            vec![
                "CREATE TABLE IF NOT EXISTS t (a INT)".to_owned(),
                "ALTER TABLE t ADD COLUMN IF NOT EXISTS b TEXT".to_owned(),
            ]
        );
    }

    /// Every statement taken from the reference schema is whole: its
    /// parentheses balance, the table whose column comments broke the old
    /// copies ends with its last constraint, and the whitelist's row MAC -
    /// a column only a convergence block adds - is there.
    #[test]
    fn every_statement_of_the_reference_schema_is_whole() {
        let statements = ddl(SCHEMA);
        assert!(statements.len() > 40, "{} statements", statements.len());
        for s in &statements {
            assert_eq!(s.matches('(').count(), s.matches(')').count(), "{s}");
        }
        let endpoints = statements
            .iter()
            .find(|s| s.starts_with("CREATE TABLE IF NOT EXISTS collateral_endpoints"))
            .expect("collateral_endpoints is in the schema");
        assert!(endpoints.ends_with("UNIQUE(manufacturer, service_name) )"), "{endpoints}");
        assert!(
            statements
                .iter()
                .any(|s| s == "ALTER TABLE mrenclave_whitelist ADD COLUMN IF NOT EXISTS mac BYTEA"),
            "the whitelist's row MAC column"
        );
    }
}
