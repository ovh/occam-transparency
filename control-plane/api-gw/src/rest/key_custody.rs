//! The `key_custody` the enclave listing and detail show (lot 9,
//! 2026-11-01, the user's request): how an enclave's keys and secrets are
//! held, DERIVED from its policy, never attested.
//!
//! # The four modes
//!
//! - `customer`: the policy was declared in the customer key mode
//!   (`policy_key_modes`, `rest::key_mode`) and oCCAM stores nothing under
//!   it: the customer's releaser holds every key;
//! - `split`: every secret stored under the policy is a share
//!   (`released_secrets.is_share`), so oCCAM holds one share of a 2-of-2
//!   split and nothing it can open alone;
//! - `whole`: at least one secret stored under the policy is whole, which
//!   the operator can read. A mix of whole secrets and shares is `whole`,
//!   with both counts: one whole secret is enough for the operator to read
//!   that secret, so the more exposed answer is the one shown;
//! - `none`: no secret is stored under the policy (a declared `whole` or
//!   `split` policy whose secrets were deleted included), or no policy is
//!   known for the enclave.
//!
//! # The rule, in this order
//!
//! 1. a whole secret is stored under the policy: `whole`;
//! 2. a share is stored under it: `split`;
//! 3. the policy is declared `customer`: `customer`;
//! 4. otherwise: `none`.
//!
//! What is stored comes before what is declared: the store refuses a secret
//! under a `customer` policy (`rest::key_mode::CUSTOMER_STORE_REFUSAL`), so
//! a `customer` policy holding one is a row written around that refusal, and
//! the label then says what the operator can read, never less.
//!
//! # Which policy
//!
//! The policy ATTACHED to the enclave (`enclaves.policy_id`), else the one
//! that decided its last attestation (`attestation_records.policy_id`, the
//! listing's `evaluated_policy_id`): under tenant-signed policies nothing is
//! attached, and the evaluated policy is the one whose secrets a release
//! reads. The answer names the policy it read (`policy_id`).
//!
//! # Derived, not attested
//!
//! Like the enclave's `role` (`occam_shared::enclave_role`), a label for a
//! person reading a table: the declaration is the tenant's tool's, an
//! operator could write it too, and `is_share` is a column the table's owner
//! can clear. No decision reads it and it is in no signed result. The rule
//! lives here, in api-gw, the one reader: [`mode`] is the one
//! implementation, and [`KeyCustodies::read`] only gathers what it asks, in
//! one query per page. A failed read is a 503 (`rest::read_unavailable`),
//! never every enclave `none`.
//!
//! Written on the workstation on 2026-11-01: built and tested in WSL, not
//! built on the server, not deployed.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// How an enclave's keys and secrets are held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyCustodyMode {
    /// Declared customer key mode, nothing stored: the customer's releaser
    /// holds every key.
    Customer,
    /// Shares only: oCCAM holds one share of a 2-of-2 split.
    Split,
    /// At least one whole secret, readable by the operator.
    Whole,
    /// Nothing stored under the policy, or no policy known.
    None,
}

impl KeyCustodyMode {
    /// Every mode, in the order of the documentation.
    pub const ALL: [Self; 4] = [Self::Customer, Self::Split, Self::Whole, Self::None];

    /// The wire spelling, as serde writes it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Customer => "customer",
            Self::Split => "split",
            Self::Whole => "whole",
            Self::None => "none",
        }
    }
}

/// The custody of one enclave's keys, as the listing and the detail show it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyCustody {
    /// `customer`, `split`, `whole` or `none`: [`mode`]'s answer.
    pub mode: KeyCustodyMode,
    /// The policy read: the attached one, else the one that decided the last
    /// attestation; `null` when neither is known.
    pub policy_id: Option<Uuid>,
    /// The policy's declared key mode (`whole`, `split`, `customer`), `null`
    /// when none was declared.
    pub declared_mode: Option<String>,
    /// Whole secrets stored under the policy.
    pub whole_secrets: i64,
    /// Shares stored under the policy.
    pub share_secrets: i64,
    /// Always `true`: derived from a declaration and stored rows, never
    /// attested.
    pub derived_not_attested: bool,
}

/// The rule: what is stored first, then what is declared (module doc).
#[must_use]
pub fn mode(declared: Option<&str>, whole_secrets: i64, share_secrets: i64) -> KeyCustodyMode {
    if whole_secrets > 0 {
        KeyCustodyMode::Whole
    } else if share_secrets > 0 {
        KeyCustodyMode::Split
    } else if declared == Some("customer") {
        KeyCustodyMode::Customer
    } else {
        KeyCustodyMode::None
    }
}

/// The policy an enclave's custody is read from: attached, else evaluated.
#[must_use]
pub const fn policy_of(attached: Option<Uuid>, evaluated: Option<Uuid>) -> Option<Uuid> {
    match attached {
        Some(p) => Some(p),
        None => evaluated,
    }
}

/// Per policy of the page: the key mode in force and the counts of whole
/// secrets and shares. `policy_key_modes`, `policy_key_mode_supersessions`
/// and `released_secrets` are readable by `occam` (`GRANT SELECT, INSERT`
/// on the first two, `GRANT SELECT, INSERT, UPDATE, DELETE` on the third).
/// The mode in force is `rest::key_mode`'s one rule
/// (`in_force_key_mode_sql!`, lot 8 of the Fable audit of 2026-11-01): the
/// newest supersession's, else the newest declaration by `declared_at`.
pub const CUSTODY_SQL: &str = concat!(
    "SELECT p.id, ",
    crate::rest::key_mode::in_force_key_mode_sql!("p.id"),
    " AS declared_mode, ",
    "(SELECT COUNT(*) FROM released_secrets s WHERE s.policy_id = p.id AND NOT s.is_share) AS whole_secrets, ",
    "(SELECT COUNT(*) FROM released_secrets s WHERE s.policy_id = p.id AND s.is_share) AS share_secrets ",
    "FROM unnest($1::uuid[]) AS p(id)"
);

/// What each listed policy declares and stores.
#[derive(Debug, Default)]
pub struct KeyCustodies(HashMap<Uuid, (Option<String>, i64, i64)>);

impl KeyCustodies {
    /// From `(policy, declared mode, whole secrets, shares)` rows.
    pub fn from_rows(rows: impl IntoIterator<Item = (Uuid, Option<String>, i64, i64)>) -> Self {
        Self(rows.into_iter().map(|(p, d, w, s)| (p, (d, w, s))).collect())
    }

    /// The custody of an enclave whose attached and evaluated policies are
    /// these: [`policy_of`] then [`mode`], `none` when no policy is known.
    pub fn custody(&self, attached: Option<Uuid>, evaluated: Option<Uuid>) -> KeyCustody {
        let policy_id = policy_of(attached, evaluated);
        let (declared, whole, shares) = policy_id
            .and_then(|p| self.0.get(&p))
            .map_or((None, 0, 0), |(d, w, s)| (d.clone(), *w, *s));
        KeyCustody {
            mode: mode(declared.as_deref(), whole, shares),
            policy_id,
            declared_mode: declared,
            whole_secrets: whole,
            share_secrets: shares,
            derived_not_attested: true,
        }
    }

    /// The declarations and counts of `policies`, read in one query. Nothing
    /// is read when no policy is listed.
    ///
    /// # Errors
    ///
    /// The query's: the caller answers it as a failed read
    /// (`rest::read_unavailable`), never as every enclave `none`.
    pub async fn read(db: &sqlx::PgPool, policies: &[Uuid]) -> Result<Self, sqlx::Error> {
        if policies.is_empty() {
            return Ok(Self::default());
        }
        let mut distinct: Vec<Uuid> = policies.to_vec();
        distinct.sort_unstable();
        distinct.dedup();
        let rows: Vec<(Uuid, Option<String>, i64, i64)> =
            sqlx::query_as(CUSTODY_SQL).bind(&distinct).fetch_all(db).await?;
        Ok(Self::from_rows(rows))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(n: u8) -> Uuid {
        Uuid::from_bytes([n; 16])
    }

    #[test]
    fn each_mode_by_the_rule() {
        assert_eq!(mode(None, 0, 0), KeyCustodyMode::None);
        assert_eq!(mode(Some("whole"), 0, 0), KeyCustodyMode::None);
        assert_eq!(mode(Some("split"), 0, 0), KeyCustodyMode::None);
        assert_eq!(mode(Some("customer"), 0, 0), KeyCustodyMode::Customer);
        assert_eq!(mode(Some("whole"), 2, 0), KeyCustodyMode::Whole);
        assert_eq!(mode(None, 1, 0), KeyCustodyMode::Whole);
        assert_eq!(mode(Some("split"), 0, 2), KeyCustodyMode::Split);
        assert_eq!(mode(None, 0, 1), KeyCustodyMode::Split);
    }

    #[test]
    fn a_mix_is_whole() {
        assert_eq!(mode(Some("split"), 1, 3), KeyCustodyMode::Whole);
        assert_eq!(mode(None, 1, 1), KeyCustodyMode::Whole);
    }

    /// What is stored comes before what is declared: a `customer` policy
    /// with a row written around the store's refusal says what the operator
    /// can read.
    #[test]
    fn what_is_stored_comes_before_a_customer_declaration() {
        assert_eq!(mode(Some("customer"), 1, 0), KeyCustodyMode::Whole);
        assert_eq!(mode(Some("customer"), 0, 1), KeyCustodyMode::Split);
        assert_eq!(mode(Some("customer"), 1, 1), KeyCustodyMode::Whole);
    }

    #[test]
    fn the_attached_policy_comes_before_the_evaluated_one() {
        assert_eq!(policy_of(Some(policy(1)), Some(policy(2))), Some(policy(1)));
        assert_eq!(policy_of(None, Some(policy(2))), Some(policy(2)));
        assert_eq!(policy_of(Some(policy(1)), None), Some(policy(1)));
        assert_eq!(policy_of(None, None), None);
    }

    #[test]
    fn a_custody_reads_its_own_policys_row() {
        let all = KeyCustodies::from_rows([
            (policy(1), Some("customer".to_string()), 0, 0),
            (policy(2), Some("split".to_string()), 0, 2),
            (policy(3), None, 1, 1),
        ]);
        let c = all.custody(None, Some(policy(1)));
        assert_eq!(c.mode, KeyCustodyMode::Customer);
        assert_eq!(c.policy_id, Some(policy(1)));
        assert_eq!(c.declared_mode.as_deref(), Some("customer"));
        let c = all.custody(Some(policy(2)), Some(policy(3)));
        assert_eq!((c.mode, c.whole_secrets, c.share_secrets), (KeyCustodyMode::Split, 0, 2));
        let c = all.custody(Some(policy(3)), None);
        assert_eq!((c.mode, c.whole_secrets, c.share_secrets), (KeyCustodyMode::Whole, 1, 1));
        let c = all.custody(Some(policy(9)), None);
        assert_eq!((c.mode, c.declared_mode, c.whole_secrets), (KeyCustodyMode::None, None, 0));
        let c = all.custody(None, None);
        assert_eq!((c.mode, c.policy_id), (KeyCustodyMode::None, None));
        assert!(c.derived_not_attested);
    }

    #[test]
    fn the_wire_form() {
        let all = KeyCustodies::from_rows([(policy(2), Some("split".to_string()), 0, 2)]);
        let json = serde_json::to_value(all.custody(Some(policy(2)), None)).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "mode": "split",
                "policy_id": policy(2),
                "declared_mode": "split",
                "whole_secrets": 0,
                "share_secrets": 2,
                "derived_not_attested": true,
            })
        );
        for m in KeyCustodyMode::ALL {
            assert_eq!(serde_json::to_value(m).unwrap(), serde_json::Value::String(m.as_str().to_string()));
        }
    }

    #[test]
    fn the_query_reads_the_newest_declaration_and_counts_by_is_share() {
        assert!(CUSTODY_SQL.contains("FROM policy_key_modes k WHERE k.policy_id = p.id"));
        assert!(CUSTODY_SQL.contains("ORDER BY k.declared_at DESC LIMIT 1"));
        assert!(CUSTODY_SQL.contains("FROM policy_key_mode_supersessions x WHERE x.policy_id = p.id"));
        assert!(CUSTODY_SQL.contains("s.policy_id = p.id AND NOT s.is_share"));
        assert!(CUSTODY_SQL.contains("s.policy_id = p.id AND s.is_share"));
        assert!(CUSTODY_SQL.contains("FROM unnest($1::uuid[])"));
    }

    /// Both tables the query reads are readable by `occam`: the schema's
    /// grants, read out of the schema file.
    #[test]
    fn the_query_reads_only_tables_occam_may_select() {
        let schema = include_str!("../../../database/occam_database.sql");
        for grant in [
            "GRANT SELECT, INSERT ON policy_key_modes TO occam;",
            "GRANT SELECT, INSERT ON policy_key_mode_supersessions TO occam;",
            "GRANT SELECT, INSERT, UPDATE, DELETE ON released_secrets TO occam;",
        ] {
            assert!(schema.contains(grant), "{grant}");
        }
    }
}

/// [`CUSTODY_SQL`] against PostgreSQL: two temporary tables, which shadow
/// the schema's in this session, so the test needs no tenant or policy (the
/// grants are held by `the_query_reads_only_tables_occam_may_select`).
/// Run with
/// `cargo test -p occam-api-gw --bins -- --ignored key_custody::pg_integration`.
#[cfg(test)]
mod pg_integration {
    use super::*;
    use sqlx::postgres::PgPoolOptions;

    #[tokio::test]
    #[ignore = "needs a PostgreSQL database: set OCCAM_TEST_DATABASE_URL"]
    async fn the_query_reads_each_policys_newest_declaration_and_counts() {
        let url = std::env::var("OCCAM_TEST_DATABASE_URL")
            .expect("OCCAM_TEST_DATABASE_URL: this test was asked for and has no database");
        let pool = PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connects");
        for ddl in [
            "CREATE TEMP TABLE policy_key_modes (policy_id uuid NOT NULL, key_mode text NOT NULL, \
             declared_at timestamptz NOT NULL)",
            "CREATE TEMP TABLE released_secrets (policy_id uuid NOT NULL, name text NOT NULL, \
             is_share boolean NOT NULL)",
            "CREATE TEMP TABLE policy_key_mode_supersessions (policy_id uuid NOT NULL, key_mode text NOT NULL, \
             superseded_at timestamptz NOT NULL)",
        ] {
            sqlx::query(ddl).execute(&pool).await.expect("a temporary table");
        }
        let (policy_a, policy_b, policy_c, policy_d, policy_e) = (
            Uuid::from_bytes([1; 16]),
            Uuid::from_bytes([2; 16]),
            Uuid::from_bytes([3; 16]),
            Uuid::from_bytes([4; 16]),
            Uuid::from_bytes([5; 16]),
        );
        for (p, m, at) in [
            (policy_a, "whole", "2026-10-30T00:00:00Z"),
            (policy_a, "customer", "2026-11-01T00:00:00Z"),
            (policy_b, "split", "2026-10-30T00:00:00Z"),
            (policy_e, "customer", "2026-10-30T00:00:00Z"),
        ] {
            sqlx::query("INSERT INTO policy_key_modes VALUES ($1, $2, $3::timestamptz)")
                .bind(p)
                .bind(m)
                .bind(at)
                .execute(&pool)
                .await
                .expect("a declaration");
        }
        // Lot 8 (Fable audit of 2026-11-01): policy e's `customer` superseded
        // by `whole`, then by `split`: the newest supersession is in force.
        for (m, at) in [("whole", "2026-10-31T00:00:00Z"), ("split", "2026-11-01T00:00:00Z")] {
            sqlx::query("INSERT INTO policy_key_mode_supersessions VALUES ($1, $2, $3::timestamptz)")
                .bind(policy_e)
                .bind(m)
                .bind(at)
                .execute(&pool)
                .await
                .expect("a supersession");
        }
        for (p, name, share) in [
            (policy_b, "k1", true),
            (policy_b, "k2", true),
            (policy_c, "k3", false),
            (policy_c, "k4", true),
            (policy_d, "k5", false),
        ] {
            sqlx::query("INSERT INTO released_secrets VALUES ($1, $2, $3)")
                .bind(p)
                .bind(name)
                .bind(share)
                .execute(&pool)
                .await
                .expect("a secret");
        }
        let all = KeyCustodies::read(&pool, &[policy_a, policy_b, policy_c, policy_a, policy_e])
            .await
            .expect("the query runs");
        let got = |p| {
            let k = all.custody(Some(p), None);
            (k.mode, k.declared_mode, k.whole_secrets, k.share_secrets)
        };
        assert_eq!(got(policy_a), (KeyCustodyMode::Customer, Some("customer".to_string()), 0, 0), "the newest declaration");
        assert_eq!(got(policy_b), (KeyCustodyMode::Split, Some("split".to_string()), 0, 2));
        assert_eq!(got(policy_c), (KeyCustodyMode::Whole, None, 1, 1));
        assert_eq!(got(policy_d), (KeyCustodyMode::None, None, 0, 0), "policy d was not listed");
        assert_eq!(got(policy_e), (KeyCustodyMode::None, Some("split".to_string()), 0, 0), "the newest supersession");
    }
}
