//! The `role` the enclave and attestation listings show (ENC-ROLE,
//! 2026-10-21): derived, not attested.
//!
//! The rule is `occam_shared::enclave_role::role`, the one implementation;
//! this module only gathers what it asks, for the tenants a page lists, in
//! one query per page: the k8s join secrets (`<image id>-k8s-join`) they
//! store, and the image kinds declared on their image policies
//! (`policy_image_kinds`, `rest::image_kind`, ROLE-KIND, 2026-11-02: a pool
//! in the customer key mode stores no join secret). It answers the facts per
//! enclave from them. A role is a label for a person reading a table: no
//! decision reads it, and it is in no signed result.

use std::collections::HashSet;

use uuid::Uuid;

use occam_shared::enclave_role::{self, image_of_policy, EnclaveRole, ImageFacts, ImageKind};
use occam_shared::k8s_pod_secret::{image_id_of_join, JOIN_SUFFIX};

/// The source a row of [`ROLE_FACTS_SQL`] names for a stored join secret;
/// any other source is a declared kind (`policy_image_kinds.kind`).
pub const JOIN_SOURCE: &str = "join";

/// The facts of the tenants in `$1`, as `(tenant, name, source)` rows: their
/// stored join secrets (`name LIKE '%' || $2::text` with the suffix bound, it
/// holds no wildcard; source [`JOIN_SOURCE`]), then the names of their
/// policies with a declared image kind (source the kind). The declaration's
/// tenant is its policy's, compared too.
pub const ROLE_FACTS_SQL: &str = "SELECT tenant_id, name, 'join'::text AS source FROM released_secrets \
     WHERE tenant_id = ANY($1) AND name LIKE '%' || $2::text \
     UNION ALL \
     SELECT p.tenant_id, p.name, k.kind FROM policy_image_kinds k \
     JOIN policies p ON p.id = k.policy_id AND p.tenant_id = k.tenant_id \
     WHERE k.tenant_id = ANY($1)";

/// The images whose join secret each tenant stores, and the kinds each
/// tenant declared on its image policies.
#[derive(Debug, Default)]
pub struct K8sJoins {
    joins: HashSet<(Uuid, String)>,
    declared: HashSet<(Uuid, String, ImageKind)>,
}

impl K8sJoins {
    /// From stored `(tenant, name)` join-secret rows: a name that is not
    /// exactly `<12 hex>-k8s-join` names no image and is left out.
    pub fn from_rows(rows: impl IntoIterator<Item = (Uuid, String)>) -> Self {
        Self::from_fact_rows(rows.into_iter().map(|(t, n)| (t, n, JOIN_SOURCE.to_owned())))
    }

    /// From [`ROLE_FACTS_SQL`]'s `(tenant, name, source)` rows: a join
    /// secret's name not exactly `<12 hex>-k8s-join`, a policy's name not
    /// exactly `image-<12 hex>` and a kind this build does not know name
    /// nothing and are left out.
    pub fn from_fact_rows(rows: impl IntoIterator<Item = (Uuid, String, String)>) -> Self {
        let mut facts = Self::default();
        for (tenant, name, source) in rows {
            if source == JOIN_SOURCE {
                if let Some(image) = image_id_of_join(&name) {
                    facts.joins.insert((tenant, image.to_owned()));
                }
            } else if let (Some(image), Some(kind)) = (image_of_policy(&name), ImageKind::parse(&source)) {
                facts.declared.insert((tenant, image.to_owned(), kind));
            }
        }
        facts
    }

    /// What `tenant` holds of `image`.
    fn facts(&self, tenant: Uuid, image: &str) -> ImageFacts {
        let key = (tenant, image.to_owned());
        let declared_kind = ImageKind::ALL.into_iter().find(|k| self.declared.contains(&(tenant, image.to_owned(), *k)));
        ImageFacts { k8s_join_stored: self.joins.contains(&key), declared_kind }
    }

    /// The role of an enclave of `tenant` whose node id is `node_id`;
    /// `unknown` when there is no enclave (a record whose enclave was
    /// deleted).
    pub fn role(&self, tenant: Uuid, node_id: Option<&str>) -> EnclaveRole {
        node_id.map_or(EnclaveRole::Unknown, |id| enclave_role::role(id, |image| self.facts(tenant, image)))
    }

    /// The join secrets and declared kinds of `tenants`, read in one query.
    /// Nothing is read when no tenant is listed.
    ///
    /// # Errors
    ///
    /// The query's: the caller answers it as a failed read
    /// (`rest::read_unavailable`), never as every enclave unknown.
    pub async fn read(db: &sqlx::PgPool, tenants: &[Uuid]) -> Result<Self, sqlx::Error> {
        if tenants.is_empty() {
            return Ok(Self::default());
        }
        let mut distinct: Vec<Uuid> = tenants.to_vec();
        distinct.sort_unstable();
        distinct.dedup();
        let rows: Vec<(Uuid, String, String)> = sqlx::query_as(ROLE_FACTS_SQL)
            .bind(&distinct)
            .bind(JOIN_SUFFIX)
            .fetch_all(db)
            .await?;
        Ok(Self::from_fact_rows(rows))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NODE: &str = "N_occam-image-0123456789ab-89abcdef_7ae8d0156fe927a1f7fe4cab0c0f88ac";

    fn tenant(n: u8) -> Uuid {
        Uuid::from_bytes([n; 16])
    }

    #[test]
    fn a_k8s_node_is_its_own_tenants_join_secret_only() {
        let joins = K8sJoins::from_rows([(tenant(1), "0123456789ab-k8s-join".to_string())]);
        assert_eq!(joins.role(tenant(1), Some(NODE)), EnclaveRole::K8sNode);
        assert_eq!(joins.role(tenant(2), Some(NODE)), EnclaveRole::CvmImage);
    }

    #[test]
    fn a_name_that_is_not_a_join_secret_names_no_image() {
        for name in [
            "0123456789ab-k8s-net",
            "0123456789ab-k8s-joinx",
            "x0123456789ab-k8s-join",
            "0123456789AB-k8s-join",
            "0123456789ab-root",
        ] {
            let joins = K8sJoins::from_rows([(tenant(1), name.to_string())]);
            assert_eq!(joins.role(tenant(1), Some(NODE)), EnclaveRole::CvmImage, "{name}");
        }
    }

    /// ROLE-KIND: a declared `image-<id>` policy makes a k8s node of its
    /// own tenant's image only; a policy name that is not an image's, or a
    /// kind this build does not know, names nothing.
    #[test]
    fn a_declared_image_policy_is_its_own_tenants_only() {
        let facts = K8sJoins::from_fact_rows([(tenant(1), "image-0123456789ab".to_string(), "k8s_node".to_string())]);
        assert_eq!(facts.role(tenant(1), Some(NODE)), EnclaveRole::K8sNode);
        assert_eq!(facts.role(tenant(2), Some(NODE)), EnclaveRole::CvmImage);
        for (name, kind) in [
            ("image-fedcba987654", "k8s_node"),
            ("image-0123456789AB", "k8s_node"),
            ("0123456789ab", "k8s_node"),
            ("prod", "k8s_node"),
            ("image-0123456789ab", "cvm"),
            ("image-0123456789ab", "K8s_node"),
        ] {
            let facts = K8sJoins::from_fact_rows([(tenant(1), name.to_string(), kind.to_string())]);
            assert_eq!(facts.role(tenant(1), Some(NODE)), EnclaveRole::CvmImage, "{name} {kind}");
        }
        // A join row is read as a join secret, never as a declaration.
        let facts = K8sJoins::from_fact_rows([(tenant(1), "image-0123456789ab".to_string(), JOIN_SOURCE.to_string())]);
        assert_eq!(facts.role(tenant(1), Some(NODE)), EnclaveRole::CvmImage);
    }

    #[test]
    fn no_enclave_is_unknown() {
        let joins = K8sJoins::from_rows([(tenant(1), "0123456789ab-k8s-join".to_string())]);
        assert_eq!(joins.role(tenant(1), None), EnclaveRole::Unknown);
    }

    #[test]
    fn the_query_reads_released_secrets_by_tenant_and_suffix() {
        assert!(ROLE_FACTS_SQL.contains("FROM released_secrets"));
        assert!(ROLE_FACTS_SQL.contains("WHERE tenant_id = ANY($1) AND name LIKE '%' || $2::text"));
        assert!(!JOIN_SUFFIX.contains(['%', '_']), "the bound suffix holds no LIKE wildcard");
        assert!(ROLE_FACTS_SQL.contains("'join'::text AS source"));
        assert_eq!(JOIN_SOURCE, "join");
    }

    /// ROLE-KIND: the declarations are read by the tenant of their policy,
    /// with no more than the schema grants (`SELECT` on both tables).
    #[test]
    fn the_query_reads_the_declared_kinds_by_tenant_under_the_grant() {
        assert!(ROLE_FACTS_SQL.contains("FROM policy_image_kinds k"));
        assert!(ROLE_FACTS_SQL.contains("JOIN policies p ON p.id = k.policy_id AND p.tenant_id = k.tenant_id"));
        assert!(ROLE_FACTS_SQL.contains("WHERE k.tenant_id = ANY($1)"));
        let schema = include_str!("../../../database/occam_database.sql");
        assert!(schema.contains("GRANT SELECT, INSERT ON policy_image_kinds TO occam;"));
    }
}

/// [`K8S_JOINS_SQL`] against PostgreSQL: a temporary `released_secrets`,
/// which shadows the schema's in this session, so the test needs no tenant
/// or policy. Run with
/// `cargo test -p occam-api-gw --bins -- --ignored enclave_roles::pg_integration`.
#[cfg(test)]
mod pg_integration {
    use super::*;
    use sqlx::postgres::PgPoolOptions;

    #[tokio::test]
    #[ignore = "needs a PostgreSQL database: set OCCAM_TEST_DATABASE_URL"]
    async fn the_query_reads_each_listed_tenants_join_secrets_only() {
        let url = std::env::var("OCCAM_TEST_DATABASE_URL")
            .expect("OCCAM_TEST_DATABASE_URL: this test was asked for and has no database");
        let pool = PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connects");
        sqlx::query("CREATE TEMP TABLE released_secrets (tenant_id uuid NOT NULL, name text NOT NULL)")
            .execute(&pool)
            .await
            .expect("the temporary table");
        sqlx::query("CREATE TEMP TABLE policies (id uuid NOT NULL, tenant_id uuid NOT NULL, name text NOT NULL)")
            .execute(&pool)
            .await
            .expect("the temporary policies");
        sqlx::query("CREATE TEMP TABLE policy_image_kinds (policy_id uuid NOT NULL, tenant_id uuid NOT NULL, kind text NOT NULL)")
            .execute(&pool)
            .await
            .expect("the temporary declarations");
        let (a, b, c) = (Uuid::from_bytes([1; 16]), Uuid::from_bytes([2; 16]), Uuid::from_bytes([3; 16]));
        for (tenant, name) in [
            (a, "0123456789ab-k8s-join"),
            (a, "0123456789ab-k8s-net"),
            (b, "fedcba987654-k8s-join"),
            (c, "0123456789ab-k8s-join"),
            (a, "0123456789ab-k8s-join-old"),
        ] {
            sqlx::query("INSERT INTO released_secrets (tenant_id, name) VALUES ($1, $2)")
                .bind(tenant)
                .bind(name)
                .execute(&pool)
                .await
                .expect("a row");
        }
        let joins = K8sJoins::read(&pool, &[a, b, a]).await.expect("the query runs");
        let mut got: Vec<(Uuid, String)> = joins.joins.into_iter().collect();
        got.sort();
        assert_eq!(
            got,
            vec![(a, "0123456789ab".to_string()), (b, "fedcba987654".to_string())],
            "tenant c is not listed, and only names ending -k8s-join count"
        );
    }

    /// ROLE-KIND: pg: the declared kinds of the listed tenants only, a
    /// declaration whose tenant is not its policy's left out, read in the
    /// same query as the join secrets.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL database: set OCCAM_TEST_DATABASE_URL"]
    async fn the_query_reads_each_listed_tenants_declared_kinds_only() {
        let url = std::env::var("OCCAM_TEST_DATABASE_URL")
            .expect("OCCAM_TEST_DATABASE_URL: this test was asked for and has no database");
        let pool = PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connects");
        for ddl in [
            "CREATE TEMP TABLE released_secrets (tenant_id uuid NOT NULL, name text NOT NULL)",
            "CREATE TEMP TABLE policies (id uuid NOT NULL, tenant_id uuid NOT NULL, name text NOT NULL)",
            "CREATE TEMP TABLE policy_image_kinds (policy_id uuid NOT NULL, tenant_id uuid NOT NULL, kind text NOT NULL)",
        ] {
            sqlx::query(ddl).execute(&pool).await.expect("a temporary table");
        }
        let (a, b, c) = (Uuid::from_bytes([1; 16]), Uuid::from_bytes([2; 16]), Uuid::from_bytes([3; 16]));
        // (policy, its tenant, its name, the declaration's tenant)
        for (n, tenant, name, declared_by) in [
            (1_u8, a, "image-0123456789ab", a),
            (2, b, "image-fedcba987654", b),
            (3, c, "image-0123456789ab", c),
            (4, a, "image-aaaaaaaaaaaa", b),
            (5, a, "image-bbbbbbbbbbbb", a),
        ] {
            let id = Uuid::from_bytes([n; 16]);
            sqlx::query("INSERT INTO policies (id, tenant_id, name) VALUES ($1, $2, $3)")
                .bind(id)
                .bind(tenant)
                .bind(name)
                .execute(&pool)
                .await
                .expect("a policy");
            if n != 5 {
                sqlx::query("INSERT INTO policy_image_kinds (policy_id, tenant_id, kind) VALUES ($1, $2, 'k8s_node')")
                    .bind(id)
                    .bind(declared_by)
                    .execute(&pool)
                    .await
                    .expect("a declaration");
            }
        }
        let facts = K8sJoins::read(&pool, &[a, b]).await.expect("the query runs");
        let mut got: Vec<(Uuid, String)> = facts.declared.into_iter().map(|(t, i, _)| (t, i)).collect();
        got.sort();
        assert_eq!(
            got,
            vec![(a, "0123456789ab".to_string()), (b, "fedcba987654".to_string())],
            "tenant c is not listed, a declaration under another tenant than its policy's and an undeclared policy count for nothing"
        );
        assert!(facts.joins.is_empty());
    }
}
