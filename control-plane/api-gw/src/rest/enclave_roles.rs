//! The `role` the enclave and attestation listings show (ENC-ROLE,
//! 2026-10-21): derived, not attested.
//!
//! The rule is `occam_shared::enclave_role::role`, the one implementation;
//! this module only gathers what it asks, for the tenants a page lists, in
//! one query per page: the k8s join secrets (`<image id>-k8s-join`) they
//! store, and the image kinds declared on their image policies
//! (`policy_image_kinds`, `rest::image_kind`, ROLE-KIND, 2026-11-02: a pool
//! in the customer key mode stores no join secret), and the measurements of
//! their whitelists `/compute?vmm=cloud-hypervisor` computed (CH-ROLE,
//! 2026-12-01: the same `occam-image` hostname boots under QEMU or Cloud
//! Hypervisor, and only the measurement tells). It answers the facts per
//! enclave from them and the measurement of the enclave's newest passing
//! result. A role is a label for a person reading a table: no decision reads
//! it, and it is in no signed result.

use std::collections::{HashMap, HashSet};

use uuid::Uuid;

use occam_shared::enclave_role::{
    self, image_of_policy, EnclaveRole, ImageFacts, ImageKind, CLOUD_HYPERVISOR_SOURCE_REF_PREFIX,
};
use occam_shared::k8s_pod_secret::{image_id_of_join, JOIN_SUFFIX};

/// The source a row of [`ROLE_FACTS_SQL`] names for a stored join secret;
/// any other source is a declared kind (`policy_image_kinds.kind`).
pub const JOIN_SOURCE: &str = "join";

/// The source a row of [`ROLE_FACTS_SQL`] names for a whitelist value
/// computed for a Cloud Hypervisor launch (CH-ROLE). No image kind is spelt
/// so (`policy_image_kinds`' CHECK), and it is read before any kind.
pub const CLOUD_HYPERVISOR_SOURCE: &str = "cloud_hypervisor";

/// The facts of the tenants in `$1`, as `(tenant, name, source)` rows: their
/// stored join secrets (`name LIKE '%' || $2::text` with the suffix bound, it
/// holds no wildcard; source [`JOIN_SOURCE`]), then the names of their
/// policies with a declared image kind (source the kind). The declaration's
/// tenant is its policy's, compared too. Then (CH-ROLE) the values of their
/// whitelists `/compute?vmm=cloud-hypervisor` computed, in lowercase hex:
/// `source = 'build'` and `source_ref` opening with `$3`, bound to
/// `CLOUD_HYPERVISOR_SOURCE_REF_PREFIX` (`starts_with`, no wildcard to
/// escape; source [`CLOUD_HYPERVISOR_SOURCE`]).
pub const ROLE_FACTS_SQL: &str = "SELECT tenant_id, name, 'join'::text AS source FROM released_secrets \
     WHERE tenant_id = ANY($1) AND name LIKE '%' || $2::text \
     UNION ALL \
     SELECT p.tenant_id, p.name, k.kind FROM policy_image_kinds k \
     JOIN policies p ON p.id = k.policy_id AND p.tenant_id = k.tenant_id \
     WHERE k.tenant_id = ANY($1) \
     UNION ALL \
     SELECT w.tenant_id, encode(w.mrenclave, 'hex'), 'cloud_hypervisor'::text FROM mrenclave_whitelist w \
     WHERE w.tenant_id = ANY($1) AND w.source = 'build' AND starts_with(w.source_ref, $3::text)";

/// The newest passing result of each enclave in `$1`, as `(id, jwt)` rows:
/// the attestation listings' enclaves, whose role reads the measurement it
/// names (CH-ROLE). The enclave listing reads the same result through its
/// own `NEWEST_PASS_JOIN`.
pub const ENCLAVE_PASSES_SQL: &str = "SELECT e.id, lp.jwt FROM enclaves e \
     LEFT JOIN LATERAL (\
     SELECT r.jwt FROM attestation_records r \
      WHERE r.enclave_id = e.id AND r.result = 'pass' AND r.jwt IS NOT NULL \
      ORDER BY r.attested_at DESC LIMIT 1) lp ON TRUE \
     WHERE e.id = ANY($1)";

/// The images whose join secret each tenant stores, the kinds each tenant
/// declared on its image policies, and the measurements of each tenant's
/// whitelist computed for a Cloud Hypervisor launch.
#[derive(Debug, Default)]
pub struct K8sJoins {
    joins: HashSet<(Uuid, String)>,
    declared: HashSet<(Uuid, String, ImageKind)>,
    cloud_hypervisor: HashSet<(Uuid, String)>,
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
    /// nothing and are left out; a Cloud Hypervisor row's name is its
    /// measurement, kept lowercase.
    pub fn from_fact_rows(rows: impl IntoIterator<Item = (Uuid, String, String)>) -> Self {
        let mut facts = Self::default();
        for (tenant, name, source) in rows {
            if source == CLOUD_HYPERVISOR_SOURCE {
                facts.cloud_hypervisor.insert((tenant, name.to_ascii_lowercase()));
            } else if source == JOIN_SOURCE {
                if let Some(image) = image_id_of_join(&name) {
                    facts.joins.insert((tenant, image.to_owned()));
                }
            } else if let (Some(image), Some(kind)) = (image_of_policy(&name), ImageKind::parse(&source)) {
                facts.declared.insert((tenant, image.to_owned(), kind));
            }
        }
        facts
    }

    /// What `tenant` holds of `image`, and whether `measurement` (the
    /// enclave's newest passing result's, lowercase hex) is one of its
    /// Cloud Hypervisor values.
    fn facts(&self, tenant: Uuid, image: &str, measurement: Option<&str>) -> ImageFacts {
        let key = (tenant, image.to_owned());
        let declared_kind = ImageKind::ALL.into_iter().find(|k| self.declared.contains(&(tenant, image.to_owned(), *k)));
        let cloud_hypervisor_launch =
            measurement.is_some_and(|m| self.cloud_hypervisor.contains(&(tenant, m.to_ascii_lowercase())));
        ImageFacts { k8s_join_stored: self.joins.contains(&key), declared_kind, cloud_hypervisor_launch }
    }

    /// The role of an enclave of `tenant` whose node id is `node_id` and
    /// whose newest passing result names `measurement` (`None` when it never
    /// passed); `unknown` when there is no enclave (a record whose enclave
    /// was deleted).
    pub fn role(&self, tenant: Uuid, node_id: Option<&str>, measurement: Option<&str>) -> EnclaveRole {
        node_id.map_or(EnclaveRole::Unknown, |id| {
            enclave_role::role(id, |image| self.facts(tenant, image, measurement))
        })
    }

    /// The join secrets, declared kinds and Cloud Hypervisor measurements of
    /// `tenants`, read in one query. Nothing is read when no tenant is listed.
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
            .bind(CLOUD_HYPERVISOR_SOURCE_REF_PREFIX)
            .fetch_all(db)
            .await?;
        Ok(Self::from_fact_rows(rows))
    }
}

/// The measurement each listed enclave's newest passing result names
/// (`mrenclaves::result_measurement`), for the attestation listings, whose
/// role is their enclave's (CH-ROLE). An enclave that never passed has none.
#[derive(Debug, Default)]
pub struct EnclaveMeasurements(HashMap<Uuid, String>);

impl EnclaveMeasurements {
    /// From [`ENCLAVE_PASSES_SQL`]'s `(enclave, jwt)` rows.
    pub fn from_rows(rows: impl IntoIterator<Item = (Uuid, Option<String>)>) -> Self {
        Self(
            rows.into_iter()
                .filter_map(|(id, jwt)| Some((id, super::mrenclaves::result_measurement(jwt.as_deref()?)?)))
                .collect(),
        )
    }

    /// The measurement of `enclave`'s newest passing result, if any.
    pub fn of(&self, enclave: Uuid) -> Option<&str> {
        self.0.get(&enclave).map(String::as_str)
    }

    /// The newest passing results of `enclaves`, read in one query. Nothing
    /// is read when no enclave is listed.
    ///
    /// # Errors
    ///
    /// The query's: the caller answers it as a failed read.
    pub async fn read(db: &sqlx::PgPool, enclaves: &[Uuid]) -> Result<Self, sqlx::Error> {
        if enclaves.is_empty() {
            return Ok(Self::default());
        }
        let mut distinct: Vec<Uuid> = enclaves.to_vec();
        distinct.sort_unstable();
        distinct.dedup();
        let rows: Vec<(Uuid, Option<String>)> =
            sqlx::query_as(ENCLAVE_PASSES_SQL).bind(&distinct).fetch_all(db).await?;
        Ok(Self::from_rows(rows))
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
        assert_eq!(joins.role(tenant(1), Some(NODE), None), EnclaveRole::K8sNode);
        assert_eq!(joins.role(tenant(2), Some(NODE), None), EnclaveRole::CvmImage);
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
            assert_eq!(joins.role(tenant(1), Some(NODE), None), EnclaveRole::CvmImage, "{name}");
        }
    }

    /// ROLE-KIND: a declared `image-<id>` policy makes a k8s node of its
    /// own tenant's image only; a policy name that is not an image's, or a
    /// kind this build does not know, names nothing.
    #[test]
    fn a_declared_image_policy_is_its_own_tenants_only() {
        let facts = K8sJoins::from_fact_rows([(tenant(1), "image-0123456789ab".to_string(), "k8s_node".to_string())]);
        assert_eq!(facts.role(tenant(1), Some(NODE), None), EnclaveRole::K8sNode);
        assert_eq!(facts.role(tenant(2), Some(NODE), None), EnclaveRole::CvmImage);
        for (name, kind) in [
            ("image-fedcba987654", "k8s_node"),
            ("image-0123456789AB", "k8s_node"),
            ("0123456789ab", "k8s_node"),
            ("prod", "k8s_node"),
            ("image-0123456789ab", "cvm"),
            ("image-0123456789ab", "K8s_node"),
        ] {
            let facts = K8sJoins::from_fact_rows([(tenant(1), name.to_string(), kind.to_string())]);
            assert_eq!(facts.role(tenant(1), Some(NODE), None), EnclaveRole::CvmImage, "{name} {kind}");
        }
        // A join row is read as a join secret, never as a declaration.
        let facts = K8sJoins::from_fact_rows([(tenant(1), "image-0123456789ab".to_string(), JOIN_SOURCE.to_string())]);
        assert_eq!(facts.role(tenant(1), Some(NODE), None), EnclaveRole::CvmImage);
    }

    #[test]
    fn no_enclave_is_unknown() {
        let joins = K8sJoins::from_rows([(tenant(1), "0123456789ab-k8s-join".to_string())]);
        assert_eq!(joins.role(tenant(1), None, None), EnclaveRole::Unknown);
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
        let schema = occam_shared::schema_fixture::SCHEMA;
        assert!(occam_shared::schema_fixture::granted(schema, "occam_api_gw", "policy_image_kinds").contains("SELECT"));
    }

    const CH: &str = "N_occam-image-0123456789ab-89abcdef_7ae8d0156fe927a1f7fe4cab0c0f88ac";

    /// CH-ROLE (2026-12-01): an `occam-image` enclave whose newest passing
    /// measurement is one of its own tenant's Cloud Hypervisor values is
    /// `cvm_ch_image`; another measurement, another tenant's value, no pass
    /// at all, a Kubernetes node: not.
    #[test]
    fn ch_role_a_cloud_hypervisor_measurement_makes_a_cvm_ch_image() {
        let m = "b3".repeat(48);
        let facts = K8sJoins::from_fact_rows([(tenant(1), m.to_uppercase(), CLOUD_HYPERVISOR_SOURCE.to_string())]);
        assert_eq!(facts.role(tenant(1), Some(CH), Some(&m)), EnclaveRole::CvmChImage);
        assert_eq!(facts.role(tenant(1), Some(CH), Some(&m.to_uppercase())), EnclaveRole::CvmChImage);
        assert_eq!(facts.role(tenant(1), Some(CH), Some(&"a1".repeat(48))), EnclaveRole::CvmImage);
        assert_eq!(facts.role(tenant(2), Some(CH), Some(&m)), EnclaveRole::CvmImage, "its own tenant's only");
        assert_eq!(facts.role(tenant(1), Some(CH), None), EnclaveRole::CvmImage, "never passed");
        assert_eq!(facts.role(tenant(1), None, Some(&m)), EnclaveRole::Unknown);
        let k8s = K8sJoins::from_fact_rows([
            (tenant(1), m.clone(), CLOUD_HYPERVISOR_SOURCE.to_string()),
            (tenant(1), "0123456789ab-k8s-join".to_string(), JOIN_SOURCE.to_string()),
        ]);
        assert_eq!(k8s.role(tenant(1), Some(CH), Some(&m)), EnclaveRole::K8sNode);
        // A Cloud Hypervisor row is never read as a declaration or a join.
        let image = K8sJoins::from_fact_rows([(tenant(1), "image-0123456789ab".to_string(), CLOUD_HYPERVISOR_SOURCE.to_string())]);
        assert_eq!(image.role(tenant(1), Some(CH), None), EnclaveRole::CvmImage);
    }

    /// CH-ROLE: the query reads `source = build` rows opening with the bound
    /// prefix, by tenant, under api-gw's grant; the passes are read by
    /// enclave, the newest passing one only.
    #[test]
    fn ch_role_the_query_reads_the_cloud_hypervisor_rows_by_tenant() {
        assert!(ROLE_FACTS_SQL.contains("FROM mrenclave_whitelist w"));
        assert!(ROLE_FACTS_SQL.contains("WHERE w.tenant_id = ANY($1) AND w.source = 'build' AND starts_with(w.source_ref, $3::text)"));
        assert!(ROLE_FACTS_SQL.contains(&format!("'{CLOUD_HYPERVISOR_SOURCE}'::text")));
        assert!(ImageKind::parse(CLOUD_HYPERVISOR_SOURCE).is_none());
        assert!(ENCLAVE_PASSES_SQL.contains("WHERE r.enclave_id = e.id AND r.result = 'pass' AND r.jwt IS NOT NULL"));
        assert!(ENCLAVE_PASSES_SQL.contains("ORDER BY r.attested_at DESC LIMIT 1"));
        let schema = occam_shared::schema_fixture::SCHEMA;
        assert!(occam_shared::schema_fixture::granted(schema, "occam_api_gw", "mrenclave_whitelist").contains("SELECT"));
    }

    /// CH-ROLE: an enclave's measurement is its newest passing result's
    /// `cpu_claims.measurement`; no result, or one naming none, is none.
    #[test]
    fn ch_role_an_enclaves_measurement_is_its_passing_results() {
        let id = Uuid::from_bytes([7; 16]);
        let payload = serde_json::json!({ "cpu_claims": { "measurement": "AB".repeat(48) } }).to_string();
        let jwt = format!("h.{}.s", occam_shared::crypto::base64url_encode(payload.as_bytes()));
        let m = EnclaveMeasurements::from_rows([(id, Some(jwt)), (Uuid::from_bytes([8; 16]), None)]);
        assert_eq!(m.of(id), Some("ab".repeat(48).as_str()));
        assert_eq!(m.of(Uuid::from_bytes([8; 16])), None);
        assert_eq!(m.of(Uuid::from_bytes([9; 16])), None);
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
        sqlx::query("CREATE TEMP TABLE mrenclave_whitelist (tenant_id uuid NOT NULL, mrenclave bytea NOT NULL, source text, source_ref text)")
            .execute(&pool)
            .await
            .expect("the temporary whitelist");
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
            "CREATE TEMP TABLE mrenclave_whitelist (tenant_id uuid NOT NULL, mrenclave bytea NOT NULL, source text, source_ref text)",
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

    /// CH-ROLE: pg: the Cloud Hypervisor values of the listed tenants only,
    /// `source = build` and the sentence `/compute?vmm=cloud-hypervisor`
    /// writes, in lowercase hex; a QEMU row, an observed row, a NULL
    /// `source_ref` and an unlisted tenant's row count for nothing.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL database: set OCCAM_TEST_DATABASE_URL"]
    async fn ch_role_the_query_reads_each_listed_tenants_cloud_hypervisor_values_only() {
        const NODE: &str = "N_occam-image-0123456789ab-89abcdef_7ae8d0156fe927a1f7fe4cab0c0f88ac";
        let url = std::env::var("OCCAM_TEST_DATABASE_URL")
            .expect("OCCAM_TEST_DATABASE_URL: this test was asked for and has no database");
        let pool = PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connects");
        for ddl in [
            "CREATE TEMP TABLE released_secrets (tenant_id uuid NOT NULL, name text NOT NULL)",
            "CREATE TEMP TABLE policies (id uuid NOT NULL, tenant_id uuid NOT NULL, name text NOT NULL)",
            "CREATE TEMP TABLE policy_image_kinds (policy_id uuid NOT NULL, tenant_id uuid NOT NULL, kind text NOT NULL)",
            "CREATE TEMP TABLE mrenclave_whitelist (tenant_id uuid NOT NULL, mrenclave bytea NOT NULL, source text, source_ref text)",
        ] {
            sqlx::query(ddl).execute(&pool).await.expect("a temporary table");
        }
        let (a, b, c) = (Uuid::from_bytes([1; 16]), Uuid::from_bytes([2; 16]), Uuid::from_bytes([3; 16]));
        let ch = format!("{CLOUD_HYPERVISOR_SOURCE_REF_PREFIX}v55.0 SEV-SNP launch of an IGVM file");
        let qemu = "computed by api-gw: firmware 4194304 bytes, 2 x EPYC-v4".to_owned();
        for (tenant, byte, source, source_ref) in [
            (a, 0xb3_u8, Some("build"), Some(ch.clone())),
            (a, 0x11, Some("build"), Some(qemu)),
            (a, 0x22, Some("observed"), Some(ch.clone())),
            (a, 0x33, Some("build"), None),
            (b, 0xc4, Some("build"), Some(ch.clone())),
            (c, 0xd5, Some("build"), Some(ch.clone())),
        ] {
            sqlx::query("INSERT INTO mrenclave_whitelist (tenant_id, mrenclave, source, source_ref) VALUES ($1, $2, $3, $4)")
                .bind(tenant)
                .bind(vec![byte; 48])
                .bind(source)
                .bind(source_ref)
                .execute(&pool)
                .await
                .expect("a row");
        }
        let facts = K8sJoins::read(&pool, &[a, b]).await.expect("the query runs");
        let mut got: Vec<(Uuid, String)> = facts.cloud_hypervisor.iter().cloned().collect();
        got.sort();
        assert_eq!(got, vec![(a, "b3".repeat(48)), (b, "c4".repeat(48))]);
        assert!(facts.joins.is_empty() && facts.declared.is_empty());
        assert_eq!(facts.role(a, Some(NODE), Some(&"b3".repeat(48))), EnclaveRole::CvmChImage);
        assert_eq!(facts.role(a, Some(NODE), Some(&"11".repeat(48))), EnclaveRole::CvmImage);
    }

    /// CH-ROLE: pg: each listed enclave's NEWEST passing result, a failed or
    /// older one never; an enclave that never passed has none.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL database: set OCCAM_TEST_DATABASE_URL"]
    async fn ch_role_the_passes_are_each_enclaves_newest() {
        let url = std::env::var("OCCAM_TEST_DATABASE_URL")
            .expect("OCCAM_TEST_DATABASE_URL: this test was asked for and has no database");
        let pool = PgPoolOptions::new().max_connections(1).connect(&url).await.expect("connects");
        for ddl in [
            "CREATE TEMP TABLE enclaves (id uuid NOT NULL)",
            "CREATE TEMP TABLE attestation_records (enclave_id uuid NOT NULL, result text NOT NULL, jwt text, attested_at timestamptz NOT NULL)",
        ] {
            sqlx::query(ddl).execute(&pool).await.expect("a temporary table");
        }
        let jwt = |m: &str| {
            let payload = serde_json::json!({ "cpu_claims": { "measurement": m } }).to_string();
            format!("h.{}.s", occam_shared::crypto::base64url_encode(payload.as_bytes()))
        };
        let (x, y, z) = (Uuid::from_bytes([1; 16]), Uuid::from_bytes([2; 16]), Uuid::from_bytes([3; 16]));
        for id in [x, y, z] {
            sqlx::query("INSERT INTO enclaves (id) VALUES ($1)").bind(id).execute(&pool).await.expect("an enclave");
        }
        for (id, result, m, minutes_ago) in [
            (x, "pass", "aa", 30_i32),
            (x, "pass", "bb", 10),
            (x, "fail", "cc", 1),
            (y, "fail", "dd", 1),
            (z, "pass", "ee", 1),
        ] {
            sqlx::query(
                "INSERT INTO attestation_records (enclave_id, result, jwt, attested_at) \
                 VALUES ($1, $2, $3, now() - make_interval(mins => $4))",
            )
            .bind(id)
            .bind(result)
            .bind(jwt(&m.repeat(48)))
            .bind(minutes_ago)
            .execute(&pool)
            .await
            .expect("a record");
        }
        let got = EnclaveMeasurements::read(&pool, &[x, y, x]).await.expect("the query runs");
        assert_eq!(got.of(x), Some("bb".repeat(48).as_str()));
        assert_eq!(got.of(y), None);
        assert_eq!(got.of(z), None, "not listed");
    }
}
