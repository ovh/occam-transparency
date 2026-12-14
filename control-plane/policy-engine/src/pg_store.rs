//! PostgreSQL-backed policy store.
//!
//! Replaces the in-memory `RwLock<Vec<StoredPolicy>>` with real database
//! persistence using sqlx.

use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use occam_shared::audit_client::{AuditClient, AuditEntry};
use occam_shared::column_binding;
use occam_shared::kms_client::KmsClient;
use occam_shared::types::{ActorType, AuditAction};
use occam_shared::{GpuPolicySpec, Measurement, PolicyError, PolicyResult, TcbPolicy, TeeType};

use crate::gpu_policy;
use crate::policy::{PolicyDetail, PolicySummary, VerificationResult};
// The writers' types: test-only since S-DBROLES (no route writes a policy).
#[cfg(test)]
use crate::policy::{CreatePolicyRequest, StoredPolicy, UpdatePolicyRequest};

/// One row of the policy-summary projection.
///
/// Named because the tuple is wide enough that clippy calls it a "very
/// complex type", and it reads better at the call site than seven anonymous
/// positions.
type PolicySummaryRow = (
    Uuid,
    String,
    Vec<String>,
    String,
    bool,
    DateTime<Utc>,
    DateTime<Utc>,
);

/// PostgreSQL-backed policy store.
pub struct PgPolicyStore {
    pool: PgPool,
    kms: Arc<dyn KmsClient>,
}

impl PgPolicyStore {
    /// Create a new PG policy store.
    pub fn new(pool: PgPool, kms: Arc<dyn KmsClient>) -> Self {
        Self { pool, kms }
    }

    /// The pool, for `occam_shared::policy_set_store`, which reads the same
    /// rows as the tenant signed them.
    pub const fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// The KMS, for the same reason.
    pub fn kms(&self) -> &dyn KmsClient {
        &*self.kms
    }

    /// Lists all policies for a given tenant.
    ///
    /// # Errors
    ///
    /// [`crate::refusals::database_unavailable`], a 503, when the policies
    /// cannot be read: never an empty list (Fable audit of 2026-11-01,
    /// F-EMPTYLIST).
    pub async fn list(&self, tenant_id: Uuid) -> Result<Vec<PolicySummary>, PolicyError> {
        let rows: Vec<PolicySummaryRow> = sqlx::query_as(
            "SELECT id, name, tee_types, tcb_policy, (gpu_required OR gpu_constrained), \
                    created_at, updated_at \
                 FROM policies WHERE tenant_id = $1 ORDER BY created_at DESC",
        )
        .bind(tenant_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| {
            tracing::error!(tenant_id = %tenant_id, error = %e, "policies: the listing could not be read");
            crate::refusals::database_unavailable()
        })?;

        Ok(rows.into_iter()
            .map(
                |(id, name, tee_types, tcb_policy, gpu_required, created_at, updated_at)| {
                    PolicySummary {
                        id,
                        name,
                        tee_types: tee_types
                            .into_iter()
                            .filter_map(|s| parse_tee_type(&s))
                            .collect(),
                        tcb_policy: parse_tcb_policy(&tcb_policy),
                        has_gpu_policy: gpu_required,
                        created_at,
                        updated_at,
                    }
                },
            )
            .collect())
    }

    // Test-only since S-DBROLES (2026-11-13): no route writes a policy here
    // (the policies are api-gw's), so the service's role `occam_policy` is
    // granted no INSERT or DELETE on `policies`, and this is compiled only
    // for the tests that seed rows through it.
    #[cfg(test)]
    /// Creates a new policy for the given tenant.
    // 104 lines against clippy's 100. One INSERT with eighteen bound columns,
    // preceded by the validation and the KMS encryption that produce them.
    // Splitting it would separate the binding order from the column order,
    // which is the one thing a reader checks in a statement this wide.
    #[allow(clippy::too_many_lines)]
    pub async fn create(
        &self,
        tenant_id: Uuid,
        request: &CreatePolicyRequest,
    ) -> Result<StoredPolicy, PolicyError> {
        crate::policy::validate_policy_spec(&request.spec)?;

        // Encrypt MRENCLAVE whitelist via KMS, under the tenant's regional key.
        let region = occam_shared::tenant_region::lookup(&self.pool, tenant_id)
            .await
            .map_err(|_| crate::refusals::database_unavailable())?
            .unwrap_or_default();
        // The id first: each list is sealed bound to this row (S-DBAD).
        let id = Uuid::new_v4();
        let plaintext = occam_shared::policy_whitelist::serialize(&request.spec.mrenclave_whitelist);
        let encrypted = column_binding::seal_for_tenant(
            &*self.kms,
            tenant_id,
            &region,
            column_binding::POLICIES_MRENCLAVE_WHITELIST,
            &column_binding::tenant_row(tenant_id, id),
            &plaintext,
        )
        .await
        .map_err(|e| crate::refusals::from_kms(&e, "encrypt a MRENCLAVE whitelist"))?;

        tracing::debug!("KMS encrypt OK, encrypted_len={}", encrypted.len());

        // Encrypt the MRSIGNER whitelist too, and record which shape the
        // row is in.
        //
        // This was the MRENCLAVE serialisation alone - plaintext, in a
        // column called `_enc`, next to a neighbour that is encrypted. The
        // write and the read agreed, so it worked; the name did not.
        let mrsigner_bytes = self
            .encrypt_whitelist(
                tenant_id,
                id,
                column_binding::POLICIES_MRSIGNER_WHITELIST,
                &region,
                &request.spec.mrsigner_whitelist,
            )
            .await?;

        let tee_types_str: Vec<String> = request
            .spec
            .tee_types
            .iter()
            .copied()
            .map(tee_type_to_str)
            .collect();

        // Convert GPU policy fields to string arrays for PostgreSQL.
        let gpu_models: Option<Vec<String>> = request
            .spec
            .gpu_policy
            .as_ref()
            .map(|g| g.allowed_models.iter().map(ToString::to_string).collect());
        let gpu_firmwares: Option<Vec<String>> = request
            .spec
            .gpu_policy
            .as_ref()
            .map(|g| g.allowed_firmware_versions.clone());
        let gpu_isolation: Option<Vec<String>> = request.spec.gpu_policy.as_ref().map(|g| {
            g.isolation_modes
                .iter()
                .map(|k| k.as_str().to_owned())
                .collect()
        });
        let gpu_min_driver: Option<String> = request
            .spec
            .gpu_policy
            .as_ref()
            .and_then(|g| g.min_driver_version.clone());

        let now = Utc::now();

        sqlx::query(
            "INSERT INTO policies \
             (id, tenant_id, name, tee_types, mrenclave_whitelist_enc, mrsigner_whitelist_enc, \
              min_isvsvn, tcb_policy, attestation_ttl_secs, cert_ttl_secs, \
              gpu_required, gpu_allowed_models, gpu_cc_mode_required, gpu_co_attestation_req, \
              gpu_spdm_required, gpu_allowed_firmwares, gpu_isolation_modes, \
              gpu_min_driver_version, \
              created_at, updated_at, created_by, whitelist_format, \
              require_split_secret, require_measured_root, \
              gpu_constrained, gpu_min_count, gpu_dev_mode_refused) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, \
                     $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, \
                     $25, $26, $27)",
        )
        .bind(id)
        .bind(tenant_id)
        .bind(&request.spec.name)
        .bind(&tee_types_str)
        .bind(&encrypted)
        .bind(&mrsigner_bytes)
        // SECURITY: fallible conversions, not `as`. PostgreSQL stores these
        // signed and the API takes them unsigned, so `as` wraps silently: an
        // attestation_ttl_secs above i32::MAX became negative, and a
        // min_isvsvn above i16::MAX became a small or negative floor - a
        // *lower* security-version requirement than the caller asked for.
        // `validate_policy_spec` caps the TTLs at a year, but nothing
        // enforced that on this path, and this is the path that runs.
        .bind(
            request
                .spec
                .min_isvsvn
                .map(i16::try_from)
                .transpose()
                .map_err(|_| PolicyError::ValidationFailed {
                    reason: "min_isvsvn exceeds the storable range".to_owned(),
                })?,
        )
        .bind(tcb_policy_to_str(request.spec.tcb_policy))
        .bind(
            i32::try_from(request.spec.attestation_ttl_secs).map_err(|_| {
                PolicyError::ValidationFailed {
                    reason: "attestation_ttl_secs exceeds the storable range".to_owned(),
                }
            })?,
        )
        .bind(i32::try_from(request.spec.cert_ttl_secs).map_err(|_| {
            PolicyError::ValidationFailed {
                reason: "cert_ttl_secs exceeds the storable range".to_owned(),
            }
        })?)
        .bind(request.spec.gpu_policy.as_ref().is_some_and(|g| g.required))
        .bind(&gpu_models)
        .bind(
            request
                .spec
                .gpu_policy
                .as_ref()
                .is_none_or(|g| g.cc_mode_required),
        )
        .bind(
            request
                .spec
                .gpu_policy
                .as_ref()
                .is_none_or(|g| g.co_attestation_required),
        )
        .bind(
            request
                .spec
                .gpu_policy
                .as_ref()
                .is_some_and(|g| g.spdm_required),
        )
        .bind(&gpu_firmwares)
        .bind(&gpu_isolation)
        .bind(&gpu_min_driver)
        .bind(now)
        .bind(now)
        .bind("system")
        .bind(WHITELIST_FORMAT_ENCRYPTED)
        // Written since 2026-09-24. Until then this insert did not name the
        // column, so the caller's value was dropped and the column default
        // (FALSE) decided. The UPDATE below still leaves it alone: the field
        // is not optional in `PolicySpec`, so binding it there would reset a
        // stored `true` whenever a caller omitted it.
        .bind(request.spec.require_split_secret)
        // 2026-09-25, and written on create for the reason above. Left alone
        // by the UPDATE for the same one: `PolicySpec` reads an absent field
        // as `false`, which would clear a stored `true`.
        .bind(request.spec.require_measured_root)
        .bind(gpu_constrained_of(&request.spec))
        .bind(gpu_min_count_of(&request.spec))
        .bind(gpu_dev_mode_refused_of(&request.spec))
        .execute(&self.pool)
        .await
        .map_err(|e| {
            let msg = e.to_string();
            tracing::error!(error = %msg, "DB insert policy failed");
            if msg.contains("unique") || msg.contains("duplicate") {
                return PolicyError::NameConflict;
            }
            PolicyError::Internal(anyhow::anyhow!("DB insert failed: {msg}"))
        })?;

        let stored = StoredPolicy {
            id,
            tenant_id,
            name: request.spec.name.clone(),
            tee_types: request.spec.tee_types.clone(),
            encrypted_mrenclave_whitelist: encrypted,
            mrsigner_whitelist: request.spec.mrsigner_whitelist.clone(),
            min_isvsvn: request.spec.min_isvsvn,
            tcb_policy: request.spec.tcb_policy,
            attestation_ttl_secs: request.spec.attestation_ttl_secs,
            cert_ttl_secs: request.spec.cert_ttl_secs,
            gpu_policy: request.spec.gpu_policy.clone(),
            require_measured_root: request.spec.require_measured_root,
            created_at: now,
            updated_at: now,
        };

        tracing::info!(policy_id = %id, tenant_id = %tenant_id, "Policy created");
        Ok(stored)
    }

    /// Gets a single policy by ID, scoped to the given tenant.
    pub async fn get(&self, tenant_id: Uuid, policy_id: Uuid) -> Result<PolicyDetail, PolicyError> {
        use sqlx::Row;
        let row = sqlx::query(
            "SELECT id, tenant_id, name, tee_types, mrenclave_whitelist_enc, mrsigner_whitelist_enc, \
             min_isvsvn, tcb_policy, attestation_ttl_secs, cert_ttl_secs, \
             gpu_required, gpu_allowed_models, gpu_cc_mode_required, gpu_co_attestation_req, \
             gpu_spdm_required, gpu_allowed_firmwares, gpu_isolation_modes, \
             gpu_min_driver_version, gpu_constrained, gpu_min_count, gpu_dev_mode_refused, \
             created_at, updated_at, whitelist_format, require_measured_root \
             FROM policies WHERE id = $1 AND tenant_id = $2",
        )
        .bind(policy_id)
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| PolicyError::DatabaseError(Box::new(e)))?
        .ok_or(PolicyError::NotFound { policy_id })?;

        let enc_mrenclave: Vec<u8> = row.get("mrenclave_whitelist_enc");
        let enc_mrsigner: Vec<u8> = row.get("mrsigner_whitelist_enc");
        let whitelist_format: i16 = row.get("whitelist_format");

        let region = occam_shared::tenant_region::lookup(&self.pool, tenant_id)
            .await
            .map_err(|_| crate::refusals::database_unavailable())?
            .unwrap_or_default();
        let mrenclave_whitelist = self
            .decrypt_mrenclave_whitelist(
                tenant_id,
                policy_id,
                column_binding::POLICIES_MRENCLAVE_WHITELIST,
                &region,
                &enc_mrenclave,
                whitelist_format,
            )
            .await?;
        let mrsigner_whitelist = self
            .read_whitelist(
                tenant_id,
                policy_id,
                column_binding::POLICIES_MRSIGNER_WHITELIST,
                &region,
                &enc_mrsigner,
                whitelist_format,
            )
            .await?;

        let gpu_policy = gpu_policy_of_row(&row)?;

        let tee_types: Vec<String> = row.get("tee_types");

        Ok(PolicyDetail {
            id: row.get("id"),
            tenant_id: row.get("tenant_id"),
            name: row.get("name"),
            tee_types: tee_types.iter().filter_map(|s| parse_tee_type(s)).collect(),
            mrenclave_whitelist_hex: mrenclave_whitelist.iter().map(hex_encode).collect(),
            mrsigner_whitelist_hex: mrsigner_whitelist.iter().map(hex_encode).collect(),
            // Reading back: a negative value in the database would become a
            // huge unsigned one with `as`. Clamping at zero is the safe
            // direction for a floor and for a lifetime alike - a zero TTL
            // expires immediately, a zero SVN floor accepts everything the
            // whitelist already allows.
            min_isvsvn: row
                .get::<Option<i16>, _>("min_isvsvn")
                .map(|v| u16::try_from(v).unwrap_or(0)),
            tcb_policy: parse_tcb_policy(row.get("tcb_policy")),
            attestation_ttl_secs: u32::try_from(row.get::<i32, _>("attestation_ttl_secs"))
                .unwrap_or(0),
            cert_ttl_secs: u32::try_from(row.get::<i32, _>("cert_ttl_secs")).unwrap_or(0),
            gpu_policy,
            require_measured_root: row.get("require_measured_root"),
            created_at: row.get("created_at"),
            updated_at: row.get("updated_at"),
        })
    }

    // Test-only since S-DBROLES (2026-11-13): no route writes a policy here
    // (the policies are api-gw's), so the service's role `occam_policy` is
    // granted no INSERT or DELETE on `policies`, and this is compiled only
    // for the tests that seed rows through it.
    #[cfg(test)]
    /// Updates an existing policy.
    // 126 lines against clippy's 100 - and it was under the limit until
    // `cargo fmt` ran for the first time this session and broke the long SQL
    // and binding lines onto their own. The function did not grow; nobody
    // knew how close it already was, because `cargo fmt --all --check` is in
    // known-gaps step 01 and had never been run.
    //
    // Same shape as `create` above: one UPDATE with eighteen bound columns,
    // preceded by the validation and KMS encryption that produce them.
    #[allow(clippy::too_many_lines)]
    pub async fn update(
        &self,
        tenant_id: Uuid,
        policy_id: Uuid,
        request: &UpdatePolicyRequest,
    ) -> Result<StoredPolicy, PolicyError> {
        crate::policy::validate_policy_spec(&request.spec)?;
        // A retired policy is never written again (2026-10-05), as api-gw's
        // own PUT refuses: it decides nothing, so an edit could only make the
        // tenant's file and the stored row disagree. Checked before any OKMS
        // call; the UPDATE's `retired_at IS NULL` covers a retirement between
        // the two.
        self.writable(tenant_id, policy_id).await?;

        // Re-encrypt MRENCLAVE whitelist, under the tenant's regional key.
        let region = occam_shared::tenant_region::lookup(&self.pool, tenant_id)
            .await
            .map_err(|_| crate::refusals::database_unavailable())?
            .unwrap_or_default();
        let plaintext = occam_shared::policy_whitelist::serialize(&request.spec.mrenclave_whitelist);
        let encrypted = column_binding::seal_for_tenant(
            &*self.kms,
            tenant_id,
            &region,
            column_binding::POLICIES_MRENCLAVE_WHITELIST,
            &column_binding::tenant_row(tenant_id, policy_id),
            &plaintext,
        )
        .await
        .map_err(|e| crate::refusals::from_kms(&e, "encrypt a MRENCLAVE whitelist"))?;

        let mrsigner_bytes = self
            .encrypt_whitelist(
                tenant_id,
                policy_id,
                column_binding::POLICIES_MRSIGNER_WHITELIST,
                &region,
                &request.spec.mrsigner_whitelist,
            )
            .await?;
        let tee_types_str: Vec<String> = request
            .spec
            .tee_types
            .iter()
            .copied()
            .map(tee_type_to_str)
            .collect();

        let gpu_models: Option<Vec<String>> = request
            .spec
            .gpu_policy
            .as_ref()
            .map(|g| g.allowed_models.iter().map(ToString::to_string).collect());
        let gpu_firmwares: Option<Vec<String>> = request
            .spec
            .gpu_policy
            .as_ref()
            .map(|g| g.allowed_firmware_versions.clone());
        let gpu_isolation: Option<Vec<String>> = request.spec.gpu_policy.as_ref().map(|g| {
            g.isolation_modes
                .iter()
                .map(|k| k.as_str().to_owned())
                .collect()
        });
        let gpu_min_driver: Option<String> = request
            .spec
            .gpu_policy
            .as_ref()
            .and_then(|g| g.min_driver_version.clone());

        let now = Utc::now();

        let result = sqlx::query(
            "UPDATE policies SET \
             name = $1, tee_types = $2, mrenclave_whitelist_enc = $3, mrsigner_whitelist_enc = $4, \
             min_isvsvn = $5, tcb_policy = $6, attestation_ttl_secs = $7, cert_ttl_secs = $8, \
             gpu_required = $9, gpu_allowed_models = $10, gpu_cc_mode_required = $11, \
             gpu_co_attestation_req = $12, gpu_spdm_required = $13, \
             gpu_allowed_firmwares = $14, gpu_isolation_modes = $15, \
             gpu_min_driver_version = $16, \
             updated_at = $17, whitelist_format = $20, \
             gpu_constrained = $21, gpu_min_count = $22, gpu_dev_mode_refused = $23 \
             WHERE id = $18 AND tenant_id = $19 AND retired_at IS NULL \
             RETURNING require_measured_root",
        )
        .bind(&request.spec.name)
        .bind(&tee_types_str)
        .bind(&encrypted)
        .bind(&mrsigner_bytes)
        // SECURITY: fallible conversions, not `as`. PostgreSQL stores these
        // signed and the API takes them unsigned, so `as` wraps silently: an
        // attestation_ttl_secs above i32::MAX became negative, and a
        // min_isvsvn above i16::MAX became a small or negative floor - a
        // *lower* security-version requirement than the caller asked for.
        // `validate_policy_spec` caps the TTLs at a year, but nothing
        // enforced that on this path, and this is the path that runs.
        .bind(
            request
                .spec
                .min_isvsvn
                .map(i16::try_from)
                .transpose()
                .map_err(|_| PolicyError::ValidationFailed {
                    reason: "min_isvsvn exceeds the storable range".to_owned(),
                })?,
        )
        .bind(tcb_policy_to_str(request.spec.tcb_policy))
        .bind(
            i32::try_from(request.spec.attestation_ttl_secs).map_err(|_| {
                PolicyError::ValidationFailed {
                    reason: "attestation_ttl_secs exceeds the storable range".to_owned(),
                }
            })?,
        )
        .bind(i32::try_from(request.spec.cert_ttl_secs).map_err(|_| {
            PolicyError::ValidationFailed {
                reason: "cert_ttl_secs exceeds the storable range".to_owned(),
            }
        })?)
        .bind(request.spec.gpu_policy.as_ref().is_some_and(|g| g.required))
        .bind(&gpu_models)
        .bind(
            request
                .spec
                .gpu_policy
                .as_ref()
                .is_none_or(|g| g.cc_mode_required),
        )
        .bind(
            request
                .spec
                .gpu_policy
                .as_ref()
                .is_none_or(|g| g.co_attestation_required),
        )
        .bind(
            request
                .spec
                .gpu_policy
                .as_ref()
                .is_some_and(|g| g.spdm_required),
        )
        .bind(&gpu_firmwares)
        .bind(&gpu_isolation)
        .bind(&gpu_min_driver)
        .bind(now)
        .bind(policy_id)
        .bind(tenant_id)
        .bind(WHITELIST_FORMAT_ENCRYPTED)
        .bind(gpu_constrained_of(&request.spec))
        .bind(gpu_min_count_of(&request.spec))
        .bind(gpu_dev_mode_refused_of(&request.spec))
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| {
            if e.to_string().contains("unique") || e.to_string().contains("duplicate") {
                return PolicyError::NameConflict;
            }
            PolicyError::DatabaseError(Box::new(e))
        })?;

        // `require_measured_root` is not in the SET, for the reason given on
        // `create`; the stored value is read back so the answer says it.
        // No row: gone, or retired since `writable` read it.
        let Some(row) = result else {
            self.writable(tenant_id, policy_id).await?;
            return Err(PolicyError::NotFound { policy_id });
        };
        let require_measured_root: bool = sqlx::Row::get(&row, "require_measured_root");

        Ok(StoredPolicy {
            id: policy_id,
            tenant_id,
            name: request.spec.name.clone(),
            tee_types: request.spec.tee_types.clone(),
            encrypted_mrenclave_whitelist: encrypted,
            mrsigner_whitelist: request.spec.mrsigner_whitelist.clone(),
            min_isvsvn: request.spec.min_isvsvn,
            tcb_policy: request.spec.tcb_policy,
            attestation_ttl_secs: request.spec.attestation_ttl_secs,
            cert_ttl_secs: request.spec.cert_ttl_secs,
            gpu_policy: request.spec.gpu_policy.clone(),
            require_measured_root,
            created_at: now,
            updated_at: now,
        })
    }

    #[cfg(test)]
    /// Whether policy `policy_id` of `tenant_id` may be written: `NotFound`,
    /// the retirement refusal, or `Ok`.
    async fn writable(&self, tenant_id: Uuid, policy_id: Uuid) -> Result<(), PolicyError> {
        let row: Option<(String, Option<DateTime<Utc>>)> =
            sqlx::query_as("SELECT name, retired_at FROM policies WHERE id = $1 AND tenant_id = $2")
                .bind(policy_id)
                .bind(tenant_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| PolicyError::DatabaseError(Box::new(e)))?;
        writable_verdict(policy_id, row)
    }

    // Test-only since S-DBROLES (2026-11-13): no route writes a policy here
    // (the policies are api-gw's), so the service's role `occam_policy` is
    // granted no INSERT or DELETE on `policies`, and this is compiled only
    // for the tests that seed rows through it.
    #[cfg(test)]
    /// Deletes a policy by ID, scoped to the given tenant.
    pub async fn delete(&self, tenant_id: Uuid, policy_id: Uuid) -> Result<(), PolicyError> {
        let result = sqlx::query("DELETE FROM policies WHERE id = $1 AND tenant_id = $2")
            .bind(policy_id)
            .bind(tenant_id)
            .execute(&self.pool)
            .await
            .map_err(|e| PolicyError::DatabaseError(Box::new(e)))?;

        if result.rows_affected() == 0 {
            return Err(PolicyError::NotFound { policy_id });
        }

        tracing::info!(policy_id = %policy_id, tenant_id = %tenant_id, "Policy deleted");
        Ok(())
    }

    /// Evaluates a verification result against a stored policy: the unsigned
    /// path (`POST /policies/{id}/evaluate`, and a tenant that signs nothing).
    ///
    /// The row is read once and turned into [`PolicyRules`], which
    /// [`Self::judge`] decides on: the one evaluation, which the signed path
    /// reaches with the policy the tenant signed ([`Self::evaluate_signed`]),
    /// never with this row (S-EVALROW, the security assessment of
    /// 2026-11-10).
    pub async fn evaluate(
        &self,
        tenant_id: Uuid,
        policy_id: Uuid,
        result: &VerificationResult,
    ) -> Result<PolicyResult, PolicyError> {
        use sqlx::Row;
        let row = sqlx::query(
            "SELECT mrenclave_whitelist_enc, mrsigner_whitelist_enc, min_isvsvn, tcb_policy, \
             gpu_required, gpu_allowed_models, gpu_cc_mode_required, gpu_co_attestation_req, \
             gpu_spdm_required, gpu_allowed_firmwares, gpu_isolation_modes, \
             gpu_min_driver_version, gpu_constrained, gpu_min_count, gpu_dev_mode_refused, \
             tee_types, whitelist_format, require_measured_root, \
             name, retired_at, tcb_posture_required, tcb_posture_advisories \
             FROM policies WHERE id = $1 AND tenant_id = $2",
        )
        .bind(policy_id)
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| PolicyError::DatabaseError(Box::new(e)))?
        .ok_or(PolicyError::NotFound { policy_id })?;

        // A retired policy decides nothing, first (2026-10-05). On the signed
        // path `policy_set::select` never picks a retired policy, and
        // `rules_of_signable` refuses one again.
        let name: String = row.get("name");
        if let Some(refused) = retired_result(policy_id, &name, row.get("retired_at")) {
            return Ok(refused);
        }

        let region = occam_shared::tenant_region::lookup(&self.pool, tenant_id)
            .await
            .map_err(|_| crate::refusals::database_unavailable())?
            .unwrap_or_default();
        let enc_mrenclave: Vec<u8> = row.get("mrenclave_whitelist_enc");
        let whitelist_format: i16 = row.get("whitelist_format");
        let mrenclave = self
            .decrypt_mrenclave_whitelist(
                tenant_id,
                policy_id,
                column_binding::POLICIES_MRENCLAVE_WHITELIST,
                &region,
                &enc_mrenclave,
                whitelist_format,
            )
            .await?;
        let enc_mrsigner: Vec<u8> = row.get("mrsigner_whitelist_enc");
        let mrsigner = self
            .read_whitelist(
                tenant_id,
                policy_id,
                column_binding::POLICIES_MRSIGNER_WHITELIST,
                &region,
                &enc_mrsigner,
                whitelist_format,
            )
            .await?;

        let tee_types_str: Vec<String> = row.get("tee_types");
        let tcb_policy_str: String = row.get("tcb_policy");
        let rules = PolicyRules {
            tee_types: tee_types_str.iter().filter_map(|s| parse_tee_type(s)).collect(),
            mrenclave,
            mrsigner,
            min_isvsvn: row.get::<Option<i16>, _>("min_isvsvn").map(i32::from),
            tcb_policy: parse_tcb_policy(&tcb_policy_str),
            gpu: gpu_policy_of_row(&row)?,
            require_measured_root: row.get("require_measured_root"),
            tcb_posture: tcb_posture_of_row(&row)?,
        };
        self.judge(tenant_id, policy_id, &rules, result).await
    }

    /// Evaluates a verification result against the policy the tenant SIGNED:
    /// `signable` is the [`SignablePolicy`] `policy_set::select` chose in the
    /// set `policy_set_store::load_verified` verified, and every rule judged
    /// is read from it, none from `policies` again (S-EVALROW, 2026-11-10).
    /// Until that day this path called [`Self::evaluate`], which ran its own
    /// `SELECT` and judged that row: whoever holds PostgreSQL (a view keyed
    /// on the statement text, a row-level policy, a race) could have the
    /// guest sign a `pass` under rules the tenant never signed.
    ///
    /// `policy_id` is the stored id of the signed policy, for the result and
    /// the logs only.
    ///
    /// [`SignablePolicy`]: occam_shared::policy_set::SignablePolicy
    ///
    /// # Errors
    ///
    /// The measured root's OKMS outage, as [`Self::evaluate`]; a signed
    /// policy whose values this build cannot read is an internal error, never
    /// a rule dropped.
    pub async fn evaluate_signed(
        &self,
        tenant_id: Uuid,
        policy_id: Uuid,
        signable: &occam_shared::policy_set::SignablePolicy,
        result: &VerificationResult,
    ) -> Result<PolicyResult, PolicyError> {
        let rules = rules_of_signable(signable)?;
        self.judge(tenant_id, policy_id, &rules, result).await
    }

    /// The one evaluation: `rules` against `result`, whichever path read the
    /// rules ([`Self::verdict`]), and the outcome of a report-only posture
    /// requirement beside it (TCB-POSTURE P8b): `tcb_posture_requirement::
    /// compliance`, the judgement `refusal` makes for an enforcing one,
    /// attached to every answer, a pass or a refusal for another reason
    /// alike, and never turned into a refusal. `None` under any other
    /// requirement.
    async fn judge(
        &self,
        tenant_id: Uuid,
        policy_id: Uuid,
        rules: &PolicyRules,
        result: &VerificationResult,
    ) -> Result<PolicyResult, PolicyError> {
        let mut outcome = self.verdict(tenant_id, policy_id, rules, result).await?;
        outcome.posture_compliance =
            occam_shared::tcb_posture_requirement::compliance(&rules.tcb_posture, result.tcb_posture.as_ref());
        Ok(outcome)
    }

    /// The verdict of `rules` on `result`: TEE type, then the whitelists, the
    /// ISV SVN, the TCB, the posture requirement when it enforces, the GPU
    /// part, and the measured root last.
    #[allow(clippy::too_many_lines, reason = "the rules in their order, each a refusal with its reason")]
    async fn verdict(
        &self,
        tenant_id: Uuid,
        policy_id: Uuid,
        rules: &PolicyRules,
        result: &VerificationResult,
    ) -> Result<PolicyResult, PolicyError> {
        if !rules.tee_types.contains(&result.tee_type) {
            return Ok(PolicyResult {
                pass: false,
                policy_id,
                fail_reason: Some("TEE type not allowed by policy".to_owned()),
                posture_compliance: None,
            });
        }

        // SECURITY: fail closed when the policy identifies nothing.
        //
        // Each check below is guarded by `!whitelist.is_empty()`, so with
        // BOTH whitelists empty every measurement and every signer passed:
        // the policy accepted anything. It is reachable:
        // `PgDefaultPolicyCreator` inserts a policy with both columns empty
        // when the KMS is unavailable during auto-provisioning, bypassing
        // `validate_policy_spec`, which rejects exactly this shape.
        if rules.mrenclave.is_empty() && rules.mrsigner.is_empty() {
            return Ok(PolicyResult {
                pass: false,
                policy_id,
                fail_reason: Some(
                    "policy identifies no permitted measurement or signer".to_owned(),
                ),
                posture_compliance: None,
            });
        }

        // S-TDXMROWNER: a TDX result is admitted on its TD measurement, never
        // on its MROWNER alone.
        if let Some(reason) =
            occam_shared::policy_rules::tdx_signer_alone_refusal(result.tee_type, !rules.mrenclave.is_empty())
        {
            return Ok(PolicyResult {
                pass: false,
                policy_id,
                fail_reason: Some(reason),
                posture_compliance: None,
            });
        }

        // Exact equality of `Measurement`s: length and every byte. A policy
        // row in format 1 or 2 yields 32-byte entries, which match a 32-byte
        // measurement and never a 48-byte SEV-SNP or TDX one - the cutover of
        // 2026-09-28, with no prefix comparison anywhere.
        if !rules.mrenclave.is_empty() && !rules.mrenclave.contains(&result.mrenclave) {
            return Ok(PolicyResult {
                pass: false,
                policy_id,
                fail_reason: Some("MRENCLAVE not in whitelist".to_owned()),
                posture_compliance: None,
            });
        }

        if !rules.mrsigner.is_empty() && !rules.mrsigner.contains(&result.mrsigner) {
            return Ok(PolicyResult {
                pass: false,
                policy_id,
                fail_reason: Some("MRSIGNER not in whitelist".to_owned()),
                posture_compliance: None,
            });
        }

        if let Some(min) = rules.min_isvsvn {
            // A negative minimum cannot come from a valid policy. Casting it
            // to u16 wrapped it to something near 65535, so every attestation
            // was rejected - fail-closed by accident, and unexplained in the
            // reason string. Say what actually happened instead.
            if min < 0 {
                return Ok(PolicyResult {
                    pass: false,
                    policy_id,
                    fail_reason: Some("Policy has a negative minimum ISV SVN".to_owned()),
                    posture_compliance: None,
                });
            }
            if i32::from(result.isvsvn) < min {
                return Ok(PolicyResult {
                    pass: false,
                    policy_id,
                    fail_reason: Some("ISV SVN below minimum required".to_owned()),
                    posture_compliance: None,
                });
            }
        }

        if !rules.tcb_policy.accepts(result.tcb_status) {
            return Ok(PolicyResult {
                pass: false,
                policy_id,
                fail_reason: Some("TCB status not acceptable per policy".to_owned()),
                posture_compliance: None,
            });
        }

        // The posture requirement (TCB-POSTURE P8), after the TCB status it
        // refines: `tcb_posture_requirement::refusal`, the one judgement's
        // refusal, reads nothing under `none` and refuses nothing under
        // `report` (P8b: `judge` records that one), so no existing policy
        // changes verdict.
        if let Some(reason) =
            occam_shared::tcb_posture_requirement::refusal(&rules.tcb_posture, result.tcb_posture.as_ref())
        {
            return Ok(PolicyResult {
                pass: false,
                policy_id,
                fail_reason: Some(reason),
                posture_compliance: None,
            });
        }

        if let Some(gpu_spec) = &rules.gpu {
            let gpu_result = gpu_policy::evaluate_gpu_policy(gpu_spec, rules.tcb_policy, &result.gpu_facts);
            if !gpu_result.pass {
                return Ok(PolicyResult {
                    pass: false,
                    policy_id,
                    fail_reason: gpu_result.fail_reason,
                    posture_compliance: None,
                });
            }
        }

        // The measured root, last: it costs a SELECT and, when a root hash is
        // recorded, the tenant's whitelist MAC key, and every check above is
        // cheaper. This is the one place it is decided, on both paths. What
        // it reads is the whitelist row's root hash, held by its own gate-1
        // MAC, not the policy: the policy only says whether one is required.
        if let Some(refused) = self
            .measured_root_verdict(tenant_id, policy_id, rules.require_measured_root, &result.mrenclave)
            .await?
        {
            return Ok(refused);
        }

        Ok(PolicyResult {
            pass: true,
            policy_id,
            fail_reason: None,
            posture_compliance: None,
        })
    }

    /// The refusal a policy with `require_measured_root` gives, if any.
    ///
    /// Reads nothing when the policy does not require it, so no existing
    /// policy pays a query or changes verdict. Otherwise the tenant's
    /// whitelist row for `mrenclave` must record a root hash its gate-1 MAC
    /// (scheme 2, or 3 since 2026-09-28) covers: `load_established_root_hash` verifies that, and
    /// `measured_root::refusal` turns the outcome into the `fail_reason`.
    ///
    /// # Errors
    ///
    /// An OKMS outage on the MAC key (2026-10-05): the 503 of
    /// `refusals::okms_unavailable`, nothing decided.
    async fn measured_root_verdict(
        &self,
        tenant_id: Uuid,
        policy_id: Uuid,
        required: bool,
        mrenclave: &Measurement,
    ) -> Result<Option<PolicyResult>, PolicyError> {
        if !required {
            return Ok(None);
        }
        let established = occam_shared::whitelist_integrity::load_established_root_hash(
            &self.pool,
            &*self.kms,
            tenant_id,
            mrenclave,
        )
        .await;
        // An OKMS outage on the MAC key is a 503, not a refusal
        // (2026-10-05): `RootHashLookupError::Key` keeps the `KmsError`,
        // and `is_kms_unavailable` is the one test of it.
        if let Err(e) = &established {
            tracing::warn!(
                %tenant_id,
                %policy_id,
                error = %e,
                "measured root could not be established; the policy requires one"
            );
        }
        measured_root_outcome(policy_id, required, &established)
    }



/// Encrypt a whitelist for storage, in the current format.
    ///
    /// # Errors
    ///
    /// Propagates a KMS failure. An empty whitelist is stored as an empty
    /// buffer rather than as a ciphertext of nothing: the reader treats empty
    /// as "no entries" in either format, and encrypting zero bytes would cost
    /// a KMS round trip per policy to store something that reads the same.
    async fn encrypt_whitelist(
        &self,
        tenant_id: Uuid,
        policy_id: Uuid,
        column: column_binding::Column,
        region: &str,
        whitelist: &[Measurement],
    ) -> Result<Vec<u8>, PolicyError> {
        let plaintext = occam_shared::policy_whitelist::serialize(whitelist);
        if plaintext.is_empty() {
            return Ok(Vec::new());
        }
        let row = column_binding::tenant_row(tenant_id, policy_id);
        column_binding::seal_for_tenant(&*self.kms, tenant_id, region, column, &row, &plaintext)
            .await
            .map_err(|e| crate::refusals::from_kms(&e, "encrypt a whitelist"))
    }

    /// Read a whitelist back, in whichever format the row declares.
    ///
    /// `format` comes from `policies.whitelist_format`: **1** is the
    /// plaintext MRSIGNER whitelist every row written before 2026-09-10
    /// holds, **2** is encrypted with the tenant key, and **3** (2026-09-28)
    /// is encrypted and length-prefixed, the only form that holds a 48-byte
    /// measurement. Formats 1 and 2 read as 32-byte digests. The column exists
    /// because guessing from the buffer is not sound - a ciphertext can be
    /// any length, including a multiple of 32, so it can look exactly like
    /// the plaintext form.
    ///
    /// # Errors
    ///
    /// A KMS failure, a malformed buffer, or a format this build does not
    /// know. An unknown format is an error rather than a fallback to
    /// plaintext: reading a ciphertext as digests would silently produce a
    /// whitelist of garbage, and a policy whose entries are garbage refuses
    /// every attestation for a reason nobody can find.
    async fn read_whitelist(
        &self,
        tenant_id: Uuid,
        policy_id: Uuid,
        column: column_binding::Column,
        region: &str,
        stored: &[u8],
        format: i16,
    ) -> Result<Vec<Measurement>, PolicyError> {
        if stored.is_empty() {
            return Ok(Vec::new());
        }
        match occam_shared::policy_whitelist::stored_shape(format) {
            Some(shape) if shape.mrsigner_encrypted => {
                self.decrypt_mrenclave_whitelist(tenant_id, policy_id, column, region, stored, format)
                    .await
            }
            Some(_) => occam_shared::policy_whitelist::deserialize(stored, format)
                .map_err(|e| PolicyError::Internal(e.into())),
            None => Err(PolicyError::Internal(anyhow::anyhow!(
                "policies.whitelist_format is {format}, which this build does not know"
            ))),
        }
    }

    /// Prend le tenant et sa region, pas un `KeyRef`.
    ///
    /// C'est ce qui donne acces au repli de `tenant_crypto::open` : une
    /// politique ecrite avant le passage au nom regional se relit. Recevoir un
    /// `KeyRef` deja construit privait cette fonction du second essai, et
    /// l'echec ne se serait vu qu'a la lecture d'une vieille politique.
    ///
    /// `format` is the row's `whitelist_format`: it decides how the plaintext
    /// is cut into digests (32-byte concatenation for 1 and 2, length-prefixed
    /// for 3), so it is passed rather than guessed from the bytes.
    async fn decrypt_mrenclave_whitelist(
        &self,
        tenant_id: Uuid,
        policy_id: Uuid,
        column: column_binding::Column,
        region: &str,
        ciphertext: &[u8],
        format: i16,
    ) -> Result<Vec<Measurement>, PolicyError> {
        if ciphertext.is_empty() {
            return Ok(Vec::new());
        }
        // Bound to this row and column (S-DBAD): a list moved from another
        // policy does not open, nor an unbound one.
        let row = column_binding::tenant_row(tenant_id, policy_id);
        let secret = column_binding::open_for_tenant(&*self.kms, tenant_id, region, column, &row, ciphertext)
            .await
            // An outage is a 503 the caller retries, not a failed
            // evaluation (2026-10-05): api-gw no longer marks the enclave
            // stale for it.
            .map_err(|e| crate::refusals::from_kms(&e, "decrypt a whitelist"))?;
        occam_shared::policy_whitelist::deserialize(secret.as_bytes(), format)
            .map_err(|e| PolicyError::Internal(e.into()))
    }
}

// ── Re-sealing the MRSIGNER lists written in the clear (known gap 06) ───────
//
// A policy written before 2026-09-10 - by this service or by api-gw - holds
// its MRSIGNER whitelist in the clear (`whitelist_format` 1), in a column
// named `_enc`, and nothing rewrote it: an update rewrites both lists, a
// policy nobody edits stays plaintext. From 2026-09-28 each policy-engine
// start seals them, in place, under the row's own tenant key.
//
// Both lists are rewritten in the current format (3, `len ‖ digest`) in the
// same UPDATE. A row's format covers both columns, so sealing MRSIGNER alone
// would mean writing format 2 (both sealed, 32-byte concatenation), a form
// nothing writes any more; format 3 is the one every write uses, and it holds
// these 32-byte entries as they are. Through the readers every other path uses: the lists
// are read as format 1 (`decrypt_mrenclave_whitelist`, `read_whitelist`),
// giving 32-byte measurements, and written with `encrypt_whitelist`, which
// format 3 reads back as the same 32-byte measurements in the same order.
//
// # Why no signed digest moves
//
// A signed policy set is verified over `policy_set::policy_digest` of each
// `SignablePolicy`, and `policy_set_store::load_signable` builds that value
// from the *decrypted, deserialised* lists - `Vec<Measurement>` - never from
// the stored bytes or the format number. The same measurements give the same
// `encode_into` bytes, so the digest is unchanged, and the tenant's signature
// still verifies: `a_format_one_policy_is_resealed_and_its_signed_digest_does_not_move`
// compares the two digests against a real PostgreSQL. `updated_at` is not
// touched either: what the tenant wrote did not change, only its storage.
//
// The key region is the tenant's home region, `tenant_region::lookup`, as on
// every read; a tenant without one keeps its rows. A MRENCLAVE list that
// opened only under the pre-regional key (`tenant_crypto::open`'s fallback)
// is sealed under the regional one, as every write is.
//
// Audited like every change since 2026-09-28: one entry per tenant concerned,
// under that tenant, before any of its rows is rewritten; a tenant whose entry
// is refused keeps its rows for the next start. Safe across replicas and
// against a concurrent update: the UPDATE matches only a row still in format 1
// still holding the bytes that were read. policy-engine's role holds UPDATE
// on `policies` (the schema's migration; `policy_engine_may_update_policies`).

/// Rows selected per batch.
const RESEAL_BATCH: i64 = 100;

/// The `actor_id` of the audit entries the job writes.
const RESEAL_ACTOR: &str = "policy-engine:reseal";

/// How many format-1 policies each tenant has: what the entries name.
const RESEAL_DUE_PER_TENANT: &str = "SELECT tenant_id, count(*) FROM policies \
     WHERE whitelist_format = 1 GROUP BY tenant_id";

/// One batch of format-1 policies of the tenants whose entry was stored,
/// after `$2` by id. Three binds: those tenants, the last id seen, the batch
/// size. Keyset by `id`, so a row that could not be sealed is passed over.
const RESEAL_SELECT_BATCH: &str = "SELECT id, tenant_id, mrenclave_whitelist_enc, mrsigner_whitelist_enc \
     FROM policies \
     WHERE whitelist_format = 1 AND tenant_id = ANY($1) AND id > $2 \
     ORDER BY id LIMIT $3";

/// The rewrite of one policy. Six binds: the id, the two rewritten columns,
/// the two columns as they were read (compare-and-swap), and the format
/// written, [`WHITELIST_FORMAT_ENCRYPTED`].
const RESEAL_UPDATE: &str = "UPDATE policies \
     SET mrenclave_whitelist_enc = $2, mrsigner_whitelist_enc = $3, whitelist_format = $6 \
     WHERE id = $1 AND whitelist_format = 1 \
     AND mrenclave_whitelist_enc = $4 AND mrsigner_whitelist_enc = $5";

/// One row of [`RESEAL_SELECT_BATCH`]. Both columns are `NOT NULL`.
type ResealRow = (Uuid, Uuid, Vec<u8>, Vec<u8>);

/// What a run of the re-sealing job did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ResealOutcome {
    /// Policies rewritten from format 1 to the current format.
    pub resealed: u64,
    /// Policies of an entitled tenant left in format 1: no home region, a
    /// KMS failure, a malformed list, or a row changed first. The next start
    /// retries them.
    pub left: u64,
    /// Tenants whose audit entry was refused; none of their rows was read.
    pub tenants_refused: u64,
}

/// The details of a re-seal entry: a count and the rule, never an entry.
fn reseal_details(count: i64) -> String {
    format!(
        "requested: seal the MRSIGNER whitelist of {count} polic(y/ies) stored in the clear \
         under this tenant's encryption key (whitelist_format 1 -> {WHITELIST_FORMAT_ENCRYPTED}); \
         the entries, and so the signed policy digests, do not change"
    )
}

impl PgPolicyStore {
    /// Both lists of a format-1 row, read as format 1 and written as the
    /// current format: `(mrenclave_whitelist_enc, mrsigner_whitelist_enc)`.
    /// Executes no SQL.
    ///
    /// # Errors
    ///
    /// A KMS failure or a malformed list, from the readers and the writer.
    async fn resealed_whitelists(
        &self,
        tenant_id: Uuid,
        policy_id: Uuid,
        region: &str,
        mrenclave_stored: &[u8],
        mrsigner_stored: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), PolicyError> {
        const FROM: i16 = occam_shared::policy_whitelist::FORMAT_MRSIGNER_PLAINTEXT;
        const MRENCLAVE: column_binding::Column = column_binding::POLICIES_MRENCLAVE_WHITELIST;
        const MRSIGNER: column_binding::Column = column_binding::POLICIES_MRSIGNER_WHITELIST;
        let mrenclave = self
            .decrypt_mrenclave_whitelist(tenant_id, policy_id, MRENCLAVE, region, mrenclave_stored, FROM)
            .await?;
        let mrsigner = self
            .read_whitelist(tenant_id, policy_id, MRSIGNER, region, mrsigner_stored, FROM)
            .await?;
        Ok((
            self.encrypt_whitelist(tenant_id, policy_id, MRENCLAVE, region, &mrenclave).await?,
            self.encrypt_whitelist(tenant_id, policy_id, MRSIGNER, region, &mrsigner).await?,
        ))
    }

    /// Rewrite one format-1 policy. `Ok(true)` when rewritten, `Ok(false)`
    /// when left as it is.
    ///
    /// # Errors
    ///
    /// The UPDATE failing.
    async fn reseal_row(&self, row: ResealRow, region: Option<&str>) -> Result<bool, sqlx::Error> {
        let (id, tenant_id, mrenclave, mrsigner) = row;
        let Some(region) = region else {
            tracing::error!(
                tenant_id = %tenant_id,
                policy_id = %id,
                "policy whitelist re-seal: the tenant has no home region; the policy stays"
            );
            return Ok(false);
        };
        let (mrenclave_new, mrsigner_new) = match self
            .resealed_whitelists(tenant_id, id, region, &mrenclave, &mrsigner)
            .await
        {
            Ok(pair) => pair,
            Err(e) => {
                tracing::error!(
                    error = %e,
                    tenant_id = %tenant_id,
                    policy_id = %id,
                    "policy whitelist re-seal: the lists could not be read or sealed; the policy stays"
                );
                return Ok(false);
            }
        };
        let done = sqlx::query(RESEAL_UPDATE)
            .bind(id)
            .bind(&mrenclave_new)
            .bind(&mrsigner_new)
            .bind(&mrenclave)
            .bind(&mrsigner)
            .bind(WHITELIST_FORMAT_ENCRYPTED)
            .execute(&self.pool)
            .await?
            .rows_affected();
        if done != 1 {
            tracing::debug!(
                policy_id = %id,
                "policy whitelist re-seal: the policy changed since it was read; left alone"
            );
        }
        Ok(done == 1)
    }

    /// Seal every `whitelist_format` 1 policy under its tenant's key, in
    /// batches of [`RESEAL_BATCH`]. See the note above [`RESEAL_BATCH`].
    ///
    /// # Errors
    ///
    /// The first statement that fails; rows rewritten before it stay
    /// rewritten, and the next start resumes.
    pub async fn reseal_plaintext_whitelists(
        &self,
        audit: &AuditClient,
    ) -> Result<ResealOutcome, sqlx::Error> {
        let mut outcome = ResealOutcome::default();
        let due: Vec<(Uuid, i64)> = sqlx::query_as(RESEAL_DUE_PER_TENANT)
            .fetch_all(&self.pool)
            .await?;
        let mut entitled: Vec<Uuid> = Vec::with_capacity(due.len());
        for (tenant_id, count) in due {
            let entry = AuditEntry {
                tenant_id,
                actor: ActorType::System,
                actor_id: RESEAL_ACTOR.to_owned(),
                action: AuditAction::PolicyWhitelistsResealed,
                enclave_id: None,
                details_plaintext: reseal_details(count).into_bytes(),
            };
            if audit.require(entry).await.is_ok() {
                entitled.push(tenant_id);
            } else {
                outcome.tenants_refused += 1;
                tracing::error!(
                    tenant_id = %tenant_id,
                    policies = count,
                    "policy whitelist re-seal: the audit entry was not stored; \
                     this tenant's policies stay as they are until the next start"
                );
            }
        }
        if entitled.is_empty() {
            return Ok(outcome);
        }

        let mut regions: HashMap<Uuid, Option<String>> = HashMap::new();
        let mut after = Uuid::nil();
        loop {
            let rows: Vec<ResealRow> = sqlx::query_as(RESEAL_SELECT_BATCH)
                .bind(&entitled)
                .bind(after)
                .bind(RESEAL_BATCH)
                .fetch_all(&self.pool)
                .await?;
            let Some(&(last, ..)) = rows.last() else {
                break;
            };
            after = last;
            let full_batch = rows.len() == usize::try_from(RESEAL_BATCH).unwrap_or(usize::MAX);

            for row in rows {
                let tenant_id = row.1;
                let region = match regions.entry(tenant_id) {
                    Entry::Occupied(e) => e.get().clone(),
                    Entry::Vacant(v) => v
                        .insert(occam_shared::tenant_region::lookup(&self.pool, tenant_id).await?)
                        .clone(),
                };
                if self.reseal_row(row, region.as_deref()).await? {
                    outcome.resealed += 1;
                } else {
                    outcome.left += 1;
                }
            }
            if !full_batch {
                break;
            }
        }
        Ok(outcome)
    }
}

/// Run [`PgPolicyStore::reseal_plaintext_whitelists`] once, at start-up, and
/// log what it did. Never fatal: a failure leaves the rows as they were,
/// readable, and the next start tries again.
pub async fn reseal_at_startup(store: &PgPolicyStore, audit: AuditClient) {
    match store.reseal_plaintext_whitelists(&audit).await {
        Ok(o) => tracing::info!(
            resealed = o.resealed,
            left = o.left,
            tenants_refused = o.tenants_refused,
            "policy whitelist re-seal: MRSIGNER lists stored in the clear sealed under their tenant key"
        ),
        Err(e) => tracing::error!(
            error = %e,
            "policy whitelist re-seal failed; the policies not yet rewritten stay as they were, \
             and the next start resumes"
        ),
    }
}

/// Raise `floor` to the policy-set floors recorded in the database, once,
/// before the first request (2026-10-06).
///
/// Through the one seeding (`occam_shared::policy_set_store::seed_epoch_floor`).
/// Until then the floor lived in this process alone, and every restart -
/// every decision-plane guest at every `after-deploy` - forgot it: an older
/// signed set written back into `tenants.policy_set_epoch` while nothing ran
/// was accepted. Never fatal: a failure is logged, and every load still
/// checks the recorded floor.
pub async fn seed_epoch_floor(store: &PgPolicyStore, floor: &occam_shared::policy_set::EpochFloor) {
    match occam_shared::policy_set_store::seed_epoch_floor(store.pool(), floor).await {
        Ok(tenants) => tracing::info!(
            tenants,
            "policy-set epoch floor raised to the floors recorded in policy_set_epoch_floor"
        ),
        Err(e) => tracing::error!(
            error = %e,
            "policy-set epoch floor not raised at start; every load still checks the recorded floor"
        ),
    }
}

/// A policy's measured-root verdict as a `PolicyResult`, `None` for "no
/// objection". Pure, so the three cases are tested without a database.
/// [`measured_root_result`], except that an OKMS outage on the MAC key is
/// the 503 of `refusals::okms_unavailable` instead of a refusal.
fn measured_root_outcome(
    policy_id: Uuid,
    required: bool,
    established: &Result<Option<String>, occam_shared::whitelist_integrity::RootHashLookupError>,
) -> Result<Option<PolicyResult>, PolicyError> {
    if required && matches!(established, Err(e) if e.is_kms_unavailable()) {
        return Err(crate::refusals::okms_unavailable());
    }
    Ok(measured_root_result(policy_id, required, established))
}

fn measured_root_result<E: std::fmt::Display>(
    policy_id: Uuid,
    required: bool,
    established: &Result<Option<String>, E>,
) -> Option<PolicyResult> {
    occam_shared::measured_root::refusal(required, established).map(|reason| PolicyResult {
        pass: false,
        policy_id,
        fail_reason: Some(reason),
        posture_compliance: None,
    })
}

#[cfg(test)]
/// The verdict of [`PgPolicyStore::writable`] on the row it read: absent is
/// `NotFound`, retired is `occam_shared::policy_retirement::refusal`'s
/// sentence, answered 409 `OCCAM_ERR_017` (`refusals::retired`).
fn writable_verdict(
    policy_id: Uuid,
    row: Option<(String, Option<DateTime<Utc>>)>,
) -> Result<(), PolicyError> {
    let Some((name, retired_at)) = row else {
        return Err(PolicyError::NotFound { policy_id });
    };
    occam_shared::policy_retirement::refusal(&name, retired_at)
        .map_or(Ok(()), |reason| Err(crate::refusals::retired(reason)))
}

/// The refusal a retired policy gives, if it is retired (2026-10-05): the
/// verdict is `occam_shared::policy_retirement::refusal`, shared with
/// enrolment and secret release.
fn retired_result(
    policy_id: Uuid,
    name: &str,
    retired_at: Option<DateTime<Utc>>,
) -> Option<PolicyResult> {
    occam_shared::policy_retirement::refusal(name, retired_at).map(|reason| PolicyResult {
        pass: false,
        policy_id,
        fail_reason: Some(reason),
        posture_compliance: None,
    })
}

/// The whitelist format this build writes.
///
/// `api-gw` inserts into the same table and used to write format 1 while
/// this crate wrote 2, so a policy's shape depended on which service
/// created it. Both now take the value from `occam_shared`.
const WHITELIST_FORMAT_ENCRYPTED: i16 = occam_shared::policy_whitelist::CURRENT_FORMAT;

// ── Helpers ──────────────────────────────────────────────────────────────────
//
// The stored form of a whitelist is `occam_shared::policy_whitelist`'s,
// format 3 (`len ‖ digest`, repeated) since 2026-09-28, read in the row's
// `format`. This crate carried its own 32-byte concatenation until then, one
// of four copies of the same form, then two one-line wrappers around the
// shared functions; since 2026-09-28 the callers use those directly.

fn hex_encode(hash: &Measurement) -> String {
    hash.to_hex()
}

// The two spellings of a TEE type live with the other thing both writers of
// the `policies` table have to agree on. This crate held one table and
// `api-gw` validated against none, which is how `sev-snp` could be stored
// and then dropped on read.
#[cfg(test)]
use occam_shared::policy_rules::tee_type_to_str;

/// A stored TEE type, or `None` - never silently.
///
/// An unknown string drops out of the policy's list, which only narrows it:
/// a policy whose one TEE type is unknown admits nothing. SGX became such a
/// string when it was removed on 2026-10-02 (no live policy held it that
/// day). Logged at `error`, because a value the schema let through and this
/// build cannot read is drift, not data; the signed policy set
/// (`policy_set_store`) refuses the tenant's whole set on the same row.
fn parse_tee_type(s: &str) -> Option<TeeType> {
    occam_shared::policy_rules::parse_tee_type(s)
        .inspect_err(|unknown| {
            tracing::error!(
                tee_type = %unknown,
                "a stored policy names an unknown TEE type: it is ignored, and admits nothing"
            );
        })
        .ok()
}

fn parse_tcb_policy(s: &str) -> TcbPolicy {
    match s {
        "strict" => TcbPolicy::Strict,
        "permissive" => TcbPolicy::Permissive,
        _ => TcbPolicy::Standard,
    }
}

const fn tcb_policy_to_str(p: TcbPolicy) -> &'static str {
    match p {
        TcbPolicy::Strict => "strict",
        TcbPolicy::Standard => "standard",
        TcbPolicy::Permissive => "permissive",
    }
}

/// The rule values one evaluation judges, whichever path read them: the
/// unsigned path from the `policies` row ([`PgPolicyStore::evaluate`]), the
/// signed path from the [`SignablePolicy`] the tenant signed
/// ([`rules_of_signable`]), so that [`PgPolicyStore::judge`] is the one
/// evaluation and the signed path never judges a row read again
/// (S-EVALROW, 2026-11-10).
///
/// [`SignablePolicy`]: occam_shared::policy_set::SignablePolicy
#[derive(Debug, Clone)]
struct PolicyRules {
    /// The TEE types admitted. A stored spelling this build cannot read
    /// admits nothing on the unsigned path; it fails the signed path.
    tee_types: Vec<TeeType>,
    /// MRENCLAVE whitelist, decrypted.
    mrenclave: Vec<Measurement>,
    /// MRSIGNER whitelist, decrypted.
    mrsigner: Vec<Measurement>,
    /// The minimum ISV SVN, `None` when the policy states none: the stored
    /// `SMALLINT` (a negative one refused by [`PgPolicyStore::judge`]) or the
    /// signed `u16`, both held whole in an `i32`. A signed `0` is `Some(0)`,
    /// which no SVN is below: the same verdict as `None`.
    min_isvsvn: Option<i32>,
    tcb_policy: TcbPolicy,
    /// The GPU part, `None` without one.
    gpu: Option<GpuPolicySpec>,
    require_measured_root: bool,
    /// The TCB posture requirement (TCB-POSTURE P8), `None` without one.
    tcb_posture: occam_shared::tcb_posture_requirement::TcbPostureRequirement,
}

/// The rules of a signed policy, every value read from `signable` and none
/// from the database (S-EVALROW, 2026-11-10).
///
/// Every field the evaluator judges is in [`SignablePolicy`]: the TEE types,
/// both whitelists (decrypted by the loader before the signature verified),
/// the minimum ISV SVN, the TCB policy, the GPU part and
/// `require_measured_root`. A value this build cannot read fails closed, an
/// internal error and never a rule dropped or defaulted: an unknown TEE type,
/// a TCB policy other than the three, a GPU part `policy_rules::gpu_policy_of`
/// refuses. The GPU part goes back through that one reader, from the columns
/// the loader's `signable_gpu_of` signed (`dev_mode_allowed` is
/// `gpu_dev_mode_refused` negated, `constrained_only` is `gpu_constrained`
/// without `gpu_required`). A retired policy is refused too, though
/// `policy_set::select` never picks one.
///
/// [`SignablePolicy`]: occam_shared::policy_set::SignablePolicy
fn rules_of_signable(signable: &occam_shared::policy_set::SignablePolicy) -> Result<PolicyRules, PolicyError> {
    let unusable = |what: String| {
        PolicyError::Internal(anyhow::anyhow!("the signed policy {:?} {what}", signable.name))
    };
    if signable.retired {
        return Err(unusable("is retired and decides nothing".to_owned()));
    }
    let tee_types = signable
        .tee_types
        .iter()
        .map(|t| {
            occam_shared::policy_rules::parse_tee_type(t)
                .map_err(|_| unusable(format!("names a TEE type this build does not know: {t:?}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let tcb_policy = match signable.tcb_policy.as_str() {
        "strict" => TcbPolicy::Strict,
        "standard" => TcbPolicy::Standard,
        "permissive" => TcbPolicy::Permissive,
        other => return Err(unusable(format!("has a TCB policy this build does not know: {other:?}"))),
    };
    let gpu = signable
        .gpu
        .as_ref()
        .map(|g| {
            let columns = occam_shared::policy_rules::GpuColumns {
                required: !g.constrained_only,
                constrained: g.constrained_only,
                allowed_models: Some(g.allowed_models.clone()),
                cc_mode_required: g.cc_mode_required,
                co_attestation_required: g.co_attestation_required,
                spdm_required: g.spdm_required,
                allowed_firmwares: Some(g.allowed_firmware_versions.clone()),
                isolation_modes: Some(g.isolation_modes.clone()),
                min_driver_version: g.min_driver_version.clone(),
                min_count: i16::from(g.min_count),
                dev_mode_refused: !g.dev_mode_allowed,
            };
            occam_shared::policy_rules::gpu_policy_of(&columns)
                .map_err(|e| unusable(format!("holds a GPU part this build refuses: {e}")))?
                .ok_or_else(|| unusable("has a GPU part that applies nothing".to_owned()))
        })
        .transpose()?;
    Ok(PolicyRules {
        tee_types,
        mrenclave: signable.mrenclave.clone(),
        mrsigner: signable.mrsigner.clone(),
        min_isvsvn: Some(i32::from(signable.min_isvsvn)),
        tcb_policy,
        gpu,
        require_measured_root: signable.require_measured_root,
        tcb_posture: signable.tcb_posture.clone(),
    })
}

/// The TCB posture requirement of a `policies` row (TCB-POSTURE P8), through
/// `TcbPostureRequirement::from_columns`, the one reading the signed-set
/// loader and api-gw's write share: a pair it refuses is an internal error,
/// never a requirement dropped.
fn tcb_posture_of_row(
    row: &sqlx::postgres::PgRow,
) -> Result<occam_shared::tcb_posture_requirement::TcbPostureRequirement, PolicyError> {
    use sqlx::Row;
    let mode: String = row
        .try_get("tcb_posture_required")
        .map_err(|e| PolicyError::Internal(anyhow::anyhow!("policies.tcb_posture_required: {e}")))?;
    let advisories: Vec<String> = row
        .try_get("tcb_posture_advisories")
        .map_err(|e| PolicyError::Internal(anyhow::anyhow!("policies.tcb_posture_advisories: {e}")))?;
    occam_shared::tcb_posture_requirement::TcbPostureRequirement::from_columns(&mode, &advisories).map_err(|e| {
        PolicyError::Internal(anyhow::anyhow!("policies holds a TCB posture requirement this build refuses: {e}"))
    })
}

/// The GPU part of a `policies` row, `None` without one: the one reading
/// `occam_shared::policy_rules::gpu_policy_of` (lot B300-07/08), which `get`
/// and `evaluate` share with the signed-set loader.
///
/// The writer of these columns is `api-gw`. Until that lot each read path
/// dropped a model it did not know (`filter_map`), which shortened the
/// allowed list and so widened the policy (C-24), and read the GPU part under
/// `gpu_required` alone (C-01). A stored value this build cannot read is now
/// an error naming it, never an entry skipped.
fn gpu_policy_of_row(row: &sqlx::postgres::PgRow) -> Result<Option<GpuPolicySpec>, PolicyError> {
    let columns = occam_shared::policy_rules::GpuColumns::from_row(row)
        .map_err(|e| PolicyError::Internal(anyhow::anyhow!("policies: its GPU columns: {e}")))?;
    occam_shared::policy_rules::gpu_policy_of(&columns)
        .map_err(|e| PolicyError::Internal(anyhow::anyhow!("policies holds a GPU part this build refuses: {e}")))
}

/// `gpu_constrained` as a spec stores it: a GPU part that does not require a
/// GPU (lot B300-07/08, D4).
fn gpu_constrained_of(spec: &occam_shared::PolicySpec) -> bool {
    spec.gpu_policy.as_ref().is_some_and(|g| !g.required)
}

/// `gpu_min_count` as a spec stores it, `0` without a GPU part.
fn gpu_min_count_of(spec: &occam_shared::PolicySpec) -> i16 {
    spec.gpu_policy.as_ref().map_or(0, |g| i16::from(g.min_count))
}

/// `gpu_dev_mode_refused` as a spec stores it, the default without a GPU part.
fn gpu_dev_mode_refused_of(spec: &occam_shared::PolicySpec) -> bool {
    spec.gpu_policy
        .as_ref()
        .map_or(occam_shared::default_gpu_dev_mode_refused(), |g| g.dev_mode_refused)
}

#[cfg(test)]
mod tests {
    use super::*;
    use occam_shared::GpuIsolationKind;

    // ── S-EVALROW (the security assessment of 2026-11-10) ──────────────────
    //
    // The signed path judges the policy the tenant signed, every rule read
    // from the verified `SignablePolicy` (`rules_of_signable`), never a row
    // read again. These run without a database: `judge` reads none unless a
    // policy requires a measured root, and a pool that is never reached is
    // enough for the others. `pg_integration`'s
    // `s_evalrow_the_signed_route_judges_the_signed_policy_not_the_row`
    // drives the real handler against a row that answers otherwise.

    /// A store whose pool dials 127.0.0.1:1, refused at once: `judge`
    /// reaches it only for a measured root.
    fn s_evalrow_store() -> PgPolicyStore {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(250))
            .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
            .expect("a connection string that is never reached");
        PgPolicyStore::new(pool, Arc::new(occam_shared::kms_client::MockKmsClient::new()))
    }

    fn s_evalrow_signed(tcb_policy: &str) -> occam_shared::policy_set::SignablePolicy {
        occam_shared::policy_set::SignablePolicy {
            name: "signed".to_owned(),
            tee_types: vec!["SEV_SNP".to_owned()],
            mrenclave: vec![Measurement::from([0x5E_u8; 48])],
            mrsigner: vec![],
            min_isvsvn: 0,
            tcb_policy: tcb_policy.to_owned(),
            attestation_ttl_secs: 3600,
            cert_ttl_secs: 14_400,
            ..occam_shared::policy_set::SignablePolicy::default()
        }
    }

    fn s_evalrow_result(tcb_status: occam_shared::TcbStatus) -> VerificationResult {
        VerificationResult {
            tee_type: TeeType::SevSnp,
            mrenclave: Measurement::from([0x5E_u8; 48]),
            mrsigner: Measurement::from([0x00_u8; 48]),
            isvsvn: 3,
            tcb_status,
            gpu_facts: vec![],
            tcb_posture: None,
        }
    }

    async fn s_evalrow_judge(
        signable: &occam_shared::policy_set::SignablePolicy,
        result: &VerificationResult,
    ) -> PolicyResult {
        s_evalrow_store()
            .evaluate_signed(Uuid::new_v4(), Uuid::new_v4(), signable, result)
            .await
            .expect("judged")
    }

    /// The review of 2026-12-05: the in-memory store is the tests' alone,
    /// and it gives the verdict this store gives on a policy's TCB posture
    /// requirement. A policy requiring `current` (or naming an advisory) and
    /// a result carrying no posture: both refuse, with the one judgement's
    /// sentence; `none` and `report` refuse nothing in either.
    ///
    /// To watch it fail: take the `tcb_posture_requirement::refusal` call
    /// out of `policy::PolicyStore::evaluate`.
    #[tokio::test]
    async fn the_in_memory_store_is_test_only_and_judges_the_posture_as_this_one() {
        use occam_shared::tcb_posture_requirement::{TcbPostureRequirement as R, REFUSAL_PREFIX};
        let tenant = Uuid::new_v4();
        let result = s_evalrow_result(occam_shared::TcbStatus::UpToDate);
        assert!(result.tcb_posture.is_none(), "a result with no posture");
        let memory = crate::policy::PolicyStore::new(occam_shared::kms_client::MockKmsClient::new());
        for (i, requirement) in
            [R::None, R::Current, R::Advisories(vec!["AMD-SB-3059".to_owned()]), R::Report(Vec::new())]
                .into_iter()
                .enumerate()
        {
            let mut signed = s_evalrow_signed("standard");
            signed.tcb_posture = requirement.clone();
            let production = s_evalrow_judge(&signed, &result).await;

            let spec = occam_shared::PolicySpec {
                name: format!("posture-{i}"),
                tee_types: vec![TeeType::SevSnp],
                mrenclave_whitelist: signed.mrenclave.clone(),
                mrsigner_whitelist: vec![],
                min_isvsvn: None,
                tcb_policy: TcbPolicy::Standard,
                attestation_ttl_secs: 3600,
                cert_ttl_secs: 14_400,
                require_split_secret: false,
                require_measured_root: false,
                gpu_policy: None,
            };
            let id = memory.create(tenant, &crate::policy::CreatePolicyRequest { spec }).await.expect("created").id;
            memory.require_posture(id, requirement.clone()).await;
            let in_memory = memory.evaluate(tenant, id, &result).await.expect("evaluated");

            assert_eq!(in_memory.pass, production.pass, "{requirement:?}: the two stores disagree");
            assert_eq!(in_memory.fail_reason, production.fail_reason, "{requirement:?}");
            assert_eq!(production.pass, !requirement.enforces(), "{requirement:?}: {:?}", production.fail_reason);
            if requirement.enforces() {
                assert!(in_memory.fail_reason.as_deref().is_some_and(|r| r.starts_with(REFUSAL_PREFIX)));
            }
        }
        // Not in the service's binary: the store, its impl and its evaluator
        // are behind `#[cfg(test)]`.
        let flat = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
        let policy = flat(include_str!("policy.rs"));
        assert!(policy.contains("#[cfg(test)] #[derive(Debug)] pub struct PolicyStore<K: KmsClient>"));
        assert!(policy.contains("#[cfg(test)] impl<K: KmsClient> PolicyStore<K>"));
        assert_eq!(policy.matches("impl<K: KmsClient> PolicyStore<K>").count(), 1);
        assert!(flat(include_str!("dry_run.rs")).contains(
            "#[cfg(test)] #[allow(clippy::use_self)] // same reasoning as the impl above #[async_trait::async_trait] impl<K: KmsClient + Send + Sync> PolicyEvaluator for PolicyStore<K>"
        ));
        let main = include_str!("main.rs").split("#[cfg(test)]").next().unwrap_or_default().replace("PgPolicyStore", "");
        assert!(!main.contains("PolicyStore"), "main builds the PostgreSQL store only");
    }

    /// S-EVALROW: every rule of the signed policy is read from it, field by
    /// field, and the TCB policy is read by its spelling.
    #[test]
    fn s_evalrow_the_rules_are_the_signed_policys() {
        let mut signed = s_evalrow_signed("strict");
        signed.tee_types = vec!["TDX".to_owned(), "SEV_SNP".to_owned()];
        signed.mrsigner = vec![Measurement::from([0x51_u8; 48])];
        signed.min_isvsvn = 7;
        signed.require_measured_root = true;
        let rules = rules_of_signable(&signed).expect("read");
        assert_eq!(rules.tee_types, vec![TeeType::Tdx, TeeType::SevSnp]);
        assert_eq!(rules.mrenclave, signed.mrenclave);
        assert_eq!(rules.mrsigner, signed.mrsigner);
        assert_eq!(rules.min_isvsvn, Some(7));
        assert_eq!(rules.tcb_policy, TcbPolicy::Strict);
        assert!(rules.require_measured_root);
        assert!(rules.gpu.is_none());
        for (spelling, policy) in [
            ("strict", TcbPolicy::Strict),
            ("standard", TcbPolicy::Standard),
            ("permissive", TcbPolicy::Permissive),
        ] {
            assert_eq!(rules_of_signable(&s_evalrow_signed(spelling)).expect("read").tcb_policy, policy);
        }
    }

    /// S-EVALROW: the signed GPU part goes back through
    /// `policy_rules::gpu_policy_of`, its trailers read as the loader wrote
    /// them: `constrained_only` is a part that does not require a GPU,
    /// `dev_mode_allowed` the column negated.
    #[test]
    fn s_evalrow_the_signed_gpu_part_is_read_as_signed() {
        let mut signed = s_evalrow_signed("standard");
        signed.gpu = Some(occam_shared::policy_set::SignableGpu {
            allowed_models: vec!["B300".to_owned()],
            cc_mode_required: true,
            min_driver_version: Some("595.58.03".to_owned()),
            allowed_firmware_versions: vec!["97.10.64.00.0A".to_owned()],
            isolation_modes: vec!["multi_gpu".to_owned()],
            co_attestation_required: true,
            spdm_required: true,
            dev_mode_allowed: false,
            min_count: 8,
            constrained_only: false,
        });
        let gpu = rules_of_signable(&signed).expect("read").gpu.expect("a GPU part");
        assert!(gpu.required);
        assert_eq!(gpu.allowed_models, vec![occam_shared::GpuModel::B300]);
        assert!(gpu.cc_mode_required);
        assert_eq!(gpu.min_driver_version.as_deref(), Some("595.58.03"));
        assert_eq!(gpu.allowed_firmware_versions, vec!["97.10.64.00.0A".to_owned()]);
        assert_eq!(gpu.isolation_modes, vec![GpuIsolationKind::MultiGpu]);
        assert_eq!(gpu.min_count, 8);
        assert!(gpu.dev_mode_refused);

        let g = signed.gpu.as_mut().expect("the part");
        g.constrained_only = true;
        g.dev_mode_allowed = true;
        let gpu = rules_of_signable(&signed).expect("read").gpu.expect("a GPU part");
        assert!(!gpu.required, "a constrained-only part requires no GPU");
        assert!(!gpu.dev_mode_refused);
    }

    /// S-EVALROW: a signed value this build cannot read fails closed, an
    /// error and never a rule dropped or defaulted; a retired policy decides
    /// nothing.
    #[test]
    fn s_evalrow_an_unreadable_signed_policy_fails_closed() {
        let mut retired = s_evalrow_signed("strict");
        retired.retired = true;
        let mut tee = s_evalrow_signed("strict");
        tee.tee_types = vec!["SGX".to_owned()];
        let mut gpu = s_evalrow_signed("strict");
        gpu.gpu = Some(occam_shared::policy_set::SignableGpu {
            allowed_models: vec!["H100".to_owned()],
            ..occam_shared::policy_set::SignableGpu::default()
        });
        for (what, signed) in [
            ("retired", retired),
            ("unknown TEE type", tee),
            ("unknown TCB policy", s_evalrow_signed("lenient")),
            ("unknown GPU model", gpu),
        ] {
            assert!(rules_of_signable(&signed).is_err(), "{what} admitted");
        }
    }

    /// S-EVALROW: the verdict follows the signed TCB policy: a result
    /// `SwHardeningNeeded` passes `standard` and `permissive`, and `strict`
    /// refuses it with the evaluator's own sentence.
    #[tokio::test]
    async fn s_evalrow_the_verdict_is_the_signed_tcb_policys() {
        let result = s_evalrow_result(occam_shared::TcbStatus::SwHardeningNeeded);
        let strict = s_evalrow_judge(&s_evalrow_signed("strict"), &result).await;
        assert!(!strict.pass);
        assert_eq!(strict.fail_reason.as_deref(), Some("TCB status not acceptable per policy"));
        for lenient in ["standard", "permissive"] {
            let outcome = s_evalrow_judge(&s_evalrow_signed(lenient), &result).await;
            assert!(outcome.pass, "{lenient}: {outcome:?}");
        }
    }

    /// S-EVALROW: each other signed rule decides: the TEE types, the MRSIGNER
    /// list, the minimum ISV SVN, the GPU part and `require_measured_root`
    /// (refused here because the pool never answers: the measured root is
    /// then not verified).
    #[tokio::test]
    async fn s_evalrow_every_signed_rule_decides() {
        let result = s_evalrow_result(occam_shared::TcbStatus::UpToDate);
        assert!(s_evalrow_judge(&s_evalrow_signed("strict"), &result).await.pass, "the control");

        let mut tee = s_evalrow_signed("strict");
        tee.tee_types = vec!["TDX".to_owned()];
        let mut signer = s_evalrow_signed("strict");
        signer.mrsigner = vec![Measurement::from([0x51_u8; 48])];
        let mut svn = s_evalrow_signed("strict");
        svn.min_isvsvn = 4;
        let mut gpu = s_evalrow_signed("strict");
        gpu.gpu = Some(occam_shared::policy_set::SignableGpu {
            allowed_models: vec!["B300".to_owned()],
            min_count: 8,
            ..occam_shared::policy_set::SignableGpu::default()
        });
        let mut root = s_evalrow_signed("strict");
        root.require_measured_root = true;
        for (signed, reason) in [
            (tee, "TEE type not allowed by policy"),
            (signer, "MRSIGNER not in whitelist"),
            (svn, "ISV SVN below minimum required"),
            (gpu, "GPU required by policy but no GPU report provided"),
            (root, occam_shared::measured_root::NOT_VERIFIED),
        ] {
            let outcome = s_evalrow_judge(&signed, &result).await;
            assert!(!outcome.pass, "{reason}: passed");
            let written = outcome.fail_reason.unwrap_or_default();
            assert!(written.starts_with(reason), "{reason}: {written}");
        }
    }

    /// S-TDXMROWNER (the core security audit of 2026-12-12): a TDX result's
    /// `mrsigner` is its MROWNER, which the host chooses, so a policy whose
    /// only list is MRSIGNER admits no TDX result, a composite whose CPU half
    /// is TDX included, even when MROWNER matches; in both stores. What
    /// passed before still passes: a TDX policy listing the TD measurement
    /// (with or without an MRSIGNER list) and an SEV-SNP policy on MRSIGNER
    /// alone.
    ///
    /// To watch it fail: take the `tdx_signer_alone_refusal` call out of
    /// `verdict`.
    #[tokio::test]
    async fn s_tdxmrowner_a_tdx_result_is_never_admitted_on_mrowner_alone() {
        let td = Measurement::from([0x7D_u8; 48]);
        let owner = Measurement::from([0x0E_u8; 48]);
        let result = |tee_type: TeeType| VerificationResult {
            tee_type,
            mrenclave: td.clone(),
            mrsigner: owner.clone(),
            isvsvn: 0,
            tcb_status: occam_shared::TcbStatus::UpToDate,
            gpu_facts: vec![],
            tcb_posture: None,
        };
        let policy = |tee_type: &str, mrenclave: Vec<Measurement>, mrsigner: Vec<Measurement>| {
            occam_shared::policy_set::SignablePolicy {
                tee_types: vec![tee_type.to_owned()],
                mrenclave,
                mrsigner,
                ..s_evalrow_signed("standard")
            }
        };

        for (tee, name) in [(TeeType::Tdx, "TDX"), (TeeType::TdxWithNvidiaGpu, "TDX_WITH_NVIDIA_GPU")] {
            let owner_alone = s_evalrow_judge(&policy(name, vec![], vec![owner.clone()]), &result(tee)).await;
            assert!(!owner_alone.pass, "{name}: admitted on its MROWNER alone");
            assert_eq!(
                owner_alone.fail_reason.as_deref(),
                Some(occam_shared::policy_rules::TDX_SIGNER_ALONE_REFUSAL),
                "{name}"
            );
            for (what, mrsigner) in [("measurement", vec![]), ("measurement and owner", vec![owner.clone()])] {
                let listed = s_evalrow_judge(&policy(name, vec![td.clone()], mrsigner), &result(tee)).await;
                assert!(listed.pass, "{name} on its {what}: {listed:?}");
            }
        }
        let snp = s_evalrow_judge(&policy("SEV_SNP", vec![], vec![owner.clone()]), &result(TeeType::SevSnp)).await;
        assert!(snp.pass, "SEV-SNP on its ID key digest alone: {snp:?}");

        // The in-memory store gives the same verdict, by the same function.
        let tenant = Uuid::new_v4();
        let memory = crate::policy::PolicyStore::new(occam_shared::kms_client::MockKmsClient::new());
        let spec = occam_shared::PolicySpec {
            name: "tdx-owner-alone".to_owned(),
            tee_types: vec![TeeType::Tdx],
            mrenclave_whitelist: vec![],
            mrsigner_whitelist: vec![owner.clone()],
            min_isvsvn: None,
            tcb_policy: TcbPolicy::Standard,
            attestation_ttl_secs: 3600,
            cert_ttl_secs: 14_400,
            require_split_secret: false,
            require_measured_root: false,
            gpu_policy: None,
        };
        let id = memory.create(tenant, &crate::policy::CreatePolicyRequest { spec }).await.expect("created").id;
        let in_memory = memory.evaluate(tenant, id, &result(TeeType::Tdx)).await.expect("evaluated");
        assert!(!in_memory.pass, "the in-memory store admitted a TDX result on its MROWNER alone");
        assert_eq!(in_memory.fail_reason.as_deref(), Some(occam_shared::policy_rules::TDX_SIGNER_ALONE_REFUSAL));
    }

    /// A posture of `verdict` naming each `(id, status)`, as the verifier
    /// answers one (TCB-POSTURE P8).
    fn p8_posture(
        verdict: occam_shared::tcb_baseline::PostureVerdict,
        advisories: &[(&str, occam_shared::tcb_baseline::AdvisoryStatus)],
    ) -> occam_shared::tcb_baseline::TcbPosture {
        occam_shared::tcb_baseline::TcbPosture {
            baseline: Some(occam_shared::tcb_baseline::BaselineRef { revision: 2, digest: "ab".repeat(32) }),
            generation: Some("Turin".to_owned()),
            platform: None,
            level: occam_shared::tcb_baseline::LEVEL_COMMITTED_LAUNCH_SIGNING.to_owned(),
            verdict,
            advisories: advisories
                .iter()
                .map(|(id, status)| occam_shared::tcb_baseline::AdvisoryPosture {
                    id: (*id).to_owned(),
                    status: *status,
                    missing: None,
                    of_interest: false,
                })
                .collect(),
        }
    }

    /// TCB-POSTURE P8: the signed requirement is read from the signed policy
    /// and judged: `none` never reads the posture, `current` admits only a
    /// `current` posture, named advisories only each listed `met`; every
    /// refusal has the code `tcb_posture_behind`.
    ///
    /// To watch it fail: drop the posture check from `judge`, or read
    /// `TcbPostureRequirement::None` in `rules_of_signable`.
    #[tokio::test]
    async fn tcb_posture_p8_the_signed_requirement_decides() {
        use occam_shared::tcb_baseline::{AdvisoryStatus as S, PostureVerdict as V};
        use occam_shared::tcb_posture_requirement::TcbPostureRequirement as R;
        let with = |req: R| {
            let mut signed = s_evalrow_signed("standard");
            signed.tcb_posture = req;
            signed
        };
        let result_with = |posture: Option<occam_shared::tcb_baseline::TcbPosture>| {
            let mut result = s_evalrow_result(occam_shared::TcbStatus::NotPublished);
            result.tcb_posture = posture;
            result
        };
        let behind = Some(p8_posture(V::Behind, &[("AMD-SB-3059", S::Behind)]));
        let current = Some(p8_posture(V::Current, &[("AMD-SB-3059", S::Met)]));
        let named = R::Advisories(vec!["AMD-SB-3059".to_owned()]);
        for (req, posture, pass) in [
            (R::None, behind.clone(), true),
            (R::None, None, true),
            (R::Current, current.clone(), true),
            (R::Current, behind.clone(), false),
            (R::Current, Some(p8_posture(V::Unknown, &[])), false),
            (R::Current, None, false),
            (named.clone(), current.clone(), true),
            (named.clone(), Some(p8_posture(V::Behind, &[("AMD-SB-3059", S::Met), ("AMD-SB-7", S::Behind)])), true),
            (named.clone(), behind.clone(), false),
            (named.clone(), Some(p8_posture(V::Unknown, &[("AMD-SB-3059", S::NoValue)])), false),
            (named.clone(), Some(p8_posture(V::Current, &[])), false),
            (named.clone(), None, false),
        ] {
            let outcome = s_evalrow_judge(&with(req.clone()), &result_with(posture.clone())).await;
            assert_eq!(outcome.pass, pass, "{req:?} on {posture:?}: {:?}", outcome.fail_reason);
            if !pass {
                let reason = outcome.fail_reason.unwrap_or_default();
                assert_eq!(
                    occam_shared::fail_code::classify(&reason),
                    occam_shared::fail_code::FailCode::TcbPostureBehind,
                    "{reason}"
                );
            }
        }
        assert_eq!(rules_of_signable(&with(named.clone())).expect("read").tcb_posture, named);
    }

    /// TCB-POSTURE P8b: a signed `report` requirement never refuses: every
    /// posture `current` or the named advisories would refuse passes, and the
    /// answer carries the outcome (met or not, the same sentence the
    /// enforcing requirement refuses with), on a refusal for another reason
    /// too; an enforcing requirement and `none` carry none.
    ///
    /// To watch it fail: drop the `compliance` line of `judge`, or judge
    /// `Report` with `refusal`'s enforcement.
    #[tokio::test]
    async fn tcb_posture_p8b_a_report_requirement_passes_and_records() {
        use occam_shared::tcb_baseline::{AdvisoryStatus as S, PostureVerdict as V};
        use occam_shared::tcb_posture_requirement::TcbPostureRequirement as R;
        let with = |req: R| {
            let mut signed = s_evalrow_signed("standard");
            signed.tcb_posture = req;
            signed
        };
        let result_with = |posture: Option<occam_shared::tcb_baseline::TcbPosture>| {
            let mut result = s_evalrow_result(occam_shared::TcbStatus::NotPublished);
            result.tcb_posture = posture;
            result
        };
        let behind = Some(p8_posture(V::Behind, &[("AMD-SB-3059", S::Behind)]));
        let current = Some(p8_posture(V::Current, &[("AMD-SB-3059", S::Met)]));
        for (reported, enforced) in [
            (R::Report(Vec::new()), R::Current),
            (R::Report(vec!["AMD-SB-3059".to_owned()]), R::Advisories(vec!["AMD-SB-3059".to_owned()])),
        ] {
            for posture in [behind.clone(), current.clone(), Some(p8_posture(V::Unknown, &[])), None] {
                let enforcing = s_evalrow_judge(&with(enforced.clone()), &result_with(posture.clone())).await;
                let outcome = s_evalrow_judge(&with(reported.clone()), &result_with(posture.clone())).await;
                assert!(outcome.pass, "{reported:?} refused {posture:?}: {:?}", outcome.fail_reason);
                assert_eq!(outcome.fail_reason, None);
                let recorded = outcome.posture_compliance.expect("report records an outcome");
                assert_eq!(recorded.met, enforcing.pass, "{reported:?} on {posture:?}");
                assert_eq!(recorded.reason, enforcing.fail_reason, "the enforcing refusal's sentence");
                assert_eq!(enforcing.posture_compliance, None, "an enforcing requirement records none");
            }
        }
        let refused = {
            let mut result = result_with(behind.clone());
            result.tee_type = TeeType::Tdx;
            s_evalrow_judge(&with(R::Report(Vec::new())), &result).await
        };
        assert!(!refused.pass, "another rule still refuses");
        assert!(refused.posture_compliance.is_some_and(|c| !c.met), "and the outcome rides with the refusal");
        let none = s_evalrow_judge(&with(R::None), &result_with(behind)).await;
        assert!(none.pass && none.posture_compliance.is_none());
    }

    /// TCB-POSTURE P8: the row path reads the two columns through the one
    /// reading, selected by `evaluate`, and a pair it refuses is an error,
    /// never a requirement dropped. Read in the source: a `PgRow` is made by
    /// a database (the `pg_integration` test of the shared loader runs it).
    #[test]
    fn tcb_posture_p8_the_row_path_reads_the_requirement() {
        let source = include_str!("pg_store.rs").replace("\r\n", "\n");
        let evaluate = &source[source.find("    pub async fn evaluate(\n").expect("evaluate")..];
        let evaluate = &evaluate[..evaluate.find("\n    }\n").expect("its end")];
        assert!(evaluate.contains("name, retired_at, tcb_posture_required, tcb_posture_advisories \\"));
        assert!(evaluate.contains("tcb_posture: tcb_posture_of_row(&row)?,"));
        let reader = &source[source.find("fn tcb_posture_of_row(").expect("the reader")..];
        let reader = &reader[..reader.find("\n}\n").expect("its end")];
        assert!(reader.contains("TcbPostureRequirement::from_columns(&mode, &advisories)"));
        assert!(!reader.contains("unwrap_or"), "a refused pair defaulted");
    }

    /// Fable audit of 2026-11-01 (F-EMPTYLIST): the listing a database
    /// failure interrupts is `database_unavailable` (a 503 by
    /// `policy_error_to_response`), never an empty list, and a tenant's
    /// region that cannot be read stops the read instead of naming no key.
    /// Read in the source: the store needs a database.
    #[test]
    fn the_listing_is_never_an_empty_list_on_a_failed_read() {
        let source = include_str!("pg_store.rs").replace("\r\n", "\n");
        let production = source.split("\n#[cfg(test)]\nmod tests {").next().expect("the production code");
        let list = production
            .split("pub async fn list(&self, tenant_id: Uuid)")
            .nth(1)
            .and_then(|rest| rest.split("\n    }\n").next())
            .expect("list is in the file");
        assert!(list.contains("crate::refusals::database_unavailable()"), "a failed listing not a 503");
        assert!(!list.contains("unwrap_or_default"), "a failed listing read as empty");
        assert_eq!(
            production
                .matches(concat!(".map_err(|_| crate::refusals::database_unavailable())?\n", "            .unwrap_or_default();"))
                .count(),
            4,
            "a tenant's region unread taken for none"
        );
        assert!(crate::refusals::is_database_unavailable(&crate::refusals::database_unavailable()));
    }

    /// The production reader, on both sides of the cutover of 2026-09-28: a
    /// format-3 row keeps a 48-byte SEV-SNP measurement whole, and a row in
    /// format 2 - the 32-byte concatenation, all a policy could hold before -
    /// reads as 32-byte digests, which the evaluator's exact comparison never
    /// matches against a 48-byte measurement.
    /// SGX was removed on 2026-10-02: a stored `SGX` is an unknown TEE type
    /// and reads as nothing, while every supported spelling still reads.
    #[test]
    fn a_stored_sgx_is_an_unknown_tee_type() {
        assert_eq!(parse_tee_type("SGX"), None);
        assert_eq!(parse_tee_type("TDX"), Some(TeeType::Tdx));
        assert_eq!(parse_tee_type("SEV_SNP"), Some(TeeType::SevSnp));
    }

    #[test]
    fn a_format_3_whitelist_keeps_48_bytes_and_a_format_2_one_matches_no_snp_measurement() {
        let snp = Measurement::from_bytes(&[0xAB; 48]).unwrap();
        let short = Measurement::from_bytes(&[0xCD; 32]).unwrap();
        let stored = occam_shared::policy_whitelist::serialize(&[snp.clone(), short.clone()]);
        let read = occam_shared::policy_whitelist::deserialize(
            &stored,
            WHITELIST_FORMAT_ENCRYPTED,
        )
        .unwrap();
        assert_eq!(read, vec![snp.clone(), short]);
        assert_eq!(read[0].len(), 48);
        assert_eq!(WHITELIST_FORMAT_ENCRYPTED, 3, "every write is format 3");

        // What a pre-cutover row holds for that image: its first 32 bytes.
        let legacy = occam_shared::policy_whitelist::deserialize(
            &[0xAB; 32],
            occam_shared::policy_whitelist::FORMAT_BOTH_ENCRYPTED,
        )
        .unwrap();
        assert_eq!(legacy.len(), 1);
        assert!(!legacy.contains(&snp), "a 32-byte prefix must not match");
    }

    /// A store whose pool is never connected: `resealed_whitelists` executes
    /// no SQL, only KMS calls against a double that really encrypts.
    fn a_lazy_store() -> PgPolicyStore {
        let pool = PgPool::connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
            .expect("a lazy pool parses its URL and connects to nothing");
        PgPolicyStore::new(
            pool,
            Arc::new(occam_shared::kms_client::EncryptingMockKmsClient::new()),
        )
    }

    /// A policy the tenant could sign, with these two lists.
    fn signable(
        mrenclave: Vec<Measurement>,
        mrsigner: Vec<Measurement>,
    ) -> occam_shared::policy_set::SignablePolicy {
        occam_shared::policy_set::SignablePolicy {
            name: "legacy".to_owned(),
            tee_types: vec!["TDX".to_owned()],
            mrenclave,
            mrsigner,
            min_isvsvn: 0,
            tcb_policy: "standard".to_owned(),
            require_split_secret: true,
            require_measured_root: false,
            retired: false,
            attestation_ttl_secs: 3600,
            cert_ttl_secs: 14_400,
            gpu: None,
            k8s_allowlist: Vec::new(),
            tcb_posture: occam_shared::tcb_posture_requirement::TcbPostureRequirement::None,
        }
    }

    /// A write to a retired policy is refused with the shared sentence; one
    /// in force is writable, and an absent one is not found.
    #[test]
    fn a_retired_policy_is_not_writable_and_one_in_force_is() {
        let id = Uuid::new_v4();
        assert!(writable_verdict(id, Some(("prod".to_owned(), None))).is_ok());
        assert!(matches!(
            writable_verdict(id, None),
            Err(PolicyError::NotFound { policy_id }) if policy_id == id
        ));
        let refused = writable_verdict(id, Some(("prod".to_owned(), Some(Utc::now()))))
            .expect_err("a retired policy is not writable");
        let reason = crate::refusals::retired_reason(&refused).expect("the retirement refusal");
        assert!(occam_shared::policy_retirement::is_retirement_refusal(&reason), "{reason}");
    }

    /// A retired policy fails every evaluation with the shared sentence; one
    /// in force is left to the checks that follow (2026-10-05).
    #[test]
    fn a_retired_policy_fails_the_evaluation_and_one_in_force_does_not() {
        let id = Uuid::new_v4();
        assert!(retired_result(id, "prod", None).is_none());
        let refused = retired_result(id, "prod", Some(Utc::now())).expect("retired refuses");
        assert!(!refused.pass);
        assert_eq!(refused.policy_id, id);
        let reason = refused.fail_reason.expect("a reason");
        assert!(occam_shared::policy_retirement::is_retirement_refusal(&reason), "{reason}");
    }

    /// Known gap 06, without a database: a format-1 row rewritten by the job
    /// reads, in the format it is written in, as the same lists - so the
    /// signed digest over them is the same - and its MRSIGNER column is no
    /// longer the plaintext.
    #[tokio::test]
    async fn a_resealed_format_one_row_reads_as_the_same_lists() {
        const REGION: &str = "eu-west-gra";
        let store = a_lazy_store();
        let tenant = Uuid::new_v4();
        let policy = Uuid::new_v4();
        let mrenclave_plain = [[0x0A_u8; 32], [0x0B_u8; 32]].concat();
        let mrsigner_plain = [0x0C_u8; 32].to_vec();
        // Its MRENCLAVE list bound to its row: since S-DBAD's closure an
        // unbound one is refused, and the job leaves such a row as it is
        // (below). Production held no format-1 row at the closure.
        let row = column_binding::tenant_row(tenant, policy);
        let unbound = occam_shared::tenant_crypto::seal(store.kms(), tenant, REGION, &mrenclave_plain)
            .await
            .expect("sealing succeeds");
        assert!(store
            .resealed_whitelists(tenant, policy, REGION, &unbound, &mrsigner_plain)
            .await
            .is_err(), "an unbound MRENCLAVE list was opened to be re-sealed");
        let mrenclave_stored =
            column_binding::seal_for_tenant(store.kms(), tenant, REGION, MRENCLAVE_COLUMN, &row, &mrenclave_plain)
                .await
                .expect("sealing succeeds");
        let legacy = occam_shared::policy_whitelist::FORMAT_MRSIGNER_PLAINTEXT;

        let before_mrenclave = store
            .decrypt_mrenclave_whitelist(tenant, policy, MRENCLAVE_COLUMN, REGION, &mrenclave_stored, legacy)
            .await
            .expect("format 1 reads");
        let before_mrsigner = store
            .read_whitelist(tenant, policy, MRSIGNER_COLUMN, REGION, &mrsigner_plain, legacy)
            .await
            .expect("format 1 reads");

        let (mrenclave_new, mrsigner_new) = store
            .resealed_whitelists(tenant, policy, REGION, &mrenclave_stored, &mrsigner_plain)
            .await
            .expect("re-sealing succeeds");
        assert_ne!(mrsigner_new, mrsigner_plain, "the MRSIGNER list is still in the clear");

        let after_mrenclave = store
            .decrypt_mrenclave_whitelist(
                tenant,
                policy,
                MRENCLAVE_COLUMN,
                REGION,
                &mrenclave_new,
                WHITELIST_FORMAT_ENCRYPTED,
            )
            .await
            .expect("the current format reads");
        let after_mrsigner = store
            .read_whitelist(tenant, policy, MRSIGNER_COLUMN, REGION, &mrsigner_new, WHITELIST_FORMAT_ENCRYPTED)
            .await
            .expect("the current format reads");
        assert_eq!(after_mrenclave, before_mrenclave);
        assert_eq!(after_mrsigner, before_mrsigner);
        assert_eq!(before_mrenclave.len(), 2);
        let digest_before =
            occam_shared::policy_set::policy_digest(&signable(before_mrenclave, before_mrsigner))
                .expect("the policy encodes");
        let digest_after =
            occam_shared::policy_set::policy_digest(&signable(after_mrenclave, after_mrsigner))
                .expect("the policy encodes");
        assert_eq!(digest_after, digest_before, "the signed digest moved");
    }

    /// An empty MRSIGNER list stays an empty buffer, which every format
    /// reads as no entries.
    #[tokio::test]
    async fn an_empty_format_one_list_stays_empty() {
        const REGION: &str = "eu-west-gra";
        let store = a_lazy_store();
        let tenant = Uuid::new_v4();
        let policy = Uuid::new_v4();
        let row = column_binding::tenant_row(tenant, policy);
        let mrenclave_stored =
            column_binding::seal_for_tenant(store.kms(), tenant, REGION, MRENCLAVE_COLUMN, &row, &[0x0D_u8; 32])
                .await
                .expect("sealing succeeds");
        let (_, mrsigner_new) = store
            .resealed_whitelists(tenant, policy, REGION, &mrenclave_stored, &[])
            .await
            .expect("re-sealing succeeds");
        { let left = &mrsigner_new; assert!(left.is_empty(), "not empty: {left:?}"); }
    }

    const MRENCLAVE_COLUMN: column_binding::Column = column_binding::POLICIES_MRENCLAVE_WHITELIST;
    const MRSIGNER_COLUMN: column_binding::Column = column_binding::POLICIES_MRSIGNER_WHITELIST;

    /// S-DBAD: a list is sealed bound to its policy and its column. Moved to
    /// another policy of the same tenant, or to the other column of the same
    /// policy, it does not open; in its place it does.
    #[tokio::test]
    async fn a_whitelist_moved_to_another_policy_or_column_does_not_open() {
        const REGION: &str = "eu-west-gra";
        let store = a_lazy_store();
        let tenant = Uuid::new_v4();
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        let list = vec![Measurement::from_bytes(&[0x0E_u8; 48]).expect("a measurement")];
        let format = WHITELIST_FORMAT_ENCRYPTED;
        let sealed = store
            .encrypt_whitelist(tenant, a, MRENCLAVE_COLUMN, REGION, &list)
            .await
            .expect("sealed");
        assert!(occam_shared::kms_envelope::is_bound(&sealed), "sealed unbound");
        let back = store
            .decrypt_mrenclave_whitelist(tenant, a, MRENCLAVE_COLUMN, REGION, &sealed, format)
            .await
            .expect("opens in its place");
        assert_eq!(back, list);
        assert!(
            store
                .decrypt_mrenclave_whitelist(tenant, b, MRENCLAVE_COLUMN, REGION, &sealed, format)
                .await
                .is_err(),
            "opened in another policy"
        );
        assert!(
            store
                .read_whitelist(tenant, a, MRSIGNER_COLUMN, REGION, &sealed, format)
                .await
                .is_err(),
            "opened in the other column"
        );
    }

    /// The statements say what the note above `RESEAL_BATCH` says.
    #[test]
    fn the_reseal_statements_touch_only_format_one_policies() {
        assert_eq!(occam_shared::policy_whitelist::FORMAT_MRSIGNER_PLAINTEXT, 1);
        assert!(RESEAL_DUE_PER_TENANT.contains("WHERE whitelist_format = 1 GROUP BY tenant_id"));
        assert!(
            RESEAL_SELECT_BATCH
                .contains("WHERE whitelist_format = 1 AND tenant_id = ANY($1) AND id > $2"),
            "{RESEAL_SELECT_BATCH}"
        );
        assert!(RESEAL_SELECT_BATCH.ends_with("ORDER BY id LIMIT $3"));
        assert!(RESEAL_UPDATE.starts_with("UPDATE policies "));
        assert!(
            RESEAL_UPDATE.contains("whitelist_format = $6 WHERE id = $1 AND whitelist_format = 1"),
            "{RESEAL_UPDATE}"
        );
        assert!(RESEAL_UPDATE.contains(
            "AND mrenclave_whitelist_enc = $4 AND mrsigner_whitelist_enc = $5"
        ));
        assert!(!RESEAL_UPDATE.contains("updated_at"), "what the tenant wrote did not change");
        assert_eq!(RESEAL_BATCH, 100);
    }

    /// An entry names a count and never an entry.
    #[test]
    fn a_reseal_entry_names_the_count() {
        let d = reseal_details(2);
        assert!(d.starts_with("requested: seal the MRSIGNER whitelist of 2 polic"), "{d}");
        assert!(d.contains("whitelist_format 1 -> 3"), "{d}");
    }

    /// The job's UPDATE of `policies`, read from the GRANT line: a test run
    /// as the superuser cannot see a missing grant.
    #[test]
    fn policy_engine_may_update_policies() {
        let schema = occam_shared::schema_fixture::SCHEMA;
        assert!(occam_shared::schema_fixture::granted(schema, "occam_policy", "policies").contains("UPDATE"));
    }

    /// Lot B300-07/08: the three columns a spec stores, a constrained part
    /// included, and their defaults without a GPU part.
    #[test]
    fn a_spec_stores_its_gpu_switches() {
        let mut spec = occam_shared::PolicySpec {
            name: "p".to_owned(),
            tee_types: vec![occam_shared::TeeType::SevSnp],
            mrenclave_whitelist: vec![],
            mrsigner_whitelist: vec![],
            min_isvsvn: None,
            tcb_policy: TcbPolicy::Standard,
            attestation_ttl_secs: 3600,
            cert_ttl_secs: 14_400,
            require_split_secret: true,
            require_measured_root: false,
            gpu_policy: None,
        };
        assert!(!gpu_constrained_of(&spec));
        assert_eq!(gpu_min_count_of(&spec), 0);
        assert!(gpu_dev_mode_refused_of(&spec));
        spec.gpu_policy = Some(GpuPolicySpec {
            required: false,
            allowed_models: vec![],
            cc_mode_required: true,
            min_driver_version: None,
            allowed_firmware_versions: vec![],
            isolation_modes: vec![GpuIsolationKind::MultiGpu],
            co_attestation_required: true,
            spdm_required: true,
            min_count: 8,
            dev_mode_refused: false,
        });
        assert!(gpu_constrained_of(&spec));
        assert_eq!(gpu_min_count_of(&spec), 8);
        assert!(!gpu_dev_mode_refused_of(&spec));
    }

    /// Passes with an established root hash, refuses without one (or when it
    /// did not verify), and changes nothing for a policy that does not ask.
    #[test]
    fn the_measured_root_verdict_passes_only_with_an_established_root() {
        let id = Uuid::new_v4();
        let root = "2f1c0a9e8b7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a3928170615e4d3".to_owned();
        let with: Result<Option<String>, String> = Ok(Some(root));
        let without: Result<Option<String>, String> = Ok(None);
        let forged: Result<Option<String>, String> = Err("row MAC does not match".to_owned());

        assert!(measured_root_result(id, true, &with).is_none());
        let refused = measured_root_result(id, true, &without).expect("refused");
        assert!(!refused.pass);
        assert_eq!(refused.policy_id, id);
        assert_eq!(
            refused.fail_reason.as_deref(),
            Some(occam_shared::measured_root::NOT_ESTABLISHED)
        );
        assert!(measured_root_result(id, true, &forged).is_some_and(|r| !r.pass));

        for any in [&with, &without, &forged] {
            assert!(measured_root_result(id, false, any).is_none());
        }
    }

    /// An OKMS outage on the MAC key decides nothing (a 503); a key OKMS
    /// refuses is still a refusal of the policy.
    #[test]
    fn an_okms_outage_on_the_measured_root_is_a_503_and_not_a_refusal() {
        use occam_shared::whitelist_integrity::RootHashLookupError;
        use occam_shared::KmsError;
        let id = Uuid::new_v4();
        let outage: Result<Option<String>, RootHashLookupError> =
            Err(RootHashLookupError::Key(KmsError::Unavailable));
        let err = measured_root_outcome(id, true, &outage).expect_err("an outage decides nothing");
        assert!(crate::refusals::is_okms_unavailable(&err));
        let refused: Result<Option<String>, RootHashLookupError> =
            Err(RootHashLookupError::Key(KmsError::PermissionDenied { key_ref: "k".to_owned() }));
        let verdict = measured_root_outcome(id, true, &refused).expect("a refusal is a verdict");
        assert!(verdict.is_some_and(|r| !r.pass));
    }

    /// The failure that matters: one unreadable entry must not quietly
    /// shorten the allowed list, because a shorter list is a wider policy.
    /// Read since lot B300-07/08 by the shared `gpu_policy_of`, which `get`
    /// and `evaluate` call through `gpu_policy_of_row`; `mig` is one such
    /// entry since D3.
    #[test]
    fn an_unknown_mode_fails_the_read_instead_of_widening_the_policy() {
        use occam_shared::policy_rules::{gpu_policy_of, GpuColumns};
        for unknown in ["passthrough", "mig"] {
            let stored = GpuColumns {
                required: true,
                isolation_modes: Some(vec!["dedicated".to_owned(), unknown.to_owned()]),
                ..GpuColumns::default()
            };
            assert!(gpu_policy_of(&stored).is_err(), "{unknown}");
        }
    }
}

/// Round-trip tests against a real PostgreSQL, for the re-sealing job.
///
/// # Running them
///
/// ```sh
/// OCCAM_TEST_DATABASE_URL=postgres://postgres:PASSWORD@localhost:5432/occam \
///     cargo test -p occam-policy-engine --bins -- --ignored pg_integration
/// ```
///
/// The same arrangement as enrollment-svc's `pg_integration`: each test
/// creates its own schema, applies the reference DDL's `CREATE TABLE` and
/// `CREATE INDEX` statements into it and drops it afterwards; every test is
/// `#[ignore]`, and `it_actually_ran` fails when no database is configured, so
/// asking for them is a positive check.
#[cfg(test)]
mod pg_integration {
    use super::*;
    use sqlx::postgres::PgPoolOptions;

    const ENV_URL: &str = "OCCAM_TEST_DATABASE_URL";
    const SCHEMA: &str = occam_shared::schema_fixture::SCHEMA;
    /// The tenants' home region in these tests, and so their key region.
    const REGION: &str = "GRA";

    fn url() -> Option<String> {
        match std::env::var(ENV_URL) {
            Ok(u) if !u.trim().is_empty() => Some(u),
            _ => {
                println!("SKIPPED: {ENV_URL} is not set, so this test executed no SQL at all.");
                None
            }
        }
    }

    /// The statements worth applying: the one split of the reference schema
    /// the three crates' database tests share (`occam_shared::schema_fixture`).
    fn ddl() -> Vec<String> {
        occam_shared::schema_fixture::ddl(SCHEMA)
    }

    /// A pool whose `search_path` is a fresh schema, and that schema's name.
    async fn fixture(url: &str) -> (PgPool, String) {
        let schema = format!("occam_it_{}", Uuid::new_v4().simple());
        let admin = PgPoolOptions::new()
            .max_connections(1)
            .connect(url)
            .await
            .expect("the database accepts a connection");
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin)
            .await
            .expect("creating a schema");
        admin.close().await;

        let on_connect = schema.clone();
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .after_connect(move |conn, _meta| {
                let schema = on_connect.clone();
                Box::pin(async move {
                    sqlx::query(sqlx::AssertSqlSafe(format!("SET search_path TO {schema}, public")))
                        .execute(conn)
                        .await?;
                    Ok(())
                })
            })
            .connect(url)
            .await
            .expect("the database accepts a connection");

        // Prove the search_path took before applying anything, or the DDL
        // would land in the deployment's own schema.
        let current: (String,) = sqlx::query_as("SELECT current_schema()")
            .fetch_one(&pool)
            .await
            .expect("current_schema()");
        assert_eq!(current.0, schema, "search_path did not take - refusing to apply DDL");

        let statements = ddl();
        assert!(statements.len() > 30, "the allow-list found only {} statements", statements.len());
        for stmt in &statements {
            sqlx::query(sqlx::AssertSqlSafe(stmt.as_str()))
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("applying `{}...`: {e}", &stmt[..60.min(stmt.len())]));
        }
        (pool, schema)
    }

    async fn teardown(pool: PgPool, schema: &str) {
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA IF EXISTS {schema} CASCADE")))
            .execute(&pool)
            .await
            .expect("dropping the schema");
        pool.close().await;
    }

    async fn a_tenant(pool: &PgPool) -> Uuid {
        let id = Uuid::new_v4();
        let suffix = id.simple().to_string();
        sqlx::query(
            "INSERT INTO tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(id)
        .bind(format!("t-{suffix}"))
        .bind(REGION)
        .bind(format!("T_{suffix}_ENC"))
        .bind(format!("T_{suffix}_CA_PKI"))
        .execute(pool)
        .await
        .expect("the tenants INSERT matches the tenants table");
        id
    }

    /// A policy exactly as a write before 2026-09-10 left it: the MRENCLAVE
    /// list sealed, the MRSIGNER list in the clear, both 32-byte
    /// concatenations, and no `whitelist_format`, so the default (1) decides.
    async fn a_format_one_policy(
        pool: &PgPool,
        kms: &dyn KmsClient,
        tenant_id: Uuid,
        mrsigner_plain: &[u8],
    ) -> Uuid {
        let mrenclave_plain = [[0x0A_u8; 32], [0x0B_u8; 32]].concat();
        // Its MRENCLAVE list bound to the row (S-DBAD): an unbound one is
        // refused since the closure.
        let id = Uuid::new_v4();
        let mrenclave_enc = column_binding::seal_for_tenant(
            kms,
            tenant_id,
            REGION,
            column_binding::POLICIES_MRENCLAVE_WHITELIST,
            &column_binding::tenant_row(tenant_id, id),
            &mrenclave_plain,
        )
        .await
        .expect("sealing succeeds");
        sqlx::query(
            "INSERT INTO policies \
             (id, tenant_id, name, tee_types, mrenclave_whitelist_enc, mrsigner_whitelist_enc, \
              created_by) \
             VALUES ($1, $2, 'legacy', ARRAY['TDX'], $3, $4, 'test')",
        )
        .bind(id)
        .bind(tenant_id)
        .bind(&mrenclave_enc)
        .bind(mrsigner_plain)
        .execute(pool)
        .await
        .expect("the legacy INSERT executes");
        id
    }

    /// The MRSIGNER column and the format, as stored.
    async fn raw_policy(pool: &PgPool, id: Uuid) -> (Vec<u8>, Vec<u8>, i16) {
        sqlx::query_as(
            "SELECT mrenclave_whitelist_enc, mrsigner_whitelist_enc, whitelist_format \
             FROM policies WHERE id = $1",
        )
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("the policy is there")
    }

    fn a_kms() -> Arc<dyn KmsClient> {
        Arc::new(occam_shared::kms_client::EncryptingMockKmsClient::new())
    }

    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn it_actually_ran() {
        assert!(
            std::env::var(ENV_URL).is_ok_and(|u| !u.trim().is_empty()),
            "{ENV_URL} is not set: every other test in this module passes without executing SQL"
        );
    }

    /// Known gap 06: a format-1 policy is rewritten, its MRSIGNER column is
    /// no longer the plaintext, and what the tenant signs over it - the
    /// `SignablePolicy` `load_signable` builds and its digest - is identical
    /// before and after. A second run finds nothing.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn a_format_one_policy_is_resealed_and_its_signed_digest_does_not_move() {
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;
        let kms = a_kms();
        let store = PgPolicyStore::new(pool.clone(), Arc::clone(&kms));
        let tenant_id = a_tenant(&pool).await;
        let mrsigner_plain = [0x0C_u8; 32];
        let id = a_format_one_policy(&pool, &*kms, tenant_id, &mrsigner_plain).await;

        let before = occam_shared::policy_set_store::load_signable(&pool, &*kms, tenant_id, REGION)
            .await
            .expect("the format-1 policy loads");
        let (_, before_mrsigner, format) = raw_policy(&pool, id).await;
        assert_eq!(before_mrsigner, mrsigner_plain.to_vec());
        assert_eq!(format, occam_shared::policy_whitelist::FORMAT_MRSIGNER_PLAINTEXT);

        let outcome = store
            .reseal_plaintext_whitelists(&AuditClient::accept_all())
            .await
            .expect("the job runs");
        assert_eq!(outcome, ResealOutcome { resealed: 1, left: 0, tenants_refused: 0 });

        let (_, after_mrsigner, format) = raw_policy(&pool, id).await;
        assert_ne!(after_mrsigner, mrsigner_plain.to_vec(), "the MRSIGNER list is still in the clear");
        assert_eq!(format, WHITELIST_FORMAT_ENCRYPTED);

        let after = occam_shared::policy_set_store::load_signable(&pool, &*kms, tenant_id, REGION)
            .await
            .expect("the rewritten policy loads");
        assert_eq!(after, before, "what the tenant signs over changed");
        let digest = |p: &occam_shared::policy_set::SignablePolicy| {
            occam_shared::policy_set::policy_digest(p).expect("the policy encodes")
        };
        assert_eq!(digest(&after[0].1), digest(&before[0].1), "the signed digest moved");

        let detail = store.get(tenant_id, id).await.expect("the policy reads");
        assert_eq!(detail.mrsigner_whitelist_hex, vec!["0c".repeat(32)]);
        assert_eq!(detail.mrenclave_whitelist_hex, vec!["0a".repeat(32), "0b".repeat(32)]);

        let again = store
            .reseal_plaintext_whitelists(&AuditClient::accept_all())
            .await
            .expect("the job runs again");
        assert_eq!(again, ResealOutcome::default(), "nothing is left in the clear");

        teardown(pool, &schema).await;
    }

    /// A policy whose GPU part does not require a GPU (`gpu_constrained`,
    /// lot B300-07/08): `create` stores the switch, `get` reads the part back
    /// and `evaluate` applies it - a GPU in `devtools` mode is refused, none
    /// at all passes. Both reads go through `GpuColumns::from_row`, which the
    /// signed set's loader calls too, so a reader that dropped the switch
    /// would leave a part signed and never applied.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn a_constrained_policy_is_read_and_applied() {
        use crate::gpu_policy::{GpuCcMode, GpuFact};
        use occam_shared::{GpuModel, GpuPolicySpec, Measurement, PolicySpec, TcbPolicy, TcbStatus, TeeType};
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;
        let kms = a_kms();
        let store = PgPolicyStore::new(pool.clone(), Arc::clone(&kms));
        let tenant_id = a_tenant(&pool).await;
        let measurement = Measurement::from([0x5A_u8; 48]);
        let spec = PolicySpec {
            name: "hgx".to_owned(),
            tee_types: vec![TeeType::SevSnp],
            mrenclave_whitelist: vec![measurement.clone()],
            mrsigner_whitelist: vec![],
            min_isvsvn: None,
            tcb_policy: TcbPolicy::Standard,
            attestation_ttl_secs: 3600,
            cert_ttl_secs: 14_400,
            require_split_secret: true,
            require_measured_root: false,
            gpu_policy: Some(GpuPolicySpec {
                required: false,
                allowed_models: vec![GpuModel::B300],
                cc_mode_required: true,
                min_driver_version: None,
                allowed_firmware_versions: vec![],
                isolation_modes: vec![],
                co_attestation_required: true,
                spdm_required: true,
                min_count: 0,
                dev_mode_refused: true,
            }),
        };
        let created = store
            .create(tenant_id, &crate::policy::CreatePolicyRequest { spec })
            .await
            .expect("the policy is created");
        let (constrained,): (bool,) = sqlx::query_as("SELECT gpu_constrained FROM policies WHERE id = $1")
            .bind(created.id)
            .fetch_one(&pool)
            .await
            .expect("the row");
        assert!(constrained, "create stored no gpu_constrained");
        let detail = store.get(tenant_id, created.id).await.expect("the policy reads");
        let part = detail.gpu_policy.expect("get read the GPU part of a constrained row");
        assert!(!part.required);
        assert!(part.dev_mode_refused);

        let result = |gpu_facts: Vec<GpuFact>| crate::policy::VerificationResult {
            tee_type: TeeType::SevSnp,
            mrenclave: measurement.clone(),
            mrsigner: Measurement::from([0x00_u8; 48]),
            isvsvn: 0,
            tcb_status: TcbStatus::UpToDate,
            gpu_facts,
            tcb_posture: None,
        };
        let devtools = GpuFact {
            index: 0,
            model: Some(GpuModel::B300),
            cc_mode: Some(GpuCcMode::DevTools),
            driver_version: Some("595.58.03".to_owned()),
            vbios_version: Some("97.00.82.00.0F".to_owned()),
            tcb_status: TcbStatus::UpToDate,
        };
        let refused = store
            .evaluate(tenant_id, created.id, &result(vec![devtools]))
            .await
            .expect("evaluates");
        assert!(!refused.pass, "the constrained part was not applied");
        assert!(
            refused.fail_reason.as_deref().is_some_and(|r| r.contains("devtools")),
            "{:?}",
            refused.fail_reason
        );
        let none = store.evaluate(tenant_id, created.id, &result(vec![])).await.expect("evaluates");
        assert!(none.pass, "a constrained policy without a minimum requires no GPU: {:?}", none.fail_reason);

        teardown(pool, &schema).await;
    }

    /// B300-13b, against the database: a required GPU part stored by
    /// `create`, read back by `evaluate`, judges the GPUs the request
    /// carries, converted by `gpu_policy::facts_of`: eight verified B300 pass
    /// a minimum of eight, seven are refused on the count, and a CPU-only
    /// result is refused for want of a GPU.
    ///
    /// To watch it fail: store `gpu_min_count` as 0 (`gpu_min_count_of`).
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn a_required_policy_passes_eight_verified_gpus() {
        use occam_shared::gpu_appraisal::GpuPolicyFact;
        use occam_shared::{GpuModel, GpuPolicySpec, Measurement, PolicySpec, TcbPolicy, TcbStatus, TeeType};
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;
        let store = PgPolicyStore::new(pool.clone(), a_kms());
        let tenant_id = a_tenant(&pool).await;
        let measurement = Measurement::from([0x5B_u8; 48]);
        let spec = PolicySpec {
            name: "hgx-b300".to_owned(),
            tee_types: vec![TeeType::TdxWithNvidiaGpu],
            mrenclave_whitelist: vec![measurement.clone()],
            mrsigner_whitelist: vec![],
            min_isvsvn: None,
            tcb_policy: TcbPolicy::Standard,
            attestation_ttl_secs: 3600,
            cert_ttl_secs: 14_400,
            require_split_secret: true,
            require_measured_root: false,
            gpu_policy: Some(GpuPolicySpec {
                required: true,
                allowed_models: vec![GpuModel::B300],
                cc_mode_required: true,
                min_driver_version: Some("595.58.03".to_owned()),
                allowed_firmware_versions: vec![],
                isolation_modes: vec![],
                co_attestation_required: true,
                spdm_required: true,
                min_count: 8,
                dev_mode_refused: true,
            }),
        };
        let created = store
            .create(tenant_id, &crate::policy::CreatePolicyRequest { spec })
            .await
            .expect("the policy is created");
        let result = |count: u8| crate::policy::VerificationResult {
            tee_type: TeeType::TdxWithNvidiaGpu,
            mrenclave: measurement.clone(),
            mrsigner: Measurement::from([0x00_u8; 48]),
            isvsvn: 0,
            tcb_status: TcbStatus::UpToDate,
            gpu_facts: crate::gpu_policy::facts_of(
                &(0..count)
                    .map(|index| GpuPolicyFact {
                        index,
                        hwmodel: Some("GB110".to_owned()),
                        driver_version: Some("595.58.03".to_owned()),
                        vbios_version: Some("97.10.64.00.0A".to_owned()),
                        tcb_status: TcbStatus::UpToDate,
                    })
                    .collect::<Vec<_>>(),
            ),
            tcb_posture: None,
        };
        let eight = store.evaluate(tenant_id, created.id, &result(8)).await.expect("evaluates");
        assert!(eight.pass, "eight verified B300 refused: {:?}", eight.fail_reason);
        let seven = store.evaluate(tenant_id, created.id, &result(7)).await.expect("evaluates");
        assert_eq!(seven.fail_reason.as_deref(), Some("fewer GPUs than the policy's minimum: 7 of 8"));
        let none = store.evaluate(tenant_id, created.id, &result(0)).await.expect("evaluates");
        assert_eq!(none.fail_reason.as_deref(), Some("GPU required by policy but no GPU report provided"));

        teardown(pool, &schema).await;
    }

    /// A required GPU part of eight B300 with a driver floor, the policy of
    /// a GPU image (lot B300-13b's tests), listing `measurement`.
    fn a_required_b300_spec(name: &str, measurement: &occam_shared::Measurement) -> occam_shared::PolicySpec {
        use occam_shared::{GpuModel, GpuPolicySpec, PolicySpec, TcbPolicy, TeeType};
        PolicySpec {
            name: name.to_owned(),
            tee_types: vec![TeeType::TdxWithNvidiaGpu],
            mrenclave_whitelist: vec![measurement.clone()],
            mrsigner_whitelist: vec![],
            min_isvsvn: None,
            tcb_policy: TcbPolicy::Standard,
            attestation_ttl_secs: 3600,
            cert_ttl_secs: 14_400,
            require_split_secret: true,
            require_measured_root: false,
            gpu_policy: Some(GpuPolicySpec {
                required: true,
                allowed_models: vec![GpuModel::B300],
                cc_mode_required: true,
                min_driver_version: Some("595.58.03".to_owned()),
                allowed_firmware_versions: vec![],
                isolation_modes: vec![],
                co_attestation_required: true,
                spdm_required: true,
                min_count: 8,
                dev_mode_refused: true,
            }),
        }
    }

    /// The tenant registers a key (the mock KMS's, under `key`) and signs
    /// its stored set at epoch 1, put in force as `POST /policies/signature`
    /// puts it. (The two columns a signed set is read through are in the
    /// migration's CREATE TABLE since 2026-12-11; the convergent schema of
    /// before added them in a block the fixture did not run.)
    async fn sign_the_stored_set(pool: &PgPool, kms: &Arc<dyn KmsClient>, tenant_id: Uuid) {
        let key = occam_shared::types::KeyRef::jwt_signing("b300-13b-tenant-policy-key");
        let public = kms.get_public_key(&key).await.expect("the mock's public key");
        sqlx::query("INSERT INTO whitelist_keys (tenant_id, key_epoch, pubkey) VALUES ($1, 1, $2)")
            .bind(tenant_id)
            .bind(&public)
            .execute(pool)
            .await
            .expect("the first link of the key chain");
        sqlx::query("UPDATE tenants SET whitelist_pubkey = $1 WHERE id = $2")
            .bind(&public)
            .bind(tenant_id)
            .execute(pool)
            .await
            .expect("the key column");
        let plain: Vec<_> = occam_shared::policy_set_store::load_signable(pool, &**kms, tenant_id, REGION)
            .await
            .expect("the set loads")
            .into_iter()
            .map(|(_, p)| p)
            .collect();
        let input = occam_shared::policy_set::set_signing_input(tenant_id, 1, &plain).expect("the set encodes");
        let signature = kms.sign(&key, &input).await.expect("the mock signs");
        let count = i32::try_from(plain.len()).expect("a few policies");
        let put = occam_shared::policy_set_store::put_in_force(pool, tenant_id, 1, &signature, count)
            .await
            .expect("the set is put in force");
        assert_eq!(put, occam_shared::policy_set_store::PutInForce::InForce);
    }

    /// `count` verified GPUs at indices 0 to `count - 1`, the first of chip
    /// `first`, the others GB110 (a B300), all at the driver floor.
    fn verified_gpus(count: u8, first: &str) -> Vec<occam_shared::gpu_appraisal::GpuPolicyFact> {
        (0..count)
            .map(|index| occam_shared::gpu_appraisal::GpuPolicyFact {
                index,
                hwmodel: Some(if index == 0 { first } else { "GB110" }.to_owned()),
                driver_version: Some("595.58.03".to_owned()),
                vbios_version: Some("97.10.64.00.0A".to_owned()),
                tcb_status: occam_shared::TcbStatus::UpToDate,
            })
            .collect()
    }

    /// B300-13b, through the production router (`build_router`, its two
    /// evaluation routes and the handlers behind them) against a database:
    /// a tenant that signed a set holding one required GPU part (eight
    /// B300, a driver floor) is judged on the GPUs the request carries, on
    /// `signed-evaluate` and on `/{id}/evaluate` alike. Eight verified B300
    /// pass, seven are refused on the count, one GB100 on the model, and a
    /// request without GPUs for want of one. Until this test the routes'
    /// handing of `verification_result`'s facts to `store.evaluate` was held
    /// by no test, and either route could have judged no GPU with every
    /// test green.
    ///
    /// To watch it fail: write `gpu_facts: Vec::new()` over
    /// `verification_result`'s value in `signed_evaluate` or in
    /// `evaluate_policy`.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn both_routes_judge_the_gpus_a_request_carries() {
        use axum::body::Body;
        use axum::http::{Method, Request, StatusCode};
        use http_body_util::BodyExt;
        use occam_shared::gpu_appraisal::GpuPolicyFact;
        use occam_shared::types::{PolicyEvaluationRequest, PolicyResult, SignedPolicyMode, SignedPolicyOutcome};
        use occam_shared::{Measurement, TcbStatus, TeeType};
        use tower::ServiceExt;

        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;
        let kms = a_kms();
        let store = PgPolicyStore::new(pool.clone(), Arc::clone(&kms));
        let tenant_id = a_tenant(&pool).await;
        let spec = a_required_b300_spec("hgx-b300-signed", &Measurement::from([0x5C_u8; 48]));
        let policy_id = store
            .create(tenant_id, &crate::policy::CreatePolicyRequest { spec })
            .await
            .expect("the policy is created")
            .id;
        sign_the_stored_set(&pool, &kms, tenant_id).await;

        let token = "test-token-at-least-32-chars-long";
        let app = crate::build_router(
            Arc::new(crate::AppState {
                store: PgPolicyStore::new(pool.clone(), Arc::clone(&kms)),
                epoch_floor: occam_shared::policy_set::EpochFloor::default(),
            }),
            occam_shared::internal_auth::AcceptList::api_gw(token),
        );
        let request = |gpus: Option<Vec<GpuPolicyFact>>| PolicyEvaluationRequest {
            tee_type: TeeType::TdxWithNvidiaGpu,
            mrenclave_hex: "5c".repeat(48),
            mrsigner_hex: "00".repeat(48),
            isvsvn: 0,
            tcb_status: TcbStatus::UpToDate,
            gpus,
            tcb_posture: None,
        };
        let post = |uri: String, body: PolicyEvaluationRequest| {
            let app = app.clone();
            async move {
                let response = app
                    .oneshot(
                        Request::builder()
                            .method(Method::POST)
                            .uri(uri)
                            .header("authorization", format!("Bearer {token}"))
                            .header("x-tenant-id", tenant_id.to_string())
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&body).expect("serialises")))
                            .expect("a request"),
                    )
                    .await
                    .expect("the router answers");
                assert_eq!(response.status(), StatusCode::OK);
                response.into_body().collect().await.expect("a body").to_bytes()
            }
        };
        let signed = |body| async move {
            let bytes = post("/api/v1/policies/signed-evaluate".to_owned(), body).await;
            let outcome: SignedPolicyOutcome = serde_json::from_slice(&bytes).expect("an outcome");
            assert_eq!(outcome.mode, SignedPolicyMode::Signed, "{outcome:?}");
            (outcome.pass, outcome.fail_reason)
        };
        let legacy = |body| async move {
            let bytes = post(format!("/api/v1/policies/{policy_id}/evaluate"), body).await;
            let outcome: PolicyResult = serde_json::from_slice(&bytes).expect("a result");
            (outcome.pass, outcome.fail_reason)
        };

        let eight = (true, None);
        let seven = (false, Some("fewer GPUs than the policy's minimum: 7 of 8".to_owned()));
        let gb100 = (false, Some("GPU model not in allowed list: GPU 0".to_owned()));
        let none = (false, Some("GPU required by policy but no GPU report provided".to_owned()));
        assert_eq!(signed(request(Some(verified_gpus(8, "GB110")))).await, eight, "signed-evaluate, eight B300");
        assert_eq!(signed(request(Some(verified_gpus(7, "GB110")))).await, seven, "signed-evaluate, seven B300");
        assert_eq!(signed(request(Some(verified_gpus(8, "GB100")))).await, gb100, "signed-evaluate, one GB100");
        assert_eq!(signed(request(None)).await, none, "signed-evaluate, no GPU");
        assert_eq!(legacy(request(Some(verified_gpus(8, "GB110")))).await, eight, "evaluate, eight B300");
        assert_eq!(legacy(request(Some(verified_gpus(7, "GB110")))).await, seven, "evaluate, seven B300");
        assert_eq!(legacy(request(Some(verified_gpus(8, "GB100")))).await, gb100, "evaluate, one GB100");
        assert_eq!(legacy(request(None)).await, none, "evaluate, no GPU");

        teardown(pool, &schema).await;
    }

    /// S-EVALROW: from here on `policies` answers a statement holding
    /// `name, retired_at` (the unsigned evaluator's own `SELECT`) with
    /// `tcb_policy` = `tcb`, and every other statement (the signed-set
    /// loader's) with the row as stored: a view keyed on the statement text,
    /// what whoever holds PostgreSQL can build. The table itself is renamed
    /// `policies_base`.
    async fn rows_answer_the_evaluator_otherwise(pool: &PgPool, tcb: &str) {
        sqlx::query("ALTER TABLE policies RENAME TO policies_base")
            .execute(pool)
            .await
            .expect("the table renamed");
        let make = format!(
            "DO $do$ DECLARE cols text; BEGIN \
               SELECT string_agg(CASE WHEN column_name = 'tcb_policy' \
                   THEN 'CASE WHEN current_query() LIKE ''%name, retired_at%'' \
                         THEN ''{tcb}''::text ELSE tcb_policy::text END AS tcb_policy' \
                   ELSE quote_ident(column_name) END, ', ' ORDER BY ordinal_position) \
                 INTO cols FROM information_schema.columns \
                WHERE table_schema = current_schema() AND table_name = 'policies_base'; \
               EXECUTE format('CREATE VIEW policies AS SELECT %s FROM policies_base', cols); \
             END $do$"
        );
        sqlx::query(sqlx::AssertSqlSafe(&*make)).execute(pool).await.expect("the view made");
    }

    /// The table back under its name.
    async fn rows_answer_truly(pool: &PgPool) {
        for statement in ["DROP VIEW policies", "ALTER TABLE policies_base RENAME TO policies"] {
            sqlx::query(statement).execute(pool).await.expect("the table back");
        }
    }

    /// S-EVALROW (the security assessment of 2026-11-10), through the
    /// production router against a database: a tenant signs a policy, then
    /// the `policies` row answers the evaluator's statement with another TCB
    /// policy than the one signed, while the signed-set loader still reads
    /// the signed one (so the signature verifies, before and after). The
    /// signed route must decide on the SIGNED value and the unsigned route,
    /// which judges the row, on the row's: the latter is the control that
    /// the view did answer otherwise. Both directions: signed `strict`, row
    /// `permissive`, a `SwHardeningNeeded` result refused; signed `standard`,
    /// row `strict`, the same result passed.
    ///
    /// To watch it fail: have `signed_evaluate` call
    /// `.evaluate(tenant_id, policy_id, &result)` again.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn s_evalrow_the_signed_route_judges_the_signed_policy_not_the_row() {
        use axum::body::Body;
        use axum::http::{Method, Request, StatusCode};
        use http_body_util::BodyExt;
        use occam_shared::types::{PolicyEvaluationRequest, PolicyResult, SignedPolicyMode, SignedPolicyOutcome};
        use occam_shared::{Measurement, PolicySpec, TcbPolicy, TcbStatus, TeeType};
        use tower::ServiceExt;

        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;
        let kms = a_kms();
        let token = "test-token-at-least-32-chars-long";
        let app = crate::build_router(
            Arc::new(crate::AppState {
                store: PgPolicyStore::new(pool.clone(), Arc::clone(&kms)),
                epoch_floor: occam_shared::policy_set::EpochFloor::default(),
            }),
            occam_shared::internal_auth::AcceptList::api_gw(token),
        );
        let measurement = Measurement::from([0x5E_u8; 48]);
        let body = PolicyEvaluationRequest {
            tee_type: TeeType::SevSnp,
            mrenclave_hex: "5e".repeat(48),
            mrsigner_hex: "00".repeat(48),
            isvsvn: 0,
            tcb_status: TcbStatus::SwHardeningNeeded,
            gpus: None,
            tcb_posture: None,
        };
        let post = |uri: String, tenant_id: Uuid| {
            let app = app.clone();
            let bytes = serde_json::to_vec(&body).expect("serialises");
            async move {
                let response = app
                    .oneshot(
                        Request::builder()
                            .method(Method::POST)
                            .uri(uri)
                            .header("authorization", format!("Bearer {token}"))
                            .header("x-tenant-id", tenant_id.to_string())
                            .header("content-type", "application/json")
                            .body(Body::from(bytes))
                            .expect("a request"),
                    )
                    .await
                    .expect("the router answers");
                assert_eq!(response.status(), StatusCode::OK);
                response.into_body().collect().await.expect("a body").to_bytes()
            }
        };
        let refused = (false, Some("TCB status not acceptable per policy".to_owned()));
        let passed = (true, None);

        for (signed_tcb, row_tcb, signed_verdict, row_verdict) in [
            (TcbPolicy::Strict, "permissive", refused.clone(), passed.clone()),
            (TcbPolicy::Standard, "strict", passed.clone(), refused.clone()),
        ] {
            let tenant_id = a_tenant(&pool).await;
            let spec = PolicySpec {
                name: format!("s-evalrow-{signed_tcb:?}"),
                tee_types: vec![TeeType::SevSnp],
                mrenclave_whitelist: vec![measurement.clone()],
                mrsigner_whitelist: vec![],
                min_isvsvn: None,
                tcb_policy: signed_tcb,
                attestation_ttl_secs: 3600,
                cert_ttl_secs: 14_400,
                require_split_secret: true,
                require_measured_root: false,
                gpu_policy: None,
            };
            let policy_id = PgPolicyStore::new(pool.clone(), Arc::clone(&kms))
                .create(tenant_id, &crate::policy::CreatePolicyRequest { spec })
                .await
                .expect("the policy is created")
                .id;
            sign_the_stored_set(&pool, &kms, tenant_id).await;

            rows_answer_the_evaluator_otherwise(&pool, row_tcb).await;
            let bytes = post("/api/v1/policies/signed-evaluate".to_owned(), tenant_id).await;
            let signed: SignedPolicyOutcome = serde_json::from_slice(&bytes).expect("an outcome");
            let bytes = post(format!("/api/v1/policies/{policy_id}/evaluate"), tenant_id).await;
            let row: PolicyResult = serde_json::from_slice(&bytes).expect("a result");
            rows_answer_truly(&pool).await;

            assert_eq!(signed.mode, SignedPolicyMode::Signed, "{signed:?}");
            assert_eq!(
                (signed.pass, signed.fail_reason),
                signed_verdict,
                "signed {signed_tcb:?}, row {row_tcb}: the signed route did not judge the signed policy"
            );
            assert_eq!(
                (row.pass, row.fail_reason),
                row_verdict,
                "signed {signed_tcb:?}, row {row_tcb}: the view did not answer the evaluator otherwise"
            );
        }

        teardown(pool, &schema).await;
    }

    /// S-EVALROW2 (the core security audit of 2026-12-12), through the
    /// production router against a database: the signed route's answer
    /// carries the lifetime the tenant SIGNED, read from the verified
    /// policy, so that api-gw issues the result with it and never with the
    /// `policies` row read again. Two lifetimes, so that neither the
    /// default hour nor a constant passes; a refusal that names no policy
    /// carries none.
    ///
    /// To watch it fail: write `None` for `Some(chosen.attestation_ttl_secs)`
    /// in `signed_evaluate`.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn s_evalrow2_the_signed_outcome_carries_the_signed_lifetime() {
        use axum::body::Body;
        use axum::http::{Method, Request, StatusCode};
        use http_body_util::BodyExt;
        use occam_shared::types::{PolicyEvaluationRequest, SignedPolicyMode, SignedPolicyOutcome};
        use occam_shared::{Measurement, PolicySpec, TcbPolicy, TcbStatus, TeeType};
        use tower::ServiceExt;

        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;
        let kms = a_kms();
        let token = "test-token-at-least-32-chars-long";
        let app = crate::build_router(
            Arc::new(crate::AppState {
                store: PgPolicyStore::new(pool.clone(), Arc::clone(&kms)),
                epoch_floor: occam_shared::policy_set::EpochFloor::default(),
            }),
            occam_shared::internal_auth::AcceptList::api_gw(token),
        );
        let signed = |tenant_id: Uuid, hex: String| {
            let app = app.clone();
            let body = PolicyEvaluationRequest {
                tee_type: TeeType::SevSnp,
                mrenclave_hex: hex,
                mrsigner_hex: "00".repeat(48),
                isvsvn: 0,
                tcb_status: TcbStatus::UpToDate,
                gpus: None,
                tcb_posture: None,
            };
            async move {
                let response = app
                    .oneshot(
                        Request::builder()
                            .method(Method::POST)
                            .uri("/api/v1/policies/signed-evaluate")
                            .header("authorization", format!("Bearer {token}"))
                            .header("x-tenant-id", tenant_id.to_string())
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&body).expect("serialises")))
                            .expect("a request"),
                    )
                    .await
                    .expect("the router answers");
                assert_eq!(response.status(), StatusCode::OK);
                let bytes = response.into_body().collect().await.expect("a body").to_bytes();
                let outcome: SignedPolicyOutcome = serde_json::from_slice(&bytes).expect("an outcome");
                assert_eq!(outcome.mode, SignedPolicyMode::Signed, "{outcome:?}");
                outcome
            }
        };

        for ttl in [120_u32, 7200] {
            let tenant_id = a_tenant(&pool).await;
            let spec = PolicySpec {
                name: format!("s-evalrow2-{ttl}"),
                tee_types: vec![TeeType::SevSnp],
                mrenclave_whitelist: vec![Measurement::from([0x5F_u8; 48])],
                mrsigner_whitelist: vec![],
                min_isvsvn: None,
                tcb_policy: TcbPolicy::Standard,
                attestation_ttl_secs: ttl,
                cert_ttl_secs: 14_400,
                require_split_secret: false,
                require_measured_root: false,
                gpu_policy: None,
            };
            PgPolicyStore::new(pool.clone(), Arc::clone(&kms))
                .create(tenant_id, &crate::policy::CreatePolicyRequest { spec })
                .await
                .expect("the policy is created");
            sign_the_stored_set(&pool, &kms, tenant_id).await;

            let passed = signed(tenant_id, "5f".repeat(48)).await;
            assert!(passed.pass, "{passed:?}");
            assert_eq!(passed.attestation_ttl_secs, Some(ttl), "the signed lifetime was not carried");
            let unknown = signed(tenant_id, "60".repeat(48)).await;
            assert!(!unknown.pass && unknown.policy.is_none(), "{unknown:?}");
            assert_eq!(unknown.attestation_ttl_secs, None, "a refusal naming no policy carried a lifetime");
        }

        teardown(pool, &schema).await;
    }

    /// No entry, no rewrite: a tenant whose audit entry is refused keeps its
    /// policies byte for byte, for the next start.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn a_refused_audit_entry_leaves_the_policy_as_it_was() {
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;
        let kms = a_kms();
        let store = PgPolicyStore::new(pool.clone(), Arc::clone(&kms));
        let tenant_id = a_tenant(&pool).await;
        let id = a_format_one_policy(&pool, &*kms, tenant_id, &[0x0E_u8; 32]).await;
        let before = raw_policy(&pool, id).await;

        let outcome = store
            .reseal_plaintext_whitelists(&AuditClient::refuse_all())
            .await
            .expect("the job runs");
        assert_eq!(outcome, ResealOutcome { resealed: 0, left: 0, tenants_refused: 1 });
        assert_eq!(raw_policy(&pool, id).await, before, "a policy was rewritten without its entry");

        teardown(pool, &schema).await;
    }

    /// The floor recorded in the database is raised into a fresh process's
    /// memory (2026-10-06): after a restart, an epoch below a tenant's
    /// recorded floor is refused before any load, the floor is the highest
    /// recorded epoch, and another tenant's floor is not this one's.
    ///
    /// To watch it fail: drop the `raise` from
    /// `occam_shared::policy_set_store::seed_epoch_floor`.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn the_recorded_floor_is_raised_into_memory_at_start() {
        use occam_shared::policy_set::{EpochFloor, PolicySetError};

        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;
        let store = PgPolicyStore::new(pool.clone(), a_kms());
        let tenant = a_tenant(&pool).await;
        let other = a_tenant(&pool).await;
        for epoch in [4_i64, 9] {
            occam_shared::policy_set_store::raise_floor(&pool, tenant, epoch)
                .await
                .expect("a recorded floor");
        }

        let floor = EpochFloor::default();
        seed_epoch_floor(&store, &floor).await;
        assert_eq!(floor.admit(tenant, 8), Err(PolicySetError::Rollback { seen: 9, offered: 8 }));
        floor.admit(tenant, 9).expect("the recorded epoch itself is admitted");
        floor.admit(other, 1).expect("another tenant's floor is not this one's");

        teardown(pool, &schema).await;
    }
}

/// S-DBROLES (2026-11-13): the policy engine's own database role,
/// `occam_policy`, runs the store on the schema's migrations applied in a
/// scratch database, and is refused what it is not granted: no policy is
/// written by this service (its role holds no INSERT or DELETE on
/// `policies`), and no other service's table is read.
#[cfg(test)]
mod db_role_tests {
    use std::sync::Arc;

    use occam_shared::kms_client::{EncryptingMockKmsClient, KmsClient};
    use occam_shared::service_identity::Service;
    use occam_shared::service_roles_fixture::{is_permission_denied, test_url, ScratchDb};

    use uuid::Uuid;

    use super::{seed_epoch_floor, PgPolicyStore, ResealOutcome};
    use occam_shared::audit_client::AuditClient;

    const REGION: &str = "GRA";

    /// As `occam_policy`: the startup re-seal of a format-1 policy (UPDATE
    /// `policies`, the tenant's region read), the policy read back, the
    /// recorded floors read into memory, the signed set's load on a tenant
    /// that signs nothing, the whitelist's root hash lookup (gate 1's key
    /// created in `whitelist_mac_keys` and registered in `kms_keys`). Then
    /// refused: a policy INSERT and DELETE, and other services' tables.
    ///
    /// To watch it fail: drop a privilege of `occam_policy` from the
    /// schema's service-roles block.
    #[tokio::test]
    #[ignore = "pg_integration: needs OCCAM_TEST_DATABASE_URL (a superuser)"]
    async fn pg_integration_the_policy_engine_runs_as_its_own_role() {
        let Some(url) = test_url() else { return };
        let db = ScratchDb::new(&url).await;
        let kms: Arc<dyn KmsClient> = Arc::new(EncryptingMockKmsClient::new());
        let tenant = Uuid::new_v4();
        let s = tenant.simple().to_string();
        sqlx::query(
            "INSERT INTO tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(tenant)
        .bind(format!("t-{s}"))
        .bind(REGION)
        .bind(format!("T_{s}_ENC"))
        .bind(format!("T_{s}_CA_PKI"))
        .execute(&db.admin)
        .await
        .expect("the tenant");
        let policy = Uuid::new_v4();
        let sealed = occam_shared::column_binding::seal_for_tenant(
            &*kms,
            tenant,
            REGION,
            occam_shared::column_binding::POLICIES_MRENCLAVE_WHITELIST,
            &occam_shared::column_binding::tenant_row(tenant, policy),
            &[0x0A_u8; 32],
        )
        .await
        .expect("sealed");
        sqlx::query(
            "INSERT INTO policies (id, tenant_id, name, tee_types, mrenclave_whitelist_enc, \
             mrsigner_whitelist_enc, created_by) VALUES ($1, $2, 'legacy', ARRAY['TDX'], $3, $4, 'test')",
        )
        .bind(policy)
        .bind(tenant)
        .bind(&sealed)
        .bind(&[0x0C_u8; 32][..])
        .execute(&db.admin)
        .await
        .expect("a format-1 policy");
        occam_shared::policy_set_store::raise_floor(&db.admin, tenant, 3).await.expect("a floor");

        let pool = db.pool_as(Service::PolicyEngine).await;
        let store = PgPolicyStore::new(pool.clone(), Arc::clone(&kms));
        let outcome = store.reseal_plaintext_whitelists(&AuditClient::accept_all()).await.expect("re-seal");
        assert_eq!(outcome, ResealOutcome { resealed: 1, left: 0, tenants_refused: 0 });
        let detail = store.get(tenant, policy).await.expect("the policy read as occam_policy");
        assert_eq!(detail.mrsigner_whitelist_hex, vec!["0c".repeat(32)]);
        assert_eq!(store.list(tenant).await.expect("list").len(), 1);
        let floor = occam_shared::policy_set::EpochFloor::default();
        seed_epoch_floor(&store, &floor).await;
        assert!(floor.admit(tenant, 2).is_err(), "the recorded floor was not read as occam_policy");
        // A tenant that signs nothing: refused as such, never for a grant.
        let loaded = occam_shared::policy_set_store::load_verified(&pool, &*kms, tenant, REGION).await;
        assert!(
            !loaded.as_ref().is_err_and(occam_shared::policy_set_store::LoadError::is_database_unavailable),
            "the signed set's reads as occam_policy: {loaded:?}"
        );
        // A whitelist row with a root hash: the gate-1 key is created
        // (whitelist_mac_keys, kms_keys) before the row's MAC is checked; the
        // row was written by hand with a MAC of zeros, so the check refuses it, which
        // is not the question here: a storage or key error would be.
        let m = [0x0A_u8; 48];
        sqlx::query("INSERT INTO mrenclave_whitelist (tenant_id, mrenclave, root_hash, mac, mac_scheme) VALUES ($1, $2, $3, $4, 2)")
            .bind(tenant)
            .bind(&m[..])
            .bind("ab".repeat(32))
            .bind(vec![0_u8; 32])
            .execute(&db.admin)
            .await
            .expect("a whitelist row");
        let root = occam_shared::whitelist_integrity::load_established_root_hash(
            &pool,
            &*kms,
            tenant,
            &occam_shared::Measurement::from(m),
        )
        .await;
        assert!(
            matches!(root, Ok(_) | Err(occam_shared::whitelist_integrity::RootHashLookupError::Integrity(_))),
            "the root hash lookup as occam_policy: {root:?}"
        );
        let keys: i64 = sqlx::query_scalar("SELECT count(*) FROM whitelist_mac_keys WHERE tenant_id = $1")
            .bind(tenant)
            .fetch_one(&db.admin)
            .await
            .expect("count");
        assert_eq!(keys, 1, "the gate-1 key was not created as occam_policy");

        for refused in [
            format!("INSERT INTO policies (id, tenant_id, name, tee_types, created_by) VALUES ('{}', '{tenant}', 'x', ARRAY['TDX'], 'r')", Uuid::new_v4()),
            format!("DELETE FROM policies WHERE id = '{policy}'"),
            "SELECT 1 FROM audit_log LIMIT 1".to_owned(),
            "SELECT 1 FROM released_secrets LIMIT 1".to_owned(),
            "SELECT 1 FROM enclaves LIMIT 1".to_owned(),
            "UPDATE tenants SET status = status".to_owned(),
        ] {
            let r = sqlx::query(sqlx::AssertSqlSafe(&*refused)).execute(&pool).await;
            assert!(is_permission_denied(&r), "occam_policy ran `{refused}`: {r:?}");
        }
        pool.close().await;
        db.drop().await;
    }
}
