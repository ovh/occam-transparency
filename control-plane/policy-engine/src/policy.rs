//! CRUD operations and policy evaluation logic.
//!
//! This module manages the full lifecycle of attestation policies:
//! creation, retrieval, update, deletion, and evaluation against
//! verification results.
//!
//! SECURITY: MRENCLAVE whitelists are stored encrypted (AES-256-GCM
//! via KMS tenant key). Decryption happens only during evaluation.

// Policy-prefixed types are the established naming convention in oCCAM.
#![allow(clippy::module_name_repetitions)]

use chrono::{DateTime, Utc};
#[cfg(test)]
use occam_shared::kms_client::KmsClient;
use occam_shared::{GpuPolicySpec, Measurement, PolicySpec, TcbStatus, TeeType};
#[cfg(test)]
use occam_shared::{KeyRef, KmsError, PolicyError, PolicyResult};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::gpu_policy;

// =============================================================================
// Stored Policy - database representation
// =============================================================================

/// A policy as persisted in the database.
///
/// SECURITY: `encrypted_mrenclave_whitelist` is AES-256-GCM ciphertext.
/// The plaintext MRENCLAVE hashes are NEVER stored unencrypted.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredPolicy {
    /// Unique identifier.
    pub id: Uuid,
    /// Owning tenant - set by middleware, never by the client.
    pub tenant_id: Uuid,
    /// Human-readable policy name (unique per tenant).
    pub name: String,
    /// Allowed TEE types.
    pub tee_types: Vec<TeeType>,
    /// Encrypted MRENCLAVE whitelist (AES-256-GCM via KMS).
    pub encrypted_mrenclave_whitelist: Vec<u8>,
    /// MRSIGNER whitelist, each at its full length (32 or 48 bytes).
    pub mrsigner_whitelist: Vec<Measurement>,
    /// Minimum ISV SVN required.
    pub min_isvsvn: Option<u16>,
    /// TCB tolerance policy.
    pub tcb_policy: occam_shared::TcbPolicy,
    /// Attestation token TTL in seconds.
    pub attestation_ttl_secs: u32,
    /// Agent certificate TTL in seconds.
    pub cert_ttl_secs: u32,
    /// Optional GPU policy specification.
    pub gpu_policy: Option<GpuPolicySpec>,
    /// Pass only a measurement registered with a verified dm-verity root hash
    /// (`occam_shared::measured_root`). Absent in a serialised form written
    /// before 2026-09-25, which reads as the shared default, `false`.
    #[serde(default = "occam_shared::default_require_measured_root")]
    pub require_measured_root: bool,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last update timestamp.
    pub updated_at: DateTime<Utc>,
}

// =============================================================================
// Verification result - input to evaluation
// =============================================================================

/// The result of TEE quote verification, fed into policy evaluation.
///
/// SECURITY: This struct contains sensitive measurements. It must never
/// be serialized into error responses or logs.
#[derive(Debug, Clone)]
pub struct VerificationResult {
    /// The TEE type verified.
    pub tee_type: TeeType,
    /// MRENCLAVE measurement at its full length: 48 bytes for SEV-SNP and
    /// TDX, 32 for a SHA-256 value. Compared whole - length and every byte - never by
    /// prefix (`docs/architecture/measurement-length.md`).
    pub mrenclave: Measurement,
    /// MRSIGNER measurement, likewise at its full length.
    pub mrsigner: Measurement,
    /// ISV SVN (security version number).
    pub isvsvn: u16,
    /// TCB status after verification.
    pub tcb_status: TcbStatus,
    /// What the verifier established about each GPU (lot B300-07/08), in
    /// place of the `GpuReport`s and `SpdmTranscript`s nothing filled. Filled
    /// since lot B300-13b from the request's GPU facts
    /// (`gpu_policy::facts_of`), empty for a CPU type and for a composite's
    /// CPU-only result.
    pub gpu_facts: Vec<gpu_policy::GpuFact>,
    /// The result's TCB posture (TCB-POSTURE P8), the verifier's as api-gw
    /// read it into the result, `None` when it carries none: what a policy's
    /// posture requirement judges (`tcb_posture_requirement::refusal`).
    pub tcb_posture: Option<occam_shared::tcb_baseline::TcbPosture>,
}

// =============================================================================
// API request/response types
// =============================================================================

/// Request body for creating a new policy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatePolicyRequest {
    /// The full policy specification.
    pub spec: PolicySpec,
}

/// Request body for updating an existing policy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdatePolicyRequest {
    /// The updated policy specification.
    pub spec: PolicySpec,
}

/// Summary view of a policy for list responses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicySummary {
    /// Policy unique identifier.
    pub id: Uuid,
    /// Policy name.
    pub name: String,
    /// Allowed TEE types.
    pub tee_types: Vec<TeeType>,
    /// TCB tolerance policy.
    pub tcb_policy: occam_shared::TcbPolicy,
    /// Whether GPU policy is configured.
    pub has_gpu_policy: bool,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last update timestamp.
    pub updated_at: DateTime<Utc>,
}

/// Detailed view of a policy (single-item response).
///
/// SECURITY: MRENCLAVE whitelist is returned as hex strings, not raw bytes.
/// The encrypted form is never exposed through the API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyDetail {
    /// Policy unique identifier.
    pub id: Uuid,
    /// Owning tenant identifier.
    pub tenant_id: Uuid,
    /// Policy name.
    pub name: String,
    /// Allowed TEE types.
    pub tee_types: Vec<TeeType>,
    /// MRENCLAVE whitelist as hex-encoded strings.
    pub mrenclave_whitelist_hex: Vec<String>,
    /// MRSIGNER whitelist as hex-encoded strings.
    pub mrsigner_whitelist_hex: Vec<String>,
    /// Minimum ISV SVN.
    pub min_isvsvn: Option<u16>,
    /// TCB tolerance policy.
    pub tcb_policy: occam_shared::TcbPolicy,
    /// Attestation token TTL in seconds.
    pub attestation_ttl_secs: u32,
    /// Agent certificate TTL in seconds.
    pub cert_ttl_secs: u32,
    /// GPU policy specification.
    pub gpu_policy: Option<GpuPolicySpec>,
    /// Whether an attestation passes only for a measurement registered with a
    /// verified dm-verity root hash (`occam_shared::measured_root`).
    #[serde(default = "occam_shared::default_require_measured_root")]
    pub require_measured_root: bool,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last update timestamp.
    pub updated_at: DateTime<Utc>,
}

// =============================================================================
// In-memory policy store: the tests' double of `PgPolicyStore`
// =============================================================================

/// In-memory policy store, for this crate's tests only.
///
/// Production is `pg_store::PgPolicyStore` and nothing else: until
/// 2026-12-05 this store and its evaluator were compiled into the service's
/// binary (no `cfg(test)`, under the crate's `allow(dead_code)`), a second
/// evaluator that never read a policy's TCB posture requirement and so
/// passed a result production refuses. It is behind `#[cfg(test)]` since,
/// with its `PolicyEvaluator` impl (`dry_run.rs`), and its `evaluate` asks
/// the one judgement the PostgreSQL store asks
/// (`tcb_posture_requirement::refusal`), at the same step: a test of
/// `pg_store` holds the two to the same verdict.
/// All operations are tenant-scoped for isolation.
#[cfg(test)]
#[derive(Debug)]
pub struct PolicyStore<K: KmsClient> {
    /// Stored policies, keyed by policy ID.
    policies: tokio::sync::RwLock<Vec<StoredPolicy>>,
    /// Each policy's TCB posture requirement (`policies.tcb_posture_mode`
    /// and its advisories in production, which `PolicySpec` does not carry):
    /// absent is `none`. Set by [`PolicyStore::require_posture`].
    posture: tokio::sync::RwLock<std::collections::HashMap<Uuid, TcbPostureRequirement>>,
    /// KMS client for encrypting/decrypting MRENCLAVE whitelists.
    kms: K,
}

#[cfg(test)]
use occam_shared::tcb_posture_requirement::TcbPostureRequirement;

#[cfg(test)]
impl<K: KmsClient> PolicyStore<K> {
    /// Creates a new, empty policy store.
    #[must_use]
    pub fn new(kms: K) -> Self {
        Self {
            policies: tokio::sync::RwLock::new(Vec::new()),
            posture: tokio::sync::RwLock::new(std::collections::HashMap::new()),
            kms,
        }
    }

    /// Sets a stored policy's TCB posture requirement, as the row's columns
    /// hold it in production.
    pub async fn require_posture(&self, policy_id: Uuid, requirement: TcbPostureRequirement) {
        self.posture.write().await.insert(policy_id, requirement);
    }

    /// Why the policy's TCB posture requirement refuses `result`, or `None`:
    /// the one judgement `PgPolicyStore::judge` asks. Out of `evaluate` for
    /// clippy's 100-line limit.
    async fn posture_refusal(&self, policy_id: Uuid, result: &VerificationResult) -> Option<String> {
        let requirement = self.posture.read().await.get(&policy_id).cloned().unwrap_or_default();
        occam_shared::tcb_posture_requirement::refusal(&requirement, result.tcb_posture.as_ref())
    }

    /// Lists all policies for a given tenant.
    pub async fn list(&self, tenant_id: Uuid) -> Vec<PolicySummary> {
        let policies = self.policies.read().await;
        policies
            .iter()
            .filter(|p| p.tenant_id == tenant_id)
            .map(|p| PolicySummary {
                id: p.id,
                name: p.name.clone(),
                tee_types: p.tee_types.clone(),
                tcb_policy: p.tcb_policy,
                has_gpu_policy: p.gpu_policy.is_some(),
                created_at: p.created_at,
                updated_at: p.updated_at,
            })
            .collect()
    }

    /// Creates a new policy for the given tenant.
    ///
    /// # Errors
    ///
    /// Returns `PolicyError::NameConflict` if a policy with the same name
    /// already exists for this tenant. Returns `PolicyError::ValidationFailed`
    /// if the policy spec is invalid.
    pub async fn create(
        &self,
        tenant_id: Uuid,
        request: &CreatePolicyRequest,
    ) -> Result<StoredPolicy, PolicyError> {
        validate_policy_spec(&request.spec)?;

        let mut policies = self.policies.write().await;

        // Check name uniqueness within tenant.
        if policies
            .iter()
            .any(|p| p.tenant_id == tenant_id && p.name == request.spec.name)
        {
            return Err(PolicyError::NameConflict);
        }

        // Encrypt the MRENCLAVE whitelist via KMS.
        let key_ref = KeyRef::tenant_encryption(tenant_id);
        let plaintext = occam_shared::policy_whitelist::serialize(&request.spec.mrenclave_whitelist);
        let encrypted = self
            .kms
            .encrypt(&key_ref, &plaintext)
            .await
            .map_err(|e| PolicyError::Internal(anyhow::anyhow!("KMS encrypt failed: {e}")))?;

        let now = Utc::now();
        let stored = StoredPolicy {
            id: Uuid::new_v4(),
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

        policies.push(stored.clone());
        // Held from the name check to here, so two creates cannot both pass it.
        drop(policies);
        tracing::info!(
            policy_id = %stored.id,
            tenant_id = %tenant_id,
            policy_name = %stored.name,
            "Policy created"
        );

        Ok(stored)
    }

    /// Gets a single policy by ID, scoped to the given tenant.
    ///
    /// # Errors
    ///
    /// Returns `PolicyError::NotFound` if no matching policy exists.
    pub async fn get(&self, tenant_id: Uuid, policy_id: Uuid) -> Result<PolicyDetail, PolicyError> {
        // Clone needed data and drop the lock before the async KMS call.
        let snapshot = {
            let policies = self.policies.read().await;
            policies
                .iter()
                .find(|p| p.id == policy_id && p.tenant_id == tenant_id)
                .cloned()
                .ok_or(PolicyError::NotFound { policy_id })?
        };

        // Decrypt the MRENCLAVE whitelist for the API response.
        let key_ref = KeyRef::tenant_encryption(tenant_id);
        let mrenclave_whitelist = self
            .decrypt_mrenclave_whitelist(&key_ref, &snapshot.encrypted_mrenclave_whitelist)
            .await?;

        Ok(PolicyDetail {
            id: snapshot.id,
            tenant_id: snapshot.tenant_id,
            name: snapshot.name,
            tee_types: snapshot.tee_types,
            mrenclave_whitelist_hex: mrenclave_whitelist.iter().map(hex_encode).collect(),
            mrsigner_whitelist_hex: snapshot.mrsigner_whitelist.iter().map(hex_encode).collect(),
            min_isvsvn: snapshot.min_isvsvn,
            tcb_policy: snapshot.tcb_policy,
            attestation_ttl_secs: snapshot.attestation_ttl_secs,
            cert_ttl_secs: snapshot.cert_ttl_secs,
            gpu_policy: snapshot.gpu_policy,
            require_measured_root: snapshot.require_measured_root,
            created_at: snapshot.created_at,
            updated_at: snapshot.updated_at,
        })
    }

    /// Updates an existing policy.
    ///
    /// # Errors
    ///
    /// Returns `PolicyError::NotFound` if the policy does not exist.
    /// Returns `PolicyError::NameConflict` if the new name collides with
    /// another policy in the same tenant.
    pub async fn update(
        &self,
        tenant_id: Uuid,
        policy_id: Uuid,
        request: &UpdatePolicyRequest,
    ) -> Result<StoredPolicy, PolicyError> {
        validate_policy_spec(&request.spec)?;

        let mut policies = self.policies.write().await;

        // Check name uniqueness (excluding the current policy).
        if policies
            .iter()
            .any(|p| p.tenant_id == tenant_id && p.name == request.spec.name && p.id != policy_id)
        {
            return Err(PolicyError::NameConflict);
        }

        let stored = policies
            .iter_mut()
            .find(|p| p.id == policy_id && p.tenant_id == tenant_id)
            .ok_or(PolicyError::NotFound { policy_id })?;

        // Re-encrypt the MRENCLAVE whitelist.
        let key_ref = KeyRef::tenant_encryption(tenant_id);
        let plaintext = occam_shared::policy_whitelist::serialize(&request.spec.mrenclave_whitelist);
        let encrypted = self
            .kms
            .encrypt(&key_ref, &plaintext)
            .await
            .map_err(|e| PolicyError::Internal(anyhow::anyhow!("KMS encrypt failed: {e}")))?;

        stored.name.clone_from(&request.spec.name);
        stored.tee_types.clone_from(&request.spec.tee_types);
        stored.encrypted_mrenclave_whitelist = encrypted;
        stored
            .mrsigner_whitelist
            .clone_from(&request.spec.mrsigner_whitelist);
        stored.min_isvsvn = request.spec.min_isvsvn;
        stored.tcb_policy = request.spec.tcb_policy;
        stored.attestation_ttl_secs = request.spec.attestation_ttl_secs;
        stored.cert_ttl_secs = request.spec.cert_ttl_secs;
        stored.gpu_policy.clone_from(&request.spec.gpu_policy);
        // `require_measured_root` is left as stored, like the PostgreSQL
        // store's UPDATE: the field is not optional in `PolicySpec`, so a body
        // that omits it would clear a stored `true`.
        stored.updated_at = Utc::now();

        let result = stored.clone();
        drop(policies);

        tracing::info!(
            policy_id = %policy_id,
            tenant_id = %tenant_id,
            policy_name = %result.name,
            "Policy updated"
        );

        Ok(result)
    }

    /// Deletes a policy by ID, scoped to the given tenant.
    ///
    /// # Errors
    ///
    /// Returns `PolicyError::NotFound` if no matching policy exists.
    pub async fn delete(&self, tenant_id: Uuid, policy_id: Uuid) -> Result<(), PolicyError> {
        let mut policies = self.policies.write().await;
        let index = policies
            .iter()
            .position(|p| p.id == policy_id && p.tenant_id == tenant_id)
            .ok_or(PolicyError::NotFound { policy_id })?;

        policies.swap_remove(index);
        drop(policies);

        tracing::info!(
            policy_id = %policy_id,
            tenant_id = %tenant_id,
            "Policy deleted"
        );

        Ok(())
    }

    /// Evaluates a verification result against a stored policy.
    ///
    /// This is the core policy-engine logic. It checks each constraint
    /// in the policy against the provided verification result.
    ///
    /// # Errors
    ///
    /// Returns `PolicyError::NotFound` if the policy does not exist.
    /// Returns `PolicyError::Internal` if KMS decryption fails.
    #[allow(clippy::too_many_lines, reason = "the test store's rules in the evaluator's order")]
    pub async fn evaluate(
        &self,
        tenant_id: Uuid,
        policy_id: Uuid,
        result: &VerificationResult,
    ) -> Result<PolicyResult, PolicyError> {
        // Clone needed data and drop the lock before the async KMS call.
        let snapshot = {
            let policies = self.policies.read().await;
            policies
                .iter()
                .find(|p| p.id == policy_id && p.tenant_id == tenant_id)
                .cloned()
                .ok_or(PolicyError::NotFound { policy_id })?
        };

        // Step 1: Check TEE type.
        if !snapshot.tee_types.contains(&result.tee_type) {
            return Ok(PolicyResult {
                pass: false,
                policy_id,
                fail_reason: Some("TEE type not allowed by policy".to_owned()),
                posture_compliance: None,
            });
        }

        // Step 2: Decrypt and check MRENCLAVE whitelist.
        let key_ref = KeyRef::tenant_encryption(tenant_id);
        let mrenclave_whitelist = self
            .decrypt_mrenclave_whitelist(&key_ref, &snapshot.encrypted_mrenclave_whitelist)
            .await?;

        // SECURITY: fail-closed. An empty whitelist is treated as "no
        // measurement is acceptable" rather than "any measurement is OK".
        // A policy with no MRENCLAVE constraint must rely on MRSIGNER (Step 3).
        if mrenclave_whitelist.is_empty() && snapshot.mrsigner_whitelist.is_empty() {
            return Ok(PolicyResult {
                pass: false,
                policy_id,
                fail_reason: Some(
                    "Policy has neither MRENCLAVE nor MRSIGNER whitelist (fail-closed)".to_owned(),
                ),
                posture_compliance: None,
            });
        }

        // S-TDXMROWNER: the production store's rule, by its one function.
        if let Some(reason) =
            occam_shared::policy_rules::tdx_signer_alone_refusal(result.tee_type, !mrenclave_whitelist.is_empty())
        {
            return Ok(PolicyResult {
                pass: false,
                policy_id,
                fail_reason: Some(reason),
                posture_compliance: None,
            });
        }

        if !mrenclave_whitelist.is_empty() && !mrenclave_whitelist.contains(&result.mrenclave) {
            return Ok(PolicyResult {
                pass: false,
                policy_id,
                fail_reason: Some("MRENCLAVE not in whitelist".to_owned()),
                posture_compliance: None,
            });
        }

        // Step 3: Check MRSIGNER whitelist (acts as fallback when MRENCLAVE
        // whitelist is empty; we already enforced at least one is non-empty).
        if !snapshot.mrsigner_whitelist.is_empty()
            && !snapshot.mrsigner_whitelist.contains(&result.mrsigner)
        {
            return Ok(PolicyResult {
                pass: false,
                policy_id,
                fail_reason: Some("MRSIGNER not in whitelist".to_owned()),
                posture_compliance: None,
            });
        }

        // Step 4: Check ISV SVN minimum.
        if let Some(min_svn) = snapshot.min_isvsvn {
            if result.isvsvn < min_svn {
                return Ok(PolicyResult {
                    pass: false,
                    policy_id,
                    fail_reason: Some("ISV SVN below minimum required".to_owned()),
                    posture_compliance: None,
                });
            }
        }

        // Step 5: Check TCB status per policy.
        if !snapshot.tcb_policy.accepts(result.tcb_status) {
            return Ok(PolicyResult {
                pass: false,
                policy_id,
                fail_reason: Some("TCB status not acceptable per policy".to_owned()),
                posture_compliance: None,
            });
        }

        // The posture requirement, after the TCB status it refines and
        // before the GPUs, as in `PgPolicyStore::judge`: the one judgement.
        if let Some(reason) = self.posture_refusal(policy_id, result).await {
            return Ok(PolicyResult { pass: false, policy_id, fail_reason: Some(reason), posture_compliance: None });
        }

        // Step 6: Evaluate GPU policy if present.
        if let Some(ref gpu_spec) = snapshot.gpu_policy {
            let gpu_result =
                gpu_policy::evaluate_gpu_policy(gpu_spec, snapshot.tcb_policy, &result.gpu_facts);
            if !gpu_result.pass {
                return Ok(PolicyResult {
                    pass: false,
                    policy_id,
                    fail_reason: gpu_result.fail_reason,
                    posture_compliance: None,
                });
            }
        }

        // Step 7: the measured root, last, as in `PgPolicyStore::evaluate`.
        // This store holds no `mrenclave_whitelist` registrations, so no root
        // hash is ever established here: a policy that requires one refuses,
        // with the production evaluator's reason, and one that does not is
        // unaffected.
        if let Some(reason) = occam_shared::measured_root::refusal(
            snapshot.require_measured_root,
            &Ok::<Option<String>, std::convert::Infallible>(None),
        ) {
            return Ok(PolicyResult {
                pass: false,
                policy_id,
                fail_reason: Some(reason),
                posture_compliance: None,
            });
        }

        Ok(PolicyResult {
            pass: true,
            policy_id,
            fail_reason: None,
            posture_compliance: None,
        })
    }

    /// Decrypts the MRENCLAVE whitelist from its encrypted DB form.
    async fn decrypt_mrenclave_whitelist(
        &self,
        key_ref: &KeyRef,
        ciphertext: &[u8],
    ) -> Result<Vec<Measurement>, PolicyError> {
        if ciphertext.is_empty() {
            return Ok(Vec::new());
        }

        let secret = self
            .kms
            .decrypt(key_ref, ciphertext)
            .await
            .map_err(kms_to_policy_error)?;

        // This store only ever holds what it wrote, so the format is the
        // current one.
        occam_shared::policy_whitelist::deserialize(
            secret.as_bytes(),
            occam_shared::policy_whitelist::CURRENT_FORMAT,
        )
        .map_err(|e| PolicyError::Internal(e.into()))
    }
}

// =============================================================================
// Helpers
// =============================================================================

/// Validates a `PolicySpec` before persisting.
///
/// Re-exported from `occam_shared::policy_rules`, where it moved on
/// 2026-09-13 so that `api-gw` - which runs its own INSERT for
/// `POST /api/v1/policies` - validates with this function instead of not
/// validating at all. The callers and tests in this crate are unchanged.
/// Its callers here are the two test-only stores' writes, so the re-export
/// is the tests' too (the service's binary validates nothing: the policies
/// are api-gw's).
#[cfg(test)]
pub use occam_shared::policy_rules::validate_policy_spec;

// A whitelist is stored as `occam_shared::policy_whitelist` writes it, format
// 3 (`len ‖ digest`, repeated), since 2026-09-28. Until then this was a third,
// private copy of the 32-byte concatenation, which could not hold a 48-byte
// measurement, and then a pair of one-line wrappers around the shared
// functions; the callers now use those directly.

/// Converts a KMS error into a `PolicyError`, stripping internal details.
// Takes the error by value because every caller is a `map_err`, which hands
// it over by value. A reference signature would push a closure onto each of
// those call sites to say the same thing.
#[cfg(test)]
#[allow(clippy::needless_pass_by_value)]
fn kms_to_policy_error(err: KmsError) -> PolicyError {
    // SECURITY: Log the real error internally, return a generic one to the caller.
    tracing::error!(error = %err, "KMS operation failed during policy evaluation");
    PolicyError::Internal(anyhow::anyhow!("KMS operation failed"))
}

/// Hex-encodes a measurement at its full length: 64 or 96 characters.
#[cfg(test)]
fn hex_encode(hash: &Measurement) -> String {
    hash.to_hex()
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use occam_shared::kms_client::MockKmsClient;
    use occam_shared::TcbPolicy;

    /// A 32-byte (SHA-256) measurement of one repeated byte.
    fn m32(b: u8) -> Measurement {
        Measurement::from_bytes(&[b; 32]).expect("32 bytes is a measurement")
    }

    /// A 48-byte (SHA-384, SEV-SNP / TDX) measurement of one repeated byte.
    fn m48(b: u8) -> Measurement {
        Measurement::from_bytes(&[b; 48]).expect("48 bytes is a measurement")
    }

    /// Helper to build a minimal valid `PolicySpec`.
    fn make_spec(name: &str) -> PolicySpec {
        PolicySpec {
            name: name.to_owned(),
            tee_types: vec![TeeType::Tdx],
            mrenclave_whitelist: vec![m32(0xAA)],
            mrsigner_whitelist: vec![m32(0xBB)],
            min_isvsvn: Some(2),
            tcb_policy: TcbPolicy::Standard,
            attestation_ttl_secs: 3600,
            cert_ttl_secs: 86400,
            require_split_secret: false,
            require_measured_root: false,
            gpu_policy: None,
        }
    }

    /// Helper to build a `VerificationResult` that passes the default spec.
    fn make_passing_result() -> VerificationResult {
        VerificationResult {
            tee_type: TeeType::Tdx,
            mrenclave: m32(0xAA),
            mrsigner: m32(0xBB),
            isvsvn: 5,
            tcb_status: TcbStatus::UpToDate,
            gpu_facts: vec![],
            tcb_posture: None,
        }
    }

    #[tokio::test]
    async fn test_create_and_list() {
        let store = PolicyStore::new(MockKmsClient::new());
        let tenant = Uuid::new_v4();
        let req = CreatePolicyRequest {
            spec: make_spec("test-policy"),
        };

        let created = store.create(tenant, &req).await.unwrap();
        assert_eq!(created.name, "test-policy");
        assert_eq!(created.tenant_id, tenant);

        let list = store.list(tenant).await;
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "test-policy");
    }

    #[tokio::test]
    async fn test_name_conflict() {
        let store = PolicyStore::new(MockKmsClient::new());
        let tenant = Uuid::new_v4();
        let req = CreatePolicyRequest {
            spec: make_spec("duplicate"),
        };

        store.create(tenant, &req).await.unwrap();
        let err = store.create(tenant, &req).await.unwrap_err();
        assert!(matches!(err, PolicyError::NameConflict));
    }

    #[tokio::test]
    async fn test_tenant_isolation() {
        let store = PolicyStore::new(MockKmsClient::new());
        let tenant_a = Uuid::new_v4();
        let tenant_b = Uuid::new_v4();

        let req = CreatePolicyRequest {
            spec: make_spec("shared-name"),
        };

        let policy_a = store.create(tenant_a, &req).await.unwrap();
        // Same name is OK for a different tenant.
        store.create(tenant_b, &req).await.unwrap();

        // Tenant B cannot see tenant A's policy.
        let err = store.get(tenant_b, policy_a.id).await.unwrap_err();
        assert!(matches!(err, PolicyError::NotFound { .. }));

        // Tenant B cannot delete tenant A's policy.
        let err = store.delete(tenant_b, policy_a.id).await.unwrap_err();
        assert!(matches!(err, PolicyError::NotFound { .. }));
    }

    #[tokio::test]
    async fn test_get_detail_decrypts_mrenclave() {
        let store = PolicyStore::new(MockKmsClient::new());
        let tenant = Uuid::new_v4();
        let req = CreatePolicyRequest {
            spec: make_spec("detail-test"),
        };

        let created = store.create(tenant, &req).await.unwrap();
        let detail = store.get(tenant, created.id).await.unwrap();

        // The hex-encoded MRENCLAVE should match the input.
        assert_eq!(detail.mrenclave_whitelist_hex.len(), 1);
        assert_eq!(detail.mrenclave_whitelist_hex[0], hex_encode(&m32(0xAA)));
    }

    #[tokio::test]
    async fn test_update_policy() {
        let store = PolicyStore::new(MockKmsClient::new());
        let tenant = Uuid::new_v4();
        let req = CreatePolicyRequest {
            spec: make_spec("original"),
        };

        let created = store.create(tenant, &req).await.unwrap();

        let mut updated_spec = make_spec("renamed");
        updated_spec.min_isvsvn = Some(10);
        let update_req = UpdatePolicyRequest { spec: updated_spec };

        let updated = store.update(tenant, created.id, &update_req).await.unwrap();
        assert_eq!(updated.name, "renamed");
        assert_eq!(updated.min_isvsvn, Some(10));
        assert!(updated.updated_at >= created.updated_at);
    }

    #[tokio::test]
    async fn test_delete_policy() {
        let store = PolicyStore::new(MockKmsClient::new());
        let tenant = Uuid::new_v4();
        let req = CreatePolicyRequest {
            spec: make_spec("to-delete"),
        };

        let created = store.create(tenant, &req).await.unwrap();
        store.delete(tenant, created.id).await.unwrap();

        let list = store.list(tenant).await;
        assert!(list.is_empty());
    }

    #[tokio::test]
    async fn test_evaluate_pass() {
        let store = PolicyStore::new(MockKmsClient::new());
        let tenant = Uuid::new_v4();
        let req = CreatePolicyRequest {
            spec: make_spec("eval-pass"),
        };

        let created = store.create(tenant, &req).await.unwrap();
        let vr = make_passing_result();
        let result = store.evaluate(tenant, created.id, &vr).await.unwrap();

        assert!(result.pass);
        assert!(result.fail_reason.is_none());
    }

    /// A policy that requires a measured root refuses where none was
    /// established - this store records no registration, so never - with
    /// the production evaluator's reason; the same policy without the flag
    /// passes the same result.
    #[tokio::test]
    async fn a_required_measured_root_refuses_where_none_was_established() {
        let store = PolicyStore::new(MockKmsClient::new());
        let tenant = Uuid::new_v4();
        let mut spec = make_spec("measured-root");
        spec.require_measured_root = true;
        let created = store
            .create(tenant, &CreatePolicyRequest { spec })
            .await
            .unwrap();
        let vr = make_passing_result();
        let result = store.evaluate(tenant, created.id, &vr).await.unwrap();
        assert!(!result.pass);
        assert_eq!(
            result.fail_reason.as_deref(),
            Some(occam_shared::measured_root::NOT_ESTABLISHED)
        );

        let plain = store
            .create(tenant, &CreatePolicyRequest { spec: make_spec("no-measured-root") })
            .await
            .unwrap();
        assert!(store.evaluate(tenant, plain.id, &vr).await.unwrap().pass);
    }

    #[tokio::test]
    async fn test_evaluate_mrenclave_mismatch() {
        let store = PolicyStore::new(MockKmsClient::new());
        let tenant = Uuid::new_v4();
        let req = CreatePolicyRequest {
            spec: make_spec("mrenclave-test"),
        };

        let created = store.create(tenant, &req).await.unwrap();
        let mut vr = make_passing_result();
        vr.mrenclave = m32(0xFF); // Not in whitelist

        let result = store.evaluate(tenant, created.id, &vr).await.unwrap();
        assert!(!result.pass);
        assert_eq!(
            result.fail_reason.as_deref(),
            Some("MRENCLAVE not in whitelist")
        );
    }

    /// The cutover of 2026-09-28: a policy that approves a 48-byte SEV-SNP
    /// measurement passes that measurement whole, and refuses its first 32
    /// bytes - the value every earlier build compared - as not listed.
    #[tokio::test]
    async fn a_32_byte_prefix_of_an_approved_48_byte_measurement_is_not_matched() {
        let store = PolicyStore::new(MockKmsClient::new());
        let tenant = Uuid::new_v4();
        let mut spec = make_spec("snp-full-length");
        spec.tee_types = vec![TeeType::SevSnp];
        spec.mrenclave_whitelist = vec![m48(0xAA)];
        spec.mrsigner_whitelist = vec![];
        let created = store
            .create(tenant, &CreatePolicyRequest { spec })
            .await
            .unwrap();

        let mut whole = make_passing_result();
        whole.tee_type = TeeType::SevSnp;
        whole.mrenclave = m48(0xAA);
        let result = store.evaluate(tenant, created.id, &whole).await.unwrap();
        assert!(result.pass, "the full 48 bytes are approved: {result:?}");

        let mut prefix = whole.clone();
        prefix.mrenclave = m32(0xAA);
        let result = store.evaluate(tenant, created.id, &prefix).await.unwrap();
        assert!(!result.pass, "a 32-byte prefix must match nothing");
        assert_eq!(
            result.fail_reason.as_deref(),
            Some("MRENCLAVE not in whitelist")
        );

        // And the detail answers the whole value, 96 hex characters.
        let detail = store.get(tenant, created.id).await.unwrap();
        assert_eq!(detail.mrenclave_whitelist_hex, vec!["aa".repeat(48)]);
    }

    #[tokio::test]
    async fn test_evaluate_mrsigner_mismatch() {
        let store = PolicyStore::new(MockKmsClient::new());
        let tenant = Uuid::new_v4();
        let req = CreatePolicyRequest {
            spec: make_spec("mrsigner-test"),
        };

        let created = store.create(tenant, &req).await.unwrap();
        let mut vr = make_passing_result();
        vr.mrsigner = m32(0xFF); // Not in whitelist

        let result = store.evaluate(tenant, created.id, &vr).await.unwrap();
        assert!(!result.pass);
        assert_eq!(
            result.fail_reason.as_deref(),
            Some("MRSIGNER not in whitelist")
        );
    }

    #[tokio::test]
    async fn test_evaluate_isvsvn_too_low() {
        let store = PolicyStore::new(MockKmsClient::new());
        let tenant = Uuid::new_v4();
        let req = CreatePolicyRequest {
            spec: make_spec("svn-test"),
        };

        let created = store.create(tenant, &req).await.unwrap();
        let mut vr = make_passing_result();
        vr.isvsvn = 1; // Below min_isvsvn of 2

        let result = store.evaluate(tenant, created.id, &vr).await.unwrap();
        assert!(!result.pass);
        assert_eq!(
            result.fail_reason.as_deref(),
            Some("ISV SVN below minimum required")
        );
    }

    #[tokio::test]
    async fn test_evaluate_tee_type_mismatch() {
        let store = PolicyStore::new(MockKmsClient::new());
        let tenant = Uuid::new_v4();
        let req = CreatePolicyRequest {
            spec: make_spec("tee-test"),
        };

        let created = store.create(tenant, &req).await.unwrap();
        let mut vr = make_passing_result();
        vr.tee_type = TeeType::SevSnp; // Policy only allows TDX

        let result = store.evaluate(tenant, created.id, &vr).await.unwrap();
        assert!(!result.pass);
        assert_eq!(
            result.fail_reason.as_deref(),
            Some("TEE type not allowed by policy")
        );
    }

    #[tokio::test]
    async fn test_evaluate_tcb_strict_rejects_sw_hardening() {
        let store = PolicyStore::new(MockKmsClient::new());
        let tenant = Uuid::new_v4();

        let mut spec = make_spec("tcb-strict");
        spec.tcb_policy = TcbPolicy::Strict;
        let req = CreatePolicyRequest { spec };

        let created = store.create(tenant, &req).await.unwrap();
        let mut vr = make_passing_result();
        vr.tcb_status = TcbStatus::SwHardeningNeeded;

        let result = store.evaluate(tenant, created.id, &vr).await.unwrap();
        assert!(!result.pass);
        assert_eq!(
            result.fail_reason.as_deref(),
            Some("TCB status not acceptable per policy")
        );
    }

    #[tokio::test]
    async fn test_evaluate_tcb_standard_accepts_sw_hardening() {
        let store = PolicyStore::new(MockKmsClient::new());
        let tenant = Uuid::new_v4();

        let mut spec = make_spec("tcb-standard");
        spec.tcb_policy = TcbPolicy::Standard;
        let req = CreatePolicyRequest { spec };

        let created = store.create(tenant, &req).await.unwrap();
        let mut vr = make_passing_result();
        vr.tcb_status = TcbStatus::SwHardeningNeeded;

        let result = store.evaluate(tenant, created.id, &vr).await.unwrap();
        assert!(result.pass);
    }

    #[tokio::test]
    async fn test_evaluate_tcb_standard_rejects_out_of_date() {
        let store = PolicyStore::new(MockKmsClient::new());
        let tenant = Uuid::new_v4();

        let mut spec = make_spec("tcb-standard-ood");
        spec.tcb_policy = TcbPolicy::Standard;
        let req = CreatePolicyRequest { spec };

        let created = store.create(tenant, &req).await.unwrap();
        let mut vr = make_passing_result();
        vr.tcb_status = TcbStatus::OutOfDate;

        let result = store.evaluate(tenant, created.id, &vr).await.unwrap();
        assert!(!result.pass);
    }

    #[tokio::test]
    async fn test_evaluate_tcb_permissive_accepts_out_of_date() {
        let store = PolicyStore::new(MockKmsClient::new());
        let tenant = Uuid::new_v4();

        let mut spec = make_spec("tcb-permissive");
        spec.tcb_policy = TcbPolicy::Permissive;
        let req = CreatePolicyRequest { spec };

        let created = store.create(tenant, &req).await.unwrap();
        let mut vr = make_passing_result();
        vr.tcb_status = TcbStatus::OutOfDate;

        let result = store.evaluate(tenant, created.id, &vr).await.unwrap();
        assert!(result.pass);
    }

    #[tokio::test]
    async fn test_evaluate_tcb_permissive_rejects_revoked() {
        let store = PolicyStore::new(MockKmsClient::new());
        let tenant = Uuid::new_v4();

        let mut spec = make_spec("tcb-permissive-revoked");
        spec.tcb_policy = TcbPolicy::Permissive;
        let req = CreatePolicyRequest { spec };

        let created = store.create(tenant, &req).await.unwrap();
        let mut vr = make_passing_result();
        vr.tcb_status = TcbStatus::Revoked;

        let result = store.evaluate(tenant, created.id, &vr).await.unwrap();
        assert!(!result.pass);
    }

    #[tokio::test]
    async fn test_evaluate_empty_mrenclave_falls_back_to_mrsigner() {
        let store = PolicyStore::new(MockKmsClient::new());
        let tenant = Uuid::new_v4();

        // SEV-SNP: its MRSIGNER is the ID key's digest, which a key proves.
        // A TDX result is never admitted on its MRSIGNER (MROWNER) alone,
        // S-TDXMROWNER (`pg_store`'s `s_tdxmrowner_*` test).
        let mut spec = make_spec("empty-mrenclave");
        spec.tee_types = vec![TeeType::SevSnp];
        spec.mrenclave_whitelist = vec![]; // Empty: must rely on MRSIGNER
        let req = CreatePolicyRequest { spec };

        let created = store.create(tenant, &req).await.unwrap();
        let vr = VerificationResult { tee_type: TeeType::SevSnp, ..make_passing_result() };
        let result = store.evaluate(tenant, created.id, &vr).await.unwrap();
        assert!(result.pass, "should pass via MRSIGNER whitelist");

        let mut vr_bad = VerificationResult { tee_type: TeeType::SevSnp, ..make_passing_result() };
        vr_bad.mrsigner = m32(0xFF);
        let result = store.evaluate(tenant, created.id, &vr_bad).await.unwrap();
        assert!(!result.pass, "MRSIGNER mismatch must fail-closed");
    }

    #[test]
    fn test_validate_rejects_empty_whitelists() {
        let mut spec = make_spec("no-whitelist");
        spec.mrenclave_whitelist = vec![];
        spec.mrsigner_whitelist = vec![];
        let err = validate_policy_spec(&spec).unwrap_err();
        assert!(matches!(err, PolicyError::ValidationFailed { .. }));
    }

    #[test]
    fn test_validate_empty_name() {
        let mut spec = make_spec("");
        spec.name = String::new();
        let err = validate_policy_spec(&spec).unwrap_err();
        assert!(matches!(err, PolicyError::ValidationFailed { .. }));
    }

    #[test]
    fn test_validate_no_tee_types() {
        let mut spec = make_spec("no-tee");
        spec.tee_types = vec![];
        let err = validate_policy_spec(&spec).unwrap_err();
        assert!(matches!(err, PolicyError::ValidationFailed { .. }));
    }

    #[test]
    fn test_validate_zero_ttl() {
        let mut spec = make_spec("zero-ttl");
        spec.attestation_ttl_secs = 0;
        let err = validate_policy_spec(&spec).unwrap_err();
        assert!(matches!(err, PolicyError::ValidationFailed { .. }));
    }

    /// A result lifetime outside one minute to one day is refused at write
    /// since 2026-09-28, where it used to be stored and clamped at issuance.
    #[test]
    fn an_attestation_ttl_outside_a_minute_to_a_day_is_refused() {
        for (ttl, ok) in [(59, false), (60, true), (86_400, true), (86_401, false), (31_536_000, false)] {
            let mut spec = make_spec("ttl-bounds");
            spec.attestation_ttl_secs = ttl;
            assert_eq!(validate_policy_spec(&spec).is_ok(), ok, "attestation_ttl_secs = {ttl}");
        }
    }

    #[test]
    fn test_mrenclave_serialization_roundtrip() {
        // Both lengths in one list: format 3 carries each entry's length.
        let hashes = vec![m32(0xAA), m48(0xBB), m32(0xCC)];
        let serialized = occam_shared::policy_whitelist::serialize(&hashes);
        let deserialized = occam_shared::policy_whitelist::deserialize(
            &serialized,
            occam_shared::policy_whitelist::CURRENT_FORMAT,
        )
        .unwrap();
        assert_eq!(deserialized, hashes);
    }

    #[test]
    fn test_mrenclave_deserialization_invalid_length() {
        // A length byte of 0x21 (33) names no digest length.
        let bad_data = vec![0x21u8; 34];
        let err = occam_shared::policy_whitelist::deserialize(
            &bad_data,
            occam_shared::policy_whitelist::CURRENT_FORMAT,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            occam_shared::policy_whitelist::WhitelistError::Malformed { offset: 0 }
        ));
    }
}
