//! Dry-run validation of policies against existing enclaves.
//!
//! Allows operators to test a policy against a simulated or real
//! verification result before deploying it. This is critical for
//! avoiding accidental lockouts when updating MRENCLAVE whitelists
//! or tightening TCB policy.
//!
//! SECURITY: Dry-run results are logged but NEVER affect the actual
//! attestation state of any enclave. The response must not leak
//! internal measurements.

// DryRun-prefixed types in the dry_run module follow oCCAM convention.
#![allow(clippy::module_name_repetitions)]

use occam_shared::{Measurement, PolicyResult, TcbStatus, TeeType};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::gpu_policy;
use crate::pg_store::PgPolicyStore;
#[cfg(test)]
use crate::policy::PolicyStore;
use crate::policy::{PolicyDetail, VerificationResult};
#[cfg(test)]
use occam_shared::kms_client::KmsClient;
use occam_shared::PolicyError;

/// The two operations [`execute_dry_run`] needs from a policy store.
///
/// This crate has two stores with byte-identical `get` and `evaluate`
/// signatures and no trait between them: `PgPolicyStore`, which runs in
/// production, and `PolicyStore`, which is in-memory, is what the tests
/// use and exists under `#[cfg(test)]` only (since 2026-12-05). `execute_dry_run` was narrowed to the concrete PostgreSQL type,
/// which is why its own tests stopped compiling against the other one.
///
/// The missing abstraction was not only a compilation problem. Nothing
/// required the two `evaluate` implementations to agree, and they drifted:
/// the in-memory one refused a policy with both whitelists empty while the
/// PostgreSQL one accepted any measurement - fail-closed against fail-open,
/// in the pair where only the fail-closed half was covered by tests. A
/// shared trait is what makes that class of divergence visible.
#[async_trait::async_trait]
pub trait PolicyEvaluator: Send + Sync {
    /// Fetch a policy's detail.
    async fn get(&self, tenant_id: Uuid, policy_id: Uuid) -> Result<PolicyDetail, PolicyError>;

    /// Evaluate a verification result against a policy.
    async fn evaluate(
        &self,
        tenant_id: Uuid,
        policy_id: Uuid,
        result: &VerificationResult,
    ) -> Result<occam_shared::PolicyResult, PolicyError>;
}

// `clippy::use_self` wants `Self::get` here. The explicit type name is
// what disambiguates the *inherent* `PgPolicyStore::get` from the trait
// method being implemented on the very next line. Inherent methods do win
// that resolution, so `Self::` would compile - and a reader would have to
// know that rule to see this is not infinite recursion. Explicit is worth
// the lint.
#[allow(clippy::use_self)]
#[async_trait::async_trait]
impl PolicyEvaluator for PgPolicyStore {
    async fn get(&self, tenant_id: Uuid, policy_id: Uuid) -> Result<PolicyDetail, PolicyError> {
        PgPolicyStore::get(self, tenant_id, policy_id).await
    }

    async fn evaluate(
        &self,
        tenant_id: Uuid,
        policy_id: Uuid,
        result: &VerificationResult,
    ) -> Result<occam_shared::PolicyResult, PolicyError> {
        PgPolicyStore::evaluate(self, tenant_id, policy_id, result).await
    }
}

#[cfg(test)]
#[allow(clippy::use_self)] // same reasoning as the impl above
#[async_trait::async_trait]
impl<K: KmsClient + Send + Sync> PolicyEvaluator for PolicyStore<K> {
    async fn get(&self, tenant_id: Uuid, policy_id: Uuid) -> Result<PolicyDetail, PolicyError> {
        PolicyStore::<K>::get(self, tenant_id, policy_id).await
    }

    async fn evaluate(
        &self,
        tenant_id: Uuid,
        policy_id: Uuid,
        result: &VerificationResult,
    ) -> Result<occam_shared::PolicyResult, PolicyError> {
        PolicyStore::<K>::evaluate(self, tenant_id, policy_id, result).await
    }
}

// =============================================================================
// Dry-run request/response
// =============================================================================

/// Request body for a dry-run policy validation.
///
/// The caller provides a simulated verification result that will be
/// evaluated against the specified policy without any side effects.
///
/// SECURITY: The MRENCLAVE/MRSIGNER fields are hex-encoded strings
/// in the API layer. They are decoded internally and never echoed
/// back in error responses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DryRunRequest {
    /// TEE type to simulate.
    pub tee_type: TeeType,
    /// MRENCLAVE measurement, hex: 96 characters (SEV-SNP, TDX) or 64 (a
    /// 32-byte value).
    pub mrenclave_hex: String,
    /// MRSIGNER measurement, hex: 64 or 96 characters.
    pub mrsigner_hex: String,
    /// ISV SVN to simulate.
    pub isvsvn: u16,
    /// TCB status to simulate.
    pub tcb_status: TcbStatus,
    /// Simulated GPU reports (optional).
    pub gpu_simulation: Option<GpuSimulation>,
    /// A simulated TCB posture (TCB-POSTURE P8), judged by a policy that
    /// requires one; absent is a result that carries none.
    #[serde(default)]
    pub tcb_posture: Option<occam_shared::tcb_baseline::TcbPosture>,
}

/// Simulated GPU facts for dry-run: `gpu_count` identical GPUs, indices `0`
/// to `gpu_count - 1` (lot B300-07/08: the isolation kind is the count's, and
/// SPDM is no longer a fact of its own, Q-16).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuSimulation {
    /// Number of GPUs to simulate.
    pub gpu_count: u8,
    /// GPU model to simulate.
    pub model: occam_shared::GpuModel,
    /// The CC mode each GPU reports.
    pub cc_mode: gpu_policy::GpuCcMode,
    /// VBIOS version string.
    pub firmware_version: String,
    /// Driver version string.
    pub driver_version: String,
    /// The TCB status each GPU's verdict gives, `UpToDate` when absent.
    #[serde(default = "up_to_date")]
    pub tcb_status: TcbStatus,
}

const fn up_to_date() -> TcbStatus {
    TcbStatus::UpToDate
}

/// Response for a dry-run policy validation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DryRunResponse {
    /// The policy evaluation result.
    pub result: PolicyResult,
    /// Individual check results for diagnostics.
    pub checks: Vec<DryRunCheck>,
}

/// A single check result within a dry-run evaluation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DryRunCheck {
    /// Name of the check.
    pub name: String,
    /// Whether the check passed.
    pub passed: bool,
    /// Description (generic, no internal details).
    pub detail: String,
}

// =============================================================================
// Dry-run execution
// =============================================================================

/// Executes a dry-run policy evaluation.
///
/// This decodes the hex-encoded measurements, builds a simulated
/// `VerificationResult`, and evaluates it against the stored policy.
/// Additionally, it produces per-check diagnostic output.
///
/// # Errors
///
/// Returns `PolicyError::ValidationFailed` if the request contains
/// invalid hex strings. Returns `PolicyError::NotFound` if the policy
/// does not exist.
pub async fn execute_dry_run<S: PolicyEvaluator>(
    store: &S,
    tenant_id: Uuid,
    policy_id: Uuid,
    request: &DryRunRequest,
) -> Result<DryRunResponse, PolicyError> {
    // Decode hex measurements.
    let mrenclave = decode_hex_measurement(&request.mrenclave_hex, "MRENCLAVE")?;
    let mrsigner = decode_hex_measurement(&request.mrsigner_hex, "MRSIGNER")?;

    // Build simulated GPU facts if provided.
    let gpu_facts = request
        .gpu_simulation
        .as_ref()
        .map_or_else(Vec::new, build_simulated_gpu_facts);

    // Build verification result.
    let vr = VerificationResult {
        tee_type: request.tee_type,
        mrenclave,
        mrsigner,
        isvsvn: request.isvsvn,
        tcb_status: request.tcb_status,
        gpu_facts,
        tcb_posture: request.tcb_posture.clone(),
    };

    // Run the full evaluation.
    let result = store.evaluate(tenant_id, policy_id, &vr).await?;

    // Build per-check diagnostics.
    let detail = store.get(tenant_id, policy_id).await?;
    let checks = build_check_diagnostics(&vr, &detail);

    tracing::info!(
        policy_id = %policy_id,
        tenant_id = %tenant_id,
        dry_run_pass = result.pass,
        "Dry-run evaluation completed"
    );

    Ok(DryRunResponse { result, checks })
}

/// Decodes a hex-encoded measurement at its full length: 64 hex characters
/// (32 bytes) or 96 (48 bytes, SEV-SNP and TDX), through
/// `occam_shared::Measurement`, the one parser. Any other length is refused,
/// and a 48-byte value is never shortened.
fn decode_hex_measurement(hex: &str, field_name: &str) -> Result<Measurement, PolicyError> {
    Measurement::from_hex(hex).map_err(|e| PolicyError::ValidationFailed {
        reason: format!("{field_name} must be 64 or 96 hex characters: {e}"),
    })
}

/// Lowercase hex of any byte string (a policy digest, for one).
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// Simple hex decoder.
pub fn hex_decode(hex: &str) -> Result<Vec<u8>, ()> {
    if !hex.len().is_multiple_of(2) {
        return Err(());
    }

    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for i in (0..hex.len()).step_by(2) {
        let high = hex_char_to_nibble(hex.as_bytes()[i])?;
        let low = hex_char_to_nibble(hex.as_bytes()[i + 1])?;
        bytes.push((high << 4) | low);
    }
    Ok(bytes)
}

/// Converts a hex ASCII character to its nibble value.
const fn hex_char_to_nibble(c: u8) -> Result<u8, ()> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(()),
    }
}

/// Builds simulated GPU facts from a `GpuSimulation`.
fn build_simulated_gpu_facts(sim: &GpuSimulation) -> Vec<gpu_policy::GpuFact> {
    (0..sim.gpu_count)
        .map(|index| gpu_policy::GpuFact {
            index,
            model: Some(sim.model),
            // A simulation states its mode and versions: the dry-run is the
            // one input that carries a CC mode (C-33, `gpu_policy`).
            cc_mode: Some(sim.cc_mode),
            driver_version: Some(sim.driver_version.clone()),
            vbios_version: Some(sim.firmware_version.clone()),
            tcb_status: sim.tcb_status,
        })
        .collect()
}

/// Builds per-check diagnostic output for the dry-run response.
/// Does the policy name anything at all?
///
/// SECURITY / consistency: the production evaluator refuses a policy whose
/// two whitelists are both empty - `pg_store.rs`, "policy identifies no
/// permitted measurement or signer" - because each individual check there is
/// guarded by `!whitelist.is_empty()`, so with both empty every measurement
/// and every signer passes.
///
/// The overall dry-run verdict was never wrong: it comes from
/// `store.evaluate`, which *is* the production evaluator, so a both-empty
/// policy already reported `pass: false` with that reason. What was wrong is
/// the part a tenant reads. Every per-check line said `passed: true`, and two
/// of them said "(all allowed)", so the response carried an overall failure
/// beside a list claiming every check had passed, and nothing in it named the
/// reason. A diagnostic that contradicts its own verdict is worse than no
/// diagnostic: it sends the reader looking for a bug somewhere else.
///
/// Extracted rather than inlined because it pushed `build_check_diagnostics`
/// past clippy's 100-line limit, and because it is a decision about the
/// policy as a whole rather than a check on one of its fields.
fn identifies_a_build(detail: &crate::policy::PolicyDetail) -> DryRunCheck {
    let identifies_something = !detail.mrenclave_whitelist_hex.is_empty()
        || !detail.mrsigner_whitelist_hex.is_empty();
    DryRunCheck {
        name: "policy_identifies_a_build".to_owned(),
        passed: identifies_something,
        detail: if identifies_something {
            "the policy names at least one permitted measurement or signer".to_owned()
        } else {
            // Word for word the production failure, deliberately: a tenant
            // who reads both should not have to work out that they are the
            // same refusal.
            "policy identifies no permitted measurement or signer".to_owned()
        },
    }
}

fn build_check_diagnostics(vr: &VerificationResult, detail: &crate::policy::PolicyDetail) -> Vec<DryRunCheck> {
    let mut checks = Vec::new();

    // Check 1: TEE type.
    let tee_pass = detail.tee_types.contains(&vr.tee_type);
    checks.push(DryRunCheck {
        name: "tee_type".to_owned(),
        passed: tee_pass,
        detail: if tee_pass {
            format!("{} is allowed", vr.tee_type)
        } else {
            format!("{} is not in the allowed TEE types", vr.tee_type)
        },
    });

    checks.push(identifies_a_build(detail));

    // Check 3: MRENCLAVE. The whole value's hex against the stored entries'
    // hex, both lowercase from `Measurement::to_hex`: a 64-character prefix
    // of a 96-character entry is a different string and does not match.
    // A TDX result needs its TD measurement listed (S-TDXMROWNER): the
    // evaluator's one function, so this check says what the verdict does.
    let mrenclave_hex = vr.mrenclave.to_hex();
    let signer_alone = occam_shared::policy_rules::tdx_signer_alone_refusal(
        vr.tee_type,
        !detail.mrenclave_whitelist_hex.is_empty(),
    );
    let mrenclave_pass = signer_alone.is_none()
        && (detail.mrenclave_whitelist_hex.is_empty() || detail.mrenclave_whitelist_hex.contains(&mrenclave_hex));
    checks.push(DryRunCheck {
        name: "mrenclave".to_owned(),
        passed: mrenclave_pass,
        detail: signer_alone.unwrap_or_else(|| if detail.mrenclave_whitelist_hex.is_empty() {
            // Not a wildcard: with this list empty the MRSIGNER list is
            // what constrains the policy, and the check above fails if
            // that one is empty too.
            "no MRENCLAVE whitelist - MRSIGNER is what constrains this policy".to_owned()
        } else if mrenclave_pass {
            "MRENCLAVE is in the whitelist".to_owned()
        } else {
            "MRENCLAVE is not in the whitelist".to_owned()
        }),
    });

    // Check 4: MRSIGNER.
    let mrsigner_hex = vr.mrsigner.to_hex();
    let mrsigner_pass = detail.mrsigner_whitelist_hex.is_empty()
        || detail.mrsigner_whitelist_hex.contains(&mrsigner_hex);
    checks.push(DryRunCheck {
        name: "mrsigner".to_owned(),
        passed: mrsigner_pass,
        detail: if detail.mrsigner_whitelist_hex.is_empty() {
            "no MRSIGNER whitelist - MRENCLAVE is what constrains this policy".to_owned()
        } else if mrsigner_pass {
            "MRSIGNER is in the whitelist".to_owned()
        } else {
            "MRSIGNER is not in the whitelist".to_owned()
        },
    });

    // Check 5: ISV SVN.
    let svn_pass = detail.min_isvsvn.is_none_or(|min| vr.isvsvn >= min);
    checks.push(DryRunCheck {
        name: "isvsvn".to_owned(),
        passed: svn_pass,
        detail: detail.min_isvsvn.map_or_else(
            || "No minimum ISV SVN configured".to_owned(),
            |min| {
                if svn_pass {
                    format!("ISV SVN {} >= minimum {min}", vr.isvsvn)
                } else {
                    format!("ISV SVN {} < minimum {min}", vr.isvsvn)
                }
            },
        ),
    });

    // Check 5: TCB status.
    let tcb_pass = detail.tcb_policy.accepts(vr.tcb_status);
    checks.push(DryRunCheck {
        name: "tcb_status".to_owned(),
        passed: tcb_pass,
        detail: if tcb_pass {
            format!(
                "TCB status {} is acceptable under {:?} policy",
                vr.tcb_status, detail.tcb_policy
            )
        } else {
            format!(
                "TCB status {} is NOT acceptable under {:?} policy",
                vr.tcb_status, detail.tcb_policy
            )
        },
    });

    // Check 6: GPU policy (if applicable).
    if let Some(ref gpu_spec) = detail.gpu_policy {
        let gpu_result = gpu_policy::evaluate_gpu_policy(gpu_spec, detail.tcb_policy, &vr.gpu_facts);
        checks.push(DryRunCheck {
            name: "gpu_policy".to_owned(),
            passed: gpu_result.pass,
            detail: if gpu_result.pass {
                "GPU policy checks passed".to_owned()
            } else {
                gpu_result
                    .fail_reason
                    .unwrap_or_else(|| "GPU policy check failed".to_owned())
            },
        });
    }

    checks
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{CreatePolicyRequest, PolicyStore};
    use occam_shared::kms_client::MockKmsClient;
    use occam_shared::{GpuModel, GpuPolicySpec, PolicySpec, TcbPolicy};

    /// Helper: minimal policy spec.
    fn make_spec() -> PolicySpec {
        PolicySpec {
            name: "dry-run-test".to_owned(),
            tee_types: vec![TeeType::Tdx],
            mrenclave_whitelist: vec![Measurement::from_bytes(&[0xAA; 32]).unwrap()],
            mrsigner_whitelist: vec![Measurement::from_bytes(&[0xBB; 32]).unwrap()],
            min_isvsvn: Some(2),
            tcb_policy: TcbPolicy::Standard,
            attestation_ttl_secs: 3600,
            cert_ttl_secs: 86400,
            require_split_secret: false,
            require_measured_root: false,
            gpu_policy: None,
        }
    }

    /// Helper: matching dry-run request.
    fn make_dry_run_request() -> DryRunRequest {
        DryRunRequest {
            tee_type: TeeType::Tdx,
            mrenclave_hex: "aa".repeat(32),
            mrsigner_hex: "bb".repeat(32),
            isvsvn: 5,
            tcb_status: TcbStatus::UpToDate,
            gpu_simulation: None,
            tcb_posture: None,
        }
    }

    #[tokio::test]
    async fn test_dry_run_pass() {
        let store = PolicyStore::new(MockKmsClient::new());
        let tenant = Uuid::new_v4();
        let req = CreatePolicyRequest { spec: make_spec() };
        let created = store.create(tenant, &req).await.unwrap();

        let dr = make_dry_run_request();
        let response = execute_dry_run(&store, tenant, created.id, &dr)
            .await
            .unwrap();

        assert!(response.result.pass);
        assert!(response.checks.iter().all(|c| c.passed));
    }

    #[tokio::test]
    async fn test_dry_run_mrenclave_fail() {
        let store = PolicyStore::new(MockKmsClient::new());
        let tenant = Uuid::new_v4();
        let req = CreatePolicyRequest { spec: make_spec() };
        let created = store.create(tenant, &req).await.unwrap();

        let mut dr = make_dry_run_request();
        dr.mrenclave_hex = "ff".repeat(32); // Not whitelisted

        let response = execute_dry_run(&store, tenant, created.id, &dr)
            .await
            .unwrap();

        assert!(!response.result.pass);
        let mrenclave_check = response
            .checks
            .iter()
            .find(|c| c.name == "mrenclave")
            .unwrap();
        assert!(!mrenclave_check.passed);
    }

    #[tokio::test]
    async fn test_dry_run_tcb_strict_fail() {
        let store = PolicyStore::new(MockKmsClient::new());
        let tenant = Uuid::new_v4();
        let mut spec = make_spec();
        spec.tcb_policy = TcbPolicy::Strict;
        let req = CreatePolicyRequest { spec };
        let created = store.create(tenant, &req).await.unwrap();

        let mut dr = make_dry_run_request();
        dr.tcb_status = TcbStatus::SwHardeningNeeded;

        let response = execute_dry_run(&store, tenant, created.id, &dr)
            .await
            .unwrap();

        assert!(!response.result.pass);
        let tcb_check = response
            .checks
            .iter()
            .find(|c| c.name == "tcb_status")
            .unwrap();
        assert!(!tcb_check.passed);
    }

    #[tokio::test]
    async fn test_dry_run_with_gpu_simulation() {
        let store = PolicyStore::new(MockKmsClient::new());
        let tenant = Uuid::new_v4();
        let mut spec = make_spec();
        spec.gpu_policy = Some(GpuPolicySpec {
            required: true,
            allowed_models: vec![GpuModel::B300],
            cc_mode_required: true,
            min_driver_version: None,
            allowed_firmware_versions: vec![],
            isolation_modes: vec![],
            co_attestation_required: true,
            spdm_required: true,
            min_count: 0,
            dev_mode_refused: true,
        });
        let req = CreatePolicyRequest { spec };
        let created = store.create(tenant, &req).await.unwrap();

        let mut dr = make_dry_run_request();
        dr.gpu_simulation = Some(GpuSimulation {
            gpu_count: 1,
            model: GpuModel::B300,
            cc_mode: gpu_policy::GpuCcMode::On,
            firmware_version: "96.00.5e.00.00".to_owned(),
            driver_version: "535.129.03".to_owned(),
            tcb_status: TcbStatus::UpToDate,
        });

        let response = execute_dry_run(&store, tenant, created.id, &dr)
            .await
            .unwrap();

        assert!(response.result.pass);
        let gpu_check = response
            .checks
            .iter()
            .find(|c| c.name == "gpu_policy")
            .unwrap();
        assert!(gpu_check.passed);
    }

    #[tokio::test]
    async fn test_dry_run_gpu_cc_mode_fail() {
        let store = PolicyStore::new(MockKmsClient::new());
        let tenant = Uuid::new_v4();
        let mut spec = make_spec();
        spec.gpu_policy = Some(GpuPolicySpec {
            required: true,
            allowed_models: vec![GpuModel::B300],
            cc_mode_required: true,
            min_driver_version: None,
            allowed_firmware_versions: vec![],
            isolation_modes: vec![],
            co_attestation_required: true,
            spdm_required: true,
            min_count: 0,
            dev_mode_refused: true,
        });
        let req = CreatePolicyRequest { spec };
        let created = store.create(tenant, &req).await.unwrap();

        let mut dr = make_dry_run_request();
        dr.gpu_simulation = Some(GpuSimulation {
            gpu_count: 1,
            model: GpuModel::B300,
            cc_mode: gpu_policy::GpuCcMode::Off, // Policy requires CC mode
            firmware_version: "96.00.5e.00.00".to_owned(),
            driver_version: "535.129.03".to_owned(),
            tcb_status: TcbStatus::UpToDate,
        });

        let response = execute_dry_run(&store, tenant, created.id, &dr)
            .await
            .unwrap();

        assert!(!response.result.pass);
        let gpu_check = response
            .checks
            .iter()
            .find(|c| c.name == "gpu_policy")
            .unwrap();
        assert!(!gpu_check.passed);
    }

    #[tokio::test]
    async fn test_dry_run_invalid_hex() {
        let store = PolicyStore::new(MockKmsClient::new());
        let tenant = Uuid::new_v4();
        let req = CreatePolicyRequest { spec: make_spec() };
        let created = store.create(tenant, &req).await.unwrap();

        let mut dr = make_dry_run_request();
        dr.mrenclave_hex = "not_valid_hex_at_all".to_owned();

        let err = execute_dry_run(&store, tenant, created.id, &dr)
            .await
            .unwrap_err();
        assert!(matches!(err, PolicyError::ValidationFailed { .. }));
    }

    #[tokio::test]
    async fn test_dry_run_wrong_hex_length() {
        let store = PolicyStore::new(MockKmsClient::new());
        let tenant = Uuid::new_v4();
        let req = CreatePolicyRequest { spec: make_spec() };
        let created = store.create(tenant, &req).await.unwrap();

        let mut dr = make_dry_run_request();
        dr.mrenclave_hex = "aa".repeat(16); // 32 chars, should be 64

        let err = execute_dry_run(&store, tenant, created.id, &dr)
            .await
            .unwrap_err();
        assert!(matches!(err, PolicyError::ValidationFailed { .. }));
    }

    /// A SEV-SNP dry run at the full length: 96 hex characters are accepted
    /// and pass a policy approving them, and the first 64 of them - what a
    /// dry run had to send before 2026-09-28 - are refused, overall and in
    /// the `mrenclave` line.
    #[tokio::test]
    async fn test_dry_run_matches_96_hex_and_not_its_64_hex_prefix() {
        let store = PolicyStore::new(MockKmsClient::new());
        let tenant = Uuid::new_v4();
        let mut spec = make_spec();
        spec.tee_types = vec![TeeType::SevSnp];
        spec.mrenclave_whitelist = vec![Measurement::from_bytes(&[0xAA; 48]).unwrap()];
        spec.mrsigner_whitelist = vec![];
        let created = store.create(tenant, &CreatePolicyRequest { spec }).await.unwrap();

        let mut dr = make_dry_run_request();
        dr.tee_type = TeeType::SevSnp;
        dr.mrenclave_hex = "aa".repeat(48);
        let whole = execute_dry_run(&store, tenant, created.id, &dr).await.unwrap();
        assert!(whole.result.pass, "{whole:?}");
        assert!(whole.checks.iter().find(|c| c.name == "mrenclave").unwrap().passed);

        dr.mrenclave_hex = "aa".repeat(32);
        let prefix = execute_dry_run(&store, tenant, created.id, &dr).await.unwrap();
        assert!(!prefix.result.pass);
        assert!(!prefix.checks.iter().find(|c| c.name == "mrenclave").unwrap().passed);
    }

    #[test]
    fn test_hex_decode_valid() {
        let decoded = hex_decode("aabbccdd").unwrap();
        assert_eq!(decoded, vec![0xAA, 0xBB, 0xCC, 0xDD]);
    }

    #[test]
    fn test_hex_decode_invalid() {
        assert!(hex_decode("zz").is_err());
        assert!(hex_decode("abc").is_err()); // Odd length
    }

    #[test]
    fn test_diagnostics_count() {
        // Without a GPU policy: tee_type, policy_identifies_a_build,
        // mrenclave, mrsigner, isvsvn, tcb_status = 6. It was 5 until
        // `policy_identifies_a_build` was added on 2026-09-07.
        let vr = VerificationResult {
            tee_type: TeeType::Tdx,
            mrenclave: Measurement::from_bytes(&[0xAA; 32]).unwrap(),
            mrsigner: Measurement::from_bytes(&[0xBB; 32]).unwrap(),
            isvsvn: 5,
            tcb_status: TcbStatus::UpToDate,
            gpu_facts: vec![],
            tcb_posture: None,
        };
        let detail = crate::policy::PolicyDetail {
            id: Uuid::new_v4(),
            tenant_id: Uuid::new_v4(),
            name: "test".to_owned(),
            tee_types: vec![TeeType::Tdx],
            mrenclave_whitelist_hex: vec!["aa".repeat(32)],
            mrsigner_whitelist_hex: vec!["bb".repeat(32)],
            min_isvsvn: Some(2),
            tcb_policy: TcbPolicy::Standard,
            attestation_ttl_secs: 3600,
            cert_ttl_secs: 86400,
            gpu_policy: None,
            require_measured_root: false,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };

        let checks = build_check_diagnostics(&vr, &detail);
        assert_eq!(checks.len(), 6);
        assert!(checks.iter().all(|c| c.passed));

        // The case the new check exists for. This fixture names both a
        // measurement and a signer, so it passes; the interesting one is the
        // fixture nobody had written, where both lists are empty. The
        // production evaluator has always refused that shape - the
        // diagnostics used to report that every check passed, beside an
        // overall failure, and never named the reason.
        let names_nothing = crate::policy::PolicyDetail {
            mrenclave_whitelist_hex: vec![],
            mrsigner_whitelist_hex: vec![],
            ..detail
        };
        let checks = build_check_diagnostics(&vr, &names_nothing);
        let named = checks
            .iter()
            .find(|c| c.name == "policy_identifies_a_build")
            .expect("the check is emitted for every policy");
        assert!(!named.passed);
        assert_eq!(
            named.detail, "policy identifies no permitted measurement or signer",
            "the wording is the production evaluator's, so a tenant reading \
             both does not have to work out that it is the same refusal"
        );

        // S-TDXMROWNER: a TDX policy listing a signer and no measurement
        // fails the `mrenclave` check with the evaluator's sentence; the
        // same policy under SEV-SNP passes it, as before.
        let signer_alone = crate::policy::PolicyDetail {
            mrsigner_whitelist_hex: vec!["bb".repeat(32)],
            ..names_nothing
        };
        let mrenclave = |vr: &VerificationResult| {
            build_check_diagnostics(vr, &signer_alone)
                .into_iter()
                .find(|c| c.name == "mrenclave")
                .expect("the check is emitted for every policy")
        };
        let tdx = mrenclave(&vr);
        assert!(!tdx.passed);
        assert_eq!(tdx.detail, occam_shared::policy_rules::TDX_SIGNER_ALONE_REFUSAL);
        assert!(mrenclave(&VerificationResult { tee_type: TeeType::SevSnp, ..vr }).passed);
    }
}
