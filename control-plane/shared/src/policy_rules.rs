//! The rules a policy must satisfy before it is stored.
//!
//! # Why this is in `shared`
//!
//! Two services write the `policies` table, and only one of them ran these
//! checks. `policy-engine` validated every spec it persisted; `api-gw` -
//! the path the documented REST API actually takes - validated the
//! whitelists and nothing else, so the rules the how-to guide lists as
//! "genuinely strict" applied to the internal path and not to the public
//! one. A policy created through the documented API could carry a negative
//! TTL, no TEE type, or co-attestation without the SPDM transcript that
//! carries the binding.
//!
//! Same shape as [`crate::policy_whitelist`] and [`crate::attest_binding`]:
//! where two sides have to agree, there is one function.

use crate::types::{GpuIsolationKind, GpuPolicySpec, PolicySpec, TeeType};
use crate::PolicyError;

/// The TEE type a string names, whatever case it is written in.
///
/// `TeeType` serialises as SCREAMING_SNAKE_CASE, and the guide's own
/// example writes `sev_snp_with_nvidia_gpu` in lowercase. Both name the
/// same hardware, so both parse; anything else is refused rather than
/// stored. An unrecognised string used to be stored verbatim and then
/// dropped by `parse_tee_type` on the read side, which turned a typo into a
/// policy that quietly matched nothing.
///
/// # Errors
///
/// Returns the offending string when it names no TEE type.
pub fn parse_tee_type(s: &str) -> Result<TeeType, String> {
    let upper = s.trim().to_ascii_uppercase();
    serde_json::from_value::<TeeType>(serde_json::Value::String(upper)).map_err(|_| s.to_owned())
}

/// The canonical stored spelling of a TEE type.
#[must_use]
pub fn tee_type_to_str(t: TeeType) -> String {
    serde_json::to_value(t)
        .ok()
        .and_then(|v| v.as_str().map(ToOwned::to_owned))
        .unwrap_or_default()
}

/// The GPU model a string names, or `None`.
///
/// `api-gw` writes `policies.gpu_allowed_models` and `policy-engine` reads
/// it, so the two have to spell a model identically - and they each had
/// their own table. Until lot B300-07/08 a model the reader did not
/// recognise was dropped, which silently *widened* a policy: "H100 only" with
/// a typo became "any GPU" (C-24). Every reader now refuses it
/// ([`gpu_policy_of`]), and every writer answers `400`.
///
/// `B300` alone, in any case (the user's decision of 2026-10-13, C-71):
/// `H100`, `H200`, `B100`, `B200` and `MI300X` are unknown models since.
#[must_use]
pub fn parse_gpu_model(s: &str) -> Option<crate::types::GpuModel> {
    use crate::types::GpuModel;
    match s.trim().to_ascii_uppercase().as_str() {
        "B300" => Some(GpuModel::B300),
        _ => None,
    }
}

/// Whether a policy has a GPU part: its GPU constraints apply, and a signed
/// set encodes them (D4, lot B300-07/08).
///
/// `gpu_required` makes a result without GPU evidence fail and applies the
/// constraints to every GPU; `gpu_constrained` applies them without
/// requiring a GPU (AI-POL-01). The one rule the signed-set loader, the
/// evaluator's reader and api-gw's writer ask, so that none of them encodes a
/// GPU part the others do not evaluate (C-01).
#[must_use]
pub const fn gpu_constraints_apply(required: bool, constrained: bool) -> bool {
    required || constrained
}

/// The largest `gpu_min_count` a policy may state: as many GPUs as one
/// attestation may carry evidence for (D12).
pub const GPU_MIN_COUNT_MAX: u8 = 16;

// The minimum is a count of evidences: it may not ask for more than an
// attestation may carry. Checked when the crate compiles.
const _: () = assert!(GPU_MIN_COUNT_MAX as usize == crate::gpu_evidence::MAX_EVIDENCES);

/// A GPU driver or VBIOS version read as numbers (AI-POL-04, lot B300-07/08).
///
/// Compared component by component, never as text: `595.100.1` is above
/// `595.58.03`, which a comparison of the two strings says the other way
/// round (C-26). Built only by [`driver_version`] and [`vbios_version`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpuVersion(Vec<u32>);

impl GpuVersion {
    /// Whether this version is at or above `floor`, component by component, a
    /// component one of them lacks counting as `0` (`535.129` is
    /// `535.129.0`).
    #[must_use]
    pub fn at_least(&self, floor: &Self) -> bool {
        let len = self.0.len().max(floor.0.len());
        for i in 0..len {
            let mine = self.0.get(i).copied().unwrap_or(0);
            let theirs = floor.0.get(i).copied().unwrap_or(0);
            if mine != theirs {
                return mine > theirs;
            }
        }
        true
    }
}

/// Reads `text` as `radix` components of 1 to `max_digits` digits each,
/// between 1 and `max_components` of them, separated by `.`; `None` for
/// anything else, an empty component included.
fn version_of(text: &str, radix: u32, max_digits: usize, max_components: usize) -> Option<GpuVersion> {
    let parts: Vec<&str> = text.split('.').collect();
    if parts.is_empty() || parts.len() > max_components {
        return None;
    }
    parts
        .iter()
        .map(|part| {
            let ok = !part.is_empty()
                && part.len() <= max_digits
                && part.chars().all(|c| c.is_digit(radix));
            if ok {
                u32::from_str_radix(part, radix).ok()
            } else {
                None
            }
        })
        .collect::<Option<Vec<u32>>>()
        .map(GpuVersion)
}

/// An NVIDIA driver version (`595.58.03`): one to four decimal components of
/// one to nine ASCII digits, separated by `.`. `None` for anything else.
#[must_use]
pub fn driver_version(text: &str) -> Option<GpuVersion> {
    version_of(text, 10, 9, 4)
}

/// A GPU VBIOS version (`97.00.82.00.0F`), or `None`.
///
/// One to six hexadecimal components of one to eight digits, any case,
/// separated by `.`. `96.00.5E.00.01` and `96.00.5e.00.01` are the same
/// version.
#[must_use]
pub fn vbios_version(text: &str) -> Option<GpuVersion> {
    version_of(text, 16, 8, 6)
}

/// The GPU columns of a stored policy row, as the readers select them.
#[allow(
    clippy::struct_excessive_bools,
    reason = "one field per stored column: each switch is a column of its own, read by name"
)]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GpuColumns {
    /// `gpu_required`.
    pub required: bool,
    /// `gpu_constrained`.
    pub constrained: bool,
    /// `gpu_allowed_models`.
    pub allowed_models: Option<Vec<String>>,
    /// `gpu_cc_mode_required`.
    pub cc_mode_required: bool,
    /// `gpu_co_attestation_req`.
    pub co_attestation_required: bool,
    /// `gpu_spdm_required`.
    pub spdm_required: bool,
    /// `gpu_allowed_firmwares`.
    pub allowed_firmwares: Option<Vec<String>>,
    /// `gpu_isolation_modes`.
    pub isolation_modes: Option<Vec<String>>,
    /// `gpu_min_driver_version`.
    pub min_driver_version: Option<String>,
    /// `gpu_min_count`.
    pub min_count: i16,
    /// `gpu_dev_mode_refused`.
    pub dev_mode_refused: bool,
}

/// The GPU part of a stored row, `None` when it has none
/// ([`gpu_constraints_apply`]), and the one reading every reader of the
/// columns shares (lot B300-07/08).
///
/// A value the service does not know is refused, never dropped (C-24): a
/// model other than `B300`, an isolation kind other than `dedicated` and
/// `multi_gpu` (`mig` included, D3), a minimum count outside `0` to
/// [`GPU_MIN_COUNT_MAX`], a driver or VBIOS version that is not numbers. A
/// policy that silently lost an entry would admit more than its author
/// wrote. `co_attestation_required` and `spdm_required` are carried as
/// stored and never refused here: the evaluator ignores them and no stored
/// row is rewritten (Q-16).
///
/// # Errors
///
/// The sentence naming the stored value that refused.
pub fn gpu_policy_of(columns: &GpuColumns) -> Result<Option<GpuPolicySpec>, String> {
    if !gpu_constraints_apply(columns.required, columns.constrained) {
        return Ok(None);
    }
    let allowed_models = columns
        .allowed_models
        .iter()
        .flatten()
        .map(|m| {
            parse_gpu_model(m)
                .ok_or_else(|| format!("gpu_allowed_models: {m:?} is not a GPU model this service knows"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let isolation_modes = columns
        .isolation_modes
        .iter()
        .flatten()
        .map(|k| {
            GpuIsolationKind::parse_str(k)
                .ok_or_else(|| format!("gpu_isolation_modes: {k:?} is not a GPU isolation mode this service knows"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let min_count = u8::try_from(columns.min_count)
        .ok()
        .filter(|n| *n <= GPU_MIN_COUNT_MAX)
        .ok_or_else(|| format!("gpu_min_count: {} is outside 0 to {GPU_MIN_COUNT_MAX}", columns.min_count))?;
    if let Some(v) = &columns.min_driver_version {
        if driver_version(v).is_none() {
            return Err(format!("gpu_min_driver_version: {v:?} is not a driver version"));
        }
    }
    let allowed_firmware_versions = columns.allowed_firmwares.clone().unwrap_or_default();
    if let Some(v) = allowed_firmware_versions.iter().find(|v| vbios_version(v).is_none()) {
        return Err(format!("gpu_allowed_firmwares: {v:?} is not a VBIOS version"));
    }
    Ok(Some(GpuPolicySpec {
        required: columns.required,
        allowed_models,
        cc_mode_required: columns.cc_mode_required,
        min_driver_version: columns.min_driver_version.clone(),
        allowed_firmware_versions,
        isolation_modes,
        co_attestation_required: columns.co_attestation_required,
        spdm_required: columns.spdm_required,
        min_count,
        dev_mode_refused: columns.dev_mode_refused,
    }))
}

/// What `attestation_ttl_secs` may be: the lifetime of an Attestation Result,
/// one minute to one day.
///
/// The one definition both ends read: policy writes are refused outside it
/// (400), and api-gw's `result_ttl_secs` clamps into it at issuance for rows
/// stored before 2026-09-28. Until that day the API accepted up to a year and
/// the issuance clamped to a day in silence, so what a tenant stored was not
/// what applied - refused at write since, by the user's decision.
pub const ATTESTATION_TTL_SECS: std::ops::RangeInclusive<u32> = 60..=86_400;

/// The lifetime of an Attestation Result when none is stated: one hour.
///
/// What a result is issued with when the deciding policy's row cannot be read
/// at issuance (api-gw's `result_ttl_secs`), and what a policy written without
/// `attestation_ttl_secs` is given - by `POST` and `PUT /policies` (api-gw's
/// `default_attestation_ttl`) and by the column default of both policy tables
/// in the schema's migration, two literals that a test in api-gw's
/// `rest::well_known` holds to this value. The discovery document and the EAT
/// profile publish it beside [`ATTESTATION_TTL_SECS`] as `result_lifetime`
/// (written 2026-10-06, not built since); until then the profile said
/// `token_lifetime_secs: 3600`, a literal that read as every result's
/// lifetime.
pub const DEFAULT_ATTESTATION_TTL_SECS: u32 = 3600;

/// The refusal of a TDX result under a policy that lists no measurement
/// (S-TDXMROWNER, the core security audit of 2026-12-12).
///
/// A TDX result's `mrsigner` is the TD's MROWNER: a value the VMM passes in
/// `TD_PARAMS` at TD init, which no key signs and which says nothing of the
/// code the TD runs (SEV-SNP's is `ID_KEY_DIGEST`, proved by the ID key's
/// signature over the measurement). So an MRSIGNER list alone admits no TDX
/// result, a composite whose CPU half is TDX included: the TD measurement
/// has to be listed too. A policy listing a measurement, and every SEV-SNP
/// result, are judged as before. `fail_code` classifies it
/// `measurement_not_whitelisted`.
pub const TDX_SIGNER_ALONE_REFUSAL: &str = "TD measurement required: a TDX result's MRSIGNER is its MROWNER, \
     which the host chooses, and this policy lists no measurement";

/// [`TDX_SIGNER_ALONE_REFUSAL`] when `tee_type`'s CPU half is TDX and the
/// deciding policy lists no measurement; `None` otherwise.
///
/// The one place the
/// rule is decided: policy-engine's evaluator (and its in-memory test store)
/// calls it after the check that a policy identifies something.
#[must_use]
pub fn tdx_signer_alone_refusal(tee_type: TeeType, lists_a_measurement: bool) -> Option<String> {
    (tee_type.cpu_tee() == Some(TeeType::Tdx) && !lists_a_measurement).then(|| TDX_SIGNER_ALONE_REFUSAL.to_owned())
}

/// Validates a `PolicySpec` before persisting.
///
/// # Errors
///
/// `PolicyError::ValidationFailed`, naming the rule that refused: an empty
/// or over-long name, no TEE type, neither whitelist, an attestation TTL
/// outside [`ATTESTATION_TTL_SECS`], a certificate TTL of zero or above a
/// year; and under a GPU part, a GPU requirement with no allowed model, a
/// minimum count above [`GPU_MIN_COUNT_MAX`], a driver or VBIOS version that
/// is not numbers, or `co_attestation_required` or `spdm_required` false
/// (AI-POL-05, Q-16: both are always so, and a `false` would be an option
/// that lies).
///
/// Every one of them is a 400 to the caller. The fail-closed one is the
/// pair of empty whitelists: a policy that names no measurement and no
/// signer would accept every enclave, so it is refused here **and** again at
/// evaluation.
pub fn validate_policy_spec(spec: &PolicySpec) -> Result<(), PolicyError> {
    // SECURITY: cap TTLs to prevent u32→i32 wrap into negative values when
    // bound to PostgreSQL INT columns (i32 max = 2_147_483_647 ≈ 68 years).
    const MAX_TTL_SECS: u32 = 31_536_000; // 1 year

    if spec.name.is_empty() {
        return Err(PolicyError::ValidationFailed {
            reason: "Policy name must not be empty".to_owned(),
        });
    }

    if spec.name.len() > 256 {
        return Err(PolicyError::ValidationFailed {
            reason: "Policy name must not exceed 256 characters".to_owned(),
        });
    }

    if spec.tee_types.is_empty() {
        return Err(PolicyError::ValidationFailed {
            reason: "At least one TEE type must be specified".to_owned(),
        });
    }

    // SECURITY: fail-closed. A policy with neither MRENCLAVE nor MRSIGNER
    // constraint would accept any measurement - refuse such policies at
    // creation time. (Backstop also enforced at evaluate() time.)
    if spec.mrenclave_whitelist.is_empty() && spec.mrsigner_whitelist.is_empty() {
        return Err(PolicyError::ValidationFailed {
            reason: "Policy must specify at least one MRENCLAVE or MRSIGNER".to_owned(),
        });
    }

    if !ATTESTATION_TTL_SECS.contains(&spec.attestation_ttl_secs) {
        return Err(PolicyError::ValidationFailed {
            reason: format!(
                "Attestation TTL must be between {} and {} seconds; got {}",
                ATTESTATION_TTL_SECS.start(),
                ATTESTATION_TTL_SECS.end(),
                spec.attestation_ttl_secs
            ),
        });
    }
    if spec.cert_ttl_secs > MAX_TTL_SECS {
        return Err(PolicyError::ValidationFailed {
            reason: format!("Certificate TTL exceeds maximum ({MAX_TTL_SECS} secs)"),
        });
    }

    if spec.cert_ttl_secs == 0 {
        return Err(PolicyError::ValidationFailed {
            reason: "Certificate TTL must be greater than zero".to_owned(),
        });
    }

    // Validate GPU policy consistency.
    if let Some(ref gpu) = spec.gpu_policy {
        if gpu.required && gpu.allowed_models.is_empty() {
            return Err(PolicyError::ValidationFailed {
                reason: "GPU required but no allowed models specified".to_owned(),
            });
        }

        if gpu.min_count > GPU_MIN_COUNT_MAX {
            return Err(PolicyError::ValidationFailed {
                reason: format!(
                    "gpu_min_count must be between 0 and {GPU_MIN_COUNT_MAX}; got {}",
                    gpu.min_count
                ),
            });
        }
        if let Some(v) = gpu.min_driver_version.as_deref().filter(|v| driver_version(v).is_none()) {
            return Err(PolicyError::ValidationFailed {
                reason: format!(
                    "gpu_min_driver_version {v:?} is not a driver version: one to four \
                     decimal numbers separated by dots"
                ),
            });
        }
        if let Some(v) = gpu.allowed_firmware_versions.iter().find(|v| vbios_version(v).is_none()) {
            return Err(PolicyError::ValidationFailed {
                reason: format!(
                    "gpu_allowed_firmwares entry {v:?} is not a VBIOS version: one to six \
                     hexadecimal numbers separated by dots"
                ),
            });
        }

        // AI-POL-05 and Q-16 (lot B300-07/08): GPU evidence is always bound
        // to the CPU quote and always verified in signature, so a GPU part
        // that turns either off would state an option the service does not
        // have. Refused only under a GPU part: a CPU policy may carry the
        // columns at false, as every policy the dashboard wrote before did.
        if !gpu.co_attestation_required || !gpu.spdm_required {
            return Err(PolicyError::ValidationFailed {
                reason: "gpu_co_attestation_required and gpu_spdm_required must both be true \
                         when a GPU constraint applies: GPU evidence is always bound to the CPU \
                         quote and always verified"
                    .to_owned(),
            });
        }
    }

    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;

    /// SGX was removed on 2026-10-02. A row or a request that still names it
    /// is an unknown TEE type, refused like a typo - never read as another
    /// TEE, never silently dropped (`policy_set_store` fails the tenant's set
    /// on it, and every writer refuses it with a 400).
    #[test]
    fn sgx_is_an_unknown_tee_type_since_its_removal() {
        assert_eq!(parse_tee_type("SGX"), Err("SGX".to_owned()));
        assert_eq!(parse_tee_type("sgx"), Err("sgx".to_owned()));
    }

    #[test]
    fn every_supported_tee_type_round_trips_through_its_stored_spelling() {
        for t in [
            TeeType::SevSnp,
            TeeType::Tdx,
            TeeType::NvidiaB300Cc,
            TeeType::AmdMi300x,
            TeeType::SevSnpWithNvidiaGpu,
            TeeType::TdxWithNvidiaGpu,
        ] {
            assert_eq!(parse_tee_type(&tee_type_to_str(t)), Ok(t));
            assert_eq!(tee_type_to_str(t), t.to_string());
        }
        assert_eq!(parse_tee_type("sev_snp"), Ok(TeeType::SevSnp));
    }

    /// The default lifetime is one a policy may state, and an hour: the value
    /// the issuance's fallback, the API's default and the column default all
    /// had before this constant existed (2026-10-06).
    #[test]
    fn the_default_attestation_ttl_is_an_hour_inside_the_range() {
        assert!(ATTESTATION_TTL_SECS.contains(&DEFAULT_ATTESTATION_TTL_SECS));
        assert_eq!(DEFAULT_ATTESTATION_TTL_SECS, 3600);
    }

    /// B300 is the only model since the user's decision of 2026-10-13 (C-71),
    /// in any case; the five removed models are unknown, refused as a typo
    /// is, by the parser and by serde alike.
    #[test]
    fn the_only_gpu_model_is_b300_and_the_removed_ones_are_refused() {
        use crate::types::GpuModel;
        assert_eq!(parse_gpu_model("B300"), Some(GpuModel::B300));
        assert_eq!(parse_gpu_model(" b300 "), Some(GpuModel::B300));
        for removed in ["H100", "H200", "B100", "B200", "MI300X", "Mi300x", "h100", ""] {
            assert_eq!(parse_gpu_model(removed), None, "{removed}");
        }
        assert!(serde_json::from_str::<GpuModel>("\"H100\"").is_err());
        assert!(serde_json::from_str::<GpuModel>("\"Mi300x\"").is_err());
        assert_eq!(serde_json::to_string(&GpuModel::B300).unwrap(), "\"B300\"");
        assert_eq!(GpuModel::B300.to_string(), "B300");
    }

    /// AI-POL-04: a driver floor is read as numbers, component by component.
    /// The fourth component counts, and a missing one is zero.
    #[test]
    fn a_driver_floor_is_component_wise_and_not_lexicographic() {
        let v = |s: &str| driver_version(s).expect(s);
        assert!(v("595.100.1").at_least(&v("595.58.03")));
        assert!(!v("595.58.03").at_least(&v("595.100.1")));
        assert!(v("535.129.03.2").at_least(&v("535.129.03.1")));
        assert!(!v("535.129.03.1").at_least(&v("535.129.03.2")));
        assert!(v("535.129").at_least(&v("535.129.0")));
        assert!(v("535.129.0").at_least(&v("535.129")));
        assert!(v("595.58.03").at_least(&v("595.58.3")));
        assert!(!v("595.58.02").at_least(&v("595.58.03")));
    }

    /// A version is numbers or nothing: no empty component, no letter in a
    /// driver version, no more components than the format has.
    #[test]
    fn a_version_that_is_not_numbers_is_refused() {
        for bad in ["", "abc", "1..2", "1.2.3.4.5", "5e.1", ".1", "1.", "1234567890.1", "-1.2"] {
            assert_eq!(driver_version(bad), None, "{bad:?}");
        }
        assert!(driver_version("595.58.03").is_some());
        assert!(driver_version("1.2.3.4").is_some());
        let upper = vbios_version("96.00.5E.00.01").expect("upper case");
        let lower = vbios_version("96.00.5e.00.01").expect("lower case");
        assert_eq!(upper, lower);
        assert_eq!(vbios_version("96.00.5G"), None);
        assert_eq!(vbios_version("1.2.3.4.5.6.7"), None);
        assert!(vbios_version("1.2.3.4.5.6").is_some());
        assert_eq!(vbios_version("123456789.1"), None);
        assert_eq!(vbios_version(""), None);
    }

    /// D4: the GPU part exists under `gpu_required` or `gpu_constrained`.
    #[test]
    fn gpu_constraints_apply_when_required_or_constrained() {
        assert!(!gpu_constraints_apply(false, false));
        assert!(gpu_constraints_apply(true, false));
        assert!(gpu_constraints_apply(false, true));
        assert!(gpu_constraints_apply(true, true));
    }

    fn gpu_row() -> GpuColumns {
        GpuColumns {
            required: true,
            allowed_models: Some(vec!["B300".to_owned()]),
            cc_mode_required: true,
            co_attestation_required: true,
            spdm_required: true,
            dev_mode_refused: true,
            ..GpuColumns::default()
        }
    }

    /// C-24: a model the service does not know stops the read, naming it,
    /// rather than leaving the policy to admit every model.
    #[test]
    fn a_gpu_row_naming_an_unknown_model_is_refused_not_dropped() {
        let h100 = GpuColumns { allowed_models: Some(vec!["B300".to_owned(), "H100".to_owned()]), ..gpu_row() };
        let err = gpu_policy_of(&h100).expect_err("H100 is unknown");
        assert!(err.contains("H100"), "{err}");

        let cased = GpuColumns { allowed_models: Some(vec!["B300".to_owned(), "b300".to_owned()]), ..gpu_row() };
        let spec = gpu_policy_of(&cased).expect("readable").expect("a GPU part");
        assert_eq!(spec.allowed_models, vec![crate::types::GpuModel::B300, crate::types::GpuModel::B300]);

        // Columns set without gpu_required or gpu_constrained: no GPU part,
        // whatever they hold (an unknown model included: never evaluated).
        let off = GpuColumns { required: false, constrained: false, ..h100 };
        assert!(matches!(gpu_policy_of(&off), Ok(None)));

        let constrained = GpuColumns { required: false, constrained: true, ..gpu_row() };
        let spec = gpu_policy_of(&constrained).expect("readable").expect("a GPU part");
        assert!(!spec.required);
    }

    /// D3: MIG is refused at read, in any case.
    #[test]
    fn a_gpu_row_naming_mig_is_refused() {
        for mig in ["mig", "MIG", "Mig"] {
            let row = GpuColumns { isolation_modes: Some(vec!["dedicated".to_owned(), mig.to_owned()]), ..gpu_row() };
            let err = gpu_policy_of(&row).expect_err("mig is unknown");
            assert!(err.contains(mig), "{err}");
        }
        let row = GpuColumns { isolation_modes: Some(vec!["multi_gpu".to_owned()]), ..gpu_row() };
        let spec = gpu_policy_of(&row).expect("readable").expect("a GPU part");
        assert_eq!(spec.isolation_modes, vec![GpuIsolationKind::MultiGpu]);
    }

    /// The other stored values a read refuses: a minimum count out of range
    /// and versions that are not numbers. The three new columns are carried.
    #[test]
    fn a_gpu_row_out_of_range_or_unreadable_is_refused() {
        for n in [-1, 17, i16::MAX] {
            assert!(gpu_policy_of(&GpuColumns { min_count: n, ..gpu_row() }).is_err(), "{n}");
        }
        let spec = gpu_policy_of(&GpuColumns { min_count: 16, dev_mode_refused: false, ..gpu_row() })
            .expect("readable")
            .expect("a GPU part");
        assert_eq!(spec.min_count, 16);
        assert!(!spec.dev_mode_refused);
        let driver = GpuColumns { min_driver_version: Some("r595".to_owned()), ..gpu_row() };
        assert!(gpu_policy_of(&driver).expect_err("unreadable").contains("r595"));
        let firmware = GpuColumns { allowed_firmwares: Some(vec!["zz".to_owned()]), ..gpu_row() };
        assert!(gpu_policy_of(&firmware).expect_err("unreadable").contains("zz"));
        // Q-16: a stored row's co-attestation and SPDM columns are carried,
        // never refused at read.
        let old = GpuColumns { co_attestation_required: false, spdm_required: false, ..gpu_row() };
        assert!(gpu_policy_of(&old).expect("readable").is_some());
    }

    fn spec_with(gpu: Option<GpuPolicySpec>) -> PolicySpec {
        PolicySpec {
            name: "p".to_owned(),
            tee_types: vec![TeeType::SevSnp],
            mrenclave_whitelist: vec![crate::Measurement::from_hex(&"ab".repeat(48)).expect("hex")],
            mrsigner_whitelist: vec![],
            min_isvsvn: None,
            tcb_policy: crate::types::TcbPolicy::Standard,
            attestation_ttl_secs: 3600,
            cert_ttl_secs: 14_400,
            require_split_secret: true,
            require_measured_root: false,
            gpu_policy: gpu,
        }
    }

    fn gpu_spec() -> GpuPolicySpec {
        gpu_policy_of(&gpu_row()).expect("readable").expect("a GPU part")
    }

    /// Every write rule of a GPU part (AI-POL-04 to 06, Q-16).
    #[test]
    fn a_gpu_policy_is_refused_at_write_for_each_broken_rule() {
        assert!(validate_policy_spec(&spec_with(Some(gpu_spec()))).is_ok());
        let refused = |g: GpuPolicySpec| validate_policy_spec(&spec_with(Some(g))).expect_err("refused");

        assert!(validate_policy_spec(&spec_with(Some(GpuPolicySpec { min_count: 16, ..gpu_spec() }))).is_ok());
        refused(GpuPolicySpec { min_count: 17, ..gpu_spec() });
        refused(GpuPolicySpec { min_driver_version: Some("x".to_owned()), ..gpu_spec() });
        assert!(validate_policy_spec(&spec_with(Some(GpuPolicySpec {
            min_driver_version: Some("595.58.03".to_owned()),
            allowed_firmware_versions: vec!["97.00.82.00.0F".to_owned()],
            ..gpu_spec()
        })))
        .is_ok());
        refused(GpuPolicySpec { allowed_firmware_versions: vec!["zz".to_owned()], ..gpu_spec() });
        for (co, spdm) in [(false, true), (true, false), (false, false)] {
            let err = refused(GpuPolicySpec { co_attestation_required: co, spdm_required: spdm, ..gpu_spec() });
            let text = err.to_string();
            assert!(text.contains("gpu_co_attestation_required") && text.contains("gpu_spdm_required"), "{text}");
        }
        // A constrained part (required false) is held to the same rules.
        refused(GpuPolicySpec { required: false, spdm_required: false, ..gpu_spec() });
        // No GPU part: nothing of the GPU is checked (Q-16).
        assert!(validate_policy_spec(&spec_with(None)).is_ok());
    }

    /// The bound is the evidence bound, and the schema's CHECK on
    /// `policies.gpu_min_count` states it.
    #[test]
    fn the_minimum_count_bound_is_the_evidence_bound_and_the_schema_says_it() {
        assert_eq!(usize::from(GPU_MIN_COUNT_MAX), crate::gpu_evidence::MAX_EVIDENCES);
        let schema = crate::schema_fixture::SCHEMA;
        let check = format!("CHECK (((gpu_min_count >= 0) AND (gpu_min_count <= {GPU_MIN_COUNT_MAX})))");
        assert_eq!(schema.matches(&check).count(), 1, "{check}");
    }

    /// S-TDXMROWNER: an MRSIGNER list alone admits no result whose CPU half
    /// is TDX; a listed measurement, and every other type, are untouched.
    #[test]
    fn s_tdxmrowner_a_tdx_result_needs_a_listed_measurement() {
        for t in [TeeType::Tdx, TeeType::TdxWithNvidiaGpu] {
            assert_eq!(tdx_signer_alone_refusal(t, false).as_deref(), Some(TDX_SIGNER_ALONE_REFUSAL), "{t:?}");
            assert_eq!(tdx_signer_alone_refusal(t, true), None, "{t:?}");
        }
        for t in [TeeType::SevSnp, TeeType::SevSnpWithNvidiaGpu, TeeType::NvidiaB300Cc, TeeType::AmdMi300x] {
            assert_eq!(tdx_signer_alone_refusal(t, false), None, "{t:?}");
            assert_eq!(tdx_signer_alone_refusal(t, true), None, "{t:?}");
        }
    }
}
