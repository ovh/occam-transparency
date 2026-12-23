//! What a SEV-SNP report says of its host beyond the TCB, and what a customer
//! is warned of (S-PLATINFO, the user's decision of 2026-12-23: a warning,
//! never a refusal).
//!
//! # The field
//!
//! `PLATFORM_INFO`, 8 bytes little-endian at 0x40 of the report, signed with
//! it: the processor states it, the host cannot rewrite it. Two bits are read:
//!
//! - bit 2, `ECC_EN`: the platform runs with ECC memory;
//! - bit 3, `RAPL_DIS`: the power counters (RAPL) are disabled.
//!
//! The positions are virtee's (`sev`, `src/firmware/guest/types/snp.rs`,
//! `PlatformInfo`); `rapl_dis`'s sense is also the kernel's (`psp-sev.h`,
//! "whether RAPL is disabled"). The committed report of an EPYC 9135 carries
//! `0x65`: ECC in use, which its host confirms, RAPL not disabled. AMD's own
//! specification (56860) could not be read when this was written.
//!
//! # A clear bit of an old report
//!
//! Nothing read says from which report version firmware fills the two bits.
//! In a report below version 3 a clear bit is therefore *not said*, never
//! "off"; a set bit is a statement whatever the version.

use serde::{Deserialize, Serialize};

/// `PLATFORM_INFO`'s offset in the report.
pub const PLATFORM_INFO_OFFSET: usize = 0x40;

const ECC_EN: u64 = 1 << 2;
const RAPL_DIS: u64 = 1 << 3;

/// The first report version whose clear bits are read as "off".
const CLEAR_BITS_SAID_FROM: u32 = 3;

/// What a customer is warned of. Nothing is refused for one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlatformWarning {
    /// No ECC memory: flipped bits (Rowhammer) are neither corrected nor seen.
    EccDisabled,
    /// RAPL not disabled: the host can measure the processor's power while the
    /// guest computes, a side channel on its secrets.
    RaplEnabled,
}

/// `cpu_claims.snp_platform` of a SEV-SNP result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnpPlatform {
    /// Whether the host runs with ECC memory; `null` when the report does not say.
    pub ecc: Option<bool>,
    /// Whether RAPL is disabled; `null` when the report does not say.
    pub rapl_disabled: Option<bool>,
    /// What to weigh, `[]` when nothing: a warning, never a refusal.
    pub warnings: Vec<PlatformWarning>,
}

/// The platform a report of version `version` states in `platform_info`.
#[must_use]
pub fn read(version: u32, platform_info: u64) -> SnpPlatform {
    let said = |bit: u64| {
        let set = platform_info & bit != 0;
        (set || version >= CLEAR_BITS_SAID_FROM).then_some(set)
    };
    let (ecc, rapl_disabled) = (said(ECC_EN), said(RAPL_DIS));
    let mut warnings = Vec::new();
    if ecc == Some(false) {
        warnings.push(PlatformWarning::EccDisabled);
    }
    if rapl_disabled == Some(false) {
        warnings.push(PlatformWarning::RaplEnabled);
    }
    SnpPlatform { ecc, rapl_disabled, warnings }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each bit alone and both; `0x65` is the committed EPYC 9135 report's.
    #[test]
    fn each_bit_is_read_and_warned_of() {
        use PlatformWarning::{EccDisabled, RaplEnabled};
        for (info, ecc, rapl_disabled, warnings) in [
            (0x65, true, false, vec![RaplEnabled]),
            (0x0, false, false, vec![EccDisabled, RaplEnabled]),
            (0x4, true, false, vec![RaplEnabled]),
            (0x8, false, true, vec![EccDisabled]),
            (0xC, true, true, vec![]),
        ] {
            let want = SnpPlatform { ecc: Some(ecc), rapl_disabled: Some(rapl_disabled), warnings };
            assert_eq!(read(4, info), want, "{info:#x}");
        }
    }

    /// A clear bit of a version-2 report is not said, and warns of nothing.
    #[test]
    fn an_old_reports_clear_bit_is_not_said() {
        assert_eq!(read(2, 0), SnpPlatform { ecc: None, rapl_disabled: None, warnings: vec![] });
        assert_eq!(read(2, 0x4).ecc, Some(true));
        assert_eq!(read(3, 0).ecc, Some(false));
    }

    /// The bytes a customer reads.
    #[test]
    fn the_claim_is_written_so() {
        assert_eq!(
            serde_json::to_string(&read(4, 0)).expect("JSON"),
            r#"{"ecc":false,"rapl_disabled":false,"warnings":["ecc_disabled","rapl_enabled"]}"#
        );
    }
}
