//! A GPU's measurements against its two RIMs (B300-22, route B).
//!
//! A port of libnvat 2.0.0 (attestation-sdk `11b2bfeb`,
//! `nv-attestation-sdk-cpp/src/gpu/verify.cpp`): the versions each RIM must
//! carry (`generate_claims_v4`, :122-160), the indices the two RIMs must not
//! share, the measurement 35 compared according to NVDEC0_STATUS, each
//! reference value against the report's measurement at its index, one of its
//! alternatives equal (`generate_set_measurement_claims`, :287-434), the
//! opaque records the two RIMs must not share and each record's minimum
//! against the report's opaque data (`check_opaque_records_conflict` and
//! `compare_opaque_data`, :477-544).
//!
//! Where libnvat stops with an error (an index in both RIMs, NVDEC0_STATUS
//! neither 0xAA nor 0x55) this module gives an outcome: the verdict is
//! `occam_shared::gpu_tcb`'s, which reads it as a fact.

use crate::evidence::Appraisal;
use crate::rim::RimContent;

/// NVDEC0 enabled: the measurement 35 is compared (`verify.cpp:36`).
pub const NVDEC_ENABLED: u8 = 0xAA;
/// NVDEC0 disabled: the measurement 35 is not (`verify.cpp:37`).
pub const NVDEC_DISABLED: u8 = 0x55;
/// The index NVDEC0_STATUS governs (`verify.cpp:384, 402`).
pub const MSR_NVDEC: u32 = 35;
/// The value type of an NVDAOD minSvn entry (`verify.cpp:40`).
pub const MIN_SVN_VALUE_TYPE: u16 = 0x87;

/// How a GPU's measurements came out against its RIMs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeasurementOutcome {
    /// Every reference value is met, every opaque record's minimum too.
    Equal,
    /// The reference value at this index is not met (the report has no
    /// measurement there, or none of its alternatives is the report's).
    Differ {
        /// The first index found, the driver's before the VBIOS's.
        index: u32,
    },
    /// The two RIMs both give this index (`RimMeasurementConflict`).
    IndexConflict {
        /// The index.
        index: u32,
    },
    /// An opaque record is given by both RIMs, or the report does not meet
    /// one (its field absent, not of the minSvn value type, below the minimum).
    OpaqueMismatch {
        /// The record's opaque data type.
        type_id: u16,
    },
    /// The report's NVDEC0_STATUS is absent or neither 0xAA nor 0x55:
    /// libnvat stops (`verify.cpp:316-334`), so nothing was compared.
    NotCompared,
}

/// Whether the report's DRIVER_VERSION is the driver RIM's version
/// (`verify.cpp:122-160`).
///
/// One function per RIM, so that route B asks each RIM's version as soon as
/// that RIM is read, whatever the other's fate.
#[must_use]
pub fn driver_version_matches(appraisal: &Appraisal, driver: &RimContent) -> bool {
    appraisal.driver_version.as_deref() == Some(driver.version.as_str())
}

/// Whether the report's VBIOS_VERSION, as libnvat formats it, is the VBIOS
/// RIM's version (`verify.cpp:122-160`).
#[must_use]
pub fn vbios_version_matches(appraisal: &Appraisal, vbios: &RimContent) -> bool {
    appraisal.vbios_version.as_deref() == Some(vbios.version.as_str())
}

/// The report's measurements against the driver's and the VBIOS's reference
/// values and opaque records, in libnvat's order.
#[must_use]
pub fn compare(appraisal: &Appraisal, driver: &RimContent, vbios: &RimContent) -> MeasurementOutcome {
    // verify.cpp:289-309: no index in both.
    if let Some(&index) = driver.measurements.keys().find(|i| vbios.measurements.contains_key(i)) {
        return MeasurementOutcome::IndexConflict { index };
    }
    // verify.cpp:313-334: the measurement 35 by NVDEC0_STATUS.
    let compare_35 = match appraisal.nvdec0 {
        Some(NVDEC_ENABLED) => true,
        Some(NVDEC_DISABLED) => false,
        _ => return MeasurementOutcome::NotCompared,
    };
    // verify.cpp:351-414: the driver's values, then the VBIOS's.
    for rim in [driver, vbios] {
        for (&index, reference) in &rim.measurements {
            if index == MSR_NVDEC && !compare_35 {
                continue;
            }
            let met = u8::try_from(index)
                .ok()
                .and_then(|i| appraisal.measurements.get(&i))
                .is_some_and(|value| reference.alternatives.iter().any(|alt| alt == value));
            if !met {
                return MeasurementOutcome::Differ { index };
            }
        }
    }
    // verify.cpp:477-496: no opaque record in both, by type or by name.
    for record in &vbios.opaque_records {
        if driver.opaque_records.iter().any(|d| d.type_id == record.type_id || d.name == record.name) {
            return MeasurementOutcome::OpaqueMismatch { type_id: record.type_id };
        }
    }
    // verify.cpp:498-544: each record's minimum, the field read as two
    // little-endian bytes of the minSvn value type.
    for record in driver.opaque_records.iter().chain(&vbios.opaque_records) {
        let runtime = appraisal.opaque.field(record.type_id).and_then(|f| {
            let bytes = appraisal.opaque.bytes(record.type_id)?;
            let two: [u8; 2] = bytes.try_into().ok()?;
            (f.value_type == MIN_SVN_VALUE_TYPE).then(|| u64::from(u16::from_le_bytes(two)))
        });
        if runtime.is_none_or(|v| v < record.min_svn) {
            return MeasurementOutcome::OpaqueMismatch { type_id: record.type_id };
        }
    }
    MeasurementOutcome::Equal
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{appraise, Architecture, Evidence};
    use crate::opaque::{GpuOpaque, OpaqueField, RawOpaque};
    use crate::rim::{appraise_rim, RimMeasurement};
    use crate::vectors::{self, hex_nonce, real_rim_xml, SAMPLE_GSP_NONCE};

    /// 2026-03-01T00:00:00Z: both of the Hopper sample's real RIMs' signers
    /// are in their windows.
    const MARCH_2026: u64 = 1_772_323_200;

    fn content(xml: &str, now: u64) -> RimContent {
        let root = crate::anchors::rim_root().expect("root");
        appraise_rim(xml, &root, now).expect("readable").content.expect("signed")
    }

    fn hopper_sample() -> Appraisal {
        let v = vectors::hopper_550();
        appraise(&Evidence { arch: Architecture::Hopper, report: &v.report, cert_chain_pem: &v.chain }, &hex_nonce(SAMPLE_GSP_NONCE), MARCH_2026)
            .expect("the sample is admitted")
    }

    #[test]
    fn the_hopper_sample_against_its_real_rims() {
        let a = hopper_sample();
        let driver = content(&real_rim_xml("collateral-20261015/rim-service/NV_GPU_DRIVER_GH100_550.90.07.json"), MARCH_2026);
        let vbios = content(&real_rim_xml("collateral-20261015/rim-service/NV_GPU_VBIOS_1010_0200_882_96009F0001.json"), MARCH_2026);
        assert_eq!(a.nvdec0, Some(NVDEC_DISABLED));
        assert!(driver_version_matches(&a, &driver));
        assert!(vbios_version_matches(&a, &vbios));
        assert_eq!(compare(&a, &driver, &vbios), MeasurementOutcome::Equal);
        // libnvat's VBIOS RIM edited for its own test: another VBIOS version,
        // and values that are not the sample's.
        let mismatch = real_rim_xml("collateral-20261015/attestation-sdk/NV_GPU_VBIOS_1010_0200_882_96005E0001_measurement_mismatch.xml");
        let other = content(&mismatch, MARCH_2026 - 120 * 86_400);
        assert!(!vbios_version_matches(&a, &other), "another VBIOS version");
        assert!(matches!(compare(&a, &driver, &other), MeasurementOutcome::Differ { .. }));
    }

    #[test]
    fn index_conflict_and_msr35() {
        let a = hopper_sample();
        let reference = |index: u32, value: Vec<u8>| RimMeasurement { index, size: 48, alternatives: vec![value] };
        let rim = |measurements: Vec<RimMeasurement>| RimContent {
            version: String::new(),
            manufacturer_id: None,
            measurements: measurements.into_iter().map(|m| (m.index, m)).collect(),
            opaque_records: Vec::new(),
        };
        let at = |i: u8| a.measurements.get(&i).cloned().expect("a measurement");
        let driver = rim(vec![reference(7, at(7)), reference(MSR_NVDEC, vec![0; 48])]);
        let vbios = rim(vec![reference(0, at(0))]);
        // NVDEC0 disabled (0x55, the sample's): index 35 not compared.
        assert_eq!(compare(&a, &driver, &vbios), MeasurementOutcome::Equal);
        let mut enabled = a.clone();
        enabled.nvdec0 = Some(NVDEC_ENABLED);
        assert_eq!(compare(&enabled, &driver, &vbios), MeasurementOutcome::Differ { index: MSR_NVDEC });
        for other in [None, Some(0x00), Some(0xAB)] {
            let mut odd = a.clone();
            odd.nvdec0 = other;
            assert_eq!(compare(&odd, &driver, &vbios), MeasurementOutcome::NotCompared, "{other:?}");
        }
        // An index in both RIMs.
        let both = rim(vec![reference(0, at(0))]);
        assert_eq!(compare(&a, &both, &vbios), MeasurementOutcome::IndexConflict { index: 0 });
        // An index the report does not carry.
        let absent = rim(vec![reference(200, vec![0; 48])]);
        assert_eq!(compare(&a, &absent, &vbios), MeasurementOutcome::Differ { index: 200 });
        // A second alternative met.
        let alternatives = rim(vec![RimMeasurement { index: 7, size: 48, alternatives: vec![vec![1; 48], at(7)] }]);
        assert_eq!(compare(&a, &alternatives, &vbios), MeasurementOutcome::Equal);
    }

    #[test]
    fn opaque_records_meet_their_minimum_or_mismatch() {
        let mut a = hopper_sample();
        let record = |type_id: u16, min_svn: u64, name: &str| crate::rim::OpaqueRimRecord {
            type_id,
            min_svn,
            name: name.to_owned(),
            include_in_result: false,
        };
        let empty = |opaque_records| RimContent {
            version: String::new(),
            manufacturer_id: None,
            measurements: std::collections::BTreeMap::default(),
            opaque_records,
        };
        // A report in the NVDAOD form carrying type 40 = 5, minSvn's value type.
        let raw = RawOpaque {
            header: None,
            fields: vec![OpaqueField { field_type: 40, value_type: MIN_SVN_VALUE_TYPE, data: vec![5, 0] }],
        };
        a.opaque = GpuOpaque::from_raw(&raw).expect("typed");
        assert_eq!(compare(&a, &empty(vec![record(40, 5, "x")]), &empty(vec![])), MeasurementOutcome::Equal);
        assert_eq!(
            compare(&a, &empty(vec![record(40, 6, "x")]), &empty(vec![])),
            MeasurementOutcome::OpaqueMismatch { type_id: 40 }
        );
        assert_eq!(
            compare(&a, &empty(vec![record(41, 0, "y")]), &empty(vec![])),
            MeasurementOutcome::OpaqueMismatch { type_id: 41 }
        );
        assert_eq!(
            compare(&a, &empty(vec![record(40, 5, "x")]), &empty(vec![record(42, 0, "x")])),
            MeasurementOutcome::OpaqueMismatch { type_id: 42 }
        );
        // The same entry of another value type does not meet it.
        let raw = RawOpaque { header: None, fields: vec![OpaqueField { field_type: 40, value_type: 0, data: vec![5, 0] }] };
        a.opaque = GpuOpaque::from_raw(&raw).expect("typed");
        assert_eq!(
            compare(&a, &empty(vec![record(40, 5, "x")]), &empty(vec![])),
            MeasurementOutcome::OpaqueMismatch { type_id: 40 }
        );
    }
}
