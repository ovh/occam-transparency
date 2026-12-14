//! Why the platform's TCB was refused (`OCCAM_ERR_008`), in one shape for
//! every service that carries it (2026-12-08).
//!
//! # Why this module exists
//!
//! On 2026-12-08 a TDX enrolment was refused `400 OCCAM_ERR_008` with one
//! sentence that named every possible cause at once: Intel's status neither
//! `UpToDate` nor `SwHardeningNeeded`, or none obtained, or (SEV-SNP) a floor
//! or a revoked VCEK. The customer could not tell which, believed a
//! `permissive` policy should have admitted the platform, and asked the
//! operator to read verifier-svc's log, which said `OutOfDate`. The verdict
//! is Intel's (or AMD's) public statement about the customer's own platform:
//! nothing in it is a secret of this service, and the customer needs it to
//! know what to update.
//!
//! # Who writes and reads it
//!
//! - verifier-svc builds it where it refuses a TCB
//!   ([`crate::errors::AttestationError::UnacceptableTcbStatus`]) and sends it
//!   as `tcb_refusal` in its 400 body beside `OCCAM_ERR_008`.
//! - enrollment-svc reads that field and answers the agent [`TcbRefusal::sentence`]
//!   as the error's `message`, and the refusal itself as `tcb_refusal`.
//! - api-gw records the sentence as an attestation's `fail_reason`, behind
//!   the prefix `Verification failed (OCCAM_ERR_008)` its code is read from
//!   (`fail_code`).
//!
//! The sentence is written here, once: the three services, the customer
//! documentation (which quotes it) and the tests read it from this module.
//!
//! # What it never carries
//!
//! A measurement, a key, a quote byte or the operator's configuration other
//! than the SEV-SNP floor the platform was held to, which is the one number
//! the customer must reach.

use serde::{Deserialize, Serialize};

use crate::types::{IntelTcbClaims, SnpTcbVersion, TcbStatus};

/// What refused the platform's TCB.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcbRefusalCause {
    /// Intel graded the platform against a level it publishes, and the
    /// verdict is neither `UpToDate` nor `SwHardeningNeeded`: the platform's
    /// firmware, microcode or TDX module is behind. [`TcbRefusal::intel`]
    /// names the level, the module and the QE verdict.
    IntelVerdict,
    /// Intel's TCB info for this platform was obtained and verified, and the
    /// platform matches none of the levels it publishes: below every one.
    IntelBelowEveryLevel,
    /// No verdict could be obtained: Intel's collateral (TCB info or QE
    /// identity) could not be fetched, was stale, did not verify, or named
    /// another platform. The operator's side, not the platform's.
    IntelCollateralUnavailable,
    /// Intel revoked the platform's PCK certificate, or the CA that issued it.
    IntelRevoked,
    /// SEV-SNP: the TCB the firmware committed to is below the operator's
    /// floor (`OCCAM_SNP_MIN_TCB`).
    SnpCommittedBelowFloor,
    /// SEV-SNP: the TCB the guest was launched under is below the floor.
    SnpLaunchBelowFloor,
    /// SEV-SNP: the VCEK that signed the report is of a TCB below the floor.
    SnpSigningBelowFloor,
    /// SEV-SNP: AMD revoked the VCEK that signed the report.
    SnpVcekRevoked,
    /// SEV-SNP: the floor names a level per generation and none for this
    /// platform's (2026-12-14): the operator has not admitted the
    /// generation. [`TcbRefusal::snp_not_admitted`] names it.
    SnpGenerationNotAdmitted,
    /// A refused status no cause above describes (a verifier newer than
    /// its reader, or a status the SEV-SNP path does not yet produce).
    Other,
}

/// The TCB the platform reported and the floor it was held to (SEV-SNP).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnpFloorShortfall {
    /// The platform's level that was compared: committed, launch or
    /// signing, as [`TcbRefusal::cause`] says.
    pub platform: SnpTcbVersion,
    /// The operator's floor, `OCCAM_SNP_MIN_TCB`: the level of the
    /// platform's generation when the floor names one per generation.
    pub floor: SnpTcbVersion,
    /// The platform's floor generation (`Milan`, `Genoa`, `Siena`, `Turin`),
    /// when its report names one (2026-12-14): the floor is the level of
    /// that generation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<String>,
}

/// A platform whose generation the floor does not admit (SEV-SNP,
/// [`TcbRefusalCause::SnpGenerationNotAdmitted`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnpNotAdmitted {
    /// The platform's generation, `None` when its report names none (a
    /// version-2 report, or a processor the verifier does not know).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<String>,
    /// The generations the floor admits, in its order.
    pub admitted: Vec<String>,
}

/// Why the platform's TCB was refused: the wire form of `tcb_refusal`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcbRefusal {
    /// The status the refusal rests on.
    pub status: TcbStatus,
    /// What refused it.
    pub cause: TcbRefusalCause,
    /// Intel's level, module and QE verdicts, when a published level was
    /// matched ([`TcbRefusalCause::IntelVerdict`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intel: Option<IntelTcbClaims>,
    /// The SEV-SNP level and floor, for a floor refusal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snp: Option<SnpFloorShortfall>,
    /// The generation the floor does not admit, and those it does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snp_not_admitted: Option<SnpNotAdmitted>,
}

/// What every TCB sentence ends with: why a policy cannot change it.
pub const NO_POLICY_ADMITS: &str = "No policy can admit it: the verifier checks the platform's TCB before any policy, whatever its level, permissive included";

impl TcbRefusal {
    /// A refusal with no detail beyond its cause.
    #[must_use]
    pub const fn new(status: TcbStatus, cause: TcbRefusalCause) -> Self {
        Self {
            status,
            cause,
            intel: None,
            snp: None,
            snp_not_admitted: None,
        }
    }

    /// The reason an attestation refused for its TCB is recorded with
    /// (`fail_reason`): the verifier's refusal with its code, which
    /// `fail_code` reads as `platform_tcb_rejected`, then the sentence.
    #[must_use]
    pub fn recorded_reason(&self) -> String {
        format!("Verification failed (OCCAM_ERR_008): {}", self.sentence())
    }

    /// The sentence the customer is answered: the status, which part is
    /// behind, what to do, and that no policy changes it.
    #[must_use]
    pub fn sentence(&self) -> String {
        let status = self.status;
        let what = match self.cause {
            TcbRefusalCause::IntelVerdict => self.intel.as_ref().map_or_else(
                || format!("Intel's TCB status for this platform is {status}. Update the host's BIOS, microcode and TDX module"),
                |intel| intel_verdict(status, intel),
            ),
            TcbRefusalCause::IntelBelowEveryLevel => format!(
                "Intel's TCB status for this platform is {status}: the platform is below every TCB level Intel publishes for its FMSPC{}. Update the host's BIOS, microcode and TDX module",
                self.intel.as_ref().map_or_else(String::new, |i| format!(" {}", i.fmspc))
            ),
            TcbRefusalCause::IntelCollateralUnavailable => format!(
                "Intel's TCB status for this platform could not be obtained ({status}): the verifier could not fetch or verify Intel's collateral for it. The service's side, not the platform's: ask the operator"
            ),
            TcbRefusalCause::IntelRevoked => format!(
                "Intel's TCB status for this platform is {status}: Intel revoked its PCK certificate or the CA that issued it"
            ),
            TcbRefusalCause::SnpCommittedBelowFloor => snp_floor(
                status,
                "the TCB the platform's firmware committed to",
                self.snp.as_ref(),
                "Update the host's BIOS until its SEV-SNP firmware and microcode reach that floor, commit that TCB on the host (SNP_COMMIT), then relaunch the guest",
            ),
            TcbRefusalCause::SnpLaunchBelowFloor => snp_floor(
                status,
                "the TCB the guest was launched under",
                self.snp.as_ref(),
                "The guest was started under an older firmware: relaunch it once the host's BIOS is updated to that floor and its TCB committed (SNP_COMMIT)",
            ),
            TcbRefusalCause::SnpSigningBelowFloor => snp_floor(
                status,
                "the TCB of the VCEK that signed the report",
                self.snp.as_ref(),
                "Update the host's BIOS until its SEV-SNP firmware and microcode reach that floor, and commit that TCB on the host (SNP_COMMIT)",
            ),
            TcbRefusalCause::SnpGenerationNotAdmitted => not_admitted(status, self.snp_not_admitted.as_ref()),
            TcbRefusalCause::SnpVcekRevoked => format!(
                "The platform's TCB is {status}: AMD revoked the VCEK that signed the report. Update the host's SEV-SNP firmware"
            ),
            TcbRefusalCause::Other => format!("The platform's TCB status is {status}"),
        };
        format!("{what}. {NO_POLICY_ADMITS}")
    }
}

/// The Intel sentence once a published level was matched: the level's
/// verdict, the TDX module's and the QE's, so that the customer sees which
/// part is behind.
fn intel_verdict(status: TcbStatus, intel: &IntelTcbClaims) -> String {
    let mut parts = vec![format!(
        "platform level {}{}",
        intel.level.status,
        intel
            .level
            .tcb_date
            .as_deref()
            .map_or_else(String::new, |d| format!(" (TCB date {d})"))
    )];
    if let Some(module) = &intel.tdx_module {
        parts.push(format!(
            "TDX module major version {} SVN {} {}",
            module.version, module.svn, module.status
        ));
    }
    parts.push(format!("Quoting Enclave {}", intel.qe_status));
    let advisories = if intel.level.advisory_ids.is_empty() {
        String::new()
    } else {
        format!("; advisories {}", intel.level.advisory_ids.join(", "))
    };
    format!(
        "Intel's TCB status for this platform (FMSPC {}) is {status}: {}{advisories}. Update the host's BIOS, microcode and TDX module to the level Intel lists as UpToDate",
        intel.fmspc,
        parts.join(", ")
    )
}

/// The SEV-SNP floor sentence: the generation, both levels, the components
/// behind, and what to do.
fn snp_floor(status: TcbStatus, which: &str, shortfall: Option<&SnpFloorShortfall>, todo: &str) -> String {
    let Some(s) = shortfall else {
        return format!("The platform's TCB is {status}: {which} is below the operator's floor. {todo}, or ask the operator");
    };
    let floor_of = s.generation.as_deref().map_or_else(
        || "the operator's floor".to_owned(),
        |g| format!("this region's floor for AMD {}", crate::tcb_baseline::generation_label(g)),
    );
    let behind = behind(s.platform, s.floor);
    let behind = if behind.is_empty() { String::new() } else { format!("; behind: {}", behind.join(", ")) };
    format!(
        "The platform's TCB is {status}: {which} is below {floor_of} (platform {} against the floor {}{behind}). {todo}, or ask the operator",
        levels(s.platform),
        levels(s.floor)
    )
}

/// The components of `platform` below `floor`'s, `snp 28 < 30`; FMC only
/// when both name one, as the verifier compares it.
fn behind(platform: SnpTcbVersion, floor: SnpTcbVersion) -> Vec<String> {
    let mut out = Vec::new();
    if let (Some(p), Some(f)) = (platform.fmc, floor.fmc) {
        if p < f {
            out.push(format!("fmc {p} < {f}"));
        }
    }
    for (name, p, f) in [
        ("bl", platform.bl, floor.bl),
        ("tee", platform.tee, floor.tee),
        ("snp", platform.snp, floor.snp),
        ("ucode", platform.ucode, floor.ucode),
    ] {
        if p < f {
            out.push(format!("{name} {p} < {f}"));
        }
    }
    out
}

/// The sentence of a generation the floor does not admit.
fn not_admitted(status: impl std::fmt::Display, n: Option<&SnpNotAdmitted>) -> String {
    let platform = n.and_then(|n| n.generation.as_deref()).map_or_else(
        || "this platform's report names no AMD processor generation this verifier knows (a version-2 report, or a newer processor not yet supported)".to_owned(),
        |g| format!("this platform is an AMD {}", crate::tcb_baseline::generation_label(g)),
    );
    let admitted = n.map_or_else(Vec::new, |n| {
        n.admitted.iter().map(|g| crate::tcb_baseline::generation_label(g)).collect()
    });
    let admitted = if admitted.is_empty() {
        "This region's SEV-SNP floor names a level per processor generation".to_owned()
    } else {
        format!("This region admits SEV-SNP platforms of the generations {}, each held to a floor of its own", admitted.join(", "))
    };
    format!("The platform's TCB is {status}: {admitted}; {platform}, which it does not admit. Ask the operator")
}

/// `fmc=.. bl=.. tee=.. snp=.. ucode=..`, FMC only where the part has one.
fn levels(v: SnpTcbVersion) -> String {
    let fmc = v.fmc.map_or_else(String::new, |f| format!("fmc={f} "));
    format!("{fmc}bl={} tee={} snp={} ucode={}", v.bl, v.tee, v.snp, v.ucode)
}

#[cfg(test)]
mod tests {
    use super::{SnpFloorShortfall, SnpNotAdmitted, TcbRefusal, TcbRefusalCause, NO_POLICY_ADMITS};
    use crate::types::{
        IntelTcbClaims, IntelTcbInfoRef, IntelTcbLevel, IntelTdxModule, SnpTcbVersion, TcbStatus,
    };

    fn intel() -> IntelTcbClaims {
        IntelTcbClaims {
            fmspc: "90c06f000000".to_owned(),
            pce_id: "0000".to_owned(),
            pce_svn: 13,
            sgx_tcb_components: vec![0; 16],
            tee_tcb_svn: Some("07010000000000000000000000000000".to_owned()),
            tcb_info: IntelTcbInfoRef {
                id: "TDX".to_owned(),
                issue_date: "2026-12-01T00:00:00Z".to_owned(),
                next_update: "2026-12-31T00:00:00Z".to_owned(),
                tcb_evaluation_data_number: Some(19),
            },
            level: IntelTcbLevel {
                status: "OutOfDate".to_owned(),
                tcb_date: Some("2025-05-14T00:00:00Z".to_owned()),
                advisory_ids: vec!["INTEL-SA-01234".to_owned(), "INTEL-SA-05678".to_owned()],
            },
            tdx_module: Some(IntelTdxModule {
                version: 1,
                svn: 7,
                status: "UpToDate".to_owned(),
                tcb_date: None,
            }),
            qe_status: TcbStatus::UpToDate,
        }
    }

    /// The case of 2026-12-08, as the customer reads it: the status, which
    /// part is behind (the platform's level, not the module), the advisories
    /// and that no policy changes it.
    #[test]
    fn an_intel_verdict_names_the_status_the_part_behind_and_the_advisories() {
        let refusal = TcbRefusal {
            intel: Some(intel()),
            ..TcbRefusal::new(TcbStatus::OutOfDate, TcbRefusalCause::IntelVerdict)
        };
        assert_eq!(
            refusal.sentence(),
            format!(
                "Intel's TCB status for this platform (FMSPC 90c06f000000) is OutOfDate: platform level OutOfDate (TCB date 2025-05-14T00:00:00Z), TDX module major version 1 SVN 7 UpToDate, Quoting Enclave UpToDate; advisories INTEL-SA-01234, INTEL-SA-05678. Update the host's BIOS, microcode and TDX module to the level Intel lists as UpToDate. {NO_POLICY_ADMITS}"
            )
        );
    }

    /// Each cause says something of its own, and every sentence ends saying
    /// no policy admits it: the misreading of 2026-12-08.
    #[test]
    fn every_cause_has_its_own_sentence_and_says_no_policy_admits_it() {
        let snp = SnpTcbVersion { fmc: Some(0), bl: 0, tee: 0, snp: 1, ucode: 71 };
        let floor = SnpTcbVersion { fmc: Some(0), bl: 0, tee: 0, snp: 8, ucode: 71 };
        let causes = [
            TcbRefusalCause::IntelVerdict,
            TcbRefusalCause::IntelBelowEveryLevel,
            TcbRefusalCause::IntelCollateralUnavailable,
            TcbRefusalCause::IntelRevoked,
            TcbRefusalCause::SnpCommittedBelowFloor,
            TcbRefusalCause::SnpLaunchBelowFloor,
            TcbRefusalCause::SnpSigningBelowFloor,
            TcbRefusalCause::SnpVcekRevoked,
            TcbRefusalCause::SnpGenerationNotAdmitted,
            TcbRefusalCause::Other,
        ];
        let mut seen = std::collections::HashSet::new();
        for cause in causes {
            let refusal = TcbRefusal {
                snp: Some(SnpFloorShortfall { platform: snp, floor, generation: None }),
                ..TcbRefusal::new(TcbStatus::OutOfDate, cause)
            };
            let sentence = refusal.sentence();
            assert!(sentence.ends_with(NO_POLICY_ADMITS), "{cause:?}: {sentence}");
            assert!(sentence.contains("OutOfDate"), "{cause:?}: {sentence}");
            assert!(seen.insert(sentence.clone()), "{cause:?} repeats a sentence: {sentence}");
        }
        let floor_sentence = TcbRefusal {
            snp: Some(SnpFloorShortfall { platform: snp, floor, generation: None }),
            ..TcbRefusal::new(TcbStatus::OutOfDate, TcbRefusalCause::SnpCommittedBelowFloor)
        }
        .sentence();
        assert!(
            floor_sentence.contains(
                "below the operator's floor (platform fmc=0 bl=0 tee=0 snp=1 ucode=71 against the floor fmc=0 bl=0 tee=0 snp=8 ucode=71; behind: snp 1 < 8)"
            ),
            "{floor_sentence}"
        );
    }

    /// 2026-12-14: a floor per generation names the generation, the
    /// components behind and the BIOS, the commit and the relaunch; a
    /// generation the floor does not admit is said so, with those it does.
    #[test]
    fn a_floor_per_generation_names_the_generation_and_what_to_do() {
        let siena = SnpTcbVersion { fmc: None, bl: 9, tee: 0, snp: 28, ucode: 28 };
        let floor = SnpTcbVersion { fmc: None, bl: 0, tee: 0, snp: 30, ucode: 0 };
        let s = TcbRefusal {
            snp: Some(SnpFloorShortfall { platform: siena, floor, generation: Some("Siena".to_owned()) }),
            ..TcbRefusal::new(TcbStatus::OutOfDate, TcbRefusalCause::SnpCommittedBelowFloor)
        }
        .sentence();
        for part in [
            "below this region's floor for AMD Siena (EPYC 8004; Bergamo, EPYC 97x4, has the same CPUID model)",
            "(platform bl=9 tee=0 snp=28 ucode=28 against the floor bl=0 tee=0 snp=30 ucode=0; behind: snp 28 < 30)",
            "Update the host's BIOS",
            "SNP_COMMIT",
            "relaunch the guest",
        ] {
            assert!(s.contains(part), "{part}: {s}");
        }
        assert!(!s.contains("ucode 28"), "a component at or above the floor is not behind: {s}");
        let n = TcbRefusal {
            snp_not_admitted: Some(SnpNotAdmitted {
                generation: Some("Milan".to_owned()),
                admitted: vec!["Turin".to_owned(), "Siena".to_owned()],
            }),
            ..TcbRefusal::new(TcbStatus::Unknown, TcbRefusalCause::SnpGenerationNotAdmitted)
        }
        .sentence();
        for part in ["Turin (EPYC 9005), Siena (EPYC 8004", "an AMD Milan (EPYC 7003)", "does not admit"] {
            assert!(n.contains(part), "{part}: {n}");
        }
        assert!(n.ends_with(NO_POLICY_ADMITS), "{n}");
    }

    /// The collateral case says it is the service's side, so a customer is
    /// not sent to update a BIOS that is current.
    #[test]
    fn missing_collateral_is_said_to_be_the_services_side() {
        let s = TcbRefusal::new(TcbStatus::Unknown, TcbRefusalCause::IntelCollateralUnavailable).sentence();
        assert!(s.contains("The service's side, not the platform's"), "{s}");
        assert!(!s.contains("BIOS"), "{s}");
    }

    /// The recorded reason keeps the code an attestation's record is read
    /// by, so the API's filter and the dashboard still say
    /// `platform_tcb_rejected`.
    #[test]
    fn the_recorded_reason_keeps_its_code() {
        let refusal = TcbRefusal::new(TcbStatus::OutOfDate, TcbRefusalCause::IntelVerdict);
        assert_eq!(
            crate::fail_code::classify(&refusal.recorded_reason()),
            crate::fail_code::FailCode::PlatformTcbRejected
        );
        assert!(refusal.recorded_reason().ends_with(&refusal.sentence()));
    }

    /// The wire form: snake_case causes, absent detail left out.
    #[test]
    fn the_wire_form_is_snake_case_and_omits_absent_detail() {
        let refusal = TcbRefusal::new(TcbStatus::Unknown, TcbRefusalCause::IntelCollateralUnavailable);
        let json = serde_json::to_value(&refusal).unwrap();
        assert_eq!(
            json,
            serde_json::json!({ "status": "Unknown", "cause": "intel_collateral_unavailable" })
        );
        let back: TcbRefusal = serde_json::from_value(json).unwrap();
        assert_eq!(back, refusal);
    }
}
