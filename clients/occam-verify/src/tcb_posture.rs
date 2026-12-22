//! `cpu_claims.tcb_posture`, read (TCB-POSTURE P5b, 2026-11-30).
//!
//! The service judges a result's firmware against oCCAM's bulletin baseline
//! and writes the verdict into the result, warn only: it refuses nothing for
//! it. This module is a **reader** of that claim (the specification's Q5
//! default): it does not recompute the posture, so it trusts the service's
//! baseline. A Relying Party that must not can recompute it from
//! `cpu_claims.snp_tcb` with a baseline of its own (the Python SDK's lot P5).
//!
//! What the specification's section 11 calls `--show-advisories` and
//! `--refuse-advisory` is [`AttestationResult::advisories`] and
//! [`refuse_advisories`] here: this crate is a library and ships no command.
//! [`require_posture_current`] is `--require-posture current`.
//!
//! The claim's shape is `docs/specs/tcb-posture.md` section 3.2 and the
//! service's EAT profiles (`tcb_posture`); the shared fixture
//! `control-plane/shared/tests/fixtures/tcb_posture.json` holds this reader
//! to every posture the rules produce.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::{AttestationResult, VerifyError};

/// The level a TDX posture names since TDX-POSTURE (2026-12-01): the PCK
/// certificate's SGX components and PCESVN and the TD report's
/// `TEE_TCB_SVN`, judged against the baseline's Intel entries like SEV-SNP's
/// against its AMD ones.
pub const LEVEL_TDX: &str = "pck_and_tee_tcb_svn";

/// The level a TDX posture named before TDX-POSTURE: Intel's matched level,
/// Intel's verdict, its advisories each `behind`. Still read.
pub const LEVEL_INTEL: &str = "intel_tcb_level";

/// Which baseline a posture was judged against.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct BaselineRef {
    /// The baseline's revision.
    pub revision: u32,
    /// The SHA-256 of its bytes, lowercase hex.
    pub digest: String,
}

/// One bulletin (SEV-SNP) or advisory (TDX) of a posture.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PostureAdvisory {
    /// `AMD-SB-<n>` or `INTEL-SA-<n>`.
    pub id: String,
    /// `met`, `behind` or `no_value`.
    pub status: String,
    /// `behind`: each component (SEV-SNP: `fmc bl tee snp ucode`) or part
    /// (TDX: `sgx` and `tdx` sixteen SVNs, `pcesvn`, `tdx_module` a module
    /// id to its SVN) required and not met, with the value required.
    #[serde(default)]
    pub missing: Option<BTreeMap<String, serde_json::Value>>,
    /// A TDX posture of before TDX-POSTURE: the service's baseline named it
    /// among the advisories of interest.
    #[serde(default)]
    pub of_interest: bool,
}

/// `cpu_claims.tcb_posture`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct TcbPosture {
    /// The baseline judged against; `None` when the service loaded none.
    pub baseline: Option<BaselineRef>,
    /// SEV-SNP: `Milan`, `Genoa` or `Turin`, when known (AMD KDS's name: a
    /// Siena part reads `Genoa`).
    #[serde(default)]
    pub generation: Option<String>,
    /// The processor platform the verifier read, absent from a result of an
    /// older service: SEV-SNP `Milan`, `Genoa`, `Siena` or `Turin` (the
    /// report's CPUID), TDX the Xeon family of the FMSPC (`Sapphire Rapids`,
    /// `Emerald Rapids`, `Granite Rapids`, ...). A label: nothing here
    /// decides on it.
    #[serde(default)]
    pub platform: Option<String>,
    /// Which level was judged.
    pub level: String,
    /// `current`, `behind` or `unknown`.
    pub verdict: String,
    /// The detail.
    pub advisories: Vec<PostureAdvisory>,
}

impl AttestationResult {
    /// `cpu_claims.tcb_posture`: `None` when the result carries none (a
    /// service older than the claim).
    ///
    /// # Errors
    ///
    /// [`VerifyError::TcbPosture`] when the claim is there and does not
    /// read, or names a verdict that is not `current`, `behind` or `unknown`.
    pub fn tcb_posture(&self) -> Result<Option<TcbPosture>, VerifyError> {
        let Some(value) = self.other.get("cpu_claims").and_then(|c| c.get("tcb_posture")) else {
            return Ok(None);
        };
        let posture: TcbPosture = serde_json::from_value(value.clone())
            .map_err(|e| VerifyError::TcbPosture(format!("tcb_posture does not read: {e}")))?;
        if !["current", "behind", "unknown"].contains(&posture.verdict.as_str()) {
            return Err(VerifyError::TcbPosture(format!("tcb_posture's verdict {:?} is no verdict", posture.verdict)));
        }
        Ok(Some(posture))
    }

    /// The posture's bulletins and advisories, as the claim lists them
    /// (`--show-advisories`); empty when the result carries no posture.
    ///
    /// # Errors
    ///
    /// As [`Self::tcb_posture`].
    pub fn advisories(&self) -> Result<Vec<PostureAdvisory>, VerifyError> {
        Ok(self.tcb_posture()?.map(|p| p.advisories).unwrap_or_default())
    }
}

/// Refuse a **verified** result unless none of `ids` is a known weakness
/// of its platform (`--refuse-advisory`, repeatable).
///
/// Fail closed: a result without a posture is refused (nothing says the
/// platform is not affected). On SEV-SNP every bulletin of the service's
/// baseline is listed, so an id must be listed `met`: `behind` is refused
/// with the components missing, `no_value` and an id the baseline does not
/// list are refused as unknown. TDX the same way since TDX-POSTURE: every
/// Intel entry of the baseline is listed, `met` on a covered FMSPC it does
/// not name. A TDX posture of before (`intel_tcb_level`) listed Intel's
/// advisories for the matched level, each `behind`: an id listed is refused,
/// one not listed is not an advisory of that level.
///
/// # Errors
///
/// [`VerifyError::TcbPosture`], naming the advisory and why.
pub fn refuse_advisories(result: &AttestationResult, ids: &[&str]) -> Result<(), VerifyError> {
    let refuse = |why: String| Err(VerifyError::TcbPosture(why));
    let Some(posture) = result.tcb_posture()? else {
        return refuse("the result carries no tcb_posture: its platform's exposure is unknown".to_owned());
    };
    for id in ids {
        let listed = posture.advisories.iter().find(|a| a.id == *id);
        if posture.level == LEVEL_INTEL {
            if listed.is_some() {
                return refuse(format!("{id}: Intel lists it against the platform's TCB level"));
            }
            continue;
        }
        match listed {
            Some(a) if a.status == "met" => {}
            Some(a) if a.status == "behind" => {
                let missing = a.missing.as_ref().map(missing_text).unwrap_or_default();
                return refuse(format!("{id}: the platform is behind ({missing})"));
            }
            Some(_) => return refuse(format!("{id}: the baseline gives no value for this generation or FMSPC")),
            None => return refuse(format!("{id}: not in the baseline the result was judged against")),
        }
    }
    Ok(())
}

/// `snp>=8`, `pcesvn>=13`, `sgx>=[8,8,2,...]`, `TDX_03>=9`: what is missing,
/// each part with the value required.
fn missing_text(m: &BTreeMap<String, serde_json::Value>) -> String {
    let mut parts = Vec::new();
    for (c, v) in m {
        match v {
            serde_json::Value::Object(modules) => {
                parts.extend(modules.iter().map(|(id, svn)| format!("{id}>={svn}")));
            }
            other => parts.push(format!("{c}>={other}")),
        }
    }
    parts.join(", ")
}

/// Require a **verified** result whose posture is `current`
/// (`--require-posture current`): refused when it carries none, `behind` or
/// `unknown`.
///
/// # Errors
///
/// [`VerifyError::TcbPosture`], naming the verdict and the bulletins behind.
pub fn require_posture_current(result: &AttestationResult) -> Result<TcbPosture, VerifyError> {
    let Some(posture) = result.tcb_posture()? else {
        return Err(VerifyError::TcbPosture("the result carries no tcb_posture".to_owned()));
    };
    if posture.verdict != "current" {
        let behind: Vec<&str> =
            posture.advisories.iter().filter(|a| a.status == "behind").map(|a| a.id.as_str()).collect();
        return Err(VerifyError::TcbPosture(format!(
            "tcb_posture is {} (behind: {})",
            posture.verdict,
            if behind.is_empty() { "none".to_owned() } else { behind.join(", ") }
        )));
    }
    Ok(posture)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../../../control-plane/shared/tests/fixtures/tcb_posture.json");

    fn result_with(posture: Option<serde_json::Value>) -> AttestationResult {
        let mut cpu = serde_json::json!({ "tee": "SEV_SNP", "tcb_status": "NotPublished", "measurement": "" });
        if let Some(p) = posture {
            cpu["tcb_posture"] = p;
        }
        serde_json::from_value(serde_json::json!({
            "iss": "https://cp.example.test/api", "sub": "3f2a9c14-7b58-4e21-9f0d-6c8b1a2d4e59",
            "jti": "j", "iat": 1, "exp": 2, "eat_profile": "https://cp.example.test/api/eat/profile/v2",
            "ueid": "01", "policy_result": "pass", "cpu_claims": cpu
        }))
        .expect("a result")
    }

    fn fixture_case(section: &str, name: &str) -> serde_json::Value {
        let f: serde_json::Value = serde_json::from_str(FIXTURE).expect("the fixture is JSON");
        f[section]
            .as_array()
            .expect("cases")
            .iter()
            .find(|c| c["name"] == name)
            .unwrap_or_else(|| panic!("no case {name}"))["posture"]
            .clone()
    }

    /// TCB-POSTURE P5b: every posture of the shared fixture reads, its
    /// verdict and advisories as written.
    #[test]
    fn every_posture_of_the_shared_fixture_reads() {
        let f: serde_json::Value = serde_json::from_str(FIXTURE).expect("the fixture is JSON");
        for section in ["snp_posture", "tdx_posture"] {
            for case in f[section].as_array().expect("cases") {
                let r = result_with(Some(case["posture"].clone()));
                let p = r.tcb_posture().expect("it reads").expect("it is there");
                assert_eq!(p.verdict, case["posture"]["verdict"].as_str().expect("a verdict"), "{}", case["name"]);
                assert_eq!(p.advisories.len(), case["posture"]["advisories"].as_array().expect("a list").len());
                assert_eq!(r.advisories().expect("they read"), p.advisories);
            }
        }
        assert_eq!(result_with(None).tcb_posture().expect("absent is fine"), None);
        assert_eq!(result_with(None).advisories().expect("absent"), Vec::new());
        // The platform the verifier read: carried when present, absent when not.
        let mut siena = f["snp_posture"][0]["posture"].clone();
        siena["platform"] = serde_json::json!("Siena");
        let p = result_with(Some(siena)).tcb_posture().expect("it reads").expect("it is there");
        assert_eq!(p.platform.as_deref(), Some("Siena"));
        let p = result_with(Some(f["snp_posture"][0]["posture"].clone())).tcb_posture().expect("reads").expect("there");
        assert_eq!(p.platform, None);
    }

    /// TCB-POSTURE P5b: a claim that does not read, or names no verdict, is
    /// refused, never read as absent.
    #[test]
    fn a_malformed_posture_is_refused() {
        for bad in [
            serde_json::json!({ "verdict": "current" }),
            serde_json::json!({ "baseline": null, "level": "x", "verdict": "fine", "advisories": [] }),
            serde_json::json!("current"),
        ] {
            assert!(matches!(result_with(Some(bad)).tcb_posture(), Err(VerifyError::TcbPosture(_))));
        }
    }

    /// TCB-POSTURE P5b: `--refuse-advisory` on SEV-SNP: `met` passes,
    /// `behind` is refused with what is missing, `no_value` and an id the
    /// baseline does not list are refused; no posture is refused.
    #[test]
    fn refusing_an_advisory_on_sev_snp() {
        let behind = result_with(Some(fixture_case(
            "snp_posture",
            "the reference host's TCB of 2026-10-16 against the real baseline",
        )));
        let why = refuse_advisories(&behind, &["AMD-SB-3059"]).expect_err("behind").to_string();
        assert!(why.contains("AMD-SB-3059: the platform is behind (snp>=8)"), "{why}");
        let met = result_with(Some(fixture_case("snp_posture", "a Turin at snp 8 against the real baseline")));
        refuse_advisories(&met, &["AMD-SB-3059"]).expect("met");
        refuse_advisories(&met, &[]).expect("nothing asked");
        let why = refuse_advisories(&met, &["AMD-SB-9999"]).expect_err("not listed").to_string();
        assert!(why.contains("not in the baseline"), "{why}");
        let milan = result_with(Some(fixture_case("snp_posture", "Milan: an entry without a value")));
        let why = refuse_advisories(&milan, &["AMD-SB-T1"]).expect_err("no value").to_string();
        assert!(why.contains("no value for this generation"), "{why}");
        let why = refuse_advisories(&result_with(None), &["AMD-SB-3059"]).expect_err("no posture").to_string();
        assert!(why.contains("carries no tcb_posture"), "{why}");
    }

    /// TDX-POSTURE: `--refuse-advisory` on TDX, judged like SEV-SNP: the
    /// lab TD (Xeon 6542Y) is refused on INTEL-SA-01439 with the parts it
    /// lacks and on its TDX module's advisory with the module's SVN, passes
    /// INTEL-SA-01379 (its FMSPC is not affected), and an id the baseline
    /// does not list is refused.
    #[test]
    fn tdx_posture_refusing_an_advisory_on_tdx() {
        let r = result_with(Some(fixture_case(
            "tdx_posture",
            "the lab TD (Xeon 6542Y, 2026-10-02) against the real baseline",
        )));
        let why = refuse_advisories(&r, &["INTEL-SA-01439"]).expect_err("behind").to_string();
        assert!(why.contains("INTEL-SA-01439: the platform is behind (sgx>=[5,5,2,2,6,1,0,5,"), "{why}");
        let why = refuse_advisories(&r, &["INTEL-SA-01419"]).expect_err("behind").to_string();
        assert!(why.contains("(TDX_01>=15)"), "{why}");
        refuse_advisories(&r, &["INTEL-SA-01379"]).expect("not affected: met");
        let why = refuse_advisories(&r, &["INTEL-SA-09999"]).expect_err("not listed").to_string();
        assert!(why.contains("not in the baseline"), "{why}");
        let current = result_with(Some(fixture_case(
            "tdx_posture",
            "the Xeon 6527P TD (2026-09-30) against the real baseline",
        )));
        assert_eq!(require_posture_current(&current).expect("current").level, LEVEL_TDX);
    }

    /// TDX-POSTURE: a stored TDX posture of before (`intel_tcb_level`) still
    /// reads its old way: an advisory Intel listed is refused, one it did
    /// not list passes.
    #[test]
    fn tdx_posture_a_posture_of_before_reads_its_old_way() {
        let r = result_with(Some(serde_json::json!({
            "baseline": null, "level": LEVEL_INTEL, "verdict": "behind",
            "advisories": [{"id": "INTEL-SA-00001", "status": "behind", "of_interest": true}]
        })));
        let why = refuse_advisories(&r, &["INTEL-SA-00001"]).expect_err("listed").to_string();
        assert!(why.contains("Intel lists it"), "{why}");
        refuse_advisories(&r, &["INTEL-SA-09999"]).expect("not an advisory of that level");
        assert!(r.advisories().expect("they read")[0].of_interest);
    }

    /// TCB-POSTURE P5b: `--require-posture current`: `current` passes,
    /// `behind` and `unknown` and no posture are refused, the bulletins
    /// behind named.
    #[test]
    fn requiring_a_current_posture() {
        let met = result_with(Some(fixture_case("snp_posture", "a Turin at snp 8 against the real baseline")));
        assert_eq!(require_posture_current(&met).expect("current").verdict, "current");
        let behind = result_with(Some(fixture_case(
            "snp_posture",
            "the reference host's TCB of 2026-10-16 against the real baseline",
        )));
        let why = require_posture_current(&behind).expect_err("behind").to_string();
        assert!(why.contains("tcb_posture is behind (behind: AMD-SB-3059, AMD-SB-3038)"), "{why}");
        let unknown = result_with(Some(fixture_case("snp_posture", "Milan: an entry without a value")));
        let why = require_posture_current(&unknown).expect_err("unknown").to_string();
        assert!(why.contains("tcb_posture is unknown"), "{why}");
        assert!(require_posture_current(&result_with(None)).is_err());
    }
}
