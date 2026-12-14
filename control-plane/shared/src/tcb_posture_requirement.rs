//! A policy's TCB posture requirement (TCB-POSTURE P8, P8b).
//!
//! Threshold Y of `docs/specs/tcb-posture.md` section 4.2, the only posture
//! rule that refuses an attestation, and its report-only form, which never
//! does.
//!
//! # What it is
//!
//! The posture (`cpu_claims.tcb_posture`, P1) states the platform's firmware
//! against the bulletin baseline in force: `current`, `behind` or `unknown`,
//! and per bulletin `met`, `behind` or `no_value`. It decides nothing by
//! itself. A tenant that wants it to decide, or to be reported, says so in a
//! policy:
//!
//! - [`TcbPostureRequirement::None`], the default: the posture is never read.
//! - [`TcbPostureRequirement::Current`]: refuse unless the verdict is
//!   `current`. `behind`, `unknown` and a result with no posture at all
//!   (a verifier answer without the key, a baseline that could not be
//!   loaded) are refused. It follows the baseline in force: a new revision
//!   can start refusing a cVM at the next deploy (the spec's Q3 default).
//! - [`TcbPostureRequirement::Advisories`]: refuse unless each named advisory
//!   is listed in the posture with the status `met`. `behind`, `no_value`, an
//!   advisory the posture does not list and a result with no posture are
//!   refused. It does not move when the baseline gains an entry. A TDX
//!   posture is judged like an SEV-SNP one since TDX-POSTURE
//!   ([`crate::tcb_baseline::tdx_posture`]: each Intel entry of the baseline
//!   against the TD's level), so a named `INTEL-SA` advisory the baseline
//!   holds is `met` once the TD's TCB reaches its fix. Only a posture of
//!   before TDX-POSTURE (level [`crate::tcb_baseline::LEVEL_INTEL`]) lists
//!   the advisories Intel names against the matched level, each `behind`,
//!   and never meets a named one.
//! - [`TcbPostureRequirement::Report`] (P8b, the user's decision of
//!   2026-12-01): judged exactly as `Current` would judge it when it names
//!   no advisory, and exactly as `Advisories` would when it names some, and
//!   it NEVER refuses: the outcome, met or not met and why, is a
//!   [`PostureCompliance`] the attestation record keeps and api-gw logs
//!   (WARN when not met). It is not in the signed result token, whose
//!   payload is frozen.
//!
//! # One judgement, two uses
//!
//! [`judge`] is the one judgement, [`Judgement::Met`] or
//! [`Judgement::NotMet`] with its sentence, the same for a requirement that
//! enforces and for one that reports. [`refusal`] maps `NotMet` to the
//! refusal of an enforcing requirement and is `None` for `Report`;
//! [`compliance`] maps the verdict of a `Report` requirement to its recorded
//! outcome and is `None` for every other mode. Both are called by
//! policy-engine's evaluator on both paths (the signed policy and the row).
//! Every sentence [`judge`] writes starts with [`REFUSAL_PREFIX`], the rule of
//! `fail_code` `tcb_posture_behind` when it refuses (a reported sentence is
//! no refusal and has no code). [`TcbPostureRequirement::from_columns`] is
//! the one reading of the two stored columns (`policies.tcb_posture_required`,
//! `policies.tcb_posture_advisories`), shared by api-gw's write, the signed
//! set's loader and policy-engine's row reader; a pair it refuses is a 400 at
//! the write and an error, never a rule dropped, at a read.
//!
//! # Signed
//!
//! In a signed policy set it is the trailer `0xFE 0x07` of
//! [`crate::policy_set`], written only when it is not `None`, so no stored
//! digest moved the day it arrived; `Report` is its mode byte `0x03` (P8b),
//! so a policy cannot be moved from reporting to refusing, or back, without
//! the tenant signing again.

use serde::{Deserialize, Serialize};

use crate::tcb_baseline::{AdvisoryStatus, PostureVerdict, TcbPosture};

/// The stored word of [`TcbPostureRequirement::None`].
pub const MODE_NONE: &str = "none";
/// The stored word of [`TcbPostureRequirement::Current`].
pub const MODE_CURRENT: &str = "current";
/// The stored word of [`TcbPostureRequirement::Advisories`].
pub const MODE_ADVISORIES: &str = "advisories";
/// The stored word of [`TcbPostureRequirement::Report`] (P8b).
pub const MODE_REPORT: &str = "report";

/// The most advisories one policy may name.
pub const MAX_ADVISORIES: usize = 32;
/// The longest advisory id, in bytes.
pub const MAX_ADVISORY_ID_LEN: usize = 64;

/// The fixed start of every sentence [`judge`] writes, and so of every
/// refusal [`refusal`] gives: the rule of
/// `fail_code::FailCode::TcbPostureBehind`.
pub const REFUSAL_PREFIX: &str = "TCB posture requirement not met";

/// What a policy requires of a result's TCB posture.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum TcbPostureRequirement {
    /// Nothing: the posture is never read. The default, and no trailer.
    #[default]
    None,
    /// The verdict must be `current`.
    Current,
    /// Each advisory named must be listed `met`. Sorted by their bytes,
    /// without duplicates, 1 to [`MAX_ADVISORIES`] ids, as
    /// [`TcbPostureRequirement::from_columns`] builds it.
    Advisories(Vec<String>),
    /// Judged as [`Self::Current`] when it names no advisory, as
    /// [`Self::Advisories`] when it names some, and never refusing: the
    /// verdict is recorded ([`compliance`]), not enforced (P8b). The ids
    /// under the rules of `Advisories`, but 0 to [`MAX_ADVISORIES`] of them.
    Report(Vec<String>),
}

/// Whether `id` may be named: 1 to [`MAX_ADVISORY_ID_LEN`] bytes of ASCII
/// letters, digits, `.`, `_` and `-` (`AMD-SB-3059`, `INTEL-SA-01036`).
#[must_use]
pub fn is_advisory_id(id: &str) -> bool {
    (1..=MAX_ADVISORY_ID_LEN).contains(&id.len())
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

impl TcbPostureRequirement {
    /// The requirement two stored columns describe, or why they describe
    /// none: an unknown mode, advisories under `none` or `current`, none
    /// under `advisories`, an id [`is_advisory_id`] refuses, one named twice,
    /// more than [`MAX_ADVISORIES`]. `report` takes 0 to [`MAX_ADVISORIES`]
    /// ids under the same rules (P8b). The ids are kept sorted by their
    /// bytes.
    ///
    /// # Errors
    ///
    /// The reason, a sentence naming the field.
    pub fn from_columns(mode: &str, advisories: &[String]) -> Result<Self, String> {
        match mode {
            MODE_NONE | MODE_CURRENT => {
                if !advisories.is_empty() {
                    return Err(format!(
                        "tcb_posture_advisories must be empty when tcb_posture_required is {mode:?}"
                    ));
                }
                Ok(if mode == MODE_NONE { Self::None } else { Self::Current })
            }
            MODE_ADVISORIES => {
                if advisories.is_empty() {
                    return Err("tcb_posture_required \"advisories\" names at least one advisory".to_owned());
                }
                checked_ids(advisories).map(Self::Advisories)
            }
            MODE_REPORT => checked_ids(advisories).map(Self::Report),
            other => Err(format!(
                "tcb_posture_required {other:?} is not one of \"none\", \"current\", \"advisories\", \"report\""
            )),
        }
    }

    /// The stored word of this requirement.
    #[must_use]
    pub const fn mode(&self) -> &'static str {
        match self {
            Self::None => MODE_NONE,
            Self::Current => MODE_CURRENT,
            Self::Advisories(_) => MODE_ADVISORIES,
            Self::Report(_) => MODE_REPORT,
        }
    }

    /// The advisories named, empty unless [`Self::Advisories`] or a
    /// [`Self::Report`] that names some.
    #[must_use]
    pub fn advisories(&self) -> &[String] {
        match self {
            Self::Advisories(ids) | Self::Report(ids) => ids,
            Self::None | Self::Current => &[],
        }
    }

    /// Whether this requires nothing.
    #[must_use]
    pub const fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    /// Whether a requirement not met refuses the attestation: `current` and
    /// `advisories`, never `none` nor `report` (P8b).
    #[must_use]
    pub const fn enforces(&self) -> bool {
        matches!(self, Self::Current | Self::Advisories(_))
    }
}

/// `advisories` checked and sorted by their bytes: at most
/// [`MAX_ADVISORIES`], each [`is_advisory_id`], none twice.
fn checked_ids(advisories: &[String]) -> Result<Vec<String>, String> {
    if advisories.len() > MAX_ADVISORIES {
        return Err(format!("tcb_posture_advisories names at most {MAX_ADVISORIES} advisories"));
    }
    let mut ids = advisories.to_vec();
    for (i, id) in ids.iter().enumerate() {
        if !is_advisory_id(id) {
            return Err(format!(
                "tcb_posture_advisories[{i}]: {id:?} is not an advisory id (1 to \
                 {MAX_ADVISORY_ID_LEN} letters, digits, '.', '_' or '-')"
            ));
        }
    }
    ids.sort_unstable();
    if let Some(twice) = ids.windows(2).find_map(|w| match w {
        [a, b] if a == b => Some(a),
        _ => None,
    }) {
        return Err(format!("tcb_posture_advisories names {twice:?} twice"));
    }
    Ok(ids)
}

/// The verdict of [`judge`]: the requirement met, or not met and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Judgement {
    /// The posture meets the requirement (always, under `none`).
    Met,
    /// It does not. The sentence starts with [`REFUSAL_PREFIX`] and says
    /// which case.
    NotMet(String),
}

/// The one judgement of `posture` against `requirement`.
///
/// The same whether the requirement enforces or reports (P8b): [`TcbPostureRequirement::Report`]
/// is judged exactly as `Current` (no advisory named) or as `Advisories`
/// (some named) would be, with the same sentence. `posture` is the result's
/// `cpu_claims.tcb_posture`, `None` when the result carries none.
#[must_use]
pub fn judge(requirement: &TcbPostureRequirement, posture: Option<&TcbPosture>) -> Judgement {
    let reason = match requirement {
        TcbPostureRequirement::None => None,
        TcbPostureRequirement::Current => current_not_met(posture),
        TcbPostureRequirement::Advisories(ids) => named_not_met(ids, posture),
        TcbPostureRequirement::Report(ids) => {
            if ids.is_empty() {
                current_not_met(posture)
            } else {
                named_not_met(ids, posture)
            }
        }
    };
    reason.map_or(Judgement::Met, Judgement::NotMet)
}

/// Why `posture` refuses the attestation under `requirement`, `None` when it
/// does not: [`judge`]'s sentence for a requirement that
/// [`TcbPostureRequirement::enforces`], never for `none` nor `report`.
#[must_use]
pub fn refusal(requirement: &TcbPostureRequirement, posture: Option<&TcbPosture>) -> Option<String> {
    if !requirement.enforces() {
        return None;
    }
    match judge(requirement, posture) {
        Judgement::Met => None,
        Judgement::NotMet(reason) => Some(reason),
    }
}

/// What an attestation record keeps of a report-only requirement's verdict.
///
/// P8b: `attestation_records.posture_compliance`, and the attestation
/// listing's `posture_compliance`. Never in the signed result token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostureCompliance {
    /// The requirement's mode, [`MODE_REPORT`].
    pub mode: String,
    /// Whether the posture met it.
    pub met: bool,
    /// [`judge`]'s sentence when not met, `null` when met.
    pub reason: Option<String>,
    /// The revision of the baseline the posture was judged against, `null`
    /// when the result carries no posture or its posture no baseline.
    pub baseline_revision: Option<u32>,
}

/// The recorded outcome of a [`TcbPostureRequirement::Report`] requirement:
/// [`judge`]'s verdict, as is. `None` under every other mode, whose verdict a
/// refusal ([`refusal`]) already says, or nothing does.
#[must_use]
pub fn compliance(requirement: &TcbPostureRequirement, posture: Option<&TcbPosture>) -> Option<PostureCompliance> {
    if !matches!(requirement, TcbPostureRequirement::Report(_)) {
        return None;
    }
    let (met, reason) = match judge(requirement, posture) {
        Judgement::Met => (true, None),
        Judgement::NotMet(reason) => (false, Some(reason)),
    };
    Some(PostureCompliance {
        mode: MODE_REPORT.to_owned(),
        met,
        reason,
        baseline_revision: posture.and_then(|p| p.baseline.as_ref()).map(|b| b.revision),
    })
}

/// Why `posture` is not `current`, `None` when it is.
fn current_not_met(posture: Option<&TcbPosture>) -> Option<String> {
    let Some(p) = posture else {
        return Some(format!(
            "{REFUSAL_PREFIX}: the result carries no TCB posture, and the policy requires it current"
        ));
    };
    match p.verdict {
        PostureVerdict::Current => None,
        PostureVerdict::Behind => {
            let behind: Vec<&str> = p
                .advisories
                .iter()
                .filter(|a| a.status == AdvisoryStatus::Behind)
                .map(|a| a.id.as_str())
                .collect();
            Some(format!(
                "{REFUSAL_PREFIX}: the firmware is behind the baseline ({}), and the policy requires it current",
                if behind.is_empty() { "no advisory named".to_owned() } else { behind.join(", ") }
            ))
        }
        PostureVerdict::Unknown => Some(format!(
            "{REFUSAL_PREFIX}: the firmware's posture is unknown against the baseline, and the policy requires it current"
        )),
    }
}

/// Why `posture` does not list each of `ids` `met`, `None` when it does.
fn named_not_met(ids: &[String], posture: Option<&TcbPosture>) -> Option<String> {
    let Some(p) = posture else {
        return Some(format!(
            "{REFUSAL_PREFIX}: the result carries no TCB posture, and the policy names {}",
            ids.join(", ")
        ));
    };
    ids.iter().find_map(|id| {
        let status = p.advisories.iter().find(|a| &a.id == id).map(|a| a.status);
        match status {
            Some(AdvisoryStatus::Met) => None,
            Some(AdvisoryStatus::Behind) => Some(format!("{REFUSAL_PREFIX}: advisory {id} is behind")),
            Some(AdvisoryStatus::NoValue) => Some(format!(
                "{REFUSAL_PREFIX}: advisory {id} gives no value for this platform"
            )),
            None => Some(format!(
                "{REFUSAL_PREFIX}: advisory {id} is not judged for this platform"
            )),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tcb_baseline::{AdvisoryPosture, BaselineRef};

    fn posture(verdict: PostureVerdict, advisories: &[(&str, AdvisoryStatus)]) -> TcbPosture {
        TcbPosture {
            baseline: Some(BaselineRef { revision: 2, digest: "00".repeat(32) }),
            generation: Some("Turin".to_owned()),
            platform: None,
            level: crate::tcb_baseline::LEVEL_COMMITTED_LAUNCH_SIGNING.to_owned(),
            verdict,
            advisories: advisories
                .iter()
                .map(|(id, status)| AdvisoryPosture {
                    id: (*id).to_owned(),
                    status: *status,
                    missing: None,
                    of_interest: false,
                })
                .collect(),
        }
    }

    fn named(ids: &[&str]) -> TcbPostureRequirement {
        TcbPostureRequirement::from_columns(MODE_ADVISORIES, &ids.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
            .expect("valid")
    }

    fn report(ids: &[&str]) -> TcbPostureRequirement {
        TcbPostureRequirement::from_columns(MODE_REPORT, &ids.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
            .expect("valid")
    }

    #[test]
    fn tcb_posture_p8_the_columns_read_each_mode_and_refuse_every_other_pair() {
        assert_eq!(TcbPostureRequirement::from_columns("none", &[]), Ok(TcbPostureRequirement::None));
        assert_eq!(TcbPostureRequirement::from_columns("current", &[]), Ok(TcbPostureRequirement::Current));
        assert_eq!(
            named(&["INTEL-SA-01036", "AMD-SB-3059"]),
            TcbPostureRequirement::Advisories(vec!["AMD-SB-3059".to_owned(), "INTEL-SA-01036".to_owned()]),
            "sorted by their bytes"
        );
        let one = vec!["AMD-SB-3059".to_owned()];
        for (mode, ids) in [
            ("none", one.clone()),
            ("current", one),
            ("advisories", Vec::new()),
            ("Current", Vec::new()),
            ("", Vec::new()),
            ("advisories", vec!["AMD-SB-3059".to_owned(), "AMD-SB-3059".to_owned()]),
            ("advisories", vec![String::new()]),
            ("advisories", vec!["AMD SB 3059".to_owned()]),
            ("advisories", vec!["é".to_owned()]),
            ("advisories", vec!["A".repeat(MAX_ADVISORY_ID_LEN + 1)]),
            ("advisories", (0..=MAX_ADVISORIES).map(|i| format!("ID-{i}")).collect()),
        ] {
            assert!(
                TcbPostureRequirement::from_columns(mode, &ids).is_err(),
                "{mode:?} with {ids:?} admitted"
            );
        }
        assert!(TcbPostureRequirement::from_columns(MODE_ADVISORIES, &["A".repeat(MAX_ADVISORY_ID_LEN)]).is_ok());
        assert!(TcbPostureRequirement::from_columns(
            MODE_ADVISORIES,
            &(0..MAX_ADVISORIES).map(|i| format!("ID-{i}")).collect::<Vec<_>>()
        )
        .is_ok());
        assert!(TcbPostureRequirement::from_columns(MODE_ADVISORIES, &["a.b_c-1".to_owned()]).is_ok());
    }

    #[test]
    fn tcb_posture_p8_mode_and_advisories_read_back() {
        assert_eq!(TcbPostureRequirement::None.mode(), "none");
        assert_eq!(TcbPostureRequirement::Current.mode(), "current");
        assert_eq!(named(&["X"]).mode(), "advisories");
        { let left = TcbPostureRequirement::Current.advisories(); assert!(left.is_empty(), "not empty: {left:?}"); }
        assert_eq!(named(&["X"]).advisories(), ["X".to_owned()]);
        assert!(TcbPostureRequirement::default().is_none());
        assert!(!TcbPostureRequirement::Current.is_none());
    }

    #[test]
    fn tcb_posture_p8_none_never_refuses() {
        for p in [
            None,
            Some(posture(PostureVerdict::Behind, &[("AMD-SB-3059", AdvisoryStatus::Behind)])),
            Some(posture(PostureVerdict::Unknown, &[])),
        ] {
            assert_eq!(refusal(&TcbPostureRequirement::None, p.as_ref()), None);
        }
    }

    #[test]
    fn tcb_posture_p8_current_admits_current_only() {
        let req = TcbPostureRequirement::Current;
        assert_eq!(refusal(&req, Some(&posture(PostureVerdict::Current, &[("AMD-SB-3059", AdvisoryStatus::Met)]))), None);
        let behind = refusal(
            &req,
            Some(&posture(
                PostureVerdict::Behind,
                &[("AMD-SB-3059", AdvisoryStatus::Behind), ("AMD-SB-1", AdvisoryStatus::Met)],
            )),
        )
        .expect("behind refused");
        assert!(behind.starts_with(REFUSAL_PREFIX) && behind.contains("AMD-SB-3059") && !behind.contains("AMD-SB-1,"), "{behind}");
        let unknown = refusal(&req, Some(&posture(PostureVerdict::Unknown, &[]))).expect("unknown refused");
        assert!(unknown.starts_with(REFUSAL_PREFIX) && unknown.contains("unknown"), "{unknown}");
        let absent = refusal(&req, None).expect("no posture refused");
        assert!(absent.starts_with(REFUSAL_PREFIX) && absent.contains("no TCB posture"), "{absent}");
    }

    #[test]
    fn tcb_posture_p8_named_advisories_must_each_be_met() {
        let req = named(&["AMD-SB-3059", "AMD-SB-7"]);
        let both = posture(PostureVerdict::Behind, &[
            ("AMD-SB-3059", AdvisoryStatus::Met),
            ("AMD-SB-7", AdvisoryStatus::Met),
            ("AMD-SB-9", AdvisoryStatus::Behind),
        ]);
        assert_eq!(refusal(&req, Some(&both)), None, "an advisory not named decides nothing");
        let cases = [
            (AdvisoryStatus::Behind, "is behind"),
            (AdvisoryStatus::NoValue, "gives no value"),
        ];
        for (status, words) in cases {
            let p = posture(PostureVerdict::Unknown, &[("AMD-SB-3059", AdvisoryStatus::Met), ("AMD-SB-7", status)]);
            let r = refusal(&req, Some(&p)).expect("refused");
            assert!(r.starts_with(REFUSAL_PREFIX) && r.contains("AMD-SB-7") && r.contains(words), "{r}");
        }
        let missing = posture(PostureVerdict::Current, &[("AMD-SB-3059", AdvisoryStatus::Met)]);
        let r = refusal(&req, Some(&missing)).expect("an advisory not listed refused");
        assert!(r.contains("AMD-SB-7") && r.contains("not judged"), "{r}");
        let r = refusal(&req, None).expect("no posture refused");
        assert!(r.starts_with(REFUSAL_PREFIX) && r.contains("no TCB posture"), "{r}");
    }

    #[test]
    fn tcb_posture_p8_every_refusal_has_the_fail_code() {
        let req_c = TcbPostureRequirement::Current;
        let req_a = named(&["AMD-SB-3059"]);
        let sentences = [
            refusal(&req_c, None),
            refusal(&req_c, Some(&posture(PostureVerdict::Behind, &[]))),
            refusal(&req_c, Some(&posture(PostureVerdict::Unknown, &[]))),
            refusal(&req_a, None),
            refusal(&req_a, Some(&posture(PostureVerdict::Current, &[]))),
            refusal(&req_a, Some(&posture(PostureVerdict::Behind, &[("AMD-SB-3059", AdvisoryStatus::Behind)]))),
            refusal(&req_a, Some(&posture(PostureVerdict::Unknown, &[("AMD-SB-3059", AdvisoryStatus::NoValue)]))),
        ];
        for s in sentences {
            let s = s.expect("a refusal");
            assert_eq!(crate::fail_code::classify(&s), crate::fail_code::FailCode::TcbPostureBehind, "{s}");
        }
    }

    /// Every posture the P8b cases judge: none, current, behind on 3059,
    /// unknown, 3059 met with 7 behind, 3059 no value, the list empty.
    fn every_posture() -> Vec<Option<TcbPosture>> {
        vec![
            None,
            Some(posture(PostureVerdict::Current, &[("AMD-SB-3059", AdvisoryStatus::Met)])),
            Some(posture(PostureVerdict::Behind, &[("AMD-SB-3059", AdvisoryStatus::Behind)])),
            Some(posture(PostureVerdict::Unknown, &[])),
            Some(posture(PostureVerdict::Behind, &[("AMD-SB-3059", AdvisoryStatus::Met), ("AMD-SB-7", AdvisoryStatus::Behind)])),
            Some(posture(PostureVerdict::Unknown, &[("AMD-SB-3059", AdvisoryStatus::NoValue)])),
            Some(posture(PostureVerdict::Current, &[])),
        ]
    }

    /// P8b: `report` reads with 0 to 32 advisories under the rules of
    /// `advisories`, and is its own word; it neither enforces nor is none.
    ///
    /// To watch it fail: drop the `MODE_REPORT` arm of `from_columns`.
    #[test]
    fn tcb_posture_p8b_report_reads_with_or_without_advisories() {
        assert_eq!(TcbPostureRequirement::from_columns("report", &[]), Ok(TcbPostureRequirement::Report(Vec::new())));
        assert_eq!(
            report(&["INTEL-SA-01036", "AMD-SB-3059"]),
            TcbPostureRequirement::Report(vec!["AMD-SB-3059".to_owned(), "INTEL-SA-01036".to_owned()]),
            "sorted by their bytes"
        );
        assert_eq!(report(&[]).mode(), "report");
        assert_eq!(report(&["X"]).advisories(), ["X".to_owned()]);
        assert!(!report(&[]).is_none() && !report(&[]).enforces());
        assert!(TcbPostureRequirement::Current.enforces() && named(&["X"]).enforces());
        assert!(!TcbPostureRequirement::None.enforces());
        for ids in [
            vec!["AMD-SB-3059".to_owned(), "AMD-SB-3059".to_owned()],
            vec!["AMD SB".to_owned()],
            vec![String::new()],
            (0..=MAX_ADVISORIES).map(|i| format!("ID-{i}")).collect(),
        ] {
            assert!(TcbPostureRequirement::from_columns("report", &ids).is_err(), "{ids:?} admitted");
        }
        assert!(TcbPostureRequirement::from_columns("Report", &[]).is_err());
        let why = TcbPostureRequirement::from_columns("all", &[]).expect_err("refused");
        assert!(why.contains("\"report\""), "{why}");
    }

    /// P8b: a report-only requirement never refuses, whatever the posture.
    ///
    /// To watch it fail: make `enforces` true for `Report`.
    #[test]
    fn tcb_posture_p8b_report_never_refuses() {
        for req in [report(&[]), report(&["AMD-SB-3059", "AMD-SB-7"])] {
            for p in every_posture() {
                assert_eq!(refusal(&req, p.as_ref()), None, "{req:?} refused {p:?}");
            }
        }
    }

    /// P8b: `report` gives the verdict, and the sentence, `current` gives
    /// when it names no advisory, and the named advisories' when it names
    /// some; the recorded outcome is that verdict as is.
    ///
    /// To watch it fail: judge `Report` with advisories as `current`.
    #[test]
    fn tcb_posture_p8b_report_judges_exactly_as_enforce() {
        let pairs = [
            (report(&[]), TcbPostureRequirement::Current),
            (report(&["AMD-SB-3059", "AMD-SB-7"]), named(&["AMD-SB-3059", "AMD-SB-7"])),
            (report(&["AMD-SB-3059"]), named(&["AMD-SB-3059"])),
        ];
        let mut not_met = 0;
        for (reported, enforced) in &pairs {
            for p in every_posture() {
                let verdict = judge(enforced, p.as_ref());
                assert_eq!(judge(reported, p.as_ref()), verdict, "{reported:?} on {p:?}");
                let refused = refusal(enforced, p.as_ref());
                let recorded = compliance(reported, p.as_ref()).expect("report records an outcome");
                assert_eq!(recorded.mode, "report");
                assert_eq!(recorded.met, refused.is_none(), "{reported:?} on {p:?}");
                assert_eq!(recorded.reason, refused, "the same sentence");
                assert_eq!(recorded.baseline_revision, p.as_ref().map(|_| 2));
                not_met += usize::from(!recorded.met);
            }
        }
        assert!(not_met >= 10, "the cases judge too little: {not_met}");
    }

    /// P8b: policy-engine's two answers carry the outcome only when there is
    /// one: absent from the bytes otherwise (an answer of before keeps its
    /// bytes), and an answer without the key reads as none.
    #[test]
    fn tcb_posture_p8b_the_answers_carry_the_outcome_only_when_there_is_one() {
        let plain = crate::types::PolicyResult {
            pass: true,
            policy_id: uuid::Uuid::nil(),
            fail_reason: None,
            posture_compliance: None,
        };
        let text = serde_json::to_string(&plain).expect("serialises");
        assert!(!text.contains("posture_compliance"), "{text}");
        let old: crate::types::PolicyResult =
            serde_json::from_str(r#"{"pass":true,"policy_id":"00000000-0000-0000-0000-000000000000","fail_reason":null}"#)
                .expect("an answer of before reads");
        assert_eq!(old.posture_compliance, None);
        let outcome = compliance(&report(&[]), None).expect("an outcome");
        let with = crate::types::PolicyResult { posture_compliance: Some(outcome.clone()), ..plain };
        let back: crate::types::PolicyResult =
            serde_json::from_str(&serde_json::to_string(&with).expect("serialises")).expect("reads");
        assert_eq!(back.posture_compliance, Some(outcome.clone()));
        let signed: crate::types::SignedPolicyOutcome = serde_json::from_str(
            r#"{"mode":"signed","pass":true,"fail_reason":null,"policy":null}"#,
        )
        .expect("an answer of before reads");
        assert_eq!(signed.posture_compliance, None);
        let signed = crate::types::SignedPolicyOutcome { posture_compliance: Some(outcome), ..signed };
        let value = serde_json::to_value(&signed).expect("serialises");
        assert_eq!(value["posture_compliance"]["met"], serde_json::json!(false));
    }

    /// P8b: only `report` records an outcome; `none` judges `Met`.
    #[test]
    fn tcb_posture_p8b_only_report_records_an_outcome() {
        let behind = posture(PostureVerdict::Behind, &[("AMD-SB-3059", AdvisoryStatus::Behind)]);
        for req in [TcbPostureRequirement::None, TcbPostureRequirement::Current, named(&["AMD-SB-3059"])] {
            assert_eq!(compliance(&req, Some(&behind)), None, "{req:?}");
        }
        assert_eq!(judge(&TcbPostureRequirement::None, None), Judgement::Met);
        let met = compliance(&report(&[]), Some(&posture(PostureVerdict::Current, &[]))).expect("an outcome");
        assert_eq!(
            serde_json::to_value(&met).expect("serialises"),
            serde_json::json!({ "mode": "report", "met": true, "reason": null, "baseline_revision": 2 })
        );
        let mut no_baseline = behind;
        no_baseline.baseline = None;
        let not = compliance(&report(&[]), Some(&no_baseline)).expect("an outcome");
        assert!(!not.met && not.baseline_revision.is_none());
        assert!(not.reason.as_deref().is_some_and(|r| r.starts_with(REFUSAL_PREFIX) && r.contains("AMD-SB-3059")));
    }
}
