//! A policy's TCB posture requirement (TCB-POSTURE P8): threshold Y of
//! `docs/specs/tcb-posture.md` section 4.2, the only posture rule that
//! refuses an attestation.
//!
//! # What it is
//!
//! The posture (`cpu_claims.tcb_posture`, P1) states the platform's firmware
//! against the bulletin baseline in force: `current`, `behind` or `unknown`,
//! and per bulletin `met`, `behind` or `no_value`. It decides nothing by
//! itself. A tenant that wants it to decide says so in a policy:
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
//!   refused. It does not move when the baseline gains an entry. On TDX the
//!   posture lists only the advisories Intel names against the matched
//!   level, each `behind`, so a TDX result never meets a named advisory: a
//!   policy that names advisories is meant for the SEV-SNP platforms the
//!   baseline judges.
//!
//! # One rule, one refusal
//!
//! [`refusal`] is the one judgement, called by policy-engine's evaluator on
//! both paths (the signed policy and the row). Every sentence it writes
//! starts with [`REFUSAL_PREFIX`], the rule of `fail_code`
//! `tcb_posture_behind`. [`TcbPostureRequirement::from_columns`] is the one
//! reading of the two stored columns (`policies.tcb_posture_required`,
//! `policies.tcb_posture_advisories`), shared by api-gw's write, the signed
//! set's loader and policy-engine's row reader; a pair it refuses is a 400 at
//! the write and an error, never a rule dropped, at a read.
//!
//! # Signed
//!
//! In a signed policy set it is the trailer `0xFE 0x07` of
//! [`crate::policy_set`], written only when it is not `None`, so no stored
//! digest moved the day it arrived.

use crate::tcb_baseline::{AdvisoryStatus, PostureVerdict, TcbPosture};

/// The stored word of [`TcbPostureRequirement::None`].
pub const MODE_NONE: &str = "none";
/// The stored word of [`TcbPostureRequirement::Current`].
pub const MODE_CURRENT: &str = "current";
/// The stored word of [`TcbPostureRequirement::Advisories`].
pub const MODE_ADVISORIES: &str = "advisories";

/// The most advisories one policy may name.
pub const MAX_ADVISORIES: usize = 32;
/// The longest advisory id, in bytes.
pub const MAX_ADVISORY_ID_LEN: usize = 64;

/// The fixed start of every refusal [`refusal`] writes: the rule of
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
    /// more than [`MAX_ADVISORIES`]. The ids are kept sorted by their bytes.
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
                Ok(Self::Advisories(ids))
            }
            other => Err(format!(
                "tcb_posture_required {other:?} is not one of \"none\", \"current\", \"advisories\""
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
        }
    }

    /// The advisories named, empty unless [`Self::Advisories`].
    #[must_use]
    pub fn advisories(&self) -> &[String] {
        match self {
            Self::Advisories(ids) => ids,
            Self::None | Self::Current => &[],
        }
    }

    /// Whether this requires nothing.
    #[must_use]
    pub const fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }
}

/// Why `posture` does not meet `requirement`, `None` when it does.
///
/// Always `None` under [`TcbPostureRequirement::None`]. The sentence starts
/// with [`REFUSAL_PREFIX`]. `posture` is the result's
/// `cpu_claims.tcb_posture`, `None` when the result carries none.
#[must_use]
pub fn refusal(requirement: &TcbPostureRequirement, posture: Option<&TcbPosture>) -> Option<String> {
    match requirement {
        TcbPostureRequirement::None => None,
        TcbPostureRequirement::Current => {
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
        TcbPostureRequirement::Advisories(ids) => {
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tcb_baseline::{AdvisoryPosture, BaselineRef};

    fn posture(verdict: PostureVerdict, advisories: &[(&str, AdvisoryStatus)]) -> TcbPosture {
        TcbPosture {
            baseline: Some(BaselineRef { revision: 2, digest: "00".repeat(32) }),
            generation: Some("Turin".to_owned()),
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
}
