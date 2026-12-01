//! The TCB posture: a platform's firmware against the bulletin baseline
//! (TCB-POSTURE, lot P1, `docs/specs/tcb-posture.md`, 2026-11-30).
//!
//! Warn only. Nothing here refuses an attestation: the posture is a claim a
//! result carries (`cpu_claims.tcb_posture`), the discovery document's
//! baseline and the operator's platform view. The floor that refuses stays
//! `OCCAM_SNP_MIN_TCB`, whose one parser is [`parse_floor`] here since this
//! lot (verifier-svc's `TcbVersion::parse` delegates to it, and api-gw
//! publishes what it reads).
//!
//! # The baseline
//!
//! `control-plane/shared/data/tcb-baseline.json` (`occam-tcb-baseline/v1`),
//! embedded at build ([`EMBEDDED`]): a curated list of AMD bulletins, each
//! with the TCB components it states per generation, and the Intel advisories
//! the operator wants named. Embedded rather than read from a path so that the
//! decision-plane guests, whose archive is measured, and the pods judge
//! against the same bytes, and so that a revision moves the decision plane's
//! measurement like any other change of what it decides on. Its digest is
//! the SHA-256 of those bytes, published with every posture.
//!
//! # One implementation, vectors outside it
//!
//! The rules are those of the specification's sections 2.2, 3.2, 5.1 and 10;
//! `tools/testdata/tcb-posture-vectors.py` computes them with the standard
//! library into `tests/fixtures/tcb_posture.json`, which this module's tests
//! read (the SDK's reader, lot P5, is to be the second). The generation's TCB
//! layout stays verifier-svc's: this module compares decoded
//! [`SnpTcbVersion`] values and never reads wire bytes.
//!
//! # What a verdict means
//!
//! `current`: every bulletin the baseline lists gives a value for this
//! generation and the judged level meets each. `behind`: at least one is not
//! met. `unknown`: no bulletin, an unknown generation, a bulletin that gives
//! no value for this generation (absent or `null`), or no baseline loaded.
//! Never `current` for lack of data. It states compliance with oCCAM's
//! baseline, never AMD's word: AMD publishes no TCB status.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::types::{SnpTcbLevels, SnpTcbVersion};

/// The schema the baseline file names.
pub const SCHEMA: &str = "occam-tcb-baseline/v1";

/// The baseline in force, the file's bytes as built.
pub const EMBEDDED: &str = include_str!("../data/tcb-baseline.json");

/// The generations a bulletin may name, as verifier-svc's
/// `amd_product_name` names them (Bergamo and Siena under Genoa).
pub const GENERATIONS: [&str; 3] = ["Milan", "Genoa", "Turin"];

/// The level judged on SEV-SNP when the result carries the signing level.
pub const LEVEL_COMMITTED_LAUNCH_SIGNING: &str = "lowest_of_committed_launch_signing";
/// The level judged on SEV-SNP when it does not (a verifier older than
/// F-SIGNTCB).
pub const LEVEL_COMMITTED_LAUNCH: &str = "lowest_of_committed_launch";
/// The level judged on TDX: Intel's matched TCB level.
pub const LEVEL_INTEL: &str = "intel_tcb_level";

/// The domain of a platform id.
const PLATFORM_DOMAIN: &[u8] = b"occam/platform/v1\0";

/// The components a bulletin may state, in the order they are written.
const COMPONENT_NAMES: [&str; 5] = ["fmc", "bl", "tee", "snp", "ucode"];

/// Some of a TCB level's components: what a bulletin requires (`min`), what a
/// level lacks (`missing`), a generation's baseline. A component absent is
/// not compared.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Components {
    /// FMC SPL (Turin only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fmc: Option<u8>,
    /// Bootloader SPL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bl: Option<u8>,
    /// TEE SPL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tee: Option<u8>,
    /// SNP firmware SPL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snp: Option<u8>,
    /// Microcode SPL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ucode: Option<u8>,
}

impl Components {
    const fn slots(&self) -> [Option<u8>; 5] {
        [self.fmc, self.bl, self.tee, self.snp, self.ucode]
    }

    const fn from_slots(s: [Option<u8>; 5]) -> Self {
        Self { fmc: s[0], bl: s[1], tee: s[2], snp: s[3], ucode: s[4] }
    }

    fn is_empty(&self) -> bool {
        self.slots().iter().all(Option::is_none)
    }

    /// A decoded level's five slots, FMC absent where the part has none.
    const fn of_level(v: SnpTcbVersion) -> [Option<u8>; 5] {
        [v.fmc, Some(v.bl), Some(v.tee), Some(v.snp), Some(v.ucode)]
    }
}

/// What one bulletin says of one generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GenerationFix {
    /// The platform firmware (AMD's PI package) that carries the fix.
    pub firmware: Option<String>,
    /// The SEV firmware version the CVE record names.
    pub sev_firmware: Option<String>,
    /// The TCB components the bulletin states; `None` when it gives none.
    pub min: Option<Components>,
}

/// One AMD bulletin of the baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AmdEntry {
    /// AMD's identifier, `AMD-SB-<n>`.
    pub id: String,
    /// The CVEs it covers.
    pub cves: Vec<String>,
    /// Its publication date, `YYYY-MM-DD`, when read.
    pub published: Option<String>,
    /// A one-line summary.
    pub summary: String,
    /// The page the maintainer read; never fetched by the service.
    pub source: String,
    /// Per generation, what it states.
    pub fixed: BTreeMap<String, GenerationFix>,
}

/// A loaded baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Baseline {
    /// [`SCHEMA`].
    pub schema: String,
    /// Increases with every revision.
    pub revision: u32,
    /// The revision's date, `YYYY-MM-DD`.
    pub issued: String,
    /// The AMD bulletins, in the file's order.
    pub amd: Vec<AmdEntry>,
    /// The Intel advisories the operator wants named.
    pub intel_advisories_of_interest: Vec<String>,
    /// The SHA-256 of the file's bytes, lowercase hex.
    pub digest: String,
}

/// Why a baseline file is refused; [`Refusal::code`] is the fixture's word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Not JSON.
    Json,
    /// A carriage return: the digest is over the bytes, LF only.
    CarriageReturn,
    /// A key missing, unknown, or an object or list of the wrong kind.
    Keys,
    /// Another schema.
    Schema,
    /// A revision that is not an integer of 1 to `u32::MAX`.
    Revision,
    /// `issued` not `YYYY-MM-DD`.
    Issued,
    /// An empty entry id.
    EntryId,
    /// Two entries of one id.
    DuplicateId,
    /// A CVE without its `CVE-` prefix.
    Cves,
    /// `published` neither null nor `YYYY-MM-DD`.
    Published,
    /// An empty summary.
    Summary,
    /// A source that is not `https://`.
    Source,
    /// A generation this service does not know.
    Generation,
    /// An empty or non-string firmware name.
    Firmware,
    /// A `min` naming no component.
    MinEmpty,
    /// A component that is not one of `fmc bl tee snp ucode`.
    MinComponent,
    /// A component that is not an integer of 0 to 255.
    MinValue,
    /// `fmc` under a generation that has none.
    FmcNotTurin,
    /// An Intel advisory that is not `INTEL-SA-<...>`.
    AdvisoryId,
    /// An Intel advisory named twice.
    DuplicateAdvisory,
}

impl Refusal {
    /// The rule's word, as the fixture writes it.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::CarriageReturn => "carriage_return",
            Self::Keys => "keys",
            Self::Schema => "schema",
            Self::Revision => "revision",
            Self::Issued => "issued",
            Self::EntryId => "entry_id",
            Self::DuplicateId => "duplicate_id",
            Self::Cves => "cves",
            Self::Published => "published",
            Self::Summary => "summary",
            Self::Source => "source",
            Self::Generation => "generation",
            Self::Firmware => "firmware",
            Self::MinEmpty => "min_empty",
            Self::MinComponent => "min_component",
            Self::MinValue => "min_value",
            Self::FmcNotTurin => "fmc_not_turin",
            Self::AdvisoryId => "advisory_id",
            Self::DuplicateAdvisory => "duplicate_advisory",
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the TCB baseline is refused: {}", self.code())
    }
}

impl std::error::Error for Refusal {}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut acc, b| {
        let _ = write!(acc, "{b:02x}");
        acc
    })
}

fn object<'a>(v: &'a Value, keys: &[&str]) -> Result<&'a serde_json::Map<String, Value>, Refusal> {
    let map = v.as_object().ok_or(Refusal::Keys)?;
    if map.len() != keys.len() || keys.iter().any(|k| !map.contains_key(*k)) {
        return Err(Refusal::Keys);
    }
    Ok(map)
}

fn is_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b.iter().enumerate().all(|(i, c)| if i == 4 || i == 7 { *c == b'-' } else { c.is_ascii_digit() })
}

fn nonempty_str(v: &Value) -> Option<String> {
    v.as_str().filter(|s| !s.is_empty()).map(str::to_owned)
}

fn optional_name(v: &Value) -> Result<Option<String>, Refusal> {
    if v.is_null() {
        return Ok(None);
    }
    nonempty_str(v).map(Some).ok_or(Refusal::Firmware)
}

fn min_of(v: &Value, generation: &str) -> Result<Option<Components>, Refusal> {
    if v.is_null() {
        return Ok(None);
    }
    let map = v.as_object().ok_or(Refusal::MinEmpty)?;
    if map.is_empty() {
        return Err(Refusal::MinEmpty);
    }
    let mut slots = [None; 5];
    for (name, value) in map {
        let i = COMPONENT_NAMES.iter().position(|c| c == name).ok_or(Refusal::MinComponent)?;
        let n = value.as_u64().and_then(|n| u8::try_from(n).ok()).ok_or(Refusal::MinValue)?;
        slots[i] = Some(n);
    }
    if slots[0].is_some() && generation != "Turin" {
        return Err(Refusal::FmcNotTurin);
    }
    Ok(Some(Components::from_slots(slots)))
}

fn entry_of(v: &Value) -> Result<AmdEntry, Refusal> {
    let e = object(v, &["id", "cves", "published", "summary", "source", "fixed"])?;
    let id = nonempty_str(&e["id"]).ok_or(Refusal::EntryId)?;
    let cves = e["cves"]
        .as_array()
        .and_then(|a| {
            a.iter()
                .map(|c| c.as_str().filter(|c| c.starts_with("CVE-")).map(str::to_owned))
                .collect::<Option<Vec<_>>>()
        })
        .ok_or(Refusal::Cves)?;
    let published = match &e["published"] {
        Value::Null => None,
        Value::String(s) if is_date(s) => Some(s.clone()),
        _ => return Err(Refusal::Published),
    };
    let summary = nonempty_str(&e["summary"]).ok_or(Refusal::Summary)?;
    let source = e["source"]
        .as_str()
        .filter(|s| s.starts_with("https://"))
        .map(str::to_owned)
        .ok_or(Refusal::Source)?;
    let mut fixed = BTreeMap::new();
    for (generation, fix) in e["fixed"].as_object().ok_or(Refusal::Keys)? {
        if !GENERATIONS.contains(&generation.as_str()) {
            return Err(Refusal::Generation);
        }
        let f = object(fix, &["firmware", "sev_firmware", "min"])?;
        let firmware = optional_name(&f["firmware"])?;
        let sev_firmware = optional_name(&f["sev_firmware"])?;
        let min = min_of(&f["min"], generation)?;
        fixed.insert(generation.clone(), GenerationFix { firmware, sev_firmware, min });
    }
    Ok(AmdEntry { id, cves, published, summary, source, fixed })
}

/// Load a baseline file's text, every rule checked; see the module.
///
/// # Errors
///
/// The first rule the text breaks.
pub fn load(text: &str) -> Result<Baseline, Refusal> {
    if text.contains('\r') {
        return Err(Refusal::CarriageReturn);
    }
    let doc: Value = serde_json::from_str(text).map_err(|_| Refusal::Json)?;
    let top = object(&doc, &["schema", "revision", "issued", "amd", "intel"])?;
    if top["schema"].as_str() != Some(SCHEMA) {
        return Err(Refusal::Schema);
    }
    let revision = top["revision"]
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .filter(|n| *n >= 1)
        .ok_or(Refusal::Revision)?;
    let issued = top["issued"].as_str().filter(|s| is_date(s)).ok_or(Refusal::Issued)?.to_owned();
    let mut amd = Vec::new();
    for v in top["amd"].as_array().ok_or(Refusal::Keys)? {
        let entry = entry_of(v)?;
        if amd.iter().any(|e: &AmdEntry| e.id == entry.id) {
            return Err(Refusal::DuplicateId);
        }
        amd.push(entry);
    }
    let intel = object(&top["intel"], &["advisories_of_interest"])?;
    let ids = intel["advisories_of_interest"]
        .as_array()
        .and_then(|a| {
            a.iter()
                .map(|i| i.as_str().filter(|i| i.len() > 9 && i.starts_with("INTEL-SA-")).map(str::to_owned))
                .collect::<Option<Vec<_>>>()
        })
        .ok_or(Refusal::AdvisoryId)?;
    for (i, id) in ids.iter().enumerate() {
        if ids[..i].contains(id) {
            return Err(Refusal::DuplicateAdvisory);
        }
    }
    Ok(Baseline {
        schema: SCHEMA.to_owned(),
        revision,
        issued,
        amd,
        intel_advisories_of_interest: ids,
        digest: hex(&crate::crypto::sha256(text.as_bytes())),
    })
}

/// The embedded baseline ([`EMBEDDED`]), loaded once.
///
/// `None` only if the file breaks a rule, which a test refuses: a posture
/// computed then says `unknown` with no baseline, never `current`.
#[must_use]
pub fn embedded() -> Option<&'static Baseline> {
    static LOADED: OnceLock<Option<Baseline>> = OnceLock::new();
    LOADED
        .get_or_init(|| match load(EMBEDDED) {
            Ok(b) => Some(b),
            Err(e) => {
                tracing::error!(error = %e, "the embedded TCB baseline does not load: every posture is unknown");
                None
            }
        })
        .as_ref()
}

/// The reference a posture carries: which baseline it was judged against.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineRef {
    /// The baseline's revision.
    pub revision: u32,
    /// The SHA-256 of its bytes, lowercase hex.
    pub digest: String,
}

/// One row of the "right firmware" view (section 10): what a generation must
/// run to be `current` on every bulletin of the baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RightFirmware {
    /// `Milan`, `Genoa` or `Turin`.
    pub generation: String,
    /// The component-wise maximum of every `min` for it; `null` when none.
    pub min: Option<Components>,
    /// The firmware (PI) names the entries naming it give, in file order,
    /// each once. oCCAM does not order PI versions: the newest is AMD's to
    /// say.
    pub firmware: Vec<String>,
    /// The SEV firmware versions, likewise.
    pub sev_firmware: Vec<String>,
    /// The entries naming the generation.
    pub bulletins: Vec<String>,
    /// Among them, those that give no TCB value for it.
    pub bulletins_without_value: Vec<String>,
}

impl Baseline {
    /// Which baseline a posture was judged against.
    #[must_use]
    pub fn reference(&self) -> BaselineRef {
        BaselineRef { revision: self.revision, digest: self.digest.clone() }
    }

    /// The baseline of a generation: the component-wise maximum of every
    /// entry's `min` for it; `None` when no entry gives one.
    #[must_use]
    pub fn for_generation(&self, generation: &str) -> Option<Components> {
        let mut out = [None::<u8>; 5];
        let mut any = false;
        for min in self.amd.iter().filter_map(|e| e.fixed.get(generation).and_then(|f| f.min)) {
            any = true;
            for (slot, v) in out.iter_mut().zip(min.slots()) {
                if let Some(v) = v {
                    *slot = Some(slot.map_or(v, |s| s.max(v)));
                }
            }
        }
        any.then(|| Components::from_slots(out))
    }

    /// The "right firmware" rows, one per generation of [`GENERATIONS`].
    #[must_use]
    pub fn right_firmware(&self) -> Vec<RightFirmware> {
        GENERATIONS
            .iter()
            .map(|g| {
                let mut row = RightFirmware {
                    generation: (*g).to_owned(),
                    min: self.for_generation(g),
                    firmware: Vec::new(),
                    sev_firmware: Vec::new(),
                    bulletins: Vec::new(),
                    bulletins_without_value: Vec::new(),
                };
                for e in &self.amd {
                    let Some(fix) = e.fixed.get(*g) else { continue };
                    row.bulletins.push(e.id.clone());
                    if fix.min.is_none() {
                        row.bulletins_without_value.push(e.id.clone());
                    }
                    for (list, name) in [(&mut row.firmware, &fix.firmware), (&mut row.sev_firmware, &fix.sev_firmware)] {
                        if let Some(n) = name {
                            if !list.contains(n) {
                                list.push(n.clone());
                            }
                        }
                    }
                }
                row
            })
            .collect()
    }
}

/// A posture's verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostureVerdict {
    /// Every bulletin met.
    Current,
    /// At least one not met.
    Behind,
    /// Not enough to say; never `current` for lack of data.
    Unknown,
}

impl PostureVerdict {
    /// The word on the wire and in the database.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::Behind => "behind",
            Self::Unknown => "unknown",
        }
    }

    /// Read the word back; `None` for anything else.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "current" => Some(Self::Current),
            "behind" => Some(Self::Behind),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// What one bulletin or advisory says of this level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdvisoryStatus {
    /// Its components met.
    Met,
    /// Not met (SEV-SNP), or listed by Intel against the matched level (TDX).
    Behind,
    /// It gives no value for this generation.
    NoValue,
}

#[allow(clippy::trivially_copy_pass_by_ref, reason = "serde's skip_serializing_if passes a reference")]
const fn is_false(b: &bool) -> bool {
    !*b
}

/// One bulletin or advisory in a posture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvisoryPosture {
    /// `AMD-SB-<n>` or `INTEL-SA-<n>`.
    pub id: String,
    /// What it says of this level.
    pub status: AdvisoryStatus,
    /// SEV-SNP, `behind`: each component required and not met, with the
    /// value required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub missing: Option<Components>,
    /// TDX: the baseline lists it among the advisories of interest.
    #[serde(default, skip_serializing_if = "is_false")]
    pub of_interest: bool,
}

/// `cpu_claims.tcb_posture`: the posture of the level judged, against the
/// baseline named. Computed by verifier-svc, copied by api-gw, recomputed by
/// no one else in the service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcbPosture {
    /// The baseline judged against; `null` when none could be loaded.
    pub baseline: Option<BaselineRef>,
    /// SEV-SNP: the generation, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<String>,
    /// Which level was judged ([`LEVEL_COMMITTED_LAUNCH_SIGNING`],
    /// [`LEVEL_COMMITTED_LAUNCH`], [`LEVEL_INTEL`]).
    pub level: String,
    /// The verdict.
    pub verdict: PostureVerdict,
    /// Per bulletin (SEV-SNP, every baseline entry in order) or advisory
    /// (TDX, Intel's list for the matched level).
    pub advisories: Vec<AdvisoryPosture>,
}

/// The level judged on SEV-SNP: the component-wise minimum of `committed`,
/// `launch` and `signing` when the result carries it (the spec's Q1
/// default), FMC only when every one of them carries it; and its label.
#[must_use]
pub fn judged_level(levels: &SnpTcbLevels) -> (SnpTcbVersion, &'static str) {
    let mut set = vec![levels.committed, levels.launch];
    let label = levels.signing.map_or(LEVEL_COMMITTED_LAUNCH, |s| {
        set.push(s);
        LEVEL_COMMITTED_LAUNCH_SIGNING
    });
    let fmc = set.iter().map(|v| v.fmc).collect::<Option<Vec<u8>>>().and_then(|f| f.into_iter().min());
    let low = |f: fn(&SnpTcbVersion) -> u8| set.iter().map(f).min().unwrap_or(0);
    (
        SnpTcbVersion {
            fmc,
            bl: low(|v| v.bl),
            tee: low(|v| v.tee),
            snp: low(|v| v.snp),
            ucode: low(|v| v.ucode),
        },
        label,
    )
}

/// The posture of a SEV-SNP result's levels; see the module for the rules.
#[must_use]
pub fn snp_posture(baseline: Option<&Baseline>, generation: Option<&str>, levels: &SnpTcbLevels) -> TcbPosture {
    let (level, label) = judged_level(levels);
    let have = Components::of_level(level);
    let mut posture = TcbPosture {
        baseline: baseline.map(Baseline::reference),
        generation: generation.map(str::to_owned),
        level: label.to_owned(),
        verdict: PostureVerdict::Unknown,
        advisories: Vec::new(),
    };
    let Some(baseline) = baseline else { return posture };
    for e in &baseline.amd {
        let min = generation.and_then(|g| e.fixed.get(g)).and_then(|f| f.min);
        let Some(min) = min else {
            posture.advisories.push(AdvisoryPosture {
                id: e.id.clone(),
                status: AdvisoryStatus::NoValue,
                missing: None,
                of_interest: false,
            });
            continue;
        };
        let mut missing = [None; 5];
        for ((slot, required), own) in missing.iter_mut().zip(min.slots()).zip(have) {
            if let Some(r) = required {
                if own.is_none_or(|o| o < r) {
                    *slot = Some(r);
                }
            }
        }
        let missing = Components::from_slots(missing);
        let (status, missing) = if missing.is_empty() {
            (AdvisoryStatus::Met, None)
        } else {
            (AdvisoryStatus::Behind, Some(missing))
        };
        posture.advisories.push(AdvisoryPosture { id: e.id.clone(), status, missing, of_interest: false });
    }
    let has = |s| posture.advisories.iter().any(|a| a.status == s);
    posture.verdict = if has(AdvisoryStatus::Behind) {
        PostureVerdict::Behind
    } else if posture.advisories.is_empty() || has(AdvisoryStatus::NoValue) {
        PostureVerdict::Unknown
    } else {
        PostureVerdict::Current
    };
    posture
}

/// The posture of a TDX result.
///
/// Intel's verdict for the matched level
/// (`UpToDate` is `current`, any other status the verifier accepted
/// `behind`), and the level's `advisoryIDs`, each `behind`, flagged when
/// the baseline names it. Intel's levels are not restated here: Intel's own
/// `status` stays the verdict (section 2.5).
#[must_use]
pub fn tdx_posture(baseline: Option<&Baseline>, status: &str, advisory_ids: &[String]) -> TcbPosture {
    let interest: &[String] = baseline.map_or(&[], |b| &b.intel_advisories_of_interest);
    let mut advisories: Vec<AdvisoryPosture> = Vec::new();
    for id in advisory_ids {
        if advisories.iter().any(|a| &a.id == id) {
            continue;
        }
        advisories.push(AdvisoryPosture {
            id: id.clone(),
            status: AdvisoryStatus::Behind,
            missing: None,
            of_interest: interest.contains(id),
        });
    }
    TcbPosture {
        baseline: baseline.map(Baseline::reference),
        generation: None,
        level: LEVEL_INTEL.to_owned(),
        verdict: if status == "UpToDate" { PostureVerdict::Current } else { PostureVerdict::Behind },
        advisories,
    }
}

/// A SEV-SNP platform's id (section 5.1).
///
/// SHA-256 of
/// `"occam/platform/v1\0" || generation || CHIP_ID`, lowercase hex, the
/// CHIP_ID as AMD KDS is asked for it (verifier-svc's `significant_chip_id`
/// drops the field's trailing zeros; this function takes its output).
/// `None` for an empty identifier (a platform that masks it) or a generation
/// not in [`GENERATIONS`]. An operator's identifier, never put in a token:
/// it would let a tenant tell that two of its cVMs share a host.
#[must_use]
pub fn snp_platform_id(generation: &str, chip_id: &[u8]) -> Option<String> {
    if chip_id.is_empty() || chip_id.last() == Some(&0) || !GENERATIONS.contains(&generation) {
        return None;
    }
    let mut input = PLATFORM_DOMAIN.to_vec();
    input.extend_from_slice(generation.as_bytes());
    input.extend_from_slice(chip_id);
    Some(hex(&crate::crypto::sha256(&input)))
}

fn lower_hex(s: &str, len: usize) -> Option<Vec<u8>> {
    if s.len() != len || !s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
        return None;
    }
    (0..len)
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// A TDX platform family's id (section 5.1).
///
/// SHA-256 of
/// `"occam/platform/v1\0" || FMSPC || PCE-ID`, the two read from
/// `cpu_claims.intel_tcb` (12 and 4 lowercase hex characters). A platform
/// family, not a machine: the PPID stays unread.
#[must_use]
pub fn tdx_platform_id(fmspc: &str, pce_id: &str) -> Option<String> {
    let mut input = PLATFORM_DOMAIN.to_vec();
    input.extend(lower_hex(fmspc, 12)?);
    input.extend(lower_hex(pce_id, 4)?);
    Some(hex(&crate::crypto::sha256(&input)))
}

/// Parse an SEV-SNP floor, `bl,tee,snp,ucode[,fmc]`.
///
/// The form `OCCAM_SNP_MIN_TCB` takes: four or five comma-separated integers of 0 to
/// 255, each trimmed. The one parser: verifier-svc's `TcbVersion::parse`
/// delegates here (moved from it, unchanged, by TCB-POSTURE P2, so that the
/// floor api-gw publishes is the one the verifier enforces).
#[must_use]
pub fn parse_floor(spec: &str) -> Option<SnpTcbVersion> {
    let parts: Vec<Option<u8>> = spec.split(',').map(|p| p.trim().parse::<u8>().ok()).collect();
    match parts.as_slice() {
        [bl, tee, snp, ucode] => Some(SnpTcbVersion { fmc: None, bl: (*bl)?, tee: (*tee)?, snp: (*snp)?, ucode: (*ucode)? }),
        // The fifth component, FMC, came on 2026-10-05 and comes last so that
        // every four-component floor configured before keeps its meaning.
        [bl, tee, snp, ucode, fmc] => Some(SnpTcbVersion {
            fmc: Some((*fmc)?),
            bl: (*bl)?,
            tee: (*tee)?,
            snp: (*snp)?,
            ucode: (*ucode)?,
        }),
        // Six components is a typo, not a TCB.
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../tests/fixtures/tcb_posture.json");

    fn fixture() -> Value {
        serde_json::from_str(FIXTURE).expect("the fixture is JSON")
    }

    fn baselines(f: &Value) -> BTreeMap<String, (String, Baseline)> {
        f["baselines"]
            .as_object()
            .expect("baselines")
            .iter()
            .map(|(k, t)| {
                let text = t.as_str().expect("a baseline's text").to_owned();
                let b = load(&text).unwrap_or_else(|e| panic!("baseline {k}: {e}"));
                (k.clone(), (text, b))
            })
            .collect()
    }

    fn version(v: &Value) -> SnpTcbVersion {
        serde_json::from_value(v.clone()).expect("a level")
    }

    fn levels(v: &Value) -> SnpTcbLevels {
        SnpTcbLevels {
            reported: version(&v["committed"]),
            current: version(&v["committed"]),
            committed: version(&v["committed"]),
            launch: version(&v["launch"]),
            signing: v.get("signing").map(version),
        }
    }

    /// TCB-POSTURE: the embedded baseline is the fixture's `real`, byte for
    /// byte, and loads: a revision of the file without new vectors fails here.
    #[test]
    fn the_embedded_baseline_is_the_fixtures_real_one_and_loads() {
        let f = fixture();
        assert_eq!(f["baselines"]["real"].as_str(), Some(EMBEDDED), "run tools/testdata/tcb-posture-vectors.py --write");
        let b = embedded().expect("the embedded baseline loads");
        assert_eq!(b.digest, hex(&crate::crypto::sha256(EMBEDDED.as_bytes())));
        assert!(!EMBEDDED.contains('\r'), "LF only (.gitattributes)");
    }

    /// TCB-POSTURE: every accepted baseline's digest, revision, per-generation
    /// baseline and right-firmware rows are the fixture's.
    #[test]
    fn the_accepted_baselines_are_the_fixtures() {
        let f = fixture();
        let bs = baselines(&f);
        for case in f["accepted"].as_array().expect("accepted") {
            let name = case["baseline"].as_str().expect("name");
            let (_, b) = &bs[name];
            assert_eq!(b.digest, case["digest"].as_str().expect("digest"), "{name}");
            assert_eq!(u64::from(b.revision), case["revision"].as_u64().expect("revision"), "{name}");
            for g in GENERATIONS {
                let want = &case["per_generation"][g];
                assert_eq!(serde_json::to_value(b.for_generation(g)).expect("json"), *want, "{name} {g}");
            }
            assert_eq!(serde_json::to_value(b.right_firmware()).expect("json"), case["right_firmware"], "{name}");
        }
    }

    /// TCB-POSTURE: each refused baseline is refused by the rule the fixture
    /// names.
    #[test]
    fn the_refused_baselines_are_refused_by_their_rule() {
        let f = fixture();
        for case in f["refused"].as_array().expect("refused") {
            let got = load(case["text"].as_str().expect("text")).map(|_| ()).map_err(Refusal::code);
            assert_eq!(got, Err(case["code"].as_str().expect("code")), "{}", case["name"]);
        }
    }

    /// TCB-POSTURE: the SEV-SNP posture of each case is the fixture's, field
    /// for field.
    #[test]
    fn the_snp_postures_are_the_fixtures() {
        let f = fixture();
        let bs = baselines(&f);
        for case in f["snp_posture"].as_array().expect("snp_posture") {
            let b = case["baseline"].as_str().map(|n| &bs[n].1);
            let got = snp_posture(b, case["generation"].as_str(), &levels(&case["levels"]));
            assert_eq!(serde_json::to_value(&got).expect("json"), case["posture"], "{}", case["name"]);
            // And it reads back.
            let back: TcbPosture = serde_json::from_value(case["posture"].clone()).expect("reads back");
            assert_eq!(back, got, "{}", case["name"]);
        }
    }

    /// TCB-POSTURE: the TDX posture of each case is the fixture's.
    #[test]
    fn the_tdx_postures_are_the_fixtures() {
        let f = fixture();
        let bs = baselines(&f);
        for case in f["tdx_posture"].as_array().expect("tdx_posture") {
            let b = case["baseline"].as_str().map(|n| &bs[n].1);
            let ids: Vec<String> = serde_json::from_value(case["advisory_ids"].clone()).expect("ids");
            let got = tdx_posture(b, case["status"].as_str().expect("status"), &ids);
            assert_eq!(serde_json::to_value(&got).expect("json"), case["posture"], "{}", case["name"]);
        }
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
    }

    fn trimmed(chip: &[u8]) -> &[u8] {
        chip.iter().rposition(|&b| b != 0).map_or(&chip[..0], |last| &chip[..=last])
    }

    /// TCB-POSTURE: the platform ids are the fixture's; a CHIP_ID of zeros,
    /// a short or upper-case FMSPC and a long PCE-ID give none.
    #[test]
    fn the_platform_ids_are_the_fixtures() {
        let f = fixture();
        let p = &f["platform_id"];
        for case in p["snp"].as_array().expect("snp") {
            let chip = unhex(case["chip_id_hex"].as_str().expect("chip"));
            let got = snp_platform_id(case["generation"].as_str().expect("gen"), trimmed(&chip));
            assert_eq!(got.as_deref(), case["platform_id"].as_str(), "{}", case["name"]);
        }
        for case in p["snp_refused"].as_array().expect("snp_refused") {
            let chip = unhex(case["chip_id_hex"].as_str().expect("chip"));
            assert_eq!(snp_platform_id(case["generation"].as_str().expect("gen"), trimmed(&chip)), None);
        }
        for case in p["tdx"].as_array().expect("tdx") {
            let got = tdx_platform_id(case["fmspc"].as_str().expect("f"), case["pce_id"].as_str().expect("p"));
            assert_eq!(got.as_deref(), case["platform_id"].as_str(), "{}", case["name"]);
        }
        for case in p["tdx_refused"].as_array().expect("tdx_refused") {
            assert_eq!(tdx_platform_id(case["fmspc"].as_str().expect("f"), case["pce_id"].as_str().expect("p")), None, "{}", case["name"]);
        }
        // A padded CHIP_ID is not the identifier: the caller trims.
        assert_eq!(snp_platform_id("Turin", &[1, 2, 0]), None);
        assert_eq!(snp_platform_id("Rome", &[1, 2]), None);
    }

    /// TCB-POSTURE: the floors the fixture accepts parse to its components,
    /// and the ones it refuses do not parse.
    #[test]
    fn the_floors_are_the_fixtures() {
        let f = fixture();
        for case in f["floor"]["accepted"].as_array().expect("accepted") {
            let got = parse_floor(case["text"].as_str().expect("text")).expect("parses");
            assert_eq!(serde_json::to_value(got).expect("json"), case["components"], "{}", case["text"]);
        }
        for case in f["floor"]["refused"].as_array().expect("refused") {
            assert_eq!(parse_floor(case.as_str().expect("text")), None, "{case}");
        }
    }

    /// TCB-POSTURE: the verdict words read back, and nothing else does.
    #[test]
    fn the_verdict_words_read_back() {
        for v in [PostureVerdict::Current, PostureVerdict::Behind, PostureVerdict::Unknown] {
            assert_eq!(PostureVerdict::parse(v.as_str()), Some(v));
            assert_eq!(serde_json::to_value(v).expect("json"), Value::String(v.as_str().to_owned()));
        }
        assert_eq!(PostureVerdict::parse("Current"), None);
    }
}
