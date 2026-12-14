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
//! with the TCB components it states per generation, and since revision 3
//! (TDX-POSTURE, the user's decision of 2026-12-01: "same approach as SEV-SNP
//! for TDX") a curated list of Intel advisories, each with the TCB level that
//! fixes it per covered FMSPC (`intel.tdx_platforms`, `intel.tdx`), read from
//! Intel's TCB info and its evaluation number cited; and the Intel advisories
//! the operator wants named without a floor (`advisories_of_interest`).
//! Embedded rather than read from a path so that the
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
//! generation and the judged level meets each, or names the generation
//! `not_affected`. `behind`: at least one is not met. `unknown`: no
//! bulletin, an unknown generation, a bulletin that gives no value for this
//! generation (absent from both `fixed` and `not_affected`, or `null`), or
//! no baseline loaded.
//!
//! An entry's `not_affected` (since 2026-12-08, the user's decision after
//! revision 4 left every Milan and Genoa platform `unknown`): the
//! generations AMD's table leaves out, its note reading "Products believed
//! to not be affected by the listed CVEs are not included". Such a
//! generation's status is `met`, so a claim's vocabulary does not move and
//! every reader of a claim reads it as it did; a baseline holding the key is
//! refused by a reader older than it (`keys`), which fails closed.
//! Never `current` for lack of data. It states compliance with oCCAM's
//! baseline, never AMD's word: AMD publishes no TCB status.
//!
//! TDX is judged the same way ([`tdx_posture`]): the PCK certificate's SGX
//! components and PCESVN and the TD report's `TEE_TCB_SVN`, as
//! `cpu_claims.intel_tcb` carries them, against each Intel entry's level for
//! the platform's FMSPC; an FMSPC the baseline does not cover is `unknown`.
//! Intel's own `tcbStatus`, from the standard TCB info the verifier reads,
//! stays what a policy's `standard` and `strict` decide on and is not this
//! verdict: Intel publishes a newer evaluation early (`update=early`) before
//! the standard feed moves, and the baseline is read from it.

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
/// The level judged on TDX since TDX-POSTURE (2026-12-01): the PCK
/// certificate's SGX components and PCESVN and the TD report's
/// `TEE_TCB_SVN` (the TCB the TD was launched under).
pub const LEVEL_TDX: &str = "pck_and_tee_tcb_svn";
/// The level a TDX posture named before TDX-POSTURE, Intel's matched level
/// and Intel's verdict: still read in a stored record, never written.
pub const LEVEL_INTEL: &str = "intel_tcb_level";

/// Number of SGX (and of TDX) TCB components in an Intel level.
pub const TDX_COMPONENTS: usize = 16;

/// The domain of a platform id.
const PLATFORM_DOMAIN: &[u8] = b"occam/platform/v1\0";

/// The components a bulletin may state, in the order they are written.
const COMPONENT_NAMES: [&str; 5] = ["fmc", "bl", "tee", "snp", "ucode"];

/// Some of a TCB level's components.
///
/// What a bulletin requires (`min`), what a level lacks (`missing`), a
/// generation's baseline. A component absent is not compared. No other key
/// reads: a TDX `missing` is [`TdxComponents`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    /// The generations the bulletin does not affect, in [`GENERATIONS`]'
    /// order: AMD's table leaves out the products it believes not affected,
    /// and an entry says so here rather than by leaving a generation out of
    /// `fixed`, which reads as no value. Never one of `fixed`'s. Absent from
    /// the file when empty, so every revision before the key loads as it was.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_affected: Vec<String>,
}

/// Some parts of an Intel TDX TCB level, as Intel's TCB info writes them.
///
/// What an advisory requires (`min`), what a level lacks (`missing`), a
/// platform's baseline. A part absent is not compared. `sgx` and `tdx` are
/// sixteen SVNs each (`sgxtcbcomponents`, `tdxtcbcomponents`), `pcesvn` the
/// PCE's SVN, `tdx_module` the minimum `isvsvn` per TDX module identity
/// (`TDX_01`, `TDX_03`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TdxComponents {
    /// The sixteen SGX TCB component SVNs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sgx: Option<Vec<u8>>,
    /// The PCE SVN.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pcesvn: Option<u16>,
    /// The sixteen TDX TCB component SVNs; with a TDX module major version
    /// (`TEE_TCB_SVN[1]` not zero), bytes 0 and 1 are the module's and are
    /// not compared here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tdx: Option<Vec<u8>>,
    /// Per TDX module identity, the minimum module SVN (`TEE_TCB_SVN[0]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tdx_module: Option<BTreeMap<String, u8>>,
}

impl TdxComponents {
    const fn is_empty(&self) -> bool {
        self.sgx.is_none() && self.pcesvn.is_none() && self.tdx.is_none() && self.tdx_module.is_none()
    }
}

/// What one Intel advisory says of one covered FMSPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TdxFix {
    /// The `tcbDate` of the level that fixes it, `YYYY-MM-DD`.
    pub tcb_date: Option<String>,
    /// The TCB evaluation data number of the TCB info it was read from.
    pub tcb_evaluation: Option<u32>,
    /// The level that fixes it; `None` when the baseline gives none.
    pub min: Option<TdxComponents>,
}

/// One Intel TDX advisory of the baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IntelEntry {
    /// Intel's identifier, `INTEL-SA-<n>`.
    pub id: String,
    /// The CVEs it covers.
    pub cves: Vec<String>,
    /// Its publication date, `YYYY-MM-DD`, when read.
    pub published: Option<String>,
    /// A one-line summary.
    pub summary: String,
    /// Intel's advisory page; never fetched by the service.
    pub source: String,
    /// Per covered FMSPC that Intel lists it against, what fixes it. A
    /// covered FMSPC absent here is one Intel lists it on no level of.
    pub fixed: BTreeMap<String, TdxFix>,
}

/// A platform family (FMSPC) the Intel entries were read for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TdxPlatform {
    /// The TCB evaluation data number of the TCB info read.
    pub tcb_evaluation: u32,
    /// The TDX module identities that TCB info lists (`TDX_01`, `TDX_03`).
    pub tdx_modules: Vec<String>,
    /// The TCB info read; never fetched by the service.
    pub source: String,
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
    /// The Intel advisories the operator wants named, floor or none.
    pub intel_advisories_of_interest: Vec<String>,
    /// The FMSPCs the Intel entries cover (`intel.tdx_platforms`).
    pub tdx_platforms: BTreeMap<String, TdxPlatform>,
    /// The Intel TDX advisories, in the file's order (`intel.tdx`).
    pub intel_tdx: Vec<IntelEntry>,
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
    /// An FMSPC that is not 12 lowercase hex characters.
    Fmspc,
    /// An Intel fix under an FMSPC `tdx_platforms` does not cover.
    FmspcNotCovered,
    /// A TCB evaluation number that is not an integer of 1 to `u32::MAX`.
    TcbEvaluation,
    /// A `tcb_date` neither null nor `YYYY-MM-DD`.
    TcbDate,
    /// A TDX module id off `TDX_<two upper-case hex digits>`, listed twice,
    /// or not among its platform's.
    TdxModule,
    /// `not_affected` not a non-empty list of generations, one named twice,
    /// or one the bulletin also gives a fix for.
    NotAffected,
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
            Self::Fmspc => "fmspc",
            Self::FmspcNotCovered => "fmspc_not_covered",
            Self::TcbEvaluation => "tcb_evaluation",
            Self::TcbDate => "tcb_date",
            Self::TdxModule => "tdx_module",
            Self::NotAffected => "not_affected",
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

/// The keys an AMD entry holds; `not_affected` may be absent.
const AMD_KEYS: [&str; 7] = ["id", "cves", "published", "summary", "source", "fixed", "not_affected"];

fn not_affected_of(v: Option<&Value>, fixed: &BTreeMap<String, GenerationFix>) -> Result<Vec<String>, Refusal> {
    let Some(v) = v else { return Ok(Vec::new()) };
    let list = v.as_array().filter(|a| !a.is_empty()).ok_or(Refusal::NotAffected)?;
    let mut out: Vec<String> = Vec::new();
    for g in list {
        let g = g.as_str().ok_or(Refusal::NotAffected)?;
        if !GENERATIONS.contains(&g) {
            return Err(Refusal::Generation);
        }
        if out.iter().any(|o| o.as_str() == g) || fixed.contains_key(g) {
            return Err(Refusal::NotAffected);
        }
        out.push(g.to_owned());
    }
    Ok(out)
}

fn entry_of(v: &Value) -> Result<AmdEntry, Refusal> {
    let map = v.as_object().ok_or(Refusal::Keys)?;
    if map.keys().any(|k| !AMD_KEYS.contains(&k.as_str())) {
        return Err(Refusal::Keys);
    }
    let e = if map.contains_key("not_affected") { object(v, &AMD_KEYS)? } else { object(v, &AMD_KEYS[..6])? };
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
    let not_affected = not_affected_of(e.get("not_affected"), &fixed)?;
    Ok(AmdEntry { id, cves, published, summary, source, fixed, not_affected })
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
    let intel = top["intel"].as_object().ok_or(Refusal::Keys)?;
    if !intel.contains_key("advisories_of_interest") || intel.keys().any(|k| !INTEL_KEYS.contains(&k.as_str())) {
        return Err(Refusal::Keys);
    }
    let ids = intel["advisories_of_interest"]
        .as_array()
        .and_then(|a| {
            a.iter().map(|i| i.as_str().filter(|i| is_intel_id(i)).map(str::to_owned)).collect::<Option<Vec<_>>>()
        })
        .ok_or(Refusal::AdvisoryId)?;
    for (i, id) in ids.iter().enumerate() {
        if ids[..i].contains(id) {
            return Err(Refusal::DuplicateAdvisory);
        }
    }
    let tdx_platforms = match intel.get("tdx_platforms") {
        None => BTreeMap::new(),
        Some(v) => platforms_of(v)?,
    };
    let mut intel_tdx: Vec<IntelEntry> = Vec::new();
    if let Some(v) = intel.get("tdx") {
        for e in v.as_array().ok_or(Refusal::Keys)? {
            let entry = intel_entry_of(e, &tdx_platforms)?;
            if intel_tdx.iter().any(|x| x.id == entry.id) {
                return Err(Refusal::DuplicateId);
            }
            intel_tdx.push(entry);
        }
    }
    Ok(Baseline {
        schema: SCHEMA.to_owned(),
        revision,
        issued,
        amd,
        intel_advisories_of_interest: ids,
        tdx_platforms,
        intel_tdx,
        digest: hex(&crate::crypto::sha256(text.as_bytes())),
    })
}

/// The keys `intel` may hold: `advisories_of_interest` always, the two
/// others since revision 3 (absent reads as empty, so an older file loads).
const INTEL_KEYS: [&str; 3] = ["advisories_of_interest", "tdx_platforms", "tdx"];

fn is_intel_id(s: &str) -> bool {
    s.len() > 9 && s.starts_with("INTEL-SA-")
}

/// 12 lowercase hex characters, as `cpu_claims.intel_tcb.fmspc` carries it.
fn is_fmspc(s: &str) -> bool {
    s.len() == 12 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// `TDX_` and two upper-case hex digits, as Intel names a module identity.
fn is_module_id(s: &str) -> bool {
    s.len() == 6
        && s.starts_with("TDX_")
        && s.bytes().skip(4).all(|c| c.is_ascii_digit() || (b'A'..=b'F').contains(&c))
}

fn evaluation_of(v: &Value) -> Option<u32> {
    v.as_u64().and_then(|n| u32::try_from(n).ok()).filter(|n| *n >= 1)
}

fn platforms_of(v: &Value) -> Result<BTreeMap<String, TdxPlatform>, Refusal> {
    let mut out = BTreeMap::new();
    for (fmspc, p) in v.as_object().ok_or(Refusal::Keys)? {
        if !is_fmspc(fmspc) {
            return Err(Refusal::Fmspc);
        }
        let p = object(p, &["tcb_evaluation", "tdx_modules", "source"])?;
        let tcb_evaluation = evaluation_of(&p["tcb_evaluation"]).ok_or(Refusal::TcbEvaluation)?;
        let modules = p["tdx_modules"]
            .as_array()
            .and_then(|a| a.iter().map(|m| m.as_str().filter(|m| is_module_id(m)).map(str::to_owned)).collect::<Option<Vec<_>>>())
            .ok_or(Refusal::TdxModule)?;
        if modules.iter().enumerate().any(|(i, m)| modules[..i].contains(m)) {
            return Err(Refusal::TdxModule);
        }
        let source = p["source"].as_str().filter(|s| s.starts_with("https://")).ok_or(Refusal::Source)?.to_owned();
        out.insert(fmspc.clone(), TdxPlatform { tcb_evaluation, tdx_modules: modules, source });
    }
    Ok(out)
}

fn svns(v: &Value) -> Option<Vec<u8>> {
    let a = v.as_array().filter(|a| a.len() == TDX_COMPONENTS)?;
    a.iter().map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok())).collect()
}

fn tdx_min_of(v: &Value, platform: &TdxPlatform) -> Result<Option<TdxComponents>, Refusal> {
    if v.is_null() {
        return Ok(None);
    }
    let map = v.as_object().ok_or(Refusal::MinEmpty)?;
    if map.is_empty() {
        return Err(Refusal::MinEmpty);
    }
    let mut out = TdxComponents::default();
    for (part, value) in map {
        match part.as_str() {
            "sgx" => out.sgx = Some(svns(value).ok_or(Refusal::MinValue)?),
            "tdx" => out.tdx = Some(svns(value).ok_or(Refusal::MinValue)?),
            "pcesvn" => {
                out.pcesvn = Some(value.as_u64().and_then(|n| u16::try_from(n).ok()).ok_or(Refusal::MinValue)?);
            }
            "tdx_module" => {
                let modules = value.as_object().filter(|m| !m.is_empty()).ok_or(Refusal::MinEmpty)?;
                let mut held = BTreeMap::new();
                for (id, svn) in modules {
                    if !is_module_id(id) || !platform.tdx_modules.contains(id) {
                        return Err(Refusal::TdxModule);
                    }
                    held.insert(id.clone(), svn.as_u64().and_then(|n| u8::try_from(n).ok()).ok_or(Refusal::MinValue)?);
                }
                out.tdx_module = Some(held);
            }
            _ => return Err(Refusal::MinComponent),
        }
    }
    Ok(Some(out))
}

fn intel_entry_of(v: &Value, platforms: &BTreeMap<String, TdxPlatform>) -> Result<IntelEntry, Refusal> {
    let e = object(v, &["id", "cves", "published", "summary", "source", "fixed"])?;
    let id = e["id"].as_str().filter(|i| is_intel_id(i)).ok_or(Refusal::AdvisoryId)?.to_owned();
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
    for (fmspc, fix) in e["fixed"].as_object().ok_or(Refusal::Keys)? {
        if !is_fmspc(fmspc) {
            return Err(Refusal::Fmspc);
        }
        let platform = platforms.get(fmspc).ok_or(Refusal::FmspcNotCovered)?;
        let f = object(fix, &["tcb_date", "tcb_evaluation", "min"])?;
        let tcb_date = match &f["tcb_date"] {
            Value::Null => None,
            Value::String(s) if is_date(s) => Some(s.clone()),
            _ => return Err(Refusal::TcbDate),
        };
        let tcb_evaluation = if f["tcb_evaluation"].is_null() {
            None
        } else {
            Some(evaluation_of(&f["tcb_evaluation"]).ok_or(Refusal::TcbEvaluation)?)
        };
        let min = tdx_min_of(&f["min"], platform)?;
        fixed.insert(fmspc.clone(), TdxFix { tcb_date, tcb_evaluation, min });
    }
    Ok(IntelEntry { id, cves, published, summary, source, fixed })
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
    /// The entries that do not affect it (`not_affected`), not among
    /// `bulletins`; absent when none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bulletins_not_affected: Vec<String>,
}

/// One row of the Intel "right TCB" view: what a covered FMSPC must run to
/// be `current` on every Intel entry of the baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RightTdx {
    /// The platform family.
    pub fmspc: String,
    /// The TCB evaluation number of the TCB info its entries were read from.
    pub tcb_evaluation: u32,
    /// The TDX module identities that TCB info lists.
    pub tdx_modules: Vec<String>,
    /// Each part the highest every entry naming it requires (`sgx` and `tdx`
    /// component by component, `tdx_module` module by module); `null` when
    /// none gives one.
    pub min: Option<TdxComponents>,
    /// The `tcb_date`s of those levels, in file order, each once: Intel names
    /// a TCB recovery by its date.
    pub tcb_dates: Vec<String>,
    /// The entries naming it.
    pub advisories: Vec<String>,
    /// Among them, those that give no level for it.
    pub advisories_without_value: Vec<String>,
}

fn max_svns(held: &mut Option<Vec<u8>>, add: &[u8]) {
    let out = held.get_or_insert_with(|| vec![0; TDX_COMPONENTS]);
    for (h, a) in out.iter_mut().zip(add) {
        *h = (*h).max(*a);
    }
}

impl Baseline {
    /// The level a TDX platform of this FMSPC needs to meet every Intel entry
    /// giving one for it; `None` when none does.
    #[must_use]
    pub fn for_fmspc(&self, fmspc: &str) -> Option<TdxComponents> {
        let mut out = TdxComponents::default();
        for min in self.intel_tdx.iter().filter_map(|e| e.fixed.get(fmspc).and_then(|f| f.min.as_ref())) {
            if let Some(s) = &min.sgx {
                max_svns(&mut out.sgx, s);
            }
            if let Some(t) = &min.tdx {
                max_svns(&mut out.tdx, t);
            }
            if let Some(p) = min.pcesvn {
                out.pcesvn = Some(out.pcesvn.map_or(p, |h| h.max(p)));
            }
            if let Some(m) = &min.tdx_module {
                let held = out.tdx_module.get_or_insert_with(BTreeMap::new);
                for (id, svn) in m {
                    let h = held.entry(id.clone()).or_insert(*svn);
                    *h = (*h).max(*svn);
                }
            }
        }
        (!out.is_empty()).then_some(out)
    }

    /// The Intel "right TCB" rows, one per covered FMSPC, in order.
    #[must_use]
    pub fn right_tdx(&self) -> Vec<RightTdx> {
        self.tdx_platforms
            .iter()
            .map(|(fmspc, p)| {
                let mut row = RightTdx {
                    fmspc: fmspc.clone(),
                    tcb_evaluation: p.tcb_evaluation,
                    tdx_modules: p.tdx_modules.clone(),
                    min: self.for_fmspc(fmspc),
                    tcb_dates: Vec::new(),
                    advisories: Vec::new(),
                    advisories_without_value: Vec::new(),
                };
                for e in &self.intel_tdx {
                    let Some(fix) = e.fixed.get(fmspc) else { continue };
                    row.advisories.push(e.id.clone());
                    if fix.min.is_none() {
                        row.advisories_without_value.push(e.id.clone());
                    }
                    if let Some(d) = &fix.tcb_date {
                        if !row.tcb_dates.contains(d) {
                            row.tcb_dates.push(d.clone());
                        }
                    }
                }
                row
            })
            .collect()
    }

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
                    bulletins_not_affected: Vec::new(),
                };
                for e in &self.amd {
                    if e.not_affected.iter().any(|n| n.as_str() == *g) {
                        row.bulletins_not_affected.push(e.id.clone());
                        continue;
                    }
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
    /// Its components met (TDX: or a covered FMSPC Intel does not list it
    /// against).
    Met,
    /// Not met. In a TDX posture of before TDX-POSTURE (`intel_tcb_level`,
    /// still read in stored records): listed by Intel against the matched
    /// level.
    Behind,
    /// It gives no value for this generation (TDX: for this FMSPC or module).
    NoValue,
}

/// What a level lacks for one bulletin or advisory: SEV-SNP components or
/// Intel TDX parts, each with the value required.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Missing {
    /// SEV-SNP: `fmc bl tee snp ucode`.
    Snp(Components),
    /// TDX: `sgx pcesvn tdx tdx_module`.
    Tdx(TdxComponents),
}

impl Missing {
    /// The SEV-SNP components, `None` for a TDX one.
    #[must_use]
    pub const fn snp(&self) -> Option<Components> {
        match self {
            Self::Snp(c) => Some(*c),
            Self::Tdx(_) => None,
        }
    }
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
    /// `behind`: each component (SEV-SNP) or part (TDX) required and not
    /// met, with the value required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub missing: Option<Missing>,
    /// A TDX posture of before TDX-POSTURE only: the baseline listed it
    /// among the advisories of interest. Never written since.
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
    /// The processor platform, as the verifier read it (2026-12-14), absent
    /// when not known: on SEV-SNP the floor generation of the report's CPUID
    /// (`Milan`, `Genoa`, `Siena`, `Turin`; Siena where `generation` says
    /// Genoa), on TDX the Xeon family the PCK certificate's FMSPC names
    /// ([`intel_platform`]). Set by verifier-svc after the posture is judged:
    /// it decides nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    /// Which level was judged ([`LEVEL_COMMITTED_LAUNCH_SIGNING`],
    /// [`LEVEL_COMMITTED_LAUNCH`], [`LEVEL_TDX`]; [`LEVEL_INTEL`] in a stored
    /// TDX record of before TDX-POSTURE).
    pub level: String,
    /// The verdict.
    pub verdict: PostureVerdict,
    /// Per bulletin (SEV-SNP, every AMD entry in order) or advisory (TDX,
    /// every Intel entry in order).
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
        platform: None,
        level: label.to_owned(),
        verdict: PostureVerdict::Unknown,
        advisories: Vec::new(),
    };
    let Some(baseline) = baseline else { return posture };
    for e in &baseline.amd {
        // A generation the bulletin does not affect meets it, as a covered
        // FMSPC Intel lists on no level does; an unknown generation never.
        if generation.is_some_and(|g| e.not_affected.iter().any(|n| n.as_str() == g)) {
            posture.advisories.push(AdvisoryPosture {
                id: e.id.clone(),
                status: AdvisoryStatus::Met,
                missing: None,
                of_interest: false,
            });
            continue;
        }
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
            (AdvisoryStatus::Behind, Some(Missing::Snp(missing)))
        };
        posture.advisories.push(AdvisoryPosture { id: e.id.clone(), status, missing, of_interest: false });
    }
    posture.verdict = verdict_of(&posture.advisories);
    posture
}

/// The level a TDX posture judges, as `cpu_claims.intel_tcb` carries it.
///
/// The FMSPC, the PCK certificate's PCESVN and sixteen SGX components, and
/// the TD report's `TEE_TCB_SVN` (32 lowercase hex characters, `[0]` the TDX
/// module's SVN, `[1]` its major version). Other keys of the claim are
/// ignored, so the claim itself deserialises into it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TdxLevel {
    /// The platform family.
    pub fmspc: String,
    /// The PCE SVN.
    pub pce_svn: u16,
    /// The sixteen SGX TCB components.
    pub sgx_tcb_components: Vec<u8>,
    /// `TEE_TCB_SVN`, lowercase hex.
    #[serde(default)]
    pub tee_tcb_svn: Option<String>,
}

impl From<&crate::types::IntelTcbClaims> for TdxLevel {
    fn from(c: &crate::types::IntelTcbClaims) -> Self {
        Self {
            fmspc: c.fmspc.clone(),
            pce_svn: c.pce_svn,
            sgx_tcb_components: c.sgx_tcb_components.clone(),
            tee_tcb_svn: c.tee_tcb_svn.clone(),
        }
    }
}

fn below(have: &[u8], required: &[u8], from: usize) -> bool {
    have.iter().zip(required).skip(from).any(|(h, r)| h < r)
}

/// What one Intel entry says of a TDX level: its status and, `behind`, the
/// parts missing. `module` is `TEE_TCB_SVN[1]`, `module_svn` `[0]`.
fn tdx_advisory(
    min: &TdxComponents,
    platform: &TdxPlatform,
    level: &TdxLevel,
    tee: &[u8],
) -> (AdvisoryStatus, Option<TdxComponents>) {
    let (module_svn, module) = (tee[0], tee[1]);
    let mut missing = TdxComponents::default();
    let mut no_value = false;
    if let Some(s) = &min.sgx {
        if below(&level.sgx_tcb_components, s, 0) {
            missing.sgx = Some(s.clone());
        }
    }
    if let Some(p) = min.pcesvn {
        if level.pce_svn < p {
            missing.pcesvn = Some(p);
        }
    }
    if let Some(t) = &min.tdx {
        // With a module major version, bytes 0 and 1 are the module's SVN
        // and version, judged by the module identity: Intel's rule, as
        // verifier-svc's `select_level` applies it.
        if below(tee, t, if module > 0 { 2 } else { 0 }) {
            missing.tdx = Some(t.clone());
        }
    }
    if let Some(modules) = &min.tdx_module {
        let id = format!("TDX_{module:02X}");
        if module == 0 {
            no_value = true;
        } else if let Some(required) = modules.get(&id) {
            if module_svn < *required {
                missing.tdx_module = Some(BTreeMap::from([(id, *required)]));
            }
        } else if !platform.tdx_modules.contains(&id) {
            no_value = true;
        }
    }
    if !missing.is_empty() {
        (AdvisoryStatus::Behind, Some(missing))
    } else if no_value {
        (AdvisoryStatus::NoValue, None)
    } else {
        (AdvisoryStatus::Met, None)
    }
}

/// The posture of a TDX result, judged like SEV-SNP's (TDX-POSTURE, the
/// user's decision of 2026-12-01): every Intel entry of the baseline, in
/// order, against the level of `level` (label [`LEVEL_TDX`]).
///
/// Per entry: `no_value` when the FMSPC is not one `tdx_platforms` covers,
/// the level is unreadable (no `TEE_TCB_SVN`, or not sixteen SGX
/// components), or the entry's `min` for it is null; `met` when the FMSPC is
/// covered and the entry does not name it (Intel lists the advisory on no
/// level of that FMSPC); else each part compared, `behind` with what is
/// missing, `no_value` when a module part cannot be judged (module version
/// 0, or a module the platform's TCB info does not list), else `met`. The
/// verdict follows SEV-SNP's rule. Intel's own `tcbStatus` is not read: it
/// stays the policy's (`standard`, `strict`) and comes from Intel's
/// standard feed, while the baseline may be read from a newer evaluation.
#[must_use]
pub fn tdx_posture(baseline: Option<&Baseline>, level: &TdxLevel) -> TcbPosture {
    let mut posture = TcbPosture {
        baseline: baseline.map(Baseline::reference),
        generation: None,
        platform: None,
        level: LEVEL_TDX.to_owned(),
        verdict: PostureVerdict::Unknown,
        advisories: Vec::new(),
    };
    let Some(baseline) = baseline else { return posture };
    let platform = baseline.tdx_platforms.get(&level.fmspc);
    let tee = level.tee_tcb_svn.as_deref().and_then(|t| lower_hex(t, 2 * TDX_COMPONENTS));
    let readable = level.sgx_tcb_components.len() == TDX_COMPONENTS;
    for e in &baseline.intel_tdx {
        let judged = match (platform, &tee) {
            (Some(platform), Some(tee)) if readable => match e.fixed.get(&level.fmspc) {
                None => (AdvisoryStatus::Met, None),
                Some(TdxFix { min: None, .. }) => (AdvisoryStatus::NoValue, None),
                Some(TdxFix { min: Some(min), .. }) => tdx_advisory(min, platform, level, tee),
            },
            _ => (AdvisoryStatus::NoValue, None),
        };
        posture.advisories.push(AdvisoryPosture {
            id: e.id.clone(),
            status: judged.0,
            missing: judged.1.map(Missing::Tdx),
            of_interest: false,
        });
    }
    posture.verdict = verdict_of(&posture.advisories);
    posture
}

/// The verdict of a list, the one rule for both: `behind` when one is
/// behind, else `unknown` when there is none or one gives no value, else
/// `current`.
fn verdict_of(advisories: &[AdvisoryPosture]) -> PostureVerdict {
    let has = |s| advisories.iter().any(|a| a.status == s);
    if has(AdvisoryStatus::Behind) {
        PostureVerdict::Behind
    } else if advisories.is_empty() || has(AdvisoryStatus::NoValue) {
        PostureVerdict::Unknown
    } else {
        PostureVerdict::Current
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

/// The Xeon family an FMSPC names (2026-12-14), for the platform a TDX
/// result is shown with; `None` for a model not listed here.
///
/// An FMSPC's bytes 1 and 2 carry the processor's CPUID signature: the
/// extended model in byte 1's high nibble, the family in byte 2's high
/// nibble and the model in its low one (`00906ea10000`, Coffee Lake, model
/// 9Eh, is Intel's example). The models are Intel's (Linux's
/// `intel-family.h`): 8Fh Sapphire Rapids, CFh Emerald Rapids, ADh Granite
/// Rapids, AEh Granite Rapids-D, AFh Sierra Forest, DDh Clearwater Forest.
/// The lab's Xeon Gold 6542Y (FMSPC `90c06f000000`) reads Emerald Rapids.
#[must_use]
pub fn intel_platform(fmspc: &str) -> Option<&'static str> {
    let bytes = lower_hex(fmspc, 12)?;
    let (b1, b2) = (bytes[1], bytes[2]);
    if b2 >> 4 != 6 || b1 & 0x0F != 0 {
        return None;
    }
    match (b1 & 0xF0) | (b2 & 0x0F) {
        0x8F => Some("Sapphire Rapids"),
        0xCF => Some("Emerald Rapids"),
        0xAD => Some("Granite Rapids"),
        0xAE => Some("Granite Rapids-D"),
        0xAF => Some("Sierra Forest"),
        0xDD => Some("Clearwater Forest"),
        _ => None,
    }
}

/// An SEV-SNP floor as `OCCAM_SNP_MIN_TCB` writes it (2026-12-14).
///
/// AMD numbers each generation's security patch levels on a scale of its
/// own: a Turin microcode at 71 and a Genoa one at 28 say nothing of each
/// other. Until this day the floor was one level for every generation, so a
/// floor written for Turin (`0,0,1,71`) refused every Genoa-family platform
/// on its microcode, whatever its firmware (an EPYC 8224P, Siena, refused
/// that way on 2026-12-14). A floor per generation holds each platform to
/// the level of its own generation, and refuses one whose generation it does
/// not name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnpFloor {
    /// `bl,tee,snp,ucode[,fmc]`: one level for every generation, the form
    /// before 2026-12-14, kept so that a floor configured before keeps its
    /// meaning.
    Every(SnpTcbVersion),
    /// `Turin=0,0,1,71;Genoa=0,0,30,0;Siena=0,0,30,0;Milan=0,0,31,0`: a level
    /// per generation (one of [`FLOOR_GENERATIONS`]), in the order written.
    ByGeneration(Vec<(&'static str, SnpTcbVersion)>),
}

impl SnpFloor {
    /// The level a platform of `generation` is held to (`None` for a report
    /// that names no generation): the one level of [`SnpFloor::Every`], or
    /// the generation's entry. `None` means the floor does not admit the
    /// generation: a refusal, never "no floor".
    #[must_use]
    pub fn for_generation(&self, generation: Option<&str>) -> Option<SnpTcbVersion> {
        match self {
            Self::Every(level) => Some(*level),
            Self::ByGeneration(entries) => {
                let g = generation?;
                entries.iter().find(|(name, _)| *name == g).map(|(_, level)| *level)
            }
        }
    }

    /// The generations a floor per generation names, in its order; empty
    /// for [`SnpFloor::Every`], which names none and holds all.
    #[must_use]
    pub fn generations(&self) -> Vec<&'static str> {
        match self {
            Self::Every(_) => Vec::new(),
            Self::ByGeneration(entries) => entries.iter().map(|(name, _)| *name).collect(),
        }
    }
}

/// The generations a floor names (2026-12-14).
///
/// As verifier-svc's `amd_floor_generation` reads them from a report's CPUID: Milan (family
/// 19h, models 00h-0Fh), Genoa (19h, 10h-1Fh), Siena (19h, A0h-AFh, a model
/// AMD also ships as Bergamo), Turin (1Ah, 00h-1Fh). Siena is its own entry
/// although AMD KDS issues its VCEKs under Genoa ([`GENERATIONS`], the
/// bulletins' names): the operator may hold it to a level of its own. A
/// generation is added here with its CPUID models, its KDS product and its
/// pinned ARK, never before (Venice, announced, has none of them here).
pub const FLOOR_GENERATIONS: [&str; 4] = ["Milan", "Genoa", "Siena", "Turin"];

/// Parse `OCCAM_SNP_MIN_TCB`, one level or a level per generation.
///
/// [`parse_floor`]'s single level, or a level per
/// generation when the text holds `=`: entries separated by `;`, each
/// `name=level`, the name trimmed and one of [`FLOOR_GENERATIONS`] exactly,
/// the level [`parse_floor`]'s, a fifth (FMC)
/// component only for Turin. A name twice, an empty entry (a trailing `;`)
/// or an entry without `=` refuses the whole text. The rules of
/// `tools/testdata/tcb-posture-vectors.py`, section `floor_by_generation`.
#[must_use]
pub fn parse_snp_floor(spec: &str) -> Option<SnpFloor> {
    if !spec.contains('=') {
        return parse_floor(spec).map(SnpFloor::Every);
    }
    let mut entries: Vec<(&'static str, SnpTcbVersion)> = Vec::new();
    for entry in spec.split(';') {
        let (name, level) = entry.split_once('=')?;
        if level.contains('=') {
            return None;
        }
        let name = *FLOOR_GENERATIONS.iter().find(|g| **g == name.trim())?;
        if entries.iter().any(|(n, _)| *n == name) {
            return None;
        }
        let level = parse_floor(level)?;
        if level.fmc.is_some() && name != "Turin" {
            return None;
        }
        entries.push((name, level));
    }
    (!entries.is_empty()).then_some(SnpFloor::ByGeneration(entries))
}

/// The processors a floor generation covers, as a customer reads them.
#[must_use]
pub fn generation_label(generation: &str) -> String {
    match generation {
        "Milan" => "Milan (EPYC 7003)".to_owned(),
        "Genoa" => "Genoa (EPYC 9004)".to_owned(),
        "Siena" => "Siena (EPYC 8004; Bergamo, EPYC 97x4, has the same CPUID model)".to_owned(),
        "Turin" => "Turin (EPYC 9005)".to_owned(),
        other => other.to_owned(),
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
            // TDX-POSTURE: the Intel right-TCB rows, one per covered FMSPC.
            assert_eq!(serde_json::to_value(b.right_tdx()).expect("json"), case["right_tdx"], "{name}");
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

    /// TDX-POSTURE: the TDX posture of each case is the fixture's, field for
    /// field, judged on `cpu_claims.intel_tcb`'s SVNs like SEV-SNP's: the
    /// lab TD (Xeon 6542Y) and the HGX B300 TD behind on the advisories
    /// Intel's evaluation 22 lists against them, the Xeon 6527P current, an
    /// FMSPC the baseline does not cover unknown.
    #[test]
    fn tdx_posture_the_tdx_postures_are_the_fixtures() {
        let f = fixture();
        let bs = baselines(&f);
        for case in f["tdx_posture"].as_array().expect("tdx_posture") {
            let b = case["baseline"].as_str().map(|n| &bs[n].1);
            let level: TdxLevel = serde_json::from_value(case["intel_tcb"].clone()).expect("a TDX level");
            let got = tdx_posture(b, &level);
            assert_eq!(serde_json::to_value(&got).expect("json"), case["posture"], "{}", case["name"]);
            let back: TcbPosture = serde_json::from_value(case["posture"].clone()).expect("reads back");
            assert_eq!(back, got, "{}", case["name"]);
        }
    }

    /// TDX-POSTURE: the real baseline's verdicts on this deployment's own TD
    /// quotes, written out: what the user's check of 2026-12-01 read against
    /// Intel's evaluation 22, not a fixture computed by the same rules.
    #[test]
    fn tdx_posture_the_real_quotes_verdicts_are_the_ones_read_by_hand() {
        let b = embedded().expect("the embedded baseline");
        let lab = TdxLevel {
            fmspc: "b0c06f000000".into(),
            pce_svn: 11,
            sgx_tcb_components: vec![4, 4, 2, 2, 4, 1, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0],
            tee_tcb_svn: Some("0c010400000000000000000000000000".into()),
        };
        let behind = |p: &TcbPosture| -> Vec<String> {
            p.advisories.iter().filter(|a| a.status == AdvisoryStatus::Behind).map(|a| a.id.clone()).collect()
        };
        let p = tdx_posture(Some(b), &lab);
        assert_eq!(p.verdict, PostureVerdict::Behind);
        assert_eq!(p.level, LEVEL_TDX);
        assert_eq!(
            behind(&p),
            ["INTEL-SA-01314", "INTEL-SA-01397", "INTEL-SA-01419", "INTEL-SA-01436", "INTEL-SA-01439", "INTEL-SA-01442"]
        );
        let b300 = TdxLevel {
            fmspc: "00a06d080000".into(),
            pce_svn: 13,
            sgx_tcb_components: vec![4, 4, 2, 2, 4, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0],
            tee_tcb_svn: Some("07030600000000000000000000000000".into()),
        };
        let p = tdx_posture(Some(b), &b300);
        assert_eq!(p.verdict, PostureVerdict::Behind);
        assert_eq!(
            behind(&p),
            [
                "INTEL-SA-01379",
                "INTEL-SA-01404",
                "INTEL-SA-01419",
                "INTEL-SA-01428",
                "INTEL-SA-01436",
                "INTEL-SA-01439",
                "INTEL-SA-01442"
            ]
        );
        let unknown = TdxLevel { fmspc: "90c06f000000".into(), ..b300 };
        assert_eq!(tdx_posture(Some(b), &unknown).verdict, PostureVerdict::Unknown);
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

    /// 2026-12-14: an FMSPC's CPUID model names its Xeon family; the lab's
    /// and the baseline's FMSPCs each name one.
    #[test]
    fn an_fmspc_names_its_xeon_family() {
        assert_eq!(intel_platform("90c06f000000"), Some("Emerald Rapids"), "the lab's Xeon Gold 6542Y");
        assert_eq!(intel_platform("b0c06f000000"), Some("Emerald Rapids"));
        assert_eq!(intel_platform("00806f050000"), Some("Sapphire Rapids"));
        assert_eq!(intel_platform("00a06d080000"), Some("Granite Rapids"));
        assert_eq!(intel_platform("70a06d070000"), Some("Granite Rapids"));
        assert_eq!(intel_platform("00906ea10000"), None, "a client part is not listed");
        assert_eq!(intel_platform("90C06F000000"), None, "upper case is not an FMSPC as claims carry it");
        assert_eq!(intel_platform("90c06f"), None);
        let b = embedded().expect("the embedded baseline");
        for fmspc in b.tdx_platforms.keys() {
            assert!(intel_platform(fmspc).is_some(), "{fmspc}: a platform the baseline covers has a name");
        }
    }

    /// 2026-12-14: the floors per generation the fixture accepts parse to
    /// its levels, the ones it refuses do not parse, and each generation is
    /// held to the level the fixture says (none: not admitted).
    #[test]
    fn the_floors_per_generation_are_the_fixtures() {
        let f = fixture();
        let as_json = |floor: &SnpFloor| match floor {
            SnpFloor::Every(level) => serde_json::json!({ "every": level }),
            SnpFloor::ByGeneration(entries) => {
                let mut by = serde_json::Map::new();
                for (name, level) in entries {
                    by.insert((*name).to_owned(), serde_json::to_value(level).expect("json"));
                }
                serde_json::json!({ "by_generation": by })
            }
        };
        let section = &f["floor_by_generation"];
        for case in section["accepted"].as_array().expect("accepted") {
            let text = case["text"].as_str().expect("text");
            let got = parse_snp_floor(text).expect("parses");
            let mut want = case.clone();
            want.as_object_mut().expect("object").remove("text");
            assert_eq!(as_json(&got), want, "{text}");
        }
        for case in section["refused"].as_array().expect("refused") {
            assert_eq!(parse_snp_floor(case.as_str().expect("text")), None, "{case}");
        }
        for case in section["for"].as_array().expect("for") {
            let floor = parse_snp_floor(case["text"].as_str().expect("text")).expect("parses");
            let got = floor.for_generation(case["generation"].as_str());
            assert_eq!(serde_json::to_value(got).expect("json"), case["level"], "{case}");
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
