//! The signer evidence: whether the key that signs results was born in a
//! measured SEV-SNP guest (K8S-10, 2026-10-17).
//!
//! [`crate::verify`] proves that a result was signed by a key of the JWKS
//! it is given. It does not say who holds that key. Under the service's
//! `result_signer = tee`, the key is born in a decision-plane guest and
//! never leaves it, and `GET {issuer}/.well-known/signer-evidence?kid=<kid>`
//! serves the guest's SEV-SNP report whose `REPORT_DATA` commits to it. This
//! module checks that document with AMD's root and nothing from oCCAM, in
//! this order, each step meaning nothing until the previous one holds:
//!
//! 1. the report's length and version (2 to 5), read before its signature so
//!    that an altered version byte is named for what it is;
//! 2. **the chain**: exactly one self-signed ARK and one ASK, the ARK pinned
//!    by the SHA-256 of its DER `SubjectPublicKeyInfo`
//!    ([`AMD_ARK_SPKI_SHA256`]), then ARK by ARK, ASK by ARK and VCEK by ASK
//!    in RSASSA-PSS with SHA-384, then each inside its validity window at the
//!    caller's `now` (S-RELDPTCB);
//! 3. **the signature** of the report by the VCEK (ECDSA P-384), `r` and `s`
//!    each 48 little-endian bytes in a 72-byte field whose padding must be
//!    zero, over the bytes before the signature;
//! 4. **the policy**: neither `DEBUG` nor `MIGRATE_MA`, each of which lets
//!    the host read the guest's memory, hence the key;
//! 5. **the measurement**, among those the caller pins: there is no default,
//!    then **the TCB floor** when the caller gives one (S-RELDPTCB, below);
//! 6. **the binding**: `REPORT_DATA == SHA-512("occam/result-signer/v1\0" ||
//!    0x04 || X || Y)` ([`binding_for_jwk`]);
//! 7. **the kid**: the RFC 7638 thumbprint of the JWK, equal to the one the
//!    document and the JWK publish, then to the one the caller asked for,
//!    compared last.
//!
//! # Where the facts come from
//!
//! The binding is defined in `occam_shared::result_signer_binding`; this
//! module is its fourth Relying Party half (after api-gw's tests, the
//! Python SDK's `occam.signer_evidence` and the public demo page), written
//! without importing it, and the tests read the same fixture,
//! `control-plane/shared/tests/fixtures/result_signer_binding.json`.
//!
//! The report's layout is a fact about AMD's format, and the offsets are
//! **taken** from `control-plane/verifier-svc/src/snp_verifier.rs`, where each
//! was measured on a real EPYC: `POLICY_OFFSET` 0x08, `REPORT_DATA_OFFSET`
//! 0x50 (lines 84, 98), `MEASUREMENT_OFFSET` 0x90 (line 84),
//! `REPORTED_TCB_OFFSET` 0x180, `CHIP_ID_OFFSET` 0x1A0 (line 102),
//! `SIGNATURE_OFFSET` 0x2A0 (line 119), the signature fields of 72 bytes
//! holding 48 (lines 1278-1366), `DEBUG` bit 19 and `MIGRATE_MA` bit 18
//! (lines 1389-1417); the RSASSA-PSS rule and its SHA-384 parameter check are
//! `chain.rs`'s `verify_signature` (lines 363-408). Re-reading them in AMD's
//! specification would have been a second chance to misread them.
//!
//! # The decision plane's TCB and the certificates' windows (S-RELDPTCB)
//!
//! Since 2026-11-11 (S-RELDPTCB, the final security assessment of
//! 2026-11-10; the Python SDK's `occam.signer_evidence` the day before, this
//! module its port):
//!
//! - **the validity windows** of the ARK, the ASK and the VCEK are checked at
//!   a time the caller gives (`now`): the crate reads no clock;
//! - **an optional TCB floor** ([`TcbFloor`], a level per generation, the
//!   form of the service's `OCCAM_SNP_MIN_TCB`) holds the decision plane's
//!   own report, with the service's rule (`TcbVersion::at_least` of
//!   `verifier-svc/src/snp_verifier.rs`: component by component, FMC only
//!   when both sides name one), on three levels: `COMMITTED_TCB` (0x1E0),
//!   `LAUNCH_TCB` (0x1F0), and the level of the VCEK that signed, read from
//!   its own extensions (`1.3.6.1.4.1.3704.1.3.1`, `.2`, `.3`, `.8`, `.9`, as
//!   `vcek_names` reads them), so that a report signed with an older level's
//!   key cannot pass by claiming a newer committed one. `REPORTED_TCB` is not
//!   held to the floor (it legitimately lags: the Turin vector the tests read
//!   carries microcode 0 with the platform at 71); a report whose
//!   `CURRENT_TCB` (0x38) is below its reported or its committed level is
//!   refused, the service's checks. A `TCB_VERSION` is read in the layout of
//!   the report's generation (`TcbVersion::from_wire`: Turin FMC \[0\], BL
//!   \[1\], TEE \[2\], SNP \[3\], UCODE \[7\]; Milan and Genoa BL \[0\], TEE
//!   \[1\], SNP \[6\], UCODE \[7\]), the generation read from the report's
//!   CPUID (0x188, 0x189, `amd_product_name`) and held to the one whose ARK
//!   ended the chain; a version-2 report, which carries no CPUID, is read for
//!   the ARK's.
//!
//! Without a floor, no TCB level is held (the windows are checked either
//! way). This paragraph cited F-SIGNTCB until 2026-11-11, wrongly: F-SIGNTCB
//! is a result's limit, and this evidence carries its VCEK.
//!
//! # What this module does not check
//!
//! - **The VCEK's revocation**: as the SDK and the demo page, nothing here
//!   reads a CRL. A VCEK of a revoked platform is accepted.
//! - **The network.** The caller fetches the document; the module verifies
//!   bytes.

use base64::Engine as _;
use ring::signature;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use x509_cert::der::asn1::ObjectIdentifier;
use x509_cert::der::{Decode, Encode};
use x509_cert::Certificate;

/// The binding scheme, as the evidence document names it.
pub const BINDING: &str = "occam/result-signer/v1";

/// What is hashed before the key: the scheme's name and a NUL.
const DOMAIN: &[u8] = b"occam/result-signer/v1\0";

/// The SHA-256 of each AMD ARK's DER `SubjectPublicKeyInfo`, per product.
///
/// The values of the Python SDK's `occam.signer_evidence.AMD_ARK_SPKI_SHA256`,
/// computed from `control-plane/verifier-svc/anchors/amd-*-chain.pem`, the
/// files the service's verifier pins; a test recomputes them from those
/// files. Pinned on the key, never on the name: a certificate that merely
/// carries AMD's name is refused.
pub const AMD_ARK_SPKI_SHA256: [(&str, [u8; 32]); 3] = [
    (
        "Milan",
        hex32("9f056bee44377e29308cb5ffa895bdfb62d18881fa6bed8d6f075b0204089cb9"),
    ),
    (
        "Genoa",
        hex32("429a69c9422aa258ee4d8db5fcda9c6470ef15f8cd5a9cebd6cbc7d90b863831"),
    ),
    (
        "Turin",
        hex32("4f125410563a2ab9a50356f9243f6fe0b6f73de98603f53f90339c70e9d7ad08"),
    ),
];

// AMD's format, taken from verifier-svc's snp_verifier.rs (module doc).
const MIN_REPORT_LEN: usize = 1184;
const MIN_REPORT_VERSION: u32 = 2;
const MAX_REPORT_VERSION: u32 = 5;
const POLICY_OFFSET: usize = 0x08;
const CURRENT_TCB_OFFSET: usize = 0x38;
const REPORT_DATA_OFFSET: usize = 0x50;
const MEASUREMENT_OFFSET: usize = 0x90;
const REPORTED_TCB_OFFSET: usize = 0x180;
const CPUID_FAM_OFFSET: usize = 0x188;
const CPUID_MOD_OFFSET: usize = 0x189;
const CHIP_ID_OFFSET: usize = 0x1A0;
const COMMITTED_TCB_OFFSET: usize = 0x1E0;
const LAUNCH_TCB_OFFSET: usize = 0x1F0;
const SIGNATURE_OFFSET: usize = 0x2A0;
const SIG_FIELD_LEN: usize = 72;
const SIG_SCALAR_LEN: usize = 48;
const DEBUG_BIT: u64 = 1 << 19;
const MIGRATE_MA_BIT: u64 = 1 << 18;

// The certificates' algorithms, as chain.rs names them.
const OID_RSA_PSS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
const OID_RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
// The VCEK's TCB extensions, as verifier-svc's `vcek_names` reads them; FMC
// on Turin's VCEKs only.
const OID_VCEK_BL_SPL: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.3.1");
const OID_VCEK_TEE_SPL: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.3.2");
const OID_VCEK_SNP_SPL: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.3.3");
const OID_VCEK_UCODE_SPL: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.3.8");
const OID_VCEK_FMC_SPL: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.3.9");
/// The DER of `id-sha384` as it appears inside RSASSA-PSS parameters.
const DER_OID_SHA384: &[u8] = &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];

/// 64 hexadecimal characters to 32 bytes, at compile time.
const fn hex32(s: &str) -> [u8; 32] {
    const fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("not lowercase hex"),
        }
    }
    let b = s.as_bytes();
    assert!(b.len() == 64, "a pin is 64 hex characters");
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (nibble(b[2 * i]) << 4) | nibble(b[2 * i + 1]);
        i += 1;
    }
    out
}

/// Why the evidence was refused: the step that did not hold.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EvidenceError {
    /// The document, a field of it, or a certificate does not read.
    #[error("unreadable evidence: {0}")]
    Malformed(String),
    /// The report is shorter than a report, or its version is not 2 to 5.
    #[error("report version: {0}")]
    Version(String),
    /// The ARK, ASK, VCEK chain: its shape, its pin, or a signature.
    #[error("certificate chain: {0}")]
    Chain(String),
    /// The report's signature by the VCEK.
    #[error("report signature: {0}")]
    Signature(String),
    /// The report's policy allows the host into the guest.
    #[error("report policy: {0}")]
    Policy(String),
    /// The report's measurement is none of those the caller pins.
    #[error("measurement: {0}")]
    Measurement(String),
    /// The decision plane's SEV-SNP TCB does not meet the caller's floor
    /// (S-RELDPTCB).
    #[error("the decision plane's SEV-SNP TCB does not meet your floor: {0}")]
    Tcb(String),
    /// `REPORT_DATA` does not commit to the key, or the key is not one.
    #[error("binding: {0}")]
    Binding(String),
    /// The published `kid` is not the key's thumbprint, or not the one asked.
    #[error("kid: {0}")]
    Kid(String),
}

type Result<T> = std::result::Result<T, EvidenceError>;

/// The fields of an SEV-SNP report whose AMD signature verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnpReport {
    /// The report's version, 2 to 5.
    pub version: u32,
    /// The guest policy, `DEBUG` and `MIGRATE_MA` among its bits.
    pub policy: u64,
    /// The launch measurement.
    pub measurement: [u8; 48],
    /// What the guest asked the report to carry: the key's binding.
    pub report_data: [u8; 64],
    /// The TCB the report was produced for, raw: never held to a floor (it
    /// legitimately lags), only to `current_tcb` (S-RELDPTCB).
    pub reported_tcb: [u8; 8],
    /// The chip's identifier.
    pub chip_id: [u8; 64],
    /// The product whose pinned ARK ended the chain.
    pub product: &'static str,
    /// `CURRENT_TCB` (0x38), raw (S-RELDPTCB).
    pub current_tcb: [u8; 8],
    /// `COMMITTED_TCB` (0x1E0), raw: held to a floor.
    pub committed_tcb: [u8; 8],
    /// `LAUNCH_TCB` (0x1F0), raw: held to a floor.
    pub launch_tcb: [u8; 8],
    /// The report's CPUID family and model (0x188, 0x189; zero on a
    /// version-2 report).
    pub cpuid: (u8, u8),
    /// The level the signing VCEK was issued for, read from its extensions;
    /// `None` when one of BL, TEE, SNP and UCODE is missing, repeated or
    /// unreadable (or FMC repeated or unreadable), which a floor refuses.
    pub vcek_tcb: Option<TcbLevel>,
}

/// One SEV-SNP TCB level: the security patch levels AMD versions
/// (S-RELDPTCB).
///
/// The rule of verifier-svc's `TcbVersion` (`snp_verifier.rs`), ported with
/// its test vectors: this crate depends on no oCCAM crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcbLevel {
    /// FMC SPL: Turin's fifth component; `None` on Milan and Genoa, and in a
    /// four-component floor.
    pub fmc: Option<u8>,
    /// Bootloader SPL.
    pub bl: u8,
    /// TEE SPL.
    pub tee: u8,
    /// SNP firmware SPL.
    pub snp: u8,
    /// Microcode SPL.
    pub ucode: u8,
}

impl TcbLevel {
    /// The eight bytes of a `TCB_VERSION`, in the layout of its generation
    /// (`TcbVersion::from_wire`): Turin `[fmc, bl, tee, snp, _, _, _, ucode]`,
    /// Milan and Genoa `[bl, tee, _, _, _, _, snp, ucode]`.
    #[must_use]
    pub const fn from_wire(w: [u8; 8], turin: bool) -> Self {
        if turin {
            Self { fmc: Some(w[0]), bl: w[1], tee: w[2], snp: w[3], ucode: w[7] }
        } else {
            Self { fmc: None, bl: w[0], tee: w[1], snp: w[6], ucode: w[7] }
        }
    }

    /// Is every component at least `floor`'s? Component by component, never
    /// lexicographic; FMC only when both name one (`TcbVersion::at_least`).
    #[must_use]
    pub const fn at_least(self, floor: Self) -> bool {
        let fmc_ok = match (self.fmc, floor.fmc) {
            (Some(own), Some(min)) => own >= min,
            _ => true,
        };
        fmc_ok
            && self.bl >= floor.bl
            && self.tee >= floor.tee
            && self.snp >= floor.snp
            && self.ucode >= floor.ucode
    }

    /// Parse `bl,tee,snp,ucode[,fmc]`, the form of the service's
    /// `OCCAM_SNP_MIN_TCB` and of the SDK's `parse_snp_tcb_floor`: four or
    /// five components, each ASCII digits from 0 to 255, spaces around a
    /// component ignored. As the SDK's, and unlike Rust's `u8::from_str`, a
    /// leading `+` is refused.
    #[must_use]
    pub fn parse(spec: &str) -> Option<Self> {
        let parts: Vec<&str> = spec.split(',').map(str::trim).collect();
        if !(4..=5).contains(&parts.len()) {
            return None;
        }
        let mut values = [0u8; 5];
        for (slot, part) in values.iter_mut().zip(&parts) {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            *slot = part.parse().ok()?;
        }
        Some(Self {
            fmc: (parts.len() == 5).then_some(values[4]),
            bl: values[0],
            tee: values[1],
            snp: values[2],
            ucode: values[3],
        })
    }
}

impl std::fmt::Display for TcbLevel {
    /// `bl,tee,snp,ucode[,fmc]`, the spec's order.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{},{},{},{}", self.bl, self.tee, self.snp, self.ucode)?;
        if let Some(fmc) = self.fmc {
            write!(f, ",{fmc}")?;
        }
        Ok(())
    }
}

/// The generations a floor may name, in the SDK's order
/// (`occam.verify.SNP_FLOOR_GENERATIONS`).
const FLOOR_GENERATIONS: [&str; 4] = ["Milan", "Genoa", "Siena", "Turin"];

/// Your floor for the decision plane's SEV-SNP TCB: a level per AMD
/// generation, or one level for any.
///
/// AMD numbers each generation's levels on a scale of its own, so one level
/// says nothing of another generation: `0,0,1,71`, Turin's, is met by a Milan
/// processor far below Milan's own minimum (S-VERIFYTCB, 2026-12-23). Name
/// the generation; one level is still read, for a configuration measured
/// before, and [`names_generations`](Self::names_generations) tells it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcbFloor {
    /// One level, held to whatever the generation.
    Any(TcbLevel),
    /// A level per generation, in the order of the names Milan, Genoa, Siena
    /// and Turin; a report of a generation with none is refused.
    ByGeneration([Option<TcbLevel>; 4]),
}

impl TcbFloor {
    /// Parse `Turin=0,0,1,71;Genoa=0,0,30,0`, the grammar of the service's
    /// `OCCAM_SNP_MIN_TCB` (`parse_snp_floor`), or one bare
    /// `bl,tee,snp,ucode[,fmc]` ([`TcbLevel::parse`]).
    ///
    /// `None` for an unknown or repeated generation, an empty entry, a level
    /// that does not parse, or an FMC for a generation that has none.
    #[must_use]
    pub fn parse(spec: &str) -> Option<Self> {
        if !spec.contains('=') {
            return TcbLevel::parse(spec).map(Self::Any);
        }
        let mut levels = [None; 4];
        for entry in spec.split(';') {
            let (name, level) = entry.split_once('=')?;
            let at = FLOOR_GENERATIONS.iter().position(|g| *g == name.trim())?;
            let level = TcbLevel::parse(level)?;
            if levels[at].is_some() || (level.fmc.is_some() && FLOOR_GENERATIONS[at] != "Turin") {
                return None;
            }
            levels[at] = Some(level);
        }
        Some(Self::ByGeneration(levels))
    }

    /// Whether the floor names generations, or is one level held to any.
    #[must_use]
    pub const fn names_generations(&self) -> bool {
        matches!(self, Self::ByGeneration(_))
    }

    /// The levels `report` is held to, each of them, or why it has none.
    ///
    /// AMD files Siena's keys under Genoa, and only the CPUID tells them
    /// apart: a version-2 report, which carries none, is held to both.
    fn levels_for(&self, report: &SnpReport) -> std::result::Result<Vec<TcbLevel>, String> {
        let levels = match self {
            Self::Any(level) => return Ok(vec![*level]),
            Self::ByGeneration(levels) => levels,
        };
        let generations: &[&str] = match (report.product, report.cpuid) {
            ("Genoa", (0, 0)) => &["Genoa", "Siena"],
            ("Genoa", (0x19, 0xA0..=0xAF)) => &["Siena"],
            ("Genoa", _) => &["Genoa"],
            ("Milan", _) => &["Milan"],
            ("Turin", _) => &["Turin"],
            _ => &[],
        };
        let named: Vec<TcbLevel> = FLOOR_GENERATIONS
            .iter()
            .zip(levels)
            .filter(|(g, _)| generations.contains(*g))
            .filter_map(|(_, level)| *level)
            .collect();
        if named.is_empty() || named.len() != generations.len() {
            return Err(format!(
                "its processor is of generation {}, and your floor does not name a level for it",
                if generations.is_empty() { report.product.to_owned() } else { generations.join(" or ") }
            ));
        }
        Ok(named)
    }
}

/// `amd_product_name` of `verifier-svc/src/snp_verifier.rs`.
const fn amd_product(family: u8, model: u8) -> Option<&'static str> {
    match (family, model) {
        (0x19, 0x00..=0x0F) => Some("Milan"),
        (0x19, 0x10..=0x1F | 0xA0..=0xAF) => Some("Genoa"),
        (0x1A, 0x00..=0x1F) => Some("Turin"),
        _ => None,
    }
}

/// Why a verified report does not meet `floor`, or `None` (S-RELDPTCB): its
/// current level at least its reported and its committed ones, then its
/// committed and launch levels and the signing VCEK's level each at least
/// the floor, in that order (the module's documentation says why these).
#[must_use]
pub fn tcb_problem(report: &SnpReport, floor: TcbFloor) -> Option<String> {
    let (family, model) = report.cpuid;
    let cpu = if report.cpuid == (0, 0) {
        Some(report.product)
    } else {
        amd_product(family, model)
    };
    if cpu != Some(report.product) {
        return Some(format!(
            "the report's CPUID (family {family:#x}, model {model:#x}) names {}, its chain {}: its TCB layout \
             cannot be told",
            cpu.unwrap_or("no known part"),
            report.product
        ));
    }
    let floors = match floor.levels_for(report) {
        Ok(levels) => levels,
        Err(why) => return Some(why),
    };
    let turin = report.product == "Turin";
    let current = TcbLevel::from_wire(report.current_tcb, turin);
    let reported = TcbLevel::from_wire(report.reported_tcb, turin);
    let committed = TcbLevel::from_wire(report.committed_tcb, turin);
    let launch = TcbLevel::from_wire(report.launch_tcb, turin);
    if !current.at_least(reported) {
        return Some(format!("current TCB {current} is below the reported {reported}"));
    }
    if !current.at_least(committed) {
        return Some(format!("current TCB {current} is below the committed {committed}"));
    }
    for (what, level) in [("committed", committed), ("launch", launch)] {
        if let Some(floor) = floors.iter().find(|f| !level.at_least(**f)) {
            return Some(format!("{what} TCB {level} is below your floor {floor}"));
        }
    }
    let Some(signing) = report.vcek_tcb else {
        return Some(
            "the VCEK carries no TCB extensions: the level of the key that signed cannot be held to your floor"
                .to_owned(),
        );
    };
    if let Some(floor) = floors.iter().find(|f| !signing.at_least(**f)) {
        return Some(format!("the VCEK that signed is of TCB {signing}, below your floor {floor}"));
    }
    None
}

/// The level a VCEK was issued for, from its extensions: exactly one of each
/// of BL, TEE, SNP and UCODE, each a DER INTEGER from 0 to 255; FMC when it
/// carries exactly one. `None` otherwise.
fn vcek_tcb(vcek: &Certificate) -> Option<TcbLevel> {
    let exts = vcek.tbs_certificate().extensions()?;
    // Some(Some(v)): one, readable; Some(None): absent; None: repeated or
    // unreadable.
    let spl = |oid: &ObjectIdentifier| {
        let mut found = exts.iter().filter(|e| e.extn_id == *oid);
        match (found.next(), found.next()) {
            (Some(e), None) => u8::from_der(e.extn_value.as_bytes()).ok().map(Some),
            (None, _) => Some(None),
            _ => None,
        }
    };
    Some(TcbLevel {
        fmc: spl(&OID_VCEK_FMC_SPL)?,
        bl: spl(&OID_VCEK_BL_SPL)??,
        tee: spl(&OID_VCEK_TEE_SPL)??,
        snp: spl(&OID_VCEK_SNP_SPL)??,
        ucode: spl(&OID_VCEK_UCODE_SPL)??,
    })
}

/// Each certificate inside its validity window at `now` (S-RELDPTCB), its
/// bounds included, as the SDK's `_check_validity`.
fn check_validity(certs: &[(&str, &Certificate)], now: std::time::SystemTime) -> Result<()> {
    let now_secs = now
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| EvidenceError::Chain("the time given is before 1970".to_owned()))?
        .as_secs();
    for (what, cert) in certs {
        let validity = &cert.tbs_certificate().validity();
        let from = validity.not_before.to_unix_duration().as_secs();
        let to = validity.not_after.to_unix_duration().as_secs();
        if !(from..=to).contains(&now_secs) {
            return Err(EvidenceError::Chain(format!(
                "the {what} is not valid at {now_secs} (Unix seconds; valid from {from} to {to})"
            )));
        }
    }
    Ok(())
}

/// A JWK as the evidence document publishes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jwk {
    /// `EC`.
    #[serde(default)]
    pub kty: String,
    /// `P-256`.
    #[serde(default)]
    pub crv: String,
    /// The X coordinate, base64url.
    #[serde(default)]
    pub x: String,
    /// The Y coordinate, base64url.
    #[serde(default)]
    pub y: String,
    /// The `kid` the document gives the key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}

/// A result-signing key whose evidence held: trust it, and it alone, for the
/// results whose header names its `kid` ([`crate::verify_with_signer_key`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerKey {
    /// The key's RFC 7638 thumbprint.
    pub kid: String,
    /// The key.
    pub jwk: Jwk,
    /// The report that binds it.
    pub report: SnpReport,
}

fn b64url(field: &str, text: &str) -> Result<Vec<u8>> {
    let engine = base64::engine::GeneralPurpose::new(
        &base64::alphabet::URL_SAFE,
        base64::engine::GeneralPurposeConfig::new()
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
    );
    engine
        .decode(text)
        .map_err(|e| EvidenceError::Malformed(format!("{field} is not base64url: {e}")))
}

fn b64url_encode(raw: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
}

fn array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes[..N]);
    out
}

fn le_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(array::<4>(bytes))
}

fn le_u64(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(array::<8>(bytes))
}

/// The 64 bytes `REPORT_DATA` carries for this key:
/// `SHA-512("occam/result-signer/v1\0" || 0x04 || X || Y)`.
///
/// # Errors
///
/// [`EvidenceError::Binding`] when the JWK is not an EC P-256 key with
/// two 32-byte coordinates.
pub fn binding_for_jwk(jwk: &Jwk) -> Result<[u8; 64]> {
    let not_a_key = || EvidenceError::Binding("the JWK is not an EC P-256 key with 32-byte coordinates".to_owned());
    if jwk.kty != "EC" || jwk.crv != "P-256" {
        return Err(not_a_key());
    }
    let x = b64url("x", &jwk.x).map_err(|_| not_a_key())?;
    let y = b64url("y", &jwk.y).map_err(|_| not_a_key())?;
    if x.len() != 32 || y.len() != 32 {
        return Err(not_a_key());
    }
    let digest = Sha512::new()
        .chain_update(DOMAIN)
        .chain_update([0x04])
        .chain_update(&x)
        .chain_update(&y)
        .finalize();
    Ok(array::<64>(&digest))
}

/// The RFC 7638 thumbprint of an EC JWK: SHA-256 of
/// `{"crv":…,"kty":…,"x":…,"y":…}`, members in that order, no whitespace,
/// base64url without padding.
///
/// # Errors
///
/// [`EvidenceError::Malformed`] when a member cannot be written as a
/// JSON string (it always can: the error is for completeness).
pub fn jwk_thumbprint(jwk: &Jwk) -> Result<String> {
    let s = |v: &str| serde_json::to_string(v).map_err(|e| EvidenceError::Malformed(e.to_string()));
    let canonical = format!(
        "{{\"crv\":{},\"kty\":{},\"x\":{},\"y\":{}}}",
        s(&jwk.crv)?,
        s(&jwk.kty)?,
        s(&jwk.x)?,
        s(&jwk.y)?
    );
    Ok(b64url_encode(&Sha256::digest(canonical.as_bytes())))
}

/// `subject` signed by `issuer` in RSASSA-PSS with SHA-384, as AMD signs the
/// ARK, the ASK and the VCEK (chain.rs's `verify_signature`, the PSS arm).
fn verify_pss(subject: &Certificate, issuer: &Certificate, what: &str) -> Result<()> {
    let refuse = |why: &str| EvidenceError::Chain(format!("{what}: {why}"));
    if subject.signature_algorithm().oid != subject.tbs_certificate().signature().oid {
        return Err(refuse("the outer and inner signature algorithms differ"));
    }
    if subject.signature_algorithm().oid != OID_RSA_PSS {
        return Err(refuse("not signed with RSASSA-PSS"));
    }
    let params = subject
        .signature_algorithm()
        .parameters
        .as_ref()
        .and_then(|p| p.to_der().ok())
        .unwrap_or_default();
    if !params.windows(DER_OID_SHA384.len()).any(|w| w == DER_OID_SHA384) {
        return Err(refuse("RSASSA-PSS parameters other than SHA-384"));
    }
    let spki = &issuer.tbs_certificate().subject_public_key_info();
    if spki.algorithm.oid != OID_RSA_ENCRYPTION {
        return Err(refuse("the issuer's key is not an RSA key"));
    }
    let tbs = subject
        .tbs_certificate()
        .to_der()
        .map_err(|_| refuse("the TBSCertificate does not re-encode"))?;
    let sig = subject
        .signature()
        .as_bytes()
        .ok_or_else(|| refuse("the signature is not a whole number of bytes"))?;
    signature::UnparsedPublicKey::new(
        &signature::RSA_PSS_2048_8192_SHA384,
        spki.subject_public_key.raw_bytes(),
    )
    .verify(&tbs, sig)
    .map_err(|_| refuse("the signature does not verify"))
}

/// The VCEK's key is an EC key on P-384, the curve the report is signed on.
fn require_p384(vcek: &Certificate) -> Result<()> {
    let spki = &vcek.tbs_certificate().subject_public_key_info();
    let curve = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.decode_as::<ObjectIdentifier>().ok());
    if spki.algorithm.oid != OID_EC_PUBLIC_KEY || curve != Some(OID_SECP384R1) {
        return Err(EvidenceError::Signature("the VCEK is not a P-384 key".to_owned()));
    }
    Ok(())
}

/// The product whose pinned ARK this is, by the SHA-256 of its DER SPKI.
fn ark_product(ark: &Certificate, pins: &[(&'static str, [u8; 32])]) -> Option<&'static str> {
    let spki = ark.tbs_certificate().subject_public_key_info().to_der().ok()?;
    let digest: [u8; 32] = Sha256::digest(&spki).into();
    pins.iter()
        .find(|(_, pin)| *pin == digest)
        .map(|(product, _)| *product)
}

/// Verify an SEV-SNP report up to a pinned ARK, and nothing else: the
/// three certificates each valid at `now` (S-RELDPTCB), which the caller
/// reads from its own clock.
///
/// # Errors
///
/// The first step that does not hold: [`EvidenceError::Version`] for
/// the length and the version, read before anything else;
/// [`EvidenceError::Malformed`] for certificates that do not read;
/// [`EvidenceError::Chain`] for the chain's shape, its pin, its
/// signatures and its validity windows; [`EvidenceError::Signature`] for the
/// report's.
pub fn verify_snp_report(
    report: &[u8],
    vcek_der: &[u8],
    cert_chain_pem: &[u8],
    now: std::time::SystemTime,
) -> Result<SnpReport> {
    verify_snp_report_pinned(report, vcek_der, cert_chain_pem, now, &AMD_ARK_SPKI_SHA256)
}

/// [`verify_snp_report`] under the ARK pins `pins`: AMD's in production, and
/// in the tests a test PKI's as well, so that the TCB rules run on reports
/// and VCEKs of chosen levels (`control-plane/verifier-svc/tests/fixtures/amd/test-pki/`).
fn verify_snp_report_pinned(
    report: &[u8],
    vcek_der: &[u8],
    cert_chain_pem: &[u8],
    now: std::time::SystemTime,
    pins: &[(&'static str, [u8; 32])],
) -> Result<SnpReport> {
    if report.len() < MIN_REPORT_LEN {
        return Err(EvidenceError::Version(format!(
            "the report is {} bytes; at least {MIN_REPORT_LEN} expected",
            report.len()
        )));
    }
    let version = le_u32(&report[..4]);
    if !(MIN_REPORT_VERSION..=MAX_REPORT_VERSION).contains(&version) {
        return Err(EvidenceError::Version(format!(
            "report version {version} outside {MIN_REPORT_VERSION} to {MAX_REPORT_VERSION}"
        )));
    }

    let chain = Certificate::load_pem_chain(cert_chain_pem)
        .map_err(|e| EvidenceError::Malformed(format!("the chain does not read: {e}")))?;
    let vcek = Certificate::from_der(vcek_der)
        .map_err(|e| EvidenceError::Malformed(format!("the VCEK does not read: {e}")))?;
    let (roots, intermediates): (Vec<&Certificate>, Vec<&Certificate>) = chain
        .iter()
        .partition(|c| c.tbs_certificate().subject() == c.tbs_certificate().issuer());
    let (&[ark], &[ask]) = (roots.as_slice(), intermediates.as_slice()) else {
        return Err(EvidenceError::Chain(
            "the chain must hold exactly one ARK and one ASK".to_owned(),
        ));
    };
    let product = ark_product(ark, pins)
        .ok_or_else(|| EvidenceError::Chain("the chain's ARK is none of the ones we pin".to_owned()))?;
    verify_pss(ark, ark, "ARK by ARK")?;
    verify_pss(ask, ark, "ASK by ARK")?;
    verify_pss(&vcek, ask, "VCEK by ASK")?;
    // Each inside its validity window (S-RELDPTCB): verify_pss checks the
    // signature only.
    check_validity(&[("ARK", ark), ("ASK", ask), ("VCEK", &vcek)], now)?;

    require_p384(&vcek)?;
    let vcek_spki = &vcek.tbs_certificate().subject_public_key_info();

    let sig = &report[SIGNATURE_OFFSET..SIGNATURE_OFFSET + 2 * SIG_FIELD_LEN];
    let padding_is_zero = sig[SIG_SCALAR_LEN..SIG_FIELD_LEN]
        .iter()
        .chain(&sig[SIG_FIELD_LEN + SIG_SCALAR_LEN..])
        .all(|&b| b == 0);
    if !padding_is_zero {
        return Err(EvidenceError::Signature(
            "the signature padding is not zero: unexpected layout".to_owned(),
        ));
    }
    let mut raw = [0u8; 2 * SIG_SCALAR_LEN];
    raw[..SIG_SCALAR_LEN].copy_from_slice(&sig[..SIG_SCALAR_LEN]);
    raw[SIG_SCALAR_LEN..].copy_from_slice(&sig[SIG_FIELD_LEN..SIG_FIELD_LEN + SIG_SCALAR_LEN]);
    raw[..SIG_SCALAR_LEN].reverse();
    raw[SIG_SCALAR_LEN..].reverse();
    signature::UnparsedPublicKey::new(
        &signature::ECDSA_P384_SHA384_FIXED,
        vcek_spki.subject_public_key.raw_bytes(),
    )
    .verify(&report[..SIGNATURE_OFFSET], &raw)
    .map_err(|_| EvidenceError::Signature("the report signature does not verify under the VCEK".to_owned()))?;

    let (current_tcb, committed_tcb, launch_tcb, cpuid) = tcb_fields(report);
    Ok(SnpReport {
        version,
        policy: le_u64(&report[POLICY_OFFSET..]),
        measurement: array::<48>(&report[MEASUREMENT_OFFSET..]),
        report_data: array::<64>(&report[REPORT_DATA_OFFSET..]),
        reported_tcb: array::<8>(&report[REPORTED_TCB_OFFSET..]),
        chip_id: array::<64>(&report[CHIP_ID_OFFSET..]),
        product,
        current_tcb,
        committed_tcb,
        launch_tcb,
        cpuid,
        vcek_tcb: vcek_tcb(&vcek),
    })
}

/// The TCB fields of a report of at least [`MIN_REPORT_LEN`] bytes, at the
/// offsets of verifier-svc's `snp_verifier.rs`: current (0x38), committed
/// (0x1E0), launch (0x1F0), then the CPUID family and model (0x188, 0x189).
fn tcb_fields(report: &[u8]) -> ([u8; 8], [u8; 8], [u8; 8], (u8, u8)) {
    (
        array::<8>(&report[CURRENT_TCB_OFFSET..]),
        array::<8>(&report[COMMITTED_TCB_OFFSET..]),
        array::<8>(&report[LAUNCH_TCB_OFFSET..]),
        (report[CPUID_FAM_OFFSET], report[CPUID_MOD_OFFSET]),
    )
}

/// Hold a verified report to the key it is to vouch for: the policy, the
/// measurement among `trusted`, the TCB `floor` when one is given
/// ([`tcb_problem`], S-RELDPTCB), the binding, the published `kid`, then
/// `expected_kid`, in that order.
///
/// `kid_published` is the document's `kid` field; the JWK's own `kid`, when
/// it has one, must equal it too.
///
/// # Errors
///
/// The first rule broken: an empty `trusted`
/// ([`EvidenceError::Measurement`]), `DEBUG` then `MIGRATE_MA`
/// ([`EvidenceError::Policy`]), the measurement, the floor
/// ([`EvidenceError::Tcb`]), the binding, then the published and the
/// expected `kid` ([`EvidenceError::Kid`]).
pub fn check_report_against_key(
    report: &SnpReport,
    jwk: &Jwk,
    kid_published: Option<&str>,
    trusted: &[[u8; 48]],
    expected_kid: Option<&str>,
    floor: Option<TcbFloor>,
) -> Result<SignerKey> {
    if trusted.is_empty() {
        return Err(EvidenceError::Measurement(
            "no measurement is trusted: none can be accepted".to_owned(),
        ));
    }
    if report.policy & DEBUG_BIT != 0 {
        return Err(EvidenceError::Policy(
            "DEBUG: the host can read the guest's memory, hence the key".to_owned(),
        ));
    }
    if report.policy & MIGRATE_MA_BIT != 0 {
        return Err(EvidenceError::Policy(
            "MIGRATE_MA: a migration agent can export the guest".to_owned(),
        ));
    }
    if !trusted.contains(&report.measurement) {
        return Err(EvidenceError::Measurement(format!(
            "the measurement {} is none of the ones you accept",
            hex(&report.measurement)
        )));
    }
    if let Some(why) = floor.and_then(|f| tcb_problem(report, f)) {
        return Err(EvidenceError::Tcb(why));
    }
    if report.report_data != binding_for_jwk(jwk)? {
        return Err(EvidenceError::Binding(
            "REPORT_DATA does not bind this key: the report is genuine, the key is not tied to it".to_owned(),
        ));
    }
    let kid = jwk_thumbprint(jwk)?;
    if kid_published != Some(kid.as_str()) || jwk.kid.as_deref().is_some_and(|k| k != kid) {
        return Err(EvidenceError::Kid(format!(
            "the published kid is not the key's RFC 7638 thumbprint ({kid})"
        )));
    }
    if let Some(expected) = expected_kid {
        if expected != kid {
            return Err(EvidenceError::Kid(format!(
                "the evidence is for key {kid}, not for {expected}, which was asked for"
            )));
        }
    }
    Ok(SignerKey {
        kid,
        jwk: Jwk {
            kid: None,
            ..jwk.clone()
        },
        report: report.clone(),
    })
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The `/.well-known/signer-evidence` document, its fields as the service
/// writes them (`api-gw/src/rest/well_known.rs`, `signer_evidence`).
#[derive(Debug, Deserialize)]
struct EvidenceDocument {
    #[serde(default)]
    binding: String,
    #[serde(default)]
    tee_type: String,
    #[serde(default)]
    report: String,
    #[serde(default)]
    vcek: Option<String>,
    #[serde(default)]
    cert_chain: Option<String>,
    #[serde(default)]
    jwk: Option<Jwk>,
    #[serde(default)]
    kid: Option<String>,
}

/// Verify a `/.well-known/signer-evidence` document: [`verify_snp_report`]
/// on the report, VCEK and chain it carries, then
/// [`check_report_against_key`] on the key it publishes.
///
/// `trusted` is the decision-plane measurements you accept: required and
/// non-empty, as the SDK's. `floor` is your floor for the decision plane's
/// own SEV-SNP TCB (S-RELDPTCB, [`tcb_problem`]): `None` holds no level.
/// `now` is when the three certificates must be valid, read by the caller
/// from its clock. The key returned is the one to verify results with
/// **instead of** the JWKS.
///
/// # Errors
///
/// The first step that does not hold, [`EvidenceError`] naming it.
pub fn verify_signer_evidence(
    evidence: &[u8],
    trusted: &[[u8; 48]],
    expected_kid: Option<&str>,
    floor: Option<TcbFloor>,
    now: std::time::SystemTime,
) -> Result<SignerKey> {
    if trusted.is_empty() {
        return Err(EvidenceError::Measurement(
            "no measurement is trusted: none can be accepted".to_owned(),
        ));
    }
    let doc: EvidenceDocument = serde_json::from_slice(evidence)
        .map_err(|e| EvidenceError::Malformed(format!("the document is not JSON of its shape: {e}")))?;
    if doc.binding != BINDING {
        return Err(EvidenceError::Malformed(format!(
            "unknown binding {:?}; {BINDING:?} expected",
            doc.binding
        )));
    }
    if doc.tee_type != "SEV_SNP" {
        return Err(EvidenceError::Malformed(format!(
            "tee_type {:?}; only SEV_SNP is supported",
            doc.tee_type
        )));
    }
    let report = b64url("report", &doc.report)?;
    let vcek = b64url(
        "vcek",
        doc.vcek
            .as_deref()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| EvidenceError::Malformed("the document carries no VCEK".to_owned()))?,
    )?;
    let chain = doc
        .cert_chain
        .filter(|c| !c.is_empty())
        .ok_or_else(|| EvidenceError::Malformed("the document carries no certificate chain".to_owned()))?;
    let jwk = doc
        .jwk
        .ok_or_else(|| EvidenceError::Malformed("the document carries no JWK".to_owned()))?;
    let parsed = verify_snp_report(&report, &vcek, chain.as_bytes(), now)?;
    check_report_against_key(&parsed, &jwk, doc.kid.as_deref(), trusted, expected_kid, floor)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 5280's Certificate with its fields reachable, for the tests that
    /// alter one (x509-cert 0.3 keeps them private).
    #[derive(der::Sequence)]
    struct CertMut {
        tbs: TbsMut,
        signature_algorithm: x509_cert::spki::AlgorithmIdentifierOwned,
        signature: x509_cert::der::asn1::BitString,
    }

    /// RFC 5280's `TBSCertificate`, field for field as x509-cert declares it.
    #[derive(der::Sequence)]
    struct TbsMut {
        #[asn1(context_specific = "0", default = "Default::default")]
        version: x509_cert::Version,
        serial_number: x509_cert::serial_number::SerialNumber,
        signature: x509_cert::spki::AlgorithmIdentifierOwned,
        issuer: x509_cert::name::Name,
        validity: x509_cert::time::Validity,
        subject: x509_cert::name::Name,
        subject_public_key_info: x509_cert::spki::SubjectPublicKeyInfoOwned,
        #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
        issuer_unique_id: Option<x509_cert::der::asn1::BitString>,
        #[asn1(context_specific = "2", tag_mode = "IMPLICIT", optional = "true")]
        subject_unique_id: Option<x509_cert::der::asn1::BitString>,
        #[asn1(context_specific = "3", tag_mode = "EXPLICIT", optional = "true")]
        extensions: Option<x509_cert::ext::Extensions>,
    }

    /// `cert` with `change` applied to its fields, encoded and read again.
    fn altered(cert: &Certificate, change: impl FnOnce(&mut CertMut)) -> Certificate {
        let mut fields = CertMut::from_der(&cert.to_der().expect("DER")).expect("a certificate");
        change(&mut fields);
        Certificate::from_der(&fields.to_der().expect("DER")).expect("still a certificate")
    }

    const REPORT: &[u8] = include_bytes!("../../../control-plane/verifier-svc/tests/fixtures/amd/live/report.bin");
    const VCEK: &[u8] = include_bytes!("../../../control-plane/verifier-svc/tests/fixtures/amd/live/vcek.der");
    const CHAIN: &[u8] = include_bytes!("../../../control-plane/verifier-svc/tests/fixtures/amd/live/cert_chain.pem");
    const MANIFEST: &str = include_str!("../../../control-plane/verifier-svc/tests/fixtures/amd/live/manifest.json");
    const TURIN: &[u8] = include_bytes!("../../../control-plane/verifier-svc/anchors/amd-turin-chain.pem");
    const GENOA: &[u8] = include_bytes!("../../../control-plane/verifier-svc/anchors/amd-genoa-chain.pem");
    const MILAN: &[u8] = include_bytes!("../../../control-plane/verifier-svc/anchors/amd-milan-chain.pem");
    const INTEL: &[u8] = include_bytes!("../../../control-plane/verifier-svc/anchors/intel-sgx-root-ca.pem");
    const BINDING_FIXTURE: &str =
        include_str!("../../../control-plane/shared/tests/fixtures/result_signer_binding.json");

    fn pem_of(cert: &Certificate) -> Vec<u8> {
        use x509_cert::der::EncodePem as _;
        cert.to_pem(x509_cert::der::pem::LineEnding::LF).expect("PEM").into_bytes()
    }

    fn certs(pem: &[u8]) -> Vec<Certificate> {
        Certificate::load_pem_chain(pem).expect("a PEM chain")
    }

    fn self_signed(pem: &[u8]) -> Certificate {
        certs(pem)
            .into_iter()
            .find(|c| c.tbs_certificate().subject() == c.tbs_certificate().issuer())
            .expect("a self-signed certificate")
    }

    fn not_self_signed(pem: &[u8]) -> Certificate {
        certs(pem)
            .into_iter()
            .find(|c| c.tbs_certificate().subject() != c.tbs_certificate().issuer())
            .expect("an intermediate")
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
    }

    /// The real Turin report verifies to its pinned ARK, and reads as the
    /// manifest of its directory says (K8S-10).
    #[test]
    fn the_live_turin_report_verifies_to_its_pinned_ark() {
        let manifest: serde_json::Value = serde_json::from_str(MANIFEST).expect("JSON");
        let report = verify_snp_report(REPORT, VCEK, CHAIN, when()).expect("the real report verifies");
        assert_eq!(report.product, "Turin");
        assert_eq!(Some(report.product), manifest["product"].as_str());
        assert!((2..=5).contains(&report.version), "{}", report.version);
        assert_eq!(report.measurement.as_slice(), &REPORT[0x90..0xC0]);
        assert_eq!(report.report_data.as_slice(), &REPORT[0x50..0x90]);
        assert_eq!(report.policy, u64::from_le_bytes(REPORT[8..16].try_into().expect("8 bytes")));
        // The reported TCB's SNP byte: the manifest's current TCB has snp 1,
        // and the report was taken at it.
        assert_eq!(report.reported_tcb.as_slice(), &REPORT[0x180..0x188]);
        assert_eq!(report.chip_id.as_slice(), &REPORT[0x1A0..0x1E0]);
        assert_ne!(report.measurement, [0u8; 48], "the measurement was read");
    }

    #[test]
    fn a_report_byte_altered_is_refused() {
        let mut altered = REPORT.to_vec();
        altered[0x90] ^= 0x01;
        assert!(matches!(
            verify_snp_report(&altered, VCEK, CHAIN, when()),
            Err(EvidenceError::Signature(_))
        ));
    }

    #[test]
    fn the_signature_padding_must_be_zero() {
        for at in [SIGNATURE_OFFSET + SIG_SCALAR_LEN, SIGNATURE_OFFSET + SIG_FIELD_LEN + SIG_SCALAR_LEN + 5] {
            let mut altered = REPORT.to_vec();
            altered[at] = 0x01;
            match verify_snp_report(&altered, VCEK, CHAIN, when()) {
                Err(EvidenceError::Signature(why)) => assert!(why.contains("padding"), "{why}"),
                other => panic!("padding byte {at:#x}: {other:?}"),
            }
        }
    }

    #[test]
    fn an_ask_the_ark_did_not_sign_is_refused() {
        let mut chain = pem_of(&not_self_signed(GENOA));
        chain.extend(pem_of(&self_signed(TURIN)));
        match verify_snp_report(REPORT, VCEK, &chain, when()) {
            Err(EvidenceError::Chain(why)) => assert!(why.starts_with("ASK by ARK"), "{why}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_vcek_the_ask_did_not_sign_is_refused() {
        // One byte of the VCEK's subject changed: "SEV-VCEK" becomes
        // "SEV-WCEK". The certificate still reads; the ASK never signed it.
        let mut vcek = VCEK.to_vec();
        let at = vcek.windows(8).rposition(|w| w == b"SEV-VCEK").expect("the VCEK's CN");
        vcek[at + 4] = b'W';
        match verify_snp_report(REPORT, &vcek, CHAIN, when()) {
            Err(EvidenceError::Chain(why)) => assert!(why.starts_with("VCEK by ASK"), "{why}"),
            other => panic!("{other:?}"),
        }
    }

    /// Each rule of `verify_pss` on the real Turin ASK and ARK (K8S-10):
    /// the inner algorithm differing from the outer one, a PSS whose
    /// parameters name SHA-256 (the TBS and the signature unchanged, so ring
    /// alone would accept it), and a signature that is not PSS.
    #[test]
    fn verify_pss_refuses_each_of_its_rules() {
        let (ask, ark) = (not_self_signed(TURIN), self_signed(TURIN));
        verify_pss(&ask, &ark, "ASK by ARK").expect("the real ASK verifies");
        let sha384_with_rsa = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
        let refusal = |c: &Certificate| match verify_pss(c, &ark, "ASK by ARK") {
            Err(EvidenceError::Chain(why)) => why,
            other => panic!("{other:?}"),
        };

        let inner = altered(&ask, |c| c.tbs.signature.oid = sha384_with_rsa);
        assert!(refusal(&inner).contains("outer and inner signature algorithms differ"));

        // id-sha256 (2.16.840.1.101.3.4.2.1) in place of every id-sha384 of
        // the outer parameters: the same length, its last byte 0x01.
        let mut params = ask.signature_algorithm().parameters.as_ref().expect("PSS parameters").to_der().expect("DER");
        let mut replaced = 0;
        for at in 0..=params.len() - DER_OID_SHA384.len() {
            if params[at..at + DER_OID_SHA384.len()] == *DER_OID_SHA384 {
                params[at + DER_OID_SHA384.len() - 1] = 0x01;
                replaced += 1;
            }
        }
        assert!(replaced > 0, "the parameters name SHA-384");
        let sha256 = altered(&ask, |c| {
            c.signature_algorithm.parameters = Some(x509_cert::der::Any::from_der(&params).expect("an Any"));
        });
        assert!(refusal(&sha256).contains("RSASSA-PSS parameters other than SHA-384"));

        let pkcs1 = altered(&ask, |c| {
            c.signature_algorithm.oid = sha384_with_rsa;
            c.tbs.signature.oid = sha384_with_rsa;
        });
        assert!(refusal(&pkcs1).contains("not signed with RSASSA-PSS"));
    }

    /// The real VCEK is a P-384 key; the same certificate naming P-256, or
    /// no EC key, is refused (K8S-10).
    #[test]
    fn the_vcek_must_be_a_p384_key() {
        let vcek = Certificate::from_der(VCEK).expect("the VCEK");
        require_p384(&vcek).expect("the real VCEK is P-384");
        let p256 = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
        let other = altered(&vcek, |c| {
            c.tbs.subject_public_key_info.algorithm.parameters =
                Some(x509_cert::der::Any::from_der(&p256.to_der().expect("DER")).expect("an Any"));
        });
        assert!(matches!(require_p384(&other), Err(EvidenceError::Signature(w)) if w.contains("P-384")));
        let rsa = altered(&vcek, |c| c.tbs.subject_public_key_info.algorithm.oid = OID_RSA_ENCRYPTION);
        assert!(matches!(require_p384(&rsa), Err(EvidenceError::Signature(_))));
    }

    #[test]
    fn an_ark_not_pinned_is_refused() {
        let mut chain = pem_of(&not_self_signed(TURIN));
        chain.extend_from_slice(INTEL);
        match verify_snp_report(REPORT, VCEK, &chain, when()) {
            Err(EvidenceError::Chain(why)) => assert!(why.contains("none of the ones we pin"), "{why}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_pins_are_the_anchors_verifier_svc_pins() {
        for (product, pem) in [("Milan", MILAN), ("Genoa", GENOA), ("Turin", TURIN)] {
            let ark = self_signed(pem);
            let spki = ark.tbs_certificate().subject_public_key_info().to_der().expect("DER");
            let digest: [u8; 32] = Sha256::digest(&spki).into();
            let pinned = AMD_ARK_SPKI_SHA256.iter().find(|(p, _)| *p == product).expect("pinned");
            assert_eq!(pinned.1, digest, "{product}");
            assert_eq!(ark_product(&ark, &AMD_ARK_SPKI_SHA256), Some(product));
        }
    }

    #[test]
    fn a_version_outside_2_to_5_is_refused() {
        for version in [1u8, 6] {
            let mut altered = REPORT.to_vec();
            altered[0] = version;
            match verify_snp_report(&altered, VCEK, CHAIN, when()) {
                Err(EvidenceError::Version(why)) => assert!(why.contains(&format!("version {version}")), "{why}"),
                other => panic!("version {version}: {other:?}"),
            }
        }
        assert!(matches!(
            verify_snp_report(&REPORT[..1000], VCEK, CHAIN, when()),
            Err(EvidenceError::Version(_))
        ));
    }

    fn fixture() -> serde_json::Value {
        serde_json::from_str(BINDING_FIXTURE).expect("the fixture is JSON")
    }

    fn jwk_of(v: &serde_json::Value) -> Jwk {
        serde_json::from_value(v["jwk"].clone()).expect("a JWK")
    }

    #[test]
    fn binding_and_kid_are_the_fixture_s() {
        let fixture = fixture();
        let accepted = fixture["accepted"].as_array().expect("accepted");
        assert!(accepted.len() >= 2);
        for v in accepted {
            let jwk = jwk_of(v);
            let binding = binding_for_jwk(&jwk).expect("binds");
            assert_eq!(hex(&binding), v["report_data_hex"].as_str().expect("hex"), "{}", v["name"]);
            assert_eq!(jwk_thumbprint(&jwk).expect("kid"), v["kid"].as_str().expect("kid"), "{}", v["name"]);
        }
        for v in fixture["refused"].as_array().expect("refused") {
            assert!(
                matches!(binding_for_jwk(&jwk_of(v)), Err(EvidenceError::Binding(_))),
                "{}",
                v["name"]
            );
        }
    }

    /// A report as `verify_snp_report` would return it, binding the first
    /// accepted key of the fixture, under `policy` and `measurement`: the
    /// rules after the AMD signature are held by composition, since no real
    /// report was ever requested over a key (the demo page and the SDK's
    /// observe-gpu tests do the same).
    fn synthetic(policy: u64, measurement: [u8; 48]) -> (SnpReport, Jwk, String) {
        let v = &fixture()["accepted"][0];
        let jwk = jwk_of(v);
        let report = SnpReport {
            version: 5,
            policy,
            measurement,
            report_data: array::<64>(&unhex(v["report_data_hex"].as_str().expect("hex"))),
            reported_tcb: [0; 8],
            chip_id: [0; 64],
            product: "Turin",
            current_tcb: TURIN_71,
            committed_tcb: TURIN_71,
            launch_tcb: TURIN_71,
            cpuid: (0x1A, 0x02),
            vcek_tcb: Some(LEVEL_71),
        };
        (report, jwk, v["kid"].as_str().expect("kid").to_owned())
    }

    /// The time the tests verify at: 2027-01-01T00:00:00Z, inside every
    /// window of the live vector (its VCEK from 2026-09-18 to 2033-09-18) and
    /// of the test PKI (2026-01-01 to 2099-01-01).
    fn when() -> std::time::SystemTime {
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_798_761_600)
    }

    /// A Unix second as a time.
    fn unix(secs: u64) -> std::time::SystemTime {
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs)
    }

    /// `0,0,1,71` FMC 0 in the Turin layout, the live vector's current,
    /// committed and launch levels (measured on the vector).
    const TURIN_71: [u8; 8] = [0, 0, 0, 1, 0, 0, 0, 71];
    const LEVEL_71: TcbLevel = TcbLevel { fmc: Some(0), bl: 0, tee: 0, snp: 1, ucode: 71 };

    fn floor(spec: &str) -> TcbFloor {
        TcbFloor::parse(spec).expect("a floor")
    }

    /// S-VERIFYTCB: a floor per generation is read in the service's grammar,
    /// and anything it cannot mean is refused, never read as no floor.
    #[test]
    fn s_verifytcb_a_floor_names_its_generations() {
        let level = |s| TcbLevel::parse(s);
        assert_eq!(
            TcbFloor::parse("Turin=0,0,1,71;Siena=0,0,30,0"),
            Some(TcbFloor::ByGeneration([None, None, level("0,0,30,0"), level("0,0,1,71")]))
        );
        assert_eq!(TcbFloor::parse(" Turin = 0,0,1,71,2 "), Some(TcbFloor::ByGeneration([None, None, None, level("0,0,1,71,2")])));
        assert_eq!(TcbFloor::parse("0,0,1,71"), level("0,0,1,71").map(TcbFloor::Any));
        assert!(!floor("0,0,1,71").names_generations());
        assert!(floor("Turin=0,0,1,71").names_generations());
        for bad in [
            "", "Venice=0,0,1,71", "turin=0,0,1,71", "Turin=0,0,1", "Turin=0,0,1,71;", "Turin=0,0,1,71;Turin=0,0,1,72",
            "Milan=0,0,31,0,1", "Turin=0,0,1,71;0,0,30,0", "Turin=Genoa=0,0,1,71", "=0,0,1,71",
        ] {
            assert_eq!(TcbFloor::parse(bad), None, "{bad:?} should not parse");
        }
    }

    /// S-VERIFYTCB: a report is held to the level of its own generation. One
    /// bare Turin level admitted a Genoa below Genoa's minimum; a generation
    /// the floor does not name is refused; Siena is told from Genoa by its
    /// CPUID, and a version-2 report, which has none, is held to both.
    #[test]
    fn s_verifytcb_a_report_is_held_to_its_own_generation() {
        let genoa = |cpuid: (u8, u8), snp: u8| {
            let wire = [0, 0, 0, 0, 0, 0, snp, 80];
            with(|r| {
                r.product = "Genoa";
                r.cpuid = cpuid;
                r.current_tcb = wire;
                r.reported_tcb = wire;
                r.committed_tcb = wire;
                r.launch_tcb = wire;
                r.vcek_tcb = Some(TcbLevel { fmc: None, bl: 0, tee: 0, snp, ucode: 80 });
            })
        };
        let old = genoa((0x19, 0x11), 5);
        assert_eq!(tcb_problem(&old, floor("0,0,1,71")), None, "what one level lets through");
        let both = floor("Turin=0,0,1,71;Genoa=0,0,30,0");
        assert!(tcb_problem(&old, both).expect("refused").contains("below your floor 0,0,30,0"));
        assert_eq!(tcb_problem(&genoa((0x19, 0x11), 30), both), None);
        assert!(tcb_problem(&old, floor("Turin=0,0,1,71")).expect("refused").contains("generation Genoa"));
        let siena = genoa((0x19, 0xA1), 30);
        assert!(tcb_problem(&siena, both).expect("refused").contains("generation Siena"));
        assert_eq!(tcb_problem(&siena, floor("Siena=0,0,30,0")), None);
        let v2 = genoa((0, 0), 30);
        assert!(tcb_problem(&v2, both).expect("refused").contains("Genoa or Siena"));
        assert_eq!(tcb_problem(&v2, floor("Genoa=0,0,20,0;Siena=0,0,30,0")), None);
        assert!(tcb_problem(&v2, floor("Genoa=0,0,31,0;Siena=0,0,30,0")).expect("refused").contains("0,0,31,0"));
    }

    // ── S-RELDPTCB ─────────────────────────────────────────────────────

    /// S-RELDPTCB: `TcbVersion::at_least`'s vectors (verifier-svc's
    /// `at_least_is_component_wise_and_not_lexicographic`), ported: component
    /// by component, never lexicographic.
    #[test]
    fn s_reldptcb_at_least_is_component_wise() {
        let f = TcbLevel { fmc: None, bl: 3, tee: 3, snp: 3, ucode: 3 };
        assert!(TcbLevel { fmc: None, bl: 3, tee: 3, snp: 3, ucode: 3 }.at_least(f));
        assert!(TcbLevel { fmc: None, bl: 9, tee: 9, snp: 9, ucode: 9 }.at_least(f));
        assert!(!TcbLevel { fmc: None, bl: 2, tee: 3, snp: 3, ucode: 99 }.at_least(f));
        // Ahead on the bootloader, behind on the TEE: lexicographically newer,
        // not newer.
        assert!(!TcbLevel { fmc: None, bl: 4, tee: 2, snp: 3, ucode: 3 }.at_least(f));
        assert!(!TcbLevel { fmc: None, bl: 3, tee: 2, snp: 3, ucode: 3 }.at_least(f));
        assert!(!TcbLevel { fmc: None, bl: 3, tee: 3, snp: 2, ucode: 3 }.at_least(f));
        assert!(!TcbLevel { fmc: None, bl: 3, tee: 3, snp: 3, ucode: 2 }.at_least(f));
    }

    /// S-RELDPTCB: FMC compared only when both sides name one.
    #[test]
    fn s_reldptcb_fmc_only_when_both_name_one() {
        let level = TcbLevel { fmc: Some(1), bl: 3, tee: 3, snp: 3, ucode: 3 };
        let five = TcbLevel { fmc: Some(2), bl: 3, tee: 3, snp: 3, ucode: 3 };
        assert!(!level.at_least(five), "a Turin FMC below the floor's");
        assert!(level.at_least(TcbLevel { fmc: Some(1), ..five }));
        assert!(level.at_least(TcbLevel { fmc: None, ..five }), "a four-component floor says nothing of FMC");
        assert!(TcbLevel { fmc: None, ..level }.at_least(five), "a Genoa level has no FMC to hold");
    }

    /// S-RELDPTCB: the floor's spec, `TcbVersion::parse`'s vectors and the
    /// SDK's refusal of a leading `+`.
    #[test]
    fn s_reldptcb_the_floor_spec_parses_four_or_five_components() {
        assert_eq!(TcbLevel::parse("3,4,5,6"), Some(TcbLevel { fmc: None, bl: 3, tee: 4, snp: 5, ucode: 6 }));
        assert_eq!(TcbLevel::parse(" 3 , 4 , 5 , 6 "), TcbLevel::parse("3,4,5,6"));
        assert_eq!(TcbLevel::parse("3,4,5,6,7"), Some(TcbLevel { fmc: Some(7), bl: 3, tee: 4, snp: 5, ucode: 6 }));
        for bad in ["3,4,5", "3,4,5,6,7,8", "3,4,5,6,x", "3,4,5,x", "", "3", "300,1,1,1", "+3,4,5,6", "3,,5,6"] {
            assert_eq!(TcbLevel::parse(bad), None, "{bad:?} should not parse");
        }
        assert_eq!(TcbLevel::parse("0,0,1,71").expect("a level").to_string(), "0,0,1,71");
        assert_eq!(TcbLevel::parse("0,0,1,71,2").expect("a level").to_string(), "0,0,1,71,2");
    }

    /// S-RELDPTCB: the two layouts of `TcbVersion::from_wire`.
    #[test]
    fn s_reldptcb_from_wire_reads_each_generations_layout() {
        assert_eq!(
            TcbLevel::from_wire([2, 0, 0, 1, 0, 0, 0, 71], true),
            TcbLevel { fmc: Some(2), bl: 0, tee: 0, snp: 1, ucode: 71 }
        );
        assert_eq!(
            TcbLevel::from_wire([3, 0, 0, 0, 0, 0, 8, 115], false),
            TcbLevel { fmc: None, bl: 3, tee: 0, snp: 8, ucode: 115 }
        );
    }

    /// S-RELDPTCB: the real Turin report reads its levels (current,
    /// committed, launch 0,0,1,71 FMC 0; reported microcode 0; the VCEK
    /// issued for 0,0,1,71 FMC 0), and meets the floor it is at.
    #[test]
    fn s_reldptcb_the_live_report_reads_its_levels() {
        let r = verify_snp_report(REPORT, VCEK, CHAIN, when()).expect("verifies");
        assert_eq!(r.cpuid, (0x1A, 0x02));
        assert_eq!((r.current_tcb, r.committed_tcb, r.launch_tcb), (TURIN_71, TURIN_71, TURIN_71));
        assert_eq!(r.reported_tcb, [0, 0, 0, 1, 0, 0, 0, 0]);
        assert_eq!(r.vcek_tcb, Some(LEVEL_71));
        assert_eq!(tcb_problem(&r, floor("0,0,1,71")), None);
        assert_eq!(tcb_problem(&r, floor("0,0,1,71,0")), None);
        // reported carries microcode 0: a floor of 71 still passes.
        for f in ["0,0,1,72", "0,0,2,0", "1,0,1,71", "0,0,1,71,1"] {
            let why = tcb_problem(&r, floor(f)).expect("refused");
            assert!(why.starts_with("committed TCB"), "{f}: {why}");
        }
    }

    /// S-RELDPTCB: each TCB field read at its own offset (0x38, 0x1E0,
    /// 0x1F0, 0x188, 0x189), on an unsigned buffer whose fields differ: the
    /// signed reports carry equal current, committed and launch levels.
    #[test]
    fn s_reldptcb_each_tcb_field_is_read_at_its_offset() {
        let mut buf = vec![0u8; MIN_REPORT_LEN];
        buf[0x38..0x40].copy_from_slice(&[1; 8]);
        buf[0x180..0x188].copy_from_slice(&[9; 8]);
        buf[0x1E0..0x1E8].copy_from_slice(&[2; 8]);
        buf[0x1F0..0x1F8].copy_from_slice(&[3; 8]);
        (buf[0x188], buf[0x189]) = (0x1A, 0x07);
        assert_eq!(tcb_fields(&buf), ([1; 8], [2; 8], [3; 8], (0x1A, 0x07)));
    }

    fn with(change: impl FnOnce(&mut SnpReport)) -> SnpReport {
        let mut r = verify_snp_report(REPORT, VCEK, CHAIN, when()).expect("verifies");
        change(&mut r);
        r
    }

    /// S-RELDPTCB: the launch level held to the floor.
    #[test]
    fn s_reldptcb_the_launch_level_is_held() {
        let r = with(|r| r.launch_tcb = [0, 0, 0, 1, 0, 0, 0, 70]);
        let why = tcb_problem(&r, floor("0,0,1,71")).expect("refused");
        assert!(why.starts_with("launch TCB 0,0,1,70,0 is below"), "{why}");
    }

    /// S-RELDPTCB: the committed level held to the floor, the launch one
    /// above it.
    #[test]
    fn s_reldptcb_the_committed_level_is_held() {
        let r = with(|r| {
            r.committed_tcb = [0, 0, 0, 1, 0, 0, 0, 70];
        });
        let why = tcb_problem(&r, floor("0,0,1,71")).expect("refused");
        assert!(why.starts_with("committed TCB 0,0,1,70,0 is below"), "{why}");
    }

    /// S-RELDPTCB: the signing VCEK's level held to the floor, and a VCEK
    /// without its TCB extensions refused under a floor.
    #[test]
    fn s_reldptcb_the_signing_vceks_level_is_held() {
        let r = with(|r| r.vcek_tcb = Some(TcbLevel { ucode: 70, ..LEVEL_71 }));
        let why = tcb_problem(&r, floor("0,0,1,71")).expect("refused");
        assert!(why.starts_with("the VCEK that signed is of TCB 0,0,1,70,0"), "{why}");
        let r = with(|r| r.vcek_tcb = None);
        assert!(tcb_problem(&r, floor("0,0,0,0")).expect("refused").contains("no TCB extensions"));
    }

    /// S-RELDPTCB: a current level below the reported or the committed one
    /// is refused, whatever the floor.
    #[test]
    fn s_reldptcb_current_below_reported_or_committed_is_refused() {
        let low = [0, 0, 0, 1, 0, 0, 0, 70];
        let r = with(|r| r.current_tcb = low);
        assert!(tcb_problem(&r, floor("0,0,0,0")).expect("refused").contains("below the committed"));
        let r = with(|r| r.reported_tcb = [0, 0, 0, 2, 0, 0, 0, 71]);
        assert!(tcb_problem(&r, floor("0,0,0,0")).expect("refused").contains("below the reported"));
    }

    /// S-RELDPTCB: a Genoa report read in its own layout, the floor's FMC
    /// ignored there, and a CPUID naming another generation than the chain's
    /// refused; a version-2 report's zero CPUID read as the chain's.
    #[test]
    fn s_reldptcb_the_milan_genoa_layout_and_the_cpuid() {
        let w = [3, 0, 0, 0, 0, 0, 22, 213];
        let g = with(|r| {
            r.product = "Genoa";
            r.cpuid = (0x19, 0x11);
            (r.current_tcb, r.reported_tcb, r.committed_tcb, r.launch_tcb) = (w, w, w, w);
            r.vcek_tcb = Some(TcbLevel { fmc: None, bl: 3, tee: 0, snp: 22, ucode: 213 });
        });
        assert_eq!(tcb_problem(&g, floor("3,0,22,213,9")), None);
        assert!(tcb_problem(&g, floor("3,0,23,213")).expect("refused").starts_with("committed"));
        let other = SnpReport { cpuid: (0x1A, 0x02), ..g.clone() };
        assert!(tcb_problem(&other, floor("0,0,0,0")).expect("refused").contains("cannot be told"));
        let unknown = SnpReport { cpuid: (0x17, 0x31), ..g.clone() };
        assert!(tcb_problem(&unknown, floor("0,0,0,0")).expect("refused").contains("no known part"));
        let v2 = SnpReport { cpuid: (0, 0), ..g };
        assert_eq!(tcb_problem(&v2, floor("3,0,22,213")), None);
    }

    /// S-RELDPTCB: each certificate's validity window at the caller's time,
    /// its bounds included: the live VCEK's from 1789770546 to 2010695346
    /// (2026-09-18T22:29:06Z to 2033-09-18T22:29:06Z, read with Python
    /// `cryptography`), the ARK and ASK's to 2048-05-15.
    #[test]
    fn s_reldptcb_the_validity_windows_are_checked() {
        let vcek_from = 1_789_770_546;
        let vcek_to = 2_010_695_346;
        verify_snp_report(REPORT, VCEK, CHAIN, unix(vcek_from)).expect("at the VCEK's first second");
        verify_snp_report(REPORT, VCEK, CHAIN, unix(vcek_to)).expect("at the VCEK's last second");
        for t in [vcek_from - 1, vcek_to + 1] {
            match verify_snp_report(REPORT, VCEK, CHAIN, unix(t)) {
                Err(EvidenceError::Chain(why)) => assert!(why.starts_with("the VCEK is not valid"), "{t}: {why}"),
                other => panic!("{t}: {other:?}"),
            }
        }
        // 2049-01-01: past the ASK's and the ARK's windows, which are read
        // before the VCEK's.
        match verify_snp_report(REPORT, VCEK, CHAIN, unix(2_493_072_000)) {
            Err(EvidenceError::Chain(why)) => assert!(why.starts_with("the ARK is not valid"), "{why}"),
            other => panic!("{other:?}"),
        }
    }

    /// S-RELDPTCB: the floor is applied by `check_report_against_key`, after
    /// the measurement and before the binding; no floor applies none.
    #[test]
    fn s_reldptcb_the_floor_reaches_check_report_against_key() {
        let m = [0xA5u8; 48];
        let (report, jwk, kid) = synthetic(0x3_0000, m);
        check_report_against_key(&report, &jwk, Some(&kid), &[m], None, Some(floor("0,0,1,71"))).expect("at the floor");
        assert!(matches!(
            check_report_against_key(&report, &jwk, Some(&kid), &[m], None, Some(floor("0,0,1,72"))),
            Err(EvidenceError::Tcb(w)) if w.starts_with("committed TCB")
        ));
        let low = SnpReport { committed_tcb: [0; 8], launch_tcb: [0; 8], vcek_tcb: None, ..report.clone() };
        check_report_against_key(&low, &jwk, Some(&kid), &[m], None, None).expect("no floor, no level held");
        // After the measurement, before the binding.
        assert!(matches!(
            check_report_against_key(&low, &jwk, Some(&kid), &[[0u8; 48]], None, Some(floor("0,0,1,71"))),
            Err(EvidenceError::Measurement(_))
        ));
        let other = jwk_of(&fixture()["accepted"][1]);
        assert!(matches!(
            check_report_against_key(&low, &other, Some(&kid), &[m], None, Some(floor("0,0,1,71"))),
            Err(EvidenceError::Tcb(_))
        ));
    }

    /// S-RELDPTCB: `verify_signer_evidence` hands its floor and its time on:
    /// the live report refused at its binding under a floor it meets, at its
    /// floor before that under one it does not, and at its window at a time
    /// outside it.
    #[test]
    fn s_reldptcb_verify_signer_evidence_hands_floor_and_time_on() {
        let m: [u8; 48] = REPORT[0x90..0xC0].try_into().expect("48 bytes");
        let doc = document(|_| {});
        assert!(matches!(
            verify_signer_evidence(&doc, &[m], None, Some(floor("0,0,1,71")), when()),
            Err(EvidenceError::Binding(_))
        ));
        assert!(matches!(
            verify_signer_evidence(&doc, &[m], None, Some(floor("0,0,1,72")), when()),
            Err(EvidenceError::Tcb(_))
        ));
        assert!(matches!(
            verify_signer_evidence(&doc, &[m], None, None, unix(1_700_000_000)),
            Err(EvidenceError::Chain(w)) if w.contains("not valid")
        ));
    }

    // The test PKI (tools/testdata/snp-test-pki-vectors.py): an AMD-shaped
    // chain whose VCEKs carry chosen levels, so that the VCEK's extensions
    // are read from real certificates, not composed.
    const PKI_CHAIN: &[u8] =
        include_bytes!("../../../control-plane/verifier-svc/tests/fixtures/amd/test-pki/cert_chain.pem");
    const PKI_ARK: &[u8] = include_bytes!("../../../control-plane/verifier-svc/tests/fixtures/amd/test-pki/ark.der");
    const PKI_VCEK_HIGH: &[u8] =
        include_bytes!("../../../control-plane/verifier-svc/tests/fixtures/amd/test-pki/vcek-high.der");
    const PKI_VCEK_LOW: &[u8] =
        include_bytes!("../../../control-plane/verifier-svc/tests/fixtures/amd/test-pki/vcek-low.der");
    const PKI_VCEK_NO_UCODE: &[u8] =
        include_bytes!("../../../control-plane/verifier-svc/tests/fixtures/amd/test-pki/vcek-no-ucode.der");
    const PKI_REPORT_HIGH: &[u8] =
        include_bytes!("../../../control-plane/verifier-svc/tests/fixtures/amd/test-pki/report-high.bin");
    const PKI_REPORT_FORGED: &[u8] =
        include_bytes!("../../../control-plane/verifier-svc/tests/fixtures/amd/test-pki/report-forged.bin");
    const PKI_REPORT_STAGED: &[u8] =
        include_bytes!("../../../control-plane/verifier-svc/tests/fixtures/amd/test-pki/report-staged.bin");
    const PKI_REPORT_MILAN: &[u8] =
        include_bytes!("../../../control-plane/verifier-svc/tests/fixtures/amd/test-pki/report-milan-claim.bin");
    const PKI_REPORT_NO_UCODE: &[u8] =
        include_bytes!("../../../control-plane/verifier-svc/tests/fixtures/amd/test-pki/report-no-ucode.bin");

    fn pki(report: &[u8], vcek: &[u8]) -> Result<SnpReport> {
        let ark = Certificate::from_der(PKI_ARK).expect("the test ARK");
        let spki = ark.tbs_certificate().subject_public_key_info().to_der().expect("DER");
        let pin: [u8; 32] = Sha256::digest(&spki).into();
        verify_snp_report_pinned(report, vcek, PKI_CHAIN, when(), &[("Turin", pin)])
    }

    /// S-RELDPTCB: the test PKI's VCEKs read for the levels their extensions
    /// state (the manifest's high 0,0,1,71 and low 0,0,1,10, FMC 0), and the
    /// report the holder of the low level's key forges with every TCB field
    /// high refused on the signing key's level.
    #[test]
    fn s_reldptcb_the_test_pki_vceks_levels_are_read_and_held() {
        let high = pki(PKI_REPORT_HIGH, PKI_VCEK_HIGH).expect("the high report verifies");
        assert_eq!(high.vcek_tcb, Some(LEVEL_71));
        assert_eq!(tcb_problem(&high, floor("0,0,1,71,0")), None);
        let forged = pki(PKI_REPORT_FORGED, PKI_VCEK_LOW).expect("its signature verifies under the low key");
        assert_eq!(forged.vcek_tcb, Some(TcbLevel { ucode: 10, ..LEVEL_71 }));
        assert_eq!(forged.committed_tcb, TURIN_71, "it claims the high level");
        let why = tcb_problem(&forged, floor("0,0,1,71")).expect("refused");
        assert!(why.starts_with("the VCEK that signed is of TCB 0,0,1,10,0"), "{why}");
        // A floor at or below the low level admits it: the floor is the rule.
        assert_eq!(tcb_problem(&forged, floor("0,0,1,10")), None);
        // Staged: reported low, every other field high, signed with the low key.
        let staged = pki(PKI_REPORT_STAGED, PKI_VCEK_LOW).expect("verifies");
        assert!(tcb_problem(&staged, floor("0,0,1,71")).expect("refused").starts_with("the VCEK that signed"));
    }

    /// S-RELDPTCB: a VCEK without its UCODE extension states no level, and a
    /// floor refuses it.
    #[test]
    fn s_reldptcb_a_vcek_without_ucode_is_refused_under_a_floor() {
        let r = pki(PKI_REPORT_NO_UCODE, PKI_VCEK_NO_UCODE).expect("verifies");
        assert_eq!(r.vcek_tcb, None);
        assert!(tcb_problem(&r, floor("0,0,0,0")).expect("refused").contains("no TCB extensions"));
    }

    /// S-RELDPTCB: a VCEK stating one level twice states none.
    #[test]
    fn s_reldptcb_a_repeated_extension_reads_as_none() {
        let vcek = Certificate::from_der(PKI_VCEK_HIGH).expect("the VCEK");
        assert_eq!(vcek_tcb(&vcek), Some(LEVEL_71));
        let vcek = altered(&vcek, |c| {
            let exts = c.tbs.extensions.as_mut().expect("extensions");
            let snp = exts.iter().find(|e| e.extn_id == OID_VCEK_SNP_SPL).expect("the SNP SPL").clone();
            exts.push(snp);
        });
        assert_eq!(vcek_tcb(&vcek), None);
    }

    /// S-RELDPTCB: a report claiming the Milan layout under a Milan CPUID,
    /// whose chain ended at a Turin pin, cannot be read.
    #[test]
    fn s_reldptcb_a_milan_claim_under_a_turin_chain_is_refused() {
        let r = pki(PKI_REPORT_MILAN, PKI_VCEK_HIGH).expect("verifies");
        assert_eq!(r.cpuid, (0x19, 0x01));
        assert!(tcb_problem(&r, floor("0,0,0,0")).expect("refused").contains("cannot be told"));
    }

    #[test]
    fn check_report_against_key_refuses_each_rule() {
        let m = [0xA5u8; 48];
        let (report, jwk, kid) = synthetic(0x3_0000, m);
        let key = check_report_against_key(&report, &jwk, Some(&kid), &[m], Some(&kid), None).expect("accepted");
        assert_eq!(key.kid, kid);

        // The two policy bits written as numbers, never as the constants the
        // code reads: SEV-SNP ABI (AMD 56860) bit 19 DEBUG and bit 18
        // MIGRATE_MA, as verifier-svc's `snp_verifier` and the SDK's
        // `signer_evidence` read them. A constant moved to another bit is seen.
        let (debug, ..) = synthetic(0x3_0000 | 0x8_0000, m);
        assert!(matches!(
            check_report_against_key(&debug, &jwk, Some(&kid), &[m], None, None),
            Err(EvidenceError::Policy(w)) if w.starts_with("DEBUG")
        ));
        let (migrate, ..) = synthetic(0x3_0000 | 0x4_0000, m);
        assert!(matches!(
            check_report_against_key(&migrate, &jwk, Some(&kid), &[m], None, None),
            Err(EvidenceError::Policy(w)) if w.starts_with("MIGRATE_MA")
        ));
        assert!(matches!(
            check_report_against_key(&report, &jwk, Some(&kid), &[[0x5Au8; 48]], None, None),
            Err(EvidenceError::Measurement(w)) if w.contains("none of the ones you accept")
        ));
        assert!(matches!(
            check_report_against_key(&report, &jwk, Some(&kid), &[], None, None),
            Err(EvidenceError::Measurement(w)) if w.contains("no measurement is trusted")
        ));
        let other = jwk_of(&fixture()["accepted"][1]);
        assert!(matches!(
            check_report_against_key(&report, &other, Some(&kid), &[m], None, None),
            Err(EvidenceError::Binding(_))
        ));
        assert!(matches!(
            check_report_against_key(&report, &jwk, Some("another-kid"), &[m], None, None),
            Err(EvidenceError::Kid(w)) if w.contains("published kid")
        ));
        assert!(matches!(
            check_report_against_key(&report, &jwk, None, &[m], None, None),
            Err(EvidenceError::Kid(w)) if w.contains("published kid")
        ));
        let jwk_lying = Jwk {
            kid: Some("another-kid".to_owned()),
            ..jwk.clone()
        };
        assert!(matches!(
            check_report_against_key(&report, &jwk_lying, Some(&kid), &[m], None, None),
            Err(EvidenceError::Kid(w)) if w.contains("published kid")
        ));
        assert!(matches!(
            check_report_against_key(&report, &jwk, Some(&kid), &[m], Some("asked-for"), None),
            Err(EvidenceError::Kid(w)) if w.contains("which was asked for")
        ));
        // Compared last: a report that breaks the measurement and is asked
        // for another kid is refused on its measurement.
        assert!(matches!(
            check_report_against_key(&report, &jwk, Some(&kid), &[[0u8; 48]], Some("asked-for"), None),
            Err(EvidenceError::Measurement(_))
        ));
    }

    fn document(change: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
        let v = &fixture()["accepted"][0];
        let mut doc = serde_json::json!({
            "binding": BINDING,
            "tee_type": "SEV_SNP",
            "report": b64url_encode(REPORT),
            "vcek": b64url_encode(VCEK),
            "cert_chain": String::from_utf8(CHAIN.to_vec()).expect("PEM text"),
            "jwk": v["jwk"],
            "kid": v["kid"],
        });
        change(&mut doc);
        serde_json::to_vec(&doc).expect("JSON")
    }

    #[test]
    fn the_evidence_document_is_read_strictly() {
        let m: [u8; 48] = REPORT[0x90..0xC0].try_into().expect("48 bytes");
        let says = |doc: Vec<u8>, what: &str| match verify_signer_evidence(&doc, &[m], None, None, when()) {
            Err(EvidenceError::Malformed(why)) => assert!(why.contains(what), "{what}: {why}"),
            other => panic!("{what}: {other:?}"),
        };
        says(document(|d| d["binding"] = serde_json::json!("occam/result-signer/v2")), "unknown binding");
        says(document(|d| d["tee_type"] = serde_json::json!("TDX")), "only SEV_SNP");
        says(document(|d| d["vcek"] = serde_json::Value::Null), "no VCEK");
        says(document(|d| d["cert_chain"] = serde_json::json!("")), "no certificate chain");
        says(document(|d| d["report"] = serde_json::json!("not base64url!")), "report is not base64url");
        // The real report goes through every AMD check and is refused at its
        // binding: it was not requested over this key.
        assert!(matches!(
            verify_signer_evidence(&document(|_| {}), &[m], None, None, when()),
            Err(EvidenceError::Binding(_))
        ));
        assert!(matches!(
            verify_signer_evidence(&document(|_| {}), &[], None, None, when()),
            Err(EvidenceError::Measurement(_))
        ));
    }
}
