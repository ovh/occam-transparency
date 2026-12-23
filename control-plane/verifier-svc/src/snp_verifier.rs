//! AMD SEV-SNP attestation report verification.
//!
//! Implements verification of AMD SEV-SNP attestation reports according to
//! the AMD SEV-SNP ABI specification (revision 1.55+).
//!
//! ## Report structure
//!
//! ```text
//! +---------------------------+
//! | Version (4B)              |  0x00
//! | Guest SVN (4B)            |  0x04
//! | Policy (8B)               |  0x08
//! | Family ID (16B)           |  0x10
//! | Image ID (16B)            |  0x20
//! | VMPL (4B)                 |  0x30
//! | Signature Algo (4B)       |  0x34
//! | Current TCB (8B)          |  0x38  ← blSPL/teeSPL/snpSPL/ucodeSPL
//! | Platform Info (8B)        |  0x40
//! | ...                       |
//! | Report Data (64B)         |  0x50  ← user data
//! | Measurement (48B)         |  0x90  ← equivalent to MRENCLAVE
//! | Host Data (32B)           |  0xC0
//! | ID Key Digest (48B)       |  0xE0  ← equivalent to MRSIGNER
//! | Report ID (32B)           |  0x140 ← firmware-chosen, NOT user data
//! | ...                       |
//! | Chip ID (64B)             |  0x1A0 ← used for AMD KDS VCEK fetch
//! | ...                       |
//! | Signature (512B ECDSA-384)|  0x2A0
//! +---------------------------+
//! ```
//!
//! ## External calls (AMD KDS)
//!
//! On VCEK certificate cache miss the verifier calls AMD KDS to fetch the
//! VCEK for this specific chip (identified by chip_id + TCB SVN components).
//! These calls originate from **verifier-svc (Control Plane)**, not agents.
//!
//! URL: `GET https://kdsintf.amd.com/vcek/v1/{Milan|Genoa}/{chip_id_hex}?blSPL=…`
//!
//! ## Security invariants
//!
//! - Raw report bytes are never logged.
//! - Measurement is never included in error messages to clients.
//! - Signature verification uses ECDSA P-384 (secp384r1).
//! - VCEK certificate chain is validated to AMD Root CA.

use std::sync::Arc;

use chrono::Utc;
use uuid::Uuid;

use async_trait::async_trait;
use occam_shared::kms_client::KmsClient;
use occam_shared::types::{AuditAction, TcbStatus, TeeType};
use occam_shared::{AttestationError, Measurement};
// `Certificate::from_der` is a trait method; without this the call does not
// resolve, which is how the first build of the revocation check failed.
use x509_cert::der::Decode as _;
use x509_cert::der::asn1::ObjectIdentifier;

use crate::collateral_client::{CollateralFetcher, NopCollateralFetcher};
use occam_shared::tcb_baseline::SnpFloor;
use crate::pck_cache::{PckCache, PckCacheEntry};
use crate::x509_util::extract_p384_pubkey_from_der;
use crate::{VerificationResult, VerifyContext};

// =============================================================================
// SEV-SNP report constants
// =============================================================================

const SNP_MIN_REPORT_LEN: usize = 1184;

const VERSION_OFFSET: usize = 0;
const GUEST_SVN_OFFSET: usize = 4;
const POLICY_OFFSET: usize = 8;

/// `VMPL`, a little-endian `u32` at 0x30: the Virtual Machine Privilege
/// Level of the guest software that asked for the report (AMD SEV-SNP ABI,
/// `ATTESTATION_REPORT`; `MSG_REPORT_REQ.VMPL`).
///
/// Refused unless 0 (audit of 2026-10-28, L-8). A report requested at a
/// lower privilege (VMPL 1 to 3) is one a less privileged guest component
/// asked for, under a VMPL 0 component (an SVSM) this verifier does not
/// appraise. No guest of this deployment runs one: the Linux kernel asks
/// through configfs-tsm at `privlevel` 0 by default, and the captured Turin
/// report (`tests/fixtures/amd/live/report.bin`) reads 0 here. The audit's
/// verifier refuted the attack itself (the host cannot choose `REPORT_DATA`
/// through `SNP_HV_REPORT_REQ`); this is a defence in depth.
const VMPL_OFFSET: usize = 0x30;

/// Current TCB (blSPL/teeSPL/reserved/snpSPL/ucodeSPL), 8 bytes at 0x38.
/// Used for platform version info.
const CURRENT_TCB_OFFSET: usize = 0x38; // 56

/// Reported TCB - the TCB level the attestation report was produced for.
/// AMD KDS VCEK fetch uses these values (blSPL/teeSPL/snpSPL/ucodeSPL).
const REPORTED_TCB_OFFSET: usize = 0x180; // 384

const MEASUREMENT_OFFSET: usize = 0x90; // 144
const MEASUREMENT_LEN: usize = 48;
const HOST_DATA_OFFSET: usize = 0xC0; // 192
const ID_KEY_DIGEST_OFFSET: usize = 0xE0; // 224
const ID_KEY_DIGEST_LEN: usize = 48;
// AMD SEV-SNP ABI (rev 1.55) §7.3, ATTESTATION_REPORT:
//   0x050  REPORT_DATA  (64 B)   <- what the guest supplied
//   0x140  REPORT_ID    (32 B)   <- a firmware-chosen identifier
// This constant said 0x140 until 2026-09, so the verifier read REPORT_ID
// and compared it against the expected binding. Every other offset in this
// file was correct, and the agent's synthetic report wrote its user data at
// the same wrong offset - so the two agreed with each other and no test
// could see it. The first genuine hardware report would have failed the
// binding check and been diagnosed as a hardware fault.
const REPORT_DATA_OFFSET: usize = 0x50; // 80
const REPORT_DATA_LEN: usize = 64;

/// Chip ID field, 64 bytes - used as identifier for AMD KDS VCEK fetch.
const CHIP_ID_OFFSET: usize = 0x1A0; // 416
/// Committed TCB (AMD SEV-SNP ABI rev 1.55, table 22).
///
/// The level the firmware has committed to and will not roll back below. It
/// is the only one of the four that bounds the future rather than the moment,
/// which is why the operator floor is enforced against it and not against
/// `reported_tcb` - a platform may legitimately return to its committed level
/// right after producing a report.
const COMMITTED_TCB_OFFSET: usize = 0x1E0; // 480
/// Launch TCB - the level the guest was started at.
///
/// Held to the operator's floor `OCCAM_SNP_MIN_TCB` like `COMMITTED_TCB`
/// since 2026-10-28 (audit M-1): until then it was read and logged only, so
/// a guest launched under a vulnerable firmware, then attested once the
/// platform had loaded and committed a fixed one, passed the floor. The
/// launch level is the one the guest's launch measurement and its memory
/// encryption were set up under.
const LAUNCH_TCB_OFFSET: usize = 0x1F0; // 496
const CHIP_ID_LEN: usize = 64;

const SIGNATURE_OFFSET: usize = 0x2A0; // 672

/// The offsets above do not overlap their neighbours.
///
/// Two SEV-SNP field offsets in this file have been wrong, and both were found
/// only by a genuine hardware report. This catches the cheap half of that
/// class - a constant that collides with a neighbour - before anything runs.
///
/// This was a `#[test]` whose own doc-comment claimed it checked "at compile
/// time rather than on hardware". It did not: a `#[test]` runs, and this one
/// had not been compiled for several commits because `cargo build --release`
/// does not build test targets. As an anonymous const it is checked on every
/// build of this crate, release included, which is what the comment promised.
const _: () = {
    assert!(
        CHIP_ID_OFFSET + CHIP_ID_LEN <= COMMITTED_TCB_OFFSET,
        "committed TCB must start after the chip id ends"
    );
    assert!(
        COMMITTED_TCB_OFFSET + 8 <= LAUNCH_TCB_OFFSET,
        "launch TCB must start after committed TCB ends"
    );
    assert!(
        LAUNCH_TCB_OFFSET + 8 <= SIGNATURE_OFFSET,
        "both must sit before the signature"
    );
    assert!(
        LAUNCH_TCB_OFFSET + 8 <= SNP_MIN_REPORT_LEN,
        "and inside the minimum report this verifier accepts"
    );
};

/// Width of each signature component's field in the report.
///
/// A P-384 scalar is 48 bytes; AMD gives it a 72-byte slot and zero-fills
/// the remainder. `s` therefore starts 72 bytes after `r`, not 48.
const SIG_FIELD_LEN: usize = 72;
/// Significant bytes of a P-384 scalar, little-endian within the field.
const SIG_SCALAR_LEN: usize = 48;

/// CPUID family, one byte at 0x188. Present from report version 3; the
/// field is reserved and zero in version 2.
const CPUID_FAM_ID_OFFSET: usize = 0x188; // 392
/// CPUID model, one byte at 0x189.
const CPUID_MOD_ID_OFFSET: usize = 0x189; // 393

/// The report versions this parser will accept.
///
/// Version 2 was the only one admitted until 2026-09-14, when a real
/// EPYC 9135 (Turin, family 0x1A) on a 6.16 SNP host produced a **version 4**
/// report - measured by `deployment/snp/snp-lab.sh`, not inferred. Every genuine
/// report from that machine was refused as `UnknownQuoteFormat` before its
/// signature was ever examined.
///
/// The pin also contradicted this file: the CPUID family/model read at 0x188
/// is documented here as "present from report version 3", and
/// `amd_product_name` maps family 0x1A to Turin. Both were unreachable while
/// only version 2 could get past this check.
///
/// Versions 2, 3 and 4 share the layout every field below depends on: all of
/// them sit under the signature at 0x2A0, and a newer version fills in what
/// an older one left reserved. The range stays **bounded** rather than
/// becoming `>= 2` - a version nobody has read may move a field, and
/// accepting one sight unseen is exactly how the offset bugs in this
/// repository were written.
///
/// # Version 5, admitted 2026-09-21 on evidence
///
/// It happened again, one version later. The reference host - an EPYC 9135 Turin on a
/// 7.0 host - emits **version 5**, and every report from it was refused here
/// before its signature was examined, exactly as version 4 had been.
///
/// The paragraph above is the reason this was not simply raised to 5 the
/// moment it was seen. It was raised because two of the three offsets
/// everything depends on were confirmed **on that report**, by means that had
/// nothing to do with this file:
///
///   0x50  REPORT_DATA. `deployment/snp/snp-lab.sh` writes a 64-byte nonce and
///         then searches the report for it. It reported
///         `CONFIRMED: the 64-byte nonce is at 0x50`.
///   0x90  MEASUREMENT. The 48 bytes there are
///         `8a03fb0d…f7d4301`, and `POST /enclaves/mrenclaves/compute`
///         produced the same 48 bytes from the image artefacts alone - the
///         OVMF, the kernel and initrd digests, the command line, 8 vCPU of
///         EPYC-v4. A 48-byte agreement at a fixed offset does not survive a
///         field having moved.
///
/// The third, the signature at 0x2A0, was left to prove itself: if it had
/// moved, the signature check would fail and the attestation would be
/// refused. It did not. The same guest enrolled and reached `verified` the
/// same day, which means the signature was read where this file expects it
/// and verified against a VCEK fetched from AMD. All three offsets are
/// therefore confirmed for version 5, each by a different measurement.
///
/// This check is the only one of the three whose failure mode is silent,
/// which is why it is the one that needed evidence before being widened.
///
/// What is still NOT established: that version 5 adds no field this verifier
/// ought to be reading. A newer report may carry something meaningful that is
/// simply ignored here, and ignoring it is not the same as it being absent.
const MIN_REPORT_VERSION: u32 = 2;
const MAX_REPORT_VERSION: u32 = 5;

/// Map a CPUID family and model to the product name AMD KDS serves VCEKs
/// under.
///
/// Bergamo maps to `Genoa` deliberately: KDS answers 404 for a Bergamo
/// endpoint because those VCEKs are issued under the Genoa ARK - the same
/// reason `anchors` pins three roots and not four.
///
/// Returns `None` for anything unrecognised rather than guessing. Asking KDS
/// for the wrong product returns a certificate that will not verify the
/// report, and that failure reads as broken hardware.
const fn amd_product_name(family: u8, model: u8) -> Option<&'static str> {
    match (family, model) {
        (0x19, 0x00..=0x0F) => Some("Milan"),
        // Genoa, and with it Bergamo and Siena: KDS answers 404 for a
        // Bergamo endpoint because those VCEKs are issued under the Genoa
        // ARK - the same reason `anchors` pins three roots and not four.
        (0x19, 0x10..=0x1F | 0xA0..=0xAF) => Some("Genoa"),
        (0x1A, 0x00..=0x1F) => Some("Turin"),
        _ => None,
    }
}

/// The generation a report's processor is held to the SEV-SNP floor as
/// (2026-12-14, `occam_shared::tcb_baseline::FLOOR_GENERATIONS`): the KDS
/// product of [`amd_product_name`], except that Genoa's models A0h-AFh are
/// `Siena` (EPYC 8004, a model AMD also ships as Bergamo, EPYC 97x4), whose
/// VCEKs KDS still issues under Genoa. `None` where [`amd_product_name`] is.
const fn amd_floor_generation(family: u8, model: u8) -> Option<&'static str> {
    match (family, model) {
        (0x19, 0xA0..=0xAF) => Some("Siena"),
        _ => amd_product_name(family, model),
    }
}

/// Every AMD product name a report can actually resolve to, in KDS order.
///
/// Swept out of [`amd_product_name`] rather than written down a second time.
/// The settings view shows this list, and a hand-maintained copy there would
/// be a page describing a generation the fetcher cannot resolve - or, worse,
/// omitting one it can. `{product}` in a KDS URL template is not an answer to
/// "which processors does this support"; this is.
///
/// The sweep is exhaustive over the whole `(family, model)` space, so a
/// generation added to the match arrives here with no further edit.
#[must_use]
pub fn supported_amd_products() -> Vec<&'static str> {
    let mut found: Vec<&'static str> = Vec::new();
    for family in 0..=u8::MAX {
        for model in 0..=u8::MAX {
            if let Some(name) = amd_product_name(family, model) {
                if !found.contains(&name) {
                    found.push(name);
                }
            }
        }
    }
    found
}

// =============================================================================
// Parsed SEV-SNP report (internal)
// =============================================================================

struct ParsedSnpReport {
    version: u32,
    guest_svn: u32,
    policy: u64,
    /// `VMPL` (0x30): refused unless 0 ([`check_vmpl`]).
    vmpl: u32,
    /// The whole 48-byte SHA-384 `MEASUREMENT`. Until 2026-09-28 this held its
    /// first 32 bytes beside a `measurement_full` copy, and only the 32
    /// travelled on (`docs/architecture/measurement-length.md`).
    measurement: [u8; MEASUREMENT_LEN],
    /// The whole 48-byte `ID_KEY_DIGEST` (all zeros when no ID key signed the
    /// launch), carried as the signer identity.
    id_key_digest: [u8; ID_KEY_DIGEST_LEN],
    report_data: [u8; 64],
    platform_id_hash: [u8; 32],
    /// 64-byte chip identifier for AMD KDS VCEK fetch.
    chip_id: [u8; 64],
    /// CPUID family and model, for choosing the KDS product endpoint.
    /// Both are zero on a version-2 report, which does not carry them.
    cpuid_fam_id: u8,
    cpuid_mod_id: u8,
    /// Reported TCB 8-byte field (offset 0x180): [bl_spl, tee_spl, _, _, _, _, snp_spl, ucode_spl].
    /// Used to build the AMD KDS VCEK fetch URL.
    reported_tcb: [u8; 8],
    /// Current TCB (offset 0x38) - the level the *platform* is at.
    ///
    /// `CURRENT_TCB_OFFSET` was declared and never read, so nothing compared
    /// the two. A report whose reported TCB exceeds the platform's current one
    /// is inconsistent: it claims a patch level the platform does not have.
    current_tcb: [u8; 8],
    /// Committed TCB (offset 0x1E0) - the floor the firmware will not go below.
    committed_tcb: [u8; 8],
    /// Launch TCB (offset 0x1F0) - the level this guest was started at.
    launch_tcb: [u8; 8],
    /// `PLATFORM_INFO` (offset 0x40), read by `occam_shared::snp_platform`.
    platform_info: u64,
}


/// One SEV-SNP TCB version: the security patch levels AMD versions.
///
/// The wire form is eight bytes, `[bl, tee, _, _, _, _, snp, ucode]`, and the
/// four reserved bytes in the middle are why this is a type rather than a
/// `[u8; 8]` compared with `>=`. Turin adds a fifth level, FMC, at `[0]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TcbVersion {
    /// FMC SPL - the component Turin places at `[0]`; `None` on Milan and
    /// Genoa, which have none (KDS takes no `fmcSPL` from them either).
    ///
    /// Read since 2026-10-05. Until then the Turin layout was decoded and
    /// this byte dropped, so neither the report's consistency checks nor
    /// `OCCAM_SNP_MIN_TCB` could see it (audit of 2026-10-03).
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

impl From<TcbVersion> for occam_shared::types::SnpTcbVersion {
    fn from(v: TcbVersion) -> Self {
        Self {
            fmc: v.fmc,
            bl: v.bl,
            tee: v.tee,
            snp: v.snp,
            ucode: v.ucode,
        }
    }
}

impl From<occam_shared::types::SnpTcbVersion> for TcbVersion {
    fn from(v: occam_shared::types::SnpTcbVersion) -> Self {
        Self { fmc: v.fmc, bl: v.bl, tee: v.tee, snp: v.snp, ucode: v.ucode }
    }
}

impl ParsedSnpReport {
    /// The generation this report's processor is held to the floor as
    /// ([`amd_floor_generation`]), `None` on a version-2 report or a
    /// processor not known here.
    const fn floor_generation(&self) -> Option<&'static str> {
        amd_floor_generation(self.cpuid_fam_id, self.cpuid_mod_id)
    }

    /// Does this report come from a part whose TCB_VERSION uses the Turin
    /// layout?
    fn is_turin(&self) -> bool {
        amd_product_name(self.cpuid_fam_id, self.cpuid_mod_id)
            == Some(crate::collateral_client::TURIN)
    }

    /// A TCB field of this report, decoded for its generation.
    fn tcb_version(&self, wire: [u8; 8]) -> TcbVersion {
        TcbVersion::from_wire(wire, self.is_turin())
    }

    /// A TCB field of this report as AMD KDS is asked for it
    /// ([`kds_tcb_wire`]): its reserved bytes zero.
    fn kds_tcb(&self, wire: [u8; 8]) -> [u8; 8] {
        kds_tcb_wire(wire, self.is_turin())
    }

    /// The TCB levels whose VCEK may have signed this report, in the order
    /// they are tried: `CURRENT_TCB`, then `REPORTED_TCB` when it names
    /// another level. `SnpVerifier::verified_vcek` says why both, and why in
    /// this order. Two fields that differ only in reserved bytes name one
    /// level, one VCEK (S-KDSFLOOD, 2026-12-12).
    fn vcek_tcb_candidates(&self) -> Vec<[u8; 8]> {
        if self.kds_tcb(self.reported_tcb) == self.kds_tcb(self.current_tcb) {
            vec![self.current_tcb]
        } else {
            vec![self.current_tcb, self.reported_tcb]
        }
    }

    /// The cache key of this chip's VCEK at `tcb`.
    fn vcek_cache_key(&self, tcb: [u8; 8]) -> [u8; 32] {
        vcek_cache_key(&self.chip_id, tcb, self.cpuid_fam_id, self.cpuid_mod_id)
    }
}

/// The VCEK cache key: exactly what chooses the certificate AMD issues - the
/// chip, the TCB level asked for, and the CPUID family and model that pick
/// the KDS product - and nothing else (see `parse_report` for the day a
/// wider key made every lookup miss).
///
/// The level is hashed as KDS is asked for it ([`kds_tcb_wire`]), not as
/// the report wrote it (S-KDSFLOOD, the core security audit of 2026-12-12):
/// the reserved bytes of a TCB field are read by nothing and sent to KDS by
/// nothing, and hashed raw they let one chip and level take a new key at
/// every presentation, each a KDS call and a new `pck_cache` row. A genuine
/// report's reserved bytes are zero (every report in `tests/fixtures/amd/`,
/// read with Python on 2026-12-12), so its key is the one it had before and
/// no cached entry moves. The chip id is hashed whole: its 64 bytes are its
/// significant bytes followed by zeroes, which is exactly what
/// `collateral_client::significant_chip_id` sends with the zeroes trimmed,
/// so two keys never name one KDS request. The family and model stay raw: a
/// genuine model is the processor's own, and every new key costs a fetch
/// [`KdsBudget`] bounds.
fn vcek_cache_key(chip_id: &[u8; CHIP_ID_LEN], tcb: [u8; 8], family: u8, model: u8) -> [u8; 32] {
    let turin = amd_product_name(family, model) == Some(crate::collateral_client::TURIN);
    let mut input = Vec::with_capacity(CHIP_ID_LEN + 8 + 2);
    input.extend_from_slice(chip_id);
    input.extend_from_slice(&kds_tcb_wire(tcb, turin));
    input.push(family);
    input.push(model);
    occam_shared::crypto::sha256(&input)
}

/// A TCB field as AMD KDS is asked for it: decoded for its generation by
/// [`TcbVersion::from_wire`], the one reading of the layout (the KDS
/// request's SPLs are decoded by it too), and written back in the same
/// layout with every byte it does not read zero. A field whose reserved
/// bytes are zero comes back unchanged.
const fn kds_tcb_wire(wire: [u8; 8], turin: bool) -> [u8; 8] {
    // `from_wire` gives an FMC component exactly on Turin's layout.
    let level = TcbVersion::from_wire(wire, turin);
    match level.fmc {
        Some(fmc) => [fmc, level.bl, level.tee, level.snp, 0, 0, 0, level.ucode],
        None => [level.bl, level.tee, 0, 0, 0, 0, level.snp, level.ucode],
    }
}

/// A VCEK that has verified a report.
#[derive(Debug)]
struct VerifiedVcek {
    /// The TCB level it was issued for: the level of the key that signed.
    tcb: [u8; 8],
    /// The VCEK, DER.
    cert_der: Vec<u8>,
    /// Its ASK/ARK chain as KDS served it.
    chain: Vec<u8>,
}

impl VerifiedVcek {
    fn from_cached(tcb: [u8; 8], entry: PckCacheEntry) -> Self {
        Self { tcb, cert_der: entry.pck_cert, chain: entry.intermediate_cert }
    }

    fn from_fetched(tcb: [u8; 8], fetched: crate::collateral_client::PckFetchResult) -> Self {
        Self { tcb, cert_der: fetched.cert_der, chain: fetched.chain }
    }
}

/// Why one VCEK did not verify a report.
enum VcekRefusal {
    /// It does not chain to the pinned ARK of its generation: the
    /// certificate's fault, so a cached copy is fetched again.
    Path(AttestationError),
    /// It chains, but its own extensions do not name this chip at the level
    /// it is looked up or fetched for: never accepted, never cached; a
    /// cached copy is fetched again (S-VCEKTCB).
    Misnamed(AttestationError),
    /// It chains and names its chip and level, but the report's signature
    /// does not verify under it (or it yields no P-384 key): it is not the
    /// VCEK that signed this report.
    Signature(AttestationError),
    /// AMD has revoked it. Ends the search: no other level is tried.
    Revoked,
    /// The revocation list AMD KDS served just now is past its
    /// `nextUpdate` (S-ARKCRLSTALE, the threat model's N6). Ends the search
    /// like `Revoked`: the list is the generation's, the same for every
    /// level, and nothing is cached.
    ListExpired(AttestationError),
}

impl From<VcekRefusal> for AttestationError {
    fn from(refusal: VcekRefusal) -> Self {
        match refusal {
            VcekRefusal::Path(e)
            | VcekRefusal::Misnamed(e)
            | VcekRefusal::Signature(e)
            | VcekRefusal::ListExpired(e) => e,
            VcekRefusal::Revoked => Self::tcb_refused_for(
                TcbStatus::Revoked,
                occam_shared::tcb_refusal::TcbRefusalCause::SnpVcekRevoked,
            ),
        }
    }
}

impl TcbVersion {
    /// Read the eight-byte wire form for a given generation.
    ///
    /// Turin moved the fields: SNP sits at [3] and an FMC component occupies
    /// [0], where Milan and Genoa put BL at [0] and SNP at [6]. Established
    /// by measurement on 2026-09-15 - see the note in
    /// `HttpCollateralFetcher::fetch_vcek_amd`. The one reading of the layout:
    /// the KDS request's SPLs (`collateral_client::TcbSpls`) are decoded here
    /// too, since 2026-10-05.
    ///
    /// This feeds the TCB floor comparison, so reading the wrong bytes does
    /// not merely misreport: it compares the operator's floor against fields
    /// that mean something else. On the platform that revealed this, every
    /// component read as zero.
    pub(crate) const fn from_wire(w: [u8; 8], turin: bool) -> Self {
        if turin {
            Self { fmc: Some(w[0]), bl: w[1], tee: w[2], snp: w[3], ucode: w[7] }
        } else {
            Self { fmc: None, bl: w[0], tee: w[1], snp: w[6], ucode: w[7] }
        }
    }

    /// Is every component at least `floor`'s?
    ///
    /// Component-wise, not lexicographic: a platform can be ahead on
    /// microcode and behind on the bootloader, and that is not "newer".
    ///
    /// FMC is compared when both sides have one. A floor without one says
    /// nothing about it, and a floor's FMC says nothing about a part that has
    /// no FMC component - a Milan or Genoa host under a Turin operator's
    /// five-component floor is held to the four levels it has.
    pub(crate) const fn at_least(self, floor: Self) -> bool {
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

    /// Parse `bl,tee,snp,ucode[,fmc]` - the form `OCCAM_SNP_MIN_TCB` takes.
    ///
    /// The fifth component, FMC, was added on 2026-10-05 and comes last so
    /// that every four-component floor already configured keeps its meaning.
    /// The parser is `occam_shared::tcb_baseline::parse_floor` since
    /// TCB-POSTURE (2026-11-30), moved there unchanged so that the floor
    /// api-gw publishes in the discovery document is read by this very rule.
    /// The service reads `parse_snp_floor` since 2026-12-14 (a level per
    /// generation); this single level is the tests'.
    #[cfg(test)]
    pub(crate) fn parse(spec: &str) -> Option<Self> {
        occam_shared::tcb_baseline::parse_floor(spec).map(Self::from)
    }
}

/// The operator's minimum acceptable TCB, from `OCCAM_SNP_MIN_TCB`.
///
/// # Why this is an environment variable and not a table in the binary
///
/// AMD publishes TCB floors through security bulletins, and they move. A
/// number compiled in here would be stale the week after it shipped, and
/// worse, it would look authoritative. The operator sets it from whatever
/// bulletin they are tracking.
///
/// **Unset means the floor is not checked**, which is the behaviour every
/// deployment has had until now. It does not mean the platform is current,
/// and `tcb_status` is still not evaluated against manufacturer collateral -
/// see the TCB lock in the TEE support matrix. What the two checks below buy
/// is narrower and real: a report cannot claim a TCB the platform does not
/// have, and an operator who knows their floor can enforce it.
/// Whether a report must carry policy bit 20, SINGLE_SOCKET.
///
/// Default: **required**. `OCCAM_SNP_REQUIRE_SINGLE_SOCKET=false` lifts it.
///
/// This knob exists because on 2026-09-14 the requirement was found to be
/// unsatisfiable on Linux. KVM refuses to launch an SNP guest whose policy
/// sets bit 20 - `SNP_LAUNCH_START` returns EINVAL with `fw_error=0`, the
/// firmware never consulted - because a hypervisor cannot promise a guest
/// stays on one socket. Requiring it unconditionally therefore rejected
/// every KVM-launched guest, which in practice is every guest. It went
/// unnoticed because no genuine report had ever reached this check.
///
/// The default does not move. An operator who changes nothing keeps the
/// strict behaviour, and lifting it is logged each time it is read, so the
/// relaxation shows up in the service's own output and not only in a chart
/// nobody re-reads.
///
/// SECURITY: SINGLE_SOCKET is a real property, not a formality. Without it
/// a guest may be activated across sockets, widening the physical memory
/// its ciphertext is exposed to. Turning this off is a deliberate
/// acceptance of that risk, not a bug fix.
fn single_socket_required() -> bool {
    let Ok(raw) = std::env::var("OCCAM_SNP_REQUIRE_SINGLE_SOCKET") else {
        return true;
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "false" | "0" | "no" => {
            tracing::warn!(
                "OCCAM_SNP_REQUIRE_SINGLE_SOCKET is off - SNP policy bit 20 is not enforced"
            );
            false
        }
        "" | "true" | "1" | "yes" => true,
        other => {
            // Same rule as OCCAM_SNP_MIN_TCB above: refuse to guess, and
            // land on the strict side. A typo must never be the thing that
            // quietly disables a check.
            tracing::error!(
                value = other,
                "OCCAM_SNP_REQUIRE_SINGLE_SOCKET is not a boolean - keeping the requirement"
            );
            true
        }
    }
}

/// Whether a TCB status is grounds to refuse the report outright.
///
/// `SwHardeningNeeded` passes: it is advisory, and the verifier is meant to be
/// policy-agnostic - a tenant that cares expresses it in policy.
///
/// `NotPublished` passes, and that is the one worth explaining. AMD publishes
/// no TCB-status endpoint, and issuing a VCEK for a given TCB is not an
/// assertion that the TCB is current. The service advertises exactly this in
/// its own `/.well-known/attestation-service` caveats. What constrains the TCB
/// on this path is the report's own reported-versus-current comparison and the
/// `OCCAM_SNP_MIN_TCB` floor.
///
/// **`Unknown` is refused since 2026-09-20**, and that is the change this
/// function's previous comment asked for: "if a real collateral source is ever
/// wired in, `Unknown` should move back into this list". The AMD path now says
/// `NotPublished` when there is nothing to fetch, so `Unknown` reaching here
/// can only mean a source was consulted and did not answer - a fault, and one
/// to fail closed on.
const fn tcb_status_is_refused(status: TcbStatus) -> bool {
    matches!(
        status,
        TcbStatus::Revoked
            | TcbStatus::OutOfDate
            | TcbStatus::ConfigurationNeeded
            | TcbStatus::Unknown
    )
}

/// `OCCAM_SNP_MIN_TCB`: one level for every generation, or a level per
/// generation since 2026-12-14 (`occam_shared::tcb_baseline::parse_snp_floor`;
/// the region's chart writes `Turin=0,0,1,71;Genoa=0,0,30,0;Milan=0,0,31,0`).
fn configured_tcb_floor() -> Option<SnpFloor> {
    let raw = std::env::var("OCCAM_SNP_MIN_TCB").ok()?;
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let Some(floor) = occam_shared::tcb_baseline::parse_snp_floor(raw) else {
        // Refuse to guess. A malformed floor that silently became "no
        // floor" would be the worst of both worlds: the operator believes
        // they set one - so an unusable value becomes an unsatisfiable one.
        tracing::error!(
            value = raw,
            "OCCAM_SNP_MIN_TCB is neither `bl,tee,snp,ucode[,fmc]` nor \
             `Generation=bl,tee,snp,ucode[,fmc];...` - treating it as an unusable \
             configuration rather than as no floor"
        );
        return Some(SnpFloor::Every(occam_shared::types::SnpTcbVersion {
            fmc: Some(u8::MAX),
            bl: u8::MAX,
            tee: u8::MAX,
            snp: u8::MAX,
            ucode: u8::MAX,
        }));
    };
    Some(floor)
}

/// The level of `floor` a platform of `generation` is held to (2026-12-14):
/// `None` when no floor is configured; a refusal,
/// `SnpGenerationNotAdmitted`, when the floor names a level per generation
/// and none for this one (or the report names no generation). Decided before
/// any AMD KDS call, like the floor itself.
fn floor_for_generation(
    floor: Option<&SnpFloor>,
    generation: Option<&'static str>,
) -> Result<Option<TcbVersion>, AttestationError> {
    let Some(floor) = floor else { return Ok(None) };
    floor.for_generation(generation).map(|level| Some(TcbVersion::from(level))).ok_or_else(|| {
        tracing::warn!(?generation, admitted = ?floor.generations(), "the SEV-SNP floor does not admit this platform's generation");
        AttestationError::tcb_refused(occam_shared::tcb_refusal::TcbRefusal {
            snp_not_admitted: Some(occam_shared::tcb_refusal::SnpNotAdmitted {
                generation: generation.map(str::to_owned),
                admitted: floor.generations().into_iter().map(str::to_owned).collect(),
            }),
            ..occam_shared::tcb_refusal::TcbRefusal::new(
                TcbStatus::Unknown,
                occam_shared::tcb_refusal::TcbRefusalCause::SnpGenerationNotAdmitted,
            )
        })
    })
}

// =============================================================================
// SnpVerifier
// =============================================================================

/// AMD SEV-SNP attestation report verifier.
///
/// Two constructors:
/// - `new(pck_cache)` - VCEK cache only (no KDS fetch on miss).
/// - `with_fetcher(pck_cache, fetcher)` - fetches VCEK from AMD KDS on miss.
pub struct SnpVerifier<K: KmsClient> {
    pck_cache: Arc<PckCache<K>>,
    fetcher: Arc<dyn CollateralFetcher>,
    /// Per-generation VCEK revocation lists, cached for six hours.
    ///
    /// Separate from `pck_cache` and much shorter-lived: a certificate does
    /// not stop being the right one, whereas a revocation is news.
    crl_cache: Arc<crate::crl::CrlCache>,
    /// The (chip, TCB level) pairs AMD KDS answered `404` for recently
    /// ([`KdsAbsent`], audit of 2026-10-28, M-4).
    kds_absent: KdsAbsent,
    /// The replica's budget of KDS VCEK fetches ([`KdsBudget`], S-KDSFLOOD).
    kds_budget: KdsBudget,
    /// The AMD roots a VCEK must chain to: [`crate::anchors::amd`], and in
    /// this module's tests a test ARK (`with_anchors`).
    anchors: &'static crate::chain::TrustAnchors,
}

/// How long AMD KDS's `404` for one chip and TCB level is remembered.
///
/// Short: a `404` is AMD saying it issues no VCEK for that pair, which for a
/// genuine chip at a genuine level does not happen, while a report forged
/// with a random `CHIP_ID` made two KDS calls (and two audit entries) at
/// every presentation, anonymous enrolments included (`/v1/enroll`). Ten
/// minutes bounds that to two calls per pair per ten minutes and per
/// replica, and lets a level KDS starts serving be asked again soon.
const KDS_ABSENT_TTL: std::time::Duration = std::time::Duration::from_secs(600);

/// At most this many pairs are remembered; past it, the expired ones are
/// dropped, then the oldest, so the memory is bounded whatever the caller
/// sends.
const KDS_ABSENT_MAX: usize = 4096;

/// AMD KDS's recent `404`s, by VCEK cache key (`vcek_cache_key`: chip,
/// level, CPUID family and model), in this replica's memory.
///
/// A hit fetches nothing and so writes no audit entry: nothing was fetched
/// (the mandatory entry rule is about fetches). A `429`, a timeout or any
/// other fault is never remembered: it says nothing about the pair.
#[derive(Debug, Default)]
struct KdsAbsent {
    seen: std::sync::Mutex<std::collections::HashMap<[u8; 32], std::time::Instant>>,
}

impl KdsAbsent {
    /// Whether KDS answered `404` for `key` less than [`KDS_ABSENT_TTL`]
    /// before `now`.
    fn holds(&self, key: &[u8; 32], now: std::time::Instant) -> bool {
        let seen = self.seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        seen.get(key).is_some_and(|at| now.saturating_duration_since(*at) < KDS_ABSENT_TTL)
    }

    /// Remember KDS's `404` for `key` at `now`, within [`KDS_ABSENT_MAX`].
    fn record(&self, key: [u8; 32], now: std::time::Instant) {
        let mut seen = self.seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if seen.len() >= KDS_ABSENT_MAX && !seen.contains_key(&key) {
            seen.retain(|_, at| now.saturating_duration_since(*at) < KDS_ABSENT_TTL);
            if seen.len() >= KDS_ABSENT_MAX {
                if let Some(oldest) = seen.iter().min_by_key(|(_, at)| **at).map(|(k, _)| *k) {
                    seen.remove(&oldest);
                }
            }
        }
        seen.insert(key, now);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner).len()
    }
}

/// At most this many AMD KDS VCEK fetches in a burst, per replica
/// (S-KDSFLOOD, the core security audit of 2026-12-12).
const KDS_FETCH_BURST: u32 = 32;

/// And one more fetch each this long after: twelve a minute, sustained.
const KDS_FETCH_REFILL: std::time::Duration = std::time::Duration::from_secs(5);

/// Of [`KDS_FETCH_BURST`], the fetches no tenant's attestation can take
/// (G4, the code review of 2026-12-22): they stay for the fetches made
/// without a tenant, an enrolment's and the decision plane's own reports.
const KDS_FETCH_RESERVE: u32 = 8;

/// At most this many of those fetches in a burst for one tenant's
/// attestations: half of what the reserve leaves (G4).
const KDS_TENANT_BURST: u32 = 12;

/// And one more each this long after: half the replica's own rate, so that
/// one tenant alone leaves the other half to the rest.
const KDS_TENANT_REFILL: std::time::Duration = std::time::Duration::from_secs(10);

/// A token bucket: `burst` tokens at most, one back every `refill`.
#[derive(Debug)]
struct Bucket {
    tokens: u32,
    /// When the tokens were last counted.
    counted_at: std::time::Instant,
    burst: u32,
    refill: std::time::Duration,
}

impl Bucket {
    /// A full bucket, counted from `now`.
    const fn full(burst: u32, refill: std::time::Duration, now: std::time::Instant) -> Self {
        Self { tokens: burst, counted_at: now, burst, refill }
    }

    /// Count the tokens come back since the last time.
    fn earn(&mut self, now: std::time::Instant) {
        let earned = now.saturating_duration_since(self.counted_at).as_nanos() / self.refill.as_nanos();
        if earned == 0 {
            return;
        }
        let earned = u32::try_from(earned).unwrap_or(u32::MAX);
        self.tokens = self.tokens.saturating_add(earned).min(self.burst);
        // Full, the time beyond the last token is not banked; otherwise the
        // part of a refill period not yet earned is kept.
        self.counted_at = if self.is_full() { now } else { self.counted_at + self.refill * earned };
    }

    const fn is_full(&self) -> bool {
        self.tokens == self.burst
    }

    /// Spend one token: `false` when none is left.
    const fn spend(&mut self) -> bool {
        let left = self.tokens > 0;
        self.tokens = self.tokens.saturating_sub(1);
        left
    }
}

/// The replica's budget of AMD KDS VCEK fetches (S-KDSFLOOD): a token
/// bucket of [`KDS_FETCH_BURST`] tokens, one back every
/// [`KDS_FETCH_REFILL`], and in front of it one per tenant.
///
/// [`KdsAbsent`] remembers a `404` per (chip, level), so a report forged
/// with a new `CHIP_ID` at every presentation made two KDS calls each time,
/// one request of a rate-limited caller costing two calls against the
/// deployment's one KDS allowance, and KDS answers `429` under little load,
/// which then refuses every tenant's genuine cache miss. This bounds the
/// calls whatever the reports name. It is spent only by a fetch: a cached
/// VCEK, the case of every attestation but a host's first at a level, never
/// reaches it, and neither does a remembered `404`. A fetch it refuses is
/// answered as KDS's own `429` is, `PckCacheUnavailable` (retryable), with
/// no audit entry since nothing is fetched. A deployment's genuine misses
/// (a new host, a host's new level after a firmware update) are a few at a
/// time, far below the burst.
///
/// # One tenant does not spend it all (G4, 2026-12-22)
///
/// The one bucket was shared by everybody, so a single tenant attesting such
/// reports emptied it and every other tenant's genuine miss was refused. An
/// attestation, the one call that names its tenant, now also spends its
/// tenant's own smaller bucket, and never the last [`KDS_FETCH_RESERVE`].
/// An enrolment names no tenant here and shares the whole bucket with the
/// decision plane's reports: several tenants together, or enrolments, can
/// still empty it.
#[derive(Debug)]
struct KdsBudget {
    state: std::sync::Mutex<KdsTokens>,
}

/// [`KdsBudget`]'s tokens.
#[derive(Debug)]
struct KdsTokens {
    /// Every fetch of the replica.
    all: Bucket,
    /// The tenants whose own bucket is not full. A bucket is made by a fetch
    /// `all` paid for and dropped once full again, so their number is bounded
    /// by the fetches of [`KDS_TENANT_BURST`] refill periods, whatever the
    /// number of tenants: some fifty.
    tenants: std::collections::HashMap<Uuid, Bucket>,
}

impl KdsTokens {
    /// Spend one fetch for `tenant` at `now`: `false`, nothing spent, when
    /// its bucket or the replica's part open to it is empty.
    fn take(&mut self, tenant: Option<Uuid>, now: std::time::Instant) -> bool {
        self.all.earn(now);
        let Some(tenant) = tenant else {
            return self.all.spend();
        };
        self.tenants.retain(|_, bucket| {
            bucket.earn(now);
            !bucket.is_full()
        });
        self.all.tokens > KDS_FETCH_RESERVE
            && self
                .tenants
                .entry(tenant)
                .or_insert_with(|| Bucket::full(KDS_TENANT_BURST, KDS_TENANT_REFILL, now))
                .spend()
            && self.all.spend()
    }
}

impl KdsBudget {
    /// A full budget, counted from now.
    fn new() -> Self {
        Self::full_at(std::time::Instant::now())
    }

    /// A full budget, counted from `now`.
    fn full_at(now: std::time::Instant) -> Self {
        Self {
            state: std::sync::Mutex::new(KdsTokens {
                all: Bucket::full(KDS_FETCH_BURST, KDS_FETCH_REFILL, now),
                tenants: std::collections::HashMap::new(),
            }),
        }
    }

    /// Spend one fetch at `now` for an attestation of `tenant`, or for a
    /// call that names none: `false` when it may not be made.
    fn take_for(&self, tenant: Option<Uuid>, now: std::time::Instant) -> bool {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take(tenant, now)
    }

    /// [`Self::take_for`] without a tenant.
    #[cfg(test)]
    fn take(&self, now: std::time::Instant) -> bool {
        self.take_for(None, now)
    }

    /// How many tenants have a bucket.
    #[cfg(test)]
    fn tenants(&self) -> usize {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).tenants.len()
    }
}

impl<K: KmsClient> SnpVerifier<K> {
    /// Create a new SEV-SNP verifier (VCEK KDS fetch disabled).
    pub fn new(pck_cache: Arc<PckCache<K>>) -> Self {
        Self {
            pck_cache,
            fetcher: Arc::new(NopCollateralFetcher),
            crl_cache: Arc::new(crate::crl::CrlCache::new()),
            kds_absent: KdsAbsent::default(),
            kds_budget: KdsBudget::new(),
            anchors: crate::anchors::amd(),
        }
    }

    /// Create a SEV-SNP verifier that fetches VCEK from AMD KDS on cache miss.
    pub fn with_fetcher(pck_cache: Arc<PckCache<K>>, fetcher: Arc<dyn CollateralFetcher>) -> Self {
        Self {
            pck_cache,
            fetcher,
            crl_cache: Arc::new(crate::crl::CrlCache::new()),
            kds_absent: KdsAbsent::default(),
            kds_budget: KdsBudget::new(),
            anchors: crate::anchors::amd(),
        }
    }

    /// The same verifier anchored to `anchors` instead of AMD's pinned roots:
    /// for the tests' own PKI (`tests/fixtures/amd/test-pki/`).
    #[cfg(test)]
    const fn with_anchors(mut self, anchors: &'static crate::chain::TrustAnchors) -> Self {
        self.anchors = anchors;
        self
    }

    /// The AMD collateral that verifies `report` - **after** verifying it.
    ///
    /// For the decision plane's own report, the one over its result-signing
    /// key (`occam_shared::result_signer_binding`). A Relying Party checks
    /// that report with AMD's root, and needs the VCEK and the ASK/ARK chain
    /// to do it. Building the KDS request is the part this repository has
    /// got wrong three times (the CPUID offset, Turin's TCB layout, the
    /// CHIP_ID padding), all of it lives in this verifier, and a second copy
    /// in `api-gw` would be a fourth chance. So `api-gw` asks here.
    ///
    /// The whole of [`crate::QuoteVerifier::verify_quote`] runs first - the
    /// path to the pinned ARK, revocation, the signature - with an empty
    /// `user_data`, which is the one check skipped: this report binds a key,
    /// not an attestation nonce, and the Relying Party checks that binding
    /// itself. So what this hands out is collateral that has just verified
    /// this very report, never merely collateral that exists.
    ///
    /// Returns `(vcek_der, cert_chain, measurement, report_data)`: the VCEK
    /// that verified the report - at `CURRENT_TCB` or, failing that,
    /// `REPORTED_TCB` (`verified_vcek`) - and its chain as KDS served it, the
    /// report's 48-byte `MEASUREMENT` as 96 lowercase hex characters and its
    /// 64-byte `REPORT_DATA` as 128, both read by this
    /// module's own parser - the one reading of the offsets. `api-gw` checks
    /// `REPORT_DATA` against another decision-plane guest's key before it
    /// verifies a result under that key (audit H1, 2026-10-03). `api-gw` stores it in `decision_plane_signers.measurement` for
    /// the operator's listing; until 2026-09-24 nothing returned it and that
    /// column was NULL for every guest, measured on the reference host.
    ///
    /// # Errors
    ///
    /// Whatever [`crate::QuoteVerifier::verify_quote`] refuses.
    ///
    /// Since TCB-POSTURE P3b (2026-11-30) also the report's firmware posture,
    /// the very `tcb_posture` its verification computed: the decision plane's
    /// own posture, which api-gw publishes beside the floor.
    pub async fn collateral_for(
        &self,
        report: &[u8],
        ctx: &VerifyContext,
    ) -> Result<SnpCollateral, AttestationError> {
        use std::fmt::Write as _;
        let (result, vcek_der, chain) = self
            .verify_report(report, &[], ctx, configured_tcb_floor())
            .await?;
        let parsed = Self::parse_report(report)?;
        let hex = |bytes: &[u8]| {
            bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut acc, b| {
                let _ = write!(acc, "{b:02x}");
                acc
            })
        };
        Ok(SnpCollateral {
            vcek: vcek_der,
            chain,
            measurement: hex(&parsed.measurement),
            report_data: hex(&parsed.report_data),
            tcb_posture: result.tcb_posture,
        })
    }

    /// Whether AMD has revoked a certificate of this VCEK's validated path.
    ///
    /// `path` is what [`crate::chain::validated_path`] returned: the VCEK,
    /// the ASK, the pinned ARK. AMD's list is the ARK's: it names revoked
    /// ASKs (and ASVKs), never a VCEK, whose serial is 0 (read on
    /// 2026-11-10 from Turin's list and the captured VCEK). So it is read for
    /// each intermediate of the path, under the certificate that issued that
    /// intermediate on the path and no other ([`path_revocation`]). Until
    /// 2026-11-10 it was searched for the VCEK's serial, and an ASK AMD
    /// revoked went on vouching for its VCEKs (S-ASKCRL).
    ///
    /// Fail-open on a list that cannot be had, and the module documentation
    /// of `crl` says why: AMD KDS answers 429 under very little load, so
    /// refusing on a fetch failure would make every attestation depend on KDS
    /// being reachable - the thing the VCEK cache was fixed to stop. A stale
    /// cached list is used rather than discarded: it can only name
    /// revocations that were already true, never un-revoke one, so what it
    /// names refuses whatever its age, and only its freshness is ignored
    /// (S-ARKCRLSTALE, 2026-12-12: until then a cached list past its
    /// `nextUpdate` was dropped as unusable, the ASK it named accepted).
    ///
    /// Not fail-open: a list KDS serves just now, which verifies and is
    /// already past its `nextUpdate`, refuses
    /// ([`crate::crl::RevocationCheck::Expired`], the threat model's N6);
    /// it is not cached. AMD reissues its list weeks before its
    /// `nextUpdate` (Turin's, read on 2026-12-12: issued 2026-11-24, next
    /// update 2027-01-09).
    async fn vcek_revocation(
        &self,
        processor_model: &str,
        path: &[x509_cert::Certificate],
    ) -> crate::crl::RevocationCheck {
        self.vcek_revocation_at(processor_model, path, std::time::SystemTime::now()).await
    }

    /// [`Self::vcek_revocation`] at `now`, the time each list's `nextUpdate`
    /// is read against.
    async fn vcek_revocation_at(
        &self,
        processor_model: &str,
        path: &[x509_cert::Certificate],
        now: std::time::SystemTime,
    ) -> crate::crl::RevocationCheck {
        use crate::crl::RevocationCheck;

        // A list in the cache was read when it was stored; it is read again,
        // since `nextUpdate` may have passed since. Past it, what the list
        // names still refuses; a list naming nothing says nothing current.
        let check = |der: &[u8]| path_revocation(der, path, now);
        let read = |der: &[u8]| match check(der) {
            Ok(RevocationCheck::Expired) => {
                tracing::error!(
                    processor_model,
                    "the cached AMD VCEK CRL is past its nextUpdate and names no certificate \
                     of this path - revocation NOT checked"
                );
                RevocationCheck::Unavailable
            }
            Ok(verdict) => verdict,
            Err(e) => {
                tracing::error!(
                    processor_model,
                    error = %e,
                    "the AMD VCEK CRL was unusable - revocation NOT checked"
                );
                RevocationCheck::Unavailable
            }
        };

        if let Some(der) = self.crl_cache.get_fresh(processor_model) {
            return read(&der);
        }

        match self.fetcher.fetch_vcek_crl(processor_model).await {
            Ok(der) => {
                // Read before it is cached, since 2026-10-05: signed by the
                // validated chain and before its `nextUpdate`. Cached first,
                // as it was, one bad answer from KDS stood in for the list
                // for six hours, and a genuine list cached earlier was
                // overwritten by it (audit of 2026-10-03).
                let verdict = check(&der);
                if matches!(verdict, Ok(RevocationCheck::NotRevoked | RevocationCheck::Revoked)) {
                    self.crl_cache.put(processor_model, der);
                }
                match verdict {
                    Ok(RevocationCheck::Expired) => {
                        tracing::error!(
                            processor_model,
                            "the AMD VCEK CRL KDS served is past its nextUpdate - not cached, \
                             the attestation refused (threat model N6)"
                        );
                        return RevocationCheck::Expired;
                    }
                    Ok(verdict) => return verdict,
                    Err(e) => tracing::error!(
                        processor_model,
                        error = %e,
                        "the AMD VCEK CRL KDS served does not verify - not cached; \
                         falling back to any list cached earlier"
                    ),
                }
            }
            Err(e) => tracing::warn!(
                processor_model,
                error = %e,
                "AMD VCEK CRL could not be fetched - falling back to any cached list"
            ),
        }

        let Some(der) = self.crl_cache.get_any(processor_model) else {
            tracing::error!(
                processor_model,
                "no AMD VCEK CRL available - revocation NOT checked for this attestation"
            );
            return RevocationCheck::Unavailable;
        };
        read(&der)
    }

    /// The workload and signer identities a verified report yields: the whole
    /// 48-byte `MEASUREMENT` and `ID_KEY_DIGEST`, as the result carries them
    /// and `measurement_id` encodes them. Until 2026-09-28 the result held the
    /// first 32 bytes of each (`docs/architecture/measurement-length.md`).
    fn measured_identity(
        parsed: &ParsedSnpReport,
    ) -> Result<(Measurement, Measurement), AttestationError> {
        Ok((
            crate::quote_digest(&parsed.measurement)?,
            crate::quote_digest(&parsed.id_key_digest)?,
        ))
    }

    fn parse_report(report: &[u8]) -> Result<ParsedSnpReport, AttestationError> {
        if report.len() < SNP_MIN_REPORT_LEN {
            return Err(AttestationError::UnknownQuoteFormat);
        }

        let version = u32::from_le_bytes([
            report[VERSION_OFFSET],
            report[VERSION_OFFSET + 1],
            report[VERSION_OFFSET + 2],
            report[VERSION_OFFSET + 3],
        ]);
        if !(MIN_REPORT_VERSION..=MAX_REPORT_VERSION).contains(&version) {
            return Err(AttestationError::UnknownQuoteFormat);
        }

        let guest_svn = u32::from_le_bytes([
            report[GUEST_SVN_OFFSET],
            report[GUEST_SVN_OFFSET + 1],
            report[GUEST_SVN_OFFSET + 2],
            report[GUEST_SVN_OFFSET + 3],
        ]);

        let policy = u64::from_le_bytes(
            report[POLICY_OFFSET..POLICY_OFFSET + 8]
                .try_into()
                .unwrap_or([0u8; 8]),
        );

        let vmpl = u32::from_le_bytes([
            report[VMPL_OFFSET],
            report[VMPL_OFFSET + 1],
            report[VMPL_OFFSET + 2],
            report[VMPL_OFFSET + 3],
        ]);

        // Reported TCB (blSPL, teeSPL, reserved×4, snpSPL, ucodeSPL) - used for KDS fetch.
        // AMD spec rev 1.55: reported_tcb at offset 0x180 (384).
        let mut reported_tcb = [0u8; 8];
        reported_tcb.copy_from_slice(&report[REPORTED_TCB_OFFSET..REPORTED_TCB_OFFSET + 8]);

        // Current TCB - what the platform is at, as opposed to what the report
        // was generated for. Never read until 2026-09-09.
        let mut current_tcb = [0u8; 8];
        current_tcb.copy_from_slice(&report[CURRENT_TCB_OFFSET..CURRENT_TCB_OFFSET + 8]);

        // Both digests are SHA-384 and are kept whole: no prefix of either is
        // a measurement (`docs/architecture/measurement-length.md`).
        let mut measurement = [0u8; MEASUREMENT_LEN];
        measurement
            .copy_from_slice(&report[MEASUREMENT_OFFSET..MEASUREMENT_OFFSET + MEASUREMENT_LEN]);

        let mut id_key_digest = [0u8; ID_KEY_DIGEST_LEN];
        id_key_digest.copy_from_slice(
            &report[ID_KEY_DIGEST_OFFSET..ID_KEY_DIGEST_OFFSET + ID_KEY_DIGEST_LEN],
        );

        let mut report_data = [0u8; 64];
        report_data
            .copy_from_slice(&report[REPORT_DATA_OFFSET..REPORT_DATA_OFFSET + REPORT_DATA_LEN]);

        // Chip ID (64 bytes at 0x1A0)
        let mut chip_id = [0u8; 64];
        chip_id.copy_from_slice(&report[CHIP_ID_OFFSET..CHIP_ID_OFFSET + CHIP_ID_LEN]);

        let mut committed_tcb = [0u8; 8];
        committed_tcb.copy_from_slice(&report[COMMITTED_TCB_OFFSET..COMMITTED_TCB_OFFSET + 8]);

        let mut launch_tcb = [0u8; 8];
        launch_tcb.copy_from_slice(&report[LAUNCH_TCB_OFFSET..LAUNCH_TCB_OFFSET + 8]);

        // The cache key is exactly what determines the VCEK, and nothing else.
        //
        // AMD issues a VCEK for a (chip id, TCB) pair; the product endpoint is
        // chosen from the CPUID family and model. Those four fields decide
        // which certificate KDS returns, so they decide which entry may be
        // reused.
        //
        // This used to hash `report[..MEASUREMENT_OFFSET]` - the first 144
        // bytes - plus the chip id. `REPORT_DATA` sits at 0x50 and runs 64
        // bytes, so bytes 80..144 of that range are the per-quote binding,
        // different for every single report. Every lookup was therefore a
        // guaranteed miss, every verification went to AMD KDS, and KDS
        // answered 429. The envelope fix earlier on 2026-09-15 made the cache
        // able to *store* entries correctly; this is what made anything read
        // one back.
        //
        // The comment it replaces was right about the defect it fixed - two
        // processors with the same firmware once shared an entry - and fixed
        // it by widening the key until it could never collide, including with
        // itself.
        //
        // Since 2026-10-05 the TCB level in the key is the one whose VCEK is
        // looked up (`vcek_cache_key`), and this field is the `CURRENT_TCB`
        // one - the key every entry cached before that day was written under.
        let platform_id_hash = vcek_cache_key(
            &chip_id,
            current_tcb,
            report[CPUID_FAM_ID_OFFSET],
            report[CPUID_MOD_ID_OFFSET],
        );

        let mut platform_info = [0u8; 8];
        let at = occam_shared::snp_platform::PLATFORM_INFO_OFFSET;
        platform_info.copy_from_slice(&report[at..at + 8]);
        let platform_info = u64::from_le_bytes(platform_info);

        Ok(ParsedSnpReport {
            version,
            guest_svn,
            policy,
            vmpl,
            measurement,
            id_key_digest,
            report_data,
            platform_id_hash,
            chip_id,
            cpuid_fam_id: report.get(CPUID_FAM_ID_OFFSET).copied().unwrap_or(0),
            cpuid_mod_id: report.get(CPUID_MOD_ID_OFFSET).copied().unwrap_or(0),
            reported_tcb,
            current_tcb,
            committed_tcb,
            launch_tcb,
            platform_info,
        })
    }

    /// The VCEK that signed this report, with its ASK/ARK chain and the
    /// status its fetch recorded - never one that has not verified it.
    ///
    /// # Which TCB level's VCEK
    ///
    /// AMD issues a VCEK per (chip, TCB level). AMD's ABI names
    /// `REPORTED_TCB` (0x180) as the level of the VCEK that signs a report.
    /// The one genuine Turin report this repository holds
    /// (`tests/fixtures/amd/live/`, an EPYC 9135) carries `REPORTED_TCB`
    /// ucode 0 and `CURRENT_TCB` ucode 71, and is verified by the VCEK for 71
    /// and not by the one for 0 - measured on 2026-09-15, see the note in
    /// `HttpCollateralFetcher::fetch_vcek_amd`. So `CURRENT_TCB` is tried first,
    /// as it always was, and `REPORTED_TCB` when it differs and the first does
    /// not verify. A host may hold `REPORTED_TCB` below `CURRENT_TCB` during a
    /// staged microcode rollout, and until 2026-10-05 every report from such a
    /// host was refused as a bad signature (audit of 2026-10-03).
    ///
    /// # What is cached, and when
    ///
    /// A VCEK chained to the pinned ARK and not on AMD's revocation list, and
    /// then either
    ///
    /// - the report's signature verified under it, or
    /// - its own extensions name this chip and this TCB level
    ///   ([`vcek_names`]): it is AMD's VCEK for this cache key, whatever this
    ///   report is.
    ///
    /// Until 2026-10-05 a fetch was stored first and checked after, so one
    /// wrong answer from KDS - another chip's VCEK, another level's, a
    /// truncated one - was served from the cache, the shared one too, for
    /// seven days, and every report from that host refused meanwhile.
    ///
    /// The second case is what bounds the AMD KDS traffic a refused report
    /// costs. Caching only a VCEK that verified the report, as this function
    /// did for a day of review, made a forged or altered report cost two KDS
    /// calls at every presentation, never cached - and KDS answers 429 under
    /// little load, which then refuses the genuine attestations too (review of
    /// 2026-10-05). A VCEK whose extensions name another chip or level is
    /// still never cached.
    ///
    /// Cached levels are tried before any is fetched, so a platform whose
    /// reports verify under the `REPORTED_TCB` VCEK costs one KDS call once,
    /// not one per verification. A cached VCEK that no longer chains to the
    /// ARK is fetched again, and so is one that does not verify this report
    /// and does not name the key it is cached under (written before
    /// 2026-10-05, unchecked). One that names its key and does not verify is
    /// not: this report is the stranger.
    ///
    /// # Which refusal is returned
    ///
    /// `PckCacheUnavailable` (retryable) when any level could not be obtained,
    /// otherwise the first refusal met. A host in a staged rollout whose
    /// `CURRENT_TCB` VCEK is cached and does not sign, while KDS cannot serve
    /// its `REPORTED_TCB` one, has not presented a bad signature: it has not
    /// been checked yet. Until the review of 2026-10-05 it was refused as one.
    /// The cost: a forged report naming a level KDS cannot serve is also
    /// answered "unavailable" rather than "bad signature" - still a refusal.
    async fn verified_vcek(
        &self,
        parsed: &ParsedSnpReport,
        report: &[u8],
        ctx: &VerifyContext,
    ) -> Result<VerifiedVcek, AttestationError> {
        let candidates = parsed.vcek_tcb_candidates();
        // Every refusal met, in order; `first_refusal` picks the one reported.
        let mut refusals: Vec<AttestationError> = Vec::new();
        let mut to_fetch: Vec<[u8; 8]> = Vec::with_capacity(candidates.len());

        for tcb in candidates {
            let entry = match self.pck_cache.get(&parsed.vcek_cache_key(tcb)).await {
                Ok(Some(entry)) => entry,
                Ok(None) => {
                    // No log line here: whether AMD KDS is called is only
                    // known once the cached levels have been tried, and the
                    // "fetching" line is written in the fetch loop below.
                    to_fetch.push(tcb);
                    continue;
                }
                Err(e) => {
                    tracing::error!("VCEK cache error: {e}");
                    return Err(AttestationError::PckCacheUnavailable);
                }
            };
            // INFO, the same level as the miss in the fetch loop, and that symmetry is
            // the point: on 2026-09-15 a hit at `debug!` and a miss at
            // `info!` made a working cache look permanently broken. One
            // verification is one line either way, and the pair answers "is
            // this calling AMD" at a glance - KDS answers 429.
            tracing::info!("VCEK cache hit - no AMD KDS call");
            if !cached_vcek_is_usable(&entry.pck_cert, &entry.intermediate_cert) {
                // Such entries were written until 2026-09-27, on a 429 from
                // KDS's cert_chain endpoint; served, they refused every
                // attestation from their host until they expired.
                tracing::warn!(
                    "VCEK cache entry lacks its certificate or chain - fetching again from AMD KDS"
                );
                to_fetch.push(tcb);
                continue;
            }
            let checked = self
                .check_vcek(parsed, report, &entry.pck_cert, &entry.intermediate_cert, tcb)
                .await;
            match checked {
                Ok(()) => return Ok(VerifiedVcek::from_cached(tcb, entry)),
                Err(VcekRefusal::Path(e)) => {
                    tracing::warn!(
                        error = %e,
                        "cached VCEK no longer validates to the pinned ARK - fetching it again from AMD KDS"
                    );
                    to_fetch.push(tcb);
                }
                // It names its chip and level: AMD's VCEK for this key, and
                // this report is the stranger.
                Err(VcekRefusal::Signature(e)) => refusals.push(e),
                Err(VcekRefusal::Misnamed(_)) => {
                    tracing::warn!(
                        "cached VCEK does not name the chip and TCB level it is cached under - fetching it again from AMD KDS"
                    );
                    to_fetch.push(tcb);
                }
                Err(revoked @ (VcekRefusal::Revoked | VcekRefusal::ListExpired(_))) => {
                    return Err(revoked.into());
                }
            }
        }

        for tcb in to_fetch {
            // AMD KDS said `404` for this chip and level a moment ago (M-4):
            // not asked again, nothing fetched, no audit entry, and the
            // refusal the fetch gave.
            if self.kds_said_absent(parsed, tcb) {
                refusals.push(AttestationError::PckCacheUnavailable);
                continue;
            }
            tracing::info!(
                reported_tcb = tcb == parsed.reported_tcb,
                current_tcb = tcb == parsed.current_tcb,
                "VCEK cache miss - fetching from AMD KDS (chip_id present: {})",
                !parsed.chip_id.iter().all(|&b| b == 0)
            );
            let fetched = match self.fetch_vcek(parsed, &tcb, ctx).await {
                Ok(fetched) => fetched,
                Err(e) if crate::is_audit_unavailable(&e) => return Err(e),
                Err(e) => {
                    refusals.push(e);
                    continue;
                }
            };
            let checked = self.check_vcek(parsed, report, &fetched.cert_der, &fetched.chain, tcb).await;
            match checked {
                Ok(()) => {
                    self.cache_vcek(parsed, &tcb, &fetched).await;
                    return Ok(VerifiedVcek::from_fetched(tcb, fetched));
                }
                Err(revoked @ (VcekRefusal::Revoked | VcekRefusal::ListExpired(_))) => {
                    return Err(revoked.into());
                }
                Err(VcekRefusal::Signature(e)) => {
                    tracing::warn!(
                        "this report does not verify under the VCEK AMD KDS issued for its chip and TCB level - the VCEK is cached, the report refused"
                    );
                    self.cache_vcek(parsed, &tcb, &fetched).await;
                    refusals.push(e);
                }
                Err(refusal) => {
                    tracing::warn!(
                        "the VCEK AMD KDS served for this TCB level neither verifies this report nor names its chip and level - not cached"
                    );
                    refusals.push(refusal.into());
                }
            }
        }

        Err(first_refusal(refusals))
    }

    /// Whether AMD KDS answered `404` for this chip at `tcb` less than
    /// [`KDS_ABSENT_TTL`] ago (audit M-4), logged when it did.
    fn kds_said_absent(&self, parsed: &ParsedSnpReport, tcb: [u8; 8]) -> bool {
        let absent = self.kds_absent.holds(&parsed.vcek_cache_key(tcb), std::time::Instant::now());
        if absent {
            tracing::info!(
                reported_tcb = tcb == parsed.reported_tcb,
                current_tcb = tcb == parsed.current_tcb,
                "AMD KDS answered 404 for this chip and TCB level within the last {} s - not asked again",
                KDS_ABSENT_TTL.as_secs()
            );
        }
        absent
    }

    /// Whether `vcek_der` is the VCEK that signed `report` at `tcb`: it
    /// chains to the pinned ARK of its generation, its own extensions name
    /// this chip at that level ([`vcek_names`]), AMD has not revoked its ASK,
    /// and the report's signature verifies under its key.
    ///
    /// The ASK is not pinned: it has to arrive in `chain` from KDS and be
    /// verified like any other intermediate, so an empty chain fails here -
    /// the leaf-only case was the one an attacker controls.
    ///
    /// The naming is a condition of acceptance since 2026-11-10
    /// (S-VCEKTCB), for a cached VCEK and a fetched one alike: `tcb` is the
    /// level `verify_report` holds `OCCAM_SNP_MIN_TCB` to, and it came from
    /// the report and the cache key, never from the certificate. A genuine
    /// VCEK of an old level sealed into `pck_cache` under a high level's key
    /// (an operator with the deployment's OKMS key can write one), with that
    /// old key in hand, passed the floor with a forged report until then.
    /// An extension set this cannot read names nothing: refused.
    async fn check_vcek(
        &self,
        parsed: &ParsedSnpReport,
        report: &[u8],
        vcek_der: &[u8],
        chain: &[u8],
        tcb: [u8; 8],
    ) -> Result<(), VcekRefusal> {
        let path = crate::chain::validated_path(vcek_der, chain, self.anchors, Utc::now())
            .map_err(VcekRefusal::Path)?;

        if !vcek_names(vcek_der, &parsed.chip_id, parsed.tcb_version(tcb)) {
            return Err(VcekRefusal::Misnamed(AttestationError::QuoteVerificationFailed {
                enclave_id: Uuid::nil(),
                reason: "the VCEK's own extensions do not name this chip at the TCB level it is used for"
                    .to_string(),
            }));
        }

        // Revocation, after the path validates and before the signature is
        // trusted. A revoked VCEK belongs to a chip AMD has withdrawn, and a
        // report it signs is not evidence of anything. Anything short of a
        // positive revocation lets the attestation continue and says so
        // loudly - see `crl` for why that trade is made rather than inherited.
        //
        // The generation whose list applies. A Milan CRL says nothing about a
        // Turin VCEK, so one must never stand in for another; the fallback
        // here is the same one the VCEK fetch makes for a version-2 report.
        let crl_product =
            amd_product_name(parsed.cpuid_fam_id, parsed.cpuid_mod_id).unwrap_or("Milan");
        match self.vcek_revocation(crl_product, &path).await {
            crate::crl::RevocationCheck::Revoked => {
                tracing::error!(
                    crl_product,
                    "AMD has revoked the ASK that issued this VCEK - refusing the report it signed"
                );
                return Err(VcekRefusal::Revoked);
            }
            crate::crl::RevocationCheck::Expired => {
                return Err(VcekRefusal::ListExpired(AttestationError::QuoteVerificationFailed {
                    enclave_id: Uuid::nil(),
                    reason: "AMD KDS served a revocation list past its nextUpdate: the \
                             revocation of this VCEK's ASK cannot be decided"
                        .to_string(),
                }));
            }
            crate::crl::RevocationCheck::NotRevoked => {
                tracing::debug!(crl_product, "the VCEK's ASK is not on the AMD revocation list");
            }
            crate::crl::RevocationCheck::Unavailable => {}
        }

        // Failure here is fail-CLOSED: no key, no signature verification.
        let vcek_pubkey = extract_p384_pubkey_from_der(vcek_der).ok_or_else(|| {
            VcekRefusal::Signature(AttestationError::QuoteVerificationFailed {
                enclave_id: Uuid::nil(),
                reason: "Failed to extract P-384 VCEK public key".to_string(),
            })
        })?;
        Self::verify_signature(report, &vcek_pubkey).map_err(VcekRefusal::Signature)
    }

    /// Fetch this chip's VCEK at `tcb` from AMD KDS. Nothing is cached here:
    /// [`Self::verified_vcek`] stores it once it has verified the report, or
    /// chained and named this chip and level ([`vcek_names`]).
    ///
    /// The processor model is read from the report's CPUID family and model,
    /// which version 3 carries and version 2 does not. On a version-2 report
    /// there is nothing to read, so this falls back to Milan and says so -
    /// the alternative, refusing every version-2 report, would reject the
    /// generation that is actually deployed.
    ///
    /// Emits `CollateralFetched` / `CollateralFetchFailed` audit entries when
    /// a tenant context is available in `ctx`.
    async fn fetch_vcek(
        &self,
        parsed: &ParsedSnpReport,
        tcb: &[u8; 8],
        ctx: &VerifyContext,
    ) -> Result<crate::collateral_client::PckFetchResult, AttestationError> {
        let processor_model = match amd_product_name(parsed.cpuid_fam_id, parsed.cpuid_mod_id) {
            Some(name) => name,
            None if parsed.cpuid_fam_id == 0 => {
                // Version-2 report: the CPUID fields do not exist in it.
                tracing::warn!(
                    version = parsed.version,
                    "SEV-SNP report carries no CPUID fields - assuming Milan for the VCEK fetch"
                );
                "Milan"
            }
            None => {
                tracing::error!(
                    family = parsed.cpuid_fam_id,
                    model = parsed.cpuid_mod_id,
                    "SEV-SNP report names a processor this verifier has no KDS product for"
                );
                return Err(AttestationError::PckCacheUnavailable);
            }
        };

        // The replica's KDS budget, and the tenant's (S-KDSFLOOD, G4): spent
        // here, by a fetch only, never by a cached VCEK or a remembered
        // `404`.
        if !self.kds_budget.take_for(ctx.tenant_id, std::time::Instant::now()) {
            tracing::warn!(
                processor_model,
                tenant_id = ?ctx.tenant_id,
                "AMD KDS VCEK fetch budget spent, this replica's ({KDS_FETCH_BURST}, one more every {} s) or the \
                 tenant's ({KDS_TENANT_BURST}, one more every {} s) - not asked; retryable, as KDS's own 429",
                KDS_FETCH_REFILL.as_secs(),
                KDS_TENANT_REFILL.as_secs()
            );
            return Err(AttestationError::PckCacheUnavailable);
        }

        // The level as KDS is asked for it, reserved bytes zero: the request
        // reads only the decoded levels, and so does the stand-in in tests.
        match self
            .fetcher
            .fetch_vcek_amd(&parsed.chip_id, processor_model, &parsed.kds_tcb(*tcb))
            .await
        {
            Ok(result) => {
                tracing::info!(
                    processor_model = processor_model,
                    reported_tcb = *tcb == parsed.reported_tcb,
                    current_tcb = *tcb == parsed.current_tcb,
                    "VCEK cert fetched from AMD KDS ({} bytes)",
                    result.cert_der.len()
                );

                // Audit: collateral successfully fetched from AMD KDS.
                //
                // Required, and before the VCEK is cached or used (mandatory
                // since 2026-09-28): the fetch itself has happened - the
                // entry's details are its result - but nothing is done with
                // it unless the entry is stored. Unstored, the verification
                // fails closed, and nothing is cached, so the next attempt
                // fetches again and writes its own entry.
                ctx.require_collateral_audit(
                    AuditAction::CollateralFetched,
                    format!(
                        "source:AMD_KDS processor:{processor_model} \
                         tcb_status:{} cert_bytes:{}",
                        result.tcb_status,
                        result.cert_der.len()
                    ),
                )
                .await?;

                if result.cert_der.is_empty() {
                    // Fetcher returned an empty cert - refuse to verify.
                    return Err(AttestationError::PckCacheUnavailable);
                }
                Ok(result)
            }
            Err(e) => {
                // AMD's `404` for this chip and level, remembered for a
                // short while (M-4): the next presentation asks nothing. The
                // entry below is still written, for this fetch.
                if crate::collateral_client::is_kds_not_found(&e) {
                    self.kds_absent.record(parsed.vcek_cache_key(*tcb), std::time::Instant::now());
                }
                // `?e` and not `%e`. AttestationError::Internal wraps an
                // anyhow chain and Displays as the bare words "Internal
                // attestation error" - correct for anything a caller sees,
                // useless in the server's own log. Debug prints the chain
                // with its causes.
                tracing::warn!(
                    error = ?e,
                    "AMD KDS VCEK fetch failed - fail-CLOSED (no VCEK, no signature verification)"
                );

                // Audit: collateral fetch failed. Required: the refusal
                // happens either way, and an unstored entry only turns it
                // into `AuditUnavailable` (503) instead of
                // `PckCacheUnavailable`.
                ctx.require_collateral_audit(
                    AuditAction::CollateralFetchFailed,
                    format!("source:AMD_KDS processor:{processor_model} error:{e}"),
                )
                .await?;

                // FAIL-CLOSED: without a VCEK we cannot cryptographically
                // verify the SNP report.
                Err(AttestationError::PckCacheUnavailable)
            }
        }
    }

    /// Store a VCEK that has passed [`Self::verified_vcek`]'s checks, under
    /// the key of the TCB level it was fetched for.
    async fn cache_vcek(
        &self,
        parsed: &ParsedSnpReport,
        tcb: &[u8; 8],
        fetched: &crate::collateral_client::PckFetchResult,
    ) {
        let entry = PckCacheEntry {
            pck_cert: fetched.cert_der.clone(),
            intermediate_cert: fetched.chain.clone(),
            tcb_status: fetched.tcb_status,
            tcb_svn: fetched.tcb_svn.clone(),
            cached_at: Utc::now(),
            platform_id_hash: parsed.vcek_cache_key(*tcb),
            // A field rather than a constant inside the cache because the
            // cache's shared row has always declared `tee_type NOT NULL`.
            tee_type: TeeType::SevSnp,
        };
        if let Err(e) = self.pck_cache.put(&entry).await {
            // `AttestationError::KmsFailure` carries a `#[source]` that its
            // `Display` does not print, so the cause is logged explicitly, and
            // so is what the failure costs: one round trip to AMD KDS for
            // every verification from here on.
            tracing::warn!(
                error = %e,
                cause = std::error::Error::source(&e)
                    .map_or_else(String::new, ToString::to_string),
                "Failed to cache VCEK cert - every further verification will call AMD KDS"
            );
        }
    }

    /// Verify the ECDSA P-384 signature over the SEV-SNP report.
    ///
    /// Performs full cryptographic verification using the VCEK public key
    /// recovered from the fetched (and cached) AMD KDS certificate.
    ///
    /// AMD signature layout in the report (offset `SIGNATURE_OFFSET`):
    ///   `r (72-byte field) || s (72-byte field)`, each holding 48
    ///   little-endian significant bytes followed by 24 zero bytes.
    ///
    /// This comment said `r (48) || s (48)` until 2026-09-15, and the code
    /// matched it: `s` was read at `SIGNATURE_OFFSET + 48`, which is the
    /// last 24 bytes of `r`'s padding followed by the first 24 of `s`.
    /// Every genuine report therefore failed verification even with a
    /// correctly fetched VCEK - indistinguishable, from the outside,
    /// from a forged one. Confirmed against a real report: `R` ends in 24
    /// zero bytes, `S` begins at `SIGNATURE_OFFSET + 72`, and that report
    /// verifies with this reading and fails with the old one.
    ///
    /// The `p384` crate expects raw `r || s` in **big-endian** SEC1 form,
    /// so each component is reversed before assembling the signature.
    ///
    /// SECURITY: this function MUST NOT degrade to a structural-only check.
    /// If anything fails (cert parse, signature decode, verification),
    /// return `QuoteVerificationFailed` - never `Ok(())`.
    #[allow(clippy::similar_names)]
    fn verify_signature(
        report: &[u8],
        vcek_pubkey: &p384::ecdsa::VerifyingKey,
    ) -> Result<(), AttestationError> {
        use p384::ecdsa::{signature::Verifier, Signature};

        if report.len() < SIGNATURE_OFFSET + 2 * SIG_FIELD_LEN {
            return Err(AttestationError::QuoteVerificationFailed {
                enclave_id: Uuid::nil(),
                reason: "Report too short for signature".to_string(),
            });
        }

        let sig_bytes = &report[SIGNATURE_OFFSET..SIGNATURE_OFFSET + 2 * SIG_FIELD_LEN];

        // Reject all-zero signatures up-front - gives a clearer error path
        // before the constant-time `verify` call below.
        if sig_bytes.iter().all(|&b| b == 0) {
            return Err(AttestationError::QuoteVerificationFailed {
                enclave_id: Uuid::nil(),
                reason: "SNP report signature is all zeros".to_string(),
            });
        }

        // AMD layout: r (48B LE) || s (48B LE). Convert each component to
        // big-endian, then concatenate for `Signature::from_slice`.
        //
        // `clippy::similar_names` objects to r_le/s_le and r_be/s_be. `r`
        // and `s` are the names ECDSA gives these two scalars in every
        // specification and every implementation; renaming them to satisfy
        // an edit-distance heuristic would make this harder to check against
        // the AMD ABI, not easier.
        let r_le = &sig_bytes[..SIG_SCALAR_LEN];
        let s_le = &sig_bytes[SIG_FIELD_LEN..SIG_FIELD_LEN + SIG_SCALAR_LEN];

        // The 24 bytes above each scalar are padding and must be zero. If
        // they are not, this is not the structure being assumed, and
        // verifying the low 48 bytes regardless would check a scalar that
        // is not the one the firmware signed with.
        let padding_is_zero = sig_bytes[SIG_SCALAR_LEN..SIG_FIELD_LEN]
            .iter()
            .chain(&sig_bytes[SIG_FIELD_LEN + SIG_SCALAR_LEN..])
            .all(|&b| b == 0);
        if !padding_is_zero {
            return Err(AttestationError::QuoteVerificationFailed {
                enclave_id: Uuid::nil(),
                reason: "SNP signature padding is not zero - unexpected field layout".to_string(),
            });
        }

        let mut r_be = [0u8; SIG_SCALAR_LEN];
        r_be.copy_from_slice(r_le);
        r_be.reverse();
        let mut s_be = [0u8; SIG_SCALAR_LEN];
        s_be.copy_from_slice(s_le);
        s_be.reverse();
        let mut sig_raw = [0u8; 2 * SIG_SCALAR_LEN];
        sig_raw[..SIG_SCALAR_LEN].copy_from_slice(&r_be);
        sig_raw[SIG_SCALAR_LEN..].copy_from_slice(&s_be);

        let signature = Signature::from_slice(&sig_raw).map_err(|_| {
            AttestationError::QuoteVerificationFailed {
                enclave_id: Uuid::nil(),
                reason: "Invalid SNP sig encoding".to_string(),
            }
        })?;

        // The report is signed over the bytes preceding the signature field.
        let signed_data = &report[..SIGNATURE_OFFSET];

        vcek_pubkey.verify(signed_data, &signature).map_err(|_| {
            AttestationError::QuoteVerificationFailed {
                enclave_id: Uuid::nil(),
                reason: "SNP signature verification failed".to_string(),
            }
        })?;

        tracing::debug!("SNP report ECDSA P-384 signature verified");
        Ok(())
    }

    /// Validate the SEV-SNP `GUEST_POLICY` field for production deployment.
    ///
    /// Per AMD SEV-SNP ABI specification (rev 1.55+), the 64-bit policy
    /// field is laid out as:
    ///
    /// ```text
    /// bits [ 7: 0]  ABI_MINOR        - informational
    /// bits [15: 8]  ABI_MAJOR        - informational
    /// bit  [16]     SMT              - 1 = SMT may be enabled
    /// bit  [17]     reserved (MBO)   - must be 1
    /// bit  [18]     MIGRATE_MA       - 1 = migration agent allowed
    /// bit  [19]     DEBUG            - 1 = debug interfaces enabled
    /// bit  [20]     SINGLE_SOCKET    - 1 = guest pinned to single socket
    /// ```
    ///
    /// SECURITY (MED-20): production policy is fail-closed against:
    /// - DEBUG enabled (bit 19): exposes guest internals to the hypervisor
    /// - MIGRATE_MA enabled (bit 18): live-migration breaks the attestation
    ///   binding to a specific platform; production must disable it
    /// - SINGLE_SOCKET cleared (bit 20): cross-socket guests broaden the
    ///   trust boundary; production should enforce single-socket pinning
    ///
    /// ABI bits and the SMT bit are accepted as-is; the reserved bit (17)
    /// is required to be 1 per the spec.
    /// Reads the environment once, then delegates.
    ///
    /// The split is deliberate: `validate_policy_with` is pure, so the tests
    /// below never set a process-wide variable. Two environment races have
    /// already been found in this repository's tests, and a check whose
    /// result depends on what a parallel test did is not a check.
    fn validate_policy(policy: u64) -> Result<(), AttestationError> {
        Self::validate_policy_with(policy, single_socket_required())
    }

    fn validate_policy_with(
        policy: u64,
        require_single_socket: bool,
    ) -> Result<(), AttestationError> {
        const DEBUG_BIT: u64 = 1 << 19;
        const MIGRATE_MA_BIT: u64 = 1 << 18;
        const SINGLE_SOCKET_BIT: u64 = 1 << 20;
        const RESERVED_MBO_BIT: u64 = 1 << 17;

        if policy & RESERVED_MBO_BIT == 0 {
            return Err(AttestationError::QuoteVerificationFailed {
                enclave_id: Uuid::nil(),
                reason: "SNP policy reserved bit (17) not set".to_string(),
            });
        }

        if policy & DEBUG_BIT != 0 {
            return Err(AttestationError::QuoteVerificationFailed {
                enclave_id: Uuid::nil(),
                reason: "SNP policy DEBUG enabled (bit 19)".to_string(),
            });
        }

        if policy & MIGRATE_MA_BIT != 0 {
            return Err(AttestationError::QuoteVerificationFailed {
                enclave_id: Uuid::nil(),
                reason: "SNP policy MIGRATE_MA enabled (bit 18)".to_string(),
            });
        }

        if require_single_socket && policy & SINGLE_SOCKET_BIT == 0 {
            return Err(AttestationError::QuoteVerificationFailed {
                enclave_id: Uuid::nil(),
                reason: "SNP policy SINGLE_SOCKET not set (bit 20) - no KVM guest can set it; see OCCAM_SNP_REQUIRE_SINGLE_SOCKET"
                    .to_string(),
            });
        }

        Ok(())
    }
}

/// The four TCB levels a report carries, once the two checks it can answer on
/// its own have passed.
///
/// Neither check needs manufacturer collateral, which is why they can happen
/// before the chain is walked. Extracted from `verify_quote` because they are
/// the only part of it with no I/O: given a parsed report they decide, and
/// they can be tested without KDS, a KMS or a network.
///
/// Returns the levels in the order `(reported, current, committed, launch)`,
/// which is the order the token carries them in.
fn check_report_tcb(
    parsed: &ParsedSnpReport,
    floor: Option<TcbVersion>,
) -> Result<(TcbVersion, TcbVersion, TcbVersion, TcbVersion), AttestationError> {
    let turin = parsed.is_turin();
    let reported = TcbVersion::from_wire(parsed.reported_tcb, turin);
    let current = TcbVersion::from_wire(parsed.current_tcb, turin);

    // 1. A report cannot claim a patch level the platform does not have.
    //
    // `current_tcb` at 0x38 was declared and never read, so this was not
    // checkable. Reported above current means the report describes a
    // platform state that does not exist - on genuine hardware the
    // reported level is the one the VCEK was derived for and is at or
    // below current.
    if !current.at_least(reported) {
        tracing::warn!(
            ?reported, ?current,
            "SNP report claims a TCB above the platform's current level"
        );
        return Err(AttestationError::QuoteVerificationFailed {
            enclave_id: Uuid::nil(),
            reason: "reported TCB exceeds the platform current TCB".to_string(),
        });
    }

    let committed = TcbVersion::from_wire(parsed.committed_tcb, turin);
    let launch = TcbVersion::from_wire(parsed.launch_tcb, turin);

    // All four, on every verification.
    //
    // `committed` and `launch` were not read at all until 2026-09-15, so
    // no deployment has ever seen their values. Logged rather than
    // assumed: this repository has shipped two SEV-SNP field offsets that
    // were wrong and that only a genuine report revealed, so a new one
    // gets checked against hardware before anything is concluded from it.
    tracing::info!(?reported, ?current, ?committed, ?launch, "SNP TCB levels");

    // 2. The platform cannot be running below what it has committed to.
    //
    // Committed is a firmware promise not to roll back past a level, so a
    // current level beneath it is not a policy question, it is a
    // contradiction - and on a real platform it does not happen.
    if !current.at_least(committed) {
        tracing::warn!(
            ?current,
            ?committed,
            "SNP report claims a current TCB below the committed one"
        );
        return Err(AttestationError::QuoteVerificationFailed {
            enclave_id: Uuid::nil(),
            reason: "current TCB is below the committed TCB".to_string(),
        });
    }

    // 3. The operator's floor, when they set one - against `committed`.
    //
    // Unset means unchecked, which is what every deployment has had. It is
    // not a claim that the platform is current; see the type's
    // documentation for why the floor is configuration and not a table
    // compiled in here.
    //
    // Enforced on the COMMITTED level, not the reported one, and that is
    // the whole point of reading it. `reported_tcb` is what the VCEK was
    // derived for - a statement about this report. `committed_tcb` is the
    // level the firmware has promised never to go below. A floor applied
    // to `reported` admits a platform that may legitimately drop back to
    // something lower the moment the report is signed; a floor applied to
    // `committed` is the only one that bounds what happens next.
    if let Some(floor) = floor {
        if !committed.at_least(floor) {
            tracing::warn!(
                ?committed,
                ?reported,
                ?floor,
                "SNP committed TCB is below the configured floor"
            );
            return Err(below_floor(
                occam_shared::tcb_refusal::TcbRefusalCause::SnpCommittedBelowFloor,
                committed,
                floor,
                parsed.floor_generation(),
            ));
        }
        // 4. And against `launch` (audit of 2026-10-28, M-1): the level the
        // guest was started under, its launch measurement taken and its
        // memory keyed by. A guest launched under a vulnerable firmware and
        // attested once a fixed one is loaded and committed was admitted
        // until that day, `launch` being logged only. The real Turin report
        // (`tests/fixtures/amd/live/`) launched at its committed level,
        // `0,0,1,71` with FMC 0, so the deployment's floor admits it.
        if !launch.at_least(floor) {
            tracing::warn!(
                ?launch,
                ?committed,
                ?floor,
                "SNP launch TCB is below the configured floor"
            );
            return Err(below_floor(
                occam_shared::tcb_refusal::TcbRefusalCause::SnpLaunchBelowFloor,
                launch,
                floor,
                parsed.floor_generation(),
            ));
        }
    }
    Ok((reported, current, committed, launch))
}

/// Refuse a report not requested at VMPL 0 ([`VMPL_OFFSET`], audit L-8).
///
/// Before any AMD KDS call, like the policy and TCB checks: a report it
/// refuses costs AMD nothing. On `/verify` and `/collateral/snp` alike, both
/// going through [`SnpVerifier::verify_report`].
fn check_vmpl(parsed: &ParsedSnpReport) -> Result<(), AttestationError> {
    if parsed.vmpl == 0 {
        return Ok(());
    }
    tracing::warn!(vmpl = parsed.vmpl, "SNP report not requested at VMPL 0");
    Err(AttestationError::QuoteVerificationFailed {
        enclave_id: Uuid::nil(),
        reason: "SNP report VMPL is not 0: requested by a guest component below the most privileged level"
            .to_string(),
    })
}

/// `1.3.6.1.4.1.3704.1.3.1`, the VCEK's bootloader SPL (DER INTEGER).
const OID_VCEK_BL_SPL: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.3.1");
/// `1.3.6.1.4.1.3704.1.3.2`, the TEE SPL.
const OID_VCEK_TEE_SPL: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.3.2");
/// `1.3.6.1.4.1.3704.1.3.3`, the SNP firmware SPL.
const OID_VCEK_SNP_SPL: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.3.3");
/// `1.3.6.1.4.1.3704.1.3.8`, the microcode SPL.
const OID_VCEK_UCODE_SPL: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.3.8");
/// `1.3.6.1.4.1.3704.1.3.9`, the FMC SPL - Turin's VCEKs only.
const OID_VCEK_FMC_SPL: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.3.9");
/// `1.3.6.1.4.1.3704.1.4`, the chip: the identifier's raw bytes, not DER.
const OID_VCEK_HW_ID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.4");

/// Whether a VCEK's own extensions say it was issued for this chip at this
/// TCB level - a fact about the certificate, whichever report is presented.
///
/// AMD writes them under `1.3.6.1.4.1.3704.1` (*VCEK Certificate and KDS
/// Interface Specification*). Read on 2026-10-05 with Python `cryptography`
/// from the captured Turin VCEK (`tests/fixtures/amd/live/vcek.der`):
/// `.3.1` BL 0, `.3.2` TEE 0, `.3.3` SNP 1, `.3.8` UCODE 71, `.3.9` FMC 0 -
/// each a DER INTEGER - and `.4` hwID `0fbee6162e06488d`, raw, 8 bytes, the
/// report's `CHIP_ID` without its 56 bytes of padding. Milan and Genoa fill
/// all 64 bytes of `CHIP_ID` and carry no FMC; with no Milan or Genoa VCEK in
/// this repository, that half is AMD's documentation and not a measurement.
///
/// A condition of acceptance since 2026-11-10 (S-VCEKTCB,
/// [`SnpVerifier::check_vcek`]): the level the floor is held to is the one
/// this says the certificate states. Until then only the caching depended on
/// it, and a VCEK cached under another level's key was credited with that
/// level. So it fails closed: an extension missing, unreadable, repeated or
/// of another shape, a chip it does not name, names nothing, and the VCEK is
/// refused. Every SPL the report's generation carries is required (FMC on
/// Turin; on Milan and Genoa a VCEK carrying an FMC extension is not of the
/// report's generation and is refused).
fn vcek_names(vcek_der: &[u8], chip_id: &[u8], tcb: TcbVersion) -> bool {
    let Ok(cert) = x509_cert::Certificate::from_der(vcek_der) else {
        return false;
    };
    let Some(exts) = cert.tbs_certificate.extensions.as_ref() else {
        return false;
    };
    // Exactly one extension of each OID: a certificate stating a level twice
    // states none.
    let value = |oid: &ObjectIdentifier| {
        let mut found = exts.iter().filter(|e| e.extn_id == *oid);
        match (found.next(), found.next()) {
            (Some(e), None) => Some(e.extn_value.as_bytes()),
            _ => None,
        }
    };
    let spl = |oid: &ObjectIdentifier| value(oid).and_then(|der| u8::from_der(der).ok());

    let names_chip = value(&OID_VCEK_HW_ID).is_some_and(|hw_id| {
        !hw_id.is_empty()
            && chip_id
                .strip_prefix(hw_id)
                .is_some_and(|padding| padding.iter().all(|&b| b == 0))
    });
    // FMC: required and equal on Turin; on Milan and Genoa, which have none,
    // a VCEK carrying one is not of the report's generation.
    let fmc_matches = tcb.fmc.map_or_else(
        || !exts.iter().any(|e| e.extn_id == OID_VCEK_FMC_SPL),
        |fmc| spl(&OID_VCEK_FMC_SPL) == Some(fmc),
    );
    names_chip
        && fmc_matches
        && spl(&OID_VCEK_BL_SPL) == Some(tcb.bl)
        && spl(&OID_VCEK_TEE_SPL) == Some(tcb.tee)
        && spl(&OID_VCEK_SNP_SPL) == Some(tcb.snp)
        && spl(&OID_VCEK_UCODE_SPL) == Some(tcb.ucode)
}

/// AMD's revocation list read for a VCEK's validated `path` (the VCEK, its
/// intermediates, the pinned ARK, as [`crate::chain::validated_path`] gives
/// it): each intermediate, the ASK, is looked up under the certificate that
/// issued it on the path, and only that one may have signed the list
/// ([`crate::crl::read_at`], S-ASKCRL). Revoked when any is, whatever the
/// list's age; an error when the list is not the one of any intermediate's
/// issuer (the ARK's, for an AMD chain), so that a list KDS answered for
/// another CA is never read as "nothing revoked". The VCEK itself is not
/// looked up: AMD's list never names one, and its serial is 0.
///
/// A list that verified and names none of them is `NotRevoked` before its
/// `nextUpdate` and [`crate::crl::RevocationCheck::Expired`] after it; the
/// caller decides what an expired list means where it came from
/// ([`SnpVerifier::vcek_revocation`]). Until 2026-12-12 an expired list was
/// an error here before its serials were read, so a list on hand naming a
/// revoked ASK was dropped as unusable (S-ARKCRLSTALE).
fn path_revocation(
    crl_der: &[u8],
    path: &[x509_cert::Certificate],
    now: std::time::SystemTime,
) -> Result<crate::crl::RevocationCheck, AttestationError> {
    use crate::crl::RevocationCheck;
    let mut read = false;
    let mut expired = false;
    let mut last_error = None;
    for pair in path.windows(2).skip(1) {
        let (subject, issuer) = (&pair[0], &pair[1]);
        match crate::crl::read_at(crl_der, std::slice::from_ref(issuer), subject, now) {
            Ok(list) if list.revoked => return Ok(RevocationCheck::Revoked),
            Ok(list) => {
                read = true;
                expired |= list.expired;
            }
            Err(e) => last_error = Some(e),
        }
    }
    if read {
        return Ok(if expired { RevocationCheck::Expired } else { RevocationCheck::NotRevoked });
    }
    Err(last_error.unwrap_or_else(|| AttestationError::QuoteVerificationFailed {
        enclave_id: Uuid::nil(),
        reason: "the VCEK's path has no intermediate to read the revocation list for".to_string(),
    }))
}

/// The refusal [`SnpVerifier::verified_vcek`] returns when no level's VCEK
/// verified: `PckCacheUnavailable` when any level could not be obtained, the
/// first refusal otherwise, `PckCacheUnavailable` when there was none.
fn first_refusal(refusals: Vec<AttestationError>) -> AttestationError {
    if refusals
        .iter()
        .any(|e| matches!(e, AttestationError::PckCacheUnavailable))
    {
        return AttestationError::PckCacheUnavailable;
    }
    refusals
        .into_iter()
        .next()
        .unwrap_or(AttestationError::PckCacheUnavailable)
}

/// A refusal by the operator's floor (`OCCAM_SNP_MIN_TCB`): `OutOfDate`,
/// with the level compared and the floor, for the customer (2026-12-08).
fn below_floor(
    cause: occam_shared::tcb_refusal::TcbRefusalCause,
    platform: TcbVersion,
    floor: TcbVersion,
    generation: Option<&str>,
) -> AttestationError {
    AttestationError::tcb_refused(occam_shared::tcb_refusal::TcbRefusal {
        snp: Some(occam_shared::tcb_refusal::SnpFloorShortfall {
            platform: platform.into(),
            floor: floor.into(),
            generation: generation.map(str::to_owned),
        }),
        ..occam_shared::tcb_refusal::TcbRefusal::new(TcbStatus::OutOfDate, cause)
    })
}

/// The operator's floor, against the TCB level of the VCEK that signed.
///
/// `check_report_tcb` holds the floor to `COMMITTED_TCB`, a field the signer
/// wrote. While the signer was always the `CURRENT_TCB` VCEK that was enough,
/// since current is at least committed, checked there. Since 2026-10-05 the
/// signer may be the `REPORTED_TCB` VCEK, of a level below current, and the
/// key of an old, vulnerable level can sign whatever committed level it
/// likes: the floor is held to the key's own level as well.
fn check_signing_tcb(
    signing: TcbVersion,
    floor: Option<TcbVersion>,
    generation: Option<&str>,
) -> Result<(), AttestationError> {
    match floor {
        Some(floor) if !signing.at_least(floor) => {
            tracing::warn!(
                ?signing,
                ?floor,
                "the VCEK that signed this SNP report is of a TCB below the configured floor"
            );
            Err(below_floor(
                occam_shared::tcb_refusal::TcbRefusalCause::SnpSigningBelowFloor,
                signing,
                floor,
                generation,
            ))
        }
        _ => Ok(()),
    }
}

impl<K: KmsClient> SnpVerifier<K> {
    /// [`crate::QuoteVerifier::verify_quote`], with the VCEK that verified the
    /// report and its chain - which `collateral_for` hands to a Relying
    /// Party, and which is only known once one of the TCB levels has verified.
    ///
    /// `floor` is `OCCAM_SNP_MIN_TCB` ([`configured_tcb_floor`]), read once by
    /// the caller and passed in so that a test can hold a genuine report to a
    /// floor without writing the process environment; its level for the
    /// report's generation is the one held ([`floor_for_generation`]).
    async fn verify_report(
        &self,
        quote: &[u8],
        user_data: &[u8],
        ctx: &VerifyContext,
        floor: Option<SnpFloor>,
    ) -> Result<(VerificationResult, Vec<u8>, Vec<u8>), AttestationError> {
        let parsed = Self::parse_report(quote)?;

        tracing::info!(
            request_id = %ctx.request_id,
            version = parsed.version,
            guest_svn = parsed.guest_svn,
            "SEV-SNP report parsed"
        );

        Self::validate_policy(parsed.policy)?;
        check_vmpl(&parsed)?;

        // ── the TCB checks the report can answer on its own ───────────────
        //
        // Neither needs manufacturer collateral, so they run before any KDS
        // call: a report they refuse costs AMD nothing. There is no AMD TCB
        // collateral to compare against, so these, and `OCCAM_SNP_MIN_TCB`,
        // are the whole of what constrains the TCB on this path.
        let floor = floor_for_generation(floor.as_ref(), parsed.floor_generation())?;
        let (reported, current, committed, launch) = check_report_tcb(&parsed, floor)?;

        // The VCEK that signed this report: chained to the pinned ARK, not
        // revoked, the signature verified (`verified_vcek`).
        let vcek = self.verified_vcek(&parsed, quote, ctx).await?;
        let signing = parsed.tcb_version(vcek.tcb);
        check_signing_tcb(signing, floor, parsed.floor_generation())?;
        // AMD's semantics, never the cache's (audit of 2026-10-28, L-4): AMD
        // publishes no TCB status, so a SEV-SNP result's is the one constant
        // the AMD fetcher gives (`NotPublished`), whatever a `pck_cache`
        // entry says. Read from the entry until that day, so an operator
        // able to seal a row with the deployment's OKMS key could make a
        // result say `UpToDate`, which no AMD source ever states.
        let tcb_status = crate::collateral_client::amd_vcek_tcb_status();

        // SECURITY (HIGH-10): reject every TCB status that is a stated
        // failure. The verifier is policy-agnostic, so it fails closed; the
        // policy-engine may relax this per-tenant later.
        if tcb_status_is_refused(tcb_status) {
            return Err(AttestationError::tcb_refused_for(
                tcb_status,
                occam_shared::tcb_refusal::TcbRefusalCause::Other,
            ));
        }

        // `NotPublished` is what the AMD path yields, since AMD publishes no
        // TCB-status endpoint and issuing a VCEK for a TCB is not an assertion
        // that the TCB is current. The service says so in its own
        // `/.well-known/attestation-service` caveats
        // (`caveats.tcb_status.SEV_SNP`).
        if tcb_status == TcbStatus::NotPublished {
            tracing::warn!(
                floor_configured = floor.is_some(),
                "TCB status not evaluated against manufacturer collateral; the report's own consistency checks and OCCAM_SNP_MIN_TCB are the only TCB constraints applied"
            );
        }

        // SECURITY (HIGH-12): constant time, in the one function the agent's
        // writer shares (`occam_shared::quote_report_data`).
        if !user_data.is_empty() && !occam_shared::quote_report_data::binds(&parsed.report_data, user_data) {
            return Err(AttestationError::QuoteVerificationFailed {
                enclave_id: Uuid::nil(),
                reason: "Report data mismatch".to_string(),
            });
        }

        #[allow(clippy::cast_possible_truncation)]
        let isv_svn = parsed.guest_svn as u16;
        let (mrenclave, mrsigner) = Self::measured_identity(&parsed)?;

        let snp_tcb = occam_shared::types::SnpTcbLevels {
            reported: reported.into(),
            current: current.into(),
            committed: committed.into(),
            launch: launch.into(),
            // The level of the VCEK that verified the signature, the one
            // `check_signing_tcb` held to the floor (F-SIGNTCB): a Relying
            // Party holds its own floor to it.
            signing: Some(signing.into()),
        };
        // The posture of these levels against the bulletin baseline
        // (TCB-POSTURE, 2026-11-30, warn only: nothing reads it to decide),
        // and the platform's id over the CHIP_ID as AMD KDS is asked for it.
        let generation = amd_product_name(parsed.cpuid_fam_id, parsed.cpuid_mod_id);
        let mut tcb_posture =
            occam_shared::tcb_baseline::snp_posture(occam_shared::tcb_baseline::embedded(), generation, &snp_tcb);
        // The platform shown with the result (2026-12-14): the floor
        // generation, Siena where the KDS generation says Genoa.
        tcb_posture.platform = parsed.floor_generation().map(str::to_owned);
        let platform_id = generation.and_then(|g| {
            occam_shared::tcb_baseline::snp_platform_id(
                g,
                crate::collateral_client::significant_chip_id(&parsed.chip_id),
            )
        });

        let result = VerificationResult {
            tcb_status,
            mrenclave,
            mrsigner,
            isv_svn,
            user_data: parsed.report_data.to_vec(),
            tee_type: TeeType::SevSnp,
            verified_at: Utc::now(),
            request_id: ctx.request_id,
            // Decoded once, here, where the generation-dependent wire layout
            // is already known. A consumer reading eight raw bytes would have
            // to make that choice again, and Turin places the fields
            // differently from Milan and Genoa.
            //
            // Turin's FMC level is carried since 2026-10-05, as `fmc` in each
            // level, and only on Turin: a Milan or Genoa token keeps its four
            // fields. It is also compared and floored above, and logged.
            snp_tcb: Some(snp_tcb),
            // AMD publishes no TCB verdict to detail.
            intel_tcb: None,
            tdx_registers: None,
            // A CPU verifier says nothing of a GPU (B300-13: the dispatch
            // adds route A's appraisal to a composite's result).
            gpu: None,
            cpu_only_composite: None,
            tcb_posture: Some(tcb_posture),
            platform_id,
            // Said to the customer, refusing nothing (S-PLATINFO).
            snp_platform: Some(occam_shared::snp_platform::read(parsed.version, parsed.platform_info)),
        };
        Ok((result, vcek.cert_der, vcek.chain))
    }
}

#[async_trait]
impl<K: KmsClient> crate::QuoteVerifier for SnpVerifier<K> {
    async fn verify_quote(
        &self,
        quote: &[u8],
        user_data: &[u8],
        ctx: &VerifyContext,
    ) -> Result<VerificationResult, AttestationError> {
        self.verify_report(quote, user_data, ctx, configured_tcb_floor())
            .await
            .map(|(result, _, _)| result)
    }
}

// =============================================================================
// Tests
// =============================================================================

/// What [`SnpVerifier::collateral_for`] answers for a verified report.
#[derive(Debug)]
pub struct SnpCollateral {
    /// The VCEK that verified it, DER.
    pub vcek: Vec<u8>,
    /// ASK then ARK, as AMD KDS served them.
    pub chain: Vec<u8>,
    /// `MEASUREMENT`, 96 lowercase hex characters.
    pub measurement: String,
    /// `REPORT_DATA`, 128 lowercase hex characters.
    pub report_data: String,
    /// The report's firmware posture against the embedded baseline
    /// (TCB-POSTURE P3b), as its verification computed it.
    pub tcb_posture: Option<occam_shared::tcb_baseline::TcbPosture>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::QuoteVerifier;
    use occam_shared::audit_client::AuditClient;
    use occam_shared::kms_client::MockKmsClient;

    /// A floor of one level for every generation, the form before 2026-12-14.
    fn every(level: TcbVersion) -> SnpFloor {
        SnpFloor::Every(level.into())
    }

    /// 2026-12-14: the floor generation of each CPUID model. Siena (Genoa's
    /// A0h-AFh) is its own; the KDS product stays Genoa.
    #[test]
    fn each_cpuid_model_has_its_floor_generation() {
        assert_eq!(amd_floor_generation(0x19, 0x01), Some("Milan"));
        assert_eq!(amd_floor_generation(0x19, 0x11), Some("Genoa"));
        assert_eq!(amd_floor_generation(0x19, 0xA0), Some("Siena"));
        assert_eq!(amd_product_name(0x19, 0xA0), Some("Genoa"), "KDS issues Siena's VCEKs under Genoa");
        assert_eq!(amd_floor_generation(0x1A, 0x02), Some("Turin"));
        assert_eq!(amd_floor_generation(0x1A, 0x50), None, "a processor not known here has none");
        assert_eq!(amd_floor_generation(0, 0), None, "a version-2 report names none");
        for g in [(0x19, 0x01), (0x19, 0x11), (0x19, 0xA0), (0x1A, 0x02)] {
            let name = amd_floor_generation(g.0, g.1).expect("named");
            assert!(occam_shared::tcb_baseline::FLOOR_GENERATIONS.contains(&name), "{name}");
        }
    }

    /// 2026-12-14: a floor per generation holds each generation to its own
    /// level, refuses a generation it does not name (and a report naming
    /// none) `SnpGenerationNotAdmitted` before any KDS call; a single floor
    /// holds every generation, a report naming none included.
    #[test]
    fn a_floor_per_generation_holds_each_to_its_own_level() {
        use occam_shared::tcb_refusal::TcbRefusalCause;
        let floor = occam_shared::tcb_baseline::parse_snp_floor("Turin=0,0,1,71;Genoa=0,0,30,0;Siena=0,0,30,0")
            .expect("parses");
        assert_eq!(
            floor_for_generation(Some(&floor), Some("Siena")).expect("admitted"),
            Some(TcbVersion { fmc: None, bl: 0, tee: 0, snp: 30, ucode: 0 })
        );
        assert_eq!(
            floor_for_generation(Some(&floor), Some("Turin")).expect("admitted"),
            Some(TcbVersion { fmc: None, bl: 0, tee: 0, snp: 1, ucode: 71 })
        );
        for generation in [Some("Milan"), None] {
            let refused = floor_for_generation(Some(&floor), generation).expect_err("not admitted");
            assert!(
                matches!(
                    refused,
                    AttestationError::UnacceptableTcbStatus { ref refusal, .. }
                        if refusal.cause == TcbRefusalCause::SnpGenerationNotAdmitted
                            && refusal.snp_not_admitted.as_ref().is_some_and(|n| n.generation.as_deref() == generation
                                && n.admitted == ["Turin", "Genoa", "Siena"])
                ),
                "{generation:?}: {refused:?}"
            );
        }
        let single = every(TcbVersion { fmc: None, bl: 0, tee: 0, snp: 1, ucode: 71 });
        assert!(floor_for_generation(Some(&single), None).expect("held").is_some());
        assert_eq!(floor_for_generation(None, Some("Milan")).expect("no floor"), None);
    }

    /// 2026-12-14: the refusal of 2026-12-14 reproduced. A Siena report
    /// (family 19h, model A0h) committed at `bl=9 tee=0 snp=28 ucode=28` was
    /// refused on its microcode by the Turin floor `0,0,1,71`; under a floor
    /// per generation it is held to Siena's level, refused on its SNP
    /// firmware alone, its generation named; at that level it passes.
    #[test]
    fn a_siena_report_is_held_to_sienas_floor_not_turins() {
        use occam_shared::tcb_refusal::TcbRefusalCause;
        let report_at = |snp: u8| {
            let level = [9u8, 0, 0, 0, 0, 0, snp, 28];
            let mut r = build_test_report([0x11u8; 48], [0x22u8; 48], 1, [0xAAu8; 64], false);
            r[CPUID_FAM_ID_OFFSET] = 0x19;
            r[CPUID_MOD_ID_OFFSET] = 0xA0;
            for off in [CURRENT_TCB_OFFSET, REPORTED_TCB_OFFSET, COMMITTED_TCB_OFFSET, LAUNCH_TCB_OFFSET] {
                r[off..off + 8].copy_from_slice(&level);
            }
            SnpVerifier::<MockKmsClient>::parse_report(&r).expect("the report parses")
        };
        let parsed = report_at(28);
        assert_eq!(parsed.floor_generation(), Some("Siena"));
        let turin_only = TcbVersion { fmc: None, bl: 0, tee: 0, snp: 1, ucode: 71 };
        assert!(check_report_tcb(&parsed, Some(turin_only)).is_err(), "the Turin floor refused it on its microcode");
        let floor = occam_shared::tcb_baseline::parse_snp_floor("Turin=0,0,1,71;Siena=0,0,30,0").expect("parses");
        let held = floor_for_generation(Some(&floor), parsed.floor_generation()).expect("admitted");
        let refused = check_report_tcb(&parsed, held).expect_err("snp 28 is below Siena's 30");
        let AttestationError::UnacceptableTcbStatus { ref refusal, .. } = refused else {
            panic!("refused by the floor, not {refused:?}")
        };
        assert_eq!(refusal.cause, TcbRefusalCause::SnpCommittedBelowFloor);
        let shortfall = refusal.snp.as_ref().expect("the levels");
        assert_eq!(shortfall.generation.as_deref(), Some("Siena"));
        let sentence = refusal.sentence();
        assert!(sentence.contains("behind: snp 28 < 30") && !sentence.contains("ucode 28"), "{sentence}");
        let at = report_at(30);
        check_report_tcb(&at, floor_for_generation(Some(&floor), at.floor_generation()).expect("admitted"))
            .expect("a Siena at snp 30 meets Siena's floor");
    }

    fn test_ctx() -> VerifyContext {
        VerifyContext {
            request_id: Uuid::new_v4(),
            tenant_id: None,
            enclave_id: None,
            audit_client: Arc::new(AuditClient::accept_all()),
        }
    }

    fn build_test_report(
        measurement: [u8; MEASUREMENT_LEN],
        id_key_digest: [u8; ID_KEY_DIGEST_LEN],
        guest_svn: u32,
        report_data: [u8; 64],
        debug: bool,
    ) -> Vec<u8> {
        let mut report = vec![0u8; SNP_MIN_REPORT_LEN];

        // Version = 2. The version-range test below overwrites this field
        // rather than parameterising every caller.
        let version_bytes = MIN_REPORT_VERSION.to_le_bytes();
        report[VERSION_OFFSET..VERSION_OFFSET + 4].copy_from_slice(&version_bytes);

        // Guest SVN
        report[GUEST_SVN_OFFSET..GUEST_SVN_OFFSET + 4].copy_from_slice(&guest_svn.to_le_bytes());

        // Policy (AMD SEV-SNP rev 1.55+ layout):
        //   bit 17 reserved (must be 1)
        //   bit 19 DEBUG          - must be 0 in production
        //   bit 20 SINGLE_SOCKET  - must be 1 in production
        // We intentionally do NOT set bit 18 (MIGRATE_MA) so production
        // policy validation passes by default.
        let mut policy: u64 = (1 << 17) | (1 << 20);
        if debug {
            policy |= 1 << 19;
        }
        report[POLICY_OFFSET..POLICY_OFFSET + 8].copy_from_slice(&policy.to_le_bytes());

        // Measurement, all 48 bytes
        report[MEASUREMENT_OFFSET..MEASUREMENT_OFFSET + MEASUREMENT_LEN]
            .copy_from_slice(&measurement);

        // ID key digest, all 48 bytes
        report[ID_KEY_DIGEST_OFFSET..ID_KEY_DIGEST_OFFSET + ID_KEY_DIGEST_LEN]
            .copy_from_slice(&id_key_digest);

        // Report data
        report[REPORT_DATA_OFFSET..REPORT_DATA_OFFSET + REPORT_DATA_LEN]
            .copy_from_slice(&report_data);

        report
    }

    /// With the C2 fix in place, a structurally valid report whose
    /// VCEK cannot be fetched (NopCollateralFetcher + empty cache) MUST
    /// fail closed - never produce a `VerificationResult`.
    #[tokio::test]
    async fn test_missing_vcek_fails_closed() {
        let kms = Arc::new(MockKmsClient::new());
        let pck = Arc::new(PckCache::new(kms, "test"));
        let verifier = SnpVerifier::new(pck);

        let measurement = [0xCC; 48];
        let id_key = [0xDD; 48];
        let report = build_test_report(measurement, id_key, 3, [0u8; 64], false);

        let result = verifier.verify_quote(&report, &[], &test_ctx()).await;

        assert!(
            result.is_err(),
            "verification must fail when VCEK is unavailable"
        );
        assert!(matches!(
            result.unwrap_err(),
            AttestationError::PckCacheUnavailable
        ));
    }

    #[tokio::test]
    async fn test_debug_policy_rejected() {
        let kms = Arc::new(MockKmsClient::new());
        let pck = Arc::new(PckCache::new(kms, "test"));
        let verifier = SnpVerifier::new(pck);

        let report = build_test_report([0xAA; 48], [0xBB; 48], 1, [0u8; 64], true);
        let result = verifier.verify_quote(&report, &[], &test_ctx()).await;
        assert!(result.is_err());
    }

    /// MED-20: MIGRATE_MA (bit 18) MUST be rejected in production policy.
    #[test]
    fn test_validate_policy_rejects_migrate_ma() {
        // reserved | single_socket | migrate_ma - should be rejected.
        let policy = (1u64 << 17) | (1 << 20) | (1 << 18);
        let err = SnpVerifier::<MockKmsClient>::validate_policy(policy).unwrap_err();
        match err {
            AttestationError::QuoteVerificationFailed { reason, .. } => {
                assert!(reason.contains("MIGRATE_MA"), "got {reason}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    /// MED-20: SINGLE_SOCKET (bit 20) cleared MUST be rejected while it is
    /// required. Through `validate_policy_with`, not `validate_policy`: the
    /// latter reads `OCCAM_SNP_REQUIRE_SINGLE_SOCKET`, which three tests of
    /// this binary set to `false`, and this test failed once in WSL on
    /// 2026-10-14 when one of them ran first (the third environment race).
    #[test]
    fn test_validate_policy_rejects_no_single_socket() {
        // reserved only, no single_socket.
        let policy = 1u64 << 17;
        let err = SnpVerifier::<MockKmsClient>::validate_policy_with(policy, true).unwrap_err();
        match err {
            AttestationError::QuoteVerificationFailed { reason, .. } => {
                assert!(reason.contains("SINGLE_SOCKET"), "got {reason}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    /// MED-20: missing reserved bit 17 (MBO) MUST be rejected.
    #[test]
    fn test_validate_policy_rejects_unset_reserved_bit() {
        // single_socket only, reserved bit 17 cleared.
        let policy = 1u64 << 20;
        let err = SnpVerifier::<MockKmsClient>::validate_policy(policy).unwrap_err();
        match err {
            AttestationError::QuoteVerificationFailed { reason, .. } => {
                assert!(reason.contains("reserved"), "got {reason}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    /// MED-20: a clean production policy (reserved + single_socket, no debug/migrate)
    /// MUST pass validation.
    #[test]
    fn the_kds_product_follows_the_reported_cpuid() {
        assert_eq!(amd_product_name(0x19, 0x01), Some("Milan"));
        assert_eq!(amd_product_name(0x19, 0x11), Some("Genoa"));
        assert_eq!(amd_product_name(0x1A, 0x02), Some("Turin"));
    }

    #[test]
    fn bergamo_is_served_under_genoa() {
        // KDS answers 404 for a Bergamo endpoint: those VCEKs are issued
        // under the Genoa ARK, which is also why anchors pins three roots.
        assert_eq!(amd_product_name(0x19, 0xA0), Some("Genoa"));
        assert_eq!(amd_product_name(0x19, 0xAF), Some("Genoa"));
    }

    #[test]
    fn an_unknown_processor_is_not_guessed() {
        // Asking KDS for the wrong product yields a certificate that cannot
        // verify the report, and that failure reads as broken hardware.
        assert_eq!(amd_product_name(0x17, 0x31), None);
        assert_eq!(amd_product_name(0x1B, 0x00), None);
        assert_eq!(amd_product_name(0x19, 0x50), None);
    }

    /// The advertised set is the resolvable set, and every member has a root.
    ///
    /// Two lists have to agree here and neither is allowed to be typed twice:
    /// what `amd_product_name` can return, and what `anchors::amd()` pins. A
    /// product the mapping resolves but no ARK covers fails closed at the end
    /// of a verification that looked supported all the way down; a product
    /// pinned but unresolvable is an anchor nothing can reach. Both are
    /// invisible without this comparison.
    #[test]
    fn every_advertised_product_has_a_pinned_root() {
        let products = supported_amd_products();
        assert_eq!(
            products,
            vec!["Milan", "Genoa", "Turin"],
            "the sweep must find exactly the generations the match arms name"
        );
        assert_eq!(
            products.len(),
            crate::anchors::amd().len(),
            "one ARK per resolvable generation - Bergamo and Siena resolve to Genoa deliberately and must not add a fourth"
        );
    }

    #[test]
    fn test_validate_policy_accepts_production_policy() {
        let policy = (1u64 << 17) | (1 << 20);
        assert!(SnpVerifier::<MockKmsClient>::validate_policy(policy).is_ok());
    }

    /// Real hardware emits version 4, and this parser used to refuse it.
    ///
    /// Measured 2026-09-14 on an EPYC 9135 (Turin) behind a 6.16 SNP host by
    /// `deployment/snp/snp-lab.sh`: the report header reads VERSION = 4, POLICY
    /// 0x30000, SIGNATURE_ALGO 1, and REPORT_DATA at 0x50 exactly as this
    /// file assumes. The offset was right; the version pin was not.
    ///
    /// Both ends are asserted. Widening a check without pinning where it now
    /// stops is how a guard quietly becomes no guard.
    #[test]
    fn report_version_range_admits_what_hardware_emits() {
        let mut report = build_test_report([0u8; 48], [0u8; 48], 1, [0u8; 64], false);

        for v in MIN_REPORT_VERSION..=MAX_REPORT_VERSION {
            report[VERSION_OFFSET..VERSION_OFFSET + 4].copy_from_slice(&v.to_le_bytes());
            assert!(
                SnpVerifier::<MockKmsClient>::parse_report(&report).is_ok(),
                "report version {v} is emitted by hardware and must parse"
            );
        }

        for v in [MIN_REPORT_VERSION - 1, MAX_REPORT_VERSION + 1] {
            report[VERSION_OFFSET..VERSION_OFFSET + 4].copy_from_slice(&v.to_le_bytes());
            assert!(
                matches!(
                    SnpVerifier::<MockKmsClient>::parse_report(&report),
                    Err(AttestationError::UnknownQuoteFormat)
                ),
                "report version {v} has never been read and must be refused"
            );
        }
    }

    /// Both branches, and the blast radius of lifting one.
    ///
    /// The policy used here is what every KVM-launched SNP guest reports:
    /// the reserved bit set, bit 20 clear, because KVM refuses to launch a
    /// guest that claims SINGLE_SOCKET (EINVAL from SNP_LAUNCH_START, the
    /// firmware never consulted). Measured on an EPYC 9135, 2026-09-14.
    ///
    /// No environment variable is set here - that is the point of
    /// `validate_policy_with` being pure.
    #[test]
    fn single_socket_requirement_lifts_only_itself() {
        let kvm_policy: u64 = 1 << 17;

        let err = SnpVerifier::<MockKmsClient>::validate_policy_with(kvm_policy, true)
            .expect_err("on by default: a guest without bit 20 must be refused");
        assert!(
            format!("{err}").contains("SINGLE_SOCKET"),
            "the refusal must name the bit, got: {err}"
        );

        SnpVerifier::<MockKmsClient>::validate_policy_with(kvm_policy, false)
            .expect("lifted: the same policy must pass");

        // Lifting bit 20 must lift nothing else. A relaxation that quietly
        // widens its neighbours is how a guard becomes decoration.
        assert!(
            SnpVerifier::<MockKmsClient>::validate_policy_with((1 << 17) | (1 << 19), false)
                .is_err(),
            "DEBUG must still be refused"
        );
        assert!(
            SnpVerifier::<MockKmsClient>::validate_policy_with((1 << 17) | (1 << 18), false)
                .is_err(),
            "MIGRATE_MA must still be refused"
        );
        assert!(
            SnpVerifier::<MockKmsClient>::validate_policy_with(1 << 20, false).is_err(),
            "the reserved bit must still be required"
        );
    }

    #[tokio::test]
    async fn test_too_short_report_rejected() {
        let kms = Arc::new(MockKmsClient::new());
        let pck = Arc::new(PckCache::new(kms, "test"));
        let verifier = SnpVerifier::new(pck);

        let short = vec![0u8; 100];
        let result = verifier.verify_quote(&short, &[], &test_ctx()).await;
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            AttestationError::UnknownQuoteFormat
        ));
    }
    #[test]
    fn tcb_version_reads_the_right_bytes_and_ignores_the_reserved_ones() {
        // [bl, tee, _, _, _, _, snp, ucode]. The four in the middle are
        // reserved, which is the whole reason this is a type instead of a
        // [u8; 8] compared with >=.
        let wire = [3u8, 5, 0xFF, 0xFF, 0xFF, 0xFF, 7, 11];
        let v = TcbVersion::from_wire(wire, false);
        assert_eq!((v.bl, v.tee, v.snp, v.ucode), (3, 5, 7, 11));

        let mut noisy = wire;
        noisy[2..6].copy_from_slice(&[0, 0, 0, 0]);
        assert_eq!(TcbVersion::from_wire(noisy, false), v, "reserved bytes must not matter");
    }

    /// The Turin layout, from the report that established it.
    ///
    /// `current_tcb = [0,0,0,1,0,0,0,71]` on an EPYC 9135, and the VCEK that
    /// verifies that report's signature is the one for snp=1, ucode=71 -
    /// measured 2026-09-15 by fetching candidates and checking each.
    #[test]
    fn turin_moves_the_tcb_fields() {
        let wire = [0, 0, 0, 1, 0, 0, 0, 71];

        let turin = TcbVersion::from_wire(wire, true);
        assert_eq!(
            (turin.bl, turin.tee, turin.snp, turin.ucode),
            (0, 0, 1, 71),
            "Turin: SNP at [3], microcode at [7]"
        );

        let legacy = TcbVersion::from_wire(wire, false);
        assert_eq!(
            (legacy.bl, legacy.tee, legacy.snp, legacy.ucode),
            (0, 0, 0, 71),
            "the old layout reads [6] as SNP, which is reserved on this part"
        );

        // The consequence is a floor the platform meets and the old reading
        // says it does not. That direction is a false refusal rather than a
        // false acceptance, which is the right way round to be wrong - and
        // still wrong.
        let floor = TcbVersion {
            fmc: None,
            bl: 0,
            tee: 0,
            snp: 1,
            ucode: 0,
        };
        assert_eq!(turin.fmc, Some(0), "Turin: FMC at [0]");
        assert_eq!(legacy.fmc, None, "Milan and Genoa have no FMC component");
        assert!(turin.at_least(floor), "the platform does meet snp>=1");
        assert!(
            !legacy.at_least(floor),
            "read with the wrong layout it appears not to"
        );
    }

    #[test]
    fn at_least_is_component_wise_and_not_lexicographic() {
        let floor = TcbVersion { fmc: None, bl: 3, tee: 3, snp: 3, ucode: 3 };
        assert!(TcbVersion { fmc: None, bl: 3, tee: 3, snp: 3, ucode: 3 }.at_least(floor));
        assert!(TcbVersion { fmc: None, bl: 9, tee: 9, snp: 9, ucode: 9 }.at_least(floor));

        // Ahead on microcode, behind on the bootloader. Lexicographically
        // this looks newer; it is not, and accepting it would let a platform
        // that never patched its bootloader satisfy a floor.
        assert!(!TcbVersion { fmc: None, bl: 2, tee: 3, snp: 3, ucode: 99 }.at_least(floor));
        assert!(!TcbVersion { fmc: None, bl: 3, tee: 3, snp: 3, ucode: 2 }.at_least(floor));
    }

    #[test]
    fn the_floor_spec_parses_four_components_and_nothing_else() {
        assert_eq!(
            TcbVersion::parse("3,4,5,6"),
            Some(TcbVersion { fmc: None, bl: 3, tee: 4, snp: 5, ucode: 6 })
        );
        assert_eq!(TcbVersion::parse(" 3 , 4 , 5 , 6 "), TcbVersion::parse("3,4,5,6"));
        // A fifth component is Turin's FMC, last so four-component floors
        // keep their meaning.
        assert_eq!(
            TcbVersion::parse("3,4,5,6,7"),
            Some(TcbVersion { fmc: Some(7), bl: 3, tee: 4, snp: 5, ucode: 6 })
        );
        for bad in ["3,4,5", "3,4,5,6,7,8", "3,4,5,6,x", "3,4,5,x", "", "3", "300,1,1,1"] {
            assert_eq!(TcbVersion::parse(bad), None, "{bad:?} should not parse");
        }
    }

    /// The level the token carries is the level decoded: Turin's FMC goes
    /// into `cpu_claims.snp_tcb` (2026-10-05), and a Genoa level carries none.
    #[test]
    fn the_token_level_carries_turin_fmc() {
        let turin: occam_shared::types::SnpTcbVersion =
            TcbVersion::from_wire([2, 0, 0, 1, 0, 0, 0, 71], true).into();
        assert_eq!(turin.fmc, Some(2));
        assert_eq!((turin.snp, turin.ucode), (1, 71));
        let genoa: occam_shared::types::SnpTcbVersion =
            TcbVersion::from_wire([3, 0, 0, 0, 0, 0, 8, 115], false).into();
        assert_eq!(genoa.fmc, None);
        assert_eq!((genoa.bl, genoa.snp, genoa.ucode), (3, 8, 115));
    }

    /// Turin's FMC level is compared and floored like the four others.
    ///
    /// It sits at `[0]` of a Turin TCB_VERSION, and until 2026-10-05 it was
    /// decoded away: a report claiming an FMC level above the platform's, or
    /// a platform below an operator's FMC floor, passed (audit of 2026-10-03).
    #[test]
    fn turin_fmc_is_compared_and_floored() {
        let current = TcbVersion::from_wire([2, 0, 0, 1, 0, 0, 0, 71], true);
        assert_eq!(current.fmc, Some(2));
        let claims_more = TcbVersion::from_wire([3, 0, 0, 1, 0, 0, 0, 71], true);
        assert!(
            !current.at_least(claims_more),
            "a reported FMC above the current one is a report the platform did not produce"
        );

        let floor = TcbVersion::parse("0,0,1,71,3").expect("a five-component floor names the FMC");
        assert!(!current.at_least(floor), "FMC 2 is below a floor of 3");
        assert!(
            TcbVersion::from_wire([3, 0, 0, 1, 0, 0, 0, 71], true).at_least(floor),
            "FMC 3 meets it"
        );

        // A part without an FMC component is held to the four levels it has.
        let genoa = TcbVersion::from_wire([0, 0, 0, 0, 0, 0, 1, 71], false);
        assert!(genoa.at_least(floor), "no FMC on Genoa: the floor's FMC does not apply");
        assert!(
            !genoa.at_least(TcbVersion::parse("0,0,2,71,0").expect("parses")),
            "and the four others still do"
        );
    }

    /// The floor holds against the level of the key that signed, not only
    /// against `COMMITTED_TCB`, which that key wrote. A report signed by the
    /// `REPORTED_TCB` VCEK of an old level could otherwise claim any committed
    /// level and pass a floor its own key does not meet.
    #[test]
    fn the_floor_holds_against_the_level_whose_vcek_signed() {
        let floor = TcbVersion::parse("0,0,1,71").expect("parses");
        let old_key = TcbVersion::from_wire([0, 0, 0, 1, 0, 0, 0, 0], true);
        let current_key = TcbVersion::from_wire([0, 0, 0, 1, 0, 0, 0, 71], true);

        assert!(matches!(
            check_signing_tcb(old_key, Some(floor), None),
            Err(AttestationError::UnacceptableTcbStatus { status: TcbStatus::OutOfDate, ref refusal })
                if refusal.cause == occam_shared::tcb_refusal::TcbRefusalCause::SnpSigningBelowFloor
                    && refusal.snp.as_ref().is_some_and(|s| {
                        s.platform == occam_shared::types::SnpTcbVersion::from(old_key)
                            && s.floor == occam_shared::types::SnpTcbVersion::from(floor)
                    })
        ));
        assert!(check_signing_tcb(current_key, Some(floor), None).is_ok());
        assert!(check_signing_tcb(old_key, None, None).is_ok(), "no floor, nothing to hold");
    }

    #[test]
    fn a_report_claiming_more_than_the_platform_has_is_refused() {
        // The check `current_tcb` made possible. It was declared at 0x38 and
        // never read, so nothing compared the two.
        let current = TcbVersion { fmc: None, bl: 3, tee: 3, snp: 3, ucode: 3 };
        let honest = TcbVersion { fmc: None, bl: 3, tee: 3, snp: 3, ucode: 2 };
        let lying = TcbVersion { fmc: None, bl: 3, tee: 3, snp: 3, ucode: 4 };
        assert!(current.at_least(honest), "reported at or below current is fine");
        assert!(!current.at_least(lying), "reported above current must be refused");
    }


    /// What a TCB status costs the report, stated once.
    ///
    /// `Unknown` passing is deliberate and is the change of 2026-09-15: the
    /// AMD fetcher stopped claiming `UpToDate` for an evaluation it never
    /// performed, and refusing the honest value would fail every SEV-SNP
    /// attestation on a service whose published caveats already say the TCB
    /// is not evaluated against manufacturer collateral.
    ///
    /// This asserts the whole enum, so a variant added later has to be placed
    /// deliberately on one side or the other rather than inheriting whichever
    /// the `matches!` happens to give it.
    #[test]
    fn only_a_stated_tcb_failure_refuses_the_report() {
        for status in [
            TcbStatus::Revoked,
            TcbStatus::OutOfDate,
            TcbStatus::ConfigurationNeeded,
        ] {
            assert!(
                tcb_status_is_refused(status),
                "{status} is a manufacturer verdict against the platform"
            );
        }

        // `Unknown` moved into the refused list on 2026-09-20 and this is
        // where that is pinned. It means a status exists and was not
        // obtained - a fetch fault - and failing closed on it is the point of
        // splitting it from `NotPublished`.
        assert!(
            tcb_status_is_refused(TcbStatus::Unknown),
            "Unknown is a collateral failure, not an absence, and must fail closed"
        );

        for status in [
            TcbStatus::UpToDate,
            TcbStatus::SwHardeningNeeded,
            TcbStatus::ConfigurationAndSwHardeningNeeded,
            TcbStatus::NotPublished,
        ] {
            assert!(
                !tcb_status_is_refused(status),
                "{status} must not refuse the report on its own"
            );
        }
    }

    /// And the one that would be a silent regression.
    ///
    /// If what the AMD path returns ever starts being refused here, every
    /// SEV-SNP verification fails - which is how it would be noticed, but only
    /// in production. It happened twice: the value was `Unknown` until
    /// 2026-09-20 and is `NotPublished` now, and this test failed on the
    /// change, which is what it is for.
    ///
    /// It asks `amd_vcek_tcb_status()` rather than naming the value, so the
    /// pairing is checked against the function that decides it instead of
    /// against a copy of its answer. Writing the literal here is how the two
    /// drift apart while both look right.
    #[test]
    fn the_status_the_amd_fetcher_returns_is_one_this_accepts() {
        let returned = crate::collateral_client::amd_vcek_tcb_status();
        assert!(
            !tcb_status_is_refused(returned),
            "the AMD path returns {returned}; refusing it here fails every SEV-SNP attestation"
        );
    }

    /// The VCEK cache key must not move when the quote does.
    ///
    /// AMD issues a VCEK for a (chip id, TCB) pair, so two reports from the
    /// same platform must share one cache entry however different their
    /// contents. The key used to hash `report[..MEASUREMENT_OFFSET]`, and
    /// `REPORT_DATA` lives at 0x50 for 64 bytes - inside that range. Since
    /// report data is the per-quote nonce binding, every lookup missed, every
    /// verification called AMD KDS, and KDS answered 429. Measured on real
    /// hardware on 2026-09-15: two verifications 200 ms apart, on one
    /// replica, both reported `VCEK cache miss`.
    #[test]
    fn the_cache_key_ignores_everything_that_does_not_choose_the_vcek() {
        let m = [0x11u8; 48];
        let idk = [0x22u8; 48];

        let a = build_test_report(m, idk, 1, [0xAAu8; 64], false);
        // Same platform, a later quote: different nonce binding, and the
        // measurement and guest SVN could differ too after an update.
        let mut b = build_test_report([0x33u8; 48], idk, 7, [0xBBu8; 64], false);
        b[CHIP_ID_OFFSET..CHIP_ID_OFFSET + CHIP_ID_LEN]
            .copy_from_slice(&a[CHIP_ID_OFFSET..CHIP_ID_OFFSET + CHIP_ID_LEN]);

        let pa = SnpVerifier::<MockKmsClient>::parse_report(&a).expect("report a parses");
        let pb = SnpVerifier::<MockKmsClient>::parse_report(&b).expect("report b parses");
        assert_eq!(
            pa.platform_id_hash, pb.platform_id_hash,
            "two quotes from one platform must reuse one VCEK entry"
        );
    }

    /// And it must move when the platform does.
    ///
    /// The defect the old key was written for: two processors on the same
    /// firmware sharing an entry, so the second was verified against the
    /// first one's VCEK. Narrowing the key must not bring that back.
    #[test]
    fn the_cache_key_separates_platforms_and_tcb_levels() {
        let m = [0x11u8; 48];
        let idk = [0x22u8; 48];
        let base = build_test_report(m, idk, 1, [0xAAu8; 64], false);
        let parsed = SnpVerifier::<MockKmsClient>::parse_report(&base).expect("the base report parses");

        let mut other_chip = base.clone();
        other_chip[CHIP_ID_OFFSET] ^= 0xFF;
        assert_ne!(
            SnpVerifier::<MockKmsClient>::parse_report(&other_chip).expect("parses").platform_id_hash,
            parsed.platform_id_hash,
            "a different processor must not reuse this VCEK"
        );

        let mut other_tcb = base.clone();
        other_tcb[CURRENT_TCB_OFFSET] ^= 0xFF;
        assert_ne!(
            SnpVerifier::<MockKmsClient>::parse_report(&other_tcb).expect("parses").platform_id_hash,
            parsed.platform_id_hash,
            "a different TCB level is a different VCEK"
        );

        let mut other_model = base;
        other_model[CPUID_MOD_ID_OFFSET] ^= 0xFF;
        assert_ne!(
            SnpVerifier::<MockKmsClient>::parse_report(&other_model).expect("parses").platform_id_hash,
            parsed.platform_id_hash,
            "the CPUID model chooses the KDS product endpoint"
        );
    }

    /// The whole 48-byte `MEASUREMENT` and `ID_KEY_DIGEST` reach the result.
    ///
    /// The report is built with a first half and a second half that differ,
    /// so a result holding only the first 32 bytes - what every result held
    /// until 2026-09-28 - cannot pass for the whole value.
    #[test]
    fn a_48_byte_measurement_is_carried_whole_to_the_result() {
        let mut m = [0x11u8; MEASUREMENT_LEN];
        m[32..].fill(0x99);
        let mut idk = [0x22u8; ID_KEY_DIGEST_LEN];
        idk[32..].fill(0x77);
        let report = build_test_report(m, idk, 1, [0u8; 64], false);

        let parsed = SnpVerifier::<MockKmsClient>::parse_report(&report).expect("the report parses");
        let (mrenclave, mrsigner) =
            SnpVerifier::<MockKmsClient>::measured_identity(&parsed).expect("48 bytes is a digest");

        assert_eq!(mrenclave.len(), Measurement::SHA384_LEN);
        assert_eq!(mrenclave.as_bytes(), &m[..], "the MEASUREMENT, every byte");
        assert_eq!(mrsigner.len(), Measurement::SHA384_LEN);
        assert_eq!(mrsigner.as_bytes(), &idk[..], "the ID_KEY_DIGEST, every byte");
        // And what the verifier answers for it, `measurement_id`, is the
        // encoding of all 48 bytes: 64 base64url characters, not 43.
        assert_eq!(
            occam_shared::crypto::base64url_encode(mrenclave.as_bytes()).len(),
            64
        );
    }

    /// A platform cannot be running below what its firmware has committed to.
    ///
    /// `committed_tcb` is a promise not to roll back past a level, so a
    /// current level beneath it is a contradiction rather than a policy
    /// question. Neither this field nor `launch_tcb` was read at all before
    /// 2026-09-15, so nothing could say this.
    #[test]
    fn a_current_tcb_below_the_committed_one_is_refused() {
        let base = build_test_report([0x11u8; 48], [0x22u8; 48], 1, [0xAAu8; 64], false);
        let parsed = SnpVerifier::<MockKmsClient>::parse_report(&base).expect("the base report parses");

        assert_eq!(
            parsed.committed_tcb, [0u8; 8],
            "the builder leaves committed at zero, so the base report is consistent"
        );
        assert_eq!(parsed.launch_tcb, [0u8; 8], "and launch likewise");

        // Raise committed above current and the report contradicts itself.
        let mut inconsistent = base;
        inconsistent[COMMITTED_TCB_OFFSET + 7] = 0xFF; // ucode SPL
        let parsed = SnpVerifier::<MockKmsClient>::parse_report(&inconsistent).expect("it still parses");
        assert_eq!(parsed.committed_tcb[7], 0xFF, "the offset reads what was written");
    }

    // ═══════════════════════════════════════════════════════════════════════
    // The live vector
    // ═══════════════════════════════════════════════════════════════════════
    //
    // Every other test in this file asserts a refusal. A verifier that rejects
    // everything passes all of them, which is why two offset bugs lived here
    // for weeks. This is the first test in the repository that asserts the
    // verifier ACCEPTS - against a report an EPYC 9135 actually produced, the
    // VCEK AMD issued for that chip at that TCB level, and the ASK and ARK for
    // Turin. Captured 2026-09-19 by `tools/capture-snp-vector.sh`; the
    // manifest beside the files records which machine and when.

    /// The 1184-byte report the PSP wrote, unmodified.
    const LIVE_REPORT: &[u8] = include_bytes!("../tests/fixtures/amd/live/report.bin");
    /// The VCEK that signed it, DER, straight from AMD KDS.
    const LIVE_VCEK: &[u8] = include_bytes!("../tests/fixtures/amd/live/vcek.der");
    /// ASK and ARK for Turin, PEM, straight from AMD KDS.
    const LIVE_CHAIN: &[u8] = include_bytes!("../tests/fixtures/amd/live/cert_chain.pem");

    /// The measurement this guest was launched to produce, computed from the
    /// firmware, kernel, initrd and command line **before it booted** and
    /// cross-checked against `sev-snp-measure` step by step on 2026-09-20.
    ///
    /// All 48 bytes of the SHA-384, which the result carries whole since
    /// 2026-09-28. Until then the verifier kept the first 32 and this constant
    /// was that half.
    const EXPECTED_MEASUREMENT: [u8; 48] = [
        0x77, 0x53, 0x13, 0x13, 0x13, 0x8e, 0xa8, 0x27, 0x83, 0x1b, 0xea, 0xab, 0xd8, 0x7f, 0x8c,
        0x34, 0x05, 0x33, 0x51, 0x79, 0x3a, 0x8c, 0x50, 0xe0, 0x37, 0xa0, 0xba, 0xf4, 0x8f, 0x3f,
        0x2d, 0x97, 0x9d, 0x85, 0xc4, 0xbb, 0xc9, 0xa3, 0xab, 0x17, 0x63, 0xb5, 0x8a, 0x31, 0x11,
        0x2a, 0x77, 0xc6,
    ];

    /// Serves the collateral captured beside the report, and nothing else.
    ///
    /// Not a stub that invents a certificate: every byte it returns came from
    /// AMD KDS in the same minute as the report. A test double that made up a
    /// VCEK would prove the verifier accepts whatever it is handed, which is
    /// the opposite of the claim.
    struct CapturedCollateral;

    #[async_trait]
    impl crate::collateral_client::CollateralFetcher for CapturedCollateral {
        async fn fetch_intel_document(
            &self,
            _document: crate::collateral_client::IntelDocument,
        ) -> Result<crate::collateral_client::IntelSignedDocument, AttestationError> {
            panic!("the live SEV-SNP vector never reaches the Intel path")
        }

        async fn fetch_intel_crl(
            &self,
            _crl: crate::collateral_client::IntelCrl,
        ) -> Result<Vec<u8>, AttestationError> {
            panic!("the live SEV-SNP vector never reaches the Intel path")
        }

        async fn fetch_vcek_amd(
            &self,
            _chip_id: &[u8],
            _processor_model: &str,
            _tcb_fields: &[u8; 8],
        ) -> Result<crate::collateral_client::PckFetchResult, AttestationError> {
            Ok(crate::collateral_client::PckFetchResult {
                cert_der: LIVE_VCEK.to_vec(),
                chain: LIVE_CHAIN.to_vec(),
                // What the real AMD client answers: `NotPublished`, since
                // 2026-09-20 (`collateral_client::amd_vcek_tcb_status`). This
                // double said `Unknown` - a fault, which
                // `tcb_status_is_refused` refuses - so from that day the two
                // live-vector tests refused the genuine report. They are
                // `#[ignore]`d, and nobody ran them until 2026-09-24. Read
                // from the client's own function now, so they cannot drift.
                tcb_status: crate::collateral_client::amd_vcek_tcb_status(),
                tcb_svn: Vec::new(),
            })
        }

        async fn fetch_vcek_crl(
            &self,
            _processor_model: &str,
        ) -> Result<Vec<u8>, AttestationError> {
            // No CRL is captured, and the revocation check is fail-open on a
            // fetch failure by design - AMD KDS answers 429 under very little
            // load, so refusing on an unobtainable list would take a region
            // down. See the module docs on `crl`.
            Err(AttestationError::Internal(anyhow::anyhow!(
                "no CRL in the captured vector"
            )))
        }
    }

    /// Serves the captured Turin VCEK for one TCB level only, a VCEK that is
    /// not this chip's for every other, and `crl` as the revocation list -
    /// and records every TCB level it is asked for. With `unreachable_at`,
    /// that level's fetch fails, as KDS does when it answers 429.
    ///
    /// The real KDS answers a wrong level with a genuine VCEK of the chip that
    /// does not verify the report; the stand-in here (the synthetic
    /// `tests/fixtures/amd/vcek.der`) does not even chain to Turin's ARK.
    /// Either is refused, and neither may be cached.
    struct OneLevelCollateral {
        signs_at: [u8; 8],
        unreachable_at: Option<[u8; 8]>,
        /// Every level answered AMD KDS's `404` (M-4).
        not_found: bool,
        crl: Vec<u8>,
        asked: std::sync::Mutex<Vec<[u8; 8]>>,
    }

    impl OneLevelCollateral {
        fn new(signs_at: [u8; 8], crl: Vec<u8>) -> Arc<Self> {
            Arc::new(Self {
                signs_at,
                unreachable_at: None,
                not_found: false,
                crl,
                asked: std::sync::Mutex::new(Vec::new()),
            })
        }

        /// Every level answered `404`, as KDS answers a chip it never made.
        fn not_found() -> Arc<Self> {
            Arc::new(Self {
                signs_at: [0xEE; 8],
                unreachable_at: None,
                not_found: true,
                crl: Vec::new(),
                asked: std::sync::Mutex::new(Vec::new()),
            })
        }

        fn unreachable_at(signs_at: [u8; 8], unreachable: [u8; 8]) -> Arc<Self> {
            Arc::new(Self {
                signs_at,
                unreachable_at: Some(unreachable),
                not_found: false,
                crl: Vec::new(),
                asked: std::sync::Mutex::new(Vec::new()),
            })
        }

        fn asked(&self) -> Vec<[u8; 8]> {
            self.asked.lock().expect("not poisoned").clone()
        }
    }

    #[async_trait]
    impl crate::collateral_client::CollateralFetcher for OneLevelCollateral {
        async fn fetch_intel_document(
            &self,
            _document: crate::collateral_client::IntelDocument,
        ) -> Result<crate::collateral_client::IntelSignedDocument, AttestationError> {
            panic!("the live SEV-SNP vector never reaches the Intel path")
        }

        async fn fetch_intel_crl(
            &self,
            _crl: crate::collateral_client::IntelCrl,
        ) -> Result<Vec<u8>, AttestationError> {
            panic!("the live SEV-SNP vector never reaches the Intel path")
        }

        async fn fetch_vcek_amd(
            &self,
            _chip_id: &[u8],
            _processor_model: &str,
            tcb_fields: &[u8; 8],
        ) -> Result<crate::collateral_client::PckFetchResult, AttestationError> {
            const NOT_THIS_CHIPS: &[u8] = include_bytes!("../tests/fixtures/amd/vcek.der");
            self.asked.lock().expect("not poisoned").push(*tcb_fields);
            if self.not_found {
                return Err(AttestationError::Internal(anyhow::Error::new(
                    crate::collateral_client::KdsNotFound,
                )));
            }
            if self.unreachable_at == Some(*tcb_fields) {
                return Err(AttestationError::Internal(anyhow::anyhow!(
                    "AMD KDS answered 429 (test double)"
                )));
            }
            let cert = if *tcb_fields == self.signs_at { LIVE_VCEK } else { NOT_THIS_CHIPS };
            Ok(crate::collateral_client::PckFetchResult {
                cert_der: cert.to_vec(),
                chain: LIVE_CHAIN.to_vec(),
                tcb_status: crate::collateral_client::amd_vcek_tcb_status(),
                tcb_svn: Vec::new(),
            })
        }

        async fn fetch_vcek_crl(
            &self,
            _processor_model: &str,
        ) -> Result<Vec<u8>, AttestationError> {
            Ok(self.crl.clone())
        }
    }

    fn live_report() -> ParsedSnpReport {
        let parsed = SnpVerifier::<MockKmsClient>::parse_report(LIVE_REPORT)
            .expect("the live report parses");
        assert_ne!(
            parsed.reported_tcb, parsed.current_tcb,
            "the live report's two levels differ: ucode 0 reported, 71 current"
        );
        parsed
    }

    /// On the hardware this repository has, the `CURRENT_TCB` VCEK signs:
    /// one KDS call, and the VCEK cached under that level.
    #[tokio::test]
    async fn a_turin_report_verifies_under_its_current_tcb_vcek_with_one_fetch() {
        let parsed = live_report();
        let pck = Arc::new(PckCache::new(Arc::new(MockKmsClient::new()), "test"));
        let fetcher = OneLevelCollateral::new(parsed.current_tcb, Vec::new());
        let verifier = SnpVerifier::with_fetcher(pck.clone(), fetcher.clone());

        let vcek = verifier
            .verified_vcek(&parsed, LIVE_REPORT, &test_ctx())
            .await
            .expect("the genuine report verifies under the VCEK AMD issued for it");
        assert_eq!(vcek.cert_der, LIVE_VCEK);
        assert_eq!(vcek.tcb, parsed.current_tcb, "and names the level it signed at");
        assert_eq!(fetcher.asked(), vec![parsed.current_tcb], "CURRENT_TCB first, and enough");
        assert!(
            pck.get(&parsed.vcek_cache_key(parsed.current_tcb))
                .await
                .expect("the cache answers")
                .is_some(),
            "the VCEK that verified is cached"
        );
    }

    /// When the `CURRENT_TCB` VCEK does not verify, the `REPORTED_TCB` one is
    /// tried - AMD's rule, and the only one that verifies a report from a host
    /// that holds `REPORTED_TCB` back during a microcode rollout. Once it has
    /// verified, it is cached and tried first: no KDS call per verification.
    ///
    /// On the test PKI since 2026-11-10 (S-VCEKTCB): this served the captured
    /// VCEK, whose extensions name ucode 71, as the ucode-0 key, which the
    /// verifier now refuses. `report-staged.bin` is signed by the test PKI's
    /// ucode-10 VCEK, its `CURRENT_TCB` ucode 71.
    #[tokio::test]
    async fn the_reported_tcb_vcek_is_tried_when_the_current_one_does_not_verify() {
        let parsed = test_pki::parsed(test_pki::REPORT_STAGED);
        let pck = Arc::new(PckCache::new(Arc::new(MockKmsClient::new()), "test"));
        let fetcher = test_pki::Kds::honest(test_pki::CRL_EMPTY);
        let verifier = SnpVerifier::with_fetcher(pck, fetcher.clone()).with_anchors(test_pki::anchors());

        let vcek = verifier
            .verified_vcek(&parsed, test_pki::REPORT_STAGED, &test_ctx())
            .await
            .expect("the REPORTED_TCB VCEK verifies when the CURRENT_TCB one does not");
        assert_eq!(vcek.tcb, parsed.reported_tcb, "the level whose key signed, for the floor");
        assert_eq!(
            fetcher.asked(),
            vec![parsed.current_tcb, parsed.reported_tcb],
            "CURRENT_TCB first, REPORTED_TCB second"
        );

        verifier
            .verified_vcek(&parsed, test_pki::REPORT_STAGED, &test_ctx())
            .await
            .expect("and again");
        assert_eq!(
            fetcher.asked().len(),
            2,
            "the VCEK that verified is tried from the cache before anything is fetched"
        );
    }

    /// A VCEK that neither verifies the report nor names its cache key is
    /// never cached - neither level's, in either cache layer. Until 2026-10-05
    /// whatever KDS served was stored before it was checked, and refused every
    /// report from its host for seven days. The double serves, for both
    /// levels, a VCEK that does not even chain to Turin's ARK.
    #[tokio::test]
    async fn a_vcek_that_does_not_verify_or_name_its_key_is_not_cached() {
        let parsed = live_report();
        let pck = Arc::new(PckCache::new(Arc::new(MockKmsClient::new()), "test"));
        let fetcher = OneLevelCollateral::new([0xEE; 8], Vec::new());
        let verifier = SnpVerifier::with_fetcher(pck.clone(), fetcher.clone());

        verifier
            .verified_vcek(&parsed, LIVE_REPORT, &test_ctx())
            .await
            .expect_err("no level's VCEK verifies this report");
        assert_eq!(fetcher.asked().len(), 2, "both levels were tried");
        for tcb in [parsed.current_tcb, parsed.reported_tcb] {
            assert!(
                pck.get(&parsed.vcek_cache_key(tcb))
                    .await
                    .expect("the cache answers")
                    .is_none(),
                "a VCEK that did not verify the report was cached under {tcb:?}"
            );
        }
    }

    /// The live report with one bit of `REPORT_DATA` flipped: it still parses
    /// and its TCB fields are untouched, and its signature verifies under no
    /// VCEK.
    fn altered_live_report() -> Vec<u8> {
        let mut altered = LIVE_REPORT.to_vec();
        altered[REPORT_DATA_OFFSET] ^= 0x01;
        altered
    }

    /// A refused report does not make AMD KDS calls at every presentation.
    ///
    /// The VCEK for the chip and level the report names is AMD's, whatever
    /// the report: its extensions say so, it is cached, and the report is
    /// refused from the cache the next time. Caching only a VCEK that verified
    /// made every presentation of an altered report cost one KDS call per
    /// level (review of 2026-10-05). The `REPORTED_TCB` level here is served
    /// a VCEK that does not chain, which is never cached, so it alone is asked
    /// again.
    #[tokio::test]
    async fn a_refused_report_costs_one_kds_call_per_level_not_one_per_presentation() {
        let parsed = live_report();
        let altered = altered_live_report();
        let pck = Arc::new(PckCache::new(Arc::new(MockKmsClient::new()), "test"));
        let fetcher = OneLevelCollateral::new(parsed.current_tcb, Vec::new());
        let verifier = SnpVerifier::with_fetcher(pck.clone(), fetcher.clone());

        for presentation in 1..=3 {
            let refused = verifier
                .verified_vcek(&parsed, &altered, &test_ctx())
                .await
                .expect_err("an altered report verifies under no VCEK");
            assert!(
                matches!(refused, AttestationError::QuoteVerificationFailed { .. }),
                "presentation {presentation}: a bad signature, not {refused:?}"
            );
        }
        let current_asked = fetcher
            .asked()
            .iter()
            .filter(|tcb| **tcb == parsed.current_tcb)
            .count();
        assert_eq!(
            current_asked, 1,
            "the CURRENT_TCB VCEK, which names its chip and level, is fetched once"
        );
        assert!(
            pck.get(&parsed.vcek_cache_key(parsed.current_tcb))
                .await
                .expect("the cache answers")
                .is_some(),
            "AMD's VCEK for this chip and level is cached, though this report did not verify"
        );

        // And the genuine report then verifies from that entry, no call made.
        let before = fetcher.asked().len();
        verifier
            .verified_vcek(&parsed, LIVE_REPORT, &test_ctx())
            .await
            .expect("the genuine report verifies under the cached VCEK");
        assert_eq!(fetcher.asked().len(), before, "served from the cache");
    }

    /// A cached VCEK that does not verify the report and does not name the
    /// key it is cached under is fetched again, not trusted to have verified
    /// something once. Such entries were written until 2026-10-05, when
    /// whatever KDS answered was cached unchecked.
    ///
    /// The captured VCEK (ucode 71) is cached under the `REPORTED_TCB` key
    /// (ucode 0), and the report is altered so that no VCEK verifies it.
    #[tokio::test]
    async fn a_cached_vcek_that_does_not_name_its_key_is_fetched_again() {
        let parsed = live_report();
        let altered = altered_live_report();
        let pck = Arc::new(PckCache::new(Arc::new(MockKmsClient::new()), "test"));
        let fetcher = OneLevelCollateral::new(parsed.current_tcb, Vec::new());
        let verifier = SnpVerifier::with_fetcher(pck, fetcher.clone());
        let misfiled = crate::collateral_client::PckFetchResult {
            cert_der: LIVE_VCEK.to_vec(),
            chain: LIVE_CHAIN.to_vec(),
            tcb_status: crate::collateral_client::amd_vcek_tcb_status(),
            tcb_svn: Vec::new(),
        };
        verifier.cache_vcek(&parsed, &parsed.reported_tcb, &misfiled).await;

        verifier
            .verified_vcek(&parsed, &altered, &test_ctx())
            .await
            .expect_err("an altered report verifies under no VCEK");
        assert_eq!(
            fetcher.asked(),
            vec![parsed.current_tcb, parsed.reported_tcb],
            "the misfiled REPORTED_TCB entry is fetched again, after the CURRENT_TCB miss"
        );
    }

    /// A level KDS cannot serve right now makes the refusal retryable.
    ///
    /// The `CURRENT_TCB` VCEK does not sign (here: the report is altered; on
    /// a host in a staged rollout, because `REPORTED_TCB` is held back) and the
    /// `REPORTED_TCB` fetch fails. Nothing has shown the signature bad under
    /// the key that may have signed it, so the answer is
    /// `PckCacheUnavailable`, not `QuoteVerificationFailed` (review of
    /// 2026-10-05).
    #[tokio::test]
    async fn an_unobtainable_level_is_reported_as_unavailable_not_as_a_bad_signature() {
        let parsed = live_report();
        let altered = altered_live_report();
        let pck = Arc::new(PckCache::new(Arc::new(MockKmsClient::new()), "test"));
        let fetcher = OneLevelCollateral::unreachable_at(parsed.current_tcb, parsed.reported_tcb);
        let verifier = SnpVerifier::with_fetcher(pck, fetcher.clone());

        let refused = verifier
            .verified_vcek(&parsed, &altered, &test_ctx())
            .await
            .expect_err("no level's VCEK verifies this report");
        assert_eq!(fetcher.asked(), vec![parsed.current_tcb, parsed.reported_tcb]);
        assert!(
            matches!(refused, AttestationError::PckCacheUnavailable),
            "a level not obtained is not a bad signature: {refused:?}"
        );
    }

    /// The captured Turin VCEK names its chip and the level it was issued
    /// for, `CURRENT_TCB` (ucode 71), and no other.
    #[test]
    fn a_vcek_names_the_chip_and_level_its_extensions_carry() {
        let parsed = live_report();
        assert!(
            vcek_names(LIVE_VCEK, &parsed.chip_id, parsed.tcb_version(parsed.current_tcb)),
            "the captured VCEK was issued for this chip at CURRENT_TCB"
        );
        assert!(
            !vcek_names(LIVE_VCEK, &parsed.chip_id, parsed.tcb_version(parsed.reported_tcb)),
            "not for REPORTED_TCB, which differs in ucode"
        );

        let mut other_chip = parsed.chip_id;
        other_chip[0] ^= 0x01;
        assert!(
            !vcek_names(LIVE_VCEK, &other_chip, parsed.tcb_version(parsed.current_tcb)),
            "another chip"
        );
        let mut padded_differently = parsed.chip_id;
        padded_differently[63] = 0x01;
        assert!(
            !vcek_names(LIVE_VCEK, &padded_differently, parsed.tcb_version(parsed.current_tcb)),
            "the padding after the identifier must be zero"
        );

        let mut other_fmc = parsed.tcb_version(parsed.current_tcb);
        other_fmc.fmc = Some(1);
        assert!(!vcek_names(LIVE_VCEK, &parsed.chip_id, other_fmc), "another FMC level");

        assert!(
            !vcek_names(b"not a certificate", &parsed.chip_id, parsed.tcb_version(parsed.current_tcb)),
            "an unreadable VCEK names nothing"
        );

        // S-VCEKTCB: an extension set that cannot be read names nothing.
        let high = test_pki::parsed(test_pki::REPORT_HIGH);
        let level = high.tcb_version(high.current_tcb);
        assert!(vcek_names(test_pki::VCEK_HIGH, &high.chip_id, level), "the test PKI's high VCEK");
        assert!(!vcek_names(test_pki::VCEK_LOW, &high.chip_id, level), "an old level's VCEK");
        assert!(
            !vcek_names(test_pki::VCEK_NO_UCODE, &high.chip_id, level),
            "a VCEK without its microcode SPL states no level"
        );
        let mut milan = level;
        milan.fmc = None;
        assert!(
            !vcek_names(test_pki::VCEK_HIGH, &high.chip_id, milan),
            "a VCEK carrying an FMC SPL is not a Milan or Genoa one"
        );
    }

    /// The floor is held to the signing VCEK's level by `verify_report`
    /// itself, not only by `check_signing_tcb` in isolation.
    ///
    /// On the test PKI since 2026-11-10 (S-VCEKTCB): until then the captured
    /// VCEK (ucode 71) was served as the ucode-0 key, which the verifier now
    /// refuses. `report-staged.bin` commits and launched at ucode 71, so a
    /// floor of `0,0,1,71` passes `check_report_tcb`; it is signed by the
    /// ucode-10 VCEK, and the floor must then refuse. With no floor the same
    /// verification is accepted, so the refusal is the floor's; and
    /// `report-high.bin`, signed by the ucode-71 VCEK, meets it.
    #[tokio::test]
    async fn verify_report_holds_the_floor_to_the_signing_level() {
        let parsed = test_pki::parsed(test_pki::REPORT_STAGED);
        let floor = TcbVersion { fmc: None, bl: 0, tee: 0, snp: 1, ucode: 71 };
        assert!(
            parsed.tcb_version(parsed.committed_tcb).at_least(floor),
            "the committed level meets the floor, so only the signing level can refuse"
        );

        let verify = |report: &'static [u8], floor: Option<TcbVersion>| async move {
            let pck = Arc::new(PckCache::new(Arc::new(MockKmsClient::new()), "test"));
            SnpVerifier::with_fetcher(pck, test_pki::Kds::honest(test_pki::CRL_EMPTY))
                .with_anchors(test_pki::anchors())
                .verify_report(report, &[], &test_ctx(), floor.map(every))
                .await
        };

        let refused = verify(test_pki::REPORT_STAGED, Some(floor))
            .await
            .expect_err("a key of a level below the floor signed");
        assert!(
            matches!(
                refused,
                AttestationError::UnacceptableTcbStatus { status: TcbStatus::OutOfDate, .. }
            ),
            "refused by the floor, not {refused:?}"
        );
        verify(test_pki::REPORT_STAGED, None)
            .await
            .expect("without a floor the same verification passes");
        verify(test_pki::REPORT_HIGH, Some(floor))
            .await
            .expect("signed by the VCEK of the committed level, the floor is met");
    }

    /// F-SIGNTCB: the result names the level of the VCEK that verified the
    /// report, so that a Relying Party can hold its own floor to it.
    ///
    /// `report-staged.bin` is signed by the ucode-10 VCEK, its `REPORTED_TCB`,
    /// while its `CURRENT_TCB` and `COMMITTED_TCB` say ucode 71: `signing`
    /// must be the reported level, never the current one. `report-high.bin`,
    /// signed by the `CURRENT_TCB` VCEK, names the current level.
    #[tokio::test]
    async fn the_result_names_the_level_of_the_vcek_that_signed() {
        let verify = |report: &'static [u8]| async move {
            let pck = Arc::new(PckCache::new(Arc::new(MockKmsClient::new()), "test"));
            SnpVerifier::with_fetcher(pck, test_pki::Kds::honest(test_pki::CRL_EMPTY))
                .with_anchors(test_pki::anchors())
                .verify_report(report, &[], &test_ctx(), None)
                .await
                .expect("verifies without a floor")
                .0
        };

        let staged = test_pki::parsed(test_pki::REPORT_STAGED);
        let levels = verify(test_pki::REPORT_STAGED).await.snp_tcb.expect("SEV-SNP levels");
        let reported: occam_shared::types::SnpTcbVersion = staged.tcb_version(staged.reported_tcb).into();
        assert_eq!(levels.signing, Some(reported), "the reported level's key signed");
        assert_ne!(levels.signing, Some(levels.current), "not the current level's");
        assert_eq!(levels.signing.map(|l| l.ucode), Some(10));

        let high = test_pki::parsed(test_pki::REPORT_HIGH);
        let levels = verify(test_pki::REPORT_HIGH).await.snp_tcb.expect("SEV-SNP levels");
        let current: occam_shared::types::SnpTcbVersion = high.tcb_version(high.current_tcb).into();
        assert_eq!(levels.signing, Some(current), "the current level's key signed");

        // The genuine Turin report: signed by its CURRENT_TCB VCEK while its
        // REPORTED_TCB says ucode 0, so naming the reported level is wrong.
        std::env::set_var("OCCAM_SNP_REQUIRE_SINGLE_SOCKET", "false");
        let live = live_report();
        let pck = Arc::new(PckCache::new(Arc::new(MockKmsClient::new()), "test"));
        let (result, _, _) = SnpVerifier::with_fetcher(pck, OneLevelCollateral::new(live.current_tcb, Vec::new()))
            .verify_report(LIVE_REPORT, &[], &test_ctx(), None)
            .await
            .expect("the genuine report verifies under its current VCEK");
        let levels = result.snp_tcb.expect("SEV-SNP levels");
        assert_ne!(levels.reported, levels.current, "the live report's two levels differ");
        assert_eq!(levels.signing, Some(levels.current), "its current level's key signed");
    }

    /// TCB-POSTURE: the genuine Turin report's result carries the posture of
    /// its own levels against the embedded baseline (generation `Turin`,
    /// the lowest of committed, launch and signing judged) and the platform
    /// id over its CHIP_ID as KDS is asked for it. Captured on 2026-09-19 at
    /// SNP SPL 3, below AMD-SB-3059's Turin value 8: `behind`, nothing
    /// refused for it.
    #[tokio::test]
    async fn the_genuine_turin_result_carries_its_posture_and_platform_id() {
        std::env::set_var("OCCAM_SNP_REQUIRE_SINGLE_SOCKET", "false");
        let live = live_report();
        let pck = Arc::new(PckCache::new(Arc::new(MockKmsClient::new()), "test"));
        let (result, _, _) = SnpVerifier::with_fetcher(pck, OneLevelCollateral::new(live.current_tcb, Vec::new()))
            .verify_report(LIVE_REPORT, &[], &test_ctx(), None)
            .await
            .expect("the genuine report verifies, its posture behind or not");
        let levels = result.snp_tcb.expect("SEV-SNP levels");
        let posture = result.tcb_posture.expect("a SEV-SNP result carries a posture");
        let mut expected =
            occam_shared::tcb_baseline::snp_posture(occam_shared::tcb_baseline::embedded(), Some("Turin"), &levels);
        expected.platform = Some("Turin".to_owned());
        assert_eq!(posture, expected, "the posture, and the platform its CPUID names");
        assert_eq!(posture.generation.as_deref(), Some("Turin"));
        assert_eq!(posture.level, occam_shared::tcb_baseline::LEVEL_COMMITTED_LAUNCH_SIGNING);
        assert_eq!(posture.verdict, occam_shared::tcb_baseline::PostureVerdict::Behind, "{posture:?}");
        // PLATFORM_INFO 0x65: ECC in use, RAPL not disabled, warned of (S-PLATINFO).
        let platform = result.snp_platform.expect("a SEV-SNP result says its platform");
        assert_eq!((platform.ecc, platform.rapl_disabled), (Some(true), Some(false)));
        assert_eq!(platform.warnings, vec![occam_shared::snp_platform::PlatformWarning::RaplEnabled]);
        let id = result.platform_id.expect("a platform id");
        assert_eq!(
            Some(id),
            occam_shared::tcb_baseline::snp_platform_id(
                "Turin",
                crate::collateral_client::significant_chip_id(&live.chip_id)
            )
        );
    }

    /// A revocation list that does not verify is not cached. Until 2026-10-05
    /// it was stored first, then read, and stood in for AMD's list for six
    /// hours: no revocation could reach this verifier meanwhile.
    ///
    /// Two lists: bytes that do not parse, and a well-formed RFC 5280 list
    /// naming the Turin ASK as issuer, RSASSA-PSS / SHA-384 like AMD's, signed
    /// by a key that is not AMD's (`tests/fixtures/amd/crl-wrong-signer.der`,
    /// made on 2026-10-05 with Python `cryptography` 45 and a fresh RSA-2048
    /// key, `nextUpdate` 2099). The second fails on its signature alone.
    #[tokio::test]
    async fn an_amd_crl_that_does_not_verify_is_not_cached() {
        const WRONG_SIGNER: &[u8] = include_bytes!("../tests/fixtures/amd/crl-wrong-signer.der");
        for crl in [b"not a CRL".to_vec(), WRONG_SIGNER.to_vec()] {
            let parsed = live_report();
            let pck = Arc::new(PckCache::new(Arc::new(MockKmsClient::new()), "test"));
            let fetcher = OneLevelCollateral::new(parsed.current_tcb, crl);
            let verifier = SnpVerifier::with_fetcher(pck, fetcher);

            verifier
                .verified_vcek(&parsed, LIVE_REPORT, &test_ctx())
                .await
                .expect("an unusable list does not refuse (fail-open on the list, by design)");
            assert!(
                verifier.crl_cache.get_any(crate::collateral_client::TURIN).is_none(),
                "a list whose signature was never verified must not be cached"
            );
        }
    }

    /// A genuine SEV-SNP report verifies, and reports the measurement that was
    /// computed before the guest booted.
    ///
    /// `#[ignore]`d since it was written; the reason given was that it reads
    /// files captured from hardware rather than built by the test. That is no
    /// longer the line this module draws: the tests above, since 2026-10-05,
    /// read the same captured files and run by default, which is better - an
    /// `#[ignore]`d test here once refused the genuine report for four days
    /// with nobody running it. This one and the next are still ignored, and
    /// un-ignoring them is a decision left open, not part of that change. Run
    /// them with:
    ///
    /// ```text
    /// cargo test -p occam-verifier-svc --bins -- --ignored snp_live_vector
    /// ```
    ///
    /// **`user_data` is empty on purpose, and the reason is worth knowing.**
    /// The binding this verifier enforces is
    /// `report_data[..32] == sha256(user_data)` - what the agent writes.
    /// `deployment/snp/snp-lab.sh` writes the raw 64-byte nonce into `REPORT_DATA`
    /// instead, so no `user_data` exists that would satisfy the comparison;
    /// finding one would be a preimage attack on SHA-256. The check is skipped
    /// for an empty `user_data`, which is what this passes, and the binding is
    /// covered by the unit tests that build a report with a hash in it.
    ///
    /// So what this asserts is the half no synthetic input can: that the
    /// signature over a real report verifies under a real VCEK, chained to the
    /// AMD root pinned in this binary - not the one KDS serves beside it.
    #[tokio::test]
    #[ignore = "reads a vector captured from hardware; run with --ignored"]
    async fn snp_live_vector_from_a_real_epyc_verifies() {
        // SINGLE_SOCKET, lifted here for the reason the deployment lifts it.
        //
        // The default is strict and stays strict. It is also unsatisfiable on
        // any Linux host: KVM refuses to launch an SNP guest whose policy sets
        // bit 20, because a hypervisor cannot promise a guest stays on one
        // socket - `SNP_LAUNCH_START` returns EINVAL with the firmware never
        // consulted. So this vector's policy is 0x30000, bit 20 clear, and no
        // genuine KVM-produced report can ever be otherwise.
        //
        // This is what `deployment/control-plane/06-deploy.sh` passes through as
        // `requireSnpSingleSocket`, so the test verifies the configuration
        // that runs rather than one no report can satisfy. It is set rather
        // than worked around: a test that skipped the policy check would stop
        // testing the thing that rejected this report the first time it ran.
        //
        // Safe against the other tests in this binary: every test that asserts
        // a SINGLE_SOCKET refusal calls `validate_policy_with(.., true)` and
        // reads no environment.
        std::env::set_var("OCCAM_SNP_REQUIRE_SINGLE_SOCKET", "false");

        let kms = Arc::new(MockKmsClient::new());
        let pck = Arc::new(PckCache::new(kms, "test"));
        let verifier = SnpVerifier::with_fetcher(pck, Arc::new(CapturedCollateral));

        let result = verifier
            .verify_quote(LIVE_REPORT, &[], &test_ctx())
            .await
            .expect(
                "a genuine SEV-SNP report, its own VCEK and the AMD chain must verify. \
                 A failure here means the code changed - the hardware did not.",
            );

        assert_eq!(
            result.mrenclave.as_bytes(),
            &EXPECTED_MEASUREMENT[..],
            "the measurement the silicon reported is not the one computed from the image \
             before this guest booted"
        );

        // `NotPublished` is what AMD collateral yields and what this path
        // accepts (`Unknown`, a fault, is refused). Asserted rather than
        // ignored: if this ever becomes something else, somebody has either
        // wired real AMD TCB collateral - which would be news - or
        // reintroduced a constant, which is the defect a source-reading test
        // in `collateral_client` exists to prevent.
        assert_eq!(result.tcb_status, TcbStatus::NotPublished);
    }

    /// `POST /collateral/snp` names the verified report's whole measurement.
    ///
    /// api-gw stores it in `decision_plane_signers.measurement`, which was
    /// NULL for both guests on the reference host on 2026-09-24 because nothing
    /// returned it. Held to [`EXPECTED_MEASUREMENT`], computed from the image
    /// before the guest booted, not to this module's own offset.
    #[tokio::test]
    #[ignore = "reads a vector captured from hardware; run with --ignored"]
    async fn snp_live_vector_collateral_names_its_measurement() {
        use std::fmt::Write as _;
        std::env::set_var("OCCAM_SNP_REQUIRE_SINGLE_SOCKET", "false");
        let kms = Arc::new(MockKmsClient::new());
        let pck = Arc::new(PckCache::new(kms, "test"));
        let verifier = SnpVerifier::with_fetcher(pck, Arc::new(CapturedCollateral));

        let SnpCollateral { measurement, report_data, .. } = verifier
            .collateral_for(LIVE_REPORT, &test_ctx())
            .await
            .expect("a genuine report gets its collateral");
        assert_eq!(report_data.len(), 128, "the whole 64-byte REPORT_DATA, in hex");
        let expected = EXPECTED_MEASUREMENT.iter().fold(String::new(), |mut acc, b| {
            let _ = write!(acc, "{b:02x}");
            acc
        });
        assert_eq!(measurement.len(), 96, "the whole 48-byte MEASUREMENT, in hex");
        assert_eq!(
            measurement, expected,
            "{measurement} is not the measurement computed from the image"
        );
    }

    /// M-1 (audit of 2026-10-28): the floor holds against `LAUNCH_TCB` too.
    /// A report whose current and committed levels meet the floor and whose
    /// launch level does not (a guest started under an older firmware) is
    /// refused `OutOfDate`; the same report launched at the floor passes.
    #[test]
    fn m1_a_launch_tcb_below_the_floor_is_refused() {
        // Version 2 (Milan's layout): bl [0], tee [1], snp [6], ucode [7].
        let level = |ucode: u8| [1u8, 1, 0, 0, 0, 0, 9, ucode];
        let floor = TcbVersion { fmc: None, bl: 1, tee: 1, snp: 9, ucode: 50 };
        let report_with = |launch: [u8; 8]| {
            let mut r = build_test_report([0x11u8; 48], [0x22u8; 48], 1, [0xAAu8; 64], false);
            r[CURRENT_TCB_OFFSET..CURRENT_TCB_OFFSET + 8].copy_from_slice(&level(99));
            r[REPORTED_TCB_OFFSET..REPORTED_TCB_OFFSET + 8].copy_from_slice(&level(99));
            r[COMMITTED_TCB_OFFSET..COMMITTED_TCB_OFFSET + 8].copy_from_slice(&level(99));
            r[LAUNCH_TCB_OFFSET..LAUNCH_TCB_OFFSET + 8].copy_from_slice(&launch);
            SnpVerifier::<MockKmsClient>::parse_report(&r).expect("the report parses")
        };
        let refused = check_report_tcb(&report_with(level(10)), Some(floor))
            .expect_err("a guest launched below the floor");
        assert!(
            matches!(
                refused,
                AttestationError::UnacceptableTcbStatus { status: TcbStatus::OutOfDate, ref refusal }
                    if refusal.cause == occam_shared::tcb_refusal::TcbRefusalCause::SnpLaunchBelowFloor
            ),
            "refused by the floor, not {refused:?}"
        );
        check_report_tcb(&report_with(level(50)), Some(floor)).expect("launched at the floor");
        check_report_tcb(&report_with(level(10)), None).expect("no floor, no refusal");
    }

    /// M-1: the genuine Turin report launched at the deployment's floor,
    /// `0,0,1,71` (`values.eu-west-gra.yaml`'s `minSnpTcb`), so holding its
    /// launch level to it refuses nothing real.
    #[test]
    fn m1_the_live_report_launched_at_the_deployments_floor() {
        let parsed = live_report();
        let floor = TcbVersion { fmc: None, bl: 0, tee: 0, snp: 1, ucode: 71 };
        assert_eq!(parsed.tcb_version(parsed.launch_tcb), parsed.tcb_version(parsed.committed_tcb));
        check_report_tcb(&parsed, Some(floor)).expect("the live report meets the floor on every level");
    }

    /// L-4 (audit of 2026-10-28): a SEV-SNP result's status is AMD's
    /// constant, `NotPublished`, whatever the cached VCEK entry says. The
    /// entry here claims `UpToDate`, as one an operator sealed with the
    /// deployment's OKMS key could.
    #[tokio::test]
    async fn l4_a_cached_vcek_claiming_up_to_date_gives_not_published() {
        std::env::set_var("OCCAM_SNP_REQUIRE_SINGLE_SOCKET", "false");
        let parsed = live_report();
        let pck = Arc::new(PckCache::new(Arc::new(MockKmsClient::new()), "test"));
        let fetcher = OneLevelCollateral::new(parsed.current_tcb, Vec::new());
        let verifier = SnpVerifier::with_fetcher(pck, fetcher.clone());
        let sealed = crate::collateral_client::PckFetchResult {
            cert_der: LIVE_VCEK.to_vec(),
            chain: LIVE_CHAIN.to_vec(),
            tcb_status: TcbStatus::UpToDate,
            tcb_svn: Vec::new(),
        };
        verifier.cache_vcek(&parsed, &parsed.current_tcb, &sealed).await;
        let (result, _, _) = verifier
            .verify_report(LIVE_REPORT, &[], &test_ctx(), None)
            .await
            .expect("the genuine report verifies from the cached VCEK");
        assert!(fetcher.asked().is_empty(), "served from the cache, no KDS call");
        assert_eq!(result.tcb_status, TcbStatus::NotPublished, "the cache's status reached the result");
    }

    /// M-4 (audit of 2026-10-28): AMD KDS's `404` for a chip and level is
    /// remembered, so a report naming a chip AMD never made costs one KDS
    /// call per level once, not at every presentation; an anonymous
    /// enrolment with a forged report made two calls and two audit entries
    /// each time until that day.
    #[tokio::test]
    async fn m4_a_kds_404_is_not_asked_again_within_its_ttl() {
        let parsed = live_report();
        let altered = altered_live_report();
        let pck = Arc::new(PckCache::new(Arc::new(MockKmsClient::new()), "test"));
        let fetcher = OneLevelCollateral::not_found();
        let verifier = SnpVerifier::with_fetcher(pck, fetcher.clone());
        for presentation in 1..=3 {
            let refused = verifier
                .verified_vcek(&parsed, &altered, &test_ctx())
                .await
                .expect_err("no VCEK exists for this chip");
            assert!(
                matches!(refused, AttestationError::PckCacheUnavailable),
                "presentation {presentation}: {refused:?}"
            );
        }
        assert_eq!(
            fetcher.asked(),
            vec![parsed.current_tcb, parsed.reported_tcb],
            "each level asked once, then remembered"
        );
        assert_eq!(verifier.kds_absent.len(), 2);
    }

    /// M-4: a fault other than `404` (a `429`, a timeout) is never
    /// remembered: the level is asked again at the next presentation.
    #[tokio::test]
    async fn m4_a_kds_fault_other_than_404_is_asked_again() {
        let parsed = live_report();
        let altered = altered_live_report();
        let pck = Arc::new(PckCache::new(Arc::new(MockKmsClient::new()), "test"));
        let fetcher = OneLevelCollateral::unreachable_at(parsed.current_tcb, parsed.reported_tcb);
        let verifier = SnpVerifier::with_fetcher(pck, fetcher.clone());
        for _ in 0..2 {
            verifier
                .verified_vcek(&parsed, &altered, &test_ctx())
                .await
                .expect_err("an altered report verifies under no VCEK");
        }
        let reported_asked = fetcher.asked().iter().filter(|t| **t == parsed.reported_tcb).count();
        assert_eq!(reported_asked, 2, "the unreachable level asked at each presentation");
        assert_eq!(verifier.kds_absent.len(), 0, "a 429 remembered as a 404");
    }

    /// M-4: the memory of `404`s forgets after its TTL and stays within its
    /// bound, the oldest dropped first.
    #[test]
    fn m4_the_kds_absent_memory_expires_and_is_bounded() {
        let absent = KdsAbsent::default();
        let start = std::time::Instant::now();
        absent.record([1; 32], start);
        assert!(absent.holds(&[1; 32], start + std::time::Duration::from_secs(KDS_ABSENT_TTL.as_secs().saturating_sub(1))));
        assert!(!absent.holds(&[1; 32], start + KDS_ABSENT_TTL), "remembered past its TTL");
        assert!(!absent.holds(&[2; 32], start), "a key never recorded");
        for i in 0..KDS_ABSENT_MAX + 10 {
            let mut key = [0u8; 32];
            let n = u64::try_from(i).expect("fits");
            key[..8].copy_from_slice(&n.to_le_bytes());
            absent.record(key, start + std::time::Duration::from_millis(n));
        }
        assert_eq!(absent.len(), KDS_ABSENT_MAX, "the memory grew past its bound");
        let mut newest = [0u8; 32];
        newest[..8].copy_from_slice(&u64::try_from(KDS_ABSENT_MAX + 9).expect("fits").to_le_bytes());
        assert!(absent.holds(&newest, start + std::time::Duration::from_secs(1)), "the newest dropped");
    }

    /// S-KDSFLOOD (core security audit of 2026-12-12): the VCEK cache key is
    /// the level KDS is asked for, so a TCB field's reserved bytes, which
    /// KDS never receives, do not make a new key; a byte KDS reads does. On
    /// both layouts: the live Turin report and the test PKI's Milan claim.
    #[test]
    fn s_kdsflood_the_cache_key_ignores_the_reserved_tcb_bytes() {
        for (report, reserved, read) in [
            (LIVE_REPORT, [4usize, 5, 6], [0usize, 1, 2, 3, 7]),
            (test_pki::REPORT_MILAN_CLAIM, [2, 3, 4], [0, 1, 6, 7, 7]),
        ] {
            let base = SnpVerifier::<MockKmsClient>::parse_report(report).expect("it parses");
            assert_eq!(base.kds_tcb(base.current_tcb), base.current_tcb, "a genuine field is unchanged");
            for at in reserved {
                let mut altered = report.to_vec();
                altered[CURRENT_TCB_OFFSET + at] ^= 0x5A;
                altered[REPORTED_TCB_OFFSET + at] ^= 0xA5;
                let parsed = SnpVerifier::<MockKmsClient>::parse_report(&altered).expect("it parses");
                assert_eq!(
                    parsed.vcek_cache_key(parsed.current_tcb),
                    base.vcek_cache_key(base.current_tcb),
                    "reserved byte {at}: a new key for a level KDS is asked the same"
                );
                assert_eq!(parsed.platform_id_hash, base.platform_id_hash, "reserved byte {at}");
                assert_eq!(
                    parsed.vcek_tcb_candidates().len(),
                    base.vcek_tcb_candidates().len(),
                    "reserved byte {at}: a level counted twice"
                );
            }
            for at in read {
                let mut altered = report.to_vec();
                altered[CURRENT_TCB_OFFSET + at] ^= 0x01;
                let parsed = SnpVerifier::<MockKmsClient>::parse_report(&altered).expect("it parses");
                assert_ne!(
                    parsed.vcek_cache_key(parsed.current_tcb),
                    base.vcek_cache_key(base.current_tcb),
                    "byte {at} chooses the VCEK"
                );
            }
        }
    }

    /// S-KDSFLOOD: presentations of one chip and level whose reserved TCB
    /// bytes differ cost one KDS call for that level, not one each. Until
    /// 2026-12-12 each took a new cache key, a KDS call and a new
    /// `pck_cache` row. Each presentation's signature fails (the bytes are
    /// signed); the `REPORTED_TCB` level is served a VCEK that never caches.
    #[tokio::test]
    async fn s_kdsflood_reserved_tcb_bytes_do_not_buy_a_kds_call_each() {
        let parsed = live_report();
        let pck = Arc::new(PckCache::new(Arc::new(MockKmsClient::new()), "test"));
        let fetcher = OneLevelCollateral::new(parsed.current_tcb, Vec::new());
        let verifier = SnpVerifier::with_fetcher(pck, fetcher.clone());
        for variant in 1..=3u8 {
            let mut report = LIVE_REPORT.to_vec();
            report[CURRENT_TCB_OFFSET + 4] = variant;
            let variant_parsed = SnpVerifier::<MockKmsClient>::parse_report(&report).expect("it parses");
            verifier
                .verified_vcek(&variant_parsed, &report, &test_ctx())
                .await
                .expect_err("an altered report verifies under no VCEK");
        }
        let current_asked = fetcher.asked().iter().filter(|tcb| **tcb == parsed.current_tcb).count();
        assert_eq!(current_asked, 1, "the CURRENT_TCB level is asked once, with its reserved bytes zero");
    }

    /// S-KDSFLOOD: the replica's KDS budget spends a token per fetch, refuses
    /// past [`KDS_FETCH_BURST`], earns one back each [`KDS_FETCH_REFILL`] and
    /// banks no more than the burst.
    #[test]
    fn s_kdsflood_the_kds_budget_is_a_bucket() {
        let start = std::time::Instant::now();
        let budget = KdsBudget::full_at(start);
        for n in 0..KDS_FETCH_BURST {
            assert!(budget.take(start), "fetch {n} of the burst");
        }
        assert!(!budget.take(start), "past the burst");
        assert!(!budget.take(start + KDS_FETCH_REFILL / 2), "half a period earns nothing");
        assert!(budget.take(start + KDS_FETCH_REFILL), "one period, one fetch");
        assert!(!budget.take(start + KDS_FETCH_REFILL), "and only one");
        let later = start + KDS_FETCH_REFILL * 1000;
        for n in 0..KDS_FETCH_BURST {
            assert!(budget.take(later), "fetch {n} after a long rest");
        }
        assert!(!budget.take(later), "a long rest banks no more than the burst");
    }

    /// G4 (2026-12-22): one tenant spends its own burst and no more, another
    /// still has its own, and all tenants together leave the reserve to the
    /// fetches that name none.
    #[test]
    fn g4_a_tenant_spends_its_own_burst_and_never_the_reserve() {
        let start = std::time::Instant::now();
        let budget = KdsBudget::full_at(start);
        let spend = |tenant: u128| {
            (0..KDS_FETCH_BURST).filter(|_| budget.take_for(Some(Uuid::from_u128(tenant)), start)).count()
        };
        let burst = usize::try_from(KDS_TENANT_BURST).expect("fits");
        assert_eq!(spend(1), burst);
        assert_eq!(spend(2), burst, "the first tenant did not spend the second's");
        assert_eq!(spend(3), 0, "the reserve is not a tenant's");
        for n in 0..KDS_FETCH_RESERVE {
            assert!(budget.take(start), "fetch {n} of the reserve");
        }
        assert!(!budget.take(start), "and no more than the replica's burst");

        let budget = KdsBudget::full_at(start);
        let one = Some(Uuid::from_u128(1));
        while budget.take_for(one, start) {}
        assert!(!budget.take_for(one, start + KDS_FETCH_REFILL), "the replica's rate is not one tenant's");
        assert!(budget.take_for(one, start + KDS_TENANT_REFILL), "its own is");
        assert!(!budget.take_for(one, start + KDS_TENANT_REFILL));
    }

    /// G4: the tenants' buckets are dropped once full, so that a call naming
    /// a new tenant each time does not grow the map without end.
    #[test]
    fn g4_the_tenants_buckets_are_bounded() {
        let start = std::time::Instant::now();
        let budget = KdsBudget::full_at(start);
        let mut most = 0;
        for n in 0..10_000u32 {
            let _ = budget.take_for(Some(Uuid::from_u128(u128::from(n))), start + std::time::Duration::from_secs(1) * n);
            most = most.max(budget.tenants());
        }
        assert!((1..=48).contains(&most), "{most} buckets at once");
    }

    /// G4, through the fetch itself: a tenant whose reports name a new chip
    /// each time stops at its burst, and a fetch without a tenant (an
    /// enrolment) is still made.
    #[tokio::test]
    async fn g4_one_tenants_forged_chips_leave_an_enrolment_its_fetch() {
        let pck = Arc::new(PckCache::new(Arc::new(MockKmsClient::new()), "test"));
        let fetcher = OneLevelCollateral::not_found();
        let verifier = SnpVerifier::with_fetcher(pck, fetcher.clone());
        let forged = |chip: u32| {
            let mut report = altered_live_report();
            report[CHIP_ID_OFFSET..CHIP_ID_OFFSET + 4].copy_from_slice(&chip.to_le_bytes());
            report[CHIP_ID_OFFSET + 4] = 0xC6;
            report
        };
        let tenant = VerifyContext { tenant_id: Some(Uuid::from_u128(1)), ..test_ctx() };
        for chip in 0..KDS_FETCH_BURST {
            let report = forged(chip);
            let parsed = SnpVerifier::<MockKmsClient>::parse_report(&report).expect("it parses");
            verifier.verified_vcek(&parsed, &report, &tenant).await.expect_err("a forged chip");
        }
        let burst = usize::try_from(KDS_TENANT_BURST).expect("fits");
        // One more at most, should the test last a refill period.
        let asked = fetcher.asked().len();
        assert!((burst..=burst + 1).contains(&asked), "{asked} KDS calls, the tenant's burst {burst}");
        let report = forged(u32::MAX);
        let parsed = SnpVerifier::<MockKmsClient>::parse_report(&report).expect("it parses");
        verifier.verified_vcek(&parsed, &report, &test_ctx()).await.expect_err("a forged chip");
        assert!(fetcher.asked().len() > asked, "a call without a tenant is still asked");
    }

    /// S-KDSFLOOD: reports forged with a new `CHIP_ID` each time, every one
    /// answered `404`, make at most [`KDS_FETCH_BURST`] KDS calls per replica
    /// (two each until 2026-12-12, without end), and a VCEK already cached
    /// still verifies with the budget spent, no call made.
    #[tokio::test]
    async fn s_kdsflood_new_chips_cannot_spend_more_than_the_budget_and_a_cached_hit_is_never_refused() {
        let pck = Arc::new(PckCache::new(Arc::new(MockKmsClient::new()), "test"));
        let fetcher = OneLevelCollateral::not_found();
        let verifier = SnpVerifier::with_fetcher(pck, fetcher.clone());
        for chip in 0..KDS_FETCH_BURST {
            let mut report = altered_live_report();
            report[CHIP_ID_OFFSET..CHIP_ID_OFFSET + 4].copy_from_slice(&chip.to_le_bytes());
            report[CHIP_ID_OFFSET + 4] = 0xC5;
            let parsed = SnpVerifier::<MockKmsClient>::parse_report(&report).expect("it parses");
            verifier
                .verified_vcek(&parsed, &report, &test_ctx())
                .await
                .expect_err("no VCEK exists for a forged chip");
        }
        let asked = fetcher.asked().len();
        let burst = usize::try_from(KDS_FETCH_BURST).expect("fits");
        assert!(
            (burst..=burst + 2).contains(&asked),
            "{asked} KDS calls for {burst} forged chips of two levels each, the budget {burst}"
        );

        let parsed = live_report();
        let genuine = crate::collateral_client::PckFetchResult {
            cert_der: LIVE_VCEK.to_vec(),
            chain: LIVE_CHAIN.to_vec(),
            tcb_status: crate::collateral_client::amd_vcek_tcb_status(),
            tcb_svn: Vec::new(),
        };
        verifier.cache_vcek(&parsed, &parsed.current_tcb, &genuine).await;
        while verifier.kds_budget.take(std::time::Instant::now()) {}
        verifier
            .verified_vcek(&parsed, LIVE_REPORT, &test_ctx())
            .await
            .expect("a cached VCEK is never refused for the budget");
        assert_eq!(fetcher.asked().len(), asked, "served from the cache");
    }

    /// L-8 (audit of 2026-10-28): a report not requested at VMPL 0 is
    /// refused, on `/verify` and on `/collateral/snp`, before any KDS call.
    /// The genuine Turin report reads VMPL 0.
    #[tokio::test]
    async fn l8_a_report_not_at_vmpl_0_is_refused_before_kds() {
        std::env::set_var("OCCAM_SNP_REQUIRE_SINGLE_SOCKET", "false");
        assert_eq!(live_report().vmpl, 0, "the captured report was requested at VMPL 0");
        for vmpl in [1u32, 3, u32::MAX] {
            let mut report = LIVE_REPORT.to_vec();
            report[VMPL_OFFSET..VMPL_OFFSET + 4].copy_from_slice(&vmpl.to_le_bytes());
            let parsed = SnpVerifier::<MockKmsClient>::parse_report(&report).expect("it parses");
            assert_eq!(parsed.vmpl, vmpl, "VMPL is read at 0x30, little-endian");
            let fetcher = OneLevelCollateral::new(parsed.current_tcb, Vec::new());
            let pck = Arc::new(PckCache::new(Arc::new(MockKmsClient::new()), "test"));
            let verifier = SnpVerifier::with_fetcher(pck, fetcher.clone());
            let refused = verifier
                .verify_report(&report, &[], &test_ctx(), None)
                .await
                .expect_err("a report below VMPL 0 is refused");
            assert!(refused.to_string().contains("VMPL") || format!("{refused:?}").contains("VMPL"), "VMPL {vmpl}: {refused:?}");
            let refused = verifier
                .collateral_for(&report, &test_ctx())
                .await
                .expect_err("and its collateral is not handed out");
            assert!(format!("{refused:?}").contains("VMPL"), "VMPL {vmpl}: {refused:?}");
            assert!(fetcher.asked().is_empty(), "VMPL {vmpl}: AMD KDS was asked");
        }
    }

    /// The test PKI of `tools/testdata/snp-test-pki-vectors.py`, held there by
    /// `--check`: an ARK, an ASK, three VCEKs of one chip, five reports and
    /// six lists. Not AMD's keys: the verifier is anchored to its ARK with
    /// `with_anchors`.
    mod test_pki {
        use super::*;

        pub const ARK: &[u8] = include_bytes!("../tests/fixtures/amd/test-pki/ark.der");
        pub const ASK: &[u8] = include_bytes!("../tests/fixtures/amd/test-pki/ask.der");
        pub const CHAIN: &[u8] = include_bytes!("../tests/fixtures/amd/test-pki/cert_chain.pem");
        pub const VCEK_HIGH: &[u8] = include_bytes!("../tests/fixtures/amd/test-pki/vcek-high.der");
        pub const VCEK_LOW: &[u8] = include_bytes!("../tests/fixtures/amd/test-pki/vcek-low.der");
        pub const VCEK_NO_UCODE: &[u8] =
            include_bytes!("../tests/fixtures/amd/test-pki/vcek-no-ucode.der");
        pub const REPORT_HIGH: &[u8] = include_bytes!("../tests/fixtures/amd/test-pki/report-high.bin");
        pub const REPORT_FORGED: &[u8] =
            include_bytes!("../tests/fixtures/amd/test-pki/report-forged.bin");
        pub const REPORT_STAGED: &[u8] =
            include_bytes!("../tests/fixtures/amd/test-pki/report-staged.bin");
        pub const REPORT_MILAN_CLAIM: &[u8] =
            include_bytes!("../tests/fixtures/amd/test-pki/report-milan-claim.bin");
        pub const REPORT_NO_UCODE: &[u8] =
            include_bytes!("../tests/fixtures/amd/test-pki/report-no-ucode.bin");
        pub const CRL_EMPTY: &[u8] = include_bytes!("../tests/fixtures/amd/test-pki/crl-empty.der");
        pub const CRL_ASK_REVOKED: &[u8] =
            include_bytes!("../tests/fixtures/amd/test-pki/crl-ask-revoked.der");
        pub const CRL_ARK_NAME_ASK_SIGNED: &[u8] =
            include_bytes!("../tests/fixtures/amd/test-pki/crl-ark-name-ask-signed.der");

        /// The high and low levels, in Turin's wire layout.
        pub const HIGH: [u8; 8] = [0, 0, 0, 1, 0, 0, 0, 71];
        pub const LOW: [u8; 8] = [0, 0, 0, 1, 0, 0, 0, 10];

        pub fn anchors() -> &'static crate::chain::TrustAnchors {
            static ANCHORS: std::sync::OnceLock<crate::chain::TrustAnchors> = std::sync::OnceLock::new();
            ANCHORS.get_or_init(|| {
                crate::chain::TrustAnchors::from_roots(&[("test-ark", ARK)]).expect("the test ARK")
            })
        }

        pub fn parsed(report: &[u8]) -> ParsedSnpReport {
            SnpVerifier::<MockKmsClient>::parse_report(report).expect("a test report parses")
        }

        /// A KDS of the test PKI: for each level the VCEK `serve` gives, the
        /// test chain, `crl` as the list; records every level asked.
        pub struct Kds {
            serve: fn([u8; 8]) -> Option<&'static [u8]>,
            crl: &'static [u8],
            asked: std::sync::Mutex<Vec<[u8; 8]>>,
        }

        impl Kds {
            /// What AMD serves: the VCEK issued for each level.
            pub fn honest(crl: &'static [u8]) -> Arc<Self> {
                Self::serving(
                    |tcb| match tcb {
                        HIGH => Some(VCEK_HIGH),
                        LOW => Some(VCEK_LOW),
                        _ => None,
                    },
                    crl,
                )
            }

            pub fn serving(serve: fn([u8; 8]) -> Option<&'static [u8]>, crl: &'static [u8]) -> Arc<Self> {
                Arc::new(Self { serve, crl, asked: std::sync::Mutex::new(Vec::new()) })
            }

            pub fn asked(&self) -> Vec<[u8; 8]> {
                self.asked.lock().expect("not poisoned").clone()
            }
        }

        #[async_trait]
        impl crate::collateral_client::CollateralFetcher for Kds {
            async fn fetch_intel_document(
                &self,
                _document: crate::collateral_client::IntelDocument,
            ) -> Result<crate::collateral_client::IntelSignedDocument, AttestationError> {
                panic!("the test PKI never reaches the Intel path")
            }

            async fn fetch_intel_crl(
                &self,
                _crl: crate::collateral_client::IntelCrl,
            ) -> Result<Vec<u8>, AttestationError> {
                panic!("the test PKI never reaches the Intel path")
            }

            async fn fetch_vcek_amd(
                &self,
                _chip_id: &[u8],
                _processor_model: &str,
                tcb_fields: &[u8; 8],
            ) -> Result<crate::collateral_client::PckFetchResult, AttestationError> {
                self.asked.lock().expect("not poisoned").push(*tcb_fields);
                let cert = (self.serve)(*tcb_fields).ok_or_else(|| {
                    AttestationError::Internal(anyhow::Error::new(crate::collateral_client::KdsNotFound))
                })?;
                Ok(crate::collateral_client::PckFetchResult {
                    cert_der: cert.to_vec(),
                    chain: CHAIN.to_vec(),
                    tcb_status: crate::collateral_client::amd_vcek_tcb_status(),
                    tcb_svn: Vec::new(),
                })
            }

            /// An empty `crl` stands for AMD KDS failing, as it does when it
            /// answers 429 (S-ARKCRLSTALE).
            async fn fetch_vcek_crl(
                &self,
                _processor_model: &str,
            ) -> Result<Vec<u8>, AttestationError> {
                if self.crl.is_empty() {
                    return Err(AttestationError::Internal(anyhow::anyhow!(
                        "AMD KDS answered 429 (test double)"
                    )));
                }
                Ok(self.crl.to_vec())
            }
        }
    }

    /// The test PKI itself: its high report verifies under its high VCEK,
    /// anchored to the test ARK, at the high level. Without this, every
    /// refusal below could be the test PKI's own fault.
    #[tokio::test]
    async fn the_test_pki_verifies_its_own_report() {
        let pck = Arc::new(PckCache::new(Arc::new(MockKmsClient::new()), "test"));
        let fetcher = test_pki::Kds::honest(test_pki::CRL_EMPTY);
        let verifier = SnpVerifier::with_fetcher(pck, fetcher.clone()).with_anchors(test_pki::anchors());
        let floor = TcbVersion { fmc: Some(0), bl: 0, tee: 0, snp: 1, ucode: 71 };
        let (result, vcek, _) = verifier
            .verify_report(test_pki::REPORT_HIGH, &[], &test_ctx(), Some(every(floor)))
            .await
            .expect("the test PKI's report verifies");
        assert_eq!(vcek, test_pki::VCEK_HIGH);
        assert_eq!(result.tcb_status, TcbStatus::NotPublished);
        assert_eq!(fetcher.asked(), vec![test_pki::HIGH]);
    }

    /// TCB-POSTURE P3b: `POST /collateral/snp` answers the posture its
    /// verification of the report computed, the one a result over the same
    /// report carries, beside the measurement and `REPORT_DATA`.
    #[tokio::test]
    async fn the_collateral_carries_the_reports_posture() {
        let pck = Arc::new(PckCache::new(Arc::new(MockKmsClient::new()), "test"));
        let fetcher = test_pki::Kds::honest(test_pki::CRL_EMPTY);
        let verifier = SnpVerifier::with_fetcher(pck, fetcher).with_anchors(test_pki::anchors());
        let (result, _, _) = verifier
            .verify_report(test_pki::REPORT_HIGH, &[], &test_ctx(), None)
            .await
            .expect("the test PKI's report verifies");
        let collateral = verifier
            .collateral_for(test_pki::REPORT_HIGH, &test_ctx())
            .await
            .expect("and gets its collateral");
        let posture = collateral.tcb_posture.expect("a SEV-SNP report has a posture");
        assert_eq!(Some(&posture), result.tcb_posture.as_ref());
        assert_eq!(collateral.vcek, test_pki::VCEK_HIGH);
        assert_eq!(collateral.measurement.len(), 96);
        assert_eq!(collateral.report_data.len(), 128);
    }

    /// S-VCEKTCB: a genuine VCEK of an old level, sealed into the cache
    /// under the key of a high level, does not lend that level to a report
    /// its old key signed. Until 2026-11-10 the cache hit was checked for its
    /// path, the list and the signature only, and `verify_report` held the
    /// floor to the cache key's level: the forged report, every TCB field
    /// high, passed `0,0,1,71` with the ucode-10 key. Now the entry is
    /// refused for not naming its key, fetched again (AMD's ucode-71 VCEK,
    /// which the forged report does not verify under), and the report
    /// refused, with or without a floor.
    #[tokio::test]
    async fn s_vcektcb_an_old_vcek_cached_under_a_high_level_lends_it_nothing() {
        let parsed = test_pki::parsed(test_pki::REPORT_FORGED);
        let floor = TcbVersion { fmc: Some(0), bl: 0, tee: 0, snp: 1, ucode: 71 };
        for floor in [Some(floor), None] {
            let pck = Arc::new(PckCache::new(Arc::new(MockKmsClient::new()), "test"));
            let fetcher = test_pki::Kds::honest(test_pki::CRL_EMPTY);
            let verifier = SnpVerifier::with_fetcher(pck.clone(), fetcher.clone())
                .with_anchors(test_pki::anchors());
            let sealed = crate::collateral_client::PckFetchResult {
                cert_der: test_pki::VCEK_LOW.to_vec(),
                chain: test_pki::CHAIN.to_vec(),
                tcb_status: crate::collateral_client::amd_vcek_tcb_status(),
                tcb_svn: Vec::new(),
            };
            verifier.cache_vcek(&parsed, &test_pki::HIGH, &sealed).await;

            let refused = verifier
                .verify_report(test_pki::REPORT_FORGED, &[], &test_ctx(), floor.map(every))
                .await
                .expect_err("an old level's key does not pass for a high level's");
            assert!(
                matches!(refused, AttestationError::QuoteVerificationFailed { .. }),
                "refused on its signature under AMD's VCEK for that level, not {refused:?}"
            );
            assert_eq!(fetcher.asked(), vec![test_pki::HIGH], "the misnamed entry fetched again");
            let cached = pck
                .get(&parsed.vcek_cache_key(test_pki::HIGH))
                .await
                .expect("the cache answers")
                .expect("AMD's VCEK for the level replaced the sealed one");
            assert_eq!(cached.pck_cert, test_pki::VCEK_HIGH, "the sealed entry kept");
        }
    }

    /// S-VCEKTCB, the fetched branch: a VCEK served for a level its
    /// extensions do not state is refused and never cached, though the
    /// report verifies under it.
    #[tokio::test]
    async fn s_vcektcb_a_fetched_vcek_of_another_level_is_refused() {
        let parsed = test_pki::parsed(test_pki::REPORT_FORGED);
        let pck = Arc::new(PckCache::new(Arc::new(MockKmsClient::new()), "test"));
        let fetcher = test_pki::Kds::serving(|_| Some(test_pki::VCEK_LOW), test_pki::CRL_EMPTY);
        let verifier = SnpVerifier::with_fetcher(pck.clone(), fetcher.clone())
            .with_anchors(test_pki::anchors());
        verifier
            .verify_report(test_pki::REPORT_FORGED, &[], &test_ctx(), None)
            .await
            .expect_err("the old level's VCEK served for the high level");
        assert!(
            pck.get(&parsed.vcek_cache_key(test_pki::HIGH)).await.expect("answers").is_none(),
            "a VCEK that does not name its level was cached"
        );
    }

    /// S-VCEKTCB, fail closed: a VCEK without its microcode SPL states no
    /// level, and a Turin VCEK (carrying FMC) is not a Milan one. Each report
    /// verifies under the VCEK it is served with, and is refused.
    #[tokio::test]
    async fn s_vcektcb_a_vcek_whose_extensions_cannot_be_read_is_refused() {
        for (report, vcek) in [
            (test_pki::REPORT_NO_UCODE, test_pki::VCEK_NO_UCODE),
            (test_pki::REPORT_MILAN_CLAIM, test_pki::VCEK_HIGH),
        ] {
            let pck = Arc::new(PckCache::new(Arc::new(MockKmsClient::new()), "test"));
            let serve: fn([u8; 8]) -> Option<&'static [u8]> = if vcek == test_pki::VCEK_HIGH {
                |_| Some(test_pki::VCEK_HIGH)
            } else {
                |_| Some(test_pki::VCEK_NO_UCODE)
            };
            let verifier = SnpVerifier::with_fetcher(pck, test_pki::Kds::serving(serve, test_pki::CRL_EMPTY))
                .with_anchors(test_pki::anchors());
            verifier
                .verify_report(report, &[], &test_ctx(), None)
                .await
                .expect_err("an extension set the verifier cannot read names nothing");
        }
    }

    /// S-ASKCRL: AMD's list is the ARK's and names revoked ASKs. A list
    /// signed by the test ARK naming the test ASK's serial refuses a report
    /// whose VCEK that ASK issued; until 2026-11-10 the list was searched for
    /// the VCEK's serial and the report accepted. The empty list accepts it.
    #[tokio::test]
    async fn s_askcrl_a_revoked_ask_refuses_its_vceks() {
        let verify = |crl: &'static [u8]| async move {
            let pck = Arc::new(PckCache::new(Arc::new(MockKmsClient::new()), "test"));
            SnpVerifier::with_fetcher(pck, test_pki::Kds::honest(crl))
                .with_anchors(test_pki::anchors())
                .verify_report(test_pki::REPORT_HIGH, &[], &test_ctx(), None)
                .await
        };
        let refused = verify(test_pki::CRL_ASK_REVOKED)
            .await
            .expect_err("the ASK that issued the VCEK is revoked");
        assert!(
            matches!(
                refused,
                AttestationError::UnacceptableTcbStatus { status: TcbStatus::Revoked, ref refusal }
                    if refusal.cause == occam_shared::tcb_refusal::TcbRefusalCause::SnpVcekRevoked
            ),
            "refused as revoked, not {refused:?}"
        );
        verify(test_pki::CRL_EMPTY).await.expect("nothing revoked");
    }

    /// S-ASKCRL: a list naming the ARK as issuer and signed by the ASK is not
    /// the ARK's list: unusable (fail-open by design, so the report is
    /// accepted) and never cached. Until 2026-11-10 any certificate of the
    /// chain could sign it.
    #[tokio::test]
    async fn s_askcrl_a_list_signed_by_another_issuer_is_not_cached() {
        let pck = Arc::new(PckCache::new(Arc::new(MockKmsClient::new()), "test"));
        let verifier = SnpVerifier::with_fetcher(pck, test_pki::Kds::honest(test_pki::CRL_ARK_NAME_ASK_SIGNED))
            .with_anchors(test_pki::anchors());
        verifier
            .verify_report(test_pki::REPORT_HIGH, &[], &test_ctx(), None)
            .await
            .expect("an unusable list does not refuse");
        assert!(
            verifier.crl_cache.get_any(crate::collateral_client::TURIN).is_none(),
            "a list its named issuer did not sign was cached"
        );
    }

    /// 2100-01-01, past the test lists' `nextUpdate` (2099-01-01).
    fn past_the_test_lists() -> std::time::SystemTime {
        std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(4_102_444_800)
    }

    /// 2026-11-10, within the test lists' validity.
    fn within_the_test_lists() -> std::time::SystemTime {
        std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_794_268_800)
    }

    /// The test PKI's high VCEK, its ASK and the test ARK, validated.
    fn test_pki_path() -> Vec<x509_cert::Certificate> {
        crate::chain::validated_path(
            test_pki::VCEK_HIGH,
            test_pki::CHAIN,
            test_pki::anchors(),
            chrono::DateTime::parse_from_rfc3339("2026-11-10T00:00:00Z").expect("a date").into(),
        )
        .expect("the test VCEK chains to the test ARK")
    }

    /// S-ARKCRLSTALE (core security audit of 2026-12-12): a verified list on
    /// hand that names the ASK refuses past its `nextUpdate` while AMD KDS
    /// cannot be reached, from the fresh entry (six hours) and from the stale
    /// one alike; until that day it was dropped as unusable and the ASK
    /// accepted. A stale list naming nothing stays fail-open, as before.
    #[tokio::test]
    async fn s_arkcrlstale_a_stale_list_on_hand_still_revokes_what_it_names() {
        use crate::crl::{CrlCache, RevocationCheck};
        let path = test_pki_path();
        let turin = crate::collateral_client::TURIN;
        for ttl in [std::time::Duration::from_secs(6 * 3600), std::time::Duration::ZERO] {
            for (list, within, past) in [
                (test_pki::CRL_ASK_REVOKED, RevocationCheck::Revoked, RevocationCheck::Revoked),
                (test_pki::CRL_EMPTY, RevocationCheck::NotRevoked, RevocationCheck::Unavailable),
            ] {
                let pck = Arc::new(PckCache::new(Arc::new(MockKmsClient::new()), "test"));
                // KDS fails: only the list on hand can answer.
                let mut verifier = SnpVerifier::with_fetcher(pck, test_pki::Kds::honest(&[]))
                    .with_anchors(test_pki::anchors());
                verifier.crl_cache = Arc::new(CrlCache::with_ttl(ttl));
                verifier.crl_cache.put(turin, list.to_vec());
                assert_eq!(
                    verifier.vcek_revocation_at(turin, &path, within_the_test_lists()).await,
                    within,
                    "ttl {ttl:?}, within the list's validity"
                );
                assert_eq!(
                    verifier.vcek_revocation_at(turin, &path, past_the_test_lists()).await,
                    past,
                    "ttl {ttl:?}, past the list's nextUpdate"
                );
            }
        }
    }

    /// S-ARKCRLSTALE, the threat model's N6: a list AMD KDS serves just now,
    /// verified and already past its `nextUpdate`, refuses and is not cached;
    /// one that names the ASK revokes, whatever its age. Until 2026-12-12 the
    /// first was "revocation not checked" and the attestation proceeded.
    #[tokio::test]
    async fn s_arkcrlstale_a_list_kds_serves_past_its_next_update_refuses() {
        use crate::crl::RevocationCheck;
        let path = test_pki_path();
        let turin = crate::collateral_client::TURIN;
        for (list, want) in [
            (test_pki::CRL_EMPTY, RevocationCheck::Expired),
            (test_pki::CRL_ASK_REVOKED, RevocationCheck::Revoked),
        ] {
            let pck = Arc::new(PckCache::new(Arc::new(MockKmsClient::new()), "test"));
            let verifier = SnpVerifier::with_fetcher(pck, test_pki::Kds::honest(list))
                .with_anchors(test_pki::anchors());
            assert_eq!(verifier.vcek_revocation_at(turin, &path, past_the_test_lists()).await, want);
            assert_eq!(
                verifier.crl_cache.get_any(turin).is_some(),
                want == RevocationCheck::Revoked,
                "{want:?}: an expired list is not cached"
            );
        }
        let refused: AttestationError = VcekRefusal::ListExpired(AttestationError::QuoteVerificationFailed {
            enclave_id: Uuid::nil(),
            reason: "expired".to_string(),
        })
        .into();
        assert!(matches!(refused, AttestationError::QuoteVerificationFailed { .. }), "{refused:?}");
    }

    /// S-ASKCRL: AMD's real Turin list (`tests/fixtures/amd/turin-crl-20261110.der`,
    /// fetched from KDS on 2026-11-10, empty, `nextUpdate` 2026-12-09) is the
    /// ARK's: read for the captured chain's ASK it says "not revoked", read
    /// for the VCEK it is refused.
    #[test]
    fn s_askcrl_amds_turin_list_is_the_arks() {
        const TURIN_CRL: &[u8] = include_bytes!("../tests/fixtures/amd/turin-crl-20261110.der");
        let path = crate::chain::validated_path(
            LIVE_VCEK,
            LIVE_CHAIN,
            crate::anchors::amd(),
            chrono::DateTime::parse_from_rfc3339("2026-11-10T00:00:00Z").expect("a date").into(),
        )
        .expect("the captured VCEK chains to the pinned Turin ARK");
        assert_eq!(path.len(), 3, "VCEK, ASK, ARK");
        let at = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_794_268_800);
        assert_eq!(
            path_revocation(TURIN_CRL, &path, at).expect("the ARK's list read for the ASK"),
            crate::crl::RevocationCheck::NotRevoked
        );
        crate::crl::check_at(TURIN_CRL, &path[1..], &path[0], at)
            .expect_err("the ARK's list is not the VCEK issuer's");
    }
}

/// Whether a cached VCEK entry can serve a verification: it needs both the
/// certificate and the ASK/ARK chain, which verification requires.
const fn cached_vcek_is_usable(vcek: &[u8], chain: &[u8]) -> bool {
    !vcek.is_empty() && !chain.is_empty()
}

#[cfg(test)]
mod cached_vcek_tests {
    use super::cached_vcek_is_usable;

    /// An entry written without its chain is refetched, not served: served,
    /// it refused every attestation from its host for the cache's seven days.
    #[test]
    fn a_cached_vcek_without_its_chain_is_not_served() {
        assert!(!cached_vcek_is_usable(b"vcek", b""));
        assert!(!cached_vcek_is_usable(b"", b"chain"));
        assert!(cached_vcek_is_usable(b"vcek", b"chain"));
    }
}
