//! One SEV-SNP launch measurement, assembled from the four parts.
//!
//! [`crate::ovmf_table`] reads what the firmware says about itself,
//! [`crate::sev_hash_table`] builds the page QEMU fills for measured direct
//! boot, [`crate::snp_vmsa`] builds the processors' save areas, and
//! [`crate::snp_launch_digest`] folds pages into the chained SHA-384 the PSP
//! computes. Each has its own tests and each is correct on its own terms.
//!
//! None of that produces a measurement. The measurement is the *order* the
//! pages are folded in, and that order lives here.
//!
//! # Why this is the dangerous module
//!
//! The digest is a hash chain. Every mistake this module can make - a section
//! measured as the wrong page type, sections folded in sorted order instead
//! of block order, one vCPU too many, the hashes table at the wrong offset
//! within its page - produces a 48-byte value that is perfectly well-formed,
//! carries no signal that anything went wrong, and is not the guest's
//! measurement.
//!
//! What that looks like in production is an enclave that cannot enrol, with
//! an expected value and a reported value that differ in every byte and
//! nothing anywhere to say which of the two is wrong. It is the exact shape
//! of defect this repository keeps finding: not a logic error, but something
//! reporting success for work it did not do.
//!
//! So this module does not only return a number.
//!
//! # The transcript
//!
//! [`Measurement::transcript`] returns the running digest after every step,
//! one line per page group, in the same format `tools/snp-digest-steps.py`
//! prints from `sev-snp-measure`'s own internals. The two are meant to be
//! compared with `diff`:
//!
//! ```text
//! 00000…  start
//! 4a3f…   firmware gpa=0xffc00000 len=0x400000
//! 91b2…   SNP_SEC_MEM gpa=0x800000 size=0x3000
//! …
//! ```
//!
//! A single final number that disagrees says *something* is wrong and
//! nothing about where, and because this is a chain, every step after a
//! mistake is wrong too - so the last line is the least informative place to
//! look. The first line that differs names the module to open; every line
//! after it differs for free.
//!
//! **Until that comparison has been run against a real OVMF, a value from
//! this module is unverified** in the sense this repository means the word.
//! Five green unit tests that together produce the wrong digest is a
//! believable outcome, not a paranoid one.
//!
//! # What is refused rather than approximated
//!
//! A measurement that silently omits a page is worse than no measurement,
//! because it is indistinguishable from one. So this module refuses, loudly,
//! wherever the reference implementation shrugs:
//!
//! - a metadata section whose type this code does not know - the guest
//!   measures that page and we would not ([`SevSectionType::is_known`]);
//! - kernel, initrd and command line supplied for a firmware that carries no
//!   `SNP_KERNEL_HASHES` section. The reference ignores the inputs and
//!   returns a digest for a guest that boots something else. That is a
//!   measurement of the wrong thing, delivered as a success;
//! - a firmware with no SEV metadata at all, or no SEV-ES reset block when
//!   there are application processors to reset.
//!
//! Only QEMU is modelled. The reference's EC2, GCE and SVSM variants differ
//! in ways this code has no way to check, and guessing would produce exactly
//! the confident-and-wrong number the module exists to prevent.

use crate::ovmf_table::{OvmfTable, OvmfTableError, SevMetadataSection, SevSectionType};
use crate::sev_hash_table::{hash_table_page, HashTablePageError, HASH_TABLE_PAGE_LEN};
use crate::snp_launch_digest::{DigestError, LaunchDigest, LD_SIZE, PAGE_SIZE};
use crate::snp_vmsa::{VmsaError, VmsaPages, VMSA_PAGE_LEN};
use std::fmt;

/// Three modules each define their own page length, and the digest is only
/// meaningful if all three mean the same 4096 bytes. Checked at compile time
/// rather than documented, because a comment saying they agree is exactly the
/// kind of thing that stays in the file after they stop agreeing.
const _: () = assert!(
    HASH_TABLE_PAGE_LEN == PAGE_SIZE,
    "the hashes page and the digest's page are the same page"
);
const _: () = assert!(
    VMSA_PAGE_LEN == PAGE_SIZE,
    "a VMSA page and the digest's page are the same page"
);

/// The kernel, initrd and command line of a measured direct boot.
///
/// Digests rather than the files: what enters the measurement is
/// `SHA256(file)`, and a caller that already has the digest - from a build
/// record, say - should not have to produce the bytes again to be measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectBoot<'a> {
    /// `SHA256` of the kernel image passed to `-kernel`.
    pub kernel_sha256: [u8; 32],
    /// `SHA256` of the initrd passed to `-initrd`, or `None` when there is
    /// none. Absent is not the same as an empty file and measures
    /// differently - see [`crate::sev_hash_table::initrd_hash`].
    pub initrd_sha256: Option<[u8; 32]>,
    /// The command line passed to `-append`, exactly as QEMU receives it.
    ///
    /// Byte for byte. A trailing space, or a `initrd=` QEMU did not put
    /// there, is a different measurement.
    pub cmdline: &'a str,
}

/// Everything about a guest that its launch measurement depends on.
///
/// Every field is an input to the digest. There is nothing optional here in
/// the sense of "a default will do": a guest launched with a different vCPU
/// count, a different `-cpu`, or a different SEV feature mask measures
/// differently, and the only way to learn that a field was guessed wrong is
/// an enclave that cannot enrol.
#[derive(Debug, Clone, Copy)]
pub struct GuestShape<'a> {
    /// The OVMF image, whole, exactly as QEMU maps it.
    pub firmware: &'a [u8],
    /// Number of virtual processors. One VMSA page is folded in per vCPU.
    pub vcpus: usize,
    /// The CPU signature landing in `rdx` - see
    /// [`crate::snp_vmsa::cpu_sig_for_model`].
    pub vcpu_sig: u32,
    /// The `SEV_FEATURES` mask the hypervisor sets. QEMU's default is `0x1`.
    pub sev_features: u64,
    /// The measured direct boot, when there is one.
    pub direct_boot: Option<DirectBoot<'a>>,
}

/// The most virtual processors a measurement is computed for. QEMU's own
/// ceiling for a KVM guest is of this order.
pub const MAX_VCPUS: usize = 512;

/// The most bytes of zeroed sections a measurement folds, page by page. An
/// AmdSev OVMF declares well under one mebibyte.
pub const MAX_ZERO_SECTION_BYTES: u64 = 64 * 1024 * 1024;

/// Why a measurement could not be computed.
///
/// Every variant is a refusal to produce a number, never a fallback. The
/// alternative to each of these is a well-formed 48-byte value that does not
/// describe the guest, which no caller could tell from a correct one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeasurementError {
    /// The image could not be read as an OVMF firmware at all.
    ///
    /// Kept distinct from [`MeasurementError::NoSevMetadata`] on purpose. A
    /// truncated metadata block and a firmware that simply has none are
    /// different facts with different fixes, and collapsing them into one
    /// message - "this firmware carries no SEV metadata" for an image that
    /// carries a broken one - would be a wrong answer stated confidently,
    /// which is the whole failure mode this module is built against.
    Firmware(OvmfTableError),
    /// The firmware carries no SEV metadata block.
    ///
    /// Not a corrupt image: an ordinary OVMF build that is not
    /// `OvmfPkg/AmdSev/AmdSevX64.dsc`. It cannot launch an SNP guest, so
    /// there is no measurement to compute.
    NoSevMetadata,
    /// A metadata section whose `section_type` this code has no meaning for.
    ///
    /// Carries the section so an operator can see which one a newer firmware
    /// added. Refused rather than skipped: the PSP will add that page to the
    /// guest and fold it into the real measurement, so a digest computed
    /// without it is guaranteed to differ, and the reason would be invisible.
    UnknownSection {
        /// The raw `section_type` value read from the block.
        raw: u32,
        /// Where the section starts in guest-physical memory.
        gpa: u32,
        /// How long it is.
        size: u32,
    },
    /// A kernel was supplied and the firmware has nowhere to record it.
    ///
    /// The reference implementation ignores the kernel in this case and
    /// returns a digest - for a guest that boots whatever the firmware finds,
    /// not the kernel that was asked for. That number is wrong in a way
    /// nothing downstream can detect, which is why this is an error here.
    DirectBootUnsupported,
    /// The firmware reserves no address for the hashes table, but a section
    /// says it should be filled in.
    ///
    /// The table's offset within its page is part of the measurement, and
    /// there is no defensible value to assume.
    NoHashTableAddress,
    /// There are application processors but no SEV-ES reset block to start
    /// them from.
    NoApEntryPoint,
    /// A guest with no processors.
    ///
    /// Refused because it has no VMSA pages at all, and the digest of a
    /// guest that cannot run is not a thing this module has an opinion
    /// about. The reference returns one.
    NoVcpus,
    /// More processors than [`MAX_VCPUS`].
    ///
    /// One VMSA page is folded per processor, and the count arrives from a
    /// caller: unbounded, `usize::MAX` pinned a worker for ever and a large
    /// value aborted the process on the allocation (2026-09-27).
    TooManyVcpus {
        /// The count asked for.
        asked: usize,
    },
    /// The zeroed sections add up to more than [`MAX_ZERO_SECTION_BYTES`].
    ///
    /// One SHA-384 per 4 KiB page, and the sizes are read from the uploaded
    /// firmware: a crafted image listing many near-4 GiB sections kept a
    /// request busy for days.
    SectionsTooLarge {
        /// Their total, in bytes.
        total: u64,
    },
    /// A page could not be folded into the chain.
    Digest(DigestError),
    /// The hashes table could not be placed in its page.
    HashTable(HashTablePageError),
    /// The save areas could not be built.
    Vmsa(VmsaError),
}

impl fmt::Display for MeasurementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Firmware(err) => write!(f, "reading the firmware image: {err}"),
            Self::NoSevMetadata => write!(
                f,
                "this firmware carries no SEV metadata block, so it cannot launch an \
                 SNP guest and has no launch measurement. An OVMF built from \
                 OvmfPkg/AmdSev/AmdSevX64.dsc carries one"
            ),
            Self::UnknownSection { raw, gpa, size } => write!(
                f,
                "the firmware's SEV metadata lists a section of type {raw} \
                 (gpa {gpa:#x}, {size} bytes) that this code has no meaning for. \
                 The guest will measure that page and this would not, so no digest \
                 is computed rather than one that is certain to differ"
            ),
            Self::DirectBootUnsupported => write!(
                f,
                "a kernel was given to measure, but this firmware has no \
                 SNP_KERNEL_HASHES section to record it in. The guest would boot \
                 something other than the kernel supplied here"
            ),
            Self::NoHashTableAddress => write!(
                f,
                "the firmware's metadata asks for the SEV hashes table, but the \
                 firmware reserves no address for it. The table's offset within its \
                 page is part of the measurement and cannot be assumed"
            ),
            Self::NoApEntryPoint => write!(
                f,
                "this guest has application processors, and the firmware has no \
                 SEV-ES reset block saying where they start"
            ),
            Self::NoVcpus => write!(f, "a guest with no virtual processors has no VMSA pages"),
            Self::TooManyVcpus { asked } => {
                write!(f, "{asked} virtual processors; at most {MAX_VCPUS} are measured")
            }
            Self::SectionsTooLarge { total } => write!(
                f,
                "the firmware's zeroed sections total {total} bytes; at most \
                 {MAX_ZERO_SECTION_BYTES} are measured"
            ),
            Self::Digest(err) => write!(f, "folding a page into the digest: {err}"),
            Self::HashTable(err) => write!(f, "placing the SEV hashes table: {err}"),
            Self::Vmsa(err) => write!(f, "building the processors' save areas: {err}"),
        }
    }
}

impl std::error::Error for MeasurementError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Firmware(err) => Some(err),
            Self::Digest(err) => Some(err),
            Self::HashTable(err) => Some(err),
            Self::Vmsa(err) => Some(err),
            _ => None,
        }
    }
}

impl From<OvmfTableError> for MeasurementError {
    fn from(err: OvmfTableError) -> Self {
        Self::Firmware(err)
    }
}

impl From<DigestError> for MeasurementError {
    fn from(err: DigestError) -> Self {
        Self::Digest(err)
    }
}

impl From<HashTablePageError> for MeasurementError {
    fn from(err: HashTablePageError) -> Self {
        Self::HashTable(err)
    }
}

impl From<VmsaError> for MeasurementError {
    fn from(err: VmsaError) -> Self {
        Self::Vmsa(err)
    }
}

/// The running digest after one group of pages, and what produced it.
///
/// The point of the label is that it is comparable: it names the step in the
/// same words `tools/snp-digest-steps.py` uses, so two transcripts can be
/// diffed rather than read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// What was folded in - `firmware gpa=… len=…`, a section's name and
    /// placement, or `VMSA vcpu=…`.
    pub label: String,
    /// The chain's value after this step.
    pub digest: [u8; LD_SIZE],
}

impl Step {
    /// The digest as lower-case hex.
    #[must_use]
    pub fn hex(&self) -> String {
        hex_of(&self.digest)
    }
}

/// A launch measurement and every intermediate value that produced it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Measurement {
    /// The launch digest: what a SEV-SNP attestation report carries in
    /// `MEASUREMENT`.
    pub digest: [u8; LD_SIZE],
    /// Every step, in order, starting with the empty chain.
    pub steps: Vec<Step>,
}

impl Measurement {
    /// The digest as lower-case hex.
    #[must_use]
    pub fn hex(&self) -> String {
        hex_of(&self.digest)
    }

    /// Every step as `{digest}  {label}`, one per line, newline-terminated.
    ///
    /// Byte-comparable with what `tools/snp-digest-steps.py` prints for the
    /// same guest. That comparison - not the final value - is what makes a
    /// digest from this module trustworthy, because the first differing line
    /// names the step that is wrong instead of leaving forty-eight bytes to
    /// account for.
    #[must_use]
    pub fn transcript(&self) -> String {
        let mut out = String::with_capacity(self.steps.len() * 96);
        for step in &self.steps {
            out.push_str(&step.hex());
            out.push_str("  ");
            out.push_str(&step.label);
            out.push('\n');
        }
        out
    }
}

/// Lower-case hex, written out rather than pulled from a dependency so that
/// the transcript's format has one definition.
fn hex_of(bytes: &[u8]) -> String {
    use fmt::Write as _;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut acc, byte| {
        // Infallible: writing to a String cannot fail.
        let _ = write!(acc, "{byte:02x}");
        acc
    })
}

/// The name of a section type, in the reference's spelling.
///
/// Deliberately the reference's names and not this crate's variant names, so
/// that a transcript from either implementation is the same text. A label is
/// not a binding - it is the thing that makes the two comparable, and that
/// only works if they spell it identically.
fn section_label(section: &SevMetadataSection) -> String {
    let name = match section.section_type {
        SevSectionType::SnpSecMem => "SNP_SEC_MEM",
        SevSectionType::SnpSecrets => "SNP_SECRETS",
        SevSectionType::Cpuid => "CPUID",
        SevSectionType::SvsmCaa => "SVSM_CAA",
        SevSectionType::SnpKernelHashes => "SNP_KERNEL_HASHES",
        // Unreachable in a successful measurement - an unknown section is
        // refused before anything is folded in. Labelled rather than
        // unreachable!() so that a future caller building a transcript for
        // diagnosis gets a line instead of a panic.
        SevSectionType::Unknown(_) => "UNKNOWN",
    };
    format!(
        "{name} gpa={:#x} size={:#x}",
        section.gpa, section.size
    )
}

/// Append the chain's current value and what produced it.
///
/// A free function rather than a closure so that it borrows nothing: the
/// caller holds a mutable `LaunchDigest` and a mutable `Vec` at once, and a
/// closure capturing either would have made the call sites fight the borrow
/// checker for no benefit.
fn record(digest: &LaunchDigest, label: String, steps: &mut Vec<Step>) {
    steps.push(Step {
        label,
        digest: digest.finish(),
    });
}

/// Compute a guest's launch measurement, and the transcript that makes it
/// checkable.
///
/// The order is the algorithm: the firmware image as normal pages from its
/// load address, then every metadata section **in block order**, then one
/// VMSA page per vCPU with the bootstrap processor first. Sorting the
/// sections, or folding the processors in any other order, produces a
/// well-formed digest for no guest that exists.
///
/// # Errors
///
/// Every variant of [`MeasurementError`]. Notably it refuses - rather than
/// approximating - a firmware carrying a section type it does not know, and a
/// direct boot the firmware cannot record; see the module docs for why those
/// two are errors here and not in the reference implementation.
pub fn launch_measurement(guest: &GuestShape<'_>) -> Result<Measurement, MeasurementError> {
    // For the one `write!` into a label, far below. At the top of the body
    // rather than beside its use because an item after a statement is a
    // clippy::pedantic error, and this is the smaller of the two evils.
    use fmt::Write as _;

    if guest.vcpus == 0 {
        return Err(MeasurementError::NoVcpus);
    }
    if guest.vcpus > MAX_VCPUS {
        return Err(MeasurementError::TooManyVcpus { asked: guest.vcpus });
    }

    let table = OvmfTable::parse(guest.firmware)?;
    let sections = table.sev_metadata().ok_or(MeasurementError::NoSevMetadata)?;

    // Refuse the whole thing before folding in a single page. Failing
    // half-way would leave a caller holding a partial transcript that looks
    // like a measurement in progress rather than a firmware we cannot read.
    for section in sections {
        if let SevSectionType::Unknown(raw) = section.section_type {
            return Err(MeasurementError::UnknownSection {
                raw,
                gpa: section.gpa,
                size: section.size,
            });
        }
    }

    let zeroed: u64 = sections
        .iter()
        .filter(|s| matches!(s.section_type, SevSectionType::SnpSecMem | SevSectionType::SvsmCaa))
        .map(|s| u64::from(s.size))
        .sum();
    if zeroed > MAX_ZERO_SECTION_BYTES {
        return Err(MeasurementError::SectionsTooLarge { total: zeroed });
    }

    let records_kernel = sections
        .iter()
        .any(|s| s.section_type == SevSectionType::SnpKernelHashes);
    if guest.direct_boot.is_some() && !records_kernel {
        return Err(MeasurementError::DirectBootUnsupported);
    }

    let mut digest = LaunchDigest::new();
    let mut steps = Vec::with_capacity(sections.len() + guest.vcpus + 2);

    record(&digest, "start".to_owned(), &mut steps);

    // 1. The firmware image itself, mapped against the top of the 32-bit
    //    address space.
    let image_gpa = table.image_gpa();
    digest.update_normal_pages(image_gpa, guest.firmware)?;
    record(
        &digest,
        format!("firmware gpa={image_gpa:#x} len={:#x}", guest.firmware.len()),
        &mut steps,
    );

    // 2. The metadata sections, in the order the block lists them. The order
    //    is the result.
    for section in sections {
        let mut label = section_label(section);
        match section.section_type {
            // Zeroed private memory. Same treatment for the SVSM calling
            // area, which is also handed to the guest as zeroes.
            SevSectionType::SnpSecMem | SevSectionType::SvsmCaa => {
                digest.update_zero_pages(u64::from(section.gpa), u64::from(section.size))?;
            }
            SevSectionType::SnpSecrets => digest.update_secrets_page(u64::from(section.gpa)),
            SevSectionType::Cpuid => digest.update_cpuid_page(u64::from(section.gpa)),
            SevSectionType::SnpKernelHashes => {
                if let Some(boot) = guest.direct_boot.as_ref() {
                    // The table's offset within the page is part of the
                    // measurement: OVMF reserves a specific address, and the
                    // low twelve bits of it say where in the page QEMU writes
                    // the table. The remaining bits are the page's own GPA,
                    // which is the section's.
                    let (reserved_at, _len) = table
                        .hash_table_area()
                        .filter(|&(at, len)| at != 0 && len != 0)
                        .ok_or(MeasurementError::NoHashTableAddress)?;
                    // The offset within the page is the low bits of the
                    // reserved address. Widened with `try_from` rather than
                    // `as`: the conversion cannot fail on any platform this
                    // builds for, and an address that did not fit would give
                    // a plausible offset by truncation - the one failure this
                    // module must not have.
                    let offset = usize::try_from(reserved_at)
                        .map_err(|_| MeasurementError::NoHashTableAddress)?
                        % PAGE_SIZE;
                    let page = hash_table_page(
                        offset,
                        &boot.kernel_sha256,
                        boot.initrd_sha256.as_ref(),
                        boot.cmdline,
                    )?;
                    digest.update_normal_pages(u64::from(section.gpa), &page)?;
                    // `write!` rather than `push_str(&format!(..))`: the same
                    // text without the intermediate String. Infallible, for
                    // the reason given on `hex_of` - writing to a String
                    // cannot fail - so the Result is dropped deliberately.
                    let _ = write!(label, " table_offset={offset:#x}");
                } else {
                    // No kernel: the page is still added, as zeroes. A guest
                    // booting from disk on firmware that reserves the area
                    // measures the empty page, not nothing.
                    digest.update_zero_pages(u64::from(section.gpa), u64::from(section.size))?;
                    label.push_str(" empty");
                }
            }
            // Refused above, before anything was folded in.
            SevSectionType::Unknown(_) => unreachable!("unknown sections are refused above"),
        }
        record(&digest, label, &mut steps);
    }

    // 3. One save area per processor. The bootstrap processor resets to
    //    BSP_EIP; every application processor starts at the firmware's own
    //    SEV-ES reset vector, which is why a multi-vCPU guest needs the
    //    reset block and a single-vCPU guest does not.
    let ap_eip = match table.sev_es_reset_eip() {
        Some(eip) => u64::from(eip),
        None if guest.vcpus == 1 => 0,
        None => return Err(MeasurementError::NoApEntryPoint),
    };
    let pages = VmsaPages::qemu(ap_eip, guest.sev_features, u64::from(guest.vcpu_sig))?;
    for (index, page) in pages.pages(guest.vcpus).enumerate() {
        digest.update_vmsa_page(page)?;
        let role = if index == 0 { "bsp" } else { "ap" };
        record(&digest, format!("VMSA vcpu={index} {role}"), &mut steps);
    }

    Ok(Measurement {
        digest: digest.finish(),
        steps,
    })
}

#[cfg(test)]
mod tests {
    use super::{launch_measurement, DirectBoot, GuestShape, MeasurementError, MAX_VCPUS};
    use crate::ovmf_table::{
        FOOTER_GUID, OVMF_SEV_META_DATA_GUID, SEV_ES_RESET_BLOCK_GUID, SEV_HASH_TABLE_RV_GUID,
    };
    use crate::snp_vmsa::cpu_sig_for_model;

    /// The image the tests measure. Four pages, so that it is a whole number
    /// of pages - an image that is not cannot be measured at all, and a test
    /// failing on that would be testing the wrong thing.
    const IMAGE_LEN: usize = 4 * 4096;

    /// Where the SEV metadata block is laid down, in the padding ahead of the
    /// GUIDed table. Not zero, so that a parser reading from the start of the
    /// image cannot pass by accident.
    const BLOCK_AT: usize = 256;

    /// Section types, as the firmware spells them. Literals rather than the
    /// enum: a test that asked `SevSectionType` for the number would agree
    /// with the module about a wrong one.
    const SNP_SEC_MEM: u32 = 1;
    const SNP_SECRETS: u32 = 2;
    const CPUID: u32 = 3;
    const SNP_KERNEL_HASHES: u32 = 0x10;

    /// Guest-physical pages the sections live at, nowhere near the firmware.
    const SEC_MEM_GPA: u32 = 0x0080_0000;
    const SECRETS_GPA: u32 = 0x0080_1000;
    const CPUID_GPA: u32 = 0x0080_2000;
    const HASHES_GPA: u32 = 0x0080_3000;

    /// Where OVMF reserves the hashes table: inside the hashes page, at a
    /// deliberately non-zero offset, because an offset of zero would let a
    /// mistake in the placement go unnoticed.
    const HASHES_RESERVED_AT: u32 = HASHES_GPA + 0x40;

    /// The entry point the application processors reset to.
    const AP_EIP: u32 = 0x0080_0000;

    /// One GUIDed table entry, in image order: data, then its own length,
    /// then its GUID. The walk reads it backwards from the footer.
    fn entry(guid: &[u8; 16], data: &[u8]) -> Vec<u8> {
        let mut out = data.to_vec();
        let declared = u16::try_from(data.len() + 18).expect("a test entry fits in a u16");
        out.extend_from_slice(&declared.to_le_bytes());
        out.extend_from_slice(guid);
        out
    }

    /// A SEV metadata block listing `items` as `(gpa, size, section_type)`.
    fn metadata_block(items: &[(u32, u32, u32)]) -> Vec<u8> {
        let size = u32::try_from(16 + items.len() * 12).expect("a test block fits in a u32");
        let count = u32::try_from(items.len()).expect("a test block fits in a u32");
        let mut out = Vec::new();
        out.extend_from_slice(b"ASEV");
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&1_u32.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        for (gpa, len, kind) in items {
            out.extend_from_slice(&gpa.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&kind.to_le_bytes());
        }
        out
    }

    /// Lay a GUIDed table and its footer into the end of `image`.
    fn install_table(image: &mut [u8], entries: &[Vec<u8>]) {
        let body: Vec<u8> = entries.concat();
        let declared = u16::try_from(body.len() + 18).expect("a test table fits in a u16");

        // The tail is fixed by the format: entries, the table length, the
        // footer GUID, then the 32-byte reset vector.
        let start = image.len() - (body.len() + 2 + 16 + 32);
        image[start..start + body.len()].copy_from_slice(&body);
        let len_at = start + body.len();
        image[len_at..len_at + 2].copy_from_slice(&declared.to_le_bytes());
        image[len_at + 2..len_at + 18].copy_from_slice(&FOOTER_GUID);
    }

    /// An OVMF-shaped image carrying `items`, and optionally the hashes area
    /// and the SEV-ES reset block.
    ///
    /// Assembled from the on-disk layout rather than from the parser's own
    /// helpers: if this builder and `OvmfTable::parse` shared a function they
    /// could agree on a format neither QEMU nor the PSP uses.
    fn image(
        items: &[(u32, u32, u32)],
        hash_area: Option<(u32, u32)>,
        ap_eip: Option<u32>,
    ) -> Vec<u8> {
        let mut image = vec![0_u8; IMAGE_LEN];

        let block = metadata_block(items);
        image[BLOCK_AT..BLOCK_AT + block.len()].copy_from_slice(&block);
        let offset_from_end = u32::try_from(IMAGE_LEN - BLOCK_AT).expect("fits in a u32");

        let mut entries: Vec<Vec<u8>> = Vec::new();
        if let Some((base, size)) = hash_area {
            let mut data = base.to_le_bytes().to_vec();
            data.extend_from_slice(&size.to_le_bytes());
            entries.push(entry(&SEV_HASH_TABLE_RV_GUID, &data));
        }
        if let Some(eip) = ap_eip {
            entries.push(entry(&SEV_ES_RESET_BLOCK_GUID, &eip.to_le_bytes()));
        }
        entries.push(entry(&OVMF_SEV_META_DATA_GUID, &offset_from_end.to_le_bytes()));

        install_table(&mut image, &entries);
        image
    }

    /// The sections a well-formed test firmware lists, in block order.
    fn usual_sections() -> Vec<(u32, u32, u32)> {
        vec![
            (SEC_MEM_GPA, 0x1000, SNP_SEC_MEM),
            (SECRETS_GPA, 0x1000, SNP_SECRETS),
            (CPUID_GPA, 0x1000, CPUID),
            (HASHES_GPA, 0x1000, SNP_KERNEL_HASHES),
        ]
    }

    /// A firmware with everything a measured direct boot needs.
    fn usual_image() -> Vec<u8> {
        image(
            &usual_sections(),
            Some((HASHES_RESERVED_AT, 0x1000)),
            Some(AP_EIP),
        )
    }

    fn sig() -> u32 {
        cpu_sig_for_model("EPYC-v4").expect("EPYC-v4 is a model this crate knows")
    }

    fn guest<'a>(firmware: &'a [u8], direct_boot: Option<DirectBoot<'a>>) -> GuestShape<'a> {
        GuestShape {
            firmware,
            vcpus: 2,
            vcpu_sig: sig(),
            sev_features: 0x1,
            direct_boot,
        }
    }

    fn boot(cmdline: &str) -> DirectBoot<'_> {
        DirectBoot {
            kernel_sha256: [0x11; 32],
            initrd_sha256: Some([0x22; 32]),
            cmdline,
        }
    }

    #[test]
    fn a_guest_with_more_processors_than_measured_is_refused() {
        let firmware = usual_image();
        let mut shape = guest(&firmware, None);
        shape.vcpus = MAX_VCPUS + 1;
        assert_eq!(
            launch_measurement(&shape),
            Err(MeasurementError::TooManyVcpus { asked: MAX_VCPUS + 1 })
        );
        shape.vcpus = usize::MAX;
        assert!(matches!(
            launch_measurement(&shape),
            Err(MeasurementError::TooManyVcpus { .. })
        ));
    }

    #[test]
    fn a_guest_with_no_processors_is_refused() {
        let firmware = usual_image();
        let mut shape = guest(&firmware, None);
        shape.vcpus = 0;
        assert_eq!(launch_measurement(&shape), Err(MeasurementError::NoVcpus));
    }

    #[test]
    fn a_firmware_without_a_metadata_block_has_no_measurement() {
        // A GUIDed table with no metadata entry at all: an ordinary OVMF
        // build that is not OvmfPkg/AmdSev/AmdSevX64.dsc.
        let mut firmware = vec![0_u8; IMAGE_LEN];
        install_table(
            &mut firmware,
            &[entry(&SEV_ES_RESET_BLOCK_GUID, &AP_EIP.to_le_bytes())],
        );
        assert_eq!(
            launch_measurement(&guest(&firmware, None)),
            Err(MeasurementError::NoSevMetadata)
        );
    }

    #[test]
    fn a_file_that_is_not_a_firmware_is_not_reported_as_a_firmware_without_metadata() {
        // The distinction the Firmware variant exists for. Saying "this
        // firmware carries no SEV metadata" about an arbitrary file sends
        // whoever reads the message looking for the wrong thing.
        let not_a_firmware = vec![0x5a_u8; IMAGE_LEN];
        let err = launch_measurement(&guest(&not_a_firmware, None))
            .expect_err("a file of filler is not an OVMF image");
        assert!(
            matches!(err, MeasurementError::Firmware(_)),
            "expected a firmware-parsing error, got {err:?}"
        );
    }

    #[test]
    fn an_unrecognised_section_type_is_refused_rather_than_skipped() {
        let mut sections = usual_sections();
        sections.push((0x0080_4000, 0x1000, 0x99));
        let firmware = image(&sections, Some((HASHES_RESERVED_AT, 0x1000)), Some(AP_EIP));
        assert_eq!(
            launch_measurement(&guest(&firmware, None)),
            Err(MeasurementError::UnknownSection {
                raw: 0x99,
                gpa: 0x0080_4000,
                size: 0x1000,
            })
        );
    }

    #[test]
    fn an_unrecognised_section_is_refused_even_when_it_is_listed_first() {
        // The scan runs before anything is folded in, so where the unknown
        // section sits must not change the answer. Folding three pages and
        // then giving up would leave a partial transcript that reads like a
        // measurement in progress.
        let mut sections = vec![(0x0080_4000, 0x1000, 0x99)];
        sections.extend(usual_sections());
        let firmware = image(&sections, Some((HASHES_RESERVED_AT, 0x1000)), Some(AP_EIP));
        assert!(matches!(
            launch_measurement(&guest(&firmware, None)),
            Err(MeasurementError::UnknownSection { raw: 0x99, .. })
        ));
    }

    #[test]
    fn a_kernel_a_firmware_cannot_record_is_refused_rather_than_ignored() {
        // The reference ignores the kernel here and returns a digest - for a
        // guest that boots something else entirely.
        let sections: Vec<_> = usual_sections()
            .into_iter()
            .filter(|(_, _, kind)| *kind != SNP_KERNEL_HASHES)
            .collect();
        let firmware = image(&sections, None, Some(AP_EIP));
        assert_eq!(
            launch_measurement(&guest(&firmware, Some(boot("console=ttyS0")))),
            Err(MeasurementError::DirectBootUnsupported)
        );
    }

    #[test]
    fn a_hashes_section_with_no_reserved_address_is_refused() {
        // The firmware says the table should be filled in and does not say
        // where in the page it goes. There is no defensible offset to assume.
        let firmware = image(&usual_sections(), None, Some(AP_EIP));
        assert_eq!(
            launch_measurement(&guest(&firmware, Some(boot("console=ttyS0")))),
            Err(MeasurementError::NoHashTableAddress)
        );
    }

    #[test]
    fn several_processors_need_an_entry_point_to_start_them_from() {
        let firmware = image(&usual_sections(), Some((HASHES_RESERVED_AT, 0x1000)), None);
        assert_eq!(
            launch_measurement(&guest(&firmware, None)),
            Err(MeasurementError::NoApEntryPoint)
        );
    }

    #[test]
    fn the_transcript_has_one_line_per_page_group() {
        let firmware = usual_image();
        let measured =
            launch_measurement(&guest(&firmware, Some(boot("console=ttyS0")))).expect("measures");

        // start, the firmware, four sections, two processors.
        assert_eq!(measured.steps.len(), 1 + 1 + 4 + 2);

        let lines: Vec<String> = measured
            .transcript()
            .lines()
            .map(std::borrow::ToOwned::to_owned)
            .collect();
        assert_eq!(lines.len(), measured.steps.len());
        assert!(lines[0].ends_with("  start"), "got {}", lines[0]);
        assert!(lines[1].contains("firmware gpa=0x"), "got {}", lines[1]);
        assert!(lines[2].contains("  SNP_SEC_MEM gpa=0x800000"), "got {}", lines[2]);
        assert!(lines[6].ends_with("  VMSA vcpu=0 bsp"), "got {}", lines[6]);
        assert!(lines[7].ends_with("  VMSA vcpu=1 ap"), "got {}", lines[7]);

        // Every step carries 48 bytes of hex, and the last one is the
        // measurement: a transcript whose final line disagreed with the
        // reported digest would be a transcript of something else.
        for step in &measured.steps {
            assert_eq!(step.hex().len(), 96);
        }
        assert_eq!(
            measured.steps.last().expect("non-empty").digest,
            measured.digest
        );
    }

    #[test]
    fn the_transcript_names_the_offset_the_hashes_table_sits_at() {
        let firmware = usual_image();
        let measured =
            launch_measurement(&guest(&firmware, Some(boot("console=ttyS0")))).expect("measures");
        let line = measured
            .transcript()
            .lines()
            .find(|l| l.contains("SNP_KERNEL_HASHES"))
            .expect("the hashes section is in the transcript")
            .to_owned();
        assert!(
            line.contains("table_offset=0x40"),
            "the offset within the page is an input to the digest and belongs \
             in the transcript; got {line}"
        );
    }

    #[test]
    fn a_firmware_with_no_kernel_measures_the_hashes_page_as_empty() {
        let firmware = usual_image();
        let measured = launch_measurement(&guest(&firmware, None)).expect("measures");
        let line = measured
            .transcript()
            .lines()
            .find(|l| l.contains("SNP_KERNEL_HASHES"))
            .expect("the section is measured either way")
            .to_owned();
        assert!(line.ends_with(" empty"), "got {line}");
    }

    #[test]
    fn the_order_sections_are_listed_in_changes_the_measurement() {
        // The one property no unit test of the parts can establish, and the
        // reason this module exists: the digest is a chain, so the order is
        // the result. Sorting the sections would produce a well-formed value
        // for no guest that exists.
        let straight = usual_image();
        let mut swapped_sections = usual_sections();
        swapped_sections.swap(0, 1);
        let swapped = image(
            &swapped_sections,
            Some((HASHES_RESERVED_AT, 0x1000)),
            Some(AP_EIP),
        );

        let a = launch_measurement(&guest(&straight, None)).expect("measures");
        let b = launch_measurement(&guest(&swapped, None)).expect("measures");
        assert_ne!(a.digest, b.digest);
    }

    #[test]
    fn the_same_guest_measures_the_same_way_twice() {
        let firmware = usual_image();
        let a = launch_measurement(&guest(&firmware, Some(boot("console=ttyS0")))).expect("ok");
        let b = launch_measurement(&guest(&firmware, Some(boot("console=ttyS0")))).expect("ok");
        assert_eq!(a.transcript(), b.transcript());
    }

    #[test]
    fn one_more_processor_is_a_different_guest() {
        let firmware = usual_image();
        let one = guest(&firmware, None);
        let mut two = guest(&firmware, None);
        two.vcpus += 1;
        assert_ne!(
            launch_measurement(&one).expect("ok").digest,
            launch_measurement(&two).expect("ok").digest
        );
    }

    #[test]
    fn one_byte_of_command_line_is_a_different_guest() {
        let firmware = usual_image();
        let a = launch_measurement(&guest(&firmware, Some(boot("console=ttyS0")))).expect("ok");
        let b = launch_measurement(&guest(&firmware, Some(boot("console=ttyS1")))).expect("ok");
        assert_ne!(a.digest, b.digest);

        // And the divergence starts exactly at the hashes section, not
        // before: everything ahead of it is the same firmware.
        let left: Vec<String> = a
            .transcript()
            .lines()
            .map(std::borrow::ToOwned::to_owned)
            .collect();
        let right: Vec<String> = b
            .transcript()
            .lines()
            .map(std::borrow::ToOwned::to_owned)
            .collect();
        let first_difference = left
            .iter()
            .zip(&right)
            .position(|(l, r)| l != r)
            .expect("the two differ somewhere");
        assert!(
            left[first_difference].contains("SNP_KERNEL_HASHES"),
            "the first differing line should be the hashes page; got {}",
            left[first_difference]
        );
    }

    #[test]
    fn an_initrd_that_is_absent_is_not_an_initrd_that_is_empty() {
        let firmware = usual_image();
        let with = DirectBoot {
            kernel_sha256: [0x11; 32],
            initrd_sha256: Some([0x22; 32]),
            cmdline: "console=ttyS0",
        };
        let without = DirectBoot {
            initrd_sha256: None,
            ..with
        };
        assert_ne!(
            launch_measurement(&guest(&firmware, Some(with)))
                .expect("ok")
                .digest,
            launch_measurement(&guest(&firmware, Some(without)))
                .expect("ok")
                .digest
        );
    }
}
