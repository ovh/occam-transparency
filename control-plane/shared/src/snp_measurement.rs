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
//! Only QEMU is modelled by [`launch_measurement`]. The reference's EC2, GCE
//! and SVSM variants differ in ways this code has no way to check, and
//! guessing would produce exactly the confident-and-wrong number the module
//! exists to prevent.
//!
//! # Cloud Hypervisor (lot CH-1, 2026-12-01)
//!
//! [`cloud_hypervisor_launch_measurement`] is the sister for a guest Cloud
//! Hypervisor v55.0 launches from an IGVM file buildigvm `58264592` made of
//! Oak's stage0, the kernel, initrd and command line over fw_cfg. It reuses
//! every part (the firmware's table, the hashes page, the digest's page
//! types, QEMU's save area with three fields zeroed) and only the order is
//! its own: buildigvm's directives, then the hashes page Cloud Hypervisor
//! appends at `0x10000`. Its reference is `deployment/snp/ch-snp-model.py`,
//! observed equal to two reports on the reference host; its vectors are that
//! model's, step by step. Not a guess: the one variant of 48 that matched.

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
    /// A Cloud Hypervisor launch with no kernel (CH-1).
    ///
    /// stage0 boots the kernel Cloud Hypervisor hands it over fw_cfg, and
    /// only the hashes page binds it; a digest without that page names a
    /// guest that boots whatever the host serves.
    CloudHypervisorNeedsKernel,
    /// The firmware does not reserve the SEV hashes table at the address
    /// Cloud Hypervisor writes it (CH-1).
    ///
    /// Cloud Hypervisor v55.0 writes the table at the fixed
    /// [`CH_HASH_TABLE_GPA`], whatever the firmware says; stage0 checks the
    /// kernel, initrd and command line against the table it reserves. A
    /// firmware reserving it elsewhere would compare them with something the
    /// launch did not write.
    CloudHypervisorHashTableElsewhere {
        /// The reserved address the firmware names, if any.
        reserved_at: Option<u32>,
    },
    /// A metadata section covers the page Cloud Hypervisor writes the hashes
    /// table into (CH-1).
    ///
    /// Cloud Hypervisor then writes the table over that directive's page in
    /// its place (`igvm_loader.rs` 499-525) instead of appending a page, a
    /// launch the model does not describe and no report has checked.
    CloudHypervisorHashesPageCovered {
        /// The section's start.
        gpa: u32,
        /// Its size.
        size: u32,
    },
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
            Self::CloudHypervisorNeedsKernel => write!(
                f,
                "a Cloud Hypervisor launch measures the kernel, initrd and command line it hands \
                 stage0 over fw_cfg: kernel_sha256 is required (without it the measurement names \
                 no kernel and the guest boots whatever the host serves)"
            ),
            Self::CloudHypervisorHashTableElsewhere { reserved_at } => write!(
                f,
                "this firmware reserves the SEV hashes table at {}, and Cloud Hypervisor writes it \
                 at {CH_HASH_TABLE_GPA:#x}: the firmware would check the kernel against a table the \
                 launch did not write. Oak's stage0 reserves {CH_HASH_TABLE_GPA:#x}",
                reserved_at.map_or_else(|| "no address".to_owned(), |a| format!("{a:#x}"))
            ),
            Self::CloudHypervisorHashesPageCovered { gpa, size } => write!(
                f,
                "a metadata section (gpa {gpa:#x}, {size:#x} bytes) covers page \
                 {CH_HASHES_PAGE_GPA:#x}, where Cloud Hypervisor writes the SEV hashes table: it \
                 would overlay the table on that page instead of appending one, a launch this \
                 computation does not model"
            ),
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

    // Every section folded as zeroes page by page counts, the kernel hashes
    // section included when no kernel is measured: it is then folded at its
    // declared size (below), and before 2026-12-12 it escaped this sum, so a
    // firmware declaring one near-4 GiB hashes section kept a request busy
    // as the zeroed sections once did (F-5c6e27cb8f).
    let zeroed: u64 = sections
        .iter()
        .filter(|s| match s.section_type {
            SevSectionType::SnpSecMem | SevSectionType::SvsmCaa => true,
            SevSectionType::SnpKernelHashes => guest.direct_boot.is_none(),
            _ => false,
        })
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

/// Where Cloud Hypervisor v55.0 writes QEMU's SEV hashes table.
///
/// Whatever the firmware says (`vmm/src/sev.rs` 27-29,
/// `SEV_HASH_BLOCK_ADDRESS`). Oak's stage0 reserves the same address
/// (`stage0_bin/layout.ld` at `51814eef`).
pub const CH_HASH_TABLE_GPA: u32 = 0x10c00;

/// The `SEV_FEATURES` of a Cloud Hypervisor launch: `0x1`.
///
/// buildigvm `58264592`'s IGVM file carries it in its VMSA (`src/vmsa.rs`),
/// and Cloud Hypervisor gives it to `KVM_SEV_INIT2`. The model observed
/// equal to the reports used it.
pub const CH_SEV_FEATURES: u64 = 0x1;

/// A guest Cloud Hypervisor v55.0 launches under AMD SEV-SNP on KVM (CH-1).
///
/// From an IGVM file buildigvm `58264592` made of an OVMF-shaped firmware
/// (Oak's stage0), its kernel, initrd and command line handed over fw_cfg.
///
/// No CPU signature and no `SEV_FEATURES` field, unlike [`GuestShape`]: the
/// save areas of this launch carry `rdx` 0 (none enters the measurement) and
/// buildigvm's [`CH_SEV_FEATURES`]. The IGVM file's `--cpucount` must equal
/// `vcpus` (Cloud Hypervisor's `--cpus boot=N`, no `max` above it): a vCPU
/// without a context in the file keeps KVM's reset state, which is not
/// modelled.
#[derive(Debug, Clone, Copy)]
pub struct CloudHypervisorGuest<'a> {
    /// The raw firmware buildigvm was given (`--firmware`), whole: its pages
    /// and its SEV metadata are what the IGVM file carries.
    pub firmware: &'a [u8],
    /// Number of virtual processors: `--cpus boot=N` and buildigvm's
    /// `--cpucount`.
    pub vcpus: usize,
    /// The kernel, initrd and command line, with fw_cfg's `kernel`,
    /// `cmdline` and `initramfs` on.
    pub direct_boot: Option<DirectBoot<'a>>,
}

/// The launch digest of a [`CloudHypervisorGuest`], and its transcript.
///
/// The order is Cloud Hypervisor's issue of buildigvm's directives, which is
/// not QEMU's (lot CH-1, `docs/architecture/cloud-hypervisor-measurement.md`):
/// the firmware as NORMAL pages; every SECRETS section; one ZERO page at the
/// first SVSM_CAA section's address, or at GPA 0 when there is none (the
/// absent CAA of buildigvm's `caa_page`); every CPUID section; every
/// SNP_SEC_MEM section as ZERO pages; the type 0x10 section is not issued;
/// then the SEV hashes page appended last, NORMAL at `0x10000` with the table
/// at offset `0xc00`; then one VMSA per vCPU, BSP first
/// ([`VmsaPages::cloud_hypervisor`]).
///
/// The reference is `deployment/snp/ch-snp-model.py`, whose digest equalled
/// two real reports on the reference host on 2026-12-01; its vectors
/// (`tests/fixtures/ch_measurement.json`, written by
/// `tools/testdata/ch-measurement-vectors.py`) hold this function step by
/// step. One transcript line per call of the model's.
///
/// # Errors
///
/// [`MeasurementError`]: the refusals of [`launch_measurement`] (no metadata,
/// an unknown section, no AP entry point, too many vCPUs or zeroed bytes),
/// and three of this launch: no kernel, a firmware that does not reserve the
/// hashes table at [`CH_HASH_TABLE_GPA`], a section covering its page.
pub fn cloud_hypervisor_launch_measurement(
    guest: &CloudHypervisorGuest<'_>,
) -> Result<Measurement, MeasurementError> {
    if guest.vcpus == 0 {
        return Err(MeasurementError::NoVcpus);
    }
    if guest.vcpus > MAX_VCPUS {
        return Err(MeasurementError::TooManyVcpus { asked: guest.vcpus });
    }
    let boot = guest.direct_boot.as_ref().ok_or(MeasurementError::CloudHypervisorNeedsKernel)?;
    let table = OvmfTable::parse(guest.firmware)?;
    let sections = table.sev_metadata().ok_or(MeasurementError::NoSevMetadata)?;
    // Every refusal before a single page is folded, as in `launch_measurement`.
    cloud_hypervisor_refusal(&table, sections)?;
    let ap_eip = match table.sev_es_reset_eip() {
        Some(eip) => u64::from(eip),
        None if guest.vcpus == 1 => 0,
        None => return Err(MeasurementError::NoApEntryPoint),
    };

    let mut digest = LaunchDigest::new();
    let mut steps = Vec::with_capacity(sections.len() + guest.vcpus + 4);
    record(&digest, "start".to_owned(), &mut steps);

    let image_gpa = table.image_gpa();
    digest.update_normal_pages(image_gpa, guest.firmware)?;
    record(
        &digest,
        format!("firmware gpa={image_gpa:#x} len={:#x}", guest.firmware.len()),
        &mut steps,
    );

    // buildigvm's order (`ovmf_firmware.rs` 285-330), not the block's.
    let of_type = |kind: SevSectionType| sections.iter().filter(move |s| s.section_type == kind);
    for section in of_type(SevSectionType::SnpSecrets) {
        digest.update_secrets_page(u64::from(section.gpa));
        record(&digest, section_label(section), &mut steps);
    }
    let caa_gpa = of_type(SevSectionType::SvsmCaa).next().map_or(0, |s| s.gpa);
    digest.update_zero_pages(u64::from(caa_gpa), CH_PAGE_LEN)?;
    record(&digest, format!("CAA zero gpa={caa_gpa:#x} size={CH_PAGE_LEN:#x}"), &mut steps);
    for section in of_type(SevSectionType::Cpuid) {
        digest.update_cpuid_page(u64::from(section.gpa));
        record(&digest, section_label(section), &mut steps);
    }
    for section in of_type(SevSectionType::SnpSecMem) {
        digest.update_zero_pages(u64::from(section.gpa), u64::from(section.size))?;
        record(&digest, section_label(section), &mut steps);
    }

    // Appended after every directive: no directive covers its page (refused
    // above otherwise).
    let page = hash_table_page(
        CH_HASH_TABLE_OFFSET,
        &boot.kernel_sha256,
        boot.initrd_sha256.as_ref(),
        boot.cmdline,
    )?;
    digest.update_normal_pages(CH_HASHES_PAGE_GPA, &page)?;
    record(
        &digest,
        format!("hashes page gpa={CH_HASHES_PAGE_GPA:#x} table_offset={CH_HASH_TABLE_OFFSET:#x}"),
        &mut steps,
    );

    let pages = VmsaPages::cloud_hypervisor(ap_eip, CH_SEV_FEATURES)?;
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

/// The page Cloud Hypervisor writes the hashes table into.
pub const CH_HASHES_PAGE_GPA: u64 = 0x1_0000;

/// The table's offset in that page: [`CH_HASH_TABLE_GPA`] is
/// `CH_HASHES_PAGE_GPA + CH_HASH_TABLE_OFFSET` (a test holds the three).
pub const CH_HASH_TABLE_OFFSET: usize = 0xc00;

/// One page, as the digest's `u64` lengths count it.
const CH_PAGE_LEN: u64 = 0x1000;

/// Why the firmware cannot be measured for a Cloud Hypervisor launch, if it
/// cannot: an unknown section, too many zeroed bytes, the hashes table not
/// reserved at [`CH_HASH_TABLE_GPA`], or a section buildigvm emits covering
/// its page.
fn cloud_hypervisor_refusal(
    table: &OvmfTable,
    sections: &[SevMetadataSection],
) -> Result<(), MeasurementError> {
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
        .filter(|s| s.section_type == SevSectionType::SnpSecMem)
        .map(|s| u64::from(s.size))
        .sum();
    if zeroed > MAX_ZERO_SECTION_BYTES {
        return Err(MeasurementError::SectionsTooLarge { total: zeroed });
    }
    match table.hash_table_area() {
        Some((at, _)) if at == CH_HASH_TABLE_GPA => {}
        other => {
            return Err(MeasurementError::CloudHypervisorHashTableElsewhere {
                reserved_at: other.map(|(at, _)| at),
            })
        }
    }
    // Each section buildigvm turns into a directive is a page Cloud
    // Hypervisor would overlay with the table if it covered its page. The
    // type 0x10 section is never emitted, so it may (stage0's does).
    for section in sections {
        let len = match section.section_type {
            SevSectionType::SnpKernelHashes => continue,
            SevSectionType::SnpSecMem => u64::from(section.size),
            _ => CH_PAGE_LEN,
        };
        let start = u64::from(section.gpa);
        if start <= CH_HASHES_PAGE_GPA && CH_HASHES_PAGE_GPA < start.saturating_add(len) {
            return Err(MeasurementError::CloudHypervisorHashesPageCovered {
                gpa: section.gpa,
                size: section.size,
            });
        }
    }
    Ok(())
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

    /// A size past the cap by one page, as a `u32` section size.
    const PAST_THE_CAP: u32 = 64 * 1024 * 1024 + 0x1000;

    #[test]
    fn zeroed_sections_past_the_cap_are_refused_before_any_page() {
        let mut sections = usual_sections();
        sections[0].1 = PAST_THE_CAP;
        let firmware = image(&sections, Some((HASHES_RESERVED_AT, 0x1000)), Some(AP_EIP));
        assert_eq!(
            launch_measurement(&guest(&firmware, None)),
            Err(MeasurementError::SectionsTooLarge {
                total: u64::from(PAST_THE_CAP) + 0x1000
            })
        );
    }

    #[test]
    fn a_kernel_hashes_section_past_the_cap_is_refused_without_a_kernel() {
        // F-5c6e27cb8f: without a kernel the hashes section is folded as
        // zeroes at its declared size, so it counts against the cap.
        let mut sections = usual_sections();
        sections[3].1 = PAST_THE_CAP;
        let firmware = image(&sections, Some((HASHES_RESERVED_AT, 0x1000)), Some(AP_EIP));
        assert_eq!(
            launch_measurement(&guest(&firmware, None)),
            Err(MeasurementError::SectionsTooLarge {
                total: 0x1000 + u64::from(PAST_THE_CAP)
            })
        );
    }

    #[test]
    fn a_large_kernel_hashes_section_is_not_counted_with_a_kernel() {
        // With a kernel the section is one page, the table's, whatever the
        // size it declares: the cap does not refuse it.
        let mut sections = usual_sections();
        sections[3].1 = PAST_THE_CAP;
        let firmware = image(&sections, Some((HASHES_RESERVED_AT, 0x1000)), Some(AP_EIP));
        let measured = launch_measurement(&guest(&firmware, Some(boot("console=ttyS0"))));
        assert!(
            !matches!(measured, Err(MeasurementError::SectionsTooLarge { .. })),
            "{measured:?}"
        );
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

    /// CH-1: the vectors `tools/testdata/ch-measurement-vectors.py` computed
    /// with `deployment/snp/ch-snp-model.py` (the model observed equal to two
    /// reports) and sev-snp-measure 0.0.13, on synthetic stage0-shaped
    /// firmware.
    mod cloud_hypervisor {
        use super::super::{
            cloud_hypervisor_launch_measurement, launch_measurement, CloudHypervisorGuest,
            DirectBoot, GuestShape, MeasurementError, CH_HASHES_PAGE_GPA, CH_HASH_TABLE_GPA,
            CH_HASH_TABLE_OFFSET,
        };
        use super::{image, AP_EIP};

        const VECTORS: &str = include_str!("../tests/fixtures/ch_measurement.json");

        fn vectors() -> serde_json::Value {
            serde_json::from_str(VECTORS).expect("the fixture is JSON")
        }

        fn sha(hex: &str) -> [u8; 32] {
            let bytes: Vec<u8> = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
                .collect();
            bytes.try_into().expect("32 bytes")
        }

        fn firmware_of(v: &serde_json::Value, name: &str) -> Vec<u8> {
            let fw = &v["firmware"][name];
            let bytes = crate::crypto::base64_standard_decode(fw["base64"].as_str().expect("base64"))
                .expect("the firmware decodes");
            assert_eq!(
                crate::crypto::sha256(&bytes),
                sha(fw["sha256"].as_str().expect("sha256")),
                "the firmware is the one the vectors were computed over"
            );
            bytes
        }

        /// Each case's inputs: firmware name, vCPUs, kernel, initrd, cmdline.
        fn inputs(case: &serde_json::Value) -> (String, usize, [u8; 32], Option<[u8; 32]>, String) {
            (
                case["firmware"].as_str().expect("firmware").to_owned(),
                usize::try_from(case["vcpus"].as_u64().expect("vcpus")).expect("fits"),
                sha(case["kernel_sha256"].as_str().expect("kernel")),
                case["initrd_sha256"].as_str().map(sha),
                case["cmdline"].as_str().expect("cmdline").to_owned(),
            )
        }

        #[test]
        fn ch1_every_vector_equals_the_model_step_by_step() {
            let v = vectors();
            let cases = v["cases"].as_array().expect("cases");
            assert_eq!(cases.len(), 7, "every case of the generator");
            for case in cases {
                let name = case["name"].as_str().expect("name");
                let (fw, vcpus, kernel, initrd, cmdline) = inputs(case);
                let firmware = firmware_of(&v, &fw);
                let m = cloud_hypervisor_launch_measurement(&CloudHypervisorGuest {
                    firmware: &firmware,
                    vcpus,
                    direct_boot: Some(DirectBoot {
                        kernel_sha256: kernel,
                        initrd_sha256: initrd,
                        cmdline: &cmdline,
                    }),
                })
                .unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!(m.hex(), case["cloud_hypervisor"].as_str().expect("digest"), "{name}");
                // One step per call of the model's, after the start.
                let want: Vec<&str> = case["steps"]
                    .as_array()
                    .expect("steps")
                    .iter()
                    .map(|s| s["digest"].as_str().expect("digest"))
                    .collect();
                let got: Vec<String> = m.steps.iter().skip(1).map(super::super::Step::hex).collect();
                assert_eq!(got, want, "{name}: the transcript, step by step\n{}", m.transcript());
            }
        }

        /// The QEMU path did not move: on the same firmware and inputs,
        /// `launch_measurement` still equals sev-snp-measure's own QEMU digest.
        #[test]
        fn ch1_the_qemu_path_still_equals_sev_snp_measure_on_the_same_firmware() {
            let v = vectors();
            for case in v["cases"].as_array().expect("cases") {
                let name = case["name"].as_str().expect("name");
                let (fw, vcpus, kernel, initrd, cmdline) = inputs(case);
                let firmware = firmware_of(&v, &fw);
                let m = launch_measurement(&GuestShape {
                    firmware: &firmware,
                    vcpus,
                    vcpu_sig: 0x0080_0f12,
                    sev_features: 1,
                    direct_boot: Some(DirectBoot {
                        kernel_sha256: kernel,
                        initrd_sha256: initrd,
                        cmdline: &cmdline,
                    }),
                })
                .unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!(m.hex(), case["qemu"].as_str().expect("qemu"), "{name}");
                assert_ne!(m.hex(), case["cloud_hypervisor"].as_str().expect("ch"), "{name}");
            }
        }

        #[test]
        fn ch1_the_hashes_page_and_offset_make_the_table_address() {
            let offset = u64::try_from(CH_HASH_TABLE_OFFSET).expect("fits");
            assert_eq!(CH_HASHES_PAGE_GPA + offset, u64::from(CH_HASH_TABLE_GPA));
            assert_eq!(CH_HASHES_PAGE_GPA % 0x1000, 0);
            assert!(offset < 0x1000);
        }

        fn stage0_like(hash_area: Option<(u32, u32)>, extra: Option<(u32, u32, u32)>) -> Vec<u8> {
            let mut sections = vec![
                (0x6_0000, 0x2_0000, 1),
                (0x5_e000, 0x1000, 2),
                (0x5_f000, 0x1000, 3),
                (0x1_0000, 0x1000, 0x10),
            ];
            sections.extend(extra);
            image(&sections, hash_area, Some(AP_EIP))
        }

        fn ch(firmware: &[u8], kernel: bool) -> Result<String, MeasurementError> {
            cloud_hypervisor_launch_measurement(&CloudHypervisorGuest {
                firmware,
                vcpus: 2,
                direct_boot: kernel.then_some(DirectBoot {
                    kernel_sha256: [0x11; 32],
                    initrd_sha256: Some([0x22; 32]),
                    cmdline: "console=ttyS0",
                }),
            })
            .map(|m| m.hex())
        }

        #[test]
        fn ch1_a_launch_without_a_kernel_is_refused() {
            let fw = stage0_like(Some((0x1_0c00, 0x400)), None);
            assert!(ch(&fw, true).is_ok(), "the positive case measures");
            assert_eq!(ch(&fw, false), Err(MeasurementError::CloudHypervisorNeedsKernel));
        }

        #[test]
        fn ch1_a_hashes_table_reserved_elsewhere_is_refused() {
            assert_eq!(
                ch(&stage0_like(Some((0x1_0c40, 0x400)), None), true),
                Err(MeasurementError::CloudHypervisorHashTableElsewhere {
                    reserved_at: Some(0x1_0c40)
                })
            );
            assert_eq!(
                ch(&stage0_like(None, None), true),
                Err(MeasurementError::CloudHypervisorHashTableElsewhere { reserved_at: None })
            );
        }

        #[test]
        fn ch1_a_section_over_the_hashes_page_is_refused() {
            // A type-1 region from 0 over 0x10000, and a CPUID page on it.
            for (gpa, size, kind) in [(0, 0x2_0000, 1), (0x1_0000, 0x1000, 3)] {
                assert_eq!(
                    ch(&stage0_like(Some((0x1_0c00, 0x400)), Some((gpa, size, kind))), true),
                    Err(MeasurementError::CloudHypervisorHashesPageCovered { gpa, size }),
                    "{gpa:#x}"
                );
            }
            // A type-1 region ending right below it is not over it.
            assert!(ch(&stage0_like(Some((0x1_0c00, 0x400)), Some((0, 0x1_0000, 1))), true).is_ok());
        }

        #[test]
        fn ch1_an_unknown_section_is_refused() {
            assert!(matches!(
                ch(&stage0_like(Some((0x1_0c00, 0x400)), Some((0x7_0000, 0x1000, 0x99))), true),
                Err(MeasurementError::UnknownSection { raw: 0x99, .. })
            ));
        }
    }
}
