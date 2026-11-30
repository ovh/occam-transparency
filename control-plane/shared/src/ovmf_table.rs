//! Reading the GUIDed footer table at the end of an OVMF firmware image.
//!
//! # Why a firmware parser lives in an attestation service
//!
//! Today oCCAM records what an operator *claims* about a measurement. To
//! check the claim instead, the service has to be able to read the firmware
//! the customer proposes to boot. This module is the first step of that: it
//! answers four questions about an uploaded OVMF image, and nothing else.
//!
//! * **Can this build carry the SEV kernel-hashes table?** Measured direct
//!   boot works only if QEMU can write the digests of the kernel, the initrd
//!   and the command line somewhere the PSP will measure. That somewhere is
//!   an area OVMF reserves and advertises under SEV_HASH_TABLE_RV_GUID.
//! * **Where does the image sit in guest memory?** It is mapped so that its
//!   last byte is the last byte below 4 GiB, so its base address is
//!   `4 GiB - len`. Every page of it is measured from there, which makes
//!   [`OvmfTable::image_gpa`] the starting address of the whole digest.
//! * **Where does an application processor start?** SEV_ES_RESET_BLOCK_GUID
//!   carries the entry point every AP resets to, which is the `EIP` written
//!   into the AP's VMSA page by [`crate::snp_vmsa`]. Firmware without SEV-ES
//!   support has no such entry, and that is an ordinary answer.
//! * **Which pages does this build ask the PSP to treat specially?**
//!   OVMF_SEV_META_DATA_GUID points at a block listing the secrets page, the
//!   CPUID page, the SVSM calling area and the zeroed regions, each with a
//!   guest-physical address and a size. [`OvmfTable::sev_metadata`] returns
//!   them **in the order the block lists them**, because the launch digest is
//!   a hash chain and the order is part of the result.
//!
//! [`OvmfTable::entry`] hands back the raw data of whichever GUID the caller
//! names, for anything this module does not model.
//!
//! # The mistake this module exists to prevent
//!
//! On 2026-09-18 a first attempt searched the file for the bytes of
//! SEV_HASH_TABLE_RV_GUID. They were there, the check passed, and QEMU
//! refused the launch anyway:
//!
//! ```text
//! SEV: guest firmware hashes table area is invalid (base=0x0 size=0x0)
//! ```
//!
//! The entry exists in **every** recent OVMF. Only some builds fill it in:
//! the AmdSev package (OvmfPkg/AmdSev/AmdSevX64.dsc) does, the plain X64
//! build leaves both fields zero. So the presence of the GUID says nothing
//! and the value says everything. That is why [`OvmfTable::entry`] and
//! [`OvmfTable::reserves_hash_table`] are two separate questions with two
//! separate answers, and why the tests below assert both halves on a zeroed
//! entry: an implementation that confuses them passes every other test here.
//!
//! This walks the table the way QEMU's hw/i386/pc_sysfw_ovmf.c does, and is
//! the Rust half of tools/ovmf-hash-table.py, which is the same walk as a
//! CLI.
//!
//! # The layout
//!
//! ```text
//! [... entries ...][u16 table_len][16-byte FOOTER_GUID][32 bytes reset vector]
//!                                 ^ 48 bytes from the end of the image
//! ```
//!
//! `table_len` counts itself and the footer GUID (18 bytes) plus every
//! entry. Entries are laid out **backwards** from the length field, each one
//! being:
//!
//! ```text
//! [data][u16 entry_len][16-byte GUID]
//! ```
//!
//! with `entry_len` counting itself and its GUID, so the data is
//! `entry_len - 18` bytes long.
//!
//! Every GUID is stored in EFI_GUID mixed-endian form: Data1 as a
//! little-endian u32, Data2 and Data3 as little-endian u16, then the last
//! eight bytes as written. This is *not* the textual byte order, and a
//! constant transcribed from the text as plain bytes matches no firmware
//! that exists. [`FOOTER_GUID`], [`SEV_HASH_TABLE_RV_GUID`],
//! [`SEV_ES_RESET_BLOCK_GUID`] and [`OVMF_SEV_META_DATA_GUID`] hold the
//! on-disk bytes, and a test derives each of them from the textual fields so
//! that the rule is checked rather than trusted.
//!
//! # The SEV metadata block
//!
//! The one structure here that does not live in the GUIDed table. Its entry
//! holds a single u32: how far back from the **end of the image** the block
//! starts. At that address:
//!
//! ```text
//! [4 bytes "ASEV"][u32 size][u32 version][u32 num_items][items ...]
//! ```
//!
//! `size` counts the 16-byte header and every item; each item is 12 packed
//! little-endian bytes of `gpa`, `size` and `section_type`. The layout is
//! transcribed from sevsnpmeasure/ovmf.py (IBM, Apache-2.0), which is the
//! implementation this one is checked against.
//!
//! # What this does not do
//!
//! It does not measure anything, does not verify a signature, does not look
//! at the reset vector beyond skipping its 32 bytes, and does not decide
//! whether a firmware is acceptable. A successful parse means the table was
//! well formed, not that the image is a firmware anyone should boot.
//!
//! In particular it does not judge a metadata section it does not recognise.
//! An unknown `section_type` is carried as
//! [`SevSectionType::Unknown`] rather than dropped, and deciding what to do
//! about it belongs to whoever is computing a digest: a section skipped here
//! is a page the real guest measures and this service would not, which is a
//! wrong measurement that looks exactly like a right one.
//! [`SevSectionType::is_known`] is the one-line check for that caller.
//!
//! # Robustness
//!
//! The input is a file a customer uploads, so it is hostile until proven
//! otherwise. Every offset is bounds-checked, there is no `unsafe` (the
//! crate denies it), no slice index that can panic and no cast that can
//! truncate. Two shapes deserve naming because they are the ones a fuzzer
//! finds first: an entry declaring a length of zero would advance the walk
//! by nothing and loop forever, and a table declaring more bytes than lie
//! before it would walk off the front of the image. Both are refused, see
//! [`OvmfTableError`]. Every accepted entry consumes at least 18 bytes of a
//! u16 budget, so the walk ends after at most 3640 iterations and retains at
//! most 64 KiB of table whatever the size of the file.
//!
//! The metadata block widens that budget and is bounded separately. Its
//! `offset_from_end`, `size` and `num_items` are three u32s from the same
//! hostile file and each is checked against the image rather than against the
//! other two: the offset must land inside the image with room for a header,
//! the size must lie between that header and the end of the image, and
//! `num_items` must account for exactly the bytes the size leaves - a count
//! that does not is an error and not a truncated list, because a short read
//! here is a page missing from a measurement. What survives all three is at
//! most one 12-byte record per 12 bytes of file.

use std::fmt;

/// Length of an EFI_GUID on disk.
const GUID_LEN: usize = 16;

/// Length of a u16 length field, of which this format has two kinds.
const LEN_FIELD: usize = 2;

/// Bytes that a length field and a GUID cost together.
///
/// An entry spends this on its own trailing length and GUID; the footer
/// spends exactly the same 18 bytes on the table length and [`FOOTER_GUID`],
/// which is why `table_len` "counting itself" and `entry_len` "counting
/// itself" come to the same constant. tools/ovmf-hash-table.py calls it
/// ENTRY_HEADER, which is the name QEMU uses; it is really a trailer.
const OVERHEAD: usize = GUID_LEN + LEN_FIELD;

/// Where the footer GUID starts, counted back from the end of the image.
///
/// The last 32 bytes are the reset vector, which sits after the table.
pub const FOOTER_OFFSET_FROM_END: usize = 48;

/// The shortest input that could carry a footer and its length field.
///
/// Anything shorter is not an OVMF image, which is an ordinary answer for an
/// arbitrary file rather than a failure.
const MIN_IMAGE_LEN: usize = FOOTER_OFFSET_FROM_END + LEN_FIELD;

/// `96b582de-1fb2-45f7-baea-a366c55a082d`, the table footer, in the
/// mixed-endian form it takes on disk.
///
/// Transcribed from OvmfPkg/ResetVector/Ia16/ResetVectorVtf0.asm, which
/// emits it as `DD 0x96b582de`, `DW 0x1fb2`, `DW 0x45f7` and then eight
/// literal bytes: the first three fields are byte-swapped relative to the
/// text and the last eight are not.
pub const FOOTER_GUID: [u8; GUID_LEN] = [
    0xde, 0x82, 0xb5, 0x96, // Data1: u32 0x96b5_82de, little-endian
    0xb2, 0x1f, // Data2: u16 0x1fb2, little-endian
    0xf7, 0x45, // Data3: u16 0x45f7, little-endian
    0xba, 0xea, 0xa3, 0x66, 0xc5, 0x5a, 0x08, 0x2d, // Data4: as written
];

/// `7255371f-3a3b-4b04-927b-1da6efa8d454`, the area QEMU writes the
/// kernel, initrd and command-line hashes into, in the same mixed-endian
/// form.
///
/// Its data is 8 bytes: a little-endian u32 base followed by a little-endian
/// u32 size. **Both are zero in firmware that does not actually reserve an
/// area**, and the entry is present either way. See the module header.
pub const SEV_HASH_TABLE_RV_GUID: [u8; GUID_LEN] = [
    0x1f, 0x37, 0x55, 0x72, // Data1: u32 0x7255_371f, little-endian
    0x3b, 0x3a, // Data2: u16 0x3a3b, little-endian
    0x04, 0x4b, // Data3: u16 0x4b04, little-endian
    0x92, 0x7b, 0x1d, 0xa6, 0xef, 0xa8, 0xd4, 0x54, // Data4: as written
];

/// `00f771de-1a7e-4fcb-890e-68c77e2fb44e`, the SEV-ES reset block, in the
/// same mixed-endian form.
///
/// Its first four bytes are a little-endian u32: the address every
/// application processor starts executing at. Absent from firmware built
/// without SEV-ES support, which is why [`OvmfTable::sev_es_reset_eip`]
/// answers with an `Option` and not an error.
pub const SEV_ES_RESET_BLOCK_GUID: [u8; GUID_LEN] = [
    0xde, 0x71, 0xf7, 0x00, // Data1: u32 0x00f7_71de, little-endian
    0x7e, 0x1a, // Data2: u16 0x1a7e, little-endian
    0xcb, 0x4f, // Data3: u16 0x4fcb, little-endian
    0x89, 0x0e, 0x68, 0xc7, 0x7e, 0x2f, 0xb4, 0x4e, // Data4: as written
];

/// `dc886566-984a-4798-a75e-5585a7bf67cc`, the SEV metadata pointer, in the
/// same mixed-endian form.
///
/// Its first four bytes are a little-endian u32 counting **backwards from the
/// end of the image** to the start of the metadata block. See the module
/// header for the block's layout.
pub const OVMF_SEV_META_DATA_GUID: [u8; GUID_LEN] = [
    0x66, 0x65, 0x88, 0xdc, // Data1: u32 0xdc88_6566, little-endian
    0x4a, 0x98, // Data2: u16 0x984a, little-endian
    0x98, 0x47, // Data3: u16 0x4798, little-endian
    0xa7, 0x5e, 0x55, 0x85, 0xa7, 0xbf, 0x67, 0xcc, // Data4: as written
];

/// Bytes of a little-endian u32, of which the additions below read several.
const U32_LEN: usize = 4;

/// Bytes of the SEV hashes-area entry that carry base and size.
const HASH_AREA_LEN: usize = 8;

/// 4 GiB: the address an OVMF image is mapped to end at.
///
/// QEMU maps the firmware image against the top of the 32-bit address space,
/// so the image's base is `FOUR_GB - len` and its last byte is at
/// `FOUR_GB - 1`. sevsnpmeasure/ovmf.py spells the same rule
/// `self._gpa = end_at - len(self._data)` with `end_at` defaulting to 4 GiB.
pub const FOUR_GB: u64 = 0x1_0000_0000;

/// The four bytes a SEV metadata block starts with.
const SEV_METADATA_SIGNATURE: [u8; U32_LEN] = *b"ASEV";

/// The only version of the metadata block this code can read.
///
/// A later version is refused rather than parsed as version 1: the fields it
/// would be read with are the ones that changed.
const SEV_METADATA_VERSION: u32 = 1;

/// Bytes of a metadata block header: signature, size, version, item count.
const SEV_METADATA_HEADER_LEN: usize = 16;

/// Bytes of one metadata item: gpa, size, section type, each a u32.
const SEV_METADATA_ITEM_LEN: usize = 12;

/// An EFI_GUID rendered as its canonical text, for error messages only.
///
/// Undoes the mixed-endian storage, so that what an operator reads in a log
/// is what they can grep for in edk2.
struct GuidText([u8; GUID_LEN]);

impl fmt::Display for GuidText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let g = self.0;
        let d1 = u32::from_le_bytes([g[0], g[1], g[2], g[3]]);
        let d2 = u16::from_le_bytes([g[4], g[5]]);
        let d3 = u16::from_le_bytes([g[6], g[7]]);
        write!(f, "{d1:08x}-{d2:04x}-{d3:04x}-")?;
        write!(f, "{:02x}{:02x}-", g[8], g[9])?;
        for byte in &g[10..] {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// Why an image could not be read.
///
/// The first two variants mean **this is not an OVMF image**, which is the
/// ordinary answer for an arbitrary file and not a scandal. The rest mean
/// the footer was found and what stood behind it was **malformed**, which is
/// a finding worth reporting to whoever uploaded it.
/// [`OvmfTableError::is_not_ovmf`] draws that line, so that callers do not
/// have to re-derive it from the variant list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OvmfTableError {
    /// Shorter than the footer it would have to end with. Not an OVMF image.
    TooShort {
        /// Length of the input.
        len: usize,
    },

    /// No [`FOOTER_GUID`] 48 bytes from the end. Not an OVMF image, and note
    /// that this is also what a *truncated* OVMF image looks like: the table
    /// is anchored to the end of the file and to nothing else.
    NoFooter,

    /// The footer declares a table shorter than the 18 bytes of footer it is
    /// obliged to count. Malformed rather than foreign: the footer GUID
    /// matched, so this file claims to be an OVMF table and contradicts
    /// itself.
    TableTooShort {
        /// The length the footer declared.
        declared: u16,
    },

    /// The entries would start before the beginning of the image. Malformed.
    ///
    /// Refusing this is what keeps the walk inside the buffer. The Python
    /// implementation has no equivalent check and would index backwards from
    /// the end of the file instead, silently parsing the wrong bytes.
    TableOverrunsImage {
        /// Bytes of entries the footer's length field implies.
        entries_len: usize,
        /// Bytes actually available in front of the table length field.
        available: usize,
    },

    /// An entry declared an impossible length: below the 18 bytes of its own
    /// length field and GUID (zero included, which would make the walk loop
    /// forever), or beyond what the table has left. Malformed.
    EntryLength {
        /// GUID of the offending entry, as read from the image.
        guid: [u8; GUID_LEN],
        /// The length the entry declared.
        declared: u16,
        /// Bytes of table left when it was read, its own 18 included.
        remaining: usize,
    },

    /// The entries do not tile the table: bytes are left over, but too few
    /// to be another entry. Malformed.
    TrailingBytes {
        /// Bytes of table that no entry accounted for.
        remaining: usize,
    },

    /// The image is 4 GiB or larger and so cannot be mapped to end at 4 GiB.
    ///
    /// Refused rather than wrapped, because a wrapped base address would
    /// produce a full set of plausible page addresses and a measurement that
    /// is wrong everywhere. No firmware is remotely this size; this exists so
    /// that [`OvmfTable::image_gpa`] can be a total function.
    ImageTooLargeToMap {
        /// Length of the image.
        len: usize,
    },

    /// The SEV metadata entry is too short to hold the u32 it exists for.
    ///
    /// Unlike a short hashes-area entry, which reads as "no area", this is an
    /// error: the entry is a pointer and a pointer that cannot be read is not
    /// the same answer as no pointer at all.
    SevMetadataTruncated {
        /// Length of the entry's data.
        entry_len: usize,
    },

    /// The metadata block would start outside the image, or too close to its
    /// end to hold a header. Malformed.
    SevMetadataOutsideImage {
        /// Bytes back from the end of the image the entry pointed.
        offset_from_end: u32,
        /// Length of the image.
        image_len: usize,
    },

    /// The metadata block does not start with `ASEV`. Malformed.
    ///
    /// Almost always an offset that landed on the wrong bytes rather than a
    /// corrupted signature, which is why the error reports what it found.
    SevMetadataSignature {
        /// The four bytes found where the signature belongs.
        found: [u8; U32_LEN],
    },

    /// The metadata block declares a version this code cannot read.
    SevMetadataVersion {
        /// The version the block declared.
        version: u32,
    },

    /// The metadata block's declared size is smaller than its own header or
    /// larger than the image left after it. Malformed.
    SevMetadataSize {
        /// The size the block declared.
        size: u32,
        /// Bytes of image from the start of the block to its end.
        available: usize,
    },

    /// `num_items` and the block size disagree about how many items there
    /// are. Malformed.
    ///
    /// An error and not a truncated list. Parsing whichever count is smaller
    /// would hand back a section list the firmware does not have, and a
    /// missing section is a page the guest measures and this service does
    /// not.
    SevMetadataItemCount {
        /// The item count the block declared.
        num_items: u32,
        /// Bytes the block's size leaves for items.
        items_len: usize,
    },
}

impl fmt::Display for OvmfTableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { len } => write!(
                f,
                "image is {len} bytes; an OVMF GUIDed table needs at least \
                 {MIN_IMAGE_LEN}"
            ),
            Self::NoFooter => write!(
                f,
                "no OVMF table footer {FOOTER_OFFSET_FROM_END} bytes from the \
                 end of the image"
            ),
            Self::TableTooShort { declared } => write!(
                f,
                "footer declares a {declared}-byte table, too small to include \
                 its own {OVERHEAD}-byte footer"
            ),
            Self::TableOverrunsImage {
                entries_len,
                available,
            } => write!(
                f,
                "table declares {entries_len} bytes of entries but only \
                 {available} precede the footer"
            ),
            Self::EntryLength {
                guid,
                declared,
                remaining,
            } => write!(
                f,
                "entry {} declares {declared} bytes; the table allows \
                 {OVERHEAD} to {remaining}",
                GuidText(*guid)
            ),
            Self::TrailingBytes { remaining } => write!(
                f,
                "{remaining} bytes of table left over, too few for a \
                 {OVERHEAD}-byte entry"
            ),
            Self::ImageTooLargeToMap { len } => write!(
                f,
                "image is {len} bytes and cannot be mapped to end at 4 GiB"
            ),
            Self::SevMetadataTruncated { entry_len } => write!(
                f,
                "the SEV metadata entry carries {entry_len} bytes; its offset \
                 field needs {U32_LEN}"
            ),
            Self::SevMetadataOutsideImage {
                offset_from_end,
                image_len,
            } => write!(
                f,
                "SEV metadata starts {offset_from_end} bytes from the end of \
                 a {image_len}-byte image, which is outside it or leaves no \
                 room for a {SEV_METADATA_HEADER_LEN}-byte header"
            ),
            Self::SevMetadataSignature { found } => write!(
                f,
                "SEV metadata block starts with {found:02x?}, not the four \
                 bytes of \"ASEV\""
            ),
            Self::SevMetadataVersion { version } => write!(
                f,
                "SEV metadata block is version {version}; this reads version \
                 {SEV_METADATA_VERSION} only"
            ),
            Self::SevMetadataSize { size, available } => write!(
                f,
                "SEV metadata block declares {size} bytes; it must be at \
                 least the {SEV_METADATA_HEADER_LEN} of its header and at \
                 most the {available} that follow it in the image"
            ),
            Self::SevMetadataItemCount {
                num_items,
                items_len,
            } => write!(
                f,
                "SEV metadata declares {num_items} items of \
                 {SEV_METADATA_ITEM_LEN} bytes but leaves {items_len} bytes \
                 for them"
            ),
        }
    }
}

impl std::error::Error for OvmfTableError {}

impl OvmfTableError {
    /// Whether this means "the file is not an OVMF image" rather than "the
    /// OVMF table in this file is broken".
    ///
    /// Worth a method: the first is the expected answer when someone uploads
    /// a disk image, a kernel or a PDF, and should be reported as a mismatch
    /// of expectations. The second says that a file claiming to be firmware
    /// is internally inconsistent, which is a different conversation.
    #[must_use]
    pub const fn is_not_ovmf(&self) -> bool {
        matches!(self, Self::TooShort { .. } | Self::NoFooter)
    }
}

/// What a SEV metadata section asks the PSP to do with its pages.
///
/// The five named values are the ones sevsnpmeasure/ovmf.py knows, with the
/// numbers edk2 writes. Anything else becomes [`SevSectionType::Unknown`]
/// rather than an error or a silent omission: the reference raises here, but
/// raising loses the address and size an operator needs in order to see
/// *which* section a newer firmware added. The section is carried, visibly
/// unrecognised, and the caller computing a digest is the one that must
/// refuse it - see [`SevSectionType::is_known`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SevSectionType {
    /// 1, `SNP_SEC_MEM`: pages added as zeroed private memory.
    SnpSecMem,
    /// 2, `SNP_SECRETS`: the page the PSP writes the launch secrets into.
    SnpSecrets,
    /// 3, `CPUID`: the page the PSP fills with filtered CPUID values.
    Cpuid,
    /// 4, `SVSM_CAA`: the SVSM calling area.
    SvsmCaa,
    /// 0x10, `SNP_KERNEL_HASHES`: the page QEMU writes the kernel, initrd
    /// and command-line digests into.
    SnpKernelHashes,
    /// A value no version of this code has a meaning for.
    ///
    /// Kept with its number so that nothing is dropped. A digest computed
    /// while one of these is present is not a digest.
    Unknown(u32),
}

impl SevSectionType {
    /// The meaning of a raw `section_type` field.
    ///
    /// Total by construction: every u32 maps somewhere, and the ones with no
    /// meaning map to [`SevSectionType::Unknown`] carrying their own value.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Self {
        match raw {
            1 => Self::SnpSecMem,
            2 => Self::SnpSecrets,
            3 => Self::Cpuid,
            4 => Self::SvsmCaa,
            0x10 => Self::SnpKernelHashes,
            other => Self::Unknown(other),
        }
    }

    /// The raw `section_type` field this value was read from.
    ///
    /// The inverse of [`SevSectionType::from_raw`] for every input, which is
    /// what makes `Unknown` lossless rather than a label.
    #[must_use]
    pub const fn raw(self) -> u32 {
        match self {
            Self::SnpSecMem => 1,
            Self::SnpSecrets => 2,
            Self::Cpuid => 3,
            Self::SvsmCaa => 4,
            Self::SnpKernelHashes => 0x10,
            Self::Unknown(other) => other,
        }
    }

    /// Whether this code knows what the section means.
    ///
    /// The check a caller building a launch digest owes its result: a
    /// firmware carrying a section this code cannot place is a firmware whose
    /// measurement cannot be computed here, and answering with one anyway is
    /// the failure mode this whole module exists to avoid.
    #[must_use]
    pub const fn is_known(self) -> bool {
        !matches!(self, Self::Unknown(_))
    }
}

/// One entry of the SEV metadata block.
///
/// A region of guest-physical memory and what the PSP is to do with it. Sizes
/// and addresses are u32 on disk and are left that way: widening them here
/// would invent a range the format cannot express.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SevMetadataSection {
    /// Guest-physical address of the first byte of the region.
    pub gpa: u32,
    /// Length of the region in bytes.
    pub size: u32,
    /// What the region is for.
    pub section_type: SevSectionType,
}

/// What an OVMF image says about itself.
///
/// Built by [`OvmfTable::parse`]. Entries are kept in the order the walk
/// finds them, which is from the footer backwards: the order QEMU searches
/// in, so that a duplicated GUID resolves the way QEMU would resolve it.
///
/// The image bytes are **not** retained. Every question this module answers
/// is settled during [`OvmfTable::parse`], and a caller computing a
/// measurement is already holding the image because it has to hash it; a copy
/// here would double the memory a 4 MiB upload costs for nothing. What is
/// kept instead is [`OvmfTable::image_len`] and the address it implies, since
/// the caller needs both and neither can be recovered from the entries.
///
/// Those two are one fact stored twice, which this repository is otherwise
/// careful not to do. They are computed together by a single function in
/// [`OvmfTable::parse`] and the struct is immutable afterwards, so there is
/// no moment at which they could disagree.
#[derive(Debug, Clone)]
pub struct OvmfTable {
    /// `(guid, data)` pairs, nearest the footer first.
    entries: Vec<([u8; GUID_LEN], Vec<u8>)>,
    /// Length of the image the table was read from.
    image_len: usize,
    /// Guest-physical address the image's first byte is mapped at.
    image_gpa: u64,
    /// The metadata sections in block order, or `None` when the firmware
    /// carries no metadata entry at all.
    metadata: Option<Vec<SevMetadataSection>>,
}

impl OvmfTable {
    /// Walk the GUIDed table at the end of `image`.
    ///
    /// `image` is the whole firmware file. Nothing in front of the table is
    /// read or required, so a caller holding only the tail of an image may
    /// pass that, as long as the entries are complete within it.
    ///
    /// # Errors
    ///
    /// [`OvmfTableError::TooShort`] and [`OvmfTableError::NoFooter`] when
    /// this is not an OVMF image at all, the ordinary answer for an
    /// arbitrary file. [`OvmfTableError::TableTooShort`],
    /// [`OvmfTableError::TableOverrunsImage`],
    /// [`OvmfTableError::EntryLength`] and [`OvmfTableError::TrailingBytes`]
    /// when a footer was found and the table behind it is malformed.
    pub fn parse(image: &[u8]) -> Result<Self, OvmfTableError> {
        let len = image.len();
        if len < MIN_IMAGE_LEN {
            return Err(OvmfTableError::TooShort { len });
        }

        // Guaranteed by the check above; written so that no arithmetic here
        // depends on a reader having noticed it.
        let guid_at = len
            .checked_sub(FOOTER_OFFSET_FROM_END)
            .ok_or(OvmfTableError::TooShort { len })?;
        let footer = read_guid(image, guid_at).ok_or(OvmfTableError::TooShort { len })?;
        if footer != FOOTER_GUID {
            return Err(OvmfTableError::NoFooter);
        }

        // From here the file claims to be an OVMF image, so every further
        // failure is a malformed table rather than a mismatched file type.
        let len_at = guid_at
            .checked_sub(LEN_FIELD)
            .ok_or(OvmfTableError::TooShort { len })?;
        let declared = read_u16_le(image, len_at).ok_or(OvmfTableError::TooShort { len })?;

        // The declared length counts the footer itself; what is left is the
        // entries.
        let mut remaining = usize::from(declared)
            .checked_sub(OVERHEAD)
            .ok_or(OvmfTableError::TableTooShort { declared })?;

        // `len_at` is exactly how many bytes precede the table length field,
        // which is the room the entries have. Checking it once here makes
        // every backwards step below provably in bounds, because the walk
        // moves back by exactly `entry_len` per entry and the entry lengths
        // sum to `remaining`.
        if remaining > len_at {
            return Err(OvmfTableError::TableOverrunsImage {
                entries_len: remaining,
                available: len_at,
            });
        }

        let mut pos = len_at;
        let mut entries: Vec<([u8; GUID_LEN], Vec<u8>)> = Vec::new();
        while remaining > 0 {
            // Below this there is no room for another entry's own length
            // field and GUID, so the table does not tile. Checked before any
            // read, which is what makes the three reads below in bounds:
            // `pos >= remaining >= OVERHEAD` holds throughout the walk.
            if remaining < OVERHEAD {
                return Err(OvmfTableError::TrailingBytes { remaining });
            }

            pos = pos
                .checked_sub(GUID_LEN)
                .ok_or(OvmfTableError::TrailingBytes { remaining })?;
            let guid = read_guid(image, pos).ok_or(OvmfTableError::TrailingBytes { remaining })?;

            pos = pos
                .checked_sub(LEN_FIELD)
                .ok_or(OvmfTableError::TrailingBytes { remaining })?;
            let entry_declared =
                read_u16_le(image, pos).ok_or(OvmfTableError::TrailingBytes { remaining })?;
            let entry_len = usize::from(entry_declared);

            // Refuses a zero length, which would advance the walk by nothing
            // and spin, and a length that eats more table than is left.
            // Everything accepted here costs at least OVERHEAD, so the loop
            // runs at most `declared / OVERHEAD` times.
            if entry_len < OVERHEAD || entry_len > remaining {
                return Err(OvmfTableError::EntryLength {
                    guid,
                    declared: entry_declared,
                    remaining,
                });
            }

            let data_len = entry_len - OVERHEAD;
            pos = pos
                .checked_sub(data_len)
                .ok_or(OvmfTableError::TrailingBytes { remaining })?;
            let end = pos
                .checked_add(data_len)
                .ok_or(OvmfTableError::TrailingBytes { remaining })?;
            let data = image
                .get(pos..end)
                .ok_or(OvmfTableError::TrailingBytes { remaining })?;

            entries.push((guid, data.to_vec()));
            remaining -= entry_len;
        }

        // Both derived from `len` by one function, so that nothing downstream
        // can compute a base address a second way and get a second answer.
        let image_gpa = mapped_gpa(len).ok_or(OvmfTableError::ImageTooLargeToMap { len })?;

        // Read here rather than on demand because the block lives outside the
        // table, at an offset counted from the end of the image: answering
        // later would mean keeping the image, and keeping the image is what
        // this struct deliberately does not do.
        let metadata = parse_sev_metadata(image, find_entry(&entries, &OVMF_SEV_META_DATA_GUID))?;

        Ok(Self {
            entries,
            image_len: len,
            image_gpa,
            metadata,
        })
    }

    /// Length of the image this table was read from.
    #[must_use]
    pub const fn image_len(&self) -> usize {
        self.image_len
    }

    /// Guest-physical address the image's first byte is mapped at.
    ///
    /// `4 GiB - len`, because the firmware is mapped against the top of the
    /// 32-bit address space. The whole image is measured as normal pages from
    /// this address, so it is where a launch digest starts.
    #[must_use]
    pub const fn image_gpa(&self) -> u64 {
        self.image_gpa
    }

    /// The data of one entry, or `None` when this firmware has no such
    /// entry.
    ///
    /// The data is returned exactly as stored, without its length field or
    /// its GUID, and may be empty: an 18-byte entry is a GUID used as a
    /// flag. When a GUID appears twice, the entry nearest the footer wins,
    /// which is the one QEMU's backwards search finds first.
    #[must_use]
    pub fn entry(&self, guid: &[u8; GUID_LEN]) -> Option<&[u8]> {
        find_entry(&self.entries, guid)
    }

    /// `(base, size)` of the SEV kernel-hashes area, or `None` when the
    /// entry is absent.
    ///
    /// `Some((0, 0))` is a perfectly normal answer and means the entry is
    /// there and empty: the build QEMU refuses. Callers deciding whether a
    /// firmware is usable want [`OvmfTable::reserves_hash_table`] instead.
    ///
    /// An entry shorter than the 8 bytes those two fields occupy also reads
    /// as `None`. There is no area to report, and inventing one out of a
    /// partial read would be worse than saying nothing.
    #[must_use]
    pub fn hash_table_area(&self) -> Option<(u32, u32)> {
        let data = self.entry(&SEV_HASH_TABLE_RV_GUID)?;
        let area = data.get(..HASH_AREA_LEN)?;
        Some((read_u32_le(area, 0)?, read_u32_le(area, U32_LEN)?))
    }

    /// The address every application processor resets to, or `None` when this
    /// firmware has no SEV-ES reset block.
    ///
    /// Absent is an ordinary answer and not a corruption: a build without
    /// SEV-ES support has no reset block, and neither has anything that is
    /// not a SEV firmware at all. It is the caller wanting to build VMSA
    /// pages that has to treat the absence as fatal, because
    /// [`crate::snp_vmsa`] cannot invent an entry point.
    ///
    /// An entry present but shorter than the four bytes of the address reads
    /// as `None`, on the same rule as [`OvmfTable::hash_table_area`]: half an
    /// address is not one.
    #[must_use]
    pub fn sev_es_reset_eip(&self) -> Option<u32> {
        read_u32_le(self.entry(&SEV_ES_RESET_BLOCK_GUID)?, 0)
    }

    /// The SEV metadata sections, or `None` when the firmware carries no
    /// metadata entry.
    ///
    /// **In block order**, which is the order the PSP adds the pages in and
    /// therefore the order the launch digest's hash chain folds them in.
    /// Nothing here is sorted, deduplicated or filtered; two sections with
    /// the same address are two sections, because two is what the guest
    /// measures.
    ///
    /// `Some(&[])` means the entry is present and lists nothing, which is a
    /// different fact from `None` and reported differently for the same
    /// reason [`OvmfTable::hash_table_area`] distinguishes a zeroed entry
    /// from a missing one.
    ///
    /// A section may be [`SevSectionType::Unknown`]. Check
    /// [`SevSectionType::is_known`] before measuring anything.
    #[must_use]
    pub fn sev_metadata(&self) -> Option<&[SevMetadataSection]> {
        self.metadata.as_deref()
    }

    /// Whether this firmware can actually carry the SEV hashes table: the
    /// entry is present **and** filled in.
    ///
    /// This is the question, and it is not "is the GUID present". Every
    /// recent OVMF carries the entry; only a build from
    /// OvmfPkg/AmdSev/AmdSevX64.dsc fills it in. A firmware that fails this
    /// check cannot do measured direct boot, and QEMU will say so at launch
    /// rather than at upload.
    #[must_use]
    pub fn reserves_hash_table(&self) -> bool {
        matches!(self.hash_table_area(), Some((base, size)) if base != 0 && size != 0)
    }
}

/// The data of the entry nearest the footer carrying `guid`, or `None`.
///
/// One function rather than two because [`OvmfTable::parse`] has to find the
/// metadata entry before there is an `OvmfTable` to ask, and a second search
/// written for that moment is a second answer to "which duplicate wins".
fn find_entry<'a>(
    entries: &'a [([u8; GUID_LEN], Vec<u8>)],
    guid: &[u8; GUID_LEN],
) -> Option<&'a [u8]> {
    entries
        .iter()
        .find(|(candidate, _)| candidate == guid)
        .map(|(_, data)| data.as_slice())
}

/// The guest-physical address an image of `len` bytes is mapped at.
///
/// `None` when the image is larger than 4 GiB and so cannot be mapped to end
/// there. Split out from [`OvmfTable::parse`] because that is the only way to
/// test the refusal: provoking it through `parse` would mean allocating four
/// gigabytes, and a branch nobody has watched fail is not a branch.
fn mapped_gpa(len: usize) -> Option<u64> {
    FOUR_GB.checked_sub(u64::try_from(len).ok()?)
}

/// The metadata sections `entry` points at, or `None` when there is no entry.
///
/// `entry` is the data of the OVMF_SEV_META_DATA_GUID entry, and `image` the
/// whole image, because the offset it holds is counted from the image's end.
///
/// # Errors
///
/// Every `SevMetadata*` variant of [`OvmfTableError`]. An entry that is
/// present and unreadable is an error rather than `None`: this module's
/// contract is that a section it did not return is a section the firmware
/// does not have.
fn parse_sev_metadata(
    image: &[u8],
    entry: Option<&[u8]>,
) -> Result<Option<Vec<SevMetadataSection>>, OvmfTableError> {
    let Some(entry) = entry else {
        return Ok(None);
    };
    let offset_from_end = read_u32_le(entry, 0).ok_or(OvmfTableError::SevMetadataTruncated {
        entry_len: entry.len(),
    })?;

    let image_len = image.len();
    let outside = || OvmfTableError::SevMetadataOutsideImage {
        offset_from_end,
        image_len,
    };

    // Three ways to land outside the image, all of them the same finding: an
    // offset wider than a usize, one larger than the image, and one so small
    // that the header runs off the end.
    let start = usize::try_from(offset_from_end)
        .ok()
        .and_then(|back| image_len.checked_sub(back))
        .ok_or_else(outside)?;
    let items_at = start
        .checked_add(SEV_METADATA_HEADER_LEN)
        .ok_or_else(outside)?;
    let head = image.get(start..items_at).ok_or_else(outside)?;

    let signature = read_bytes4(head, 0).ok_or_else(outside)?;
    if signature != SEV_METADATA_SIGNATURE {
        return Err(OvmfTableError::SevMetadataSignature { found: signature });
    }
    let version = read_u32_le(head, 2 * U32_LEN).ok_or_else(outside)?;
    if version != SEV_METADATA_VERSION {
        return Err(OvmfTableError::SevMetadataVersion { version });
    }

    let declared = read_u32_le(head, U32_LEN).ok_or_else(outside)?;
    let num_items = read_u32_le(head, 3 * U32_LEN).ok_or_else(outside)?;

    // `items_at <= image_len` was just established by the `get` above, so
    // this subtraction cannot underflow.
    let available = image_len - start;
    let size = usize::try_from(declared)
        .ok()
        .filter(|size| (SEV_METADATA_HEADER_LEN..=available).contains(size))
        .ok_or(OvmfTableError::SevMetadataSize {
            size: declared,
            available,
        })?;
    let items_len = size - SEV_METADATA_HEADER_LEN;

    // The check that bounds the loop. `num_items` is a u32 from the file and
    // could claim four billion items; requiring it to account for exactly the
    // bytes the size leaves ties it to the image, which the size is already
    // tied to. A count that merely fits would let a short block declare a
    // long list, and the reverse truncates one.
    if usize::try_from(num_items)
        .ok()
        .and_then(|n| n.checked_mul(SEV_METADATA_ITEM_LEN))
        != Some(items_len)
    {
        return Err(OvmfTableError::SevMetadataItemCount {
            num_items,
            items_len,
        });
    }

    let items_end = items_at.checked_add(items_len).ok_or_else(outside)?;
    let items = image.get(items_at..items_end).ok_or_else(outside)?;

    // `items_len` is a whole number of items, checked just above, so the
    // remainder is empty. Splitting into arrays rather than slices is what
    // makes [`read_item`] total: there is no unreachable error branch below
    // this line, because there is nothing left that can fail.
    let (items, _) = items.as_chunks::<SEV_METADATA_ITEM_LEN>();
    Ok(Some(items.iter().map(read_item).collect()))
}

/// One metadata item, from the 12 packed little-endian bytes it is.
///
/// Takes the array and not a slice, so that the three fields are read by
/// destructuring and the function cannot fail. The layout is `gpa`, `size`,
/// `section_type`, each a u32.
const fn read_item(item: &[u8; SEV_METADATA_ITEM_LEN]) -> SevMetadataSection {
    let [g0, g1, g2, g3, s0, s1, s2, s3, t0, t1, t2, t3] = *item;
    SevMetadataSection {
        gpa: u32::from_le_bytes([g0, g1, g2, g3]),
        size: u32::from_le_bytes([s0, s1, s2, s3]),
        section_type: SevSectionType::from_raw(u32::from_le_bytes([t0, t1, t2, t3])),
    }
}

/// A little-endian u16 at `at`, or `None` when it does not fit.
fn read_u16_le(image: &[u8], at: usize) -> Option<u16> {
    let end = at.checked_add(LEN_FIELD)?;
    let bytes: [u8; LEN_FIELD] = image.get(at..end)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

/// The four raw bytes at `at`, or `None` when they do not fit.
fn read_bytes4(bytes: &[u8], at: usize) -> Option<[u8; U32_LEN]> {
    let end = at.checked_add(U32_LEN)?;
    bytes.get(at..end)?.try_into().ok()
}

/// A little-endian u32 at `at`, or `None` when it does not fit.
///
/// Takes any slice rather than the image, because the u32s of this format sit
/// in entry data and in metadata items as often as in the file itself.
fn read_u32_le(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(read_bytes4(bytes, at)?))
}

/// The 16 raw GUID bytes at `at`, or `None` when they do not fit.
///
/// Raw, that is, still mixed-endian: the constants in this module are in the
/// same form, so a comparison never converts and so cannot convert wrongly.
fn read_guid(image: &[u8], at: usize) -> Option<[u8; GUID_LEN]> {
    let end = at.checked_add(GUID_LEN)?;
    image.get(at..end)?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::{
        mapped_gpa, OvmfTable, OvmfTableError, SevMetadataSection, SevSectionType, FOOTER_GUID,
        FOUR_GB, GUID_LEN, OVERHEAD, OVMF_SEV_META_DATA_GUID, SEV_ES_RESET_BLOCK_GUID,
        SEV_HASH_TABLE_RV_GUID, SEV_METADATA_HEADER_LEN, SEV_METADATA_ITEM_LEN,
    };

    /// A GUID that is in no firmware, standing for "some other entry".
    const OTHER_GUID: [u8; GUID_LEN] = [0xaa; GUID_LEN];

    /// Bytes of padding in front of the table, so that no test can pass by
    /// accident on a table that happens to start at offset 0.
    const PAD: usize = 64;

    /// Bytes an image spends after its last entry: the table length field,
    /// the footer GUID and the 32-byte reset vector.
    const TAIL: usize = OVERHEAD + 32;

    /// One entry, with its length field forced to `declared`.
    fn raw_entry(guid: &[u8; GUID_LEN], data: &[u8], declared: u16) -> Vec<u8> {
        let mut out = data.to_vec();
        out.extend_from_slice(&declared.to_le_bytes());
        out.extend_from_slice(guid);
        out
    }

    /// One well-formed entry.
    fn entry(guid: &[u8; GUID_LEN], data: &[u8]) -> Vec<u8> {
        let declared = u16::try_from(data.len() + OVERHEAD).expect("test entry fits in a u16");
        raw_entry(guid, data, declared)
    }

    /// The 8-byte payload of a SEV hashes-area entry.
    fn area(base: u32, size: u32) -> Vec<u8> {
        let mut out = base.to_le_bytes().to_vec();
        out.extend_from_slice(&size.to_le_bytes());
        out
    }

    /// An image carrying `entries` in image order, so that the last one
    /// listed is the one nearest the footer, with the table length forced to
    /// `declared`.
    fn image_with_len(entries: &[Vec<u8>], declared: u16) -> Vec<u8> {
        let mut out = vec![0x90_u8; PAD];
        for e in entries {
            out.extend_from_slice(e);
        }
        out.extend_from_slice(&declared.to_le_bytes());
        out.extend_from_slice(&FOOTER_GUID);
        out.extend_from_slice(&[0x00_u8; 32]); // the reset vector
        out
    }

    /// An image whose declared table length matches the entries it carries.
    fn image(entries: &[Vec<u8>]) -> Vec<u8> {
        let body: usize = entries.iter().map(Vec::len).sum();
        let declared = u16::try_from(body + OVERHEAD).expect("test table fits in a u16");
        image_with_len(entries, declared)
    }

    /// A SEV metadata block, with signature, version and item count forced.
    ///
    /// `size` is always the truthful one, so that a test naming a wrong
    /// `num_items` is testing the count and nothing else.
    fn raw_metadata(
        signature: [u8; 4],
        version: u32,
        num_items: u32,
        items: &[(u32, u32, u32)],
    ) -> Vec<u8> {
        let size = u32::try_from(SEV_METADATA_HEADER_LEN + items.len() * SEV_METADATA_ITEM_LEN)
            .expect("test block fits in a u32");
        let mut out = signature.to_vec();
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&version.to_le_bytes());
        out.extend_from_slice(&num_items.to_le_bytes());
        for (gpa, len, kind) in items {
            out.extend_from_slice(&gpa.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&kind.to_le_bytes());
        }
        out
    }

    /// A well-formed SEV metadata block listing `items` as `(gpa, size, type)`.
    fn metadata(items: &[(u32, u32, u32)]) -> Vec<u8> {
        let num_items = u32::try_from(items.len()).expect("test item count fits in a u32");
        raw_metadata(*b"ASEV", 1, num_items, items)
    }

    /// An image with `block` laid down in the padding in front of the table.
    ///
    /// The caller supplies the whole entry list, metadata entry included, so
    /// that a test can point it wherever it likes.
    fn image_around_block(entries: &[Vec<u8>], block: &[u8]) -> Vec<u8> {
        let body: usize = entries.iter().map(Vec::len).sum();
        let declared = u16::try_from(body + OVERHEAD).expect("test table fits in a u16");
        let mut out = vec![0x90_u8; PAD];
        out.extend_from_slice(block);
        for e in entries {
            out.extend_from_slice(e);
        }
        out.extend_from_slice(&declared.to_le_bytes());
        out.extend_from_slice(&FOOTER_GUID);
        out.extend_from_slice(&[0x00_u8; 32]); // the reset vector
        out
    }

    /// An image carrying `block` and a metadata entry that points at it.
    ///
    /// The block is laid at offset [`PAD`], so the offset counted back from
    /// the end of the image is everything after it: the block, the entries
    /// and the tail.
    fn image_with_metadata(block: &[u8], extra: &[Vec<u8>]) -> Vec<u8> {
        let body: usize = extra.iter().map(Vec::len).sum::<usize>() + 4 + OVERHEAD;
        let offset_from_end =
            u32::try_from(block.len() + body + TAIL).expect("test offset fits in a u32");
        let mut entries = extra.to_vec();
        entries.push(entry(&OVMF_SEV_META_DATA_GUID, &offset_from_end.to_le_bytes()));
        image_around_block(&entries, block)
    }

    /// The four-byte payload of a SEV-ES reset block entry.
    fn reset_block(eip: u32) -> Vec<u8> {
        eip.to_le_bytes().to_vec()
    }

    #[test]
    fn the_guid_constants_are_stored_in_efi_mixed_endian_form() {
        // Derived from the textual UUIDs by the rule rather than copied from
        // the constants: this is the one thing here that no synthetic image
        // can catch, because every image built in this module uses the same
        // constant it would be checked against.
        let mut footer = Vec::new();
        footer.extend_from_slice(&0x96b5_82de_u32.to_le_bytes());
        footer.extend_from_slice(&0x1fb2_u16.to_le_bytes());
        footer.extend_from_slice(&0x45f7_u16.to_le_bytes());
        footer.extend_from_slice(&[0xba, 0xea, 0xa3, 0x66, 0xc5, 0x5a, 0x08, 0x2d]);
        assert_eq!(FOOTER_GUID.as_slice(), footer.as_slice());

        let mut sev = Vec::new();
        sev.extend_from_slice(&0x7255_371f_u32.to_le_bytes());
        sev.extend_from_slice(&0x3a3b_u16.to_le_bytes());
        sev.extend_from_slice(&0x4b04_u16.to_le_bytes());
        sev.extend_from_slice(&[0x92, 0x7b, 0x1d, 0xa6, 0xef, 0xa8, 0xd4, 0x54]);
        assert_eq!(SEV_HASH_TABLE_RV_GUID.as_slice(), sev.as_slice());
    }

    #[test]
    fn a_firmware_that_reserves_an_area_reports_its_base_and_size() {
        let img = image(&[entry(&SEV_HASH_TABLE_RV_GUID, &area(0x0080_f000, 0x1000))]);
        let table = OvmfTable::parse(&img).expect("parses");
        assert_eq!(table.hash_table_area(), Some((0x0080_f000, 0x1000)));
        assert!(table.reserves_hash_table());
    }

    #[test]
    fn a_zeroed_entry_is_found_but_reserves_nothing() {
        // The defect this module exists for. The entry is present in every
        // recent OVMF; the plain X64 build leaves it zero and QEMU refuses
        // the launch with "hashes table area is invalid (base=0x0 size=0x0)".
        // Both halves are asserted because an implementation answering the
        // GUID-presence question instead would still pass the first one.
        let img = image(&[entry(&SEV_HASH_TABLE_RV_GUID, &area(0, 0))]);
        let table = OvmfTable::parse(&img).expect("parses");
        assert_eq!(table.entry(&SEV_HASH_TABLE_RV_GUID), Some(&[0_u8; 8][..]));
        assert_eq!(table.hash_table_area(), Some((0, 0)));
        assert!(!table.reserves_hash_table());
    }

    #[test]
    fn a_half_filled_entry_reserves_nothing() {
        // A base with no size, or a size at address zero, is as unusable as
        // two zeros, and QEMU checks both fields.
        for (base, size) in [(0x0080_f000_u32, 0_u32), (0_u32, 0x1000_u32)] {
            let img = image(&[entry(&SEV_HASH_TABLE_RV_GUID, &area(base, size))]);
            let table = OvmfTable::parse(&img).expect("parses");
            assert_eq!(table.hash_table_area(), Some((base, size)));
            assert!(!table.reserves_hash_table());
        }
    }

    #[test]
    fn a_table_without_the_sev_entry_reserves_nothing() {
        let img = image(&[entry(&OTHER_GUID, b"metadata")]);
        let table = OvmfTable::parse(&img).expect("parses");
        assert_eq!(table.entry(&OTHER_GUID), Some(&b"metadata"[..]));
        assert_eq!(table.entry(&SEV_HASH_TABLE_RV_GUID), None);
        assert_eq!(table.hash_table_area(), None);
        assert!(!table.reserves_hash_table());
    }

    #[test]
    fn every_entry_in_the_table_is_readable_whatever_its_position() {
        // The walk runs backwards from the footer, so an entry found only
        // when it is adjacent to the footer would pass a one-entry test.
        let first = [0x11_u8; GUID_LEN];
        let last = [0x22_u8; GUID_LEN];
        let img = image(&[
            entry(&first, b"first in the image"),
            entry(&SEV_HASH_TABLE_RV_GUID, &area(0x1000, 0x2000)),
            entry(&last, b"nearest the footer"),
        ]);
        let table = OvmfTable::parse(&img).expect("parses");
        assert_eq!(table.entry(&first), Some(&b"first in the image"[..]));
        assert_eq!(table.entry(&last), Some(&b"nearest the footer"[..]));
        assert_eq!(table.hash_table_area(), Some((0x1000, 0x2000)));
    }

    #[test]
    fn an_empty_entry_is_a_guid_used_as_a_flag() {
        let img = image(&[entry(&OTHER_GUID, b"")]);
        let table = OvmfTable::parse(&img).expect("parses");
        assert_eq!(table.entry(&OTHER_GUID), Some(&b""[..]));
    }

    #[test]
    fn a_table_with_no_entries_parses_as_empty() {
        let img = image(&[]);
        let table = OvmfTable::parse(&img).expect("parses");
        assert_eq!(table.entry(&SEV_HASH_TABLE_RV_GUID), None);
        assert!(!table.reserves_hash_table());
    }

    #[test]
    fn bytes_after_base_and_size_are_ignored() {
        let mut data = area(0x4000, 0x8000);
        data.extend_from_slice(b"a longer entry than this format needs");
        let img = image(&[entry(&SEV_HASH_TABLE_RV_GUID, &data)]);
        let table = OvmfTable::parse(&img).expect("parses");
        assert_eq!(table.hash_table_area(), Some((0x4000, 0x8000)));
        assert!(table.reserves_hash_table());
    }

    #[test]
    fn a_sev_entry_too_short_to_hold_an_area_reports_none() {
        // Present but only four bytes long: there is no area to report, and
        // half of a base is not one.
        let img = image(&[entry(&SEV_HASH_TABLE_RV_GUID, &[0xff; 4])]);
        let table = OvmfTable::parse(&img).expect("parses");
        assert_eq!(
            table.entry(&SEV_HASH_TABLE_RV_GUID),
            Some(&[0xff_u8; 4][..])
        );
        assert_eq!(table.hash_table_area(), None);
        assert!(!table.reserves_hash_table());
    }

    #[test]
    fn a_duplicated_guid_resolves_to_the_entry_nearest_the_footer() {
        // QEMU's search runs backwards from the footer and stops at the
        // first match, so this is the entry a launch would actually use.
        let img = image(&[
            entry(&OTHER_GUID, b"further from the footer"),
            entry(&OTHER_GUID, b"nearest the footer"),
        ]);
        let table = OvmfTable::parse(&img).expect("parses");
        assert_eq!(table.entry(&OTHER_GUID), Some(&b"nearest the footer"[..]));
    }

    #[test]
    fn a_file_that_is_not_ovmf_is_reported_as_such_and_not_as_corruption() {
        let img = vec![0xab_u8; 4096];
        let err = OvmfTable::parse(&img).expect_err("no footer");
        assert_eq!(err, OvmfTableError::NoFooter);
        assert!(err.is_not_ovmf());
    }

    #[test]
    fn a_file_shorter_than_the_footer_is_reported_as_not_ovmf() {
        for len in [0_usize, 1, 32, 48, 49] {
            let img = vec![0x00_u8; len];
            let err = OvmfTable::parse(&img).expect_err("too short");
            assert_eq!(err, OvmfTableError::TooShort { len });
            assert!(err.is_not_ovmf());
        }
    }

    #[test]
    fn a_truncated_ovmf_image_reads_as_not_ovmf() {
        // The table is anchored to the end of the file and to nothing else,
        // so an image cut short has no footer where one must be. Worth
        // stating: the answer is "not OVMF", not "malformed", and a caller
        // reporting it as a file-type mismatch is not wrong.
        let img = image(&[entry(&SEV_HASH_TABLE_RV_GUID, &area(0x1000, 0x1000))]);
        let cut = &img[..img.len() - 8];
        let err = OvmfTable::parse(cut).expect_err("footer no longer at the end");
        assert_eq!(err, OvmfTableError::NoFooter);
        assert!(err.is_not_ovmf());
    }

    #[test]
    fn an_entry_longer_than_the_table_is_refused() {
        let img = image(&[raw_entry(&SEV_HASH_TABLE_RV_GUID, &area(1, 1), 4096)]);
        let err = OvmfTable::parse(&img).expect_err("entry overruns the table");
        assert_eq!(
            err,
            OvmfTableError::EntryLength {
                guid: SEV_HASH_TABLE_RV_GUID,
                declared: 4096,
                remaining: OVERHEAD + 8,
            }
        );
        assert!(!err.is_not_ovmf());
    }

    #[test]
    fn an_entry_declaring_zero_length_is_refused_rather_than_looping() {
        // A zero-length entry advances the walk by nothing. Accepted, it
        // would spin forever on a file a customer uploaded.
        let img = image(&[raw_entry(&OTHER_GUID, b"payload", 0)]);
        let err = OvmfTable::parse(&img).expect_err("zero-length entry");
        assert_eq!(
            err,
            OvmfTableError::EntryLength {
                guid: OTHER_GUID,
                declared: 0,
                remaining: OVERHEAD + 7,
            }
        );
        assert!(!err.is_not_ovmf());
    }

    #[test]
    fn an_entry_shorter_than_its_own_length_field_and_guid_is_refused() {
        let img = image(&[raw_entry(&OTHER_GUID, b"payload", 17)]);
        let err = OvmfTable::parse(&img).expect_err("entry cannot hold its own guid");
        assert!(matches!(
            err,
            OvmfTableError::EntryLength { declared: 17, .. }
        ));
    }

    #[test]
    fn a_table_longer_than_the_image_is_refused() {
        // The check that keeps the walk inside the buffer. Without it the
        // offsets run off the front of the image.
        let img = image_with_len(&[entry(&OTHER_GUID, b"payload")], 60_000);
        let err = OvmfTable::parse(&img).expect_err("table overruns the image");
        assert!(matches!(
            err,
            OvmfTableError::TableOverrunsImage {
                entries_len: 59_982,
                ..
            }
        ));
        assert!(!err.is_not_ovmf());
    }

    #[test]
    fn a_footer_declaring_a_table_smaller_than_itself_is_refused() {
        for declared in [0_u16, 1, 17] {
            let img = image_with_len(&[], declared);
            let err = OvmfTable::parse(&img).expect_err("table cannot hold its own footer");
            assert_eq!(err, OvmfTableError::TableTooShort { declared });
            assert!(!err.is_not_ovmf());
        }
    }

    #[test]
    fn entries_that_do_not_tile_the_table_are_refused() {
        // One 26-byte entry in a table claiming 30 bytes of entries: four
        // bytes are left over and no entry can be that small.
        let one = entry(&OTHER_GUID, &area(1, 1));
        let declared = u16::try_from(one.len() + 4 + OVERHEAD).expect("fits in a u16");
        let img = image_with_len(&[one], declared);
        let err = OvmfTable::parse(&img).expect_err("leftover bytes");
        assert_eq!(err, OvmfTableError::TrailingBytes { remaining: 4 });
        assert!(!err.is_not_ovmf());
    }

    #[test]
    fn a_table_that_fills_the_image_exactly_still_parses() {
        // The boundary the overrun check sits on: entries reaching byte 0 of
        // the image are legal, one byte more is not.
        let one = entry(&SEV_HASH_TABLE_RV_GUID, &area(0x2000, 0x1000));
        let declared = u16::try_from(one.len() + OVERHEAD).expect("fits in a u16");
        let mut img = one;
        img.extend_from_slice(&declared.to_le_bytes());
        img.extend_from_slice(&FOOTER_GUID);
        img.extend_from_slice(&[0x00_u8; 32]);
        let table = OvmfTable::parse(&img).expect("parses");
        assert_eq!(table.hash_table_area(), Some((0x2000, 0x1000)));
    }

    #[test]
    fn no_single_byte_mutation_of_a_valid_image_panics_or_hangs() {
        // Every one-byte mutation must parse or return an error, and none
        // may loop. Cheap, and it is the shape of input this parser will
        // actually meet.
        let img = image(&[
            entry(&OTHER_GUID, b"metadata"),
            entry(&SEV_HASH_TABLE_RV_GUID, &area(0x1000, 0x2000)),
        ]);
        for (i, original) in img.iter().enumerate() {
            for mutation in [0x00_u8, 0xff] {
                if *original == mutation {
                    continue;
                }
                let mut bad = img.clone();
                bad[i] = mutation;
                // The assertion is that this returns at all.
                let _ = OvmfTable::parse(&bad);
            }
        }
    }

    #[test]
    fn the_added_guid_constants_are_stored_in_efi_mixed_endian_form() {
        // Same rule as the two above, derived rather than copied, for the
        // same reason: every synthetic image in this module is built from the
        // constant it would be checked against.
        let mut reset = Vec::new();
        reset.extend_from_slice(&0x00f7_71de_u32.to_le_bytes());
        reset.extend_from_slice(&0x1a7e_u16.to_le_bytes());
        reset.extend_from_slice(&0x4fcb_u16.to_le_bytes());
        reset.extend_from_slice(&[0x89, 0x0e, 0x68, 0xc7, 0x7e, 0x2f, 0xb4, 0x4e]);
        assert_eq!(SEV_ES_RESET_BLOCK_GUID.as_slice(), reset.as_slice());

        let mut meta = Vec::new();
        meta.extend_from_slice(&0xdc88_6566_u32.to_le_bytes());
        meta.extend_from_slice(&0x984a_u16.to_le_bytes());
        meta.extend_from_slice(&0x4798_u16.to_le_bytes());
        meta.extend_from_slice(&[0xa7, 0x5e, 0x55, 0x85, 0xa7, 0xbf, 0x67, 0xcc]);
        assert_eq!(OVMF_SEV_META_DATA_GUID.as_slice(), meta.as_slice());
    }

    #[test]
    fn an_image_is_mapped_so_that_its_last_byte_is_the_last_byte_below_four_gib() {
        // 64 bytes of padding, no entries, and the 50-byte tail: 114 bytes,
        // so the base address is 4 GiB - 114.
        let img = image(&[]);
        assert_eq!(img.len(), 114);
        let table = OvmfTable::parse(&img).expect("parses");
        assert_eq!(table.image_len(), 114);
        assert_eq!(table.image_gpa(), 0xffff_ff8e);
        assert_eq!(
            u64::from(u32::try_from(table.image_len()).expect("114 fits")) + table.image_gpa(),
            FOUR_GB
        );
    }

    #[test]
    fn the_mapping_of_a_real_sized_image_lands_where_qemu_puts_it() {
        // A 2 MiB OVMF_CODE.fd, the size actually shipped, at 0xffe00000.
        assert_eq!(mapped_gpa(0x0020_0000), Some(0xffe0_0000));
        assert_eq!(mapped_gpa(0), Some(FOUR_GB));
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn an_image_that_cannot_fit_below_four_gib_has_no_mapping() {
        // The boundary, and the reason `mapped_gpa` is its own function:
        // reaching this through `parse` would mean allocating four gigabytes,
        // so the refusal would never have been watched to fail.
        // `OvmfTable::parse` turns the `None` into
        // `OvmfTableError::ImageTooLargeToMap`.
        assert_eq!(mapped_gpa(0x1_0000_0000), Some(0));
        assert_eq!(mapped_gpa(0x1_0000_0001), None);
        assert_eq!(mapped_gpa(usize::MAX), None);
    }

    #[test]
    fn a_firmware_with_a_reset_block_reports_the_entry_point_of_its_aps() {
        let img = image(&[entry(&SEV_ES_RESET_BLOCK_GUID, &reset_block(0xffff_fff0))]);
        let table = OvmfTable::parse(&img).expect("parses");
        assert_eq!(table.sev_es_reset_eip(), Some(0xffff_fff0));
    }

    #[test]
    fn a_firmware_without_sev_es_reports_no_entry_point_rather_than_failing() {
        // Absent is an ordinary answer: a build without SEV-ES support has no
        // reset block, and the parse of everything else must still succeed.
        let img = image(&[entry(&SEV_HASH_TABLE_RV_GUID, &area(0x1000, 0x1000))]);
        let table = OvmfTable::parse(&img).expect("parses");
        assert_eq!(table.entry(&SEV_ES_RESET_BLOCK_GUID), None);
        assert_eq!(table.sev_es_reset_eip(), None);
    }

    #[test]
    fn a_reset_block_too_short_to_hold_an_entry_point_reports_none() {
        // Same rule as a short hashes-area entry: half an address is not one,
        // and a VMSA page built from two bytes and two zeros would measure.
        let img = image(&[entry(&SEV_ES_RESET_BLOCK_GUID, &[0xf0, 0xff])]);
        let table = OvmfTable::parse(&img).expect("parses");
        assert_eq!(
            table.entry(&SEV_ES_RESET_BLOCK_GUID),
            Some(&[0xf0_u8, 0xff][..])
        );
        assert_eq!(table.sev_es_reset_eip(), None);
    }

    #[test]
    fn the_metadata_sections_are_returned_in_the_order_the_block_lists_them() {
        // One section of each type, deliberately not in address order: the
        // launch digest is a hash chain, so a parser that sorted them would
        // produce a different measurement from the same firmware.
        let block = metadata(&[
            (0x0080_f000, 0x1000, 1),
            (0x0080_0000, 0x2000, 2),
            (0x0081_0000, 0x1000, 3),
            (0x0080_e000, 0x3000, 4),
            (0x0080_d000, 0x1000, 0x10),
        ]);
        let img = image_with_metadata(&block, &[]);
        let table = OvmfTable::parse(&img).expect("parses");
        assert_eq!(
            table.sev_metadata(),
            Some(
                &[
                    SevMetadataSection {
                        gpa: 0x0080_f000,
                        size: 0x1000,
                        section_type: SevSectionType::SnpSecMem,
                    },
                    SevMetadataSection {
                        gpa: 0x0080_0000,
                        size: 0x2000,
                        section_type: SevSectionType::SnpSecrets,
                    },
                    SevMetadataSection {
                        gpa: 0x0081_0000,
                        size: 0x1000,
                        section_type: SevSectionType::Cpuid,
                    },
                    SevMetadataSection {
                        gpa: 0x0080_e000,
                        size: 0x3000,
                        section_type: SevSectionType::SvsmCaa,
                    },
                    SevMetadataSection {
                        gpa: 0x0080_d000,
                        size: 0x1000,
                        section_type: SevSectionType::SnpKernelHashes,
                    },
                ][..]
            )
        );
    }

    #[test]
    fn a_firmware_carrying_every_answer_reports_each_of_them_at_once() {
        // The shape a real AmdSevX64 build has, so that nothing here works
        // only in isolation.
        let block = metadata(&[(0x0080_f000, 0x1000, 2)]);
        let img = image_with_metadata(
            &block,
            &[
                entry(&SEV_HASH_TABLE_RV_GUID, &area(0x0080_e000, 0x1000)),
                entry(&SEV_ES_RESET_BLOCK_GUID, &reset_block(0xffff_fff0)),
            ],
        );
        assert_eq!(img.len(), 212);
        let table = OvmfTable::parse(&img).expect("parses");
        assert_eq!(table.image_gpa(), 0xffff_ff2c);
        assert_eq!(table.hash_table_area(), Some((0x0080_e000, 0x1000)));
        assert!(table.reserves_hash_table());
        assert_eq!(table.sev_es_reset_eip(), Some(0xffff_fff0));
        assert_eq!(
            table.sev_metadata(),
            Some(
                &[SevMetadataSection {
                    gpa: 0x0080_f000,
                    size: 0x1000,
                    section_type: SevSectionType::SnpSecrets,
                }][..]
            )
        );
    }

    #[test]
    fn a_firmware_without_the_metadata_entry_reports_no_sections() {
        let img = image(&[entry(&OTHER_GUID, b"metadata")]);
        let table = OvmfTable::parse(&img).expect("parses");
        assert_eq!(table.sev_metadata(), None);
    }

    #[test]
    fn a_metadata_block_listing_nothing_is_not_the_same_as_no_block() {
        // `Some(&[])` against `None`: the firmware has a metadata block and
        // it lists no section. Distinguished for the same reason a zeroed
        // hashes-area entry is distinguished from a missing one.
        let img = image_with_metadata(&metadata(&[]), &[]);
        let table = OvmfTable::parse(&img).expect("parses");
        let sections = table.sev_metadata().expect("the entry is present");
        { let left = &sections; assert!(left.is_empty(), "not empty: {left:?}"); }
    }

    #[test]
    fn an_unrecognised_section_type_is_carried_rather_than_dropped() {
        // The reference raises here. Dropping the section would be worse than
        // either: it is a page the real guest measures, and a digest computed
        // without it looks exactly like a correct one.
        let block = metadata(&[(0x1000, 0x1000, 2), (0x2000, 0x3000, 0x99), (0x4000, 0x1000, 3)]);
        let img = image_with_metadata(&block, &[]);
        let table = OvmfTable::parse(&img).expect("parses");
        let sections = table.sev_metadata().expect("the entry is present");
        assert_eq!(sections.len(), 3);
        assert_eq!(
            sections[1],
            SevMetadataSection {
                gpa: 0x2000,
                size: 0x3000,
                section_type: SevSectionType::Unknown(0x99),
            }
        );
        assert!(!sections[1].section_type.is_known());
        assert!(sections[0].section_type.is_known());
        assert!(sections[2].section_type.is_known());
    }

    #[test]
    fn every_section_type_round_trips_through_its_raw_value() {
        // What makes `Unknown` lossless rather than a label: the number a
        // firmware wrote can still be reported to whoever uploaded it.
        for raw in [0_u32, 1, 2, 3, 4, 5, 0x10, 0x11, 0xffff_ffff] {
            assert_eq!(SevSectionType::from_raw(raw).raw(), raw);
        }
        for known in [1_u32, 2, 3, 4, 0x10] {
            assert!(SevSectionType::from_raw(known).is_known());
        }
        for unknown in [0_u32, 5, 0x11, 0xffff_ffff] {
            assert!(!SevSectionType::from_raw(unknown).is_known());
            assert_eq!(
                SevSectionType::from_raw(unknown),
                SevSectionType::Unknown(unknown)
            );
        }
    }

    #[test]
    fn a_metadata_entry_too_short_to_hold_its_offset_is_refused() {
        // Not `None`. The entry is a pointer, and a pointer that cannot be
        // read is a different answer from no pointer at all.
        let img = image_around_block(&[entry(&OVMF_SEV_META_DATA_GUID, &[0xff, 0xff])], &[]);
        let err = OvmfTable::parse(&img).expect_err("the offset does not fit");
        assert_eq!(err, OvmfTableError::SevMetadataTruncated { entry_len: 2 });
        assert!(!err.is_not_ovmf());
    }

    #[test]
    fn a_metadata_offset_that_lands_outside_the_image_is_refused() {
        // Three ways out: past the front of the image, and two so close to
        // the end that the 16-byte header does not fit.
        for offset_from_end in [0xffff_ffff_u32, 0, 8] {
            let img = image_around_block(
                &[entry(&OVMF_SEV_META_DATA_GUID, &offset_from_end.to_le_bytes())],
                &[],
            );
            assert_eq!(img.len(), 136);
            let err = OvmfTable::parse(&img).expect_err("the block is outside the image");
            assert_eq!(
                err,
                OvmfTableError::SevMetadataOutsideImage {
                    offset_from_end,
                    image_len: 136,
                }
            );
            assert!(!err.is_not_ovmf());
        }
    }

    #[test]
    fn a_metadata_block_with_the_wrong_signature_is_refused() {
        // Almost always an offset that landed on the wrong bytes, which is
        // why the error reports what it found rather than only that it was
        // wrong.
        let block = raw_metadata(*b"BSEV", 1, 1, &[(0x1000, 0x1000, 1)]);
        let img = image_with_metadata(&block, &[]);
        let err = OvmfTable::parse(&img).expect_err("not an ASEV block");
        assert_eq!(err, OvmfTableError::SevMetadataSignature { found: *b"BSEV" });
        assert!(!err.is_not_ovmf());
    }

    #[test]
    fn a_metadata_version_other_than_one_is_refused() {
        for version in [0_u32, 2, 0xffff_ffff] {
            let block = raw_metadata(*b"ASEV", version, 1, &[(0x1000, 0x1000, 1)]);
            let img = image_with_metadata(&block, &[]);
            let err = OvmfTable::parse(&img).expect_err("unknown metadata version");
            assert_eq!(err, OvmfTableError::SevMetadataVersion { version });
            assert!(!err.is_not_ovmf());
        }
    }

    #[test]
    fn a_metadata_size_outside_its_own_header_and_the_image_is_refused() {
        // `size` is the one field `raw_metadata` always tells the truth
        // about, so this builds the header by hand. The block sits at PAD,
        // and everything after it is 16 + 22 + 50 = 88 bytes.
        let forged = |size: u32| {
            let mut block = b"ASEV".to_vec();
            block.extend_from_slice(&size.to_le_bytes());
            block.extend_from_slice(&1_u32.to_le_bytes()); // version
            block.extend_from_slice(&0_u32.to_le_bytes()); // num_items
            block
        };
        for size in [0_u32, 15, 89, 0xffff_ffff] {
            let img = image_with_metadata(&forged(size), &[]);
            let err = OvmfTable::parse(&img).expect_err("the block size is impossible");
            assert_eq!(
                err,
                OvmfTableError::SevMetadataSize {
                    size,
                    available: 88,
                }
            );
            assert!(!err.is_not_ovmf());
        }
        // 88 is the boundary: the block may reach exactly the end of the
        // image, and one byte more it may not.
        let img = image_with_metadata(&forged(88), &[]);
        let err = OvmfTable::parse(&img).expect_err("88 bytes is 6 items, not 0");
        assert_eq!(
            err,
            OvmfTableError::SevMetadataItemCount {
                num_items: 0,
                items_len: 72,
            }
        );
    }

    #[test]
    fn an_item_count_that_disagrees_with_the_block_size_is_refused() {
        // Both directions. Taking the smaller of the two would hand back a
        // section list the firmware does not have, and a missing section is a
        // page the guest measures and this service would not.
        let too_many = raw_metadata(*b"ASEV", 1, 4, &[(0x1000, 0x1000, 1)]);
        let img = image_with_metadata(&too_many, &[]);
        let err = OvmfTable::parse(&img).expect_err("four items in room for one");
        assert_eq!(
            err,
            OvmfTableError::SevMetadataItemCount {
                num_items: 4,
                items_len: 12,
            }
        );

        let too_few = raw_metadata(*b"ASEV", 1, 1, &[(0x1000, 0x1000, 1), (0x2000, 0x1000, 2)]);
        let img = image_with_metadata(&too_few, &[]);
        let err = OvmfTable::parse(&img).expect_err("one item in room for two");
        assert_eq!(
            err,
            OvmfTableError::SevMetadataItemCount {
                num_items: 1,
                items_len: 24,
            }
        );
        assert!(!err.is_not_ovmf());
    }

    #[test]
    fn an_item_count_of_four_billion_is_refused_rather_than_allocated() {
        // The u32 that would otherwise reserve 48 GiB. It is refused by the
        // same rule as any other disagreement, before a Vec is sized.
        let block = raw_metadata(*b"ASEV", 1, u32::MAX, &[(0x1000, 0x1000, 1)]);
        let img = image_with_metadata(&block, &[]);
        let err = OvmfTable::parse(&img).expect_err("an impossible item count");
        assert_eq!(
            err,
            OvmfTableError::SevMetadataItemCount {
                num_items: u32::MAX,
                items_len: 12,
            }
        );
    }

    #[test]
    fn no_single_byte_mutation_of_an_image_with_metadata_panics_or_hangs() {
        // The same sweep as above over the shape that carries the three
        // attacker-controlled u32s: the offset, the block size and the item
        // count. Every one of them must return, and none may allocate on a
        // number it read.
        let block = metadata(&[(0x0080_f000, 0x1000, 2), (0x0081_0000, 0x1000, 3)]);
        let img = image_with_metadata(
            &block,
            &[entry(&SEV_ES_RESET_BLOCK_GUID, &reset_block(0xffff_fff0))],
        );
        for (i, original) in img.iter().enumerate() {
            for mutation in [0x00_u8, 0xff] {
                if *original == mutation {
                    continue;
                }
                let mut bad = img.clone();
                bad[i] = mutation;
                // The assertion is that this returns at all.
                let _ = OvmfTable::parse(&bad);
            }
        }
    }

    #[test]
    fn the_guid_in_an_error_reads_as_its_canonical_text() {
        let img = image(&[raw_entry(&SEV_HASH_TABLE_RV_GUID, &area(1, 1), 0)]);
        let err = OvmfTable::parse(&img).expect_err("zero-length entry");
        let text = err.to_string();
        assert!(
            text.contains("7255371f-3a3b-4b04-927b-1da6efa8d454"),
            "the error should name the guid as edk2 writes it: {text}"
        );
    }
}
