//! A TDX TD's registers, computed from the image it is launched from.
//!
//! # What this is for
//!
//! `POST /enclaves/mrenclaves/compute?tee_type=TDX` writes a TDX whitelist
//! row with `source = build`: a value computed from the firmware, the kernel,
//! the initrd, the command line and the launch configuration, before any TD
//! ran them. Until 2026-10-02 a TDX row could only be `observed`, read off a
//! TD that had already booted. This module computes `MRTD`, `RTMR0`, `RTMR1`
//! and `RTMR2`; the caller turns them into the whitelist value with
//! `tdx_td_measurement::td_measurement` (kept out of this module so that it
//! stands alone, see below).
//!
//! # Where the facts come from
//!
//! `tools/tdx-measure.py` is the **reference**: on the TDX lab host (Xeon Gold
//! 6542Y, Ubuntu 25.10, QEMU 10.1.0+ds-5ubuntu2.6, ovmf 2025.02-8ubuntu3) it
//! reproduced the lab TD's TD measurement `fd2a46e0…daf0f3` from artefacts,
//! twice across reboots, and the TD's agent attests `UpToDate` under it
//! (2026-10-02). This module is the product implementation of the same
//! arithmetic and carries the reference's vectors; what follows was measured
//! there, not read in a specification, and must not be "fixed" from one:
//!
//! - **MRTD**: the TDVF sections the firmware's metadata lists, page by page
//!   in order: a 128-byte `MEM.PAGE.ADD` block (the ASCII tag padded to 16,
//!   the GPA as a little-endian u64, zeros) unless the section is
//!   `PAGE_AUG`; then, for a section marked `MR_EXTEND`, sixteen times a
//!   `MR.EXTEND` block followed by the 256 bytes of content it covers.
//! - **RTMR0**, in this order: the TD HOB QEMU builds (from the sections and
//!   the memory size), the CFV, the five Secure Boot variables (`SecureBoot`,
//!   `PK`, `KEK` under EFI_GLOBAL, `db`, `dbx` under the image security
//!   database GUID), all empty, a separator, the three ACPI blobs QEMU
//!   generates (table loader, RSDP, tables), `BootOrder` = `[0]` and
//!   `Boot0000` = UiApp. That is the boot of an **empty variable store**: no
//!   `NvVars` on the guest's ESP. With one, OVMF restores per-device boot
//!   options a guest wrote - guest state, which no image computation can
//!   know; it is not supported here.
//! - **RTMR1**: the Authenticode SHA-384 of the kernel file **as given**
//!   (Ubuntu's QEMU 10.1 does not patch a TD kernel's setup header: measured
//!   "MATCH unpatched"), then four fixed events.
//! - **RTMR2**: the command line with `" initrd=initrd"` appended (edk2
//!   2025.02 adds it), with its NUL, in UTF-16LE; then the initrd's SHA-384.
//!
//! The ACPI digests are the caller's: they come from the distribution's own
//! QEMU at the host's version (`deployment/tdx/tdx-acpi-tables.sh`), because
//! they depend on that QEMU build, the vCPU count, the memory and every
//! device. The service cannot generate them and says so in `source_ref`.
//!
//! # Why it stands alone
//!
//! `sha2` and `std` only, nothing from `crate::`, so
//! `tools/typecheck-no-linker.sh` type-checks it and its tests on the
//! workstation. For the same reason it walks the OVMF GUIDed table itself, to
//! the one entry it needs, instead of calling `ovmf_table::OvmfTable::parse` -
//! which also parses the SEV metadata block and has never been run on a
//! TDVF. The walk follows the layout `ovmf_table` documents (the table length
//! counts the footer) and is bounds-checked the same way.
//!
//! # Robustness
//!
//! The firmware is a file a customer uploads. Every offset is checked, no
//! slice index can panic, no cast truncates. A section must be page-aligned,
//! a measured (`MR_EXTEND`) section must lie inside the image with
//! `raw_size == memory_size` (the only shape a measured firmware showed; a
//! shorter one would leave the reference reading past its data), and the
//! pages the MRTD adds are capped at [`MAX_ADDED_BYTES`], so a hostile
//! `memory_size` cannot hold a worker for hours.

use std::fmt;

use sha2::{Digest, Sha384};

/// One TD measurement register, or one event digest: 48 bytes of SHA-384.
pub const REGISTER_LEN: usize = 48;

/// A register value or an event digest.
pub type Register = [u8; REGISTER_LEN];

/// The TDX page size.
pub const PAGE: u64 = 0x1000;

/// `MR.EXTEND` covers 256 bytes at a time.
const MR_EXTEND_CHUNK: usize = 0x100;

/// The same, as a GPA step.
const MR_EXTEND_STEP: u64 = 0x100;

/// Chunks per page: `PAGE / MR_EXTEND_CHUNK`.
const CHUNKS_PER_PAGE: u64 = 16;

/// The most memory the MRTD may add pages for, summed over the sections.
///
/// A TDVF adds a few mebibytes (firmware volumes, the TD HOB, temporary
/// memory); the cap only bounds a hostile `memory_size`.
pub const MAX_ADDED_BYTES: u64 = 1 << 30;

/// A section attribute: its content is extended into MRTD.
pub const ATTR_MR_EXTEND: u32 = 0x1;
/// A section attribute: its pages are accepted later, not added at launch.
pub const ATTR_PAGE_AUG: u32 = 0x2;

/// Section type: the configuration firmware volume (variables).
pub const SECTION_CFV: u32 = 1;
/// Section type: the TD HOB.
pub const SECTION_TD_HOB: u32 = 2;
/// Section type: temporary memory the firmware runs from.
pub const SECTION_TEMP_MEM: u32 = 3;

/// An EFI_GUID in its on-disk, mixed-endian form, from its textual fields.
const fn guid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> [u8; 16] {
    let a = d1.to_le_bytes();
    let b = d2.to_le_bytes();
    let c = d3.to_le_bytes();
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d4[0], d4[1], d4[2], d4[3], d4[4], d4[5],
        d4[6], d4[7],
    ]
}

/// `96b582de-1fb2-45f7-baea-a366c55a082d`, the OVMF GUIDed table footer.
pub const FOOTER_GUID: [u8; 16] =
    guid(0x96b5_82de, 0x1fb2, 0x45f7, [0xba, 0xea, 0xa3, 0x66, 0xc5, 0x5a, 0x08, 0x2d]);

/// `e47a6535-984a-4798-865e-4685a7bf8ec2`: the entry holding where the TDVF
/// metadata starts, counted back from the end of the image.
pub const TDX_METADATA_OFFSET_GUID: [u8; 16] =
    guid(0xe47a_6535, 0x984a, 0x4798, [0x86, 0x5e, 0x46, 0x85, 0xa7, 0xbf, 0x8e, 0xc2]);

/// `8be4df61-93ca-11d2-aa0d-00e098032b8c`, EFI_GLOBAL_VARIABLE.
pub const EFI_GLOBAL_VARIABLE: [u8; 16] =
    guid(0x8be4_df61, 0x93ca, 0x11d2, [0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c]);

/// `d719b2cb-3d3a-4596-a3bc-dad00e67656f`, EFI_IMAGE_SECURITY_DATABASE.
pub const EFI_IMAGE_SECURITY_DATABASE: [u8; 16] =
    guid(0xd719_b2cb, 0x3d3a, 0x4596, [0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f]);

/// `7cb8bdc9-f8eb-4f34-aaea-3ee4af6516a1`, the firmware volume of Ubuntu's
/// OVMF.fd, read off the lab TD's `Boot0000`.
const OVMF_FV_GUID: [u8; 16] =
    guid(0x7cb8_bdc9, 0xf8eb, 0x4f34, [0xaa, 0xea, 0x3e, 0xe4, 0xaf, 0x65, 0x16, 0xa1]);

/// `462caa21-7614-4503-836e-8ab6f4662331`, UiApp.
const UIAPP_GUID: [u8; 16] =
    guid(0x462c_aa21, 0x7614, 0x4503, [0x83, 0x6e, 0x8a, 0xb6, 0xf4, 0x66, 0x23, 0x31]);

/// The OVMF footer GUID starts this far from the end of the image (the last
/// 32 bytes are the reset vector).
const FOOTER_FROM_END: usize = 48;

/// A u16 length and a GUID: what the footer and every table entry spend on
/// their trailer.
const TRAILER: usize = 18;

/// The TDVF metadata header: signature, length, version, section count.
const METADATA_HEADER: usize = 16;

/// One TDVF metadata section descriptor.
const SECTION_LEN: usize = 32;

/// Why no registers could be computed. Each names its input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchError {
    /// The firmware is not an OVMF image carrying TDX metadata, or that
    /// metadata is malformed.
    Firmware(String),
    /// The memory size cannot be the TD's (the TD HOB cannot be built).
    Memory(String),
    /// The command line cannot be measured as given.
    Cmdline(&'static str),
}

impl fmt::Display for LaunchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Firmware(m) => write!(f, "firmware: {m}"),
            Self::Memory(m) => write!(f, "memory: {m}"),
            Self::Cmdline(m) => write!(f, "cmdline: {m}"),
        }
    }
}

impl std::error::Error for LaunchError {}

fn firmware_err(m: impl Into<String>) -> LaunchError {
    LaunchError::Firmware(m.into())
}

fn read_u16(b: &[u8], at: usize) -> Option<u16> {
    let s = b.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32(b: &[u8], at: usize) -> Option<u32> {
    let s: [u8; 4] = b.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(s))
}

fn read_u64(b: &[u8], at: usize) -> Option<u64> {
    let s: [u8; 8] = b.get(at..at.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_le_bytes(s))
}

/// One TDVF metadata section, as the firmware lists it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TdvfSection {
    /// Where the section's data starts in the image.
    pub data_offset: u32,
    /// How many bytes of data the image holds for it.
    pub raw_size: u32,
    /// The guest-physical address it is mapped at.
    pub address: u64,
    /// How much guest memory it occupies.
    pub memory_size: u64,
    /// `SECTION_CFV`, `SECTION_TD_HOB`, `SECTION_TEMP_MEM`, or another type.
    pub section_type: u32,
    /// `ATTR_MR_EXTEND`, `ATTR_PAGE_AUG`.
    pub attributes: u32,
}

impl TdvfSection {
    /// The image bytes `data_offset .. data_offset + raw_size`.
    fn data<'a>(&self, firmware: &'a [u8], index: usize) -> Result<&'a [u8], LaunchError> {
        let start = usize::try_from(self.data_offset).map_err(|_| firmware_err("offset"))?;
        let len = usize::try_from(self.raw_size).map_err(|_| firmware_err("size"))?;
        start
            .checked_add(len)
            .and_then(|end| firmware.get(start..end))
            .ok_or_else(|| firmware_err(format!("section {index} lies outside the image")))
    }
}

/// The offset of the TDVF metadata, counted back from the end of the image:
/// the data of the `TDX_METADATA_OFFSET_GUID` entry of the GUIDed table.
fn metadata_offset_from_end(fw: &[u8]) -> Result<u32, LaunchError> {
    let not_ovmf = || firmware_err("no OVMF GUIDed table footer: not an OVMF image");
    let footer_at = fw.len().checked_sub(FOOTER_FROM_END).ok_or_else(not_ovmf)?;
    if fw.get(footer_at..footer_at + 16) != Some(&FOOTER_GUID[..]) {
        return Err(not_ovmf());
    }
    let len_at = footer_at.checked_sub(2).ok_or_else(not_ovmf)?;
    let declared = usize::from(read_u16(fw, len_at).ok_or_else(not_ovmf)?);
    let mut remaining = declared
        .checked_sub(TRAILER)
        .filter(|r| *r <= len_at)
        .ok_or_else(|| firmware_err("malformed OVMF GUIDed table"))?;
    let mut pos = len_at;
    // Backwards from the footer, nearest first, as QEMU searches. Every
    // accepted entry costs at least TRAILER bytes of a u16 budget.
    while remaining >= TRAILER {
        let malformed = || firmware_err("malformed OVMF GUIDed table");
        let guid_at = pos.checked_sub(16).ok_or_else(malformed)?;
        let entry_guid = fw.get(guid_at..pos).ok_or_else(malformed)?;
        let elen = usize::from(read_u16(fw, guid_at - 2).ok_or_else(malformed)?);
        if elen < TRAILER || elen > remaining {
            return Err(malformed());
        }
        if entry_guid == TDX_METADATA_OFFSET_GUID {
            // The offset is the last four bytes of the entry's data.
            let data_end = guid_at - 2;
            if elen < TRAILER + 4 {
                return Err(firmware_err("the TDX metadata offset entry is too short"));
            }
            return read_u32(fw, data_end - 4).ok_or_else(malformed);
        }
        pos -= elen;
        remaining -= elen;
    }
    Err(firmware_err("this OVMF carries no TDX metadata: not a TDVF"))
}

/// The TDVF metadata sections of `firmware`, in the order it lists them.
///
/// # Errors
///
/// [`LaunchError::Firmware`] when this is not an OVMF image, carries no TDX
/// metadata, or the metadata is malformed (signature, version 1, a section
/// table that fits the image).
pub fn tdvf_sections(firmware: &[u8]) -> Result<Vec<TdvfSection>, LaunchError> {
    let from_end = usize::try_from(metadata_offset_from_end(firmware)?)
        .map_err(|_| firmware_err("metadata offset"))?;
    let meta = firmware
        .len()
        .checked_sub(from_end)
        .ok_or_else(|| firmware_err("the TDX metadata offset points before the image"))?;
    if firmware.get(meta..meta + 4) != Some(&b"TDVF"[..]) {
        return Err(firmware_err("the TDX metadata does not start with TDVF"));
    }
    let short = || firmware_err("the TDX metadata runs past the image");
    let version = read_u32(firmware, meta + 8).ok_or_else(short)?;
    if version != 1 {
        return Err(firmware_err(format!("TDVF metadata version {version}, only 1 is known")));
    }
    let count = usize::try_from(read_u32(firmware, meta + 12).ok_or_else(short)?)
        .map_err(|_| short())?;
    let table_end = count
        .checked_mul(SECTION_LEN)
        .and_then(|n| n.checked_add(meta + METADATA_HEADER))
        .filter(|end| *end <= firmware.len())
        .ok_or_else(short)?;
    let mut out = Vec::with_capacity(count);
    let mut at = meta + METADATA_HEADER;
    while at < table_end {
        out.push(TdvfSection {
            data_offset: read_u32(firmware, at).ok_or_else(short)?,
            raw_size: read_u32(firmware, at + 4).ok_or_else(short)?,
            address: read_u64(firmware, at + 8).ok_or_else(short)?,
            memory_size: read_u64(firmware, at + 16).ok_or_else(short)?,
            section_type: read_u32(firmware, at + 24).ok_or_else(short)?,
            attributes: read_u32(firmware, at + 28).ok_or_else(short)?,
        });
        at += SECTION_LEN;
    }
    Ok(out)
}

/// A 128-byte TDX measurement block: the tag padded to 16, the GPA, zeros.
fn mr_block(tag: &[u8], gpa: u64) -> [u8; 128] {
    let mut b = [0u8; 128];
    b[..tag.len()].copy_from_slice(tag);
    b[16..24].copy_from_slice(&gpa.to_le_bytes());
    b
}

fn finish(h: Sha384) -> Register {
    let mut out = [0u8; REGISTER_LEN];
    out.copy_from_slice(&h.finalize());
    out
}

/// SHA-384 of `data`.
#[must_use]
pub fn sha384(data: &[u8]) -> Register {
    finish(Sha384::new_with_prefix(data))
}

/// Checks a section before the MRTD reads it.
fn check_section(fw: &[u8], s: &TdvfSection, index: usize) -> Result<(), LaunchError> {
    if !s.address.is_multiple_of(PAGE) || !s.memory_size.is_multiple_of(PAGE) {
        return Err(firmware_err(format!("section {index} is not page-aligned")));
    }
    if s.address.checked_add(s.memory_size).is_none() {
        return Err(firmware_err(format!("section {index} wraps the address space")));
    }
    if s.attributes & ATTR_MR_EXTEND != 0 {
        if u64::from(s.raw_size) != s.memory_size {
            return Err(firmware_err(format!(
                "section {index} is measured (MR_EXTEND) with raw_size {:#x} != memory_size {:#x}, \
                 a shape no measured firmware has shown",
                s.raw_size, s.memory_size
            )));
        }
        s.data(fw, index)?;
    }
    Ok(())
}

/// `MRTD`: what TDX measures as QEMU adds the TDVF sections to the TD.
///
/// # Errors
///
/// [`LaunchError::Firmware`] when a section is not page-aligned, a measured
/// section lies outside the image or is shorter than its memory, or the
/// sections add more than [`MAX_ADDED_BYTES`].
pub fn mrtd(firmware: &[u8], sections: &[TdvfSection]) -> Result<Register, LaunchError> {
    let mut added: u64 = 0;
    for (i, s) in sections.iter().enumerate() {
        check_section(firmware, s, i)?;
        added = added.saturating_add(s.memory_size);
    }
    if added > MAX_ADDED_BYTES {
        return Err(firmware_err(format!(
            "the sections occupy {added:#x} bytes, more than the {MAX_ADDED_BYTES:#x} accepted"
        )));
    }
    let mut hasher = Sha384::new();
    for (index, section) in sections.iter().enumerate() {
        let measured = section.attributes & ATTR_MR_EXTEND != 0;
        let data = if measured { section.data(firmware, index)? } else { &[][..] };
        // `as_chunks`, not `chunks_exact`: the size is a constant, and
        // clippy (manual_chunks_exact_with_constant) is right that the
        // array form says so in the type.
        let (whole, _) = data.as_chunks::<MR_EXTEND_CHUNK>();
        let mut chunks = whole.iter();
        for page in 0..section.memory_size / PAGE {
            let gpa = section.address + page * PAGE;
            if section.attributes & ATTR_PAGE_AUG == 0 {
                hasher.update(mr_block(b"MEM.PAGE.ADD", gpa));
            }
            if measured {
                for chunk in 0..CHUNKS_PER_PAGE {
                    // `check_section` held raw_size to memory_size, so a
                    // chunk is there for every one of them.
                    let content = chunks
                        .next()
                        .ok_or_else(|| firmware_err(format!("section {index} ends early")))?;
                    hasher.update(mr_block(b"MR.EXTEND", gpa + chunk * MR_EXTEND_STEP));
                    hasher.update(content);
                }
            }
        }
    }
    Ok(finish(hasher))
}

/// The digest of the CFV, the first `RTMR0` event after the TD HOB: SHA-384
/// of the first CFV section's raw data.
///
/// # Errors
///
/// [`LaunchError::Firmware`] when there is no CFV section or it lies outside
/// the image.
pub fn cfv_digest(firmware: &[u8], sections: &[TdvfSection]) -> Result<Register, LaunchError> {
    let (i, s) = sections
        .iter()
        .enumerate()
        .find(|(_, s)| s.section_type == SECTION_CFV)
        .ok_or_else(|| firmware_err("no CFV section"))?;
    Ok(sha384(s.data(firmware, i)?))
}

/// A memory range of the TD HOB under construction.
#[derive(Debug, Clone, Copy)]
struct MemRange {
    accepted: bool,
    start: u64,
    end: u64,
}

/// Marks `start..end` accepted, splitting the unaccepted range it falls in.
fn accept(ranges: Vec<MemRange>, start: u64, end: u64) -> Vec<MemRange> {
    let mut out = Vec::with_capacity(ranges.len() + 2);
    for r in ranges {
        if r.accepted || r.end <= start || r.start >= end {
            out.push(r);
        } else {
            if r.start < start {
                out.push(MemRange { accepted: false, start: r.start, end: start });
            }
            if r.end > end {
                out.push(MemRange { accepted: false, start: end, end: r.end });
            }
        }
    }
    out.push(MemRange { accepted: true, start, end });
    // Stable, like the reference's `sorted`.
    out.sort_by_key(|r| r.start);
    out
}

/// One resource descriptor HOB: type, attributes 7, start, length.
fn resource_hob(hob: &mut Vec<u8>, resource_type: u8, start: u64, length: u64) {
    hob.extend_from_slice(&[0x03, 0x00]);
    hob.extend_from_slice(&48u16.to_le_bytes());
    hob.extend_from_slice(&[0; 4]);
    hob.extend_from_slice(&[0; 16]);
    hob.extend_from_slice(&[resource_type, 0, 0, 0]);
    hob.extend_from_slice(&7u32.to_le_bytes());
    hob.extend_from_slice(&start.to_le_bytes());
    hob.extend_from_slice(&length.to_le_bytes());
}

/// Where low memory stops below 4 GiB when the TD has this much or more.
const LOWMEM_SPLIT: u64 = 0xB000_0000;
/// What stays below 4 GiB then.
const LOWMEM_TOP: u64 = 0x8000_0000;
/// Where the rest resumes.
const HIGHMEM_START: u64 = 0x1_0000_0000;

/// The digest of the TD HOB QEMU builds for these sections and this memory
/// size (`hw/i386/tdvf-hob.c`), the first `RTMR0` event.
///
/// # Errors
///
/// [`LaunchError::Firmware`] when there is no TD_HOB section,
/// [`LaunchError::Memory`] when the memory does not cover the sections the
/// TD accepts, or is not a whole number of pages.
pub fn td_hob_digest(sections: &[TdvfSection], memory: u64) -> Result<Register, LaunchError> {
    if memory == 0 || !memory.is_multiple_of(PAGE) {
        return Err(LaunchError::Memory(format!("{memory} bytes is not a whole number of pages")));
    }
    let hob_base = sections
        .iter()
        .find(|s| s.section_type == SECTION_TD_HOB)
        .map(|s| s.address)
        .ok_or_else(|| firmware_err("no TD_HOB section"))?;
    let mut ranges = vec![MemRange { accepted: false, start: 0, end: memory }];
    for s in sections {
        if s.section_type == SECTION_TD_HOB || s.section_type == SECTION_TEMP_MEM {
            let end = s
                .address
                .checked_add(s.memory_size)
                .filter(|end| *end < memory)
                .ok_or_else(|| {
                    LaunchError::Memory(format!(
                        "{memory:#x} bytes does not cover the firmware's section at {:#x}",
                        s.address
                    ))
                })?;
            ranges = accept(ranges, s.address, end);
        }
    }
    let Some((last, head)) = ranges.split_last() else {
        return Err(LaunchError::Memory("no memory range".to_owned()));
    };
    let mut hob = Vec::with_capacity(56 + 48 * (ranges.len() + 1));
    hob.extend_from_slice(&[0x01, 0x00]);
    hob.extend_from_slice(&56u16.to_le_bytes());
    hob.extend_from_slice(&[0; 4]);
    hob.extend_from_slice(&9u32.to_le_bytes());
    hob.extend_from_slice(&[0; 44]);
    for r in head {
        resource_hob(&mut hob, if r.accepted { 0x00 } else { 0x07 }, r.start, r.end - r.start);
    }
    if memory >= LOWMEM_SPLIT {
        if last.start >= LOWMEM_TOP {
            return Err(LaunchError::Memory("the firmware's sections reach above 2 GiB".to_owned()));
        }
        resource_hob(&mut hob, 0x07, last.start, LOWMEM_TOP - last.start);
        resource_hob(&mut hob, 0x07, HIGHMEM_START, last.end - LOWMEM_TOP);
    } else {
        resource_hob(&mut hob, 0x07, last.start, last.end - last.start);
    }
    let end_of_list = u64::try_from(hob.len())
        .ok()
        .and_then(|len| hob_base.checked_add(len + 8))
        .ok_or_else(|| firmware_err("the TD HOB section's address overflows"))?;
    hob[48..56].copy_from_slice(&end_of_list.to_le_bytes());
    Ok(sha384(&hob))
}

/// The register an event is extended into.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rtmr {
    /// The launch configuration.
    Rtmr0,
    /// The kernel.
    Rtmr1,
    /// The command line and the initrd.
    Rtmr2,
}

impl Rtmr {
    /// `RTMR0`, `RTMR1`, `RTMR2`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Rtmr0 => "RTMR0",
            Self::Rtmr1 => "RTMR1",
            Self::Rtmr2 => "RTMR2",
        }
    }
}

/// One event the firmware or the Linux EFI stub extends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// The register it is extended into.
    pub register: Rtmr,
    /// What it measures, in words.
    pub name: &'static str,
    /// The digest extended.
    pub digest: Register,
}

/// The three ACPI blobs QEMU hands the firmware, as `RTMR0` measures them:
/// SHA-384 of `etc/table-loader`, of the RSDP and of `etc/acpi/tables`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcpiDigests {
    /// `etc/table-loader` (`table-loader.bin`).
    pub table_loader: Register,
    /// The RSDP (`rsdp.bin`).
    pub rsdp: Register,
    /// `etc/acpi/tables` (`acpi-tables.bin`).
    pub tables: Register,
}

/// `UEFI_VARIABLE_DATA`: GUID, name length in characters, data length, the
/// name in UTF-16LE without NUL, the data.
#[must_use]
pub fn efi_variable_data(vendor: &[u8; 16], name: &str, data: &[u8]) -> Vec<u8> {
    let utf16: Vec<u16> = name.encode_utf16().collect();
    let mut out = Vec::with_capacity(32 + 2 * utf16.len() + data.len());
    out.extend_from_slice(vendor);
    out.extend_from_slice(&(utf16.len() as u64).to_le_bytes());
    out.extend_from_slice(&(data.len() as u64).to_le_bytes());
    for unit in utf16 {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(data);
    out
}

/// `Boot0000` as OVMF creates it in an empty variable store: an
/// `EFI_LOAD_OPTION` for UiApp in the firmware volume (attributes 0x109,
/// "UiApp", FvVol(OVMF), FvFile(UiApp), End).
#[must_use]
pub fn uiapp_load_option() -> Vec<u8> {
    // FvVol and FvFile nodes are 20 bytes each, End is 4.
    const PATH_LEN: u16 = 44;
    let mut path = Vec::with_capacity(usize::from(PATH_LEN));
    path.extend_from_slice(&[0x04, 0x07, 0x14, 0x00]);
    path.extend_from_slice(&OVMF_FV_GUID);
    path.extend_from_slice(&[0x04, 0x06, 0x14, 0x00]);
    path.extend_from_slice(&UIAPP_GUID);
    path.extend_from_slice(&[0x7f, 0xff, 0x04, 0x00]);
    let mut out = Vec::with_capacity(6 + 12 + path.len());
    out.extend_from_slice(&0x109u32.to_le_bytes());
    out.extend_from_slice(&PATH_LEN.to_le_bytes());
    for unit in "UiApp\0".encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&path);
    out
}

/// The separator event's data.
const SEPARATOR: &[u8] = &[0, 0, 0, 0];

/// `RTMR0`'s thirteen events, for an empty variable store and a firmware
/// without Secure Boot.
#[must_use]
pub fn rtmr0_events(td_hob: &Register, cfv: &Register, acpi: &AcpiDigests) -> Vec<Event> {
    let ev = |name, digest| Event { register: Rtmr::Rtmr0, name, digest };
    vec![
        ev("TD HOB", *td_hob),
        ev("CFV", *cfv),
        ev("SecureBoot (empty)", sha384(&efi_variable_data(&EFI_GLOBAL_VARIABLE, "SecureBoot", &[]))),
        ev("PK (empty)", sha384(&efi_variable_data(&EFI_GLOBAL_VARIABLE, "PK", &[]))),
        ev("KEK (empty)", sha384(&efi_variable_data(&EFI_GLOBAL_VARIABLE, "KEK", &[]))),
        ev("db (empty)", sha384(&efi_variable_data(&EFI_IMAGE_SECURITY_DATABASE, "db", &[]))),
        ev("dbx (empty)", sha384(&efi_variable_data(&EFI_IMAGE_SECURITY_DATABASE, "dbx", &[]))),
        ev("separator", sha384(SEPARATOR)),
        ev("ACPI table-loader", acpi.table_loader),
        ev("ACPI RSDP", acpi.rsdp),
        ev("ACPI tables", acpi.tables),
        // BootOrder = [0]: one u16, Boot0000.
        ev("BootOrder", sha384(&0u16.to_le_bytes())),
        ev("Boot0000 UiApp", sha384(&uiapp_load_option())),
    ]
}

/// The four fixed strings `RTMR1` measures after the kernel.
pub const RTMR1_FIXED: [(&str, &[u8]); 4] = [
    ("Calling EFI Application from Boot Option", b"Calling EFI Application from Boot Option"),
    ("separator", SEPARATOR),
    ("Exit Boot Services Invocation", b"Exit Boot Services Invocation"),
    ("Exit Boot Services Returned with Success", b"Exit Boot Services Returned with Success"),
];

/// `RTMR1`'s events: the kernel's Authenticode SHA-384, then the four fixed
/// ones.
#[must_use]
pub fn rtmr1_events(kernel_authenticode_sha384: &Register) -> Vec<Event> {
    let mut out = vec![Event {
        register: Rtmr::Rtmr1,
        name: "kernel (Authenticode SHA-384)",
        digest: *kernel_authenticode_sha384,
    }];
    out.extend(RTMR1_FIXED.iter().map(|&(name, data)| Event {
        register: Rtmr::Rtmr1,
        name,
        digest: sha384(data),
    }));
    out
}

/// What edk2 2025.02 appends to the command line before the stub measures it.
pub const INITRD_SUFFIX: &str = " initrd=initrd";

/// The bytes the Linux EFI stub measures for `cmdline`: the command line,
/// [`INITRD_SUFFIX`], a NUL, in UTF-16LE.
///
/// # Errors
///
/// [`LaunchError::Cmdline`] for an empty command line (never measured on
/// hardware) or one holding a NUL, which the stub would cut at.
pub fn measured_cmdline(cmdline: &str) -> Result<Vec<u8>, LaunchError> {
    if cmdline.is_empty() {
        return Err(LaunchError::Cmdline(
            "empty: a TD booted with no -append was never measured, so its event is not known",
        ));
    }
    if cmdline.contains('\0') {
        return Err(LaunchError::Cmdline("holds a NUL character"));
    }
    if cmdline.ends_with(INITRD_SUFFIX) {
        return Err(LaunchError::Cmdline(
            "ends with \" initrd=initrd\": send the -append string as given to QEMU, the firmware adds that",
        ));
    }
    let mut out = Vec::with_capacity(2 * (cmdline.len() + INITRD_SUFFIX.len() + 1));
    for unit in cmdline.encode_utf16().chain(INITRD_SUFFIX.encode_utf16()).chain([0u16]) {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    Ok(out)
}

/// `RTMR2`'s events: the command line, then the initrd.
///
/// # Errors
///
/// As [`measured_cmdline`].
pub fn rtmr2_events(cmdline: &str, initrd_sha384: &Register) -> Result<Vec<Event>, LaunchError> {
    Ok(vec![
        Event {
            register: Rtmr::Rtmr2,
            name: "command line (UTF-16LE, \" initrd=initrd\" appended, NUL)",
            digest: sha384(&measured_cmdline(cmdline)?),
        },
        Event { register: Rtmr::Rtmr2, name: "initrd", digest: *initrd_sha384 },
    ])
}

/// The value of `register` after these events, from 48 zero bytes:
/// `R = SHA-384(R ‖ digest)` for each of its events in order.
#[must_use]
pub fn replay(events: &[Event], register: Rtmr) -> Register {
    events.iter().filter(|e| e.register == register).fold([0u8; REGISTER_LEN], |r, e| {
        let mut h = Sha384::new();
        h.update(r);
        h.update(e.digest);
        finish(h)
    })
}

/// What a TD is launched from, as `/compute` is told it.
#[derive(Debug, Clone, Copy)]
pub struct LaunchInputs<'a> {
    /// The OVMF (TDVF) image.
    pub firmware: &'a [u8],
    /// The TD's memory, in bytes (QEMU's `-m`).
    pub memory: u64,
    /// The Authenticode SHA-384 of the kernel file passed to `-kernel`.
    pub kernel_authenticode_sha384: Register,
    /// SHA-384 of the initrd passed to `-initrd`.
    pub initrd_sha384: Register,
    /// The `-append` string, exactly, without `" initrd=initrd"`.
    pub cmdline: &'a str,
    /// The ACPI blobs' digests, from the caller's QEMU.
    pub acpi: AcpiDigests,
}

/// The registers of a TD, with every event that made them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Launch {
    /// `MRTD`.
    pub mrtd: Register,
    /// `RTMR0`.
    pub rtmr0: Register,
    /// `RTMR1`.
    pub rtmr1: Register,
    /// `RTMR2`.
    pub rtmr2: Register,
    /// `RTMR0`'s, `RTMR1`'s and `RTMR2`'s events, in that order.
    pub events: Vec<Event>,
}

/// The registers from their parts.
///
/// What [`launch`] computes once the firmware has given its MRTD, TD HOB and
/// CFV digests. Separate so that the event logs can be held to the
/// hardware's vectors without the firmware.
///
/// # Errors
///
/// As [`measured_cmdline`].
pub fn launch_from_parts(
    mrtd: &Register,
    td_hob: &Register,
    cfv: &Register,
    inputs: &LaunchInputs<'_>,
) -> Result<Launch, LaunchError> {
    let mut events = rtmr0_events(td_hob, cfv, &inputs.acpi);
    events.extend(rtmr1_events(&inputs.kernel_authenticode_sha384));
    events.extend(rtmr2_events(inputs.cmdline, &inputs.initrd_sha384)?);
    Ok(Launch {
        mrtd: *mrtd,
        rtmr0: replay(&events, Rtmr::Rtmr0),
        rtmr1: replay(&events, Rtmr::Rtmr1),
        rtmr2: replay(&events, Rtmr::Rtmr2),
        events,
    })
}

/// `MRTD`, `RTMR0`, `RTMR1` and `RTMR2` of a TD launched from `inputs`, with
/// an empty variable store.
///
/// # Errors
///
/// [`LaunchError::Firmware`], [`LaunchError::Memory`] or
/// [`LaunchError::Cmdline`], naming the input that cannot be measured.
pub fn launch(inputs: &LaunchInputs<'_>) -> Result<Launch, LaunchError> {
    let sections = tdvf_sections(inputs.firmware)?;
    let mrtd = mrtd(inputs.firmware, &sections)?;
    let td_hob = td_hob_digest(&sections, inputs.memory)?;
    let cfv = cfv_digest(inputs.firmware, &sections)?;
    launch_from_parts(&mrtd, &td_hob, &cfv, inputs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex48(s: &str) -> Register {
        assert_eq!(s.len(), 96, "{s}");
        let mut out = [0u8; REGISTER_LEN];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex");
        }
        out
    }

    fn hex(b: &[u8]) -> String {
        use std::fmt::Write as _;
        b.iter().fold(String::with_capacity(b.len() * 2), |mut out, x| {
            let _ = write!(out, "{x:02x}");
            out
        })
    }

    // The lab TD on the TDX lab host, 2026-10-02 (control-plane/verifier-svc/tests/
    // fixtures/intel/td-6542y/ccel-measured.bin, and tools/tdx-measure.py).
    const TD_HOB: &str = "68b713c6461d5af85168833c07929dcd5703a05de2ddd6c33b6c769b736aa9e73d821700b78c7afcb3b3a6430fe4a292";
    const CFV: &str = "344bc51c980ba621aaa00da3ed7436f7d6e549197dfe699515dfa2c6583d95e6412af21c097d473155875ffd561d6790";
    const ACPI_LOADER: &str = "441baa03edb2cf2b2635c8e7f3aa804cce030ee494d197b7f16f3908035a72e72aa3224a41c9a539562bed163fa4a43c";
    const ACPI_RSDP: &str = "5d62a2c6d1f90d477253995d799295abb7f305e375f7cb0209c57139d72478597225a5910791b8a45dd005d97c54f31a";
    const ACPI_TABLES: &str = "4c7c653de52cf3312c3c86d8d3c1e969b61bf2a69690a0b1340538b1d4cc6900ca4b258425613fe11bed5b91efecb9d2";
    const KERNEL: &str = "88eb003b1471d156327b967b6b1e9a85d069908079f60e2d3f9ffd94dacb1b6eb401cf0656acb5928f30c045ef3951a3";
    const INITRD: &str = "5a0c643aed532c60af50bc8a1b2dafc9c927cb89c6703491d490a1d920831f57c7a11ad7aada8ce7bdae23cb0733092b";
    const CMDLINE: &str = "root=LABEL=cloudimg-rootfs ro console=tty1 console=ttyS0";
    const CMDLINE_EVENT: &str = "ba9d86466f150661a888762a99d903eb6a97329859e864218037acaa146adf0a4b03f009faf7db6495b35587ed133e07";
    const MRTD: &str = "eea8b6a814569a52bd1e12f6b869bb2d9c0c8a7a43e658ffc3b42c199f116157ea7f04d359c7fdfd8ac483152cc13542";
    const RTMR0: &str = "a2706c4e61c6c94c1be2104554f430893284cd4174230896a77593d87b948cf43fdded1c5d8de1da0f01337ffd0542d8";
    const RTMR1: &str = "861958e9209f9198d7cfed7dda80e173836890777c79a8016cdbb3ec283891e1f2ed9b2ec78db7fc2e7dbe1a280e8748";
    const RTMR2: &str = "ff6d955583bd4b792c86e443f658641d06102d56dc59806cdf948816ee51c934c561c7c614c10633247b6f2e4b4014ad";

    fn acpi() -> AcpiDigests {
        AcpiDigests {
            table_loader: unhex48(ACPI_LOADER),
            rsdp: unhex48(ACPI_RSDP),
            tables: unhex48(ACPI_TABLES),
        }
    }

    fn lab_inputs(firmware: &[u8]) -> LaunchInputs<'_> {
        LaunchInputs {
            firmware,
            memory: 8 << 30,
            kernel_authenticode_sha384: unhex48(KERNEL),
            initrd_sha384: unhex48(INITRD),
            cmdline: CMDLINE,
            acpi: acpi(),
        }
    }

    /// The lab TD's three registers, from its HOB, CFV and ACPI digests and
    /// its kernel, initrd and command line - the values tools/tdx-measure.py
    /// computed and the TD reproduced (RTMR0 with an empty variable store).
    #[test]
    fn the_lab_td_registers_from_their_parts() {
        let l = launch_from_parts(&unhex48(MRTD), &unhex48(TD_HOB), &unhex48(CFV), &lab_inputs(&[]))
            .expect("measurable");
        assert_eq!(hex(&l.rtmr0), RTMR0, "RTMR0");
        assert_eq!(hex(&l.rtmr1), RTMR1, "RTMR1");
        assert_eq!(hex(&l.rtmr2), RTMR2, "RTMR2");
        assert_eq!(hex(&l.mrtd), MRTD);
        let per: Vec<usize> = [Rtmr::Rtmr0, Rtmr::Rtmr1, Rtmr::Rtmr2]
            .iter()
            .map(|r| l.events.iter().filter(|e| e.register == *r).count())
            .collect();
        assert_eq!(per, [13, 5, 2], "13 RTMR0 events on an empty store");
    }

    /// Every RTMR0 event computed here, digest for digest, as the reference
    /// computes it - the five variables, the separator, BootOrder and UiApp.
    #[test]
    fn the_rtmr0_events_are_the_references() {
        let ev = rtmr0_events(&unhex48(TD_HOB), &unhex48(CFV), &acpi());
        let want = [
            TD_HOB,
            CFV,
            "9dc3a1f80bcec915391dcda5ffbb15e7419f77eab462bbf72b42166fb70d50325e37b36f93537a863769bcf9bedae6fb",
            "6f2e3cbc14f9def86980f5f66fd85e99d63e69a73014ed8a5633ce56eca5b64b692108c56110e22acadcef58c3250f1b",
            "d607c0efb41c0d757d69bca0615c3a9ac0b1db06c557d992e906c6b7dee40e0e031640c7bfd7bcd35844ef9edeadc6f9",
            "08a74f8963b337acb6c93682f934496373679dd26af1089cb4eaf0c30cf260a12e814856385ab8843e56a9acea19e127",
            "18cc6e01f0c6ea99aa23f8a280423e94ad81d96d0aeb5180504fc0f7a40cb3619dd39bd6a95ec1680a86ed6ab0f9828d",
            "394341b7182cd227c5c6b07ef8000cdfd86136c4292b8e576573ad7ed9ae41019f5818b4b971c9effc60e1ad9f1289f0",
            ACPI_LOADER,
            ACPI_RSDP,
            ACPI_TABLES,
            "1dd6f7b457ad880d840d41c961283bab688e94e4b59359ea45686581e90feccea3c624b1226113f824f315eb60ae0a7c",
            "23ada07f5261f12f34a0bd8e46760962d6b4d576a416f1fea1c64bc656b1d28eacf7047ae6e967c58fd2a98bfa74c298",
        ];
        let got: Vec<String> = ev.iter().map(|e| hex(&e.digest)).collect();
        assert_eq!(got, want);
    }

    /// Boot0000 byte for byte: the EFI_LOAD_OPTION the lab TD's firmware
    /// wrote, which is also virtee/tdx-measure's constant.
    #[test]
    fn uiapp_is_the_option_the_firmware_wrote() {
        assert_eq!(
            hex(&uiapp_load_option()),
            "090100002c0055006900410070007000000004071400c9bdb87cebf8344faaea3ee4af6516a1\
             0406140021aa2c4614760345836e8ab6f46623317fff0400"
        );
    }

    /// RTMR1's fixed events, as the lab TD logged them.
    #[test]
    fn rtmr1_after_the_kernel_is_four_fixed_events() {
        let ev = rtmr1_events(&unhex48(KERNEL));
        let got: Vec<String> = ev.iter().map(|e| hex(&e.digest)).collect();
        assert_eq!(
            got,
            [
                KERNEL,
                "77a0dab2312b4e1e57a84d865a21e5b2ee8d677a21012ada819d0a98988078d3d740f6346bfe0abaa938ca20439a8d71",
                "394341b7182cd227c5c6b07ef8000cdfd86136c4292b8e576573ad7ed9ae41019f5818b4b971c9effc60e1ad9f1289f0",
                "214b0bef1379756011344877743fdc2a5382bac6e70362d624ccf3f654407c1b4badf7d8f9295dd3dabdef65b27677e0",
                "0a2e01c85deae718a530ad8c6d20a84009babe6c8989269e950d8cf440c6e997695e64d455c4174a652cd080f6230b74",
            ]
        );
    }

    /// The command line event carries " initrd=initrd": without it the
    /// digest is not the one the TD logged.
    #[test]
    fn the_command_line_is_measured_with_the_initrd_suffix() {
        let ev = rtmr2_events(CMDLINE, &unhex48(INITRD)).expect("measurable");
        assert_eq!(hex(&ev[0].digest), CMDLINE_EVENT);
        let mut bare = Vec::new();
        for unit in CMDLINE.encode_utf16().chain([0u16]) {
            bare.extend_from_slice(&unit.to_le_bytes());
        }
        assert_ne!(hex(&sha384(&bare)), CMDLINE_EVENT, "the suffix is part of it");
        assert_eq!(ev[1].digest, unhex48(INITRD));
    }

    #[test]
    fn a_command_line_that_cannot_be_measured_is_refused() {
        for bad in ["", "a\0b", "console=ttyS0 initrd=initrd"] {
            assert!(
                matches!(measured_cmdline(bad), Err(LaunchError::Cmdline(_))),
                "{bad:?}"
            );
        }
    }

    /// The well-known GUIDs, derived from their text, are the bytes the
    /// reference uses on disk.
    #[test]
    fn guids_are_in_their_on_disk_form() {
        assert_eq!(hex(&FOOTER_GUID), "de82b596b21ff745baeaa366c55a082d");
        assert_eq!(hex(&TDX_METADATA_OFFSET_GUID), "35657ae44a989847865e4685a7bf8ec2");
    }

    /// A small TDVF built here: a dummy table entry nearest the footer, the
    /// TDX metadata entry behind it, five sections - a measured BFV, a CFV
    /// shorter than its memory, the TD HOB, temporary memory, and a PAGE_AUG
    /// section the MRTD must not add. Its values were computed with
    /// tools/tdx-measure.py over the same bytes.
    fn synthetic_tdvf() -> Vec<u8> {
        const N: usize = 0x1_0000;
        let mut fw = Vec::with_capacity(N);
        let mut byte: u8 = 3;
        for _ in 0..N {
            fw.push(byte);
            byte = byte.wrapping_add(7);
        }
        let sections: [(u32, u32, u64, u64, u32, u32); 5] = [
            (0x8000, 0x8000, 0xFFFF_8000, 0x8000, 0, ATTR_MR_EXTEND),
            (0x2000, 0x1000, 0xFFFF_2000, 0x2000, SECTION_CFV, 0),
            (0, 0, 0x0080_9000, 0x2000, SECTION_TD_HOB, 0),
            (0, 0, 0x0080_B000, 0x3000, SECTION_TEMP_MEM, 0),
            (0, 0, 0x0090_0000, 0x2000, 4, ATTR_PAGE_AUG),
        ];
        let meta = 0x1000;
        fw[meta..meta + 4].copy_from_slice(b"TDVF");
        fw[meta + 4..meta + 8].copy_from_slice(&(16u32 + 32 * 5).to_le_bytes());
        fw[meta + 8..meta + 12].copy_from_slice(&1u32.to_le_bytes());
        fw[meta + 12..meta + 16].copy_from_slice(&5u32.to_le_bytes());
        for (idx, (offset, raw, addr, msize, kind, attr)) in sections.iter().enumerate() {
            let at = meta + 16 + 32 * idx;
            fw[at..at + 4].copy_from_slice(&offset.to_le_bytes());
            fw[at + 4..at + 8].copy_from_slice(&raw.to_le_bytes());
            fw[at + 8..at + 16].copy_from_slice(&addr.to_le_bytes());
            fw[at + 16..at + 24].copy_from_slice(&msize.to_le_bytes());
            fw[at + 24..at + 28].copy_from_slice(&kind.to_le_bytes());
            fw[at + 28..at + 32].copy_from_slice(&attr.to_le_bytes());
        }
        fw[N - 48..N - 32].copy_from_slice(&FOOTER_GUID);
        fw[N - 50..N - 48].copy_from_slice(&60u16.to_le_bytes());
        let dummy = guid(0, 0x1111, 0x2222, [0x33, 0x33, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44]);
        let pos = N - 50;
        fw[pos - 16..pos].copy_from_slice(&dummy);
        fw[pos - 18..pos - 16].copy_from_slice(&20u16.to_le_bytes());
        fw[pos - 20..pos - 18].copy_from_slice(&[0xaa, 0xbb]);
        let pos = pos - 20;
        fw[pos - 16..pos].copy_from_slice(&TDX_METADATA_OFFSET_GUID);
        fw[pos - 18..pos - 16].copy_from_slice(&22u16.to_le_bytes());
        fw[pos - 22..pos - 18].copy_from_slice(&u32::try_from(N - meta).unwrap().to_le_bytes());
        fw
    }

    #[test]
    fn a_synthetic_tdvf_measures_as_the_reference_computes() {
        let fw = synthetic_tdvf();
        let s = tdvf_sections(&fw).expect("a TDVF");
        assert_eq!(s.len(), 5);
        assert_eq!(s[1], TdvfSection {
            data_offset: 0x2000,
            raw_size: 0x1000,
            address: 0xFFFF_2000,
            memory_size: 0x2000,
            section_type: SECTION_CFV,
            attributes: 0,
        });
        assert_eq!(
            hex(&mrtd(&fw, &s).unwrap()),
            "b38f1c99fe1cd8706c4e541a3ee40cb5d6a1d809e9c907c29e1f6300d195ce89758df3ef74bc01304d42641179b6f11a"
        );
        assert_eq!(
            hex(&cfv_digest(&fw, &s).unwrap()),
            "91159ea22fea15ccd45c4669175f92fc0c570e26d37c244e8196880f98785e6df4708aebb73ea34398fdcec80f684b9c"
        );
        assert_eq!(
            hex(&td_hob_digest(&s, 2 << 30).unwrap()),
            "297d89f1923dea716299a9c3278c23b26f34715f5c2196d1817b1d528fbff53afd43f40b75f797c9fbff89db8c46f496",
            "below the 2.75 GiB split"
        );
        assert_eq!(
            hex(&td_hob_digest(&s, 8 << 30).unwrap()),
            "0b5c62b9ecfa17f4302ddbe1d41e751bd6c361238c365d714affe5449571f786f20d3ddd35ae9717ae4a551904c6bedb",
            "above it: low memory to 2 GiB, the rest from 4 GiB"
        );
        // A TD with the eight B300, 64 GiB (B300-19, 2026-10-22): computed by
        // tools/tdx-measure.py over the same bytes, as the two above.
        assert_eq!(
            hex(&td_hob_digest(&s, 64 << 30).unwrap()),
            "68a49c2a13710a26084b915f2e3d174d2df1059ca522ce6cb8ec21db99075603bf5a70e1069db888cec1de14e18894cc",
            "64 GiB: the rest from 4 GiB up to 62 GiB above it"
        );
    }

    /// Adding a PAGE_AUG section's pages, or extending before adding, gives
    /// another MRTD: the order and the attributes are part of the value.
    #[test]
    fn the_mrtd_follows_the_attributes() {
        let fw = synthetic_tdvf();
        let s = tdvf_sections(&fw).unwrap();
        let base = mrtd(&fw, &s).unwrap();
        let mut aug_added = s.clone();
        aug_added[4].attributes = 0;
        assert_ne!(mrtd(&fw, &aug_added).unwrap(), base, "PAGE_AUG pages are not added");
        let mut swapped = s;
        swapped.swap(2, 3);
        assert_ne!(mrtd(&fw, &swapped).unwrap(), base, "sections in the firmware's order");
    }

    #[test]
    fn what_is_not_a_tdvf_is_refused_with_its_reason() {
        let fw = synthetic_tdvf();
        let not_ovmf = vec![0u8; 0x1_0000];
        assert!(matches!(tdvf_sections(&not_ovmf), Err(LaunchError::Firmware(m)) if m.contains("not an OVMF")));
        assert!(matches!(tdvf_sections(&[0u8; 10]), Err(LaunchError::Firmware(_))));

        let mut no_tdx = fw.clone();
        let p = 0x1_0000 - 70;
        no_tdx[p - 16..p].copy_from_slice(&[0x11; 16]);
        assert!(matches!(tdvf_sections(&no_tdx), Err(LaunchError::Firmware(m)) if m.contains("no TDX metadata")));

        let mut bad_sig = fw.clone();
        bad_sig[0x1000] = b'X';
        assert!(matches!(tdvf_sections(&bad_sig), Err(LaunchError::Firmware(m)) if m.contains("TDVF")));

        let mut too_many = fw.clone();
        too_many[0x1000 + 12..0x1000 + 16].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(tdvf_sections(&too_many).is_err(), "a section count past the image");

        let mut zero_len = fw.clone();
        zero_len[0x1_0000 - 68..0x1_0000 - 66].copy_from_slice(&0u16.to_le_bytes());
        assert!(tdvf_sections(&zero_len).is_err(), "a zero-length entry would spin");

        let s = tdvf_sections(&fw).unwrap();
        let mut short_extend = s.clone();
        short_extend[0].raw_size = 0x4000;
        assert!(mrtd(&fw, &short_extend).is_err(), "MR_EXTEND with raw_size != memory_size");
        let mut outside = s.clone();
        outside[0].data_offset = 0xF000;
        assert!(mrtd(&fw, &outside).is_err(), "measured data past the image");
        let mut huge = s.clone();
        huge[4].memory_size = 1 << 40;
        assert!(mrtd(&fw, &huge).is_err(), "a hostile memory_size is capped");
        let mut unaligned = s;
        unaligned[2].address += 1;
        assert!(mrtd(&fw, &unaligned).is_err());
    }

    #[test]
    fn a_memory_that_cannot_be_the_tds_is_refused() {
        let s = tdvf_sections(&synthetic_tdvf()).unwrap();
        for bad in [0, 0x1000 + 1, 0x0080_A000] {
            assert!(matches!(td_hob_digest(&s, bad), Err(LaunchError::Memory(_))), "{bad:#x}");
        }
        let no_hob: Vec<TdvfSection> =
            s.iter().copied().filter(|x| x.section_type != SECTION_TD_HOB).collect();
        assert!(matches!(td_hob_digest(&no_hob, 8 << 30), Err(LaunchError::Firmware(_))));
    }

    /// The real firmware: Ubuntu 25.10's `/usr/share/ovmf/OVMF.fd` (ovmf
    /// 2025.02-8ubuntu3, sha256 a8135e3d…a72e), copied from the TDX host.
    ///
    /// ```text
    /// OCCAM_TDX_OVMF=/path/OVMF.fd cargo test -p occam-shared --lib -- --ignored tdx_launch
    /// ```
    #[test]
    #[ignore = "needs the TDX host's OVMF.fd in OCCAM_TDX_OVMF"]
    fn the_lab_firmware_gives_the_lab_mrtd_hob_and_cfv() {
        let path = std::env::var("OCCAM_TDX_OVMF").expect("OCCAM_TDX_OVMF");
        let fw = std::fs::read(path).expect("readable");
        let s = tdvf_sections(&fw).expect("a TDVF");
        assert_eq!(hex(&mrtd(&fw, &s).unwrap()), MRTD, "MRTD");
        assert_eq!(hex(&td_hob_digest(&s, 8 << 30).unwrap()), TD_HOB, "TD HOB for 8G");
        // The HGX B300 TD of 2026-10-22, 64G with the eight GPUs: the first
        // RTMR0 event of its CCEL (verifier-svc's fixture
        // intel/td-b300-20261022/ccel.bin), the same firmware (B300-19).
        assert_eq!(
            hex(&td_hob_digest(&s, 64 << 30).unwrap()),
            "519245d8b6b54b48b57143e6647d41e5e6f3b4ef10a73c95be4d9a9c0f54115b707e7af5e38f7be6852229b18573690d",
            "TD HOB for 64G, the B300 TD's"
        );
        assert_eq!(hex(&cfv_digest(&fw, &s).unwrap()), CFV, "CFV");
        let l = launch(&lab_inputs(&fw)).expect("measurable");
        assert_eq!(hex(&l.rtmr0), RTMR0, "RTMR0");
        assert_eq!(hex(&l.rtmr1), RTMR1, "RTMR1");
        assert_eq!(hex(&l.rtmr2), RTMR2, "RTMR2");
    }
}
