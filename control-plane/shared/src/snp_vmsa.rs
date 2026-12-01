//! The VMSA page: the initial register state of a SEV-SNP guest's vCPUs,
//! rebuilt byte for byte as QEMU hands it to the PSP.
//!
//! # Why this exists
//!
//! A SEV-SNP launch measurement is not only the image. After every page of
//! firmware has been imported, the hypervisor gives the PSP one 4096-byte
//! **VMSA** page per vCPU - the architectural register state the processor
//! will start from - and each of those is measured too, as page type 0x02 at
//! the fixed sentinel address. So an expected measurement cannot be computed
//! from an OVMF image alone: without these pages the chain stops one link
//! short and the number is wrong.
//!
//! [`crate::snp_launch_digest`] already knows how to fold a VMSA page into the
//! measurement - it is the caller of this module, and the guest-physical
//! address and the page type live there and only there. What was missing was
//! the 4096 bytes themselves. This module produces them, and nothing else: it
//! hashes nothing, reads no firmware and verifies nothing.
//!
//! # A wrong byte here is invisible
//!
//! Every mistake this file can make produces a perfectly well-formed 48-byte
//! digest. A field two bytes off, a `u32` where the structure wants a `u16`,
//! `rip` and `cs.base` transposed, a reserved run one byte short - each gives
//! a plausible measurement that simply never equals the one the PSP computed,
//! and the only symptom is an enclave that cannot enrol for no stated reason.
//! There is no negotiation here and no error message from the other side.
//!
//! That is why the layout below is transcribed literally from the reference
//! implementation (`sevsnpmeasure/vmsa.py`, IBM, Apache-2.0), which follows
//! AMD APM Vol 2 Table B-4 and the Linux kernel's `struct sev_es_save_area`,
//! and why every field carries its offset in its own name.
//!
//! # QEMU only, and deliberately so
//!
//! The reference implements several VMMs. **Only QEMU is implemented here.**
//! Its EC2 and GCE variants differ in segment flags, in `rdx`, in `mxcsr` and
//! in `g_pat`; its SVSM variant uses a completely different save area. None of
//! those is guessed at in this file, because a silently assumed VMM is exactly
//! the failure this module was written to avoid: it would produce a confident,
//! well-formed, wrong number. A caller measuring an EC2 or GCE guest needs
//! code that does not exist yet, not [`VmsaPages::qemu`].
//!
//! One sister since lot CH-1 (2026-12-01): [`VmsaPages::cloud_hypervisor`],
//! QEMU's page with `rdx` and the `gdtr`/`idtr` limits zero, the save area
//! of a guest Cloud Hypervisor v55.0 launches from buildigvm `58264592`'s
//! IGVM file. It is not a guess: it is the variant of
//! `deployment/snp/ch-snp-model.py` whose digest equalled two real reports.
//! The QEMU page keeps its bytes (its tests unchanged).
//!
//! # The layout
//!
//! `SevEsSaveArea`, packed, little-endian, exactly 4096 bytes. Each
//! `reserved_0xNNN` is named for the offset it occupies, and a test asserts
//! that the name and the offset agree.
//!
//! ```text
//! offset  size  field
//! 0x000     16  es          VmcbSeg: selector u16, attrib u16, limit u32, base u64
//! 0x010     16  cs
//! 0x020     16  ss
//! 0x030     16  ds
//! 0x040     16  fs
//! 0x050     16  gs
//! 0x060     16  gdtr
//! 0x070     16  ldtr
//! 0x080     16  idtr
//! 0x090     16  tr
//! 0x0a0      8  vmpl0_ssp
//! 0x0a8      8  vmpl1_ssp
//! 0x0b0      8  vmpl2_ssp
//! 0x0b8      8  vmpl3_ssp
//! 0x0c0      8  u_cet
//! 0x0c8      2  reserved_0xc8
//! 0x0ca      1  vmpl
//! 0x0cb      1  cpl
//! 0x0cc      4  reserved_0xcc
//! 0x0d0      8  efer
//! 0x0d8    104  reserved_0xd8
//! 0x140      8  xss
//! 0x148      8  cr4
//! 0x150      8  cr3
//! 0x158      8  cr0
//! 0x160      8  dr7
//! 0x168      8  dr6
//! 0x170      8  rflags
//! 0x178      8  rip
//! 0x180     32  dr0, dr1, dr2, dr3
//! 0x1a0     32  dr0_addr_mask, dr1_addr_mask, dr2_addr_mask, dr3_addr_mask
//! 0x1c0     24  reserved_0x1c0
//! 0x1d8      8  rsp
//! 0x1e0      8  s_cet
//! 0x1e8      8  ssp
//! 0x1f0      8  isst_addr
//! 0x1f8      8  rax
//! 0x200     40  star, lstar, cstar, sfmask, kernel_gs_base
//! 0x228     24  sysenter_cs, sysenter_esp, sysenter_eip
//! 0x240      8  cr2
//! 0x248     32  reserved_0x248
//! 0x268      8  g_pat
//! 0x270     40  dbgctrl, br_from, br_to, last_excp_from, last_excp_to
//! 0x298     80  reserved_0x298
//! 0x2e8      4  pkru
//! 0x2ec      4  tsc_aux
//! 0x2f0     24  reserved_0x2f0
//! 0x308      8  rcx
//! 0x310      8  rdx
//! 0x318      8  rbx
//! 0x320      8  reserved_0x320
//! 0x328     88  rbp, rsi, rdi, r8 .. r15
//! 0x380     16  reserved_0x380
//! 0x390      8  guest_exit_info_1
//! 0x398      8  guest_exit_info_2
//! 0x3a0      8  guest_exit_int_info
//! 0x3a8      8  guest_nrip
//! 0x3b0      8  sev_features
//! 0x3b8      8  vintr_ctrl
//! 0x3c0      8  guest_exit_code
//! 0x3c8      8  virtual_tom
//! 0x3d0      8  tlb_id
//! 0x3d8      8  pcpu_id
//! 0x3e0      8  event_inj
//! 0x3e8      8  xcr0
//! 0x3f0     16  reserved_0x3f0
//! 0x400      8  x87_dp
//! 0x408      4  mxcsr
//! 0x40c     12  x87_ftw, x87_fsw, x87_fcw, x87_fop, x87_ds, x87_cs  (u16 each)
//! 0x418      8  x87_rip
//! 0x420     80  fpreg_x87
//! 0x470    256  fpreg_xmm
//! 0x570    256  fpreg_ymm
//! 0x670   2448  manual_padding
//! ```
//!
//! # The one transposable pair
//!
//! The entry point is split: `cs.base` takes its **high** half
//! (`eip & 0xffff_0000`) and `rip` its **low** half (`eip & 0xffff`). That is
//! the reset behaviour of an x86 core, and it is the single easiest thing in
//! this structure to write the wrong way round - both halves are `u64` fields
//! holding a masked entry point, and swapping them compiles, runs, and
//! measures wrong. `the_entry_point_splits_high_into_cs_base_and_low_into_rip`
//! is the assertion that keeps it right.
//!
//! The bootstrap processor starts at [`BSP_EIP`]. Application processors start
//! at an entry point the **caller** supplies: it comes from OVMF's SEV-ES AP
//! reset vector, and this module does not read firmware, so it cannot derive
//! it and does not try.
//!
//! # No `unsafe`, so no `repr(C, packed)`
//!
//! The crate denies `unsafe_code`, and turning a packed struct into bytes
//! would need it. The page is therefore built by writing little-endian fields
//! into a zeroed `[u8; 4096]` at offsets spelled out as constants - which is
//! also the form in which a reader can check this file against Table B-4
//! without compiling anything.
//!
//! # This is a reimplementation, and its correctness is a measurement
//!
//! Nothing here has been checked against a page a real hypervisor built. The
//! deployment host is an EPYC 4244P with SEV-SNP unavailable, so these tests
//! can only show that the bytes land where this file says they do - never that
//! this file agrees with QEMU and the PSP. Correctness is established the way
//! [`crate::secret_wrap`]'s is: run `sev-snp-measure` over the same image on a
//! machine with real firmware, launch the guest, and require all three numbers
//! to be equal. Until that has been done, treat a whitelist entry computed
//! with this module as unverified, exactly as `CLAUDE.md` requires of every
//! claim about the hardware path.

use std::fmt;

/// Bytes in one VMSA page: one measured page per vCPU.
pub const VMSA_PAGE_LEN: usize = 4096;

/// Where the bootstrap processor starts: the x86 reset vector.
///
/// Not a parameter of [`VmsaPages::qemu`]. Every BSP starts here, and letting
/// a caller pass one is letting a caller be wrong.
pub const BSP_EIP: u64 = 0xffff_fff0;

/// Bytes in a `VmcbSeg`.
const SEG_LEN: usize = 16;

// Offsets of every field this module writes. The rest of the structure is
// zero, which is why it has no constant here; the layout table in the module
// header and the one in the tests carry the full list.
const OFF_ES: usize = 0x000;
const OFF_CS: usize = 0x010;
const OFF_SS: usize = 0x020;
const OFF_DS: usize = 0x030;
const OFF_FS: usize = 0x040;
const OFF_GS: usize = 0x050;
const OFF_GDTR: usize = 0x060;
const OFF_LDTR: usize = 0x070;
const OFF_IDTR: usize = 0x080;
const OFF_TR: usize = 0x090;
const OFF_EFER: usize = 0x0d0;
const OFF_CR4: usize = 0x148;
const OFF_CR0: usize = 0x158;
const OFF_DR7: usize = 0x160;
const OFF_DR6: usize = 0x168;
const OFF_RFLAGS: usize = 0x170;
const OFF_RIP: usize = 0x178;
const OFF_G_PAT: usize = 0x268;
const OFF_RDX: usize = 0x310;
const OFF_SEV_FEATURES: usize = 0x3b0;
const OFF_XCR0: usize = 0x3e8;
const OFF_MXCSR: usize = 0x408;
const OFF_X87_FCW: usize = 0x410;

/// The reset value of the PAT MSR, AMD APM Vol 2 A.3.
const G_PAT: u64 = 0x0007_0406_0007_0406;

/// Attribute bits of `cs` for a QEMU guest.
const CS_FLAGS: u16 = 0x9b;

/// Attribute bits of `ss` for a QEMU guest.
const SS_FLAGS: u16 = 0x93;

/// Attribute bits of `tr` for a QEMU guest.
const TR_FLAGS: u16 = 0x8b;

/// Attribute bits shared by `es`, `ds`, `fs` and `gs`.
const DATA_FLAGS: u16 = 0x93;

/// Attribute bits of `ldtr`.
const LDTR_FLAGS: u16 = 0x82;

/// The limit every segment, and every descriptor table, is given at reset.
const SEG_LIMIT: u32 = 0xffff;

/// The `cs` selector at reset.
const CS_SELECTOR: u16 = 0xf000;

/// `efer` as KVM leaves it: `EFER_SVME`, and nothing else.
const EFER_SVME: u64 = 0x1000;

/// `cr4` as KVM leaves it: `X86_CR4_MCE`, and nothing else.
const CR4_MCE: u64 = 0x40;

/// `cr0` at reset.
const CR0_RESET: u64 = 0x10;

/// `dr7` at reset.
const DR7_RESET: u64 = 0x400;

/// `dr6` at reset.
const DR6_RESET: u64 = 0xffff_0ff0;

/// `rflags` at reset: bit 1, which is always set.
const RFLAGS_RESET: u64 = 0x2;

/// `xcr0` at reset: x87 state enabled.
const XCR0_RESET: u64 = 0x1;

/// `mxcsr` at reset.
const MXCSR_RESET: u32 = 0x1f80;

/// The x87 control word at reset.
const X87_FCW_RESET: u16 = 0x37f;

/// The half of an entry point that goes into `cs.base`.
const EIP_HIGH_MASK: u64 = 0xffff_0000;

/// The half of an entry point that goes into `rip`.
const EIP_LOW_MASK: u64 = 0xffff;

/// QEMU CPU model names, and the family, model and stepping each stands for.
///
/// Read from the `builtin_x86_defs` entries these names come from. The
/// versioned aliases are listed one by one rather than matched by prefix: a
/// prefix match would silently accept `EPYC-Rome-v9`, a model that may one day
/// exist with a different stepping, and answer with a confident wrong
/// signature.
const CPU_MODELS: &[(&str, u32, u32, u32)] = &[
    ("EPYC", 23, 1, 2),
    ("EPYC-v1", 23, 1, 2),
    ("EPYC-v2", 23, 1, 2),
    ("EPYC-IBPB", 23, 1, 2),
    ("EPYC-v3", 23, 1, 2),
    ("EPYC-v4", 23, 1, 2),
    ("EPYC-Rome", 23, 49, 0),
    ("EPYC-Rome-v1", 23, 49, 0),
    ("EPYC-Rome-v2", 23, 49, 0),
    ("EPYC-Rome-v3", 23, 49, 0),
    ("EPYC-Milan", 25, 1, 1),
    ("EPYC-Milan-v1", 25, 1, 1),
    ("EPYC-Milan-v2", 25, 1, 1),
    ("EPYC-Genoa", 25, 17, 0),
    ("EPYC-Genoa-v1", 25, 17, 0),
    ("EPYC-Turin", 26, 0, 0),
];

/// What a caller can get wrong.
///
/// Errors rather than panics: the entry point and the CPU signature arrive
/// from a customer's launch description, and a panic in a request handler is a
/// denial of service with extra steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmsaError {
    /// An entry point that does not fit in the 32-bit `EIP` register.
    ///
    /// Refused rather than masked. The reference implementation masks, because
    /// in Python every integer is arbitrarily wide and the mask is what makes
    /// it a register; here a value above 4 GiB can only be a caller that has
    /// confused a guest-physical address with a reset vector, and masking it
    /// would hand back a page built from the low 32 bits - a wrong measurement
    /// that looks exactly like a right one.
    EntryPointOutOfRange {
        /// The entry point that was offered.
        eip: u64,
    },

    /// A field whose offset and width do not lie inside the page.
    ///
    /// Unreachable with the offsets as written, and checked anyway because the
    /// alternative is an indexing panic: this is what the bounds check has to
    /// return when it fails, not a condition a caller can provoke. It becomes
    /// reachable the moment somebody edits an offset, which is exactly when a
    /// loud failure is worth more than a truncated page.
    FieldOutsidePage {
        /// Name of the field, as the layout table spells it.
        field: &'static str,
        /// Offset the field would have been written at.
        offset: usize,
        /// Width of the field, in bytes.
        len: usize,
    },
}

impl fmt::Display for VmsaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EntryPointOutOfRange { eip } => write!(
                f,
                "entry point {eip:#x} does not fit in the 32-bit EIP \
                 register; an AP entry point comes from OVMF's SEV-ES reset \
                 vector and is always below 4 GiB"
            ),
            Self::FieldOutsidePage { field, offset, len } => write!(
                f,
                "field {field} is {len} bytes at offset {offset:#x}, which \
                 does not fit in a {VMSA_PAGE_LEN}-byte VMSA page"
            ),
        }
    }
}

impl std::error::Error for VmsaError {}

/// The CPU signature for a family, model and stepping.
///
/// The packing AMD's CPUID Specification (publication #25481) gives for
/// `CPUID Fn0000_0001_EAX`: an extended family in bits 20..28, an extended
/// model in bits 16..20, the base family in bits 8..12, the base model in bits
/// 4..8 and the stepping in bits 0..4 - with the base family pinned to `0xf`
/// and the remainder carried in the extended field whenever the family is
/// above `0xf`.
///
/// **Returns a `u32`**, because that is the width of the register it names.
/// [`VmsaPages::qemu`] takes `vcpu_sig` as a `u64` because `rdx` is a 64-bit
/// field of the save area, so a caller writes `u64::from(cpu_sig(..))`. The
/// widening is the caller's, deliberately, so that the 32-bit shape of the
/// value stays visible at the call site.
///
/// Inputs wider than their fields are masked exactly as the reference masks
/// them rather than refused: this is a packing function, reached from
/// [`cpu_sig_for_model`] and from callers who already hold a family, model and
/// stepping.
///
/// The reference for its two other copies (2026-11-26, NOVA-IMG): the SDK's
/// `occam.image.vcpu_sig` and `os_vcpu_sig_line` of
/// `deployment/snp/occam-snp.sh`, whose tests hold them to (26, 2, 1) =
/// 0x00B0_0F21, (23, 1, 2) = 0x0080_0F12 and (25, 17, 0) = 0x00A1_0F10, the
/// first two also asserted against this function by api-gw's
/// `the_vcpu_signature_is_a_model_or_the_signature_itself_never_both`.
#[must_use]
pub const fn cpu_sig(family: u32, model: u32, stepping: u32) -> u32 {
    let (family_low, family_high) = if family > 0xf {
        // Guarded, so the subtraction cannot wrap; `saturating_sub` says so to
        // the compiler as well as to the reader.
        (0xf, family.saturating_sub(0x0f) & 0xff)
    } else {
        (family, 0)
    };
    let model_low = model & 0xf;
    let model_high = (model >> 4) & 0xf;
    let stepping_low = stepping & 0xf;

    (family_high << 20) | (model_high << 16) | (family_low << 8) | (model_low << 4) | stepping_low
}

/// The CPU signature QEMU gives a guest launched with `-cpu <name>`.
///
/// `None` for a name this table does not carry, and that is the right answer:
/// a guessed signature lands in `rdx`, changes the VMSA page, changes the
/// measurement, and is wrong in a way nothing downstream can detect - the
/// report verifies, the digest is well formed, and it matches no whitelist
/// entry. A caller that gets `None` has to find out what the guest was really
/// launched with, not fall back to a default.
///
/// Matching is exact, case included, because that is how QEMU matches the
/// argument.
#[must_use]
pub fn cpu_sig_for_model(name: &str) -> Option<u32> {
    CPU_MODELS
        .iter()
        .find(|(model_name, _, _, _)| *model_name == name)
        .map(|(_, family, model, stepping)| cpu_sig(*family, *model, *stepping))
}

/// One VMCB segment register, as the save area stores it.
#[derive(Debug, Clone, Copy)]
struct VmcbSeg {
    /// Segment selector.
    selector: u16,
    /// Attribute bits.
    attrib: u16,
    /// Segment limit.
    limit: u32,
    /// Segment base address.
    base: u64,
}

/// A save area under construction: 4096 zero bytes, written field by field.
struct Page([u8; VMSA_PAGE_LEN]);

impl Page {
    /// A page of zeroes. Every field the QEMU save area does not name keeps
    /// this value, which is what makes "not written" and "zero" the same
    /// statement.
    const fn zeroed() -> Self {
        Self([0_u8; VMSA_PAGE_LEN])
    }

    /// Write `bytes` at `offset`, or report that they do not fit.
    ///
    /// The only place this module touches the buffer. Bounds-checked without
    /// indexing, so there is no slice expression here that can panic.
    fn put(&mut self, offset: usize, field: &'static str, bytes: &[u8]) -> Result<(), VmsaError> {
        let outside = VmsaError::FieldOutsidePage {
            field,
            offset,
            len: bytes.len(),
        };
        let end = offset.checked_add(bytes.len()).ok_or(outside)?;
        let slot = self.0.get_mut(offset..end).ok_or(outside)?;
        slot.copy_from_slice(bytes);
        Ok(())
    }

    /// Write a little-endian `u16`.
    fn put_u16(&mut self, offset: usize, field: &'static str, value: u16) -> Result<(), VmsaError> {
        self.put(offset, field, &value.to_le_bytes())
    }

    /// Write a little-endian `u32`.
    fn put_u32(&mut self, offset: usize, field: &'static str, value: u32) -> Result<(), VmsaError> {
        self.put(offset, field, &value.to_le_bytes())
    }

    /// Write a little-endian `u64`.
    fn put_u64(&mut self, offset: usize, field: &'static str, value: u64) -> Result<(), VmsaError> {
        self.put(offset, field, &value.to_le_bytes())
    }

    /// Write one 16-byte segment: selector, attributes, limit, base.
    fn put_seg(
        &mut self,
        offset: usize,
        field: &'static str,
        seg: VmcbSeg,
    ) -> Result<(), VmsaError> {
        let mut bytes = [0_u8; SEG_LEN];
        bytes[0..2].copy_from_slice(&seg.selector.to_le_bytes());
        bytes[2..4].copy_from_slice(&seg.attrib.to_le_bytes());
        bytes[4..8].copy_from_slice(&seg.limit.to_le_bytes());
        bytes[8..16].copy_from_slice(&seg.base.to_le_bytes());
        self.put(offset, field, &bytes)
    }

    /// The finished 4096 bytes.
    const fn into_bytes(self) -> [u8; VMSA_PAGE_LEN] {
        self.0
    }
}

/// The ten segment and descriptor-table registers.
///
/// `cs.base` is the only one that depends on the entry point, and it takes the
/// **high** half of it. `table_limit` is the limit of `gdtr` and `idtr`:
/// [`SEG_LIMIT`] for QEMU, 0 for a Cloud Hypervisor launch
/// ([`CH_DESCRIPTOR_TABLE_LIMIT`]).
fn write_segments(page: &mut Page, eip: u64, table_limit: u32) -> Result<(), VmsaError> {
    let data_seg = VmcbSeg {
        selector: 0,
        attrib: DATA_FLAGS,
        limit: SEG_LIMIT,
        base: 0,
    };
    let descriptor_table = VmcbSeg {
        selector: 0,
        attrib: 0,
        limit: table_limit,
        base: 0,
    };

    page.put_seg(OFF_ES, "es", data_seg)?;
    page.put_seg(
        OFF_CS,
        "cs",
        VmcbSeg {
            selector: CS_SELECTOR,
            attrib: CS_FLAGS,
            limit: SEG_LIMIT,
            base: eip & EIP_HIGH_MASK,
        },
    )?;
    page.put_seg(
        OFF_SS,
        "ss",
        VmcbSeg {
            selector: 0,
            attrib: SS_FLAGS,
            limit: SEG_LIMIT,
            base: 0,
        },
    )?;
    page.put_seg(OFF_DS, "ds", data_seg)?;
    page.put_seg(OFF_FS, "fs", data_seg)?;
    page.put_seg(OFF_GS, "gs", data_seg)?;
    page.put_seg(OFF_GDTR, "gdtr", descriptor_table)?;
    page.put_seg(
        OFF_LDTR,
        "ldtr",
        VmcbSeg {
            selector: 0,
            attrib: LDTR_FLAGS,
            limit: SEG_LIMIT,
            base: 0,
        },
    )?;
    page.put_seg(OFF_IDTR, "idtr", descriptor_table)?;
    page.put_seg(
        OFF_TR,
        "tr",
        VmcbSeg {
            selector: 0,
            attrib: TR_FLAGS,
            limit: SEG_LIMIT,
            base: 0,
        },
    )
}

/// The control and system registers, and the two values that come from the
/// caller.
///
/// `rip` is the only one that depends on the entry point, and it takes the
/// **low** half of it.
fn write_control_state(
    page: &mut Page,
    eip: u64,
    sev_features: u64,
    vcpu_sig: u64,
) -> Result<(), VmsaError> {
    page.put_u64(OFF_EFER, "efer", EFER_SVME)?;
    page.put_u64(OFF_CR4, "cr4", CR4_MCE)?;
    page.put_u64(OFF_CR0, "cr0", CR0_RESET)?;
    page.put_u64(OFF_DR7, "dr7", DR7_RESET)?;
    page.put_u64(OFF_DR6, "dr6", DR6_RESET)?;
    page.put_u64(OFF_RFLAGS, "rflags", RFLAGS_RESET)?;
    page.put_u64(OFF_RIP, "rip", eip & EIP_LOW_MASK)?;
    page.put_u64(OFF_G_PAT, "g_pat", G_PAT)?;
    page.put_u64(OFF_RDX, "rdx", vcpu_sig)?;
    page.put_u64(OFF_SEV_FEATURES, "sev_features", sev_features)?;
    page.put_u64(OFF_XCR0, "xcr0", XCR0_RESET)
}

/// The two floating-point control words. Everything else in the FP area is
/// zero.
fn write_floating_point(page: &mut Page) -> Result<(), VmsaError> {
    page.put_u32(OFF_MXCSR, "mxcsr", MXCSR_RESET)?;
    page.put_u16(OFF_X87_FCW, "x87_fcw", X87_FCW_RESET)
}

/// Build one save area for a vCPU entering at `eip`: QEMU's with `rdx` and
/// the `gdtr`/`idtr` limit as given. [`VmsaPages::qemu`] passes the CPU
/// signature and [`SEG_LIMIT`], so its bytes are the ones this function built
/// before the Cloud Hypervisor sister existed.
fn save_area(
    eip: u64,
    sev_features: u64,
    rdx: u64,
    table_limit: u32,
) -> Result<[u8; VMSA_PAGE_LEN], VmsaError> {
    let mut page = Page::zeroed();
    write_segments(&mut page, eip, table_limit)?;
    write_control_state(&mut page, eip, sev_features, rdx)?;
    write_floating_point(&mut page)?;
    Ok(page.into_bytes())
}

/// `rdx` of every vCPU of a Cloud Hypervisor launch: 0.
///
/// buildigvm `58264592` never sets it in the IGVM file's VMSA (`src/vmsa.rs`
/// 15-76), and Cloud Hypervisor v55.0 hands KVM the file's value
/// (`hypervisor/src/kvm/mod.rs` 3394-3460). So no CPU signature enters this
/// launch's measurement.
pub const CH_RDX: u64 = 0;

/// The `gdtr` and `idtr` limit of a Cloud Hypervisor launch: 0, for the same
/// reason as [`CH_RDX`].
pub const CH_DESCRIPTOR_TABLE_LIMIT: u32 = 0;

/// The VMSA pages of a guest, serialised and ready to be measured.
///
/// Two pages are held, not one per vCPU: every application processor of a
/// guest starts from the same entry point in the same state, so their save
/// areas are byte-identical and storing `n` copies of 4 KiB would buy nothing.
/// [`VmsaPages::pages`] hands the same AP page out as many times as asked.
///
/// The vCPU count is therefore **not** a property of this value - it belongs to
/// the measurement, where each page is folded in once per processor. Feed
/// [`VmsaPages::pages`] to
/// [`crate::snp_launch_digest::LaunchDigest::update_vmsa_page`] and the count
/// enters the digest there, once, in one place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmsaPages {
    /// The bootstrap processor's save area: entry point [`BSP_EIP`].
    bsp: [u8; VMSA_PAGE_LEN],
    /// Every application processor's save area: the caller's AP entry point.
    ap: [u8; VMSA_PAGE_LEN],
}

impl VmsaPages {
    /// Build the save areas a QEMU guest is launched with.
    ///
    /// `ap_eip` is the application processors' entry point, which comes from
    /// OVMF's SEV-ES AP reset vector - this module does not read firmware, so
    /// the caller supplies it. The bootstrap processor's is [`BSP_EIP`] and is
    /// not a parameter.
    ///
    /// `sev_features` is the value the hypervisor puts in the `SEV_FEATURES`
    /// field, and it is part of the measurement: a guest launched with a
    /// different feature set measures differently.
    ///
    /// `vcpu_sig` is the CPU signature that lands in `rdx` - see
    /// [`cpu_sig_for_model`] for the value QEMU's `-cpu <name>` implies, and
    /// [`cpu_sig`] when the family, model and stepping are already known. It is
    /// a `u64` here because `rdx` is a 64-bit field; both of those functions
    /// return a `u32`, so a call site reads
    /// `u64::from(cpu_sig_for_model("EPYC-v4").ok_or(..)?)` and the widening is
    /// visible.
    ///
    /// **QEMU only.** See the module header: the EC2, GCE and SVSM variants of
    /// the reference implementation are deliberately absent rather than
    /// approximated.
    ///
    /// # Errors
    ///
    /// [`VmsaError::EntryPointOutOfRange`] if `ap_eip` does not fit in 32 bits.
    /// [`VmsaError::FieldOutsidePage`] cannot be produced by any input; it
    /// exists so that the bounds check on every field write has something to
    /// return other than a panic.
    pub fn qemu(ap_eip: u64, sev_features: u64, vcpu_sig: u64) -> Result<Self, VmsaError> {
        if ap_eip > u64::from(u32::MAX) {
            return Err(VmsaError::EntryPointOutOfRange { eip: ap_eip });
        }
        Ok(Self {
            bsp: save_area(BSP_EIP, sev_features, vcpu_sig, SEG_LIMIT)?,
            ap: save_area(ap_eip, sev_features, vcpu_sig, SEG_LIMIT)?,
        })
    }

    /// Build the save areas of a guest Cloud Hypervisor v55.0 launches from
    /// an IGVM file buildigvm `58264592` made (lot CH-1): QEMU's save area
    /// with `rdx` [`CH_RDX`] and the `gdtr`/`idtr` limit
    /// [`CH_DESCRIPTOR_TABLE_LIMIT`], every other byte the same.
    ///
    /// Not a reading of KVM's own projection (`sev_es_sync_vmsa`), which was
    /// never dumped: these are the bytes of `deployment/snp/ch-snp-model.py`,
    /// whose launch digest equalled two reports of the reference SEV-SNP host
    /// on 2026-12-01 (the one variant of 48 that did). There is no CPU
    /// signature parameter: none enters this launch's measurement.
    ///
    /// # Errors
    ///
    /// As [`VmsaPages::qemu`].
    pub fn cloud_hypervisor(ap_eip: u64, sev_features: u64) -> Result<Self, VmsaError> {
        if ap_eip > u64::from(u32::MAX) {
            return Err(VmsaError::EntryPointOutOfRange { eip: ap_eip });
        }
        Ok(Self {
            bsp: save_area(BSP_EIP, sev_features, CH_RDX, CH_DESCRIPTOR_TABLE_LIMIT)?,
            ap: save_area(ap_eip, sev_features, CH_RDX, CH_DESCRIPTOR_TABLE_LIMIT)?,
        })
    }

    /// The page for vCPU `index`: 0 is the bootstrap processor, the rest are
    /// APs.
    ///
    /// Total, and deliberately so: there is no index "beyond what was built",
    /// because every processor after the first has the same save area. An
    /// out-of-range index cannot exist, so there is no error to return and no
    /// panic to reach.
    #[must_use]
    pub const fn page(&self, index: usize) -> &[u8; VMSA_PAGE_LEN] {
        if index == 0 {
            &self.bsp
        } else {
            &self.ap
        }
    }

    /// Every page for `vcpus` processors, in order.
    ///
    /// The bootstrap processor first, then `vcpus - 1` identical AP pages. The
    /// order matters: the measurement chains them, so a guest whose pages are
    /// folded in a different order is a different guest.
    ///
    /// `vcpus` of 0 yields nothing and therefore measures nothing - a guest
    /// with no processors is not a shape this module has an opinion about.
    pub fn pages(&self, vcpus: usize) -> impl Iterator<Item = &[u8; VMSA_PAGE_LEN]> + '_ {
        (0..vcpus).map(|index| self.page(index))
    }
}

#[cfg(test)]
mod tests {
    use super::{cpu_sig, cpu_sig_for_model, VmsaError, VmsaPages, BSP_EIP, VMSA_PAGE_LEN};

    /// The whole structure, transcribed independently of the module: name,
    /// offset, width. Literals throughout - a wrong constant in the module must
    /// not be able to pass both sides of an assertion.
    const LAYOUT: &[(&str, usize, usize)] = &[
        ("es", 0x000, 16),
        ("cs", 0x010, 16),
        ("ss", 0x020, 16),
        ("ds", 0x030, 16),
        ("fs", 0x040, 16),
        ("gs", 0x050, 16),
        ("gdtr", 0x060, 16),
        ("ldtr", 0x070, 16),
        ("idtr", 0x080, 16),
        ("tr", 0x090, 16),
        ("vmpl0_ssp", 0x0a0, 8),
        ("vmpl1_ssp", 0x0a8, 8),
        ("vmpl2_ssp", 0x0b0, 8),
        ("vmpl3_ssp", 0x0b8, 8),
        ("u_cet", 0x0c0, 8),
        ("reserved_0xc8", 0x0c8, 2),
        ("vmpl", 0x0ca, 1),
        ("cpl", 0x0cb, 1),
        ("reserved_0xcc", 0x0cc, 4),
        ("efer", 0x0d0, 8),
        ("reserved_0xd8", 0x0d8, 104),
        ("xss", 0x140, 8),
        ("cr4", 0x148, 8),
        ("cr3", 0x150, 8),
        ("cr0", 0x158, 8),
        ("dr7", 0x160, 8),
        ("dr6", 0x168, 8),
        ("rflags", 0x170, 8),
        ("rip", 0x178, 8),
        ("dr0", 0x180, 8),
        ("dr1", 0x188, 8),
        ("dr2", 0x190, 8),
        ("dr3", 0x198, 8),
        ("dr0_addr_mask", 0x1a0, 8),
        ("dr1_addr_mask", 0x1a8, 8),
        ("dr2_addr_mask", 0x1b0, 8),
        ("dr3_addr_mask", 0x1b8, 8),
        ("reserved_0x1c0", 0x1c0, 24),
        ("rsp", 0x1d8, 8),
        ("s_cet", 0x1e0, 8),
        ("ssp", 0x1e8, 8),
        ("isst_addr", 0x1f0, 8),
        ("rax", 0x1f8, 8),
        ("star", 0x200, 8),
        ("lstar", 0x208, 8),
        ("cstar", 0x210, 8),
        ("sfmask", 0x218, 8),
        ("kernel_gs_base", 0x220, 8),
        ("sysenter_cs", 0x228, 8),
        ("sysenter_esp", 0x230, 8),
        ("sysenter_eip", 0x238, 8),
        ("cr2", 0x240, 8),
        ("reserved_0x248", 0x248, 32),
        ("g_pat", 0x268, 8),
        ("dbgctrl", 0x270, 8),
        ("br_from", 0x278, 8),
        ("br_to", 0x280, 8),
        ("last_excp_from", 0x288, 8),
        ("last_excp_to", 0x290, 8),
        ("reserved_0x298", 0x298, 80),
        ("pkru", 0x2e8, 4),
        ("tsc_aux", 0x2ec, 4),
        ("reserved_0x2f0", 0x2f0, 24),
        ("rcx", 0x308, 8),
        ("rdx", 0x310, 8),
        ("rbx", 0x318, 8),
        ("reserved_0x320", 0x320, 8),
        ("rbp", 0x328, 8),
        ("rsi", 0x330, 8),
        ("rdi", 0x338, 8),
        ("r8", 0x340, 8),
        ("r9", 0x348, 8),
        ("r10", 0x350, 8),
        ("r11", 0x358, 8),
        ("r12", 0x360, 8),
        ("r13", 0x368, 8),
        ("r14", 0x370, 8),
        ("r15", 0x378, 8),
        ("reserved_0x380", 0x380, 16),
        ("guest_exit_info_1", 0x390, 8),
        ("guest_exit_info_2", 0x398, 8),
        ("guest_exit_int_info", 0x3a0, 8),
        ("guest_nrip", 0x3a8, 8),
        ("sev_features", 0x3b0, 8),
        ("vintr_ctrl", 0x3b8, 8),
        ("guest_exit_code", 0x3c0, 8),
        ("virtual_tom", 0x3c8, 8),
        ("tlb_id", 0x3d0, 8),
        ("pcpu_id", 0x3d8, 8),
        ("event_inj", 0x3e0, 8),
        ("xcr0", 0x3e8, 8),
        ("reserved_0x3f0", 0x3f0, 16),
        ("x87_dp", 0x400, 8),
        ("mxcsr", 0x408, 4),
        ("x87_ftw", 0x40c, 2),
        ("x87_fsw", 0x40e, 2),
        ("x87_fcw", 0x410, 2),
        ("x87_fop", 0x412, 2),
        ("x87_ds", 0x414, 2),
        ("x87_cs", 0x416, 2),
        ("x87_rip", 0x418, 8),
        ("fpreg_x87", 0x420, 80),
        ("fpreg_xmm", 0x470, 256),
        ("fpreg_ymm", 0x570, 256),
        ("manual_padding", 0x670, 2448),
    ];

    /// Every extent of a QEMU page that is not zero, from literals: offset and
    /// width. Used to walk the gaps.
    const NONZERO: &[(usize, usize)] = &[
        (0x000, 16), // es
        (0x010, 16), // cs
        (0x020, 16), // ss
        (0x030, 16), // ds
        (0x040, 16), // fs
        (0x050, 16), // gs
        (0x060, 16), // gdtr
        (0x070, 16), // ldtr
        (0x080, 16), // idtr
        (0x090, 16), // tr
        (0x0d0, 8),  // efer
        (0x148, 8),  // cr4
        (0x158, 8),  // cr0
        (0x160, 8),  // dr7
        (0x168, 8),  // dr6
        (0x170, 8),  // rflags
        (0x178, 8),  // rip
        (0x268, 8),  // g_pat
        (0x310, 8),  // rdx
        (0x3b0, 8),  // sev_features
        (0x3e8, 8),  // xcr0
        (0x408, 4),  // mxcsr
        (0x410, 2),  // x87_fcw
    ];

    /// An AP entry point whose two halves are distinct and non-zero.
    const AP_EIP: u64 = 0xdead_beef;

    /// A feature word with a different byte in every position, so a
    /// transposition cannot look like a match.
    const SEV_FEATURES: u64 = 0x0123_4567_89ab_cdef;

    /// The signature of EPYC-v4, the model the lab boots.
    const VCPU_SIG: u64 = 0x0080_0f12;

    fn sample() -> VmsaPages {
        VmsaPages::qemu(AP_EIP, SEV_FEATURES, VCPU_SIG).expect("a 32-bit AP entry point")
    }

    fn put(page: &mut [u8], offset: usize, bytes: &[u8]) {
        page[offset..offset + bytes.len()].copy_from_slice(bytes);
    }

    /// The expected QEMU save area, assembled from literal bytes rather than
    /// from the module's constants or its writer.
    fn expected_page(eip: u64, sev_features: u64, vcpu_sig: u64) -> Vec<u8> {
        let mut page = vec![0_u8; 4096];

        // Ten segments, each: selector u16, attrib u16, limit u32, base u64.
        // es, ss, ds, fs, gs: selector 0, attrib 0x93, limit 0xffff, base 0.
        let data_seg = [
            0x00, 0x00, 0x93, 0x00, 0xff, 0xff, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        put(&mut page, 0x000, &data_seg);
        put(&mut page, 0x020, &data_seg);
        put(&mut page, 0x030, &data_seg);
        put(&mut page, 0x040, &data_seg);
        put(&mut page, 0x050, &data_seg);

        // cs: selector 0xf000, attrib 0x9b, limit 0xffff, base = high half.
        put(
            &mut page,
            0x010,
            &[0x00, 0xf0, 0x9b, 0x00, 0xff, 0xff, 0x00, 0x00],
        );
        put(&mut page, 0x018, &(eip & 0xffff_0000).to_le_bytes());

        // gdtr and idtr: attrib 0, limit 0xffff.
        let descriptor_table = [
            0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        put(&mut page, 0x060, &descriptor_table);
        put(&mut page, 0x080, &descriptor_table);

        // ldtr: attrib 0x82. tr: attrib 0x8b.
        put(
            &mut page,
            0x070,
            &[0x00, 0x00, 0x82, 0x00, 0xff, 0xff, 0x00, 0x00],
        );
        put(
            &mut page,
            0x090,
            &[0x00, 0x00, 0x8b, 0x00, 0xff, 0xff, 0x00, 0x00],
        );

        put(&mut page, 0x0d0, &[0x00, 0x10, 0, 0, 0, 0, 0, 0]); // efer 0x1000
        put(&mut page, 0x148, &[0x40, 0, 0, 0, 0, 0, 0, 0]); // cr4 0x40
        put(&mut page, 0x158, &[0x10, 0, 0, 0, 0, 0, 0, 0]); // cr0 0x10
        put(&mut page, 0x160, &[0x00, 0x04, 0, 0, 0, 0, 0, 0]); // dr7 0x400
        put(&mut page, 0x168, &[0xf0, 0x0f, 0xff, 0xff, 0, 0, 0, 0]); // dr6
        put(&mut page, 0x170, &[0x02, 0, 0, 0, 0, 0, 0, 0]); // rflags 0x2
        put(&mut page, 0x178, &(eip & 0xffff).to_le_bytes()); // rip, low half

        // g_pat 0x0007_0406_0007_0406
        put(
            &mut page,
            0x268,
            &[0x06, 0x04, 0x07, 0x00, 0x06, 0x04, 0x07, 0x00],
        );

        put(&mut page, 0x310, &vcpu_sig.to_le_bytes()); // rdx
        put(&mut page, 0x3b0, &sev_features.to_le_bytes()); // sev_features
        put(&mut page, 0x3e8, &[0x01, 0, 0, 0, 0, 0, 0, 0]); // xcr0 0x1
        put(&mut page, 0x408, &[0x80, 0x1f, 0x00, 0x00]); // mxcsr 0x1f80
        put(&mut page, 0x410, &[0x7f, 0x03]); // x87_fcw 0x37f

        page
    }

    /// Compare and say *where*: a 4096-byte `assert_eq!` failure is unreadable,
    /// and the offset is the whole diagnosis.
    fn assert_same_page(actual: &[u8], expected: &[u8], what: &str) {
        assert_eq!(actual.len(), expected.len(), "{what}: length");
        let first = actual.iter().zip(expected.iter()).position(|(a, b)| a != b);
        if let Some(at) = first {
            panic!(
                "{what}: first difference at offset {at:#05x}: {:#04x} where \
                 {:#04x} was expected",
                actual[at], expected[at]
            );
        }
    }

    #[test]
    fn a_save_area_is_exactly_four_thousand_and_ninety_six_bytes() {
        // Asserted on the bytes that get measured, not on the constant: the
        // failure this catches is a page the writer never filled out, and a
        // constant cannot notice that.
        let pages = sample();
        assert_eq!(pages.page(0).len(), 4096);
        assert_eq!(pages.page(1).len(), 4096);
        assert_eq!(VMSA_PAGE_LEN, 4096);
    }

    #[test]
    fn the_layout_tiles_the_page_with_no_gaps_and_no_overlaps() {
        // The transcription in LAYOUT is what every other offset assertion in
        // this file rests on, so it is checked first: each field must begin
        // exactly where the previous one ended, and the last must end at 4096.
        let mut cursor = 0_usize;
        for (name, offset, len) in LAYOUT {
            assert_eq!(
                *offset, cursor,
                "{name} should begin at {cursor:#05x}, the layout says {offset:#05x}"
            );
            cursor += len;
        }
        assert_eq!(cursor, 4096, "the save area is 4096 bytes and no more");
    }

    #[test]
    fn every_reserved_field_begins_at_the_offset_its_name_states() {
        // reserved_0xc8 sits at 0xc8, and so on. The names are the assertion;
        // this test is what makes them one.
        let mut checked = 0_usize;
        for (name, offset, _) in LAYOUT {
            if let Some(hex) = name.strip_prefix("reserved_0x") {
                let stated = usize::from_str_radix(hex, 16).expect("a hex offset in the name");
                assert_eq!(stated, *offset, "{name} does not sit at {stated:#05x}");
                checked += 1;
            }
        }
        assert_eq!(
            checked, 10,
            "there are ten reserved_0xNNN fields; a loop that checked none of \
             them would otherwise pass this test"
        );

        // Spelled out for the two the module header calls out by name.
        assert!(LAYOUT.contains(&("reserved_0x3f0", 0x3f0, 16)));
        assert!(LAYOUT.contains(&("manual_padding", 0x670, 2448)));
    }

    #[test]
    fn a_qemu_bsp_page_is_exactly_these_bytes() {
        // The whole module in one assertion, against a page assembled from
        // literal bytes. This is the test that fails if the layout here drifts
        // from the reference - the only failure that matters and the one no
        // other test in this file can see.
        let pages = sample();
        assert_same_page(
            pages.page(0),
            &expected_page(0xffff_fff0, SEV_FEATURES, VCPU_SIG),
            "bsp",
        );
    }

    #[test]
    fn a_qemu_ap_page_is_exactly_these_bytes() {
        let pages = sample();
        assert_same_page(
            pages.page(1),
            &expected_page(AP_EIP, SEV_FEATURES, VCPU_SIG),
            "ap",
        );
    }

    #[test]
    fn the_entry_point_splits_high_into_cs_base_and_low_into_rip() {
        // Halves that are distinct, non-zero, and not each other's reverse, so
        // a transposition cannot pass. cs.base is at 0x010 + 8; rip at 0x178.
        let eip = 0x1234_abcd_u64;
        let pages = VmsaPages::qemu(eip, 0, 0).expect("a 32-bit AP entry point");
        let ap = pages.page(1);

        assert_eq!(
            &ap[0x018..0x020],
            &[0x00, 0x00, 0x34, 0x12, 0x00, 0x00, 0x00, 0x00],
            "cs.base takes the HIGH half: 0x1234_0000, little-endian"
        );
        assert_eq!(
            &ap[0x178..0x180],
            &[0xcd, 0xab, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            "rip takes the LOW half: 0xabcd, little-endian"
        );
    }

    #[test]
    fn the_bootstrap_processor_starts_at_the_reset_vector() {
        let pages = sample();
        let bsp = pages.page(0);
        assert_eq!(BSP_EIP, 0xffff_fff0);
        assert_eq!(
            &bsp[0x018..0x020],
            &[0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00],
            "cs.base = 0xffff_0000"
        );
        assert_eq!(
            &bsp[0x178..0x180],
            &[0xf0, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            "rip = 0xfff0"
        );
    }

    #[test]
    fn the_bsp_and_ap_pages_differ_only_in_the_fields_that_depend_on_the_entry_point() {
        // An AP entry point sharing no byte with the reset vector, so any other
        // field that leaked the entry point would show up here.
        let pages = VmsaPages::qemu(0x0055_6600, SEV_FEATURES, VCPU_SIG).expect("32-bit");
        let bsp = pages.page(0);
        let ap = pages.page(1);

        let differing: Vec<usize> = (0..4096).filter(|i| bsp[*i] != ap[*i]).collect();
        assert!(
            !differing.is_empty(),
            "the two entry points differ, so the pages must"
        );
        for at in &differing {
            assert!(
                (0x018..0x020).contains(at) || (0x178..0x180).contains(at),
                "byte {at:#05x} differs between the BSP and AP pages; only \
                 cs.base (0x018..0x020) and rip (0x178..0x180) may"
            );
        }
    }

    #[test]
    fn every_byte_outside_a_named_nonzero_field_is_zero() {
        // Walks the gaps: a stray write, a field one byte too wide, or a buffer
        // that was not zeroed to begin with shows up here and nowhere else.
        let pages = sample();
        for (label, page) in [("bsp", pages.page(0)), ("ap", pages.page(1))] {
            assert_eq!(page.len(), 4096, "{label}: the whole page is walked");
            for (at, byte) in page.iter().enumerate() {
                let inside = NONZERO
                    .iter()
                    .any(|(offset, len)| at >= *offset && at < offset + len);
                assert!(
                    inside || *byte == 0,
                    "{label}: byte {at:#05x} is {byte:#04x}; no named field \
                     writes here"
                );
            }
        }
    }

    #[test]
    fn the_reserved_areas_and_the_manual_padding_are_zero() {
        // The same property stated where a reader looks for it, in terms of the
        // reserved fields' own literal extents.
        let pages = sample();
        let page = pages.page(0);
        for (at, len) in [
            (0x0c8_usize, 2_usize),
            (0x0cc, 4),
            (0x0d8, 104),
            (0x1c0, 24),
            (0x248, 32),
            (0x298, 80),
            (0x2f0, 24),
            (0x320, 8),
            (0x380, 16),
            (0x3f0, 16),
            (0x670, 2448),
        ] {
            assert!(
                page[at..at + len].iter().all(|b| *b == 0),
                "the reserved area at {at:#05x} must be zero"
            );
        }
    }

    #[test]
    fn the_vcpu_signature_lands_in_rdx_and_changes_the_page() {
        let pages = VmsaPages::qemu(AP_EIP, 0, 0x0080_0f12).expect("32-bit");
        assert_eq!(
            &pages.page(0)[0x310..0x318],
            &[0x12, 0x0f, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00],
            "rdx at 0x310, little-endian"
        );

        let other = VmsaPages::qemu(AP_EIP, 0, 0x00a0_0f11).expect("32-bit");
        assert_ne!(
            pages.page(0)[0x310..0x318],
            other.page(0)[0x310..0x318],
            "a different CPU signature is a different page, and a different \
             measurement"
        );
        assert_ne!(pages, other);
    }

    #[test]
    fn sev_features_lands_at_its_own_offset_and_changes_the_page() {
        let pages = VmsaPages::qemu(AP_EIP, 0x21, 0).expect("32-bit");
        assert_eq!(
            &pages.page(0)[0x3b0..0x3b8],
            &[0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            "sev_features at 0x3b0, little-endian"
        );

        let other = VmsaPages::qemu(AP_EIP, 0x1, 0).expect("32-bit");
        assert_ne!(pages, other);
    }

    #[test]
    fn pages_yields_one_page_per_vcpu_starting_with_the_bsp() {
        let pages = sample();

        let four: Vec<&[u8; VMSA_PAGE_LEN]> = pages.pages(4).collect();
        assert_eq!(four.len(), 4);
        assert_eq!(four[0], pages.page(0), "the first is the bootstrap page");
        assert_ne!(four[1], four[0], "the rest are AP pages");
        assert_eq!(four[1], four[2]);
        assert_eq!(four[2], four[3]);

        assert_eq!(pages.pages(1).count(), 1);
        assert_eq!(pages.pages(0).count(), 0);
        assert_eq!(
            pages.pages(1).next().expect("one page"),
            pages.page(0),
            "a single-vCPU guest measures the BSP page and nothing else"
        );
    }

    #[test]
    fn page_zero_is_the_bootstrap_processor_and_every_other_index_is_an_ap() {
        let pages = sample();
        assert_ne!(pages.page(0), pages.page(1));
        assert_eq!(pages.page(1), pages.page(2));
        assert_eq!(pages.page(1), pages.page(usize::MAX));
    }

    #[test]
    fn an_entry_point_that_does_not_fit_in_thirty_two_bits_is_refused() {
        // Masked by the reference, refused here: a value this large is a caller
        // that has confused an address with a reset vector, and a masked page is
        // a wrong measurement that looks like a right one.
        assert_eq!(
            VmsaPages::qemu(0x1_0000_0000, 0, 0),
            Err(VmsaError::EntryPointOutOfRange { eip: 0x1_0000_0000 })
        );
        assert!(VmsaPages::qemu(0xffff_ffff, 0, 0).is_ok(), "4 GiB - 1 fits");
        assert_eq!(
            VmsaPages::cloud_hypervisor(0x1_0000_0000, 0),
            Err(VmsaError::EntryPointOutOfRange { eip: 0x1_0000_0000 })
        );
    }

    /// CH-1: a Cloud Hypervisor page is QEMU's with three fields zeroed and
    /// nothing else moved: `rdx` (0x310, 8 bytes), the `gdtr` limit (0x064,
    /// 4) and the `idtr` limit (0x084, 4). Offsets written as literals: a
    /// wrong constant in the module cannot pass both sides.
    #[test]
    fn a_cloud_hypervisor_page_is_qemus_with_rdx_and_the_table_limits_zero() {
        let ch = VmsaPages::cloud_hypervisor(AP_EIP, SEV_FEATURES).expect("a 32-bit AP entry point");
        let qemu = sample();
        for index in [0, 1] {
            let mut want = qemu.page(index).to_vec();
            put(&mut want, 0x310, &[0; 8]);
            put(&mut want, 0x064, &[0; 4]);
            put(&mut want, 0x084, &[0; 4]);
            assert_same_page(ch.page(index), &want, "the Cloud Hypervisor page");
            assert_ne!(ch.page(index).as_slice(), qemu.page(index).as_slice());
        }
        // No CPU signature reaches it: the same page whatever QEMU's was.
        let other = VmsaPages::qemu(AP_EIP, SEV_FEATURES, 0x00b0_0f21).expect("ok");
        assert_ne!(other.page(0), qemu.page(0));
        assert_eq!(VmsaPages::cloud_hypervisor(AP_EIP, SEV_FEATURES).expect("ok"), ch);
    }

    #[test]
    fn two_calls_with_the_same_inputs_are_identical() {
        // A pure function of three numbers: an expected measurement recomputed
        // tomorrow has to be the same one.
        assert_eq!(sample(), sample());
    }

    #[test]
    fn the_error_messages_name_the_value_that_was_wrong() {
        // An operator reads these out of a log with no other context.
        assert!(VmsaError::EntryPointOutOfRange { eip: 0x1_0000_0000 }
            .to_string()
            .contains("0x100000000"));
        let outside = VmsaError::FieldOutsidePage {
            field: "rdx",
            offset: 0x310,
            len: 8,
        };
        assert!(outside.to_string().contains("rdx"));
        assert!(outside.to_string().contains("0x310"));
    }

    #[test]
    fn the_epyc_v4_signature_is_the_one_the_lab_boots() {
        // Worked through by hand: family 23 > 0xf, so family_low = 0xf and
        // family_high = 23 - 15 = 8; model 1 gives model_high = 0 and
        // model_low = 1; stepping 2.
        //   (8 << 20) | (0 << 16) | (0xf << 8) | (1 << 4) | 2
        // = 0x0080_0000 | 0x0000_0f00 | 0x0000_0010 | 0x0000_0002
        // = 0x0080_0f12
        assert_eq!(cpu_sig(23, 1, 2), 0x0080_0f12);
        assert_eq!(cpu_sig_for_model("EPYC-v4"), Some(0x0080_0f12));
    }

    #[test]
    fn a_family_of_fifteen_or_less_puts_nothing_in_the_high_bits() {
        // family 6 takes the other branch: family_low = 6, family_high = 0.
        // model 0x3a splits into model_high = 3, model_low = 0xa; stepping 9.
        //   (0 << 20) | (3 << 16) | (6 << 8) | (0xa << 4) | 9 = 0x0003_06a9
        assert_eq!(cpu_sig(6, 0x3a, 9), 0x0003_06a9);
        assert_eq!(cpu_sig(6, 0x3a, 9) & 0xfff0_0000, 0, "nothing above bit 20");
        // The boundary: 0xf is still the low branch, 0x10 is not.
        assert_eq!(cpu_sig(0xf, 0, 0), 0x0000_0f00);
        assert_eq!(cpu_sig(0x10, 0, 0), 0x0010_0f00);
    }

    #[test]
    fn a_model_above_fifteen_splits_across_two_fields() {
        // family 23, model 49 = 0x31 -> model_high = 3, model_low = 1,
        // stepping 0: 0x0080_0000 | 0x0003_0000 | 0x0f00 | 0x10 = 0x0083_0f10.
        assert_eq!(cpu_sig(23, 49, 0), 0x0083_0f10);
        // A model of 0xf stays entirely in the low field.
        assert_eq!(cpu_sig(23, 0xf, 0), 0x0080_0ff0);
    }

    #[test]
    fn every_model_name_resolves_to_its_documented_signature() {
        // Literals, worked out from the packing rule rather than from the
        // function under test.
        for (name, expected) in [
            ("EPYC", 0x0080_0f12_u32),
            ("EPYC-IBPB", 0x0080_0f12),
            ("EPYC-Rome", 0x0083_0f10),
            ("EPYC-Milan", 0x00a0_0f11),
            ("EPYC-Genoa", 0x00a1_0f10),
            ("EPYC-Turin", 0x00b0_0f00),
        ] {
            assert_eq!(cpu_sig_for_model(name), Some(expected), "{name}");
        }
    }

    #[test]
    fn the_aliases_agree_with_the_model_they_alias() {
        for (alias, base) in [
            ("EPYC-v1", "EPYC"),
            ("EPYC-v2", "EPYC"),
            ("EPYC-v3", "EPYC"),
            ("EPYC-v4", "EPYC"),
            ("EPYC-IBPB", "EPYC"),
            ("EPYC-Rome-v1", "EPYC-Rome"),
            ("EPYC-Rome-v2", "EPYC-Rome"),
            ("EPYC-Rome-v3", "EPYC-Rome"),
            ("EPYC-Milan-v1", "EPYC-Milan"),
            ("EPYC-Milan-v2", "EPYC-Milan"),
            ("EPYC-Genoa-v1", "EPYC-Genoa"),
        ] {
            assert!(cpu_sig_for_model(alias).is_some(), "{alias} resolves");
            assert_eq!(
                cpu_sig_for_model(alias),
                cpu_sig_for_model(base),
                "{alias} and {base}"
            );
        }
    }

    #[test]
    fn an_unknown_model_name_is_none() {
        // None, never a default: a guessed signature is a wrong measurement
        // that nothing downstream can detect.
        assert_eq!(cpu_sig_for_model("EPYC-Rome-v9"), None);
        assert_eq!(cpu_sig_for_model("epyc-milan"), None, "matching is exact");
        assert_eq!(cpu_sig_for_model("EPYC "), None);
        assert_eq!(cpu_sig_for_model(""), None);
        assert_eq!(cpu_sig_for_model("Skylake-Server"), None);
    }

    #[test]
    fn a_signature_from_the_table_is_what_lands_in_rdx() {
        // The join between the two halves of this module: the lookup produces a
        // u32, the caller widens it, and it appears at 0x310.
        let sig = cpu_sig_for_model("EPYC-Milan").expect("a known model");
        let pages = VmsaPages::qemu(AP_EIP, 0, u64::from(sig)).expect("32-bit");
        assert_eq!(
            &pages.page(0)[0x310..0x318],
            &[0x11, 0x0f, 0xa0, 0x00, 0x00, 0x00, 0x00, 0x00],
            "0x00a0_0f11, little-endian"
        );
    }
}
