//! Reproducing the SEV-SNP launch measurement from an image, rather than
//! believing what an operator says it was.
//!
//! # Why this exists
//!
//! A SEV-SNP attestation report carries a 48-byte MEASUREMENT: the value the
//! PSP accumulated over every page the hypervisor asked it to load before the
//! guest was allowed to run. Verifying a signature over that report proves the
//! number came from genuine AMD firmware. It does not say what the number
//! *means*. Somebody still has to decide whether that particular 48-byte value
//! is the customer's image or somebody else's.
//!
//! Until this module, oCCAM had only one way to answer that: an operator
//! launched a guest, read the measurement out of the first report, and put it
//! in the whitelist. That is a whitelist of *whatever ran*, which is a record
//! and not a policy - it cannot refuse a tampered image, because the tampered
//! image's measurement is what got recorded. It is the same shape of defect as
//! the enrolment quote that was bound to nothing: everything verified, and the
//! thing being verified was chosen by the party under suspicion.
//!
//! The answer is to compute the expected measurement from the image the
//! customer supplies, offline, before any guest runs - and then to compare. So
//! this module reimplements the PSP's accumulator.
//!
//! # If it is subtly wrong, nothing tells you
//!
//! Every failure mode of this code produces a well-formed 48-byte SHA-384
//! digest. A transposed field, a byte of padding in the wrong place, a page
//! type hard-coded to the value of the previous branch, a GPA that does not
//! advance - each yields a plausible measurement that simply never equals the
//! one real firmware produced, and the only symptom is that attestation fails
//! for every image, for no stated reason. There is no partial credit and no
//! diagnostic: the digest is right or it is noise.
//!
//! That is why the layout below is transcribed literally from the reference
//! implementation (`sevsnpmeasure/gctx.py`, IBM, Apache-2.0) and the SNP ABI
//! section it cites - 8.17.2, Table 67, "Layout of the PAGE_INFO structure" -
//! and why the tests assert on bytes at offsets rather than on round trips
//! through this same code.
//!
//! # This is a reimplementation, and its correctness is a measurement
//!
//! Nothing here has been checked against real firmware. The deployment host is
//! an EPYC 4244P with SEV-SNP unavailable, so this crate's tests can only show
//! that the accumulator is self-consistent and that its bytes land where this
//! file says they do. They cannot show that this file agrees with the PSP.
//!
//! Correctness is established the way [`crate::secret_wrap`]'s is: by a second,
//! independent implementation disagreeing or not. Here that implementation is
//! `sev-snp-measure` itself, run on a machine with real firmware - compute the
//! expected measurement for an image with both, launch the guest, and require
//! all three to be the same number. Until that has been done, treat a
//! whitelist entry produced by this module as unverified, exactly as
//! `CLAUDE.md` requires of every claim about the hardware path.
//!
//! # The construction
//!
//! ```text
//! ld <- 48 zero bytes
//! for each page loaded, in load order:
//!     ld <- SHA384( PAGE_INFO(ld, contents(page), page_type, gpa) )
//! MEASUREMENT = ld
//! ```
//!
//! PAGE_INFO is 112 bytes (0x70), little-endian throughout:
//!
//! ```text
//! offset  size  field
//! 0x00      48  current_ld    the digest so far
//! 0x30      48  contents      per page type, see below
//! 0x60       2  length        0x0070, the size of this structure
//! 0x62       1  page_type
//! 0x63       1  is_imi        0
//! 0x64       1  vmpl3_perms   0
//! 0x65       1  vmpl2_perms   0
//! 0x66       1  vmpl1_perms   0
//! 0x67       1  reserved      0
//! 0x68       8  gpa
//! ```
//!
//! `contents` is SHA384 of the 4096-byte page for NORMAL (0x01) and VMSA
//! (0x02). For every other type oCCAM emits it is 48 zero bytes, and there
//! are four of those: ZERO (0x03), UNMEASURED (0x04), SECRETS (0x05) and
//! CPUID (0x06). This paragraph named only the first two and said four page
//! types were the whole set, which was wrong: the assembly in
//! `sevsnpmeasure/guest.py` measures a secrets page and a CPUID page for
//! every guest, so a measurement computed from four types matches no real
//! guest at all. The two are single pages, not ranges - one update each, at
//! the address the firmware reserved.
//!
//! The chain is therefore sensitive to load order, to page count and to each
//! page's address, which is the point: two images with the same pages in a
//! different order are not the same image.
//!
//! # One ambiguity, recorded rather than hidden
//!
//! The five bytes at 0x63..0x68 are the one place where the two sources this
//! module was written from do not obviously agree. The layout above puts
//! `is_imi` then `vmpl3`, `vmpl2`, `vmpl1`, then `reserved`; the AMD table is
//! usually read as `is_imi` then `reserved`, then `vmpl3`, `vmpl2`, `vmpl1`.
//!
//! Today it makes no difference whatsoever, because oCCAM writes zero into all
//! five and a permutation of five zero bytes is five zero bytes - the emitted
//! PAGE_INFO is byte-identical under either reading, and the test named
//! `the_bytes_between_the_page_type_and_the_gpa_are_all_zero` is the assertion
//! that keeps it that way. It becomes load-bearing the moment anything sets a
//! non-zero VMPL permission, which is why it is written down here instead of
//! being silently resolved one way. Do not add VMPL permissions to this
//! structure without checking the offsets against real firmware first.

use sha2::{Digest, Sha384};

/// Bytes in a launch digest: SHA-384, and the width of MEASUREMENT.
pub const LD_SIZE: usize = 48;

/// Bytes in one measured page - the granularity the PSP accumulates at.
pub const PAGE_SIZE: usize = 4096;

/// [`PAGE_SIZE`] as a `u64`, for guest-physical-address arithmetic.
///
/// Declared rather than cast: `TryFrom` is not callable in a `const`, and a
/// widening `as` is the kind of thing this crate does not write. The
/// compile-time assertion below pins both to the same literal, so they cannot
/// drift the way the certificate lifetime did when `2 * 3600` was declared in
/// two crates.
const PAGE_SIZE_GPA: u64 = 4096;

const _: () = assert!(PAGE_SIZE == 4096 && PAGE_SIZE_GPA == 4096);

/// Bytes in a PAGE_INFO structure, and the value written into its own
/// `length` field.
pub const PAGE_INFO_LEN: usize = 0x70;

/// The guest-physical address the PSP records for every VMSA page.
///
/// Not where the VMSA lives. It is a fixed sentinel the firmware uses for all
/// of them, so a guest's measurement does not depend on where the hypervisor
/// happened to place the save areas.
pub const VMSA_GPA: u64 = 0xFFFF_FFFF_F000;

/// PAGE_INFO `page_type` for a page whose contents are measured.
const PAGE_TYPE_NORMAL: u8 = 0x01;

/// PAGE_INFO `page_type` for a vCPU save area.
const PAGE_TYPE_VMSA: u8 = 0x02;

/// PAGE_INFO `page_type` for a page the firmware zeroes.
const PAGE_TYPE_ZERO: u8 = 0x03;

/// PAGE_INFO `page_type` for a page whose address is measured and whose
/// contents are not.
const PAGE_TYPE_UNMEASURED: u8 = 0x04;

/// PAGE_INFO `page_type` for the SNP secrets page.
const PAGE_TYPE_SECRETS: u8 = 0x05;

/// PAGE_INFO `page_type` for the CPUID page.
const PAGE_TYPE_CPUID: u8 = 0x06;

/// What a caller can get wrong.
///
/// The reference implementation asserts each of these and aborts. Here they
/// are errors, because the image being measured arrives from a customer and a
/// panic in a request handler is a denial of service with extra steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestError {
    /// A buffer offered as a run of whole pages whose length is not a multiple
    /// of [`PAGE_SIZE`].
    ///
    /// Refused rather than padded: padding invents bytes the firmware never
    /// saw, and measuring them produces a digest that cannot match.
    BufferNotPageAligned {
        /// The buffer length that was offered, in bytes.
        len: usize,
    },
    /// A zero or unmeasured range whose length is not a multiple of
    /// [`PAGE_SIZE`].
    RangeNotPageAligned {
        /// The range length that was offered, in bytes.
        length: u64,
    },
    /// A VMSA page that is not exactly [`PAGE_SIZE`] bytes.
    ///
    /// Separate from [`Self::BufferNotPageAligned`] because a VMSA is one page
    /// and never a run of them: two pages here is not a size mistake but a
    /// caller that has confused a save area with an image.
    VmsaWrongSize {
        /// The page length that was offered, in bytes.
        len: usize,
    },
    /// The range would run past the top of the 64-bit address space.
    ///
    /// Only reachable from a caller-supplied GPA, and reported rather than
    /// wrapped: a wrapped address measures a real page at a wrong address,
    /// which is a wrong measurement that looks like a right one.
    AddressOverflow {
        /// The base address the range started from.
        base_gpa: u64,
    },
}

impl std::fmt::Display for DigestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BufferNotPageAligned { len } => write!(
                f,
                "buffer is {len} bytes; measured pages come in whole \
                 multiples of {PAGE_SIZE}"
            ),
            Self::RangeNotPageAligned { length } => write!(
                f,
                "range is {length} bytes; measured pages come in whole \
                 multiples of {PAGE_SIZE}"
            ),
            Self::VmsaWrongSize { len } => write!(
                f,
                "a VMSA page is exactly {PAGE_SIZE} bytes; {len} were offered"
            ),
            Self::AddressOverflow { base_gpa } => write!(
                f,
                "a range from guest-physical address {base_gpa:#x} runs past \
                 the end of the address space"
            ),
        }
    }
}

impl std::error::Error for DigestError {}

/// The running SEV-SNP launch measurement.
///
/// Created with [`LaunchDigest::new`], fed one call per region of the image in
/// **load order**, and read with [`LaunchDigest::finish`]. Order is part of the
/// value: the same pages announced in a different sequence are a different
/// measurement, and that is the property that makes the number worth anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchDigest {
    /// The 48-byte digest accumulated so far. Starts as zeros, becomes
    /// SHA384(PAGE_INFO) after each update.
    ld: [u8; LD_SIZE],
}

impl Default for LaunchDigest {
    fn default() -> Self {
        Self::new()
    }
}

impl LaunchDigest {
    /// A fresh accumulator, seeded with 48 zero bytes as the firmware is.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ld: [0_u8; LD_SIZE],
        }
    }

    /// Measure a run of NORMAL pages starting at `start_gpa`.
    ///
    /// One update per 4096-byte chunk, in order, with the chunk's own SHA-384
    /// as `contents` and an address that advances by one page each time. This
    /// is the call that consumes the image itself.
    ///
    /// An empty buffer is accepted and changes nothing, matching the reference:
    /// a region of no pages contributes no PAGE_INFO.
    ///
    /// # Errors
    ///
    /// [`DigestError::BufferNotPageAligned`] if `data` is not a whole number of
    /// pages, [`DigestError::AddressOverflow`] if the run would pass the top of
    /// the address space.
    pub fn update_normal_pages(&mut self, start_gpa: u64, data: &[u8]) -> Result<(), DigestError> {
        if !data.len().is_multiple_of(PAGE_SIZE) {
            return Err(DigestError::BufferNotPageAligned { len: data.len() });
        }
        // `.0` is every whole page; the remainder `as_chunks` returns is
        // provably empty because the length was checked immediately above.
        // `page` is `&[u8; PAGE_SIZE]` rather than `&[u8]`, which is the point:
        // a short final chunk can no longer exist to be measured.
        for (index, page) in data.as_chunks::<PAGE_SIZE>().0.iter().enumerate() {
            let index = u64::try_from(index).map_err(|_| DigestError::AddressOverflow {
                base_gpa: start_gpa,
            })?;
            let gpa = page_gpa(start_gpa, index)?;
            self.update(PAGE_TYPE_NORMAL, gpa, &sha384(page));
        }
        Ok(())
    }

    /// Measure one vCPU save area, at [`VMSA_GPA`].
    ///
    /// Called once per vCPU, after the image. The vCPU count is therefore part
    /// of the measurement: a guest given an extra vCPU measures differently,
    /// and an expected measurement has to be computed for the exact topology
    /// the guest will be launched with.
    ///
    /// The address is not a parameter on purpose - it is the firmware's fixed
    /// sentinel, and letting a caller pass one is letting a caller be wrong.
    ///
    /// # Errors
    ///
    /// [`DigestError::VmsaWrongSize`] if `page` is not exactly [`PAGE_SIZE`]
    /// bytes.
    pub fn update_vmsa_page(&mut self, page: &[u8]) -> Result<(), DigestError> {
        if page.len() != PAGE_SIZE {
            return Err(DigestError::VmsaWrongSize { len: page.len() });
        }
        self.update(PAGE_TYPE_VMSA, VMSA_GPA, &sha384(page));
        Ok(())
    }

    /// Measure a range of ZERO pages: one update per 4096 bytes, `contents`
    /// all zeroes.
    ///
    /// Only the type and the address enter the digest, so this costs one
    /// SHA-384 over 112 bytes per page and never touches page data.
    ///
    /// # Errors
    ///
    /// [`DigestError::RangeNotPageAligned`] if `length` is not a multiple of
    /// [`PAGE_SIZE`], [`DigestError::AddressOverflow`] if the range would pass
    /// the top of the address space.
    pub fn update_zero_pages(&mut self, gpa: u64, length: u64) -> Result<(), DigestError> {
        self.update_contentless_range(PAGE_TYPE_ZERO, gpa, length)
    }

    /// Measure a range of UNMEASURED pages: one update per 4096 bytes,
    /// `contents` all zeroes.
    ///
    /// Identical to [`Self::update_zero_pages`] in every byte but the page
    /// type, which is the whole difference between "the firmware guarantees
    /// these are zero" and "the firmware makes no claim about these". Getting
    /// the type wrong is invisible here and fatal at the comparison.
    ///
    /// # Errors
    ///
    /// [`DigestError::RangeNotPageAligned`] if `length` is not a multiple of
    /// [`PAGE_SIZE`], [`DigestError::AddressOverflow`] if the range would pass
    /// the top of the address space.
    pub fn update_unmeasured_pages(&mut self, gpa: u64, length: u64) -> Result<(), DigestError> {
        self.update_contentless_range(PAGE_TYPE_UNMEASURED, gpa, length)
    }

    /// Measure the SNP secrets page: one update at `gpa`, `contents` all
    /// zeroes.
    ///
    /// The page the firmware fills with the guest's VMPCK keys after the
    /// measurement has been taken. Its contents are therefore not measured
    /// and cannot be - only that a page of this type was imported at this
    /// address - which is why `contents` is 48 zero bytes exactly as for a
    /// zero or unmeasured page.
    ///
    /// One update, not a run: this is a single page and the reference calls
    /// `_update` once for it, unlike [`Self::update_zero_pages`] and
    /// [`Self::update_unmeasured_pages`], which loop over a length.
    ///
    /// # Not a `Result`
    ///
    /// Alone among the `update_*` methods here, this one cannot be given
    /// anything wrong. There is no length to be misaligned and no range to
    /// walk off the end of the address space: every `u64` is an address the
    /// structure can hold. Returning `Result<(), DigestError>` for symmetry
    /// would invent an error variant nothing can produce and an `expect` at
    /// every call site.
    pub fn update_secrets_page(&mut self, gpa: u64) {
        self.update(PAGE_TYPE_SECRETS, gpa, &[0_u8; LD_SIZE]);
    }

    /// Measure the CPUID page: one update at `gpa`, `contents` all zeroes.
    ///
    /// Identical to [`Self::update_secrets_page`] in every byte but the page
    /// type, the same way [`Self::update_unmeasured_pages`] is identical to
    /// [`Self::update_zero_pages`]. The two are adjacent in the load order and
    /// adjacent in value, 0x05 and 0x06, so a type copied from the method
    /// above is invisible here and fatal at the comparison.
    ///
    /// # Not a `Result`
    ///
    /// For the reason given on [`Self::update_secrets_page`]: a single page at
    /// a caller-supplied address has nothing in it a caller can get wrong.
    pub fn update_cpuid_page(&mut self, gpa: u64) {
        self.update(PAGE_TYPE_CPUID, gpa, &[0_u8; LD_SIZE]);
    }

    /// The measurement as it stands: 48 bytes, comparable against the
    /// MEASUREMENT field of a SEV-SNP attestation report.
    #[must_use]
    pub const fn finish(&self) -> [u8; LD_SIZE] {
        self.ld
    }

    /// The measurement as 96 lowercase hex characters, the form a whitelist
    /// and a report dump are read in.
    #[must_use]
    pub fn to_hex(&self) -> String {
        use std::fmt::Write as _;
        self.ld
            .iter()
            .fold(String::with_capacity(LD_SIZE * 2), |mut acc, b| {
                let _ = write!(acc, "{b:02x}");
                acc
            })
    }

    /// The shared body of the two contentless page types.
    ///
    /// One function rather than two loops, so that the only difference between
    /// a zero range and an unmeasured range is the argument - which is exactly
    /// what the test asserts, and what a copied-and-edited second loop would
    /// have quietly got wrong.
    fn update_contentless_range(
        &mut self,
        page_type: u8,
        gpa: u64,
        length: u64,
    ) -> Result<(), DigestError> {
        if !length.is_multiple_of(PAGE_SIZE_GPA) {
            return Err(DigestError::RangeNotPageAligned { length });
        }
        let empty = [0_u8; LD_SIZE];
        for index in 0..(length / PAGE_SIZE_GPA) {
            let page_address = page_gpa(gpa, index)?;
            self.update(page_type, page_address, &empty);
        }
        Ok(())
    }

    /// One link of the chain: `ld <- SHA384(PAGE_INFO)`.
    fn update(&mut self, page_type: u8, gpa: u64, contents: &[u8; LD_SIZE]) {
        let info = page_info(&self.ld, contents, page_type, gpa);
        self.ld = sha384(&info);
    }
}

/// The address of page `index` of a run beginning at `base_gpa`.
///
/// # Errors
///
/// [`DigestError::AddressOverflow`] if that address does not exist.
fn page_gpa(base_gpa: u64, index: u64) -> Result<u64, DigestError> {
    index
        .checked_mul(PAGE_SIZE_GPA)
        .and_then(|offset| base_gpa.checked_add(offset))
        .ok_or(DigestError::AddressOverflow { base_gpa })
}

/// Serialise one PAGE_INFO.
///
/// Written as a sequence of appends in field order rather than as writes to
/// fixed offsets, so that the code reads as the table it was transcribed from
/// and a missing field shortens the buffer instead of leaving a hole that
/// hashes to something plausible. The tests check the resulting length and the
/// offset of every field.
fn page_info(
    current_ld: &[u8; LD_SIZE],
    contents: &[u8; LD_SIZE],
    page_type: u8,
    gpa: u64,
) -> Vec<u8> {
    let mut info = Vec::with_capacity(PAGE_INFO_LEN);
    info.extend_from_slice(current_ld); // 0x00
    info.extend_from_slice(contents); // 0x30
    let length = u16::try_from(PAGE_INFO_LEN).unwrap_or(u16::MAX);
    info.extend_from_slice(&length.to_le_bytes()); // 0x60
    info.push(page_type); // 0x62
    info.push(0); // 0x63  is_imi
    info.push(0); // 0x64  vmpl3_perms
    info.push(0); // 0x65  vmpl2_perms
    info.push(0); // 0x66  vmpl1_perms
    info.push(0); // 0x67  reserved
    info.extend_from_slice(&gpa.to_le_bytes()); // 0x68
    info
}

/// SHA-384, as a plain 48-byte array.
fn sha384(data: &[u8]) -> [u8; LD_SIZE] {
    let mut hasher = Sha384::new();
    hasher.update(data);
    let mut digest = [0_u8; LD_SIZE];
    digest.copy_from_slice(&hasher.finalize());
    digest
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A PAGE_INFO assembled from literals, independently of the module.
    ///
    /// Deliberately does not use [`PAGE_INFO_LEN`] or the `PAGE_TYPE_*`
    /// constants: a test that shares a constant with the code it is testing
    /// passes when both are wrong, which is how this repository once shipped a
    /// quote test that wrote and read back the same wrong value.
    fn expected_page_info(ld: &[u8], contents: &[u8], page_type: u8, gpa: u64) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(ld);
        v.extend_from_slice(contents);
        v.push(0x70); // length, little-endian u16 = 0x0070
        v.push(0x00);
        v.push(page_type);
        v.push(0x00); // is_imi
        v.push(0x00); // vmpl3_perms
        v.push(0x00); // vmpl2_perms
        v.push(0x00); // vmpl1_perms
        v.push(0x00); // reserved
        v.extend_from_slice(&gpa.to_le_bytes());
        v
    }

    fn digest_of(data: &[u8]) -> [u8; 48] {
        let mut out = [0_u8; 48];
        out.copy_from_slice(&Sha384::digest(data));
        out
    }

    fn page(fill: u8) -> Vec<u8> {
        vec![fill; 4096]
    }

    #[test]
    fn the_two_page_size_constants_are_the_same_number() {
        // They are two declarations because `TryFrom` is not const. The
        // compile-time assertion in the module is the real guard; this one
        // states the property where a reader of the tests will see it.
        assert_eq!(
            u64::try_from(PAGE_SIZE).expect("4096 fits in u64"),
            PAGE_SIZE_GPA
        );
    }

    #[test]
    fn a_page_info_is_exactly_112_bytes() {
        // Asserted on the buffer that gets hashed, not on PAGE_INFO_LEN: the
        // failure this catches is a field that was never appended, and a
        // constant cannot notice that.
        let info = page_info(&[0_u8; 48], &[0_u8; 48], 0x01, 0);
        assert_eq!(info.len(), 112);
        assert_eq!(info.len(), 0x70);
    }

    #[test]
    fn the_length_field_states_the_structures_own_size() {
        let info = page_info(&[0_u8; 48], &[0_u8; 48], 0x01, 0);
        let stated = u16::from_le_bytes([info[0x60], info[0x61]]);
        assert_eq!(
            usize::from(stated),
            info.len(),
            "the length field and the actual length must agree"
        );
    }

    #[test]
    fn every_field_lands_at_the_offset_the_table_gives() {
        // The reason this module exists. Distinct, non-repeating byte patterns
        // in every field, so a transposition cannot look like a match.
        let mut ld = [0_u8; 48];
        let mut contents = [0_u8; 48];
        for (i, (a, b)) in ld.iter_mut().zip(contents.iter_mut()).enumerate() {
            let i = u8::try_from(i).expect("48 fits in u8");
            *a = i | 0x80;
            *b = i | 0x40;
        }
        let gpa = 0x0123_4567_89AB_CDEF_u64;

        let info = page_info(&ld, &contents, 0x02, gpa);

        assert_eq!(&info[0x00..0x30], &ld[..], "current_ld at 0x00");
        assert_eq!(&info[0x30..0x60], &contents[..], "contents at 0x30");
        assert_eq!(&info[0x60..0x62], &[0x70, 0x00], "length at 0x60, LE");
        assert_eq!(info[0x62], 0x02, "page_type at 0x62");
        assert_eq!(&info[0x63..0x68], &[0, 0, 0, 0, 0], "five zero bytes");
        assert_eq!(
            &info[0x68..0x70],
            &[0xEF, 0xCD, 0xAB, 0x89, 0x67, 0x45, 0x23, 0x01],
            "gpa at 0x68, little-endian"
        );

        // And the whole thing, against a buffer assembled from literals.
        assert_eq!(info, expected_page_info(&ld, &contents, 0x02, gpa));
    }

    #[test]
    fn the_bytes_between_the_page_type_and_the_gpa_are_all_zero() {
        // The ambiguity recorded in the module docs: is_imi, the three VMPL
        // permission bytes and the reserved byte are read in a different order
        // by the two sources this was written from. While all five are zero the
        // question does not arise, and this assertion is what keeps that true.
        let info = page_info(&[0xAA_u8; 48], &[0xBB_u8; 48], 0x04, u64::MAX);
        assert!(
            info[0x63..0x68].iter().all(|b| *b == 0),
            "0x63..0x68 must stay zero until the offsets are checked on real \
             firmware"
        );
    }

    #[test]
    fn a_fresh_accumulator_is_forty_eight_zero_bytes() {
        assert_eq!(LaunchDigest::new().finish(), [0_u8; 48]);
        assert_eq!(LaunchDigest::default().finish(), [0_u8; 48]);
    }

    #[test]
    fn one_normal_page_matches_a_digest_assembled_by_hand() {
        // The end-to-end check, built independently: seed of zeros, contents
        // of SHA384(page), page type 0x01, the given GPA.
        let p = page(0x5A);
        let gpa = 0x0010_0000_u64;

        let mut ld = LaunchDigest::new();
        ld.update_normal_pages(gpa, &p).expect("whole pages");

        let expected = digest_of(&expected_page_info(&[0_u8; 48], &digest_of(&p), 0x01, gpa));
        assert_eq!(ld.finish(), expected);
    }

    #[test]
    fn a_vmsa_page_is_measured_as_type_two_at_the_vmsa_gpa() {
        let p = page(0x11);

        let mut ld = LaunchDigest::new();
        ld.update_vmsa_page(&p).expect("one page");

        let expected = digest_of(&expected_page_info(
            &[0_u8; 48],
            &digest_of(&p),
            0x02,
            0xFFFF_FFFF_F000,
        ));
        assert_eq!(ld.finish(), expected);
        assert_eq!(VMSA_GPA, 0xFFFF_FFFF_F000);
    }

    #[test]
    fn one_normal_page_changes_the_digest() {
        let mut ld = LaunchDigest::new();
        ld.update_normal_pages(0, &page(1)).expect("whole pages");
        assert_ne!(ld.finish(), [0_u8; 48]);
    }

    #[test]
    fn the_same_page_twice_is_not_the_same_page_once() {
        // The chain counts. A loop that measured a region once instead of per
        // page would pass every determinism test and fail only here.
        let p = page(0x33);

        let mut once = LaunchDigest::new();
        once.update_normal_pages(0, &p).expect("whole pages");

        let mut twice = LaunchDigest::new();
        twice.update_normal_pages(0, &p).expect("whole pages");
        twice.update_normal_pages(0, &p).expect("whole pages");

        assert_ne!(once.finish(), twice.finish());
    }

    #[test]
    fn the_same_sequence_of_updates_gives_the_same_digest() {
        // Two parties compute this independently - the customer offline and
        // this service at verification - so it has to be a pure function of
        // the sequence.
        let build = || {
            let mut ld = LaunchDigest::new();
            ld.update_normal_pages(0x8000, &page(2)).expect("pages");
            ld.update_zero_pages(0x9000, 8192).expect("range");
            ld.update_unmeasured_pages(0xB000, 4096).expect("range");
            ld.update_vmsa_page(&page(3)).expect("one page");
            ld.finish()
        };
        assert_eq!(build(), build());
    }

    #[test]
    fn identical_pages_at_different_addresses_differ() {
        // The GPA is in the structure precisely so that relocating an image
        // is a different measurement.
        let p = page(0x77);

        let mut first_placement = LaunchDigest::new();
        first_placement
            .update_normal_pages(0x1000, &p)
            .expect("whole pages");

        let mut second_placement = LaunchDigest::new();
        second_placement
            .update_normal_pages(0x2000, &p)
            .expect("whole pages");

        assert_ne!(first_placement.finish(), second_placement.finish());
    }

    #[test]
    fn a_multi_page_buffer_advances_one_page_at_a_time() {
        // Catches a loop that measures every chunk at start_gpa, which the
        // single-page tests above cannot see.
        let mut buffer = page(0xA1);
        buffer.extend_from_slice(&page(0xA2));

        let mut together = LaunchDigest::new();
        together
            .update_normal_pages(0x4000, &buffer)
            .expect("whole pages");

        let mut apart = LaunchDigest::new();
        apart
            .update_normal_pages(0x4000, &page(0xA1))
            .expect("whole pages");
        apart
            .update_normal_pages(0x5000, &page(0xA2))
            .expect("whole pages");

        assert_eq!(together.finish(), apart.finish());
    }

    #[test]
    fn a_range_is_one_update_per_four_thousand_and_ninety_six_bytes() {
        let gpa = 0x7000_u64;

        let mut ranged = LaunchDigest::new();
        ranged.update_zero_pages(gpa, 8192).expect("range");

        // Assembled by hand: two chained PAGE_INFOs, type 0x03, empty
        // contents, addresses one page apart.
        let first = digest_of(&expected_page_info(&[0_u8; 48], &[0_u8; 48], 0x03, gpa));
        let second = digest_of(&expected_page_info(&first, &[0_u8; 48], 0x03, gpa + 4096));

        assert_eq!(ranged.finish(), second);
    }

    #[test]
    fn zero_and_unmeasured_pages_over_the_same_range_differ() {
        // The two calls differ in exactly one byte of one field. A hard-coded
        // page type, or a copy of the zero-page loop left unedited, shows up
        // only here.
        let mut zeroed = LaunchDigest::new();
        zeroed.update_zero_pages(0x3000, 4096).expect("range");

        let mut unmeasured = LaunchDigest::new();
        unmeasured
            .update_unmeasured_pages(0x3000, 4096)
            .expect("range");

        assert_ne!(zeroed.finish(), unmeasured.finish());
    }

    #[test]
    fn a_secrets_page_changes_the_digest() {
        let mut ld = LaunchDigest::new();
        ld.update_secrets_page(0x1_0000);
        assert_ne!(ld.finish(), [0_u8; 48]);
    }

    #[test]
    fn a_cpuid_page_changes_the_digest_differently_from_a_secrets_page() {
        // The two calls differ in exactly one byte of one field, and in a
        // value one greater. A type copied from the method above, or hard
        // coded to 0x05 in both, produces two identical measurements and
        // passes every other test here.
        let gpa = 0x1_0000_u64;

        let mut secrets = LaunchDigest::new();
        secrets.update_secrets_page(gpa);

        let mut cpuid = LaunchDigest::new();
        cpuid.update_cpuid_page(gpa);

        assert_ne!(secrets.finish(), [0_u8; 48]);
        assert_ne!(cpuid.finish(), [0_u8; 48]);
        assert_ne!(secrets.finish(), cpuid.finish());
    }

    #[test]
    fn a_secrets_page_is_one_update_and_not_one_per_four_thousand_and_ninety_six_bytes() {
        // Assembled by hand: a single PAGE_INFO over the zero seed, type
        // 0x05, empty contents, at the given address. A method written as a
        // loop over a page's worth of bytes - the shape of the two methods
        // above it - would chain 4096 of these and land nowhere near.
        let gpa = 0x6000_u64;

        let mut ld = LaunchDigest::new();
        ld.update_secrets_page(gpa);

        let expected = digest_of(&expected_page_info(&[0_u8; 48], &[0_u8; 48], 0x05, gpa));
        assert_eq!(ld.finish(), expected);
    }

    #[test]
    fn a_cpuid_page_is_one_update_and_not_one_per_four_thousand_and_ninety_six_bytes() {
        let gpa = 0x6000_u64;

        let mut ld = LaunchDigest::new();
        ld.update_cpuid_page(gpa);

        let expected = digest_of(&expected_page_info(&[0_u8; 48], &[0_u8; 48], 0x06, gpa));
        assert_eq!(ld.finish(), expected);
    }

    #[test]
    fn the_secrets_and_cpuid_addresses_reach_the_structure() {
        // Neither method has a length or a buffer, so the address is the only
        // thing a caller supplies. A body that ignored its argument - or that
        // used the firmware sentinel the way the VMSA path does - would agree
        // with itself at every address.
        let mut secrets_low = LaunchDigest::new();
        secrets_low.update_secrets_page(0x1000);
        let mut secrets_high = LaunchDigest::new();
        secrets_high.update_secrets_page(0x2000);
        assert_ne!(secrets_low.finish(), secrets_high.finish());

        let mut cpuid_low = LaunchDigest::new();
        cpuid_low.update_cpuid_page(0x1000);
        let mut cpuid_high = LaunchDigest::new();
        cpuid_high.update_cpuid_page(0x2000);
        assert_ne!(cpuid_low.finish(), cpuid_high.finish());

        // And the address is there in little-endian at 0x68, not merely
        // stirred in somewhere.
        let gpa = 0x0123_4567_89AB_CDEF_u64;
        let mut ld = LaunchDigest::new();
        ld.update_secrets_page(gpa);
        assert_eq!(
            ld.finish(),
            digest_of(&expected_page_info(&[0_u8; 48], &[0_u8; 48], 0x05, gpa))
        );
    }

    #[test]
    fn a_range_of_no_pages_changes_nothing() {
        let mut ld = LaunchDigest::new();
        ld.update_zero_pages(0x1000, 0).expect("empty range");
        ld.update_unmeasured_pages(0x1000, 0).expect("empty range");
        ld.update_normal_pages(0x1000, &[]).expect("empty buffer");
        assert_eq!(ld.finish(), [0_u8; 48]);
    }

    #[test]
    fn a_buffer_that_is_not_whole_pages_is_refused() {
        let mut ld = LaunchDigest::new();
        assert_eq!(
            ld.update_normal_pages(0, &[0_u8; 4097]),
            Err(DigestError::BufferNotPageAligned { len: 4097 })
        );
        assert_eq!(
            ld.update_normal_pages(0, &[0_u8; 1]),
            Err(DigestError::BufferNotPageAligned { len: 1 })
        );
        assert_eq!(ld.finish(), [0_u8; 48], "a refused call measures nothing");
    }

    #[test]
    fn a_range_length_that_is_not_whole_pages_is_refused() {
        let mut ld = LaunchDigest::new();
        assert_eq!(
            ld.update_zero_pages(0, 100),
            Err(DigestError::RangeNotPageAligned { length: 100 })
        );
        assert_eq!(
            ld.update_unmeasured_pages(0, 4095),
            Err(DigestError::RangeNotPageAligned { length: 4095 })
        );
        assert_eq!(ld.finish(), [0_u8; 48], "a refused call measures nothing");
    }

    #[test]
    fn a_vmsa_page_of_the_wrong_size_is_refused() {
        let mut ld = LaunchDigest::new();
        assert_eq!(
            ld.update_vmsa_page(&[0_u8; 4095]),
            Err(DigestError::VmsaWrongSize { len: 4095 })
        );
        assert_eq!(
            ld.update_vmsa_page(&[0_u8; 8192]),
            Err(DigestError::VmsaWrongSize { len: 8192 }),
            "a VMSA is one page, never a run of them"
        );
        assert_eq!(ld.finish(), [0_u8; 48], "a refused call measures nothing");
    }

    #[test]
    fn a_range_that_runs_off_the_end_of_the_address_space_is_refused() {
        // Wrapping would measure a real page at a wrong address, which is a
        // wrong answer that looks like a right one.
        let base = u64::MAX - 4095;
        let mut ld = LaunchDigest::new();
        assert_eq!(
            ld.update_zero_pages(base, 8192),
            Err(DigestError::AddressOverflow { base_gpa: base })
        );
    }

    #[test]
    fn to_hex_is_ninety_six_lowercase_characters_of_the_digest() {
        let mut ld = LaunchDigest::new();
        ld.update_normal_pages(0, &page(9)).expect("whole pages");

        let hex = ld.to_hex();
        assert_eq!(hex.len(), 96);
        assert!(hex
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));

        let bytes = ld.finish();
        assert!(hex.starts_with(&format!("{:02x}{:02x}", bytes[0], bytes[1])));
        assert!(hex.ends_with(&format!("{:02x}", bytes[47])));

        assert_eq!(LaunchDigest::new().to_hex(), "0".repeat(96));
    }

    #[test]
    fn the_error_messages_name_the_value_that_was_wrong() {
        // An operator reads these out of a log with no other context.
        assert!(DigestError::BufferNotPageAligned { len: 4097 }
            .to_string()
            .contains("4097"));
        assert!(DigestError::RangeNotPageAligned { length: 100 }
            .to_string()
            .contains("100"));
        assert!(DigestError::VmsaWrongSize { len: 4095 }
            .to_string()
            .contains("4095"));
        assert!(DigestError::AddressOverflow { base_gpa: 0x1000 }
            .to_string()
            .contains("0x1000"));
    }
}
