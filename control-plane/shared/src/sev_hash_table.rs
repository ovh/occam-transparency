//! The SEV-SNP kernel hashes table, rebuilt byte for byte as QEMU builds it.
//!
//! # Why this exists
//!
//! A SEV-SNP launch measurement covers every page the hypervisor imported
//! into the guest before it started. When QEMU is told `kernel-hashes=on`, it
//! builds a small structure from the SHA-256 of the kernel, of the initrd and
//! of the command line, and writes it into a page OVMF has reserved for it.
//! That page is imported like any other, so **the digests of the kernel,
//! initrd and cmdline end up inside the measurement** - which is what makes
//! "this VM booted the image I published, with the arguments I published" a
//! checkable statement rather than an operator's assertion.
//!
//! oCCAM needs the same bytes on the server side. Given a customer's three
//! digests, an expected measurement can be computed here and compared against
//! the one in the report, instead of the control plane accepting whatever
//! measurement an operator declares as the reference. The customer supplies
//! digests rather than images: hashing a kernel and an initrd is something
//! they can do locally, and uploading hundreds of megabytes to be hashed here
//! is not.
//!
//! # The bytes have to be identical, or none of this means anything
//!
//! This is a reimplementation of a structure defined by someone else's code.
//! There is no negotiation and no error: if a single byte differs from what
//! QEMU emitted, the page hashes differently, the measurement differs, and
//! every genuine report is rejected as a mismatch - with both sides logging
//! themselves behaving exactly as written. A wrong byte here does not produce
//! a failure that points at itself; it produces a plausible number that never
//! matches anything.
//!
//! The reference is `sevsnpmeasure/sev_hashes.py` (IBM, Apache-2.0), itself a
//! reimplementation of QEMU's `sev_add_kernel_loader_hashes` in
//! `target/i386/sev.c`. The layout below was read from it field by field.
//!
//! ```text
//! SevHashTableEntry  (packed, little-endian)          50 bytes
//!     guid    : 16   the entry's GUID, mixed-endian
//!     length  :  2   = 50, this entry's own size
//!     hash    : 32   SHA-256
//!
//! SevHashTable       (packed, little-endian)         168 bytes
//!     guid    : 16   the table GUID, mixed-endian
//!     length  :  2   = 168, this table's own size
//!     cmdline : 50   first
//!     initrd  : 50   second
//!     kernel  : 50   last
//!
//! PaddedSevHashTable                                 176 bytes
//!     the table, then zeroes to the next multiple of 16
//! ```
//!
//! # Three ways to get this wrong that all still compile
//!
//! 1. **The command line is hashed with a trailing NUL.** QEMU hashes
//!    `cmdline ‖ 0x00`, because what it hashes is the C string the guest
//!    receives. An *empty* command line is therefore `SHA256(0x00)` and not
//!    `SHA256("")` - two different 32-byte values, both of which look
//!    perfectly reasonable in a log.
//! 2. **An absent initrd is `SHA256("")`**, the hash of empty input. Not
//!    zeroes, not an omitted entry: the entry is present and carries the
//!    digest of nothing.
//! 3. **The GUIDs are stored mixed-endian**, the layout Python calls
//!    `uuid.bytes_le` - the first three fields byte-swapped, the last eight
//!    bytes as written. `9438d606-…` starts with `06 d6 38 94`, not
//!    `94 38 d6 06`. Get this wrong and everything keeps working while
//!    producing the wrong page.
//!
//! Only the first of these can be got wrong by a *caller*, which is why
//! [`cmdline_hash`] and [`initrd_hash`] are public: anyone who needs one of
//! those digests on its own must take it from here rather than reimplement
//! the rule and be wrong somewhere this module cannot see.
//!
//! # The table is not what gets measured; the page is
//!
//! The 176 bytes are never hashed on their own. QEMU writes them into the
//! 4096-byte page OVMF reserved, at an offset within that page, and it is the
//! whole page - table plus the zeroes on either side of it - that the
//! hypervisor imports and the PSP measures. [`hash_table_page`] does that
//! placement, and the offset it takes is the low twelve bits of the address
//! in the firmware's GUIDed table, `sev_hashes_table_gpa & 0xfff`.
//!
//! This matters because the offset is a fourth input to the measurement, and
//! an invisible one. A byte-perfect table at the wrong offset fails in
//! exactly the way a wrong table fails: a different page, a different
//! measurement, every genuine report rejected, and nothing anywhere saying
//! which of the four inputs was wrong.
//!
//! # What this does not do
//!
//! It builds the table and places it in its page. It does not compute a
//! launch measurement and does not verify anything. It also cannot tell
//! whether the VM it describes was launched with `kernel-hashes=on` at all -
//! a guest booted without it has no such page, and an expected measurement
//! computed from this table will simply never match.
//!
//! Nothing here has been checked against a page produced by a real QEMU. The
//! vectors in the tests come from the reference implementation's documented
//! structure, not from hardware; see the deployment note in `CLAUDE.md`.

use crate::crypto::sha256;

/// Length of a GUID in its stored, mixed-endian form.
const GUID_LEN: usize = 16;

/// The `length` field every entry carries: its own size in bytes.
///
/// Stored in the entry, rather than merely known to the reader, because this
/// is a GUID-addressed table that a consumer walks without knowing in advance
/// which entries it holds.
pub const ENTRY_LEN: u16 = 50;

/// The `length` field the table carries: `16 + 2 + 3 * 50`.
pub const HASH_TABLE_LEN: u16 = 168;

/// The alignment the table is padded up to before it is placed in the page.
const TABLE_ALIGNMENT: usize = 16;

/// Length of the padded table, which is what [`padded_hash_table`] returns:
/// 168 rounded up to the next multiple of 16.
///
/// The eight padding bytes are measured along with everything else, so they
/// are part of this structure and not a caller's concern.
pub const PADDED_HASH_TABLE_LEN: usize = 176;

/// Length of the page the table is placed in, which is what
/// [`hash_table_page`] returns: one guest page.
///
/// Measurement happens a page at a time, so this - not
/// [`PADDED_HASH_TABLE_LEN`] - is the unit that reaches the PSP.
pub const HASH_TABLE_PAGE_LEN: usize = 4096;

/// Build the 16 stored bytes of a GUID from its textual fields.
///
/// The mixed-endian layout: `Data1` as a little-endian `u32`, `Data2` and
/// `Data3` as little-endian `u16`, then `Data4` - the last two textual
/// groups - copied in the order it is written. Expressed as a function of the
/// textual fields rather than as sixteen opaque bytes, so the constants below
/// can be read against the GUIDs as they appear in QEMU's source.
const fn guid_le(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> [u8; GUID_LEN] {
    let a = data1.to_le_bytes();
    let b = data2.to_le_bytes();
    let c = data3.to_le_bytes();
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], data4[0], data4[1], data4[2], data4[3],
        data4[4], data4[5], data4[6], data4[7],
    ]
}

/// Table header: `9438d606-4f22-4cc9-b479-a793d411fd21`.
const HEADER_GUID: [u8; GUID_LEN] = guid_le(
    0x9438_d606,
    0x4f22,
    0x4cc9,
    [0xb4, 0x79, 0xa7, 0x93, 0xd4, 0x11, 0xfd, 0x21],
);

/// Kernel entry: `4de79437-abd2-427f-b835-d5b172d2045b`.
const KERNEL_GUID: [u8; GUID_LEN] = guid_le(
    0x4de7_9437,
    0xabd2,
    0x427f,
    [0xb8, 0x35, 0xd5, 0xb1, 0x72, 0xd2, 0x04, 0x5b],
);

/// Initrd entry: `44baf731-3a2f-4bd7-9af1-41e29169781d`.
const INITRD_GUID: [u8; GUID_LEN] = guid_le(
    0x44ba_f731,
    0x3a2f,
    0x4bd7,
    [0x9a, 0xf1, 0x41, 0xe2, 0x91, 0x69, 0x78, 0x1d],
);

/// Cmdline entry: `97d02dd8-bd20-4c94-aa78-e7714d36ab2a`.
const CMDLINE_GUID: [u8; GUID_LEN] = guid_le(
    0x97d0_2dd8,
    0xbd20,
    0x4c94,
    [0xaa, 0x78, 0xe7, 0x71, 0x4d, 0x36, 0xab, 0x2a],
);

/// The digest QEMU computes for a command line.
///
/// `SHA256(cmdline ‖ 0x00)`. The trailing NUL is not padding and is not
/// optional: what QEMU hashes is the NUL-terminated C string the guest is
/// handed. An empty command line therefore hashes `&[0x00]` - one byte - and
/// not the empty input.
///
/// Public because a caller that needs this digest on its own - to show it to
/// a customer, or to compare against one they computed - must get it from
/// here rather than writing `sha256(cmdline)` and being wrong in a way that
/// only ever surfaces as a measurement mismatch.
#[must_use]
pub fn cmdline_hash(cmdline: &str) -> [u8; 32] {
    let mut buf = Vec::with_capacity(cmdline.len() + 1);
    buf.extend_from_slice(cmdline.as_bytes());
    buf.push(0x00);
    sha256(&buf)
}

/// The digest that goes in the initrd entry, present or absent.
///
/// `None` is the hash of *empty input*, which is what QEMU stores when no
/// initrd was given. The entry exists either way; there is no encoding of
/// "no initrd" beyond this value, so a guest with no initrd and a guest with
/// a zero-length one measure identically.
#[must_use]
pub fn initrd_hash(initrd_sha256: Option<&[u8; 32]>) -> [u8; 32] {
    initrd_sha256.map_or_else(|| sha256(&[]), |digest| *digest)
}

/// Append one 50-byte entry.
fn push_entry(out: &mut Vec<u8>, guid: &[u8; GUID_LEN], hash: &[u8; 32]) {
    out.extend_from_slice(guid);
    out.extend_from_slice(&ENTRY_LEN.to_le_bytes());
    out.extend_from_slice(hash);
}

/// Build the padded kernel hashes table: [`PADDED_HASH_TABLE_LEN`] bytes,
/// identical to what QEMU writes into the page OVMF reserved.
///
/// The inputs are digests, not images, because that is what a customer can
/// supply. `kernel_sha256` is the SHA-256 of the whole kernel file,
/// `initrd_sha256` the SHA-256 of the whole initrd file or `None` when there
/// is none (see [`initrd_hash`]), and `cmdline` the string QEMU was given as
/// `-append`, hashed with its terminating NUL (see [`cmdline_hash`]).
///
/// `cmdline` must be exactly the command line the guest receives, including
/// anything a tool appended to it. A command line differing by one space is a
/// different measurement.
///
/// The entries are written cmdline, initrd, kernel - the order the structure
/// declares, which is not the order anyone says them in.
///
/// # Panics
///
/// It does not. In debug builds it asserts that the table it assembled is
/// [`HASH_TABLE_LEN`] bytes before padding, so that a future edit to the
/// layout cannot be silently truncated back to the right total length.
#[must_use]
pub fn padded_hash_table(
    kernel_sha256: &[u8; 32],
    initrd_sha256: Option<&[u8; 32]>,
    cmdline: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(PADDED_HASH_TABLE_LEN);
    out.extend_from_slice(&HEADER_GUID);
    out.extend_from_slice(&HASH_TABLE_LEN.to_le_bytes());

    push_entry(&mut out, &CMDLINE_GUID, &cmdline_hash(cmdline));
    push_entry(&mut out, &INITRD_GUID, &initrd_hash(initrd_sha256));
    push_entry(&mut out, &KERNEL_GUID, kernel_sha256);

    debug_assert_eq!(
        out.len(),
        usize::from(HASH_TABLE_LEN),
        "the assembled table must be the size its own length field declares"
    );

    // Zero padding up to the alignment. The padding is measured, so it has to
    // be zeroes and it has to be exactly this many.
    out.resize(PADDED_HASH_TABLE_LEN, 0x00);
    out
}

/// What a caller can get wrong about the placement.
///
/// One variant, and it exists rather than being an assertion because the
/// offset is derived from an address in firmware a customer uploads. A panic
/// on customer input in a request handler is a denial of service with extra
/// steps, the same reason [`crate::snp_launch_digest::DigestError`] exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashTablePageError {
    /// An offset that does not leave [`PADDED_HASH_TABLE_LEN`] bytes before
    /// the end of the page.
    ///
    /// The reference implementation asserts only `offset < 4096` and then
    /// concatenates, so every offset from 3921 to 4095 gets past its check
    /// and fails afterwards, on the length of what it assembled, rather than
    /// on the offset that was actually wrong. This is stricter on purpose:
    /// a buffer that is not [`HASH_TABLE_PAGE_LEN`] bytes is not a page and
    /// cannot be measured as one, and the caller should be told which number
    /// it got wrong.
    TableDoesNotFit {
        /// The offset that was offered, in bytes from the start of the page.
        offset: usize,
    },
}

impl std::fmt::Display for HashTablePageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TableDoesNotFit { offset } => write!(
                f,
                "a {PADDED_HASH_TABLE_LEN}-byte hashes table does not fit in a \
                 {HASH_TABLE_PAGE_LEN}-byte page at offset {offset}; the last \
                 offset that works is {}",
                HASH_TABLE_PAGE_LEN - PADDED_HASH_TABLE_LEN
            ),
        }
    }
}

impl std::error::Error for HashTablePageError {}

/// Build the whole [`HASH_TABLE_PAGE_LEN`]-byte page: zeroes, the padded
/// table at `offset`, zeroes.
///
/// This is the buffer to hand to a launch-measurement accumulator as one
/// NORMAL page. The table on its own is never measured; see the module docs.
///
/// `offset` is the low twelve bits of the address OVMF reserved for the
/// table - `sev_hashes_table_gpa & 0xfff` - and the rest of that address is
/// the page's own GPA, which is the accumulator's business and not this
/// function's. The remaining arguments are exactly those of
/// [`padded_hash_table`].
///
/// A correct table placed at the wrong offset is a different page and so a
/// different measurement: it fails identically to a wrong table, with nothing
/// in any log distinguishing the two. The offset is an input to the
/// measurement, not a formatting detail.
///
/// # Errors
///
/// [`HashTablePageError::TableDoesNotFit`] if `offset` leaves fewer than
/// [`PADDED_HASH_TABLE_LEN`] bytes in the page - anything above 3920. The
/// reference asserts only `offset < 4096`, which lets 3921 through and then
/// fails on the buffer it built; refusing here is the difference between a
/// failure about a length and an error that names the offset.
pub fn hash_table_page(
    offset: usize,
    kernel_sha256: &[u8; 32],
    initrd_sha256: Option<&[u8; 32]>,
    cmdline: &str,
) -> Result<[u8; HASH_TABLE_PAGE_LEN], HashTablePageError> {
    let end = offset
        .checked_add(PADDED_HASH_TABLE_LEN)
        .ok_or(HashTablePageError::TableDoesNotFit { offset })?;
    if end > HASH_TABLE_PAGE_LEN {
        return Err(HashTablePageError::TableDoesNotFit { offset });
    }

    let table = padded_hash_table(kernel_sha256, initrd_sha256, cmdline);
    let mut page = [0x00_u8; HASH_TABLE_PAGE_LEN];
    page[offset..end].copy_from_slice(&table);
    Ok(page)
}

#[cfg(test)]
mod tests {
    use super::{
        cmdline_hash, hash_table_page, initrd_hash, padded_hash_table, HashTablePageError,
        ENTRY_LEN, HASH_TABLE_LEN, HASH_TABLE_PAGE_LEN, PADDED_HASH_TABLE_LEN, TABLE_ALIGNMENT,
    };
    use sha2::{Digest as _, Sha256};

    /// Offsets into the padded table, written out rather than computed, so a
    /// test cannot follow the implementation's arithmetic into the same
    /// mistake.
    const TABLE_GUID_AT: usize = 0;
    const TABLE_LENGTH_AT: usize = 16;
    const CMDLINE_ENTRY_AT: usize = 18;
    const INITRD_ENTRY_AT: usize = 68;
    const KERNEL_ENTRY_AT: usize = 118;
    const PADDING_AT: usize = 168;

    /// Within an entry: 16 bytes of GUID, 2 of length, then the hash.
    const ENTRY_LENGTH_OFFSET: usize = 16;
    const ENTRY_HASH_OFFSET: usize = 18;

    /// SHA-256 built here rather than through `crate::crypto`, so the tests
    /// do not restate the implementation's own call.
    fn digest(data: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(&Sha256::digest(data));
        out
    }

    fn from_hex(s: &str) -> Vec<u8> {
        assert_eq!(s.len() % 2, 0, "a hex string has an even number of digits");
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("hex digits"))
            .collect()
    }

    fn sample() -> Vec<u8> {
        padded_hash_table(
            &digest(b"a kernel image"),
            Some(&digest(b"an initrd image")),
            "console=ttyS0",
        )
    }

    fn sample_page(offset: usize) -> [u8; 4096] {
        hash_table_page(
            offset,
            &digest(b"a kernel image"),
            Some(&digest(b"an initrd image")),
            "console=ttyS0",
        )
        .expect("the sample offsets all leave room for 176 bytes")
    }

    #[test]
    fn a_fixed_input_produces_exactly_these_bytes() {
        // The whole module in one assertion. These bytes were produced
        // independently, from the reference implementation's documented
        // structure rather than by running this code, so this test fails if
        // the layout here drifts from the reference - the only failure mode
        // that matters and the one no other test in this file can see.
        let expected = from_hex(concat!(
            // table GUID, mixed-endian
            "06d63894224fc94cb479a793d411fd21",
            // length = 168, little-endian
            "a800",
            // cmdline entry: GUID, length = 50, SHA256("console=ttyS0\0")
            "d82dd09720bd944caa78e7714d36ab2a",
            "3200",
            "f18aae9b3c09e55bc3047ad361e2442d7c53372470b2958fb83293209a784f71",
            // initrd entry: GUID, length = 50, SHA256("an initrd image")
            "31f7ba442f3ad74b9af141e29169781d",
            "3200",
            "2db0e3676779b1e0cc3b60ab52254cc984107e1bac5de004030cf55dd444017e",
            // kernel entry: GUID, length = 50, SHA256("a kernel image")
            "3794e74dd2ab7f42b835d5b172d2045b",
            "3200",
            "b3882def69476a5d5e11fe60fbcb76f60398495daebc9508bcd1215a76a3169d",
            // padding to 176
            "0000000000000000",
        ));
        assert_eq!(sample(), expected);
    }

    #[test]
    fn the_table_is_176_bytes_and_declares_168() {
        let table = sample();
        assert_eq!(table.len(), PADDED_HASH_TABLE_LEN);
        assert_eq!(table.len(), 176);
        assert_eq!(
            u16::from_le_bytes([table[TABLE_LENGTH_AT], table[TABLE_LENGTH_AT + 1]]),
            168
        );
        assert_eq!(HASH_TABLE_LEN, 168);
    }

    #[test]
    fn every_entry_declares_fifty_bytes() {
        let table = sample();
        for at in [CMDLINE_ENTRY_AT, INITRD_ENTRY_AT, KERNEL_ENTRY_AT] {
            let field = at + ENTRY_LENGTH_OFFSET;
            assert_eq!(
                u16::from_le_bytes([table[field], table[field + 1]]),
                50,
                "the entry at {at} must declare its own size"
            );
        }
        assert_eq!(ENTRY_LEN, 50);
    }

    #[test]
    fn the_header_guid_is_mixed_endian_at_offset_zero() {
        // 9438d606-4f22-4cc9-b479-a793d411fd21 stored as uuid.bytes_le: the
        // first three groups byte-swapped, the last two as written. Spelled
        // out byte by byte because this is the error that changes nothing
        // visible and every measurement.
        let table = sample();
        assert_eq!(
            &table[TABLE_GUID_AT..TABLE_GUID_AT + 16],
            &[
                0x06, 0xd6, 0x38, 0x94, 0x22, 0x4f, 0xc9, 0x4c, 0xb4, 0x79, 0xa7, 0x93, 0xd4, 0x11,
                0xfd, 0x21,
            ]
        );
        // And it is *not* the textual byte order, which is what a careless
        // transcription produces.
        assert_ne!(
            &table[TABLE_GUID_AT..TABLE_GUID_AT + 16],
            &[
                0x94, 0x38, 0xd6, 0x06, 0x4f, 0x22, 0x4c, 0xc9, 0xb4, 0x79, 0xa7, 0x93, 0xd4, 0x11,
                0xfd, 0x21,
            ]
        );
    }

    #[test]
    fn the_entries_are_cmdline_then_initrd_then_kernel() {
        // The order of the struct, which is not the order the documentation
        // or anybody's vocabulary puts them in.
        let table = sample();
        let guid_at = |at: usize| table[at..at + 16].to_vec();

        assert_eq!(
            guid_at(CMDLINE_ENTRY_AT),
            vec![
                0xd8, 0x2d, 0xd0, 0x97, 0x20, 0xbd, 0x94, 0x4c, 0xaa, 0x78, 0xe7, 0x71, 0x4d, 0x36,
                0xab, 0x2a,
            ],
            "cmdline comes first"
        );
        assert_eq!(
            guid_at(INITRD_ENTRY_AT),
            vec![
                0x31, 0xf7, 0xba, 0x44, 0x2f, 0x3a, 0xd7, 0x4b, 0x9a, 0xf1, 0x41, 0xe2, 0x91, 0x69,
                0x78, 0x1d,
            ],
            "initrd second"
        );
        assert_eq!(
            guid_at(KERNEL_ENTRY_AT),
            vec![
                0x37, 0x94, 0xe7, 0x4d, 0xd2, 0xab, 0x7f, 0x42, 0xb8, 0x35, 0xd5, 0xb1, 0x72, 0xd2,
                0x04, 0x5b,
            ],
            "kernel last"
        );
    }

    #[test]
    fn each_digest_lands_in_its_own_entry() {
        // Swapping the kernel and initrd hashes would leave a table of the
        // right length, with the right GUIDs, in the right order.
        let kernel = digest(b"a kernel image");
        let initrd = digest(b"an initrd image");
        let table = sample();

        let hash_at =
            |at: usize| table[at + ENTRY_HASH_OFFSET..at + ENTRY_HASH_OFFSET + 32].to_vec();
        assert_eq!(
            hash_at(CMDLINE_ENTRY_AT),
            cmdline_hash("console=ttyS0").to_vec()
        );
        assert_eq!(hash_at(INITRD_ENTRY_AT), initrd.to_vec());
        assert_eq!(hash_at(KERNEL_ENTRY_AT), kernel.to_vec());
    }

    #[test]
    fn the_command_line_is_hashed_with_a_trailing_nul() {
        assert_eq!(cmdline_hash("console=ttyS0"), digest(b"console=ttyS0\x00"));
        assert_ne!(cmdline_hash("console=ttyS0"), digest(b"console=ttyS0"));
    }

    #[test]
    fn an_empty_command_line_is_the_hash_of_one_nul_byte() {
        // Both halves asserted, so the rule cannot regress into SHA256("")
        // while every other test still passes.
        assert_eq!(cmdline_hash(""), digest(&[0u8]));
        assert_ne!(cmdline_hash(""), digest(b""));
        // The two constants spelled out: SHA-256 of a single zero byte, and
        // SHA-256 of nothing at all. Easy to confuse, trivial to check
        // against any other tool.
        assert_eq!(
            cmdline_hash("").to_vec(),
            from_hex("6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d")
        );
        assert_eq!(
            digest(b"").to_vec(),
            from_hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
    }

    #[test]
    fn an_absent_initrd_is_the_hash_of_empty_input() {
        // Not zeroes, and not a missing entry.
        let table = padded_hash_table(&digest(b"a kernel image"), None, "console=ttyS0");
        let at = INITRD_ENTRY_AT + ENTRY_HASH_OFFSET;
        assert_eq!(table[at..at + 32].to_vec(), digest(b"").to_vec());
        assert_ne!(table[at..at + 32].to_vec(), [0u8; 32].to_vec());
        assert_eq!(initrd_hash(None), digest(b""));
    }

    #[test]
    fn an_absent_initrd_measures_the_same_as_an_empty_one() {
        // A caller that hashed a zero-length initrd file gets the same bytes
        // as a caller that had no initrd at all. That is the reference's
        // behaviour, asserted here so nobody "fixes" it into a distinct
        // encoding that QEMU would never produce.
        let kernel = digest(b"a kernel image");
        let absent = padded_hash_table(&kernel, None, "");
        let empty_file = padded_hash_table(&kernel, Some(&digest(b"")), "");
        assert_eq!(absent, empty_file);
    }

    #[test]
    fn the_padding_is_zero_and_rounds_up_to_sixteen() {
        let table = sample();
        assert_eq!(
            usize::from(HASH_TABLE_LEN).next_multiple_of(TABLE_ALIGNMENT),
            PADDED_HASH_TABLE_LEN,
            "168 rounded up to a multiple of 16 is 176"
        );
        assert_eq!(table.len() - PADDING_AT, 8);
        assert!(
            table[PADDING_AT..].iter().all(|b| *b == 0),
            "the padding is measured, so it has to be zeroes"
        );
    }

    #[test]
    fn two_calls_with_the_same_inputs_are_identical() {
        // A pure function of three digests and a string: an expected
        // measurement recomputed tomorrow has to be the same one.
        assert_eq!(sample(), sample());
    }

    #[test]
    fn every_input_changes_the_bytes() {
        let kernel = digest(b"a kernel image");
        let initrd = digest(b"an initrd image");
        let base = padded_hash_table(&kernel, Some(&initrd), "console=ttyS0");

        assert_ne!(
            base,
            padded_hash_table(&digest(b"another kernel"), Some(&initrd), "console=ttyS0")
        );
        assert_ne!(
            base,
            padded_hash_table(&kernel, Some(&digest(b"another initrd")), "console=ttyS0")
        );
        assert_ne!(
            base,
            padded_hash_table(&kernel, Some(&initrd), "console=ttyS0 quiet")
        );
        // One trailing space: a different measurement, and nothing in a log
        // would say why.
        assert_ne!(
            base,
            padded_hash_table(&kernel, Some(&initrd), "console=ttyS0 ")
        );
        assert_ne!(base, padded_hash_table(&kernel, None, "console=ttyS0"));
    }

    #[test]
    fn a_page_is_exactly_one_guest_page() {
        // Spelled as a literal as well as against the constant: the thing
        // being asserted is that the buffer is the size the PSP measures at,
        // and a constant that drifted would agree with itself.
        assert_eq!(sample_page(0x100).len(), 4096);
        assert_eq!(sample_page(0x100).len(), HASH_TABLE_PAGE_LEN);
    }

    #[test]
    fn the_table_lands_at_the_offset_and_the_rest_of_the_page_is_zero() {
        // The placement itself. Everything outside the 176 bytes is measured
        // too, so "the table is in there somewhere" is not the property - the
        // property is that it is at this offset and that nothing else is
        // anywhere.
        let offset = 0x2A0;
        let page = sample_page(offset);
        let table = sample();

        assert_eq!(
            &page[offset..offset + 176],
            &table[..],
            "the table at 0x2A0"
        );
        assert!(
            page[..offset].iter().all(|b| *b == 0),
            "everything before the table is zero"
        );
        assert!(
            page[offset + 176..].iter().all(|b| *b == 0),
            "everything after the table is zero"
        );
    }

    #[test]
    fn at_offset_zero_the_header_guid_starts_at_the_first_byte() {
        // The degenerate placement, asserted separately because an
        // off-by-one in the copy is invisible at any other offset that is
        // also surrounded by zeroes.
        let page = sample_page(0);
        assert_eq!(
            &page[0..16],
            &[
                0x06, 0xd6, 0x38, 0x94, 0x22, 0x4f, 0xc9, 0x4c, 0xb4, 0x79, 0xa7, 0x93, 0xd4, 0x11,
                0xfd, 0x21,
            ]
        );
        assert!(
            page[176..].iter().all(|b| *b == 0),
            "and nothing but zeroes after it"
        );
    }

    #[test]
    fn an_offset_with_no_room_for_the_table_is_refused() {
        // The reference asserts only `offset < 4096`, so 3921 and 4095 get
        // past it and fail later on the buffer's length. Refused up front
        // instead: a page that is not 4096 bytes cannot be measured, and an
        // error naming the offset is the only thing that says which of the
        // four inputs to fix.
        let kernel = digest(b"a kernel image");
        let refused = |offset: usize| {
            hash_table_page(offset, &kernel, None, "console=ttyS0")
                .expect_err("an offset with no room must be refused")
        };

        assert_eq!(
            refused(3921),
            HashTablePageError::TableDoesNotFit { offset: 3921 }
        );
        assert_eq!(
            refused(4095),
            HashTablePageError::TableDoesNotFit { offset: 4095 }
        );
        assert_eq!(
            refused(4096),
            HashTablePageError::TableDoesNotFit { offset: 4096 }
        );
        assert_eq!(
            refused(usize::MAX),
            HashTablePageError::TableDoesNotFit { offset: usize::MAX },
            "and the addition that checks it does not wrap"
        );

        // 3920 is the last offset that fits: 4096 - 176, written out so that
        // the boundary is asserted and not merely described.
        assert_eq!(4096 - 176, 3920);
        let page = hash_table_page(3920, &kernel, None, "console=ttyS0").expect("3920 fits");
        assert_eq!(page.len(), 4096);
        assert_eq!(
            &page[3920..],
            &padded_hash_table(&kernel, None, "console=ttyS0")[..],
            "the last byte of the table is the last byte of the page"
        );

        // The message names the offset and the offset that would have worked,
        // because an operator reads it with no other context.
        let text = HashTablePageError::TableDoesNotFit { offset: 3921 }.to_string();
        assert!(text.contains("3921"), "{text}");
        assert!(text.contains("3920"), "{text}");
    }

    #[test]
    fn two_pages_from_the_same_inputs_are_identical() {
        // Same reason as for the table: an expected measurement recomputed
        // tomorrow has to be the same one.
        assert_eq!(sample_page(0x100), sample_page(0x100));
    }

    #[test]
    fn a_different_offset_is_a_different_page() {
        // The offset is a fourth input to the measurement. A correct table at
        // the wrong offset fails exactly like a wrong table, and this is the
        // assertion that says the offset is carried at all rather than being
        // accepted and dropped.
        assert_ne!(sample_page(0x000), sample_page(0x100));
        assert_ne!(sample_page(0x100), sample_page(0x101));
    }
}
