//! The on-disk form of a policy's measurement and signer whitelists.
//!
//! # Why this is in `shared`
//!
//! Two services write the `policies` table. `policy-engine` serialises the
//! whitelists, encrypts them with the tenant's OKMS key and inserts; `api-gw`
//! runs its own `INSERT` for `POST /api/v1/policies`. Until 2026-09-07 the
//! second one bound **empty byte arrays** to both whitelist columns, because
//! `CreatePolicyRequest` had no field for them at all - so a policy created
//! through the documented API identified no permitted measurement and no
//! permitted signer, and the production evaluator refused every attestation
//! under it (`pg_store.rs`: *"policy identifies no permitted measurement or
//! signer"*).
//!
//! The format lives here so that the two writers cannot drift apart again.
//!
//! # The formats (2026-09-28)
//!
//! Each entry is a [`Measurement`], 32 bytes (SHA-256: a GPU measurement)
//! or 48 (SHA-384: SEV-SNP `MEASUREMENT`, TDX `MRTD`). Until
//! 2026-09-28 this module refused 48-byte digests, and the verifier kept the
//! first 32 bytes of each SHA-384 value, so a whitelist named a prefix and not
//! the measurement. That is over: see `docs/architecture/measurement-length.md`.
//!
//! | `whitelist_format` | layout | columns encrypted |
//! |---|---|---|
//! | 1 | 32-byte digests concatenated | MRENCLAVE only |
//! | 2 | 32-byte digests concatenated | both |
//! | 3 | `len ‖ digest`, repeated; `len` is `0x20` or `0x30` | both |
//!
//! Every new row is format 3 ([`CURRENT_FORMAT`]). Formats 1 and 2 are still
//! read, and yield 32-byte measurements: they match a 32-byte value, and no
//! SEV-SNP or TDX one, since those are 48 bytes now and no prefix comparison
//! exists anywhere. That is the clean cutover the user decided on 2026-09-28:
//! a tenant registers its images again and signs again.
//!
//! In every format an empty buffer is an empty whitelist, which is a
//! *refusal* at evaluation time and not a wildcard. A buffer that is not a
//! whole number of entries is an error, never a short read: a whitelist that
//! silently loses its last entry is a policy that silently stops naming a
//! build. The format is read from the row, never guessed from the buffer -
//! a format-3 buffer of 96 bytes is not three 32-byte digests.

use crate::measurement::{Measurement, MeasurementError};

/// Why a digest or a stored whitelist was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WhitelistError {
    /// The string is not hexadecimal.
    #[error("not hexadecimal")]
    NotHex,

    /// A digest of neither 32 nor 48 bytes.
    #[error(
        "a measurement is 32 bytes (64 hex characters) or 48 bytes (96 hex \
         characters), got {got} bytes"
    )]
    WrongLength {
        /// What the caller actually supplied.
        got: usize,
    },

    /// A stored whitelist that is not a whole number of entries, or whose
    /// entry at `offset` names a length other than 32 or 48.
    #[error("the stored whitelist is malformed at byte {offset}")]
    Malformed {
        /// Where the first entry that could not be read starts.
        offset: usize,
    },

    /// A `whitelist_format` this build does not know.
    #[error("whitelist_format {format} is unknown to this build")]
    UnknownFormat {
        /// The format read from the row.
        format: i16,
    },
}

impl From<MeasurementError> for WhitelistError {
    fn from(e: MeasurementError) -> Self {
        match e {
            MeasurementError::NotHex => Self::NotHex,
            MeasurementError::WrongLength { got } => Self::WrongLength { got },
        }
    }
}

/// Parse one hex digest into a whitelist entry: 64 or 96 characters, trimmed,
/// either case.
///
/// # Errors
///
/// [`WhitelistError::NotHex`] for a non-hexadecimal or odd-length string,
/// [`WhitelistError::WrongLength`] for any length but 32 or 48 bytes. Nothing
/// is truncated.
pub fn parse_hex_digest(hex: &str) -> Result<Measurement, WhitelistError> {
    Ok(Measurement::from_hex(hex)?)
}

/// Parse a list of hex digests, reporting the index of the first bad one.
///
/// # Errors
///
/// The index of the first entry [`parse_hex_digest`] rejects, and its error.
/// The index is part of the contract: a tenant pasting a dozen measurements
/// needs to know which one is wrong, not that one of them is.
pub fn parse_hex_digests(hexes: &[String]) -> Result<Vec<Measurement>, (usize, WhitelistError)> {
    hexes
        .iter()
        .enumerate()
        .map(|(i, h)| parse_hex_digest(h).map_err(|e| (i, e)))
        .collect()
}

/// The stored form, format 3: `len ‖ digest` per entry, in the order given.
#[must_use]
pub fn serialize(digests: &[Measurement]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(digests.iter().map(|d| 1 + d.len()).sum());
    for d in digests {
        d.encode_into(&mut buf);
    }
    buf
}

/// Read a stored whitelist back, in the format its row names.
///
/// Formats 1 and 2 are 32-byte concatenations; format 3 is length-prefixed.
/// An empty buffer is an empty whitelist in every format.
///
/// # Errors
///
/// [`WhitelistError::Malformed`] when the buffer is not a whole number of
/// entries or an entry names a length other than 32 or 48, and
/// [`WhitelistError::UnknownFormat`] for a format this build does not know.
pub fn deserialize(data: &[u8], format: i16) -> Result<Vec<Measurement>, WhitelistError> {
    match format {
        FORMAT_MRSIGNER_PLAINTEXT | FORMAT_BOTH_ENCRYPTED => deserialize_legacy(data),
        FORMAT_LENGTH_PREFIXED => deserialize_length_prefixed(data),
        _ => Err(WhitelistError::UnknownFormat { format }),
    }
}

/// Formats 1 and 2: 32-byte digests concatenated.
fn deserialize_legacy(data: &[u8]) -> Result<Vec<Measurement>, WhitelistError> {
    const LEGACY: usize = Measurement::SHA256_LEN;
    if !data.len().is_multiple_of(LEGACY) {
        return Err(WhitelistError::Malformed {
            offset: data.len() - data.len() % LEGACY,
        });
    }
    // `as_chunks` rather than `chunks_exact`: the size is a constant, and the
    // remainder is empty because the length was checked just above.
    Ok(data.as_chunks::<LEGACY>().0.iter().copied().map(Measurement::from).collect())
}

/// Format 3: `len ‖ digest`, repeated.
fn deserialize_length_prefixed(data: &[u8]) -> Result<Vec<Measurement>, WhitelistError> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at < data.len() {
        let len = usize::from(data[at]);
        if len != Measurement::SHA256_LEN && len != Measurement::SHA384_LEN {
            return Err(WhitelistError::Malformed { offset: at });
        }
        let body = data
            .get(at + 1..at + 1 + len)
            .ok_or(WhitelistError::Malformed { offset: at })?;
        out.push(Measurement::from_bytes(body)?);
        at += 1 + len;
    }
    Ok(out)
}

/// Lowercase hex, for reading a whitelist entry - or any digest - back out.
///
/// Generic over the bytes so that a SHA-256 policy digest (`[u8; 32]`) and a
/// [`Measurement`] print through the same function: `to_hex(&measurement)`
/// and `to_hex(&digest)` both compile.
#[must_use]
pub fn to_hex<B: AsRef<[u8]> + ?Sized>(digest: &B) -> String {
    crate::measurement::hex_lower(digest.as_ref())
}

// =============================================================================
// The stored shape, and which format names it
// =============================================================================

/// `whitelist_format` 1: MRENCLAVE encrypted, MRSIGNER in the clear, 32-byte
/// digests concatenated.
///
/// Every row written before 2026-09-10 is in this shape, including the ones
/// `api-gw` wrote - the column name said `_enc` and the value was not.
pub const FORMAT_MRSIGNER_PLAINTEXT: i16 = 1;

/// `whitelist_format` 2: both columns encrypted with the tenant key, 32-byte
/// digests concatenated.
pub const FORMAT_BOTH_ENCRYPTED: i16 = 2;

/// `whitelist_format` 3 (2026-09-28): both columns encrypted, entries
/// length-prefixed, 32 or 48 bytes each.
pub const FORMAT_LENGTH_PREFIXED: i16 = 3;

/// The format a new row is written in, by whichever service writes it.
///
/// `policy-engine` and `api-gw` both insert into `policies`. They used to
/// disagree about the MRSIGNER column - the engine encrypted it and the
/// gateway did not - which was invisible because each service read back
/// what it had written. One constant, so that a row's shape depends on the
/// release and not on which handler happened to create it.
pub const CURRENT_FORMAT: i16 = FORMAT_LENGTH_PREFIXED;

/// Which of a row's two whitelist columns are ciphertext.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredShape {
    /// Whether `mrenclave_whitelist_enc` holds ciphertext.
    pub mrenclave_encrypted: bool,
    /// Whether `mrsigner_whitelist_enc` holds ciphertext.
    pub mrsigner_encrypted: bool,
}

/// What a `policies.whitelist_format` value means, or `None` if this build
/// does not know that format.
///
/// The knowledge of what each format means is the thing that can drift
/// between the two services, so it lives here and not in either of them.
/// Guessing from the buffer instead is not sound: a ciphertext can be any
/// length, including a multiple of 32, so it can look exactly like the
/// plaintext form.
///
/// An unknown format is `None` rather than a fall back to plaintext.
/// Reading ciphertext as digests yields a whitelist of garbage, and a policy
/// whose entries are garbage refuses every attestation for a reason nobody
/// can find.
#[must_use]
pub const fn stored_shape(format: i16) -> Option<StoredShape> {
    match format {
        FORMAT_MRSIGNER_PLAINTEXT => Some(StoredShape {
            mrenclave_encrypted: true,
            mrsigner_encrypted: false,
        }),
        FORMAT_BOTH_ENCRYPTED | FORMAT_LENGTH_PREFIXED => Some(StoredShape {
            mrenclave_encrypted: true,
            mrsigner_encrypted: true,
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m32(b: u8) -> Measurement {
        Measurement::from([b; 32])
    }

    fn m48(b: u8) -> Measurement {
        Measurement::from([b; 48])
    }

    #[test]
    fn the_format_a_new_row_gets_is_one_this_build_can_read() {
        assert_eq!(CURRENT_FORMAT, FORMAT_LENGTH_PREFIXED);
        assert!(stored_shape(CURRENT_FORMAT).is_some());
    }

    /// The rows already in the database are format 1. Reading their MRSIGNER
    /// column as ciphertext would fail every attestation under every policy
    /// written before 2026-09-10.
    #[test]
    fn format_one_leaves_the_mrsigner_column_in_the_clear() {
        let shape = stored_shape(FORMAT_MRSIGNER_PLAINTEXT).unwrap();
        assert!(shape.mrenclave_encrypted);
        assert!(!shape.mrsigner_encrypted);
    }

    #[test]
    fn formats_two_and_three_encrypt_both_columns() {
        for f in [FORMAT_BOTH_ENCRYPTED, FORMAT_LENGTH_PREFIXED] {
            let shape = stored_shape(f).unwrap();
            assert!(shape.mrenclave_encrypted);
            assert!(shape.mrsigner_encrypted);
        }
    }

    #[test]
    fn an_unknown_format_is_not_silently_read_as_plaintext() {
        assert!(stored_shape(0).is_none());
        assert!(stored_shape(4).is_none());
        assert!(stored_shape(-1).is_none());
        assert_eq!(deserialize(&[], 4), Err(WhitelistError::UnknownFormat { format: 4 }));
    }

    #[test]
    fn a_round_trip_preserves_every_digest_of_either_length_in_order() {
        let digests = vec![m48(0xAA), m32(0xBB), m48(0x00), m32(0x00)];
        let buf = serialize(&digests);
        assert_eq!(buf.len(), 49 + 33 + 49 + 33);
        assert_eq!(deserialize(&buf, FORMAT_LENGTH_PREFIXED).unwrap(), digests);
    }

    /// The format is the row's, never guessed: 96 bytes of format 3 are two
    /// 48-byte entries' worth of garbage or one malformed buffer, and never
    /// three 32-byte digests.
    #[test]
    fn a_96_byte_format_3_buffer_is_not_three_32_byte_digests() {
        let buf = [0xABu8; 96];
        assert_eq!(deserialize(&buf, FORMAT_BOTH_ENCRYPTED).unwrap().len(), 3);
        assert_eq!(
            deserialize(&buf, FORMAT_LENGTH_PREFIXED),
            Err(WhitelistError::Malformed { offset: 0 })
        );
    }

    #[test]
    fn a_format_1_buffer_is_read_as_32_byte_digests() {
        let mut legacy = Vec::new();
        legacy.extend_from_slice(&[0x11; 32]);
        legacy.extend_from_slice(&[0x22; 32]);
        let read = deserialize(&legacy, FORMAT_MRSIGNER_PLAINTEXT).unwrap();
        assert_eq!(read, vec![m32(0x11), m32(0x22)]);
        // And a legacy 32-byte entry is not the 48-byte measurement it prefixes.
        assert!(!read.contains(&m48(0x11)));
    }

    #[test]
    fn an_empty_whitelist_round_trips_as_empty_in_every_format() {
        // And it means "refuse everything" at evaluation time, not "allow
        // everything" - the distinction the dry-run used to get backwards.
        { let left = &serialize(&[]); assert!(left.is_empty(), "not empty: {left:?}"); }
        for f in [FORMAT_MRSIGNER_PLAINTEXT, FORMAT_BOTH_ENCRYPTED, FORMAT_LENGTH_PREFIXED] {
            { let left = &deserialize(&[], f).unwrap(); assert!(left.is_empty(), "not empty: {left:?}"); }
        }
    }

    #[test]
    fn a_truncated_buffer_is_an_error_and_not_a_short_read() {
        let buf = serialize(&[m32(0xAA), m48(0xBB)]);
        for cut in 1..buf.len() {
            if cut == 33 {
                continue; // a whole first entry: a legitimate one-entry list
            }
            assert!(
                deserialize(&buf[..cut], FORMAT_LENGTH_PREFIXED).is_err(),
                "cut at {cut} must not read"
            );
        }
        assert_eq!(
            deserialize(&buf[..40], FORMAT_LENGTH_PREFIXED),
            Err(WhitelistError::Malformed { offset: 33 })
        );
        let legacy = [0xAAu8; 50];
        assert_eq!(
            deserialize(&legacy, FORMAT_BOTH_ENCRYPTED),
            Err(WhitelistError::Malformed { offset: 32 })
        );
    }

    #[test]
    fn an_entry_of_another_length_is_refused() {
        let mut buf = vec![0x10u8];
        buf.extend_from_slice(&[0; 16]);
        assert_eq!(
            deserialize(&buf, FORMAT_LENGTH_PREFIXED),
            Err(WhitelistError::Malformed { offset: 0 })
        );
        let mut buf = serialize(&[m32(1)]);
        buf.push(0x00);
        assert_eq!(
            deserialize(&buf, FORMAT_LENGTH_PREFIXED),
            Err(WhitelistError::Malformed { offset: 33 })
        );
    }

    #[test]
    fn hex_round_trips_at_both_lengths() {
        for d in [m32(0x1f), m48(0x2e)] {
            assert_eq!(parse_hex_digest(&to_hex(&d)).unwrap(), d);
            assert_eq!(to_hex(&d).len(), d.len() * 2);
        }
        // A plain SHA-256 digest (a policy digest) prints through the same function.
        assert_eq!(to_hex(&[0xABu8; 32]), "ab".repeat(32));
    }

    #[test]
    fn hex_is_case_insensitive_and_trimmed() {
        let upper = "AA".repeat(48);
        assert_eq!(parse_hex_digest(&format!("  {upper}  ")).unwrap(), m48(0xAA));
    }

    /// 96 hex characters - a TDX MRTD or a SEV-SNP MEASUREMENT - are a whole
    /// 48-byte entry since 2026-09-28, never truncated to 32.
    #[test]
    fn a_sha384_digest_is_accepted_whole() {
        let mrtd = parse_hex_digest(&"ab".repeat(48)).unwrap();
        assert_eq!(mrtd.len(), 48);
        assert_ne!(mrtd, m32(0xAB));
    }

    #[test]
    fn other_lengths_and_non_hex_are_refused() {
        assert!(matches!(
            parse_hex_digest(&"ab".repeat(16)),
            Err(WhitelistError::WrongLength { got: 16 })
        ));
        assert_eq!(parse_hex_digest("zz").unwrap_err(), WhitelistError::NotHex);
        assert_eq!(
            parse_hex_digest(&"a".repeat(63)).unwrap_err(),
            WhitelistError::NotHex,
            "an odd character count is not hex"
        );
    }

    #[test]
    fn a_list_reports_which_entry_was_bad() {
        let list = vec!["aa".repeat(32), "ab".repeat(48), "cd".repeat(40)];
        assert_eq!(
            parse_hex_digests(&list),
            Err((2, WhitelistError::WrongLength { got: 40 }))
        );
    }
}
