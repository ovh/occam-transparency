//! A measurement at its full length: 32 bytes (SHA-256) or 48 (SHA-384).
//!
//! # Why this type exists (2026-09-28)
//!
//! A SEV-SNP `MEASUREMENT` and `ID_KEY_DIGEST`, and a TDX `MRTD` and
//! `MROWNER`, are SHA-384: 48 bytes. Until 2026-09-28 every store, MAC,
//! signature and claim downstream of the verifier was written for
//! `[u8; 32]`, and the verifier kept the first 32 bytes of each. No
//! comparison over 48 bytes ever decided an enrolment or an attestation. See
//! `docs/architecture/measurement-length.md`, which is the contract this
//! module implements.
//!
//! A [`Measurement`] is 32 or 48 bytes and nothing else can be constructed.
//! **Its length is part of it**: two measurements are equal only when their
//! lengths and every byte are, so a 32-byte prefix of a 48-byte digest is a
//! different value and matches nothing. A 32-byte value - a GPU measurement,
//! the SHA-256 the GPU path builds, or an entry of a legacy whitelist format -
//! keeps its 32 bytes, which are its whole value.
//!
//! # The one encoding
//!
//! Every signed or MACed message that carries a measurement carries
//! [`Measurement::encode_into`]'s bytes: one length byte, `0x20` or `0x30`,
//! then the digest. [`Ord`] is the order of those bytes - length first - so
//! that "sorted by encoding" in a signed set and "sorted" on this type are
//! the same sentence. `occam.tenant_signing` in the Python SDK is the
//! independent second implementation of that encoding.
//!
//! Not built since 2026-09-28: written on the Windows workstation, where no
//! Rust command runs.

use std::cmp::Ordering;
use std::fmt;

/// A digest of 32 (SHA-256) or 48 (SHA-384) bytes. Nothing else is constructible.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Measurement(Box<[u8]>);

/// Why bytes or a hex string are not a [`Measurement`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MeasurementError {
    /// Not hexadecimal, or an odd number of characters.
    #[error("not hexadecimal")]
    NotHex,
    /// Neither 32 nor 48 bytes.
    #[error(
        "a measurement is 32 bytes (64 hex characters, SHA-256) or 48 bytes \
         (96 hex characters, SHA-384), got {got} bytes"
    )]
    WrongLength {
        /// The length found, in bytes.
        got: usize,
    },
}

impl Measurement {
    /// The length of a SHA-256 measurement (a GPU measurement, a legacy
    /// whitelist entry).
    pub const SHA256_LEN: usize = 32;
    /// The length of a SHA-384 measurement (SEV-SNP, TDX).
    pub const SHA384_LEN: usize = 48;

    /// A measurement from its raw bytes.
    ///
    /// # Errors
    ///
    /// [`MeasurementError::WrongLength`] unless `bytes` is 32 or 48 long. A
    /// wrong length is never truncated nor padded.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MeasurementError> {
        match bytes.len() {
            Self::SHA256_LEN | Self::SHA384_LEN => Ok(Self(bytes.into())),
            got => Err(MeasurementError::WrongLength { got }),
        }
    }

    /// 64 or 96 hex characters, trimmed, either case.
    ///
    /// # Errors
    ///
    /// [`MeasurementError::NotHex`] for a non-hexadecimal or odd-length
    /// string, [`MeasurementError::WrongLength`] for any other length.
    pub fn from_hex(hex: &str) -> Result<Self, MeasurementError> {
        let hex = hex.trim();
        if !hex.len().is_multiple_of(2) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(MeasurementError::NotHex);
        }
        let len = hex.len() / 2;
        if len != Self::SHA256_LEN && len != Self::SHA384_LEN {
            return Err(MeasurementError::WrongLength { got: len });
        }
        let mut out = Vec::with_capacity(len);
        for i in 0..len {
            // Every byte is an ASCII hex digit (checked above), so slicing at
            // even offsets stays on character boundaries.
            let byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
                .map_err(|_| MeasurementError::NotHex)?;
            out.push(byte);
        }
        Ok(Self(out.into_boxed_slice()))
    }

    /// The digest's bytes, 32 or 48 of them.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// 32 or 48, never 0.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Always `false`: no empty measurement can be constructed. Present
    /// because a type with `len` is expected to have it.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Lowercase hex, 64 or 96 characters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex_lower(&self.0)
    }

    /// `len as u8 ‖ bytes`: the one encoding every signed or MACed message uses.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        // The constructors admit 32 and 48 only: the byte is 0x20 or 0x30.
        out.push(if self.0.len() == Self::SHA256_LEN { 0x20 } else { 0x30 });
        out.extend_from_slice(&self.0);
    }
}

/// Lowercase hex of any bytes. The crate's one printer for measurements and
/// digests alike.
pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut acc, b| {
        let _ = write!(acc, "{b:02x}");
        acc
    })
}

/// The order of [`Measurement::encode_into`]'s bytes: length first, then the
/// bytes. Every 32-byte measurement sorts before every 48-byte one.
impl Ord for Measurement {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0
            .len()
            .cmp(&other.0.len())
            .then_with(|| self.0.cmp(&other.0))
    }
}

impl PartialOrd for Measurement {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Debug for Measurement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Measurement({})", self.to_hex())
    }
}

impl fmt::Display for Measurement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl AsRef<[u8]> for Measurement {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl std::str::FromStr for Measurement {
    type Err = MeasurementError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

impl TryFrom<&[u8]> for Measurement {
    type Error = MeasurementError;
    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        Self::from_bytes(bytes)
    }
}

/// A 32-byte (SHA-256) measurement or signer, whole.
impl From<[u8; 32]> for Measurement {
    fn from(bytes: [u8; 32]) -> Self {
        Self(Box::new(bytes))
    }
}

/// A SEV-SNP `MEASUREMENT` or a TDX `MRTD`, whole.
impl From<[u8; 48]> for Measurement {
    fn from(bytes: [u8; 48]) -> Self {
        Self(Box::new(bytes))
    }
}

impl serde::Serialize for Measurement {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> serde::Deserialize<'de> for Measurement {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = <String as serde::Deserialize>::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_32_and_48_bytes_are_measurements() {
        assert_eq!(Measurement::from_bytes(&[1; 32]).unwrap().len(), 32);
        assert_eq!(Measurement::from_bytes(&[1; 48]).unwrap().len(), 48);
        for n in [0usize, 1, 31, 33, 47, 49, 64] {
            assert_eq!(
                Measurement::from_bytes(&vec![0; n]),
                Err(MeasurementError::WrongLength { got: n }),
                "{n} bytes"
            );
        }
    }

    #[test]
    fn hex_is_64_or_96_characters_trimmed_either_case() {
        let m = Measurement::from_hex(&format!("  {}  ", "AB".repeat(48))).unwrap();
        assert_eq!(m.as_bytes(), &[0xAB; 48][..]);
        assert_eq!(m.to_hex(), "ab".repeat(48));
        assert_eq!(Measurement::from_hex(&"cd".repeat(32)).unwrap().as_bytes(), &[0xCD; 32][..]);
        assert_eq!(
            Measurement::from_hex(&"ab".repeat(40)),
            Err(MeasurementError::WrongLength { got: 40 })
        );
        assert_eq!(Measurement::from_hex("zz"), Err(MeasurementError::NotHex));
        assert_eq!(Measurement::from_hex(&"a".repeat(63)), Err(MeasurementError::NotHex));
        assert_eq!(Measurement::from_hex(""), Err(MeasurementError::WrongLength { got: 0 }));
    }

    /// 64 bytes with a two-byte character at an odd offset: the length checks
    /// pass, and slicing by byte index would land inside the character and
    /// panic. Every caller parsing hex goes through here since 2026-09-28, so
    /// this is the guard api-gw's own used to be.
    #[test]
    fn a_multibyte_character_is_refused_not_panicked_on() {
        let hex = format!("a\u{e9}{}", "a".repeat(61));
        assert_eq!(hex.len(), 64);
        assert_eq!(Measurement::from_hex(&hex), Err(MeasurementError::NotHex));
    }

    /// The decision of 2026-09-28: no prefix comparison exists. The first 32
    /// bytes of a 48-byte measurement are a different measurement.
    #[test]
    fn a_prefix_is_not_the_measurement() {
        let full = Measurement::from_bytes(&[0xAB; 48]).unwrap();
        let prefix = Measurement::from_bytes(&[0xAB; 32]).unwrap();
        assert_ne!(full, prefix);
        assert_ne!(full.cmp(&prefix), Ordering::Equal);
    }

    #[test]
    fn the_encoding_is_the_length_byte_then_the_digest() {
        let mut out = Vec::new();
        Measurement::from([0x01; 32]).encode_into(&mut out);
        Measurement::from([0x02; 48]).encode_into(&mut out);
        assert_eq!(out.len(), 1 + 32 + 1 + 48);
        assert_eq!(out[0], 0x20);
        assert_eq!(out[33], 0x30);
    }

    /// Ord is the order of the encoding: a 32-byte `0xFF…` sorts before a
    /// 48-byte `0x00…`, which plain byte order would put the other way.
    #[test]
    fn ord_is_the_order_of_the_encoding() {
        let short_high = Measurement::from([0xFF; 32]);
        let long_low = Measurement::from([0x00; 48]);
        assert!(short_high < long_low);
        let enc = |m: &Measurement| {
            let mut v = Vec::new();
            m.encode_into(&mut v);
            v
        };
        assert!(enc(&short_high) < enc(&long_low));
        assert!(Measurement::from([1; 48]) < Measurement::from([2; 48]));
    }

    #[test]
    fn serde_is_a_lowercase_hex_string() {
        let m = Measurement::from([0xAB; 48]);
        let json = serde_json::to_string(&m).unwrap();
        assert_eq!(json, format!("\"{}\"", "ab".repeat(48)));
        assert_eq!(serde_json::from_str::<Measurement>(&json).unwrap(), m);
        assert_eq!(
            serde_json::from_str::<Measurement>(&format!("\"{}\"", "AB".repeat(32))).unwrap(),
            Measurement::from([0xAB; 32])
        );
        assert!(serde_json::from_str::<Measurement>(&format!("\"{}\"", "ab".repeat(33))).is_err());
        assert!(serde_json::from_str::<Measurement>("[1,2,3]").is_err());
    }

    #[test]
    fn debug_and_display_are_hex() {
        let m = Measurement::from([0x0F; 32]);
        assert_eq!(m.to_string(), "0f".repeat(32));
        assert_eq!(format!("{m:?}"), format!("Measurement({})", "0f".repeat(32)));
    }
}
