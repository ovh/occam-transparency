//! The audit details envelope: one format, sealed and opened here and nowhere
//! else.
//!
//! # Why this exists (2026-09-29)
//!
//! `details_enc` used to be one OKMS `encrypt` per entry, and so one OKMS
//! `decrypt` per entry read back. Measured on the reference host on 2026-09-29:
//! `GET /api/v1/audit/export.csv` for a tenant with 12,238 entries made
//! audit-svc call OKMS 12,238 times in a row, OKMS answered
//! `429 Too Many Requests`, and the export failed with "Encryption failed for
//! audit entry". A listing's cost was a function of the KMS's rate limit.
//!
//! Now each tenant has one **audit data key** (DEK): 32 random bytes, wrapped
//! once by OKMS under the tenant's encryption key and stored wrapped in
//! `audit_data_keys`. audit-svc unwraps it once, keeps it in memory for a
//! bounded time (`data_keys::DekCache`), and seals and opens details locally.
//!
//! # The format (`audit_log.details_format = 2`)
//!
//! ```text
//! blob = MAGIC ‖ u32be(key_epoch) ‖ nonce(12) ‖ AES-256-GCM(DEK, nonce, details, AAD)
//! AAD  = "occam/audit-details/aes-256-gcm/v2\0" ‖ tenant_id(16) ‖ u32be(key_epoch) ‖ u64be(seq)
//! MAGIC = "OCCAUD2\0"
//! ```
//!
//! The AAD binds a blob to its tenant, its key epoch and its sequence number:
//! a blob moved to another tenant's row, another row of the same tenant, or
//! relabelled with another epoch does not open. `seq` can be bound because
//! `PgAuditLogEngine::create_entry` draws it (`nextval`) before it seals.
//!
//! The chain MAC (`audit_log::build_hmac_message`) covers `details_enc` - this
//! blob, header included - so the epoch written in the header is MACed. The
//! `details_format` and `details_key_epoch` **columns** are not MACed (the
//! MAC message must not change, or every existing entry breaks); what keeps
//! them honest is [`classify`], which refuses a format column that disagrees
//! with the blob, and [`open`], which refuses an epoch column that disagrees
//! with the header. An edited column makes a row unreadable, never misread.
//!
//! # Test vector, computed outside Rust
//!
//! Python 3.12, `cryptography` (`AESGCM`), on 2026-09-29 (the tenant id
//! made synthetic and the vector computed again on 2026-11-30):
//!
//! ```text
//! key       = bytes(range(32))                      # 00 01 .. 1f
//! tenant_id = a1b2c3d4-1111-4222-8333-444455556666
//! key_epoch = 1, seq = 12239
//! nonce     = bytes(range(0xa0, 0xac))              # a0 .. ab
//! details   = b'{"reason":"admin_revoked"}'
//! aad  = 6f6363616d2f61756469742d64657461696c732f6165732d3235362d67636d2f7632
//!        00a1b2c3d4111142228333444455556666000000010000000000002fcf
//! blob = 4f4343415544320000000001a0a1a2a3a4a5a6a7a8a9aaab9d3a0e4824b86dd1405f
//!        a5b26317a9b02fde3c66fddc2708be73944d88edd0f82c2538e13d68b0713671
//! ```
//!
//! `the_python_vector_seals_and_opens` holds [`seal`] to it byte for byte.
//!
//! # What this does not do
//!
//! - It does not re-seal the rows written before it (`details_format = 1`,
//!   one OKMS JWE each). Their ciphertext is what the chain MAC covers, so
//!   rewriting them would break the chain at the first one, and `audit_log`
//!   refuses `UPDATE` anyway (rule `no_update_audit`). They are still opened
//!   through OKMS, one call each.
//!
//! # Key epochs (S-AUDKEYROT, 2026-11-07)
//!
//! Every entry was written under key epoch 1 until 2026-11-07, one data key
//! per tenant for ever, each seal under a random 96-bit nonce. Random nonces
//! are safe for at most 2^32 seals under one key (NIST SP 800-38D, section
//! 8.3: the probability that two collide stays under 2^-32), and nothing
//! counted them. Now an entry's epoch is a function of its `seq`,
//! [`key_epoch_for_seq`]: `1 + seq / 2^28`. `seq` is ONE sequence for every
//! tenant, each entry takes a value of its own, so a tenant's entries under
//! one epoch are at most [`SEQS_PER_KEY_EPOCH`] (2^28), and the chance two of
//! them share a nonce at most about 2^56 / 2^97 = 2^-41. When a write's seq
//! enters a new epoch, the engine takes that epoch's key, created on first
//! use in `audit_data_keys` like the first one.
//!
//! Compatible with every stored row: a row names its epoch in its header and
//! in `details_key_epoch`, and is opened under the key of THAT epoch, so
//! nothing written before moves. Every row written so far has a `seq` far
//! below 2^28 (268,435,456), whose epoch the function says is 1, the epoch
//! they were written under. No counter, no table, no new grant: the epoch is
//! derived from the value the AAD already binds.
//!
//! # Format-1 rows in a bulk export (2026-10-06)
//!
//! A listing can ask for those rows not to be opened at all
//! ([`LegacyDetails::Withhold`], what api-gw's `export.csv` asks on every
//! page): such a row is listed with its metadata and [`LEGACY_DETAILS_MARKER`]
//! for details, at no OKMS cost. [`withholds`] is the one place that decides
//! it, from [`classify`]. Nothing is re-sealed and nothing is written: the
//! chain MAC still covers the stored blob, and the verification reads it as
//! before. A listing that does not ask still opens them, one OKMS call each.
//!
//! The marker says nothing about the row it stands for. A format-1 blob is
//! not opened, so it is not checked either: that a row is intact is the
//! chain verification's answer (`POST /api/v1/audit/verify`), never the
//! export's.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use occam_shared::crypto::fill_random;
use occam_shared::types::SecretBytes;

/// Width of an audit data key, in bytes. AES-256.
pub const DEK_LEN: usize = 32;

/// Width of the AES-GCM nonce, in bytes. Random per seal.
const NONCE_LEN: usize = 12;

/// Format tag at the start of every blob. A JWE compact token (format 1)
/// starts with `eyJ`, so the two can never be mistaken for each other.
const MAGIC: &[u8; 8] = b"OCCAUD2\0";

/// Bytes before the ciphertext: tag, key epoch, nonce.
const HEADER_LEN: usize = MAGIC.len() + 4 + NONCE_LEN;

/// AES-GCM's tag, the smallest ciphertext an empty plaintext produces.
const TAG_LEN: usize = 16;

/// Domain separation for the AAD: this key authenticates nothing else.
const AAD_DOMAIN: &[u8] = b"occam/audit-details/aes-256-gcm/v2\0";

/// The first key epoch: every entry written before 2026-11-07, and the epoch
/// of the format-1 entries an archive re-seals (`crate::archive`).
pub const FIRST_KEY_EPOCH: u32 = 1;

/// How many consecutive `seq` values share one key epoch: 2^28, so that no
/// data key seals more than 2^28 entries (see *Key epochs*).
pub const SEQS_PER_KEY_EPOCH: u64 = 1 << 28;

/// The key epoch an entry of `seq` is sealed under: `1 + seq / 2^28`, or
/// `None` past the largest epoch `audit_data_keys.key_epoch` (an `INTEGER`)
/// can hold, which no sequence reaches (2^59 entries).
#[must_use]
pub fn key_epoch_for_seq(seq: u64) -> Option<u32> {
    let epoch = u32::try_from(seq / SEQS_PER_KEY_EPOCH).ok()?.checked_add(FIRST_KEY_EPOCH)?;
    (i32::try_from(epoch).is_ok()).then_some(epoch)
}

/// How a row's `details_enc` is sealed - `audit_log.details_format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetailsFormat {
    /// One OKMS `encrypt` under the tenant's encryption key: a JWE compact
    /// token. Every row written before 2026-09-29, and the column default,
    /// so a row nobody marked reads as what it is.
    OkmsJwe,
    /// This module's envelope, under the tenant's audit data key.
    DataKey,
}

impl DetailsFormat {
    /// The `SMALLINT` written to `audit_log.details_format`.
    #[must_use]
    pub const fn as_i16(self) -> i16 {
        match self {
            Self::OkmsJwe => 1,
            Self::DataKey => 2,
        }
    }

    /// The format a stored `SMALLINT` names, or `None` for one this build
    /// does not know.
    #[must_use]
    pub const fn from_i16(value: i16) -> Option<Self> {
        match value {
            1 => Some(Self::OkmsJwe),
            2 => Some(Self::DataKey),
            _ => None,
        }
    }
}

/// What one blob is bound to. All three go into the AAD.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    /// The tenant whose row this is.
    pub tenant_id: Uuid,
    /// The data key's epoch (`audit_data_keys.key_epoch`).
    pub key_epoch: u32,
    /// The row's `audit_log.seq`.
    pub seq: u64,
}

/// Why a blob could not be sealed or opened.
#[derive(Debug, thiserror::Error)]
pub enum EnvelopeError {
    /// The system CSPRNG gave nothing.
    #[error("no entropy for the audit details envelope")]
    NoEntropy,
    /// An unwrapped data key of the wrong width.
    #[error("an audit data key is {0} bytes, not 32")]
    KeyLength(usize),
    /// Not this format, or truncated.
    #[error("not an audit details envelope: {0}")]
    Malformed(&'static str),
    /// The header's epoch is not the one the row names.
    #[error("the envelope was sealed under key epoch {sealed}; the row names {expected}")]
    EpochMismatch {
        /// Epoch in the blob's header (MACed with the entry).
        sealed: u32,
        /// Epoch the caller expected (the row's column).
        expected: u32,
    },
    /// AES-GCM refused: another tenant, seq, epoch or key, or an edit.
    #[error("AES-256-GCM refused the envelope: wrong tenant, seq, epoch or key, or edited")]
    Rejected,
    /// A `details_format`/`details_key_epoch`/blob combination this build
    /// never writes.
    #[error("details_format {format} with details_key_epoch {key_epoch:?} does not describe this blob")]
    Inconsistent {
        /// The row's `details_format`.
        format: i16,
        /// The row's `details_key_epoch`.
        key_epoch: Option<i32>,
    },
}

/// A tenant's audit data key, in process memory only.
///
/// Zeroised on drop. Its `Debug` prints no key material.
pub struct AuditDataKey(Zeroizing<[u8; DEK_LEN]>);

impl std::fmt::Debug for AuditDataKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuditDataKey(<redacted>)")
    }
}

impl AuditDataKey {
    /// A fresh key from the system CSPRNG.
    ///
    /// # Errors
    ///
    /// [`EnvelopeError::NoEntropy`] if the system has none.
    pub fn generate() -> Result<Self, EnvelopeError> {
        let mut key = Zeroizing::new([0u8; DEK_LEN]);
        fill_random(key.as_mut_slice()).map_err(|_| EnvelopeError::NoEntropy)?;
        Ok(Self(key))
    }

    /// The key recovered from OKMS `decrypt`.
    ///
    /// # Errors
    ///
    /// [`EnvelopeError::KeyLength`] unless `bytes` is 32 bytes long.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, EnvelopeError> {
        let mut key = Zeroizing::new([0u8; DEK_LEN]);
        if bytes.len() != DEK_LEN {
            return Err(EnvelopeError::KeyLength(bytes.len()));
        }
        key.copy_from_slice(bytes);
        Ok(Self(key))
    }

    /// The raw key, for OKMS `encrypt` to wrap and for nothing else.
    #[must_use]
    pub fn expose_for_wrapping(&self) -> &[u8] {
        self.0.as_slice()
    }

    fn cipher(&self) -> Result<Aes256Gcm, EnvelopeError> {
        Aes256Gcm::new_from_slice(self.0.as_slice()).map_err(|_| EnvelopeError::KeyLength(DEK_LEN))
    }
}

/// The AAD of one blob.
fn aad(binding: &Binding) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_DOMAIN.len() + 16 + 4 + 8);
    aad.extend_from_slice(AAD_DOMAIN);
    aad.extend_from_slice(binding.tenant_id.as_bytes());
    aad.extend_from_slice(&binding.key_epoch.to_be_bytes());
    aad.extend_from_slice(&binding.seq.to_be_bytes());
    aad
}

/// Seals `details` for the row `binding` names, under a random nonce.
///
/// # Errors
///
/// [`EnvelopeError::NoEntropy`] if no nonce can be drawn;
/// [`EnvelopeError::Rejected`] if AES-GCM fails.
pub fn seal(
    key: &AuditDataKey,
    binding: &Binding,
    details: &[u8],
) -> Result<Vec<u8>, EnvelopeError> {
    let mut nonce = [0u8; NONCE_LEN];
    fill_random(&mut nonce).map_err(|_| EnvelopeError::NoEntropy)?;
    seal_with_nonce(key, binding, &nonce, details)
}

/// [`seal`] with the nonce given, so the vector can be reproduced.
fn seal_with_nonce(
    key: &AuditDataKey,
    binding: &Binding,
    nonce: &[u8; NONCE_LEN],
    details: &[u8],
) -> Result<Vec<u8>, EnvelopeError> {
    let aad = aad(binding);
    let ciphertext = key
        .cipher()?
        .encrypt(&(*nonce).into(), Payload { msg: details, aad: &aad })
        .map_err(|_| EnvelopeError::Rejected)?;
    let mut blob = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    blob.extend_from_slice(MAGIC);
    blob.extend_from_slice(&binding.key_epoch.to_be_bytes());
    blob.extend_from_slice(nonce);
    blob.extend_from_slice(&ciphertext);
    Ok(blob)
}

/// Whether `blob` starts with this format's tag.
#[must_use]
pub fn is_envelope(blob: &[u8]) -> bool {
    blob.starts_with(MAGIC)
}

/// Opens a blob [`seal`] produced for the row `binding` names.
///
/// # Errors
///
/// [`EnvelopeError::Malformed`] if it is not this format or is truncated;
/// [`EnvelopeError::EpochMismatch`] if its header names another epoch;
/// [`EnvelopeError::Rejected`] if AES-GCM refuses it.
pub fn open(
    key: &AuditDataKey,
    binding: &Binding,
    blob: &[u8],
) -> Result<SecretBytes, EnvelopeError> {
    if !is_envelope(blob) {
        return Err(EnvelopeError::Malformed("no OCCAUD2 tag"));
    }
    if blob.len() < HEADER_LEN + TAG_LEN {
        return Err(EnvelopeError::Malformed("truncated"));
    }
    let (header, ciphertext) = blob.split_at(HEADER_LEN);
    let mut epoch = [0u8; 4];
    epoch.copy_from_slice(&header[MAGIC.len()..MAGIC.len() + 4]);
    let sealed = u32::from_be_bytes(epoch);
    if sealed != binding.key_epoch {
        return Err(EnvelopeError::EpochMismatch {
            sealed,
            expected: binding.key_epoch,
        });
    }
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&header[MAGIC.len() + 4..]);
    let aad = aad(binding);
    let plaintext = key
        .cipher()?
        .decrypt(&nonce.into(), Payload { msg: ciphertext, aad: &aad })
        .map_err(|_| EnvelopeError::Rejected)?;
    Ok(SecretBytes::new(plaintext))
}

/// How a stored row is to be opened, as its columns and its blob say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stored<'a> {
    /// Format 1: send the blob to OKMS `decrypt`.
    Okms(&'a [u8]),
    /// Format 2: [`open`] it under the tenant's data key of this epoch.
    DataKey {
        /// The row's `details_key_epoch`.
        key_epoch: u32,
        /// The row's `details_enc`.
        blob: &'a [u8],
    },
}

/// Reads a row's `details_format`, `details_key_epoch` and `details_enc`.
///
/// The one place a row's format is decided: both engines call it. A format-1
/// row carries no epoch and no envelope tag; a format-2 row carries an epoch
/// of at least 1. Anything else - an edited column, a future format - is
/// refused rather than sent down a path that would misread it.
///
/// # Errors
///
/// [`EnvelopeError::Inconsistent`] for any other combination.
pub fn classify(
    format: i16,
    key_epoch: Option<i32>,
    blob: &[u8],
) -> Result<Stored<'_>, EnvelopeError> {
    let inconsistent = EnvelopeError::Inconsistent { format, key_epoch };
    match (DetailsFormat::from_i16(format), key_epoch) {
        (Some(DetailsFormat::OkmsJwe), None) if !is_envelope(blob) => Ok(Stored::Okms(blob)),
        (Some(DetailsFormat::DataKey), Some(epoch)) => match u32::try_from(epoch) {
            Ok(key_epoch) if key_epoch >= 1 => Ok(Stored::DataKey { key_epoch, blob }),
            _ => Err(inconsistent),
        },
        _ => Err(inconsistent),
    }
}

/// What a listing does with a row sealed under OKMS (format 1).
///
/// `GET /api/v1/audit?legacy_details=`, absent meaning [`Self::Open`]. A
/// format-1 row costs one OKMS `decrypt` to open, two when it was sealed
/// before the tenant's key took its regional name (`tenant_crypto::open`),
/// one after the other; a page of 200 such rows is 200 to 400 round trips,
/// against the 10 s api-gw gives each page. On the reference host the CSV export of a
/// tenant holding 7,791 such rows answered `503 OCCAM_ERR_012` on 2026-09-29
/// and again on 2026-10-05. The rows are not migrated (the user's decision,
/// 2026-09-29), so `export.csv` asks for [`Self::Withhold`] on every page
/// (readiness item A-CSV, 2026-10-06), and a listing a page at a time still
/// opens them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LegacyDetails {
    /// Opened through OKMS, one `decrypt` per row: every listing until
    /// 2026-10-06, and still the listing's default.
    #[default]
    Open,
    /// Not opened: the row is listed with its metadata, its `details` set to
    /// [`LEGACY_DETAILS_MARKER`] and `details_withheld` true. No OKMS call.
    Withhold,
}

/// The `details` of a format-1 row listed under [`LegacyDetails::Withhold`].
///
/// Fixed, and documented with `export.csv` (`docs/api/rest.md`, the SDK's
/// `AUDIT_LEGACY_DETAILS_MARKER`), so that a reader of the file can tell the
/// rows whose details were not exported. `tests/fixtures/list_page_withheld.json`
/// carries it, held to this constant by `main.rs`'s
/// `the_withheld_listing_answer_is_the_fixture_api_gw_reads`, and api-gw's
/// tests, the SDK's and `tools/gen-openapi.py` read it from there. api-gw
/// counts those rows by the entry's `details_withheld`, never by this text,
/// which a stored plaintext could equal.
pub const LEGACY_DETAILS_MARKER: &str = "legacy-format-1: details not exported";

/// Whether a listing asking for `legacy` leaves this row's details sealed.
///
/// Only a row [`classify`] reads as format 1, and only under
/// [`LegacyDetails::Withhold`]. A format-2 row is always opened, and a row
/// whose columns and blob disagree is not withheld: it goes on to be refused
/// as before, so an edited column cannot turn a refusal into a marker.
#[must_use]
pub fn withholds(
    legacy: LegacyDetails,
    format: i16,
    key_epoch: Option<i32>,
    blob: &[u8],
) -> bool {
    legacy == LegacyDetails::Withhold
        && matches!(classify(format, key_epoch, blob), Ok(Stored::Okms(_)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTOR_BLOB: &str = "4f4343415544320000000001a0a1a2a3a4a5a6a7a8a9aaab9d3a0e4824b86dd1405fa5b26317a9b02fde3c66fddc2708be73944d88edd0f82c2538e13d68b0713671";
    const VECTOR_AAD: &str = "6f6363616d2f61756469742d64657461696c732f6165732d3235362d67636d2f763200a1b2c3d4111142228333444455556666000000010000000000002fcf";
    const VECTOR_DETAILS: &[u8] = br#"{"reason":"admin_revoked"}"#;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    fn vector_key() -> AuditDataKey {
        let bytes: Vec<u8> = (0u8..32).collect();
        AuditDataKey::from_slice(&bytes).unwrap()
    }

    fn vector_binding() -> Binding {
        Binding {
            tenant_id: Uuid::from_u128(0xa1b2_c3d4_1111_4222_8333_4444_5555_6666),
            key_epoch: 1,
            seq: 12_239,
        }
    }

    fn vector_nonce() -> [u8; NONCE_LEN] {
        let mut n = [0u8; NONCE_LEN];
        for (i, b) in n.iter_mut().enumerate() {
            *b = 0xa0 + u8::try_from(i).unwrap();
        }
        n
    }

    /// The vector Python's `cryptography` computed: the format is the one
    /// the module documentation writes, not merely one Rust agrees with
    /// itself about.
    #[test]
    fn the_python_vector_seals_and_opens() {
        assert_eq!(aad(&vector_binding()), hex(VECTOR_AAD));
        let blob = seal_with_nonce(&vector_key(), &vector_binding(), &vector_nonce(), VECTOR_DETAILS)
            .unwrap();
        assert_eq!(blob, hex(VECTOR_BLOB));
        let opened = open(&vector_key(), &vector_binding(), &hex(VECTOR_BLOB)).unwrap();
        assert_eq!(opened.as_bytes(), VECTOR_DETAILS);
    }

    #[test]
    fn a_sealed_blob_opens_and_two_seals_differ() {
        let key = AuditDataKey::generate().unwrap();
        let b = vector_binding();
        for details in [&b""[..], &b"{}"[..], &[7u8; 5000][..]] {
            let blob = seal(&key, &b, details).unwrap();
            assert!(is_envelope(&blob));
            assert_eq!(open(&key, &b, &blob).unwrap().as_bytes(), details);
        }
        assert_ne!(
            seal(&key, &b, b"same").unwrap(),
            seal(&key, &b, b"same").unwrap(),
            "a repeated nonce would make GCM catastrophically unsafe"
        );
    }

    /// Another tenant, another row or another epoch does not open the blob.
    #[test]
    fn a_blob_moved_to_another_tenant_row_or_epoch_is_refused() {
        let key = vector_key();
        let b = vector_binding();
        let blob = seal(&key, &b, VECTOR_DETAILS).unwrap();

        let tenant = Binding { tenant_id: Uuid::from_u128(1), ..b };
        assert!(matches!(open(&key, &tenant, &blob), Err(EnvelopeError::Rejected)));
        let row = Binding { seq: b.seq + 1, ..b };
        assert!(matches!(open(&key, &row, &blob), Err(EnvelopeError::Rejected)));
        let epoch = Binding { key_epoch: 2, ..b };
        assert!(matches!(
            open(&key, &epoch, &blob),
            Err(EnvelopeError::EpochMismatch { sealed: 1, expected: 2 })
        ));
    }

    /// An edit anywhere is refused; a truncation or a foreign blob is an
    /// error, never a panic.
    #[test]
    fn a_tampered_truncated_or_foreign_blob_is_refused() {
        let key = vector_key();
        let b = vector_binding();
        let blob = hex(VECTOR_BLOB);

        let mut edited = blob.clone();
        let last = edited.len() - 1;
        edited[last] ^= 1;
        assert!(matches!(open(&key, &b, &edited), Err(EnvelopeError::Rejected)));
        let mut nonce = blob.clone();
        nonce[MAGIC.len() + 4] ^= 1;
        assert!(matches!(open(&key, &b, &nonce), Err(EnvelopeError::Rejected)));
        let mut header_epoch = blob.clone();
        header_epoch[MAGIC.len() + 3] = 2;
        assert!(matches!(open(&key, &b, &header_epoch), Err(EnvelopeError::EpochMismatch { .. })));

        for cut in [0, 4, MAGIC.len(), HEADER_LEN, HEADER_LEN + TAG_LEN - 1] {
            assert!(open(&key, &b, &blob[..cut]).is_err(), "cut at {cut}");
        }
        assert!(matches!(open(&key, &b, b"eyJhbGciOiJkaXIifQ.x.y.z.t"), Err(EnvelopeError::Malformed(_))));

        let other = AuditDataKey::generate().unwrap();
        assert!(matches!(open(&other, &b, &blob), Err(EnvelopeError::Rejected)));
    }

    /// The columns are classified against the blob: a row reads as format 2
    /// only with an epoch, as format 1 only without one and without the tag.
    #[test]
    fn a_row_is_classified_by_its_columns_and_its_blob() {
        let jwe = b"eyJhbGciOiJkaXIifQ..iv.ct.tag".as_slice();
        let env = hex(VECTOR_BLOB);
        assert_eq!(classify(1, None, jwe).unwrap(), Stored::Okms(jwe));
        assert_eq!(
            classify(2, Some(1), &env).unwrap(),
            Stored::DataKey { key_epoch: 1, blob: &env }
        );
        for (format, epoch, blob) in [
            (1, None, env.as_slice()), // format column flipped from 2 to 1
            (1, Some(1), jwe),
            (2, None, env.as_slice()),
            (2, Some(0), env.as_slice()),
            (2, Some(-1), env.as_slice()),
            (3, Some(1), env.as_slice()),
            (0, None, jwe),
        ] {
            assert!(
                matches!(classify(format, epoch, blob), Err(EnvelopeError::Inconsistent { .. })),
                "format {format}, epoch {epoch:?}"
            );
        }
    }

    /// A listing that withholds leaves a format-1 row sealed, and only that:
    /// format 2 is opened whatever was asked, and a row whose columns
    /// disagree is not withheld but left to the opening, which refuses it
    /// (A-CSV, 2026-10-06).
    #[test]
    fn a_format_one_row_is_withheld_only_when_the_listing_asks() {
        let jwe = b"eyJhbGciOiJkaXIifQ..iv.ct.tag".as_slice();
        let env = hex(VECTOR_BLOB);
        assert!(withholds(LegacyDetails::Withhold, 1, None, jwe));
        assert!(!withholds(LegacyDetails::Open, 1, None, jwe));
        assert!(!withholds(LegacyDetails::Withhold, 2, Some(1), &env));
        assert!(!withholds(LegacyDetails::Open, 2, Some(1), &env));
        for (format, epoch, blob) in [
            (1, None, env.as_slice()), // format column flipped from 2 to 1
            (1, Some(1), jwe),
            (2, None, env.as_slice()),
            (3, Some(1), env.as_slice()),
            (0, None, jwe),
        ] {
            assert!(
                !withholds(LegacyDetails::Withhold, format, epoch, blob),
                "format {format}, epoch {epoch:?} was withheld instead of refused"
            );
        }
    }

    /// S-AUDKEYROT: the epoch follows the seq, 2^28 values each, every row
    /// written so far (seq far below 2^28) in epoch 1, and no epoch the
    /// `INTEGER` column cannot hold.
    #[test]
    fn the_key_epoch_follows_the_seq() {
        assert_eq!(SEQS_PER_KEY_EPOCH, 268_435_456);
        assert_eq!(key_epoch_for_seq(0), Some(1));
        assert_eq!(key_epoch_for_seq(1), Some(1));
        assert_eq!(key_epoch_for_seq(12_239), Some(1), "the vector's row");
        assert_eq!(key_epoch_for_seq(SEQS_PER_KEY_EPOCH - 1), Some(1));
        assert_eq!(key_epoch_for_seq(SEQS_PER_KEY_EPOCH), Some(2));
        assert_eq!(key_epoch_for_seq(2 * SEQS_PER_KEY_EPOCH - 1), Some(2));
        assert_eq!(key_epoch_for_seq(2 * SEQS_PER_KEY_EPOCH), Some(3));
        let last = (u64::try_from(i32::MAX).unwrap() - 1) * SEQS_PER_KEY_EPOCH;
        assert_eq!(key_epoch_for_seq(last), Some(u32::try_from(i32::MAX).unwrap()));
        assert_eq!(key_epoch_for_seq(last + SEQS_PER_KEY_EPOCH), None);
        assert_eq!(key_epoch_for_seq(u64::MAX), None);
        // One epoch never spans more than SEQS_PER_KEY_EPOCH values.
        for epoch in 1..5_u64 {
            let first = (epoch - 1) * SEQS_PER_KEY_EPOCH;
            assert_eq!(key_epoch_for_seq(first).map(u64::from), Some(epoch));
            assert_eq!(key_epoch_for_seq(first + SEQS_PER_KEY_EPOCH).map(u64::from), Some(epoch + 1));
        }
    }

    /// A blob sealed under epoch 2 opens with the epoch-2 key only, and the
    /// epoch-1 key still opens the rows of epoch 1.
    #[test]
    fn a_new_epoch_has_its_own_key_and_the_old_rows_still_open() {
        let one = vector_key();
        let two = AuditDataKey::generate().unwrap();
        let b2 = Binding { seq: SEQS_PER_KEY_EPOCH, key_epoch: key_epoch_for_seq(SEQS_PER_KEY_EPOCH).unwrap(), ..vector_binding() };
        let blob = seal(&two, &b2, VECTOR_DETAILS).unwrap();
        assert_eq!(open(&two, &b2, &blob).unwrap().as_bytes(), VECTOR_DETAILS);
        assert!(matches!(open(&one, &b2, &blob), Err(EnvelopeError::Rejected)));
        assert_eq!(open(&one, &vector_binding(), &hex(VECTOR_BLOB)).unwrap().as_bytes(), VECTOR_DETAILS);
    }

    #[test]
    fn the_format_numbers_are_the_ones_the_schema_stores() {
        assert_eq!(DetailsFormat::OkmsJwe.as_i16(), 1);
        assert_eq!(DetailsFormat::DataKey.as_i16(), 2);
        assert_eq!(DetailsFormat::from_i16(2), Some(DetailsFormat::DataKey));
        assert_eq!(DetailsFormat::from_i16(9), None);
    }

    #[test]
    fn a_data_key_is_32_bytes_and_never_printed() {
        assert!(matches!(AuditDataKey::from_slice(&[0u8; 31]), Err(EnvelopeError::KeyLength(31))));
        let key = vector_key();
        assert_eq!(format!("{key:?}"), "AuditDataKey(<redacted>)");
        assert_eq!(key.expose_for_wrapping().len(), DEK_LEN);
    }
}
