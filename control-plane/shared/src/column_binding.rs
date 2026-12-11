//! A sealed database column, bound to its column and its row (S-DBAD).
//!
//! # Why (2026-12-11)
//!
//! The review of the database against OVH's `database-design` skill
//! (`docs/audits/2026-12-11-database-design-compliance.md`, section 4.1)
//! found that nothing bound a ciphertext to the row holding it: under
//! `tenant_crypto::seal` (OKMS `encrypt`, which takes no associated data)
//! and `kms_envelope::seal` (AES-256-GCM with none), whoever could write the
//! database could put the ciphertext of one row in another row of the same
//! tenant, and it opened. `released_secrets.ciphertext` among them: secret A
//! served under the policy of secret B. `audit_log.details_enc` was the one
//! column bound (`tenant_id || key_epoch || seq`, audit-svc's
//! `details_envelope`).
//!
//! Not here: `tcb_watch_captures.sealed` and `text_sealed`, keyed by the
//! SHA-256 of their plaintext and checked against it on every read (a blob
//! moved to another row or column fails that check), in a table
//! append-only by grant that a rewrite would have to open to UPDATE. And
//! `tcb_watch_mail_settings.password_sealed`, whose plaintext
//! already names its host, user and purpose (`tcb_watch_mail`), and whose
//! blob is copied on purpose to the next settings row when a change keeps
//! the password: a row key would refuse that copy. And `audit_log`'s
//! format-1 `details_enc` (OKMS direct, written by no current code): the
//! chain MAC covers the stored blob of each entry.
//!
//! # The binding
//!
//! ```text
//! AD = "occam/" table "." column "/v1" 0x00
//!      ( u32_be(len(field)) field )*      the row key, in the column's order
//! ```
//!
//! A UUID field is its 16 bytes, a text field its UTF-8 bytes, an integer
//! field its 8 bytes big-endian (`i64`). The row key of each column is
//! written once, in [`Column`]'s constants' documentation, and every sealer
//! and reader of the column builds it through [`associated_data`]: the one
//! function. The independent half is `tools/column-binding-vectors.py`,
//! held with this module to `tools/testdata/column-binding-vectors.json`.
//!
//! The payload is sealed by `kms_envelope::seal_bound` (a fresh data key
//! wrapped by OKMS under the column's key, AES-256-GCM over the payload
//! with `AD`): OKMS's `encrypt` is not asked to carry associated data, a
//! feature this repository has never observed it to have.
//!
//! # The format, and the legacy rows
//!
//! A bound blob starts with `kms_envelope::MAGIC_BOUND`, and the reader
//! dispatches on that tag and on nothing else. A blob without it (OKMS
//! direct, or `OCCENV1`: the forms written before this module) is REFUSED
//! (2026-12-11, S-DBAD's closure): accepting it let a writer of the database
//! place an unbound blob of another row and have it open. A per-row format
//! column would not have closed that (the same writer writes that column
//! too); only refusing the legacy form in the measured code does.
//!
//! From the lot E deploy (`c2a0605f`) to the closure, the legacy form was
//! opened and rewritten bound by three jobs (api-gw `rest::column_rebind`,
//! audit-svc `column_rebind`, enrollment-svc `rebind_sealed_measurements`),
//! until production's progress query read zero on every column. They are
//! gone with the legacy path: a job that opened an unbound blob and sealed
//! it bound to the row holding it would launder a blob moved there, the very
//! substitution the binding refuses.

use uuid::Uuid;

use crate::errors::KmsError;
use crate::kms_client::KmsClient;
use crate::kms_envelope;
use crate::types::{KeyRef, SecretBytes};

/// A sealed column: its table and its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Column {
    /// The table.
    pub table: &'static str,
    /// The column.
    pub column: &'static str,
}

impl Column {
    /// The label that opens the associated data.
    #[must_use]
    pub fn label(&self) -> String {
        format!("occam/{}.{}/v1", self.table, self.column)
    }
}

/// `policies.mrenclave_whitelist_enc`. Row key: `tenant_id`, `id`.
pub const POLICIES_MRENCLAVE_WHITELIST: Column = Column {
    table: "policies",
    column: "mrenclave_whitelist_enc",
};
/// `policies.mrsigner_whitelist_enc`. Row key: `tenant_id`, `id`.
pub const POLICIES_MRSIGNER_WHITELIST: Column = Column {
    table: "policies",
    column: "mrsigner_whitelist_enc",
};
/// `enclaves.mrenclave_enc`. Row key: `tenant_id`, `id`.
pub const ENCLAVES_MRENCLAVE: Column = Column {
    table: "enclaves",
    column: "mrenclave_enc",
};
/// `enclaves.mrsigner_enc`. Row key: `tenant_id`, `id`.
pub const ENCLAVES_MRSIGNER: Column = Column {
    table: "enclaves",
    column: "mrsigner_enc",
};
/// `released_secrets.ciphertext`. Row key: `tenant_id`, `name` (the
/// table's unique key, which an upsert keeps).
pub const RELEASED_SECRETS_CIPHERTEXT: Column = Column {
    table: "released_secrets",
    column: "ciphertext",
};
/// `audit_key_archive.wrapped`. Row key: `tenant_id`, `kind`, `key_epoch`.
pub const AUDIT_KEY_ARCHIVE_WRAPPED: Column = Column {
    table: "audit_key_archive",
    column: "wrapped",
};
/// `audit_data_keys.wrapped_dek`. Row key: `tenant_id`, `key_epoch`.
pub const AUDIT_DATA_KEYS_WRAPPED_DEK: Column = Column {
    table: "audit_data_keys",
    column: "wrapped_dek",
};
/// `audit_chain_keys.wrapped_key`. Row key: `tenant_id`.
pub const AUDIT_CHAIN_KEYS_WRAPPED_KEY: Column = Column {
    table: "audit_chain_keys",
    column: "wrapped_key",
};
/// `whitelist_mac_keys.wrapped_key`. Row key: `tenant_id`.
pub const WHITELIST_MAC_KEYS_WRAPPED_KEY: Column = Column {
    table: "whitelist_mac_keys",
    column: "wrapped_key",
};
/// `pck_cache.cert_chain_enc`. Row key: `cache_key`.
pub const PCK_CACHE_CERT_CHAIN: Column = Column {
    table: "pck_cache",
    column: "cert_chain_enc",
};
/// `pck_cache.tcb_info_enc`. Row key: `cache_key`.
pub const PCK_CACHE_TCB_INFO: Column = Column {
    table: "pck_cache",
    column: "tcb_info_enc",
};

/// Every column of this module, for the tests and the rewrite tools.
pub const ALL: &[Column] = &[
    POLICIES_MRENCLAVE_WHITELIST,
    POLICIES_MRSIGNER_WHITELIST,
    ENCLAVES_MRENCLAVE,
    ENCLAVES_MRSIGNER,
    RELEASED_SECRETS_CIPHERTEXT,
    AUDIT_KEY_ARCHIVE_WRAPPED,
    AUDIT_DATA_KEYS_WRAPPED_DEK,
    AUDIT_CHAIN_KEYS_WRAPPED_KEY,
    WHITELIST_MAC_KEYS_WRAPPED_KEY,
    PCK_CACHE_CERT_CHAIN,
    PCK_CACHE_TCB_INFO,
];

/// One field of a row key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field<'a> {
    /// A UUID: its 16 bytes.
    Uuid(Uuid),
    /// A text: its UTF-8 bytes.
    Text(&'a str),
    /// An integer: its 8 bytes big-endian.
    Int(i64),
}

/// The row key of a blob of `policies` or `enclaves`: `tenant_id`, `id`.
///
/// The id is chosen before the INSERT, so a new row is sealed under its
/// own key.
#[must_use]
pub const fn tenant_row(tenant_id: Uuid, id: Uuid) -> [Field<'static>; 2] {
    [Field::Uuid(tenant_id), Field::Uuid(id)]
}

/// The associated data of `column` for the row whose key is `row`.
///
/// # Panics
///
/// Never in practice: a field longer than `u32::MAX` bytes is not a row key.
#[must_use]
pub fn associated_data(column: Column, row: &[Field<'_>]) -> Vec<u8> {
    let mut out = column.label().into_bytes();
    out.push(0);
    for field in row {
        let bytes: Vec<u8> = match field {
            Field::Uuid(u) => u.as_bytes().to_vec(),
            Field::Text(t) => t.as_bytes().to_vec(),
            Field::Int(i) => i.to_be_bytes().to_vec(),
        };
        let len = u32::try_from(bytes.len()).expect("a row key field fits in u32");
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&bytes);
    }
    out
}

fn legacy_refused() -> KmsError {
    KmsError::DecryptionFailed(Box::new(std::io::Error::other(
        "an unbound ciphertext is no longer accepted in this column",
    )))
}

/// Seal `plaintext` for `column` of the row `row`, under `key_ref`.
///
/// # Errors
///
/// As `kms_envelope::seal_bound`.
pub async fn seal<K: KmsClient + ?Sized>(
    kms: &K,
    key_ref: &KeyRef,
    column: Column,
    row: &[Field<'_>],
    plaintext: &[u8],
) -> Result<Vec<u8>, KmsError> {
    kms_envelope::seal_bound(kms, key_ref, plaintext, &associated_data(column, row)).await
}

/// Open a blob of `column` of the row `row`, under `key_ref`. A bound blob
/// opens only with this column's and this row's associated data; an unbound
/// one is refused.
///
/// # Errors
///
/// [`KmsError::DecryptionFailed`] for a blob of another row or column, or an
/// unbound blob; the KMS's own errors.
pub async fn open<K: KmsClient + ?Sized>(
    kms: &K,
    key_ref: &KeyRef,
    column: Column,
    row: &[Field<'_>],
    blob: &[u8],
) -> Result<SecretBytes, KmsError> {
    if !kms_envelope::is_bound(blob) {
        return Err(legacy_refused());
    }
    kms_envelope::open_bound(kms, key_ref, blob, &associated_data(column, row)).await
}

/// [`seal`] under the tenant's regional encryption key
/// (`T_<region>_<tid8>_ENC`), the key `tenant_crypto::seal` uses.
///
/// # Errors
///
/// As [`seal`].
pub async fn seal_for_tenant<K: KmsClient + ?Sized>(
    kms: &K,
    tenant_id: Uuid,
    region: &str,
    column: Column,
    row: &[Field<'_>],
    plaintext: &[u8],
) -> Result<Vec<u8>, KmsError> {
    seal(
        kms,
        &KeyRef::tenant_encryption_in(tenant_id, region),
        column,
        row,
        plaintext,
    )
    .await
}

/// Open a blob of [`seal_for_tenant`]; an unbound blob (OKMS direct, the
/// form `tenant_crypto::seal` wrote, or `OCCENV1`) is refused.
///
/// # Errors
///
/// As [`open`].
pub async fn open_for_tenant<K: KmsClient + ?Sized>(
    kms: &K,
    tenant_id: Uuid,
    region: &str,
    column: Column,
    row: &[Field<'_>],
    blob: &[u8],
) -> Result<SecretBytes, KmsError> {
    if !kms_envelope::is_bound(blob) {
        return Err(legacy_refused());
    }
    kms_envelope::open_bound(
        kms,
        &KeyRef::tenant_encryption_in(tenant_id, region),
        blob,
        &associated_data(column, row),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kms_client::EncryptingMockKmsClient;

    const VECTORS: &str = include_str!("../../../tools/testdata/column-binding-vectors.json");
    const REGION: &str = "eu-west-gra";

    fn hex(bytes: &[u8]) -> String {
        crate::policy_whitelist::to_hex(bytes)
    }

    /// The associated data of every vector, computed here, equals the bytes
    /// the Python half wrote (`tools/column-binding-vectors.py`).
    #[test]
    fn the_associated_data_matches_the_vectors() {
        let doc: serde_json::Value = serde_json::from_str(VECTORS).expect("vectors parse");
        let vectors = doc["vectors"].as_array().expect("a vectors array");
        assert!(vectors.len() >= ALL.len(), "one vector per column at least");
        for v in vectors {
            let column = ALL
                .iter()
                .copied()
                .find(|c| c.table == v["table"] && c.column == v["column"])
                .unwrap_or_else(|| panic!("unknown column in {v}"));
            let owned: Vec<(String, String)> = v["row"]
                .as_array()
                .expect("row")
                .iter()
                .map(|f| {
                    (
                        f["type"].as_str().expect("type").to_owned(),
                        f["value"].as_str().expect("value").to_owned(),
                    )
                })
                .collect();
            let fields: Vec<Field<'_>> = owned
                .iter()
                .map(|(t, val)| match t.as_str() {
                    "uuid" => Field::Uuid(val.parse().expect("uuid")),
                    "text" => Field::Text(val),
                    "int" => Field::Int(val.parse().expect("int")),
                    other => panic!("field type {other}"),
                })
                .collect();
            assert_eq!(
                hex(&associated_data(column, &fields)),
                v["ad_hex"].as_str().expect("ad_hex"),
                "{v}"
            );
        }
    }

    /// Every column has a vector, and no two columns share a label.
    #[test]
    fn every_column_has_a_vector_and_its_own_label() {
        let doc: serde_json::Value = serde_json::from_str(VECTORS).expect("vectors parse");
        for c in ALL {
            assert!(
                doc["vectors"]
                    .as_array()
                    .expect("vectors")
                    .iter()
                    .any(|v| v["table"] == c.table && v["column"] == c.column),
                "{c:?} has no vector"
            );
        }
        let mut labels: Vec<String> = ALL.iter().map(Column::label).collect();
        labels.sort();
        labels.dedup();
        assert_eq!(labels.len(), ALL.len());
    }

    /// A blob sealed for a row opens for that row, and not for another row
    /// of the same tenant: the defect S-DBAD names.
    #[tokio::test]
    async fn a_ciphertext_moved_to_another_row_does_not_open() {
        let kms = EncryptingMockKmsClient::new();
        let t = Uuid::from_u128(1);
        let a = [Field::Uuid(t), Field::Text("secret-a")];
        let b = [Field::Uuid(t), Field::Text("secret-b")];
        let blob = seal_for_tenant(&kms, t, REGION, RELEASED_SECRETS_CIPHERTEXT, &a, b"A")
            .await
            .expect("sealed");
        let opened = open_for_tenant(&kms, t, REGION, RELEASED_SECRETS_CIPHERTEXT, &a, &blob)
            .await
            .expect("its own row opens it");
        assert_eq!(opened.as_bytes(), b"A");
        assert!(
            open_for_tenant(&kms, t, REGION, RELEASED_SECRETS_CIPHERTEXT, &b, &blob)
                .await
                .is_err(),
            "row A's ciphertext in row B must not open"
        );
    }

    /// Nor in another column of the same row.
    #[tokio::test]
    async fn a_ciphertext_moved_to_another_column_does_not_open() {
        let kms = EncryptingMockKmsClient::new();
        let t = Uuid::from_u128(2);
        let row = [Field::Uuid(t), Field::Uuid(Uuid::from_u128(9))];
        let blob = seal_for_tenant(&kms, t, REGION, POLICIES_MRENCLAVE_WHITELIST, &row, b"m")
            .await
            .expect("sealed");
        assert!(
            open_for_tenant(&kms, t, REGION, POLICIES_MRSIGNER_WHITELIST, &row, &blob)
                .await
                .is_err()
        );
    }

    /// A legacy blob, OKMS direct (what `tenant_crypto::seal` wrote) or
    /// `OCCENV1` (`kms_envelope::seal`), placed in a bound column is refused,
    /// for its own row as for any other: S-DBAD's closure (2026-12-11).
    /// Watched failing with the legacy open put back (`SDBAD-CLOSE:`).
    #[tokio::test]
    async fn a_legacy_blob_in_a_bound_column_is_refused() {
        let kms = EncryptingMockKmsClient::new();
        let t = Uuid::from_u128(3);
        let secret_row = [Field::Uuid(t), Field::Text("s")];
        let policy_row = tenant_row(t, Uuid::from_u128(30));
        let okms_direct = crate::tenant_crypto::seal(&kms, t, REGION, b"old").await.expect("sealed");
        let occenv1 = kms_envelope::seal(&kms, &KeyRef::tenant_encryption_in(t, REGION), b"old")
            .await
            .expect("sealed");
        for legacy in [&okms_direct, &occenv1] {
            assert!(!kms_envelope::is_bound(legacy));
            assert!(
                open_for_tenant(&kms, t, REGION, RELEASED_SECRETS_CIPHERTEXT, &secret_row, legacy)
                    .await
                    .is_err(),
                "a legacy released_secrets.ciphertext opened"
            );
            assert!(
                open_for_tenant(&kms, t, REGION, POLICIES_MRENCLAVE_WHITELIST, &policy_row, legacy)
                    .await
                    .is_err(),
                "a legacy policies.mrenclave_whitelist_enc opened"
            );
        }
    }

    /// A key-ref column: bound, refused in another row and another column,
    /// and its `OCCENV1` legacy form refused.
    #[tokio::test]
    async fn a_key_ref_column_binds_and_refuses_the_legacy_form() {
        let kms = EncryptingMockKmsClient::new();
        let key = KeyRef::from_name("T_eu-west-gra_00000004_HMAC");
        let r1 = [Field::Uuid(Uuid::from_u128(4))];
        let r2 = [Field::Uuid(Uuid::from_u128(5))];
        let bound = seal(&kms, &key, AUDIT_CHAIN_KEYS_WRAPPED_KEY, &r1, &[7u8; 32]).await.expect("sealed");
        assert_eq!(
            open(&kms, &key, AUDIT_CHAIN_KEYS_WRAPPED_KEY, &r1, &bound).await.expect("opens").as_bytes(),
            &[7u8; 32]
        );
        assert!(open(&kms, &key, AUDIT_CHAIN_KEYS_WRAPPED_KEY, &r2, &bound).await.is_err());
        assert!(open(&kms, &key, WHITELIST_MAC_KEYS_WRAPPED_KEY, &r1, &bound).await.is_err());
        let legacy = kms_envelope::seal(&kms, &key, &[7u8; 32]).await.expect("sealed");
        assert!(open(&kms, &key, AUDIT_CHAIN_KEYS_WRAPPED_KEY, &r1, &legacy).await.is_err());
    }
}
