//! Audit entries of a deleted tenant whose encryption key was destroyed.
//!
//! # Why this exists (2026-10-14)
//!
//! Observed on the reference host on 2026-10-14 at 15:55 UTC, after
//! `tools/clean-zombies.py --purge-okms-keys --apply` destroyed in OKMS the
//! keys of six soft-deleted tenants (the user's decision, F-TENANTKEYS; the
//! plan said that what those keys sealed becomes unreadable for good): every
//! listing that reached one entry of such a tenant failed whole. The details
//! of that entry could not be opened (`Key not found in OKMS list`, then
//! "could not unwrap the audit data key", then "Encryption failed for audit
//! entry"), so audit-svc answered an error, api-gw answered
//! `503 OCCAM_ERR_012` to `GET /api/v1/audit/export.csv`, and the dashboard's
//! audit page, as an administrator, broke on every page holding such an entry.
//!
//! Such an entry is now listed with its stored columns and
//! [`KEY_DESTROYED_MARKER`] for details, `details_withheld` true, so that
//! api-gw counts it with the details A-CSV withholds (the
//! `X-Occam-Export-Details-Withheld` header and the export's audit entry).
//! Nothing is written and nothing re-sealed: the chain MAC still covers the
//! stored blob.
//!
//! # The rule: destroyed, not unavailable
//!
//! A failure to open is never read as a destruction on its own.
//! [`asks_for_a_verdict`] lets only a KMS refusal other than
//! [`KmsError::Unavailable`] (OKMS unreachable, a timeout, a 429 after every
//! retry, a key listing that failed) ask the question at all; an unavailable
//! OKMS stays an error, and api-gw's 503, as before. The answer is then
//! [`is_destroyed`], and it is "destroyed" only when all of these hold:
//!
//! - the tenant's row says `status = 'deleted'` (a soft-deleted tenant): a
//!   key missing for a live, suspended or unknown tenant is a fault to
//!   report, never a purge;
//! - a fresh OKMS key listing (`KmsClient::list_keys`, not the client's id
//!   cache, which can hold the id of a key deleted since) answered, holds at
//!   least one key, and holds fewer than [`KEY_LISTING_PAGE`] - a listing of
//!   a full page may be truncated (`?size=200`), so it proves no absence;
//! - neither of the tenant's two encryption key names
//!   (`T_<region>_<tid8>_ENC`, `T_<tid8>_ENC`, the two `tenant_crypto::open`
//!   tries) is in it, but as a key in state `destroyed`.
//!
//! Anything else - the tenant row unreadable, the listing refused, a key
//! still present in any other state - keeps the original error: fail closed.
//!
//! # Cost
//!
//! [`Verdicts`] holds the answer per tenant for one listing: the first entry
//! of a tenant asks (one `SELECT` and one OKMS listing), every later entry of
//! that tenant in the same listing is marked without opening anything.
//!
//! # What this does not do
//!
//! It does not touch the in-memory engine (`audit_log::AuditLog`), which has
//! no tenant table to read a deletion from: it keeps refusing. It does not
//! make the raw export (`export.rs`) differ: that one carries ciphertext and
//! never opens a row.

use std::collections::HashMap;
use std::future::Future;

use uuid::Uuid;

use occam_shared::errors::{AuditError, KmsError};
use occam_shared::kms_client::KmsKeyEntry;
use occam_shared::types::{KeyRef, SecretBytes};

/// The `details` of an entry whose tenant is deleted and whose encryption key
/// is destroyed in OKMS.
///
/// Fixed, and documented with `export.csv` (`docs/api/rest.md`, the SDK's
/// `AUDIT_KEY_DESTROYED_MARKER`, the dashboard's). `tests/fixtures/list_page_key_destroyed.json`
/// carries it, held to this constant by `main.rs`'s
/// `the_key_destroyed_listing_answer_is_the_fixture_the_clients_read`. api-gw
/// counts those rows by the entry's `details_withheld`, never by this text.
pub const KEY_DESTROYED_MARKER: &str = "key-destroyed: details unreadable";

/// The page size of `OkmsClient::list_keys` (`/v1/servicekey?size=200`). A
/// listing this long may hold only the first page, so it proves no absence.
pub const KEY_LISTING_PAGE: usize = 200;

/// The `tenants.status` of a soft-deleted tenant.
pub const DELETED_STATUS: &str = "deleted";

/// A tenant's status and home region, as [`is_destroyed`] reads them.
pub const TENANT_STATUS_SQL: &str = "SELECT status, home_region FROM tenants WHERE id = $1";

/// Whether opening a row failed in a way that may mean its key is destroyed:
/// a KMS refusal other than [`KmsError::Unavailable`].
///
/// Only a question, never the answer: [`is_destroyed`] decides. An
/// unavailable OKMS, a database error or an envelope that does not open is
/// never asked about, and stays the error it is.
#[must_use]
pub fn asks_for_a_verdict(error: &AuditError) -> bool {
    match error {
        AuditError::EncryptionFailed(source) => source
            .downcast_ref::<KmsError>()
            .is_some_and(|kms| !matches!(kms, KmsError::Unavailable)),
        _ => false,
    }
}

/// Whether the listing holds no key named `name` but a destroyed one.
fn absent(listing: &[KmsKeyEntry], name: &str) -> bool {
    listing
        .iter()
        .filter(|entry| entry.name == name)
        .all(|entry| entry.state.eq_ignore_ascii_case("destroyed"))
}

/// The rule of the module documentation: `tenant` is the row's
/// `(status, home_region)`, `None` when no row was found; `listing` OKMS's
/// answer to a fresh key listing.
#[must_use]
pub fn is_destroyed(
    tenant_id: Uuid,
    tenant: Option<(&str, &str)>,
    listing: Result<&[KmsKeyEntry], &KmsError>,
) -> bool {
    let Some((status, home_region)) = tenant else { return false };
    if status != DELETED_STATUS {
        return false;
    }
    let Ok(listing) = listing else { return false };
    if listing.is_empty() || listing.len() >= KEY_LISTING_PAGE {
        return false;
    }
    let regional = KeyRef::tenant_encryption_in(tenant_id, home_region);
    let historical = KeyRef::tenant_encryption(tenant_id);
    absent(listing, regional.as_str()) && absent(listing, historical.as_str())
}

/// One listed entry's details: opened, or marked because its key is destroyed.
#[derive(Debug)]
pub enum Listed {
    /// The plaintext.
    Opened(SecretBytes),
    /// [`KEY_DESTROYED_MARKER`] in its place.
    KeyDestroyed,
}

/// The verdicts of one listing, per tenant.
#[derive(Debug, Default)]
pub struct Verdicts(HashMap<Uuid, bool>);

impl Verdicts {
    /// The details of one entry of `tenant_id`: `open`ed, or
    /// [`Listed::KeyDestroyed`] when a tenant already judged destroyed in this
    /// listing (then `open` is never awaited, so nothing is asked of OKMS) or
    /// when `open` fails in a way [`asks_for_a_verdict`] and `verdict` - asked
    /// once per tenant and listing - says destroyed.
    ///
    /// # Errors
    ///
    /// `open`'s error whenever the key is not judged destroyed.
    pub async fn open<O, V, F>(&mut self, tenant_id: Uuid, open: O, verdict: F) -> Result<Listed, AuditError>
    where
        O: Future<Output = Result<SecretBytes, AuditError>>,
        V: Future<Output = bool>,
        F: FnOnce() -> V,
    {
        if self.0.get(&tenant_id) == Some(&true) {
            return Ok(Listed::KeyDestroyed);
        }
        match open.await {
            Ok(plaintext) => Ok(Listed::Opened(plaintext)),
            Err(error) if asks_for_a_verdict(&error) => {
                let destroyed = if let Some(known) = self.0.get(&tenant_id) {
                    *known
                } else {
                    let answered = verdict().await;
                    self.0.insert(tenant_id, answered);
                    answered
                };
                if destroyed {
                    tracing::warn!(
                        tenant_id = %tenant_id,
                        "audit entry of a deleted tenant whose encryption key is destroyed: listed with the marker"
                    );
                    Ok(Listed::KeyDestroyed)
                } else {
                    Err(error)
                }
            }
            Err(error) => Err(error),
        }
    }

    /// The `details` and `details_withheld` of one listed entry, the one
    /// decision of the pg listing's loop: `withheld` (a format-1 row the
    /// listing asked not to open, A-CSV) the legacy marker with nothing
    /// opened; else [`Self::open`], its plaintext or the key-destroyed marker.
    ///
    /// # Errors
    ///
    /// [`Self::open`]'s.
    pub async fn details<O, V, F>(
        &mut self,
        withheld: bool,
        tenant_id: Uuid,
        open: O,
        verdict: F,
    ) -> Result<(serde_json::Value, bool), AuditError>
    where
        O: Future<Output = Result<SecretBytes, AuditError>>,
        V: Future<Output = bool>,
        F: FnOnce() -> V,
    {
        if withheld {
            return Ok(crate::audit_log::listed_details(None));
        }
        match self.open(tenant_id, open, verdict).await? {
            Listed::Opened(plaintext) => Ok(crate::audit_log::listed_details(Some(plaintext.as_bytes()))),
            Listed::KeyDestroyed => Ok(crate::audit_log::listed_key_destroyed()),
        }
    }
}

/// An OKMS whose `decrypt` refuses as told, for the tests of the two paths
/// that open a row (`data_keys`, `pg_engine`): they must hand the refusal on
/// in a form [`asks_for_a_verdict`] reads.
#[cfg(test)]
pub mod refusing_kms {
    use async_trait::async_trait;
    use occam_shared::errors::KmsError;
    use occam_shared::kms_client::{KmsClient, KmsKeyEntry, MockKmsClient};
    use occam_shared::types::{KeyRef, KeyType, SecretBytes};

    /// What `decrypt` answers.
    #[derive(Debug, Clone, Copy)]
    pub enum Refusal {
        /// `KeyNotFound`, as `resolve_key_id` answers a key absent from the listing.
        NotFound,
        /// `Unavailable`, as a timeout or a 429 after every retry.
        Unavailable,
    }

    /// The double.
    #[derive(Debug)]
    pub struct RefusingKms(pub Refusal);

    #[async_trait]
    impl KmsClient for RefusingKms {
        async fn decrypt(&self, k: &KeyRef, _c: &[u8]) -> Result<SecretBytes, KmsError> {
            Err(match self.0 {
                Refusal::NotFound => KmsError::KeyNotFound { key_ref: k.as_str().to_owned() },
                Refusal::Unavailable => KmsError::Unavailable,
            })
        }
        async fn encrypt(&self, k: &KeyRef, p: &[u8]) -> Result<Vec<u8>, KmsError> {
            MockKmsClient.encrypt(k, p).await
        }
        async fn sign(&self, k: &KeyRef, d: &[u8]) -> Result<Vec<u8>, KmsError> {
            MockKmsClient.sign(k, d).await
        }
        async fn verify(&self, k: &KeyRef, d: &[u8], s: &[u8]) -> Result<bool, KmsError> {
            MockKmsClient.verify(k, d, s).await
        }
        async fn get_public_key(&self, k: &KeyRef) -> Result<Vec<u8>, KmsError> {
            MockKmsClient.get_public_key(k).await
        }
        async fn hmac(&self, k: &KeyRef, d: &[u8]) -> Result<Vec<u8>, KmsError> {
            MockKmsClient.hmac(k, d).await
        }
        async fn hmac_verify(&self, k: &KeyRef, d: &[u8], m: &[u8]) -> Result<bool, KmsError> {
            MockKmsClient.hmac_verify(k, d, m).await
        }
        async fn key_exists(&self, k: &KeyRef) -> Result<bool, KmsError> {
            MockKmsClient.key_exists(k).await
        }
        async fn create_key(&self, k: &KeyRef, t: KeyType) -> Result<bool, KmsError> {
            MockKmsClient.create_key(k, t).await
        }
        async fn list_keys(&self) -> Result<Vec<KmsKeyEntry>, KmsError> {
            MockKmsClient.list_keys().await
        }
        async fn get_key_id(&self, k: &KeyRef) -> Result<Option<String>, KmsError> {
            MockKmsClient.get_key_id(k).await
        }
        async fn rotate_key(&self, k: &KeyRef) -> Result<(), KmsError> {
            MockKmsClient.rotate_key(k).await
        }
        async fn delete_key(&self, k: &KeyRef) -> Result<(), KmsError> {
            MockKmsClient.delete_key(k).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    const REGION: &str = "eu-west-gra";

    fn tenant() -> Uuid {
        Uuid::from_u128(0x1aad_dd80_0000_4000_8000_0000_0000_0001)
    }

    fn entry(name: &str, state: &str) -> KmsKeyEntry {
        KmsKeyEntry {
            id: format!("id-{name}"),
            name: name.to_owned(),
            key_type: "oct".to_owned(),
            state: state.to_owned(),
            created_at: None,
        }
    }

    /// A listing of the region's other keys, without the tenant's.
    fn others() -> Vec<KmsKeyEntry> {
        vec![
            entry("REGION_eu-west-gra_PKI_ROOT", "active"),
            entry("T_eu-west-gra_a1b2c3d4_ENC", "active"),
        ]
    }

    fn not_found() -> AuditError {
        AuditError::EncryptionFailed(Box::new(KmsError::KeyNotFound {
            key_ref: "T_eu-west-gra_1aaddd80_ENC".to_owned(),
        }))
    }

    fn unavailable() -> AuditError {
        AuditError::EncryptionFailed(Box::new(KmsError::Unavailable))
    }

    /// Destroyed: a deleted tenant, a listing that answered, neither name in it.
    #[test]
    fn a_deleted_tenant_whose_two_key_names_are_gone_is_destroyed() {
        let listing = others();
        assert!(is_destroyed(tenant(), Some(("deleted", REGION)), Ok(&listing)));
        let mut with_destroyed = others();
        with_destroyed.push(entry("T_eu-west-gra_1aaddd80_ENC", "Destroyed"));
        assert!(
            is_destroyed(tenant(), Some(("deleted", REGION)), Ok(&with_destroyed)),
            "a key in state destroyed is gone"
        );
        assert!(
            is_destroyed(tenant(), Some(("deleted", "EU-WEST-GRA")), Ok(&listing)),
            "the region's case does not name another key"
        );
    }

    /// A key missing for a tenant that is not deleted is a fault, never a purge.
    #[test]
    fn a_live_suspended_or_unknown_tenant_is_never_destroyed() {
        let listing = others();
        for status in ["active", "suspended", "pending_deletion", "Deleted", ""] {
            assert!(!is_destroyed(tenant(), Some((status, REGION)), Ok(&listing)), "status {status:?}");
        }
        assert!(!is_destroyed(tenant(), None, Ok(&listing)), "no tenant row");
    }

    /// Either name still present, in any state but destroyed, is not a destruction.
    #[test]
    fn a_key_still_listed_under_either_name_is_not_destroyed() {
        for (name, state) in [
            ("T_eu-west-gra_1aaddd80_ENC", "active"),
            ("T_1aaddd80_ENC", "active"),
            ("T_eu-west-gra_1aaddd80_ENC", "deactivated"),
            ("T_1aaddd80_ENC", "suspended"),
        ] {
            let mut listing = others();
            listing.push(entry(name, state));
            assert!(
                !is_destroyed(tenant(), Some(("deleted", REGION)), Ok(&listing)),
                "{name} {state}"
            );
        }
    }

    /// A listing that failed, is empty, or may be truncated proves nothing.
    #[test]
    fn an_unanswered_empty_or_full_listing_proves_no_absence() {
        let err = KmsError::Unavailable;
        assert!(!is_destroyed(tenant(), Some(("deleted", REGION)), Err(&err)));
        assert!(!is_destroyed(tenant(), Some(("deleted", REGION)), Ok(&[])));
        let full: Vec<KmsKeyEntry> = (0..KEY_LISTING_PAGE)
            .map(|i| entry(&format!("T_eu-west-gra_{i:08x}_HMAC"), "active"))
            .collect();
        assert!(!is_destroyed(tenant(), Some(("deleted", REGION)), Ok(&full)));
        assert!(is_destroyed(tenant(), Some(("deleted", REGION)), Ok(&full[1..])));
    }

    /// Only a KMS refusal other than unavailable asks the question.
    #[test]
    fn only_a_kms_refusal_other_than_unavailable_asks_for_a_verdict() {
        assert!(asks_for_a_verdict(&not_found()));
        assert!(asks_for_a_verdict(&AuditError::EncryptionFailed(Box::new(KmsError::DecryptionFailed(
            "KMS decrypt: 404".into()
        )))));
        assert!(!asks_for_a_verdict(&unavailable()), "a transient OKMS is never a destruction");
        assert!(!asks_for_a_verdict(&AuditError::EncryptionFailed(Box::new(std::io::Error::other(
            "no audit data key stored"
        )))));
        assert!(!asks_for_a_verdict(&AuditError::DatabaseError(Box::new(KmsError::KeyNotFound {
            key_ref: "x".to_owned()
        }))));
    }

    /// The pg listing's loop, row by row: a tenant judged destroyed is asked
    /// once and then never opened again, a live tenant's rows open, and a
    /// key missing for a tenant the verdict does not call destroyed, or an
    /// unavailable OKMS, stops the listing with its error.
    #[tokio::test]
    async fn a_listing_continues_past_a_destroyed_tenant_and_asks_once() {
        let a = tenant();
        let b = Uuid::from_u128(2);
        let opens = Cell::new(0u32);
        let asked = Cell::new(0u32);
        let mut verdicts = Verdicts::default();
        let mut shown = Vec::new();
        for row in [a, b, a, a, b] {
            let open = async {
                opens.set(opens.get() + 1);
                if row == a { Err(not_found()) } else { Ok(SecretBytes::new(b"{}".to_vec())) }
            };
            let verdict = || async {
                asked.set(asked.get() + 1);
                true
            };
            shown.push(match verdicts.open(row, open, verdict).await.expect("listed") {
                Listed::Opened(_) => "opened",
                Listed::KeyDestroyed => "destroyed",
            });
        }
        assert_eq!(shown, ["destroyed", "opened", "destroyed", "destroyed", "opened"]);
        assert_eq!(asked.get(), 1, "the verdict is asked once per tenant and listing");
        assert_eq!(opens.get(), 3, "a tenant judged destroyed is not opened again");

        let live = Uuid::from_u128(3);
        let result = verdicts.open(live, async { Err(not_found()) }, || async { false }).await;
        assert!(result.is_err(), "a key missing for a tenant not judged destroyed is an error");

        let flaky = Uuid::from_u128(4);
        let asked_flaky = Cell::new(false);
        let result = verdicts
            .open(flaky, async { Err(unavailable()) }, || async {
                asked_flaky.set(true);
                true
            })
            .await;
        assert!(result.is_err(), "an unavailable OKMS stays an error");
        assert!(!asked_flaky.get(), "an unavailable OKMS never asks for a verdict");
    }

    /// The pg listing's one decision per row: a withheld row is the legacy
    /// marker and opens nothing, an opened one its details, a destroyed one
    /// the key-destroyed marker, the last two told apart from each other and
    /// from the legacy one, all three but the opened flagged withheld.
    #[tokio::test]
    async fn each_row_gets_its_own_details_and_flag() {
        let opens = Cell::new(0u32);
        let mut verdicts = Verdicts::default();
        let open_ok = || async {
            opens.set(opens.get() + 1);
            Ok(SecretBytes::new(br#"{"reason":"admin_revoked"}"#.to_vec()))
        };
        let legacy = verdicts.details(true, tenant(), open_ok(), || async { true }).await.unwrap();
        assert_eq!(
            legacy,
            (serde_json::Value::String(crate::details_envelope::LEGACY_DETAILS_MARKER.to_owned()), true)
        );
        assert_eq!(opens.get(), 0, "a withheld row is not opened");
        let opened = verdicts.details(false, tenant(), open_ok(), || async { true }).await.unwrap();
        assert_eq!(opened, (serde_json::json!({"reason": "admin_revoked"}), false));
        let gone = verdicts
            .details(false, tenant(), async { Err(not_found()) }, || async { true })
            .await
            .unwrap();
        assert_eq!(gone, (serde_json::Value::String(KEY_DESTROYED_MARKER.to_owned()), true));
        assert_ne!(KEY_DESTROYED_MARKER, crate::details_envelope::LEGACY_DETAILS_MARKER);
    }

    /// The listing page the rule holds to is the OKMS client's.
    #[test]
    fn the_listing_page_is_the_okms_clients() {
        let client = include_str!("../../shared/src/kms_client.rs");
        let lines: Vec<&str> = client.lines().map(str::trim).collect();
        let url = lines
            .windows(2)
            .find_map(|pair| {
                (pair[0] == "async fn list_keys(&self) -> Result<Vec<KmsKeyEntry>, KmsError> {"
                    && pair[1].starts_with("let url = format!("))
                .then_some(pair[1])
            })
            .expect("OkmsClient::list_keys");
        assert!(url.contains(&format!("/v1/servicekey?size={KEY_LISTING_PAGE}\"")), "{url}");
    }

    /// The tenant row is read by a role that may read it.
    #[test]
    fn the_tenant_status_is_readable_by_audit_svc() {
        let schema = occam_shared::schema_fixture::SCHEMA;
        assert!(occam_shared::schema_fixture::granted(schema, "occam_audit", "tenants").contains("SELECT"));
        assert!(schema.contains(
            "CHECK ((status = ANY (ARRAY['active'::text, 'suspended'::text, 'pending_deletion'::text, 'deleted'::text])))"
        ));
        assert!(TENANT_STATUS_SQL.contains("FROM tenants WHERE id = $1"));
    }
}
