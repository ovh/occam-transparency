//! Client KMS OVHcloud - trait + implementation mock pour tests.
//!
//! SECURITY: Le KMS est la seule source de verite pour les cles.
//! Aucune cle privee ne transite dans les services oCCAM.
//! Seules des `KeyRef` (references opaques) sont manipulees.

use crate::errors::KmsError;
use crate::types::{KeyRef, KeyType, SecretBytes};
use async_trait::async_trait;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;

/// The message every service fails with when no KMS is configured.
///
/// Shared so the call sites cannot drift into describing the requirement
/// differently - or, as `verifier-svc` did, into logging that a real KMS
/// is in use while instantiating something else.
pub const MISSING_KMS_MESSAGE: &str = "\
KMS_ENDPOINT is not set. oCCAM holds no key material of its own: every \
signature, MAC and column encryption is an OKMS operation, so without a \
KMS this service cannot produce anything trustworthy. There is no \
fallback - set KMS_ENDPOINT.";

/// Metadonnees d'une cle retournees par l'operation list_keys.
#[derive(Debug, Clone)]
pub struct KmsKeyEntry {
    /// UUID OKMS de la cle.
    pub id: String,
    /// Nom de la cle tel qu'enregistre dans le KMS.
    pub name: String,
    /// Type de cle rapporte par OKMS ("EC" ou "oct").
    pub key_type: String,
    /// Etat de la cle rapporte par OKMS ("active", "disabled", etc.).
    pub state: String,
    /// Horodatage de creation (ISO 8601) si disponible.
    pub created_at: Option<String>,
}

impl KmsKeyEntry {
    /// Whether the key is usable: its state is `active`, whatever the case.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.state.eq_ignore_ascii_case("active")
    }
}

/// How many keys one page of OKMS's listing holds at most, the one
/// definition of the page size (G37, the code review of 2026-12-22).
///
/// OKMS's published specification (`ovh/okms-sdk-go`, `ListServiceKeys`, read
/// on 2026-12-22) gives a page `max` keys, 100 at most and by default, and
/// says where the listing stops: `is_truncated`, and the
/// `continuation_token` that asks for the next page, which
/// `fetch_key_listing` follows. An answer that does not carry
/// `is_truncated` and holds this many keys or more may be cut
/// ([`KeyListing::partial`]): it proves no key absent. The value was 200 until
/// that day, so a listing cut at 100 would have read as whole.
pub const KEY_LISTING_PAGE: usize = 100;

/// How many pages one listing follows: past them it is partial, and an OKMS
/// that never ends its listing does not hold a service.
const KEY_LISTING_MAX_PAGES: usize = 100;

/// OKMS's key listing, every page of it, and whether it may be cut.
#[derive(Debug, Clone, Default)]
pub struct KeyListing {
    /// The keys OKMS returned, in its order.
    pub entries: Vec<KmsKeyEntry>,
    /// OKMS did not say the listing ends there: there may be other keys, and
    /// a name that is not in `entries` is not thereby absent.
    pub partial: bool,
}

impl KeyListing {
    /// The listing `entries` make when OKMS says nothing of its end, partial
    /// when they fill a page.
    #[must_use]
    pub const fn of_entries(entries: Vec<KmsKeyEntry>) -> Self {
        let partial = entries.len() >= KEY_LISTING_PAGE;
        Self { entries, partial }
    }

    /// The OKMS id of the first active key named `name`, if one is listed.
    #[must_use]
    pub fn active_id(&self, name: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|e| e.name == name && e.is_active() && !e.id.is_empty())
            .map(|e| e.id.as_str())
    }
}

/// What [`ensure_key`] found or made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnsuredKey {
    /// The key did not exist and was created.
    pub created: bool,
    /// Its OKMS id, when known.
    pub okms_id: Option<String>,
}

/// The key exists, created when it does not, asking OKMS nothing for a key
/// `listing` already shows active (G42, the code review of 2026-12-22).
///
/// api-gw's start made one full listing per tenant, [`KmsClient::create_key`]
/// making its own each time. With the listing taken once, only a name that
/// looks absent goes through `create_key`, which lists again itself: its
/// handling of an inactive key, and its refusal to create on a listing that
/// may be cut, still decide. `None` (the listing failed) asks for every key.
///
/// # Errors
///
/// [`KmsClient::create_key`]'s.
pub async fn ensure_key(
    kms: &dyn KmsClient,
    listing: Option<&KeyListing>,
    key_ref: &KeyRef,
    key_type: KeyType,
) -> Result<EnsuredKey, KmsError> {
    if let Some(id) = listing.and_then(|l| l.active_id(key_ref.as_str())) {
        return Ok(EnsuredKey { created: false, okms_id: Some(id.to_owned()) });
    }
    let created = kms.create_key(key_ref, key_type).await?;
    let okms_id = kms.get_key_id(key_ref).await.ok().flatten();
    Ok(EnsuredKey { created, okms_id })
}

/// The OKMS id of a key that may not exist: read in `listing`, asked of OKMS
/// only without one. `None` when it is not listed, or not known.
pub async fn listed_key_id(
    kms: &dyn KmsClient,
    listing: Option<&KeyListing>,
    key_ref: &KeyRef,
) -> Option<String> {
    if let Some(l) = listing {
        return l.active_id(key_ref.as_str()).map(str::to_owned);
    }
    kms.get_key_id(key_ref).await.ok().flatten()
}

/// Le nom OKMS de la racine PKI de cette region, tel qu'il faut l'employer ici.
///
/// Rend [`KeyRef::pki_root`] - `REGION_<region>_ROOT_PKI` - sauf si cette cle
/// n'existe pas dans OKMS et que [`KeyRef::pki_root_legacy`] - `R_<region>_…` -
/// y est, auquel cas c'est celle-la.
///
/// # Pourquoi cette fonction existe
///
/// Le prefixe `R_` etait seul de sa famille : toutes les autres cles regionales
/// disent `REGION_`. Corriger le nom parait cosmetique et ne l'est pas.
/// `PkiManager` ne lit pas le nom de la racine dans la base - il le
/// **recalcule** a chaque signature d'AC de tenant. Renommer sur une
/// installation vivante ferait donc chercher un nom absent, creer une seconde
/// racine, et signer les AC avec une cle publique que le certificat racine
/// stocke ne porte pas. Toutes les chaines d'agent cesseraient de se verifier,
/// sans qu'aucun composant ne signale d'erreur : chacun ferait exactement ce
/// qui est ecrit.
///
/// Alors le nouveau nom vaut pour les installations neuves, l'ancien continue
/// d'etre employe la ou il est deja, et les deux passent par ici - un seul
/// endroit decide, ce qui est la seule facon d'etre sur que le signataire et
/// l'inventaire designent la meme cle.
///
/// # Ce que ce n'est pas
///
/// Pas une migration. La cle d'OKMS n'est pas extractible, donc l'ancienne ne
/// peut pas etre recopiee sous le nouveau nom : une installation existante
/// gardera `R_…` jusqu'a une vraie rotation de racine, qui reemet toutes les AC
/// de tenant et tous les certificats d'agent. Ce produit ne la propose pas
/// encore, et c'est une operation, pas un renommage.
///
/// # Erreurs
///
/// Aucune : une panne d'OKMS rend le nom canonique, ce qui laisse l'appelant
/// echouer sur son propre appel avec sa propre erreur plutot que sur celui-ci.
pub async fn resolve_pki_root(kms: &dyn KmsClient, region: &str) -> KeyRef {
    let canonical = KeyRef::pki_root(region);

    match kms.key_exists(&canonical).await {
        Ok(true) => return canonical,
        Ok(false) => {}
        Err(e) => {
            tracing::warn!(error = %e, "could not probe the regional PKI root; assuming the canonical name");
            return canonical;
        }
    }

    let legacy = KeyRef::pki_root_legacy(region);
    if matches!(kms.key_exists(&legacy).await, Ok(true)) {
        tracing::info!(
            key = %legacy.as_str(),
            "using the pre-2026-09-22 name for the regional PKI root; renaming it would orphan every tenant CA"
        );
        return legacy;
    }

    canonical
}

/// Trait definissant les operations KMS requises par oCCAM.
///
/// Toutes les operations cryptographiques sensibles sont deleguees
/// au KMS OVHcloud via ce trait. Les implementations concretes
/// ne doivent jamais exposer de materiel cryptographique en clair.
#[async_trait]
pub trait KmsClient: Send + Sync {
    /// Signe des donnees avec la cle referencee.
    ///
    /// SECURITY: La cle privee reste dans le KMS - seule la signature sort.
    async fn sign(&self, key_ref: &KeyRef, data: &[u8]) -> Result<Vec<u8>, KmsError>;

    /// Verifie une signature avec la cle publique correspondante.
    async fn verify(
        &self,
        key_ref: &KeyRef,
        data: &[u8],
        signature: &[u8],
    ) -> Result<bool, KmsError>;

    /// Chiffre des donnees avec la cle referencee (AES-256-GCM).
    ///
    /// SECURITY: La cle de chiffrement reste dans le KMS.
    /// Le ciphertext retourne inclut le nonce et le tag.
    async fn encrypt(&self, key_ref: &KeyRef, plaintext: &[u8]) -> Result<Vec<u8>, KmsError>;

    /// Dechiffre des donnees avec la cle referencee (AES-256-GCM).
    ///
    /// SECURITY: Les donnees dechiffrees sont retournees dans un `SecretBytes`
    /// pour garantir le `ZeroizeOnDrop`.
    async fn decrypt(&self, key_ref: &KeyRef, ciphertext: &[u8]) -> Result<SecretBytes, KmsError>;

    /// Recupere la cle publique associee a une key_ref.
    ///
    /// Utilise pour JWKS et validation de signatures.
    async fn get_public_key(&self, key_ref: &KeyRef) -> Result<Vec<u8>, KmsError>;

    /// **Legacy.** Produces the pre-2026-09-19 audit MAC, which is not a MAC.
    ///
    /// OKMS offers no MAC operation: an `oct` key is provisioned here with
    /// the operations `["encrypt", "decrypt"]`, and the only signing
    /// endpoint is `sign` with `alg: ES256`, which needs an EC key. So the
    /// real implementation computes `encrypt(SHA256(data))` - and OKMS
    /// `encrypt` returns a JWE with a fresh content-encryption key and IV
    /// per call. The result is therefore **non-deterministic** and hundreds
    /// of bytes wide: the same data yields different bytes every time.
    ///
    /// Nothing may build a new chain on this. The audit chain's MAC is
    /// [`crate::audit_mac`], which is deterministic, 32 bytes, and computed
    /// locally under a key OKMS wraps. This method remains only so that
    /// entries written before the change can still be checked one at a time -
    /// see [`Self::hmac_verify`].
    async fn hmac(&self, key_ref: &KeyRef, data: &[u8]) -> Result<Vec<u8>, KmsError>;

    /// **Legacy.** Checks a [`Self::hmac`] value, at one KMS round trip each.
    ///
    /// It cannot recompute, because [`Self::hmac`] is not a function of its
    /// input; it decrypts the stored JWE and compares the digest inside. That
    /// is why verifying a 10 000-entry chain used to mean 10 000 HTTPS
    /// requests to OKMS. Callers must treat this as a per-entry cost and bound
    /// how many entries they will spend it on.
    async fn hmac_verify(
        &self,
        key_ref: &KeyRef,
        data: &[u8],
        mac: &[u8],
    ) -> Result<bool, KmsError>;

    /// Verifie si une cle existe deja dans le KMS sans la creer.
    ///
    /// Retourne `Ok(true)` si la cle existe, `Ok(false)` si elle est absente.
    /// Utilise pour les pre-checks avant toute creation de cle.
    async fn key_exists(&self, key_ref: &KeyRef) -> Result<bool, KmsError>;

    /// Cree une cle dans le KMS si elle n'existe pas deja.
    ///
    /// Idempotent : retourne `Ok(false)` si la cle existe deja,
    /// `Ok(true)` si elle a ete creee.
    async fn create_key(&self, key_ref: &KeyRef, key_type: KeyType) -> Result<bool, KmsError>;

    /// Liste toutes les cles presentes dans le KMS.
    ///
    /// Retourne les metadonnees (id, nom, type, etat) de chaque cle.
    /// N'expose aucun materiel cryptographique.
    ///
    /// Une page au plus : [`Self::key_listing`] dit si elle peut etre coupee.
    async fn list_keys(&self) -> Result<Vec<KmsKeyEntry>, KmsError>;

    /// [`Self::list_keys`], and whether the answer may be cut
    /// ([`KeyListing::partial`]): for a caller that concludes from a name
    /// that is not listed.
    async fn key_listing(&self) -> Result<KeyListing, KmsError> {
        self.list_keys().await.map(KeyListing::of_entries)
    }

    /// Retourne l'UUID OKMS d'une cle si elle existe, `None` sinon.
    ///
    /// Utilise le cache interne apres un appel `create_key` ou `key_exists`.
    /// Au pire un appel HTTP GET `/v1/servicekey` est effectue.
    async fn get_key_id(&self, key_ref: &KeyRef) -> Result<Option<String>, KmsError>;

    /// Tourne le materiel cryptographique d'une cle existante.
    ///
    /// Le meme identifiant de cle (KeyRef / OKMS UUID) est conserve.
    /// Seul le materiel interne est remplace - les references en DB restent valides.
    ///
    /// `Ok(())` si la rotation a reussi.
    /// `Err(KmsError::KeyNotFound)` si la cle n'existe pas.
    async fn rotate_key(&self, key_ref: &KeyRef) -> Result<(), KmsError>;

    /// Permanently destroys a key in the KMS.
    ///
    /// SECURITY: irreversible, and it destroys data rather than access.
    /// Everything encrypted under this key becomes unreadable - for a
    /// tenant encryption key that is its policies, its secrets and its
    /// whole audit trail. The caller is responsible for establishing that
    /// nothing depends on the key; this method does not check and cannot.
    ///
    /// # Errors
    ///
    /// [`KmsError::KeyNotFound`] if the key does not exist,
    /// [`KmsError::Unavailable`] if the KMS refuses or cannot be reached.
    async fn delete_key(&self, key_ref: &KeyRef) -> Result<(), KmsError>;
}

/// Test double for [`KmsClient`]. **Not compiled into the product.**
///
/// SECURITY: `encrypt` returns its input behind a `mock_enc_` prefix and
/// `hmac` is keyless SHA-256, so a service running on this emits a forgeable
/// audit chain and plaintext in every column named `*_enc`.
///
/// `sign`, `verify` and `get_public_key` **are** real P-256, over a key
/// derived from the `KeyRef` by [`mock_secret_key`] - which is no secret at
/// all, being computable by anyone with this source, so tokens signed here
/// remain forgeable. They are real because they have to be: `sign` used to
/// return `SHA256("mock_sign_" ‖ data)`, and once `x509::assemble_certificate`
/// began parsing what it was handed rather than writing it into a BIT STRING
/// unexamined, every test that issues a certificate started failing with
/// `Build(Der)`. A test double that cannot do the operation it doubles tests
/// nothing.
///
/// It is therefore gated behind the `test-mocks` feature, which is enabled
/// **only** through `[dev-dependencies]`. `cargo build` and `cargo build
/// --release` do not compile it, so no production binary can reach it - not
/// through a missing environment variable, not through a wrong branch, not
/// through a `TODO` left in a `main.rs`. That last one is not hypothetical:
/// until 2026-09 `verifier-svc` instantiated this type in *both* arms of
/// its KMS selection while logging that the real client was in use.
///
/// `cfg(test)` is part of the gate so that this crate's own unit tests can
/// still use it; downstream crates get it from the feature.
#[cfg(any(test, feature = "test-mocks"))]
#[derive(Debug, Default)]
pub struct MockKmsClient;

#[cfg(any(test, feature = "test-mocks"))]
impl MockKmsClient {
    /// Cree un nouveau client KMS mock.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

/// The P-256 key this mock uses for a given `KeyRef`.
///
/// Derived, not stored, so the mock stays a unit struct and two instances
/// agree - several tests build one client to sign and another to verify.
/// Distinct per `KeyRef`, so a test asserting that two tenants get different
/// keys still gets different keys.
///
/// The hash is retried with a counter on the vanishing chance that it lands
/// outside the scalar field. Looping instead of unwrapping keeps this from
/// being a flake that appears once every few billion runs and is never
/// reproduced.
#[cfg(any(test, feature = "test-mocks"))]
fn mock_secret_key(key_ref: &KeyRef) -> Result<p256::SecretKey, KmsError> {
    use sha2::{Digest, Sha256};
    for counter in 0_u8..=255 {
        let mut hasher = Sha256::new();
        hasher.update(b"occam-mock-kms/v1/");
        hasher.update(key_ref.to_string().as_bytes());
        hasher.update([counter]);
        // `&[u8; 32].into()` is the form the rest of this workspace uses to
        // build a P-256 scalar; matching it avoids a second idiom for one
        // function.
        let digest: [u8; 32] = hasher.finalize().into();
        if let Ok(sk) = p256::SecretKey::from_bytes(&digest.into()) {
            return Ok(sk);
        }
    }
    Err(KmsError::SigningFailed(
        "mock key derivation exhausted its counter".into(),
    ))
}

#[cfg(any(test, feature = "test-mocks"))]
#[async_trait]
impl KmsClient for MockKmsClient {
    async fn sign(&self, key_ref: &KeyRef, data: &[u8]) -> Result<Vec<u8>, KmsError> {
        // A real P-256 signature, 64 bytes of r‖s, from a key derived from
        // `key_ref`.
        //
        // This used to return `SHA256("mock_sign_" ‖ data)` - 32 bytes, and not
        // a signature at all. It worked for as long as nothing looked: the
        // bytes went into a certificate's BIT STRING unexamined. When
        // `x509::assemble_certificate` started parsing what it was handed,
        // every test in `enrollment-svc` that issues a certificate began
        // failing with `Build(Der)` - twelve of them - and none of that was
        // noticed for several commits, because `cargo build --release` does
        // not compile test targets and the deployment only runs that.
        //
        // Deterministic twice over: the key comes from the KeyRef, and ECDSA
        // here is RFC 6979, so signing the same bytes with the same key twice
        // gives the same signature. `verify` below relies on neither, but
        // callers comparing two signatures do.
        use p256::ecdsa::{signature::Signer as _, Signature, SigningKey};
        let signing_key = SigningKey::from(mock_secret_key(key_ref)?);
        let sig: Signature = signing_key.sign(data);
        Ok(sig.to_bytes().to_vec())
    }

    async fn verify(
        &self,
        key_ref: &KeyRef,
        data: &[u8],
        signature: &[u8],
    ) -> Result<bool, KmsError> {
        // An actual verification, not a comparison against a re-signature.
        //
        // The old body signed `data` again and compared bytes, which reports
        // "not equal" for a signature that is perfectly valid but produced
        // with a different nonce - and reports "equal" for anything at all if
        // the signing function is the identity. Verifying is the operation
        // being mocked, so it is the operation performed.
        use p256::ecdsa::{signature::Verifier as _, Signature, SigningKey};
        let signing_key = SigningKey::from(mock_secret_key(key_ref)?);
        let Ok(sig) = Signature::from_slice(signature) else {
            return Ok(false);
        };
        Ok(signing_key.verifying_key().verify(data, &sig).is_ok())
    }

    async fn encrypt(&self, _key_ref: &KeyRef, plaintext: &[u8]) -> Result<Vec<u8>, KmsError> {
        // SECURITY: mock - prefixe + plaintext pour les tests (PAS de vrai chiffrement)
        let mut ciphertext = b"mock_enc_".to_vec();
        ciphertext.extend_from_slice(plaintext);
        Ok(ciphertext)
    }

    async fn decrypt(&self, _key_ref: &KeyRef, ciphertext: &[u8]) -> Result<SecretBytes, KmsError> {
        // SECURITY: mock - retire le prefixe pour les tests
        let prefix = b"mock_enc_";
        if ciphertext.starts_with(prefix) {
            Ok(SecretBytes::new(ciphertext[prefix.len()..].to_vec()))
        } else {
            Err(KmsError::DecryptionFailed("Invalid mock ciphertext".into()))
        }
    }

    async fn get_public_key(&self, key_ref: &KeyRef) -> Result<Vec<u8>, KmsError> {
        // The public half of the key `sign` uses, as a real uncompressed
        // SEC1 point.
        //
        // This returned `vec![0x04; 65]` - the right length, the right first
        // byte, and 64 bytes of 0x04 where the coordinates go. It is not a
        // point on the curve, so anything that tried to use it for its actual
        // purpose failed, and anything that merely checked its shape passed.
        use p256::elliptic_curve::sec1::ToSec1Point as _;
        let sk = mock_secret_key(key_ref)?;
        Ok(sk.public_key().to_sec1_point(false).as_bytes().to_vec())
    }

    async fn hmac(&self, _key_ref: &KeyRef, data: &[u8]) -> Result<Vec<u8>, KmsError> {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"mock_hmac_");
        hasher.update(data);
        Ok(hasher.finalize().to_vec())
    }

    async fn hmac_verify(
        &self,
        key_ref: &KeyRef,
        data: &[u8],
        mac: &[u8],
    ) -> Result<bool, KmsError> {
        let expected = self.hmac(key_ref, data).await?;
        Ok(expected == mac)
    }

    async fn key_exists(&self, _key_ref: &KeyRef) -> Result<bool, KmsError> {
        // Mock: keys never pre-exist - pre-checks always pass in tests.
        Ok(false)
    }

    async fn create_key(&self, key_ref: &KeyRef, _key_type: KeyType) -> Result<bool, KmsError> {
        // Mock: keys are always "available", nothing to create.
        tracing::debug!(key_ref = %key_ref, "MockKmsClient: create_key (no-op)");
        Ok(true)
    }

    async fn list_keys(&self) -> Result<Vec<KmsKeyEntry>, KmsError> {
        // Mock: no keys in the mock KMS.
        Ok(vec![])
    }

    async fn get_key_id(&self, _key_ref: &KeyRef) -> Result<Option<String>, KmsError> {
        // Mock: no real OKMS UUIDs.
        Ok(None)
    }

    async fn rotate_key(&self, key_ref: &KeyRef) -> Result<(), KmsError> {
        // Mock: rotation is a no-op in tests.
        tracing::debug!(key_ref = %key_ref, "MockKmsClient: rotate_key (no-op)");
        Ok(())
    }

    async fn delete_key(&self, key_ref: &KeyRef) -> Result<(), KmsError> {
        // Mock: deletion is a no-op in tests.
        tracing::debug!(key_ref = %key_ref, "MockKmsClient: delete_key (no-op)");
        Ok(())
    }
}

/// A [`KmsClient`] test double that **actually encrypts**, using AES-256-GCM.
///
/// [`MockKmsClient`] does not: its `encrypt` returns `b"mock_enc_" ||
/// plaintext`. That makes it useless for any test whose property *is*
/// confidentiality - `audit-svc`'s `test_details_never_stored_plaintext`
/// asserted that a secret does not survive into storage, and could never
/// pass against a double that copies it there. The test was wrong about its
/// own fixture, not about the property.
///
/// The key is derived from the `KeyRef` name, so different refs do not
/// decrypt each other's data. A random 96-bit nonce is prepended to the
/// ciphertext. Everything that is not encrypt/decrypt delegates to
/// [`MockKmsClient`] - this is a test double, not a KMS.
///
/// Also the only consumer of the `aes-gcm` dependency, which this crate has
/// declared and not used since it was written, while "AES-256-GCM" was
/// claimed in the schema, the README and the CHANGELOG.
#[cfg(any(test, feature = "test-mocks"))]
#[derive(Debug, Default)]
pub struct EncryptingMockKmsClient(MockKmsClient);

#[cfg(any(test, feature = "test-mocks"))]
impl EncryptingMockKmsClient {
    /// Create a new encrypting test double.
    #[must_use]
    pub const fn new() -> Self {
        Self(MockKmsClient)
    }

    fn cipher(key_ref: &KeyRef) -> aes_gcm::Aes256Gcm {
        use aes_gcm::KeyInit;
        let key = crate::crypto::sha256(key_ref.as_str().as_bytes());
        aes_gcm::Aes256Gcm::new(&key.into())
    }
}

#[cfg(any(test, feature = "test-mocks"))]
#[async_trait]
impl KmsClient for EncryptingMockKmsClient {
    async fn encrypt(&self, key_ref: &KeyRef, plaintext: &[u8]) -> Result<Vec<u8>, KmsError> {
        use aes_gcm::aead::Aead;
        let mut nonce = [0u8; 12];
        crate::crypto::fill_random(&mut nonce).map_err(|_| {
            KmsError::EncryptionFailed(Box::new(std::io::Error::other(
                "no entropy available for the nonce",
            )))
        })?;
        let ciphertext = Self::cipher(key_ref)
            .encrypt(&nonce.into(), plaintext)
            .map_err(|_| {
                KmsError::EncryptionFailed(Box::new(std::io::Error::other("encrypt failed")))
            })?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    async fn decrypt(&self, key_ref: &KeyRef, ciphertext: &[u8]) -> Result<SecretBytes, KmsError> {
        use aes_gcm::aead::Aead;
        if ciphertext.len() < 12 {
            return Err(KmsError::DecryptionFailed(Box::new(std::io::Error::other(
                "ciphertext shorter than the nonce",
            ))));
        }
        let (nonce, body) = ciphertext.split_at(12);
        let nonce: [u8; 12] = nonce.try_into().map_err(|_| {
            KmsError::DecryptionFailed(Box::new(std::io::Error::other("malformed nonce")))
        })?;
        let plaintext = Self::cipher(key_ref)
            .decrypt(&nonce.into(), body)
            .map_err(|_| {
                KmsError::DecryptionFailed(Box::new(std::io::Error::other("decrypt failed")))
            })?;
        Ok(SecretBytes::new(plaintext))
    }

    async fn sign(&self, key_ref: &KeyRef, data: &[u8]) -> Result<Vec<u8>, KmsError> {
        self.0.sign(key_ref, data).await
    }
    async fn verify(
        &self,
        key_ref: &KeyRef,
        data: &[u8],
        signature: &[u8],
    ) -> Result<bool, KmsError> {
        self.0.verify(key_ref, data, signature).await
    }
    async fn get_public_key(&self, key_ref: &KeyRef) -> Result<Vec<u8>, KmsError> {
        self.0.get_public_key(key_ref).await
    }
    async fn hmac(&self, key_ref: &KeyRef, data: &[u8]) -> Result<Vec<u8>, KmsError> {
        self.0.hmac(key_ref, data).await
    }
    async fn hmac_verify(
        &self,
        key_ref: &KeyRef,
        data: &[u8],
        mac: &[u8],
    ) -> Result<bool, KmsError> {
        self.0.hmac_verify(key_ref, data, mac).await
    }
    async fn key_exists(&self, key_ref: &KeyRef) -> Result<bool, KmsError> {
        self.0.key_exists(key_ref).await
    }
    async fn create_key(&self, key_ref: &KeyRef, key_type: KeyType) -> Result<bool, KmsError> {
        self.0.create_key(key_ref, key_type).await
    }
    async fn list_keys(&self) -> Result<Vec<KmsKeyEntry>, KmsError> {
        self.0.list_keys().await
    }
    async fn get_key_id(&self, key_ref: &KeyRef) -> Result<Option<String>, KmsError> {
        self.0.get_key_id(key_ref).await
    }
    async fn rotate_key(&self, key_ref: &KeyRef) -> Result<(), KmsError> {
        self.0.rotate_key(key_ref).await
    }

    async fn delete_key(&self, key_ref: &KeyRef) -> Result<(), KmsError> {
        self.0.delete_key(key_ref).await
    }
}

/// Un echec de transport vers OKMS, avec sa cause dans le journal.
///
/// `map_err(|_| KmsError::Unavailable)` etait ecrit quatorze fois dans ce
/// fichier, et jetait a chaque fois l'erreur `reqwest` qui disait ce qui
/// s'etait reellement passe. Le 2026-09-22 une suppression de cle a echoue sur
/// « KMS service unavailable » et il n'y avait rien d'autre a lire - ni URL, ni
/// code, ni cause : DNS, TLS, delai depasse et connexion refusee produisaient
/// tous exactement la meme phrase.
///
/// `KmsError::Unavailable` n'a pas de champ, et lui en ajouter un toucherait
/// tous ses appelants. Le texte part donc au journal, ce qui suffit : le but
/// n'est pas que l'appelant distingue les cas, c'est qu'un operateur sache
/// lequel s'est produit.
fn unavailable(e: &reqwest::Error) -> KmsError {
    tracing::error!(
        error = %e,
        url = %e.url().map_or_else(|| "-".to_string(), ToString::to_string),
        timeout = e.is_timeout(),
        connect = e.is_connect(),
        "OKMS transport failure"
    );
    KmsError::Unavailable
}

/// Une reponse d'OKMS qu'on ne sait pas lire.
///
/// Distincte de [`unavailable`] et pas seulement pour le type : un base64 qui
/// ne se decode pas ou un JSON qui ne se serialise pas ne sont pas des pannes de
/// transport. Les ranger sous « KMS service unavailable » envoyait chercher un
/// reseau en panne pour un format inattendu.
///
/// La variante rendue reste `Unavailable` - lui en ajouter une toucherait tous
/// les appelants, et du point de vue de l'appelant les deux cas se traitent
/// pareil : OKMS n'a pas repondu quelque chose d'utilisable. C'est le journal
/// qui distingue, et c'est la que la distinction sert.
fn malformed<E: std::fmt::Display>(e: E) -> KmsError {
    tracing::error!(error = %e, "OKMS answered something this client cannot read");
    KmsError::Unavailable
}

/// The state of an entry of the OKMS key listing, `active` for a usable key.
///
/// The state lives at `attributes.state`, in lowercase. Measured against a
/// real listing on 2026-09-16:
///
/// ```json
/// { "id": "...", "name": "REGION_GRA_JWT_SIGN",
///   "attributes": { "state": "active", "sensitive": true, ... } }
/// ```
///
/// There is no `state` at the top level, and no `status` anywhere. The callers
/// used to read exactly those two, behind an `.unwrap_or("active")` - so the
/// default always won, every key of the right name was declared active
/// whatever its real state, and the delete-and-recreate path in `create_key`
/// was unreachable code. `deployment/control-plane/06-deploy.sh` reads `attributes.state`; the two
/// readers could not both be right.
///
/// The top-level spellings are kept as fallbacks and the comparison ignores
/// case ([`KmsKeyEntry::is_active`]): nothing here should turn on OKMS never
/// capitalising a word.
fn key_state(obj: &serde_json::Value) -> &str {
    obj["attributes"]["state"]
        .as_str()
        .or_else(|| obj["state"].as_str())
        .or_else(|| obj["status"].as_str())
        .unwrap_or_else(|| {
            // No state under any of the three spellings. Treated as active,
            // which is what the old default did: the alternative is deleting a
            // key whose shape this code does not recognise. Reported, because
            // reaching this means all three have gone stale.
            tracing::warn!(
                key = %obj["name"].as_str().unwrap_or("(unnamed)"),
                "OKMS key entry carries no state field - assuming active"
            );
            "active"
        })
}

/// One page of OKMS's listing.
struct KeyPage {
    entries: Vec<KmsKeyEntry>,
    /// The token of the page after it, when OKMS says there is one.
    next: Option<String>,
    /// There may be more keys, and nothing says how to ask for them.
    cut: bool,
}

/// The keys of one OKMS listing answer, `None` when it has no `objects_list`.
///
/// Whether it may be cut counts what OKMS returned, before the entries
/// without a name are left out: a page of [`KEY_LISTING_PAGE`] holding one of
/// those is as full. An entry without an id is kept (`create_key` refuses to
/// act on it).
fn parse_key_page(body: &serde_json::Value) -> Option<KeyPage> {
    let objects = body["objects_list"].as_array()?;
    let text = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_owned();
    let entries: Vec<KmsKeyEntry> = objects
        .iter()
        .filter(|obj| obj["name"].as_str().is_some_and(|n| !n.is_empty()))
        .map(|obj| KmsKeyEntry {
            id: text(&obj["id"]),
            name: text(&obj["name"]),
            key_type: obj["type"].as_str().unwrap_or("oct").to_owned(),
            state: key_state(obj).to_owned(),
            created_at: obj["created_at"]
                .as_str()
                .or_else(|| obj["createdAt"].as_str())
                .map(str::to_owned),
        })
        .collect();
    let (next, cut) = match body["is_truncated"].as_bool() {
        Some(false) => (None, false),
        Some(true) => {
            let token = body["continuation_token"].as_str().filter(|t| !t.is_empty());
            (token.map(str::to_owned), token.is_none())
        }
        None => (None, objects.len() >= KEY_LISTING_PAGE),
    };
    Some(KeyPage { entries, next, cut })
}

/// `text` as the value of a query parameter: every byte that is not
/// unreserved (RFC 3986) percent-encoded.
fn query_value(text: &str) -> String {
    use std::fmt::Write as _;
    text.bytes().fold(String::with_capacity(text.len()), |mut out, b| {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
        out
    })
}

/// How long one OKMS request may take, connection included. Under the 10 s
/// budget api-gw gives the internal calls that wait on it.
pub const OKMS_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// How long connecting to OKMS may take.
const OKMS_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// How many times a request OKMS refused with `429 Too Many Requests` is sent
/// again, at most.
///
/// Measured on the reference host on 2026-09-29: an audit export decrypted 12,238
/// entries one after the other, OKMS answered 429, and the first 429 failed the
/// whole request - on the decrypt, and on the key listing the fallback in
/// `tenant_crypto::open` then made. A 429 is OKMS asking for less, not saying
/// no, so it is honoured and retried, within [`OKMS_429_WAIT_BUDGET`].
pub const OKMS_429_RETRIES: u32 = 4;

/// The wait before the first resend when OKMS names none, doubled after each.
const OKMS_429_FIRST_WAIT: std::time::Duration = std::time::Duration::from_millis(250);

/// The longest single wait, a larger `Retry-After` included.
const OKMS_429_MAX_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// The most one call spends waiting on 429s altogether. With
/// [`OKMS_REQUEST_TIMEOUT`] per send, a call still ends inside the budget the
/// callers' own timeouts give it; past this, the 429 is returned.
pub const OKMS_429_WAIT_BUDGET: std::time::Duration = std::time::Duration::from_secs(4);

/// `Retry-After` in delta-seconds. An HTTP-date, or anything unreadable,
/// reads as absent and the exponential wait applies.
fn retry_after(headers: &reqwest::header::HeaderMap) -> Option<std::time::Duration> {
    headers
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
        .map(std::time::Duration::from_secs)
}

/// How long to wait before resend number `attempt` (0 for the first), having
/// already waited `waited` - or `None` when the retries or the budget are spent.
fn next_429_wait(
    attempt: u32,
    waited: std::time::Duration,
    retry_after: Option<std::time::Duration>,
) -> Option<std::time::Duration> {
    if attempt >= OKMS_429_RETRIES {
        return None;
    }
    let wait = retry_after
        .unwrap_or_else(|| OKMS_429_FIRST_WAIT.saturating_mul(1 << attempt.min(16)))
        .min(OKMS_429_MAX_WAIT);
    (waited.saturating_add(wait) <= OKMS_429_WAIT_BUDGET).then_some(wait)
}

/// Sends the request `build` makes, and sends it again while OKMS answers 429
/// and [`next_429_wait`] allows. Answers the last response, whatever its
/// status: the caller's own status handling decides what a final 429 means.
async fn send_retrying_429<F>(what: &str, build: F) -> Result<reqwest::Response, reqwest::Error>
where
    F: Fn() -> reqwest::RequestBuilder + Send + Sync,
{
    let mut waited = std::time::Duration::ZERO;
    let mut attempt: u32 = 0;
    loop {
        let response = build().send().await?;
        if response.status() != reqwest::StatusCode::TOO_MANY_REQUESTS {
            return Ok(response);
        }
        let Some(wait) = next_429_wait(attempt, waited, retry_after(response.headers())) else {
            tracing::warn!(what, sends = attempt + 1, "OKMS still answers 429 Too Many Requests; giving up");
            return Ok(response);
        };
        tracing::warn!(
            what,
            resend = attempt + 1,
            wait_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
            "OKMS answered 429 Too Many Requests; sending again"
        );
        drop(response);
        tokio::time::sleep(wait).await;
        waited = waited.saturating_add(wait);
        attempt += 1;
    }
}

/// Client KMS OVHcloud reel (production).
///
/// Se connecte au KMS OVHcloud via mTLS et delegue toutes
/// les operations cryptographiques.
#[derive(Debug)]
pub struct OvhKmsClient {
    /// Endpoint du KMS.
    endpoint: String,
    /// Client HTTP avec mTLS configure.
    client: reqwest::Client,
    /// Region du KMS.
    region: String,
    /// Cache name → OKMS UUID (populated on create_key and resolve).
    key_id_cache: tokio::sync::RwLock<std::collections::HashMap<String, String>>,
    /// Public keys fetched from OKMS, by key name, with when they were
    /// fetched - for [`PUBLIC_KEY_CACHE_TTL`]. See [`Self::cached_public_key`].
    public_keys: tokio::sync::RwLock<
        std::collections::HashMap<String, (std::time::Instant, Vec<u8>)>,
    >,
}

/// How long a public key fetched from OKMS is reused (2026-10-05).
///
/// api-gw verifies every OKMS-signed ES256 bearer against the public half of
/// its signing key, and fetched it from OKMS for each request: one HTTPS
/// round trip per call, against a service that answers 429 under load, where
/// Keycloak's JWKS is cached (audit of 2026-10-03, *Basses*). A public key is
/// not a secret, and the keys it is asked for are the ones whose rotation
/// api-gw refuses (audit H6); five minutes bounds how long a key deleted in
/// OKMS by another client is still trusted here. A deletion or rotation
/// through this client forgets it at once.
pub const PUBLIC_KEY_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(300);

impl OvhKmsClient {
    /// Cree un nouveau client KMS OVHcloud.
    ///
    /// # Errors
    /// Retourne une erreur si la configuration mTLS echoue.
    pub fn new(endpoint: &str, region: &str) -> Result<Self, KmsError> {
        Self::with_timeout(endpoint, region, OKMS_REQUEST_TIMEOUT)
    }

    /// [`Self::new`] with a request timeout other than
    /// [`OKMS_REQUEST_TIMEOUT`].
    ///
    /// # Errors
    /// Retourne une erreur si la configuration mTLS echoue.
    pub fn with_timeout(
        endpoint: &str,
        region: &str,
        timeout: std::time::Duration,
    ) -> Result<Self, KmsError> {
        // A timeout, which this client did not have until 2026-09-27: a
        // stalled OKMS hung every request that touched a key, in all five
        // services, for as long as the connection stayed open.
        let mut builder = crate::http::with_bundled_roots(reqwest::Client::builder())
            .tls_backend_rustls()
            .timeout(timeout)
            .connect_timeout(timeout.min(OKMS_CONNECT_TIMEOUT));

        // Load mTLS client certificate and key if configured.
        let cert_path = std::env::var("KMS_CERT_PATH").ok();
        let key_path = std::env::var("KMS_KEY_PATH").ok();
        let ca_path = std::env::var("KMS_CA_PATH").ok();

        if let (Some(cert_path), Some(key_path)) = (cert_path, key_path) {
            let cert_pem = std::fs::read(&cert_path).map_err(|e| {
                KmsError::Internal(anyhow::anyhow!("Failed to read KMS cert {cert_path}: {e}"))
            })?;
            let key_pem = std::fs::read(&key_path).map_err(|e| {
                KmsError::Internal(anyhow::anyhow!("Failed to read KMS key {key_path}: {e}"))
            })?;

            let mut pem_bundle = cert_pem;
            pem_bundle.push(b'\n');
            pem_bundle.extend_from_slice(&key_pem);

            let identity = reqwest::Identity::from_pem(&pem_bundle).map_err(|e| {
                KmsError::Internal(anyhow::anyhow!("Failed to parse KMS identity: {e}"))
            })?;
            builder = builder.identity(identity);
        }

        if let Some(ca_path) = ca_path {
            let ca_pem = std::fs::read(&ca_path).map_err(|e| {
                KmsError::Internal(anyhow::anyhow!("Failed to read KMS CA {ca_path}: {e}"))
            })?;
            let ca_cert = reqwest::Certificate::from_pem(&ca_pem).map_err(|e| {
                KmsError::Internal(anyhow::anyhow!("Failed to parse KMS CA cert: {e}"))
            })?;
            builder = builder.tls_certs_merge([ca_cert]);
        }

        let client = builder
            .build()
            .map_err(|e| KmsError::Internal(anyhow::anyhow!("Failed to build HTTP client: {e}")))?;

        Ok(Self {
            endpoint: endpoint.to_string(),
            client,
            region: region.to_string(),
            key_id_cache: tokio::sync::RwLock::new(std::collections::HashMap::new()),
            public_keys: tokio::sync::RwLock::new(std::collections::HashMap::new()),
        })
    }

    /// The public key of `key_ref` fetched less than [`PUBLIC_KEY_CACHE_TTL`]
    /// ago, if any.
    async fn cached_public_key(&self, key_ref: &KeyRef) -> Option<Vec<u8>> {
        self.public_keys
            .read()
            .await
            .get(key_ref.as_str())
            .filter(|(at, _)| at.elapsed() < PUBLIC_KEY_CACHE_TTL)
            .map(|(_, key)| key.clone())
    }

    /// Forgets the public key of `key_ref`: it is about to change or go.
    async fn forget_public_key(&self, key_ref: &KeyRef) {
        self.public_keys.write().await.remove(key_ref.as_str());
    }

    /// Region du KMS.
    #[must_use]
    pub fn region(&self) -> &str {
        &self.region
    }

    /// Resolve a KeyRef name to an OKMS UUID.
    ///
    /// Checks the local cache first, then queries OKMS and caches the result.
    async fn resolve_key_id(&self, key_ref: &KeyRef) -> Result<String, KmsError> {
        let name = key_ref.as_str();

        // Check cache.
        {
            let cache = self.key_id_cache.read().await;
            if let Some(id) = cache.get(name) {
                return Ok(id.clone());
            }
        }

        // List all keys and find by name; the listing fills the cache.
        let listing = self.fetch_key_listing().await?;
        if let Some(id) = listing.active_id(name) {
            return Ok(id.to_owned());
        }
        if listing.partial {
            // G37 (2026-12-22): a full page proves no absence. Read as one, a
            // key past it was "not found", and every seal of its tenant
            // failed as if its key had been destroyed.
            tracing::error!(
                key_ref = %name,
                total_keys_in_list = %listing.entries.len(),
                "the key is not in OKMS's listing, which may be cut: the key's absence is not established"
            );
            return Err(KmsError::Unavailable);
        }
        tracing::error!(
            key_ref = %name,
            total_keys_in_list = %listing.entries.len(),
            "Key not found in OKMS list - key exists in UI but not returned by API?"
        );
        Err(KmsError::KeyNotFound {
            key_ref: name.to_string(),
        })
    }

    /// The one listing of OKMS's keys, which [`Self::resolve_key_id`],
    /// `create_key` and `key_listing` all read: every page OKMS says there
    /// is, [`KEY_LISTING_MAX_PAGES`] at most, and whether it may be cut (a
    /// page that repeats the token it was asked with ends it too). A page
    /// that fails fails the whole: half a listing is not returned.
    ///
    /// Every failure is an error, never an empty listing: a request that
    /// failed, a status that is not a success, a body that is not JSON or
    /// carries no `objects_list`. `create_key` once read each of those as "no
    /// such key" and created a second key of the name (2026-09-16).
    ///
    /// The ids of the active keys go to the cache, the FIRST active one of a
    /// name winning. Every entry was inserted once, in listing order, so with
    /// two keys of one name the winner was whichever OKMS returned last, and
    /// a destroyed or deactivated key could overwrite an active one.
    async fn fetch_key_listing(&self) -> Result<KeyListing, KmsError> {
        let mut listing = KeyListing::default();
        let mut token: Option<String> = None;
        for _ in 0..KEY_LISTING_MAX_PAGES {
            let page = self.fetch_key_page(token.as_deref()).await?;
            listing.entries.extend(page.entries);
            listing.partial = page.cut || page.next.is_some();
            if page.next.is_none() || page.next == token {
                break;
            }
            token = page.next;
        }
        if listing.partial {
            tracing::warn!(
                keys = listing.entries.len(),
                "OKMS's key listing may be cut: there may be more keys, and none that is not listed is taken as absent"
            );
        }

        let mut seen: std::collections::HashMap<&str, &str> = std::collections::HashMap::new();
        for entry in listing.entries.iter().filter(|e| e.is_active() && !e.id.is_empty()) {
            let kept = *seen.entry(&entry.name).or_insert(&entry.id);
            if kept != entry.id {
                tracing::warn!(
                    key_ref = %entry.name,
                    kept = %kept,
                    ignored = %entry.id,
                    "OKMS holds more than one active key with this name - keeping the first"
                );
            }
        }
        self.key_id_cache
            .write()
            .await
            .extend(seen.into_iter().map(|(name, id)| (name.to_owned(), id.to_owned())));
        Ok(listing)
    }

    /// One page of the listing, the first or the one `token` asks for.
    /// `size` is what OKMS answered to before `max` was read in its
    /// specification (an empty list without it), and stays beside it.
    async fn fetch_key_page(&self, token: Option<&str>) -> Result<KeyPage, KmsError> {
        let mut url = format!("{}/v1/servicekey?size={KEY_LISTING_PAGE}&max={KEY_LISTING_PAGE}", self.endpoint);
        if let Some(token) = token {
            url.push_str("&continuation-token=");
            url.push_str(&query_value(token));
        }
        let resp = send_retrying_429("key list", || self.client.get(&url))
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "HTTP request to OKMS key list failed");
                KmsError::Unavailable
            })?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body_text = resp.text().await.unwrap_or_default();
            tracing::error!(
                status = %status,
                body = %body_text,
                "OKMS key list returned non-200 status"
            );
            return Err(KmsError::Unavailable);
        }
        let body: serde_json::Value = resp.json().await.map_err(|e| {
            tracing::error!(error = %e, "Failed to parse OKMS key list response as JSON");
            KmsError::Unavailable
        })?;
        parse_key_page(&body).ok_or_else(|| {
            tracing::error!(
                body_keys = ?body.as_object().map(|o| o.keys().cloned().collect::<Vec<_>>()),
                "OKMS key list response missing 'objects_list' array"
            );
            KmsError::Unavailable
        })
    }
}

// `sign` is 113 lines against clippy's 100. Splitting it would mean cutting
// a single linear HTTP exchange - resolve key id, build body, POST, branch on
// status, decode - into helpers that each exist only to be called once from
// here. Left whole, deliberately.
//
// The allow sits on the impl block rather than the method: `async_trait`
// rewrites the function into a boxed future, and the lint is then reported
// against the impl (column 1), where a method-level attribute cannot reach
// it.
#[allow(clippy::too_many_lines)]
#[async_trait]
impl KmsClient for OvhKmsClient {
    async fn sign(&self, key_ref: &KeyRef, data: &[u8]) -> Result<Vec<u8>, KmsError> {
        let key_id = self.resolve_key_id(key_ref).await?;
        let url = format!("{}/v1/servicekey/{}/sign", self.endpoint, key_id);
        let body = serde_json::json!({
            "message": base64_encode(data),
            "alg": "ES256",
        });
        let response = send_retrying_429("sign", || self.client.post(&url).json(&body))
            .await
            .map_err(|e| unavailable(&e))?;
        if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            return Err(KmsError::Unavailable);
        }

        if response.status().is_success() {
            let resp: serde_json::Value =
                response.json().await.map_err(|e| unavailable(&e))?;
            let sig_b64 = resp["signature"].as_str().ok_or(KmsError::Unavailable)?;
            base64_decode(sig_b64).map_err(malformed)
        } else {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            Err(KmsError::SigningFailed(
                format!("KMS sign: {status} {body}").into(),
            ))
        }
    }

    async fn verify(
        &self,
        key_ref: &KeyRef,
        data: &[u8],
        signature: &[u8],
    ) -> Result<bool, KmsError> {
        let key_id = self.resolve_key_id(key_ref).await?;
        let url = format!("{}/v1/servicekey/{}/verify", self.endpoint, key_id);
        let body = serde_json::json!({
            "data": base64_encode(data),
            "signature": base64_encode(signature),
        });
        let response = self
            .client
            .post(&url)
            .json(&body)
            .send()
            .await
            .map_err(|e| unavailable(&e))?;

        if response.status().is_success() {
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn encrypt(&self, key_ref: &KeyRef, plaintext: &[u8]) -> Result<Vec<u8>, KmsError> {
        let key_id = self.resolve_key_id(key_ref).await?;
        let url = format!("{}/v1/servicekey/{}/encrypt", self.endpoint, key_id);
        let body = serde_json::json!({
            "plaintext": base64_encode(plaintext),
        });
        let response = send_retrying_429("encrypt", || self.client.post(&url).json(&body))
            .await
            .map_err(|e| {
                tracing::error!(key_ref = %key_ref, error = %e, "HTTP POST to OKMS encrypt failed");
                KmsError::Unavailable
            })?;

        if response.status().is_success() {
            let resp: serde_json::Value = response.json().await.map_err(|e| {
                tracing::error!(key_ref = %key_ref, error = %e, "Failed to parse OKMS encrypt response");
                KmsError::Unavailable
            })?;
            // OKMS returns a JWE compact serialization token (header.enc_key.iv.ciphertext.tag),
            // not raw base64. Store the token string as raw bytes - decrypt will send it back as-is.
            let jwe_token = resp["ciphertext"].as_str().ok_or_else(|| {
                tracing::error!(key_ref = %key_ref, "OKMS encrypt response missing 'ciphertext' field");
                KmsError::Unavailable
            })?;
            Ok(jwe_token.as_bytes().to_vec())
        } else if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            // Still refusing for load after the retries: unavailable, not a
            // refusal of this plaintext.
            tracing::error!(key_ref = %key_ref, "OKMS encrypt: 429 Too Many Requests after every retry");
            Err(KmsError::Unavailable)
        } else {
            let status = response.status();
            let body_text = response.text().await.unwrap_or_default();
            Err(KmsError::EncryptionFailed(
                format!("KMS encrypt: {status} {body_text}").into(),
            ))
        }
    }

    async fn decrypt(&self, key_ref: &KeyRef, ciphertext: &[u8]) -> Result<SecretBytes, KmsError> {
        let key_id = self.resolve_key_id(key_ref).await?;
        let url = format!("{}/v1/servicekey/{}/decrypt", self.endpoint, key_id);
        // The ciphertext is a JWE compact serialization token stored as raw bytes.
        // Convert back to a string and send as-is - do not re-encode as base64.
        let jwe_token = std::str::from_utf8(ciphertext).map_err(|e| {
            tracing::error!(key_ref = %key_ref, error = %e, "Ciphertext is not valid UTF-8 JWE token");
            KmsError::Unavailable
        })?;
        let body = serde_json::json!({
            "ciphertext": jwe_token,
        });
        let response = send_retrying_429("decrypt", || self.client.post(&url).json(&body))
            .await
            .map_err(|e| {
                tracing::error!(key_ref = %key_ref, error = %e, "HTTP POST to OKMS decrypt failed");
                KmsError::Unavailable
            })?;

        if response.status().is_success() {
            let resp: serde_json::Value = response.json().await.map_err(|e| {
                tracing::error!(key_ref = %key_ref, error = %e, "Failed to parse OKMS decrypt response");
                KmsError::Unavailable
            })?;
            let pt_b64 = resp["plaintext"].as_str().ok_or_else(|| {
                tracing::error!(key_ref = %key_ref, "OKMS decrypt response missing 'plaintext' field");
                KmsError::Unavailable
            })?;
            let pt = base64_decode(pt_b64).map_err(|_| {
                tracing::error!(key_ref = %key_ref, "Failed to base64-decode OKMS plaintext response");
                KmsError::Unavailable
            })?;
            Ok(SecretBytes::new(pt))
        } else if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            // Unavailable, not DecryptionFailed: the ciphertext was not
            // judged. `tenant_crypto::open` reads the difference, and does not
            // retry under the historical key name for a load refusal.
            tracing::error!(key_ref = %key_ref, "OKMS decrypt: 429 Too Many Requests after every retry");
            Err(KmsError::Unavailable)
        } else {
            let status = response.status();
            let body_text = response.text().await.unwrap_or_default();
            Err(KmsError::DecryptionFailed(
                format!("KMS decrypt: {status} {body_text}").into(),
            ))
        }
    }

    async fn get_public_key(&self, key_ref: &KeyRef) -> Result<Vec<u8>, KmsError> {
        if let Some(key) = self.cached_public_key(key_ref).await {
            return Ok(key);
        }
        let key_id = self.resolve_key_id(key_ref).await?;
        let url = format!("{}/v1/servicekey/{}?format=jwk", self.endpoint, key_id);
        let response = send_retrying_429("public key", || self.client.get(&url))
            .await
            .map_err(|e| unavailable(&e))?;

        if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            // Load, not an absent key: until 2026-10-05 a 429 here read as
            // KeyNotFound.
            tracing::error!(key_ref = %key_ref, "OKMS public key: 429 Too Many Requests after every retry");
            return Err(KmsError::Unavailable);
        }
        if response.status().is_success() {
            let resp: serde_json::Value =
                response.json().await.map_err(|e| unavailable(&e))?;
            // Extract x and y from JWK and return as uncompressed SEC1 point (0x04 || x || y)
            if let (Some(x_b64), Some(y_b64)) = (
                resp["keys"]
                    .as_array()
                    .and_then(|k| k.first())
                    .and_then(|k| k["x"].as_str()),
                resp["keys"]
                    .as_array()
                    .and_then(|k| k.first())
                    .and_then(|k| k["y"].as_str()),
            ) {
                let x = base64_decode(x_b64).map_err(malformed)?;
                let y = base64_decode(y_b64).map_err(malformed)?;
                let mut pubkey = Vec::with_capacity(65);
                pubkey.push(0x04);
                pubkey.extend_from_slice(&x);
                pubkey.extend_from_slice(&y);
                self.public_keys
                    .write()
                    .await
                    .insert(key_ref.as_str().to_owned(), (std::time::Instant::now(), pubkey.clone()));
                Ok(pubkey)
            } else {
                // Fallback: return raw response bytes
                let raw = serde_json::to_vec(&resp).map_err(malformed)?;
                Ok(raw)
            }
        } else {
            Err(KmsError::KeyNotFound {
                key_ref: key_ref.to_string(),
            })
        }
    }

    async fn hmac(&self, key_ref: &KeyRef, data: &[u8]) -> Result<Vec<u8>, KmsError> {
        // SECURITY: this is **not** a MAC, and the comment that used to sit
        // here claimed it was "a deterministic MAC". It is not deterministic:
        // OKMS `encrypt` answers with a JWE compact token carrying a fresh
        // content-encryption key and a fresh IV, so encrypting the same digest
        // twice gives two different tokens, neither of them 32 bytes.
        //
        // Kept because rows written before 2026-09-19 hold its output and
        // `hmac_verify` is the only thing that can check them. Nothing new is
        // MACed with it - see `occam_shared::audit_mac`.
        let digest = {
            use sha2::{Digest, Sha256};
            Sha256::digest(data).to_vec()
        };
        self.encrypt(key_ref, &digest).await
    }

    async fn hmac_verify(
        &self,
        key_ref: &KeyRef,
        data: &[u8],
        mac: &[u8],
    ) -> Result<bool, KmsError> {
        // mac is a JWE token produced by hmac() (which calls encrypt()).
        // Decrypt it to recover the SHA-256 digest that was encrypted,
        // then compare to the expected digest of data.
        let stored_digest = self.decrypt(key_ref, mac).await?;
        let expected_digest = {
            use sha2::{Digest, Sha256};
            Sha256::digest(data).to_vec()
        };
        // SECURITY: comparaison en temps constant
        Ok(constant_time_eq(stored_digest.as_bytes(), &expected_digest))
    }

    /// Asks OKMS every time: the name's cached id is dropped first.
    ///
    /// The cache is per replica and only the replica that destroys a key
    /// forgets it, so a cached id says nothing of the key now. Observed on
    /// 2026-12-07 (CJ-3): the delete-mode purge of a tenant whose keys the
    /// archive had destroyed on another replica found all four "present",
    /// wrote four `key.deleted` entries and counted four destructions, OKMS
    /// answering 404 to each. The restore's check of a tenant's keys asks
    /// the same question.
    async fn key_exists(&self, key_ref: &KeyRef) -> Result<bool, KmsError> {
        self.key_id_cache.write().await.remove(key_ref.as_str());
        match self.resolve_key_id(key_ref).await {
            Ok(_) => Ok(true),
            Err(KmsError::KeyNotFound { .. }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    async fn create_key(&self, key_ref: &KeyRef, key_type: KeyType) -> Result<bool, KmsError> {
        // Does a key with this name already exist?
        //
        // Every failure of this question used to be swallowed: `if let Ok(resp)`
        // with no else, and three more nested `if`s the same way. A request
        // that failed, a non-2xx, a body that would not parse and a response
        // without `objects_list` all arrived at the same place as "no such
        // key" - and the next statement creates one.
        //
        // That is how three regional keys ended up holding two active OKMS ids
        // each on 2026-09-16, after api-gw restarted once. Two keys of one name
        // is worse than no key: `resolve_key_id` then picks between them by
        // listing order, so one service can encrypt under an id another will
        // never resolve.
        //
        // A listing that cannot be read is therefore an error, not an absence.
        // api-gw's startup already treats an Err here as "warn and retry on
        // use", which is the correct outcome.
        let listing = self.fetch_key_listing().await.inspect_err(|_| {
            tracing::error!(key_ref = %key_ref, "OKMS's key listing could not be read - not creating, a duplicate would be worse");
        })?;
        // The listing put its id in the cache.
        if listing.active_id(key_ref.as_str()).is_some() {
            tracing::debug!(key_ref = %key_ref, "Key already exists and is active in KMS");
            return Ok(false);
        }
        // Nor is a listing that may be cut an absence (G37, 2026-12-22): the
        // active key can be past the page. Before the inactive one below is
        // deleted, for the same reason.
        if listing.partial {
            tracing::error!(
                key_ref = %key_ref,
                listed = listing.entries.len(),
                "no active key of this name in OKMS's listing, which may be cut - not creating, a duplicate would be worse"
            );
            return Err(KmsError::Unavailable);
        }

        if let Some(entry) = listing.entries.iter().find(|e| e.name == key_ref.as_str()) {
            // Key exists but is not active - delete it so we can recreate it.
            // (OKMS deactivation is a one-way transition; the only recovery is
            //  delete + recreate. The key is already deactivated so DELETE
            //  should succeed without another /deactivate call.)
            let id = entry.id.as_str();
            if id.is_empty() {
                tracing::error!(key_ref = %key_ref, "a listed key has no id - not creating");
                return Err(KmsError::Unavailable);
            }
            tracing::warn!(
                key_ref = %key_ref,
                id = %id,
                "KMS key is not active - deleting before recreating"
            );
            let del_url = format!("{}/v1/servicekey/{}", self.endpoint, id);
            match send_retrying_429("delete an inactive key", || self.client.delete(&del_url)).await {
                Ok(del_resp) if del_resp.status().is_success() => {
                    tracing::info!(key_ref = %key_ref, "Deleted inactive key from KMS");
                    let mut cache = self.key_id_cache.write().await;
                    cache.remove(key_ref.as_str());
                }
                // Refuse rather than create. This logged "creation will likely
                // fail" and then created anyway, which is precisely how a
                // second key of the same name gets made.
                Ok(del_resp) => {
                    let status = del_resp.status();
                    let body_text = del_resp.text().await.unwrap_or_default();
                    tracing::error!(
                        key_ref = %key_ref,
                        status = %status,
                        body = %body_text,
                        "Could not delete the inactive key - refusing to create a second key of this name"
                    );
                    return Err(KmsError::Internal(anyhow::anyhow!(
                        "inactive KMS key {id} for {key_ref} could not be deleted: {status} {body_text}"
                    )));
                }
                Err(e) => {
                    tracing::error!(
                        key_ref = %key_ref,
                        error = %e,
                        "HTTP error deleting the inactive key - refusing to create a second key of this name"
                    );
                    return Err(KmsError::Unavailable);
                }
            }
            // Deleted - fall through to create.
        }

        // Key doesn't exist - create it.
        let (okms_type, okms_operations) = match key_type {
            KeyType::EcP256 => ("EC", vec!["sign", "verify"]),
            KeyType::Aes256 => ("oct", vec!["encrypt", "decrypt", "wrapKey", "unwrapKey"]),
            KeyType::HmacSha256 => ("oct", vec!["encrypt", "decrypt"]),
        };

        let mut body = serde_json::json!({
            "name": key_ref.as_str(),
            "type": okms_type,
            "operations": okms_operations,
        });
        match key_type {
            KeyType::EcP256 => {
                body["curve"] = serde_json::json!("P-256");
            }
            KeyType::Aes256 | KeyType::HmacSha256 => {
                body["size"] = serde_json::json!(256);
            }
        }

        // A 429 is sent again like every other OKMS call (S-KMS429): on
        // 2026-12-08 (CJ-3) a tenant's creation got 429 on two of its four
        // keys and answered `keys_complete: false`, the tenant then unusable
        // until `provision-keys`. A 429 is OKMS not processing the request,
        // so sending the same creation again makes no second key.
        let url = format!("{}/v1/servicekey", self.endpoint);
        let response = send_retrying_429("create a key", || self.client.post(&url).json(&body))
            .await
            .map_err(|e| {
                tracing::error!(key_ref = %key_ref, error = %e, "Failed to create key in KMS");
                KmsError::Unavailable
            })?;

        if response.status().is_success() || response.status().as_u16() == 409 {
            // Extract the UUID from the response and cache it.
            if let Ok(body_text) = response.text().await {
                if let Ok(json) = serde_json::from_str::<serde_json::Value>(&body_text) {
                    if let Some(id) = json["id"].as_str() {
                        let mut cache = self.key_id_cache.write().await;
                        cache.insert(key_ref.as_str().to_string(), id.to_string());
                    }
                }
            }
            tracing::info!(key_ref = %key_ref, key_type = %key_type, "Key created in KMS");
            Ok(true)
        } else if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            tracing::error!(key_ref = %key_ref, "OKMS still answers 429 to the key's creation");
            Err(KmsError::Unavailable)
        } else {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            tracing::error!(
                key_ref = %key_ref,
                status = %status,
                body = %body,
                "KMS key creation failed"
            );
            Err(KmsError::Internal(anyhow::anyhow!(
                "Key creation failed: {status} {body}"
            )))
        }
    }

    async fn list_keys(&self) -> Result<Vec<KmsKeyEntry>, KmsError> {
        self.key_listing().await.map(|listing| listing.entries)
    }

    async fn key_listing(&self) -> Result<KeyListing, KmsError> {
        let mut listing = self.fetch_key_listing().await?;
        listing.entries.retain(|e| !e.id.is_empty());
        Ok(listing)
    }

    async fn get_key_id(&self, key_ref: &KeyRef) -> Result<Option<String>, KmsError> {
        match self.resolve_key_id(key_ref).await {
            Ok(id) => Ok(Some(id)),
            Err(KmsError::KeyNotFound { .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn rotate_key(&self, key_ref: &KeyRef) -> Result<(), KmsError> {
        self.forget_public_key(key_ref).await;
        let key_id = self.resolve_key_id(key_ref).await?;
        let url = format!("{}/v1/servicekey/{}/rotate", self.endpoint, key_id);
        let resp = send_retrying_429("rotate", || self.client.post(&url))
            .await
            .map_err(|e| unavailable(&e))?;

        if resp.status().is_success() {
            Ok(())
        } else if resp.status().as_u16() == 404 {
            Err(KmsError::KeyNotFound {
                key_ref: key_ref.as_str().to_string(),
            })
        } else {
            Err(KmsError::Unavailable)
        }
    }

    async fn delete_key(&self, key_ref: &KeyRef) -> Result<(), KmsError> {
        self.forget_public_key(key_ref).await;
        let key_id = self.resolve_key_id(key_ref).await?;
        let del_url = format!("{}/v1/servicekey/{}", self.endpoint, key_id);

        // DELETE first, deactivate only if that is refused.
        //
        // `create_key` deletes keys it finds already deactivated and notes
        // that OKMS deactivation is one-way, but nothing in this file has
        // ever *called* a deactivate endpoint, so its path is unverified:
        // written from the API's shape, not from a response anyone has
        // seen. Rather than assume a key must be deactivated first, this
        // tries the deletion, and falls back only when OKMS objects. Each
        // step is logged with its status, so the first real deletion says
        // what OKMS actually requires instead of leaving it to be guessed
        // again.
        let first = send_retrying_429("delete", || self.client.delete(&del_url))
            .await
            .map_err(|e| unavailable(&e))?;
        let first_status = first.status();
        if first_status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            return Err(KmsError::Unavailable);
        }

        if first_status.is_success() {
            self.key_id_cache.write().await.remove(key_ref.as_str());
            tracing::info!(key_ref = %key_ref, "KMS key deleted");
            return Ok(());
        }
        if first_status.as_u16() == 404 {
            self.key_id_cache.write().await.remove(key_ref.as_str());
            return Err(KmsError::KeyNotFound {
                key_ref: key_ref.as_str().to_string(),
            });
        }

        let first_body = first.text().await.unwrap_or_default();
        tracing::warn!(
            key_ref = %key_ref,
            status = %first_status,
            body = %first_body,
            "KMS refused a direct delete - trying deactivate first"
        );

        // Avec un corps JSON, et c'est ce qui manquait. Le 2026-09-22, la
        // premiere suppression reelle a produit, dans l'ordre :
        //
        //   DELETE      400  "Managed object state is invalid for delete operation."
        //   deactivate  400  "request body has an error: value is required but missing"
        //   DELETE      400  la meme
        //
        // Donc OKMS exige bien une desactivation avant suppression - le repli
        // ecrit ici visait juste - mais l'appel partait sans corps et ne
        // pouvait pas aboutir. Le chemin existait et n'avait jamais servi.
        //
        // Le corps est `{"reason": "UNSPECIFIED"}`, et il vient d'une reponse
        // d'OKMS, pas d'une lecture de specification. La sonde `{}` a rendu :
        //
        //   doesn't match schema #/components/schemas/DeactivateServicekeyRequest:
        //   Error at '/reason': property 'reason' is missing
        //
        // ce qui a nomme le champ en un aller-retour, et `"UNSPECIFIED"` a
        // rendu la liste complete au suivant :
        //
        //   value is not one of the allowed values ['unspecified',
        //   'key_compromise','ca_compromise','affiliation_changed',
        //   'superseded','cessation_of_operation','privilege_withdrawn']
        //
        // En MINUSCULES. Deux allers-retours pour un contrat qu'aucune lecture
        // de specification n'aurait donne avec cette certitude, et c'est la
        // regle du depot sur les formats d'autrui : une reponse observee vaut
        // mieux qu'une seconde lecture du document.
        //
        // `UNSPECIFIED` parce que c'est vrai : `delete_key` ne prend pas de
        // raison, donc l'appelant ne nous en a pas donne. `SUPERSEDED` irait
        // pour une cle retiree par rotation et serait faux pour les autres, et
        // affirmer une raison qu'on n'a pas est exactement ce que le reste de
        // ce fichier evite. Si l'enumeration d'en face refuse cette valeur, sa
        // reponse listera celles qu'elle accepte - le meme mecanisme que
        // ci-dessus, journalise de la meme facon.
        let deact_url = format!("{}/v1/servicekey/{}/deactivate", self.endpoint, key_id);
        let deact_body = serde_json::json!({ "reason": "unspecified" });
        match send_retrying_429("deactivate", || self.client.post(&deact_url).json(&deact_body)).await {
            Ok(r) => {
                let st = r.status();
                let body = r.text().await.unwrap_or_default();
                tracing::info!(key_ref = %key_ref, status = %st, body = %body, "KMS deactivate");
            }
            Err(e) => {
                tracing::error!(key_ref = %key_ref, error = %e, "KMS deactivate unreachable");
                return Err(KmsError::Unavailable);
            }
        }

        let second = send_retrying_429("delete", || self.client.delete(&del_url))
            .await
            .map_err(|e| unavailable(&e))?;
        let second_status = second.status();
        if second_status.is_success() {
            self.key_id_cache.write().await.remove(key_ref.as_str());
            tracing::info!(key_ref = %key_ref, "KMS key deleted after deactivate");
            return Ok(());
        }

        let second_body = second.text().await.unwrap_or_default();
        tracing::error!(
            key_ref = %key_ref,
            status = %second_status,
            body = %second_body,
            "KMS delete failed after deactivate"
        );
        Err(KmsError::Unavailable)
    }
}

/// Comparaison en temps constant pour eviter les timing attacks.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Encode bytes as standard base64 (with padding).
fn base64_encode(data: &[u8]) -> String {
    STANDARD.encode(data)
}

/// Decode standard or URL-safe base64, with or without padding.
///
/// SECURITY: delegates to the `base64` crate. The hand-rolled decoder this
/// replaces mapped `b'='` to zero **wherever it appeared**, so `A=A=`
/// decoded happily into bytes - a non-canonical encoding accepted as valid.
/// OKMS responses arrive in both alphabets, hence the four attempts; none of
/// them tolerates a malformed input.
fn base64_decode(input: &str) -> Result<Vec<u8>, &'static str> {
    STANDARD
        .decode(input)
        .or_else(|_| STANDARD_NO_PAD.decode(input))
        .or_else(|_| URL_SAFE.decode(input))
        .or_else(|_| URL_SAFE_NO_PAD.decode(input))
        .map_err(|_| "invalid base64 input")
}

#[cfg(test)]
mod key_state_tests {
    /// Whether an entry of this state is taken as active.
    fn key_state_is_active(obj: &serde_json::Value) -> bool {
        super::KmsKeyEntry {
            id: "k-1".to_owned(),
            name: "K".to_owned(),
            key_type: "oct".to_owned(),
            state: super::key_state(obj).to_owned(),
            created_at: None,
        }
        .is_active()
    }

    /// Verbatim from an OKMS listing on 2026-09-16, trimmed to the fields this
    /// function reads. The point of pasting the real shape is that the code it
    /// replaced was written against a shape OKMS does not return.
    fn real_listing_entry(state: &str) -> serde_json::Value {
        serde_json::json!({
            "id": "36055c9f-2595-4e6d-a293-ff2ebe0411e6",
            "name": "REGION_GRA_JWT_SIGN",
            "type": "EC",
            "curve": "P-256",
            "class": "KEY_PAIR",
            "attributes": {
                "state": state,
                "sensitive": true,
                "extractable": false,
                "activation_date": "2026-09-16T08:50:48Z"
            }
        })
    }

    #[test]
    fn the_state_is_read_from_attributes() {
        assert!(key_state_is_active(&real_listing_entry("active")));
        assert!(!key_state_is_active(&real_listing_entry("deactivated")));
        assert!(!key_state_is_active(&real_listing_entry("destroyed")));
    }

    /// The regression this function exists for. The previous reader looked at
    /// `obj["state"]` and `obj["status"]`, neither of which OKMS sends, behind
    /// an `.unwrap_or("active")` - so a deactivated key read as active and the
    /// recovery path was dead code.
    #[test]
    fn a_deactivated_key_is_not_reported_active() {
        let entry = real_listing_entry("deactivated");
        assert!(
            entry["state"].as_str().is_none(),
            "the fixture must not have a top-level state, or this proves nothing"
        );
        assert!(!key_state_is_active(&entry));
    }

    #[test]
    fn the_top_level_spellings_still_work_as_fallbacks() {
        assert!(key_state_is_active(&serde_json::json!({
            "name": "K", "state": "active"
        })));
        assert!(!key_state_is_active(&serde_json::json!({
            "name": "K", "status": "deactivated"
        })));
    }

    #[test]
    fn the_comparison_ignores_case() {
        assert!(key_state_is_active(&real_listing_entry("Active")));
        assert!(key_state_is_active(&real_listing_entry("ACTIVE")));
    }

    /// No state under any spelling: treated as active, because the alternative
    /// is deleting a key whose shape is not recognised.
    #[test]
    fn an_entry_without_any_state_is_assumed_active() {
        assert!(key_state_is_active(&serde_json::json!({ "name": "K" })));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[tokio::test]
    async fn test_mock_kms_sign_verify() {
        let kms = MockKmsClient::new();
        let key_ref = KeyRef::jwt_signing("eu-west-1");
        let data = b"test data";

        let signature = kms.sign(&key_ref, data).await.unwrap();
        assert!(kms.verify(&key_ref, data, &signature).await.unwrap());
        assert!(!kms
            .verify(&key_ref, b"wrong data", &signature)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn test_mock_kms_encrypt_decrypt() {
        let kms = MockKmsClient::new();
        let key_ref = KeyRef::tenant_encryption(Uuid::new_v4());
        let plaintext = b"sensitive data";

        let ciphertext = kms.encrypt(&key_ref, plaintext).await.unwrap();
        let decrypted = kms.decrypt(&key_ref, &ciphertext).await.unwrap();
        assert_eq!(decrypted.as_bytes(), plaintext);
    }

    #[tokio::test]
    async fn test_mock_kms_hmac() {
        let kms = MockKmsClient::new();
        let key_ref = KeyRef::audit_hmac(Uuid::new_v4());
        let data = b"audit entry";

        let mac = kms.hmac(&key_ref, data).await.unwrap();
        assert!(kms.hmac_verify(&key_ref, data, &mac).await.unwrap());
        assert!(!kms.hmac_verify(&key_ref, b"tampered", &mac).await.unwrap());
    }

    #[test]
    fn test_key_ref_formats() {
        let tenant_id = Uuid::nil();
        // En minuscules, quelle que soit la casse donnee : c'est la
        // normalisation de `KeyRef::region`, et ce test est la pour qu'elle ne
        // reparte pas. Deux sources de region - `OCCAM_REGION` en minuscules,
        // `tenants.home_region` tel qu'un operateur l'a tape - ont produit
        // quatre fois le 2026-09-22 un nom qu'une moitie du produit ecrivait et
        // que l'autre n'allait pas chercher.
        assert_eq!(KeyRef::jwt_signing("GRA").as_str(), "REGION_gra_JWT_SIGN");
        assert_eq!(KeyRef::jwt_signing("gra").as_str(), "REGION_gra_JWT_SIGN");
        let pki = KeyRef::pki_ca(tenant_id, "GRA");
        assert!(pki.as_str().starts_with("T_gra_"));
        assert!(pki.as_str().ends_with("_PKI"));
        assert!(pki.as_str().len() <= 32);

        // La famille de tenant s'ecrit d'une seule facon, et ce test le dit
        // parce qu'un nom qui divergeait a fait afficher dans l'inventaire une
        // cle qu'OKMS n'a jamais eue.
        assert_eq!(KeyRef::tenant_encryption(tenant_id).as_str(), "T_00000000_ENC");
        assert_eq!(KeyRef::audit_hmac(tenant_id).as_str(), "T_00000000_HMAC");
        assert_eq!(KeyRef::whitelist_hmac(tenant_id).as_str(), "T_00000000_WLMAC");
        assert_eq!(KeyRef::pki_ca(tenant_id, "GRA").as_str(), "T_gra_00000000_PKI");
    }

    #[test]
    fn test_constant_time_eq() {
        assert!(constant_time_eq(b"hello", b"hello"));
        assert!(!constant_time_eq(b"hello", b"world"));
        assert!(!constant_time_eq(b"hello", b"hell"));
    }
}

#[cfg(test)]
mod pki_root_resolution_tests {
    use super::{KeyRef, KeyType, KmsClient, KmsError, KmsKeyEntry, MockKmsClient, resolve_pki_root};
    use crate::types::SecretBytes;
    use async_trait::async_trait;

    /// Un OKMS qui contient exactement les noms qu'on lui donne.
    ///
    /// `MockKmsClient` repond « oui » a `key_exists` pour n'importe quel nom,
    /// donc il ne peut pas produire la reponse que `resolve_pki_root` lit. Tout
    /// le reste lui est delegue - c'est le meme motif que
    /// `EncryptingMockKmsClient`, et il n'y a qu'une methode a ne pas deleguer.
    struct Present(Vec<&'static str>);

    #[async_trait]
    impl KmsClient for Present {
        async fn key_exists(&self, key_ref: &KeyRef) -> Result<bool, KmsError> {
            Ok(self.0.contains(&key_ref.as_str()))
        }

        async fn sign(&self, k: &KeyRef, d: &[u8]) -> Result<Vec<u8>, KmsError> {
            MockKmsClient.sign(k, d).await
        }
        async fn verify(&self, k: &KeyRef, d: &[u8], sig: &[u8]) -> Result<bool, KmsError> {
            MockKmsClient.verify(k, d, sig).await
        }
        async fn encrypt(&self, k: &KeyRef, p: &[u8]) -> Result<Vec<u8>, KmsError> {
            MockKmsClient.encrypt(k, p).await
        }
        async fn decrypt(&self, k: &KeyRef, c: &[u8]) -> Result<SecretBytes, KmsError> {
            MockKmsClient.decrypt(k, c).await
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

    #[tokio::test]
    async fn a_fresh_install_gets_the_canonical_name() {
        let kms = Present(vec![]);
        assert_eq!(
            resolve_pki_root(&kms, "eu-west-gra").await.as_str(),
            "REGION_eu-west-gra_ROOT_PKI"
        );
    }

    #[tokio::test]
    async fn an_install_that_predates_the_rename_keeps_its_key() {
        // Le test qui compte. Rendre le nom canonique ici ferait signer les AC
        // de tenant par une racine que leur certificat stocke ne porte pas, et
        // toutes les chaines d'agent cesseraient de se verifier.
        let kms = Present(vec!["R_eu-west-gra_ROOT_PKI"]);
        assert_eq!(
            resolve_pki_root(&kms, "eu-west-gra").await.as_str(),
            "R_eu-west-gra_ROOT_PKI"
        );
    }

    #[tokio::test]
    async fn the_canonical_name_wins_when_both_exist() {
        let kms = Present(vec!["R_eu-west-gra_ROOT_PKI", "REGION_eu-west-gra_ROOT_PKI"]);
        assert_eq!(
            resolve_pki_root(&kms, "eu-west-gra").await.as_str(),
            "REGION_eu-west-gra_ROOT_PKI"
        );
    }

    #[test]
    fn the_two_names_differ_only_by_the_prefix() {
        // Pour qu'une future rotation puisse reconnaitre l'ancienne.
        assert_eq!(KeyRef::pki_root("r").as_str(), "REGION_r_ROOT_PKI");
        assert_eq!(KeyRef::pki_root_legacy("r").as_str(), "R_r_ROOT_PKI");
    }
}

#[cfg(test)]
mod okms_timeout_tests {
    use super::{KmsClient as _, OvhKmsClient};
    use crate::types::KeyRef;
    use std::time::{Duration, Instant};

    /// An OKMS that accepts the connection and never answers must fail the
    /// call within the timeout, not hang it.
    #[tokio::test]
    async fn a_silent_okms_fails_the_call_instead_of_hanging_it() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            // Held only so that no socket is dropped (which would close it and
            // answer the client): being written and never read is the point.
            #[allow(clippy::collection_is_never_read, reason = "keeps the sockets open")]
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                held.push(sock);
            }
        });
        let client = OvhKmsClient::with_timeout(
            &format!("http://{addr}"),
            "eu-west-gra",
            Duration::from_millis(300),
        )
        .unwrap();
        let started = Instant::now();
        let got = tokio::time::timeout(
            Duration::from_secs(10),
            client.encrypt(&KeyRef::tenant_encryption(uuid::Uuid::nil()), b"x"),
        )
        .await;
        assert!(got.is_ok(), "the call hung past 10 s");
        assert!(got.unwrap().is_err(), "a silent OKMS cannot have answered");
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}

#[cfg(test)]
mod okms_429_tests {
    use super::{
        ensure_key, listed_key_id, next_429_wait, retry_after, EnsuredKey, KmsClient as _, OvhKmsClient,
        KEY_LISTING_PAGE, OKMS_429_RETRIES,
    };
    use crate::errors::KmsError;
    use crate::types::{KeyRef, KeyType};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    const TOO_MANY: &str = "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    fn ok(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    /// The key listing, in OKMS's shape (`attributes.state`), holding the
    /// historical name of the nil tenant's encryption key.
    fn listing() -> String {
        ok(r#"{"objects_list":[{"id":"k-1","name":"T_00000000_ENC","attributes":{"state":"active"}}]}"#)
    }

    /// Reads one whole request - headers, then `Content-Length` bytes of body -
    /// so the answer never races an unread body.
    /// Its request line is the answer.
    async fn read_request(sock: &mut tokio::net::TcpStream) -> String {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = sock.read(&mut chunk).await.unwrap_or(0);
            if n == 0 {
                return String::new();
            }
            buf.extend_from_slice(&chunk[..n]);
            let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                continue;
            };
            let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
            let length = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if buf.len() >= end + 4 + length {
                let head = String::from_utf8_lossy(&buf[..end]);
                return head.lines().next().unwrap_or_default().to_owned();
            }
        }
    }

    /// [`stub`], with the request lines it received instead of their count.
    async fn recording_stub(script: Vec<String>) -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&asked);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let line = read_request(&mut sock).await;
                let n = {
                    let mut seen = seen.lock().unwrap();
                    seen.push(line);
                    seen.len() - 1
                };
                let answer = script.get(n).or_else(|| script.last()).cloned().unwrap_or_default();
                let _ = sock.write_all(answer.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });
        (format!("http://{addr}"), asked)
    }

    /// A stub OKMS answering `script` in order, then its last line forever.
    /// Counts the requests it received.
    async fn stub(script: Vec<String>) -> (String, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                read_request(&mut sock).await;
                let n = counter.fetch_add(1, Ordering::SeqCst);
                let answer = script.get(n).or_else(|| script.last()).cloned().unwrap_or_default();
                let _ = sock.write_all(answer.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });
        (format!("http://{addr}"), hits)
    }

    fn client(endpoint: &str) -> OvhKmsClient {
        OvhKmsClient::with_timeout(endpoint, "eu-west-gra", Duration::from_secs(5)).unwrap()
    }

    fn key() -> KeyRef {
        KeyRef::tenant_encryption(uuid::Uuid::nil())
    }

    /// A listing of `n` other tenants' active keys and `last`, the entries
    /// (JSON) put after them.
    fn listing_of(n: usize, last: &[&str]) -> String {
        let mut objects: Vec<String> = (0..n)
            .map(|i| format!(r#"{{"id":"o-{i}","name":"OTHER_{i}","attributes":{{"state":"active"}}}}"#))
            .collect();
        objects.extend(last.iter().map(|&o| o.to_owned()));
        ok(&format!(r#"{{"objects_list":[{}]}}"#, objects.join(",")))
    }

    /// The page `objects` make as OKMS's specification writes one, with the
    /// token of the next.
    fn page_of(objects: &[&str], next: Option<&str>) -> String {
        ok(&format!(
            r#"{{"objects_list":[{}],"is_truncated":{},"continuation_token":"{}"}}"#,
            objects.join(","),
            next.is_some(),
            next.unwrap_or("end")
        ))
    }

    /// OKMS ends a page at 100 keys and says so (2026-12-22): the listing
    /// follows its token, percent-encoded, and is whole at the page that
    /// says it is the last, however many keys that makes.
    #[tokio::test]
    async fn the_listing_follows_every_page() {
        let other = r#"{"id":"o-1","name":"OTHER","attributes":{"state":"active"}}"#;
        let mine = r#"{"id":"k-1","name":"T_00000000_ENC","attributes":{"state":"active"}}"#;
        let full = vec![other; KEY_LISTING_PAGE];
        let script = vec![page_of(&full, Some("a+b/c=")), page_of(&full, Some("t2")), page_of(&[mine], None)];
        let (endpoint, asked) = recording_stub(script).await;
        let listing = client(&endpoint).key_listing().await.expect("listed");
        assert_eq!((listing.entries.len(), listing.partial), (2 * KEY_LISTING_PAGE + 1, false));
        assert_eq!(listing.active_id("T_00000000_ENC"), Some("k-1"));
        assert_eq!(
            *asked.lock().unwrap(),
            [
                "GET /v1/servicekey?size=100&max=100 HTTP/1.1",
                "GET /v1/servicekey?size=100&max=100&continuation-token=a%2Bb%2Fc%3D HTTP/1.1",
                "GET /v1/servicekey?size=100&max=100&continuation-token=t2 HTTP/1.1",
            ]
        );
        // A last page that is full is still the last.
        let (endpoint, _asked) = recording_stub(vec![page_of(&full, None)]).await;
        assert!(!client(&endpoint).key_exists(&key()).await.expect("whole"), "absent");
    }

    /// What does not end proves nothing: a page said cut without a token,
    /// one whose token never moves, a second page that fails.
    #[tokio::test]
    async fn a_listing_that_does_not_end_creates_no_key() {
        let other = r#"{"id":"o-1","name":"OTHER","attributes":{"state":"active"}}"#;
        let no_token = ok(&format!(r#"{{"objects_list":[{other}],"is_truncated":true,"continuation_token":""}}"#));
        let refused = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned();
        for (what, script, calls) in [
            ("no token", vec![no_token], 1),
            ("the same token", vec![page_of(&[other], Some("t"))], 2),
            ("a page refused", vec![page_of(&[other], Some("t")), refused], 2),
        ] {
            let (endpoint, asked) = recording_stub(script).await;
            let got = client(&endpoint).create_key(&key(), KeyType::Aes256).await;
            assert!(matches!(got, Err(KmsError::Unavailable)), "{what}: {got:?}");
            let asked = asked.lock().unwrap().clone();
            assert_eq!(asked.len(), calls, "{what}");
            assert!(asked.iter().all(|r| r.starts_with("GET ")), "{what}: nothing created");
        }
    }

    /// G37 (2026-12-22): a page of [`KEY_LISTING_PAGE`] keys that does not
    /// hold the name proves nothing. Until then the key was "not found", and
    /// `create_key` made a second key of its name. One key fewer is a whole
    /// listing: absent, and created.
    #[tokio::test]
    async fn g37_a_full_page_proves_no_key_absent_and_creates_none() {
        let (endpoint, hits) = stub(vec![listing_of(KEY_LISTING_PAGE, &[])]).await;
        let okms = client(&endpoint);
        for (what, got) in [
            ("an id", okms.get_key_id(&key()).await.map(|_| ())),
            ("the existence", okms.key_exists(&key()).await.map(|_| ())),
            ("a decryption", okms.decrypt(&key(), b"eyJ.a.b.c.d").await.map(|_| ())),
            ("a creation", okms.create_key(&key(), KeyType::Aes256).await.map(|_| ())),
        ] {
            assert!(matches!(got, Err(KmsError::Unavailable)), "{what}: {got:?}");
        }
        assert_eq!(hits.load(Ordering::SeqCst), 4, "four listings, nothing created");

        let (endpoint, hits) = stub(vec![listing_of(KEY_LISTING_PAGE - 1, &[]), ok(r#"{"id":"k-2"}"#)]).await;
        let okms = client(&endpoint);
        assert!(okms.create_key(&key(), KeyType::Aes256).await.expect("a whole listing"));
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        let (endpoint, _hits) = stub(vec![listing_of(KEY_LISTING_PAGE - 1, &[])]).await;
        assert!(!client(&endpoint).key_exists(&key()).await.expect("a whole listing"), "absent");
    }

    /// G37: a key a full page does hold is found, whatever its length.
    #[tokio::test]
    async fn g37_a_key_on_a_full_page_is_found() {
        let mine = r#"{"id":"k-1","name":"T_00000000_ENC","attributes":{"state":"active"}}"#;
        let (endpoint, hits) = stub(vec![listing_of(KEY_LISTING_PAGE, &[mine])]).await;
        let okms = client(&endpoint);
        assert!(!okms.create_key(&key(), KeyType::Aes256).await.expect("listed"), "nothing to create");
        assert_eq!(okms.get_key_id(&key()).await.expect("cached"), Some("k-1".to_owned()));
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    /// G37: an inactive key of the name on a full page is not deleted nor
    /// created again, the active one may be past the page; and one listed
    /// before an active key of the same name is left alone.
    #[tokio::test]
    async fn g37_an_inactive_key_is_replaced_only_when_no_active_one_can_exist() {
        let dead = r#"{"id":"k-0","name":"T_00000000_ENC","attributes":{"state":"deactivated"}}"#;
        let live = r#"{"id":"k-1","name":"T_00000000_ENC","attributes":{"state":"active"}}"#;
        let (endpoint, hits) = stub(vec![listing_of(KEY_LISTING_PAGE, &[dead])]).await;
        let err = client(&endpoint).create_key(&key(), KeyType::Aes256).await.unwrap_err();
        assert!(matches!(err, KmsError::Unavailable), "{err:?}");
        assert_eq!(hits.load(Ordering::SeqCst), 1, "nothing deleted, nothing created");

        let (endpoint, hits) = stub(vec![listing_of(0, &[dead, live])]).await;
        assert!(!client(&endpoint).create_key(&key(), KeyType::Aes256).await.expect("the active one"));
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Alone on a whole listing, it is deleted and the key created.
        let (endpoint, hits) = stub(vec![listing_of(0, &[dead]), ok("{}"), ok(r#"{"id":"k-2"}"#)]).await;
        assert!(client(&endpoint).create_key(&key(), KeyType::Aes256).await.expect("created"));
        assert_eq!(hits.load(Ordering::SeqCst), 3);
    }

    /// G37: `key_listing` says when the answer may be cut, counting what OKMS
    /// returned and not what is kept of it, and carries each key's real
    /// state; an answer without a list is an error, not an empty listing.
    #[tokio::test]
    async fn g37_the_listing_says_when_it_may_be_cut() {
        let nameless = r#"{"id":"x"}"#;
        let (endpoint, _hits) = stub(vec![listing_of(KEY_LISTING_PAGE - 1, &[nameless])]).await;
        let listing = client(&endpoint).key_listing().await.expect("listed");
        assert_eq!((listing.entries.len(), listing.partial), (KEY_LISTING_PAGE - 1, true));

        let gone = r#"{"id":"k-0","name":"T_00000000_ENC","attributes":{"state":"destroyed"}}"#;
        let (endpoint, _hits) = stub(vec![listing_of(1, &[gone])]).await;
        let listing = client(&endpoint).key_listing().await.expect("listed");
        assert!(!listing.partial);
        assert_eq!(listing.entries[1].state, "destroyed");
        assert_eq!(listing.active_id("T_00000000_ENC"), None);

        let (endpoint, _hits) = stub(vec![ok("{}")]).await;
        assert!(matches!(client(&endpoint).list_keys().await, Err(KmsError::Unavailable)));
    }

    /// G42 (2026-12-22): a key the start's one listing shows active costs no
    /// call; one it does not show goes through `create_key`, which lists
    /// again and creates nothing on a page that may be cut.
    #[tokio::test]
    async fn g42_a_listed_key_is_not_asked_of_okms_again() {
        let (endpoint, hits) = stub(vec![listing(), ok(r#"{"objects_list":[]}"#), ok(r#"{"id":"k-9"}"#)]).await;
        let okms = client(&endpoint);
        let start = okms.key_listing().await.expect("listed");
        for _ in 0..50 {
            let got = ensure_key(&okms, Some(&start), &key(), KeyType::Aes256).await.expect("listed");
            assert_eq!(got, EnsuredKey { created: false, okms_id: Some("k-1".to_owned()) });
            assert_eq!(listed_key_id(&okms, Some(&start), &key()).await.as_deref(), Some("k-1"));
        }
        let absent = KeyRef::tenant_encryption(uuid::Uuid::max());
        assert_eq!(listed_key_id(&okms, Some(&start), &absent).await, None);
        assert_eq!(hits.load(Ordering::SeqCst), 1, "the one listing");
        let made = ensure_key(&okms, Some(&start), &absent, KeyType::Aes256).await.expect("created");
        assert_eq!(made, EnsuredKey { created: true, okms_id: Some("k-9".to_owned()) });
        assert_eq!(hits.load(Ordering::SeqCst), 3, "its own listing, then the creation");

        let (endpoint, hits) = stub(vec![listing_of(KEY_LISTING_PAGE, &[])]).await;
        let okms = client(&endpoint);
        let start = okms.key_listing().await.expect("listed");
        let err = ensure_key(&okms, Some(&start), &key(), KeyType::Aes256).await.unwrap_err();
        assert!(matches!(err, KmsError::Unavailable), "{err:?}");
        assert_eq!(hits.load(Ordering::SeqCst), 2, "nothing created");
    }

    /// A 429 on the key listing and on the decrypt is sent again, and the
    /// call succeeds: the live failure of 2026-09-29 was the first 429
    /// failing the whole export.
    #[tokio::test]
    async fn a_429_is_sent_again_and_the_call_succeeds() {
        let (endpoint, hits) = stub(vec![
            TOO_MANY.to_owned(),
            TOO_MANY.to_owned(),
            listing(),
            TOO_MANY.to_owned(),
            ok(r#"{"plaintext":"aGVsbG8="}"#),
        ])
        .await;
        let plain = client(&endpoint).decrypt(&key(), b"eyJ.a.b.c.d").await.expect("decrypted");
        assert_eq!(plain.as_bytes(), b"hello");
        assert_eq!(hits.load(Ordering::SeqCst), 5);
    }

    /// A 429 that never ends is sent a bounded number of times, then fails -
    /// as unavailable, not as a verdict on the key or the ciphertext.
    #[tokio::test]
    async fn an_endless_429_fails_after_a_bounded_number_of_sends() {
        let (endpoint, hits) = stub(vec![TOO_MANY.to_owned()]).await;
        let err = client(&endpoint).decrypt(&key(), b"eyJ.a.b.c.d").await.unwrap_err();
        assert!(matches!(err, KmsError::Unavailable), "{err:?}");
        let sends = usize::try_from(OKMS_429_RETRIES).unwrap() + 1;
        assert_eq!(hits.load(Ordering::SeqCst), sends, "the key listing alone");

        let (endpoint, hits) = stub(vec![listing(), TOO_MANY.to_owned()]).await;
        let err = client(&endpoint).decrypt(&key(), b"eyJ.a.b.c.d").await.unwrap_err();
        assert!(matches!(err, KmsError::Unavailable), "an exhausted 429 is not a DecryptionFailed: {err:?}");
        assert_eq!(hits.load(Ordering::SeqCst), 1 + sends);
    }

    /// A key's creation sent again on 429, its listing and its POST alike
    /// (S-KMS429, 2026-12-08: two of a tenant's four keys refused 429 and
    /// never created), and an exhausted 429 there is unavailable.
    #[tokio::test]
    async fn a_429_on_a_key_creation_is_sent_again() {
        let (endpoint, hits) = stub(vec![
            TOO_MANY.to_owned(),
            ok(r#"{"objects_list":[]}"#),
            TOO_MANY.to_owned(),
            ok(r#"{"id":"k-2"}"#),
        ])
        .await;
        let okms = client(&endpoint);
        assert!(okms.create_key(&key(), KeyType::Aes256).await.expect("created"));
        assert_eq!(hits.load(Ordering::SeqCst), 4);
        assert_eq!(okms.get_key_id(&key()).await.expect("cached"), Some("k-2".to_owned()));

        let (endpoint, _hits) = stub(vec![ok(r#"{"objects_list":[]}"#), TOO_MANY.to_owned()]).await;
        let err = client(&endpoint).create_key(&key(), KeyType::Aes256).await.unwrap_err();
        assert!(matches!(err, KmsError::Unavailable), "{err:?}");
    }

    /// A signature, a rotation and a deletion are sent again on 429 too.
    #[tokio::test]
    async fn a_429_on_sign_rotate_and_delete_is_sent_again() {
        let (endpoint, hits) = stub(vec![listing(), TOO_MANY.to_owned(), ok(r#"{"signature":"AAEC"}"#)]).await;
        assert_eq!(client(&endpoint).sign(&key(), b"m").await.expect("signed"), vec![0, 1, 2]);
        assert_eq!(hits.load(Ordering::SeqCst), 3);

        let (endpoint, hits) = stub(vec![listing(), TOO_MANY.to_owned(), ok("{}")]).await;
        client(&endpoint).rotate_key(&key()).await.expect("rotated");
        assert_eq!(hits.load(Ordering::SeqCst), 3);

        let (endpoint, hits) = stub(vec![listing(), TOO_MANY.to_owned(), ok("{}")]).await;
        client(&endpoint).delete_key(&key()).await.expect("deleted");
        assert_eq!(hits.load(Ordering::SeqCst), 3);

        let (endpoint, _hits) = stub(vec![listing(), TOO_MANY.to_owned()]).await;
        let err = client(&endpoint).sign(&key(), b"m").await.unwrap_err();
        assert!(matches!(err, KmsError::Unavailable), "an exhausted 429 is no signing verdict: {err:?}");
    }

    /// A public key is asked of OKMS once and reused: the second call sends
    /// nothing (audit of 2026-10-03: one round trip per ES256 bearer).
    #[tokio::test]
    async fn a_public_key_is_fetched_once_and_reused() {
        let jwk = ok(r#"{"keys":[{"kty":"EC","crv":"P-256","x":"AQID","y":"BAUG"}]}"#);
        let (endpoint, hits) = stub(vec![listing(), jwk]).await;
        let okms = client(&endpoint);
        let first = okms.get_public_key(&key()).await.expect("fetched");
        assert_eq!(first, vec![4, 1, 2, 3, 4, 5, 6]);
        assert_eq!(hits.load(Ordering::SeqCst), 2, "the key listing, then the key");
        let second = okms.get_public_key(&key()).await.expect("reused");
        assert_eq!(second, first);
        assert_eq!(hits.load(Ordering::SeqCst), 2, "the second call reached OKMS");
    }

    /// `key_exists` asks OKMS again rather than trusting a cached id: a key
    /// another replica destroyed is absent here too (CJ-3, 2026-12-07: a
    /// purge counted four destructions of keys already gone).
    #[tokio::test]
    async fn key_exists_does_not_trust_a_cached_id() {
        let (endpoint, hits) = stub(vec![listing(), ok(r#"{"objects_list":[]}"#)]).await;
        let okms = client(&endpoint);
        assert!(okms.key_exists(&key()).await.expect("listed"), "the first listing holds the key");
        assert!(!okms.key_exists(&key()).await.expect("listed"), "destroyed since, by another replica");
        assert_eq!(hits.load(Ordering::SeqCst), 2, "each question reached OKMS");
    }

    /// A public key OKMS will not hand over for load is unavailable, not
    /// absent, and nothing is cached from it.
    #[tokio::test]
    async fn an_exhausted_429_on_a_public_key_is_unavailable() {
        let (endpoint, _hits) = stub(vec![listing(), TOO_MANY.to_owned()]).await;
        let err = client(&endpoint).get_public_key(&key()).await.unwrap_err();
        assert!(matches!(err, KmsError::Unavailable), "{err:?}");
    }

    /// `Retry-After` is honoured up to the cap, the exponential wait applies
    /// without it, and the retries and the total wait are both bounded.
    #[test]
    fn the_wait_honours_retry_after_and_is_bounded() {
        let s = Duration::from_secs;
        let ms = Duration::from_millis;
        assert_eq!(next_429_wait(0, s(0), Some(s(0))), Some(s(0)));
        assert_eq!(next_429_wait(0, s(0), Some(s(30))), Some(s(2)), "capped");
        assert_eq!(next_429_wait(0, s(0), None), Some(ms(250)));
        assert_eq!(next_429_wait(1, s(0), None), Some(ms(500)));
        assert_eq!(next_429_wait(3, s(0), None), Some(s(2)));
        assert_eq!(next_429_wait(OKMS_429_RETRIES, s(0), Some(s(0))), None, "retries spent");
        assert_eq!(next_429_wait(2, s(3), Some(s(2))), None, "budget spent");
        assert_eq!(next_429_wait(1, s(2), Some(s(2))), Some(s(2)));

        let mut headers = reqwest::header::HeaderMap::new();
        assert_eq!(retry_after(&headers), None);
        headers.insert(reqwest::header::RETRY_AFTER, "3".parse().unwrap());
        assert_eq!(retry_after(&headers), Some(s(3)));
        headers.insert(reqwest::header::RETRY_AFTER, "Wed, 21 Oct 2026 07:28:00 GMT".parse().unwrap());
        assert_eq!(retry_after(&headers), None, "an HTTP-date falls back to the exponential wait");
    }
}
