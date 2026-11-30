//! Sceller et ouvrir sous la clé de chiffrement d'un tenant.
//!
//! # Pourquoi ces deux fonctions existent
//!
//! `T_<tid8>_ENC` devient `T_<region>_<tid8>_ENC`, et c'est la seule des quatre
//! clés de tenant dont le renommage touche des données : les trois autres
//! **enveloppent** une clé, celle-ci **chiffre des lignes**. Changer son nom
//! sans précaution rendrait illisible tout ce qui a été scellé avant -
//! politiques, secrets, détails d'audit, mesures d'attestation - et l'échec
//! n'apparaîtrait pas à l'écriture mais à la première lecture.
//!
//! Alors la bascule se fait en deux temps, et les deux tiennent ici :
//!
//! - [`seal`] scelle **toujours** sous le nom régional. Rien de neuf n'est
//!   écrit sous l'ancien.
//! - [`open`] essaie le nom régional, puis l'ancien. Une ligne écrite avant la
//!   bascule continue de s'ouvrir, sans marqueur, sans migration, sans colonne.
//!
//! Le repli est ce qui permet de câbler les trente et un appels sans attendre
//! un re-chiffrement, et sans qu'un déploiement vivant cesse de lire ce qu'il a
//! écrit hier.
//!
//! # Ce que le repli ne fait pas
//!
//! Il ne fait pas disparaître l'ancienne clé. Tant qu'une ligne scellée sous
//! `T_<tid8>_ENC` existe, cette clé doit rester dans OKMS, sinon elle devient
//! illisible. Le repli rend la bascule **sûre**, pas **terminée** : terminer
//! demande soit de re-chiffrer, soit - c'est le plan retenu le 2026-09-22 -
//! une réinstallation propre où aucune ligne ancienne n'existe.
//!
//! # Pourquoi une paire et pas un `KeyRef`
//!
//! Rendre seulement le bon `KeyRef` ne suffirait pas : le repli est une
//! propriété de la **lecture**, pas du nom. Un appelant qui recevrait un
//! `KeyRef` devrait réessayer lui-même, trente et une fois, et c'est
//! exactement le genre de règle qu'un appelant finit par oublier une fois.

use uuid::Uuid;

use crate::errors::KmsError;
use crate::kms_client::KmsClient;
use crate::types::{KeyRef, SecretBytes};

/// Chiffre sous la clé régionale du tenant.
///
/// # Errors
///
/// [`KmsError`] si OKMS refuse.
pub async fn seal<K: KmsClient + ?Sized>(
    kms: &K,
    tenant_id: Uuid,
    region: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, KmsError> {
    kms.encrypt(&KeyRef::tenant_encryption_in(tenant_id, region), plaintext)
        .await
}

/// Déchiffre, en essayant la clé régionale puis l'historique.
///
/// # L'ordre, et pourquoi il est dans ce sens
///
/// Le nom régional d'abord : après la bascule, c'est le cas courant, et une
/// lecture normale ne doit pas payer un aller-retour inutile. L'ancien ensuite,
/// pour les lignes écrites avant.
///
/// Le repli ne se déclenche que sur un échec, donc il coûte zéro quand tout est
/// déjà migré - et le jour où plus rien n'est sous l'ancien nom, supprimer ce
/// repli ne changera rien d'observable. C'est ainsi qu'il doit disparaître :
/// quand il est devenu inutile, pas quand on l'espère.
///
/// # No fallback when OKMS is unavailable (2026-09-29)
///
/// [`KmsError::Unavailable`] - OKMS unreachable, or still answering
/// `429 Too Many Requests` after the client's retries - says nothing about
/// which key sealed the row, and the historical name would meet the same
/// OKMS. Measured on the reference host that day: during an audit export each 429 on
/// the regional decrypt was followed by an attempt under the historical name,
/// whose id is not cached, so by a full key listing - a second request to an
/// OKMS that had just asked for fewer. The error is returned as it is.
///
/// # Errors
///
/// L'erreur de la **première** tentative, pas de la seconde. Un texte chiffré
/// qu'aucune des deux clés n'ouvre est très probablement corrompu ou scellé
/// sous une troisième clé, et l'erreur du chemin courant dit mieux ce qui se
/// passe que celle d'un repli qui n'avait aucune raison de réussir.
pub async fn open<K: KmsClient + ?Sized>(
    kms: &K,
    tenant_id: Uuid,
    region: &str,
    blob: &[u8],
) -> Result<SecretBytes, KmsError> {
    let regional = KeyRef::tenant_encryption_in(tenant_id, region);
    match kms.decrypt(&regional, blob).await {
        Ok(plain) => Ok(plain),
        Err(KmsError::Unavailable) => Err(KmsError::Unavailable),
        Err(first) => {
            let historical = KeyRef::tenant_encryption(tenant_id);
            kms.decrypt(&historical, blob).await.map_or_else(
                |_| Err(first),
                |plain| {
                    tracing::debug!(
                        tenant_id = %tenant_id,
                        "read a row still sealed under the pre-regional tenant key"
                    );
                    Ok(plain)
                },
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kms_client::EncryptingMockKmsClient;

    const REGION: &str = "eu-west-gra";

    /// Ce qui a été scellé sous le nom régional se rouvre.
    #[tokio::test]
    async fn a_regional_seal_opens() {
        let kms = EncryptingMockKmsClient::new();
        let t = Uuid::from_u128(1);
        let blob = seal(&kms, t, REGION, b"secret").await.expect("seal");
        let out = open(&kms, t, REGION, &blob).await.expect("open");
        assert_eq!(out.as_bytes(), b"secret");
    }

    /// Et ce qui a été scellé AVANT la bascule aussi.
    ///
    /// Le test qui compte : sans ce repli, câbler les trente et un appels
    /// rendrait illisibles toutes les politiques, tous les secrets et tout le
    /// détail d'audit déjà écrits, et l'échec ne se verrait qu'à la lecture.
    #[tokio::test]
    async fn a_pre_regional_seal_still_opens() {
        let kms = EncryptingMockKmsClient::new();
        let t = Uuid::from_u128(1);
        let historical = KeyRef::tenant_encryption(t);
        let blob = kms.encrypt(&historical, b"ancien").await.expect("encrypt");

        let out = open(&kms, t, REGION, &blob).await.expect("open avec repli");
        assert_eq!(out.as_bytes(), b"ancien");
    }

    /// Un autre tenant n'ouvre ni l'un ni l'autre.
    ///
    /// Le repli élargit ce qu'on essaie, et il ne doit pas élargir ce qu'on
    /// accepte : deux clés tentées, toutes deux propres au tenant.
    #[tokio::test]
    async fn another_tenant_opens_neither() {
        let kms = EncryptingMockKmsClient::new();
        // Deux UUID qui different sur leurs PREMIERS octets. La premiere
        // version de ce test employait `from_u128(1)` et `from_u128(2)`, qui
        // ne different que sur les derniers : `KeyRef::short_tid` garde les
        // huit premiers caracteres hexadecimaux, donc les deux produisaient
        // `T_eu-west-gra_00000000_ENC` et le test echouait en affirmant
        // qu'un tenant ne lit pas chez l'autre alors qu'il s'agissait du meme.
        //
        // La propriete que ca revele est reelle et vaut d'etre connue : un nom
        // de cle ne porte que 32 bits d'identite de tenant. Deux tenants dont
        // les UUID partagent leurs huit premiers hexadecimaux partageraient
        // toutes leurs cles.
        let mine = Uuid::from_u128(0x1111_1111_0000_0000_0000_0000_0000_0001);
        let theirs = Uuid::from_u128(0x2222_2222_0000_0000_0000_0000_0000_0002);

        let blob = seal(&kms, mine, REGION, b"a moi").await.expect("seal");
        assert!(open(&kms, theirs, REGION, &blob).await.is_err());

        let old = kms
            .encrypt(&KeyRef::tenant_encryption(mine), b"a moi")
            .await
            .expect("encrypt");
        assert!(open(&kms, theirs, REGION, &old).await.is_err());
    }

    /// La casse de la région ne change pas ce qui s'ouvre.
    #[tokio::test]
    async fn the_region_case_does_not_matter() {
        let kms = EncryptingMockKmsClient::new();
        let t = Uuid::from_u128(1);
        let blob = seal(&kms, t, "EU-WEST-GRA", b"x").await.expect("seal");
        let out = open(&kms, t, "eu-west-gra", &blob).await.expect("open");
        assert_eq!(out.as_bytes(), b"x");
    }

    /// An OKMS that is unavailable for every decrypt, counting them.
    struct Unavailable {
        inner: EncryptingMockKmsClient,
        decrypts: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl KmsClient for Unavailable {
        async fn decrypt(&self, _k: &KeyRef, _c: &[u8]) -> Result<SecretBytes, KmsError> {
            self.decrypts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(KmsError::Unavailable)
        }
        async fn encrypt(&self, k: &KeyRef, p: &[u8]) -> Result<Vec<u8>, KmsError> {
            self.inner.encrypt(k, p).await
        }
        async fn sign(&self, k: &KeyRef, d: &[u8]) -> Result<Vec<u8>, KmsError> {
            self.inner.sign(k, d).await
        }
        async fn verify(&self, k: &KeyRef, d: &[u8], s: &[u8]) -> Result<bool, KmsError> {
            self.inner.verify(k, d, s).await
        }
        async fn get_public_key(&self, k: &KeyRef) -> Result<Vec<u8>, KmsError> {
            self.inner.get_public_key(k).await
        }
        async fn hmac(&self, k: &KeyRef, d: &[u8]) -> Result<Vec<u8>, KmsError> {
            self.inner.hmac(k, d).await
        }
        async fn hmac_verify(&self, k: &KeyRef, d: &[u8], m: &[u8]) -> Result<bool, KmsError> {
            self.inner.hmac_verify(k, d, m).await
        }
        async fn key_exists(&self, k: &KeyRef) -> Result<bool, KmsError> {
            self.inner.key_exists(k).await
        }
        async fn create_key(&self, k: &KeyRef, t: crate::types::KeyType) -> Result<bool, KmsError> {
            self.inner.create_key(k, t).await
        }
        async fn list_keys(&self) -> Result<Vec<crate::kms_client::KmsKeyEntry>, KmsError> {
            self.inner.list_keys().await
        }
        async fn get_key_id(&self, k: &KeyRef) -> Result<Option<String>, KmsError> {
            self.inner.get_key_id(k).await
        }
        async fn rotate_key(&self, k: &KeyRef) -> Result<(), KmsError> {
            self.inner.rotate_key(k).await
        }
        async fn delete_key(&self, k: &KeyRef) -> Result<(), KmsError> {
            self.inner.delete_key(k).await
        }
    }

    /// Unavailable is answered after one decrypt, not retried under the
    /// historical name: on 2026-09-29 that second try turned every 429 into a
    /// key listing as well.
    #[tokio::test]
    async fn an_unavailable_okms_is_not_asked_twice() {
        let kms = Unavailable {
            inner: EncryptingMockKmsClient::new(),
            decrypts: std::sync::atomic::AtomicUsize::new(0),
        };
        let err = open(&kms, Uuid::from_u128(1), REGION, b"eyJ.a.b.c.d").await.unwrap_err();
        assert!(matches!(err, KmsError::Unavailable), "{err:?}");
        assert_eq!(kms.decrypts.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}
