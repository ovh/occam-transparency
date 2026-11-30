//! La région d'origine d'un tenant, mise en cache.
//!
//! # Pourquoi ce module existe
//!
//! Les trois clés de tenant - `_ENC`, `_HMAC`, `_WLMAC` - portent la région
//! depuis le 2026-09-22, et c'est celle du **tenant**, pas celle du service.
//! La distinction n'est pas un détail de style : `audit-svc` en SBG qui traite
//! un tenant dont la maison est GRA doit calculer exactement le nom que
//! `api-gw` en GRA a calculé, sinon l'un scelle ce que l'autre ne peut pas
//! ouvrir. Une clé nommée d'après le service qui l'emploie n'est pas une clé
//! de tenant.
//!
//! C'est aussi la raison pour laquelle ces trois noms étaient sans région
//! jusque-là, et la raison pour laquelle on peut en ajouter une maintenant :
//! le problème n'était pas la région, c'était de la prendre au mauvais endroit.
//!
//! # Pourquoi un cache, et pourquoi il ne s'invalide jamais
//!
//! `tenants.home_region` est la maison d'un tenant. Elle est écrite à la
//! création et rien dans ce produit ne la déplace - déplacer un tenant de
//! région voudrait dire re-sceller tout ce qui lui appartient, ce qui est une
//! migration et pas une mise à jour de colonne. Une entrée mise en cache est
//! donc valable pour la vie du processus.
//!
//! Le coût que ça évite est réel : `audit-svc` scelle une entrée par événement
//! et n'a que le `tenant_id` sous la main. Sans cache, chaque écriture d'audit
//! paierait une lecture de plus.

use std::collections::HashMap;

use sqlx::PgPool;
use tokio::sync::RwLock;
use uuid::Uuid;

/// La région d'origine d'un tenant, lue sans cache.
///
/// La forme libre de [`TenantRegions::of`], pour un appelant qui n'a pas de
/// cache à tenir - un store qui ne fait que quelques lectures, un chemin qui
/// possède déjà la valeur ailleurs.
///
/// Elle existe surtout pour qu'il n'y ait **qu'une** requête : la même
/// `SELECT home_region` a été réécrite trois fois le 2026-09-22, dans
/// `whitelist_integrity`, dans `pg_engine` et sur le point de l'être dans
/// `pg_store`. Trois copies d'une lecture qui décide d'un nom de clé, c'est
/// trois occasions qu'elles cessent de s'accorder - le motif exact qui a coûté
/// la journée.
///
/// Rend `Ok(None)` pour un tenant inconnu, et c'est une réponse : l'appelant
/// ne doit pas inventer de région, parce que sceller sous un nom deviné
/// produit des octets que rien ne rouvre.
///
/// Une lecture qui échoue est une erreur, jamais `None` (audit Fable du
/// 2026-11-01) : jusque-là l'erreur jetée (`ok`, puis `flatten`) faisait d'une panne de la base
/// un « tenant inconnu », 404 chez api-gw, région vide ailleurs, et une clé
/// de liste blanche créée sous le nom historique pendant la panne.
///
/// # Errors
///
/// Celle de la base.
pub async fn lookup(pool: &PgPool, tenant_id: Uuid) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_as::<_, (String,)>("SELECT home_region FROM tenants WHERE id = $1")
        .bind(tenant_id)
        .fetch_optional(pool)
        .await
        .map(|row| row.map(|(r,)| r))
}

/// Les régions d'origine des tenants, lues une fois chacune.
#[derive(Debug)]
pub struct TenantRegions {
    pool: PgPool,
    cache: RwLock<HashMap<Uuid, String>>,
}

impl TenantRegions {
    /// Construit un cache vide sur ce pool.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            cache: RwLock::new(HashMap::new()),
        }
    }

    /// La région d'origine d'un tenant, ou `Ok(None)` s'il n'existe pas.
    ///
    /// `None` est une réponse et pas une erreur, et l'appelant doit la traiter
    /// comme telle : un tenant absent ne doit pas faire deviner un nom de clé.
    /// Sceller sous un nom construit avec une région par défaut produirait des
    /// octets que rien ne saurait rouvrir - un échec silencieux à l'écriture,
    /// découvert à la lecture, des semaines plus tard. Une lecture qui échoue
    /// est l'erreur de la base, jamais `None` (audit Fable du 2026-11-01).
    ///
    /// # Errors
    ///
    /// Celle de la base.
    pub async fn of(&self, tenant_id: Uuid) -> Result<Option<String>, sqlx::Error> {
        if let Some(region) = self.cache.read().await.get(&tenant_id) {
            return Ok(Some(region.clone()));
        }

        let Some(region) = lookup(&self.pool, tenant_id).await? else {
            return Ok(None);
        };
        self.cache
            .write()
            .await
            .insert(tenant_id, region.clone());
        Ok(Some(region))
    }

    /// Pose une entrée sans toucher la base.
    ///
    /// Sert aux tests, et à un appelant qui vient de créer le tenant et connaît
    /// donc la réponse sans avoir à la relire.
    pub async fn remember(&self, tenant_id: Uuid, region: String) {
        self.cache.write().await.insert(tenant_id, region);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::KeyRef;

    /// Audit Fable du 2026-11-01 : une lecture qui échoue n'est jamais lue
    /// comme un tenant inconnu ; les deux lectures rendent l'erreur.
    #[test]
    fn a_failed_read_is_an_error_not_an_unknown_tenant() {
        let source = include_str!("tenant_region.rs").replace("\r\n", "\n");
        let production = source.split("\n#[cfg(test)]\n").next().expect("the production part");
        assert!(!production.contains(".ok()"), "a failed read turned into None");
        assert!(production.contains(concat!(".await\n", "        .map(|row| row.map(|(r,)| r))")));
        assert!(production.contains("let Some(region) = lookup(&self.pool, tenant_id).await? else {"));
        assert!(production.contains("-> Result<Option<String>, sqlx::Error>"));
    }

    /// Les trois noms se construisent depuis la même région, et cette région
    /// est celle du tenant.
    ///
    /// Le test ne touche pas la base : ce qu'il vérifie est que les trois
    /// familles s'accordent sur la forme, parce qu'une seule qui diverge
    /// produit exactement le défaut du 2026-09-22 côté PKI - un nom écrit
    /// quelque part et un autre employé pour sceller.
    #[test]
    fn the_three_tenant_keys_agree_on_the_shape() {
        let t = Uuid::from_u128(0);
        assert_eq!(
            KeyRef::tenant_encryption_in(t, "eu-west-gra").as_str(),
            "T_eu-west-gra_00000000_ENC"
        );
        assert_eq!(
            KeyRef::audit_hmac_in(t, "eu-west-gra").as_str(),
            "T_eu-west-gra_00000000_HMAC"
        );
        assert_eq!(
            KeyRef::whitelist_hmac_in(t, "eu-west-gra").as_str(),
            "T_eu-west-gra_00000000_WLMAC"
        );
    }

    /// Et la casse de la region ne change pas le nom.
    ///
    /// C'est le defaut qui s'est produit quatre fois le 2026-09-22 : la cle PKI
    /// d'un tenant nee `T_eu-west-gra_…` depuis `OCCAM_REGION`, ses cles
    /// d'audit et de liste blanche nees `T_EU-WEST-GRA_…` depuis
    /// `tenants.home_region`. Les deux sources existent toujours ; ce qui a
    /// change est qu'elles ne peuvent plus produire deux noms.
    #[test]
    fn the_region_case_does_not_change_the_name() {
        let t = Uuid::from_u128(0);
        for r in ["EU-WEST-GRA", "eu-west-gra", "Eu-West-Gra"] {
            assert_eq!(
                KeyRef::audit_hmac_in(t, r).as_str(),
                "T_eu-west-gra_00000000_HMAC"
            );
            assert_eq!(
                KeyRef::whitelist_hmac_in(t, r).as_str(),
                "T_eu-west-gra_00000000_WLMAC"
            );
            assert_eq!(
                KeyRef::tenant_encryption_in(t, r).as_str(),
                "T_eu-west-gra_00000000_ENC"
            );
        }
    }

    /// Et les formes historiques restent lisibles, sans quoi la migration
    /// serait une destruction.
    #[test]
    fn the_historical_forms_are_still_buildable() {
        let t = Uuid::from_u128(0);
        assert_eq!(KeyRef::tenant_encryption(t).as_str(), "T_00000000_ENC");
        assert_eq!(KeyRef::audit_hmac(t).as_str(), "T_00000000_HMAC");
        assert_eq!(KeyRef::whitelist_hmac(t).as_str(), "T_00000000_WLMAC");
    }

    /// Une région posée à la main est rendue telle quelle.
    ///
    /// Le seul comportement du cache qui se teste sans base : `remember` puis
    /// `of` ne doit pas aller lire. Un cache qui relit quand même serait
    /// invisible ici, mais un cache qui ne rend pas ce qu'on y a mis serait
    /// une régression silencieuse sur le chemin d'écriture de l'audit.
    #[tokio::test]
    async fn a_remembered_region_comes_back() {
        // Un pool non connecté suffit : `of` ne doit pas l'atteindre.
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://occam:unused@127.0.0.1/occam")
            .expect("lazy pool");
        let regions = TenantRegions::new(pool);
        let t = Uuid::from_u128(7);

        regions.remember(t, "eu-west-gra".to_owned()).await;
        assert_eq!(regions.of(t).await.expect("from the cache").as_deref(), Some("eu-west-gra"));
    }
}
