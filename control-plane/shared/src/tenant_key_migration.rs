//! Re-sceller la clé enveloppée d'un tenant sous un autre nom OKMS.
//!
//! # Ce que c'est, et pourquoi ça ne coûte aucune donnée
//!
//! Deux tables ont exactement la même forme - `tenant_id`, `key_ref`,
//! `wrapped_key` - et pour la même raison : OKMS n'y sert pas à protéger des
//! données, il sert à **envelopper une clé** que le service ouvre et emploie
//! localement. `audit_chain_keys` porte la clé de la chaîne HMAC du journal,
//! `whitelist_mac_keys` celle de la porte 1.
//!
//! Cela change tout pour une migration de nom. Les MAC ne sont pas calculés
//! avec la clé OKMS : ils le sont avec la clé enveloppée. Changer le nom de
//! l'enveloppe laisse donc la clé intérieure identique, et **tous les MAC
//! existants restent valides**. Rien n'est re-MACé, rien n'est recalculé, et la
//! chaîne d'audit continue de prouver ce qu'elle prouvait - ce qui ne serait
//! pas vrai si on la re-MACait, puisqu'elle ne prouverait plus alors que rien
//! n'a changé *depuis que nous l'avons re-MACée*.
//!
//! `T_<tid8>_ENC` n'est pas dans ce module et ne peut pas y être : cette clé
//! chiffre directement des lignes, donc la déplacer veut dire les re-chiffrer.
//!
//! # Une seule fonction pour les deux tables
//!
//! Les deux côtés d'une opération qui détruit des données si elle se trompe ne
//! doivent pas avoir deux implémentations. Le nom de la table vient d'un `enum`
//! et non d'une chaîne : aucune valeur d'appelant n'atteint le SQL.

use sqlx::PgPool;
use uuid::Uuid;

use crate::errors::KmsError;
use crate::kms_client::KmsClient;
use crate::types::{KeyRef, KeyType};

/// Les tables qui stockent une clé de tenant enveloppée.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeTable {
    /// `audit_chain_keys` - la clé de la chaîne HMAC du journal d'audit.
    AuditChain,
    /// `whitelist_mac_keys` - la clé de MAC des listes blanches, porte 1.
    WhitelistMac,
}

impl EnvelopeTable {
    /// Le nom SQL, qui est une constante et jamais une valeur d'appelant.
    const fn name(self) -> &'static str {
        match self {
            Self::AuditChain => "audit_chain_keys",
            Self::WhitelistMac => "whitelist_mac_keys",
        }
    }

    /// The column of its wrapped key, whose blob is bound to it and to the
    /// tenant's row (S-DBAD, `crate::column_binding`).
    #[must_use]
    pub const fn column(self) -> crate::column_binding::Column {
        match self {
            Self::AuditChain => crate::column_binding::AUDIT_CHAIN_KEYS_WRAPPED_KEY,
            Self::WhitelistMac => crate::column_binding::WHITELIST_MAC_KEYS_WRAPPED_KEY,
        }
    }

    /// Le type OKMS de la cle qui enveloppe, pour pouvoir la provisionner.
    ///
    /// Les deux sont HMAC-SHA256 parce que c'est ce que `tenants.rs` cree pour
    /// `audit_hmac` et ce que `whitelist_integrity` cree pour `whitelist_hmac`.
    /// Le type est ici et non chez l'appelant : une enveloppe creee d'un type
    /// que le scellement n'accepte pas echouerait exactement comme une
    /// enveloppe absente, avec le meme message.
    const fn key_type(self) -> KeyType {
        match self {
            Self::AuditChain | Self::WhitelistMac => KeyType::HmacSha256,
        }
    }

    /// The historical name of the tenant's own wrapping key for this table.
    fn historical(self, tenant_id: Uuid) -> KeyRef {
        match self {
            Self::AuditChain => KeyRef::audit_hmac(tenant_id),
            Self::WhitelistMac => KeyRef::whitelist_hmac(tenant_id),
        }
    }

    /// The regional name of the tenant's own wrapping key for this table.
    fn regional(self, tenant_id: Uuid, region: &str) -> KeyRef {
        match self {
            Self::AuditChain => KeyRef::audit_hmac_in(tenant_id, region),
            Self::WhitelistMac => KeyRef::whitelist_hmac_in(tenant_id, region),
        }
    }
}

/// Whether a row's `key_ref` is one of the tenant's own names for its key.
///
/// `stored_ref` is the key a row of `table` names as the one that unwraps
/// it; accepted are the historical form, and the regional form of
/// `home_region` (case aside: a re-seal of 2026-09-22 wrote an upper-case
/// region).
///
/// S-AUDARCH (2026-11-10). The row names its own unwrapping key, and the
/// application's role `occam` may write the table (`INSERT`, `UPDATE`): a
/// row naming ANOTHER tenant's key was opened under it, so a database writer
/// could install a chain key of its choosing, wrapped under a key it can
/// make OKMS encrypt with (any tenant's). Until then nothing compared the
/// name with the tenant.
#[must_use]
pub fn names_own_key(table: EnvelopeTable, tenant_id: Uuid, home_region: Option<&str>, stored_ref: &str) -> bool {
    if stored_ref == table.historical(tenant_id).as_str() {
        return true;
    }
    home_region.is_some_and(|region| stored_ref.eq_ignore_ascii_case(table.regional(tenant_id, region).as_str()))
}

/// Ce qu'un re-scellement a fait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rekeyed {
    /// Le nom OKMS sous lequel la clé était enveloppée.
    pub from: String,
    /// Le nom OKMS sous lequel elle l'est désormais.
    pub to: String,
}

/// Erreurs d'un re-scellement.
#[derive(Debug, thiserror::Error)]
pub enum RekeyError {
    /// La base est inaccessible ou la mise à jour a échoué.
    ///
    /// Le texte de l'erreur PostgreSQL est DANS le message, pas seulement en
    /// `source`. L'appelant journalise `error = %e`, qui n'affiche que le
    /// `Display` : la première version disait « the envelope table could not be
    /// read or written » et rien d'autre, ce qui a coûté un aller-retour pour
    /// découvrir un `permission denied for table whitelist_mac_keys` - la même
    /// classe d'erreur, sur la même table, que le 2026-09-21. Une erreur dont
    /// le texte n'atteint aucun journal est une erreur qu'il faut reproduire
    /// pour lire.
    #[error("the envelope table could not be read or written: {1}")]
    Store(#[source] Box<sqlx::Error>, String),

    /// OKMS n'a pas ouvert ou pas refermé.
    #[error("OKMS refused to open or to re-seal the wrapped key")]
    Kms(#[source] Box<KmsError>),

    /// Le blob re-scellé ne s'est pas rouvert sur les mêmes octets.
    ///
    /// Rien n'a été écrit. C'est la seule issue qui ne doit jamais arriver, et
    /// la seule dont le coût serait la perte définitive d'une clé de chaîne :
    /// remplacer l'ancien blob par un nouveau qu'on ne sait pas rouvrir rend le
    /// journal d'audit invérifiable pour toujours.
    #[error("the re-sealed key did not open back to the same bytes; nothing was written")]
    RoundTripFailed,

    /// La ligne nomme une clé d'enveloppe qui n'est pas l'une de celles du
    /// tenant ([`names_own_key`], S-AUDARCH) : rien n'est ouvert, rien n'est
    /// écrit. Re-sceller l'aurait blanchie sous le nom juste.
    #[error("the row names {0}, not one of the tenant's own wrapping keys; nothing was opened")]
    ForeignKeyRef(String),
}

/// L'erreur de base de données, avec son texte conservé pour le journal.
///
/// Un `#[source]` seul ne suffit pas : l'appelant journalise `error = %e`, qui
/// n'affiche que le `Display` de l'erreur du dessus. C'est exactement ce qui a
/// coûté un aller-retour le 2026-09-22 - « the envelope table could not be read
/// or written » et rien de plus, pour un `permission denied` que PostgreSQL
/// avait pourtant nommé.
fn store(e: sqlx::Error) -> RekeyError {
    let text = e.to_string();
    RekeyError::Store(Box::new(e), text)
}

/// Re-scelle la clé enveloppée d'un tenant sous `to`.
///
/// Rend `Ok(None)` si elle y est déjà - l'opération est donc rejouable, et un
/// déploiement qui la lance à chaque démarrage ne fait rien la deuxième fois.
///
/// # L'ordre, qui est la seule chose qui compte ici
///
/// Ouvrir, refermer sous le nouveau nom, **rouvrir pour vérifier**, et
/// seulement ensuite remplacer la ligne. L'écriture est le dernier acte, après
/// que le nouveau blob a été lu avec succès. Une clé de chaîne d'audit perdue
/// n'est pas récupérable : le journal qu'elle authentifie devient invérifiable,
/// et c'est exactement ce que ce journal existe pour empêcher.
///
/// # Generique et non `&dyn`
///
/// Comme [`crate::kms_envelope::seal`] et [`crate::kms_envelope::open`], et
/// pour la meme raison : les appelants sont eux-memes generiques sur
/// `K: KmsClient + ?Sized`, et un `&K` deja non dimensionne ne se convertit pas
/// en `&dyn KmsClient`. Prendre `&dyn` ici obligeait chaque appelant a cesser
/// de l'etre.
///
/// # Errors
///
/// [`RekeyError::Store`] si la base refuse, [`RekeyError::Kms`] si OKMS refuse,
/// [`RekeyError::RoundTripFailed`] si le blob re-scellé ne se rouvre pas - et
/// dans ce dernier cas rien n'a été écrit.
pub async fn rekey_envelope<K: KmsClient + ?Sized>(
    pool: &PgPool,
    kms: &K,
    table: EnvelopeTable,
    tenant_id: Uuid,
    to: &KeyRef,
) -> Result<Option<Rekeyed>, RekeyError> {
    let select = format!(
        "SELECT key_ref, wrapped_key FROM {} WHERE tenant_id = $1",
        table.name()
    );
    let row: Option<(String, Vec<u8>)> = sqlx::query_as(sqlx::AssertSqlSafe(&*select))
        .bind(tenant_id)
        .fetch_optional(pool)
        .await
        .map_err(store)?;

    let Some((stored_ref, wrapped)) = row else {
        // Pas de clé : rien à déplacer. Ce n'est pas une erreur - un tenant qui
        // n'a jamais écrit d'audit ni de liste blanche n'a pas d'enveloppe, et
        // celle qu'il créera plus tard le sera directement sous le bon nom.
        return Ok(None);
    };

    if stored_ref == to.as_str() {
        return Ok(None);
    }
    // S-AUDARCH: only the tenant's own historical name, or its target in
    // another case, is ever opened here. `to` is the regional form of the
    // tenant's region, so the regional case is `to` itself.
    if stored_ref != table.historical(tenant_id).as_str() && !stored_ref.eq_ignore_ascii_case(to.as_str()) {
        return Err(RekeyError::ForeignKeyRef(stored_ref));
    }

    let from = KeyRef::from_name(stored_ref.clone());
    // Bound to its column and to the tenant's row (S-DBAD): opened and
    // sealed again with the same associated data, whatever the key.
    let row_key = [crate::column_binding::Field::Uuid(tenant_id)];
    let opened = crate::column_binding::open(kms, &from, table.column(), &row_key, &wrapped)
        .await
        .map_err(|e| RekeyError::Kms(Box::new(e)))?;

    // PROVISIONNER AVANT DE SCELLER. `encrypt` ne cree rien dans OKMS : il
    // repond `KeyNotFound`. C'est ecrit depuis le 2026-09-21 au-dessus de la
    // creation de la cle de liste blanche, ou l'oubli avait fait echouer le
    // premier enregistrement contre un deploiement vivant - et la premiere
    // version de cette fonction l'a refait, le 2026-09-22, avec le meme
    // resultat des deux cotes :
    //
    //   audit chain key could not be re-sealed ... OKMS refused to open or to
    //   re-seal the wrapped key
    //
    // `create_key` est idempotent et rend `Ok(false)` si la cle est deja la,
    // donc l'appeler a chaque passage ne coute qu'un aller-retour.
    kms.create_key(to, table.key_type())
        .await
        .map_err(|e| RekeyError::Kms(Box::new(e)))?;

    let resealed = crate::column_binding::seal(kms, to, table.column(), &row_key, opened.as_bytes())
        .await
        .map_err(|e| RekeyError::Kms(Box::new(e)))?;

    // Relire avant de remplacer. `seal` peut réussir contre une clé qui n'ouvre
    // pas ce qu'elle a fermé - un type de clé inattendu, une clé recréée entre
    // les deux appels - et l'échec ne se verrait qu'à la prochaine lecture,
    // c'est-à-dire trop tard.
    let checked = crate::column_binding::open(kms, to, table.column(), &row_key, &resealed)
        .await
        .map_err(|e| RekeyError::Kms(Box::new(e)))?;

    if checked.as_bytes() != opened.as_bytes() {
        return Err(RekeyError::RoundTripFailed);
    }

    let update = format!(
        "UPDATE {} SET key_ref = $1, wrapped_key = $2 WHERE tenant_id = $3 AND key_ref = $4",
        table.name()
    );
    let done = sqlx::query(sqlx::AssertSqlSafe(&*update))
        .bind(to.as_str())
        .bind(&resealed)
        .bind(tenant_id)
        .bind(&stored_ref)
        .execute(pool)
        .await
        .map_err(store)?;

    if done.rows_affected() == 0 {
        // Quelqu'un d'autre a re-scellé pendant qu'on travaillait. Le `AND
        // key_ref = $4` est ce qui l'a empêché d'être écrasé : deux répliques
        // qui démarrent ensemble ne doivent pas se remplacer l'une l'autre.
        return Ok(None);
    }

    // Les DEUX noms entrent dans l'inventaire, et c'est le point : apres un
    // re-scellement les deux cles existent dans OKMS. L'ancienne n'enveloppe
    // plus rien, mais elle est la - et une cle absente de `kms_keys` est
    // invisible a l'ecran Keys, donc **non supprimable**, puisque
    // `DELETE /kms/keys/{name}` commence par chercher sa ligne.
    //
    // Constate le 2026-09-22 : `T_EU-WEST-GRA_6b416169_HMAC`, creee par un
    // re-scellement intermediaire, n'a jamais figure dans l'inventaire et ne
    // pouvait donc pas etre nettoyee par l'operateur qui l'avait provoquee.
    // Une migration qui laisse derriere elle des cles qu'on ne peut plus
    // atteindre n'est pas finie.
    //
    // Les erreurs partent au journal et n'interrompent pas : l'inventaire est
    // un reflet, et faire echouer un re-scellement reussi parce que son reflet
    // n'a pas pu s'ecrire serait le mauvais ordre de priorite.
    for name in [stored_ref.as_str(), to.as_str()] {
        if let Err(e) = sqlx::query(
            "INSERT INTO kms_keys (name, okms_type, scope, tenant_id, region, status) SELECT $1, 'oct', 'tenant', t.id, t.home_region, 'active' FROM tenants t WHERE t.id = $2 ON CONFLICT (name) DO NOTHING",
        )
        .bind(name)
        .bind(tenant_id)
        .execute(pool)
        .await
        {
            tracing::warn!(
                key = %name, error = %e,
                "re-sealed key not registered in kms_keys; it works but no inventory shows it"
            );
        }
    }

    Ok(Some(Rekeyed {
        from: stored_ref,
        to: to.as_str().to_string(),
    }))
}

/// Rewrites a tenant's wrapped key into its bound form (S-DBAD), under the
/// same OKMS key.
///
/// Opened, sealed bound to its column and row, opened again
/// and compared, then written only if the row still holds the blob read
/// (`AND wrapped_key = $4`). `Ok(false)` when there is no row, the blob is
/// already bound, or another writer won.
///
/// Only a key the row names as the tenant's own is opened
/// ([`names_own_key`], S-AUDARCH), as in [`rekey_envelope`].
///
/// # Errors
///
/// As [`rekey_envelope`]: the database, OKMS, a foreign `key_ref`, or a
/// round trip that does not give the same bytes back (nothing written).
pub async fn rebind_envelope<K: KmsClient + ?Sized>(
    pool: &PgPool,
    kms: &K,
    table: EnvelopeTable,
    tenant_id: Uuid,
) -> Result<bool, RekeyError> {
    let select = format!("SELECT key_ref, wrapped_key FROM {} WHERE tenant_id = $1", table.name());
    let row: Option<(String, Vec<u8>)> = sqlx::query_as(sqlx::AssertSqlSafe(&*select))
        .bind(tenant_id)
        .fetch_optional(pool)
        .await
        .map_err(store)?;
    let Some((stored_ref, wrapped)) = row else {
        return Ok(false);
    };
    if crate::kms_envelope::is_bound(&wrapped) {
        return Ok(false);
    }
    let home = crate::tenant_region::lookup(pool, tenant_id).await.map_err(store)?;
    if !names_own_key(table, tenant_id, home.as_deref(), &stored_ref) {
        return Err(RekeyError::ForeignKeyRef(stored_ref));
    }
    let key = KeyRef::from_name(stored_ref.clone());
    let row_key = [crate::column_binding::Field::Uuid(tenant_id)];
    let Some(bound) = crate::column_binding::rebind(kms, &key, table.column(), &row_key, &wrapped)
        .await
        .map_err(|e| RekeyError::Kms(Box::new(e)))?
    else {
        return Ok(false);
    };
    // The same check as a re-seal under another name: the new blob is read
    // back before the old one is replaced, a lost chain key being lost for
    // good.
    let before = crate::kms_envelope::open(kms, &key, &wrapped)
        .await
        .map_err(|e| RekeyError::Kms(Box::new(e)))?;
    let after = crate::column_binding::open(kms, &key, table.column(), &row_key, &bound)
        .await
        .map_err(|e| RekeyError::Kms(Box::new(e)))?;
    if before.as_bytes() != after.as_bytes() {
        return Err(RekeyError::RoundTripFailed);
    }
    let update = format!(
        "UPDATE {} SET wrapped_key = $1 WHERE tenant_id = $2 AND key_ref = $3 AND wrapped_key = $4",
        table.name()
    );
    let done = sqlx::query(sqlx::AssertSqlSafe(&*update))
        .bind(&bound)
        .bind(tenant_id)
        .bind(&stored_ref)
        .bind(&wrapped)
        .execute(pool)
        .await
        .map_err(store)?;
    Ok(done.rows_affected() == 1)
}

/// The tenants of `table` whose wrapped key is not bound yet, after
/// `after` in id order, at most `limit` of them (S-DBAD's rewrite: each
/// then goes through [`rebind_envelope`]).
///
/// # Errors
///
/// The database's.
pub async fn unbound_tenants(
    pool: &PgPool,
    table: EnvelopeTable,
    after: Uuid,
    limit: i64,
) -> Result<Vec<Uuid>, sqlx::Error> {
    let select = format!(
        "SELECT tenant_id FROM {} WHERE substring(wrapped_key FROM 1 FOR 8) <> '\\x4f4343454e563200'::bytea \
         AND tenant_id > $1 ORDER BY tenant_id LIMIT $2",
        table.name()
    );
    sqlx::query_scalar(sqlx::AssertSqlSafe(&*select)).bind(after).bind(limit).fetch_all(pool).await
}

/// One pass of S-DBAD's rewrite over `table`.
///
/// Every unbound wrapped key, a batch at a time in tenant order (a key that cannot be opened never
/// holds back the ones after it). Returns how many were rewritten and how
/// many were left (refused, not opened, or changed under the pass: logged).
///
/// # Errors
///
/// A database read that failed.
pub async fn rebind_all<K: KmsClient + ?Sized>(
    pool: &PgPool,
    kms: &K,
    table: EnvelopeTable,
) -> Result<(u64, u64), sqlx::Error> {
    const BATCH: i64 = 100;
    let (mut rebound, mut left) = (0_u64, 0_u64);
    let mut after = Uuid::nil();
    loop {
        let tenants = unbound_tenants(pool, table, after, BATCH).await?;
        let Some(&last) = tenants.last() else {
            return Ok((rebound, left));
        };
        after = last;
        for tenant_id in tenants {
            match rebind_envelope(pool, kms, table, tenant_id).await {
                Ok(true) => rebound += 1,
                Ok(false) => left += 1,
                Err(e) => {
                    tracing::warn!(%tenant_id, table = table.name(), error = %e, "S-DBAD: a wrapped key left unbound");
                    left += 1;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_envelope_tables_wrap_with_an_hmac_key() {
        // Le type doit etre celui que `tenants.rs` et `whitelist_integrity`
        // creent, sinon la cle provisionnee ici n'est pas celle que le reste du
        // produit va chercher - et l'echec ressemble a une cle absente.
        assert_eq!(EnvelopeTable::AuditChain.key_type(), KeyType::HmacSha256);
        assert_eq!(EnvelopeTable::WhitelistMac.key_type(), KeyType::HmacSha256);
    }

    /// S-AUDARCH: a row names one of its tenant's own wrapping keys, or it
    /// is not opened.
    #[test]
    fn a_row_naming_another_tenants_key_is_not_its_own() {
        let t = Uuid::from_u128(0x1111_1111_0000_4000_8000_0000_0000_0001);
        let other = Uuid::from_u128(0x2222_2222_0000_4000_8000_0000_0000_0002);
        let chain = EnvelopeTable::AuditChain;
        assert!(names_own_key(chain, t, Some("eu-west-gra"), "T_11111111_HMAC"));
        assert!(names_own_key(chain, t, Some("eu-west-gra"), "T_eu-west-gra_11111111_HMAC"));
        assert!(names_own_key(chain, t, Some("eu-west-gra"), "T_EU-WEST-GRA_11111111_HMAC"));
        assert!(!names_own_key(chain, t, None, "T_eu-west-gra_11111111_HMAC"), "no region, no regional name");
        assert!(!names_own_key(chain, t, Some("eu-west-gra"), "T_eu-west-gra_22222222_HMAC"));
        assert!(!names_own_key(chain, t, Some("eu-west-gra"), KeyRef::audit_hmac(other).as_str()));
        assert!(!names_own_key(chain, t, Some("eu-west-gra"), "T_eu-west-gra_11111111_ENC"));
        assert!(!names_own_key(chain, t, Some("eu-west-gra"), "T_eu-west-gra_11111111_WLMAC"));
        assert!(!names_own_key(chain, t, Some("eu-west-gra"), "T_eu-west-sbg_11111111_HMAC"));
        let wl = EnvelopeTable::WhitelistMac;
        assert!(names_own_key(wl, t, Some("eu-west-gra"), "T_eu-west-gra_11111111_WLMAC"));
        assert!(!names_own_key(wl, t, Some("eu-west-gra"), "T_eu-west-gra_11111111_HMAC"));
    }

    #[test]
    fn the_table_names_are_constants_and_the_two_tables_differ() {
        assert_eq!(EnvelopeTable::AuditChain.name(), "audit_chain_keys");
        assert_eq!(EnvelopeTable::WhitelistMac.name(), "whitelist_mac_keys");
        assert_ne!(
            EnvelopeTable::AuditChain.name(),
            EnvelopeTable::WhitelistMac.name()
        );
    }

    /// Les deux noms cibles se construisent depuis la région du tenant.
    ///
    /// Ce test est ici et pas seulement dans `tenant_region` parce que c'est ce
    /// module qui écrit le nom dans la base : s'il divergeait de ce que le
    /// service recalcule à la lecture, la clé serait enveloppée sous un nom que
    /// personne ne va chercher.
    #[test]
    fn the_targets_are_the_regional_forms() {
        let t = Uuid::from_u128(0);
        assert_eq!(
            KeyRef::audit_hmac_in(t, "eu-west-gra").as_str(),
            "T_eu-west-gra_00000000_HMAC"
        );
        assert_eq!(
            KeyRef::whitelist_hmac_in(t, "eu-west-gra").as_str(),
            "T_eu-west-gra_00000000_WLMAC"
        );
    }
}
