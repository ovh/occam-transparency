//! L'integrite d'une liste blanche d'enrolement - deux affirmations, deux auteurs.
//!
//! # Pourquoi ce module existe
//!
//! `mrenclave_whitelist.mrenclave` decide **quelle mesure a le droit de
//! s'enroler**. Jusqu'au 2026-09-21 la ligne etait stockee en 32 octets bruts
//! dans PostgreSQL, avec une contrainte de longueur et rien d'autre : ni MAC,
//! ni signature. `source` et `source_ref` - les colonnes ajoutees pour que
//! `build` cesse d'etre un mot qu'un operateur ecrit - etaient du `TEXT` non
//! authentifie a cote.
//!
//! `security-model.md` disait deja de l'empreinte de la liste blanche qu'elle
//! est « le controle qui lie », et c'est vrai. Ce qu'aucune page ne disait,
//! c'est que ce controle n'etait lui-meme protege par rien. Une ligne ajoutee
//! dans la base etait admise par le verificateur, fidelement, avec toutes les
//! autres verifications au vert.
//!
//! # Deux portes, parce qu'il y a deux auteurs
//!
//! Une ligne de liste blanche porte deux affirmations qui ne viennent pas de
//! la meme personne, et les confondre est ce qui rendrait une protection
//! unique trompeuse :
//!
//! | champ | qui l'affirme |
//! |---|---|
//! | `mrenclave` | le **client** - « j'approuve cette mesure » |
//! | `source = build` | **oCCAM** - « je l'ai calculee depuis ces artefacts avant que rien ne tourne » |
//! | `source_ref` | oCCAM - l'artefact d'ou elle sort |
//!
//! Le client ne peut pas signer `source = build` de facon sensee : c'est le
//! service qui a fait le calcul, par `POST /enclaves/mrenclaves/compute`. Et
//! oCCAM ne peut pas decider a la place du client quelle mesure il approuve.
//! D'ou deux mecanismes, et **pas** l'un en redondance de l'autre :
//!
//! ```text
//!   porte 1 - PROVENANCE, affirmee par oCCAM
//!     mac = HMAC-SHA256(k_tenant, DOMAIN_ROW ‖ row_message(...))
//!     k_tenant est scellee dans OKMS, le service la deroule pour calculer
//!     arrete : quiconque ecrit dans PostgreSQL sans la cle
//!     n'arrete pas : oCCAM, qui detient la cle
//!
//!   porte 2 - DECISION, affirmee par le client
//!     sig = ECDSA-P256(cle privee du tenant, DOMAIN_SET ‖ set_message(...))
//!     la cle privee ne quitte jamais la machine du client
//!     arrete : oCCAM ajoutant une mesure que le client n'a pas approuvee
//! ```
//!
//! La porte 2 est conditionnee par `tenants.require_signed_whitelist`.
//!
//! # Scheme 2: the root hash (2026-09-25, not built since 2026-09-25)
//!
//! `root_hash` is a third claim of oCCAM's: "the command line this measurement
//! covers names this dm-verity root hash", checked by
//! `POST /enclaves/mrenclaves/compute` against the `roothash=` token (see
//! [`crate::measured_root`]). A policy with `require_measured_root` relies on
//! it, so a column anyone who writes the table could fill in would be a way to
//! mark a weak image as root-verified. It is covered by gate 1:
//!
//! ```text
//!   scheme 1  HMAC(k, "occam/whitelist-row/hmac-sha256/v1\0" ‖ row_message)
//!   scheme 2  HMAC(k, "occam/whitelist-row/hmac-sha256/v2\0" ‖ row_message
//!                     ‖ 0x01 ‖ u32 BE len ‖ root_hash (lowercase hex))
//! ```
//!
//! Scheme 2 is written for a row with a root hash and for no other, so every
//! existing row, and every row written without one, is scheme 1 byte for byte.
//! [`verify_row`] refuses a root hash on a scheme-1 row and a scheme-2 row
//! without one before it computes any MAC.
//!
//! # Scheme 3: the measurement's length (2026-09-28, deployed that day)
//!
//! Schemes 1 and 2 MAC a 32-byte `mrenclave`, and a SEV-SNP or TDX
//! measurement is 48 bytes (`docs/architecture/measurement-length.md`).
//! Scheme 3 carries the length, and the root hash as an optional field:
//!
//! ```text
//!   scheme 3  HMAC(k, "occam/whitelist-row/hmac-sha256/v3\0"
//!                     ‖ tenant (16) ‖ len (0x20|0x30) ‖ mrenclave
//!                     ‖ opt source ‖ opt source_ref ‖ opt root_hash)
//!   opt       0x00 | 0x01 ‖ u32 BE len ‖ UTF-8 bytes
//! ```
//!
//! Every row written since is scheme 3, with or without a root hash
//! ([`authenticate_row`]). Schemes 1 and 2 still verify, and only for a
//! 32-byte value - the rows they were written for: a 48-byte value under
//! either is [`WhitelistIntegrityError::SchemeCoversNoSuchLength`], a
//! refusal, and never "unauthenticated, admitted with a warning".
//!
//! The set signature of gate 2 moved to v2 the same day
//! (`occam/whitelist-set/ecdsa-p256/v2\0`, entries `len ‖ digest`, sorted by
//! that encoding and deduplicated). A v1 set signature no longer verifies: a
//! signing tenant signs again.
//!
//! **Sur le tenant et non sur la policy**, et le premier jet s'etait trompe.
//! `require_split_secret` est sur la policy parce qu'un secret est libere
//! *sous* une policy. Une liste blanche est consultee a l'**enrolement**, ou
//! l'enclave n'a encore aucune policy : `is_whitelisted` ne connait que le
//! tenant. Un drapeau que le seul chemin qui s'en sert ne peut pas lire ne
//! sert a rien, et `policies.require_signed_whitelist` a vecu un jour sans
//! jamais etre relu.
//!
//! # Ce qu'aucune des deux portes ne fait
//!
//! **Empecher une suppression.** Un MAC par ligne et une signature d'ensemble
//! rendent impossible d'*ajouter* ou de *modifier* ; retirer une ligne reste
//! possible pour qui ecrit dans la base. La consequence est un refus
//! d'enrolement - un echec ferme - et la chaine d'audit enregistre la
//! suppression. C'est ecrit ici plutot que laisse a deviner.
//!
//! **Couvrir `created_at`.** Le MAC ne porte pas la date de creation, et c'est
//! delibere : aucune decision ne la consulte, et l'inclure obligerait
//! l'insertion a fournir elle-meme l'horodatage ou a ecrire deux fois. Un
//! attaquant qui antidate une ligne ne gagne rien qu'il n'ait deja.
//!
//! # Pourquoi ce n'est pas [`crate::audit_mac`]
//!
//! La construction est la meme - HMAC-SHA256 sous une cle scellee dans OKMS -
//! et le partage aurait ete tentant. Ce qui l'interdit est le **tag de
//! domaine** : il est constant dans `audit_mac`, et c'est precisement lui qui
//! empeche qu'un MAC calcule sur un message d'audit soit rejoue comme MAC de
//! liste blanche. Deux domaines veulent deux constantes. Un test de ce module
//! verifie que les deux tags different et qu'aucun MAC de l'un ne passe pour
//! l'autre.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{constant_time_eq, fill_random};
use crate::errors::KmsError;
use crate::measurement::Measurement;

/// Longueur d'un MAC de ligne, en octets.
pub const ROW_MAC_LEN: usize = 32;

/// Longueur de la cle HMAC d'une liste blanche, en octets.
pub const ROW_KEY_LEN: usize = 32;

/// Tag de domaine du MAC de ligne.
///
/// Distinct de celui de [`crate::audit_mac`], et le NUL final est dans le tag :
/// il empeche qu'un domaine soit prefixe d'un autre.
const DOMAIN_ROW: &[u8] = b"occam/whitelist-row/hmac-sha256/v1\0";

/// Domain of the scheme-2 row MAC, the one that also covers `root_hash`.
///
/// A domain of its own rather than scheme 1's with a longer message: a MAC of
/// one scheme must never pass for the other, whatever the two messages are,
/// and a separate tag says so without an injectivity argument across schemes.
const DOMAIN_ROW_V2: &[u8] = b"occam/whitelist-row/hmac-sha256/v2\0";

/// Domain of the scheme-3 row MAC (2026-09-28): the measurement with its
/// length, and the root hash as an optional field.
const DOMAIN_ROW_V3: &[u8] = b"occam/whitelist-row/hmac-sha256/v3\0";

/// Tag de domaine de la signature d'ensemble, v2 since 2026-09-28: entries
/// are `len ‖ digest`. The v1 tag (32-byte digests) is no longer accepted.
const DOMAIN_SET: &[u8] = b"occam/whitelist-set/ecdsa-p256/v2\0";

/// Ce qui peut mal se passer en verifiant l'integrite d'une liste blanche.
#[derive(Debug, thiserror::Error)]
pub enum WhitelistIntegrityError {
    /// La ligne ne porte aucun MAC, ou en porte un d'un schema inconnu.
    #[error("whitelist row carries no recomputable MAC (scheme {scheme})")]
    UnauthenticatedRow {
        /// Le code de schema lu dans la colonne.
        scheme: i16,
    },

    /// Le MAC stocke n'est pas celui du message.
    #[error("whitelist row MAC does not match the row")]
    RowMacMismatch,

    /// La cle publique du tenant n'est pas un point P-256 valide.
    #[error("tenant whitelist public key is not a valid P-256 point")]
    BadPublicKey,

    /// La signature n'est dans aucun encodage reconnu.
    #[error("whitelist set signature is in no recognised encoding")]
    BadSignatureEncoding,

    /// La signature ne verifie pas sous la cle du tenant.
    #[error("whitelist set signature does not verify under the tenant key")]
    SetSignatureMismatch,

    /// L'epoque signee n'est pas celle que la base porte.
    #[error("whitelist set signature is for epoch {signed}, the stored epoch is {stored}")]
    EpochMismatch {
        /// L'epoque que la signature couvre.
        signed: i64,
        /// L'epoque enregistree pour ce tenant.
        stored: i64,
    },

    /// The row's `root_hash` and its MAC scheme disagree: a root hash on a
    /// row whose scheme does not cover one, or a scheme-2 row with none.
    ///
    /// The first is the attack scheme 2 exists to stop - somebody who can
    /// write the table marking a weak image as root-verified - and it is a
    /// refusal, never "scheme 1, root hash ignored".
    #[error("whitelist row root_hash does not agree with its MAC scheme {scheme}")]
    RootHashSchemeMismatch {
        /// The scheme code read from the column.
        scheme: i16,
    },

    /// The row's MAC scheme cannot express a measurement of this length:
    /// schemes 1 and 2 cover 32 bytes only. A refusal - such a row was never
    /// written by oCCAM (the column held 32 bytes until 2026-09-28) - and not
    /// [`Self::UnauthenticatedRow`], which a caller may admit with a warning.
    #[error("whitelist row MAC scheme {scheme} does not cover a {len}-byte measurement")]
    SchemeCoversNoSuchLength {
        /// The scheme code read from the column.
        scheme: i16,
        /// The measurement's length, in bytes.
        len: usize,
    },
}

/// Le schema du MAC d'une ligne, tel qu'il est stocke.
///
/// `Unauthenticated` vaut 0 et n'est pas une valeur qu'une ecriture produit :
/// c'est ce que portent les lignes anterieures a ce module. Elles sont
/// signalees comme non verifiables et ne sont jamais rapportees comme
/// verifiees - meme regle que `audit_log`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowMacScheme {
    /// Aucune authentification : la ligne precede ce module.
    Unauthenticated,
    /// HMAC-SHA256 sous la cle de liste blanche du tenant.
    HmacSha256V1,
    /// HMAC-SHA256 under the same key, over scheme 1's fields **and**
    /// `root_hash`, under [`DOMAIN_ROW_V2`]. Written since 2026-09-25 for a
    /// row whose image was registered with a verified `roothash=` token, and
    /// for no other: a row without a root hash keeps scheme 1, byte for byte
    /// what it was, so no existing row and no older build is affected.
    ///
    /// An older build reads code 2 as unknown ([`Self::from_i16`] answers
    /// `None`) and treats the row as unauthenticated - admitted with a warning
    /// at enrolment, refused under `OCCAM_REQUIRE_AUTHENTICATED_WHITELIST`.
    ///
    /// No longer written since 2026-09-28; still verified, for 32-byte rows.
    HmacSha256V2,
    /// HMAC-SHA256 under [`DOMAIN_ROW_V3`], over the measurement **with its
    /// length** and the root hash as an optional field (2026-09-28). Every
    /// row written since is scheme 3, whatever its length, with or without a
    /// root hash. An older build reads code 3 as unknown.
    LengthPrefixed,
}

impl RowMacScheme {
    /// Le code stocke en base.
    #[must_use]
    pub const fn as_i16(self) -> i16 {
        match self {
            Self::Unauthenticated => 0,
            Self::HmacSha256V1 => 1,
            Self::HmacSha256V2 => 2,
            Self::LengthPrefixed => 3,
        }
    }

    /// The scheme a writer uses for a row: [`Self::LengthPrefixed`], with or
    /// without a root hash, since 2026-09-28.
    ///
    /// Kept with its argument so that no caller has to change and the choice
    /// stays in one place. Until 2026-09-28 it answered 2 for a root hash and
    /// 1 otherwise.
    #[must_use]
    pub const fn for_root_hash(root_hash: Option<&str>) -> Self {
        let _ = root_hash;
        Self::LengthPrefixed
    }

    /// Whether a MAC of this scheme can cover a measurement of `len` bytes:
    /// schemes 1 and 2 cover 32 bytes only, scheme 3 covers 32 and 48.
    #[must_use]
    pub const fn covers_length(self, len: usize) -> bool {
        match self {
            Self::Unauthenticated => false,
            Self::HmacSha256V1 | Self::HmacSha256V2 => len == 32,
            Self::LengthPrefixed => len == 32 || len == 48,
        }
    }

    /// Le schema d'un code stocke, ou `None` si ce build ne le connait pas.
    ///
    /// Un code inconnu n'est **pas** rabattu sur `Unauthenticated` : une
    /// version plus ancienne du service qui lirait des lignes ecrites par une
    /// plus recente doit s'en apercevoir, pas les traiter comme antiques.
    #[must_use]
    pub const fn from_i16(value: i16) -> Option<Self> {
        match value {
            0 => Some(Self::Unauthenticated),
            1 => Some(Self::HmacSha256V1),
            2 => Some(Self::HmacSha256V2),
            3 => Some(Self::LengthPrefixed),
            _ => None,
        }
    }

    /// Si une ligne de ce schema peut voir son MAC recalcule et compare.
    #[must_use]
    pub const fn is_recomputable(self) -> bool {
        matches!(self, Self::HmacSha256V1 | Self::HmacSha256V2 | Self::LengthPrefixed)
    }
}

/// La cle HMAC d'une liste blanche, une par tenant.
///
/// Scellee dans OKMS par [`crate::kms_envelope`] exactement comme la cle de
/// chaine d'audit : OKMS protege la cle, le service fait le calcul
/// deterministe avec elle.
pub struct WhitelistMacKey(Zeroizing<[u8; ROW_KEY_LEN]>);

impl std::fmt::Debug for WhitelistMacKey {
    /// Ne rend jamais la cle.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WhitelistMacKey(<redacted>)")
    }
}

impl WhitelistMacKey {
    /// Tire une cle neuve.
    ///
    /// # Errors
    ///
    /// [`KmsError::EncryptionFailed`] si le systeme ne rend pas d'entropie.
    pub fn generate() -> Result<Self, KmsError> {
        let mut key = Zeroizing::new([0u8; ROW_KEY_LEN]);
        fill_random(key.as_mut_slice()).map_err(|_| {
            KmsError::EncryptionFailed(Box::new(std::io::Error::other(
                "no entropy available for a whitelist MAC key",
            )))
        })?;
        Ok(Self(key))
    }

    /// Relit une cle deroulee depuis OKMS.
    ///
    /// # Errors
    ///
    /// [`KmsError::DecryptionFailed`] si le blob n'a pas [`ROW_KEY_LEN`]
    /// octets. Une cle de la mauvaise longueur n'est pas tronquee ni
    /// completee : un MAC calcule sous une cle reconstruite de travers est un
    /// MAC faux, ce qui est pire qu'une erreur par exactement ce qui separe
    /// une mauvaise reponse silencieuse d'une bruyante.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, KmsError> {
        let key: [u8; ROW_KEY_LEN] = bytes.try_into().map_err(|_| {
            KmsError::DecryptionFailed(Box::new(std::io::Error::other(
                "whitelist MAC key has the wrong length",
            )))
        })?;
        Ok(Self(Zeroizing::new(key)))
    }

    /// Les octets a confier a OKMS pour scellement, et rien d'autre.
    #[must_use]
    pub fn expose_for_wrapping(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// `HMAC-SHA256(cle, DOMAIN_ROW ‖ message)` - 32 octets, deterministe.
    ///
    /// # Panics
    ///
    /// Non. `new_from_slice` est faillible dans le trait parce que HMAC est
    /// generique sur la longueur de cle et n'en refuse aucune ; celle-ci fait
    /// toujours [`ROW_KEY_LEN`] octets.
    #[must_use]
    pub fn mac(&self, message: &[u8]) -> [u8; ROW_MAC_LEN] {
        self.mac_under(DOMAIN_ROW, message)
    }

    /// `HMAC-SHA256(key, DOMAIN_ROW_V2 ‖ message)` - the scheme-2 MAC, over a
    /// [`row_message_v2`].
    #[must_use]
    pub fn mac_v2(&self, message: &[u8]) -> [u8; ROW_MAC_LEN] {
        self.mac_under(DOMAIN_ROW_V2, message)
    }

    /// `HMAC-SHA256(key, DOMAIN_ROW_V3 ‖ message)` - the scheme-3 MAC, over a
    /// [`row_message_v3`].
    #[must_use]
    pub fn mac_v3(&self, message: &[u8]) -> [u8; ROW_MAC_LEN] {
        self.mac_under(DOMAIN_ROW_V3, message)
    }

    /// The HMAC under one domain. Private: a caller names a scheme, never a
    /// domain, so a scheme-1 message cannot be MACed under scheme 2's tag.
    fn mac_under(&self, domain: &[u8], message: &[u8]) -> [u8; ROW_MAC_LEN] {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(self.0.as_slice())
            .expect("HMAC-SHA256 accepts a 32-byte key");
        mac.update(domain);
        mac.update(message);
        mac.finalize().into_bytes().into()
    }

    /// Si `mac` est bien le MAC de `message` sous cette cle.
    ///
    /// Temps constant, et longueur verifiee d'abord : une valeur stockee qui
    /// n'a pas [`ROW_MAC_LEN`] octets n'est pas un MAC de ce schema et est
    /// refusee plutot que comparee a une troncature.
    #[must_use]
    pub fn matches(&self, message: &[u8], mac: &[u8]) -> bool {
        if mac.len() != ROW_MAC_LEN {
            return false;
        }
        constant_time_eq(&self.mac(message), mac)
    }

    /// [`Self::matches`] for scheme 2: constant time, length checked first.
    #[must_use]
    pub fn matches_v2(&self, message: &[u8], mac: &[u8]) -> bool {
        if mac.len() != ROW_MAC_LEN {
            return false;
        }
        constant_time_eq(&self.mac_v2(message), mac)
    }

    /// [`Self::matches`] for scheme 3: constant time, length checked first.
    #[must_use]
    pub fn matches_v3(&self, message: &[u8], mac: &[u8]) -> bool {
        if mac.len() != ROW_MAC_LEN {
            return false;
        }
        constant_time_eq(&self.mac_v3(message), mac)
    }
}

/// Le message qu'un MAC de ligne couvre.
///
/// **Encodage injectif.** Chaque champ de longueur variable est precede de sa
/// longueur sur 4 octets gros-boutiste, pour que deux lignes differentes ne
/// puissent pas produire le meme message. Sans cela `source="ab"` /
/// `source_ref="c"` et `source="a"` / `source_ref="bc"` se concatenent
/// identiquement, et un MAC vaut alors pour les deux.
///
/// `None` et la chaine vide sont **distincts** : une colonne absente n'est pas
/// une colonne vide, et `source` a NULL veut dire « personne n'a enregistre la
/// provenance » la ou `''` voudrait dire quelque chose d'autre.
#[must_use]
pub fn row_message(
    tenant_id: Uuid,
    mrenclave: &[u8; 32],
    source: Option<&str>,
    source_ref: Option<&str>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + 32 + 2 * 5 + 64);
    out.extend_from_slice(tenant_id.as_bytes());
    out.extend_from_slice(mrenclave);
    push_opt_str(&mut out, source);
    push_opt_str(&mut out, source_ref);
    out
}

/// The message a scheme-2 MAC covers: scheme 1's, then the root hash.
///
/// `row_message(...) ‖ 0x01 ‖ u32 BE len ‖ root_hash`, the same optional-string
/// encoding as `source` and `source_ref`, so the boundary between
/// `source_ref` and the root hash cannot be moved. The root hash is always
/// present in this scheme - a row without one is written under scheme 1 - and
/// it is the lowercase hex the column stores, not its 32 decoded bytes, so
/// that what is MACed is exactly what is read back.
#[must_use]
pub fn row_message_v2(
    tenant_id: Uuid,
    mrenclave: &[u8; 32],
    source: Option<&str>,
    source_ref: Option<&str>,
    root_hash: &str,
) -> Vec<u8> {
    let mut out = row_message(tenant_id, mrenclave, source, source_ref);
    push_opt_str(&mut out, Some(root_hash));
    out
}

/// The message a scheme-3 MAC covers (2026-09-28).
///
/// `tenant (16) ‖ len ‖ mrenclave ‖ opt source ‖ opt source_ref ‖ opt
/// root_hash`, where `len ‖ mrenclave` is [`Measurement::encode_into`] and
/// each `opt` is the optional-string encoding of [`row_message`]. The root
/// hash is the lowercase hex the column stores. Absent and empty stay
/// distinct, and no field boundary can be moved.
#[must_use]
pub fn row_message_v3(
    tenant_id: Uuid,
    mrenclave: &Measurement,
    source: Option<&str>,
    source_ref: Option<&str>,
    root_hash: Option<&str>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + 1 + mrenclave.len() + 3 * 5 + 128);
    out.extend_from_slice(tenant_id.as_bytes());
    mrenclave.encode_into(&mut out);
    push_opt_str(&mut out, source);
    push_opt_str(&mut out, source_ref);
    push_opt_str(&mut out, root_hash);
    out
}

/// The scheme and MAC a writer stores for a row.
///
/// The one function every writer of `mrenclave_whitelist` calls, and the
/// counterpart of [`verify_row`]. Since 2026-09-28 it always writes scheme 3
/// ([`RowMacScheme::LengthPrefixed`]), for a 32-byte and a 48-byte
/// measurement alike, and covers the root hash whenever the row records one.
#[must_use]
pub fn authenticate_row(
    key: &WhitelistMacKey,
    tenant_id: Uuid,
    mrenclave: &Measurement,
    source: Option<&str>,
    source_ref: Option<&str>,
    root_hash: Option<&str>,
) -> (RowMacScheme, [u8; ROW_MAC_LEN]) {
    let scheme = RowMacScheme::for_root_hash(root_hash);
    let mac = key.mac_v3(&row_message_v3(tenant_id, mrenclave, source, source_ref, root_hash));
    (scheme, mac)
}

/// Un champ textuel optionnel : un octet de presence, puis longueur et octets.
fn push_opt_str(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        None => out.push(0u8),
        Some(s) => {
            out.push(1u8);
            let len = u32::try_from(s.len()).unwrap_or(u32::MAX);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(s.as_bytes());
        }
    }
}

/// Le message qu'une signature d'ensemble couvre.
///
/// `tenant (16) ‖ epoch (i64 BE) ‖ count (u32 BE) ‖ (len ‖ digest)*` - v2,
/// since 2026-09-28: each measurement is written by
/// [`Measurement::encode_into`], so a 32-byte and a 48-byte digest cannot be
/// confused.
///
/// Les mesures sont **triees et dedupliquees**, pour que le meme ensemble
/// s'encode toujours pareil quel que soit l'ordre dans lequel il a ete fourni
/// ou relu de la base. Une signature porte donc sur un ensemble, pas sur une
/// liste. The order is that of the encoding (length byte first), which is
/// [`Measurement`]'s `Ord`.
///
/// `epoch` est strictement croissant et fait partie du message. Sans lui, un
/// ensemble signe plus ancien - contenant une mesure depuis retiree - se
/// rejoue tel quel.
#[must_use]
pub fn set_message(tenant_id: Uuid, epoch: i64, measurements: &[Measurement]) -> Vec<u8> {
    let mut sorted: Vec<&Measurement> = measurements.iter().collect();
    sorted.sort_unstable();
    sorted.dedup();

    let body: usize = sorted.iter().map(|m| 1 + m.len()).sum();
    let mut out = Vec::with_capacity(16 + 8 + 4 + body);
    out.extend_from_slice(tenant_id.as_bytes());
    out.extend_from_slice(&epoch.to_be_bytes());
    let count = u32::try_from(sorted.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&count.to_be_bytes());
    for m in sorted {
        m.encode_into(&mut out);
    }
    out
}

/// Verifie la signature d'un ensemble sous la cle publique du tenant.
///
/// `public_key` est un point P-256 au format SEC1 non compresse (65 octets,
/// `0x04 ‖ X ‖ Y`) - la meme forme que le reste de ce produit manipule.
/// `signature` est acceptee en brut 64 octets (`r ‖ s`) **ou** en DER : les
/// outils clients ne produisent pas tous le meme encodage, et refuser l'un des
/// deux serait un piege sans contrepartie de securite.
///
/// Le domaine est prefixe ici et pas par l'appelant, pour que la signature ne
/// puisse pas etre calculee sur autre chose que ce que ce module definit.
///
/// # Errors
///
/// [`WhitelistIntegrityError::BadPublicKey`] si la cle n'est pas un point
/// valide, [`WhitelistIntegrityError::BadSignatureEncoding`] si la signature
/// n'est ni brute ni DER, [`WhitelistIntegrityError::SetSignatureMismatch`] si
/// elle ne verifie pas.
pub fn verify_set_signature(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), WhitelistIntegrityError> {
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::{Signature, VerifyingKey};

    let key = VerifyingKey::from_sec1_bytes(public_key)
        .map_err(|_| WhitelistIntegrityError::BadPublicKey)?;

    let sig = Signature::from_slice(signature)
        .or_else(|_| Signature::from_der(signature))
        .map_err(|_| WhitelistIntegrityError::BadSignatureEncoding)?;

    let mut signed = Vec::with_capacity(DOMAIN_SET.len() + message.len());
    signed.extend_from_slice(DOMAIN_SET);
    signed.extend_from_slice(message);

    key.verify(&signed, &sig)
        .map_err(|_| WhitelistIntegrityError::SetSignatureMismatch)
}

/// [`verify_set_signature`] over [`set_message`] of these measurements: the
/// tenant's v2 signature over the set `measurements`, at `epoch`.
///
/// # Errors
///
/// As [`verify_set_signature`].
pub fn verify_measurement_set(
    public_key: &[u8],
    tenant_id: Uuid,
    epoch: i64,
    measurements: &[Measurement],
    signature: &[u8],
) -> Result<(), WhitelistIntegrityError> {
    verify_set_signature(public_key, &set_message(tenant_id, epoch, measurements), signature)
}

/// Tag de domaine d'une rotation de cle publique.
const DOMAIN_KEYROT: &[u8] = b"occam/whitelist-keyrot/ecdsa-p256/v1\0";

/// Le message qu'une rotation de cle publique couvre.
///
/// **C'est la moitie qui fait tenir la porte 2.** Sans continuite, oCCAM
/// remplace `tenants.whitelist_pubkey` par une cle qu'il detient, signe
/// n'importe quel ensemble, et la propriete s'evapore sans qu'aucune
/// verification ne tombe. Une rotation doit donc etre signee par la cle
/// **sortante** : seul celui qui detient la cle actuelle peut nommer la
/// suivante.
///
/// Le message porte les deux cles et une **epoque de cle** strictement
/// croissante. Les deux cles lient la rotation a un predecesseur precis ;
/// l'epoque empeche de rejouer une rotation passee pour revenir a une cle
/// que le client n'utilise plus - un retour en arriere est une attaque, et
/// « la cle a deja change depuis » n'est pas une defense qu'un message sans
/// compteur peut offrir.
///
/// La premiere inscription ne signe rien : il n'y a pas de cle sortante. Cela
/// veut dire que la confiance initiale est celle du canal - un administrateur
/// authentifie - et c'est ecrit ici plutot que laisse a supposer. Ce qui est
/// gagne ensuite est la **continuite** : apres cette inscription, oCCAM ne
/// peut plus changer la cle seul.
#[must_use]
pub fn key_rotation_signing_input(
    tenant_id: Uuid,
    key_epoch: i64,
    outgoing_public_key: &[u8],
    incoming_public_key: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(DOMAIN_KEYROT.len() + 16 + 8 + 2 * 70);
    out.extend_from_slice(DOMAIN_KEYROT);
    out.extend_from_slice(tenant_id.as_bytes());
    out.extend_from_slice(&key_epoch.to_be_bytes());
    // Longueurs explicites : deux points SEC1 concatenes sans elles laisseraient
    // deplacer la frontiere entre eux, comme pour `row_message`.
    let n = u32::try_from(outgoing_public_key.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(outgoing_public_key);
    let m = u32::try_from(incoming_public_key.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&m.to_be_bytes());
    out.extend_from_slice(incoming_public_key);
    out
}

/// Verifie qu'une rotation est autorisee par la cle sortante.
///
/// # Errors
///
/// [`WhitelistIntegrityError::BadPublicKey`] si l'une des deux cles n'est pas
/// un point P-256 valide, [`WhitelistIntegrityError::BadSignatureEncoding`] si
/// la signature n'est ni brute ni DER,
/// [`WhitelistIntegrityError::SetSignatureMismatch`] si elle ne verifie pas
/// sous la cle sortante.
pub fn verify_key_rotation(
    outgoing_public_key: &[u8],
    incoming_public_key: &[u8],
    tenant_id: Uuid,
    key_epoch: i64,
    signature: &[u8],
) -> Result<(), WhitelistIntegrityError> {
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::{Signature, VerifyingKey};

    // La cle entrante est validee AVANT toute verification : installer un
    // point invalide serait installer une cle sous laquelle rien ne pourra
    // jamais verifier, donc un deni de service permanent signe correctement.
    VerifyingKey::from_sec1_bytes(incoming_public_key)
        .map_err(|_| WhitelistIntegrityError::BadPublicKey)?;

    let outgoing = VerifyingKey::from_sec1_bytes(outgoing_public_key)
        .map_err(|_| WhitelistIntegrityError::BadPublicKey)?;

    let sig = Signature::from_slice(signature)
        .or_else(|_| Signature::from_der(signature))
        .map_err(|_| WhitelistIntegrityError::BadSignatureEncoding)?;

    let message = key_rotation_signing_input(
        tenant_id,
        key_epoch,
        outgoing_public_key,
        incoming_public_key,
    );

    outgoing
        .verify(&message, &sig)
        .map_err(|_| WhitelistIntegrityError::SetSignatureMismatch)
}

/// Les octets qu'un outil client doit signer, domaine compris.
///
/// Expose parce que `tools/sign-whitelist.py` est une reimplementation
/// deliberement separee - la signature doit se faire sur une machine que ce
/// service ne touche pas - et que les deux moities doivent s'accorder sur des
/// octets, pas sur une description.
#[must_use]
pub fn set_signing_input(tenant_id: Uuid, epoch: i64, measurements: &[Measurement]) -> Vec<u8> {
    let message = set_message(tenant_id, epoch, measurements);
    let mut signed = Vec::with_capacity(DOMAIN_SET.len() + message.len());
    signed.extend_from_slice(DOMAIN_SET);
    signed.extend_from_slice(&message);
    signed
}

/// Recupere la cle HMAC de liste blanche d'un tenant, en la creant au besoin.
///
/// Une seule implementation, parce que **les deux bouts doivent tomber sur la
/// meme cle** : `api-gw` calcule le MAC a l'ecriture, `enrollment-svc` le
/// verifie a l'enrolement, et deux fonctions qui derivent la cle chacune de
/// leur cote sont exactement la facon dont ce depot a deja ecrit ses pires
/// defauts.
///
/// La course entre replicas est traitee et non supposee absente :
/// `ON CONFLICT DO NOTHING` puis **relecture**. `DO NOTHING` ne dit pas
/// laquelle des deux branches a eu lieu, et la cle fraichement tiree est la
/// mauvaise si elle a perdu - auquel cas tous les MAC ecrits ensuite seraient
/// invalides pour l'autre replica.
///
/// # Errors
///
/// [`KmsError::Internal`] si la base est injoignable,
/// [`KmsError::EncryptionFailed`] si OKMS refuse de sceller,
/// [`KmsError::DecryptionFailed`] si le blob stocke ne s'ouvre pas ou n'a pas
/// la bonne longueur.
pub async fn load_or_create_key<K: crate::kms_client::KmsClient + ?Sized>(
    pool: &sqlx::PgPool,
    kms: &K,
    tenant_id: Uuid,
) -> Result<WhitelistMacKey, KmsError> {
    const SELECT_KEY: &str =
        "SELECT wrapped_key, key_ref FROM whitelist_mac_keys WHERE tenant_id = $1";

    // Journalise sur place plutot que de compter sur l'appelant. `KmsError`
    // n'a pas de variante « base de donnees », et son `Internal` s'affiche
    // « Internal KMS error » - ce qui a masque un `permission denied for table
    // whitelist_mac_keys` le 2026-09-21 et coute un aller-retour complet a
    // chercher dans le KMS une panne qui etait dans PostgreSQL. Une erreur
    // dont le texte n'atteint aucun journal est une erreur qu'il faut
    // reproduire pour lire.
    let db = |e: sqlx::Error| {
        tracing::error!(
            tenant_id = %tenant_id,
            error = %e,
            "whitelist MAC key store: the DATABASE refused, not the KMS"
        );
        KmsError::Internal(anyhow::anyhow!("whitelist MAC key store: {e}"))
    };

    // Amener la cle au nom regional AVANT de la lire. Cette cle enveloppe une
    // cle de MAC que le service ouvre et emploie localement, donc changer le
    // nom OKMS laisse la cle interieure identique : aucun MAC de liste blanche
    // n'est recalcule, aucune ligne ne devient invalide. C'est pourquoi la
    // migration peut se faire ici, en passant, plutot que dans une operation.
    //
    // Rend `Ok(None)` si c'est deja fait ou s'il n'y a pas encore de cle, donc
    // le cout habituel est une lecture de region et rien d'autre. Un echec
    // n'interrompt pas : la cle reste ouvrable sous son ancien nom, et refuser
    // un enrolement parce qu'un renommage cosmetique n'a pas abouti serait un
    // mauvais echange.
    if let Some(region) = tenant_region(pool, tenant_id).await.map_err(db)? {
        let target = crate::types::KeyRef::whitelist_hmac_in(tenant_id, &region);
        match crate::tenant_key_migration::rekey_envelope(
            pool,
            kms,
            crate::tenant_key_migration::EnvelopeTable::WhitelistMac,
            tenant_id,
            &target,
        )
        .await
        {
            Ok(Some(done)) => tracing::info!(
                from = %done.from, to = %done.to,
                "whitelist MAC key re-sealed under its regional name; no MAC was recomputed"
            ),
            Ok(None) => {}
            Err(e) => tracing::warn!(
                tenant_id = %tenant_id, error = %e,
                "whitelist MAC key could not be re-sealed; it stays readable under its current name"
            ),
        }
    }

    // Le `key_ref` STOCKE fait foi, il n'est pas recalcule : une cle scellee
    // sous un nom que ce build ne produirait plus doit continuer a s'ouvrir.
    if let Some((wrapped, stored_ref)) = sqlx::query_as::<_, (Vec<u8>, String)>(SELECT_KEY)
        .bind(tenant_id)
        .fetch_optional(pool)
        .await
        .map_err(db)?
    {
        // Enregistrer AUSSI sur ce chemin. La premiere version ne le faisait
        // que dans la branche de creation, donc un tenant dont la cle existait
        // deja - c'est-a-dire tous ceux qui comptent - sortait par ce retour
        // et n'entrait jamais dans l'inventaire. Signale depuis l'UI le
        // 2026-09-22 : « je ne vois toujours que 7 clefs sur 9 ».
        //
        // `ON CONFLICT DO NOTHING`, donc l'appel repete ne coute qu'une
        // ecriture sans effet, et l'inventaire se repare de lui-meme au
        // premier enrolement plutot que d'attendre une intervention.
        register_in_inventory(pool, tenant_id, &stored_ref).await;

        let stored_ref = crate::types::KeyRef::from_name(stored_ref);
        // Bound to its column and the tenant's row (S-DBAD).
        let opened = crate::column_binding::open(
            kms,
            &stored_ref,
            crate::column_binding::WHITELIST_MAC_KEYS_WRAPPED_KEY,
            &[crate::column_binding::Field::Uuid(tenant_id)],
            &wrapped,
        )
        .await?;
        return WhitelistMacKey::from_slice(opened.as_bytes());
    }

    // Une cle neuve nait directement au nom regional. La forme sans region
    // reste le repli quand le tenant n'a pas de ligne - mieux vaut une cle
    // sous l'ancien nom qu'une cle sous un nom invente a partir d'une region
    // par defaut, que personne n'irait rechercher.
    // A failed read stops here (Fable audit of 2026-11-01): read as "no
    // region" it created the key under the historic name during an outage.
    let key_ref = tenant_region(pool, tenant_id).await.map_err(db)?.map_or_else(
        || crate::types::KeyRef::whitelist_hmac(tenant_id),
        |region| crate::types::KeyRef::whitelist_hmac_in(tenant_id, &region),
    );

    // Provisionner AVANT de sceller. `encrypt` ne cree rien dans OKMS - il
    // repond `KeyNotFound` - et c'est exactement ce qui a fait echouer le
    // premier enregistrement contre un deploiement vivant, le 2026-09-21 :
    // l'ecriture a refuse proprement plutot que d'ecrire une ligne sans MAC,
    // mais elle a refuse toujours.
    //
    // `create_key` est idempotent : `Ok(false)` si la cle est deja la. C'est
    // ce qui permet a cette fonction de servir les tenants **deja crees**, qui
    // n'ont jamais eu de cle de liste blanche - et ils sont la raison pour
    // laquelle la cle est provisionnee ici plutot qu'a la creation du tenant.
    // Les deux listes de `tenants.rs` et `enrollment.rs` couvrent les tenants
    // a venir ; celle-ci couvre ceux qui existent.
    kms.create_key(&key_ref, crate::types::KeyType::HmacSha256)
        .await?;

    register_in_inventory(pool, tenant_id, key_ref.as_str()).await;

    let fresh = WhitelistMacKey::generate()?;
    let wrapped = crate::column_binding::seal(
        kms,
        &key_ref,
        crate::column_binding::WHITELIST_MAC_KEYS_WRAPPED_KEY,
        &[crate::column_binding::Field::Uuid(tenant_id)],
        fresh.expose_for_wrapping(),
    )
    .await?;

    sqlx::query(
        "INSERT INTO whitelist_mac_keys (tenant_id, key_ref, wrapped_key) VALUES ($1, $2, $3) ON CONFLICT (tenant_id) DO NOTHING",
    )
    .bind(tenant_id)
    .bind(key_ref.as_str())
    .bind(wrapped.as_slice())
    .execute(pool)
    .await
    .map_err(db)?;

    // Relecture plutot que supposition : voir la note ci-dessus.
    let (stored, stored_ref): (Vec<u8>, String) = sqlx::query_as(SELECT_KEY)
        .bind(tenant_id)
        .fetch_one(pool)
        .await
        .map_err(db)?;

    let stored_ref = crate::types::KeyRef::from_name(stored_ref);
    let opened = crate::column_binding::open(
        kms,
        &stored_ref,
        crate::column_binding::WHITELIST_MAC_KEYS_WRAPPED_KEY,
        &[crate::column_binding::Field::Uuid(tenant_id)],
        &stored,
    )
    .await?;
    WhitelistMacKey::from_slice(opened.as_bytes())
}

/// La region d'origine d'un tenant, ou `None` s'il n'en a pas.
///
/// `None` fait garder la forme historique du nom plutot que d'en deviner une :
/// une cle scellee sous un nom construit avec une region par defaut serait
/// illisible pour tout ce qui la recherche, et l'echec n'apparaitrait qu'a la
/// lecture suivante.
async fn tenant_region(pool: &sqlx::PgPool, tenant_id: Uuid) -> Result<Option<String>, sqlx::Error> {
    crate::tenant_region::lookup(pool, tenant_id).await
}

/// Fait figurer la cle dans `kms_keys`, l'inventaire que le produit affiche.
///
/// Sans cela la cle existe dans OKMS, fonctionne, et **aucun inventaire ne la
/// voit** : l'ecran Keys du tableau de bord et `GET /kms/keys` listent cette
/// table et non OKMS. Une absence qui ne casse rien et rend une revue de clefs
/// fausse - le genre de defaut qu'on ne trouve qu'en comptant.
///
/// Ne rend rien et n'echoue jamais vers l'appelant : transformer un defaut de
/// visibilite en refus d'enrolement serait un mauvais echange. Les erreurs
/// partent au journal.
///
/// La region vient du tenant plutot que d'un parametre : la colonne est
/// `NOT NULL`, et l'ajouter en argument aurait fait porter a deux appelants une
/// valeur qu'ils n'ont pas.
///
/// Elle est desormais dans le NOM de la cle aussi - voir
/// [`crate::types::KeyRef::whitelist_hmac_in`] - ce qui n'etait pas vrai quand
/// ce commentaire a ete ecrit : il disait « le nom reste sans region », et c'est
/// devenu faux le 2026-09-22.
async fn register_in_inventory(pool: &sqlx::PgPool, tenant_id: Uuid, key_name: &str) {
    let region = match crate::tenant_region::lookup(pool, tenant_id).await {
        Ok(Some(region)) => region,
        Ok(None) => {
            tracing::warn!(
                tenant_id = %tenant_id,
                "whitelist MAC key not registered in kms_keys: the tenant has no row"
            );
            return;
        }
        Err(e) => {
            tracing::warn!(
                tenant_id = %tenant_id,
                error = %e,
                "whitelist MAC key not registered in kms_keys: the tenant's region could not be read"
            );
            return;
        }
    };

    if let Err(e) = sqlx::query(
        "INSERT INTO kms_keys (name, okms_type, scope, tenant_id, region, status) \
         VALUES ($1, 'oct', 'tenant', $2, $3, 'active') \
         ON CONFLICT (name) DO NOTHING",
    )
    .bind(key_name)
    .bind(tenant_id)
    .bind(&region)
    .execute(pool)
    .await
    {
        tracing::warn!(
            tenant_id = %tenant_id,
            error = %e,
            "whitelist MAC key not registered in kms_keys; it works but no inventory shows it"
        );
    }
}

/// Verifie la porte 1 sur une ligne relue de la base.
///
/// Rassemble en un endroit ce qu'un appelant ferait sinon en trois : lire le
/// schema, refuser ce qui n'est pas recalculable, comparer. Une ligne de
/// schema 0 - anterieure a ce module - ressort en
/// [`WhitelistIntegrityError::UnauthenticatedRow`] et **jamais** en succes :
/// c'est a l'appelant de decider s'il l'admet, et cette decision doit etre
/// visible dans son code plutot que cachee ici.
///
/// # Errors
///
/// [`WhitelistIntegrityError::UnauthenticatedRow`] si le schema stocke n'est
/// pas recalculable ou n'est pas connu de ce build,
/// [`WhitelistIntegrityError::SchemeCoversNoSuchLength`] for a 48-byte
/// measurement under scheme 1 or 2, which cover 32 bytes only,
/// [`WhitelistIntegrityError::RootHashSchemeMismatch`] when the row's
/// `root_hash` is not what its scheme says (a root hash on a scheme-1 row, or
/// none on a scheme-2 row; scheme 3 covers either),
/// [`WhitelistIntegrityError::RowMacMismatch`] si le MAC ne correspond pas.
pub fn verify_row(
    key: &WhitelistMacKey,
    tenant_id: Uuid,
    mrenclave: &Measurement,
    row: &StoredRow<'_>,
) -> Result<(), WhitelistIntegrityError> {
    let mac_scheme = row.mac_scheme;
    let Some(scheme) = RowMacScheme::from_i16(mac_scheme) else {
        return Err(WhitelistIntegrityError::UnauthenticatedRow { scheme: mac_scheme });
    };
    if !scheme.is_recomputable() {
        return Err(WhitelistIntegrityError::UnauthenticatedRow { scheme: mac_scheme });
    }

    let Some(mac) = row.mac else {
        // La contrainte `mrenclave_whitelist_mac_consistent` interdit ce cas
        // en base. S'il arrive, la contrainte a ete retiree ou contournee, et
        // c'est un refus et non une tolerance.
        return Err(WhitelistIntegrityError::UnauthenticatedRow { scheme: mac_scheme });
    };

    // The length before any MAC: schemes 1 and 2 were written for 32-byte
    // values, and a 48-byte value under either is no row oCCAM wrote.
    if !scheme.covers_length(mrenclave.len()) {
        return Err(WhitelistIntegrityError::SchemeCoversNoSuchLength {
            scheme: mac_scheme,
            len: mrenclave.len(),
        });
    }
    let legacy: Option<&[u8; 32]> = mrenclave.as_bytes().try_into().ok();

    // Scheme and root hash are checked together BEFORE any MAC: a root hash
    // written next to a scheme-1 MAC is covered by nothing, and ignoring it
    // would leave the column for anyone who writes the table to fill in.
    let matched = match (scheme, row.root_hash, legacy) {
        (RowMacScheme::HmacSha256V1, None, Some(m32)) => key.matches(
            &row_message(tenant_id, m32, row.source, row.source_ref),
            mac,
        ),
        (RowMacScheme::HmacSha256V2, Some(h), Some(m32)) => key.matches_v2(
            &row_message_v2(tenant_id, m32, row.source, row.source_ref, h),
            mac,
        ),
        (RowMacScheme::LengthPrefixed, h, _) => key.matches_v3(
            &row_message_v3(tenant_id, mrenclave, row.source, row.source_ref, h),
            mac,
        ),
        _ => {
            return Err(WhitelistIntegrityError::RootHashSchemeMismatch { scheme: mac_scheme });
        }
    };

    if matched {
        Ok(())
    } else {
        Err(WhitelistIntegrityError::RowMacMismatch)
    }
}

/// The columns of one `mrenclave_whitelist` row that gate 1 reads.
///
/// A struct rather than five more arguments to [`verify_row`]: two of them
/// are `Option<&str>` next to each other, and a caller passing them
/// positionally could swap `source_ref` and `root_hash` with nothing to
/// notice.
#[derive(Debug, Clone, Copy)]
pub struct StoredRow<'a> {
    /// `source`, NULL on rows that predate it.
    pub source: Option<&'a str>,
    /// `source_ref`.
    pub source_ref: Option<&'a str>,
    /// `root_hash`, NULL unless the image was registered with a verified
    /// `roothash=` token (scheme 2, or scheme 3 since 2026-09-28).
    pub root_hash: Option<&'a str>,
    /// `mac`, NULL under scheme 0.
    pub mac: Option<&'a [u8]>,
    /// `mac_scheme`, as stored.
    pub mac_scheme: i16,
}

/// Why [`load_established_root_hash`] could not answer.
#[derive(Debug, thiserror::Error)]
pub enum RootHashLookupError {
    /// PostgreSQL did not answer.
    #[error("the whitelist row could not be read: {0}")]
    Store(String),
    /// The tenant's whitelist MAC key could not be opened. The `KmsError`
    /// is kept (2026-10-05), so an OKMS outage can be told apart from a key
    /// refused: [`RootHashLookupError::is_kms_unavailable`].
    #[error("the whitelist MAC key is unavailable: {0}")]
    Key(KmsError),
    /// The row carries a root hash its MAC does not cover.
    #[error("the whitelist row does not verify under gate 1: {0}")]
    Integrity(WhitelistIntegrityError),
}

impl RootHashLookupError {
    /// Whether OKMS did not answer - a transient fault, not a verdict on
    /// the row. policy-engine answers it 503 rather than refusing a policy
    /// that requires a measured root (2026-10-05); every other variant
    /// stays a refusal.
    #[must_use]
    pub const fn is_kms_unavailable(&self) -> bool {
        matches!(self, Self::Key(KmsError::Unavailable))
    }
}

/// The root hash the tenant's whitelist row for `mrenclave` records, **only
/// if gate 1 covers it**.
///
/// `Ok(None)` when there is no row or the row records no root hash - read
/// without touching the MAC key, so a policy that requires a measured root
/// costs nothing more than one SELECT on the path where it refuses anyway.
/// `Ok(Some(hash))` only after the row's MAC verified over the hash - scheme 2
/// (32-byte rows written 2026-09-25 to 2026-09-27) or scheme 3, whose MAC
/// covers the root hash whenever the row records one.
///
/// The one reader the evaluator uses, for signed and unsigned policies alike.
///
/// # Errors
///
/// [`RootHashLookupError`], each a refusal for a policy that requires a
/// measured root.
pub async fn load_established_root_hash<K: crate::kms_client::KmsClient + ?Sized>(
    pool: &sqlx::PgPool,
    kms: &K,
    tenant_id: Uuid,
    mrenclave: &Measurement,
) -> Result<Option<String>, RootHashLookupError> {
    type Row = (Option<String>, Option<String>, Option<String>, Option<Vec<u8>>, i16);
    let row: Option<Row> = sqlx::query_as(
        "SELECT source, source_ref, root_hash, mac, mac_scheme FROM mrenclave_whitelist \
         WHERE tenant_id = $1 AND mrenclave = $2",
    )
    .bind(tenant_id)
    .bind(mrenclave.as_bytes())
    .fetch_optional(pool)
    .await
    .map_err(|e| RootHashLookupError::Store(e.to_string()))?;

    let Some((source, source_ref, root_hash, mac, mac_scheme)) = row else {
        return Ok(None);
    };
    let Some(root_hash) = root_hash else {
        return Ok(None);
    };

    let key = load_or_create_key(pool, kms, tenant_id)
        .await
        .map_err(RootHashLookupError::Key)?;
    verify_row(
        &key,
        tenant_id,
        mrenclave,
        &StoredRow {
            source: source.as_deref(),
            source_ref: source_ref.as_deref(),
            root_hash: Some(root_hash.as_str()),
            mac: mac.as_deref(),
            mac_scheme,
        },
    )
    .map_err(RootHashLookupError::Integrity)?;
    Ok(Some(root_hash))
}

#[cfg(test)]
mod tests {
    use super::*;

    const T1: Uuid = Uuid::from_u128(0x1111_1111_1111_1111_1111_1111_1111_1111);
    const T2: Uuid = Uuid::from_u128(0x2222_2222_2222_2222_2222_2222_2222_2222);

    fn key() -> WhitelistMacKey {
        WhitelistMacKey::from_slice(&[7u8; ROW_KEY_LEN]).expect("32 bytes")
    }

    // ── row_message : l'encodage est injectif ────────────────────────────

    #[test]
    fn the_field_boundary_cannot_be_moved() {
        // Le defaut classique d'une concatenation sans longueurs : ces deux
        // lignes different et se concatenent identiquement si on les colle.
        let a = row_message(T1, &[0u8; 32], Some("ab"), Some("c"));
        let b = row_message(T1, &[0u8; 32], Some("a"), Some("bc"));
        assert_ne!(a, b, "moving the boundary must change the message");
    }

    #[test]
    fn an_absent_field_is_not_an_empty_one() {
        let absent = row_message(T1, &[0u8; 32], None, None);
        let empty = row_message(T1, &[0u8; 32], Some(""), Some(""));
        assert_ne!(absent, empty, "NULL and '' are different provenance claims");
    }

    #[test]
    fn every_field_changes_the_message() {
        let base = row_message(T1, &[1u8; 32], Some("build"), Some("sha256:aa"));
        assert_ne!(base, row_message(T2, &[1u8; 32], Some("build"), Some("sha256:aa")));
        assert_ne!(base, row_message(T1, &[2u8; 32], Some("build"), Some("sha256:aa")));
        assert_ne!(base, row_message(T1, &[1u8; 32], Some("observed"), Some("sha256:aa")));
        assert_ne!(base, row_message(T1, &[1u8; 32], Some("build"), Some("sha256:bb")));
    }

    #[test]
    fn promoting_observed_to_build_changes_the_mac() {
        // La raison d'etre de la porte 1 : `source` est une affirmation
        // d'oCCAM, et la promouvoir dans la base doit cesser de passer.
        let k = key();
        let observed = k.mac(&row_message(T1, &[9u8; 32], Some("observed"), None));
        let built = k.mac(&row_message(T1, &[9u8; 32], Some("build"), None));
        assert_ne!(observed, built);
    }

    // ── le MAC ───────────────────────────────────────────────────────────

    #[test]
    fn a_mac_is_deterministic_and_thirty_two_bytes() {
        let k = key();
        let m = row_message(T1, &[3u8; 32], Some("build"), None);
        assert_eq!(k.mac(&m), k.mac(&m));
        assert_eq!(k.mac(&m).len(), ROW_MAC_LEN);
    }

    #[test]
    fn matches_accepts_its_own_mac_and_nothing_else() {
        let k = key();
        let m = row_message(T1, &[3u8; 32], Some("build"), None);
        let mac = k.mac(&m);
        assert!(k.matches(&m, &mac));
        assert!(!k.matches(&row_message(T1, &[4u8; 32], Some("build"), None), &mac));
    }

    #[test]
    fn a_mac_of_the_wrong_length_is_refused_rather_than_truncated() {
        let k = key();
        let m = row_message(T1, &[3u8; 32], None, None);
        let mac = k.mac(&m);
        assert!(!k.matches(&m, &mac[..31]));
        assert!(!k.matches(&m, &[]));
    }

    #[test]
    fn another_key_does_not_validate_this_mac() {
        let m = row_message(T1, &[3u8; 32], Some("build"), None);
        let mac = key().mac(&m);
        let other = WhitelistMacKey::from_slice(&[8u8; ROW_KEY_LEN]).expect("32 bytes");
        assert!(!other.matches(&m, &mac));
    }

    #[test]
    fn a_key_of_the_wrong_length_is_refused() {
        assert!(WhitelistMacKey::from_slice(&[0u8; 31]).is_err());
        assert!(WhitelistMacKey::from_slice(&[0u8; 33]).is_err());
        assert!(WhitelistMacKey::from_slice(&[0u8; ROW_KEY_LEN]).is_ok());
    }

    #[test]
    fn debug_does_not_leak_key_material() {
        let k = WhitelistMacKey::from_slice(&[0xAB; ROW_KEY_LEN]).expect("32 bytes");
        let shown = format!("{k:?}");
        assert!(!shown.contains("ab"), "{shown}");
        assert!(!shown.contains("171"), "{shown}");
    }

    #[test]
    fn a_generated_key_is_not_the_same_twice() {
        let a = WhitelistMacKey::generate().expect("entropy");
        let b = WhitelistMacKey::generate().expect("entropy");
        assert_ne!(a.expose_for_wrapping(), b.expose_for_wrapping());
    }

    // ── separation de domaine ────────────────────────────────────────────

    #[test]
    fn the_two_domains_differ_and_neither_prefixes_the_other() {
        assert_ne!(DOMAIN_ROW, DOMAIN_SET);
        assert!(!DOMAIN_ROW.starts_with(DOMAIN_SET));
        assert!(!DOMAIN_SET.starts_with(DOMAIN_ROW));
        assert_eq!(DOMAIN_ROW.last(), Some(&0u8), "the NUL is part of the tag");
        assert_eq!(DOMAIN_SET.last(), Some(&0u8));
    }

    #[test]
    fn an_audit_mac_is_not_a_whitelist_mac() {
        // La raison pour laquelle ce module ne reutilise pas `audit_mac` : les
        // deux constructions sont identiques et seul le domaine les separe.
        // Si ce test tombe, un MAC d'audit se rejoue comme MAC de ligne.
        let raw = [7u8; ROW_KEY_LEN];
        let message = b"the same bytes under both schemes";

        let whitelist = WhitelistMacKey::from_slice(&raw).expect("32 bytes").mac(message);
        let audit = crate::audit_mac::AuditChainKey::from_slice(&raw)
            .expect("32 bytes")
            .mac(message);

        assert_ne!(
            whitelist.as_slice(),
            audit.as_slice(),
            "one key, one message, two domains - the MACs must differ"
        );
    }

    // ── set_message (v2, 2026-09-28) ─────────────────────────────────────

    fn m32(b: u8) -> Measurement {
        Measurement::from([b; 32])
    }

    fn m48(b: u8) -> Measurement {
        Measurement::from([b; 48])
    }

    #[test]
    fn a_set_is_a_set_and_not_a_list() {
        let a = set_message(T1, 1, &[m32(1), m48(2), m32(3)]);
        let b = set_message(T1, 1, &[m32(3), m32(1), m48(2)]);
        assert_eq!(a, b, "order must not change the signed bytes");
    }

    #[test]
    fn a_duplicate_measurement_changes_nothing() {
        let once = set_message(T1, 1, &[m32(1), m48(2)]);
        let twice = set_message(T1, 1, &[m32(1), m48(2), m32(1), m48(2)]);
        assert_eq!(once, twice);
    }

    #[test]
    fn the_epoch_is_part_of_what_is_signed() {
        // Sans cela on rejoue un ensemble signe plus ancien, qui contenait une
        // mesure depuis retiree.
        assert_ne!(set_message(T1, 1, &[m48(1)]), set_message(T1, 2, &[m48(1)]));
    }

    #[test]
    fn a_set_signed_for_one_tenant_is_not_signed_for_another() {
        assert_ne!(set_message(T1, 1, &[m48(1)]), set_message(T2, 1, &[m48(1)]));
    }

    #[test]
    fn adding_or_removing_a_measurement_changes_the_message() {
        let two = set_message(T1, 1, &[m32(1), m48(2)]);
        assert_ne!(two, set_message(T1, 1, &[m32(1)]));
        assert_ne!(two, set_message(T1, 1, &[m32(1), m48(2), m48(3)]));
    }

    /// The decision of 2026-09-28: a 32-byte prefix is not the 48-byte
    /// measurement, in a signed set as anywhere else.
    #[test]
    fn a_prefix_does_not_sign_for_the_full_measurement() {
        assert_ne!(set_message(T1, 1, &[m32(0xAB)]), set_message(T1, 1, &[m48(0xAB)]));
    }

    #[test]
    fn an_empty_set_is_representable_and_distinct() {
        let empty = set_message(T1, 1, &[]);
        assert_ne!(empty, set_message(T1, 1, &[m32(0)]));
        assert_eq!(empty.len(), 16 + 8 + 4);
    }

    /// Le vecteur qui tient les deux moities ensemble, v2.
    ///
    /// `occam.tenant_signing` (SDK) reimplemente cet encodage - il doit
    /// tourner sur une machine que ce service ne touche pas, sans quoi la
    /// porte 2 ne prouve rien. The bytes below were computed on 2026-09-28 by a
    /// throwaway script using only `hashlib` and `struct`, written from
    /// `docs/architecture/measurement-length.md` and sharing no code with
    /// either half; `tests/test_tenant_signing.py` carries the same constant.
    ///
    /// Given out of order and chosen so that the order of the encoding
    /// (length first) differs from the order of the bytes: the 48-byte `0x01…`
    /// sorts AFTER the 32-byte `0x02…`.
    #[test]
    fn the_set_message_is_the_bytes_the_client_tool_signs() {
        let t = Uuid::from_u128(0x1111_1111_1111_1111_1111_1111_1111_1111);
        let msg = set_message(t, 7, &[m48(1), m32(2)]);
        assert_eq!(hex(&msg), KNOWN_SET_MESSAGE_V2_HEX);
        assert_eq!(msg.len(), 16 + 8 + 4 + 33 + 49);
        let input = set_signing_input(t, 7, &[m32(2), m48(1)]);
        assert_eq!(hex(&input), KNOWN_SET_SIGNING_INPUT_V2_HEX);
    }

    const KNOWN_SET_MESSAGE_V2_HEX: &str = concat!(
        "11111111111111111111111111111111", // tenant
        "0000000000000007",                 // epoch, i64 gros-boutiste
        "00000002",                         // count, u32 gros-boutiste
        "20",                               // 32 bytes
        "0202020202020202020202020202020202020202020202020202020202020202",
        "30",                               // 48 bytes
        "010101010101010101010101010101010101010101010101",
        "010101010101010101010101010101010101010101010101",
    );

    const KNOWN_SET_SIGNING_INPUT_V2_HEX: &str = "6f6363616d2f77686974656c6973742d7365742f65636473612d703235362f7632001111111111111111111111111111111100000000000000070000000220020202020202020202020202020202020202020202020202020202020202020230010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101";

    /// Meme accord pour la rotation, dont l'encodage est le plus facile a
    /// decaler : deux points de longueur variable l'un derriere l'autre.
    /// Unchanged on 2026-09-28: it carries keys, not measurements.
    #[test]
    fn the_rotation_message_is_the_bytes_the_client_tool_signs() {
        let t = Uuid::from_u128(0x1111_1111_1111_1111_1111_1111_1111_1111);
        let mut old_key = vec![0x04u8];
        old_key.extend_from_slice(&[0xAAu8; 64]);
        let mut new_key = vec![0x04u8];
        new_key.extend_from_slice(&[0xBBu8; 64]);

        let msg = key_rotation_signing_input(t, 5, &old_key, &new_key);

        assert!(msg.starts_with(DOMAIN_KEYROT));
        assert_eq!(msg.len(), 199, "domain + 16 + 8 + (4 + 65) * 2");
        let body = &msg[DOMAIN_KEYROT.len()..];
        assert_eq!(
            hex(&body[..32]),
            "1111111111111111111111111111111100000000000000050000004104aaaaaa"
        );
    }

    /// Hex minuscule, pour lire un vecteur dans un message d'echec.
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().fold(String::new(), |mut acc, b| {
            use std::fmt::Write as _;
            let _ = write!(acc, "{b:02x}");
            acc
        })
    }

    #[test]
    fn the_signing_input_is_the_message_behind_its_domain() {
        let msg = set_message(T1, 5, &[m48(1)]);
        let input = set_signing_input(T1, 5, &[m48(1)]);
        assert!(input.starts_with(DOMAIN_SET));
        assert_eq!(&input[DOMAIN_SET.len()..], &msg[..]);
        assert_eq!(DOMAIN_SET, b"occam/whitelist-set/ecdsa-p256/v2\0");
    }

    // ── la signature d'ensemble ──────────────────────────────────────────

    fn signing_pair() -> (p256::ecdsa::SigningKey, Vec<u8>) {
        use p256::ecdsa::SigningKey;
        let sk = SigningKey::from_bytes(&[0x4Au8; 32].into()).expect("a valid scalar");
        let pk = sk.verifying_key().to_sec1_point(false).as_bytes().to_vec();
        (sk, pk)
    }

    #[test]
    fn a_real_signature_verifies_in_both_encodings() {
        use p256::ecdsa::signature::Signer;
        let (sk, pk) = signing_pair();
        let set = [m32(1), m48(2)];
        let input = set_signing_input(T1, 3, &set);
        let message = set_message(T1, 3, &set);

        let sig: p256::ecdsa::Signature = sk.sign(&input);
        assert!(verify_set_signature(&pk, &message, &sig.to_bytes()).is_ok(), "raw r‖s");
        assert!(
            verify_set_signature(&pk, &message, sig.to_der().as_bytes()).is_ok(),
            "DER"
        );
        assert!(verify_measurement_set(&pk, T1, 3, &set, &sig.to_bytes()).is_ok());
        assert!(verify_measurement_set(&pk, T1, 3, &[m32(1)], &sig.to_bytes()).is_err());
    }

    /// v1 is no longer accepted (2026-09-28): a signature over the v1 domain
    /// and the v1 layout of the same 32-byte set does not verify.
    #[test]
    fn a_v1_set_signature_is_refused() {
        use p256::ecdsa::signature::Signer;
        let (sk, pk) = signing_pair();
        let mut v1 = b"occam/whitelist-set/ecdsa-p256/v1\0".to_vec();
        v1.extend_from_slice(T1.as_bytes());
        v1.extend_from_slice(&3i64.to_be_bytes());
        v1.extend_from_slice(&1u32.to_be_bytes());
        v1.extend_from_slice(&[1u8; 32]);
        let sig: p256::ecdsa::Signature = sk.sign(&v1);
        assert!(matches!(
            verify_measurement_set(&pk, T1, 3, &[m32(1)], &sig.to_bytes()),
            Err(WhitelistIntegrityError::SetSignatureMismatch)
        ));
    }

    #[test]
    fn a_signature_over_another_set_is_refused() {
        use p256::ecdsa::signature::Signer;
        let (sk, pk) = signing_pair();
        let sig: p256::ecdsa::Signature = sk.sign(&set_signing_input(T1, 3, &[m48(1)]));

        // La mesure que le client n'a pas approuvee.
        let forged = set_message(T1, 3, &[m48(1), m48(2)]);
        assert!(matches!(
            verify_set_signature(&pk, &forged, &sig.to_bytes()),
            Err(WhitelistIntegrityError::SetSignatureMismatch)
        ));
    }

    #[test]
    fn a_signature_from_another_key_is_refused() {
        use p256::ecdsa::signature::Signer;
        use p256::ecdsa::SigningKey;
        let (_, pk) = signing_pair();
        let other = SigningKey::from_bytes(&[0x5Bu8; 32].into()).expect("a valid scalar");
        let message = set_message(T1, 3, &[m48(1)]);
        let sig: p256::ecdsa::Signature = other.sign(&set_signing_input(T1, 3, &[m48(1)]));

        assert!(matches!(
            verify_set_signature(&pk, &message, &sig.to_bytes()),
            Err(WhitelistIntegrityError::SetSignatureMismatch)
        ));
    }

    #[test]
    fn a_signature_over_the_message_without_the_domain_is_refused() {
        // Le domaine est prefixe par ce module et non par l'appelant : une
        // signature calculee sur le message nu ne doit pas passer, sinon un
        // signataire peut etre amene a signer autre chose qui s'y reduit.
        use p256::ecdsa::signature::Signer;
        let (sk, pk) = signing_pair();
        let message = set_message(T1, 3, &[m48(1)]);
        let sig: p256::ecdsa::Signature = sk.sign(&message);

        assert!(verify_set_signature(&pk, &message, &sig.to_bytes()).is_err());
    }

    #[test]
    fn garbage_is_refused_before_any_curve_work() {
        let message = set_message(T1, 1, &[m48(1)]);
        assert!(matches!(
            verify_set_signature(b"not a point", &message, &[0u8; 64]),
            Err(WhitelistIntegrityError::BadPublicKey)
        ));

        let (_, pk) = signing_pair();
        assert!(matches!(
            verify_set_signature(&pk, &message, b"not a signature"),
            Err(WhitelistIntegrityError::BadSignatureEncoding)
        ));
    }

    // ── les codes de schema ──────────────────────────────────────────────

    #[test]
    fn scheme_codes_round_trip_and_unknown_stays_unknown() {
        for s in [
            RowMacScheme::Unauthenticated,
            RowMacScheme::HmacSha256V1,
            RowMacScheme::HmacSha256V2,
            RowMacScheme::LengthPrefixed,
        ] {
            assert_eq!(RowMacScheme::from_i16(s.as_i16()), Some(s));
        }
        assert_eq!(RowMacScheme::LengthPrefixed.as_i16(), 3);
        assert_eq!(RowMacScheme::from_i16(4), None, "a newer scheme is not silently old");
        assert_eq!(RowMacScheme::from_i16(-1), None);
    }

    #[test]
    fn only_the_authenticated_schemes_are_recomputable() {
        assert!(!RowMacScheme::Unauthenticated.is_recomputable());
        assert!(RowMacScheme::HmacSha256V1.is_recomputable());
        assert!(RowMacScheme::HmacSha256V2.is_recomputable());
        assert!(RowMacScheme::LengthPrefixed.is_recomputable());
    }

    #[test]
    fn schemes_1_and_2_cover_32_bytes_and_scheme_3_both_lengths() {
        for s in [RowMacScheme::HmacSha256V1, RowMacScheme::HmacSha256V2] {
            assert!(s.covers_length(32));
            assert!(!s.covers_length(48));
        }
        assert!(RowMacScheme::LengthPrefixed.covers_length(32));
        assert!(RowMacScheme::LengthPrefixed.covers_length(48));
        assert!(!RowMacScheme::LengthPrefixed.covers_length(31));
        assert!(!RowMacScheme::Unauthenticated.covers_length(32));
    }

    // ── schemes 2 and 3: the root hash is covered ────────────────────────

    const ROOT: &str = "2f1c0a9e8b7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a3928170615e4d3";

    fn stored<'a>(
        source_ref: Option<&'a str>,
        root_hash: Option<&'a str>,
        mac: &'a [u8],
        scheme: RowMacScheme,
    ) -> StoredRow<'a> {
        StoredRow {
            source: Some("build"),
            source_ref,
            root_hash,
            mac: Some(mac),
            mac_scheme: scheme.as_i16(),
        }
    }

    /// A scheme-2 row (written 2026-09-25 to 2026-09-27) still verifies, and
    /// its MAC still moves with its root hash.
    #[test]
    fn the_scheme_2_mac_changes_when_the_root_hash_changes() {
        let k = key();
        let a = k.mac_v2(&row_message_v2(T1, &[5u8; 32], Some("build"), Some("r"), ROOT));
        let other = ROOT.replace('2', "3");
        let b = k.mac_v2(&row_message_v2(T1, &[5u8; 32], Some("build"), Some("r"), &other));
        assert_ne!(a, b, "a different root hash must be a different MAC");

        // And the stored MAC does not verify a row whose root hash was edited.
        let edited = stored(Some("r"), Some(other.as_str()), &a, RowMacScheme::HmacSha256V2);
        assert!(matches!(
            verify_row(&k, T1, &m32(5), &edited),
            Err(WhitelistIntegrityError::RowMacMismatch)
        ));
        let genuine = stored(Some("r"), Some(ROOT), &a, RowMacScheme::HmacSha256V2);
        assert!(verify_row(&k, T1, &m32(5), &genuine).is_ok());
    }

    #[test]
    fn the_scheme_3_mac_changes_when_the_root_hash_changes() {
        let k = key();
        let (s, a) = authenticate_row(&k, T1, &m48(5), Some("build"), Some("r"), Some(ROOT));
        assert_eq!(s, RowMacScheme::LengthPrefixed);
        let other = ROOT.replace('2', "3");
        let (_, b) = authenticate_row(&k, T1, &m48(5), Some("build"), Some("r"), Some(other.as_str()));
        assert_ne!(a, b);
        let edited = stored(Some("r"), Some(other.as_str()), &a, RowMacScheme::LengthPrefixed);
        assert!(matches!(
            verify_row(&k, T1, &m48(5), &edited),
            Err(WhitelistIntegrityError::RowMacMismatch)
        ));
        // Removing the root hash from a scheme-3 row breaks its MAC too.
        let stripped = stored(Some("r"), None, &a, RowMacScheme::LengthPrefixed);
        assert!(matches!(
            verify_row(&k, T1, &m48(5), &stripped),
            Err(WhitelistIntegrityError::RowMacMismatch)
        ));
        let genuine = stored(Some("r"), Some(ROOT), &a, RowMacScheme::LengthPrefixed);
        assert!(verify_row(&k, T1, &m48(5), &genuine).is_ok());
    }

    /// A row written before scheme 3 - a scheme-1 MAC over `row_message` -
    /// verifies exactly as it did; every new row, root hash or not, 32 bytes
    /// or 48, is written under scheme 3.
    #[test]
    fn a_scheme_1_row_still_verifies_and_is_still_written_the_same_way() {
        let k = key();
        let old_mac = k.mac(&row_message(T1, &[6u8; 32], Some("build"), Some("r")));
        let old = stored(Some("r"), None, &old_mac, RowMacScheme::HmacSha256V1);
        assert!(verify_row(&k, T1, &m32(6), &old).is_ok());

        let (s, mac) = authenticate_row(&k, T1, &m32(6), Some("build"), Some("r"), None);
        assert_eq!(s, RowMacScheme::LengthPrefixed, "new rows are scheme 3 since 2026-09-28");
        assert_ne!(mac, old_mac);
        let new = stored(Some("r"), None, &mac, RowMacScheme::LengthPrefixed);
        assert!(verify_row(&k, T1, &m32(6), &new).is_ok());
        // Relabelled scheme 1, the scheme-3 MAC is not a scheme-1 MAC.
        let relabelled = stored(Some("r"), None, &mac, RowMacScheme::HmacSha256V1);
        assert!(matches!(
            verify_row(&k, T1, &m32(6), &relabelled),
            Err(WhitelistIntegrityError::RowMacMismatch)
        ));
    }

    /// Schemes 1 and 2 cover 32 bytes. A 48-byte value under either is
    /// refused before any MAC, and not as "unauthenticated", which enrolment
    /// may admit with a warning.
    #[test]
    fn a_48_byte_measurement_under_scheme_1_or_2_is_refused() {
        let k = key();
        let mac = [0u8; ROW_MAC_LEN];
        for (scheme, root) in [
            (RowMacScheme::HmacSha256V1, None),
            (RowMacScheme::HmacSha256V2, Some(ROOT)),
        ] {
            let row = stored(None, root, &mac, scheme);
            assert!(matches!(
                verify_row(&k, T1, &m48(1), &row),
                Err(WhitelistIntegrityError::SchemeCoversNoSuchLength { len: 48, .. })
            ));
        }
    }

    /// The length is in the message: a scheme-3 MAC of the 32-byte prefix does
    /// not verify the 48-byte measurement.
    #[test]
    fn a_scheme_3_mac_of_a_prefix_is_not_the_mac_of_the_measurement() {
        let k = key();
        let (_, prefix_mac) = authenticate_row(&k, T1, &m32(9), None, None, None);
        let row = stored(None, None, &prefix_mac, RowMacScheme::LengthPrefixed);
        let row = StoredRow { source: None, ..row };
        assert!(verify_row(&k, T1, &m32(9), &row).is_ok());
        assert!(matches!(
            verify_row(&k, T1, &m48(9), &row),
            Err(WhitelistIntegrityError::RowMacMismatch)
        ));
    }

    /// The scheme-3 message and MAC for fixed inputs, computed on 2026-09-28
    /// by a throwaway script (`hashlib`, `hmac`, `struct` only) written from
    /// the format in this module's documentation - outside this code.
    #[test]
    fn the_scheme_3_message_and_mac_are_the_independently_computed_bytes() {
        let k = key();
        let msg = row_message_v3(T1, &m48(5), Some("build"), Some("r"), Some(ROOT));
        assert_eq!(hex(&msg), KNOWN_ROW3_48_ROOT_MESSAGE_HEX);
        assert_eq!(hex(&k.mac_v3(&msg)), KNOWN_ROW3_48_ROOT_MAC_HEX);
        let (_, mac) = authenticate_row(&k, T1, &m48(5), Some("build"), Some("r"), Some(ROOT));
        assert_eq!(hex(&mac), KNOWN_ROW3_48_ROOT_MAC_HEX);

        let bare = row_message_v3(T1, &m32(5), None, None, None);
        assert_eq!(hex(&bare), KNOWN_ROW3_32_BARE_MESSAGE_HEX);
        assert_eq!(hex(&k.mac_v3(&bare)), KNOWN_ROW3_32_BARE_MAC_HEX);
    }

    const KNOWN_ROW3_48_ROOT_MESSAGE_HEX: &str = "111111111111111111111111111111113005050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050501000000056275696c64010000000172010000004032663163306139653862376436633562346133393238313730366635653464336332623161303966386537643663356234613339323831373036313565346433";
    const KNOWN_ROW3_48_ROOT_MAC_HEX: &str =
        "a4ec272d0cf614c69f23c865cadaf6b7f0da29a5cde2f582808e1253436fd205";
    const KNOWN_ROW3_32_BARE_MESSAGE_HEX: &str =
        "11111111111111111111111111111111200505050505050505050505050505050505050505050505050505050505050505000000";
    const KNOWN_ROW3_32_BARE_MAC_HEX: &str =
        "c53733d7701352728db3553e691b8560c50d6f8a65aa156ac34fef2293270f07";

    /// The attack scheme 2 exists for: somebody who writes the table adds a
    /// root hash to a scheme-1 row, or relabels a scheme-2 row as scheme 1.
    #[test]
    fn a_root_hash_the_mac_does_not_cover_is_refused() {
        let k = key();
        let v1 = k.mac(&row_message(T1, &[7u8; 32], Some("build"), None));
        let marked = stored(None, Some(ROOT), &v1, RowMacScheme::HmacSha256V1);
        assert!(matches!(
            verify_row(&k, T1, &m32(7), &marked),
            Err(WhitelistIntegrityError::RootHashSchemeMismatch { scheme: 1 })
        ));

        let v2 = k.mac_v2(&row_message_v2(T1, &[7u8; 32], Some("build"), None, ROOT));
        // Relabelled scheme 1 with the root hash dropped: the v2 MAC is not a v1 MAC.
        let downgraded = stored(None, None, &v2, RowMacScheme::HmacSha256V1);
        assert!(matches!(
            verify_row(&k, T1, &m32(7), &downgraded),
            Err(WhitelistIntegrityError::RowMacMismatch)
        ));
        // Scheme 2 with the root hash removed.
        let stripped = stored(None, None, &v2, RowMacScheme::HmacSha256V2);
        assert!(matches!(
            verify_row(&k, T1, &m32(7), &stripped),
            Err(WhitelistIntegrityError::RootHashSchemeMismatch { scheme: 2 })
        ));
        // A scheme-1 MAC relabelled scheme 3 with a root hash added.
        let promoted = stored(None, Some(ROOT), &v1, RowMacScheme::LengthPrefixed);
        assert!(matches!(
            verify_row(&k, T1, &m32(7), &promoted),
            Err(WhitelistIntegrityError::RowMacMismatch)
        ));
    }

    #[test]
    fn the_scheme_2_domain_is_its_own() {
        assert_ne!(DOMAIN_ROW, DOMAIN_ROW_V2);
        assert!(!DOMAIN_ROW_V2.starts_with(DOMAIN_ROW) && !DOMAIN_ROW.starts_with(DOMAIN_ROW_V2));
        assert_eq!(DOMAIN_ROW_V2.last(), Some(&0u8));
        let k = key();
        let m = b"one message";
        assert_ne!(k.mac(m), k.mac_v2(m), "one key, one message, two schemes, two MACs");
    }

    #[test]
    fn the_scheme_3_domain_is_its_own() {
        for other in [DOMAIN_ROW, DOMAIN_ROW_V2, DOMAIN_SET] {
            assert_ne!(DOMAIN_ROW_V3, other);
            assert!(!DOMAIN_ROW_V3.starts_with(other) && !other.starts_with(DOMAIN_ROW_V3));
        }
        assert_eq!(DOMAIN_ROW_V3.last(), Some(&0u8));
        let k = key();
        let m = b"one message";
        assert_ne!(k.mac_v3(m), k.mac_v2(m));
        assert_ne!(k.mac_v3(m), k.mac(m));
    }

    #[test]
    fn the_column_default_names_the_unauthenticated_scheme() {
        // `mac_scheme SMALLINT NOT NULL DEFAULT 0` dans la migration du schema :
        // une ligne ecrite par du code qui ignore ce module se declare non
        // authentifiee plutot que de se declarer verifiee.
        assert_eq!(RowMacScheme::Unauthenticated.as_i16(), 0);
    }

    /// Only an OKMS outage is transient; a key refused, a store fault and a
    /// row that does not verify are not.
    #[test]
    fn only_an_okms_outage_on_the_mac_key_is_transient() {
        assert!(RootHashLookupError::Key(KmsError::Unavailable).is_kms_unavailable());
        let refused = KmsError::PermissionDenied { key_ref: "k".to_owned() };
        assert!(!RootHashLookupError::Key(refused).is_kms_unavailable());
        assert!(!RootHashLookupError::Store("KMS service unavailable".to_owned()).is_kms_unavailable());
        let text = RootHashLookupError::Key(KmsError::Unavailable).to_string();
        assert!(text.contains("KMS service unavailable"), "{text}");
    }
}
