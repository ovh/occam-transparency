//! La région d'un service : lue une fois, validée, jamais devinée.
//!
//! # Pourquoi ce module existe
//!
//! La région entre dans le nom de toutes les clés régionales
//! (`REGION_<region>_JWT_SIGN`, `…_PCK_ENC`, `…_RIM_ENC`, `…_ROOT_PKI`) et de
//! toutes les clés de tenant (`T_<region>_<tid>_…`). La convention est le nom
//! de région OKMS, en minuscules : `eu-west-gra`.
//!
//! Jusqu'au 2026-09-23, cinq services lisaient `OCCAM_REGION` avec
//! `unwrap_or("GRA")`, et `values.yaml` portait `global.region: GRA`. Une
//! variable absente ne faisait donc pas échouer le démarrage : elle produisait
//! `REGION_gra_…`, et `api-gw` **crée** ses clés régionales au démarrage. Le
//! 2026-09-23 l'invité du plan de décision, construit sans `--region`, a ainsi
//! provisionné dans OKMS des clés hors convention - la même famille de défaut
//! que `T_EU-WEST-GRA_…` le 2026-09-22, par une autre porte.
//!
//! Une valeur par défaut pour un identifiant qui nomme des clés est une clé
//! créée sous un nom que personne n'a choisi. Il n'y en a donc plus : sans
//! région valide, le service refuse de démarrer, et dit pourquoi.
//!
//! # Ce qui est accepté
//!
//! Au moins trois segments séparés par `-`, lettres ASCII seulement, le
//! premier de deux lettres ou plus : `eu-west-gra`, `ca-east-bhs`. La casse est
//! ramenée en minuscules, comme `KeyRef::region` le fait déjà, parce que
//! `tenants.home_region` arrive en `EU-WEST-GRA` et doit nommer la même clé.
//! `GRA` est refusé : c'est la valeur qui a fait le défaut.
//!
//! Bibliothèque standard seulement, pour être vérifiable sur un poste sans
//! éditeur de liens (`tools/typecheck-no-linker.sh`).

/// La variable d'environnement que lisent tous les services.
pub const REGION_VAR: &str = "OCCAM_REGION";

/// Pourquoi une région n'est pas utilisable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegionError {
    /// `OCCAM_REGION` n'est pas défini.
    Missing,
    /// Défini, mais pas un nom de région OKMS.
    Malformed(String),
}

impl std::fmt::Display for RegionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing => write!(
                f,
                "{REGION_VAR} is not set. It names every regional and tenant key \
                 (REGION_<region>_JWT_SIGN, T_<region>_…), so there is no default: \
                 set it to the OKMS region, e.g. eu-west-gra"
            ),
            Self::Malformed(v) => write!(
                f,
                "{REGION_VAR}={v:?} is not an OKMS region name like eu-west-gra. \
                 Starting would name keys REGION_{}_…, outside the convention, and \
                 api-gw creates its regional keys at startup",
                v.to_ascii_lowercase()
            ),
        }
    }
}

impl std::error::Error for RegionError {}

/// Valide une région et la rend sous la forme qui entre dans un nom de clé.
///
/// # Errors
///
/// [`RegionError::Malformed`] si ce n'est pas un nom de région OKMS.
pub fn validate(raw: &str) -> Result<String, RegionError> {
    let lower = raw.to_ascii_lowercase();
    let segments: Vec<&str> = lower.split('-').collect();
    let well_formed = segments.len() >= 3
        && segments
            .iter()
            .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase()))
        && segments[0].len() >= 2;
    if well_formed {
        Ok(lower)
    } else {
        Err(RegionError::Malformed(raw.to_owned()))
    }
}

/// La région de ce service, depuis `OCCAM_REGION`.
///
/// # Errors
///
/// [`RegionError`] si la variable est absente ou n'est pas un nom de région.
pub fn from_env() -> Result<String, RegionError> {
    std::env::var(REGION_VAR).map_or(Err(RegionError::Missing), |v| validate(&v))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn okms_region_names_are_accepted_and_lowered() {
        assert_eq!(validate("eu-west-gra").unwrap(), "eu-west-gra");
        assert_eq!(validate("ca-east-bhs").unwrap(), "ca-east-bhs");
        // tenants.home_region arrives upper-cased and must name the same key.
        assert_eq!(validate("EU-WEST-GRA").unwrap(), "eu-west-gra");
    }

    /// The value that caused the defect, and its variants.
    #[test]
    fn the_short_code_is_refused() {
        for v in ["GRA", "gra", "Gra"] {
            assert_eq!(validate(v), Err(RegionError::Malformed(v.to_owned())), "{v}");
        }
    }

    #[test]
    fn anything_that_is_not_three_letter_segments_is_refused() {
        for v in [
            "", "eu-west", "eu-west-", "-eu-west-gra", "eu--gra", "eu_west_gra",
            "eu-west-gra ", " eu-west-gra", "eu-west-gra1", "e-west-gra", "eu-wést-gra",
        ] {
            assert!(validate(v).is_err(), "{v:?} must be refused");
        }
    }

    /// The message must say what would have happened, not only what is wrong:
    /// an operator reading "malformed" does not learn that keys get created.
    #[test]
    fn the_refusal_names_the_keys_it_prevents() {
        let msg = validate("GRA").unwrap_err().to_string();
        assert!(msg.contains("REGION_gra_"), "{msg}");
        assert!(msg.contains("eu-west-gra"), "{msg}");
        assert!(RegionError::Missing.to_string().contains("no default"));
    }
}
