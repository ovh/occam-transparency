//! Utilitaires cryptographiques oCCAM.
//!
//! SECURITY: Ce module ne contient que des operations hash et utilitaires.
//! Toute operation impliquant des cles est deleguee au KMS via `kms_client`.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use sha2::{Digest, Sha256};

/// Calcule le SHA-256 d'un bloc de donnees.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let result = hasher.finalize();
    let mut output = [0u8; 32];
    output.copy_from_slice(&result);
    output
}

/// Genere un nonce aleatoire de 32 bytes.
///
/// Utilise le CSPRNG du systeme via le crate `getrandom` (lit /dev/urandom
/// sous Linux, BCryptGenRandom sous Windows). Panique si la source d'entropie
/// systeme est indisponible - fail-closed pour eviter de generer des nonces
/// predictibles.
///
/// # Panics
/// Panique si le CSPRNG du systeme est indisponible. C'est deliberement
/// fatal : continuer avec un nonce previsible casserait l'anti-rejeu.
#[must_use]
pub fn generate_nonce() -> [u8; 32] {
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce)
        .expect("OS CSPRNG unavailable - refusing to generate predictable nonce");
    nonce
}

/// Remplit le buffer avec des bytes cryptographiquement aleatoires.
///
/// # Errors
/// Retourne une erreur si la source d'entropie systeme est indisponible.
pub fn fill_random(buf: &mut [u8]) -> Result<(), getrandom::Error> {
    getrandom::fill(buf)
}

/// Compare deux slices en temps constant (resistant aux attaques par timing).
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.ct_eq(b).into()
}

/// Encode en base64 URL-safe sans padding (RFC 4648 Section 5).
#[must_use]
pub fn base64url_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Decode du base64 URL-safe sans padding.
///
/// SECURITY: delegue au crate `base64`, qui refuse les entrees non
/// canoniques. L'implementation manuelle precedente ne validait pas la
/// longueur du dernier groupe - un groupe final d'un seul caractere
/// produisait quand meme un octet - et ignorait les bits de bourrage. Ce
/// decodeur est utilise pour la signature et le payload des JWT
/// (`api-gw/src/middleware/auth.rs`), donc plusieurs encodages distincts
/// donnaient la meme signature acceptee : de la malleabilite.
///
/// # Errors
/// Retourne une erreur si l'input n'est pas du base64url canonique.
pub fn base64url_decode(input: &str) -> Result<Vec<u8>, Base64Error> {
    URL_SAFE_NO_PAD.decode(input).map_err(|_| Base64Error)
}

/// Standard base64 with padding (RFC 4648 section 4).
///
/// The encoding NVIDIA's NRAS asks for an evidence and its certificate chain
/// (`evidence_list`) and RFC 7517 gives a JWK's `x5c` (B300-13, 2026-10-14).
/// Here so that verifier-svc's NRAS client needs no dependency of its own.
#[must_use]
pub fn base64_standard_encode(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

/// Decode standard base64 with padding, canonical only (the `base64` crate
/// refuses a missing pad and unused bits set).
///
/// # Errors
/// [`Base64Error`] if the input is not canonical standard base64.
pub fn base64_standard_decode(input: &str) -> Result<Vec<u8>, Base64Error> {
    base64::engine::general_purpose::STANDARD.decode(input).map_err(|_| Base64Error)
}

/// Erreur de decodage base64.
#[derive(Debug, thiserror::Error)]
#[error("Invalid base64url input")]
pub struct Base64Error;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256() {
        let hash = sha256(b"hello");
        assert_eq!(hash.len(), 32);
        // SHA256("hello") is a known value
        assert_eq!(
            hex::encode(&hash),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn test_nonce_uniqueness() {
        let n1 = generate_nonce();
        let n2 = generate_nonce();
        // Extremely unlikely to be equal
        assert_ne!(n1, n2);
    }

    #[test]
    fn test_base64url_roundtrip() {
        let data = b"Hello, oCCAM!";
        let encoded = base64url_encode(data);
        let decoded = base64url_decode(&encoded).unwrap();
        assert_eq!(decoded, data);
    }

    /// B300-13: standard base64 is padded and uses `+` and `/`, and only the
    /// canonical form decodes; the base64url helpers are not it.
    #[test]
    fn standard_base64_is_padded_and_canonical() {
        let data = [0xfb_u8, 0xff, 0xfe, 0x01];
        assert_eq!(base64_standard_encode(&data), "+//+AQ==");
        assert_eq!(base64_standard_decode("+//+AQ==").unwrap(), data);
        assert_ne!(base64url_encode(&data), base64_standard_encode(&data));
        for refused in ["+//+AQ", "-__-AQ==", "+//+AR=="] {
            assert!(base64_standard_decode(refused).is_err(), "{refused}");
        }
    }
}

/// Minimal hex encoding for tests.
#[cfg(test)]
mod hex {
    pub fn encode(data: &[u8]) -> String {
        use std::fmt::Write as _;
        data.iter().fold(String::new(), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
    }
}
