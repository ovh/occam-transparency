//! X.509 helpers for TEE certificate handling.
//!
//! Extracts a P-384 ECDSA public key from a DER-encoded X.509 certificate,
//! for AMD VCEK signature verification.
//!
//! ## Where chain validation lives
//!
//! It used to live here, as `verify_pck_chain_issuer`: an issuer-DN substring
//! match against an allowlist of Intel and AMD CA names. Any self-signed
//! certificate carrying one of those strings in its issuer DN passed it. It
//! has been removed rather than deprecated, so it cannot be reached again;
//! `chain::verify_path` validates a real certification path to a root pinned
//! in the binary by `anchors`.

use p384::ecdsa::VerifyingKey;
use x509_cert::der::Decode;
use x509_cert::Certificate;

// =============================================================================
// P-384 public key extraction (AMD VCEK)
// =============================================================================

/// Extract a P-384 ECDSA `VerifyingKey` from a DER-encoded X.509 certificate.
///
/// Used to recover the AMD VCEK public key for SEV-SNP report signature
/// verification.
///
/// Returns `None` if:
/// - the certificate cannot be parsed,
/// - the SubjectPublicKeyInfo is not a P-384 key,
/// - the encoded point is malformed.
///
/// SECURITY: callers MUST treat `None` as a hard failure (fail-closed). Never
/// fall back to skipping signature verification.
#[must_use]
pub fn extract_p384_pubkey_from_der(cert_der: &[u8]) -> Option<VerifyingKey> {
    if cert_der.is_empty() {
        return None;
    }

    let cert = Certificate::from_der(cert_der).ok()?;
    let spki = &cert.tbs_certificate.subject_public_key_info;

    // AMD VCEKs encode the P-384 key as an uncompressed SEC1 point
    // (0x04 || x || y) inside the SubjectPublicKey BIT STRING. Per RFC 5480
    // §2.2 this is the standard encoding for `id-ecPublicKey` over
    // secp384r1.
    let raw = spki.subject_public_key.raw_bytes();
    VerifyingKey::from_sec1_bytes(raw).ok()
}

/// Extract a P-256 ECDSA `VerifyingKey` from an X.509 certificate.
///
/// Accepts DER or PEM: Intel PCS returns the PCK as PEM while AMD KDS returns
/// DER, and both reach the caches through the same field.
///
/// Used to verify the QE Report signature, which is what ties a TDX
/// attestation key to Intel.
///
/// SECURITY: callers MUST treat `None` as a hard failure. There is no
/// fallback that skips the signature.
#[must_use]
pub fn extract_p256_pubkey(cert_bytes: &[u8]) -> Option<p256::ecdsa::VerifyingKey> {
    if cert_bytes.is_empty() {
        return None;
    }
    let cert = if cert_bytes
        .windows(27)
        .any(|w| w == b"-----BEGIN CERTIFICATE-----")
    {
        Certificate::load_pem_chain(cert_bytes)
            .ok()?
            .into_iter()
            .next()?
    } else {
        Certificate::from_der(cert_bytes).ok()?
    };
    let raw = cert
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .raw_bytes();
    p256::ecdsa::VerifyingKey::from_sec1_bytes(raw).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_cert_returns_none() {
        assert!(extract_p384_pubkey_from_der(&[]).is_none());
    }

    #[test]
    fn garbage_der_returns_none() {
        assert!(extract_p384_pubkey_from_der(&[0xFFu8; 64]).is_none());
    }

    #[test]
    fn a_p256_certificate_yields_no_p384_key() {
        // The Intel PCK chain is P-256 throughout, so feeding one of those
        // certificates to the AMD helper must fail rather than half-succeed.
        const INTEL_LEAF: &[u8] = include_bytes!("../tests/fixtures/intel/leaf.der");
        assert!(extract_p384_pubkey_from_der(INTEL_LEAF).is_none());
    }

    #[test]
    fn a_p384_certificate_yields_a_key() {
        const AMD_VCEK: &[u8] = include_bytes!("../tests/fixtures/amd/vcek.der");
        assert!(extract_p384_pubkey_from_der(AMD_VCEK).is_some());
    }
}
