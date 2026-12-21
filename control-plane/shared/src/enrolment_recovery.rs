//! The recovery of an admitted node whose certificate has expired, by
//! attestation (R-AGENTRECOVER, 2026-12-21).
//!
//! # What it closes
//!
//! On 2026-12-21 the control plane's ingress served an expired TLS
//! certificate for almost four hours. Every agent's mTLS certificate (4 h,
//! [`crate::cert_lifetime::DEFAULT_TTL_SECS`], renewed in its last 30 minutes
//! over `POST /v1/enroll/renew`, which the client certificate authenticates)
//! expired meanwhile. Once the service was back no renewal could pass: the
//! ingress refuses an expired client certificate at the handshake. The
//! agents retried the mTLS renewal for ever, or stopped and met an expired
//! enrolment credential; nine enclaves stayed `stale` until seven VMs were
//! relaunched by hand.
//!
//! # The shape: the last certificate's key, over the enrolment binding
//!
//! An agent whose certificate has expired still holds that certificate's
//! private key in memory. It enrols again over the PUBLIC route
//! (`POST /v1/enroll`, no client certificate), with a fresh nonce and a quote
//! bound to it like every enrolment, and instead of an enrolment credential
//! it presents `enrolment_recovery`: its last certificate (DER) and an ECDSA
//! P-256 / SHA-256 signature, with that certificate's key, over
//! [`recovery_input`]:
//!
//! ```text
//! input = "occam/enrolment-recovery/v1\0"
//!       ‖ len(serial) (u32 BE) ‖ serial      the certificate's serial, as DER carries it
//!       ‖ binding (32)                       enrolment_binding_for(nonce, csr, keys...)
//! ```
//!
//! The binding is the one the quote commits to
//! ([`crate::enrolment_binding::enrolment_binding_for`]), the same 32 bytes a
//! credential's proof signs ([`crate::enrolment_credential::authorization_input`]),
//! so a proof cannot be lifted onto another CSR, another encryption key or
//! another nonce, and the nonce is spent once.
//!
//! # What the service holds it to (enrollment-svc)
//!
//! [`verify`] here (the key is the certificate's, P-256 only, and the
//! signature verifies over this request's binding) and [`window_refusal`]
//! (expired at most [`RECOVERY_WINDOW_SECS`] ago); then, read from the
//! database: the serial is on file, the certificate is signed by the CA row
//! it was recorded under, it is not revoked, it is the newest certificate of
//! its enclave, and the quote derives that enclave (same tenant, node and
//! measurement). Then every gate a renewal faces. The certificate is
//! recorded `issued_via = 'recovery'`.
//!
//! Standalone: `p256` (with `pkcs8`), `x509-cert`, this crate's binding. Not
//! built since 2026-12-21.

use p256::ecdsa::signature::{Signer as _, Verifier as _};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use x509_cert::der::Decode as _;

/// Domain of the recovery proof. Never shared.
pub const DOMAIN: &[u8] = b"occam/enrolment-recovery/v1\0";

/// How long after its `notAfter` a certificate can still be presented for a
/// recovery: seven days. A node off for longer enrols with its credential.
pub const RECOVERY_WINDOW_SECS: i64 = 7 * 86_400;

/// The longest DER ECDSA P-256 signature.
pub const MAX_SIGNATURE_LEN: usize = 72;

/// The longest certificate presented: an agent leaf is about 600 bytes.
pub const MAX_CERTIFICATE_LEN: usize = 4096;

/// `id-ecPublicKey`, RFC 5480.
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";

/// Why a recovery is refused. The cause goes to the log and the audit entry;
/// the caller is told only that the recovery was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryRefusal {
    /// The bytes are not a certificate, or longer than [`MAX_CERTIFICATE_LEN`].
    Certificate,
    /// The certificate's key is not a P-256 `id-ecPublicKey`.
    Key,
    /// The signature is not DER or `r ‖ s`, or does not verify.
    Signature,
    /// No certificate with this serial is on file.
    UnknownSerial,
    /// The certificate is not signed by the CA it was recorded under (or that
    /// CA is not on file).
    Issuer,
    /// The certificate is revoked.
    Revoked,
    /// A newer certificate of the same enclave was issued: only the last one
    /// recovers.
    NotNewest,
    /// Expired more than [`RECOVERY_WINDOW_SECS`] ago.
    OutsideWindow,
    /// The quote does not derive the certificate's enclave (another tenant,
    /// node or measurement), or that enclave is gone.
    NotThisEnclave,
}

impl RecoveryRefusal {
    /// The cause as the audit entry writes it.
    #[must_use]
    pub const fn cause(self) -> &'static str {
        match self {
            Self::Certificate => "certificate_unreadable",
            Self::Key => "key",
            Self::Signature => "signature",
            Self::UnknownSerial => "serial_unknown",
            Self::Issuer => "issuer",
            Self::Revoked => "revoked",
            Self::NotNewest => "not_newest",
            Self::OutsideWindow => "outside_window",
            Self::NotThisEnclave => "not_this_enclave",
        }
    }
}

impl std::fmt::Display for RecoveryRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.cause())
    }
}

impl std::error::Error for RecoveryRefusal {}

/// A certificate presented for a recovery whose proof verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentedCertificate {
    /// The serial as DER carries it: what `agent_certificates.serial` stores.
    pub serial: Vec<u8>,
    /// `notBefore`, Unix seconds.
    pub not_before_unix: i64,
    /// `notAfter`, Unix seconds.
    pub not_after_unix: i64,
}

/// What the agent signs: the domain, the certificate's serial
/// length-prefixed, and the enrolment binding.
#[must_use]
pub fn recovery_input(serial: &[u8], binding: &[u8; 32]) -> Vec<u8> {
    // A serial is at most 20 octets (RFC 5280), 64 in the column's CHECK;
    // the certificate is capped at MAX_CERTIFICATE_LEN, so it always fits.
    let len = u32::try_from(serial.len()).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(DOMAIN.len() + 4 + serial.len() + 32);
    out.extend_from_slice(DOMAIN);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(serial);
    out.extend_from_slice(binding);
    out
}

/// The certificate's serial, validity and P-256 key.
fn read(cert_der: &[u8]) -> Result<(PresentedCertificate, VerifyingKey), RecoveryRefusal> {
    if cert_der.len() > MAX_CERTIFICATE_LEN {
        return Err(RecoveryRefusal::Certificate);
    }
    let cert = x509_cert::Certificate::from_der(cert_der).map_err(|_| RecoveryRefusal::Certificate)?;
    let tbs = cert.tbs_certificate();
    let spki = tbs.subject_public_key_info();
    if spki.algorithm.oid.to_string() != OID_EC_PUBLIC_KEY {
        return Err(RecoveryRefusal::Key);
    }
    let key = VerifyingKey::from_sec1_bytes(spki.subject_public_key.raw_bytes())
        .map_err(|_| RecoveryRefusal::Key)?;
    let validity = tbs.validity();
    let unix = |t: &x509_cert::time::Time| i64::try_from(t.to_unix_duration().as_secs()).unwrap_or(i64::MAX);
    Ok((
        PresentedCertificate {
            serial: tbs.serial_number().as_bytes().to_vec(),
            not_before_unix: unix(&validity.not_before),
            not_after_unix: unix(&validity.not_after),
        },
        key,
    ))
}

/// The agent's proof for one enrolment: a DER signature, with the private
/// key of `cert_der` (PKCS#8 DER, as the agent holds it), over
/// [`recovery_input`] of that certificate's serial and `binding`.
///
/// # Errors
///
/// [`RecoveryRefusal::Certificate`] for a certificate that does not parse,
/// [`RecoveryRefusal::Key`] for a private key that is not P-256 PKCS#8 or
/// not the certificate's.
pub fn prove(private_key_der: &[u8], cert_der: &[u8], binding: &[u8; 32]) -> Result<Vec<u8>, RecoveryRefusal> {
    use p256::pkcs8::DecodePrivateKey as _;
    let (presented, public) = read(cert_der)?;
    let key = SigningKey::from_pkcs8_der(private_key_der).map_err(|_| RecoveryRefusal::Key)?;
    if *key.verifying_key() != public {
        return Err(RecoveryRefusal::Key);
    }
    let sig: Signature = key.sign(&recovery_input(&presented.serial, binding));
    Ok(sig.to_der().as_bytes().to_vec())
}

/// Verify a recovery proof.
///
/// `signature` is the presented certificate's key's, over
/// [`recovery_input`] of its serial and `binding`. Says nothing of who
/// issued the certificate, nor of its window: the service asks both.
///
/// # Errors
///
/// The [`RecoveryRefusal`].
pub fn verify(cert_der: &[u8], signature: &[u8], binding: &[u8; 32]) -> Result<PresentedCertificate, RecoveryRefusal> {
    let (presented, key) = read(cert_der)?;
    if signature.len() > MAX_SIGNATURE_LEN {
        return Err(RecoveryRefusal::Signature);
    }
    let sig = Signature::from_slice(signature)
        .or_else(|_| Signature::from_der(signature))
        .map_err(|_| RecoveryRefusal::Signature)?;
    key.verify(&recovery_input(&presented.serial, binding), &sig)
        .map_err(|_| RecoveryRefusal::Signature)?;
    Ok(presented)
}

/// The window's refusal, if any.
///
/// A certificate presented at `now_unix` whose `notAfter` is
/// `not_after_unix` is refused once it expired more than
/// [`RECOVERY_WINDOW_SECS`] ago. A certificate still valid is within the
/// window (an agent whose certificate the ingress will not take).
#[must_use]
pub const fn window_refusal(not_after_unix: i64, now_unix: i64) -> Option<RecoveryRefusal> {
    if now_unix > not_after_unix.saturating_add(RECOVERY_WINDOW_SECS) {
        Some(RecoveryRefusal::OutsideWindow)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The vectors of 2026-12-21, computed by a throwaway script with
    // `cryptography`, `hashlib` and `struct`, outside this module: a tenant
    // CA of scalar [3; 32], the leaf of scalar [5; 32] it signed (serial
    // 0193a5b0..., valid 2026-12-21 04:35 to 08:35 UTC), a second leaf of
    // scalar [6; 32], the binding SHA-256 of a fixed text, the input and a
    // signature of that script's.
    const CERT: &str = concat!(
        "3082012e3081d6a00302010202100193a5b07c1e7d2f8a3b4c5d6e7f8091300a06082a8648ce3d040302301b31193017",
        "06035504030c10766563746f722074656e616e74204341301e170d3236313232313034333530305a170d323631323231",
        "3038333530305a30193117301506035504030c0e766563746f7220656e636c6176653059301306072a8648ce3d020106",
        "082a8648ce3d0301070342000407810ea974cea5773e63b897f37e3be9a09e7a5fe9b971a44d1065ac2a3a9311637e47",
        "a4f99464a0fdce44a88ec7d703a9183c1d06552d9e2d6b76069481c577300a06082a8648ce3d04030203470030440220",
        "029c76a191abaca70b9781c81032f6593a9a3a9ab9e21581fb14128e680e09c602207447784e5fc96df5b25f5e71a87a",
        "54d5b89a3e310f9eb3e201016a1dadba208a",
    );
    const OTHER: &str = concat!(
        "3082012f3081d6a00302010202100193a5b07c1e7d2f8a3b4c5d6e7f8092300a06082a8648ce3d040302301b31193017",
        "06035504030c10766563746f722074656e616e74204341301e170d3236313232313034333530305a170d323631323231",
        "3038333530305a30193117301506035504030c0e766563746f7220656e636c6176653059301306072a8648ce3d020106",
        "082a8648ce3d03010703420004b0514c4c13540f2397f54719f3332e7ef38e42ad9dc08b71e660ce16b9e88d094e7f3a",
        "dc888e944d45d5e4594e3fbe289180bb1cd7fc55d1b5c7cb501c09ca50300a06082a8648ce3d04030203480030450221",
        "00e973e0f083fe1ddde74918de969b975f5f3a3e7720c1fdf6eafe5585aaa4942502201ebc9cea3feefaa71bb0232fff",
        "a02395a0c8e17613d502fd928d477f083f89f1",
    );
    const CA: &str = concat!(
        "3082013b3081e1a003020102020101300a06082a8648ce3d040302301b3119301706035504030c10766563746f722074",
        "656e616e74204341301e170d3236313232303034333530305a170d3237313232313038333530305a301b311930170603",
        "5504030c10766563746f722074656e616e742043413059301306072a8648ce3d020106082a8648ce3d03010703420004",
        "591ab771ebbcfd6d9cb9094d106528add1a69d44c2c1f627f089ec58b9c61adf9f4e6abf0d045c0c693a3c68ad7c97ca",
        "72be64def4a26fecd263dd98a92780f0a316301430120603551d130101ff040830060101ff020100300a06082a8648ce",
        "3d04030203490030460221008791a62922f4b1c5638bdada87af85da67c7b3ad80e823ac0249bf4cdf31d86702210083",
        "8141d5e27e76cf05f5250fc316bbb2b1c2850a0cf3928439cad00c2835a240",
    );
    const PKCS8: &str = concat!(
        "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b0201010420050505050505050505050505",
        "0505050505050505050505050505050505050505a1440342000407810ea974cea5773e63b897f37e3be9a09e7a5fe9b9",
        "71a44d1065ac2a3a9311637e47a4f99464a0fdce44a88ec7d703a9183c1d06552d9e2d6b76069481c577",
    );
    const INPUT: &str = concat!(
        "6f6363616d2f656e726f6c6d656e742d7265636f766572792f763100000000100193a5b07c1e7d2f8a3b4c5d6e7f8091",
        "c37687363fd2ca0971b6ffa3e21b9aa040df5443bf174f02bab0cc45e2074b6d",
    );
    const SIG: &str = concat!(
        "3046022100b8ec7f4ce180cb7bde39fdce4aacba82f6b5792e251e8ee4c0b17bf27da898f2022100880bbbf585a6c2f3",
        "7a8a7c82aa05f590d180c960c0e79ead9fb90b6756f95caf",
    );
    const BINDING: &str = "c37687363fd2ca0971b6ffa3e21b9aa040df5443bf174f02bab0cc45e2074b6d";
    const SERIAL: &str = "0193a5b07c1e7d2f8a3b4c5d6e7f8091";
    const NOT_AFTER: i64 = 1_797_842_100;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    fn binding() -> [u8; 32] {
        unhex(BINDING).try_into().expect("32 bytes")
    }

    #[test]
    fn the_recovery_input_and_signature_are_the_vectors() {
        assert_eq!(recovery_input(&unhex(SERIAL), &binding()), unhex(INPUT));
        let presented = verify(&unhex(CERT), &unhex(SIG), &binding()).expect("the vector's signature verifies");
        assert_eq!(presented.serial, unhex(SERIAL));
        assert_eq!(presented.not_after_unix, NOT_AFTER);
        assert_eq!(presented.not_before_unix, NOT_AFTER - 14_400);
        // And this module's own proof, deterministic (RFC 6979) and not the
        // vector's: both verify.
        let ours = prove(&unhex(PKCS8), &unhex(CERT), &binding()).expect("proves");
        assert_ne!(ours, unhex(SIG));
        assert_eq!(verify(&unhex(CERT), &ours, &binding()).map(|p| p.serial), Ok(unhex(SERIAL)));
    }

    #[test]
    fn a_proof_over_another_binding_is_refused() {
        let mut other = binding();
        other[31] ^= 1;
        assert_eq!(verify(&unhex(CERT), &unhex(SIG), &other), Err(RecoveryRefusal::Signature));
    }

    /// The vector's signature presented with the second leaf - another key,
    /// another serial - does not verify.
    #[test]
    fn a_proof_presented_with_another_certificate_is_refused() {
        assert_eq!(verify(&unhex(OTHER), &unhex(SIG), &binding()), Err(RecoveryRefusal::Signature));
    }

    /// A signature by the right key over another serial is refused: the serial
    /// is in what is signed.
    #[test]
    fn a_proof_over_another_serial_is_refused() {
        use p256::pkcs8::DecodePrivateKey as _;
        let key = SigningKey::from_pkcs8_der(&unhex(PKCS8)).expect("the vector's key");
        let mut serial = unhex(SERIAL);
        serial[15] ^= 1;
        let sig: Signature = key.sign(&recovery_input(&serial, &binding()));
        assert_eq!(
            verify(&unhex(CERT), sig.to_der().as_bytes(), &binding()),
            Err(RecoveryRefusal::Signature)
        );
    }

    #[test]
    fn the_key_must_be_the_certificates() {
        assert_eq!(prove(&unhex(PKCS8), &unhex(OTHER), &binding()), Err(RecoveryRefusal::Key));
    }

    #[test]
    fn garbage_is_refused_by_what_is_wrong() {
        assert_eq!(verify(&[0x30, 0x00], &unhex(SIG), &binding()), Err(RecoveryRefusal::Certificate));
        assert_eq!(
            verify(&vec![0; MAX_CERTIFICATE_LEN + 1], &unhex(SIG), &binding()),
            Err(RecoveryRefusal::Certificate)
        );
        assert_eq!(verify(&unhex(CERT), &[0; 73], &binding()), Err(RecoveryRefusal::Signature));
        assert_eq!(verify(&unhex(CERT), b"not a signature", &binding()), Err(RecoveryRefusal::Signature));
    }

    #[test]
    fn the_window_is_seven_days_after_not_after() {
        assert_eq!(window_refusal(NOT_AFTER, NOT_AFTER - 1), None);
        assert_eq!(window_refusal(NOT_AFTER, NOT_AFTER + RECOVERY_WINDOW_SECS), None);
        assert_eq!(
            window_refusal(NOT_AFTER, NOT_AFTER + RECOVERY_WINDOW_SECS + 1),
            Some(RecoveryRefusal::OutsideWindow)
        );
    }

    /// The vector's CA signed the vector's leaf, and not a leaf it did not
    /// sign (`x509::issued_by`, which enrollment-svc asks).
    #[test]
    fn the_vector_leaf_is_issued_by_the_vector_ca() {
        assert!(crate::x509::issued_by(&unhex(CERT), &unhex(CA)));
        assert!(!crate::x509::issued_by(&unhex(CERT), &unhex(OTHER)));
        let mut tampered = unhex(CERT);
        let at = tampered.len() / 2;
        tampered[at] ^= 1;
        assert!(!crate::x509::issued_by(&tampered, &unhex(CA)));
    }
}
