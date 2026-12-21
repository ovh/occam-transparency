//! X.509 certificate construction for the oCCAM PKI.
//!
//! Until now nothing in this repository produced a certificate.
//! `KmsClient::sign_cert` signed `SHA256(csr_der)` and returned a raw ECDSA
//! signature - no TBSCertificate, no serial, no validity, no extensions - and
//! `PkiManager::get_ca_cert` returned a bare public key under a name that
//! promised a DER certificate. This module is the missing half.
//!
//! ## The hierarchy
//!
//! ```text
//! oCCAM regional root      pki_root_{region}            self-signed
//!   └── tenant CA          pki_ca_{tenant}_{region}     pathLen:0
//!         └── agent leaf                                from the agent's PKCS#10
//! ```
//!
//! A Relying Party pins one root per region rather than one per tenant.
//!
//! ## Why building is split from signing
//!
//! Every private key in this PKI lives in OKMS and never enters this process.
//! So certificate construction is a pure, synchronous function that produces
//! the bytes to be signed ([`build_tbs`]), the caller sends those to the KMS,
//! and [`assemble`] puts the signature back together with them. That split is
//! what lets this module be unit-tested with no KMS, no network and no
//! database - and it is why every function here is `#[must_use]` rather than
//! `async`.
//!
//! OKMS returns ECDSA signatures in DER, which is exactly what X.509 expects.
//! The JWS path is the one that needs raw `r‖s`; this one does not.

use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use x509_cert::der::asn1::{BitString, Ia5String, OctetString};
use x509_cert::der::{oid::ObjectIdentifier, Decode, Encode, Sequence};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages,
    SubjectAltName, SubjectKeyIdentifier,
};
use x509_cert::ext::Extension;
use x509_cert::request::CertReq;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::time::{Time, Validity};
use x509_cert::{TbsCertificate, Version};

/// Re-exported so callers can build [`CertParams`] without depending on
/// `x509-cert` themselves.
pub use x509_cert::name::Name;

// ─── OIDs ────────────────────────────────────────────────────────────────────

/// `ecdsa-with-SHA256` - RFC 5758 §3.2. Every key in this PKI is P-256.
const OID_ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
/// `id-ecPublicKey` - RFC 5480 §2.1.1.
const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
/// `secp256r1` - RFC 5480 §2.1.1.1.
const OID_SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
/// `id-kp-clientAuth` - RFC 5280 §4.2.1.12.
const OID_KP_CLIENT_AUTH: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.2");

/// `id-ce-basicConstraints`.
const OID_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
/// `id-ce-keyUsage`.
const OID_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
/// `id-ce-extKeyUsage`.
const OID_EXT_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");
/// `id-ce-subjectAltName`.
const OID_SUBJECT_ALT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");
/// `id-ce-subjectKeyIdentifier`.
const OID_SUBJECT_KEY_ID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.14");
/// `id-ce-authorityKeyIdentifier`.
const OID_AUTHORITY_KEY_ID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.35");

/// Length of a serial number, in bytes. RFC 5280 §4.1.2.2 caps serials at 20
/// octets; CA/Browser Forum requires at least 64 bits of entropy.
const SERIAL_LEN: usize = 20;

// ─── Errors ──────────────────────────────────────────────────────────────────

/// Everything that can go wrong building or parsing a certificate here.
#[derive(Debug, thiserror::Error)]
pub enum X509Error {
    /// A DER encode or decode step failed.
    #[error("DER encoding failed")]
    Der,
    /// The certification request could not be parsed as PKCS#10.
    #[error("certificate request is not valid PKCS#10")]
    MalformedCsr,
    /// The request's self-signature did not verify under the key it carries.
    ///
    /// SECURITY: this is proof of possession. Without it, anybody can obtain a
    /// certificate over somebody else's public key.
    #[error("certificate request signature does not verify")]
    ProofOfPossession,
    /// The subject public key is not an uncompressed P-256 point.
    #[error("unsupported subject public key")]
    UnsupportedKey,
    /// A field would not fit its ASN.1 type (a name, a DNS SAN, a validity).
    #[error("certificate field out of range")]
    FieldOutOfRange,
}

// ─── Profiles ────────────────────────────────────────────────────────────────

/// Which of the three certificate shapes to build.
///
/// The profile decides the extensions; nothing else in this module branches on
/// what kind of certificate is being made.
#[derive(Debug, Clone)]
pub enum Profile {
    /// The regional root. `CA:TRUE`, no path length limit, self-signed.
    Root,
    /// A tenant's issuing CA. `CA:TRUE` with `pathLen:0`, so it can sign
    /// agent leaves and nothing that signs anything further.
    TenantCa,
    /// An agent's client certificate. `CA:FALSE`, `clientAuth` only, with the
    /// enclave and tenant identity in a DNS SAN.
    AgentLeaf {
        /// `<enclave_id>.<tenant_id>` - what the mTLS peer is checked against.
        san_dns: String,
    },
}

/// Everything needed to build one certificate.
#[derive(Debug, Clone)]
pub struct CertParams {
    /// Distinguished name of the issuing CA. Equal to `subject` for a root.
    pub issuer: Name,
    /// Distinguished name of the certificate being issued.
    pub subject: Name,
    /// The public key being certified.
    pub subject_public_key: SubjectPublicKeyInfoOwned,
    /// Start of validity. Not backdated - clock skew is the deployment's
    /// problem, and a backdated certificate hides one.
    pub not_before: DateTime<Utc>,
    /// End of validity.
    pub not_after: DateTime<Utc>,
    /// Which extensions to emit.
    pub profile: Profile,
    /// Key identifier of the issuer, for the AKI extension. `None` for a
    /// self-signed root, where it would repeat the SKI.
    pub issuer_key_id: Option<Vec<u8>>,
}

// ─── Building ────────────────────────────────────────────────────────────────

/// Build the TBSCertificate and return its DER encoding - the exact bytes the
/// KMS must sign.
///
/// The serial number is 20 random bytes with the top bit cleared, so it is
/// always a positive `INTEGER`, and never zero.
///
/// # Errors
///
/// Returns [`X509Error`] if a field will not fit its ASN.1 type or DER
/// encoding fails.
pub fn build_tbs(
    params: &CertParams,
    serial_bytes: &[u8; SERIAL_LEN],
) -> Result<Vec<u8>, X509Error> {
    let mut serial = *serial_bytes;
    // A negative or zero serial is a hard reject in most verifiers, and both
    // are reachable from random bytes.
    serial[0] &= 0x7F;
    if serial.iter().all(|b| *b == 0) {
        serial[SERIAL_LEN - 1] = 1;
    }

    let tbs = TbsFields {
        version: Version::V3,
        serial_number: SerialNumber::new(&serial).map_err(|_| X509Error::FieldOutOfRange)?,
        signature: ecdsa_sha256_alg(),
        issuer: params.issuer.clone(),
        validity: validity(params.not_before, params.not_after)?,
        subject: params.subject.clone(),
        subject_public_key_info: params.subject_public_key.clone(),
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(extensions(params)?),
    };

    tbs.to_der().map_err(|_| X509Error::Der)
}

/// RFC 5280's `TBSCertificate`, field for field as x509-cert declares it
/// (`TbsCertificateInner`, whose fields are private since 0.3, built only
/// through its builder). Only written: a certificate is read with
/// x509-cert's own types.
#[derive(Sequence)]
struct TbsFields {
    #[asn1(context_specific = "0", default = "Default::default")]
    version: Version,
    serial_number: SerialNumber,
    signature: AlgorithmIdentifierOwned,
    issuer: Name,
    validity: Validity,
    subject: Name,
    subject_public_key_info: SubjectPublicKeyInfoOwned,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    issuer_unique_id: Option<BitString>,
    #[asn1(context_specific = "2", tag_mode = "IMPLICIT", optional = "true")]
    subject_unique_id: Option<BitString>,
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT", optional = "true")]
    extensions: Option<x509_cert::ext::Extensions>,
}

/// RFC 5280's Certificate, as x509-cert declares it (`CertificateInner`).
#[derive(Sequence)]
struct CertificateFields {
    tbs_certificate: TbsCertificate,
    signature_algorithm: AlgorithmIdentifierOwned,
    signature: BitString,
}

/// Put a signed TBSCertificate back together into a DER certificate.
///
/// `signature` is the DER ECDSA signature the KMS returned over `tbs_der`.
///
/// # Errors
///
/// Returns [`X509Error`] if `tbs_der` is not a TBSCertificate or the result
/// cannot be encoded.
pub fn assemble(tbs_der: &[u8], signature: &[u8]) -> Result<Vec<u8>, X509Error> {
    let tbs = TbsCertificate::from_der(tbs_der).map_err(|_| X509Error::Der)?;
    let signature = ecdsa_signature_der(signature)?;
    let cert = CertificateFields {
        tbs_certificate: tbs,
        signature_algorithm: ecdsa_sha256_alg(),
        signature: BitString::from_bytes(&signature).map_err(|_| X509Error::Der)?,
    };
    cert.to_der().map_err(|_| X509Error::Der)
}

/// Normalise an ECDSA signature to the DER form a certificate must carry.
///
/// RFC 5280 requires the `signatureValue` BIT STRING to hold an
/// `ECDSA-Sig-Value` - a `SEQUENCE` of two `INTEGER`s. OKMS answers a `sign`
/// call with the fixed-width pair instead: 64 raw bytes for P-256, `r` then
/// `s`. The two are the same signature in two encodings, and the difference
/// is invisible until something outside this codebase reads the certificate.
///
/// Which, until 2026-09-15, nothing did. `assemble` put whatever the KMS
/// returned straight into the BIT STRING; `pki.rs` carried a comment saying
/// "OKMS ... returns a DER ECDSA signature, which is exactly what X.509
/// expects", and `jwt.rs` said the same. Every certificate this PKI has ever
/// issued - every regional root, every tenant CA, every agent leaf - carried
/// 64 raw bytes where a SEQUENCE belongs and could not be verified by
/// anything. It surfaced when nginx was finally asked to validate an agent's
/// client certificate and answered `certificate signature failure`, with
/// OpenSSL reporting an ASN.1 decoding error rather than a bad signature.
///
/// The truth was already in this repository: `deployment/control-plane/06-deploy.sh` signs the
/// agent package through the same OKMS endpoint and converts the result with
/// a comment reading "Convert raw R||S (64 bytes) to DER ASN.1 for openssl
/// verification" - then verifies it with `openssl` and passes. One path
/// measured what the other assumed.
///
/// A 64-byte input is taken as the raw pair. A DER `ECDSA-Sig-Value` for
/// P-256 can in principle also be 64 bytes, when both integers are short
/// enough; that needs `r` and `s` to be about 29 bytes each and is far less
/// likely than the case this exists to handle. Anything else must already
/// parse as DER, or it is refused rather than written into a certificate
/// nobody can check.
fn ecdsa_signature_der(signature: &[u8]) -> Result<Vec<u8>, X509Error> {
    if signature.len() == 64 {
        let parsed = p256::ecdsa::Signature::from_slice(signature).map_err(|_| X509Error::Der)?;
        return Ok(parsed.to_der().as_bytes().to_vec());
    }

    // Not the raw pair, so it has to be the encoding a certificate wants.
    // Parsed and discarded: this rejects bytes that are neither, which used
    // to be written into the BIT STRING unexamined.
    p256::ecdsa::Signature::from_der(signature).map_err(|_| X509Error::Der)?;
    Ok(signature.to_vec())
}

/// The key identifier for a public key: SHA-256 of the `subjectPublicKey` bit
/// string, truncated to 20 bytes.
///
/// RFC 5280 §4.2.1.2 describes SHA-1 of the bit string as one common method
/// and explicitly permits others. SHA-256 truncated is used here so this
/// codebase carries no SHA-1 implementation at all.
#[must_use]
pub fn key_identifier(spki: &SubjectPublicKeyInfoOwned) -> Vec<u8> {
    let digest = Sha256::digest(spki.subject_public_key.raw_bytes());
    digest[..20].to_vec()
}

// ─── PKCS#10 ─────────────────────────────────────────────────────────────────

/// Parse a PKCS#10 certification request and verify its proof of possession.
///
/// Returns the public key to be certified.
///
/// SECURITY: the request's signature is verified with the key the request
/// itself carries. That is what proves the requester holds the corresponding
/// private key. Skipping it lets anyone obtain a certificate over a public key
/// they do not control - including one already deployed elsewhere.
///
/// # Errors
///
/// Returns [`X509Error::MalformedCsr`] if the bytes are not PKCS#10,
/// [`X509Error::UnsupportedKey`] if the key is not P-256, and
/// [`X509Error::ProofOfPossession`] if the signature does not verify.
pub fn parse_csr(csr_der: &[u8]) -> Result<SubjectPublicKeyInfoOwned, X509Error> {
    let csr = CertReq::from_der(csr_der).map_err(|_| X509Error::MalformedCsr)?;

    let spki = csr.info.public_key.clone();
    if spki.algorithm.oid != OID_EC_PUBLIC_KEY {
        return Err(X509Error::UnsupportedKey);
    }

    // The request must be signed with ECDSA/SHA-256, matching the only key
    // type this PKI issues for.
    if csr.algorithm.oid != OID_ECDSA_SHA256 {
        return Err(X509Error::UnsupportedKey);
    }

    let signed = csr.info.to_der().map_err(|_| X509Error::MalformedCsr)?;
    let signature = csr.signature.as_bytes().ok_or(X509Error::MalformedCsr)?;

    verify_p256_der(spki.subject_public_key.raw_bytes(), &signed, signature)?;
    Ok(spki)
}

/// Verify an ECDSA P-256 / SHA-256 signature in DER form.
fn verify_p256_der(sec1_point: &[u8], message: &[u8], signature: &[u8]) -> Result<(), X509Error> {
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::{DerSignature, VerifyingKey};

    let key = VerifyingKey::from_sec1_bytes(sec1_point).map_err(|_| X509Error::UnsupportedKey)?;
    let sig = DerSignature::try_from(signature).map_err(|_| X509Error::ProofOfPossession)?;
    key.verify(message, &sig)
        .map_err(|_| X509Error::ProofOfPossession)
}

/// Whether `cert_der` is signed by the key of the certificate `issuer_der`.
///
/// ECDSA P-256 / SHA-256 (2026-12-21, R-AGENTRECOVER): what enrollment-svc
/// asks of a certificate presented for a recovery, against the CA row it was
/// recorded under. The signature only: no name, date or extension is read.
/// Either certificate unreadable, or another algorithm, is `false`.
#[must_use]
pub fn issued_by(cert_der: &[u8], issuer_der: &[u8]) -> bool {
    let (Ok(cert), Ok(issuer)) = (
        x509_cert::Certificate::from_der(cert_der),
        x509_cert::Certificate::from_der(issuer_der),
    ) else {
        return false;
    };
    if cert.signature_algorithm().oid != OID_ECDSA_SHA256 {
        return false;
    }
    let (Ok(tbs), Some(signature)) = (cert.tbs_certificate().to_der(), cert.signature().as_bytes()) else {
        return false;
    };
    verify_p256_der(
        issuer.tbs_certificate().subject_public_key_info().subject_public_key.raw_bytes(),
        &tbs,
        signature,
    )
    .is_ok()
}

/// Wrap an uncompressed SEC1 P-256 point as a `SubjectPublicKeyInfo`.
///
/// OKMS hands back public keys as `0x04 || x || y`; X.509 needs them wrapped
/// with their algorithm identifier and curve.
///
/// # Errors
///
/// Returns [`X509Error::UnsupportedKey`] if the point is not 65 bytes starting
/// with `0x04`.
pub fn spki_from_sec1(point: &[u8]) -> Result<SubjectPublicKeyInfoOwned, X509Error> {
    if point.len() != 65 || point[0] != 0x04 {
        return Err(X509Error::UnsupportedKey);
    }
    Ok(SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: OID_EC_PUBLIC_KEY,
            parameters: Some(
                x509_cert::der::Any::from_der(&OID_SECP256R1.to_der().map_err(|_| X509Error::Der)?)
                    .map_err(|_| X509Error::Der)?,
            ),
        },
        subject_public_key: BitString::from_bytes(point).map_err(|_| X509Error::Der)?,
    })
}

/// Parse an RFC 4514 distinguished name, such as `CN=oCCAM Root,O=OVHcloud`.
///
/// # Errors
///
/// Returns [`X509Error::FieldOutOfRange`] if the string is not a valid DN.
pub fn parse_dn(dn: &str) -> Result<Name, X509Error> {
    use core::str::FromStr as _;
    Name::from_str(dn).map_err(|_| X509Error::FieldOutOfRange)
}

// ─── Internals ───────────────────────────────────────────────────────────────

const fn ecdsa_sha256_alg() -> AlgorithmIdentifierOwned {
    // RFC 5758 §3.2: the parameters field MUST be absent for ECDSA.
    AlgorithmIdentifierOwned {
        oid: OID_ECDSA_SHA256,
        parameters: None,
    }
}

fn validity(not_before: DateTime<Utc>, not_after: DateTime<Utc>) -> Result<Validity, X509Error> {
    Ok(Validity::new(to_time(not_before)?, to_time(not_after)?))
}

/// RFC 5280 §4.1.2.5: dates before 2050 are `UTCTime`, from 2050 on they are
/// `GeneralizedTime`. Encoding the wrong one is accepted by some verifiers and
/// rejected by others, which is the worst kind of bug to ship.
fn to_time(t: DateTime<Utc>) -> Result<Time, X509Error> {
    let secs = u64::try_from(t.timestamp()).map_err(|_| X509Error::FieldOutOfRange)?;
    let d = core::time::Duration::from_secs(secs);
    if t.timestamp() < 2_524_608_000 {
        Ok(Time::UtcTime(
            x509_cert::der::asn1::UtcTime::from_unix_duration(d)
                .map_err(|_| X509Error::FieldOutOfRange)?,
        ))
    } else {
        Ok(Time::GeneralTime(
            x509_cert::der::asn1::GeneralizedTime::from_unix_duration(d)
                .map_err(|_| X509Error::FieldOutOfRange)?,
        ))
    }
}

fn ext(oid: ObjectIdentifier, critical: bool, value: Vec<u8>) -> Result<Extension, X509Error> {
    Ok(Extension {
        extn_id: oid,
        critical,
        extn_value: OctetString::new(value).map_err(|_| X509Error::Der)?,
    })
}

fn extensions(params: &CertParams) -> Result<Vec<Extension>, X509Error> {
    let mut out = Vec::new();
    let ski = key_identifier(&params.subject_public_key);

    match &params.profile {
        Profile::Root | Profile::TenantCa => {
            let path_len = matches!(params.profile, Profile::TenantCa).then_some(0);
            let bc = BasicConstraints {
                ca: true,
                path_len_constraint: path_len,
            };
            out.push(ext(
                OID_BASIC_CONSTRAINTS,
                true,
                bc.to_der().map_err(|_| X509Error::Der)?,
            )?);
            let ku = KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign);
            out.push(ext(
                OID_KEY_USAGE,
                true,
                ku.to_der().map_err(|_| X509Error::Der)?,
            )?);
        }
        Profile::AgentLeaf { san_dns } => {
            let bc = BasicConstraints {
                ca: false,
                path_len_constraint: None,
            };
            out.push(ext(
                OID_BASIC_CONSTRAINTS,
                true,
                bc.to_der().map_err(|_| X509Error::Der)?,
            )?);
            let ku = KeyUsage(KeyUsages::DigitalSignature.into());
            out.push(ext(
                OID_KEY_USAGE,
                true,
                ku.to_der().map_err(|_| X509Error::Der)?,
            )?);
            let eku = ExtendedKeyUsage(vec![OID_KP_CLIENT_AUTH]);
            out.push(ext(
                OID_EXT_KEY_USAGE,
                false,
                eku.to_der().map_err(|_| X509Error::Der)?,
            )?);
            let dns = Ia5String::new(san_dns.as_str()).map_err(|_| X509Error::FieldOutOfRange)?;
            let san = SubjectAltName(vec![GeneralName::DnsName(dns)]);
            out.push(ext(
                OID_SUBJECT_ALT_NAME,
                false,
                san.to_der().map_err(|_| X509Error::Der)?,
            )?);
        }
    }

    let skid = SubjectKeyIdentifier(OctetString::new(ski).map_err(|_| X509Error::Der)?);
    out.push(ext(
        OID_SUBJECT_KEY_ID,
        false,
        skid.to_der().map_err(|_| X509Error::Der)?,
    )?);

    if let Some(issuer_key_id) = &params.issuer_key_id {
        let akid = AuthorityKeyIdentifier {
            key_identifier: Some(
                OctetString::new(issuer_key_id.clone()).map_err(|_| X509Error::Der)?,
            ),
            authority_cert_issuer: None,
            authority_cert_serial_number: None,
        };
        out.push(ext(
            OID_AUTHORITY_KEY_ID,
            false,
            akid.to_der().map_err(|_| X509Error::Der)?,
        )?);
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use x509_cert::Certificate;
    use p256::ecdsa::signature::{Signer, Verifier};
    use p256::ecdsa::{DerSignature, SigningKey};
    use std::str::FromStr;

    /// A fixed test key. Deterministic on purpose: a failing certificate test
    /// should reproduce byte for byte.
    fn test_key() -> SigningKey {
        SigningKey::from_slice(&[7u8; 32]).expect("7-repeated is a valid P-256 scalar")
    }

    fn test_spki(key: &SigningKey) -> SubjectPublicKeyInfoOwned {
        let point = key.verifying_key().to_sec1_point(false);
        spki_from_sec1(point.as_bytes()).expect("uncompressed P-256 point")
    }

    fn sign_and_assemble(tbs: &[u8], key: &SigningKey) -> Vec<u8> {
        let sig: DerSignature = key.sign(tbs);
        assemble(tbs, sig.as_bytes()).expect("certificate assembles")
    }

    fn issue(params: &CertParams, signer: &SigningKey) -> Certificate {
        let tbs = build_tbs(params, &[0xA5; SERIAL_LEN]).expect("tbs builds");
        let der = sign_and_assemble(&tbs, signer);
        Certificate::from_der(&der).expect("the certificate we just built parses")
    }

    fn root_params(spki: SubjectPublicKeyInfoOwned) -> CertParams {
        let name = Name::from_str("CN=oCCAM Regional Root CA,O=OVHcloud,C=FR").unwrap();
        CertParams {
            issuer: name.clone(),
            subject: name,
            subject_public_key: spki,
            not_before: Utc::now(),
            not_after: Utc::now() + Duration::days(3650),
            profile: Profile::Root,
            issuer_key_id: None,
        }
    }

    fn find(cert: &Certificate, oid: ObjectIdentifier) -> Vec<u8> {
        cert.tbs_certificate()
            .extensions()
            .expect("extensions present")
            .iter()
            .find(|e| e.extn_id == oid)
            .unwrap_or_else(|| panic!("extension {oid} missing"))
            .extn_value
            .as_bytes()
            .to_vec()
    }

    // -- shape -----------------------------------------------------------

    #[test]
    fn a_root_is_a_v3_ca_certificate() {
        let key = test_key();
        let cert = issue(&root_params(test_spki(&key)), &key);

        assert_eq!(cert.tbs_certificate().version(), Version::V3);
        let bc = BasicConstraints::from_der(&find(&cert, OID_BASIC_CONSTRAINTS)).unwrap();
        assert!(bc.ca);
        assert_eq!(bc.path_len_constraint, None, "the root is not path-limited");
    }

    #[test]
    fn a_tenant_ca_cannot_issue_another_ca() {
        let key = test_key();
        let mut p = root_params(test_spki(&key));
        p.profile = Profile::TenantCa;
        let cert = issue(&p, &key);

        let bc = BasicConstraints::from_der(&find(&cert, OID_BASIC_CONSTRAINTS)).unwrap();
        assert!(bc.ca);
        assert_eq!(
            bc.path_len_constraint,
            Some(0),
            "pathLen:0 is what stops a tenant CA issuing another CA"
        );
    }

    #[test]
    fn an_agent_leaf_is_not_a_ca_and_carries_its_identity() {
        let key = test_key();
        let mut p = root_params(test_spki(&key));
        p.profile = Profile::AgentLeaf {
            san_dns: "enclave-1.tenant-9".to_string(),
        };
        let cert = issue(&p, &key);

        let bc = BasicConstraints::from_der(&find(&cert, OID_BASIC_CONSTRAINTS)).unwrap();
        assert!(!bc.ca, "an agent certificate must never be a CA");

        let san = SubjectAltName::from_der(&find(&cert, OID_SUBJECT_ALT_NAME)).unwrap();
        assert!(
            matches!(&san.0[0], GeneralName::DnsName(d) if d.as_str() == "enclave-1.tenant-9"),
            "the SAN carries <enclave_id>.<tenant_id>"
        );

        let eku = ExtendedKeyUsage::from_der(&find(&cert, OID_EXT_KEY_USAGE)).unwrap();
        assert_eq!(eku.0, vec![OID_KP_CLIENT_AUTH], "clientAuth only");
    }

    #[test]
    fn basic_constraints_and_key_usage_are_critical() {
        let key = test_key();
        let cert = issue(&root_params(test_spki(&key)), &key);
        let exts = cert.tbs_certificate().extensions().unwrap();
        for oid in [OID_BASIC_CONSTRAINTS, OID_KEY_USAGE] {
            let e = exts.iter().find(|e| e.extn_id == oid).unwrap();
            assert!(e.critical, "{oid} must be critical");
        }
    }

    // -- the signature is over the TBS, and it verifies -------------------

    #[test]
    fn the_assembled_signature_verifies_over_the_tbs() {
        let key = test_key();
        let params = root_params(test_spki(&key));
        let tbs = build_tbs(&params, &[0x11; SERIAL_LEN]).unwrap();
        let der = sign_and_assemble(&tbs, &key);

        let cert = Certificate::from_der(&der).unwrap();
        let reencoded = cert.tbs_certificate().to_der().unwrap();
        assert_eq!(
            reencoded, tbs,
            "the TBS must survive the round trip byte for byte, or the signature covers nothing"
        );

        let sig = DerSignature::try_from(cert.signature().as_bytes().unwrap()).unwrap();
        assert!(key.verifying_key().verify(&reencoded, &sig).is_ok());
    }

    // -- serial numbers ---------------------------------------------------

    #[test]
    fn serials_are_positive_and_never_zero() {
        let key = test_key();
        let params = root_params(test_spki(&key));

        // Top bit set in the raw bytes would encode a negative INTEGER.
        let tbs = build_tbs(&params, &[0xFF; SERIAL_LEN]).unwrap();
        let cert = Certificate::from_der(&sign_and_assemble(&tbs, &key)).unwrap();
        assert!(
            cert.tbs_certificate().serial_number().as_bytes()[0] < 0x80,
            "serial must encode as a positive INTEGER"
        );

        // All-zero bytes would encode serial 0, which RFC 5280 forbids.
        let tbs = build_tbs(&params, &[0x00; SERIAL_LEN]).unwrap();
        let cert = Certificate::from_der(&sign_and_assemble(&tbs, &key)).unwrap();
        assert!(cert
            .tbs_certificate()
            .serial_number()
            .as_bytes()
            .iter()
            .any(|b| *b != 0));
    }

    // -- PKCS#10 and proof of possession ----------------------------------

    fn a_real_csr() -> Vec<u8> {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["agent.test".to_string()]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "agent.test");
        params.serialize_request(&kp).unwrap().der().to_vec()
    }

    #[test]
    fn a_well_formed_csr_is_accepted_and_yields_its_key() {
        let csr = a_real_csr();
        let spki = parse_csr(&csr).expect("a genuine PKCS#10 must parse");
        assert_eq!(spki.algorithm.oid, OID_EC_PUBLIC_KEY);
    }

    #[test]
    fn a_csr_whose_signature_was_tampered_with_is_refused() {
        let mut csr = a_real_csr();
        // The signature is the last field; flipping a bit in the final byte
        // leaves the DER structurally intact and the proof of possession void.
        let last = csr.len() - 1;
        csr[last] ^= 0x01;
        assert!(
            matches!(
                parse_csr(&csr),
                Err(X509Error::ProofOfPossession | X509Error::MalformedCsr)
            ),
            "a request nobody can prove they hold the key for must not be certified"
        );
    }

    #[test]
    fn garbage_is_not_a_csr() {
        assert!(matches!(
            parse_csr(&[0xFF; 64]),
            Err(X509Error::MalformedCsr)
        ));
        assert!(matches!(parse_csr(&[]), Err(X509Error::MalformedCsr)));
    }

    // -- key wrapping ------------------------------------------------------

    #[test]
    fn only_uncompressed_p256_points_become_an_spki() {
        assert!(matches!(
            spki_from_sec1(&[]),
            Err(X509Error::UnsupportedKey)
        ));
        assert!(matches!(
            spki_from_sec1(&[0x04; 64]),
            Err(X509Error::UnsupportedKey)
        ));
        assert!(matches!(
            spki_from_sec1(&[0x02; 65]),
            Err(X509Error::UnsupportedKey)
        ));
        let point = test_key().verifying_key().to_sec1_point(false);
        assert!(spki_from_sec1(point.as_bytes()).is_ok());
    }

    #[test]
    fn a_key_identifier_is_twenty_bytes_and_follows_the_key() {
        let a = key_identifier(&test_spki(&test_key()));
        assert_eq!(a.len(), 20);
        let other = SigningKey::from_slice(&[9u8; 32]).unwrap();
        assert_ne!(a, key_identifier(&test_spki(&other)));
    }

    /// A certificate signed the way OKMS signs must verify.
    ///
    /// `sign_and_assemble` above hands `assemble` a `DerSignature`, which is
    /// the encoding this code assumed and not the one OKMS produces. So every
    /// test in this module exercised a path production never takes, and the
    /// raw one - the only one that ran - was checked by nothing.
    ///
    /// What it cost: every regional root, tenant CA and agent certificate
    /// ever issued carried 64 raw bytes in a field that must hold a DER
    /// SEQUENCE. None could be verified. It surfaced on 2026-09-15 when nginx
    /// was asked to validate an agent's client certificate and answered
    /// `certificate signature failure`, OpenSSL reporting an ASN.1 decoding
    /// error rather than a bad signature.
    #[test]
    fn a_raw_okms_signature_produces_a_verifiable_certificate() {
        let key = test_key();
        let params = root_params(test_spki(&key));
        let tbs = build_tbs(&params, &[0xA5; SERIAL_LEN]).expect("tbs builds");

        // Exactly what OKMS answers a sign call with.
        let signature: p256::ecdsa::Signature = key.sign(&tbs);
        let raw = signature.to_bytes();
        assert_eq!(
            raw.len(),
            64,
            "OKMS returns r and s, fixed width, for P-256"
        );

        let der = assemble(&tbs, &raw).expect("certificate assembles");
        let cert = Certificate::from_der(&der).expect("the certificate parses");

        let in_cert = cert
            .signature()
            .as_bytes()
            .expect("signatureValue is a whole number of bytes");
        let parsed = p256::ecdsa::Signature::from_der(in_cert)
            .expect("signatureValue must hold a DER ECDSA-Sig-Value, not the raw pair");

        key.verifying_key()
            .verify(&tbs, &parsed)
            .expect("and it must verify over the bytes that were signed");
    }

    /// A signature already in the right encoding is left alone.
    #[test]
    fn a_der_signature_passes_through_unchanged() {
        let key = test_key();
        let params = root_params(test_spki(&key));
        let tbs = build_tbs(&params, &[0xA5; SERIAL_LEN]).expect("tbs builds");

        let sig: DerSignature = key.sign(&tbs);
        let der = assemble(&tbs, sig.as_bytes()).expect("certificate assembles");
        let cert = Certificate::from_der(&der).expect("the certificate parses");

        assert_eq!(
            cert.signature().as_bytes().expect("whole bytes"),
            sig.as_bytes(),
            "a DER signature must not be re-encoded"
        );
    }

    /// And bytes that are neither encoding are refused rather than written
    /// into a certificate nobody can check.
    #[test]
    fn a_signature_in_no_recognised_encoding_is_refused() {
        let key = test_key();
        let params = root_params(test_spki(&key));
        let tbs = build_tbs(&params, &[0xA5; SERIAL_LEN]).expect("tbs builds");

        for bad in [
            vec![],
            vec![0u8; 8],
            vec![0xFFu8; 71],
            vec![0x30, 0x02, 0x00],
        ] {
            assert!(
                assemble(&tbs, &bad).is_err(),
                "{} bytes of nothing must not become a signatureValue",
                bad.len()
            );
        }
    }
}
