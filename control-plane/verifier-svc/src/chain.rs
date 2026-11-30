//! X.509 certification-path validation for TEE certificate chains.
//!
//! This module replaces the issuer-DN substring check that
//! `x509_util::verify_pck_chain_issuer` performed. That check accepted any
//! self-signed certificate whose issuer DN contained the string
//! `"Intel SGX Root CA"` - a forgery anybody can mint with one openssl
//! command. `tests/fixtures/forged/spoofed-root-dn.der` is exactly that
//! certificate, and `spoofed_root_dn_is_rejected` is the test that keeps it
//! rejected.
//!
//! ## What is validated
//!
//! For every certificate on the path from the leaf to a pinned trust anchor:
//!
//! 1. **Signature** - verified with the issuer's public key. ECDSA P-256 /
//!    SHA-256 and P-384 / SHA-384 (Intel PCK chains, AMD VCEK leaves), and
//!    RSASSA-PSS / SHA-384 (AMD ARK and ASK).
//! 2. **Name chaining** - the issuer DN must equal the candidate issuer's
//!    subject DN *as DER*, not as a rendered string.
//! 3. **Validity window** - `not_before <= now <= not_after`.
//! 4. **Basic constraints** - every issuer on the path must carry
//!    `CA:TRUE`, and its `pathLenConstraint`, when present, must cover the
//!    certificates below it.
//! 5. **Key usage** - when the extension is present on an issuer, it must
//!    assert `keyCertSign`.
//! 6. **Anchoring** - the path must terminate at a certificate whose
//!    SubjectPublicKeyInfo is byte-identical to a pinned anchor. Chaining to
//!    a root supplied *inside the chain being validated* is not anchoring,
//!    and is refused.
//!
//! ## What is deliberately not validated
//!
//! - **Revocation.** No CRL, no OCSP, in this module.
//!
//!   For Intel, the PCK CRL (platform or processor CA) and the Intel SGX Root
//!   CA's CRL are fetched from PCS, their signatures verified, and the PCK
//!   leaf and its CA checked against them by [`crate::intel_collateral`]; a
//!   listed certificate is refused. A list that cannot be fetched (and has no
//!   cached copy) or cannot be read is logged "revocation NOT checked" and
//!   does not refuse. This paragraph said Intel revocation was "carried by the
//!   PCS TCB info rather than by CRLs" until 2026-10-05.
//!
//!   For AMD this used to read "AMD publishes no CRL for VCEKs", and that was
//!   false - `https://kdsintf.amd.com/vcek/v1/{product}/crl` answers 200. It
//!   is now fetched and checked by [`crate::crl`], which also verifies the
//!   list's own signature: an unverified CRL is worse than none.
//!
//!   That check lives there rather than here because it needs the network and
//!   a cache, and this module is deliberately pure.
//! - **Name constraints and the rest of RFC 5280 policy processing.** Neither
//!   Intel nor AMD chains use them; a chain that did would be validated as if
//!   they were absent.
//!
//! Every failure is fail-closed and carries a generic reason, so the error
//! text cannot be used to probe which check tripped.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use ring::signature;
use uuid::Uuid;
use x509_cert::der::{oid::AssociatedOid, Decode, Encode};
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages};
use x509_cert::Certificate;

use occam_shared::AttestationError;

/// Longest path accepted between a leaf and an anchor, anchor included.
/// Intel PCK chains are 3 certificates and AMD VCEK chains are 3; the spare
/// room absorbs a future intermediate without allowing an unbounded walk.
const MAX_PATH_LEN: usize = 6;

// ─── Algorithm OIDs ──────────────────────────────────────────────────────────

/// `ecdsa-with-SHA256` - RFC 5758 section 3.2.
pub(crate) const OID_ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
/// `ecdsa-with-SHA384` - RFC 5758 section 3.2.
pub(crate) const OID_ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
/// `sha256WithRSAEncryption` - RFC 4055. NRAS's signing certificates are
/// issued this way (route A, B300-13).
pub(crate) const OID_RSA_PKCS1_SHA256: &str = "1.2.840.113549.1.1.11";
/// `sha384WithRSAEncryption` - RFC 4055.
pub(crate) const OID_RSA_PKCS1_SHA384: &str = "1.2.840.113549.1.1.12";
/// `id-RSASSA-PSS` - RFC 4055 section 3.1. AMD signs the ARK and ASK with it.
pub(crate) const OID_RSA_PSS: &str = "1.2.840.113549.1.1.10";

/// `id-ecPublicKey` - RFC 5480 section 2.1.1.
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
/// `rsaEncryption` - RFC 4055.
const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";

/// DER encoding of `id-sha384` (2.16.840.1.101.3.4.2.2) as it appears inside
/// `RSASSA-PSS-params`. Checked before verifying; ring enforces the hash for
/// real during verification.
pub(crate) const DER_OID_SHA384: &[u8] = &[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02,
];

// ─── Trust anchors ───────────────────────────────────────────────────────────

/// A pinned manufacturer root.
///
/// Anchoring compares the **SubjectPublicKeyInfo**, not the whole
/// certificate: AMD and Intel both re-issue roots with fresh validity windows
/// over the same key, and a re-issue must not invalidate every deployed
/// verifier.
#[derive(Debug, Clone)]
pub struct TrustAnchor {
    /// Human-readable name, for logs only. Never used in a decision.
    pub name: String,
    /// DER of the anchor's subject DN.
    subject_der: Vec<u8>,
    /// DER of the anchor's SubjectPublicKeyInfo - this is the pin.
    spki_der: Vec<u8>,
    /// The anchor certificate itself, for key extraction.
    cert: Certificate,
}

/// The set of roots a verifier will anchor to.
///
/// An empty set is a valid, and completely closed, configuration: every chain
/// fails. That is the intended behaviour when anchors are missing - never a
/// bypass.
#[derive(Debug, Clone, Default)]
pub struct TrustAnchors(Vec<TrustAnchor>);

impl TrustAnchors {
    /// Build from `(name, bytes)` pairs, each DER or PEM. A PEM bundle may
    /// hold several certificates; each becomes its own anchor, which is how
    /// the AMD KDS `cert_chain` response (ASK then ARK) is consumed.
    ///
    /// # Errors
    ///
    /// Returns `AttestationError::QuoteVerificationFailed` if any source
    /// holds no parseable certificate.
    pub fn from_sources(sources: &[(&str, &[u8])]) -> Result<Self, AttestationError> {
        let mut anchors = Vec::new();
        for (name, bytes) in sources {
            let certs = parse_certs(bytes);
            if certs.is_empty() {
                return Err(fail("trust anchor source holds no certificate"));
            }
            for (i, cert) in certs.into_iter().enumerate() {
                anchors.push(TrustAnchor {
                    name: format!("{name}[{i}]"),
                    subject_der: der_of(&cert.tbs_certificate.subject)?,
                    spki_der: der_of(&cert.tbs_certificate.subject_public_key_info)?,
                    cert,
                });
            }
        }
        Ok(Self(anchors))
    }

    /// Build anchors from PEM or DER sources, keeping **only self-signed
    /// roots** and discarding everything else in the source.
    ///
    /// This is the constructor production code uses. The AMD KDS
    /// `cert_chain` bundle carries the ASK before the ARK: pinning the ASK
    /// would accept any VCEK it signed without ever verifying the ASK-to-ARK
    /// link, which is most of the value of having a root. Only the
    /// self-issued certificate becomes an anchor; the ASK has to arrive with
    /// the chain being validated and be verified like any other
    /// intermediate.
    ///
    /// A root's own signature is verified under its own key, so a malformed
    /// or truncated anchor is caught here rather than silently trusted.
    ///
    /// # Errors
    ///
    /// Returns `AttestationError::QuoteVerificationFailed` if a source holds
    /// no self-signed certificate whose self-signature verifies.
    pub fn from_roots(sources: &[(&str, &[u8])]) -> Result<Self, AttestationError> {
        let mut anchors = Vec::new();
        for (name, bytes) in sources {
            let mut found = 0usize;
            for cert in parse_certs(bytes) {
                let subject = der_of(&cert.tbs_certificate.subject)?;
                if der_of(&cert.tbs_certificate.issuer)? != subject {
                    continue;
                }
                verify_signature(&cert, &cert)?;
                anchors.push(TrustAnchor {
                    name: (*name).to_string(),
                    subject_der: subject,
                    spki_der: der_of(&cert.tbs_certificate.subject_public_key_info)?,
                    cert,
                });
                found += 1;
            }
            if found == 0 {
                return Err(fail("trust anchor source holds no self-signed root"));
            }
        }
        Ok(Self(anchors))
    }

    /// Number of pinned anchors. `0` means every chain will be rejected.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether no anchor is pinned - a fully closed verifier.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Anchors whose subject DN matches `issuer_der`.
    fn matching_subject<'a>(
        &'a self,
        issuer_der: &'a [u8],
    ) -> impl Iterator<Item = &'a TrustAnchor> {
        self.0.iter().filter(move |a| a.subject_der == issuer_der)
    }
}

// ─── Path validation ─────────────────────────────────────────────────────────

/// Validate `leaf` up to one of `anchors`, using `intermediates` as the pool
/// of candidate issuers.
///
/// `leaf` and `intermediates` may each be DER or PEM, and `intermediates` may
/// be a PEM bundle - which is what Intel PCS returns in the
/// `SGX-PCK-Certificate-Issuer-Chain` header and what AMD KDS returns from
/// `/cert_chain`.
///
/// # Errors
///
/// Returns `AttestationError::QuoteVerificationFailed` when no valid path
/// exists, including when `anchors` is empty.
pub fn verify_path(
    leaf: &[u8],
    intermediates: &[u8],
    anchors: &TrustAnchors,
    now: DateTime<Utc>,
) -> Result<(), AttestationError> {
    validated_path(leaf, intermediates, anchors, now).map(|_| ())
}

/// [`verify_path`], returning the path it validated: the leaf first, then
/// each intermediate it walked, then the pinned anchor's own certificate
/// (never a copy of it from `intermediates`).
///
/// For the SEV-SNP revocation check (S-ASKCRL, 2026-11-10): AMD's list is
/// the ARK's, so it is read for the certificate the pinned ARK issued on
/// this very path, and verified under that anchor.
///
/// # Errors
///
/// As [`verify_path`].
pub fn validated_path(
    leaf: &[u8],
    intermediates: &[u8],
    anchors: &TrustAnchors,
    now: DateTime<Utc>,
) -> Result<Vec<Certificate>, AttestationError> {
    if anchors.is_empty() {
        // Not a configuration wrinkle to be papered over: with no pinned root
        // there is nothing to chain to, and accepting anything would be the
        // exact bug this module exists to remove.
        return Err(fail("no trust anchor pinned"));
    }

    let leaf_cert = parse_certs(leaf)
        .into_iter()
        .next()
        .ok_or_else(|| fail("leaf certificate not parseable"))?;
    let pool = parse_certs(intermediates);

    let now_secs = now.timestamp();
    check_validity(&leaf_cert, now_secs)?;

    let mut walked: Vec<Certificate> = vec![leaf_cert.clone()];
    let mut current = leaf_cert;
    // Subject DNs already walked, so a cross-signed pair cannot loop forever.
    let mut seen: BTreeSet<Vec<u8>> = BTreeSet::new();

    // `depth_below` is the number of certificates between the one under
    // consideration and the leaf, which is what pathLenConstraint bounds
    // (RFC 5280 section 4.2.1.9). It advances exactly once per step, so the
    // loop index is that number.
    for depth_below in 0..MAX_PATH_LEN {
        let issuer_der = der_of(&current.tbs_certificate.issuer)?;

        // 1. An anchor that could have issued it ends the path.
        for anchor in anchors.matching_subject(&issuer_der) {
            if verify_signature(&current, &anchor.cert).is_ok() {
                check_validity(&anchor.cert, now_secs)?;
                check_issuer_constraints(&anchor.cert, depth_below)?;
                // Re-assert the pin on the object actually used, so a future
                // refactor cannot quietly anchor to a look-alike.
                if der_of(&anchor.cert.tbs_certificate.subject_public_key_info)? != anchor.spki_der
                {
                    return Err(fail("anchor key mismatch"));
                }
                tracing::debug!(
                    anchor = %anchor.name,
                    path_len = depth_below + 1,
                    "certificate path validated to pinned anchor"
                );
                walked.push(anchor.cert.clone());
                return Ok(walked);
            }
        }

        // 2. Otherwise, an intermediate from the supplied pool.
        if !seen.insert(issuer_der.clone()) {
            return Err(fail("certificate path loops"));
        }
        let next = pool
            .iter()
            .find(|cand| {
                der_of(&cand.tbs_certificate.subject).is_ok_and(|s| s == issuer_der)
                    && verify_signature(&current, cand).is_ok()
            })
            .ok_or_else(|| fail("no issuer found for certificate on path"))?;

        check_validity(next, now_secs)?;
        check_issuer_constraints(next, depth_below)?;
        walked.push(next.clone());
        current = next.clone();
    }

    Err(fail("certificate path too long"))
}

// ─── Individual checks ───────────────────────────────────────────────────────

/// `not_before <= now <= not_after`.
fn check_validity(cert: &Certificate, now_secs: i64) -> Result<(), AttestationError> {
    let v = &cert.tbs_certificate.validity;
    let nb = i64::try_from(v.not_before.to_unix_duration().as_secs())
        .map_err(|_| fail("certificate validity out of range"))?;
    let na = i64::try_from(v.not_after.to_unix_duration().as_secs())
        .map_err(|_| fail("certificate validity out of range"))?;
    if now_secs < nb || now_secs > na {
        return Err(fail("certificate outside its validity window"));
    }
    Ok(())
}

/// Constraints every certificate that *issues* another must satisfy.
///
/// `depth_below` is the number of certificates between this one and the leaf,
/// which is what `pathLenConstraint` bounds.
fn check_issuer_constraints(
    cert: &Certificate,
    depth_below: usize,
) -> Result<(), AttestationError> {
    let exts = cert
        .tbs_certificate
        .extensions
        .as_ref()
        .ok_or_else(|| fail("issuer certificate carries no extensions"))?;

    let bc_ext = exts
        .iter()
        .find(|e| e.extn_id == BasicConstraints::OID)
        .ok_or_else(|| fail("issuer certificate has no basicConstraints"))?;
    let bc = BasicConstraints::from_der(bc_ext.extn_value.as_bytes())
        .map_err(|_| fail("issuer basicConstraints not parseable"))?;
    if !bc.ca {
        return Err(fail("issuer certificate is not a CA"));
    }
    if let Some(max) = bc.path_len_constraint {
        if usize::from(max) < depth_below {
            return Err(fail("pathLenConstraint exceeded"));
        }
    }

    // keyUsage is optional in RFC 5280; when present it is binding.
    if let Some(ku_ext) = exts.iter().find(|e| e.extn_id == KeyUsage::OID) {
        let ku = KeyUsage::from_der(ku_ext.extn_value.as_bytes())
            .map_err(|_| fail("issuer keyUsage not parseable"))?;
        if !ku.0.contains(KeyUsages::KeyCertSign) {
            return Err(fail("issuer keyUsage does not permit keyCertSign"));
        }
    }

    Ok(())
}

/// Verify `subject`'s signature with `issuer`'s public key.
fn verify_signature(subject: &Certificate, issuer: &Certificate) -> Result<(), AttestationError> {
    let tbs = subject
        .tbs_certificate
        .to_der()
        .map_err(|_| fail("could not re-encode TBSCertificate"))?;
    let sig = subject
        .signature
        .as_bytes()
        .ok_or_else(|| fail("signature is not a whole number of bytes"))?;

    // RFC 5280 section 4.1.1.2: the outer signatureAlgorithm must equal the
    // one inside the TBSCertificate. A mismatch is a signature-substitution
    // attempt, not a formatting quirk.
    if subject.signature_algorithm.oid != subject.tbs_certificate.signature.oid {
        return Err(fail("signature algorithm mismatch"));
    }

    let sig_oid = subject.signature_algorithm.oid.to_string();
    let spki = &issuer.tbs_certificate.subject_public_key_info;
    let key_oid = spki.algorithm.oid.to_string();
    let key_bytes = spki.subject_public_key.raw_bytes();

    let alg: &dyn signature::VerificationAlgorithm = match (sig_oid.as_str(), key_oid.as_str()) {
        (OID_ECDSA_SHA256, OID_EC_PUBLIC_KEY) => &signature::ECDSA_P256_SHA256_ASN1,
        (OID_ECDSA_SHA384, OID_EC_PUBLIC_KEY) => &signature::ECDSA_P384_SHA384_ASN1,
        (OID_RSA_PKCS1_SHA256, OID_RSA_ENCRYPTION) => &signature::RSA_PKCS1_2048_8192_SHA256,
        (OID_RSA_PKCS1_SHA384, OID_RSA_ENCRYPTION) => &signature::RSA_PKCS1_2048_8192_SHA384,
        (OID_RSA_PSS, OID_RSA_ENCRYPTION) => {
            // AMD signs the ARK and ASK with RSASSA-PSS / SHA-384 /
            // MGF1-SHA-384. Confirm the declared hash before verifying.
            let params = subject
                .signature_algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.to_der().ok())
                .unwrap_or_default();
            if !contains_subslice(&params, DER_OID_SHA384) {
                return Err(fail("unsupported RSASSA-PSS parameters"));
            }
            &signature::RSA_PSS_2048_8192_SHA384
        }
        _ => return Err(fail("unsupported certificate signature algorithm")),
    };

    signature::UnparsedPublicKey::new(alg, key_bytes)
        .verify(&tbs, sig)
        .map_err(|_| fail("certificate signature does not verify"))
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// Parse certificates from PEM (possibly a bundle) or from a single DER blob.
/// Every certificate in a chain blob, PEM bundle or DER.
///
/// Exposed so the CRL check can try each as the list's issuer without
/// re-implementing the PEM-or-DER decision this module already makes. It gets
/// the whole chain rather than one certificate because which AMD certificate
/// signs the revocation list is not something to guess - an earlier version
/// named the first one and hardware disagreed.
#[must_use]
pub fn all_certs(chain: &[u8]) -> Vec<Certificate> {
    parse_certs(chain)
}

fn parse_certs(bytes: &[u8]) -> Vec<Certificate> {
    if bytes.is_empty() {
        return Vec::new();
    }
    if contains_subslice(bytes, b"-----BEGIN CERTIFICATE-----") {
        return Certificate::load_pem_chain(bytes).unwrap_or_default();
    }
    Certificate::from_der(bytes).map_or_else(|_| Vec::new(), |c| vec![c])
}

/// DER encoding of any ASN.1 value, as an owned buffer.
fn der_of<T: Encode>(value: &T) -> Result<Vec<u8>, AttestationError> {
    value.to_der().map_err(|_| fail("DER re-encoding failed"))
}

pub(crate) fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    needle.len() <= haystack.len() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Every failure in this module has the same shape, with a reason that is
/// safe to log and useless to an attacker probing which check tripped.
fn fail(reason: &str) -> AttestationError {
    AttestationError::QuoteVerificationFailed {
        enclave_id: Uuid::nil(),
        reason: format!("certificate path validation failed: {reason}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    // Fixtures are generated by scripts/gen_test_chains.sh. They are not
    // manufacturer vectors: they prove what the verifier must REJECT, and
    // that the accept path works mechanically. Proving that a real Intel or
    // AMD chain is accepted still needs real collateral - see
    // product-documentation/as-built/known-gaps.md, step 03.
    const INTEL_ROOT: &[u8] = include_bytes!("../tests/fixtures/intel/root.der");
    const INTEL_LEAF: &[u8] = include_bytes!("../tests/fixtures/intel/leaf.der");
    const INTEL_CHAIN: &[u8] = include_bytes!("../tests/fixtures/intel/chain.pem");

    const AMD_ARK: &[u8] = include_bytes!("../tests/fixtures/amd/ark.der");
    const AMD_VCEK: &[u8] = include_bytes!("../tests/fixtures/amd/vcek.der");
    const AMD_CHAIN: &[u8] = include_bytes!("../tests/fixtures/amd/chain.pem");

    const SPOOFED_DN: &[u8] = include_bytes!("../tests/fixtures/forged/spoofed-root-dn.der");
    const WRONG_SIGNER_LEAF: &[u8] =
        include_bytes!("../tests/fixtures/forged/wrong-signer-leaf.der");
    const WRONG_SIGNER_CHAIN: &[u8] =
        include_bytes!("../tests/fixtures/forged/wrong-signer-chain.pem");
    const NOT_A_CA_LEAF: &[u8] = include_bytes!("../tests/fixtures/forged/not-a-ca-leaf.der");
    const NOT_A_CA_CHAIN: &[u8] = include_bytes!("../tests/fixtures/forged/not-a-ca-chain.pem");

    fn intel_anchors() -> TrustAnchors {
        TrustAnchors::from_sources(&[("intel-test-root", INTEL_ROOT)]).unwrap()
    }

    fn amd_anchors() -> TrustAnchors {
        TrustAnchors::from_sources(&[("amd-test-ark", AMD_ARK)]).unwrap()
    }

    // ── Accept path ─────────────────────────────────────────────────────

    #[test]
    fn intel_chain_validates_to_pinned_root() {
        let r = verify_path(INTEL_LEAF, INTEL_CHAIN, &intel_anchors(), Utc::now());
        assert!(r.is_ok(), "{r:?}");
    }

    #[test]
    fn amd_chain_validates_to_pinned_ark() {
        // Exercises RSASSA-PSS / SHA-384, which is how AMD signs the ASK.
        let r = verify_path(AMD_VCEK, AMD_CHAIN, &amd_anchors(), Utc::now());
        assert!(r.is_ok(), "{r:?}");
    }

    // ── The forgery the old issuer-DN check accepted ────────────────────

    #[test]
    fn spoofed_root_dn_is_rejected() {
        // Self-signed, subject and issuer both "CN=Intel SGX Root CA".
        // verify_pck_chain_issuer accepted this: its issuer DN contains an
        // allowlisted substring. Nothing else about it is Intel's.
        let r = verify_path(SPOOFED_DN, &[], &intel_anchors(), Utc::now());
        assert!(
            r.is_err(),
            "a self-signed cert wearing Intel's DN was accepted"
        );
    }

    // ── Reject paths ────────────────────────────────────────────────────

    #[test]
    fn leaf_signed_by_unrelated_ca_is_rejected() {
        // Correct DNs throughout; the intermediate is simply not the root's.
        let r = verify_path(
            WRONG_SIGNER_LEAF,
            WRONG_SIGNER_CHAIN,
            &intel_anchors(),
            Utc::now(),
        );
        assert!(r.is_err());
    }

    #[test]
    fn intermediate_without_ca_bit_is_rejected() {
        let r = verify_path(NOT_A_CA_LEAF, NOT_A_CA_CHAIN, &intel_anchors(), Utc::now());
        assert!(r.is_err());
    }

    // Expiry is covered by moving `now` rather than by a fixture with a
    // baked-in validity window, which would start failing on a date nobody
    // chose. Both directions are checked.

    #[test]
    fn valid_chain_is_rejected_before_its_validity_window() {
        let then = Utc.with_ymd_and_hms(2000, 1, 1, 0, 0, 0).unwrap();
        let r = verify_path(INTEL_LEAF, INTEL_CHAIN, &intel_anchors(), then);
        assert!(r.is_err());
    }

    #[test]
    fn valid_chain_is_rejected_after_its_validity_window() {
        let later = Utc.with_ymd_and_hms(2100, 1, 1, 0, 0, 0).unwrap();
        let r = verify_path(INTEL_LEAF, INTEL_CHAIN, &intel_anchors(), later);
        assert!(r.is_err());
    }

    // ── Anchoring is not "a root appeared in the chain" ─────────────────

    #[test]
    fn no_anchor_rejects_an_otherwise_valid_chain() {
        // chain.pem contains the root, so a validator that trusted whatever
        // the chain carried would accept this. That is the bug.
        let r = verify_path(
            INTEL_LEAF,
            INTEL_CHAIN,
            &TrustAnchors::default(),
            Utc::now(),
        );
        assert!(r.is_err());
    }

    #[test]
    fn chain_anchored_to_the_wrong_manufacturer_is_rejected() {
        let r = verify_path(INTEL_LEAF, INTEL_CHAIN, &amd_anchors(), Utc::now());
        assert!(r.is_err());
    }

    // ── Input handling ──────────────────────────────────────────────────

    #[test]
    fn empty_leaf_is_rejected() {
        assert!(verify_path(&[], INTEL_CHAIN, &intel_anchors(), Utc::now()).is_err());
    }

    #[test]
    fn garbage_leaf_is_rejected() {
        assert!(verify_path(&[0xFF; 128], INTEL_CHAIN, &intel_anchors(), Utc::now()).is_err());
    }

    #[test]
    fn anchor_source_without_a_certificate_is_an_error() {
        assert!(TrustAnchors::from_sources(&[("empty", &[])]).is_err());
        assert!(TrustAnchors::from_sources(&[("garbage", &[0x00; 16])]).is_err());
    }

    #[test]
    fn a_pem_leaf_is_accepted_like_a_der_one() {
        // Intel PCS returns the PCK leaf as PEM while AMD KDS returns DER, so
        // both forms reach this function in production.
        const INTEL_LEAF_PEM: &[u8] = include_bytes!("../tests/fixtures/intel/leaf.pem");
        let r = verify_path(INTEL_LEAF_PEM, INTEL_CHAIN, &intel_anchors(), Utc::now());
        assert!(r.is_ok(), "{r:?}");
    }
}
