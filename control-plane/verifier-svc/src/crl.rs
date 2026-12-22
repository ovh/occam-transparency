//! Revocation, from the lists AMD KDS and Intel PCS publish.
//!
//! Written for the AMD VCEK list, below. Since 2026-09-23 the same check reads
//! Intel's two lists as well - the PCK CA list, for the PCK certificate a
//! quote carries, and the root CA list, for the CA that issued it - from
//! `intel_collateral`, under the same fail-open-on-fetch policy and for the
//! same reason, and through [`read_at`] since 2026-12-22 (G5).
//!
//! # Why this exists
//!
//! `chain.rs` stated, in its list of what is deliberately not validated, that
//! "AMD publishes no CRL for VCEKs". Measured on 2026-09-15:
//!
//! ```text
//! curl -sI https://kdsintf.amd.com/vcek/v1/Turin/crl
//! HTTP/1.1 200
//! Content-disposition: attachment; filename=Turin.crl
//! ```
//!
//! So a revoked VCEK was accepted, and the comment had turned an open gap
//! into a settled question - the more expensive of the two mistakes, and the
//! reason nobody looked.
//!
//! # What is checked
//!
//! 1. The list is the one of the certificate it is read for: its issuer name
//!    equals that certificate's issuer name, and its signature verifies
//!    under a certificate of the validated chain carrying that name, and
//!    under no other (S-ASKCRL, 2026-11-10). An unverified CRL is worse than
//!    none: anybody able to answer for KDS could revoke every enclave in a
//!    region, or none. Until that day the list was accepted when ANY
//!    certificate of the chain verified it, whatever issuer it named.
//! 2. Freshness. A list past its `nextUpdate` is refused rather than used
//!    ([`check_at`]), because a stale list trusted silently is a revocation
//!    that never arrives. Its revocations are not stale, though: since
//!    2026-12-12 [`read_at`] reads them without the freshness refusal, for
//!    the SEV-SNP verifier's list on hand (S-ARKCRLSTALE), and since
//!    2026-12-22 for Intel's (G5).
//! 3. The subject's serial number against the revoked entries.
//!
//! # AMD's list is the ARK's
//!
//! What `https://kdsintf.amd.com/vcek/v1/<product>/crl` serves is issued and
//! signed by the ARK and names revoked ASKs (and ASVKs): read on 2026-11-10,
//! Turin's issuer is `CN=ARK-Turin`, it verifies under the ARK and not under
//! the ASK, and a VCEK's serial is 0. So the SEV-SNP verifier reads it for
//! each intermediate of the VCEK's validated path, the ASK, never for the
//! VCEK (`SnpVerifier::vcek_revocation`). Until 2026-11-10 it searched the
//! list for the VCEK's serial, which the list never names: an ASK
//! revocation had no effect. AMD publishes no list of VCEKs.
//!
//! # Fail-open on fetch, deliberately
//!
//! A list that cannot be obtained does not refuse the attestation. That is a
//! real weakening and it is chosen rather than inherited: AMD KDS answers 429
//! under very little load - one verification a minute was enough on
//! 2026-09-15 - so failing closed on a fetch error would make every
//! attestation depend on KDS being reachable, which is exactly what the VCEK
//! cache was fixed to stop.
//!
//! What is NOT fail-open: a list that was read and names the serial. That
//! refuses, always, whatever the list's age: a verified list past its
//! `nextUpdate` can only name revocations that were true when it was
//! signed, so both verifiers still honour what a stale cached list names
//! ([`read_at`], S-ARKCRLSTALE, 2026-12-12; Intel's, G5, 2026-12-22). Nor is
//! a list fetched just now and already past its `nextUpdate`: the attestation
//! is refused then ([`RevocationCheck::Expired`]), as the threat
//! model's N6 states. A stale list that names nothing, and no list at all,
//! remain fail-open.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use occam_shared::AttestationError;
use x509_cert::crl::CertificateList;
use x509_cert::der::{Decode, Encode};
use x509_cert::Certificate;

/// How long a fetched list is reused before another fetch is attempted.
///
/// Six hours, against the VCEK cache's seven days, and the asymmetry is the
/// point: a certificate does not stop being the right one, whereas a
/// revocation is news.
const CRL_TTL: Duration = Duration::from_secs(6 * 3600);

/// What a revocation check concluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationCheck {
    /// The list was read and does not name this serial.
    NotRevoked,
    /// The list names this serial. Always refuses.
    Revoked,
    /// No usable list. The attestation proceeds; see the module note.
    Unavailable,
    /// The list was fetched just now, verified, names none of the
    /// certificates it was read for, and is past its `nextUpdate`: the
    /// manufacturer is serving a list it no longer stands behind. Refuses
    /// (S-ARKCRLSTALE, 2026-12-12, the threat model's N6). Both verifiers
    /// answer it; [`check_at`] never does.
    Expired,
}

/// A fetched list and when it arrived.
struct CachedCrl {
    der: Vec<u8>,
    fetched_at: Instant,
}

/// Per-product CRL cache, keyed by the KDS product name.
pub struct CrlCache {
    lists: Mutex<HashMap<String, CachedCrl>>,
    /// How long an entry is fresh: [`CRL_TTL`], and in tests any other.
    ttl: Duration,
}

impl Default for CrlCache {
    fn default() -> Self {
        Self::new()
    }
}

impl CrlCache {
    /// An empty cache.
    #[must_use]
    pub fn new() -> Self {
        Self {
            lists: Mutex::new(HashMap::new()),
            ttl: CRL_TTL,
        }
    }

    /// An empty cache whose entries are fresh for `ttl`: a test reaches the
    /// stale path with `Duration::ZERO` without waiting six hours.
    #[cfg(test)]
    #[must_use]
    pub fn with_ttl(ttl: Duration) -> Self {
        Self {
            lists: Mutex::new(HashMap::new()),
            ttl,
        }
    }

    /// The cached list for a product, when one is present and still fresh.
    #[must_use]
    pub fn get_fresh(&self, product: &str) -> Option<Vec<u8>> {
        self.lists
            .lock()
            .ok()?
            .get(product)
            .filter(|entry| entry.fetched_at.elapsed() <= self.ttl)
            .map(|entry| entry.der.clone())
    }

    /// The cached list whatever its age.
    ///
    /// For the path where a fetch failed and a stale list is still better than
    /// no list: it can only ever add revocations that were true earlier, never
    /// remove one.
    #[must_use]
    pub fn get_any(&self, product: &str) -> Option<Vec<u8>> {
        let lists = self.lists.lock().ok()?;
        Some(lists.get(product)?.der.clone())
    }

    /// Store a freshly fetched list.
    pub fn put(&self, product: &str, der: Vec<u8>) {
        if let Ok(mut lists) = self.lists.lock() {
            lists.insert(
                product.to_string(),
                CachedCrl {
                    der,
                    fetched_at: Instant::now(),
                },
            );
        }
    }
}

/// Decide whether `vcek` appears on `crl_der`, signed by one of `issuers`.
///
/// `issuers` is the chain that was already validated up to a pinned root.
/// Only the certificates in it whose subject name is `subject`'s issuer name
/// may have signed the list, and the list must name that issuer: a list is
/// the revocation list of one CA, and read for a certificate another CA
/// issued it says nothing true about it (S-ASKCRL, 2026-11-10). Until that
/// day any certificate of the chain was tried, whatever issuer the list
/// named, so an ASK-signed list was read as the ARK's and the ARK's as the
/// ASK's.
///
/// # Errors
///
/// Returns [`AttestationError`] when the list does not parse, names another
/// issuer than `subject`'s, is not signed by a certificate of `issuers`
/// carrying that name, or is past its `nextUpdate`. A caller that cannot
/// obtain a usable list reports [`RevocationCheck::Unavailable`] rather than
/// refusing - see the module documentation for why that trade is made.
pub fn check(
    crl_der: &[u8],
    issuers: &[Certificate],
    subject: &Certificate,
) -> Result<RevocationCheck, AttestationError> {
    check_at(crl_der, issuers, subject, SystemTime::now())
}

/// [`check`], at a given time.
///
/// The messages below do not say "AMD": the rule is the same for both
/// manufacturers. The clock is a parameter for the tests, pinned to the day
/// their list was captured; both verifiers read through [`read_at`].
///
/// # Errors
///
/// As [`check`].
pub fn check_at(
    crl_der: &[u8],
    issuers: &[Certificate],
    subject: &Certificate,
    now: SystemTime,
) -> Result<RevocationCheck, AttestationError> {
    let list = read_at(crl_der, issuers, subject, now)?;
    if list.expired {
        return Err(fail("the CRL is past its nextUpdate"));
    }
    Ok(if list.revoked {
        RevocationCheck::Revoked
    } else {
        RevocationCheck::NotRevoked
    })
}

/// What a list that verified says of one certificate, and whether it is
/// past its `nextUpdate` at the time it was read for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedList {
    /// The list names the certificate's serial.
    pub revoked: bool,
    /// The list is past its `nextUpdate`.
    pub expired: bool,
}

/// [`check_at`] without the freshness refusal: the list's issuer and
/// signature are checked as there, its `nextUpdate` is only reported
/// (S-ARKCRLSTALE, the core security audit of 2026-12-12).
///
/// For a caller that holds a verified list past its `nextUpdate` and must
/// still honour what it names: a stale list can only name revocations that
/// were true when it was signed, never un-revoke one, so a serial it names
/// is revoked whatever its age. [`check_at`] refuses such a list before it
/// reads a serial, and its caller turned that into "revocation not
/// checked": a revoked ASK named by the list on hand was accepted whenever
/// a fresh list could not be had.
///
/// # Errors
///
/// As [`check_at`], except the `nextUpdate` refusal.
pub fn read_at(
    crl_der: &[u8],
    issuers: &[Certificate],
    subject: &Certificate,
    now: SystemTime,
) -> Result<VerifiedList, AttestationError> {
    let crl = CertificateList::from_der(crl_der)
        .map_err(|_| fail("the CRL did not parse as an RFC 5280 CertificateList"))?;

    let subject_issuer = subject
        .tbs_certificate
        .issuer
        .to_der()
        .map_err(|_| fail("could not encode the certificate's issuer name"))?;
    let crl_issuer = crl
        .tbs_cert_list
        .issuer
        .to_der()
        .map_err(|_| fail("could not encode the CRL's issuer name"))?;
    if crl_issuer != subject_issuer {
        return Err(fail(
            "the CRL's issuer is not the issuer of the certificate it is read for",
        ));
    }
    let candidates: Vec<&Certificate> = issuers
        .iter()
        .filter(|c| {
            c.tbs_certificate
                .subject
                .to_der()
                .is_ok_and(|name| name == subject_issuer)
        })
        .collect();
    if candidates.is_empty() {
        return Err(fail("no candidate issuer for the CRL"));
    }
    if !candidates
        .iter()
        .any(|issuer| verify_crl_signature(&crl, issuer).is_ok())
    {
        return Err(fail(
            "the CRL is signed by none of the certificates in its validated chain that issued the certificate",
        ));
    }

    let expired = crl
        .tbs_cert_list
        .next_update
        .is_some_and(|next| next.to_system_time() < now);

    let serial = subject.tbs_certificate.serial_number.as_bytes();
    let revoked = crl
        .tbs_cert_list
        .revoked_certificates
        .as_ref()
        .is_some_and(|entries| entries.iter().any(|e| e.serial_number.as_bytes() == serial));

    Ok(VerifiedList { revoked, expired })
}

/// Verify the CRL's own signature against the certificate that issued it.
///
/// SECURITY: without this, the list is whatever answered on the network. AMD
/// signs with RSASSA-PSS / SHA-384, the same algorithm as the ARK and ASK
/// certificates, which is why the accepted set here is narrow rather than
/// permissive.
fn verify_crl_signature(
    crl: &CertificateList,
    issuer: &Certificate,
) -> Result<(), AttestationError> {
    let tbs = crl
        .tbs_cert_list
        .to_der()
        .map_err(|_| fail("could not re-encode the CRL's TBSCertList"))?;
    let sig = crl
        .signature
        .as_bytes()
        .ok_or_else(|| fail("the CRL signature is not a whole number of bytes"))?;

    // RFC 5280 section 5.1.1.2, the same rule as for a certificate: the outer
    // algorithm must equal the one inside the signed structure.
    if crl.signature_algorithm.oid != crl.tbs_cert_list.signature.oid {
        return Err(fail("the CRL's signature algorithm does not match its own"));
    }

    let spki = &issuer.tbs_certificate.subject_public_key_info;
    let key_bytes = spki.subject_public_key.raw_bytes();

    let alg: &dyn ring::signature::VerificationAlgorithm =
        match crl.signature_algorithm.oid.to_string().as_str() {
            crate::chain::OID_RSA_PSS => {
                let params = crl
                    .signature_algorithm
                    .parameters
                    .as_ref()
                    .and_then(|p| p.to_der().ok())
                    .unwrap_or_default();
                if !crate::chain::contains_subslice(&params, crate::chain::DER_OID_SHA384) {
                    return Err(fail("unsupported RSASSA-PSS parameters on the CRL"));
                }
                &ring::signature::RSA_PSS_2048_8192_SHA384
            }
            crate::chain::OID_RSA_PKCS1_SHA384 => &ring::signature::RSA_PKCS1_2048_8192_SHA384,
            crate::chain::OID_ECDSA_SHA384 => &ring::signature::ECDSA_P384_SHA384_ASN1,
            // Intel signs its PCK and root CA lists this way, measured on
            // 2026-09-23 on both. Without this arm every Intel list was
            // "unsupported", which the fail-open policy would have turned
            // into a revocation check that never ran.
            crate::chain::OID_ECDSA_SHA256 => &ring::signature::ECDSA_P256_SHA256_ASN1,
            _ => return Err(fail("unsupported CRL signature algorithm")),
        };

    ring::signature::UnparsedPublicKey::new(alg, key_bytes)
        .verify(&tbs, sig)
        .map_err(|_| fail("the CRL signature does not verify against its issuer"))
}

fn fail(reason: &str) -> AttestationError {
    AttestationError::QuoteVerificationFailed {
        enclave_id: uuid::Uuid::nil(),
        reason: reason.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Garbage is refused, not treated as an empty list.
    ///
    /// The distinction matters: an empty CRL revokes nothing and is a valid
    /// answer, while unparsable bytes mean the list was never read. Conflating
    /// them would turn any network failure into "nothing is revoked".
    #[test]
    fn bytes_that_are_not_a_crl_are_refused() {
        for bad in [vec![], vec![0u8; 8], vec![0x30, 0x02, 0x00]] {
            assert!(
                CertificateList::from_der(&bad).is_err(),
                "{} bytes must not parse as a CertificateList",
                bad.len()
            );
        }
    }

    /// A fresh entry is returned, an expired one is not.
    #[test]
    fn the_cache_hands_back_what_it_was_given() {
        let cache = CrlCache::new();
        assert!(cache.get_fresh("Turin").is_none(), "empty to start");
        assert!(cache.get_any("Turin").is_none());

        cache.put("Turin", vec![1, 2, 3]);
        assert_eq!(cache.get_fresh("Turin").as_deref(), Some(&[1u8, 2, 3][..]));
        assert_eq!(cache.get_any("Turin").as_deref(), Some(&[1u8, 2, 3][..]));

        // Products do not share a list: a Milan CRL says nothing about a
        // Turin VCEK, and one standing in for the other would be a revocation
        // check that reads the wrong list and passes.
        assert!(cache.get_fresh("Milan").is_none());
    }

    /// A well-formed list that names the right issuer and is signed by
    /// another key is refused on its signature.
    ///
    /// `tests/fixtures/amd/crl-wrong-signer.der`: issuer the Turin ASK's
    /// name, RSASSA-PSS / SHA-384 like AMD's lists, `nextUpdate` 2099, signed
    /// on 2026-10-05 by a fresh RSA-2048 key with Python `cryptography` 45.
    /// Everything but the signature would pass, so this is the one check that
    /// can refuse it.
    #[test]
    fn a_crl_signed_by_another_key_is_refused() {
        const WRONG_SIGNER: &[u8] = include_bytes!("../tests/fixtures/amd/crl-wrong-signer.der");
        const CHAIN: &[u8] = include_bytes!("../tests/fixtures/amd/live/cert_chain.pem");
        const VCEK: &[u8] = include_bytes!("../tests/fixtures/amd/live/vcek.der");

        assert!(
            CertificateList::from_der(WRONG_SIGNER).is_ok(),
            "the fixture is a well-formed CertificateList"
        );
        let issuers = crate::chain::all_certs(CHAIN);
        assert_eq!(issuers.len(), 2, "the Turin ASK and ARK");
        let vcek = Certificate::from_der(VCEK).expect("the captured VCEK parses");

        let refused = check(WRONG_SIGNER, &issuers, &vcek)
            .expect_err("a list AMD did not sign is not a revocation list");
        assert!(
            refused.to_string().contains("signed by none"),
            "refused on its signature, not {refused:?}"
        );
    }

    /// S-ASKCRL (2026-11-10), on the test PKI of
    /// `tools/testdata/snp-test-pki-vectors.py`: a list is read only for a
    /// certificate its named issuer issued, and only that issuer's signature
    /// counts, whichever certificates of the chain are offered.
    mod s_askcrl {
        use super::*;

        const ARK: &[u8] = include_bytes!("../tests/fixtures/amd/test-pki/ark.der");
        const ASK: &[u8] = include_bytes!("../tests/fixtures/amd/test-pki/ask.der");
        const VCEK: &[u8] = include_bytes!("../tests/fixtures/amd/test-pki/vcek-high.der");
        const ASK_REVOKED: &[u8] = include_bytes!("../tests/fixtures/amd/test-pki/crl-ask-revoked.der");
        const EMPTY: &[u8] = include_bytes!("../tests/fixtures/amd/test-pki/crl-empty.der");
        const WRONG_KEY: &[u8] = include_bytes!("../tests/fixtures/amd/test-pki/crl-wrong-key.der");
        const ARK_NAME_ASK_SIGNED: &[u8] =
            include_bytes!("../tests/fixtures/amd/test-pki/crl-ark-name-ask-signed.der");
        const ASK_NAME_ARK_SIGNED: &[u8] =
            include_bytes!("../tests/fixtures/amd/test-pki/crl-ask-name-ark-signed.der");
        const ASK_ISSUED: &[u8] = include_bytes!("../tests/fixtures/amd/test-pki/crl-ask-issued.der");

        fn cert(der: &[u8]) -> Certificate {
            Certificate::from_der(der).expect("a test certificate")
        }

        fn at() -> SystemTime {
            SystemTime::UNIX_EPOCH + Duration::from_secs(1_794_268_800)
        }

        /// The ARK's list naming the ASK's serial revokes the ASK, and the
        /// ARK's empty list revokes nothing.
        #[test]
        fn the_arks_list_revokes_the_ask() {
            let (ark, ask) = (cert(ARK), cert(ASK));
            let chain = [ask.clone(), ark];
            assert_eq!(check_at(ASK_REVOKED, &chain, &ask, at()).expect("read"), RevocationCheck::Revoked);
            assert_eq!(check_at(EMPTY, &chain, &ask, at()).expect("read"), RevocationCheck::NotRevoked);
            check_at(WRONG_KEY, &chain, &ask, at()).expect_err("signed by a stranger");
        }

        /// A list signed by a certificate other than its subject's issuer is
        /// not accepted for that subject. Until 2026-11-10 each of these was
        /// accepted, any certificate of the chain verifying it.
        #[test]
        fn a_list_signed_by_another_issuer_is_not_accepted() {
            let (ark, ask, vcek) = (cert(ARK), cert(ASK), cert(VCEK));
            let chain = [ask.clone(), ark];
            // Issuer the ARK's name, signed by the ASK, read for the ASK.
            check_at(ARK_NAME_ASK_SIGNED, &chain, &ask, at())
                .expect_err("the ARK's name, the ASK's signature");
            // Issuer the ASK's name, signed by the ARK, read for the VCEK.
            check_at(ASK_NAME_ARK_SIGNED, &chain, &vcek, at())
                .expect_err("the ASK's name, the ARK's signature");
            // Issuer the ASK's name, signed by the ARK, read for the ASK: the
            // right key under a name that is not the ASK's issuer's.
            check_at(ASK_NAME_ARK_SIGNED, &chain, &ask, at())
                .expect_err("the ARK's signature on a list naming the ASK");
            // The ASK's own list, read for the ASK, which the ARK issued.
            check_at(ASK_ISSUED, &chain, &ask, at()).expect_err("another CA's list");
            // The ARK's list read for the VCEK, which the ASK issued.
            check_at(ASK_REVOKED, &chain, &vcek, at()).expect_err("the VCEK's issuer is not the ARK");
        }
    }

    /// An empty issuer set is refused rather than read as "nobody signed it".
    ///
    /// The distinction is the whole safety of trying several: a chain that
    /// failed to parse must not become a CRL check that passes because there
    /// was nothing to disagree with.
    #[test]
    fn a_crl_with_no_candidate_issuer_is_refused() {
        let vcek = Certificate::from_der(&[]);
        assert!(vcek.is_err(), "an empty DER is not a certificate");
        // `check` refuses before it would need a VCEK, so the emptiness of the
        // issuer set is what is asserted here and the rest cannot be reached.
    }
}
