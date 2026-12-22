//! Intel collateral for one quote: fetched, cached, verified and appraised.
//!
//! # Why this module exists
//!
//! Until 2026-09-23 the SGX and TDX verifiers looked their TCB verdict up in
//! `PckCache`, which nothing had ever written an Intel entry into, so every
//! Intel attestation was refused as `Unknown`. The documentation said the
//! cause was a missing PCS subscription key. It was not: the key is not
//! needed (measured, see `collateral_client`), and the verdict was never
//! computed because nothing asked Intel for anything.
//!
//! This is the asking, in one place, so that two Intel paths could not grow
//! two readings of the same collateral - SGX and TDX until SGX was removed on
//! 2026-10-02, TDX alone since:
//!
//! 1. **Revocation** - the PCK certificate against its CA's list, and that CA
//!    against the root's list. A listed serial is `Revoked`, always.
//! 2. **QE identity** - whether the enclave that signed the QE report is
//!    Intel's Quoting Enclave, and how current it is.
//! 3. **TCB info** - the platform level for the PCK certificate's FMSPC, and
//!    for TDX the TDX module's.
//!
//! and the answer is the worst of the three ([`crate::intel_tcb::converge`]).
//!
//! # Failure modes, and which way each one falls
//!
//! | What fails | Result |
//! |---|---|
//! | a revocation list cannot be fetched or verified, and none is cached | proceed - the same fail-open trade as the AMD list, for the same reason, logged at `error` |
//! | a list names the PCK or its CA | `Revoked`, a list past its `nextUpdate` included (G5, 2026-12-22) |
//! | the cached list is past its `nextUpdate` and names neither | proceed, logged at `error`: it says nothing current |
//! | a list Intel serves just now is past its `nextUpdate` and names neither | `Unknown`, refused, as the AMD list is (the threat model's N6; it proceeded until 2026-12-22) |
//! | the QE, or the TDX module, is not the one Intel publishes | refused, `QuoteVerificationFailed` - a foreign enclave is not an out-of-date one |
//! | a document cannot be fetched, is unsigned, stale, or for another platform | `Unknown`, refused by the verifier |
//!
//! # Caching
//!
//! A document or list is reused for [`DOCUMENT_TTL`] / [`CRL_TTL`] after it
//! has **verified**; nothing unverified is kept. When a fetch fails, a cached
//! copy of any age is used instead, and the verification that follows still
//! enforces its `nextUpdate` - a stale copy yields `Unknown`, not a verdict.
//! Air-gap mode therefore keeps Intel attestations working for as long as the
//! cached documents are current, which is about a month for Intel's.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use chrono::{DateTime, Utc};
use uuid::Uuid;
use x509_cert::der::Encode as _;
use x509_cert::Certificate;

use occam_shared::tcb_refusal::TcbRefusalCause;
use occam_shared::types::TcbStatus;
use occam_shared::AttestationError;

use crate::collateral_client::{CollateralFetcher, IntelCrl, IntelDocument, IntelSignedDocument};
use crate::crl::RevocationCheck;
use crate::intel_tcb::{self, IntelTee, TdTcb};
use crate::pck_ext::PckExtensions;
use crate::qe_cert_data::SignatureSection;

/// How long a verified TCB info or QE identity is reused before it is fetched
/// again. Intel reissues both daily with a month's `nextUpdate`, so an hour
/// costs at most an hour of lag on a new advisory.
const DOCUMENT_TTL: Duration = Duration::from_secs(3600);

/// How long a verified revocation list is reused - `crl.rs`'s six hours.
const CRL_TTL: Duration = Duration::from_secs(6 * 3600);

/// Whether an Intel TCB status refuses the attestation.
///
/// One function for the Intel verifiers. The lists were written out
/// separately in `sgx_verifier` (removed 2026-10-02) and `tdx_verifier`,
/// identically, and both
/// accepted `ConfigurationAndSwHardeningNeeded` while refusing
/// `ConfigurationNeeded` - a status strictly worse than one they refused.
///
/// Accepted: `UpToDate` and `SwHardeningNeeded`. Everything else is refused,
/// `Unknown` included; a policy may be stricter, never looser.
#[must_use]
pub const fn intel_tcb_status_is_refused(status: TcbStatus) -> bool {
    !matches!(status, TcbStatus::UpToDate | TcbStatus::SwHardeningNeeded)
}

/// Intel's verdict on one quote, what it rests on, and what a refusal of it
/// would be said to rest on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntelAppraisal {
    /// The verdict, the worst of the QE's and the platform's.
    pub status: TcbStatus,
    /// The matched level, module and QE verdict (`cpu_claims.intel_tcb`);
    /// `None` when the verdict rests on no published level.
    pub detail: Option<occam_shared::types::IntelTcbClaims>,
    /// What a refusal of `status` rests on, for `tcb_refusal` (2026-12-08).
    pub cause: TcbRefusalCause,
}

/// What a refused Intel verdict rests on: no TCB info for this platform, or
/// no QE identity, is the collateral (the service's side); a TCB info and no
/// level matched is a platform below every level Intel publishes; a matched
/// level is Intel's verdict on it.
const fn refusal_cause(had_document: bool, qe: TcbStatus, matched: bool) -> TcbRefusalCause {
    if !had_document || matches!(qe, TcbStatus::Unknown) {
        TcbRefusalCause::IntelCollateralUnavailable
    } else if matched {
        TcbRefusalCause::IntelVerdict
    } else {
        TcbRefusalCause::IntelBelowEveryLevel
    }
}

/// A verified value and when it was fetched.
struct Cached<T> {
    value: T,
    fetched_at: Instant,
}

/// Fetches, caches and appraises Intel collateral. One is held by the TDX
/// verifier; co-attestation holds its own over the same fetcher.
pub struct IntelCollateral {
    fetcher: Arc<dyn CollateralFetcher>,
    documents: Mutex<HashMap<IntelDocument, Cached<IntelSignedDocument>>>,
    crls: Mutex<HashMap<IntelCrl, Cached<Vec<u8>>>>,
}

impl IntelCollateral {
    /// Appraise through `fetcher`, which is the air-gap-aware one in
    /// production.
    #[must_use]
    pub fn new(fetcher: Arc<dyn CollateralFetcher>) -> Self {
        Self {
            fetcher,
            documents: Mutex::new(HashMap::new()),
            crls: Mutex::new(HashMap::new()),
        }
    }

    /// Intel's verdict for a quote whose PCK chain, QE report and signature
    /// have **already** been verified - see the module note for the order.
    ///
    /// `td` is the TD report's TCB; `None` claims no TCB status (it was
    /// SGX's, removed on 2026-10-02).
    ///
    /// # Errors
    ///
    /// [`AttestationError::QuoteVerificationFailed`] when the Quoting Enclave
    /// or the TDX module is not the one Intel publishes. Every *absence* of a
    /// verdict is `Ok(TcbStatus::Unknown)` instead, which the caller refuses.
    pub async fn appraise(
        &self,
        tee: IntelTee,
        section: &SignatureSection,
        pck: &PckExtensions,
        td: Option<&TdTcb>,
        now: DateTime<Utc>,
    ) -> Result<TcbStatus, AttestationError> {
        Ok(self.appraise_with_detail(tee, section, pck, td, now).await?.status)
    }

    /// [`Self::appraise`], and what the verdict rests on (2026-10-02): the
    /// matched level with its date and advisories, the TCB info document, the
    /// TDX module and the QE verdict, for the Attestation Result's
    /// `cpu_claims.intel_tcb`. The detail is `None` when the verdict rests on
    /// no published level - revoked, unfetchable, unverifiable or unmatched -
    /// and is read from the same document and the same match as the verdict.
    ///
    /// The appraisal also says what a refusal of its status would rest on
    /// (2026-12-08, [`IntelAppraisal::cause`]), for the customer.
    ///
    /// # Errors
    ///
    /// As [`Self::appraise`].
    pub async fn appraise_with_detail(
        &self,
        tee: IntelTee,
        section: &SignatureSection,
        pck: &PckExtensions,
        td: Option<&TdTcb>,
        now: DateTime<Utc>,
    ) -> Result<IntelAppraisal, AttestationError> {
        match self.revocation(section, pck, now).await {
            RevocationCheck::Revoked => {
                return Ok(IntelAppraisal {
                    status: TcbStatus::Revoked,
                    detail: None,
                    cause: TcbRefusalCause::IntelRevoked,
                });
            }
            RevocationCheck::Expired => {
                return Ok(IntelAppraisal {
                    status: TcbStatus::Unknown,
                    detail: None,
                    cause: TcbRefusalCause::IntelCollateralUnavailable,
                });
            }
            RevocationCheck::NotRevoked | RevocationCheck::Unavailable => {}
        }
        let qe = self.qe_status(tee, section, now).await?;
        let (platform, info) = self.platform_status(tee, pck, td, now).await?;
        let status = intel_tcb::converge(qe, platform);
        let had_document = info.is_some();
        let detail = info.and_then(|info| intel_tcb::tcb_detail(&info, &pck.tcb, td, qe));
        let cause = refusal_cause(had_document, qe, detail.is_some());
        tracing::info!(
            tee = tee.path(),
            fmspc = %pck.fmspc_hex(),
            qe_status = %qe,
            platform_status = %platform,
            tcb_status = %status,
            cause = ?cause,
            "Intel collateral appraised"
        );
        Ok(IntelAppraisal { status, detail, cause })
    }

    /// The QE identity's verdict on the QE report.
    async fn qe_status(
        &self,
        tee: IntelTee,
        section: &SignatureSection,
        now: DateTime<Utc>,
    ) -> Result<TcbStatus, AttestationError> {
        let document = IntelDocument::QeIdentity { tee };
        let Some((signed, fetched)) = self.document(document).await else {
            return Ok(TcbStatus::Unknown);
        };
        let identity = match intel_tcb::verified_qe_identity(
            &signed.body,
            &signed.issuer_chain,
            now,
        ) {
            Ok(identity) => identity,
            Err(e) => {
                tracing::error!(error = %e, "Intel QE identity unusable: no QE status is claimed");
                return Ok(TcbStatus::Unknown);
            }
        };
        if fetched {
            self.remember_document(document, signed);
        }
        intel_tcb::appraise_qe_identity(&identity, tee, &section.qe_report, now).map_err(refuse)
    }

    /// The TCB info's verdict on the platform, and for TDX on its module -
    /// with the verified document it was read from, once it is known to be
    /// this platform's, for the result's record.
    async fn platform_status(
        &self,
        tee: IntelTee,
        pck: &PckExtensions,
        td: Option<&TdTcb>,
        now: DateTime<Utc>,
    ) -> Result<(TcbStatus, Option<intel_tcb::TcbInfo>), AttestationError> {
        let document = IntelDocument::TcbInfo {
            tee,
            fmspc: pck.fmspc,
        };
        let Some((signed, fetched)) = self.document(document).await else {
            return Ok((TcbStatus::Unknown, None));
        };
        let info = match intel_tcb::verified_tcb_info(&signed.body, &signed.issuer_chain, now) {
            Ok(info) => info,
            Err(e) => {
                tracing::error!(error = %e, "Intel TCB info unusable: no TCB status is claimed");
                return Ok((TcbStatus::Unknown, None));
            }
        };
        if fetched {
            self.remember_document(document, signed);
        }

        // Intel signed a document for *some* platform; it must be this one.
        let pceid = format!("{:02x}{:02x}", pck.pceid[0], pck.pceid[1]);
        if !info.fmspc.eq_ignore_ascii_case(&pck.fmspc_hex())
            || !info.pce_id.eq_ignore_ascii_case(&pceid)
        {
            tracing::error!(
                requested = %pck.fmspc_hex(),
                served = %info.fmspc,
                "Intel TCB info is for another platform: no TCB status is claimed"
            );
            return Ok((TcbStatus::Unknown, None));
        }

        let status = match (tee, td) {
            (IntelTee::Tdx, Some(td)) => {
                intel_tcb::check_tdx_module(&info, td).map_err(refuse)?;
                intel_tcb::select_tdx_tcb_status(&info, &pck.tcb, td, now)
            }
            (IntelTee::Tdx, None) => {
                tracing::error!("a TDX appraisal was asked for without a TD report");
                return Ok((TcbStatus::Unknown, None));
            }
        };
        Ok((status, Some(info)))
    }

    /// What Intel's lists say of the PCK certificate and of the CA that
    /// issued it: `Revoked` when either is named, `Expired` when a list Intel
    /// served just now is past its `nextUpdate` and names neither.
    ///
    /// Fail-open on a list that is missing - see the module note - and logged
    /// at `error` when one could not be read.
    async fn revocation(
        &self,
        section: &SignatureSection,
        pck: &PckExtensions,
        now: DateTime<Utc>,
    ) -> RevocationCheck {
        let Some(leaf) = crate::chain::all_certs(&section.pck.leaf)
            .into_iter()
            .next()
        else {
            return RevocationCheck::Unavailable;
        };
        let Ok(leaf_issuer) = leaf.tbs_certificate.issuer.to_der() else {
            return RevocationCheck::Unavailable;
        };
        // Candidates for the PCK CA: only certificates carrying the leaf's
        // issuer name. The path to the pinned root has already been validated,
        // so the real CA is among them.
        let cas: Vec<Certificate> = crate::chain::all_certs(&section.pck.issuers)
            .into_iter()
            .filter(|c| {
                c.tbs_certificate
                    .subject
                    .to_der()
                    .is_ok_and(|s| s == leaf_issuer)
            })
            .collect();
        let root: Vec<Certificate> = crate::chain::all_certs(crate::anchors::intel_root_pem());

        let mut verdict = self.listed(IntelCrl::Pck(pck.ca), &cas, &leaf, now).await;
        if verdict == RevocationCheck::Revoked {
            tracing::error!("Intel has revoked this PCK certificate");
            return verdict;
        }
        for ca in &cas {
            match self.listed(IntelCrl::Root, &root, ca, now).await {
                RevocationCheck::Revoked => {
                    tracing::error!("Intel has revoked the CA that issued this PCK certificate");
                    return RevocationCheck::Revoked;
                }
                // Kept for the end: a CA not read yet may be named.
                RevocationCheck::Expired => verdict = RevocationCheck::Expired,
                RevocationCheck::NotRevoked | RevocationCheck::Unavailable => {}
            }
        }
        verdict
    }

    /// What `crl`, signed by one of `issuers`, says of `subject`.
    ///
    /// The rules of `SnpVerifier::vcek_revocation` (S-ARKCRLSTALE, G5): a
    /// verified list revokes what it names whatever its age, for a
    /// revocation is never undone; past its `nextUpdate` and naming nothing,
    /// the cached one is no list at all and the one served just now is
    /// `Expired`; one served just now that does not verify is not cached and
    /// does not stand in for the one that is.
    async fn listed(
        &self,
        crl: IntelCrl,
        issuers: &[Certificate],
        subject: &Certificate,
        now: DateTime<Utc>,
    ) -> RevocationCheck {
        let read = |der: &[u8]| {
            crate::crl::read_at(der, issuers, subject, SystemTime::from(now)).map(|list| {
                if list.revoked {
                    RevocationCheck::Revoked
                } else if list.expired {
                    RevocationCheck::Expired
                } else {
                    RevocationCheck::NotRevoked
                }
            })
        };
        let on_hand = |der: &[u8]| match read(der) {
            Ok(RevocationCheck::Expired) => {
                tracing::error!(url = %crl.url(), "the cached Intel CRL is past its nextUpdate and does not name this certificate - revocation NOT checked");
                RevocationCheck::Unavailable
            }
            Ok(verdict) => verdict,
            Err(e) => {
                tracing::error!(url = %crl.url(), error = %e, "the cached Intel CRL is unusable - revocation NOT checked");
                RevocationCheck::Unavailable
            }
        };
        if let Some(der) = fresh(&self.crls, &crl, CRL_TTL) {
            return on_hand(&der);
        }
        match self.fetcher.fetch_intel_crl(crl).await {
            Ok(der) => match read(&der) {
                Ok(RevocationCheck::Expired) => {
                    tracing::error!(url = %crl.url(), "the CRL Intel served is past its nextUpdate - not cached, the attestation refused (threat model N6)");
                    return RevocationCheck::Expired;
                }
                Ok(verdict) => {
                    remember(&self.crls, crl, der);
                    return verdict;
                }
                Err(e) => {
                    tracing::error!(url = %crl.url(), error = %e, "the CRL Intel served does not verify - not cached; falling back to any cached list");
                }
            },
            Err(e) => {
                tracing::warn!(url = %crl.url(), error = %e, "Intel CRL could not be fetched - falling back to any cached list");
            }
        }
        let Some(der) = any(&self.crls, &crl) else {
            tracing::error!(url = %crl.url(), "no Intel CRL available - revocation NOT checked");
            return RevocationCheck::Unavailable;
        };
        on_hand(&der)
    }

    /// A document, and whether it was fetched just now (and so is not cached
    /// until it verifies). `None` when there is neither a fetch nor a copy.
    async fn document(&self, document: IntelDocument) -> Option<(IntelSignedDocument, bool)> {
        if let Some(signed) = fresh(&self.documents, &document, DOCUMENT_TTL) {
            return Some((signed, false));
        }
        match self.fetcher.fetch_intel_document(document).await {
            Ok(signed) => Some((signed, true)),
            Err(e) => {
                tracing::warn!(url = %document.url(), error = %e, "Intel PCS document could not be fetched - falling back to any cached copy");
                let copy = any(&self.documents, &document);
                if copy.is_none() {
                    tracing::error!(url = %document.url(), "no copy of this Intel document: no verdict can be given");
                }
                copy.map(|signed| (signed, false))
            }
        }
    }

    fn remember_document(&self, document: IntelDocument, signed: IntelSignedDocument) {
        remember(&self.documents, document, signed);
    }
}

/// The cached value for `key` when it is younger than `ttl`.
fn fresh<K: Eq + Hash, V: Clone>(
    map: &Mutex<HashMap<K, Cached<V>>>,
    key: &K,
    ttl: Duration,
) -> Option<V> {
    map.lock()
        .ok()?
        .get(key)
        .filter(|entry| entry.fetched_at.elapsed() <= ttl)
        .map(|entry| entry.value.clone())
}

/// The cached value for `key` whatever its age - for when a fetch failed.
fn any<K: Eq + Hash, V: Clone>(map: &Mutex<HashMap<K, Cached<V>>>, key: &K) -> Option<V> {
    Some(map.lock().ok()?.get(key)?.value.clone())
}

fn remember<K: Eq + Hash, V>(map: &Mutex<HashMap<K, Cached<V>>>, key: K, value: V) {
    if let Ok(mut map) = map.lock() {
        map.insert(
            key,
            Cached {
                value,
                fetched_at: Instant::now(),
            },
        );
    }
}

fn refuse(reason: &str) -> AttestationError {
    AttestationError::QuoteVerificationFailed {
        enclave_id: Uuid::nil(),
        reason: reason.to_string(),
    }
}

// =============================================================================
// Test double
// =============================================================================

/// Serves the Intel collateral of one capture and nothing else.
///
/// Not a stub that invents a document: every byte it returns was served by
/// Intel PCS, and is signed by Intel. A double that made up a TCB info would
/// prove only that the verifier accepts whatever it is handed. Counts its
/// calls so a test can see the cache working.
#[cfg(test)]
pub(crate) struct CapturedIntelCollateral {
    pub(crate) calls: std::sync::atomic::AtomicUsize,
    capture: Capture,
}

/// Which capture a [`CapturedIntelCollateral`] serves. Each is a directory of
/// `tests/fixtures/intel/` with a manifest, and each document in it is current
/// at one instant only, so the captures are never mixed.
#[cfg(test)]
#[derive(Debug, Clone, Copy)]
enum Capture {
    /// `pcs/`, 2026-09-23: for the go-tdx-guest Sapphire Rapids quote.
    SprE4,
    /// `live/`, 2026-09-30: for the quote of a Xeon 6527P.
    Gnr6527p,
    /// `v5/`, 2026-10-06: for the two version-5 quotes, both from Emerald
    /// Rapids platforms (FMSPC `90c06f000000`), published by others.
    EmrV5,
}

#[cfg(test)]
impl CapturedIntelCollateral {
    /// The 2026-09-23 capture, for the go-tdx-guest quote.
    pub(crate) const fn new() -> Self {
        Self {
            calls: std::sync::atomic::AtomicUsize::new(0),
            capture: Capture::SprE4,
        }
    }

    /// The 2026-09-30 capture, for `tests/fixtures/intel/live/`.
    pub(crate) const fn gnr_6527p() -> Self {
        Self {
            calls: std::sync::atomic::AtomicUsize::new(0),
            capture: Capture::Gnr6527p,
        }
    }

    /// The 2026-10-06 capture, for the version-5 quotes in
    /// `tests/fixtures/intel/v5/`.
    pub(crate) const fn emr_v5() -> Self {
        Self {
            calls: std::sync::atomic::AtomicUsize::new(0),
            capture: Capture::EmrV5,
        }
    }

    /// When every document of the 2026-09-23 capture is current.
    pub(crate) fn captured_at() -> DateTime<Utc> {
        use chrono::TimeZone as _;
        Utc.with_ymd_and_hms(2026, 9, 23, 6, 0, 0)
            .single()
            .expect("a real date")
    }

    /// When every document of the 2026-09-30 capture is current, and the PCK
    /// certificate issued that morning is too.
    pub(crate) fn gnr_6527p_captured_at() -> DateTime<Utc> {
        use chrono::TimeZone as _;
        Utc.with_ymd_and_hms(2026, 9, 30, 12, 0, 0)
            .single()
            .expect("a real date")
    }

    /// When every document of the 2026-10-06 capture is current: after the
    /// last of them was issued (the PCK CRL, 16:27:51 UTC), before the first
    /// `nextUpdate` (2026-11-05T16:04:11Z). Both PCK certificates are valid
    /// then.
    pub(crate) fn emr_v5_captured_at() -> DateTime<Utc> {
        use chrono::TimeZone as _;
        Utc.with_ymd_and_hms(2026, 10, 6, 17, 0, 0)
            .single()
            .expect("a real date")
    }
}

#[cfg(test)]
#[async_trait::async_trait]
impl CollateralFetcher for CapturedIntelCollateral {
    async fn fetch_intel_document(
        &self,
        document: IntelDocument,
    ) -> Result<IntelSignedDocument, AttestationError> {
        self.calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (body, issuer_chain): (&[u8], &[u8]) = match (self.capture, document) {
            (
                Capture::SprE4,
                IntelDocument::TcbInfo {
                    tee: IntelTee::Tdx,
                    fmspc: [0x50, 0x80, 0x6f, 0, 0, 0],
                },
            ) => (
                include_bytes!("../tests/fixtures/intel/pcs/tdx-tcb-info-50806f000000.json"),
                include_bytes!(
                    "../tests/fixtures/intel/pcs/tdx-tcb-info-50806f000000.issuer-chain.pem"
                ),
            ),
            (Capture::SprE4, IntelDocument::QeIdentity { tee: IntelTee::Tdx }) => (
                include_bytes!("../tests/fixtures/intel/pcs/tdx-qe-identity.json"),
                include_bytes!("../tests/fixtures/intel/pcs/tdx-qe-identity.issuer-chain.pem"),
            ),
            (
                Capture::Gnr6527p,
                IntelDocument::TcbInfo {
                    tee: IntelTee::Tdx,
                    fmspc: [0x70, 0xa0, 0x6d, 0x07, 0, 0],
                },
            ) => (
                include_bytes!("../tests/fixtures/intel/live/tdx-tcb-info-70a06d070000.json"),
                include_bytes!(
                    "../tests/fixtures/intel/live/tdx-tcb-info-70a06d070000.issuer-chain.pem"
                ),
            ),
            (Capture::Gnr6527p, IntelDocument::QeIdentity { tee: IntelTee::Tdx }) => (
                include_bytes!("../tests/fixtures/intel/live/tdx-qe-identity.json"),
                include_bytes!("../tests/fixtures/intel/live/tdx-qe-identity.issuer-chain.pem"),
            ),
            (
                Capture::EmrV5,
                IntelDocument::TcbInfo {
                    tee: IntelTee::Tdx,
                    fmspc: [0x90, 0xc0, 0x6f, 0, 0, 0],
                },
            ) => (
                include_bytes!("../tests/fixtures/intel/v5/tdx-tcb-info-90c06f000000.json"),
                include_bytes!(
                    "../tests/fixtures/intel/v5/tdx-tcb-info-90c06f000000.issuer-chain.pem"
                ),
            ),
            (Capture::EmrV5, IntelDocument::QeIdentity { tee: IntelTee::Tdx }) => (
                include_bytes!("../tests/fixtures/intel/v5/tdx-qe-identity.json"),
                include_bytes!("../tests/fixtures/intel/v5/tdx-qe-identity.issuer-chain.pem"),
            ),
            (_, other) => {
                return Err(AttestationError::Internal(anyhow::anyhow!(
                    "nothing was captured for {}",
                    other.url()
                )))
            }
        };
        Ok(IntelSignedDocument {
            body: body.to_vec(),
            issuer_chain: issuer_chain.to_vec(),
        })
    }

    async fn fetch_intel_crl(&self, crl: IntelCrl) -> Result<Vec<u8>, AttestationError> {
        self.calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        match (self.capture, crl) {
            (Capture::SprE4, IntelCrl::Pck(crate::pck_ext::PckCa::Platform)) => {
                Ok(include_bytes!("../tests/fixtures/intel/pcs/pck-platform-ca.crl").to_vec())
            }
            (Capture::Gnr6527p, IntelCrl::Pck(crate::pck_ext::PckCa::Platform)) => {
                Ok(include_bytes!("../tests/fixtures/intel/live/pck-platform-ca.crl").to_vec())
            }
            (Capture::EmrV5, IntelCrl::Pck(crate::pck_ext::PckCa::Platform)) => {
                Ok(include_bytes!("../tests/fixtures/intel/v5/pck-platform-ca.crl").to_vec())
            }
            // Intel served the same bytes on all three days; the manifests in
            // `live/` and `v5/` say so rather than keeping more copies.
            (_, IntelCrl::Root) => {
                Ok(include_bytes!("../tests/fixtures/intel/pcs/intel-sgx-root-ca.crl").to_vec())
            }
            (_, IntelCrl::Pck(crate::pck_ext::PckCa::Processor)) => Err(
                AttestationError::Internal(anyhow::anyhow!("no processor CA list was captured")),
            ),
        }
    }

    async fn fetch_vcek_amd(
        &self,
        _chip_id: &[u8],
        _processor_model: &str,
        _tcb_fields: &[u8; 8],
    ) -> Result<crate::collateral_client::PckFetchResult, AttestationError> {
        Err(AttestationError::Internal(anyhow::anyhow!(
            "Intel collateral only"
        )))
    }

    async fn fetch_vcek_crl(&self, _processor_model: &str) -> Result<Vec<u8>, AttestationError> {
        Err(AttestationError::Internal(anyhow::anyhow!(
            "Intel collateral only"
        )))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::*;
    use crate::qe_cert_data::{parse_signature_section, Layout};

    const QUOTE: &[u8] = include_bytes!("../tests/fixtures/intel/pcs/tdx-quote-v4-spr-e4.dat");

    fn evidence() -> (SignatureSection, PckExtensions, TdTcb) {
        let section = parse_signature_section(&QUOTE[48 + 584..], Layout::V4).expect("parses");
        let pck = crate::pck_ext::from_leaf(&section.pck.leaf).expect("a real PCK");
        let body = &QUOTE[48..48 + 584];
        let td = TdTcb {
            tee_tcb_svn: body[0..16].try_into().expect("16"),
            tee_tcb_svn2: None,
            mr_signer_seam: body[64..112].try_into().expect("48"),
            seam_attributes: body[112..120].try_into().expect("8"),
        };
        (section, pck, td)
    }

    /// The real quote against the real collateral. Revocation is read and
    /// clean, the QE is Intel's and current, and the platform is below every
    /// level Intel publishes - so the verdict is `Unknown`, which is refused.
    /// That is the correct answer for a 2023 platform, and every step on the
    /// way to it ran against a document Intel signed.
    #[tokio::test]
    async fn the_real_quote_is_appraised_against_the_real_collateral() {
        let fetcher = Arc::new(CapturedIntelCollateral::new());
        let intel = IntelCollateral::new(Arc::clone(&fetcher) as Arc<dyn CollateralFetcher>);
        let (section, pck, td) = evidence();
        let now = CapturedIntelCollateral::captured_at();

        assert_eq!(
            intel.revocation(&section, &pck, now).await,
            RevocationCheck::NotRevoked,
            "the PCK is on no list"
        );
        assert_eq!(
            intel
                .qe_status(IntelTee::Tdx, &section, now)
                .await
                .expect("Intel's QE"),
            TcbStatus::UpToDate
        );
        let status = intel
            .appraise(IntelTee::Tdx, &section, &pck, Some(&td), now)
            .await
            .expect("no identity mismatch");
        assert_eq!(status, TcbStatus::Unknown);
        assert!(intel_tcb_status_is_refused(status));
    }

    #[tokio::test]
    async fn verified_collateral_is_reused_and_not_refetched() {
        let fetcher = Arc::new(CapturedIntelCollateral::new());
        let intel = IntelCollateral::new(Arc::clone(&fetcher) as Arc<dyn CollateralFetcher>);
        let (section, pck, td) = evidence();
        let now = CapturedIntelCollateral::captured_at();

        let _ = intel
            .appraise(IntelTee::Tdx, &section, &pck, Some(&td), now)
            .await;
        let first = fetcher.calls.load(Ordering::Relaxed);
        assert!(first >= 4, "two lists and two documents, got {first}");
        let _ = intel
            .appraise(IntelTee::Tdx, &section, &pck, Some(&td), now)
            .await;
        assert_eq!(
            fetcher.calls.load(Ordering::Relaxed),
            first,
            "all four were cached"
        );
    }

    /// Answers every CRL request with one list, or with an error, and
    /// nothing else.
    struct OneList(Option<Vec<u8>>);

    #[async_trait::async_trait]
    impl CollateralFetcher for OneList {
        async fn fetch_intel_document(
            &self,
            document: IntelDocument,
        ) -> Result<IntelSignedDocument, AttestationError> {
            Err(AttestationError::Internal(anyhow::anyhow!("no {}", document.url())))
        }

        async fn fetch_intel_crl(&self, crl: IntelCrl) -> Result<Vec<u8>, AttestationError> {
            self.0.clone().ok_or_else(|| AttestationError::Internal(anyhow::anyhow!("no {}", crl.url())))
        }

        async fn fetch_vcek_amd(
            &self,
            _chip_id: &[u8],
            _processor_model: &str,
            _tcb_fields: &[u8; 8],
        ) -> Result<crate::collateral_client::PckFetchResult, AttestationError> {
            Err(AttestationError::Internal(anyhow::anyhow!("lists only")))
        }

        async fn fetch_vcek_crl(&self, _processor_model: &str) -> Result<Vec<u8>, AttestationError> {
            Err(AttestationError::Internal(anyhow::anyhow!("lists only")))
        }
    }

    /// G5 (2026-12-22): an Intel list is read as AMD's is since
    /// S-ARKCRLSTALE. Past its `nextUpdate` it still revokes what it names,
    /// on hand or served just now; naming nothing, the one on hand is no
    /// list and the one served refuses and is not cached; and a served list
    /// that does not verify leaves the one on hand to answer. The lists are
    /// the test PKI's, whose rules do not depend on who signed them: Intel
    /// publishes no expired list naming a certificate of ours.
    #[tokio::test]
    async fn g5_an_intel_list_past_its_next_update_still_revokes_what_it_names() {
        use x509_cert::der::Decode as _;
        const REVOKED: &[u8] = include_bytes!("../tests/fixtures/amd/test-pki/crl-ask-revoked.der");
        const EMPTY: &[u8] = include_bytes!("../tests/fixtures/amd/test-pki/crl-empty.der");
        const WRONG_KEY: &[u8] = include_bytes!("../tests/fixtures/amd/test-pki/crl-wrong-key.der");
        let cert = |der: &[u8]| Certificate::from_der(der).expect("a test certificate");
        let issuers = [cert(include_bytes!("../tests/fixtures/amd/test-pki/ark.der"))];
        let subject = cert(include_bytes!("../tests/fixtures/amd/test-pki/ask.der"));
        // The test lists are valid from 2026-11-01 to 2099-01-01.
        let within = DateTime::from_timestamp(1_794_268_800, 0).expect("2026-11-10");
        let past = DateTime::from_timestamp(4_102_444_800, 0).expect("2100-01-01");
        let old = CRL_TTL + Duration::from_secs(60);
        for (served, cached, now, want, kept) in [
            // On hand alone: Intel cannot be reached.
            (None, Some(REVOKED), within, RevocationCheck::Revoked, true),
            (None, Some(REVOKED), past, RevocationCheck::Revoked, true),
            (None, Some(EMPTY), within, RevocationCheck::NotRevoked, true),
            (None, Some(EMPTY), past, RevocationCheck::Unavailable, true),
            (None, None, within, RevocationCheck::Unavailable, false),
            // Served just now.
            (Some(REVOKED), None, past, RevocationCheck::Revoked, true),
            (Some(EMPTY), None, within, RevocationCheck::NotRevoked, true),
            (Some(EMPTY), None, past, RevocationCheck::Expired, false),
            // Served and signed by a stranger.
            (Some(WRONG_KEY), None, within, RevocationCheck::Unavailable, false),
            (Some(WRONG_KEY), Some(REVOKED), within, RevocationCheck::Revoked, true),
        ] {
            let intel = IntelCollateral::new(Arc::new(OneList(served.map(<[u8]>::to_vec))));
            if let Some(der) = cached {
                // Older than `CRL_TTL`, so that a fetch is tried first.
                let entry = Cached {
                    value: der.to_vec(),
                    fetched_at: Instant::now().checked_sub(old).expect("a machine up for six hours"),
                };
                intel.crls.lock().expect("unpoisoned").insert(IntelCrl::Root, entry);
            }
            let got = intel.listed(IntelCrl::Root, &issuers, &subject, now).await;
            assert_eq!(got, want, "served {:?}, cached {:?}, {now}", served.map(<[u8]>::len), cached.map(<[u8]>::len));
            assert_eq!(any(&intel.crls, &IntelCrl::Root).is_some(), kept, "{want:?}: kept");
            if kept {
                // And from the fresh entry, no fetch made.
                let der = any(&intel.crls, &IntelCrl::Root).expect("kept");
                remember(&intel.crls, IntelCrl::Root, der);
                assert_eq!(intel.listed(IntelCrl::Root, &issuers, &subject, now).await, want);
            }
        }
    }

    /// G5: a list Intel serves already past its `nextUpdate` gives no
    /// verdict, before the documents are asked for, and blames the
    /// collateral, not the platform.
    #[tokio::test]
    async fn g5_an_expired_list_served_by_intel_refuses_the_quote() {
        let list = include_bytes!("../tests/fixtures/intel/pcs/pck-platform-ca.crl").to_vec();
        let intel = IntelCollateral::new(Arc::new(OneList(Some(list))));
        let (section, pck, td) = evidence();
        // The captured list's `nextUpdate` is 2026-10-23.
        let later = CapturedIntelCollateral::captured_at() + chrono::Duration::days(60);
        assert_eq!(intel.revocation(&section, &pck, later).await, RevocationCheck::Expired);
        let appraisal = intel
            .appraise_with_detail(IntelTee::Tdx, &section, &pck, Some(&td), later)
            .await
            .expect("no identity mismatch");
        assert_eq!(appraisal.status, TcbStatus::Unknown);
        assert_eq!(appraisal.cause, TcbRefusalCause::IntelCollateralUnavailable);
    }

    /// Stale is stale: a month after capture the same collateral grades
    /// nothing, and the cache does not paper over it.
    #[tokio::test]
    async fn stale_collateral_yields_no_verdict() {
        use chrono::TimeZone as _;
        let intel = IntelCollateral::new(Arc::new(CapturedIntelCollateral::new()));
        let (section, _pck, _td) = evidence();
        let later = Utc
            .with_ymd_and_hms(2026, 11, 1, 0, 0, 0)
            .single()
            .expect("date");
        assert_eq!(
            intel
                .qe_status(IntelTee::Tdx, &section, later)
                .await
                .expect("still Intel's QE"),
            TcbStatus::Unknown
        );
    }

    /// With every fetch blocked there is no verdict, and no error either: the
    /// verifier refuses `Unknown`.
    ///
    /// Revocation fails open here, as designed and logged; the verdict does
    /// not, because it has nothing to stand on.
    #[tokio::test]
    async fn no_collateral_is_no_verdict() {
        let intel = IntelCollateral::new(Arc::new(crate::collateral_client::NopCollateralFetcher));
        let (section, pck, td) = evidence();
        let now = CapturedIntelCollateral::captured_at();
        assert_eq!(
            intel
                .appraise(IntelTee::Tdx, &section, &pck, Some(&td), now)
                .await
                .expect("no error"),
            TcbStatus::Unknown
        );
    }

    #[test]
    fn only_the_statuses_intel_calls_good_are_accepted() {
        for accepted in [TcbStatus::UpToDate, TcbStatus::SwHardeningNeeded] {
            assert!(!intel_tcb_status_is_refused(accepted));
        }
        for refused in [
            TcbStatus::ConfigurationNeeded,
            TcbStatus::ConfigurationAndSwHardeningNeeded,
            TcbStatus::OutOfDate,
            TcbStatus::Revoked,
            TcbStatus::Unknown,
            TcbStatus::NotPublished,
        ] {
            assert!(intel_tcb_status_is_refused(refused), "{refused:?}");
        }
    }
}
