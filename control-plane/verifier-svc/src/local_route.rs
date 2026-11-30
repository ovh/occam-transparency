//! Route B: the GPUs of a composite attestation verified by this service
//! itself, without NRAS (B300-22, 2026-10-15).
//!
//! Selected by the deployment (`OCCAM_GPU_ROUTE=local`,
//! `occam_shared::gpu_appraisal::route_from_env`; route A, NRAS, by
//! default): the user's decision of 2026-10-15 on the lot's question 1.
//!
//! # What it does, per attestation
//!
//! 1. Each GPU's evidence appraised by `occam-nvidia-evidence` against the
//!    GPU nonce api-gw derived, off the async runtime (`gpu_local::appraise_one`):
//!    the device chain to the pinned NVIDIA Device Identity CA, the report's
//!    signature, its SPDM request and response, its opaque data, its nonce
//!    and its FWID.
//! 2. For every GPU appraised, at once and deduplicated across the GPUs
//!    (eight GPUs of one driver ask one RIM): the driver's and the VBIOS's
//!    RIMs by identifier, and the OCSP status of the device chain's second
//!    to fourth certificates; then the OCSP status of each RIM's chain but
//!    its root ([`crate::nvidia_collateral`]: the cache first, NVIDIA's
//!    services otherwise, nothing fetched in air-gap mode).
//! 3. Each GPU's facts (`gpu_local::facts_of`), and
//!    `occam_shared::gpu_tcb::verdict_of_all` before any policy: route B has
//!    no verdict and no sentence of its own.
//!
//! The whole route stays inside [`ROUTE_B_BUDGET`], as route A stays inside
//! api-gw's 10 s: a fetch still running at the deadline is abandoned, its RIM
//! read as not obtained and its OCSP answer as absent, unless a call to the
//! cache is still running then (the database took the budget, not NVIDIA's
//! services): that is no verdict but
//! [`crate::nvidia_collateral::cache_unavailable`], 503 `OCCAM_ERR_012`, as a
//! read of the cache that fails or does not answer within
//! [`crate::nvidia_collateral::CACHE_CALL_TIMEOUT`] is.
//!
//! # The roots
//!
//! The device chain's root is the crate's pinned one, which `appraise`
//! reads itself; the RIM chains' root is the crate's pinned NVIDIA CoRIM
//! signing Root CA, which [`LocalClient::new`], the one production
//! constructor, takes from `occam_nvidia_evidence::anchors::rim_root`. The
//! tests hand a test root to [`LocalClient::under_root`], which only they
//! compile; a test reads this file to hold that.
//!
//! # What it does not do
//!
//! No breaker, no `503` on a fault of NVIDIA's services: a RIM or an OCSP
//! answer that cannot be had is a recorded `Unknown` (Q-14), which route A
//! answers as a 503 instead (Q-15). A fault of this service's own database
//! is a 503 on both routes: it says nothing of the GPUs. It has never seen a GPU: no real NVIDIA
//! material allows an acceptance of a Blackwell GPU through it today (the
//! driver RIM of NVIDIA's published GB100 report is not published, and the
//! signer of its VBIOS RIM was on hold on 2026-10-15); its acceptance is held
//! by RIMs a test PKI signs (`tools/testdata/nvidia-local-route-vectors.py`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use occam_nvidia_evidence::ocsp::{self, CertificateStatus};
use occam_nvidia_evidence::Architecture;
use occam_shared::gpu_appraisal::GpuVerdictSource;
use occam_shared::gpu_evidence::DecodedEvidence;
use occam_shared::gpu_tcb::{distinct_devices, verdict_of_all};
use occam_shared::AttestationError;
use tokio::task::JoinSet;
use uuid::Uuid;
use x509_cert::der::Decode as _;
use x509_cert::Certificate;

use crate::gpu_local::{self, EvidenceOutcome, GpuCollateral, RimFact};
use crate::nras::{AcceptedGpus, Clocks, GpuRoute, NrasArch};
use crate::nvidia_collateral::{
    cache_unavailable, CacheCalls, CollateralStore, CollateralTransport, NvidiaCollateral, OcspObtained, RimObtained,
};
use crate::VerifyContext;

/// The time route B may take, the appraisal of the evidence excluded: under
/// api-gw's 10 s for its call to `/verify`, as route A's 8 s are.
pub(crate) const ROUTE_B_BUDGET: Duration = Duration::from_secs(8);

/// Route B's client: NVIDIA's collateral, the pinned RIM root, the clock.
pub(crate) struct LocalClient<T: CollateralTransport + 'static, S: CollateralStore + 'static> {
    collateral: Arc<NvidiaCollateral<T, S>>,
    rim_root: Certificate,
    clocks: Clocks,
}

impl<T: CollateralTransport + 'static, S: CollateralStore + 'static> LocalClient<T, S> {
    /// Route B over `collateral`, its RIMs verified to the pinned NVIDIA
    /// CoRIM signing Root CA.
    ///
    /// # Errors
    ///
    /// The crate's refusal when the pinned root is unusable (a build defect).
    pub(crate) fn new(
        collateral: NvidiaCollateral<T, S>,
        clocks: Clocks,
    ) -> Result<Self, occam_nvidia_evidence::Refusal> {
        Ok(Self { collateral: Arc::new(collateral), rim_root: occam_nvidia_evidence::anchors::rim_root()?, clocks })
    }

    /// Route B under another RIM root: the tests' test PKI.
    #[cfg(test)]
    pub(crate) fn under_root(collateral: NvidiaCollateral<T, S>, rim_root: Certificate, clocks: Clocks) -> Self {
        Self { collateral: Arc::new(collateral), rim_root, clocks }
    }

    /// The collateral, for the tests.
    #[cfg(test)]
    pub(crate) fn collateral(&self) -> &NvidiaCollateral<T, S> {
        &self.collateral
    }
}

/// The crate's architecture for the one the route is told.
const fn architecture(arch: NrasArch) -> Architecture {
    match arch {
        NrasArch::Hopper => Architecture::Hopper,
        NrasArch::Blackwell => Architecture::Blackwell,
    }
}

/// A route B fault that is no verdict: answered as the verifier's internal
/// error, never recorded as a GPU's refusal.
fn internal(what: &str) -> AttestationError {
    AttestationError::Internal(anyhow::anyhow!("route B: {what}"))
}

/// A certificate pair whose OCSP status is asked: the subject and its issuer.
type Target = (Certificate, Certificate);

/// The certificates of a chain's DER, `None` for one that does not parse.
fn certificates(der: &[Vec<u8>]) -> Option<Vec<Certificate>> {
    der.iter().map(|d| Certificate::from_der(d).ok()).collect()
}

/// The OCSP targets of a chain whose certificates are `certs` (leaf first,
/// the pinned root last), from `first` on, the root never.
fn targets_of(certs: &[Certificate], first: usize) -> Vec<(String, Target)> {
    (first..certs.len().saturating_sub(1))
        .filter_map(|i| {
            let key = ocsp::cache_key(&certs[i], &certs[i + 1]).ok()?;
            Some((key, (certs[i].clone(), certs[i + 1].clone())))
        })
        .collect()
}

/// One fetch's result.
enum Fetched {
    Rim(String, RimObtained),
    Ocsp(String, OcspObtained),
}

/// The results of `set`, until it is empty or the deadline passes: a task
/// still running then is abandoned (its RIM not obtained, its answer
/// absent), unless a call to the cache counted in `calls` is still running,
/// which is [`cache_unavailable`]. An error of a task (an audit entry
/// refused, the cache unreadable) stops everything. Every task is stopped
/// before it returns.
async fn drain(
    mut set: JoinSet<Result<Fetched, AttestationError>>,
    deadline: tokio::time::Instant,
    calls: &CacheCalls,
) -> Result<Vec<Fetched>, AttestationError> {
    let mut out = Vec::new();
    loop {
        match tokio::time::timeout_at(deadline, set.join_next()).await {
            Ok(Some(Ok(Ok(fetched)))) => out.push(fetched),
            Ok(Some(Ok(Err(e)))) => {
                set.shutdown().await;
                return Err(e);
            }
            Ok(Some(Err(e))) => tracing::error!(error = %e, "route B: a fetch task failed; read as no answer"),
            Ok(None) => return Ok(out),
            Err(_) => {
                let database = calls.in_flight();
                set.shutdown().await;
                if database {
                    tracing::warn!("route B: its budget ran out in a call to the collateral cache; no verdict (503)");
                    return Err(cache_unavailable());
                }
                tracing::warn!("route B: its budget ran out; the fetches left read as no answer");
                return Ok(out);
            }
        }
    }
}

impl<T: CollateralTransport + 'static, S: CollateralStore + 'static> LocalClient<T, S> {
    /// Spawn the fetch of every RIM and every OCSP target into `set`, their
    /// calls to the cache counted in `calls`.
    fn spawn(
        &self,
        set: &mut JoinSet<Result<Fetched, AttestationError>>,
        rims: impl IntoIterator<Item = String>,
        targets: impl IntoIterator<Item = (String, Target)>,
        now: u64,
        ctx: &VerifyContext,
        calls: &Arc<CacheCalls>,
    ) {
        for id in rims {
            let (collateral, root, ctx, calls) =
                (Arc::clone(&self.collateral), self.rim_root.clone(), ctx.clone(), Arc::clone(calls));
            set.spawn(async move {
                collateral.obtain_rim(&id, &root, now, &ctx, &calls).await.map(|r| Fetched::Rim(id, r))
            });
        }
        for (key, (subject, issuer)) in targets {
            let (collateral, ctx, calls) = (Arc::clone(&self.collateral), ctx.clone(), Arc::clone(calls));
            set.spawn(async move {
                collateral.obtain_ocsp(&subject, &issuer, now, &ctx, &calls).await.map(|o| Fetched::Ocsp(key, o))
            });
        }
    }
}

/// An OCSP answer as a chain's status reads it: `None` for none.
fn status_of(answers: &HashMap<String, OcspObtained>, key: &str) -> Option<CertificateStatus> {
    match answers.get(key) {
        Some(OcspObtained::Answer(status)) => Some(*status),
        Some(OcspObtained::Absent) | None => None,
    }
}

/// Each appraised RIM's chain: its OCSP keys, and the targets not yet asked
/// (its root left out); the seconds its chain has left, as a metric.
fn rim_chain_targets(
    rim_results: &HashMap<String, RimObtained>,
    answers: &HashMap<String, OcspObtained>,
    now: u64,
) -> (HashMap<String, Vec<String>>, BTreeMap<String, Target>) {
    let mut rim_keys: HashMap<String, Vec<String>> = HashMap::new();
    let mut rim_targets: BTreeMap<String, Target> = BTreeMap::new();
    for (id, obtained) in rim_results {
        if let RimObtained::Appraised { appraisal, .. } = obtained {
            let left =
                i64::try_from(appraisal.expires_at_unix).unwrap_or(i64::MAX) - i64::try_from(now).unwrap_or(i64::MAX);
            occam_shared::metrics::set_gpu_rim_cert_expiry(id, left);
            let certs = certificates(&appraisal.chain_der).unwrap_or_default();
            let targets = targets_of(&certs, 0);
            rim_keys.insert(id.clone(), targets.iter().map(|(k, _)| k.clone()).collect());
            for (key, target) in targets {
                if !answers.contains_key(&key) {
                    rim_targets.entry(key).or_insert(target);
                }
            }
        }
    }
    (rim_keys, rim_targets)
}

/// One RIM's fact for `gpu_tcb`, from what was obtained for its identifier.
fn rim_fact_of(
    id: Option<&String>,
    rim_results: &HashMap<String, RimObtained>,
    rim_keys: &HashMap<String, Vec<String>>,
    answers: &HashMap<String, OcspObtained>,
) -> RimFact {
    let Some(id) = id else {
        // No identifier can be built from the report: NVIDIA publishes no
        // RIM for what it reports.
        return RimFact::NotPublished;
    };
    match rim_results.get(id) {
        Some(RimObtained::Appraised { appraisal, .. }) => {
            let each: Vec<Option<CertificateStatus>> =
                rim_keys.get(id).into_iter().flatten().map(|k| status_of(answers, k)).collect();
            let ocsp = if each.is_empty() { ocsp::ChainOcsp::Absent } else { gpu_local::chain_ocsp(&each) };
            RimFact::Appraised { rim: Box::new(appraisal.clone()), ocsp }
        }
        Some(RimObtained::Unreadable) => RimFact::Unreadable,
        Some(RimObtained::NotPublished) => RimFact::NotPublished,
        Some(RimObtained::NotCached) => RimFact::NotCached,
        Some(RimObtained::NoAnswer) | None => RimFact::NotObtained,
    }
}

#[async_trait]
impl<T: CollateralTransport + 'static, S: CollateralStore + 'static> GpuRoute for LocalClient<T, S> {
    fn source(&self) -> GpuVerdictSource {
        GpuVerdictSource::Local
    }

    async fn appraise(
        &self,
        evidences: &[DecodedEvidence],
        arch: NrasArch,
        gpu_nonce_hex: &str,
        ctx: &VerifyContext,
    ) -> Result<AcceptedGpus, AttestationError> {
        let now = u64::try_from((self.clocks.unix)()).map_err(|_| internal("the clock reads before 1970"))?;
        let nonce = gpu_local::gpu_nonce_bytes(gpu_nonce_hex).ok_or_else(|| internal("the GPU nonce"))?;
        let arch = architecture(arch);
        let owned: Vec<(Vec<u8>, Vec<u8>)> = evidences.iter().map(|e| (e.report.clone(), e.cert_chain.clone())).collect();
        let outcomes = tokio::task::spawn_blocking(move || {
            owned.iter().map(|(report, chain)| gpu_local::appraise_one(report, chain, arch, &nonce, now)).collect::<Vec<_>>()
        })
        .await
        .map_err(|_| internal("the appraisal of the evidence did not complete"))?;
        let deadline = tokio::time::Instant::now() + ROUTE_B_BUDGET;

        // The RIMs and the device chains' OCSP targets of every GPU appraised.
        let mut rims = BTreeSet::new();
        let mut device_targets: BTreeMap<String, Target> = BTreeMap::new();
        let mut device_keys: Vec<Vec<String>> = Vec::with_capacity(outcomes.len());
        for outcome in &outcomes {
            let mut keys = Vec::new();
            if let EvidenceOutcome::Appraised(a) = outcome {
                rims.extend(a.driver_rim_id.clone());
                rims.extend(a.vbios_rim_id.clone());
                let certs = certificates(&a.chain_der).ok_or_else(|| internal("a verified device chain"))?;
                // libnvat checks a device chain from its second certificate
                // (`src/nv_x509.cpp:514-517`), and never its root.
                for (key, target) in targets_of(&certs, 1) {
                    keys.push(key.clone());
                    device_targets.entry(key).or_insert(target);
                }
            }
            device_keys.push(keys);
        }
        let calls = Arc::new(CacheCalls::default());
        let mut set = JoinSet::new();
        self.spawn(&mut set, rims, device_targets, now, ctx, &calls);
        let mut rim_results: HashMap<String, RimObtained> = HashMap::new();
        let mut answers: HashMap<String, OcspObtained> = HashMap::new();
        for fetched in drain(set, deadline, &calls).await? {
            match fetched {
                Fetched::Rim(id, r) => {
                    rim_results.insert(id, r);
                }
                Fetched::Ocsp(key, o) => {
                    answers.insert(key, o);
                }
            }
        }

        let (rim_keys, rim_targets) = rim_chain_targets(&rim_results, &answers, now);
        // The second round only while the budget lasts: started after it, its
        // first call to the cache would be read as the database's overrun.
        if tokio::time::Instant::now() < deadline {
            let mut set = JoinSet::new();
            self.spawn(&mut set, Vec::new(), rim_targets, now, ctx, &calls);
            for fetched in drain(set, deadline, &calls).await? {
                if let Fetched::Ocsp(key, o) = fetched {
                    answers.insert(key, o);
                }
            }
        }

        // The facts of each GPU, and the verdict.
        let rim_fact = |id: Option<&String>| rim_fact_of(id, &rim_results, &rim_keys, &answers);
        let mut facts = Vec::with_capacity(outcomes.len());
        for (outcome, keys) in outcomes.iter().zip(&device_keys) {
            let collateral = match outcome {
                EvidenceOutcome::Refused { .. } => GpuCollateral::none(),
                EvidenceOutcome::Appraised(a) => {
                    let each: Vec<Option<CertificateStatus>> = keys.iter().map(|k| status_of(&answers, k)).collect();
                    GpuCollateral {
                        device_ocsp: gpu_local::chain_ocsp(&each),
                        driver: rim_fact(a.driver_rim_id.as_ref()),
                        vbios: rim_fact(a.vbios_rim_id.as_ref()),
                    }
                }
            };
            facts.push(gpu_local::facts_of(outcome, &collateral));
        }
        // Every GPU accepted, then one device each (audit of 2026-10-28,
        // P-1): the verified device certificate's DER, leaf first in
        // `chain_der`. Two evidences of one GPU would count twice toward a
        // policy's minimum.
        let verdict = verdict_of_all(&facts).and_then(|accepted| {
            let devices: Vec<Option<&Vec<u8>>> = outcomes
                .iter()
                .map(|outcome| match outcome {
                    EvidenceOutcome::Appraised(a) => a.chain_der.first(),
                    EvidenceOutcome::Refused { .. } => None,
                })
                .collect();
            distinct_devices(&devices).map(|()| accepted)
        });
        match verdict {
            Ok(accepted) => {
                occam_shared::metrics::record_gpu_verdict("local", "accepted");
                tracing::info!(gpus = facts.len(), "route B: every GPU accepted");
                let gpus = outcomes
                    .iter()
                    .zip(evidences)
                    .enumerate()
                    .filter_map(|(position, (outcome, e))| match outcome {
                        EvidenceOutcome::Appraised(a) => Some(gpu_local::summary(position, e.index, a)),
                        EvidenceOutcome::Refused { .. } => None,
                    })
                    .collect();
                Ok(AcceptedGpus { accepted, gpus })
            }
            Err(refused) => {
                occam_shared::metrics::record_gpu_verdict("local", "refused");
                tracing::warn!(reason = %refused, "route B: the GPU evidence is refused");
                Err(AttestationError::QuoteVerificationFailed { enclave_id: Uuid::nil(), reason: refused.to_string() })
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    //! Route B over the doubles of `nvidia_collateral`, at a fixed time.

    use std::sync::atomic::AtomicBool;

    use super::*;
    use crate::nras::test_support::fixed_clocks;
    use crate::nvidia_collateral::test_support::{fixture, pem, FakeNvidia, MemoryStore};
    use crate::nvidia_collateral::{Kind, RimHttp};

    /// The capture of 2026-10-15's manifest.
    pub(crate) fn capture() -> serde_json::Value {
        serde_json::from_slice(&fixture("collateral-20261015/manifest.json")).expect("JSON")
    }

    /// The capture's time: every captured OCSP answer is valid then.
    pub(crate) fn capture_now() -> i64 {
        capture()["captured_at_unix"].as_i64().expect("a time")
    }

    /// The test vectors' expectations.
    pub(crate) fn expected() -> serde_json::Value {
        serde_json::from_slice(&fixture("local-route/expected.json")).expect("JSON")
    }

    /// A RIM service answer carrying the test RIM `file` under `id`.
    pub(crate) fn served_rim(file: &str, id: &str) -> Vec<u8> {
        let xml = fixture(&format!("local-route/rims/{file}"));
        serde_json::to_vec(&serde_json::json!({ "id": id, "rim": occam_shared::crypto::base64_standard_encode(&xml) }))
            .expect("JSON")
    }

    /// Every certificate whose OCSP answer the capture or the vectors hold,
    /// by the SHA-256 of its DER.
    fn certificate_pool() -> HashMap<String, Certificate> {
        use x509_cert::der::Encode as _;
        let mut pool = HashMap::new();
        let mut add = |c: Certificate| {
            pool.insert(occam_nvidia_evidence::anchors::sha256_hex(&c.to_der().expect("DER")), c);
        };
        let pem_chain = |bytes: &[u8]| -> Vec<Certificate> {
            use x509_cert::der::DecodePem as _;
            occam_nvidia_evidence::chain::split_pem(std::str::from_utf8(bytes).expect("ASCII"))
                .into_iter()
                .map(|p| Certificate::from_pem(p.trim()).expect("a certificate"))
                .collect()
        };
        for rel in [
            "nvtrust/local_gpu_verifier/samples/hopperCertChain.txt",
            "attestation-sdk/gpu/blackwellCertChain.txt",
        ] {
            pem_chain(&fixture(rel)).into_iter().for_each(&mut add);
        }
        let request: serde_json::Value =
            serde_json::from_slice(&fixture("nras-capture-20261012/request-20261012T083922Z.json")).expect("JSON");
        for e in request["evidence_list"].as_array().expect("a list") {
            let chain = occam_shared::crypto::base64_standard_decode(e["certificate"].as_str().expect("PEM"))
                .expect("base64");
            pem_chain(&chain).into_iter().for_each(&mut add);
        }
        add(occam_nvidia_evidence::anchors::device_root().expect("root"));
        add(occam_nvidia_evidence::anchors::rim_root().expect("root"));
        for (rel, entry) in capture()["files"].as_object().expect("files") {
            if rel.starts_with("rim-service/") && entry["http"] == 200 {
                let id = rel.trim_start_matches("rim-service/").trim_end_matches(".json");
                let xml = occam_nvidia_evidence::rim::from_service_json(id, &fixture(&format!("collateral-20261015/{rel}")))
                    .expect(id);
                let doc = roxmltree_certificates(&xml);
                doc.into_iter().for_each(&mut add);
            }
        }
        pool
    }

    /// A RIM's `KeyInfo` certificates, read with the crate's appraisal (its
    /// chain's DER, the pinned root last).
    fn roxmltree_certificates(xml: &str) -> Vec<Certificate> {
        let root = occam_nvidia_evidence::anchors::rim_root().expect("root");
        let early = 1_735_689_600; // 2025-01-01, before the RIMs' signers expired
        let a = occam_nvidia_evidence::rim::appraise_rim(xml, &root, early).expect("readable");
        let a = if a.chain_der.is_empty() {
            occam_nvidia_evidence::rim::appraise_rim(xml, &root, capture_now().try_into().expect("a time")).expect("readable")
        } else {
            a
        };
        a.chain_der.iter().map(|d| Certificate::from_der(d).expect("a certificate")).collect()
    }

    /// A cache holding every OCSP answer of the capture of 2026-10-15.
    pub(crate) async fn captured_ocsp() -> MemoryStore {
        let pool = certificate_pool();
        let store = MemoryStore::default();
        for (name, facts) in capture()["ocsp"].as_object().expect("ocsp") {
            let subject = &pool[facts["subject_der_sha256"].as_str().expect("hex")];
            let issuer = &pool[facts["issuer_der_sha256"].as_str().expect("hex")];
            let key = ocsp::cache_key(subject, issuer).expect("a key");
            store.put(Kind::Ocsp, &key, &fixture(&format!("collateral-20261015/{name}.resp.der")), i64::MAX).await;
        }
        store
    }

    /// The test chain's answers in a cache: `signer` the answer file for the
    /// test RIM signer, `ca` the one for the test CA.
    pub(crate) async fn add_test_ocsp(store: &MemoryStore, signer: &str, ca: &str) {
        let (s, c, r) = (pem("local-route/pki/signer.pem"), pem("local-route/pki/ca.pem"), pem("local-route/pki/root.pem"));
        let key = ocsp::cache_key(&s, &c).expect("key");
        store.put(Kind::Ocsp, &key, &fixture(&format!("local-route/ocsp/{signer}")), i64::MAX).await;
        let key = ocsp::cache_key(&c, &r).expect("key");
        store.put(Kind::Ocsp, &key, &fixture(&format!("local-route/ocsp/{ca}")), i64::MAX).await;
    }

    /// A RIM service serving the two test RIMs of the GB100 report.
    pub(crate) fn serving(driver: &str, vbios: &str) -> FakeNvidia {
        let e = expected();
        let (did, vid) = (e["driver_id"].as_str().expect("id"), e["vbios_id"].as_str().expect("id"));
        let mut fake = FakeNvidia::default();
        fake.rims.insert(did.to_owned(), Ok(RimHttp::Found(served_rim(driver, did))));
        fake.rims.insert(vid.to_owned(), Ok(RimHttp::Found(served_rim(vbios, vid))));
        fake
    }

    /// Route B under the test RIM root, at the capture's time.
    pub(crate) fn route(fake: FakeNvidia, store: MemoryStore, air_gap: bool) -> LocalClient<FakeNvidia, MemoryStore> {
        let (clocks, _) = fixed_clocks(capture_now());
        LocalClient::under_root(
            NvidiaCollateral::new(fake, store, Arc::new(AtomicBool::new(air_gap))),
            pem("local-route/pki/root.pem"),
            clocks,
        )
    }

    /// The published GB100 GSP report as decoded evidence, and its nonce.
    pub(crate) fn gb100() -> (Vec<DecodedEvidence>, String) {
        let (report, cert_chain) = crate::gpu_local::test_support::gsp_bytes();
        let nonce = crate::gpu_local::test_support::fact_str(crate::gpu_local::test_support::GSP, "request_nonce");
        (vec![DecodedEvidence { index: 0, report, cert_chain }], nonce)
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{
        add_test_ocsp, capture, captured_ocsp, capture_now, gb100, route, serving,
    };
    use super::*;
    use crate::nvidia_collateral::test_support::{FakeNvidia, MemoryStore};
    use crate::nvidia_collateral::{Fault, RimHttp};
    use occam_shared::audit_client::AuditClient;
    use occam_shared::fail_code::{classify, FailCode};
    use occam_shared::gpu_tcb::{GpuCertificate, GpuTcbRefusal, Refused, Rim, Unknown, Unverified};

    fn ctx() -> VerifyContext {
        VerifyContext {
            request_id: Uuid::nil(),
            tenant_id: Some(Uuid::from_u128(3)),
            enclave_id: None,
            audit_client: Arc::new(AuditClient::accept_all()),
        }
    }

    fn sentence(index: usize, refusal: GpuTcbRefusal) -> String {
        Refused::Gpu { index, refusal }.to_string()
    }

    fn reason(got: Result<AcceptedGpus, AttestationError>) -> String {
        match got {
            Err(AttestationError::QuoteVerificationFailed { reason, .. }) => reason,
            other => panic!("not refused with a sentence: {other:?}"),
        }
    }

    /// The published GB100 GSP report, NVIDIA's captured OCSP answers for its
    /// device chain, the test RIMs on its reference values and the test
    /// chain's answers: accepted, route B's source, the chip as `hwmodel`.
    #[tokio::test]
    async fn a_blackwell_set_is_accepted_end_to_end_with_test_rims() {
        let store = captured_ocsp().await;
        add_test_ocsp(&store, "signer-good.der", "ca-good.der").await;
        let r = route(serving("driver.xml", "vbios.xml"), store, false);
        let (evidences, nonce) = gb100();
        let got = r.appraise(&evidences, NrasArch::Blackwell, &nonce, &ctx()).await.expect("accepted");
        assert_eq!(r.source(), GpuVerdictSource::Local);
        assert_eq!(got.gpus.len(), 1);
        assert_eq!(got.gpus[0].hwmodel.as_deref(), Some("GB100"));
        assert_eq!(got.gpus[0].driver_version.as_deref(), Some("575.32"));
        assert_eq!(got.gpus[0].vbios_version.as_deref(), Some("97.00.88.00.0F"));
        assert_eq!(got.accepted.tcb_status(), occam_shared::types::TcbStatus::UpToDate);
        // Two RIMs fetched, no OCSP request sent: every answer was cached.
        assert_eq!(r.collateral().transport_calls().len(), 2);
    }

    /// P-1 (audit of 2026-10-28): the same GPU's evidence sent twice is one
    /// device presented twice, refused under `gpu_tcb`'s vocabulary by its
    /// verified device certificate once each GPU is accepted.
    #[tokio::test]
    async fn p1_one_device_presented_twice_is_refused_by_its_certificate() {
        let store = captured_ocsp().await;
        add_test_ocsp(&store, "signer-good.der", "ca-good.der").await;
        let r = route(serving("driver.xml", "vbios.xml"), store, false);
        let (mut evidences, nonce) = gb100();
        let mut again = evidences[0].clone();
        again.index = 1;
        evidences.push(again);
        let got = r.appraise(&evidences, NrasArch::Blackwell, &nonce, &ctx()).await;
        let want = Refused::DeviceRepeated { index: 1, first: 0 }.to_string();
        assert_eq!(reason(got), want);
        assert_eq!(classify(&want), FailCode::GpuEvidenceUnverified);
    }

    /// Each fault of NVIDIA's collateral is a refusal of `gpu_tcb`'s, with its
    /// sentence and its code; route B writes no sentence of its own.
    #[tokio::test]
    async fn each_collateral_fault_gives_its_gpu_tcb_refusal() {
        let (evidences, nonce) = gb100();
        let e = super::test_support::expected();
        let driver_id = e["driver_id"].as_str().expect("id").to_owned();
        let cases: Vec<(&str, FakeNvidia, &str, &str, String, FailCode)> = vec![
            ("driver 404", {
                let mut f = serving("driver.xml", "vbios.xml");
                f.rims.insert(driver_id.clone(), Ok(RimHttp::NotFound));
                f
            }, "signer-good.der", "ca-good.der", sentence(0, GpuTcbRefusal::Unknown(Unknown::RimNotPublished(Rim::Driver))), FailCode::GpuTcbUnknown),
            ("driver no answer", {
                let mut f = serving("driver.xml", "vbios.xml");
                f.rims.insert(driver_id.clone(), Err(Fault::Connect));
                f
            }, "signer-good.der", "ca-good.der", sentence(0, GpuTcbRefusal::Unknown(Unknown::RimNotObtained(Rim::Driver))), FailCode::GpuTcbUnknown),
            ("RIM signer revoked", serving("driver.xml", "vbios.xml"), "signer-revoked.der", "ca-good.der",
             sentence(0, GpuTcbRefusal::Revoked(GpuCertificate::DriverRim)), FailCode::GpuRevoked),
            ("RIM signer on hold", serving("driver.xml", "vbios.xml"), "signer-hold.der", "ca-good.der",
             sentence(0, GpuTcbRefusal::OnHold(GpuCertificate::DriverRim)), FailCode::GpuCertificateOnHold),
            ("RIM CA on hold", serving("driver.xml", "vbios.xml"), "signer-good.der", "ca-hold.der",
             sentence(0, GpuTcbRefusal::OnHold(GpuCertificate::DriverRim)), FailCode::GpuCertificateOnHold),
            ("RIM signer unknown", serving("driver.xml", "vbios.xml"), "signer-unknown.der", "ca-good.der",
             sentence(0, GpuTcbRefusal::Unknown(Unknown::OcspAbsent(GpuCertificate::DriverRim))), FailCode::GpuTcbUnknown),
            ("a measurement changed", serving("driver-measurement-changed.xml", "vbios.xml"), "signer-good.der", "ca-good.der",
             sentence(0, GpuTcbRefusal::Unverified(Unverified::MeasurementsDiffer)), FailCode::GpuEvidenceUnverified),
            ("an index in both RIMs", serving("driver-index-conflict.xml", "vbios.xml"), "signer-good.der", "ca-good.der",
             sentence(0, GpuTcbRefusal::Unverified(Unverified::MeasurementsDiffer)), FailCode::GpuEvidenceUnverified),
            ("an opaque record unmet", serving("driver-opaque-record.xml", "vbios.xml"), "signer-good.der", "ca-good.der",
             sentence(0, GpuTcbRefusal::Unverified(Unverified::MeasurementsDiffer)), FailCode::GpuEvidenceUnverified),
            ("another driver version", serving("driver-other-version.xml", "vbios.xml"), "signer-good.der", "ca-good.der",
             sentence(0, GpuTcbRefusal::Unverified(Unverified::RimVersion(Rim::Driver))), FailCode::GpuEvidenceUnverified),
            // Signed, on its chain, every measurement equal: a VBIOS RIM of
            // another VBIOS version than the report's (libnvat
            // `src/gpu/verify.cpp:122-160`).
            ("another VBIOS version", serving("driver.xml", "vbios-other-version.xml"), "signer-good.der", "ca-good.der",
             sentence(0, GpuTcbRefusal::Unverified(Unverified::RimVersion(Rim::Vbios))), FailCode::GpuEvidenceUnverified),
            ("a signature flipped", serving("driver-signature-flipped.xml", "vbios.xml"), "signer-good.der", "ca-good.der",
             sentence(0, GpuTcbRefusal::Unverified(Unverified::RimSignature(Rim::Driver))), FailCode::GpuEvidenceUnverified),
            ("an expired signer", serving("driver-expired-signer.xml", "vbios.xml"), "signer-good.der", "ca-good.der",
             sentence(0, GpuTcbRefusal::Unverified(Unverified::ChainExpired(GpuCertificate::DriverRim))), FailCode::GpuEvidenceUnverified),
            ("another root", serving("driver-other-root.xml", "vbios.xml"), "signer-good.der", "ca-good.der",
             sentence(0, GpuTcbRefusal::Unverified(Unverified::ChainDoesNotVerify(GpuCertificate::DriverRim))), FailCode::GpuEvidenceUnverified),
            ("a RIM that is not one", serving("driver-no-meta.xml", "vbios.xml"), "signer-good.der", "ca-good.der",
             sentence(0, GpuTcbRefusal::Unverified(Unverified::ChainDoesNotVerify(GpuCertificate::DriverRim))), FailCode::GpuEvidenceUnverified),
            ("no reference value", serving("driver-all-inactive.xml", "vbios.xml"), "signer-good.der", "ca-good.der",
             sentence(0, GpuTcbRefusal::Unknown(Unknown::RimReferenceValuesAbsent(Rim::Driver))), FailCode::GpuTcbUnknown),
            // Signed, on its chain, every measurement equal: a driver RIM that
            // names no manufacturer fails its schema all the same (libnvat
            // `src/gpu/verify.cpp:233-237`).
            ("a driver RIM without its manufacturer", serving("driver-no-manufacturer.xml", "vbios.xml"), "signer-good.der", "ca-good.der",
             sentence(0, GpuTcbRefusal::Unverified(Unverified::RimSchema(Rim::Driver))), FailCode::GpuEvidenceUnverified),
        ];
        for (name, fake, signer, ca, want, code) in cases {
            let store = captured_ocsp().await;
            add_test_ocsp(&store, signer, ca).await;
            let got = reason(route(fake, store, false).appraise(&evidences, NrasArch::Blackwell, &nonce, &ctx()).await);
            assert_eq!(got, want, "{name}");
            assert_eq!(classify(&got), code, "{name}");
        }
        // Air-gap mode with every OCSP answer cached and no RIM: not cached,
        // never "no answer".
        let store = captured_ocsp().await;
        add_test_ocsp(&store, "signer-good.der", "ca-good.der").await;
        let got = reason(route(FakeNvidia::default(), store, true).appraise(&evidences, NrasArch::Blackwell, &nonce, &ctx()).await);
        assert_eq!(got, sentence(0, GpuTcbRefusal::Unknown(Unknown::RimNotCached(Rim::Driver))));
        // Air-gap mode with nothing cached: the device chain's answer first.
        let got = reason(
            route(FakeNvidia::default(), MemoryStore::default(), true).appraise(&evidences, NrasArch::Blackwell, &nonce, &ctx()).await,
        );
        assert_eq!(got, sentence(0, GpuTcbRefusal::Unknown(Unknown::OcspAbsent(GpuCertificate::Device))));
        // Air-gap mode with everything cached but the one answer about the
        // device chain's certificate 1, the GPU's own certificate (the first
        // libnvat asks, `src/nv_x509.cpp:514-517`): that certificate alone
        // decides, so a route that stopped asking it would accept a GPU
        // whose device certificate NVIDIA revoked.
        let store = captured_ocsp().await;
        add_test_ocsp(&store, "signer-good.der", "ca-good.der").await;
        let vbios_id = e["vbios_id"].as_str().expect("id").to_owned();
        for (file, id) in [("driver.xml", &driver_id), ("vbios.xml", &vbios_id)] {
            store.put(crate::nvidia_collateral::Kind::Rim, id, &super::test_support::served_rim(file, id), i64::MAX).await;
        }
        let chain = gpu_chain(&evidences[0].cert_chain);
        let own = ocsp::cache_key(&chain[1], &chain[2]).expect("a key");
        let removed = store.rows.lock().expect("rows").remove(&(crate::nvidia_collateral::Kind::Ocsp, own));
        assert!(removed.is_some(), "the capture holds the answer about the device chain's certificate 1");
        let r = route(FakeNvidia::default(), store, true);
        let got = reason(r.appraise(&evidences, NrasArch::Blackwell, &nonce, &ctx()).await);
        assert_eq!(got, sentence(0, GpuTcbRefusal::Unknown(Unknown::OcspAbsent(GpuCertificate::Device))));
        assert!(r.collateral().transport_calls().is_empty(), "nothing asked in air-gap mode");
    }

    /// An audit entry of route B that cannot be stored stops the
    /// verification: no GPU verdict, the error the handler answers 503
    /// `OCCAM_ERR_016` (an audit entry is mandatory, 2026-09-28). Two places
    /// it can be refused, each through `drain`: a RIM fetched (the first
    /// round) and a RIM signer's OCSP answer asked (the second), the RIMs
    /// then cached. A route that read the refusal as no answer would record
    /// a GPU refused `gpu_tcb_unknown` for an outage of audit-svc.
    #[tokio::test]
    async fn an_audit_entry_refused_during_a_fetch_stops_the_verification() {
        let (evidences, nonce) = gb100();
        let refused = VerifyContext { audit_client: Arc::new(AuditClient::refuse_all()), ..ctx() };
        // The RIMs fetched, every OCSP answer cached: the first drain.
        let store = captured_ocsp().await;
        add_test_ocsp(&store, "signer-good.der", "ca-good.der").await;
        let r = route(serving("driver.xml", "vbios.xml"), store, false);
        let first = r.appraise(&evidences, NrasArch::Blackwell, &nonce, &refused).await;
        assert!(first.as_ref().is_err_and(crate::is_audit_unavailable), "the RIMs' entries: {first:?}");
        // The RIMs and the device chain's answers cached, the RIM signers'
        // answers asked: the second drain.
        let e = super::test_support::expected();
        let store = captured_ocsp().await;
        for (file, id) in [("driver.xml", &e["driver_id"]), ("vbios.xml", &e["vbios_id"])] {
            let id = id.as_str().expect("id");
            store.put(crate::nvidia_collateral::Kind::Rim, id, &super::test_support::served_rim(file, id), i64::MAX).await;
        }
        let r = route(FakeNvidia::default(), store, false);
        let second = r.appraise(&evidences, NrasArch::Blackwell, &nonce, &refused).await;
        assert!(second.as_ref().is_err_and(crate::is_audit_unavailable), "the RIM signers' entries: {second:?}");
        assert!(
            r.collateral().transport_calls().iter().all(|c| !c.starts_with("rim:")),
            "the RIMs were read from the cache: {:?}",
            r.collateral().transport_calls()
        );
        // Air-gap mode, the RIMs cached, the device chain's answers not: the
        // `error:air_gap` entry of an OCSP answer not cached, refused.
        let store = MemoryStore::default();
        for (file, id) in [("driver.xml", &e["driver_id"]), ("vbios.xml", &e["vbios_id"])] {
            let id = id.as_str().expect("id");
            store.put(crate::nvidia_collateral::Kind::Rim, id, &super::test_support::served_rim(file, id), i64::MAX).await;
        }
        let r = route(FakeNvidia::default(), store, true);
        let air_gap = r.appraise(&evidences, NrasArch::Blackwell, &nonce, &refused).await;
        assert!(air_gap.as_ref().is_err_and(crate::is_audit_unavailable), "an OCSP answer not cached in air-gap mode: {air_gap:?}");
        assert!(r.collateral().transport_calls().is_empty(), "nothing asked in air-gap mode");
        // Air-gap mode, every OCSP answer cached, the RIMs not: the
        // `error:air_gap` entry of a RIM not cached, refused.
        let store = captured_ocsp().await;
        add_test_ocsp(&store, "signer-good.der", "ca-good.der").await;
        let r = route(FakeNvidia::default(), store, true);
        let rim_air_gap = r.appraise(&evidences, NrasArch::Blackwell, &nonce, &refused).await;
        assert!(rim_air_gap.as_ref().is_err_and(crate::is_audit_unavailable), "a RIM not cached in air-gap mode: {rim_air_gap:?}");
        // A RIM NVIDIA does not publish (404), every OCSP answer cached: its
        // `http:404` entry refused.
        let store = captured_ocsp().await;
        add_test_ocsp(&store, "signer-good.der", "ca-good.der").await;
        let r = route(FakeNvidia::default(), store, false);
        let not_published = r.appraise(&evidences, NrasArch::Blackwell, &nonce, &refused).await;
        assert!(not_published.as_ref().is_err_and(crate::is_audit_unavailable), "a RIM's 404: {not_published:?}");
        // A RIM service that gives no answer: its `error:connect` entry refused.
        let store = captured_ocsp().await;
        add_test_ocsp(&store, "signer-good.der", "ca-good.der").await;
        let mut fake = FakeNvidia::default();
        for id in [&e["driver_id"], &e["vbios_id"]] {
            fake.rims.insert(id.as_str().expect("id").to_owned(), Err(Fault::Connect));
        }
        let r = route(fake, store, false);
        let no_answer = r.appraise(&evidences, NrasArch::Blackwell, &nonce, &refused).await;
        assert!(no_answer.as_ref().is_err_and(crate::is_audit_unavailable), "a RIM without answer: {no_answer:?}");
        // NVIDIA's responder answering 200 for the RIM chain (an answer that
        // does not verify fresh, the vectors' nonce, still a `http:200`
        // entry), the RIMs and the device chain's answers cached: that entry
        // refused.
        let store = captured_ocsp().await;
        for (file, id) in [("driver.xml", &e["driver_id"]), ("vbios.xml", &e["vbios_id"])] {
            let id = id.as_str().expect("id");
            store.put(crate::nvidia_collateral::Kind::Rim, id, &super::test_support::served_rim(file, id), i64::MAX).await;
        }
        let mut fake = FakeNvidia::default();
        for (cert, answer) in [("signer", "signer-good.der"), ("ca", "ca-good.der")] {
            fake.serve_ocsp(
                &crate::nvidia_collateral::test_support::pem(&format!("local-route/pki/{cert}.pem")),
                crate::nvidia_collateral::test_support::fixture(&format!("local-route/ocsp/{answer}")),
            );
        }
        let r = route(fake, store, false);
        let answered_200 = r.appraise(&evidences, NrasArch::Blackwell, &nonce, &refused).await;
        assert!(answered_200.as_ref().is_err_and(crate::is_audit_unavailable), "an OCSP answer's 200: {answered_200:?}");
        assert!(
            r.collateral().transport_calls().iter().all(|c| c == "ocsp"),
            "only the RIM chain's answers asked: {:?}",
            r.collateral().transport_calls()
        );
        // The handler answers it 503 OCCAM_ERR_016, not a GPU refusal.
        let err = second.expect_err("refused");
        let response = crate::answer_failed(Uuid::nil(), &err, GpuVerdictSource::Local).await;
        assert_eq!(response.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024).await.expect("a body");
        let body: serde_json::Value = serde_json::from_slice(&bytes).expect("JSON");
        assert_eq!(body["error_code"], "OCCAM_ERR_016", "{body}");
        assert!(body.get("gpu_refusal").is_none_or(serde_json::Value::is_null), "{body}");
    }

    /// The certificates of a device chain's PEM, leaf first.
    fn gpu_chain(pem: &[u8]) -> Vec<Certificate> {
        use x509_cert::der::DecodePem as _;
        occam_nvidia_evidence::chain::split_pem(std::str::from_utf8(pem).expect("ASCII"))
            .into_iter()
            .map(|p| Certificate::from_pem(p.trim()).expect("a certificate"))
            .collect()
    }

    /// The published GB100 report against NVIDIA's own collateral of
    /// 2026-10-15: its driver RIM is not published, and the signer of its
    /// VBIOS RIM is on hold (`certificateHold`), the more severe: refused
    /// `gpu_certificate_on_hold` (Q-13).
    #[tokio::test]
    async fn the_published_blackwell_report_is_refused_on_hold_with_nvidias_collateral() {
        let fake = {
            let mut f = FakeNvidia::default();
            let vbios = "NV_GPU_VBIOS_G525_0220_886_970088000F";
            let body = crate::nvidia_collateral::test_support::fixture(&format!("collateral-20261015/rim-service/{vbios}.json"));
            f.rims.insert(vbios.to_owned(), Ok(RimHttp::Found(body)));
            f
        };
        let (clocks, _) = crate::nras::test_support::fixed_clocks(capture_now());
        let r = LocalClient::new(
            NvidiaCollateral::new(fake, captured_ocsp().await, Arc::new(std::sync::atomic::AtomicBool::new(false))),
            clocks,
        )
        .expect("the pinned root");
        let (evidences, nonce) = gb100();
        let got = reason(r.appraise(&evidences, NrasArch::Blackwell, &nonce, &ctx()).await);
        assert_eq!(got, sentence(0, GpuTcbRefusal::OnHold(GpuCertificate::VbiosRim)));
        assert_eq!(classify(&got), FailCode::GpuCertificateOnHold);
        assert!(capture()["ocsp"].as_object().expect("ocsp").values().any(|f| f["status"] == "on_hold"));
    }

    /// The NRAS capture of 2026-10-12, its 8 Hopper GPUs: route B, with the
    /// RIM service's measured 404 for driver 590.12, NVIDIA's VBIOS RIM and
    /// its captured OCSP answers, gives the verdict route A gives on NRAS's
    /// token: GPU 0, the driver RIM not published.
    #[tokio::test]
    async fn route_b_and_route_a_give_the_same_verdict_on_the_nras_capture() {
        let request: serde_json::Value = serde_json::from_slice(&crate::nvidia_collateral::test_support::fixture(
            "nras-capture-20261012/request-20261012T083922Z.json",
        ))
        .expect("JSON");
        let nonce = request["nonce"].as_str().expect("nonce").to_owned();
        let evidences: Vec<DecodedEvidence> = request["evidence_list"]
            .as_array()
            .expect("a list")
            .iter()
            .enumerate()
            .map(|(i, e)| DecodedEvidence {
                index: u8::try_from(i).expect("eight"),
                report: occam_shared::crypto::base64_standard_decode(e["evidence"].as_str().expect("b64")).expect("b64"),
                cert_chain: occam_shared::crypto::base64_standard_decode(e["certificate"].as_str().expect("b64")).expect("b64"),
            })
            .collect();
        let vbios = "NV_GPU_VBIOS_G520_0200_885_9600A50001";
        let mut fake = FakeNvidia::default();
        let body = crate::nvidia_collateral::test_support::fixture(&format!("collateral-20261015/rim-service/{vbios}.json"));
        fake.rims.insert(vbios.to_owned(), Ok(RimHttp::Found(body)));
        let (clocks, _) = crate::nras::test_support::fixed_clocks(capture_now());
        let r = LocalClient::new(
            NvidiaCollateral::new(fake, captured_ocsp().await, Arc::new(std::sync::atomic::AtomicBool::new(false))),
            clocks,
        )
        .expect("the pinned root");
        let route_b = reason(r.appraise(&evidences, NrasArch::Hopper, &nonce, &ctx()).await);
        let route_a = crate::nras::test_support::capture_verdict();
        assert_eq!(route_b, route_a, "the two routes' verdicts on the same GPUs");
        assert_eq!(route_b, sentence(0, GpuTcbRefusal::Unknown(Unknown::RimNotPublished(Rim::Driver))));
        assert!(
            r.collateral().transport_calls().iter().any(|c| c == "rim:NV_GPU_DRIVER_GH100_590.12"),
            "the driver RIM was asked, and answered 404"
        );
    }

    /// Every call inside its own bound, the two rounds past the budget: a
    /// cache answering each read in 1.9 s (under its 2 s), the RIMs in it and
    /// no OCSP answer, NVIDIA's services hanging (each fetch cut at its 3 s).
    /// The first round ends at 4.9 s, the second's read at 6.8 s, its fetch
    /// would end at 9.8 s: the budget stops it at 8 s, in a fetch, so the
    /// answers abandoned read as no answer, a recorded `Unknown` (Q-14).
    #[tokio::test(start_paused = true)]
    async fn the_route_stays_inside_its_budget() {
        let e = super::test_support::expected();
        let store = MemoryStore { delay: Some(Duration::from_millis(1900)), ..MemoryStore::default() };
        for (file, id) in [("driver.xml", &e["driver_id"]), ("vbios.xml", &e["vbios_id"])] {
            let id = id.as_str().expect("id");
            store.put(crate::nvidia_collateral::Kind::Rim, id, &super::test_support::served_rim(file, id), i64::MAX).await;
        }
        let fake = FakeNvidia { delay: Some(Duration::from_secs(20)), ..FakeNvidia::default() };
        let r = route(fake, store, false);
        let (evidences, nonce) = gb100();
        let started = tokio::time::Instant::now();
        let got = reason(r.appraise(&evidences, NrasArch::Blackwell, &nonce, &ctx()).await);
        let elapsed = started.elapsed();
        assert!(elapsed >= ROUTE_B_BUDGET && elapsed <= ROUTE_B_BUDGET + Duration::from_secs(1), "{elapsed:?}");
        assert_eq!(got, sentence(0, GpuTcbRefusal::Unknown(Unknown::OcspAbsent(GpuCertificate::Device))));
        assert!(
            r.collateral().transport_calls().iter().all(|c| c == "ocsp"),
            "the RIMs read from the cache: {:?}",
            r.collateral().transport_calls()
        );
    }

    /// The answer `/verify` gives `err`: its status and its body.
    async fn answered(err: &AttestationError) -> (axum::http::StatusCode, serde_json::Value) {
        let response = crate::answer_failed(Uuid::nil(), err, GpuVerdictSource::Local).await;
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024).await.expect("a body");
        (status, serde_json::from_slice(&bytes).expect("JSON"))
    }

    /// A cache that cannot be read is no verdict on the GPUs (F-EMPTYLIST:
    /// a read that fails is a 503, never a verdict): a database that answers
    /// an error, in air-gap mode with everything it would serve cached or out
    /// of it, and a database that hangs 20 s on every read, each give
    /// `cache_unavailable`, answered 503 `OCCAM_ERR_012` with no
    /// `gpu_refusal`, inside the budget, and nothing asked of NVIDIA. A route
    /// that read the failure as a miss would record a GPU refused
    /// `gpu_tcb_unknown`, "not in this service's cache, and air-gap mode
    /// fetches nothing", for RIMs it holds.
    #[tokio::test(start_paused = true)]
    async fn a_cache_that_cannot_be_read_is_no_verdict() {
        let (evidences, nonce) = gb100();
        let e = super::test_support::expected();
        for (name, air_gap, fail, delay) in [
            ("an error, air-gap mode", true, true, None),
            ("an error", false, true, None),
            ("a database that hangs", false, false, Some(Duration::from_secs(20))),
            ("a database that hangs, air-gap mode", true, false, Some(Duration::from_secs(20))),
        ] {
            let store = captured_ocsp().await;
            add_test_ocsp(&store, "signer-good.der", "ca-good.der").await;
            for (file, id) in [("driver.xml", &e["driver_id"]), ("vbios.xml", &e["vbios_id"])] {
                let id = id.as_str().expect("id");
                store.put(crate::nvidia_collateral::Kind::Rim, id, &super::test_support::served_rim(file, id), i64::MAX).await;
            }
            let store = MemoryStore { delay, fail, ..store };
            let r = route(serving("driver.xml", "vbios.xml"), store, air_gap);
            let started = tokio::time::Instant::now();
            let got = r.appraise(&evidences, NrasArch::Blackwell, &nonce, &ctx()).await;
            assert!(started.elapsed() <= ROUTE_B_BUDGET + Duration::from_secs(1), "{name}: {:?}", started.elapsed());
            let err = got.expect_err(name);
            assert!(crate::nvidia_collateral::is_cache_unavailable(&err), "{name}: {err:?}");
            assert!(r.collateral().transport_calls().is_empty(), "{name}: {:?}", r.collateral().transport_calls());
            let (status, body) = answered(&err).await;
            assert_eq!(status, axum::http::StatusCode::SERVICE_UNAVAILABLE, "{name}");
            assert_eq!(body["error_code"], "OCCAM_ERR_012", "{name}: {body}");
            assert!(body.get("gpu_refusal").is_none_or(serde_json::Value::is_null), "{name}: {body}");
        }
    }

    /// The budget runs out while a call to the cache is still running (the
    /// database took it, not NVIDIA's services): `cache_unavailable`, never
    /// the fetches read as no answer; with no call to the cache running, the
    /// fetches left are abandoned and read as no answer. Every task stopped.
    #[tokio::test(start_paused = true)]
    async fn the_budget_spent_in_the_cache_is_no_verdict() {
        for (name, in_cache) in [("a call to the cache running", true), ("only fetches running", false)] {
            let calls = Arc::new(CacheCalls::default());
            let mut set: JoinSet<Result<Fetched, AttestationError>> = JoinSet::new();
            let held = Arc::clone(&calls);
            set.spawn(async move {
                let _call = in_cache.then(|| held.enter());
                tokio::time::sleep(Duration::from_secs(60)).await;
                Ok(Fetched::Ocsp(String::new(), OcspObtained::Absent))
            });
            tokio::task::yield_now().await;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
            let got = drain(set, deadline, &calls).await;
            if in_cache {
                assert!(got.as_ref().is_err_and(crate::nvidia_collateral::is_cache_unavailable), "{name}: {:?}", got.as_ref().err());
            } else {
                assert!(got.as_ref().is_ok_and(Vec::is_empty), "{name}: {:?}", got.as_ref().err());
            }
            assert!(!calls.in_flight(), "{name}: the task stopped, its call no longer counted");
        }
    }

    /// The production constructor passes the pinned RIM root, and the one
    /// that takes another is compiled for the tests alone.
    #[test]
    fn the_production_route_passes_the_pinned_roots() {
        let source = include_str!("local_route.rs");
        let production = &source[..source.find("#[cfg(test)]\npub(crate) mod test_support").expect("the tests")];
        assert_eq!(production.matches("rim_root: occam_nvidia_evidence::anchors::rim_root()?").count(), 1);
        assert_eq!(production.matches("Self { collateral: Arc::new(collateral), rim_root").count(), 2);
        let under = production.find("pub(crate) fn under_root(").expect("the tests' constructor");
        assert!(production[..under].trim_end().ends_with("#[cfg(test)]"), "under_root is compiled for the tests alone");
        // The device root is the crate's own, read inside `appraise`.
        let crate_source = include_str!("../../nvidia-evidence/src/evidence.rs");
        assert!(crate_source.contains("let chain = DeviceChain::from_pem(ev.cert_chain_pem, &device_root()?)?;"));
    }
}
