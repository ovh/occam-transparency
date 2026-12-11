//! NVIDIA's collateral for route B (B300-22, 2026-10-15): RIMs from NVIDIA's
//! RIM service and OCSP answers from NVIDIA's responder, fetched under the
//! air-gap switch, audited, verified, and kept in the database.
//!
//! # What it obtains
//!
//! [`NvidiaCollateral::obtain_rim`] gives a RIM by its identifier,
//! [`NvidiaCollateral::obtain_ocsp`] a certificate's OCSP status, each as a
//! fact `local_route` projects onto `occam_shared::gpu_tcb`'s facts:
//!
//! - read from the cache first ([`CollateralStore`], the table
//!   `nvidia_collateral_cache`), each call bounded by [`CACHE_CALL_TIMEOUT`],
//!   and **verified again on every read** (a
//!   RIM's signature and chain, an answer's responder, signature, CertID and
//!   window, at the time of the read): a row whose bytes were changed, or that
//!   no longer verifies, is a miss, never believed (audit H1's lesson: the
//!   application's role writes the table). A cache read writes no audit
//!   entry, as a VCEK read from `pck_cache` writes none. A read that fails
//!   (an error of the database, or no answer within [`CACHE_CALL_TIMEOUT`])
//!   is no verdict: the attestation fails with [`cache_unavailable`], which
//!   `/verify` answers 503 `OCCAM_ERR_012` with nothing recorded, as it does
//!   NRAS unavailable (in air-gap mode the cache is the only source, and a
//!   database that does not answer says nothing of what it holds; out of
//!   it, a read that fails is transient all the same, F-EMPTYLIST);
//! - in air-gap mode, nothing is fetched: a miss is
//!   [`RimObtained::NotCached`] or [`OcspObtained::Absent`], with a
//!   `collateral.fetch_failed` entry `error:air_gap`, as NRAS's keys are;
//! - otherwise fetched, one attempt, [`RIM_TIMEOUT`] or [`OCSP_TIMEOUT`], an
//!   answer bounded; verified; its `collateral.fetched` or
//!   `collateral.fetch_failed` entry stored before it is used or cached
//!   (AI-VER-13), a refused entry failing the attestation (503
//!   `OCCAM_ERR_016`) with nothing cached; then cached when it verified, a
//!   RIM until the earliest `notAfter` of its chain, an answer until its
//!   nextUpdate (Q-14). A RIM NVIDIA does not publish (`404`) is not cached:
//!   it is asked again at the next attestation.
//!
//! No breaker: a RIM or an OCSP answer that cannot be had is a fact of the
//! verdict (`gpu_tcb`'s `Unknown`, recorded), not a `503` (Q-14, and
//! `RimFacts::NotObtained`'s documentation). Route A's NRAS answers a 503
//! instead (Q-15): the two routes differ here on purpose.
//!
//! # The audit entries' details
//!
//! `source:NVIDIA_RIM id:<id> ...` and `source:NVIDIA_OCSP cert:<CertID
//! digest, 16 hex digits> ...`: a RIM's identifier is built from opaque data
//! the GPU signed and checked against [`rim_id_is_plain`] before any use; the
//! certificate is named by the digest of its CertID, never by a string of the
//! evidence.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use occam_nvidia_evidence::ocsp::{self, CertificateStatus};
use occam_nvidia_evidence::rim::{self, RimAppraisal};
use occam_nvidia_evidence::ChainVerdict;
use occam_shared::gpu_appraisal::{NVIDIA_OCSP_URL, NVIDIA_RIM_SERVICE_URL};
use occam_shared::types::AuditAction;
use occam_shared::AttestationError;
use x509_cert::Certificate;

use crate::VerifyContext;

/// The time one RIM fetch may take, connection included.
pub(crate) const RIM_TIMEOUT: Duration = Duration::from_secs(3);
/// The time one OCSP exchange may take, connection included.
pub(crate) const OCSP_TIMEOUT: Duration = Duration::from_secs(3);
/// The time to open a connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// The largest RIM service answer read: NVIDIA's are about 28 KB.
pub(crate) const MAX_RIM_ANSWER_BYTES: usize = 512 * 1024;
/// The time one call to the cache may take: a read past it is the database's
/// fault ([`cache_unavailable`]), a write past it is logged and dropped.
pub(crate) const CACHE_CALL_TIMEOUT: Duration = Duration::from_secs(2);

/// A verification route B could not decide because NVIDIA's collateral
/// cache could not be read: the marker `/verify` answers 503
/// `OCCAM_ERR_012`, as NRAS unavailable, with no GPU verdict recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CacheUnavailable;

impl std::fmt::Display for CacheUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NVIDIA's collateral cache could not be read: no GPU verdict, retry later")
    }
}

impl std::error::Error for CacheUnavailable {}

/// The error of a verification whose collateral cache could not be read.
pub(crate) fn cache_unavailable() -> AttestationError {
    AttestationError::Internal(anyhow::Error::new(CacheUnavailable))
}

/// Whether a verification failed because the collateral cache could not be
/// read.
pub(crate) fn is_cache_unavailable(e: &AttestationError) -> bool {
    matches!(e, AttestationError::Internal(inner) if inner.downcast_ref::<CacheUnavailable>().is_some())
}

/// The calls to the cache of one attestation still running: read by
/// `local_route` when its budget runs out, so that a budget the database
/// consumed is [`cache_unavailable`], never a GPU refused for an answer the
/// network was never given the time to bring.
#[derive(Debug, Default)]
pub(crate) struct CacheCalls(std::sync::atomic::AtomicUsize);

impl CacheCalls {
    /// Whether a call to the cache is running.
    pub(crate) fn in_flight(&self) -> bool {
        self.0.load(Ordering::SeqCst) > 0
    }

    /// Count a call until the guard is dropped (the call over, or abandoned).
    pub(crate) fn enter(&self) -> CacheCall<'_> {
        self.0.fetch_add(1, Ordering::SeqCst);
        CacheCall(self)
    }
}

/// One call to the cache, counted while it lives.
pub(crate) struct CacheCall<'a>(&'a CacheCalls);

impl Drop for CacheCall<'_> {
    fn drop(&mut self) {
        self.0 .0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A fault that gave no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fault {
    /// Air-gap mode: nothing leaves the service.
    AirGap,
    /// No connection, or it broke.
    Connect,
    /// The call did not complete in time.
    Timeout,
    /// A status that carries no answer.
    Status(u16),
    /// An answer past its bound, not read further.
    Oversized,
}

impl Fault {
    /// A word for the log and the audit entry.
    const fn kind(self) -> &'static str {
        match self {
            Self::AirGap => "air_gap",
            Self::Connect => "connect",
            Self::Timeout => "timeout",
            Self::Status(_) => "status",
            Self::Oversized => "oversized",
        }
    }

    /// The audit entry's detail.
    fn detail(self) -> String {
        match self {
            Self::Status(status) => format!("error:{} http:{status}", self.kind()),
            _ => format!("error:{}", self.kind()),
        }
    }
}

/// What the RIM service answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RimHttp {
    /// `200`, the answer's bytes.
    Found(Vec<u8>),
    /// `404`: NVIDIA publishes no RIM of that identifier.
    NotFound,
}

/// How this service reaches NVIDIA: HTTPS in production, a fake in tests.
#[async_trait]
pub(crate) trait CollateralTransport: Send + Sync {
    /// `GET` a RIM.
    async fn rim(&self, id: &str) -> Result<RimHttp, Fault>;
    /// `POST` an OCSP request.
    async fn ocsp(&self, request: &[u8]) -> Result<Vec<u8>, Fault>;
}

/// NVIDIA's services over HTTPS, under the air-gap switch every collateral
/// fetch obeys.
pub(crate) struct HttpCollateralTransport {
    client: reqwest::Client,
    air_gap: Arc<AtomicBool>,
}

impl HttpCollateralTransport {
    /// A transport over rustls, HTTPS only, [`CONNECT_TIMEOUT`] to connect.
    ///
    /// # Errors
    ///
    /// When the HTTP client cannot be built.
    pub(crate) fn new(air_gap: Arc<AtomicBool>) -> anyhow::Result<Self> {
        let client = occam_shared::http::with_bundled_roots(reqwest::Client::builder())
            .tls_backend_rustls()
            .https_only(true)
            .connect_timeout(CONNECT_TIMEOUT)
            .build()?;
        Ok(Self { client, air_gap })
    }
}

/// A `reqwest` fault.
fn fault_of(e: &reqwest::Error) -> Fault {
    if e.is_timeout() {
        Fault::Timeout
    } else {
        Fault::Connect
    }
}

/// The body of an answer, read up to `cap` bytes.
async fn read_capped(mut response: reqwest::Response, cap: usize) -> Result<Vec<u8>, Fault> {
    let mut out = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| fault_of(&e))? {
        if out.len() + chunk.len() > cap {
            return Err(Fault::Oversized);
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

#[async_trait]
impl CollateralTransport for HttpCollateralTransport {
    async fn rim(&self, id: &str) -> Result<RimHttp, Fault> {
        if self.air_gap.load(Ordering::Relaxed) {
            return Err(Fault::AirGap);
        }
        let response = self
            .client
            .get(format!("{NVIDIA_RIM_SERVICE_URL}{id}"))
            .header(reqwest::header::ACCEPT, "application/json")
            .timeout(RIM_TIMEOUT)
            .send()
            .await
            .map_err(|e| fault_of(&e))?;
        match response.status().as_u16() {
            200 => Ok(RimHttp::Found(read_capped(response, MAX_RIM_ANSWER_BYTES).await?)),
            404 => Ok(RimHttp::NotFound),
            status => Err(Fault::Status(status)),
        }
    }

    async fn ocsp(&self, request: &[u8]) -> Result<Vec<u8>, Fault> {
        if self.air_gap.load(Ordering::Relaxed) {
            return Err(Fault::AirGap);
        }
        let response = self
            .client
            .post(NVIDIA_OCSP_URL)
            .header(reqwest::header::CONTENT_TYPE, "application/ocsp-request")
            .header(reqwest::header::ACCEPT, "application/ocsp-response")
            .body(request.to_vec())
            .timeout(OCSP_TIMEOUT)
            .send()
            .await
            .map_err(|e| fault_of(&e))?;
        match response.status().as_u16() {
            200 => read_capped(response, ocsp::MAX_ANSWER_BYTES).await,
            status => Err(Fault::Status(status)),
        }
    }
}

/// What the cache holds a row of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Kind {
    /// A RIM service answer, by RIM identifier.
    Rim,
    /// An OCSP answer, by CertID digest.
    Ocsp,
}

impl Kind {
    /// The `kind` column.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Rim => "rim",
            Self::Ocsp => "ocsp",
        }
    }
}

/// The cache of NVIDIA's collateral. A failure to read is an error, never a
/// miss (a miss in air-gap mode is a recorded GPU refusal, and a database
/// that does not answer says nothing of what it holds); a failure to write
/// is logged: the cache saves fetches, it decides nothing.
#[async_trait]
pub(crate) trait CollateralStore: Send + Sync {
    /// The body of an unexpired row, `None` when there is none.
    ///
    /// # Errors
    ///
    /// When the store could not be read.
    async fn get(&self, kind: Kind, key: &str, now_unix: i64) -> anyhow::Result<Option<Vec<u8>>>;
    /// Keep `body` until `expires_at_unix`, over any row of the same key.
    async fn put(&self, kind: Kind, key: &str, body: &[u8], expires_at_unix: i64);
}

/// The cache in PostgreSQL: `nvidia_collateral_cache`, on which `occam`
/// holds SELECT, INSERT, UPDATE and DELETE (the upsert needs UPDATE, the
/// eviction DELETE).
pub(crate) struct PgCollateralStore {
    db: sqlx::PgPool,
}

impl PgCollateralStore {
    /// The store over `db`.
    pub(crate) const fn new(db: sqlx::PgPool) -> Self {
        Self { db }
    }
}

/// The read of a row, held by a test to the schema.
pub(crate) const SELECT_ROW: &str = "SELECT body FROM nvidia_collateral_cache \
     WHERE kind = $1 AND cache_key = $2 AND expires_at > to_timestamp($3)";
/// The write of a row, an upsert, held by a test to the GRANT it needs.
pub(crate) const UPSERT_ROW: &str = "INSERT INTO nvidia_collateral_cache (kind, cache_key, body, expires_at) \
     VALUES ($1, $2, $3, to_timestamp($4)) \
     ON CONFLICT (kind, cache_key) DO UPDATE SET body = EXCLUDED.body, fetched_at = NOW(), \
     expires_at = EXCLUDED.expires_at";
/// The eviction of expired rows, at each write.
pub(crate) const EVICT_EXPIRED: &str = "DELETE FROM nvidia_collateral_cache WHERE expires_at <= to_timestamp($1)";

#[async_trait]
impl CollateralStore for PgCollateralStore {
    async fn get(&self, kind: Kind, key: &str, now_unix: i64) -> anyhow::Result<Option<Vec<u8>>> {
        #[allow(clippy::cast_precision_loss, reason = "a Unix time in seconds is exact in an f64 until 2^53")]
        let now = now_unix as f64;
        Ok(sqlx::query_scalar::<_, Vec<u8>>(SELECT_ROW)
            .bind(kind.as_str())
            .bind(key)
            .bind(now)
            .fetch_optional(&self.db)
            .await?)
    }

    async fn put(&self, kind: Kind, key: &str, body: &[u8], expires_at_unix: i64) {
        #[allow(clippy::cast_precision_loss, reason = "a Unix time in seconds is exact in an f64 until 2^53")]
        let expires = expires_at_unix as f64;
        let written = sqlx::query(UPSERT_ROW)
            .bind(kind.as_str())
            .bind(key)
            .bind(body)
            .bind(expires)
            .execute(&self.db)
            .await;
        if let Err(e) = written {
            tracing::warn!(kind = kind.as_str(), error = %e, "NVIDIA collateral not cached");
            return;
        }
        #[allow(clippy::cast_precision_loss, reason = "a Unix time in seconds is exact in an f64 until 2^53")]
        let now = chrono::Utc::now().timestamp() as f64;
        if let Err(e) = sqlx::query(EVICT_EXPIRED).bind(now).execute(&self.db).await {
            tracing::warn!(error = %e, "expired NVIDIA collateral not evicted");
        }
    }
}

/// What obtaining a RIM gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RimObtained {
    /// A RIM read and appraised, from the service (`fresh`) or the cache.
    Appraised {
        /// What the RIM is at the time given.
        appraisal: RimAppraisal,
        /// Whether it was fetched now.
        fresh: bool,
    },
    /// The service answered something that is not a readable RIM: what
    /// `gpu_tcb` calls a RIM that does not follow NVIDIA's schema.
    Unreadable,
    /// NVIDIA publishes no RIM of that identifier (`404`), or the
    /// identifier is not one the service may be asked (never fetched).
    NotPublished,
    /// The service gave no answer: no connection, a timeout, another status.
    NoAnswer,
    /// Air-gap mode, and not in the cache.
    NotCached,
}

/// What obtaining a certificate's OCSP status gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OcspObtained {
    /// An answer that verified, fresh or cached.
    Answer(CertificateStatus),
    /// No answer that verifies: none obtained (a fault, air-gap mode
    /// without a cached one), or one that does not verify.
    Absent,
}

/// Whether a RIM identifier may be put in a URL: letters, digits, `.`, `_`,
/// `-`, as NVIDIA's are (`NV_GPU_DRIVER_GH100_550.90.07`), at most 128.
pub(crate) fn rim_id_is_plain(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128 && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// A RIM service answer appraised: the RIM it carries, read and verified at
/// `now_unix` against `root`.
fn appraise_answer(id: &str, body: &[u8], root: &Certificate, now_unix: u64) -> Option<RimAppraisal> {
    let xml = rim::from_service_json(id, body).ok()?;
    rim::appraise_rim(&xml, root, now_unix).ok()
}

/// Seconds since 1970 as the cache's signed integers.
fn signed(t: u64) -> i64 {
    i64::try_from(t).unwrap_or(i64::MAX)
}

/// NVIDIA's collateral, obtained for route B.
pub(crate) struct NvidiaCollateral<T: CollateralTransport, S: CollateralStore> {
    transport: T,
    store: S,
    air_gap: Arc<AtomicBool>,
}

impl<T: CollateralTransport, S: CollateralStore> NvidiaCollateral<T, S> {
    /// Over `transport` and `store`, under the air-gap flag every collateral
    /// fetch reads (the transport reads it too).
    pub(crate) const fn new(transport: T, store: S, air_gap: Arc<AtomicBool>) -> Self {
        Self { transport, store, air_gap }
    }

    fn air_gapped(&self) -> bool {
        self.air_gap.load(Ordering::Relaxed)
    }

    /// A row of the cache, counted in `calls`: an error of the store, or no
    /// answer within [`CACHE_CALL_TIMEOUT`], is [`cache_unavailable`].
    async fn read(&self, kind: Kind, key: &str, now_unix: u64, calls: &CacheCalls) -> Result<Option<Vec<u8>>, AttestationError> {
        let _call = calls.enter();
        match tokio::time::timeout(CACHE_CALL_TIMEOUT, self.store.get(kind, key, signed(now_unix))).await {
            Ok(Ok(row)) => Ok(row),
            Ok(Err(e)) => {
                occam_shared::metrics::record_gpu_collateral(kind.as_str(), "cache_unavailable");
                tracing::warn!(kind = kind.as_str(), error = %e, "route B: NVIDIA's collateral cache unreadable; no verdict (503)");
                Err(cache_unavailable())
            }
            Err(_) => {
                occam_shared::metrics::record_gpu_collateral(kind.as_str(), "cache_unavailable");
                tracing::warn!(kind = kind.as_str(), "route B: NVIDIA's collateral cache did not answer in time; no verdict (503)");
                Err(cache_unavailable())
            }
        }
    }

    /// Keep a row, counted in `calls`, for at most [`CACHE_CALL_TIMEOUT`]: a
    /// write that does not complete is logged, never an error.
    async fn write(&self, kind: Kind, key: &str, body: &[u8], expires_at_unix: i64, calls: &CacheCalls) {
        let _call = calls.enter();
        if tokio::time::timeout(CACHE_CALL_TIMEOUT, self.store.put(kind, key, body, expires_at_unix)).await.is_err() {
            tracing::warn!(kind = kind.as_str(), "NVIDIA collateral not cached: the cache did not answer in time");
        }
    }

    /// The RIM `id`, appraised at `now_unix` against `root`, the calls to
    /// the cache counted in `calls`.
    ///
    /// # Errors
    ///
    /// The attestation error of an audit entry not stored, or of a cache that
    /// could not be read ([`cache_unavailable`]).
    pub(crate) async fn obtain_rim(
        &self,
        id: &str,
        root: &Certificate,
        now_unix: u64,
        ctx: &VerifyContext,
        calls: &CacheCalls,
    ) -> Result<RimObtained, AttestationError> {
        if !rim_id_is_plain(id) {
            tracing::warn!("route B: a RIM identifier the service may not be asked; read as not published");
            return Ok(RimObtained::NotPublished);
        }
        if let Some(body) = self.read(Kind::Rim, id, now_unix, calls).await? {
            match appraise_answer(id, &body, root, now_unix) {
                Some(appraisal) if appraisal.signature && appraisal.chain == ChainVerdict::Valid => {
                    occam_shared::metrics::record_gpu_collateral("rim", "cached");
                    return Ok(RimObtained::Appraised { appraisal, fresh: false });
                }
                _ => tracing::warn!(rim = id, "route B: a cached RIM no longer verifies; asked again"),
            }
        }
        if self.air_gapped() {
            occam_shared::metrics::record_gpu_collateral("rim", "air_gap");
            ctx.require_collateral_audit(
                AuditAction::CollateralFetchFailed,
                format!("source:NVIDIA_RIM id:{id} {}", Fault::AirGap.detail()),
            )
            .await?;
            return Ok(RimObtained::NotCached);
        }
        let answered = tokio::time::timeout(RIM_TIMEOUT, self.transport.rim(id)).await.unwrap_or(Err(Fault::Timeout));
        match answered {
            Err(fault) => {
                occam_shared::metrics::record_gpu_collateral("rim", "no_answer");
                ctx.require_collateral_audit(
                    AuditAction::CollateralFetchFailed,
                    format!("source:NVIDIA_RIM id:{id} {}", fault.detail()),
                )
                .await?;
                Ok(if fault == Fault::AirGap { RimObtained::NotCached } else { RimObtained::NoAnswer })
            }
            Ok(RimHttp::NotFound) => {
                occam_shared::metrics::record_gpu_collateral("rim", "not_published");
                ctx.require_collateral_audit(
                    AuditAction::CollateralFetchFailed,
                    format!("source:NVIDIA_RIM id:{id} http:404"),
                )
                .await?;
                Ok(RimObtained::NotPublished)
            }
            Ok(RimHttp::Found(body)) => {
                let appraisal = appraise_answer(id, &body, root, now_unix);
                let verified = appraisal.as_ref().is_some_and(|a| a.signature && a.chain == ChainVerdict::Valid);
                occam_shared::metrics::record_gpu_collateral("rim", if verified { "fetched" } else { "unverified" });
                ctx.require_collateral_audit(
                    AuditAction::CollateralFetched,
                    format!(
                        "source:NVIDIA_RIM id:{id} http:200 verified:{}",
                        if verified { "yes" } else { "no" }
                    ),
                )
                .await?;
                let Some(appraisal) = appraisal else {
                    return Ok(RimObtained::Unreadable);
                };
                if verified {
                    self.write(Kind::Rim, id, &body, signed(appraisal.expires_at_unix), calls).await;
                }
                Ok(RimObtained::Appraised { appraisal, fresh: true })
            }
        }
    }

    /// `subject`'s OCSP status (issued by `issuer`, a certificate of a chain
    /// already verified to its pinned root), at `now_unix`, the calls to the
    /// cache counted in `calls`.
    ///
    /// # Errors
    ///
    /// The attestation error of an audit entry not stored, or of a cache that
    /// could not be read ([`cache_unavailable`]).
    pub(crate) async fn obtain_ocsp(
        &self,
        subject: &Certificate,
        issuer: &Certificate,
        now_unix: u64,
        ctx: &VerifyContext,
        calls: &CacheCalls,
    ) -> Result<OcspObtained, AttestationError> {
        let Ok(key) = ocsp::cache_key(subject, issuer) else {
            return Ok(OcspObtained::Absent);
        };
        let short = &key[..16];
        if let Some(body) = self.read(Kind::Ocsp, &key, now_unix, calls).await? {
            match ocsp::verify(&body, subject, issuer, None, now_unix) {
                Ok(answer) => {
                    occam_shared::metrics::record_gpu_collateral("ocsp", "cached");
                    return Ok(OcspObtained::Answer(answer.status));
                }
                Err(e) => tracing::warn!(cert = short, error = %e, "route B: a cached OCSP answer no longer verifies; asked again"),
            }
        }
        if self.air_gapped() {
            occam_shared::metrics::record_gpu_collateral("ocsp", "air_gap");
            ctx.require_collateral_audit(
                AuditAction::CollateralFetchFailed,
                format!("source:NVIDIA_OCSP cert:{short} {}", Fault::AirGap.detail()),
            )
            .await?;
            return Ok(OcspObtained::Absent);
        }
        let mut nonce = [0_u8; ocsp::NONCE_LEN];
        if ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut nonce).is_err() {
            return Err(AttestationError::Internal(anyhow::anyhow!("no randomness for an OCSP nonce")));
        }
        let Ok(request) = ocsp::request(subject, issuer, &nonce) else {
            return Ok(OcspObtained::Absent);
        };
        let answered =
            tokio::time::timeout(OCSP_TIMEOUT, self.transport.ocsp(&request)).await.unwrap_or(Err(Fault::Timeout));
        let body = match answered {
            Ok(body) => body,
            Err(fault) => {
                occam_shared::metrics::record_gpu_collateral("ocsp", "no_answer");
                ctx.require_collateral_audit(
                    AuditAction::CollateralFetchFailed,
                    format!("source:NVIDIA_OCSP cert:{short} {}", fault.detail()),
                )
                .await?;
                return Ok(OcspObtained::Absent);
            }
        };
        let verified = ocsp::verify(&body, subject, issuer, Some(&nonce), now_unix);
        let status = verified.as_ref().map_or("unverified", |answer| match answer.status {
            CertificateStatus::Good => "good",
            CertificateStatus::Revoked(_) => "revoked",
            CertificateStatus::OnHold => "on_hold",
            CertificateStatus::Unknown => "unknown",
        });
        occam_shared::metrics::record_gpu_collateral("ocsp", if verified.is_ok() { "fetched" } else { "unverified" });
        ctx.require_collateral_audit(
            AuditAction::CollateralFetched,
            format!("source:NVIDIA_OCSP cert:{short} http:200 status:{status}"),
        )
        .await?;
        match verified {
            Ok(answer) => {
                if let Some(next) = answer.next_update {
                    if answer.status != CertificateStatus::Unknown {
                        self.write(Kind::Ocsp, &key, &body, signed(next), calls).await;
                    }
                }
                Ok(OcspObtained::Answer(answer.status))
            }
            Err(e) => {
                tracing::warn!(cert = short, error = %e, "route B: NVIDIA's OCSP answer does not verify");
                Ok(OcspObtained::Absent)
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    //! Doubles of the transport and the store, counting every call.

    use std::collections::HashMap;
    use std::sync::Mutex;

    use super::*;

    /// A RIM service and an OCSP responder answering from memory.
    #[derive(Default)]
    pub(crate) struct FakeNvidia {
        /// The answer per RIM identifier: absent is `404`.
        pub(crate) rims: HashMap<String, Result<RimHttp, Fault>>,
        /// The OCSP answer's bytes per subject DER's SHA-256 (the capture's
        /// naming): absent is a connection fault.
        pub(crate) ocsp: HashMap<String, Vec<u8>>,
        /// How long every answer takes.
        pub(crate) delay: Option<Duration>,
        /// Every request made: `rim:<id>` or `ocsp`.
        pub(crate) calls: Mutex<Vec<String>>,
        /// The OCSP answers to serve in order of the request's subject, by the
        /// request's CertID serial: filled by [`FakeNvidia::serve_ocsp`].
        pub(crate) ocsp_by_serial: HashMap<Vec<u8>, Vec<u8>>,
        /// The answers signed when asked, by the request's CertID serial: a
        /// template answer and the responder's key, filled by
        /// [`FakeNvidia::serve_ocsp_signed_now`].
        pub(crate) ocsp_signed_now: HashMap<Vec<u8>, (Vec<u8>, p384::ecdsa::SigningKey)>,
    }

    impl FakeNvidia {
        /// Serve `der` for the certificate `subject`.
        pub(crate) fn serve_ocsp(&mut self, subject: &Certificate, der: Vec<u8>) {
            self.ocsp_by_serial.insert(subject.tbs_certificate.serial_number.as_bytes().to_vec(), der);
        }

        /// Serve, for the certificate `subject`, the answer `template` signed
        /// again by `key` over the nonce of the request it is sent: a fresh
        /// answer as NVIDIA's responder gives one, its status, times,
        /// responder and certificates the template's.
        pub(crate) fn serve_ocsp_signed_now(&mut self, subject: &Certificate, template: Vec<u8>, key: p384::ecdsa::SigningKey) {
            self.ocsp_signed_now.insert(subject.tbs_certificate.serial_number.as_bytes().to_vec(), (template, key));
        }

        /// The calls made so far.
        pub(crate) fn calls(&self) -> Vec<String> {
            self.calls.lock().expect("calls").clone()
        }
    }

    #[async_trait]
    impl CollateralTransport for FakeNvidia {
        async fn rim(&self, id: &str) -> Result<RimHttp, Fault> {
            self.calls.lock().expect("calls").push(format!("rim:{id}"));
            if let Some(d) = self.delay {
                tokio::time::sleep(d).await;
            }
            self.rims.get(id).cloned().unwrap_or(Ok(RimHttp::NotFound))
        }

        async fn ocsp(&self, request: &[u8]) -> Result<Vec<u8>, Fault> {
            self.calls.lock().expect("calls").push("ocsp".to_owned());
            if let Some(d) = self.delay {
                tokio::time::sleep(d).await;
            }
            // The answer of the certificate whose serial the request carries.
            let carries = |serial: &Vec<u8>| request.windows(serial.len()).any(|w| w == serial.as_slice());
            if let Some((template, key)) = self.ocsp_signed_now.iter().find(|(serial, _)| carries(serial)).map(|(_, v)| v) {
                return signed_now(request, template, key).ok_or(Fault::Connect);
            }
            self.ocsp_by_serial.iter().find(|(serial, _)| carries(serial)).map(|(_, der)| der.clone()).ok_or(Fault::Connect)
        }
    }

    /// `template` with the nonce extension of `request` in place of its own,
    /// signed again (ecdsa-with-SHA384, RFC 6979) by `key`: `None` when the
    /// request carries no nonce or a DER does not read.
    fn signed_now(request: &[u8], template: &[u8], key: &p384::ecdsa::SigningKey) -> Option<Vec<u8>> {
        use p384::ecdsa::signature::Signer as _;
        use x509_cert::der::asn1::{BitString, ObjectIdentifier, OctetString};
        use x509_cert::der::{Decode as _, Encode as _};
        const OID_OCSP_NONCE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.2");
        let request = x509_ocsp::OcspRequest::from_der(request).ok()?;
        let nonce = request.tbs_request.request_extensions?.into_iter().find(|e| e.extn_id == OID_OCSP_NONCE)?;
        let mut response = x509_ocsp::OcspResponse::from_der(template).ok()?;
        let bytes = response.response_bytes.as_mut()?;
        let mut basic = x509_ocsp::BasicOcspResponse::from_der(bytes.response.as_bytes()).ok()?;
        let extensions = basic.tbs_response_data.response_extensions.get_or_insert_with(Vec::new);
        extensions.retain(|e| e.extn_id != OID_OCSP_NONCE);
        extensions.push(nonce);
        let tbs = basic.tbs_response_data.to_der().ok()?;
        let signature: p384::ecdsa::Signature = key.sign(&tbs);
        basic.signature = BitString::from_bytes(signature.to_der().as_bytes()).ok()?;
        bytes.response = OctetString::new(basic.to_der().ok()?).ok()?;
        response.to_der().ok()
    }

    /// The test responder's key (`responder_l2`, NOT NVIDIA'S AND NOT A
    /// SECRET), from the scalar the vectors' script writes in expected.json.
    pub(crate) fn test_responder_key() -> p384::ecdsa::SigningKey {
        let expected: serde_json::Value = serde_json::from_slice(&fixture("local-route/expected.json")).expect("JSON");
        let hex = expected["responder_l2_scalar"].as_str().expect("the scalar");
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
            .collect();
        p384::ecdsa::SigningKey::from_slice(&bytes).expect("a P-384 scalar")
    }

    /// The rows of [`MemoryStore`]: (kind, key) to (body, expires_at).
    pub(crate) type Rows = HashMap<(Kind, String), (Vec<u8>, i64)>;

    /// A cache in memory, counting its writes.
    #[derive(Default)]
    pub(crate) struct MemoryStore {
        /// The rows: (kind, key) to (body, expires_at).
        pub(crate) rows: Mutex<Rows>,
        /// How long every read takes: a database that hangs.
        pub(crate) delay: Option<Duration>,
        /// Every read fails: a database that answers an error.
        pub(crate) fail: bool,
    }

    impl MemoryStore {
        /// The number of rows.
        pub(crate) fn len(&self) -> usize {
            self.rows.lock().expect("rows").len()
        }
    }

    #[async_trait]
    impl CollateralStore for MemoryStore {
        async fn get(&self, kind: Kind, key: &str, now_unix: i64) -> anyhow::Result<Option<Vec<u8>>> {
            if let Some(d) = self.delay {
                tokio::time::sleep(d).await;
            }
            if self.fail {
                anyhow::bail!("the test store fails every read");
            }
            let rows = self.rows.lock().expect("rows");
            Ok(rows.get(&(kind, key.to_owned())).filter(|(_, exp)| *exp > now_unix).map(|(b, _)| b.clone()))
        }

        async fn put(&self, kind: Kind, key: &str, body: &[u8], expires_at_unix: i64) {
            self.rows.lock().expect("rows").insert((kind, key.to_owned()), (body.to_vec(), expires_at_unix));
        }
    }

    impl NvidiaCollateral<FakeNvidia, MemoryStore> {
        /// The calls the fake transport received.
        pub(crate) fn transport_calls(&self) -> Vec<String> {
            self.transport.calls()
        }
    }

    /// The bytes of a fixture of `occam-nvidia-evidence`.
    pub(crate) fn fixture(rel: &str) -> Vec<u8> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../nvidia-evidence/tests/fixtures/nvidia").join(rel);
        std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    /// A certificate from a PEM fixture.
    pub(crate) fn pem(rel: &str) -> Certificate {
        use x509_cert::der::DecodePem as _;
        let text = String::from_utf8(fixture(rel)).expect("ASCII");
        Certificate::from_pem(text.trim()).expect("a certificate")
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{fixture, pem, test_responder_key, FakeNvidia, MemoryStore};
    use super::*;
    use occam_shared::audit_client::AuditClient;
    use uuid::Uuid;

    fn ctx(audit: AuditClient) -> VerifyContext {
        VerifyContext {
            request_id: Uuid::nil(),
            tenant_id: Some(Uuid::from_u128(7)),
            enclave_id: None,
            audit_client: Arc::new(audit),
        }
    }

    /// A context whose entries an audit-svc stand-in keeps.
    pub(crate) async fn recording() -> (VerifyContext, crate::tests::Received) {
        let (audit, received) = crate::tests::audit_svc_stand_in().await;
        (ctx(audit), received)
    }

    /// The (action, details) of every entry the stand-in kept.
    pub(crate) fn entries(received: &crate::tests::Received) -> Vec<(String, String)> {
        received
            .lock()
            .expect("not poisoned")
            .iter()
            .map(|e| {
                let bytes: Vec<u8> = e["details_plaintext"]
                    .as_array()
                    .expect("bytes")
                    .iter()
                    .map(|b| u8::try_from(b.as_u64().expect("a byte")).expect("a byte"))
                    .collect();
                (e["action"].as_str().unwrap_or_default().to_owned(), String::from_utf8(bytes).expect("UTF-8"))
            })
            .collect()
    }

    fn expected() -> serde_json::Value {
        serde_json::from_slice(&fixture("local-route/expected.json")).expect("JSON")
    }

    fn now() -> u64 {
        expected()["ocsp_now"].as_u64().expect("now")
    }

    /// The test RIM served under its identifier.
    fn served_rim(file: &str, id: &str) -> Vec<u8> {
        let xml = fixture(&format!("local-route/rims/{file}"));
        serde_json::to_vec(&serde_json::json!({
            "id": id,
            "rim": occam_shared::crypto::base64_standard_encode(&xml),
        }))
        .expect("JSON")
    }

    fn collateral(fake: FakeNvidia, store: MemoryStore, air_gap: bool) -> NvidiaCollateral<FakeNvidia, MemoryStore> {
        NvidiaCollateral::new(fake, store, Arc::new(AtomicBool::new(air_gap)))
    }

    const ID: &str = "NV_GPU_CC_DRIVER_GB100_575.32";

    #[tokio::test]
    async fn an_entry_before_use_and_nothing_cached_without_it() {
        let root = pem("local-route/pki/root.pem");
        let mut fake = FakeNvidia::default();
        fake.rims.insert(ID.to_owned(), Ok(RimHttp::Found(served_rim("driver.xml", ID))));
        let refused = collateral(fake, MemoryStore::default(), false);
        let got = refused.obtain_rim(ID, &root, now(), &ctx(AuditClient::refuse_all()), &CacheCalls::default()).await;
        assert!(got.as_ref().is_err_and(crate::is_audit_unavailable), "{got:?}");
        assert_eq!(refused.store.len(), 0, "nothing cached without its entry");

        let (ctx, received) = recording().await;
        let mut fake = FakeNvidia::default();
        fake.rims.insert(ID.to_owned(), Ok(RimHttp::Found(served_rim("driver.xml", ID))));
        let c = collateral(fake, MemoryStore::default(), false);
        let first = c.obtain_rim(ID, &root, now(), &ctx, &CacheCalls::default()).await.expect("audited");
        assert!(matches!(first, RimObtained::Appraised { fresh: true, .. }), "{first:?}");
        assert_eq!(c.store.len(), 1);
        assert_eq!(
            entries(&received),
            [(AuditAction::CollateralFetched.to_string(), format!("source:NVIDIA_RIM id:{ID} http:200 verified:yes"))]
        );
        // A cache hit writes no entry and asks nothing.
        let second = c.obtain_rim(ID, &root, now(), &ctx, &CacheCalls::default()).await.expect("cached");
        assert!(matches!(second, RimObtained::Appraised { fresh: false, .. }), "{second:?}");
        assert_eq!(entries(&received).len(), 1);
        assert_eq!(c.transport.calls(), vec![format!("rim:{ID}")]);
        // A 404 has its entry, and is not cached.
        let missing = c.obtain_rim("NV_GPU_DRIVER_GH100_590.12", &root, now(), &ctx, &CacheCalls::default()).await.expect("audited");
        assert_eq!(missing, RimObtained::NotPublished);
        assert_eq!(c.store.len(), 1);
        let last = entries(&received).pop().expect("an entry");
        assert_eq!(last.0, AuditAction::CollateralFetchFailed.to_string());
        assert_eq!(last.1, "source:NVIDIA_RIM id:NV_GPU_DRIVER_GH100_590.12 http:404");
    }

    #[tokio::test]
    async fn air_gap_makes_no_network_call() {
        let root = pem("local-route/pki/root.pem");
        let signer = pem("local-route/pki/signer.pem");
        let ca = pem("local-route/pki/ca.pem");
        let (ctx, received) = recording().await;
        let c = collateral(FakeNvidia::default(), MemoryStore::default(), true);
        assert_eq!(c.obtain_rim(ID, &root, now(), &ctx, &CacheCalls::default()).await.expect("audited"), RimObtained::NotCached);
        assert_eq!(c.obtain_ocsp(&signer, &ca, now(), &ctx, &CacheCalls::default()).await.expect("audited"), OcspObtained::Absent);
        assert!(c.transport.calls().is_empty(), "nothing asked in air-gap mode");
        let details = entries(&received);
        assert_eq!(details.len(), 2);
        assert!(
            details.iter().all(|(a, d)| a == &AuditAction::CollateralFetchFailed.to_string() && d.ends_with("error:air_gap")),
            "{details:?}"
        );
        // What the cache holds still serves, verified again.
        let store = MemoryStore::default();
        store.put(Kind::Rim, ID, &served_rim("driver.xml", ID), i64::MAX).await;
        let key = ocsp::cache_key(&signer, &ca).expect("key");
        store.put(Kind::Ocsp, &key, &fixture("local-route/ocsp/signer-good.der"), i64::MAX).await;
        let c = collateral(FakeNvidia::default(), store, true);
        assert!(matches!(c.obtain_rim(ID, &root, now(), &ctx, &CacheCalls::default()).await.expect("ok"), RimObtained::Appraised { fresh: false, .. }));
        assert_eq!(c.obtain_ocsp(&signer, &ca, now(), &ctx, &CacheCalls::default()).await.expect("ok"), OcspObtained::Answer(CertificateStatus::Good));
        { let left = &c.transport.calls(); assert!(left.is_empty(), "not empty: {left:?}"); }
    }

    #[tokio::test]
    async fn a_cached_row_is_verified_again_on_every_read() {
        let root = pem("local-route/pki/root.pem");
        let signer = pem("local-route/pki/signer.pem");
        let ca = pem("local-route/pki/ca.pem");
        let ctx = ctx(AuditClient::accept_all());
        // A RIM row whose reference value was changed after it was written:
        // its digest fails, so it is a miss, and in air-gap mode not cached.
        let store = MemoryStore::default();
        store.put(Kind::Rim, ID, &served_rim("driver-hash-altered-after-signing.xml", ID), i64::MAX).await;
        let key = ocsp::cache_key(&signer, &ca).expect("key");
        store.put(Kind::Ocsp, &key, &fixture("local-route/ocsp/signer-bad-signature.der"), i64::MAX).await;
        let c = collateral(FakeNvidia::default(), store, true);
        assert_eq!(c.obtain_rim(ID, &root, now(), &ctx, &CacheCalls::default()).await.expect("ok"), RimObtained::NotCached);
        assert_eq!(c.obtain_ocsp(&signer, &ca, now(), &ctx, &CacheCalls::default()).await.expect("ok"), OcspObtained::Absent);
        // An answer past its nextUpdate is not served, whatever the row says.
        let store = MemoryStore::default();
        store.put(Kind::Ocsp, &key, &fixture("local-route/ocsp/signer-past.der"), i64::MAX).await;
        let c = collateral(FakeNvidia::default(), store, true);
        assert_eq!(c.obtain_ocsp(&signer, &ca, now(), &ctx, &CacheCalls::default()).await.expect("ok"), OcspObtained::Absent);
        // Out of air-gap mode a bad row is fetched again and replaced.
        let store = MemoryStore::default();
        store.put(Kind::Rim, ID, &served_rim("driver-hash-altered-after-signing.xml", ID), i64::MAX).await;
        let mut fake = FakeNvidia::default();
        fake.rims.insert(ID.to_owned(), Ok(RimHttp::Found(served_rim("driver.xml", ID))));
        let c = collateral(fake, store, false);
        let got = c.obtain_rim(ID, &root, now(), &ctx, &CacheCalls::default()).await.expect("ok");
        assert!(matches!(got, RimObtained::Appraised { fresh: true, .. }), "{got:?}");
        let rows = c.store.rows.lock().expect("rows");
        assert_eq!(rows[&(Kind::Rim, ID.to_owned())].0, served_rim("driver.xml", ID));
    }

    #[tokio::test]
    async fn an_ocsp_answer_is_cached_until_its_next_update_unless_unknown() {
        let signer = pem("local-route/pki/signer.pem");
        let ca = pem("local-route/pki/ca.pem");
        let key = ocsp::cache_key(&signer, &ca).expect("key");
        let next_update = |template: &str| -> i64 {
            let answer = ocsp::verify(&fixture(&format!("local-route/ocsp/{template}")), &signer, &ca, None, now()).expect("verifies");
            i64::try_from(answer.next_update.expect("a nextUpdate")).expect("a time")
        };
        // A fresh answer, signed by the responder over this request's nonce,
        // for each status: the answer served, its entry first, cached until
        // its nextUpdate, an `unknown` never.
        for (template, status, word, cached) in [
            ("signer-good.der", CertificateStatus::Good, "good", true),
            ("signer-hold.der", CertificateStatus::OnHold, "on_hold", true),
            ("signer-revoked.der", CertificateStatus::Revoked(Some(1)), "revoked", true),
            ("signer-unknown.der", CertificateStatus::Unknown, "unknown", false),
        ] {
            let (ctx, received) = recording().await;
            let mut fake = FakeNvidia::default();
            fake.serve_ocsp_signed_now(&signer, fixture(&format!("local-route/ocsp/{template}")), test_responder_key());
            let c = collateral(fake, MemoryStore::default(), false);
            let got = c.obtain_ocsp(&signer, &ca, now(), &ctx, &CacheCalls::default()).await.expect("audited");
            assert_eq!(got, OcspObtained::Answer(status), "{template}");
            assert_eq!(c.transport.calls(), vec!["ocsp".to_owned()], "{template}");
            assert_eq!(
                entries(&received),
                [(
                    AuditAction::CollateralFetched.to_string(),
                    format!("source:NVIDIA_OCSP cert:{} http:200 status:{word}", &key[..16])
                )],
                "{template}"
            );
            let rows = c.store.rows.lock().expect("rows").clone();
            if cached {
                assert_eq!(rows.len(), 1, "{template}");
                let (_, expires_at) = &rows[&(Kind::Ocsp, key.clone())];
                assert_eq!(*expires_at, next_update(template), "{template}: kept until its nextUpdate");
            } else {
                assert!(rows.is_empty(), "{template}: an unknown is asked again, never cached");
            }
        }
        // A cached answer is served without asking again.
        let accepting = ctx(AuditClient::accept_all());
        let mut fake = FakeNvidia::default();
        fake.serve_ocsp_signed_now(&signer, fixture("local-route/ocsp/signer-good.der"), test_responder_key());
        let c = collateral(fake, MemoryStore::default(), false);
        for _ in 0..2 {
            let got = c.obtain_ocsp(&signer, &ca, now(), &accepting, &CacheCalls::default()).await.expect("ok");
            assert_eq!(got, OcspObtained::Answer(CertificateStatus::Good));
        }
        assert_eq!(c.transport.calls().len(), 1, "the second read served from the cache");
        // An answer over another nonce (the vectors' own, not this
        // request's) does not verify fresh: absent, its entry `unverified`,
        // and not cached.
        let (recorder, received) = recording().await;
        let mut fake = FakeNvidia::default();
        fake.serve_ocsp(&signer, fixture("local-route/ocsp/signer-good.der"));
        let c = collateral(fake, MemoryStore::default(), false);
        assert_eq!(c.obtain_ocsp(&signer, &ca, now(), &recorder, &CacheCalls::default()).await.expect("ok"), OcspObtained::Absent, "another nonce");
        assert_eq!(c.store.len(), 0, "an answer that does not verify is not cached");
        let last = entries(&received).pop().expect("an entry");
        assert_eq!(last.1, format!("source:NVIDIA_OCSP cert:{} http:200 status:unverified", &key[..16]));
    }

    #[test]
    fn a_rim_identifier_is_plain_before_it_is_put_in_a_url() {
        assert!(rim_id_is_plain("NV_GPU_DRIVER_GH100_550.90.07"));
        assert!(rim_id_is_plain("NV_GPU_VBIOS_G525_0220_886_970088000F"));
        for bad in ["", "../x", "a/b", "a?b", "a b", "a%2f", &"x".repeat(129)] {
            assert!(!rim_id_is_plain(bad), "{bad:?}");
        }
    }

    /// The upsert and the eviction need UPDATE and DELETE (CLAUDE.md, "A test
    /// run as the superuser cannot see a grant"): the migration grants them
    /// to verifier-svc's role. (Until 2026-12-11 the chart carried a second
    /// copy of the schema, held here to the same grant.)
    #[test]
    fn the_upsert_has_the_grant_it_needs() {
        use occam_shared::schema_fixture::{granted, set};
        let schema = occam_shared::schema_fixture::SCHEMA;
        assert_eq!(
            granted(schema, "occam_verifier", "nvidia_collateral_cache"),
            set(&["SELECT", "INSERT", "UPDATE", "DELETE"])
        );
        assert!(UPSERT_ROW.contains("ON CONFLICT (kind, cache_key) DO UPDATE"));
        assert!(EVICT_EXPIRED.starts_with("DELETE FROM nvidia_collateral_cache"));
        assert!(
            schema.contains("ADD CONSTRAINT nvidia_collateral_cache_pkey PRIMARY KEY (kind, cache_key);"),
            "the conflict target is the key"
        );
        assert!(
            schema.contains("CONSTRAINT nvidia_collateral_cache_kind_check CHECK ((kind = ANY (ARRAY['rim'::text, 'ocsp'::text])))"),
            "the kinds the table admits"
        );
        for kind in [Kind::Rim, Kind::Ocsp] {
            assert!(schema.contains(&format!("'{}'", kind.as_str())), "{kind:?}");
        }
    }

    /// The round trip under a role holding only verifier-svc's grants,
    /// against a throwaway PostgreSQL: insert, upsert, read, the
    /// expired row not read and evicted, two writers racing on one key.
    #[tokio::test]
    #[ignore = "pg_integration: needs OCCAM_TEST_DATABASE_URL"]
    async fn pg_integration_nvidia_collateral_cache_round_trip() {
        let Ok(url) = std::env::var("OCCAM_TEST_DATABASE_URL") else {
            panic!("OCCAM_TEST_DATABASE_URL is not set");
        };
        let admin = sqlx::PgPool::connect(&url).await.expect("the test database");
        let schema = format!("b30022_{}", Uuid::new_v4().simple());
        let role = format!("r_{}", &Uuid::new_v4().simple().to_string()[..12]);
        for statement in [
            format!("CREATE SCHEMA {schema}"),
            format!("SET search_path = {schema}"),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(&*statement)).execute(&admin).await.expect("setup");
        }
        let create = occam_shared::schema_fixture::SCHEMA;
        // The table, its key and its index, qualified (the pool may run each
        // statement on another connection), never the index's own name.
        let qualified = format!("{schema}.nvidia_collateral_cache");
        let ddl = occam_shared::schema_fixture::table_ddl(create, "nvidia_collateral_cache")
            .iter()
            .map(|s| {
                s.replace("CREATE TABLE nvidia_collateral_cache (", &format!("CREATE TABLE {qualified} ("))
                    .replace("ALTER TABLE ONLY nvidia_collateral_cache\n", &format!("ALTER TABLE ONLY {qualified}\n"))
                    .replace(" ON nvidia_collateral_cache USING ", &format!(" ON {qualified} USING "))
            })
            .collect::<Vec<_>>()
            .join("\n");
        sqlx::raw_sql(sqlx::AssertSqlSafe(&*ddl)).execute(&admin).await.expect("the table, its key and its index");
        let privileges = occam_shared::schema_fixture::granted(create, "occam_verifier", "nvidia_collateral_cache")
            .into_iter()
            .collect::<Vec<_>>()
            .join(", ");
        for statement in [
            format!("CREATE ROLE {role} LOGIN PASSWORD 'p'"),
            format!("GRANT USAGE ON SCHEMA {schema} TO {role}"),
            format!("GRANT {privileges} ON {qualified} TO {role}"),
            format!("ALTER ROLE {role} SET search_path = {schema}"),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(&*statement)).execute(&admin).await.expect("the role");
        }
        let mut options: sqlx::postgres::PgConnectOptions = url.parse().expect("a URL");
        options = options.username(&role).password("p");
        let db = sqlx::PgPool::connect_with(options).await.expect("as the role");
        let store = PgCollateralStore::new(db.clone());
        let now = chrono::Utc::now().timestamp();
        store.put(Kind::Rim, "a", b"one", now + 3600).await;
        store.put(Kind::Rim, "a", b"two", now + 3600).await;
        assert_eq!(store.get(Kind::Rim, "a", now).await.expect("read").as_deref(), Some(&b"two"[..]));
        assert_eq!(store.get(Kind::Ocsp, "a", now).await.expect("read"), None, "the kind is part of the key");
        store.put(Kind::Ocsp, "old", b"x", now - 10).await;
        assert_eq!(store.get(Kind::Ocsp, "old", now).await.expect("read"), None, "an expired row is not read");
        store.put(Kind::Ocsp, "b", b"y", now + 60).await;
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM nvidia_collateral_cache WHERE cache_key = 'old'")
            .fetch_one(&db)
            .await
            .expect("count");
        assert_eq!(left, 0, "evicted at the next write");
        let (s1, s2) = (PgCollateralStore::new(db.clone()), PgCollateralStore::new(db.clone()));
        tokio::join!(s1.put(Kind::Rim, "race", b"1", now + 60), s2.put(Kind::Rim, "race", b"2", now + 60));
        assert!(store.get(Kind::Rim, "race", now).await.expect("read").is_some(), "two writers: one row, no error");
        db.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE"))).execute(&admin).await.expect("cleanup");
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP ROLE {role}"))).execute(&admin).await.expect("cleanup");
    }
}
