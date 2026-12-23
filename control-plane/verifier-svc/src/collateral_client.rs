//! External collateral fetchers for TEE certificate and TCB retrieval.
//!
//! Fetches manufacturer-provided collateral required for TEE attestation
//! on certificate cache miss:
//!
//! | Manufacturer | Service    | Data                                           |
//! |--------------|------------|------------------------------------------------|
//! | Intel        | PCS v4     | TCB info, QE identity, PCK and root CA CRLs    |
//! | AMD          | KDS        | VCEK cert, ASK/ARK chain, VCEK CRL (SEV-SNP)   |
//!
//! Intel's PCK certificate is not fetched at all: every Intel ECDSA quote
//! carries it (`qe_cert_data`), and it carries the FMSPC the TCB info is
//! looked up by (`pck_ext`).
//!
//! The NVIDIA RIM fetch (`fetch_nvidia_rim`, `NVIDIA_RIM_BASE`) was removed on
//! 2026-10-12 (B300-03): its only caller was the GPU verifier nothing reached.
//!
//! ## API Documentation References
//!
//! | Service        | Specification / URL                                                                                   | Version |
//! |----------------|-------------------------------------------------------------------------------------------------------|---------|
//! | Intel PCS      | <https://api.portal.trustedservices.intel.com/content/documentation.html#pcs-certificate-v4>          | v4      |
//! | AMD KDS        | AMD SEV-SNP ABI Specification Rev 1.55 §Appendix C - <https://www.amd.com/en/developer/sev.html>     | 1.55+   |
//!
//! ## Caller
//!
//! **All** HTTPS calls originate from **verifier-svc (Control Plane)**, never from
//! the DP agent. The agent submits its quote to the CP; the CP fetches collateral
//! independently and verifies in-house.
//!
//! ## Security invariants
//!
//! - All connections use HTTPS (rustls backend, https_only enforced).
//! - Request timeout: 30 seconds.
//! - Private key material is NEVER fetched or stored.
//! - All calls originate from **verifier-svc (Control Plane)**, not agents.
//!
//! ## What a fetch is allowed to claim about a TCB
//!
//! Nothing it has not been told. `PckFetchResult::tcb_status` used to be the
//! constant `UpToDate` on both the Intel and the AMD path, with a `TODO`
//! beside the Intel one saying that `/tcb?fmspc=` still had to be called.
//! Nothing ever called it, so the field a Relying Party reads to decide
//! whether a platform is patched was a compile-time constant, and a Relying
//! Party had no way to tell it apart from a real verdict.
//!
//! | Path | With collateral | Without |
//! |------|-----------------|---------|
//! | Intel PCS | the status in Intel's signed `tcbInfo` and QE identity, matched against the PCK certificate and the quote (`intel_collateral`) | `Unknown`, which `tdx_verifier` refuses, so the attestation fails |
//! | AMD KDS | there is none to have | `NotPublished`, which is the correct answer and not a degradation: see `amd_vcek_tcb_status` |
//!
//! The AMD row said `Unknown` until 2026-09-20 and that was the wrong word for
//! it. `Unknown` now means a status exists and was not obtained - a fetch
//! fault - and `snp_verifier` refuses it. `NotPublished` means the manufacturer
//! publishes none, which is AMD's actual position, and is accepted. What
//! constrains an SNP platform instead is `reported <= current` plus the
//! operator floor `OCCAM_SNP_MIN_TCB` against committed TCB.
//!
//! ## The Intel subscription key is optional, and was believed mandatory
//!
//! This paragraph said "the Intel side needs a subscription key", and CLAUDE.md,
//! the TEE support matrix and the operator page all repeated it: every SGX and
//! TDX attestation was said to fail for want of `INTEL_PCS_SUBSCRIPTION_KEY`.
//! Measured on 2026-09-23 from the workstation, with no key: `GET` on the SGX
//! and TDX `/tcb?fmspc=`, both `/qe/identity`, and `/pckcrl` all answer `200`
//! with a signed document, and Intel's v4 documentation lists the subscription
//! header on none of them - only on `/pckcert`, and as optional there. The
//! refusal came from this file, which returned before sending anything when no
//! key was set, from a function nothing in production called.
//!
//! A key is still sent when one is configured, since Intel may rate-limit
//! anonymous callers more tightly. It is never required.
//!
//! ## Cache behaviour
//!
//! These fetchers are called only on cache miss, and each kind of collateral
//! has its own cache: the AMD VCEK in `PckCache`, 7 days, its shared row KMS-encrypted
//! (the NVIDIA RIM's `RimCache` was removed on 2026-10-12, B300-03, with the
//! GPU path nothing reached); revocation lists 6 h (`crl`,
//! `intel_collateral`); Intel TCB info and QE identity 1 h, in memory, kept
//! only once verified (`intel_collateral`). The **first verification for any
//! new platform always triggers an external call** (cold cache).
//!
//! ## Air-gap / runtime toggle
//!
//! Use `RuntimeSwitchFetcher` to support operator-controlled air-gap mode.
//! When enabled, all fetch calls are blocked immediately (no network I/O).
//! Toggle via `POST /admin/air-gap/enable` or `POST /admin/air-gap/disable`.

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use async_trait::async_trait;
use occam_shared::types::TcbStatus;
use occam_shared::AttestationError;

use crate::intel_tcb::IntelTee;
use crate::pck_ext::PckCa;

// ─── Manufacturer API endpoints ───────────────────────────────────────────────

/// Intel PCS host. TDX's documents live under `/tdx/certification/v4/`, the
/// PKI TDX shares with SGX (PCK CRLs, PCK certificates) under `/sgx/`.
/// Ref: <https://api.portal.trustedservices.intel.com/content/documentation.html#pcs-certificate-v4>
pub(crate) const INTEL_PCS_HOST: &str = "https://api.trustedservices.intel.com";

/// Intel SGX Root CA revocation list, DER. Served from a different host than
/// PCS: the one Intel names in the root certificate's CRL distribution point.
pub(crate) const INTEL_ROOT_CA_CRL_URL: &str =
    "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der";

/// AMD Key Distribution Service base URL.
/// Ref: AMD SEV-SNP ABI Specification, Appendix C
pub(crate) const AMD_KDS_BASE: &str = "https://kdsintf.amd.com/vcek/v1";

// ─── Intel PCS response headers ──────────────────────────────────────────────

/// Certificate chain for a signed `tcbInfo` document, v4 spelling first.
///
/// `TCB-Info-Issuer-Chain` is what PCS v4 sent on 2026-09-23 for both SGX and
/// TDX. The v3 spelling is still read: guessing wrong would not fail loudly, it
/// would leave the chain empty and every Intel platform at `Unknown`.
const HEADER_TCB_ISSUER_CHAIN: [&str; 2] = ["TCB-Info-Issuer-Chain", "SGX-TCB-Info-Issuer-Chain"];

/// Certificate chain for a signed `enclaveIdentity`, measured 2026-09-23.
const HEADER_QE_IDENTITY_ISSUER_CHAIN: [&str; 1] = ["SGX-Enclave-Identity-Issuer-Chain"];

/// The subscription header, sent only when a key is configured.
const HEADER_SUBSCRIPTION_KEY: &str = "Ocp-Apim-Subscription-Key";

// ─── Result types ─────────────────────────────────────────────────────────────

/// VCEK certificate fetch result (AMD).
///
/// Named for the Intel PCK it also carried until 2026-09-23, when the Intel
/// fetch it was built for - never called in production - was removed.
#[derive(Debug, Clone)]
pub struct PckFetchResult {
    /// DER-encoded VCEK.
    pub cert_der: Vec<u8>,
    /// Certificate chain bytes (PEM or DER; may be empty if fetched separately).
    pub chain: Vec<u8>,
    /// TCB status derived from this fetch.
    ///
    /// Always `NotPublished` on this path: AMD publishes no TCB status. See
    /// `amd_vcek_tcb_status`.
    pub tcb_status: TcbStatus,
    /// TCB SVN components in fetch order.
    pub tcb_svn: Vec<u16>,
}

/// A signed Intel PCS document, as served: the body and the percent-decoded
/// issuer chain from its header. Nothing here is trusted until
/// `intel_tcb::verified_tcb_info` or `verified_qe_identity` has checked the
/// signature under the pinned root.
#[derive(Debug, Clone)]
pub struct IntelSignedDocument {
    /// The response body, byte for byte - the signature covers its bytes.
    pub body: Vec<u8>,
    /// The PEM chain from the response header, percent-decoded.
    pub issuer_chain: Vec<u8>,
}

/// Which Intel PCS document to fetch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IntelDocument {
    /// `GET /{tee}/certification/v4/tcb?fmspc=`.
    TcbInfo {
        /// TDX, the one Intel TEE left since SGX was removed (2026-10-02).
        tee: IntelTee,
        /// The platform family, from the PCK certificate.
        fmspc: [u8; 6],
    },
    /// `GET /{tee}/certification/v4/qe/identity`.
    QeIdentity {
        /// TDX, the one Intel TEE left since SGX was removed (2026-10-02).
        tee: IntelTee,
    },
}

impl IntelDocument {
    /// The URL this document is served from.
    ///
    /// Built from typed values only - an FMSPC is six bytes, not a string from
    /// a header - so nothing a caller supplies reaches the URL as text.
    #[must_use]
    pub fn url(self) -> String {
        match self {
            Self::TcbInfo { tee, fmspc } => format!(
                "{INTEL_PCS_HOST}/{}/certification/v4/tcb?fmspc={}",
                tee.path(),
                bytes_to_hex(&fmspc)
            ),
            Self::QeIdentity { tee } => {
                format!(
                    "{INTEL_PCS_HOST}/{}/certification/v4/qe/identity",
                    tee.path()
                )
            }
        }
    }

    const fn issuer_chain_headers(self) -> &'static [&'static str] {
        match self {
            Self::TcbInfo { .. } => &HEADER_TCB_ISSUER_CHAIN,
            Self::QeIdentity { .. } => &HEADER_QE_IDENTITY_ISSUER_CHAIN,
        }
    }
}

/// Which Intel revocation list to fetch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IntelCrl {
    /// The list of the CA that issued a PCK certificate.
    Pck(PckCa),
    /// The Intel SGX Root CA's list, which covers the PCK CAs.
    Root,
}

impl IntelCrl {
    /// The URL this list is served from, DER-encoded.
    #[must_use]
    pub fn url(self) -> String {
        match self {
            Self::Pck(ca) => format!(
                "{INTEL_PCS_HOST}/sgx/certification/v4/pckcrl?ca={}&encoding=der",
                ca.crl_query()
            ),
            Self::Root => INTEL_ROOT_CA_CRL_URL.to_string(),
        }
    }
}

// ─── Trait ────────────────────────────────────────────────────────────────────

/// Trait for fetching TEE collateral from manufacturer services.
///
/// Implementations MUST enforce HTTPS-only connections and a 30 s timeout.
/// Called only on cache miss; results are cached by the caller.
#[async_trait]
pub trait CollateralFetcher: Send + Sync {
    /// Fetch a signed Intel PCS document - TCB info or QE identity.
    ///
    /// Returns the bytes as served and asserts nothing about them: the caller
    /// verifies Intel's signature under the pinned root before reading one
    /// field. No subscription key is needed; see the module documentation.
    async fn fetch_intel_document(
        &self,
        document: IntelDocument,
    ) -> Result<IntelSignedDocument, AttestationError>;

    /// Fetch an Intel revocation list, DER. The caller verifies its signature
    /// against a certificate it has already anchored.
    async fn fetch_intel_crl(&self, crl: IntelCrl) -> Result<Vec<u8>, AttestationError>;

    /// Fetch VCEK certificate from AMD KDS.
    ///
    /// - `chip_id` - 64-byte chip identifier from the SEV-SNP report at offset `0x1A0`.
    /// - `processor_model` - `"Milan"` (EPYC Gen 3) or `"Genoa"` (EPYC Gen 4).
    /// - `tcb_fields` - `current_tcb` from the report (8 bytes at offset `0x38`):
    ///   `[bl_spl, tee_spl, _, _, _, _, snp_spl, ucode_spl]`
    ///
    /// Ref: `GET https://kdsintf.amd.com/vcek/v1/{model}/{chip_id_hex}?blSPL=…`
    async fn fetch_vcek_amd(
        &self,
        chip_id: &[u8],
        processor_model: &str,
        tcb_fields: &[u8; 8],
    ) -> Result<PckFetchResult, AttestationError>;

    /// Fetch the VCEK revocation list for a processor generation.
    ///
    /// `GET https://kdsintf.amd.com/vcek/v1/{product}/crl`, returning DER.
    ///
    /// The list is per generation: a Milan CRL says nothing about a Turin
    /// VCEK, so the product is not optional and one must never stand in for
    /// another.
    ///
    /// This repository stated that AMD published no such list until
    /// 2026-09-15, when a single `curl` answered `200`.
    async fn fetch_vcek_crl(&self, processor_model: &str) -> Result<Vec<u8>, AttestationError>;
}

// ─── HTTP implementation ──────────────────────────────────────────────────────

/// Production HTTP collateral fetcher (rustls + reqwest, HTTPS-only).
///
/// `INTEL_PCS_SUBSCRIPTION_KEY`, when set, is sent to Intel PCS as
/// `Ocp-Apim-Subscription-Key`. It is optional: nothing this fetcher asks
/// Intel for requires it (measured 2026-09-23; see the module documentation).
pub struct HttpCollateralFetcher {
    client: reqwest::Client,
    /// Intel PCS subscription key - optional, sent when present.
    ///
    /// Configuration only: read from the environment, held here, and written
    /// to exactly one place, the `Ocp-Apim-Subscription-Key` header. It never
    /// goes in a URL, so it cannot reach a `reqwest` error string, and it is
    /// never formatted into a log line.
    intel_pcs_key: Option<String>,
}

/// Redacted on purpose, and hand-written rather than derived, so that adding
/// `#[derive(Debug)]` here later cannot quietly put the subscription key into
/// whatever `{:?}` the struct lands in.
impl std::fmt::Debug for HttpCollateralFetcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpCollateralFetcher")
            .field(
                "intel_pcs_key",
                &if self.intel_pcs_key.is_some() {
                    "<configured>"
                } else {
                    "<unset>"
                },
            )
            .finish_non_exhaustive()
    }
}

/// The Intel PCS subscription key as the environment supplies it, or `None`.
///
/// # Why this is a function and not three `env::var` calls
///
/// It was three. `HttpCollateralFetcher::new` read it, `/admin/collateral` read
/// it again to report whether it is sent, and the Intel verifiers read it a
/// third time to explain a missing TCB verdict - an explanation that was
/// itself wrong, and has gone. Each copy carried the same rule - that an empty or blank value counts as absent,
/// because a secret mounted from a missing Kubernetes key arrives as the empty
/// string - and a fourth copy that forgot it would have the operator page
/// saying Intel was consulted while a blank header went to Intel. Two sides
/// that have to agree get one function; see CLAUDE.md.
pub(crate) fn intel_pcs_key_from_env() -> Option<String> {
    std::env::var("INTEL_PCS_SUBSCRIPTION_KEY")
        .ok()
        .filter(|k| !k.trim().is_empty())
}

impl HttpCollateralFetcher {
    /// Create a new fetcher with rustls TLS and 30 s timeout.
    ///
    /// Reads `INTEL_PCS_SUBSCRIPTION_KEY` from the environment if present.
    ///
    /// An empty or blank value counts as absent. `/admin/collateral` filters
    /// it the same way when reporting whether a key is sent, and the two have
    /// to agree: a secret mounted from a missing key arrives as the empty
    /// string, and a fetcher that treated that as configured would send a
    /// blank header while the operator page said none was sent.
    ///
    /// # Errors
    ///
    /// Returns an error if the reqwest client cannot be built (unlikely).
    pub fn new() -> anyhow::Result<Self> {
        let intel_pcs_key = intel_pcs_key_from_env();
        tracing::info!(
            subscription_key = intel_pcs_key.is_some(),
            "Intel PCS collateral needs no subscription key; one is sent when configured"
        );
        Self::with_subscription_key(intel_pcs_key)
    }

    /// Create a fetcher with the Intel PCS subscription key supplied directly.
    ///
    /// The one constructor that does not read the environment, so a test can
    /// exercise the configured and unconfigured paths without a process-wide
    /// variable that every other test in the binary races against. Production
    /// goes through [`Self::new`].
    ///
    /// # Errors
    ///
    /// Returns an error if the reqwest client cannot be built (unlikely).
    pub fn with_subscription_key(intel_pcs_key: Option<String>) -> anyhow::Result<Self> {
        let client = occam_shared::http::with_bundled_roots(reqwest::Client::builder())
            .tls_backend_rustls()
            .https_only(true)
            .timeout(std::time::Duration::from_secs(30))
            .build()?;
        Ok(Self {
            client,
            intel_pcs_key,
        })
    }

    /// `GET url` against Intel, with the subscription key when there is one.
    ///
    /// The key goes to `api.trustedservices.intel.com` only - never to the
    /// certificates host, which is not the service it was issued for.
    async fn intel_get(&self, url: &str) -> Result<reqwest::Response, AttestationError> {
        let mut request = self.client.get(url);
        if let Some(key) = self.intel_pcs_key.as_deref() {
            if url.starts_with(INTEL_PCS_HOST) {
                request = request.header(HEADER_SUBSCRIPTION_KEY, key);
            }
        }
        let resp = request.send().await.map_err(|e| {
            AttestationError::Internal(anyhow::anyhow!("Intel PCS request failed: {e}"))
        })?;
        if !resp.status().is_success() {
            return Err(AttestationError::Internal(anyhow::anyhow!(
                "Intel PCS returned HTTP {} for {url}",
                resp.status()
            )));
        }
        Ok(resp)
    }
}

#[async_trait]
impl CollateralFetcher for HttpCollateralFetcher {
    async fn fetch_intel_document(
        &self,
        document: IntelDocument,
    ) -> Result<IntelSignedDocument, AttestationError> {
        let url = document.url();
        let resp = self.intel_get(&url).await?;
        // Read before the body: `bytes()` consumes the response.
        let issuer_chain = document
            .issuer_chain_headers()
            .iter()
            .copied()
            .find_map(|name| header_value(resp.headers(), name))
            .map(|v| percent_decode(&v))
            .unwrap_or_default();
        let body = read_capped(resp, MAX_INTEL_DOCUMENT_BYTES, "Intel PCS document").await?;
        tracing::info!(url = %url, body_len = body.len(), "Intel PCS document fetched");
        Ok(IntelSignedDocument { body, issuer_chain })
    }

    async fn fetch_intel_crl(&self, crl: IntelCrl) -> Result<Vec<u8>, AttestationError> {
        let url = crl.url();
        let der = read_capped(self.intel_get(&url).await?, MAX_CRL_BYTES, "Intel CRL").await?;
        tracing::info!(url = %url, crl_len = der.len(), "Intel CRL fetched");
        Ok(der)
    }

    async fn fetch_vcek_amd(
        &self,
        chip_id: &[u8],
        processor_model: &str,
        tcb_fields: &[u8; 8],
    ) -> Result<PckFetchResult, AttestationError> {
        // AMD KDS - GET /vcek/v1/{model}/{chip_id_hex}?blSPL=…
        // Ref: AMD SEV-SNP ABI Specification §Appendix C
        //
        // TCB_VERSION is laid out differently on Turin, and AMD KDS wants a
        // fifth parameter there. Measured on 2026-09-15 against a real
        // EPYC 9135 by fetching candidate VCEKs and verifying the report's
        // P-384 signature against each:
        //
        //     fmc=0 bl=0 tee=0 snp=1 ucode=0    Verification failure
        //     fmc=0 bl=0 tee=0 snp=1 ucode=71   Verified OK
        //
        // 71 is 0x47, which appears only at byte 7, and the 1 only at byte
        // 3. So on Turin SNP sits at [3] and microcode at [7], where the
        // Milan/Genoa layout puts SNP at [6] and calls [3] reserved. Asking
        // with the old layout fetches a real, valid, *different* VCEK, and
        // the signature check then fails in a way that reads as a forged
        // report rather than as a lookup error.

        if chip_id.len() < 64 {
            return Err(AttestationError::Internal(anyhow::anyhow!(
                "AMD KDS: chip_id must be 64 bytes, got {}",
                chip_id.len()
            )));
        }

        // Only the significant bytes of CHIP_ID go in the URL.
        //
        // The report carries CHIP_ID in a fixed 64-byte field, and Turin
        // fills only the first 8 of them; the rest is padding. AMD KDS
        // matches on the identifier, not on the field, so sending the
        // padding is a different identifier and the answer is 404.
        //
        // Measured on 2026-09-15 against a real EPYC 9135, one request per
        // variant:
        //
        //     /vcek/v1/Turin/0fbee616...<56 zero bytes>  -> 404
        //     /vcek/v1/Turin/0fbee6162e06488d            -> 200
        //
        // and `cert_chain` answered 200 throughout, so neither the product
        // name nor the network was ever in question. Both SPL sets returned
        // 200 with the short form, which is how the padding was isolated as
        // the sole cause.
        //
        // Trailing zeros are trimmed rather than a per-generation length
        // hardcoded: Milan and Genoa fill all 64 bytes, so trimming is a
        // no-op there, and a future part that uses a different length needs
        // no change here. A chip id whose last byte is genuinely zero would
        // be trimmed wrongly - for a 64-byte identifier that is a 1-in-256
        // accident, and it surfaces as a 404 naming this line, not as a
        // silent acceptance.
        let significant = significant_chip_id(chip_id);
        if significant.is_empty() {
            return Err(AttestationError::Internal(anyhow::anyhow!(
                "AMD KDS: CHIP_ID is all zeros - the platform masks it, so no VCEK can be fetched"
            )));
        }
        let chip_id_hex = bytes_to_hex(significant);
        let TcbSpls {
            fmc,
            bl: bl_spl,
            tee: tee_spl,
            snp: snp_spl,
            ucode: ucode_spl,
        } = TcbSpls::decode(processor_model, *tcb_fields);

        // fmcSPL exists only on parts that have an FMC component.
        // Sending it as 0 to a part without one is not the same as
        // omitting it.
        let fmc_param = fmc.map_or_else(String::new, |v| format!("fmcSPL={v}&"));

        let url = format!(
            "{AMD_KDS_BASE}/{processor_model}/{chip_id_hex}\
             ?{fmc_param}blSPL={bl_spl}&teeSPL={tee_spl}&snpSPL={snp_spl}&ucodeSPL={ucode_spl}"
        );

        tracing::debug!(
            processor_model = processor_model,
            "Fetching VCEK cert from AMD KDS"
        );

        let resp = self.client.get(&url).send().await.map_err(|e| {
            AttestationError::Internal(anyhow::anyhow!("AMD KDS request failed: {e}"))
        })?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            // Typed, so that `snp_verifier` can remember it (audit of
            // 2026-10-28, M-4); its `Display` is the sentence the other
            // statuses give.
            return Err(AttestationError::Internal(anyhow::Error::new(KdsNotFound)));
        }
        if !resp.status().is_success() {
            let status = resp.status();
            return Err(AttestationError::Internal(anyhow::anyhow!(
                "AMD KDS returned HTTP {status}"
            )));
        }

        // Response body is a DER-encoded VCEK certificate.
        let cert_der = read_capped(resp, MAX_CERTIFICATE_BYTES, "AMD KDS VCEK").await?;

        tracing::info!(
            processor_model = processor_model,
            "AMD KDS VCEK cert fetched ({} bytes)",
            cert_der.len()
        );

        // Fetch ARK + ASK cert chain from /vcek/v1/{model}/cert_chain.
        // Ref: AMD KDS spec §cert_chain endpoint - returns PEM: ASK then ARK.
        let chain_url = format!("{AMD_KDS_BASE}/{processor_model}/cert_chain");
        //
        // A failure here is an error, not an empty chain. Until 2026-09-27 a
        // 429 on this second request returned the VCEK with no chain; it was
        // cached for seven days, in the cross-replica store too, and every
        // attestation from that host was refused until it expired, since the
        // ASK must come from this chain.
        let chain = match self.client.get(&chain_url).send().await {
            Ok(r) if r.status().is_success() => read_capped(r, MAX_CERTIFICATE_BYTES, "AMD KDS cert_chain").await?,
            Ok(r) => {
                let status = r.status();
                return Err(AttestationError::Internal(anyhow::anyhow!(
                    "AMD KDS cert_chain returned HTTP {status}"
                )));
            }
            Err(e) => {
                return Err(AttestationError::Internal(anyhow::anyhow!(
                    "AMD KDS cert_chain fetch failed: {e}"
                )));
            }
        };
        if chain.is_empty() {
            return Err(AttestationError::Internal(anyhow::anyhow!(
                "AMD KDS cert_chain answered an empty body"
            )));
        }

        tracing::info!(
            processor_model = processor_model,
            chain_len = chain.len(),
            "AMD KDS cert chain (ARK+ASK) fetched"
        );

        Ok(PckFetchResult {
            cert_der,
            chain,
            // SECURITY: `Unknown`, because nothing here evaluated a TCB status
            // and this field used to say up-to-date. The reasoning lives in
            // `amd_vcek_tcb_status`, where a test can reach it.
            //
            // AMD publishes no equivalent of Intel's `/tcb?fmspc=` endpoint:
            // KDS issues a VCEK for whatever TCB you ask for, and issuing one
            // is not an assertion that the level is current. So a fetcher that
            // has only fetched a certificate has, truthfully, evaluated
            // nothing.
            //
            // The service already says so out loud - `GET
            // /.well-known/attestation-service` publishes
            // `"tcb_status": "not evaluated against manufacturer collateral"`
            // among its caveats. The document was right and the code was
            // wrong; an attestation result that carried `UpToDate` contradicted
            // the service's own published description of itself.
            //
            // What actually constrains the TCB on this path is in
            // `snp_verifier`: the report's `reported_tcb` may not exceed its
            // `current_tcb`, and `OCCAM_SNP_MIN_TCB` sets an operator floor.
            // Both are real, neither is manufacturer collateral, and neither
            // is a reason to claim this one.
            tcb_status: amd_vcek_tcb_status(),
            tcb_svn: vec![
                u16::from(bl_spl),
                u16::from(tee_spl),
                u16::from(snp_spl),
                u16::from(ucode_spl),
            ],
        })
    }

    async fn fetch_vcek_crl(&self, processor_model: &str) -> Result<Vec<u8>, AttestationError> {
        let url = format!("{AMD_KDS_BASE}/{processor_model}/crl");
        let resp = self.client.get(&url).send().await.map_err(|e| {
            AttestationError::Internal(anyhow::anyhow!("AMD KDS CRL request failed: {e}"))
        })?;

        if !resp.status().is_success() {
            return Err(AttestationError::Internal(anyhow::anyhow!(
                "AMD KDS CRL returned HTTP {}",
                resp.status()
            )));
        }

        let der = read_capped(resp, MAX_CRL_BYTES, "AMD KDS CRL").await?;

        tracing::info!(
            processor_model = processor_model,
            crl_len = der.len(),
            "AMD KDS VCEK CRL fetched"
        );
        Ok(der)
    }
}

/// AMD KDS answered `404` for a VCEK: it issues none for that chip at that
/// TCB level (a chip AMD never made, or a level that does not exist).
///
/// Carried inside `AttestationError::Internal` so that `snp_verifier`'s
/// negative cache (audit of 2026-10-28, M-4) can tell it from a fault worth
/// asking again soon, a `429` or a timeout: [`is_kds_not_found`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KdsNotFound;

impl std::fmt::Display for KdsNotFound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AMD KDS returned HTTP 404 Not Found")
    }
}

impl std::error::Error for KdsNotFound {}

/// Whether `e` is AMD KDS's `404` for a VCEK ([`KdsNotFound`]).
pub(crate) fn is_kds_not_found(e: &AttestationError) -> bool {
    matches!(e, AttestationError::Internal(inner) if inner.downcast_ref::<KdsNotFound>().is_some())
}

// ─── No-op implementation ─────────────────────────────────────────────────────

/// No-op collateral fetcher - for tests and air-gap deployments.
///
/// All methods return `Err`.
///
/// This said callers "degrade gracefully to `TcbStatus::Unknown`", and no
/// caller does. `snp_verifier` answers `PckCacheUnavailable` on a failed VCEK
/// fetch, and an Intel
/// document that cannot be fetched leaves no verdict, which the TDX
/// verifier refuses as `Unknown`. An error from here refuses
/// the attestation; it does not soften it. The same sentence was wrong on
/// `RuntimeSwitchFetcher`, where its consequences are spelled out.
pub struct NopCollateralFetcher;

#[async_trait]
impl CollateralFetcher for NopCollateralFetcher {
    async fn fetch_intel_document(
        &self,
        _document: IntelDocument,
    ) -> Result<IntelSignedDocument, AttestationError> {
        Err(AttestationError::Internal(anyhow::anyhow!(
            "NopCollateralFetcher: Intel PCS disabled"
        )))
    }

    async fn fetch_intel_crl(&self, _crl: IntelCrl) -> Result<Vec<u8>, AttestationError> {
        Err(AttestationError::Internal(anyhow::anyhow!(
            "NopCollateralFetcher: Intel PCS disabled"
        )))
    }

    async fn fetch_vcek_amd(
        &self,
        _chip_id: &[u8],
        _processor_model: &str,
        _tcb_fields: &[u8; 8],
    ) -> Result<PckFetchResult, AttestationError> {
        Err(AttestationError::Internal(anyhow::anyhow!(
            "NopCollateralFetcher: AMD KDS disabled"
        )))
    }

    async fn fetch_vcek_crl(&self, _processor_model: &str) -> Result<Vec<u8>, AttestationError> {
        Err(AttestationError::Internal(anyhow::anyhow!(
            "NopCollateralFetcher: AMD KDS disabled"
        )))
    }
}

// ─── Runtime-switch implementation ───────────────────────────────────────────

/// Runtime-switchable collateral fetcher with operator-controlled air-gap mode.
///
/// Wraps `HttpCollateralFetcher` and inspects a shared `AtomicBool` before
/// every outgoing request. When air-gap mode is enabled (`air_gap = true`),
/// all fetch calls return `Err` immediately - **zero network I/O**.
///
/// The same `Arc<AtomicBool>` is stored in `AppState::air_gap_mode` so admin
/// endpoints can toggle the flag at runtime without restarting the service:
///
/// ```text
/// POST /admin/air-gap/enable   → blocks all external collateral fetches
/// POST /admin/air-gap/disable  → re-enables external fetches
/// GET  /admin/air-gap          → returns current state
/// ```
///
/// # Air-gap mode is fail-closed, not degrade-to-Unknown
///
/// This said "verifiers degrade gracefully to `TcbStatus::Unknown` (same
/// behaviour as when an HTTP fetch fails)". Both halves stopped being true
/// when the VCEK path was fixed: `snp_verifier::verified_vcek` answers
/// `AttestationError::PckCacheUnavailable` on a fetch failure, because
/// without a VCEK the report cannot be verified at all and letting it through
/// as `Unknown` defeated the point of fetching one.
///
/// So on a cache **miss**, air-gap mode does not downgrade a status field: the
/// attestation fails, and no policy setting rescues it. A cache **hit** still
/// verifies normally, which is the whole usable range of this switch.
///
/// That distinction matters operationally because the VCEK cache is in-process
/// and empty after every restart of this service. Enabling air-gap on a
/// freshly restarted verifier stops every SEV-SNP attestation in the
/// deployment.
///
/// The settings page had copied the old sentence from here, so the UI told
/// operators the same false thing this comment did.
pub struct RuntimeSwitchFetcher {
    inner: HttpCollateralFetcher,
    /// Shared air-gap flag. `true` = external calls blocked.
    air_gap: Arc<AtomicBool>,
}

impl RuntimeSwitchFetcher {
    /// Create a new runtime-switch fetcher.
    ///
    /// `air_gap` must be the **same** `Arc` stored in `AppState::air_gap_mode`
    /// so toggling via admin endpoints propagates immediately.
    pub const fn new(inner: HttpCollateralFetcher, air_gap: Arc<AtomicBool>) -> Self {
        Self { inner, air_gap }
    }

    /// Returns `true` when air-gap mode is currently active.
    #[must_use]
    pub fn is_air_gapped(&self) -> bool {
        self.air_gap.load(Ordering::Relaxed)
    }

    fn check_air_gap(&self) -> Result<(), AttestationError> {
        if self.air_gap.load(Ordering::Relaxed) {
            Err(AttestationError::Internal(anyhow::anyhow!(
                "Air-gap mode enabled - external collateral fetch blocked by operator"
            )))
        } else {
            Ok(())
        }
    }
}

#[async_trait]
impl CollateralFetcher for RuntimeSwitchFetcher {
    async fn fetch_intel_document(
        &self,
        document: IntelDocument,
    ) -> Result<IntelSignedDocument, AttestationError> {
        self.check_air_gap()?;
        self.inner.fetch_intel_document(document).await
    }

    async fn fetch_intel_crl(&self, crl: IntelCrl) -> Result<Vec<u8>, AttestationError> {
        self.check_air_gap()?;
        self.inner.fetch_intel_crl(crl).await
    }

    async fn fetch_vcek_amd(
        &self,
        chip_id: &[u8],
        processor_model: &str,
        tcb_fields: &[u8; 8],
    ) -> Result<PckFetchResult, AttestationError> {
        self.check_air_gap()?;
        self.inner
            .fetch_vcek_amd(chip_id, processor_model, tcb_fields)
            .await
    }

    async fn fetch_vcek_crl(&self, processor_model: &str) -> Result<Vec<u8>, AttestationError> {
        self.check_air_gap()?;
        self.inner.fetch_vcek_crl(processor_model).await
    }
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// What a VCEK fetch is entitled to say about the TCB: nothing.
///
/// AMD publishes no equivalent of Intel's `/tcb?fmspc=` feed. KDS issues a
/// VCEK for whatever TCB you ask it for, and issuing one is not an assertion
/// that the level is current, so a fetcher that has only fetched a
/// certificate has truthfully evaluated nothing.
///
/// For SEV-SNP this is the correct answer and not a degraded one. It is also
/// what the service already says about itself out loud: `GET
/// /.well-known/attestation-service` publishes `"tcb_status": "not evaluated
/// against manufacturer collateral"` among its caveats. When this returned
/// up-to-date, an attestation result contradicted the service's own published
/// description of itself.
///
/// What actually constrains the TCB on the SEV-SNP path is in `snp_verifier`,
/// and is untouched by any of this: the report's `reported_tcb` may not exceed
/// its `current_tcb`, and `OCCAM_SNP_MIN_TCB` sets an operator floor against
/// `committed_tcb`. Both are real, neither is manufacturer collateral, and
/// neither is a reason to claim this one.
///
/// It returns `NotPublished` rather than `Unknown` since 2026-09-20. The two
/// are different claims and conflating them cost a working deployment: a real
/// SEV-SNP enclave, verified to the AMD root, was refused by the `standard`
/// policy shipped in `tpl-sev-snp` with "TCB status not acceptable per
/// policy". `Unknown` means a status exists and we failed to obtain it, which
/// is a fault and passes no policy but `permissive`. `NotPublished` means
/// there is nothing to obtain.
///
/// It is a function rather than a literal at the call site so that the claim
/// has one address, and a test can assert on it without a network.
#[must_use]
pub(crate) const fn amd_vcek_tcb_status() -> TcbStatus {
    TcbStatus::NotPublished
}

/// A response header as an owned, trimmed string, when it is present and ASCII.
fn header_value(headers: &reqwest::header::HeaderMap, name: &str) -> Option<String> {
    let value = headers.get(name)?.to_str().ok()?.trim();
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

/// Encode bytes as a lowercase hexadecimal string.
/// The product name AMD KDS serves fifth-generation EPYC VCEKs under.
pub(crate) const TURIN: &str = "Turin";

/// The SPL values AMD KDS expects, decoded from a TCB_VERSION.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TcbSpls {
    /// `None` on parts with no FMC component, where the parameter is omitted
    /// rather than sent as zero.
    fmc: Option<u8>,
    bl: u8,
    tee: u8,
    snp: u8,
    ucode: u8,
}

impl TcbSpls {
    /// Decode per generation, with `snp_verifier::TcbVersion::from_wire` -
    /// the one reading of the TCB_VERSION layout. The note in
    /// `HttpCollateralFetcher::fetch_vcek_amd` records how the Turin layout
    /// was measured.
    ///
    /// Until 2026-10-05 this decoded the bytes itself, a second reading of
    /// AMD's format beside the verifier's: this one read Turin's FMC byte for
    /// the KDS request while the verifier dropped it, until the same day.
    fn decode(processor_model: &str, tcb: [u8; 8]) -> Self {
        let level = crate::snp_verifier::TcbVersion::from_wire(tcb, processor_model == TURIN);
        Self {
            fmc: level.fmc,
            bl: level.bl,
            tee: level.tee,
            snp: level.snp,
            ucode: level.ucode,
        }
    }
}

/// The bytes of CHIP_ID that identify the part, without the field's padding.
///
/// See the long note in `fetch_vcek_amd`: Turin fills 8 of the 64 bytes and
/// AMD KDS answers 404 when the padding is sent as part of the identifier.
pub(crate) fn significant_chip_id(chip_id: &[u8]) -> &[u8] {
    chip_id
        .iter()
        .rposition(|&b| b != 0)
        .map_or(&chip_id[..0], |last| &chip_id[..=last])
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut acc, b| {
            let _ = write!(acc, "{b:02x}");
            acc
        })
}

/// A single base-16 digit as a `u8`, or `None` if the byte is not one.
///
/// `pub(crate)` so that `intel_tcb` decodes Intel's hex fields and signatures
/// with this one and does not grow a second reading of hex.
pub(crate) fn hex_nibble(b: u8) -> Option<u8> {
    char::from(b)
        .to_digit(16)
        .map(|d| u8::try_from(d).expect("a base-16 digit is at most 15"))
}

/// Decode a URL-percent-encoded string into raw bytes.
///
/// Used to decode Intel PCS v4's issuer-chain response headers, which are
/// percent-encoded PEM (measured 2026-09-23: `-----BEGIN%20CERTIFICATE-----%0A…`).
fn percent_decode(s: &str) -> Vec<u8> {
    let mut result = Vec::with_capacity(s.len());
    let mut chars = s.bytes();
    while let Some(b) = chars.next() {
        if b == b'%' {
            let h1 = chars.next().unwrap_or(b'0');
            let h2 = chars.next().unwrap_or(b'0');
            // Both nibbles are decoded straight to u8: a base-16 digit is
            // at most 15, so `n1 * 16 + n2` is at most 255 and cannot leave
            // the type. Doing the arithmetic in u32 and casting back is what
            // made this look like a truncation.
            if let (Some(n1), Some(n2)) = (hex_nibble(h1), hex_nibble(h2)) {
                result.push(n1 * 16 + n2);
            } else {
                // Invalid escape - pass through verbatim
                result.push(b'%');
                result.push(h1);
                result.push(h2);
            }
        } else {
            result.push(b);
        }
    }
    result
}

/// The largest Intel PCS document read (TCB info, QE identity): Intel's are
/// a few kilobytes; a body past this is refused, never buffered whole (Fable
/// audit of 2026-11-01, as `nras.rs` reads NRAS).
pub const MAX_INTEL_DOCUMENT_BYTES: usize = 1024 * 1024;
/// The largest CRL read, Intel's or AMD's.
pub const MAX_CRL_BYTES: usize = 4 * 1024 * 1024;
/// The largest certificate or certificate chain read from AMD KDS.
pub const MAX_CERTIFICATE_BYTES: usize = 64 * 1024;

/// Whether `chunk` still fits under `cap` after `out`, appended when it does.
fn push_capped(out: &mut Vec<u8>, chunk: &[u8], cap: usize) -> bool {
    if out.len().saturating_add(chunk.len()) > cap {
        return false;
    }
    out.extend_from_slice(chunk);
    true
}

/// A collateral body, read chunk by chunk up to `cap` bytes: a body past it
/// is an error, so that a server (or whoever answers in its place) cannot
/// make this service buffer an unbounded answer.
async fn read_capped(mut resp: reqwest::Response, cap: usize, what: &str) -> Result<Vec<u8>, AttestationError> {
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| AttestationError::Internal(anyhow::anyhow!("{what} body read failed: {e}")))?
    {
        if !push_capped(&mut out, &chunk, cap) {
            return Err(AttestationError::Internal(anyhow::anyhow!(
                "{what}: the body is longer than {cap} bytes, refused"
            )));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use occam_shared::types::TcbStatus;

    use super::significant_chip_id;
    use super::{amd_vcek_tcb_status, HttpCollateralFetcher};

    /// Fable audit of 2026-11-01: every collateral body is read through
    /// `read_capped`, none buffered whole, and the cap holds at its bound.
    #[test]
    fn every_collateral_body_is_read_capped() {
        const SOURCE: &str = include_str!("collateral_client.rs");
        let (production, _) = SOURCE.split_once("\n#[cfg(test)]\n").expect("a test module");
        assert!(!production.contains(concat!(".bytes()\n", "            .await")), "a body read whole");
        assert!(!production.contains("r.bytes().await"), "a body read whole");
        assert_eq!(production.matches("read_capped(").count(), 6, "five reads and the definition");
        let mut out = Vec::new();
        assert!(super::push_capped(&mut out, &[1; 3], 4));
        assert!(super::push_capped(&mut out, &[2; 1], 4), "exactly the cap is admitted");
        assert!(!super::push_capped(&mut out, &[3; 1], 4), "one byte past the cap admitted");
        assert_eq!(out, vec![1, 1, 1, 2]);
        assert!(!super::push_capped(&mut Vec::new(), &[0; 5], 4));
    }

    /// The regression guard for the defect this module was rewritten for.
    ///
    /// An up-to-date TCB is a manufacturer's verdict. This file fetches
    /// collateral; it is never the thing that decides a platform is patched,
    /// so the name of that verdict must not appear in it outside tests. The
    /// one place entitled to produce it is `intel_tcb::map_intel_tcb_status`,
    /// where it can only come from Intel having written the word in a
    /// document signed by a key that chains to the pinned Intel root.
    ///
    /// This fails if anyone writes the constant back in, on either the Intel
    /// or the AMD path, in a default or in a fallback, which is exactly how it
    /// was written the first time: next to a `TODO` promising to fix it.
    #[test]
    fn no_fetch_path_in_this_file_can_produce_an_up_to_date_verdict() {
        const SOURCE: &str = include_str!("collateral_client.rs");
        let (production, _tests) = SOURCE
            .split_once("\n#[cfg(test)]\n")
            .expect("this file has a test module");

        // The split is what makes the literal below safe to write here: only
        // the half above the test module is searched.
        assert!(
            !production.contains("TcbStatus::UpToDate"),
            "an up-to-date verdict is Intel's to give, and this module only fetches what \
             Intel signed - it must not name that status outside its own tests"
        );
    }

    /// AMD's answer, and why it is an answer rather than a gap.
    ///
    /// AMD publishes no signed TCB-status feed, so a VCEK fetch has evaluated
    /// nothing and says so - `NotPublished`, not `Unknown`. The distinction is
    /// what lets a SEV-SNP enclave pass the default `standard` policy while a
    /// genuine collateral failure still does not.
    #[test]
    fn an_amd_vcek_fetch_claims_no_tcb_status() {
        assert_eq!(amd_vcek_tcb_status(), TcbStatus::NotPublished);
        assert_ne!(
            amd_vcek_tcb_status(),
            TcbStatus::Unknown,
            "Unknown means a status exists and was not obtained; AMD publishes none"
        );
    }

    /// The URLs are built from typed values, and are the ones measured
    /// answering 200 without a key on 2026-09-23.
    #[test]
    fn intel_urls_are_the_measured_ones() {
        use super::{IntelCrl, IntelDocument};
        use crate::intel_tcb::IntelTee;
        use crate::pck_ext::PckCa;

        assert_eq!(
            IntelDocument::TcbInfo {
                tee: IntelTee::Tdx,
                fmspc: [0x50, 0x80, 0x6f, 0, 0, 0]
            }
            .url(),
            "https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=50806f000000"
        );
        assert_eq!(
            IntelDocument::QeIdentity { tee: IntelTee::Tdx }.url(),
            "https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity"
        );
        assert_eq!(
            IntelCrl::Pck(PckCa::Processor).url(),
            "https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=processor&encoding=der"
        );
        assert_eq!(
            IntelCrl::Root.url(),
            "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der"
        );
    }

    /// The key is configuration, and configuration that reaches a log is a
    /// leaked secret. `Debug` is hand-written to say only whether one is set.
    ///
    /// A `tokio::test` and not a plain one only because it builds a `reqwest`
    /// client, which wants a reactor in scope; nothing here awaits.
    #[tokio::test]
    async fn the_subscription_key_is_never_printed() {
        let fetcher =
            HttpCollateralFetcher::with_subscription_key(Some("s3cret-subscription-key".into()))
                .expect("the reqwest client builds");
        let printed = format!("{fetcher:?}");
        assert!(!printed.contains("s3cret"), "got: {printed}");
        assert!(printed.contains("<configured>"), "got: {printed}");
    }

    /// A blocked fetch is an error, never a document. Air-gap mode and the
    /// no-op fetcher both refuse, so neither can become a route by which an
    /// unevaluated platform acquires a verdict.
    #[tokio::test]
    async fn a_blocked_intel_fetch_yields_an_error() {
        use super::{CollateralFetcher as _, IntelCrl, IntelDocument};
        use crate::intel_tcb::IntelTee;
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;

        let inner =
            HttpCollateralFetcher::with_subscription_key(None).expect("the reqwest client builds");
        let air_gapped = super::RuntimeSwitchFetcher::new(inner, Arc::new(AtomicBool::new(true)));
        let doc = IntelDocument::QeIdentity { tee: IntelTee::Tdx };
        assert!(air_gapped.fetch_intel_document(doc).await.is_err());
        assert!(air_gapped.fetch_intel_crl(IntelCrl::Root).await.is_err());
        assert!(super::NopCollateralFetcher
            .fetch_intel_document(doc)
            .await
            .is_err());
        assert!(super::NopCollateralFetcher
            .fetch_intel_crl(IntelCrl::Root)
            .await
            .is_err());
    }

    /// Padding is not part of the identifier.
    ///
    /// Measured on 2026-09-15 against AMD KDS with a real EPYC 9135, one
    /// request per variant:
    ///
    ///     /vcek/v1/Turin/0fbee616...<56 zero bytes>  -> 404
    ///     /vcek/v1/Turin/0fbee6162e06488d            -> 200
    ///
    /// Turin fills 8 of the 64 bytes. Milan and Genoa fill all of them, so
    /// trimming must be a no-op there.
    /// Which byte is which SPL, per generation.
    ///
    /// Measured on 2026-09-15: an EPYC 9135 reporting
    /// `current_tcb = [0,0,0,1,0,0,0,71]` is verified by the VCEK for
    /// fmc=0 bl=0 tee=0 snp=1 ucode=71, and by no other candidate tried.
    #[test]
    fn turin_and_legacy_read_different_bytes() {
        use super::TcbSpls;
        let wire = [0u8, 0, 0, 1, 0, 0, 0, 71];

        let turin = TcbSpls::decode("Turin", wire);
        assert_eq!(turin.fmc, Some(0), "Turin has an FMC component at [0]");
        assert_eq!((turin.bl, turin.tee, turin.snp, turin.ucode), (0, 0, 1, 71));

        let genoa = TcbSpls::decode("Genoa", wire);
        assert_eq!(genoa.fmc, None, "fmcSPL must be omitted, not sent as zero");
        assert_eq!((genoa.bl, genoa.tee, genoa.snp, genoa.ucode), (0, 0, 0, 71));

        assert_ne!(
            turin.snp, genoa.snp,
            "the two layouts must not be interchangeable: this is what fetched the wrong VCEK"
        );
    }

    #[test]
    fn chip_id_padding_is_not_part_of_the_identifier() {
        let mut turin = [0u8; 64];
        turin[..8].copy_from_slice(&[0x0f, 0xbe, 0xe6, 0x16, 0x2e, 0x06, 0x48, 0x8d]);
        assert_eq!(
            significant_chip_id(&turin).len(),
            8,
            "Turin carries 8 bytes; the padding must not reach the URL"
        );

        let full = [0xABu8; 64];
        assert_eq!(
            significant_chip_id(&full).len(),
            64,
            "a fully populated id must come back untouched"
        );

        assert!(
            significant_chip_id(&[0u8; 64]).is_empty(),
            "an all-zero CHIP_ID means the platform masks it, and the caller refuses"
        );

        // Only the tail is padding. A zero in the middle is part of the id.
        let mut interior = [0u8; 64];
        interior[0] = 1;
        interior[9] = 2;
        assert_eq!(
            significant_chip_id(&interior).len(),
            10,
            "interior zeros belong to the identifier"
        );
    }
}
