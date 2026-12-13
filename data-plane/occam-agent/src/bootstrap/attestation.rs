//! Periodic attestation client.
//!
//! After enrollment the agent periodically generates a fresh TEE quote and
//! submits it to the Control Plane (`POST /v1/attest`).  The CP verifies the
//! quote via verifier-svc, writes an `attestation_records` row, and returns
//! whether the attestation passed.
//!
//! One refusal is final (A-017, 2026-10-05): `403 OCCAM_ERR_017`, the policy
//! that governs this enclave retired. It is read by the function the
//! enrolment's answer is read with (`enrollment::retired_policy_refusal`) and
//! kept ([`AttestationClient::policy_retired`]); the heartbeat loop then stops
//! the agent and `main` exits 77. Every other refusal is retried at the next
//! cycle, as before.
//!
//! An enclave of a composite type sends its GPUs' evidence beside the quote
//! (B300-06): the client asks its [`GpuEvidenceCollector`] for every GPU's
//! evidence over the attestation's one GPU nonce, checks the set as api-gw
//! will (`gpu_collector::assemble`), and the quote commits to it through
//! `gpu_binding::attest_user_data_with_gpu`; a collector that reads no GPU
//! (`WithoutNvml`, the client's default and an initramfs's) sends the quote
//! without `co_attestation`, its binding the CPU one, which the control
//! plane answers under a composite type with a CPU-only result since
//! B300-10 (`gpu_claims` null; refused `gpu_evidence_missing` from B300-13
//! until then). A missing GPU, or a set the control
//! plane would refuse, fails the attestation before its quote: nothing is
//! sent. The running system's agent of a composite type holds NVML's
//! collector since B300-16b (`gpu_nvml::NvmlCollector`).
//!
//! A result says how many GPU evidences its attestation carried
//! ([`AttestResult::gpu_evidences`], what this client sent, never read from
//! the token), so that the heartbeat loop can tell a passing composite
//! result from a CPU one, and [`AttestationClient::set_gpus_ready`] asks the
//! same collector to set the GPUs' ready state (B300-16b, AI-DRV-03).
//!
//! A `503` is the control plane unavailable (D7, B300-06): `ControlPlaneUnreachable`,
//! which the heartbeat loop backs off on; every other refusal is
//! `BootstrapFailed`, with its status, retried at the next cycle. Until then
//! every refusal was told as the control plane unreachable, a `400` included.
//!
//! SECURITY: Quote bytes are never logged in plaintext, nor GPU evidence.

use std::sync::{Arc, Mutex, PoisonError};

use occam_shared::gpu_evidence::CoAttestation;
use occam_shared::TeeType;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::AgentConfig;
use crate::gpu_collector::{GpuEvidenceCollector, GpuSet, ReadyState, WithoutNvml};
use crate::quote_engine::QuoteEngine;

/// Result returned by the Control Plane after attestation.
#[derive(Debug, Deserialize)]
pub struct AttestResult {
    /// Whether the attestation passed.
    pub success: bool,
    /// Unique identifier of the newly created attestation record.
    pub attestation_id: Uuid,
    /// TCB status string (e.g. `"UpToDate"`, `"SWHardeningNeeded"`, …).
    pub tcb_status: String,
    /// Signed JWT, if the CP issued one for this attestation.
    pub jwt: Option<String>,
    /// The refusal's stable code, as api-gw answers it since F-CODES
    /// (2026-10-06): the record's `fail_code` (`occam_shared::fail_code`),
    /// `null` when the attestation passed, absent from a control plane from
    /// before it. Read as text and never refused (2026-10-07): a code this
    /// agent does not know, a newer control plane's, must not turn the whole
    /// answer into a parse error. [`refusal_code`] says what the journal
    /// shows of it.
    #[serde(default)]
    pub fail_code: Option<String>,
    /// How many GPU evidences the attestation that obtained this result
    /// carried (B300-16b): what this client sent, set after the answer is
    /// read, never a field of the answer. 0 for a CPU attestation, the
    /// declared count for a composite one (`assemble` admits no other).
    #[serde(skip)]
    pub gpu_evidences: usize,
}

impl AttestResult {
    /// Whether this result passed and its attestation carried the GPUs'
    /// evidence (B300-16b): what the heartbeat loop waits for before it sets
    /// the ready state and claims the weights key (AI-DRV-03, AI-REL-02). A
    /// result without GPU evidence, a composite enclave's attested by its
    /// CPU half included, never is.
    #[must_use]
    pub const fn passed_with_gpu_evidence(&self) -> bool {
        self.success && self.gpu_evidences > 0
    }
}

/// What the journal shows of a refusal's code (2026-10-07): the code, when it
/// is one of `occam_shared::fail_code::FailCode`'s (the operator then finds
/// the record by it, `GET /api/v1/attestations?fail_code=`, its
/// `fail_reason` in words), or that none was given (a control plane from
/// before F-CODES), or that it is not one this agent knows. Never the text
/// itself: a control plane writes it, and this agent does not print it
/// unchecked.
#[must_use]
pub fn refusal_code(fail_code: Option<&str>) -> &'static str {
    fail_code.map_or("not given (a control plane from before F-CODES)", |text| {
        occam_shared::fail_code::FailCode::parse(text)
            .map_or("not one this agent knows", occam_shared::fail_code::FailCode::as_str)
    })
}

/// Request body sent to `POST /v1/attest`.
#[derive(Debug, Serialize)]
struct AttestRequest<'a> {
    enclave_id: Uuid,
    quote: &'a [u8],
    tee_type: TeeType,
    /// The nonce the control plane issued for this submission.
    server_nonce: &'a str,
    user_data: Vec<u8>,
    /// The enclave's encryption key, SEC1 base64url, when the quote commits
    /// to it. Absent keeps the zero tail an older control plane expects.
    #[serde(skip_serializing_if = "Option::is_none")]
    encryption_pubkey: Option<String>,
    /// The enclave's X-Wing key, base64url, when it registered one
    /// (2026-10-24, lot PQ-2): the quote then commits to both keys
    /// (`attest_binding::committed_keys`) and the result names it. Absent
    /// keeps the body of an agent of before byte for byte.
    #[serde(skip_serializing_if = "Option::is_none")]
    encryption_pubkey_xwing: Option<String>,
    /// The enclave's MLKEM1024-P384 key, base64url, when it registered one
    /// (2026-12-02, lot PQ-4-KEM): the quote then commits to every key
    /// (`attest_binding::committed_keys`, set v2) and the result names it.
    /// Absent keeps the body of an agent of before byte for byte.
    #[serde(skip_serializing_if = "Option::is_none")]
    encryption_pubkey_mlkem1024p384: Option<String>,
    /// A Relying Party's nonce, echoed by the control plane into the result's
    /// `eat_nonce` and `nonce` claims, under its signature.
    ///
    /// Not `server_nonce`: that one proves freshness to the control plane,
    /// and this one to whoever the result is handed to - the share releaser
    /// (`GET /nonce`), or a workload's Relying Party through the local socket.
    /// Absent, the result is replayable for its whole lifetime.
    #[serde(skip_serializing_if = "Option::is_none")]
    nonce: Option<&'a str>,
    /// `2` when the quote commits to `nonce` too (binding v2, S-NONCEROW, the
    /// user's decision of 2026-12-13: `attest_binding::bind`), which this
    /// agent does whenever it relays a Relying Party nonce; absent otherwise,
    /// the body of before byte for byte. The control plane then signs
    /// `eat_nonce_bound: true` into the result: the Relying Party's freshness
    /// rests on the TEE's signature, not on the control plane's nonce row.
    #[serde(skip_serializing_if = "Option::is_none")]
    binding_version: Option<u8>,
    /// The GPUs' evidence (B300-06, AI-EVD-04), the quote committing to it.
    /// Absent from a CPU attestation, whose body stays byte for byte the one
    /// it was.
    #[serde(skip_serializing_if = "Option::is_none")]
    co_attestation: Option<&'a CoAttestation>,
}

/// The 64-byte block the quote commits to: the CPU binding
/// (`attest_binding`), with the encryption key when the enclave has one, or
/// the composite binding of a GPU set (`gpu_binding::attest_user_data_with_gpu`,
/// AI-BIND-03).
///
/// A GPU set without a key is an error, never a fall back to the CPU
/// binding: `gpu_evidence::check` refused it already (D13), and a quote that
/// commits to nothing of the evidence sent beside it binds nothing.
fn binding(
    server_nonce: &str,
    enclave_id: Uuid,
    encryption_pubkey: Option<&[u8]>,
    gpu: Option<&GpuSet>,
) -> Result<[u8; 64], occam_shared::AgentError> {
    let nonce = server_nonce.as_bytes();
    match (gpu, encryption_pubkey) {
        (Some(set), Some(key)) => Ok(occam_shared::gpu_binding::attest_user_data_with_gpu(
            nonce,
            enclave_id,
            key,
            &set.digest,
        )),
        (Some(_), None) => Err(occam_shared::AgentError::BootstrapFailed {
            reason: "GPU evidence without an encryption key: the quote cannot commit to it".to_owned(),
        }),
        (None, Some(key)) => Ok(occam_shared::attest_binding::attest_user_data_with_key(
            nonce, enclave_id, key,
        )),
        (None, None) => Ok(occam_shared::attest_binding::attest_user_data(nonce, enclave_id)),
    }
}

/// Why this agent will not put `rp_nonce` in a result for a Relying Party, if
/// it will not.
///
/// The bound is `occam_shared::relying_party_nonce`'s, the one api-gw holds
/// `POST /v1/attest` to (2026-10-06): 11 to 86 characters of base64url
/// without padding, the canonical encoding of 8 to 64 bytes. Until then this
/// agent had a function of its own (`relying_party_nonce_is_valid`, the same
/// accepted set) and the control plane signed whatever it was sent. Checked
/// before a control-plane nonce is spent and a quote taken: the control plane
/// would refuse the submission 400 after both.
fn relying_party_nonce_refusal(rp_nonce: Option<&str>) -> Option<occam_shared::AgentError> {
    let refusal = occam_shared::relying_party_nonce::check(rp_nonce?).err()?;
    Some(occam_shared::AgentError::BootstrapFailed {
        reason: format!("the Relying Party nonce was refused: {refusal}"),
    })
}

/// The enclave's post-quantum encryption keys an attestation names beside
/// its P-256 key: the X-Wing key (2026-10-24, lot PQ-2) and the
/// MLKEM1024-P384 key (2026-12-02, lot PQ-4-KEM), each absent when the agent
/// holds none.
#[derive(Debug, Clone, Copy, Default)]
pub struct PqKeys<'a> {
    /// The X-Wing public key (1216 bytes).
    pub xwing: Option<&'a [u8]>,
    /// The MLKEM1024-P384 public key (1665 bytes).
    pub mlkem1024p384: Option<&'a [u8]>,
}

/// The keys an attestation keeps, and the set its quote commits to.
type Committed<'a> = (Option<&'a [u8]>, Option<&'a [u8]>, Option<Vec<u8>>);

impl<'a> PqKeys<'a> {
    /// The keys kept (none without a P-256 key: the set starts with it, and
    /// api-gw requires it beside them), and the set the quote commits to,
    /// through `attest_binding::committed_keys`, the one function api-gw
    /// checks with.
    fn committed(self, p256: Option<&[u8]>) -> Committed<'a> {
        let xwing = self.xwing.filter(|_| p256.is_some());
        let mlkem = self.mlkem1024p384.filter(|_| p256.is_some());
        let set = p256.map(|p| occam_shared::attest_binding::committed_keys(p, xwing, mlkem));
        (xwing, mlkem, set)
    }
}

/// What `POST /v1/nonce` returns.
#[derive(Debug, serde::Deserialize)]
struct NonceResponse {
    nonce: String,
    #[allow(dead_code, reason = "read for logging only; the CP enforces the TTL")]
    expires_in: i64,
}

/// Client for submitting TEE quotes to the Control Plane.
pub struct AttestationClient {
    /// HTTP client (reuses the mTLS client from the heartbeat loop).
    http_client: reqwest::Client,
    /// Control Plane endpoint.
    cp_endpoint: String,
    /// The control plane's message once an attestation was refused because
    /// the policy governing this enclave is retired (`OCCAM_ERR_017`, A-017,
    /// 2026-10-05): final, like the same answer at enrolment. Never cleared.
    retired: Mutex<Option<String>>,
    /// Where the GPUs' evidence comes from, for an enclave of a composite
    /// type (B300-06): [`WithoutNvml`] in this build, which reads none.
    collector: Arc<dyn GpuEvidenceCollector>,
}

impl AttestationClient {
    /// Create a new attestation client, its GPU collector [`WithoutNvml`].
    #[must_use]
    pub fn new(http_client: reqwest::Client, cp_endpoint: &str) -> Self {
        Self {
            http_client,
            cp_endpoint: cp_endpoint.to_string(),
            retired: Mutex::new(None),
            collector: Arc::new(WithoutNvml),
        }
    }

    /// This client with `collector` in place of [`WithoutNvml`]: the tests'
    /// stand-ins today, NVML's collector with B300-16b.
    #[must_use]
    pub fn with_gpu_collector(mut self, collector: Arc<dyn GpuEvidenceCollector>) -> Self {
        self.collector = collector;
        self
    }

    /// What this client's GPU collector is, for the journal.
    #[must_use]
    pub fn gpu_collector_name(&self) -> &'static str {
        self.collector.name()
    }

    /// Ask this client's GPU collector to set the GPUs' ready state
    /// (B300-16b, AI-DRV-03). The heartbeat loop alone calls it, once a
    /// passing result carried every declared GPU's evidence.
    ///
    /// # Errors
    ///
    /// The collector's: the state not set, or not read back as accepting,
    /// and always for a collector that reads no GPU.
    pub async fn set_gpus_ready(&self) -> Result<ReadyState, occam_shared::AgentError> {
        self.collector.set_ready_state().await
    }

    /// The control plane's refusal, when an attestation was answered that
    /// the policy governing this enclave is retired (`403 OCCAM_ERR_017`,
    /// A-017, 2026-10-05).
    ///
    /// No retry can change it, wherever the attestation came from - the
    /// heartbeat loop, a secret claim, the workload socket: the loop stops
    /// the agent and `main` exits `POLICY_RETIRED_EXIT_CODE`, as on the same
    /// refusal at enrolment or renewal.
    pub fn policy_retired(&self) -> Option<String> {
        self.retired
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Ask the control plane for a single-use nonce.
    ///
    /// Failing here fails the attestation, which is the right way round: an
    /// agent that could not obtain a nonce has nothing fresh to prove, and
    /// falling back to a stale binding would defeat the mechanism while
    /// looking like it worked.
    async fn fetch_nonce(&self) -> Result<String, occam_shared::AgentError> {
        let url = format!("{}/v1/nonce", self.cp_endpoint);
        let resp = self
            .http_client
            .post(&url)
            .send()
            .await
            .map_err(|_| occam_shared::AgentError::ControlPlaneUnreachable)?;

        // A 503 is the control plane unavailable (its database unreachable,
        // audit H4): told as such, so that the heartbeat loop backs off on it
        // (D7, B300-06). Any other refusal stays one.
        if resp.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE {
            return Err(occam_shared::AgentError::ControlPlaneUnreachable);
        }
        if !resp.status().is_success() {
            return Err(occam_shared::AgentError::BootstrapFailed {
                reason: format!("nonce request refused with HTTP {}", resp.status()),
            });
        }

        let parsed: NonceResponse = crate::http_limits::json_capped(resp, crate::http_limits::NONCE_MAX)
            .await
            .map_err(|e| occam_shared::AgentError::BootstrapFailed {
                reason: format!("nonce response was not usable: {e}"),
            })?;

        // A nonce this service will not accept is worse than an error: the
        // submission would fail later, further from the cause.
        let decoded = occam_shared::crypto::base64url_decode(&parsed.nonce).map_err(|_| {
            occam_shared::AgentError::BootstrapFailed {
                reason: "nonce was not base64url".to_owned(),
            }
        })?;
        if decoded.len() != occam_shared::attest_binding::NONCE_LEN {
            return Err(occam_shared::AgentError::BootstrapFailed {
                reason: format!(
                    "nonce is {} bytes, expected {}",
                    decoded.len(),
                    occam_shared::attest_binding::NONCE_LEN
                ),
            });
        }

        tracing::debug!(expires_in = parsed.expires_in, "attestation nonce obtained");
        Ok(parsed.nonce)
    }

    /// Generate a fresh quote and submit it to the CP for verification.
    ///
    /// Returns the attestation result on success, or an error string on
    /// failure.  Never panics.
    ///
    /// `encryption_pubkey` is the SEC1 point of the key this enclave
    /// generated at enrolment. When given, the quote commits to it and the
    /// result names it, so a share releaser can wrap its share to a key the
    /// operator cannot substitute (2026-09-24). `None` keeps the old binding.
    ///
    /// `rp_nonce` is a Relying Party's nonce for the result's `eat_nonce`;
    /// one outside `occam_shared::relying_party_nonce`'s bound is refused
    /// before anything is asked of the control plane
    /// ([`relying_party_nonce_refusal`]).
    ///
    /// Under a composite type the GPUs' evidence is collected after the
    /// nonce and before the quote, over the one GPU nonce of the attestation
    /// (`gpu_binding::gpu_nonce`, AI-EVD-02); see the module documentation.
    /// Whoever asks - the heartbeat loop, a secret claim, the workload
    /// socket - gets a composite attestation (AI-EVD-07).
    pub async fn attest(
        &self,
        config: &AgentConfig,
        enclave_id: Uuid,
        quote_engine: &dyn QuoteEngine,
        encryption_pubkey: Option<&[u8]>,
        rp_nonce: Option<&str>,
    ) -> Result<AttestResult, occam_shared::AgentError> {
        self.attest_with_keys(config, enclave_id, quote_engine, encryption_pubkey, PqKeys::default(), rp_nonce)
            .await
    }

    /// [`Self::attest`] with the enclave's X-Wing key beside the P-256 one
    /// (2026-10-24, lot PQ-2): the quote commits to both
    /// (`attest_binding::committed_keys`), the request names both, and the
    /// result then names the X-Wing key a share releaser wraps to with v2.
    /// An X-Wing key without a P-256 key is ignored: the set starts with the
    /// P-256 key, which api-gw requires beside it. The MLKEM1024-P384 key
    /// (2026-12-02, lot PQ-4-KEM) the same way, in `pq` with the X-Wing key.
    ///
    /// # Errors
    ///
    /// As [`Self::attest`].
    #[allow(clippy::too_many_lines, reason = "one attestation in order, nonce to result; its watch cases name these lines")]
    pub async fn attest_with_keys(
        &self,
        config: &AgentConfig,
        enclave_id: Uuid,
        quote_engine: &dyn QuoteEngine,
        encryption_pubkey: Option<&[u8]>,
        pq: PqKeys<'_>,
        rp_nonce: Option<&str>,
    ) -> Result<AttestResult, occam_shared::AgentError> {
        let (encryption_pubkey_xwing, encryption_pubkey_mlkem1024p384, committed) = pq.committed(encryption_pubkey);
        if let Some(refused) = relying_party_nonce_refusal(rp_nonce) {
            return Err(refused);
        }
        // Ask the control plane for a nonce first.
        //
        // SECURITY: this is what stops a captured quote being resubmitted.
        // The old binding was `user_data[..16] = enclave_id` and nothing
        // else, so every cycle produced identical bytes - and a quote is not
        // a secret. A result then meant "this enclave was healthy at some
        // point", which is not a claim a Relying Party can act on.
        let nonce = self.fetch_nonce().await?;
        let tee_type = quote_engine.tee_type();

        // The GPUs' evidence, for a composite type only (B300-06): collected
        // over the one GPU nonce of this attestation, derived from the
        // server nonce's text and the enclave, and checked by the function
        // api-gw checks it with. A GPU that gave nothing, or a set the
        // control plane would refuse, fails the attestation here, before the
        // quote: nothing is sent (AI-EVD-03).
        let gpu = if occam_shared::gpu_evidence::admits_gpu_evidence(tee_type) {
            let gpu_nonce = occam_shared::gpu_binding::gpu_nonce(nonce.as_bytes(), enclave_id);
            if let Some(collected) = self.collector.collect(&gpu_nonce).await? {
                Some(crate::gpu_collector::assemble(
                    &collected,
                    config.gpu_count,
                    tee_type,
                    encryption_pubkey.is_some(),
                    &nonce,
                    enclave_id,
                )?)
            } else {
                tracing::debug!(
                    collector = self.collector.name(),
                    "no GPU evidence collected: the quote goes without co_attestation, which the control plane answers under a composite type with a CPU-only result (no GPU claims)"
                );
                None
            }
        } else {
            None
        };

        // The binding is computed by `occam_shared` rather than spelled out
        // here. Both ends call the same function, which is the lesson from
        // the enrolment path: there, this file computed SHA256(csr) correctly
        // for weeks while the control plane verified the quote against an
        // empty `user_data` and threw it away. The padded block, from the
        // shared module rather than assembled here. Both ends must hash the
        // same 64 bytes; when this side built them and `rest/attest.rs` built
        // its own, they agreed on the binding and differed on the padding,
        // and every genuine report was refused.
        //
        // With a Relying Party nonce the block's head is binding v2's
        // (S-NONCEROW): the quote then commits to that nonce too, so a
        // result's freshness toward the Relying Party rests on this TEE's
        // signature, not on the control plane's nonce row. `bind` is the
        // function api-gw verifies with.
        let bound = occam_shared::attest_binding::for_agent(rp_nonce);
        let user_data = occam_shared::attest_binding::bind(
            bound,
            binding(&nonce, enclave_id, committed.as_deref(), gpu.as_ref())?,
            nonce.as_bytes(),
            enclave_id,
            rp_nonce,
        );
        let quote = quote_engine.generate_quote(&user_data).await.map_err(|e| {
            occam_shared::AgentError::BootstrapFailed {
                reason: format!("Quote generation failed during attestation: {e}"),
            }
        })?;

        tracing::info!(
            enclave_id = %enclave_id,
            tee_type = %tee_type,
            quote_len = quote.len(),
            gpu_evidences = gpu.as_ref().map_or(0, |set| set.co_attestation.gpu_evidence.len()),
            "Submitting attestation quote to CP"
        );

        let url = format!("{}/v1/attest", self.cp_endpoint);
        let body = AttestRequest {
            enclave_id,
            quote: &quote,
            tee_type,
            server_nonce: &nonce,
            // Sent for the audit record. The control plane verifies against
            // the binding it computes itself, not against this.
            user_data: user_data.to_vec(),
            encryption_pubkey: encryption_pubkey.map(occam_shared::crypto::base64url_encode),
            encryption_pubkey_xwing: encryption_pubkey_xwing.map(occam_shared::crypto::base64url_encode),
            encryption_pubkey_mlkem1024p384: encryption_pubkey_mlkem1024p384
                .map(occam_shared::crypto::base64url_encode),
            nonce: rp_nonce,
            binding_version: (bound == occam_shared::attest_binding::Binding::V2)
                .then_some(occam_shared::attest_binding::BINDING_V2),
            co_attestation: gpu.as_ref().map(|set| &set.co_attestation),
        };

        let resp = self
            .http_client
            .post(&url)
            .json(&body)
            .send()
            .await
            .map_err(|_| occam_shared::AgentError::ControlPlaneUnreachable)?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = crate::http_limits::excerpt(resp).await;
            tracing::warn!(
                enclave_id = %enclave_id,
                http_status = %status,
                "Attestation rejected by CP: {body}"
            );
            // The policy governing this enclave retired (403
            // `OCCAM_ERR_017`, A-017): final, and read by the one function
            // that reads it at enrolment. A 5xx carrying the code is not
            // believed there, and any other refusal stays a refusal the loop
            // retries at its next cycle.
            if let Some(refusal) = crate::bootstrap::enrollment::retired_policy_refusal(status, &body) {
                let error = occam_shared::AgentError::BootstrapFailed {
                    reason: format!("the attestation was refused under a retired policy: {refusal}"),
                };
                *self.retired.lock().unwrap_or_else(PoisonError::into_inner) = Some(refusal);
                return Err(error);
            }
            // A 503 is the control plane unavailable - its database, NRAS
            // with B300-13 - and the heartbeat loop backs off on it (D7,
            // B300-06); every other refusal is one, retried at the next
            // cycle. Until then every refusal was told as unreachable.
            if status == reqwest::StatusCode::SERVICE_UNAVAILABLE {
                return Err(occam_shared::AgentError::ControlPlaneUnreachable);
            }
            return Err(occam_shared::AgentError::BootstrapFailed {
                reason: format!("the attestation was refused with HTTP {status}"),
            });
        }

        let mut result: AttestResult = crate::http_limits::json_capped(resp, crate::http_limits::ATTEST_RESULT_MAX)
            .await
            .map_err(|e| occam_shared::AgentError::BootstrapFailed {
                reason: format!("Failed to parse attest response: {e}"),
            })?;
        // What this attestation carried, said by what was sent (B300-16b).
        result.gpu_evidences = gpu.as_ref().map_or(0, |set| set.co_attestation.gpu_evidence.len());

        // The transport succeeded. Whether the attestation PASSED is
        // `result.success`, and saying so is `loop_task`'s job - it has the
        // context to say what a refusal means.
        //
        // This used to log "Attestation complete" at INFO with success=false
        // as a field, immediately before loop_task logged "Attestation failed"
        // at WARN. One attestation read as two events, once a minute, and the
        // word "complete" sat at INFO directly above a failure. Reported on
        // 2026-09-20 by somebody reading the journal and asking why there were
        // two.
        tracing::debug!(
            enclave_id = %enclave_id,
            attestation_id = %result.attestation_id,
            success = result.success,
            tcb_status = %result.tcb_status,
            "Attestation response received"
        );

        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(nonce: Option<&str>) -> serde_json::Value {
        serde_json::to_value(AttestRequest {
            enclave_id: Uuid::nil(),
            quote: &[1, 2],
            tee_type: TeeType::SevSnp,
            server_nonce: "server",
            user_data: Vec::new(),
            encryption_pubkey: None,
            encryption_pubkey_xwing: None,
            encryption_pubkey_mlkem1024p384: None,
            nonce,
            binding_version: None,
            co_attestation: None,
        })
        .expect("serializes")
    }

    #[test]
    fn a_relying_party_nonce_travels_as_the_field_api_gw_echoes() {
        // `nonce`, the name `AttestRequest.nonce` has in api-gw's
        // rest/attest.rs, which copies it into `eat_nonce` and `nonce`.
        let with = request(Some("cnAtbm9uY2U"));
        assert_eq!(with["nonce"], "cnAtbm9uY2U");
        assert_eq!(
            with["server_nonce"], "server",
            "the two nonces are distinct fields"
        );
        // Absent, not null: an older control plane need not know the field.
        assert!(request(None).get("nonce").is_none());
    }

    /// The vectors `occam_shared::relying_party_nonce`, api-gw and the Python
    /// SDK are held to, and the body this agent sends (`attest_request`).
    const FIXTURE: &str =
        include_str!("../../../../control-plane/shared/tests/fixtures/relying_party_nonce.json");

    fn fixture() -> serde_json::Value {
        serde_json::from_str(FIXTURE).expect("the fixture is JSON")
    }

    /// The body an agent of before S-NONCEROW sent to `POST /v1/attest` with a
    /// Relying Party nonce (binding v1, no `binding_version`), built from the
    /// fixture's inputs with the shared binding, is the fixture's
    /// `attest_request.body` - the body api-gw's tests feed to its own
    /// extractor, with each vector's nonce in place of this one, and which
    /// api-gw still accepts unbound while `OCCAM_UNBOUND_RP_NONCE` is
    /// `accept`. Its `user_data` was computed with Python's hashlib: this
    /// also holds that value to `attest_binding::attest_user_data_with_key`.
    /// What this agent sends now with a nonce is binding v2's body,
    /// [`a_relying_party_nonce_is_bound_into_the_quote_through_the_real_attest`].
    #[test]
    fn the_body_sent_is_the_one_api_gw_is_tested_with() {
        let v = fixture();
        let want = &v["attest_request"]["body"];
        let enclave_id: Uuid = want["enclave_id"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .expect("a UUID");
        let server_nonce = want["server_nonce"].as_str().expect("a server nonce");
        let key = want["encryption_pubkey"]
            .as_str()
            .and_then(|k| occam_shared::crypto::base64url_decode(k).ok())
            .expect("a base64url key");
        let quote: Vec<u8> = serde_json::from_value(want["quote"].clone()).expect("bytes");
        let body = AttestRequest {
            enclave_id,
            quote: &quote,
            tee_type: TeeType::SevSnp,
            server_nonce,
            user_data: occam_shared::attest_binding::attest_user_data_with_key(
                server_nonce.as_bytes(),
                enclave_id,
                &key,
            )
            .to_vec(),
            encryption_pubkey: Some(occam_shared::crypto::base64url_encode(&key)),
            encryption_pubkey_xwing: None,
            encryption_pubkey_mlkem1024p384: None,
            nonce: want["nonce"].as_str(),
            binding_version: None,
            co_attestation: None,
        };
        assert_eq!(&serde_json::to_value(&body).expect("serialises"), want);
    }

    // -- S-NONCEROW: the Relying Party nonce in the quote ------------------

    /// The binding v2 vectors (`tools/testdata/attest-binding-v2-vectors.py`),
    /// read by api-gw and the SDK too.
    const BINDING_V2: &str =
        include_str!("../../../../control-plane/shared/tests/fixtures/attest_binding_v2.json");

    /// Through the real `attest`, against a stub control plane whose nonce is
    /// the fixture's server nonce: with a Relying Party nonce, the body sent
    /// is the fixture's binding v2 body (`binding_version` 2, `user_data` the
    /// v2 block Python's hashlib computed), and the quote commits to that
    /// block. Without one, the body of before: no `binding_version`, the v1
    /// block.
    #[tokio::test]
    async fn a_relying_party_nonce_is_bound_into_the_quote_through_the_real_attest() {
        let v: serde_json::Value = serde_json::from_str(BINDING_V2).expect("the fixture is JSON");
        let fixture = &v["attest_request"]["body"];
        let enclave_id: Uuid = fixture["enclave_id"].as_str().and_then(|s| s.parse().ok()).expect("a UUID");
        let key = fixture["encryption_pubkey"]
            .as_str()
            .and_then(|k| occam_shared::crypto::base64url_decode(k).ok())
            .expect("a base64url key");
        let rp = fixture["nonce"].as_str().expect("a Relying Party nonce");
        let engine = crate::quote_engine::MockQuoteEngine::new(TeeType::SevSnp);

        let cp = control_plane("200 OK", passed()).await;
        let client = AttestationClient::new(reqwest::Client::new(), &cp.url);
        client
            .attest(&crate::test_http::agent_config(&cp.url), enclave_id, &engine, Some(&key), Some(rp))
            .await
            .expect("attested");
        let mut got = cp.body_of("/v1/attest").expect("a body");
        assert_eq!(got["server_nonce"], fixture["server_nonce"], "the stub issues the fixture's server nonce");
        let quote: Vec<u8> = serde_json::from_value(got["quote"].take()).expect("bytes");
        let mut want = fixture.clone();
        want["quote"] = serde_json::Value::Null;
        assert_eq!(got, want, "the binding v2 body");
        let user_data: Vec<u8> = serde_json::from_value(want["user_data"].clone()).expect("bytes");
        assert!(quote.windows(64).any(|w| w == user_data.as_slice()), "the quote commits to the v2 block");

        let cp = control_plane("200 OK", passed()).await;
        let client = AttestationClient::new(reqwest::Client::new(), &cp.url);
        client
            .attest(&crate::test_http::agent_config(&cp.url), enclave_id, &engine, Some(&key), None)
            .await
            .expect("attested");
        let got = cp.body_of("/v1/attest").expect("a body");
        assert!(got.get("binding_version").is_none(), "no nonce, no binding_version: {got}");
        let server_nonce = got["server_nonce"].as_str().expect("a server nonce");
        let v1 = occam_shared::attest_binding::attest_user_data_with_key(server_nonce.as_bytes(), enclave_id, &key);
        assert_eq!(got["user_data"], serde_json::json!(v1.to_vec()), "the v1 block");
    }

    // -- B300-06: GPU evidence beside the quote ---------------------------

    use crate::gpu_collector::test_doubles::{accepted, hex, Panicking, Serving};

    /// The three `accepted` cases of `gpu_evidence.json` (B300-05).
    const ACCEPTED: [&str; 3] = [
        "blackwell_gb100_two_gpus",
        "synthetic_two_gpus",
        "synthetic_indices_2_and_5",
    ];

    /// For each accepted case of the B300-05 fixture, the body this agent
    /// builds from the case's evidence, enclave, key and server nonce -
    /// `assemble`, `binding`, `AttestRequest` - is the case's body, key for
    /// key: its `co_attestation`, and its composite `user_data`, which
    /// Python's hashlib computed outside the Rust. The body api-gw's tests
    /// read is the one this agent sends.
    #[test]
    fn the_composite_body_is_the_one_api_gw_is_tested_with() {
        for name in ACCEPTED {
            let case = accepted(name);
            let want = &case.body;
            let server_nonce = want["server_nonce"].as_str().expect("a server nonce");
            let tee: TeeType = serde_json::from_value(want["tee_type"].clone()).expect("a type");
            let declared = u8::try_from(case.evidence.len()).expect("a count");
            let set = crate::gpu_collector::assemble(
                &case.evidence,
                Some(declared),
                tee,
                true,
                server_nonce,
                case.enclave_id,
            )
            .unwrap_or_else(|e| panic!("{name}: {e}"));
            let user_data = binding(server_nonce, case.enclave_id, Some(&case.pubkey), Some(&set))
                .expect("a binding");
            let quote: Vec<u8> = serde_json::from_value(want["quote"].clone()).expect("bytes");
            let body = AttestRequest {
                enclave_id: case.enclave_id,
                quote: &quote,
                tee_type: tee,
                server_nonce,
                user_data: user_data.to_vec(),
                encryption_pubkey: Some(occam_shared::crypto::base64url_encode(&case.pubkey)),
                encryption_pubkey_xwing: None,
                encryption_pubkey_mlkem1024p384: None,
                nonce: None,
                binding_version: None,
                co_attestation: Some(&set.co_attestation),
            };
            assert_eq!(&serde_json::to_value(&body).expect("serialises"), want, "{name}");
        }
    }

    /// A composite agent's configuration: `count` GPUs declared.
    fn composite_config(cp: &crate::test_http::Stub, count: u8) -> AgentConfig {
        let mut config = crate::test_http::agent_config(&cp.url);
        config.tee_type_override = Some(TeeType::SevSnpWithNvidiaGpu);
        config.gpu_count = Some(count);
        config
    }

    /// The composite engine of the tests: a mock SEV-SNP engine declared
    /// `SEV_SNP_WITH_NVIDIA_GPU`.
    fn composite_engine() -> crate::quote_engine::Composite {
        crate::quote_engine::Composite::new(
            Box::new(crate::quote_engine::MockQuoteEngine::new(TeeType::SevSnp)),
            TeeType::SevSnpWithNvidiaGpu,
        )
        .expect("the SEV-SNP half")
    }

    /// Through the real `attest`, against a stub control plane whose nonce is
    /// the fixture's server nonce: the collector is asked once, with the GPU
    /// nonce the fixture declares (AI-EVD-02); the body received is the
    /// fixture's but for the quote; and the quote commits to its
    /// `user_data` (AI-BIND-03).
    #[tokio::test]
    async fn a_composite_attestation_sends_its_evidence_through_the_real_attest() {
        let case = accepted("blackwell_gb100_two_gpus");
        let cp = control_plane("200 OK", passed()).await;
        let collector = Arc::new(Serving::fixture("blackwell_gb100_two_gpus"));
        let client = AttestationClient::new(reqwest::Client::new(), &cp.url)
            .with_gpu_collector(collector.clone());
        let result = client
            .attest(&composite_config(&cp, 2), case.enclave_id, &composite_engine(), Some(&case.pubkey), None)
            .await
            .expect("attested");
        assert!(result.success);
        assert_eq!(cp.asked(), ["/v1/nonce", "/v1/attest"]);
        let asked = collector.asked();
        assert_eq!(asked.len(), 1, "the collector asked {} times", asked.len());
        assert_eq!(hex(&asked[0]), case.gpu_nonce_hex);

        let mut got = cp.body_of("/v1/attest").expect("a body");
        let quote: Vec<u8> = serde_json::from_value(got["quote"].take()).expect("bytes");
        let mut want = case.body.clone();
        want["quote"] = serde_json::Value::Null;
        assert_eq!(got, want);
        let user_data: Vec<u8> = serde_json::from_value(want["user_data"].clone()).expect("bytes");
        assert!(
            quote.windows(64).any(|w| w == user_data.as_slice()),
            "the quote does not commit to the body's user_data"
        );
    }

    /// One GPU that gives no evidence, or a set one GPU short of the count
    /// the profile declares, fails the attestation before its quote:
    /// nothing reaches `/v1/attest`, no partial set (AI-EVD-03).
    #[tokio::test]
    async fn one_missing_gpu_fails_the_attestation_before_anything_is_sent() {
        let case = accepted("blackwell_gb100_two_gpus");
        for (label, collector) in [
            ("a GPU that fails", Serving::fixture("blackwell_gb100_two_gpus").failing_at(1)),
            ("one GPU missing", Serving::new(case.evidence[..1].to_vec())),
        ] {
            let cp = control_plane("200 OK", passed()).await;
            let client = AttestationClient::new(reqwest::Client::new(), &cp.url)
                .with_gpu_collector(Arc::new(collector));
            let refused = client
                .attest(&composite_config(&cp, 2), case.enclave_id, &composite_engine(), Some(&case.pubkey), None)
                .await
                .expect_err(label)
                .to_string();
            if label == "one GPU missing" {
                assert!(refused.contains("AI-EVD-03"), "{label}: {refused}");
            }
            assert_eq!(cp.asked(), ["/v1/nonce"], "{label}");
        }
    }

    /// A set api-gw would refuse is refused here, by the same function and
    /// with its sentence, before anything is sent: indices out of order, a
    /// report past D12's bound, an empty report.
    #[tokio::test]
    async fn a_set_the_service_would_refuse_is_not_sent() {
        let case = accepted("synthetic_two_gpus");
        let mut reversed = case.evidence.clone();
        reversed.reverse();
        let mut too_long = case.evidence.clone();
        too_long[0].report = vec![0x11; occam_shared::gpu_evidence::MAX_REPORT_BYTES + 1];
        let mut empty = case.evidence.clone();
        empty[1].report.clear();
        for (label, evidence, refusal) in [
            ("indices 1 then 0", reversed, occam_shared::gpu_evidence::Refusal::IndexOrder { position: 1, index: 0, previous: 1 }),
            ("a report of 12289 bytes", too_long, occam_shared::gpu_evidence::Refusal::ReportSize { position: 0 }),
            ("an empty report", empty, occam_shared::gpu_evidence::Refusal::ReportSize { position: 1 }),
        ] {
            let cp = control_plane("200 OK", passed()).await;
            let client = AttestationClient::new(reqwest::Client::new(), &cp.url)
                .with_gpu_collector(Arc::new(Serving::new(evidence)));
            let refused = client
                .attest(&composite_config(&cp, 2), case.enclave_id, &composite_engine(), Some(&case.pubkey), None)
                .await
                .expect_err(label)
                .to_string();
            assert!(refused.contains(&refusal.to_string()), "{label}: {refused}");
            assert_eq!(cp.asked(), ["/v1/nonce"], "{label}");
        }
    }

    /// GPU evidence without an encryption key is refused before anything is
    /// sent, with the shared refusal's sentence (D13).
    #[tokio::test]
    async fn evidence_without_an_encryption_key_is_refused_before_anything_is_sent() {
        let case = accepted("blackwell_gb100_two_gpus");
        let cp = control_plane("200 OK", passed()).await;
        let client = AttestationClient::new(reqwest::Client::new(), &cp.url)
            .with_gpu_collector(Arc::new(Serving::fixture("blackwell_gb100_two_gpus")));
        let refused = client
            .attest(&composite_config(&cp, 2), case.enclave_id, &composite_engine(), None, None)
            .await
            .expect_err("no key")
            .to_string();
        assert!(
            refused.contains(&occam_shared::gpu_evidence::Refusal::KeyMissing.to_string()),
            "{refused}"
        );
        assert_eq!(cp.asked(), ["/v1/nonce"]);
    }

    /// With the collector that reads no GPU, a composite enclave sends its
    /// CPU half's quote: the composite type, no `co_attestation`, the CPU
    /// binding with its key (what an initramfs sends without a driver). The
    /// control plane answers it with a CPU-only result since B300-10
    /// (refused `gpu_evidence_missing` from B300-13 until then); the stub
    /// here passes it, so that the request itself is what this test holds.
    #[tokio::test]
    async fn without_nvml_a_composite_attests_as_its_cpu_half() {
        let case = accepted("blackwell_gb100_two_gpus");
        let cp = control_plane("200 OK", passed()).await;
        let client = AttestationClient::new(reqwest::Client::new(), &cp.url);
        client
            .attest(&composite_config(&cp, 2), case.enclave_id, &composite_engine(), Some(&case.pubkey), None)
            .await
            .expect("attested");
        let got = cp.body_of("/v1/attest").expect("a body");
        assert!(got.get("co_attestation").is_none(), "{got}");
        assert_eq!(got["tee_type"], "SEV_SNP_WITH_NVIDIA_GPU");
        let server_nonce = got["server_nonce"].as_str().expect("a nonce");
        let want = occam_shared::attest_binding::attest_user_data_with_key(
            server_nonce.as_bytes(),
            case.enclave_id,
            &case.pubkey,
        );
        assert_eq!(got["user_data"], serde_json::json!(want.to_vec()));
    }

    /// A CPU agent never asks the collector, and its body has no
    /// `co_attestation`.
    #[tokio::test]
    async fn a_cpu_agent_never_asks_the_collector() {
        let cp = control_plane("200 OK", passed()).await;
        let client = AttestationClient::new(reqwest::Client::new(), &cp.url)
            .with_gpu_collector(Arc::new(Panicking));
        let engine = crate::quote_engine::MockQuoteEngine::new(TeeType::SevSnp);
        client
            .attest(&crate::test_http::agent_config(&cp.url), Uuid::new_v4(), &engine, None, None)
            .await
            .expect("attested");
        let got = cp.body_of("/v1/attest").expect("a body");
        assert!(got.get("co_attestation").is_none(), "{got}");
        assert_eq!(got["tee_type"], "SEV_SNP");
    }

    /// A 503 is the control plane unavailable, at `/v1/attest` and at
    /// `/v1/nonce` (D7): `ControlPlaneUnreachable`, which the loop backs off
    /// on. Any other refusal is a refusal, its status named; a retired
    /// policy is still recorded.
    #[tokio::test]
    async fn a_503_is_unavailable_and_a_refusal_is_not() {
        use crate::test_http::service_body;
        use occam_shared::types::OccamErrorCode as Code;
        use occam_shared::AgentError;

        let cp = control_plane("503 Service Unavailable", service_body(Code::KmsUnavailable, "unavailable")).await;
        let client = AttestationClient::new(reqwest::Client::new(), &cp.url);
        let got = attest_once(&client, &cp).await.expect_err("unavailable");
        assert!(matches!(got, AgentError::ControlPlaneUnreachable), "{got}");

        let cp = crate::test_http::serve(vec![(
            "/v1/nonce",
            "503 Service Unavailable",
            service_body(Code::KmsUnavailable, "unavailable"),
        )])
        .await;
        let client = AttestationClient::new(reqwest::Client::new(), &cp.url);
        let got = attest_once(&client, &cp).await.expect_err("unavailable");
        assert!(matches!(got, AgentError::ControlPlaneUnreachable), "{got}");
        assert_eq!(cp.asked(), ["/v1/nonce"]);

        for (status, code) in [
            ("400 Bad Request", Code::ValidationFailed),
            ("403 Forbidden", Code::CertExpiredOrRevoked),
        ] {
            let cp = control_plane(status, service_body(code, "refused")).await;
            let client = AttestationClient::new(reqwest::Client::new(), &cp.url);
            let got = attest_once(&client, &cp).await.expect_err("refused");
            assert!(matches!(got, AgentError::BootstrapFailed { .. }), "{status}: {got}");
            assert!(got.to_string().contains(&status[..3]), "{status}: {got}");
            assert_eq!(client.policy_retired(), None);
        }

        let refusal = crate::test_http::attestation_retired_message();
        let cp = control_plane("403 Forbidden", service_body(Code::PolicyRetired, &refusal)).await;
        let client = AttestationClient::new(reqwest::Client::new(), &cp.url);
        attest_once(&client, &cp).await.expect_err("retired");
        assert_eq!(client.policy_retired().as_deref(), Some(refusal.as_str()));
    }

    /// A refusal's answer carries its code; an older control plane's answer
    /// has none; a code this agent does not know still parses (2026-10-07).
    #[test]
    fn a_refusal_answer_carries_its_code() {
        let answer = |fail_code: serde_json::Value| {
            let mut body = serde_json::json!({
                "success": false,
                "attestation_id": Uuid::nil(),
                "tcb_status": "UpToDate",
                "jwt": null,
                "ttl_secs": 3600,
            });
            if !fail_code.is_null() {
                body["fail_code"] = fail_code;
            }
            serde_json::from_value::<AttestResult>(body).map(|r| r.fail_code)
        };
        assert_eq!(
            answer(serde_json::json!("measurement_not_whitelisted")).expect("parses"),
            Some("measurement_not_whitelisted".to_owned())
        );
        assert_eq!(answer(serde_json::Value::Null).expect("an older answer parses"), None);
        assert_eq!(
            answer(serde_json::json!("a_code_from_tomorrow")).expect("an unknown code parses"),
            Some("a_code_from_tomorrow".to_owned())
        );
    }

    /// The journal names a code it knows, and never prints another.
    #[test]
    fn the_journal_names_a_known_code_and_never_prints_another() {
        assert_eq!(
            refusal_code(Some("measurement_not_whitelisted")),
            "measurement_not_whitelisted"
        );
        assert_eq!(refusal_code(Some("policy_set_rollback")), "policy_set_rollback");
        assert_eq!(refusal_code(None), "not given (a control plane from before F-CODES)");
        for text in ["a_code_from_tomorrow", "x\nINJECTED line", ""] {
            assert_eq!(refusal_code(Some(text)), "not one this agent knows", "{text:?}");
        }
    }

    /// What api-gw answers a passing attestation: `AttestResponse`'s fields.
    fn passed() -> String {
        serde_json::json!({
            "success": true,
            "attestation_id": Uuid::nil(),
            "tcb_status": "UpToDate",
            "jwt": "header.payload.signature",
            "ttl_secs": 3600,
        })
        .to_string()
    }

    /// Every vector of the shared fixture, through the real `attest` against
    /// a stub control plane (2026-10-06): a nonce outside the bound is
    /// refused with the shared sentence before this agent asks for a server
    /// nonce or takes a quote, and an accepted one is sent.
    #[tokio::test]
    async fn a_nonce_outside_the_shared_bound_is_refused_before_anything_is_asked() {
        let v = fixture();
        let vectors = v["vectors"].as_array().expect("vectors");
        assert!(vectors.len() >= 20, "the fixture holds its vectors");
        for case in vectors {
            let nonce = case["nonce"].as_str().expect("a nonce");
            let cp = control_plane("200 OK", passed()).await;
            let client = AttestationClient::new(reqwest::Client::new(), &cp.url);
            let engine = crate::quote_engine::MockQuoteEngine::new(TeeType::SevSnp);
            let config = crate::test_http::agent_config(&cp.url);
            let got = client
                .attest(&config, Uuid::new_v4(), &engine, None, Some(nonce))
                .await;
            if case["refusal"].is_null() {
                let result = got.unwrap_or_else(|e| panic!("{nonce:?} was refused: {e}"));
                assert!(result.success, "{nonce:?}");
                assert_eq!(cp.asked(), ["/v1/nonce", "/v1/attest"], "{nonce:?}");
            } else {
                let refused = got.expect_err("refused").to_string();
                assert!(refused.contains("11 to 86 characters"), "{refused}");
                assert!(cp.asked().is_empty(), "{nonce:?}: asked {:?}", cp.asked());
            }
        }
    }

    /// PQ-2 (2026-10-24): with an X-Wing key the request names both keys and
    /// the quote's `user_data` commits to their set
    /// (`attest_binding::committed_keys`), through the real
    /// `attest_with_keys`; without one the body names no X-Wing key and the
    /// binding is the P-256 key's, as before.
    #[tokio::test]
    async fn an_attestation_names_and_binds_the_x_wing_key() {
        let p256 = {
            use p256::elliptic_curve::sec1::ToSec1Point as _;
            p256::SecretKey::from_slice(&[0x21; 32])
                .expect("a scalar")
                .public_key()
                .to_sec1_point(false)
                .as_bytes()
                .to_vec()
        };
        let xwing = occam_shared::secret_wrap::XWingSecretKey::from_seed([0x22; 32]).public_key();
        let nonce = occam_shared::crypto::base64url_encode(&[7_u8; occam_shared::attest_binding::NONCE_LEN]);
        let engine = crate::quote_engine::MockQuoteEngine::new(TeeType::SevSnp);
        let enclave = Uuid::from_u128(0x77);
        for with_xwing in [true, false] {
            let cp = control_plane("200 OK", passed()).await;
            let client = AttestationClient::new(reqwest::Client::new(), &cp.url);
            let x = with_xwing.then_some(xwing.as_slice());
            client
                .attest_with_keys(
                    &crate::test_http::agent_config(&cp.url),
                    enclave,
                    &engine,
                    Some(&p256),
                    PqKeys { xwing: x, mlkem1024p384: None },
                    None,
                )
                .await
                .expect("passes");
            let body = cp.body_of("/v1/attest").expect("the body");
            let set = occam_shared::attest_binding::committed_keys(&p256, x, None);
            let want = occam_shared::attest_binding::attest_user_data_with_key(nonce.as_bytes(), enclave, &set);
            assert_eq!(body["user_data"], serde_json::json!(want.to_vec()), "with_xwing {with_xwing}");
            assert_eq!(
                body.get("encryption_pubkey_xwing").and_then(serde_json::Value::as_str),
                x.map(occam_shared::crypto::base64url_encode).as_deref(),
                "with_xwing {with_xwing}"
            );
        }
    }

    /// With an MLKEM1024-P384 key (2026-12-02, lot PQ-4-KEM) the quote
    /// commits to the set v2 of every key, and the body names the key.
    #[tokio::test]
    async fn an_attestation_names_and_binds_the_mlkem1024_p384_key() {
        let p256 = {
            use p256::elliptic_curve::sec1::ToSec1Point as _;
            p256::SecretKey::from_slice(&[0x21; 32])
                .expect("a scalar")
                .public_key()
                .to_sec1_point(false)
                .as_bytes()
                .to_vec()
        };
        let xwing = occam_shared::secret_wrap::XWingSecretKey::from_seed([0x22; 32]).public_key();
        let kem = occam_shared::secret_wrap::MlKem1024P384SecretKey::from_seed([0x23; 32]).public_key();
        let nonce = occam_shared::crypto::base64url_encode(&[7_u8; occam_shared::attest_binding::NONCE_LEN]);
        let engine = crate::quote_engine::MockQuoteEngine::new(TeeType::SevSnp);
        let enclave = Uuid::from_u128(0x78);
        let cp = control_plane("200 OK", passed()).await;
        let client = AttestationClient::new(reqwest::Client::new(), &cp.url);
        client
            .attest_with_keys(
                &crate::test_http::agent_config(&cp.url),
                enclave,
                &engine,
                Some(&p256),
                PqKeys { xwing: Some(&xwing), mlkem1024p384: Some(&kem) },
                None,
            )
            .await
            .expect("passes");
        let body = cp.body_of("/v1/attest").expect("the body");
        let set = occam_shared::attest_binding::committed_keys(&p256, Some(&xwing), Some(&kem));
        let want = occam_shared::attest_binding::attest_user_data_with_key(nonce.as_bytes(), enclave, &set);
        assert_eq!(body["user_data"], serde_json::json!(want.to_vec()));
        assert_eq!(
            body.get("encryption_pubkey_mlkem1024p384").and_then(serde_json::Value::as_str),
            Some(occam_shared::crypto::base64url_encode(&kem).as_str())
        );
    }

    /// A control plane that issues a nonce as api-gw does, then answers the
    /// attestation `status` with `body`.
    async fn control_plane(status: &'static str, body: String) -> crate::test_http::Stub {
        crate::test_http::serve(vec![
            ("/v1/nonce", "200 OK", crate::test_http::attestation_nonce()),
            ("/v1/attest", status, body),
        ])
        .await
    }

    /// One attestation against `cp`, as the heartbeat loop runs it.
    async fn attest_once(
        client: &AttestationClient,
        cp: &crate::test_http::Stub,
    ) -> Result<AttestResult, occam_shared::AgentError> {
        let engine = crate::quote_engine::MockQuoteEngine::new(TeeType::SevSnp);
        client
            .attest(&crate::test_http::agent_config(&cp.url), Uuid::new_v4(), &engine, None, None)
            .await
    }

    /// api-gw's answer to an attestation under a retired policy - `403`, its
    /// `ErrorResponse` with `OCCAM_ERR_017` and the refusal as `message`
    /// (A-017, 2026-10-05) - is recorded, through the real `attest` over a
    /// socket. No other refusal is, nor the code in a 5xx: the heartbeat loop
    /// retries those at its next cycle, as before.
    #[tokio::test]
    async fn an_attestation_refused_under_a_retired_policy_is_recorded_and_no_other_is() {
        use crate::test_http::{attestation_retired_message, service_body};
        use occam_shared::types::OccamErrorCode as Code;

        let refusal = attestation_retired_message();
        let cp = control_plane("403 Forbidden", service_body(Code::PolicyRetired, &refusal)).await;
        let client = AttestationClient::new(reqwest::Client::new(), &cp.url);
        assert_eq!(client.policy_retired(), None);
        attest_once(&client, &cp).await.expect_err("refused");
        assert_eq!(client.policy_retired().as_deref(), Some(refusal.as_str()));
        assert_eq!(cp.asked(), ["/v1/nonce", "/v1/attest"]);

        for (status, body) in [
            ("403 Forbidden", service_body(Code::CertExpiredOrRevoked, "Nonce is not usable")),
            (
                "400 Bad Request",
                service_body(Code::ValidationFailed, "tee_type is not the TEE type this enclave enrolled as"),
            ),
            ("404 Not Found", service_body(Code::EnclaveNotFound, "Enclave not found")),
            ("503 Service Unavailable", service_body(Code::PolicyRetired, &refusal)),
        ] {
            let cp = control_plane(status, body).await;
            let client = AttestationClient::new(reqwest::Client::new(), &cp.url);
            attest_once(&client, &cp).await.expect_err("refused");
            assert_eq!(client.policy_retired(), None, "{status} was made final");
        }
    }
}
