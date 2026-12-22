//! Periodic re-attestation heartbeat loop.
//!
//! This task runs for the lifetime of the agent and:
//! - Checks certificate expiry and triggers re-enrollment if needed
//! - Sends heartbeat requests to the Control Plane
//! - Sleeps for the interval dictated by the CP response
//! - Implements exponential backoff when the CP is unreachable
//! - Backs the periodic attestation off on its own when the control plane is
//!   unavailable to it - `/v1/attest` (or its `/v1/nonce`) answering `503`,
//!   or not answering (D7, B300-06): a first wait of at least two heartbeat
//!   intervals, doubling up to 300 s, while heartbeats go on at their pace
//!   so the enclave stays heard; reset by any outcome that is not
//!   "unavailable" - a success, a refusal, or a local failure (the GPU
//!   evidence collector or the quote failing). Only the periodic
//!   attestation backs off: a secret claim and the workload socket ask on
//!   demand, as before.
//! - After the first passing result whose attestation carried every
//!   declared GPU's evidence (B300-16b), once per process: sets the GPUs'
//!   ready state (AI-DRV-03), then claims the weights key, `<image id>-weights`
//!   (AI-REL-02), which `config` set aside from the claim at start. A failure
//!   is retried within a bound ([`AfterComposite`]): eight attempts at most,
//!   the first wait two heartbeat intervals, doubling up to 300 s - the
//!   numbers of the attestation's backoff, through the same
//!   [`AttestBackoff`], every failed attempt counted, a `503` included (the
//!   user's decision of 2026-10-14); then the weights stay locked until
//!   `systemctl restart occam-agent`, said by an ERROR line. Only this loop
//!   triggers it: the claim at start and the workload socket never do, and
//!   an attestation without GPU evidence (a collector that reads none) never
//!   does, so without a GPU the weights stay locked. The trigger reads what
//!   this agent sent and the result's pass, never the token's `gpu_claims`:
//!   sound because the control plane passes a composite attestation that
//!   carried GPU evidence only once NVIDIA (NRAS) verified every GPU of it;
//!   one without GPU evidence passes as a CPU-only result since B300-10
//!   (AI-EVD-06), which this trigger never counts, and the weights key is
//!   released only on GPU claims (release condition 13).
//!
//! - Once its certificate has expired (an outage longer than the
//!   certificate's life: the incident of 2026-12-21), sends no heartbeat, no
//!   attestation and no renewal over mTLS - the ingress refuses that
//!   certificate at the handshake, as a transport error and not as a 401, so
//!   until then the agent retried for ever and never restarted - and
//!   recovers by attestation on the public route instead
//!   ([`EnrollmentClient::recover`]), retried on the heartbeat's backoff while
//!   the control plane is unreachable or answers 5xx, 429 or a 4xx oCCAM did
//!   not write (an ingress without its routes yet). Refused (a 4xx carrying
//!   an oCCAM code), it stops: the process exits 1, systemd restarts it, and
//!   it enrols with its credential. The final exits (77, 79) are unchanged.
//!
//! SECURITY: The heartbeat carries the enclave status. If the CP responds
//! with `ok: false`, the agent stops processing workloads immediately.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use occam_shared::{EnclaveStatus, HeartbeatRequest, HeartbeatResponse};
use tokio::sync::watch;

use crate::bootstrap::attestation::AttestationClient;
use crate::bootstrap::cert_store::CertStore;
use crate::bootstrap::enrollment::EnrollmentClient;
use crate::config::AgentConfig;
use crate::quote_engine::QuoteEngine;

/// Maximum backoff interval when the CP is unreachable (5 minutes).
const MAX_BACKOFF_SECS: u64 = 300;

/// Initial backoff interval (2 seconds).
const INITIAL_BACKOFF_SECS: u64 = 2;

/// What a renewal attempt came to (`HeartbeatLoop::renew`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Renewal {
    /// A new certificate is in the store.
    Renewed,
    /// Refused or unanswered: retried at the next iteration.
    Failed,
    /// Refused for good: the policy governing this enclave is retired
    /// (`OCCAM_ERR_017`), this node is revoked (`OCCAM_ERR_010`, ISS-8,
    /// 2026-10-16), or - on a renewal that fell back to `/v1/enroll`
    /// (2026-10-05) - the enrolment credential was refused
    /// (`OCCAM_ERR_018`). The agent stops; `main` exits with the status of
    /// whichever it was (77, or 79 for the two others).
    Final,
}

/// What a recovery by attestation came to (`HeartbeatLoop::recover`,
/// 2026-12-21).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Recovery {
    /// A new certificate is in the store: the loop goes on.
    Recovered,
    /// The control plane unreachable, a 5xx, a 429 or a 4xx oCCAM did not
    /// write: retried on the heartbeat's backoff, the identity kept, nothing
    /// else sent meanwhile.
    Unavailable,
    /// Refused: the agent stops (exit 1, or 77 or 79 for the final codes
    /// `main` reads), and the restarted agent enrols with its credential.
    Stop,
}

/// What an attestation came to (`HeartbeatLoop::run_attestation`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Attestation {
    /// Passed, refused, or failed here before anything was sent (the GPU
    /// evidence collector, the quote): the loop goes on, attests again at
    /// its next heartbeat, and the backoff is reset.
    Continue,
    /// The control plane unavailable (`503`, or no answer): the loop goes on
    /// and attests again once [`AttestBackoff`] says so (D7, B300-06).
    Unavailable,
    /// Refused for good: the policy governing this enclave is retired
    /// (`OCCAM_ERR_017`, A-017, 2026-10-05). The agent stops; `main` exits 77.
    Final,
}

/// The pause actually slept after a heartbeat the control plane did not
/// answer (or refused with 401), from the backoff's current delay and a
/// draw `unit` in `[0, 1)` (Q-JITTER, 2026-11-13): equal jitter, a wait
/// between half the delay and the whole of it, never 0.
///
/// The delay itself still doubles exactly (2, 4 ... 300 s); only the sleep
/// is spread. Until that day every agent of a fleet cut off by one outage
/// slept the same 2, 4, 8 ... seconds and came back in the same second,
/// as one burst on a control plane just restarted. The attestation backoff
/// (D7, [`AttestBackoff`]) is asked only at a heartbeat, so it is spread
/// with it, its own cadence unchanged. Pure: `run` draws `unit`.
fn jittered_backoff_secs(delay_secs: u64, unit: f64) -> u64 {
    let half = delay_secs / 2;
    let spread = delay_secs - half;
    // `spread` is at most MAX_BACKOFF_SECS: exact in an f64, and `unit`
    // clamped below 1 keeps the product below it.
    #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation, clippy::cast_sign_loss, reason = "a delay of at most a few hundred seconds, a draw clamped to [0, 1)")]
    let extra = (spread as f64 * unit.clamp(0.0, 0.999_999)) as u64;
    (half + extra).max(1)
}

/// When the periodic attestation is next due, after the control plane said
/// it was unavailable (D7, AI-VER-04, B300-06).
///
/// A `503` from `/v1/attest` - its database unreachable (H4), NRAS
/// unreachable with B300-13 - backs the attestation off as an unreachable
/// control plane backs the heartbeat off, doubling up to [`MAX_BACKOFF_SECS`],
/// with one difference: the first wait is never shorter than two heartbeat
/// intervals. The loop asks [`AttestBackoff::due`] only at a heartbeat, so a
/// wait shorter than the heartbeat's own interval changes nothing: with the
/// heartbeat's 2, 4, 8, 16 and 32 s and the control plane's 60 s heartbeat
/// (`next_attest_in_secs`), the first six `503`s were each followed by an
/// attestation one minute later, the pace without any backoff. So the waits
/// are, at a 60 s heartbeat, 120, 240, then 300 s: attestations at 0, 120,
/// 360, 660, 960 s ... after the first `503`, one every five minutes once
/// the cap is reached; at a 1 s heartbeat (the tests), 2, 4, 8 ... 300 s.
/// Until B300-06 the agent attested again at every heartbeat, once a minute
/// per enclave, whatever the control plane said. Pure: the caller hands in
/// the instant and the heartbeat interval in force.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AttestBackoff {
    /// The wait after the next `503`.
    next_delay_secs: u64,
    /// No attestation before this instant; `None` when one is due.
    not_before: Option<std::time::Instant>,
}

impl AttestBackoff {
    /// Due at once, the first wait [`INITIAL_BACKOFF_SECS`].
    const fn new() -> Self {
        Self {
            next_delay_secs: INITIAL_BACKOFF_SECS,
            not_before: None,
        }
    }

    /// Whether an attestation is due at `now`.
    fn due(&self, now: std::time::Instant) -> bool {
        self.not_before.is_none_or(|t| now >= t)
    }

    /// The control plane was unavailable at `now`, the heartbeat coming
    /// every `heartbeat_secs`: wait the current delay, but at least two
    /// heartbeats (a wait of one would be due at the very next heartbeat),
    /// at most [`MAX_BACKOFF_SECS`]; the next delay is twice that wait, up to
    /// the same cap.
    fn unavailable(&mut self, now: std::time::Instant, heartbeat_secs: u64) {
        let floor = heartbeat_secs.saturating_mul(2);
        let wait = self.next_delay_secs.max(floor).min(MAX_BACKOFF_SECS);
        self.not_before = Some(now + Duration::from_secs(wait));
        self.next_delay_secs = wait.saturating_mul(2).min(MAX_BACKOFF_SECS);
    }

    /// What the attestation the loop just ran came to, at `now`, the
    /// heartbeat coming every `heartbeat_secs`: the one place the loop's
    /// choice is made, so that the loop makes one call and a test of this
    /// function holds the choice. Unavailable, it waits (see
    /// [`AttestBackoff::unavailable`]); anything else - passed, refused,
    /// failed here before anything was sent, refused for good - makes it due
    /// at once again with the first wait reset, so that the next outage
    /// starts at two heartbeats, not at the last outage's delay.
    fn record(&mut self, outcome: Attestation, now: std::time::Instant, heartbeat_secs: u64) {
        match outcome {
            Attestation::Unavailable => self.unavailable(now, heartbeat_secs),
            Attestation::Continue | Attestation::Final => *self = Self::new(),
        }
    }
}

/// The most attempts at what follows the first passing composite result -
/// the GPUs' ready state, then the weights key (B300-16b, AI-REL-02): the
/// user's decision of 2026-10-14. At the 60 s heartbeat, attempts at 0, 120,
/// 360, 660, 960, 1260, 1560 and 1860 s, about 31 minutes; then the weights
/// stay locked until the agent restarts.
const MAX_AFTER_COMPOSITE_ATTEMPTS: u32 = 8;

/// Where the weights key stands (B300-16b).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WeightsKey {
    /// No weights key configured (`AgentConfig::weights_secret` is `None`):
    /// only the ready state is set.
    NotConfigured,
    /// To be claimed once the ready state is set.
    Pending,
    /// Claimed and written: never claimed again by this process.
    Written,
}

/// What follows the first passing result whose attestation carried every
/// declared GPU's evidence (B300-16b): the GPUs' ready state set (AI-DRV-03),
/// then the weights key claimed (AI-REL-02), each once per process, retried
/// within [`MAX_AFTER_COMPOSITE_ATTEMPTS`] on the schedule of the
/// attestation's own backoff ([`AttestBackoff::unavailable`]: two heartbeat
/// intervals at least, doubling up to [`MAX_BACKOFF_SECS`]). Pure, like
/// [`AttestBackoff`]: the caller hands in the instant and the heartbeat
/// interval in force.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AfterComposite {
    /// A passing composite result was seen.
    started: bool,
    /// The ready state is set.
    ready_set: bool,
    /// The weights key.
    weights: WeightsKey,
    /// Failed attempts so far.
    failures: u32,
    /// When the next attempt is due.
    schedule: AttestBackoff,
}

impl AfterComposite {
    /// Nothing due before a passing composite result; a weights key to claim
    /// when `weights_configured`.
    const fn new(weights_configured: bool) -> Self {
        Self {
            started: false,
            ready_set: false,
            weights: if weights_configured { WeightsKey::Pending } else { WeightsKey::NotConfigured },
            failures: 0,
            schedule: AttestBackoff::new(),
        }
    }

    /// A passing result whose attestation carried the GPUs' evidence was
    /// seen. Idempotent: a second one changes nothing.
    const fn first_composite_pass(&mut self) {
        self.started = true;
    }

    /// The ready state is set and no weights key is left to claim.
    const fn done(&self) -> bool {
        self.ready_set && !matches!(self.weights, WeightsKey::Pending)
    }

    /// The attempts are spent and something is left undone: the weights
    /// stay locked until the agent restarts.
    const fn gave_up(&self) -> bool {
        !self.done() && self.failures >= MAX_AFTER_COMPOSITE_ATTEMPTS
    }

    /// Whether an attempt is due at `now`.
    fn due(&self, now: std::time::Instant) -> bool {
        self.started && !self.done() && !self.gave_up() && self.schedule.due(now)
    }

    /// Whether the ready state is still to set.
    const fn needs_ready(&self) -> bool {
        !self.ready_set
    }

    /// Whether the weights key is still to claim.
    const fn needs_weights(&self) -> bool {
        matches!(self.weights, WeightsKey::Pending)
    }

    /// What an attempt came to at `now`: the ready state set, the weights
    /// key written. Anything left undone counts one failure and waits as
    /// the attestation's backoff waits, until the attempts are spent.
    fn record(&mut self, ready_set: bool, weights_written: bool, now: std::time::Instant, heartbeat_secs: u64) {
        if ready_set {
            self.ready_set = true;
        }
        if weights_written && self.needs_weights() {
            self.weights = WeightsKey::Written;
        }
        if self.done() {
            return;
        }
        self.failures = self.failures.saturating_add(1);
        if self.failures < MAX_AFTER_COMPOSITE_ATTEMPTS {
            self.schedule.unavailable(now, heartbeat_secs);
        }
    }
}

/// The refreshes of the inference gateway's API key list
/// (`<image id>-ci-api-keys`) that failed in a row before it is removed
/// (S-LOW1212, X-41e35486db, the core security audit of 2026-12-12; the
/// user's decision of 2026-12-13): two, so the list a refresh could not
/// claim again stays in force at most two intervals.
const MAX_FAILED_API_KEY_LIST_REFRESHES: u32 = 2;

/// The consecutive failed refreshes of each API key list of
/// `OCCAM_REFRESH_SECRETS`, by path (S-LOW1212, X-41e35486db).
///
/// A failed refresh keeps the previous file in place, which is right for a
/// join or network secret a reader is using; for the API key list it meant
/// that a key the tenant removed stayed valid at the gateway, with no time
/// limit, for as long as the refresh failed (the host dropping the agent's
/// traffic, the release refused, the secret deleted). Now, after
/// [`MAX_FAILED_API_KEY_LIST_REFRESHES`] failures in a row, the list is
/// removed: `occam-ci-api-keys.path` sees it and removes the gateway's copy,
/// and the gateway answers every request `503 api_keys_unavailable` until a
/// refresh succeeds and writes the list again. Any other secret keeps its
/// file. Pure: the caller removes the files it is handed.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct ApiKeyListBound {
    /// Failed refreshes in a row, per list path; absent is none.
    failures: std::collections::BTreeMap<String, u32>,
}

impl ApiKeyListBound {
    /// Whether the secret stored as `name` is an inference gateway's API
    /// key list, read by the one parser of stored names.
    fn is_api_key_list(name: &str) -> bool {
        matches!(
            occam_shared::k8s_secret_signature::Kind::of_stored_name(name),
            Some((_, occam_shared::k8s_secret_signature::Kind::CiApiKeys))
        )
    }

    /// One refresh of `refreshed` (the `(name, path)` pairs claimed again)
    /// came to `failed_paths`: the API key lists to remove now, each one
    /// whose refresh failed [`MAX_FAILED_API_KEY_LIST_REFRESHES`] times in a
    /// row or more (removed again while it keeps failing: a no-op once
    /// gone). A list claimed again starts its count over.
    fn record(&mut self, refreshed: &[(String, String)], failed_paths: &[String]) -> Vec<String> {
        let mut remove = Vec::new();
        for (name, path) in refreshed.iter().filter(|(name, _)| Self::is_api_key_list(name)) {
            if failed_paths.iter().any(|p| p == path) {
                let count = self.failures.entry(path.clone()).or_insert(0);
                *count = count.saturating_add(1);
                if *count >= MAX_FAILED_API_KEY_LIST_REFRESHES {
                    tracing::error!(
                        secret = %name,
                        path = %path,
                        failed_refreshes = *count,
                        "the API key list could not be claimed again {MAX_FAILED_API_KEY_LIST_REFRESHES} times in a row: \
                         removed, the gateway refuses every request (503) until a refresh succeeds (S-LOW1212)"
                    );
                    remove.push(path.clone());
                }
            } else {
                self.failures.remove(path);
            }
        }
        remove
    }
}

/// Remove the API key list at `path`, as [`ApiKeyListBound::record`] says:
/// a list already gone is no error.
fn remove_api_key_list(path: &str) {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::error!(path = %path, error = %e, "the API key list could not be removed"),
    }
}

/// When the secrets of `OCCAM_REFRESH_SECRETS` are claimed again (K8S-2,
/// K8S-JOIN-04): every `every`, the first one `every` after the loop starts
/// (the claim at start has just written them), never when none is
/// configured. An attempt, passed or failed, schedules the next one an
/// interval later: no retry sooner, each claim being an attestation and a
/// release entry and receipt per secret. Pure, like [`AttestBackoff`]: the
/// caller hands in the instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SecretRefresh {
    /// When the next claim is due; `None` when none ever is.
    next: Option<std::time::Instant>,
    /// The interval (`OCCAM_SECRET_REFRESH_SECS`).
    every: Duration,
}

impl SecretRefresh {
    /// A refresh every `secs` seconds from `now`, when `enabled`.
    fn new(secs: u64, now: std::time::Instant, enabled: bool) -> Self {
        let every = Duration::from_secs(secs);
        Self { next: if enabled { now.checked_add(every) } else { None }, every }
    }

    /// Whether a claim is due at `now`.
    fn due(&self, now: std::time::Instant) -> bool {
        self.next.is_some_and(|at| now >= at)
    }

    /// An attempt was made at `now`, whatever it came to: the next one an
    /// interval later.
    fn record(&mut self, now: std::time::Instant) {
        if self.next.is_some() {
            self.next = now.checked_add(self.every);
        }
    }
}

/// Heartbeat loop task.
///
/// Runs as a long-lived tokio task, periodically contacting the CP.
pub struct HeartbeatLoop {
    /// Agent configuration.
    config: Arc<AgentConfig>,
    /// Certificate store (shared with enrollment).
    cert_store: Arc<CertStore>,
    /// Enrollment client for re-enrollment.
    enrollment_client: Arc<EnrollmentClient>,
    /// Quote engine for re-attestation.
    quote_engine: Arc<dyn QuoteEngine>,
    /// Attestation client for periodic quote submission.
    attestation_client: Arc<AttestationClient>,
    /// HTTP client for heartbeat requests (uses mTLS).
    http_client: reqwest::Client,
    /// Shutdown signal receiver.
    shutdown_rx: watch::Receiver<bool>,
    /// Signals the whole process to stop.
    ///
    /// The heartbeat loop is the only task that can discover the agent has
    /// no business running any more - a rejected heartbeat means the control
    /// plane has revoked it. Breaking out of the loop was not enough: the
    /// process stayed alive in `wait_for_shutdown`, with no identity and no
    /// heartbeat, and `Restart=on-failure` never fired because nothing ever
    /// failed. A zombie that answers its liveness probe is worse than a
    /// crash.
    shutdown_tx: watch::Sender<bool>,
    /// Whether the last periodic attestation passed carrying the GPUs'
    /// evidence (B300-16b): set by `run_attestation`, read and cleared by
    /// `run` to start [`AfterComposite`].
    composite_passed: AtomicBool,
    /// The ready state and the weights key after the first passing
    /// composite result (B300-16b).
    after_composite: AfterComposite,
    /// The secrets claimed again while the agent runs (K8S-2).
    secret_refresh: SecretRefresh,
    /// The API key lists' failed refreshes in a row (S-LOW1212).
    api_key_lists: ApiKeyListBound,
}

impl HeartbeatLoop {
    /// Create a new heartbeat loop.
    #[must_use]
    // Eight arguments against clippy's seven, and the eighth is the one that
    // stopped the zombie: without a way to bring the process down, this loop
    // could discover the agent was revoked and do nothing about it. Grouping
    // them into a params struct would add a type built at the single call site
    // and destructured immediately here.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: Arc<AgentConfig>,
        cert_store: Arc<CertStore>,
        enrollment_client: Arc<EnrollmentClient>,
        quote_engine: Arc<dyn QuoteEngine>,
        attestation_client: Arc<AttestationClient>,
        http_client: reqwest::Client,
        shutdown_rx: watch::Receiver<bool>,
        shutdown_tx: watch::Sender<bool>,
    ) -> Self {
        let config_has_weights = config.weights_secret.is_some();
        let secret_refresh = SecretRefresh::new(
            config.secret_refresh_secs,
            std::time::Instant::now(),
            !config.refresh_secrets.is_empty(),
        );
        Self {
            config,
            cert_store,
            enrollment_client,
            quote_engine,
            attestation_client,
            http_client,
            shutdown_rx,
            shutdown_tx,
            composite_passed: AtomicBool::new(false),
            after_composite: AfterComposite::new(config_has_weights),
            secret_refresh,
            api_key_lists: ApiKeyListBound::default(),
        }
    }

    /// Run the heartbeat loop until shutdown.
    ///
    /// This method does not return under normal operation. It exits when
    /// the shutdown signal is received.
    pub async fn run(&mut self) {
        let mut interval_secs = self.config.heartbeat_interval_secs;
        let mut backoff_secs = INITIAL_BACKOFF_SECS;
        let mut refused_in_a_row: u32 = 0;
        // When the current run of 401s began: the identity is declared gone
        // only after REFUSAL_WINDOW of them, not after three in six seconds.
        let mut refused_since: Option<std::time::Instant> = None;
        // The periodic attestation's own backoff on a 503 (D7, B300-06).
        let mut attest_backoff = AttestBackoff::new();

        tracing::info!(
            initial_interval_secs = interval_secs,
            "Heartbeat loop started"
        );

        loop {
            // Check for shutdown.
            if *self.shutdown_rx.borrow() {
                tracing::info!("Heartbeat loop received shutdown signal");
                break;
            }

            // Step 0 (2026-12-21): the certificate has expired. Nothing goes
            // over mTLS any more - no renewal, no heartbeat, no attestation:
            // the ingress refuses the certificate at the handshake, which
            // reads as unreachable, so `identity_lost` never fired and the
            // agent retried the mTLS renewal for ever. The recovery by
            // attestation goes over the public route instead. Recovered, the
            // heartbeat below resets the refusal counters on its success.
            match self.after_expiry(&mut backoff_secs).await {
                Some(Recovery::Unavailable) => continue,
                Some(Recovery::Stop) => break,
                Some(Recovery::Recovered) | None => {}
            }

            // Step 1: Check certificate expiry. A renewal refused for good -
            // a retired policy, a refused credential - ends the agent
            // (2026-10-05); see `renew`.
            if self.cert_store.needs_renewal().await && self.renew().await == Renewal::Final {
                self.cert_store.clear().await;
                // Bring the process down, do not merely leave the loop.
                let _ = self.shutdown_tx.send(true);
                break;
            }

            // Step 2: Send heartbeat.
            match self.send_heartbeat().await {
                Ok(response) => {
                    backoff_secs = INITIAL_BACKOFF_SECS; // Reset backoff on success.
                    refused_in_a_row = 0;
                    refused_since = None;
                    // The certificate presented was accepted, so it is not
                    // superseded: a renewal whose answer was lost issued
                    // nothing (2026-10-05).
                    self.enrollment_client.settle_on_accepted_certificate();
                    if response.ok {
                        // CP accepted the heartbeat - use the suggested interval.
                        interval_secs = u64::from(response.next_attest_in_secs);
                        tracing::debug!(next_in_secs = interval_secs, "Heartbeat accepted");

                        // Step 2b: Submit fresh attestation quote to the CP.
                        // Refused under a retired policy, the agent stops at
                        // once, not at its renewal (A-017); see `run_attestation`.
                        // Unavailable (503), it backs off on its own (D7,
                        // B300-06): the heartbeats go on meanwhile.
                        if attest_backoff.due(std::time::Instant::now()) {
                            let outcome = self.run_attestation().await;
                            let now = std::time::Instant::now();
                            attest_backoff.record(outcome, now, interval_secs);
                            if outcome == Attestation::Final {
                                self.cert_store.clear().await;
                                let _ = self.shutdown_tx.send(true);
                                break;
                            }
                        }

                        // Step 2c (B300-16b): after the first passing result
                        // that carried the GPUs' evidence, the ready state,
                        // then the weights key, within their bound. Refused
                        // under a retired policy, the agent stops.
                        // Step 2d (K8S-2): the refreshed secrets, see
                        // `refresh_secrets`; not reached once 2c stops.
                        if self.after_composite(interval_secs).await || self.refresh_secrets().await {
                            break;
                        }
                    } else {
                        // CP rejected the heartbeat - stop processing.
                        tracing::error!(
                            "Heartbeat rejected by CP - the agent has been revoked, stopping"
                        );
                        self.cert_store.clear().await;
                        // Bring the process down, do not merely leave the loop.
                        let _ = self.shutdown_tx.send(true);
                        break;
                    }
                }
                Err(occam_shared::AgentError::CredentialRefused) => {
                    // The gateway refuses a revoked enclave's certificate with
                    // 401 before the heartbeat handler can answer `ok: false`,
                    // so a revocation this agent did not hear on its stream
                    // arrived here, was taken for an outage, and the agent
                    // backed off for ever with its identity in memory
                    // (2026-09-27). Refused several times in a row, the
                    // identity is gone: clear it and bring the process down.
                    refused_in_a_row += 1;
                    let since = *refused_since.get_or_insert_with(std::time::Instant::now);
                    // A renewal whose answer was lost may have superseded
                    // the certificate presented here (2026-10-05): its 401s
                    // are that, not a lost identity, while the certificate
                    // is within its validity. The renewal is retried at the
                    // top of the next iteration, with the same keys.
                    let renewal_in_doubt = self.enrollment_client.renewal_in_doubt()
                        && self.cert_store.has_valid_identity().await;
                    if renewal_in_doubt {
                        tracing::warn!(
                            refused_in_a_row,
                            "heartbeat refused (401) after a renewal whose answer was lost - retrying the renewal, not stopping"
                        );
                    }
                    if stop_on_refusals(refused_in_a_row, since.elapsed(), renewal_in_doubt) {
                        tracing::error!(
                            refused_in_a_row,
                            "the control plane keeps refusing this agent's certificate - \
                             revoked or unknown; clearing the identity and stopping"
                        );
                        self.cert_store.clear().await;
                        let _ = self.shutdown_tx.send(true);
                        break;
                    }
                    interval_secs = jittered_backoff_secs(backoff_secs, rand::random::<f64>());
                    tracing::warn!(refused_in_a_row, backoff_secs, sleep_secs = interval_secs, "heartbeat refused (401)");
                    backoff_secs = (backoff_secs * 2).min(MAX_BACKOFF_SECS);
                }
                Err(e) => {
                    refused_in_a_row = 0;
                    refused_since = None;
                    // CP unreachable - exponential backoff.
                    tracing::warn!(
                        error = %e,
                        backoff_secs,
                        "Control Plane unreachable - backing off"
                    );
                    interval_secs = jittered_backoff_secs(backoff_secs, rand::random::<f64>());
                    backoff_secs = (backoff_secs * 2).min(MAX_BACKOFF_SECS);
                }
            }

            // Step 3: Sleep for the determined interval (or until shutdown).
            if self.sleep_or_stop(interval_secs).await {
                break;
            }
        }

        tracing::info!("Heartbeat loop exiting");
    }

    /// Step 0 of the loop (2026-12-21): `None` while the certificate is
    /// current; once it has expired, the recovery's outcome, with what it
    /// implies done here. Recovered: the backoff reset. Unavailable: the
    /// jittered backoff slept (or the shutdown heard, then `Stop`). Stop: the
    /// identity cleared and the process told to stop.
    async fn after_expiry(&mut self, backoff_secs: &mut u64) -> Option<Recovery> {
        if !self.cert_store.holds_expired_identity().await {
            return None;
        }
        match self.recover().await {
            Recovery::Recovered => {
                *backoff_secs = INITIAL_BACKOFF_SECS;
                Some(Recovery::Recovered)
            }
            Recovery::Unavailable => {
                let pause = jittered_backoff_secs(*backoff_secs, rand::random::<f64>());
                *backoff_secs = (*backoff_secs * 2).min(MAX_BACKOFF_SECS);
                if self.sleep_or_stop(pause).await {
                    return Some(Recovery::Stop);
                }
                Some(Recovery::Unavailable)
            }
            Recovery::Stop => {
                self.cert_store.clear().await;
                let _ = self.shutdown_tx.send(true);
                Some(Recovery::Stop)
            }
        }
    }

    /// Sleep `secs`, or until the shutdown signal: whether it came.
    async fn sleep_or_stop(&mut self, secs: u64) -> bool {
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(secs)) => false,
            _ = self.shutdown_rx.changed() => {
                tracing::info!("Heartbeat loop interrupted by shutdown signal");
                true
            }
        }
    }

    /// Recover the identity by attestation once the certificate has expired
    /// (2026-12-21): `POST /v1/enroll` on the public route, the expired
    /// certificate and the proof of its key instead of the credential
    /// ([`EnrollmentClient::recover`]).
    ///
    /// Recovered, the new identity is in the store and the loop goes on, no
    /// restart. Unreachable, a 5xx, a 429 or a 4xx oCCAM did not write: tried
    /// again on the backoff. Refused under a retired policy or as a revoked
    /// node: stop, `main` exiting 77 or 79 as for a renewal. Any other
    /// refusal oCCAM wrote: stop, exit 1, and the restarted agent enrols with
    /// its credential (the way back the incident lacked when the credential
    /// itself was valid).
    async fn recover(&self) -> Recovery {
        tracing::warn!(
            "The certificate has expired: recovering by attestation over the public route \
             (POST /v1/enroll), not over mTLS"
        );
        match self
            .enrollment_client
            .recover(&self.config, self.quote_engine.as_ref(), &self.cert_store)
            .await
        {
            Ok((enclave_id, tenant_id)) => {
                tracing::info!(
                    enclave_id = %enclave_id,
                    tenant_id = %tenant_id,
                    "recovered by attestation"
                );
                Recovery::Recovered
            }
            Err(e) => {
                if let Some(refusal) = self.enrollment_client.policy_retired() {
                    tracing::error!(error = %e, refusal = %refusal, "The recovery was refused: the policy that governs this enclave is retired. Stopping, not to be restarted.");
                    return Recovery::Stop;
                }
                if let Some(answer) = self.enrollment_client.node_revoked() {
                    tracing::error!(error = %e, answer = %answer, "The recovery was refused: this node was revoked (OCCAM_ERR_010). Stopping, not to be restarted.");
                    return Recovery::Stop;
                }
                if self.enrollment_client.failure_is_transient() {
                    tracing::warn!(error = %e, "The recovery did not reach a decision (unreachable, 5xx, 429 or a 4xx oCCAM did not write): retrying on the backoff");
                    return Recovery::Unavailable;
                }
                tracing::error!(
                    error = %e,
                    "The control plane refused the recovery by attestation: stopping, so that the \
                     agent restarts and enrols with its enrolment credential"
                );
                Recovery::Stop
            }
        }
    }

    /// Renew the certificate before it expires.
    ///
    /// A failure is retried at the next iteration and the heartbeat goes on
    /// with the current certificate - except a refusal under a retired
    /// policy (403 `OCCAM_ERR_017`, 2026-10-05), which no retry changes:
    /// until then the agent asked again at every heartbeat until its
    /// certificate expired, then took the 401s for a lost identity, and
    /// systemd restarted it into a refused enrolment every `RestartSec`.
    /// The caller stops the agent, which then exits
    /// `POLICY_RETIRED_EXIT_CODE` and is not restarted: enrollment-svc finds
    /// the enclave by its node, so a restarted agent would be refused the
    /// same way. A refusal of this node as revoked (403 `OCCAM_ERR_010`,
    /// ISS-8, 2026-10-16) and of the credential on a fallback
    /// (`OCCAM_ERR_018`) are final the same way, the agent then exiting
    /// `CREDENTIAL_REFUSED_EXIT_CODE`. Only these codes are final; every
    /// other refusal, and the 401 window of `identity_lost`, are unchanged.
    ///
    /// Over mTLS since 2026-10-05: `POST /v1/enroll/renew` with
    /// `http_client`, the client that presents the certificate being renewed -
    /// the renewal's authentication, so no credential is sent - falling
    /// back to `/v1/enroll` on a control plane that does not serve it.
    async fn renew(&self) -> Renewal {
        tracing::warn!("Certificate expiring soon - renewing over mTLS");
        match self
            .enrollment_client
            .renew(
                &self.config,
                self.quote_engine.as_ref(),
                &self.cert_store,
                &self.http_client,
            )
            .await
        {
            Ok((enclave_id, tenant_id)) => {
                // `enroll` stored the new identity, and the mTLS clients
                // present whatever the cert store holds at each handshake
                // (`cert_store::IdentityResolver`): nothing to rebuild,
                // nothing to restart. This loop used to restart the process
                // here, because reqwest froze the identity it was built
                // with; the restarted process, its identity in memory only,
                // then enrolled again, and every renewal issued two
                // certificates.
                tracing::info!(
                    enclave_id = %enclave_id,
                    tenant_id = %tenant_id,
                    "Certificate renewed in place - the next connection presents it"
                );
                Renewal::Renewed
            }
            Err(e) => {
                if let Some(refusal) = self.enrollment_client.policy_retired() {
                    tracing::error!(
                        error = %e,
                        refusal = %refusal,
                        "The policy that governs this enclave is retired: the control plane \
                         renews, attests and releases nothing under it, and a retirement is \
                         never undone. Clearing the identity and stopping, not to be \
                         restarted: attach another policy to this enclave, then restart \
                         the agent."
                    );
                    return Renewal::Final;
                }
                if let Some(refusal) = self.enrollment_client.credential_refused() {
                    tracing::error!(
                        error = %e,
                        refusal = %refusal,
                        "The renewal fell back to POST /v1/enroll and the control plane refused \
                         this guest's enrolment credential: absent, unknown, revoked, expired, \
                         out of scope or exhausted. Stopping, not to be restarted: give the \
                         guest a valid credential (OCCAM_ENROLMENT_CREDENTIAL_FILE), then \
                         restart the agent."
                    );
                    return Renewal::Final;
                }
                if let Some(refusal) = self.enrollment_client.node_revoked() {
                    tracing::error!(
                        error = %e,
                        refusal = "enclave_revoked",
                        answer = %refusal,
                        "The renewal was refused: this node was revoked (OCCAM_ERR_010), and a \
                         revoked node stays refused. Clearing the identity and stopping, not to \
                         be restarted: an administrator reinstates the node, then restart the \
                         agent; or enrol it as a new node with a valid enrolment credential."
                    );
                    return Renewal::Final;
                }
                tracing::error!(error = %e, "Re-enrollment failed");
                // Fall through to heartbeat - the CP will notice the stale cert.
                Renewal::Failed
            }
        }
    }

    /// Step 2c of the loop (B300-16b): starts [`AfterComposite`] at the first
    /// passing result that carried the GPUs' evidence, and makes an attempt
    /// when one is due. Whether the agent stops: an attestation of the claim
    /// refused under a retired policy, the identity then cleared and the
    /// process told to stop, as the periodic attestation's refusal does.
    async fn after_composite(&mut self, heartbeat_secs: u64) -> bool {
        if self.composite_passed.swap(false, Ordering::SeqCst) {
            self.after_composite.first_composite_pass();
        }
        if !self.after_composite.due(std::time::Instant::now()) {
            return false;
        }
        let mut after = self.after_composite;
        let stops = self.after_composite_step(&mut after, heartbeat_secs).await == Attestation::Final;
        self.after_composite = after;
        if stops {
            self.cert_store.clear().await;
            let _ = self.shutdown_tx.send(true);
            return true;
        }
        false
    }

    /// One attempt at what follows the first passing composite result
    /// (B300-16b): the ready state, when it is not set yet (AI-DRV-03), then,
    /// once it is, the weights key (AI-REL-02), claimed by the function the
    /// claim at start uses, with its own fresh attestation. Recorded in
    /// `after`; [`Attestation::Final`] when an attestation of the claim was
    /// refused under a retired policy, which stops the agent as the periodic
    /// attestation's would.
    async fn after_composite_step(&self, after: &mut AfterComposite, heartbeat_secs: u64) -> Attestation {
        let ready_set = if after.needs_ready() {
            match self.attestation_client.set_gpus_ready().await {
                Ok(state) => {
                    tracing::info!(
                        before = state.before,
                        after = state.after,
                        "The GPUs' ready state is set after a passing composite result: \
                         they accept work (AI-DRV-03)"
                    );
                    true
                }
                Err(e) => {
                    tracing::error!(error = %e, "The GPUs' ready state was not set");
                    false
                }
            }
        } else {
            true
        };
        let mut weights_written = false;
        if ready_set && after.needs_weights() {
            if let Some(weights) = &self.config.weights_secret {
                weights_written = crate::claim_configured_secrets(
                    &self.config,
                    std::slice::from_ref(weights),
                    &self.cert_store,
                    &self.attestation_client,
                    self.quote_engine.as_ref(),
                    &self.http_client,
                )
                .await;
            }
        }
        after.record(ready_set, weights_written, std::time::Instant::now(), heartbeat_secs);
        if after.gave_up() {
            tracing::error!(
                attempts = after.failures,
                weights_key = self.config.weights_secret.as_ref().map_or("none", |(name, _)| name.as_str()),
                "The GPUs' ready state or the weights key failed {MAX_AFTER_COMPOSITE_ATTEMPTS} times \
                 after the first passing composite result: the weights stay locked until \
                 `systemctl restart occam-agent` (AI-REL-02)"
            );
        } else if !after.done() {
            tracing::warn!(
                attempts = after.failures,
                "The ready state or the weights key after a passing composite result failed: \
                 retried within its bound"
            );
        }
        if self.attestation_client.policy_retired().is_some() {
            return Attestation::Final;
        }
        Attestation::Continue
    }

    /// Step 2d of the loop (K8S-2, K8S-JOIN-04): claims the secrets of
    /// `OCCAM_REFRESH_SECRETS` again when [`SecretRefresh`] says so, with the
    /// claim at start's loop, each file replaced only when its bytes changed
    /// and kept when its claim fails, except an inference gateway's API key
    /// list, removed at its second failed refresh in a row
    /// ([`ApiKeyListBound`], S-LOW1212). Whether the agent stops: an
    /// attestation of the claim refused under a retired policy, the identity
    /// then cleared and the process told to stop, as the weights claim's
    /// refusal does (the agent then exits 77).
    async fn refresh_secrets(&mut self) -> bool {
        if !self.secret_refresh.due(std::time::Instant::now()) {
            return false;
        }
        let outcome = crate::refresh_configured_secrets(
            &self.config,
            &self.config.refresh_secrets,
            &self.cert_store,
            &self.attestation_client,
            self.quote_engine.as_ref(),
            &self.http_client,
        )
        .await;
        self.secret_refresh.record(std::time::Instant::now());
        // S-LOW1212: an API key list not claimed again twice in a row is
        // removed, the gateway then failing closed.
        for path in self.api_key_lists.record(&self.config.refresh_secrets, &outcome.failed_paths) {
            remove_api_key_list(&path);
        }
        if outcome.failed > 0 {
            tracing::warn!(
                failed = outcome.failed,
                written = outcome.written,
                unchanged = outcome.unchanged,
                next_in_secs = self.secret_refresh.every.as_secs(),
                "secret refresh: a secret was not claimed again - its previous file kept, claimed again \
                 at the next refresh"
            );
        } else {
            tracing::info!(
                written = outcome.written,
                unchanged = outcome.unchanged,
                "secret refresh: every secret claimed again (K8S-2)"
            );
        }
        if let Some(refusal) = self.attestation_client.policy_retired() {
            tracing::error!(
                refusal = %refusal,
                "The policy that governs this enclave is retired: a secret refresh was refused. \
                 Clearing the identity and stopping, not to be restarted."
            );
            self.cert_store.clear().await;
            let _ = self.shutdown_tx.send(true);
            return true;
        }
        false
    }

    /// The SEC1 point of this enclave's enrolment encryption key, when it
    /// has one - what every quote commits to, so every result names it.
    async fn encryption_pubkey(&self) -> Option<Vec<u8>> {
        let der = self.cert_store.encryption_private_key().await?;
        crate::bootstrap::enrollment::encryption_public_point(&der).ok()
    }

    /// This enclave's X-Wing public key, when it registered one (2026-10-24,
    /// lot PQ-2): every quote commits to it beside the P-256 point, so every
    /// result names it.
    async fn encryption_xwing_pubkey(&self) -> Option<Vec<u8>> {
        self.cert_store.encryption_xwing_key().await.map(|k| k.public_key())
    }

    /// This enclave's MLKEM1024-P384 public key, when it registered one
    /// (2026-12-02, lot PQ-4-KEM): every quote commits to it with the others,
    /// so every result names it.
    async fn encryption_mlkem1024p384_pubkey(&self) -> Option<Vec<u8>> {
        self.cert_store.encryption_mlkem1024p384_key().await.map(|k| k.public_key())
    }

    /// Generate a fresh TEE quote and submit it to the CP for attestation.
    ///
    /// Errors are logged but not propagated - a failed attestation does not
    /// stop the heartbeat loop, except a refusal under a retired policy
    /// (`403 OCCAM_ERR_017`, A-017, 2026-10-05), heard by this attestation or
    /// an earlier one of the same client (a secret claim, the workload
    /// socket): [`Attestation::Final`], and the caller stops the agent. Until
    /// then that refusal was a `200` with `success: false`, and the agent
    /// attested, refused and recorded once per heartbeat until its renewal
    /// was refused - up to about three and a half hours later with the
    /// default four-hour certificate, renewed 30 minutes before it expires.
    /// The control plane unavailable - `503`, or no answer - is
    /// [`Attestation::Unavailable`], which the loop backs off (D7,
    /// B300-06). Every other refusal, and the 401 window of
    /// `identity_lost`, are unchanged.
    async fn run_attestation(&self) -> Attestation {
        let Some(enclave_id) = self.cert_store.enclave_id().await else {
            tracing::warn!("run_attestation: no enclave_id in cert_store - skipping");
            return Attestation::Continue;
        };

        match self
            .attestation_client
            .attest_with_keys(
                &self.config,
                enclave_id,
                self.quote_engine.as_ref(),
                self.encryption_pubkey().await.as_deref(),
                crate::bootstrap::attestation::PqKeys {
                    xwing: self.encryption_xwing_pubkey().await.as_deref(),
                    mlkem1024p384: self.encryption_mlkem1024p384_pubkey().await.as_deref(),
                },
                None,
            )
            .await
        {
            Ok(result) => {
                // A passing result whose attestation carried the GPUs'
                // evidence starts the ready state and the weights key
                // (B300-16b); any other leaves them as they are.
                self.composite_passed.store(result.passed_with_gpu_evidence(), Ordering::SeqCst);
                if result.success {
                    tracing::info!(
                        attestation_id = %result.attestation_id,
                        tcb_status = %result.tcb_status,
                        "Attestation passed"
                    );
                } else {
                    // Not necessarily the TCB, and the old wording said it
                    // was. An attestation is refused for whichever check bit
                    // first - measurement not whitelisted, policy evaluation,
                    // TCB floor, nonce - and only the control plane knows
                    // which. Since F-CODES (2026-10-06) it says which, as
                    // `fail_code`, and this line shows it (2026-10-07): the
                    // record of that code holds the reason in words. A
                    // control plane from before it gives none, and then its
                    // verifier's own log names the check.
                    tracing::warn!(
                        attestation_id = %result.attestation_id,
                        tcb_status = %result.tcb_status,
                        fail_code = crate::bootstrap::attestation::refusal_code(result.fail_code.as_deref()),
                        "Attestation refused by the control plane; fail_code names the check that failed"
                    );
                }
            }
            Err(e) => {
                if let Some(refusal) = self.attestation_client.policy_retired() {
                    tracing::error!(
                        error = %e,
                        refusal = %refusal,
                        "The policy that governs this enclave is retired: the control plane \
                         attests, renews and releases nothing under it, and a retirement is \
                         never undone. Clearing the identity and stopping, not to be \
                         restarted: attach another policy to this enclave, or list its \
                         measurement in a policy in force, then restart the agent."
                    );
                    return Attestation::Final;
                }
                if matches!(e, occam_shared::AgentError::ControlPlaneUnreachable) {
                    tracing::warn!(
                        error = %e,
                        "Attestation: the control plane is unavailable (503 or no answer) - \
                         backing the attestation off; heartbeats go on"
                    );
                    return Attestation::Unavailable;
                }
                tracing::error!(error = %e, "Attestation submission failed");
            }
        }
        Attestation::Continue
    }

    /// Send a heartbeat request to the Control Plane.
    async fn send_heartbeat(&self) -> Result<HeartbeatResponse, occam_shared::AgentError> {
        let enclave_id = self
            .cert_store
            .enclave_id()
            .await
            .ok_or(occam_shared::AgentError::CertExpired)?;

        let request = HeartbeatRequest {
            enclave_id,
            status: EnclaveStatus::Verified,
        };

        let url = format!("{}/v1/heartbeat", self.config.cp_endpoint);

        // Three different failures used to collapse into one error whose text
        // is "Control plane unreachable": the connection failing, a non-2xx
        // answer, and a body that will not parse. On 2026-09-15 the middle one
        // was happening - the control plane answered 401 because the agent's
        // client certificate was not reaching api-gw - and the message sent
        // the investigation after a network fault that did not exist. The
        // error type is unchanged; what it costs to read it is not.
        let response = self
            .http_client
            .post(&url)
            .json(&request)
            .send()
            .await
            .map_err(|e| {
                tracing::warn!(url = %url, error = %e, "heartbeat: no answer from the control plane");
                occam_shared::AgentError::ControlPlaneUnreachable
            })?;

        let status = response.status();
        if !status.is_success() {
            let body = crate::http_limits::excerpt(response).await;
            tracing::warn!(
                url = %url,
                %status,
                body = %body.chars().take(300).collect::<String>(),
                "heartbeat: the control plane answered and refused"
            );
            if status == reqwest::StatusCode::UNAUTHORIZED {
                return Err(occam_shared::AgentError::CredentialRefused);
            }
            return Err(occam_shared::AgentError::ControlPlaneUnreachable);
        }

        crate::http_limits::json_capped::<HeartbeatResponse>(response, crate::http_limits::HEARTBEAT_MAX).await.map_err(|e| {
            tracing::warn!(url = %url, error = %e, "heartbeat: accepted, but the body did not parse");
            occam_shared::AgentError::ControlPlaneUnreachable
        })
    }
}

/// How many heartbeats in a row the control plane may refuse with 401 before
/// the agent concludes its identity is gone. More than one, so that a single
/// refusal around a certificate swap does not stop a healthy agent.
const REFUSALS_BEFORE_STOPPING: u32 = 3;

/// And for how long, at least. Three 401s used to come within six seconds
/// (backoff 2 s, then 4 s): a gateway that answered 401 for a few seconds -
/// a database switchover, an ingress restarted under a stale proxy list -
/// stopped every agent behind it, and a disk-bound node powered off (audit
/// H4, 2026-10-03). The gateway now answers 503 for those; this is the
/// second half. A real revocation still stops the agent at once, through the
/// revocation stream.
const REFUSAL_WINDOW: Duration = Duration::from_secs(300);

/// Whether `refused_in_a_row` consecutive 401s over `refused_for` mean the
/// identity is gone.
fn identity_lost(refused_in_a_row: u32, refused_for: Duration) -> bool {
    refused_in_a_row >= REFUSALS_BEFORE_STOPPING && refused_for >= REFUSAL_WINDOW
}

/// Whether the agent stops on its refusals: [`identity_lost`], unless a
/// renewal's answer was lost and the certificate is still valid - its 401s
/// are then the superseded certificate's, and the renewal is retried.
fn stop_on_refusals(refused_in_a_row: u32, refused_for: Duration, renewal_in_doubt: bool) -> bool {
    !renewal_in_doubt && identity_lost(refused_in_a_row, refused_for)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_http::{serve, service_body, Stub, RETIRED_MESSAGE, REVOKED_MESSAGE};
    use occam_shared::types::OccamErrorCode;

    /// A loop against `stub`, holding a certificate still valid and inside
    /// its renewal window - so its first iteration renews, then sends a
    /// heartbeat - and the receiver its stop is sent on.
    async fn heartbeat_loop(stub: &Stub) -> (HeartbeatLoop, watch::Receiver<bool>) {
        // Valid 60 s, far inside the renewal window: due at once.
        let (looped, stop) = heartbeat_loop_holding(stub, Duration::from_secs(60)).await;
        assert!(looped.cert_store.needs_renewal().await && looped.cert_store.has_valid_identity().await);
        (looped, stop)
    }

    /// A loop against `stub`, holding a certificate valid for `validity`
    /// from now, and the receiver its stop is sent on. The certificate is
    /// not one rustls can present, which the stub, plain HTTP, never asks
    /// for.
    async fn heartbeat_loop_holding(stub: &Stub, validity: Duration) -> (HeartbeatLoop, watch::Receiver<bool>) {
        let config = Arc::new(crate::test_http::agent_config(&stub.url));
        let http = reqwest::Client::new();
        let (tx, rx) = watch::channel(false);
        let probe = tx.subscribe();
        let engine: Arc<dyn QuoteEngine> =
            Arc::new(crate::quote_engine::MockQuoteEngine::new(occam_shared::TeeType::SevSnp));
        let cert_store = Arc::new(CertStore::new());
        cert_store
            .store(crate::bootstrap::cert_store::StoredIdentity {
                identity: occam_shared::MtlsIdentity {
                    cert_der: vec![0xDE, 0xAD],
                    private_key: vec![0xBE, 0xEF],
                    encryption_private_key: None,
                    encryption_xwing_seed: None,
                    encryption_mlkem1024p384_seed: None,
                },
                enclave_id: uuid::Uuid::new_v4(),
                ca_chain_pem: Vec::new(),
                issued_at: std::time::Instant::now(),
                validity,
            })
            .await;
        let looped = HeartbeatLoop::new(
            config,
            cert_store,
            Arc::new(EnrollmentClient::with_client(http.clone(), &stub.url)),
            engine,
            Arc::new(AttestationClient::new(http.clone(), &stub.url)),
            http,
            rx,
            tx,
        );
        (looped, probe)
    }

    // ---- Recovery by attestation (2026-12-21) ----

    /// A real P-256 certificate and its key (PKCS#8), as an enrolment leaves
    /// them in the store.
    fn a_certificate_and_key() -> (Vec<u8>, Vec<u8>) {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("P-256 keypair");
        let cert = rcgen::CertificateParams::new(vec!["node".to_owned()])
            .expect("params")
            .self_signed(&kp)
            .expect("self-signed");
        (cert.der().to_vec(), kp.serialize_der())
    }

    /// A loop holding a certificate past its validity, `mtls` its client for
    /// what goes over mTLS (heartbeats, renewals), the plain enrolment client
    /// on `stub`; and the certificate held.
    async fn expired_loop(stub: &Stub, mtls: reqwest::Client) -> (HeartbeatLoop, watch::Receiver<bool>, Vec<u8>) {
        let config = Arc::new(crate::test_http::agent_config(&stub.url));
        let plain = reqwest::Client::new();
        let (tx, rx) = watch::channel(false);
        let probe = tx.subscribe();
        let engine: Arc<dyn QuoteEngine> =
            Arc::new(crate::quote_engine::MockQuoteEngine::new(occam_shared::TeeType::SevSnp));
        let (cert_der, key) = a_certificate_and_key();
        let cert_store = Arc::new(CertStore::new());
        cert_store
            .store(crate::bootstrap::cert_store::StoredIdentity {
                identity: occam_shared::MtlsIdentity {
                    cert_der: cert_der.clone(),
                    private_key: key,
                    encryption_private_key: None,
                    encryption_xwing_seed: None,
                    encryption_mlkem1024p384_seed: None,
                },
                enclave_id: uuid::Uuid::new_v4(),
                ca_chain_pem: Vec::new(),
                issued_at: std::time::Instant::now(),
                validity: Duration::ZERO,
            })
            .await;
        assert!(cert_store.holds_expired_identity().await);
        let looped = HeartbeatLoop::new(
            config,
            cert_store,
            Arc::new(EnrollmentClient::with_client(plain.clone(), &stub.url)),
            engine,
            Arc::new(AttestationClient::new(mtls.clone(), &stub.url)),
            mtls,
            rx,
            tx,
        );
        (looped, probe, cert_der)
    }

    /// A client whose every request fails to connect: the mTLS route as the
    /// ingress leaves it to an expired client certificate, a transport error.
    fn unreachable_client() -> reqwest::Client {
        reqwest::Client::builder()
            .proxy(reqwest::Proxy::all("http://127.0.0.1:9").expect("a proxy"))
            .build()
            .expect("a client")
    }

    /// What `/v1/enroll` answers a recovery that passes: a new certificate.
    fn recovered_answer() -> String {
        serde_json::to_string(&occam_shared::EnrollResponse {
            enclave_id: uuid::Uuid::new_v4(),
            tenant_id: uuid::Uuid::new_v4(),
            certificate: a_certificate_and_key().0,
            ca_cert: Vec::new(),
            cert_ttl: 14_400,
        })
        .expect("serialises")
    }

    /// The production finding of 2026-12-21: the certificate expired and the
    /// mTLS route fails as a transport error, never a 401. The loop recovers
    /// on the public route - one `/v1/enroll` carrying the expired
    /// certificate and a proof of its key over the binding the request's
    /// quote commits to, no credential - stores the new identity and goes on,
    /// not stopped.
    #[tokio::test]
    async fn r_agentrecover_an_expired_certificate_recovers_on_the_public_route_when_mtls_is_unreachable() {
        let stub = control_plane("200 OK", recovered_answer()).await;
        let (mut looped, stop, held) = expired_loop(&stub, unreachable_client()).await;
        run_for(&mut looped, &stop, 4).await;
        assert_eq!(stub.asked().iter().filter(|p| *p == "/v1/enroll").count(), 1, "{:?}", stub.asked());
        let body = stub.body_of("/v1/enroll").expect("the recovery's body");
        assert!(body.get("enrolment_authorization").is_none(), "a credential was sent: {body}");
        let bytes = |v: &serde_json::Value| -> Vec<u8> { serde_json::from_value(v.clone()).expect("bytes") };
        let recovery = &body["enrolment_recovery"];
        assert_eq!(bytes(&recovery["certificate"]), held, "not the expired certificate");
        let nonce: [u8; 32] = bytes(&body["enrolment_nonce"]).try_into().expect("32 bytes");
        let binding = occam_shared::enrolment_binding::enrolment_binding_for(
            &nonce,
            &bytes(&body["csr"]),
            &bytes(&body["encryption_pubkey"]),
            Some(&bytes(&body["encryption_pubkey_xwing"])),
            Some(&bytes(&body["encryption_pubkey_mlkem1024p384"])),
        );
        occam_shared::enrolment_recovery::verify(&held, &bytes(&recovery["signature"]), &binding)
            .expect("the proof verifies over the request's binding");
        assert!(looped.cert_store.has_valid_identity().await, "the recovered identity is not in the store");
        assert_ne!(looped.cert_store.cert_der().await, Some(held));
    }

    /// With the mTLS route answering, still nothing goes over it once the
    /// certificate has expired: no renewal, no heartbeat before the recovery.
    #[tokio::test]
    async fn r_agentrecover_an_expired_certificate_sends_nothing_over_mtls_before_recovering() {
        let stub = control_plane("200 OK", recovered_answer()).await;
        let (mut looped, stop, _held) = expired_loop(&stub, reqwest::Client::new()).await;
        run_for(&mut looped, &stop, 2).await;
        let asked = stub.asked();
        assert_eq!(asked.get(..2), Some(&["/v1/enroll/nonce".to_owned(), "/v1/enroll".to_owned()][..]), "{asked:?}");
        assert!(!asked.iter().any(|p| p == "/v1/enroll/renew"), "{asked:?}");
    }

    /// A refused recovery (403 `OCCAM_ERR_002`, the service's answer) stops
    /// the agent - the identity cleared, the process told to stop - and is
    /// not final: no credential refusal recorded, so `main` exits 1 and the
    /// restarted agent enrols with its credential. An `OCCAM_ERR_018` (a
    /// control plane older than the field) is not taken as final either.
    #[tokio::test]
    async fn r_agentrecover_a_refused_recovery_stops_the_agent_for_a_restart() {
        for (code, message) in [
            (OccamErrorCode::CertExpiredOrRevoked, "recovery refused: enrol with the enrolment credential"),
            (OccamErrorCode::EnrolmentCredentialRefused, "Enrolment not authorised"),
        ] {
            let stub = control_plane("403 Forbidden", service_body(code, message)).await;
            let (mut looped, stop, _held) = expired_loop(&stub, unreachable_client()).await;
            tokio::time::timeout(Duration::from_secs(20), looped.run())
                .await
                .expect("the loop went on after a refused recovery");
            assert!(*stop.borrow(), "{code}: the loop ended without stopping the process");
            assert!(looped.cert_store.enclave_id().await.is_none(), "{code}: the identity was kept");
            assert_eq!(looped.enrollment_client.credential_refused(), None, "{code}: taken as final (exit 79)");
            assert_eq!(looped.enrollment_client.node_revoked(), None, "{code}");
            assert_eq!(looped.enrollment_client.policy_retired(), None, "{code}");
            assert_eq!(stub.asked().iter().filter(|p| *p == "/v1/enroll").count(), 1, "{:?}", stub.asked());
        }
    }

    /// A recovery the control plane could not decide (503) is retried on the
    /// backoff, the agent not stopped.
    #[tokio::test]
    async fn r_agentrecover_an_unanswered_recovery_is_retried() {
        let stub = control_plane(
            "503 Service Unavailable",
            service_body(OccamErrorCode::KmsUnavailable, "Service temporarily unavailable"),
        )
        .await;
        let (mut looped, stop, _held) = expired_loop(&stub, unreachable_client()).await;
        run_for(&mut looped, &stop, 6).await;
        assert!(
            stub.asked().iter().filter(|p| *p == "/v1/enroll").count() >= 2,
            "the recovery was not retried: {:?}",
            stub.asked()
        );
        assert!(looped.cert_store.holds_expired_identity().await);
    }

    /// A 404 the ingress writes while its routes load, on the nonce route
    /// then on `/v1/enroll`, stops nothing (2026-12-22): the identity is kept,
    /// the recovery tried again on the backoff, and it passes once the
    /// service answers.
    #[tokio::test]
    async fn r_agentrecover_a_404_of_the_ingress_is_retried_and_the_key_kept() {
        let bare = || "404 page not found".to_owned();
        let nonce = serde_json::to_string(&occam_shared::types::EnrollNonceResponse {
            nonce: vec![7; occam_shared::enrolment_nonce::NONCE_LEN],
            expires_in: 300,
        })
        .expect("serialises");
        let stub = serve(vec![
            ("/v1/enroll/nonce", "404 Not Found", bare()),
            ("/v1/enroll/nonce", "200 OK", nonce),
            ("/v1/enroll", "404 Not Found", bare()),
            ("/v1/enroll", "200 OK", recovered_answer()),
        ])
        .await;
        let (mut looped, stop, held) = expired_loop(&stub, unreachable_client()).await;
        // Two waits, of at most 2 s and 4 s.
        run_for(&mut looped, &stop, 9).await;
        let count = |path: &str| stub.asked().iter().filter(|p| *p == path).count();
        assert_eq!(count("/v1/enroll/nonce"), 3, "{:?}", stub.asked());
        assert_eq!(count("/v1/enroll"), 2, "{:?}", stub.asked());
        let body = stub.body_of("/v1/enroll").expect("the recovery's body");
        assert_eq!(body["enrolment_recovery"]["certificate"], serde_json::json!(held), "not the certificate held");
        assert!(looped.cert_store.has_valid_identity().await, "the recovered identity is not in the store");
    }

    /// The control plane's routes for a renewal, the enrolment answered
    /// `status` with `body`; no heartbeat route, so a heartbeat is a 404.
    async fn control_plane(status: &'static str, body: String) -> Stub {
        let nonce = serde_json::to_string(&occam_shared::types::EnrollNonceResponse {
            nonce: vec![7; occam_shared::enrolment_nonce::NONCE_LEN],
            expires_in: 300,
        })
        .expect("serialises");
        serve(vec![
            ("/v1/enroll/nonce", "200 OK", nonce),
            ("/v1/enroll", status, body),
        ])
        .await
    }

    /// Renewal attempts: over mTLS (`/v1/enroll/renew`, 2026-10-05) and
    /// through `/v1/enroll`. The stub routes by prefix, so `/v1/enroll`
    /// answers the renewal route too.
    fn enrolments(stub: &Stub) -> usize {
        stub.asked()
            .iter()
            .filter(|p| *p == "/v1/enroll" || *p == "/v1/enroll/renew")
            .count()
    }

    /// A renewal refused under a retired policy (403 `OCCAM_ERR_017`, the
    /// service's body) stops the agent at once: one enrolment, no
    /// heartbeat, the process told to stop, the identity cleared
    /// (2026-10-05).
    #[tokio::test]
    async fn a_renewal_refused_under_a_retired_policy_stops_the_agent() {
        let stub = control_plane(
            "403 Forbidden",
            service_body(OccamErrorCode::PolicyRetired, RETIRED_MESSAGE),
        )
        .await;
        let (mut looped, stop) = heartbeat_loop(&stub).await;
        tokio::time::timeout(Duration::from_secs(20), looped.run())
            .await
            .expect("the loop went on after a retired policy");
        assert!(*stop.borrow(), "the loop ended without stopping the process");
        assert!(
            looped.cert_store.enclave_id().await.is_none(),
            "the identity was kept after a retired policy"
        );
        assert_eq!(enrolments(&stub), 1, "{:?}", stub.asked());
        assert!(
            stub.asked().iter().any(|p| p == "/v1/enroll/renew"),
            "the renewal did not go over mTLS: {:?}",
            stub.asked()
        );
        assert!(
            !stub.asked().iter().any(|p| p == "/v1/heartbeat"),
            "a heartbeat was sent after the refusal: {:?}",
            stub.asked()
        );
    }

    /// A renewal refused because this node is revoked (403 `OCCAM_ERR_010`,
    /// the service's body; ISS-8, GitHub issue #8, 2026-10-16) stops the
    /// agent at once, as a retired policy does: one enrolment, over mTLS,
    /// no heartbeat, the process told to stop, the identity cleared, and the
    /// refusal kept for `main`, which exits 79 on it. Until then the loop
    /// went on to its heartbeat and every later renewal was refused the same
    /// way.
    #[tokio::test]
    async fn a_renewal_refused_on_a_revoked_node_stops_the_agent() {
        let stub = control_plane(
            "403 Forbidden",
            service_body(OccamErrorCode::EnclaveRevoked, REVOKED_MESSAGE),
        )
        .await;
        let (mut looped, stop) = heartbeat_loop(&stub).await;
        tokio::time::timeout(Duration::from_secs(20), looped.run())
            .await
            .expect("the loop went on after a revoked node's refusal");
        assert!(*stop.borrow(), "the loop ended without stopping the process");
        assert!(
            looped.cert_store.enclave_id().await.is_none(),
            "the identity was kept after the node was revoked"
        );
        assert_eq!(enrolments(&stub), 1, "{:?}", stub.asked());
        assert!(
            stub.asked().iter().any(|p| p == "/v1/enroll/renew"),
            "the renewal did not go over mTLS: {:?}",
            stub.asked()
        );
        assert!(
            !stub.asked().iter().any(|p| p == "/v1/heartbeat"),
            "a heartbeat was sent after the refusal: {:?}",
            stub.asked()
        );
        assert_eq!(looped.enrollment_client.node_revoked().as_deref(), Some(REVOKED_MESSAGE));
    }

    /// A renewal refused `OCCAM_ERR_002` (a certificate expired or revoked,
    /// whose message is a revoked node's, "Enclave revoked"), 401 or 403, is
    /// a failure retried at the next iteration (`Renewal::Failed`), never a
    /// final refusal (ISS-8, 2026-10-16): nothing is recorded for `main` to
    /// exit 79 or 77 on. A certificate revoked without its enclave (one
    /// serial, or a CA rotated after a compromise) is recovered by enrolling
    /// again.
    #[tokio::test]
    async fn a_renewal_refused_on_a_revoked_certificate_is_not_final() {
        for status in ["401 Unauthorized", "403 Forbidden"] {
            let stub = control_plane(status, service_body(OccamErrorCode::CertExpiredOrRevoked, REVOKED_MESSAGE)).await;
            let (looped, _stop) = heartbeat_loop(&stub).await;
            assert_eq!(looped.renew().await, Renewal::Failed, "{status}");
            assert_eq!(looped.enrollment_client.node_revoked(), None, "{status}");
            assert_eq!(looped.enrollment_client.credential_refused(), None, "{status}");
            assert_eq!(looped.enrollment_client.policy_retired(), None, "{status}");
            assert_eq!(enrolments(&stub), 1, "{status}: {:?}", stub.asked());
        }
    }

    /// A renewal on a control plane that does not serve `/v1/enroll/renew`
    /// (404) falls back to `/v1/enroll`; a credential refused there
    /// (`OCCAM_ERR_018`) stops the agent like a retired policy (2026-10-05).
    #[tokio::test]
    async fn a_renewal_falls_back_and_a_refused_credential_there_stops_the_agent() {
        let nonce = serde_json::to_string(&occam_shared::types::EnrollNonceResponse {
            nonce: vec![7; occam_shared::enrolment_nonce::NONCE_LEN],
            expires_in: 300,
        })
        .expect("serialises");
        let stub = serve(vec![
            ("/v1/enroll/nonce", "200 OK", nonce),
            ("/v1/enroll/renew", "404 Not Found", "{}".to_owned()),
            (
                "/v1/enroll",
                "403 Forbidden",
                service_body(OccamErrorCode::EnrolmentCredentialRefused, "not authorised"),
            ),
        ])
        .await;
        let (mut looped, stop) = heartbeat_loop(&stub).await;
        tokio::time::timeout(Duration::from_secs(20), looped.run())
            .await
            .expect("the loop went on after a refused credential");
        assert!(*stop.borrow(), "the loop ended without stopping the process");
        let asked = stub.asked();
        let renew_at = asked.iter().position(|p| p == "/v1/enroll/renew");
        let enrol_at = asked.iter().position(|p| p == "/v1/enroll");
        assert!(
            renew_at.is_some() && enrol_at.is_some() && renew_at < enrol_at,
            "not mTLS first, then the fallback: {asked:?}"
        );
        assert!(!asked.iter().any(|p| p == "/v1/heartbeat"), "{asked:?}");
    }

    /// Any other refusal of a renewal - here a withdrawn measurement, 403
    /// `OCCAM_ERR_007` - is not final: the loop goes on to its heartbeat
    /// and is still running when the test stops waiting.
    #[tokio::test]
    async fn another_renewal_refusal_does_not_stop_the_agent() {
        let stub = control_plane(
            "403 Forbidden",
            service_body(OccamErrorCode::MrenclaveNotWhitelisted, "Enclave measurement not approved"),
        )
        .await;
        let (mut looped, stop) = heartbeat_loop(&stub).await;
        // Polled rather than a fixed delay: key generation, the CSR, the
        // nonce and the enrolment come first, in a debug build, beside the
        // agent's other tests (review of 2026-10-05).
        let heartbeat_sent = async {
            while !stub.asked().iter().any(|p| p == "/v1/heartbeat") {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        let ended = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::select! {
                () = looped.run() => true,
                () = heartbeat_sent => false,
            }
        })
        .await;
        assert_eq!(
            ended,
            Ok(false),
            "the loop ended, or sent no heartbeat within 10 s: {:?}",
            stub.asked()
        );
        assert!(!*stop.borrow(), "an ordinary refusal stopped the process");
        assert_eq!(enrolments(&stub), 1, "{:?}", stub.asked());
    }

    /// A running agent's control plane: the heartbeat accepted, the next
    /// attestation in 60 s, the attestation answered `status` with `body`.
    async fn attesting_control_plane(status: &'static str, body: String) -> Stub {
        let heartbeat = serde_json::to_string(&HeartbeatResponse {
            ok: true,
            next_attest_in_secs: 60,
        })
        .expect("serialises");
        serve(vec![
            ("/v1/heartbeat", "200 OK", heartbeat),
            ("/v1/nonce", "200 OK", crate::test_http::attestation_nonce()),
            ("/v1/attest", status, body),
        ])
        .await
    }

    /// An attestation refused under a retired policy - api-gw's answer,
    /// `403 OCCAM_ERR_017` with the refusal as `message` - stops the agent at
    /// once: one heartbeat, one attestation and nothing after, the process
    /// told to stop, the identity cleared. It went on attesting until its
    /// renewal was refused, up to about three and a half hours later with
    /// the default certificate (A-017, 2026-10-05).
    #[tokio::test]
    async fn an_attestation_refused_under_a_retired_policy_stops_the_agent() {
        let refusal = crate::test_http::attestation_retired_message();
        let stub = attesting_control_plane(
            "403 Forbidden",
            service_body(OccamErrorCode::PolicyRetired, &refusal),
        )
        .await;
        // Valid four hours: no renewal is due, so the first iteration attests.
        let (mut looped, stop) = heartbeat_loop_holding(&stub, Duration::from_secs(4 * 3600)).await;
        tokio::time::timeout(Duration::from_secs(20), looped.run())
            .await
            .expect("the loop went on after an attestation refused under a retired policy");
        assert!(*stop.borrow(), "the loop ended without stopping the process");
        assert!(
            looped.cert_store.enclave_id().await.is_none(),
            "the identity was kept after a retired policy"
        );
        assert_eq!(looped.attestation_client.policy_retired().as_deref(), Some(refusal.as_str()));
        assert_eq!(stub.asked(), ["/v1/heartbeat", "/v1/nonce", "/v1/attest"]);
    }

    /// Any other refusal of an attestation - here an unusable nonce, 403
    /// `OCCAM_ERR_002` - does not stop the agent: once the answer is in, the
    /// loop is still running, waiting for its next heartbeat.
    #[tokio::test]
    async fn another_attestation_refusal_does_not_stop_the_agent() {
        let stub = attesting_control_plane(
            "403 Forbidden",
            service_body(OccamErrorCode::CertExpiredOrRevoked, "Nonce is not usable"),
        )
        .await;
        let (mut looped, stop) = heartbeat_loop_holding(&stub, Duration::from_secs(4 * 3600)).await;
        let answered = async {
            while !stub.asked().iter().any(|p| p == "/v1/attest") {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            // The stub logs the request before it answers: leave the loop
            // the time to read the answer and act on it.
            tokio::time::sleep(Duration::from_millis(500)).await;
        };
        let ended = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::select! {
                () = looped.run() => true,
                () = answered => false,
            }
        })
        .await;
        assert_eq!(
            ended,
            Ok(false),
            "the loop ended, or did not attest within 10 s: {:?}",
            stub.asked()
        );
        assert!(!*stop.borrow(), "an ordinary refusal stopped the process");
        assert_eq!(looped.attestation_client.policy_retired(), None);
        assert!(looped.cert_store.enclave_id().await.is_some(), "the identity was cleared");
    }

    /// A renewal whose answer was lost left a superseded certificate: its
    /// 401s, however many and however long, do not stop the agent while
    /// the renewal is in doubt; once it is settled, they do again.
    #[test]
    fn refusals_after_a_lost_renewal_answer_do_not_stop_the_agent() {
        let long = REFUSAL_WINDOW * 4;
        assert!(!stop_on_refusals(50, long, true));
        assert!(stop_on_refusals(50, long, false));
        assert!(!stop_on_refusals(1, long, false), "one refusal alone stopped it");
    }

    /// A revoked agent that missed the stream event must stop on the 401s,
    /// not back off for ever; one refusal alone must not stop it.
    #[test]
    fn repeated_refusals_stop_the_agent_and_one_does_not() {
        let w = REFUSAL_WINDOW;
        assert!(!identity_lost(1, w));
        assert!(!identity_lost(2, w));
        assert!(identity_lost(3, w));
        assert!(identity_lost(10, w * 2));
    }

    /// Audit H4: three 401s in six seconds - a gateway that could not reach
    /// its database - must not stop the agent.
    #[test]
    fn a_burst_of_refusals_shorter_than_the_window_does_not_stop_the_agent() {
        assert!(!identity_lost(3, Duration::from_secs(6)));
        assert!(!identity_lost(8, Duration::from_secs(299)));
        assert!(identity_lost(8, REFUSAL_WINDOW));
    }

    /// Q-JITTER: the pause after an unanswered heartbeat lies between half
    /// the delay and the delay, never 0, and a fleet's draws spread it.
    #[test]
    fn the_backoff_sleep_is_jittered_within_half_and_whole() {
        for delay in [1, 2, 3, 4, 8, 64, MAX_BACKOFF_SECS] {
            assert_eq!(jittered_backoff_secs(delay, 0.0), (delay / 2).max(1), "{delay}: the lowest draw");
            let top = jittered_backoff_secs(delay, 0.999_999_9);
            assert!(top <= delay && top >= delay - 1, "{delay}: the highest draw gave {top}");
            for unit in [0.1, 0.5, 0.9, -3.0, 7.0, f64::NAN] {
                let w = jittered_backoff_secs(delay, unit);
                assert!(w >= (delay / 2).max(1) && w <= delay, "{delay}, {unit}: {w}");
            }
        }
        let spread: std::collections::BTreeSet<u64> =
            (0..100).map(|i| jittered_backoff_secs(MAX_BACKOFF_SECS, f64::from(i) / 100.0)).collect();
        assert!(spread.len() > 50, "a fleet's draws land on {} distinct seconds only", spread.len());
    }

    /// The loop sleeps the jittered pause, in both backoff branches (read
    /// in the loop, which needs a control plane to run).
    #[test]
    fn the_loop_sleeps_the_jittered_pause() {
        let src = include_str!("loop_task.rs").replace("\r\n", "\n");
        let run = &src[..src.find("#[cfg(test)]").expect("the tests")];
        assert_eq!(
            run.matches("interval_secs = jittered_backoff_secs(backoff_secs, rand::random::<f64>());").count(),
            2,
            "the 401 and the unreachable branches"
        );
        assert_eq!(
            run.matches("let pause = jittered_backoff_secs(*backoff_secs, rand::random::<f64>());").count(),
            1,
            "the recovery's unavailable branch (2026-12-21)"
        );
        assert!(!run.contains("interval_secs = backoff_secs;"), "a pause not jittered");
    }

    /// The attestation's backoff on a 503 (D7, B300-06), at a 1 s
    /// heartbeat: due at once, then 2, 4, 8 ... up to 300 s, and back to due
    /// at once and 2 s on any other answer.
    #[test]
    fn attest_backoff_doubles_to_the_cap_and_resets() {
        let t0 = std::time::Instant::now();
        let mut b = AttestBackoff::new();
        assert!(b.due(t0));
        b.record(Attestation::Unavailable, t0, 1);
        assert!(!b.due(t0 + Duration::from_millis(1999)));
        assert!(b.due(t0 + Duration::from_secs(2)));
        let mut waits = vec![2];
        let mut now = t0 + Duration::from_secs(2);
        for _ in 0..9 {
            let before = now;
            b.record(Attestation::Unavailable, now, 1);
            let mut wait = 0;
            while !b.due(before + Duration::from_secs(wait)) {
                wait += 1;
            }
            waits.push(wait);
            now = before + Duration::from_secs(wait);
        }
        assert_eq!(waits, [2, 4, 8, 16, 32, 64, 128, 256, 300, 300]);
        b.record(Attestation::Continue, now, 1);
        assert!(b.due(now));
        b.record(Attestation::Unavailable, now, 1);
        assert!(!b.due(now + Duration::from_secs(1)));
        assert!(b.due(now + Duration::from_secs(2)), "the first wait was not reset");
    }

    /// What the loop records after each outcome (D7, B300-06; the second
    /// finding of the third review of 2026-10-14): the loop makes one call,
    /// [`AttestBackoff::record`], whose call the real loop's test holds,
    /// and this test holds what it does with each outcome. At a 60 s
    /// heartbeat, after a run of `503`s that reached the cap: unavailable
    /// waits, and passed, refused or refused for good each make the
    /// attestation due at once with the first wait back at two heartbeats,
    /// not the cap the last outage reached.
    #[test]
    fn the_backoff_records_each_outcome() {
        for answer in [Attestation::Continue, Attestation::Final] {
            let t0 = std::time::Instant::now();
            let mut b = AttestBackoff::new();
            let mut now = t0;
            for _ in 0..6 {
                b.record(Attestation::Unavailable, now, 60);
                assert!(!b.due(now), "{answer:?}: a 503 did not wait");
                now += Duration::from_secs(MAX_BACKOFF_SECS);
            }
            assert_eq!(b.next_delay_secs, MAX_BACKOFF_SECS);
            b.record(answer, now, 60);
            assert!(b.due(now), "{answer:?}: not due at once after it");
            assert_eq!(b, AttestBackoff::new(), "{answer:?}: the backoff was not reset");
            b.record(Attestation::Unavailable, now, 60);
            assert!(!b.due(now + Duration::from_secs(119)), "{answer:?}");
            assert!(
                b.due(now + Duration::from_secs(120)),
                "{answer:?}: the next outage began at the last one's delay"
            );
        }
        let now = std::time::Instant::now();
        let mut b = AttestBackoff::new();
        b.record(Attestation::Unavailable, now, 60);
        assert!(!b.due(now));
        assert!(!b.due(now + Duration::from_secs(119)));
        assert!(b.due(now + Duration::from_secs(120)));
    }

    /// The instants, in seconds after the first `503`, at which a loop
    /// whose heartbeat comes every `heartbeat` seconds attests, the control
    /// plane answering `503` to every attestation, over `span` seconds: the
    /// loop's own use of [`AttestBackoff`], one `due` per heartbeat.
    fn attestations_under_a_503(heartbeat: u64, span: u64) -> Vec<u64> {
        let t0 = std::time::Instant::now();
        let mut b = AttestBackoff::new();
        let mut at = Vec::new();
        let mut tick = 0;
        while tick <= span {
            let now = t0 + Duration::from_secs(tick);
            if b.due(now) {
                at.push(tick);
                b.record(Attestation::Unavailable, now, heartbeat);
            }
            tick += heartbeat;
        }
        at
    }

    /// The cadence the loop really keeps under a lasting `503` (D7,
    /// B300-06): at the control plane's 60 s heartbeat, the first wait is
    /// two heartbeats, not the 2 s a heartbeat absorbs, and the cap is
    /// reached at the third; at a 1 s heartbeat, 2, 4, 8 ... as written.
    #[test]
    fn the_backoff_is_felt_at_the_heartbeat_s_own_pace() {
        assert_eq!(attestations_under_a_503(60, 1260), [0, 120, 360, 660, 960, 1260]);
        assert_eq!(attestations_under_a_503(30, 1020), [0, 60, 180, 420, 720, 1020]);
        assert_eq!(attestations_under_a_503(1, 70), [0, 2, 6, 14, 30, 62]);
        assert_eq!(attestations_under_a_503(300, 900), [0, 300, 600, 900]);
        assert_eq!(attestations_under_a_503(600, 1200), [0, 600, 1200]);
    }

    /// A control plane that accepts every heartbeat with the next one in 1 s
    /// and answers the attestation `status` with `body`; the loop run for
    /// 7 s; the paths it asked.
    async fn attest_for_seven_seconds(status: &'static str, body: String) -> Vec<String> {
        attest_for(1, 7, status, body).await
    }

    /// A control plane that accepts every heartbeat with the next one in
    /// `heartbeat` seconds and answers the attestation `status` with `body`;
    /// the real loop run for `secs` seconds; the paths it asked.
    async fn attest_for(heartbeat: u32, secs: u64, status: &'static str, body: String) -> Vec<String> {
        let heartbeat = serde_json::to_string(&HeartbeatResponse {
            ok: true,
            next_attest_in_secs: heartbeat,
        })
        .expect("serialises");
        let stub = serve(vec![
            ("/v1/heartbeat", "200 OK", heartbeat),
            ("/v1/nonce", "200 OK", crate::test_http::attestation_nonce()),
            ("/v1/attest", status, body),
        ])
        .await;
        let (mut looped, stop) = heartbeat_loop_holding(&stub, Duration::from_secs(4 * 3600)).await;
        let ended = tokio::time::timeout(Duration::from_secs(secs), looped.run()).await.is_ok();
        assert!(!ended, "the loop ended: {:?}", stub.asked());
        assert!(!*stop.borrow(), "the process was told to stop");
        assert!(looped.cert_store.enclave_id().await.is_some(), "the identity was cleared");
        stub.asked()
    }

    /// A 503 on `/v1/attest` backs the periodic attestation off while the
    /// heartbeats go on at their pace: in 7 s, a heartbeat a second, and
    /// attestations at about 0, 2 and 6 s only (D7, B300-06).
    #[tokio::test]
    async fn a_503_on_attest_backs_the_periodic_attestation_off() {
        let asked = attest_for_seven_seconds(
            "503 Service Unavailable",
            service_body(OccamErrorCode::KmsUnavailable, "the database is unreachable"),
        )
        .await;
        let heartbeats = asked.iter().filter(|p| *p == "/v1/heartbeat").count();
        let attests = asked.iter().filter(|p| *p == "/v1/attest").count();
        assert!(heartbeats >= 5, "{heartbeats} heartbeat(s): {asked:?}");
        assert!((1..=3).contains(&attests), "{attests} attestation(s): {asked:?}");
    }

    /// The real loop hands the backoff the heartbeat interval in force (D7,
    /// B300-06), not a constant: at a 2 s heartbeat (`next_attest_in_secs`)
    /// under a lasting `503`, the first wait is two heartbeats, 4 s, then
    /// 8 s, so in 10 s the loop attests at about 0 and 4 s only, twice. A
    /// loop that passed 0 or 1 instead would wait 2 s, then 4 s, and attest
    /// at about 0, 2 and 6 s, three times; at the 1 s heartbeat of the test
    /// above both read the same, so only another heartbeat tells them apart.
    /// Real time, like the loop's other tests: each iteration's own latency
    /// only delays it, the next due attestation being at about 12 s.
    #[tokio::test]
    async fn the_loop_backs_off_at_the_heartbeat_in_force() {
        let asked = attest_for(
            2,
            10,
            "503 Service Unavailable",
            service_body(OccamErrorCode::KmsUnavailable, "the database is unreachable"),
        )
        .await;
        let heartbeats = asked.iter().filter(|p| *p == "/v1/heartbeat").count();
        let attests = asked.iter().filter(|p| *p == "/v1/attest").count();
        assert!(heartbeats >= 4, "{heartbeats} heartbeat(s): {asked:?}");
        assert_eq!(attests, 2, "{attests} attestation(s) at a 2 s heartbeat: {asked:?}");
    }

    /// Any other refusal is not backed off: an attestation at every
    /// heartbeat, as before.
    #[tokio::test]
    async fn a_refused_attestation_is_not_backed_off() {
        let asked = attest_for_seven_seconds(
            "403 Forbidden",
            service_body(OccamErrorCode::CertExpiredOrRevoked, "Nonce is not usable"),
        )
        .await;
        let attests = asked.iter().filter(|p| *p == "/v1/attest").count();
        assert!(attests >= 5, "{attests} attestation(s): {asked:?}");
    }

    #[test]
    fn test_backoff_cap() {
        let mut backoff = INITIAL_BACKOFF_SECS;
        // Simulate several backoff iterations.
        for _ in 0..20 {
            backoff = (backoff * 2).min(MAX_BACKOFF_SECS);
        }
        assert_eq!(backoff, MAX_BACKOFF_SECS);
    }

    #[test]
    fn test_initial_backoff() {
        assert_eq!(INITIAL_BACKOFF_SECS, 2);
    }

    #[test]
    fn test_max_backoff() {
        assert_eq!(MAX_BACKOFF_SECS, 300);
    }

    #[test]
    fn test_backoff_sequence() {
        let mut backoff = INITIAL_BACKOFF_SECS;
        let expected = [4, 8, 16, 32, 64, 128, 256, 300, 300];
        for &exp in &expected {
            backoff = (backoff * 2).min(MAX_BACKOFF_SECS);
            assert_eq!(backoff, exp);
        }
    }

    // -- B300-16b: the ready state and the weights key after the first
    // passing composite result ---------------------------------------------

    /// Seconds after `t0` at which `after` is next due, looking a second at
    /// a time up to `limit`.
    fn next_due(after: &AfterComposite, t0: std::time::Instant, limit: u64) -> Option<u64> {
        (0..=limit).find(|s| after.due(t0 + Duration::from_secs(*s)))
    }

    /// Nothing is due before a passing composite result, however long.
    #[test]
    fn after_composite_waits_for_a_passing_composite_result() {
        let t0 = std::time::Instant::now();
        let after = AfterComposite::new(true);
        assert_eq!(next_due(&after, t0, 4000), None);
        assert!(after.needs_ready() && after.needs_weights());
    }

    /// Due at once after the first passing composite result, and a second
    /// one changes nothing.
    #[test]
    fn after_composite_is_due_at_once_after_the_first_pass() {
        let t0 = std::time::Instant::now();
        let mut after = AfterComposite::new(true);
        after.first_composite_pass();
        assert!(after.due(t0));
        let before = after;
        after.first_composite_pass();
        assert_eq!(after, before);
    }

    /// Once the ready state is set and the weights key written, never due
    /// again, whatever the instant.
    #[test]
    fn after_composite_done_is_never_due_again() {
        let t0 = std::time::Instant::now();
        let mut after = AfterComposite::new(true);
        after.first_composite_pass();
        after.record(true, true, t0, 60);
        assert!(after.done() && !after.gave_up());
        assert_eq!(next_due(&after, t0, 4000), None);
    }

    /// A failed attempt waits as the attestation's backoff waits: at a 60 s
    /// heartbeat 120, 240, 300, 300 s; at a 1 s heartbeat 2, 4, 8 s (the
    /// user's numbers of 2026-10-14).
    #[test]
    fn after_composite_waits_two_heartbeats_doubling_to_the_cap() {
        for (heartbeat, want) in [(60, vec![120, 240, 300, 300]), (1, vec![2, 4, 8, 16])] {
            let t0 = std::time::Instant::now();
            let mut after = AfterComposite::new(true);
            after.first_composite_pass();
            let mut now = t0;
            let mut waits = Vec::new();
            for _ in 0..want.len() {
                after.record(false, false, now, heartbeat);
                let wait = next_due(&after, now, 400).expect("due again");
                waits.push(wait);
                now += Duration::from_secs(wait);
            }
            assert_eq!(waits, want, "at a {heartbeat} s heartbeat");
        }
    }

    /// Exactly eight failed attempts, then the weights stay locked: never
    /// due again, whatever the instant (the user's bound of 2026-10-14).
    #[test]
    fn after_composite_gives_up_after_eight_attempts() {
        let t0 = std::time::Instant::now();
        let mut after = AfterComposite::new(true);
        after.first_composite_pass();
        let mut now = t0;
        let mut attempts = 0;
        while let Some(wait) = next_due(&after, now, 400) {
            now += Duration::from_secs(wait);
            attempts += 1;
            after.record(false, false, now, 60);
            assert!(attempts <= MAX_AFTER_COMPOSITE_ATTEMPTS, "more attempts than the bound");
        }
        assert_eq!(attempts, 8, "not the user's bound of eight attempts");
        assert!(after.gave_up());
        assert_eq!(next_due(&after, now, 100_000), None);
    }

    /// The ready state set once is not set again when the weights key
    /// fails: the next attempt claims the key alone.
    #[test]
    fn after_composite_sets_the_ready_state_once() {
        let t0 = std::time::Instant::now();
        let mut after = AfterComposite::new(true);
        after.first_composite_pass();
        after.record(true, false, t0, 1);
        assert!(!after.needs_ready(), "the ready state would be set again");
        assert!(after.needs_weights());
        assert!(!after.done());
        after.record(false, true, t0 + Duration::from_secs(2), 1);
        assert!(after.done(), "the key written after the ready state is done");
    }

    /// Without a weights key configured, the ready state alone.
    #[test]
    fn after_composite_without_a_weights_key_sets_the_ready_state_alone() {
        let t0 = std::time::Instant::now();
        let mut after = AfterComposite::new(false);
        after.first_composite_pass();
        assert!(after.needs_ready() && !after.needs_weights());
        after.record(true, false, t0, 60);
        assert!(after.done());
    }

    /// The weights key's name the loop tests claim.
    const WEIGHTS_NAME: &str = "abcdef012345-weights";

    /// A P-256 encryption key as the cert store holds it (PKCS#8 DER) and
    /// its SEC1 point, which the control plane wraps a secret to.
    fn encryption_key() -> (Vec<u8>, Vec<u8>) {
        use p256::pkcs8::EncodePrivateKey as _;
        let secret = p256::SecretKey::from_slice(&[0x11; 32]).expect("a valid P-256 scalar");
        let der = secret.to_pkcs8_der().expect("PKCS#8").as_bytes().to_vec();
        let point = crate::bootstrap::enrollment::encryption_public_point(&der).expect("its point");
        (der, point)
    }

    /// A running composite agent's control plane: every heartbeat accepted
    /// with the next in 1 s, nonces issued, the attestation answered
    /// `attest`, the release of a secret answered `release_status` with the
    /// weights key wrapped to `point`.
    async fn composite_control_plane(attest: String, release_status: &'static str, point: &[u8]) -> Stub {
        composite_control_plane_answering(vec![("200 OK", attest)], release_status, point).await
    }

    /// The same control plane, its attestations answered in turn by
    /// `attests` (status, body), the last from then on.
    async fn composite_control_plane_answering(
        attests: Vec<(&'static str, String)>,
        release_status: &'static str,
        point: &[u8],
    ) -> Stub {
        let heartbeat = serde_json::to_string(&HeartbeatResponse {
            ok: true,
            next_attest_in_secs: 1,
        })
        .expect("serialises");
        let wrapped = occam_shared::secret_wrap::wrap(point, b"weights key").expect("wrap");
        let mut routes = vec![
            ("/v1/heartbeat", "200 OK", heartbeat),
            ("/v1/nonce", "200 OK", crate::test_http::attestation_nonce()),
        ];
        routes.extend(attests.into_iter().map(|(status, body)| ("/v1/attest", status, body)));
        routes.push(("/v1/secrets/", release_status, serde_json::json!({ "wrapped": wrapped }).to_string()));
        serve(routes).await
    }

    /// What api-gw answers a passing attestation.
    fn passing() -> String {
        serde_json::json!({
            "success": true,
            "attestation_id": uuid::Uuid::nil(),
            "tcb_status": "UpToDate",
            "jwt": "header.payload.signature",
            "ttl_secs": 3600,
        })
        .to_string()
    }

    /// A composite agent's loop against `stub`: `SEV_SNP_WITH_NVIDIA_GPU`,
    /// two GPUs declared, `collector` reading them, its weights key written
    /// under `dir`, its encryption key `der` in the cert store.
    async fn composite_loop(
        stub: &Stub,
        collector: Arc<dyn crate::gpu_collector::GpuEvidenceCollector>,
        dir: &std::path::Path,
        der: Vec<u8>,
    ) -> (HeartbeatLoop, watch::Receiver<bool>) {
        let mut config = crate::test_http::agent_config(&stub.url);
        config.tee_type_override = Some(occam_shared::TeeType::SevSnpWithNvidiaGpu);
        config.gpu_count = Some(2);
        config.weights_secret = Some((
            WEIGHTS_NAME.to_owned(),
            dir.join("weights").to_string_lossy().into_owned(),
        ));
        let http = reqwest::Client::new();
        let (tx, rx) = watch::channel(false);
        let probe = tx.subscribe();
        let engine: Arc<dyn QuoteEngine> = Arc::new(
            crate::quote_engine::Composite::new(
                Box::new(crate::quote_engine::MockQuoteEngine::new(occam_shared::TeeType::SevSnp)),
                occam_shared::TeeType::SevSnpWithNvidiaGpu,
            )
            .expect("the SEV-SNP half"),
        );
        let cert_store = Arc::new(CertStore::new());
        cert_store
            .store(crate::bootstrap::cert_store::StoredIdentity {
                identity: occam_shared::MtlsIdentity {
                    cert_der: vec![0xDE, 0xAD],
                    private_key: vec![0xBE, 0xEF],
                    encryption_private_key: Some(der),
                    encryption_xwing_seed: None,
                    encryption_mlkem1024p384_seed: None,
                },
                enclave_id: uuid::Uuid::new_v4(),
                ca_chain_pem: Vec::new(),
                issued_at: std::time::Instant::now(),
                validity: Duration::from_secs(4 * 3600),
            })
            .await;
        let looped = HeartbeatLoop::new(
            Arc::new(config),
            cert_store,
            Arc::new(EnrollmentClient::with_client(http.clone(), &stub.url)),
            engine,
            Arc::new(AttestationClient::new(http.clone(), &stub.url).with_gpu_collector(collector)),
            http,
            rx,
            tx,
        );
        (looped, probe)
    }

    /// A scratch directory of the test's own, beside the test binary.
    fn scratch(name: &str) -> std::path::PathBuf {
        let exe = std::env::current_exe().expect("test binary path");
        let dir = exe
            .parent()
            .expect("deps directory")
            .join(format!("occam-agent-weights-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch directory");
        dir
    }

    /// The real loop run for `secs` seconds; it must still be running and
    /// the process not told to stop.
    async fn run_for(looped: &mut HeartbeatLoop, stop: &watch::Receiver<bool>, secs: u64) {
        let ended = tokio::time::timeout(Duration::from_secs(secs), looped.run()).await.is_ok();
        assert!(!ended, "the loop ended");
        assert!(!*stop.borrow(), "the process was told to stop");
    }

    fn releases(stub: &Stub) -> Vec<String> {
        stub.asked().into_iter().filter(|p| p.starts_with("/v1/secrets/")).collect()
    }

    /// The first passing result whose attestation carried both GPUs'
    /// evidence sets the ready state - after that collection, before the
    /// claim's own - then claims `<image id>-weights` once and writes it
    /// `0400`; no later passing result claims it again (B300-16b).
    #[tokio::test]
    async fn the_first_passing_composite_result_makes_the_gpus_ready_then_claims_the_weights_once() {
        use std::os::unix::fs::PermissionsExt as _;
        let (der, point) = encryption_key();
        let stub = composite_control_plane(passing(), "200 OK", &point).await;
        let collector = Arc::new(crate::gpu_collector::test_doubles::Serving::fixture("blackwell_gb100_two_gpus"));
        let dir = scratch("first-pass");
        let (mut looped, stop) = composite_loop(&stub, collector.clone(), &dir, der).await;
        run_for(&mut looped, &stop, 5).await;
        assert_eq!(collector.ready_calls(), [1], "the ready state not set once, after the first collection");
        assert_eq!(
            releases(&stub),
            [format!("/v1/secrets/{WEIGHTS_NAME}/release")],
            "{:?}",
            stub.asked()
        );
        let written = dir.join("weights");
        assert_eq!(std::fs::read(&written).expect("the key written"), b"weights key");
        let mode = std::fs::metadata(&written).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o400);
        assert!(collector.asked().len() >= 3, "the loop stopped attesting: {:?}", stub.asked());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Passing attestations that carried no GPU evidence - a collector that
    /// reads none - never set the ready state nor claim the weights: without
    /// a GPU, the weights stay locked (AI-REL-02).
    #[tokio::test]
    async fn a_cpu_attestation_under_the_composite_type_never_readies_nor_claims() {
        let (der, point) = encryption_key();
        let stub = composite_control_plane(passing(), "200 OK", &point).await;
        let collector = Arc::new(crate::gpu_collector::test_doubles::ReadsNone::default());
        let dir = scratch("cpu-half");
        let (mut looped, stop) = composite_loop(&stub, collector.clone(), &dir, der).await;
        run_for(&mut looped, &stop, 5).await;
        assert!(collector.asked() >= 3, "the loop did not attest: {:?}", stub.asked());
        assert!(releases(&stub).is_empty(), "{:?}", stub.asked());
        assert!(!dir.join("weights").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Refused attestations that carried the GPUs' evidence set nothing and
    /// claim nothing.
    #[tokio::test]
    async fn a_refused_composite_attestation_readies_nothing() {
        let (der, point) = encryption_key();
        let refused = serde_json::json!({
            "success": false,
            "attestation_id": uuid::Uuid::nil(),
            "tcb_status": "UpToDate",
            "jwt": null,
            "fail_code": "tee_type_refused",
        })
        .to_string();
        let stub = composite_control_plane(refused, "200 OK", &point).await;
        let collector = Arc::new(crate::gpu_collector::test_doubles::Serving::fixture("blackwell_gb100_two_gpus"));
        let dir = scratch("refused");
        let (mut looped, stop) = composite_loop(&stub, collector.clone(), &dir, der).await;
        run_for(&mut looped, &stop, 4).await;
        assert!(collector.asked().len() >= 2, "the loop did not attest: {:?}", stub.asked());
        assert!(collector.ready_calls().is_empty(), "the ready state set after a refusal");
        assert!(releases(&stub).is_empty(), "{:?}", stub.asked());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A refused weights claim is retried within its bound, not at every
    /// heartbeat: in 7 s at a 1 s heartbeat, attempts at about 0, 2 and 6 s
    /// (two or three), the ready state set once. The bound itself is
    /// `after_composite_gives_up_after_eight_attempts`'s.
    #[tokio::test]
    async fn a_refused_weights_claim_is_retried_within_its_bound() {
        let (der, point) = encryption_key();
        let stub = composite_control_plane(passing(), "403 Forbidden", &point).await;
        let collector = Arc::new(crate::gpu_collector::test_doubles::Serving::fixture("blackwell_gb100_two_gpus"));
        let dir = scratch("retried");
        let (mut looped, stop) = composite_loop(&stub, collector.clone(), &dir, der).await;
        run_for(&mut looped, &stop, 7).await;
        let claims = releases(&stub).len();
        assert!((2..=3).contains(&claims), "{claims} claim(s): {:?}", stub.asked());
        assert_eq!(collector.ready_calls().len(), 1, "the ready state set again at a retry");
        assert!(!dir.join("weights").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A ready state that is never set leaves the weights key unclaimed
    /// (AI-DRV-03, AI-REL-02): the key comes only after a ready state set,
    /// and the ready state is retried within its bound, not at every
    /// heartbeat - in 7 s at a 1 s heartbeat, attempts at about 0, 2 and
    /// 6 s.
    #[tokio::test]
    async fn a_ready_state_that_fails_leaves_the_weights_key_unclaimed() {
        let (der, point) = encryption_key();
        let stub = composite_control_plane(passing(), "200 OK", &point).await;
        let collector = Arc::new(
            crate::gpu_collector::test_doubles::Serving::fixture("blackwell_gb100_two_gpus").failing_ready(u32::MAX),
        );
        let dir = scratch("ready-fails");
        let (mut looped, stop) = composite_loop(&stub, collector.clone(), &dir, der).await;
        run_for(&mut looped, &stop, 7).await;
        let readies = collector.ready_calls().len();
        assert!((2..=3).contains(&readies), "{readies} ready state attempt(s)");
        assert!(releases(&stub).is_empty(), "the weights key claimed without a ready state: {:?}", stub.asked());
        assert!(!dir.join("weights").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A ready state that fails once is set at the next attempt, and the
    /// weights key is claimed then, once.
    #[tokio::test]
    async fn the_weights_key_is_claimed_once_the_ready_state_is_set_after_a_failure() {
        let (der, point) = encryption_key();
        let stub = composite_control_plane(passing(), "200 OK", &point).await;
        let collector = Arc::new(
            crate::gpu_collector::test_doubles::Serving::fixture("blackwell_gb100_two_gpus").failing_ready(1),
        );
        let dir = scratch("ready-once");
        let (mut looped, stop) = composite_loop(&stub, collector.clone(), &dir, der).await;
        run_for(&mut looped, &stop, 5).await;
        assert_eq!(collector.ready_calls().len(), 2, "not one failed then one set");
        assert_eq!(
            releases(&stub),
            [format!("/v1/secrets/{WEIGHTS_NAME}/release")],
            "{:?}",
            stub.asked()
        );
        assert_eq!(std::fs::read(dir.join("weights")).expect("the key written"), b"weights key");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The attestation of the weights claim refused under a retired policy
    /// (403 `OCCAM_ERR_017`, A-017) stops the agent at once: the loop ends,
    /// the process told to stop, the identity cleared, no attestation after
    /// it - though the next one would pass, so that only the claim's
    /// refusal can have stopped it.
    #[tokio::test]
    async fn the_weights_claim_refused_under_a_retired_policy_stops_the_agent() {
        let refusal = crate::test_http::attestation_retired_message();
        let (der, point) = encryption_key();
        let stub = composite_control_plane_answering(
            vec![
                ("200 OK", passing()),
                ("403 Forbidden", service_body(OccamErrorCode::PolicyRetired, &refusal)),
                ("200 OK", passing()),
            ],
            "200 OK",
            &point,
        )
        .await;
        let collector = Arc::new(crate::gpu_collector::test_doubles::Serving::fixture("blackwell_gb100_two_gpus"));
        let dir = scratch("retired");
        let (mut looped, stop) = composite_loop(&stub, collector.clone(), &dir, der).await;
        tokio::time::timeout(Duration::from_secs(20), looped.run())
            .await
            .expect("the loop went on after the weights claim was refused under a retired policy");
        assert!(*stop.borrow(), "the loop ended without stopping the process");
        assert!(
            looped.cert_store.enclave_id().await.is_none(),
            "the identity was kept after a retired policy"
        );
        assert_eq!(looped.attestation_client.policy_retired().as_deref(), Some(refusal.as_str()));
        let attests = stub.asked().iter().filter(|p| p.starts_with("/v1/attest")).count();
        assert_eq!(attests, 2, "{:?}", stub.asked());
        assert_eq!(collector.ready_calls(), [1], "the ready state not set once before the claim");
        assert!(releases(&stub).is_empty(), "{:?}", stub.asked());
        assert!(!dir.join("weights").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- K8S-2 (2026-10-20): the secrets claimed again ----------------

    /// Due an interval after the start, then an interval after each attempt,
    /// passed or failed; never without a secret to refresh.
    #[test]
    fn secret_refresh_is_due_every_interval_and_never_without_a_secret() {
        let t0 = std::time::Instant::now();
        let mut r = SecretRefresh::new(3600, t0, true);
        assert!(!r.due(t0), "claimed again at once, beside the claim at start");
        assert!(!r.due(t0 + Duration::from_secs(3599)));
        assert!(r.due(t0 + Duration::from_secs(3600)));
        r.record(t0 + Duration::from_secs(3700));
        assert!(!r.due(t0 + Duration::from_secs(3701)), "not pushed back an interval");
        assert!(!r.due(t0 + Duration::from_secs(7299)));
        assert!(r.due(t0 + Duration::from_secs(7300)));
        let mut none = SecretRefresh::new(3600, t0, false);
        none.record(t0);
        assert!(!none.due(t0 + Duration::from_secs(1_000_000)), "due with nothing to refresh");
    }

    const JOIN_NAME: &str = "abcdef012345-k8s-join";
    const ROOT_KEY_NAME: &str = "abcdef012345-root";

    /// A running node's control plane: heartbeats accepted every 1 s,
    /// attestations answered in turn by `attests`, releases of the join
    /// secret answered in turn with `values`, wrapped to `point`.
    async fn refreshing_control_plane(attests: Vec<(&'static str, String)>, values: &[&[u8]], point: &[u8]) -> Stub {
        let heartbeat = serde_json::to_string(&HeartbeatResponse { ok: true, next_attest_in_secs: 1 }).expect("serialises");
        let mut routes = vec![
            ("/v1/heartbeat", "200 OK", heartbeat),
            ("/v1/nonce", "200 OK", crate::test_http::attestation_nonce()),
        ];
        routes.extend(attests.into_iter().map(|(status, body)| ("/v1/attest", status, body)));
        // K8S-SIGNED: each value released signed by the node's pinned test
        // key, at increasing epochs, as `occam-k8s join rotate` stores it.
        for (epoch, value) in (1u64..).zip(values) {
            let signed = crate::k8s_secret::test_support::signed(
                "abcdef012345",
                occam_shared::k8s_secret_signature::Kind::Join,
                epoch,
                value,
            );
            let wrapped = occam_shared::secret_wrap::wrap(point, &signed).expect("wrap");
            routes.push(("/v1/secrets/", "200 OK", serde_json::json!({ "wrapped": wrapped }).to_string()));
        }
        serve(routes).await
    }

    /// A CPU node's loop against `stub`, its join secret at `dir/k8s-join`
    /// refreshed every second (below the configuration's bound: the
    /// interval is set on the configuration itself).
    async fn refreshing_loop(stub: &Stub, dir: &std::path::Path, der: Vec<u8>) -> (HeartbeatLoop, watch::Receiver<bool>) {
        refreshing_loop_of(stub, dir, der, &[]).await
    }

    /// [`refreshing_loop`], with the `(name, file)` pairs of `more` refreshed
    /// beside the join secret, each file in `dir`.
    async fn refreshing_loop_of(
        stub: &Stub,
        dir: &std::path::Path,
        der: Vec<u8>,
        more: &[(&str, &str)],
    ) -> (HeartbeatLoop, watch::Receiver<bool>) {
        let mut config = crate::test_http::agent_config(&stub.url);
        let pair = (JOIN_NAME.to_owned(), dir.join("k8s-join").to_string_lossy().into_owned());
        // A secret claimed at start and never refreshed (an image's disk
        // key): the loop must leave it alone (the review of 2026-10-20 found
        // `config.secrets` handed to the refresh green on every test).
        let root_key = (ROOT_KEY_NAME.to_owned(), dir.join("root-key").to_string_lossy().into_owned());
        let more: Vec<(String, String)> =
            more.iter().map(|(name, file)| ((*name).to_owned(), dir.join(file).to_string_lossy().into_owned())).collect();
        config.secrets = [vec![root_key, pair.clone()], more.clone()].concat();
        config.refresh_secrets = [vec![pair], more].concat();
        config.secret_refresh_secs = 1;
        config.k8s_secrets = Arc::new(crate::k8s_secret::test_support::guard("abcdef012345"));
        let http = reqwest::Client::new();
        let (tx, rx) = watch::channel(false);
        let probe = tx.subscribe();
        let engine: Arc<dyn QuoteEngine> =
            Arc::new(crate::quote_engine::MockQuoteEngine::new(occam_shared::TeeType::SevSnp));
        let cert_store = Arc::new(CertStore::new());
        cert_store
            .store(crate::bootstrap::cert_store::StoredIdentity {
                identity: occam_shared::MtlsIdentity {
                    cert_der: vec![0xDE, 0xAD],
                    private_key: vec![0xBE, 0xEF],
                    encryption_private_key: Some(der),
                    encryption_xwing_seed: None,
                    encryption_mlkem1024p384_seed: None,
                },
                enclave_id: uuid::Uuid::new_v4(),
                ca_chain_pem: Vec::new(),
                issued_at: std::time::Instant::now(),
                validity: Duration::from_secs(4 * 3600),
            })
            .await;
        let looped = HeartbeatLoop::new(
            Arc::new(config),
            cert_store,
            Arc::new(EnrollmentClient::with_client(http.clone(), &stub.url)),
            engine,
            Arc::new(AttestationClient::new(http.clone(), &stub.url)),
            http,
            rx,
            tx,
        );
        (looped, probe)
    }

    /// The real loop claims the join secret again at its interval and
    /// replaces the file with the new value the service now releases (a
    /// rotated token); the file is never claimed at the loop's first turn,
    /// the claim at start having just written it.
    #[tokio::test]
    async fn the_real_loop_refreshes_the_join_secret() {
        use std::os::unix::fs::PermissionsExt as _;
        let (der, point) = encryption_key();
        let stub = refreshing_control_plane(vec![("200 OK", passing())], &[b"join v1", b"join v2"], &point).await;
        let dir = scratch("k8s2-refresh");
        let file = dir.join("k8s-join");
        crate::write_secret_file(&file.to_string_lossy(), b"join v0").expect("the claim at start");
        let (mut looped, stop) = refreshing_loop(&stub, &dir, der).await;
        run_for(&mut looped, &stop, 5).await;
        let claims = releases(&stub);
        assert!(claims.len() >= 2, "{:?}", stub.asked());
        assert!(claims.iter().all(|p| p == &format!("/v1/secrets/{JOIN_NAME}/release")), "{claims:?}");
        assert_eq!(std::fs::read(&file).expect("the join secret"), b"join v2", "the rotated value not taken");
        let mode = std::fs::metadata(&file).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o400);
        assert!(!dir.join("k8s-join.refresh").exists(), "a staged file left");
        assert!(
            !claims.iter().any(|p| p.contains(ROOT_KEY_NAME)) && !dir.join("root-key").exists(),
            "a secret claimed at start and not named by OCCAM_REFRESH_SECRETS refreshed: {claims:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The attestation of a refresh refused under a retired policy (403
    /// `OCCAM_ERR_017`, A-017) stops the agent at once: the loop ends, the
    /// process told to stop, the identity cleared, no attestation after it
    /// though the next would pass; the file claimed at start is kept.
    #[tokio::test]
    async fn the_real_loop_stops_when_a_refresh_is_refused_under_a_retired_policy() {
        let refusal = crate::test_http::attestation_retired_message();
        let (der, point) = encryption_key();
        let stub = refreshing_control_plane(
            vec![
                ("200 OK", passing()),
                ("200 OK", passing()),
                ("403 Forbidden", service_body(OccamErrorCode::PolicyRetired, &refusal)),
                ("200 OK", passing()),
            ],
            &[b"join v1"],
            &point,
        )
        .await;
        let dir = scratch("k8s2-retired");
        let file = dir.join("k8s-join");
        crate::write_secret_file(&file.to_string_lossy(), b"join v0").expect("the claim at start");
        let (mut looped, stop) = refreshing_loop(&stub, &dir, der).await;
        tokio::time::timeout(Duration::from_secs(20), looped.run())
            .await
            .expect("the loop went on after a refresh was refused under a retired policy");
        assert!(*stop.borrow(), "the loop ended without stopping the process");
        assert!(looped.cert_store.enclave_id().await.is_none(), "the identity was kept after a retired policy");
        let attests = stub.asked().iter().filter(|p| p.starts_with("/v1/attest")).count();
        assert_eq!(attests, 3, "{:?}", stub.asked());
        assert!(releases(&stub).is_empty(), "{:?}", stub.asked());
        assert_eq!(std::fs::read(&file).expect("kept"), b"join v0");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- S-LOW1212 (2026-12-13): the API key list's bound --------------

    const CI_NAME: &str = "abcdef012345-ci-api-keys";

    /// An API key list is removed at its second failed refresh in a row and
    /// at each one after; a refresh that succeeds starts the count over; a
    /// join secret that fails as often is never handed back, nor a list that
    /// is not in the refresh.
    #[test]
    fn s_low1212_an_api_key_list_is_removed_after_two_failed_refreshes_in_a_row() {
        let refreshed = vec![
            (JOIN_NAME.to_owned(), "/run/occam/secrets/k8s-join".to_owned()),
            (CI_NAME.to_owned(), "/run/occam/secrets/ci-api-keys".to_owned()),
        ];
        let both: Vec<String> = refreshed.iter().map(|(_, p)| p.clone()).collect();
        let list = vec!["/run/occam/secrets/ci-api-keys".to_owned()];
        let mut bound = ApiKeyListBound::default();
        assert!(bound.record(&refreshed, &both).is_empty(), "removed at the first failure");
        assert_eq!(bound.record(&refreshed, &both), list, "kept at the second failure in a row");
        assert_eq!(bound.record(&refreshed, &both), list, "kept at the third");
        assert!(bound.record(&refreshed, &[]).is_empty(), "removed after a refresh that succeeded");
        assert!(bound.record(&refreshed, &both).is_empty(), "the count not started over by a success");
        assert_eq!(bound.record(&refreshed, &both), list);
        let join_only = vec![refreshed[0].clone()];
        let mut joins = ApiKeyListBound::default();
        for _ in 0..4 {
            assert!(joins.record(&join_only, &both).is_empty(), "a join secret removed");
        }
    }

    /// The real loop, its releases failing (503) at every refresh: the API
    /// key list claimed at start is removed once two refreshes in a row
    /// failed, so the gateway fails closed; the join secret beside it, which
    /// failed as often, keeps its file.
    ///
    /// To watch it fail: `tools/watch-new-tests-fail.py --only S-LOW1212:`.
    #[tokio::test]
    async fn s_low1212_the_real_loop_removes_an_api_key_list_it_cannot_claim_again() {
        let (der, _point) = encryption_key();
        let heartbeat = serde_json::to_string(&HeartbeatResponse { ok: true, next_attest_in_secs: 1 }).expect("serialises");
        let stub = serve(vec![
            ("/v1/heartbeat", "200 OK", heartbeat),
            ("/v1/nonce", "200 OK", crate::test_http::attestation_nonce()),
            ("/v1/attest", "200 OK", passing()),
            ("/v1/secrets/", "503 Service Unavailable", "{}".to_owned()),
        ])
        .await;
        let dir = scratch("s-low1212-cikeys");
        let (join, list) = (dir.join("k8s-join"), dir.join("ci-api-keys"));
        crate::write_secret_file(&join.to_string_lossy(), b"join v0").expect("the claim at start");
        crate::write_secret_file(&list.to_string_lossy(), b"the list claimed at start\n").expect("the claim at start");
        let (mut looped, stop) = refreshing_loop_of(&stub, &dir, der, &[(CI_NAME, "ci-api-keys")]).await;
        run_for(&mut looped, &stop, 6).await;
        let claims = releases(&stub);
        assert!(
            claims.iter().filter(|p| p.contains(CI_NAME)).count() >= 2,
            "fewer than two refreshes of the list: {:?}",
            stub.asked()
        );
        assert!(!list.exists(), "the API key list kept after two failed refreshes in a row");
        assert_eq!(std::fs::read(&join).expect("the join secret kept"), b"join v0");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
