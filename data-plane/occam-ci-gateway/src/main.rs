//! # oCCAM confidential inference gateway (CI-2b)
//!
//! Runs in the attested cVM or TD beside the oCCAM agent and the inference
//! server. A client's prompts reach it encrypted end to end (Oblivious HTTP,
//! RFC 9458, over HPKE, RFC 9180) to a key born here, in memory; it opens
//! them, relays the OpenAI routes Q-CI-14 retains to the inference server on
//! a loopback address, and seals the answer to the request's own context.
//!
//! Its key configuration is bound to the agent's Attestation Result by the
//! one function, `occam_shared::inference_binding::ci_key_nonce`, which the
//! agent's workload socket signs into the EAT as `eat_nonce`: a client's
//! proxy verifies the EAT, recomputes the nonce, and only then encrypts.
//!
//! The wire contract is `docs/specs/confidential-inference-wire.md`; the
//! decisions it applies, `docs/specs/confidential-inference-decisions.md`.
//!
//! ## What it never does
//! - Write or log a private key, a prompt, an answer, a header value or a
//!   nonce (CI-KEY-01, Q-CI-10). Its log set-up installs no bridge from the
//!   `log` crate: the OHTTP library's own `trace!` lines, one of which prints
//!   a key pair it generates, go nowhere.
//! - Relay anywhere but a loopback address, or through a proxy the
//!   environment names.
//! - Relay a client's API key: it checks it itself, inside the envelope,
//!   against the list of fingerprints `OCCAM_CI_API_KEYS` names (CI-2c),
//!   required unless that variable says `off`.
//!
//! A request asking `"stream": true` gets the inference server's
//! server-sent events back as a chunked response
//! (`draft-ietf-ohai-chunked-ohttp-05`), each chunk sealed as it arrives,
//! the last one marked so that a truncation is detected (CI-2d).
//!
//! Written 2026-10-22 (CI-2b), API keys 2026-10-27 (CI-2c), streams
//! 2026-11-12 (CI-2d); built and tested in WSL, not built on the server, not
//! deployed, never run in a VM.
#![deny(clippy::all)]
#![deny(clippy::pedantic)]
// Lint policy, matching the agent's: nursery is warn (its contents change
// between clippy releases), doc_markdown off (prose dense with protocol
// names).
#![warn(clippy::nursery)]
#![allow(clippy::doc_markdown)]
#![deny(unsafe_code)]
#![deny(missing_docs)]
#![deny(rust_2018_idioms)]
#![allow(clippy::module_name_repetitions)]

mod api_keys;
mod attestation;
mod config;
mod error;
mod frame;
mod keys;
mod relay;
mod server;
#[cfg(test)]
mod testkit;

use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

use rand::Rng as _;
use tokio::sync::Semaphore;

use crate::config::Config;
use crate::keys::KeyRing;
use crate::server::GatewayState;

/// The log filter: `RUST_LOG` when set, else `info`; the OHTTP, Binary HTTP
/// and HPKE crates always off.
fn log_filter() -> tracing_subscriber::EnvFilter {
    let base = std::env::var("RUST_LOG").unwrap_or_else(|_| "info".to_owned());
    tracing_subscriber::EnvFilter::new(format!("{base},ohttp=off,bhttp=off,hpke=off"))
}

/// The JSON log on stderr, set as the global subscriber WITHOUT
/// the bridge from the `log` crate (which `init()` would install): `log`
/// records are never collected.
fn init_logging() -> Result<(), String> {
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_writer(std::io::stderr)
        .with_env_filter(log_filter())
        .finish();
    tracing::subscriber::set_global_default(subscriber).map_err(|e| format!("the log: {e}"))
}

fn build_state(config: Config) -> Result<GatewayState, String> {
    let clock = server::system_clock();
    let now = clock();
    let mut first = [0u8; 1];
    rand::rand_core::UnwrapErr(rand::rngs::SysRng).fill_bytes(&mut first);
    let ring = KeyRing::new(now, config.key_lifetime_secs, config.key_grace_secs, keys::MAX_SEEN, keys::generate, first[0])
        .map_err(|e| e.0)?;
    let upstream = relay::Upstream::new(config.upstream, config.upstream_timeout, config.max_response_bytes)?;
    let api_keys = config.api_keys.as_ref().map_or(api_keys::ApiKeys::Off, api_keys::ApiKeys::file);
    Ok(GatewayState {
        api_keys,
        in_flight: Arc::new(Semaphore::new(config.max_in_flight)),
        ring: Mutex::new(ring),
        queue: attestation::AttestQueue::new(),
        limit: attestation::RateLimit::new(),
        upstream,
        clock,
        publish_attempt: AtomicU64::new(0),
        config,
    })
}

async fn run() -> Result<(), String> {
    let config = Config::from_vars(&|name: &str| std::env::var(name).ok())?;
    let listen = config.listen;
    if let Some(path) = &config.api_keys {
        tracing::info!(list = %path, "ci-gateway: API keys required, checked against the list");
    } else {
        tracing::warn!("ci-gateway: OCCAM_CI_API_KEYS=off, no API key checked (a public demonstration only)");
    }
    let state = Arc::new(build_state(config)?);
    {
        let key = state.ring.lock().map_err(|_| "the key ring".to_owned())?.current();
        tracing::info!(
            listen = %listen,
            key_id = key.key_id,
            not_after = key.not_after,
            "ci-gateway: listening, one HPKE key in memory (MLKEM1024-P384, HKDF-SHA384, AES-256-GCM)"
        );
    }
    tokio::spawn(server::keep_published(Arc::clone(&state)));
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(|e| format!("cannot listen on {listen}: {e}"))?;
    let header_timeout = state.config.header_timeout;
    // systemd stops a unit with SIGTERM; a terminal with SIGINT.
    let shutdown = async {
        let term = async {
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(mut s) => {
                    s.recv().await;
                }
                Err(_) => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            () = term => {}
        }
    };
    // Not axum::serve, which sets no header read timeout (audit L-6).
    let max_connections = state.config.max_connections;
    server::serve(listener, server::router(state), header_timeout, max_connections, shutdown).await;
    Ok(())
}

#[tokio::main]
async fn main() {
    occam_shared::tls_provider::install_process_default();
    if let Err(e) = init_logging() {
        eprintln!("occam-ci-gateway: {e}");
        std::process::exit(1);
    }
    if let Err(e) = run().await {
        tracing::error!(error = %e, "ci-gateway: stopped");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    /// The log set-up installs no `log` bridge: a `LogTracer`, or
    /// `tracing_subscriber`'s `init()` (which installs one), would hand the
    /// OHTTP library's `trace!` of a generated key pair to the journal.
    #[test]
    fn the_log_set_up_bridges_nothing_from_the_log_crate() {
        // A checkout under core.autocrlf gives CRLF: read the text as LF.
        let source = include_str!("main.rs").replace("\r\n", "\n");
        let production = source.split(concat!("#[cfg(test)]\nmod ", "tests")).next().expect("the production part");
        assert!(production.contains(".finish();"), "the subscriber is not built with finish()");
        assert!(production.contains("set_global_default(subscriber)"));
        for forbidden in [concat!("LogTr", "acer"), concat!(".in", "it()"), concat!(".try_in", "it()"), concat!("tracing_", "log")] {
            assert!(!production.contains(forbidden), "main.rs uses {forbidden}");
        }
        let filter = super::log_filter().to_string();
        for target in ["ohttp=off", "bhttp=off", "hpke=off"] {
            assert!(filter.contains(target), "{filter} lacks {target}");
        }
    }
}
