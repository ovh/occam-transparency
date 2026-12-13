//! Attestations of the current key: the agent's workload socket asked for a
//! result whose `eat_nonce` is `inference_binding::ci_key_nonce` over the
//! key configuration, its `not_after` and a nonce (the client's, or the
//! gateway's own for the published one), bounded as the public demo's relay
//! is (CI-KEY-03, CI-KEY-05, Q-CI-07).
//!
//! # The socket's protocol
//!
//! `data-plane/occam-agent/src/workload_socket.rs`: one HTTP/1.1 request per
//! connection, `POST /attest {"nonce": "..."}` with `Content-Length`, one
//! connection at a time, the answer
//! `{"attestation_jwt", "attestation_id", "tcb_status", "nonce"}` (200), 403
//! when the attestation ran and did not pass, 502 or 504 when it could not
//! run, then the connection closes. The gateway is the only member of the
//! socket's group in an inference image (CI-1a writes that drop-in).

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::http::HeaderMap;
use occam_shared::crypto::base64url_encode;
use occam_shared::inference_binding::{self, ci_key_nonce};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::Mutex;
use tokio::time::Instant;

use crate::config::Cidr;
use crate::error::{self, Refusal};
use crate::keys::KeyView;

/// The longest answer read from the socket (an EAT with eight GPUs' claims
/// is far below it).
pub const MAX_ANSWER_BYTES: usize = 256 * 1024;
/// The agent's own 60 s, and 10 to reach it.
pub const SOCKET_TIMEOUT: Duration = Duration::from_secs(70);
/// At least this long between the starts of two attestations.
pub const INTERVAL: Duration = Duration::from_secs(2);
/// Attestations in the queue at most: one running, ten waiting.
pub const QUEUE_MAX: usize = 11;
/// Attestations per address per window.
pub const PER_ADDRESS: usize = 3;
/// The per-address window.
pub const PER_ADDRESS_WINDOW: Duration = Duration::from_secs(60);
/// Addresses remembered at most: past it the expired windows are dropped,
/// then, still full, the one used longest ago (S-LOW1212, F-ab98fd1770 of the
/// audit of 2026-12-12: until then only the expired ones went, and the map
/// grew past this bound while its windows were fresh).
const ADDRESSES_MAX: usize = 10_000;

/// The address a per-address bound counts (S-LOW1212): an IPv4 address as it
/// is, an IPv4-mapped IPv6 one as its IPv4 address, any other IPv6 address
/// as its /64, the block one subscriber is given. Until then each IPv6
/// address of a /64 had a bound of its own.
#[must_use]
pub fn bound_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or_else(
            || IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !u128::from(u64::MAX))),
            IpAddr::V4,
        ),
    }
}

/// The nonce the EAT must carry for `key` and `nonce`: the base64url of
/// `ci_key_nonce`, 43 characters.
///
/// # Errors
///
/// `nonce_refused` with the Relying Party nonce's sentence; `internal` for a
/// key the binding refuses (none the ring makes).
pub fn eat_nonce_for(key: &KeyView, nonce: &str) -> Result<String, Refusal> {
    match ci_key_nonce(&key.config, key.not_after, nonce) {
        Ok(bytes) => Ok(base64url_encode(&bytes)),
        Err(inference_binding::Refusal::Nonce(r)) => Err(error::nonce_refused(r)),
        Err(_) => Err(error::INTERNAL),
    }
}

/// Split an HTTP/1.x answer into its status and body.
fn parse_answer(raw: &[u8]) -> Result<(u16, &[u8]), Refusal> {
    let head_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| error::agent_unavailable("an answer without a head"))?;
    let head = std::str::from_utf8(&raw[..head_end]).map_err(|_| error::agent_unavailable("a head that is not text"))?;
    let status = head
        .lines()
        .next()
        .and_then(|line| {
            let mut parts = line.split(' ');
            let version = parts.next()?;
            version.starts_with("HTTP/1.").then_some(())?;
            parts.next()?.parse::<u16>().ok()
        })
        .ok_or_else(|| error::agent_unavailable("an answer without a status line"))?;
    Ok((status, &raw[head_end + 4..]))
}

/// Read the agent's answer for `eat_nonce` into the EAT.
fn read_answer(raw: &[u8], eat_nonce: &str) -> Result<String, Refusal> {
    #[derive(serde::Deserialize)]
    struct Answer {
        attestation_jwt: String,
        nonce: String,
    }
    let (status, body) = parse_answer(raw)?;
    match status {
        200 => {}
        403 => return Err(error::ATTESTATION_NOT_PASSED),
        504 => return Err(error::AGENT_TIMEOUT),
        other => return Err(error::agent_unavailable(&format!("the agent answered {other}"))),
    }
    let answer: Answer =
        serde_json::from_slice(body).map_err(|_| error::agent_unavailable("an answer that is not the agent's JSON"))?;
    if answer.nonce != eat_nonce {
        return Err(error::agent_unavailable("an answer for another nonce"));
    }
    if answer.attestation_jwt.is_empty() {
        return Err(error::agent_unavailable("an empty token"));
    }
    Ok(answer.attestation_jwt)
}

/// Ask the workload socket at `path` for a result over `eat_nonce`.
///
/// # Errors
///
/// `agent_unavailable`, `attestation_not_passed`, `agent_timeout`.
pub async fn ask_agent(path: &str, eat_nonce: &str) -> Result<String, Refusal> {
    let exchange = async {
        let mut stream = tokio::net::UnixStream::connect(path)
            .await
            .map_err(|e| error::agent_unavailable(&format!("cannot connect: {}", e.kind())))?;
        let body = serde_json::json!({ "nonce": eat_nonce }).to_string();
        let request = format!(
            "POST /attest HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|e| error::agent_unavailable(&format!("cannot send: {}", e.kind())))?;
        let mut raw = Vec::new();
        let mut limited = (&mut stream).take(u64::try_from(MAX_ANSWER_BYTES + 1).unwrap_or(u64::MAX));
        limited
            .read_to_end(&mut raw)
            .await
            .map_err(|e| error::agent_unavailable(&format!("cannot read: {}", e.kind())))?;
        if raw.len() > MAX_ANSWER_BYTES {
            return Err(error::agent_unavailable("an answer larger than 256 KiB"));
        }
        read_answer(&raw, eat_nonce)
    };
    tokio::time::timeout(SOCKET_TIMEOUT, exchange)
        .await
        .unwrap_or(Err(error::AGENT_TIMEOUT))
}

/// One attestation at a time, `INTERVAL` between two starts, `QUEUE_MAX`
/// waiting: what the workload socket can bear (it serves one connection at
/// a time, each a quote and, on a GPU VM, eight evidences and NRAS).
pub struct AttestQueue {
    waiting: AtomicUsize,
    turn: Mutex<Option<Instant>>,
    interval: Duration,
    queue_max: usize,
}

/// A place in the queue; dropping it leaves the queue.
pub struct Place<'q> {
    queue: &'q AttestQueue,
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        self.queue.waiting.fetch_sub(1, Ordering::SeqCst);
    }
}

impl AttestQueue {
    /// The production bounds.
    #[must_use]
    pub const fn new() -> Self {
        Self::with(INTERVAL, QUEUE_MAX)
    }

    /// Other bounds (tests).
    #[must_use]
    pub const fn with(interval: Duration, queue_max: usize) -> Self {
        Self {
            waiting: AtomicUsize::new(0),
            turn: Mutex::const_new(None),
            interval,
            queue_max,
        }
    }

    /// Join the queue, or `busy` when `queue_max` are already in it (the
    /// one running included).
    ///
    /// # Errors
    ///
    /// `busy` with `Retry-After`.
    pub fn join(&self) -> Result<Place<'_>, Refusal> {
        let before = self.waiting.fetch_add(1, Ordering::SeqCst);
        let place = Place { queue: self };
        if before >= self.queue_max {
            drop(place);
            let wait = self.interval.as_secs().max(1).saturating_mul(u64::try_from(self.queue_max).unwrap_or(10));
            return Err(error::BUSY_QUEUE.retry_after(wait));
        }
        Ok(place)
    }

    /// Run `work` when its turn comes, `interval` after the previous start.
    pub async fn run<T, F: std::future::Future<Output = T>>(&self, _place: &Place<'_>, work: F) -> T {
        let mut last = self.turn.lock().await;
        if let Some(start) = *last {
            tokio::time::sleep_until(start + self.interval).await;
        }
        *last = Some(Instant::now());
        // The turn is held until the work ends: one attestation at a time.
        let out = work.await;
        drop(last);
        out
    }
}

impl Default for AttestQueue {
    fn default() -> Self {
        Self::new()
    }
}

/// At most `PER_ADDRESS` attestations from one address ([`bound_key`]) per
/// window, `ADDRESSES_MAX` addresses remembered.
pub struct RateLimit {
    seen: std::sync::Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
    per: usize,
    window: Duration,
    addresses_max: usize,
}

impl RateLimit {
    /// The production bounds.
    #[must_use]
    pub fn new() -> Self {
        Self::with(PER_ADDRESS, PER_ADDRESS_WINDOW)
    }

    /// Other bounds (tests).
    #[must_use]
    pub fn with(per: usize, window: Duration) -> Self {
        Self {
            seen: std::sync::Mutex::new(HashMap::new()),
            per,
            window,
            addresses_max: ADDRESSES_MAX,
        }
    }

    /// Other bounds and another number of addresses remembered (tests).
    #[cfg(test)]
    #[must_use]
    pub fn with_addresses(per: usize, window: Duration, addresses_max: usize) -> Self {
        Self {
            addresses_max,
            ..Self::with(per, window)
        }
    }

    /// Count one from `ip` ([`bound_key`]), or say how long it must wait.
    ///
    /// # Errors
    ///
    /// `rate_limited` with `Retry-After`.
    pub fn admit(&self, ip: IpAddr) -> Result<(), Refusal> {
        let key = bound_key(ip);
        let now = Instant::now();
        let mut seen = self.seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if seen.len() >= self.addresses_max && !seen.contains_key(&key) {
            seen.retain(|_, times| times.back().is_some_and(|t| now.duration_since(*t) < self.window));
            if seen.len() >= self.addresses_max {
                // Still full: the address used longest ago is forgotten, a
                // fresh window for it, never a refusal of a new address.
                let oldest = seen.iter().min_by_key(|(_, times)| times.back().copied()).map(|(k, _)| *k);
                if let Some(oldest) = oldest {
                    seen.remove(&oldest);
                }
            }
        }
        let times = seen.entry(key).or_default();
        while times.front().is_some_and(|t| now.duration_since(*t) >= self.window) {
            times.pop_front();
        }
        let refused = if times.len() >= self.per {
            let oldest = times.front().copied().unwrap_or(now);
            Some(self.window.saturating_sub(now.duration_since(oldest)).as_secs().max(1))
        } else {
            times.push_back(now);
            None
        };
        drop(seen);
        refused.map_or(Ok(()), |wait| Err(error::rate_limited(wait)))
    }
}

impl Default for RateLimit {
    fn default() -> Self {
        Self::new()
    }
}

/// The client's address: the last `X-Forwarded-For` entry when the peer is
/// a trusted proxy (the ingress writes it), else the peer.
#[must_use]
pub fn client_address(peer: SocketAddr, headers: &HeaderMap, trusted: &[Cidr]) -> IpAddr {
    let peer_ip = peer.ip();
    if !trusted.iter().any(|c| c.contains(peer_ip)) {
        return peer_ip;
    }
    headers
        .get_all("x-forwarded-for")
        .iter()
        .next_back()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.rsplit(',').next())
        .and_then(|last| last.trim().parse::<IpAddr>().ok())
        .unwrap_or(peer_ip)
}

#[cfg(test)]
mod tests;
