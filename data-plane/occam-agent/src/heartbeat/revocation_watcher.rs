//! SSE (Server-Sent Events) revocation stream watcher.
//!
//! Holds `GET /v1/events/revocations` open over the agent's mTLS client and
//! acts the moment the control plane says this enclave is revoked: the
//! identity is cleared and the agent shuts down, without waiting for the next
//! heartbeat to be refused.
//!
//! # Why this was rewritten on 2026-09-24
//!
//! It had never delivered a revocation, for two reasons that each sufficed:
//!
//! 1. **It read the stream to the end before parsing it.** `response.text()`
//!    resolves when the body ends, and an event stream does not end. The
//!    watcher sat on that future until the connection dropped, then parsed a
//!    body in which the revocation - if any had arrived - was long stale.
//! 2. **It required a field the server never sends.** The control plane
//!    writes `{"enclave_id","reason","revoked_at"}`; this struct demanded
//!    `timestamp`, so every frame failed to deserialise and was discarded
//!    without a log line.
//!
//! It now reads chunk by chunk through [`SseParser`], an implementation of
//! the WHATWG event-stream grammar, and needs only `enclave_id` to act. The
//! event name, the idle timeout and the `data:` it decodes are
//! [`occam_shared::revocation_stream`]'s, which api-gw writes with. The wire
//! vector its tests parse is written out once, byte for byte, in
//! `control-plane/shared/tests/fixtures/revocation_stream.json`, which the
//! tests of `control-plane/api-gw/src/rest/revocations.rs` assert the server
//! produces exactly.
//!
//! # Liveness, reconnection, resumption
//!
//! - The server sends a `: keep-alive` comment at least every 15 s. No byte
//!   for [`IDLE_TIMEOUT`] means the connection is dead - a half-open TCP
//!   connection is otherwise indistinguishable from a quiet one, for ever.
//! - Every frame carries an `id`. On reconnect the last one is sent back as
//!   `Last-Event-ID` and the server replays what was missed.
//! - Reconnection backs off exponentially up to [`MAX_BACKOFF`], and starts
//!   again from the server's `retry:` advice once a stream has been up.
//!
//! The heartbeat stays the authority: a refused stream (401) is logged and
//! retried, never treated as a revocation, because the 401 is deliberately
//! the same for a revoked agent and a malformed request.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use uuid::Uuid;

use crate::bootstrap::cert_store::CertStore;

// The `event:` name of a revocation frame (a frame of any other name is not
// acted on), and how long without a byte before the connection is presumed
// dead: three of the server's keep-alive intervals, derived from the one
// constant the server sends them by. Until 2026-09-28 both were spelled here
// and in api-gw, held together by a comment.
pub use occam_shared::revocation_stream::{EVENT_NAME, IDLE_TIMEOUT};

// A revocation, as the control plane writes it: the shared `data:` of a
// frame. Only `enclave_id` is required. The other two are for the log line,
// and a frame that named this enclave and lacked either must still be acted
// on: failing to parse is failing open.
pub use occam_shared::revocation_stream::RevocationData as RevocationEvent;

/// First reconnection delay, and the one used after a stream that was up
/// when the server gave no `retry:` advice.
const INITIAL_BACKOFF: Duration = Duration::from_secs(1);

/// Longest reconnection delay.
const MAX_BACKOFF: Duration = Duration::from_secs(60);

/// The first delay after a stream that was up: the server's `retry:` advice,
/// held between [`INITIAL_BACKOFF`] and [`MAX_BACKOFF`] (Fable audit of
/// 2026-11-01: `retry: 0` gave a delay of zero, which doubling keeps at
/// zero, so a server that closes every stream at once was asked again in a
/// loop without a pause).
fn reconnect_delay(advice: Option<Duration>) -> Duration {
    advice.unwrap_or(INITIAL_BACKOFF).clamp(INITIAL_BACKOFF, MAX_BACKOFF)
}

/// Longest line the parser will buffer. A frame from this server is under
/// 200 bytes; anything approaching this is not the server.
pub const MAX_LINE: usize = 64 * 1024;

/// One dispatched message of an event stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseMessage {
    /// The `event:` field, or `message` when there was none.
    pub event: String,
    /// The `data:` lines, joined with `\n`.
    pub data: String,
    /// The last event id in force when this message was dispatched.
    pub id: Option<String>,
}

/// Why a stream ended, when it was not by revocation or shutdown.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StreamEnd {
    /// No enclave id yet - nothing to watch for.
    #[error("no identity to connect with")]
    NoIdentity,
    /// The request did not complete.
    #[error("could not connect: {0}")]
    Connect(String),
    /// A status other than 2xx.
    #[error("the control plane refused the stream with HTTP {0}")]
    Refused(u16),
    /// A 2xx that is not an event stream - a proxy's page, most likely.
    #[error("not an event stream (Content-Type {0:?})")]
    NotAStream(String),
    /// Nothing, not even a keep-alive, for [`IDLE_TIMEOUT`].
    #[error("no byte for {}s; connection presumed dead", IDLE_TIMEOUT.as_secs())]
    Idle,
    /// The body ended.
    #[error("the control plane closed the stream")]
    Closed,
    /// The body failed mid-way.
    #[error("transport error mid-stream: {0}")]
    Transport(String),
    /// A line over [`MAX_LINE`].
    #[error("a line longer than {} bytes", MAX_LINE)]
    Oversized,
}

impl StreamEnd {
    /// Whether the stream had been established when it ended, which is what
    /// resets the backoff.
    const fn after_connect(&self) -> bool {
        matches!(
            self,
            Self::Idle | Self::Closed | Self::Transport(_) | Self::Oversized
        )
    }
}

/// An incremental event-stream parser.
///
/// Fed arbitrary chunks - a chunk boundary may fall anywhere, inside a
/// line, inside a UTF-8 sequence, between a CR and its LF - and returns the
/// messages completed by each. Follows the WHATWG "interpreting an event
/// stream" algorithm: lines end in LF, CRLF or CR; a line starting with `:`
/// is a comment; one leading space after the colon is dropped; a blank line
/// dispatches; a message with no `data` is not dispatched.
#[derive(Debug, Default)]
pub struct SseParser {
    line: Vec<u8>,
    after_cr: bool,
    event: String,
    data: String,
    last_event_id: Option<String>,
    retry: Option<Duration>,
}

impl SseParser {
    /// Feed one chunk.
    ///
    /// # Errors
    ///
    /// [`StreamEnd::Oversized`] when a line exceeds [`MAX_LINE`].
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<SseMessage>, StreamEnd> {
        let mut out = Vec::new();
        for &byte in chunk {
            if std::mem::take(&mut self.after_cr) && byte == b'\n' {
                continue;
            }
            match byte {
                b'\n' => self.end_line(&mut out),
                b'\r' => {
                    self.after_cr = true;
                    self.end_line(&mut out);
                }
                _ if self.line.len() >= MAX_LINE => return Err(StreamEnd::Oversized),
                _ => self.line.push(byte),
            }
        }
        Ok(out)
    }

    /// The last `id:` the stream set.
    #[must_use]
    pub fn last_event_id(&self) -> Option<&str> {
        self.last_event_id.as_deref()
    }

    /// The last `retry:` advice the stream gave.
    #[must_use]
    pub const fn retry(&self) -> Option<Duration> {
        self.retry
    }

    fn end_line(&mut self, out: &mut Vec<SseMessage>) {
        let raw = std::mem::take(&mut self.line);
        if raw.is_empty() {
            out.extend(self.dispatch());
            return;
        }
        let line = String::from_utf8_lossy(&raw);
        let (field, value) = match line.find(':') {
            Some(0) => return,
            Some(i) => {
                let v = &line[i + 1..];
                (&line[..i], v.strip_prefix(' ').unwrap_or(v))
            }
            None => (&*line, ""),
        };
        match field {
            "event" => value.clone_into(&mut self.event),
            "data" => {
                self.data.push_str(value);
                self.data.push('\n');
            }
            "id" if !value.contains('\0') => self.last_event_id = Some(value.to_owned()),
            "retry" => {
                if let Ok(ms) = value.parse::<u64>() {
                    self.retry = Some(Duration::from_millis(ms));
                }
            }
            _ => {}
        }
    }

    fn dispatch(&mut self) -> Option<SseMessage> {
        let event = std::mem::take(&mut self.event);
        if self.data.is_empty() {
            return None;
        }
        let mut data = std::mem::take(&mut self.data);
        data.pop();
        Some(SseMessage {
            event: if event.is_empty() {
                "message".to_owned()
            } else {
                event
            },
            data,
            id: self.last_event_id.clone(),
        })
    }
}

/// What one message means for this agent.
///
/// `Some` only for a well-formed revocation frame naming `own`. The server
/// already scopes an agent's stream to its own enclave; the comparison is
/// kept because clearing the identity on somebody else's revocation would be
/// a denial of service one server bug away.
#[must_use]
pub fn revocation_for(message: &SseMessage, own: Uuid) -> Option<RevocationEvent> {
    if message.event != EVENT_NAME {
        tracing::debug!(event = %message.event, "revocation stream: ignoring an unnamed or unknown event");
        return None;
    }
    match occam_shared::revocation_stream::decode_data(&message.data) {
        Ok(event) if event.enclave_id == own => Some(event),
        Ok(event) => {
            tracing::warn!(
                own = %own,
                named = %event.enclave_id,
                frame_id = ?message.id,
                "revocation stream: a frame for another enclave reached this agent; ignored"
            );
            None
        }
        Err(e) => {
            tracing::warn!(error = %e, "revocation stream: unreadable revocation frame; ignored");
            None
        }
    }
}

/// Whether an `id` can be sent back as a `Last-Event-ID` header.
///
/// An id that is not a valid header value would fail every reconnection
/// from then on, and the server's ids are decimal digits.
#[must_use]
pub fn usable_event_id(id: &str) -> bool {
    !id.is_empty() && id.bytes().all(|b| b.is_ascii_graphic())
}

/// The stream's URL under a control-plane endpoint.
#[must_use]
pub fn stream_url(cp_endpoint: &str) -> String {
    format!("{}/v1/events/revocations", cp_endpoint.trim_end_matches('/'))
}

/// How a watched stream stopped, when nothing went wrong.
enum Stop {
    Shutdown,
    Revoked,
}

/// SSE revocation stream watcher.
pub struct RevocationWatcher {
    /// Control Plane SSE endpoint.
    sse_endpoint: String,
    /// Certificate store (to clear on revocation).
    cert_store: Arc<CertStore>,
    /// The agent's mTLS client for this stream (`http_limits::streaming`):
    /// its connection is bounded, the response is not - a stream needs no
    /// overall timeout; liveness is [`IDLE_TIMEOUT`] instead. The other
    /// mTLS client, bounded per request, would cut the stream.
    http_client: reqwest::Client,
    /// Shutdown signal receiver.
    shutdown_rx: watch::Receiver<bool>,
    /// Shutdown signal sender (to propagate revocation to the main loop).
    shutdown_tx: watch::Sender<bool>,
    /// The last frame id seen, sent back as `Last-Event-ID`.
    last_event_id: Option<String>,
    /// The server's `retry:` advice.
    retry_advice: Option<Duration>,
}

impl RevocationWatcher {
    /// Create a new revocation watcher.
    #[must_use]
    pub fn new(
        cp_endpoint: &str,
        cert_store: Arc<CertStore>,
        http_client: reqwest::Client,
        shutdown_rx: watch::Receiver<bool>,
        shutdown_tx: watch::Sender<bool>,
    ) -> Self {
        Self {
            sse_endpoint: stream_url(cp_endpoint),
            cert_store,
            http_client,
            shutdown_rx,
            shutdown_tx,
            last_event_id: None,
            retry_advice: None,
        }
    }

    /// Run the revocation watcher until shutdown or revocation.
    pub async fn run(&mut self) {
        let mut delay = INITIAL_BACKOFF;
        tracing::info!(endpoint = %self.sse_endpoint, "Revocation watcher started");

        loop {
            if *self.shutdown_rx.borrow() {
                break;
            }
            let end = match self.connect_and_watch().await {
                Ok(Stop::Shutdown | Stop::Revoked) => break,
                Err(end) => end,
            };
            if end.after_connect() {
                delay = reconnect_delay(self.retry_advice);
            }
            tracing::warn!(
                reason = %end,
                reconnect_in_secs = delay.as_secs(),
                "Revocation stream down - will reconnect; the heartbeat still enforces revocation meanwhile"
            );
            tokio::select! {
                () = tokio::time::sleep(delay) => {}
                _ = self.shutdown_rx.changed() => break,
            }
            delay = (delay * 2).min(MAX_BACKOFF);
        }

        tracing::info!("Revocation watcher exiting");
    }

    /// Open the stream and read it until it ends.
    async fn connect_and_watch(&mut self) -> Result<Stop, StreamEnd> {
        let own = self
            .cert_store
            .enclave_id()
            .await
            .ok_or(StreamEnd::NoIdentity)?;

        let mut request = self
            .http_client
            .get(&self.sse_endpoint)
            .header(reqwest::header::ACCEPT, "text/event-stream")
            .header(reqwest::header::CACHE_CONTROL, "no-cache");
        if let Some(id) = &self.last_event_id {
            request = request.header("Last-Event-ID", id.as_str());
        }

        // Bounded like a read: the stream's client has no overall timeout, and
        // the server answers with its headers and `: connected` at once.
        let mut response = tokio::select! {
            sent = tokio::time::timeout(IDLE_TIMEOUT, request.send()) => match sent {
                Err(_) => return Err(StreamEnd::Connect("no response headers in time".to_owned())),
                Ok(sent) => sent.map_err(|e| StreamEnd::Connect(e.to_string()))?,
            },
            _ = self.shutdown_rx.changed() => return Ok(Stop::Shutdown),
        };
        let status = response.status();
        if !status.is_success() {
            return Err(StreamEnd::Refused(status.as_u16()));
        }
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        if !content_type.starts_with("text/event-stream") {
            return Err(StreamEnd::NotAStream(content_type));
        }
        tracing::info!(resumed_from = ?self.last_event_id, "Revocation stream connected");

        let mut parser = SseParser::default();
        loop {
            let chunk = tokio::select! {
                read = tokio::time::timeout(IDLE_TIMEOUT, response.chunk()) => match read {
                    Err(_) => return Err(StreamEnd::Idle),
                    Ok(Err(e)) => return Err(StreamEnd::Transport(e.to_string())),
                    Ok(Ok(None)) => return Err(StreamEnd::Closed),
                    Ok(Ok(Some(bytes))) => bytes,
                },
                _ = self.shutdown_rx.changed() => return Ok(Stop::Shutdown),
            };
            for message in parser.push(&chunk)? {
                if let Some(event) = revocation_for(&message, own) {
                    self.act_on(&event).await;
                    return Ok(Stop::Revoked);
                }
            }
            if let Some(id) = parser.last_event_id().filter(|id| usable_event_id(id)) {
                self.last_event_id = Some(id.to_owned());
            }
            self.retry_advice = parser.retry().or(self.retry_advice);
        }
    }

    /// Clear the identity and stop the agent.
    async fn act_on(&self, event: &RevocationEvent) {
        tracing::error!(
            enclave_id = %event.enclave_id,
            reason = %event.reason,
            revoked_at = %event.revoked_at,
            "REVOCATION RECEIVED - clearing identity and shutting down"
        );
        self.cert_store.clear().await;
        let _ = self.shutdown_tx.send(true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The one file holding what `control-plane/api-gw/src/rest/revocations.rs`
    /// puts on the wire for one connection that carried one revocation. Its
    /// tests assert the server produces the `wire` in it; the dashboard's
    /// parse it too.
    const FIXTURE: &str =
        include_str!("../../../../control-plane/shared/tests/fixtures/revocation_stream.json");

    const OWN: Uuid = Uuid::from_u128(0x1111_1111_2222_4333_8444_5555_5555_5555);

    fn fixture() -> serde_json::Value {
        serde_json::from_str(FIXTURE).expect("the fixture is JSON")
    }

    /// Fable audit of 2026-11-01: a `retry: 0` advice is never a delay of
    /// zero, and an advice past the cap is held to it.
    #[test]
    fn the_retry_advice_is_held_between_the_bounds() {
        assert_eq!(reconnect_delay(None), INITIAL_BACKOFF);
        assert_eq!(reconnect_delay(Some(Duration::ZERO)), INITIAL_BACKOFF);
        assert_eq!(reconnect_delay(Some(Duration::from_millis(10))), INITIAL_BACKOFF);
        assert_eq!(reconnect_delay(Some(Duration::from_secs(5))), Duration::from_secs(5));
        assert_eq!(reconnect_delay(Some(Duration::from_secs(3600))), MAX_BACKOFF);
    }

    fn fixture_str(pointer: &str) -> String {
        fixture()
            .pointer(pointer)
            .and_then(serde_json::Value::as_str)
            .unwrap_or_else(|| panic!("{pointer} is a string in the fixture"))
            .to_owned()
    }

    /// The server's bytes for one connection carrying one revocation.
    fn wire() -> String {
        fixture_str("/wire")
    }

    fn parse_all(chunks: &[&[u8]]) -> (SseParser, Vec<SseMessage>) {
        let mut parser = SseParser::default();
        let mut out = Vec::new();
        for c in chunks {
            out.extend(parser.push(c).expect("within the line limit"));
        }
        (parser, out)
    }

    #[test]
    fn the_server_wire_vector_is_one_revocation_of_this_enclave() {
        let v = fixture();
        assert_eq!(
            fixture_str("/frame/data/enclave_id"),
            OWN.to_string(),
            "the fixture names this test's enclave"
        );
        let (parser, messages) = parse_all(&[wire().as_bytes()]);
        assert_eq!(messages.len(), 1, "the hello frame carries no data");
        assert_eq!(messages[0].event, EVENT_NAME);
        assert_eq!(fixture_str("/event_name"), EVENT_NAME);
        let id = fixture_str("/frame/id");
        assert_eq!(messages[0].id.as_deref(), Some(id.as_str()));
        assert_eq!(parser.last_event_id(), Some(id.as_str()));
        assert_eq!(
            parser.retry(),
            v["retry_ms"].as_u64().map(Duration::from_millis)
        );
        let event = revocation_for(&messages[0], OWN).expect("acted on");
        assert_eq!(event.reason, fixture_str("/frame/data/reason"));
        assert_eq!(event.revoked_at, fixture_str("/frame/data/revoked_at"));
    }

    /// Three of the server's keep-alives, as the fixture states both.
    #[test]
    fn the_idle_timeout_is_the_fixtures() {
        let v = fixture();
        assert_eq!(Some(IDLE_TIMEOUT.as_secs()), v["idle_timeout_secs"].as_u64());
        assert_eq!(
            Some(occam_shared::revocation_stream::KEEP_ALIVE_INTERVAL.as_secs()),
            v["keep_alive_secs"].as_u64()
        );
    }

    /// The old watcher parsed nothing until the body ended. Chunk boundaries
    /// fall anywhere on a real connection - here, between every byte.
    #[test]
    fn a_frame_split_across_every_byte_is_the_same_frame() {
        let wire = wire();
        let bytes = wire.as_bytes();
        let chunks: Vec<&[u8]> = bytes.chunks(1).collect();
        let (_, split) = parse_all(&chunks);
        let (_, whole) = parse_all(&[bytes]);
        assert_eq!(split, whole);
        assert_eq!(split.len(), 1);
    }

    #[test]
    fn crlf_and_cr_line_endings_are_the_same_stream() {
        let wire = wire();
        let crlf = wire.replace('\n', "\r\n");
        let cr = wire.replace('\n', "\r");
        let (_, want) = parse_all(&[wire.as_bytes()]);
        assert_eq!(parse_all(&[crlf.as_bytes()]).1, want);
        assert_eq!(parse_all(&[cr.as_bytes()]).1, want);
        // A CR at the end of one chunk and its LF at the start of the next.
        let halves: [&[u8]; 2] = crlf.as_bytes().split_at(crlf.find('\r').unwrap() + 1).into();
        assert_eq!(parse_all(&halves).1, want);
    }

    #[test]
    fn keep_alives_and_comments_dispatch_nothing() {
        let keep_alive = fixture_str("/keep_alive");
        let (_, messages) = parse_all(&[keep_alive.as_bytes(), keep_alive.as_bytes(), b":\n\n".as_slice()]);
        { let left = &messages; assert!(left.is_empty(), "not empty: {left:?}"); }
    }

    #[test]
    fn data_lines_join_with_a_newline_and_one_leading_space_is_dropped() {
        let (_, messages) = parse_all(&[b"data:a\ndata:  b\n\n".as_slice()]);
        assert_eq!(messages[0].data, "a\n b");
        assert_eq!(messages[0].event, "message");
    }

    /// The shape the old struct demanded. A frame without `revoked_at` - or
    /// with the old `timestamp` - naming this enclave must still be acted on.
    #[test]
    fn only_the_enclave_id_is_needed_to_act() {
        let msg = SseMessage {
            event: EVENT_NAME.to_owned(),
            data: format!("{{\"enclave_id\":\"{OWN}\",\"timestamp\":\"x\"}}"),
            id: None,
        };
        assert!(revocation_for(&msg, OWN).is_some());
    }

    #[test]
    fn another_enclave_an_unnamed_event_or_garbage_is_not_acted_on() {
        let (_, messages) = parse_all(&[wire().as_bytes()]);
        assert!(revocation_for(&messages[0], Uuid::from_u128(7)).is_none());

        let unnamed = SseMessage {
            event: "message".to_owned(),
            ..messages[0].clone()
        };
        assert!(revocation_for(&unnamed, OWN).is_none());

        let garbage = SseMessage {
            data: "not json".to_owned(),
            ..messages[0].clone()
        };
        assert!(revocation_for(&garbage, OWN).is_none());
    }

    #[test]
    fn a_line_past_the_limit_ends_the_stream() {
        let mut parser = SseParser::default();
        let long = vec![b'x'; MAX_LINE + 1];
        assert_eq!(parser.push(&long), Err(StreamEnd::Oversized));
    }

    #[test]
    fn only_a_header_safe_id_is_sent_back() {
        assert!(usable_event_id("1757000000000000"));
        assert!(!usable_event_id(""));
        assert!(!usable_event_id("a b"));
        assert!(!usable_event_id("a\u{7f}"));
    }

    #[test]
    fn the_stream_url_is_the_agent_route() {
        assert_eq!(
            stream_url("https://cp.occam.internal"),
            "https://cp.occam.internal/v1/events/revocations"
        );
        assert_eq!(
            stream_url("https://cp.occam.internal/"),
            "https://cp.occam.internal/v1/events/revocations"
        );
    }

    #[test]
    fn only_an_established_stream_resets_the_backoff() {
        assert!(StreamEnd::Idle.after_connect());
        assert!(StreamEnd::Closed.after_connect());
        assert!(!StreamEnd::Refused(401).after_connect());
        assert!(!StreamEnd::Connect(String::new()).after_connect());
    }
}
