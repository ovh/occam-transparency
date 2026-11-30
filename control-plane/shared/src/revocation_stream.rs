//! The revocation stream's wire format, in one place.
//!
//! `GET /api/v1/revocations/stream` and `GET /v1/events/revocations` (api-gw,
//! `rest/revocations.rs`) write it; the agent's revocation watcher
//! (`heartbeat/revocation_watcher.rs`) and the dashboard
//! (`dashboard/src/hooks/useRevocationStream.ts`) read it. Every frame is
//!
//! ```text
//! event: revocation
//! id: <revoked_at as Unix microseconds>
//! data: {"enclave_id":"<uuid>","reason":"<RevocationReason>","revoked_at":"<RFC 3339>"}
//!
//! ```
//!
//! preceded once, on connect, by [`encode_hello`] and interleaved with a
//! `: keep-alive` comment whenever [`KEEP_ALIVE_INTERVAL`] passes without a
//! frame.
//!
//! # Why this module exists
//!
//! Until 2026-09-28 the event name, the 15 s keep-alive against the 45 s idle
//! timeout, and the byte vector the tests hold were written three times - in
//! api-gw, in the agent and in the dashboard - each with a comment asking the
//! reader to change the others. The Rust side now reads all of it from here.
//! The dashboard cannot import Rust, so the byte vector lives in one JSON file,
//! `control-plane/shared/tests/fixtures/revocation_stream.json`, which this
//! module's tests, api-gw's, the agent's and the dashboard's all read: one
//! file holds the three together.
//!
//! What stays out: the WHATWG event-stream *parser*. There is one in the agent
//! and one in the dashboard, in two languages, and only one Rust consumer, so
//! moving it here would share nothing. Both are tested against the fixture.

use std::time::Duration;

use chrono::{DateTime, SecondsFormat, Utc};
use uuid::Uuid;

/// The `event:` name every revocation frame carries.
///
/// A browser dispatches a named frame to `addEventListener(EVENT_NAME, …)` and
/// never to `onmessage`, the dashboard's reader skips any other name, and the
/// agent acts on no other name. Part of the contract with both clients.
pub const EVENT_NAME: &str = "revocation";

/// Longest silence on the wire before the server sends a `: keep-alive`
/// comment.
///
/// ingress-nginx closes an upstream that has sent nothing for
/// `proxy-read-timeout`, 60 s by default, so the stream must speak well inside
/// that.
pub const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(15);

/// The text of the keep-alive comment: on the wire, `: keep-alive` and a blank
/// line.
pub const KEEP_ALIVE_TEXT: &str = "keep-alive";

/// How many keep-alives a reader may miss before it presumes the connection
/// dead.
pub const MISSED_KEEP_ALIVES: u64 = 3;

/// No byte for this long and a reader presumes the connection dead and
/// reconnects - which is how a half-open TCP connection is noticed at all.
///
/// Derived from [`KEEP_ALIVE_INTERVAL`], not restated beside it: the two were
/// separate constants in two crates until 2026-09-28, held together by a
/// comment.
pub const IDLE_TIMEOUT: Duration =
    Duration::from_secs(KEEP_ALIVE_INTERVAL.as_secs() * MISSED_KEEP_ALIVES);

/// The comment of the first frame of every connection: `: connected`.
pub const HELLO_COMMENT: &str = "connected";

/// The reconnection delay advised in the first frame (`retry:`).
pub const RETRY_ADVICE: Duration = Duration::from_secs(5);

/// The `data:` of one revocation frame.
///
/// Serialised by the server with all three fields. Read by the agent needing
/// only `enclave_id`: a frame that names the agent's enclave and lacks the
/// other two must still be acted on, because failing to parse it would be
/// failing open. Before 2026-09-24 the agent demanded a `timestamp` field the
/// server never sent, and dropped every frame.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RevocationData {
    /// The revoked enclave.
    pub enclave_id: Uuid,
    /// Why, in the wire spelling of `crate::RevocationReason`.
    #[serde(default)]
    pub reason: String,
    /// When, RFC 3339 as [`format_revoked_at`] writes it.
    #[serde(default)]
    pub revoked_at: String,
}

impl RevocationData {
    /// The data of a frame for `enclave_id`, revoked at `revoked_at`.
    #[must_use]
    pub fn new(enclave_id: Uuid, reason: String, revoked_at: DateTime<Utc>) -> Self {
        Self {
            enclave_id,
            reason,
            revoked_at: format_revoked_at(revoked_at),
        }
    }

    /// The one-line JSON the `data:` field carries.
    ///
    /// A struct of a UUID and two strings cannot fail to serialise; the
    /// fallback exists so that no panic is reachable on the server's path.
    #[must_use]
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".to_owned())
    }
}

/// `revoked_at` as the frame writes it.
///
/// RFC 3339, UTC as `Z`, fractional seconds only when there are some - the
/// form chrono's own `Serialize` for `DateTime<Utc>` writes, which is what the
/// server sent before this module.
#[must_use]
pub fn format_revoked_at(revoked_at: DateTime<Utc>) -> String {
    revoked_at.to_rfc3339_opts(SecondsFormat::AutoSi, true)
}

/// The frame's `id:`, which a reconnecting client sends back as
/// `Last-Event-ID`: `revoked_at` in Unix microseconds.
#[must_use]
pub fn event_id(revoked_at: DateTime<Utc>) -> String {
    revoked_at.timestamp_micros().to_string()
}

/// Read the `data:` of a revocation frame.
///
/// # Errors
///
/// When `data` is not JSON or names no `enclave_id`.
pub fn decode_data(data: &str) -> Result<RevocationData, serde_json::Error> {
    serde_json::from_str(data)
}

/// The bytes of the first frame of every connection.
#[must_use]
pub fn encode_hello() -> String {
    format!(": {HELLO_COMMENT}\nretry:{}\n\n", RETRY_ADVICE.as_millis())
}

/// The bytes of a keep-alive.
#[must_use]
pub fn encode_keep_alive() -> String {
    format!(": {KEEP_ALIVE_TEXT}\n\n")
}

/// The bytes of one revocation frame.
///
/// api-gw writes its frames, its hello and its keep-alives with this module's
/// encoders since axum 0.8 (2026-11-27), whose `Sse` writes `retry: 5000`;
/// api-gw's tests and this module's hold the bytes to the fixture.
#[must_use]
pub fn encode_frame(id: &str, data: &RevocationData) -> String {
    format!("event: {EVENT_NAME}\nid: {id}\ndata: {}\n\n", data.to_json())
}

#[cfg(test)]
mod tests {
    use super::{
        decode_data, encode_frame, encode_hello, encode_keep_alive, event_id, format_revoked_at,
        RevocationData, EVENT_NAME, IDLE_TIMEOUT, KEEP_ALIVE_INTERVAL, RETRY_ADVICE,
    };
    use uuid::Uuid;

    /// The one vector the api-gw, agent and dashboard tests also read.
    const FIXTURE: &str = include_str!("../tests/fixtures/revocation_stream.json");

    fn fixture() -> serde_json::Value {
        serde_json::from_str(FIXTURE).expect("the fixture is JSON")
    }

    fn fixture_str<'a>(v: &'a serde_json::Value, pointer: &str) -> &'a str {
        v.pointer(pointer)
            .and_then(serde_json::Value::as_str)
            .unwrap_or_else(|| panic!("{pointer} is a string in the fixture"))
    }

    fn fixture_u64(v: &serde_json::Value, pointer: &str) -> u64 {
        v.pointer(pointer)
            .and_then(serde_json::Value::as_u64)
            .unwrap_or_else(|| panic!("{pointer} is an integer in the fixture"))
    }

    #[test]
    fn the_constants_are_the_ones_the_fixture_states() {
        let v = fixture();
        assert_eq!(EVENT_NAME, fixture_str(&v, "/event_name"));
        assert_eq!(KEEP_ALIVE_INTERVAL.as_secs(), fixture_u64(&v, "/keep_alive_secs"));
        assert_eq!(IDLE_TIMEOUT.as_secs(), fixture_u64(&v, "/idle_timeout_secs"));
        assert_eq!(
            u64::try_from(RETRY_ADVICE.as_millis()).expect("a few seconds"),
            fixture_u64(&v, "/retry_ms")
        );
    }

    #[test]
    fn the_encoder_writes_the_fixture_byte_for_byte() {
        let v = fixture();
        let secs = i64::try_from(fixture_u64(&v, "/frame/revoked_at_unix_secs")).expect("i64");
        let revoked_at = chrono::DateTime::from_timestamp(secs, 0).expect("representable");
        let enclave: Uuid = fixture_str(&v, "/frame/data/enclave_id")
            .parse()
            .expect("a UUID");
        let data = RevocationData::new(
            enclave,
            fixture_str(&v, "/frame/data/reason").to_owned(),
            revoked_at,
        );

        assert_eq!(event_id(revoked_at), fixture_str(&v, "/frame/id"));
        assert_eq!(
            format_revoked_at(revoked_at),
            fixture_str(&v, "/frame/data/revoked_at")
        );
        assert_eq!(encode_hello(), fixture_str(&v, "/hello"));
        assert_eq!(encode_keep_alive(), fixture_str(&v, "/keep_alive"));
        assert_eq!(
            encode_hello() + &encode_frame(&event_id(revoked_at), &data),
            fixture_str(&v, "/wire")
        );
    }

    #[test]
    fn the_fixture_data_decodes_to_what_the_encoder_was_given() {
        let v = fixture();
        let data_json = serde_json::to_string(&v["frame"]["data"]).expect("serialises");
        let data = decode_data(&data_json).expect("decodes");
        assert_eq!(data.enclave_id.to_string(), fixture_str(&v, "/frame/data/enclave_id"));
        assert_eq!(data.reason, fixture_str(&v, "/frame/data/reason"));
        assert_eq!(data.revoked_at, fixture_str(&v, "/frame/data/revoked_at"));
    }

    /// The shape the agent demanded until 2026-09-24. A frame without
    /// `revoked_at` - or with the old `timestamp` - still names its enclave.
    #[test]
    fn only_the_enclave_id_is_needed_to_decode() {
        let own = Uuid::from_u128(0x1111);
        let data = decode_data(&format!("{{\"enclave_id\":\"{own}\",\"timestamp\":\"x\"}}"))
            .expect("decodes");
        assert_eq!(data.enclave_id, own);
        assert!(data.reason.is_empty() && data.revoked_at.is_empty());
        assert!(decode_data("{\"reason\":\"tcb_revoked\"}").is_err());
        assert!(decode_data("not json").is_err());
    }

    /// Sub-second instants keep their fraction, as chrono's serialiser did.
    #[test]
    fn a_fractional_instant_keeps_its_fraction() {
        let t = chrono::DateTime::from_timestamp(1_757_000_000, 250_000_000).expect("representable");
        assert_eq!(format_revoked_at(t), "2025-09-04T15:33:20.250Z");
        assert_eq!(
            serde_json::to_value(t).expect("serialises"),
            serde_json::Value::String(format_revoked_at(t)),
            "the frame's spelling is chrono's own"
        );
    }
}
