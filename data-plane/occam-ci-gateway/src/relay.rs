//! What the gateway does with an opened request: read it as a known-length
//! Binary HTTP request (RFC 9292), relay the routes Q-CI-14 retains to the
//! local inference server, and write its answer, or a refusal, as a
//! known-length Binary HTTP response (CI-API-01, CI-API-03).
//!
//! Since CI-2d (2026-11-12) a request asking `"stream": true` is relayed as
//! a stream: [`Upstream::start`] sends it and, when the inference server
//! answers `text/event-stream`, hands back the open answer, which the
//! server module seals chunk by chunk (`frame::ChunkSealer`).
//!
//! Nothing here logs: the request, its headers, its body and the answer are
//! the content Q-CI-10 keeps out of every journal.

use std::io::Cursor;
use std::net::SocketAddr;
use std::time::Duration;

use bhttp::{Message, Mode, StatusCode};

use crate::error::{self, Refusal};

/// The routes relayed, method and path compared whole (no query string).
pub const ROUTES: &[(&str, &str)] = &[
    ("POST", "/v1/chat/completions"),
    ("POST", "/v1/completions"),
    ("POST", "/v1/embeddings"),
    ("GET", "/v1/models"),
];

/// The request headers relayed upstream. Since CI-2c (2026-10-27) the
/// gateway checks the API key itself (`api_keys`, CI-API-04) and
/// `authorization` is no longer relayed: the inference server never sees a
/// client's key. It never reaches a journal either.
pub const RELAYED_HEADERS: &[&str] = &["content-type", "accept"];

/// RFC 9292's framing indicator of a known-length request.
pub const KNOWN_LENGTH_REQUEST: u8 = 0;

/// A request the gateway will relay.
#[derive(Clone, PartialEq, Eq)]
pub struct Inner {
    /// `GET` or `POST`.
    pub method: &'static str,
    /// One of [`ROUTES`]' paths.
    pub path: &'static str,
    /// The relayed headers present, lower-case names.
    pub headers: Vec<(&'static str, Vec<u8>)>,
    /// The `authorization` value the request carried, for the gateway's own
    /// API key check (CI-2c); never relayed, never printed.
    pub authorization: Option<Vec<u8>>,
    /// The content.
    pub body: Vec<u8>,
    /// A completion asking `"stream": true` (CI-2d): its answer is relayed
    /// as a chunked response when the server streams it.
    pub stream: bool,
}

impl std::fmt::Debug for Inner {
    /// The API key and the content are never printed, even by a test's
    /// failing assertion.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Inner")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("headers", &self.headers.iter().map(|(n, _)| *n).collect::<Vec<_>>())
            .field("authorization", &self.authorization.as_ref().map(|_| "<redacted>"))
            .field("body_len", &self.body.len())
            .field("stream", &self.stream)
            .finish()
    }
}

/// Read an opened request, and hold it to the routes. A completion asking
/// `"stream": true` is marked so (CI-2d; refused `stream_not_supported`
/// until then).
///
/// # Errors
///
/// `bhttp_malformed`, `route_not_allowed`.
pub fn parse_inner(plaintext: &[u8]) -> Result<Inner, Refusal> {
    // Framing indicator 0, a known-length request (RFC 9292 section 3.3):
    // the one form of this version (a varint of 0 is the single byte 0x00).
    if plaintext.first() != Some(&KNOWN_LENGTH_REQUEST) {
        return Err(error::BHTTP_MALFORMED);
    }
    let mut cursor = Cursor::new(plaintext);
    let message = Message::read_bhttp(&mut cursor).map_err(|_| error::BHTTP_MALFORMED)?;
    let control = message.control();
    let (Some(method), Some(path)) = (control.method(), control.path()) else {
        return Err(error::BHTTP_MALFORMED);
    };
    let Some(&(method, path)) = ROUTES.iter().find(|(m, p)| m.as_bytes() == method && p.as_bytes() == path) else {
        return Err(error::ROUTE_NOT_ALLOWED);
    };
    let body = message.content().to_vec();
    let stream = method == "POST" && path != "/v1/embeddings" && asks_for_a_stream(&body);
    let headers = RELAYED_HEADERS
        .iter()
        .filter_map(|name| message.header().get(name.as_bytes()).map(|v| (*name, v.to_vec())))
        .collect();
    let authorization = message.header().get(b"authorization").map(<[u8]>::to_vec);
    Ok(Inner {
        method,
        path,
        headers,
        authorization,
        body,
        stream,
    })
}

/// A JSON object whose `stream` is `true`.
fn asks_for_a_stream(body: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("stream").and_then(serde_json::Value::as_bool))
        .unwrap_or(false)
}

/// An answer to write back: status, content type, body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The status.
    pub status: u16,
    /// The content type, when there is one.
    pub content_type: Option<Vec<u8>>,
    /// The body.
    pub body: Vec<u8>,
}

impl From<&Refusal> for Answer {
    fn from(r: &Refusal) -> Self {
        Self {
            status: r.status,
            content_type: Some(b"application/json".to_vec()),
            body: r.body(),
        }
    }
}

/// Write `answer` as a known-length Binary HTTP response.
///
/// # Errors
///
/// `internal` when the library cannot write it (a status out of range).
pub fn encode_answer(answer: &Answer) -> Result<Vec<u8>, Refusal> {
    let status = StatusCode::try_from(answer.status).map_err(|_| error::INTERNAL)?;
    let mut message = Message::response(status);
    if let Some(ct) = &answer.content_type {
        message.put_header("content-type", ct.clone());
    }
    message.write_content(&answer.body);
    let mut out = Vec::new();
    message.write_bhttp(Mode::KnownLength, &mut out).map_err(|_| error::INTERNAL)?;
    Ok(out)
}

/// The local inference server.
pub struct Upstream {
    client: reqwest::Client,
    base: String,
    max_response: usize,
}

impl Upstream {
    /// A client of `addr` over plain HTTP, no proxy, `timeout` for a whole
    /// answer.
    ///
    /// # Errors
    ///
    /// The HTTP client's, if it cannot be built.
    pub fn new(addr: SocketAddr, timeout: Duration, max_response: usize) -> Result<Self, String> {
        let client = occam_shared::http::with_bundled_roots(reqwest::Client::builder())
            // An HTTPS_PROXY in the environment would send a prompt off the
            // VM: no proxy is ever read.
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .build()
            .map_err(|e| format!("the HTTP client: {e}"))?;
        Ok(Self {
            client,
            base: format!("http://{addr}"),
            max_response,
        })
    }

    /// Send `inner` to the inference server: the answer's status, its
    /// content type, and the answer, its body not read yet.
    async fn send(&self, inner: &Inner) -> Result<(u16, Option<Vec<u8>>, reqwest::Response), Refusal> {
        let url = format!("{}{}", self.base, inner.path);
        let mut request = match inner.method {
            "GET" => self.client.get(&url),
            _ => self.client.post(&url).body(inner.body.clone()),
        };
        for (name, value) in &inner.headers {
            request = request.header(*name, value.clone());
        }
        let response = request.send().await.map_err(|e| classify(&e))?;
        let status = response.status().as_u16();
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .map(|v| v.as_bytes().to_vec());
        Ok((status, content_type, response))
    }

    /// The whole answer, at most `max_response` bytes.
    async fn read_whole(&self, status: u16, content_type: Option<Vec<u8>>, mut response: reqwest::Response) -> Result<Answer, Refusal> {
        if response.content_length().is_some_and(|n| n > self.max_response as u64) {
            return Err(error::UPSTREAM_TOO_LARGE);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| classify(&e))? {
            if body.len() + chunk.len() > self.max_response {
                return Err(error::UPSTREAM_TOO_LARGE);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Answer {
            status,
            content_type,
            body,
        })
    }

    /// Relay `inner` and read the answer, bounded.
    ///
    /// # Errors
    ///
    /// `upstream_unavailable`, `upstream_timeout`,
    /// `upstream_response_too_large`, `upstream_streamed`.
    pub async fn relay(&self, inner: &Inner) -> Result<Answer, Refusal> {
        let (status, content_type, response) = self.send(inner).await?;
        if is_event_stream(content_type.as_deref()) {
            return Err(error::UPSTREAM_STREAMED);
        }
        self.read_whole(status, content_type, response).await
    }

    /// Relay a request that asks for a stream (CI-2d): the answer's head,
    /// and its body left open when it is `text/event-stream`.
    ///
    /// # Errors
    ///
    /// `upstream_unavailable`, `upstream_timeout`,
    /// `upstream_response_too_large` (an answer that is not a stream, read
    /// whole).
    pub async fn start(&self, inner: &Inner) -> Result<Started, Refusal> {
        let (status, content_type, response) = self.send(inner).await?;
        if is_event_stream(content_type.as_deref()) {
            return Ok(Started::Stream {
                status,
                content_type: content_type.unwrap_or_default(),
                response,
            });
        }
        self.read_whole(status, content_type, response).await.map(Started::Whole)
    }

    /// The bound of an answer, a streamed one's bytes counted whole.
    #[must_use]
    pub const fn max_response(&self) -> usize {
        self.max_response
    }
}

/// What [`Upstream::start`] got back.
pub enum Started {
    /// The server answered a stream: its status, content type and the open
    /// answer, read chunk by chunk by the caller.
    Stream {
        /// The status.
        status: u16,
        /// The content type (`text/event-stream...`).
        content_type: Vec<u8>,
        /// The answer, its body not read yet.
        response: reqwest::Response,
    },
    /// The server answered something else (an error, or JSON though asked
    /// to stream): read whole, bounded, and sealed as today.
    Whole(Answer),
}

/// Whether a content type is `text/event-stream`.
fn is_event_stream(content_type: Option<&[u8]>) -> bool {
    content_type.is_some_and(|ct| ct.to_ascii_lowercase().starts_with(b"text/event-stream"))
}

/// What a stream's cut becomes in its final chunk: `upstream_timeout` when
/// the whole-answer timer ran out, `upstream_stream_interrupted` otherwise.
#[must_use]
pub fn interruption(e: &reqwest::Error) -> Refusal {
    if e.is_timeout() {
        error::UPSTREAM_TIMEOUT
    } else {
        error::UPSTREAM_STREAM_INTERRUPTED
    }
}

/// A refusal as the server-sent event a stream's final chunk carries:
/// `event: error` and the body of section 2 on one `data:` line. An empty
/// line first: the stream may have been cut in the middle of an event, whose
/// last line this one would otherwise continue; a reader ignores it anywhere
/// else.
#[must_use]
pub fn error_event(refusal: &Refusal) -> Vec<u8> {
    let mut out = b"\n\nevent: error\ndata: ".to_vec();
    out.extend_from_slice(&refusal.body());
    out.extend_from_slice(b"\n\n");
    out
}

fn classify(e: &reqwest::Error) -> Refusal {
    if e.is_timeout() {
        error::UPSTREAM_TIMEOUT
    } else {
        error::UPSTREAM_UNAVAILABLE
    }
}

#[cfg(test)]
mod tests;
