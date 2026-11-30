//! The HTTP/1.x framing of the agent's local sockets: the workload socket
//! (`POST /attest`, `workload_socket`), the pod socket (`POST /pod-attest`,
//! `pod_socket`, K8S-6) and the WireGuard admission socket (`POST
//! /wg-attest` and `POST /wg-verify-peer`, `k8s_wg`, K8S-10, through
//! [`parse_framed_among`], each route with its own body bound).
//!
//! Moved out of `workload_socket` on 2026-10-17 without a change in its
//! behaviour, so that the pod socket frames its requests with the same
//! bounded reader rather than a second one: the workload socket passes its
//! route, its sentences and its 1 KiB body bound, and its tests, unedited,
//! hold that nothing it answers moved. A pure function of the bytes received:
//! every refusal is testable without a socket.

use std::borrow::Cow;

/// The largest request head accepted: request line and headers.
pub const MAX_HEAD_BYTES: usize = 4096;

/// One socket's route: its one target and method, the sentences it refuses
/// with, and the largest body it reads.
pub struct Route {
    /// The one target served, `/attest` or `/pod-attest`.
    pub target: &'static str,
    /// The sentence of a 404, naming what the socket serves.
    pub not_found: &'static str,
    /// The sentence of a 405, naming the method and body expected.
    pub wrong_method: &'static str,
    /// The largest body read.
    pub max_body: usize,
    /// The sentence of a 413, naming that bound.
    pub too_large: &'static str,
}

/// What a request buffer holds so far.
#[derive(Debug, PartialEq, Eq)]
pub enum Framed<'a> {
    /// Not a whole request yet; read more.
    Incomplete,
    /// A whole `POST` to the route's target, with exactly its declared body.
    Body(&'a [u8]),
    /// A request this socket will not serve, with the status to answer.
    Refused {
        /// HTTP status code.
        status: u16,
        /// One sentence for the client.
        reason: Cow<'static, str>,
    },
}

const fn refused<'a>(status: u16, reason: &'static str) -> Framed<'a> {
    Framed::Refused {
        status,
        reason: Cow::Borrowed(reason),
    }
}

/// Frame one HTTP/1.x request for `route`, or say why not.
///
/// `Incomplete` only while the request could still become valid: a head past
/// [`MAX_HEAD_BYTES`] or a declared body past the route's bound is refused
/// before the rest arrives.
#[must_use]
pub fn parse_framed<'a>(buf: &'a [u8], route: &Route) -> Framed<'a> {
    parse_framed_among(buf, std::slice::from_ref(route)).1
}

/// Frame one HTTP/1.x request for whichever of `routes` its target names,
/// and say which: the index in `routes` of the route the request was framed
/// for, `None` while no route matched (an incomplete head, a head refused, a
/// target no route serves).
///
/// The rules of [`parse_framed`], which is this function on one route: the
/// target compared with each route's, then the method, then the one
/// `Content-Length` against the matched route's bound. A target no route
/// serves is answered with the first route's 404 sentence, which names every
/// target of the socket (K8S-10: `k8s_wg` serves two, each with its own body
/// bound). An empty `routes` refuses every request 404.
#[must_use]
pub fn parse_framed_among<'a>(buf: &'a [u8], routes: &[Route]) -> (Option<usize>, Framed<'a>) {
    let Some(head_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if buf.len() > MAX_HEAD_BYTES {
            (None, refused(431, "the request head is larger than 4 KiB"))
        } else {
            (None, Framed::Incomplete)
        };
    };
    if head_end > MAX_HEAD_BYTES {
        return (None, refused(431, "the request head is larger than 4 KiB"));
    }
    let Ok(head) = std::str::from_utf8(&buf[..head_end]) else {
        return (None, refused(400, "the request head is not UTF-8"));
    };
    let mut lines = head.split("\r\n");
    let mut parts = lines.next().unwrap_or_default().split(' ');
    let (method, target, version) = (parts.next(), parts.next(), parts.next());
    if parts.next().is_some() || !matches!(version, Some("HTTP/1.1" | "HTTP/1.0")) {
        return (None, refused(400, "the request line is not METHOD TARGET HTTP/1.x"));
    }
    let Some(index) = routes.iter().position(|r| target == Some(r.target)) else {
        let sentence = routes.first().map_or("this socket serves nothing", |r| r.not_found);
        return (None, refused(404, sentence));
    };
    let route = &routes[index];
    if method != Some("POST") {
        return (Some(index), refused(405, route.wrong_method));
    }
    let len = match content_length(lines, route) {
        Ok(len) => len,
        Err(refusal) => return (Some(index), refusal),
    };
    let body = &buf[head_end + 4..];
    if body.len() < len {
        return (Some(index), Framed::Incomplete);
    }
    if body.len() > len {
        return (
            Some(index),
            refused(400, "bytes after the body: one request per connection"),
        );
    }
    (Some(index), Framed::Body(body))
}

/// The one `Content-Length` of a head, within the route's bound.
fn content_length<'a, 'b>(
    lines: impl Iterator<Item = &'a str>,
    route: &Route,
) -> Result<usize, Framed<'b>> {
    let mut found = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err(refused(400, "a header line has no colon"));
        };
        let (name, value) = (name.trim(), value.trim());
        if name.eq_ignore_ascii_case("transfer-encoding") {
            // Two ways to delimit a body is how request smuggling starts.
            return Err(refused(
                400,
                "Transfer-Encoding is not accepted: send Content-Length",
            ));
        }
        if !name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        if found.is_some() {
            return Err(refused(400, "more than one Content-Length"));
        }
        // Digits only: `str::parse` would take "+5".
        if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(refused(400, "Content-Length is not a number"));
        }
        match value.parse::<usize>() {
            Ok(n) if n <= route.max_body => found = Some(n),
            _ => return Err(refused(413, route.too_large)),
        }
    }
    found.ok_or_else(|| refused(411, "Content-Length is required"))
}

/// The HTTP reason phrase of every status the local sockets answer.
#[must_use]
pub const fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        411 => "Length Required",
        413 => "Content Too Large",
        422 => "Unprocessable Content",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Bad Gateway",
    }
}

/// One complete HTTP/1.1 response, `Connection: close`.
#[must_use]
pub fn response(status: u16, body: &serde_json::Value) -> Vec<u8> {
    response_with(status, body, None)
}

/// [`response`], with a `Retry-After` of `retry_after` seconds when given.
#[must_use]
pub fn response_with(status: u16, body: &serde_json::Value, retry_after: Option<u64>) -> Vec<u8> {
    let body = body.to_string();
    let allow = if status == 405 { "Allow: POST\r\n" } else { "" };
    let retry = retry_after.map_or_else(String::new, |secs| format!("Retry-After: {secs}\r\n"));
    format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         {allow}{retry}Cache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        reason_phrase(status),
        body.len(),
    )
    .into_bytes()
}
