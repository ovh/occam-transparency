//! The inner request's rules and the relay to a fake OpenAI server.

use super::*;
use crate::testkit::{bhttp_request, read_bhttp_response, FakeOpenAi};

fn upstream(addr: SocketAddr, timeout_secs: u64, max: usize) -> Upstream {
    Upstream::new(addr, Duration::from_secs(timeout_secs), max).expect("client")
}

#[test]
fn the_four_routes_are_read_and_their_headers_kept() {
    for (method, path) in ROUTES {
        let inner = parse_inner(&bhttp_request(method, path, &[("content-type", "application/json")], b"{}")).expect(path);
        assert_eq!((inner.method, inner.path), (*method, *path));
        assert_eq!(inner.headers, vec![("content-type", b"application/json".to_vec())]);
        assert_eq!(inner.body, b"{}");
    }
}

#[test]
fn a_route_off_the_list_is_route_not_allowed() {
    for (method, path) in [
        ("POST", "/v1/models"),
        ("GET", "/v1/chat/completions"),
        ("POST", "/v1/chat/completions?x=1"),
        ("POST", "/v1/chat/completions/"),
        ("DELETE", "/v1/models"),
        ("POST", "/v1/other"),
        ("POST", "/ci/v1/keys"),
    ] {
        assert_eq!(parse_inner(&bhttp_request(method, path, &[], b"")), Err(error::ROUTE_NOT_ALLOWED), "{method} {path}");
    }
}

/// CI-2d: a completion asking `"stream": true` is marked, never refused;
/// a string, `false`, embeddings and the model list are not streams.
#[test]
fn a_stream_is_marked_on_both_completions_routes() {
    for path in ["/v1/chat/completions", "/v1/completions"] {
        let r = parse_inner(&bhttp_request("POST", path, &[], br#"{"model":"m","stream":true}"#)).expect(path);
        assert!(r.stream, "{path}");
        assert!(!parse_inner(&bhttp_request("POST", path, &[], br#"{"model":"m","stream":false}"#)).expect(path).stream);
        assert!(!parse_inner(&bhttp_request("POST", path, &[], br#"{"stream":"true"}"#)).expect(path).stream, "a string is not true");
    }
    assert!(!parse_inner(&bhttp_request("POST", "/v1/embeddings", &[], br#"{"stream":true}"#)).expect("embeddings").stream);
    assert!(!parse_inner(&bhttp_request("GET", "/v1/models", &[], b"")).expect("models").stream);
}

#[tokio::test]
async fn a_stream_asked_is_started_and_left_open() {
    let fake = FakeOpenAi::start().await;
    let up = upstream(fake.addr, 5, 1 << 20);
    let inner = parse_inner(&bhttp_request("POST", "/v1/chat/completions", &[], br#"{"stream":true,"prompt":"p"}"#)).expect("parsed");
    let Ok(Started::Stream { status, content_type, mut response }) = up.start(&inner).await else {
        panic!("not a stream");
    };
    assert_eq!((status, content_type.as_slice()), (200, &b"text/event-stream"[..]));
    let mut got = Vec::new();
    while let Some(c) = response.chunk().await.expect("chunk") {
        got.extend_from_slice(&c);
    }
    let asked = serde_json::json!({"stream": true, "prompt": "p"});
    assert_eq!(got, crate::testkit::sse_events(&asked).concat());
}

#[tokio::test]
async fn a_stream_asked_and_answered_whole_is_read_whole() {
    let fake = FakeOpenAi::start().await;
    let up = upstream(fake.addr, 5, 1 << 20);
    let inner = parse_inner(&bhttp_request("POST", "/v1/chat/completions", &[], br#"{"stream":true,"nostream":true}"#)).expect("parsed");
    let Ok(Started::Whole(answer)) = up.start(&inner).await else { panic!("not whole") };
    assert_eq!(answer.status, 200);
    let failed = parse_inner(&bhttp_request("POST", "/v1/chat/completions", &[], br#"{"stream":true,"fail":true}"#)).expect("parsed");
    let Ok(Started::Whole(answer)) = up.start(&failed).await else { panic!("not whole") };
    assert_eq!(answer.status, 400, "an error of the server before its stream comes back whole");
}

#[test]
fn an_error_event_is_one_sse_event_with_the_code() {
    let text = String::from_utf8(error_event(&error::UPSTREAM_STREAM_INTERRUPTED)).expect("utf8");
    assert!(text.starts_with("\n\nevent: error\ndata: {"), "{text}");
    assert!(text.ends_with("}\n\n"));
    assert!(text.contains(r#""code":"upstream_stream_interrupted""#));
    assert_eq!(text.matches('\n').count(), 5, "one data line, an empty line before");
}

/// CI-2c: `authorization` is read for the gateway's own check and kept out
/// of the relayed headers; only `content-type` and `accept` are relayed.
#[test]
fn only_content_type_and_accept_are_relayed_and_authorization_is_kept_apart() {
    let inner = parse_inner(&bhttp_request(
        "POST",
        "/v1/chat/completions",
        &[("authorization", "Bearer sk-x"), ("accept", "application/json"), ("x-forwarded-for", "1.2.3.4"), ("cookie", "c=1")],
        b"{}",
    ))
    .expect("parsed");
    assert_eq!(inner.headers, vec![("accept", b"application/json".to_vec())]);
    assert_eq!(inner.authorization.as_deref(), Some(&b"Bearer sk-x"[..]));
    let printed = format!("{inner:?}");
    assert!(printed.contains("authorization: Some(\"<redacted>\")"), "the key printed: {printed}");
    assert!(!printed.contains("sk-x") && !printed.contains("115, 107, 45, 120"), "the key printed: {printed}");
    assert_eq!(RELAYED_HEADERS, &["content-type", "accept"]);
}

#[test]
fn what_is_not_a_known_length_request_is_bhttp_malformed() {
    let good = bhttp_request("GET", "/v1/models", &[], b"");
    assert!(parse_inner(&good).is_ok());
    for bad in [
        Vec::new(),
        vec![0x02],
        good[..good.len() / 2].to_vec(),
        // A response, framing indicator 1.
        crate::relay::encode_answer(&Answer { status: 200, content_type: None, body: Vec::new() }).expect("answer"),
        // An indeterminate-length request, framing indicator 2.
        {
            let mut m = bhttp::Message::request(b"GET".to_vec(), b"https".to_vec(), b"g".to_vec(), b"/v1/models".to_vec());
            m.write_content(b"");
            let mut out = Vec::new();
            m.write_bhttp(Mode::IndeterminateLength, &mut out).expect("bhttp");
            out
        },
    ] {
        assert_eq!(parse_inner(&bad), Err(error::BHTTP_MALFORMED), "{bad:02x?}");
    }
}

#[test]
fn a_refusal_is_written_as_a_known_length_response() {
    let bytes = encode_answer(&Answer::from(&error::REPLAY)).expect("encoded");
    assert_eq!(bytes[0], 1, "framing indicator 1");
    let (status, ct, body) = read_bhttp_response(&bytes);
    assert_eq!((status, ct.as_deref()), (409, Some("application/json")));
    assert_eq!(body, error::REPLAY.body());
    assert_eq!(encode_answer(&Answer { status: 99, content_type: None, body: vec![] }), Err(error::INTERNAL));
}

#[tokio::test]
async fn a_request_is_relayed_with_its_body_and_its_answer_returned() {
    let fake = FakeOpenAi::start().await;
    let up = upstream(fake.addr, 5, 1 << 20);
    let inner = parse_inner(&bhttp_request(
        "POST",
        "/v1/chat/completions",
        &[("content-type", "application/json"), ("authorization", "Bearer sk-secret")],
        br#"{"model":"tiny","messages":[]}"#,
    ))
    .expect("parsed");
    let answer = up.relay(&inner).await.expect("relayed");
    assert_eq!(answer.status, 200);
    assert_eq!(answer.content_type.as_deref(), Some(&b"application/json"[..]));
    let v: serde_json::Value = serde_json::from_slice(&answer.body).expect("json");
    assert_eq!(v["echo"]["model"], "tiny");
    let seen = fake.seen.lock().expect("seen").clone();
    assert_eq!(seen.requests.len(), 1);
    let (method, path, headers, body) = &seen.requests[0];
    assert_eq!((method.as_str(), path.as_str()), ("POST", "/v1/chat/completions"));
    assert_eq!(body, br#"{"model":"tiny","messages":[]}"#);
    assert!(headers.get("authorization").is_none(), "the API key relayed to the inference server (CI-2c)");
    assert!(headers.get("cookie").is_none());
    assert_eq!(headers.get("content-type").map(axum::http::HeaderValue::as_bytes), Some(&b"application/json"[..]));
}

#[tokio::test]
async fn get_models_is_relayed_without_a_body() {
    let fake = FakeOpenAi::start().await;
    let up = upstream(fake.addr, 5, 1 << 20);
    let answer = up.relay(&parse_inner(&bhttp_request("GET", "/v1/models", &[], b"")).expect("parsed")).await.expect("relayed");
    assert_eq!(answer.body, crate::testkit::MODELS.as_bytes());
}

#[tokio::test]
async fn an_error_of_the_server_is_relayed_as_it_came() {
    let fake = FakeOpenAi::start().await;
    let up = upstream(fake.addr, 5, 1 << 20);
    let answer = up
        .relay(&parse_inner(&bhttp_request("POST", "/v1/completions", &[], br#"{"fail":true}"#)).expect("parsed"))
        .await
        .expect("relayed");
    assert_eq!(answer.status, 400);
    assert_eq!(answer.body, br#"{"error":"vllm says no"}"#);
}

#[tokio::test]
async fn a_stream_from_the_server_is_upstream_streamed() {
    let fake = FakeOpenAi::start().await;
    let up = upstream(fake.addr, 5, 1 << 20);
    let inner = parse_inner(&bhttp_request("POST", "/v1/completions", &[], br#"{"sse":true}"#)).expect("parsed");
    assert_eq!(up.relay(&inner).await, Err(error::UPSTREAM_STREAMED));
}

#[tokio::test]
async fn an_answer_over_the_bound_is_upstream_response_too_large() {
    let fake = FakeOpenAi::start().await;
    let up = upstream(fake.addr, 5, 2048);
    let at = parse_inner(&bhttp_request("POST", "/v1/embeddings", &[], br#"{"big":2048}"#)).expect("parsed");
    assert_eq!(up.relay(&at).await.expect("at the bound").body.len(), 2048);
    let over = parse_inner(&bhttp_request("POST", "/v1/embeddings", &[], br#"{"big":2049}"#)).expect("parsed");
    assert_eq!(up.relay(&over).await, Err(error::UPSTREAM_TOO_LARGE));
}

#[tokio::test]
async fn a_slow_server_is_upstream_timeout() {
    let fake = FakeOpenAi::start().await;
    let up = upstream(fake.addr, 1, 1 << 20);
    let inner = parse_inner(&bhttp_request("POST", "/v1/chat/completions", &[], br#"{"slow":true}"#)).expect("parsed");
    assert_eq!(up.relay(&inner).await, Err(error::UPSTREAM_TIMEOUT));
}

#[tokio::test]
async fn no_server_is_upstream_unavailable() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    drop(listener);
    let up = upstream(addr, 5, 1 << 20);
    let inner = parse_inner(&bhttp_request("GET", "/v1/models", &[], b"")).expect("parsed");
    assert_eq!(up.relay(&inner).await, Err(error::UPSTREAM_UNAVAILABLE));
}
