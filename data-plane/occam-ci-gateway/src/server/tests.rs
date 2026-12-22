//! The three routes end to end: a gateway on a loopback port, a fake agent
//! socket, a fake OpenAI server, and the `ohttp` crate's client half.

use super::*;
use crate::testkit::{
    bhttp_request, code_of, current_config, http, post_encapsulated, post_raw, read_bhttp_response, round_trip,
    AgentMode, FakeAgent, FakeOpenAi, Options, TestGateway, T0,
};
use occam_shared::inference_binding::ci_key_nonce;

const NONCE: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

async fn gateway(agent: &FakeAgent, fake: &FakeOpenAi) -> TestGateway {
    TestGateway::start(Options::new(&agent.path, fake.addr)).await
}

async fn post_attestation(gw: &TestGateway, ct: &str, body: &str) -> (u16, serde_json::Value, reqwest::header::HeaderMap) {
    let answer = http()
        .post(gw.url("/ci/v1/attestation"))
        .header("content-type", ct)
        .body(body.to_owned())
        .send()
        .await
        .expect("sent");
    let status = answer.status().as_u16();
    let headers = answer.headers().clone();
    let v = answer.json().await.unwrap_or(serde_json::Value::Null);
    (status, v, headers)
}

/// A port that refuses every connection, reserved while the socket lives: a
/// socket bound and never listening. A listener bound then dropped freed its
/// port, which a test running beside this one could take and answer on (met
/// on the server on 2026-12-09: one failure in a run of the workspace).
fn refusing_port() -> (tokio::net::TcpSocket, std::net::SocketAddr) {
    let socket = tokio::net::TcpSocket::new_v4().expect("socket");
    socket.bind(std::net::SocketAddr::from(([127, 0, 0, 1], 0))).expect("bind");
    let addr = socket.local_addr().expect("addr");
    (socket, addr)
}

fn nonce_body(nonce: &str) -> String {
    serde_json::json!({ "nonce": nonce }).to_string()
}

#[test]
fn a_size_is_logged_as_a_power_of_two_class() {
    assert_eq!(size_class(0), "<=1KiB");
    assert_eq!(size_class(1024), "<=1KiB");
    assert_eq!(size_class(1025), "<=2KiB");
    assert_eq!(size_class(3000), "<=4KiB");
    assert_eq!(size_class(1 << 20), "<=1MiB");
    assert_eq!(size_class((1 << 20) + 1), "<=2MiB");
}

#[tokio::test]
async fn the_keys_list_the_current_configuration() {
    let agent = FakeAgent::start(AgentMode::Pass);
    let fake = FakeOpenAi::start().await;
    let gw = gateway(&agent, &fake).await;
    let answer = http().get(gw.url("/ci/v1/keys")).send().await.expect("keys");
    assert_eq!(answer.headers()["cache-control"], "no-store");
    let v: serde_json::Value = answer.json().await.expect("json");
    assert_eq!(v["version"], VERSION);
    let keys = v["keys"].as_array().expect("keys");
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0]["key_id"], 7);
    assert_eq!(keys[0]["current"], true);
    assert_eq!(keys[0]["not_after"], T0 + 86_400);
    assert_eq!(keys[0]["accept_until"], T0 + 86_400 + 600);
    assert_eq!(keys[0]["attestation"], serde_json::Value::Null);
    let config = current_config(&gw).await;
    assert_eq!(config.len(), crate::keys::KEY_CONFIG_LEN);
}

#[tokio::test]
async fn the_keys_list_both_keys_after_a_rotation_and_one_after_the_grace() {
    let agent = FakeAgent::start(AgentMode::Pass);
    let fake = FakeOpenAi::start().await;
    let gw = gateway(&agent, &fake).await;
    gw.at(86_400);
    let v: serde_json::Value = http().get(gw.url("/ci/v1/keys")).send().await.expect("keys").json().await.expect("json");
    let ids: Vec<_> = v["keys"].as_array().expect("keys").iter().map(|k| (k["key_id"].clone(), k["current"].clone())).collect();
    assert_eq!(ids, vec![(8.into(), true.into()), (7.into(), false.into())]);
    gw.at(86_400 + 601);
    let v: serde_json::Value = http().get(gw.url("/ci/v1/keys")).send().await.expect("keys").json().await.expect("json");
    assert_eq!(v["keys"].as_array().expect("keys").len(), 1);
}

#[tokio::test]
async fn an_attestation_binds_the_current_key_and_the_clients_nonce() {
    let agent = FakeAgent::start(AgentMode::Pass);
    let fake = FakeOpenAi::start().await;
    let gw = gateway(&agent, &fake).await;
    let (status, v, _) = post_attestation(&gw, "application/json", &nonce_body(NONCE)).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["nonce"], NONCE);
    assert_eq!(v["key_id"], 7);
    let config = occam_shared::crypto::base64url_decode(v["key_config"].as_str().expect("config")).expect("b64");
    assert_eq!(config, current_config(&gw).await);
    let not_after = v["not_after"].as_u64().expect("not_after");
    assert_eq!(v["accept_until"], not_after + 600);
    // What the proxy recomputes, with the one function: the nonce the agent
    // was asked, and the EAT the agent gave for it.
    let expected = occam_shared::crypto::base64url_encode(&ci_key_nonce(&config, not_after, NONCE).expect("bound"));
    assert_eq!(*agent.asked.lock().expect("asked"), vec![expected.clone()]);
    assert_eq!(v["attestation_jwt"], crate::testkit::fake_token(&expected));
}

#[tokio::test]
async fn an_attestation_body_refused_says_why() {
    let agent = FakeAgent::start(AgentMode::Pass);
    let fake = FakeOpenAi::start().await;
    let gw = gateway(&agent, &fake).await;
    let cases = [
        ("text/plain", nonce_body(NONCE), 415, "content_type"),
        ("application/json", "{".to_owned(), 400, "body_malformed"),
        ("application/json", serde_json::json!({"nonce": NONCE, "x": 1}).to_string(), 400, "body_malformed"),
        ("application/json", "{}".to_owned(), 400, "body_malformed"),
        ("application/json", nonce_body("short"), 422, "nonce_refused"),
        ("application/json", format!("{{\"nonce\":\"{}\"}}", "A".repeat(1100)), 413, "body_too_large"),
    ];
    for (ct, body, status, code) in cases {
        let (got, v, _) = post_attestation(&gw, ct, &body).await;
        assert_eq!((got, v["error"]["code"].as_str()), (status, Some(code)), "{ct} {}", &body[..body.len().min(40)]);
    }
    assert!(agent.asked.lock().expect("asked").is_empty(), "the agent was asked for a refused request");
    let (status, _, _) = post_attestation(&gw, "application/json; charset=utf-8", &nonce_body(NONCE)).await;
    assert_eq!(status, 200, "a parameter on the media type is admitted");
}

#[tokio::test]
async fn the_agents_refusals_reach_the_client_by_their_codes() {
    let agent = FakeAgent::start(AgentMode::NotPassed);
    let fake = FakeOpenAi::start().await;
    let mut options = Options::new(&agent.path, fake.addr);
    options.limit = crate::attestation::RateLimit::with(100, std::time::Duration::from_secs(60));
    let gw = TestGateway::start(options).await;
    for (mode, status, code) in [
        (AgentMode::NotPassed, 503, "attestation_not_passed"),
        (AgentMode::WrongNonce, 502, "agent_unavailable"),
        (AgentMode::Unavailable, 502, "agent_unavailable"),
    ] {
        *agent.mode.lock().expect("mode") = mode;
        let (got, v, _) = post_attestation(&gw, "application/json", &nonce_body(NONCE)).await;
        assert_eq!((got, v["error"]["code"].as_str()), (status, Some(code)), "{mode:?}");
    }
}

#[tokio::test]
async fn a_fourth_attestation_from_one_address_is_rate_limited() {
    let agent = FakeAgent::start(AgentMode::Pass);
    let fake = FakeOpenAi::start().await;
    let gw = gateway(&agent, &fake).await;
    for _ in 0..3 {
        assert_eq!(post_attestation(&gw, "application/json", &nonce_body(NONCE)).await.0, 200);
    }
    let (status, v, headers) = post_attestation(&gw, "application/json", &nonce_body(NONCE)).await;
    assert_eq!((status, v["error"]["code"].as_str()), (429, Some("rate_limited")));
    assert!(headers.get("retry-after").is_some());
    assert_eq!(agent.asked.lock().expect("asked").len(), 3);
}

#[tokio::test]
async fn a_full_queue_is_busy() {
    let agent = FakeAgent::start(AgentMode::Pass);
    let fake = FakeOpenAi::start().await;
    let mut options = Options::new(&agent.path, fake.addr);
    options.queue = crate::attestation::AttestQueue::with(std::time::Duration::ZERO, 1);
    let gw = TestGateway::start(options).await;
    let _held = gw.state.queue.join().expect("the one place");
    let (status, v, headers) = post_attestation(&gw, "application/json", &nonce_body(NONCE)).await;
    assert_eq!((status, v["error"]["code"].as_str()), (429, Some("busy")));
    assert!(headers.get("retry-after").is_some());
}

#[tokio::test]
async fn a_chat_completion_goes_through_the_envelope_and_back() {
    let agent = FakeAgent::start(AgentMode::Pass);
    let fake = FakeOpenAi::start().await;
    let gw = gateway(&agent, &fake).await;
    let inner = bhttp_request("POST", "/v1/chat/completions", &[("content-type", "application/json")], br#"{"model":"tiny","prompt":"MARKER-7f3a"}"#);
    let (status, ct, body) = round_trip(&gw, &inner).await;
    assert_eq!((status, ct.as_deref()), (200, Some("application/json")));
    let v: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(v["echo"]["prompt"], "MARKER-7f3a");
}

#[tokio::test]
async fn the_outer_answer_is_ohttp_res_and_not_the_plaintext() {
    let agent = FakeAgent::start(AgentMode::Pass);
    let fake = FakeOpenAi::start().await;
    let gw = gateway(&agent, &fake).await;
    let config = current_config(&gw).await;
    let (request, response) = crate::testkit::encapsulate(&config, &bhttp_request("GET", "/v1/models", &[], b""));
    let answer = http()
        .post(gw.url("/ci/v1/ohttp"))
        .header("content-type", "message/ohttp-req")
        .body(request)
        .send()
        .await
        .expect("sent");
    assert_eq!(answer.headers()["content-type"], "message/ohttp-res");
    assert_eq!(answer.headers()["cache-control"], "no-store");
    let sealed = answer.bytes().await.expect("body").to_vec();
    assert!(!sealed.windows(4).any(|w| w == b"tiny"), "the model list in the clear");
    let (_, _, body) = read_bhttp_response(&response.open(&sealed).expect("opens"));
    assert_eq!(body, crate::testkit::MODELS.as_bytes());
}

#[tokio::test]
async fn a_replay_answer_opens_to_409_replay_for_the_original_client() {
    let agent = FakeAgent::start(AgentMode::Pass);
    let fake = FakeOpenAi::start().await;
    let gw = gateway(&agent, &fake).await;
    let config = current_config(&gw).await;
    let (request, response) = crate::testkit::encapsulate(&config, &bhttp_request("GET", "/v1/models", &[], b""));
    assert_eq!(post_raw(&gw, &request).await.0, 200);
    let (status, sealed) = post_raw(&gw, &request).await;
    assert_eq!(status, 200);
    let (inner, ct, body) = read_bhttp_response(&response.open(&sealed).expect("opens with the request's context"));
    assert_eq!((inner, ct.as_deref(), code_of(&body).as_str()), (409, Some("application/json"), "replay"));
}

#[tokio::test]
async fn the_inner_refusals_are_sealed_with_their_codes() {
    let agent = FakeAgent::start(AgentMode::Pass);
    let fake = FakeOpenAi::start().await;
    let gw = gateway(&agent, &fake).await;
    for (inner, status, code) in [
        (bhttp_request("POST", "/v1/other", &[], b"{}"), 404, "route_not_allowed"),
        (b"\x00\x01".to_vec(), 400, "bhttp_malformed"),
        (bhttp_request("POST", "/v1/completions", &[], br#"{"sse":true}"#), 502, "upstream_streamed"),
    ] {
        let (got, ct, body) = round_trip(&gw, &inner).await;
        assert_eq!((got, ct.as_deref(), code_of(&body).as_str()), (status, Some("application/json"), code));
    }
    assert_eq!(fake.seen.lock().expect("seen").requests.len(), 1, "only the unasked stream reached the server");
}

#[tokio::test]
async fn an_unreachable_server_is_sealed_upstream_unavailable() {
    let agent = FakeAgent::start(AgentMode::Pass);
    let (_reserved, closed) = refusing_port();
    let gw = TestGateway::start(Options::new(&agent.path, closed)).await;
    let (status, _, body) = round_trip(&gw, &bhttp_request("GET", "/v1/models", &[], b"")).await;
    assert_eq!((status, code_of(&body).as_str()), (502, "upstream_unavailable"));
}

#[tokio::test]
async fn the_clear_refusals_of_the_envelope_route() {
    let agent = FakeAgent::start(AgentMode::Pass);
    let fake = FakeOpenAi::start().await;
    let mut options = Options::new(&agent.path, fake.addr);
    options.config.max_request_bytes = 2048;
    let gw = TestGateway::start(options).await;
    let config = current_config(&gw).await;
    let (request, _) = crate::testkit::encapsulate(&config, &bhttp_request("GET", "/v1/models", &[], b""));

    let answer = http().post(gw.url("/ci/v1/ohttp")).header("content-type", "application/json").body(request.clone()).send().await.expect("sent");
    assert_eq!(answer.status().as_u16(), 415);
    assert_eq!(code_of(&answer.bytes().await.expect("b")), "content_type");

    let (s, b) = post_raw(&gw, &request[..40]).await;
    assert_eq!((s, code_of(&b).as_str()), (400, "ohttp_malformed"));
    let mut suite = request.clone();
    suite[6] = 0x01;
    let (s, b) = post_raw(&gw, &suite).await;
    assert_eq!((s, code_of(&b).as_str()), (422, "ohttp_suite_refused"));
    let mut unknown = request.clone();
    unknown[0] = 200;
    let (s, b) = post_raw(&gw, &unknown).await;
    assert_eq!((s, code_of(&b).as_str()), (400, "ohttp_key_unknown"));
    let problem: serde_json::Value = serde_json::from_slice(&b).expect("json");
    assert_eq!(problem["type"], crate::error::OHTTP_KEY_PROBLEM, "RFC 9458 section 5.3");
    let mut tampered = request.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    let (s, b) = post_raw(&gw, &tampered).await;
    assert_eq!((s, code_of(&b).as_str()), (400, "ohttp_decrypt_failed"));
    let (s, b) = post_raw(&gw, &vec![7u8; 2049]).await;
    assert_eq!((s, code_of(&b).as_str()), (413, "body_too_large"));
    { let left = &fake.seen.lock().expect("seen").requests; assert!(left.is_empty(), "not empty: {left:?}"); }
    // The genuine one still opens: no refusal above spent it.
    assert_eq!(post_raw(&gw, &request).await.0, 200);
}

#[tokio::test]
async fn a_request_to_an_erased_key_is_expired() {
    let agent = FakeAgent::start(AgentMode::Pass);
    let fake = FakeOpenAi::start().await;
    let gw = gateway(&agent, &fake).await;
    let old = current_config(&gw).await;
    let inner = bhttp_request("GET", "/v1/models", &[], b"");
    gw.at(86_400 + 600);
    let (status, sealed, response, _) = post_encapsulated(&gw, &old, &inner).await;
    assert_eq!(status, 200, "inside the grace window");
    assert!(response.open(&sealed).is_some());
    gw.at(86_400 + 601);
    let (status, body, _, _) = post_encapsulated(&gw, &old, &inner).await;
    assert_eq!((status, code_of(&body).as_str()), (400, "ohttp_key_expired"));
}

#[tokio::test]
async fn too_many_in_flight_is_busy() {
    let agent = FakeAgent::start(AgentMode::Pass);
    let fake = FakeOpenAi::start().await;
    let mut options = Options::new(&agent.path, fake.addr);
    options.config.max_in_flight = 1;
    let gw = TestGateway::start(options).await;
    let _held = std::sync::Arc::clone(&gw.state.in_flight).try_acquire_owned().expect("the one permit");
    let config = current_config(&gw).await;
    let (status, body, _, _) = post_encapsulated(&gw, &config, &bhttp_request("GET", "/v1/models", &[], b"")).await;
    assert_eq!((status, code_of(&body).as_str()), (429, "busy"));
}

#[tokio::test]
async fn other_paths_and_methods_are_refused() {
    let agent = FakeAgent::start(AgentMode::Pass);
    let fake = FakeOpenAi::start().await;
    let gw = gateway(&agent, &fake).await;
    for path in ["/", "/v1/chat/completions", "/ci/v1/other", "/ci/v1/keys/1"] {
        let a = http().get(gw.url(path)).send().await.expect("sent");
        assert_eq!(a.status().as_u16(), 404, "{path}");
        assert_eq!(code_of(&a.bytes().await.expect("b")), "not_found");
    }
    for (method, path) in [("POST", "/ci/v1/keys"), ("GET", "/ci/v1/ohttp"), ("GET", "/ci/v1/attestation"), ("PUT", "/ci/v1/ohttp")] {
        let a = http().request(method.parse().expect("method"), gw.url(path)).send().await.expect("sent");
        assert_eq!(a.status().as_u16(), 405, "{method} {path}");
        assert_eq!(code_of(&a.bytes().await.expect("b")), "method_not_allowed");
    }
}

#[tokio::test]
async fn the_published_attestation_binds_the_gateways_nonce() {
    let agent = FakeAgent::start(AgentMode::Pass);
    let fake = FakeOpenAi::start().await;
    let gw = gateway(&agent, &fake).await;
    assert!(publish_if_due(&gw.state).await);
    let v: serde_json::Value = http().get(gw.url("/ci/v1/keys")).send().await.expect("keys").json().await.expect("json");
    let k = &v["keys"][0];
    let nonce = k["attestation"]["nonce"].as_str().expect("nonce");
    assert_eq!(nonce.len(), 43);
    assert!(occam_shared::relying_party_nonce::check(nonce).is_ok());
    let config = occam_shared::crypto::base64url_decode(k["key_config"].as_str().expect("c")).expect("b64");
    let expected = occam_shared::crypto::base64url_encode(
        &ci_key_nonce(&config, k["not_after"].as_u64().expect("na"), nonce).expect("bound"),
    );
    assert_eq!(k["attestation"]["attestation_jwt"], crate::testkit::fake_token(&expected));
    assert_eq!(k["attestation"]["obtained_at"], T0);
    // Not due again before publish_secs; due at it.
    gw.at(59);
    assert!(!publish_if_due(&gw.state).await);
    gw.at(60);
    assert!(publish_if_due(&gw.state).await);
    assert_eq!(agent.asked.lock().expect("asked").len(), 2);
    let second = agent.asked.lock().expect("asked")[1].clone();
    assert_ne!(second, expected, "a fresh nonce each time");
}

#[tokio::test]
async fn a_refused_publication_is_not_retried_for_ten_seconds() {
    let agent = FakeAgent::start(AgentMode::Unavailable);
    let fake = FakeOpenAi::start().await;
    let gw = gateway(&agent, &fake).await;
    gw.at(1);
    assert!(!publish_if_due(&gw.state).await);
    gw.at(10);
    assert!(!publish_if_due(&gw.state).await);
    assert_eq!(agent.asked.lock().expect("asked").len(), 1, "asked again within 10 s");
    *agent.mode.lock().expect("mode") = AgentMode::Pass;
    gw.at(11);
    assert!(publish_if_due(&gw.state).await);
}

#[tokio::test]
async fn a_rotation_makes_the_new_key_due_for_publication() {
    let agent = FakeAgent::start(AgentMode::Pass);
    let fake = FakeOpenAi::start().await;
    let gw = gateway(&agent, &fake).await;
    gw.at(1);
    assert!(publish_if_due(&gw.state).await);
    gw.at(86_400);
    assert!(publish_if_due(&gw.state).await, "the new key had no attestation");
    let v: serde_json::Value = http().get(gw.url("/ci/v1/keys")).send().await.expect("keys").json().await.expect("json");
    assert_eq!(v["keys"][0]["key_id"], 8);
    assert!(v["keys"][0]["attestation"].is_object());
}

/// Q-CI-10: a prompt, its answer, a nonce and a key never reach the
/// journal, through every route.
#[tokio::test]
async fn the_journal_carries_no_content() {
    // The process's one subscriber, every test's lines in it: a scoped one
    // misses events while other tests run (tracing's callsite interest).
    let journal = crate::testkit::journal();

    let agent = FakeAgent::start(AgentMode::Pass);
    let fake = FakeOpenAi::start().await;
    let gw = gateway(&agent, &fake).await;
    let inner = bhttp_request("POST", "/v1/chat/completions", &[("content-type", "application/json")], br#"{"prompt":"MARKER-PROMPT-91c2"}"#);
    let (_, _, body) = round_trip(&gw, &inner).await;
    assert!(String::from_utf8_lossy(&body).contains("MARKER-PROMPT-91c2"));
    let _ = post_attestation(&gw, "application/json", &nonce_body(NONCE)).await;
    assert!(publish_if_due(&gw.state).await);
    let config = current_config(&gw).await;

    let log = String::from_utf8_lossy(&journal.lock().expect("journal")).into_owned();
    assert!(log.contains("ci-gateway: answered"), "nothing logged");
    assert!(log.contains("\"route\":\"ohttp\""));
    for secret in ["MARKER-PROMPT-91c2", NONCE, "echo", "eyJhbGciOiJFUzI1NiJ9"] {
        assert!(!log.contains(secret), "the journal carries {secret}");
    }
    let config_b64 = occam_shared::crypto::base64url_encode(&config);
    assert!(!log.contains(&config_b64[..20]), "the journal carries the key configuration");
}

/// The proxy names the key it attests (CI-3a's `{"key_id", "nonce"}`): the
/// previous key inside its grace is bound with its own configuration and
/// `not_after`; a key the gateway does not hold is the `ohttp-key` problem.
#[tokio::test]
async fn an_attestation_binds_the_key_the_client_names() {
    let agent = FakeAgent::start(AgentMode::Pass);
    let fake = FakeOpenAi::start().await;
    let mut options = Options::new(&agent.path, fake.addr);
    options.limit = crate::attestation::RateLimit::with(100, std::time::Duration::from_secs(60));
    let gw = TestGateway::start(options).await;
    let old = current_config(&gw).await;
    gw.at(86_400);
    let body = serde_json::json!({ "key_id": 7, "nonce": NONCE }).to_string();
    let (status, v, _) = post_attestation(&gw, "application/json", &body).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["key_id"], 7);
    assert_eq!(occam_shared::crypto::base64url_decode(v["key_config"].as_str().expect("c")).expect("b64"), old);
    assert_eq!(v["not_after"], T0 + 86_400);
    let expected = occam_shared::crypto::base64url_encode(&ci_key_nonce(&old, T0 + 86_400, NONCE).expect("bound"));
    assert_eq!(v["attestation_jwt"], crate::testkit::fake_token(&expected));
    let body = serde_json::json!({ "key_id": 8, "nonce": NONCE }).to_string();
    let (status, v, _) = post_attestation(&gw, "application/json", &body).await;
    assert_eq!((status, v["key_id"].as_u64()), (200, Some(8)), "the current key by its id");
    for (id, code) in [(99, "ohttp_key_unknown"), (300, "body_malformed")] {
        let body = serde_json::json!({ "key_id": id, "nonce": NONCE }).to_string();
        let (status, v, headers) = post_attestation(&gw, "application/json", &body).await;
        assert_eq!(v["error"]["code"], code, "{id}");
        if id == 99 {
            assert_eq!(status, 400);
            assert_eq!(v["type"], crate::error::OHTTP_KEY_PROBLEM);
            assert_eq!(headers["content-type"], "application/problem+json");
        }
    }
    gw.at(86_400 + 601);
    let body = serde_json::json!({ "key_id": 7, "nonce": NONCE }).to_string();
    let (status, v, _) = post_attestation(&gw, "application/json", &body).await;
    assert_eq!((status, v["error"]["code"].as_str()), (400, Some("ohttp_key_expired")));
}

/// CI-2c: the API key checked by the gateway itself, inside the envelope:
/// a listed key relayed (without its `authorization`), an unknown or missing
/// key refused sealed, nothing reaching the inference server, and a list
/// that cannot be read refusing every request (fail closed).
#[tokio::test]
async fn the_api_key_is_checked_in_the_envelope_and_never_relayed() {
    let agent = FakeAgent::start(AgentMode::Pass);
    let fake = FakeOpenAi::start().await;
    let list = crate::testkit::temp_file_path("api-keys");
    let fp = crate::testkit::hex(&crate::api_keys::fingerprint(b"sk-listed"));
    std::fs::write(&list, format!("# the tenant's keys\n{fp}\n")).expect("list");
    let gw = TestGateway::start(Options::new(&agent.path, fake.addr).with_api_keys(&list)).await;
    let chat = |auth: Option<&str>| {
        let mut h = vec![("content-type", "application/json")];
        if let Some(a) = auth {
            h.push(("authorization", a));
        }
        bhttp_request("POST", "/v1/chat/completions", &h, br#"{"model":"tiny","prompt":"MARKER-KEY"}"#)
    };
    let (status, _, body) = round_trip(&gw, &chat(Some("Bearer sk-listed"))).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    for (auth, inner, code) in [
        (Some("Bearer sk-other"), 401, "api_key_refused"),
        (None, 401, "api_key_missing"),
        (Some("Basic c2stbGlzdGVk"), 401, "api_key_missing"),
    ] {
        let (status, ct, body) = round_trip(&gw, &chat(auth)).await;
        assert_eq!((status, ct.as_deref(), code_of(&body).as_str()), (inner, Some("application/json"), code), "{auth:?}");
        assert!(!String::from_utf8_lossy(&body).contains("sk-"), "a refusal repeats the key");
    }
    let seen = fake.seen.lock().expect("seen").clone();
    assert_eq!(seen.requests.len(), 1, "only the listed key's request reached the server");
    assert!(seen.requests[0].2.get("authorization").is_none(), "the key relayed to the inference server");
    std::fs::remove_file(&list).expect("removed");
    let (status, _, body) = round_trip(&gw, &chat(Some("Bearer sk-listed"))).await;
    assert_eq!((status, code_of(&body).as_str()), (503, "api_keys_unavailable"));
    assert_eq!(fake.seen.lock().expect("seen").requests.len(), 1);
}

/// CI-2c: the journal carries neither the key nor its fingerprint.
#[tokio::test]
async fn the_journal_carries_no_api_key() {
    let journal = crate::testkit::journal();
    let agent = FakeAgent::start(AgentMode::Pass);
    let fake = FakeOpenAi::start().await;
    let list = crate::testkit::temp_file_path("api-keys");
    let fp = crate::testkit::hex(&crate::api_keys::fingerprint(b"sk-JOURNAL-4d1e"));
    std::fs::write(&list, format!("{fp}\n")).expect("list");
    let gw = TestGateway::start(Options::new(&agent.path, fake.addr).with_api_keys(&list)).await;
    for key in ["Bearer sk-JOURNAL-4d1e", "Bearer sk-JOURNAL-other-77"] {
        let inner = bhttp_request("GET", "/v1/models", &[("authorization", key)], b"");
        let _ = round_trip(&gw, &inner).await;
    }
    let log = String::from_utf8_lossy(&journal.lock().expect("journal")).into_owned();
    assert!(log.contains("api_key_refused"), "the refusal's code is logged");
    for secret in ["sk-JOURNAL", &fp[..16]] {
        assert!(!log.contains(secret), "the journal carries {secret}");
    }
    let _ = std::fs::remove_file(&list);
}

/// Audit L-5: an encapsulated request enters the replay memory only once its
/// API key is admitted. Requests without a key, as many as the memory holds
/// and more, neither rotate the key nor fill its window; an admitted request
/// replayed is still refused `replay`.
#[tokio::test]
async fn l5_requests_without_a_key_neither_rotate_the_key_nor_fill_its_memory() {
    let agent = FakeAgent::start(AgentMode::Pass);
    let fake = FakeOpenAi::start().await;
    let list = crate::testkit::temp_file_path("api-keys-l5");
    let fp = crate::testkit::hex(&crate::api_keys::fingerprint(b"sk-listed"));
    std::fs::write(&list, format!("{fp}\n")).expect("list");
    let mut options = Options::new(&agent.path, fake.addr).with_api_keys(&list);
    options.max_seen = 2;
    let gw = TestGateway::start(options).await;
    let first = gw.state.ring.lock().expect("ring").current().key_id;
    let keyless = bhttp_request("GET", "/v1/models", &[], b"");
    for _ in 0..6 {
        let (status, _, body) = round_trip(&gw, &keyless).await;
        assert_eq!((status, code_of(&body).as_str()), (401, "api_key_missing"));
    }
    {
        let ring = gw.state.ring.lock().expect("ring");
        assert_eq!(ring.current().key_id, first, "requests without a key rotated the key");
        assert_eq!(ring.listing(T0).len(), 1, "requests without a key left a previous key");
    }
    let config = current_config(&gw).await;
    let (request, response) =
        crate::testkit::encapsulate(&config, &bhttp_request("GET", "/v1/models", &[("authorization", "Bearer sk-listed")], b""));
    let (status, sealed) = post_raw(&gw, &request).await;
    assert_eq!(status, 200);
    assert_eq!(read_bhttp_response(&response.open(&sealed).expect("opens")).0, 200);
    let (status, sealed) = post_raw(&gw, &request).await;
    assert_eq!(status, 200);
    let (inner, _, body) = read_bhttp_response(&response.open(&sealed).expect("opens"));
    assert_eq!((inner, code_of(&body).as_str()), (409, "replay"), "an admitted request replayed");
    let _ = std::fs::remove_file(&list);
}

/// Send `head` on a fresh connection to the gateway and keep the connection
/// open without sending more.
async fn withheld(gw: &TestGateway, head: &str) -> tokio::net::TcpStream {
    use tokio::io::AsyncWriteExt as _;
    let mut stream = tokio::net::TcpStream::connect(gw.addr).await.expect("connect");
    stream.write_all(head.as_bytes()).await.expect("written");
    stream
}

/// Read what the gateway sends until it closes the connection or, with
/// `until`, until the text holds it: `None` when `secs` pass first.
async fn read_answer(stream: &mut tokio::net::TcpStream, until: Option<&str>, secs: u64) -> Option<String> {
    use tokio::io::AsyncReadExt as _;
    let read = async {
        let mut out = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = stream.read(&mut chunk).await.unwrap_or(0);
            out.extend_from_slice(&chunk[..n]);
            let text = String::from_utf8_lossy(&out).into_owned();
            if n == 0 || until.is_some_and(|u| text.contains(u)) {
                return text;
            }
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(secs), read).await.ok()
}

/// Audit L-6: a body withheld after its headers is answered `408
/// body_timeout` at the deadline, on both routes that read one, and holds
/// no in-flight permit meanwhile: with one permit, another client's request
/// is served while the body is withheld.
#[tokio::test]
async fn l6_a_withheld_body_is_408_and_holds_no_permit() {
    let agent = FakeAgent::start(AgentMode::Pass);
    let fake = FakeOpenAi::start().await;
    let mut options = Options::new(&agent.path, fake.addr);
    options.config.max_in_flight = 1;
    options.config.body_timeout = std::time::Duration::from_millis(800);
    let gw = TestGateway::start(options).await;
    for (path, ct) in [("/ci/v1/ohttp", "message/ohttp-req"), ("/ci/v1/attestation", "application/json")] {
        let head = format!("POST {path} HTTP/1.1\r\nhost: gw\r\ncontent-type: {ct}\r\ncontent-length: 900\r\n\r\n{{");
        let mut slow = withheld(&gw, &head).await;
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        let (status, _, _) = round_trip(&gw, &bhttp_request("GET", "/v1/models", &[], b"")).await;
        assert_eq!(status, 200, "{path}: a withheld body held the one permit");
        let answer = read_answer(&mut slow, Some("body_timeout"), 10).await.expect("answered before the test's own bound");
        assert!(answer.starts_with("HTTP/1.1 408"), "{path}: {answer}");
        assert!(answer.contains("body_timeout"), "{path}: {answer}");
    }
}

/// Audit L-6: headers that never end close the connection at the header
/// deadline; the gateway serves the next client.
#[tokio::test]
async fn l6_headers_that_never_end_close_the_connection() {
    let agent = FakeAgent::start(AgentMode::Pass);
    let fake = FakeOpenAi::start().await;
    let mut options = Options::new(&agent.path, fake.addr);
    options.config.header_timeout = std::time::Duration::from_millis(500);
    let gw = TestGateway::start(options).await;
    let mut slow = withheld(&gw, "POST /ci/v1/ohttp HTTP/1.1\r\nhost: gw\r\n").await;
    assert!(read_answer(&mut slow, None, 10).await.is_some(), "the connection outlived the header deadline");
    let (status, _, _) = round_trip(&gw, &bhttp_request("GET", "/v1/models", &[], b"")).await;
    assert_eq!(status, 200);
}

/// S-CICONN: with two places, two connections that send nothing hold both,
/// and a third client is not served while they do; it is served once the
/// header deadline has closed them. A place is given back when its
/// connection closes.
#[tokio::test]
async fn the_gateway_holds_no_more_connections_than_its_places() {
    let agent = FakeAgent::start(AgentMode::Pass);
    let fake = FakeOpenAi::start().await;
    let mut options = Options::new(&agent.path, fake.addr);
    options.config.max_connections = 2;
    options.config.header_timeout = std::time::Duration::from_secs(3);
    let gw = TestGateway::start(options).await;
    let _first = withheld(&gw, "").await;
    let _second = withheld(&gw, "").await;
    // The kernel completes the third handshake (the backlog); the gateway
    // has not accepted it, so its request is not answered.
    let mut third = withheld(&gw, "GET /ci/v1/keys HTTP/1.1\r\nhost: gw\r\nconnection: close\r\n\r\n").await;
    assert!(
        read_answer(&mut third, Some("\r\n\r\n"), 1).await.is_none(),
        "a third connection was served while both places were held"
    );
    let answer = read_answer(&mut third, Some("\r\n\r\n"), 10).await.expect("served once a place came back");
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
}

/// S-LOW1212 (F-5c4335e4db of the audit of 2026-12-12): one address
/// holds at most its share of the places, the addresses of one IPv6 /64
/// together, and a place given back counts again.
#[test]
fn an_address_holds_at_most_its_share_of_the_connections() {
    let places = Arc::new(AddressPlaces::new(2));
    let a: std::net::IpAddr = "203.0.113.5".parse().expect("ip");
    let first = places.take(a).expect("the first");
    let _second = places.take(a).expect("the second");
    assert!(places.take(a).is_none(), "a third from the same address");
    let _other = places.take("203.0.113.6".parse().expect("ip")).expect("another address");
    let _v6 = places.take("2001:db8::1".parse().expect("ip")).expect("an IPv6 address");
    let _v6b = places.take("2001:db8::2".parse().expect("ip")).expect("the same /64");
    assert!(places.take("2001:db8::3".parse().expect("ip")).is_none(), "the /64's third");
    drop(first);
    assert_eq!(places.held(a), 1);
    assert!(places.take(a).is_some(), "a place given back counts again");
}

/// S-LOW1212: through the accept loop, a connection beyond its address's
/// share is closed at once while the other places stay free; a trusted
/// proxy (every client behind it shares its address) is not bounded so.
#[tokio::test]
async fn a_connection_beyond_its_addresss_share_is_closed() {
    let agent = FakeAgent::start(AgentMode::Pass);
    let fake = FakeOpenAi::start().await;
    let mut options = Options::new(&agent.path, fake.addr);
    options.config.max_connections = 8;
    options.config.max_connections_per_address = 2;
    options.config.header_timeout = std::time::Duration::from_secs(5);
    let gw = TestGateway::start(options).await;
    let _first = withheld(&gw, "").await;
    let _second = withheld(&gw, "").await;
    let mut third = withheld(&gw, "GET /ci/v1/keys HTTP/1.1\r\nhost: gw\r\nconnection: close\r\n\r\n").await;
    let answer = read_answer(&mut third, None, 3).await.expect("closed at once, not held");
    assert!(answer.is_empty(), "the third connection of one address was served: {answer}");

    let agent = FakeAgent::start(AgentMode::Pass);
    let fake = FakeOpenAi::start().await;
    let mut options = Options::new(&agent.path, fake.addr);
    options.config.max_connections = 8;
    options.config.max_connections_per_address = 2;
    options.config.header_timeout = std::time::Duration::from_secs(5);
    options.config.trusted_proxies = vec![crate::config::Cidr::parse("127.0.0.0/8").expect("cidr")];
    let gw = TestGateway::start(options).await;
    let _first = withheld(&gw, "").await;
    let _second = withheld(&gw, "").await;
    let mut third = withheld(&gw, "GET /ci/v1/keys HTTP/1.1\r\nhost: gw\r\nconnection: close\r\n\r\n").await;
    let answer = read_answer(&mut third, Some("\r\n\r\n"), 3).await.expect("served");
    assert!(answer.starts_with("HTTP/1.1 200"), "a trusted proxy's third connection: {answer}");
}

/// S-CICONN: the gateway speaks HTTP/1 only, so every connection has the
/// header timer; an HTTP/2 preface (h2c, prior knowledge) is not served.
#[tokio::test]
async fn an_http2_preface_is_not_served() {
    let agent = FakeAgent::start(AgentMode::Pass);
    let fake = FakeOpenAi::start().await;
    let gw = gateway(&agent, &fake).await;
    // The client preface, then an empty SETTINGS frame.
    let mut h2 = withheld(&gw, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\u{0}\u{0}\u{0}\u{4}\u{0}\u{0}\u{0}\u{0}\u{0}").await;
    let answer = read_answer(&mut h2, None, 10).await.expect("the connection is closed");
    // An HTTP/2 server answers with its own SETTINGS frame (type 4, on
    // stream 0); an HTTP/1 server with nothing or an HTTP/1.1 error.
    assert!(
        answer.is_empty() || answer.starts_with("HTTP/1.1 "),
        "the gateway answered an HTTP/2 preface: {answer:?}"
    );
}

// -- Streams (CI-2d) ------------------------------------------------------

/// POST an encapsulated request and read the whole answer: the outer
/// status, its content type, the bytes, and the client.
async fn post_stream(gw: &TestGateway, inner: &[u8]) -> (u16, String, Vec<u8>, crate::testkit::Client) {
    let config = current_config(gw).await;
    let (request, client) = crate::testkit::encapsulate(&config, inner);
    let answer = http()
        .post(gw.url("/ci/v1/ohttp"))
        .header("content-type", "message/ohttp-req")
        .body(request)
        .send()
        .await
        .expect("sent");
    let status = answer.status().as_u16();
    let ct = answer.headers().get("content-type").map(|v| v.to_str().unwrap_or("").to_owned()).unwrap_or_default();
    (status, ct, answer.bytes().await.expect("body").to_vec(), client)
}

fn stream_request(body: &[u8]) -> Vec<u8> {
    bhttp_request("POST", "/v1/chat/completions", &[("content-type", "application/json")], body)
}

/// The fake server's events come back, chunk by chunk, after a head of
/// `200 text/event-stream`, then the empty final chunk; nothing of them is
/// in the clear on the wire.
#[tokio::test]
async fn a_stream_goes_through_the_envelope_chunk_by_chunk() {
    let agent = FakeAgent::start(AgentMode::Pass);
    let fake = FakeOpenAi::start().await;
    let gw = gateway(&agent, &fake).await;
    let asked = br#"{"stream":true,"prompt":"MARKER-STREAM-55e1"}"#;
    let (status, ct, body, client) = post_stream(&gw, &stream_request(asked)).await;
    assert_eq!((status, ct.as_str()), (200, CHUNKED_RESPONSE_TYPE));
    assert!(!body.windows(6).any(|w| w == b"MARKER"), "the stream in the clear");
    let read = client.open_chunked(&body).expect("opens");
    assert!(read.finished, "the final chunk");
    let (head_status, head_ct, head_body) = read_bhttp_response(&read.chunks[0]);
    assert_eq!((head_status, head_ct.as_deref(), head_body.len()), (200, Some("text/event-stream"), 0));
    assert_eq!(read.chunks.last().map(Vec::len), Some(0), "the final chunk is empty at the end of a stream");
    let events: Vec<u8> = read.chunks[1..read.chunks.len() - 1].concat();
    let asked: serde_json::Value = serde_json::from_slice(asked).expect("json");
    assert_eq!(events, crate::testkit::sse_events(&asked).concat());
    assert!(read.chunks.len() >= 3 + 2, "the events sealed as they came, not at once: {}", read.chunks.len());
}

/// The inference server cut mid-stream: the final chunk is an `event:
/// error` naming `upstream_stream_interrupted`, after the events that came.
#[tokio::test]
async fn a_stream_cut_upstream_ends_with_an_error_event() {
    let agent = FakeAgent::start(AgentMode::Pass);
    let fake = FakeOpenAi::start().await;
    let gw = gateway(&agent, &fake).await;
    let (status, _, body, client) = post_stream(&gw, &stream_request(br#"{"stream":true,"cut":true}"#)).await;
    assert_eq!(status, 200);
    let read = client.open_chunked(&body).expect("opens");
    assert!(read.finished);
    let last = String::from_utf8(read.chunks.last().expect("final").clone()).expect("utf8");
    assert!(last.starts_with("\n\nevent: error\n"), "{last}");
    assert!(last.contains("upstream_stream_interrupted"), "{last}");
    let events: Vec<u8> = read.chunks[1..read.chunks.len() - 1].concat();
    assert_eq!(events, crate::testkit::sse_events(&serde_json::json!({})).into_iter().take(2).collect::<Vec<_>>().concat());
}

/// Before the first chunk, a refusal is the whole sealed answer it was:
/// the API key, the route, the server's own error, or an answer that is
/// not a stream.
#[tokio::test]
async fn a_stream_refused_before_its_first_chunk_is_answered_whole() {
    let agent = FakeAgent::start(AgentMode::Pass);
    let fake = FakeOpenAi::start().await;
    let gw = gateway(&agent, &fake).await;
    let (_, ct, body) = round_trip(&gw, &stream_request(br#"{"stream":true,"fail":true}"#)).await;
    assert_eq!((ct.as_deref(), body.as_slice()), (Some("application/json"), &br#"{"error":"vllm says no"}"#[..]));
    let (status, _, body) = round_trip(&gw, &stream_request(br#"{"stream":true,"nostream":true}"#)).await;
    assert_eq!(status, 200);
    assert!(String::from_utf8_lossy(&body).contains("chat.completion"));

    let list = crate::testkit::temp_file_path("api-keys");
    std::fs::write(&list, "# none\n").expect("list");
    let keyed = TestGateway::start(Options::new(&agent.path, fake.addr).with_api_keys(&list)).await;
    let (status, ct, body) = round_trip(&keyed, &stream_request(br#"{"stream":true}"#)).await;
    assert_eq!((status, ct.as_deref(), code_of(&body).as_str()), (401, Some("application/json"), "api_key_missing"));
    let seen = fake.seen.lock().expect("seen").requests.len();
    assert_eq!(seen, 2, "the keyless stream never reached the server");
}

/// The server unreachable: a stream asked is sealed `upstream_unavailable`
/// whole, as any request.
#[tokio::test]
async fn a_stream_to_an_unreachable_server_is_sealed_whole() {
    let agent = FakeAgent::start(AgentMode::Pass);
    let (_reserved, closed) = refusing_port();
    let gw = TestGateway::start(Options::new(&agent.path, closed)).await;
    let (status, _, body) = round_trip(&gw, &stream_request(br#"{"stream":true}"#)).await;
    assert_eq!((status, code_of(&body).as_str()), (502, "upstream_unavailable"));
}

/// A test's stream source.
struct Listed(std::collections::VecDeque<Result<Option<Vec<u8>>, Refusal>>);

impl StreamSource for Listed {
    fn next_bytes(&mut self) -> impl std::future::Future<Output = Result<Option<Vec<u8>>, Refusal>> + Send {
        std::future::ready(self.0.pop_front().unwrap_or(Ok(None)))
    }
}

async fn pumped(items: Vec<Result<Option<Vec<u8>>, Refusal>>, max: usize) -> (&'static str, u64, Vec<u8>) {
    let secret = [7u8; 32];
    let enc = [9u8; 1665];
    let sealer = crate::frame::ChunkSealer::new(crate::frame::ResponseKdf::Sha384, &secret, &enc, &[5u8; 32]).expect("sealer");
    let (tx, mut rx) = tokio::sync::mpsc::channel(STREAM_QUEUE);
    let task = tokio::spawn(pump(sealer, 200, b"text/event-stream".to_vec(), Listed(items.into()), max, tx));
    let mut body = Vec::new();
    while let Some(piece) = rx.recv().await {
        body.extend(piece);
    }
    let (code, chunks) = task.await.expect("pump");
    (code, chunks, body)
}

fn open_pumped(body: &[u8]) -> crate::testkit::ChunksOpened {
    crate::testkit::open_chunked(&[7u8; 32], &[9u8; 1665], body).expect("opens")
}

#[tokio::test]
async fn the_pump_seals_a_head_the_bytes_and_an_empty_final_chunk() {
    let (code, chunks, body) = pumped(vec![Ok(Some(b"data: a\n\n".to_vec())), Ok(Some(b"data: b\n\n".to_vec()))], 1 << 20).await;
    assert_eq!((code, chunks), ("ok", 4));
    let read = open_pumped(&body);
    assert!(read.finished);
    assert_eq!(read.chunks[1..], [b"data: a\n\n".to_vec(), b"data: b\n\n".to_vec(), Vec::new()]);
}

/// The security analysis of 2026-11-17: a client that stops reading filled
/// the queue and the pump waited on it without end, its in-flight permit
/// held. It gives the stream up after `STREAM_SEND_STALL`, no final chunk
/// sent: what the client holds is a truncated stream.
#[tokio::test(start_paused = true)]
async fn the_pump_gives_up_a_client_that_stopped_reading() {
    let sealer = crate::frame::ChunkSealer::new(crate::frame::ResponseKdf::Sha384, &[7u8; 32], &[9u8; 1665], &[5u8; 32]).expect("sealer");
    // A queue of one, never read, its receiver kept open: a stalled client,
    // not one that went away.
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let items = vec![Ok(Some(b"data: a\n\n".to_vec())), Ok(Some(b"data: b\n\n".to_vec()))];
    let started = tokio::time::Instant::now();
    let (code, _) = pump(sealer, 200, b"text/event-stream".to_vec(), Listed(items.into()), 1 << 20, tx).await;
    assert_eq!(code, "client_stalled");
    assert!(started.elapsed() >= STREAM_SEND_STALL, "given up before the bound");
    assert!(started.elapsed() < STREAM_SEND_STALL * 2, "one wait, not one per chunk");
    // Only what fitted the queue was handed on, and no final chunk.
    let mut body = rx.recv().await.expect("the head");
    while let Ok(piece) = rx.try_recv() {
        body.extend(piece);
    }
    assert!(!crate::testkit::open_chunked(&[7u8; 32], &[9u8; 1665], &body).is_ok_and(|read| read.finished));
}

#[tokio::test]
async fn the_pump_splits_a_large_read_into_chunks_of_16_kib() {
    let (code, chunks, body) = pumped(vec![Ok(Some(vec![b'x'; MAX_CHUNK + 1]))], 1 << 20).await;
    assert_eq!((code, chunks), ("ok", 4), "head, 16384, 1, final");
    let read = open_pumped(&body);
    assert_eq!((read.chunks[1].len(), read.chunks[2].len()), (MAX_CHUNK, 1));
}

#[tokio::test]
async fn the_pump_ends_a_cut_with_the_cuts_code() {
    let (code, _, body) = pumped(vec![Ok(Some(b"data: a\n\n".to_vec())), Err(error::UPSTREAM_STREAM_INTERRUPTED)], 1 << 20).await;
    assert_eq!(code, "upstream_stream_interrupted");
    let read = open_pumped(&body);
    assert!(read.finished);
    assert_eq!(read.chunks.last().expect("final"), &crate::relay::error_event(&error::UPSTREAM_STREAM_INTERRUPTED));
}

#[tokio::test]
async fn the_pump_ends_a_stream_over_the_bound_too_large() {
    let (code, _, body) = pumped(vec![Ok(Some(vec![b'x'; 10])), Ok(Some(vec![b'y'; 10]))], 15).await;
    assert_eq!(code, "upstream_response_too_large");
    let read = open_pumped(&body);
    assert_eq!(read.chunks.len(), 3, "head, the first 10 bytes, the error");
    assert!(read.finished);
}

/// The journal of a stream: its code and chunk count, never an event.
#[tokio::test]
async fn a_streams_journal_line_carries_its_chunk_count_and_no_content() {
    let journal = crate::testkit::journal();
    let agent = FakeAgent::start(AgentMode::Pass);
    let fake = FakeOpenAi::start().await;
    let gw = gateway(&agent, &fake).await;
    let (_, _, body, client) = post_stream(&gw, &stream_request(br#"{"stream":true,"prompt":"MARKER-SSE-JOURNAL-3c"}"#)).await;
    let chunks = client.open_chunked(&body).expect("opens").chunks.len();
    // The task logs at its end, after the last byte was handed over. The
    // journal is the process's: this stream's line is the one that ended
    // `ok` with its number of chunks (the other streamed tests end with
    // another code or another count).
    let mine = "\"code\":\"ok\",";
    let count = format!("\"chunks\":{chunks}}}");
    let found = |log: &str| log.lines().any(|l| l.contains("ci-gateway: streamed") && l.contains(mine) && l.contains(&count));
    for _ in 0..100 {
        if found(&String::from_utf8_lossy(&journal.lock().expect("journal"))) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let log = String::from_utf8_lossy(&journal.lock().expect("journal")).into_owned();
    assert!(found(&log), "no streamed line with its {chunks} chunks");
    assert!(!log.contains("MARKER-SSE-JOURNAL-3c"), "a prompt in the journal");
    assert!(!log.contains("\"n\":"), "an event in the journal");
}
