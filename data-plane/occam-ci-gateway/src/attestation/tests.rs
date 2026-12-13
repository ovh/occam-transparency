//! The workload socket's client against a fake socket speaking the agent's
//! bytes, the queue's and the per-address bounds, and the client address.

use super::*;
use crate::testkit::{AgentMode, FakeAgent};

const NONCE: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

fn key() -> KeyView {
    let ring = crate::keys::KeyRing::new(1_800_000_000, 86_400, 600, 16, crate::testkit::derived_key, 3).expect("ring");
    ring.current()
}

#[test]
fn the_eat_nonce_is_the_bindings_over_the_key_configuration() {
    let k = key();
    let got = eat_nonce_for(&k, NONCE).expect("bound");
    let expected = base64url_encode(&ci_key_nonce(&k.config, k.not_after, NONCE).expect("ci_key_nonce"));
    assert_eq!(got, expected);
    assert_eq!(got.len(), inference_binding::EAT_NONCE_CHARS);
    let mut other = k;
    other.not_after += 1;
    assert_ne!(eat_nonce_for(&other, NONCE).expect("bound"), got, "not_after is bound");
}

#[test]
fn a_nonce_the_binding_refuses_is_nonce_refused() {
    let k = key();
    for bad in ["short", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh+"] {
        assert_eq!(eat_nonce_for(&k, bad).expect_err(bad).code, "nonce_refused", "{bad}");
    }
}

#[test]
fn an_answer_is_read_by_its_status() {
    let token = "a.b.c";
    let ok = format!("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}", serde_json::json!({"attestation_jwt": token, "nonce": NONCE}));
    assert_eq!(read_answer(ok.as_bytes(), NONCE), Ok(token.to_owned()));
    assert_eq!(read_answer(ok.as_bytes(), "another").expect_err("nonce").code, "agent_unavailable");
    let refused = b"HTTP/1.1 403 Forbidden\r\n\r\n{}";
    assert_eq!(read_answer(refused, NONCE), Err(error::ATTESTATION_NOT_PASSED));
    assert_eq!(read_answer(b"HTTP/1.1 504 Gateway Timeout\r\n\r\n{}", NONCE), Err(error::AGENT_TIMEOUT));
    for raw in [&b"HTTP/1.1 502 Bad Gateway\r\n\r\n{}"[..], b"HTTP/1.1 422 X\r\n\r\n{}", b"no head", b"SPDY 200\r\n\r\n{}", b"HTTP/1.1 200 OK\r\n\r\nnot json"] {
        assert_eq!(read_answer(raw, NONCE).expect_err("refused").code, "agent_unavailable", "{}", String::from_utf8_lossy(raw));
    }
    let empty = format!("HTTP/1.1 200 OK\r\n\r\n{}", serde_json::json!({"attestation_jwt": "", "nonce": NONCE}));
    assert_eq!(read_answer(empty.as_bytes(), NONCE).expect_err("empty").code, "agent_unavailable");
}

#[tokio::test]
async fn the_socket_is_asked_for_the_nonce_and_its_token_returned() {
    let agent = FakeAgent::start(AgentMode::Pass);
    let token = ask_agent(&agent.path, NONCE).await.expect("a token");
    assert_eq!(token, crate::testkit::fake_token(NONCE));
    assert_eq!(*agent.asked.lock().expect("asked"), vec![NONCE.to_owned()]);
}

#[tokio::test]
async fn each_answer_of_the_socket_has_its_refusal() {
    let agent = FakeAgent::start(AgentMode::NotPassed);
    assert_eq!(ask_agent(&agent.path, NONCE).await, Err(error::ATTESTATION_NOT_PASSED));
    for mode in [AgentMode::WrongNonce, AgentMode::Garbage, AgentMode::Unavailable] {
        *agent.mode.lock().expect("mode") = mode;
        assert_eq!(ask_agent(&agent.path, NONCE).await.expect_err("refused").code, "agent_unavailable", "{mode:?}");
    }
}

#[tokio::test]
async fn no_socket_is_agent_unavailable() {
    let path = crate::testkit::temp_socket_path();
    assert_eq!(ask_agent(&path, NONCE).await.expect_err("refused").code, "agent_unavailable");
}

#[tokio::test(start_paused = true)]
async fn a_silent_agent_is_agent_timeout_after_70_s() {
    let agent = FakeAgent::start(AgentMode::Hang);
    let started = Instant::now();
    assert_eq!(ask_agent(&agent.path, NONCE).await, Err(error::AGENT_TIMEOUT));
    assert!(started.elapsed() >= SOCKET_TIMEOUT);
}

#[tokio::test]
async fn an_answer_over_256_kib_is_refused() {
    let path = crate::testkit::temp_socket_path();
    let listener = tokio::net::UnixListener::bind(&path).expect("bind");
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.expect("accept");
        let mut buf = [0u8; 512];
        let _ = s.read(&mut buf).await;
        let big = vec![b'x'; MAX_ANSWER_BYTES + 10];
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
        let _ = s.write_all(&big).await;
    });
    let err = ask_agent(&path, NONCE).await.expect_err("refused");
    assert_eq!(err.code, "agent_unavailable");
    assert!(err.message.contains("256 KiB"), "{}", err.message);
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn the_queue_refuses_beyond_its_bound_and_frees_a_place_on_drop() {
    let q = AttestQueue::with(Duration::ZERO, 2);
    let a = q.join().expect("a");
    let b = q.join().expect("b");
    let refused = q.join().err().expect("busy");
    assert_eq!((refused.status, refused.code), (429, "busy"));
    assert!(refused.retry_after.is_some());
    drop(a);
    let _c = q.join().expect("a place freed");
    drop(b);
}

#[tokio::test(start_paused = true)]
async fn two_attestations_start_an_interval_apart_and_never_together() {
    let q = std::sync::Arc::new(AttestQueue::with(Duration::from_secs(2), 11));
    let running = std::sync::Arc::new(AtomicUsize::new(0));
    let starts = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut tasks = Vec::new();
    for _ in 0..3 {
        let (q, running, starts) = (q.clone(), running.clone(), starts.clone());
        tasks.push(tokio::spawn(async move {
            let place = q.join().expect("place");
            q.run(&place, async {
                assert_eq!(running.fetch_add(1, Ordering::SeqCst), 0, "two at once");
                starts.lock().expect("starts").push(Instant::now());
                tokio::time::sleep(Duration::from_millis(500)).await;
                running.fetch_sub(1, Ordering::SeqCst);
            })
            .await;
        }));
    }
    for t in tasks {
        t.await.expect("task");
    }
    let starts = starts.lock().expect("starts");
    assert_eq!(starts.len(), 3);
    for pair in starts.windows(2) {
        assert!(pair[1].duration_since(pair[0]) >= Duration::from_secs(2), "{:?}", pair[1].duration_since(pair[0]));
    }
}

#[test]
fn the_production_queue_holds_one_running_and_ten_waiting() {
    let q = AttestQueue::new();
    let places: Vec<_> = (0..11).map(|_| q.join().expect("a place")).collect();
    assert_eq!(q.join().err().map(|r| r.code), Some("busy"));
    drop(places);
    assert_eq!((INTERVAL, QUEUE_MAX), (Duration::from_secs(2), 11));
}

#[tokio::test(start_paused = true)]
async fn three_per_address_per_minute_then_rate_limited() {
    let limit = RateLimit::new();
    let a: IpAddr = "203.0.113.5".parse().expect("ip");
    let b: IpAddr = "203.0.113.6".parse().expect("ip");
    for _ in 0..3 {
        limit.admit(a).expect("admitted");
    }
    let refused = limit.admit(a).expect_err("the fourth");
    assert_eq!((refused.status, refused.code), (429, "rate_limited"));
    assert_eq!(refused.retry_after, Some(60));
    limit.admit(b).expect("another address");
    tokio::time::advance(Duration::from_secs(59)).await;
    assert_eq!(limit.admit(a).expect_err("still").retry_after, Some(1));
    tokio::time::advance(Duration::from_secs(1)).await;
    limit.admit(a).expect("the window passed");
}

/// S-LOW1212 (F-ab98fd1770 of the audit of 2026-12-12): the addresses of
/// one IPv6 /64 share one bound, an IPv4-mapped address is its IPv4 one, and
/// another /64 has its own.
#[tokio::test(start_paused = true)]
async fn one_ipv6_slash_64_is_one_address() {
    let limit = RateLimit::new();
    for host in ["2001:db8:1:2::1", "2001:db8:1:2::2", "2001:db8:1:2:ffff:ffff:ffff:ffff"] {
        limit.admit(host.parse().expect("ip")).expect("within the /64's three");
    }
    let refused = limit.admit("2001:db8:1:2:abcd::9".parse().expect("ip")).expect_err("the /64's fourth");
    assert_eq!((refused.status, refused.code), (429, "rate_limited"));
    limit.admit("2001:db8:1:3::1".parse().expect("ip")).expect("another /64");
    let v4: IpAddr = "203.0.113.9".parse().expect("ip");
    for _ in 0..3 {
        limit.admit(v4).expect("admitted");
    }
    limit.admit("::ffff:203.0.113.9".parse().expect("ip")).expect_err("the mapped address is the IPv4 one");
    assert_eq!(bound_key("2001:db8:1:2:3:4:5:6".parse().expect("ip")), "2001:db8:1:2::".parse::<IpAddr>().expect("ip"));
}

/// S-LOW1212: the addresses remembered never pass their bound, the one used
/// longest ago forgotten when every window is fresh.
#[tokio::test(start_paused = true)]
async fn the_addresses_remembered_never_pass_their_bound() {
    let limit = RateLimit::with_addresses(3, Duration::from_secs(60), 4);
    for i in 1..=10_u8 {
        limit.admit(IpAddr::from([198, 51, 100, i])).expect("a new address");
        tokio::time::advance(Duration::from_millis(10)).await;
    }
    let seen = limit.seen.lock().expect("lock");
    assert_eq!(seen.len(), 4);
    assert!(seen.contains_key(&IpAddr::from([198, 51, 100, 10])), "the newest kept");
    assert!(!seen.contains_key(&IpAddr::from([198, 51, 100, 1])), "the oldest forgotten");
    drop(seen);
}

#[test]
fn the_address_is_the_peers_unless_a_trusted_proxy_forwards() {
    let peer: SocketAddr = "10.42.0.9:5555".parse().expect("peer");
    let mut headers = HeaderMap::new();
    headers.append("x-forwarded-for", "198.51.100.1, 203.0.113.7".parse().expect("header"));
    assert_eq!(client_address(peer, &headers, &[]), peer.ip(), "nobody trusted");
    let ingress = [Cidr::parse("10.42.0.0/16").expect("cidr")];
    assert_eq!(client_address(peer, &headers, &ingress), "203.0.113.7".parse::<IpAddr>().expect("ip"), "the last entry");
    let other_peer: SocketAddr = "192.0.2.1:1".parse().expect("peer");
    assert_eq!(client_address(other_peer, &headers, &ingress), other_peer.ip(), "an untrusted peer's header ignored");
    let mut garbage = HeaderMap::new();
    garbage.append("x-forwarded-for", "not-an-ip".parse().expect("header"));
    assert_eq!(client_address(peer, &garbage, &ingress), peer.ip());
}
