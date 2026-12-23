//! K8S-10: the WireGuard admission socket, against fakes of the control
//! plane (K8S-ENG-04) and peer EATs signed here as api-gw signs results
//! (ES256), the signer evidence checked by composition: `occam_verify`'s
//! own `check_report_against_key` on a report built to bind the test key,
//! since no real report was ever requested over a key.

use super::*;
use occam_verify::signer_evidence::{self, Jwk, SnpReport, TcbFloor, TcbLevel};
use p256::elliptic_curve::sec1::ToSec1Point as _;
use p256::pkcs8::EncodePrivateKey as _;

const CP: &str = "https://cp.test.invalid";
const ISSUER: &str = "https://cp.test.invalid/api";
const TENANT: &str = "0b1c2d3e-4f50-4617-8293-a4b5c6d7e8f9";
const ENCLAVE: &str = "3f2a9c14-7b58-4e21-9f0d-6c8b1a2d4e59";
const JTI: &str = "9c1d7e40-2b83-4a6f-8e15-0d3c7f9a5b21";
const DP: [u8; 48] = [0xD1; 48];
const PEER: [u8; 48] = [0xA7; 48];
const FIXTURE: &str = include_str!("../../tests/fixtures/k8s_wg_socket.json");
const BINDING: &str = include_str!("../../../../control-plane/shared/tests/fixtures/k8s_binding.json");

fn fixture() -> serde_json::Value {
    serde_json::from_str(FIXTURE).expect("the socket fixture is JSON")
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

/// The first `wg_peer_nonce` vector of `k8s_binding.json` and the CA whose
/// cluster id it names: (CA DER, node name, key, `eat_nonce`).
fn binding_vector() -> (Vec<u8>, String, [u8; 32], String) {
    let b: serde_json::Value = serde_json::from_str(BINDING).expect("JSON");
    let wg = &b["wg_peer_nonce"][0];
    let cluster = wg["cluster_id"].as_str().expect("a cluster id");
    let ca = b["cluster_id"]
        .as_array()
        .expect("cluster ids")
        .iter()
        .find(|c| c["cluster_id"] == cluster)
        .expect("the CA of that cluster id");
    let key: [u8; 32] = unhex(wg["wg_public_key"].as_str().expect("a key")).try_into().expect("32 bytes");
    (
        unhex(ca["ca_der"].as_str().expect("a DER")),
        wg["node_name"].as_str().expect("a name").to_owned(),
        key,
        wg["eat_nonce"].as_str().expect("an eat_nonce").to_owned(),
    )
}

fn signing_key() -> p256::SecretKey {
    p256::SecretKey::from_bytes(&[0x42u8; 32].into()).expect("a P-256 scalar")
}

fn jwk() -> Jwk {
    let point = signing_key().public_key().to_sec1_point(false);
    let bytes = point.as_bytes();
    Jwk {
        kty: "EC".to_owned(),
        crv: "P-256".to_owned(),
        x: occam_shared::crypto::base64url_encode(&bytes[1..33]),
        y: occam_shared::crypto::base64url_encode(&bytes[33..65]),
        kid: None,
    }
}

fn kid() -> String {
    signer_evidence::jwk_thumbprint(&jwk()).expect("a thumbprint")
}

/// The fake control plane's signer evidence: the key and the measurement
/// the composed check builds its report from.
fn evidence(measurement: [u8; 48]) -> Fetched {
    let mut j = serde_json::to_value(jwk()).expect("JSON");
    j["kid"] = serde_json::json!(kid());
    Fetched::Body(
        serde_json::json!({ "jwk": j, "kid": kid(), "measurement": hex(&measurement) })
            .to_string()
            .into_bytes(),
    )
}

thread_local! {
    /// The time the last composed check was handed (S-RELDPTCB): each test
    /// runs its verifier on its own thread (`#[tokio::test]`'s runtime).
    static CHECKED_AT: std::cell::Cell<Option<std::time::SystemTime>> = const { std::cell::Cell::new(None) };
}

/// The decision plane's levels in the composed report: 0,0,1,71 FMC 0 in
/// the Turin layout, its VCEK's the same (the live Turin vector's).
const TURIN_71: [u8; 8] = [0, 0, 0, 1, 0, 0, 0, 71];

/// `occam_verify`'s rules after the AMD signature, on a report that binds
/// the evidence's key under its measurement, at the levels of the live
/// Turin vector, under the floor the verifier hands it (S-RELDPTCB).
fn composed(
    evidence: &[u8],
    trusted: &[[u8; 48]],
    expected: Option<&str>,
    floor: Option<TcbFloor>,
    now: std::time::SystemTime,
) -> Result<SignerKey, EvidenceError> {
    CHECKED_AT.with(|c| c.set(Some(now)));
    let doc: serde_json::Value =
        serde_json::from_slice(evidence).map_err(|e| EvidenceError::Malformed(e.to_string()))?;
    let jwk: Jwk = serde_json::from_value(doc["jwk"].clone()).map_err(|e| EvidenceError::Malformed(e.to_string()))?;
    let measurement = lower_hex::<48>(doc["measurement"].as_str().unwrap_or_default())
        .ok_or_else(|| EvidenceError::Malformed("no measurement".to_owned()))?;
    let report = SnpReport {
        version: 5,
        policy: 0x3_0000,
        measurement,
        report_data: signer_evidence::binding_for_jwk(&jwk)?,
        reported_tcb: TURIN_71,
        chip_id: [0; 64],
        product: "Turin",
        current_tcb: TURIN_71,
        committed_tcb: TURIN_71,
        launch_tcb: TURIN_71,
        cpuid: (0x1A, 0x02),
        vcek_tcb: Some(TcbLevel { fmc: Some(0), bl: 0, tee: 0, snp: 1, ucode: 71 }),
    };
    signer_evidence::check_report_against_key(&report, &jwk, doc["kid"].as_str(), trusted, expected, floor)
}

fn discovery(change: impl FnOnce(&mut serde_json::Value)) -> Fetched {
    let mut d = serde_json::json!({
        "issuer": ISSUER,
        "audience": [ISSUER],
        "result_signer": "tee",
        "signer_evidence_by_kid_uri": format!("{ISSUER}/.well-known/signer-evidence?kid={{kid}}"),
        "revocation_uri": format!("{ISSUER}/.well-known/revocations/{{jti}}"),
    });
    change(&mut d);
    Fetched::Body(d.to_string().into_bytes())
}

/// How the fake answers a revocation lookup.
#[derive(Clone)]
enum Rev {
    NotListed,
    Revoked,
    Answer(Fetched),
}

struct Fake {
    discovery: Fetched,
    evidence: Fetched,
    revocation: Rev,
    asked: Mutex<Vec<String>>,
    /// When set, the evidence answer from then on (a guest stopped).
    evidence_now: Mutex<Option<Fetched>>,
    /// When set, the revocation answer from then on.
    revocation_now: Mutex<Option<Rev>>,
}

impl Fake {
    fn new() -> Self {
        Self {
            discovery: discovery(|_| {}),
            evidence: evidence(DP),
            revocation: Rev::NotListed,
            asked: Mutex::new(Vec::new()),
            evidence_now: Mutex::new(None),
            revocation_now: Mutex::new(None),
        }
    }

    fn asked(&self, prefix: &str) -> Vec<String> {
        self.asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|u| u.starts_with(prefix))
            .cloned()
            .collect()
    }
}

#[async_trait::async_trait]
impl PeerFetch for Fake {
    async fn discovery(&self) -> Fetched {
        self.asked.lock().unwrap_or_else(PoisonError::into_inner).push("discovery".to_owned());
        self.discovery.clone()
    }
    async fn evidence(&self, url: &str) -> Fetched {
        self.asked.lock().unwrap_or_else(PoisonError::into_inner).push(format!("evidence {url}"));
        let now = self.evidence_now.lock().unwrap_or_else(PoisonError::into_inner).clone();
        now.unwrap_or_else(|| self.evidence.clone())
    }
    async fn revocation(&self, url: &str) -> Fetched {
        self.asked.lock().unwrap_or_else(PoisonError::into_inner).push(format!("revocation {url}"));
        let jti = url.rsplit('/').next().unwrap_or_default();
        let body = |status: &str, revoked: bool| {
            let mut b = serde_json::json!({ "status": status, "revoked": revoked, "jti": jti });
            if revoked {
                b["revoked_at"] = serde_json::json!("2026-10-17T00:00:00Z");
                b["reason"] = serde_json::json!("enclave revoked");
            }
            Fetched::Body(b.to_string().into_bytes())
        };
        let now = self.revocation_now.lock().unwrap_or_else(PoisonError::into_inner).clone();
        match now.as_ref().unwrap_or(&self.revocation) {
            Rev::NotListed => body("not_listed", false),
            Rev::Revoked => body("revoked", true),
            Rev::Answer(f) => f.clone(),
        }
    }
}

fn config(tenant: Option<&str>) -> AgentConfig {
    let mut c = crate::test_http::agent_config(CP);
    c.tenant_id = tenant.map(|t| t.parse().expect("a UUID"));
    c.node_id = "occam-node-self".to_owned();
    c
}

fn verifier(fake: Fake) -> (PeerVerifier, Arc<Fake>) {
    verifier_for(fake, Some(TENANT))
}

fn verifier_for(fake: Fake, tenant: Option<&str>) -> (PeerVerifier, Arc<Fake>) {
    verifier_with(fake, &config(tenant))
}

fn verifier_with(fake: Fake, config: &AgentConfig) -> (PeerVerifier, Arc<Fake>) {
    let fake = Arc::new(fake);
    let fetch: Arc<dyn PeerFetch> = Arc::clone(&fake) as Arc<dyn PeerFetch>;
    (PeerVerifier::with(config, fetch, composed), fake)
}

/// A peer's EAT for `nonce`, as api-gw writes a result, `change`d.
fn eat(nonce: &str, change: impl FnOnce(&mut serde_json::Value, &mut Option<String>)) -> String {
    let now = chrono::Utc::now().timestamp();
    let mut claims = serde_json::json!({
        "iss": ISSUER,
        "aud": [ISSUER],
        "sub": ENCLAVE,
        "jti": JTI,
        "iat": now,
        "exp": now + 3600,
        "eat_profile": format!("{ISSUER}/eat/profile/v2"),
        "ueid": "013f2a9c147b584e219f0d6c8b1a2d4e59",
        "eat_nonce": nonce,
        "eat_nonce_bound": true,
        "policy_result": "pass",
        "tee_type": "SEV_SNP",
        "tenant_id": TENANT,
        "cpu_claims": { "tee": "SEV_SNP", "measurement": hex(&PEER) },
    });
    let mut header_kid = Some(kid());
    change(&mut claims, &mut header_kid);
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    header.kid = header_kid;
    let pkcs8 = signing_key().to_pkcs8_der().expect("PKCS#8");
    jsonwebtoken::encode(&header, &claims, &jsonwebtoken::EncodingKey::from_ec_der(pkcs8.as_bytes())).expect("signs")
}

/// A request for the binding vector's peer carrying `token`.
fn request(token: String) -> VerifyRequest {
    let (ca_der, node_name, public_key, _) = binding_vector();
    VerifyRequest {
        ca_der,
        node_name,
        public_key,
        eat: token,
        decision_plane: vec![DP],
        peers: vec![PEER],
    }
}

fn good_eat(change: impl FnOnce(&mut serde_json::Value, &mut Option<String>)) -> String {
    let (_, _, _, nonce) = binding_vector();
    eat(&nonce, change)
}

fn code_of(v: &Verdict) -> &str {
    match v {
        Verdict::Admitted(_) => "admitted",
        Verdict::Refused { code, .. } => code,
        Verdict::Unavailable(_) => code::UNAVAILABLE,
    }
}

/// An issuer that records the nonce it was asked for and returns a token
/// whose payload carries `iat` and `exp`.
struct Recording(Mutex<Vec<String>>);

#[async_trait::async_trait]
impl ResultIssuer for Recording {
    async fn issue(&self, nonce: &str) -> Result<crate::workload_socket::Issued, Refusal> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).push(nonce.to_owned());
        let payload = occam_shared::crypto::base64url_encode(
            serde_json::json!({ "iat": 1_790_000_000, "exp": 1_790_003_600, "eat_nonce": nonce })
                .to_string()
                .as_bytes(),
        );
        Ok(crate::workload_socket::Issued {
            jwt: format!("eyJhbGciOiJFUzI1NiJ9.{payload}.c2ln"),
            attestation_id: Uuid::nil(),
            tcb_status: "UpToDate".to_owned(),
        })
    }
}

fn post(target: &str, body: &str) -> Vec<u8> {
    format!(
        "POST {target} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn status(p: &Parsed) -> u16 {
    match p {
        Parsed::Refused { status, .. } => *status,
        Parsed::Attest(_) | Parsed::VerifyPeer(_) => 200,
        Parsed::Incomplete => 0,
    }
}

#[tokio::test]
async fn wg_attest_binds_the_agent_s_own_node_name() {
    let (ca, node, key, eat_nonce) = binding_vector();
    let body = serde_json::json!({
        "ca_der": occam_shared::crypto::base64url_encode(&ca),
        "public_key": hex(&key),
    })
    .to_string();
    let Parsed::Attest(req) = parse_request(&post(ATTEST_PATH, &body)) else {
        panic!("a /wg-attest request");
    };
    assert_eq!((req.ca_der.as_slice(), req.public_key), (ca.as_slice(), key));
    // No node name in the body: the agent binds its own.
    let with_name = serde_json::json!({
        "ca_der": occam_shared::crypto::base64url_encode(&ca),
        "public_key": hex(&key),
        "node_name": "someone-else",
    })
    .to_string();
    assert_eq!(status(&parse_request(&post(ATTEST_PATH, &with_name))), 400);

    let issuer = Recording(Mutex::new(Vec::new()));
    let (code, answer) = attest(&issuer, &node, &req).await;
    assert_eq!(code, 200, "{answer}");
    let asked = issuer.0.lock().unwrap_or_else(PoisonError::into_inner).clone();
    assert_eq!(asked, std::slice::from_ref(&eat_nonce), "the issuer was asked the vector's eat_nonce");
    assert_eq!(answer["node_name"], node);
    assert_eq!(answer["nonce"], eat_nonce);
    assert_eq!((answer["iat"].as_i64(), answer["exp"].as_i64()), (Some(1_790_000_000), Some(1_790_003_600)));

    // Through the socket's handler: the node name bound is the one handed to
    // it, the agent's OCCAM_NODE_ID, whatever the caller is.
    let (mut client, server) = tokio::net::UnixStream::pair().expect("a socket pair");
    let (verifier, _) = verifier(Fake::new());
    let issuer2 = Recording(Mutex::new(Vec::new()));
    let raw = post(ATTEST_PATH, &body);
    let handler = async {
        handle(server, &issuer2, &verifier, "occam-node-self").await;
    };
    let talk = async {
        client.write_all(&raw).await.expect("write");
        let mut out = String::new();
        client.read_to_string(&mut out).await.expect("read");
        out
    };
    let ((), out) = tokio::join!(handler, talk);
    assert!(out.starts_with("HTTP/1.1 200 OK"), "{out}");
    let own = eat_nonce_for(&ca, "occam-node-self", &key);
    assert_eq!(issuer2.0.lock().unwrap_or_else(PoisonError::into_inner).clone(), [own]);
}

fn eat_nonce_for(ca: &[u8], node: &str, key: &[u8; 32]) -> String {
    eat_nonce(ca, node, key).expect("a nonce")
}

#[test]
fn the_routes_and_bounds() {
    let (ca, _, key, _) = binding_vector();
    let ca64 = occam_shared::crypto::base64url_encode(&ca);
    let attest_body = |ca: &str, key: &str| serde_json::json!({ "ca_der": ca, "public_key": key }).to_string();
    let verify_body = |dp: Vec<String>, peers: Vec<String>, eat: &str| {
        serde_json::json!({
            "ca_der": ca64, "node_name": "n", "public_key": hex(&key),
            "eat": eat, "decision_plane": dp, "peers": peers,
        })
        .to_string()
    };
    let m = |b: u8| hex(&[b; 48]);
    let cases: Vec<(Vec<u8>, u16, &str)> = vec![
        (post(ATTEST_PATH, &attest_body(&ca64, &hex(&key))), 200, "a well-formed /wg-attest"),
        (post(ATTEST_PATH, &"x".repeat(MAX_ATTEST_BODY + 1)), 413, "a /wg-attest over 4 KiB"),
        (post(VERIFY_PATH, &"x".repeat(MAX_VERIFY_BODY + 1)), 413, "a /wg-verify-peer over 32 KiB"),
        (post(ATTEST_PATH, &attest_body(&ca64, &hex(&key).to_uppercase())), 422, "an upper-case key"),
        (post(ATTEST_PATH, &attest_body(&ca64, &"0".repeat(64))), 422, "the zero key"),
        (post(ATTEST_PATH, &attest_body(&ca64, &hex(&key)[..62])), 422, "a short key"),
        (post(ATTEST_PATH, &attest_body("", &hex(&key))), 422, "an empty CA"),
        (
            post(
                VERIFY_PATH,
                &serde_json::json!({
                    "ca_der": occam_shared::crypto::base64url_encode(&[0x30; 4097]), "node_name": "n",
                    "public_key": hex(&key), "eat": "e", "decision_plane": [m(1)], "peers": [m(2)],
                })
                .to_string(),
            ),
            422,
            "a CA over 4096 bytes",
        ),
        (
            post(ATTEST_PATH, &attest_body(&occam_shared::crypto::base64url_encode(&[0x31, 0x00]), &hex(&key))),
            422,
            "a CA that is no SEQUENCE",
        ),
        (post(ATTEST_PATH, &attest_body("not base64url!", &hex(&key))), 422, "a CA not base64url"),
        (post(VERIFY_PATH, &verify_body(vec![m(1)], vec![m(2)], "e.y.s")), 200, "a well-formed /wg-verify-peer"),
        (post(VERIFY_PATH, &verify_body(vec![], vec![m(2)], "e")), 422, "no decision plane"),
        (post(VERIFY_PATH, &verify_body((1..=9).map(m).collect(), vec![m(2)], "e")), 422, "nine decision planes"),
        (post(VERIFY_PATH, &verify_body(vec![m(1)], vec![], "e")), 422, "no peer"),
        (post(VERIFY_PATH, &verify_body(vec![m(1)], (1..=17).map(m).collect(), "e")), 422, "seventeen peers"),
        (post(VERIFY_PATH, &verify_body(vec![m(1), m(1)], vec![m(2)], "e")), 422, "a decision plane twice"),
        (post(VERIFY_PATH, &verify_body(vec![m(1)], vec![m(2), m(2)], "e")), 422, "a peer twice"),
        (post(VERIFY_PATH, &verify_body(vec![hex(&[1; 32])], vec![m(2)], "e")), 422, "a 64-character measurement"),
        (post(VERIFY_PATH, &verify_body(vec![m(1)], vec![m(2)], "")), 422, "an empty EAT"),
        (
            post(VERIFY_PATH, &verify_body(vec![m(1)], vec![m(2)], &"e".repeat(MAX_EAT_BYTES + 1))),
            422,
            "an EAT over 8 KiB",
        ),
        (post("/attest", "{}"), 404, "another route"),
        (b"GET /wg-attest HTTP/1.1\r\nContent-Length: 0\r\n\r\n".to_vec(), 405, "a GET"),
    ];
    for (raw, want, what) in cases {
        assert_eq!(status(&parse_request(&raw)), want, "{what}");
    }
    let mut after = post(ATTEST_PATH, &attest_body(&ca64, &hex(&key)));
    after.extend_from_slice(b"GET");
    assert_eq!(status(&parse_request(&after)), 400, "bytes after the body");
    // The /wg-attest bound is 4 KiB, not /wg-verify-peer's 32 KiB.
    let padded = format!("{}{}", attest_body(&ca64, &hex(&key)), " ".repeat(MAX_ATTEST_BODY));
    assert_eq!(status(&parse_request(&post(ATTEST_PATH, &padded))), 413);
}

#[tokio::test]
async fn a_peer_is_admitted_only_when_every_rule_holds() {
    for tee in ["SEV_SNP", "TDX"] {
        let (v, _) = verifier(Fake::new());
        let token = good_eat(|c, _| {
            c["tee_type"] = serde_json::json!(tee);
            c["cpu_claims"]["tee"] = serde_json::json!(tee);
        });
        match v.verify(&request(token)).await {
            Verdict::Admitted(a) => {
                assert_eq!(a.jti, JTI);
                assert_eq!(a.enclave_id, ENCLAVE);
                assert_eq!(a.measurement, hex(&PEER));
                assert_eq!(a.tee_type, tee);
                assert_eq!(a.kid, kid());
                assert!(a.exp > chrono::Utc::now().timestamp());
            }
            other => panic!("{tee}: {other:?}"),
        }
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one case per refusal code, in the order checked")]
async fn each_refusal_has_its_code() {
    async fn verdict(fake: Fake, req: VerifyRequest) -> Verdict {
        verifier(fake).0.verify(&req).await
    }
    let says = |v: &Verdict, want: &str, what: &str| assert_eq!(code_of(v), want, "{what}: {v:?}");
    let (ca, node, key, _) = binding_vector();

    // The nonce: another name, another key, another CA than the EAT's.
    let mut r = request(good_eat(|_, _| {}));
    r.node_name = format!("{node}-other");
    says(&verdict(Fake::new(), r).await, code::NONCE_MISMATCH, "another name");
    let mut r = request(good_eat(|_, _| {}));
    r.public_key = [0x5A; 32];
    says(&verdict(Fake::new(), r).await, code::NONCE_MISMATCH, "another key");
    let mut r = request(good_eat(|_, _| {}));
    let mut other_ca = ca.clone();
    other_ca.push(0);
    r.ca_der = other_ca;
    says(&verdict(Fake::new(), r).await, code::NONCE_MISMATCH, "another CA");
    // The nonce of this peer and key, which its TEE did not sign.
    let r = request(good_eat(|c, _| {
        c.as_object_mut().expect("claims").remove("eat_nonce_bound");
    }));
    says(&verdict(Fake::new(), r).await, code::NONCE_NOT_BOUND, "a nonce the hardware did not sign");
    let r = request(good_eat(|c, _| c["eat_nonce_bound"] = serde_json::json!(false)));
    says(&verdict(Fake::new(), r).await, code::NONCE_NOT_BOUND, "a nonce said not bound");
    let mut r = request(good_eat(|_, _| {}));
    r.node_name = String::new();
    says(&verdict(Fake::new(), r).await, "node_name_empty", "an empty name");

    says(
        &verdict(Fake::new(), request(good_eat(|_, k| *k = None))).await,
        code::NO_KID,
        "no kid",
    );
    let mut f = Fake::new();
    f.evidence = Fetched::NotFound;
    says(&verdict(f, request(good_eat(|_, _| {}))).await, code::UNKNOWN_KID, "evidence 404");
    let mut r = request(good_eat(|_, _| {}));
    r.decision_plane = vec![[0x0D; 48]];
    says(&verdict(Fake::new(), r).await, code::EVIDENCE_REFUSED, "a decision plane not pinned");
    let mut f = Fake::new();
    f.discovery = discovery(|d| d["result_signer"] = serde_json::json!("okms"));
    says(&verdict(f, request(good_eat(|_, _| {}))).await, code::SIGNER_NOT_TEE, "okms");
    let mut f = Fake::new();
    f.discovery = discovery(|d| {
        d["signer_evidence_by_kid_uri"] = serde_json::json!("https://elsewhere.test.invalid/e?kid={kid}");
    });
    says(&verdict(f, request(good_eat(|_, _| {}))).await, code::BAD_DISCOVERY, "evidence elsewhere");
    let mut f = Fake::new();
    f.discovery = discovery(|d| {
        d["revocation_uri"] = serde_json::json!("https://elsewhere.test.invalid/r/{jti}");
    });
    says(&verdict(f, request(good_eat(|_, _| {}))).await, code::BAD_DISCOVERY, "revocation elsewhere");
    let mut f = Fake::new();
    f.discovery = discovery(|d| d["audience"] = serde_json::json!([]));
    says(&verdict(f, request(good_eat(|_, _| {}))).await, code::BAD_DISCOVERY, "no audience");
    for (what, change) in [
        ("expired", Box::new(|c: &mut serde_json::Value| c["exp"] = serde_json::json!(1_000_000_000)) as Box<dyn Fn(&mut serde_json::Value)>),
        ("another issuer", Box::new(|c: &mut serde_json::Value| c["iss"] = serde_json::json!("https://other.test.invalid/api"))),
        ("another audience", Box::new(|c: &mut serde_json::Value| c["aud"] = serde_json::json!(["https://other.test.invalid"]))),
    ] {
        says(
            &verdict(Fake::new(), request(good_eat(|c, _| change(c)))).await,
            code::TOKEN_REFUSED,
            what,
        );
    }
    says(
        &verdict(Fake::new(), request(good_eat(|c, _| c["policy_result"] = serde_json::json!("fail")))).await,
        code::POLICY_FAILED,
        "a failed appraisal",
    );
    says(
        &verdict(
            Fake::new(),
            request(good_eat(|c, _| c["tee_type"] = serde_json::json!("SEV_SNP_WITH_NVIDIA_GPU"))),
        )
        .await,
        code::TEE_TYPE_REFUSED,
        "a composite type",
    );
    says(
        &verdict(
            Fake::new(),
            request(good_eat(|c, _| c["tenant_id"] = serde_json::json!("00000000-0000-4000-8000-000000000001"))),
        )
        .await,
        code::TENANT_MISMATCH,
        "another tenant",
    );
    says(
        &verifier_for(Fake::new(), None).0.verify(&request(good_eat(|_, _| {}))).await,
        code::NO_TENANT,
        "an agent without a tenant",
    );
    says(
        &verdict(
            Fake::new(),
            request(good_eat(|c, _| c["cpu_claims"]["measurement"] = serde_json::json!(hex(&[0xEE; 48])))),
        )
        .await,
        code::MEASUREMENT_REFUSED,
        "a measurement no peer has",
    );
    says(
        &verdict(Fake::new(), request(good_eat(|c, _| c["cpu_claims"] = serde_json::json!({})))).await,
        code::MEASUREMENT_REFUSED,
        "no measurement",
    );
    let mut f = Fake::new();
    f.revocation = Rev::Revoked;
    says(&verdict(f, request(good_eat(|_, _| {}))).await, code::REVOKED, "revoked");
    let _ = key;
}

#[tokio::test]
async fn the_revocation_is_asked_for_this_token_s_jti_without_cache() {
    let (v, fake) = verifier(Fake::new());
    let token = good_eat(|_, _| {});
    for _ in 0..2 {
        assert!(matches!(v.verify(&request(token.clone())).await, Verdict::Admitted(_)));
    }
    let asked = fake.asked("revocation ");
    assert_eq!(
        asked,
        vec![format!("revocation {ISSUER}/.well-known/revocations/{JTI}"); 2],
        "one lookup of this jti per verification"
    );
    let other = "11111111-2222-4333-8444-555555555555";
    assert!(matches!(
        v.verify(&request(good_eat(|c, _| c["jti"] = serde_json::json!(other)))).await,
        Verdict::Admitted(_)
    ));
    assert!(fake.asked("revocation ").last().is_some_and(|u| u.ends_with(other)));
}

#[tokio::test]
async fn the_control_plane_unreachable_is_503_unavailable() {
    let down = || Fetched::Unavailable("GET answered 502".to_owned());
    let mut cases: Vec<(&str, Fake)> = Vec::new();
    let mut f = Fake::new();
    f.discovery = down();
    cases.push(("discovery 5xx", f));
    let mut f = Fake::new();
    f.discovery = Fetched::NotFound;
    cases.push(("discovery 404", f));
    let mut f = Fake::new();
    f.evidence = down();
    cases.push(("evidence 5xx", f));
    let mut f = Fake::new();
    f.revocation = Rev::Answer(down());
    cases.push(("revocation 503", f));
    let mut f = Fake::new();
    f.revocation = Rev::Answer(Fetched::NotFound);
    cases.push(("revocation 404", f));
    let mut f = Fake::new();
    f.revocation = Rev::Answer(Fetched::Body(b"{\"status\":\"not_listed\"}".to_vec()));
    cases.push(("revocation unreadable", f));
    let mut f = Fake::new();
    f.revocation = Rev::Answer(Fetched::Body(
        serde_json::json!({ "status": "not_listed", "revoked": false, "jti": "11111111-2222-4333-8444-555555555555" })
            .to_string()
            .into_bytes(),
    ));
    cases.push(("revocation about another jti", f));
    for (what, fake) in cases {
        let v = verifier(fake).0.verify(&request(good_eat(|_, _| {}))).await;
        assert!(matches!(v, Verdict::Unavailable(_)), "{what}: {v:?}");
        let (status, body) = verdict_body(&v);
        assert_eq!(status, 503, "{what}");
        assert_eq!(body["admitted"], false, "{what}");
        assert_eq!(body["code"], code::UNAVAILABLE, "{what}");
    }
}

#[tokio::test]
async fn evidence_cache_keeps_positive_verdicts_only() {
    // A refused evidence (the decision plane's measurement not pinned) is
    // asked again at the next verification.
    let (v, fake) = verifier(Fake::new());
    let mut r = request(good_eat(|_, _| {}));
    r.decision_plane = vec![[0x0D; 48]];
    for _ in 0..2 {
        assert_eq!(code_of(&v.verify(&r).await), code::EVIDENCE_REFUSED);
    }
    assert_eq!(fake.asked("evidence ").len(), 2, "a refusal is never cached");

    // An accepted one is kept for the same pinned set, in any order, and
    // asked again for another set.
    let (v, fake) = verifier(Fake::new());
    let token = good_eat(|_, _| {});
    let mut r = request(token.clone());
    r.decision_plane = vec![DP, [0x0D; 48]];
    for _ in 0..2 {
        assert!(matches!(v.verify(&r).await, Verdict::Admitted(_)));
    }
    r.decision_plane = vec![[0x0D; 48], DP];
    assert!(matches!(v.verify(&r).await, Verdict::Admitted(_)));
    assert_eq!(fake.asked("evidence ").len(), 1, "kept for the same set");
    assert!(matches!(v.verify(&request(token)).await, Verdict::Admitted(_)));
    assert_eq!(fake.asked("evidence ").len(), 2, "asked again for another set");
    assert_eq!(
        fake.asked("evidence ")[0],
        format!("evidence {ISSUER}/.well-known/signer-evidence?kid={}", kid()),
        "the kid of the EAT's header"
    );
}

/// K8S-10: an accepted signer evidence is kept `EVIDENCE_TTL` and asked
/// again after it, on tokio's paused clock.
#[tokio::test(start_paused = true)]
async fn evidence_cache_expires_after_its_ttl() {
    let (v, fake) = verifier(Fake::new());
    let r = request(good_eat(|_, _| {}));
    assert!(matches!(v.verify(&r).await, Verdict::Admitted(_)));
    tokio::time::advance(EVIDENCE_TTL.checked_sub(Duration::from_secs(1)).expect("a TTL above 1 s")).await;
    assert!(matches!(v.verify(&r).await, Verdict::Admitted(_)));
    assert_eq!(fake.asked("evidence ").len(), 1, "kept within its TTL");
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(matches!(v.verify(&r).await, Verdict::Admitted(_)));
    assert_eq!(fake.asked("evidence ").len(), 2, "asked again after its TTL");
}

/// K8S-10, D-K-10 (1): a decision-plane guest that stopped (its evidence
/// answered 404 once `SIGNER_LIVENESS_SECS` passed) cuts no peer: the key
/// its evidence vouched for verifies again the EAT admitted under it,
/// revocation asked each time, and nothing else under that kid.
#[tokio::test(start_paused = true)]
async fn a_stopped_guests_key_still_verifies_the_eats_it_admitted() {
    let (v, fake) = verifier(Fake::new());
    let r = request(good_eat(|_, _| {}));
    let Verdict::Admitted(first) = v.verify(&r).await else { panic!("the control was not admitted") };
    let recorded: Vec<i64> = v.evidence.lock().expect("lock").values().filter_map(|s| s.admitted.get(JTI).copied()).collect();
    assert_eq!(recorded, vec![first.exp], "the admission recorded under its key with its EAT's exp");
    tokio::time::advance(EVIDENCE_TTL + Duration::from_secs(1)).await;
    *fake.evidence_now.lock().expect("lock") = Some(Fetched::NotFound);
    let again = v.verify(&r).await;
    assert!(matches!(again, Verdict::Admitted(_)), "an admitted EAT cut by its guest's stop: {again:?}");
    assert_eq!(fake.asked("evidence ").len(), 2, "the evidence asked again after its TTL");
    assert_eq!(fake.asked("revocation ").len(), 2, "the revocation asked at each verification");

    let other = request(good_eat(|c, _| c["jti"] = serde_json::json!("5e0b3a91-7c2d-4f86-a1e9-2b4c6d8f0a13")));
    let refused = v.verify(&other).await;
    assert_eq!(code_of(&refused), code::UNKNOWN_KID, "another EAT under a stopped guest's kid: {refused:?}");

    *fake.revocation_now.lock().expect("lock") = Some(Rev::Revoked);
    let revoked = v.verify(&r).await;
    assert_eq!(code_of(&revoked), code::REVOKED, "a retained key admitted a revoked EAT: {revoked:?}");
}

/// K8S-10: a 404 for a kid this verifier never verified is a refusal, and
/// a retained key whose admitted EATs all expired is forgotten.
#[tokio::test(start_paused = true)]
async fn a_retained_key_goes_with_its_last_admitted_eat() {
    let (v, fake) = verifier(Fake::new());
    let r = request(good_eat(|_, _| {}));
    assert!(matches!(v.verify(&r).await, Verdict::Admitted(_)));
    for signer in v.evidence.lock().expect("lock").values_mut() {
        for exp in signer.admitted.values_mut() {
            *exp = 1_000_000_000;
        }
    }
    tokio::time::advance(EVIDENCE_TTL + Duration::from_secs(1)).await;
    *fake.evidence_now.lock().expect("lock") = Some(Fetched::NotFound);
    let refused = v.verify(&r).await;
    assert_eq!(code_of(&refused), code::UNKNOWN_KID, "a key kept past its admitted EATs: {refused:?}");
    assert!(v.evidence.lock().expect("lock").is_empty(), "the key not forgotten");
}

/// K8S-10: the memory of admissions logged is bounded: at
/// `ADMITTED_LOG_MAX` pairs a new one clears it, a known one does not.
#[tokio::test]
async fn the_admissions_logged_are_bounded() {
    let (v, _) = verifier(Fake::new());
    let r = request(good_eat(|_, _| {}));
    v.admitted.lock().expect("lock").extend((0..ADMITTED_LOG_MAX).map(|i| (format!("n{i}/k"), "j".to_owned())));
    assert!(matches!(v.verify(&r).await, Verdict::Admitted(_)));
    assert_eq!(v.admitted.lock().expect("lock").len(), 1, "cleared at its bound, then this pair");
    assert!(matches!(v.verify(&r).await, Verdict::Admitted(_)));
    assert_eq!(v.admitted.lock().expect("lock").len(), 1);
}

#[test]
fn the_fixture_is_the_wire() {
    let fx = fixture();
    let (ca, node, key, nonce) = binding_vector();
    assert_eq!(fx["node_name"], node, "the fixture is the binding vector's");
    assert_eq!(fx["eat_nonce"], nonce);
    assert_eq!(eat_nonce_for(&ca, &node, &key), nonce);

    let attest_req = fx["wg_attest"]["request"].as_str().expect("a request body");
    assert_eq!(
        parse_request(&post(ATTEST_PATH, attest_req)),
        Parsed::Attest(AttestRequest { ca_der: ca.clone(), public_key: key })
    );
    let response = &fx["wg_attest"]["response"];
    let body: serde_json::Value = serde_json::from_str(response["body"].as_str().expect("a body")).expect("JSON");
    let ours = attested_body(
        body["attestation_jwt"].as_str().expect("a jwt"),
        &nonce,
        &node,
        body["iat"].as_i64().expect("iat"),
        body["exp"].as_i64().expect("exp"),
    );
    assert_eq!(ours.to_string(), response["body"].as_str().expect("a body"));
    assert_eq!(token_times(body["attestation_jwt"].as_str().expect("a jwt")), Some((1_790_000_000, 1_790_003_600)));

    let verify_req = fx["wg_verify_peer"]["request"].as_str().expect("a request body");
    let Parsed::VerifyPeer(req) = parse_request(&post(VERIFY_PATH, verify_req)) else {
        panic!("a /wg-verify-peer request");
    };
    assert_eq!((req.ca_der, req.node_name.as_str(), req.public_key), (ca, node.as_str(), key));
    assert_eq!((req.decision_plane, req.peers), (vec![DP], vec![PEER]));

    for r in fx["wg_verify_peer"]["responses"].as_array().expect("responses") {
        let wire: serde_json::Value = serde_json::from_str(r["body"].as_str().expect("a body")).expect("JSON");
        let verdict = match r["name"].as_str().expect("a name") {
            "admitted" => Verdict::Admitted(Admission {
                jti: wire["jti"].as_str().expect("jti").to_owned(),
                exp: wire["exp"].as_i64().expect("exp"),
                enclave_id: wire["enclave_id"].as_str().expect("enclave").to_owned(),
                measurement: wire["measurement"].as_str().expect("measurement").to_owned(),
                tee_type: wire["tee_type"].as_str().expect("tee").to_owned(),
                kid: wire["kid"].as_str().expect("kid").to_owned(),
            }),
            "refused" => Verdict::Refused {
                code: code::NONCE_MISMATCH,
                reason: "the EAT does not carry the nonce of this node name, WireGuard key and cluster".to_owned(),
            },
            "unavailable" => Verdict::Unavailable(wire["reason"].as_str().expect("reason").to_owned()),
            other => panic!("{other}"),
        };
        let (status, body) = verdict_body(&verdict);
        assert_eq!(u64::from(status), r["status"].as_u64().expect("a status"), "{}", r["name"]);
        assert_eq!(body.to_string(), r["body"].as_str().expect("a body"), "{}", r["name"]);
    }
    let codes: Vec<&str> = fx["refusal_codes"].as_array().expect("codes").iter().filter_map(|c| c.as_str()).collect();
    for c in [
        code::NONCE_MISMATCH,
        code::NONCE_NOT_BOUND,
        code::NO_KID,
        code::UNKNOWN_KID,
        code::EVIDENCE_REFUSED,
        code::SIGNER_NOT_TEE,
        code::BAD_DISCOVERY,
        code::TOKEN_REFUSED,
        code::POLICY_FAILED,
        code::TEE_TYPE_REFUSED,
        code::TENANT_MISMATCH,
        code::NO_TENANT,
        code::MEASUREMENT_REFUSED,
        code::REVOKED,
        k8s_binding::Refusal::NodeNameEmpty.as_str(),
        k8s_binding::Refusal::TooLong { len: 0 }.as_str(),
    ] {
        assert!(codes.contains(&c), "{c} is not in the fixture's list");
    }
    assert_eq!(codes.len(), 16);
}

/// The production reads map the control plane's statuses: 200 a body, 404
/// not found, anything else unavailable, a peer that does not answer
/// unavailable.
#[tokio::test]
async fn the_production_fetch_maps_statuses() {
    let stub = crate::test_http::serve(vec![
        ("/.well-known/attestation-service", "200 OK", "{\"issuer\":\"x\"}".to_owned()),
        ("/e", "503 Service Unavailable", "{}".to_owned()),
    ])
    .await;
    let fetch = HttpFetch::new(&crate::test_http::agent_config(&stub.url)).expect("a client");
    assert_eq!(fetch.discovery().await, Fetched::Body(b"{\"issuer\":\"x\"}".to_vec()));
    assert!(matches!(fetch.evidence(&format!("{}/e", stub.url)).await, Fetched::Unavailable(_)));
    assert_eq!(fetch.revocation(&format!("{}/none", stub.url)).await, Fetched::NotFound);
    assert!(matches!(fetch.revocation("http://127.0.0.1:9/x").await, Fetched::Unavailable(_)));
}

/// K8S-10: the socket frames its requests with the agent's one local HTTP
/// reader (`local_http`, the workload and pod sockets' too), not a second
/// one: each framing refusal is the workload socket's status and sentence,
/// the target aside; each route has its own bound, said in KiB; a target
/// neither route serves and a method other than POST have this socket's
/// sentences.
#[test]
fn the_framing_is_the_local_sockets_one() {
    fn sentence(p: &Parsed) -> (u16, String) {
        match p {
            Parsed::Refused { status, reason } => (*status, reason.to_string()),
            other => panic!("not a refusal: {}", status(other)),
        }
    }
    fn workload(p: &crate::workload_socket::Parsed) -> (u16, String) {
        match p {
            crate::workload_socket::Parsed::Refused { status, reason } => (*status, reason.to_string()),
            _ => panic!("the workload socket did not refuse"),
        }
    }
    let mut long_head = b"POST /wg-attest HTTP/1.1\r\nX-Pad: ".to_vec();
    // Past 4 KiB under both targets: /attest is three bytes shorter.
    long_head.resize(local_http::MAX_HEAD_BYTES + 8, b'a');
    let mut two = post(ATTEST_PATH, "{}");
    two.extend_from_slice(b"GET");
    let framing: Vec<Vec<u8>> = vec![
        b"POST /wg-attest HTTP/1.1\r\n\r\n".to_vec(),
        b"POST /wg-attest HTTP/1.1\r\nContent-Length: +5\r\n\r\n".to_vec(),
        b"POST /wg-attest HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx".to_vec(),
        b"POST /wg-attest HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec(),
        b"POST /wg-attest HTTP/1.1\r\nno colon here\r\n\r\n".to_vec(),
        b"POST /wg-attest\r\n\r\n".to_vec(),
        b"POST /wg-attest HTTP/2 extra\r\n\r\n".to_vec(),
        long_head,
        two,
    ];
    for raw in framing {
        let as_workload = String::from_utf8_lossy(&raw).replacen("/wg-attest", "/attest", 1);
        assert_eq!(
            sentence(&parse_request(&raw)),
            workload(&crate::workload_socket::parse_request(as_workload.as_bytes())),
            "{}",
            String::from_utf8_lossy(&raw)
        );
    }
    let attest_over = format!("POST {ATTEST_PATH} HTTP/1.1\r\nContent-Length: {}\r\n\r\n", MAX_ATTEST_BODY + 1);
    assert_eq!(sentence(&parse_request(attest_over.as_bytes())), (413, "the body is larger than 4 KiB".to_owned()));
    let verify_over = format!("POST {VERIFY_PATH} HTTP/1.1\r\nContent-Length: {}\r\n\r\n", MAX_VERIFY_BODY + 1);
    assert_eq!(sentence(&parse_request(verify_over.as_bytes())), (413, "the body is larger than 32 KiB".to_owned()));
    // The /wg-verify-peer bound read for /wg-verify-peer: 32 KiB declared is
    // still incomplete, not refused.
    let verify_full = format!("POST {VERIFY_PATH} HTTP/1.1\r\nContent-Length: {MAX_VERIFY_BODY}\r\n\r\n");
    assert_eq!(status(&parse_request(verify_full.as_bytes())), 0);
    assert_eq!(
        sentence(&parse_request(&post("/attest", "{}"))),
        (404, "this socket serves POST /wg-attest and POST /wg-verify-peer and nothing else".to_owned())
    );
    assert_eq!(
        sentence(&parse_request(b"GET /wg-verify-peer HTTP/1.1\r\nContent-Length: 0\r\n\r\n")),
        (405, "POST /wg-attest or POST /wg-verify-peer, with a JSON body".to_owned())
    );
    assert_eq!(&local_http::response(200, &serde_json::json!({}))[..15], b"HTTP/1.1 200 OK");
}

/// K8S-10: the production verifier checks a signer evidence with
/// `occam_verify::signer_evidence::verify_signer_evidence` itself, the
/// expected `kid` handed to it: the very function, compared by address, so
/// that a wrapper (one that drops the `kid`, or any other) is seen. Every
/// other test builds its verifier with a composed check (no real signer
/// evidence exists to serve), so this is the one that holds `new`.
#[test]
fn the_production_verifier_checks_evidence_with_occam_verify() {
    let v = PeerVerifier::new(&config(Some(TENANT))).expect("the production verifier");
    let production: EvidenceCheck = signer_evidence::verify_signer_evidence;
    assert!(
        std::ptr::fn_addr_eq(v.evidence_check, production),
        "PeerVerifier::new checks evidence with another function than occam_verify's"
    );
    assert!(!std::ptr::fn_addr_eq(composed as EvidenceCheck, production), "the control: the composed check differs");
}

/// S-RELDPTCB: the node's floor for the decision plane's TCB, from its
/// configuration, reaches the evidence check with the agent's clock: a floor
/// the decision plane meets admits the peer, one above it refuses the
/// evidence on its TCB, no floor admits it.
#[tokio::test]
async fn s_reldptcb_the_nodes_dp_floor_and_clock_reach_the_evidence_check() {
    let at = |spec: Option<&str>| {
        let mut c = config(Some(TENANT));
        c.dp_snp_min_tcb = spec.map(|s| TcbFloor::parse(s).expect("a floor"));
        c
    };
    let (v, _) = verifier_with(Fake::new(), &at(Some("0,0,1,71")));
    CHECKED_AT.with(|c| c.set(None));
    let before = std::time::SystemTime::now();
    assert!(matches!(v.verify(&request(good_eat(|_, _| {}))).await, Verdict::Admitted(_)));
    let checked = CHECKED_AT.with(std::cell::Cell::get).expect("the check ran");
    let after = std::time::SystemTime::now();
    assert!(before <= checked && checked <= after, "the agent's clock, read at the check");

    let (v, _) = verifier_with(Fake::new(), &at(Some("0,0,1,72")));
    match v.verify(&request(good_eat(|_, _| {}))).await {
        Verdict::Refused { code, reason } => {
            assert_eq!(code, code::EVIDENCE_REFUSED);
            assert!(reason.contains("does not meet your floor"), "{reason}");
        }
        other => panic!("{other:?}"),
    }
    let (v, _) = verifier_with(Fake::new(), &at(None));
    assert!(matches!(v.verify(&request(good_eat(|_, _| {}))).await, Verdict::Admitted(_)));
}

/// S-RELDPTCB: a node that pins no floor says so once at start, and one
/// that pins one says nothing.
#[test]
fn s_reldptcb_no_floor_is_said_at_start() {
    let mut c = config(Some(TENANT));
    let why = no_dp_floor_warning(&c).expect("said without a floor");
    assert!(why.starts_with("OCCAM_DP_SNP_MIN_TCB is not set"), "{why}");
    c.dp_snp_min_tcb = TcbFloor::parse("0,0,1,71");
    let why = no_dp_floor_warning(&c).expect("one level for any generation is said");
    assert!(why.contains("names no processor generation"), "{why}");
    c.dp_snp_min_tcb = TcbFloor::parse("Turin=0,0,1,71");
    assert_eq!(no_dp_floor_warning(&c), None);
}
