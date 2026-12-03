//! The framing and HPKE under it, held to the published vectors
//! (`tests/fixtures/hpke_ohttp_vectors.json`, copied by
//! `tools/testdata/ci-gateway-vectors.py`): `draft-ietf-hpke-pq-05` A.6 for
//! the gateway's one suite, RFC 9180's for three classical suites the
//! framing is held on, RFC 9458's Appendix A byte for byte, and the `ohttp`
//! crate in both directions on the suites it supports.

use super::*;
use hpke::Serializable as _;

const VECTORS: &str = include_str!("../../tests/fixtures/hpke_ohttp_vectors.json");

fn vectors() -> serde_json::Value {
    serde_json::from_str(VECTORS).expect("JSON")
}

fn hx(v: &serde_json::Value) -> Vec<u8> {
    let s = v.as_str().expect("hex");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

/// RFC 9180 section 7.1.2: "The SerializePrivateKey() function MUST clamp
/// its output and the DeserializePrivateKey() function MUST clamp its input,
/// where clamping refers to the bitwise operations performed on k in the
/// decodeScalar25519() and decodeScalar448() functions" (RFC 7748 section 5).
/// Appendix A's X25519 `skRm` values were printed unclamped; the verified
/// erratum 7121 corrects them to the clamped bytes (A.1.1: `4612c550...e8ac8`
/// to `4012c550...e8a48`). The fixture keeps the bytes as published; the
/// serialized key is compared with them clamped here, as the erratum prints
/// them. The P-256 keys are compared as published.
fn clamp_x25519(mut k: Vec<u8>) -> Vec<u8> {
    k[0] &= 0xf8;
    k[31] &= 0x7f;
    k[31] |= 0x40;
    k
}

fn rfc9180_one<A: hpke::aead::Aead, F: hpke::kdf::Kdf, K: hpke::Kem>(v: &serde_json::Value) {
    let (sk_derived, pk_derived) = K::derive_keypair(&hx(&v["ikmR"]));
    let published = hx(&v["skRm"]);
    let expected = if v["kem_id"].as_u64() == Some(32) { clamp_x25519(published) } else { published };
    assert_eq!(sk_derived.to_bytes().to_vec(), expected, "DeriveKeyPair(ikmR)");
    assert_eq!(pk_derived.to_bytes().to_vec(), hx(&v["pkRm"]));
    let sk = K::PrivateKey::from_bytes(&hx(&v["skRm"])).expect("skRm");
    let enc = K::EncappedKey::from_bytes(&hx(&v["enc"])).expect("enc");
    let mut ctx = hpke::setup_receiver::<A, F, K>(&hpke::OpModeR::Base, &sk, &enc, &hx(&v["info"])).expect("SetupBaseR");
    for e in v["encryptions"].as_array().expect("encryptions") {
        assert_eq!(ctx.open(&hx(&e["ct"]), &hx(&e["aad"])).expect("Open"), hx(&e["pt"]));
    }
    for x in v["exports"].as_array().expect("exports") {
        let len = usize::try_from(x["L"].as_u64().expect("L")).expect("usize");
        let mut out = vec![0u8; len];
        ctx.export(&hx(&x["exporter_context"]), &mut out).expect("Export");
        assert_eq!(out, hx(&x["exported_value"]));
    }
}

/// RFC 9180's vectors through the `hpke` crate, the calls `open` makes, on
/// the classical suites the framing is held on below: DHKEM(P-256) with
/// HKDF-SHA256 and AES-256-GCM (A.3's, the suite of CI-2b), P-256 with
/// AES-128-GCM (A.3.1), X25519 (A.1.1, RFC 9458's example). The gateway's
/// one suite is held to its own vector below.
#[test]
fn hpke_meets_the_rfc_9180_vectors_of_the_framings_suites() {
    let f = vectors();
    let mut ran = Vec::new();
    for v in f["rfc9180"].as_array().expect("rfc9180") {
        let suite = (v["kem_id"].as_u64(), v["kdf_id"].as_u64(), v["aead_id"].as_u64());
        match suite {
            (Some(16), Some(1), Some(2)) => {
                rfc9180_one::<hpke::aead::AesGcm256, hpke::kdf::HkdfSha256, hpke::kem::DhP256HkdfSha256>(v);
            }
            (Some(16), Some(1), Some(1)) => {
                rfc9180_one::<hpke::aead::AesGcm128, hpke::kdf::HkdfSha256, hpke::kem::DhP256HkdfSha256>(v);
            }
            (Some(32), Some(1), Some(1)) => {
                rfc9180_one::<hpke::aead::AesGcm128, hpke::kdf::HkdfSha256, hpke::kem::X25519HkdfSha256>(v);
            }
            other => panic!("an unexpected suite {other:?}"),
        }
        ran.push((suite.1, suite.2));
    }
    assert_eq!(ran.len(), 3);
}

/// `draft-ietf-hpke-pq-05` Appendix A.6 (MLKEM1024-P384, HKDF-SHA384,
/// AES-256-GCM: exactly the gateway's one suite), copied from the hpke WG's
/// test-vectors.json: the KEM's DeriveKeyPair, its decapsulation, the key
/// schedule, every encryption and every export, through the `hpke` calls
/// `open` makes, with the suite's own types.
#[test]
fn hpke_meets_the_draft_hpke_pq_vectors_of_the_one_suite() {
    let f = vectors();
    let pq = f["hpke_pq"].as_array().expect("hpke_pq");
    assert_eq!(pq.len(), 1, "A.6, the one MLKEM1024-P384 vector");
    let v = &pq[0];
    assert_eq!(v["kem_id"].as_u64(), Some(u64::from(crate::keys::KEM_ID)), "the gateway's KEM");
    assert_eq!(v["kdf_id"].as_u64(), Some(u64::from(crate::keys::KDF_ID)), "the gateway's KDF");
    assert_eq!(v["aead_id"].as_u64(), Some(u64::from(crate::keys::AEAD_ID)), "the gateway's AEAD");
    assert_eq!(hx(&v["pkRm"]).len(), crate::keys::PK_LEN);
    assert_eq!(hx(&v["enc"]).len(), crate::keys::ENC_LEN);
    assert_eq!(v["encryptions"].as_array().expect("e").len(), 10);
    assert_eq!(v["exports"].as_array().expect("x").len(), 5);
    rfc9180_one::<crate::keys::SuiteAead, crate::keys::SuiteKdf, crate::keys::SuiteKem>(v);
}

/// RFC 9458 Appendix A through `open` and `seal_with`: the request opened
/// with the example's key, its plaintext and the example's Binary HTTP
/// request, and the example's response sealed to the example's bytes.
#[test]
fn the_rfc_9458_example_opens_and_seals_byte_for_byte() {
    let f = vectors();
    let a = &f["rfc9458"];
    let request = hx(&a["encapsulated_request"]);
    assert_eq!(info(&request[..HEADER_LEN]), hx(&a["info"]));
    let sk = <hpke::kem::X25519HkdfSha256 as hpke::Kem>::PrivateKey::from_bytes(&hx(&a["server_sk"])).expect("sk");
    let pk = hpke::kem::X25519HkdfSha256::sk_to_pk(&sk);
    assert_eq!(pk.to_bytes()[..], hx(&a["key_config"])[3..35], "the configuration carries the key's public half");
    let opened = open::<hpke::kem::X25519HkdfSha256, hpke::kdf::HkdfSha256, hpke::aead::AesGcm128>(&sk, &request, 32, 16).expect("opens");
    assert_eq!(opened.plaintext, hx(&a["request"]));
    assert_eq!(opened.enc, hx(&a["client_ephemeral_pk"]));
    assert_eq!(opened.responder.secret, hx(&a["exported_secret"]));
    let message = bhttp::Message::read_bhttp(&mut std::io::Cursor::new(&opened.plaintext)).expect("Binary HTTP");
    assert_eq!(message.control().method(), Some(&b"GET"[..]));
    assert_eq!(message.control().path(), Some(&b"/"[..]));
    let sealed = hx(&a["encapsulated_response"]);
    let nonce = &sealed[..16];
    assert_eq!([opened.enc.as_slice(), nonce].concat(), hx(&a["salt"]));
    assert_eq!(opened.responder.seal_with(&hx(&a["response"]), nonce).expect("sealed"), sealed);
    let response = bhttp::Message::read_bhttp(&mut std::io::Cursor::new(hx(&a["response"]))).expect("a response");
    assert_eq!(response.control().status().map(bhttp::StatusCode::code), Some(200));
}

#[test]
fn a_tampered_request_does_not_open() {
    let f = vectors();
    let a = &f["rfc9458"];
    let request = hx(&a["encapsulated_request"]);
    let sk = <hpke::kem::X25519HkdfSha256 as hpke::Kem>::PrivateKey::from_bytes(&hx(&a["server_sk"])).expect("sk");
    let open = |r: &[u8]| open::<hpke::kem::X25519HkdfSha256, hpke::kdf::HkdfSha256, hpke::aead::AesGcm128>(&sk, r, 32, 16).err();
    assert_eq!(open(&request[..20]), Some(FrameError::Truncated));
    for at in [0, 2, 10, request.len() - 1] {
        let mut t = request.clone();
        t[at] ^= 1;
        assert_eq!(open(&t), Some(FrameError::Open), "byte {at}: the header is in info, enc and ct are bound");
    }
}

#[test]
fn a_response_nonce_of_another_length_is_refused() {
    let r = Responder { secret: vec![1; 32], chunked_secret: vec![1; 32], enc: vec![2; 65], kdf: ResponseKdf::Sha384 };
    assert_eq!(r.seal_with(b"x", &[0; 16]), Err(FrameError::KeyLength));
    assert_eq!(r.seal(b"x").expect("sealed").len(), 32 + 1 + 16, "nonce, ciphertext, tag");
    let odd = Responder { secret: vec![1; 24], chunked_secret: vec![1; 24], enc: vec![2; 65], kdf: ResponseKdf::Sha384 };
    assert_eq!(odd.seal(b"x"), Err(FrameError::KeyLength));
}

/// The `ohttp` crate against `open` and `seal`, both ways, on a suite it
/// supports: its client's request opens here, and our answer opens in its
/// client; then our request (the tests' client of the same layout) opens
/// in its server, and its answer opens with the tests' reading.
fn library_against_the_framing<A: hpke::aead::Aead, K: hpke::Kem>(kem: ohttp::hpke::Kem, ids: [u16; 3], enc_len: usize) {
    use ohttp::hpke::{Aead, Kdf};
    let ikm = [0x42u8; 32];
    let config = ohttp::KeyConfig::derive(5, kem, vec![ohttp::SymmetricSuite::new(Kdf::HkdfSha256, Aead::Aes128Gcm)], &ikm)
        .expect("derive");
    let encoded = config.encode().expect("encode");
    let (sk, pk) = K::derive_keypair(&ikm);
    assert_eq!(encoded[3..3 + enc_len], pk.to_bytes()[..], "DeriveKeyPair agrees");
    let mut header = vec![5u8];
    for id in ids {
        header.extend_from_slice(&id.to_be_bytes());
    }
    assert_eq!(encoded[1..3], header[1..3]);

    // Their client, our server half.
    let client = ohttp::ClientRequest::from_encoded_config(&encoded).expect("client");
    let (request, client_response) = client.encapsulate(b"inner request").expect("encapsulated");
    assert_eq!(request[..HEADER_LEN], header[..]);
    let opened = open::<K, hpke::kdf::HkdfSha256, A>(&sk, &request, enc_len, 16).expect("ohttp's request opens here");
    assert_eq!(opened.plaintext, b"inner request");
    let sealed = opened.responder.seal(b"inner response").expect("sealed");
    assert_eq!(client_response.decapsulate(&sealed).expect("our answer opens in ohttp"), b"inner response");

    // Their server, our client half's layout.
    let server = ohttp::Server::new(config).expect("server");
    let (encapped, mut ctx) =
        hpke::setup_sender::<A, hpke::kdf::HkdfSha256, K>(&hpke::OpModeS::Base, &pk, &info(&header)).expect("setup");
    let ct = ctx.seal(b"ours", b"").expect("seal");
    let enc = encapped.to_bytes().to_vec();
    let request = [header.as_slice(), &enc, &ct].concat();
    let (plain, server_response) = server.decapsulate(&request).expect("ohttp opens our layout");
    assert_eq!(plain, b"ours");
    let sealed = server_response.encapsulate(b"theirs").expect("their answer");
    let mut secret = vec![0u8; 16];
    ctx.export(RESPONSE_LABEL, &mut secret).expect("export");
    assert_eq!(crate::testkit::response_open_with(ResponseKdf::Sha256, &secret, &enc, &sealed).expect("opens"), b"theirs");
}

#[test]
fn the_framing_meets_the_ohttp_library_on_x25519_and_p256() {
    library_against_the_framing::<hpke::aead::AesGcm128, hpke::kem::X25519HkdfSha256>(
        ohttp::hpke::Kem::X25519Sha256,
        [0x0020, 0x0001, 0x0001],
        32,
    );
    library_against_the_framing::<hpke::aead::AesGcm128, hpke::kem::DhP256HkdfSha256>(
        ohttp::hpke::Kem::P256Sha256,
        [0x0010, 0x0001, 0x0001],
        65,
    );
}

/// The gateway's suite end to end through `open` and the tests' client:
/// the response secret is AES-256-GCM's 32 bytes, its nonce 32 bytes, the
/// response keys HKDF-SHA384's.
#[test]
fn the_gateways_suite_round_trips() {
    use crate::keys::{ENC_LEN, NK, SuiteAead, SuiteKdf, SuiteKem};
    let (sk, pk) = SuiteKem::derive_keypair(&[3u8; 32]);
    let config = crate::keys::key_config(3, &pk.to_bytes());
    let (request, client) = crate::testkit::encapsulate(&config, b"prompt");
    assert_eq!(request.len(), HEADER_LEN + ENC_LEN + 6 + 16);
    let opened = open::<SuiteKem, SuiteKdf, SuiteAead>(&sk, &request, ENC_LEN, NK).expect("opens");
    assert_eq!(opened.plaintext, b"prompt");
    assert_eq!(opened.enc.len(), 1665);
    assert_eq!(opened.responder.secret.len(), 32);
    assert_eq!(opened.responder.kdf, ResponseKdf::Sha384, "the response derived with the suite's KDF");
    let sealed = opened.responder.seal(b"answer").expect("sealed");
    assert_eq!(sealed.len(), 32 + 6 + 16);
    assert_eq!(client.open(&sealed).expect("opens"), b"answer");
    assert!(
        crate::testkit::response_open_with(ResponseKdf::Sha256, &opened.responder.secret, &opened.enc, &sealed).is_none(),
        "a response keyed with HKDF-SHA256 is not the one suite's"
    );
    // Opened as AES-128-GCM, or under HKDF-SHA256, the same request does not
    // open: the suite is what the header names, and info binds the header.
    assert!(open::<SuiteKem, SuiteKdf, hpke::aead::AesGcm128>(&sk, &request, ENC_LEN, 16).is_err());
    assert!(open::<SuiteKem, hpke::kdf::HkdfSha256, SuiteAead>(&sk, &request, ENC_LEN, NK).is_err());
    // Nor with another MLKEM1024-P384 key.
    let (other, _) = SuiteKem::derive_keypair(&[4u8; 32]);
    assert!(open::<SuiteKem, SuiteKdf, SuiteAead>(&other, &request, ENC_LEN, NK).is_err());
}

// -- The proxy's envelope (CI-3a's occam.ohttp) --------------------------

const SDK_VECTORS: &str = include_str!("../../tests/fixtures/sdk_ohttp_vectors.json");

/// The Python SDK's requests (`tools/testdata/ci-gateway-sdk-vectors.py`,
/// `occam.hpke_mlkem1024p384` over `cryptography`'s ML-KEM-1024 and P-384)
/// open with the gateway's MLKEM1024-P384 key and framing, read as the routes they
/// name with the headers the proxy carries; the gateway's seal with the same
/// response nonce is the SDK's byte for byte, and `bhttp`'s encoding of the
/// answer is the SDK's encoding.
#[test]
fn the_sdks_requests_open_here_and_our_answers_are_its_bytes() {
    let f: serde_json::Value = serde_json::from_str(SDK_VECTORS).expect("JSON");
    let ikm: [u8; 32] = hx(&f["ikm"]).try_into().expect("32 bytes");
    let (sk, pk) = crate::keys::SuiteKem::derive_keypair(&ikm);
    assert_eq!(pk.to_bytes().to_vec(), hx(&f["public_key"]), "DeriveKeyPair agrees with the SDK's");
    let key_id = u8::try_from(f["key_id"].as_u64().expect("key_id")).expect("u8");
    assert_eq!(crate::keys::key_config(key_id, &pk.to_bytes()), hx(&f["key_config"]), "the key configuration is the SDK's");
    let cases = f["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), 2);
    for c in cases {
        let name = c["name"].as_str().expect("name");
        let opened = open::<crate::keys::SuiteKem, crate::keys::SuiteKdf, crate::keys::SuiteAead>(
            &sk,
            &hx(&c["enc_request"]),
            crate::keys::ENC_LEN,
            crate::keys::NK,
        )
        .expect(name);
        assert_eq!(opened.plaintext, hx(&c["request"]), "{name}");
        let inner = crate::relay::parse_inner(&opened.plaintext).expect(name);
        assert_eq!((inner.method, inner.path), (c["method"].as_str().expect("m"), c["path"].as_str().expect("p")), "{name}");
        let sent: Vec<(String, String)> = c["headers"]
            .as_array()
            .expect("headers")
            .iter()
            .map(|h| (h[0].as_str().expect("n").to_owned(), h[1].as_str().expect("v").to_owned()))
            .collect();
        let kept: Vec<(String, String)> =
            inner.headers.iter().map(|(n, v)| ((*n).to_owned(), String::from_utf8(v.clone()).expect("utf8"))).collect();
        for (n, v) in &sent {
            // CI-2c: the API key is read apart, for the gateway's own check.
            if n == "authorization" {
                assert_eq!(inner.authorization.as_deref(), Some(v.as_bytes()), "{name}: the API key not read");
                continue;
            }
            assert!(kept.contains(&(n.clone(), v.clone())), "{name}: {n} not carried");
        }
        assert_eq!(inner.body, hx(&c["content"]), "{name}");
        let answer = crate::relay::Answer {
            status: u16::try_from(c["response_status"].as_u64().expect("status")).expect("u16"),
            content_type: Some(c["response_headers"][0][1].as_str().expect("ct").as_bytes().to_vec()),
            body: hx(&c["response_content"]),
        };
        let encoded = crate::relay::encode_answer(&answer).expect("encoded");
        assert_eq!(encoded, hx(&c["response"]), "{name}: bhttp's encoding is the SDK's");
        let sealed = opened.responder.seal_with(&encoded, &hx(&c["response_nonce"])).expect("sealed");
        assert_eq!(sealed, hx(&c["enc_response"]), "{name}: the sealed answer is the SDK's bytes");
    }
}
// -- Chunked responses (CI-2d, draft-ietf-ohai-chunked-ohttp-05) ---------

const CHUNKED_VECTORS: &str = include_str!("../../tests/fixtures/chunked_ohttp_vectors.json");

fn chunked() -> serde_json::Value {
    serde_json::from_str(CHUNKED_VECTORS).expect("JSON")
}

fn plaintexts(v: &serde_json::Value) -> Vec<Vec<u8>> {
    v.as_array().expect("chunks").iter().map(hx).collect()
}

/// The draft's Appendix A (X25519, AES-128-GCM): from its exported secret,
/// `enc` and response nonce, three chunks (`01`, `40c8`, the empty final
/// one) seal to its Encapsulated Response byte for byte, under its three
/// chunk nonces.
#[test]
fn the_drafts_chunked_response_is_sealed_byte_for_byte() {
    let f = chunked();
    let a = &f["draft_example"];
    let mut sealer =
        ChunkSealer::new(ResponseKdf::Sha256, &hx(&a["secret"]), &hx(&a["enc"]), &hx(&a["response_nonce"])).expect("sealer");
    let base: [u8; NN] = hx(&a["aead_nonce"]).try_into().expect("12 bytes");
    let nonces: Vec<Vec<u8>> = (0..3).map(|i| chunk_nonce(&base, i).to_vec()).collect();
    assert_eq!(nonces, plaintexts(&a["chunk_nonces"]), "nonce XOR counter");
    let chunks = plaintexts(&a["chunks"]);
    let mut out = sealer.response_nonce().to_vec();
    for (i, c) in chunks.iter().enumerate() {
        out.extend(sealer.seal(c, i + 1 == chunks.len()).expect("sealed"));
    }
    assert_eq!(out, hx(&a["encapsulated_response"]));
    assert_eq!(sealer.count(), 3);
}

/// The SDK's streamed requests (`tools/testdata/ci-chunked-vectors.py`, the
/// SDK's `occam.ohttp`) open here and ask for a stream; our chunked answer,
/// with the fixture's response nonce, is the SDK's bytes; the tests' reader
/// of the draft opens it, and reads the fixture's refused bodies as refused.
#[test]
fn the_sdks_stream_opens_here_and_our_chunks_are_its_bytes() {
    let f = chunked();
    let ikm: [u8; 32] = hx(&f["ikm"]).try_into().expect("32 bytes");
    let (sk, _) = crate::keys::SuiteKem::derive_keypair(&ikm);
    let cases = f["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), 2);
    for c in cases {
        let name = c["name"].as_str().expect("name");
        let opened = open::<crate::keys::SuiteKem, crate::keys::SuiteKdf, crate::keys::SuiteAead>(
            &sk,
            &hx(&c["enc_request"]),
            crate::keys::ENC_LEN,
            crate::keys::NK,
        )
        .expect(name);
        assert_eq!(opened.plaintext, hx(&c["request"]), "{name}");
        let inner = crate::relay::parse_inner(&opened.plaintext).expect(name);
        assert!(inner.stream, "{name}: the stream not asked");
        let chunks = plaintexts(&c["chunks"]);
        let head = crate::relay::Answer {
            status: 200,
            content_type: Some(b"text/event-stream".to_vec()),
            body: Vec::new(),
        };
        assert_eq!(crate::relay::encode_answer(&head).expect("head"), chunks[0], "{name}: the head is not the SDK's");
        let mut sealer = opened.responder.chunked_with(&hx(&c["response_nonce"])).expect("sealer");
        let mut out = sealer.response_nonce().to_vec();
        for (i, p) in chunks.iter().enumerate() {
            out.extend(sealer.seal(p, i + 1 == chunks.len()).expect("sealed"));
        }
        assert_eq!(out, hx(&c["encapsulated_response"]), "{name}: the chunks are not the SDK's bytes");
        let secret = &opened.responder.chunked_secret;
        let read = crate::testkit::open_chunked(secret, &opened.enc, &out).expect(name);
        assert!(read.finished, "{name}");
        assert_eq!(read.chunks, chunks, "{name}");
        let last = chunks.last().expect("final");
        assert!(
            last.is_empty() || *last == crate::relay::error_event(&crate::error::UPSTREAM_STREAM_INTERRUPTED),
            "{name}: the final chunk is neither empty nor the gateway's own error event"
        );
        for r in c["refused"].as_array().expect("refused") {
            let what = r["what"].as_str().expect("what");
            let got = crate::testkit::open_chunked(secret, &opened.enc, &hx(&r["body"]));
            assert!(!got.is_ok_and(|o| o.finished), "{name}: {what} read whole");
        }
    }
}

fn sealed_three() -> (Vec<u8>, Vec<Vec<u8>>, Vec<u8>, Vec<u8>) {
    let secret = vec![7u8; 32];
    let enc = vec![9u8; 1665];
    let mut sealer = ChunkSealer::new(ResponseKdf::Sha384, &secret, &enc, &[5u8; 32]).expect("sealer");
    let parts = vec![
        sealer.seal(b"head", false).expect("a"),
        sealer.seal(b"data: 1\n\n", false).expect("b"),
        sealer.seal(b"", true).expect("c"),
    ];
    (sealer.response_nonce().to_vec(), parts, secret, enc)
}

#[test]
fn a_chunked_response_opens_in_order_with_its_final_chunk() {
    let (nonce, parts, secret, enc) = sealed_three();
    let body = [nonce, parts.concat()].concat();
    let read = crate::testkit::open_chunked(&secret, &enc, &body).expect("opens");
    assert!(read.finished);
    assert_eq!(read.chunks, vec![b"head".to_vec(), b"data: 1\n\n".to_vec(), Vec::new()]);
    assert_eq!(parts[2][0], 0, "the final chunk's length is 0");
    assert_eq!(usize::from(parts[0][0]), 4 + 16, "a chunk's length counts its tag");
}

#[test]
fn a_chunked_response_without_its_final_chunk_is_truncated() {
    let (nonce, parts, secret, enc) = sealed_three();
    let body = [nonce, parts[0].clone(), parts[1].clone()].concat();
    let read = crate::testkit::open_chunked(&secret, &enc, &body).expect("what came opens");
    assert!(!read.finished, "a truncation read as the end");
}

#[test]
fn chunks_in_another_order_do_not_open() {
    let (nonce, parts, secret, enc) = sealed_three();
    let body = [nonce, parts[1].clone(), parts[0].clone(), parts[2].clone()].concat();
    assert_eq!(crate::testkit::open_chunked(&secret, &enc, &body).err(), Some("does not open"), "the counter is in the nonce");
}

#[test]
fn a_chunk_passed_off_as_final_does_not_open() {
    let (nonce, parts, secret, enc) = sealed_three();
    // The second chunk sent with a zero length: its AAD was empty, not "final".
    let mut fake_final = vec![0u8];
    fake_final.extend_from_slice(&parts[1][1..]);
    let body = [nonce, parts[0].clone(), fake_final].concat();
    assert_eq!(crate::testkit::open_chunked(&secret, &enc, &body).err(), Some("does not open"));
}

#[test]
fn nothing_is_sealed_after_the_final_chunk() {
    let mut sealer = ChunkSealer::new(ResponseKdf::Sha384, &[1u8; 32], &[2u8; 8], &[3u8; 32]).expect("sealer");
    sealer.seal(b"", true).expect("final");
    assert_eq!(sealer.seal(b"more", false), Err(FrameError::Seal));
    assert_eq!(ChunkSealer::new(ResponseKdf::Sha384, &[1u8; 32], &[2u8; 8], &[3u8; 16]).err(), Some(FrameError::KeyLength));
}

#[test]
fn a_varint_is_the_shortest_quic_form() {
    assert_eq!(varint(0), vec![0]);
    assert_eq!(varint(63), vec![63]);
    assert_eq!(varint(64), vec![0x40, 64]);
    assert_eq!(varint(16_383), vec![0x7f, 0xff]);
    assert_eq!(varint(16_384), vec![0x80, 0, 0x40, 0]);
    assert_eq!(varint(1 << 30), vec![0xc0, 0, 0, 0, 0x40, 0, 0, 0]);
    let mut sealer = ChunkSealer::new(ResponseKdf::Sha384, &[1u8; 32], &[2u8; 8], &[3u8; 32]).expect("sealer");
    let big = sealer.seal(&[0u8; 100], false).expect("sealed");
    assert_eq!(big[..2], [0x40, 116], "a 116-byte chunk's length on two bytes");
}

#[test]
fn the_chunked_secret_is_the_drafts_label_and_not_the_whole_responses() {
    use crate::keys::{NK, SuiteAead, SuiteKdf, SuiteKem};
    assert_eq!(CHUNKED_RESPONSE_LABEL, b"message/bhttp chunked response");
    assert_eq!(FINAL_AAD, b"final");
    assert_eq!(MAX_CHUNK, 16_384);
    let (sk, pk) = SuiteKem::derive_keypair(&[3u8; 32]);
    let config = crate::keys::key_config(3, &pk.to_bytes());
    let (request, _) = crate::testkit::encapsulate(&config, b"prompt");
    let opened = open::<SuiteKem, SuiteKdf, SuiteAead>(&sk, &request, crate::keys::ENC_LEN, NK).expect("opens");
    assert_eq!(opened.responder.chunked_secret.len(), 32);
    assert_ne!(opened.responder.chunked_secret, opened.responder.secret);
}
