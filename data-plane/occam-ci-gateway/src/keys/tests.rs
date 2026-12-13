//! The key ring: its key configuration, rotation, grace, erasure and replay
//! memory. The framing and HPKE vectors are `frame/tests.rs`'s.

use super::*;
use crate::testkit::derived_key;


const T0: u64 = 1_800_000_000;
const DAY: u64 = 86_400;
const GRACE: u64 = 600;

fn ring() -> KeyRing {
    KeyRing::new(T0, DAY, GRACE, MAX_SEEN, derived_key, 7).expect("ring")
}

fn small_ring(max_seen: usize) -> KeyRing {
    KeyRing::new(T0, DAY, GRACE, max_seen, derived_key, 7).expect("ring")
}

/// An encapsulated request to `config`, by the tests' client of the suite.
fn encapsulate(config: &[u8], inner: &[u8]) -> Vec<u8> {
    crate::testkit::encapsulate(config, inner).0
}

fn enc_of(request: &[u8]) -> &[u8] {
    &request[HEADER_LEN..HEADER_LEN + ENC_LEN]
}

#[test]
fn the_key_configuration_is_the_one_suites_1674_bytes() {
    let r = ring();
    let c = r.current();
    assert_eq!(c.config.len(), KEY_CONFIG_LEN);
    assert_eq!(c.config[0], 7);
    assert_eq!((KEY_CONFIG_LEN, PK_LEN, ENC_LEN), (1674, 1665, 1665));
    assert_eq!(c.config[1..3], [0x00, 0x51], "MLKEM1024-P384, and no other KEM");
    assert_eq!(c.config[3 + PK_LEN..], [0x00, 0x04, 0x00, 0x02, 0x00, 0x02], "HKDF-SHA384, AES-256-GCM, and no other pair");
    assert_eq!(c.config[3 + 1568], 0x04, "the P-384 half an uncompressed point");
    assert_eq!((c.not_after, c.accept_until), (T0 + DAY, T0 + DAY + GRACE));
    assert!(c.current);
    // The binding accepts exactly these bytes (CI-2a's one function).
    assert!(occam_shared::inference_binding::ci_key_nonce(&c.config, c.not_after, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8").is_ok());
}

#[test]
fn the_configuration_carries_the_derived_public_key() {
    use hpke::{Kem as _, Serializable as _};
    let c = ring().current();
    let (_, pk) = SuiteKem::derive_keypair(&derived_key(7));
    assert_eq!(pk.to_bytes().len(), PK_LEN);
    assert_eq!(c.config[3..3 + PK_LEN], pk.to_bytes()[..]);
    assert_eq!(key_config(9, &pk.to_bytes()), [&[9u8, 0x00, 0x51][..], &pk.to_bytes(), &[0, 4, 0, 2, 0, 2]].concat());
}

#[test]
fn a_request_opens_with_its_key_and_not_another() {
    let r = ring();
    let request = encapsulate(&r.current().config, b"inner");
    let found = r.find(&request).expect("found");
    let opened = open(&found, &request).expect("opens");
    assert_eq!(opened.plaintext, b"inner");
    assert_eq!(opened.enc, enc_of(&request));
    let other = KeyRing::new(T0, DAY, GRACE, MAX_SEEN, derived_key, 8).expect("other");
    let mut to_other = request;
    to_other[0] = 8;
    let found = other.find(&to_other).expect("found");
    assert_eq!(open(&found, &to_other).err(), Some(error::OHTTP_DECRYPT_FAILED));
}

#[test]
fn two_generated_keys_differ() {
    let a = KeyRing::new(T0, DAY, GRACE, MAX_SEEN, generate, 1).expect("a").current().config;
    let b = KeyRing::new(T0, DAY, GRACE, MAX_SEEN, generate, 1).expect("b").current().config;
    assert_ne!(a[3..3 + PK_LEN], b[3..3 + PK_LEN], "two keys born alike");
}

#[test]
fn the_ring_rotates_at_not_after_and_not_before() {
    let mut r = ring();
    assert!(!r.maintain(T0 + DAY - 1).expect("maintain"));
    assert_eq!(r.listing(T0 + DAY - 1).len(), 1);
    assert!(r.maintain(T0 + DAY).expect("maintain"));
    let listing = r.listing(T0 + DAY);
    assert_eq!(listing.len(), 2);
    assert_eq!((listing[0].key_id, listing[0].current), (8, true), "a new key_id at each rotation (CI-KEY-02)");
    assert_eq!((listing[1].key_id, listing[1].current), (7, false));
    assert_eq!(listing[0].not_after, T0 + 2 * DAY);
    assert_eq!(listing[1].accept_until, T0 + DAY + GRACE);
    assert_ne!(listing[0].config, listing[1].config);
}

#[test]
fn the_previous_key_opens_until_accept_until_then_is_expired() {
    let mut r = ring();
    let old = r.current().config;
    let request = encapsulate(&old, b"x");
    r.maintain(T0 + DAY).expect("rotate");
    r.maintain(T0 + DAY + GRACE).expect("inside");
    let found = r.find(&request).expect("still accepted at accept_until");
    assert_eq!(found.key_id, 7);
    assert!(open(&found, &request).is_ok());
    r.maintain(T0 + DAY + GRACE + 1).expect("erase");
    assert_eq!(r.listing(T0 + DAY + GRACE + 1).len(), 1);
    assert_eq!(r.find(&request).err(), Some(error::OHTTP_KEY_EXPIRED), "CI-KEY-04");
}

#[test]
fn an_unknown_key_id_is_refused_as_unknown() {
    let r = ring();
    let mut request = encapsulate(&r.current().config, b"x");
    request[0] = 99;
    assert_eq!(r.find(&request).err(), Some(error::OHTTP_KEY_UNKNOWN));
}

#[test]
fn a_reused_key_id_is_no_longer_expired() {
    // Generated keys: a derived one would come back alike with its id.
    let mut r = KeyRing::new(T0, 600, 0, MAX_SEEN, generate, 0).expect("ring");
    let first = encapsulate(&r.current().config, b"x");
    // 256 rotations bring key_id 0 back.
    for i in 1..=256u64 {
        r.maintain(T0 + 600 * i).expect("rotate");
    }
    assert_eq!(r.current().key_id, 0);
    // The request to the first key 0 no longer opens: another key, same id.
    let found = r.find(&first).expect("the id is current again");
    assert!(open(&found, &first).is_err());
}

#[test]
fn a_short_request_is_malformed() {
    let r = ring();
    let request = encapsulate(&r.current().config, b"");
    assert_eq!(request.len(), HEADER_LEN + ENC_LEN + TAG_LEN, "an empty inner request is the shortest");
    assert!(r.find(&request).is_ok());
    assert_eq!(r.find(&request[..request.len() - 1]).err(), Some(error::OHTTP_MALFORMED));
}

#[test]
fn another_suite_is_refused_before_the_key() {
    let r = ring();
    let request = encapsulate(&r.current().config, b"x");
    for (at, value) in [(1, 0x20), (4, 0x01), (6, 0x01), (6, 0x03)] {
        let mut other = request.clone();
        other[at] = value;
        assert_eq!(r.find(&other).err(), Some(error::OHTTP_SUITE_REFUSED), "byte {at} = {value:#x}");
        other[0] = 99;
        assert_eq!(r.find(&other).err(), Some(error::OHTTP_SUITE_REFUSED), "the suite is checked before the key");
    }
}

/// Q-PQ-1 (2026-10-24): no classical fallback. A request naming the suite of
/// CI-2b before that day, DHKEM(P-256) `0x0010` with HKDF-SHA256 and
/// AES-256-GCM, or DHKEM(X25519) `0x0020`, is refused as another suite,
/// whatever its length and its key id.
#[test]
fn a_classical_suite_is_refused_no_downgrade() {
    let r = ring();
    let request = encapsulate(&r.current().config, b"x");
    for kem in [0x0010u16, 0x0020] {
        let mut classical = request.clone();
        classical[1..3].copy_from_slice(&kem.to_be_bytes());
        assert_eq!(r.find(&classical).err(), Some(error::OHTTP_SUITE_REFUSED), "kem {kem:#06x}");
        let short = [&classical[..HEADER_LEN], &[4u8; 65 + 16][..]].concat();
        assert_eq!(r.find(&short).err(), Some(error::OHTTP_MALFORMED), "a P-256 sized request is too short for MLKEM1024-P384");
    }
}

/// PQ-4-KEM-CI (2026-12-03): one suite at a time (Q-PQ-1). A request naming
/// X-Wing, the suite of 2026-10-24 to 2026-12-03 (`0x647a`, HKDF-SHA256,
/// AES-256-GCM), is refused as another suite whatever its key id; one of
/// X-Wing's own size (an `enc` of 1120 bytes, a short prompt) is shorter than
/// the shortest request of the one suite, and refused as malformed first.
#[test]
fn the_x_wing_suite_is_refused_one_suite_at_a_time() {
    let r = ring();
    let header = [7u8, 0x64, 0x7a, 0x00, 0x01, 0x00, 0x02];
    let long = [&header[..], &[5u8; ENC_LEN + TAG_LEN + 64][..]].concat();
    assert_eq!(r.find(&long).err(), Some(error::OHTTP_SUITE_REFUSED));
    let x_wing_sized = [&header[..], &[5u8; 1120 + 16 + 8][..]].concat();
    assert_eq!(r.find(&x_wing_sized).err(), Some(error::OHTTP_MALFORMED));
    let mut request = encapsulate(&r.current().config, b"x");
    request[1..3].copy_from_slice(&[0x64, 0x7a]);
    assert_eq!(r.find(&request).err(), Some(error::OHTTP_SUITE_REFUSED), "the one suite's request relabelled X-Wing");
}

#[test]
fn the_same_request_is_recorded_once() {
    let mut r = ring();
    let request = encapsulate(&r.current().config, b"x");
    let found = r.find(&request).expect("found");
    assert_eq!(r.record(&found, enc_of(&request), T0), Ok(()));
    assert_eq!(r.record(&found, enc_of(&request), T0), Err(error::REPLAY), "CI-PRO-04");
    let other = encapsulate(&r.current().config, b"x");
    assert_eq!(r.record(&found, enc_of(&other), T0), Ok(()));
}

#[test]
fn a_request_to_the_previous_key_is_remembered_too() {
    let mut r = ring();
    let request = encapsulate(&r.current().config, b"x");
    let found = r.find(&request).expect("found");
    r.record(&found, enc_of(&request), T0).expect("first");
    r.maintain(T0 + DAY).expect("rotate");
    let again = r.find(&request).expect("the previous key");
    assert_eq!(r.record(&again, enc_of(&request), T0 + DAY), Err(error::REPLAY), "forgotten at rotation");
}

/// S-LOW1212 (F-48c6485527 of the audit of 2026-12-12): a request found
/// under the previous key, which is erased before the request is recorded,
/// is not served, nor is any copy of it.
#[test]
fn a_request_whose_key_was_erased_while_it_opened_is_not_served() {
    let mut r = ring();
    let request = encapsulate(&r.current().config, b"x");
    r.maintain(T0 + DAY).expect("rotate");
    let found = r.find(&request).expect("the previous key");
    let copy = r.find(&request).expect("the previous key");
    r.maintain(T0 + DAY + GRACE + 1).expect("erase");
    assert_eq!(r.record(&found, enc_of(&request), T0 + DAY + GRACE + 1), Err(error::REPLAY_WINDOW_FULL));
    assert_eq!(r.record(&copy, enc_of(&request), T0 + DAY + GRACE + 1), Err(error::REPLAY_WINDOW_FULL));
}

#[test]
fn a_full_current_key_rotates_at_once() {
    let mut r = small_ring(2);
    let config = r.current().config;
    let a = encapsulate(&config, b"a");
    let b = encapsulate(&config, b"b");
    let found = r.find(&a).expect("found");
    r.record(&found, enc_of(&a), T0 + 5).expect("a");
    assert_eq!(r.current().key_id, 7);
    r.record(&found, enc_of(&b), T0 + 5).expect("b");
    assert_eq!(r.current().key_id, 8, "the memory full: a new key");
    let previous = &r.listing(T0 + 5)[1];
    assert_eq!((previous.key_id, previous.not_after, previous.accept_until), (7, T0 + 5, T0 + 5 + GRACE));
    // It still remembers both, and refuses a third.
    assert_eq!(r.record(&found, enc_of(&a), T0 + 5), Err(error::REPLAY));
    let c = encapsulate(&config, b"c");
    assert_eq!(r.record(&found, enc_of(&c), T0 + 5), Err(error::REPLAY_WINDOW_FULL));
}

#[test]
fn a_publication_is_kept_for_its_key_only() {
    let mut r = ring();
    let p = Published {
        eat: "e".to_owned(),
        nonce: "n".to_owned(),
        obtained_at: T0,
    };
    assert!(!r.set_published(7, T0 + DAY + 1, p.clone()), "another not_after");
    assert!(!r.set_published(8, T0 + DAY, p.clone()), "another key");
    assert!(r.set_published(7, T0 + DAY, p.clone()));
    assert_eq!(r.current().published, Some(p.clone()));
    r.maintain(T0 + DAY).expect("rotate");
    let listing = r.listing(T0 + DAY);
    assert_eq!(listing[0].published, None, "the new key has none yet");
    // The old one is shown no longer than 120 s after it was obtained.
    r.set_published(8, T0 + 2 * DAY, Published { obtained_at: T0 + DAY, ..p });
    assert_eq!(r.listing(T0 + DAY).get(1).and_then(|k| k.published.clone()), None);
    let mut r2 = ring();
    r2.set_published(7, T0 + DAY, Published { eat: "e".into(), nonce: "n".into(), obtained_at: T0 + DAY - 30 });
    r2.maintain(T0 + DAY).expect("rotate");
    assert!(r2.listing(T0 + DAY + 89).get(1).and_then(|k| k.published.clone()).is_some());
    assert!(r2.listing(T0 + DAY + 90).get(1).and_then(|k| k.published.clone()).is_none());
}
