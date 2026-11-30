//! The API key check held to the shared fixture
//! (`tests/fixtures/ci_api_keys.json`, written by
//! `tools/testdata/ci-api-keys-vectors.py` with hashlib alone), and the list
//! read again when its file changes.

use super::*;

const FIXTURE: &str = include_str!("../../tests/fixtures/ci_api_keys.json");

fn fixture() -> serde_json::Value {
    serde_json::from_str(FIXTURE).expect("JSON")
}

fn hex(fp: &[u8; 32]) -> String {
    crate::testkit::hex(fp)
}

#[test]
fn a_fingerprint_is_the_sha256_of_the_keys_bytes() {
    let f = fixture();
    let keys = f["keys"].as_array().expect("keys");
    assert_eq!(keys.len(), 4);
    for k in keys {
        let key = k["key"].as_str().expect("key");
        assert_eq!(hex(&fingerprint(key.as_bytes())), k["fingerprint"].as_str().expect("fp"), "{key}");
    }
}

#[test]
fn the_fixtures_lists_are_read_as_written() {
    let f = fixture();
    let accepted = f["lists_accepted"].as_array().expect("accepted");
    assert_eq!(accepted.len(), 6);
    for l in accepted {
        let got = parse_list(l["text"].as_str().expect("text").as_bytes())
            .unwrap_or_else(|e| panic!("{}: refused: {e}", l["name"]));
        let want: Vec<&str> = l["fingerprints"].as_array().expect("fps").iter().map(|v| v.as_str().expect("fp")).collect();
        assert_eq!(got.iter().map(hex).collect::<Vec<_>>(), want, "{}", l["name"]);
    }
}

#[test]
fn a_list_with_one_line_that_is_not_a_fingerprint_is_refused_whole() {
    let f = fixture();
    let refused = f["lists_refused"].as_array().expect("refused");
    assert_eq!(refused.len(), 11);
    for l in refused {
        assert!(parse_list(l["text"].as_str().expect("text").as_bytes()).is_err(), "{} admitted", l["name"]);
    }
    let big = vec![b'#'; usize::try_from(MAX_LIST_BYTES).expect("usize") + 1];
    assert!(parse_list(&big).is_err(), "a list over 1 MiB admitted");
    assert!(parse_list(&[0xff, b'\n']).is_err(), "not UTF-8 admitted");
}

#[test]
fn a_list_of_more_than_the_bound_is_refused() {
    let line = format!("{}\n", "a".repeat(64));
    let at = line.repeat(MAX_KEYS);
    assert_eq!(parse_list(at.as_bytes()).expect("at the bound").len(), MAX_KEYS);
    let over = line.repeat(MAX_KEYS + 1);
    assert!(over.len() as u64 <= MAX_LIST_BYTES, "the count bound, not the size, is tested");
    assert!(parse_list(over.as_bytes()).is_err());
}

#[test]
fn the_authorization_values_are_read_as_the_fixture_says() {
    let f = fixture();
    let cases = f["authorizations"].as_array().expect("authorizations");
    assert_eq!(cases.len(), 17);
    for c in cases {
        let value = c["value"].as_str().expect("value");
        let got = presented(Some(value.as_bytes()));
        match c["key"].as_str() {
            Some(key) => assert_eq!(got, Ok(key.as_bytes()), "{value:?}"),
            None => assert_eq!(got, Err(error::API_KEY_MISSING), "{value:?}"),
        }
    }
    assert_eq!(presented(None), Err(error::API_KEY_MISSING));
}

#[test]
fn listed_finds_a_fingerprint_wherever_it_is() {
    let a = fingerprint(b"a");
    let b = fingerprint(b"b");
    let c = fingerprint(b"c");
    assert!(listed(&[a, b, c], &a));
    assert!(listed(&[a, b, c], &c), "the last entry");
    assert!(!listed(&[a, b], &c));
    assert!(!listed(&[], &a));
}

fn write(path: &str, text: &str) {
    // Written beside and renamed over, as the copy unit does.
    let staged = format!("{path}.new");
    std::fs::write(&staged, text).expect("write");
    std::fs::rename(&staged, path).expect("rename");
}

#[test]
fn the_fixtures_checks_through_a_list_on_disk() {
    let f = fixture();
    let checks = f["checks"].as_array().expect("checks");
    assert_eq!(checks.len(), 9);
    for c in checks {
        let path = crate::testkit::temp_file_path("api-keys");
        write(&path, c["list"].as_str().expect("list"));
        let keys = ApiKeys::file(&path);
        let got = keys.check(c["authorization"].as_str().map(str::as_bytes)).map_err(|r| r.code);
        let want = match c["outcome"].as_str().expect("outcome") {
            "ok" => Ok(()),
            code => Err(code),
        };
        assert_eq!(got.map_err(str::to_owned), want.map_err(str::to_owned), "{c}");
        let _ = std::fs::remove_file(&path);
    }
}

#[test]
fn an_absent_list_refuses_every_request() {
    let keys = ApiKeys::file(crate::testkit::temp_file_path("never-written"));
    assert_eq!(keys.check(Some(b"Bearer sk-occam-ci-test-0001")), Err(error::API_KEYS_UNAVAILABLE));
    assert_eq!(keys.check(None), Err(error::API_KEYS_UNAVAILABLE));
}

#[test]
fn off_checks_nothing() {
    assert_eq!(ApiKeys::Off.check(None), Ok(()));
}

#[test]
fn a_list_replaced_is_read_again_and_a_broken_one_refuses_until_fixed() {
    let path = crate::testkit::temp_file_path("api-keys");
    let one = hex(&fingerprint(b"one"));
    let two = hex(&fingerprint(b"two"));
    write(&path, &format!("{one}\n"));
    let keys = ApiKeys::file(&path);
    assert_eq!(keys.check(Some(b"Bearer one")), Ok(()));
    assert_eq!(keys.check(Some(b"Bearer two")), Err(error::API_KEY_REFUSED));
    write(&path, &format!("{two}\n"));
    assert_eq!(keys.check(Some(b"Bearer one")), Err(error::API_KEY_REFUSED), "a key removed is refused at once");
    assert_eq!(keys.check(Some(b"Bearer two")), Ok(()));
    write(&path, "not a list\n");
    assert_eq!(keys.check(Some(b"Bearer two")), Err(error::API_KEYS_UNAVAILABLE), "fail closed");
    write(&path, &format!("{one}\n{two}\n"));
    assert_eq!(keys.check(Some(b"Bearer one")), Ok(()));
    std::fs::remove_file(&path).expect("removed");
    assert_eq!(keys.check(Some(b"Bearer one")), Err(error::API_KEYS_UNAVAILABLE), "a list removed refuses");
}

#[test]
fn a_directory_is_not_a_list() {
    let dir = std::env::temp_dir();
    assert_eq!(ApiKeys::file(dir).check(Some(b"Bearer x")), Err(error::API_KEYS_UNAVAILABLE));
}
