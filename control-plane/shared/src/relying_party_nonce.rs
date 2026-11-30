//! The Relying Party nonce a result may carry, in one place (2026-10-06).
//!
//! A Relying Party that wants a result about *now* gives the enclave a nonce.
//! The agent sends it as `AttestRequest.nonce`, and api-gw signs it into the
//! result's `eat_nonce` and `nonce` claims (RFC 9711 section 4.1). Until
//! 2026-10-06 api-gw signed any string it was sent there, of any length: the
//! agent checked the nonces it relayed with a rule of its own
//! (`relying_party_nonce_is_valid`, 2026-09-24), and nothing held the service
//! to that rule, nor the rule to anything a Relying Party could read.
//!
//! # The bound
//!
//! A nonce is **11 to 86 characters of the base64url alphabet without
//! padding (RFC 4648 section 5), the canonical encoding of 8 to 64 bytes**:
//!
//! - **8 to 64 bytes** is RFC 9711's bound for an EAT nonce as a byte string
//!   (CBOR), and 8 bytes are the fewest that can carry the 64 bits of entropy
//!   it requires.
//! - **base64url text**, because a JSON EAT carries the nonce as a text
//!   string, which RFC 9711 bounds to 8 to 88 bytes: 11 to 86 lies inside it,
//!   so every accepted nonce is a valid JSON `eat_nonce`, and decodes to a
//!   valid CBOR one. It is also what every sender writes today: the share
//!   releaser's `GET /nonce` (32 bytes, 43 characters, in the SDK and
//!   `tools/share-releaser.py` alike), and the agent's workload socket and
//!   attestation client, whose own check (`relying_party_nonce_is_valid`,
//!   2026-09-24) accepted exactly this set before it moved here.
//! - **canonical**: never 4n+1 characters, and the unused low bits of the last
//!   character zero (`crypto::base64url_decode` refuses both), so one byte
//!   string has one accepted spelling.
//!
//! # The order of the checks
//!
//! Alphabet, then length, then encoding, and a [`Refusal`] names the first
//! rule broken. The alphabet comes first because it is ASCII: once it holds, a
//! length in bytes (Rust's `str::len`) and in characters (Python's `len`) are
//! one number, so this module and the Python SDK's `occam.relying_party_nonce`
//! give the same refusal for every input. Both are held to
//! `tests/fixtures/relying_party_nonce.json`, whose verdicts were computed
//! outside both.
//!
//! # Who asks
//!
//! api-gw's `POST /v1/attest`, before the server nonce is spent (400
//! `OCCAM_ERR_014` with [`Refusal`]'s sentence), and the agent before it asks
//! the control plane for anything: its attestation client, its workload
//! socket (422) and the nonce a share releaser hands it. Written on
//! 2026-10-06, not built since.

use std::fmt;

/// The fewest bytes a nonce may encode: RFC 9711 section 4.1, 64 bits.
pub const MIN_BYTES: usize = 8;

/// The most bytes a nonce may encode: RFC 9711 section 4.1.
pub const MAX_BYTES: usize = 64;

/// The shortest accepted nonce in characters: [`MIN_BYTES`] in unpadded
/// base64url, 11.
pub const MIN_CHARS: usize = (MIN_BYTES * 4).div_ceil(3);

/// The longest accepted nonce in characters: [`MAX_BYTES`] in unpadded
/// base64url, 86.
pub const MAX_CHARS: usize = (MAX_BYTES * 4).div_ceil(3);

/// Why a nonce is refused: the first rule it breaks, in the order checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// A character outside `A-Z a-z 0-9 - _`: padding, standard base64's `+`
    /// and `/`, whitespace, a control character, anything outside ASCII.
    Alphabet,
    /// Fewer than [`MIN_CHARS`] or more than [`MAX_CHARS`] characters.
    Length,
    /// Not the canonical encoding of a byte string: a length of 4n+1, or
    /// unused bits set in the last character.
    Encoding,
}

impl Refusal {
    /// The name the fixture and the Python SDK give it: `alphabet`, `length`
    /// or `encoding`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Alphabet => "alphabet",
            Self::Length => "length",
            Self::Encoding => "encoding",
        }
    }

    /// What is wrong with the nonce, before the bound is stated.
    const fn fault(self) -> &'static str {
        match self {
            Self::Alphabet => "the nonce has a character outside the base64url alphabet",
            Self::Length => "the nonce is too short or too long",
            Self::Encoding => "the nonce is not the canonical base64url encoding of a byte string (its length is 4n+1, or its last character sets unused bits)",
        }
    }
}

/// The refusal and the bound, in one sentence: what the service's 400 and the
/// agent's refusals say. It never repeats the nonce.
impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}; a Relying Party nonce is {MIN_CHARS} to {MAX_CHARS} characters of A-Z, a-z, 0-9, '-' and '_' without padding, the canonical base64url encoding of {MIN_BYTES} to {MAX_BYTES} bytes (RFC 4648 section 5, RFC 9711 section 4.1)",
            self.fault()
        )
    }
}

impl std::error::Error for Refusal {}

/// Whether `nonce` may be signed into a result.
///
/// # Errors
///
/// The [`Refusal`] naming the first rule `nonce` breaks: the alphabet, then
/// the length, then the encoding.
pub fn check(nonce: &str) -> Result<(), Refusal> {
    if !nonce
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(Refusal::Alphabet);
    }
    if !(MIN_CHARS..=MAX_CHARS).contains(&nonce.len()) {
        return Err(Refusal::Length);
    }
    // Canonical: `base64url_decode` refuses a length of 4n+1 and a last
    // character with unused bits set. The bytes are not counted again: the
    // canonical encoding of MIN_CHARS..=MAX_CHARS characters is the encoding
    // of MIN_BYTES..=MAX_BYTES, which
    // `every_length_from_8_to_64_bytes_is_accepted_and_no_other` holds for
    // every length from 0 to 100 bytes. A second count could never refuse,
    // so no test could ever watch it fail.
    crate::crypto::base64url_decode(nonce)
        .map(drop)
        .map_err(|_| Refusal::Encoding)
}

#[cfg(test)]
mod tests {
    use super::{check, Refusal, MAX_BYTES, MAX_CHARS, MIN_BYTES, MIN_CHARS};

    /// The vectors api-gw's, the agent's and the Python SDK's tests read too.
    const FIXTURE: &str = include_str!("../tests/fixtures/relying_party_nonce.json");

    fn fixture() -> serde_json::Value {
        serde_json::from_str(FIXTURE).expect("the fixture is JSON")
    }

    fn bound(v: &serde_json::Value, key: &str) -> usize {
        v["bound"][key]
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or_else(|| panic!("bound.{key} is an integer in the fixture"))
    }

    /// The bound is RFC 9711's 8 to 64 bytes, in unpadded base64url, inside
    /// the 8 to 88 bytes RFC 9711 allows a JSON `eat_nonce`, and the fixture
    /// states the same four numbers.
    #[test]
    fn the_bound_is_rfc_9711s_and_the_fixture_states_it() {
        assert_eq!((MIN_BYTES, MAX_BYTES), (8, 64));
        assert_eq!((MIN_CHARS, MAX_CHARS), (11, 86));
        let json_text = 8..=88;
        assert!(json_text.contains(&MIN_CHARS), "inside RFC 9711's JSON text bound");
        assert!(json_text.contains(&MAX_CHARS), "inside RFC 9711's JSON text bound");
        let v = fixture();
        assert_eq!(bound(&v, "min_bytes"), MIN_BYTES);
        assert_eq!(bound(&v, "max_bytes"), MAX_BYTES);
        assert_eq!(bound(&v, "min_chars"), MIN_CHARS);
        assert_eq!(bound(&v, "max_chars"), MAX_CHARS);
    }

    /// Every vector gets the verdict the fixture gives it: accepted, or the
    /// first rule it breaks.
    #[test]
    fn every_vector_gets_the_fixtures_verdict() {
        let v = fixture();
        let vectors = v["vectors"].as_array().expect("vectors");
        assert!(vectors.len() >= 20, "the fixture holds its vectors");
        for case in vectors {
            let nonce = case["nonce"].as_str().expect("a nonce");
            let want = case["refusal"].as_str();
            let got = check(nonce).err().map(Refusal::as_str);
            assert_eq!(got, want, "{nonce:?}: {}", case["why"]);
        }
    }

    /// Every byte string of 8 to 64 bytes encodes to an accepted nonce, and
    /// no other length does.
    #[test]
    fn every_length_from_8_to_64_bytes_is_accepted_and_no_other() {
        for n in 0..=100 {
            let nonce = crate::crypto::base64url_encode(&vec![0xA5; n]);
            let accepted = (MIN_BYTES..=MAX_BYTES).contains(&n);
            assert_eq!(check(&nonce).is_ok(), accepted, "{n} bytes");
            if !accepted {
                assert_eq!(check(&nonce), Err(Refusal::Length), "{n} bytes");
            }
        }
    }

    /// Every refusal states the bound, and none repeats the nonce it refuses.
    #[test]
    fn every_refusal_names_the_bound() {
        let chars = format!("{MIN_CHARS} to {MAX_CHARS} characters");
        let bytes = format!("{MIN_BYTES} to {MAX_BYTES} bytes");
        for refusal in [Refusal::Alphabet, Refusal::Length, Refusal::Encoding] {
            let sentence = refusal.to_string();
            assert!(sentence.contains(&chars), "{sentence}");
            assert!(sentence.contains(&bytes), "{sentence}");
        }
        let nonce = "AAAAAAAAAA=";
        let refusal = check(nonce).expect_err("padding is refused");
        assert!(!refusal.to_string().contains(nonce));
    }
}
