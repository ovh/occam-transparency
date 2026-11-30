//! A released key's commitment (S-KEYCOMMIT, 2026-11-07): what authenticates
//! a key or a secret an enclave receives.
//!
//! # The problem this closes
//!
//! A value released to an enclave is wrapped to the enclave's own public key
//! (`secret_wrap`), and that key is public: anyone can wrap a value of their
//! choice to it. The agent accepted any value that unwrapped, and the
//! initramfs formatted a `/data` volume without a LUKS header with whatever
//! key it got. The host carries the customer's releaser over plain HTTP and
//! can wipe the header, so in the key modes `split` and `customer`, the modes
//! that promise protection from the operator, it could impose its own `/data`
//! key, and substitute an application secret (a Kubernetes join secret among
//! them). Logic security review of 2026-11-07, row S-KEYCOMMIT.
//!
//! The image builder now writes, in the measured environment, a commitment
//! to each value it knows at build time, and the agent refuses a value whose
//! commitment differs before it writes it anywhere: a host that controls
//! every byte on the wire still cannot make an enclave accept a key the
//! builder did not make.
//!
//! # The formula
//!
//! ```text
//! commitment = SHA256("occam/key-commit/v1\0"
//!                     ‖ u32_be(len) ‖ name     (the stored name, UTF-8: <image id>-root)
//!                     ‖ u32_be(len) ‖ value)   (the raw bytes the agent writes)
//! ```
//!
//! written as 64 lowercase hex characters. A measured list carries several,
//! `name=hex,name=hex` (`OCCAM_SECRET_COMMITMENTS`, [`VAR`]), read by
//! [`Commitments::parse`] under the rules the fixture holds.
//!
//! # Why this is a module
//!
//! Three readers must agree on one value: this crate (the agent's check),
//! the image builder (`deployment/image/builder/build.py`, `key_commitment`,
//! which writes the commitments into `node.env` and `agent.env`) and the
//! initramfs (`deployment/image/image-init.sh`, which checks the disk keys
//! again before `cryptsetup`). All three are held to
//! `control-plane/shared/tests/fixtures/key_commitment.json`, written by
//! `tools/testdata/key-commitment-vectors.py` outside all of them
//! (`--check`).
//!
//! # What it does not prove
//!
//! That the value is secret: a commitment is a hash of the value with its
//! name, and the value is 64 random bytes for a disk key; for an application
//! secret of low entropy the measured environment (which anyone holding the
//! image reads) lets a guess be checked offline. An application secret with
//! a commitment should carry enough entropy for that.

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// The variable of the measured environment that carries the commitments.
pub const VAR: &str = "OCCAM_SECRET_COMMITMENTS";

/// The variable naming the secrets a build declared without a commitment
/// (their value set after the build): accepted as released, said so.
pub const UNCOMMITTED_VAR: &str = "OCCAM_SECRETS_UNCOMMITTED";

/// The domain separator, NUL included.
pub const DOMAIN: &[u8] = b"occam/key-commit/v1\0";

/// The longest name, in bytes.
pub const MAX_NAME_BYTES: usize = 192;

/// A commitment, 32 bytes.
pub type Commitment = [u8; 32];

/// The commitment of `value` under `name`.
///
/// # Errors
///
/// [`TooLong`] when `name` or `value` is longer than `u32::MAX` bytes: the
/// length prefix could not say it.
pub fn commitment(name: &str, value: &[u8]) -> Result<Commitment, TooLong> {
    let name_len = u32::try_from(name.len()).map_err(|_| TooLong)?;
    let value_len = u32::try_from(value.len()).map_err(|_| TooLong)?;
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(name_len.to_be_bytes());
    h.update(name.as_bytes());
    h.update(value_len.to_be_bytes());
    h.update(value);
    Ok(h.finalize().into())
}

/// A name or a value too long for its length prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a name or a value is longer than u32::MAX bytes")]
pub struct TooLong;

/// Why a measured list was refused, in the order the rules are checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ListRefusal {
    /// The list is empty: a measured variable that commits nothing.
    #[error("the list is empty")]
    Empty,
    /// An entry is not `name=hex` with both parts non-empty.
    #[error("an entry is not name=hex")]
    EntryShape,
    /// A name breaks the rule: 1 to 192 of A-Z a-z 0-9 . _ -, starting with
    /// a letter or a digit.
    #[error("a name is not 1 to 192 of A-Z a-z 0-9 . _ -, starting with a letter or a digit")]
    Name,
    /// A commitment is not 64 lowercase hex characters.
    #[error("a commitment is not 64 lowercase hex characters")]
    Hex,
    /// A name is given twice.
    #[error("a name is given twice")]
    Duplicate,
}

impl ListRefusal {
    /// The name the fixture gives it.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::EntryShape => "entry_shape",
            Self::Name => "name",
            Self::Hex => "hex",
            Self::Duplicate => "duplicate",
        }
    }
}

/// Whether `name` is a name a list may carry.
#[must_use]
pub fn name_is_valid(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_NAME_BYTES
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

fn parse_hex(s: &str) -> Option<Commitment> {
    let b = s.as_bytes();
    if b.len() != 64 || !b.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let nibble = |c: u8| if c.is_ascii_digit() { c - b'0' } else { c - b'a' + 10 };
    let mut out = [0u8; 32];
    for (o, pair) in out.iter_mut().zip(b.as_chunks::<2>().0) {
        *o = (nibble(pair[0]) << 4) | nibble(pair[1]);
    }
    Some(out)
}

/// A commitment as 64 lowercase hex characters.
#[must_use]
pub fn to_hex(c: &Commitment) -> String {
    use std::fmt::Write as _;
    c.iter().fold(String::with_capacity(64), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The commitments a measured environment carries, by name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Commitments(BTreeMap<String, Commitment>);

/// The verdict on a released value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The value is the one committed.
    Matches,
    /// No commitment names it: the list's owner decides whether that is
    /// admitted (the agent admits it only for a secret the measured
    /// environment declares uncommitted, or one it does not configure).
    NotCommitted,
}

/// A released value whose commitment differs from the measured one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the value released for {name} is not the one this image was built with: its commitment \
     differs from the measured one (a host or a releaser substituted it)"
)]
pub struct Mismatch {
    /// The secret's stored name.
    pub name: String,
}

impl Commitments {
    /// Read `name=hex,name=hex`.
    ///
    /// # Errors
    ///
    /// The first rule broken, in [`ListRefusal`]'s order, entry by entry
    /// from the left.
    pub fn parse(raw: &str) -> Result<Self, ListRefusal> {
        if raw.is_empty() {
            return Err(ListRefusal::Empty);
        }
        let mut map = BTreeMap::new();
        for entry in raw.split(',') {
            let (name, hexa) = entry.split_once('=').ok_or(ListRefusal::EntryShape)?;
            if name.is_empty() || hexa.is_empty() {
                return Err(ListRefusal::EntryShape);
            }
            if !name_is_valid(name) {
                return Err(ListRefusal::Name);
            }
            let c = parse_hex(hexa).ok_or(ListRefusal::Hex)?;
            if map.insert(name.to_owned(), c).is_some() {
                return Err(ListRefusal::Duplicate);
            }
        }
        Ok(Self(map))
    }

    /// No commitment at all (no measured list).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether `name` is committed.
    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }

    /// The committed names, in order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }

    /// The verdict on `value`, released for `name`.
    ///
    /// # Errors
    ///
    /// [`Mismatch`] when a commitment names `name` and `value` is not the
    /// value it commits to (a value too long to commit to is one).
    pub fn check(&self, name: &str, value: &[u8]) -> Result<Verdict, Mismatch> {
        let Some(expected) = self.0.get(name) else {
            return Ok(Verdict::NotCommitted);
        };
        let matches = commitment(name, value)
            .is_ok_and(|got| subtle::ConstantTimeEq::ct_eq(&got[..], &expected[..]).into());
        if matches {
            Ok(Verdict::Matches)
        } else {
            Err(Mismatch { name: name.to_owned() })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../tests/fixtures/key_commitment.json");

    fn fixture() -> serde_json::Value {
        serde_json::from_str(FIXTURE).expect("the fixture is JSON")
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
    }

    #[test]
    fn the_domain_is_the_fixtures() {
        assert_eq!(unhex(fixture()["domain_hex"].as_str().expect("domain")), DOMAIN);
    }

    #[test]
    fn every_commitment_is_the_fixtures() {
        let v = fixture();
        let cases = v["commitments"].as_array().expect("commitments");
        assert!(cases.len() >= 9);
        for c in cases {
            let name = c["name"].as_str().expect("name");
            let value = unhex(c["value_hex"].as_str().expect("value"));
            let want = c["commitment"].as_str().expect("commitment");
            assert_eq!(to_hex(&commitment(name, &value).expect("short")), want, "{name}");
        }
    }

    #[test]
    fn every_accepted_list_reads_as_the_fixture_says() {
        for case in fixture()["lists_accepted"].as_array().expect("accepted") {
            let raw = case["raw"].as_str().expect("raw");
            let got = Commitments::parse(raw).unwrap_or_else(|e| panic!("{raw}: {e}"));
            let entries = case["entries"].as_array().expect("entries");
            assert_eq!(got.0.len(), entries.len(), "{raw}");
            for e in entries {
                let name = e[0].as_str().expect("name");
                let hexa = e[1].as_str().expect("hex");
                assert_eq!(to_hex(&got.0[name]), hexa, "{raw}");
            }
        }
    }

    #[test]
    fn every_refused_list_is_refused_under_the_fixtures_rule() {
        for case in fixture()["lists_refused"].as_array().expect("refused") {
            let raw = case["raw"].as_str().expect("raw");
            let want = case["refusal"].as_str().expect("refusal");
            let got = Commitments::parse(raw).expect_err(raw);
            assert_eq!(got.code(), want, "{raw:?}");
        }
    }

    #[test]
    fn check_accepts_the_committed_value_only() {
        let v = fixture();
        let c = &v["commitments"][0];
        let name = c["name"].as_str().expect("name");
        let value = unhex(c["value_hex"].as_str().expect("value"));
        let list = Commitments::parse(&format!("{name}={}", c["commitment"].as_str().expect("c"))).expect("list");
        assert_eq!(list.check(name, &value), Ok(Verdict::Matches));
        let mut other = value.clone();
        other[0] ^= 1;
        assert_eq!(list.check(name, &other), Err(Mismatch { name: name.to_owned() }));
        assert_eq!(list.check(name, &value[..63]), Err(Mismatch { name: name.to_owned() }));
        // Another name: the commitment binds the name too.
        let renamed = Commitments::parse(&format!("x={}", c["commitment"].as_str().expect("c"))).expect("list");
        assert!(renamed.check("x", &value).is_err());
        assert_eq!(list.check("0123456789ab-data", &value), Ok(Verdict::NotCommitted));
    }

    #[test]
    fn the_mismatch_names_the_secret_and_the_substitution() {
        let text = Mismatch { name: "0123456789ab-data".to_owned() }.to_string();
        assert!(text.contains("0123456789ab-data"), "{text}");
        assert!(text.contains("substituted"), "{text}");
    }
}
