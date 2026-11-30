//! The binding of confidential inference (CI-2a): the nonce an inference
//! gateway's EAT carries to vouch for its HPKE key configuration.
//!
//! # The problem this closes
//!
//! In confidential inference (`docs/specs/confidential-inference.html`,
//! `docs/specs/confidential-inference-decisions.md`, Q-CI-08, the user's
//! decisions of 2026-10-22) a client's prompts are encrypted end to end
//! (OHTTP, RFC 9458) to an HPKE key born in the gateway of an attested cVM or
//! TD. The client's proxy must know, before it sends one byte, that the key
//! configuration it encrypts to is the one an attested VM of the expected
//! measurement asked a verdict for. The VM's EAT alone proves the VM, not the
//! key: this nonce is what ties the result to one key configuration, its
//! expiry, and the client's own freshness nonce. No claim is added to the
//! quote (Q-CI-08, v1): the gateway, a measured process and the only member
//! of the workload socket's group, has the agent sign the nonce into the EAT
//! as `eat_nonce`, as the demo relay (DEMO-6) and `k8s_binding::wg_peer_nonce`
//! do.
//!
//! # Why this is a module
//!
//! For the reason [`crate::k8s_binding`] is: the gateway will compute this
//! nonce (CI-2b) and the proxy recomputes it (CI-3a), and the recurring
//! defect of this repository is two ends that agree on a value and differ on
//! its shape. So the rule lives here, once; `occam.inference_binding` in the
//! Python SDK is the independent half, written from the decisions document's
//! formula, and both read
//! `control-plane/shared/tests/fixtures/inference_binding.json`, whose vectors
//! `tools/testdata/inference-binding-vectors.py` computed outside both
//! (`--check`). The demo page (CI-6) is to read the same fixture.
//!
//! # What is bound
//!
//! ```text
//! ci_key_nonce = SHA256("occam/ci-key/v1\0"
//!                       ‖ u32_be(len) ‖ key_config     (RFC 9458 section 3, its bytes as published)
//!                       ‖ u64_be(not_after)            (Unix seconds)
//!                       ‖ u32_be(len) ‖ client nonce)  (its base64url TEXT, as sent)
//! eat_nonce    = base64url without padding of the 32 bytes: 43 characters
//! ```
//!
//! - The key configuration is bound as the bytes the gateway publishes
//!   (`GET /ci/v1/keys`, CI-2b), never re-encoded: this module does not parse
//!   RFC 9458, it bounds the length only (1 to [`MAX_KEY_CONFIG_BYTES`]).
//!   Whether the bytes are a well-formed configuration of the one accepted
//!   suite (Q-CI-01) is the gateway's and the proxy's to check.
//! - `not_after` is the key's last second (Unix time), 8 bytes big-endian; 0
//!   is refused, since no key expires at the epoch and a field left at its
//!   default must not bind.
//! - The client nonce enters as its base64url TEXT, as the server nonce does
//!   in `gpu_binding::gpu_nonce`, and must be a Relying Party nonce: the one
//!   rule, [`crate::relying_party_nonce::check`], whose refusal this module
//!   carries ([`Refusal::Nonce`]); no second reading of it here.
//! - The 32 bytes go into an EAT as `eat_nonce` in base64url without padding,
//!   43 characters ([`EAT_NONCE_CHARS`]), inside
//!   [`crate::relying_party_nonce`]'s bound (11 to 86 characters): a test
//!   holds it.
//!
//! The refusals are checked in a fixed order, the same in both halves: an
//! empty key configuration, one longer than [`MAX_KEY_CONFIG_BYTES`], a
//! `not_after` of 0, then the client nonce under the Relying Party nonce's
//! own order (alphabet, length, encoding). An input that breaks two rules is
//! refused under the earlier one, and the fixture holds every pair that can
//! compete.
//!
//! # What this does not prove
//!
//! - That the private key never left the VM: only the review of the
//!   gateway's measured code says so (CI-KEY-03). The binding proves "a VM of
//!   this measurement asked, now, for a verdict over this key configuration".
//! - Freshness against the clock: whether `not_after` is still ahead, and
//!   whether the EAT's `iat` is recent, is the proxy's to check (Q-CI-05,
//!   Q-CI-07). The nonce is deterministic; the client nonce makes it the
//!   client's own.
//!
//! # Callers
//!
//! The gateway, `data-plane/occam-ci-gateway` (CI-2b, 2026-10-22:
//! `attestation::eat_nonce_for`); the proxy (CI-3a) recomputes it with the
//! SDK's half.
//!
//! # Not standalone
//!
//! The production code imports sha2 and std, and names one sibling,
//! [`crate::relying_party_nonce`], for the nonce's rule (a test holds that
//! exactly). That module decodes with `crate::crypto`, so this one is not
//! among those `tools/typecheck-no-linker.sh` checks alone.
//!
//! Written 2026-10-22 (CI-2a); built and tested in WSL, not built on the
//! server; no caller.

use crate::relying_party_nonce;
use sha2::{Digest, Sha256};
use std::fmt;

/// The domain of [`ci_key_nonce`].
pub const CI_KEY_NONCE_DOMAIN: &[u8] = b"occam/ci-key/v1\0";

/// The length of the nonce: a SHA-256 digest.
pub const NONCE_LEN: usize = 32;
/// The length of the nonce as an EAT carries it, base64url without padding: 43.
pub const EAT_NONCE_CHARS: usize = (NONCE_LEN * 4).div_ceil(3);

/// The longest key configuration bound, in bytes.
///
/// One RFC 9458 configuration
/// of the v1 suite (DHKEM(P-256), HKDF-SHA256, AES-256-GCM) is 74 bytes; 2048
/// leaves room for a post-quantum KEM's public key and a few suites, and keeps
/// every length far below what a `u32` prefix carries.
pub const MAX_KEY_CONFIG_BYTES: usize = 2048;

/// Why a nonce is refused: the first rule broken, in the order checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The key configuration is empty.
    KeyConfigEmpty,
    /// The key configuration is longer than [`MAX_KEY_CONFIG_BYTES`].
    KeyConfigTooLong {
        /// Its length in bytes.
        len: usize,
    },
    /// `not_after` is 0.
    NotAfterZero,
    /// The client nonce is not a Relying Party nonce.
    Nonce(relying_party_nonce::Refusal),
}

impl Refusal {
    /// The name the fixture and the Python SDK give it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KeyConfigEmpty => "key_config_empty",
            Self::KeyConfigTooLong { .. } => "key_config_too_long",
            Self::NotAfterZero => "not_after_zero",
            Self::Nonce(relying_party_nonce::Refusal::Alphabet) => "nonce_alphabet",
            Self::Nonce(relying_party_nonce::Refusal::Length) => "nonce_length",
            Self::Nonce(relying_party_nonce::Refusal::Encoding) => "nonce_encoding",
        }
    }
}

/// One sentence per rule. It never repeats the input.
impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyConfigEmpty => f.write_str("the key configuration is empty"),
            Self::KeyConfigTooLong { len } => write!(
                f,
                "the key configuration is {len} bytes, more than the {MAX_KEY_CONFIG_BYTES} bound"
            ),
            Self::NotAfterZero => f.write_str("the key's not_after is 0"),
            Self::Nonce(r) => write!(f, "the client nonce: {r}"),
        }
    }
}

impl std::error::Error for Refusal {}

fn finish(hash: Sha256) -> [u8; NONCE_LEN] {
    let mut out = [0u8; NONCE_LEN];
    out.copy_from_slice(&hash.finalize());
    out
}

/// A length both callers bounded first: the key configuration to
/// [`MAX_KEY_CONFIG_BYTES`], the nonce to the Relying Party nonce's 86
/// characters, both far below `u32::MAX` (a test holds it).
fn be_u32(len: usize) -> [u8; 4] {
    u32::try_from(len).map_or([0xFF; 4], u32::to_be_bytes)
}

/// The nonce a gateway's EAT carries as `eat_nonce` for `key_config`.
///
/// `SHA256("occam/ci-key/v1\0" ‖ u32_be(len) ‖ key_config ‖
/// u64_be(not_after) ‖ u32_be(len) ‖ client_nonce)`, the client nonce as its
/// base64url text.
///
/// # Errors
///
/// The first [`Refusal`] the inputs break, in this order: an empty key
/// configuration, one longer than [`MAX_KEY_CONFIG_BYTES`], a `not_after` of
/// 0, then a client nonce that is not a Relying Party nonce.
pub fn ci_key_nonce(key_config: &[u8], not_after: u64, client_nonce: &str) -> Result<[u8; NONCE_LEN], Refusal> {
    if key_config.is_empty() {
        return Err(Refusal::KeyConfigEmpty);
    }
    if key_config.len() > MAX_KEY_CONFIG_BYTES {
        return Err(Refusal::KeyConfigTooLong { len: key_config.len() });
    }
    if not_after == 0 {
        return Err(Refusal::NotAfterZero);
    }
    relying_party_nonce::check(client_nonce).map_err(Refusal::Nonce)?;
    let mut key_hash = Sha256::new();
    key_hash.update(CI_KEY_NONCE_DOMAIN);
    key_hash.update(be_u32(key_config.len()));
    key_hash.update(key_config);
    key_hash.update(not_after.to_be_bytes());
    key_hash.update(be_u32(client_nonce.len()));
    key_hash.update(client_nonce);
    Ok(finish(key_hash))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::base64url_encode;

    /// The vectors the SDK's `occam.inference_binding` tests read too,
    /// written by `tools/testdata/inference-binding-vectors.py`.
    const FIXTURE: &str = include_str!("../tests/fixtures/inference_binding.json");

    fn fixture() -> serde_json::Value {
        serde_json::from_str(FIXTURE).expect("the fixture is JSON")
    }

    fn text<'v>(v: &'v serde_json::Value, key: &str) -> &'v str {
        v[key].as_str().unwrap_or_else(|| panic!("{key} is a string in the fixture"))
    }

    fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len().is_multiple_of(2), "even hex");
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    fn hex(bytes: &[u8]) -> String {
        crate::measurement::hex_lower(bytes)
    }

    fn nonce_of(v: &serde_json::Value) -> Result<[u8; NONCE_LEN], Refusal> {
        let not_after = v["not_after"].as_u64().expect("not_after is a u64 in the fixture");
        ci_key_nonce(&unhex(text(v, "key_config")), not_after, text(v, "client_nonce"))
    }

    const NONCE: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

    fn n(key_config: &[u8], not_after: u64, client_nonce: &str) -> [u8; NONCE_LEN] {
        ci_key_nonce(key_config, not_after, client_nonce).expect("valid inputs")
    }

    #[test]
    fn ci_domain_and_lengths_are_the_fixtures() {
        let f = fixture();
        assert_eq!(hex(CI_KEY_NONCE_DOMAIN), text(&f, "domain"));
        assert_eq!(CI_KEY_NONCE_DOMAIN, b"occam/ci-key/v1\0");
        assert_eq!(f["nonce_len"].as_u64().and_then(|n| usize::try_from(n).ok()), Some(NONCE_LEN));
        assert_eq!(
            f["max_key_config_bytes"].as_u64().and_then(|n| usize::try_from(n).ok()),
            Some(MAX_KEY_CONFIG_BYTES)
        );
    }

    #[test]
    fn ci_key_nonce_matches_the_fixture() {
        let vectors = fixture()["ci_key_nonce"].as_array().expect("vectors").clone();
        assert!(vectors.len() >= 12);
        for v in &vectors {
            let got = nonce_of(v).unwrap_or_else(|r| panic!("{}: refused {r}", text(v, "why")));
            assert_eq!(hex(&got), text(v, "ci_key_nonce"), "{}", text(v, "why"));
            assert_eq!(base64url_encode(&got), text(v, "eat_nonce"), "{}", text(v, "why"));
        }
    }

    #[test]
    fn ci_key_nonce_refusals_match_the_fixture() {
        let f = fixture();
        let vectors = f["ci_key_nonce_refused"].as_array().expect("refused vectors").clone();
        assert!(vectors.len() >= 15);
        for v in &vectors {
            let refusal = nonce_of(v).expect_err(text(v, "why"));
            assert_eq!(refusal.as_str(), text(v, "refusal"), "{}", text(v, "why"));
            let said = refusal.to_string();
            let given = text(v, "client_nonce");
            if !given.is_empty() {
                assert!(!said.contains(given), "{}: the sentence repeats the nonce", text(v, "why"));
            }
        }
        let all = [
            Refusal::KeyConfigEmpty,
            Refusal::KeyConfigTooLong { len: MAX_KEY_CONFIG_BYTES + 1 },
            Refusal::NotAfterZero,
            Refusal::Nonce(relying_party_nonce::Refusal::Alphabet),
            Refusal::Nonce(relying_party_nonce::Refusal::Length),
            Refusal::Nonce(relying_party_nonce::Refusal::Encoding),
        ];
        let names: Vec<&str> = all.into_iter().map(Refusal::as_str).collect();
        let want: Vec<&str> =
            f["refusals"].as_array().expect("refusal names").iter().map(|n| n.as_str().expect("a name")).collect();
        assert_eq!(names, want, "the refusals, in the order checked");
        assert!(all.iter().all(|r| !r.to_string().is_empty()));
        // Every refusal has at least one refused vector of its own.
        for name in &want {
            assert!(
                vectors.iter().any(|v| text(v, "refusal") == *name),
                "no refused vector names {name}"
            );
        }
    }

    /// The 32 bytes as an EAT carries them are 43 characters, inside the
    /// Relying Party nonce's bound, so the service signs them as `eat_nonce`.
    #[test]
    fn ci_eat_nonce_is_43_characters_inside_the_relying_party_bound() {
        let f = fixture();
        assert_eq!(EAT_NONCE_CHARS, 43);
        assert_eq!(f["eat_nonce_chars"].as_u64().and_then(|n| usize::try_from(n).ok()), Some(EAT_NONCE_CHARS));
        assert!((relying_party_nonce::MIN_BYTES..=relying_party_nonce::MAX_BYTES).contains(&NONCE_LEN));
        assert!((relying_party_nonce::MIN_CHARS..=relying_party_nonce::MAX_CHARS).contains(&EAT_NONCE_CHARS));
        let mut seen = 0;
        for v in f["ci_key_nonce"].as_array().expect("vectors") {
            let eat = base64url_encode(&unhex(text(v, "ci_key_nonce")));
            assert_eq!(eat.len(), EAT_NONCE_CHARS);
            assert_eq!(relying_party_nonce::check(&eat), Ok(()), "{}", text(v, "why"));
            seen += 1;
        }
        assert!(seen >= 12);
    }

    /// Every field is bound. The length prefixes themselves are held by the
    /// fixture's vectors (a prefix dropped moves every one of them) and by
    /// the source-reading test below.
    #[test]
    fn ci_every_field_is_bound() {
        let base = n(b"\x01\x02\x03", 1_800_000_000, NONCE);
        assert_ne!(n(b"\x01\x02\x04", 1_800_000_000, NONCE), base, "the key configuration");
        assert_ne!(n(b"\x01\x02\x03", 1_800_000_001, NONCE), base, "not_after");
        assert_ne!(n(b"\x01\x02\x03", 1_800_000_000, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh4"), base, "the nonce");
        assert_ne!(n(b"\x01\x02\x03\x00", 1_800_000_000, NONCE), base, "a trailing zero byte of the key configuration");
    }

    /// Both lengths are bounded below what a `u32` carries before they are
    /// written, so `be_u32` never saturates on an accepted input.
    #[test]
    fn ci_the_bounds_fit_a_u32_prefix() {
        let max = usize::try_from(u32::MAX).expect("a 64-bit target");
        assert!(MAX_KEY_CONFIG_BYTES < max);
        assert!(relying_party_nonce::MAX_CHARS < max);
        assert_eq!(be_u32(MAX_KEY_CONFIG_BYTES), [0, 0, 8, 0]);
        assert_eq!(be_u32(0x0102_0304), [1, 2, 3, 4]);
    }

    /// The order is fixed: each pair of rules that can compete is refused
    /// under the earlier one, here and in the fixture.
    #[test]
    fn ci_the_refusals_come_in_order() {
        let big = vec![1u8; MAX_KEY_CONFIG_BYTES + 1];
        assert_eq!(ci_key_nonce(b"", 0, "+"), Err(Refusal::KeyConfigEmpty));
        assert_eq!(ci_key_nonce(&big, 0, "+"), Err(Refusal::KeyConfigTooLong { len: MAX_KEY_CONFIG_BYTES + 1 }));
        assert_eq!(ci_key_nonce(b"\x01", 0, "+"), Err(Refusal::NotAfterZero));
        assert_eq!(
            ci_key_nonce(b"\x01", 1, "+"),
            Err(Refusal::Nonce(relying_party_nonce::Refusal::Alphabet))
        );
        assert_eq!(ci_key_nonce(&big[..MAX_KEY_CONFIG_BYTES], 1, NONCE).map(|_| ()), Ok(()));
    }

    fn body_of<'s>(source: &'s str, signature: &str) -> &'s str {
        let start = source.find(signature).unwrap_or_else(|| panic!("{signature} is in this file"));
        let len = source[start..].find("\n}").expect("the function ends with a closing brace");
        &source[start..start + len]
    }

    /// The function writes each length through `be_u32(..)` and `not_after`
    /// through `to_be_bytes`, and nothing any other way.
    #[test]
    fn ci_every_length_prefix_goes_through_be_u32() {
        let source = include_str!("inference_binding.rs");
        let body = body_of(source, "pub fn ci_key_nonce(");
        for prefix in ["be_u32(key_config.len())", "be_u32(client_nonce.len())", "not_after.to_be_bytes()"] {
            assert_eq!(body.matches(prefix).count(), 1, "ci_key_nonce writes `{prefix}` once");
        }
        assert_eq!(body.matches("be_u32(").count(), 2, "two length prefixes, each through be_u32");
        for forbidden in ["as u32", "as u64", "as u16", "as u8", "to_le_bytes", "unwrap", "expect("] {
            assert!(!body.contains(forbidden), "a length written with `{forbidden}`");
        }
    }

    /// The production code imports sha2 and std, and names one sibling, the
    /// Relying Party nonce's rule: no second reading of it here.
    #[test]
    fn ci_production_code_is_sha2_std_and_the_nonce_rule_only() {
        let source = include_str!("inference_binding.rs");
        let production: Vec<&str> = source
            .lines()
            .take_while(|line| line.trim() != "#[cfg(test)]")
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect();
        assert!(production.len() > 80, "the production code is read whole");
        for line in &production {
            for forbidden in ["super::", "serde", "base64", "is_ascii_alphanumeric"] {
                assert!(!line.contains(forbidden), "production line names `{forbidden}`: {line}");
            }
            if line.contains("crate::") {
                assert!(line.contains("crate::relying_party_nonce"), "production line names another sibling: {line}");
            }
            let t = line.trim_start();
            if t.starts_with("use ") {
                assert!(
                    t.starts_with("use sha2::")
                        || t.starts_with("use std::")
                        || t == "use crate::relying_party_nonce;",
                    "{line}"
                );
            }
        }
    }
}
