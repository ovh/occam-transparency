//! A split secret's whole value, signed by the tenant (S-SPLITCOMMIT,
//! 2026-12-13).
//!
//! What authenticates a value released as two 2-of-2 shares
//! ([`crate::secret_split`]) when no measured commitment names it
//! ([`crate::key_commitment`]).
//!
//! # The problem this closes
//!
//! A split secret is recombined in the enclave by a bare XOR, and XOR carries
//! no integrity. The operator holds one share and controls the control
//! plane's release answer; the enclave's encryption key is public (it is
//! registered at enrolment), so the operator can wrap `held XOR delta` to it
//! and the enclave recombines `secret XOR delta`, a delta of the operator's
//! choice, without the tenant's key. Or answer `is_share: false` with a value
//! of its own. S-KEYCOMMIT (2026-11-07) closed that for the values an image's
//! builder knows, by measuring their commitment; a value stored after the
//! build (an application secret without `--secret-value`, a disk-bound node's
//! key, rotated without a new image) had no such check. Core security audit of
//! 2026-12-12, finding X-a31fbb6838, row S-SPLITCOMMIT.
//!
//! The tenant now signs the whole value, before it is split, with its policy
//! key (the P-256 key that signs its policy set), and an image or node built
//! since pins that key's RFC 7638 thumbprint in its measured environment
//! (`OCCAM_SPLIT_SIGNER`): its agent refuses a value no commitment names
//! unless it is this envelope, signed for that stored name by the pinned key.
//!
//! # The format
//!
//! ```text
//! signing input = "occam/split-value/v1\0"
//!                 ‖ u32_be(len) ‖ name         (the stored name, 1 to 192 of A-Z a-z 0-9 . _ -,
//!                                                starting with a letter or a digit: key_commitment's rule)
//!                 ‖ u64_be(epoch)              (1 to 2^63 - 1)
//!                 ‖ u32_be(len) ‖ payload      (1 to MAX_PAYLOAD_BYTES bytes, what the enclave writes)
//! signature     = ECDSA P-256 / SHA-256 over the signing input, raw r ‖ s (64 bytes)
//! ```
//!
//! The stored value (what is split) is the envelope, ASCII, each line ending
//! with one LF, in this order and no other:
//!
//! ```text
//! OCCAM-SPLIT-SIGNED/1
//! name=<the stored name>
//! epoch=<decimal, no sign, no leading zero>
//! key=<base64url, no padding, the 65-byte uncompressed SEC1 point>
//! signature=<base64url, no padding, r ‖ s>
//! payload=<base64url, no padding>
//! END
//! ```
//!
//! The same shape as `occam_shared::k8s_secret_signature`'s envelope, its
//! epoch read by the same function, the same key; its own header and domain,
//! so that neither signature verifies as the other. The agent strips the
//! envelope and writes the payload alone.
//!
//! # The epoch
//!
//! Each signed write carries an epoch the SDK makes strictly greater than the
//! last it signed for that name (the time in milliseconds). The agent keeps,
//! per name and in memory, the highest epoch it accepted with its payload's
//! digest, judged by [`crate::k8s_secret_signature::judge`] (one rule): a
//! wrapped answer recorded earlier in the same run (the enclave's key is the
//! same until it restarts) cannot bring back an older value.
//!
//! # Why this is a module
//!
//! Two sides must agree on one signing input: the SDK (`occam.split_signature`,
//! the independent customer half, which signs, and `tools/provision-disk-bound-node.py`
//! and `tools/split-secret.py` through it) and this crate (the agent's check).
//! Both are held to `control-plane/shared/tests/fixtures/split_signature.json`,
//! written by `tools/testdata/split-signature-vectors.py` outside both
//! (`--check`).
//!
//! # What it does not prove
//!
//! That the value is the newest the tenant signed for the name, across a
//! restart of the enclave (the floor lives in memory only); and that it was
//! signed for this image or node rather than another of the tenant's with the
//! same stored name (an image's names carry its image id; a disk-bound node's
//! `disk-data` does not). Both need both shares of an older or another value,
//! which the operator alone does not hold.

use crate::k8s_secret_signature::parse_epoch;

/// The envelope's first line.
pub const HEADER: &str = "OCCAM-SPLIT-SIGNED/1";

/// The domain separator, NUL included.
pub const DOMAIN: &[u8] = b"occam/split-value/v1\0";

/// The largest envelope, in bytes: [`crate::secret_split::MAX_SECRET_LEN`],
/// the most a split can carry.
pub const MAX_ENVELOPE_BYTES: usize = crate::secret_split::MAX_SECRET_LEN;

/// The largest payload, in bytes: its base64url and the longest lines around
/// it stay within [`MAX_ENVELOPE_BYTES`].
pub const MAX_PAYLOAD_BYTES: usize = 47 * 1024;

/// The variable of the measured environment that pins the signer's RFC 7638
/// thumbprint.
pub const SIGNER_VAR: &str = "OCCAM_SPLIT_SIGNER";

/// Why a signed value was refused, in the order the rules are checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// Longer than [`MAX_ENVELOPE_BYTES`].
    #[error("the signed value is longer than its bound")]
    TooLong,
    /// Not ASCII lines ending with LF.
    #[error("the signed value is not ASCII lines each ending with LF")]
    Text,
    /// Not the header first.
    #[error("the value does not start with OCCAM-SPLIT-SIGNED/1: an unsigned value, refused")]
    Header,
    /// A line missing, out of order, or another line.
    #[error("the signed value's lines are not name, epoch, key, signature, payload, END in that order")]
    Shape,
    /// The name breaks key_commitment's rule.
    #[error("the signed value's name is not 1 to 192 of A-Z a-z 0-9 . _ -, starting with a letter or a digit")]
    NameField,
    /// The epoch is not 1 to 2^63 - 1 in plain decimal.
    #[error("the signed value's epoch is not 1 to 2^63 - 1 in plain decimal")]
    EpochField,
    /// The key is not a 65-byte uncompressed P-256 point in canonical base64url.
    #[error("the signed value's key is not an uncompressed P-256 point in base64url")]
    KeyField,
    /// The signature is not 64 bytes in canonical base64url.
    #[error("the signed value's signature is not r||s, 64 bytes in base64url")]
    SignatureField,
    /// The payload is empty, too long, or not canonical base64url.
    #[error("the signed value's payload is not 1 to 48128 bytes in base64url")]
    PayloadField,
    /// Signed for another stored name.
    #[error("the signed value is another secret's: signed for another name")]
    OtherName,
    /// Signed by a key the enclave does not pin.
    #[error("the signed value is signed by a key this image does not pin")]
    UnpinnedKey,
    /// The signature does not verify.
    #[error("the signed value's signature does not verify")]
    BadSignature,
}

impl Refusal {
    /// The name the fixture gives it.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::TooLong => "too_long",
            Self::Text => "text",
            Self::Header => "header",
            Self::Shape => "shape",
            Self::NameField => "name_field",
            Self::EpochField => "epoch_field",
            Self::KeyField => "key_field",
            Self::SignatureField => "signature_field",
            Self::PayloadField => "payload_field",
            Self::OtherName => "other_name",
            Self::UnpinnedKey => "unpinned_key",
            Self::BadSignature => "bad_signature",
        }
    }
}

/// The bytes the tenant signs.
///
/// # Panics
///
/// Never for a name of at most 192 bytes and a payload of at most
/// [`MAX_PAYLOAD_BYTES`]: the lengths fit a `u32`.
#[must_use]
pub fn signing_input(name: &str, epoch: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = DOMAIN.to_vec();
    out.extend_from_slice(&be_u32(name.len()));
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&be_u32(payload.len()));
    out.extend_from_slice(payload);
    out
}

fn be_u32(n: usize) -> [u8; 4] {
    u32::try_from(n).unwrap_or(u32::MAX).to_be_bytes()
}

/// A parsed envelope, its signature not yet verified.
#[derive(Clone, PartialEq, Eq)]
pub struct Envelope {
    /// The stored name it names.
    pub name: String,
    /// Its epoch.
    pub epoch: u64,
    /// The signer's uncompressed SEC1 point.
    pub public_key: [u8; 65],
    /// The signature, r ‖ s.
    pub signature: [u8; 64],
    /// The payload.
    pub payload: Vec<u8>,
}

impl std::fmt::Debug for Envelope {
    // The payload is a secret: never in a log.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Envelope")
            .field("name", &self.name)
            .field("epoch", &self.epoch)
            .field("payload_len", &self.payload.len())
            .finish_non_exhaustive()
    }
}

fn field<'a>(line: Option<&'a str>, name: &str) -> Result<&'a str, Refusal> {
    line.and_then(|l| l.strip_prefix(name)).and_then(|l| l.strip_prefix('=')).ok_or(Refusal::Shape)
}

fn b64(value: &str, refusal: Refusal) -> Result<Vec<u8>, Refusal> {
    crate::crypto::base64url_decode(value).map_err(|_| refusal)
}

/// Read an envelope, strictly: [`Refusal`] for anything but the format of the
/// module documentation. Verifies nothing.
///
/// # Errors
///
/// [`Refusal`], in this order: the length, the text, the header, the lines,
/// then each field in its line's order.
pub fn parse(bytes: &[u8]) -> Result<Envelope, Refusal> {
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(Refusal::TooLong);
    }
    if !bytes.ends_with(b"\n") || bytes.iter().any(|&b| b != b'\n' && !(0x20..=0x7e).contains(&b)) {
        return Err(Refusal::Text);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Refusal::Text)?;
    let mut lines = text[..text.len() - 1].split('\n');
    if lines.next() != Some(HEADER) {
        return Err(Refusal::Header);
    }
    let name = field(lines.next(), "name")?;
    let epoch = field(lines.next(), "epoch")?;
    let key = field(lines.next(), "key")?;
    let signature = field(lines.next(), "signature")?;
    let payload = field(lines.next(), "payload")?;
    if lines.next() != Some("END") || lines.next().is_some() {
        return Err(Refusal::Shape);
    }
    if !crate::key_commitment::name_is_valid(name) {
        return Err(Refusal::NameField);
    }
    let epoch = parse_epoch(epoch).ok_or(Refusal::EpochField)?;
    let public_key: [u8; 65] = b64(key, Refusal::KeyField)?.try_into().map_err(|_| Refusal::KeyField)?;
    if public_key[0] != 0x04 || p256::ecdsa::VerifyingKey::from_sec1_bytes(&public_key).is_err() {
        return Err(Refusal::KeyField);
    }
    let signature: [u8; 64] =
        b64(signature, Refusal::SignatureField)?.try_into().map_err(|_| Refusal::SignatureField)?;
    let payload = b64(payload, Refusal::PayloadField)?;
    if payload.is_empty() || payload.len() > MAX_PAYLOAD_BYTES {
        return Err(Refusal::PayloadField);
    }
    Ok(Envelope { name: name.to_owned(), epoch, public_key, signature, payload })
}

/// The envelope's bytes (the SDK writes them; here for the tests and the
/// fixture's round trip).
#[must_use]
pub fn render(env: &Envelope) -> Vec<u8> {
    use crate::crypto::base64url_encode as b;
    format!(
        "{HEADER}\nname={}\nepoch={}\nkey={}\nsignature={}\npayload={}\nEND\n",
        env.name,
        env.epoch,
        b(&env.public_key),
        b(&env.signature),
        b(&env.payload)
    )
    .into_bytes()
}

/// A payload that verified, with its epoch.
#[derive(Clone, PartialEq, Eq)]
pub struct Verified {
    /// The epoch it was signed at.
    pub epoch: u64,
    /// The payload, what the enclave writes.
    pub payload: Vec<u8>,
}

impl std::fmt::Debug for Verified {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Verified").field("epoch", &self.epoch).field("payload_len", &self.payload.len()).finish()
    }
}

/// Verify a recombined value for the stored name `name` under the key whose
/// RFC 7638 thumbprint the image or node pins. Judges no epoch
/// ([`crate::k8s_secret_signature::judge`] does).
///
/// # Errors
///
/// [`Refusal`], in this order: [`parse`]'s, the name, the key, the signature.
pub fn verify(bytes: &[u8], name: &str, pinned_thumbprint: &str) -> Result<Verified, Refusal> {
    use p256::ecdsa::signature::Verifier as _;
    use p256::ecdsa::{Signature, VerifyingKey};

    let env = parse(bytes)?;
    if env.name != name {
        return Err(Refusal::OtherName);
    }
    let thumbprint = crate::policy_set_store::key_thumbprint(&env.public_key).ok_or(Refusal::KeyField)?;
    if !crate::crypto::constant_time_eq(thumbprint.as_bytes(), pinned_thumbprint.as_bytes()) {
        return Err(Refusal::UnpinnedKey);
    }
    let key = VerifyingKey::from_sec1_bytes(&env.public_key).map_err(|_| Refusal::KeyField)?;
    let sig = Signature::from_slice(&env.signature).map_err(|_| Refusal::SignatureField)?;
    key.verify(&signing_input(&env.name, env.epoch, &env.payload), &sig).map_err(|_| Refusal::BadSignature)?;
    Ok(Verified { epoch: env.epoch, payload: env.payload })
}

/// Whether `value` is an RFC 7638 thumbprint as a measured environment pins
/// one: 43 base64url characters (`OCCAM_K8S_POLICY_SIGNER`'s rule).
#[must_use]
pub fn thumbprint_is_valid(value: &str) -> bool {
    value.len() == 43 && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../tests/fixtures/split_signature.json");

    fn fixture() -> serde_json::Value {
        serde_json::from_str(FIXTURE).expect("the fixture is JSON")
    }

    fn s<'a>(v: &'a serde_json::Value, k: &str) -> &'a str {
        v[k].as_str().unwrap_or_else(|| panic!("{k} is a string"))
    }

    fn unhex(h: &str) -> Vec<u8> {
        assert!(h.len().is_multiple_of(2), "hex of even length");
        (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).expect("hex")).collect()
    }

    fn to_hex(bytes: &[u8]) -> String {
        crate::k8s_secret_signature::to_hex(bytes)
    }

    /// S-SPLITCOMMIT: the domain, the header and the bounds are the
    /// fixture's, and the largest envelope still splits.
    #[test]
    fn split_signed_the_domain_header_and_bounds_are_the_fixtures() {
        let v = fixture();
        assert_eq!(unhex(s(&v, "domain_hex")), DOMAIN);
        assert_eq!(s(&v, "header"), HEADER);
        assert_eq!(v["max_payload_bytes"].as_u64(), u64::try_from(MAX_PAYLOAD_BYTES).ok());
        assert_eq!(v["max_envelope_bytes"].as_u64(), u64::try_from(MAX_ENVELOPE_BYTES).ok());
        assert_ne!(DOMAIN, crate::k8s_secret_signature::DOMAIN);
        assert_ne!(HEADER, crate::k8s_secret_signature::HEADER);
    }

    /// S-SPLITCOMMIT: every accepted vector verifies to its payload, its
    /// signing input is the fixture's, and its envelope is the one form.
    #[test]
    fn split_signed_every_accepted_vector_verifies_to_its_payload() {
        let v = fixture();
        let pinned = s(&v, "pinned_thumbprint");
        let accepted = v["accepted"].as_array().expect("accepted");
        assert!(accepted.len() >= 4);
        for c in accepted {
            let name = s(c, "stored_name");
            let payload = unhex(s(c, "payload_hex"));
            let epoch = c["epoch"].as_u64().expect("epoch");
            assert_eq!(to_hex(&signing_input(name, epoch, &payload)), s(c, "signing_input_hex"), "{}", s(c, "name"));
            let env = s(c, "envelope").as_bytes();
            let got = verify(env, name, pinned).unwrap_or_else(|e| panic!("{}: {e}", s(c, "name")));
            assert_eq!(got.epoch, epoch);
            assert_eq!(got.payload, payload);
            assert_eq!(render(&parse(env).expect("parses")), env);
            assert!(env.len() <= MAX_ENVELOPE_BYTES);
        }
    }

    /// S-SPLITCOMMIT: every refused vector is refused for its reason, the
    /// XOR delta of the finding among them (`bad_signature`).
    #[test]
    fn split_signed_every_refused_vector_is_refused_for_its_reason() {
        let v = fixture();
        let refused = v["refused"].as_array().expect("refused");
        assert!(refused.len() >= 12);
        for c in refused {
            let got = verify(s(c, "envelope").as_bytes(), s(c, "expect_name"), s(c, "pinned_thumbprint"));
            assert_eq!(got.map_err(Refusal::code), Err(s(c, "refusal")), "{}", s(c, "name"));
        }
    }

    /// S-SPLITCOMMIT: a Kubernetes secret's envelope is never a split
    /// value's, nor the converse.
    #[test]
    fn split_signed_a_k8s_envelope_is_not_a_split_value() {
        let k = include_str!("../tests/fixtures/k8s_secret_signature.json");
        let k: serde_json::Value = serde_json::from_str(k).expect("JSON");
        let env = s(&k["accepted"][0], "envelope");
        assert_eq!(verify(env.as_bytes(), "0123456789ab-k8s-join", s(&k, "pinned_thumbprint")), Err(Refusal::Header));
        let v = fixture();
        let split = s(&v["accepted"][0], "envelope");
        assert_eq!(
            crate::k8s_secret_signature::verify(
                split.as_bytes(),
                "0123456789ab",
                &crate::k8s_secret_signature::Kind::Join,
                s(&v, "pinned_thumbprint")
            ),
            Err(crate::k8s_secret_signature::Refusal::Header)
        );
    }

    #[test]
    fn split_signed_a_thumbprint_is_43_base64url_characters() {
        let v = fixture();
        assert!(thumbprint_is_valid(s(&v, "pinned_thumbprint")));
        let bad: Vec<String> = vec![
            String::new(),
            "abc".to_owned(),
            "a".repeat(42),
            "a".repeat(44),
            format!("{}=", "a".repeat(42)),
            format!("{}+", "a".repeat(42)),
        ];
        for b in &bad {
            assert!(!thumbprint_is_valid(b), "{b:?}");
        }
    }

    #[test]
    fn split_signed_the_debug_forms_never_carry_the_payload() {
        let v = fixture();
        let env = parse(s(&v["accepted"][0], "envelope").as_bytes()).expect("parses");
        let secret = String::from_utf8_lossy(&env.payload).into_owned();
        assert!(!format!("{env:?}").contains(&secret));
        let ver = Verified { epoch: env.epoch, payload: env.payload };
        assert!(!format!("{ver:?}").contains(&secret));
    }
}
