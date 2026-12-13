//! A confidential Kubernetes node's join, network and pod secrets, signed by
//! the tenant (K8S-SIGNED, 2026-11-08; S-PODSIG, 2026-11-09).
//!
//! What authenticates `<id>-k8s-join`, `<id>-k8s-net` and `<id>-pod-<NAME>`
//! on the node.
//!
//! # The problem this closes
//!
//! A value released to a node is wrapped to the node's own public key
//! (`secret_wrap`), which anyone can wrap to. S-KEYCOMMIT (2026-11-07) closed
//! that for the values an image's builder knows, by measuring a commitment of
//! each ([`crate::key_commitment`]). The join and network secrets are rotated
//! without a new image (`occam-k8s join rotate`, `occam-k8s net set`, the
//! agent claiming them again every hour, K8S-2), so no commitment can be
//! measured for them: the host, which carries the releaser's HTTP, could hand
//! a node another k3s server, CA and token (the node then joins the host's
//! cluster) or other WireGuard pins, registries and decision-plane
//! measurements. Logic security review of 2026-11-07, row S-KEYCOMMIT.
//!
//! The tenant now signs each value with its policy key, the P-256 key that
//! signs its policy set, and the node verifies the signature under the key its
//! measured root pins by thumbprint (`OCCAM_K8S_POLICY_SIGNER` of
//! `/etc/occam-k8s/k8s-policy.env`, K8S-5b) before it writes anything.
//!
//! A pod's secret (`<id>-pod-<NAME>`, K8S-7) is stored after the build too,
//! by `occam-k8s pod-secret put`, and replaced with `--replace`: the Fable
//! security pass of 2026-11-09 (S-PODSIG) found it neither committed nor
//! signed, so in the key mode split the operator could replay the kept share
//! of a value the tenant replaced, or wrap its own. Since then it is signed
//! the same way, its kind `pod-<NAME>` (the builder's rule for a name,
//! [`crate::k8s_pod_secret::is_secret_name`]), each name with its own floor.
//!
//! The confidential inference gateway's API key list (`<id>-ci-api-keys`,
//! CI-2c) is an application secret the agent claims again every hour, so no
//! commitment can be measured for it either (`OCCAM_SECRETS_UNCOMMITTED`):
//! the Fable security pass of 2026-11-10 (S-CIKEYS) found that in the key
//! mode split the host could impose its own list. Since then it is signed the
//! same way, its kind `ci-api-keys`, under its own domain
//! [`CI_API_KEYS_DOMAIN`] ([`Kind::domain`]), and verified by an inference
//! node under the key its measured root pins (`OCCAM_CI_POLICY_SIGNER` of
//! `/etc/occam-ci/ci-policy.env`, the inference recipe's).
//!
//! # The format
//!
//! ```text
//! signing input = domain                      ("occam/k8s-secret/v1\0", or
//!                                               "occam/ci-api-keys/v1\0" for ci-api-keys)
//!                 ‖ u32_be(len) ‖ image id      (12 lowercase hex, ASCII)
//!                 ‖ u32_be(len) ‖ kind          ("k8s-join", "k8s-net", "pod-<NAME>" or "ci-api-keys")
//!                 ‖ u64_be(epoch)               (1 to 2^63 - 1)
//!                 ‖ u32_be(len) ‖ payload       (the bytes the node's readers read)
//! signature     = ECDSA P-256 / SHA-256 over the signing input, raw r ‖ s (64 bytes)
//! ```
//!
//! The stored value is the envelope, ASCII, each line ending with one LF, in
//! this order and no other:
//!
//! ```text
//! OCCAM-K8S-SIGNED/1
//! image=<12 lowercase hex>
//! kind=k8s-join|k8s-net|pod-<NAME>|ci-api-keys
//! epoch=<decimal, no sign, no leading zero>
//! key=<base64url, no padding, the 65-byte uncompressed SEC1 point>
//! signature=<base64url, no padding, r ‖ s>
//! payload=<base64url, no padding, 1 to MAX_PAYLOAD_BYTES bytes>
//! END
//! ```
//!
//! The node strips it and writes the payload alone, so `k8s_join.py`, the
//! network component and a pod read their formats unchanged.
//!
//! # The epoch, and the floor
//!
//! Each signed write carries an epoch the SDK makes strictly greater than the
//! last it signed for that image and kind (the time in milliseconds, or the
//! last plus one). A node keeps, per kind, the highest epoch it accepted and
//! the SHA-256 of that payload ([`judge`]): a lower epoch is refused (a
//! replay of an older value the tenant signed), the same epoch with another
//! payload is refused, the same epoch with the same payload is the value it
//! holds. The agent keeps that floor in memory and in the node's `/data`
//! volume ([`floor_line`], [`parse_floor_line`]).
//!
//! # Why this is a module
//!
//! Two sides must agree on one signing input: the SDK (`occam.k8s_secret_signature`,
//! the independent customer half, which signs) and this crate (the agent's
//! check). Both are held to `control-plane/shared/tests/fixtures/k8s_secret_signature.json`,
//! written by `tools/testdata/k8s-secret-signature-vectors.py` outside both
//! (`--check`).
//!
//! # What it does not prove
//!
//! That the value is the newest the tenant signed, on a node that has not
//! seen a newer one: a node's first claim takes any value the tenant signed
//! for its image (each image id is new, so never one signed before the image
//! existed). And the floor lives on `/data`: a host that puts back an older
//! copy of the whole encrypted volume puts back an older floor.

use sha2::{Digest, Sha256};

/// The envelope's first line.
pub const HEADER: &str = "OCCAM-K8S-SIGNED/1";

/// The domain separator, NUL included.
pub const DOMAIN: &[u8] = b"occam/k8s-secret/v1\0";

/// The domain separator of the inference gateway's API key list
/// (S-CIKEYS, 2026-11-10), NUL included: a list's signature is never a
/// Kubernetes secret's, nor the converse.
pub const CI_API_KEYS_DOMAIN: &[u8] = b"occam/ci-api-keys/v1\0";

/// The largest payload, in bytes: `occam.k8s_join.MAX_BYTES`, the bound of
/// the join secret's readers.
pub const MAX_PAYLOAD_BYTES: usize = 65536;

/// The largest envelope, in bytes: the payload in base64url and the lines
/// around it.
pub const MAX_ENVELOPE_BYTES: usize = MAX_PAYLOAD_BYTES / 3 * 4 + 1024;

/// The highest epoch: an `i64` reads it too.
pub const MAX_EPOCH: u64 = 0x7fff_ffff_ffff_ffff;

/// The prefix of a pod secret's kind, `pod-<NAME>` (S-PODSIG).
pub const POD_KIND_PREFIX: &str = "pod-";

/// What a signed secret is.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// `<id>-k8s-join`: the k3s server, its token and its CA.
    Join,
    /// `<id>-k8s-net`: the WireGuard pins, the egress registries.
    Net,
    /// `<id>-pod-<NAME>`: a pod's secret (K8S-7), signed since S-PODSIG
    /// (2026-11-09), its kind `pod-<NAME>`.
    Pod(PodSecret),
    /// `<id>-ci-api-keys`: the inference gateway's API key list (CI-2c),
    /// signed since S-CIKEYS (2026-11-10) under [`CI_API_KEYS_DOMAIN`].
    CiApiKeys,
}

/// A pod secret's kind, `pod-<NAME>`, its name held to the builder's rule
/// ([`crate::k8s_pod_secret::is_secret_name`]): made only by [`Self::new`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PodSecret(String);

impl PodSecret {
    /// The kind of the pod secret `name`, `None` for a name outside the
    /// builder's rule.
    #[must_use]
    pub fn new(name: &str) -> Option<Self> {
        crate::k8s_pod_secret::is_secret_name(name).then(|| Self(format!("{POD_KIND_PREFIX}{name}")))
    }

    /// The pod secret's own name, `<NAME>`.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.0[POD_KIND_PREFIX.len()..]
    }
}

impl Kind {
    /// Its name, in the signing input and the stored name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Join => "k8s-join",
            Self::Net => "k8s-net",
            Self::Pod(p) => &p.0,
            Self::CiApiKeys => "ci-api-keys",
        }
    }

    /// The domain its signing input starts with: [`CI_API_KEYS_DOMAIN`] for
    /// the API key list, [`DOMAIN`] for every Kubernetes secret.
    #[must_use]
    pub const fn domain(&self) -> &'static [u8] {
        match self {
            Self::CiApiKeys => CI_API_KEYS_DOMAIN,
            Self::Join | Self::Net | Self::Pod(_) => DOMAIN,
        }
    }

    /// The kind a name gives, `None` for another.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "k8s-join" => Some(Self::Join),
            "k8s-net" => Some(Self::Net),
            "ci-api-keys" => Some(Self::CiApiKeys),
            _ => s.strip_prefix(POD_KIND_PREFIX).and_then(PodSecret::new).map(Self::Pod),
        }
    }

    /// The image id and the kind of a stored name `<12 lowercase hex>-k8s-join`,
    /// `-k8s-net` or `-ci-api-keys`; `None` for any other name, a pod secret's included
    /// ([`Self::of_pod_stored_name`]): the claim loop of the configured
    /// secrets asks this one, and an application secret of a plain cVM may
    /// be named `pod-...`.
    #[must_use]
    pub fn of_stored_name(name: &str) -> Option<(&str, Self)> {
        let (id, rest) = name.split_at_checked(12)?;
        if !image_id_is_valid(id) {
            return None;
        }
        Some((id, Self::parse(rest.strip_prefix('-')?).filter(|k| !matches!(k, Self::Pod(_)))?))
    }

    /// The image id and the kind of a pod secret's stored name
    /// `<12 lowercase hex>-pod-<NAME>` ([`crate::k8s_pod_secret::stored_name`]);
    /// `None` for any other name.
    #[must_use]
    pub fn of_pod_stored_name(name: &str) -> Option<(&str, Self)> {
        let (id, rest) = name.split_at_checked(12)?;
        if !image_id_is_valid(id) {
            return None;
        }
        let pod = PodSecret::new(rest.strip_prefix(crate::k8s_pod_secret::POD_INFIX)?)?;
        Some((id, Self::Pod(pod)))
    }
}

/// Whether `id` is an image id: 12 lowercase hex characters.
#[must_use]
pub fn image_id_is_valid(id: &str) -> bool {
    id.len() == 12 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Why a signed secret was refused, in the order the rules are checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// Longer than [`MAX_ENVELOPE_BYTES`].
    #[error("the signed secret is longer than its bound")]
    TooLong,
    /// Not ASCII lines ending with LF.
    #[error("the signed secret is not ASCII lines each ending with LF")]
    Text,
    /// Not the header first.
    #[error("the signed secret does not start with OCCAM-K8S-SIGNED/1: an unsigned value, refused")]
    Header,
    /// A line missing, out of order, or another line.
    #[error("the signed secret's lines are not image, kind, epoch, key, signature, payload, END in that order")]
    Shape,
    /// The image id is not 12 lowercase hex.
    #[error("the signed secret's image id is not 12 lowercase hex")]
    ImageField,
    /// The kind is not `k8s-join`, `k8s-net`, `pod-<NAME>` or `ci-api-keys`.
    #[error("the signed secret's kind is not k8s-join, k8s-net, pod-<NAME> or ci-api-keys")]
    KindField,
    /// The epoch is not 1 to 2^63 - 1 in plain decimal.
    #[error("the signed secret's epoch is not 1 to 2^63 - 1 in plain decimal")]
    EpochField,
    /// The key is not a 65-byte uncompressed P-256 point in canonical base64url.
    #[error("the signed secret's key is not an uncompressed P-256 point in base64url")]
    KeyField,
    /// The signature is not 64 bytes in canonical base64url.
    #[error("the signed secret's signature is not r||s, 64 bytes in base64url")]
    SignatureField,
    /// The payload is empty, too long, or not canonical base64url.
    #[error("the signed secret's payload is not 1 to 65536 bytes in base64url")]
    PayloadField,
    /// Signed for another image.
    #[error("the signed secret is another image's")]
    OtherImage,
    /// Signed as the other kind.
    #[error("the signed secret is of another kind")]
    OtherKind,
    /// Signed by a key the node does not pin.
    #[error("the signed secret is signed by a key this node does not pin")]
    UnpinnedKey,
    /// The signature does not verify.
    #[error("the signed secret's signature does not verify")]
    BadSignature,
    /// Below the highest epoch the node accepted.
    #[error("the signed secret's epoch is below the highest this node accepted: an older value replayed")]
    Rollback,
    /// The highest epoch the node accepted, with another payload.
    #[error("the signed secret's epoch is the one this node accepted, with another payload")]
    EpochReused,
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
            Self::ImageField => "image_field",
            Self::KindField => "kind_field",
            Self::EpochField => "epoch_field",
            Self::KeyField => "key_field",
            Self::SignatureField => "signature_field",
            Self::PayloadField => "payload_field",
            Self::OtherImage => "other_image",
            Self::OtherKind => "other_kind",
            Self::UnpinnedKey => "unpinned_key",
            Self::BadSignature => "bad_signature",
            Self::Rollback => "rollback",
            Self::EpochReused => "epoch_reused",
        }
    }
}

/// The bytes the tenant signs.
///
/// # Panics
///
/// Never for a payload of at most [`MAX_PAYLOAD_BYTES`]: the lengths fit a
/// `u32` (the image id and the kind are short by construction).
#[must_use]
pub fn signing_input(image_id: &str, kind: &Kind, epoch: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = kind.domain().to_vec();
    for part in [image_id.as_bytes(), kind.as_str().as_bytes()] {
        out.extend_from_slice(&be_u32(part.len()));
        out.extend_from_slice(part);
    }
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
    /// The image id it names.
    pub image_id: String,
    /// Its kind.
    pub kind: Kind,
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
    // The payload is a secret (a k3s token): never in a log.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Envelope")
            .field("image_id", &self.image_id)
            .field("kind", &self.kind)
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
    let image = field(lines.next(), "image")?;
    let kind = field(lines.next(), "kind")?;
    let epoch = field(lines.next(), "epoch")?;
    let key = field(lines.next(), "key")?;
    let signature = field(lines.next(), "signature")?;
    let payload = field(lines.next(), "payload")?;
    if lines.next() != Some("END") || lines.next().is_some() {
        return Err(Refusal::Shape);
    }
    if !image_id_is_valid(image) {
        return Err(Refusal::ImageField);
    }
    let kind = Kind::parse(kind).ok_or(Refusal::KindField)?;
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
    Ok(Envelope { image_id: image.to_owned(), kind, epoch, public_key, signature, payload })
}

/// `1` to [`MAX_EPOCH`] in plain decimal: no sign, no leading zero.
pub(crate) fn parse_epoch(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 19 || s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok().filter(|e| (1..=MAX_EPOCH).contains(e))
}

/// The envelope's bytes (the SDK writes them; here for the tests and the
/// fixture's round trip).
#[must_use]
pub fn render(env: &Envelope) -> Vec<u8> {
    use crate::crypto::base64url_encode as b;
    format!(
        "{HEADER}\nimage={}\nkind={}\nepoch={}\nkey={}\nsignature={}\npayload={}\nEND\n",
        env.image_id,
        env.kind.as_str(),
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
    /// The payload, what the node writes.
    pub payload: Vec<u8>,
}

impl std::fmt::Debug for Verified {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Verified").field("epoch", &self.epoch).field("payload_len", &self.payload.len()).finish()
    }
}

/// Verify a stored value for the node of `image_id`, as `kind`, under the key
/// whose RFC 7638 thumbprint the node pins. Judges no epoch ([`judge`] does).
///
/// # Errors
///
/// [`Refusal`], in this order: [`parse`]'s, the image, the kind, the key, the
/// signature.
pub fn verify(bytes: &[u8], image_id: &str, kind: &Kind, pinned_thumbprint: &str) -> Result<Verified, Refusal> {
    use p256::ecdsa::signature::Verifier as _;
    use p256::ecdsa::{Signature, VerifyingKey};

    let env = parse(bytes)?;
    if env.image_id != image_id {
        return Err(Refusal::OtherImage);
    }
    if env.kind != *kind {
        return Err(Refusal::OtherKind);
    }
    let thumbprint = crate::policy_set_store::key_thumbprint(&env.public_key).ok_or(Refusal::KeyField)?;
    if !crate::crypto::constant_time_eq(thumbprint.as_bytes(), pinned_thumbprint.as_bytes()) {
        return Err(Refusal::UnpinnedKey);
    }
    let key = VerifyingKey::from_sec1_bytes(&env.public_key).map_err(|_| Refusal::KeyField)?;
    let sig = Signature::from_slice(&env.signature).map_err(|_| Refusal::SignatureField)?;
    key.verify(&signing_input(&env.image_id, &env.kind, env.epoch, &env.payload), &sig)
        .map_err(|_| Refusal::BadSignature)?;
    Ok(Verified { epoch: env.epoch, payload: env.payload })
}

/// The SHA-256 of a payload, what the floor remembers of it.
#[must_use]
pub fn payload_digest(payload: &[u8]) -> [u8; 32] {
    Sha256::digest(payload).into()
}

/// What the floor says of a verified value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FloorVerdict {
    /// Above the floor (or no floor yet): the floor becomes this epoch.
    Raise,
    /// The epoch and payload the node holds: nothing changes.
    Same,
}

/// The anti-rollback rule: `floor` the highest epoch accepted and its
/// payload's digest, `None` before the first.
///
/// # Errors
///
/// [`Refusal::Rollback`] below the floor, [`Refusal::EpochReused`] at the
/// floor with another payload.
pub fn judge(floor: Option<(u64, [u8; 32])>, epoch: u64, digest: &[u8; 32]) -> Result<FloorVerdict, Refusal> {
    match floor {
        None => Ok(FloorVerdict::Raise),
        Some((f, _)) if epoch > f => Ok(FloorVerdict::Raise),
        Some((f, d)) if epoch == f && crate::crypto::constant_time_eq(&d, digest) => Ok(FloorVerdict::Same),
        Some((f, _)) if epoch == f => Err(Refusal::EpochReused),
        Some(_) => Err(Refusal::Rollback),
    }
}

/// The floor as the agent persists it: `<epoch> <64 lowercase hex>` and LF.
#[must_use]
pub fn floor_line(epoch: u64, digest: &[u8; 32]) -> String {
    format!("{epoch} {}\n", to_hex(digest))
}

/// Read [`floor_line`]'s text back, strictly; `None` for anything else.
#[must_use]
pub fn parse_floor_line(text: &str) -> Option<(u64, [u8; 32])> {
    let (epoch, digest) = text.strip_suffix('\n')?.split_once(' ')?;
    let epoch = parse_epoch(epoch)?;
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    let mut out = [0u8; 32];
    for (o, [hi, lo]) in out.iter_mut().zip(digest.as_bytes().as_chunks::<2>().0) {
        *o = (nibble(*hi)? << 4) | nibble(*lo)?;
    }
    Some((epoch, out))
}

/// Lowercase hex.
#[must_use]
pub fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

const fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../tests/fixtures/k8s_secret_signature.json");

    fn fixture() -> serde_json::Value {
        serde_json::from_str(FIXTURE).expect("the fixture is JSON")
    }

    fn s<'a>(v: &'a serde_json::Value, k: &str) -> &'a str {
        v[k].as_str().unwrap_or_else(|| panic!("{k} is a string"))
    }

    fn unhex(h: &str) -> Vec<u8> {
        assert!(h.len().is_multiple_of(2), "hex of even length");
        h.as_bytes().as_chunks::<2>().0.iter().map(|[a, b]| (nibble(*a).expect("hex") << 4) | nibble(*b).expect("hex")).collect()
    }

    #[test]
    fn the_domain_and_header_are_the_fixtures() {
        let v = fixture();
        assert_eq!(unhex(s(&v, "domain_hex")), DOMAIN);
        assert_eq!(s(&v, "header"), HEADER);
        assert_eq!(v["max_payload_bytes"].as_u64(), u64::try_from(MAX_PAYLOAD_BYTES).ok());
        assert_eq!(u64::try_from(i64::MAX).ok(), Some(MAX_EPOCH));
    }

    #[test]
    fn every_accepted_vector_verifies_to_its_payload() {
        let v = fixture();
        let pinned = s(&v, "pinned_thumbprint");
        let accepted = v["accepted"].as_array().expect("accepted");
        assert!(accepted.len() >= 2);
        for c in accepted {
            let kind = Kind::parse(s(c, "kind")).expect("kind");
            let payload = unhex(s(c, "payload_hex"));
            let epoch = c["epoch"].as_u64().expect("epoch");
            assert_eq!(
                to_hex(&signing_input(s(c, "image_id"), &kind, epoch, &payload)),
                s(c, "signing_input_hex"),
                "{}",
                s(c, "name")
            );
            let env = s(c, "envelope").as_bytes();
            let got = verify(env, s(c, "image_id"), &kind, pinned).unwrap_or_else(|e| panic!("{}: {e}", s(c, "name")));
            assert_eq!(got.epoch, epoch);
            assert_eq!(got.payload, payload);
            // The envelope is the one this crate would write: one form.
            assert_eq!(render(&parse(env).expect("parses")), env);
            assert_eq!(to_hex(&payload_digest(&payload)), s(c, "payload_sha256"));
        }
    }

    #[test]
    fn every_refused_vector_is_refused_for_its_reason() {
        let v = fixture();
        let refused = v["refused"].as_array().expect("refused");
        assert!(refused.len() >= 10);
        for c in refused {
            let kind = Kind::parse(s(c, "expect_kind")).expect("kind");
            let got = verify(s(c, "envelope").as_bytes(), s(c, "expect_image_id"), &kind, s(c, "pinned_thumbprint"));
            assert_eq!(got.map_err(Refusal::code), Err(s(c, "refusal")), "{}", s(c, "name"));
        }
    }

    #[test]
    fn the_floor_is_the_fixtures() {
        let v = fixture();
        let cases = v["floor"].as_array().expect("floor");
        assert!(cases.len() >= 5);
        for c in cases {
            let floor = (!c["floor"].is_null()).then(|| {
                let d: [u8; 32] = unhex(s(&c["floor"], "digest")).try_into().expect("32");
                (c["floor"]["epoch"].as_u64().expect("epoch"), d)
            });
            let digest: [u8; 32] = unhex(s(c, "digest")).try_into().expect("32");
            let got = judge(floor, c["epoch"].as_u64().expect("epoch"), &digest);
            let want = s(c, "verdict");
            let got = match got {
                Ok(FloorVerdict::Raise) => "raise",
                Ok(FloorVerdict::Same) => "same",
                Err(e) => e.code(),
            };
            assert_eq!(got, want, "{}", s(c, "name"));
        }
    }

    #[test]
    fn the_floor_line_round_trips_and_refuses_the_rest() {
        let d = [0xabu8; 32];
        let line = floor_line(42, &d);
        assert_eq!(line, format!("42 {}\n", "ab".repeat(32)));
        assert_eq!(parse_floor_line(&line), Some((42, d)));
        for bad in [
            "42 ab\n".to_owned(),
            format!("42 {}", "ab".repeat(32)),
            format!("042 {}\n", "ab".repeat(32)),
            format!("0 {}\n", "ab".repeat(32)),
            format!("42 {}\n", "AB".repeat(32)),
            format!("42  {}\n", "ab".repeat(32)),
        ] {
            assert_eq!(parse_floor_line(&bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_stored_name_gives_its_image_and_kind_and_no_other_name_does() {
        assert_eq!(Kind::of_stored_name("0123456789ab-k8s-join"), Some(("0123456789ab", Kind::Join)));
        assert_eq!(Kind::of_stored_name("0123456789ab-k8s-net"), Some(("0123456789ab", Kind::Net)));
        for other in [
            "0123456789ab-root",
            "0123456789AB-k8s-join",
            "0123456789a-k8s-join",
            "0123456789abc-k8s-join",
            "0123456789ab-k8s-joinx",
            "0123456789abk8s-join",
            "0123456789ab-pod-k8s-join",
            "0123456789ab-pod-db",
        ] {
            assert_eq!(Kind::of_stored_name(other), None, "{other}");
        }
    }

    /// S-PODSIG: every stored name of the fixture gives the image and kind
    /// it names, through the reader of its family; a pod secret's name is
    /// never a join or network secret's, and the converse.
    #[test]
    fn the_stored_names_are_the_fixtures() {
        let v = fixture();
        let cases = v["stored_names"].as_array().expect("stored_names");
        assert!(cases.len() >= 8);
        for c in cases {
            let name = s(c, "name");
            let want = (!c["kind"].is_null()).then(|| (s(c, "image_id"), Kind::parse(s(c, "kind")).expect("kind")));
            let got = Kind::of_stored_name(name).or_else(|| Kind::of_pod_stored_name(name));
            assert_eq!(got, want, "{name}");
            if let Some((_, Kind::Pod(p))) = &got {
                assert_eq!(Kind::of_stored_name(name), None, "{name} read as a join or network secret");
                assert_eq!(p.name(), s(c, "pod_name"), "{name}");
            } else if got.is_some() {
                assert_eq!(Kind::of_pod_stored_name(name), None, "{name} read as a pod secret");
            }
        }
    }

    /// S-PODSIG: a pod secret's kind is `pod-` and a name of the builder's
    /// rule, nothing else.
    #[test]
    fn a_pod_kind_is_pod_and_a_name_of_the_builders_rule() {
        assert_eq!(Kind::parse("pod-db-password").map(|k| k.as_str().to_owned()), Some("pod-db-password".to_owned()));
        let long = format!("pod-{}", "a".repeat(128));
        assert!(Kind::parse(&long).is_some());
        let too_long = format!("pod-{}", "a".repeat(129));
        for bad in ["pod-", "pod-.x", "pod-a/b", "pod-a b", "Pod-x", "k8s-pod", too_long.as_str()] {
            assert_eq!(Kind::parse(bad), None, "{bad:?}");
        }
    }

    /// S-CIKEYS: the API key list is the kind `ci-api-keys`, its stored
    /// name `<id>-ci-api-keys`, and its signing input starts with its own
    /// domain, so that a Kubernetes secret's signature never verifies as a
    /// list's.
    #[test]
    fn the_api_key_list_is_its_own_kind_under_its_own_domain() {
        let v = fixture();
        assert_eq!(unhex(s(&v, "ci_api_keys_domain_hex")), CI_API_KEYS_DOMAIN);
        assert_eq!(Kind::parse("ci-api-keys"), Some(Kind::CiApiKeys));
        assert_eq!(Kind::of_stored_name("0123456789ab-ci-api-keys"), Some(("0123456789ab", Kind::CiApiKeys)));
        assert_eq!(Kind::of_pod_stored_name("0123456789ab-ci-api-keys"), None);
        let input = signing_input("0123456789ab", &Kind::CiApiKeys, 1, b"x");
        assert!(input.starts_with(CI_API_KEYS_DOMAIN), "{input:?}");
        assert!(signing_input("0123456789ab", &Kind::Join, 1, b"x").starts_with(DOMAIN));
        assert!(v["accepted"].as_array().expect("accepted").iter().any(|c| s(c, "kind") == "ci-api-keys"));
    }

    #[test]
    fn the_epoch_is_plain_decimal_from_one_to_i64_max() {
        assert_eq!(parse_epoch("1"), Some(1));
        assert_eq!(parse_epoch("9223372036854775807"), Some(MAX_EPOCH));
        for bad in ["", "0", "01", "+1", "-1", "9223372036854775808", "18446744073709551615", "1 "] {
            assert_eq!(parse_epoch(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_debug_forms_never_carry_the_payload() {
        let v = fixture();
        let c = &v["accepted"][0];
        let env = parse(s(c, "envelope").as_bytes()).expect("parses");
        let secret = String::from_utf8_lossy(&env.payload).into_owned();
        let shown = format!("{env:?}");
        assert!(!shown.contains(&secret) && !shown.contains("K10"), "{shown}");
        let ver = Verified { epoch: env.epoch, payload: env.payload };
        assert!(!format!("{ver:?}").contains("K10"));
    }
}
