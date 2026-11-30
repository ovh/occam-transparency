//! The two bindings of confidential Kubernetes, model A (K8S-BIND): the pod
//! nonce and the WireGuard peer nonce, both keyed by the cluster id.
//!
//! # The problem this closes
//!
//! In model A (`docs/specs/confidential-k8s.html`, sections 5 and 8, the
//! user's decisions of 2026-10-16) the node is the enclave: an oCCAM cVM
//! that enrols and attests like any other, and runs a kubelet joined to a
//! Kubernetes server that is **outside any enclave and untrusted**. A pod is
//! never enrolled; it asks the node's agent for an EAT whose `eat_nonce`
//! names it. The node's EAT alone proves the node, not which pod asked:
//! the pod nonce is what ties the result to one pod of one cluster, with the
//! key that pod holds and the images it runs. Likewise a node admits a
//! WireGuard peer only on an EAT whose `eat_nonce` binds the peer's public
//! key (K8S-NET), never on a key read from the Kubernetes API, which the
//! server could substitute.
//!
//! # Why this is a module
//!
//! For the reason [`crate::gpu_binding`] is: the agent will compute these
//! nonces (K8S-6, K8S-10) and a Relying Party or a peer node recomputes
//! them, and the recurring defect of this repository is two ends that agree
//! on a value and differ on its shape. So the rules live here, once;
//! `occam.k8s_binding` in the Python SDK is the independent half, written
//! from the specification's formulas, and both read
//! `control-plane/shared/tests/fixtures/k8s_binding.json`, whose vectors
//! `tools/testdata/k8s-binding-vectors.py` computed outside both (`--check`).
//!
//! # What is bound
//!
//! ```text
//! cluster_id    = SHA256(DER of ONE certificate: the cluster CA pinned in <id>-k8s-join)
//! pod_nonce     = SHA256("occam/k8s-pod/v1\0"
//!                        ‖ cluster_id (32 bytes)
//!                        ‖ u32_be(len) ‖ namespace
//!                        ‖ u32_be(len) ‖ pod UID
//!                        ‖ u32_be(len) ‖ DER SubjectPublicKeyInfo of the pod's key
//!                        ‖ u32_be(n) ‖ for each image of the SET, sorted by bytes,
//!                                      without duplicates: u32_be(len) ‖ image)
//! wg_peer_nonce = SHA256("occam/k8s-wg/v1\0"
//!                        ‖ cluster_id (32 bytes)
//!                        ‖ u32_be(len) ‖ node name
//!                        ‖ WireGuard public key (32 bytes, X25519))
//! eat_nonce     = base64url without padding of the 32 bytes: 43 characters
//! ```
//!
//! - `cluster_id` is the usual SHA-256 fingerprint of one certificate's DER
//!   (`openssl x509 -outform der | sha256sum`), with no domain tag. Never a
//!   PEM, never a bundle: the hash a k3s join token carries (`K10<hash>`)
//!   is over the PEM bundle and is not this value. The node takes the CA from
//!   the join secret oCCAM released to it, never from a server's answer.
//! - Every image is exactly `sha256:` followed by 64 lowercase hexadecimal
//!   characters ([`is_image_digest`]): a tag, a repository, upper case or
//!   another algorithm is refused. The images form a set: sorted by their
//!   bytes and without duplicates *inside* [`pod_nonce`], so that the order
//!   a caller lists them in, and a container repeated, never move the nonce.
//! - Texts (the namespace, the pod UID, the node name) enter as their UTF-8
//!   bytes as given, never normalised. Every variable field is
//!   length-prefixed, as [`crate::measurement`]'s encoding is, so no byte can
//!   move between two fields without changing the nonce.
//! - The 32 bytes go into an EAT as `eat_nonce` in base64url without padding,
//!   43 characters ([`EAT_NONCE_CHARS`]), which lies inside
//!   [`crate::relying_party_nonce`]'s bound (11 to 86 characters, 8 to 64
//!   bytes): the agent encodes it with `crypto::base64url_encode`, the one
//!   base64url of this crate, and this module carries no second one.
//!
//! The refusals are checked in a fixed order, the same in both halves:
//! an empty namespace, an empty pod UID, an empty pod key, no image, an image
//! that is not a bare digest; for WireGuard an empty node name; and last a
//! length a `u32` cannot carry ([`Refusal`]). A pod that breaks two rules is
//! refused under the earlier one, and the fixture holds every pair that can
//! compete; no image and an image that is not a digest never compete, since
//! an empty list has no image to refuse.
//!
//! # What this does not prove
//!
//! - The namespace, the pod UID and the node name are those the untrusted
//!   Kubernetes server gave: they name the pod or the node for a Relying
//!   Party, they prove nothing more. The image digests are enforced by the
//!   node's allowlist (K8S-5), not by this module.
//! - The nonce is deterministic and carries no freshness of its own: the
//!   freshness comes from the proof of possession of the pod's key (or the
//!   WireGuard peer's) and from the EAT's `iat` and `exp`. A pod EAT replayed
//!   within its lifetime by someone without the pod's key proves nothing.
//! - Which digest of an image (the manifest's or the configuration's) and
//!   which containers (init containers included or not) form the set is the
//!   caller's decision (K8S-6), not this module's.
//!
//! # Callers
//!
//! The agent's WireGuard admission socket (`data-plane/occam-agent/src/
//! k8s_wg.rs`, K8S-10, 2026-10-17) calls [`cluster_id`] and
//! [`wg_peer_nonce`]: `/wg-attest` for the node's own key and name,
//! `/wg-verify-peer` to recompute the nonce a peer's EAT must carry. The
//! agent's pod socket (`data-plane/occam-agent/src/pod_identity.rs`, K8S-6,
//! 2026-10-17) calls [`cluster_id`] and [`pod_nonce`] for `/pod-attest`. The
//! join nonce of the specification's option with an attested server
//! (K8S-SRV-05) is not written: it has no meaning while the server is
//! untrusted.
//!
//! # Standalone
//!
//! The production code imports sha2 and std only, which a test holds; the
//! tests read the fixture with serde_json and call this crate's base64url
//! and Relying Party nonce check, as `gpu_binding`'s do.
//!
//! Written 2026-10-16 (K8S-BIND); built and tested in WSL, not built on the
//! server; no caller.

use sha2::{Digest, Sha256};
use std::fmt;

/// The domain of [`pod_nonce`].
pub const POD_NONCE_DOMAIN: &[u8] = b"occam/k8s-pod/v1\0";
/// The domain of [`wg_peer_nonce`].
pub const WG_PEER_NONCE_DOMAIN: &[u8] = b"occam/k8s-wg/v1\0";

/// The length of a cluster id: a SHA-256 digest.
pub const CLUSTER_ID_LEN: usize = 32;
/// The length of a pod nonce and of a WireGuard peer nonce: a SHA-256 digest.
pub const NONCE_LEN: usize = 32;
/// The length of a WireGuard public key (X25519).
pub const WG_PUBLIC_KEY_LEN: usize = 32;
/// The length of a nonce as an EAT carries it, base64url without padding: 43.
pub const EAT_NONCE_CHARS: usize = (NONCE_LEN * 4).div_ceil(3);

/// What every image of a pod starts with: a bare SHA-256 digest.
pub const IMAGE_DIGEST_PREFIX: &str = "sha256:";
/// The number of lowercase hexadecimal characters after [`IMAGE_DIGEST_PREFIX`].
pub const IMAGE_DIGEST_HEX_LEN: usize = 64;

/// Why a nonce is refused: the first rule broken, in the order checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The pod's namespace is empty.
    NamespaceEmpty,
    /// The pod's UID is empty.
    PodUidEmpty,
    /// The pod's key (its DER SubjectPublicKeyInfo) is empty.
    PodKeyEmpty,
    /// The pod lists no image.
    NoImage,
    /// An image is not exactly `sha256:` and 64 lowercase hexadecimal characters.
    ImageNotDigest,
    /// The node name is empty.
    NodeNameEmpty,
    /// A field, or the count of images, a `u32` length prefix cannot carry.
    TooLong {
        /// The length that does not fit.
        len: usize,
    },
}

impl Refusal {
    /// The name the fixture and the Python SDK give it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NamespaceEmpty => "namespace_empty",
            Self::PodUidEmpty => "pod_uid_empty",
            Self::PodKeyEmpty => "pod_key_empty",
            Self::NoImage => "no_image",
            Self::ImageNotDigest => "image_not_digest",
            Self::NodeNameEmpty => "node_name_empty",
            Self::TooLong { .. } => "too_long",
        }
    }
}

/// One sentence per rule. It never repeats the input.
impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NamespaceEmpty => f.write_str("the pod's namespace is empty"),
            Self::PodUidEmpty => f.write_str("the pod's UID is empty"),
            Self::PodKeyEmpty => f.write_str("the pod's key (its DER SubjectPublicKeyInfo) is empty"),
            Self::NoImage => f.write_str("the pod lists no image"),
            Self::ImageNotDigest => f.write_str(
                "an image of the pod is not a bare digest: each is exactly \"sha256:\" followed by 64 lowercase hexadecimal characters",
            ),
            Self::NodeNameEmpty => f.write_str("the node name is empty"),
            Self::TooLong { len } => write!(
                f,
                "a field of {len} bytes, or a count of {len}, exceeds what a u32 length prefix carries"
            ),
        }
    }
}

impl std::error::Error for Refusal {}

/// The pod a pod nonce names, each field as the agent reads it (K8S-6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pod<'a> {
    /// The pod's namespace, as the Kubernetes server gave it.
    pub namespace: &'a str,
    /// The pod's UID, as the Kubernetes server gave it.
    pub uid: &'a str,
    /// The DER SubjectPublicKeyInfo of the key the pod holds.
    pub key_spki_der: &'a [u8],
    /// The pod's images, each `sha256:` and 64 lowercase hexadecimal
    /// characters, in any order, duplicates allowed: they are bound as a set.
    pub images: &'a [&'a str],
}

fn finish(hash: Sha256) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&hash.finalize());
    out
}

fn be_u32(len: usize) -> Result<[u8; 4], Refusal> {
    u32::try_from(len).map(u32::to_be_bytes).map_err(|_| Refusal::TooLong { len })
}

/// The cluster id: the SHA-256 of the DER of ONE certificate, the cluster CA
/// pinned in the join secret.
///
/// A PEM, a bundle or an empty input are the caller's to refuse (K8S-2,
/// K8S-3): this function hashes the bytes it is given.
#[must_use]
pub fn cluster_id(ca_certificate_der: &[u8]) -> [u8; CLUSTER_ID_LEN] {
    let mut ca_hash = Sha256::new();
    ca_hash.update(ca_certificate_der);
    finish(ca_hash)
}

/// Whether `image` is exactly `sha256:` followed by 64 lowercase hexadecimal
/// characters.
#[must_use]
pub fn is_image_digest(image: &str) -> bool {
    image.strip_prefix(IMAGE_DIGEST_PREFIX).is_some_and(|hex| {
        hex.len() == IMAGE_DIGEST_HEX_LEN && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// The nonce a pod's EAT carries as `eat_nonce`.
///
/// `SHA256("occam/k8s-pod/v1\0" ‖ cluster_id ‖ u32_be(len) ‖ namespace ‖
/// u32_be(len) ‖ uid ‖ u32_be(len) ‖ key ‖ u32_be(n) ‖ for each image of the
/// sorted set: u32_be(len) ‖ image)`.
///
/// # Errors
///
/// The first [`Refusal`] the pod breaks, in this order: an empty namespace,
/// an empty UID, an empty key, no image, an image that is not a bare digest,
/// then a length a `u32` cannot carry.
pub fn pod_nonce(cluster_id: &[u8; CLUSTER_ID_LEN], pod: &Pod<'_>) -> Result<[u8; NONCE_LEN], Refusal> {
    if pod.namespace.is_empty() {
        return Err(Refusal::NamespaceEmpty);
    }
    if pod.uid.is_empty() {
        return Err(Refusal::PodUidEmpty);
    }
    if pod.key_spki_der.is_empty() {
        return Err(Refusal::PodKeyEmpty);
    }
    if pod.images.is_empty() {
        return Err(Refusal::NoImage);
    }
    if !pod.images.iter().all(|image| is_image_digest(image)) {
        return Err(Refusal::ImageNotDigest);
    }
    let mut images = pod.images.to_vec();
    images.sort_unstable();
    images.dedup();
    let mut pod_hash = Sha256::new();
    pod_hash.update(POD_NONCE_DOMAIN);
    pod_hash.update(cluster_id);
    pod_hash.update(be_u32(pod.namespace.len())?);
    pod_hash.update(pod.namespace);
    pod_hash.update(be_u32(pod.uid.len())?);
    pod_hash.update(pod.uid);
    pod_hash.update(be_u32(pod.key_spki_der.len())?);
    pod_hash.update(pod.key_spki_der);
    pod_hash.update(be_u32(images.len())?);
    for image in images {
        pod_hash.update(be_u32(image.len())?);
        pod_hash.update(image);
    }
    Ok(finish(pod_hash))
}

/// The nonce a WireGuard peer's EAT carries as `eat_nonce`.
///
/// `SHA256("occam/k8s-wg/v1\0" ‖ cluster_id ‖ u32_be(len) ‖ node_name ‖
/// wg_public_key)`.
///
/// # Errors
///
/// [`Refusal::NodeNameEmpty`] for an empty node name, then
/// [`Refusal::TooLong`] for a name a `u32` cannot carry.
pub fn wg_peer_nonce(
    cluster_id: &[u8; CLUSTER_ID_LEN],
    node_name: &str,
    wg_public_key: &[u8; WG_PUBLIC_KEY_LEN],
) -> Result<[u8; NONCE_LEN], Refusal> {
    if node_name.is_empty() {
        return Err(Refusal::NodeNameEmpty);
    }
    let mut peer_hash = Sha256::new();
    peer_hash.update(WG_PEER_NONCE_DOMAIN);
    peer_hash.update(cluster_id);
    peer_hash.update(be_u32(node_name.len())?);
    peer_hash.update(node_name);
    peer_hash.update(wg_public_key);
    Ok(finish(peer_hash))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::base64url_encode;
    use crate::relying_party_nonce;

    /// The vectors the SDK's `occam.k8s_binding` tests read too, written by
    /// `tools/testdata/k8s-binding-vectors.py`.
    const FIXTURE: &str = include_str!("../tests/fixtures/k8s_binding.json");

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

    fn cluster_of(v: &serde_json::Value) -> [u8; CLUSTER_ID_LEN] {
        unhex(text(v, "cluster_id")).try_into().expect("32 bytes")
    }

    fn images_of(v: &serde_json::Value) -> Vec<&str> {
        v["images"].as_array().expect("images").iter().map(|i| i.as_str().expect("an image")).collect()
    }

    fn pod_nonce_of(v: &serde_json::Value) -> Result<[u8; NONCE_LEN], Refusal> {
        let key = unhex(text(v, "pod_key_spki"));
        let images = images_of(v);
        let pod = Pod { namespace: text(v, "namespace"), uid: text(v, "pod_uid"), key_spki_der: &key, images: &images };
        pod_nonce(&cluster_of(v), &pod)
    }

    fn wg_of(v: &serde_json::Value) -> Result<[u8; NONCE_LEN], Refusal> {
        let key: [u8; WG_PUBLIC_KEY_LEN] = unhex(text(v, "wg_public_key")).try_into().expect("32 bytes");
        wg_peer_nonce(&cluster_of(v), text(v, "node_name"), &key)
    }

    fn digest(c: char) -> String {
        format!("{IMAGE_DIGEST_PREFIX}{}", c.to_string().repeat(IMAGE_DIGEST_HEX_LEN))
    }

    fn nonce(namespace: &str, uid: &str, key: &[u8], images: &[&str]) -> [u8; NONCE_LEN] {
        pod_nonce(&[7; CLUSTER_ID_LEN], &Pod { namespace, uid, key_spki_der: key, images }).expect("a valid pod")
    }

    #[test]
    fn k8s_domains_and_lengths_are_the_fixtures() {
        let f = fixture();
        assert_eq!(hex(POD_NONCE_DOMAIN), text(&f["domains"], "pod"));
        assert_eq!(hex(WG_PEER_NONCE_DOMAIN), text(&f["domains"], "wg"));
        assert_ne!(POD_NONCE_DOMAIN, WG_PEER_NONCE_DOMAIN);
        assert!(!POD_NONCE_DOMAIN.starts_with(WG_PEER_NONCE_DOMAIN));
        assert!(!WG_PEER_NONCE_DOMAIN.starts_with(POD_NONCE_DOMAIN));
        for (value, key) in [(CLUSTER_ID_LEN, "cluster_id_len"), (NONCE_LEN, "nonce_len"), (WG_PUBLIC_KEY_LEN, "wg_public_key_len")] {
            assert_eq!(value, 32);
            assert_eq!(f[key].as_u64().and_then(|n| usize::try_from(n).ok()), Some(value), "{key}");
        }
        assert_eq!(IMAGE_DIGEST_PREFIX, "sha256:");
        assert_eq!(IMAGE_DIGEST_PREFIX, text(&f, "image_digest_prefix"));
    }

    #[test]
    fn k8s_cluster_id_matches_the_fixture() {
        let vectors = fixture()["cluster_id"].as_array().expect("cluster_id vectors").clone();
        assert!(vectors.len() >= 2);
        for v in &vectors {
            assert_eq!(hex(&cluster_id(&unhex(text(v, "ca_der")))), text(v, "cluster_id"), "{}", text(v, "why"));
        }
    }

    #[test]
    fn k8s_pod_nonce_matches_the_fixture() {
        let vectors = fixture()["pod_nonce"].as_array().expect("pod_nonce vectors").clone();
        assert!(vectors.len() >= 13);
        for v in &vectors {
            let n = pod_nonce_of(v).unwrap_or_else(|r| panic!("{}: refused {r}", text(v, "why")));
            assert_eq!(hex(&n), text(v, "pod_nonce"), "{}", text(v, "why"));
            assert_eq!(base64url_encode(&n), text(v, "eat_nonce"), "{}", text(v, "why"));
        }
    }

    #[test]
    fn k8s_pod_nonce_refusals_match_the_fixture() {
        let f = fixture();
        let vectors = f["pod_nonce_refused"].as_array().expect("refused vectors").clone();
        assert!(vectors.len() >= 28);
        for v in &vectors {
            let refusal = pod_nonce_of(v).expect_err(text(v, "why"));
            assert_eq!(refusal.as_str(), text(v, "refusal"), "{}", text(v, "why"));
            let said = refusal.to_string();
            let mut inputs = images_of(v);
            inputs.extend([text(v, "namespace"), text(v, "pod_uid")]);
            // The prefix alone is an input the sentence names as the rule it
            // states, not a repetition of what was given.
            for input in inputs.into_iter().filter(|i| !i.is_empty() && *i != IMAGE_DIGEST_PREFIX) {
                assert!(!said.contains(input), "{}: the sentence repeats {input:?}", text(v, "why"));
            }
        }
        let all = [
            Refusal::NamespaceEmpty,
            Refusal::PodUidEmpty,
            Refusal::PodKeyEmpty,
            Refusal::NoImage,
            Refusal::ImageNotDigest,
            Refusal::NodeNameEmpty,
            Refusal::TooLong { len: 1 },
        ];
        let names: Vec<&str> = all.into_iter().map(Refusal::as_str).collect();
        let mut want: Vec<&str> = ["pod", "wg"]
            .iter()
            .flat_map(|k| f["refusals"][*k].as_array().expect("refusal names").iter().map(|n| n.as_str().expect("a name")))
            .collect();
        want.push("too_long");
        assert_eq!(names, want, "the refusals, in the order checked");
        assert!(all.iter().all(|r| !r.to_string().is_empty()));
    }

    #[test]
    fn k8s_wg_peer_nonce_matches_the_fixture() {
        let vectors = fixture()["wg_peer_nonce"].as_array().expect("wg vectors").clone();
        assert!(vectors.len() >= 6);
        for v in &vectors {
            let n = wg_of(v).unwrap_or_else(|r| panic!("{}: refused {r}", text(v, "why")));
            assert_eq!(hex(&n), text(v, "wg_peer_nonce"), "{}", text(v, "why"));
            assert_eq!(base64url_encode(&n), text(v, "eat_nonce"), "{}", text(v, "why"));
        }
    }

    #[test]
    fn k8s_wg_peer_nonce_refusals_match_the_fixture() {
        let vectors = fixture()["wg_peer_nonce_refused"].as_array().expect("wg refused vectors").clone();
        assert!(!vectors.is_empty(), "vectors is empty");
        for v in &vectors {
            let refusal = wg_of(v).expect_err(text(v, "why"));
            assert_eq!(refusal.as_str(), text(v, "refusal"), "{}", text(v, "why"));
        }
    }

    /// The 32 bytes as an EAT carries them are 43 characters, inside the
    /// Relying Party nonce's bound, so the service signs them as `eat_nonce`.
    #[test]
    fn k8s_eat_nonce_is_43_characters_inside_the_relying_party_bound() {
        let f = fixture();
        assert_eq!(EAT_NONCE_CHARS, 43);
        assert_eq!(f["eat_nonce_chars"].as_u64().and_then(|n| usize::try_from(n).ok()), Some(EAT_NONCE_CHARS));
        assert!((relying_party_nonce::MIN_BYTES..=relying_party_nonce::MAX_BYTES).contains(&NONCE_LEN));
        assert!((relying_party_nonce::MIN_CHARS..=relying_party_nonce::MAX_CHARS).contains(&EAT_NONCE_CHARS));
        let accepted = ["pod_nonce", "wg_peer_nonce"];
        let mut seen = 0;
        for key in accepted {
            for v in f[key].as_array().expect("vectors") {
                let eat = base64url_encode(&unhex(text(v, key)));
                assert_eq!(eat.len(), EAT_NONCE_CHARS);
                assert_eq!(relying_party_nonce::check(&eat), Ok(()), "{}", text(v, "why"));
                seen += 1;
            }
        }
        assert!(seen >= 19);
    }

    /// Each text the two nonces prefix with its length (the namespace, the
    /// pod UID, the node name) has an accepted vector whose UTF-8 length
    /// differs from its count of characters, so that a half counting
    /// characters rather than bytes fails on a vector, not only on the
    /// source-reading test below.
    #[test]
    fn k8s_every_text_has_a_vector_outside_ascii() {
        let f = fixture();
        let outside = |key: &str, field: &str| {
            f[key]
                .as_array()
                .expect("vectors")
                .iter()
                .any(|v| text(v, field).len() != text(v, field).chars().count())
        };
        assert!(outside("pod_nonce", "namespace"), "a namespace outside ASCII");
        assert!(outside("pod_nonce", "pod_uid"), "a pod UID outside ASCII");
        assert!(outside("wg_peer_nonce", "node_name"), "a node name outside ASCII");
    }

    #[test]
    fn k8s_images_are_a_sorted_set() {
        let (a, b, c) = (digest('a'), digest('b'), digest('c'));
        let (a, b, c) = (a.as_str(), b.as_str(), c.as_str());
        let key = [0x30, 0x01];
        let sorted = nonce("ns", "uid", &key, &[a, b]);
        assert_eq!(nonce("ns", "uid", &key, &[b, a]), sorted, "the order given does not matter");
        assert_eq!(nonce("ns", "uid", &key, &[a, b, a]), sorted, "a duplicate does not matter");
        assert_ne!(nonce("ns", "uid", &key, &[a, c]), sorted, "another digest is another nonce");
        assert_ne!(nonce("ns", "uid", &key, &[a]), sorted, "a digest less is another nonce");
    }

    /// Every field is bound, and every length prefix: the two collisions
    /// below hold when the namespace's or the UID's prefix is dropped.
    #[test]
    fn k8s_every_pod_field_is_bound() {
        let a = digest('a');
        let a = a.as_str();
        let key = [0x30, 0x01];
        let base = nonce("ns", "uid", &key, &[a]);
        assert_ne!(nonce("ns2", "uid", &key, &[a]), base, "the namespace");
        assert_ne!(nonce("ns", "uid2", &key, &[a]), base, "the UID");
        assert_ne!(nonce("ns", "uid", &[0x30, 0x02], &[a]), base, "the key");
        let other_cluster = pod_nonce(&[8; CLUSTER_ID_LEN], &Pod { namespace: "ns", uid: "uid", key_spki_der: &key, images: &[a] });
        assert_ne!(other_cluster.expect("valid"), base, "the cluster");
        assert_ne!(nonce("ab", "cd", &key, &[a]), nonce("abc", "d", &key, &[a]), "namespace and UID boundary");
        assert_ne!(nonce("u", "u1", &key, &[a]), nonce("u", "u10", &[0x01], &[a]), "UID and key boundary");
        assert_ne!(
            nonce("ab", "\0\0\0\u{1}u", &key, &[a]),
            nonce("ab\0\0\0\u{5}", "u", &key, &[a]),
            "the namespace's length prefix"
        );
        assert_ne!(
            nonce("ns", "u", &[0, 0, 0, 1, 0x30], &[a]),
            nonce("ns", "u\0\0\0\u{5}", &[0x30], &[a]),
            "the UID's length prefix"
        );
    }

    /// The length prefixes are 32 bits: a longer field is refused, never
    /// truncated into another prefix (a 4 GiB field is not allocated here:
    /// `be_u32` is what both functions ask, which the next test holds).
    #[test]
    fn k8s_a_length_beyond_u32_is_refused() {
        let max = usize::try_from(u32::MAX).expect("a 64-bit target");
        assert_eq!(be_u32(max), Ok([0xFF; 4]));
        assert_eq!(be_u32(0x0102_0304), Ok([1, 2, 3, 4]));
        let err = be_u32(max + 1).expect_err("refused");
        assert_eq!(err, Refusal::TooLong { len: max + 1 });
        assert_eq!(err.as_str(), "too_long");
        assert!(err.to_string().contains(&(max + 1).to_string()), "the message names the length");
    }

    fn body_of<'s>(source: &'s str, signature: &str) -> &'s str {
        let start = source.find(signature).unwrap_or_else(|| panic!("{signature} is in this file"));
        let len = source[start..].find("\n}").expect("the function ends with a closing brace");
        &source[start..start + len]
    }

    /// Both functions write each length through `be_u32(..)?`, and no length
    /// any other way: a cast would truncate a 4 GiB field into a prefix the
    /// fixture's lengths, all below 4 GiB, cannot tell apart.
    #[test]
    fn k8s_every_length_prefix_goes_through_be_u32() {
        let source = include_str!("k8s_binding.rs");
        let pod = body_of(source, "pub fn pod_nonce(");
        let wg = body_of(source, "pub fn wg_peer_nonce(");
        for prefix in [
            "be_u32(pod.namespace.len())?",
            "be_u32(pod.uid.len())?",
            "be_u32(pod.key_spki_der.len())?",
            "be_u32(images.len())?",
            "be_u32(image.len())?",
        ] {
            assert_eq!(pod.matches(prefix).count(), 1, "pod_nonce writes `{prefix}` once");
        }
        assert_eq!(wg.matches("be_u32(node_name.len())?").count(), 1);
        assert_eq!(pod.matches("be_u32(").count(), 5, "five length prefixes, each through be_u32");
        assert_eq!(wg.matches("be_u32(").count(), 1, "one length prefix, through be_u32");
        for body in [pod, wg] {
            for forbidden in ["as u32", "as u16", "as u8", "to_be_bytes", "u32::", "unwrap", "expect("] {
                assert!(!body.contains(forbidden), "a length written with `{forbidden}`");
            }
        }
    }

    /// The production code imports sha2 and std only, and names no sibling:
    /// what lets it be read, and type-checked, on its own.
    #[test]
    fn k8s_production_code_is_sha2_and_std_only() {
        let source = include_str!("k8s_binding.rs");
        let production: Vec<&str> = source
            .lines()
            .take_while(|line| line.trim() != "#[cfg(test)]")
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect();
        assert!(production.len() > 100, "the production code is read whole");
        for line in &production {
            for forbidden in ["crate::", "super::", "serde"] {
                assert!(!line.contains(forbidden), "production line names `{forbidden}`: {line}");
            }
            let t = line.trim_start();
            if t.starts_with("use ") {
                assert!(t.starts_with("use sha2::") || t.starts_with("use std::"), "{line}");
            }
        }
    }
}
