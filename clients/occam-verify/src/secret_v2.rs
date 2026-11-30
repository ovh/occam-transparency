//! Read a secret released to your enclave in `secret_wrap` v2 (2026-10-24).
//!
//! An **independent reimplementation**, written from RFC 9180 (HPKE) and
//! draft-ietf-hpke-pq-05 rather than from `occam_shared::secret_wrap`,
//! which uses the `hpke` crate: this file has its own key schedule, over
//! `RustCrypto`'s `x-wing` for the KEM alone. If the two disagree, the scheme
//! is under-specified, which is the bug worth knowing about.
//!
//! The scheme, restated so this file stands alone:
//!
//! ```text
//! suite      KEM 0x647a MLKEM768-X25519 (X-Wing), KDF 0x0001 HKDF-SHA256,
//!            AEAD 0x0002 AES-256-GCM; mode base (0x00), single-shot
//! info       "occam/secret-wrap/v2" || your X-Wing public key (1216 bytes)
//! aad        empty
//! wire       {"v": 2, "enc": base64url(1120 bytes), "ct": base64url(ct || tag)}
//!
//! shared_secret = X-Wing.Decap(enc, your seed)
//! suite_id      = "HPKE" || 0x647a || 0x0001 || 0x0002
//! LabeledExtract(salt, label, ikm)     = HKDF-Extract(salt, "HPKE-v1" || suite_id || label || ikm)
//! LabeledExpand(prk, label, info, L)   = HKDF-Expand(prk, u16(L) || "HPKE-v1" || suite_id || label || info, L)
//! context = 0x00 || LabeledExtract("", "psk_id_hash", "") || LabeledExtract("", "info_hash", info)
//! secret  = LabeledExtract(shared_secret, "secret", "")
//! key     = LabeledExpand(secret, "key", context, 32)
//! nonce   = LabeledExpand(secret, "base_nonce", context, 12)        (sequence 0)
//! plaintext = AES-256-GCM-open(key, nonce, ct, aad = "")
//! ```
//!
//! Your private key is the 32-byte X-Wing seed whose public key the enclave
//! registered at enrolment (the binding v3 commits to it).

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use hkdf::Hkdf;
use serde::Deserialize;
use sha2::Sha256;
use x_wing::kem::Decapsulate as _;
use x_wing::{Decapsulator as _, KeyExport as _};
use zeroize::Zeroizing;

use crate::secret::UnwrapError;

/// The domain separator of v2.
const DOMAIN: &[u8] = b"occam/secret-wrap/v2";

/// The HPKE identifiers of the suite.
const KEM_ID: u16 = 0x647a;
const KDF_ID: u16 = 0x0001;
const AEAD_ID: u16 = 0x0002;

/// X-Wing sizes.
const ENC_LEN: usize = 1120;
const TAG_LEN: usize = 16;

/// What the release returns in its `wrapped` field when it is v2.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WrappedSecretV2 {
    /// Scheme version: `2`.
    pub v: u8,
    /// The X-Wing encapsulation, base64url, 1120 bytes.
    pub enc: String,
    /// The AES-256-GCM output with its tag, base64url.
    pub ct: String,
}

/// The HPKE key schedule's outputs a single-shot open needs.
pub(crate) struct Schedule {
    pub(crate) key: Zeroizing<[u8; 32]>,
    pub(crate) base_nonce: [u8; 12],
}

fn suite_id(aead_id: u16) -> [u8; 10] {
    let mut id = [0u8; 10];
    id[..4].copy_from_slice(b"HPKE");
    id[4..6].copy_from_slice(&KEM_ID.to_be_bytes());
    id[6..8].copy_from_slice(&KDF_ID.to_be_bytes());
    id[8..].copy_from_slice(&aead_id.to_be_bytes());
    id
}

fn labeled_extract(suite: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut labeled = Vec::with_capacity(7 + suite.len() + label.len() + ikm.len());
    labeled.extend_from_slice(b"HPKE-v1");
    labeled.extend_from_slice(suite);
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(ikm);
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), &labeled);
    Zeroizing::new(prk.to_vec())
}

fn labeled_expand(suite: &[u8], prk: &[u8], label: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), UnwrapError> {
    let length = u16::try_from(out.len()).map_err(|_| UnwrapError::DecryptionFailed)?;
    let mut labeled = Vec::with_capacity(2 + 7 + suite.len() + label.len() + info.len());
    labeled.extend_from_slice(&length.to_be_bytes());
    labeled.extend_from_slice(b"HPKE-v1");
    labeled.extend_from_slice(suite);
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(info);
    Hkdf::<Sha256>::from_prk(prk)
        .map_err(|_| UnwrapError::DecryptionFailed)?
        .expand(&labeled, out)
        .map_err(|_| UnwrapError::DecryptionFailed)
}

/// The `secret` and the key schedule context of RFC 9180 section 5.1, base
/// mode, for `aead_id` (v2's is 0x0002; the draft's vector is 0x0003).
fn secret_and_context(shared_secret: &[u8], info: &[u8], suite: &[u8]) -> (Zeroizing<Vec<u8>>, Vec<u8>) {
    let psk_id_hash = labeled_extract(suite, b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract(suite, b"", b"info_hash", info);
    let mut context = Vec::with_capacity(1 + psk_id_hash.len() + info_hash.len());
    context.push(0x00);
    context.extend_from_slice(&psk_id_hash);
    context.extend_from_slice(&info_hash);
    (labeled_extract(suite, shared_secret, b"secret", b""), context)
}

/// The key and base nonce of RFC 9180 section 5.1, base mode.
pub(crate) fn key_schedule(shared_secret: &[u8], info: &[u8], aead_id: u16) -> Result<Schedule, UnwrapError> {
    let suite = suite_id(aead_id);
    let (secret, context) = secret_and_context(shared_secret, info, &suite);
    let mut key = Zeroizing::new([0u8; 32]);
    let mut base_nonce = [0u8; 12];
    labeled_expand(&suite, &secret, b"key", &context, key.as_mut())?;
    labeled_expand(&suite, &secret, b"base_nonce", &context, &mut base_nonce)?;
    Ok(Schedule { key, base_nonce })
}

/// Your X-Wing public key, from its seed: what the enclave registered.
#[must_use]
pub fn xwing_public_key(seed: &[u8; 32]) -> Vec<u8> {
    x_wing::DecapsulationKey::from(*seed).encapsulation_key().to_bytes().to_vec()
}

/// The X-Wing shared secret of `enc` under `seed`.
pub(crate) fn decapsulate(seed: &[u8; 32], enc: &[u8]) -> Result<Zeroizing<[u8; 32]>, UnwrapError> {
    let ct = x_wing::Ciphertext::try_from(enc).map_err(|_| UnwrapError::Malformed)?;
    let ss = x_wing::DecapsulationKey::from(*seed).decapsulate(&ct);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&ss);
    Ok(out)
}

/// Decrypt a v2 released secret with your enclave's X-Wing seed.
///
/// # Errors
///
/// [`UnwrapError::UnsupportedVersion`] for another version,
/// [`UnwrapError::Malformed`] for a field that does not parse (`enc` not
/// 1120 bytes, `ct` shorter than a tag), and [`UnwrapError::DecryptionFailed`]
/// for anything else.
pub fn unwrap_secret_v2(seed: &[u8; 32], wrapped: &WrappedSecretV2) -> Result<Zeroizing<Vec<u8>>, UnwrapError> {
    if wrapped.v != 2 {
        return Err(UnwrapError::UnsupportedVersion(wrapped.v));
    }
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let enc = engine.decode(&wrapped.enc).map_err(|_| UnwrapError::Malformed)?;
    let ct = engine.decode(&wrapped.ct).map_err(|_| UnwrapError::Malformed)?;
    if enc.len() != ENC_LEN || ct.len() < TAG_LEN {
        return Err(UnwrapError::Malformed);
    }
    let shared = decapsulate(seed, &enc)?;
    let mut info = Vec::with_capacity(DOMAIN.len() + 1216);
    info.extend_from_slice(DOMAIN);
    info.extend_from_slice(&xwing_public_key(seed));
    let schedule = key_schedule(shared.as_ref(), &info, AEAD_ID)?;
    let plaintext = Aes256Gcm::new((&*schedule.key).into())
        .decrypt(&Nonce::from(schedule.base_nonce), Payload { msg: &ct, aad: b"" })
        .map_err(|_| UnwrapError::DecryptionFailed)?;
    Ok(Zeroizing::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../../../control-plane/shared/tests/fixtures/secret_wrap.json");

    fn fixture() -> serde_json::Value {
        serde_json::from_str(FIXTURE).expect("the fixture is JSON")
    }

    fn hex(v: &serde_json::Value) -> Vec<u8> {
        let s = v.as_str().expect("a hex string");
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    fn seed_of(f: &serde_json::Value, name: &str) -> [u8; 32] {
        let r = f["v2"]["recipients"]
            .as_array()
            .expect("recipients")
            .iter()
            .find(|r| r["name"] == name)
            .expect("listed");
        hex(&r["seed"]).try_into().expect("32 bytes")
    }

    /// draft-ietf-hpke-pq-05 A.5.1, the values copied from the draft's text:
    /// the public key of the seed, the shared secret of `enc`, and this
    /// file's key schedule (with the vector's AEAD id, 0x0003) against the
    /// draft's `key`, `base_nonce` and `exporter_secret`.
    #[test]
    fn the_draft_a5_vector() {
        let a = &fixture()["anchor"];
        let seed: [u8; 32] = hex(&a["skRm"]).try_into().expect("32 bytes");
        assert_eq!(xwing_public_key(&seed), hex(&a["pkRm"]));
        let shared = decapsulate(&seed, &hex(&a["enc"])).expect("decapsulates");
        assert_eq!(shared.to_vec(), hex(&a["shared_secret"]));
        let s = key_schedule(shared.as_ref(), &hex(&a["info"]), 0x0003).expect("a schedule");
        assert_eq!(s.key.to_vec(), hex(&a["key"]));
        assert_eq!(s.base_nonce.to_vec(), hex(&a["base_nonce"]));
        let suite = suite_id(0x0003);
        let (secret, context) = secret_and_context(shared.as_ref(), &hex(&a["info"]), &suite);
        let mut exporter_secret = [0u8; 32];
        labeled_expand(&suite, &secret, b"exp", &context, &mut exporter_secret).expect("expands");
        assert_eq!(exporter_secret.to_vec(), hex(&a["exporter_secret"]));
        assert_eq!(hex(&a["encryptions"][0]["nonce"]), s.base_nonce.to_vec());
    }

    #[test]
    fn the_fixtures_accepted_vectors_open() {
        let f = fixture();
        for a in f["v2"]["accepted"].as_array().expect("accepted") {
            let seed = seed_of(&f, a["recipient"].as_str().expect("a recipient"));
            let w: WrappedSecretV2 = serde_json::from_value(a["wrapped"].clone()).expect("a v2 form");
            assert_eq!(unwrap_secret_v2(&seed, &w).expect("opens").to_vec(), hex(&a["plaintext"]), "{}", a["name"]);
            let mut info = DOMAIN.to_vec();
            info.extend_from_slice(&xwing_public_key(&seed));
            assert_eq!(info, hex(&a["info"]));
        }
    }

    #[test]
    fn the_fixtures_refused_vectors_are_refused_for_their_reason() {
        let f = fixture();
        let refused = f["v2"]["refused"].as_array().expect("refused");
        assert_eq!(refused.len(), 12);
        for r in refused {
            let seed = seed_of(&f, r["recipient"].as_str().expect("a recipient"));
            let w: WrappedSecretV2 = serde_json::from_value(r["wrapped"].clone()).expect("a v2 form");
            let got = unwrap_secret_v2(&seed, &w).unwrap_err();
            let want = match (r["error"].as_str(), w.v) {
                (Some("malformed"), 2) => UnwrapError::Malformed,
                (Some("malformed"), v) => UnwrapError::UnsupportedVersion(v),
                (Some("decryption_failed"), _) => UnwrapError::DecryptionFailed,
                other => panic!("unknown {other:?}"),
            };
            assert_eq!(got, want, "{}", r["name"]);
        }
    }

    /// The cross-check with the service's implementation: what
    /// `occam_shared::secret_wrap::wrap_v2` writes, this file reads.
    #[test]
    fn this_crate_reads_what_the_service_wrote_in_v2() {
        let seed = [0x5d; 32];
        let pk = xwing_public_key(&seed);
        let svc = occam_shared::secret_wrap::XWingSecretKey::from_seed(seed);
        assert_eq!(svc.public_key(), pk, "the two halves derive one public key");
        let wrapped = occam_shared::secret_wrap::wrap_v2(&pk, b"a weights key").expect("the service wraps");
        let over: WrappedSecretV2 =
            serde_json::from_str(&serde_json::to_string(&wrapped).expect("serialises")).expect("parses");
        assert_eq!(unwrap_secret_v2(&seed, &over).expect("opens").as_slice(), b"a weights key");
        assert_eq!(unwrap_secret_v2(&[0x5e; 32], &over).unwrap_err(), UnwrapError::DecryptionFailed);
    }
}
