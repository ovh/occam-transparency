//! Read a secret released to your enclave in `secret_wrap` v3 (2026-12-02).
//!
//! An **independent reimplementation**, written from RFC 9180 (HPKE),
//! draft-ietf-hpke-pq-05 and draft-irtf-cfrg-hybrid-kems rather than from
//! `occam_shared::secret_wrap`, which uses the `hpke` crate: this file has its
//! own seed expansion, its own hybrid combiner and its own key schedule, over
//! `RustCrypto`'s `ml-kem` (ML-KEM-1024) and `p384` (the ECDH) alone. If the
//! two disagree, the scheme is under-specified, which is the bug worth knowing
//! about.
//!
//! The scheme, restated so this file stands alone:
//!
//! ```text
//! suite      KEM 0x0051 MLKEM1024-P384, KDF 0x0002 HKDF-SHA384,
//!            AEAD 0x0002 AES-256-GCM; mode base (0x00), single-shot
//! info       "occam/secret-wrap/v3" || your MLKEM1024-P384 public key (1665 bytes)
//! aad        empty
//! wire       {"v": 3, "enc": base64url(1665 bytes), "ct": base64url(ct || tag)}
//!
//! your key   seed (32) -> SHAKE256(seed, 112): ML-KEM-1024 d || z = [0..64],
//!            P-384 scalar dk_T = OS2IP([64..112]) (refused if 0 or >= n)
//!            pk = ek_PQ (1568) || ek_T uncompressed (97)
//! enc        ct_PQ (1568) || ct_T uncompressed (97)
//! shared_secret = SHA3-256( ML-KEM-1024.Decaps(dk_PQ, ct_PQ)
//!                           || x(dk_T * ct_T) (48) || ct_T || ek_T || "MLKEM1024-P384" )
//! suite_id      = "HPKE" || 0x0051 || 0x0002 || 0x0002
//! LabeledExtract(salt, label, ikm)     = HKDF-SHA384-Extract(salt, "HPKE-v1" || suite_id || label || ikm)
//! LabeledExpand(prk, label, info, L)   = HKDF-SHA384-Expand(prk, u16(L) || "HPKE-v1" || suite_id || label || info, L)
//! context = 0x00 || LabeledExtract("", "psk_id_hash", "") || LabeledExtract("", "info_hash", info)
//! secret  = LabeledExtract(shared_secret, "secret", "")
//! key     = LabeledExpand(secret, "key", context, 32)
//! nonce   = LabeledExpand(secret, "base_nonce", context, 12)        (sequence 0)
//! plaintext = AES-256-GCM-open(key, nonce, ct, aad = "")
//! ```
//!
//! Your private key is the 32-byte seed whose public key the enclave
//! registered at enrolment (the binding v4 commits to it).

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use hkdf::Hkdf;
use ml_kem::{Decapsulate as _, KeyExport as _};
use p384::elliptic_curve::sec1::ToSec1Point as _;
use serde::Deserialize;
use sha2::Sha384;
use sha3::digest::Digest;
use zeroize::Zeroizing;

use crate::secret::UnwrapError;

/// The domain separator of v3.
const DOMAIN: &[u8] = b"occam/secret-wrap/v3";

/// The HPKE identifiers of the suite.
const KEM_ID: u16 = 0x0051;
const KDF_ID: u16 = 0x0002;
const AEAD_ID: u16 = 0x0002;

/// The hybrid KEM's label, the last input of its combiner.
const KEM_LABEL: &[u8] = b"MLKEM1024-P384";

/// MLKEM1024-P384 sizes.
const MLKEM_CT_LEN: usize = 1568;
const P384_POINT_LEN: usize = 97;
const ENC_LEN: usize = MLKEM_CT_LEN + P384_POINT_LEN;
const TAG_LEN: usize = 16;

/// What the release returns in its `wrapped` field when it is v3.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WrappedSecretV3 {
    /// Scheme version: `3`.
    pub v: u8,
    /// The MLKEM1024-P384 encapsulation, base64url, 1665 bytes.
    pub enc: String,
    /// The AES-256-GCM output with its tag, base64url.
    pub ct: String,
}

/// The two halves of a private key, expanded from its seed.
struct Expanded {
    dk_pq: ml_kem::DecapsulationKey1024,
    dk_t: p384::SecretKey,
}

fn expand(seed: &[u8; 32]) -> Result<Expanded, UnwrapError> {
    use shake::{ExtendableOutput as _, Update as _, XofReader as _};
    let mut xof = shake::Shake256::default();
    xof.update(seed);
    let mut reader = xof.finalize_xof();
    // Both halves are read straight into the types the two libraries take,
    // each inside `Zeroizing`: no plain array of the ML-KEM seed or of the
    // P-384 scalar is made on the way (until 2026-12-05 each was copied out
    // of its `Zeroizing` buffer into a temporary nothing wiped).
    let mut pq = Zeroizing::new(ml_kem::Seed::default());
    let mut t = Zeroizing::new(p384::FieldBytes::default());
    reader.read(pq.as_mut_slice());
    reader.read(t.as_mut_slice());
    // `from_seed` takes its seed by value: the one copy left is the
    // library's own argument.
    let dk_pq = ml_kem::DecapsulationKey1024::from_seed(*pq);
    // `from_bytes` refuses zero and a value not below the order: the one
    // candidate of draft-irtf-cfrg-hybrid-kems's RandomScalar for P-384.
    let dk_t = p384::SecretKey::from_bytes(&t).map_err(|_| UnwrapError::DecryptionFailed)?;
    Ok(Expanded { dk_pq, dk_t })
}

/// Your MLKEM1024-P384 public key, from its seed: what the enclave registered.
///
/// # Errors
///
/// [`UnwrapError::DecryptionFailed`] for a seed whose P-384 candidate is not a
/// scalar (about one seed in 2^190).
pub fn mlkem1024p384_public_key(seed: &[u8; 32]) -> Result<Vec<u8>, UnwrapError> {
    let e = expand(seed)?;
    let mut pk = e.dk_pq.encapsulation_key().to_bytes().to_vec();
    pk.extend_from_slice(e.dk_t.public_key().to_sec1_point(false).as_bytes());
    Ok(pk)
}

/// The hybrid shared secret of `enc` under `seed`.
fn decapsulate(seed: &[u8; 32], enc: &[u8]) -> Result<Zeroizing<[u8; 32]>, UnwrapError> {
    if enc.len() != ENC_LEN {
        return Err(UnwrapError::Malformed);
    }
    let (ct_pq, ct_t) = enc.split_at(MLKEM_CT_LEN);
    let e = expand(seed)?;
    let ct_pq = ml_kem::Ciphertext::<ml_kem::MlKem1024>::try_from(ct_pq).map_err(|_| UnwrapError::Malformed)?;
    let ss_pq = Zeroizing::new(e.dk_pq.decapsulate(&ct_pq));
    // 97 bytes: an uncompressed point or nothing (a compressed P-384 point is 49).
    let peer = p384::PublicKey::from_sec1_bytes(ct_t).map_err(|_| UnwrapError::DecryptionFailed)?;
    let ss_t = p384::ecdh::diffie_hellman(e.dk_t.to_nonzero_scalar(), peer.as_affine());
    let ek_t = e.dk_t.public_key().to_sec1_point(false);
    let mut combiner = <sha3::Sha3_256 as Digest>::new();
    Digest::update(&mut combiner, ss_pq.as_slice());
    Digest::update(&mut combiner, ss_t.raw_secret_bytes());
    Digest::update(&mut combiner, ct_t);
    Digest::update(&mut combiner, ek_t.as_bytes());
    Digest::update(&mut combiner, KEM_LABEL);
    // Written into the wiped buffer itself: `finalize()` would leave the
    // hybrid shared secret in a plain array of its own.
    let mut out = Zeroizing::new([0u8; 32]);
    Digest::finalize_into(combiner, (&mut *out).into());
    Ok(out)
}

/// The HPKE key schedule's outputs a single-shot open needs.
struct Schedule {
    key: Zeroizing<[u8; 32]>,
    base_nonce: [u8; 12],
}

fn suite_id() -> [u8; 10] {
    let mut id = [0u8; 10];
    id[..4].copy_from_slice(b"HPKE");
    id[4..6].copy_from_slice(&KEM_ID.to_be_bytes());
    id[6..8].copy_from_slice(&KDF_ID.to_be_bytes());
    id[8..].copy_from_slice(&AEAD_ID.to_be_bytes());
    id
}

fn labeled_extract(salt: &[u8], label: &[u8], ikm: &[u8]) -> Zeroizing<Vec<u8>> {
    let suite = suite_id();
    let mut labeled = Vec::with_capacity(7 + suite.len() + label.len() + ikm.len());
    labeled.extend_from_slice(b"HPKE-v1");
    labeled.extend_from_slice(&suite);
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(ikm);
    let (prk, _) = Hkdf::<Sha384>::extract(Some(salt), &labeled);
    Zeroizing::new(prk.to_vec())
}

fn labeled_expand(prk: &[u8], label: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), UnwrapError> {
    let suite = suite_id();
    let length = u16::try_from(out.len()).map_err(|_| UnwrapError::DecryptionFailed)?;
    let mut labeled = Vec::with_capacity(2 + 7 + suite.len() + label.len() + info.len());
    labeled.extend_from_slice(&length.to_be_bytes());
    labeled.extend_from_slice(b"HPKE-v1");
    labeled.extend_from_slice(&suite);
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(info);
    Hkdf::<Sha384>::from_prk(prk)
        .map_err(|_| UnwrapError::DecryptionFailed)?
        .expand(&labeled, out)
        .map_err(|_| UnwrapError::DecryptionFailed)
}

fn secret_and_context(shared_secret: &[u8], info: &[u8]) -> (Zeroizing<Vec<u8>>, Vec<u8>) {
    let psk_id_hash = labeled_extract(b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract(b"", b"info_hash", info);
    let mut context = Vec::with_capacity(1 + psk_id_hash.len() + info_hash.len());
    context.push(0x00);
    context.extend_from_slice(&psk_id_hash);
    context.extend_from_slice(&info_hash);
    (labeled_extract(shared_secret, b"secret", b""), context)
}

fn key_schedule(shared_secret: &[u8], info: &[u8]) -> Result<Schedule, UnwrapError> {
    let (secret, context) = secret_and_context(shared_secret, info);
    let mut key = Zeroizing::new([0u8; 32]);
    let mut base_nonce = [0u8; 12];
    labeled_expand(&secret, b"key", &context, key.as_mut())?;
    labeled_expand(&secret, b"base_nonce", &context, &mut base_nonce)?;
    Ok(Schedule { key, base_nonce })
}

/// Decrypt a v3 released secret with your enclave's MLKEM1024-P384 seed.
///
/// # Errors
///
/// [`UnwrapError::UnsupportedVersion`] for another version,
/// [`UnwrapError::Malformed`] for a field that does not parse (`enc` not
/// 1665 bytes, `ct` shorter than a tag), and [`UnwrapError::DecryptionFailed`]
/// for anything else.
pub fn unwrap_secret_v3(seed: &[u8; 32], wrapped: &WrappedSecretV3) -> Result<Zeroizing<Vec<u8>>, UnwrapError> {
    if wrapped.v != 3 {
        return Err(UnwrapError::UnsupportedVersion(wrapped.v));
    }
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let enc = engine.decode(&wrapped.enc).map_err(|_| UnwrapError::Malformed)?;
    let ct = engine.decode(&wrapped.ct).map_err(|_| UnwrapError::Malformed)?;
    if enc.len() != ENC_LEN || ct.len() < TAG_LEN {
        return Err(UnwrapError::Malformed);
    }
    let shared = decapsulate(seed, &enc)?;
    let mut info = DOMAIN.to_vec();
    info.extend_from_slice(&mlkem1024p384_public_key(seed)?);
    let schedule = key_schedule(shared.as_ref(), &info)?;
    let plaintext = Aes256Gcm::new((&*schedule.key).into())
        .decrypt(&Nonce::from(schedule.base_nonce), Payload { msg: &ct, aad: b"" })
        .map_err(|_| UnwrapError::DecryptionFailed)?;
    Ok(Zeroizing::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../../../control-plane/shared/tests/fixtures/secret_wrap_v3.json");

    /// The review of 2026-12-05: the ML-KEM seed, the P-384 scalar and the
    /// hybrid shared secret never leave a `Zeroizing` buffer for a plain
    /// temporary. Memory hygiene only: the fixture's bytes, read by the
    /// tests below, are what they were.
    #[test]
    fn no_secret_temporary_escapes_its_wiped_buffer() {
        let source = include_str!("secret_v3.rs");
        let production = source.split("#[cfg(test)]").next().unwrap_or_default();
        for escaped in ["(*pq).into()", "(*t).into()", "combiner.finalize()"] {
            assert!(!production.contains(escaped), "{escaped} copies a secret out of its Zeroizing buffer");
        }
        for kept in [
            "Zeroizing::new(ml_kem::Seed::default())",
            "Zeroizing::new(p384::FieldBytes::default())",
            "Digest::finalize_into(combiner, (&mut *out).into())",
        ] {
            assert!(production.contains(kept), "{kept}");
        }
    }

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
        let r = f["v3"]["recipients"]
            .as_array()
            .expect("recipients")
            .iter()
            .find(|r| r["name"] == name)
            .expect("listed");
        hex(&r["seed"]).try_into().expect("32 bytes")
    }

    /// draft-ietf-hpke-pq-05 A.6.1, the values copied from the draft's text:
    /// the public key of the seed, the shared secret of `enc` (this file's
    /// combiner), and this file's key schedule against the draft's `key`,
    /// `base_nonce` and `exporter_secret`.
    #[test]
    fn the_draft_a6_vector() {
        let a = &fixture()["anchor"];
        let seed: [u8; 32] = hex(&a["skRm"]).try_into().expect("32 bytes");
        assert_eq!(mlkem1024p384_public_key(&seed).expect("a key"), hex(&a["pkRm"]));
        let shared = decapsulate(&seed, &hex(&a["enc"])).expect("decapsulates");
        assert_eq!(shared.to_vec(), hex(&a["shared_secret"]));
        let s = key_schedule(shared.as_ref(), &hex(&a["info"])).expect("a schedule");
        assert_eq!(s.key.to_vec(), hex(&a["key"]));
        assert_eq!(s.base_nonce.to_vec(), hex(&a["base_nonce"]));
        let (secret, context) = secret_and_context(shared.as_ref(), &hex(&a["info"]));
        let mut exporter_secret = [0u8; 48];
        labeled_expand(&secret, b"exp", &context, &mut exporter_secret).expect("expands");
        assert_eq!(exporter_secret.to_vec(), hex(&a["exporter_secret"]));
        assert_eq!(hex(&a["encryptions"][0]["nonce"]), s.base_nonce.to_vec());
        // The first encryption opens under the draft's AAD with this schedule.
        let e = &a["encryptions"][0];
        let pt = Aes256Gcm::new((&*s.key).into())
            .decrypt(&Nonce::from(s.base_nonce), Payload { msg: &hex(&e["ct"]), aad: &hex(&e["aad"]) })
            .expect("opens");
        assert_eq!(pt, hex(&e["pt"]));
    }

    #[test]
    fn the_fixtures_accepted_vectors_open() {
        let f = fixture();
        for a in f["v3"]["accepted"].as_array().expect("accepted") {
            let seed = seed_of(&f, a["recipient"].as_str().expect("a recipient"));
            let w: WrappedSecretV3 = serde_json::from_value(a["wrapped"].clone()).expect("a v3 form");
            assert_eq!(unwrap_secret_v3(&seed, &w).expect("opens").to_vec(), hex(&a["plaintext"]), "{}", a["name"]);
            let mut info = DOMAIN.to_vec();
            info.extend_from_slice(&mlkem1024p384_public_key(&seed).expect("a key"));
            assert_eq!(info, hex(&a["info"]));
        }
    }

    #[test]
    fn the_fixtures_refused_vectors_are_refused_for_their_reason() {
        let f = fixture();
        let refused = f["v3"]["refused"].as_array().expect("refused");
        assert_eq!(refused.len(), 12);
        for r in refused {
            let seed = seed_of(&f, r["recipient"].as_str().expect("a recipient"));
            let w: WrappedSecretV3 = serde_json::from_value(r["wrapped"].clone()).expect("a v3 form");
            let got = unwrap_secret_v3(&seed, &w).unwrap_err();
            let want = match (r["error"].as_str(), w.v) {
                (Some("malformed"), 3) => UnwrapError::Malformed,
                (Some("malformed"), v) => UnwrapError::UnsupportedVersion(v),
                (Some("decryption_failed"), _) => UnwrapError::DecryptionFailed,
                other => panic!("unknown {other:?}"),
            };
            assert_eq!(got, want, "{}", r["name"]);
        }
    }

    /// The cross-check with the service's implementation: what
    /// `occam_shared::secret_wrap::wrap_v3` writes, this file reads.
    #[test]
    fn this_crate_reads_what_the_service_wrote_in_v3() {
        let seed = [0x5d; 32];
        let pk = mlkem1024p384_public_key(&seed).expect("a key");
        let svc = occam_shared::secret_wrap::MlKem1024P384SecretKey::from_seed(seed);
        assert_eq!(svc.public_key(), pk, "the two halves derive one public key");
        let wrapped = occam_shared::secret_wrap::wrap_v3(&pk, b"a weights key").expect("the service wraps");
        let over: WrappedSecretV3 =
            serde_json::from_str(&serde_json::to_string(&wrapped).expect("serialises")).expect("parses");
        assert_eq!(unwrap_secret_v3(&seed, &over).expect("opens").as_slice(), b"a weights key");
        assert_eq!(unwrap_secret_v3(&[0x5e; 32], &over).unwrap_err(), UnwrapError::DecryptionFailed);
    }
}
