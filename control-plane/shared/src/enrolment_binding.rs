//! What an enrolment quote must be bound to, computed in one place.
//!
//! # Why this is a module and not two lines
//!
//! On 2026-09-07 the enrolment path was found to verify the quote with an
//! **empty** `user_data`, so the verifier skipped its `report_data`
//! comparison - the check is guarded by `if !user_data.is_empty()`. The agent
//! had always computed `SHA256(csr)` and said so in its module header. The
//! protocol was right on both ends of the wire and the server threw the value
//! away in the middle.
//!
//! Nothing in either file was wrong on its own, which is exactly why reading
//! either one would not have found it. The fix for the class, rather than the
//! instance, is that **there is now one function**: the agent commits to what
//! this returns, and the control plane requires what this returns. They cannot
//! drift apart without the compiler noticing.
//!
//! # What is bound
//!
//! ```text
//! binding = SHA256( csr_der ‖ encryption_pubkey )
//! ```
//!
//! `csr_der` is the PKCS#10 CertificationRequest. Binding it is what makes
//! the certificate mean "this key lives in that enclave" rather than "someone
//! presented a quote and, separately, a key".
//!
//! `encryption_pubkey` is the uncompressed SEC1 P-256 point a released secret
//! is wrapped to - see [`crate::secret_wrap`]. Binding it is what makes
//! wrapping worth doing: without it, an attacker who can alter the enrolment
//! request substitutes their own key and every future release goes to them,
//! while the enclave still receives a certificate it holds the key for.
//!
//! An agent that registers no encryption key passes an empty slice, so the
//! binding degrades to `SHA256(csr)` - the value the agent has always
//! computed. That keeps an agent written before wrapping existed working,
//! and it is why concatenation is used rather than a length prefix: this is
//! the one case where matching the older shape exactly is worth more than a
//! cleaner encoding.
//!
//! # Version 2: the server nonce (2026-09-29)
//!
//! v1 binds nothing the service chose, so a captured quote, its CSR and the
//! CSR's private key enrol again whenever they are replayed. v2 adds a nonce
//! from `POST /v1/enroll/nonce` ([`crate::enrolment_nonce`]), which the
//! service checks and then spends once:
//!
//! ```text
//! binding_v2 = SHA256( "occam/enrolment/v2\0" ‖ nonce (32)
//!                      ‖ u32_be(len(csr_der)) ‖ csr_der ‖ encryption_pubkey )
//! ```
//!
//! A domain prefix, so a v2 binding cannot be confused with a v1 one; and a
//! length prefix on the CSR, so the CSR/key boundary is unambiguous. The
//! compatibility argument for bare concatenation above does not carry over:
//! no agent older than v2 can produce a v2 binding, whatever its encoding,
//! so there is no older shape to match.
//!
//! **enrollment-svc refuses v1 since 2026-09-29**: an enrolment without a
//! nonce is a 400. [`enrolment_binding`] and [`enrolment_user_data`] are kept
//! for what they document and for the tests that hold the old shape; nothing
//! in the service verifies against them any more.
//!
//! Re-run the v2 test vector outside Rust with:
//!
//! ```text
//! python -c "
//! import hashlib, struct
//! nonce = bytes.fromhex('000000006b49d200010203040506070862d08433df39d1d4e3ed995a587d605d')
//! csr = b'a PKCS#10 CertificationRequest'; key = bytes([4] * 65)
//! print(hashlib.sha256(b'occam/enrolment/v2\0' + nonce + struct.pack('>I', len(csr))
//!                      + csr + key).hexdigest())"
//! ```
//!
//! which prints
//! `52ab77cc506b9221f45e1c8adeae0ae1194b6863d95e49743994444b0e4c58df`
//! (workstation, Python 3.12, 2026-09-29).

use sha2::{Digest, Sha256};

use crate::crypto::sha256;
use crate::enrolment_nonce::NONCE_LEN;

/// Domain of the v2 binding.
const V2_DOMAIN: &[u8] = b"occam/enrolment/v2\0";

/// The 32-byte binding an enrolment quote committed to before 2026-09-29.
///
/// **v1, refused by enrollment-svc since 2026-09-29**: it binds no server
/// nonce. See [`enrolment_binding_v2`].
///
/// This is **not** what `report_data` contains: the TEE quote engines take a
/// 64-byte user-data block and write `SHA256` of it, so what lands in the
/// report is `SHA256` of the block [`enrolment_user_data`] builds. Use that
/// function on both ends; this one exists because the binding itself is also
/// stored and compared elsewhere.
///
/// Pass `&[]` for `encryption_pubkey` when the agent registers none.
#[must_use]
pub fn enrolment_binding(csr_der: &[u8], encryption_pubkey: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(csr_der.len() + encryption_pubkey.len());
    input.extend_from_slice(csr_der);
    input.extend_from_slice(encryption_pubkey);
    sha256(&input)
}

/// The exact 64 bytes both ends hashed when binding an enrolment quote, v1.
///
/// **Refused by enrollment-svc since 2026-09-29** - see
/// [`enrolment_user_data_v2`], which keeps this block layout.
///
/// The quote engines take `&[u8; 64]` and write `SHA256(user_data)` into
/// `report_data`; the verifier recomputes `SHA256(user_data)` from the value
/// the control plane hands it and compares. So the two ends must hash the
/// same 64 bytes, padding included.
///
/// On 2026-09-15 they did not. The agent padded the 32-byte binding to 64
/// and hashed that; the control plane passed the bare 32 bytes and hashed
/// those. `SHA256(b)` and `SHA256(b ‖ 32 zero bytes)` are different values,
/// so a genuine SEV-SNP report - correct binding, verified signature, VCEK
/// fetched from AMD - was refused as `Report data mismatch`.
///
/// `enrolment_binding` was already one function, which is why this was not
/// caught by it: the value both sides computed agreed, and the *shape* they
/// hashed it in did not. The padding is part of the protocol, so it belongs
/// here and not in either caller.
#[must_use]
pub fn enrolment_user_data(csr_der: &[u8], encryption_pubkey: &[u8]) -> [u8; 64] {
    let mut user_data = [0u8; 64];
    user_data[..32].copy_from_slice(&enrolment_binding(csr_der, encryption_pubkey));
    user_data
}

/// The 32-byte binding an enrolment quote commits to since 2026-09-29.
///
/// `nonce` is the 32 bytes `POST /v1/enroll/nonce` returned, as bytes. The
/// CSR is length-prefixed and the whole is domain-separated - see the module
/// documentation. Pass `&[]` for `encryption_pubkey` when the agent
/// registers none.
///
/// Not what `report_data` contains: that is `SHA256` of the 64-byte block
/// [`enrolment_user_data_v2`] builds. Use that one on both ends.
///
/// # Panics
///
/// Only for a CSR of 4 GiB or more, whose length a `u32` cannot carry. The
/// enrolment body is capped at 64 KiB by api-gw, so it cannot be reached from
/// the wire; it panics rather than truncating the length, because a
/// truncated prefix would make two different CSRs bind alike.
#[must_use]
pub fn enrolment_binding_v2(
    nonce: &[u8; NONCE_LEN],
    csr_der: &[u8],
    encryption_pubkey: &[u8],
) -> [u8; 32] {
    let csr_len = u32::try_from(csr_der.len()).expect("a CSR shorter than 4 GiB");
    let mut hasher = Sha256::new();
    hasher.update(V2_DOMAIN);
    hasher.update(nonce);
    hasher.update(csr_len.to_be_bytes());
    hasher.update(csr_der);
    hasher.update(encryption_pubkey);
    hasher.finalize().into()
}

/// The exact 64 bytes both ends hash when binding an enrolment quote, v2.
///
/// The v1 layout, kept on purpose - the binding, then 32 zero bytes - because
/// the padding is the part the two ends disagreed on in 2026-09 (see
/// [`enrolment_user_data`]); only the binding inside changes.
///
/// # Panics
///
/// As [`enrolment_binding_v2`]: only for a CSR of 4 GiB or more.
#[must_use]
pub fn enrolment_user_data_v2(
    nonce: &[u8; NONCE_LEN],
    csr_der: &[u8],
    encryption_pubkey: &[u8],
) -> [u8; 64] {
    let mut user_data = [0u8; 64];
    user_data[..32].copy_from_slice(&enrolment_binding_v2(nonce, csr_der, encryption_pubkey));
    user_data
}

/// Domain of the binding v3 (2026-10-24, lot PQ-2).
const V3_DOMAIN: &[u8] = b"occam/enrolment/v3\0";

/// The binding v3 (2026-10-24, lot PQ-2, the user's decision of that day).
///
/// The enclave registers an X-Wing key ([`crate::secret_wrap`] v2) beside its
/// P-256 key, and the quote commits to both, each length-prefixed.
///
/// ```text
/// binding_v3 = SHA256( "occam/enrolment/v3\0" ‖ nonce (32)
///                      ‖ u32_be(len(csr_der))  ‖ csr_der
///                      ‖ u32_be(len(p256_key)) ‖ p256_key
///                      ‖ u32_be(len(xwing_key)) ‖ xwing_key )
/// ```
///
/// v2 appended its one key last, unprefixed: unambiguous for one key, not
/// for two. v3 is a sister of v2, never an edit of it, so v2's vectors (and
/// every agent of before) keep their bytes; the domain tells a verifier which
/// keys it reads. Re-run the test vector outside Rust with:
///
/// ```text
/// python -c "
/// import hashlib, struct
/// lp = lambda b: struct.pack('>I', len(b)) + b
/// nonce = bytes.fromhex('000000006b49d200010203040506070862d08433df39d1d4e3ed995a587d605d')
/// csr = b'a PKCS#10 CertificationRequest'; p = bytes([4] * 65)
/// x = bytes(range(256)) * 4 + bytes(range(192))
/// print(hashlib.sha256(b'occam/enrolment/v3\0' + nonce + lp(csr) + lp(p) + lp(x)).hexdigest())"
/// ```
///
/// which prints `ef5c959696a6dc8128ccdef73ffa536c4c39a5f33bd5b74b32eaaae54783e4b0`.
///
/// # Panics
///
/// Never in practice: a CSR or a key of 4 GiB or more is not one.
#[must_use]
pub fn enrolment_binding_v3(
    nonce: &[u8; NONCE_LEN],
    csr_der: &[u8],
    p256_pubkey: &[u8],
    xwing_pubkey: &[u8],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(V3_DOMAIN);
    hasher.update(nonce);
    for part in [csr_der, p256_pubkey, xwing_pubkey] {
        let len = u32::try_from(part.len()).expect("a part shorter than 4 GiB");
        hasher.update(len.to_be_bytes());
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// Domain of the binding v4 (2026-12-02, lot PQ-4-KEM).
const V4_DOMAIN: &[u8] = b"occam/enrolment/v4\0";

/// The binding v4 (2026-12-02, lot PQ-4-KEM, the user's decision of that
/// day, "ML-KEM-1024 instead of 768").
///
/// The enclave registers an MLKEM1024-P384 key ([`crate::secret_wrap`] v3)
/// beside its P-256 and X-Wing keys, and the quote commits to the three, each
/// length-prefixed; an X-Wing key the enclave does not hold is written with
/// length 0 (the prefixes keep that unambiguous).
///
/// ```text
/// binding_v4 = SHA256( "occam/enrolment/v4\0" ‖ nonce (32)
///                      ‖ u32_be(len(csr_der))  ‖ csr_der
///                      ‖ u32_be(len(p256_key)) ‖ p256_key
///                      ‖ u32_be(len(xwing_key)) ‖ xwing_key      (may be empty)
///                      ‖ u32_be(len(mlkem1024p384_key)) ‖ mlkem1024p384_key )
/// ```
///
/// A sister of v3, never an edit of it: v3's vectors and every agent of
/// before keep their bytes. Re-run the test vector outside Rust with:
///
/// ```text
/// python -c "
/// import hashlib, struct
/// lp = lambda b: struct.pack('>I', len(b)) + b
/// nonce = bytes.fromhex('000000006b49d200010203040506070862d08433df39d1d4e3ed995a587d605d')
/// csr = b'a PKCS#10 CertificationRequest'; p = bytes([4] * 65)
/// x = bytes(range(256)) * 4 + bytes(range(192))
/// k = bytes(range(256)) * 6 + bytes(range(129))
/// print(hashlib.sha256(b'occam/enrolment/v4\0' + nonce + lp(csr) + lp(p) + lp(x) + lp(k)).hexdigest())"
/// ```
///
/// which prints `88e7050cc8e2835c8c8eabea68d60c807373b3e06261f4e87827e5917b9b9dc8`
/// (and `f670c25be8d35fa13fd352cda47b662dbb02a96a428e73fc793e3ecc08f53be8`
/// with `lp(b'')` in place of `lp(x)`).
///
/// # Panics
///
/// Never in practice: a CSR or a key of 4 GiB or more is not one.
#[must_use]
pub fn enrolment_binding_v4(
    nonce: &[u8; NONCE_LEN],
    csr_der: &[u8],
    p256_pubkey: &[u8],
    xwing_pubkey: &[u8],
    mlkem1024p384_pubkey: &[u8],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(V4_DOMAIN);
    hasher.update(nonce);
    for part in [csr_der, p256_pubkey, xwing_pubkey, mlkem1024p384_pubkey] {
        let len = u32::try_from(part.len()).expect("a part shorter than 4 GiB");
        hasher.update(len.to_be_bytes());
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// The binding the quote of an enrolment commits to.
///
/// v4 when the agent registers an MLKEM1024-P384 key, else v3 when it
/// registers an X-Wing key, else v2: the one choice the agent and
/// enrollment-svc both make, so that they cannot pick different versions.
#[must_use]
pub fn enrolment_binding_for(
    nonce: &[u8; NONCE_LEN],
    csr_der: &[u8],
    p256_pubkey: &[u8],
    xwing_pubkey: Option<&[u8]>,
    mlkem1024p384_pubkey: Option<&[u8]>,
) -> [u8; 32] {
    match (xwing_pubkey, mlkem1024p384_pubkey) {
        (x, Some(k)) => enrolment_binding_v4(nonce, csr_der, p256_pubkey, x.unwrap_or_default(), k),
        (Some(x), None) => enrolment_binding_v3(nonce, csr_der, p256_pubkey, x),
        (None, None) => enrolment_binding_v2(nonce, csr_der, p256_pubkey),
    }
}

/// [`enrolment_binding_for`] in the 64-byte block the quote commits to: the
/// binding, then 32 zero bytes.
#[must_use]
pub fn enrolment_user_data_for(
    nonce: &[u8; NONCE_LEN],
    csr_der: &[u8],
    p256_pubkey: &[u8],
    xwing_pubkey: Option<&[u8]>,
    mlkem1024p384_pubkey: Option<&[u8]>,
) -> [u8; 64] {
    let mut user_data = [0u8; 64];
    user_data[..32].copy_from_slice(&enrolment_binding_for(
        nonce,
        csr_der,
        p256_pubkey,
        xwing_pubkey,
        mlkem1024p384_pubkey,
    ));
    user_data
}

#[cfg(test)]
mod v4_tests {
    use super::*;

    const NONCE: [u8; NONCE_LEN] = [7u8; NONCE_LEN];

    fn pattern(len: usize) -> Vec<u8> {
        (0..=255u8).cycle().take(len).collect()
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
    }

    #[test]
    fn v4_vectors_computed_outside_rust() {
        let nonce: [u8; NONCE_LEN] = unhex("000000006b49d200010203040506070862d08433df39d1d4e3ed995a587d605d")
            .try_into()
            .expect("32 bytes");
        let mut x = pattern(1024);
        x.extend(0..192u8);
        let mut k = pattern(1536);
        k.extend(0..129u8);
        let csr = b"a PKCS#10 CertificationRequest";
        assert_eq!(
            enrolment_binding_v4(&nonce, csr, &[4u8; 65], &x, &k).to_vec(),
            unhex("88e7050cc8e2835c8c8eabea68d60c807373b3e06261f4e87827e5917b9b9dc8")
        );
        assert_eq!(
            enrolment_binding_v4(&nonce, csr, &[4u8; 65], &[], &k).to_vec(),
            unhex("f670c25be8d35fa13fd352cda47b662dbb02a96a428e73fc793e3ecc08f53be8")
        );
    }

    #[test]
    fn v4_each_key_changes_it_and_v4_is_never_v3() {
        let (csr, p, x, k) = (b"csr", [4u8; 65], pattern(1216), pattern(1665));
        let base = enrolment_binding_v4(&NONCE, csr, &p, &x, &k);
        let mut k2 = k.clone();
        k2[1664] ^= 1;
        let mut x2 = x.clone();
        x2[0] ^= 1;
        assert_ne!(base, enrolment_binding_v4(&NONCE, csr, &p, &x, &k2));
        assert_ne!(base, enrolment_binding_v4(&NONCE, csr, &p, &x2, &k));
        assert_ne!(base, enrolment_binding_v3(&NONCE, csr, &p, &x));
        assert_ne!(base, enrolment_binding_v3(&NONCE, csr, &p, &[x.as_slice(), &k].concat()));
        // The boundary between the X-Wing key and the MLKEM1024-P384 key.
        let mut x3 = x;
        x3.push(k[0]);
        assert_ne!(base, enrolment_binding_v4(&NONCE, csr, &p, &x3, &k[1..]));
    }

    #[test]
    fn the_choice_is_v4_with_an_mlkem1024_p384_key() {
        let (csr, p, x, k) = (b"csr", [4u8; 65], pattern(1216), pattern(1665));
        assert_eq!(
            enrolment_binding_for(&NONCE, csr, &p, Some(&x), Some(&k)),
            enrolment_binding_v4(&NONCE, csr, &p, &x, &k)
        );
        assert_eq!(
            enrolment_binding_for(&NONCE, csr, &p, None, Some(&k)),
            enrolment_binding_v4(&NONCE, csr, &p, &[], &k)
        );
        let block = enrolment_user_data_for(&NONCE, csr, &p, Some(&x), Some(&k));
        assert_eq!(&block[..32], &enrolment_binding_v4(&NONCE, csr, &p, &x, &k)[..]);
        assert!(block[32..].iter().all(|b| *b == 0));
    }
}

#[cfg(test)]
mod v3_tests {
    use super::*;

    const NONCE: [u8; NONCE_LEN] = [7u8; NONCE_LEN];

    fn xwing() -> Vec<u8> {
        let mut x: Vec<u8> = (0..=255u8).cycle().take(1024).collect();
        x.extend(0..192u8);
        x
    }

    #[test]
    fn v3_a_vector_computed_outside_rust() {
        let nonce: [u8; NONCE_LEN] = (0..64)
            .step_by(2)
            .map(|i| {
                u8::from_str_radix(
                    &"000000006b49d200010203040506070862d08433df39d1d4e3ed995a587d605d"[i..i + 2],
                    16,
                )
                .expect("hex")
            })
            .collect::<Vec<u8>>()
            .try_into()
            .expect("32 bytes");
        let binding =
            enrolment_binding_v3(&nonce, b"a PKCS#10 CertificationRequest", &[4u8; 65], &xwing());
        let want = "ef5c959696a6dc8128ccdef73ffa536c4c39a5f33bd5b74b32eaaae54783e4b0";
        let want: Vec<u8> = (0..want.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&want[i..i + 2], 16).expect("hex"))
            .collect();
        assert_eq!(binding.to_vec(), want);
    }

    #[test]
    fn v3_the_key_boundary_is_unambiguous() {
        let csr = b"csr";
        let (a1, a2) = ([4u8; 65].to_vec(), xwing());
        let mut b1 = a1.clone();
        b1.push(a2[0]);
        let b2 = a2[1..].to_vec();
        assert_ne!(
            enrolment_binding_v3(&NONCE, csr, &a1, &a2),
            enrolment_binding_v3(&NONCE, csr, &b1, &b2)
        );
    }

    #[test]
    fn v3_each_key_changes_the_binding_and_v3_is_never_v2() {
        let csr = b"csr";
        let p = [4u8; 65];
        let x = xwing();
        let mut x2 = x.clone();
        x2[1215] ^= 1;
        let mut p2 = p;
        p2[64] ^= 1;
        let base = enrolment_binding_v3(&NONCE, csr, &p, &x);
        assert_ne!(base, enrolment_binding_v3(&NONCE, csr, &p, &x2));
        assert_ne!(base, enrolment_binding_v3(&NONCE, csr, &p2, &x));
        assert_ne!(base, enrolment_binding_v2(&NONCE, csr, &p));
        assert_ne!(base, enrolment_binding_v2(&NONCE, csr, &[p.as_slice(), &x].concat()));
    }

    #[test]
    fn the_choice_is_v3_with_an_x_wing_key_and_v2_without() {
        let csr = b"csr";
        let p = [4u8; 65];
        let x = xwing();
        assert_eq!(
            enrolment_binding_for(&NONCE, csr, &p, Some(&x), None),
            enrolment_binding_v3(&NONCE, csr, &p, &x)
        );
        assert_eq!(enrolment_binding_for(&NONCE, csr, &p, None, None), enrolment_binding_v2(&NONCE, csr, &p));
        let block = enrolment_user_data_for(&NONCE, csr, &p, Some(&x), None);
        assert_eq!(&block[..32], &enrolment_binding_v3(&NONCE, csr, &p, &x)[..]);
        assert!(block[32..].iter().all(|b| *b == 0));
        assert_eq!(
            enrolment_user_data_for(&NONCE, csr, &p, None, None),
            enrolment_user_data_v2(&NONCE, csr, &p)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn with_no_encryption_key_it_is_the_hash_of_the_csr_alone() {
        // The compatibility property, asserted rather than assumed: an agent
        // that predates wrapping computes SHA256(csr), and must still enrol.
        let csr = b"a PKCS#10 CertificationRequest";
        assert_eq!(enrolment_binding(csr, &[]), sha256(csr));
    }

    /// The padded form is the protocol, and its hash is what the report
    /// carries. Both halves are asserted because only their combination
    /// failed: the binding agreed, the shape did not.
    #[test]
    fn the_user_data_block_is_the_binding_then_zeros() {
        let csr = b"a PKCS#10 CertificationRequest";
        let key = [4u8; 65];
        let block = enrolment_user_data(csr, &key);

        assert_eq!(&block[..32], &enrolment_binding(csr, &key)[..]);
        assert!(block[32..].iter().all(|b| *b == 0), "the tail is padding");

        // The value that actually reaches report_data, and the value the
        // control plane used to compute instead. They must not be equal,
        // or this test would pass while the protocol stayed broken.
        let in_report = sha256(&block);
        let what_the_cp_hashed = sha256(&enrolment_binding(csr, &key));
        assert_ne!(
            in_report, what_the_cp_hashed,
            "hashing the bare binding is not hashing the padded block"
        );
    }

    #[test]
    fn the_encryption_key_changes_the_binding() {
        let csr = b"a PKCS#10 CertificationRequest";
        let key = [4u8; 65];
        assert_ne!(enrolment_binding(csr, &key), enrolment_binding(csr, &[]));
    }

    #[test]
    fn a_different_key_under_the_same_csr_is_a_different_binding() {
        // This is the property that stops an attacker swapping the encryption
        // key while keeping the CSR: the quote would no longer match.
        let csr = b"a PKCS#10 CertificationRequest";
        let mut other = [4u8; 65];
        other[64] ^= 0x01;
        assert_ne!(enrolment_binding(csr, &[4u8; 65]), enrolment_binding(csr, &other));
    }

    #[test]
    fn a_different_csr_under_the_same_key_is_a_different_binding() {
        let key = [4u8; 65];
        assert_ne!(enrolment_binding(b"csr-a", &key), enrolment_binding(b"csr-b", &key));
    }

    #[test]
    fn it_is_deterministic() {
        // Both ends compute it independently, so it has to be.
        let csr = b"csr";
        let key = [4u8; 65];
        assert_eq!(enrolment_binding(csr, &key), enrolment_binding(csr, &key));
    }

    const NONCE: [u8; NONCE_LEN] = [7u8; NONCE_LEN];

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn v2_the_nonce_changes_the_binding() {
        let csr = b"a PKCS#10 CertificationRequest";
        let key = [4u8; 65];
        let mut other = NONCE;
        other[31] ^= 0x01;
        assert_ne!(
            enrolment_binding_v2(&NONCE, csr, &key),
            enrolment_binding_v2(&other, csr, &key)
        );
    }

    /// The length prefix: moving one byte from the end of the CSR to the
    /// start of the key gives the same concatenation, and must not give the
    /// same binding. Under v1 it does - asserted too, so this test says what
    /// the prefix is for.
    #[test]
    fn v2_the_csr_key_boundary_is_unambiguous() {
        let (csr_a, key_a): (&[u8], &[u8]) = (b"csr-bytes-X", b"key");
        let (csr_b, key_b): (&[u8], &[u8]) = (b"csr-bytes-", b"Xkey");
        assert_eq!(enrolment_binding(csr_a, key_a), enrolment_binding(csr_b, key_b));
        assert_ne!(
            enrolment_binding_v2(&NONCE, csr_a, key_a),
            enrolment_binding_v2(&NONCE, csr_b, key_b)
        );
    }

    #[test]
    fn v2_differs_from_v1_for_the_same_inputs() {
        let csr = b"a PKCS#10 CertificationRequest";
        let key = [4u8; 65];
        assert_ne!(enrolment_binding_v2(&NONCE, csr, &key), enrolment_binding(csr, &key));
        assert_ne!(enrolment_user_data_v2(&NONCE, csr, &key), enrolment_user_data(csr, &key));
    }

    #[test]
    fn v2_the_user_data_block_is_the_binding_then_zeros() {
        let csr = b"a PKCS#10 CertificationRequest";
        let key = [4u8; 65];
        let block = enrolment_user_data_v2(&NONCE, csr, &key);
        assert_eq!(&block[..32], &enrolment_binding_v2(&NONCE, csr, &key)[..]);
        assert!(block[32..].iter().all(|b| *b == 0), "the tail is padding");
    }

    /// The vector of the module documentation, computed by Python's
    /// `hashlib` rather than by this code. Its nonce is the
    /// `enrolment_nonce` test vector.
    #[test]
    fn v2_a_vector_computed_outside_rust() {
        let nonce: [u8; NONCE_LEN] =
            unhex("000000006b49d200010203040506070862d08433df39d1d4e3ed995a587d605d")
                .try_into()
                .expect("32 bytes");
        let expected = unhex("52ab77cc506b9221f45e1c8adeae0ae1194b6863d95e49743994444b0e4c58df");
        let binding = enrolment_binding_v2(&nonce, b"a PKCS#10 CertificationRequest", &[4u8; 65]);
        assert_eq!(binding.to_vec(), expected);
    }
}
