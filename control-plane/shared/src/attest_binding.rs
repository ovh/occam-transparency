//! What a periodic attestation quote must be bound to.
//!
//! # The problem this closes
//!
//! The agent's periodic quote put `user_data[..16] = enclave_id` and nothing
//! else, so **every cycle produced the same bytes**. A quote is not a secret:
//! it is submitted to this service over the network and a healthy enclave
//! emits one on a timer. Captured once, it could be resubmitted at any point
//! within the certificate's life to obtain a fresh Attestation Result - so a
//! result proved "this enclave was healthy at some point", not "is healthy
//! now", which is the only claim a Relying Party can act on.
//!
//! The fix is a nonce the *service* chooses. The agent asks for one, the
//! quote commits to it, and the service accepts that nonce exactly once. A
//! captured quote is then bound to a nonce that has already been spent.
//!
//! # Why this is a module, again
//!
//! Because the same class of bug was found on the enrolment path on
//! 2026-09-07: the agent bound `SHA256(csr)` correctly and the control plane
//! verified the quote against an empty `user_data`, discarding it. The
//! protocol was right on both ends and wrong in the middle.
//!
//! So this is one function, called by the agent when it builds the quote and
//! by the control plane when it verifies one. Neither side spells the binding
//! out for itself. See [`crate::enrolment_binding`] for the other half of the
//! same lesson.
//!
//! # What is bound
//!
//! ```text
//! binding = SHA256( server_nonce ‖ enclave_id_bytes )
//! ```
//!
//! `server_nonce` is the **base64url text** the endpoint returned, not its
//! decoded bytes. Either would work - the text is a bijection of the bytes -
//! and fixing it here rather than leaving it to each caller is the point:
//! this is a wire-format decision, and the one way to get it wrong is for the
//! two ends to choose differently.
//!
//! The nonce alone would be enough for freshness. The enclave id is in there
//! so that a nonce issued to one enclave cannot be used to submit another
//! enclave's quote - the service checks that pairing in the database too, and
//! this makes it cryptographic rather than only relational.

use uuid::Uuid;

use crate::crypto::sha256;

/// A server-issued nonce, in bytes. 32 is what the issuing endpoint returns.
pub const NONCE_LEN: usize = 32;

/// The 32-byte binding a periodic attestation quote commits to.
///
/// NOT what `report_data` begins with - this doc said that until 2026-09-15
/// and it was wrong in a way that cost a working deployment. The quote engine
/// writes `SHA256(user_data)` into `report_data`, and `user_data` is the
/// 64-byte block [`attest_user_data`] builds around this value. Callers want
/// that function; this one exists because it is what the block is built from.
#[must_use]
pub fn attest_binding(server_nonce: &[u8], enclave_id: Uuid) -> [u8; 32] {
    let mut input = Vec::with_capacity(server_nonce.len() + 16);
    input.extend_from_slice(server_nonce);
    input.extend_from_slice(enclave_id.as_bytes());
    sha256(&input)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nonce(b: u8) -> [u8; NONCE_LEN] {
        [b; NONCE_LEN]
    }

    #[test]
    fn a_different_nonce_is_a_different_binding() {
        // The property the whole mechanism rests on: the quote cannot be
        // reused because it commits to a nonce that has been spent.
        let id = Uuid::new_v4();
        assert_ne!(attest_binding(&nonce(1), id), attest_binding(&nonce(2), id));
    }

    #[test]
    fn a_different_enclave_is_a_different_binding() {
        // So a nonce issued to one enclave cannot carry another's quote. The
        // service checks that pairing in the database as well; this makes it
        // cryptographic rather than only relational.
        let n = nonce(7);
        assert_ne!(
            attest_binding(&n, Uuid::from_u128(1)),
            attest_binding(&n, Uuid::from_u128(2))
        );
    }

    #[test]
    fn it_is_deterministic() {
        // Both ends compute it independently, so it has to be.
        let (n, id) = (nonce(3), Uuid::from_u128(42));
        assert_eq!(attest_binding(&n, id), attest_binding(&n, id));
    }

    #[test]
    fn the_two_inputs_cannot_be_confused_for_each_other() {
        // Concatenation without a separator is only safe when the lengths are
        // fixed, and they are: the nonce the endpoint issues is NONCE_LEN and
        // a UUID is 16 bytes. Asserted so that changing either length has to
        // be a deliberate act rather than a silent one.
        assert_eq!(NONCE_LEN, 32);
        assert_eq!(Uuid::nil().as_bytes().len(), 16);
    }
}

/// The exact 64 bytes both ends hash when binding a periodic attestation.
///
/// The quote engines take `&[u8; 64]` and write `SHA256(user_data)` into
/// `report_data`; the verifier recomputes `SHA256(user_data)` from the value
/// the control plane hands it and compares. So the two ends must hash the
/// same 64 bytes, padding included.
///
/// On 2026-09-15 they did not. The agent padded the 32-byte binding to 64 and
/// the quote engine hashed that; `rest/attest.rs` passed the bare 32 bytes to
/// verifier-svc, which hashed those. `SHA256(b)` and `SHA256(b ‖ 32 zero
/// bytes)` are different values, so a genuine SEV-SNP report - correct nonce,
/// signature verified against AMD's VCEK, chain validated to a pinned ARK -
/// was refused as `Report data mismatch`.
///
/// This is the same defect [`crate::enrolment_binding::enrolment_user_data`]
/// was written for that morning, on the other path, and it survived because
/// the fix was applied to the instance and not to the class: `attest_binding`
/// was already one function, the two ends agreed on the *value*, and nothing
/// said which *shape* to hash it in. The padding is part of the protocol, so
/// it belongs here and not in either caller.
#[must_use]
pub fn attest_user_data(server_nonce: &[u8], enclave_id: Uuid) -> [u8; 64] {
    let mut user_data = [0u8; 64];
    user_data[..32].copy_from_slice(&attest_binding(server_nonce, enclave_id));
    user_data
}

/// The same 64-byte block, with the enclave's encryption key committed in
/// the tail: `binding ‖ SHA256(encryption_pubkey)`.
///
/// # Why the tail
///
/// The share releaser handed its share in the clear to any bearer of a valid
/// Attestation Result - and results are stored, and served to an
/// administrator. So an operator holding the control plane and OKMS could
/// collect both shares of a split secret (found on 2026-09-24, while closing
/// "disk bound to attestation"). The releaser has to WRAP its share to a key
/// only the enclave holds, and it can trust that key only if the hardware
/// vouches for it: the quote must commit to it, and the result signed in the
/// measured decision plane must name it.
///
/// The tail was 32 zero bytes. Committing the key there keeps the first half -
/// and so freshness and the enclave pairing - exactly as it was, and an
/// agent that sends no key still produces the zero tail and verifies with
/// [`attest_user_data`]. A zero tail is not the SHA-256 of any key, so the two
/// forms cannot be confused.
///
/// `encryption_pubkey` is the uncompressed SEC1 point (65 bytes) the agent
/// generated at enrolment - the same key [`crate::enrolment_binding`] commits
/// the enrolment quote to, and the one [`crate::secret_wrap`] wraps to.
#[must_use]
pub fn attest_user_data_with_key(
    server_nonce: &[u8],
    enclave_id: Uuid,
    encryption_pubkey: &[u8],
) -> [u8; 64] {
    let mut user_data = attest_user_data(server_nonce, enclave_id);
    user_data[32..].copy_from_slice(&sha256(encryption_pubkey));
    user_data
}

/// Domain of the key set an attestation commits to when the enclave holds
/// an X-Wing key beside its P-256 key (2026-10-24, lot PQ-2).
const KEYS_DOMAIN: &[u8] = b"occam/attest-keys/v1\0";

/// Domain of the key set an attestation commits to when the enclave holds
/// an MLKEM1024-P384 key (2026-12-02, lot PQ-4-KEM).
const KEYS_DOMAIN_V2: &[u8] = b"occam/attest-keys/v2\0";

/// What an attestation commits to as "the encryption key" (2026-10-24,
/// extended 2026-12-02).
///
/// The P-256 point alone, byte for byte as before, when the enclave
/// registered neither an X-Wing nor an MLKEM1024-P384 key; with an X-Wing
/// key alone
/// `"occam/attest-keys/v1\0" ‖ u32_be(len) ‖ p256 ‖ u32_be(len) ‖ xwing`,
/// byte for byte as since 2026-10-24; with an MLKEM1024-P384 key
/// `"occam/attest-keys/v2\0" ‖ lp(p256) ‖ lp(xwing, empty when absent) ‖ lp(mlkem1024p384)`.
///
/// Passed where a key is passed: to [`attest_user_data_with_key`] (the tail
/// is then `SHA256` of the set) and to
/// [`crate::gpu_binding::attest_user_data_with_gpu`] (the set in place of the
/// key, followed there by a fixed 32-byte digest). A set begins with `o`,
/// never the `0x04` of an uncompressed point, so a set and a lone key cannot
/// hash alike; the frozen vectors of a P-256 key keep their bytes. The agent
/// builds the quote with it and api-gw checks with it: one function.
///
/// # Panics
///
/// Never in practice: a key of 4 GiB or more is not a key.
#[must_use]
pub fn committed_keys(
    p256_pubkey: &[u8],
    xwing_pubkey: Option<&[u8]>,
    mlkem1024p384_pubkey: Option<&[u8]>,
) -> Vec<u8> {
    let (domain, parts): (&[u8], Vec<&[u8]>) = match (xwing_pubkey, mlkem1024p384_pubkey) {
        (None, None) => return p256_pubkey.to_vec(),
        (Some(x), None) => (KEYS_DOMAIN, vec![p256_pubkey, x]),
        (x, Some(k)) => (KEYS_DOMAIN_V2, vec![p256_pubkey, x.unwrap_or_default(), k]),
    };
    let mut set = Vec::with_capacity(domain.len() + parts.iter().map(|p| p.len() + 4).sum::<usize>());
    set.extend_from_slice(domain);
    for part in parts {
        let len = u32::try_from(part.len()).expect("a key shorter than 4 GiB");
        set.extend_from_slice(&len.to_be_bytes());
        set.extend_from_slice(part);
    }
    set
}

#[cfg(test)]
mod committed_keys_tests {
    use super::*;

    #[test]
    fn without_an_x_wing_key_it_is_the_p256_key_byte_for_byte() {
        let p = [0x04u8; 65];
        assert_eq!(committed_keys(&p, None, None), p.to_vec());
    }

    #[test]
    fn a_vector_computed_outside_rust() {
        // python: lp = lambda b: struct.pack('>I', len(b)) + b;
        // hashlib.sha256(b'occam/attest-keys/v1\0' + lp(bytes([4]*65))
        //   + lp(bytes(range(256))*4 + bytes(range(192)))).hexdigest()
        let mut x: Vec<u8> = (0..=255u8).cycle().take(1024).collect();
        x.extend(0..192u8);
        let set = committed_keys(&[4u8; 65], Some(&x), None);
        assert_eq!(set.len(), 1310);
        let want = "cc2af948ada4ccaf7d98df6c4f8656599f5b57b63ee13ec0143f6b5407bbec7c";
        let want: Vec<u8> = (0..want.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&want[i..i + 2], 16).expect("hex"))
            .collect();
        assert_eq!(sha256(&set).to_vec(), want);
    }

    #[test]
    fn the_set_moves_with_either_key() {
        let x = vec![7u8; 1216];
        let mut x2 = x.clone();
        x2[0] ^= 1;
        let a = committed_keys(&[4u8; 65], Some(&x), None);
        assert_ne!(a, committed_keys(&[5u8; 65], Some(&x), None));
        assert_ne!(a, committed_keys(&[4u8; 65], Some(&x2), None));
        assert_ne!(a[0], 0x04, "a set never starts like a SEC1 point");
    }

    #[test]
    fn with_an_mlkem1024_p384_key_a_vector_computed_outside_rust() {
        // python: lp = lambda b: struct.pack('>I', len(b)) + b;
        // s = b'occam/attest-keys/v2\0' + lp(bytes([4]*65))
        //   + lp(bytes(range(256))*4 + bytes(range(192)))
        //   + lp(bytes(range(256))*6 + bytes(range(129)))
        // len(s) == 2979; hashlib.sha256(s).hexdigest()
        let mut x: Vec<u8> = (0..=255u8).cycle().take(1024).collect();
        x.extend(0..192u8);
        let mut k: Vec<u8> = (0..=255u8).cycle().take(1536).collect();
        k.extend(0..129u8);
        let set = committed_keys(&[4u8; 65], Some(&x), Some(&k));
        assert_eq!(set.len(), 2979);
        let want = "87d58b31c12cec3a5e54cfa6091ac07b89512631e74ddef0cf5ca2d27e4720ce";
        let want: Vec<u8> = (0..want.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&want[i..i + 2], 16).expect("hex"))
            .collect();
        assert_eq!(sha256(&set).to_vec(), want);
    }

    #[test]
    fn the_v2_set_moves_with_each_key_and_is_never_the_v1_set() {
        let (x, k) = (vec![7u8; 1216], vec![9u8; 1665]);
        let a = committed_keys(&[4u8; 65], Some(&x), Some(&k));
        let mut k2 = k.clone();
        k2[0] ^= 1;
        assert_ne!(a, committed_keys(&[4u8; 65], Some(&x), Some(&k2)));
        assert_ne!(a, committed_keys(&[4u8; 65], None, Some(&k)));
        assert_ne!(a, committed_keys(&[4u8; 65], Some(&[x.as_slice(), &k].concat()), None));
        assert_ne!(a[0], 0x04, "a set never starts like a SEC1 point");
    }
}

#[cfg(test)]
mod with_key_tests {
    use super::*;

    #[test]
    fn the_head_is_unchanged_and_the_tail_commits_to_the_key() {
        let id = Uuid::new_v4();
        let key = [0x04; 65];
        let block = attest_user_data_with_key(b"n", id, &key);
        assert_eq!(&block[..32], &attest_binding(b"n", id)[..], "freshness and pairing unchanged");
        assert_eq!(&block[32..], &sha256(&key)[..]);
    }

    #[test]
    fn another_key_is_another_block_and_no_key_is_the_zero_tail() {
        let id = Uuid::new_v4();
        let a = attest_user_data_with_key(b"n", id, &[0x04; 65]);
        let b = attest_user_data_with_key(b"n", id, &[0x05; 65]);
        assert_ne!(a, b, "a substituted key must not verify");
        assert_ne!(a, attest_user_data(b"n", id), "a keyed block is never the unkeyed one");
    }
}

#[cfg(test)]
mod user_data_tests {
    use super::*;

    /// The block is the binding, zero-padded, and nothing else.
    #[test]
    fn the_block_carries_the_binding_and_is_padded_with_zeros() {
        let enclave = Uuid::new_v4();
        let nonce = b"a-server-issued-nonce";

        let block = attest_user_data(nonce, enclave);
        assert_eq!(&block[..32], &attest_binding(nonce, enclave)[..]);
        assert!(block[32..].iter().all(|b| *b == 0), "the tail is padding");
    }

    /// The mistake this exists to prevent, stated as an assertion.
    ///
    /// The quote engine hashes the 64-byte block; a caller that hashes the
    /// bare 32-byte binding gets a different value and refuses every genuine
    /// report. `rest/attest.rs` did exactly that until 2026-09-15, against an
    /// agent that had padded correctly - the two ends agreed on the binding
    /// and differed on the shape, which is why `attest_binding` being one
    /// function did not save them.
    #[test]
    fn hashing_the_bare_binding_is_not_hashing_the_block() {
        let enclave = Uuid::new_v4();
        let nonce = b"a-server-issued-nonce";

        let binding = attest_binding(nonce, enclave);
        let block = attest_user_data(nonce, enclave);

        assert_ne!(
            crate::crypto::sha256(&binding),
            crate::crypto::sha256(&block),
            "SHA256(b) and SHA256(b padded to 64) must not be confused"
        );
    }

    /// A different nonce, or a different enclave, is a different block.
    #[test]
    fn the_block_binds_both_the_nonce_and_the_enclave() {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();

        assert_ne!(
            attest_user_data(b"nonce-one", a),
            attest_user_data(b"nonce-two", a),
            "a replayed quote must not match a fresh nonce"
        );
        assert_ne!(
            attest_user_data(b"nonce-one", a),
            attest_user_data(b"nonce-one", b),
            "a nonce issued to one enclave must not carry another's quote"
        );
    }
}
