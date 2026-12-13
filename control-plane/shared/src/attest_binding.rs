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
//!
//! # Binding v2: the Relying Party nonce in the quote (S-NONCEROW)
//!
//! Binding v1 above proves freshness to the control plane only through the
//! `attestation_nonces` row, which the operator can write: re-arming a spent
//! row (`consumed_at` NULL, a later `expires_at`) let a captured genuine
//! quote be submitted again, with a Relying Party nonce of the operator's
//! choosing, and the measured decision plane signed a result that answered
//! that Relying Party's challenge (finding F-510bdc49cb of the core audit of
//! 2026-12-12). The user's decision of 2026-12-13: the Relying Party nonce
//! goes into what the hardware signs, so that a result's freshness toward
//! its Relying Party rests on the quote's signature and not on a row.
//!
//! ```text
//! head_v2 = SHA256( "occam/attest-binding/v2\0"
//!                   ‖ u32_be(len) ‖ server_nonce text
//!                   ‖ enclave_id (16 bytes)
//!                   ‖ u32_be(len) ‖ rp_nonce text )
//! user_data_v2 = head_v2 ‖ the tail of v1's block (zeros, the key set, or the GPU part)
//! ```
//!
//! [`with_relying_party_nonce`] replaces the head of any block v1 builds
//! ([`attest_user_data`], [`attest_user_data_with_key`],
//! `gpu_binding::attest_user_data_with_gpu`), its tail unchanged. A request
//! declares v2 (`binding_version: 2`) only with a Relying Party nonce; without
//! one there is nothing to bind and the block is v1's, byte for byte. The
//! domain keeps a v2 head from ever equalling a v1 head, so a quote of one
//! version never verifies as the other. The Python SDK's
//! `occam.attest_binding` is the independent half; both are held to
//! `tests/fixtures/attest_binding_v2.json`, written by
//! `tools/testdata/attest-binding-v2-vectors.py` outside both.
//!
//! An old agent (binding v1) still attests with a Relying Party nonce while
//! [`UnboundNonce::Accept`] holds, the default; its result then does not
//! claim `eat_nonce_bound`. Once the images are rebuilt, the operator sets
//! `OCCAM_UNBOUND_RP_NONCE=refuse` ([`unbound_nonce_from_env`]) and a v1
//! request carrying a Relying Party nonce is refused.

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

/// Domain of binding v2's head (S-NONCEROW, 2026-12-13).
pub const BINDING_V2_DOMAIN: &[u8] = b"occam/attest-binding/v2\0";

/// The value of `binding_version` a request sends for binding v2.
pub const BINDING_V2: u8 = 2;

/// Which binding a request's quote commits to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Binding {
    /// `SHA256(server_nonce ‖ enclave_id)`: the Relying Party nonce, if any,
    /// is not in the quote.
    V1,
    /// [`attest_binding_v2`]: the Relying Party nonce is in the quote.
    V2,
}

/// Why a request's declared binding is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingRefusal {
    /// A `binding_version` this build does not know.
    UnknownVersion,
    /// Binding v2 without a Relying Party nonce: nothing to bind.
    V2WithoutNonce,
    /// Binding v1 with a Relying Party nonce, under
    /// [`UnboundNonce::Refuse`].
    UnboundNonceRefused,
}

impl BindingRefusal {
    /// The sentence of the 400 api-gw answers.
    #[must_use]
    pub const fn sentence(self) -> &'static str {
        match self {
            Self::UnknownVersion => "binding_version must be absent, 1 or 2",
            Self::V2WithoutNonce => {
                "binding_version 2 commits the quote to a Relying Party nonce, and the request carries none"
            }
            Self::UnboundNonceRefused => concat!(
                "this deployment refuses a Relying Party nonce the quote does not commit to ",
                "(binding v1; OCCAM_UNBOUND_RP_NONCE=refuse): rebuild the image with an agent that ",
                "sends binding_version 2"
            ),
        }
    }
}

/// Whether a request carrying a Relying Party nonce under binding v1 is
/// accepted (its result without `eat_nonce_bound`) or refused: the one switch
/// of the transition (S-NONCEROW), `OCCAM_UNBOUND_RP_NONCE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnboundNonce {
    /// The default: old agents still attest, their results flagged unbound.
    Accept,
    /// Once every image is rebuilt: refused, 400, before the server nonce is
    /// spent.
    Refuse,
}

impl UnboundNonce {
    /// The word the setting and the discovery document use.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::Refuse => "refuse",
        }
    }
}

/// The name of the setting [`unbound_nonce_from_env`] reads.
pub const UNBOUND_NONCE_VAR: &str = "OCCAM_UNBOUND_RP_NONCE";

/// [`UnboundNonce`] from the setting's text: unset or empty is `accept`.
///
/// # Errors
///
/// The sentence a start refuses with, for any other word than `accept` or
/// `refuse`.
pub fn unbound_nonce_from(value: Option<&str>) -> Result<UnboundNonce, String> {
    match value {
        None | Some("" | "accept") => Ok(UnboundNonce::Accept),
        Some("refuse") => Ok(UnboundNonce::Refuse),
        Some(_) => Err(format!("{UNBOUND_NONCE_VAR} must be accept or refuse (unset: accept)")),
    }
}

/// [`unbound_nonce_from`] of `OCCAM_UNBOUND_RP_NONCE`: the one reading of the
/// setting, which api-gw calls at its start.
///
/// # Errors
///
/// As [`unbound_nonce_from`].
pub fn unbound_nonce_from_env() -> Result<UnboundNonce, String> {
    unbound_nonce_from(std::env::var(UNBOUND_NONCE_VAR).ok().as_deref())
}

/// The binding a request declares, judged: `binding_version` (absent is 1),
/// whether it carries a Relying Party nonce, and the deployment's switch.
///
/// # Errors
///
/// [`BindingRefusal`]: an unknown version, v2 without a nonce, or v1 with a
/// nonce under [`UnboundNonce::Refuse`].
pub fn declared(
    binding_version: Option<u8>,
    has_rp_nonce: bool,
    unbound: UnboundNonce,
) -> Result<Binding, BindingRefusal> {
    match (binding_version, has_rp_nonce) {
        (Some(BINDING_V2), true) => Ok(Binding::V2),
        (Some(BINDING_V2), false) => Err(BindingRefusal::V2WithoutNonce),
        (None | Some(1), true) if unbound == UnboundNonce::Refuse => Err(BindingRefusal::UnboundNonceRefused),
        (None | Some(1), _) => Ok(Binding::V1),
        (Some(_), _) => Err(BindingRefusal::UnknownVersion),
    }
}

/// The binding an agent uses: v2 whenever it relays a Relying Party nonce,
/// v1 (and no `binding_version` sent) otherwise.
#[must_use]
pub const fn for_agent(rp_nonce: Option<&str>) -> Binding {
    if rp_nonce.is_some() {
        Binding::V2
    } else {
        Binding::V1
    }
}

/// Binding v2's 32-byte head (module documentation, "Binding v2").
///
/// # Panics
///
/// Never in practice: a nonce of 4 GiB or more is not a nonce.
#[must_use]
pub fn attest_binding_v2(server_nonce: &[u8], enclave_id: Uuid, rp_nonce: &str) -> [u8; 32] {
    let lp = |b: &[u8]| u32::try_from(b.len()).expect("a nonce shorter than 4 GiB").to_be_bytes();
    let mut input =
        Vec::with_capacity(BINDING_V2_DOMAIN.len() + 4 + server_nonce.len() + 16 + 4 + rp_nonce.len());
    input.extend_from_slice(BINDING_V2_DOMAIN);
    input.extend_from_slice(&lp(server_nonce));
    input.extend_from_slice(server_nonce);
    input.extend_from_slice(&enclave_id.into_bytes());
    input.extend_from_slice(&lp(rp_nonce.as_bytes()));
    input.extend_from_slice(rp_nonce.as_bytes());
    sha256(&input)
}

/// A v1 block with its head replaced by [`attest_binding_v2`]'s: its tail
/// (zeros, the key set's digest, or the GPU part) unchanged.
#[must_use]
pub fn with_relying_party_nonce(
    block: [u8; 64],
    server_nonce: &[u8],
    enclave_id: Uuid,
    rp_nonce: &str,
) -> [u8; 64] {
    let mut out = block;
    out[..32].copy_from_slice(&attest_binding_v2(server_nonce, enclave_id, rp_nonce));
    out
}

/// The block a quote of `binding` commits to, from the v1 block: the one
/// function the agent builds its quote with and api-gw verifies with.
///
/// `Binding::V1` returns `block` unchanged; `Binding::V2` without a nonce is
/// not a binding [`declared`] or [`for_agent`] ever gives, and returns the v1
/// block (nothing to bind).
#[must_use]
pub fn bind(
    binding: Binding,
    block: [u8; 64],
    server_nonce: &[u8],
    enclave_id: Uuid,
    rp_nonce: Option<&str>,
) -> [u8; 64] {
    match (binding, rp_nonce) {
        (Binding::V2, Some(rp)) => with_relying_party_nonce(block, server_nonce, enclave_id, rp),
        _ => block,
    }
}

#[cfg(test)]
mod v2_tests {
    use super::*;

    /// The vectors the SDK's `occam.attest_binding` reads too, written by
    /// `tools/testdata/attest-binding-v2-vectors.py` with hashlib alone.
    const FIXTURE: &str = include_str!("../tests/fixtures/attest_binding_v2.json");

    fn fixture() -> serde_json::Value {
        serde_json::from_str(FIXTURE).expect("the fixture is JSON")
    }

    fn uuid(v: &serde_json::Value) -> Uuid {
        v.as_str().and_then(|s| s.parse().ok()).expect("a UUID")
    }

    fn hex_bytes(v: &serde_json::Value) -> Vec<u8> {
        let text = v.as_str().expect("hex");
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
            .collect()
    }

    fn hex64(v: &serde_json::Value) -> [u8; 64] {
        hex_bytes(v).try_into().expect("64 bytes")
    }

    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write as _;
        bytes.iter().fold(String::new(), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
    }

    #[test]
    fn the_domain_is_the_fixtures() {
        assert_eq!(
            fixture()["domain"].as_str().expect("a domain").as_bytes(),
            BINDING_V2_DOMAIN,
            "the fixture spells the NUL as \\u0000"
        );
    }

    /// Every head of the fixture is [`attest_binding_v2`]'s, and differs from
    /// v1's head of the same server nonce and enclave.
    #[test]
    fn every_head_is_the_fixtures() {
        let v = fixture();
        let heads = v["heads"].as_array().expect("heads");
        assert!(heads.len() >= 4, "the fixture holds its vectors");
        for case in heads {
            let sn = case["server_nonce"].as_str().expect("a server nonce");
            let id = uuid(&case["enclave_id"]);
            let rp = case["rp_nonce"].as_str().expect("an RP nonce");
            let got = attest_binding_v2(sn.as_bytes(), id, rp);
            assert_eq!(hex(&got), case["head_v2"].as_str().expect("hex"), "{}", case["why"]);
            assert_eq!(hex(&attest_binding(sn.as_bytes(), id)), case["head_v1"].as_str().expect("hex"));
            assert_ne!(got, attest_binding(sn.as_bytes(), id), "a v2 head is never the v1 head");
        }
    }

    /// Every block of the fixture: v1's block (zero tail, key tail or GPU
    /// tail) with its head replaced, through [`bind`].
    #[test]
    fn every_block_is_the_fixtures() {
        let v = fixture();
        for case in v["blocks"].as_array().expect("blocks") {
            let sn = case["server_nonce"].as_str().expect("a server nonce");
            let id = uuid(&case["enclave_id"]);
            let rp = case["rp_nonce"].as_str().expect("an RP nonce");
            let v1 = hex64(&case["user_data_v1"]);
            let got = bind(Binding::V2, v1, sn.as_bytes(), id, Some(rp));
            assert_eq!(got, hex64(&case["user_data_v2"]), "{}", case["why"]);
            assert_eq!(got[32..], v1[32..], "the tail is v1's");
            assert_eq!(bind(Binding::V1, v1, sn.as_bytes(), id, Some(rp)), v1, "v1 is the block unchanged");
            assert_eq!(
                hex(&crate::quote_report_data::for_user_data(&got)),
                case["report_data_v2"].as_str().expect("hex")
            );
        }
    }

    /// The fixture's v1 blocks are this module's: zero tail and key tail.
    #[test]
    fn the_fixtures_v1_blocks_are_this_modules() {
        let v = fixture();
        for case in v["blocks"].as_array().expect("blocks") {
            let sn = case["server_nonce"].as_str().expect("a server nonce");
            let id = uuid(&case["enclave_id"]);
            let want = hex64(&case["user_data_v1"]);
            match case["tail"].as_str().expect("a tail") {
                "zeros" => assert_eq!(attest_user_data(sn.as_bytes(), id), want),
                "key" => {
                    let key = crate::crypto::base64url_decode(case["encryption_pubkey"].as_str().expect("a key"))
                        .expect("base64url");
                    assert_eq!(attest_user_data_with_key(sn.as_bytes(), id, &key), want);
                }
                "gpu" => {
                    let key = crate::crypto::base64url_decode(case["encryption_pubkey"].as_str().expect("a key"))
                        .expect("base64url");
                    let digest = hex_bytes(&case["evidence_digest"]);
                    let d: [u8; 32] = digest.try_into().expect("32 bytes");
                    assert_eq!(crate::gpu_binding::attest_user_data_with_gpu(sn.as_bytes(), id, &key, &d), want);
                }
                other => panic!("unknown tail {other}"),
            }
        }
    }

    /// The Relying Party nonce, the server nonce and the enclave each move
    /// the head; the nonce's text is what is hashed.
    #[test]
    fn each_input_moves_the_head() {
        let id = Uuid::from_u128(7);
        let a = attest_binding_v2(b"server-nonce-a", id, "cnAtbm9uY2U");
        assert_ne!(a, attest_binding_v2(b"server-nonce-a", id, "cnAtbm9uY2V"), "another RP nonce");
        assert_ne!(a, attest_binding_v2(b"server-nonce-b", id, "cnAtbm9uY2U"), "another server nonce");
        assert_ne!(a, attest_binding_v2(b"server-nonce-a", Uuid::from_u128(8), "cnAtbm9uY2U"), "another enclave");
    }

    /// The declared binding: v2 with a nonce, v1 without one, v1 with one
    /// accepted only under `accept`, every other declaration refused.
    #[test]
    fn the_declared_binding_is_judged() {
        use UnboundNonce::{Accept, Refuse};
        assert_eq!(declared(Some(2), true, Accept), Ok(Binding::V2));
        assert_eq!(declared(Some(2), true, Refuse), Ok(Binding::V2));
        assert_eq!(declared(Some(2), false, Accept), Err(BindingRefusal::V2WithoutNonce));
        assert_eq!(declared(None, true, Accept), Ok(Binding::V1));
        assert_eq!(declared(Some(1), true, Accept), Ok(Binding::V1));
        assert_eq!(declared(None, true, Refuse), Err(BindingRefusal::UnboundNonceRefused));
        assert_eq!(declared(Some(1), true, Refuse), Err(BindingRefusal::UnboundNonceRefused));
        assert_eq!(declared(None, false, Refuse), Ok(Binding::V1), "no RP nonce: nothing to bind");
        assert_eq!(declared(Some(3), true, Accept), Err(BindingRefusal::UnknownVersion));
        assert_eq!(declared(Some(0), false, Accept), Err(BindingRefusal::UnknownVersion));
        assert_eq!(for_agent(Some("cnAtbm9uY2U")), Binding::V2);
        assert_eq!(for_agent(None), Binding::V1);
    }

    /// The switch reads `accept` or `refuse`, unset or empty `accept`, and
    /// nothing else.
    #[test]
    fn the_switch_reads_two_words() {
        assert_eq!(unbound_nonce_from(None), Ok(UnboundNonce::Accept));
        assert_eq!(unbound_nonce_from(Some("")), Ok(UnboundNonce::Accept));
        assert_eq!(unbound_nonce_from(Some("accept")), Ok(UnboundNonce::Accept));
        assert_eq!(unbound_nonce_from(Some("refuse")), Ok(UnboundNonce::Refuse));
        for bad in ["Refuse", " refuse", "deny", "true"] {
            assert!(unbound_nonce_from(Some(bad)).is_err(), "{bad}");
        }
        assert_eq!(UnboundNonce::Accept.as_str(), "accept");
        assert_eq!(UnboundNonce::Refuse.as_str(), "refuse");
    }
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
