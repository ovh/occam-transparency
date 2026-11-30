//! The signed release receipt (DEMO-RECEIPT, 2026-10-17).
//!
//! # The problem this closes
//!
//! When the decision plane releases a secret (`POST .../secrets/{name}/release`,
//! api-gw's `rest::secrets`), the only trace of it was an audit entry,
//! `secret.released`, sealed and stored by audit-svc. A Relying Party, and the
//! public demo page whose disk card says "the disk opened because the VM was
//! attested", could read that an entry exists (the demo feed lists its action
//! and time) and nothing it could verify: the feed is the service's word.
//!
//! A receipt is the decision plane's own statement of the release, signed with
//! the **same** key as its attestation results. In `tee` mode that key was born
//! in the decision-plane guest's encrypted memory and is bound to its SEV-SNP
//! report by [`crate::result_signer_binding`], so a browser that verifies the
//! report to AMD's root and the receipt's signature under the bound key knows
//! that the measured decision plane, and nothing the operator can sign with,
//! released that secret to that enclave on that result.
//!
//! # What a receipt is
//!
//! A compact JWS, ES256:
//!
//! ```text
//!   header  = {"alg":"ES256","kid":<the result key's kid>,"typ":"occam-release-receipt+jwt"}
//!   payload = {"iss","iat","jti","receipt":"occam/release-receipt/v1","tenant_id",
//!              "enclave_id","result_jti","tee_type","measurement",
//!              "secret_name_sha256","kind"[,"gpus"]}
//! ```
//!
//! both JSON texts compact, keys in that order ([`Claims`]'s field order, which
//! serde keeps). `result_jti` is the `jti` of the Attestation Result the secret
//! was released on, `tee_type` and `measurement` that result's (`tee_type`, and
//! `cpu_claims.measurement` copied as it is), `kind` `share` or `whole`, `gpus`
//! the count of the result's `gpu_claims`, written only when it carries some
//! (the weights key of a GPU image, B300-10). `secret_name_sha256` is
//! [`name_commitment`]: SHA-256 of the name's UTF-8 bytes, lowercase hex, no
//! domain tag. It keeps the name out of a public feed's clear text; it hides
//! nothing from whoever can guess the name (`<image id>-root`), which is what
//! lets the demo page recompute it.
//!
//! Nothing in it is secret: no value, no share, no policy, no region, no node.
//!
//! # Why it cannot be taken for a result
//!
//! The header's `typ` is its own, and the claim sets are disjoint: a receipt
//! has no `aud`, no `exp`, no `eat_profile`, no `cpu_claims`; a result has no
//! `receipt`. api-gw's release path refuses a token whose `typ` is [`TYP`]
//! before it reads anything else, and a receipt's payload does not deserialise
//! as `AttestationClaims`; the SDK's `occam.verify.verify` refuses the `typ`
//! too, and `verify_release_receipt` refuses a result.
//!
//! # What it does not attest
//!
//! The customer's half of a split secret: it leaves the customer's own
//! releaser, which signs nothing (a receipt of kind `share` says the service
//! released ITS share). And it does not expire: it states a past fact, so a
//! verifier checks its signature and its claims, never a clock.
//!
//! # Why this is a module
//!
//! It is a binding between two ends - api-gw signs, the SDK
//! (`occam.verify.verify_release_receipt`, written from this format's
//! documentation, not from this code) and the demo page verify - and every
//! binding of this repository spelled out twice was eventually spelled out
//! differently. The vectors are computed outside every implementation, by
//! `tools/testdata/release-receipt-vectors.py`, into
//! `tests/fixtures/release_receipt.json`, which they all read.

use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::crypto::base64url_encode;
use crate::types::TeeType;

/// The header's `typ`, a receipt's and never a result's (`JWT`).
pub const TYP: &str = "occam-release-receipt+jwt";

/// The payload's `receipt` claim: the format and its version. A v2 changes it.
pub const VERSION: &str = "occam/release-receipt/v1";

/// What was released: the secret whole, or the service's share of a split one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// The secret itself.
    Whole,
    /// The service's half of a 2-of-2 split secret
    /// ([`crate::secret_split`]): useless alone.
    Share,
}

/// What a release knows when it signs its receipt. One struct, so that no
/// function takes eleven arguments (`clippy::too_many_arguments`).
#[derive(Debug, Clone, Copy)]
pub struct Input<'a> {
    /// The service's issuer, the `iss` of its results.
    pub issuer: &'a str,
    /// When the receipt is signed, in Unix seconds.
    pub iat: i64,
    /// The receipt's own identifier, random.
    pub jti: Uuid,
    /// The tenant of the result and of the secret.
    pub tenant_id: Uuid,
    /// The enclave the secret was released to.
    pub enclave_id: Uuid,
    /// The `jti` of the Attestation Result it was released on.
    pub result_jti: Uuid,
    /// That result's `tee_type`.
    pub tee_type: TeeType,
    /// That result's `cpu_claims.measurement`, hex, copied as it is.
    pub measurement: &'a str,
    /// The secret's name, which the receipt carries only as
    /// [`name_commitment`].
    pub name: &'a str,
    /// Whether what was released is a share.
    pub is_share: bool,
    /// The count of the result's `gpu_claims`, `None` without any.
    pub gpus: Option<usize>,
}

/// A receipt's payload, its fields in the order they are written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Claims {
    /// The issuer.
    pub iss: String,
    /// When it was signed.
    pub iat: i64,
    /// The receipt's identifier.
    pub jti: Uuid,
    /// [`VERSION`].
    pub receipt: &'static str,
    /// The tenant.
    pub tenant_id: Uuid,
    /// The enclave.
    pub enclave_id: Uuid,
    /// The result's `jti`.
    pub result_jti: Uuid,
    /// The result's TEE type, as results write it (`SEV_SNP`, `TDX`, ...).
    pub tee_type: TeeType,
    /// The result's measurement.
    pub measurement: String,
    /// [`name_commitment`] of the secret's name.
    pub secret_name_sha256: String,
    /// `whole` or `share`.
    pub kind: Kind,
    /// The result's GPUs, written only for a result that carries some.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpus: Option<usize>,
}

/// A receipt's claims. Infallible: every field is taken from `input`.
#[must_use]
pub fn claims(input: &Input<'_>) -> Claims {
    Claims {
        iss: input.issuer.to_owned(),
        iat: input.iat,
        jti: input.jti,
        receipt: VERSION,
        tenant_id: input.tenant_id,
        enclave_id: input.enclave_id,
        result_jti: input.result_jti,
        tee_type: input.tee_type,
        measurement: input.measurement.to_owned(),
        secret_name_sha256: name_commitment(input.name),
        kind: if input.is_share { Kind::Share } else { Kind::Whole },
        gpus: input.gpus,
    }
}

/// SHA-256 of `name`'s UTF-8 bytes, lowercase hex: the commitment a receipt
/// carries in place of the secret's name.
#[must_use]
pub fn name_commitment(name: &str) -> String {
    use std::fmt::Write as _;
    Sha256::digest(name.as_bytes()).iter().fold(String::with_capacity(64), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// The header, its keys in this order.
#[derive(Serialize)]
struct Header<'a> {
    alg: &'static str,
    kid: &'a str,
    typ: &'static str,
}

/// `base64url(header) . base64url(payload)`, what the result key signs.
///
/// # Errors
///
/// serde_json's, which a `Claims` cannot give in practice.
pub fn signing_input(kid: &str, claims: &Claims) -> Result<String, serde_json::Error> {
    let header = serde_json::to_string(&Header { alg: "ES256", kid, typ: TYP })?;
    let payload = serde_json::to_string(claims)?;
    Ok(format!("{}.{}", base64url_encode(header.as_bytes()), base64url_encode(payload.as_bytes())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::{Signer as _, Verifier as _};
    use p256::ecdsa::{Signature, SigningKey};

    const FIXTURE: &str = include_str!("../tests/fixtures/release_receipt.json");

    fn fixture() -> serde_json::Value {
        serde_json::from_str(FIXTURE).expect("the fixture is JSON")
    }

    fn uuid_of(v: &serde_json::Value) -> Uuid {
        Uuid::parse_str(v.as_str().expect("a UUID text")).expect("a UUID")
    }

    fn kid(f: &serde_json::Value) -> String {
        f["jwks"]["keys"][0]["kid"].as_str().expect("the fixture's kid").to_owned()
    }

    /// Every accepted vector: the claims this module builds from the vector's
    /// input serialise to the fixture's payload, byte for byte, the signing
    /// input is the fixture's, and the name's commitment the fixture's (the
    /// name outside ASCII included).
    #[test]
    fn every_accepted_vector_builds_the_fixtures_bytes() {
        let f = fixture();
        assert_eq!(f["typ"], TYP);
        assert_eq!(f["receipt"], VERSION);
        let kid = kid(&f);
        let accepted = f["accepted"].as_array().expect("accepted vectors");
        assert!(accepted.len() >= 4, "{} accepted vectors", accepted.len());
        for v in accepted {
            let i = &v["input"];
            let name = i["name"].as_str().expect("a name");
            let measurement = i["measurement"].as_str().expect("a measurement");
            let input = Input {
                issuer: i["issuer"].as_str().expect("an issuer"),
                iat: i["iat"].as_i64().expect("an iat"),
                jti: uuid_of(&i["jti"]),
                tenant_id: uuid_of(&i["tenant_id"]),
                enclave_id: uuid_of(&i["enclave_id"]),
                result_jti: uuid_of(&i["result_jti"]),
                tee_type: serde_json::from_value(i["tee_type"].clone()).expect("a TEE type"),
                measurement,
                name,
                is_share: i["is_share"].as_bool().expect("is_share"),
                gpus: i["gpus"].as_u64().map(|n| usize::try_from(n).expect("a count")),
            };
            let c = claims(&input);
            let label = v["name"].as_str().unwrap_or("?");
            assert_eq!(serde_json::to_string(&c).expect("serialises"), v["payload"].as_str().expect("payload"), "{label}");
            assert_eq!(signing_input(&kid, &c).expect("serialises"), v["signing_input"].as_str().expect("input"), "{label}");
            assert_eq!(name_commitment(name), v["secret_name_sha256"].as_str().expect("commitment"), "{label}");
            assert_eq!(c.secret_name_sha256, name_commitment(name), "{label}");
        }
    }

    /// The fixture's signatures verify under the key whose scalar is 0x2a x 32
    /// (the result key of api-gw's tests and of `result_signer_binding.json`),
    /// and `p256` signs each signing input into the same 64 bytes: RFC 6979 on
    /// both sides, so the Rust signer and the Python generator agree.
    #[test]
    fn the_fixtures_signatures_verify_and_are_rfc6979() {
        let f = fixture();
        let key = SigningKey::from_bytes(&[0x2au8; 32].into()).expect("a P-256 scalar");
        let verifying = key.verifying_key();
        for v in f["accepted"].as_array().expect("accepted vectors") {
            let input = v["signing_input"].as_str().expect("input");
            let raw = crate::crypto::base64url_decode(v["signature"].as_str().expect("signature")).expect("base64url");
            let signature = Signature::from_slice(&raw).expect("r || s");
            verifying.verify(input.as_bytes(), &signature).expect("the fixture's signature verifies");
            let ours: Signature = key.sign(input.as_bytes());
            assert_eq!(ours.to_bytes().to_vec(), raw, "{}", v["name"]);
            assert_eq!(v["token"].as_str().expect("token"), format!("{input}.{}", v["signature"].as_str().expect("signature")));
        }
    }

    /// The header carries `typ` and `kid`, and its `typ` is not a result's.
    #[test]
    fn the_header_is_a_receipts() {
        let c = Claims {
            iss: "i".to_owned(),
            iat: 0,
            jti: Uuid::nil(),
            receipt: VERSION,
            tenant_id: Uuid::nil(),
            enclave_id: Uuid::nil(),
            result_jti: Uuid::nil(),
            tee_type: TeeType::SevSnp,
            measurement: String::new(),
            secret_name_sha256: name_commitment("n"),
            kind: Kind::Whole,
            gpus: None,
        };
        let input = signing_input("kid-1", &c).expect("serialises");
        let header = crate::crypto::base64url_decode(input.split('.').next().expect("a header")).expect("base64url");
        assert_eq!(header, br#"{"alg":"ES256","kid":"kid-1","typ":"occam-release-receipt+jwt"}"#);
        assert_ne!(TYP, "JWT");
        let payload = serde_json::to_value(&c).expect("serialises");
        assert!(payload.get("gpus").is_none(), "gpus written without GPUs: {payload}");
        for absent in ["aud", "exp", "eat_profile", "cpu_claims", "policy_id"] {
            assert!(payload.get(absent).is_none(), "{absent} in {payload}");
        }
    }
}
