//! The refusals of NRAS's answer itself (route A, B300-13, 2026-10-14).
//!
//! verifier-svc's route A (`nras.rs`) sends a composite attestation's GPU
//! evidence to NVIDIA's Remote Attestation Service and reads the detached EAT
//! it answers: an overall token and one token per GPU, each signed ES384 by a
//! key NRAS publishes. Before any claim of a GPU is read as a fact, the
//! answer itself must verify: its form, each token's algorithm, key,
//! signature, issuer and validity window, the nonce it carries, the claims
//! version, and the overall token's digest of each GPU token (`submods`).
//! An answer that fails one of these carries no fact about any GPU, so its
//! refusal is not one of `gpu_tcb`'s four sentences (whose test holds that no
//! other source writes them) but one of this module's, under the code
//! `nras_answer_unverified` (`fail_code::RULES`).
//!
//! Every sentence starts with [`PREFIX`] and ends `; refused before any
//! policy`. It names the token (the overall one, or a GPU's position, the
//! `GPU-n` NRAS names), the check, and a claim's name from a closed list the
//! route holds: never a string NRAS wrote, a key id, or a byte of a token.
//!
//! Standalone (no sibling module). Written on the workstation on 2026-10-14;
//! built and tested in WSL, not built on the server.

use std::fmt;

/// The words every refusal of NRAS's answer starts with. `fail_code::RULES`
/// gives every reason that starts with them the code
/// `nras_answer_unverified`.
pub const PREFIX: &str = "NRAS's answer for the GPU evidence does not verify";

/// The end of every sentence.
const TAIL: &str = "; refused before any policy";

/// A token of NRAS's detached EAT.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Token {
    /// The overall token, `[["JWT", token], ...]`.
    Overall,
    /// The token of the GPU at this position of the evidence sent, which NRAS
    /// names `GPU-n`.
    Gpu(usize),
}

impl fmt::Display for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Overall => f.write_str("the overall token"),
            Self::Gpu(n) => write!(f, "the token of GPU {n}"),
        }
    }
}

/// Why NRAS's answer is refused, before any fact of a GPU is read from it.
///
/// Its `Display` is the sentence recorded as `fail_reason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NrasRefusal {
    /// The answer is not a detached EAT of one token per evidence sent, named
    /// `GPU-0` to `GPU-(n-1)`.
    Form,
    /// NRAS refused the request with this HTTP status: `400`, `413` or
    /// `422`, the evidence refused (its syntax, its size, its content). A
    /// `401` to `407` or `415` is a fault of the service's own request (its
    /// key, its account, its URL, its headers) and any other `4xx` an answer
    /// verifier-svc does not know: both a 503, transient like `408` and
    /// `429`, never this refusal.
    Status(u16),
    /// The token's header does not say `ES384` with a key id.
    Algorithm(Token),
    /// The token's key id is not among NRAS's published keys, after one
    /// fetch of them again.
    KeyUnknown(Token),
    /// The published key cannot be used: not an EC P-384 key, its
    /// certificate (`x5c[0]`) does not carry it, is not issued by `x5c[1]`,
    /// or is outside its validity period.
    KeyCertificate(Token),
    /// The token's ES384 signature does not verify under its key.
    Signature(Token),
    /// The token's `iss` is not NRAS's.
    Issuer(Token),
    /// The token is outside its `nbf` to `exp` window, with NVIDIA's 60 s of
    /// skew.
    Window(Token),
    /// The token's `eat_nonce` is not this attestation's GPU nonce.
    Nonce(Token),
    /// The token's claims version is not `4.0`.
    ClaimsVersion(Token),
    /// The overall token's `submods` is not one SHA-256 digest of each GPU
    /// token, named `GPU-0` to `GPU-(n-1)`.
    Submods,
    /// A claim the route reads is absent from the token.
    ClaimAbsent {
        /// The token.
        token: Token,
        /// The claim's name, from the route's closed list.
        claim: &'static str,
    },
    /// A claim of a GPU's token does not have the form the route reads.
    ClaimMalformed {
        /// The GPU's position.
        gpu: usize,
        /// The claim's name, from the route's closed list.
        claim: &'static str,
    },
    /// NRAS left a claim of a GPU's token `null` (it did not try to obtain
    /// it) and no earlier failure of that GPU explains it, so the null would
    /// decide the verdict: a RIM NRAS did not try to fetch is not a RIM its
    /// service failed to give (`gpu_tcb::RimFacts::NotObtained`).
    ClaimUnexplained {
        /// The GPU's position.
        gpu: usize,
        /// The claim's name, from the route's closed list.
        claim: &'static str,
    },
    /// Every GPU verifies and `x-nvidia-overall-att-result` is not `true`:
    /// NRAS's own verdict contradicts the claims it signed.
    OverallFalse,
}

impl fmt::Display for NrasRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{PREFIX}: ")?;
        match *self {
            Self::Form => f.write_str("it is not one signed token per GPU evidence sent"),
            Self::Status(status) => write!(f, "NRAS refused the request with HTTP {status}"),
            Self::Algorithm(t) => write!(f, "{t} is not signed ES384 with a key id"),
            Self::KeyUnknown(t) => write!(f, "{t} names a key NRAS does not publish"),
            Self::KeyCertificate(t) => write!(f, "the published key of {t} has no usable certificate"),
            Self::Signature(t) => write!(f, "the signature of {t} does not verify"),
            Self::Issuer(t) => write!(f, "{t} is not issued by NRAS"),
            Self::Window(t) => write!(f, "{t} is outside its validity window"),
            Self::Nonce(t) => write!(f, "{t} does not carry this attestation's GPU nonce"),
            Self::ClaimsVersion(t) => write!(f, "{t} is not of claims version 4.0"),
            Self::Submods => f.write_str("the overall token does not hold the digest of each GPU token"),
            Self::ClaimAbsent { token, claim } => write!(f, "{token} has no claim {claim}"),
            Self::ClaimMalformed { gpu, claim } => {
                write!(f, "the claim {claim} of GPU {gpu} does not have the form NRAS documents")
            }
            Self::ClaimUnexplained { gpu, claim } => write!(
                f,
                "the claim {claim} of GPU {gpu} is null and no earlier failure of that GPU explains it"
            ),
            Self::OverallFalse => {
                f.write_str("its overall result is not true while every GPU's claims verify")
            }
        }?;
        f.write_str(TAIL)
    }
}

impl std::error::Error for NrasRefusal {}

/// Every kind of refusal, each once: what the tests of this module and of
/// `fail_code` hold to their sentences and their code.
#[cfg(test)]
pub(crate) fn every_refusal_for_tests() -> Vec<NrasRefusal> {
    let overall = Token::Overall;
    let gpu = Token::Gpu(3);
    vec![
        NrasRefusal::Form,
        NrasRefusal::Status(400),
        NrasRefusal::Algorithm(overall),
        NrasRefusal::KeyUnknown(gpu),
        NrasRefusal::KeyCertificate(overall),
        NrasRefusal::Signature(gpu),
        NrasRefusal::Issuer(overall),
        NrasRefusal::Window(gpu),
        NrasRefusal::Nonce(gpu),
        NrasRefusal::ClaimsVersion(overall),
        NrasRefusal::Submods,
        NrasRefusal::ClaimAbsent { token: gpu, claim: "measres" },
        NrasRefusal::ClaimMalformed { gpu: 1, claim: "hwmodel" },
        NrasRefusal::ClaimUnexplained { gpu: 0, claim: "x-nvidia-gpu-vbios-rim-fetched" },
        NrasRefusal::OverallFalse,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One refusal of each variant: a new variant stops this compiling until
    /// [`every_refusal_for_tests`] lists it.
    #[test]
    fn every_variant_is_listed_once() {
        let every = every_refusal_for_tests();
        let mut seen = [false; 15];
        for refusal in &every {
            let slot = match refusal {
                NrasRefusal::Form => 0,
                NrasRefusal::Status(_) => 1,
                NrasRefusal::Algorithm(_) => 2,
                NrasRefusal::KeyUnknown(_) => 3,
                NrasRefusal::KeyCertificate(_) => 4,
                NrasRefusal::Signature(_) => 5,
                NrasRefusal::Issuer(_) => 6,
                NrasRefusal::Window(_) => 7,
                NrasRefusal::Nonce(_) => 8,
                NrasRefusal::ClaimsVersion(_) => 9,
                NrasRefusal::Submods => 10,
                NrasRefusal::ClaimAbsent { .. } => 11,
                NrasRefusal::ClaimMalformed { .. } => 12,
                NrasRefusal::ClaimUnexplained { .. } => 13,
                NrasRefusal::OverallFalse => 14,
            };
            assert!(!seen[slot], "{refusal:?} listed twice");
            seen[slot] = true;
        }
        assert!(seen.iter().all(|s| *s), "{seen:?}");
    }

    /// Every sentence starts with the prefix, ends with the tail, is one
    /// clean sentence, and is not one of `gpu_tcb`'s: no GPU fact is stated
    /// by a refusal of the answer that would carry it.
    #[test]
    fn every_refusal_is_one_sentence_under_the_prefix() {
        for refusal in every_refusal_for_tests() {
            let sentence = refusal.to_string();
            assert!(sentence.starts_with(PREFIX), "{sentence}");
            assert!(sentence.ends_with(TAIL), "{sentence}");
            assert!(!sentence.contains("  "), "{sentence:?}");
            assert_eq!(
                crate::fail_code::classify(&sentence),
                crate::fail_code::FailCode::NrasAnswerUnverified,
                "{sentence}"
            );
        }
        assert_eq!(
            NrasRefusal::Signature(Token::Gpu(3)).to_string(),
            "NRAS's answer for the GPU evidence does not verify: the signature of the token of GPU 3 \
             does not verify; refused before any policy"
        );
        assert_eq!(
            NrasRefusal::OverallFalse.to_string(),
            "NRAS's answer for the GPU evidence does not verify: its overall result is not true while \
             every GPU's claims verify; refused before any policy"
        );
    }
}
