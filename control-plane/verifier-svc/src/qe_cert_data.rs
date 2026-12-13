//! The Intel ECDSA quote signature section, and the PCK certificate it carries.
//!
//! # Why this module exists
//!
//! Until 2026-09-19 the SGX and TDX verifiers obtained the PCK certificate
//! from one place only: [`crate::pck_cache::PckCache`], which nothing has ever
//! written an Intel entry into. An Intel ECDSA quote **carries its own PCK
//! certificate chain**: the signature section ends in *certification data*,
//! and when its type is `5` that data is the PEM chain - PCK leaf, platform or
//! processor CA, root - for the very key that signed the Quoting Enclave
//! report in this quote. Nothing has to be fetched.
//!
//! The same certificate also carries what Intel's TCB verdict is looked up by
//! (see [`crate::pck_ext`]), so no part of Intel collateral needs the
//! platform's PPID or a `GET /pckcert` at all.
//!
//! # Two layouts, and the one that was missing
//!
//! Every offset below is into the *signature section*, which SGX and TDX
//! share: `quote[header_len + report_body_len ..]`, and in a version-5 quote
//! (TDX 1.5, read since 2026-10-06) `quote[48 + 6 + body_len ..]`, after the
//! six-byte body descriptor.
//!
//! **Version 3** (SGX only) is flat. Since SGX was removed on 2026-10-02 no
//! verifier in this service reads a version-3 quote; the layout and its tests
//! stay as a reading of Intel's format, kept beside the version 4 that TDX
//! uses:
//!
//! ```text
//! [0..4]        signature_data_len (u32 LE)
//! [4..68]       ISV enclave report signature (r ‖ s)
//! [68..132]     ECDSA attestation public key (x ‖ y)
//! [132..516]    QE Report - an SGX report body, 384 bytes
//! [516..580]    QE Report signature by the PCK (r ‖ s)
//! [580..582]    QE Auth Data size (u16 LE)               = n
//! [582..582+n]  QE Auth Data
//! then          cert_data_type (u16 LE) = 5, cert_data_size (u32 LE), PEM chain
//! ```
//!
//! **Version 4** (TDX, and SGX from DCAP v4) wraps everything after the
//! attestation key in certification data of type `6`, *QE Report
//! Certification Data*, whose own certification data is the type-5 chain:
//!
//! ```text
//! [0..4]        signature_data_len (u32 LE)
//! [4..68]       ISV / TD report signature (r ‖ s)
//! [68..132]     ECDSA attestation public key (x ‖ y)
//! [132..134]    cert_data_type (u16 LE) = 6
//! [134..138]    cert_data_size (u32 LE)
//! [138..]       QE Report (384) ‖ its signature (64) ‖ auth size (u16) ‖
//!               auth data ‖ cert_data_type = 5 ‖ size (u32) ‖ PEM chain
//! ```
//!
//! **This module read only the version-3 layout until 2026-09-23**, for both
//! verifiers, so a real version-4 quote was read six bytes early: the "QE
//! report" began with the type-6 header and the binding check refused every
//! TDX quote real hardware can produce - the second time in this repository
//! that a layout written from the specification refused every genuine quote
//! (the first was the SEV-SNP report version 5). Found the first time a
//! genuine quote was parsed, a production TDX quote published by Google's
//! `go-tdx-guest` (`tests/fixtures/intel/pcs/`).

use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature, VerifyingKey};
use subtle::ConstantTimeEq as _;
use uuid::Uuid;

use occam_shared::AttestationError;

// ─── Signature-section offsets ───────────────────────────────────────────────

/// ISV enclave / TD report signature, `r ‖ s`.
const ISV_SIGNATURE_OFFSET: usize = 4;

/// ECDSA attestation public key, `x ‖ y`.
const ATT_KEY_OFFSET: usize = 68;

/// Where the version-dependent part begins: the QE report in version 3, the
/// type-6 certification data header in version 4.
const QE_PART_OFFSET: usize = 132;

/// Length of the QE report, which is an **SGX** report body in every quote,
/// TDX included.
pub(crate) const QE_REPORT_LEN: usize = 384;

/// Size of the QE auth data in the **version-3** layout, as a little-endian
/// `u16`. Kept for the tests that build a flat section byte by byte.
pub(crate) const QE_AUTH_SIZE_OFFSET: usize = QE_PART_OFFSET + QE_REPORT_LEN + 64;

/// Where the QE auth data begins in the **version-3** layout.
pub(crate) const QE_AUTH_DATA_OFFSET: usize = QE_AUTH_SIZE_OFFSET + 2;

// ─── Offsets inside an SGX report body (the QE report) ───────────────────────
//
// From Intel's SGX report body definition, and checked on 2026-09-23 against
// the QE report of the production TDX quote: MRSIGNER at 128 read
// `dc9e2a7c…a8c5`, which is the `mrsigner` Intel publishes for the TD QE.

/// `MISCSELECT`, 4 bytes.
pub(crate) const REPORT_MISCSELECT: usize = 16;
/// `ATTRIBUTES`, 16 bytes.
pub(crate) const REPORT_ATTRIBUTES: usize = 48;
/// `MRSIGNER`, 32 bytes.
pub(crate) const REPORT_MRSIGNER: usize = 128;
/// `ISVPRODID`, u16 LE.
pub(crate) const REPORT_ISVPRODID: usize = 256;
/// `ISVSVN`, u16 LE.
pub(crate) const REPORT_ISVSVN: usize = 258;
/// `REPORT_DATA`, 64 bytes - 320 in an SGX report body, and not the 520 of a
/// TD report body: the QE report inside a TDX quote is still an SGX one.
pub(crate) const REPORT_DATA: usize = 320;

// ─── Certification data types ────────────────────────────────────────────────

/// PPID in clear text, with CPUSVN, PCESVN and PCEID.
pub(crate) const CERT_TYPE_PPID_CLEARTEXT: u16 = 1;

/// PPID encrypted under RSA-2048-OAEP, with CPUSVN, PCESVN and PCEID.
pub(crate) const CERT_TYPE_PPID_RSA2048: u16 = 2;

/// PPID encrypted under RSA-3072-OAEP, with CPUSVN, PCESVN and PCEID.
pub(crate) const CERT_TYPE_PPID_RSA3072: u16 = 3;

/// The PCK leaf certificate alone.
pub(crate) const CERT_TYPE_PCK_LEAF: u16 = 4;

/// The whole PCK certificate chain, PEM, leaf first.
pub(crate) const CERT_TYPE_PCK_CHAIN: u16 = 5;

/// QE report certification data: the QE report, its signature and auth data,
/// and then certification data of its own. The version-4 wrapper.
pub(crate) const CERT_TYPE_QE_REPORT: u16 = 6;

/// A platform manifest, for multi-package platforms.
pub(crate) const CERT_TYPE_PLATFORM_MANIFEST: u16 = 7;

/// The largest certification data block read, in bytes, before anything in
/// it is parsed (S-QUOTESIZE, the core security audit of 2026-12-12).
///
/// Its size is the quote's to state, and until that day it was bounded only
/// by the quote's end, so a quote of a few hundred kilobytes handed its first
/// PEM block to the certificate parser before any signature was checked, and
/// the parser's cost grows faster than the bytes (x509-cert 0.2 on der 0.7
/// sorts a decoded SET OF by insertion). Every genuine quote in
/// `tests/fixtures/intel/` was measured with Python on 2026-12-12: the
/// outer type-6 block is 4165 or 4166 bytes, the PCK chain inside it 3677 or
/// 3678 (three certificates, PEM). 16 KiB is about four times the largest.
pub(crate) const MAX_CERTIFICATION_DATA_LEN: usize = 16 * 1024;

// ─── PEM delimiters ──────────────────────────────────────────────────────────

const PEM_BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
const PEM_END: &[u8] = b"-----END CERTIFICATE-----";

// ─── Types ───────────────────────────────────────────────────────────────────

/// Which signature-section layout a quote uses, by quote version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    /// Quote version 3: flat (SGX only; no production reader since SGX was
    /// removed on 2026-10-02).
    V3,
    /// Quote version 4: QE report certification data (type 6).
    V4,
}

impl Layout {
    /// The layout of a quote of `version`, or `None` for one this module does
    /// not answer for. Version 5 (TDX 1.5) is not answered here: its signature
    /// section is the version-4 one, after a body descriptor and a body this
    /// function knows nothing of, so the TDX verifier frames it itself and
    /// passes [`Layout::V4`] (Intel's QVL, `Quote::parse`, reads the version-4
    /// section for every version above 3).
    #[must_use]
    pub const fn for_version(version: u16) -> Option<Self> {
        match version {
            3 => Some(Self::V3),
            4 => Some(Self::V4),
            _ => None,
        }
    }
}

/// The PCK certificate chain a quote carried, split for
/// [`crate::chain::verify_path`].
///
/// The split is by PEM block and not by parsing: whether these bytes are
/// certificates at all is `chain::verify_path`'s question.
#[derive(Debug, Clone)]
pub struct QuotePckChain {
    /// The leaf - the PCK certificate whose key signed this quote's QE report.
    pub leaf: Vec<u8>,
    /// Everything after the leaf, from the next certificate on: the issuers
    /// offered as a path to the pinned Intel root. May be empty.
    pub issuers: Vec<u8>,
}

/// Everything in a signature section, located and copied out.
///
/// Attacker-controlled bytes, every one of them, until
/// [`crate::chain::verify_path`] has anchored `pck` and [`verify_qe_report`]
/// and [`verify_quote_signature`] have passed.
#[derive(Debug, Clone)]
pub struct SignatureSection {
    /// Signature over header ‖ report body - with a version-5 quote's body
    /// descriptor between them - by the attestation key.
    pub isv_signature: [u8; 64],
    /// The attestation public key, `x ‖ y`.
    pub attestation_key: [u8; 64],
    /// The Quoting Enclave's report, an SGX report body.
    pub qe_report: [u8; QE_REPORT_LEN],
    /// The QE report's signature by the PCK.
    pub qe_report_signature: [u8; 64],
    /// QE authentication data, bound into the QE report with the key.
    pub qe_auth_data: Vec<u8>,
    /// The PCK certificate chain.
    pub pck: QuotePckChain,
}

impl SignatureSection {
    /// The QE report's `ISVSVN`.
    #[must_use]
    pub const fn qe_isvsvn(&self) -> u16 {
        u16::from_le_bytes([
            self.qe_report[REPORT_ISVSVN],
            self.qe_report[REPORT_ISVSVN + 1],
        ])
    }
}

// ─── Parsing ─────────────────────────────────────────────────────────────────

/// Locate every field of a quote's signature section.
///
/// `sig_data` is the quote from the end of its report body onwards; the caller
/// knows which report body length applies, and nothing else here does.
///
/// This performs **no** cryptography and asserts nothing about trust.
///
/// # Errors
///
/// [`AttestationError::QuoteVerificationFailed`] when a field runs past the end
/// of the quote, when a certification data type is not the one the layout
/// requires, or when the chain is not PEM. Every one of those is a refusal:
/// there is no second source for any of these fields.
pub fn parse_signature_section(
    sig_data: &[u8],
    layout: Layout,
) -> Result<SignatureSection, AttestationError> {
    let isv_signature = fixed::<64>(sig_data, ISV_SIGNATURE_OFFSET, "the quote signature")?;
    let attestation_key = fixed::<64>(sig_data, ATT_KEY_OFFSET, "the attestation key")?;

    let qe_part = match layout {
        Layout::V3 => sig_data
            .get(QE_PART_OFFSET..)
            .ok_or_else(|| fail("quote too short for the QE report"))?,
        Layout::V4 => {
            let (cert_type, body) = certification_data(sig_data, QE_PART_OFFSET)?;
            if cert_type != CERT_TYPE_QE_REPORT {
                return Err(fail(format!(
                    "a version-4 quote must carry QE report certification data (type \
                     {CERT_TYPE_QE_REPORT}) after its attestation key; this one carries type \
                     {cert_type} ({})",
                    describe_cert_type(cert_type)
                )));
            }
            body
        }
    };

    let qe_report = fixed::<QE_REPORT_LEN>(qe_part, 0, "the QE report")?;
    let qe_report_signature = fixed::<64>(qe_part, QE_REPORT_LEN, "the QE report signature")?;

    let size_at = QE_REPORT_LEN + 64;
    let size_bytes = fixed::<2>(qe_part, size_at, "the QE auth data size")?;
    let auth_size = usize::from(u16::from_le_bytes(size_bytes));
    let auth_at = size_at + 2;
    let qe_auth_data = qe_part
        .get(auth_at..auth_at + auth_size)
        .ok_or_else(|| fail("QE auth data runs past the end of the quote"))?
        .to_vec();

    let (cert_type, cert_data) = certification_data(qe_part, auth_at + auth_size)?;
    if cert_type != CERT_TYPE_PCK_CHAIN {
        return Err(fail(format!(
            "quote certification data is type {cert_type} ({}), and this verifier can only use \
             type {CERT_TYPE_PCK_CHAIN}, the embedded PCK certificate chain. The other types \
             name a platform instead of carrying its certificate",
            describe_cert_type(cert_type)
        )));
    }

    Ok(SignatureSection {
        isv_signature,
        attestation_key,
        qe_report,
        qe_report_signature,
        qe_auth_data,
        pck: split_pem_chain(cert_data)?,
    })
}

/// A certification data block at `at`: its type and its content.
fn certification_data(bytes: &[u8], at: usize) -> Result<(u16, &[u8]), AttestationError> {
    let header = bytes.get(at..at.saturating_add(6)).ok_or_else(|| {
        fail("quote carries no certification data where it must, so it carries no PCK certificate")
    })?;
    let cert_type = u16::from_le_bytes([header[0], header[1]]);
    let size = usize::try_from(u32::from_le_bytes([
        header[2], header[3], header[4], header[5],
    ]))
    .map_err(|_| fail("certification data size does not fit this platform's address space"))?;
    if size > MAX_CERTIFICATION_DATA_LEN {
        return Err(fail(format!(
            "certification data declares {size} bytes, more than the {MAX_CERTIFICATION_DATA_LEN} \
             this verifier reads (a genuine PCK chain is under 4 KiB)"
        )));
    }
    let body_at = at + 6;
    let body_end = body_at
        .checked_add(size)
        .ok_or_else(|| fail("certification data size overflows the quote"))?;
    let body = bytes
        .get(body_at..body_end)
        .ok_or_else(|| fail("certification data runs past the end of the quote"))?;
    Ok((cert_type, body))
}

/// `N` bytes at `at`, or a refusal naming `what`.
fn fixed<const N: usize>(bytes: &[u8], at: usize, what: &str) -> Result<[u8; N], AttestationError> {
    bytes
        .get(at..at.saturating_add(N))
        .and_then(|s| <[u8; N]>::try_from(s).ok())
        .ok_or_else(|| fail(format!("quote too short for {what}")))
}

/// Split a PEM bundle into its first block and the certificates after it.
fn split_pem_chain(cert_data: &[u8]) -> Result<QuotePckChain, AttestationError> {
    let begin = find_subslice(cert_data, PEM_BEGIN).ok_or_else(|| {
        fail("quote certification data claims to be a PCK certificate chain but holds no PEM certificate")
    })?;
    let end = find_subslice(&cert_data[begin..], PEM_END)
        .map(|at| begin + at + PEM_END.len())
        .ok_or_else(|| fail("the PCK certificate in this quote is not terminated"))?;

    // From the next BEGIN, not from the byte after END: whatever separates
    // them - a newline in Intel's case - is not a certificate, and a PEM
    // reader that is handed it first is free to refuse the whole bundle.
    //
    // And up to the last END, not to the end of the block, for the same
    // reason. Intel's DCAP quote library writes this bundle as a C string:
    // on a Xeon 6527P (DCAP 1.27, 2026-09-30) the block's declared 3678
    // bytes end `-----END CERTIFICATE-----\n\0`. `load_pem_chain` refuses
    // the whole bundle over that NUL, `chain::parse_certs` turns the refusal
    // into an empty pool, and every quote from that machine was rejected as
    // "no issuer found". The go-tdx-guest vector ends `\n` and hid it.
    let rest = &cert_data[end..];
    let issuers = find_subslice(rest, PEM_BEGIN).map_or_else(Vec::new, |at| {
        let tail = &rest[at..];
        let last_end = rfind_subslice(tail, PEM_END).map_or(tail.len(), |e| e + PEM_END.len());
        tail[..last_end].to_vec()
    });

    Ok(QuotePckChain {
        leaf: cert_data[begin..end].to_vec(),
        issuers,
    })
}

// ─── Verification ────────────────────────────────────────────────────────────

/// Tie the attestation key to Intel's Quoting Enclave.
///
/// The check whose absence made everything else decorative. The quote is
/// signed by an attestation key carried *inside the quote*, so verifying that
/// signature proves only that whoever wrote the quote also signed it. What ties
/// the key to Intel is the Quoting Enclave report:
///
/// 1. `qe_report.report_data[..32] == SHA256(att_pubkey ‖ qe_auth_data)` -
///    the QE stating that it generated this attestation key;
/// 2. the QE report is signed by the PCK, whose chain the caller has already
///    validated to the pinned Intel root.
///
/// What this does **not** prove is that the enclave that wrote the report is
/// Intel's QE and not some other enclave the PCE certified. That is the QE
/// identity check, against Intel's signed `enclaveIdentity`; see
/// [`crate::intel_tcb::appraise_qe_identity`].
///
/// # Errors
///
/// [`AttestationError::QuoteVerificationFailed`] on any mismatch.
pub fn verify_qe_report(section: &SignatureSection) -> Result<(), AttestationError> {
    let mut binding = Vec::with_capacity(64 + section.qe_auth_data.len());
    binding.extend_from_slice(&section.attestation_key);
    binding.extend_from_slice(&section.qe_auth_data);
    let expected = occam_shared::crypto::sha256(&binding);

    // Constant-time: one side is attacker-controlled and the other derives
    // from their input, so a timing signal would let them search byte by byte.
    let committed = &section.qe_report[REPORT_DATA..REPORT_DATA + 32];
    if !bool::from(expected.ct_eq(committed)) {
        return Err(fail(
            "QE report does not commit to the attestation key in this quote",
        ));
    }

    let pck_key = crate::x509_util::extract_p256_pubkey(&section.pck.leaf)
        .ok_or_else(|| fail("PCK certificate carries no usable P-256 key"))?;
    let signature = Signature::from_slice(&section.qe_report_signature)
        .map_err(|_| fail("QE report signature is malformed"))?;
    pck_key
        .verify(&section.qe_report, &signature)
        .map_err(|_| fail("QE report signature does not verify under the PCK"))?;

    tracing::debug!("QE report binds the attestation key, and the PCK signed it");
    Ok(())
}

/// Verify the quote's own signature over `signed` - header ‖ report body,
/// with a version-5 quote's body descriptor between them - under the
/// attestation key.
///
/// Must run after [`verify_qe_report`]: until that passes, the key is simply
/// whatever the quote carried.
///
/// # Errors
///
/// [`AttestationError::QuoteVerificationFailed`] when the key or signature is
/// malformed or the signature does not verify.
pub fn verify_quote_signature(
    signed: &[u8],
    section: &SignatureSection,
) -> Result<(), AttestationError> {
    let signature = Signature::from_slice(&section.isv_signature)
        .map_err(|_| fail("Invalid ECDSA signature format"))?;
    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1..].copy_from_slice(&section.attestation_key);
    let key =
        VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| fail("Invalid attestation public key"))?;

    // SECURITY: the MESSAGE, not a digest. `Verifier::verify` hashes its
    // argument itself; handing it `sha256(signed)` computed SHA256(SHA256(m)),
    // which no quote from real Intel hardware could match - shipped once.
    key.verify(signed, &signature)
        .map_err(|_| fail("ECDSA signature verification failed"))
}

/// A certification data type in words, for an operator reading a refusal.
const fn describe_cert_type(cert_type: u16) -> &'static str {
    match cert_type {
        CERT_TYPE_PPID_CLEARTEXT => "PPID in clear text",
        CERT_TYPE_PPID_RSA2048 => "PPID encrypted under RSA-2048",
        CERT_TYPE_PPID_RSA3072 => "PPID encrypted under RSA-3072",
        CERT_TYPE_PCK_LEAF => "PCK leaf certificate only, with no issuer chain",
        CERT_TYPE_PCK_CHAIN => "PCK certificate chain",
        CERT_TYPE_QE_REPORT => "QE report certification data",
        CERT_TYPE_PLATFORM_MANIFEST => "a platform manifest",
        _ => "not a type this verifier knows",
    }
}

/// Index of the first occurrence of `needle` in `haystack`.
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn rfind_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).rposition(|w| w == needle)
}

/// Every refusal in this module has the same shape. The reason describes the
/// shape of the input, never its contents.
fn fail(reason: impl Into<String>) -> AttestationError {
    AttestationError::QuoteVerificationFailed {
        enclave_id: Uuid::nil(),
        reason: reason.into(),
    }
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// The Intel chain fixture: a self-signed test hierarchy wearing
    /// Intel-shaped DNs, used for its *shape* only.
    const CHAIN_PEM: &[u8] = include_bytes!("../tests/fixtures/intel/chain.pem");

    /// A production TDX quote, version 4. See the manifest beside it.
    const REAL_TDX_QUOTE: &[u8] =
        include_bytes!("../tests/fixtures/intel/pcs/tdx-quote-v4-spr-e4.dat");

    /// The TD report body is 584 bytes after a 48-byte header.
    const REAL_SIG_OFFSET: usize = 48 + 584;

    /// A flat (version-3) section carrying `cert_data` under `cert_type`.
    fn v3_section(auth_size: u16, cert_type: u16, cert_data: &[u8]) -> Vec<u8> {
        let auth = usize::from(auth_size);
        let mut s = vec![0u8; QE_AUTH_DATA_OFFSET + auth + 6 + cert_data.len()];
        s[QE_AUTH_SIZE_OFFSET..QE_AUTH_SIZE_OFFSET + 2].copy_from_slice(&auth_size.to_le_bytes());
        let at = QE_AUTH_DATA_OFFSET + auth;
        s[at..at + 2].copy_from_slice(&cert_type.to_le_bytes());
        let size = u32::try_from(cert_data.len()).expect("test data is small");
        s[at + 2..at + 6].copy_from_slice(&size.to_le_bytes());
        s[at + 6..].copy_from_slice(cert_data);
        s
    }

    fn pem_count(bytes: &[u8]) -> usize {
        bytes
            .windows(PEM_BEGIN.len())
            .filter(|w| *w == PEM_BEGIN)
            .count()
    }

    // ── The real quote ───────────────────────────────────────────────────

    /// The defect this rewrite is for, on the only genuine Intel quote in the
    /// repository. Read with the version-3 layout it yields no QE binding at
    /// all; read with the version-4 layout, every field lands where Python
    /// found it and both signatures verify.
    #[test]
    fn a_real_version_4_quote_is_read_with_the_nested_layout() {
        let sig = &REAL_TDX_QUOTE[REAL_SIG_OFFSET..];

        let section = parse_signature_section(sig, Layout::V4).expect("the real quote parses");
        assert_eq!(section.qe_auth_data.len(), 32);
        assert_eq!(pem_count(&section.pck.leaf), 1);
        assert_eq!(pem_count(&section.pck.issuers), 2, "Platform CA and root");
        assert_eq!(section.qe_isvsvn(), 4);
        assert_eq!(
            section.qe_report[REPORT_MRSIGNER..REPORT_MRSIGNER + 4],
            [0xdc, 0x9e, 0x2a, 0x7c],
            "MRSIGNER of Intel's TD QE, as Python read it"
        );

        verify_qe_report(&section).expect("the QE report binds the key and the PCK signed it");
        verify_quote_signature(&REAL_TDX_QUOTE[..REAL_SIG_OFFSET], &section)
            .expect("the quote signature verifies under the attestation key");

        // The old reading, for the record: the flat layout puts the QE
        // report where the type-6 header is, and cannot find a chain.
        assert!(
            parse_signature_section(sig, Layout::V3)
                .and_then(|s| verify_qe_report(&s))
                .is_err(),
            "the version-3 layout must not accept a version-4 quote"
        );
    }

    /// A quote from a Xeon 6527P, whose Intel DCAP library ends the
    /// PCK chain with a NUL. See `tests/fixtures/intel/live/manifest.json`.
    const GNR_TDX_QUOTE: &[u8] =
        include_bytes!("../tests/fixtures/intel/live/tdx-quote-v4-gnr-6527p.dat");

    /// The defect this split's end bound is for. Until 2026-09-30 the issuers
    /// ran to the end of the block, NUL included, and `chain::all_certs` read
    /// none of them - so the pool was empty and the path could not be built.
    #[test]
    fn the_issuers_of_a_nul_terminated_chain_are_two_certificates_a_pem_reader_accepts() {
        let section = parse_signature_section(&GNR_TDX_QUOTE[REAL_SIG_OFFSET..], Layout::V4)
            .expect("the Granite Rapids quote parses");
        assert_eq!(pem_count(&section.pck.leaf), 1);
        assert_eq!(pem_count(&section.pck.issuers), 2, "Platform CA and root");
        assert!(
            section.pck.issuers.ends_with(PEM_END),
            "nothing after the last END"
        );
        assert_eq!(crate::chain::all_certs(&section.pck.issuers).len(), 2);
        assert_eq!(section.qe_isvsvn(), 8);
        verify_qe_report(&section).expect("the QE report binds the key and the PCK signed it");
        verify_quote_signature(&GNR_TDX_QUOTE[..REAL_SIG_OFFSET], &section)
            .expect("the quote signature verifies under the attestation key");
    }

    /// The same end bound on a synthetic block, for the shapes the real quote
    /// does not have: several trailing bytes, and none at all.
    #[test]
    fn whatever_follows_the_last_certificate_is_not_an_issuer() {
        for trailer in [&b""[..], b"\n", b"\n\0", b"\0\0\0\0", b"\n\0garbage"] {
            let mut data = CHAIN_PEM.to_vec();
            while data.last().is_some_and(u8::is_ascii_whitespace) {
                data.pop();
            }
            data.extend_from_slice(trailer);
            let parsed =
                parse_signature_section(&v3_section(32, CERT_TYPE_PCK_CHAIN, &data), Layout::V3)
                    .unwrap_or_else(|e| panic!("trailer {trailer:?} must parse: {e}"));
            assert!(parsed.pck.issuers.ends_with(PEM_END), "trailer {trailer:?}");
            assert_eq!(
                crate::chain::all_certs(&parsed.pck.issuers).len(),
                pem_count(CHAIN_PEM) - 1,
                "trailer {trailer:?}"
            );
        }
    }

    /// S-QUOTESIZE (core security audit of 2026-12-12): a certification data
    /// block larger than [`MAX_CERTIFICATION_DATA_LEN`] is refused before its
    /// PEM is split or parsed, in the flat layout and in the version-4
    /// wrapper; one at the bound, and every genuine quote, still parse.
    #[test]
    fn s_quotesize_an_oversized_certification_data_block_is_refused_before_it_is_read() {
        let padded = |len: usize| {
            let mut data = CHAIN_PEM.to_vec();
            data.resize(len, b'\n');
            data
        };
        parse_signature_section(
            &v3_section(32, CERT_TYPE_PCK_CHAIN, &padded(MAX_CERTIFICATION_DATA_LEN)),
            Layout::V3,
        )
        .expect("a block at the bound is read");
        let refused = parse_signature_section(
            &v3_section(32, CERT_TYPE_PCK_CHAIN, &padded(MAX_CERTIFICATION_DATA_LEN + 1)),
            Layout::V3,
        )
        .expect_err("a block past the bound is refused");
        assert!(refused.to_string().contains("more than"), "{refused}");

        // The version-4 wrapper: the real quote's type-6 size raised past the
        // bound, the quote grown to hold it.
        let mut sig = REAL_TDX_QUOTE[REAL_SIG_OFFSET..].to_vec();
        let declared = MAX_CERTIFICATION_DATA_LEN + 1;
        sig[134..138].copy_from_slice(&u32::try_from(declared).expect("small").to_le_bytes());
        sig.resize(138 + declared, b'\n');
        let refused = parse_signature_section(&sig, Layout::V4).expect_err("an oversized wrapper");
        assert!(refused.to_string().contains("more than"), "{refused}");

        for quote in [REAL_TDX_QUOTE, GNR_TDX_QUOTE] {
            parse_signature_section(&quote[REAL_SIG_OFFSET..], Layout::V4).expect("a genuine quote still parses");
        }
    }

    #[test]
    fn a_tampered_real_quote_no_longer_verifies() {
        let mut quote = REAL_TDX_QUOTE.to_vec();
        quote[48 + 136] ^= 1; // one bit of MRTD
        let section =
            parse_signature_section(&quote[REAL_SIG_OFFSET..], Layout::V4).expect("still parses");
        assert!(verify_quote_signature(&quote[..REAL_SIG_OFFSET], &section).is_err());

        let mut quote = REAL_TDX_QUOTE.to_vec();
        quote[REAL_SIG_OFFSET + 138 + REPORT_DATA] ^= 1; // the QE's commitment
        let section =
            parse_signature_section(&quote[REAL_SIG_OFFSET..], Layout::V4).expect("still parses");
        assert!(verify_qe_report(&section).is_err());
    }

    #[test]
    fn a_version_4_section_whose_wrapper_is_not_type_6_is_refused() {
        let mut sig = REAL_TDX_QUOTE[REAL_SIG_OFFSET..].to_vec();
        sig[QE_PART_OFFSET..QE_PART_OFFSET + 2].copy_from_slice(&CERT_TYPE_PCK_CHAIN.to_le_bytes());
        let err = parse_signature_section(&sig, Layout::V4).expect_err("type 6 is required");
        assert!(err.to_string().contains("type 5"), "got: {err}");
    }

    // ── The flat layout ──────────────────────────────────────────────────

    #[test]
    fn a_type_5_block_yields_the_leaf_and_the_issuers_behind_it() {
        let parsed =
            parse_signature_section(&v3_section(32, CERT_TYPE_PCK_CHAIN, CHAIN_PEM), Layout::V3)
                .expect("a well-formed type-5 block parses");
        assert_eq!(
            pem_count(&parsed.pck.leaf),
            1,
            "the leaf must be one certificate"
        );
        let in_bundle = pem_count(CHAIN_PEM);
        assert!(in_bundle > 1, "the fixture must hold more than one cert");
        assert_eq!(pem_count(&parsed.pck.issuers), in_bundle - 1);
        assert!(parsed.pck.issuers.starts_with(PEM_BEGIN));
        assert!(parsed.pck.leaf.ends_with(PEM_END));
    }

    #[test]
    fn the_auth_data_length_actually_moves_the_certification_data() {
        for auth_size in [0u16, 1, 32, 300] {
            let parsed = parse_signature_section(
                &v3_section(auth_size, CERT_TYPE_PCK_CHAIN, CHAIN_PEM),
                Layout::V3,
            )
            .unwrap_or_else(|e| panic!("auth_size {auth_size} must parse: {e}"));
            assert!(parsed.pck.leaf.starts_with(PEM_BEGIN));
            assert_eq!(parsed.qe_auth_data.len(), usize::from(auth_size));
        }
    }

    #[test]
    fn a_certification_data_type_other_than_five_is_refused_and_named() {
        for cert_type in [
            CERT_TYPE_PPID_CLEARTEXT,
            CERT_TYPE_PPID_RSA2048,
            CERT_TYPE_PPID_RSA3072,
            CERT_TYPE_PCK_LEAF,
            CERT_TYPE_QE_REPORT,
            CERT_TYPE_PLATFORM_MANIFEST,
            9999,
        ] {
            let err = parse_signature_section(&v3_section(32, cert_type, CHAIN_PEM), Layout::V3)
                .expect_err("only type 5 carries a usable chain");
            assert!(
                err.to_string().contains(&cert_type.to_string()),
                "the refusal must name the type it saw, got: {err}"
            );
        }
    }

    #[test]
    fn sizes_running_past_the_end_are_refused() {
        let mut s = v3_section(32, CERT_TYPE_PCK_CHAIN, CHAIN_PEM);
        let at = QE_AUTH_DATA_OFFSET + 32;
        s[at + 2..at + 6].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse_signature_section(&s, Layout::V3).is_err());

        let mut s = v3_section(32, CERT_TYPE_PCK_CHAIN, CHAIN_PEM);
        s[QE_AUTH_SIZE_OFFSET..QE_AUTH_SIZE_OFFSET + 2].copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(parse_signature_section(&s, Layout::V3).is_err());

        let mut s = REAL_TDX_QUOTE[REAL_SIG_OFFSET..].to_vec();
        s[QE_PART_OFFSET + 2..QE_PART_OFFSET + 6].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse_signature_section(&s, Layout::V4).is_err());
    }

    #[test]
    fn a_section_too_short_to_hold_certification_data_is_refused() {
        for len in [0usize, 100, QE_AUTH_SIZE_OFFSET, QE_AUTH_DATA_OFFSET] {
            for layout in [Layout::V3, Layout::V4] {
                assert!(
                    parse_signature_section(&vec![0u8; len], layout).is_err(),
                    "a section of {len} bytes must not be read past its end"
                );
            }
        }
    }

    #[test]
    fn a_type_5_block_that_is_not_pem_is_refused() {
        let err = parse_signature_section(
            &v3_section(32, CERT_TYPE_PCK_CHAIN, &[0xAB; 512]),
            Layout::V3,
        )
        .expect_err("DER in a type-5 block is not a chain Intel emits");
        assert!(err.to_string().contains("PEM"), "got: {err}");
    }

    #[test]
    fn an_unterminated_certificate_is_refused() {
        let mut truncated = Vec::from(PEM_BEGIN);
        truncated.extend_from_slice(b"\nQUJD\n");
        assert!(parse_signature_section(
            &v3_section(0, CERT_TYPE_PCK_CHAIN, &truncated),
            Layout::V3
        )
        .is_err());
    }

    #[test]
    fn a_lone_leaf_parses_with_an_empty_issuer_pool() {
        let end = find_subslice(CHAIN_PEM, PEM_END).expect("the fixture is PEM") + PEM_END.len();
        let one = CHAIN_PEM[..end].to_vec();
        let parsed = parse_signature_section(&v3_section(0, CERT_TYPE_PCK_CHAIN, &one), Layout::V3)
            .expect("one certificate is still a chain");
        { let left = &parsed.pck.issuers; assert!(left.is_empty(), "not empty: {left:?}"); }
    }

    #[test]
    fn a_zero_section_does_not_bind_its_attestation_key() {
        let s =
            parse_signature_section(&v3_section(32, CERT_TYPE_PCK_CHAIN, CHAIN_PEM), Layout::V3)
                .expect("parses");
        assert!(verify_qe_report(&s).is_err());
    }

    #[test]
    fn only_versions_3_and_4_have_a_layout() {
        assert_eq!(Layout::for_version(3), Some(Layout::V3));
        assert_eq!(Layout::for_version(4), Some(Layout::V4));
        assert_eq!(Layout::for_version(5), None);
        assert_eq!(Layout::for_version(2), None);
    }
}
