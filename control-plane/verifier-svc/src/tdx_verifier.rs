//! Intel TDX quote verification.
//!
//! Implements verification of Intel Trust Domain Extensions (TDX) quotes
//! using the TDX DCAP attestation format (based on SGX DCAP v4 with TDX
//! extensions).
//!
//! ## TDX quote structure
//!
//! ```text
//! +---------------------------+
//! | Header (48B)              |  version=4 or 5, att_key_type=2, tee_type=0x81
//! +---------------------------+
//! | Body descriptor (6B)      |  version 5 only: type (u16) 3, size (u32) 648
//! +---------------------------+
//! | TD Report Body (584B)     |  a TD report 1.0, at these offsets in both
//! |   TEE_TCB_SVN (16B)       |
//! |   MRSEAM (48B)            |
//! |   MRSIGNER_SEAM (48B)     |
//! |   SEAMATTRIBUTES (8B)     |
//! |   TD_ATTRIBUTES (8B)      |
//! |   XFAM (8B)               |
//! |   MRTD (48B)              |  <-- Trust Domain measurement
//! |   MRCONFIGID (48B)        |
//! |   MROWNER (48B)           |
//! |   MROWNERCONFIG (48B)     |
//! |   RTMR0..3 (4x48B)       |  <-- Runtime measurements
//! |   REPORT_DATA (64B)       |  <-- user data
//! |   TEE_TCB_SVN2 (16B)      |  version 5 (TD report 1.5, 648B) only: the TCB now
//! |   MRSERVICETD (48B)       |  version 5 only: the bound service TDs, 0 if none
//! +---------------------------+
//! | Quote Signature           |  ECDSA P-256, QE report certification data
//! +---------------------------+
//! ```
//!
//! The quote signature covers everything above it: header, descriptor (in
//! version 5) and body.
//!
//! ## Security invariants
//!
//! - Raw quote bytes are never logged.
//! - MRTD is never included in client-facing error messages.
//! - Signature verification uses ECDSA P-256 (same as SGX DCAP).
//! - The PCK chain is validated to the pinned Intel root, the QE against
//!   Intel's QE identity, and the TDX module against Intel's TCB info.
//!
//! ## Exercised against a real quote
//!
//! Since 2026-09-23, on a production TDX quote published by Google's
//! `go-tdx-guest` and on the collateral Intel PCS served for it that day
//! (`tests/fixtures/intel/pcs/`). It is the first Intel quote this repository
//! has held, and the first thing it showed was that every real TDX quote had
//! been read with the wrong signature-section layout. What it cannot show is
//! an *acceptance*: the platform is from 2023, below every level Intel
//! publishes today, and the verifier correctly refuses it as `Unknown`.
//!
//! ## Quote version 5 (TDX 1.5), read since 2026-10-06 on two genuine quotes
//!
//! Refused as an unknown format until that day. Intel's TD Quoting Enclave
//! writes a version-5 quote when the TD report's `TEE_TCB_SVN2` differs from
//! its `TEE_TCB_SVN` - the TDX module was updated under the running TD - and
//! for every TD report of type version 1, which the TDX module writes for a
//! TD with a service TD, or of type version 3 (`determine_quote_version` in
//! `quoting_enclave_tdqe.cpp`, read at DCAP 1.18, 1.24, 1.25 and 1.27.101;
//! `tdg_mr_report.c`, TDX module 1.5.28). The 48-byte header is followed by a
//! six-byte body descriptor - type (u16), then size (u32) - and the body; the
//! quote signature covers all three, and the signature section after them is
//! the version-4 one (Intel's QVL, `Quote::parse`, at `d12717e3`). Both
//! genuine quotes show it: their signature verifies over those 702 bytes and
//! not over the header and the body without the descriptor.
//!
//! Only body type 3, the 648-byte TD report 1.5, is read: the TD report 1.0
//! fields at their version-4 offsets, then `TEE_TCB_SVN2` (16 bytes) and
//! `MRSERVICETD` (48). It is the type of the two quotes in
//! `tests/fixtures/intel/v5/`, and of every version-5 quote Intel's TDQE
//! writes up to DCAP 1.24. Type 2, a TD report 1.0 in a version-5 envelope,
//! is accepted by Intel's QVL and written by none of the four TDQE releases
//! read; type 4, the 885-byte "TD report 1.5 Ex" a TDQE writes since DCAP
//! 1.25 for a TD report of type version 3 that carries a TD id or a VM id
//! (and since 1.27 the service-TD extension), has no genuine quote in
//! go-tdx-guest, trustee, Phala's dcap-qvl, Automata's DCAP attestation or
//! Intel's QVL samples (searched on 2026-10-06; every version-5 quote there
//! is type 3). Both stay unknown formats until a genuine quote of either
//! exists.
//!
//! `TEE_TCB_SVN` is the TCB the TD was launched under, `TEE_TCB_SVN2` the one
//! it runs under now: Intel's verdict is read for both and the worse wins
//! ([`crate::intel_tcb::select_tdx_tcb_status`]). `MRSERVICETD` must be zero,
//! which the TDX module writes when no service TD is bound
//! (`calculate_servtd_hash`, TDX module 1.5.28): a bound service TD - a
//! migration TD sets the key the TD's state is exported under - is named by
//! no policy and appraised by nothing here, so its TD is refused, like a
//! debuggable one.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use async_trait::async_trait;
use occam_shared::types::TeeType;
use occam_shared::AttestationError;

use crate::intel_collateral::{intel_tcb_status_is_refused, IntelCollateral};
use crate::intel_tcb::{IntelTee, TdTcb};
use crate::qe_cert_data::{self, Layout, SignatureSection};
use crate::{VerificationResult, VerifyContext};

// =============================================================================
// TDX quote constants
// =============================================================================

/// Minimum valid TDX quote length (header + TD report 1.0 body), the shortest
/// either version can be; a version-5 body is bounds-checked where it is cut.
const TDX_MIN_QUOTE_LEN: usize = 632;

/// TDX quote header length (same as SGX DCAP v4).
const TDX_HEADER_LEN: usize = 48;

/// TEE type field offset in header.
const TEE_TYPE_OFFSET: usize = 4;

/// Expected TEE type value for TDX in the quote header.
const TDX_TEE_TYPE: u32 = 0x81;

/// TD report body length.
const TD_REPORT_BODY_LEN: usize = 584;

/// TEE_TCB_SVN offset within TD report body (16 bytes).
const TEE_TCB_SVN_OFFSET: usize = 0;

/// MRSEAM offset within TD report body.
const MRSEAM_OFFSET: usize = 16;

/// `TD_ATTRIBUTES` offset within TD report body (8 bytes, little-endian).
const TD_ATTRIBUTES_OFFSET: usize = 120;

/// `TD_ATTRIBUTES` bit 0 - `TUD.DEBUG`.
///
/// SECURITY: when set, the host can inspect and modify the trust domain's
/// memory through the debug interface. A quote from a debuggable TD is
/// structurally valid and cryptographically sound, and attests nothing: the
/// operator can read every secret the TD holds. It must be refused.
///
/// It was checked nowhere in the workspace before 2026-09-07 - zero
/// occurrences of the field, in the verifier or anywhere else.
const TD_ATTRIBUTES_DEBUG: u64 = 1 << 0;

/// `TD_ATTRIBUTES` bit 28 - `SEPT_VE_DISABLE`: an EPT violation on a
/// pending private page is not turned into a #VE the guest handles.
///
/// Required since 2026-10-28 (audit M-2). Without it the host can make the
/// guest take a #VE at a point of its choosing, the attack Linux closes by
/// refusing to boot such a TD unless it is debuggable (`tdx_early_init`,
/// "TD misconfiguration: SEPT_VE_DISABLE attribute must be set"). Every
/// committed TD quote of this deployment's own TDs sets it: the Xeon 6527P
/// one (`tests/fixtures/intel/live/`), the lab TD's on the Xeon 6542Y
/// (`td-6542y/`) and the HGX B300 TD's (`td-b300-20261022/`), each
/// `0x10000000`. So do both published version-5 quotes (`v5/`). The one that
/// does not, `pcs/tdx-quote-v4-spr-e4.dat` (go-tdx-guest's, `0x40000000`,
/// PKS alone), is from a guest older than that Linux check.
const TD_ATTRIBUTES_SEPT_VE_DISABLE: u64 = 1 << 28;

/// `TD_ATTRIBUTES` bit 29 - `MIGRATABLE`: the TD may be migrated by a
/// migration TD, which exports its state under a key neither the TD
/// measurement nor any policy names.
///
/// Refused since 2026-10-28 (audit M-2), like the SEV-SNP side's
/// `MIGRATE_MA`. The TD measurement covers neither `TD_ATTRIBUTES` nor
/// `XFAM`, so an authentic image launched migratable matched the tenant's
/// signed measurement.
const TD_ATTRIBUTES_MIGRATABLE: u64 = 1 << 29;

/// Why `td_attributes` is refused, or `None`: DEBUG set, MIGRATABLE set, or
/// SEPT_VE_DISABLE clear, in that order (audit of 2026-10-28, M-2). The one
/// reading of the attribute bits, before the quote's signature is checked.
const fn td_attributes_refusal(td_attributes: u64) -> Option<&'static str> {
    if td_attributes & TD_ATTRIBUTES_DEBUG != 0 {
        Some("TD_ATTRIBUTES.DEBUG is set")
    } else if td_attributes & TD_ATTRIBUTES_MIGRATABLE != 0 {
        Some("TD_ATTRIBUTES.MIGRATABLE is set: the TD may be migrated, and this verifier does not appraise a migration TD")
    } else if td_attributes & TD_ATTRIBUTES_SEPT_VE_DISABLE == 0 {
        Some("TD_ATTRIBUTES.SEPT_VE_DISABLE is clear: the host can inject #VE exceptions into the TD")
    } else {
        None
    }
}

/// `XFAM` offset within TD report body (8 bytes).
const XFAM_OFFSET: usize = 128;

/// MRTD (Trust Domain measurement) offset within TD report body.
///
/// **This was 184 until 2026-09-07, which is `MRCONFIGID`.** The TD report
/// body is a fixed sequence of fields, and reading it one 48-byte field late
/// meant the value compared against a policy's measurement whitelist was not
/// the measurement of the trust domain at all.
///
/// The body's own arithmetic proves the correct value. Working forward:
/// `seam_attributes` at 112 is 8 bytes, `TD_ATTRIBUTES` at 120 is 8, `XFAM`
/// at 128 is 8 - so `MRTD` begins at **136**, `MRCONFIGID` at 184, `MROWNER`
/// at 232, `MROWNERCONFIG` at 280, `RTMR0..3` at 328/376/424/472, and
/// `REPORT_DATA` at 520 - which is the value this file already had right, and
/// which is only reachable with `MRTD` at 136.
///
/// The tests could not see it: they built a quote with these same constants,
/// so the write and the read were symmetric. `mrtd_is_not_mrconfigid` below
/// uses offsets written out from the specification instead.
const MRTD_OFFSET: usize = 136;

/// MRTD length (48 bytes, SHA-384).
const MRTD_LEN: usize = 48;

/// MROWNER offset within TD report body.
///
/// **This was 280 until 2026-09-07, which is `MROWNERCONFIG`** - the same
/// one-field shift as `MRTD_OFFSET` above.
const MROWNER_OFFSET: usize = 232;

/// MROWNER length.
const MROWNER_LEN: usize = 48;

/// `RTMR0` offset within the TD report body; `RTMR1..3` follow, 48 bytes
/// each (328/376/424/472, the arithmetic of the `MRTD_OFFSET` comment).
const RTMR0_OFFSET: usize = 328;

/// One RTMR (SHA-384).
const RTMR_LEN: usize = 48;

/// Report data offset within TD report body.
const REPORT_DATA_OFFSET: usize = 520;

/// Report data length.
const REPORT_DATA_LEN: usize = 64;

/// `att_key_type` in the header, u16 LE at offset 2.
const ATT_KEY_TYPE_OFFSET: usize = 2;

/// ECDSA-256-with-P-256, the only attestation key type this verifier reads.
const ATT_KEY_TYPE_ECDSA_P256: u16 = 2;

/// `MRSIGNERSEAM` offset within the TD report body (48 bytes): who signed the
/// TDX module, checked against Intel's TCB info.
const MRSIGNERSEAM_OFFSET: usize = 64;

/// `SEAMATTRIBUTES` offset within the TD report body (8 bytes).
const SEAMATTRIBUTES_OFFSET: usize = 112;

/// TDX quote version 4: the TD report 1.0 body right after the header.
const TDX_QUOTE_VERSION: u16 = 4;

/// TDX quote version 5 (TDX 1.5): a body descriptor, then the body.
const TDX_QUOTE_VERSION_5: u16 = 5;

/// The version-5 body descriptor: body type (u16 LE), then body size (u32 LE).
const BODY_DESCRIPTOR_LEN: usize = 6;

/// Body type 3, a TD report 1.5: the only version-5 body read here.
///
/// Intel's QVL calls it `BODY_TD_REPORT15_TYPE`.
const BODY_TYPE_TD_REPORT_15: u16 = 3;

/// A TD report 1.5 body: a TD report 1.0, `TEE_TCB_SVN2`, `MRSERVICETD`.
///
/// 584 + 16 + 48 bytes.
const TD_REPORT_15_BODY_LEN: usize = 648;

/// `TEE_TCB_SVN2` offset within a TD report 1.5 body (16 bytes).
///
/// The TCB of the TDX module the TD runs under now; `TEE_TCB_SVN` is that of
/// the module it was launched under.
const TEE_TCB_SVN2_OFFSET: usize = 584;

/// `MRSERVICETD` offset within a TD report 1.5 body.
const MRSERVICETD_OFFSET: usize = 600;

/// `MRSERVICETD` length (48 bytes, SHA-384).
const MRSERVICETD_LEN: usize = 48;

/// Where a quote's TD report body is, and so where its signed bytes end.
///
/// The signature section after the body has one layout for both versions,
/// the nested one of `qe_cert_data`: Intel's QVL reads the version-4 one for
/// every version above 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyLayout {
    /// Version 4: a TD report 1.0 body right after the header.
    V4TdReport10,
    /// Version 5, body type 3: the descriptor, then a TD report 1.5 body.
    V5TdReport15,
}

impl BodyLayout {
    /// Where the body begins.
    const fn body_offset(self) -> usize {
        match self {
            Self::V4TdReport10 => TDX_HEADER_LEN,
            Self::V5TdReport15 => TDX_HEADER_LEN + BODY_DESCRIPTOR_LEN,
        }
    }

    /// How long the body is.
    const fn body_len(self) -> usize {
        match self {
            Self::V4TdReport10 => TD_REPORT_BODY_LEN,
            Self::V5TdReport15 => TD_REPORT_15_BODY_LEN,
        }
    }

    /// The signed bytes, `quote[..signed_len()]`: header, the descriptor of a
    /// version-5 quote, and body.
    ///
    /// The signature section starts here: at 632 in version 4, as it did
    /// before version 5 was read, and at 702 in version 5.
    const fn signed_len(self) -> usize {
        self.body_offset() + self.body_len()
    }

    /// The TD report's version, for the log.
    const fn td_report(self) -> &'static str {
        match self {
            Self::V4TdReport10 => "1.0",
            Self::V5TdReport15 => "1.5",
        }
    }
}

/// The body layout a quote of `version` declares.
///
/// # Errors
///
/// [`AttestationError::UnknownQuoteFormat`] for a version other than 4 or 5,
/// and for a version-5 body other than a 648-byte type 3: see the module note
/// for why types 2 and 4 stay refused.
fn body_layout(quote: &[u8], version: u16) -> Result<BodyLayout, AttestationError> {
    match version {
        TDX_QUOTE_VERSION => Ok(BodyLayout::V4TdReport10),
        TDX_QUOTE_VERSION_5 => {
            let descriptor = quote
                .get(TDX_HEADER_LEN..TDX_HEADER_LEN + BODY_DESCRIPTOR_LEN)
                .ok_or(AttestationError::UnknownQuoteFormat)?;
            let body_type = u16::from_le_bytes([descriptor[0], descriptor[1]]);
            let body_size =
                u32::from_le_bytes([descriptor[2], descriptor[3], descriptor[4], descriptor[5]]);
            if body_type == BODY_TYPE_TD_REPORT_15
                && usize::try_from(body_size).is_ok_and(|size| size == TD_REPORT_15_BODY_LEN)
            {
                return Ok(BodyLayout::V5TdReport15);
            }
            tracing::warn!(
                body_type,
                body_size,
                "TDX quote version 5 with a body this verifier does not read (only type 3, a 648-byte TD report 1.5)"
            );
            Err(AttestationError::UnknownQuoteFormat)
        }
        _ => Err(AttestationError::UnknownQuoteFormat),
    }
}

// =============================================================================
// Parsed TDX quote (internal)
// =============================================================================

/// Parsed TDX quote -- internal only, never serialized to clients.
struct ParsedTdxQuote {
    /// Quote version.
    version: u16,
    /// Where the body was; the signature covers the quote up to its end.
    layout: BodyLayout,
    /// TEE TCB SVN (first 2 bytes as u16 for interface compatibility).
    tee_tcb_svn: u16,
    /// The TD report's TCB, as Intel's TCB info is matched against it:
    /// `TEE_TCB_SVN`, and `TEE_TCB_SVN2` from a TD report 1.5.
    td_tcb: TdTcb,
    /// `MRSERVICETD`, from a TD report 1.5 only. Enforced zero in `verify_at`.
    mr_servicetd: Option<[u8; MRSERVICETD_LEN]>,
    /// `TD_ATTRIBUTES`, little-endian. Enforced in `verify_at`.
    td_attributes: u64,
    /// `XFAM`, little-endian. Parsed and logged (`TDX quote parsed`) only: it
    /// is not in the verification result, so no policy can constrain it yet.
    /// Not enforced here, because which extended features a workload may use
    /// is a tenant decision and not a property of a valid quote. This said
    /// "recorded so a policy can constrain it" until 2026-10-05, which no
    /// release has done (audit of 2026-10-03, `tee-support-matrix.md`).
    xfam: u64,
    /// MRTD (Trust Domain measurement), the whole 48-byte SHA-384. Cut to 32
    /// until 2026-09-28, with a `mrtd_full` copy only a test read.
    mrtd: [u8; MRTD_LEN],
    /// MROWNER (TD owner identity), the whole 48 bytes.
    mrowner: [u8; MROWNER_LEN],
    /// RTMR0..3. Read nowhere until 2026-10-02: 0-2 go into the measurement
    /// (`occam_shared::tdx_td_measurement`), 3 only into the claims.
    rtmr: [[u8; RTMR_LEN]; 4],
    /// Report data (user data).
    report_data: [u8; 64],
}

// =============================================================================
// TdxVerifier
// =============================================================================

/// Intel TDX quote verifier.
///
/// 1. Parse the quote (version 4, or version 5 with a TD report 1.5; ECDSA
///    P-256; TEE type TDX) and refuse a debuggable trust domain, or one with a
///    service TD bound
/// 2. Take the PCK certificate chain out of the quote and validate it to the
///    Intel Root CA pinned in the binary
/// 3. Tie the attestation key to the QE report and the QE report to the PCK,
///    then verify the quote's signature under the attestation key
/// 4. Compare `user_data`
/// 5. Appraise Intel's collateral - revocation, QE identity, the TDX module,
///    and the platform on both its SGX and TDX axes - and refuse any status
///    Intel does not call good, `Unknown` included
///
/// Every cryptographic step comes before any network one. Until 2026-09-23 the
/// TCB step came second and read a cache nothing wrote, and step 3 read a
/// version-3 layout no TDX quote has, so no TDX quote could pass either.
pub struct TdxVerifier {
    intel: Arc<IntelCollateral>,
}

impl TdxVerifier {
    /// A verifier that appraises through `intel`.
    #[must_use]
    pub const fn new(intel: Arc<IntelCollateral>) -> Self {
        Self { intel }
    }

    /// Parse a TDX quote from raw bytes.
    fn parse_quote(quote: &[u8]) -> Result<ParsedTdxQuote, AttestationError> {
        if quote.len() < TDX_MIN_QUOTE_LEN {
            return Err(AttestationError::UnknownQuoteFormat);
        }

        let version = u16::from_le_bytes([quote[0], quote[1]]);
        let att_key_type =
            u16::from_le_bytes([quote[ATT_KEY_TYPE_OFFSET], quote[ATT_KEY_TYPE_OFFSET + 1]]);
        if att_key_type != ATT_KEY_TYPE_ECDSA_P256 {
            return Err(AttestationError::UnknownQuoteFormat);
        }
        let tee_type = u32::from_le_bytes([
            quote[TEE_TYPE_OFFSET],
            quote[TEE_TYPE_OFFSET + 1],
            quote[TEE_TYPE_OFFSET + 2],
            quote[TEE_TYPE_OFFSET + 3],
        ]);
        if tee_type != TDX_TEE_TYPE {
            return Err(AttestationError::UnknownQuoteFormat);
        }
        // The version last, so that only a TD quote's descriptor is read.
        let layout = body_layout(quote, version)?;

        // The TD report 1.0 fields sit at the same offsets in a TD report
        // 1.5 body, which only appends two fields to it.
        let body = quote
            .get(layout.body_offset()..layout.signed_len())
            .ok_or(AttestationError::UnknownQuoteFormat)?;

        let (tee_tcb_svn2, mr_servicetd): (Option<[u8; 16]>, Option<[u8; MRSERVICETD_LEN]>) =
            match layout {
                BodyLayout::V4TdReport10 => (None, None),
                BodyLayout::V5TdReport15 => (
                    Some(copy(&body[TEE_TCB_SVN2_OFFSET..])),
                    Some(copy(&body[MRSERVICETD_OFFSET..])),
                ),
            };
        let tee_tcb_svn =
            u16::from_le_bytes([body[TEE_TCB_SVN_OFFSET], body[TEE_TCB_SVN_OFFSET + 1]]);
        let td_tcb = TdTcb {
            tee_tcb_svn: copy(&body[TEE_TCB_SVN_OFFSET..]),
            tee_tcb_svn2,
            mr_signer_seam: copy(&body[MRSIGNERSEAM_OFFSET..]),
            seam_attributes: copy(&body[SEAMATTRIBUTES_OFFSET..]),
        };

        let mrtd: [u8; MRTD_LEN] = copy(&body[MRTD_OFFSET..]);
        let mrowner: [u8; MROWNER_LEN] = copy(&body[MROWNER_OFFSET..]);
        let rtmr: [[u8; RTMR_LEN]; 4] =
            std::array::from_fn(|i| copy(&body[RTMR0_OFFSET + i * RTMR_LEN..]));

        let td_attributes = u64::from_le_bytes(copy(&body[TD_ATTRIBUTES_OFFSET..]));
        let xfam = u64::from_le_bytes(copy(&body[XFAM_OFFSET..]));
        let report_data: [u8; REPORT_DATA_LEN] = copy(&body[REPORT_DATA_OFFSET..]);

        Ok(ParsedTdxQuote {
            version,
            layout,
            tee_tcb_svn,
            td_tcb,
            mr_servicetd,
            td_attributes,
            xfam,
            mrtd,
            mrowner,
            rtmr,
            report_data,
        })
    }

    /// Steps 2 and 3: the signature section, with its PCK chain anchored to
    /// Intel and both signatures verified.
    ///
    /// TDX shares the SGX PCS PKI, so the chain terminates at the same pinned
    /// Intel SGX Root CA. The section follows the body `layout` names, and the
    /// quote signature covers everything before it - a version-5 descriptor
    /// included, which the genuine version-5 quotes prove: their signature
    /// does not verify over the header and body alone.
    fn verified_section(
        quote: &[u8],
        layout: BodyLayout,
        now: DateTime<Utc>,
    ) -> Result<SignatureSection, AttestationError> {
        let signed_len = layout.signed_len();
        let sig_data = quote
            .get(signed_len..)
            .ok_or_else(|| fail("TDX quote too short for signature data"))?;
        let section = qe_cert_data::parse_signature_section(sig_data, Layout::V4)?;

        crate::chain::verify_path(
            &section.pck.leaf,
            &section.pck.issuers,
            crate::anchors::intel(),
            now,
        )?;
        qe_cert_data::verify_qe_report(&section)?;
        qe_cert_data::verify_quote_signature(&quote[..signed_len], &section)?;
        tracing::debug!("TDX quote: PCK chain anchored, QE report bound, signature verified");
        Ok(section)
    }

    /// The whole verification at a given time. [`crate::QuoteVerifier`] calls
    /// it with the current one; a test pins it to the day its collateral was
    /// captured.
    async fn verify_at(
        &self,
        quote: &[u8],
        user_data: &[u8],
        ctx: &VerifyContext,
        now: DateTime<Utc>,
    ) -> Result<VerificationResult, AttestationError> {
        let parsed = Self::parse_quote(quote)?;
        tracing::info!(
            request_id = %ctx.request_id,
            version = parsed.version,
            td_report = parsed.layout.td_report(),
            tee_tcb_svn = parsed.tee_tcb_svn,
            xfam = parsed.xfam,
            "TDX quote parsed"
        );

        // SECURITY: with TUD.DEBUG set, the host can read and write the TD's
        // memory. Such a quote is structurally valid and correctly signed and
        // attests nothing at all. Checked nowhere before 2026-09-07.
        // MIGRATABLE and SEPT_VE_DISABLE since 2026-10-28 (audit M-2).
        if let Some(reason) = td_attributes_refusal(parsed.td_attributes) {
            return Err(fail(reason));
        }
        self.verify_parsed(quote, &parsed, user_data, ctx, now).await
    }

    /// Everything [`Self::verify_at`] checks after the attribute bits: the
    /// service TD, the chain and signatures, the binding and Intel's verdict.
    /// Split out so that a test can drive a genuine quote whose attributes
    /// this verifier refuses (go-tdx-guest's SPR quote) through every
    /// cryptographic step.
    async fn verify_parsed(
        &self,
        quote: &[u8],
        parsed: &ParsedTdxQuote,
        user_data: &[u8],
        ctx: &VerifyContext,
        now: DateTime<Utc>,
    ) -> Result<VerificationResult, AttestationError> {
        // SECURITY: a TD report 1.5 names the service TDs bound to the TD in
        // MRSERVICETD, zero when there is none (`calculate_servtd_hash`, TDX
        // module 1.5.28). A bound migration TD sets the key the TD's state is
        // exported under, and neither the TD measurement nor any policy names
        // it: refused, like DEBUG, until a policy can say which service TD it
        // trusts (2026-10-06).
        if parsed
            .mr_servicetd
            .is_some_and(|servicetd| servicetd != [0u8; MRSERVICETD_LEN])
        {
            return Err(fail(
                "MRSERVICETD is not zero: a service TD is bound to this TD, and this verifier does not appraise one",
            ));
        }

        let section = Self::verified_section(quote, parsed.layout, now)?;

        // SECURITY (HIGH-12): constant time, in the one function the agent's
        // writer shares (`occam_shared::quote_report_data`).
        if !user_data.is_empty() && !occam_shared::quote_report_data::binds(&parsed.report_data, user_data) {
            return Err(fail("Report data mismatch"));
        }

        let pck = crate::pck_ext::from_leaf(&section.pck.leaf)?;
        let appraisal = self
            .intel
            .appraise_with_detail(IntelTee::Tdx, &section, &pck, Some(&parsed.td_tcb), now)
            .await?;
        let tcb_status = appraisal.status;
        if intel_tcb_status_is_refused(tcb_status) {
            let refusal = occam_shared::tcb_refusal::TcbRefusal {
                intel: appraisal.detail,
                ..occam_shared::tcb_refusal::TcbRefusal::new(tcb_status, appraisal.cause)
            };
            tracing::warn!(
                request_id = %ctx.request_id,
                tcb_status = %tcb_status,
                cause = ?refusal.cause,
                level = refusal.intel.as_ref().map(|i| i.level.status.as_str()),
                tdx_module = refusal.intel.as_ref().and_then(|i| i.tdx_module.as_ref()).map(|m| m.status.as_str()),
                qe = refusal.intel.as_ref().map(|i| i.qe_status.to_string()),
                "TDX attestation refused on Intel's TCB verdict"
            );
            return Err(AttestationError::tcb_refused(refusal));
        }
        let intel_tcb = appraisal.detail;

        // The whole launched TD, not its firmware alone (2026-10-02): MRTD
        // covers the TDVF only, RTMR0-2 the configuration, kernel, initrd
        // and command line. Until that day this was `parsed.mrtd`.
        let registers = occam_shared::tdx_td_measurement::TdRegisters {
            mrtd: parsed.mrtd,
            rtmr0: parsed.rtmr[0],
            rtmr1: parsed.rtmr[1],
            rtmr2: parsed.rtmr[2],
        };
        let td_measurement = occam_shared::tdx_td_measurement::td_measurement(&registers);

        // The posture against the bulletin baseline (TCB-POSTURE, warn only),
        // judged like SEV-SNP's since TDX-POSTURE (2026-12-01): the PCK
        // certificate's SVNs and the TD report's TEE_TCB_SVN against each
        // Intel entry's level for this FMSPC. Intel's status above, from its
        // standard feed, stays what the policy decides on and is not this
        // verdict. And the platform family's id, from the FMSPC and PCE-ID
        // the PCK certificate carries (the PPID stays unread).
        let level = posture_level(&pck, &parsed.td_tcb);
        let mut posture = occam_shared::tcb_baseline::tdx_posture(occam_shared::tcb_baseline::embedded(), &level);
        // The platform shown with the result (2026-12-14): the Xeon family
        // the FMSPC names, absent for one not listed.
        posture.platform = occam_shared::tcb_baseline::intel_platform(&level.fmspc).map(str::to_owned);
        let tcb_posture = Some(posture);
        let platform_id = intel_tcb
            .as_ref()
            .and_then(|d| occam_shared::tcb_baseline::tdx_platform_id(&d.fmspc, &d.pce_id));

        Ok(VerificationResult {
            tcb_status,
            mrenclave: crate::quote_digest(&td_measurement)?,
            mrsigner: crate::quote_digest(&parsed.mrowner)?,
            isv_svn: parsed.tee_tcb_svn,
            user_data: parsed.report_data.to_vec(),
            tee_type: TeeType::Tdx,
            verified_at: now,
            request_id: ctx.request_id,
            // TDX carries no SEV-SNP TCB block.
            snp_tcb: None,
            snp_platform: None,
            // What Intel's verdict rests on (2026-10-02).
            intel_tcb,
            tdx_registers: Some(register_claims(parsed)),
            // A CPU verifier says nothing of a GPU (B300-13).
            gpu: None,
            cpu_only_composite: None,
            tcb_posture,
            platform_id,
        })
    }
}

/// The level a TDX posture judges (TDX-POSTURE): the FMSPC, PCESVN and SGX
/// components of the PCK certificate, read by [`crate::pck_ext`], and the TD
/// report's `TEE_TCB_SVN` (the TCB the TD was launched under; a TD report
/// 1.5's `TEE_TCB_SVN2` is in no claim yet, so a Relying Party could not
/// recompute it). The same values `intel_tcb` carries, so the SDK recomputes
/// the claim from the result.
fn posture_level(pck: &crate::pck_ext::PckExtensions, td: &TdTcb) -> occam_shared::tcb_baseline::TdxLevel {
    occam_shared::tcb_baseline::TdxLevel {
        fmspc: pck.fmspc_hex(),
        pce_svn: pck.tcb.pcesvn,
        sgx_tcb_components: pck.tcb.sgx_components.to_vec(),
        tee_tcb_svn: Some(occam_shared::policy_whitelist::to_hex(&td.tee_tcb_svn)),
    }
}

/// The registers a TDX result names (`CpuClaims::tdx`), lower-case hex.
fn register_claims(parsed: &ParsedTdxQuote) -> occam_shared::types::TdxRegisterClaims {
    use occam_shared::policy_whitelist::to_hex;
    occam_shared::types::TdxRegisterClaims {
        mrtd: to_hex(&parsed.mrtd),
        rtmr0: to_hex(&parsed.rtmr[0]),
        rtmr1: to_hex(&parsed.rtmr[1]),
        rtmr2: to_hex(&parsed.rtmr[2]),
        rtmr3: to_hex(&parsed.rtmr[3]),
    }
}

#[async_trait]
impl crate::QuoteVerifier for TdxVerifier {
    async fn verify_quote(
        &self,
        quote: &[u8],
        user_data: &[u8],
        ctx: &VerifyContext,
    ) -> Result<VerificationResult, AttestationError> {
        self.verify_at(quote, user_data, ctx, Utc::now()).await
    }
}

/// The first `N` bytes of a slice. Every call site reads a fixed field from
/// a body whose length `parse_quote` has already checked.
fn copy<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes[..N]);
    out
}

fn fail(reason: &str) -> AttestationError {
    AttestationError::QuoteVerificationFailed {
        enclave_id: Uuid::nil(),
        reason: reason.to_string(),
    }
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
#[allow(clippy::cast_possible_truncation)]
mod tests {
    use super::*;
    use crate::intel_collateral::CapturedIntelCollateral;
    use crate::QuoteVerifier;
    use occam_shared::audit_client::AuditClient;
    use occam_shared::types::TcbStatus;

    /// A production TDX quote from `go-tdx-guest`. See the manifest beside it.
    const REAL_QUOTE: &[u8] = include_bytes!("../tests/fixtures/intel/pcs/tdx-quote-v4-spr-e4.dat");

    fn test_ctx() -> VerifyContext {
        VerifyContext {
            request_id: Uuid::new_v4(),
            tenant_id: None,
            enclave_id: None,
            audit_client: std::sync::Arc::new(AuditClient::accept_all()),
        }
    }

    fn verifier_with(fetcher: Arc<dyn crate::collateral_client::CollateralFetcher>) -> TdxVerifier {
        TdxVerifier::new(Arc::new(IntelCollateral::new(fetcher)))
    }

    fn offline() -> TdxVerifier {
        verifier_with(Arc::new(crate::collateral_client::NopCollateralFetcher))
    }

    /// Every step after the attribute bits ([`TdxVerifier::verify_parsed`]):
    /// go-tdx-guest's SPR quote has SEPT_VE_DISABLE clear, which
    /// `verify_at` refuses first since 2026-10-28 (M-2), and it is still the
    /// vector these tests drive through the chain, the signatures and
    /// Intel's verdict.
    async fn verify_ignoring_attributes(
        verifier: &TdxVerifier,
        quote: &[u8],
        user_data: &[u8],
        now: DateTime<Utc>,
    ) -> Result<VerificationResult, AttestationError> {
        let parsed = TdxVerifier::parse_quote(quote)?;
        verifier.verify_parsed(quote, &parsed, user_data, &test_ctx(), now).await
    }

    // ── The real quote ───────────────────────────────────────────────────

    /// Every step, on a quote real Intel hardware produced and collateral
    /// Intel signed: the chain reaches the pinned root, the QE report binds the
    /// key, both signatures verify, the PCK is on no revocation list, the QE is
    /// Intel's and current, the TDX module is Intel's - and the 2023 platform
    /// is below every level Intel publishes today, so the verdict is `Unknown`
    /// and the attestation is refused *as such*.
    ///
    /// The variant is the assertion. A refusal for any earlier reason would be
    /// `QuoteVerificationFailed`, so this test fails the moment any of the
    /// cryptographic steps stops accepting the genuine article.
    #[tokio::test]
    async fn a_real_tdx_quote_passes_every_check_and_is_refused_only_on_intels_verdict() {
        let verifier = verifier_with(Arc::new(CapturedIntelCollateral::new()));
        let result =
            verify_ignoring_attributes(&verifier, REAL_QUOTE, &[], CapturedIntelCollateral::captured_at()).await;
        assert!(
            matches!(
                result,
                Err(AttestationError::UnacceptableTcbStatus {
                    status: TcbStatus::Unknown,
                    ref refusal,
                }) if refusal.cause == occam_shared::tcb_refusal::TcbRefusalCause::IntelBelowEveryLevel
                    && refusal.intel.is_none()
            ),
            "got {result:?}"
        );
    }

    /// Without collateral the same quote is refused at the same step, for the
    /// same reason: no verdict is not a good verdict.
    #[tokio::test]
    async fn a_real_tdx_quote_without_collateral_is_refused_on_the_absent_verdict() {
        let result =
            verify_ignoring_attributes(&offline(), REAL_QUOTE, &[], CapturedIntelCollateral::captured_at()).await;
        assert!(
            matches!(
                result,
                Err(AttestationError::UnacceptableTcbStatus {
                    status: TcbStatus::Unknown,
                    ref refusal,
                }) if refusal.cause == occam_shared::tcb_refusal::TcbRefusalCause::IntelCollateralUnavailable
            ),
            "got {result:?}"
        );
    }

    #[tokio::test]
    async fn one_flipped_bit_in_the_real_quote_is_a_forgery() {
        let mut quote = REAL_QUOTE.to_vec();
        quote[TDX_HEADER_LEN + MRTD_OFFSET] ^= 1;
        let result =
            verify_ignoring_attributes(&offline(), &quote, &[], CapturedIntelCollateral::captured_at()).await;
        assert!(
            matches!(
                result,
                Err(AttestationError::QuoteVerificationFailed { .. })
            ),
            "got {result:?}"
        );
    }

    #[tokio::test]
    async fn the_real_quote_with_the_debug_bit_set_is_refused_before_anything_else() {
        let mut quote = REAL_QUOTE.to_vec();
        quote[TDX_HEADER_LEN + TD_ATTRIBUTES_OFFSET] |= 1;
        let err = offline()
            .verify_at(
                &quote,
                &[],
                &test_ctx(),
                CapturedIntelCollateral::captured_at(),
            )
            .await
            .expect_err("a debuggable TD attests nothing");
        assert!(err.to_string().contains("DEBUG"), "got {err}");
    }

    #[tokio::test]
    async fn the_real_quote_does_not_match_someone_elses_user_data() {
        let result = verify_ignoring_attributes(
            &offline(),
            REAL_QUOTE,
            b"not this quote",
            CapturedIntelCollateral::captured_at(),
        )
        .await;
        let err = result.expect_err("refused");
        assert!(err.to_string().contains("Report data"), "got {err}");
    }

    // ── A quote from a Granite Rapids machine ────────────────────────────

    /// A TDX quote from a Xeon 6527P (Granite Rapids), and the 54 bytes
    /// its guest bound into it. See `tests/fixtures/intel/live/manifest.json`.
    const GNR_QUOTE: &[u8] =
        include_bytes!("../tests/fixtures/intel/live/tdx-quote-v4-gnr-6527p.dat");
    const GNR_USER_DATA: &[u8] = include_bytes!("../tests/fixtures/intel/live/user-data.bin");
    const GNR_MRTD: &str = "261f1a73c95b64d89aaea387d6e4a361875394531bd52c61ab7cd1d897ef9356f080707158bbeebdd30b6127374e48d7";
    /// SHA-384("occam/tdx-td/v1\0" ‖ MRTD ‖ RTMR0 ‖ RTMR1 ‖ RTMR2) of this quote,
    /// computed with Python's hashlib (2026-10-02).
    const GNR_TD_MEASUREMENT: &str = "05e849fd9c669759824dec781d9a63254e1bde4dba49a9bc329555ef0604c6288ba02a5058848894aa56e4dd32e4073a";

    fn gnr_verifier() -> TdxVerifier {
        verifier_with(Arc::new(CapturedIntelCollateral::gnr_6527p()))
    }

    /// An accepted quote carries what Intel's verdict rests on (2026-10-02):
    /// the platform family and SVNs, the TCB info document, the matched
    /// level with its date and advisories, the TDX module and the QE verdict -
    /// `cpu_claims.intel_tcb` in the Attestation Result.
    #[tokio::test]
    async fn a_xeon_6527p_quote_carries_what_intels_verdict_rests_on() {
        // The values are Intel's, read with Python from the documents captured
        // beside the quote on 2026-09-30 (tdx-tcb-info-70a06d070000.json) and
        // from the manifest's facts: nothing here was computed by this code.
        let result = gnr_verifier()
            .verify_at(
                GNR_QUOTE,
                GNR_USER_DATA,
                &test_ctx(),
                CapturedIntelCollateral::gnr_6527p_captured_at(),
            )
            .await
            .expect("a genuine quote from a current platform is accepted");
        // TDX-POSTURE: judged on its PCK and TEE_TCB_SVN against the
        // embedded baseline, whose Intel entries are read from Intel's
        // evaluation 22: this platform is at that level (SGX 8,8,2,2,7,1,0,2,
        // PCESVN 13, TDX_03 at 9), so every entry is met and it is current;
        // the platform family's id over the FMSPC and PCE-ID below.
        let posture = result.tcb_posture.clone().expect("an accepted TDX quote carries a posture");
        assert_eq!(posture.verdict, occam_shared::tcb_baseline::PostureVerdict::Current);
        assert_eq!(posture.level, occam_shared::tcb_baseline::LEVEL_TDX);
        let entries = occam_shared::tcb_baseline::embedded().map_or(0, |b| b.intel_tdx.len());
        assert_eq!(posture.advisories.len(), entries, "every Intel entry of the baseline listed");
        assert!(entries > 0, "revision 3 holds Intel entries");
        assert!(posture.advisories.iter().all(|a| a.status == occam_shared::tcb_baseline::AdvisoryStatus::Met));
        assert_eq!(
            posture.baseline,
            occam_shared::tcb_baseline::embedded().map(occam_shared::tcb_baseline::Baseline::reference)
        );
        assert_eq!(result.platform_id, occam_shared::tcb_baseline::tdx_platform_id("70a06d070000", "0000"));
        assert!(result.platform_id.is_some());
        // 2026-12-14: the platform shown with the result, the Xeon family its
        // FMSPC names (a Xeon 6527P, Granite Rapids).
        assert_eq!(posture.platform.as_deref(), Some("Granite Rapids"));
        let d = result.intel_tcb.expect("an accepted TDX quote carries intel_tcb");
        assert_eq!(d.fmspc, "70a06d070000");
        assert_eq!(d.pce_id, "0000");
        assert_eq!(d.pce_svn, 13);
        assert_eq!(&d.sgx_tcb_components[..8], &[8, 8, 2, 2, 7, 1, 0, 2]);
        assert_eq!(d.tee_tcb_svn.as_deref(), Some("09030800000000000000000000000000"));
        assert_eq!(d.tcb_info.id, "TDX");
        assert_eq!(d.tcb_info.issue_date, "2026-09-30T10:28:38Z");
        assert_eq!(d.tcb_info.next_update, "2026-10-30T10:28:38Z");
        assert_eq!(d.tcb_info.tcb_evaluation_data_number, Some(20));
        assert_eq!(d.level.status, "UpToDate");
        assert_eq!(d.level.tcb_date.as_deref(), Some("2025-08-13T00:00:00Z"));
        assert!(d.level.advisory_ids.is_empty(), "{:?}", d.level.advisory_ids);
        let module = d.tdx_module.expect("module version 3 has an identity");
        assert_eq!((module.version, module.svn), (3, 9));
        assert_eq!(module.status, "UpToDate");
        assert_eq!(module.tcb_date.as_deref(), Some("2025-08-13T00:00:00Z"));
        assert_eq!(d.qe_status, TcbStatus::UpToDate);
    }

    /// The accept path end to end, on a platform Intel rates current: the
    /// first genuine TDX quote this verifier has accepted in a test. Until
    /// 2026-09-30 it was refused with "no issuer found", because the chain
    /// Intel's DCAP library writes ends with a NUL.
    #[tokio::test]
    async fn a_quote_from_a_xeon_6527p_is_accepted_up_to_date() {
        let result = gnr_verifier()
            .verify_at(
                GNR_QUOTE,
                GNR_USER_DATA,
                &test_ctx(),
                CapturedIntelCollateral::gnr_6527p_captured_at(),
            )
            .await
            .expect("a genuine quote from a current platform is accepted");
        assert_eq!(result.tcb_status, TcbStatus::UpToDate);
        assert_eq!(result.tee_type, TeeType::Tdx);
        // The TD measurement, not the MRTD (2026-10-02): the digest Python
        // computes over this quote's MRTD and RTMR0-2
        // (`occam_shared::tdx_td_measurement`'s second vector).
        assert_eq!(
            result.mrenclave,
            occam_shared::Measurement::from_hex(GNR_TD_MEASUREMENT).expect("48 bytes")
        );
        let regs = result.tdx_registers.as_ref().expect("a TDX result names its registers");
        assert_eq!(regs.mrtd, GNR_MRTD);
        assert_eq!(regs.rtmr0, "59a28f4f679febfb7f1c4e29301442df9f6ed1afe137cbc553ef1926a8dc3b04569c6bf2361252b8dbbb1949bb663b0f");
        assert_eq!(regs.rtmr1, "23d0103edd85d2e3b954f1bd44dc93426631504b660790b6484252ba9c4b2afb0e31d81c04508bf6acdef7578ee2701d");
        assert_eq!(regs.rtmr2, "f81bf24261aa86d9bca3eb72c612c1ddd276acd25ea285c64c72da821008b75fa37c5adca8845526eb2dae9230961d96");
        assert_eq!(regs.rtmr3, "0".repeat(96));
        assert_eq!(
            result.user_data[..32],
            occam_shared::crypto::sha256(GNR_USER_DATA)
        );
    }

    /// One entry per attestation (S-AUDDUP, 2026-10-09): this quote, verified
    /// with a tenant context while audit-svc refuses everything, is answered
    /// 200 by `/verify`. The Intel path writes no collateral entry, and the
    /// attestation's own entry is api-gw's, so none is due and none can
    /// withhold the answer. Until that day `answer_verified` stored an
    /// `attestation.completed` first and answered 503 without it.
    ///
    /// Here and not beside the handler's tests because `verify_at` is this
    /// module's: the handler verifies at the current time, and this quote's
    /// collateral is current only around the day it was captured.
    #[tokio::test]
    async fn a_verified_quote_is_answered_200_while_audit_svc_refuses_everything() {
        let ctx = VerifyContext {
            request_id: Uuid::new_v4(),
            tenant_id: Some(Uuid::from_u128(1)),
            enclave_id: Some(Uuid::from_u128(2)),
            audit_client: std::sync::Arc::new(AuditClient::refuse_all()),
        };
        let result = gnr_verifier()
            .verify_at(
                GNR_QUOTE,
                GNR_USER_DATA,
                &ctx,
                CapturedIntelCollateral::gnr_6527p_captured_at(),
            )
            .await
            .expect("no entry is due here, so a refusing audit-svc stops nothing");
        let answer = crate::answer_verified(ctx.request_id, 0.0, &result);
        assert_eq!(answer.status(), axum::http::StatusCode::OK);
        let bytes = axum::body::to_bytes(answer.into_body(), usize::MAX)
            .await
            .expect("the body reads");
        let body: serde_json::Value = serde_json::from_slice(&bytes).expect("the body is JSON");
        assert_eq!(body["success"], true, "{body}");
        assert_eq!(body["tcb_status"], "UpToDate", "{body}");
    }

    /// The same quote, one bit of MRTD flipped: refused on the signature, not
    /// on the verdict.
    #[tokio::test]
    async fn one_flipped_bit_in_the_granite_rapids_quote_is_a_forgery() {
        let mut quote = GNR_QUOTE.to_vec();
        quote[48 + 136] ^= 1;
        let result = gnr_verifier()
            .verify_at(
                &quote,
                GNR_USER_DATA,
                &test_ctx(),
                CapturedIntelCollateral::gnr_6527p_captured_at(),
            )
            .await;
        assert!(
            matches!(
                result,
                Err(AttestationError::QuoteVerificationFailed { .. })
            ),
            "got {result:?}"
        );
    }

    #[tokio::test]
    async fn the_granite_rapids_quote_does_not_match_someone_elses_user_data() {
        let err = gnr_verifier()
            .verify_at(
                GNR_QUOTE,
                b"not this quote",
                &test_ctx(),
                CapturedIntelCollateral::gnr_6527p_captured_at(),
            )
            .await
            .expect_err("refused");
        assert!(err.to_string().contains("Report data"), "got {err}");
    }

    #[test]
    fn the_granite_rapids_quote_parses_to_what_python_read() {
        let parsed = TdxVerifier::parse_quote(GNR_QUOTE).expect("the Granite Rapids quote parses");
        assert_eq!(
            parsed.td_tcb.tee_tcb_svn,
            [9, 3, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(parsed.td_tcb.mr_signer_seam, [0u8; 48]);
        assert_eq!(
            parsed.td_attributes, 0x1000_0000,
            "SEPT_VE_DISABLE, and not DEBUG"
        );
        assert_eq!(parsed.xfam, 0x0006_02e7);
    }

    /// The TD report body's field offsets, written out from the Intel TDX
    /// DCAP specification rather than taken from this module's constants.
    ///
    /// This exists because the tests could not see a real bug. `MRTD_OFFSET`
    /// was 184 (which is `MRCONFIGID`) and `MROWNER_OFFSET` was 280 (which is
    /// `MROWNERCONFIG`), and every test wrote the quote through the same
    /// constants it then read, so the write and the read were shifted
    /// identically and agreed. A test that shares a constant with the code
    /// under test cannot check that constant.
    mod spec {
        pub const TEE_TCB_SVN: usize = 0;
        pub const MR_SEAM: usize = 16;
        pub const MR_SIGNER_SEAM: usize = 64;
        pub const SEAM_ATTRIBUTES: usize = 112;
        pub const TD_ATTRIBUTES: usize = 120;
        pub const XFAM: usize = 128;
        pub const MR_TD: usize = 136;
        pub const MR_CONFIG_ID: usize = 184;
        pub const MR_OWNER: usize = 232;
        pub const MR_OWNER_CONFIG: usize = 280;
        pub const RTMR0: usize = 328;
        pub const REPORT_DATA: usize = 520;
        pub const BODY_LEN: usize = 584;
        // Quote version 5, from Intel's QVL at `d12717e3` (`QuoteConstants.h`,
        // `TDReport15` in `QuoteStructures.h`): the header, the body
        // descriptor between header and body, and the two fields a TD report
        // 1.5 appends to a TD report 1.0.
        pub const HEADER_LEN: usize = 48;
        pub const DESCRIPTOR_LEN: usize = 6;
        pub const TEE_TCB_SVN2: usize = 584;
        pub const MR_SERVICE_TD: usize = 600;
        pub const BODY15_LEN: usize = 648;
    }

    #[test]
    fn the_field_offsets_match_the_specification() {
        assert_eq!(TEE_TCB_SVN_OFFSET, spec::TEE_TCB_SVN);
        assert_eq!(MRSEAM_OFFSET, spec::MR_SEAM);
        assert_eq!(MRSIGNERSEAM_OFFSET, spec::MR_SIGNER_SEAM);
        assert_eq!(SEAMATTRIBUTES_OFFSET, spec::SEAM_ATTRIBUTES);
        assert_eq!(TD_ATTRIBUTES_OFFSET, spec::TD_ATTRIBUTES);
        assert_eq!(XFAM_OFFSET, spec::XFAM);
        assert_eq!(MRTD_OFFSET, spec::MR_TD, "MRTD must not address MRCONFIGID");
        assert_eq!(
            MROWNER_OFFSET,
            spec::MR_OWNER,
            "MROWNER must not address MROWNERCONFIG"
        );
        assert_eq!(REPORT_DATA_OFFSET, spec::REPORT_DATA);

        // The layout closes on itself: each field ends where the next begins,
        // and the last one ends exactly at the body length. This is what makes
        // the offsets above checkable without a hardware quote - a single
        // wrong offset breaks the chain.
        assert_eq!(spec::MR_SEAM, spec::TEE_TCB_SVN + 16);
        assert_eq!(spec::MR_SIGNER_SEAM, spec::MR_SEAM + 48);
        assert_eq!(spec::SEAM_ATTRIBUTES, spec::MR_SIGNER_SEAM + 48);
        assert_eq!(spec::TD_ATTRIBUTES, spec::SEAM_ATTRIBUTES + 8);
        assert_eq!(spec::XFAM, spec::TD_ATTRIBUTES + 8);
        assert_eq!(spec::MR_TD, spec::XFAM + 8);
        assert_eq!(spec::MR_CONFIG_ID, spec::MR_TD + 48);
        assert_eq!(spec::MR_OWNER, spec::MR_CONFIG_ID + 48);
        assert_eq!(spec::MR_OWNER_CONFIG, spec::MR_OWNER + 48);
        assert_eq!(spec::RTMR0, spec::MR_OWNER_CONFIG + 48);
        assert_eq!(spec::REPORT_DATA, spec::RTMR0 + 4 * 48);
        assert_eq!(spec::BODY_LEN, spec::REPORT_DATA + 64);
        assert_eq!(TD_REPORT_BODY_LEN, spec::BODY_LEN);
    }

    #[test]
    fn mrtd_is_read_from_mr_td_and_not_from_mr_config_id() {
        // Write two different 48-byte values at the two candidate offsets,
        // using the spec offsets above, and check which one comes back.
        let mut quote = vec![0u8; TDX_MIN_QUOTE_LEN + 64];
        quote[0] = TDX_QUOTE_VERSION as u8;
        quote[TEE_TYPE_OFFSET] = 0x81;
        quote[ATT_KEY_TYPE_OFFSET] = 2;
        let rb = TDX_HEADER_LEN;
        quote[rb + spec::MR_TD..rb + spec::MR_TD + 48].fill(0xAA);
        quote[rb + spec::MR_CONFIG_ID..rb + spec::MR_CONFIG_ID + 48].fill(0xBB);
        quote[rb + spec::MR_OWNER..rb + spec::MR_OWNER + 48].fill(0xCC);
        quote[rb + spec::MR_OWNER_CONFIG..rb + spec::MR_OWNER_CONFIG + 48].fill(0xDD);

        let parsed = TdxVerifier::parse_quote(&quote).expect("a structurally valid quote parses");
        assert_eq!(parsed.mrtd, [0xAA; 48], "MRTD read MRCONFIGID");
        assert_eq!(parsed.mrowner, [0xCC; 48], "MROWNER read MROWNERCONFIG");
    }

    #[test]
    fn td_attributes_is_read_and_the_debug_bit_is_bit_zero() {
        let mut quote = vec![0u8; TDX_MIN_QUOTE_LEN + 64];
        quote[0] = TDX_QUOTE_VERSION as u8;
        quote[TEE_TYPE_OFFSET] = 0x81;
        quote[ATT_KEY_TYPE_OFFSET] = 2;
        let rb = TDX_HEADER_LEN;
        // TUD.DEBUG set, and a high bit set too so a truncating read shows up.
        let attrs: u64 = TD_ATTRIBUTES_DEBUG | (1 << 63);
        quote[rb + spec::TD_ATTRIBUTES..rb + spec::TD_ATTRIBUTES + 8]
            .copy_from_slice(&attrs.to_le_bytes());
        quote[rb + spec::XFAM..rb + spec::XFAM + 8].copy_from_slice(&7u64.to_le_bytes());

        let parsed = TdxVerifier::parse_quote(&quote).expect("parses");
        assert_eq!(parsed.td_attributes, attrs);
        assert_eq!(parsed.xfam, 7);
        assert_ne!(
            parsed.td_attributes & TD_ATTRIBUTES_DEBUG,
            0,
            "a debuggable TD must be detectable - verify_quote refuses on this"
        );
    }

    #[test]
    fn the_real_quote_parses_to_what_python_read() {
        let parsed = TdxVerifier::parse_quote(REAL_QUOTE).expect("the real quote parses");
        assert_eq!(
            parsed.td_tcb.tee_tcb_svn,
            [3, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(parsed.td_tcb.mr_signer_seam, [0u8; 48]);
        assert_eq!(parsed.td_tcb.seam_attributes, [0u8; 8]);
        assert_eq!(parsed.td_attributes & TD_ATTRIBUTES_DEBUG, 0);
    }

    #[test]
    fn a_corrupted_pck_certificate_in_the_real_quote_is_refused() {
        let mut quote = REAL_QUOTE.to_vec();
        let begin = REAL_QUOTE
            .windows(27)
            .position(|w| w == b"-----BEGIN CERTIFICATE-----")
            .expect("the real quote carries PEM");
        // One bit inside the leaf's base64 body: either it no longer parses
        // or its signature no longer verifies under the Platform CA.
        quote[begin + 27 + 40] ^= 0x01;
        assert!(TdxVerifier::verified_section(
            &quote,
            BodyLayout::V4TdReport10,
            CapturedIntelCollateral::captured_at()
        )
        .is_err());
    }

    #[tokio::test]
    async fn test_wrong_tee_type_or_version_is_not_read() {
        // A TEE type Intel never assigned, and 0 - Intel's code for an SGX
        // quote, which no verifier here reads since SGX was removed
        // (2026-10-02): neither is a TD quote.
        let mut foreign = REAL_QUOTE.to_vec();
        foreign[TEE_TYPE_OFFSET] = 0x7f;
        let mut sgx_header = REAL_QUOTE.to_vec();
        sgx_header[TEE_TYPE_OFFSET] = 0;
        // A version-4 quote relabelled 5 carries no body descriptor: its
        // first six body bytes read as type 3 and size 4, which is no body.
        let mut relabelled = REAL_QUOTE.to_vec();
        relabelled[0] = 5;
        let mut v6 = REAL_QUOTE.to_vec();
        v6[0] = 6;
        let mut key = REAL_QUOTE.to_vec();
        key[ATT_KEY_TYPE_OFFSET] = 3;
        for quote in [foreign, sgx_header, relabelled, v6, key, vec![0u8; 50]] {
            let result = offline().verify_quote(&quote, &[], &test_ctx()).await;
            assert!(
                matches!(result, Err(AttestationError::UnknownQuoteFormat)),
                "got {result:?}"
            );
        }
    }

    // ── Quote version 5 (TDX 1.5): two genuine quotes ────────────────────
    //
    // Both from Emerald Rapids platforms (FMSPC 90c06f000000), published by
    // others and checked with Python before this code read them, against the
    // collateral Intel PCS served on 2026-10-06 - see
    // `tests/fixtures/intel/v5/manifest.json`.

    /// A body type 3 quote whose TDX module was updated under the running
    /// TD: `TEE_TCB_SVN` names module SVN 11, `TEE_TCB_SVN2` 13. Published by
    /// Google's `go-tdx-guest`.
    const V5_QUOTE: &[u8] = include_bytes!("../tests/fixtures/intel/v5/tdx-quote-v5-emr.dat");

    /// A body type 3 quote whose TD has a service TD bound: `MRSERVICETD` is
    /// not zero. Published by Confidential Containers' `trustee`.
    const V5_SERVTD_QUOTE: &[u8] =
        include_bytes!("../tests/fixtures/intel/v5/tdx-quote-v5-emr-servtd.dat");

    /// The TD measurement of `V5_QUOTE` (`occam_shared::tdx_td_measurement`
    /// over its MRTD and RTMR0-2), computed with Python's hashlib and with the
    /// SDK's independent `occam.tdx_measurement` (2026-10-06).
    const V5_TD_MEASUREMENT: &str = "701a99e02d057210ea369b90b0720b42fd9ad5f0ff8ace020446631293b82db2c53a82528a18ab07f2c68edef2d32500";

    fn v5_verifier() -> TdxVerifier {
        verifier_with(Arc::new(CapturedIntelCollateral::emr_v5()))
    }

    /// The first version-5 quote this verifier accepts, end to end: Intel's
    /// verdict is `UpToDate` on the TCB the TD was launched under and on the
    /// one it runs under now, and the record names the launch one. Every
    /// expected value was read with Python from the quote and from Intel's
    /// documents: nothing here was computed by this code.
    #[tokio::test]
    async fn a_genuine_version_5_quote_is_accepted_up_to_date() {
        let result = v5_verifier()
            .verify_at(
                V5_QUOTE,
                &[],
                &test_ctx(),
                CapturedIntelCollateral::emr_v5_captured_at(),
            )
            .await
            .expect("a genuine version-5 quote from a current platform is accepted");
        assert_eq!(result.tcb_status, TcbStatus::UpToDate);
        assert_eq!(result.tee_type, TeeType::Tdx);
        assert_eq!(
            result.mrenclave,
            occam_shared::Measurement::from_hex(V5_TD_MEASUREMENT).expect("48 bytes")
        );
        // The first two bytes of the launch TEE_TCB_SVN, as in version 4.
        assert_eq!(result.isv_svn, 0x010b);
        let regs = result.tdx_registers.as_ref().expect("a TDX result names its registers");
        assert_eq!(regs.mrtd, "7348651a34b2d2d3462822e3a750ec6110125f36757c78480bbfc69cc0d21fb001a1ced3ee19747dda8f750c3bc8f876");
        assert_eq!(regs.rtmr0, "5c8daf76063a71ac8fcef4067564661fc682ed7944c7a5d21dbbced02f61ceff4ba0678c6aef3bdae8cbc614cec24619");
        assert_eq!(regs.rtmr1, "463acaace1b6e97c76e92e41fe312aa66f3fd4dad60ec7acf169859db0343e3d1e591646795cdc80fbc0ca5f7041d253");
        assert_eq!(regs.rtmr2, "6369b9c9a3b791ebcbdc5a0bb9536cfb57f50df2b393b33c8b29616d3568baa61f4b59dc6092e31ea8764bcbdfc69f20");
        assert_eq!(regs.rtmr3, "0".repeat(96));
        assert_eq!(
            occam_shared::policy_whitelist::to_hex(&result.user_data),
            "945eaacf5abc1f719d8666a942fda03d1edcb4490277396093dc5a5289ab9f1e094aed63060cd4a4933a4dd537ed1255c9c79ecb3ed82cd1b486233e31c25c3a"
        );
        let d = result.intel_tcb.expect("an accepted TDX quote carries intel_tcb");
        assert_eq!(d.fmspc, "90c06f000000");
        assert_eq!(d.pce_svn, 13);
        assert_eq!(&d.sgx_tcb_components[..8], &[4, 4, 2, 2, 4, 1, 0, 5]);
        assert_eq!(d.tee_tcb_svn.as_deref(), Some("0b010400000000000000000000000000"));
        assert_eq!(d.tcb_info.issue_date, "2026-10-06T16:04:11Z");
        assert_eq!(d.tcb_info.next_update, "2026-11-05T16:04:11Z");
        assert_eq!(d.tcb_info.tcb_evaluation_data_number, Some(20));
        assert_eq!(d.level.status, "UpToDate");
        assert_eq!(d.level.tcb_date.as_deref(), Some("2025-08-13T00:00:00Z"));
        let module = d.tdx_module.expect("module version 1 has an identity");
        assert_eq!(
            (module.version, module.svn, module.status.as_str()),
            (1, 11, "UpToDate")
        );
        assert_eq!(d.qe_status, TcbStatus::UpToDate);
    }

    /// One bit of the TD report 1.0 part, and one of `TEE_TCB_SVN2`, which
    /// TD report 1.5 appends: each breaks the quote signature, so both are
    /// signed.
    #[tokio::test]
    async fn one_flipped_bit_in_the_version_5_quote_is_a_forgery() {
        for field in [spec::MR_TD, spec::TEE_TCB_SVN2] {
            let mut quote = V5_QUOTE.to_vec();
            quote[spec::HEADER_LEN + spec::DESCRIPTOR_LEN + field] ^= 1;
            let err = v5_verifier()
                .verify_at(
                    &quote,
                    &[],
                    &test_ctx(),
                    CapturedIntelCollateral::emr_v5_captured_at(),
                )
                .await
                .expect_err("a forgery");
            assert!(
                err.to_string().contains("ECDSA signature verification failed"),
                "the field at {field}: got {err}"
            );
        }
    }

    /// The quote signature covers the descriptor: the genuine signature
    /// verifies over the 702 bytes of header, descriptor and TD report 1.5,
    /// and not over the header and the body without the descriptor. Intel's
    /// QVL signs the same range (`Quote::parse`); a reading that left the
    /// descriptor out would refuse every genuine version-5 quote.
    #[test]
    fn the_version_5_signature_covers_the_body_descriptor() {
        let section = TdxVerifier::verified_section(
            V5_QUOTE,
            BodyLayout::V5TdReport15,
            CapturedIntelCollateral::emr_v5_captured_at(),
        )
        .expect("the genuine quote's chain, QE report and signature verify");
        let body = spec::HEADER_LEN + spec::DESCRIPTOR_LEN;
        let mut without_descriptor = V5_QUOTE[..spec::HEADER_LEN].to_vec();
        without_descriptor.extend_from_slice(&V5_QUOTE[body..body + spec::BODY15_LEN]);
        assert!(qe_cert_data::verify_quote_signature(&without_descriptor, &section).is_err());
        assert!(
            qe_cert_data::verify_quote_signature(&V5_QUOTE[..body + spec::BODY15_LEN], &section)
                .is_ok()
        );
    }

    /// A genuine quote whose TD has a service TD bound is refused for that,
    /// and only that: its chain, QE report and signature all verify.
    #[tokio::test]
    async fn a_genuine_quote_with_a_bound_service_td_is_refused_on_mrservicetd() {
        TdxVerifier::verified_section(
            V5_SERVTD_QUOTE,
            BodyLayout::V5TdReport15,
            CapturedIntelCollateral::emr_v5_captured_at(),
        )
        .expect("the quote is genuine: chain, QE report and signature verify");
        let err = v5_verifier()
            .verify_at(
                V5_SERVTD_QUOTE,
                &[],
                &test_ctx(),
                CapturedIntelCollateral::emr_v5_captured_at(),
            )
            .await
            .expect_err("a TD with a service TD bound is not appraised");
        assert!(
            matches!(err, AttestationError::QuoteVerificationFailed { .. }),
            "got {err:?}"
        );
        assert!(err.to_string().contains("MRSERVICETD is not zero"), "got {err}");
    }

    /// Intel's QVL also reads body types 1 (an SGX enclave report), 2 (a TD
    /// report 1.0) and 4 (a TD report 1.5 Ex), and refuses a size that is
    /// not its type's. No genuine quote of type 2 or 4 is public, so neither
    /// is read here; nor is a size other than 648, nor a version above 5,
    /// nor a body cut short.
    #[tokio::test]
    async fn a_version_5_body_other_than_a_td_report_15_is_not_read() {
        let described = |version: u16, body_type: u16, size: u32| {
            let mut quote = V5_QUOTE.to_vec();
            quote[..2].copy_from_slice(&version.to_le_bytes());
            quote[spec::HEADER_LEN..spec::HEADER_LEN + 2].copy_from_slice(&body_type.to_le_bytes());
            quote[spec::HEADER_LEN + 2..spec::HEADER_LEN + spec::DESCRIPTOR_LEN]
                .copy_from_slice(&size.to_le_bytes());
            quote
        };
        let cut = spec::HEADER_LEN + spec::DESCRIPTOR_LEN + spec::BODY15_LEN - 2;
        for quote in [
            described(5, 1, 384),
            described(5, 2, 584),
            described(5, 2, 648),
            described(5, 4, 885),
            described(5, 3, 584),
            described(5, 3, 885),
            described(6, 3, 648),
            V5_QUOTE[..cut].to_vec(),
        ] {
            let result = offline().verify_quote(&quote, &[], &test_ctx()).await;
            assert!(
                matches!(result, Err(AttestationError::UnknownQuoteFormat)),
                "got {result:?}"
            );
        }
    }

    /// What Python read from the two quotes, read again by `parse_quote`.
    #[test]
    fn the_version_5_quotes_parse_to_what_python_read() {
        let svn = |first: [u8; 3]| {
            let mut out = [0u8; 16];
            out[..3].copy_from_slice(&first);
            out
        };
        let parsed = TdxVerifier::parse_quote(V5_QUOTE).expect("the version-5 quote parses");
        assert_eq!(
            (parsed.version, parsed.layout),
            (5, BodyLayout::V5TdReport15)
        );
        assert_eq!(parsed.td_tcb.tee_tcb_svn, svn([11, 1, 4]));
        assert_eq!(parsed.td_tcb.tee_tcb_svn2, Some(svn([13, 1, 4])));
        assert_eq!(parsed.mr_servicetd, Some([0u8; 48]));
        assert_eq!(parsed.td_tcb.mr_signer_seam, [0u8; 48]);
        assert_eq!(
            parsed.td_attributes, 0x1000_0000,
            "SEPT_VE_DISABLE, and not DEBUG"
        );
        assert_eq!(parsed.xfam, 0x0006_02e7);

        let servtd = TdxVerifier::parse_quote(V5_SERVTD_QUOTE).expect("parses");
        assert_eq!(servtd.td_tcb.tee_tcb_svn, svn([5, 1, 2]));
        assert_eq!(
            servtd.td_tcb.tee_tcb_svn2,
            Some(svn([5, 1, 2])),
            "TEE_TCB_SVN2 repeats TEE_TCB_SVN"
        );
        let servicetd = servtd.mr_servicetd.expect("a TD report 1.5");
        assert_eq!(&servicetd[..4], &[0x38, 0x3c, 0x87, 0xd3]);
        assert_eq!(&servicetd[44..], &[0x7a, 0x5a, 0x03, 0x3d]);
        assert_eq!(servtd.xfam, 0x0006_42e7);
    }

    /// Version 4 is cut exactly as it was before version 5 was read: the
    /// body right after the header and the signature section at 632, the
    /// `SIG_OFFSET` this module had until 2026-10-06. Version 5 puts the
    /// descriptor between header and body.
    #[test]
    fn version_4_is_framed_as_before_version_5_was_read() {
        let four = BodyLayout::V4TdReport10;
        assert_eq!(four.body_offset(), spec::HEADER_LEN);
        assert_eq!(four.signed_len(), spec::HEADER_LEN + spec::BODY_LEN);
        assert_eq!(four.signed_len(), 632);
        let five = BodyLayout::V5TdReport15;
        assert_eq!(five.body_offset(), spec::HEADER_LEN + spec::DESCRIPTOR_LEN);
        assert_eq!(
            five.signed_len(),
            spec::HEADER_LEN + spec::DESCRIPTOR_LEN + spec::BODY15_LEN
        );
        for quote in [REAL_QUOTE, GNR_QUOTE] {
            let parsed = TdxVerifier::parse_quote(quote).expect("a version-4 quote parses");
            assert_eq!(parsed.layout, four);
            assert_eq!((parsed.td_tcb.tee_tcb_svn2, parsed.mr_servicetd), (None, None));
        }
    }

    /// The two fields a TD report 1.5 appends, at the offsets Intel's
    /// `TDReport15` gives them rather than this module's constants.
    #[test]
    fn the_td_report_15_offsets_match_intels_structure() {
        assert_eq!(TEE_TCB_SVN2_OFFSET, spec::TEE_TCB_SVN2);
        assert_eq!(MRSERVICETD_OFFSET, spec::MR_SERVICE_TD);
        assert_eq!(TD_REPORT_15_BODY_LEN, spec::BODY15_LEN);
        assert_eq!(BODY_DESCRIPTOR_LEN, spec::DESCRIPTOR_LEN);
        assert_eq!(TDX_HEADER_LEN, spec::HEADER_LEN);
        // A TD report 1.5 is a TD report 1.0 and two fields after it.
        assert_eq!(spec::TEE_TCB_SVN2, spec::BODY_LEN);
        assert_eq!(spec::MR_SERVICE_TD, spec::TEE_TCB_SVN2 + 16);
        assert_eq!(spec::BODY15_LEN, spec::MR_SERVICE_TD + 48);
    }

    // ── M-2 (audit of 2026-10-28): MIGRATABLE and SEPT_VE_DISABLE ───────

    /// The B300 TD's quote and the lab TD's (Xeon 6542Y), both of this
    /// deployment, beside the Xeon 6527P one above.
    const B300_QUOTE: &[u8] = include_bytes!("../tests/fixtures/intel/td-b300-20261022/quote.bin");
    const LAB_6542Y_QUOTE: &[u8] = include_bytes!("../tests/fixtures/intel/td-6542y/quote.bin");

    /// The order of the refusals, on the bits alone.
    #[test]
    fn m2_the_attribute_bits_refused_in_their_order() {
        let sept = TD_ATTRIBUTES_SEPT_VE_DISABLE;
        assert_eq!(td_attributes_refusal(sept), None);
        assert_eq!(td_attributes_refusal(sept | (1 << 30)), None, "PKS is no refusal");
        assert!(td_attributes_refusal(sept | TD_ATTRIBUTES_DEBUG).is_some_and(|r| r.contains("DEBUG")));
        assert!(td_attributes_refusal(sept | TD_ATTRIBUTES_MIGRATABLE).is_some_and(|r| r.contains("MIGRATABLE")));
        assert!(td_attributes_refusal(0).is_some_and(|r| r.contains("SEPT_VE_DISABLE")));
        assert!(
            td_attributes_refusal(TD_ATTRIBUTES_DEBUG | TD_ATTRIBUTES_MIGRATABLE).is_some_and(|r| r.contains("DEBUG")),
            "DEBUG first"
        );
        assert!(
            td_attributes_refusal(TD_ATTRIBUTES_MIGRATABLE).is_some_and(|r| r.contains("MIGRATABLE")),
            "MIGRATABLE before SEPT_VE_DISABLE"
        );
        assert_eq!(TD_ATTRIBUTES_SEPT_VE_DISABLE, 0x1000_0000);
        assert_eq!(TD_ATTRIBUTES_MIGRATABLE, 0x2000_0000);
    }

    /// Every committed TD quote of this deployment's own TDs, and both
    /// published version-5 quotes, set SEPT_VE_DISABLE and neither DEBUG
    /// nor MIGRATABLE: requiring the one and refusing the others refuses
    /// none of them. Read with Python on 2026-10-28: each `0x10000000`.
    #[test]
    fn m2_every_real_td_quote_of_ours_passes_the_attribute_bits() {
        for (what, quote) in [
            ("Xeon 6527P", GNR_QUOTE),
            ("lab TD, Xeon 6542Y", LAB_6542Y_QUOTE),
            ("HGX B300 TD", B300_QUOTE),
            ("version 5", V5_QUOTE),
            ("version 5, service TD", V5_SERVTD_QUOTE),
        ] {
            let parsed = TdxVerifier::parse_quote(quote).unwrap_or_else(|e| panic!("{what}: {e}"));
            assert_eq!(parsed.td_attributes, 0x1000_0000, "{what}");
            assert_eq!(td_attributes_refusal(parsed.td_attributes), None, "{what}");
        }
    }

    /// TDX-POSTURE: the level this verifier reads from a quote, the PCK
    /// certificate's extensions and the TD report's `TEE_TCB_SVN`, and its
    /// posture against the embedded baseline. Each quote's signature section
    /// is parsed, not verified: no Intel collateral of these two platforms is
    /// committed, and the posture reads only what the parse reads.
    fn real_posture(quote: &[u8]) -> (occam_shared::tcb_baseline::TdxLevel, occam_shared::tcb_baseline::TcbPosture) {
        let parsed = TdxVerifier::parse_quote(quote).expect("parses");
        let section = qe_cert_data::parse_signature_section(&quote[parsed.layout.signed_len()..], Layout::V4)
            .expect("its signature section parses");
        let pck = crate::pck_ext::from_leaf(&section.pck.leaf).expect("its PCK certificate's extensions");
        let level = posture_level(&pck, &parsed.td_tcb);
        let posture = occam_shared::tcb_baseline::tdx_posture(occam_shared::tcb_baseline::embedded(), &level);
        (level, posture)
    }

    fn behind(p: &occam_shared::tcb_baseline::TcbPosture) -> Vec<&str> {
        p.advisories
            .iter()
            .filter(|a| a.status == occam_shared::tcb_baseline::AdvisoryStatus::Behind)
            .map(|a| a.id.as_str())
            .collect()
    }

    /// TDX-POSTURE: the lab TD's quote (Xeon 6542Y, 2026-10-02) is behind
    /// Intel's evaluation 22: platform level of 2026-02-11 (INTEL-SA-01439,
    /// -01442), TDX module TDX_01 at SVN 12 (below 13 and 15: -01314,
    /// -01397, -01419, -01436). The SVNs were read with Python from the
    /// quote's PCK certificate on 2026-12-01, not by this code.
    #[test]
    fn tdx_posture_the_lab_6542y_quote_is_behind_on_its_advisories() {
        let (level, posture) = real_posture(LAB_6542Y_QUOTE);
        assert_eq!(level.fmspc, "b0c06f000000");
        assert_eq!(level.pce_svn, 11);
        assert_eq!(level.sgx_tcb_components, [4, 4, 2, 2, 4, 1, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(level.tee_tcb_svn.as_deref(), Some("0c010400000000000000000000000000"));
        assert_eq!(posture.verdict, occam_shared::tcb_baseline::PostureVerdict::Behind);
        assert_eq!(posture.level, occam_shared::tcb_baseline::LEVEL_TDX);
        assert_eq!(
            behind(&posture),
            ["INTEL-SA-01314", "INTEL-SA-01397", "INTEL-SA-01419", "INTEL-SA-01436", "INTEL-SA-01439", "INTEL-SA-01442"]
        );
    }

    /// TDX-POSTURE: the HGX B300 TD's quote (2026-10-22) is behind Intel's
    /// evaluation 22: platform level of 2026-02-11 (INTEL-SA-01379, -01404,
    /// -01428, -01439, -01442), TDX module TDX_03 at SVN 7 (below 9: -01419,
    /// -01436), and meets -01314 and -01397 (fixed at TDX_03 7).
    #[test]
    fn tdx_posture_the_b300_quote_is_behind_on_its_advisories() {
        let (level, posture) = real_posture(B300_QUOTE);
        assert_eq!(level.fmspc, "00a06d080000");
        assert_eq!(level.pce_svn, 13);
        assert_eq!(level.sgx_tcb_components, [4, 4, 2, 2, 4, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(level.tee_tcb_svn.as_deref(), Some("07030600000000000000000000000000"));
        assert_eq!(posture.verdict, occam_shared::tcb_baseline::PostureVerdict::Behind);
        assert_eq!(
            behind(&posture),
            [
                "INTEL-SA-01379",
                "INTEL-SA-01404",
                "INTEL-SA-01419",
                "INTEL-SA-01428",
                "INTEL-SA-01436",
                "INTEL-SA-01439",
                "INTEL-SA-01442"
            ]
        );
    }

    /// The live Xeon 6527P quote with MIGRATABLE set is refused for it,
    /// before its signature is read (the bit is signed, so a flip is also a
    /// forgery: the refusal must name the attribute, not the signature).
    #[tokio::test]
    async fn m2_the_live_quote_with_migratable_set_is_refused() {
        let mut quote = GNR_QUOTE.to_vec();
        quote[TDX_HEADER_LEN + TD_ATTRIBUTES_OFFSET + 3] |= 0x20;
        let parsed = TdxVerifier::parse_quote(&quote).expect("parses");
        assert_eq!(parsed.td_attributes, 0x3000_0000, "bit 29 is the one flipped");
        let err = gnr_verifier()
            .verify_at(&quote, GNR_USER_DATA, &test_ctx(), CapturedIntelCollateral::gnr_6527p_captured_at())
            .await
            .expect_err("a migratable TD is refused");
        assert!(err.to_string().contains("MIGRATABLE"), "got {err}");
    }

    /// SEPT_VE_DISABLE is required: the live quote with it cleared, and
    /// go-tdx-guest's SPR quote, which never set it, are refused for it.
    #[tokio::test]
    async fn m2_a_td_without_sept_ve_disable_is_refused() {
        let mut quote = GNR_QUOTE.to_vec();
        quote[TDX_HEADER_LEN + TD_ATTRIBUTES_OFFSET + 3] &= !0x10;
        for (what, q, now) in [
            ("6527P, bit 28 cleared", quote.as_slice(), CapturedIntelCollateral::gnr_6527p_captured_at()),
            ("go-tdx-guest SPR", REAL_QUOTE, CapturedIntelCollateral::captured_at()),
        ] {
            let err = gnr_verifier()
                .verify_at(q, &[], &test_ctx(), now)
                .await
                .expect_err("refused");
            assert!(err.to_string().contains("SEPT_VE_DISABLE"), "{what}: got {err}");
        }
    }
}
