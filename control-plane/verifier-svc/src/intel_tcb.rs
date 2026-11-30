//! Intel PCS collateral - what Intel says about a platform and its Quoting
//! Enclave, and what this service is entitled to repeat.
//!
//! # Why this module exists
//!
//! `collateral_client::fetch_pck_intel` returned a hardcoded `UpToDate` with a
//! `TODO` next to it saying that `/tcb?fmspc=` still had to be called. When the
//! constant was removed on 2026-09-19 the call was written - and wired to
//! nothing, behind a subscription key the repository said was mandatory. Both
//! were wrong, and the second was measured on 2026-09-23: every endpoint read
//! here answers `200` with **no** `Ocp-Apim-Subscription-Key`, and Intel's v4
//! documentation lists no such header for them. What had kept every Intel
//! attestation at `Unknown` for four days was this repository's own guard.
//!
//! Everything here answers one question - *what did Intel actually say* - and
//! every path that cannot answer it returns [`TcbStatus::Unknown`], which the
//! TDX verifier refuses (the SGX verifier, the other reader, was removed on
//! 2026-10-02).
//!
//! # The documents
//!
//! Both are served as `{ "<object>": { … }, "signature": "<128 hex>" }`, where
//! `signature` is ECDSA P-256 / SHA-256, raw `r ‖ s`, over the **exact bytes**
//! of the object as served, by Intel's TCB Signing key. Its certificate arrives
//! in a response header and chains to the Intel SGX Root CA `anchors::intel()`
//! pins. Checked on 2026-09-23 with Python against all four live documents
//! before this code read them:
//!
//! | Document | Endpoint | Object | Chain header |
//! |---|---|---|---|
//! | TCB info | `/tdx/certification/v4/tcb?fmspc=` | `tcbInfo` | `TCB-Info-Issuer-Chain` |
//! | QE identity | `/tdx/certification/v4/qe/identity` | `enclaveIdentity` | `SGX-Enclave-Identity-Issuer-Chain` |
//!
//! Intel serves the same two documents for SGX under `/sgx/`; this service has
//! not asked for them since SGX was removed (2026-10-02). The header name is
//! Intel's and stays.
//!
//! # The matching rules
//!
//! Written from Intel's documentation and from Google's `go-tdx-guest`
//! (`verify/verify.go`), which is a production verifier and was read rather
//! than re-derived - the lesson of 2026-09-20 in CLAUDE.md.
//!
//! - **Platform level**: the first `tcbLevels` entry (newest first) whose
//!   sixteen `sgxtcbcomponents` and `pcesvn` are all at or below the PCK
//!   certificate's, and, for TDX, whose sixteen `tdxtcbcomponents` are at or
//!   below the TD report's `TEE_TCB_SVN` - from index 2 when `TEE_TCB_SVN[1]`
//!   is non-zero, because the first two bytes are then the TDX module's SVN and
//!   version and are judged by the module identity instead.
//! - **TDX module**: `MRSIGNERSEAM` must equal `tdxModule.mrsigner` and
//!   `SEAMATTRIBUTES & attributesMask` must equal `attributes`. When
//!   `TEE_TCB_SVN[1] > 0`, the identity `TDX_<hex version>` must exist, and its
//!   first level with `isvsvn <= TEE_TCB_SVN[0]` is the module's status.
//! - **QE identity**: `MRSIGNER` and `ISVPRODID` equal, `MISCSELECT` and
//!   `ATTRIBUTES` equal under their masks, and the first level with `isvsvn <=`
//!   the QE report's is the QE's status.
//! - **A TD report 1.5** (quote version 5) carries two TCBs: `TEE_TCB_SVN`,
//!   the one the TD was launched under, and `TEE_TCB_SVN2`, the one it runs
//!   under now, after a TD-preserving update of the TDX module. Each is graded
//!   by the platform and module rules above, and the module of each must have
//!   an identity. Intel's QVL grades both too (`TcbLevelCheck.cpp`,
//!   `TDRelaunchCheck.cpp`, at `d12717e3`) and answers the launch verdict,
//!   except `TD_RELAUNCH_ADVISED` when the launch TCB is out of date and the
//!   current one is not. This service has no such status: it takes the worse
//!   of the two, so the relaunch case is `OutOfDate`, refused until the TD is
//!   relaunched - never a verdict looser than Intel's.
//!
//! The statuses are **converged to the worst of them** ([`converge`]). A
//! platform that is current running an out-of-date QE is out of date.
//!
//! Intel's older README for the TDX sample also asks that
//! `tdxtcbcomponents[1]` equal `TEE_TCB_SVN[1]`. Against Intel's current
//! documents that rule refuses every TDX 1.5 platform - published levels carry
//! `0` there while modules report `3` - and `go-tdx-guest` does not apply it,
//! so neither does this.
//!
//! # What is not done here
//!
//! - **Caching and fetching** - [`crate::intel_collateral`].
//! - **A TD report 1.5's current TCB in the record**: [`tcb_detail`] names the
//!   launch one, `TEE_TCB_SVN`; `TEE_TCB_SVN2` decides the verdict and is in
//!   no claim yet. Until 2026-10-06 the verifier refused every version-5
//!   quote before it reached this module.

use chrono::{DateTime, Utc};
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::Signature;
use serde::Deserialize;

use occam_shared::types::TcbStatus;

use crate::collateral_client::hex_nibble;
use crate::qe_cert_data::{
    REPORT_ATTRIBUTES, REPORT_ISVPRODID, REPORT_ISVSVN, REPORT_MISCSELECT, REPORT_MRSIGNER,
};

/// Number of SGX (and of TDX) TCB components in a v4 `tcbLevels` entry.
const TCB_COMPONENTS: usize = 16;

// ─── Which Intel TEE ─────────────────────────────────────────────────────────

/// The Intel TEE whose documents a quote is appraised against.
///
/// Intel PCS serves two products under one PKI, `sgx` and `tdx`. This service
/// reads only TDX's since SGX was removed on 2026-10-02 (the user's decision;
/// the SGX verifier was never run against an SGX quote). The type stays, with
/// one variant, because it names the product in a document's URL and in its
/// cache key; the SGX-named PKI documents TDX needs (the PCK CRL, the root
/// CRL) are not product documents and do not go through it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IntelTee {
    /// Intel TDX.
    Tdx,
}

impl IntelTee {
    /// The path segment Intel PCS serves this TEE's documents under.
    #[must_use]
    pub const fn path(self) -> &'static str {
        match self {
            Self::Tdx => "tdx",
        }
    }

    /// The `id` a TCB info document for this TEE carries.
    #[must_use]
    pub const fn tcb_info_id(self) -> &'static str {
        match self {
            Self::Tdx => "TDX",
        }
    }

    /// The `id` of the Quoting Enclave identity this TEE's quotes come from.
    #[must_use]
    pub const fn qe_identity_id(self) -> &'static str {
        match self {
            Self::Tdx => "TD_QE",
        }
    }
}

// ─── Parsed documents ────────────────────────────────────────────────────────

/// One TCB component's security version number.
#[derive(Debug, Clone, Deserialize)]
struct TcbComponent {
    /// The SVN. `category` and `type` are descriptive and play no part.
    svn: u8,
}

/// The TCB a published platform level describes.
#[derive(Debug, Clone, Deserialize)]
struct LevelComponents {
    /// The sixteen SGX component SVNs - Intel's name for the platform
    /// components, which a TDX level grades too.
    #[serde(rename = "sgxtcbcomponents", default)]
    sgx: Vec<TcbComponent>,
    /// The level's PCE SVN.
    #[serde(rename = "pcesvn")]
    pcesvn: u16,
    /// The sixteen TDX component SVNs; empty in an SGX document, which
    /// [`select_tdx_tcb_status`] refuses by its `id` before any match.
    #[serde(rename = "tdxtcbcomponents", default)]
    tdx: Vec<TcbComponent>,
}

/// One published platform level.
#[derive(Debug, Clone, Deserialize)]
struct TcbLevel {
    #[serde(rename = "tcb")]
    components: LevelComponents,
    /// Intel's verdict, verbatim, so that an unknown one stays recognisably
    /// foreign until [`map_intel_tcb_status`] answers `Unknown` for it.
    #[serde(rename = "tcbStatus")]
    status: String,
    /// When Intel dated the level; carried into the result, decides nothing.
    #[serde(rename = "tcbDate", default)]
    tcb_date: Option<String>,
    /// The advisories the level is affected by; carried, decides nothing.
    #[serde(rename = "advisoryIDs", default)]
    advisory_ids: Vec<String>,
}

/// An ISVSVN-keyed level, as the QE identity and the TDX module identities
/// publish them.
#[derive(Debug, Clone, Deserialize)]
struct IsvLevel {
    tcb: IsvTcb,
    #[serde(rename = "tcbStatus")]
    status: String,
    /// When Intel dated the level; carried into the result, decides nothing.
    #[serde(rename = "tcbDate", default)]
    tcb_date: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct IsvTcb {
    isvsvn: u16,
}

/// `tcbInfo.tdxModule`: who may sign the TDX module, in hex.
#[derive(Debug, Clone, Deserialize)]
struct TdxModule {
    mrsigner: String,
    attributes: String,
    #[serde(rename = "attributesMask")]
    attributes_mask: String,
}

/// One entry of `tcbInfo.tdxModuleIdentities`.
#[derive(Debug, Clone, Deserialize)]
struct TdxModuleIdentity {
    id: String,
    mrsigner: String,
    attributes: String,
    #[serde(rename = "attributesMask")]
    attributes_mask: String,
    #[serde(rename = "tcbLevels")]
    tcb_levels: Vec<IsvLevel>,
}

/// The `tcbInfo` object, reduced to the fields a verdict depends on.
///
/// serde ignores what it is not asked for, so a field Intel adds does not stop
/// this parsing, while a missing required one does.
#[derive(Debug, Clone, Deserialize)]
pub struct TcbInfo {
    /// `TDX` for the documents this service asks for; anything else is
    /// refused by [`select_tdx_tcb_status`].
    #[serde(default)]
    pub id: String,
    /// The platform family the document describes, hex.
    pub fmspc: String,
    /// The PCE the document describes, hex.
    #[serde(rename = "pceId", default)]
    pub pce_id: String,
    /// When this document stops being current, RFC 3339.
    #[serde(rename = "nextUpdate")]
    pub next_update: String,
    /// When Intel issued it, RFC 3339; carried into the result.
    #[serde(rename = "issueDate", default)]
    pub issue_date: String,
    /// Intel's TCB evaluation data number; carried into the result.
    #[serde(rename = "tcbEvaluationDataNumber", default)]
    pub tcb_evaluation_data_number: Option<u32>,
    #[serde(rename = "tcbLevels")]
    tcb_levels: Vec<TcbLevel>,
    #[serde(rename = "tdxModule", default)]
    tdx_module: Option<TdxModule>,
    #[serde(rename = "tdxModuleIdentities", default)]
    tdx_module_identities: Vec<TdxModuleIdentity>,
}

/// The `enclaveIdentity` object of a QE identity document.
#[derive(Debug, Clone, Deserialize)]
pub struct EnclaveIdentity {
    /// `TD_QE` for TDX (`QE` is SGX's, refused since SGX was removed).
    pub id: String,
    /// When this document stops being current, RFC 3339.
    #[serde(rename = "nextUpdate")]
    pub next_update: String,
    miscselect: String,
    #[serde(rename = "miscselectMask")]
    miscselect_mask: String,
    attributes: String,
    #[serde(rename = "attributesMask")]
    attributes_mask: String,
    mrsigner: String,
    isvprodid: u16,
    #[serde(rename = "tcbLevels")]
    tcb_levels: Vec<IsvLevel>,
}

/// The platform side of a level match, from the PCK certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlatformTcb {
    /// The sixteen SGX TCB component SVNs the PCK certificate was issued for.
    pub sgx_components: [u8; TCB_COMPONENTS],
    /// The PCE SVN the PCK certificate was issued for.
    pub pcesvn: u16,
}

/// The TD side of a TDX match, from the TD report in the quote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TdTcb {
    /// `TEE_TCB_SVN`: `[0]` is the TDX module's SVN, `[1]` its major version.
    /// In a TD report 1.5, the TCB the TD was launched under.
    pub tee_tcb_svn: [u8; TCB_COMPONENTS],
    /// `TEE_TCB_SVN2`, from a TD report 1.5 (quote version 5) only: the TCB
    /// the TD runs under now, laid out as `TEE_TCB_SVN`. `None` for a TD
    /// report 1.0, which has one TCB.
    pub tee_tcb_svn2: Option<[u8; TCB_COMPONENTS]>,
    /// `MRSIGNERSEAM`: who signed the TDX module.
    pub mr_signer_seam: [u8; 48],
    /// `SEAMATTRIBUTES`.
    pub seam_attributes: [u8; 8],
}

/// What went wrong between a PCS response and a usable document.
#[derive(Debug, thiserror::Error)]
pub enum TcbInfoError {
    /// The body carries no object under the expected key.
    #[error("the response body carries no {0} object")]
    NoObject(&'static str),
    /// The body carries no 64-byte hex signature.
    #[error("the response body carries no usable signature")]
    NoSignature,
    /// The issuer chain does not validate to the pinned Intel SGX Root CA.
    #[error("the issuer chain does not reach the pinned Intel root: {0}")]
    IssuerChain(String),
    /// The issuer chain's leaf is not Intel's TCB Signing certificate issued
    /// by the pinned root itself.
    #[error("the issuer chain's leaf is not Intel's TCB Signing certificate: {0}")]
    NotTcbSigner(&'static str),
    /// No P-256 key could be taken from the issuer chain's leaf.
    #[error("the issuer chain carries no P-256 signing key")]
    NoSigningKey,
    /// The signature does not verify over the served bytes.
    #[error("the signature does not verify against Intel's TCB signing key")]
    BadSignature,
    /// The object does not have the shape this code reads.
    #[error("the signed object does not parse: {0}")]
    Malformed(String),
}

// ─── Signature ───────────────────────────────────────────────────────────────

/// Parse a PCS `/tcb` response body, refusing anything Intel did not sign.
///
/// # Errors
///
/// [`TcbInfoError`]; every variant means the caller has no Intel verdict.
pub fn verified_tcb_info(
    body: &[u8],
    issuer_chain: &[u8],
    now: DateTime<Utc>,
) -> Result<TcbInfo, TcbInfoError> {
    let raw = verified_object(body, "tcbInfo", issuer_chain, now)?;
    serde_json::from_slice::<TcbInfo>(raw).map_err(|e| TcbInfoError::Malformed(e.to_string()))
}

/// Parse a PCS `/qe/identity` response body, refusing anything Intel did not
/// sign.
///
/// # Errors
///
/// [`TcbInfoError`]; every variant means the caller has no QE identity.
pub fn verified_qe_identity(
    body: &[u8],
    issuer_chain: &[u8],
    now: DateTime<Utc>,
) -> Result<EnclaveIdentity, TcbInfoError> {
    let raw = verified_object(body, "enclaveIdentity", issuer_chain, now)?;
    serde_json::from_slice::<EnclaveIdentity>(raw)
        .map_err(|e| TcbInfoError::Malformed(e.to_string()))
}

/// The bytes of `body`'s `key` object, once Intel's signature over them has
/// been verified under a key that chains to the pinned root.
///
/// The chain is validated before its key is used for anything: a signature
/// checked against a key that arrived in the same response proves only that
/// the response agrees with itself. The signed bytes are the object **as
/// served** - re-serialising it would reorder and reformat it and the
/// signature would never verify.
fn verified_object<'a>(
    body: &'a [u8],
    key: &'static str,
    issuer_chain: &[u8],
    now: DateTime<Utc>,
) -> Result<&'a [u8], TcbInfoError> {
    let raw = raw_object(body, key).ok_or(TcbInfoError::NoObject(key))?;

    let signature = signature_bytes(body).ok_or(TcbInfoError::NoSignature)?;
    let signature =
        Signature::from_slice(&signature).map_err(|_ignored| TcbInfoError::NoSignature)?;

    crate::chain::verify_path(issuer_chain, issuer_chain, crate::anchors::intel(), now)
        .map_err(|e| TcbInfoError::IssuerChain(e.to_string()))?;
    pinned_tcb_signer(issuer_chain, now)?;

    let signing_key =
        crate::x509_util::extract_p256_pubkey(issuer_chain).ok_or(TcbInfoError::NoSigningKey)?;

    // The message, not a digest: `Verifier::verify` hashes it.
    signing_key
        .verify(raw, &signature)
        .map_err(|_ignored| TcbInfoError::BadSignature)?;
    Ok(raw)
}

/// The subject common name of Intel's TCB Signing certificate.
///
/// Read from the live PCS documents of 2026-09-23 and 2026-09-30
/// (`tests/fixtures/intel/{pcs,live}/*.issuer-chain.pem`): each chain is this
/// certificate followed by the Intel SGX Root CA, which issued it directly.
const INTEL_TCB_SIGNING_CN: &[u8] = b"Intel SGX TCB Signing";

/// `id-at-commonName`, RFC 4519.
const OID_COMMON_NAME: x509_cert::der::asn1::ObjectIdentifier =
    x509_cert::der::asn1::ObjectIdentifier::new_unwrap("2.5.4.3");

/// Refuse a TCB document signed by any key under the Intel root but the TCB
/// Signing one.
///
/// Until 2026-10-05 a chain that validated to the pinned root was enough, and
/// the key of its first certificate was then trusted to sign TCB info and QE
/// identities. Every PCK certificate validates to that root too, through the
/// PCK Platform or Processor CA, and a PCK key lives in a platform, not at
/// Intel: one extracted from one machine could have signed an `UpToDate` for
/// all of them (audit of 2026-10-03, "feuille PCS Intel non épinglée").
///
/// Two conditions, both on the leaf the signature key is then taken from:
/// its subject's common name is Intel's TCB Signing name, and it is issued by
/// the pinned root **directly** - a path validated with no intermediate pool,
/// so no CA under the root, however genuine, can stand in for Intel.
fn pinned_tcb_signer(issuer_chain: &[u8], now: DateTime<Utc>) -> Result<(), TcbInfoError> {
    let leaf = crate::chain::all_certs(issuer_chain)
        .into_iter()
        .next()
        .ok_or(TcbInfoError::NoSigningKey)?;
    let is_tcb_signing = leaf.tbs_certificate.subject.0.iter().any(|rdn| {
        rdn.0
            .iter()
            .any(|atv| atv.oid == OID_COMMON_NAME && atv.value.value() == INTEL_TCB_SIGNING_CN)
    });
    if !is_tcb_signing {
        return Err(TcbInfoError::NotTcbSigner(
            "its subject is not CN=Intel SGX TCB Signing",
        ));
    }
    let leaf_der = x509_cert::der::Encode::to_der(&leaf)
        .map_err(|e| TcbInfoError::Malformed(e.to_string()))?;
    crate::chain::verify_path(&leaf_der, &[], crate::anchors::intel(), now).map_err(|_ignored| {
        TcbInfoError::NotTcbSigner("it is not issued by the pinned Intel root itself")
    })
}

/// The exact bytes of the `key` object inside a PCS response body.
///
/// A brace scan rather than a JSON round-trip, for the reason above. String
/// contents are skipped so that a `}` inside a value cannot end it early.
fn raw_object<'a>(body: &'a [u8], key: &str) -> Option<&'a [u8]> {
    let quoted = format!("\"{key}\"");
    let key_at = find_subslice(body, quoted.as_bytes())?;
    let mut i = key_at + quoted.len();
    while matches!(body.get(i), Some(b) if b.is_ascii_whitespace() || *b == b':') {
        i += 1;
    }
    if body.get(i) != Some(&b'{') {
        return None;
    }

    let start = i;
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    while let Some(&b) = body.get(i) {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
        } else {
            match b {
                b'"' => in_string = true,
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(&body[start..=i]);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

/// The 64 signature bytes from a PCS response body.
fn signature_bytes(body: &[u8]) -> Option<[u8; 64]> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let hex = value.get("signature")?.as_str()?;
    let bytes = hex_to_bytes(hex.trim())?;
    <[u8; 64]>::try_from(bytes.as_slice()).ok()
}

// ─── Freshness ───────────────────────────────────────────────────────────────

/// Whether a document with this `nextUpdate` may still be used at `now`.
///
/// A stale document used silently is a downgrade that never arrives - the
/// same reasoning `crl.rs` refuses a stale list on. Unreadable is stale.
fn is_current(next_update: &str, now: DateTime<Utc>) -> bool {
    match DateTime::parse_from_rfc3339(next_update) {
        Ok(next) if next.with_timezone(&Utc) >= now => true,
        Ok(_) => {
            tracing::warn!(next_update, "Intel collateral is past its nextUpdate");
            false
        }
        Err(_) => {
            tracing::warn!(
                next_update,
                "Intel collateral carries an unreadable nextUpdate"
            );
            false
        }
    }
}

// ─── The platform level ──────────────────────────────────────────────────────

/// Intel's verdict for a TDX platform and its TDX module, or `Unknown`.
///
/// `Unknown` - never a friendlier status - when the document is stale, is not
/// a TDX document, has no level at or below the platform ("TCB level not
/// supported" in Intel's words), or names a status Intel does not document. A
/// level whose component list is not sixteen long is skipped rather than
/// matched: skipping can only fall through to an older level. (An SGX-only
/// `select_tcb_status` applied the same rule without the TDX axis until SGX
/// was removed on 2026-10-02; its tests now run through this function.)
///
/// The module's identity - who signed it - is not checked here but in
/// [`check_tdx_module`], which the caller runs first and which refuses rather
/// than answering a status: a module Intel did not sign is not an out-of-date
/// module.
///
/// A TD report 1.5 is graded twice, on `TEE_TCB_SVN` and on `TEE_TCB_SVN2`,
/// and the worse verdict is the answer (2026-10-06; the module note says how
/// that differs from Intel's QVL). A TD report 1.0 is graded once, as before.
#[must_use]
pub fn select_tdx_tcb_status(
    info: &TcbInfo,
    platform: &PlatformTcb,
    td: &TdTcb,
    now: DateTime<Utc>,
) -> TcbStatus {
    if !is_current(&info.next_update, now) {
        return TcbStatus::Unknown;
    }
    if info.id != IntelTee::Tdx.tcb_info_id() {
        tracing::error!(id = %info.id, "a TDX quote was matched against a non-TDX TCB info");
        return TcbStatus::Unknown;
    }

    let launch = grade_tee_tcb(info, platform, &td.tee_tcb_svn);
    let Some(current_svn) = td.tee_tcb_svn2 else {
        return launch;
    };
    let current = grade_tee_tcb(info, platform, &current_svn);
    if launch == TcbStatus::OutOfDate
        && matches!(
            current,
            TcbStatus::UpToDate
                | TcbStatus::SwHardeningNeeded
                | TcbStatus::ConfigurationNeeded
                | TcbStatus::ConfigurationAndSwHardeningNeeded
        )
    {
        tracing::warn!(
            launch = %launch,
            current = %current,
            "the TD was launched on an out-of-date TDX TCB and runs on a current one: Intel advises a relaunch, refused here as out of date until then"
        );
    }
    converge(launch, current)
}

/// Intel's verdict for one `TEE_TCB_SVN`: the platform level it matches and,
/// with a module major version, that module's own level - the worse of the
/// two. `Unknown` when either is not published.
fn grade_tee_tcb(
    info: &TcbInfo,
    platform: &PlatformTcb,
    tee_tcb_svn: &[u8; TCB_COMPONENTS],
) -> TcbStatus {
    let Some(level) = select_level(info, platform, Some(tee_tcb_svn)) else {
        return TcbStatus::Unknown;
    };
    let platform_status = map_intel_tcb_status(&level.status);

    // Module major version 0: the first two bytes were compared above, and
    // there is no module identity to consult.
    if tee_tcb_svn[1] == 0 {
        return platform_status;
    }

    let Some(identity) = module_identity(info, tee_tcb_svn[1]) else {
        tracing::warn!(
            version = tee_tcb_svn[1],
            "no TDX module identity for this module version: claiming no TCB status"
        );
        return TcbStatus::Unknown;
    };
    let module_status = identity
        .tcb_levels
        .iter()
        .find(|l| l.tcb.isvsvn <= u16::from(tee_tcb_svn[0]))
        .map_or(TcbStatus::Unknown, |l| map_intel_tcb_status(&l.status));

    converge(platform_status, module_status)
}

/// What a verdict for `platform` (and, for TDX, `td`) rests on in `info`
/// (2026-10-02): the level [`select_tdx_tcb_status`] matches - the same [`select_level`], so the record and the verdict cannot
/// name different levels - with its date and advisories, the document, the
/// TDX module's level and the QE verdict. `None` when no level matches, which
/// is also when the verdict is `Unknown`.
///
/// For a TD report 1.5 the record is the launch TCB's, `TEE_TCB_SVN`:
/// `TEE_TCB_SVN2` weighs on the verdict ([`select_tdx_tcb_status`]) and no
/// claim carries it yet.
///
/// Read for the Attestation Result only: nothing here decides anything.
#[must_use]
pub fn tcb_detail(
    info: &TcbInfo,
    platform: &PlatformTcb,
    td: Option<&TdTcb>,
    qe_status: TcbStatus,
) -> Option<occam_shared::types::IntelTcbClaims> {
    let level = select_level(info, platform, td.map(|t| &t.tee_tcb_svn))?;
    let tdx_module = td.and_then(|t| {
        let version = t.tee_tcb_svn[1];
        if version == 0 {
            return None;
        }
        let svn = t.tee_tcb_svn[0];
        let found = module_identity(info, version)?
            .tcb_levels
            .iter()
            .find(|l| l.tcb.isvsvn <= u16::from(svn))?;
        Some(occam_shared::types::IntelTdxModule {
            version,
            svn,
            status: found.status.clone(),
            tcb_date: found.tcb_date.clone(),
        })
    });
    Some(occam_shared::types::IntelTcbClaims {
        fmspc: info.fmspc.to_ascii_lowercase(),
        pce_id: info.pce_id.to_ascii_lowercase(),
        pce_svn: platform.pcesvn,
        sgx_tcb_components: platform.sgx_components.to_vec(),
        tee_tcb_svn: td.map(|t| lower_hex(&t.tee_tcb_svn)),
        tcb_info: occam_shared::types::IntelTcbInfoRef {
            id: info.id.clone(),
            issue_date: info.issue_date.clone(),
            next_update: info.next_update.clone(),
            tcb_evaluation_data_number: info.tcb_evaluation_data_number,
        },
        level: occam_shared::types::IntelTcbLevel {
            status: level.status.clone(),
            tcb_date: level.tcb_date.clone(),
            advisory_ids: level.advisory_ids.clone(),
        },
        tdx_module,
        qe_status,
    })
}

/// Lower-case hex, for the result's record.
fn lower_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// The first level at or below the platform, per Intel's rule.
fn select_level<'a>(
    info: &'a TcbInfo,
    platform: &PlatformTcb,
    tee_tcb_svn: Option<&[u8; TCB_COMPONENTS]>,
) -> Option<&'a TcbLevel> {
    let found = info.tcb_levels.iter().find(|level| {
        let c = &level.components;
        if c.sgx.len() != TCB_COMPONENTS {
            return false;
        }
        let sgx_met = c
            .sgx
            .iter()
            .zip(platform.sgx_components.iter())
            .all(|(required, have)| required.svn <= *have);
        if !sgx_met || c.pcesvn > platform.pcesvn {
            return false;
        }
        let Some(tee) = tee_tcb_svn else {
            return true;
        };
        if c.tdx.len() != TCB_COMPONENTS {
            return false;
        }
        // With a module version, bytes 0 and 1 are the module's SVN and
        // version, judged by its identity and not here.
        let start = if tee[1] > 0 { 2 } else { 0 };
        c.tdx[start..]
            .iter()
            .zip(tee[start..].iter())
            .all(|(required, have)| required.svn <= *have)
    });
    if found.is_none() {
        tracing::warn!(
            fmspc = %info.fmspc,
            "no published Intel TCB level is at or below this platform - claiming no TCB status"
        );
    }
    found
}

/// `tdxModuleIdentities["TDX_<version>"]`, the version in two hex digits.
fn module_identity(info: &TcbInfo, version: u8) -> Option<&TdxModuleIdentity> {
    let wanted = format!("TDX_{version:02X}");
    info.tdx_module_identities
        .iter()
        .find(|m| m.id.eq_ignore_ascii_case(&wanted))
}

/// Whether the TDX module that produced a TD report is one Intel signed.
///
/// `MRSIGNERSEAM` against `tdxModule.mrsigner`, `SEAMATTRIBUTES` under
/// `attributesMask` against `attributes`, and the same against the module
/// identity for the reported version when there is one - for a TD report
/// 1.5, for the version it was launched under and the one it runs under now.
///
/// # Errors
///
/// A reason, safe to log, when the TDX module is not Intel's or the document
/// cannot say.
pub fn check_tdx_module(info: &TcbInfo, td: &TdTcb) -> Result<(), &'static str> {
    let module = info
        .tdx_module
        .as_ref()
        .ok_or("the TDX TCB info carries no tdxModule")?;
    signer_and_attributes_match(
        &module.mrsigner,
        &module.attributes,
        &module.attributes_mask,
        td,
    )?;
    let current_version = td.tee_tcb_svn2.map(|svn| svn[1]);
    for version in std::iter::once(td.tee_tcb_svn[1])
        .chain(current_version)
        .filter(|&version| version > 0)
    {
        let identity = module_identity(info, version)
            .ok_or("the TDX TCB info has no module identity for this module's version")?;
        signer_and_attributes_match(
            &identity.mrsigner,
            &identity.attributes,
            &identity.attributes_mask,
            td,
        )?;
    }
    Ok(())
}

fn signer_and_attributes_match(
    mrsigner: &str,
    attributes: &str,
    mask: &str,
    td: &TdTcb,
) -> Result<(), &'static str> {
    let signer = hex_to_bytes(mrsigner).ok_or("the TDX module mrsigner is not hex")?;
    if signer != td.mr_signer_seam {
        return Err("MRSIGNERSEAM is not the TDX module signer Intel publishes");
    }
    if !masked_equal(&td.seam_attributes, mask, attributes) {
        return Err("SEAMATTRIBUTES do not match the TDX module attributes Intel publishes");
    }
    Ok(())
}

// ─── The QE identity ─────────────────────────────────────────────────────────

/// Whether the enclave that signed a QE report is the Quoting Enclave Intel
/// publishes for `tee`, and its status.
///
/// Without this, the QE report proves only that *some* enclave the platform's
/// PCE certified wrote it. With flexible launch control a platform owner can
/// launch an enclave of their own with the provisioning key attribute, and that
/// enclave's report would pass every other check in this verifier.
///
/// # Errors
///
/// A reason, safe to log, when the identity does not match. A stale document
/// or a QE below every published level is not an error but `Ok(Unknown)`,
/// which the caller refuses like any other absent verdict.
pub fn appraise_qe_identity(
    identity: &EnclaveIdentity,
    tee: IntelTee,
    qe_report: &[u8; crate::qe_cert_data::QE_REPORT_LEN],
    now: DateTime<Utc>,
) -> Result<TcbStatus, &'static str> {
    if identity.id != tee.qe_identity_id() {
        return Err("the QE identity document is for another Quoting Enclave");
    }
    let mrsigner = hex_to_bytes(&identity.mrsigner).ok_or("the QE identity mrsigner is not hex")?;
    if mrsigner.as_slice() != &qe_report[REPORT_MRSIGNER..REPORT_MRSIGNER + 32] {
        return Err("the QE report's MRSIGNER is not Intel's Quoting Enclave signer");
    }
    let isvprodid =
        u16::from_le_bytes([qe_report[REPORT_ISVPRODID], qe_report[REPORT_ISVPRODID + 1]]);
    if isvprodid != identity.isvprodid {
        return Err("the QE report's ISVPRODID is not Intel's Quoting Enclave");
    }
    if !masked_equal(
        &qe_report[REPORT_MISCSELECT..REPORT_MISCSELECT + 4],
        &identity.miscselect_mask,
        &identity.miscselect,
    ) {
        return Err("the QE report's MISCSELECT does not match Intel's Quoting Enclave");
    }
    if !masked_equal(
        &qe_report[REPORT_ATTRIBUTES..REPORT_ATTRIBUTES + 16],
        &identity.attributes_mask,
        &identity.attributes,
    ) {
        return Err("the QE report's ATTRIBUTES do not match Intel's Quoting Enclave");
    }

    if !is_current(&identity.next_update, now) {
        return Ok(TcbStatus::Unknown);
    }
    let isvsvn = u16::from_le_bytes([qe_report[REPORT_ISVSVN], qe_report[REPORT_ISVSVN + 1]]);
    Ok(identity
        .tcb_levels
        .iter()
        .find(|l| l.tcb.isvsvn <= isvsvn)
        .map_or_else(
            || {
                tracing::warn!(isvsvn, "the QE is below every level Intel publishes");
                TcbStatus::Unknown
            },
            |l| map_intel_tcb_status(&l.status),
        ))
}

/// `value & mask == expected`, byte for byte, with both hex strings required
/// to be exactly as long as `value`. A length mismatch is a mismatch.
fn masked_equal(value: &[u8], mask_hex: &str, expected_hex: &str) -> bool {
    let (Some(mask), Some(expected)) = (hex_to_bytes(mask_hex), hex_to_bytes(expected_hex)) else {
        return false;
    };
    mask.len() == value.len()
        && expected.len() == value.len()
        && value
            .iter()
            .zip(mask.iter())
            .zip(expected.iter())
            .all(|((v, m), e)| v & m == *e)
}

// ─── Statuses ────────────────────────────────────────────────────────────────

/// Intel's `tcbStatus` string as this service's [`TcbStatus`].
///
/// This is the **only** place in the verifier where an Intel platform can
/// acquire an up-to-date TCB, and only by Intel having written the word in a
/// document signed under the pinned root. Anything unrecognised is `Unknown`.
///
/// `OutOfDateConfigurationNeeded` collapses onto `OutOfDate`: the local enum
/// has no combined variant and `OutOfDate` is the stricter half.
#[must_use]
pub fn map_intel_tcb_status(status: &str) -> TcbStatus {
    match status {
        "UpToDate" => TcbStatus::UpToDate,
        "SWHardeningNeeded" => TcbStatus::SwHardeningNeeded,
        "ConfigurationNeeded" => TcbStatus::ConfigurationNeeded,
        "ConfigurationAndSWHardeningNeeded" => TcbStatus::ConfigurationAndSwHardeningNeeded,
        "OutOfDate" | "OutOfDateConfigurationNeeded" => TcbStatus::OutOfDate,
        "Revoked" => TcbStatus::Revoked,
        other => {
            tracing::warn!(
                status = other,
                "Intel collateral carries a status string this verifier does not know"
            );
            TcbStatus::Unknown
        }
    }
}

/// The worse of two statuses.
///
/// `SwHardeningNeeded` with `ConfigurationNeeded` is their combination, which
/// is worse than either; every other pair is ordered, `Revoked` worst, then
/// `Unknown` - an absent verdict is refused like a bad one - then `OutOfDate`.
#[must_use]
pub const fn converge(a: TcbStatus, b: TcbStatus) -> TcbStatus {
    use TcbStatus::{ConfigurationAndSwHardeningNeeded, ConfigurationNeeded, SwHardeningNeeded};
    if matches!(
        (a, b),
        (SwHardeningNeeded, ConfigurationNeeded) | (ConfigurationNeeded, SwHardeningNeeded)
    ) {
        return ConfigurationAndSwHardeningNeeded;
    }
    if rank(a) >= rank(b) {
        a
    } else {
        b
    }
}

const fn rank(s: TcbStatus) -> u8 {
    match s {
        TcbStatus::UpToDate => 0,
        TcbStatus::SwHardeningNeeded => 1,
        TcbStatus::ConfigurationNeeded => 2,
        TcbStatus::ConfigurationAndSwHardeningNeeded => 3,
        TcbStatus::OutOfDate => 4,
        // Not an Intel answer; treated as an absent one.
        TcbStatus::NotPublished | TcbStatus::Unknown => 5,
        TcbStatus::Revoked => 6,
    }
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Decode an even-length base-16 string, or `None` if it is not one.
fn hex_to_bytes(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().as_chunks::<2>().0 {
        out.push(hex_nibble(pair[0])? * 16 + hex_nibble(pair[1])?);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone as _;

    // ── The real documents ───────────────────────────────────────────────
    //
    // Served by Intel PCS on 2026-09-23 with no subscription key, and checked
    // with Python before this module read them. See the manifest.

    const TDX_TCB_INFO: &[u8] =
        include_bytes!("../tests/fixtures/intel/pcs/tdx-tcb-info-50806f000000.json");
    const TDX_TCB_CHAIN: &[u8] =
        include_bytes!("../tests/fixtures/intel/pcs/tdx-tcb-info-50806f000000.issuer-chain.pem");
    const TDX_QE_IDENTITY: &[u8] =
        include_bytes!("../tests/fixtures/intel/pcs/tdx-qe-identity.json");
    const TDX_QE_CHAIN: &[u8] =
        include_bytes!("../tests/fixtures/intel/pcs/tdx-qe-identity.issuer-chain.pem");
    const REAL_TDX_QUOTE: &[u8] =
        include_bytes!("../tests/fixtures/intel/pcs/tdx-quote-v4-spr-e4.dat");

    /// Inside every document's validity window.
    fn captured() -> DateTime<Utc> {
        at(2026, 9, 23)
    }

    fn at(year: i32, month: u32, day: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(year, month, day, 6, 0, 0)
            .single()
            .expect("a real date")
    }

    fn real_qe_report() -> [u8; crate::qe_cert_data::QE_REPORT_LEN] {
        crate::qe_cert_data::parse_signature_section(
            &REAL_TDX_QUOTE[48 + 584..],
            crate::qe_cert_data::Layout::V4,
        )
        .expect("the real quote parses")
        .qe_report
    }

    fn real_td() -> TdTcb {
        let body = &REAL_TDX_QUOTE[48..48 + 584];
        TdTcb {
            tee_tcb_svn: body[0..16].try_into().expect("16"),
            tee_tcb_svn2: None,
            mr_signer_seam: body[64..112].try_into().expect("48"),
            seam_attributes: body[112..120].try_into().expect("8"),
        }
    }

    /// The first positive Intel test in the repository: a document Intel
    /// signed, verified under a key that chains to the pinned root.
    #[test]
    fn a_real_tdx_tcb_info_verifies_under_the_pinned_intel_root() {
        let info = verified_tcb_info(TDX_TCB_INFO, TDX_TCB_CHAIN, captured())
            .expect("Intel's own document verifies");
        assert_eq!(info.id, "TDX");
        assert!(info.fmspc.eq_ignore_ascii_case("50806f000000"));
        assert_eq!(info.pce_id, "0000");
        assert!(info.tdx_module.is_some());
        assert!(!info.tdx_module_identities.is_empty());
    }

    #[test]
    fn one_changed_byte_in_a_real_tcb_info_breaks_its_signature() {
        let mut body = TDX_TCB_INFO.to_vec();
        let at = find_subslice(&body, b"UpToDate").expect("the document names UpToDate");
        body[at] = b'u';
        let err = verified_tcb_info(&body, TDX_TCB_CHAIN, captured())
            .expect_err("a tampered document must not verify");
        assert!(matches!(err, TcbInfoError::BadSignature), "got {err}");
    }

    #[test]
    fn a_real_qe_identity_verifies_and_the_real_qe_matches_it() {
        let identity = verified_qe_identity(TDX_QE_IDENTITY, TDX_QE_CHAIN, captured())
            .expect("Intel's own document verifies");
        assert_eq!(
            appraise_qe_identity(&identity, IntelTee::Tdx, &real_qe_report(), captured()),
            Ok(TcbStatus::UpToDate),
            "ISVSVN 4 against the one published level, ISVSVN 4"
        );
        // SGX's Quoting Enclave identity is `QE`: since SGX was removed
        // (2026-10-02) no TEE asks for it, and a document that says it is
        // still not the TD QE's.
        let mut sgx_qe = identity;
        sgx_qe.id = "QE".to_owned();
        assert!(
            appraise_qe_identity(&sgx_qe, IntelTee::Tdx, &real_qe_report(), captured()).is_err(),
            "an SGX QE identity is not the TD QE's"
        );
    }

    #[test]
    fn a_qe_that_is_not_intels_is_refused_by_identity() {
        let identity =
            verified_qe_identity(TDX_QE_IDENTITY, TDX_QE_CHAIN, captured()).expect("verifies");
        let mut report = real_qe_report();
        report[crate::qe_cert_data::REPORT_MRSIGNER] ^= 1;
        assert!(appraise_qe_identity(&identity, IntelTee::Tdx, &report, captured()).is_err());

        let mut report = real_qe_report();
        report[crate::qe_cert_data::REPORT_ISVPRODID] ^= 1;
        assert!(appraise_qe_identity(&identity, IntelTee::Tdx, &report, captured()).is_err());

        // The debug bit is under the mask: a debuggable QE is not Intel's.
        let mut report = real_qe_report();
        report[crate::qe_cert_data::REPORT_ATTRIBUTES] |= 0x02;
        assert!(appraise_qe_identity(&identity, IntelTee::Tdx, &report, captured()).is_err());
    }

    #[test]
    fn a_stale_qe_identity_claims_nothing() {
        let identity =
            verified_qe_identity(TDX_QE_IDENTITY, TDX_QE_CHAIN, captured()).expect("verifies");
        assert_eq!(
            appraise_qe_identity(&identity, IntelTee::Tdx, &real_qe_report(), at(2027, 1, 1)),
            Ok(TcbStatus::Unknown)
        );
    }

    /// The honest answer for the real quote, computed with Python before this
    /// code existed: its 2023 platform is below every level Intel publishes
    /// today, which Intel calls "not supported" and this calls `Unknown`.
    #[test]
    fn the_real_platform_is_below_every_published_tdx_level() {
        let info = verified_tcb_info(TDX_TCB_INFO, TDX_TCB_CHAIN, captured()).expect("verifies");
        let platform = PlatformTcb {
            sgx_components: [3, 3, 2, 2, 2, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0],
            pcesvn: 11,
        };
        check_tdx_module(&info, &real_td()).expect("an all-zero MRSIGNERSEAM is Intel's module");
        assert_eq!(
            select_tdx_tcb_status(&info, &platform, &real_td(), captured()),
            TcbStatus::Unknown
        );
    }

    /// The same document, at a platform on its newest and its second level.
    #[test]
    fn the_real_tdx_document_grades_platforms_on_both_axes() {
        let info = verified_tcb_info(TDX_TCB_INFO, TDX_TCB_CHAIN, captured()).expect("verifies");
        let newest = PlatformTcb {
            sgx_components: [9, 9, 2, 2, 4, 1, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0],
            pcesvn: 11,
        };
        let mut td = real_td();
        td.tee_tcb_svn = [5, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            select_tdx_tcb_status(&info, &newest, &td, captured()),
            TcbStatus::UpToDate
        );

        // The SGX axis is current, the TDX microcode one step behind.
        td.tee_tcb_svn[2] = 8;
        assert_eq!(
            select_tdx_tcb_status(&info, &newest, &td, captured()),
            TcbStatus::OutOfDate
        );

        // And stale is stale.
        td.tee_tcb_svn[2] = 9;
        assert_eq!(
            select_tdx_tcb_status(&info, &newest, &td, at(2027, 1, 1)),
            TcbStatus::Unknown
        );
    }

    /// With a module version, bytes 0 and 1 leave the level match and the
    /// module identity grades the module; the worse of the two wins.
    #[test]
    fn a_versioned_tdx_module_is_graded_by_its_own_identity() {
        let info = verified_tcb_info(TDX_TCB_INFO, TDX_TCB_CHAIN, captured()).expect("verifies");
        let newest = PlatformTcb {
            sgx_components: [9, 9, 2, 2, 4, 1, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0],
            pcesvn: 11,
        };
        let mut td = real_td();
        // TDX_03 publishes isvsvn 5 UpToDate and 3 OutOfDate.
        td.tee_tcb_svn = [5, 3, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        check_tdx_module(&info, &td).expect("TDX_03 exists and is signed by zero");
        assert_eq!(
            select_tdx_tcb_status(&info, &newest, &td, captured()),
            TcbStatus::UpToDate
        );

        td.tee_tcb_svn[0] = 4;
        assert_eq!(
            select_tdx_tcb_status(&info, &newest, &td, captured()),
            TcbStatus::OutOfDate,
            "a current platform with an out-of-date module is out of date"
        );

        td.tee_tcb_svn[1] = 0x7f;
        assert!(
            check_tdx_module(&info, &td).is_err(),
            "no identity for this version"
        );
        assert_eq!(
            select_tdx_tcb_status(&info, &newest, &td, captured()),
            TcbStatus::Unknown
        );
    }

    #[test]
    fn a_tdx_module_not_signed_by_intel_is_refused() {
        let info = verified_tcb_info(TDX_TCB_INFO, TDX_TCB_CHAIN, captured()).expect("verifies");
        let mut td = real_td();
        td.mr_signer_seam[0] = 1;
        assert!(check_tdx_module(&info, &td).is_err());
        let mut td = real_td();
        td.seam_attributes[7] = 0x80;
        assert!(check_tdx_module(&info, &td).is_err());
    }

    // ── A TD report 1.5: the TCB at launch and the TCB now ───────────────
    //
    // Intel's document for the Emerald Rapids family of the two genuine
    // version-5 quotes, served by Intel PCS on 2026-10-06
    // (`tests/fixtures/intel/v5/`, see its manifest).

    const EMR_TCB_INFO: &[u8] =
        include_bytes!("../tests/fixtures/intel/v5/tdx-tcb-info-90c06f000000.json");
    const EMR_TCB_CHAIN: &[u8] =
        include_bytes!("../tests/fixtures/intel/v5/tdx-tcb-info-90c06f000000.issuer-chain.pem");

    /// Inside every document of the 2026-10-06 capture: the instant the
    /// verifier's own tests pin it to.
    fn emr_captured() -> DateTime<Utc> {
        crate::intel_collateral::CapturedIntelCollateral::emr_v5_captured_at()
    }

    /// Sixteen TEE TCB SVNs, the first three given, the rest zero.
    fn tee_svn(first: [u8; 3]) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[..3].copy_from_slice(&first);
        out
    }

    /// A TD launched under `launch` and running under `current`, with the
    /// all-zero `MRSIGNERSEAM` and `SEAMATTRIBUTES` of Intel's modules.
    fn emr_td(launch: [u8; 3], current: Option<[u8; 3]>) -> TdTcb {
        TdTcb {
            tee_tcb_svn: tee_svn(launch),
            tee_tcb_svn2: current.map(tee_svn),
            mr_signer_seam: [0; 48],
            seam_attributes: [0; 8],
        }
    }

    /// Every case on Intel's real document, on the platform of the genuine
    /// version-5 quote (its PCK certificate's components and PCE SVN):
    /// `TDX_01` publishes module SVN 11 `UpToDate` and 6 `OutOfDate`, and the
    /// genuine quote's TD runs module 13 after being launched under 11.
    #[test]
    fn a_td_report_15_is_graded_on_its_launch_and_its_current_tcb() {
        let info = verified_tcb_info(EMR_TCB_INFO, EMR_TCB_CHAIN, emr_captured())
            .expect("Intel's own document verifies");
        let platform = PlatformTcb {
            sgx_components: [4, 4, 2, 2, 4, 1, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0],
            pcesvn: 13,
        };
        let verdict = |td: &TdTcb| select_tdx_tcb_status(&info, &platform, td, emr_captured());

        let genuine = emr_td([11, 1, 4], Some([13, 1, 4]));
        check_tdx_module(&info, &genuine).expect("TDX_01 exists and is signed by zero");
        assert_eq!(verdict(&genuine), TcbStatus::UpToDate);

        // Launched under an out-of-date module, running a current one:
        // Intel's QVL answers TD_RELAUNCH_ADVISED; refused here as OutOfDate.
        assert_eq!(
            verdict(&emr_td([6, 1, 4], Some([13, 1, 4]))),
            TcbStatus::OutOfDate
        );

        // The current TCB worse than the launch one: the worse wins, where
        // Intel's QVL would answer the launch verdict.
        assert_eq!(
            verdict(&emr_td([11, 1, 4], Some([6, 1, 4]))),
            TcbStatus::OutOfDate
        );

        // A current module version Intel publishes no identity for.
        let unpublished = emr_td([11, 1, 4], Some([13, 0x7f, 4]));
        assert!(
            check_tdx_module(&info, &unpublished).is_err(),
            "no TDX_7F identity"
        );
        assert_eq!(verdict(&unpublished), TcbStatus::Unknown);

        // Without TEE_TCB_SVN2 - a TD report 1.0 - the launch TCB alone, as
        // before version 5 was read.
        assert_eq!(verdict(&emr_td([6, 1, 4], None)), TcbStatus::OutOfDate);
        assert_eq!(verdict(&emr_td([11, 1, 4], None)), TcbStatus::UpToDate);
    }

    // ── Synthetic TDX documents, for the matching rule alone ─────────────
    //
    // Until 2026-10-02 these were SGX documents read by `select_tcb_status`.
    // SGX was removed; the rule they hold - first level at or below the
    // platform, PCE SVN included, stale or empty claims nothing, a wrong-length
    // list is skipped - is `select_level`'s, which TDX reads too. So they are
    // TDX documents now, every TDX component at zero and the TD's module
    // version 0, so that the platform (SGX-named) axis alone decides.

    /// Sixteen components, each at `svn`.
    fn components(svn: u8) -> String {
        (0..16)
            .map(|_| format!(r#"{{"svn":{svn},"category":"BIOS","type":"early"}}"#))
            .collect::<Vec<_>>()
            .join(",")
    }

    fn level(svn: u8, pcesvn: u16, status: &str) -> String {
        let sgx = components(svn);
        let tdx = components(0);
        format!(
            r#"{{"tcb":{{"sgxtcbcomponents":[{sgx}],"pcesvn":{pcesvn},"tdxtcbcomponents":[{tdx}]}},"tcbStatus":"{status}","tcbDate":"2026-01-01T00:00:00Z"}}"#
        )
    }

    fn tcb_info_with_id(id: &str, next_update: &str, levels: &[String]) -> String {
        format!(
            r#"{{"id":"{id}","version":3,"issueDate":"2026-01-01T00:00:00Z","nextUpdate":"{next_update}","fmspc":"00906ea10000","pceId":"0000","tcbType":0,"tcbEvaluationDataNumber":17,"tcbLevels":[{}]}}"#,
            levels.join(",")
        )
    }

    fn tcb_info_json(next_update: &str, levels: &[String]) -> String {
        tcb_info_with_id("TDX", next_update, levels)
    }

    fn parse(json: &str) -> TcbInfo {
        serde_json::from_str(json).expect("fixture parses")
    }

    fn platform(svn: u8, pcesvn: u16) -> PlatformTcb {
        PlatformTcb {
            sgx_components: [svn; 16],
            pcesvn,
        }
    }

    /// A TD whose module has major version 0 and every TDX SVN at zero: it
    /// meets every synthetic level's TDX axis, and no module identity is read.
    fn module_zero_td() -> TdTcb {
        TdTcb {
            tee_tcb_svn: [0; 16],
            tee_tcb_svn2: None,
            mr_signer_seam: [0; 48],
            seam_attributes: [0; 8],
        }
    }

    /// The rule the synthetic tests exercise: [`select_tdx_tcb_status`] for a
    /// module-0 TD, so only the platform axis and the PCE SVN decide.
    fn verdict(info: &TcbInfo, platform: &PlatformTcb) -> TcbStatus {
        select_tdx_tcb_status(info, platform, &module_zero_td(), captured())
    }

    /// An SGX document - `id` `SGX` - grades nothing, however high the
    /// platform: SGX was removed on 2026-10-02 and a TDX quote is never
    /// matched against another product's levels.
    #[test]
    fn an_sgx_document_does_not_grade_a_tdx_platform() {
        let sgx = parse(&tcb_info_with_id(
            "SGX",
            "2026-12-01T00:00:00Z",
            &[level(0, 0, "UpToDate")],
        ));
        assert_eq!(verdict(&sgx, &platform(255, u16::MAX)), TcbStatus::Unknown);
        // And the same levels under the TDX id do grade it: the id decided.
        let tdx = parse(&tcb_info_json("2026-12-01T00:00:00Z", &[level(0, 0, "UpToDate")]));
        assert_eq!(verdict(&tdx, &platform(255, u16::MAX)), TcbStatus::UpToDate);
    }

    #[test]
    fn only_intels_own_uptodate_string_produces_an_uptodate_verdict() {
        assert_eq!(map_intel_tcb_status("UpToDate"), TcbStatus::UpToDate);
        for foreign in [
            "uptodate",
            "UPTODATE",
            "UpToDateButActuallyNot",
            "TCB_NOT_SUPPORTED",
            "",
            "null",
        ] {
            assert_eq!(
                map_intel_tcb_status(foreign),
                TcbStatus::Unknown,
                "{foreign:?}"
            );
        }
    }

    #[test]
    fn each_documented_intel_status_maps_to_its_own_variant() {
        assert_eq!(
            map_intel_tcb_status("SWHardeningNeeded"),
            TcbStatus::SwHardeningNeeded
        );
        assert_eq!(
            map_intel_tcb_status("ConfigurationNeeded"),
            TcbStatus::ConfigurationNeeded
        );
        assert_eq!(
            map_intel_tcb_status("ConfigurationAndSWHardeningNeeded"),
            TcbStatus::ConfigurationAndSwHardeningNeeded
        );
        assert_eq!(map_intel_tcb_status("OutOfDate"), TcbStatus::OutOfDate);
        assert_eq!(
            map_intel_tcb_status("OutOfDateConfigurationNeeded"),
            TcbStatus::OutOfDate
        );
        assert_eq!(map_intel_tcb_status("Revoked"), TcbStatus::Revoked);
    }

    #[test]
    fn the_first_level_at_or_below_the_platform_is_the_verdict() {
        let info = parse(&tcb_info_json(
            "2026-12-01T00:00:00Z",
            &[
                level(9, 13, "UpToDate"),
                level(5, 11, "SWHardeningNeeded"),
                level(1, 5, "OutOfDate"),
            ],
        ));
        assert_eq!(
            verdict(&info, &platform(9, 13)),
            TcbStatus::UpToDate
        );
        assert_eq!(
            verdict(&info, &platform(5, 11)),
            TcbStatus::SwHardeningNeeded
        );
        assert_eq!(
            verdict(&info, &platform(1, 5)),
            TcbStatus::OutOfDate
        );
    }

    #[test]
    fn a_pcesvn_below_the_level_prevents_the_match() {
        let info = parse(&tcb_info_json(
            "2026-12-01T00:00:00Z",
            &[level(9, 13, "UpToDate"), level(9, 5, "OutOfDate")],
        ));
        assert_eq!(
            verdict(&info, &platform(9, 12)),
            TcbStatus::OutOfDate
        );
    }

    #[test]
    fn nothing_is_claimed_below_every_level_on_a_stale_or_empty_document() {
        let info = parse(&tcb_info_json(
            "2026-12-01T00:00:00Z",
            &[level(9, 13, "UpToDate")],
        ));
        assert_eq!(
            verdict(&info, &platform(0, 0)),
            TcbStatus::Unknown
        );
        let stale = parse(&tcb_info_json(
            "2026-08-01T00:00:00Z",
            &[level(0, 0, "UpToDate")],
        ));
        assert_eq!(
            verdict(&stale, &platform(9, 13)),
            TcbStatus::Unknown
        );
        let unreadable = parse(&tcb_info_json("soon", &[level(0, 0, "UpToDate")]));
        assert_eq!(
            verdict(&unreadable, &platform(9, 13)),
            TcbStatus::Unknown
        );
        let empty = parse(&tcb_info_json("2026-12-01T00:00:00Z", &[]));
        assert_eq!(
            verdict(&empty, &platform(9, 13)),
            TcbStatus::Unknown
        );
    }

    #[test]
    fn a_level_whose_component_list_is_the_wrong_length_is_skipped_not_matched() {
        let short = format!(
            r#"{{"tcb":{{"sgxtcbcomponents":[{{"svn":0}},{{"svn":0}}],"pcesvn":0,"tdxtcbcomponents":[{}]}},"tcbStatus":"UpToDate"}}"#,
            components(0)
        );
        let info = parse(&tcb_info_json(
            "2026-12-01T00:00:00Z",
            &[short, level(1, 1, "OutOfDate")],
        ));
        assert_eq!(
            verdict(&info, &platform(9, 13)),
            TcbStatus::OutOfDate
        );
    }

    #[test]
    fn statuses_converge_to_the_worse() {
        use TcbStatus::{
            ConfigurationAndSwHardeningNeeded, ConfigurationNeeded, OutOfDate, Revoked,
            SwHardeningNeeded, Unknown, UpToDate,
        };
        assert_eq!(converge(UpToDate, OutOfDate), OutOfDate);
        assert_eq!(converge(OutOfDate, UpToDate), OutOfDate);
        assert_eq!(converge(Revoked, UpToDate), Revoked);
        assert_eq!(converge(UpToDate, Unknown), Unknown);
        assert_eq!(converge(Unknown, Revoked), Revoked);
        assert_eq!(
            converge(SwHardeningNeeded, ConfigurationNeeded),
            ConfigurationAndSwHardeningNeeded
        );
        assert_eq!(converge(UpToDate, UpToDate), UpToDate);
    }

    #[test]
    fn masks_are_applied_byte_for_byte_and_lengths_must_agree() {
        assert!(masked_equal(&[0x15, 0], "FB00", "1100"));
        assert!(!masked_equal(&[0x17, 0], "FB00", "1100"));
        assert!(
            !masked_equal(&[0x15], "FB00", "1100"),
            "length mismatch is a mismatch"
        );
        assert!(!masked_equal(&[0x15, 0], "zz00", "1100"));
    }

    #[test]
    fn the_signed_slice_is_the_served_object_byte_for_byte() {
        let body = br#"{"tcbInfo":{"fmspc":"00906ea10000","note":"a } inside a string","tcbLevels":[{"tcb":{}}]},"signature":"ab"}"#;
        let raw = raw_object(body, "tcbInfo").expect("the object is found");
        assert_eq!(
            std::str::from_utf8(raw).expect("utf-8"),
            r#"{"fmspc":"00906ea10000","note":"a } inside a string","tcbLevels":[{"tcb":{}}]}"#
        );
        assert!(raw_object(br#"{"signature":"ab"}"#, "tcbInfo").is_none());
        assert!(raw_object(br#"{"tcbInfo":"not an object"}"#, "tcbInfo").is_none());
    }

    #[test]
    fn a_tcb_document_whose_issuer_chain_misses_the_pinned_root_is_refused() {
        const FORGED: &[u8] = include_bytes!("../tests/fixtures/forged/wrong-signer-chain.pem");
        let body = format!(
            r#"{{"tcbInfo":{},"signature":"{}"}}"#,
            tcb_info_json("2026-12-01T00:00:00Z", &[level(0, 0, "UpToDate")]),
            "ab".repeat(64)
        );
        let err = verified_tcb_info(body.as_bytes(), FORGED, captured())
            .expect_err("an unpinned chain must not yield a document");
        assert!(matches!(err, TcbInfoError::IssuerChain(_)), "got {err}");

        // Intel's real signature, over Intel's real document, under a chain
        // that is not Intel's: still refused, on the chain.
        let err = verified_tcb_info(TDX_TCB_INFO, FORGED, captured()).expect_err("refused");
        assert!(matches!(err, TcbInfoError::IssuerChain(_)), "got {err}");
    }

    /// A real Intel chain to the pinned root, whose leaf is a genuine Intel CA
    /// but not the TCB Signing certificate, must not sign a TCB document.
    ///
    /// The PCK Platform CA chain is the one PCS serves with its CRL. Before
    /// the pin it validated, its key was taken, and only the signature check
    /// failed - a check the holder of a key under that CA would pass.
    #[test]
    fn a_genuine_intel_chain_whose_leaf_is_not_the_tcb_signer_is_refused() {
        const PLATFORM_CA_CHAIN: &[u8] =
            include_bytes!("../tests/fixtures/intel/pcs/pck-platform-ca.crl.issuer-chain.pem");
        crate::chain::verify_path(
            PLATFORM_CA_CHAIN,
            PLATFORM_CA_CHAIN,
            crate::anchors::intel(),
            captured(),
        )
        .expect("the PCK Platform CA chain is Intel's and validates to the pinned root");

        let err = verified_tcb_info(TDX_TCB_INFO, PLATFORM_CA_CHAIN, captured())
            .expect_err("only the TCB Signing key signs a TCB document");
        assert!(matches!(err, TcbInfoError::NotTcbSigner(_)), "got {err}");
        let err = verified_qe_identity(TDX_QE_IDENTITY, PLATFORM_CA_CHAIN, captured())
            .expect_err("nor a QE identity");
        assert!(matches!(err, TcbInfoError::NotTcbSigner(_)), "got {err}");
    }

    #[test]
    fn a_tcb_document_with_no_signature_is_refused_before_any_chain_work() {
        let body = format!(
            r#"{{"tcbInfo":{}}}"#,
            tcb_info_json("2026-12-01T00:00:00Z", &[level(0, 0, "UpToDate")])
        );
        let err = verified_tcb_info(body.as_bytes(), &[], captured()).expect_err("unsigned");
        assert!(matches!(err, TcbInfoError::NoSignature));
    }
}
