//! What a PCK certificate says about its platform: the Intel SGX extensions.
//!
//! # Why this module exists
//!
//! An Intel TCB verdict is looked up by FMSPC and matched against the SVNs the
//! platform's PCK certificate was issued for. This service used to get both
//! from the `SGX-FMSPC` and `SGX-TCBm` headers of a `GET /pckcert` response -
//! a request that needs the platform's encrypted PPID, that nothing in
//! production ever sent, and that the documentation of this repository said
//! needed a subscription key nobody had registered. So no Intel attestation
//! ever reached a TCB verdict.
//!
//! None of that is needed. The PCK certificate is **in the quote** (see
//! [`crate::qe_cert_data`]), and Intel writes the FMSPC, the PCEID, the sixteen
//! SGX TCB component SVNs and the PCESVN into that certificate, under the
//! extension `1.2.840.113741.1.13.1`. Reading them from the certificate is what
//! Intel's own verification library and Google's `go-tdx-guest` both do.
//!
//! # Trust
//!
//! These values are only as good as the certificate. The caller must have
//! validated the leaf to the pinned Intel root with [`crate::chain::verify_path`]
//! before calling [`from_leaf`]; after that, the extension is Intel's statement
//! and not the quote author's.
//!
//! # The layout this module reads
//!
//! From Intel's *SGX PCK Certificate and CRL Profile*, and checked on
//! 2026-09-23 against the PCK certificate inside a production TDX quote
//! (`tests/fixtures/intel/pcs/`), decoded independently with Python:
//!
//! ```text
//! SGXExtensions ::= SEQUENCE OF SEQUENCE { OID, value }
//!   .1   PPID         OCTET STRING (16)
//!   .2   TCB          SEQUENCE OF SEQUENCE { OID, value }
//!          .2.1 … .2.16   SGX TCB component SVN   INTEGER
//!          .2.17          PCESVN                  INTEGER
//!          .2.18          CPUSVN                  OCTET STRING (16)
//!   .3   PCE-ID       OCTET STRING (2)
//!   .4   FMSPC        OCTET STRING (6)
//!   .5   SGX Type     ENUMERATED
//!   .6   PlatformInstanceID, .7 Configuration   (Platform CA only; not read)
//! ```
//!
//! The DER walk is hand-written, forty lines, because the extension is a
//! private Intel structure `x509-cert` has no type for, and a derive would need
//! `der` as a direct dependency for one read.

use occam_shared::AttestationError;
use uuid::Uuid;
use x509_cert::der::asn1::ObjectIdentifier;
use x509_cert::der::Encode;

use crate::intel_tcb::PlatformTcb;

/// `1.2.840.113741.1.13.1`, the Intel SGX extensions.
const OID_SGX_EXTENSIONS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113741.1.13.1");

/// The content bytes of that OID, which every sub-OID extends by one or two
/// arcs. Compared as bytes rather than parsed, so that the only OID decoder in
/// this module is `x509-cert`'s.
const SGX_OID_PREFIX: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF8, 0x4D, 0x01, 0x0D, 0x01];

/// Sub-arcs under `SGX_OID_PREFIX`.
const ARC_TCB: u8 = 2;
const ARC_PCEID: u8 = 3;
const ARC_FMSPC: u8 = 4;
/// Under `.2`: arcs 1-16 are the component SVNs, 17 is the PCESVN.
const ARC_TCB_PCESVN: u8 = 17;

const TAG_INTEGER: u8 = 0x02;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;

/// The certificate authority that issued a PCK, which names the CRL to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PckCa {
    /// `Intel SGX PCK Platform CA` - multi-package and most server platforms.
    Platform,
    /// `Intel SGX PCK Processor CA`.
    Processor,
}

impl PckCa {
    /// The `ca=` parameter of `GET /sgx/certification/v4/pckcrl`.
    #[must_use]
    pub const fn crl_query(self) -> &'static str {
        match self {
            Self::Platform => "platform",
            Self::Processor => "processor",
        }
    }
}

/// The platform facts Intel wrote into a PCK certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PckExtensions {
    /// Platform family. Keys `/tcb?fmspc=`.
    pub fmspc: [u8; 6],
    /// PCE identifier. Must equal the `pceId` of the TCB info it is matched to.
    pub pceid: [u8; 2],
    /// The sixteen SGX TCB component SVNs and the PCESVN the certificate was
    /// issued for - the platform side of Intel's level-matching rule.
    pub tcb: PlatformTcb,
    /// Which CA issued the certificate.
    pub ca: PckCa,
}

impl PckExtensions {
    /// The FMSPC as Intel PCS spells it in a URL, lowercase hex.
    #[must_use]
    pub fn fmspc_hex(&self) -> String {
        use std::fmt::Write as _;
        self.fmspc
            .iter()
            .fold(String::with_capacity(12), |mut s, b| {
                let _ = write!(s, "{b:02x}");
                s
            })
    }
}

/// Read the SGX extensions of a PCK leaf certificate, PEM or DER.
///
/// # Errors
///
/// [`AttestationError::QuoteVerificationFailed`] when the certificate does not
/// parse, carries no SGX extension, lacks any of FMSPC, PCE-ID, the sixteen
/// component SVNs or the PCESVN, or was issued by neither PCK CA. Every one of
/// those is a certificate Intel did not issue as a PCK, and none of them has a
/// fallback: a guessed FMSPC would fetch another platform's verdict.
pub fn from_leaf(leaf: &[u8]) -> Result<PckExtensions, AttestationError> {
    let cert = crate::chain::all_certs(leaf)
        .into_iter()
        .next()
        .ok_or_else(|| fail("the PCK certificate does not parse"))?;

    let ca = issuing_ca(&cert)?;

    let ext = cert
        .tbs_certificate
        .extensions
        .as_ref()
        .and_then(|exts| exts.iter().find(|e| e.extn_id == OID_SGX_EXTENSIONS))
        .ok_or_else(|| fail("the PCK certificate carries no Intel SGX extension"))?;

    let mut outer = Der::new(ext.extn_value.as_bytes());
    let body = outer
        .expect(TAG_SEQUENCE)
        .ok_or_else(|| fail("the Intel SGX extension is not a SEQUENCE"))?;

    let mut fmspc = None;
    let mut pceid = None;
    let mut tcb = None;

    let mut entries = Der::new(body);
    while !entries.is_empty() {
        let (arc, tag, value) = entry(&mut entries, &[])
            .ok_or_else(|| fail("the Intel SGX extension has a malformed entry"))?;
        match (arc.as_slice(), tag) {
            ([a], TAG_OCTET_STRING) if *a == ARC_FMSPC => {
                fmspc = Some(<[u8; 6]>::try_from(value).map_err(|_| fail("FMSPC is not 6 bytes"))?);
            }
            ([a], TAG_OCTET_STRING) if *a == ARC_PCEID => {
                pceid =
                    Some(<[u8; 2]>::try_from(value).map_err(|_| fail("PCE-ID is not 2 bytes"))?);
            }
            ([a], TAG_SEQUENCE) if *a == ARC_TCB => tcb = Some(read_tcb(value)?),
            // PPID, SGX Type, PlatformInstanceID, Configuration: not needed
            // for a verdict, and the PPID in particular is not ours to keep.
            _ => {}
        }
    }

    Ok(PckExtensions {
        fmspc: fmspc.ok_or_else(|| fail("the PCK certificate carries no FMSPC"))?,
        pceid: pceid.ok_or_else(|| fail("the PCK certificate carries no PCE-ID"))?,
        tcb: tcb.ok_or_else(|| fail("the PCK certificate carries no TCB"))?,
        ca,
    })
}

/// The `.2` TCB sequence: sixteen component SVNs and a PCESVN, all required.
fn read_tcb(body: &[u8]) -> Result<PlatformTcb, AttestationError> {
    let mut components: [Option<u8>; 16] = [None; 16];
    let mut pcesvn = None;

    let mut entries = Der::new(body);
    while !entries.is_empty() {
        let (arc, tag, value) = entry(&mut entries, &[ARC_TCB])
            .ok_or_else(|| fail("the PCK TCB sequence has a malformed entry"))?;
        match (arc.as_slice(), tag) {
            ([n], TAG_INTEGER) if (1..=16).contains(n) => {
                let svn = unsigned(value)
                    .and_then(|v| u8::try_from(v).ok())
                    .ok_or_else(|| fail("a PCK TCB component SVN is not a byte"))?;
                components[usize::from(*n - 1)] = Some(svn);
            }
            ([n], TAG_INTEGER) if *n == ARC_TCB_PCESVN => {
                pcesvn = Some(
                    unsigned(value)
                        .and_then(|v| u16::try_from(v).ok())
                        .ok_or_else(|| fail("the PCK PCESVN is not a 16-bit value"))?,
                );
            }
            // .2.18 is the raw CPUSVN. Intel's matching rule compares the
            // sixteen component SVNs, not these bytes, so it is not read.
            _ => {}
        }
    }

    let mut sgx_components = [0u8; 16];
    for (slot, found) in sgx_components.iter_mut().zip(components) {
        *slot = found.ok_or_else(|| fail("the PCK TCB lacks one of its sixteen components"))?;
    }
    Ok(PlatformTcb {
        sgx_components,
        pcesvn: pcesvn.ok_or_else(|| fail("the PCK TCB carries no PCESVN"))?,
    })
}

/// Which PCK CA issued `cert`, from the issuer DN.
///
/// Compared on the DER of the name rather than on a rendering of it, so the
/// answer does not depend on how a string type is displayed.
fn issuing_ca(cert: &x509_cert::Certificate) -> Result<PckCa, AttestationError> {
    let issuer = cert
        .tbs_certificate
        .issuer
        .to_der()
        .map_err(|_| fail("the PCK issuer name does not re-encode"))?;
    if crate::chain::contains_subslice(&issuer, b"Intel SGX PCK Platform CA") {
        Ok(PckCa::Platform)
    } else if crate::chain::contains_subslice(&issuer, b"Intel SGX PCK Processor CA") {
        Ok(PckCa::Processor)
    } else {
        Err(fail(
            "the PCK certificate was issued by neither Intel PCK CA",
        ))
    }
}

/// One `SEQUENCE { OID, value }` entry whose OID extends the SGX prefix by
/// `parent` and then some arcs. Returns those remaining arcs, the value's tag
/// and the value's content.
///
/// An entry whose OID is not under the prefix yields no arcs rather than an
/// error, so an Intel addition this code does not know is skipped, not fatal.
fn entry<'a>(entries: &mut Der<'a>, parent: &[u8]) -> Option<(Vec<u8>, u8, &'a [u8])> {
    let item = entries.expect(TAG_SEQUENCE)?;
    let mut fields = Der::new(item);
    let oid = fields.expect(TAG_OID)?;
    let (tag, value) = fields.read_tlv()?;
    let arcs = oid
        .strip_prefix(SGX_OID_PREFIX)
        .and_then(|rest| rest.strip_prefix(parent))
        .map(<[u8]>::to_vec)
        .unwrap_or_default();
    Some((arcs, tag, value))
}

/// A DER INTEGER's content as an unsigned value, refusing a negative one.
fn unsigned(content: &[u8]) -> Option<u32> {
    let (&first, _) = content.split_first()?;
    if first & 0x80 != 0 {
        return None;
    }
    let significant = content.strip_prefix(&[0]).unwrap_or(content);
    if significant.len() > 4 {
        return None;
    }
    Some(
        significant
            .iter()
            .fold(0u32, |acc, &b| (acc << 8) | u32::from(b)),
    )
}

/// A forward-only reader over concatenated DER TLVs.
struct Der<'a> {
    rest: &'a [u8],
}

impl<'a> Der<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    const fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// The next TLV as `(tag, content)`, or `None` when the bytes are not DER.
    fn read_tlv(&mut self) -> Option<(u8, &'a [u8])> {
        let (&tag, after_tag) = self.rest.split_first()?;
        let (&first, mut after_len) = after_tag.split_first()?;
        let len = if first < 0x80 {
            usize::from(first)
        } else {
            let n = usize::from(first & 0x7f);
            if n == 0 || n > 4 || after_len.len() < n {
                return None;
            }
            let (len_bytes, rest) = after_len.split_at(n);
            after_len = rest;
            len_bytes
                .iter()
                .fold(0usize, |acc, &b| (acc << 8) | usize::from(b))
        };
        if after_len.len() < len {
            return None;
        }
        let (content, rest) = after_len.split_at(len);
        self.rest = rest;
        Some((tag, content))
    }

    /// The next TLV's content, when its tag is `tag`.
    fn expect(&mut self, tag: u8) -> Option<&'a [u8]> {
        match self.read_tlv()? {
            (t, content) if t == tag => Some(content),
            _ => None,
        }
    }
}

fn fail(reason: &str) -> AttestationError {
    AttestationError::QuoteVerificationFailed {
        enclave_id: Uuid::nil(),
        reason: reason.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The production TDX quote from `go-tdx-guest`; see the manifest beside it.
    const QUOTE: &[u8] = include_bytes!("../tests/fixtures/intel/pcs/tdx-quote-v4-spr-e4.dat");

    fn real_pck_leaf() -> Vec<u8> {
        let sig = &QUOTE[48 + 584..];
        crate::qe_cert_data::parse_signature_section(sig, crate::qe_cert_data::Layout::V4)
            .expect("the real quote's signature section parses")
            .pck
            .leaf
    }

    /// The values in the manifest were decoded from this certificate with
    /// Python's `cryptography` and a separate DER walk, before this module
    /// existed. A test that read them back through this module's own constants
    /// could not tell a wrong offset from a right one.
    #[test]
    fn a_real_pck_certificate_yields_the_values_python_read_from_it() {
        let ext = from_leaf(&real_pck_leaf()).expect("a real PCK carries its SGX extensions");
        assert_eq!(ext.fmspc_hex(), "50806f000000");
        assert_eq!(ext.pceid, [0, 0]);
        assert_eq!(
            ext.tcb.sgx_components,
            [3, 3, 2, 2, 2, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(ext.tcb.pcesvn, 11);
        assert_eq!(ext.ca, PckCa::Platform);
    }

    /// The PCK of a Xeon 6527P, issued by Intel the morning its
    /// quote was taken. Values from the manifest beside the quote, read with
    /// Python before any Rust test used them.
    #[test]
    fn a_xeon_6527p_pck_certificate_yields_the_values_python_read_from_it() {
        const GNR_QUOTE: &[u8] =
            include_bytes!("../tests/fixtures/intel/live/tdx-quote-v4-gnr-6527p.dat");
        let sig = &GNR_QUOTE[48 + 584..];
        let leaf =
            crate::qe_cert_data::parse_signature_section(sig, crate::qe_cert_data::Layout::V4)
                .expect("the Granite Rapids quote's signature section parses")
                .pck
                .leaf;
        let ext = from_leaf(&leaf).expect("a real PCK carries its SGX extensions");
        assert_eq!(ext.fmspc_hex(), "70a06d070000");
        assert_eq!(ext.pceid, [0, 0]);
        assert_eq!(
            ext.tcb.sgx_components,
            [8, 8, 2, 2, 7, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(ext.tcb.pcesvn, 13);
        assert_eq!(ext.ca, PckCa::Platform);
    }

    /// The self-signed test hierarchy wears Intel-shaped DNs and no SGX
    /// extension. It must not yield a platform.
    #[test]
    fn a_certificate_without_the_sgx_extension_yields_nothing() {
        const TEST_LEAF: &[u8] = include_bytes!("../tests/fixtures/intel/leaf.pem");
        assert!(from_leaf(TEST_LEAF).is_err());
        assert!(from_leaf(&[]).is_err());
    }

    #[test]
    fn der_integers_are_read_unsigned_and_bounded() {
        assert_eq!(unsigned(&[0x0b]), Some(11));
        assert_eq!(
            unsigned(&[0x00, 0x80]),
            Some(128),
            "a leading zero keeps 128 positive"
        );
        assert_eq!(unsigned(&[0x80]), None, "0x80 alone is -128 in DER");
        assert_eq!(unsigned(&[]), None);
        assert_eq!(unsigned(&[0x01, 0, 0, 0, 0]), None);
    }

    #[test]
    fn a_length_running_past_the_end_is_not_der() {
        assert!(Der::new(&[0x30, 0x05, 0x00]).read_tlv().is_none());
        assert!(Der::new(&[0x30, 0x82, 0x01]).read_tlv().is_none());
        assert!(Der::new(&[0x30]).read_tlv().is_none());
    }
}
