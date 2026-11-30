//! A reference integrity manifest (RIM): NVIDIA's signed reference values of
//! a driver or a VBIOS, read and verified (B300-22, route B).
//!
//! ## Where it comes from
//!
//! A port of libnvat 2.0.0 (attestation-sdk `11b2bfeb`,
//! `nv-attestation-sdk-cpp/`): the RIM service's answer
//! (`NvRemoteRimStoreImpl::get_rim`, `src/rim.cpp:484-549`), the certificates
//! of its signature (`get_cert_chain`, :98-159, to `RIM_ROOT_CERT` of
//! `src/internal/certs.h:22-35`, pinned in [`crate::anchors`]), its version
//! (`get_version`, :161-202), its signature (`verify_signature`, :204-250,
//! which hands the document to xmlsec), its reference values
//! (`get_measurements`, :310-404) and its opaque records
//! (`get_opaque_records`, :688-760), the manufacturer the driver RIM must
//! name (`get_manufacturer_id`, :406-454, required by `set_driver_rim_claims`,
//! `src/gpu/verify.cpp:233-237`).
//!
//! ## Choices of this crate, fail-closed
//!
//! - **No XSD.** libnvat validates against NVIDIA's schema with libxml2;
//!   this crate checks a closed structure instead ([`appraise_rim`]): the
//!   root `SoftwareIdentity`, one `Meta`, one `Payload`, the measurement
//!   resources under it, and one enveloped `ds:Signature` as the root's last
//!   child, whose `SignedInfo`, `Reference`, `Transforms`, `KeyInfo` and
//!   `X509Data` carry exactly what NVIDIA's RIMs carry and nothing else:
//!   C14N 1.1, ecdsa-sha384, the enveloped-signature transform then C14N 1.1,
//!   sha384, `URI=""`. A RIM NVIDIA signed with another algorithm is
//!   refused until one is seen.
//! - **What is read is what was signed.** The version, the reference values
//!   and the opaque records are read out of the canonical bytes whose
//!   SHA-384 matched the signed digest, parsed again, never out of the tree
//!   the signature was checked on: nothing outside the signed bytes (the
//!   `KeyInfo` is not signed) can be read as a reference value.
//! - **Attributes are read in no namespace** where libxml2's `xmlGetProp`
//!   reads the first attribute of that local name in any namespace, and the
//!   numbers as decimal digits only where `std::stoi` reads a prefix.
//! - **The chain's windows are read at the caller's time**, an expired
//!   chain told apart from one that does not verify ([`ChainVerdict`]), as
//!   libnvat's claims tell them apart (`src/nv_x509.cpp:483-488`).

use std::collections::BTreeMap;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use p384::ecdsa::signature::Verifier as _;
use p384::ecdsa::Signature;
use roxmltree::{Document, Node};
use sha2::{Digest, Sha384};
use x509_cert::der::{Decode, Encode};
use x509_cert::Certificate;

use crate::c14n::{self, C14nRefusal, C14N11};
use crate::chain::{p384_key, path_verdict, ChainVerdict};

/// XML-Signature's namespace (`RimDocument::XML_DSIG_NAMESPACE_URI`,
/// `include/nv_attestation/rim.h:184`).
pub const DS_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
/// SWID's namespace (`ISO_19770_SCHEMA_NAMESPACE_URI`, `rim.h:185`).
pub const ISO_NS: &str = "http://standards.iso.org/iso/19770/-2/2015/schema.xsd";
/// The namespace of the `HashN` attributes (`XML_ENC_SHA384_NAMESPACE_URI`, `rim.h:186`).
pub const SHA384_NS: &str = "http://www.w3.org/2001/04/xmlenc#sha384";
/// TCG's RIM information model (`TCG_RIM_NAMESPACE_URI`, `rim.h:187`).
pub const TCG_RIM_NS: &str = "https://trustedcomputinggroup.org/resource/tcg-reference-integrity-manifest-rim-information-model/";
/// NVIDIA's opaque data records (`NS3_OPAQUE_DATA_URI`, `rim.h:188`).
pub const OPAQUE_NS: &str = "https://docs.nvidia.com/attestation/specs/latest/opaque-data.html";
/// The first index of an opaque data record (`OPAQUE_DATA_RIM_INDEX_BASE`, `rim.h:161`).
pub const OPAQUE_INDEX_BASE: u32 = 0x1000;
/// The enveloped-signature transform.
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
/// ECDSA over SHA-384 (RFC 4051 section 2.3.6).
const ECDSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";
/// SHA-384 (RFC 4051 section 2.1.3).
const DIGEST_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#sha384";
/// The most certificates a RIM's `X509Data` may carry: NVIDIA's carry 4.
pub const MAX_CERTIFICATES: usize = 8;
/// The most alternatives a reference value may offer: NVIDIA's offer 1 or 2.
pub const MAX_ALTERNATIVES: u32 = 16;
/// The largest RIM read: NVIDIA's are about 21 KB.
pub const MAX_RIM_BYTES: usize = 256 * 1024;

/// Why a RIM cannot be read as one: what `gpu_tcb` calls a RIM that does not
/// follow NVIDIA's schema. The texts are this crate's, never the RIM's.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RimRefusal {
    /// The RIM service's JSON is not what libnvat reads (`src/rim.cpp:509-528`).
    #[error("the RIM service's answer is not readable: {0}")]
    ServiceAnswer(&'static str),
    /// The XML is refused by the canonicalisation's subset.
    #[error("the RIM is not readable XML: {0}")]
    Xml(C14nRefusal),
    /// The XML does not have the structure of NVIDIA's RIMs.
    #[error("the RIM does not follow NVIDIA's RIM structure: {0}")]
    Schema(&'static str),
}

impl From<C14nRefusal> for RimRefusal {
    fn from(e: C14nRefusal) -> Self {
        Self::Xml(e)
    }
}

/// One reference value: its index, its size, its alternatives (libnvat's
/// `Measurement`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RimMeasurement {
    /// The measurement's index, the report's block index minus one.
    pub index: u32,
    /// The size the RIM declares.
    pub size: u32,
    /// The values any one of which the measurement may equal.
    pub alternatives: Vec<Vec<u8>>,
}

/// One opaque data record (libnvat's `OpaqueRimRecord`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpaqueRimRecord {
    /// The opaque data type it constrains: its index minus [`OPAQUE_INDEX_BASE`].
    pub type_id: u16,
    /// The smallest value the report may carry.
    pub min_svn: u64,
    /// Its name.
    pub name: String,
    /// Whether NVIDIA's verifier puts it in its claims.
    pub include_in_result: bool,
}

/// What a RIM says, read from its signed bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RimContent {
    /// `Meta@colloquialVersion`: the driver's or VBIOS's version.
    pub version: String,
    /// `Meta@ns1:FirmwareManufacturerId`, which libnvat requires of a driver RIM.
    pub manufacturer_id: Option<String>,
    /// The active reference values, by index.
    pub measurements: BTreeMap<u32, RimMeasurement>,
    /// The active opaque data records.
    pub opaque_records: Vec<OpaqueRimRecord>,
}

/// A RIM appraised at a time: its chain, its signature, and what it says
/// when its signature holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RimAppraisal {
    /// The certificates of its `KeyInfo` to the pinned root.
    pub chain: ChainVerdict,
    /// Those certificates' DER, leaf first, the pinned root last: whose OCSP
    /// status route B asks. Empty when the chain does not verify.
    pub chain_der: Vec<Vec<u8>>,
    /// Whether the reference digest and the ECDSA signature over `SignedInfo`
    /// both hold under the leaf's key.
    pub signature: bool,
    /// What the RIM says, read from the signed bytes; `None` when the
    /// signature does not hold.
    pub content: Option<RimContent>,
    /// The earliest `notAfter` of the chain, root included, seconds since
    /// 1970: how long a cache may keep it.
    pub expires_at_unix: u64,
}

/// The RIM a RIM service answer carries.
///
/// As libnvat reads it (`src/rim.cpp:509-549`): a JSON object whose `id` is the one asked for
/// (:519-522) and whose `rim` is the document in standard base64 (:534-549).
///
/// # Errors
///
/// [`RimRefusal::ServiceAnswer`].
pub fn from_service_json(expected_id: &str, body: &[u8]) -> Result<String, RimRefusal> {
    let doc: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| RimRefusal::ServiceAnswer("not JSON"))?;
    if doc.get("id").and_then(serde_json::Value::as_str) != Some(expected_id) {
        return Err(RimRefusal::ServiceAnswer("it names another RIM"));
    }
    let rim = doc.get("rim").and_then(serde_json::Value::as_str).ok_or(RimRefusal::ServiceAnswer("no rim"))?;
    let bytes = STANDARD.decode(rim).map_err(|_| RimRefusal::ServiceAnswer("rim is not base64"))?;
    if bytes.len() > MAX_RIM_BYTES {
        return Err(RimRefusal::ServiceAnswer("rim is too large"));
    }
    String::from_utf8(bytes).map_err(|_| RimRefusal::ServiceAnswer("rim is not UTF-8"))
}

/// The element children of `node`, refusing any text but white space
/// between them.
fn elements<'a, 'i>(node: Node<'a, 'i>, what: &'static str) -> Result<Vec<Node<'a, 'i>>, RimRefusal> {
    let mut out = Vec::new();
    for child in node.children() {
        if child.is_element() {
            out.push(child);
        } else if child.is_text() && !child.text().unwrap_or("").trim().is_empty() {
            return Err(RimRefusal::Schema(what));
        }
    }
    Ok(out)
}

/// `node` is the element `(ns, name)`.
fn is(node: Node<'_, '_>, ns: &str, name: &str) -> bool {
    node.tag_name().namespace() == Some(ns) && node.tag_name().name() == name
}

/// `node` is `(DS_NS, name)` with the one attribute `Algorithm` = `algorithm`
/// and no element child.
fn algorithm(node: Node<'_, '_>, name: &str, algorithm: &str, what: &'static str) -> Result<(), RimRefusal> {
    let attributes: Vec<_> = node.attributes().collect();
    let only_algorithm = attributes.len() == 1
        && attributes[0].namespace().is_none()
        && attributes[0].name() == "Algorithm"
        && attributes[0].value() == algorithm;
    if !is(node, DS_NS, name) || !only_algorithm || !elements(node, what)?.is_empty() {
        return Err(RimRefusal::Schema(what));
    }
    Ok(())
}

/// The base64 text of a leaf element, white space removed, decoded.
fn base64_text(node: Node<'_, '_>, what: &'static str) -> Result<Vec<u8>, RimRefusal> {
    if node.attributes().next().is_some() || node.children().any(|c| c.is_element()) {
        return Err(RimRefusal::Schema(what));
    }
    let text: String = node.text().unwrap_or("").chars().filter(|c| !c.is_ascii_whitespace()).collect();
    STANDARD.decode(text).map_err(|_| RimRefusal::Schema(what))
}

/// The pieces of a RIM's signature, read from its closed structure.
struct SignatureParts<'a, 'i> {
    signature: Node<'a, 'i>,
    signed_info: Node<'a, 'i>,
    digest: Vec<u8>,
    value: Vec<u8>,
    certificates: Vec<Certificate>,
}

/// The enveloped signature, the root's last element child, and nothing else
/// of XML-Signature in the document.
fn signature_parts<'a, 'i>(doc: &'a Document<'i>) -> Result<SignatureParts<'a, 'i>, RimRefusal> {
    let root = doc.root_element();
    if !is(root, ISO_NS, "SoftwareIdentity") {
        return Err(RimRefusal::Schema("the root is not a SoftwareIdentity"));
    }
    let signatures = doc.descendants().filter(|n| n.is_element() && is(*n, DS_NS, "Signature")).count();
    let children = elements(root, "text in SoftwareIdentity")?;
    let signature = *children.last().ok_or(RimRefusal::Schema("an empty SoftwareIdentity"))?;
    if signatures != 1 || !is(signature, DS_NS, "Signature") || signature.attributes().next().is_some() {
        return Err(RimRefusal::Schema("not one enveloped signature, the root's last child"));
    }
    let parts = elements(signature, "text in Signature")?;
    let [signed_info, value, key_info] = parts[..] else {
        return Err(RimRefusal::Schema("a Signature is SignedInfo, SignatureValue, KeyInfo"));
    };
    if !is(signed_info, DS_NS, "SignedInfo") || !is(value, DS_NS, "SignatureValue") || !is(key_info, DS_NS, "KeyInfo") {
        return Err(RimRefusal::Schema("a Signature is SignedInfo, SignatureValue, KeyInfo"));
    }
    if signed_info.attributes().next().is_some() || key_info.attributes().next().is_some() {
        return Err(RimRefusal::Schema("an attribute on SignedInfo or KeyInfo"));
    }
    let si = elements(signed_info, "text in SignedInfo")?;
    let [c14n_method, sig_method, reference] = si[..] else {
        return Err(RimRefusal::Schema("SignedInfo is two methods and one Reference"));
    };
    algorithm(c14n_method, "CanonicalizationMethod", C14N11, "the canonicalization is not C14N 1.1")?;
    algorithm(sig_method, "SignatureMethod", ECDSA_SHA384, "the signature is not ecdsa-sha384")?;
    let uri_only = reference.attributes().count() == 1
        && reference.attribute("URI") == Some("")
        && reference.attributes().all(|a| a.namespace().is_none());
    if !is(reference, DS_NS, "Reference") || !uri_only {
        return Err(RimRefusal::Schema("the Reference is not to the whole document"));
    }
    let r = elements(reference, "text in Reference")?;
    let [transforms, digest_method, digest_value] = r[..] else {
        return Err(RimRefusal::Schema("a Reference is Transforms, DigestMethod, DigestValue"));
    };
    if !is(transforms, DS_NS, "Transforms") || transforms.attributes().next().is_some() {
        return Err(RimRefusal::Schema("a Reference is Transforms, DigestMethod, DigestValue"));
    }
    let t = elements(transforms, "text in Transforms")?;
    let [enveloped, canonical] = t[..] else {
        return Err(RimRefusal::Schema("the transforms are not enveloped-signature then C14N 1.1"));
    };
    algorithm(enveloped, "Transform", ENVELOPED, "the transforms are not enveloped-signature then C14N 1.1")?;
    algorithm(canonical, "Transform", C14N11, "the transforms are not enveloped-signature then C14N 1.1")?;
    algorithm(digest_method, "DigestMethod", DIGEST_SHA384, "the digest is not sha384")?;
    if !is(digest_value, DS_NS, "DigestValue") {
        return Err(RimRefusal::Schema("a Reference is Transforms, DigestMethod, DigestValue"));
    }
    let digest = base64_text(digest_value, "the DigestValue is not base64")?;
    if digest.len() != 48 {
        return Err(RimRefusal::Schema("the DigestValue is not 48 bytes"));
    }
    let value = base64_text(value, "the SignatureValue is not base64")?;
    if value.len() != 96 {
        return Err(RimRefusal::Schema("the SignatureValue is not 96 bytes"));
    }
    let ki = elements(key_info, "text in KeyInfo")?;
    let [x509_data] = ki[..] else {
        return Err(RimRefusal::Schema("KeyInfo is one X509Data"));
    };
    if !is(x509_data, DS_NS, "X509Data") || x509_data.attributes().next().is_some() {
        return Err(RimRefusal::Schema("KeyInfo is one X509Data"));
    }
    let certs = elements(x509_data, "text in X509Data")?;
    if certs.is_empty() || certs.len() > MAX_CERTIFICATES {
        return Err(RimRefusal::Schema("X509Data holds 1 to 8 certificates"));
    }
    let mut certificates = Vec::with_capacity(certs.len());
    for cert in certs {
        if !is(cert, DS_NS, "X509Certificate") {
            return Err(RimRefusal::Schema("X509Data holds X509Certificate elements only"));
        }
        let der = base64_text(cert, "an X509Certificate is not base64")?;
        certificates.push(
            Certificate::from_der(&der).map_err(|_| RimRefusal::Schema("an X509Certificate is not a certificate"))?,
        );
    }
    Ok(SignatureParts { signature, signed_info, digest, value, certificates })
}

/// Decimal digits only, as a number.
fn decimal<T: std::str::FromStr>(text: Option<&str>, what: &'static str) -> Result<T, RimRefusal> {
    let text = text.ok_or(RimRefusal::Schema(what))?;
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RimRefusal::Schema(what));
    }
    text.parse().map_err(|_| RimRefusal::Schema(what))
}

/// Hexadecimal digits, two per byte (`hex_string_to_bytes`).
fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok()).collect()
}

/// An attribute in no namespace.
fn plain<'a>(node: Node<'a, '_>, name: &str) -> Option<&'a str> {
    node.attributes().find(|a| a.namespace().is_none() && a.name() == name).map(|a| a.value())
}

/// What a RIM says: its `Meta` and its `Payload`'s measurement resources
/// (`src/rim.cpp:161-202, 310-404, 406-454, 688-760`).
///
/// # Errors
///
/// [`RimRefusal::Schema`].
fn content_of(doc: &Document<'_>) -> Result<RimContent, RimRefusal> {
    let root = doc.root_element();
    if !is(root, ISO_NS, "SoftwareIdentity") {
        return Err(RimRefusal::Schema("the root is not a SoftwareIdentity"));
    }
    let metas: Vec<_> = doc.descendants().filter(|n| n.is_element() && is(*n, ISO_NS, "Meta")).collect();
    let [meta] = metas[..] else {
        return Err(RimRefusal::Schema("not one Meta"));
    };
    let version = plain(meta, "colloquialVersion").filter(|v| !v.is_empty());
    let version = version.ok_or(RimRefusal::Schema("no Meta colloquialVersion"))?.to_owned();
    let manufacturer_id = meta.attribute((TCG_RIM_NS, "FirmwareManufacturerId")).map(str::to_owned);
    let payloads: Vec<_> = doc.descendants().filter(|n| n.is_element() && is(*n, ISO_NS, "Payload")).collect();
    let [payload] = payloads[..] else {
        return Err(RimRefusal::Schema("not one Payload"));
    };
    if meta.parent() != Some(root) || payload.parent() != Some(root) {
        return Err(RimRefusal::Schema("Meta and Payload are not the root's children"));
    }
    let is_measurement = |n: &Node<'_, '_>| n.is_element() && is(*n, ISO_NS, "Resource") && plain(*n, "type") == Some("Measurement");
    let resources: Vec<_> = payload.children().filter(is_measurement).collect();
    if doc.descendants().filter(is_measurement).count() != resources.len() {
        return Err(RimRefusal::Schema("a measurement resource outside the Payload"));
    }
    let mut measurements = BTreeMap::new();
    let mut opaque_records = Vec::new();
    for node in resources {
        // rim.cpp:340-344: the five attributes, of every measurement resource.
        let index: u32 = decimal(plain(node, "index"), "a resource's index is not a number")?;
        let alternatives: u32 = decimal(plain(node, "alternatives"), "a resource's alternatives is not a number")?;
        let size: u32 = decimal(plain(node, "size"), "a resource's size is not a number")?;
        let name = plain(node, "name").ok_or(RimRefusal::Schema("a resource has no name"))?;
        let active = plain(node, "active").ok_or(RimRefusal::Schema("a resource has no active"))? == "True";
        if index >= OPAQUE_INDEX_BASE {
            // rim.cpp:716-760.
            let type_id = u16::try_from(index - OPAQUE_INDEX_BASE)
                .map_err(|_| RimRefusal::Schema("an opaque record's index is past its range"))?;
            if !active {
                continue;
            }
            let min_svn = decimal(node.attribute((OPAQUE_NS, "minSvn")), "an opaque record without minSvn")?;
            let include_in_result = node.attribute((OPAQUE_NS, "includeInResult")) == Some("True");
            opaque_records.push(OpaqueRimRecord { type_id, min_svn, name: name.to_owned(), include_in_result });
            continue;
        }
        if !active {
            continue;
        }
        if alternatives > MAX_ALTERNATIVES {
            return Err(RimRefusal::Schema("a resource offers too many alternatives"));
        }
        let mut values = Vec::with_capacity(alternatives as usize);
        for alt in 0..alternatives {
            let hash = node
                .attribute((SHA384_NS, format!("Hash{alt}").as_str()))
                .ok_or(RimRefusal::Schema("a resource lacks one of its HashN"))?;
            values.push(unhex(hash).ok_or(RimRefusal::Schema("a HashN is not hexadecimal"))?);
        }
        let measurement = RimMeasurement { index, size, alternatives: values };
        // rim.cpp:657-665: an index given twice.
        if measurements.insert(index, measurement).is_some() {
            return Err(RimRefusal::Schema("an index given twice"));
        }
    }
    Ok(RimContent { version, manufacturer_id, measurements, opaque_records })
}

/// Appraise the RIM `xml` at `now_unix` against `root`, the pinned NVIDIA
/// CoRIM signing root in production ([`crate::anchors::rim_root`]).
///
/// The structure first (an `Err` stops there: a RIM that cannot be read is
/// one that does not follow NVIDIA's schema); then, each on its own, the
/// chain of its `KeyInfo` to `root` (the root's copy that closes it dropped,
/// as the device chain's), the SHA-384 of the document canonicalised without
/// its signature against the signed `DigestValue`, and the ECDSA P-384
/// signature (raw `r || s`, RFC 4051) over `SignedInfo` canonicalised under
/// the leaf's key; what the RIM says is read only when both hold, out of the
/// canonical bytes.
///
/// # Errors
///
/// [`RimRefusal`].
pub fn appraise_rim(xml: &str, root: &Certificate, now_unix: u64) -> Result<RimAppraisal, RimRefusal> {
    if xml.len() > MAX_RIM_BYTES {
        return Err(RimRefusal::ServiceAnswer("rim is too large"));
    }
    let doc = c14n::parse(xml)?;
    let parts = signature_parts(&doc)?;
    // The structure of what the signature covers, read here once so that a
    // RIM that cannot say anything is a schema refusal whatever its
    // signature; read again below from the signed bytes.
    content_of(&doc)?;

    let root_der = root.to_der().map_err(|_| RimRefusal::Schema("the pinned root"))?;
    let mut path = parts.certificates.clone();
    if path.last().and_then(|c| c.to_der().ok()).as_deref() == Some(root_der.as_slice()) {
        path.pop();
    }
    let chain = path_verdict(&path, root, now_unix);
    let chain_der = if chain == ChainVerdict::DoesNotVerify {
        Vec::new()
    } else {
        path.iter().chain(std::iter::once(root)).filter_map(|c| c.to_der().ok()).collect()
    };
    let expires_at_unix = path
        .iter()
        .chain(std::iter::once(root))
        .map(|c| c.tbs_certificate.validity.not_after.to_unix_duration().as_secs())
        .min()
        .unwrap_or(0);

    let canonical = c14n::canonicalize(&doc, doc.root_element(), Some(parts.signature.id()))?;
    let digest_holds = Sha384::digest(&canonical)[..] == parts.digest[..];
    let signed_info = c14n::canonicalize(&doc, parts.signed_info, None)?;
    let signature_holds = digest_holds
        && parts.certificates.first().is_some_and(|leaf| {
            let key = p384_key(leaf);
            let sig = Signature::from_slice(&parts.value);
            matches!((key, sig), (Ok(k), Ok(s)) if k.verify(&signed_info, &s).is_ok())
        });
    let content = if signature_holds {
        let text = std::str::from_utf8(&canonical).map_err(|_| RimRefusal::Xml(C14nRefusal::Parse))?;
        Some(content_of(&c14n::parse(text)?)?)
    } else {
        None
    };
    Ok(RimAppraisal { chain, chain_der, signature: signature_holds, content, expires_at_unix })
}

/// The certificates of a RIM's `KeyInfo`, for the tests.
#[cfg(test)]
pub(crate) fn certificates_of(xml: &str) -> Vec<Certificate> {
    let doc = c14n::parse(xml).expect("a readable RIM");
    signature_parts(&doc).expect("a RIM's signature").certificates
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anchors::rim_root;
    use crate::vectors::{self, fixture_bytes, local_route_expected, real_rim_xml};
    use x509_cert::der::DecodePem;

    /// 2025-03-01T00:00:00Z: before the 550.90.07 RIM's signer expired
    /// (2026-06-01) and before the VBIOS RIM 96009F0001's signer existed
    /// (2026-01-07).
    const BEFORE_JUNE_2026: u64 = 1_740_787_200;
    /// 2026-03-01T00:00:00Z: inside both signers' windows.
    const MARCH_2026: u64 = 1_772_323_200;

    fn service(id: &str) -> String {
        real_rim_xml(&format!("collateral-20261015/rim-service/{id}.json"))
    }

    fn test_root() -> Certificate {
        let pem = String::from_utf8(fixture_bytes("local-route/pki/root.pem")).expect("ASCII");
        Certificate::from_pem(pem.trim()).expect("the test root")
    }

    fn test_rim(name: &str) -> String {
        String::from_utf8(fixture_bytes(&format!("local-route/rims/{name}"))).expect("UTF-8")
    }

    fn at_capture() -> u64 {
        vectors::collateral_manifest()["captured_at_unix"].as_u64().expect("captured_at_unix")
    }

    #[test]
    fn a_genuine_rim_verifies_at_its_time_and_its_chain_reads_expired_after() {
        let xml = service("NV_GPU_DRIVER_GH100_550.90.07");
        let root = rim_root().expect("the pinned RIM root");
        let at = appraise_rim(&xml, &root, MARCH_2026).expect("readable");
        assert_eq!(at.chain, ChainVerdict::Valid);
        assert!(at.signature);
        let content = at.content.expect("read from the signed bytes");
        assert_eq!(content.version, "550.90.07");
        assert_eq!(content.manufacturer_id.as_deref(), Some("5703"));
        assert_eq!(content.measurements.len(), 21);
        assert_eq!(at.chain_der.len(), 4, "leaf, L3, CA, the pinned root");
        // The L4 signer's notAfter, 2026-06-01T02:08:29Z, is the chain's earliest.
        assert_eq!(at.expires_at_unix, 1_780_279_709);
        // At the capture, 2026-10-15: expired, not "does not verify"; the
        // signature still holds, and the chain is still handed for OCSP.
        let later = appraise_rim(&xml, &root, at_capture()).expect("readable");
        assert_eq!(later.chain, ChainVerdict::Expired);
        assert!(later.signature);
        assert_eq!(later.chain_der.len(), 4);
        // Before the L4 signer existed: does not verify.
        let early = appraise_rim(&xml, &root, BEFORE_JUNE_2026 - 400 * 86_400).expect("readable");
        assert_eq!(early.chain, ChainVerdict::DoesNotVerify);
        { let left = &early.chain_der; assert!(left.is_empty(), "not empty: {left:?}"); }
    }

    #[test]
    fn the_rims_of_the_service_verify_as_the_capture_found_them() {
        let manifest = vectors::collateral_manifest();
        let root = rim_root().expect("root");
        let mut verified = 0;
        for (rel, entry) in manifest["files"].as_object().expect("files") {
            if !rel.starts_with("rim-service/") || entry["http"] != 200 {
                continue;
            }
            let id = rel.trim_start_matches("rim-service/").trim_end_matches(".json");
            let xml = from_service_json(id, &fixture_bytes(&format!("collateral-20261015/{rel}"))).expect(id);
            let got = appraise_rim(&xml, &root, at_capture()).expect(id);
            let facts = &entry["facts_at_capture"];
            assert!(got.signature, "{id}");
            let chain = match got.chain {
                ChainVerdict::Valid => "valid",
                ChainVerdict::Expired => "expired",
                ChainVerdict::DoesNotVerify => "does_not_verify",
            };
            assert_eq!(chain, facts["chain"].as_str().expect("chain"), "{id}");
            assert_eq!(Some(got.content.expect(id).version.as_str()), facts["version"].as_str(), "{id}");
            verified += 1;
        }
        assert_eq!(verified, 5);
        // libnvat's rule: the answer must name the RIM asked for.
        let body = fixture_bytes("collateral-20261015/rim-service/NV_GPU_DRIVER_GH100_550.90.07.json");
        assert_eq!(
            from_service_json("NV_GPU_DRIVER_GH100_550.144.03", &body).err(),
            Some(RimRefusal::ServiceAnswer("it names another RIM"))
        );
        assert!(from_service_json("x", b"{\"id\":\"x\",\"rim\":\"%%\"}").is_err());
    }

    #[test]
    fn libnvats_bad_rims_are_refused_at_their_step() {
        let root = rim_root().expect("root");
        let sdk = |name: &str| real_rim_xml(&format!("collateral-20261015/attestation-sdk/{name}"));
        let at = |name: &str, when: u64| appraise_rim(&sdk(name), &root, when).expect(name);
        // A signature altered: the digest holds, the signature does not.
        let bad = at("incorrect_signature_driver_rim.xml", at_capture());
        assert!(!bad.signature && bad.content.is_none());
        assert_eq!(bad.chain, ChainVerdict::Valid);
        // Two certificates whose path does not reach the pinned root.
        let chain = at("incorrect_cert_chain_driver_rim.xml", at_capture());
        assert_eq!(chain.chain, ChainVerdict::DoesNotVerify);
        assert!(chain.signature, "its signature holds under its own leaf");
        // Measurements edited after signing: the reference digest fails.
        let edited = at("NV_GPU_DRIVER_GH100_535.86.09_measurement_mismatch.xml", at_capture());
        assert!(!edited.signature);
        let expired = at("NV_GPU_DRIVER_GH100_570.124.03_expired.xml", at_capture());
        assert!(!expired.signature);
        assert_eq!(expired.chain, ChainVerdict::Expired);
        // The genuine one of the same family verifies today.
        let genuine = at("NV_GPU_DRIVER_GH100_550.144.03.xml", at_capture());
        assert!(genuine.signature && genuine.chain == ChainVerdict::Valid);
        // A RIM under another root than the pinned one: the incorrect root of
        // attestation-sdk handed as the root does not make NVIDIA's chain verify.
        let pem = String::from_utf8(fixture_bytes("collateral-20261015/attestation-sdk/incorrect_rim_root.crt")).expect("ASCII");
        let other = Certificate::from_pem(pem.trim()).expect("a certificate");
        let refused = appraise_rim(&sdk("NV_GPU_DRIVER_GH100_550.144.03.xml"), &other, at_capture()).expect("readable");
        assert_eq!(refused.chain, ChainVerdict::DoesNotVerify);
    }

    #[test]
    fn what_is_read_is_what_was_signed() {
        let root = test_root();
        let now = local_route_expected()["rim_verify_at"].as_u64().expect("time");
        let good = appraise_rim(&test_rim("driver.xml"), &root, now).expect("readable");
        assert!(good.signature && good.chain == ChainVerdict::Valid);
        // A resource slipped into the unsigned KeyInfo is a schema refusal,
        // never a reference value.
        assert_eq!(
            appraise_rim(&test_rim("driver-resource-in-keyinfo.xml"), &root, now).err(),
            Some(RimRefusal::Schema("KeyInfo is one X509Data"))
        );
        // A value changed after signing: the digest no longer holds, and
        // nothing is read.
        let altered = appraise_rim(&test_rim("driver-hash-altered-after-signing.xml"), &root, now).expect("readable");
        assert!(!altered.signature && altered.content.is_none());
        // Nor when the signature over SignedInfo fails, the digest holding.
        let flipped = appraise_rim(&test_rim("driver-signature-flipped.xml"), &root, now).expect("readable");
        assert!(!flipped.signature && flipped.content.is_none());
        assert!(good.content.is_some_and(|c| c.version == "575.32"));
    }

    #[test]
    fn the_test_rims_give_the_facts_they_are_named_with() {
        let expected = local_route_expected();
        let root = test_root();
        let now = expected["rim_verify_at"].as_u64().expect("time");
        for (name, facts) in expected["rims"].as_object().expect("rims") {
            let got = appraise_rim(&test_rim(name), &root, now);
            if facts["schema"] == "fails" {
                assert!(got.is_err(), "{name}: read");
                continue;
            }
            let got = got.unwrap_or_else(|e| panic!("{name}: {e}"));
            let chain = match got.chain {
                ChainVerdict::Valid => "valid",
                ChainVerdict::Expired => "expired",
                ChainVerdict::DoesNotVerify => "does_not_verify",
            };
            assert_eq!(chain, facts["chain"], "{name}");
            assert_eq!(if got.signature { "holds" } else { "fails" }, facts["signature"], "{name}");
            // The manufacturer a driver RIM must name (route B's rule, libnvat
            // `src/gpu/verify.cpp:233-237`) is read when the RIM names it, and
            // read as absent when it does not: the crate reads, the route
            // refuses.
            if let Some(content) = got.content.as_ref() {
                let want = if facts["manufacturer_id"] == "absent" { None } else { Some("5703") };
                assert_eq!(content.manufacturer_id.as_deref(), want, "{name}");
            }
        }
    }
}
