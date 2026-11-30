//! The FWID the GPU's leaf certificate carries, and its comparison with the
//! FWID of the opaque data.
//!
//! Ported from libnvat 2.0.0 (attestation-sdk `11b2bfeb`):
//! `X509CertChain::get_fwid`, `nv-attestation-sdk-cpp/src/nv_x509.cpp:851-942`,
//! and the TCG DICE structures of `src/dice_tcb_info.cpp`: `parse_fwid_from_der`
//! (:81-118), `CompositeDeviceId::parse_from_der` (:172-269), `parse_fwid_list`
//! (:287-350), `parse_implicit_integer` (:354-370), `parse_implicit_bit_string`
//! (:404-431), the integrity registers (:439-550), `DiceTcbInfo::parse_from_der`
//! (:560-713) and `get_first_fwid_digest` (:725-732). The comparison is
//! `src/gpu/evidence.cpp:286-306`. Checked against nv-local-gpu-verifier 2.7.3
//! (nvtrust `858ada9a`), `cc_admin_utils.py:94-107`.
//!
//! The extension is chosen by architecture (`src/gpu/evidence.cpp:59-72`):
//! `2.23.133.5.4.1` on Hopper, `2.23.133.5.4.1.1` on Blackwell and Rubin. Under
//! `2.23.133.5.4.1` libnvat tries three readings in turn: a DiceTcbInfo, then a
//! CompositeDeviceId, then the last 48 bytes. Measured on the committed Hopper
//! vectors (2026-10-12): their extension, 189 bytes beginning `30 81 ba 02 01 01
//! 30 76`, is neither a DiceTcbInfo (no context-specific element) nor a
//! CompositeDeviceId as libnvat reads one (its first element is an INTEGER, not
//! an OID), so the FWID is its last 48 bytes - the rule nv-local-gpu-verifier
//! states outright (`cc_admin_utils.py:101-103`) - and those equal the opaque
//! FWID (`956ecf09...` on 590.12, `f5c384ae...` on 550.90.07). The Blackwell and
//! Rubin extensions (180 bytes) are DiceTcbInfo with two SHA-384 FWIDs, the
//! second all zeros; the first equals the opaque FWID.
//!
//! Lengths are read with `x509_cert::der`, never by hand. Its DER is stricter
//! than libnvat's BER-tolerant `parse_der_length` (a non-minimal length is
//! refused here): fail-closed, and no vector uses one.

use x509_cert::der::asn1::ObjectIdentifier;
use x509_cert::der::{Decode, Header, Reader, SliceReader, Tag};
use x509_cert::Certificate;

use crate::evidence::Architecture;
use crate::refusal::Refusal;

/// The FWID length libnvat requires of the extension: `m_fwid_hash_length`, SHA-384.
pub const FWID_LEN: usize = 48;
/// `OID_TCG_DICE_TCB_INFO`, the Hopper FWID extension.
pub const OID_TCG_DICE_TCB_INFO: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.23.133.5.4.1");
/// `OID_TCG_DICE_TCB_INFO_ALIAS`, the Blackwell and Rubin FWID extension.
pub const OID_TCG_DICE_TCB_INFO_ALIAS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.23.133.5.4.1.1");

/// Which of libnvat's readings gave the FWID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FwidSource {
    /// The first FWID of a DiceTcbInfo.
    DiceTcbInfo,
    /// The FWID of a CompositeDeviceId.
    CompositeDeviceId,
    /// The extension's last 48 bytes.
    TailBytes,
}

/// One FWID: `SEQUENCE { hashAlg OID, digest OCTET STRING }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fwid {
    /// The hash algorithm.
    pub hash_alg: ObjectIdentifier,
    /// The digest.
    pub digest: Vec<u8>,
}

/// The fields of a TCG DiceTcbInfo this crate keeps.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DiceTcbInfo {
    /// `[0]` vendor.
    pub vendor: Option<String>,
    /// `[1]` model.
    pub model: Option<String>,
    /// `[2]` version.
    pub version: Option<String>,
    /// `[3]` svn.
    pub svn: Option<i64>,
    /// `[4]` layer.
    pub layer: Option<i64>,
    /// `[5]` index.
    pub index: Option<i64>,
    /// `[6]` fwids, in order.
    pub fwids: Vec<Fwid>,
    /// `[7]` flags.
    pub flags: Option<u32>,
    /// `[10]` flags mask.
    pub flags_mask: Option<u32>,
    /// `[11]` the number of integrity registers.
    pub integrity_registers: usize,
}

type Tlv<'a> = (Tag, &'a [u8]);

/// One element: its tag and its content.
fn tlv<'a>(r: &mut SliceReader<'a>) -> Result<Tlv<'a>, &'static str> {
    let header = Header::decode(r).map_err(|_| "unreadable element header")?;
    let value = r.read_slice(header.length).map_err(|_| "element runs past its container")?;
    Ok((header.tag, value))
}

/// Every element of a constructed value's content.
fn elements(content: &[u8]) -> Result<Vec<Tlv<'_>>, &'static str> {
    let mut r = SliceReader::new(content).map_err(|_| "content too long")?;
    let mut out = Vec::new();
    while !r.is_finished() {
        out.push(tlv(&mut r)?);
    }
    Ok(out)
}

/// The first element of `der`, which must be a SEQUENCE, read like
/// `d2i_ASN1_SEQUENCE_ANY`: bytes after it are ignored.
fn outer_sequence(der: &[u8]) -> Result<&[u8], &'static str> {
    let mut r = SliceReader::new(der).map_err(|_| "content too long")?;
    match tlv(&mut r)? {
        (Tag::Sequence, content) => Ok(content),
        _ => Err("not a SEQUENCE"),
    }
}

/// `parse_fwid_from_der` on a SEQUENCE's content.
fn fwid_of(content: &[u8]) -> Result<Fwid, &'static str> {
    let items = elements(content)?;
    if items.len() < 2 {
        return Err("FWID has fewer than two elements");
    }
    let hash_alg = match items[0] {
        (Tag::ObjectIdentifier, v) => ObjectIdentifier::from_bytes(v).map_err(|_| "FWID algorithm is not an OID")?,
        _ => return Err("FWID element 0 is not an OID"),
    };
    let digest = match items[1] {
        (Tag::OctetString, v) => v.to_vec(),
        _ => return Err("FWID element 1 is not an OCTET STRING"),
    };
    Ok(Fwid { hash_alg, digest })
}

/// `parse_fwid_list`: concatenated FWID SEQUENCEs.
fn fwid_list(content: &[u8]) -> Result<Vec<Fwid>, &'static str> {
    elements(content)?
        .into_iter()
        .map(|item| match item {
            (Tag::Sequence, v) => fwid_of(v),
            _ => Err("FWID list element is not a SEQUENCE"),
        })
        .collect()
}

/// `parse_implicit_integer`: 1 to 8 big-endian bytes, sign-extended.
fn implicit_integer(content: &[u8]) -> Result<i64, &'static str> {
    if content.is_empty() || content.len() > 8 {
        return Err("INTEGER of a bad length");
    }
    let start: u64 = if content[0] & 0x80 == 0 { 0 } else { u64::MAX };
    let value = content.iter().fold(start, |acc, b| (acc << 8) | u64::from(*b));
    Ok(i64::from_ne_bytes(value.to_ne_bytes()))
}

/// `parse_implicit_bit_string`: an unused-bits byte, then at most 4 bytes.
fn implicit_bit_string(content: &[u8]) -> Result<u32, &'static str> {
    if content.is_empty() || content.len() > 5 {
        return Err("BIT STRING of a bad length");
    }
    let unused = content[0];
    if unused > 7 {
        return Err("BIT STRING with more than 7 unused bits");
    }
    let mut value = content[1..].iter().fold(0u32, |acc, b| (acc << 8) | u32::from(*b));
    if unused > 0 && content.len() > 1 {
        value &= !((1u32 << unused) - 1);
    }
    Ok(value)
}

/// `parse_integrity_register_list` and `parse_integrity_register`: each
/// register must carry its digests (`[2]`).
fn integrity_registers(content: &[u8]) -> Result<usize, &'static str> {
    let registers = elements(content)?;
    for register in &registers {
        let (Tag::Sequence, body) = *register else {
            return Err("integrity register is not a SEQUENCE");
        };
        let mut digests = Vec::new();
        for (tag, value) in elements(body)? {
            if let Tag::ContextSpecific { number, .. } = tag {
                match number.value() {
                    1 => {
                        implicit_integer(value)?;
                    }
                    2 => digests = fwid_list(value)?,
                    _ => {}
                }
            }
        }
        if digests.is_empty() {
            return Err("integrity register without digests");
        }
    }
    Ok(registers.len())
}

/// `DiceTcbInfo::parse_from_der`, `dice_tcb_info.cpp:560-713`.
///
/// The elements of the outer SEQUENCE by IMPLICIT context-specific tag, the others skipped; no
/// context-specific element at all means this is not a DiceTcbInfo.
///
/// # Errors
///
/// A fixed text naming what could not be read.
pub fn parse_dice_tcb_info(der: &[u8]) -> Result<DiceTcbInfo, &'static str> {
    let mut info = DiceTcbInfo::default();
    let mut context_specific = 0usize;
    let text = |v: &[u8]| String::from_utf8_lossy(v).into_owned();
    for (tag, value) in elements(outer_sequence(der)?)? {
        let Tag::ContextSpecific { number, .. } = tag else {
            continue;
        };
        context_specific += 1;
        match number.value() {
            0 => info.vendor = Some(text(value)),
            1 => info.model = Some(text(value)),
            2 => info.version = Some(text(value)),
            3 => info.svn = Some(implicit_integer(value)?),
            4 => info.layer = Some(implicit_integer(value)?),
            5 => info.index = Some(implicit_integer(value)?),
            6 => info.fwids = fwid_list(value)?,
            7 => info.flags = Some(implicit_bit_string(value)?),
            10 => info.flags_mask = Some(implicit_bit_string(value)?),
            11 => info.integrity_registers = integrity_registers(value)?,
            // [8] vendorInfo, [9] type: raw bytes libnvat keeps and nothing reads.
            _ => {}
        }
    }
    if context_specific == 0 {
        return Err("no context-specific element: not a DiceTcbInfo");
    }
    Ok(info)
}

/// `CompositeDeviceId::parse_from_der`, `dice_tcb_info.cpp:172-269`:
/// `SEQUENCE { OID, SEQUENCE { INTEGER, SEQUENCE spki, SEQUENCE fwid } }`.
///
/// # Errors
///
/// A fixed text naming what does not match that shape.
pub fn parse_composite_device_id_fwid(der: &[u8]) -> Result<Fwid, &'static str> {
    let outer = elements(outer_sequence(der)?)?;
    if outer.len() < 2 {
        return Err("CompositeDeviceId has fewer than two elements");
    }
    if outer[0].0 != Tag::ObjectIdentifier {
        return Err("CompositeDeviceId element 0 is not an OID");
    }
    let (Tag::Sequence, inner) = outer[1] else {
        return Err("CompositeDeviceId element 1 is not a SEQUENCE");
    };
    let inner = elements(inner)?;
    if inner.len() < 3 {
        return Err("CompositeDeviceId body has fewer than three elements");
    }
    if inner[0].0 != Tag::Integer {
        return Err("CompositeDeviceId version is not an INTEGER");
    }
    if inner[1].0 != Tag::Sequence {
        return Err("CompositeDeviceId key is not a SEQUENCE");
    }
    let (Tag::Sequence, fwid) = inner[2] else {
        return Err("CompositeDeviceId FWID is not a SEQUENCE");
    };
    fwid_of(fwid)
}

/// The FWID of the leaf certificate for this architecture, and the reading
/// that gave it: `X509CertChain::get_fwid`, `nv_x509.cpp:851-942`.
///
/// # Errors
///
/// [`Refusal::FwidExtensionMissing`] without the architecture's extension;
/// [`Refusal::FwidExtension`] when it is shorter than 48 bytes or, under
/// `2.23.133.5.4.1.1`, not a DiceTcbInfo with a FWID.
pub fn leaf_fwid(leaf: &Certificate, arch: Architecture) -> Result<(Vec<u8>, FwidSource), Refusal> {
    let oid = arch.fwid_oid();
    let ext = leaf
        .tbs_certificate
        .extensions
        .iter()
        .flatten()
        .find(|e| e.extn_id == oid)
        .ok_or(Refusal::FwidExtensionMissing)?;
    let data = ext.extn_value.as_bytes();
    if data.is_empty() {
        return Err(Refusal::FwidExtension("empty extension"));
    }
    if data.len() < FWID_LEN {
        return Err(Refusal::FwidExtension("extension shorter than 48 bytes"));
    }
    if oid == OID_TCG_DICE_TCB_INFO {
        if let Some(first) = parse_dice_tcb_info(data).ok().and_then(|i| i.fwids.into_iter().next()) {
            return Ok((first.digest, FwidSource::DiceTcbInfo));
        }
        if let Ok(fwid) = parse_composite_device_id_fwid(data) {
            return Ok((fwid.digest, FwidSource::CompositeDeviceId));
        }
        return Ok((data[data.len() - FWID_LEN..].to_vec(), FwidSource::TailBytes));
    }
    let info = parse_dice_tcb_info(data).map_err(Refusal::FwidExtension)?;
    let first = info.fwids.into_iter().next().ok_or(Refusal::FwidExtension("DiceTcbInfo carries no FWID"))?;
    Ok((first.digest, FwidSource::DiceTcbInfo))
}

/// The opaque data's FWID against the certificate's: `evidence.cpp:286-306`.
///
/// A report whose opaque data carries no FWID is accepted (:304-306); one that
/// carries a FWID must equal the certificate's, length included (:298).
///
/// # Errors
///
/// [`Refusal::FwidMismatch`].
pub fn fwid_matches(opaque_fwid: Option<&[u8]>, cert_fwid: &[u8]) -> Result<(), Refusal> {
    match opaque_fwid {
        None => Ok(()),
        Some(fwid) if fwid == cert_fwid => Ok(()),
        Some(_) => Err(Refusal::FwidMismatch),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anchors::device_root;
    use crate::chain::DeviceChain;
    use crate::opaque::{GpuOpaque, RawOpaque};
    use crate::spdm::{Response, REQUEST_LEN};
    use crate::vectors;

    fn leaf_of(v: &vectors::Vector) -> Certificate {
        DeviceChain::from_pem(&v.chain, &device_root().expect("root")).expect(v.name).leaf().clone()
    }

    fn opaque_fwid(v: &vectors::Vector) -> Option<Vec<u8>> {
        let resp = Response::parse(&v.report[REQUEST_LEN..], 96).expect(v.name);
        if resp.opaque.is_empty() {
            return None;
        }
        let gpu = GpuOpaque::from_raw(&RawOpaque::parse(&resp.opaque).expect(v.name)).expect(v.name);
        gpu.fwid().map(<[u8]>::to_vec)
    }

    const SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");

    #[test]
    fn the_hopper_fwid_is_the_tail_of_its_extension_and_equals_the_opaque_fwid() {
        for (v, prefix) in [
            (vectors::nvat_multi_gpu_hopper().remove(0), "956ecf09"),
            (vectors::hopper_550(), "f5c384ae"),
        ] {
            let leaf = leaf_of(&v);
            let ext = leaf.tbs_certificate.extensions.iter().flatten().find(|e| e.extn_id == OID_TCG_DICE_TCB_INFO).expect("ext");
            let data = ext.extn_value.as_bytes();
            assert_eq!(data.len(), 189, "{}", v.name);
            assert!(parse_dice_tcb_info(data).is_err(), "{}: not a DiceTcbInfo", v.name);
            assert_eq!(
                parse_composite_device_id_fwid(data),
                Err("CompositeDeviceId element 0 is not an OID"),
                "{}",
                v.name
            );
            let (fwid, source) = leaf_fwid(&leaf, Architecture::Hopper).expect(v.name);
            assert_eq!(source, FwidSource::TailBytes, "{}", v.name);
            assert_eq!(fwid.len(), FWID_LEN);
            assert_eq!(hex::encode(&fwid[..4]), prefix, "{}", v.name);
            assert_eq!(Some(fwid), opaque_fwid(&v), "{}: the opaque FWID", v.name);
        }
    }

    #[test]
    fn the_blackwell_and_rubin_fwids_are_the_first_dice_tcb_info_fwid() {
        let gsp = vectors::blackwell_gsp();
        let leaf = leaf_of(&gsp);
        let ext = leaf.tbs_certificate.extensions.iter().flatten().find(|e| e.extn_id == OID_TCG_DICE_TCB_INFO_ALIAS).expect("ext");
        let info = parse_dice_tcb_info(ext.extn_value.as_bytes()).expect("a DiceTcbInfo");
        assert_eq!(info.vendor.as_deref(), Some("NVIDIA"));
        assert_eq!(info.model.as_deref(), Some("GB100 A01 GSP"));
        assert_eq!(info.fwids.len(), 2);
        assert!(info.fwids.iter().all(|f| f.hash_alg == SHA384 && f.digest.len() == FWID_LEN));
        assert!(info.fwids[1].digest.iter().all(|b| *b == 0), "the second FWID is all zeros");
        for (v, arch, prefix, opaque) in [
            (gsp, Architecture::Blackwell, "d090cab1", true),
            (vectors::blackwell_fsp(), Architecture::Blackwell, "769b8c7f", false),
            (vectors::rubin_cmw(), Architecture::Rubin, "773d715f", true),
        ] {
            let (fwid, source) = leaf_fwid(&leaf_of(&v), arch).expect(v.name);
            assert_eq!(source, FwidSource::DiceTcbInfo, "{}", v.name);
            assert_eq!(hex::encode(&fwid[..4]), prefix, "{}", v.name);
            assert_eq!(opaque_fwid(&v), opaque.then_some(fwid), "{}", v.name);
        }
        assert_eq!(leaf_fwid(&leaf, Architecture::Hopper), Err(Refusal::FwidExtensionMissing));
    }

    #[test]
    fn fwid_mismatch_is_refused_by_name_and_a_report_without_fwid_is_accepted() {
        let gsp = opaque_fwid(&vectors::blackwell_gsp()).expect("GSP opaque FWID");
        let (fsp_cert_fwid, _) = leaf_fwid(&leaf_of(&vectors::blackwell_fsp()), Architecture::Blackwell).expect("FSP");
        assert_eq!(fwid_matches(Some(&gsp), &fsp_cert_fwid), Err(Refusal::FwidMismatch));
        assert_eq!(fwid_matches(None, &fsp_cert_fwid), Ok(()));
        assert_eq!(fwid_matches(Some(&fsp_cert_fwid[..47]), &fsp_cert_fwid), Err(Refusal::FwidMismatch));
        assert_eq!(fwid_matches(Some(&fsp_cert_fwid), &fsp_cert_fwid), Ok(()));
    }

    /// `leaf` with the value of its extension `oid` replaced by `value`.
    fn with_extension_value(leaf: &Certificate, oid: ObjectIdentifier, value: &[u8]) -> Certificate {
        let mut out = leaf.clone();
        let ext = out.tbs_certificate.extensions.iter_mut().flatten().find(|e| e.extn_id == oid).expect("the extension");
        ext.extn_value = x509_cert::der::asn1::OctetString::new(value.to_vec()).expect("octets");
        out
    }

    #[test]
    fn a_short_extension_and_a_blackwell_extension_that_is_not_a_dice_tcb_info_are_refused() {
        let hopper = leaf_of(&vectors::hopper_550());
        let hopper_ext = hopper
            .tbs_certificate
            .extensions
            .iter()
            .flatten()
            .find(|e| e.extn_id == OID_TCG_DICE_TCB_INFO)
            .expect("ext")
            .extn_value
            .as_bytes()
            .to_vec();
        // Under 48 bytes there is no FWID to read, not even a tail.
        for len in [1, FWID_LEN - 1] {
            let short = with_extension_value(&hopper, OID_TCG_DICE_TCB_INFO, &hopper_ext[..len]);
            assert_eq!(
                leaf_fwid(&short, Architecture::Hopper),
                Err(Refusal::FwidExtension("extension shorter than 48 bytes")),
                "{len} bytes"
            );
        }
        // Under the Blackwell OID only a DiceTcbInfo is read: the Hopper
        // extension (189 bytes, its tail a FWID) put there is refused, never
        // read by its tail.
        let blackwell = leaf_of(&vectors::blackwell_gsp());
        assert!(leaf_fwid(&blackwell, Architecture::Blackwell).is_ok(), "positive control");
        let tail_only = with_extension_value(&blackwell, OID_TCG_DICE_TCB_INFO_ALIAS, &hopper_ext);
        assert_eq!(
            leaf_fwid(&tail_only, Architecture::Blackwell),
            Err(Refusal::FwidExtension("no context-specific element: not a DiceTcbInfo"))
        );
    }
}
