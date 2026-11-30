//! The opaque data of a GPU's MEASUREMENTS response, and the fields read
//! out of it.
//!
//! Two layers, as in libnvat 2.0.0 (attestation-sdk `11b2bfeb`):
//!
//! 1. [`RawOpaque::parse`], the TLV list, from
//!    `nv-attestation-sdk-cpp/src/spdm/spdm_opaque_data_parser.cpp:88-180` and
//!    `include/nv_attestation/spdm/spdm_opaque_data_parser.hpp:38-53`. Two
//!    formats: the legacy one, `[type u16][size u16][value]`; and the one of
//!    the drivers of CUDA 13.5 and later, a 12-byte header (`NVDAOD`, profile
//!    u16 at byte 6 which must be 0, major at byte 8, minor at byte 9) then
//!    `[type u16][value_type u16][size u16][value]`. All little-endian.
//! 2. [`GpuOpaque::from_raw`], the typed fields, from
//!    `src/gpu/spdm/gpu_opaque_data_parser.cpp:147-301` and
//!    `include/nv_attestation/gpu/spdm/gpu_opaque_data_parser.hpp:31-145`.
//!
//! The field readers port `src/gpu/evidence.cpp:397-647`, the mode claim
//! `src/gpu/verify.cpp:436-458`.

use std::collections::BTreeMap;

use crate::evidence::Architecture;
use crate::refusal::Refusal;
use crate::spdm::{le_u64, Reader};

/// `OPAQUE_DATA_MAGIC`, "NVDAOD".
const MAGIC: &[u8; 6] = b"NVDAOD";
/// `OpaqueFieldSizes::HEADER_SIZE`.
const HEADER_SIZE: usize = 12;
/// `OPAQUE_DATA_REQUIRED_PROFILE`.
const REQUIRED_PROFILE: u16 = 0;
/// `GpuOpaqueDataParser::MAX_OPAQUE_DATA_VERSION` (`gpu_opaque_data_parser.hpp:137`).
/// `include/nv_attestation/gpu/verify.h:88` declares a
/// `MAX_SUPPORTED_OPAQUE_DATA_VERSION` of 1 that nothing reads.
pub const MAX_OPAQUE_DATA_VERSION: u64 = 2;
/// `MAX_OPAQUE_DATA_VERSION_SIZE` and `MAX_FEATURE_FLAG_SIZE`: 8 bytes.
const MAX_LE_FIELD: usize = 8;
/// `MIN_OPAQUE_DATA_VERSION_FOR_FEATURE_FLAG` (`include/nv_attestation/gpu/verify.h:87`).
const MIN_VERSION_FOR_FEATURE_FLAG: u64 = 1;

/// The opaque field types this crate reads: `GpuOpaqueDataType`,
/// `gpu_opaque_data_parser.hpp:31-64`. Every other type is kept, as raw bytes.
pub mod field {
    /// DRIVER_VERSION.
    pub const DRIVER_VERSION: u16 = 3;
    /// VBIOS_VERSION.
    pub const VBIOS_VERSION: u16 = 6;
    /// NVDEC0_STATUS.
    pub const NVDEC0_STATUS: u16 = 11;
    /// MSRSCNT, a list of u32 counters.
    pub const MSRSCNT: u16 = 12;
    /// CHIP_SKU.
    pub const CHIP_SKU: u16 = 15;
    /// PROJECT.
    pub const PROJECT: u16 = 17;
    /// PROJECT_SKU.
    pub const PROJECT_SKU: u16 = 18;
    /// FWID.
    pub const FWID: u16 = 20;
    /// SWITCH_PDI, a list of 8-byte PDIs.
    pub const SWITCH_PDI: u16 = 22;
    /// OPAQUE_DATA_VERSION, read only in the legacy format.
    pub const OPAQUE_DATA_VERSION: u16 = 34;
    /// CHIP_INFO.
    pub const CHIP_INFO: u16 = 35;
    /// FEATURE_FLAG.
    pub const FEATURE_FLAG: u16 = 36;
}

/// The NVDAOD header: `OpaqueDataFormatVersion`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpaqueHeader {
    /// The profile, always 0 once parsed.
    pub profile: u16,
    /// The major version: the opaque data version.
    pub major: u8,
    /// The minor version.
    pub minor: u8,
}

/// One TLV entry: `ParsedOpaqueFieldData`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpaqueField {
    /// DataType.
    pub field_type: u16,
    /// DataValueType; 0 in the legacy format.
    pub value_type: u16,
    /// The value.
    pub data: Vec<u8>,
}

/// The TLV list of the opaque data: `OpaqueDataParser`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RawOpaque {
    /// The NVDAOD header, absent in the legacy format.
    pub header: Option<OpaqueHeader>,
    /// The entries, in order.
    pub fields: Vec<OpaqueField>,
}

impl RawOpaque {
    /// Parse opaque data: `OpaqueDataParser::parse`,
    /// `spdm_opaque_data_parser.cpp:100-124`.
    ///
    /// An empty input is never handed here: libnvat parses the opaque data only
    /// when it is not empty (`spdm_resp.cpp:166`); [`RawOpaque::default`] is
    /// what an empty one reads as.
    ///
    /// # Errors
    ///
    /// [`Refusal::OpaqueProfileUnsupported`] for an NVDAOD profile other than 0;
    /// [`Refusal::OpaqueData`] for a truncated entry or trailing bytes.
    pub fn parse(bytes: &[u8]) -> Result<Self, Refusal> {
        // has_nvdaod_header, spdm_opaque_data_parser.cpp:88-98.
        if bytes.len() >= HEADER_SIZE && bytes[..MAGIC.len()] == MAGIC[..] {
            let profile = u16::from_le_bytes([bytes[6], bytes[7]]);
            if profile != REQUIRED_PROFILE {
                return Err(Refusal::OpaqueProfileUnsupported(profile));
            }
            let header = OpaqueHeader { profile, major: bytes[8], minor: bytes[9] };
            let fields = parse_tlv(&bytes[HEADER_SIZE..], true)?;
            return Ok(Self { header: Some(header), fields });
        }
        Ok(Self { header: None, fields: parse_tlv(bytes, false)? })
    }
}

/// `parse_tlv_entries`, `spdm_opaque_data_parser.cpp:126-180`.
fn parse_tlv(bytes: &[u8], has_value_type: bool) -> Result<Vec<OpaqueField>, Refusal> {
    let short = || Refusal::OpaqueData("truncated entry");
    let mut r = Reader::new(bytes);
    let mut fields = Vec::new();
    while r.remaining() > 0 {
        let field_type = u16::try_from(r.le(2).ok_or_else(short)?).map_err(|_| short())?;
        let value_type = if has_value_type {
            u16::try_from(r.le(2).ok_or_else(short)?).map_err(|_| short())?
        } else {
            0
        };
        let size = r.le_len(2).ok_or_else(short)?;
        let data = r.take(size).ok_or_else(short)?.to_vec();
        fields.push(OpaqueField { field_type, value_type, data });
    }
    Ok(fields)
}

/// A typed field value: `GpuParsedOpaqueFieldData`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldValue {
    /// A byte vector, every type but two.
    Bytes(Vec<u8>),
    /// MSRSCNT: little-endian u32 counters.
    Counters(Vec<u32>),
    /// SWITCH_PDI: 8-byte PDIs.
    Pdis(Vec<[u8; 8]>),
}

/// A typed field and its value type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpuField {
    /// The value.
    pub value: FieldValue,
    /// DataValueType, 0 in the legacy format.
    pub value_type: u16,
}

/// The GPU's mode, from FEATURE_FLAG.
///
/// The meaning is libnvat's, `include/nv_attestation/gpu/evidence.h:99-103`:
/// 0 MPT, 1 SPT, 2 PPCIE. nv-local-gpu-verifier reads 0 as SPT and 1 as MPT
/// (`attestation/spdm_msrt_resp_msg.py:371-375`): the two NVIDIA tools agree
/// on PPCIE only, and no published vector shows a GPU in MPT. This crate
/// follows the C++; the lot that turns the mode into a claim keeps that
/// reserve until a real MPT vector settles it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpuMode {
    /// Multi-GPU passthrough (FEATURE_FLAG 0, as libnvat reads it).
    Mpt,
    /// Single-GPU passthrough (FEATURE_FLAG 1, as libnvat reads it).
    Spt,
    /// Protected PCIe (FEATURE_FLAG 2).
    Ppcie,
    /// Any other value: libnvat names it "invalid" (`evidence.cpp:649-656`)
    /// and refuses nothing.
    Unknown(u64),
}

/// The typed opaque data: `GpuOpaqueDataParser`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GpuOpaque {
    fields: BTreeMap<u16, GpuField>,
    version: Option<u64>,
}

impl GpuOpaque {
    /// Type the TLV list: `GpuOpaqueDataParser::create`,
    /// `gpu_opaque_data_parser.cpp:211-301`.
    ///
    /// The version is the header's major in the NVDAOD format, and an
    /// OPAQUE_DATA_VERSION entry is then ignored; in the legacy format it is the
    /// OPAQUE_DATA_VERSION entry (the last one, little-endian, at most 8 bytes),
    /// absent when there is none, which libnvat reads as 0. A type seen twice
    /// keeps its last value (`m_fields[type] = ...`, :298).
    ///
    /// # Errors
    ///
    /// [`Refusal::OpaqueVersionUnsupported`] above version 2;
    /// [`Refusal::OpaqueData`] for a version entry over 8 bytes, MSRSCNT not a
    /// multiple of 4, SWITCH_PDI not a multiple of 8.
    pub fn from_raw(raw: &RawOpaque) -> Result<Self, Refusal> {
        let version = if let Some(h) = raw.header {
            Some(u64::from(h.major))
        } else {
            let mut version = None;
            for f in raw.fields.iter().filter(|f| f.field_type == field::OPAQUE_DATA_VERSION) {
                if f.data.len() > MAX_LE_FIELD {
                    return Err(Refusal::OpaqueData("OPAQUE_DATA_VERSION longer than 8 bytes"));
                }
                version = Some(le_u64(&f.data));
            }
            version
        };
        if let Some(v) = version {
            if v > MAX_OPAQUE_DATA_VERSION {
                return Err(Refusal::OpaqueVersionUnsupported(v));
            }
        }
        let mut fields = BTreeMap::new();
        for f in &raw.fields {
            let value = match f.field_type {
                field::MSRSCNT => FieldValue::Counters(counters(&f.data)?),
                field::SWITCH_PDI => FieldValue::Pdis(pdis(&f.data)?),
                _ => FieldValue::Bytes(f.data.clone()),
            };
            fields.insert(f.field_type, GpuField { value, value_type: f.value_type });
        }
        Ok(Self { fields, version })
    }

    /// The field of this type, if present.
    #[must_use]
    pub fn field(&self, field_type: u16) -> Option<&GpuField> {
        self.fields.get(&field_type)
    }

    /// The types present, in order.
    #[must_use]
    pub fn types(&self) -> Vec<u16> {
        self.fields.keys().copied().collect()
    }

    /// The bytes of a byte-vector field: `get_byte_vector`, which finds no
    /// field when the type holds counters or PDIs.
    #[must_use]
    pub fn bytes(&self, field_type: u16) -> Option<&[u8]> {
        match self.fields.get(&field_type).map(|f| &f.value) {
            Some(FieldValue::Bytes(b)) => Some(b),
            _ => None,
        }
    }

    /// The opaque data version: `None` when the legacy format carries none
    /// (libnvat: 0).
    #[must_use]
    pub const fn version(&self) -> Option<u64> {
        self.version
    }

    fn text(&self, field_type: u16, name: &'static str) -> Result<Option<String>, Refusal> {
        self.bytes(field_type).map(|b| text_of(b, name)).transpose()
    }

    /// DRIVER_VERSION: `evidence.cpp:397-411`, the bytes up to the first NUL.
    ///
    /// # Errors
    ///
    /// [`Refusal::OpaqueData`] when the bytes are not UTF-8.
    pub fn driver_version(&self) -> Result<Option<String>, Refusal> {
        self.text(field::DRIVER_VERSION, "DRIVER_VERSION is not UTF-8")
    }

    /// VBIOS_VERSION, formatted as libnvat does ([`format_vbios`]).
    ///
    /// # Errors
    ///
    /// [`Refusal::OpaqueData`] when the field is shorter than two bytes.
    pub fn vbios_version(&self) -> Result<Option<String>, Refusal> {
        self.bytes(field::VBIOS_VERSION).map(format_vbios).transpose()
    }

    /// PROJECT (`evidence.cpp:529-542`).
    ///
    /// # Errors
    ///
    /// [`Refusal::OpaqueData`] when the bytes are not UTF-8.
    pub fn project(&self) -> Result<Option<String>, Refusal> {
        self.text(field::PROJECT, "PROJECT is not UTF-8")
    }

    /// PROJECT_SKU (`evidence.cpp:544-558`).
    ///
    /// # Errors
    ///
    /// [`Refusal::OpaqueData`] when the bytes are not UTF-8.
    pub fn project_sku(&self) -> Result<Option<String>, Refusal> {
        self.text(field::PROJECT_SKU, "PROJECT_SKU is not UTF-8")
    }

    /// CHIP_SKU (`evidence.cpp:560-573`).
    ///
    /// # Errors
    ///
    /// [`Refusal::OpaqueData`] when the bytes are not UTF-8.
    pub fn chip_sku(&self) -> Result<Option<String>, Refusal> {
        self.text(field::CHIP_SKU, "CHIP_SKU is not UTF-8")
    }

    /// CHIP_INFO (`evidence.cpp:501-519`).
    ///
    /// # Errors
    ///
    /// [`Refusal::OpaqueData`] when the bytes are not UTF-8.
    pub fn chip_info(&self) -> Result<Option<String>, Refusal> {
        self.text(field::CHIP_INFO, "CHIP_INFO is not UTF-8")
    }

    /// NVDEC0_STATUS, its first byte (`evidence.cpp:588-602`).
    ///
    /// # Errors
    ///
    /// [`Refusal::OpaqueData`] when the field is empty, where libnvat's
    /// `at(0)` throws.
    pub fn nvdec0_status(&self) -> Result<Option<u8>, Refusal> {
        self.bytes(field::NVDEC0_STATUS)
            .map(|b| b.first().copied().ok_or(Refusal::OpaqueData("NVDEC0_STATUS is empty")))
            .transpose()
    }

    /// The FWID, if the opaque data carries one (`evidence.cpp:476-489`).
    #[must_use]
    pub fn fwid(&self) -> Option<&[u8]> {
        self.bytes(field::FWID)
    }

    /// MSRSCNT's counters.
    #[must_use]
    pub fn measurement_counters(&self) -> Option<&[u32]> {
        match self.fields.get(&field::MSRSCNT).map(|f| &f.value) {
            Some(FieldValue::Counters(c)) => Some(c),
            _ => None,
        }
    }

    /// The switch PDIs, each byte-reversed, upper-case hexadecimal, sorted and
    /// unique: `evidence.cpp:451-474`. Empty without SWITCH_PDI.
    #[must_use]
    pub fn switch_pdis(&self) -> Vec<String> {
        let Some(FieldValue::Pdis(pdis)) = self.fields.get(&field::SWITCH_PDI).map(|f| &f.value) else {
            return Vec::new();
        };
        let unique: std::collections::BTreeSet<String> = pdis.iter().map(|pdi| hex_of(pdi.iter().rev(), true)).collect();
        unique.into_iter().collect()
    }

    /// FEATURE_FLAG, little-endian (`evidence.cpp:624-647`).
    ///
    /// # Errors
    ///
    /// [`Refusal::OpaqueData`] over 8 bytes: libnvat logs and reads on, past
    /// what a u64 holds; this crate refuses.
    pub fn feature_flag(&self) -> Result<Option<u64>, Refusal> {
        self.bytes(field::FEATURE_FLAG)
            .map(|b| {
                if b.len() > MAX_LE_FIELD {
                    Err(Refusal::OpaqueData("FEATURE_FLAG longer than 8 bytes"))
                } else {
                    Ok(le_u64(b))
                }
            })
            .transpose()
    }

    /// The mode, read only from opaque data version 1 on:
    /// `LocalGpuVerifier::add_gpu_mode_claim`, `src/gpu/verify.cpp:436-458`.
    ///
    /// # Errors
    ///
    /// [`Refusal::OpaqueFieldMissing`] when version 1 or later carries no
    /// FEATURE_FLAG (libnvat fails there too); the errors of
    /// [`GpuOpaque::feature_flag`].
    pub fn mode(&self) -> Result<Option<GpuMode>, Refusal> {
        if self.version.unwrap_or(0) < MIN_VERSION_FOR_FEATURE_FLAG {
            return Ok(None);
        }
        let flag = self.feature_flag()?.ok_or(Refusal::OpaqueFieldMissing("FEATURE_FLAG"))?;
        Ok(Some(match flag {
            0 => GpuMode::Mpt,
            1 => GpuMode::Spt,
            2 => GpuMode::Ppcie,
            other => GpuMode::Unknown(other),
        }))
    }

    /// The driver's RIM identifier: `get_driver_rim_id`, `evidence.cpp:491-526`.
    /// `NV_GPU_DRIVER_GH100_<version>` on Hopper; on Blackwell
    /// `NV_GPU_CC_DRIVER_<CHIP_INFO>_<version>`, or `GB100` without CHIP_INFO.
    /// A pure function: nothing is fetched.
    ///
    /// # Errors
    ///
    /// [`Refusal::ArchitectureUnknown`] on Rubin (libnvat:
    /// `GpuArchitectureNotSupported`); [`Refusal::OpaqueFieldMissing`] without
    /// DRIVER_VERSION.
    pub fn driver_rim_id(&self, arch: Architecture) -> Result<String, Refusal> {
        let driver = self.driver_version()?.ok_or(Refusal::OpaqueFieldMissing("DRIVER_VERSION"))?;
        match arch {
            Architecture::Hopper => Ok(format!("NV_GPU_DRIVER_GH100_{driver}")),
            // evidence.cpp:503-507: without CHIP_INFO, GB100.
            Architecture::Blackwell => {
                let chip = self.chip_info()?.unwrap_or_else(|| "GB100".to_string());
                Ok(format!("NV_GPU_CC_DRIVER_{chip}_{driver}"))
            }
            Architecture::Rubin => Err(Refusal::ArchitectureUnknown(arch.as_str().to_string())),
        }
    }

    /// The VBIOS's RIM identifier: `get_vbios_rim_id`, `evidence.cpp:528-586`:
    /// `NV_GPU_VBIOS_<PROJECT>_<PROJECT_SKU>_<CHIP_SKU>_<VBIOS without dots>`.
    ///
    /// # Errors
    ///
    /// [`Refusal::OpaqueFieldMissing`] when one of the four fields is absent.
    pub fn vbios_rim_id(&self) -> Result<String, Refusal> {
        let project = self.project()?.ok_or(Refusal::OpaqueFieldMissing("PROJECT"))?;
        let project_sku = self.project_sku()?.ok_or(Refusal::OpaqueFieldMissing("PROJECT_SKU"))?;
        let chip_sku = self.chip_sku()?.ok_or(Refusal::OpaqueFieldMissing("CHIP_SKU"))?;
        let vbios = self.vbios_version()?.ok_or(Refusal::OpaqueFieldMissing("VBIOS_VERSION"))?;
        Ok(format!("NV_GPU_VBIOS_{project}_{project_sku}_{chip_sku}_{}", vbios.replace('.', "")))
    }
}

/// `std::string(bytes)` then `remove_null_terminators`, which cuts at the first
/// NUL (`include/nv_attestation/utils.h:375-381`).
fn text_of(bytes: &[u8], not_utf8: &'static str) -> Result<String, Refusal> {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8(bytes[..end].to_vec()).map_err(|_| Refusal::OpaqueData(not_utf8))
}

/// Two hexadecimal digits per byte.
fn hex_of<'a>(bytes: impl Iterator<Item = &'a u8>, upper: bool) -> String {
    use std::fmt::Write as _;
    bytes.fold(String::new(), |mut out, b| {
        let _ = if upper { write!(out, "{b:02X}") } else { write!(out, "{b:02x}") };
        out
    })
}

/// MSRSCNT: `parse_msr_count_internal`, `gpu_opaque_data_parser.cpp:147-172`.
fn counters(bytes: &[u8]) -> Result<Vec<u32>, Refusal> {
    if !bytes.len().is_multiple_of(4) {
        return Err(Refusal::OpaqueData("MSRSCNT is not a multiple of 4 bytes"));
    }
    Ok(bytes.as_chunks::<4>().0.iter().map(|c| u32::from_le_bytes(*c)).collect())
}

/// SWITCH_PDI: `parse_switch_pdis_internal`, `gpu_opaque_data_parser.cpp:174-197`.
fn pdis(bytes: &[u8]) -> Result<Vec<[u8; 8]>, Refusal> {
    if !bytes.len().is_multiple_of(8) {
        return Err(Refusal::OpaqueData("SWITCH_PDI is not a multiple of 8 bytes"));
    }
    Ok(bytes.as_chunks::<8>().0.to_vec())
}

/// The VBIOS version as libnvat writes it (`get_vbios_version`).
///
/// `evidence.cpp:425-447`: the bytes reversed, written in hexadecimal; then
/// the right half of that string followed by the two characters just before
/// its middle ("why is this done? if someone ever finds out, pls update this
/// comment", `evidence.cpp:430`), in pairs separated by dots, upper case.
/// `00 a5 00 96 01 00 00 00` (the Hopper 590.12 vectors) gives `96.00.A5.00.01`,
/// the value NVIDIA's own `gpu_evidence.json` writes beside it.
///
/// # Errors
///
/// [`Refusal::OpaqueData`] under two bytes, where libnvat's `substr` throws.
pub fn format_vbios(raw: &[u8]) -> Result<String, Refusal> {
    if raw.len() < 2 {
        return Err(Refusal::OpaqueData("VBIOS_VERSION shorter than 2 bytes"));
    }
    let hex = hex_of(raw.iter().rev(), false);
    let half = hex.len() / 2;
    let rotated = format!("{}{}", &hex[half..], &hex[half - 2..half]);
    let pairs: Vec<&str> = rotated.as_bytes().chunks(2).filter_map(|p| std::str::from_utf8(p).ok()).collect();
    Ok(pairs.join(".").to_uppercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spdm::{Response, REQUEST_LEN};
    use crate::vectors;

    fn opaque_of(v: &vectors::Vector) -> (RawOpaque, GpuOpaque) {
        let resp = Response::parse(&v.report[REQUEST_LEN..], 96).expect(v.name);
        let raw = RawOpaque::parse(&resp.opaque).expect(v.name);
        let gpu = GpuOpaque::from_raw(&raw).expect(v.name);
        (raw, gpu)
    }

    #[test]
    fn legacy_opaque_of_the_hopper_590_vector_reads_its_fields_as_the_cpp_does() {
        let v = vectors::nvat_multi_gpu_hopper().remove(0);
        let (raw, o) = opaque_of(&v);
        assert_eq!(raw.header, None, "legacy format: no NVDAOD header");
        assert_eq!(o.types(), vec![3, 4, 6, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 34, 36]);
        assert_eq!(o.driver_version(), Ok(Some("590.12".into())));
        assert_eq!(o.vbios_version(), Ok(Some("96.00.A5.00.01".into())));
        assert_eq!(o.project(), Ok(Some("G520".into())));
        assert_eq!(o.project_sku(), Ok(Some("0200".into())));
        assert_eq!(o.chip_sku(), Ok(Some("885".into())));
        assert_eq!(o.chip_info(), Ok(None));
        assert_eq!(o.version(), Some(1));
        assert_eq!(o.mode(), Ok(Some(GpuMode::Ppcie)), "FEATURE_FLAG 2");
        assert_eq!(o.nvdec0_status(), Ok(Some(0x55)));
        assert_eq!(o.measurement_counters().map(<[u32]>::len), Some(64));
        assert_eq!(
            o.switch_pdis(),
            ["03DBA23B3C11BD8A", "3A53B743D811E977", "666E93E19DEC7D2D", "9AE3BEBA9E673275"],
            "18 PDIs, four distinct, each byte-reversed (measured with Python)"
        );
        assert_eq!(o.fwid().map(|f| (f.len(), hex::encode(&f[..4]))), Some((48, "956ecf09".to_string())));
    }

    #[test]
    fn the_hopper_550_vector_has_no_opaque_version_so_no_mode_is_read() {
        let (_, o) = opaque_of(&vectors::hopper_550());
        assert_eq!(o.types(), vec![3, 4, 6, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21], "neither 34 nor 36");
        assert_eq!(o.version(), None);
        assert_eq!(o.mode(), Ok(None), "gpu/verify.cpp:439-442: no version, no mode");
        assert_eq!(o.driver_version(), Ok(Some("550.90.07".into())));
        assert_eq!(o.vbios_version(), Ok(Some("96.00.9F.00.01".into())));
        assert_eq!(o.project(), Ok(Some("1010".into())));
        assert_eq!(o.project_sku(), Ok(Some("0200".into())));
        assert_eq!(o.chip_sku(), Ok(Some("882".into())));
        assert_eq!(o.driver_rim_id(Architecture::Hopper).as_deref(), Ok("NV_GPU_DRIVER_GH100_550.90.07"));
        assert_eq!(o.vbios_rim_id().as_deref(), Ok("NV_GPU_VBIOS_1010_0200_882_96009F0001"));
    }

    #[test]
    fn the_rubin_vector_is_the_nvdaod_format_version_2_with_typed_fields() {
        let (raw, o) = opaque_of(&vectors::rubin_cmw());
        assert_eq!(raw.header, Some(OpaqueHeader { profile: 0, major: 2, minor: 0 }));
        assert_eq!(raw.fields.len(), 18);
        let value_type = |t| o.field(t).map(|f| f.value_type);
        assert_eq!(value_type(field::DRIVER_VERSION), Some(0x86));
        assert_eq!(value_type(field::FEATURE_FLAG), Some(0x85));
        assert_eq!(value_type(field::FWID), Some(0x1));
        assert_eq!(o.version(), Some(2), "the header's major; the entry 34 (0x0200) is ignored");
        assert_eq!(o.driver_version(), Ok(Some("620.54".into())));
        assert_eq!(o.chip_info(), Ok(Some("GR100".into())));
        assert_eq!(o.project(), Ok(Some("G550".into())));
        // FEATURE_FLAG 1: SPT as libnvat reads it (evidence.h:99-103); MPT as
        // nv-local-gpu-verifier reads it (spdm_msrt_resp_msg.py:371-375).
        assert_eq!(o.feature_flag(), Ok(Some(1)));
        assert_eq!(o.mode(), Ok(Some(GpuMode::Spt)));
        assert_eq!(o.fwid().map(|f| hex::encode(&f[..4])), Some("773d715f".to_string()));
        assert_eq!(o.driver_rim_id(Architecture::Rubin), Err(Refusal::ArchitectureUnknown("RUBIN".into())));
    }

    #[test]
    fn an_nvdaod_profile_other_than_zero_and_a_version_above_two_are_refused() {
        let v = vectors::rubin_cmw();
        let resp = Response::parse(&v.report[REQUEST_LEN..], 96).expect("rubin");
        let mut profile = resp.opaque.clone();
        profile[6] = 1;
        assert_eq!(RawOpaque::parse(&profile), Err(Refusal::OpaqueProfileUnsupported(1)));
        let mut major = resp.opaque;
        major[8] = 3;
        let raw = RawOpaque::parse(&major).expect("parses");
        assert_eq!(GpuOpaque::from_raw(&raw), Err(Refusal::OpaqueVersionUnsupported(3)));
        // The Hopper 590 opaque with its version entry made 9 bytes long.
        let hopper = vectors::nvat_multi_gpu_hopper().remove(0);
        let resp = Response::parse(&hopper.report[REQUEST_LEN..], 96).expect("hopper");
        let mut raw = RawOpaque::parse(&resp.opaque).expect("hopper opaque");
        for f in raw.fields.iter_mut().filter(|f| f.field_type == field::OPAQUE_DATA_VERSION) {
            f.data = vec![1, 0, 0, 0, 0, 0, 0, 0, 0];
        }
        assert_eq!(
            GpuOpaque::from_raw(&raw),
            Err(Refusal::OpaqueData("OPAQUE_DATA_VERSION longer than 8 bytes"))
        );
    }

    #[test]
    fn the_blackwell_gsp_vector_falls_back_to_gb100_for_its_driver_rim_id() {
        let (_, o) = opaque_of(&vectors::blackwell_gsp());
        assert_eq!(o.version(), Some(0));
        assert_eq!(o.feature_flag(), Ok(None));
        assert_eq!(o.chip_info(), Ok(None));
        assert_eq!(o.driver_version(), Ok(Some("575.32".into())));
        assert_eq!(o.vbios_version(), Ok(Some("97.00.88.00.0F".into())));
        assert_eq!(o.project(), Ok(Some("G525".into())));
        assert_eq!(o.project_sku(), Ok(Some("0220".into())));
        assert_eq!(o.chip_sku(), Ok(Some("886".into())));
        assert_eq!(o.mode(), Ok(None), "version 0 is below 1");
        assert_eq!(o.driver_rim_id(Architecture::Blackwell).as_deref(), Ok("NV_GPU_CC_DRIVER_GB100_575.32"));
        assert_eq!(o.vbios_rim_id().as_deref(), Ok("NV_GPU_VBIOS_G525_0220_886_970088000F"));
    }

    #[test]
    fn the_vbios_formatting_and_rim_ids_match_the_cpp_on_three_hand_computed_values() {
        // The 8 raw bytes of each vector's VBIOS_VERSION, and the string worked
        // out by hand from evidence.cpp:425-447. For the first: reversed and in
        // hexadecimal, 000000019600a500; its right half 9600a500, then the two
        // characters before the middle, 01; in pairs, upper case. The first
        // value is also the one NVIDIA writes as `vbios_version` beside each
        // evidence of ppcie-verifier-sdk-cpp's gpu_evidence.json.
        let cases: [(&[u8], &str); 3] = [
            (&[0x00, 0xa5, 0x00, 0x96, 0x01, 0x00, 0x00, 0x00], "96.00.A5.00.01"),
            (&[0x00, 0x9f, 0x00, 0x96, 0x01, 0x00, 0x00, 0x00], "96.00.9F.00.01"),
            (&[0x00, 0x88, 0x00, 0x97, 0x0f, 0x00, 0x00, 0x00], "97.00.88.00.0F"),
        ];
        for (raw, want) in cases {
            assert_eq!(format_vbios(raw).as_deref(), Ok(want));
        }
        assert!(format_vbios(&[0x01]).is_err());
        let gpu_evidence = vectors::nvtrust_ppcie();
        assert!(gpu_evidence.iter().all(|v| v.declared_vbios.as_deref() == Some("96.00.A5.00.01")));
    }

    #[test]
    fn msrscnt_and_switch_pdi_of_a_wrong_size_are_refused() {
        assert_eq!(counters(&[1, 0, 0, 0, 2, 0, 0, 0]), Ok(vec![1, 2]), "positive control");
        assert_eq!(counters(&[0; 3]), Err(Refusal::OpaqueData("MSRSCNT is not a multiple of 4 bytes")));
        assert_eq!(counters(&[0; 5]), Err(Refusal::OpaqueData("MSRSCNT is not a multiple of 4 bytes")));
        assert_eq!(pdis(&[0; 16]).map(|p| p.len()), Ok(2), "positive control");
        assert_eq!(pdis(&[0; 7]), Err(Refusal::OpaqueData("SWITCH_PDI is not a multiple of 8 bytes")));
    }

    #[test]
    fn a_feature_flag_over_eight_bytes_and_a_version_one_without_feature_flag_are_refused() {
        let entry = |field_type, data: &[u8]| OpaqueField { field_type, value_type: 0, data: data.to_vec() };
        let typed = |fields: Vec<OpaqueField>| GpuOpaque::from_raw(&RawOpaque { header: None, fields }).expect("typed");
        let version_one = entry(field::OPAQUE_DATA_VERSION, &[1]);
        let ppcie = typed(vec![version_one.clone(), entry(field::FEATURE_FLAG, &[2, 0, 0, 0, 0, 0, 0, 0])]);
        assert_eq!(ppcie.mode(), Ok(Some(GpuMode::Ppcie)), "positive control: eight bytes");
        let nine = typed(vec![version_one.clone(), entry(field::FEATURE_FLAG, &[2, 0, 0, 0, 0, 0, 0, 0, 0])]);
        assert_eq!(nine.feature_flag(), Err(Refusal::OpaqueData("FEATURE_FLAG longer than 8 bytes")));
        assert_eq!(nine.mode(), Err(Refusal::OpaqueData("FEATURE_FLAG longer than 8 bytes")));
        let without = typed(vec![version_one]);
        assert_eq!(without.feature_flag(), Ok(None));
        assert_eq!(without.mode(), Err(Refusal::OpaqueFieldMissing("FEATURE_FLAG")));
        // Below version 1 the flag is not read at all (gpu/verify.cpp:439-442).
        let version_zero = typed(vec![entry(field::OPAQUE_DATA_VERSION, &[0])]);
        assert_eq!(version_zero.mode(), Ok(None));
    }
}
