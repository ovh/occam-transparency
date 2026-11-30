//! The SPDM 1.1 GET_MEASUREMENTS request and MEASUREMENTS response a GPU
//! attestation report is made of.
//!
//! Ported from libnvat 2.0.0 (attestation-sdk `11b2bfeb`):
//! `nv-attestation-sdk-cpp/src/spdm/spdm_req.cpp:29-77` (the request),
//! `src/spdm/spdm_resp.cpp:65-186` (the response) and
//! `src/spdm/spdm_measurement_records.cpp:32-175` (the measurement record), the
//! constants of `include/nv_attestation/spdm/utils.h` (`SPDM_VERSION_1_1` 0x11,
//! `SPDM_REQ_CODE_GET_MEASUREMENTS` 0xe0, `SPDM_RES_CODE_MEASUREMENTS` 0x60) and
//! `spdm_measurement_records.hpp:89` (`kMeasurementSpecificationDmtf` 1).
//! Checked against nv-local-gpu-verifier 2.7.3 (nvtrust `858ada9a`),
//! `attestation/spdm_msrt_req_msg.py:37-52` and `spdm_msrt_resp_msg.py`. Every
//! committed vector begins `11 e0 01 ff` and its response `11 60 00 00`.
//!
//! The report is the request (37 bytes) followed by the response, signature
//! included (`src/gpu/evidence.cpp:363-376`, `attestation/__init__.py:61-91`).

use std::collections::BTreeMap;

use crate::refusal::Refusal;

/// SPDM version 1.1, the only one NVIDIA's GPUs answer with.
pub const SPDM_VERSION_1_1: u8 = 0x11;
/// The request code GET_MEASUREMENTS.
pub const GET_MEASUREMENTS: u8 = 0xE0;
/// The response code MEASUREMENTS.
pub const MEASUREMENTS: u8 = 0x60;
/// The nonce length of a request and of a response.
pub const NONCE_LEN: usize = 32;
/// The request's length: version, code, param1, param2, nonce, slot.
pub const REQUEST_LEN: usize = 37;
/// `kMeasurementSpecificationDmtf`: every block is DMTF-specified.
const MEASUREMENT_SPECIFICATION_DMTF: u8 = 1;

/// A bounds-checked little-endian reader: the `can_read_buffer`,
/// `checked_assign` and `read_little_endian` helpers of libnvat
/// (`include/nv_attestation/spdm/utils.h`, `include/nv_attestation/utils.h:421-436`).
#[derive(Debug)]
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub(crate) const fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// The next `n` bytes, or `None` when fewer remain.
    pub(crate) fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let out = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(out)
    }

    pub(crate) fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    /// An unsigned little-endian integer of `n` bytes, `n` at most 8.
    pub(crate) fn le(&mut self, n: usize) -> Option<u64> {
        self.take(n).map(le_u64)
    }

    /// An unsigned little-endian length of `n` bytes, `n` at most 3.
    pub(crate) fn le_len(&mut self, n: usize) -> Option<usize> {
        self.le(n).and_then(|v| usize::try_from(v).ok())
    }
}

/// `read_little_endian` over a whole slice of at most 8 bytes.
pub(crate) fn le_u64(bytes: &[u8]) -> u64 {
    bytes.iter().rev().fold(0, |acc, b| (acc << 8) | u64::from(*b))
}

/// A SPDM 1.1 GET_MEASUREMENTS request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// SPDMVersion, 0x11.
    pub version: u8,
    /// RequestResponseCode, GET_MEASUREMENTS.
    pub code: u8,
    /// Param1.
    pub param1: u8,
    /// Param2.
    pub param2: u8,
    /// The nonce the verifier chose: the bytes this crate compares.
    pub nonce: [u8; NONCE_LEN],
    /// SlotIDParam.
    pub slot_id: u8,
}

impl Request {
    /// Parse the 37 bytes of a request: `spdm_req.cpp:29-77`.
    ///
    /// # Errors
    ///
    /// [`Refusal::SpdmRequest`] when the length is not 37, the version not 1.1
    /// or the code not GET_MEASUREMENTS.
    pub fn parse(bytes: &[u8]) -> Result<Self, Refusal> {
        if bytes.len() != REQUEST_LEN {
            return Err(Refusal::SpdmRequest("length is not 37 bytes"));
        }
        let mut r = Reader::new(bytes);
        let short = || Refusal::SpdmRequest("truncated");
        let version = r.u8().ok_or_else(short)?;
        if version != SPDM_VERSION_1_1 {
            return Err(Refusal::SpdmRequest("version is not SPDM 1.1"));
        }
        let code = r.u8().ok_or_else(short)?;
        if code != GET_MEASUREMENTS {
            return Err(Refusal::SpdmRequest("code is not GET_MEASUREMENTS"));
        }
        let param1 = r.u8().ok_or_else(short)?;
        let param2 = r.u8().ok_or_else(short)?;
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(r.take(NONCE_LEN).ok_or_else(short)?);
        let slot_id = r.u8().ok_or_else(short)?;
        if r.remaining() != 0 {
            return Err(Refusal::SpdmRequest("trailing bytes"));
        }
        Ok(Self { version, code, param1, param2, nonce, slot_id })
    }
}

/// One DMTF measurement value: `DmtfMeasurementBlock::parse`,
/// `spdm_measurement_records.cpp:32-54`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmtfBlock {
    /// DMTFSpecMeasurementValueType.
    pub value_type: u8,
    /// DMTFSpecMeasurementValue.
    pub value: Vec<u8>,
}

/// The measurement record of a response: blocks by index (1 to 255).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MeasurementRecord {
    /// Every block, by its index.
    pub blocks: BTreeMap<u8, DmtfBlock>,
}

impl MeasurementRecord {
    /// Parse `n` blocks out of `record`: `spdm_measurement_records.cpp:83-175`.
    ///
    /// # Errors
    ///
    /// [`Refusal::MeasurementRecord`] for an index 0, a specification other
    /// than DMTF, a block that runs past the record, an index seen twice, or
    /// bytes left once the `n` blocks are read.
    pub fn parse(record: &[u8], n: u8) -> Result<Self, Refusal> {
        // spdm_measurement_records.cpp:142-153.
        if n == 0 && !record.is_empty() {
            return Err(Refusal::MeasurementRecord("record present with no block"));
        }
        if n > 0 && record.is_empty() {
            return Err(Refusal::MeasurementRecord("blocks announced with no record"));
        }
        let mut out = Self::default();
        let mut r = Reader::new(record);
        for _ in 0..n {
            let (index, block) = parse_block(&mut r)?;
            // spdm_measurement_records.cpp:131-137.
            if out.blocks.insert(index, block).is_some() {
                return Err(Refusal::MeasurementRecord("duplicate index"));
            }
        }
        // spdm_measurement_records.cpp:166-172.
        if r.remaining() != 0 {
            return Err(Refusal::MeasurementRecord("record not entirely consumed"));
        }
        Ok(out)
    }
}

/// One measurement block: `parse_measurement_block`,
/// `spdm_measurement_records.cpp:83-139`.
fn parse_block(r: &mut Reader<'_>) -> Result<(u8, DmtfBlock), Refusal> {
    let short = || Refusal::MeasurementRecord("truncated block");
    let index = r.u8().ok_or_else(short)?;
    if index < 1 {
        return Err(Refusal::MeasurementRecord("index 0"));
    }
    let specification = r.u8().ok_or_else(short)?;
    if specification != MEASUREMENT_SPECIFICATION_DMTF {
        return Err(Refusal::MeasurementRecord("specification is not DMTF"));
    }
    let size = r.le_len(2).ok_or_else(short)?;
    let measurement = r.take(size).ok_or_else(short)?;
    // DmtfMeasurementBlock::create(measurement, 0): the value is read from the
    // start of the measurement; like libnvat, bytes after it are not checked.
    let mut m = Reader::new(measurement);
    let dmtf_short = || Refusal::MeasurementRecord("truncated DMTF value");
    let value_type = m.u8().ok_or_else(dmtf_short)?;
    let value_size = m.le_len(2).ok_or_else(dmtf_short)?;
    let value = m.take(value_size).ok_or_else(dmtf_short)?.to_vec();
    Ok((index, DmtfBlock { value_type, value }))
}

/// A SPDM 1.1 MEASUREMENTS response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// SPDMVersion, 0x11.
    pub version: u8,
    /// RequestResponseCode, MEASUREMENTS.
    pub code: u8,
    /// Param1.
    pub param1: u8,
    /// Param2.
    pub param2: u8,
    /// NumberOfBlocks, never 0.
    pub number_of_blocks: u8,
    /// MeasurementRecordLength.
    pub record_len: usize,
    /// The parsed measurement record.
    pub record: MeasurementRecord,
    /// The responder's nonce.
    pub nonce: [u8; NONCE_LEN],
    /// OpaqueData, unparsed: [`crate::opaque`] reads it.
    pub opaque: Vec<u8>,
    /// The signature, `signature_len` bytes.
    pub signature: Vec<u8>,
}

impl Response {
    /// Parse a response whose signature is `signature_len` bytes:
    /// `spdm_resp.cpp:65-186`.
    ///
    /// # Errors
    ///
    /// [`Refusal::SpdmResponse`] for a wrong version or code, no block, a
    /// truncated field or bytes after the signature;
    /// [`Refusal::MeasurementRecord`] for a malformed record.
    pub fn parse(bytes: &[u8], signature_len: usize) -> Result<Self, Refusal> {
        let mut r = Reader::new(bytes);
        let short = |what| move || Refusal::SpdmResponse(what);
        let version = r.u8().ok_or_else(short("truncated version"))?;
        if version != SPDM_VERSION_1_1 {
            return Err(Refusal::SpdmResponse("version is not SPDM 1.1"));
        }
        let code = r.u8().ok_or_else(short("truncated code"))?;
        if code != MEASUREMENTS {
            return Err(Refusal::SpdmResponse("code is not MEASUREMENTS"));
        }
        let param1 = r.u8().ok_or_else(short("truncated param1"))?;
        let param2 = r.u8().ok_or_else(short("truncated param2"))?;
        let number_of_blocks = r.u8().ok_or_else(short("truncated NumberOfBlocks"))?;
        // spdm_resp.cpp:114-117.
        if number_of_blocks == 0 {
            return Err(Refusal::SpdmResponse("NumberOfBlocks is 0"));
        }
        // spdm_resp.cpp:119-128: three bytes, little-endian.
        let record_len = r.le_len(3).ok_or_else(short("truncated MeasurementRecordLength"))?;
        let record_bytes = r.take(record_len).ok_or_else(short("truncated MeasurementRecord"))?;
        let record = MeasurementRecord::parse(record_bytes, number_of_blocks)?;
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(r.take(NONCE_LEN).ok_or_else(short("truncated nonce"))?);
        // spdm_resp.cpp:150-158: two bytes, little-endian.
        let opaque_len = r.le_len(2).ok_or_else(short("truncated OpaqueLength"))?;
        let opaque = r.take(opaque_len).ok_or_else(short("truncated OpaqueData"))?.to_vec();
        let signature = r.take(signature_len).ok_or_else(short("truncated signature"))?.to_vec();
        // spdm_resp.cpp:180-183.
        if r.remaining() != 0 {
            return Err(Refusal::SpdmResponse("trailing bytes"));
        }
        Ok(Self {
            version,
            code,
            param1,
            param2,
            number_of_blocks,
            record_len,
            record,
            nonce,
            opaque,
            signature,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vectors;

    #[test]
    fn spdm_request_of_the_hopper_vector_is_version_1_1_get_measurements_with_its_nonce() {
        let v = vectors::hopper_550();
        let req = Request::parse(&v.report[..REQUEST_LEN]).expect("the request");
        assert_eq!((req.version, req.code, req.param1, req.param2), (0x11, 0xE0, 0x01, 0xFF));
        assert_eq!(
            hex::encode(req.nonce),
            "931d8dd0add203ac3d8b4fbde75e115278eefcdceac5b87671a748f32364dfcb"
        );
        assert_eq!(req.slot_id, 0);
        assert_eq!(Request::parse(&v.report[..36]), Err(Refusal::SpdmRequest("length is not 37 bytes")));
        assert_eq!(Request::parse(&v.report[..38]), Err(Refusal::SpdmRequest("length is not 37 bytes")));
    }

    /// (vector, blocks, record length, opaque length), measured with Python on
    /// 2026-10-12 and written in the manifest.
    fn shapes() -> Vec<(vectors::Vector, u8, usize, usize)> {
        vec![
            (vectors::hopper_550(), 64, 3520, 422),
            (vectors::nvat_multi_gpu_hopper().remove(0), 64, 3520, 579),
            (vectors::blackwell_gsp(), 64, 3520, 426),
            (vectors::blackwell_fsp(), 52, 1842, 0),
            (vectors::rubin_cmw(), 65, 4790, 496),
        ]
    }

    #[test]
    fn spdm_response_of_each_vector_parses_to_its_measured_shape() {
        for (v, blocks, record_len, opaque_len) in shapes() {
            let resp = Response::parse(&v.report[REQUEST_LEN..], 96).expect(v.name);
            assert_eq!(resp.number_of_blocks, blocks, "{}", v.name);
            assert_eq!(resp.record.blocks.len(), usize::from(blocks), "{}", v.name);
            assert_eq!(resp.record_len, record_len, "{}", v.name);
            assert_eq!(resp.opaque.len(), opaque_len, "{}", v.name);
            assert_eq!(resp.signature.len(), 96, "{}", v.name);
            assert_eq!(&resp.signature[..], &v.report[v.report.len() - 96..], "{}", v.name);
            assert!(resp.record.blocks.keys().all(|i| *i >= 1), "{}", v.name);
        }
    }

    #[test]
    fn a_duplicate_block_index_and_a_trailing_byte_are_refused() {
        // Two blocks of index 1, each a DMTF value of one byte.
        let block = [1u8, 1, 4, 0, 1, 1, 0, 0xAA];
        let record: Vec<u8> = block.iter().chain(block.iter()).copied().collect();
        assert_eq!(MeasurementRecord::parse(&record, 2), Err(Refusal::MeasurementRecord("duplicate index")));
        assert_eq!(MeasurementRecord::parse(&block, 1).map(|r| r.blocks.len()), Ok(1));
        assert_eq!(
            MeasurementRecord::parse(&block, 0),
            Err(Refusal::MeasurementRecord("record present with no block"))
        );
        let v = vectors::hopper_550();
        let mut resp = v.report[REQUEST_LEN..].to_vec();
        resp.push(0);
        assert_eq!(Response::parse(&resp, 96), Err(Refusal::SpdmResponse("trailing bytes")));
        let mut no_blocks = v.report[REQUEST_LEN..].to_vec();
        no_blocks[4] = 0;
        assert_eq!(Response::parse(&no_blocks, 96), Err(Refusal::SpdmResponse("NumberOfBlocks is 0")));
    }

    #[test]
    fn a_request_or_response_header_of_another_version_or_code_is_refused() {
        let v = vectors::hopper_550();
        let request = &v.report[..REQUEST_LEN];
        let response = &v.report[REQUEST_LEN..];
        assert!(Request::parse(request).is_ok() && Response::parse(response, 96).is_ok(), "positive control");
        let altered = |bytes: &[u8], at: usize, value: u8| {
            let mut out = bytes.to_vec();
            out[at] = value;
            out
        };
        assert_eq!(Request::parse(&altered(request, 0, 0x10)), Err(Refusal::SpdmRequest("version is not SPDM 1.1")));
        assert_eq!(Request::parse(&altered(request, 1, 0xE1)), Err(Refusal::SpdmRequest("code is not GET_MEASUREMENTS")));
        assert_eq!(
            Response::parse(&altered(response, 0, 0x12), 96),
            Err(Refusal::SpdmResponse("version is not SPDM 1.1"))
        );
        assert_eq!(
            Response::parse(&altered(response, 1, 0x61), 96),
            Err(Refusal::SpdmResponse("code is not MEASUREMENTS"))
        );
    }

    #[test]
    fn a_block_of_index_zero_a_non_dmtf_block_and_an_unconsumed_record_are_refused() {
        // [index][specification][size u16][type][value size u16][value]: a
        // DMTF value of one byte in a block of index 1.
        let block = [1u8, 1, 4, 0, 1, 1, 0, 0xAA];
        assert_eq!(MeasurementRecord::parse(&block, 1).map(|r| r.blocks.len()), Ok(1), "positive control");
        let mut index_zero = block;
        index_zero[0] = 0;
        assert_eq!(MeasurementRecord::parse(&index_zero, 1), Err(Refusal::MeasurementRecord("index 0")));
        let mut not_dmtf = block;
        not_dmtf[1] = 2;
        assert_eq!(MeasurementRecord::parse(&not_dmtf, 1), Err(Refusal::MeasurementRecord("specification is not DMTF")));
        let longer: Vec<u8> = block.iter().copied().chain([0]).collect();
        assert_eq!(MeasurementRecord::parse(&longer, 1), Err(Refusal::MeasurementRecord("record not entirely consumed")));
    }
}
