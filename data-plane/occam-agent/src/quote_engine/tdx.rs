//! Intel TDX quote generation.
//!
//! On real hardware the quote comes from configfs-tsm
//! (`occam_shared::tsm_report::tdx_quote`): the kernel's `tdx_guest` driver
//! obtains the TD report and has the host's Quote Generation Service sign
//! it, through the socket QEMU was given. Implemented 2026-10-01; the
//! dialogue is the one that read the quote in
//! `verifier-svc/tests/fixtures/intel/live/` on a Xeon 6527P the day before.
//!
//! For tests, a synthetic quote with the same layout, behind `test-mocks`.

use async_trait::async_trait;
use occam_shared::{AgentError, TeeType};

use super::QuoteEngine;

/// TDX guest device path (kernel 6.2+).
const TDX_GUEST_DEVICE: &str = "/dev/tdx_guest";

/// TDX guest device path (legacy / config-fs).
const TDX_GUEST_DEVICE_LEGACY: &str = "/dev/tdx-guest";

/// Every TDX guest device path, in probing order; [`super::detect_tee_type`]
/// reads the same list as [`TdxQuoteEngine::probe`].
pub const DEVICE_PATHS: &[&str] = &[TDX_GUEST_DEVICE, TDX_GUEST_DEVICE_LEGACY];

/// Intel TDX quote engine.
///
/// Generates TDX quotes via the TDX module. The quote contains
/// `REPORTDATA` (64 bytes) which holds the user data for binding
/// to a CSR or GPU report.
#[derive(Debug)]
pub struct TdxQuoteEngine {
    /// Whether real hardware is available (false = mock mode).
    hardware_available: bool,
}

impl TdxQuoteEngine {
    /// Create a new TDX quote engine.
    ///
    /// Auto-detects whether real TDX hardware is present.
    #[must_use]
    pub fn new() -> Self {
        Self {
            hardware_available: Self::probe(),
        }
    }

    /// Probe for TDX device availability.
    #[must_use]
    pub fn probe() -> bool {
        DEVICE_PATHS
            .iter()
            .any(|dev| std::path::Path::new(dev).exists())
    }

    /// Generate a mock TDX quote.
    ///
    /// The mock quote has a structure inspired by a real TDX v4 quote:
    /// - Header (48 bytes) - Intel's DCAP quote header
    /// - TD Report body containing REPORTDATA
    /// - Signature
    #[cfg(any(test, feature = "test-mocks"))]
    fn generate_mock_quote(user_data: &[u8; 64]) -> Vec<u8> {
        let mut quote = Vec::with_capacity(1024);

        // Quote header (48 bytes) - TDX uses DCAP v4 format.
        let version: u16 = 4; // TDX quote version
        quote.extend_from_slice(&version.to_le_bytes());
        let att_key_type: u16 = 2; // ECDSA-256-with-P256 curve
        quote.extend_from_slice(&att_key_type.to_le_bytes());
        let tee_type: u32 = 0x81; // TDX TEE type
        quote.extend_from_slice(&tee_type.to_le_bytes());
        // QE SVN (2) + PCE SVN (2) + QE Vendor ID (16) + User Data (20)
        quote.extend_from_slice(&[0u8; 40]);

        // TD Report Body (584 bytes for TDX 1.5).
        // TEE_TCB_SVN (16 bytes).
        quote.extend_from_slice(&[0u8; 16]);
        // MRSEAM (48 bytes) - TDX module measurement.
        let mrseam = occam_shared::crypto::sha256(b"mock-tdx-module-seam");
        quote.extend_from_slice(&mrseam);
        quote.extend_from_slice(&[0u8; 16]); // pad to 48
                                             // MRSIGNERSEAM (48 bytes).
        let mrsignerseam = occam_shared::crypto::sha256(b"intel-tdx-signer");
        quote.extend_from_slice(&mrsignerseam);
        quote.extend_from_slice(&[0u8; 16]); // pad to 48
                                             // SEAMATTRIBUTES (8 bytes).
        quote.extend_from_slice(&[0u8; 8]);
        // TDATTRIBUTES (8 bytes).
        quote.extend_from_slice(&[0u8; 8]);
        // XFAM (8 bytes).
        quote.extend_from_slice(&[0u8; 8]);
        // MRTD (48 bytes) - TD measurement (like MRENCLAVE).
        let mrtd = occam_shared::crypto::sha256(b"mock-mrtd-occam-tdx");
        quote.extend_from_slice(&mrtd);
        quote.extend_from_slice(&[0u8; 16]); // pad to 48
                                             // MRCONFIGID (48 bytes).
        quote.extend_from_slice(&[0u8; 48]);
        // MROWNER (48 bytes).
        quote.extend_from_slice(&[0u8; 48]);
        // MROWNERCONFIG (48 bytes).
        quote.extend_from_slice(&[0u8; 48]);
        // RTMR[0] (48 bytes).
        quote.extend_from_slice(&[0u8; 48]);
        // RTMR[1] (48 bytes).
        quote.extend_from_slice(&[0u8; 48]);
        // RTMR[2] (48 bytes).
        quote.extend_from_slice(&[0u8; 48]);
        // RTMR[3] (48 bytes).
        quote.extend_from_slice(&[0u8; 48]);

        // REPORTDATA (64 bytes) - the binding the hardware path writes. It
        // was `user_data` unhashed until 2026-10-01, which no verifier accepts.
        quote.extend_from_slice(&occam_shared::quote_report_data::for_user_data(user_data));

        // Quote signature (mock ECDSA - 64 bytes).
        let sig_data_len: u32 = 64;
        quote.extend_from_slice(&sig_data_len.to_le_bytes());
        let sig = occam_shared::crypto::sha256(&quote);
        quote.extend_from_slice(&sig);
        quote.extend_from_slice(&sig); // r + s

        quote
    }
}

impl Default for TdxQuoteEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl QuoteEngine for TdxQuoteEngine {
    fn tee_type(&self) -> TeeType {
        TeeType::Tdx
    }

    async fn generate_quote(&self, user_data: &[u8; 64]) -> Result<Vec<u8>, AgentError> {
        if !self.hardware_available {
            return Err(AgentError::TeeDeviceUnavailable {
                device: TDX_GUEST_DEVICE.to_string(),
            });
        }
        generate_hardware_quote(user_data)
    }

    fn is_available(&self) -> bool {
        self.hardware_available
    }

    fn device_path(&self) -> &'static str {
        TDX_GUEST_DEVICE
    }
}

/// Generate a quote using real TDX hardware.
///
/// This function would:
/// 1. Open `/dev/tdx_guest`
/// 2. Issue `TDX_CMD_GET_REPORT0` ioctl with user data
/// 3. Send the TD Report to the Quote Generation Service (QGS)
/// 4. Return the signed TDX quote
///
/// Not implemented: returns `QuoteGenerationFailed`. Until 2026-09 it
/// returned a synthetic quote even when hardware was detected.
/// A quote from the TDX module, signed by the host's Quote Generation
/// Service, whose `REPORT_DATA` binds `user_data` by
/// `occam_shared::quote_report_data` - the rule the verifier checks.
///
/// A host whose QGS is not running, or a QEMU started without a
/// `quote-generation-socket`, fails here when `outblob` is read; the reason
/// travels in the error.
fn generate_hardware_quote(user_data: &[u8; 64]) -> Result<Vec<u8>, AgentError> {
    occam_shared::tsm_report::tdx_quote(&occam_shared::quote_report_data::for_user_data(user_data))
        .map_err(|e| AgentError::QuoteGenerationFailed {
            tee_type: "TDX".to_string(),
            reason: e.to_string(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mock_quote_version() {
        let user_data = [0u8; 64];
        let quote = TdxQuoteEngine::generate_mock_quote(&user_data);
        // First two bytes should be version 4 (little-endian).
        assert_eq!(quote[0], 4);
        assert_eq!(quote[1], 0);
    }

    #[test]
    fn test_mock_quote_tee_type_field() {
        let user_data = [0u8; 64];
        let quote = TdxQuoteEngine::generate_mock_quote(&user_data);
        // TEE type at offset 4, 4 bytes LE = 0x81.
        let tee = u32::from_le_bytes([quote[4], quote[5], quote[6], quote[7]]);
        assert_eq!(tee, 0x81);
    }

    #[tokio::test]
    async fn test_tdx_engine_without_hardware_refuses() {
        // This test used to assert that a quote came back when no hardware
        // was present, because `generate_quote` fell through to the
        // synthetic generator. It no longer does: an agent that cannot
        // reach a TEE device fails instead of fabricating evidence, so the
        // contract to test is the refusal.
        let engine = TdxQuoteEngine {
            hardware_available: false,
        };
        let user_data = [0x42u8; 64];
        let err = engine.generate_quote(&user_data).await.unwrap_err();
        assert!(
            matches!(err, occam_shared::AgentError::TeeDeviceUnavailable { .. }),
            "expected TeeDeviceUnavailable, got {err:?}"
        );
    }

    /// The mock and the hardware path bind `user_data` the same way, and the
    /// way the verifier checks: `REPORT_DATA` at 48 + 520 in a version 4
    /// quote. Until 2026-10-01 the mock wrote `user_data` unhashed.
    #[test]
    fn the_mock_binds_user_data_as_the_verifier_checks() {
        let user_data = [0x5Au8; 64];
        let quote = TdxQuoteEngine::generate_mock_quote(&user_data);
        let report_data = &quote[48 + 520..48 + 520 + 64];
        assert_eq!(report_data, occam_shared::quote_report_data::for_user_data(&user_data));
        assert!(occam_shared::quote_report_data::binds(report_data, &user_data));
    }

    /// Without configfs-tsm - every machine these tests run on - the
    /// hardware path fails with configfs-tsm's own reason, naming the module
    /// to load, instead of the "not implemented" it answered until
    /// 2026-10-01.
    #[test]
    fn the_hardware_path_reports_why_configfs_did_not_answer() {
        if occam_shared::tsm_report::is_available() {
            return;
        }
        let err = generate_hardware_quote(&[0u8; 64]).unwrap_err();
        let text = err.to_string();
        assert!(text.contains(occam_shared::tsm_report::TSM_REPORT_DIR), "{text}");
        assert!(text.contains("tdx-guest"), "{text}");
        assert!(!text.contains("not implemented"), "{text}");
    }

    #[test]
    fn test_tdx_tee_type() {
        let engine = TdxQuoteEngine::new();
        assert_eq!(engine.tee_type(), TeeType::Tdx);
    }
}
