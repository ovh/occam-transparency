//! AMD SEV-SNP attestation report generation.
//!
//! On real hardware, this module opens `/dev/sev-guest` and uses the
//! `SNP_GET_REPORT` ioctl to obtain an attestation report signed by
//! the AMD Secure Processor.
//!
//! A synthetic generator exists for tests only, behind the `test-mocks`
//! feature. It is not compiled into a release build, and the production
//! path fails rather than falling back to it.

use async_trait::async_trait;
use occam_shared::{AgentError, TeeType};

use super::QuoteEngine;

/// SEV-SNP **guest** device paths.
///
/// `/dev/sev-guest` is the guest interface, created by the `sev-guest`
/// module inside a confidential VM. It is the only device that can produce
/// an attestation report.
///
/// `/dev/sev` was listed here until 2026-09, on the belief that kernel 6.x
/// had consolidated the two. It had not: `/dev/sev` is the **host** device
/// created by the `ccp` module on any EPYC with a Platform Security
/// Processor, and it exists whether or not SEV-SNP is enabled and whether
/// or not any confidential guest is running. Probing it meant every EPYC
/// host detected itself as a SEV-SNP guest, enrolled, and produced evidence
/// that proved nothing about anything.
///
/// `deployment/host/host-audit.sh` has always tested `/dev/sev-guest` only; this now
/// agrees with it.
const SEV_GUEST_DEVICES: &[&str] = &["/dev/sev-guest"];

/// [`SEV_GUEST_DEVICES`], for [`super::detect_tee_type`]: the same list, not
/// a second one.
pub const DEVICE_PATHS: &[&str] = SEV_GUEST_DEVICES;

/// SEV-SNP attestation report engine.
///
/// Generates SEV-SNP attestation reports via the guest firmware.
/// The report contains `REPORT_DATA` (64 bytes) which holds the user
/// data for binding to a CSR or GPU report.
#[derive(Debug)]
pub struct SevSnpQuoteEngine {
    /// Whether real hardware is available (false = mock mode).
    hardware_available: bool,
}

impl SevSnpQuoteEngine {
    /// Create a new SEV-SNP quote engine.
    ///
    /// Auto-detects whether real SEV-SNP hardware is present.
    #[must_use]
    pub fn new() -> Self {
        Self {
            hardware_available: Self::probe(),
        }
    }

    /// Probe for SEV-SNP device availability.
    #[must_use]
    pub fn probe() -> bool {
        SEV_GUEST_DEVICES
            .iter()
            .any(|dev| std::path::Path::new(dev).exists())
    }

    /// Return the first available device path, or `None`.
    fn device_path() -> Option<&'static str> {
        SEV_GUEST_DEVICES
            .iter()
            .copied()
            .find(|dev| std::path::Path::new(dev).exists())
    }

    /// Generate a mock SEV-SNP attestation report.
    ///
    /// Fields are written at the byte offsets defined by the AMD SEV-SNP ABI
    /// specification (rev 1.55+), matching what `snp_verifier.rs` reads:
    ///
    /// ```text
    /// 0x000  version        (4 B)
    /// 0x004  guest_svn      (4 B)
    /// 0x008  policy         (8 B)
    /// 0x010  family_id      (16 B)
    /// 0x020  image_id       (16 B)
    /// 0x034  sig_algo       (4 B)
    /// 0x090  measurement    (48 B)
    /// 0x0E0  id_key_digest  (48 B)
    /// 0x50   report_data    (64 B)  ← sha256(user_data), per ABI rev 1.55
    /// 0x1A0  chip_id        (64 B)  ← all zeros → TcbStatus::Unknown (ok)
    /// 0x2A0  signature      (144 B) ← r and s, 72-byte fields each
    /// ```
    ///
    /// Total buffer: 1184 bytes (SNP_MIN_REPORT_LEN).
    #[cfg(any(test, feature = "test-mocks"))]
    fn generate_mock_report(user_data: &[u8; 64]) -> Vec<u8> {
        let mut report = vec![0u8; 1184];

        // 0x000 version = 2
        report[0x000..0x004].copy_from_slice(&2u32.to_le_bytes());
        // 0x004 guest_svn = 1
        report[0x004..0x008].copy_from_slice(&1u32.to_le_bytes());
        // 0x008 policy - bit 1 set (reserved must-be-one), no debug bit
        report[0x008..0x010].copy_from_slice(&0x02u64.to_le_bytes());
        // 0x010 family_id (16 bytes)
        let family_id = occam_shared::crypto::sha256(b"occam-family");
        report[0x010..0x020].copy_from_slice(&family_id[..16]);
        // 0x020 image_id (16 bytes)
        let image_id = occam_shared::crypto::sha256(b"occam-image");
        report[0x020..0x030].copy_from_slice(&image_id[..16]);
        // 0x034 sig_algo = 1 (ECDSA P-384)
        report[0x034..0x038].copy_from_slice(&1u32.to_le_bytes());

        // 0x090 measurement (48 bytes - first 32 from sha256, rest zeros)
        let measurement = occam_shared::crypto::sha256(b"mock-snp-measurement-occam");
        report[0x090..0x090 + 32].copy_from_slice(&measurement);

        // 0x0E0 id_key_digest (48 bytes - first 32 from sha256, rest zeros)
        let id_key = occam_shared::crypto::sha256(b"mock-snp-id-key-occam");
        report[0x0E0..0x0E0 + 32].copy_from_slice(&id_key);

        // 0x50 report_data (64 bytes) - sha256(user_data), which is what the
        // verifier compares. REPORT_DATA is at 0x50 in the AMD ABI;
        // 0x140 is REPORT_ID, a firmware-chosen value.
        let user_data_hash = occam_shared::crypto::sha256(user_data);
        report[0x50..0x50 + 32].copy_from_slice(&user_data_hash);

        // 0x1A0 chip_id (64 bytes) - all zeros → VCEK cache miss → TcbStatus::Unknown

        // 0x2A0 signature: r and s each occupy a 72-byte field holding 48
        // little-endian significant bytes, so s begins at 0x2A0 + 72.
        //
        // This wrote s at 0x2A0 + 48 until 2026-09-15, matching the same
        // mistake in snp_verifier.rs. A fixture that encodes a layout no
        // hardware produces cannot contradict the code it stands in for,
        // and neither side could have caught the other.
        let sig_r = occam_shared::crypto::sha256(b"mock-snp-sig-r-occam");
        let sig_s = occam_shared::crypto::sha256(b"mock-snp-sig-s-occam");
        report[0x2A0..0x2A0 + 32].copy_from_slice(&sig_r); // r, in its field
        report[0x2A0 + 72..0x2A0 + 72 + 32].copy_from_slice(&sig_s); // s, in its own

        report
    }
}

impl Default for SevSnpQuoteEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl QuoteEngine for SevSnpQuoteEngine {
    fn tee_type(&self) -> TeeType {
        TeeType::SevSnp
    }

    async fn generate_quote(&self, user_data: &[u8; 64]) -> Result<Vec<u8>, AgentError> {
        if !self.hardware_available {
            return Err(AgentError::TeeDeviceUnavailable {
                device: Self::device_path()
                    .unwrap_or(SEV_GUEST_DEVICES[0])
                    .to_string(),
            });
        }
        generate_hardware_report(user_data)
    }

    fn is_available(&self) -> bool {
        self.hardware_available
    }

    fn device_path(&self) -> &'static str {
        Self::device_path().unwrap_or(SEV_GUEST_DEVICES[0])
    }
}

fn snp_failed(reason: String) -> AgentError {
    AgentError::QuoteGenerationFailed {
        tee_type: "SEV-SNP".to_string(),
        reason,
    }
}

/// What the 64 bytes of `REPORT_DATA` must contain for this evidence to
/// verify.
///
/// **`sha256(user_data)`, not `user_data`.** The verifier computes
/// `sha256(user_data)` from the value it was given and compares it against
/// `report_data[..32]` in constant time (`snp_verifier.rs:781`). Hardware
/// writes into `REPORT_DATA` exactly the 64 bytes handed to it, so passing
/// `user_data` straight through would produce a genuine report, correctly
/// signed by the AMD Secure Processor, that fails the binding check every
/// time - and fails it in a way that reads as broken hardware.
///
/// This is the shape of defect this repository keeps finding: two ends that
/// must agree, agreeing nowhere. The mock in `generate_mock_report` already
/// hashes; that it did and the hardware path did not could not be noticed
/// while the hardware path returned an error instead of a report.
///
/// Since 2026-10-01 the rule is `occam_shared::quote_report_data`, which the
/// TDX engine and the three verifiers call too.
fn report_data_for(user_data: &[u8; 64]) -> [u8; 64] {
    occam_shared::quote_report_data::for_user_data(user_data)
}

/// Generate a report using real SEV-SNP hardware, via configfs-tsm.
///
/// Implemented 2026-09-14, after `deployment/snp/snp-lab.sh` produced a genuine
/// report on an EPYC 9135 (Turin) and confirmed by measurement that
/// `REPORT_DATA` sits at 0x50 - where this repository had placed it by
/// reading alone since 2026-09-02.
///
/// The configfs dialogue itself moved to [`occam_shared::tsm_report`] on
/// 2026-09-23, when the decision plane needed a report over its own signing
/// key. What stays here is what is the agent's own: the binding it writes.
fn generate_hardware_report(user_data: &[u8; 64]) -> Result<Vec<u8>, AgentError> {
    occam_shared::tsm_report::snp_report(&report_data_for(user_data))
        .map_err(|e| snp_failed(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mock_report_version() {
        let user_data = [0u8; 64];
        let report = SevSnpQuoteEngine::generate_mock_report(&user_data);
        // First 4 bytes should be version 2.
        let version = u32::from_le_bytes([report[0], report[1], report[2], report[3]]);
        assert_eq!(version, 2);
    }

    #[test]
    fn test_mock_report_contains_user_data_hash() {
        let mut user_data = [0u8; 64];
        user_data[0] = 0xDE;
        user_data[63] = 0xAD;
        let report = SevSnpQuoteEngine::generate_mock_report(&user_data);

        // REPORT_DATA is at 0x50 = 80 (AMD SEV-SNP ABI rev 1.55).
        // The mock stores sha256(user_data) there so the verifier binding check passes.
        let expected = occam_shared::crypto::sha256(&user_data);
        assert_eq!(&report[0x50..0x50 + 32], &expected[..]);
    }

    #[tokio::test]
    async fn test_sev_snp_engine_without_hardware_refuses() {
        // This test used to assert that a report came back when no hardware
        // was present, because `generate_quote` fell through to the
        // synthetic generator. It no longer does: an agent that cannot
        // reach a TEE device fails instead of fabricating evidence, so the
        // contract to test is the refusal.
        let engine = SevSnpQuoteEngine {
            hardware_available: false,
        };
        let user_data = [0x42u8; 64];
        let err = engine.generate_quote(&user_data).await.unwrap_err();
        assert!(
            matches!(err, occam_shared::AgentError::TeeDeviceUnavailable { .. }),
            "expected TeeDeviceUnavailable, got {err:?}"
        );
    }

    /// The agent and the verifier must agree on what REPORT_DATA carries.
    ///
    /// The verifier hashes the user data it was given and compares against
    /// `report_data[..32]` (`snp_verifier.rs:781`). Hardware copies `inblob`
    /// into REPORT_DATA verbatim, so the agent has to hash before writing.
    /// Get this wrong and the report is genuine, correctly signed, and
    /// rejected every time - which reads as broken hardware, not as a bug.
    ///
    /// This test is the only place that agreement is checked without a TEE.
    #[test]
    fn report_data_carries_the_hash_the_verifier_recomputes() {
        let mut user_data = [0u8; 64];
        user_data[0] = 0xDE;
        user_data[63] = 0xAD;

        let blob = report_data_for(&user_data);
        let expected = occam_shared::crypto::sha256(&user_data);

        assert_eq!(
            &blob[..32],
            &expected[..],
            "the first 32 bytes must be sha256(user_data), not user_data"
        );
        assert!(
            blob[32..].iter().all(|b| *b == 0),
            "the remaining 32 bytes must be zero: the verifier reads only [..32], and anything else here changes the evidence without being checked"
        );
        assert_ne!(
            &blob[..32],
            &user_data[..32],
            "writing user_data straight through is the failure this guards"
        );
    }

    /// The mock and the hardware path must place REPORT_DATA identically.
    ///
    /// They diverged silently while the hardware path returned an error
    /// instead of a report: nothing compared them.
    #[test]
    fn mock_and_hardware_agree_on_report_data() {
        let user_data = [0x5Au8; 64];
        let mock = SevSnpQuoteEngine::generate_mock_report(&user_data);
        let blob = report_data_for(&user_data);
        assert_eq!(
            &mock[0x50..0x50 + 32],
            &blob[..32],
            "mock and hardware must bind user data the same way"
        );
    }

    #[test]
    fn test_sev_snp_tee_type() {
        let engine = SevSnpQuoteEngine::new();
        assert_eq!(engine.tee_type(), TeeType::SevSnp);
    }
}
