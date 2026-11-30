//! An SEV-SNP attestation report, or an Intel TDX quote, from inside the
//! guest, via configfs-tsm.
//!
//! # Why this moved here
//!
//! It was written for the agent on 2026-09-14 and lived in
//! `occam-agent/src/quote_engine/sev_snp.rs`. On 2026-09-23 the decision
//! plane needed the same thing for itself: the guest that signs Attestation
//! Results asks the Secure Processor for a report over its own signing key
//! (see [`crate::result_signer_binding`]). Two copies of the configfs
//! dialogue would be two chances to get the interleaving rule below wrong, so
//! there is one, and both callers pass the 64 bytes they want in
//! `REPORT_DATA`.
//!
//! **This function writes `report_data` verbatim.** What goes into it is the
//! caller's binding - `SHA256(user_data) ‖ 0³²` for the agent, the signer
//! binding for the decision plane - and the hardware copies it unchanged.
//! Hashing here as well is exactly the double-hash this repository has
//! already paid for once.
//!
//! Standard library only, so that it type-checks on a workstation without a
//! linker (see `CLAUDE.md`).
//!
//! # Why configfs and not the ioctl
//!
//! `SNP_GET_REPORT` on `/dev/sev-guest` needs `unsafe`, `libc` ioctl plumbing
//! and struct-layout assumptions; configfs-tsm lets the kernel own the
//! marshalling. `deployment/snp/snp-lab.sh` established on 2026-09-14 that this
//! path yields a 1184-byte report on an EPYC 9135. The ioctl path is not
//! implemented, and a kernel without configfs-tsm fails rather than
//! degrading to anything.
//!
//! # TDX (2026-10-01)
//!
//! The same dialogue serves a TD: the provider is `tdx_guest`, and `outblob`
//! is not the TD report but the **quote** - the kernel asks the host's Quote
//! Generation Service through `GetQuote`, which QEMU forwards to the socket
//! it was given. That is how the quote in
//! `verifier-svc/tests/fixtures/intel/live/` was read on 2026-09-30 (a Xeon
//! 6527P, `/var/run/tdx-qgs/qgs.socket`): 5243 bytes, the signature data
//! followed by zero bytes outside every declared length, which the verifier
//! accepts. One dialogue, two providers: [`snp_report`] and [`tdx_quote`]
//! differ only in the provider they require and the shortest answer they
//! take.

use std::io::Write as _;
use std::path::Path;

/// Where the kernel exposes attestation reports without an ioctl.
pub const TSM_REPORT_DIR: &str = "/sys/kernel/config/tsm/report";

/// An SNP attestation report, version 2 through 5: at least this long.
pub const SNP_REPORT_MIN_LEN: usize = 1184;

/// A TDX quote, version 4: at least this long.
///
/// The 48-byte header, the 584-byte TD report body and the 4-byte
/// signature-data length, before any signature. Anything shorter is not a
/// quote; a real one is several kilobytes, its PCK chain included.
pub const TDX_QUOTE_MIN_LEN: usize = 48 + 584 + 4;

/// Which TEE must answer, and the shortest answer it may give.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Provider {
    SevGuest,
    TdxGuest,
}

impl Provider {
    /// The name the kernel writes in the entry's `provider` file.
    const fn name(self) -> &'static str {
        match self {
            Self::SevGuest => "sev_guest",
            Self::TdxGuest => "tdx_guest",
        }
    }

    /// What this provider's answer comes from, in a refusal's words.
    const fn what(self) -> &'static str {
        match self {
            Self::SevGuest => "an SEV-SNP guest",
            Self::TdxGuest => "a TDX guest",
        }
    }

    const fn min_len(self) -> usize {
        match self {
            Self::SevGuest => SNP_REPORT_MIN_LEN,
            Self::TdxGuest => TDX_QUOTE_MIN_LEN,
        }
    }

    /// The kernel module without which configfs-tsm offers no entry.
    const fn module(self) -> &'static str {
        match self {
            Self::SevGuest => "sev-guest",
            Self::TdxGuest => "tdx-guest",
        }
    }
}

/// Why no report was obtained. The reason always travels with it.
///
/// Five defects in one session were invisible because an error's text never
/// reached any output (`map_err(|_| …)`, a `#[source]` with no `Display`).
/// So this carries its reason as a `String` that `Display` prints, and the
/// callers are expected to print it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TsmError(pub String);

impl std::fmt::Display for TsmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TsmError {}

/// Whether configfs-tsm is mounted and offers report entries.
#[must_use]
pub fn is_available() -> bool {
    Path::new(TSM_REPORT_DIR).is_dir()
}

/// Ask the Secure Processor for a report carrying `report_data`, verbatim.
///
/// # Errors
///
/// [`TsmError`] naming the step that failed: configfs absent, a provider that
/// is not `sev_guest`, the entry not creatable, `inblob` not writable,
/// `outblob` not readable, or a report shorter than [`SNP_REPORT_MIN_LEN`].
pub fn snp_report(report_data: &[u8; 64]) -> Result<Vec<u8>, TsmError> {
    report(Provider::SevGuest, report_data)
}

/// Ask the TDX module, through the host's Quote Generation Service, for a
/// quote carrying `report_data`, verbatim.
///
/// # Errors
///
/// [`TsmError`] naming the step that failed: configfs absent, a provider that
/// is not `tdx_guest`, the entry not creatable, `inblob` not writable,
/// `outblob` not readable - which is how a host without a reachable QGS
/// answers - or a quote shorter than [`TDX_QUOTE_MIN_LEN`].
pub fn tdx_quote(report_data: &[u8; 64]) -> Result<Vec<u8>, TsmError> {
    report(Provider::TdxGuest, report_data)
}

/// The dialogue both providers share, in a directory of its own.
fn report(provider: Provider, report_data: &[u8; 64]) -> Result<Vec<u8>, TsmError> {
    let base = Path::new(TSM_REPORT_DIR);
    if !base.is_dir() {
        return Err(TsmError(format!(
            "configfs-tsm is not available at {TSM_REPORT_DIR}: load the {} module and \
             ensure configfs is mounted. No ioctl path is implemented as an alternative.",
            provider.module()
        )));
    }

    // One directory per call. configfs report entries are global state: two
    // concurrent callers sharing one would interleave their inblob writes and
    // each could read the other's outblob - a report bound to someone else's
    // nonce, or someone else's key, which is precisely the evidence this
    // product exists to make impossible.
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let dir = base.join(format!("occam-{}-{unique}", std::process::id()));

    std::fs::create_dir(&dir)
        .map_err(|e| TsmError(format!("creating {}: {e}", dir.display())))?;

    let report = exchange(&dir, provider, report_data);

    // configfs entries are removed with rmdir. Leaking one per call would
    // eventually refuse new reports, so this runs whether or not the exchange
    // succeeded. The failure is returned to nobody - the report, if any, is
    // still good - so it is written to stderr rather than dropped.
    if let Err(e) = std::fs::remove_dir(&dir) {
        eprintln!(
            "tsm_report: could not remove configfs-tsm report entry {}: {e}",
            dir.display()
        );
    }

    report
}

/// Write `inblob`, read `outblob`, in a directory the caller owns.
fn exchange(dir: &Path, expected: Provider, inblob: &[u8; 64]) -> Result<Vec<u8>, TsmError> {
    // The provider names which TEE answered. Each hands back a very different
    // structure, which the other's parser would misread field by field rather
    // than refuse.
    if let Ok(provider) = std::fs::read_to_string(dir.join("provider")) {
        let provider = provider.trim();
        if !provider.is_empty() && !provider.starts_with(expected.name()) {
            return Err(TsmError(format!(
                "configfs-tsm provider is {provider:?}, not {}: this is not {}",
                expected.name(),
                expected.what()
            )));
        }
    }

    // One write of exactly 64 bytes. configfs takes the whole buffer per
    // write and the kernel rejects a short one.
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .open(dir.join("inblob"))
        .map_err(|e| TsmError(format!("opening inblob: {e}")))?;
    f.write_all(inblob)
        .map_err(|e| TsmError(format!("writing inblob: {e}")))?;
    drop(f);

    let report = std::fs::read(dir.join("outblob"))
        .map_err(|e| TsmError(format!("reading outblob: {e}")))?;

    if report.len() < expected.min_len() {
        return Err(TsmError(format!(
            "outblob returned {} bytes, expected at least {} from {}",
            report.len(),
            expected.min_len(),
            expected.name()
        )));
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The error a machine without configfs-tsm gets must say where it looked
    /// and what to do. Only meaningful where configfs-tsm is absent, which is
    /// every test machine this repository has.
    #[test]
    fn without_configfs_the_refusal_names_the_path() {
        if is_available() {
            return;
        }
        let err = snp_report(&[0u8; 64]).unwrap_err();
        assert!(err.to_string().contains(TSM_REPORT_DIR), "{err}");
    }

    /// A short `outblob` is refused rather than handed to a parser that would
    /// read past its end. Exercised against a plain directory standing in for
    /// the configfs entry: the dialogue is files, so it can be.
    #[test]
    fn a_short_outblob_is_refused_with_its_length() {
        let dir = std::env::temp_dir().join(format!("occam-tsm-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("inblob"), b"").unwrap();
        std::fs::write(dir.join("outblob"), vec![0u8; 100]).unwrap();
        std::fs::write(dir.join("provider"), "sev_guest\n").unwrap();

        let err = exchange(&dir, Provider::SevGuest, &[7u8; 64]).unwrap_err();
        assert!(err.to_string().contains("100 bytes"), "{err}");
        // And the 64 bytes went in verbatim: this function must not hash.
        assert_eq!(std::fs::read(dir.join("inblob")).unwrap(), vec![7u8; 64]);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_foreign_provider_is_refused_by_name() {
        let dir = std::env::temp_dir().join(format!("occam-tsm-prov-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("provider"), "tdx_guest\n").unwrap();

        let err = exchange(&dir, Provider::SevGuest, &[0u8; 64]).unwrap_err();
        assert!(err.to_string().contains("tdx_guest"), "{err}");

        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The other way round: an SEV-SNP guest is not a TDX guest.
    #[test]
    fn a_tdx_request_refuses_an_snp_provider_by_name() {
        let dir = std::env::temp_dir().join(format!("occam-tsm-tdxprov-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("provider"), "sev_guest\n").unwrap();

        let err = exchange(&dir, Provider::TdxGuest, &[0u8; 64]).unwrap_err();
        assert!(err.to_string().contains("\"sev_guest\", not tdx_guest"), "{err}");

        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A TDX quote shorter than its header, body and signature length is
    /// refused with its length; one that long comes back whole, and the 64
    /// bytes went in unhashed.
    #[test]
    fn a_tdx_quote_is_held_to_its_own_minimum() {
        let dir = std::env::temp_dir().join(format!("occam-tsm-tdxlen-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("inblob"), b"").unwrap();
        std::fs::write(dir.join("provider"), "tdx_guest\n").unwrap();

        std::fs::write(dir.join("outblob"), vec![0u8; TDX_QUOTE_MIN_LEN - 1]).unwrap();
        let err = exchange(&dir, Provider::TdxGuest, &[9u8; 64]).unwrap_err();
        assert!(err.to_string().contains(&format!("{} bytes", TDX_QUOTE_MIN_LEN - 1)), "{err}");

        std::fs::write(dir.join("outblob"), vec![0xCD; TDX_QUOTE_MIN_LEN]).unwrap();
        let quote = exchange(&dir, Provider::TdxGuest, &[9u8; 64]).unwrap();
        assert_eq!(quote.len(), TDX_QUOTE_MIN_LEN);
        assert_eq!(std::fs::read(dir.join("inblob")).unwrap(), vec![9u8; 64]);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The quote read on a real TD on 2026-09-30 clears the TDX minimum, and
    /// is a version 4 quote of TEE type TDX.
    #[test]
    fn the_real_tdx_quote_clears_the_tdx_minimum() {
        let quote: &[u8] =
            include_bytes!("../../verifier-svc/tests/fixtures/intel/live/tdx-quote-v4-gnr-6527p.dat");
        assert!(quote.len() >= TDX_QUOTE_MIN_LEN, "{}", quote.len());
        assert_eq!(u16::from_le_bytes([quote[0], quote[1]]), 4, "a version 4 quote");
        assert_eq!(u32::from_le_bytes([quote[4], quote[5], quote[6], quote[7]]), 0x81, "TEE type TDX");
    }

    #[test]
    fn a_full_length_report_comes_back_whole() {
        let dir = std::env::temp_dir().join(format!("occam-tsm-full-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("inblob"), b"").unwrap();
        std::fs::write(dir.join("outblob"), vec![0xAB; SNP_REPORT_MIN_LEN]).unwrap();

        let report = exchange(&dir, Provider::SevGuest, &[0u8; 64]).unwrap();
        assert_eq!(report.len(), SNP_REPORT_MIN_LEN);

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
