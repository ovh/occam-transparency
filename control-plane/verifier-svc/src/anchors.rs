//! Manufacturer root certificates pinned into the verifier binary.
//!
//! These are the roots every TDX and SEV-SNP verdict ultimately rests
//! on. They are embedded rather than fetched so that a verifier cannot be
//! talked into trusting a root by whoever is answering on the network at the
//! time - including AMD KDS itself, which serves the ARK next to the ASK in
//! the same response it serves the chain to be validated.
//!
//! ## Provenance
//!
//! Fetched by `scripts/fetch_trust_anchors.sh` on 2026-09-06 from
//! `certificates.trustedservices.intel.com` and `kdsintf.amd.com`, over
//! HTTPS. SHA-256 of the files as committed:
//!
//! | File | SHA-256 |
//! |------|---------|
//! | `intel-sgx-root-ca.pem` | `267a851c8d10982685b5f219d9ac2600ba71463569a6541827c2dc9fe9d6d699` |
//! | `amd-milan-chain.pem`   | `22e62f8d2c21a156470145fc75f7b5a377cb053ced3e97f0bd3f8d8ca5941ce6` |
//! | `amd-genoa-chain.pem`   | `e6ecc853fa56d3170a624d40851f98a1036f974b50204ea69e6aec91d777aca3` |
//! | `amd-turin-chain.pem`   | `cc9a52fbed3fbc6e4a0a50149a541a75938f975658909c2a6084767829b36e85` |
//!
//! **These digests have not been compared against fingerprints published by
//! Intel and AMD out of band.** Fetching a root over TLS proves the server
//! was authenticated, not that the root is the one the manufacturer means to
//! publish. Until that comparison is done and recorded here, the pin is a
//! pin to *what this machine downloaded on that day* - better than trusting
//! whatever arrives at runtime, and short of what a trust anchor should be.
//! Tracked in `product-documentation/as-built/known-gaps.md`, step 03.
//!
//! The NVIDIA Device Identity CA, the root of route B's GPU device chains
//! (B300-21b), is not here: it is pinned in `occam-nvidia-evidence` by its
//! whole DER (the user's decision of 2026-10-12), and this module reads it
//! through that crate ([`nvidia_device_root_sha256`]), so that the pin has
//! one copy.
//!
//! ## Coverage
//!
//! AMD serves no `Bergamo` chain - KDS answers 404 - because Bergamo and
//! Siena VCEKs are issued under the Genoa ARK. Milan, Genoa and Turin are
//! therefore the complete set. A SEV-SNP report from a generation not listed
//! here fails closed: there is no anchor for it, so no path terminates.

use std::sync::OnceLock;

use crate::chain::TrustAnchors;

/// Intel SGX Provisioning Certification Root CA. Root of every PCK chain,
/// TDX's included - Intel's name for the root, which stays although SGX was
/// removed from this service on 2026-10-02. ECDSA P-256, self-signed with `ecdsa-with-SHA256`.
const INTEL_SGX_ROOT_CA: &[u8] = include_bytes!("../anchors/intel-sgx-root-ca.pem");

/// AMD KDS `cert_chain` bundles: ASK then ARK, RSA-4096 signed with
/// RSASSA-PSS / SHA-384. Only the ARK - the self-signed certificate - is
/// pinned; see [`TrustAnchors::from_roots`].
const AMD_MILAN_CHAIN: &[u8] = include_bytes!("../anchors/amd-milan-chain.pem");
const AMD_GENOA_CHAIN: &[u8] = include_bytes!("../anchors/amd-genoa-chain.pem");
const AMD_TURIN_CHAIN: &[u8] = include_bytes!("../anchors/amd-turin-chain.pem");

static INTEL: OnceLock<TrustAnchors> = OnceLock::new();
static AMD: OnceLock<TrustAnchors> = OnceLock::new();

/// Roots for Intel PCK chains (TDX).
///
/// If the embedded anchor fails to parse - which can only be a build defect,
/// since the bytes are fixed at compile time - this returns an empty set and
/// every chain is refused. `embedded_intel_anchor_parses` exists so that
/// defect fails the test suite instead of the production verdict.
pub fn intel() -> &'static TrustAnchors {
    INTEL.get_or_init(|| {
        TrustAnchors::from_roots(&[("intel-sgx-root-ca", INTEL_SGX_ROOT_CA)]).unwrap_or_else(|e| {
            tracing::error!(error = %e, "embedded Intel trust anchor is unusable; all TDX chains will be refused");
            TrustAnchors::default()
        })
    })
}

/// The pinned Intel SGX Root CA certificate, PEM.
///
/// For the one check that needs the root as a *certificate* rather than as an
/// anchor: verifying the signature on Intel's root CA revocation list, which
/// the root signs itself. The copy of the root a quote carries is not used for
/// that, because nothing checks that copy's key - path validation stops at the
/// pinned anchor.
#[must_use]
pub const fn intel_root_pem() -> &'static [u8] {
    INTEL_SGX_ROOT_CA
}

/// AMD ARKs, one per processor generation KDS serves.
pub fn amd() -> &'static TrustAnchors {
    AMD.get_or_init(|| {
        TrustAnchors::from_roots(&[
            ("amd-ark-milan", AMD_MILAN_CHAIN),
            ("amd-ark-genoa", AMD_GENOA_CHAIN),
            ("amd-ark-turin", AMD_TURIN_CHAIN),
        ])
        .unwrap_or_else(|e| {
            tracing::error!(error = %e, "embedded AMD trust anchors are unusable; all SEV-SNP chains will be refused");
            TrustAnchors::default()
        })
    })
}

/// The SHA-256 of the pinned NVIDIA Device Identity CA's DER, once the crate
/// that pins it has parsed it and held it to that digest.
///
/// The root lives in `occam-nvidia-evidence` (`anchors::DEVICE_ROOT_PEM`,
/// pinned by its whole DER, decision of 2026-10-12, C-54), with no copy in
/// this service: route B (`gpu_local`, B300-21b) appraises every chain
/// against the crate's own. The service's start logs this value, the one
/// production line that calls the crate, route B being reached by no
/// request before lot B300-22 (route A, NRAS, verifies the GPUs since
/// B300-13).
///
/// # Errors
///
/// The crate's `Refusal::ChainRootNotPinned` when the embedded root does not
/// parse or does not hash to its pin: a build defect, which
/// `the_nvidia_device_root_is_the_crates_pin` turns into a failing suite.
pub fn nvidia_device_root_sha256() -> Result<&'static str, occam_nvidia_evidence::Refusal> {
    occam_nvidia_evidence::anchors::device_root().map(|_| occam_nvidia_evidence::anchors::DEVICE_ROOT_DER_SHA256)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The digest written here, not read from the crate: the pin of
    /// 2026-10-12 (`control-plane/nvidia-evidence/tests/fixtures/nvidia/manifest.json`,
    /// `anchor.der_sha256`).
    #[test]
    fn the_nvidia_device_root_is_the_crates_pin() {
        assert_eq!(
            nvidia_device_root_sha256(),
            Ok("102bf659d5419614c9d8e6aecebc80454eb26b1df6a769ac720b9a690b167b48")
        );
    }

    #[test]
    fn embedded_intel_anchor_parses() {
        let a = TrustAnchors::from_roots(&[("intel", INTEL_SGX_ROOT_CA)]);
        assert!(a.is_ok(), "{a:?}");
        assert_eq!(a.unwrap().len(), 1);
        assert_eq!(intel().len(), 1, "the accessor must expose the same anchor");
    }

    #[test]
    fn embedded_amd_anchors_parse_one_ark_per_generation() {
        // Three generations, three ARKs. Each bundle holds two certificates
        // and exactly one of them is self-signed, so a count of 3 is also
        // the assertion that no ASK slipped in.
        let a = TrustAnchors::from_roots(&[
            ("milan", AMD_MILAN_CHAIN),
            ("genoa", AMD_GENOA_CHAIN),
            ("turin", AMD_TURIN_CHAIN),
        ]);
        assert!(a.is_ok(), "{a:?}");
        assert_eq!(a.unwrap().len(), 3);
        assert_eq!(amd().len(), 3);
    }

    #[test]
    fn an_ask_alone_is_not_an_acceptable_anchor() {
        // The ASK is not self-signed, so a source holding only it must be
        // refused rather than quietly pinned.
        let ask_only = first_pem_block(AMD_MILAN_CHAIN);
        assert!(
            TrustAnchors::from_roots(&[("ask-only", &ask_only)]).is_err(),
            "the ASK was accepted as a trust anchor"
        );
    }

    /// The first PEM block of a bundle. For an AMD KDS chain that is the ASK.
    fn first_pem_block(bundle: &[u8]) -> Vec<u8> {
        const END: &[u8] = b"-----END CERTIFICATE-----";
        let cut = bundle
            .windows(END.len())
            .position(|w| w == END)
            .map_or(bundle.len(), |i| i + END.len());
        bundle[..cut].to_vec()
    }
}
