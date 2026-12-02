//! `POST /enclaves/mrenclaves/compute?vmm=cloud-hypervisor` (lot CH-1,
//! 2026-12-01; written and tested in WSL, not built on the server, not
//! deployed).
//!
//! The SEV-SNP launch digest of a guest Cloud Hypervisor v55.0 launches on
//! KVM from an IGVM file buildigvm `58264592` made of Oak's stage0 (with
//! oCCAM's two patches), its kernel, initrd and command line handed over
//! fw_cfg: `occam_shared::snp_measurement::cloud_hypervisor_launch_measurement`,
//! whose reference (`deployment/snp/ch-snp-model.py`) equalled two real
//! reports on the reference host. The body is the RAW stage0, the file
//! buildigvm was given, never the IGVM file: its pages and SEV metadata are
//! what the IGVM carries, and its SHA-256 is what a launch profile pins.
//!
//! What differs from the QEMU route, each refused by name: no `vcpu_type` and
//! no `vcpu_sig` (this launch's save areas carry `rdx` 0, so no CPU model or
//! signature enters its measurement), `sev_features` 1 or absent (buildigvm's
//! value), a kernel required (stage0 boots the kernel fw_cfg hands it). The
//! root hash is checked in the command line exactly as on the QEMU route
//! (`occam_shared::measured_root`), and the row is `source = build`.
//!
//! What it does not establish, said in `source_ref`: the IGVM file's
//! `--cpucount` equal to `vcpus` and Cloud Hypervisor's `--cpus boot=N` with
//! no `max` above it (a vCPU without a context keeps KVM's reset state, not
//! modelled), fw_cfg's `kernel`, `cmdline` and `initramfs` on, and Cloud
//! Hypervisor v55.0: the host's launch, which the service does not see.

use axum::body::Bytes;
use axum::http::StatusCode;
use uuid::Uuid;

use occam_shared::enclave_role::CLOUD_HYPERVISOR_SOURCE_REF_PREFIX;
use occam_shared::snp_measurement::{
    cloud_hypervisor_launch_measurement, CloudHypervisorGuest, DirectBoot, Measurement,
    CH_HASH_TABLE_GPA, CH_SEV_FEATURES,
};
use occam_shared::OccamErrorCode;

use super::tdx::{foreign_parameter, ComputeTee};
use super::{
    approve_computed, computed_response, parse_sha256, root_hash_or_refusal, whitelist_value,
    ComputeMrenclaveQuery, FIRMWARE_SHA256_MARKER,
};
use crate::middleware::auth::AuditActor;
use crate::rest::error_response;
use crate::AppState;

/// `vmm=`'s spelling of the QEMU launch, the default.
pub(super) const VMM_QEMU: &str = "qemu";

/// `vmm=`'s spelling of a Cloud Hypervisor launch.
pub(super) const VMM_CLOUD_HYPERVISOR: &str = "cloud-hypervisor";

/// What `covers` says of a Cloud Hypervisor launch.
pub(super) const COVERS: &str = "stage0, kernel, initrd, cmdline, VMSA (Cloud Hypervisor launch)";

/// The same, its root hash checked: it ends in the words
/// `measured_root::COVERS_WITH_ROOT` ends with.
pub(super) const COVERS_WITH_ROOT: &str =
    "stage0, kernel, initrd, cmdline, VMSA (Cloud Hypervisor launch), root filesystem (dm-verity)";

/// The launcher `/compute` models.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Vmm {
    /// QEMU and the AmdSev OVMF, the route's behaviour since 2026-09-20.
    Qemu,
    /// Cloud Hypervisor v55.0 and an IGVM stage0 (CH-1).
    CloudHypervisor,
}

/// `vmm`, `qemu` when absent; refused with `tee_type=TDX`, whose
/// measurement has no Cloud Hypervisor model.
pub(super) fn vmm(q: &ComputeMrenclaveQuery, tee: ComputeTee) -> Result<Vmm, String> {
    if tee == ComputeTee::Tdx && q.vmm.is_some() {
        return Err("vmm is a SEV_SNP parameter, refused with tee_type=TDX: a TD measurement is \
                    computed for QEMU's launch only"
            .to_owned());
    }
    match q.vmm.as_deref() {
        None | Some(VMM_QEMU) => Ok(Vmm::Qemu),
        Some(VMM_CLOUD_HYPERVISOR) => Ok(Vmm::CloudHypervisor),
        Some(other) => Err(format!(
            "vmm {other:?}: /compute models {VMM_QEMU} (the default) or {VMM_CLOUD_HYPERVISOR}, \
             spelled so"
        )),
    }
}

/// The query of a Cloud Hypervisor launch, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ChParams {
    /// `--cpus boot=N`, and buildigvm's `--cpucount`.
    pub(super) vcpus: usize,
    /// SHA-256 of the kernel.
    pub(super) kernel: [u8; 32],
    /// SHA-256 of the initrd, when there is one.
    pub(super) initrd: Option<[u8; 32]>,
    /// The command line, byte for byte.
    pub(super) cmdline: String,
}

/// Each parameter refused by its own name, the reason in the message.
pub(super) fn parse(q: &ComputeMrenclaveQuery) -> Result<ChParams, String> {
    foreign_parameter(q, ComputeTee::SevSnp)?;
    let no_cpu = "with vmm=cloud-hypervisor: this launch's save areas carry rdx 0 (buildigvm \
                  58264592's VMSA, which Cloud Hypervisor hands KVM), so no CPU model or \
                  signature enters its measurement";
    if q.vcpu_type.is_some() {
        return Err(format!("vcpu_type is refused {no_cpu}"));
    }
    if q.vcpu_sig.is_some() {
        return Err(format!("vcpu_sig is refused {no_cpu}"));
    }
    if let Some(f) = q.sev_features.filter(|f| *f != CH_SEV_FEATURES) {
        return Err(format!(
            "sev_features {f:#x} with vmm=cloud-hypervisor: buildigvm 58264592 writes \
             {CH_SEV_FEATURES:#x} into the IGVM file's VMSA, the value Cloud Hypervisor gives \
             KVM; send 1 or nothing"
        ));
    }
    let Some(vcpus) = q.vcpus else {
        return Err("vcpus is required: one VMSA page enters the digest per vCPU (--cpus boot=N, \
                    equal to the IGVM file's --cpucount)"
            .to_owned());
    };
    let Some(kernel) = q.kernel_sha256.as_deref() else {
        return Err("kernel_sha256 is required with vmm=cloud-hypervisor: stage0 boots the kernel \
                    Cloud Hypervisor hands it over fw_cfg, and only the hashes table binds it"
            .to_owned());
    };
    let kernel = parse_sha256(kernel, "kernel_sha256")?;
    let initrd = q
        .initrd_sha256
        .as_deref()
        .map(|h| parse_sha256(h, "initrd_sha256"))
        .transpose()?;
    Ok(ChParams {
        vcpus,
        kernel,
        initrd,
        cmdline: q.cmdline.clone().unwrap_or_default(),
    })
}

/// The `source_ref` of a Cloud Hypervisor row: what was computed, from
/// what, and what of the host's launch it assumes. It names the firmware's
/// SHA-256 under `FIRMWARE_SHA256_MARKER`, so `firmware_sha256_of` links the
/// row to the published stage0 as it links a QEMU row to its OVMF. It opens
/// with `enclave_role::CLOUD_HYPERVISOR_SOURCE_REF_PREFIX`, which is how the
/// listings tell an enclave of this launch (`cvm_ch_image`, CH-ROLE).
pub(super) fn source_ref(p: &ChParams, firmware_len: usize, firmware_sha256: &str, covers: &str) -> String {
    format!(
        "{CLOUD_HYPERVISOR_SOURCE_REF_PREFIX}v55.0 SEV-SNP launch of an IGVM file buildigvm \
         58264592 made of the firmware (stage0), firmware {firmware_len} bytes, \
         {FIRMWARE_SHA256_MARKER}{firmware_sha256}, {vcpus} vCPU (--cpus boot={vcpus}, IGVM \
         --cpucount {vcpus}), rdx 0, sev_features {CH_SEV_FEATURES:#x}, fw_cfg kernel, cmdline \
         and initramfs on, hashes table at {CH_HASH_TABLE_GPA:#x}, covers {covers}",
        vcpus = p.vcpus
    )
}

/// What `covers` says, with or without a checked root hash.
pub(super) const fn covers(root_hash: Option<&str>) -> &'static str {
    if root_hash.is_some() {
        COVERS_WITH_ROOT
    } else {
        COVERS
    }
}

/// The digest of `p` over `firmware`, and the firmware's SHA-256, on the
/// blocking pool (as the QEMU route's `measure_off_runtime`).
async fn measure_off_runtime(
    firmware: Bytes,
    p: ChParams,
    tenant_id: Uuid,
) -> Result<(ChParams, Measurement, String), Box<axum::response::Response>> {
    let joined = tokio::task::spawn_blocking(move || {
        let result = measure(&firmware, &p);
        (p, result, hex::encode(occam_shared::crypto::sha256(&firmware)))
    })
    .await;
    match joined {
        Ok((p, Ok(m), sha)) => Ok((p, m, sha)),
        Ok((_, Err(e), _)) => {
            tracing::info!(%tenant_id, error = %e, "Cloud Hypervisor measurement refused");
            Err(Box::new(error_response(
                StatusCode::BAD_REQUEST,
                OccamErrorCode::ValidationFailed,
                &e.to_string(),
            )))
        }
        Err(e) => {
            tracing::error!(%tenant_id, error = %e, "the measurement task did not complete");
            Err(Box::new(error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                OccamErrorCode::ValidationFailed,
                "The measurement could not be computed",
            )))
        }
    }
}

/// The launch digest of `p` over `firmware`: the one call of
/// `occam_shared`'s Cloud Hypervisor sister.
pub(super) fn measure(
    firmware: &[u8],
    p: &ChParams,
) -> Result<Measurement, occam_shared::snp_measurement::MeasurementError> {
    cloud_hypervisor_launch_measurement(&CloudHypervisorGuest {
        firmware,
        vcpus: p.vcpus,
        direct_boot: Some(DirectBoot {
            kernel_sha256: p.kernel,
            initrd_sha256: p.initrd,
            cmdline: p.cmdline.as_str(),
        }),
    })
}

/// `/compute` for `vmm=cloud-hypervisor`: parsed, the root hash checked,
/// computed, then the entry and the row as on the QEMU route
/// (`approve_computed`), the same 201 body (`computed_response`).
pub(super) async fn compute(
    state: &AppState,
    tenant_id: Uuid,
    actor: AuditActor,
    q: &ComputeMrenclaveQuery,
    firmware: Bytes,
) -> axum::response::Response {
    let params = match parse(q) {
        Ok(p) => p,
        Err(m) => {
            tracing::info!(%tenant_id, reason = %m, "Cloud Hypervisor compute refused");
            return error_response(StatusCode::BAD_REQUEST, OccamErrorCode::ValidationFailed, &m);
        }
    };
    // Checked before any digest is computed or anything stored.
    let root_hash = match root_hash_or_refusal(q, &params.cmdline, tenant_id) {
        Ok(h) => h,
        Err(refusal) => return *refusal,
    };
    let root = root_hash.as_deref();
    let firmware_len = firmware.len();
    let (params, measurement, firmware_sha256) =
        match measure_off_runtime(firmware, params, tenant_id).await {
            Ok(done) => done,
            Err(refusal) => return *refusal,
        };
    let stored = whitelist_value(&measurement);
    let covers = covers(root);
    let source_ref = source_ref(&params, firmware_len, &firmware_sha256, covers);
    match approve_computed(state, tenant_id, actor, &stored, &source_ref, covers, root).await {
        Ok(rows_written) => computed_response(
            tenant_id,
            &stored,
            &measurement.hex(),
            rows_written > 0,
            &source_ref,
            covers,
            root,
            &measurement,
        ),
        Err(rendered) => *rendered,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &str = "2f1c0a9e8b7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a3928170615e4d3";

    fn ch_query() -> ComputeMrenclaveQuery {
        ComputeMrenclaveQuery {
            vmm: Some(VMM_CLOUD_HYPERVISOR.to_owned()),
            vcpus: Some(2),
            kernel_sha256: Some("11".repeat(32)),
            initrd_sha256: Some("22".repeat(32)),
            cmdline: Some(format!("console=ttyS0 roothash={ROOT}")),
            ..ComputeMrenclaveQuery::default()
        }
    }

    #[test]
    fn ch1_vmm_defaults_to_qemu_and_names_the_two_it_takes() {
        let mut q = ComputeMrenclaveQuery::default();
        assert_eq!(vmm(&q, ComputeTee::SevSnp), Ok(Vmm::Qemu));
        q.vmm = Some("qemu".to_owned());
        assert_eq!(vmm(&q, ComputeTee::SevSnp), Ok(Vmm::Qemu));
        q.vmm = Some("cloud-hypervisor".to_owned());
        assert_eq!(vmm(&q, ComputeTee::SevSnp), Ok(Vmm::CloudHypervisor));
        assert!(vmm(&q, ComputeTee::Tdx).is_err_and(|m| m.contains("tee_type=TDX")));
        for bad in ["Cloud-Hypervisor", "ch", "firecracker", ""] {
            q.vmm = Some(bad.to_owned());
            assert!(vmm(&q, ComputeTee::SevSnp).is_err_and(|m| m.contains("cloud-hypervisor")), "{bad}");
        }
    }

    #[test]
    fn ch1_a_complete_query_parses() {
        let p = parse(&ch_query()).expect("complete");
        assert_eq!(p.vcpus, 2);
        assert_eq!(p.kernel, [0x11; 32]);
        assert_eq!(p.initrd, Some([0x22; 32]));
        let one = ComputeMrenclaveQuery { sev_features: Some(1), initrd_sha256: None, ..ch_query() };
        assert_eq!(parse(&one).expect("sev_features 1 is buildigvm's").initrd, None);
    }

    /// Each refusal by the parameter's name: no CPU model or signature, no
    /// other SEV features, vCPUs and a kernel required, no TDX parameter.
    #[test]
    fn ch1_each_parameter_is_refused_by_its_name() {
        type Change = fn(&mut ComputeMrenclaveQuery);
        let cases: [(&str, Change); 6] = [
            ("vcpu_type", |q| q.vcpu_type = Some("EPYC-v4".to_owned())),
            ("vcpu_sig", |q| q.vcpu_sig = Some(0x00b0_0f21)),
            ("sev_features", |q| q.sev_features = Some(0x5)),
            ("vcpus", |q| q.vcpus = None),
            ("kernel_sha256", |q| q.kernel_sha256 = None),
            ("memory", |q| q.memory = Some("2G".to_owned())),
        ];
        for (name, change) in cases {
            let mut q = ch_query();
            change(&mut q);
            assert!(parse(&q).is_err_and(|m| m.starts_with(name)), "{name}");
        }
        let bad_initrd = ComputeMrenclaveQuery { initrd_sha256: Some("2".into()), ..ch_query() };
        assert!(parse(&bad_initrd).is_err_and(|m| m.contains("initrd_sha256")));
    }

    #[test]
    fn ch1_the_root_hash_is_checked_as_on_the_qemu_route() {
        let q = ComputeMrenclaveQuery { root_hash: Some(ROOT.to_uppercase()), ..ch_query() };
        let p = parse(&q).expect("complete");
        assert_eq!(super::super::checked_root_hash(&q, &p.cmdline), Ok(Some(ROOT.to_owned())));
        let absent = ComputeMrenclaveQuery { cmdline: Some("console=ttyS0".to_owned()), ..q };
        assert!(super::super::checked_root_hash(&absent, "console=ttyS0").is_err());
    }

    /// The row names the firmware under the one marker and the launch it
    /// assumes; `covers` ends as the QEMU route's with a root hash.
    #[test]
    fn ch1_the_source_ref_names_the_firmware_and_the_launch() {
        let p = parse(&ch_query()).expect("complete");
        let sha = "4b".repeat(32);
        let r = source_ref(&p, 524_288, &sha, covers(Some(ROOT)));
        assert!(r.starts_with("computed by api-gw: Cloud Hypervisor v55.0 SEV-SNP launch"), "{r}");
        assert!(r.contains("--cpus boot=2") && r.contains("--cpucount 2") && r.contains("rdx 0"), "{r}");
        assert_eq!(super::super::firmware_sha256_of(&r), Some(sha));
        assert!(r.ends_with(COVERS_WITH_ROOT));
        assert!(COVERS_WITH_ROOT.starts_with(COVERS));
        assert!(COVERS_WITH_ROOT.ends_with("root filesystem (dm-verity)"));
        assert!(occam_shared::measured_root::COVERS_WITH_ROOT.ends_with("root filesystem (dm-verity)"));
        assert_eq!(covers(None), COVERS);
    }

    /// CH-ROLE (2026-12-01): a Cloud Hypervisor row opens with the prefix the
    /// role's reader looks for, and the QEMU and TDX rows do not.
    #[test]
    fn ch_role_only_a_cloud_hypervisor_row_opens_with_the_roles_prefix() {
        let p = parse(&ch_query()).expect("complete");
        for root in [None, Some(ROOT)] {
            let r = source_ref(&p, 524_288, &"4b".repeat(32), covers(root));
            assert!(r.starts_with(CLOUD_HYPERVISOR_SOURCE_REF_PREFIX), "{r}");
        }
        assert!(!super::super::tdx::SOURCE_REF_MARKER.starts_with(CLOUD_HYPERVISOR_SOURCE_REF_PREFIX));
        let qemu = "computed by api-gw: firmware 4194304 bytes, 2 x EPYC-v4, sev_features 0x1, covers OVMF";
        assert!(!qemu.starts_with(CLOUD_HYPERVISOR_SOURCE_REF_PREFIX));
    }

    /// The route's computation is `occam_shared`'s, on the vectors of
    /// `deployment/snp/ch-snp-model.py`: the first case of the shared fixture.
    #[test]
    fn ch1_the_route_computes_the_models_vector() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../../../shared/tests/fixtures/ch_measurement.json"))
                .expect("the fixture is JSON");
        let case = &v["cases"][0];
        let fw = occam_shared::crypto::base64_standard_decode(
            v["firmware"][case["firmware"].as_str().expect("name")]["base64"].as_str().expect("b64"),
        )
        .expect("decodes");
        let q = ComputeMrenclaveQuery {
            vmm: Some(VMM_CLOUD_HYPERVISOR.to_owned()),
            vcpus: Some(usize::try_from(case["vcpus"].as_u64().expect("vcpus")).expect("fits")),
            kernel_sha256: case["kernel_sha256"].as_str().map(str::to_owned),
            initrd_sha256: case["initrd_sha256"].as_str().map(str::to_owned),
            cmdline: case["cmdline"].as_str().map(str::to_owned),
            ..ComputeMrenclaveQuery::default()
        };
        let m = measure(&fw, &parse(&q).expect("parses")).expect("measures");
        assert_eq!(m.hex(), case["cloud_hypervisor"].as_str().expect("digest"));
        assert_eq!(whitelist_value(&m).len(), 48);
    }
}
