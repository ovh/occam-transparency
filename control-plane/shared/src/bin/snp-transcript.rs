//! Print oCCAM's SEV-SNP launch-measurement transcript, for comparison with
//! the reference.
//!
//! `occam_shared::snp_measurement` computes a launch digest and, with it,
//! the running value after every group of pages. This binary exists so that
//! transcript can be produced on a machine that has a real OVMF and diffed
//! against `tools/snp-digest-steps.py`, which prints the same format from
//! `sev-snp-measure`'s own internals:
//!
//! ```text
//! diff <(/opt/snp-measure/bin/python tools/snp-digest-steps.py --ovmf … ) \
//!      <(cargo run -q -p occam-shared --bin snp-transcript -- --ovmf … )
//! ```
//!
//! Comparing the final digests alone is not the check. The digest is a hash
//! chain: one wrong page type near the start makes every subsequent value
//! wrong, so a single mismatched number says nothing about where the mistake
//! is. The first differing *line* names the module to open.
//!
//! Transcript on stdout, everything else on stderr, so the diff needs no
//! filtering.
//!
//! This is a diagnostic tool, not a service: it reads local files named on
//! the command line and talks to nothing.

// Same gate as the library: the reason is in lib.rs. A bin target is its own
// crate root, so the attributes do not reach it from there - and a lint gate
// that silently does not apply to a file is worse than none.
#![deny(clippy::all, clippy::pedantic)]
#![warn(clippy::nursery)]

use occam_shared::snp_measurement::{
    cloud_hypervisor_launch_measurement, launch_measurement, CloudHypervisorGuest, DirectBoot,
    GuestShape,
};
use occam_shared::snp_vmsa::cpu_sig_for_model;
use sha2::{Digest as _, Sha256};
use std::process::ExitCode;

/// What the command line asked for.
struct Args {
    ovmf: String,
    vcpus: usize,
    vcpu_type: String,
    kernel: Option<String>,
    initrd: Option<String>,
    append: String,
    sev_features: u64,
    /// `--vmm cloud-hypervisor` (CH-1): the Cloud Hypervisor launch of an
    /// IGVM file buildigvm made of `--ovmf`, the raw stage0.
    cloud_hypervisor: bool,
    /// Whether `--vcpu-type` was given: refused with `--vmm cloud-hypervisor`.
    vcpu_type_given: bool,
}

const USAGE: &str = "\
usage: snp-transcript --ovmf PATH --vcpus N [options]

  --ovmf PATH          the OVMF image, exactly as QEMU maps it
  --vcpus N            number of virtual processors
  --vcpu-type NAME     QEMU's -cpu value (default: EPYC-v4)
  --kernel PATH        measured direct boot: the kernel passed to -kernel
  --initrd PATH        the initrd passed to -initrd
  --append STRING      the command line passed to -append, byte for byte
  --sev-features HEX   the SEV_FEATURES mask (default: 0x1, QEMU's)
  --vmm NAME           qemu (default) or cloud-hypervisor: Cloud Hypervisor v55.0
                       and an IGVM file buildigvm 58264592 made of --ovmf, the raw
                       stage0 (--kernel required, --vcpu-type refused: no CPU
                       signature enters that measurement, its rdx is 0)

Prints one line per page group: the running digest, two spaces, what was
folded in. Compare with tools/snp-digest-steps.py using diff.
";

/// Parse the arguments, or explain what was wrong with them.
///
/// Hand-rolled rather than pulling in an argument parser: this crate is a
/// library that every service links, and a diagnostic binary is not a reason
/// to put a new dependency in all of them.
fn parse_args() -> Result<Args, String> {
    let mut ovmf = None;
    let mut vcpus = None;
    let mut vcpu_type = "EPYC-v4".to_owned();
    let mut kernel = None;
    let mut initrd = None;
    let mut append = String::new();
    let mut sev_features = 0x1_u64;
    let mut cloud_hypervisor = false;
    let mut vcpu_type_given = false;

    let mut argv = std::env::args().skip(1);
    while let Some(flag) = argv.next() {
        let mut value = || {
            argv.next()
                .ok_or_else(|| format!("{flag} needs a value"))
        };
        match flag.as_str() {
            "--ovmf" => ovmf = Some(value()?),
            "--vcpus" => {
                let raw = value()?;
                vcpus = Some(
                    raw.parse::<usize>()
                        .map_err(|_| format!("--vcpus {raw}: not a number"))?,
                );
            }
            "--vcpu-type" => {
                vcpu_type = value()?;
                vcpu_type_given = true;
            }
            "--vmm" => match value()?.as_str() {
                "qemu" => cloud_hypervisor = false,
                "cloud-hypervisor" => cloud_hypervisor = true,
                other => return Err(format!("--vmm {other}: qemu or cloud-hypervisor")),
            },
            "--kernel" => kernel = Some(value()?),
            "--initrd" => initrd = Some(value()?),
            "--append" => append = value()?,
            "--sev-features" => {
                let raw = value()?;
                let digits = raw.strip_prefix("0x").unwrap_or(&raw);
                sev_features = u64::from_str_radix(digits, 16)
                    .map_err(|_| format!("--sev-features {raw}: not hexadecimal"))?;
            }
            "-h" | "--help" => return Err(USAGE.to_owned()),
            other => return Err(format!("unknown option {other}\n\n{USAGE}")),
        }
    }

    // Refused rather than defaulted. An initrd silently dropped because
    // --kernel was forgotten measures as "no initrd", which is a valid guest
    // and not the one asked for - the transcript would be internally
    // consistent and describe the wrong thing.
    if initrd.is_some() && kernel.is_none() {
        return Err("--initrd without --kernel: an initrd is measured only as \
                    part of a direct boot"
            .to_owned());
    }

    Ok(Args {
        ovmf: ovmf.ok_or("--ovmf is required")?,
        vcpus: vcpus.ok_or("--vcpus is required")?,
        vcpu_type,
        kernel,
        initrd,
        append,
        sev_features,
        cloud_hypervisor,
        vcpu_type_given,
    })
}

/// The Cloud Hypervisor launch's transcript (CH-1), from the same inputs.
fn run_cloud_hypervisor(args: &Args, firmware: &[u8]) -> Result<String, String> {
    if args.vcpu_type_given {
        return Err("--vcpu-type with --vmm cloud-hypervisor: that launch's save areas carry rdx 0,                     so no CPU model enters its measurement"
            .to_owned());
    }
    let kernel_sha256 = args.kernel.as_deref().map(sha256_file).transpose()?;
    let initrd_sha256 = args.initrd.as_deref().map(sha256_file).transpose()?;
    let direct_boot = kernel_sha256.map(|kernel_sha256| DirectBoot {
        kernel_sha256,
        initrd_sha256,
        cmdline: args.append.as_str(),
    });
    eprintln!("firmware  {} ({} bytes), Cloud Hypervisor launch", args.ovmf, firmware.len());
    eprintln!("vcpus     {} (rdx 0, no CPU signature)", args.vcpus);
    let measurement = cloud_hypervisor_launch_measurement(&CloudHypervisorGuest {
        firmware,
        vcpus: args.vcpus,
        direct_boot,
    })
    .map_err(|err| err.to_string())?;
    print!("{}", measurement.transcript());
    eprintln!();
    eprintln!("final     {}", measurement.hex());
    Ok(measurement.hex())
}

/// `SHA256` of a file's contents.
fn sha256_file(path: &str) -> Result<[u8; 32], String> {
    let bytes = std::fs::read(path).map_err(|err| format!("reading {path}: {err}"))?;
    Ok(Sha256::digest(&bytes).into())
}

fn run() -> Result<String, String> {
    let args = parse_args()?;

    let firmware =
        std::fs::read(&args.ovmf).map_err(|err| format!("reading {}: {err}", args.ovmf))?;
    if args.cloud_hypervisor {
        return run_cloud_hypervisor(&args, &firmware);
    }
    let vcpu_sig = cpu_sig_for_model(&args.vcpu_type).ok_or_else(|| {
        format!(
            "unknown --vcpu-type {}: the VMSA pages depend on it, so there is \
             no safe default to fall back to",
            args.vcpu_type
        )
    })?;

    let kernel_sha256 = args.kernel.as_deref().map(sha256_file).transpose()?;
    let initrd_sha256 = args.initrd.as_deref().map(sha256_file).transpose()?;

    let direct_boot = kernel_sha256.map(|kernel_sha256| DirectBoot {
        kernel_sha256,
        initrd_sha256,
        cmdline: args.append.as_str(),
    });

    eprintln!("ovmf      {}", args.ovmf);
    eprintln!("          {} bytes", firmware.len());
    eprintln!(
        "vcpus     {} x {} (sig {vcpu_sig:#010x})",
        args.vcpus, args.vcpu_type
    );
    if let Some(boot) = direct_boot.as_ref() {
        eprintln!("cmdline   {:?}", boot.cmdline);
    }

    let guest = GuestShape {
        firmware: &firmware,
        vcpus: args.vcpus,
        vcpu_sig,
        sev_features: args.sev_features,
        direct_boot,
    };

    let measurement = launch_measurement(&guest).map_err(|err| err.to_string())?;

    print!("{}", measurement.transcript());
    eprintln!();
    eprintln!("final     {}", measurement.hex());
    eprintln!(
        "{} steps. Diff this against tools/snp-digest-steps.py; the first \
         differing line",
        measurement.steps.len()
    );
    eprintln!("names the stage, and every line after it differs because this is a chain.");
    Ok(measurement.hex())
}

fn main() -> ExitCode {
    match run() {
        Ok(_) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
