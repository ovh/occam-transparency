<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/occam-logo-dark.png">
    <img src="assets/occam-logo-light.png" alt="oCCAM" width="220">
  </picture>
</p>

<h1 align="center">occam-transparency</h1>

<p align="center">
  <b>Rebuild the verifier you are asked to trust.</b><br>
  The sources of each deployed version of oCCAM's decision plane, and the procedure that rebuilds its binaries byte for byte.
</p>

[![Status: alpha](https://img.shields.io/badge/status-alpha-orange)]()
[![Decision plane: AMD SEV-SNP](https://img.shields.io/badge/decision%20plane-AMD%20SEV--SNP-green)]()
[![Build: reproducible](https://img.shields.io/badge/build-reproducible-blueviolet)]()
[![Rust 1.100.0](https://img.shields.io/badge/Rust-1.100.0-B7410E)]()
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue)](LICENSE)

> oCCAM's motto: the simplest and most direct service for attestation.

**The problem.** oCCAM, the OVHcloud Confidential Computing Attestation Manager, verifies your
workloads' hardware quotes and signs the Attestation Results you rely on. The part that decides and
signs, the *decision plane*, runs inside AMD SEV-SNP guests. You can pin its launch measurement and
recompute it from the published launch bundle: that proves which bytes booted. It does not prove
which source code those bytes were built from.

**What this repository adds.** For every deployed version, the exact sources its binaries were built
from and the procedure that builds them again. Rebuild them on your own machine, compare their
SHA-256 with the binaries inside the measured archive, and you no longer take OVHcloud's build hosts
at their word.

**What you still trust.** The Rust toolchain and the crates `Cargo.lock` pins by checksum, the AMD
silicon and its keys, and your own build machine. oCCAM's development history is not here: only
what the build reads.

## This version

| | |
|---|---|
| oCCAM commit | `bcdfbbca72b4aa5a5055a745c3cbc7bcb812befa` |
| Commit time | 2026-12-19 17:19:14 UTC |
| Decision-plane measurement | `34e84ecbde9fb5960f0265b97f37a56408b8578fd22aabb6b6342f5bc56bb39daa7c5e04caa0ef90e344fba65d5ba2ff` |
| Tag | `dp-34e84ecbde9f` |
| Rust toolchain | 1.100.0 |

`MANIFEST.json` says the same in a form a program reads, with every file's SHA-256, size and mode
and, when the deployment recorded them, the SHA-256 of the three binaries (`dp_binaries`).

## What you check, and with what

You need the Python SDK, `ovhcloud-occam` on PyPI (`pip install 'ovhcloud-occam[image]'`, its
sources in [github.com/ovh/occam-sdk](https://github.com/ovh/occam-sdk)), with its `[image]` extra; and, to
rebuild, Linux x86-64, git and Rust 1.100.0 by rustup
(`rustup toolchain install 1.100.0 --profile minimal`).

1. **The measurement you pin is the one this version produces.** The launch bundle (the kernel, the
   archive and the firmware the decision-plane guests were launched with) is published in a
   write-once bucket. `occam-dp-bundle` fetches it and recomputes the SEV-SNP launch measurement
   with `sev-snp-measure`:

   ```bash
   occam-dp-bundle fetch --cp https://<the service> --out bundle
   # or: occam-dp-bundle fetch --base-url <the bucket's address> --measurement 34e84ecbde9fb5960f0265b97f37a56408b8578fd22aabb6b6342f5bc56bb39daa7c5e04caa0ef90e344fba65d5ba2ff --out bundle
   ```

2. **The binaries inside that archive are the ones these sources build.** Extract them:

   ```bash
   git clone https://github.com/ovh/occam-transparency && cd occam-transparency
   git checkout dp-34e84ecbde9f
   python3 deployment/snp/dp-archive.py extract ../bundle/<measurement>/initrd.img ../archive
   sha256sum ../archive/usr/bin/occam-api-gw ../archive/usr/bin/occam-verifier-svc ../archive/usr/bin/occam-policy-engine
   ```

   then rebuild them from this checkout:

   ```bash
   python3 tools/build-dp-binaries.py --repo . --rev HEAD --out ../rebuilt
   sha256sum ../rebuilt/occam-*
   ```

   The three digests must equal the archive's, and the `dp_binaries` of `MANIFEST.json`. The build
   is `git archive` of the commit into a fresh directory, then `cargo build --release --locked -p
   occam-api-gw -p occam-verifier-svc -p occam-policy-engine` in a fresh target, under
   `RUSTUP_TOOLCHAIN=1.100.0` and a fixed environment, the varying directories remapped; the
   tool's docstring says each step.

3. **The release log names this version.** Each deployment is a signed release statement in a
   public, append-only log (RFC 9162 tree heads, signed by an offline release key whose key id you
   obtain outside oCCAM). Its predicate names `commit` and `decision_plane.measurement`: they must
   be this repository's `MANIFEST.json` `occam_commit` and `decision_plane_measurement`, and its tag
   `dp-34e84ecbde9f` the measurement's first 12 hex characters.

   ```bash
   occam-release-log fetch --url <the log's address, the discovery document's release_log> --out release-log
   occam-release-log verify --log release-log --release-key <the release key's PEM>
   ```

4. **The agent package** (`occam-agent_<version>_amd64.deb`, served by the control plane with its
   `.buildinfo`) is rebuilt from the same sources. Its buildinfo's `source-commit` is an oCCAM
   commit: find the commit of this repository whose `MANIFEST.json` names it
   (`git log --all --grep <source-commit>`), check it out, then

   ```bash
   ./tools/verify-deb-reproducible.sh occam-agent_<version>_amd64.deb occam-agent_<version>_amd64.buildinfo
   ```

5. **The firmware** the guests boot is the AmdSev OVMF named in the launch bundle's
   `manifest.json` (its SHA-256). Its build is here: on Ubuntu 24.04 with the edk2 prerequisites,
   an edk2 tree at the revision the published firmware names (`occam-firmware` in the SDK prints
   it and its build recipe), then

   ```bash
   sudo OVMF_SRC=<the edk2 tree> ./deployment/snp/build-amdsev-ovmf.sh
   sha256sum <the edk2 tree>/Build/AmdSev/RELEASE_*/FV/OVMF.fd
   ```

   It ends with `publishable: yes (RELEASE)` and writes `OVMF.fd.provenance` beside the firmware.
   The bytes depend on the compiler and on the GRUB package the recipe names; whether two
   machines give the same firmware has not been measured: report a difference (`SECURITY.md`).

## Using `occam-verify` in your own Rust code

`occam-verify` verifies an oCCAM Attestation Result and unwraps a released secret, independently
of the service's code. It is not on crates.io; depend on it from this repository, at the tag of
the version you rely on:

```toml
[dependencies]
occam-verify = { git = "https://github.com/ovh/occam-transparency", tag = "dp-34e84ecbde9f" }
```

Cargo resolves its dependencies afresh for your project; this repository's `Cargo.lock` is the
one the service's binaries were built with.

The customer guide explains what each check proves and what it does not:
[Verify the decision plane](https://github.com/ovh/occam-sdk/blob/main/docs/attestation-service/how-to/verify-the-decision-plane.md).
Each region also shows the record in service at `https://<the service>/transparency`.

## What is in this repository

| Path | What it is |
|---|---|
| `Cargo.toml`, `Cargo.lock` | the Rust workspace and its locked dependencies |
| `control-plane/*/Cargo.toml`, `control-plane/*/src` | the decision plane's services and the libraries they link |
| `control-plane/verifier-svc/anchors`, `control-plane/nvidia-evidence/anchors` | the manufacturers' root certificates the verifiers pin |
| `control-plane/api-gw/static` | the two pages api-gw serves (`/demo`, `/transparency`) |
| `data-plane/*`, `clients/occam-verify` | the agent and the other workspace members, which cargo reads to resolve the workspace |
| `tools/`, `deployment/snp/dp-archive.py` | the build procedure, the agent package's assembler and verifier, the archive reader |
| `deployment/snp/build-amdsev-ovmf.sh`, `tools/ovmf-hash-table.py` | the build of the AmdSev OVMF firmware the guests boot, and the check that it reserves the kernel hashes table |
| `crosscheck/` | which open-source tool recomputes each kind of launch measurement, at which pin, and the last comparison of oCCAM's TDX arithmetic with virtee's `tdx-measure` |
| `MANIFEST.json` | the oCCAM commit, the measurement and every file's SHA-256 |

Only what those builds read: never the tests, the dashboard, the deployment scripts or their
configuration. The sources are oCCAM's byte for byte, comments included, because a changed comment
line would change the binaries. One commit here per deployed version; history is never rewritten
and a tag never moves. A later commit on `main` may carry other sources for a measurement already
tagged only when they rebuild the tag's three binaries byte for byte (`dp_binaries` in both
`MANIFEST.json`, a comment changed without moving a line): the tag keeps the sources it was first
published with.

## Security and contributing

Report a vulnerability, or a rebuild that does not reproduce, privately and never in an issue:
[SECURITY.md](SECURITY.md).
How issues and pull requests are handled: [CONTRIBUTING.md](CONTRIBUTING.md).
How we behave with each other: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Licence

Apache License 2.0 (`LICENSE`); the third-party material it carries is listed in `NOTICE`.
