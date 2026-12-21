# Independent recomputation of launch measurements

oCCAM computes the launch measurements your policies pin with its own code.
You need not trust that code's arithmetic: each kind of measurement is
recomputed by an open-source tool oCCAM did not write, run as its authors
publish it, at a pinned version.

| Measurement | Tool | Pin | Command |
|---|---|---|---|
| The decision plane (AMD SEV-SNP) | virtee's `sev-snp-measure` | the `ovhcloud-occam[image]` extra | `occam-dp-bundle verify` |
| An SEV-SNP image | virtee's `sev-snp-measure` | the `ovhcloud-occam[image]` extra | `occam-image verify OUT --firmware --independent` |
| An Intel TDX image (MRTD, RTMR0 to RTMR2, the TD measurement) | virtee's `tdx-measure` | `52d54366fb76fefb2bb0c1d32abde40d8f3c3639` | `occam-image verify OUT --firmware --independent` |

`tdx-measure` is a Rust program, not part of the SDK:

```bash
cargo install --git https://github.com/virtee/tdx-measure --rev 52d54366fb76fefb2bb0c1d32abde40d8f3c3639 --locked tdx-measure-cli
```

RTMR0 hashes the ACPI tables QEMU generates for a launch profile; a profile
published without them is compared on MRTD only, and says so (SKIP). A SKIP
proves nothing.

## The last comparison of oCCAM's TDX arithmetic with tdx-measure

Run on 2026-12-21 (WSL), tdx-measure `52d54366fb76fefb2bb0c1d32abde40d8f3c3639`:
the public vector (a real TD's registers, Ubuntu's public packages) and each
TDX launch profile oCCAM ships. 11 PASS, 0 FAIL,
1 SKIP. `results.json` is the record.

| Run | Register | Verdict | Detail |
|---|---|---|---|
| td-6542y, OVMF 2025.02-8ubuntu3 | MRTD | PASS | = the real TD |
| td-6542y, OVMF 2025.02-8ubuntu3 | RTMR0 | PASS | synthetic ACPI blobs, empty variable store |
| td-6542y, OVMF 2025.02-8ubuntu3 | RTMR1 | PASS | = the real TD |
| td-6542y, OVMF 2025.02-8ubuntu3 | RTMR2 | PASS | synthetic initrd, the TD's command line |
| td-6542y, OVMF 2025.02-8ubuntu3.2 | MRTD | PASS | tdx-measure = oCCAM |
| td-6542y, OVMF 2025.02-8ubuntu3.2 | RTMR0 | PASS | synthetic ACPI blobs, empty variable store |
| td-6542y, OVMF 2025.02-8ubuntu3.2 | RTMR1 | PASS | = the real TD |
| td-6542y, OVMF 2025.02-8ubuntu3.2 | RTMR2 | PASS | synthetic initrd, the TD's command line |
| tdx-u2510-4c-8g | MRTD | PASS | tdx-measure = oCCAM |
| tdx-u2510-4c-8g | RTMR0 | PASS | the profile's published blobs |
| tdx-u2604-b300x8-16c-64g | MRTD | PASS | tdx-measure = oCCAM |
| tdx-u2604-b300x8-16c-64g | RTMR0 | SKIP | profile tdx-u2604-b300x8-16c-64g is published without its ACPI blobs |

## Known divergences

None: every register compared agrees.

A divergence found later is listed here with its cause; report one you find
privately ([SECURITY.md](../SECURITY.md)).
