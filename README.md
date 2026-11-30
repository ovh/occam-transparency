# occam-transparency

The sources one deployed version of oCCAM's decision plane was built from,
and the procedure that rebuilds its binaries byte for byte. oCCAM's
development repository is not public; this one is, so that you can check
that the decision plane you attest against runs the code it claims to run,
without trusting OVHcloud's build hosts.

This commit holds oCCAM commit `a3706ca090141951315a0c1cfc0c0f4b71d4c5be`
(commit time 1796033033), decision-plane measurement
`2eca555ce4eb4e47c8c07d4c8401fff87c72cee76f0d287a2e728d945dab434b909b7ca3e960650c3557dcde89529282`, tag `dp-2eca555ce4eb`.

## What you check, and with what

1. **The measurement you pin is the one this version produces.** The launch
   bundle (the kernel, the archive and the firmware the decision-plane
   guests were launched with) is published in a write-once bucket; the
   `occam-dp-bundle` command of the `occam-sdk` package fetches it and
   recomputes the SEV-SNP launch measurement with `sev-snp-measure`:

       pip install 'occam-sdk[image]'
       occam-dp-bundle fetch --cp https://<the service> --out bundle
       # or: --base-url <the bucket's address> --measurement 2eca555ce4eb4e47c8c07d4c8401fff87c72cee76f0d287a2e728d945dab434b909b7ca3e960650c3557dcde89529282

2. **The binaries inside that archive are the ones these sources build.**

       python3 deployment/snp/dp-archive.py extract bundle/<measurement>/initrd.img archive
       sha256sum archive/usr/bin/occam-api-gw archive/usr/bin/occam-verifier-svc archive/usr/bin/occam-policy-engine

   then rebuild them from this repository (Linux x86-64, git, and Rust
   1.100.0 by rustup: `rustup toolchain install 1.100.0 --profile minimal`):

       git clone https://github.com/ovh/occam-transparency && cd occam-transparency
       git checkout dp-2eca555ce4eb
       python3 tools/build-dp-binaries.py --repo . --rev HEAD --out ../rebuilt
       sha256sum ../rebuilt/occam-*

   The three digests must be equal to the archive's, and to the
   `dp_binaries` of `MANIFEST.json`. The build is `git archive` of the
   commit into a fresh directory, `cargo build --release --locked -p
   occam-api-gw -p occam-verifier-svc -p occam-policy-engine` in a fresh
   target, under `RUSTUP_TOOLCHAIN=1.100.0` and a fixed environment, the
   varying directories remapped; the tool's docstring says each step.

3. **The release log names this version.** Each deployment is a signed
   release statement in a public, append-only log (RFC 9162 tree heads,
   signed by an offline release key). Its predicate names `commit` and
   `decision_plane.measurement`: they must be this repository's
   `MANIFEST.json` `occam_commit` and `decision_plane_measurement`, and its
   tag `dp-2eca555ce4eb` the measurement's first 12 hex characters.

       occam-release-log fetch --url <the log's address, the discovery document's release_log> \
           --out release-log --release-key release-key.pub.pem

4. **The agent package** (`occam-agent_<version>_amd64.deb`, served by the
   control plane with its `.buildinfo`) is rebuilt from the same sources:
   its buildinfo's `source-commit` is an oCCAM commit; find the commit of
   this repository whose `MANIFEST.json` names it
   (`git log --all --grep <source-commit>`), check it out, then

       ./tools/verify-deb-reproducible.sh occam-agent_<version>_amd64.deb occam-agent_<version>_amd64.buildinfo

## What this repository is not

It holds only what those builds read: the Rust workspace's manifests, its
lock file and each crate's `src/` (and the trust anchors and pages the
binaries embed), never the tests, the dashboard, the deployment scripts or
their configuration. The sources are oCCAM's byte for byte, comments
included: a change of one comment line would change the binaries. One commit
here per deployed version; history is never rewritten and a tag never moves.

`MANIFEST.json` lists every file with its SHA-256, size and mode.
