#!/usr/bin/env bash
#
# Rebuild the agent package from source and compare it, byte for byte.
#
# ── Why this exists ──────────────────────────────────────────────────────
#
# Every other check on this package asks you to trust somebody. The OKMS
# signature asks you to trust a key fingerprint we gave you. The Sigstore
# bundle asks you to trust an identity in a public log - better, because the
# log is not ours, but still an identity you have to accept.
#
# This asks you to trust nobody. You rebuild the package from the source
# commit it names and compare the digests. If they match, the bytes you were
# served are the bytes that source produces, and no signature was involved in
# establishing it.
#
# That is the strongest claim in the supply chain, and it is the only one that
# does not get weaker when somebody's key is stolen.
#
# ── What it needs ────────────────────────────────────────────────────────
#
# A Linux machine with git, cargo, dpkg-deb and the rustc version the package
# was built with. The `.buildinfo` served beside the package names that
# version; a different one will very likely produce different bytes, and that
# is a real difference rather than a false alarm - a binary built by another
# compiler is another binary.
#
#   ./tools/verify-deb-reproducible.sh occam-agent_1.0.0_amd64.deb \
#       occam-agent_1.0.0_amd64.buildinfo
#
# Both files are served next to each other:
#
#   curl -fsSLO https://<domain>/agent/1.0.0/occam-agent_1.0.0_amd64.deb
#   curl -fsSLO https://<domain>/agent/1.0.0/occam-agent_1.0.0_amd64.buildinfo
#
# ── What a mismatch means ────────────────────────────────────────────────
#
# One of three things, and the script says which it can rule out:
#
#   - a different toolchain, which the buildinfo lets you check first;
#   - a source tree that is not the commit named;
#   - a package that is not what it says it is.
#
# The third is the one worth shouting about, and it is also the least likely.
# Check the first two before concluding anything.
#
set -euo pipefail

DEB="${1:-}"
BUILDINFO="${2:-}"

die()  { printf '\033[1;31m[ FAIL ]\033[0m %s\n' "$*" >&2; exit 1; }
ok()   { printf '\033[1;32m[  OK  ]\033[0m %s\n' "$*"; }
note() { printf '  %s\n' "$*"; }

[ -r "${DEB}" ] || die "usage: $0 <package.deb> <package.buildinfo>"
[ -r "${BUILDINFO}" ] || die "usage: $0 <package.deb> <package.buildinfo>"

for tool in git cargo dpkg-deb sha256sum; do
    command -v "$tool" >/dev/null || die "$tool is required"
done

field() { sed -n "s/^$1: //p" "${BUILDINFO}" | head -1; }

claimed_sha=$(field sha256)
commit=$(field source-commit)
epoch=$(field source-date-epoch)
want_rustc=$(field rustc)
remap=$(field remap-path-prefix)
# The cargo home the package was built under: the crates' sources are read
# from its registry, and their paths are in the binary (panic locations).
# Not remapped by the deploy, so a rebuild must put its own cargo home at
# that path. A buildinfo written before 2026-11-13 has no such line: the
# reference host's, /usr/local/cargo (measured that day, the served
# occam-agent 1.0.0 of 8f0c9614 rebuilt byte for byte with it).
build_cargo_home=$(field cargo-home)
build_cargo_home=${build_cargo_home:-/usr/local/cargo}
local_cargo_home=$(cd "${CARGO_HOME:-${HOME}/.cargo}" 2>/dev/null && pwd -P || echo "${CARGO_HOME:-${HOME}/.cargo}")

[ -n "${claimed_sha}" ] || die "the buildinfo names no sha256"
[ -n "${commit}" ] && [ "${commit}" != "unknown" ] || die "the buildinfo names no source commit"
[ -n "${epoch}" ] && [ "${epoch}" != "0" ] || die "the buildinfo names no SOURCE_DATE_EPOCH - that package was not built reproducibly"

actual_sha=$(sha256sum "${DEB}" | awk '{print $1}')
printf 'Verifying %s\n' "${DEB}"
note "claimed sha256 : ${claimed_sha}"
note "actual sha256  : ${actual_sha}"
[ "${claimed_sha}" = "${actual_sha}" ] \
    || die "the package does not match its own buildinfo. Stop here: that is a
       broken pair, not a reproducibility question. Re-download both."
ok "the package matches the digest its buildinfo claims"

have_rustc=$(rustc --version)
note "buildinfo rustc: ${want_rustc}"
note "this machine   : ${have_rustc}"
if [ "${want_rustc}" != "${have_rustc}" ]; then
    printf '\033[1;33m[ WARN ]\033[0m %s\n' "different rustc. A mismatch below is
       expected and proves nothing: install ${want_rustc} before concluding."
fi

work=$(mktemp -d)
trap 'rm -rf "${work}"' EXIT
note "rebuilding in ${work}"

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# In a clone of the public occam-transparency repository the oCCAM commit is
# not an object: its sources are the checked-out commit whose MANIFEST.json
# names it as occam_commit (tools/export-transparency.py writes that line).
checkout="${commit}"
if ! git -C "${repo_root}" cat-file -e "${commit}^{commit}" 2>/dev/null \
        && [ -f "${repo_root}/MANIFEST.json" ] \
        && grep -q "\"occam_commit\": \"${commit}\"" "${repo_root}/MANIFEST.json"; then
    checkout=$(git -C "${repo_root}" rev-parse HEAD)
    note "oCCAM commit ${commit}: the sources of this occam-transparency commit (${checkout:0:12})"
fi
git -C "${repo_root}" worktree add --detach "${work}/src" "${checkout}" >/dev/null 2>&1 \
    || die "commit ${commit} is not in this repository. Check out the commit of
       occam-transparency whose MANIFEST.json names it
       (git log --all --grep ${commit}) and run this from there."
trap 'git -C "${repo_root}" worktree remove --force "${work}/src" >/dev/null 2>&1 || true; rm -rf "${work}"' EXIT

note "compiling (this takes a few minutes)"
(
    cd "${work}/src"
    remap_home=""
    [ "${local_cargo_home}" = "${build_cargo_home}" ] \
        || remap_home="--remap-path-prefix=${local_cargo_home}=${build_cargo_home}"
    RUSTFLAGS="--remap-path-prefix=${work}/src=/build/occam ${remap_home}" \
        cargo build --release --locked -p occam-agent >/dev/null
)

# Reassemble the package. The layout, the control file and the determinism
# flags are in tools/assemble-agent-deb.sh, which deployment/control-plane/06-deploy.sh also calls -
# they used to be written out in both scripts, and a package that gained a
# file in one and not the other would have made this check report a mismatch
# for a reason that was nobody's fault. That alarm means "this package is not
# what it says it is", and a verifier that raises it because of its own drift
# is worse than no verifier: the first response to a real one would be to
# assume the script had rotted again.
#
# Note *which* copy runs: the one from the commit being verified, in the
# worktree - not the one next to this script. The commit's own packaging is
# what produced the bytes being checked. Using the local checkout's version
# would silently compare a new layout against an old package.
arch=$(dpkg --print-architecture)
version=$(sed -n 's/^package: occam-agent_//p' "${BUILDINFO}" | cut -d_ -f1)
assembler="${work}/src/tools/assemble-agent-deb.sh"

[ -x "${assembler}" ] || die "commit ${commit} predates tools/assemble-agent-deb.sh,
       so its packaging cannot be replayed from here. Verify it with the
       version of this script from that commit."

"${assembler}" "${work}/src" "${work}/src/target/release/occam-agent" "${version}" "${arch}" "${epoch}" "${work}/rebuilt.deb"

rebuilt_sha=$(sha256sum "${work}/rebuilt.deb" | awk '{print $1}')
printf '\n'
note "served   : ${actual_sha}"
note "rebuilt  : ${rebuilt_sha}"

if [ "${actual_sha}" = "${rebuilt_sha}" ]; then
    printf '\n'
    ok "IDENTICAL - the package you were served is what commit ${commit} produces."
    note "No signature was involved in establishing that, and none was needed."
    exit 0
fi

printf '\n'
printf '\033[1;31m[ DIFF ]\033[0m the rebuilt package differs.\n'
note "Before concluding anything, rule out the two ordinary causes:"
note "  1. rustc - buildinfo says ${want_rustc}, you have ${have_rustc}"
note "  2. remap - buildinfo says ${remap}; this rebuild used ${work}/src"
note "  3. cargo home - built under ${build_cargo_home}, this machine's ${local_cargo_home} remapped to it"
note ""
note "If both match and the digests still differ, that is worth reporting."
if command -v diffoscope >/dev/null 2>&1; then
    note "diffoscope is installed; showing what differs:"
    diffoscope "${DEB}" "${work}/rebuilt.deb" || true
else
    note "Install diffoscope to see what differs inside the archives."
fi
exit 1
