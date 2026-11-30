#!/usr/bin/env bash
#
# Assemble occam-agent_<version>_<arch>.deb from an already-built binary.
#
# ── Why this file exists at all ──────────────────────────────────────────
#
# It used to be written twice: once in `build_agent_package()` in
# deployment/control-plane/06-deploy.sh, and once again in tools/verify-deb-reproducible.sh, which
# rebuilds a package in order to check it is byte-identical to the one served.
#
# That is exactly the shape this repository has a standing rule against. The
# two sides have to agree, and when they are two files, they agree only for as
# long as nobody touches either. The failure would have been quiet and
# expensive: add a file to the package, forget this copy, and every
# reproducibility check starts reporting a mismatch - which is the alarm that
# means "this package is not what it says it is". A verifier that cries wolf
# because of its own drift is worse than no verifier, because the first
# response to a real mismatch would be to assume the script had rotted again.
#
# So the layout, the control file and the determinism flags live here, and
# both sides call this. Changing what goes into the package is now one edit.
#
# ── The determinism, and why each piece is needed ────────────────────────
#
#   SOURCE_DATE_EPOCH     the commit date, never the clock. The artefact has
#                         to be a function of the source; a timestamp from
#                         `date` guarantees it is not. dpkg-deb honours it for
#                         the ar members only, which is why `touch` follows.
#   --root-owner-group    keeps the builder's uid/gid out of the archive, so a
#                         package built by root and one built by a CI user do
#                         not differ for a reason no diff would explain.
#   du --apparent-size    plain `du` reports disk usage, rounded to the
#                         filesystem block size - the same tree measures
#                         differently on ext4 and on ZFS, and that number goes
#                         into the control file and therefore into the digest.
#
# `--remap-path-prefix` is the fourth piece and is deliberately NOT here: it
# belongs to compilation, which this script does not do. Its callers do, and
# the .buildinfo records the value they used.
#
# ── Usage ────────────────────────────────────────────────────────────────
#
#   assemble-agent-deb.sh <source-dir> <binary> <version> <arch> <epoch> <out.deb>
#
# <source-dir> is a checkout of this repository, used only for the packaging
# inputs under data-plane/occam-agent/pkg/. <binary> is the compiled agent;
# it is passed separately because the two callers build it in different trees.
#
set -euo pipefail

SRC="${1:?source directory}"
BINARY="${2:?compiled occam-agent binary}"
VERSION="${3:?package version}"
ARCH="${4:?architecture}"
EPOCH="${5:?SOURCE_DATE_EPOCH}"
OUT="${6:?output .deb path}"

[ -d "${SRC}/data-plane/occam-agent/pkg" ] || {
    printf 'assemble-agent-deb: %s is not a checkout of this repository\n' "${SRC}" >&2
    exit 1
}
[ -f "${BINARY}" ] || {
    printf 'assemble-agent-deb: no binary at %s\n' "${BINARY}" >&2
    exit 1
}

PKG="${SRC}/data-plane/occam-agent/pkg"
STAGE=$(mktemp -d)
trap 'rm -rf "${STAGE}"' EXIT

# ── Layout. This list is the package contents; there is now one of it. ──
mkdir -p "${STAGE}/DEBIAN" "${STAGE}/usr/bin" "${STAGE}/etc/occam" "${STAGE}/lib/systemd/system"

install -m 755 "${BINARY}"                    "${STAGE}/usr/bin/occam-agent"
install -m 644 "${PKG}/agent.env.template"    "${STAGE}/etc/occam/agent.env.template"
install -m 644 "${PKG}/occam-agent.service"   "${STAGE}/lib/systemd/system/occam-agent.service"
# B300-READY (2026-10-22): the root helper that sets the NVIDIA GPUs' ready
# state on the agent's request, and its two units, installed on every machine
# and enabled by none: a GPU machine's operator enables occam-gpu-ready.path
# (docs/operations/gpu-host.md), a GPU image enables it itself. The agent asks
# the helper whenever its file is here; without the path unit enabled it
# waits 30 s and says so.
mkdir -p "${STAGE}/usr/lib/occam"
install -m 755 "${PKG}/gpu-ready/occam-gpu-ready"         "${STAGE}/usr/lib/occam/occam-gpu-ready"
install -m 644 "${PKG}/gpu-ready/occam-gpu-ready.service" "${STAGE}/lib/systemd/system/occam-gpu-ready.service"
install -m 644 "${PKG}/gpu-ready/occam-gpu-ready.path"    "${STAGE}/lib/systemd/system/occam-gpu-ready.path"
# preinst since 2026-09-28: it refuses on a measured-boot guest (known-gaps
# 10). Adding it changed the .deb's bytes, as any change here does; the build
# is no less deterministic, since the file is installed and touched like the
# others.
for script in preinst postinst prerm postrm; do
    install -m 755 "${PKG}/scripts/${script}" "${STAGE}/DEBIAN/${script}"
done

installed_size=$(du --apparent-size -sk "${STAGE}/usr" | awk '{print $1}')

cat > "${STAGE}/DEBIAN/control" <<CTRL
Package: occam-agent
Version: ${VERSION}
Architecture: ${ARCH}
Maintainer: OVHcloud Confidential Computing <cc@ovhcloud.com>
Description: oCCAM Attestation Agent
 Confidential Computing attestation agent that enrolls with the
 oCCAM Control Plane and provides periodic re-attestation heartbeats.
Installed-Size: ${installed_size}
Section: admin
Priority: optional
Depends: ca-certificates
CTRL

# The directories' mode, whatever the caller's umask: `mkdir -p` creates them
# under it, and on 2026-10-26 a root shell left at umask 077 made DEBIAN 0700,
# which dpkg-deb refuses ("bad permissions 700"), and would have put 0700
# directories in the data tar. The stage itself (mktemp's 0700) is left as it
# always was, so a build under umask 022 keeps its bytes.
find "${STAGE}" -mindepth 1 -type d -exec chmod 0755 {} +

find "${STAGE}" -exec touch --no-dereference --date="@${EPOCH}" {} +

mkdir -p "$(dirname "${OUT}")"
SOURCE_DATE_EPOCH="${EPOCH}" dpkg-deb --root-owner-group --build "${STAGE}" "${OUT}" >/dev/null
