#!/usr/bin/env bash
#
# build-amdsev-ovmf.sh - build the one OVMF that can carry a hashes table.
#
# # Why
#
# Measured direct boot needs QEMU to write the digests of the kernel, the
# initrd and the command line into an area the firmware reserves and
# advertises under SEV_HASH_TABLE_RV_GUID. On 2026-09-18 none of the sixteen
# .fd files in the AMDSEV tree on the lab host reserved one: every single
# build, including OvmfPkg/OvmfPkgX64.dsc, carries the GUID with base and
# size zero, which is what QEMU refuses with
#
#     SEV: guest firmware hashes table area is invalid (base=0x0 size=0x0)
#
# OvmfPkg/AmdSev/AmdSevX64.dsc is the package whose .fdf reserves the area.
# This builds it by default.
#
# `--plain` builds OvmfPkg/OvmfPkgX64.dsc instead: a firmware that boots a
# disk normally and reserves no hashes table. That is not a lesser version of
# the same thing, it is the other half of the procedure - the first, ordinary
# boot has to happen before build-measured-initrd.sh can read the guest's
# kernel, initrd and cmdline out of it.
#
# # What it does not touch
#
# The firmware the lab boots today. The build goes to Build/AmdSev/ beside
# the existing Build/OvmfX64/, the installed usr/local/share/qemu/OVMF.fd is
# left alone, and the last thing printed is the OVMF=... to pass if the
# result turns out usable. A firmware that builds is not a firmware that
# reserves a table -- tools/ovmf-hash-table.py decides that, here, before the
# path is offered.
#
# # The build command is copied, not invented
#
# It is the one in /opt/AMDSEV/common.sh's build_install_ovmf, with `-p`
# changed and ONE deliberate departure: the toolchain tag.
#
# common.sh derives it from gcc's version - "past gcc 4, use GCC5" - which is
# a statement about the compiler where the build needs one about edk2. They
# agreed for years and stopped: edk2 retired GCC5 for a unified `GCC`, and a
# recent tree answered `[GCC5] not defined` after a full GRUB build. So this
# reads the tag out of the tree's own tools_def, and OVMF_TOOLCHAIN overrides.
#
# Otherwise: an edk2 tree is rarely built with the command in the
# documentation, and a second spelling of those flags is a second thing to
# keep in agreement.
#
# # RELEASE by default, since 2026-09-24
#
# The firmware is the first thing in the launch measurement, so its build
# target is part of what a Relying Party pins. Until 2026-09-24 this script
# built edk2's default target, DEBUG, and every decision-plane measurement
# taken so far (`becf7ee1...` on 2026-09-23 among them) is a DEBUG-OVMF
# measurement. A DEBUG OVMF prints its whole boot to a serial port the HOST
# reads, and carries assertion and debug code a published image has no reason
# to ship, so its measurement is a lab value and never a published one.
#
# The AmdSev (measured) build is therefore RELEASE unless --debug is given.
# The --plain build stays DEBUG unless --release is given: it is never part of
# any measurement -- it only runs the first, ordinary boot -- and the reason it
# exists is to be diagnosable (see DSC below).
#
# The last lines printed name the firmware's path, its SHA-256, the edk2
# revision and a verdict: `publishable: yes` only for a RELEASE AmdSev build
# that reserves a hashes table. A DEBUG build is called NOT publishable, every
# time. What follows a new firmware -- the measurement changes, so the initrd
# is rebuilt, the guest relaunched, the value republished and re-pinned -- is
# docs/operations/ovmf-release.md.
#
# Since 2026-10-05 it also writes <OVMF.fd>.provenance beside the firmware
# (SHA-256, target, toolchain, package, edk2 revision, the GRUB package and
# the compiler), which `deployment/snp/occam-snp.sh firmware publish` reads
# to publish the firmware through the control plane (GET /.well-known/firmware).
# Outside a git checkout of edk2 the revision is left empty, and that
# publication refuses the firmware, saying why; the remote is recorded
# without any user information (both since the review of 2026-10-05).
#
# # Pinned sources, since 2026-11-27
#
# AMDSEV's stable-commits names OVMF_BRANCH="master": its build.sh clones
# whatever edk2's master holds that day, so the published firmware
# (amdsev-release-6abc1c0658-1eb00a4e, edk2 master of 2026-09-18) could not
# be rebuilt from a name. The tree is now this script's own business: by
# default it builds edk2 at the tag EDK2_TAG, held to the 40-hex commit
# EDK2_COMMIT (both below), in its own directory,
# ${AMDSEV_DIR}/ovmf-<tag's date> (/opt/AMDSEV/ovmf-202611), so the tree a
# running deployment's firmware came from (/opt/AMDSEV/ovmf) is never
# touched. When that directory does not exist it clones the tag, holds HEAD
# to the commit, initialises the submodules and builds BaseTools; when it
# exists it must be a git tree at that commit with no change to a tracked
# file or a submodule and no untracked file git does not ignore (Build/,
# Conf/ and grub.efi are ignored by edk2 itself). Anything else is refused,
# exit 3, before anything is built. `--any-tree` builds whatever tree is
# there, as this script did until that day (default /opt/AMDSEV/ovmf), and
# says so in red and in the provenance (edk2_source=any-tree).
#
# The pin was read on 2026-11-27 with
#   git ls-remote https://github.com/tianocore/edk2.git refs/tags/edk2-stable202611
# Its tools_def.template defines the toolchain tag GCC only (no GCC5), read
# the same day: its firmware lands under Build/AmdSev/RELEASE_GCC/.
# Written and self-tested on the workstation on 2026-11-27, never run on a
# host: docs/operations/ovmf-release.md, *Moving to a pinned edk2*.
#
# # Usage
#
#     sudo ./deployment/snp/build-amdsev-ovmf.sh              # pinned edk2, measured boot, RELEASE
#     sudo ./deployment/snp/build-amdsev-ovmf.sh --src DIR    # the pinned tree at DIR (or OVMF_SRC=DIR)
#     sudo ./deployment/snp/build-amdsev-ovmf.sh --edk2-tag T --edk2-commit C   # another pin
#     sudo ./deployment/snp/build-amdsev-ovmf.sh --any-tree   # /opt/AMDSEV/ovmf as it is, unpinned
#     sudo ./deployment/snp/build-amdsev-ovmf.sh --debug      # measured boot, DEBUG (lab only)
#     sudo ./deployment/snp/build-amdsev-ovmf.sh --plain      # first, ordinary boot, DEBUG
#     ./deployment/snp/build-amdsev-ovmf.sh --self-test       # the source checks, on local git repositories
#
# EDK2_URL overrides where the tag is cloned from (default
# https://github.com/tianocore/edk2.git); the commit is held either way.
#
# Exit codes: 0 built and usable; 1 built but reserves no table; 2 bad
# option or pin; 3 the edk2 tree is not the pinned source (another commit,
# changed, not a git tree, a clone that failed); 78 a prerequisite is
# missing.

set -euo pipefail

# ---------------------------------------------------------------- the pin
readonly DEFAULT_EDK2_TAG=edk2-stable202611
readonly DEFAULT_EDK2_COMMIT=556dcfb466e9f05affeaff881d738807f8156d3c
EX_SOURCE=3

# pin_problem TAG COMMIT: nothing, exit 0, when the pin is well formed;
# else what is wrong, exit 1. A commit is held whole: an abbreviation names
# whatever object a moved repository resolves it to.
pin_problem() {
    [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] \
        || { printf '%s\n' "the edk2 tag '${1}' is not a tag name"; return 1; }
    [[ "$2" =~ ^[0-9a-f]{40}$ ]] \
        || { printf '%s\n' "the edk2 commit '${2}' is not 40 lowercase hex characters (git ls-remote <edk2> refs/tags/${1})"; return 1; }
    return 0
}

# default_src AMDSEV_DIR ANY_TREE TAG: the tree when neither --src nor
# OVMF_SRC names one. A pinned build gets a directory of its own, named
# after the tag's date, so the tree today's firmware came from stays as it
# is; --any-tree keeps the directory AMDSEV's build.sh clones into.
default_src() {
    if [ "$2" -eq 1 ]; then printf '%s/ovmf\n' "$1"; else printf '%s/ovmf-%s\n' "$1" "${3#edk2-stable}"; fi
}

# tree_problem SRC COMMIT: nothing, exit 0, when SRC is a git tree whose
# HEAD is COMMIT, with no tracked file or submodule changed and no untracked
# file git does not ignore; else what is wrong, exit 1. Untracked files
# INSIDE a submodule are not looked at (`--ignore-submodules=untracked`):
# BaseTools' make leaves objects there, and edk2 compiles what its INF files
# list, never a file because it lies in a directory. A submodule at another
# commit, or one with a changed tracked file, is refused.
tree_problem() {
    local src="$1" commit="$2" head dirty
    # --show-cdup is empty at the top of a tree and nowhere else: a
    # subdirectory of some other checkout is not an edk2 tree.
    if ! head=$(git -C "$src" rev-parse --verify -q HEAD 2>/dev/null) \
        || [ -n "$(git -C "$src" rev-parse --show-cdup 2>/dev/null || echo no)" ]; then
        printf '%s\n' "${src} is not the top of a git tree: a pinned build needs one (remove it to have it cloned, or pass --any-tree)"
        return 1
    fi
    if [ "$head" != "$commit" ]; then
        printf '%s\n' "${src} is at ${head}, not the pinned ${commit}: build the pin in a directory of its own (--src, or remove ${src} to have it cloned), or pass --any-tree"
        return 1
    fi
    dirty=$(git -C "$src" status --porcelain=v1 --untracked-files=all --ignore-submodules=untracked 2>&1) \
        || { printf '%s\n' "git status failed in ${src}: ${dirty}"; return 1; }
    if [ -n "$dirty" ]; then
        printf '%s\n' "${src} is at the pinned commit and changed: a tracked file, a submodule or an untracked file. The firmware would not be the pin's. git status says:"
        printf '%s\n' "$dirty" | head -n 20
        return 1
    fi
    return 0
}

# prepare_source SRC TAG COMMIT URL: the pinned tree at SRC, cloned when
# SRC does not exist, its submodules initialised; exit 0, or the refusal
# printed and exit 1. A clone whose HEAD is not the commit is removed again:
# it is this function's own, and leaving it would be a tree at another
# commit the next run refuses for a reason it did not cause.
prepare_source() {
    local src="$1" tag="$2" commit="$3" url="$4" out problem
    if [ ! -e "$src" ]; then
        info "cloning ${tag} from ${url} into ${src}" >&2
        mkdir -p "$(dirname "$src")"
        if ! out=$(git -c advice.detachedHead=false clone -q --depth 1 --branch "$tag" "$url" "$src" 2>&1); then
            rm -rf "$src"
            printf '%s\n' "the clone of ${tag} from ${url} failed: ${out}"
            return 1
        fi
        local head; head=$(git -C "$src" rev-parse HEAD)
        if [ "$head" != "$commit" ]; then
            rm -rf "$src"
            printf '%s\n' "the tag ${tag} of ${url} is at ${head}, not the pinned ${commit}: the tag moved or the pin is wrong. Nothing was built; the clone was removed."
            return 1
        fi
    elif [ ! -d "$src" ]; then
        printf '%s\n' "${src} exists and is not a directory"
        return 1
    fi
    # Before the submodules are touched: a tree at another commit or with
    # changes is refused as found, never "repaired".
    problem=$(tree_problem "$src" "$commit") || { printf '%s\n' "$problem"; return 1; }
    if ! out=$(git -C "$src" submodule update --init --recursive 2>&1); then
        printf '%s\n' "git submodule update --init --recursive failed in ${src}: ${out}"
        return 1
    fi
    problem=$(tree_problem "$src" "$commit") || { printf '%s\n' "$problem"; return 1; }
    return 0
}

red()   { printf '\033[0;31m%s\033[0m\n' "$*"; }
green() { printf '\033[0;32m%s\033[0m\n' "$*"; }
info()  { printf '\033[0;36m%s\033[0m\n' "$*"; }
step()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
die()   { red "$1"; exit "${2:-$EX_CONFIG}"; }

# ----------------------------------------------------------------- self-test
# The source checks against local git repositories made here: an upstream
# with a tag, a submodule and a later commit, cloned through file:// (git
# refuses a file:// submodule unless told, so protocol.file.allow is given
# through the environment, for this test only). Needs git and bash; no
# edk2, no network, nothing built.
self_test() {
    local fail=0 d up sub pin other out rc
    check() { if [ "$2" = "$3" ]; then echo "ok    $1"; else echo "FAIL  $1: got '$2', want '$3'"; fail=1; fi; }
    command -v git >/dev/null || { echo "self-test: git is needed"; return 78; }
    d=$(mktemp -d)
    export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=protocol.file.allow GIT_CONFIG_VALUE_0=always
    g() { git -c user.name=t -c user.email=t@example.invalid -c init.defaultBranch=main -c core.autocrlf=false "$@"; }
    sub="${d}/sub"; up="${d}/up"
    g init -q "$sub"; printf 'lib\n' > "${sub}/lib.c"; g -C "$sub" add lib.c; g -C "$sub" commit -q -m sub
    g init -q "$up"
    mkdir -p "${up}/OvmfPkg/AmdSev"; printf 'dsc\n' > "${up}/OvmfPkg/AmdSev/AmdSevX64.dsc"
    printf 'Build/\n' > "${up}/.gitignore"
    g -C "$up" add .gitignore OvmfPkg; g -C "$up" -c protocol.file.allow=always submodule add -q "file://${sub}" sub >/dev/null 2>&1
    g -C "$up" commit -q -m one; g -C "$up" tag -a -m pin edk2-stableTEST
    pin=$(g -C "$up" rev-parse HEAD)
    printf 'two\n' > "${up}/two"; g -C "$up" add two; g -C "$up" commit -q -m two
    other=$(g -C "$up" rev-parse HEAD)
    local URL="file://${up}"
    # Every run of the script below clones from the fixture, never from
    # tianocore: a run that reaches a clone by mistake fails at once.
    export EDK2_URL="$URL"
    prep() { ( prepare_source "$@" ) 2>&1; }

    rc=0; out=$(pin_problem "$DEFAULT_EDK2_TAG" "$DEFAULT_EDK2_COMMIT") || rc=$?
    check "pin: the script's own is well formed" "${rc}:${out}" "0:"
    rc=0; out=$(pin_problem edk2-stable202611 556dcfb4) || rc=$?
    check "pin: an abbreviated commit refused" "$rc" 1
    rc=0; out=$(pin_problem edk2-stable202611 "$(printf '%s' "$DEFAULT_EDK2_COMMIT" | tr 'a-f' 'A-F')") || rc=$?
    check "pin: an upper-case commit refused" "$rc" 1
    rc=0; out=$(pin_problem '-x' "$DEFAULT_EDK2_COMMIT") || rc=$?
    check "pin: a tag that reads as an option refused" "$rc" 1

    check "default tree: pinned, its own directory by the tag's date" "$(default_src /opt/AMDSEV 0 edk2-stable202611)" /opt/AMDSEV/ovmf-202611
    check "default tree: --any-tree, AMDSEV's own" "$(default_src /opt/AMDSEV 1 edk2-stable202611)" /opt/AMDSEV/ovmf

    rc=0; out=$(prep "${d}/a" edk2-stableTEST "$pin" "$URL") || rc=$?
    check "clone: the tag cloned, HEAD the pin, the submodule initialised" \
        "${rc}:$(git -C "${d}/a" rev-parse HEAD 2>/dev/null):$([ -f "${d}/a/sub/lib.c" ] && echo sub)" "0:${pin}:sub"
    rc=0; out=$(prep "${d}/b" edk2-stableTEST "$other" "$URL") || rc=$?
    check "clone: a tag at another commit than the pin refused, the clone removed" \
        "${rc}:$(grep -c 'not the pinned' <<< "$out"):$([ -e "${d}/b" ] && echo left || echo removed)" "1:1:removed"
    rc=0; out=$(prep "${d}/c" edk2-stableNONE "$pin" "$URL") || rc=$?
    check "clone: a tag the remote does not have refused, nothing left" \
        "${rc}:$(grep -c 'clone of edk2-stableNONE' <<< "$out"):$([ -e "${d}/c" ] && echo left || echo removed)" "1:1:removed"

    rc=0; out=$(prep "${d}/a" edk2-stableTEST "$pin" "$URL") || rc=$?
    check "existing tree: at the pin and clean, accepted" "${rc}:${out}" "0:"
    mkdir -p "${d}/a/Build/AmdSev"; : > "${d}/a/Build/AmdSev/OVMF.fd"
    rc=0; out=$(prep "${d}/a" edk2-stableTEST "$pin" "$URL") || rc=$?
    check "existing tree: an ignored build output accepted" "${rc}:${out}" "0:"
    : > "${d}/a/sub/lib.o"
    rc=0; out=$(prep "${d}/a" edk2-stableTEST "$pin" "$URL") || rc=$?
    check "existing tree: an untracked file inside a submodule accepted" "${rc}:${out}" "0:"
    rc=0; out=$(prep "${d}/a" edk2-stableTEST "$other" "$URL") || rc=$?
    check "existing tree: at another commit than the pin, refused" "${rc}:$(grep -c "is at ${pin}, not the pinned ${other}" <<< "$out")" "1:1"
    printf 'x\n' >> "${d}/a/OvmfPkg/AmdSev/AmdSevX64.dsc"
    rc=0; out=$(prep "${d}/a" edk2-stableTEST "$pin" "$URL") || rc=$?
    check "dirty tree: a tracked file changed, refused" "${rc}:$(grep -c 'AmdSevX64.dsc' <<< "$out")" "1:1"
    git -C "${d}/a" checkout -q -- OvmfPkg/AmdSev/AmdSevX64.dsc
    : > "${d}/a/OvmfPkg/AmdSev/planted.c"
    rc=0; out=$(prep "${d}/a" edk2-stableTEST "$pin" "$URL") || rc=$?
    check "dirty tree: an untracked file refused" "${rc}:$(grep -c 'planted.c' <<< "$out")" "1:1"
    rm -f "${d}/a/OvmfPkg/AmdSev/planted.c"
    printf 'y\n' >> "${d}/a/sub/lib.c"
    rc=0; out=$(prep "${d}/a" edk2-stableTEST "$pin" "$URL") || rc=$?
    check "dirty tree: a submodule's tracked file changed, refused" "${rc}:$(grep -c '^ M sub$' <<< "$out")" "1:1"
    git -C "${d}/a/sub" checkout -q -- lib.c
    rc=0; out=$(prep "${d}/a" edk2-stableTEST "$pin" "$URL") || rc=$?
    check "existing tree: clean again, accepted" "${rc}:${out}" "0:"
    mkdir -p "${d}/plain/OvmfPkg"
    rc=0; out=$(prep "${d}/plain" edk2-stableTEST "$pin" "$URL") || rc=$?
    check "existing tree: not a git tree, refused" "${rc}:$(grep -c 'not the top of a git tree' <<< "$out")" "1:1"
    rc=0; out=$(prep "${d}/a/OvmfPkg" edk2-stableTEST "$pin" "$URL") || rc=$?
    check "existing tree: a subdirectory of the pinned tree is not the tree, refused" \
        "${rc}:$(grep -c 'not the top of a git tree' <<< "$out")" "1:1"

    # The script as a whole: a refusal stops it before anything is built
    # (exit 3, no build step reached), --any-tree goes past the source check.
    printf 'z\n' >> "${d}/a/OvmfPkg/AmdSev/AmdSevX64.dsc"
    rc=0; out=$(AMDSEV_DIR="${d}/amdsev" EDK2_URL="$URL" bash "${BASH_SOURCE[0]}" --src "${d}/a" \
        --edk2-tag edk2-stableTEST --edk2-commit "$pin" 2>&1) || rc=$?
    check "script: a dirty tree, exit 3 before any build step" \
        "${rc}:$(grep -c '== GRUB\|== Building' <<< "$out")" "3:0"
    rc=0; out=$(AMDSEV_DIR="${d}/amdsev" bash "${BASH_SOURCE[0]}" --src "${d}/a" \
        --edk2-tag edk2-stableTEST --edk2-commit "$other" 2>&1) || rc=$?
    check "script: a tree at another commit, exit 3 before any build step" \
        "${rc}:$(grep -c 'not the pinned' <<< "$out"):$(grep -c '== GRUB\|== Building' <<< "$out")" "3:1:0"
    rc=0; out=$(AMDSEV_DIR="${d}/amdsev" bash "${BASH_SOURCE[0]}" --edk2-commit 556dcfb4 2>&1) || rc=$?
    check "script: a malformed pin, exit 2" "$rc" 2
    # --any-tree: the dirty tree at another commit is not checked, and the
    # run goes on to the tree's own checks. --plain because this fixture has
    # no OvmfPkgX64.dsc: the run stops there, right after the source check,
    # whatever the machine has installed, never building anything.
    rc=0; out=$(AMDSEV_DIR="${d}/amdsev" bash "${BASH_SOURCE[0]}" --src "${d}/a" --any-tree --plain \
        --edk2-commit "$other" 2>&1) || rc=$?
    check "script: --any-tree takes the tree as it is, said in red, then its own checks" \
        "${rc}:$(grep -c 'is at .*, not the pinned\|changed: a tracked' <<< "$out"):$(grep -c 'ANY TREE' <<< "$out"):$(grep -c 'has no OvmfPkg/OvmfPkgX64.dsc' <<< "$out")" "78:0:1:1"
    check "script: --any-tree without --src takes AMDSEV's ovmf" \
        "$(env -u OVMF_SRC AMDSEV_DIR="${d}/amdsev" bash "${BASH_SOURCE[0]}" --any-tree 2>&1 | grep -c "no edk2 tree at ${d}/amdsev/ovmf")" 1
    check "script: a pinned run without --src clones into ovmf-<the tag's date>" \
        "$(env -u OVMF_SRC AMDSEV_DIR="${d}/amdsev" EDK2_URL="$URL" bash "${BASH_SOURCE[0]}" --edk2-tag edk2-stableTEST --edk2-commit "$pin" --plain 2>&1 | grep -c "${d}/amdsev/ovmf-TEST is edk2-stableTEST")" 1
    rc=0; out=$(bash "${BASH_SOURCE[0]}" --frobnicate 2>&1) || rc=$?
    check "script: a bad option, exit 2" "$rc" 2

    rm -rf "$d"
    [ "$fail" -eq 0 ] && echo "self-test: all passed" || echo "self-test: FAILED"
    return "$fail"
}

DROP_MISSING=0
PLAIN=0
BUILD_TARGET=""
ANY_TREE=0
SELF_TEST=0
SRC_ARG=""
EDK2_TAG="$DEFAULT_EDK2_TAG"
EDK2_COMMIT="$DEFAULT_EDK2_COMMIT"
EDK2_URL="${EDK2_URL:-https://github.com/tianocore/edk2.git}"
while [ $# -gt 0 ]; do
    case "$1" in
        --plain) PLAIN=1; shift ;;
        --debug) BUILD_TARGET=DEBUG; shift ;;
        --release) BUILD_TARGET=RELEASE; shift ;;
        --drop-missing-modules) DROP_MISSING=1; shift ;;
        --src) SRC_ARG="${2:?--src needs a directory}"; shift 2 ;;
        --edk2-tag) EDK2_TAG="${2:?--edk2-tag needs a tag}"; shift 2 ;;
        --edk2-commit) EDK2_COMMIT="${2:?--edk2-commit needs a 40-hex commit}"; shift 2 ;;
        --any-tree) ANY_TREE=1; shift ;;
        --self-test|self-test) SELF_TEST=1; shift ;;
        -h|--help) sed -n '2,/^set -euo pipefail/p' "$0" | sed '$d'; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

EX_CONFIG=78
if [ "$SELF_TEST" -eq 1 ]; then rc=0; self_test || rc=$?; exit "$rc"; fi

AMDSEV_DIR="${AMDSEV_DIR:-/opt/AMDSEV}"
OVMF_SRC="${SRC_ARG:-${OVMF_SRC:-$(default_src "$AMDSEV_DIR" "$ANY_TREE" "$EDK2_TAG")}}"

# ------------------------------------------------------------------ source
if [ "$ANY_TREE" -eq 1 ]; then
    red "ANY TREE: --any-tree builds ${OVMF_SRC} as it is, at whatever commit,"
    red "  with whatever changes it holds. Its firmware is not the pinned one"
    red "  (${EDK2_TAG} at ${EDK2_COMMIT}); the provenance says edk2_source=any-tree."
    EDK2_SOURCE=any-tree
else
    if ! problem=$(pin_problem "$EDK2_TAG" "$EDK2_COMMIT"); then red "$problem"; exit 2; fi
    step "edk2 ${EDK2_TAG} at ${EDK2_COMMIT}"
    command -v git >/dev/null || die "git is needed for a pinned build (apt-get install -y git)"
    if ! problem=$(prepare_source "$OVMF_SRC" "$EDK2_TAG" "$EDK2_COMMIT" "$EDK2_URL"); then
        die "$problem" "$EX_SOURCE"
    fi
    green "  ${OVMF_SRC} is ${EDK2_TAG} at ${EDK2_COMMIT}, submodules initialised, unchanged"
    EDK2_SOURCE=pinned
fi

# Which firmware, and they are not interchangeable.
#
#   AmdSevX64  reserves the kernel hashes table, so it is the ONLY one a
#              measured direct boot can use - and it embeds a GRUB built for
#              AmdSev's encrypted-disk flow, so it cannot boot a plain disk.
#   OvmfPkgX64 boots a disk normally and reserves no hashes table. It is what
#              the FIRST, ordinary boot needs, the one that exists so
#              build-measured-initrd.sh can read the guest's kernel, initrd
#              and cmdline.
#
# The second was added on 2026-09-21, after Ubuntu's packaged OVMF left a
# guest hung with an empty serial log: it is a release build and prints
# nothing, so there was no way to see where it stopped. A firmware that does
# not talk cannot be diagnosed, and this tree builds DEBUG.
DSC="OvmfPkg/AmdSev/AmdSevX64.dsc"
[ "$PLAIN" -eq 1 ] && DSC="OvmfPkg/OvmfPkgX64.dsc"
# The build target, when no flag chose one: RELEASE for the firmware whose
# measurement gets published, DEBUG for the one that exists to be diagnosed.
if [ -z "$BUILD_TARGET" ]; then
    BUILD_TARGET=RELEASE
    [ "$PLAIN" -eq 1 ] && BUILD_TARGET=DEBUG
fi
GRUB_SH="OvmfPkg/AmdSev/Grub/grub.sh"
GRUB_EFI="OvmfPkg/AmdSev/Grub/grub.efi"

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
HASHTOOL="${REPO_ROOT}/tools/ovmf-hash-table.py"

[ -d "$OVMF_SRC" ] || die "no edk2 tree at ${OVMF_SRC} (set OVMF_SRC=...)"
[ -f "${OVMF_SRC}/${DSC}" ] || die "this edk2 tree has no ${DSC}.
     It predates the AmdSev package; measured direct boot needs a newer one."
[ -f "$HASHTOOL" ] || die "missing ${HASHTOOL}"

# ------------------------------------------------------------------- grub
# OvmfPkgX64 embeds no GRUB, so none of this applies to it.
if [ "$PLAIN" -eq 1 ]; then
    info "plain build: skipping GRUB, which only AmdSevX64 embeds"
else
step "GRUB"

# AmdSevX64.fdf embeds a grub.efi, so the build fails without it. grub.sh
# does not fetch or compile GRUB: it assembles one from the distribution's
# own modules with grub-mkimage, which is why the prerequisites below are
# apt packages and not a source tree.
if [ -f "${OVMF_SRC}/${GRUB_EFI}" ]; then
    info "already built: ${GRUB_EFI}"
else
    MISSING=""
    for tool in grub-mkimage mcopy mkfs.fat; do
        command -v "$tool" >/dev/null || MISSING="${MISSING} ${tool}"
    done
    [ -d /usr/lib/grub/x86_64-efi ] || MISSING="${MISSING} /usr/lib/grub/x86_64-efi"
    if [ -n "$MISSING" ]; then
        die "grub.sh needs:${MISSING}
     apt-get install -y grub-efi-amd64-bin grub-common mtools dosfstools"
    fi
    # Every module grub.sh asks for has to exist, and on Ubuntu noble one
    # does not: GRUB 2.06 merged `linuxefi` into `linux`, this edk2 revision
    # predates the merge, and grub-mkimage stops at
    #
    #     cannot open `/usr/lib/grub/x86_64-efi/linuxefi.mod'
    #
    # Checked as a set rather than fixed one name at a time, so the next
    # rename costs a message instead of another round trip.
    MODDIR=/usr/lib/grub/x86_64-efi
    # The closing quote of GRUB_MODULES is indented. An end pattern of
    # /^"/ therefore never matched, the range ran to the end of the file,
    # and the list came back as the whole of grub.sh -- reported as "this
    # GRUB has no module: sevsecret ' basedir=$(dirname..." and onwards.
    # It read as a missing-module error and was a parsing error.
    WANTED=$(sed -n '/^GRUB_MODULES="/,/^[[:space:]]*"[[:space:]]*$/p' \
             "${OVMF_SRC}/${GRUB_SH}" \
             | sed '1d;$d' | tr -d ' \t' | grep -v '^$' || true)
    [ -n "$WANTED" ] || die "could not read GRUB_MODULES out of ${GRUB_SH}" 1

    # A module name is lowercase, digits and underscores. Anything else
    # means the extraction went wrong, and saying so beats reporting shell
    # fragments as missing modules: the first version did exactly that,
    # and the only reason it was caught is that the garbage was visible.
    BADNAME=$(printf '%s\n' "$WANTED" | grep -vE '^[a-z0-9_]+$' | head -3 || true)
    [ -z "$BADNAME" ] || die "GRUB_MODULES did not parse out of ${GRUB_SH}.
     Read back, among others: ${BADNAME}
     That is this script's bug, not a missing module." 1

    RENAMED=0
    ABSENT=""
    for mod in $WANTED; do
        [ -f "${MODDIR}/${mod}.mod" ] && continue
        if [ "$mod" = linuxefi ] && [ -f "${MODDIR}/linux.mod" ]; then
            RENAMED=1
            continue
        fi
        ABSENT="${ABSENT} ${mod}"
    done
    if [ -n "$ABSENT" ]; then
        if [ "$DROP_MISSING" != 1 ]; then
            die "this GRUB has no module:${ABSENT}
     grub.sh asks for them and grub-mkimage stops on the first one missing.
     They are not renames this script knows about.

     GRUB is a build-time dependency here and nothing else: AmdSevX64.fdf
     embeds a grub.efi, and measured direct boot never runs it -- QEMU hands
     the kernel and initrd to the guest itself. A grub.efi built without
     those modules still lets the firmware build, and the firmware is all
     this is after.

     What it costs: that firmware's GRUB cannot do the AmdSev encrypted-disk
     secret injection those modules exist for. oCCAM does not use that flow.
     If you ever do, this firmware is not the one to use.

     Re-run with --drop-missing-modules to accept that." 1
        fi
        # Said loudly, every time, because a warning nobody reads is how a
        # lab firmware ends up somewhere it was never meant to go.
        red "dropping GRUB modules this system does not have:${ABSENT}"
        red "  the firmware will build; its GRUB cannot do AmdSev secret"
        red "  injection. Measured direct boot never runs that GRUB."
    fi

    # A copy beside the original rather than an edit of it: the edk2 tree is
    # not ours, grub.sh derives its output directory from its own path, and a
    # patched file left in a source tree is the kind of thing that survives
    # into a build nobody remembers patching.
    RUN_SH="$GRUB_SH"
    if [ "$RENAMED" = 1 ] || [ -n "$ABSENT" ]; then
        RUN_SH="OvmfPkg/AmdSev/Grub/grub-occam.sh"
        cp "${OVMF_SRC}/${GRUB_SH}" "${OVMF_SRC}/${RUN_SH}"
        trap 'rm -f "${OVMF_SRC}/OvmfPkg/AmdSev/Grub/grub-occam.sh"' EXIT
        if [ "$RENAMED" = 1 ]; then
            info "GRUB 2.06+ merged linuxefi into linux - correcting the name"
            sed -i 's/^\([[:space:]]*\)linuxefi[[:space:]]*$/\1linux/' \
                "${OVMF_SRC}/${RUN_SH}"
        fi
        for mod in $ABSENT; do
            sed -i "/^[[:space:]]*${mod}[[:space:]]*\$/d" "${OVMF_SRC}/${RUN_SH}"
        done
    fi

    info "running ${RUN_SH}"
    # It removes its own grub.efi on exit unless told otherwise -- the script
    # is written to be called from the build and clean up after itself.
    ( cd "$OVMF_SRC" && remove_efi=0 bash "$RUN_SH" ) \
        || die "grub.sh failed" 1
    [ -f "${OVMF_SRC}/${GRUB_EFI}" ] || die "grub.sh reported success and produced no
     ${GRUB_EFI}. Do not trust the next step: it would build a firmware
     missing the module the .fdf asks for." 1
    green "  built ${GRUB_EFI}"
fi

fi

# ------------------------------------------------------------------ build
step "Building ${DSC}"

# Which toolchain tag this edk2 tree actually defines.
#
# This used to copy common.sh's derivation - "everything past gcc 4 uses
# GCC5" - which is a statement about gcc and the build needs a statement
# about edk2. Those two agreed for years and stopped: edk2 retired the GCC5
# tag in favour of a unified `GCC`, and on 2026-09-21 a recent tree answered
#
#     build.py... : error 4000: Not available
#             [GCC5] not defined. No toolchain available for build!
#
# after a full GRUB build, because nothing had asked the tree what it had.
#
# `tools_def.txt` is the file build.py reads, so it is the file to ask. It is
# generated by edksetup from the template, so the template is the fallback on
# a tree that has not been set up yet. Preference goes to GCC5 when both
# exist, because that is what the surrounding AMDSEV scripts still pass and
# agreeing with them costs nothing.
TOOLS_DEF="${OVMF_SRC}/Conf/tools_def.txt"
[ -f "$TOOLS_DEF" ] || TOOLS_DEF="${OVMF_SRC}/BaseTools/Conf/tools_def.template"

GCCVERS=""
if [ -f "$TOOLS_DEF" ]; then
    for candidate in GCC5 GCC GCC49 GCC48; do
        if grep -qE "^\*_${candidate}_" "$TOOLS_DEF"; then
            GCCVERS="$candidate"
            break
        fi
    done
fi

if [ -z "$GCCVERS" ]; then
    AVAILABLE=$(grep -oE '^\*_[A-Z0-9]+_' "$TOOLS_DEF" 2>/dev/null \
                | sed 's/^\*_//; s/_$//' | sort -u | tr '\n' ' ')
    die "this edk2 tree defines no GCC toolchain tag this script knows.
     Read: ${TOOLS_DEF}
     It defines: ${AVAILABLE:-nothing this could parse}
     Pass one explicitly with OVMF_TOOLCHAIN=<tag>." 78
fi
GCCVERS="${OVMF_TOOLCHAIN:-$GCCVERS}"
info "toolchain ${GCCVERS} (from $(basename "$TOOLS_DEF")), $(getconf _NPROCESSORS_ONLN) jobs"

cd "$OVMF_SRC"

# A pinned tree is a fresh clone: its BaseTools (GenFw, the compressors)
# are built here, as AMDSEV's build_install_ovmf does with `make -C
# BaseTools`; a second run finds them built. Their outputs are ignored by
# edk2's own .gitignore, so they never make the tree read as changed.
# --any-tree leaves a tree as it is, as before.
if [ "$EDK2_SOURCE" = pinned ]; then
    info "BaseTools"
    make -s -C BaseTools -j "$(getconf _NPROCESSORS_ONLN)" >/dev/null || die "make -C BaseTools failed in ${OVMF_SRC}" 1
fi

# edksetup.sh is not written for `set -u`, and sourcing it under it exits
# with an unbound variable long before it does anything useful.
set +u
# shellcheck disable=SC1091
. ./edksetup.sh --reconfig
set -u

# DEBUG_ON_SERIAL_PORT only means something to a DEBUG build: RELEASE
# compiles DEBUG() out, so the define would be passed and do nothing, which
# reads as if the release firmware talked.
EXTRA_DEFINES=()
[ "$BUILD_TARGET" = DEBUG ] && EXTRA_DEFINES=(-DDEBUG_ON_SERIAL_PORT=TRUE)

# A stamp, and not `-newermt '-1 hour'`: a build that writes no output must
# not be answered by the firmware a build forty minutes earlier left in the
# same directory. The trap also keeps grub.sh's copy cleanup, set above.
STAMP=$(mktemp)
trap 'rm -f "$STAMP" "${OVMF_SRC}/OvmfPkg/AmdSev/Grub/grub-occam.sh"' EXIT

info "build target ${BUILD_TARGET}"
nice build -q --cmd-len=64436 ${EXTRA_DEFINES[@]+"${EXTRA_DEFINES[@]}"} -b "$BUILD_TARGET" \
    -n "$(getconf _NPROCESSORS_ONLN)" -t "$GCCVERS" -a X64 -p "$DSC" \
    || die "the edk2 build failed" 1

# ----------------------------------------------------------------- verify
step "Checking what came out"

# Found rather than assumed: the FV name and the build-tag directory are the
# .fdf's business, and a hardcoded path that stops matching would send this
# script looking at a stale firmware from an earlier build.
BUILD_SUBDIR="Build/AmdSev"
[ "$PLAIN" -eq 1 ] && BUILD_SUBDIR="Build/OvmfX64"
# edk2 writes to <TARGET>_<TOOLCHAIN>/, so the build target is read back from
# the path rather than from the flag this script was given. Looking only
# there is what keeps a DEBUG firmware from being reported as RELEASE.
TARGET_DIR="${OVMF_SRC}/${BUILD_SUBDIR}/${BUILD_TARGET}_${GCCVERS}"
BUILT=$(find "$TARGET_DIR" -name 'OVMF.fd' -newer "$STAMP" 2>/dev/null | head -1)
[ -n "$BUILT" ] || die "the build reported success and left no new OVMF.fd
     under ${TARGET_DIR} -- so it built something else, or
     somewhere else." 1
case "$BUILT" in
    */"${BUILD_TARGET}_${GCCVERS}"/*) ;;
    *) die "found ${BUILT}, which is not under ${BUILD_TARGET}_${GCCVERS}/" 1 ;;
esac
info "found ${BUILT}"
SHA256=$(sha256sum "$BUILT" | cut -d' ' -f1)
EDK2_REV=$(git -C "$OVMF_SRC" rev-parse HEAD 2>/dev/null || echo "not a git tree")
# What the provenance records: a revision, or nothing - never the words
# "not a git tree", which `firmware publish` turned into a name the service
# refuses (review of 2026-10-05). It now refuses an empty one itself, saying
# why: a publication names the revision a rebuild needs.
EDK2_REVISION=""
if [[ "$EDK2_REV" =~ ^[0-9a-f]{40}$ ]]; then EDK2_REVISION="$EDK2_REV"; fi
# The remote without the user information a clone can carry
# (https://user:token@host/…): the recipe built from it is served to anyone.
EDK2_REMOTE=$(git -C "$OVMF_SRC" remote get-url origin 2>/dev/null || echo unknown)
EDK2_REMOTE=$(printf '%s\n' "$EDK2_REMOTE" | sed -E 's#^([A-Za-z][A-Za-z0-9+.-]*://)[^/@]*@#\1#')

# The provenance beside the firmware, written at the build (2026-10-05):
# `deployment/snp/occam-snp.sh firmware publish` reads it, so the revision a
# publication names is the one this build used and not whatever the tree
# holds by the time it is published. It also records what a rebuild must
# match to give the same bytes: the compiler and the GRUB modules the
# AmdSevX64 firmware embeds (grub.sh assembles them from the distribution's
# grub-efi-amd64-bin). Beside the .fd, so it changes no byte of the firmware.
GRUB_PKG=$(dpkg-query -W -f='${Version}' grub-efi-amd64-bin 2>/dev/null || echo "unknown")
GCC_LINE=$(gcc --version 2>/dev/null | head -n 1 || true)
{
    printf 'sha256=%s\n' "$SHA256"
    printf 'target=%s\n' "$BUILD_TARGET"
    printf 'toolchain=%s\n' "$GCCVERS"
    printf 'package=%s\n' "$DSC"
    printf 'edk2=%s\n' "$EDK2_REVISION"
    printf 'edk2_remote=%s\n' "$EDK2_REMOTE"
    # Since 2026-11-27: the pin the tree was held to, or any-tree.
    if [ "$EDK2_SOURCE" = pinned ]; then printf 'edk2_tag=%s\n' "$EDK2_TAG"; else printf 'edk2_tag=\n'; fi
    printf 'edk2_source=%s\n' "$EDK2_SOURCE"
    printf 'grub_efi_amd64_bin=%s\n' "$GRUB_PKG"
    printf 'gcc=%s\n' "${GCC_LINE:-unknown}"
    printf 'built_at=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "${BUILT}.provenance"
info "provenance ${BUILT}.provenance"

# What this firmware is, in the words a publication needs. The path alone
# does not say which build it is, and the measurement will not say either.
provenance() {
    info ""
    info "firmware   ${BUILT}"
    info "sha256     ${SHA256}"
    info "target     ${BUILD_TARGET} (${GCCVERS}), package ${DSC}"
    info "edk2       ${EDK2_REV} (${EDK2_SOURCE})"
}

# For a plain build, reserving NO hashes table is the correct outcome, and
# reporting it as a failure would teach an operator to ignore this check.
if [ "$PLAIN" -eq 1 ]; then
    if python3 "$HASHTOOL" "$BUILT" >/dev/null 2>&1; then
        info "it also reserves a hashes table, which is harmless here"
    else
        info "no hashes table, which is expected: this is the plain-boot firmware"
    fi
    green ""
    green "Built. Use it for the FIRST, ordinary boot - the one that lets"
    green "build-measured-initrd.sh read the guest's kernel, initrd and cmdline:"
    green ""
    green "  sudo OVMF=${BUILT} ./deployment/snp/snp-lab.sh --keep --redeploy"
    green ""
    if [ "$BUILD_TARGET" = DEBUG ]; then
        green "It is a DEBUG build, so it writes to the serial port. If the guest"
        green "hangs, /opt/AMDSEV/snp-console.log will say where - which is the"
        green "whole reason to prefer it over a distribution's release firmware."
    else
        green "It is a RELEASE build and prints nothing to the serial port."
    fi
    provenance
    info "publishable: not applicable -- this firmware is never measured"
    exit 0
fi

if python3 "$HASHTOOL" "$BUILT"; then
    green ""
    green "Usable. Nothing was replaced; point the lab at it:"
    green ""
    green "  sudo ./deployment/snp/build-measured-initrd.sh    # if not already built"
    green "  sudo OVMF=${BUILT} ./deployment/snp/snp-lab.sh --measured-boot --redeploy --keep"
    green ""
    green "BOTH flags, always. This firmware embeds AmdSev's encrypted-disk GRUB"
    green "and cannot boot a plain disk: without --measured-boot the guest resets"
    green "forever. A first, ordinary boot uses the stock OVMF and no OVMF= at all."
    green "  sudo python3 tools/expected-measurement.py --report ${AMDSEV_DIR}/report.bin"
    green ""
    green "expected-measurement.py must then say \"covers: OVMF, kernel, initrd,"
    green "cmdline, VMSA\" and a value other than the firmware-only one. Then"
    green "change a byte of the agent, rebuild the initrd, relaunch: the"
    green "measurement has to move. If it does not, the agent is not in the"
    green "imprint whatever this says."
    provenance
    if [ "$BUILD_TARGET" = RELEASE ]; then
        green "publishable: yes (RELEASE). A new firmware is a new measurement:"
        green "  follow docs/operations/ovmf-release.md -- rebuild the initrd,"
        green "  relaunch, publish the new value, re-pin it in the share releaser."
        green "  Publish the firmware itself through the control plane (2026-10-05),"
        green "  with OVMF=${BUILT} in deployment/snp-host.env:"
        green "    sudo ./deployment/snp/occam-snp.sh firmware publish"
    else
        red "publishable: NO -- this is a DEBUG build. It prints the guest's boot"
        red "  to a serial port the host reads. Use it in the lab; never publish"
        red "  or pin a measurement taken with it. Rebuild without --debug."
    fi
    exit 0
fi

red ""
red "It built, and it reserves no hashes table either. That is a real result,"
red "not a build error: this edk2 revision's AmdSev package does not carry the"
red "area, and measured direct boot needs a newer OVMF than this tree has."
exit 1
