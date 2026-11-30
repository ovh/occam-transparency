#!/usr/bin/env python3
"""Build the confidential inference gateway ``occam-ci-gateway`` reproducibly,
and hold it to the SDK's pin (oCCAM lot CI-1a, 2026-10-22).

WHY THIS EXISTS
===============

The inference recipe (``python -m occam.inference_node apply``, CI-1a) copies
the gateway (``data-plane/occam-ci-gateway``, CI-2b) into the inference image's
measured root. The SDK pins it by SHA-256 and size (``occam.inference_node``,
the block between ``# BEGIN ci gateway`` and ``# END ci gateway``:
``OCCAM_CI_GATEWAY``) and refuses any other file, as ``occam.k8s_node`` refuses
a node binary that is not its pin. Nothing downloads it: the control plane does
not serve it and no release carries it yet. A customer builds it with this
tool; the pin is what it builds.

This is the Rust counterpart of ``tools/build-k8s-node-binaries.py``. Rust has
no ``-trimpath``, so what that tool gets from Go this one does by hand:

- the sources are one git commit's, never the working tree: ``git archive
  <commit> -- Cargo.toml Cargo.lock control-plane data-plane
  clients/occam-verify`` (every workspace member, so cargo loads the
  workspace) into a fresh directory, so a checkout's line endings
  (``core.autocrlf``) or an uncommitted change never reach the binary;
- ``cargo build --release --locked -p occam-ci-gateway`` in a fresh target
  directory, under a fixed toolchain (``RUSTUP_TOOLCHAIN=1.100.0``, the
  server's, ``rustc -vV`` held to it) and a fixed environment
  (``CARGO_INCREMENTAL=0``, ``LC_ALL=C``, ``TZ=UTC``, ``SOURCE_DATE_EPOCH=0``;
  nothing else inherited but the paths the toolchain needs);
- the three directories that vary between two builds remapped in what rustc
  writes (``--remap-path-prefix``: the sources to ``/occam``, the target to
  ``/target``, cargo's home to ``/cargo``) and in what a build script's C
  compiler writes (``-ffile-prefix-map`` in ``CFLAGS``: ring compiles C).

The commit, the toolchain and a digest of the inputs' git trees (``Cargo.toml``,
``Cargo.lock``, ``data-plane/occam-ci-gateway``, ``control-plane/shared``: the
gateway's code and the one workspace crate it links) are recorded beside the
pin. A pin is a version: it stays valid when the tree moves on, and
``--check-sources`` says whether the tree's inputs are still the pin's (a
change to the gateway, ``occam-shared`` or the lock file is a new gateway:
``--write`` re-pins it). It is not run by the SDK's tests: ``occam-shared``
changes in most lots, and a binary pinned at an earlier commit is still the
reproducible build of that commit.

Runs on Linux (the guest's architecture, x86-64, and the glibc the binary
links against): WSL on the workstation or the server, with Rust 1.100.0 by
rustup. Two builds on one machine compared; equality across machines is not
measured until a second machine runs ``--check``.

HOW
===

    python3 tools/build-ci-gateway.py --out DIR            # build the pin's commit, hold it to the pin, write DIR/occam-ci-gateway
    python3 tools/build-ci-gateway.py --check              # two builds of the pin's commit, equal, and equal to the pin
    python3 tools/build-ci-gateway.py --write [--rev REV]  # two equal builds of REV (default HEAD), then rewrite the pin
    python3 tools/build-ci-gateway.py --check-sources      # any OS, no cargo: are HEAD's inputs the pin's commit's?

``--repo DIR`` names the git clone to archive from (default: this tool's own
checkout; on the workstation, a WSL clone, since a Windows worktree's git
directory cannot be read from Linux). ``--out`` defaults to
``~/.cache/occam-ci/binaries``; a directory inside the repository is refused,
so that no binary is ever committed. Exit 0 when built (or the pin matches), 1
when a build, a check or the pin refuses, the message naming which, 2 on a
usage error.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
SDK_PIN_FILE = ROOT / "clients" / "occam-sdk-python" / "occam" / "inference_node.py"
DEFAULT_OUT = Path.home() / ".cache" / "occam-ci" / "binaries"
BINARY = "occam-ci-gateway"
PACKAGE = "occam-ci-gateway"
#: The toolchain: the server's Rust (docs/operations/reference-platform.md).
TOOLCHAIN = "1.100.0"
#: The release line ``rustc -vV`` must print, the toolchain named in the pin.
RUSTC_RELEASE = "release: 1.100.0"
BEGIN = "# BEGIN ci gateway"
END = "# END ci gateway"
#: What ``git archive`` takes: every workspace member's directory, so that
#: cargo loads the workspace (Cargo.toml lists them all).
ARCHIVE_PATHS = ("Cargo.toml", "Cargo.lock", "control-plane", "data-plane", "clients/occam-verify")
#: The inputs whose git trees make the source digest: the gateway's crate, the
#: one workspace crate it links, the workspace manifest and the lock file.
SOURCE_PATHS = ("Cargo.toml", "Cargo.lock", "data-plane/occam-ci-gateway", "control-plane/shared")
SOURCES_DOMAIN = b"occam-ci-gateway/sources/v1\0"
#: Inherited from the caller's environment, and nothing else: what rustup and
#: cargo need to run and to find their homes. RUSTFLAGS, CARGO_BUILD_*,
#: CARGO_TARGET_DIR, CC, CFLAGS and every other variable are never handed on.
INHERITED = ("PATH", "HOME", "CARGO_HOME", "RUSTUP_HOME")
FIXED = {"RUSTUP_TOOLCHAIN": TOOLCHAIN, "CARGO_INCREMENTAL": "0", "LC_ALL": "C", "TZ": "UTC",
         "SOURCE_DATE_EPOCH": "0", "CARGO_TERM_COLOR": "never"}


class BuildError(Exception):
    """A build, a check or the pin refused; the message names what and why."""


# -- the sources ---------------------------------------------------------------


def git(run: Callable[..., Any], repo: Path, *args: str, binary: bool = False) -> Any:
    p = run(["git", "-C", str(repo), *args], capture_output=True, text=not binary)
    if p.returncode != 0:
        err = p.stderr.decode("utf-8", "replace") if binary else (p.stderr or "")
        raise BuildError(f"git {' '.join(args[:2])}: exited {p.returncode}: {err.strip()}")
    return p.stdout


def resolve_commit(run: Callable[..., Any], repo: Path, rev: str) -> str:
    """The 40-hex commit ``rev`` names in ``repo``."""
    out = git(run, repo, "rev-parse", "--verify", f"{rev}^{{commit}}").strip()
    if re.fullmatch(r"[0-9a-f]{40}", out) is None:
        raise BuildError(f"{rev!r} names no commit in {repo}")
    return out


def source_digest(run: Callable[..., Any], repo: Path, commit: str) -> str:
    """SHA-256 of the domain, then for each of :data:`SOURCE_PATHS` its path,
    a NUL, the git object id it has at ``commit`` and a newline: the inputs
    as committed, independent of any checkout's line endings."""
    h = hashlib.sha256(SOURCES_DOMAIN)
    for path in SOURCE_PATHS:
        oid = git(run, repo, "rev-parse", "--verify", f"{commit}:{path}").strip()
        if re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", oid) is None:
            raise BuildError(f"{commit}:{path}: no git object")
        h.update(path.encode("utf-8") + b"\0" + oid.encode("ascii") + b"\n")
    return h.hexdigest()


def archive_tree(run: Callable[..., Any], repo: Path, commit: str, dest: Path, paths: tuple[str, ...]) -> None:
    """``git archive`` of ``paths`` at ``commit`` into ``dest``: regular files
    and directories only, no path outside ``dest``, line endings as committed
    (``core.autocrlf=false``, ``core.eol=lf``: a Windows clone's setting never
    reaches the sources). The one extraction of sources of this file and of
    tools/build-dp-binaries.py, which calls it."""
    data = git(run, repo, "-c", "core.autocrlf=false", "-c", "core.eol=lf", "archive", "--format=tar", commit, "--",
               *paths, binary=True)
    with tarfile.open(fileobj=io.BytesIO(data)) as t:
        for m in t.getmembers():
            if m.name.startswith("/") or ".." in Path(m.name).parts:
                raise BuildError(f"git archive: {m.name!r} leaves the source directory")
            if not (m.isreg() or m.isdir()):
                raise BuildError(f"git archive: {m.name!r} is neither a file nor a directory")
        t.extractall(dest, filter="data")


def extract_sources(run: Callable[..., Any], repo: Path, commit: str, dest: Path) -> None:
    """:func:`archive_tree` of :data:`ARCHIVE_PATHS` at ``commit``, which must
    hold the gateway."""
    archive_tree(run, repo, commit, dest, ARCHIVE_PATHS)
    if not (dest / "data-plane" / "occam-ci-gateway" / "Cargo.toml").is_file():
        raise BuildError(f"{commit}: no data-plane/occam-ci-gateway at that commit")


# -- the build -----------------------------------------------------------------


def build_env(environ: dict[str, str], src: Path, target: Path) -> dict[str, str]:
    """The build's whole environment: :data:`INHERITED` from ``environ``,
    :data:`FIXED`, and the flags that remap the three varying directories."""
    env = {k: environ[k] for k in INHERITED if k in environ}
    env.update(FIXED)
    cargo_home = environ.get("CARGO_HOME") or str(Path(environ.get("HOME", "/root")) / ".cargo")
    env["CARGO_HOME"] = cargo_home
    env["RUSTFLAGS"] = " ".join(f"--remap-path-prefix={a}={b}" for a, b in (
        (src, "/occam"), (target, "/target"), (cargo_home, "/cargo")))
    env["CFLAGS"] = " ".join(f"-ffile-prefix-map={a}={b}" for a, b in (
        (src, "/occam"), (target, "/target"), (cargo_home, "/cargo")))
    return env


def build_argv(target: Path) -> list[str]:
    return ["cargo", "build", "--release", "--locked", "-p", PACKAGE, "--target-dir", str(target)]


def check_elf_x86_64(path: Path) -> None:
    """A 64-bit little-endian x86-64 ELF executable, the guest's."""
    with open(path, "rb") as f:
        head = f.read(20)
    if len(head) < 20 or head[:4] != b"\x7fELF" or head[4] != 2 or head[5] != 1 \
            or int.from_bytes(head[18:20], "little") != 0x3E:
        raise BuildError(f"{path}: not a 64-bit little-endian x86-64 ELF")


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def rustc_version(run: Callable[..., Any], env: dict[str, str]) -> str:
    """``rustc -vV``'s first line, refused unless its release is
    :data:`TOOLCHAIN` and its host x86-64 Linux."""
    p = run(["rustc", "-vV"], env=env, capture_output=True, text=True)
    if p.returncode != 0:
        raise BuildError(f"rustc -vV exited {p.returncode}: {(p.stderr or '').strip()} (rustup toolchain install "
                         f"{TOOLCHAIN})")
    lines = (p.stdout or "").splitlines()
    if RUSTC_RELEASE not in lines or "host: x86_64-unknown-linux-gnu" not in lines:
        raise BuildError(f"rustc -vV: {' | '.join(lines)}: not {TOOLCHAIN} on x86_64-unknown-linux-gnu")
    return lines[0]


def build_once(run: Callable[..., Any], repo: Path, commit: str, dest: Path, environ: dict[str, str],
               log: Callable[[str], None]) -> tuple[str, int, str]:
    """One build of ``commit`` in fresh source and target directories; the
    binary copied to ``dest``. Returns its SHA-256, size and rustc line."""
    with tempfile.TemporaryDirectory(prefix="occam-ci-gateway-build-") as tmp:
        src, target = Path(tmp) / "src", Path(tmp) / "target"
        src.mkdir()
        extract_sources(run, repo, commit, src)
        env = build_env(environ, src, target)
        rustc = rustc_version(run, env)
        p = run(build_argv(target), cwd=str(src), env=env, capture_output=True, text=True)
        if p.returncode != 0:
            tail = " | ".join((p.stderr or p.stdout or "").strip().splitlines()[-8:])
            raise BuildError(f"cargo build exited {p.returncode}: {tail}")
        built = target / "release" / BINARY
        if not built.is_file():
            raise BuildError(f"cargo build wrote no {built}")
        check_elf_x86_64(built)
        shutil.copyfile(built, dest)
    log(f"{BINARY}: built at {commit[:12]} with {rustc}: sha256 {sha256_file(dest)}, {dest.stat().st_size} bytes")
    return sha256_file(dest), dest.stat().st_size, rustc


# -- the SDK's pin ---------------------------------------------------------------

_PIN_RE = re.compile(r'^OCCAM_CI_GATEWAY = Pin\("occam-ci-gateway", "",\s*"([0-9a-f]{64})", ([0-9]+)\)$', re.M)


def _block_bounds(text: str) -> tuple[int, int]:
    begins = [m.start() for m in re.finditer(r"^" + re.escape(BEGIN), text, re.M)]
    ends = [m.start() for m in re.finditer(r"^" + re.escape(END) + r"$", text, re.M)]
    if len(begins) != 1 or len(ends) != 1 or ends[0] < begins[0]:
        raise BuildError(f"the SDK's pin: {len(begins)} {BEGIN!r} and {len(ends)} {END!r} lines, not one each "
                         "in that order")
    return begins[0], text.index("\n", ends[0]) + 1


def read_pin(text: str) -> dict[str, Any]:
    """The pin the block names: ``{sha256, size, commit, sources, rustc}``."""
    text = text.replace("\r\n", "\n")
    start, stop = _block_bounds(text)
    block = text[start:stop]
    pin = _PIN_RE.search(block)
    fields = {k: re.search(rf'^{k} = "([^"]*)"$', block, re.M)
              for k in ("CI_GATEWAY_COMMIT", "CI_GATEWAY_SOURCES", "CI_GATEWAY_RUSTC")}
    if pin is None or any(v is None for v in fields.values()):
        raise BuildError("the SDK's pin block does not name OCCAM_CI_GATEWAY, CI_GATEWAY_COMMIT, "
                         "CI_GATEWAY_SOURCES and CI_GATEWAY_RUSTC")
    out = {"sha256": pin.group(1), "size": int(pin.group(2)), "commit": fields["CI_GATEWAY_COMMIT"].group(1),
           "sources": fields["CI_GATEWAY_SOURCES"].group(1), "rustc": fields["CI_GATEWAY_RUSTC"].group(1)}
    if re.fullmatch(r"[0-9a-f]{40}", out["commit"]) is None or re.fullmatch(r"[0-9a-f]{64}", out["sources"]) is None:
        raise BuildError("the SDK's pin block: CI_GATEWAY_COMMIT is not 40 hex or CI_GATEWAY_SOURCES not 64")
    return out


def render_pin(pin: dict[str, Any]) -> str:
    """The block, markers included, as --write writes it."""
    return "\n".join([
        f"{BEGIN} (written by build-ci-gateway.py --write, the source repository's build tool; never by hand)",
        f'CI_GATEWAY_COMMIT = "{pin["commit"]}"',
        f'CI_GATEWAY_SOURCES = "{pin["sources"]}"',
        f'CI_GATEWAY_RUSTC = "{pin["rustc"]}"',
        'OCCAM_CI_GATEWAY = Pin("occam-ci-gateway", "",',
        f'                       "{pin["sha256"]}", {pin["size"]})',
        END,
    ]) + "\n"


def write_pin(path: Path, pin: dict[str, Any]) -> None:
    """Rewrite the block of ``path``; every byte outside it kept, LF."""
    text = Path(path).read_bytes().decode("utf-8").replace("\r\n", "\n")
    start, stop = _block_bounds(text)
    Path(path).write_bytes((text[:start] + render_pin(pin) + text[stop:]).encode("utf-8"))


# -- the commands ------------------------------------------------------------------


def _inside(p: Path, root: Path) -> bool:
    try:
        Path(p).resolve().relative_to(Path(root).resolve())
    except ValueError:
        return False
    return True


def main(argv: list[str] | None = None, *, run: Callable[..., Any] = subprocess.run,
         environ: dict[str, str] | None = None, log: Callable[[str], None] = print,
         which: Callable[[str], str | None] = shutil.which, platform: str = sys.platform) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="two builds of the pin's commit, equal, equal to the pin")
    mode.add_argument("--check-sources", action="store_true", help="HEAD's inputs against the pin's commit's, no cargo")
    mode.add_argument("--write", action="store_true", help="two equal builds of --rev, then rewrite the SDK's pin")
    ap.add_argument("--rev", help="with --write: the commit to build (default HEAD)")
    ap.add_argument("--repo", default=str(ROOT), help="the git clone to archive from (default: this checkout)")
    ap.add_argument("--out", default=str(DEFAULT_OUT), help="where to write the binary (default %(default)s)")
    ap.add_argument("--sdk-pin", default=str(SDK_PIN_FILE), help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    environ = dict(os.environ) if environ is None else environ
    repo, pin_file = Path(a.repo), Path(a.sdk_pin)
    if a.rev and not a.write:
        print("build-ci-gateway: --rev goes with --write: --out and --check build the pin's commit", file=sys.stderr)
        return 2
    try:
        pin = read_pin(pin_file.read_text(encoding="utf-8"))
        if a.check_sources:
            head = resolve_commit(run, repo, "HEAD")
            got = source_digest(run, repo, head)
            pinned = source_digest(run, repo, pin["commit"])
            if pinned != pin["sources"]:
                raise BuildError(f"the pin's commit {pin['commit'][:12]} has sources {pinned}, the pin records "
                                 f"{pin['sources']}: the pin block was not written by --write")
            log(f"{BINARY}: HEAD {head[:12]} sources {got}; the pin's commit {pin['commit'][:12]} "
                f"{'(equal)' if got == pinned else pinned + ' (DIFFERENT)'}")
            if got != pinned:
                raise BuildError(f"HEAD's {', '.join(SOURCE_PATHS)} are not the pin's commit's: the image would "
                                 "carry the gateway as of that commit; run python3 tools/build-ci-gateway.py --write "
                                 "on Linux to pin HEAD's")
            return 0
        if not platform.startswith("linux"):
            raise BuildError("the gateway is built on Linux (WSL or the server): it is a Linux x86-64 binary")
        if which("cargo") is None or which("rustc") is None:
            raise BuildError(f"cargo or rustc not found: rustup toolchain install {TOOLCHAIN}")
        out = Path(a.out)
        if not (a.check or a.write) and _inside(out, ROOT):
            raise BuildError(f"--out {out} is inside the repository: a binary is never committed")
        commit = resolve_commit(run, repo, a.rev or "HEAD") if a.write else pin["commit"]
        sources = source_digest(run, repo, commit)
        rounds = 2 if (a.check or a.write) else 1
        with tempfile.TemporaryDirectory(prefix="occam-ci-gateway-out-") as tmp:
            got = [build_once(run, repo, commit, Path(tmp) / f"{BINARY}.{i}", environ, log) for i in range(rounds)]
            if len({(s, n) for s, n, _ in got}) != 1:
                raise BuildError(f"not reproducible: two builds of {commit[:12]} in fresh directories gave "
                                 f"{got[0][0]} and {got[1][0]}")
            sha, size, rustc = got[0]
            if a.write:
                write_pin(pin_file, {"commit": commit, "sources": sources, "rustc": rustc, "sha256": sha,
                                     "size": size})
                log(f"{BINARY}: pinned in {pin_file}: sha256 {sha}, {size} bytes, commit {commit[:12]}, {rustc}")
                return 0
            built = {"sha256": sha, "size": size, "commit": commit, "sources": sources, "rustc": rustc}
            bad = [f"{k} {built[k]}, the pin {pin[k]}" for k in ("sha256", "size", "sources", "rustc")
                   if built[k] != pin[k]]
            if bad:
                raise BuildError("not the SDK's pin: " + "; ".join(bad))
            if a.check:
                log(f"check: {BINARY} reproducible ({rounds} builds) and equal to the SDK's pin")
                return 0
            out.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(Path(tmp) / f"{BINARY}.0", out / BINARY)
            os.chmod(out / BINARY, 0o755)
            log(f"wrote {out / BINARY} (the SDK's pin)")
            return 0
    except BuildError as e:
        print(f"build-ci-gateway: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
