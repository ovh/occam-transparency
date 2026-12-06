#!/usr/bin/env python3
"""Build the decision plane's three binaries from a git commit, reproducibly
(oCCAM lot DP-REPRO, 2026-10-30).

WHY THIS EXISTS
===============

The decision-plane archive (deployment/snp/build-decision-plane-initrd.sh)
carries ``occam-api-gw``, ``occam-verifier-svc`` and ``occam-policy-engine``,
and their bytes are in the measurement every Relying Party pins. By default
the archive takes them from ``/opt/occam/target/release``, the deploy's
``cargo build --release --locked`` of a working tree: reproducible only in that
directory, with that toolchain and that lock file, and measured to move with
the target directory and with the set of packages built (CLAUDE.md, *An
agent change is any change to a crate it builds from*). A third party cannot
rebuild those bytes.

This tool builds the three from ONE git commit the way
``tools/build-ci-gateway.py`` builds the inference gateway, and reuses its
functions (the one Rust reproducible build of this repository):

- the sources are ``git archive`` of the commit (never the working tree),
  read with ``core.autocrlf=false``, into a fresh directory;
- ``cargo build --release --locked -p occam-api-gw -p occam-verifier-svc -p
  occam-policy-engine`` in a fresh target directory, under
  ``RUSTUP_TOOLCHAIN=1.100.0`` (``rustc -vV`` held to it) and a fixed
  environment, the source, target and cargo directories remapped
  (``--remap-path-prefix``, ``-ffile-prefix-map``);
- the binaries written to ``--out`` with ``occam-dp-binaries.json``: the
  commit, its tree, the rustc line, the command and each binary's SHA-256
  and size, no path and no date, so two builds of a commit write the same
  file. build-decision-plane-initrd.sh ``--bins DIR`` reads it into the
  archive's manifest, and refuses one that describes other binaries.

These are NOT the bytes of ``target/release``: one cargo invocation of three
packages unifies features across those three only, and the remapped paths
are in the binaries. A decision plane whose measurement a third party can
reproduce is one built with ``--bins`` this tool's output, which
``deployment/snp/occam-snp.sh after-deploy`` does since 2026-10-31 (the
user's decision), into /var/lib/occam-dp-binaries/<commit>.

HOW (Linux: WSL on the workstation, or the server; Rust 1.100.0 by rustup)
===

    python3 tools/build-dp-binaries.py --out DIR [--rev REV]    one build, DIR/<three binaries> and the provenance
    python3 tools/build-dp-binaries.py --check [--rev REV]      two builds in fresh directories, compared

``--repo DIR`` names the git clone (default this checkout; on the
workstation a WSL clone, as build-ci-gateway.py's). ``--rev`` defaults to
HEAD. ``--out`` inside the repository is refused. Exit 0 built (or equal), 1
a build or the comparison refused, 2 a usage error.

Tests: tools/test-check-dp-reproducible.py, its ``binaries_`` checks (git, rustc
and cargo faked). Written
and tested on the workstation on 2026-10-30; the real build not run (no cargo
run for this lot), never on a host.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("build_ci_gateway", ROOT / "tools" / "build-ci-gateway.py")
bcg = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bcg)

BuildError = bcg.BuildError
PACKAGES = ("occam-api-gw", "occam-verifier-svc", "occam-policy-engine")
PROVENANCE = "occam-dp-binaries.json"
PROVENANCE_FORMAT = "occam-dp-binaries/v1"
DEFAULT_OUT = Path.home() / ".cache" / "occam-dp" / "binaries"
#: What every binary needs at that commit, or the commit predates the layout.
NEEDED = ("control-plane/api-gw/Cargo.toml", "control-plane/verifier-svc/Cargo.toml",
          "control-plane/policy-engine/Cargo.toml")


def extract_sources(run: Callable[..., Any], repo: Path, commit: str, dest: Path) -> None:
    """The workspace at ``commit`` into ``dest`` by build-ci-gateway.py's own
    :func:`archive_tree` (line endings as committed, regular files and
    directories only), then the three crates required."""
    bcg.archive_tree(run, repo, commit, dest, bcg.ARCHIVE_PATHS)
    for need in NEEDED:
        if not (dest / need).is_file():
            raise BuildError(f"{commit}: no {need} at that commit")


def build_argv(target: Path) -> list[str]:
    argv = ["cargo", "build", "--release", "--locked"]
    for p in PACKAGES:
        argv += ["-p", p]
    return argv + ["--target-dir", str(target)]


def build_once(run: Callable[..., Any], repo: Path, commit: str, dest: Path, environ: dict[str, str],
               log: Callable[[str], None]) -> dict[str, Any]:
    """One build of ``commit`` in fresh directories; the three binaries
    copied into ``dest`` (made) and their provenance returned."""
    tree = bcg.git(run, repo, "rev-parse", "--verify", f"{commit}^{{tree}}").strip()
    with tempfile.TemporaryDirectory(prefix="occam-dp-build-") as tmp:
        src, target = Path(tmp) / "src", Path(tmp) / "target"
        src.mkdir()
        extract_sources(run, repo, commit, src)
        env = bcg.build_env(environ, src, target)
        rustc = bcg.rustc_version(run, env)
        p = run(build_argv(target), cwd=str(src), env=env, capture_output=True, text=True)
        if p.returncode != 0:
            tail = " | ".join((p.stderr or p.stdout or "").strip().splitlines()[-8:])
            raise BuildError(f"cargo build exited {p.returncode}: {tail}")
        dest.mkdir(parents=True, exist_ok=True)
        binaries = {}
        for pkg in PACKAGES:
            built = target / "release" / pkg
            if not built.is_file():
                raise BuildError(f"cargo build wrote no {built}")
            bcg.check_elf_x86_64(built)
            shutil.copyfile(built, dest / pkg)
            os.chmod(dest / pkg, 0o755)
            binaries[pkg] = {"sha256": bcg.sha256_file(dest / pkg), "size": (dest / pkg).stat().st_size}
            log(f"{pkg}: built at {commit[:12]}: sha256 {binaries[pkg]['sha256']}, {binaries[pkg]['size']} bytes")
    return {"format": PROVENANCE_FORMAT, "commit": commit, "tree": tree, "rustc": rustc,
            "toolchain": bcg.TOOLCHAIN, "command": " ".join(build_argv(Path("/target"))),
            "environment": dict(sorted(bcg.FIXED.items())),
            "remapped": {"sources": "/occam", "target": "/target", "cargo home": "/cargo"},
            "binaries": binaries}


#: Where rustup's cargo is looked for when it is not on PATH (a systemd unit,
#: sudo's secure_path), in this order: deployment/control-plane/03-setup.sh's system-wide
#: install (/usr/local/cargo with /usr/local/rustup), then a per-user one.
CARGO_CANDIDATES = ("/usr/local/cargo/bin", "/root/.cargo/bin", "/home/occam/.cargo/bin")


def toolchain_env(environ: dict[str, str], which: Callable[..., str | None] = shutil.which,
                  isdir: Callable[[str], bool] = os.path.isdir) -> dict[str, str]:
    """``environ`` with what rustup's cargo needs to find its toolchain
    (2026-10-31): the cargo on PATH, else the first of
    :data:`CARGO_CANDIDATES` holding one, put first on PATH; and, unless
    the caller set them, its CARGO_HOME and RUSTUP_HOME (``/usr/local/rustup``
    beside ``/usr/local/cargo``, ``~/.rustup`` beside ``~/.cargo``). A
    rustup proxy without its RUSTUP_HOME answers "no default toolchain"
    (deployment/control-plane/06-deploy.sh's ensure_cargo, measured 2026-09-20): the nightly
    gate's unit and after-deploy run this tool as root, where neither is
    set. Raises when no cargo is found."""
    env = dict(environ)
    path = env.get("PATH", "")
    cargo = which("cargo", path=path)
    if cargo is None:
        for cand in CARGO_CANDIDATES:
            found = which("cargo", path=cand)
            if found:
                cargo = found
                env["PATH"] = cand + (os.pathsep + path if path else "")
                break
    if cargo is None or which("rustc", path=env["PATH"]) is None:
        raise BuildError(f"cargo or rustc not found on PATH nor in {', '.join(CARGO_CANDIDATES)}: "
                         f"rustup toolchain install {bcg.TOOLCHAIN} (deployment/control-plane/03-setup.sh installs it in /usr/local)")
    # Only a rustup layout names its homes; a distribution's /usr/bin/cargo
    # keeps the defaults (CARGO_HOME would otherwise be /usr).
    root = os.path.dirname(os.path.dirname(cargo))
    if root == "/usr/local/cargo":
        sibling = "/usr/local/rustup"
    elif root.endswith("/.cargo"):
        sibling = root[: -len(".cargo")] + ".rustup"
    else:
        return env
    env.setdefault("CARGO_HOME", root)
    if "RUSTUP_HOME" not in env and isdir(sibling):
        env["RUSTUP_HOME"] = sibling
    return env


def write_provenance(dest: Path, prov: dict[str, Any]) -> None:
    (dest / PROVENANCE).write_text(json.dumps(prov, sort_keys=True, indent=1) + "\n", encoding="utf-8",
                                   newline="\n")


def main(argv: list[str] | None = None, *, run: Callable[..., Any] = subprocess.run,
         environ: dict[str, str] | None = None, log: Callable[[str], None] = print,
         which: Callable[[str], str | None] = shutil.which, platform: str = sys.platform) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="two builds in fresh directories, compared")
    ap.add_argument("--rev", default="HEAD", help="the commit to build (default %(default)s)")
    ap.add_argument("--repo", default=str(ROOT), help="the git clone to archive from (default: this checkout)")
    ap.add_argument("--out", help=f"where to write the binaries (default {DEFAULT_OUT}; with --check, optional)")
    a = ap.parse_args(argv)
    environ = dict(os.environ) if environ is None else environ
    try:
        if not platform.startswith("linux"):
            raise BuildError("the decision plane's binaries are built on Linux (WSL or the server)")
        environ = toolchain_env(environ, which=which)
        out = Path(a.out) if a.out else (None if a.check else DEFAULT_OUT)
        if out is not None and bcg._inside(out, ROOT):  # noqa: SLF001 - the one rule, build-ci-gateway's
            raise BuildError(f"--out {out} is inside the repository: a binary is never committed")
        if out is not None and out.exists() and any(out.iterdir()):
            raise BuildError(f"--out {out} is not empty: binaries of two builds are never mixed")
        repo = Path(a.repo)
        commit = bcg.resolve_commit(run, repo, a.rev)
        with tempfile.TemporaryDirectory(prefix="occam-dp-out-") as tmp:
            rounds = 2 if a.check else 1
            provs = [build_once(run, repo, commit, Path(tmp) / str(i), environ, log) for i in range(rounds)]
            if a.check:
                diffs = [f"{n}: {provs[0]['binaries'][n]['sha256']} != {provs[1]['binaries'][n]['sha256']}"
                         for n in PACKAGES if provs[0]["binaries"][n] != provs[1]["binaries"][n]]
                if diffs or provs[0] != provs[1]:
                    raise BuildError(f"not reproducible: two builds of {commit[:12]} differ: "
                                     + ("; ".join(diffs) or "their provenance differs"))
                log(f"check: the three binaries of {commit[:12]} reproducible (two builds in fresh directories)")
            if out is not None:
                out.mkdir(parents=True, exist_ok=True)
                for pkg in PACKAGES:
                    shutil.copyfile(Path(tmp) / "0" / pkg, out / pkg)
                    os.chmod(out / pkg, 0o755)
                write_provenance(out, provs[0])
                log(f"wrote {out}: {', '.join(PACKAGES)} and {PROVENANCE} (commit {commit[:12]}); "
                    f"build the archive with --bins {out}")
        return 0
    except BuildError as e:
        print(f"build-dp-binaries: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
