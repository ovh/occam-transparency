#!/usr/bin/env python3
"""dp-archive.py - read the decision plane's archive, and write its manifest
(oCCAM lot DP-REPRO, 2026-10-30).

The decision-plane archive (build-decision-plane-initrd.sh) is a gzip of a
cpio "newc" archive. This tool reads one with the Python standard library
alone, so that a third party who holds the published archive can list it,
compare it with a rebuild and extract it without trusting this product's
build host:

    python3 deployment/snp/dp-archive.py toc ARCHIVE [--json]
    python3 deployment/snp/dp-archive.py compare A B            exit 1 when they differ
    python3 deployment/snp/dp-archive.py extract ARCHIVE DIR    DIR must not exist
    python3 deployment/snp/dp-archive.py manifest --archive ARCHIVE --inputs TSV ... --out JSON

``toc`` lists every member: its path, its kind (file, dir, link), its mode,
its size, the SHA-256 of a file's bytes or a link's target, and the header
fields a reproducible archive fixes (mtime, uid, gid, inode, device, nlink),
so that ``compare`` names the first member and the first field that differ,
not only that the digests do. ``manifest`` is run by the build: the table of
contents read back from the archive's own bytes, where each input came from
(the build's inputs file), the kernel's digest and release, the command
line, the tools' versions, and the binaries' provenance when
tools/build-dp-binaries.py built them (its ``occam-dp-binaries.json`` in the
binaries' directory, held to the archive's binaries: a provenance file that
describes other binaries is refused). For an input taken from the build
host (``host:<path>``) it asks dpkg which package and version holds the path,
best effort: "unknown" when dpkg does not know it.

The manifest names no directory of the build host: an input given by a path
(``bins:``, ``given:``) is recorded by its file name and its digest, so two
builds with the same inputs from other directories write one manifest (sorted
keys, no date). What it does still carry of the host is information, not a
path chosen by whoever builds: the host's own library paths (``host:``, the
same on every Ubuntu of one release), the URL a key set was fetched from, and
the tools' and packages' versions, which another machine may well answer
otherwise while its archive is byte for byte the same. So across machines
compare the archive and its ``archive.members``, never the manifest's bytes.
It is written beside the archive and never inside it: it moves no
measurement.

Tests: tools/test-check-dp-reproducible.py (archives it writes itself,
member by member). Written and tested on the workstation and in WSL on
2026-10-30; never run on a host.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
from typing import Any

MAGIC = b"070701"
HEADER_LEN = 110
TRAILER = "TRAILER!!!"
FIELDS = ("ino", "mode", "uid", "gid", "nlink", "mtime", "filesize", "devmajor", "devminor",
          "rdevmajor", "rdevminor", "namesize", "check")
#: The header fields a reproducible archive fixes, compared member by member.
FIXED_FIELDS = ("mtime", "uid", "gid", "ino", "nlink", "devmajor", "devminor", "rdevmajor", "rdevminor")
MANIFEST_FORMAT = "occam-dp-manifest/v1"
PROVENANCE_FILE = "occam-dp-binaries.json"
#: Never more than this decompressed: the archive is tens of MiB, and a
#: hostile one must not fill the disk of whoever checks it.
MAX_ARCHIVE_BYTES = 1 << 30


class ArchiveError(Exception):
    """The archive cannot be read, or holds what this tool refuses."""


def _pad4(n: int) -> int:
    return (4 - n % 4) % 4


def members(data: bytes) -> list[dict[str, Any]]:
    """Every member of a newc archive (already decompressed), in order, the
    trailer excluded. Refuses another format, a truncated archive, a path
    that is absolute or climbs out, a member after the trailer, a path
    given twice (``./a`` and ``a`` are one path) and a member under a link
    member (``d -> /etc`` then ``d/x``): read with either, an extraction
    writes where a link points and a comparison keeps one of the two."""
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    links: set[str] = set()
    off = 0
    while True:
        if off + HEADER_LEN > len(data):
            raise ArchiveError(f"truncated at offset {off}: no trailer")
        head = data[off:off + HEADER_LEN]
        if head[:6] != MAGIC:
            raise ArchiveError(f"offset {off}: magic {head[:6]!r}, not newc {MAGIC!r}")
        try:
            vals = {f: int(head[6 + 8 * i:14 + 8 * i], 16) for i, f in enumerate(FIELDS)}
        except ValueError as e:
            raise ArchiveError(f"offset {off}: a header field is not hex") from e
        name_start = off + HEADER_LEN
        name_end = name_start + vals["namesize"]
        if vals["namesize"] < 1 or name_end > len(data) or data[name_end - 1] != 0:
            raise ArchiveError(f"offset {off}: a name not terminated by NUL")
        name = data[name_start:name_end - 1].decode("utf-8", "surrogateescape")
        body_start = name_end + _pad4(HEADER_LEN + vals["namesize"])
        body_end = body_start + vals["filesize"]
        if body_end > len(data):
            raise ArchiveError(f"{name}: truncated body")
        body = data[body_start:body_end]
        off = body_end + _pad4(vals["filesize"])
        if name == TRAILER:
            if data[off:].strip(b"\0"):
                raise ArchiveError("bytes other than padding after the trailer")
            return out
        if name.startswith("/") or ".." in pathlib.PurePosixPath(name).parts or name in ("", "."):
            raise ArchiveError(f"{name!r}: absolute, empty, or climbing out of the archive")
        norm = str(pathlib.PurePosixPath(name))
        if norm in seen:
            raise ArchiveError(f"{name!r}: a path given twice")
        parents = pathlib.PurePosixPath(norm).parents
        if any(str(q) in links for q in parents):
            raise ArchiveError(f"{name!r}: under a link member of the archive")
        seen.add(norm)
        mode = vals["mode"]
        if stat.S_ISREG(mode):
            kind = "file"
        elif stat.S_ISDIR(mode):
            kind = "dir"
        elif stat.S_ISLNK(mode):
            kind = "link"
        else:
            kind = "other"
        m = {"path": name, "kind": kind, "mode": f"{stat.S_IMODE(mode):04o}", "size": vals["filesize"],
             "sha256": hashlib.sha256(body).hexdigest() if kind in ("file", "link") else None}
        if kind == "link":
            m["target"] = body.decode("utf-8", "surrogateescape")
            links.add(norm)
        m["header"] = {f: vals[f] for f in FIXED_FIELDS}
        m["_body"] = body
        out.append(m)


def read_archive(path: pathlib.Path) -> tuple[str, list[dict[str, Any]]]:
    """The archive's SHA-256 and its members (gzip, else plain newc)."""
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if raw[:2] == b"\x1f\x8b":
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as g:
            data = g.read(MAX_ARCHIVE_BYTES + 1)
        if len(data) > MAX_ARCHIVE_BYTES:
            raise ArchiveError(f"{path}: more than {MAX_ARCHIVE_BYTES} bytes once decompressed")
    else:
        data = raw
    return digest, members(data)


def toc(ms: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The members without their bodies: what a manifest publishes."""
    return [{k: v for k, v in m.items() if k != "_body"} for m in ms]


def compare(a: list[dict[str, Any]], b: list[dict[str, Any]], limit: int = 20) -> list[str]:
    """What differs between two tables of contents, member by member: a
    member in one only, then for a member in both its kind, mode, size,
    content and each fixed header field. Empty when the archives hold the
    same members with the same headers (their bytes may still differ by
    their compression: the caller compares the digests too)."""
    out: list[str] = []
    pa = [m["path"] for m in a]
    pb = [m["path"] for m in b]
    if pa != pb and sorted(pa) == sorted(pb):
        out.append("the same members in another order")
    ia = {m["path"]: m for m in a}
    ib = {m["path"]: m for m in b}
    for p in sorted(set(ia) - set(ib)):
        out.append(f"{p}: only in the first")
    for p in sorted(set(ib) - set(ia)):
        out.append(f"{p}: only in the second")
    for p in sorted(set(ia) & set(ib)):
        x, y = ia[p], ib[p]
        for k in ("kind", "mode", "size", "sha256", "target"):
            if x.get(k) != y.get(k):
                out.append(f"{p}: {k} {x.get(k)} != {y.get(k)}")
        for k in FIXED_FIELDS:
            if x["header"][k] != y["header"][k]:
                out.append(f"{p}: header {k} {x['header'][k]} != {y['header'][k]}")
    return out[:limit]


def extract(ms: list[dict[str, Any]], dest: pathlib.Path) -> None:
    """Write the members under ``dest``, which must not exist, with their
    modes; a member of another kind (a device node) is refused. Nothing is
    ever written through a link: a member whose path exists already, or one
    of whose directories under ``dest`` is a link, is refused, and so is a
    path that resolves outside ``dest`` (compared as paths, never as a
    string prefix: ``tree.sh`` is not under ``tree``)."""
    if dest.exists():
        raise ArchiveError(f"{dest} exists: extract into a new directory")
    dest.mkdir(parents=True)
    root = dest.resolve()
    for m in ms:
        rel = pathlib.PurePosixPath(m["path"])
        target = dest.joinpath(*rel.parts)
        here = dest
        for part in rel.parts[:-1]:
            here = here / part
            if here.is_symlink():
                raise ArchiveError(f"{m['path']}: under {here}, a link")
        if os.path.lexists(target) and not (m["kind"] == "dir" and target.is_dir() and not target.is_symlink()):
            raise ArchiveError(f"{m['path']}: already written")
        if not target.parent.resolve(strict=False).is_relative_to(root):
            raise ArchiveError(f"{m['path']}: leaves {dest}")
        if m["kind"] == "dir":
            target.mkdir(parents=True, exist_ok=True)
        elif m["kind"] == "file":
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(m["_body"])
        elif m["kind"] == "link":
            target.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(m["target"], target)
            continue
        else:
            raise ArchiveError(f"{m['path']}: neither a file, a directory nor a link")
        os.chmod(target, int(m["mode"], 8))


# -- the manifest --------------------------------------------------------------


def dpkg_owner(path: str) -> dict[str, str]:
    """The package and version dpkg says holds ``path`` on this host (the
    path as given, then its real path: Ubuntu's /lib is /usr/lib), best
    effort."""
    if not shutil.which("dpkg"):
        return {"package": "unknown (no dpkg)", "version": "unknown"}
    for candidate in dict.fromkeys((path, os.path.realpath(path))):
        p = subprocess.run(["dpkg", "-S", candidate], capture_output=True, text=True)
        # "diversion by ... from/to: ..." lines name no owner (usrmerge's
        # diversions of /lib64's loader, measured on Ubuntu 24.04).
        owners = [ln for ln in p.stdout.splitlines() if ": " in ln and not ln.startswith("diversion ")]
        if p.returncode == 0 and owners:
            pkg = owners[0].split(": ", 1)[0].split(",")[0].strip()
            v = subprocess.run(["dpkg-query", "-W", "-f=${Version}", pkg], capture_output=True, text=True)
            return {"package": pkg, "version": v.stdout.strip() if v.returncode == 0 else "unknown"}
    return {"package": "unknown", "version": "unknown"}


def read_inputs(path: pathlib.Path) -> dict[str, str]:
    """The build's inputs file: <path in the archive> TAB <origin> per line.
    A path given twice is refused (two origins for one file)."""
    out: dict[str, str] = {}
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line:
            continue
        name, sep, origin = line.partition("\t")
        if not sep or not name or not origin:
            raise ArchiveError(f"{path}:{n}: not <path> TAB <origin>")
        if name in out and out[name] != origin:
            raise ArchiveError(f"{path}:{n}: {name} has two origins")
        out[name] = origin
    return out


_PATH_ORIGIN = re.compile(r"^(bins|given):(\S+)(.*)$", re.S)


def portable_origin(origin: str) -> str:
    """``bins:<dir>/<name>`` and ``given:<path> ...`` without the directory:
    where the build host kept a file is no input of the archive (its digest
    is beside it)."""
    m = _PATH_ORIGIN.match(origin)
    return f"{m[1]}:{pathlib.PurePosixPath(m[2]).name}{m[3]}" if m else origin


def binaries_provenance(bins: pathlib.Path, entries: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """The provenance tools/build-dp-binaries.py wrote beside the binaries,
    held to the archive's binaries, or what the manifest says without one."""
    prov_path = bins / PROVENANCE_FILE
    names = sorted(p.rsplit("/", 1)[1] for p in entries if p.startswith("usr/bin/occam-"))
    if not prov_path.is_file():
        return {"built_by": f"unknown: no {PROVENANCE_FILE} beside the binaries; a cargo build of a working tree is "
                            "reproducible on the same toolchain, path and lock file only",
                "binaries": {n: entries[f"usr/bin/{n}"]["sha256"] for n in names}}
    try:
        prov = json.loads(prov_path.read_text(encoding="utf-8"))
        listed = {n: b["sha256"] for n, b in prov["binaries"].items()}
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        raise ArchiveError(f"{prov_path}: not a provenance file ({e})") from e
    for n in names:
        if listed.get(n) != entries[f"usr/bin/{n}"]["sha256"]:
            raise ArchiveError(f"{prov_path} names {n} {listed.get(n)} but the archive carries "
                               f"{entries[f'usr/bin/{n}']['sha256']}: it describes other binaries")
    return {"built_by": "tools/build-dp-binaries.py", "provenance": prov,
            "binaries": {n: entries[f"usr/bin/{n}"]["sha256"] for n in names}}


def kernel_pin_record(pin_path: str | None, release: str, kernel_sha: str) -> tuple[list[Any], str | None]:
    """The pinned packages the kernel and the modules came from
    (deployment/snp/dp-kernel.pin.json, lot DP-KPIN, 2026-11-01): each
    package's name, version, pool path, size and SHA-256, and the pin's own
    SHA-256; nothing for a kernel given by hand. The pin must name the
    release built and the kernel image's digest: a pin of another kernel is
    refused rather than recorded beside it."""
    if not pin_path:
        return [], None
    try:
        raw = pathlib.Path(pin_path).read_bytes()
        pin = json.loads(raw.decode("utf-8"))
        pkgs = [{k: p[k] for k in ("name", "version", "filename", "size", "sha256")} for p in pin["packages"]]
        pin_release, pin_kernel = pin["release"], pin["vmlinuz_sha256"]
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise ArchiveError(f"{pin_path}: not a kernel pin ({e})") from e
    if pin_release != release or pin_kernel != kernel_sha:
        raise ArchiveError(f"{pin_path} pins {pin_release} with vmlinuz {pin_kernel}, but the build carries "
                           f"{release} with vmlinuz {kernel_sha}: it describes another kernel")
    return pkgs, hashlib.sha256(raw).hexdigest()


def manifest(a: argparse.Namespace) -> dict[str, Any]:
    digest, ms = read_archive(pathlib.Path(a.archive))
    entries = {m["path"]: m for m in toc(ms)}
    inputs = read_inputs(pathlib.Path(a.inputs))
    missing = sorted(set(inputs) - set(entries))
    if missing:
        raise ArchiveError(f"the inputs name {missing[:5]}, which the archive does not hold")
    origins = []
    for path in sorted(entries):
        m = entries[path]
        if m["kind"] != "file":
            continue
        origin = inputs.get(path, "generated: written by build-decision-plane-initrd.sh, its bytes the archive's")
        row = {"path": path, "sha256": m["sha256"], "origin": portable_origin(origin)}
        if origin.startswith("host:"):
            row.update(dpkg_owner(origin[5:]))
        origins.append(row)
    kernel = pathlib.Path(a.kernel)
    kernel_sha = hashlib.sha256(kernel.read_bytes()).hexdigest()
    kpkgs, pin_sha = kernel_pin_record(getattr(a, "kernel_pin", None), a.kernel_release, kernel_sha)
    tools: dict[str, str] = {}
    for t in a.tool or []:
        k, sep, v = t.partition("=")
        if not sep:
            raise ArchiveError(f"--tool {t!r}: NAME=VERSION")
        tools[k] = v.strip()
    return {
        "format": MANIFEST_FORMAT,
        "archive": {"sha256": digest, "size": pathlib.Path(a.archive).stat().st_size, "members": toc(ms)},
        "inputs": origins,
        "kernel": {"sha256": kernel_sha, "size": kernel.stat().st_size,
                   "release": a.kernel_release, "origin": portable_origin(a.kernel_origin),
                   "pin_sha256": pin_sha,
                   "packages": kpkgs or ["unknown: a kernel given with --kernel, from no pin"]},
        "cmdline": a.append,
        "binaries": binaries_provenance(pathlib.Path(a.bins), entries),
        "tools": tools,
        "measurement": {"note": "not in this file: it needs the firmware and the vCPU shape, see "
                                "docs/operations/decision-plane-reproducibility.md",
                        "vcpus": 2, "vcpu_type": "EPYC-v4", "mode": "snp"},
    }


def write_json(path: pathlib.Path, doc: Any) -> None:
    path.write_text(json.dumps(doc, sort_keys=True, indent=1) + "\n", encoding="utf-8", newline="\n")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="what", required=True)
    t = sub.add_parser("toc")
    t.add_argument("archive")
    t.add_argument("--json", action="store_true")
    c = sub.add_parser("compare")
    c.add_argument("a")
    c.add_argument("b")
    e = sub.add_parser("extract")
    e.add_argument("archive")
    e.add_argument("dest")
    m = sub.add_parser("manifest")
    m.add_argument("--archive", required=True)
    m.add_argument("--inputs", required=True)
    m.add_argument("--kernel", required=True)
    m.add_argument("--kernel-release", required=True)
    m.add_argument("--kernel-origin", required=True)
    m.add_argument("--kernel-pin")
    m.add_argument("--append", required=True)
    m.add_argument("--bins", required=True)
    m.add_argument("--tool", action="append")
    m.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    try:
        if a.what == "toc":
            digest, ms = read_archive(pathlib.Path(a.archive))
            if a.json:
                print(json.dumps({"sha256": digest, "members": toc(ms)}, sort_keys=True, indent=1))
            else:
                print(f"sha256 {digest}, {len(ms)} members")
                for x in toc(ms):
                    print(f"{x['mode']} {x['kind']:4} {x['size']:>10} {x['sha256'] or '-':64} {x['path']}")
            return 0
        if a.what == "compare":
            da, ma = read_archive(pathlib.Path(a.a))
            db, mb = read_archive(pathlib.Path(a.b))
            diffs = compare(toc(ma), toc(mb))
            if da == db:
                print(f"same archive: {da}")
                return 0
            print(f"DIFFERENT archives: {da} != {db}")
            for d in diffs or ["the same members and headers: the compression differs (gzip's version?)"]:
                print(f"  {d}")
            return 1
        if a.what == "extract":
            _, ms = read_archive(pathlib.Path(a.archive))
            extract(ms, pathlib.Path(a.dest))
            print(f"{len(ms)} members into {a.dest}")
            return 0
        doc = manifest(a)
        write_json(pathlib.Path(a.out), doc)
        print(f"  manifest: {len(doc['archive']['members'])} members, {len(doc['inputs'])} files, "
              f"binaries {doc['binaries']['built_by'].split(':')[0]}")
        return 0
    except (ArchiveError, OSError, EOFError, gzip.BadGzipFile) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
