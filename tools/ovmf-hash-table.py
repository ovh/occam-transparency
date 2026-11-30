#!/usr/bin/env python3
"""Say whether an OVMF build can carry the SEV kernel-hashes table.

# Why this is not a grep

Measured direct boot works only if QEMU can write the digests of the
kernel, the initrd and the command line somewhere the PSP will measure.
That somewhere is an area OVMF reserves and advertises in the GUIDed table
at the end of its flash image, under SEV_HASH_TABLE_RV_GUID.

On 2026-09-18 a first attempt checked for those GUID bytes anywhere in the
file. They were there, the check passed, and QEMU refused the launch
anyway:

    SEV: guest firmware hashes table area is invalid (base=0x0 size=0x0)

The entry exists in every recent OVMF. Only some builds fill it in -- the
AmdSev package (OvmfPkg/AmdSev/AmdSevX64.dsc) does, the plain X64 one
leaves it zero. So the presence of the GUID says nothing and the *value*
says everything, which makes the only honest check the one QEMU performs.

This walks the table the way hw/i386/pc_sysfw_ovmf.c does, and reports
base and size.

# Usage

    python3 tools/ovmf-hash-table.py /opt/AMDSEV/usr/local/share/qemu/OVMF.fd
    python3 tools/ovmf-hash-table.py --scan /opt/AMDSEV

Exit codes: 0 this firmware can carry the table; 1 it cannot; 2 the file
is not an OVMF image with a GUIDed table at all. With --scan, 0 if at
least one file can.
"""

from __future__ import annotations

import argparse
import struct
import sys
import uuid
from pathlib import Path

# The footer sits 48 bytes from the end: the last 32 are the reset vector.
FOOTER_OFFSET_FROM_END = 48
FOOTER_GUID = uuid.UUID("96b582de-1fb2-45f7-baea-a366c55a082d")
SEV_HASH_TABLE_RV_GUID = uuid.UUID("7255371f-3a3b-4b04-927b-1da6efa8d454")

# Each entry is [data][uint16 total length][16-byte GUID], laid out backwards
# from the footer. The length counts itself and the GUID.
ENTRY_HEADER = 16 + 2


class NotOvmf(Exception):
    """The file carries no OVMF GUIDed table."""


def entries(image: bytes) -> dict[uuid.UUID, bytes]:
    """Every GUIDed entry in the footer table, by GUID.

    Raises NotOvmf when the footer is absent, which is the ordinary answer
    for a file that is not an OVMF flash image rather than an error.
    """
    if len(image) < 4096:
        raise NotOvmf("shorter than a page")

    pos = len(image) - FOOTER_OFFSET_FROM_END
    # EFI_GUID is mixed-endian on disk; uuid.UUID(bytes_le=...) is exactly
    # that layout, which is why this is not a plain bytes comparison.
    if uuid.UUID(bytes_le=image[pos:pos + 16]) != FOOTER_GUID:
        raise NotOvmf("no OVMF table footer 48 bytes from the end")

    pos -= 2
    (table_len,) = struct.unpack_from("<H", image, pos)
    remaining = table_len - ENTRY_HEADER
    if remaining < 0:
        raise NotOvmf(f"footer declares a {table_len}-byte table")

    # The whole declared table has to fit in front of the footer before a
    # single step backwards is taken.
    #
    # Without this, `pos` goes negative on a crafted image and Python's
    # negative slicing quietly reads from the *end* of the file instead of
    # raising: the walk then returns fabricated entries, and a caller asking
    # "does this firmware reserve a hashes table" gets a confident answer
    # about bytes that are not a table. Any .fd under about 64 KiB with a
    # large declared length reaches it. Found on 2026-09-19 by the Rust
    # reimplementation of this walk, which could not express the bug because
    # a negative index there is a compile error rather than a different read.
    if remaining > pos:
        raise NotOvmf(f"table declares {remaining} bytes of entries, "
                      f"only {pos} precede the footer")

    found: dict[uuid.UUID, bytes] = {}
    while remaining > 0:
        pos -= 16
        entry_guid = uuid.UUID(bytes_le=image[pos:pos + 16])
        pos -= 2
        (entry_len,) = struct.unpack_from("<H", image, pos)
        if entry_len < ENTRY_HEADER or entry_len > remaining:
            raise NotOvmf(f"entry {entry_guid} declares {entry_len} bytes")
        data_len = entry_len - ENTRY_HEADER
        pos -= data_len
        # First match wins, counting from the footer.
        #
        # This walks backwards from the footer, so the first entry seen is the
        # one nearest it -- which is the one QEMU's pc_system_ovmf_table_find
        # stops at. Plain assignment let the furthest one win instead, and the
        # point of this tool is to answer the question QEMU will answer.
        found.setdefault(entry_guid, image[pos:pos + data_len])
        remaining -= entry_len
    return found


def hash_table_area(path: Path) -> tuple[int, int] | None:
    """(base, size) of the hashes table, or None when the entry is absent."""
    data = path.read_bytes()
    table = entries(data)
    area = table.get(SEV_HASH_TABLE_RV_GUID)
    if area is None or len(area) < 8:
        return None
    base, size = struct.unpack_from("<II", area, 0)
    return base, size


def report(path: Path, quiet: bool = False) -> int:
    try:
        area = hash_table_area(path)
    except NotOvmf as exc:
        if not quiet:
            print(f"{path}: not an OVMF image ({exc})")
        return 2
    except OSError as exc:
        if not quiet:
            print(f"{path}: {exc}")
        return 2

    if area is None:
        if not quiet:
            print(f"{path}: no SEV_HASH_TABLE_RV_GUID entry")
        return 1

    base, size = area
    if base == 0 or size == 0:
        if not quiet:
            print(f"{path}: entry present but EMPTY (base=0x{base:x} "
                  f"size=0x{size:x}) -- this is the build QEMU refuses")
        return 1

    print(f"{path}: USABLE (base=0x{base:x} size=0x{size:x})")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("path", help="an OVMF .fd, or a directory with --scan")
    ap.add_argument("--scan", action="store_true",
                    help="walk the directory and report every .fd")
    args = ap.parse_args()

    root = Path(args.path)
    if not args.scan:
        return report(root)

    if not root.is_dir():
        print(f"{root} is not a directory", file=sys.stderr)
        return 2

    usable = []
    for fd in sorted(root.rglob("*.fd")):
        # Quiet on the ones that are not OVMF at all: a scan printing a line
        # per file buries the one line that matters. Read once -- the first
        # version of this called report() twice per file, which on a tree of
        # firmware images is a lot of megabytes to answer the same question.
        rc = report(fd, quiet=True)
        if rc == 0:
            usable.append(fd)
        elif rc == 1:
            print(f"  unusable: {fd}")

    if usable:
        print("\nusable firmware:")
        for fd in usable:
            print(f"  {fd}")
        return 0

    print("\nNo .fd under this directory reserves a hashes table. Measured "
          "direct boot\nneeds OVMF built from OvmfPkg/AmdSev/AmdSevX64.dsc; "
          "the plain X64 build\nleaves the entry zeroed.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
