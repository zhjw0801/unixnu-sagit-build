#!/usr/bin/env python3
"""Update outer section offsets after the Sagit packer moves the Mach-O segments."""

import struct
import sys
import tempfile
from pathlib import Path

HEADER = struct.Struct("<IIIIIIII")
COMMAND = struct.Struct("<II")
SEG = struct.Struct("<II16sQQQQiiII")
SECT = struct.Struct("<16s16sQQIIIIIIII")
ZEROFILL = {1, 12, 18}


def bad(message):
    raise ValueError(message)


def parse(data, label, packed):
    if len(data) < HEADER.size:
        bad(f"{label}: truncated Mach-O header")
    magic, cpu, _, filetype, ncmds, sizeofcmds, _, _ = HEADER.unpack_from(data)
    if (magic, cpu, filetype) != (0xFEEDFACF, 0x0100000C, 2):
        bad(f"{label}: expected little-endian arm64 MH_EXECUTE")
    end = HEADER.size + sizeofcmds
    if not ncmds or end > len(data):
        bad(f"{label}: invalid command table bounds")
    pos, segments, ranges = HEADER.size, [], []
    for _ in range(ncmds):
        if pos + COMMAND.size > end:
            bad(f"{label}: truncated load command")
        command, size = COMMAND.unpack_from(data, pos)
        if size < COMMAND.size or size % 8 or pos + size > end:
            bad(f"{label}: invalid load command size")
        if command == 0x1D:
            bad(f"{label}: signed Mach-O is unsupported")
        if command == 0x19:
            if size < SEG.size:
                bad(f"{label}: truncated segment command")
            _, _, name, vmaddr, vmsize, fileoff, filesize, _, _, nsects, _ = SEG.unpack_from(data, pos)
            if size != SEG.size + nsects * SECT.size:
                bad(f"{label}: invalid section table size")
            if filesize and (fileoff + filesize > len(data) or packed and fileoff < end):
                bad(f"{label}: segment exceeds file or overlaps commands")
            if filesize:
                ranges.append((fileoff, fileoff + filesize))
            sections = []
            for index in range(nsects):
                base = pos + SEG.size + index * SECT.size
                fields = SECT.unpack_from(data, base)
                sectname, segname, addr, secsize, offset, _, _, nreloc, flags = fields[:9]
                if segname != name or addr < vmaddr or secsize > vmsize - (addr - vmaddr) or nreloc:
                    bad(f"{label}: section exceeds virtual bounds or has relocations")
                if secsize and (flags & 0xFF) not in ZEROFILL:
                    if addr - vmaddr > filesize - secsize:
                        bad(f"{label}: file-backed section exceeds file bounds")
                    if not packed and offset != fileoff + addr - vmaddr:
                        bad(f"{label}: source section disagrees with segment layout")
                sections.append((base, sectname, addr, secsize, offset, flags))
            segments.append((name, vmaddr, vmsize, fileoff, sections))
        pos += size
    if pos != end:
        bad(f"{label}: sizeofcmds does not match commands")
    if packed:
        ranges.sort()
        if any(right[0] < left[1] for left, right in zip(ranges, ranges[1:])):
            bad(f"{label}: file-backed segments overlap")
    if not segments:
        bad(f"{label}: missing segments")
    return segments


def main(argv):
    if len(argv) != 3:
        bad("usage: rebase-sagit-sections.py SOURCE PACKED")
    source_path, packed_path = map(Path, argv[1:])
    source, original = source_path.read_bytes(), packed_path.read_bytes()
    source_segments = parse(source, "source", False)
    packed_segments = parse(original, "packed", True)
    if len(source_segments) != len(packed_segments):
        bad("source and packed segment counts differ")
    result, changed = bytearray(original), 0
    for source_seg, packed_seg in zip(source_segments, packed_segments):
        if source_seg[:3] != packed_seg[:3] or len(source_seg[4]) != len(packed_seg[4]):
            bad("source and packed segment layouts differ")
        for source_sec, packed_sec in zip(source_seg[4], packed_seg[4]):
            _, name, addr, secsize, source_offset, flags = source_sec
            base, pname, paddr, psize, current_offset, pflags = packed_sec
            if (name, addr, secsize, flags) != (pname, paddr, psize, pflags):
                bad("source and packed section layouts differ")
            if not secsize or (flags & 0xFF) in ZEROFILL:
                continue
            target_offset = packed_seg[3] + addr - packed_seg[1]
            if current_offset not in (source_offset, target_offset):
                bad(f"unexpected offset for {packed_seg[0]!r}/{name!r}")
            if result[target_offset:target_offset + secsize] != source[source_offset:source_offset + secsize]:
                bad(f"source content differs for {packed_seg[0]!r}/{name!r}")
            if current_offset != target_offset:
                struct.pack_into("<I", result, base + 48, target_offset)
                changed += 1
    if changed:
        with tempfile.TemporaryDirectory(dir=packed_path.parent) as work:
            temp = Path(work) / "packed.macho"
            temp.write_bytes(result)
            temp.chmod(packed_path.stat().st_mode & 0o777)
            temp.replace(packed_path)
    print(f"adjusted {changed} section offset(s)")


if __name__ == "__main__":
    try:
        main(sys.argv)
    except (OSError, ValueError, struct.error) as error:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(1)
