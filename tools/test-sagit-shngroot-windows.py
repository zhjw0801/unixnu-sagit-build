#!/usr/bin/env python3
"""Apply the Sagit read-only patches offline and test the patched C parser."""

import ctypes as C
import hashlib
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import zlib

REBASED = Path(__file__).resolve().parents[1] / "rebased"
PATCH_57 = REBASED / "0057-sagit-ufs-ro-probe.patch"
PATCH_60 = REBASED / "0060-sagit-ufs-readonly-media.patch"
PATCH_64 = REBASED / "0064-sagit-shngroot-windows.patch"
HUNK = re.compile(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: .*)?")
SECTOR = 4096
PART_FIRST = 25321216
PART_LAST = 29515519
PART_BYTES = 16 * 1024**3
DISK_LAST = 29515775
IMAGE_BYTES = 8233418752
MAX_U64 = (1 << 64) - 1
WINDOWS = (
    (b"OS", 1048576, 5488281088),
    (b"SystemOS", 5490343936, 2743074816),
)


def require(condition, label):
    if not condition:
        raise AssertionError(label)


def verify_hunks(path):
    expected = None
    old = new = 0
    count = 0
    location = ""

    for line_no, line in enumerate(path.read_text().splitlines(), 1):
        if line.startswith(("diff --git ", "@@")) and expected is not None:
            require((old, new) == expected,
                    f"{location}: expected {expected}, counted {(old, new)}")
            expected = None
        if line.startswith("@@"):
            match = HUNK.fullmatch(line)
            location = f"{path.name}:{line_no}"
            require(match is not None, f"{location}: malformed hunk header")
            expected = tuple(int(match[i] or 1) for i in (2, 4))
            old = new = 0
            count += 1
        elif expected is not None and line != r"\ No newline at end of file":
            require(line[:1] in (" ", "+", "-"), f"{location}: invalid hunk line {line_no}")
            old += line[0] != "+"
            new += line[0] != "-"
    if expected is not None:
        require((old, new) == expected,
                f"{location}: expected {expected}, counted {(old, new)}")
    require(count > 0, f"{path.name}: no hunks")
    print(f"HUNKS {path.name}: {count} exact", flush=True)


def apply(tree, patch, *paths):
    includes = [f"--include={path}" for path in paths]
    for flags in (["--check"], []):
        subprocess.run(
            ["git", "apply", "--whitespace=error", *flags, *includes, str(patch)],
            cwd=tree, check=True,
        )
    print(f"PATCH {patch.name}: check=0 apply=0", flush=True)


def apply_stack(tree):
    # Seed only the XNU 8796 preimage needed by 0060. A literally empty tree
    # cannot accept its edits to existing files. The UFS source comes from 0057.
    files = {
        "iokit/KernelConfigTables.cpp": "\n" * 34 + """const char * gIOKernelConfigTables =
    "("
    "   {"
    "     'IOClass'         = IOPanicPlatform;"
    "     'IOProviderClass' = IOPlatformExpertDevice;"
    "     'IOProbeScore'    = 0:32;"
    "   }"
    ")";
""",
        "iokit/conf/files": "\n" * 124 + """# Property tables for kernel-linked objects

iokit/KernelConfigTables.cpp				optional iokitcpp

# BSD shim files

""",
    }
    for relative, content in files.items():
        path = tree / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    subprocess.run(["git", "init", "-q"], cwd=tree, check=True)
    apply(tree, PATCH_57, "osfmk/arm64/sagit_ufs_ro_probe.c", "osfmk/arm64/sagit_ufs_ro_probe.h")
    apply(tree, PATCH_60)
    apply(tree, PATCH_64)


class Window(C.Structure):
    _fields_ = [("name", C.c_char * 33), ("offset", C.c_uint64),
                ("size", C.c_uint64), ("sha256", C.c_uint8 * 32)]


class Layout(C.Structure):
    _fields_ = [("image_bytes", C.c_uint64), ("windows", Window * 2)]


def compile_parser(tree):
    source = tree / "test_parser.c"
    library = tree / "test_parser.dylib"
    source.write_text(r"""
#include <CommonCrypto/CommonDigest.h>
#include "sagit_shngroot_parser.h"

static bool hash(const void *p, size_t size, uint8_t out[32])
{
    return CC_SHA256(p, (CC_LONG)size, out) != NULL;
}

bool gpt(const uint8_t *hdr, const uint8_t *entries, size_t n, const char *name,
    uint64_t *first, uint64_t *last)
{
    return sagit_gpt_find_partition(hdr, entries, n, name, first, last);
}

bool shngroot(const uint8_t *hdr, uint64_t n, struct sagit_shngroot_layout *layout)
{
    return sagit_shngroot_parse_header(hdr, n, hash, layout);
}

bool slice(uint64_t first, uint64_t last, uint64_t off, uint64_t size,
    uint32_t block, uint64_t *start, uint64_t *nblocks)
{
    return sagit_shngroot_slice_bounds(first, last, off, size, block, start, nblocks);
}

bool read_span(uint64_t first, uint64_t logical_blocks, uint64_t block, uint64_t count,
    uint64_t *lba, uint64_t *skip, uint64_t *bytes)
{
    return sagit_shngroot_read_span(first, logical_blocks, block, count, lba, skip, bytes);
}

bool manifest(uint64_t first, uint64_t last, uint64_t off, uint64_t *lba)
{
    return sagit_shngroot_manifest_lba(first, last, off, lba);
}
""")
    cc = os.environ.get("CC", "/usr/bin/clang")
    subprocess.run(
        [cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-deprecated-declarations",
         "-DSAGIT_SHNGROOT_HOST_TEST", "-I", str(tree / "osfmk/arm64"), "-shared",
         str(source), "-o", str(library)], check=True,
    )
    print(f"COMPILE {cc}: exit=0", flush=True)
    api = C.CDLL(str(library))
    q = C.c_uint64
    p = C.POINTER(q)
    signatures = {
        "gpt": (C.c_char_p, C.c_char_p, C.c_size_t, C.c_char_p, p, p),
        "shngroot": (C.c_char_p, q, C.POINTER(Layout)),
        "slice": (q, q, q, q, C.c_uint32, p, p),
        "read_span": (q, q, q, q, p, p, p),
        "manifest": (q, q, q, p),
    }
    for name, args in signatures.items():
        function = getattr(api, name)
        function.argtypes = args
        function.restype = C.c_bool
    return api


def replaced(buf, offset, fmt, *values):
    changed = bytearray(buf)
    struct.pack_into(fmt, changed, offset, *values)
    return bytes(changed)


def gpt_header_crc(hdr):
    hdr = replaced(hdr, 16, "<I", 0)
    header_size, = struct.unpack_from("<I", hdr, 12)
    return replaced(hdr, 16, "<I", zlib.crc32(hdr[:header_size]))


def build_gpt():
    entries = bytearray(128 * 128)
    for i in range(18):
        first = 256 + i * 256
        last = first + 255
        name = f"sda{i + 1}"
        if i == 16:
            name, last = "userdata", PART_FIRST - 1
        elif i == 17:
            name, first, last = "unixnu", PART_FIRST, PART_LAST
        struct.pack_into("<16s16sQQQ72s", entries, i * 128, b"T" * 16,
                         bytes([i + 1]) * 16, first, last, 0, name.encode("utf-16le"))
    hdr = bytearray(SECTOR)
    struct.pack_into("<8sIIIIQQQQ16sQIII", hdr, 0, b"EFI PART", 0x10000, 92, 0,
                     0, 1, DISK_LAST, 6, DISK_LAST - 5, b"D" * 16, 2, 128, 128,
                     zlib.crc32(entries))
    return gpt_header_crc(bytes(hdr)), bytes(entries)


def test_gpt(api):
    hdr, entries = build_gpt()
    first = C.c_uint64()
    last = C.c_uint64()

    def find(header, table, name=b"unixnu"):
        return api.gpt(header, table, len(table), name, C.byref(first), C.byref(last))

    entry = 17 * 128
    bad_tables = {
        "missing unixnu": replaced(entries, entry + 56, "<72s", "unixnux".encode("utf-16le")),
        "nonzero UTF-16 high byte": replaced(entries, entry + 57, "<B", 1),
        "overlapping partition": replaced(entries, entry + 32, "<Q", PART_FIRST - 1),
        "after last usable": replaced(entries, entry + 40, "<Q", DISK_LAST - 4),
        "before first usable": replaced(entries, 32, "<Q", 5),
        "duplicate name": replaced(entries, 56, "<72s", "unixnu".encode("utf-16le")),
    }
    for label, table in bad_tables.items():
        checked_hdr = gpt_header_crc(replaced(hdr, 88, "<I", zlib.crc32(table)))
        require(not find(checked_hdr, table), label)

    require(not find(hdr, replaced(entries, 0, "<B", 1)), "entries CRC")
    require(not find(replaced(hdr, 16, "<I", 0), entries), "header CRC")
    require(not find(hdr, entries[:-1]), "truncated table")
    require(not find(hdr, entries, b"userdataX"), "exact name")
    for label, offset, fmt, value in (
        ("signature", 0, "<B", 0), ("revision", 8, "<I", 2),
        ("short header", 12, "<I", 91), ("oversize header", 12, "<I", 4097),
        ("reserved", 20, "<I", 1), ("current LBA", 24, "<Q", 2),
        ("table overlaps usable", 72, "<Q", 3), ("zero entry count", 80, "<I", 0),
        ("oversized entry count", 80, "<I", 0xffffffff),
        ("entry size", 84, "<I", 256),
    ):
        bad = gpt_header_crc(replaced(hdr, offset, fmt, value))
        require(not find(bad, entries), label)
    require(find(hdr, entries), "real disk geometry: unixnu lookup")
    require((first.value, last.value) == (PART_FIRST, PART_LAST), "unixnu endpoints")
    require((last.value - first.value + 1) * SECTOR == PART_BYTES, "exact 16 GiB")
    print(f"GPT PASS unixnu={first.value}..{last.value} sectors={PART_BYTES // SECTOR}")


def sign_header(hdr):
    return bytes(hdr[:4064]) + hashlib.sha256(hdr[:4064]).digest()


def test_shngroot(api):
    hdr = bytearray(SECTOR)
    struct.pack_into("<8sIIQ", hdr, 0, b"SHNGROOT", 1, 2, IMAGE_BYTES)
    for i, (name, offset, size) in enumerate(WINDOWS):
        struct.pack_into("<32sQQII32s40s", hdr, 24 + i * 128, name, offset, size, 512, 1,
                         hashlib.sha256(name).digest(), bytes(40))
    hdr = sign_header(hdr)
    layout = Layout()

    def parse(header, capacity=PART_BYTES):
        return api.shngroot(header, capacity, C.byref(layout))

    require(parse(hdr), "20H392 SHNGROOT header")
    require(layout.image_bytes == IMAGE_BYTES, "serialized image size")
    lba = C.c_uint64()
    blocks = C.c_uint64()

    def bounds(first, last, offset, size, block=SECTOR):
        return api.slice(first, last, offset, size, block, C.byref(lba), C.byref(blocks))

    physical_extents = ((25321472, 1339913), (26661632, 669696))
    for window, (name, offset, size), extent in zip(layout.windows, WINDOWS, physical_extents):
        require((window.name, window.offset, window.size) == (name, offset, size), name)
        require(bytes(window.sha256) == hashlib.sha256(name).digest(), "window SHA field")
        require(bounds(PART_FIRST, PART_LAST, offset, size), "slice bounds")
        require((lba.value, blocks.value) == extent, f"{name!r}: physical extent")
    require(layout.windows[0].size % SECTOR == 1536, "OS partial last sector")
    require(not parse(hdr, IMAGE_BYTES - 1), "image exceeds partition")
    require(not parse(hdr[:-1] + bytes([hdr[-1] ^ 1])), "embedded SHA mismatch")

    for label, offset, fmt, value in (
        ("magic", 0, "<B", 0), ("version", 8, "<I", 2), ("window count", 12, "<I", 3),
        ("empty name", 24, "<32s", b""), ("non-ASCII name", 24, "<B", 0x80),
        ("name padding", 28, "<B", 1), ("unaligned offset", 56, "<Q", 1048577),
        ("inside header", 56, "<Q", 0), ("empty window", 64, "<Q", 0),
        ("unaligned logical size", 64, "<Q", 5488281089),
        ("logical block size", 72, "<I", SECTOR), ("flags", 76, "<I", 3),
        ("entry reserved", 112, "<B", 1), ("unused header area", 280, "<B", 1),
        ("overlap", 184, "<Q", 1048576),
        ("window past image", 192, "<Q", 2743074816 + SECTOR),
    ):
        require(not parse(sign_header(replaced(hdr, offset, fmt, value))), label)
    overflow = replaced(hdr, 16, "<Q", MAX_U64)
    overflow = replaced(overflow, 56, "<Q", MAX_U64 - SECTOR + 1)
    overflow = replaced(overflow, 64, "<Q", SECTOR)
    require(not parse(sign_header(overflow), MAX_U64), "window end overflow")

    for first, last, offset, size, block in (
        (PART_LAST, PART_FIRST, SECTOR, 512, SECTOR),
        (PART_FIRST, PART_LAST, SECTOR, 512, 512),
        (PART_FIRST, PART_LAST, SECTOR + 1, 512, SECTOR),
        (PART_FIRST, PART_LAST, SECTOR, 0, SECTOR),
        (PART_FIRST, PART_LAST, PART_BYTES - SECTOR, SECTOR + 512, SECTOR),
        (0, MAX_U64, MAX_U64 - SECTOR + 1, SECTOR, SECTOR),
    ):
        require(not bounds(first, last, offset, size, block), "invalid slice")
    require(bounds(PART_FIRST, PART_LAST, PART_BYTES - SECTOR, 512), "partial last sector")
    require((lba.value, blocks.value) == (PART_LAST, 1), "last sector extent")
    print("SHNGROOT PASS OS=25321472+1339913 SystemOS=26661632+669696 physical sectors")


def test_manifest(api):
    lba = C.c_uint64()

    def check(first, last, offset):
        return api.manifest(first, last, offset, C.byref(lba))

    require(check(PART_FIRST, PART_LAST, 2621440) and lba.value == 27942656, "default 10 GiB LBA")
    require(check(PART_FIRST, PART_LAST, PART_LAST - PART_FIRST) and lba.value == PART_LAST,
            "header in last unixnu sector")
    require(not check(PART_FIRST, PART_LAST, PART_LAST - PART_FIRST + 1), "past unixnu")
    require(not check(PART_FIRST, PART_LAST, MAX_U64), "manifest LBA overflow")
    require(not check(PART_LAST, PART_FIRST, 0), "inverted partition")
    print("MANIFEST PASS default=27942656, partition limit and overflow rejected")


def test_read_span(api):
    first = PART_FIRST + WINDOWS[0][1] // SECTOR
    count = WINDOWS[0][2] // 512
    lba, skip, size = (C.c_uint64() for _ in range(3))

    def span(start, logical_blocks, block, nblks):
        return api.read_span(start, logical_blocks, block, nblks,
                             C.byref(lba), C.byref(skip), C.byref(size))

    require(span(first, count, 1, 1), "inner GPT logical LBA 1")
    require((lba.value, skip.value, size.value) == (first, 512, 512), "inner GPT byte range")
    require(span(first, count, 7, 2), "cross a physical sector")
    require((lba.value, skip.value, size.value) == (first, 3584, 1024), "cross-sector span")
    require(span(first, count, count - 1, 1), "last OS logical sector")
    require((lba.value, skip.value, size.value) == (first + 1339912, 1024, 512),
            "exact OS tail span")
    require(not span(first, count, count - 1, 2), "read into final sector padding")
    require(not span(first, count, count, 1), "read at logical end")
    require(not span(first, count, 0, 0), "empty read")
    require(not span(first, count, 0, MAX_U64), "oversized read")
    require(not span(MAX_U64, count, 7, 2), "physical end overflow")
    print("READ SPAN PASS inner GPT, cross-sector read, exact OS tail")


def main():
    verify_hunks(PATCH_64)
    with tempfile.TemporaryDirectory(prefix="sagit-shngroot-test-") as temp:
        tree = Path(temp)
        apply_stack(tree)
        api = compile_parser(tree)
        test_gpt(api)
        test_shngroot(api)
        test_read_span(api)
        test_manifest(api)
    print("PASS Sagit SHNGROOT patch stack and parser")


if __name__ == "__main__":
    main()
