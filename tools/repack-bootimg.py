#!/usr/bin/env python3
"""Repack or verify a Sagit Android v1 boot image with gzip firmware and DTB."""

import argparse
import struct
import zlib
from pathlib import Path

PAGE_SIZE = 2048
HEADER_SIZE = 1648
RAMDISK_LIMIT = 36 << 20


def align(size):
    return (size + PAGE_SIZE - 1) & -PAGE_SIZE


def padded(data):
    return data + bytes(align(len(data)) - len(data))


def split_kernel(kernel):
    decoder = zlib.decompressobj(wbits=31)
    # Bound decoded firmware even when verifying a malformed image.
    decoder.decompress(kernel, 64 << 20)
    if not decoder.eof:
        raise ValueError("invalid or oversized gzip firmware")
    dtb = decoder.unused_data
    if not dtb:
        raise ValueError("kernel section has no complete appended DTB")
    offset = 0
    while offset < len(dtb):
        if len(dtb) - offset < 40:
            raise ValueError("truncated appended DTB header")
        magic, size, structure, strings, reserve, _, _, _, strings_size, structure_size = (
            struct.unpack_from(">10I", dtb, offset)
        )
        if (magic != 0xD00DFEED or not 40 <= size <= len(dtb) - offset
                or not 40 <= reserve <= size - 16
                or not 40 <= structure <= size - structure_size
                or not 40 <= strings <= size - strings_size):
            raise ValueError("invalid appended DTB header or extent")
        offset += size
    return kernel[:-len(dtb)], dtb


def unpack(image, *, enforce_limit=True):
    header = image[:PAGE_SIZE]
    if len(header) != PAGE_SIZE or header[:8] != b"ANDROID!":
        raise ValueError("missing Android boot header")
    page, version = struct.unpack_from("<II", header, 36)
    recovery_size, recovery_offset, header_size = struct.unpack_from("<IQI", header, 1632)
    if (page, version, header_size) != (PAGE_SIZE, 1, HEADER_SIZE):
        raise ValueError("expected page_size=2048, header_version=1, header_size=1648")
    kernel_size, _, ramdisk_size, _, second_size = struct.unpack_from("<5I", header, 8)
    if enforce_limit and ramdisk_size >= RAMDISK_LIMIT:
        raise ValueError("ramdisk must be smaller than 36 MiB")

    offset = PAGE_SIZE
    sections = []
    for label, size in (("kernel", kernel_size), ("ramdisk", ramdisk_size),
                        ("second", second_size), ("recovery DTBO", recovery_size)):
        if label == "recovery DTBO" and size and recovery_offset != offset:
            raise ValueError("recovery DTBO offset disagrees with section layout")
        end = offset + align(size)
        if end > len(image):
            raise ValueError(f"truncated {label} section or padding")
        sections.append(image[offset:offset + size])
        offset = end
    if any(image[offset:]):
        raise ValueError("unexpected data after the v1 boot sections")
    kernel, ramdisk, second, recovery = sections
    firmware, dtb = split_kernel(kernel)
    return header, firmware, dtb, ramdisk, second, recovery


def verify(image, *, firmware=None, dtb=None, ramdisk=None):
    parts = unpack(image)
    for name, actual, expected in zip(("firmware", "DTB", "ramdisk"),
                                      parts[1:4], (firmware, dtb, ramdisk)):
        if expected is not None and actual != expected:
            raise ValueError(f"{name} bytes differ from input")
    print(f"Verified Android boot v1: header_size=1648, page_size=2048, "
          f"firmware={len(parts[1])}, dtb={len(parts[2])}, ramdisk={len(parts[3])} bytes")
    return parts


def repack(base, ramdisk, firmware=None, dtb=None):
    header, old_firmware, old_dtb, _, second, recovery = unpack(base, enforce_limit=False)
    if len(ramdisk) >= RAMDISK_LIMIT:
        raise ValueError("ramdisk must be smaller than 36 MiB")
    header = bytearray(header)
    if firmware is None:
        firmware, dtb = old_firmware, old_dtb
    else:
        struct.pack_into("<I", header, 8, len(firmware) + len(dtb))
    struct.pack_into("<I", header, 16, len(ramdisk))
    body = padded(firmware + dtb) + padded(ramdisk) + padded(second)
    if recovery and struct.unpack_from("<Q", header, 1636)[0] != PAGE_SIZE + len(body):
        raise ValueError("repacking would move recovery DTBO and change its header offset")
    image = bytes(header) + body + padded(recovery)
    parts = verify(image, firmware=firmware, dtb=dtb, ramdisk=ramdisk)
    if parts[4:] != (second, recovery):
        raise ValueError("repacked second or recovery section differs from input")
    return image


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--base", type=Path, help="base Android boot v1 image")
    mode.add_argument("--verify", type=Path, help="verify an existing Android boot v1 image")
    parser.add_argument("--ramdisk", type=Path)
    parser.add_argument("--firmware-gz", type=Path)
    parser.add_argument("--dtb", type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if args.base and (not args.out or not args.ramdisk):
        parser.error("--base requires --ramdisk and --out")
    if args.base and bool(args.firmware_gz) != bool(args.dtb):
        parser.error("--firmware-gz and --dtb must be supplied together when repacking")
    if args.verify and args.out:
        parser.error("--out is only valid with --base")

    try:
        firmware = args.firmware_gz.read_bytes() if args.firmware_gz else None
        dtb = args.dtb.read_bytes() if args.dtb else None
        ramdisk = args.ramdisk.read_bytes() if args.ramdisk else None
        if args.verify:
            verify(args.verify.read_bytes(), firmware=firmware, dtb=dtb, ramdisk=ramdisk)
        else:
            args.out.write_bytes(repack(args.base.read_bytes(), ramdisk, firmware, dtb))
    except (OSError, ValueError, zlib.error, struct.error) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")


if __name__ == "__main__":
    main()
