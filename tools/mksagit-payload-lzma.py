#!/usr/bin/env python3
"""Build a FAT16 Sagit payload or compress an existing one for RamDiskDxe."""

import argparse
import lzma
import struct
import subprocess
import sys
import zlib
from pathlib import Path

MAGIC = int.from_bytes(b"UNXLZMA1", "little")
HEADER = struct.Struct("<QIIQQII32x")
PAGE_SIZE = 2048
SECTOR_SIZE = 512
MIN_RAW_SIZE = 1 << 20
MAX_RAW_SIZE = 64 << 20
RAMDISK_LIMIT = 36 << 20
LZMA_HEADER_SIZE = 13


def validate_fat(raw):
    if not MIN_RAW_SIZE <= len(raw) <= MAX_RAW_SIZE:
        raise ValueError("expanded FAT volume must be between 1 and 64 MiB")
    sectors = struct.unpack_from("<H", raw, 19)[0] or struct.unpack_from("<I", raw, 32)[0]
    if (raw[510:512] != b"\x55\xaa" or raw[11:13] != b"\x00\x02"
            or raw[43:54] != b"ADRENOLINE " or raw[54:62] != b"FAT16   "
            or sectors * SECTOR_SIZE != len(raw)):
        raise ValueError("expected a complete 512-byte-sector ADRENOLINE FAT16 volume")


def unpack(blob):
    if not HEADER.size <= len(blob) < RAMDISK_LIMIT or len(blob) % PAGE_SIZE:
        raise ValueError("UNXLZMA1 transport must be page-aligned and smaller than 36 MiB")
    magic, version, header_size, stored, expanded, stream_crc, raw_crc = HEADER.unpack_from(blob)
    if (magic, version, header_size) != (MAGIC, 1, HEADER.size):
        raise ValueError("invalid UNXLZMA1 header")
    end = header_size + stored
    if (stored <= LZMA_HEADER_SIZE or not MIN_RAW_SIZE <= expanded <= MAX_RAW_SIZE
            or expanded % SECTOR_SIZE or end > len(blob)
            or len(blob) - end >= PAGE_SIZE or any(blob[end:])):
        raise ValueError("invalid UNXLZMA1 sizes or padding")
    stream = blob[header_size:end]
    if zlib.crc32(stream) != stream_crc:
        raise ValueError("UNXLZMA1 stream CRC mismatch")
    if struct.unpack_from("<Q", stream, 5)[0] != expanded:
        raise ValueError("LZMA-alone decoded size disagrees with UNXLZMA1")
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=MAX_RAW_SIZE)
    raw = decoder.decompress(stream, max_length=expanded + 1)
    if not decoder.eof or decoder.unused_data or len(raw) != expanded:
        raise ValueError("LZMA-alone stream length disagrees with UNXLZMA1")
    if zlib.crc32(raw) != raw_crc:
        raise ValueError("UNXLZMA1 raw CRC mismatch")
    validate_fat(raw)
    return raw


def pack(raw):
    validate_fat(raw)
    encoded = lzma.compress(raw, format=lzma.FORMAT_ALONE, preset=6)
    # LZMA-alone stores five property bytes, an eight-byte size and the stream.
    stream = encoded[:5] + struct.pack("<Q", len(raw)) + encoded[LZMA_HEADER_SIZE:]
    blob = HEADER.pack(MAGIC, 1, HEADER.size, len(stream), len(raw),
                       zlib.crc32(stream), zlib.crc32(raw)) + stream
    blob += bytes(-len(blob) % PAGE_SIZE)
    if unpack(blob) != raw:
        raise ValueError("UNXLZMA1 round-trip differs from the FAT input")
    return blob


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--compress-only", type=Path, metavar="FAT_IMG")
    mode.add_argument("--packer", type=Path, metavar="MKSAGIT_PAYLOAD_PY")
    mode.add_argument("--verify", type=Path, metavar="UNXLZMA1")
    parser.add_argument("--image", type=Path, help="raw FAT output when running --packer")
    parser.add_argument("--out", type=Path, help="compressed output")
    argv = sys.argv[1:]
    forwarded = []
    if "--" in argv:
        split = argv.index("--")
        argv, forwarded = argv[:split], argv[split + 1:]
    args = parser.parse_args(argv)
    if args.packer and not args.image:
        parser.error("--packer requires --image")
    if not args.packer and (args.image or forwarded):
        parser.error("--image and forwarded arguments require --packer")
    if bool(args.out) == bool(args.verify):
        parser.error("--out is required when packing and forbidden with --verify")
    if args.packer and any(arg.split("=")[0] in ("--output", "--lzma") for arg in forwarded):
        parser.error("the wrapper supplies the FAT output and compression options")

    try:
        if args.verify:
            blob = args.verify.read_bytes()
            raw = unpack(blob)
        else:
            image = args.compress_only or args.image
            if image.resolve() == args.out.resolve():
                raise ValueError("raw FAT and compressed output paths must differ")
            if args.packer:
                subprocess.run([sys.executable, str(args.packer), *forwarded,
                                "--output", str(image)], check=True)
            raw = image.read_bytes()
            blob = pack(raw)
            args.out.write_bytes(blob)
        print(f"Verified UNXLZMA1: raw={len(raw)}, transport={len(blob)} bytes (both CRCs)")
    except (OSError, ValueError, lzma.LZMAError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")


if __name__ == "__main__":
    main()
