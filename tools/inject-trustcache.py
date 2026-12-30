#!/usr/bin/env python3
"""Validate a DarwinBoot trust-cache bundle or copy it into a FAT16 payload image."""

import argparse
import json
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path
from uuid import UUID


U32 = struct.Struct("<I")
MODULE_HEADER = struct.Struct("<I16sI")
ENTRY_SIZE = 24
CDHASH_SIZE = 20
SECTOR_SIZE = 512
SIDECAR = "::/EFI/UniXNU/Payloads/kernel.macho.trustcache"


def validate_bundle(data: bytes) -> dict:
    if len(data) < U32.size:
        raise ValueError("truncated bundle count")
    count, = U32.unpack_from(data)
    if not 1 <= count <= 128:
        raise ValueError(f"invalid bundle module count {count}, expected 1–128")

    header_size = U32.size * (1 + count)
    if len(data) < header_size:
        raise ValueError("truncated module offset table")
    offsets = struct.unpack_from(f"<{count}I", data, U32.size)
    if offsets[0] != header_size:
        raise ValueError(f"first module offset must be {header_size}, got {offsets[0]}")
    if any(offset % U32.size for offset in offsets):
        raise ValueError("module offsets must be 4-byte aligned")

    modules = []
    boundaries = (*offsets, len(data))
    for index, (start, end) in enumerate(zip(boundaries, boundaries[1:]), 1):
        if not start < end <= len(data):
            raise ValueError(f"module {index}: invalid offset range {start}..{end}")
        if end - start < MODULE_HEADER.size:
            raise ValueError(f"module {index}: truncated module header")
        version, uuid, entries = MODULE_HEADER.unpack_from(data, start)
        if version != 2:
            raise ValueError(f"module {index}: invalid version {version}, expected 2")
        if entries == 0:
            raise ValueError(f"module {index}: empty entry table")

        entry_start = start + MODULE_HEADER.size
        expected_end = entry_start + entries * ENTRY_SIZE
        if end != expected_end:
            boundary = "EOF" if index == count else f"module {index + 1} offset"
            raise ValueError(f"module {index}: expected {boundary} at {expected_end}, got {end}")

        previous_hash = b""
        for entry in range(entry_start, end, ENTRY_SIZE):
            cdhash = data[entry:entry + CDHASH_SIZE]
            if cdhash <= previous_hash:
                raise ValueError(f"module {index}: cdhashes must be strictly ascending")
            if not 1 <= data[entry + CDHASH_SIZE] <= 4:
                raise ValueError(f"module {index}: invalid cdhash type at offset {entry}")
            previous_hash = cdhash

        modules.append({"offset": start, "version": version, "uuid": str(UUID(bytes=uuid)),
                        "entry_count": entries})

    return {"module_count": count, "entry_count": sum(m["entry_count"] for m in modules),
            "size": len(data), "modules": modules}


def validate_fat(image: Path) -> None:
    with image.open("rb") as stream:
        boot = stream.read(SECTOR_SIZE)
    if (len(boot) != SECTOR_SIZE or boot[510:512] != b"\x55\xaa"
            or boot[11:13] != b"\x00\x02" or boot[43:54] != b"ADRENOLINE "
            or boot[54:62] != b"FAT16   "):
        raise ValueError("expected a 512-byte-sector ADRENOLINE FAT16 volume")
    sectors = struct.unpack_from("<H", boot, 19)[0] or U32.unpack_from(boot, 32)[0]
    if sectors * SECTOR_SIZE != image.stat().st_size:
        raise ValueError("FAT16 sector count disagrees with the image size")


def inject(fat: Path, out: Path, bundle: Path, data: bytes) -> None:
    for source in (fat, bundle):
        if source.resolve() == out.resolve() or (out.exists() and out.samefile(source)):
            raise ValueError(f"--out must differ from input {source}")

    validate_fat(fat)
    mcopy = shutil.which("mcopy")
    if mcopy is None:
        raise ValueError("mcopy is required for injection (install mtools)")

    with tempfile.TemporaryDirectory(prefix=".inject-trustcache-", dir=out.parent) as tmp:
        scratch = Path(tmp)
        candidate = scratch / "payload.img"
        sidecar = scratch / "kernel.macho.trustcache"
        shutil.copyfile(fat, candidate)
        sidecar.write_bytes(data)
        subprocess.run([str(Path(mcopy).absolute()), "-o", "-Q", "-i", candidate.name,
                        sidecar.name, SIDECAR], cwd=scratch, check=True)
        candidate.replace(out)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--validate-only", type=Path, metavar="BUNDLE")
    mode.add_argument("--fat", type=Path, metavar="IMAGE")
    parser.add_argument("--out", type=Path, metavar="IMAGE")
    parser.add_argument("--trustcache", type=Path, metavar="BUNDLE")
    parser.add_argument("--json", action="store_true", help="report validation results as JSON")
    args = parser.parse_args()
    if args.validate_only is not None:
        if args.out is not None or args.trustcache is not None:
            parser.error("--validate-only cannot be combined with --out or --trustcache")
    elif args.out is None or args.trustcache is None or args.json:
        parser.error("--fat requires --out and --trustcache, and --json requires --validate-only")

    bundle = args.validate_only or args.trustcache
    try:
        data = bundle.read_bytes()
        report = validate_bundle(data)
        if args.fat is not None:
            inject(args.fat, args.out, bundle, data)
            print(f"Wrote {args.out} with {SIDECAR}")
        elif args.json:
            print(json.dumps(report, indent=2))
        else:
            print(f"Valid trust-cache bundle: {report['module_count']} modules, "
                  f"{report['entry_count']} entries, {report['size']} bytes")
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
