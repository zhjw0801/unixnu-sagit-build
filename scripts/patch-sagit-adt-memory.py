#!/usr/bin/env python3
"""Parse, inspect, and safely set /chosen/darwinboot-memory-size in an Apple Device Tree (ADT).

Clean-room pure-stdlib helper matching unixnu-src/scripts/unixnu/devicetree.py:318-323:
- Property name: "darwinboot-memory-size" (under /chosen)
- Encoding: uint64 little-endian ("<Q", 8 bytes)
- Alignment: 2 MiB (0x200000) steps
- Default Phase 2B-1 bounds: [0x10000000, 0x3c000000] (256 MiB .. 960 MiB),
  sized for the low-RAM bank. 0056 checks the actual DWC3 DMA placement.
- Explicit --allow-high-ram permits larger sizes through 0x80000000 (2 GiB)
  for offline use only.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from pathlib import Path
import struct
import sys

LOW_RAM_MIN = 0x10000000   # 256 MiB (DarwinBoot default)
LOW_RAM_MAX = 0x3C000000   # 960 MiB (default low-RAM size ceiling)
HIGH_RAM_MAX = 0x80000000  # 2 GiB (offline opt-in size ceiling)
ALIGN_STEP = 0x200000      # 2 MiB (devicetree.py & DarwinBoot AdtNode requirement)
PROP_NAME = "darwinboot-memory-size"
PROP_FLAG_BIT = 0x80000000 # ADT length high bit (template/substitution flag)


class AdtError(ValueError):
    """Raised when an ADT binary is malformed or violates the size constraints."""


@dataclass
class AdtProperty:
    name: str
    raw_flags: int
    value: bytes


@dataclass
class AdtNode:
    properties: list[AdtProperty] = field(default_factory=list)
    children: list[AdtNode] = field(default_factory=list)

    @property
    def name(self) -> str:
        for prop in self.properties:
            if prop.name == "name":
                return prop.value.split(b"\0", 1)[0].decode("ascii", errors="replace")
        return ""


def _parse_node(buf: bytes, offset: int, depth: int = 0) -> tuple[AdtNode, int]:
    if depth > 64:
        raise AdtError("ADT nesting depth exceeded 64")
    if offset + 8 > len(buf):
        raise AdtError(f"Truncated ADT node header at offset {offset}")
    n_props, n_children = struct.unpack_from("<II", buf, offset)
    offset += 8
    props: list[AdtProperty] = []
    for _ in range(n_props):
        if offset + 36 > len(buf):
            raise AdtError(f"Truncated ADT property header at offset {offset}")
        raw_name, raw_len = struct.unpack_from("<32sI", buf, offset)
        offset += 36
        nul = raw_name.find(b"\0")
        if nul < 0:
            raise AdtError(f"Unterminated ADT property name at offset {offset - 36}")
        try:
            name = raw_name[:nul].decode("ascii")
        except UnicodeDecodeError as exc:
            raise AdtError(f"Non-ASCII ADT property name at offset {offset - 36}") from exc
        if any(raw_name[nul:]):
            # Preserve unusual padding? Standard devicetree.py zero-pads names.
            raise AdtError(f"Non-zero trailing bytes in ADT property name {name!r}")
        raw_flags = raw_len & PROP_FLAG_BIT
        length = raw_len & ~PROP_FLAG_BIT
        padded = (length + 3) & ~3
        if offset + padded > len(buf):
            raise AdtError(f"Truncated ADT property {name!r} data at offset {offset}")
        value = buf[offset:offset + length]
        if any(buf[offset + length:offset + padded]):
            raise AdtError(f"Non-zero alignment padding in ADT property {name!r}")
        offset += padded
        props.append(AdtProperty(name=name, raw_flags=raw_flags, value=value))
    children: list[AdtNode] = []
    for _ in range(n_children):
        child, offset = _parse_node(buf, offset, depth + 1)
        children.append(child)
    return AdtNode(properties=props, children=children), offset


def parse_adt(blob: bytes) -> AdtNode:
    root, end = _parse_node(blob, 0)
    if end != len(blob):
        raise AdtError(f"Trailing bytes after ADT root node: parsed {end} of {len(blob)}")
    if root.name != "device-tree":
        raise AdtError(f"Expected root node 'device-tree', got {root.name!r}")
    return root


def serialize_adt(root: AdtNode) -> bytes:
    out = bytearray()

    def emit(node: AdtNode) -> None:
        out.extend(struct.pack("<II", len(node.properties), len(node.children)))
        for prop in node.properties:
            encoded = prop.name.encode("ascii")
            if len(encoded) > 31:
                raise AdtError(f"ADT property name exceeds 31 bytes: {prop.name!r}")
            raw_len = (len(prop.value) & ~PROP_FLAG_BIT) | (prop.raw_flags & PROP_FLAG_BIT)
            out.extend(struct.pack("<32sI", encoded, raw_len))
            out.extend(prop.value)
            pad = -len(prop.value) % 4
            if pad:
                out.extend(b"\0" * pad)
        for child in node.children:
            emit(child)

    emit(root)
    return bytes(out)


def validate_owned_memory_size(raw: str, *, allow_high_ram: bool = False) -> int:
    try:
        size = int(raw, 0)
    except ValueError as exc:
        raise AdtError(f"Invalid owned memory size {raw!r}: expected integer/hex") from exc
    if size < LOW_RAM_MIN or (size > LOW_RAM_MAX and not allow_high_ram):
        raise AdtError(
            f"owned-memory-size 0x{size:x} outside Phase 2B-1 safe low-RAM bounds "
            f"[0x{LOW_RAM_MIN:x}, 0x{LOW_RAM_MAX:x}] (must not spill past 0x80000000 / 0x83300000)"
        )
    if size > HIGH_RAM_MAX:
        raise AdtError(
            f"owned-memory-size 0x{size:x} outside offline opt-in bounds "
            f"(maximum 0x{HIGH_RAM_MAX:x})"
        )
    if size % ALIGN_STEP != 0:
        raise AdtError(
            f"owned-memory-size 0x{size:x} is not 2 MiB (0x{ALIGN_STEP:x}) aligned"
        )
    return size


def find_unique_chosen(root: AdtNode) -> AdtNode:
    matches = [child for child in root.children if child.name == "chosen"]
    if len(matches) != 1:
        raise AdtError(f"Expected exactly 1 /chosen node, found {len(matches)}")
    return matches[0]


def match_rebuild_input(root: AdtNode, reference: bytes) -> None:
    """Replay just one candidate's entropy for an offline byte-for-byte check."""
    def random_seed(tree: AdtNode) -> AdtProperty:
        entries = [p for p in find_unique_chosen(tree).properties if p.name == "random-seed"]
        if len(entries) != 1 or len(entries[0].value) != 256:
            raise AdtError("Expected one 256-byte /chosen/random-seed")
        return entries[0]

    original = parse_adt(reference)
    random_seed(root).value = random_seed(original).value
    if serialize_adt(root) != reference:
        raise AdtError("Rebuilt ADT differs from the candidate beyond /chosen/random-seed")


def set_owned_memory_size(root: AdtNode, size: int) -> None:
    # Ensure no misplaced darwinboot-memory-size exists outside /chosen.
    def check_others(node: AdtNode, is_chosen: bool) -> None:
        if not is_chosen:
            for prop in node.properties:
                if prop.name == PROP_NAME:
                    raise AdtError(f"Unexpected {PROP_NAME!r} outside /chosen (in {node.name!r})")
        for child in node.children:
            check_others(child, child.name == "chosen" and node is root)

    check_others(root, False)
    chosen = find_unique_chosen(root)
    encoded = struct.pack("<Q", size)
    existing = [prop for prop in chosen.properties if prop.name == PROP_NAME]
    if len(existing) > 1:
        raise AdtError(f"Duplicate {PROP_NAME!r} entries found in /chosen ({len(existing)})")
    if existing:
        existing[0].raw_flags = 0
        existing[0].value = encoded
    else:
        chosen.properties.append(AdtProperty(name=PROP_NAME, raw_flags=0, value=encoded))


def get_owned_memory_size(root: AdtNode) -> int | None:
    chosen = find_unique_chosen(root)
    matches = [prop for prop in chosen.properties if prop.name == PROP_NAME]
    if not matches:
        return None
    if len(matches) != 1:
        raise AdtError(f"Duplicate {PROP_NAME!r} entries found in /chosen ({len(matches)})")
    prop = matches[0]
    if prop.raw_flags != 0 or len(prop.value) != 8:
        raise AdtError(
            f"Malformed {PROP_NAME!r}: flags=0x{prop.raw_flags:x} len={len(prop.value)} (expected 8-byte u64 LE)"
        )
    return struct.unpack("<Q", prop.value)[0]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, help="Input ADT path")
    parser.add_argument("--output", type=Path, help="Output ADT path (defaults to --input when mutating)")
    parser.add_argument("--owned-memory-size", metavar="HEX",
                        help="Target /chosen/darwinboot-memory-size (2 MiB aligned)")
    parser.add_argument("--validate-size", metavar="HEX", help="Validate HEX size and print canonical 0x... value")
    parser.add_argument("--allow-high-ram", action="store_true",
                        help="Offline only: allow 2 MiB-aligned sizes above 0x3c000000 through 0x80000000")
    parser.add_argument("--inspect", action="store_true", help="Print current /chosen memory properties")
    parser.add_argument("--rebuild-against", type=Path,
                        help="Offline comparison only: replay the original candidate's random input")
    arguments = sys.argv[1:] if argv is None else argv
    args = parser.parse_args(arguments)
    if args.allow_high_ram and "--allow-high-ram" not in arguments:
        parser.error("high RAM opt-in requires the full --allow-high-ram flag")

    def validate_cli_size(raw: str) -> int:
        size = validate_owned_memory_size(raw, allow_high_ram=args.allow_high_ram)
        if size > LOW_RAM_MAX:
            print(
                f"warning: high RAM size 0x{size:x} is for offline use only; "
                "do not boot on hardware until DWC3 low-address DMA is decoupled "
                "from high kernel RAM and EDK2 provides a verified hole-free RAM window.",
                file=sys.stderr,
            )
        return size

    try:
        if args.rebuild_against and args.owned_memory_size is None:
            raise AdtError("--rebuild-against requires --owned-memory-size")
        if args.validate_size is not None:
            size = validate_cli_size(args.validate_size)
            print(f"0x{size:x}")
            return 0
        if args.input is None:
            raise AdtError("--input is required unless --validate-size is used")
        blob = args.input.read_bytes()
        root = parse_adt(blob)
        if args.inspect and args.owned_memory_size is None:
            chosen = find_unique_chosen(root)
            for key in ("dram-base", "dram-size", PROP_NAME):
                matches = [p for p in chosen.properties if p.name == key]
                if not matches:
                    print(f"{key}: <absent>")
                elif len(matches) == 1 and len(matches[0].value) == 8:
                    print(f"{key}: 0x{struct.unpack('<Q', matches[0].value)[0]:x}")
                else:
                    print(f"{key}: <{len(matches)} entries>")
            return 0

        if args.owned_memory_size is not None:
            size = validate_cli_size(args.owned_memory_size)
            set_owned_memory_size(root, size)
            if args.rebuild_against:
                match_rebuild_input(root, args.rebuild_against.read_bytes())
                print("Offline rebuild matched the candidate ADT using its original random input")
            out_blob = serialize_adt(root)
            # Re-parse output as an integrity check before writing.
            verified = get_owned_memory_size(parse_adt(out_blob))
            if verified != size:
                raise AdtError(f"Round-trip verification failed: got {verified}, expected {size}")
            target = args.output or args.input
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(out_blob)
            print(f"{target}: set /chosen/{PROP_NAME}=0x{size:x} ({size // (1024 * 1024)} MiB, {len(out_blob)} bytes)")
            return 0

        # No mutation requested: verify strict byte-for-byte round-trip.
        out_blob = serialize_adt(root)
        if out_blob != blob:
            raise AdtError("Byte-for-byte ADT round-trip mismatch")
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_bytes(out_blob)
        print(f"{args.input}: verified ADT round-trip ({len(out_blob)} bytes)")
        return 0
    except AdtError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
