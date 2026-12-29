#!/usr/bin/env python3
"""Clean-room Apple Device Tree (ADT) inspector and 20H392 security aligner.

Pure Python stdlib. Supports:
  - Byte-exact round-trip verification (--verify-roundtrip)
  - Structured tree inspection (--inspect [--json])
  - Zero-bypass Stage 3 security alignment for Xiaomi Mi 6 (sagit, 20H392):
      * Populates 48-byte SHA-384 BNCH inside the single
        /chosen/manifest-properties node (no duplicate sibling nodes).
      * Removes conflicting all-zero /chosen/boot-manifest-hash placeholder
        so AppleImage4 takes the documented mix-n-match continuation path and
        native_owner_publish_boot_manifest() does not hit the collision guard.
      * Aligns /chosen security flags to match 20H392 / 21H461 bring-up:
          osenvironment = "main"
          crypto-hash-method = "sha2-384"
          certificate-production-status = 0
          effective-production-status-ap = 0
          certificate-security-mode = 1
          effective-security-mode-sep = 1
          amfi-only-platform-code = 1
          mix-n-match-prevention-status = 0 (created only if absent)
      * Optionally (--strict-20h392) drops conflicting raw-mirrored D20AP
        template placeholders when still at their template values.

Does NOT weaken AppleImage4, AMFI, or CoreTrust and rejects any attempt to
lower crypto-hash-method or introduce auth-bypass keys.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
from typing import Any

SYSCFG_REF_FLAG = 0x80000000
SHA384_LEN = 48
DEFAULT_BOOT_NONCE_SEED = b"sagit-20h392-stage3-bringup-nonce-v1"

ALIGNED_CHOSEN_PROPS: dict[str, bytes] = {
    "osenvironment": b"main\0",
    "crypto-hash-method": b"sha2-384\0",
    "certificate-production-status": struct.pack("<I", 0),
    "effective-production-status-ap": struct.pack("<I", 0),
    "certificate-security-mode": struct.pack("<I", 1),
    "effective-security-mode-sep": struct.pack("<I", 1),
    "amfi-only-platform-code": struct.pack("<I", 1),
}

# Raw-mirrored D20AP template entries in /chosen that contradict the aligned
# Stage 3 security properties or represent nonexistent Apple SEP/fused zeros.
# Each entry maps property name -> exact template value allowed to be dropped.
STRICT_20H392_TEMPLATE_DROPS: dict[str, bytes] = {
    "effective-security-mode-ap": struct.pack("<I", 0),
    "secure-boot": struct.pack("<I", 0),
    "sepfw-load-at-boot": struct.pack("<I", 1),
    "amfi-allows-trust-cache-load": struct.pack("<I", 0),
    "effective-production-status-sep": struct.pack("<I", 0),
    "development-cert": struct.pack("<I", 0),
    "production-cert": struct.pack("<I", 0),
    "gid-aes-key": struct.pack("<I", 0),
    "uid-aes-key": struct.pack("<I", 0),
    "system-trusted": struct.pack("<I", 0),
    "use-recovery-securityd": struct.pack("<I", 0),
    "allow-ap-nonce-retrieval": b"",
    "boot-nonce": bytes(8),
    "die-id": bytes(8),
    "unique-device-id": bytes(16),
    "dram-vendor": bytes(16),
    "dram-vendor-id": bytes(4),
    "firmware-version": bytes(256),
}

FORBIDDEN_BYPASS_KEYS = frozenset({
    "amfi_get_out_of_my_way",
    "amfi_allow_any_signature",
    "amfi_unrestrict_task_for_pid",
    "skip-cs",
    "sirius-skip-cs",
    "cs_enforcement_disable",
    "cs_debug",
})

FORBIDDEN_BOOT_ARG_TOKENS = FORBIDDEN_BYPASS_KEYS


class AdtError(ValueError):
    """Raised on malformed ADT input or violated invariants."""


@dataclass
class AdtProperty:
    raw_name: bytes
    raw_len: int
    data: bytes
    pad: bytes = b""

    def __post_init__(self) -> None:
        if len(self.raw_name) != 32:
            raise AdtError(f"property raw_name must be 32 bytes, got {len(self.raw_name)}")
        expected_size = self.raw_len & ~SYSCFG_REF_FLAG
        if expected_size != len(self.data):
            raise AdtError(
                f"property {self.name!r}: length field {expected_size} != data length {len(self.data)}"
            )
        expected_pad = (-len(self.data)) % 4
        if not self.pad and expected_pad:
            self.pad = bytes(expected_pad)
        if len(self.pad) != expected_pad:
            raise AdtError(
                f"property {self.name!r}: pad length {len(self.pad)} != expected {expected_pad}"
            )

    @property
    def name(self) -> str:
        nul = self.raw_name.find(b"\0")
        if nul <= 0:
            raise AdtError(f"invalid property name field: {self.raw_name!r}")
        try:
            return self.raw_name[:nul].decode("ascii")
        except UnicodeDecodeError as exc:
            raise AdtError(f"non-ASCII property name: {self.raw_name!r}") from exc

    @property
    def is_reference(self) -> bool:
        return bool(self.raw_len & SYSCFG_REF_FLAG)

    @property
    def size(self) -> int:
        return len(self.data)

    @classmethod
    def make(cls, name: str, data: bytes, *, reference: bool = False) -> AdtProperty:
        encoded = name.encode("ascii")
        if not encoded or len(encoded) > 31 or b"\0" in encoded:
            raise AdtError(f"invalid ADT property name: {name!r}")
        raw_name = encoded + bytes(32 - len(encoded))
        raw_len = len(data) | (SYSCFG_REF_FLAG if reference else 0)
        return cls(raw_name=raw_name, raw_len=raw_len, data=bytes(data), pad=bytes((-len(data)) % 4))

    def to_bytes(self) -> bytes:
        return struct.pack("<32sI", self.raw_name, self.raw_len) + self.data + self.pad


@dataclass
class AdtNode:
    properties: list[AdtProperty] = field(default_factory=list)
    children: list[AdtNode] = field(default_factory=list)

    @property
    def name(self) -> str:
        matches = [p for p in self.properties if p.name == "name"]
        if len(matches) != 1:
            raise AdtError(f"ADT node expected exactly 1 'name' property, found {len(matches)}")
        raw = matches[0].data
        if not raw.endswith(b"\0"):
            raise AdtError(f"ADT node name is not NUL-terminated: {raw!r}")
        try:
            return raw[:-1].decode("ascii")
        except UnicodeDecodeError as exc:
            raise AdtError(f"ADT node name is not ASCII: {raw!r}") from exc

    def find_props(self, key: str) -> list[AdtProperty]:
        return [p for p in self.properties if p.name == key]

    def get_prop(self, key: str) -> AdtProperty | None:
        matches = self.find_props(key)
        if len(matches) > 1:
            raise AdtError(f"node {self.name!r}: duplicate property {key!r} ({len(matches)})")
        return matches[0] if matches else None

    def set_prop(self, key: str, data: bytes, *, reference: bool = False) -> str:
        matches = [i for i, p in enumerate(self.properties) if p.name == key]
        if len(matches) > 1:
            raise AdtError(f"node {self.name!r}: duplicate property {key!r} ({len(matches)})")
        new_prop = AdtProperty.make(key, data, reference=reference)
        if matches:
            old = self.properties[matches[0]]
            if old.raw_len == new_prop.raw_len and old.data == new_prop.data:
                return "unchanged"
            self.properties[matches[0]] = new_prop
            return "updated"
        self.properties.append(new_prop)
        return "added"

    def remove_prop(self, key: str) -> bool:
        before = len(self.properties)
        self.properties = [p for p in self.properties if p.name != key]
        return len(self.properties) != before

    def find_children(self, child_name: str) -> list[AdtNode]:
        return [c for c in self.children if c.name == child_name]

    def to_bytes(self) -> bytes:
        header = struct.pack("<II", len(self.properties), len(self.children))
        prop_bytes = b"".join(p.to_bytes() for p in self.properties)
        child_bytes = b"".join(c.to_bytes() for c in self.children)
        return header + prop_bytes + child_bytes


def parse_adt(blob: bytes) -> AdtNode:
    """Parse an entire ADT binary blob strictly to EOF."""
    total = len(blob)

    def read_node(offset: int) -> tuple[AdtNode, int]:
        if offset + 8 > total:
            raise AdtError(f"truncated node header at offset {offset:#x}")
        nprops, nchildren = struct.unpack_from("<II", blob, offset)
        offset += 8
        props: list[AdtProperty] = []
        seen_props: set[str] = set()
        for _ in range(nprops):
            if offset + 36 > total:
                raise AdtError(f"truncated property header at offset {offset:#x}")
            raw_name, raw_len = struct.unpack_from("<32sI", blob, offset)
            offset += 36
            size = raw_len & ~SYSCFG_REF_FLAG
            pad_len = (-size) % 4
            if offset + size + pad_len > total:
                raise AdtError(f"truncated property data at offset {offset:#x} (need {size + pad_len})")
            data = blob[offset:offset + size]
            pad = blob[offset + size:offset + size + pad_len]
            offset += size + pad_len
            prop = AdtProperty(raw_name=raw_name, raw_len=raw_len, data=data, pad=pad)
            if prop.name in seen_props:
                raise AdtError(f"duplicate property {prop.name!r} within a single node")
            seen_props.add(prop.name)
            props.append(prop)
        children: list[AdtNode] = []
        for _ in range(nchildren):
            child, offset = read_node(offset)
            children.append(child)
        node = AdtNode(properties=props, children=children)
        _ = node.name  # validate unique NUL-terminated ASCII name
        return node, offset

    root, end = read_node(0)
    if end != total:
        raise AdtError(f"trailing bytes after ADT root: parsed {end}, file size {total}")
    return root


def find_duplicate_siblings(node: AdtNode, path: str = "") -> list[str]:
    here = f"{path}/{node.name}" if path else f"/{node.name}"
    seen: dict[str, int] = {}
    dups: list[str] = []
    for child in node.children:
        seen[child.name] = seen.get(child.name, 0) + 1
    for cname, count in sorted(seen.items()):
        if count > 1:
            dups.append(f"{here}/{cname} (x{count})")
    for child in node.children:
        dups.extend(find_duplicate_siblings(child, here))
    return dups


def find_forbidden_boot_args(node: AdtNode, path: str = "") -> list[str]:
    here = f"{path}/{node.name}" if path else f"/{node.name}"
    hits: list[str] = []
    if here == "/device-tree/chosen":
        prop = node.get_prop("boot-args")
        if prop is not None:
            raw_text = prop.data.split(b"\0", 1)[0].decode("ascii", "replace")
            for token in raw_text.split():
                key = token.split("=", 1)[0].lstrip("-").lower()
                if key in FORBIDDEN_BOOT_ARG_TOKENS:
                    hits.append(f"/chosen/boot-args contains {token!r}")
                else:
                    lowered = token.lower()
                    for forbidden in sorted(FORBIDDEN_BOOT_ARG_TOKENS):
                        if forbidden in lowered:
                            hits.append(f"/chosen/boot-args contains {token!r} (matches {forbidden})")
                            break
    for child in node.children:
        hits.extend(find_forbidden_boot_args(child, here))
    return hits


def find_forbidden_keys(node: AdtNode, path: str = "") -> list[str]:
    here = f"{path}/{node.name}" if path else f"/{node.name}"
    hits: list[str] = []
    for prop in node.properties:
        if prop.name.lower() in FORBIDDEN_BYPASS_KEYS:
            hits.append(f"{here}/{prop.name}")
    for child in node.children:
        hits.extend(find_forbidden_keys(child, here))
    return hits


def parse_hex_bytes(text: str, label: str, *, exact_len: int | None = None, min_len: int = 1) -> bytes:
    cleaned = text.strip()
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    if not cleaned or len(cleaned) % 2 != 0:
        raise AdtError(f"{label}: expected even-length non-empty hex string, got {text!r}")
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise AdtError(f"{label}: invalid hex string {text!r}") from exc
    if exact_len is not None and len(raw) != exact_len:
        raise AdtError(f"{label}: expected exactly {exact_len} bytes, got {len(raw)}")
    if len(raw) < min_len:
        raise AdtError(f"{label}: expected at least {min_len} bytes, got {len(raw)}")
    return raw


def format_prop_value(prop: AdtProperty) -> str:
    data = prop.data
    suffix = " [syscfg-ref]" if prop.is_reference else ""
    if len(data) == 0:
        return f"<empty>{suffix}"
    if prop.name in ("name", "compatible", "model", "target-type", "target-sub-type",
                     "manufacturer", "device_type", "boot-type", "crypto-hash-method",
                     "osenvironment", "state", "method", "boot-args") and data.endswith(b"\0"):
        parts = [p.decode("ascii", "replace") for p in data[:-1].split(b"\0")]
        return f"{parts if len(parts) > 1 else parts[0]!r}{suffix}"
    if len(data) == 4:
        return f"u32={struct.unpack('<I', data)[0]:#x} ({data.hex()}){suffix}"
    if len(data) == 8:
        return f"u64={struct.unpack('<Q', data)[0]:#x} ({data.hex()}){suffix}"
    if len(data) <= 64:
        return f"bytes[{len(data)}]={data.hex()}{suffix}"
    return f"bytes[{len(data)}]={data[:16].hex()}...{suffix}"


def node_to_summary_dict(node: AdtNode, *, include_all_props: bool = False) -> dict[str, Any]:
    include_props = include_all_props or node.name in ("device-tree", "chosen", "memory-map", "manifest-properties")
    props: dict[str, Any] = {}
    if include_props:
        for prop in node.properties:
            if prop.name == "name":
                continue
            entry: dict[str, Any] = {
                "size": prop.size,
                "reference": prop.is_reference,
                "hex": prop.data.hex() if prop.size <= 64 else prop.data[:16].hex() + "...",
            }
            if prop.size == 4:
                entry["u32"] = struct.unpack("<I", prop.data)[0]
            elif prop.size == 8:
                entry["u64"] = struct.unpack("<Q", prop.data)[0]
            props[prop.name] = entry
    return {
        "name": node.name,
        "property_count": len(node.properties),
        "child_count": len(node.children),
        "properties": props,
        "children": [node_to_summary_dict(c, include_all_props=include_all_props) for c in node.children],
    }


def print_tree(node: AdtNode, indent: int = 0, *, include_all_props: bool = False) -> None:
    pad = "  " * indent
    print(f"{pad}[{node.name}] ({len(node.properties)} props, {len(node.children)} children)")
    show = include_all_props or node.name in ("device-tree", "chosen", "memory-map", "manifest-properties")
    if show:
        for prop in node.properties:
            if prop.name == "name":
                continue
            print(f"{pad}  {prop.name}: {format_prop_value(prop)}")
    for child in node.children:
        print_tree(child, indent + 1, include_all_props=include_all_props)


def check_security_state(
    root: AdtNode,
    *,
    expected_strings: dict[str, str] | None = None,
    expected_u32: dict[str, int] | None = None,
    bnch_len: int = SHA384_LEN,
) -> dict[str, Any]:
    """Audit security alignment of an ADT without modifying it."""
    issues: list[str] = []
    dups = find_duplicate_siblings(root)
    if dups:
        issues.append(f"duplicate sibling nodes: {', '.join(dups)}")
    forbidden = find_forbidden_keys(root)
    if forbidden:
        issues.append(f"forbidden auth-bypass keys present: {', '.join(forbidden)}")
    bad_boot_args = find_forbidden_boot_args(root)
    if bad_boot_args:
        issues.append(f"forbidden auth-bypass boot-args: {', '.join(bad_boot_args)}")

    chosen_nodes = root.find_children("chosen")
    if len(chosen_nodes) != 1:
        issues.append(f"expected exactly 1 /chosen node, found {len(chosen_nodes)}")
        return {"ok": False, "issues": issues, "duplicate_siblings": dups, "bnch_sha384": None}

    chosen = chosen_nodes[0]
    mp_nodes = chosen.find_children("manifest-properties")
    bnch_hex: str | None = None
    if len(mp_nodes) != 1:
        issues.append(f"expected exactly 1 /chosen/manifest-properties node, found {len(mp_nodes)}")
    else:
        bnch = mp_nodes[0].get_prop("BNCH")
        if bnch is None:
            issues.append("missing /chosen/manifest-properties/BNCH (AppleImage4 errno 2 panic)")
        elif bnch.is_reference:
            issues.append("/chosen/manifest-properties/BNCH carries syscfg reference flag")
        elif bnch.size != bnch_len:
            issues.append(f"/chosen/manifest-properties/BNCH length is {bnch.size}, expected {bnch_len}")
        else:
            bnch_hex = bnch.data.hex()

    bmh = chosen.get_prop("boot-manifest-hash")
    if bmh is not None and all(b == 0 for b in bmh.data):
        issues.append("conflicting all-zero /chosen/boot-manifest-hash placeholder present")

    expected_map: dict[str, bytes] = dict(ALIGNED_CHOSEN_PROPS)
    if expected_strings is not None:
        for k, v in expected_strings.items():
            expected_map[k] = v.encode("ascii") + b"\0"
    if expected_u32 is not None:
        for k, v in expected_u32.items():
            if k != "mix-n-match-prevention-status":
                expected_map[k] = struct.pack("<I", v)

    for key, expected in expected_map.items():
        prop = chosen.get_prop(key)
        if prop is None:
            issues.append(f"missing /chosen/{key}")
        elif prop.is_reference or prop.data != expected:
            issues.append(f"/chosen/{key}={prop.data.hex()} (expected {expected.hex()})")

    expected_mix_u32 = expected_u32.get("mix-n-match-prevention-status", 0) if expected_u32 else 0
    expected_mix = struct.pack("<I", expected_mix_u32)
    mix = chosen.get_prop("mix-n-match-prevention-status")
    if mix is None:
        issues.append("missing /chosen/mix-n-match-prevention-status")
    elif mix.data != expected_mix:
        issues.append(
            f"/chosen/mix-n-match-prevention-status={mix.data.hex()} (expected {expected_mix.hex()} for owner boot-manifest bring-up)"
        )

    return {
        "ok": not issues,
        "issues": issues,
        "duplicate_siblings": dups,
        "manifest_properties_count": len(mp_nodes),
        "bnch_sha384": bnch_hex,
        "boot_manifest_hash_present": bmh is not None,
    }


def apply_security_patch(
    root: AdtNode,
    *,
    bnch: bytes | None,
    bnch_source: str,
    dedup_manifest_properties: bool = False,
    force_remove_boot_manifest_hash: bool = False,
    strict_20h392: bool = False,
    keep_existing_bnch: bool = False,
) -> dict[str, Any]:
    """Mutate parsed ADT root in-place for clean 20H392 security closure."""
    forbidden = find_forbidden_keys(root)
    if forbidden:
        raise AdtError(f"refusing to process ADT containing forbidden bypass keys: {forbidden}")
    bad_boot_args = find_forbidden_boot_args(root)
    if bad_boot_args:
        raise AdtError(f"refusing to process ADT containing forbidden bypass boot-args: {bad_boot_args}")

    chosen_nodes = root.find_children("chosen")
    if len(chosen_nodes) != 1:
        raise AdtError(f"expected exactly 1 /chosen node, found {len(chosen_nodes)}")
    chosen = chosen_nodes[0]

    # Single /chosen/manifest-properties node.
    mp_nodes = chosen.find_children("manifest-properties")
    merged_dups = 0
    if len(mp_nodes) == 0:
        mp = AdtNode(properties=[AdtProperty.make("name", b"manifest-properties\0")])
        chosen.children.append(mp)
    elif len(mp_nodes) == 1:
        mp = mp_nodes[0]
    else:
        if not dedup_manifest_properties:
            raise AdtError(
                f"found {len(mp_nodes)} duplicate /chosen/manifest-properties nodes "
                "(pass --dedup-manifest-properties to merge non-conflicting entries)"
            )
        mp = mp_nodes[0]
        merged_dups = len(mp_nodes) - 1
        for extra in mp_nodes[1:]:
            if extra.children:
                raise AdtError("cannot merge duplicate manifest-properties node with child nodes")
            for prop in extra.properties:
                if prop.name == "name":
                    continue
                existing = mp.get_prop(prop.name)
                if existing is not None:
                    if existing.raw_len != prop.raw_len or existing.data != prop.data:
                        raise AdtError(
                            f"conflicting duplicate /chosen/manifest-properties/{prop.name}"
                        )
                else:
                    mp.properties.append(prop)
            chosen.children = [c for c in chosen.children if c is not extra]

    # BNCH (48-byte SHA-384).
    existing_bnch = mp.get_prop("BNCH")
    if keep_existing_bnch and existing_bnch is not None and not existing_bnch.is_reference and existing_bnch.size == SHA384_LEN:
        bnch_action = "kept"
        bnch_final = existing_bnch.data
        bnch_source = "existing-valid-48b"
    else:
        if bnch is None or len(bnch) != SHA384_LEN:
            raise AdtError(f"BNCH must be exactly {SHA384_LEN} bytes")
        bnch_action = mp.set_prop("BNCH", bnch, reference=False)
        bnch_final = bnch

    # Remove all-zero /chosen/boot-manifest-hash placeholder only.
    bmh = chosen.get_prop("boot-manifest-hash")
    bmh_action = "absent"
    if bmh is not None:
        if all(b == 0 for b in bmh.data):
            chosen.remove_prop("boot-manifest-hash")
            bmh_action = "removed-zero-placeholder"
        elif force_remove_boot_manifest_hash:
            chosen.remove_prop("boot-manifest-hash")
            bmh_action = "removed-forced"
        else:
            raise AdtError(
                "/chosen/boot-manifest-hash is non-zero; refusing to silently remove it "
                "(pass --force-remove-boot-manifest-hash to override)"
            )

    # Align /chosen security flags.
    aligned: dict[str, str] = {}
    for key, value in ALIGNED_CHOSEN_PROPS.items():
        if key == "crypto-hash-method" and value != b"sha2-384\0":
            raise AdtError("refusing to downgrade crypto-hash-method")
        aligned[key] = chosen.set_prop(key, value, reference=False)

    # Preserve non-zero mix-n-match-prevention-status if already set; add 0 only if missing.
    mix = chosen.get_prop("mix-n-match-prevention-status")
    if mix is None:
        aligned["mix-n-match-prevention-status"] = chosen.set_prop(
            "mix-n-match-prevention-status", struct.pack("<I", 0), reference=False
        )
    else:
        aligned["mix-n-match-prevention-status"] = (
            "kept-zero" if mix.data == struct.pack("<I", 0) else f"preserved-nonzero:{mix.data.hex()}"
        )

    # Optionally drop conflicting raw-mirrored D20AP template keys.
    dropped_strict: list[str] = []
    if strict_20h392:
        for key, template_value in STRICT_20H392_TEMPLATE_DROPS.items():
            prop = chosen.get_prop(key)
            if prop is None:
                continue
            if prop.is_reference:
                raise AdtError(f"--strict-20h392: refusing to drop syscfg reference /chosen/{key}")
            if prop.data != template_value:
                raise AdtError(
                    f"--strict-20h392: /chosen/{key} differs from raw template value; "
                    "refusing to drop non-template data"
                )
            chosen.remove_prop(key)
            dropped_strict.append(key)

    return {
        "bnch_action": bnch_action,
        "bnch_source": bnch_source,
        "bnch_len": len(bnch_final),
        "bnch_sha384": bnch_final.hex(),
        "merged_duplicate_manifest_properties": merged_dups,
        "boot_manifest_hash_action": bmh_action,
        "aligned_properties": aligned,
        "strict_20h392": strict_20h392,
        "dropped_strict_keys": dropped_strict,
    }


def resolve_bnch(args: argparse.Namespace) -> tuple[bytes, str]:
    chosen_modes = sum(bool(x) for x in (args.bnch_hex, args.boot_nonce, args.random_nonce))
    if chosen_modes > 1:
        raise AdtError("specify at most one of --bnch-hex, --boot-nonce, --random-nonce")
    if args.bnch_hex:
        bnch = parse_hex_bytes(args.bnch_hex, "--bnch-hex", exact_len=SHA384_LEN)
        return bnch, "explicit-bnch-hex"
    if args.random_nonce:
        nonce = os.urandom(32)
        return hashlib.sha384(nonce).digest(), f"sha384(random-32b:{nonce.hex()})"
    if args.boot_nonce:
        nonce = parse_hex_bytes(args.boot_nonce, "--boot-nonce", min_len=1)
        return hashlib.sha384(nonce).digest(), f"sha384(boot-nonce:{nonce.hex()})"
    return hashlib.sha384(DEFAULT_BOOT_NONCE_SEED).digest(), "sha384(default-bringup-seed)"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("input", type=Path, help="Input Apple Device Tree binary (e.g. kernel.macho.adt)")
    parser.add_argument("-o", "--output", type=Path, help="Output patched ADT binary")
    parser.add_argument("--inspect", action="store_true", help="Inspect ADT nodes and security state without writing")
    parser.add_argument("--all-props", action="store_true", help="Include all node properties in --inspect output")
    parser.add_argument("--json", action="store_true", help="Emit JSON for --inspect or --verify-roundtrip")
    parser.add_argument("--verify-roundtrip", action="store_true", help="Verify byte-exact parse -> serialize round-trip")
    parser.add_argument("--check-security", action="store_true", help="Exit non-zero if ADT fails 20H392 security checks")
    parser.add_argument("--boot-nonce", metavar="HEX", help="Hex boot nonce; BNCH = SHA-384(nonce bytes)")
    parser.add_argument("--bnch-hex", metavar="HEX", help="Explicit 48-byte (96 hex char) BNCH digest")
    parser.add_argument("--random-nonce", action="store_true", help="Generate a fresh 32-byte random nonce and SHA-384 BNCH")
    parser.add_argument("--keep-existing-bnch", action="store_true", help="Preserve an existing valid 48-byte BNCH")
    parser.add_argument("--dedup-manifest-properties", action="store_true", help="Merge duplicate non-conflicting manifest-properties nodes")
    parser.add_argument("--force-remove-boot-manifest-hash", action="store_true", help="Remove even a non-zero /chosen/boot-manifest-hash")
    parser.add_argument("--strict-20h392", action="store_true", help="Drop conflicting raw-mirrored D20AP template keys in /chosen")
    parser.add_argument("--report-json", type=Path, help="Write deterministic JSON mutation/verification report")
    args = parser.parse_args(argv)

    raw = args.input.read_bytes()
    input_sha256 = hashlib.sha256(raw).hexdigest()
    root = parse_adt(raw)

    if args.verify_roundtrip:
        roundtripped = root.to_bytes()
        rt_sha256 = hashlib.sha256(roundtripped).hexdigest()
        exact = roundtripped == raw
        report = {
            "input": str(args.input),
            "bytes": len(raw),
            "roundtrip_bytes": len(roundtripped),
            "input_sha256": input_sha256,
            "roundtrip_sha256": rt_sha256,
            "byte_exact": exact,
            "duplicate_siblings": find_duplicate_siblings(root),
        }
        if args.report_json:
            args.report_json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            print(f"roundtrip byte_exact={exact} bytes={len(raw)} sha256={rt_sha256}")
        return 0 if exact else 1

    if args.inspect or (args.check_security and args.output is None):
        audit = check_security_state(root)
        if args.json:
            payload = {
                "input": str(args.input),
                "bytes": len(raw),
                "input_sha256": input_sha256,
                "security_audit": audit,
                "tree": node_to_summary_dict(root, include_all_props=args.all_props),
            }
            print(json.dumps(payload, indent=2, sort_keys=True))
        else:
            print(f"ADT: {args.input} ({len(raw)} bytes, sha256={input_sha256})")
            print_tree(root, include_all_props=args.all_props)
            print(f"Security check ok={audit['ok']}")
            for issue in audit["issues"]:
                print(f"  ISSUE: {issue}")
        if args.check_security and not audit["ok"]:
            return 1
        return 0

    if args.output is None:
        parser.error("specify -o/--output to patch, or use --inspect / --verify-roundtrip / --check-security")

    bnch, bnch_source = resolve_bnch(args)
    patch_report = apply_security_patch(
        root,
        bnch=bnch,
        bnch_source=bnch_source,
        dedup_manifest_properties=args.dedup_manifest_properties,
        force_remove_boot_manifest_hash=args.force_remove_boot_manifest_hash,
        strict_20h392=args.strict_20h392,
        keep_existing_bnch=args.keep_existing_bnch,
    )
    out_bytes = root.to_bytes()

    # Re-parse and verify invariants strictly before writing output.
    reparsed = parse_adt(out_bytes)
    dups = find_duplicate_siblings(reparsed)
    if dups:
        raise AdtError(f"post-patch duplicate sibling nodes detected: {dups}")
    post_audit = check_security_state(reparsed)
    # Only mix-n-match non-zero preservation is permitted to remain flagged if intentionally present.
    hard_issues = [
        item for item in post_audit["issues"]
        if not (
            patch_report["aligned_properties"]["mix-n-match-prevention-status"].startswith("preserved-nonzero:")
            and "mix-n-match-prevention-status" in item
        )
    ]
    if hard_issues:
        raise AdtError(f"post-patch security verification failed: {hard_issues}")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(out_bytes)
    out_sha256 = hashlib.sha256(out_bytes).hexdigest()

    report = {
        "input": str(args.input),
        "input_bytes": len(raw),
        "input_sha256": input_sha256,
        "output": str(args.output),
        "output_bytes": len(out_bytes),
        "output_sha256": out_sha256,
        "patch": patch_report,
        "post_audit": post_audit,
    }
    if args.report_json:
        args.report_json.parent.mkdir(parents=True, exist_ok=True)
        args.report_json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")

    print(
        f"Patched ADT: {args.output} ({len(raw)} -> {len(out_bytes)} bytes, "
        f"sha256={out_sha256}, BNCH={patch_report['bnch_sha384'][:16]}..., "
        f"strict_dropped={len(patch_report['dropped_strict_keys'])})"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AdtError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(2)
