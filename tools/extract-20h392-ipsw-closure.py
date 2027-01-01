#!/usr/bin/env python3
"""Extract and verify the 20H392 OS, System and App Cryptexes and trust caches."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import plistlib
import struct
import tempfile
import zipfile


EXPECTED_IPSW_SHA256 = "601cb23e740dacf8b61271fe02ffd5b3c146b518abb5a6e6b286e5f0475fe43b"
TRUST_ENTRY_SIZE = 24
TRUST_MODULE_HEADER = struct.Struct("<I16sI")


class ExtractionError(Exception):
    """Raised when the IPSW closure does not match its manifest."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def file_hashes(path: Path) -> tuple[str, str]:
    sha256 = hashlib.sha256()
    sha384 = hashlib.sha384()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            sha256.update(chunk)
            sha384.update(chunk)
    return sha256.hexdigest(), sha384.hexdigest()


def atomic_write_bytes(destination: Path, data: bytes) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent) as staging:
        temporary = Path(staging) / destination.name
        temporary.write_bytes(data)
        temporary.replace(destination)


def save_verified_member(
    archive: zipfile.ZipFile,
    name: str,
    expected_sha384: str,
    destination: Path,
) -> tuple[str, str]:
    if destination.is_file():
        sha256, sha384 = file_hashes(destination)
        if sha384 == expected_sha384:
            return sha256, sha384

    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent) as staging:
        temporary = Path(staging) / destination.name
        sha256_digest = hashlib.sha256()
        sha384_digest = hashlib.sha384()
        with archive.open(name) as source, temporary.open("wb") as target:
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                target.write(chunk)
                sha256_digest.update(chunk)
                sha384_digest.update(chunk)
        sha256 = sha256_digest.hexdigest()
        sha384 = sha384_digest.hexdigest()
        if sha384 != expected_sha384:
            raise ExtractionError(f"{name}: SHA-384 mismatch against BuildManifest.plist")
        temporary.replace(destination)
        return sha256, sha384


def selected_identity(manifest: dict, variant: str) -> dict:
    matches = [
        identity
        for identity in manifest["BuildIdentities"]
        if identity.get("Info", {}).get("DeviceClass") == "d20ap"
        and identity.get("Info", {}).get("Variant") == variant
    ]
    if len(matches) != 1:
        raise ExtractionError(f"expected one d20ap {variant!r} identity, found {len(matches)}")
    return matches[0]


def manifest_entry(identity: dict, key: str) -> tuple[str, str]:
    entry = identity["Manifest"].get(key)
    if not isinstance(entry, dict):
        raise ExtractionError(f"BuildManifest.plist has no {key} entry")
    info = entry.get("Info", {})
    path = info.get("Path")
    digest = entry.get("Digest")
    if not isinstance(path, str) or not isinstance(digest, bytes) or len(digest) != 48:
        raise ExtractionError(f"manifest entry {key} is missing Path or Digest")
    return path, digest.hex()


def trust_module(data: bytes, label: str, expected_im4p_type: str | None = None) -> tuple[int, bytes]:
    if data[:1] == b"\x30":
        def der(blob: bytes, at: int) -> tuple[int, bytes, int]:
            if at + 2 > len(blob):
                raise ExtractionError(f"{label}: truncated DER field")
            tag = blob[at]
            size = blob[at + 1]
            at += 2
            if size & 0x80:
                length_bytes = size & 0x7F
                if length_bytes == 0 or at + length_bytes > len(blob):
                    raise ExtractionError(f"{label}: invalid DER length")
                size = int.from_bytes(blob[at:at + length_bytes], "big")
                if blob[at] == 0 or size < 0x80:
                    raise ExtractionError(f"{label}: non-canonical DER length")
                at += length_bytes
            end = at + size
            if end > len(blob):
                raise ExtractionError(f"{label}: DER field exceeds input")
            return tag, blob[at:end], end

        if expected_im4p_type is None:
            raise ExtractionError(f"{label}: IM4P type is not pinned")
        tag, sequence, end = der(data, 0)
        if tag != 0x30:
            raise ExtractionError(f"{label}: expected DER sequence")
        if end != len(data):
            raise ExtractionError(f"{label}: trailing DER data")
        fields = []
        cursor = 0
        while cursor < len(sequence):
            tag, value, cursor = der(sequence, cursor)
            fields.append((tag, value))
        if (
            len(fields) != 4
            or fields[0] != (0x16, b"IM4P")
            or fields[1] != (0x16, expected_im4p_type.encode("ascii"))
        ):
            raise ExtractionError(f"{label}: not an IM4P trust module")
        if fields[2][0] != 0x16 or fields[3][0] != 0x04:
            raise ExtractionError(f"{label}: malformed IM4P trust module")
        data = fields[3][1]
    elif expected_im4p_type is not None:
        raise ExtractionError(f"{label}: expected IM4P type {expected_im4p_type}")
    if len(data) < 24:
        raise ExtractionError(f"{label}: trust module is truncated")
    version, _uuid, entries = TRUST_MODULE_HEADER.unpack_from(data)
    if entries == 0:
        raise ExtractionError(f"{label}: trust module is empty")
    if version != 2 or len(data) != 24 + entries * TRUST_ENTRY_SIZE:
        raise ExtractionError(f"{label}: expected exact version-2 trust module")
    previous = b""
    for offset in range(24, len(data), TRUST_ENTRY_SIZE):
        current = data[offset:offset + 20]
        if current <= previous or not 1 <= data[offset + 20] <= 4:
            raise ExtractionError(f"{label}: invalid trust-cache entry ordering or type")
        previous = current
    return entries, data


def bundle_trust_caches(static_path: Path, system_path: Path, output: Path) -> dict:
    static_entries, static = trust_module(
        static_path.read_bytes(), "StaticTrustCache", "trst"
    )
    system_entries, system = trust_module(
        system_path.read_bytes(), "Cryptex1,SystemTrustCache", "trcs"
    )
    header_size = 12
    bundle = struct.pack("<III", 2, header_size, header_size + len(static)) + static + system
    atomic_write_bytes(output, bundle)
    return {
        "path": str(output),
        "sha256": hashlib.sha256(bundle).hexdigest(),
        "bytes": len(bundle),
        "module_count": 2,
        "entry_count": static_entries + system_entries,
        "modules": [
            {"name": "StaticTrustCache", "bytes": len(static), "entries": static_entries},
            {"name": "Cryptex1,SystemTrustCache", "bytes": len(system), "entries": system_entries},
        ],
    }


def validate_bundle(
    path: Path,
    expected_bundle: bytes | None = None,
    expected_count: int | None = None,
    data: bytes | None = None,
) -> dict:
    if data is None:
        data = path.read_bytes()
    if len(data) < 4:
        raise ExtractionError(f"{path}: trust bundle is truncated")
    count, = struct.unpack_from("<I", data)
    if not 1 <= count <= 128 or len(data) < 4 + count * 4:
        raise ExtractionError(f"{path}: invalid trust bundle header")
    if expected_count is not None and count != expected_count:
        raise ExtractionError(f"{path}: expected {expected_count} trust modules, found {count}")
    offsets = struct.unpack_from(f"<{count}I", data, 4)
    header_size = 4 + count * 4
    if offsets[0] != header_size or any(offset % 4 for offset in offsets):
        raise ExtractionError(f"{path}: invalid trust bundle offsets")
    modules = []
    boundaries = (*offsets, len(data))
    for index, (start, end) in enumerate(zip(boundaries, boundaries[1:]), 1):
        if not start < end <= len(data):
            raise ExtractionError(f"{path}: invalid module {index} range")
        module_data = data[start:end]
        entries, _ = trust_module(module_data, f"{path} module {index}")
        version, uuid, _ = TRUST_MODULE_HEADER.unpack_from(module_data)
        modules.append({
            "offset": start,
            "version": version,
            "uuid": uuid.hex(),
            "entry_count": entries,
        })
    if expected_bundle is not None and data != expected_bundle:
        raise ExtractionError(f"{path}: trust bundle does not byte-for-byte match the original modules")
    return {
        "path": str(path),
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
        "module_count": count,
        "entry_count": sum(item["entry_count"] for item in modules),
        "modules": modules,
    }


def extract(ipsw: Path, destination: Path, variant: str, supplied_trustcache: Path | None) -> dict:
    if sha256_file(ipsw) != EXPECTED_IPSW_SHA256:
        raise ExtractionError("IPSW SHA-256 does not match the pinned 20H392 restore")
    destination.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(ipsw) as archive:
        manifest = plistlib.loads(archive.read("BuildManifest.plist"))
        identity = selected_identity(manifest, variant)
        chip_id = int(identity["ApChipID"], 0)
        board_id = int(identity["ApBoardID"], 0)
        if (chip_id, board_id) != (0x8015, 2):
            raise ExtractionError("unexpected d20ap chip or board ID")
        keys = {
            "OS": "OS.dmg",
            "Cryptex1,SystemOS": "Cryptex1,SystemOS.dmg",
            "Cryptex1,AppOS": "Cryptex1,AppOS.dmg",
            "StaticTrustCache": "StaticTrustCache.bin",
            "Cryptex1,SystemTrustCache": "Cryptex1,SystemTrustCache.bin",
            "Cryptex1,AppTrustCache": "Cryptex1,AppTrustCache.bin",
            "SystemVolume": "OS.root_hash",
            "Cryptex1,SystemVolume": "Cryptex1,SystemOS.root_hash",
            "Cryptex1,AppVolume": "Cryptex1,AppOS.root_hash",
            "Ap,SystemVolumeCanonicalMetadata": "OS.mtree",
        }
        entries = []
        paths = {}
        for key, filename in keys.items():
            member, expected_sha384 = manifest_entry(identity, key)
            if member not in archive.namelist():
                raise ExtractionError(f"IPSW is missing {member}")
            output = destination / filename
            sha256, actual_sha384 = save_verified_member(
                archive, member, expected_sha384, output
            )
            paths[key] = str(output)
            entries.append({
                "name": key,
                "member": member,
                "path": str(output),
                "bytes": output.stat().st_size,
                "sha256": sha256,
                "sha384": actual_sha384,
                "manifest_sha384": expected_sha384,
                "sha384_match": True,
            })

    bundle = bundle_trust_caches(
        Path(paths["StaticTrustCache"]),
        Path(paths["Cryptex1,SystemTrustCache"]),
        destination / "ValidTrustCaches.bin",
    )
    selected_bundle = destination / "ValidTrustCaches.bin"
    supplied = None
    if supplied_trustcache is not None:
        _, static = trust_module(
            Path(paths["StaticTrustCache"]).read_bytes(), "StaticTrustCache", "trst"
        )
        _, system = trust_module(
            Path(paths["Cryptex1,SystemTrustCache"]).read_bytes(),
            "Cryptex1,SystemTrustCache",
            "trcs",
        )
        _, app = trust_module(
            Path(paths["Cryptex1,AppTrustCache"]).read_bytes(),
            "Cryptex1,AppTrustCache",
            "trca",
        )
        header_size = 16
        expected_bundle = (
            struct.pack(
                "<IIII",
                3,
                header_size,
                header_size + len(static),
                header_size + len(static) + len(system),
            )
            + static
            + system
            + app
        )
        supplied_data = supplied_trustcache.read_bytes()
        supplied = validate_bundle(
            supplied_trustcache,
            expected_bundle,
            expected_count=3,
            data=supplied_data,
        )
        supplied_output = destination / "ValidTrustCaches-supplied.bin"
        atomic_write_bytes(supplied_output, supplied_data)
        supplied["path"] = str(supplied_output)
        supplied["selected_for_merge"] = True
        selected_bundle = supplied_output
    report = {
        "report": "20H392 offline IPSW closure",
        "ipsw": {
            "path": str(ipsw),
            "sha256": EXPECTED_IPSW_SHA256,
            "bytes": ipsw.stat().st_size,
            "product_version": manifest["ProductVersion"],
            "product_build_version": manifest["ProductBuildVersion"],
            "device_class": identity["Info"]["DeviceClass"],
            "chip_id": chip_id,
            "board_id": board_id,
            "variant": identity["Info"]["Variant"],
        },
        "entries": entries,
        "valid_trust_caches": bundle,
        "supplied_valid_trust_caches": supplied,
        "closure": {
            "os_volume": str(destination / "OS.dmg"),
            "os_canonical_metadata": str(destination / "OS.mtree"),
            "system_cryptex_volume": str(destination / "Cryptex1,SystemOS.dmg"),
            "app_cryptex_volume": str(destination / "Cryptex1,AppOS.dmg"),
            "dyld_shared_cache_location": "Cryptex1,SystemOS.dmg/System/Library/Caches/com.apple.dyld",
            "trust_cache_bundle": str(selected_bundle),
            "native_launchd_pid1": "not executed; offline extraction only",
            "real_device_written": False,
        },
    }
    report_path = destination / "closure-report.json"
    atomic_write_bytes(report_path, (json.dumps(report, indent=2) + "\n").encode())
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ipsw", required=True, type=Path)
    parser.add_argument("--destination", required=True, type=Path)
    parser.add_argument("--variant", default="Customer Upgrade Install (IPSW)")
    parser.add_argument("--supplied-trustcache", type=Path)
    args = parser.parse_args()
    try:
        report = extract(args.ipsw, args.destination, args.variant, args.supplied_trustcache)
    except (OSError, KeyError, ValueError, zipfile.BadZipFile, ExtractionError) as exc:
        parser.exit(2, f"{parser.prog}: {exc}\n")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
