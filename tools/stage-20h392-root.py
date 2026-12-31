#!/usr/bin/env python3
"""Build or verify the pinned 20H392 SHNGROOT userdata image offline.

Build mode reads the two disk images through already-mounted, read-only macOS
volumes.  It never attaches, mounts, detaches, or writes a device.  Verify mode
only reads an existing output directory and therefore does not need any mount.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from typing import NamedTuple


MIB = 1 << 20
CHUNK_SIZE = 8 * MIB
HEADER_SIZE = 4096

IMAGE_NAME = "userdata-root.img"
REPORT_NAME = "userdata-root.json"

EXPECTED_IMAGE_BYTES = 8233418752
EXPECTED_IMAGE_SHA256 = "3b74900035e781a4a8624e89ff69b23c8daedfedd92941037d866a825bf114c1"
EXPECTED_HEADER_SHA256 = "5b432d6cfbf7c68f5ebaf591287e736f00299fe1bf0187c2f175b7cc98d799d6"

# NXSB is checked at the APFS container location inside each fixed window.
EXPECTED_WINDOWS = (
    {
        "name": "OS",
        "dmg_name": "OS.dmg",
        "offset": 1048576,
        "size": 5488281088,
        "sha256": "a0b777b7b494ac26ebf65e2afd1a05bf44d8cd3bc5932ae6a8ece9411fd19d62",
        "dmg_sha256": "9317e9414fd6265bc9ef54d986241ccfddc1db8469f80d70c430e4684ddbdb5e",
        "volume_uuid": "CA538815-24C1-4EB7-9295-4D7B0F5BB9EE",
        "nxsb_offset": 34 * 512 + 32,
    },
    {
        "name": "SystemOS",
        "dmg_name": "Cryptex1,SystemOS.dmg",
        "offset": 5490343936,
        "size": 2743074816,
        "sha256": "c30e091cd3aabfe0e045513b7270150373a9e0289a508dabb39ee64d6f7435a6",
        "dmg_sha256": "c30e091cd3aabfe0e045513b7270150373a9e0289a508dabb39ee64d6f7435a6",
        "volume_uuid": "50A2C063-4499-4960-A8ED-EEB276A2B550",
        "nxsb_offset": 32,
    },
)

WHOLE_DISK = re.compile(r"/dev/disk\d+")
RENAME_EXCL = 0x00000004


class RootImageError(ValueError):
    """Raised when an input or output does not match the pinned image."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RootImageError(message)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open_regular(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def open_regular(path: Path, mode: str):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise RootImageError(f"cannot open regular file {path}: {exc}") from exc
    try:
        metadata = os.fstat(descriptor)
        require(stat.S_ISREG(metadata.st_mode), f"not a regular file: {path}")
        return os.fdopen(descriptor, mode, buffering=0)
    except BaseException:
        os.close(descriptor)
        raise


def plist_command(*command: str) -> dict:
    try:
        result = subprocess.run(command, check=True, capture_output=True)
    except (OSError, subprocess.CalledProcessError) as exc:
        raise RootImageError(f"command failed: {' '.join(command)}: {exc}") from exc
    try:
        value = plistlib.loads(result.stdout)
    except (plistlib.InvalidFileException, TypeError, ValueError) as exc:
        raise RootImageError(f"invalid plist from {command[0]}") from exc
    require(isinstance(value, dict), f"invalid plist from {command[0]}")
    return value


def expected_report() -> dict:
    return {
        "image_bytes": EXPECTED_IMAGE_BYTES,
        "windows": [
            {
                "name": window["name"],
                "offset": window["offset"],
                "size": window["size"],
                "sha256": window["sha256"],
                "dmg_sha256": window["dmg_sha256"],
                "volume_uuid": window["volume_uuid"],
            }
            for window in EXPECTED_WINDOWS
        ],
        "image_sha256": EXPECTED_IMAGE_SHA256,
        "manifest_sha256": EXPECTED_HEADER_SHA256,
        "verified_readback": True,
        "device_write": False,
        "native_launchd_pid1": False,
    }


def validate_report(report: object) -> dict:
    expected = expected_report()
    require(type(report) is dict, "metadata is not a JSON object")
    require(set(report) == set(expected), "metadata fields do not match the pinned format")
    require(type(report["image_bytes"]) is int, "metadata image_bytes has the wrong type")
    require(type(report["windows"]) is list, "metadata windows has the wrong type")
    require(type(report["image_sha256"]) is str, "metadata image_sha256 has the wrong type")
    require(type(report["manifest_sha256"]) is str, "metadata manifest_sha256 has the wrong type")
    for field in ("verified_readback", "device_write", "native_launchd_pid1"):
        require(type(report[field]) is bool, f"metadata {field} has the wrong type")
    require(len(report["windows"]) == len(expected["windows"]), "metadata must contain two windows")
    for actual, wanted in zip(report["windows"], expected["windows"]):
        require(type(actual) is dict, "metadata window is not a JSON object")
        require(set(actual) == set(wanted), "metadata window fields do not match the pinned format")
        for field, value in wanted.items():
            require(type(actual[field]) is type(value), f"metadata window {field} has the wrong type")
    require(report == expected, "metadata does not match the pinned 20H392 image")
    return report


def load_report(path: Path) -> dict:
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, f"duplicate JSON key: {key}")
            result[key] = value
        return result

    with open_regular(path, "rb") as stream:
        try:
            report = json.loads(stream.read().decode("utf-8"), object_pairs_hook=unique_object)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RootImageError(f"invalid metadata JSON: {path}: {exc}") from exc
    return validate_report(report)


def verify_directory(path: Path) -> None:
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise RootImageError(f"output directory is missing: {path}: {exc}") from exc
    require(stat.S_ISDIR(metadata.st_mode), f"not a directory: {path}")


def validate_header(header: bytes) -> str:
    require(len(header) == HEADER_SIZE, "short SHNGROOT header")
    magic, version, count, image_bytes = struct.unpack_from("<8sIIQ", header)
    require(magic == b"SHNGROOT", "wrong SHNGROOT magic")
    require(version == 1 and count == len(EXPECTED_WINDOWS), "wrong SHNGROOT version or window count")
    require(image_bytes == EXPECTED_IMAGE_BYTES, "wrong SHNGROOT image size")
    require(header[4064:] == hashlib.sha256(header[:4064]).digest(), "wrong embedded header SHA-256")
    header_sha256 = hashlib.sha256(header).hexdigest()
    require(header_sha256 == EXPECTED_HEADER_SHA256, "wrong SHNGROOT header SHA-256")

    for index, window in enumerate(EXPECTED_WINDOWS):
        fields = struct.unpack_from("<32sQQII32s40s", header, 24 + 128 * index)
        name, offset, size, block_size, flags, digest, reserved = fields
        require(name == window["name"].encode("ascii").ljust(32, b"\0"), "wrong window name in header")
        require(offset == window["offset"] and size == window["size"], "wrong window layout in header")
        require(block_size == 512 and flags == 1, "wrong window block mode in header")
        require(digest.hex() == window["sha256"], "wrong window SHA-256 in header")
        require(reserved == bytes(40), "nonzero reserved header bytes")

    used = 24 + 128 * len(EXPECTED_WINDOWS)
    require(header[used:4064] == bytes(4064 - used), "nonzero unused header bytes")
    return header_sha256


def hash_exact(stream, size: int, description: str) -> str:
    digest = hashlib.sha256()
    remaining = size
    while remaining:
        amount = min(remaining, CHUNK_SIZE)
        data = stream.read(amount)
        require(len(data) == amount, f"short read from {description}")
        digest.update(data)
        remaining -= amount
    return digest.hexdigest()


def inspect_image(path: Path) -> dict:
    try:
        size = path.lstat().st_size
    except OSError as exc:
        raise RootImageError(f"cannot stat image {path}: {exc}") from exc
    require(size == EXPECTED_IMAGE_BYTES, "image size does not match the pinned 20H392 image")

    windows = []
    with open_regular(path, "rb") as stream:
        header_sha256 = validate_header(stream.read(HEADER_SIZE))
        stream.seek(0)
        image_sha256 = hash_exact(stream, EXPECTED_IMAGE_BYTES, str(path))
        require(image_sha256 == EXPECTED_IMAGE_SHA256, "wrong complete image SHA-256")

        for window in EXPECTED_WINDOWS:
            stream.seek(window["offset"])
            digest = hash_exact(stream, window["size"], window["name"])
            require(digest == window["sha256"], f"wrong {window['name']} decoded SHA-256")
            stream.seek(window["offset"] + window["nxsb_offset"])
            require(stream.read(4) == b"NXSB", f"missing {window['name']} NXSB")
            windows.append(
                {
                    "name": window["name"],
                    "offset": window["offset"],
                    "size": window["size"],
                    "sha256": digest,
                    "dmg_sha256": window["dmg_sha256"],
                    "volume_uuid": window["volume_uuid"],
                }
            )

    return {
        "image_bytes": size,
        "windows": windows,
        "image_sha256": image_sha256,
        "manifest_sha256": header_sha256,
        "verified_readback": True,
        "device_write": False,
        "native_launchd_pid1": False,
    }


def verify_output(output: Path) -> dict:
    verify_directory(output)
    report = load_report(output / REPORT_NAME)
    actual = inspect_image(output / IMAGE_NAME)
    require(actual == report, "metadata does not match the image readback")
    return report


def same_file(left: Path, right: Path) -> bool:
    try:
        return os.path.samefile(left, right)
    except OSError:
        return os.path.realpath(left) == os.path.realpath(right)


class MountedVolume(NamedTuple):
    raw: Path
    device: str
    info: dict


def mounted_volumes(closure_dir: Path) -> dict[str, MountedVolume]:
    hdiutil = plist_command("hdiutil", "info", "-plist")
    images = hdiutil.get("images")
    require(isinstance(images, list), "hdiutil info has no image list")

    devices = {}
    for window in EXPECTED_WINDOWS:
        dmg = closure_dir / window["dmg_name"]
        matches = [image for image in images if image.get("image-path")
                   and same_file(Path(image["image-path"]), dmg)]
        require(len(matches) == 1, f"{window['dmg_name']} must have exactly one existing hdiutil attachment")
        image = matches[0]
        entities = image.get("system-entities")
        require(isinstance(entities, list), f"{window['dmg_name']} has no hdiutil system entities")

        # hdiutil also lists a synthesized APFS container as a whole disk.
        whole = [
            entity
            for entity in entities
            if isinstance(entity, dict)
            and isinstance(entity.get("dev-entry"), str)
            and WHOLE_DISK.fullmatch(entity["dev-entry"])
            and entity.get("content-hint", "") in ("", "GUID_partition_scheme")
        ]
        require(len(whole) == 1, f"{window['dmg_name']} must have exactly one whole disk")
        whole_entry = whole[0]

        mounted = [
            entity
            for entity in entities
            if isinstance(entity, dict) and isinstance(entity.get("mount-point"), str) and entity["mount-point"]
        ]
        require(len(mounted) == 1, f"{window['dmg_name']} must have exactly one mounted volume")
        mount_entry = mounted[0]
        mount_device = mount_entry.get("dev-entry")
        require(isinstance(mount_device, str) and mount_device.startswith("/dev/"), "invalid mounted device")

        volume = plist_command("diskutil", "info", "-plist", mount_device)
        require(volume.get("VolumeUUID") == window["volume_uuid"], f"{window['name']} volume UUID mismatch")
        require(volume.get("Writable") is False, f"{window['name']} mount is writable")
        require(volume.get("MountPoint") == mount_entry["mount-point"], f"{window['name']} mount point mismatch")

        whole_device = whole_entry["dev-entry"]
        disk = plist_command("diskutil", "info", "-plist", whole_device)
        require(disk.get("TotalSize") == window["size"], f"{window['name']} whole-disk size mismatch")
        require(disk.get("Writable") is False, f"{window['name']} whole disk is writable")
        raw = Path("/dev/rdisk" + whole_device.removeprefix("/dev/disk"))
        devices[window["name"]] = MountedVolume(raw, mount_device, volume)

    return devices


def mounted_raw_devices(closure_dir: Path) -> dict[str, Path]:
    return {name: volume.raw for name, volume in mounted_volumes(closure_dir).items()}


def check_images(closure_dir: Path) -> None:
    require(closure_dir.is_dir(), f"closure directory is missing: {closure_dir}")
    for window in EXPECTED_WINDOWS:
        dmg = closure_dir / window["dmg_name"]
        require(dmg.exists(), f"missing closure image: {dmg}")
        require(sha256_file(dmg) == window["dmg_sha256"], f"{window['dmg_name']} original SHA-256 mismatch")


def check_sources(closure_dir: Path) -> dict[str, Path]:
    check_images(closure_dir)
    return mounted_raw_devices(closure_dir)


def make_header() -> bytes:
    header = bytearray(HEADER_SIZE)
    struct.pack_into("<8sIIQ", header, 0, b"SHNGROOT", 1, len(EXPECTED_WINDOWS), EXPECTED_IMAGE_BYTES)
    for index, window in enumerate(EXPECTED_WINDOWS):
        struct.pack_into(
            "<32sQQII32s40s",
            header,
            24 + 128 * index,
            window["name"].encode("ascii"),
            window["offset"],
            window["size"],
            512,
            1,
            bytes.fromhex(window["sha256"]),
            bytes(40),
        )
    header[4064:] = hashlib.sha256(header[:4064]).digest()
    require(hashlib.sha256(header).hexdigest() == EXPECTED_HEADER_SHA256, "constructed header SHA-256 mismatch")
    return bytes(header)


def copy_raw_window(source: Path, size: int, sink, name: str) -> None:
    expected = next(window["sha256"] for window in EXPECTED_WINDOWS if window["name"] == name)
    descriptor = os.open(source, os.O_RDONLY)
    try:
        require(stat.S_ISCHR(os.fstat(descriptor).st_mode), f"not a read-only raw character device: {source}")
        digest = hashlib.sha256()
        remaining = size
        with os.fdopen(descriptor, "rb", buffering=0) as stream:
            descriptor = -1
            while remaining:
                amount = min(remaining, CHUNK_SIZE)
                data = stream.read(amount)
                require(len(data) == amount, f"short read from {name}")
                require(sink.write(data) == amount, f"short write for {name}")
                digest.update(data)
                remaining -= amount
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    require(digest.hexdigest() == expected, f"{name} decoded SHA-256 mismatch")


def write_image(output: Path, raw_devices: dict[str, Path]) -> None:
    header = make_header()
    with output.open("xb", buffering=0) as target:
        target.truncate(EXPECTED_IMAGE_BYTES)
        for window in EXPECTED_WINDOWS:
            target.seek(window["offset"])
            copy_raw_window(raw_devices[window["name"]], window["size"], target, window["name"])
        target.seek(0)
        require(target.write(header) == len(header), "short SHNGROOT header write")
        target.flush()
        os.fsync(target.fileno())


def write_report(path: Path, report: dict) -> None:
    payload = (json.dumps(report, indent=2) + "\n").encode("utf-8")
    with path.open("xb", buffering=0) as stream:
        require(stream.write(payload) == len(payload), "short metadata write")
        stream.flush()
        os.fsync(stream.fileno())


def ensure_new_output(output: Path) -> Path:
    require(output.name not in ("", ".", ".."), f"invalid output directory: {output}")
    parent = output.parent
    require(parent.is_dir(), f"output parent directory is missing: {parent}")
    require(not os.path.lexists(output), f"refuse to overwrite existing output: {output}")
    return parent


def publish_exclusive(staging: Path, output: Path) -> None:
    """Atomically publish a file or directory without replacing an existing path."""
    libc = ctypes.CDLL(None, use_errno=True)
    try:
        rename = libc.renamex_np
    except AttributeError as exc:
        raise RootImageError("renamex_np(RENAME_EXCL) is unavailable") from exc
    rename.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(os.fsencode(staging), os.fsencode(output), RENAME_EXCL) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), str(output))


def build(closure_dir: Path, output: Path) -> dict:
    closure_dir = closure_dir.expanduser().absolute()
    output = output.expanduser().absolute()
    parent = ensure_new_output(output)
    raw_devices = check_sources(closure_dir)

    staging = Path(tempfile.mkdtemp(prefix=f".{output.name}.tmp-", dir=parent))
    published = False
    try:
        write_image(staging / IMAGE_NAME, raw_devices)
        actual = inspect_image(staging / IMAGE_NAME)
        report = validate_report(actual)
        write_report(staging / REPORT_NAME, report)
        require(load_report(staging / REPORT_NAME) == report, "metadata readback mismatch")
        publish_exclusive(staging, output)
        published = True
        return report
    finally:
        if not published:
            shutil.rmtree(staging, ignore_errors=True)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--closure-dir",
        type=Path,
        help="directory containing the extracted OS.dmg and Cryptex1,SystemOS.dmg",
    )
    parser.add_argument(
        "--output-dir",
        required=True,
        type=Path,
        help="new output directory in build mode, or an existing directory with --verify-only",
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="read back and verify an existing output without consulting mounts",
    )
    args = parser.parse_args()
    if args.verify_only and args.closure_dir is not None:
        parser.error("--closure-dir cannot be used with --verify-only")
    if not args.verify_only and args.closure_dir is None:
        parser.error("--closure-dir is required unless --verify-only is used")
    return args


def main() -> int:
    args = parse_args()
    try:
        if args.verify_only:
            report = verify_output(args.output_dir.expanduser().absolute())
        else:
            report = build(args.closure_dir, args.output_dir)
    except (OSError, RootImageError) as exc:
        print(f"{Path(sys.argv[0]).name}: error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
