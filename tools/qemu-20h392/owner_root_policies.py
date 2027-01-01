#!/usr/bin/env python3
"""Sign VROOT owner policies for the two original 20H392 windows and verify every block.

Reads the pinned SHNGROOT userdata image, requires each original APFS window to
match its recorded SHA-256, signs one VROOT v1 manifest per window with the
persistent owner key pinned in owner_root_modulus.hex, then verifies the RSA
signature and every 4 KiB block through the compiled VerifiedRoot C provider.
The private key stays outside the repository.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import struct
import subprocess
import sys
import uuid
from pathlib import Path


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BASELINE = ROOT / "reports/m7-20h392-offline-closure.json"
HEADER_BYTES = 160
SIGNATURE_BYTES = 384
KEY_BYTES = 395
BLOCK_BYTES = 4096
GENERATION = 1
CHUNK_BYTES = 1 << 20
KEY_MAGIC = b"VROOTKEY"

sys.path.insert(0, str(HERE))
import boot_manifest  # noqa: E402


class View(ctypes.Structure):
    _fields_ = [
        ("hashes", ctypes.c_void_p),
        ("image_bytes", ctypes.c_uint64),
        ("block_count", ctypes.c_uint64),
        ("generation", ctypes.c_uint64),
        ("volume_uuid", ctypes.c_uint8 * 16),
        ("image_sha256", ctypes.c_uint8 * 32),
    ]


def check(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(CHUNK_BYTES), b""):
            digest.update(chunk)
    return digest.hexdigest()


def openssl_prefix() -> Path:
    for candidate in ("/opt/homebrew/opt/openssl@3", "/usr/local/opt/openssl@3", "/usr"):
        if (Path(candidate) / "include/openssl/evp.h").is_file():
            return Path(candidate)
    raise RuntimeError("OpenSSL 3 headers not found")


def public_anchor(modulus: bytes) -> bytes:
    anchor = KEY_MAGIC + modulus + b"\x01\x00\x01"
    check(len(anchor) == KEY_BYTES, "unexpected trusted key anchor length")
    return anchor


def build_host_provider(unixnu: Path, output: Path) -> Path:
    kit = unixnu / "kits/VerifiedRoot"
    prefix = openssl_prefix()
    library = output / "verified-root-host.dylib"
    subprocess.run([
        "xcrun", "clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-dynamiclib",
        "-I", str(kit / "include"), "-I", str(prefix / "include"),
        str(kit / "src/verified_root.c"), str(kit / "tests/openssl_provider.c"),
        "-L", str(prefix / "lib"), "-lcrypto", "-o", str(library),
    ], check=True)
    return library


def sign_window(image: Path, window: dict, private_key, anchor: bytes,
                destination: Path) -> bytes:
    destination.mkdir(parents=True)
    offset, size = window["offset"], window["size"]
    volume_uuid = uuid.UUID(window["volume_uuid"])
    image_hash = hashlib.sha256()
    table_hash = hashlib.sha256()
    count = 0
    table = destination / "hashes.bin"
    with image.open("rb") as stream, table.open("wb") as hashes:
        stream.seek(offset)
        remaining = size
        while remaining:
            take = min(CHUNK_BYTES, remaining)
            data = stream.read(take)
            check(len(data) == take, f"short read in {window['name']} window")
            image_hash.update(data)
            for start in range(0, take, BLOCK_BYTES):
                digest = hashlib.sha256(data[start:start + BLOCK_BYTES]).digest()
                table_hash.update(digest)
                hashes.write(digest)
                count += 1
            remaining -= take
    check(image_hash.hexdigest() == window["sha256"],
          f"{window['name']} window digest differs from the pinned original")
    check(count == (size + BLOCK_BYTES - 1) // BLOCK_BYTES, "unexpected block count")
    header = struct.pack(
        "<8s4I2Q16s32s32s32sQ", b"VROOT01\0", 1, HEADER_BYTES, BLOCK_BYTES, 0,
        size, count, volume_uuid.bytes, image_hash.digest(), table_hash.digest(),
        hashlib.sha256(anchor).digest(), GENERATION)
    check(len(header) == HEADER_BYTES, "unexpected VROOT header size")
    hashes, _, padding, _ = boot_manifest._cryptography()
    signature = private_key.sign(header, padding.PKCS1v15(), hashes.SHA256())
    check(len(signature) == SIGNATURE_BYTES, "unexpected VROOT signature size")
    private_key.public_key().verify(signature, header, padding.PKCS1v15(), hashes.SHA256())
    manifest = destination / "manifest.bin"
    with manifest.open("wb") as envelope:
        envelope.write(header)
        envelope.write(signature)
        with table.open("rb") as hashes:
            for chunk in iter(lambda: hashes.read(CHUNK_BYTES), b""):
                envelope.write(chunk)
    (destination / "manifest.header.bin").write_bytes(header + signature)
    (destination / "trusted-key.bin").write_bytes(anchor)
    table.unlink()
    return header + signature


def verify_with_c(library: Path, image: Path, window: dict, manifest: bytes,
                  anchor: bytes, destination: Path) -> dict:
    native = ctypes.CDLL(str(library))
    native.vr_host_open.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p,
                                    ctypes.c_uint64, ctypes.POINTER(View)]
    native.vr_host_open.restype = ctypes.c_int
    native.vr_host_block.argtypes = [ctypes.POINTER(View), ctypes.c_uint64,
                                     ctypes.c_void_p, ctypes.c_size_t]
    native.vr_host_block.restype = ctypes.c_int
    encoded = ctypes.create_string_buffer(manifest)
    trusted = ctypes.create_string_buffer(anchor)
    view = View()
    status = native.vr_host_open(encoded, len(manifest), trusted, GENERATION, ctypes.byref(view))
    check(status == 0, f"C provider refused the {window['name']} manifest: {status}")
    check(bytes(view.volume_uuid) == uuid.UUID(window["volume_uuid"]).bytes,
          "C provider read an unexpected volume UUID")
    check(view.image_bytes == window["size"] and view.block_count ==
          (window["size"] + BLOCK_BYTES - 1) // BLOCK_BYTES, "C provider read unexpected bounds")
    digest = hashlib.sha256()
    with image.open("rb") as stream:
        stream.seek(window["offset"])
        remaining = window["size"]
        index = 0
        while remaining:
            take = min(CHUNK_BYTES, remaining)
            data = stream.read(take)
            check(len(data) == take, "short read during C verification")
            digest.update(data)
            for start in range(0, take, BLOCK_BYTES):
                block = data[start:start + BLOCK_BYTES]
                result = native.vr_host_block(ctypes.byref(view), index, block, len(block))
                check(result == 0, f"C provider refused {window['name']} block {index}: {result}")
                index += 1
            remaining -= take
    check(index == view.block_count, "C provider block count mismatch")
    check(digest.digest() == bytes(view.image_sha256), "C provider image digest mismatch")
    record = {
        "name": window["name"],
        "image_bytes": view.image_bytes,
        "blocks_verified": view.block_count,
        "image_sha256": digest.hexdigest(),
        "volume_uuid": str(uuid.UUID(bytes=bytes(view.volume_uuid))).upper(),
        "generation": view.generation,
        "trusted_key_sha256": hashlib.sha256(anchor).hexdigest(),
        "real_c_signature_and_block_verification": True,
        "original_image_modified": False,
        "apple_personalization_claimed": False,
        "host_only": True,
        "qemu_tested": False,
        "hardware_tested": False,
    }
    (destination / "verification.json").write_text(json.dumps(record, indent=2) + "\n")
    return record


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--closure-dir", type=Path, required=True)
    parser.add_argument("--unixnu", type=Path, required=True)
    parser.add_argument("--baseline", type=Path, default=BASELINE)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    closure = args.closure_dir.resolve()
    output = args.output.resolve()
    check(not output.exists(), f"output already exists: {output}")
    layout = json.loads(args.baseline.read_text())["shngroot_v1"]
    image = closure / "stage3-20H392/userdata-root.img"
    check(image.is_file() and image.stat().st_size == layout["image_bytes"],
          "wrong SHNGROOT image")
    check(sha256_file(image) == layout["image_sha256"], "unexpected SHNGROOT digest")

    private_key, modulus = boot_manifest.load_owner_key()
    anchor = public_anchor(modulus)
    output.mkdir(parents=True)
    with __import__("tempfile").TemporaryDirectory(prefix="sagit-policy-host-") as directory:
        library = build_host_provider(args.unixnu.resolve(), Path(directory))
        records = []
        for window in layout["windows"]:
            destination = output / window["name"]
            header = sign_window(image, window, private_key, anchor, destination)
            manifest = (destination / "manifest.bin").read_bytes()
            record = verify_with_c(library, image, window, manifest, anchor, destination)
            record.update(
                manifest_sha256=hashlib.sha256(manifest).hexdigest(),
                manifest_bytes=len(manifest),
                header_sha256=hashlib.sha256(header).hexdigest(),
                hash_table_sha256=hashlib.sha256(manifest[HEADER_BYTES + SIGNATURE_BYTES:]).hexdigest(),
                signature_algorithm="RSA3072-PKCS1v1.5-SHA256",
                signed_by_pinned_owner_modulus=True,
                public_modulus_sha256=hashlib.sha256(modulus).hexdigest(),
            )
            (destination / "manifest.json").write_text(json.dumps(record, indent=2) + "\n")
            records.append(record)
            print(f"{window['name']}: {record['blocks_verified']} blocks, "
                  f"{record['image_bytes']} bytes, manifest {record['manifest_bytes']} bytes")
    summary = {
        "source_image_sha256": layout["image_sha256"],
        "trusted_key_sha256": hashlib.sha256(anchor).hexdigest(),
        "public_modulus_sha256": hashlib.sha256(modulus).hexdigest(),
        "windows": records,
        "apple_personalization_claimed": False,
        "host_only": True,
        "qemu_tested": False,
        "hardware_tested": False,
    }
    (output / "trusted-key.bin").write_bytes(anchor)
    (output / "policies.json").write_text(json.dumps(summary, indent=2) + "\n")
    print("PASS: two original 20H392 windows signed and fully verified by C")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

