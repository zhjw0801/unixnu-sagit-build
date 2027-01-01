#!/usr/bin/env python3
"""Host tests for the freestanding pre-stage manifest verifier."""

from __future__ import annotations

import hashlib
import importlib.util
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
QEMU = ROOT / "tools/qemu-20h392"


def load_module():
    spec = importlib.util.spec_from_file_location("boot_manifest", QEMU / "boot_manifest.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def run(command):
    return subprocess.run(command, check=False, capture_output=True, text=True)


def main() -> int:
    if not __debug__:
        raise SystemExit("This test requires Python assertions enabled")
    bm = load_module()
    with tempfile.TemporaryDirectory(prefix="sagit-prestage-test-") as directory:
        temp = Path(directory)
        harness = temp / "verify"
        build = run([
            "clang", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-builtin",
            "-I", str(QEMU),
            str(QEMU / "prestage_verify.c"),
            str(QEMU / "test_prestage_verify.c"),
            "-o", str(harness),
        ])
        if build.returncode:
            print(build.stdout)
            print(build.stderr, file=sys.stderr)
            return 1

        for label, data in (("empty", b""), ("abc", b"abc"),
                            ("multi-block", bytes(range(256)) * 17 + b"tail"),
                            ("at-limit", bytes(2 * 1024 * 1024))):
            source = temp / f"{label}.bin"
            source.write_bytes(data)
            result = run([str(harness), "sha384", str(source)])
            assert result.returncode == 0, result.stderr
            assert result.stdout.strip() == hashlib.sha384(data).hexdigest(), label

        oversized = temp / "oversized.bin"
        oversized.write_bytes(bytes(2 * 1024 * 1024 + 1))
        result = run([str(harness), "sha384", str(oversized)])
        assert result.returncode == 2 and not result.stdout, "hash input was truncated"

        private_key, modulus = bm.generate_key()
        body_args = {
            "kernel_sha384": hashlib.sha384(b"kernel").digest(),
            "tree_sha384": hashlib.sha384(b"tree").digest(),
            "trust_sha384": hashlib.sha384(b"trust").digest(),
            "boot_args_sha384": hashlib.sha384(b"args").digest(),
            "ramdisk_sha384": hashlib.sha384(b"ramdisk").digest(),
            "kernel_size": 0x123400,
            "tree_length": 0x4568,
            "trust_size": 0x10b10,
            "kernel_entry": 0x44000000,
            "boot_args_pa": 0x48000000,
            "ramdisk_pa": 0x48000000,
            "ramdisk_size": 0x2000000,
            "private_key": private_key,
        }
        manifest = bm.build_manifest(**body_args)
        assert len(manifest) == bm.MANIFEST_BYTES
        summary = bm.manifest_summary(manifest, modulus)
        assert bm.MAGIC == b"SBMAN002" and bm.VERSION == 2
        assert summary["manifest_magic"] == "SBMAN002"
        assert summary["manifest_version"] == 2
        assert summary["manifest_sha384"] == hashlib.sha384(manifest).hexdigest()
        assert summary["kernel_size"] == body_args["kernel_size"]
        assert summary["tree_length"] == body_args["tree_length"]
        assert summary["trust_size"] == body_args["trust_size"]
        assert summary["ramdisk_pa"] == hex(body_args["ramdisk_pa"])
        assert summary["boot_args_pa"] == hex(body_args["boot_args_pa"])
        assert summary["ramdisk_size"] == body_args["ramdisk_size"]
        assert summary["ramdisk_sha384"] == body_args["ramdisk_sha384"].hex()

        manifest_path = temp / "manifest.bin"
        modulus_path = temp / "modulus.bin"
        manifest_path.write_bytes(manifest)
        modulus_path.write_bytes(modulus)
        result = run([str(harness), str(manifest_path), str(modulus_path)])
        assert result.returncode == 0, (result.returncode, result.stdout, result.stderr)
        assert result.stdout.strip() == "OK " + summary["manifest_sha384"]

        for path in (manifest_path, modulus_path):
            original = path.read_bytes()
            path.write_bytes(original + b"\x00")
            result = run([str(harness), str(manifest_path), str(modulus_path)])
            path.write_bytes(original)
            assert result.returncode == 2 and not result.stdout, f"trailing byte in {path.name}"

        cases = {
            "magic": bytearray(manifest),
            "version": bytearray(manifest),
            "body_size": bytearray(manifest),
            "reserved": bytearray(manifest),
            "kernel_digest": bytearray(manifest),
            "ramdisk_digest": bytearray(manifest),
            "signature": bytearray(manifest),
        }
        cases["magic"][0] ^= 1
        cases["version"][8] ^= 1
        cases["body_size"][12] ^= 1
        cases["reserved"][328] = 1
        cases["kernel_digest"][88] ^= 1
        cases["ramdisk_digest"][280] ^= 1
        cases["signature"][bm.BODY_BYTES] ^= 1
        for label, data in cases.items():
            path = temp / f"{label}.bin"
            path.write_bytes(bytes(data))
            result = run([str(harness), str(path), str(modulus_path)])
            assert result.returncode == 1, (label, result.returncode, result.stdout)
            assert result.stdout.startswith("FAIL "), (label, result.stdout)

        other_key, other_modulus = bm.generate_key()
        other_path = temp / "other-modulus.bin"
        other_path.write_bytes(other_modulus)
        result = run([str(harness), str(manifest_path), str(other_path)])
        assert result.returncode == 1, result.stdout

        for label, override in (
            ("zero-boot-args", {"boot_args_pa": 0}),
            ("zero-ramdisk", {"ramdisk_pa": 0}),
            ("zero-ramdisk-size", {"ramdisk_size": 0}),
        ):
            invalid = bm.build_manifest(**{**body_args, **override})
            path = temp / f"{label}.bin"
            path.write_bytes(invalid)
            result = run([str(harness), str(path), str(modulus_path)])
            assert result.returncode == 1 and result.stdout.strip() == "FAIL 6", (
                label, result.returncode, result.stdout)

        pin = bm.load_owner_root_pin()
        pinned = bm.pinned_owner_modulus()
        assert hashlib.sha256(pinned).hexdigest() == pin["public_modulus_sha256"]
        assert bm.OWNER_MODULUS_FILE.read_text().strip() == pinned.hex()
        assert pin["apple_personalization_claimed"] is False
        assert len(pin["prestage_elf_sha256"]) == 64

        truncated = temp / "truncated.bin"
        truncated.write_bytes(manifest[:-1])
        result = run([str(harness), str(truncated), str(modulus_path)])
        assert result.returncode == 1, result.stdout

        print("PASS: SHA-384 vectors, valid RSA-3072 manifest, and tamper rejection")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
