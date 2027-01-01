#!/usr/bin/env python3
"""QEMU negative control: a validly signed policy for the wrong volume UUID must be refused."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--unixnu", type=Path, required=True)
    parser.add_argument("--wave2", type=Path, required=True)
    parser.add_argument("--closure-dir", type=Path, required=True)
    parser.add_argument("--build", type=Path, required=True)
    args = parser.parse_args()

    here = Path(__file__).resolve().parent
    sys.path.insert(0, str(here / "qemu-20h392"))
    import boot_manifest

    closure = args.closure_dir.resolve()
    build = json.loads((args.build / "build.json").read_text())
    owner_root = build.get("owner_root")
    if not owner_root:
        raise SystemExit("this negative control requires an owner-root build")
    inputs = owner_root["inputs"]
    policies = Path(owner_root["policies_dir"])
    private_key, _ = boot_manifest.load_owner_key()
    hashes, _, padding, _ = boot_manifest._cryptography()

    with tempfile.TemporaryDirectory(prefix="sagit-owner-root-wrong-uuid-", dir=str(closure)) as directory:
        temp = Path(directory)
        wrong = temp / "policies"
        shutil.copytree(policies / "SystemOS", wrong / "SystemOS")
        shutil.copyfile(policies / "trusted-key.bin", wrong / "trusted-key.bin")
        os_dir = wrong / "OS"
        os_dir.mkdir()
        shutil.copyfile(policies / "OS/trusted-key.bin", os_dir / "trusted-key.bin")
        shutil.copyfile(policies / "OS/manifest.json", os_dir / "manifest.json")
        envelope = (policies / "OS/manifest.bin").read_bytes()
        header = bytearray(envelope[:160])
        header[40] ^= 1  # signed volume UUID differs from the actual OS media
        signature = private_key.sign(bytes(header), padding.PKCS1v15(), hashes.SHA256())
        private_key.public_key().verify(signature, bytes(header), padding.PKCS1v15(), hashes.SHA256())
        if len(signature) != 384:
            raise SystemExit("unexpected RSA signature size")
        (os_dir / "manifest.bin").write_bytes(bytes(header) + signature + envelope[544:])
        (os_dir / "manifest.header.bin").write_bytes(bytes(header) + signature)

        wrong_build = temp / "build"
        command = [
            sys.executable, "-B", str(here / "qemu-20h392/build-storage.py"),
            "--tree", inputs["tree"], "--baseline", inputs["baseline"],
            "--closure-dir", inputs["closure_dir"], "--kernelcache", inputs["kernelcache"],
            "--unixnu", inputs["unixnu"], "--donor", inputs["donor"], "--wave2", inputs["wave2"],
            "--owner-root-policies", str(wrong), "--output-dir", str(wrong_build),
        ]
        subprocess.run(command, check=True, stdout=subprocess.DEVNULL)
        report = temp / "report.json"
        run = subprocess.run([
            sys.executable, "-B", str(here / "qemu-20h392/verify-storage.py"),
            "--qemu", str(args.qemu), "--unixnu", str(args.unixnu), "--wave2", str(args.wave2),
            "--closure-dir", str(closure), "--baseline", str(inputs["baseline"]),
            "--build", str(wrong_build), "--target", "wave2", "--prestage",
            "--report", str(report),
        ], stdout=subprocess.DEVNULL)
        if run.returncode != 3:
            raise SystemExit(f"unexpected verify-storage exit {run.returncode}")
        result = json.loads(report.read_text())
        owner = result.get("owner_root", {})
        print("stop:", result.get("stop"), "| panic:", result.get("panic", {}).get("format"))
        print("owner checkpoint:", owner.get("checkpoint"),
              "| owner_root_authorized:", result.get("owner_root_authorized"))
        if result.get("stop") != "_panic":
            raise SystemExit("wrong-UUID policy was not refused at the root gate")
        if not result.get("panic", {}).get("format", "").startswith("rootvp not authenticated"):
            raise SystemExit("unexpected panic after wrong-UUID policy")
        if owner.get("checkpoint", {}).get("owner_decision") != 0:
            raise SystemExit("owner decision was not refused")
        if result.get("owner_root_authorized"):
            raise SystemExit("owner root was authorized despite the wrong UUID")
    print("PASS: QEMU refused a validly signed policy for the wrong volume UUID")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

