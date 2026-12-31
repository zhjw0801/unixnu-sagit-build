#!/usr/bin/env python3
"""End-to-end QEMU negative test: a tampered owner manifest must not hand off."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--unixnu", type=Path, required=True)
    parser.add_argument("--wave2", type=Path, required=True)
    parser.add_argument("--closure-dir", type=Path, required=True)
    args = parser.parse_args()

    here = Path(__file__).resolve().parent
    qemu_dir = here / "qemu-20h392"
    sys.path.insert(0, str(qemu_dir))
    sys.path.insert(0, str(args.unixnu / "scripts/qemu-entry"))
    sys.path.insert(0, str(args.unixnu / "kits/XnuPrelink"))
    import run as vm

    baseline = json.loads(vm.BASELINE.read_text())
    windows = baseline["shngroot_v1"]["windows"]
    closure = args.closure_dir.resolve()
    disk = closure / "stage3-20H392/userdata-root.img"
    kernel = (closure / "wave2-20H392/kernel.stripped.macho").read_bytes()
    data = (closure / "owner-data-20H392-32.cdr").read_bytes()
    trust = (closure / "ValidTrustCaches-supplied.bin").read_bytes()

    with tempfile.TemporaryDirectory(prefix="sagit-prestage-negative-", dir="/tmp") as directory:
        temp = Path(directory)
        command = vm.qemu_options(args.qemu, disk, windows)
        tree = vm.make_tree(args, temp, command, windows[0]["volume_uuid"])
        prestage = vm.prepare_prestage(args.unixnu, temp, kernel, tree, data, trust)
        manifest_path = temp / "prestage-manifest.bin"
        manifest = bytearray(manifest_path.read_bytes())
        manifest[-1] ^= 1
        manifest_path.write_bytes(manifest)
        serial = temp / "uart.log"
        command += [
            "-machine", vm.MACHINE, "-kernel", temp / "probe.elf",
            "-device", f"loader,file={temp}/memory.bin,addr={prestage['physical']:#x},force-raw=on",
            "-device", f"loader,file={manifest_path},addr={prestage['manifest_pa']:#x},force-raw=on",
            "-serial", f"file:{serial}", "-no-reboot",
        ]
        env = os.environ.copy()
        env["DYLD_LIBRARY_PATH"] = str(args.qemu.resolve().parent)
        timed_out = False
        try:
            subprocess.run(command, timeout=12, check=False, env=env,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            timed_out = True
        text = serial.read_text(errors="replace") if serial.exists() else ""
        if not timed_out or "PRESTAGE: manifest rejected code 05" not in text:
            print(text[-800:], file=sys.stderr)
            return 1
        if "PRESTAGE: accepted manifest" in text:
            print("tampered manifest was accepted", file=sys.stderr)
            return 1
    print("PASS: QEMU pre-stage rejected a tampered RSA manifest before XNU")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
