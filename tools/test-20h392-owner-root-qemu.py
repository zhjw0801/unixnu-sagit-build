#!/usr/bin/env python3
"""QEMU negative control: one tampered original OS block must be refused by the verified driver."""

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
    sys.path.insert(0, str(args.unixnu / "scripts/qemu-entry"))
    sys.path.insert(0, str(args.unixnu / "kits/XnuPrelink"))
    import run as vm

    baseline = json.loads(vm.BASELINE.read_text())
    layout = baseline["shngroot_v1"]
    windows = layout["windows"]
    closure = args.closure_dir.resolve()
    source = closure / "stage3-20H392/userdata-root.img"
    build = json.loads((args.build / "build.json").read_text())
    if not build.get("owner_root"):
        raise SystemExit("this negative control requires an owner-root build")
    dest = args.build / "wave2"
    target = build["wave2"]
    kernel = vm.checked_bytes(dest / "kernel.stripped.macho", target["kernel_sha256"])
    plan = json.loads(vm.checked_bytes(dest / "kernel.json", target["plan_sha256"]))
    link_map = dest / "kernel-link.map"
    vm.check(vm.sha(link_map) == target["map_sha256"], "wrong link map")
    data = vm.checked_bytes(closure / "owner-data-20H392-32.cdr",
                            baseline["owner_data_readback"]["owner-data-20H392-32"]["sha256"])
    trust = vm.checked_bytes(closure / "ValidTrustCaches-supplied.bin",
                             baseline["original_three_module_bundle"]["sha256"])
    symbols = vm.load_symbols(link_map, (*vm.CHECKPOINTS, vm.GET_PROPERTY,
                                         "_StartIOKitMatching", "_native_virtio_read_checkpoint"))
    owner_checkpoints, owner_data = vm.owner_root_symbols(link_map)
    if not owner_checkpoints:
        raise SystemExit("owner-root checkpoints missing from the link map")
    symbols.update(owner_checkpoints)

    with tempfile.TemporaryDirectory(prefix="sagit-owner-root-negative-", dir=str(closure)) as directory:
        temp = Path(directory)
        tampered = temp / "userdata-root-tampered.img"
        subprocess.run(["cp", "-c", str(source), str(tampered)], check=True)
        vm.check(tampered.stat().st_size == layout["image_bytes"], "wrong clone size")
        # Flip one byte inside the 4 KiB block that carries the APFS container
        # superblock (window LBA 34), before the NXSB sample region at LBA 34.
        block_start = (34 * 512) & ~4095
        offset = windows[0]["offset"] + block_start + 0x100
        with tampered.open("r+b") as stream:
            stream.seek(offset)
            original = stream.read(1)
            vm.check(len(original) == 1, "short tampered image read")
            stream.seek(offset)
            stream.write(bytes([original[0] ^ 1]))
        command = vm.qemu_options(args.qemu, tampered, windows)
        tree = vm.make_tree(args, temp, command, windows[0]["volume_uuid"])
        prestage = vm.prepare_prestage(args.unixnu, temp, kernel, tree, data, trust)
        physical = prestage["physical"]
        args_pa = prestage["args_pa"]
        entry_pa = prestage["entry_pa"]
        observer = vm.wave2_observer(tree, trust, prestage, timeout=prestage["timeout"],
                                     owner_root_symbols=owner_data)
        command += [
            "-device",
            f"loader,file={temp}/prestage-manifest.bin,addr={prestage['manifest_pa']:#x},force-raw=on",
        ]
        result = vm.run_vm(command, temp, symbols, plan, tampered, windows,
                           physical, args_pa, entry_pa, observer=observer)
        vm.check(any("PRESTAGE: accepted manifest" in line for line in result["serial"]),
                 "pre-stage did not accept the signed manifest")
        owner = result.get("owner_root", {})
        failures = owner.get("native_virtio_integrity_failures", 0)
        print("stop:", result.get("stop"), "| panic:", result.get("panic", {}).get("format"))
        print("integrity failures:", failures, "| owner_root_authorized:",
              vm.owner_root_verdict(owner))
        if result.get("stop") == "_load_init_program":
            raise SystemExit("tampered block was not refused: reached _load_init_program")
        if failures < 1:
            raise SystemExit("verified driver did not record an integrity failure")
        if vm.owner_root_verdict(owner):
            raise SystemExit("owner root was accepted despite a tampered block")
    print("PASS: QEMU refused a tampered original OS block before init")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

