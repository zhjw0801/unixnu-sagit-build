#!/usr/bin/env python3
"""Check the serial rejection and halt messages for tampered pre-stage inputs."""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time


REFUSAL = "PRESTAGE: refusing to enter XNU"


def check_rejection(text: str, expected: str) -> bool:
    lines = [line for line in text.splitlines() if line.strip()]
    return (len(lines) >= 2 and lines[-2:] == [expected, REFUSAL]
            and "PRESTAGE: accepted manifest" not in text)


def run_case(args, machine, command, temp, name, memory, manifest, prestage,
             expected, timeout):
    serial = temp / f"uart-{name}.log"
    full = command + [
        "-machine", machine,
        "-kernel", temp / "probe.elf",
        "-device", f"loader,file={memory},addr={prestage['physical']:#x},force-raw=on",
        "-device", f"loader,file={manifest},addr={prestage['manifest_pa']:#x},force-raw=on",
        "-serial", f"file:{serial}", "-no-reboot",
    ]
    env = os.environ.copy()
    env["DYLD_LIBRARY_PATH"] = str(args.qemu.resolve().parent)
    with subprocess.Popen(full, env=env, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL) as process:
        deadline = time.monotonic() + timeout
        text = ""
        while time.monotonic() < deadline:
            if serial.exists():
                text = serial.read_text(errors="replace")
                if REFUSAL in text:
                    break
            if process.poll() is not None:
                break
            time.sleep(0.2)
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
    text = serial.read_text(errors="replace") if serial.exists() else ""
    if not check_rejection(text, expected):
        print(f"[{name}] serial tail:\n{text[-800:]}", file=sys.stderr)
        return False
    print(f"PASS: {name} -> {expected}")
    return True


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
    import boot_manifest as bm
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
        memory = temp / "memory.bin"
        manifest_path = temp / "prestage-manifest.bin"
        manifest = manifest_path.read_bytes()

        tampered_manifest = temp / "manifest-tampered.bin"
        bad = bytearray(manifest)
        bad[-1] ^= 1
        tampered_manifest.write_bytes(bad)
        ok = run_case(args, vm.MACHINE, command, temp, "manifest-signature", memory,
                      tampered_manifest, prestage,
                      "PRESTAGE: manifest rejected code 05", timeout=30)

        chosen, = tree.find_children("chosen")
        memory_map, = chosen.find_children("memory-map")
        ramdisk_property, = memory_map.find_props("RAMDisk")
        ramdisk_pa, ramdisk_size = struct.unpack("<QQ", ramdisk_property.data)
        assert ramdisk_size == len(data)

        tampered_memory = temp / "memory-tampered.bin"
        image = bytearray(memory.read_bytes())
        offset = ramdisk_pa - prestage["physical"] + ramdisk_size // 2
        image[offset] ^= 0x5a
        tampered_memory.write_bytes(image)
        ok = run_case(args, vm.MACHINE, command, temp, "ramdisk-content", tampered_memory,
                      manifest_path, prestage,
                      "PRESTAGE: staged memory rejected code 1c",
                      timeout=180) and ok

        private_key, _ = bm.load_owner_key()
        overlap_tree = copy.deepcopy(tree)
        chosen_overlap, = overlap_tree.find_children("chosen")
        memory_overlap, = chosen_overlap.find_children("memory-map")
        moved_ramdisk_pa = ramdisk_pa + 4096
        memory_overlap.set_prop(
            "RAMDisk", struct.pack("<QQ", moved_ramdisk_pa, ramdisk_size))
        tree_bytes = overlap_tree.to_bytes()
        assert len(tree_bytes) == len(tree.to_bytes())
        overlap_memory = temp / "memory-overlap.bin"
        image = bytearray(memory.read_bytes())
        tree_pa = prestage["args_pa"] + 4096
        tree_offset = tree_pa - prestage["physical"]
        image[tree_offset:tree_offset + len(tree_bytes)] = tree_bytes
        overlap_memory.write_bytes(image)
        kernel_size = prestage["args_pa"] - prestage["physical"]
        boot_args_offset = prestage["args_pa"] - prestage["physical"]
        boot_args_bytes = bytes(
            image[boot_args_offset:boot_args_offset + bm.BOOT_ARGS_BYTES])
        trust_offset = ramdisk_pa + ramdisk_size - prestage["physical"]
        moved_offset = moved_ramdisk_pa - prestage["physical"]
        overlap_manifest = bm.build_manifest(
            kernel_sha384=hashlib.sha384(bytes(image[:kernel_size])).digest(),
            tree_sha384=hashlib.sha384(tree_bytes).digest(),
            trust_sha384=hashlib.sha384(
                bytes(image[trust_offset:trust_offset + len(trust)])).digest(),
            boot_args_sha384=hashlib.sha384(boot_args_bytes).digest(),
            ramdisk_sha384=hashlib.sha384(
                bytes(image[moved_offset:moved_offset + ramdisk_size])).digest(),
            kernel_size=kernel_size,
            tree_length=len(tree_bytes),
            trust_size=len(trust),
            kernel_entry=prestage["entry_pa"],
            boot_args_pa=prestage["args_pa"],
            ramdisk_pa=moved_ramdisk_pa,
            ramdisk_size=ramdisk_size,
            private_key=private_key,
        )
        overlap_manifest_path = temp / "manifest-overlap.bin"
        overlap_manifest_path.write_bytes(overlap_manifest)
        ok = run_case(args, vm.MACHINE, command, temp, "ramdisk-overlap", overlap_memory,
                      overlap_manifest_path, prestage,
                      "PRESTAGE: staged memory rejected code 1f",
                      timeout=180) and ok
    if not ok:
        return 1
    print("PASS: QEMU rejected tampered signature, RAMDisk content and overlapping RAMDisk")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
