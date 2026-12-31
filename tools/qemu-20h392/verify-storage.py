#!/usr/bin/env python3
"""Observe native whole-media publication, or the independent full Wave 2 stop."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import tempfile
import uuid

import run as vm
from run import check, sha


READ = "_native_virtio_read_checkpoint"
MEDIA = "_sagit_vm_media_checkpoint"
GUARDS = ("_panic", "_panic_with_options", "_DebuggerTrapWithState", "_vfs_mountroot", "_load_init_program")
START = ("_mac_policy_initmach", "_StartIOKitMatching", "_IOKitBSDInit")
STATE = ("_native_virtio_mmio_physical", "_native_virtio_sectors", "_native_virtio_first_sector_sha256",
         "_native_virtio_read_requests", "_native_virtio_read_failures", "_armcpu_gic_ready")
HEADER = struct.Struct("<9Q24s")
BLOCK = struct.Struct("<QQII32s")
ROW_SIZE = HEADER.size + 2 * BLOCK.size + 16
# APSB samples in the pinned images. SystemOS contains multiple superblock copies.
OFFSETS = {"OS": (34 * 512, 87614464), "SystemOS": (0, 14553088)}


def read_sample(stream, window, offset, length):
    check(0 <= offset <= window["size"] - length, "sample outside volume")
    stream.seek(window["offset"] + offset)
    data = stream.read(length)
    check(len(data) == length, "short host sample")
    return data


def parse_media(row, windows, stream):
    device, driver, media, bsd, size, block_size, whole, writable, active, name = HEADER.unpack_from(row)
    window, = [item for item in windows if item["size"] == size]
    bsd_name = name.split(b"\0", 1)[0].decode("ascii")
    check(re.fullmatch(r"disk[0-9]+", bsd_name), "missing whole-disk BSD name")
    check((block_size, whole, writable, active) == (512, 1, 0, 1), "wrong IOMedia properties")
    ids = {"NativeVirtioBlock": device, "IOBlockStorageDriver": driver, "IOMedia": media,
           "IOMediaBSDClient": bsd}
    check(all(ids.values()) and len(set(ids.values())) == 4, "bad registry chain")
    samples = {}
    for index, magic in enumerate((b"NXSB", b"APSB")):
        offset, count, status, observed, digest = BLOCK.unpack_from(row, HEADER.size + index * BLOCK.size)
        check((offset, count, status) == (OFFSETS[window["name"]][index], 4096, 0), "IOMedia read failed")
        block = read_sample(stream, window, offset, count)
        check(block[32:36] == observed.to_bytes(4, "little") == magic, "APFS magic mismatch")
        check(hashlib.sha256(block).digest() == digest, "IOMedia block digest mismatch")
        samples[magic.decode()] = {"offset": offset, "sha256": digest.hex()}
    # The last sample is the volume superblock. Use the same field as UniXNU seed_uuid.
    observed_uuid = str(uuid.UUID(bytes=row[-16:])).upper()
    check(row[-16:] == block[240:256] and observed_uuid == window["volume_uuid"], "volume UUID mismatch")
    return {"name": window["name"], "bsd_name": bsd_name, "registry_ids": ids, "size": size,
            "preferred_block_size": block_size, "whole": bool(whole), "active": bool(active),
            "writable": bool(writable), "volume_uuid": observed_uuid, "media_reads": samples}


def block_stats(path):
    """Read QEMU counters at the second media stop, while the CPU is paused."""
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(4)
        client.connect(str(path))
        with client.makefile("rb") as replies:
            check("QMP" in json.loads(replies.readline()), "missing QMP greeting")

            def query(command):
                client.sendall(json.dumps({"execute": command}).encode() + b"\r\n")
                for _ in range(12):
                    message = json.loads(replies.readline())
                    if "event" not in message:
                        check("return" in message, f"QMP {command} failed")
                        return message["return"]
                raise ValueError(f"QMP timeout for {command}")

            query("qmp_capabilities")
            drives = query("query-block")
            counters = query("query-blockstats")
    result = {}
    for device in drives:
        node = device["inserted"]
        name = node["node-name"]
        check(name in OFFSETS and name not in result and node["ro"], "unexpected QEMU block device")
        match, = [item for item in counters if item["qdev"] == device["qdev"]]
        stats = match["stats"]
        result[name] = {key: stats[key] for key in ("rd_operations", "rd_bytes", "wr_operations", "wr_bytes")}
        result[name]["read_only"] = node["ro"]
        check(stats["wr_operations"] == stats["wr_bytes"] == 0, f"write reported on {name}")
        check(stats["rd_operations"] >= 3 and stats["rd_bytes"] >= 512 + 8192, f"missing reads on {name}")
    check(set(result) == set(OFFSETS), "incomplete QEMU block statistics")
    return result


def observe_media(connection, symbols, plan, disk, windows, args_pa, entry_pa):
    request, read, breakpoint_at, resume = vm.debug_session(connection)
    breakpoint_at(entry_pa, "Z")
    registers = resume()
    check(registers[32] == entry_pa and registers[0] == args_pa, "bad XNU handoff")
    breakpoint_at(entry_pa, "z")
    targets = {symbols[key]: key for key in (*GUARDS, *START, READ, MEDIA)}
    for address in targets:
        breakpoint_at(address, "Z")

    def number(key, width=4):
        return int.from_bytes(read(symbols[key], width), "little")

    trace, devices, media = [], {}, {}
    with disk.open("rb") as source:
        for _ in range(12):
            registers = resume()
            pc = registers[32]
            check(pc in targets, f"unexpected stop at {pc:#x}")
            event = targets[pc]
            trace.append(event)
            check(event not in GUARDS, f"storage fixture reached {event} before both media")
            breakpoint_at(pc, "z")
            if event == READ:
                address = number("_native_virtio_mmio_physical", 8)
                index = (address - 0x0a000000) // 0x200
                check(index in (0, 1) and address == 0x0a000000 + index * 0x200, "unexpected MMIO slot")
                window = windows[index]
                name = window["name"]
                sectors = number("_native_virtio_sectors", 8)
                check(name not in devices and sectors * 512 == window["size"], "unexpected VirtIO capacity")
                digest = read(symbols["_native_virtio_first_sector_sha256"], 32)
                check(digest == hashlib.sha256(read_sample(source, window, 0, 512)).digest(),
                      "native first sector mismatch")
                devices[name] = {"mmio": hex(address), "sectors": sectors, "sector_sha256": digest.hex()}
            elif event == MEDIA:
                item = parse_media(read(registers[0], ROW_SIZE), windows, source)
                name = item["name"]
                check(name in devices and name not in media, "unmatched or duplicate publication")
                media[name] = {**item, **devices[name]}
                if len(media) == 2:
                    break
            if event in (READ, MEDIA):
                check(request("s").startswith(("T05", "S05")), "cannot step past storage checkpoint")
                breakpoint_at(pc, "Z")

    check(set(devices) == set(media) == set(OFFSETS), "incomplete volume publication")
    check(len({item["bsd_name"] for item in media.values()}) == 2, "shared BSD name")
    ids = {value for item in media.values() for value in item["registry_ids"].values()}
    check(len(ids) == 8, "shared registry objects")
    reads, failures = number("_native_virtio_read_requests"), number("_native_virtio_read_failures")
    check(reads >= 6 and failures == 0, "unexpected native read counters")
    check(number("_armcpu_gic_ready") == 1, "GIC did not start")
    check(all(event in trace for event in START), "missing kernel initialization checkpoint")
    return {"stop": "two read-only whole media", "checkpoints": trace, "gic_ready": True,
            "native_read_count": reads, "native_read_failures": failures,
            "media": media, "xnu_virtio_publication_verified": True}


def run(args, temp):
    sys.path.insert(0, str(args.unixnu / "scripts/qemu-entry"))
    sys.path.insert(0, str(args.unixnu / "kits/XnuPrelink"))
    expected = json.loads(vm.BASELINE.read_text())
    layout = expected["shngroot_v1"]
    windows = layout["windows"]
    root = args.closure_dir.resolve()
    disk = root / "stage3-20H392/userdata-root.img"
    check(disk.is_file() and disk.stat().st_size == layout["image_bytes"] and
          sha(disk) == layout["image_sha256"], "unexpected SHNGROOT")
    trust = vm.checked_bytes(root / "ValidTrustCaches-supplied.bin", expected["original_three_module_bundle"]["sha256"])
    build = json.loads((args.build / "build.json").read_text())
    dest = args.build / args.target
    target = build[args.target]
    kernel = vm.checked_bytes(dest / "kernel.stripped.macho", target["kernel_sha256"])
    plan = json.loads(vm.checked_bytes(dest / "kernel.json", target["plan_sha256"]))
    link_map = dest / "kernel-link.map"
    check(sha(link_map) == target["map_sha256"], "wrong link map")
    check(plan["candidate_sha256"] == target["candidate_sha256"] == sha(dest / "kernel.macho"),
          "wrong prelinked kernel")
    command = vm.qemu_options(args.qemu, disk, windows)
    storage = args.target == "storage"
    tree = vm.make_tree(args, temp, command, None if storage else windows[0]["volume_uuid"])
    if storage:
        data = vm.checked_bytes(args.baseline / "rootfs.hfs", expected["wave2_transport"]["readback_sha256"]["root.img"])
        symbols = vm.load_symbols(link_map, (*GUARDS, *START, READ, MEDIA, *STATE))
        observer = observe_media
    else:
        data = vm.checked_bytes(root / "owner-data-20H392-32.cdr",
                                expected["owner_data_readback"]["owner-data-20H392-32"]["sha256"])
        symbols = vm.load_symbols(link_map, (*vm.CHECKPOINTS, vm.GET_PROPERTY, "_StartIOKitMatching", READ))
        observer = vm.observe
        subprocess.run([*vm.PYTHON, args.wave2 / "scripts/check-stage3-closure.py",
                        "--kernel", dest / "kernel.macho", "--adt", temp / "secured.adt",
                        "--target-wave", "2", "--strict"], check=True)

    physical, args_pa, entry = vm.stage_memory(temp, kernel, tree, data, trust, storage_test=storage)
    vm.compile_probe(args.unixnu, temp, args_pa, entry, storage_test=storage)
    if storage:
        command += ["-qmp", f"unix:{temp}/stats.sock,server=on,wait=off"]
    result = vm.run_vm(command, temp, symbols, plan, disk, windows, physical, args_pa, entry,
                       observer=observer, paused_check=block_stats if storage else None)
    return {"target": args.target, "kernel_sha256": target["kernel_sha256"],
            "prelink_sha256": target["candidate_sha256"], "component_count": len(plan["components"]),
            "virtio_archive_sha256": build["transport_archive_sha256"], "shngroot_sha256": layout["image_sha256"],
            "emulator": subprocess.check_output([args.qemu, "--version"], text=True).splitlines()[0],
            **result, "xnu_root_mount_verified": False, "native_launchd_pid1_verified": False,
            "device_booted": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--target", required=True, choices=("storage", "wave2"))
    for flag in ("unixnu", "wave2", "closure-dir", "baseline", "build", "report"):
        parser.add_argument("--" + flag, required=True, type=Path)
    args = parser.parse_args()
    try:
        check(not args.report.exists() and not args.report.is_symlink(), "report already exists")
        with tempfile.TemporaryDirectory(prefix="sagit-storage-", dir="/tmp") as directory:
            report = run(args, Path(directory))
        with args.report.open("x") as stream:
            json.dump(report, stream, indent=2)
            stream.write("\n")
        print(report["stop"], report.get("panic", ""))
    except (KeyError, ValueError, OSError, subprocess.SubprocessError, struct.error) as error:
        parser.exit(2, f"{parser.prog}: {error}\n")
    return 0 if args.target == "storage" else 3


if __name__ == "__main__":
    raise SystemExit(main())
