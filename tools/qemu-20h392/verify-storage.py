#!/usr/bin/env python3
"""Observe native whole-media publication, or the independent full Wave 2 stop."""

import argparse
from functools import partial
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

import event_check
import file_targets
import ram_init
import code_pages
import dyld_check
import touch_trace
import view_check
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
FILE = "_sagit_vm_file_checkpoint"
FILE_ROW = struct.Struct("<27Q32s112s")
# Expected transaction and active volume object in the pinned SHNGROOT.
ACTIVE = {"OS": (257, 21386), "SystemOS": (24, 649990)}


def parse_file(row, windows, expected, observed):
    media, size, volume, xid, reads, byte_count, status, inode, stream, logical, stored, kind, n_extents, \
        raw_units, hashed, *tail = FILE_ROW.unpack(row)
    window, = [item for item in windows if item["size"] == size]
    name = window["name"]
    path = tail[-1].split(b"\0", 1)[0].decode("ascii")
    check(status == 0, f"file probe failed on {name} {path} at stage {status}, {hashed} bytes hashed")
    check((xid, volume) == ACTIVE[name], f"wrong active volume for {path}")
    check(path in expected[name], f"unexpected file {path}")
    digest = tail[-2].hex()
    check(logical == hashed and (hashed, digest) == expected[name][path], f"file digest/size mismatch: {path}")
    check(inode and stream and 0 < n_extents <= 4 and kind in (0, 4, 14), f"bad file metadata for {path}")
    check((kind or logical == stored) and stored and raw_units <= (logical + 65535) // 65536,
          f"inconsistent fork for {path}")
    extents, offset = [], 0
    for i in range(n_extents):
        start, length, block = tail[i * 3:i * 3 + 3]
        check(start == offset and length and not length % 4096 and block and
              OFFSETS[name][0] + block * 4096 + length <= size, f"bad file extent for {path}")
        extents.append({"block": block, "length": length})
        offset += length
    check(offset == (stored + 4095) // 4096 * 4096, f"short fork for {path}")
    state = observed.setdefault(name, {"xid": xid, "volume_block": volume, "media_id": media,
                                      "reads": 0, "read_bytes": 0, "files": {}})
    check(media == state["media_id"] and path not in state["files"], f"duplicate or moved file {path}")
    check(reads > state["reads"] and byte_count >= state["read_bytes"] + offset, f"missing I/O for {path}")
    state["reads"], state["read_bytes"] = reads, byte_count
    state["files"][path] = {"inode": hex(inode), "stream": hex(stream), "bytes": hashed, "sha256": digest,
                           "compression": kind, "raw_units": raw_units, "stored_bytes": stored, "extents": extents}
    print(f"{name} {len(state['files'])}/{len(expected[name])} {path} {digest[:12]}", flush=True)


def check_file_io(result):
    operations = 0
    for name, item in result["media"].items():
        stats = result["backend"][name]
        probe = item["apfs"]
        # Each device also reads sector zero, the NXSB and the selected APSB.
        check(stats["rd_bytes"] == probe["read_bytes"] + 8704, f"backend byte mismatch on {name}")
        check(stats["rd_operations"] == probe["reads"] + 3, f"backend request mismatch on {name}")
        operations += stats["rd_operations"]
    check(result["native_read_count"] == operations, "native read count differs from QEMU")
    result["xnu_apfs_file_readback_verified"] = True


def read_sample(stream, window, offset, length):
    check(0 <= offset <= window["size"] - length, "sample outside volume")
    stream.seek(window["offset"] + offset)
    data = stream.read(length)
    check(len(data) == length, "short host sample")
    return data


def parse_media(row, windows, stream, *, files=False):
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
        name = window["name"]
        expected_offset = OFFSETS[name][index]
        if files and index:
            expected_offset = OFFSETS[name][0] + 4096 * ACTIVE[name][1]
        check((offset, count, status) == (expected_offset, 4096, 0), "IOMedia read failed")
        block = read_sample(stream, window, offset, count)
        if files:
            check(struct.unpack_from("<Q", block, 16)[0] == ACTIVE[name][0], "wrong APFS transaction")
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


def observe_media(connection, symbols, plan, disk, windows, args_pa, entry_pa, *, expected=None, touch=None):
    request, read, breakpoint_at, resume = vm.debug_session(connection)
    breakpoint_at(entry_pa, "Z")
    registers = resume()
    check(registers[32] == entry_pa and registers[0] == args_pa, "bad XNU handoff")
    breakpoint_at(entry_pa, "z")
    targets = {symbols[key]: key for key in (*GUARDS, *START, READ, MEDIA)}
    if expected:
        targets[symbols[FILE]] = FILE
        connection.settimeout(120)
    if touch:
        targets[symbols[event_check.CHECKPOINT]] = event_check.CHECKPOINT
    for address in targets:
        breakpoint_at(address, "Z")

    def number(key, width=4):
        return int.from_bytes(read(symbols[key], width), "little")

    trace, devices, media, observed = [], {}, {}, {}
    file_count = sum(len(files) for files in expected.values()) if expected else 0
    with disk.open("rb") as source:
        event_count = len(touch.contacts) + 1 if touch else 0
        for _ in range(12 + file_count + event_count):
            registers = resume()
            pc = registers[32]
            check(pc in targets, f"unexpected stop at {pc:#x}")
            event = targets[pc]
            trace.append(event)
            if event == "_panic":
                reason = read(registers[0], 192).split(b"\0", 1)[0].decode("ascii", "replace")
                if reason.startswith("%s at pc "):
                    label, fault, lr = struct.unpack("<3Q", read(registers[31], 24))
                    message = read(label, 96).split(b"\0", 1)[0].decode("ascii", "replace")
                    reason = f"{message}, PC {fault:#x}, LR {lr:#x}"
                elif reason.startswith("%s for %llu nanoseconds"):
                    label, duration, _, _, timeout = struct.unpack("<5Q", read(registers[31], 40))
                    message = read(label, 64).split(b"\0", 1)[0].decode("ascii", "replace")
                    reason = f"{message} for {duration} ns, limit {timeout} ns"
                raise ValueError(f"storage panic at {registers[30] - 4:#x} after "
                                 f"{number('_native_virtio_read_requests')} reads: {reason}")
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
            elif event == FILE:
                parse_file(read(registers[0], FILE_ROW.size), windows, expected, observed)
            elif event == event_check.CHECKPOINT:
                touch.observe(read, registers)
            elif event == MEDIA:
                item = parse_media(read(registers[0], ROW_SIZE), windows, source, files=bool(expected))
                name = item["name"]
                check(name in devices and name not in media, "unmatched or duplicate publication")
                if expected:
                    probe = observed[name]
                    check(probe["media_id"] == item["registry_ids"]["IOMedia"], "file probe on wrong media")
                    check(probe["files"].keys() == expected[name].keys(), f"missing files on {name}")
                    item["apfs"] = probe
                media[name] = {**item, **devices[name]}
            if len(media) == 2 and (not touch or touch.finished):
                break
            if event in (READ, MEDIA, FILE, event_check.CHECKPOINT):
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
    stop = f"{file_count} APFS files on two read-only whole media" if expected else "two read-only whole media"
    extra = {"touch_events": touch.report()} if touch else {}
    return {"stop": stop, "checkpoints": trace, "gic_ready": True, **extra,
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
    dev_init = args.target == "dev-init"
    storage = args.target == "storage"
    files = storage and "file_manifest_sha256" in target
    events = storage and "event_archive_sha256" in target
    replay = events and "touch_trace_sha256" in target
    check(bool(args.touch_trace) == replay, "provide --touch-trace only for a trace replay build")
    if replay:
        check(sha(args.touch_trace) == target["touch_trace_sha256"], "input trace mismatch")
    if files or events or dev_init:
        # Charge virtual time for guest instructions, independent of host
        # scheduling and external disk latency during the multi-GiB scan.
        command += ["-icount", "shift=0,align=off,sleep=on"]
    direct = storage or dev_init
    prestage = None
    tree = vm.make_tree(args, temp, command, None if direct else windows[0]["volume_uuid"])
    if dev_init:
        view = "view_manifest_sha256" in target
        mapped = target.get("mapped_files", False)
        pages = target.get("code_pages", False)
        dyld = target.get("dyld_closure", False)
        root_sha = ram_init.root_digest(view, mapped, pages, dyld)
        check(len(plan["components"]) == 5 and target["root_sha256"] == root_sha,
              "wrong development kernel or root")
        data = vm.checked_bytes(dest / "rootfs.hfs", root_sha)
        extra = view_check.EXTRA if view else ()
        if mapped:
            extra += view_check.MAPPING_SYMBOLS
        if dyld:
            extra += ("_pread",)
        symbols = vm.load_symbols(link_map, ram_init.SYMBOLS + extra)
        observer = ram_init.observe
        if view:
            check(target["view_manifest_sha256"] == file_targets.FILES_SHA256, "wrong file view targets")
            checks = code_pages.CodePages(root) if pages else None
            closure = dyld_check.DyldCheck(root) if dyld else None
            observer = partial(observer, view=view_check.ViewCheck(file_targets.targets(root), mapped, checks, closure))
    elif storage:
        data = vm.checked_bytes(args.baseline / "rootfs.hfs", expected["wave2_transport"]["readback_sha256"]["root.img"])
        extra = [FILE] if files else []
        if events:
            archive = args.build / "driver-tree/build/events/libSagitIOHID.a"
            check(sha(archive) == target["event_archive_sha256"], "wrong event archive")
            extra.append(event_check.CHECKPOINT)
        symbols = vm.load_symbols(link_map, (*GUARDS, *START, READ, MEDIA, *STATE, *extra))
        if files:
            check(target["file_manifest_sha256"] == file_targets.FILES_SHA256, "wrong file manifest")
        trace = touch_trace.read_trace(args.touch_trace) if replay else None
        touch = event_check.EventCheck(trace, target.get("event_queue_capacity")) if events else None
        observer = partial(observe_media, expected=file_targets.targets(root) if files else None, touch=touch)
    else:
        data = vm.checked_bytes(root / "owner-data-20H392-32.cdr",
                                expected["owner_data_readback"]["owner-data-20H392-32"]["sha256"])
        symbols = vm.load_symbols(link_map, (*vm.CHECKPOINTS, vm.GET_PROPERTY, "_StartIOKitMatching", READ))
        owner_checkpoints, owner_data = vm.owner_root_symbols(link_map)
        if owner_checkpoints:
            symbols.update(owner_checkpoints)
        observer = vm.wave2_observer(tree, trust, owner_root_symbols=owner_data)
        subprocess.run([*vm.PYTHON, args.wave2 / "scripts/check-stage3-closure.py",
                        "--kernel", dest / "kernel.macho", "--adt", temp / "secured.adt",
                        "--target-wave", "2", "--strict"], check=True)
        if args.prestage:
            prestage = vm.prepare_prestage(args.unixnu, temp, kernel, tree, data, trust)
            observer = vm.wave2_observer(tree, trust, prestage, timeout=prestage["timeout"],
                                         owner_root_symbols=owner_data)

    if prestage is not None:
        physical = prestage["physical"]
        args_pa = prestage["args_pa"]
        entry = prestage["entry_pa"]
        command += [
            "-device",
            f"loader,file={temp}/prestage-manifest.bin,addr={prestage['manifest_pa']:#x},force-raw=on",
        ]
    else:
        physical, args_pa, entry = vm.stage_memory(
            temp, kernel, tree, data, trust, storage_test=storage, dev_init=dev_init)
        vm.compile_probe(args.unixnu, temp, args_pa, entry, storage_test=direct)
    if direct:
        command += ["-qmp", f"unix:{temp}/stats.sock,server=on,wait=off"]
    result = vm.run_vm(command, temp, symbols, plan, disk, windows, physical, args_pa, entry,
                       observer=observer, paused_check=block_stats if direct else None)
    if prestage is not None:
        check(any("PRESTAGE: accepted manifest" in line for line in result["serial"]),
              "pre-stage did not accept the signed manifest")
        result["prestage"] = prestage["report"]
    if "owner_root" in result:
        result["owner_root_authorized"] = vm.owner_root_verdict(result["owner_root"])
    if build.get("owner_root"):
        result["owner_root_build"] = build["owner_root"]
    if dev_init:
        result["pan_native_sha256"] = target["pan_native_sha256"]
        if view:
            result["view_manifest_sha256"] = target["view_manifest_sha256"]
        check(result["native_read_count"] == sum(s["rd_operations"] for s in result["backend"].values()),
              "development root VirtIO counters disagree")
    if files:
        check_file_io(result)
        result["file_manifest_sha256"] = file_targets.FILES_SHA256
    if events:
        result["event_archive_sha256"] = target["event_archive_sha256"]
    if replay:
        result["touch_trace_sha256"] = target["touch_trace_sha256"]
    result.setdefault("xnu_root_mount_verified", False)
    return {"target": args.target, "kernel_sha256": target["kernel_sha256"],
            "prelink_sha256": target["candidate_sha256"], "component_count": len(plan["components"]),
            "virtio_archive_sha256": build["transport_archive_sha256"], "shngroot_sha256": layout["image_sha256"],
            "emulator": subprocess.check_output([args.qemu, "--version"], text=True).splitlines()[0],
            **result, "native_launchd_pid1_verified": False,
            "device_booted": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--target", required=True, choices=("storage", "wave2", "dev-init"))
    parser.add_argument("--prestage", action="store_true",
                        help="verify and publish an owner-signed boot manifest before Wave 2 XNU")
    parser.add_argument("--touch-trace", type=Path, help="original F12 log for the replay build")
    for flag in ("unixnu", "wave2", "closure-dir", "baseline", "build", "report"):
        parser.add_argument("--" + flag, required=True, type=Path)
    args = parser.parse_args()
    try:
        check(not args.prestage or args.target == "wave2",
              "--prestage requires --target wave2")
        check(not args.report.exists() and not args.report.is_symlink(), "report already exists")
        with tempfile.TemporaryDirectory(prefix="sagit-storage-", dir="/tmp") as directory:
            report = run(args, Path(directory))
        with args.report.open("x") as stream:
            json.dump(report, stream, indent=2)
            stream.write("\n")
        print(report["stop"], report.get("panic", ""))
    except (KeyError, ValueError, OSError, RuntimeError,
            subprocess.SubprocessError, struct.error) as error:
        parser.exit(2, f"{parser.prog}: {error}\n")
    return 3 if args.target == "wave2" else 0


if __name__ == "__main__":
    raise SystemExit(main())
