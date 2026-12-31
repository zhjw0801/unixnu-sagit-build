#!/usr/bin/env python3
"""Boot the pinned Wave 2 XNU in QEMU TCG and observe its first native stop.

Exit 3 records a real kernel stop after guest readback. Exit 2 means the
fixture failed. A stop at load_init_program alone cannot prove PID 1 ran.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import socket
import struct
import subprocess
import sys
import tempfile
import time


HERE = Path(__file__).resolve().parent
BASELINE = HERE.parents[1] / "reports/m7-20h392-offline-closure.json"
PYTHON = [sys.executable, "-B"]
MACHINE = "virt,gic-version=3,secure=off,virtualization=off,highmem=off"
CPU = "cortex-a710,cntfrq=62500000"
WINDOW = 1 << 30
BLOCK = 4096
SAMPLES_PA = 0x42000000
GET_PROPERTY = "__ZNK15IORegistryEntry11getPropertyEPKc"
CHECKPOINTS = (
    "_arm_init", "_kernel_bootstrap", "_mac_policy_initmach",
    "_IOGetBootManifestHash", "_trust_cache_runtime_init", "_load_static_trust_cache",
    "_IOKitBSDInit", "_vfs_mountroot", "_load_init_program",
    "_panic", "_panic_with_options", "_DebuggerTrapWithState",
)


def check(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def checked_bytes(path, expected):
    data = path.read_bytes()
    check(hashlib.sha256(data).hexdigest() == expected, f"unexpected digest of {path.name}")
    return data


def qemu_options(qemu, disk, windows):
    args = [qemu, "-nodefaults", "-no-user-config", "-nic", "none", "-display", "none",
            "-monitor", "none", "-no-reboot", "-cpu", CPU, "-accel", "tcg",
            "-m", "2048M", "-smp", "1", "-global", "virtio-mmio.force-legacy=false"]
    for index, window in enumerate(windows):
        name = window["name"]
        drive = {
            "driver": "raw", "node-name": name, "read-only": True,
            "offset": window["offset"], "size": window["size"],
            "file": {"driver": "file", "filename": str(disk), "read-only": True},
        }
        args += ["-blockdev", json.dumps(drive), "-device",
                 f"virtio-blk-device,drive={name},bus=virtio-mmio-bus.{index}"]
    return args


def make_tree(args, temp, command, volume_uuid):
    fdt = temp / "virt.dtb"
    subprocess.run(command + ["-machine", f"{MACHINE},dumpdtb={fdt}"], timeout=15, check=True)
    dt = temp / "virt.adt"
    root = ["--data-ramdisk", "--root-match-volume-uuid", volume_uuid] if volume_uuid else ["--ramdisk"]
    subprocess.run([
        *PYTHON, args.unixnu / "scripts/qemu-entry/make-dt.py", "--output", dt,
        "--armvirt", "--armcpu", "--qemu-vmm-present", "--dram-size", "0x80000000",
        "--owned-memory-size", str(WINDOW), "--virtio-mmio-fdt", fdt,
        "--osenvironment", "main", "--crypto-hash-method", "sha2-384", "--amfi-platform-only",
        "--nvram-proxy", "--trust-cache", *root,
    ], check=True)
    patch = args.wave2 / "scripts/patch-sagit-adt-security.py"
    secured = temp / "secured.adt"
    subprocess.run([*PYTHON, patch, dt, "-o", secured, "--random-nonce"], check=True)
    helper = runpy.run_path(str(patch))
    tree = helper["parse_adt"](secured.read_bytes())
    check(helper["check_security_state"](tree)["ok"], "invalid Wave 2 ADT")
    return tree


def stage_memory(temp, kernel, tree, data, trust, *, storage_test=False, dev_init=False):
    import native_prelink

    image = native_prelink.macho(kernel)
    segments = [s for s in image["segments"] if s["size"]]
    thread, = [offset for command, offset, _ in image["commands"] if command == 5]
    entry, = struct.unpack_from("<Q", kernel, thread + 272)
    base = min(s["va"] for s in segments)
    end = max(s["va"] + s["size"] for s in segments)
    # Maintain DarwinBoot's 2 MiB congruence. Leave the probe and samples below the
    # kernel allocation and include sagit's 0xb0000000 ramoops in emulated DRAM.
    physical = 0x44000000 + (base & 0x1fffff)
    check(base <= entry < end and end - base < WINDOW, "invalid XNU image range")

    def align(value, alignment=16384):
        return (value + alignment - 1) & -alignment

    args_pa = align(physical + end - base)
    tree_pa = args_pa + BLOCK
    data_pa = align(tree_pa + len(tree.to_bytes()), BLOCK)
    trust_pa = data_pa + len(data)
    top = align(trust_pa + len(trust))
    check(top <= physical + WINDOW, "boot inputs exceed the guest allocation")
    chosen, = tree.find_children("chosen")
    memory, = chosen.find_children("memory-map")
    for label, address, size in (("RAMDisk", data_pa, len(data)), ("TrustCache", trust_pa, len(trust))):
        prop, = memory.find_props(label)
        check(prop.data == bytes(16), f"bad {label} placeholder")
        memory.set_prop(label, struct.pack("<QQ", address, size))
    adt = tree.to_bytes()
    args = bytearray(0x480)
    struct.pack_into("<HH4xQQQQ", args, 0, 2, 2, base, physical, WINDOW, top)
    struct.pack_into("<QI", args, 0x60, base + tree_pa - physical, len(adt))
    struct.pack_into("<Q", args, 0x478, WINDOW)
    command = b"-v -enable_kprintf_spam debug=0x14e serial=3"
    if dev_init:
        command += b" rd=md0"
    elif storage_test:
        # Wait for an absent BSD name so publication order cannot select a test disk.
        command += b" rd=vmprobe"
    args[0x6c:0x6c + len(command)] = command

    with (temp / "memory.bin").open("xb") as out:
        out.truncate(top - physical)
        for segment in segments:
            offset, length = segment["fileoff"], segment["filesize"]
            check(offset + length <= len(kernel) and length <= segment["size"], "invalid segment")
            out.seek(segment["va"] - base)
            out.write(kernel[offset:offset + length])
        for address, blob in ((args_pa, args), (tree_pa, adt), (data_pa, data), (trust_pa, trust)):
            out.seek(address - physical)
            out.write(blob)
    return physical, args_pa, physical + entry - base


def compile_probe(unixnu, temp, args_pa, entry_pa, *, storage_test=False):
    entry = unixnu / "scripts/qemu-entry"
    cc = ["clang", "-target", "aarch64-none-elf", "-c"]
    subprocess.run([*cc, entry / "entry.S", "-o", temp / "entry.o",
                    f"-DBOOT_ARGS_PA={args_pa:#x}", f"-DKERNEL_ENTRY_PA={entry_pa:#x}"], check=True)
    if storage_test:
        # Leave both VirtIO devices untouched for the XNU driver.
        subprocess.run(["ld.lld", "-T", entry / "link.ld", temp / "entry.o",
                        "-o", temp / "probe.elf"], check=True)
        return
    subprocess.run([*cc, "-ffreestanding", "-fno-builtin", "-mgeneral-regs-only",
                    "-fno-stack-protector", "-O2", "-Wall", "-Wextra", "-Werror",
                    HERE / "volume-probe.c", "-o", temp / "block.o"], check=True)
    subprocess.run([*cc, HERE / "volume-entry.S", "-o", temp / "guest.o"], check=True)
    subprocess.run(["ld.lld", "-T", entry / "link.ld", "-e", "volume_entry",
                    temp / "guest.o", temp / "block.o", temp / "entry.o",
                    "-o", temp / "probe.elf"], check=True)


def verify_samples(read, disk, windows):
    observations = []
    with disk.open("rb") as stream:
        for index, window in enumerate(windows):
            base = SAMPLES_PA + index * 5 * BLOCK
            sectors, *lbas = struct.unpack("<5Q", read(base, 40))
            check(sectors * 512 == window["size"], "guest capacity mismatch")
            check(lbas == [0, 34 if index == 0 else 8, (sectors // 2) & ~7, sectors - 8],
                  "guest sampled unexpected sectors")
            samples = []
            for n, lba in enumerate(lbas, 1):
                data = read(base + n * BLOCK, BLOCK)
                stream.seek(window["offset"] + lba * 512)
                check(data == stream.read(BLOCK), f"readback mismatch for {window['name']} LBA {lba}")
                if lba == (34 if index == 0 else 0):
                    check(data[32:36] == b"NXSB", "APFS container signature missing")
                samples.append({"lba": lba, "sha256": hashlib.sha256(data).hexdigest()})
            observations.append({"name": window["name"], "sectors": sectors, "samples": samples})
    return observations


def load_symbols(path, required=(*CHECKPOINTS, GET_PROPERTY)):
    symbols = {}
    for line in path.read_text(errors="replace").splitlines():
        match = re.match(r"^(0x\w+)\s+(0x\w+)\s+\[\s*\d+\]\s+(\S+)$", line)
        if match and match[3] in required:
            symbols[match[3]] = int(match[1], 16)
    check(set(symbols) == set(required), f"missing link symbols: {set(required) - symbols.keys()}")
    return {key: symbols[key] for key in required}


def debug_session(connection):
    from gdb_packets import Packets

    request = Packets(connection).request
    request("?")

    def read(address, count):
        chunks = []
        for offset in range(0, count, 1024):
            length = min(1024, count - offset)
            reply = request(f"m{address + offset:x},{length:x}")
            check(len(reply) == length * 2, f"guest read failed at {address + offset:#x}")
            chunks.append(bytes.fromhex(reply))
        return b"".join(chunks)

    def breakpoint_at(pc, action):
        check(request(f"{action}1,{pc:x},4") == "OK", f"breakpoint failed at {pc:#x}")

    def resume():
        try:
            status = request("c")
        except TimeoutError:
            request(None)
            pc, = struct.unpack_from("<Q", bytes.fromhex(request("g")), 32 * 8)
            raise ValueError(f"guest timed out at PC {pc:#x}") from None
        check(status.startswith(("T05", "S05")), f"guest stopped with {status}")
        return struct.unpack_from("<33Q", bytes.fromhex(request("g")))

    return request, read, breakpoint_at, resume


def observe(connection, symbols, plan, disk, windows, args_pa, entry_pa):
    request, read, breakpoint_at, resume = debug_session(connection)
    breakpoint_at(entry_pa, "Z")
    registers = resume()
    check(registers[32] == entry_pa and registers[0] == args_pa, "unexpected XNU entry")
    samples = verify_samples(read, disk, windows)
    breakpoint_at(entry_pa, "z")
    print("Verified eight guest DMA samples at XNU entry", flush=True)
    stops = {address: name for name, address in symbols.items() if name != GET_PROPERTY}
    getter = symbols[GET_PROPERTY]
    for pc in stops:
        breakpoint_at(pc, "Z")
    trace = []
    result = {"physical_entry": hex(entry_pa), "boot_args_pa": hex(args_pa),
              "samples": samples, "checkpoints": trace}
    # Observe reads after security initialization starts. At the first lookup
    # of the manifest hash, record only the presence of a returned object.
    for _ in range(512):
        registers = resume()
        pc, lr = registers[32], registers[30]
        if pc == getter:
            breakpoint_at(getter, "z")
            if read(registers[1], 19) == b"boot-manifest-hash\0":
                breakpoint_at(lr, "Z")
                returned = resume()
                check(returned[32] == lr, "property read did not return normally")
                breakpoint_at(lr, "z")
                result["manifest_lookup"] = {
                    "key": "boot-manifest-hash", "return_address": hex(lr),
                    "object_found": bool(returned[0]),
                }
            else:
                check(request("s").startswith(("T05", "S05")), "observer single step failed")
                breakpoint_at(getter, "Z")
            continue
        check(pc in stops, f"unrecognized stop at {pc:#x}")
        name = stops.pop(pc)
        trace.append({"name": name, "pc": hex(pc), "lr": hex(lr)})
        breakpoint_at(pc, "z")
        if name == "_mac_policy_initmach":
            breakpoint_at(getter, "Z")
        if name in ("_panic", "_panic_with_options", "_DebuggerTrapWithState", "_load_init_program"):
            result["stop"] = name
            if name == "_panic":
                fmt = read(registers[0], 128).split(b"\0", 1)[0].decode("ascii", "replace")
                owners = [extent["module"] for extent in plan["extents"]
                          if extent["segment"] == "__TEXT_EXEC" and
                          extent["va"] <= lr - 4 < extent["va"] + extent["size"]]
                result["panic"] = {"format": fmt, "caller": hex(lr - 4),
                                   "return_address": hex(lr), "prelink_modules": owners}
                # Darwin arm64 variadic arguments start on the stack.
                if fmt == "failed to get previous stage manifest hash: %d":
                    result["panic"]["errno"], = struct.unpack("<i", read(registers[31], 4))
            result["unreached_checkpoints"] = list(stops.values())
            return result
    raise ValueError("no terminal checkpoint")


def run_vm(command, temp, symbols, plan, disk, windows, physical, args_pa, entry_pa, *,
           observer=observe, paused_check=None):
    path = temp / "observe.sock"
    serial = temp / "uart.log"
    cmd = command + [
        "-machine", MACHINE, "-kernel", temp / "probe.elf",
        "-device", f"loader,file={temp}/memory.bin,addr={physical:#x},force-raw=on",
        "-serial", f"file:{serial}", "-S", "-gdb", f"unix:{path},server=on,wait=off",
    ]
    with subprocess.Popen(cmd) as process:
        try:
            with socket.socket(socket.AF_UNIX) as connection:
                connection.settimeout(12)
                for _ in range(500):
                    check(process.poll() is None, "QEMU exited before debugger connection")
                    try:
                        connection.connect(str(path))
                        break
                    except (FileNotFoundError, ConnectionRefusedError):
                        time.sleep(0.01)
                else:
                    raise ValueError("QEMU debug socket did not become ready")
                result = observer(connection, symbols, plan, disk, windows, args_pa, entry_pa)
                if paused_check:
                    result["backend"] = paused_check(temp / "stats.sock")
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
    result["serial"] = serial.read_text().splitlines()
    check("ENTRY-PROBE: CNTFRQ=0x0000000003b9aca0" in result["serial"], "guest timebase mismatch")
    return result


def run(args, temp):
    sys.path.insert(0, str(args.unixnu / "scripts/qemu-entry"))
    sys.path.insert(0, str(args.unixnu / "kits/XnuPrelink"))
    baseline = json.loads(BASELINE.read_text())
    expected = baseline["wave2_transport"]
    closure = args.closure_dir.resolve()
    disk = closure / "stage3-20H392/userdata-root.img"
    layout = baseline["shngroot_v1"]
    check(disk.is_file() and disk.stat().st_size == layout["image_bytes"], "wrong SHNGROOT file")
    check(sha(disk) == layout["image_sha256"], "unexpected SHNGROOT digest")
    windows = layout["windows"]
    static = closure / "wave2-static"
    plan = json.loads((static / "kernel.json").read_text())
    check(plan["candidate_sha256"] == expected["prelink_sha256"] == sha(static / "kernel.macho"),
          "wrong Wave 2 prelink")
    symbols = load_symbols(static / "kernel-link.map")
    kernel = checked_bytes(closure / "wave2-20H392/kernel.stripped.macho",
                           expected["readback_sha256"]["kernel.macho"])
    data = checked_bytes(closure / "owner-data-20H392-32.cdr",
                         baseline["owner_data_readback"]["owner-data-20H392-32"]["sha256"])
    trust = checked_bytes(closure / "ValidTrustCaches-supplied.bin",
                          expected["readback_sha256"]["kernel.macho.trustcache"])
    command = qemu_options(args.qemu, disk, windows)
    tree = make_tree(args, temp, command, windows[0]["volume_uuid"])
    physical, args_pa, entry_pa = stage_memory(temp, kernel, tree, data, trust)
    compile_probe(args.unixnu, temp, args_pa, entry_pa)
    result = run_vm(command, temp, symbols, plan, disk, windows, physical, args_pa, entry_pa)
    return {
        "scope": "20H392, pre-XNU VirtIO sample reads and direct TCG Mach-O entry",
        "emulator": subprocess.check_output([args.qemu, "--version"], text=True).splitlines()[0],
        "machine": MACHINE, "cpu": CPU, "ram_bytes": 2 << 30, "owned_bytes": WINDOW,
        "shngroot_sha256": layout["image_sha256"], "kernel_sha256": hashlib.sha256(kernel).hexdigest(),
        "trust_sha256": hashlib.sha256(trust).hexdigest(), "data_seed_sha256": hashlib.sha256(data).hexdigest(),
        **result, "xnu_virtio_publication_verified": False, "xnu_root_mount_verified": False,
        "native_launchd_pid1_verified": False,
        "device_booted": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--unixnu", type=Path, required=True)
    parser.add_argument("--wave2", type=Path, required=True)
    parser.add_argument("--closure-dir", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    try:
        check(not os.path.lexists(args.report), "report already exists")
        with tempfile.TemporaryDirectory(prefix="sagit-vm-", dir="/tmp") as directory:
            result = run(args, Path(directory))
        with args.report.open("x") as stream:
            json.dump(result, stream, indent=2)
            stream.write("\n")
        print("XNU stopped at", result["stop"], result.get("panic", {}))
    except (KeyError, ValueError, OSError, subprocess.SubprocessError, struct.error) as error:
        parser.exit(2, f"{parser.prog}: {error}\n")
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
