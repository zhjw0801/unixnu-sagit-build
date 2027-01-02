#!/usr/bin/env python3
"""Boot the pinned Wave 2 XNU in QEMU TCG and observe its first native stop.

Exit 3 records a real kernel stop after guest readback. Exit 2 means the
fixture failed. A stop at load_init_program alone cannot prove PID 1 ran.
"""

import argparse
import functools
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

import boot_manifest


HERE = Path(__file__).resolve().parent
BASELINE = HERE.parents[1] / "reports/m7-20h392-offline-closure.json"
PYTHON = [sys.executable, "-B"]
MACHINE = "virt,gic-version=3,secure=off,virtualization=off,highmem=off"
CPU = "cortex-a710,cntfrq=62500000"
WINDOW = 1 << 30
BLOCK = 4096
SAMPLES_PA = 0x42000000
MANIFEST_PA = 0x43000000
GET_PROPERTY = "__ZNK15IORegistryEntry11getPropertyEPKc"
CHECKPOINTS = (
    "_arm_init", "_kernel_bootstrap", "_mac_policy_initmach",
    "_IOGetBootManifestHash", "_trust_cache_runtime_init", "_load_static_trust_cache",
    "_SecureDTInit", "_img4_interface_register", "_IOKitBSDInit",
    "_vfs_mountroot", "_load_init_program",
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


def compile_prestage(unixnu, temp, manifest_pa):
    entry = unixnu / "scripts/qemu-entry"
    cc = ["clang", "-target", "aarch64-none-elf", "-c"]
    cflags = [
        "-std=c11", "-ffreestanding", "-fno-builtin", "-mgeneral-regs-only",
        "-mstrict-align", "-fno-stack-protector", "-O2",
        "-Wall", "-Wextra", "-Werror",
        "-I", str(HERE),
    ]
    subprocess.run([
        *cc, HERE / "prestage-entry.S", "-o", temp / "prestage-entry.o",
        f"-DMANIFEST_PA={manifest_pa:#x}",
    ], check=True)
    for source, output in (
        ("prestage.c", "prestage.o"),
        ("prestage_verify.c", "prestage_verify.o"),
        ("volume-probe.c", "block.o"),
    ):
        subprocess.run([*cc, *cflags, HERE / source, "-o", temp / output], check=True)
    subprocess.run([*cc, temp / "prestage_key.S", "-o", temp / "prestage_key.o"], check=True)
    subprocess.run([
        "ld.lld", "-T", entry / "link.ld", "-e", "_start",
        temp / "prestage-entry.o", temp / "prestage.o",
        temp / "prestage_verify.o", temp / "block.o", temp / "prestage_key.o",
        "-o", temp / "probe.elf",
    ], check=True)


def prepare_prestage(unixnu, temp, kernel, tree, data, trust):
    """Stage, sign and compile the owner pre-stage for the final QEMU layout."""
    boot_manifest.add_manifest_placeholder(tree)
    private_key, modulus = boot_manifest.load_owner_key()
    pin = boot_manifest.load_owner_root_pin()
    check(hashlib.sha256(modulus).hexdigest() == pin["public_modulus_sha256"],
          "owner modulus does not match the pinned owner root")
    boot_manifest.write_modulus_assembly(temp / "prestage_key.S", modulus)
    # The verifier embeds only the pinned modulus and the fixed manifest
    # address, so compile and pin it before the manifest is signed.
    compile_prestage(unixnu, temp, MANIFEST_PA)
    check(sha(temp / "probe.elf") == pin["prestage_elf_sha256"],
          "pre-stage ELF does not match the pinned owner root")
    physical, args_pa, entry_pa = stage_memory(temp, kernel, tree, data, trust)
    kernel_size = args_pa - physical
    memory = (temp / "memory.bin").read_bytes()
    kernel_bytes = memory[:kernel_size]
    boot_args_bytes = memory[args_pa - physical:args_pa - physical + boot_manifest.BOOT_ARGS_BYTES]
    tree_bytes = tree.to_bytes()
    check(len(boot_args_bytes) == boot_manifest.BOOT_ARGS_BYTES, "short staged boot_args")
    chosen, = tree.find_children("chosen")
    memory_map, = chosen.find_children("memory-map")
    ramdisk_property, = memory_map.find_props("RAMDisk")
    ramdisk_pa, ramdisk_size = struct.unpack("<QQ", ramdisk_property.data)
    check(ramdisk_size == len(data), "RAMDisk size differs from staged data")
    manifest = boot_manifest.build_manifest(
        kernel_sha384=hashlib.sha384(kernel_bytes).digest(),
        tree_sha384=hashlib.sha384(tree_bytes).digest(),
        trust_sha384=hashlib.sha384(trust).digest(),
        boot_args_sha384=hashlib.sha384(boot_args_bytes).digest(),
        ramdisk_sha384=hashlib.sha384(data).digest(),
        kernel_size=kernel_size,
        tree_length=len(tree_bytes),
        trust_size=len(trust),
        kernel_entry=entry_pa,
        boot_args_pa=args_pa,
        ramdisk_pa=ramdisk_pa,
        ramdisk_size=ramdisk_size,
        private_key=private_key,
    )
    manifest_hash = hashlib.sha384(manifest).digest()
    post_tree = boot_manifest.tree_with_manifest_hash(tree, manifest_hash).to_bytes()
    check(len(post_tree) == len(tree_bytes), "pre-stage changed device-tree length")
    (temp / "prestage-manifest.bin").write_bytes(manifest)
    report = boot_manifest.manifest_summary(manifest, modulus)
    report.update({
        "prestage_elf_sha256": sha(temp / "probe.elf"),
        "pre_handoff_tree_sha256": hashlib.sha256(tree_bytes).hexdigest(),
        "post_handoff_tree_sha256": hashlib.sha256(post_tree).hexdigest(),
        "boot_manifest_property": {
            "length": 48,
            "replaced_after_verification": True,
        },
    })
    return {
        "physical": physical,
        "args_pa": args_pa,
        "entry_pa": entry_pa,
        "manifest_pa": MANIFEST_PA,
        "manifest": manifest,
        "manifest_hash": manifest_hash,
        "post_tree": post_tree,
        "report": report,
        "timeout": 180,
    }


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


OWNER_ROOT_CHECKPOINTS = ("_native_owner_root_checkpoint",
                          "_native_owner_root_accepted_checkpoint")
OWNER_ROOT_DATA = (
    ("_native_owner_root_apple_autherr", 4, "i"),
    ("_native_owner_root_decision", 4, "i"),
    ("_native_owner_root_readonly", 4, "i"),
    ("_native_owner_root_accepted", 4, "i"),
    ("_native_owner_root_mount_device", 4, "I"),
    ("_native_owner_root_selected_device", 4, "I"),
    ("_native_virtio_verified_devices", 4, "I"),
    ("_native_virtio_verified_blocks", 8, "Q"),
    ("_native_virtio_integrity_failures", 4, "I"),
    ("_native_virtio_manifest_ready", 4, "I"),
    ("_native_virtio_ambiguous_policies", 4, "I"),
    ("_native_verified_block_root_media_matches", 4, "I"),
    ("_native_verified_block_root_provider_depth", 4, "I"),
    ("_native_verified_block_root_uuid_match", 4, "I"),
    ("_native_verified_block_wrong_uuid_refused", 4, "I"),
)


def optional_symbols(path, names):
    found = {}
    for line in path.read_text(errors="replace").splitlines():
        match = re.match(r"^(0x\w+)\s+(0x\w+)\s+\[\s*\d+\]\s+(\S+)$", line)
        if match and match[3] in names:
            found[match[3]] = int(match[1], 16)
    return found


def owner_root_symbols(path):
    checkpoints = optional_symbols(path, OWNER_ROOT_CHECKPOINTS)
    if not checkpoints:
        return None, None
    names = tuple(name for name, _, _ in OWNER_ROOT_DATA) + ("_native_verified_block_root_uuid",)
    return checkpoints, optional_symbols(path, names)


def owner_root_verdict(owner):
    """True only when Apple refused, the mount was read-only and the owner check passed."""
    if not owner:
        return False
    checkpoint = owner.get("checkpoint", {})
    accepted = owner.get("accepted_checkpoint", {})
    return (checkpoint.get("owner_decision") == 1 and
            accepted.get("owner_authorized") == 1 and
            owner.get("native_owner_root_apple_autherr", 0) != 0 and
            owner.get("native_owner_root_decision") == 1 and
            owner.get("native_owner_root_readonly") == 1 and
            owner.get("native_owner_root_accepted") == 1 and
            owner.get("native_verified_block_root_uuid_match") == 1 and
            owner.get("native_virtio_integrity_failures", 1) == 0)


def debug_session(connection, timeout=12):
    from gdb_packets import Packets

    connection.settimeout(timeout)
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


def wave2_observer(tree, trust, prestage=None, timeout=12, owner_root_symbols=None):
    return functools.partial(observe, tree=tree, trust=trust,
                             prestage=prestage, timeout=timeout,
                             owner_root_symbols=owner_root_symbols)


def read_handoff(read, args_pa, tree, trust, prestage=None):
    """Read the arm64 boot_args at entry, before the guest enables its MMU."""
    boot_args = read(args_pa, 0x6c)
    revision, version, virt_base, phys_base, mem_size, top = struct.unpack_from(
        "<HH4xQQQQ", boot_args)
    check((revision, version) == (2, 2), "unexpected boot_args revision/version")
    check(mem_size == WINDOW, "unexpected boot_args memory size")
    check(virt_base % BLOCK == 0 and phys_base % BLOCK == 0, "unaligned boot_args bases")
    check((virt_base - phys_base) % (2 << 20) == 0,
          "boot_args virtual and physical bases are not 2 MiB congruent")
    check(args_pa % 0x4000 == 0 and phys_base <= args_pa and
          args_pa + len(boot_args) <= top,
          "boot_args outside physical allocation")
    check(top <= phys_base + mem_size and top % 0x4000 == 0,
          "unexpected boot_args top")

    tree_va, tree_length = struct.unpack_from("<QI", boot_args, 0x60)
    tree_pa = phys_base + (tree_va - virt_base)
    check(tree_pa == args_pa + BLOCK and tree_pa + tree_length <= top,
          "boot_args device tree outside staged layout")
    generated_tree = tree.to_bytes()
    expected_tree = prestage["post_tree"] if prestage is not None else generated_tree
    check(tree_length == len(expected_tree), "boot_args device-tree length mismatch")
    entry_tree = read(tree_pa, tree_length)
    check(entry_tree == expected_tree, "entry device tree differs from expected handoff")

    chosen, = tree.find_children("chosen")
    prop = chosen.get_prop("boot-manifest-hash")
    manifest_status = {"present": prop is not None}
    if prop is not None:
        manifest_status.update(length=len(prop.data), all_zero=not any(prop.data))
    if prestage is not None:
        manifest_status = {
            "present": True, "length": 48, "all_zero": False,
            "matches_manifest": True,
        }

    memory, = chosen.find_children("memory-map")
    trust_property, = memory.find_props("TrustCache")
    check(len(trust_property.data) == 16, "invalid TrustCache address/size property")
    trust_address, trust_size = struct.unpack("<QQ", trust_property.data)
    check(trust_size > 0 and trust_size == len(trust),
          "TrustCache length differs from staged trust")
    check(tree_pa + tree_length <= trust_address and trust_address + trust_size <= top,
          "TrustCache outside physical allocation")
    check(top == ((trust_address + trust_size + 0x3fff) & ~0x3fff),
          "boot_args top does not match staged TrustCache end")
    guest_trust = read(trust_address, trust_size)
    check(guest_trust == trust, "guest TrustCache differs from staged trust")
    handoff = {
        "source": "generated QEMU tree",
        "address": hex(tree_va), "physical_address": hex(tree_pa), "length": tree_length,
        "sha256": hashlib.sha256(entry_tree).hexdigest(),
        "entry_matches_generated": entry_tree == generated_tree,
        "entry_matches_expected": True,
        "secure_dt_init": {"reached": False},
        "boot_manifest_hash": manifest_status,
        "trust_cache": {
            "address": hex(trust_address), "length": trust_size,
            "sha256": hashlib.sha256(guest_trust).hexdigest(), "matches_staged": True,
        },
    }
    if prestage is not None:
        guest_manifest = read(prestage["manifest_pa"], boot_manifest.MANIFEST_BYTES)
        check(guest_manifest == prestage["manifest"], "guest manifest differs from staged manifest")
        check(hashlib.sha384(guest_manifest).digest() == prestage["manifest_hash"],
              "guest manifest hash differs")
        handoff["source"] = "owner-signed QEMU pre-stage"
        handoff["pre_handoff_sha256"] = hashlib.sha256(generated_tree).hexdigest()
        handoff["post_handoff_sha256"] = hashlib.sha256(entry_tree).hexdigest()
        handoff["prestage_manifest"] = {
            "address": hex(prestage["manifest_pa"]),
            "length": boot_manifest.MANIFEST_BYTES,
            "guest_matches_staged": True,
            "manifest_sha384": prestage["manifest_hash"].hex(),
            "boot_property_matches_manifest": True,
        }
    return handoff, entry_tree


def observe(connection, symbols, plan, disk, windows, args_pa, entry_pa, *,
            tree, trust, prestage=None, timeout=12, owner_root_symbols=None):
    request, read, breakpoint_at, resume = debug_session(connection, timeout)
    breakpoint_at(entry_pa, "Z")
    registers = resume()
    check(registers[32] == entry_pa and registers[0] == args_pa, "unexpected XNU entry")
    handoff, entry_tree = read_handoff(read, registers[0], tree, trust, prestage)
    samples = verify_samples(read, disk, windows)
    breakpoint_at(entry_pa, "z")
    print("Verified eight guest DMA samples at XNU entry", flush=True)
    stops = {address: name for name, address in symbols.items() if name != GET_PROPERTY}
    getter = symbols[GET_PROPERTY]
    for pc in stops:
        breakpoint_at(pc, "Z")
    trace = []
    result = {"physical_entry": hex(entry_pa), "boot_args_pa": hex(args_pa),
              "samples": samples, "checkpoints": trace,
              "device_tree_handoff": handoff}

    def prelink_owners(return_address):
        caller = return_address - 4
        return [extent["module"] for extent in plan["extents"]
                if extent["segment"] == "__TEXT_EXEC" and
                extent["va"] <= caller < extent["va"] + extent["size"]]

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
                    "prelink_modules": prelink_owners(lr),
                }
            else:
                check(request("s").startswith(("T05", "S05")), "observer single step failed")
                breakpoint_at(getter, "Z")
            continue
        check(pc in stops, f"unrecognized stop at {pc:#x}")
        name = stops.pop(pc)
        trace.append({"name": name, "pc": hex(pc), "lr": hex(lr)})
        breakpoint_at(pc, "z")
        if name == "_SecureDTInit":
            secure_tree_va, secure_tree_length = registers[0], registers[1]
            check(secure_tree_length == len(entry_tree),
                  "_SecureDTInit device-tree length mismatch")
            # Read through the active guest translation, even if XNU relocated the tree.
            secure_tree = read(secure_tree_va, secure_tree_length)
            check(secure_tree == entry_tree,
                  "_SecureDTInit device tree differs from entry ADT")
            handoff["secure_dt_init"] = {
                "reached": True, "matches_entry": True,
                "address": hex(secure_tree_va), "length": secure_tree_length,
                "sha256": hashlib.sha256(secure_tree).hexdigest(),
            }
        if name == "_mac_policy_initmach":
            breakpoint_at(getter, "Z")
        if name == "_native_owner_root_checkpoint":
            owner = result.setdefault("owner_root", {})
            owner["checkpoint"] = {
                "apple_autherr": struct.unpack("<i", struct.pack("<I", registers[0] & 0xffffffff))[0],
                "owner_decision": struct.unpack("<i", struct.pack("<I", registers[1] & 0xffffffff))[0],
                "device": hex(registers[2] & 0xffffffff),
            }
        if name == "_native_owner_root_accepted_checkpoint":
            owner = result.setdefault("owner_root", {})
            owner["accepted_checkpoint"] = {
                "apple_autherr": struct.unpack("<i", struct.pack("<I", registers[0] & 0xffffffff))[0],
                "owner_authorized": struct.unpack("<i", struct.pack("<I", registers[1] & 0xffffffff))[0],
            }
        if name in ("_panic", "_panic_with_options", "_DebuggerTrapWithState", "_load_init_program"):
            result["stop"] = name
            if name == "_panic":
                fmt = read(registers[0], 128).split(b"\0", 1)[0].decode("ascii", "replace")
                result["panic"] = {"format": fmt, "caller": hex(lr - 4),
                                   "return_address": hex(lr),
                                   "prelink_modules": prelink_owners(lr)}
                # Darwin arm64 variadic arguments start on the stack.
                if fmt == "failed to get previous stage manifest hash: %d":
                    result["panic"]["errno"], = struct.unpack("<i", read(registers[31], 4))
            if owner_root_symbols:
                owner = result.setdefault("owner_root", {})
                for symbol, size, fmt in OWNER_ROOT_DATA:
                    address = owner_root_symbols.get(symbol)
                    if address is not None:
                        owner[symbol.lstrip("_")] = struct.unpack("<" + fmt, read(address, size))[0]
                uuid_address = owner_root_symbols.get("_native_verified_block_root_uuid")
                if uuid_address is not None:
                    owner["root_uuid"] = read(uuid_address, 37).split(b"\0", 1)[0].decode("ascii", "replace")
            result["unreached_checkpoints"] = list(stops.values())
            return result
    raise ValueError("no terminal checkpoint")


def run_vm(command, temp, symbols, plan, disk, windows, physical, args_pa, entry_pa, *,
           observer, paused_check=None):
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
    if getattr(args, "build", None):
        build = json.loads((args.build / "build.json").read_text())
        target = build["wave2"]
        dest = args.build / "wave2"
        kernel = checked_bytes(dest / "kernel.stripped.macho", target["kernel_sha256"])
        plan = json.loads(checked_bytes(dest / "kernel.json", target["plan_sha256"]))
        link_map = dest / "kernel-link.map"
        check(sha(link_map) == target["map_sha256"], "wrong link map")
        check(plan["candidate_sha256"] == target["candidate_sha256"] ==
              sha(dest / "kernel.macho"), "wrong Wave 2 prelink")
        symbols = load_symbols(link_map)
    else:
        static = closure / "wave2-static"
        plan = json.loads((static / "kernel.json").read_text())
        check(plan["candidate_sha256"] == expected["prelink_sha256"] ==
              sha(static / "kernel.macho"), "wrong Wave 2 prelink")
        link_map = static / "kernel-link.map"
        symbols = load_symbols(link_map)
        kernel = checked_bytes(closure / "wave2-20H392/kernel.stripped.macho",
                               expected["readback_sha256"]["kernel.macho"])
    owner_checkpoints, owner_data = owner_root_symbols(link_map)
    if owner_checkpoints:
        symbols.update(owner_checkpoints)
    data = checked_bytes(closure / "owner-data-20H392-32.cdr",
                         baseline["owner_data_readback"]["owner-data-20H392-32"]["sha256"])
    trust = checked_bytes(closure / "ValidTrustCaches-supplied.bin",
                          expected["readback_sha256"]["kernel.macho.trustcache"])
    command = qemu_options(args.qemu, disk, windows)
    tree = make_tree(args, temp, command, windows[0]["volume_uuid"])
    if args.prestage:
        prestage = prepare_prestage(args.unixnu, temp, kernel, tree, data, trust)
        physical = prestage["physical"]
        args_pa = prestage["args_pa"]
        entry_pa = prestage["entry_pa"]
        observer = wave2_observer(tree, trust, prestage, timeout=prestage["timeout"],
                                  owner_root_symbols=owner_data)
        command += [
            "-device",
            f"loader,file={temp}/prestage-manifest.bin,addr={prestage['manifest_pa']:#x},force-raw=on",
        ]
    else:
        physical, args_pa, entry_pa = stage_memory(temp, kernel, tree, data, trust)
        observer = wave2_observer(tree, trust, owner_root_symbols=owner_data)
        compile_probe(args.unixnu, temp, args_pa, entry_pa)
    result = run_vm(command, temp, symbols, plan, disk, windows, physical, args_pa, entry_pa,
                    observer=observer)
    if args.prestage:
        check(any("PRESTAGE: accepted manifest" in line for line in result["serial"]),
              "pre-stage did not accept the signed manifest")
        result["prestage"] = prestage["report"]
    if "owner_root" in result:
        result["owner_root_authorized"] = owner_root_verdict(result["owner_root"])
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
    parser.add_argument("--build", type=Path,
                        help="use this build directory's wave2 kernel, plan and link map")
    parser.add_argument("--prestage", action="store_true",
                        help="verify and publish an owner-signed boot manifest before XNU")
    args = parser.parse_args()
    try:
        if args.prestage and args.build is None:
            parser.error("--prestage requires --build for the matching Wave 2 kernel and link map")
        check(not os.path.lexists(args.report), "report already exists")
        with tempfile.TemporaryDirectory(prefix="sagit-vm-", dir="/tmp") as directory:
            result = run(args, Path(directory))
        with args.report.open("x") as stream:
            json.dump(result, stream, indent=2)
            stream.write("\n")
        print("XNU stopped at", result["stop"], result.get("panic", {}))
    except (KeyError, ValueError, OSError, RuntimeError,
            subprocess.SubprocessError, struct.error) as error:
        parser.exit(2, f"{parser.prog}: {error}\n")
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
