#!/usr/bin/env python3
"""Build the 20H392 Wave 3 kernel and observe the live Consumer Control HID probe."""

import json
import os
from pathlib import Path
import runpy
import shlex
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
BASELINE = runpy.run_path(str(HERE / "run-m8-pre-qemu-selftest.py"))
GOP, WAVE2, WAVE3 = (BASELINE[name] for name in ("GOP", "WAVE2", "WAVE3"))
OFFLINE, TREE, OBJ, VM, QEMU_DIR = (BASELINE[name] for name in ("OFFLINE", "TREE", "OBJ", "VM", "QEMU_DIR"))
WAVE2_BASE = BASELINE["BASE"] / "wave2"
FEED = ROOT.parent / "artifacts/local-mac-inputs/IOHIDFamily-1915.140.3"
FEED_REVISION = "2365347f5147a1e2a46de21acd08d27fe0906e85"
OUTPUT = OFFLINE / "qemu-wave3-buttons-iohid-selftest"
REPORT = ROOT / "reports/m8-pre-20h392-buttons-iohid-qemu.json"
CHECKPOINT = "_sagit_m8_pre_buttons_checkpoint"
MILESTONES, PANICS = BASELINE["MILESTONES"], BASELINE["PANICS"]
GDBStdio = BASELINE["GDBStdio"]
PRESTAGE_FAILURES = BASELINE["PRESTAGE_FAILURES"]
PRESTAGE_FIELDS = BASELINE["PRESTAGE_FIELDS"]
need, sha = WAVE2["need"], GOP["sha"]
report_bytes = GOP["report_bytes"]

RESULT = struct.Struct("<17I16H16H16B")
assert RESULT.size == 148
RESULT_FIELDS = (
    "magic", "version", "status", "device_started", "interface_found", "service_started",
    "elements_count", "registry_matched", "wrong_usage_rejected", "client_opened",
    "client_closed", "registry_cleaned", "events_received", "events_enqueued",
    "payload_bytes_ok", "update_calls_ok", "force_release_ok",
)
EXPECTED_EVENTS = [
    [0x0c, 0x30, 1], [0x0c, 0xea, 1], [0x0c, 0xe9, 1], [0x0c, 0xea, 0],
    [0x0c, 0xe9, 0], [0x0c, 0x40, 1], [0x0c, 0x30, 0], [0x0c, 0x40, 0],
]
PERSONALITY = '''    "   {"
    "     'IOClass'         = SagitM8PreButtonsProbe;"
    "     'IOProviderClass' = IOPlatformExpertDevice;"
    "     'IOMatchCategory' = SagitM8PreButtonsProbe;"
    "     'IOResourceMatch' = IOBSD;"
    "   },"
'''
EVENT_UNITS = ("IOHIDEvent", "IOHIDEventServiceQueue", "IOHIDEventServiceUserClient", "IOHIDEventService")
IIG_TYPES = ("IOHIDDevice", "IOHIDInterface", "IOHIDEventService")
PROBE = HERE / "sagit-m8-pre-buttons-qemu-probe.cpp"
DRIVERS = ROOT / "drivers"


def source_hashes():
    checkout = (
        "drivers/SagitButtons.cpp", "drivers/SagitButtons.h", "drivers/SagitButtonsDevice.cpp",
        "drivers/SagitButtonsDevice.h", "drivers/SagitButtonEventService.cpp",
        "drivers/SagitButtonEventService.h", "drivers/SagitHIDKeys.h", "scripts/sagit_iohid.py",
        "tools/run-m8-pre-buttons-iohid-qemu.py", "tools/sagit-m8-pre-buttons-qemu-probe.cpp",
    )
    feed = [f"IOHIDFamily/{unit}.cpp" for unit in EVENT_UNITS]
    feed += [f"HIDDriverKit/{name}.iig" for name in IIG_TYPES]
    return {
        **{name: sha(ROOT / name) for name in checkout},
        **{f"{FEED.name}/{name}": sha(FEED / name) for name in feed},
    }


def compile_hid(work):
    # Resolve the compile record against the prepared kernel tree and use
    # the current worktree's event-stack helper.
    sys.path.insert(0, str(TREE / "scripts"))
    from sagit_kernel_archive import compile_record
    sys.path.insert(0, str(ROOT / "scripts"))
    from sagit_iohid import STORAGE_HEADERS, XNU, adapt_touch_service, compile_object, generate_headers

    pinned = (TREE / "build/sagit-hid/source-revision").read_text().strip()
    revision = subprocess.check_output(["git", "-C", FEED, "rev-parse", "HEAD"], text=True).strip()
    need(revision == pinned == FEED_REVISION, "unexpected IOHIDFamily source revision")
    need(not subprocess.check_output(["git", "-C", FEED, "status", "--porcelain"]),
         "IOHIDFamily source tree has local changes")
    sdk = Path(subprocess.check_output(["xcrun", "--sdk", "macosx", "--show-sdk-path"], text=True).strip())
    sdk_headers = sdk / "System/Library/Frameworks/Kernel.framework/Versions/A/Headers"
    headers = generate_headers(FEED, work, sdk, IIG_TYPES)
    family = FEED / "IOHIDFamily"
    system = FEED / "IOHIDSystem"
    includes = (headers, STORAGE_HEADERS, family, system, headers / "IOKit/hidsystem",
                XNU / "osfmk", XNU / "osfmk/arm64", system / "IOHIDDescriptorParser", DRIVERS)
    flags = ("-std=gnu++17", "-idirafter", str(sdk_headers), "-include", str(DRIVERS / "SagitHIDKeys.h"),
             "-DSAGIT_SOURCE_IOHID=1", "-DSAGIT_SOURCE_EVENTS=1",
             f"-ffile-prefix-map={work}=/sagit-buttons", f"-ffile-prefix-map={FEED}=/IOHIDFamily")
    sources = [family / f"{unit}.cpp" for unit in EVENT_UNITS[:-1]]
    sources.extend((
        work / "IOHIDEventService.iig.cpp",
        adapt_touch_service(family / "IOHIDEventService.cpp", work),
        DRIVERS / "SagitButtonsDevice.cpp",
        DRIVERS / "SagitButtonEventService.cpp",
        PROBE,
    ))
    record = compile_record()
    objects = []
    for source in sources:
        obj = work / source.with_suffix(".o").name
        compile_object(record, source, obj, includes=includes, flags=flags)
        objects.append(obj)
    return objects


def compile_config(work, env):
    recipe = WAVE2["load_json"](TREE / GOP["RECIPE"])
    args = SimpleNamespace(tree=TREE, out=work, legacy_abi_dir=None)
    private = work / GOP["private_recipe"](args, recipe)
    sdk = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "--show-sdk-path"], text=True).strip()
    config = work / "KernelConfigTables.cpp"
    original = (WAVE2_BASE / config.name).read_text()
    anchor = '    "   {"\n    "     \'IOClass\'         = IOPanicPlatform;"'
    need(original.count(anchor) == 1 and "SagitM8PreButtonsProbe" not in original,
         "unexpected stock VM configuration")
    config.write_text(original.replace(anchor, PERSONALITY + anchor))
    obj = work / "KernelConfigTables.o"
    record = WAVE2["load_json"](OBJ / "iokit/DEVELOPMENT/KernelConfigTables.cpo.json")
    command = GOP["compile_argv"](args, record, private, sdk, recipe["arguments"][0], config, obj)
    subprocess.run([*command, f"-fdebug-prefix-map={work}=."], cwd=work, env=env, check=True)
    return obj


def link(work, env, objects, config_object):
    entries = (WAVE2_BASE / "link.filelist").read_text().splitlines()
    vm_config = str(WAVE2_BASE / "VMConfig.cpo")
    need(entries.count(vm_config) == 1 and entries.count(str(WAVE2_BASE / "trust-startup.o")) == 1,
         "unexpected stock Wave 2 file list")
    entries[entries.index(vm_config)] = str(config_object)
    filelist = work / "link.filelist"
    filelist.write_text("\n".join([*entries, *map(str, objects)]) + "\n")

    flags = shlex.split((OBJ / ".LDFLAGS").read_bytes().rstrip(b"\0\r\n").decode())
    archive_list = OBJ / "mach.development.bcm2837.link/mach.development.bcm2837.linkarchives"
    archives = shlex.split(archive_list.read_text())
    original_map = (WAVE2_BASE / "kernel-link.map").read_text(errors="replace")
    storage = WAVE2_BASE / "glue/libSagitStorageBindings.a"
    virtio = BASELINE["BASE"] / "driver-tree/build/virtio-mmio-block/libVirtioMmioBlock.a"
    for archive in (storage, virtio):
        need(f" {archive}(" in original_map, f"{archive.name} missing from stock Wave 2 link map")
    for name in ("IOHIDDevice", "IOHIDInterface"):
        need(f"/libSagitIOHID.a({name}.o)" in original_map, f"{name} missing from stock Wave 2 link map")
    need("_native_owner_root_checkpoint" not in original_map, "unexpected owner-root link input")
    sources = [i for i, arg in enumerate(archives) if WAVE2["archive_name"](arg) == "libSourceStorage.a"]
    maps = [i for i, arg in enumerate(archives) if arg.startswith("-Wl,-map,")]
    need(len(sources) == len(maps) == 1, "unexpected kernel archive recipe")
    link_map = work / "kernel-link.map"
    archives[sources[0]] = f"-Wl,-force_load,{storage}"
    archives[maps[0]] = f"-Wl,-map,{link_map}"
    archives.extend(f"-Wl,-force_load,{archive}" for archive in (virtio, BASELINE["BUTTONS"]))
    native = work / "kernel.native"
    command = [*flags, "-filelist", filelist, "version.o", "lastkerneldataconst.o",
               "lastkernelconstructor.o", "-o", native, *archives]
    linked = subprocess.run(command, cwd=OBJ, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    (work / "link.log").write_bytes(linked.stdout)
    sys.stdout.buffer.write(linked.stdout)
    sys.stdout.flush()
    linked.check_returncode()
    linked_map = link_map.read_text(errors="replace")
    need("_native_owner_root_checkpoint" not in linked_map, "unexpected owner-root symbol in Wave 3")
    return native


def build(work, env):
    objects = compile_hid(work)
    native = link(work, env, objects, compile_config(work, env))
    profile = json.loads(WAVE3["REPORT"].read_bytes())
    stock = GOP["STOCK"]
    need(sha(stock) == WAVE3["KC_SHA256"], "unexpected 20H392 stock kernelcache")
    kernel = work / "kernel.macho"
    plan_path = WAVE2["prelink"](TREE / "kits/XnuPrelink/emit_prelink.py", native, stock, profile["roots"],
                                WAVE3["SLIDE"], WAVE3["AMFI"], WAVE3["EARLY_INIT"][WAVE3["AMFI"]],
                                kernel, work, env)
    plan = WAVE2["load_json"](plan_path)
    components = sorted(WAVE3["components"](plan, "Wave 3 buttons selftest"))
    need(len(components) == 27 and components == sorted(profile["components"]), "Wave 3 components changed")
    need(plan["slide"] == WAVE3["SLIDE"] and plan["early_security_initializers"] == WAVE3["EARLY_INIT"],
         "Wave 3 security initializer changed")
    baseline = WAVE2["load_json"](BASELINE["MOBILE"]["WAVE3_MANIFEST"])
    for name in ("original_sha256", "original_executable_sha256"):
        need(plan[name] == baseline[name], f"Wave 3 {name} changed")
    need(plan["native_sha256"] == sha(native) and plan["candidate_sha256"] == sha(kernel),
         "Wave 3 build outputs do not match the prelink plan")
    stripped = work / "kernel.stripped.macho"
    for script in (BASELINE["STRIP"], HERE / "rebase-sagit-sections.py"):
        subprocess.run([sys.executable, "-B", script, kernel, stripped], cwd=work, env=env, check=True)
    return {
        "components": components, "component_count": len(components), "slide": plan["slide"],
        "early_security_initializers": plan["early_security_initializers"],
        "iohid_source_revision": FEED_REVISION,
        "source_sha256": source_hashes(), "stock_wave2_link_map_sha256": sha(WAVE2_BASE / "kernel-link.map"),
        "buttons_archive_sha256": sha(BASELINE["BUTTONS"]),
    }


def decode_result(raw):
    fields = RESULT.unpack(raw)
    result = dict(zip(RESULT_FIELDS, fields[:17]))
    result["events"] = [list(event) for event in zip(fields[17:33], fields[33:49], fields[49:65])]
    result["events"] = result["events"][:result["events_received"]]
    return result


def passed(result, raw):
    expected = {
        "magic": 0x4d384254, "version": 1, "status": 0,
        "device_started": 1, "interface_found": 1, "service_started": 1,
        "elements_count": result["elements_count"], "registry_matched": 1, "wrong_usage_rejected": 1,
        "client_opened": 1, "client_closed": 1, "registry_cleaned": 1, "events_received": 8,
        "events_enqueued": 8, "payload_bytes_ok": 8, "update_calls_ok": 1, "force_release_ok": 1,
        "events": EXPECTED_EVENTS,
    }
    if result != expected or result["elements_count"] < 1:
        return False
    columns = [(0x0c,) * 8, tuple(event[1] for event in EXPECTED_EVENTS),
               tuple(event[2] for event in EXPECTED_EVENTS)]
    return raw == RESULT.pack(*(expected[name] for name in RESULT_FIELDS),
                              *(value for column in columns for value in (*column, *([0] * 8))))


def capture_panic(name, regs, registers, read, report, work):
    caller = regs[30] - 4
    plan = WAVE2["load_json"](work / "kernel.json")
    module = next((item["module"] for item in plan["extents"]
                   if item["va"] <= caller < item["va"] + item["size"]), None)
    panic = {"symbol": name, "pc": hex(regs[32]), "caller": hex(caller), "module": module,
             "before_checkpoint": CHECKPOINT not in report["checkpoints"]}
    report.update(status="panic", panic=panic)
    detail = {"registers": registers}
    try:
        if name != "_DebuggerTrapWithState":
            fmt_address = regs[0] if name == "_panic" else regs[3]
            panic["format"] = read(fmt_address, 256).split(b"\0", 1)[0].decode("utf-8", "replace")
            stack = read(regs[31], 128)
            detail["stack_bytes"] = stack.hex()
            if panic["format"] == "failed to get previous stage manifest hash: %d":
                panic["errno"], = struct.unpack_from("<i", stack)
                panic["message"] = panic["format"] % panic["errno"]
    finally:
        (work / "panic-gdb.json").write_bytes(report_bytes({**panic, **detail}))


def observe(vm, process, symbols, prestage, report, work):
    timeout = prestage["timeout"]
    connection = GDBStdio(process, timeout=timeout)
    connection.prestage_serial = work / "uart.log"
    request, read, breakpoint, resume = vm["debug_session"](connection, timeout=timeout)
    entry = prestage["entry_pa"]
    breakpoint(entry, "Z")
    regs = resume()
    need(regs[32] == entry, f"unexpected stop entering XNU: {regs[32]:#x}")
    connection.prestage_serial = None
    report["qemu_tcg_tested"] = True
    breakpoint(entry, "z")
    stops = {address: name for name, address in symbols.items()}
    need(len(stops) == len(symbols), "overlapping GDB breakpoint addresses")
    for address in stops:
        breakpoint(address, "Z")
    observations = {}
    while stops:
        regs = resume()
        pc = regs[32]
        name = stops.pop(pc, None)
        registers = BASELINE["gdb_registers"](regs, request)
        observations[name or f"unexpected stop at {pc:#x}"] = registers
        (work / "checkpoints-gdb.json").write_bytes(report_bytes(observations))
        need(name is not None, f"unexpected GDB stop at {pc:#x}")
        breakpoint(pc, "z")
        report["checkpoints"].append(name)
        if name in PANICS:
            capture_panic(name, regs, registers, read, report, work)
            return
        if name == CHECKPOINT:
            raw = read(regs[0], RESULT.size)
            (work / "checkpoint.bin").write_bytes(raw)
            result = decode_result(raw)
            report.update(result=result, result_hex=raw.hex())
            milestones_ok = report["checkpoints"] in [
                [*MILESTONES, CHECKPOINT], [*MILESTONES[:2], CHECKPOINT],
            ]
            report["status"] = "passed" if milestones_ok and passed(result, raw) else "selftest-failed"
            return


def boot(work, env, report):
    sys.path[:0] = [str(VM), str(BASELINE["ENTRY"]), str(TREE / "kits/XnuPrelink")]
    vm = runpy.run_path(str(VM / "run.py"))
    symbols = vm["load_symbols"](work / "kernel-link.map", (CHECKPOINT, *MILESTONES, *PANICS))
    qemu = str(QEMU_DIR / "qemu-system-aarch64")
    report["emulator"] = subprocess.check_output([qemu, "--version"], env=env, text=True).splitlines()[0]
    need(report["emulator"] == "QEMU emulator version 9.2.4", "unexpected QEMU version")
    baseline = json.loads(vm["BASELINE"].read_text())
    layout = baseline["shngroot_v1"]
    windows = layout["windows"]
    disk = OFFLINE / "stage3-20H392/userdata-root.img"
    need(disk.is_file() and disk.stat().st_size == layout["image_bytes"], "wrong SHNGROOT file")
    need(sha(disk) == layout["image_sha256"], "unexpected SHNGROOT digest")
    data = vm["checked_bytes"](OFFLINE / "owner-data-20H392-32.cdr",
                               baseline["owner_data_readback"]["owner-data-20H392-32"]["sha256"])
    trust = vm["checked_bytes"](OFFLINE / "ValidTrustCaches-supplied.bin",
                                baseline["wave2_transport"]["readback_sha256"]["kernel.macho.trustcache"])
    # make_tree launches QEMU too and inherits the bundled library path.
    os.environ["DYLD_LIBRARY_PATH"] = str(QEMU_DIR)
    command = vm["qemu_options"](qemu, disk, windows)
    tree = vm["make_tree"](SimpleNamespace(unixnu=TREE, wave2=BASELINE["WAVE2_ROOT"]), work, command,
                           windows[0]["volume_uuid"])
    kernel = (work / "kernel.stripped.macho").read_bytes()
    prestage = vm["prepare_prestage"](TREE, work, kernel, tree, data, trust)
    attestation = prestage["report"]
    (work / "prestage.json").write_bytes(report_bytes(attestation))
    report["prestage"] = {"verified": False, **{field: attestation[field] for field in PRESTAGE_FIELDS}}
    serial = work / "uart.log"
    command += ["-machine", vm["MACHINE"], "-kernel", str(work / "probe.elf"),
                "-device", f"loader,file={work / 'memory.bin'},addr={prestage['physical']:#x},force-raw=on",
                "-device", f"loader,file={work / 'prestage-manifest.bin'},addr={prestage['manifest_pa']:#x},force-raw=on",
                "-serial", f"file:{serial}", "-S", "-gdb", "stdio"]
    with (work / "qemu.stderr").open("wb") as errors, subprocess.Popen(
        command, cwd=work, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors, bufsize=0,
    ) as process:
        try:
            observe(vm, process, symbols, prestage, report, work)
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            lines = serial.read_text(errors="replace").splitlines() if serial.exists() else []
            accepted = any("PRESTAGE: accepted manifest " in line for line in lines)
            cntfrq_ok = "ENTRY-PROBE: CNTFRQ=0x0000000003b9aca0" in lines
            report["prestage"]["verified"] = accepted and cntfrq_ok and not any(
                failure in lines for failure in PRESTAGE_FAILURES)
            report["serial_panic_seen"] = any("panic(" in line.lower() for line in lines)
            if report["serial_panic_seen"] and report["panic"] is None:
                report.update(status="panic", panic={"symbol": None, "before_checkpoint": CHECKPOINT not in report["checkpoints"]})
            if report["status"] == "passed" and not report["prestage"]["verified"]:
                report["status"] = "prestage-not-verified"


def main():
    sys.dont_write_bytecode = True
    OUTPUT.mkdir(exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="run-", dir=OUTPUT))
    print(f"Wave 3 buttons IOHID artifacts: {work}", flush=True)
    os.environ.update(TMPDIR=str(work), LC_ALL="C", PYTHONDONTWRITEBYTECODE="1",
                      UNIXNU_XNU_ARCH="arm64", UNIXNU_IOS_VERSION="16.0")
    env = dict(os.environ, DYLD_LIBRARY_PATH=str(QEMU_DIR))
    report = {"schema_version": 1, "status": "build-failed", "owner_root_used": False,
              "apple_auth_override_used": False, "device_booted": False, "qemu_tcg_tested": False,
              "checkpoints": [], "panic": None, "result": None, "result_hex": None,
              "serial_panic_seen": False, "prestage": None}
    try:
        owner_key = Path(os.environ.get("MI6_OWNER_ROOT_KEY") or "~/.config/mi6-owner-root/owner.pem").expanduser()
        owner_key.open("rb").close()
        report.update(build(work, env))
        report["status"] = "observer-error"
        boot(work, env, report)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        print(f"{report['status']}: {error}", file=sys.stderr)
        (work / "failure.txt").write_text(str(error) + "\n")
    encoded = report_bytes(report)
    (work / "observation.json").write_bytes(encoded)
    REPORT.write_bytes(encoded)
    print(f"{REPORT}: {report['status']}")
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
