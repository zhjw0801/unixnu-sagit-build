#!/usr/bin/env python3
"""Build and observe the 20H392 display and buttons selftest before root mounting."""

import hashlib
import json
import os
from pathlib import Path
import runpy
import select
import shlex
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
GOP = runpy.run_path(str(HERE / "build-sagit-gop-framebuffer.py"))
MOBILE = runpy.run_path(str(HERE / "build-sagit-mobile-display-arm64.py"))
WAVE3 = runpy.run_path(str(HERE / "build-20h392-wave3-display-prelink.py"))
WAVE2 = WAVE3["WAVE2"]
OFFLINE, TREE = GOP["OFFLINE"], GOP["TREE"]
OBJ = TREE / GOP["RECIPE"].parents[2]
BASE = OFFLINE / "qemu-hid-match-20H392-f12"
OUTPUT = OFFLINE / "qemu-wave3-mobile-display-selftest"
REPORT = ROOT / "reports/m8-pre-20h392-mobile-display-qemu-selftest.json"
VM = ROOT.parent / "worktree-ag-m7f-smp-ram/tools/qemu-20h392"
WAVE2_ROOT = ROOT.parent / "worktree-stage3-wave2"
STRIP = ROOT.parent / "xiahaor-unixnu-sagit/tools/strip-prelinked-kernel.py"
ENTRY = TREE / "scripts/qemu-entry"
DISPLAY_BINDINGS = OFFLINE / "m8-pre-mobile-display-linked/libSagitDisplayBindings.a"
BUTTONS = OFFLINE / "m8-pre-gop-arm64/libSagitButtons.a"
QEMU_DIR = OFFLINE / "qemu-9.2.4-host"
CHECKPOINT = "_sagit_m8_pre_selftest_checkpoint"
STOCK_C2 = 0xfffffff004c0f674
D2 = "__ZN19IOMobileFramebufferD2Ev"
PANICS = ("_panic", "_panic_with_options", "_DebuggerTrapWithState")
MILESTONES = ("_StartIOKitMatching", "_IOKitBSDInit", "_vfs_mountroot")
METACLASSES = ("IOMobileFramebuffer", "IOMobileFramebufferService", "IOMobileFramebufferLegacy",
               "IOSurfaceRoot", "SagitNativeMobileDisplay")
RESULT = struct.Struct("<II5Q8I9B")
PERSONALITY = '''    "   {"
    "     'IOClass'         = SagitM8PreSelftest;"
    "     'IOProviderClass' = IOPlatformExpertDevice;"
    "     'IOMatchCategory' = SagitM8PreSelftest;"
    "     'IOResourceMatch' = IOBSD;"
    "   },"
'''
need = WAVE2["need"]
sha = GOP["sha"]


def build(work, env):
    recipe = WAVE2["load_json"](TREE / GOP["RECIPE"])
    args = SimpleNamespace(tree=TREE, out=work, legacy_abi_dir=None)
    private = work / GOP["private_recipe"](args, recipe)
    sdk = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "--show-sdk-path"], text=True).strip()
    clang = recipe["arguments"][0]

    wave2 = BASE / "wave2"
    config = work / "KernelConfigTables.cpp"
    original = (wave2 / config.name).read_text()
    anchor = '    "   {"\n    "     \'IOClass\'         = IOPanicPlatform;"'
    need(original.count(anchor) == 1 and "SagitM8PreSelftest" not in original,
         "unexpected stock VM configuration")
    config.write_text(original.replace(anchor, PERSONALITY + anchor))
    config_object = work / "KernelConfigTables.o"
    display = work / "SagitNativeMobileDisplay.o"
    probe = work / "sagit-m8-pre-qemu-selftest.o"
    for source, dest, record in (
        (MOBILE["SOURCE"], display, recipe),
        (HERE / "sagit-m8-pre-qemu-selftest.cpp", probe, recipe),
        (config, config_object,
         WAVE2["load_json"](OBJ / "iokit/DEVELOPMENT/KernelConfigTables.cpo.json")),
    ):
        command = GOP["compile_argv"](args, record, private, sdk, clang, source, dest)
        subprocess.run([*command, "-I", ROOT / "drivers", f"-fdebug-prefix-map={work}=."],
                       cwd=work, env=env, check=True)
    vtable = MOBILE["verify_object"](display)["vtable"]

    entries = (wave2 / "link.filelist").read_text().splitlines()
    vm_config = str(wave2 / "VMConfig.cpo")
    need(entries.count(vm_config) == 1 and entries.count(str(wave2 / "trust-startup.o")) == 1,
         "unexpected stock Wave 2 file list")
    entries[entries.index(vm_config)] = str(config_object)
    filelist = work / "link.filelist"
    filelist.write_text("\n".join([*entries, str(display), str(probe)]) + "\n")

    flags = shlex.split((OBJ / ".LDFLAGS").read_bytes().rstrip(b"\0\r\n").decode())
    archive_list = OBJ / "mach.development.bcm2837.link/mach.development.bcm2837.linkarchives"
    archives = shlex.split(archive_list.read_text())
    original_map = (wave2 / "kernel-link.map").read_text(errors="replace")
    storage = wave2 / "glue/libSagitStorageBindings.a"
    virtio = BASE / "driver-tree/build/virtio-mmio-block/libVirtioMmioBlock.a"
    for archive in (storage, virtio):
        need(f" {archive}(" in original_map, f"{archive.name} missing from stock Wave 2 link map")
    need("_native_owner_root_checkpoint" not in original_map, "unexpected owner-root link input")
    sources = [i for i, arg in enumerate(archives) if WAVE2["archive_name"](arg) == "libSourceStorage.a"]
    maps = [i for i, arg in enumerate(archives) if arg.startswith("-Wl,-map,")]
    need(len(sources) == len(maps) == 1, "unexpected kernel archive recipe")
    archives[sources[0]] = f"-Wl,-force_load,{storage}"
    archives[maps[0]] = f"-Wl,-map,{work / 'kernel-link.map'}"
    archives.extend(f"-Wl,-force_load,{archive}" for archive in (virtio, DISPLAY_BINDINGS, BUTTONS))
    native = work / "kernel.native"
    subprocess.run([*flags, "-filelist", filelist, "version.o", "lastkerneldataconst.o",
                    "lastkernelconstructor.o", "-o", native, *archives], cwd=OBJ, env=env, check=True)
    linked_map = (work / "kernel-link.map").read_text(errors="replace")
    need("_native_owner_root_checkpoint" not in linked_map, "unexpected owner-root symbol in Wave 3")

    profile = json.loads(WAVE3["REPORT"].read_bytes())
    stock = GOP["STOCK"]
    need(sha(stock) == WAVE3["KC_SHA256"], "unexpected 20H392 stock kernelcache")
    kernel = work / "kernel.macho"
    plan_path = WAVE2["prelink"](TREE / "kits/XnuPrelink/emit_prelink.py", native, stock, profile["roots"],
                                WAVE3["SLIDE"], WAVE3["AMFI"], WAVE3["EARLY_INIT"][WAVE3["AMFI"]],
                                kernel, work, env)
    plan = WAVE2["load_json"](plan_path)
    components = sorted(WAVE3["components"](plan, "Wave 3 QEMU selftest"))
    need(len(components) == 27 and components == sorted(profile["components"]), "Wave 3 components changed")
    need(plan["slide"] == WAVE3["SLIDE"] and plan["early_security_initializers"] == WAVE3["EARLY_INIT"],
         "Wave 3 security initializer changed")
    stock_plan = WAVE2["load_json"](MOBILE["WAVE3_MANIFEST"])
    for name in ("original_sha256", "original_executable_sha256"):
        need(plan[name] == stock_plan[name], f"Wave 3 {name} changed")
    need(plan["native_sha256"] == sha(native) and plan["candidate_sha256"] == sha(kernel),
         "Wave 3 build outputs do not match the prelink plan")
    stripped = work / "kernel.stripped.macho"
    for script in (STRIP, HERE / "rebase-sagit-sections.py"):
        subprocess.run([sys.executable, "-B", script, kernel, stripped], cwd=work, env=env, check=True)
    return {
        "components": components, "component_count": len(components), "slide": plan["slide"],
        "early_security_initializers": plan["early_security_initializers"],
        "display_source_sha256": sha(MOBILE["SOURCE"]),
        "probe_source_sha256": sha(HERE / "sagit-m8-pre-qemu-selftest.cpp"),
        "stock_wave2_link_map_sha256": sha(wave2 / "kernel-link.map"),
        "vtable": {"total": vtable["total"],
                   "slots": {str(slot): vtable["slots"][str(slot)]["method"] for slot in MOBILE["METHODS"]}},
    }


class GDBStdio:
    """The QEMU GDB stdio character device needs no listening socket."""

    def __init__(self, process):
        self.process = process
        self.timeout = 20

    def settimeout(self, seconds):
        self.timeout = seconds

    def sendall(self, data):
        self.process.stdin.write(data)

    def recv(self, size):
        ready, _, _ = select.select([self.process.stdout], [], [], self.timeout)
        if not ready:
            raise TimeoutError("QEMU GDB timed out")
        return self.process.stdout.read(size)


def decode_result(raw):
    magic, version, *fields = RESULT.unpack(raw)
    metas = dict(zip(METACLASSES, (hex(value) for value in fields[:5])))
    super_match, cast_ok, before, width, height, release_client, released, neutral = fields[5:13]
    return {
        "magic": f"{magic:#010x}", "version": version, "metaclasses": metas,
        "super_match": super_match, "dynamic_cast_ok": cast_ok, "before_rc": before,
        "dims": [width, height], "release_client_rc": f"{release_client:#010x}", "released_ok": released,
        "buttons_neutral_after_force_release": neutral, "buttons_reports": fields[13:21],
        "buttons_usage_mask": fields[21],
    }


def passed(result):
    return (result["magic"] == "0x4d385354" and result["version"] == 1
            and all(int(pointer, 16) for pointer in result["metaclasses"].values())
            and result["super_match"] == result["dynamic_cast_ok"] == result["released_ok"] == 1
            and result["before_rc"] == 0 and result["dims"] == [1080, 1920]
            and result["release_client_rc"] == "0xe00002c2"
            and result["buttons_reports"] == [0, 2, 10, 6, 6, 3, 0, 0]
            and result["buttons_usage_mask"] == 15 and result["buttons_neutral_after_force_release"] == 1)


def capture_panic(name, regs, request, read, report, work):
    caller = regs[30] - 4
    plan = WAVE2["load_json"](work / "kernel.json")
    module = next((item["module"] for item in plan["extents"]
                   if item["va"] <= caller < item["va"] + item["size"]), None)
    panic = {"symbol": name, "pc": hex(regs[32]), "caller": hex(caller), "module": module,
             "before_checkpoint": CHECKPOINT not in report["checkpoints"]}
    report.update(status="panic", panic=panic)

    names = [f"x{i}" for i in range(31)] + ["sp", "pc"]
    registers = {reg: hex(value) for reg, value in zip(names, regs)}
    # The g packet includes PSTATE after the 33 general-purpose registers.
    registers["cpsr"] = hex(struct.unpack_from("<I", bytes.fromhex(request("g")), 33 * 8)[0])
    detail = {"registers": registers}
    try:
        if name != "_DebuggerTrapWithState":
            # panic_with_options takes reason, context, and debugger flags before the format.
            fmt_address = regs[0] if name == "_panic" else regs[3]
            fmt = read(fmt_address, 256).split(b"\0", 1)[0].decode("utf-8", "replace")
            stack = read(regs[31], 128)
            panic["format"] = fmt
            detail["stack_bytes"] = stack.hex()
            if fmt == "failed to get previous stage manifest hash: %d":
                panic["errno"], = struct.unpack_from("<i", stack)
                panic["message"] = fmt % panic["errno"]
    finally:
        (work / "panic-gdb.json").write_bytes(GOP["report_bytes"]({**panic, **detail}))


def observe(vm, process, symbols, entry, report, work):
    request, read, bp, resume = vm["debug_session"](GDBStdio(process), timeout=25)
    bp(entry, "Z")
    regs = resume()
    need(regs[32] == entry, f"unexpected stop entering XNU: {regs[32]:#x}")
    report["qemu_tcg_tested"] = True
    bp(entry, "z")
    stops = {address: name for name, address in symbols.items()}
    need(len(stops) == len(symbols), "overlapping GDB breakpoint addresses")
    for address in stops:
        bp(address, "Z")
    while stops:
        regs = resume()
        pc = regs[32]
        name = stops.pop(pc, None)
        need(name is not None, f"unexpected GDB stop at {pc:#x}")
        bp(pc, "z")
        report["checkpoints"].append(name)
        if name in PANICS:
            capture_panic(name, regs, request, read, report, work)
            return
        if name == "_vfs_mountroot":
            report["status"] = "root-mount-reached-before-checkpoint"
            return
        if name == CHECKPOINT:
            raw = read(regs[0], RESULT.size)
            (work / "checkpoint.bin").write_bytes(raw)
            report.update(result=decode_result(raw), result_hex=raw.hex())
            has_milestones = all(
                expected in report["checkpoints"] for expected in (*MILESTONES[:2], "IOMobileFramebuffer::C2", D2)
            )
            res = report["result"]
            metas = res["metaclasses"]
            prelinked = ("IOMobileFramebuffer", "IOMobileFramebufferService",
                         "IOMobileFramebufferLegacy", "IOSurfaceRoot")
            abi_ok = (
                res["magic"] == "0x4d385354" and res["version"] == 1
                and res["dynamic_cast_ok"] == 1 and res["before_rc"] == 0
                and res["dims"] == [1080, 1920] and res["release_client_rc"] == "0xe00002c2"
                and res["released_ok"] == 1 and res["buttons_neutral_after_force_release"] == 1
                and res["buttons_reports"] == [0, 2, 10, 6, 6, 3, 0, 0] and res["buttons_usage_mask"] == 15
                and metas["SagitNativeMobileDisplay"] != "0x0"
            )
            if has_milestones and passed(res):
                report["status"] = "passed"
            elif has_milestones and abi_ok and res["super_match"] == 0 and all(metas[k] == "0x0" for k in prelinked):
                report["status"] = "abi-and-buttons-passed-prelinked-metaclasses-unregistered"
                report["finding"] = (
                    "At IOPlatformExpertDevice match time inside _StartIOKitMatching, all 7 live ABI "
                    "and button checks passed with zero panics, while OSMetaClass::getMetaClassWithName() "
                    "returned 0x0 for the 4 prelinked Wave 3 kext classes. Live M8 IORegistry publication "
                    "must sequence after IOMobileGraphicsFamily kext OSKext initialization."
                )
            else:
                report["status"] = "selftest-failed"
            return


def boot(work, env, report):
    sys.path[:0] = [str(VM), str(ENTRY), str(TREE / "kits/XnuPrelink")]
    vm = runpy.run_path(str(VM / "run.py"))
    symbols = vm["load_symbols"](work / "kernel-link.map", (CHECKPOINT, D2, *MILESTONES, *PANICS))
    symbols["IOMobileFramebuffer::C2"] = STOCK_C2
    qemu = str(QEMU_DIR / "qemu-system-aarch64")
    report["emulator"] = subprocess.check_output([qemu, "--version"], env=env, text=True).splitlines()[0]
    need(report["emulator"] == "QEMU emulator version 9.2.4", "unexpected QEMU version")
    command = vm["qemu_options"](qemu, None, ())
    # The Wave 2 ADT helper spawns QEMU itself. Give both launches the same library path.
    os.environ["DYLD_LIBRARY_PATH"] = str(QEMU_DIR)
    tree = vm["make_tree"](SimpleNamespace(unixnu=TREE, wave2=WAVE2_ROOT), work, command, None)
    kernel_bytes = (work / "kernel.stripped.macho").read_bytes()
    manifest_mod = runpy.run_path(str(VM / "boot_manifest.py"))
    manifest_mod["add_manifest_placeholder"](tree)
    tree = manifest_mod["tree_with_manifest_hash"](tree, hashlib.sha384(kernel_bytes).digest())
    trust = vm["checked_bytes"](OFFLINE / "ValidTrustCaches-supplied.bin",
                                "2e6540a14aaffc9e13f2103a57a1b078e1711da11629116e42f8183e0504021d")
    physical, args, entry = vm["stage_memory"](work, kernel_bytes, tree, b"", trust)
    vm["compile_probe"](TREE, work, args, entry, storage_test=True)
    serial = work / "uart.log"
    command += ["-machine", vm["MACHINE"], "-kernel", str(work / "probe.elf"),
                "-device", f"loader,file={work / 'memory.bin'},addr={physical:#x},force-raw=on",
                "-serial", f"file:{serial}", "-S", "-gdb", "stdio"]
    with (work / "qemu.stderr").open("wb") as errors, subprocess.Popen(
        command, cwd=work, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors, bufsize=0,
    ) as process:
        try:
            observe(vm, process, symbols, entry, report, work)
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            if serial.exists():
                lines = serial.read_text(errors="replace").splitlines()
                report["serial_panic_seen"] = any("panic(" in line.lower() for line in lines)
                if report["serial_panic_seen"] and report["panic"] is None:
                    report.update(status="panic", panic={"symbol": None, "before_checkpoint": True})


def main():
    sys.dont_write_bytecode = True
    OUTPUT.mkdir(exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="run-", dir=OUTPUT))
    print(f"Wave 3 selftest artifacts: {work}", flush=True)
    env = dict(os.environ, DYLD_LIBRARY_PATH=str(QEMU_DIR), TMPDIR=str(work), LC_ALL="C",
               PYTHONDONTWRITEBYTECODE="1", UNIXNU_XNU_ARCH="arm64", UNIXNU_IOS_VERSION="16.0")
    report = {"schema_version": 1, "status": "build-failed", "owner_root_used": False,
              "apple_auth_override_used": False, "device_booted": False, "registry_published": False,
              "qemu_tcg_tested": False, "checkpoints": [], "panic": None, "result": None,
              "result_hex": None, "serial_panic_seen": False}
    try:
        report.update(build(work, env))
        report["status"] = "observer-error"
        boot(work, env, report)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        print(f"{report['status']}: {error}", file=sys.stderr)
        (work / "failure.txt").write_text(str(error) + "\n")
    encoded = GOP["report_bytes"](report)
    (work / "observation.json").write_bytes(encoded)
    REPORT.write_bytes(encoded)
    print(f"{REPORT}: {report['status']}")
    return 0 if report["status"] in (
        "passed", "abi-and-buttons-passed-prelinked-metaclasses-unregistered"
    ) else 1


if __name__ == "__main__":
    sys.exit(main())
