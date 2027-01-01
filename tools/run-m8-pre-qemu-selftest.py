#!/usr/bin/env python3
"""Build and observe the 20H392 display and buttons selftest before root mounting."""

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
import time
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
STOCK_FB_META = "0xfffffff006a41358"
STOCK_UC_START = 0xfffffff004c0b5f8
STOCK_UC_EXTERNAL_METHOD = 0xfffffff004c0d2a0
STOCK_UC_STOP = 0xfffffff004c0b71c
STOCK_UC_RELEASE_CLIENT_RETURN = 0xfffffff004c0b808  # First instruction after slot 193 returns.
D2 = "__ZN19IOMobileFramebufferD2Ev"
PANICS = ("_panic", "_panic_with_options", "_DebuggerTrapWithState")
MILESTONES = ("_StartIOKitMatching", "_IOKitBSDInit", "_vfs_mountroot")
UC_MILESTONES = ("IOMobileFramebufferUserClient::start", "IOMobileFramebufferUserClient::externalMethod",
                 "IOMobileFramebufferUserClient::stop")
EXPECTED_CHECKPOINTS = (*MILESTONES[:2], "IOMobileFramebuffer::C2", *UC_MILESTONES, D2, CHECKPOINT)
METACLASSES = ("IOMobileFramebuffer", "IOMobileFramebufferService", "IOMobileFramebufferLegacy",
               "IOMobileFramebufferUserClient", "IOSurfaceRoot", "SagitNativeMobileDisplay")
RESULT = struct.Struct("<II2I6Q21I9B")
assert RESULT.size == 157
PRESTAGE_FIELDS = (
    "trust_model", "apple_personalization_claimed", "signature_algorithm", "manifest_magic",
    "manifest_version", "public_key_modulus_sha256", "prestage_elf_sha256",
)
PRESTAGE_FAILURES = ("PRESTAGE: pre-XNU volume probe failed", "PRESTAGE: refusing to enter XNU")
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

    def __init__(self, process, timeout=180):
        self.process = process
        self.timeout = timeout
        self.prestage_serial = None

    def settimeout(self, seconds):
        self.timeout = seconds

    def sendall(self, data):
        self.process.stdin.write(data)

    def recv(self, size):
        deadline = time.monotonic() + self.timeout
        while (remaining := deadline - time.monotonic()) > 0:
            interval = min(remaining, 1) if self.prestage_serial else remaining
            ready, _, _ = select.select([self.process.stdout], [], [], interval)
            if ready:
                return self.process.stdout.read(size)
            if self.prestage_serial and self.prestage_serial.is_file():
                lines = self.prestage_serial.read_text(errors="replace").splitlines()
                for failure in PRESTAGE_FAILURES:
                    if failure in lines:
                        raise RuntimeError(failure)
        raise TimeoutError("QEMU GDB timed out")


def decode_result(raw):
    magic, version, iosurface_rc, iomgfx_rc, *fields = RESULT.unpack(raw)
    metas = dict(zip(METACLASSES, (hex(value) for value in fields[:6])))
    (super_match, cast_ok, fb_registry_attached, fb_registry_matched, fb_registry_provider_match,
     fb_registry_cleaned, iosurface_root_published, uc_open, uc_meta_match, uc_provider_match,
     uc_dims, uc_dims_output_count, uc_width, uc_height, uc_close, before, width, height,
     release_client, released, neutral) = fields[6:27]
    return {
        "magic": f"{magic:#010x}", "version": version, "metaclasses": metas,
        "iosurface_load_rc": f"{iosurface_rc:#010x}", "iomgfx_load_rc": f"{iomgfx_rc:#010x}",
        "super_match": super_match, "dynamic_cast_ok": cast_ok,
        "fb_registry_attached": fb_registry_attached, "fb_registry_matched": fb_registry_matched,
        "fb_registry_provider_match": fb_registry_provider_match, "fb_registry_cleaned": fb_registry_cleaned,
        "iosurface_root_published": iosurface_root_published,
        "uc_open_rc": f"{uc_open:#010x}", "uc_meta_match": uc_meta_match, "uc_provider_match": uc_provider_match,
        "uc_dims_rc": f"{uc_dims:#010x}", "uc_dims_output_count": uc_dims_output_count,
        "uc_dims": [uc_width, uc_height], "uc_close_rc": f"{uc_close:#010x}",
        "before_rc": before, "dims": [width, height], "release_client_rc": f"{release_client:#010x}",
        "released_ok": released, "buttons_neutral_after_force_release": neutral,
        "buttons_reports": fields[27:35], "buttons_usage_mask": fields[35],
    }


def userclient_passed(result):
    return (result["uc_open_rc"] == result["uc_dims_rc"] == result["uc_close_rc"] == "0x00000000"
            and result["uc_meta_match"] == result["uc_provider_match"] == 1
            and result["uc_dims_output_count"] == 2 and result["uc_dims"] == [1080, 1920])


def passed(result):
    metas = result["metaclasses"]
    values = metas.values()
    return (result["magic"] == "0x4d385354" and result["version"] == 4
            and result["iosurface_load_rc"] == result["iomgfx_load_rc"] == "0x00000000"
            and set(metas) == set(METACLASSES) and len(set(values)) == 6
            and all(len(pointer) == 18 and pointer.startswith("0xfffffff0") and int(pointer, 16) != 0
                    for pointer in values)
            and metas["IOMobileFramebuffer"] == STOCK_FB_META
            and result["super_match"] == result["dynamic_cast_ok"] == result["released_ok"] == 1
            and result["fb_registry_attached"] == result["fb_registry_matched"] == 1
            and result["fb_registry_provider_match"] == result["fb_registry_cleaned"] == 1
            and result["iosurface_root_published"] == 1
            and userclient_passed(result)
            and result["before_rc"] == 0 and result["dims"] == [1080, 1920]
            and result["release_client_rc"] == "0xe00002c2"
            and result["buttons_reports"] == [0, 2, 10, 6, 6, 3, 0, 0]
            and result["buttons_usage_mask"] == 15 and result["buttons_neutral_after_force_release"] == 1)


def gdb_registers(regs, request):
    names = [f"x{i}" for i in range(31)] + ["sp", "pc"]
    registers = {reg: hex(value) for reg, value in zip(names, regs)}
    # The g packet includes PSTATE after the 33 general-purpose registers.
    registers["cpsr"] = hex(struct.unpack_from("<I", bytes.fromhex(request("g")), 33 * 8)[0])
    return registers


def capture_panic(name, regs, request, read, report, work):
    caller = regs[30] - 4
    plan = WAVE2["load_json"](work / "kernel.json")
    module = next((item["module"] for item in plan["extents"]
                   if item["va"] <= caller < item["va"] + item["size"]), None)
    panic = {"symbol": name, "pc": hex(regs[32]), "caller": hex(caller), "module": module,
             "before_checkpoint": CHECKPOINT not in report["checkpoints"]}
    report.update(status="panic", panic=panic)

    detail = {"registers": gdb_registers(regs, request)}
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


def observe(vm, process, symbols, prestage, report, work):
    timeout = prestage["timeout"]
    connection = GDBStdio(process, timeout=timeout)
    connection.prestage_serial = work / "uart.log"
    request, read, bp, resume = vm["debug_session"](connection, timeout=timeout)
    entry = prestage["entry_pa"]
    bp(entry, "Z")
    regs = resume()
    need(regs[32] == entry, f"unexpected stop entering XNU: {regs[32]:#x}")
    connection.prestage_serial = None
    report["qemu_tcg_tested"] = True
    bp(entry, "z")
    stops = {address: name for name, address in symbols.items()}
    need(len(stops) == len(symbols), "overlapping GDB breakpoint addresses")
    release_return = "IOMobileFramebufferUserClient::stop/releaseClientState return"
    need(STOCK_UC_RELEASE_CLIENT_RETURN not in stops, "overlapping stop-time return breakpoint")
    stops[STOCK_UC_RELEASE_CLIENT_RETURN] = release_return
    for address in stops:
        bp(address, "Z")
    observations = {}
    release_rc = None
    while stops:
        regs = resume()
        pc = regs[32]
        name = stops.pop(pc, None)
        registers = gdb_registers(regs, request)
        observations[name or f"unexpected stop at {pc:#x}"] = registers
        (work / "checkpoints-gdb.json").write_bytes(GOP["report_bytes"](observations))
        need(name is not None, f"unexpected GDB stop at {pc:#x}")
        bp(pc, "z")
        if name == release_return:
            need(report["checkpoints"] == list(EXPECTED_CHECKPOINTS[:6]), "out-of-order stop-time return")
            release_rc = regs[0] & 0xffffffff
            if release_rc != 0:
                report["status"] = "selftest-failed"
                raise RuntimeError(f"stock stop() releaseClientState returned {release_rc:#010x}")
            continue
        report["checkpoints"].append(name)
        if name in PANICS:
            capture_panic(name, regs, request, read, report, work)
            return
        if name == "_vfs_mountroot":
            report["status"] = "root-mount-reached-before-checkpoint"
            return
        if name in UC_MILESTONES:
            expected = EXPECTED_CHECKPOINTS[:len(report["checkpoints"])]
            if tuple(report["checkpoints"]) != expected:
                report["status"] = "selftest-failed"
                raise RuntimeError(f"out-of-order UserClient breakpoint: {name} at {pc:#x}")
        if name == CHECKPOINT:
            raw = read(regs[0], RESULT.size)
            (work / "checkpoint.bin").write_bytes(raw)
            report.update(result=decode_result(raw), result_hex=raw.hex())
            has_milestones = tuple(report["checkpoints"]) == EXPECTED_CHECKPOINTS
            res = report["result"]
            report["userclient_verified"] = bool(
                all(name in report["checkpoints"] for name in UC_MILESTONES) and userclient_passed(res)
            )
            report["registry_published"] = bool(
                res["fb_registry_attached"] == 1 and res["fb_registry_matched"] == 1
                and res["fb_registry_provider_match"] == 1 and res["fb_registry_cleaned"] == 1
            )
            report["status"] = "passed" if has_milestones and release_rc == 0 and passed(res) else "selftest-failed"
            load_results = {"com.apple.iokit.IOSurface": res["iosurface_load_rc"],
                            "com.apple.iokit.IOMobileGraphicsFamily": res["iomgfx_load_rc"]}
            if any(rc != "0x00000000" for rc in load_results.values()):
                detail = {"results": load_results, "checkpoint_caller": hex(regs[30] - 4),
                          "registers": registers}
                (work / "kext-load-gdb.json").write_bytes(GOP["report_bytes"](detail))
            return


def boot(work, env, report):
    sys.path[:0] = [str(VM), str(ENTRY), str(TREE / "kits/XnuPrelink")]
    vm = runpy.run_path(str(VM / "run.py"))
    symbols = vm["load_symbols"](work / "kernel-link.map", (CHECKPOINT, D2, *MILESTONES, *PANICS))
    symbols["IOMobileFramebuffer::C2"] = STOCK_C2
    symbols["IOMobileFramebufferUserClient::start"] = STOCK_UC_START
    symbols["IOMobileFramebufferUserClient::externalMethod"] = STOCK_UC_EXTERNAL_METHOD
    symbols["IOMobileFramebufferUserClient::stop"] = STOCK_UC_STOP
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
    # The Wave 2 ADT helper spawns QEMU itself. Give both launches the same library path.
    os.environ["DYLD_LIBRARY_PATH"] = str(QEMU_DIR)
    command = vm["qemu_options"](qemu, disk, windows)
    tree = vm["make_tree"](SimpleNamespace(unixnu=TREE, wave2=WAVE2_ROOT), work, command,
                           windows[0]["volume_uuid"])
    kernel_bytes = (work / "kernel.stripped.macho").read_bytes()
    prestage = vm["prepare_prestage"](TREE, work, kernel_bytes, tree, data, trust)
    pr = prestage["report"]
    (work / "prestage.json").write_bytes(GOP["report_bytes"](pr))
    report["prestage"] = {"verified": False, **{field: pr[field] for field in PRESTAGE_FIELDS}}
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
            cntfrq_ok = "ENTRY-PROBE: CNTFRQ=0x0000000003b9aca0" in lines
            prestage_accepted = any("PRESTAGE: accepted manifest " in line for line in lines)
            report["prestage"]["verified"] = bool(prestage_accepted and cntfrq_ok)
            report["serial_panic_seen"] = any("panic(" in line.lower() for line in lines)
            if report["serial_panic_seen"] and report["panic"] is None:
                report.update(status="panic", panic={"symbol": None, "before_checkpoint": True})
            if report["status"] == "passed" and not report["prestage"]["verified"]:
                report["status"] = "prestage-not-verified"


def main():
    sys.dont_write_bytecode = True
    OUTPUT.mkdir(exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="run-", dir=OUTPUT))
    print(f"Wave 3 selftest artifacts: {work}", flush=True)
    os.environ["TMPDIR"] = str(work)
    env = dict(os.environ, DYLD_LIBRARY_PATH=str(QEMU_DIR), TMPDIR=str(work), LC_ALL="C",
               PYTHONDONTWRITEBYTECODE="1", UNIXNU_XNU_ARCH="arm64", UNIXNU_IOS_VERSION="16.0")
    report = {"schema_version": 1, "status": "build-failed", "owner_root_used": False,
              "apple_auth_override_used": False, "device_booted": False, "registry_published": False,
              "userclient_verified": False,
              "qemu_tcg_tested": False, "checkpoints": [], "panic": None, "result": None,
              "result_hex": None, "serial_panic_seen": False, "prestage": None}
    try:
        owner_key = Path(os.environ.get("MI6_OWNER_ROOT_KEY") or "~/.config/mi6-owner-root/owner.pem").expanduser()
        owner_key.open("rb").close()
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
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
