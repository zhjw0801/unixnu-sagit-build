#!/usr/bin/env python3
"""Build and observe the quad 20H392 Wave 3 IOSurface, display, buttons and digitizer probe."""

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
sys.dont_write_bytecode = True
UNIFIED = runpy.run_path(str(HERE / "run-m8-pre-unified-qemu.py"))
HID = UNIFIED["HID"]
BASELINE = HID["BASELINE"]
GOP, MOBILE, WAVE2, WAVE3 = (BASELINE[name] for name in ("GOP", "MOBILE", "WAVE2", "WAVE3"))
OFFLINE, TREE, OBJ, VM, QEMU_DIR = (BASELINE[name] for name in ("OFFLINE", "TREE", "OBJ", "VM", "QEMU_DIR"))
WAVE2_BASE = HID["WAVE2_BASE"]
FEED, FEED_REVISION = HID["FEED"], HID["FEED_REVISION"]
DISPLAY_BINDINGS, BUTTONS = BASELINE["DISPLAY_BINDINGS"], BASELINE["BUTTONS"]
OUTPUT = OFFLINE / "qemu-wave3-quad-selftest"
REPORT = ROOT / "reports/m8-pre-20h392-quad-qemu.json"
PROBE = HERE / "sagit-m8-pre-quad-qemu-probe.cpp"
OWNER_PIN = HERE / "qemu-20h392/owner_root.json"
CHECKPOINT = "_sagit_m8_pre_quad_checkpoint"
RESULT_SYMBOL = "_sagit_m8_pre_quad_result"
D2, MILESTONES, PANICS = BASELINE["D2"], BASELINE["MILESTONES"], BASELINE["PANICS"]
EXPECTED_CHECKPOINTS = (*BASELINE["EXPECTED_CHECKPOINTS"][:-1], CHECKPOINT)
MOUNTROOT = MILESTONES[-1]
STOCK_BREAKPOINTS = dict(zip(
    ("IOMobileFramebuffer::C2", *BASELINE["UC_MILESTONES"]),
    (BASELINE["STOCK_C2"], BASELINE["STOCK_UC_START"],
     BASELINE["STOCK_UC_EXTERNAL_METHOD"], BASELINE["STOCK_UC_STOP"]),
))
PRESTAGE_FIELDS, PRESTAGE_FAILURES = HID["PRESTAGE_FIELDS"], HID["PRESTAGE_FAILURES"]
need, sha, report_bytes = HID["need"], HID["sha"], HID["report_bytes"]
PERSONALITY = BASELINE["PERSONALITY"].replace("SagitM8PreSelftest", "SagitM8PreQuadProbe")

HEAD_FIELDS = ("magic", "version", "status", "iosurface_load_rc", "iomgfx_load_rc")
METACLASSES = UNIFIED["METACLASSES"]
RESULT_FIELDS = (
    *UNIFIED["RESULT_FIELDS"],
    "surf_registry_coexisted", "surf_uc_terminated", "surf_registry_cleaned", "fb_uc_terminated",
    "btn_device_registry_cleaned", "touch_begin_rc", "touch_digitizer_ready", "touch_interface_found",
    "touch_service_started", "touch_provider_match", "touch_registry_matched",
    "touch_wrong_usage_rejected", "hid_services_distinct", "coexisted_all_four", "touch_client_opened",
    "touch_client_closed", "touch_frames_submitted", "touch_events_received", "touch_events_enqueued",
    "touch_payload_bytes_ok", "touch_registry_cleaned", "touch_digitizer_stopped",
    "touch_device_registry_cleaned", "touch_interface_registry_cleaned", "touch_submit_rc",
)
RESULT_HEADER_SIZE = len(HEAD_FIELDS) + len(METACLASSES)
RESULT_BODY_END = RESULT_HEADER_SIZE + len(RESULT_FIELDS)
RESULT = struct.Struct("<5I7Q64I16H16H16B4B4B4B")
assert len(METACLASSES) == 7 and len(RESULT_FIELDS) == 64 and RESULT.size == 424
HEX_FIELDS = (*UNIFIED["HEX_FIELDS"], "touch_begin_rc", "touch_submit_rc")
TOUCH_COLUMNS = ("touch_event_types", "touch_child_counts", "touch_active_flags")
EXPECTED_RESULT = {
    **dict.fromkeys(RESULT_FIELDS, 1),
    **UNIFIED["EXPECTED_RESULT"],
    "magic": "0x4d385144", "touch_begin_rc": "0x00000000", "touch_submit_rc": "0x00000000",
    "touch_frames_submitted": 5, "touch_events_received": 4, "touch_events_enqueued": 4,
    "touch_payload_bytes_ok": 4, "touch_event_types": [11, 11, 11, 11],
    "touch_child_counts": [2, 2, 2, 1], "touch_active_flags": [1, 1, 1, 0],
}
DIGITIZER_EXPORTS = tuple(f"_sagit_digitizer_{name}" for name in ("begin", "ready", "submit", "end"))


def source_hashes():
    sources = UNIFIED["source_hashes"]()
    for path in (Path(__file__), PROBE, ROOT / "drivers/SagitTouchEventService.cpp",
                 ROOT / "drivers/SagitTouchEventService.h"):
        sources[str(path.relative_to(ROOT))] = sha(path)
    return sources


def compile_inputs(work, env):
    # Use the Wave 13 event-stack compile record for the HID units and quad probe.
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
    headers = generate_headers(FEED, work, sdk, HID["IIG_TYPES"])
    family = FEED / "IOHIDFamily"
    system = FEED / "IOHIDSystem"
    drivers = HID["DRIVERS"]
    includes = (headers, STORAGE_HEADERS, family, system, headers / "IOKit/hidsystem",
                XNU / "osfmk", XNU / "osfmk/arm64", system / "IOHIDDescriptorParser", drivers)
    flags = ("-std=gnu++17", "-idirafter", str(sdk_headers), "-include", str(drivers / "SagitHIDKeys.h"),
             "-DSAGIT_SOURCE_IOHID=1", "-DSAGIT_SOURCE_EVENTS=1",
             f"-ffile-prefix-map={work}=/sagit-buttons", f"-ffile-prefix-map={FEED}=/IOHIDFamily")
    sources = [family / f"{unit}.cpp" for unit in HID["EVENT_UNITS"][:-1]]
    sources.extend((
        work / "IOHIDEventService.iig.cpp",
        adapt_touch_service(family / "IOHIDEventService.cpp", work),
        drivers / "SagitButtonsDevice.cpp",
        drivers / "SagitButtonEventService.cpp",
        drivers / "SagitTouchEventService.cpp",
        PROBE,
    ))
    record = compile_record()
    objects = []
    for source in sources:
        obj = work / source.with_suffix(".o").name
        compile_object(record, source, obj, includes=includes, flags=flags)
        objects.append(obj)

    # Use the Wave 12 iPhoneOS compile recipe for display and kernel configuration.
    recipe = WAVE2["load_json"](TREE / GOP["RECIPE"])
    args = SimpleNamespace(tree=TREE, out=work, legacy_abi_dir=None)
    private = work / GOP["private_recipe"](args, recipe)
    iphone_sdk = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "--show-sdk-path"], text=True).strip()
    config = work / "KernelConfigTables.cpp"
    original = (WAVE2_BASE / config.name).read_text()
    anchor = '    "   {"\n    "     \'IOClass\'         = IOPanicPlatform;"'
    need(original.count(anchor) == 1 and "SagitM8PreQuadProbe" not in original,
         "unexpected stock VM configuration")
    config.write_text(original.replace(anchor, PERSONALITY + anchor))
    display = work / "SagitNativeMobileDisplay.o"
    config_object = work / "KernelConfigTables.o"
    config_recipe = WAVE2["load_json"](OBJ / "iokit/DEVELOPMENT/KernelConfigTables.cpo.json")
    for source, dest, compile_recipe in ((MOBILE["SOURCE"], display, recipe),
                                          (config, config_object, config_recipe)):
        command = GOP["compile_argv"](args, compile_recipe, private, iphone_sdk,
                                      recipe["arguments"][0], source, dest)
        subprocess.run([*command, "-I", drivers, f"-fdebug-prefix-map={work}=."],
                       cwd=work, env=env, check=True)
    vtable = MOBILE["verify_object"](display)["vtable"]
    need(vtable["total"] == 252, "unexpected display vtable slot count")
    return [display, *objects], config_object, vtable


def build(work, env):
    objects, config_object, vtable = compile_inputs(work, env)
    need(all(obj.name != "SagitDigitizer.o" for obj in objects), "duplicate digitizer link input")
    native = UNIFIED["link"](work, env, objects, config_object)
    expected_digitizer = str(TREE / "build/sagit-hid/libSagitIOHID.a") + "(SagitDigitizer.o)"
    digitizer_providers = GOP["live_link_symbols"](work / "kernel-link.map", set(DIGITIZER_EXPORTS))
    need(digitizer_providers == dict.fromkeys(DIGITIZER_EXPORTS, [expected_digitizer]),
         f"unexpected digitizer symbol providers: {digitizer_providers}")
    check_undefined = UNIFIED["check_undefined"]
    undefined = {native.name: check_undefined(native, work, env)}
    profile = WAVE2["load_json"](WAVE3["REPORT"])
    stock = GOP["STOCK"]
    need(sha(stock) == WAVE3["KC_SHA256"], "unexpected 20H392 stock kernelcache")
    kernel = work / "kernel.macho"
    plan_path = WAVE2["prelink"](TREE / "kits/XnuPrelink/emit_prelink.py", native, stock, profile["roots"],
                                WAVE3["SLIDE"], WAVE3["AMFI"], WAVE3["EARLY_INIT"][WAVE3["AMFI"]],
                                kernel, work, env)
    plan = WAVE2["load_json"](plan_path)
    components = sorted(WAVE3["components"](plan, "Wave 3 quad QEMU selftest"))
    need(len(components) == 27 and components == sorted(profile["components"]), "Wave 3 components changed")
    need(plan["slide"] == WAVE3["SLIDE"] and plan["early_security_initializers"] == WAVE3["EARLY_INIT"],
         "Wave 3 security initializer changed")
    baseline = WAVE2["load_json"](MOBILE["WAVE3_MANIFEST"])
    for name in ("original_sha256", "original_executable_sha256"):
        need(plan[name] == baseline[name], f"Wave 3 {name} changed")
    need(plan["native_sha256"] == sha(native) and plan["candidate_sha256"] == sha(kernel),
         "Wave 3 build outputs do not match the prelink plan")
    undefined[kernel.name] = check_undefined(kernel, work, env)
    stripped = work / "kernel.stripped.macho"
    for script in (BASELINE["STRIP"], HERE / "rebase-sagit-sections.py"):
        subprocess.run([sys.executable, "-B", script, kernel, stripped], cwd=work, env=env, check=True)
    return {
        "components": components, "component_count": len(components), "slide": plan["slide"],
        "early_security_initializers": plan["early_security_initializers"],
        "iohid_source_revision": FEED_REVISION, "source_sha256": source_hashes(),
        "stock_wave2_link_map_sha256": sha(WAVE2_BASE / "kernel-link.map"),
        "display_bindings_archive_sha256": sha(DISPLAY_BINDINGS), "buttons_archive_sha256": sha(BUTTONS),
        "digitizer_symbol_provider": "libSagitIOHID.a(SagitDigitizer.o)",
        "undefined_symbol_counts": undefined,
        "vtable": {"total": vtable["total"], "slots": {
            str(slot): vtable["slots"][str(slot)]["method"] for slot in MOBILE["METHODS"]
        }},
    }


def decode_result(raw):
    fields = RESULT.unpack(raw)
    head_end = len(HEAD_FIELDS)
    result = dict(zip(HEAD_FIELDS, fields[:head_end]))
    result["metaclasses"] = dict(zip(METACLASSES, (hex(value) for value in fields[head_end:RESULT_HEADER_SIZE])))
    result.update(zip(RESULT_FIELDS, fields[RESULT_HEADER_SIZE:RESULT_BODY_END]))
    for name in HEX_FIELDS:
        result[name] = f"{result[name]:#010x}"
    samples = fields[RESULT_BODY_END:]
    events = zip(samples[:16], samples[16:32], samples[32:48])
    result["events"] = [list(event) for event in events][:result["btn_events_received"]]
    for index, name in enumerate(TOUCH_COLUMNS):
        start = 48 + index * 4
        result[name] = list(samples[start:start + 4])[:result["touch_events_received"]]
    return result


def encode_result(result):
    fields = (result[name] for name in (*HEAD_FIELDS, *RESULT_FIELDS))
    head = (int(value, 16) if isinstance(value, str) else value for value in fields)
    meta = [int(result["metaclasses"][name], 16) for name in METACLASSES]
    event_slots = [*result["events"], *([[0, 0, 0]] * (16 - len(result["events"])))]
    flat_events = [value for column in zip(*event_slots) for value in column]
    touch = []
    for name in TOUCH_COLUMNS:
        values = result[name]
        touch.extend([*values, *([0] * (4 - len(values)))])
    numbers = list(head)
    return RESULT.pack(*numbers[:len(HEAD_FIELDS)], *meta, *numbers[len(HEAD_FIELDS):], *flat_events, *touch)


def result_failures(result, raw):
    failures = [f"{key}: expected {expected!r}, got {result[key]!r}"
                for key, expected in EXPECTED_RESULT.items() if result[key] != expected]
    metas = result["metaclasses"]
    if (len(set(metas.values())) != 7
            or not all(len(value) == 18 and value.startswith("0xfffffff0") for value in metas.values())
            or metas["IOMobileFramebuffer"] != BASELINE["STOCK_FB_META"]):
        failures.append(f"unexpected live metaclasses: {metas}")
    if encode_result(result) != raw:
        failures.append("result has noncanonical event padding")
    return failures


def record_result(raw, report, work):
    (work / "checkpoint.bin").write_bytes(raw)
    report.update(result=decode_result(raw), result_hex=raw.hex())


def observe(vm, process, symbols, result_address, prestage, report, work):
    timeout = prestage["timeout"]
    connection = BASELINE["GDBStdio"](process, timeout=timeout)
    connection.prestage_serial = work / "uart.log"
    request, read, breakpoint, resume = vm["debug_session"](connection, timeout=timeout)
    entry = prestage["entry_pa"]
    breakpoint(entry, "Z")
    regs = resume()
    need(regs[32] == entry, f"unexpected stop entering XNU: {regs[32]:#x}")
    connection.prestage_serial = None
    report["qemu_tcg_tested"] = True
    breakpoint(entry, "z")
    observations = {"XNU entry": BASELINE["gdb_registers"](regs, request)}
    gdb_log = work / "checkpoints-gdb.json"
    gdb_log.write_bytes(report_bytes(observations))
    mode = int(observations["XNU entry"]["cpsr"], 16) & 0x1f
    need(mode in (0x4, 0x5), f"XNU handoff did not enter EL1, PSTATE mode {mode:#x}")
    report["prestage"]["handoff_el"] = 1

    stops = {address: name for name, address in symbols.items()}
    need(len(stops) == len(symbols), "overlapping GDB breakpoint addresses")
    for address in stops:
        breakpoint(address, "Z")
    while stops:
        regs = resume()
        pc = regs[32]
        name = stops.pop(pc, None)
        registers = BASELINE["gdb_registers"](regs, request)
        observations[name or f"unexpected stop at {pc:#x}"] = registers
        gdb_log.write_bytes(report_bytes(observations))
        need(name is not None, f"unexpected GDB stop at {pc:#x}")
        breakpoint(pc, "z")
        report["checkpoints"].append(name)
        if name in PANICS:
            HID["capture_panic"](name, regs, registers, read, report, work)
            try:
                record_result(read(result_address, RESULT.size), report, work)
            except (OSError, RuntimeError, ValueError) as error:
                (work / "partial-result-error.txt").write_text(str(error) + "\n")
            return
        if name == CHECKPOINT:
            raw = read(regs[0], RESULT.size)
            record_result(raw, report, work)
            failures = result_failures(report["result"], raw)
            required = tuple(name for name in report["checkpoints"] if name != MOUNTROOT)
            if required != EXPECTED_CHECKPOINTS:
                failures.append(f"required checkpoint sequence: expected {EXPECTED_CHECKPOINTS!r}, got {required!r}")
            constructor = observations.get("IOMobileFramebuffer::C2")
            destructor = observations.get(D2)
            if not constructor or not destructor or constructor["x0"] != destructor["x0"]:
                failures.append("display constructor and destructor were not observed for the same instance")
            if regs[0] != result_address:
                failures.append("checkpoint argument does not point to the quad result")
            report["validation_failures"] = failures
            report["status"] = "selftest-failed" if failures else "passed"
            return


def boot(work, env, report):
    sys.path[:0] = [str(VM), str(BASELINE["ENTRY"]), str(TREE / "kits/XnuPrelink")]
    vm = runpy.run_path(str(VM / "run.py"))
    symbols = vm["load_symbols"](work / "kernel-link.map", (CHECKPOINT, RESULT_SYMBOL, D2, *MILESTONES, *PANICS))
    result_address = symbols.pop(RESULT_SYMBOL)
    symbols.update(STOCK_BREAKPOINTS)
    qemu = str(QEMU_DIR / "qemu-system-aarch64")
    report["emulator"] = subprocess.check_output([qemu, "--version"], env=env, text=True).splitlines()[0]
    need(report["emulator"] == "QEMU emulator version 9.2.4", "unexpected QEMU version")
    baseline = WAVE2["load_json"](vm["BASELINE"])
    layout = baseline["shngroot_v1"]
    windows = layout["windows"]
    disk = OFFLINE / "stage3-20H392/userdata-root.img"
    need(disk.is_file() and disk.stat().st_size == layout["image_bytes"], "wrong SHNGROOT file")
    need(sha(disk) == layout["image_sha256"], "unexpected SHNGROOT digest")
    data = vm["checked_bytes"](OFFLINE / "owner-data-20H392-32.cdr",
                               baseline["owner_data_readback"]["owner-data-20H392-32"]["sha256"])
    trust = vm["checked_bytes"](OFFLINE / "ValidTrustCaches-supplied.bin",
                                baseline["wave2_transport"]["readback_sha256"]["kernel.macho.trustcache"])
    command = vm["qemu_options"](qemu, disk, windows)
    tree = vm["make_tree"](SimpleNamespace(unixnu=TREE, wave2=BASELINE["WAVE2_ROOT"]), work, command,
                           windows[0]["volume_uuid"])
    prestage = vm["prepare_prestage"](TREE, work, (work / "kernel.stripped.macho").read_bytes(), tree, data, trust)
    attestation = prestage["report"]
    (work / "prestage.json").write_bytes(report_bytes(attestation))
    report["prestage"] = {"verified": False, **{field: attestation[field] for field in PRESTAGE_FIELDS}}
    pin = WAVE2["load_json"](OWNER_PIN)
    expected = {"manifest_magic": "SBMAN002", "manifest_version": 2,
                "public_key_modulus_sha256": pin["public_modulus_sha256"],
                **{field: pin[field] for field in ("prestage_elf_sha256", "signature_algorithm",
                                                   "apple_personalization_claimed")}}
    need(all(attestation[field] == value for field, value in expected.items()),
         "pre-stage attestation does not match local pins")

    serial = work / "uart.log"
    command += ["-machine", vm["MACHINE"], "-kernel", str(work / "probe.elf"),
                "-device", f"loader,file={work / 'memory.bin'},addr={prestage['physical']:#x},force-raw=on",
                "-device", f"loader,file={work / 'prestage-manifest.bin'},addr={prestage['manifest_pa']:#x},force-raw=on",
                "-serial", f"file:{serial}", "-S", "-gdb", "stdio"]
    (work / "qemu-command.txt").write_text(shlex.join(command) + "\n")
    with (work / "qemu.stderr").open("wb") as errors, subprocess.Popen(
        command, cwd=work, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors, bufsize=0,
    ) as process:
        try:
            observe(vm, process, symbols, result_address, prestage, report, work)
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            lines = serial.read_text(errors="replace").splitlines() if serial.exists() else []
            accepted = f"PRESTAGE: accepted manifest {prestage['manifest_hash'][:8].hex()}" in lines
            cntfrq_ok = "ENTRY-PROBE: CNTFRQ=0x0000000003b9aca0" in lines
            report["prestage"]["cntfrq_hz"] = 1000000000 if cntfrq_ok else None
            report["prestage"]["verified"] = (accepted and cntfrq_ok and
                report["prestage"].get("handoff_el") == 1 and
                not any(failure in lines for failure in PRESTAGE_FAILURES))
            report["serial_panic_seen"] = any("panic(" in line.lower() for line in lines)
            if report["serial_panic_seen"] and report["panic"] is None:
                report.update(status="panic", panic={"symbol": None,
                                                     "before_checkpoint": CHECKPOINT not in report["checkpoints"]})
            if report["status"] == "passed" and not report["prestage"]["verified"]:
                report["status"] = "prestage-not-verified"


def main():
    OUTPUT.mkdir(exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="run-", dir=OUTPUT))
    print(f"Wave 3 quad QEMU artifacts: {work}", flush=True)
    os.environ.update(TMPDIR=str(work), LC_ALL="C", PYTHONDONTWRITEBYTECODE="1",
                      UNIXNU_XNU_ARCH="arm64", UNIXNU_IOS_VERSION="16.0", DYLD_LIBRARY_PATH=str(QEMU_DIR))
    env = os.environ.copy()
    report = {"schema_version": 1, "status": "build-failed", "owner_root_used": False,
              "apple_auth_override_used": False, "device_booted": False, "qemu_tcg_tested": False,
              "checkpoints": [], "panic": None, "result": None, "result_hex": None,
              "serial_panic_seen": False, "prestage": None, "validation_failures": []}
    try:
        owner_key = Path(os.environ.get("MI6_OWNER_ROOT_KEY") or "~/.config/mi6-owner-root/owner.pem").expanduser()
        owner_key.open("rb").close()
        report.update(build(work, env))
        report["status"] = "observer-error"
        boot(work, env, report)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        if report["status"] == "passed":
            report["status"] = "observer-error"
        print(f"{report['status']}: {error}", file=sys.stderr)
        (work / "failure.txt").write_text(str(error) + "\n")
    for failure in report["validation_failures"]:
        print(failure, file=sys.stderr)
    encoded = report_bytes(report)
    (work / "observation.json").write_bytes(encoded)
    REPORT.write_bytes(encoded)
    artifact_names = ("kernel.native", "kernel.macho", "kernel.stripped.macho", "probe.elf",
                      "prestage-manifest.bin", "checkpoint.bin", "observation.json")
    digests = {name: sha(work / name) for name in artifact_names if (work / name).is_file()}
    (work / "artifact-sha256.json").write_bytes(report_bytes(digests))
    print(f"{REPORT}: {report['status']}")
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
