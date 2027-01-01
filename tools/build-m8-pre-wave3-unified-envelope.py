#!/usr/bin/env python3
"""Build and verify the offline 20H392 Wave 3 static transport envelope."""

import argparse
from collections import Counter
from pathlib import Path
import os
import runpy
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
M7F = ROOT.parent / "worktree-ag-m7f-smp-ram"
HID = runpy.run_path(str(TOOLS / "run-m8-pre-buttons-iohid-qemu.py"))
BASE = HID["BASELINE"]
GOP, MOBILE, WAVE2, WAVE3 = (BASE[name] for name in ("GOP", "MOBILE", "WAVE2", "WAVE3"))
TREE, OBJ, OFFLINE = (BASE[name] for name in ("TREE", "OBJ", "OFFLINE"))
VOLUME = OFFLINE.parent
WAVE2_STATIC = VOLUME / "m7f-smp8-wave2-static"
OUTPUT = VOLUME / "m8-pre-smp8-wave3-unified-static"
REPORT = ROOT / "reports/m8-pre-20h392-smp8-wave3-unified-envelope.json"
WAVE3_STATIC = VOLUME / "m7f-smp8-wave3-static"
SMP8 = VOLUME / "m7f-smp8-896m-hardened-build"
REFERENCE_IMAGE = WAVE3_STATIC / "boot-sagit-m7f-smp8-wave3-transport-test.pad64k.img"
TRANSPORT = "boot-sagit-m8-pre-smp8-wave3-unified-transport-test.pad64k.img"
PATCH = M7F / "rebased/0056-sagit-dwc3-console.patch"
TRUST = OFFLINE / "ValidTrustCaches.bin"
TRUST_STARTUP = WAVE2_STATIC / "trust-startup.o"
TRUST_STARTUP_SHA256 = "a02bbf64eea3a2a198f5dc43c520afcb7c415e17d1605b0b2c5e1222bcc07147"
STORAGE_ARCHIVE_SHA256 = "e5eb7f04f88d29f78fc00c3f629436707092fd1afe9588123b4e40e422af2acc"
WAVE6_ARGS = (
    "-v -enable_kprintf_spam debug=0x14e sagit_wdt=31 rd=md0 armcpu-timer-intid=19 smp=1 cpus=8 "
    "sagit_ufs_probe=1 sagit_input_probe=1 sagit_disp_probe=1 sagit_hid_publish=1 sagit_ufs_media=1"
)
PROBES = {
    "_sagit_ufs_ro_probe_start": "sagit_ufs_ro_probe.o",
    "_sagit_input_probe_start": "sagit_input_probe.o",
    "_sagit_disp_probe_start": "sagit_disp_probe.o",
}
TRUST_SHA256 = "2313ee1a8714c1e6b25cef9214a251ede67fa6eb4db1c33455294403b4126537"
RAMDISK_LIMIT = 36 << 20
FAT_SIZE = 56 << 20
VERIFY = ROOT.parent / "tools/mi6_unattended.py"
FAT_ROOT = "EFI/UniXNU"
PAYLOADS = f"{FAT_ROOT}/Payloads"
need, sha = WAVE2["need"], GOP["sha"]
load_json = WAVE2["load_json"]


def build_env(scratch):
    return dict(os.environ, TMPDIR=str(scratch), PYTHONDONTWRITEBYTECODE="1",
                TZ="UTC", SOURCE_DATE_EPOCH="315532800", UNIXNU_IOS_VERSION="16.0",
                UNIXNU_XNU_ARCH="arm64", MTOOLS_SKIP_CHECK="1", GIT_OPTIONAL_LOCKS="0",
                PATH=f"/opt/homebrew/bin:{os.environ.get('PATH', os.defpath)}")


def run(command, cwd, env, **kwargs):
    return subprocess.run(command, cwd=cwd, env=env, check=True, **kwargs)


def sdk_path(platform, work, env):
    return run(["xcrun", "--sdk", platform, "--show-sdk-path"], work, env,
               capture_output=True, text=True).stdout.strip()


def compile_dma64(work, env):
    patch_root = work / "dma64-source"
    patch_root.mkdir()
    relative = Path("osfmk/arm64/sagit_dwc3_console.c")
    run(["git", "apply", f"--include={relative}", f"--include={relative.with_suffix('.h')}", PATCH],
        patch_root, env)
    source = patch_root / relative
    need(source.is_file() and source.with_suffix(".h").is_file(), "0056 must supply both console files")
    record = load_json(OBJ / "osfmk/DEVELOPMENT/sagit_dwc3_console.o.json")
    command = record["arguments"].copy()
    need(command.count(record["file"]) == command.count("-o") == 1, "unexpected DMA64 compile record")
    need(not {"-MF", "-MJ", "-MD", "-MMD", "--serialize-diagnostics"} & set(command),
         "DMA64 compile record requests a side output")
    output = work / "sagit_dwc3_console.o"
    command[command.index(record["file"])] = str(source)
    command[command.index("-o") + 1] = str(output)
    command.append(f"-ffile-prefix-map={patch_root}=/sagit-dma64")
    run(command, Path(record["directory"]), env)
    strings = run(["xcrun", "strings", output], work, env, capture_output=True).stdout
    need(b"sagit_dwc3_dma64" in strings.splitlines(), "compiled console has no DMA64 boot argument")
    return output


def compile_display(work, env):
    record = load_json(TREE / GOP["RECIPE"])
    args = SimpleNamespace(tree=TREE, out=work, legacy_abi_dir=None)
    private = work / GOP["private_recipe"](args, record)
    output = work / "SagitNativeMobileDisplay.o"
    command = GOP["compile_argv"](args, record, private, sdk_path("iphoneos", work, env),
                                  record["arguments"][0], MOBILE["SOURCE"], output)
    run([*command, "-I", ROOT / "drivers", f"-fdebug-prefix-map={work}=."], work, env)
    vtable = MOBILE["verify_object"](output)["vtable"]
    need(vtable["total"] == 252, "unexpected SagitNativeMobileDisplay vtable")
    return output, vtable["total"]


def compile_buttons_and_events(work, env):
    sys.path.insert(0, str(TREE / "scripts"))
    from sagit_kernel_archive import compile_record
    sys.path.insert(0, str(ROOT / "scripts"))
    from sagit_iohid import STORAGE_HEADERS, XNU, adapt_touch_service, compile_object, generate_headers
    feed, revision, drivers = (HID[name] for name in ("FEED", "FEED_REVISION", "DRIVERS"))
    pinned = (TREE / "build/sagit-hid/source-revision").read_text().strip()
    current = run(["git", "-C", feed, "rev-parse", "HEAD"], work, env,
                  capture_output=True, text=True).stdout.strip()
    status = run(["git", "--no-optional-locks", "-C", feed, "status", "--porcelain"],
                 work, env, capture_output=True).stdout
    need(current == pinned == revision and not status, "expected unmodified IOHIDFamily-1915.140.3")
    sdk = Path(sdk_path("macosx", work, env))
    sdk_headers = sdk / "System/Library/Frameworks/Kernel.framework/Versions/A/Headers"
    headers = generate_headers(feed, work, sdk, HID["IIG_TYPES"])
    family, system = feed / "IOHIDFamily", feed / "IOHIDSystem"
    includes = (headers, STORAGE_HEADERS, family, system, headers / "IOKit/hidsystem",
                XNU / "osfmk", XNU / "osfmk/arm64", system / "IOHIDDescriptorParser", drivers)
    flags = ("-std=gnu++17", "-idirafter", str(sdk_headers), "-include", str(drivers / "SagitHIDKeys.h"),
             "-DSAGIT_SOURCE_IOHID=1", "-DSAGIT_SOURCE_EVENTS=1",
             f"-ffile-prefix-map={work}=/sagit-buttons", f"-ffile-prefix-map={feed}=/IOHIDFamily")
    sources = [family / f"{name}.cpp" for name in HID["EVENT_UNITS"][:-1]]
    sources.extend((adapt_touch_service(family / "IOHIDEventService.cpp", work),
                    work / "IOHIDEventService.iig.cpp", drivers / "SagitButtonsDevice.cpp",
                    drivers / "SagitButtonEventService.cpp"))
    record, objects = compile_record(), []
    for source in sources:
        output = work / source.with_suffix(".o").name
        compile_object(record, source, output, includes=includes, flags=flags)
        objects.append(output)
    return objects, revision


def measure(path):
    return {"bytes": path.stat().st_size, "sha256": sha(path)}


REQUIRED_SYMBOLS = {
    "_sagit_dwc3_console_start", "_sagit_gic_diag_snapshot", "_trust_cache_runtime_init",
    "_load_static_trust_cache", "_sagit_native_mobile_display_create_for_dimensions",
    "__ZTV24SagitNativeMobileDisplay", "__ZTV18SagitButtonsDevice",
    "__ZTV23SagitButtonEventService", "__ZTV22IOHIDEventServiceQueue", "_sagit_buttons_update",
}
FORBIDDEN_SYMBOLS = (
    "_native_owner_root_checkpoint", "_sagit_m8_pre_selftest_checkpoint",
    "_sagit_m8_pre_buttons_checkpoint", "_sagit_m8_pre_unified_checkpoint",
    "_sagit_vm_event_checkpoint", "VirtioMmioBlock",
)
STORAGE_SHA256 = "d549d065ad136176c1cfc5b2868a9beb91c1fcd8870ee1a859085e5d6760b390"
STORAGE = WAVE2_STATIC / "glue/libSagitStorageBindings.a"


def symbol_report(native, kernel, output, env):
    result = {}
    for path in (native, kernel):
        undefined = run(["xcrun", "nm", "-u", path], output, env, capture_output=True).stdout
        need(not undefined.strip(), f"{path.name}: undefined symbols")
        defined = run(["xcrun", "nm", "-gUj", path], output, env,
                      capture_output=True, text=True).stdout.splitlines()
        counts = Counter(defined)
        missing = (REQUIRED_SYMBOLS | PROBES.keys()) - counts.keys()
        duplicates = sorted(name for name, count in counts.items() if count > 1)
        forbidden = sorted(name for name in counts if any(item in name for item in FORBIDDEN_SYMBOLS))
        need(not (missing or duplicates or forbidden),
             f"{path.name}: missing={sorted(missing)}, duplicate={duplicates}, forbidden={forbidden}")
        marker = run(["xcrun", "strings", path], output, env, capture_output=True).stdout
        need(b"sagit_dwc3_dma64" in marker.splitlines(), f"{path.name}: DMA64 marker absent")
        result[path.name] = {"undefined_count": 0, "duplicate_external_count": 0,
                             "required_symbols": sorted(REQUIRED_SYMBOLS), "sagit_dwc3_dma64": True,
                             "retained_hardware_probes": sorted(PROBES)}
    return result


def map_report(link_map):
    lines = link_map.read_text(errors="surrogateescape").splitlines()
    forbidden = dict.fromkeys(FORBIDDEN_SYMBOLS, False)
    for line in lines:
        for marker in forbidden:
            need(marker not in line, f"link map contains {marker}")
    objects = {}
    for line in lines[lines.index("# Object files:") + 1:lines.index("# Sections:")]:
        if match := GOP["LINK_OBJECT"].fullmatch(line):
            objects[int(match[1])] = match[2]
    names = {Path(value).name.partition("(")[0] for value in objects.values()}
    required_archives = {"libSagitIOHID.a", "libSagitHIDParser.a", "libSagitStorageBindings.a",
                         "libSagitDisplayBindings.a", "libSagitButtons.a"}
    need(required_archives <= names and "libSourceStorage.a" not in names,
         "link map does not match the SourceIOHID and storage profile")
    need(str(TRUST_STARTUP) in objects.values(), "Wave 2 startup object missing from link")
    for unit in (*HID["EVENT_UNITS"], "IOHIDEventService.iig", "SagitButtonsDevice",
                 "SagitButtonEventService", "SagitNativeMobileDisplay", "sagit_dwc3_console"):
        need(f"{unit}.o" in names, f"{unit}.o missing from link map")
    got, probes = [], {}
    for line in lines[lines.index("# Symbols:") + 1:]:
        if "IOBlockStorageDevice" not in line and not any(line.endswith(name) for name in PROBES):
            continue
        match = GOP["LINK_SYMBOL"].fullmatch(line)
        need(match is not None, f"unrecognized link map row: {line}")
        origin, symbol = objects[int(match[1])], match[2]
        if symbol in PROBES:
            need(origin == str(OBJ / "osfmk/DEVELOPMENT" / PROBES[symbol]),
                 f"unexpected {symbol} provider: {origin}")
            probes[symbol] = origin
        else:
            need(origin == f"{STORAGE}(original-bindings.o)" and symbol.endswith(".got"),
                 f"unexpected IOBlockStorageDevice definition: {origin} {symbol}")
            got.append({"symbol": symbol, "provider": origin})
    need(probes.keys() == PROBES.keys(), "link map lacks retained hardware probes")
    need(got, "expected IOBlockStorageDevice storage binding references")
    return {"required_archives": sorted(required_archives), "storage_got_references": got,
            "libSourceStorage.a": False, "forbidden_symbols_present": forbidden,
            "retained_hardware_probes": probes}


def link_native(objects, dma64, work, output, env):
    osfmk = OBJ / "osfmk/DEVELOPMENT"
    entries = (OBJ / "link.filelist").read_text().splitlines()
    for name in PROBES.values():
        need(entries.count(str(osfmk / name)) == 1, f"original filelist must contain one {name}")
    for original, replacement in ((osfmk / "startup.o", TRUST_STARTUP),
                                  (osfmk / dma64.name, dma64)):
        need(entries.count(str(original)) == 1, f"original filelist must contain one {original.name}")
        entries[entries.index(str(original))] = str(replacement)
    filelist = work / "kernel.filelist"
    filelist.write_text("\n".join([*entries, *map(str, objects)]) + "\n")

    archive_list = OBJ / "mach.development.bcm2837.link/mach.development.bcm2837.linkarchives"
    archives = shlex.split(archive_list.read_text())
    names = [WAVE2["archive_name"](entry) for entry in archives]
    for name in ("libSourceStorage.a", "libSagitIOHID.a", "libSagitHIDParser.a"):
        need(names.count(name) == 1, f"original link must contain one {name}")
    need("libVirtioMmioBlock.a" not in names, "unexpected VirtioMmioBlock link input")
    maps = [i for i, entry in enumerate(archives) if entry.startswith("-Wl,-map,")]
    need(len(maps) == 1, "original link must contain one -map")
    archives[names.index("libSourceStorage.a")] = f"-Wl,-force_load,{STORAGE}"
    archives[maps[0]] = f"-Wl,-map,{output / 'kernel-link.map'}"
    archives.extend(f"-Wl,-force_load,{BASE[name]}" for name in ("DISPLAY_BINDINGS", "BUTTONS"))
    flags = shlex.split((OBJ / ".LDFLAGS").read_bytes().rstrip(b"\0\r\n").decode())
    native = output / "kernel.native"
    run([*flags, "-filelist", filelist, "version.o", "lastkerneldataconst.o",
         "lastkernelconstructor.o", "-o", native, *archives], OBJ, env)
    return native


def prelink_and_strip(native, output, work, env):
    profile = load_json(WAVE3["REPORT"])
    prior = load_json(WAVE3_STATIC / "kernel.json")
    stock = GOP["STOCK"]
    slide, bundle = WAVE3["SLIDE"], WAVE3["AMFI"]
    early = WAVE3["EARLY_INIT"]
    components = WAVE3["components"](profile, "Wave 3 profile")
    roots = profile["roots"]
    need(len(components) == 27 and components == set(prior["components"]),
         "Wave 3 component profile mismatch")
    need(len(roots) == len(set(roots)) == 18 and set(roots) <= components, "unexpected Wave 3 roots")
    need(sha(stock) == WAVE3["KC_SHA256"], "stock kernelcache does not match pin")
    kernel = output / "kernel.macho"
    plan_path = WAVE2["prelink"](TREE / "kits/XnuPrelink/emit_prelink.py", native, stock,
                                roots, slide, bundle, early[bundle], kernel, output, env)
    plan = load_json(plan_path)
    need(WAVE3["components"](plan, "unified prelink") == components, "prelink component set changed")
    expected = {"slide": slide, "early_security_initializers": early,
                "native_sha256": sha(native), "candidate_sha256": sha(kernel),
                "original_sha256": prior["original_sha256"],
                "original_executable_sha256": prior["original_executable_sha256"]}
    for field, value in expected.items():
        need(plan[field] == value, f"prelink plan changed {field}")
    glue_dir = work / "final-glue"
    glue_tool = BASE["WAVE2_ROOT"] / "scripts/build-stage3-storage-glue.py"
    WAVE2["storage_glue"](glue_tool, kernel, plan_path, None, glue_dir, TREE, output, env, final=True)
    source = STORAGE.with_name("original-bindings.S")
    need(sha(source) == STORAGE_SHA256 and (glue_dir / source.name).read_bytes() == source.read_bytes(),
         "Wave 3 regenerated storage assembly differs from Wave 2")
    glue = load_json(glue_dir / "storage-glue-manifest.json")
    need(not glue["lib_source_storage_duplicates"], "duplicate source storage definitions")
    stripped = output / "kernel.stripped.macho"
    for script in (BASE["STRIP"], TOOLS / "rebase-sagit-sections.py"):
        run([sys.executable, "-B", script, kernel, stripped], output, env)
    sizes = WAVE3["measure"](stripped)
    need(sizes["lzma_alone_bytes"] <= RAMDISK_LIMIT, "stripped kernel exceeds 36 MiB LZMA")
    return {"roots": roots, "slide": slide, "early_security_initializers": early,
            "component_count": len(components), "components": sorted(components),
            "dups_in_kernel": len(glue["lib_source_storage_duplicates"]),
            "kernel_stripped_lzma_bytes": sizes["lzma_alone_bytes"]}


def write_json(path, report):
    path.write_bytes(GOP["report_bytes"](report))


def make_payload(output, work, env, read_fat):
    manifest = load_json(SMP8 / "manifest.json")
    need(manifest["boot_args"] == WAVE6_ARGS, "Wave 6 kernel arguments changed")
    adt, root = (SMP8 / name for name in ("kernel.macho.adt", "rootfs.hfs"))
    for path in (adt, root):
        need(measure(path) == manifest["files"][path.name], f"Wave 6 {path.name} changed")
    need(measure(TRUST) == {"bytes": 67620, "sha256": TRUST_SHA256}, "unexpected trust cache input")

    config = work / "unixnu.toml"
    packer = runpy.run_path(str(BASE["STRIP"].with_name("mksagit-payload.py")))
    config.write_text(packer["configuration"]("Adrenoline Wave 3 Unified Transport Test",
                                              WAVE6_ARGS, True, initrd="Payloads/root.img"))
    files = {
        f"{PAYLOADS}/kernel.macho": output / "kernel.stripped.macho",
        f"{PAYLOADS}/kernel.macho.adt": adt,
        f"{PAYLOADS}/root.img": root,
        f"{PAYLOADS}/{TRUST.name}": TRUST,
        f"{FAT_ROOT}/unixnu.toml": config,
    }
    stage = work / "fat-root"
    (stage / PAYLOADS).mkdir(parents=True)
    for name, path in files.items():
        shutil.copyfile(path, stage / name)
    for path in stage.rglob("*"):
        os.utime(path, (315532800, 315532800))

    payload = output / "payload.img"
    with payload.open("xb") as stream:
        stream.truncate(FAT_SIZE)
    run(["mformat", "-i", payload, "-v", "ADRENOLINE", "-N", "0xad123456", "::"], work, env)
    run(["mcopy", "-i", payload, "-m", "-s", stage / "EFI", "::"], work, env)
    fat_bytes = payload.read_bytes()
    lzma = runpy.run_path(str(TOOLS / "mksagit-payload-lzma.py"))
    lzma["validate_fat"](fat_bytes)
    fat = read_fat(fat_bytes)
    need(len(fat_bytes) == FAT_SIZE and fat.label == "ADRENOLINE", "unexpected payload volume")
    for name, path in files.items():
        location = fat.locate(name)
        need(location is not None and fat.read(location, FAT_SIZE) == path.read_bytes(),
             f"FAT16 {name} differs from input")
    config_bytes = fat.read(fat.locate(f"{FAT_ROOT}/unixnu.toml"), 65536)
    entry = tomllib.loads(config_bytes.decode())["entry"][0]
    need(entry["args"] == WAVE6_ARGS and entry["initrd"] == "Payloads/root.img",
         "unexpected FAT16 boot configuration")
    fat_cache = run(["mtype", "-i", payload, f"::/{PAYLOADS}/{TRUST.name}"],
                    work, env, capture_output=True).stdout
    need(fat_cache == TRUST.read_bytes(), "mtools trust cache cross-check failed")
    listing = run(["mdir", "-i", payload, "-/b", "::"], work, env,
                  capture_output=True, text=True).stdout.splitlines()
    need({line.removeprefix("::/") for line in listing if not line.endswith("/")} == files.keys(),
         "unexpected FAT16 files")
    free = sum(entry == (0,) for entry in struct.iter_unpack("<H", fat.fat[4:4 + fat.clusters * 2]))
    report = {**measure(payload), "volume_label": fat.label, "free_bytes": free * fat.cluster_size,
              "files": {name: measure(path) for name, path in files.items()}, "kernel_args": entry["args"],
              "valid_trust_caches_byte_verified": True}
    write_json(output / "payload.json", report)
    return report


def pack_and_verify(output, work, env, verifier):
    payload = output / "payload.img"
    ramdisk = output / "payload.img.lzma"
    run([sys.executable, "-B", TOOLS / "mksagit-payload-lzma.py", "--compress-only", payload,
         "--out", ramdisk], work, env)
    need(ramdisk.stat().st_size <= RAMDISK_LIMIT, "UNXLZMA1 exceeds 36 MiB")
    repacker = runpy.run_path(str(TOOLS / "repack-bootimg.py"))
    packed = repacker["repack"](REFERENCE_IMAGE.read_bytes(), ramdisk.read_bytes())
    image = output / TRANSPORT
    # The verifier expects the boundary after the last complete boot section.
    image.write_bytes(packed + bytes(65536 - len(packed) % 65536))
    log = output / "verify-image.txt"
    with log.open("wb") as stdout:
        result = run([sys.executable, "-B", verifier, "--verify-image", image], work, env, stdout=stdout)
    lines = log.read_text().splitlines()
    need("Image verification: PASS" in lines, "transport verifier did not report PASS")
    need('fat16_inspection: "stdlib FAT16 scan and mdir/mcopy"' in lines,
         "transport verifier did not cross-check FAT16 with mtools")
    return {"exit_code": result.returncode, "status": "PASS", "stdout": lines}


def build(output, work, env):
    need(sha(TRUST_STARTUP) == TRUST_STARTUP_SHA256, "Wave 2 trust-startup.o changed")
    need(sha(STORAGE) == STORAGE_ARCHIVE_SHA256, "Wave 2 storage archive changed")
    bindings_source = STORAGE.with_name("original-bindings.S")
    need(sha(bindings_source) == STORAGE_SHA256, "Wave 2 original-bindings.S changed")

    dma64 = compile_dma64(work, env)
    display, slots = compile_display(work, env)
    event_objects, revision = compile_buttons_and_events(work, env)
    native = link_native([display, *event_objects], dma64, work, output, env)
    link_checks = map_report(output / "kernel-link.map")
    prelink = prelink_and_strip(native, output, work, env)
    symbols = symbol_report(native, output / "kernel.macho", work, env)

    # The verifier puts its mtools working files next to its source tree.
    verifier = work / "verifier/tools" / VERIFY.name
    verifier.parent.mkdir(parents=True)
    shutil.copyfile(VERIFY, verifier)
    fat = make_payload(output, work, env, runpy.run_path(str(verifier))["Fat16"])
    verify = pack_and_verify(output, work, env, verifier)
    inputs = (PATCH, TRUST_STARTUP, STORAGE, bindings_source, TRUST, BASE["DISPLAY_BINDINGS"],
              BASE["BUTTONS"], HID["DRIVERS"] / "SagitButtonEventService.cpp", REFERENCE_IMAGE, VERIFY)
    return {
        **prelink, "status": "static-transport-verified", "tree": str(TREE),
        "bootable": False, "runtime_qualified": False, "device_tested": False,
        "real_device_ladder_member": False, "ramdisk_limit_bytes": RAMDISK_LIMIT,
        "inputs": {path.name: {"path": str(path), **measure(path)} for path in inputs},
        "compiled_objects": {path.name: measure(path) for path in (dma64, display, *event_objects)},
        "iohid_source_revision": revision, "display_vtable_slots": slots,
        "link_map": link_checks, "symbols": symbols, "fat16": fat, "verify_image": verify,
        "artifacts": {path.name: measure(path) for path in sorted(output.iterdir())},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    sys.dont_write_bytecode = True
    if OUTPUT.exists() or REPORT.exists():
        parser.exit(1, "Wave 3 output directory and report must both be new\n")
    try:
        with tempfile.TemporaryDirectory(prefix="m8-wave3-envelope-") as directory:
            work = Path(directory).resolve()
            env = build_env(work)
            os.environ.update(env)
            OUTPUT.mkdir()
            try:
                report = build(OUTPUT, work, env)
                write_json(OUTPUT / "convergence-summary.json", report)
                with REPORT.open("xb") as stream:
                    stream.write(GOP["report_bytes"](report))
            except BaseException:
                shutil.rmtree(OUTPUT)
                raise
    except (OSError, ValueError, KeyError, WAVE2["BuildError"], subprocess.CalledProcessError) as error:
        parser.exit(1, f"Wave 3 envelope failed: {error}\n")
    print(f"STATIC TRANSPORT VERIFIED: {OUTPUT / TRANSPORT}")
    print(f"Report: {REPORT}")


if __name__ == "__main__":
    main()
