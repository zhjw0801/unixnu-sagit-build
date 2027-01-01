#!/usr/bin/env python3
"""Link and verify the offline Sagit 20H392 Wave 3 mobile display image."""

import argparse
import os
from pathlib import Path
import runpy
import shlex
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
OFFLINE = Path("/Volumes/BACKUP_A/sagit-20h392/offline-closure-20H392")
OUTPUT = OFFLINE / "m8-pre-mobile-display-linked"
TREE = Path("/private/tmp/mi6-native.CqOwzyMI/build1/unixnu-src/out/sagit/ios-16.7.16-20H392/sagit/tree")
PROJECT = ROOT.parent
STOCK = PROJECT / "artifacts/local-mac-inputs/ipsw/20H392/kernelcache.decompressed"
WAVE2_ROOT = PROJECT / "worktree-stage3-wave2"
STRIPPER = PROJECT / "xiahaor-unixnu-sagit/tools/strip-prelinked-kernel.py"
WAVE3 = runpy.run_path(str(ROOT / "tools/build-20h392-wave3-display-prelink.py"))
WAVE2, GOP = WAVE3["WAVE2"], WAVE3["GOP"]
EXTRACT = runpy.run_path(str(ROOT / "tools/extract-20h392-legacy-display-abi.py"))
MACHO = runpy.run_path(str(ROOT / "tools/audit-20h392-hid-abi.py"))
need, sha256, load_json = WAVE2["need"], WAVE2["sha256"], WAVE2["load_json"]

ABI = ROOT / "reports/m8-pre-20h392-mobile-display-abi.json"
REPORT = ROOT / "reports/m8-pre-20h392-mobile-display-link.json"
MOBILE_OBJECT = OFFLINE / "m8-pre-mobile-display-arm64/SagitNativeMobileDisplay.o"
BUTTONS = OFFLINE / "m8-pre-gop-arm64/libSagitButtons.a"
STARTUP = OFFLINE / "wave2-static/trust-startup.o"
STORAGE = OFFLINE / "wave2-static/glue/libSagitStorageBindings.a"
TARGET = "arm64-apple-ios16.0"

META = "__ZN19IOMobileFramebuffer10gMetaClassE"
C2 = "__ZN19IOMobileFramebufferC2EPK11OSMetaClass"
D2 = "__ZN19IOMobileFramebufferD2Ev"
SERVICE_D2 = "__ZN9IOServiceD2Ev"
META_ADDRESS = "0xfffffff006a41358"
C2_ADDRESS = "0xfffffff004c0f674"
D2_MODE = "semantic_trampoline_to_IOService_D2"
REQUIRED = {
    META, C2, D2, "__ZN24SagitNativeMobileDisplay10gMetaClassE",
    "_sagit_native_mobile_display_create", "__ZTV24SagitNativeMobileDisplay",
    "_sagit_buttons_build_report", "_sagit_buttons_descriptor",
    "_sagit_buttons_force_release", "_sagit_buttons_init", "_sagit_buttons_update",
}


def verify_parent(abi, stock):
    parent = abi["parent_abi"]
    meta, ctor, dtor = (parent[name] for name in ("metaclass", "constructor_c2", "destructor_d2"))
    need(abi["status"] == "object_and_vtable_verified" and parent["stock_build"] == "20H392",
         "unexpected mobile display ABI report")
    need(meta["wave3_address"] == META_ADDRESS and meta["wave3_verified_references"] > 0,
         "Wave 3 metaclass anchor does not match")
    need(ctor["symbol"] == C2 and ctor["status"] == "proven" and ctor["wave3_address"] == C2_ADDRESS,
         "Wave 3 C2 anchor does not match")
    need(dtor["symbol"] == D2 and dtor["status"] == "unproven"
         and dtor["stock_address"] is None and dtor["wave3_address"] is None,
         "unexpected stock attribution for IOMobileFramebuffer::D2")
    wrappers = dtor["matching_wrappers"]
    need(sorted(row["stock_address"] for row in wrappers) ==
         ["0xfffffff005c0f6c0", "0xfffffff005c19668"], "unexpected stock D2 wrapper candidates")
    service = dtor["legacy_destructor_path"]["service"]
    imported = dtor["ioservice_import"]
    need(imported["symbol"] == SERVICE_D2, "unexpected stock D2 import")
    target = int(imported["stock_address"], 16)
    stub = tuple(int(word, 16) for word in imported["words_le32"])
    need(len(stub) == 3 and stock.read(target, "3I") == stub, "stock IOService::D2 import changed")
    wrapper_prefix = (0xd10083ff, 0xa9017bfd, 0x910043fd, 0xf90007e0, 0xf94007e0, 0xf90003e0)
    wrapper_suffix = (0xf94003e0, 0xa9417bfd, 0x910083ff, 0xd65f03c0)
    service_prefix = (0xd100c3ff, 0xa9027bfd, 0x910083fd, 0xf9000be0,
                      0xf9400be8, 0xf90007e8, 0xf81f83a8, 0xf85f83a0)
    service_suffix = (0xf94007e0, 0xa9427bfd, 0x9100c3ff, 0xd65f03c0)
    bodies = [(row, wrapper_prefix, wrapper_suffix) for row in wrappers]
    bodies.append((service, service_prefix, service_suffix))
    for row, prefix, suffix in bodies:
        start = int(row["stock_address"], 16)
        pc = start + 4 * len(prefix)
        words = stock.read(start, f"{len(prefix) + 1 + len(suffix)}I")
        need(words == tuple(int(word, 16) for word in row["words_le32"])
             and words[:len(prefix)] == prefix and words[len(prefix) + 1:] == suffix
             and int(row["call_at"], 16) == pc and EXTRACT["bl"](pc, words[len(prefix)]) == target,
             f"stock destructor at {start:#x} is not a direct IOService::D2 wrapper")
    return wrappers


def assembly():
    return f"""// 20H392 Wave 3, slide -0x1000000.
.globl {META}
.set {META}, {META_ADDRESS}

.text
.p2align 3
.globl {C2}
{C2}:
    ldr x16, 1f
    br x16
1:  .quad {C2_ADDRESS}

// Semantic equivalent from Wave 7: both stock wrapper candidates and
// IOMobileFramebufferService::D2 call IOService::D2 directly.
// Stock IOMobileFramebuffer::D2 has no unique address attribution.
.globl {D2}
{D2}:
    b {SERVICE_D2}
"""


def link_native(output, env):
    obj = TREE / "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837"
    flags = shlex.split((obj / ".LDFLAGS").read_bytes().rstrip(b"\0\r\n").decode())
    archives_path = obj / "mach.development.bcm2837.link/mach.development.bcm2837.linkarchives"
    archives = shlex.split(archives_path.read_text(encoding="utf-8"))
    names = [WAVE2["archive_name"](entry) for entry in archives]
    need(names.count("libSourceStorage.a") == 1, "expected one libSourceStorage.a")
    archives[names.index("libSourceStorage.a")] = f"-Wl,-force_load,{STORAGE}"
    maps = [i for i, flag in enumerate(archives) if flag.startswith("-Wl,-map,")]
    need(len(maps) <= 1 and not any(flag.startswith("-Wl,-map,") for flag in flags),
         "unexpected existing linker map flags")
    if maps:
        del archives[maps[0]]

    old_startup = str(obj / "osfmk/DEVELOPMENT/startup.o")
    entries = (obj / "link.filelist").read_text(encoding="utf-8").splitlines()
    need(entries.count(old_startup) == 1, "expected exactly one osfmk/DEVELOPMENT/startup.o")
    entries[entries.index(old_startup)] = str(STARTUP)
    filelist = output / "kernel.filelist"
    filelist.write_text("\n".join(entries) + "\n", encoding="utf-8")

    extra = (output / "libSagitDisplayBindings.a", output / "libSagitNativeMobileDisplay.a", BUTTONS)
    trailing = ("version.o", "lastkerneldataconst.o", "lastkernelconstructor.o")
    WAVE2["run"]([*flags, "-filelist", str(filelist), *trailing, "-o", str(output / "kernel.native"),
                  *archives, *(f"-Wl,-force_load,{path}" for path in extra),
                  f"-Wl,-map,{output / 'kernel-link.map'}"], obj, env)


def defined_addresses(path, wanted):
    result = subprocess.check_output(["/usr/bin/nm", "-P", str(path)], text=True)
    definitions = {}
    unresolved = []
    for line in result.splitlines():
        name, kind, *values = line.split()
        if kind == "U":
            unresolved.append(name)
        elif name in wanted:
            need(name not in definitions and values, f"{path.name}: ambiguous definition of {name}")
            definitions[name] = hex(int(values[0], 16))
    need(not unresolved, f"{path.name}: unresolved symbols: {sorted(unresolved)}")
    need(wanted <= definitions.keys(), f"{path.name}: missing definitions: {sorted(wanted - definitions.keys())}")
    return definitions


def verify_symbols(output):
    native_path, kernel_path = (output / name for name in ("kernel.native", "kernel.macho"))
    wanted = REQUIRED | {SERVICE_D2}
    native = defined_addresses(native_path, wanted)
    candidate = defined_addresses(kernel_path, wanted)
    need(native == candidate and native[META] == META_ADDRESS, "linked symbol addresses do not agree")

    map_symbols = GOP["live_link_symbols"](output / "kernel-link.map", REQUIRED | {META + ".got"})
    # ld's live map lists the GOT entry instead of an atom for an absolute .set.
    missing = REQUIRED - map_symbols.keys()
    need(not missing or (missing == {META} and META + ".got" in map_symbols),
         f"required symbols missing from link map: {sorted(missing)}")
    for path in (native_path, kernel_path):
        image = EXTRACT["Image"](path.read_bytes(), MACHO)
        c2, d2 = int(native[C2], 16), int(native[D2], 16)
        need(image.read(c2, "IIQ") == (0x58000050, 0xd61f0200, int(C2_ADDRESS, 16)),
             f"{path.name}: C2 trampoline target changed")
        # The D2 trampoline contains an unconditional B with the same imm26 as BL.
        word, = image.read(d2, "I")
        need(word >> 26 == 0b000101 and EXTRACT["bl"](d2, word | 0x80000000) == int(native[SERVICE_D2], 16),
             f"{path.name}: D2 does not tail-branch to IOService::D2")
    return {
        "native_symbols": {name: native[name] for name in REQUIRED},
        "prelinked_symbols": {name: candidate[name] for name in REQUIRED},
        "link_map_symbols": map_symbols,
        "ioservice_d2": native[SERVICE_D2],
        "unresolved_symbols": [],
    }


def artifact(path):
    return {"bytes": path.stat().st_size, "sha256": sha256(path)}


def build(output):
    abi = load_json(ABI)
    wave3 = load_json(WAVE3["REPORT"])
    roots = wave3["roots"]
    expected_components = WAVE3["components"](wave3, "Wave 3 reference")
    need(len(roots) == len(set(roots)) == 18 and set(WAVE3["DISPLAY_ROOTS"]) <= set(roots)
         and set(roots) <= expected_components and len(expected_components) == 27
         and wave3["slide"] == WAVE3["SLIDE"] and wave3["original_sha256"] == WAVE3["KC_SHA256"],
         "unexpected Wave 3 root or component profile")
    inputs = {path.name: artifact(path) for path in (ABI, STOCK, MOBILE_OBJECT, BUTTONS, STARTUP, STORAGE)}
    stock_hash = inputs[STOCK.name]["sha256"]
    need(stock_hash == WAVE3["KC_SHA256"] == abi["inputs"]["stock_kernelcache"]["sha256"],
         "kernelcache SHA-256 mismatch")
    need(inputs[MOBILE_OBJECT.name]["sha256"] == abi["object"]["sha256"],
         "SagitNativeMobileDisplay.o SHA-256 mismatch")
    wrappers = verify_parent(abi, EXTRACT["Image"](STOCK.read_bytes(), MACHO))

    output.mkdir()
    temp = output / "tmp"
    temp.mkdir()
    env = dict(os.environ, ZERO_AR_DATE="1", PYTHONDONTWRITEBYTECODE="1", TMPDIR=str(temp),
               UNIXNU_XNU_ARCH="arm64", UNIXNU_IOS_VERSION="16.0")
    run = WAVE2["run"]
    (output / "display-bindings.S").write_text(assembly(), encoding="utf-8")
    run(["xcrun", "--sdk", "iphoneos", "clang", "-target", TARGET, "-c",
         "display-bindings.S", "-o", "display-bindings.o"], output, env)
    run(["ar", "rcs", "libSagitDisplayBindings.a", "display-bindings.o"], output, env)
    run(["ar", "rcs", "libSagitNativeMobileDisplay.a", str(MOBILE_OBJECT)], output, env)
    link_native(output, env)

    native, kernel, stripped = (output / name for name in
                                ("kernel.native", "kernel.macho", "kernel.stripped.macho"))
    slide, amfi = WAVE3["SLIDE"], WAVE3["AMFI"]
    plan_path = WAVE2["prelink"](TREE / "kits/XnuPrelink/emit_prelink.py", native, STOCK, roots,
                                slide, amfi, WAVE2["AMFI_SLID"], kernel, output, env)
    plan = load_json(plan_path)
    early = WAVE3["EARLY_INIT"]
    for name, expected in {
        "original_sha256": stock_hash, "native_sha256": sha256(native), "candidate_sha256": sha256(kernel),
        "slide": slide, "early_security_initializers": early,
    }.items():
        need(plan[name] == expected, f"prelink plan {name} mismatch")
    components = WAVE3["components"](plan, "linked Wave 3")
    need(components == expected_components, "prelink component set changed")
    symbols = verify_symbols(output)
    run([sys.executable, "-B", str(STRIPPER), str(kernel), str(stripped)], output, env)

    glue = output / "final-glue"
    WAVE2["storage_glue"](WAVE2_ROOT / "scripts/build-stage3-storage-glue.py", kernel, plan_path, None,
                          glue, TREE, output, env, final=True)
    manifest = glue / "storage-glue-manifest.json"
    audit = load_json(manifest)
    dups = len(audit["lib_source_storage_duplicates"])
    need(dups == 0 and audit["asm_subset"] == "all16" and audit["bindings_count"] == 16
         and audit["candidate_sha256"] == plan["candidate_sha256"]
         and audit["wave2_markers"]["early_security_initializers"] == early, "storage glue audit mismatch")
    sizes = WAVE3["measure"](stripped)
    need(sizes["lzma_alone_bytes"] < WAVE3["RAMDISK_LIMIT"], "LZMA estimate is not below 36 MiB")
    artifacts = ("display-bindings.S", "display-bindings.o", "libSagitDisplayBindings.a",
                 "libSagitNativeMobileDisplay.a", "kernel.filelist", "kernel-link.map", native.name,
                 kernel.name, plan_path.name, stripped.name, str(manifest.relative_to(output)))
    return {
        "schema_version": 1, "status": "static-display-link-complete", "link_exit_code": 0,
        "runtime_qualified": False, "registry_published": False, "bootable": False,
        "slide": slide, "target": TARGET, "roots": roots,
        "components": sorted(components), "component_count": len(components),
        "early_security_initializers": early, "dups_in_kernel": dups,
        "d2_binding_mode": D2_MODE, "stock_d2_unique_attribution": None,
        "stock_d2_wrapper_candidates": sorted(row["stock_address"] for row in wrappers),
        "parent_wave3_addresses": {META: META_ADDRESS, C2: C2_ADDRESS},
        "inputs": inputs, "artifacts": {name: artifact(output / name) for name in artifacts},
        "sizes": sizes, **symbols,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    try:
        need(not OUTPUT.exists() and not OUTPUT.is_symlink(), f"output directory already exists: {OUTPUT}")
        report = build(OUTPUT)
        REPORT.write_bytes(GOP["report_bytes"](report))
    except (OSError, ValueError, KeyError, WAVE2["BuildError"], subprocess.CalledProcessError) as error:
        parser.exit(1, f"Mobile display link failed: {error}\n")
    print(f"{REPORT} ({report['status']})")


if __name__ == "__main__":
    main()
