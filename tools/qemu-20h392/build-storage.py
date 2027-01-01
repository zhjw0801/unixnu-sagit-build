#!/usr/bin/env python3
"""Build the QEMU storage fixture and a separate Wave 2 link check on macOS."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import shlex
import shutil
import subprocess
import sys
import tomllib

import file_targets
import ram_init
import touch_trace
import boot_manifest
from run import BASELINE, HERE, PYTHON, check, sha


WAVE = runpy.run_path(str(HERE.parent / "build-20h392-wave2-offline.py"))
VIRTIO_SHA = "bfd6eac739590583f3154c248a153f02e84b0ce888185a0bfe73a697e4a842c5"
CONFIG = "iokit/DEVELOPMENT/KernelConfigTables.cpo"
IRQ = "osfmk/DEVELOPMENT/sleh.o"
STARTUP = "osfmk/DEVELOPMENT/startup.o"
PLATFORM = "iokit/DEVELOPMENT/IOPlatformExpert.cpo"
VFS_INIT = "bsd/DEVELOPMENT/vfs_init.o"
MBUF = "bsd/DEVELOPMENT/uipc_mbuf.o"

VIRTIO = """
    "   {"
    "     'IOClass'         = NativeVirtioBlock;"
    "     'IOProviderClass' = IOPlatformDevice;"
    "     'IOProbeScore'    = 1000:32;"
    "   },"
"""
# Source storage needs its own personalities. Wave 2 has the stock storage family.
OBSERVER = """
    "   {"
    "     'IOClass'         = IOBlockStorageDriver;"
    "     'IOProviderClass' = NativeVirtioBlock;"
    "   },"
    "   {"
    "     'IOClass'         = IOMediaBSDClient;"
    "     'IOProviderClass' = IOMedia;"
    "     'IOMatchCategory' = IOMediaBSDClient;"
    "     'IOResourceMatch' = IOBSD;"
    "     'IOProbeScore'    = 30000:32;"
    "     'IOPropertyMatch' = { 'Whole' = .true.; };"
    "     'IOParentMatch'   = { 'IOProviderClass' = NativeVirtioBlock; };"
    "   },"
    "   {"
    "     'IOClass'         = SagitVirtioMediaProbe;"
    "     'IOProviderClass' = IOMediaBSDClient;"
    "     'IOMatchCategory' = SagitVirtioMediaProbe;"
    "   },"
"""


def build_driver(args, output, *, verified=False):
    # The upstream builder derives its working tree from __file__. Give it a
    # private build directory and only the inputs it reads from the original.
    driver = args.unixnu / "drivers/VirtioMmioBlock"
    check(sha(driver / "NativeVirtioBlock.cpp") == VIRTIO_SHA, "wrong VirtioMmioBlock source")
    work = output / "driver-tree"
    links = {
        "components.toml": args.tree / "components.toml",
        ".cache/xnu-work": args.tree / ".cache/xnu-work",
        "build/xnu/ios-obj": args.tree / "build/xnu/ios-obj",
        "build/storage-abi": args.tree / "build/storage-abi",
        "drivers/VirtioMmioBlock": driver,
    }
    if verified:
        links["kits"] = args.unixnu / "kits"
    for name, source in links.items():
        link = work / name
        link.parent.mkdir(parents=True, exist_ok=True)
        if not link.is_symlink():
            link.symlink_to(source.resolve(strict=True))
    (work / "scripts").mkdir(exist_ok=True)
    for name in ("kernel_target.py", "build-arm-driver.py"):
        shutil.copyfile(args.tree / "scripts" / name, work / "scripts" / name)
    command = [*PYTHON, work / "scripts/build-arm-driver.py", "VirtioMmioBlock"]
    if verified:
        command += ["--verified-root", "--verified-root-bundle"]
    subprocess.run(command, check=True)
    if verified:
        return work / "build/virtio-mmio-block-verified-bundle/libVirtioMmioBlock.a"
    return work / "build/virtio-mmio-block/libVirtioMmioBlock.a"


def compile_record_source(record, source, dest, extra_flags=(), replacements=None):
    """Compile source with a tree compile record, rewriting file and output paths."""
    replacements = replacements or {}
    command = []
    arguments = record["arguments"]
    index = 0
    while index < len(arguments):
        value = replacements.get(arguments[index], arguments[index])
        if value == record["file"]:
            command.append(str(source))
        elif value == "-o":
            command.extend(["-o", str(dest)])
            index += 1
        elif value in ("-MF", "-MJ"):
            index += 1
        elif value not in ("-MD", "-MP"):
            command.append(value)
        index += 1
    command += list(extra_flags)
    with dest.with_suffix(".log").open("w") as log:
        subprocess.run(command, cwd=record["directory"], check=True, stdout=log, stderr=log)


def build_owner_root(args, obj, output):
    """Compile the owner-root XNU inputs and the signed policy bundle object."""
    work = output / "owner-root"
    work.mkdir()
    record = recipe(obj, "bsd/DEVELOPMENT/bsd_init.o")
    kit = args.unixnu / "kits/VerifiedRoot"
    objects = []
    for source in (kit / "src/verified_root.c", kit / "adapters/xnu_crypto.c"):
        dest = work / (source.stem + ".o")
        compile_record_source(record, source, dest,
                              ("-I" + str(kit / "include"), "-Werror",
                               "-Wno-missing-include-dirs"))
        objects.append(dest)
    bsd_init = work / "bsd_init-owner.o"
    flags = record["arguments"]
    check("XNU_OWNER_ROOT_AUDIT=0" in flags and "XNU_OWNER_ROOT_TRUST=0" in flags,
          "bsd_init compile record lacks the owner-root switches")
    compile_record_source(record, Path(record["file"]), bsd_init,
                          replacements={"XNU_OWNER_ROOT_AUDIT=0": "XNU_OWNER_ROOT_AUDIT=1",
                                        "XNU_OWNER_ROOT_TRUST=0": "XNU_OWNER_ROOT_TRUST=1"})
    policies = args.owner_root_policies.resolve()
    sources = [policies / name / "manifest.bin" for name in ("OS", "SystemOS")]
    key = policies / "trusted-key.bin"
    check(all(path.is_file() for path in (*sources, key)), "missing owner-root policy inputs")
    expected_anchor = b"VROOTKEY" + boot_manifest.pinned_owner_modulus() + b"\x01\x00\x01"
    anchor = key.read_bytes()
    check(len(anchor) == 395, "unexpected trusted key anchor size")
    check(anchor == expected_anchor,
          "trusted key anchor does not match the pinned owner root modulus")
    # Snapshot the validated anchor and the manifests so the assembler embeds
    # exactly the bytes that are hashed and recorded below.
    local_key = work / "trusted-key.bin"
    local_key.write_bytes(anchor)
    manifests = []
    for index, source in enumerate(sources):
        local = work / f"manifest-{index}.bin"
        shutil.copyfile(source, local)
        manifests.append(local)
    sizes = [path.stat().st_size for path in manifests]
    assembly = work / "owner-root-policies.S"
    assembly.write_text("\n".join([
        ".section __DATA_CONST,__const",
        ".balign 8",
        ".globl _verified_root_manifest, _verified_root_manifest_bytes",
        "_verified_root_manifest:",
        f'.incbin "{manifests[0]}"',
        "_verified_root_manifest_bytes:",
        ".quad . - _verified_root_manifest",
        ".balign 8",
        ".globl _verified_root_key",
        "_verified_root_key:",
        f'.incbin "{local_key}"',
        ".balign 8",
        ".globl _verified_root_systemos_manifest",
        "_verified_root_systemos_manifest:",
        f'.incbin "{manifests[1]}"',
        ".balign 8",
        ".globl _verified_root_policies, _verified_root_policy_count",
        "_verified_root_policies:",
        f".quad _verified_root_manifest, {sizes[0]}",
        f".quad _verified_root_systemos_manifest, {sizes[1]}",
        "_verified_root_policy_count:",
        ".quad 2",
        "",
    ]))
    target = (f"{os.environ.get('UNIXNU_XNU_ARCH', 'arm64')}-apple-ios"
              f"{os.environ.get('UNIXNU_IOS_VERSION', '16.0')}")
    policy_object = work / "owner-root-policies.o"
    subprocess.run(["xcrun", "clang", "-target", target, "-c", str(assembly),
                    "-o", str(policy_object)], check=True)
    stub_source = work / "ufs-absent-stub.c"
    stub_source.write_text(
        "/* The QEMU fixture links NativeVirtioBlock only; report no UFS window. */\n"
        "int native_ufs_block_authenticates(void *provider, const char *uuid, unsigned char *digest)\n"
        "{\n"
        "    (void)provider;\n"
        "    (void)uuid;\n"
        "    (void)digest;\n"
        "    return -1;\n"
        "}\n")
    stub_object = work / "ufs-absent-stub.o"
    subprocess.run(["xcrun", "clang", "-target", target, "-c", str(stub_source),
                    "-o", str(stub_object)], check=True)
    summary = json.loads((policies / "policies.json").read_text()) if (policies / "policies.json").is_file() else {}
    return {
        "bsd_init": bsd_init,
        "extra_files": [*objects, policy_object, stub_object],
        "metadata": {
            "policies_dir": str(policies),
            "inputs": {
                "tree": str(args.tree),
                "baseline": str(args.baseline),
                "closure_dir": str(args.closure_dir),
                "kernelcache": str(args.kernelcache),
                "unixnu": str(args.unixnu),
                "donor": str(args.donor),
                "wave2": str(args.wave2),
            },
            "bsd_init_sha256": sha(bsd_init),
            "verified_root_sha256": sha(objects[0]),
            "xnu_crypto_sha256": sha(objects[1]),
            "policy_object_sha256": sha(policy_object),
            "ufs_absent_stub_sha256": sha(stub_object),
            "os_manifest_sha256": sha(manifests[0]),
            "systemos_manifest_sha256": sha(manifests[1]),
            "trusted_key_sha256": hashlib.sha256(anchor).hexdigest(),
            "policy_summary": summary,
            "xnu_flags": {"XNU_OWNER_ROOT_AUDIT": 1, "XNU_OWNER_ROOT_TRUST": 1},
            "driver_flags": {"NATIVE_VERIFIED_BLOCK": 1, "NATIVE_VERIFIED_BLOCK_MULTI_POLICY": 1},
            "apple_personalization_claimed": False,
            "runtime_qualified": False,
        },
    }


def recipe(obj, name):
    return WAVE["load_json"](obj / (name + ".json"))


def build_events(feed, output, trace):
    work = output / "driver-tree"
    scripts = work / "scripts"
    for module in ("sagit_iohid.py", "sagit_kernel_archive.py"):
        shutil.copyfile(HERE.parents[1] / "scripts" / module, scripts / module)
    sys.path.insert(0, str(scripts))
    from sagit_iohid import check_source_pair, compile_stack
    from sagit_kernel_archive import create_archive

    revision = subprocess.check_output(["git", "-C", feed, "rev-parse", "HEAD"], text=True).strip()
    check(revision == "2365347f5147a1e2a46de21acd08d27fe0906e85", "wrong IOHIDFamily revision")
    check(not subprocess.check_output(["git", "-C", feed, "status", "--porcelain"]), "dirty IOHIDFamily")
    objects = work / "build/events"
    objects.mkdir()
    driver = HERE.parents[1] / "drivers/SagitDigitizer.cpp"
    probe = HERE / "EventProbe.cpp"
    if trace:
        touch_trace.write_header(touch_trace.read_trace(trace), objects / "TouchTrace.hpp")
        source = probe.read_text()
        probe = objects / probe.name
        probe.write_text("#define SAGIT_CAPTURED_TRACE 1\n" + source)
    units, _ = compile_stack(feed, driver, objects, with_family=True, event_probe=probe)
    check_source_pair(units, objects)
    archive = objects / "libSagitIOHID.a"
    create_archive(archive, units)
    return archive


def compile_object(tree, record, source, dest):
    command = record["arguments"].copy()
    command[command.index(record["file"])] = str(source)
    command[command.index("-o") + 1] = str(dest)
    command += ["-iquote", str(Path(record["file"]).parent), "-I", str(tree / "build/storage-abi/include"),
                "-I", str(tree / ".cache/xnu-work/osfmk")]
    with dest.with_suffix(".log").open("w") as log:
        subprocess.run(command, cwd=record["directory"], check=True, stdout=log, stderr=log)


def build_irq(tree, obj, output):
    record = recipe(obj, IRQ)
    original = Path(record["file"]).read_text()
    # Use the registered ArmCpu interrupt handler on QEMU, as in
    # strip-v2-extras-for-armcpu.py. Keep the board checkout intact.
    first = original.index("#elif defined(ARM64_BOARD_CONFIG_BCM2837)\n\t/* LOCAL (sagit): MSM8998 delivers the timer")
    last = original.index("#else\n\t/* Run the registered interrupt handler.", first)
    check("pe_msm8998_handle_irq();" in original[first:last], "missing Sagit IRQ branch")
    source = output / "sleh.c"
    source.write_text(original[:first] + original[last:])
    compile_object(tree, record, source, output / "sleh.o")


def build_config(tree, obj, output, *, observer):
    record = recipe(obj, CONFIG)
    config = Path(record["file"]).read_text()
    anchor = "    \"   {\"\n    \"     'IOClass'         = IOPanicPlatform;\""
    check(config.count(anchor) == 1 and "NativeVirtioBlock" not in config, "unexpected IOKit tables")
    source = output / "KernelConfigTables.cpp"
    source.write_text(config.replace(anchor, VIRTIO + (OBSERVER if observer else "") + anchor))
    compile_object(tree, record, source, output / "VMConfig.cpo")


def build_view(args, obj, dest):
    file_targets.write_header(args.closure_dir, dest / "FileTargets.hpp")
    record = recipe(obj, PLATFORM)
    record["arguments"] += ["-iquote", str(dest)]
    compile_object(args.tree, record, HERE / "SagitApfsView.cpp", dest / "SagitApfsView.cpo")
    record = recipe(obj, VFS_INIT)
    text = Path(record["file"]).read_text()
    anchor = "int hfs_ret = sagit_hfs_register();"
    check(text.count(anchor) == 1, "missing HFS registration site")
    source = dest / "vfs_init.c"
    source.write_text(text.replace(anchor, anchor + """
        extern int sagit_apfs_view_register(void);
        int view_ret = sagit_apfs_view_register();
        if (view_ret) panic("sagitapfs registration failed: %d", view_ret);
"""))
    compile_object(args.tree, record, source, dest / "view-init.o")


def build_mbuf(tree, obj, dest):
    # The one-CPU kernel represents an empty secondary range with
    # start=VM_MAX_KERNEL_ADDRESS and end=0. Compare the integer offsets
    # before forming any pointer, including on the VM pressure path.
    record = recipe(obj, MBUF)
    original = Path(record["file"]).read_text()
    anchor = "percpu_foreach_secondary(mtype, mbuf_mtypes) {"
    check(original.count(anchor) == 1, "unexpected mbuf accounting loop")
    source = dest / "uipc_mbuf.c"
    source.write_text(original.replace(anchor, """percpu_foreach_secondary_base(cpu_base) {
        mbuf_mtypes_t *mtype = PERCPU_GET_WITH_BASE(cpu_base, mbuf_mtypes);"""))
    compile_object(tree, record, source, dest / "view-mbuf.o")


def link(obj, dest, archive, block_bindings=None, *, events=None, view=False, mapped=False,
         extra_files=(), replacements=None):
    flags = shlex.split((obj / ".LDFLAGS").read_bytes().rstrip(b"\0\r\n").decode())
    metadata = obj / "mach.development.bcm2837.link/mach.development.bcm2837.linkarchives"
    libs = shlex.split(metadata.read_text())
    names = [WAVE["archive_name"](item) for item in libs]
    for name in ("libSourceStorage.a", "libRamBlock.a", "libSagitHIDParser.a", "libSagitIOHID.a"):
        check(names.count(name) == 1, f"missing or duplicate {name}")
    check("libVirtioMmioBlock.a" not in names, "base already has a VirtIO driver")
    map_index, = [i for i, item in enumerate(libs) if item.startswith("-Wl,-map,")]
    libs[map_index] = f"-Wl,-map,{dest}/kernel-link.map"
    libs.append(f"-Wl,-force_load,{archive}")
    files = (obj / "link.filelist").read_text().splitlines()
    replace = {CONFIG: dest / "VMConfig.cpo", IRQ: dest.parent / "sleh.o"}
    if replacements:
        replace.update(replacements)
    if block_bindings is None:
        files.append(str(dest / "MediaObserver.cpo"))
        if view:
            files.append(str(dest / "SagitApfsView.cpo"))
            replace[VFS_INIT] = dest / "view-init.o"
        if mapped:
            replace[MBUF] = dest / "view-mbuf.o"
        if events:
            libs[names.index("libSagitIOHID.a")] = f"-Wl,-force_load,{events}"
    else:
        libs[names.index("libSourceStorage.a")] = f"-Wl,-force_load,{block_bindings}"
        replace[STARTUP] = dest / "trust-startup.o"
    for name, new in replace.items():
        old = str(obj / name)
        check(files.count(old) == 1, f"expected one {name}")
        files[files.index(old)] = str(new)
    files.extend(str(path) for path in extra_files)
    filelist = dest / "link.filelist"
    filelist.write_text("\n".join(files) + "\n")
    subprocess.run([*flags, "-filelist", filelist, "version.o", "lastkerneldataconst.o",
                    "lastkernelconstructor.o", "-o", dest / "kernel.native", *libs], cwd=obj, check=True)


def prelink(args, dest, baseline, *, wave2):
    emit = args.tree / "kits/XnuPrelink/emit_prelink.py"
    native = dest / "kernel.native"
    kernel = dest / "kernel.macho"
    if wave2:
        profile = tomllib.loads((args.wave2 / "docs/stage3-20h392-waves.toml").read_text())
        roots = [name for key in ("wave1", "wave2") for name in profile["waves"][key]["required_roots"]]
        plan = WAVE["prelink"](emit, native, args.kernelcache, roots, WAVE["SLIDE"], WAVE["AMFI"],
                               WAVE["AMFI_SLID"], kernel, args.tree, os.environ)
        result = WAVE["verify_plan"](plan, kernel, native, set(baseline["components"]),
                                     WAVE["AMFI"], WAVE["AMFI_SLID"], WAVE["SLIDE"])
    else:
        command = [*PYTHON, emit, "--kernel", native, "--prelinked", args.kernelcache,
                   f"--slide={WAVE['SLIDE']}", "--output", kernel]
        for root in baseline["components"]:
            command += ["--root", root]
        subprocess.run(command, cwd=args.tree, check=True)
        result = WAVE["load_json"](dest / "kernel.json")
    check(result["components"] == baseline["components"], "prelink component mismatch")
    check(result["original_executable_sha256"] == baseline["original_executable_sha256"],
          "component digests changed")
    check(result["early_security_initializers"] == baseline["early_security_initializers"],
          "security initializer mismatch")
    check(result["candidate_sha256"] == sha(kernel), "candidate digest mismatch")
    stripped = dest / "kernel.stripped.macho"
    subprocess.run([*PYTHON, args.donor / "tools/strip-prelinked-kernel.py", kernel, stripped], check=True)
    subprocess.run([*PYTHON, HERE.parent / "rebase-sagit-sections.py", kernel, stripped], check=True)
    return {"components": result["components"], "early_security_initializers": result["early_security_initializers"],
            "candidate_sha256": result["candidate_sha256"], "kernel_sha256": sha(stripped),
            "map_sha256": sha(dest / "kernel-link.map"), "plan_sha256": sha(dest / "kernel.json")}


def check_pan_tree(tree, obj, source):
    plan = WAVE["load_json"](tree.parent / "kernel/kernel.json")
    check(plan["native_sha256"] == sha(obj / "mach.development.bcm2837.unstripped.noctf"),
          "development kernel does not match object tree")
    check(plan["candidate_sha256"] == sha(tree.parent / "kernel/kernel.macho"), "wrong development kernel")
    for key in ("components", "original_sha256", "original_executable_sha256", "early_security_initializers"):
        check(plan[key] == source[key], f"unexpected development kernel {key}")
    for unit in ("copyio", "pcb", "platform_tests"):
        record = recipe(obj, f"osfmk/DEVELOPMENT/{unit}.o")
        flags = record["arguments"]
        check("XNU_NATIVE_PAN=1" in flags and "-march=armv8.1-a" in flags,
              f"{unit} needs the QEMU native PAN configuration")
    ram_init.check_offsets(obj)
    return plan["native_sha256"]


def build(args):
    output = args.output_dir.resolve()
    obj = args.tree / "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837"
    source = WAVE["load_json"](args.baseline / "kernel.json")
    full = args.closure_dir / "wave2-static"
    target = WAVE["load_json"](full / "kernel.json")
    metadata = WAVE["load_json"](BASELINE)
    check(source["candidate_sha256"] == sha(args.baseline / "kernel.macho") ==
          "4590ae9dc67f939a371ab2b0ce9a439855602170e1e5c9cac0bdd4f3edd1fee3", "wrong M6c kernel")
    if args.dev_init:
        pan_native = check_pan_tree(args.tree, obj, source)
    else:
        check(source["native_sha256"] == sha(obj / "mach.development.bcm2837.unstripped.noctf"),
              "object tree does not match the M6c kernel")
    check(sha(args.kernelcache) == WAVE["KC_SHA256"] == source["original_sha256"] ==
          target["original_sha256"], "kernelcache mismatch")
    check(target["candidate_sha256"] == metadata["wave2_transport"]["prelink_sha256"] ==
          sha(full / "kernel.macho"), "wrong Wave 2 input")
    check(len(source["components"]) == 5 and len(target["components"]) == 17, "unexpected component count")
    for parent in (args.tree, args.unixnu, args.wave2, HERE.parents[1]):
        check(not output.is_relative_to(parent), "use a new output directory outside the source trees")
    output.mkdir(parents=True)
    dev = output / ("dev-init" if args.dev_init else "storage")
    wave = output / "wave2"
    dev.mkdir()

    archive = build_driver(args, output)
    build_irq(args.tree, obj, output)
    build_config(args.tree, obj, dev, observer=True)
    observer = recipe(obj, PLATFORM)
    events = None
    if args.event_source:
        events = build_events(args.event_source, output, args.touch_trace)
        observer["arguments"] += ["-DSAGIT_SOURCE_EVENTS=1"]
    if args.files:
        file_targets.write_header(args.closure_dir, dev / "FileTargets.hpp")
        observer["arguments"] += ["-DSAGIT_APFS_FILES=1", "-iquote", str(dev)]
    compile_object(args.tree, observer, HERE / "MediaObserver.cpp", dev / "MediaObserver.cpo")
    if args.view:
        build_view(args, obj, dev)
    if args.mapped:
        build_mbuf(args.tree, obj, dev)
    link(obj, dev, archive, events=events, view=args.view, mapped=args.mapped)
    fixture = prelink(args, dev, source, wave2=False)
    if args.dev_init:
        root = dev / "rootfs.hfs"
        view_flag = "--qemu-mapped" if args.mapped else "--qemu-view"
        if args.code_pages:
            view_flag = "--qemu-code-pages"
        if args.dyld_closure:
            view_flag = "--qemu-dyld"
        options = [view_flag, dev] if args.view else []
        subprocess.run(["bash", HERE.parent / "build-rootfs-hfs.sh", root, *options], check=True,
                       env=dict(os.environ, DONOR=str(args.donor), SOURCE_DATE_EPOCH="1798543163"))
        root_sha = ram_init.root_digest(args.view, args.mapped, args.code_pages, args.dyld_closure)
        check(sha(root) == root_sha, "unexpected development HFS root")
        fixture.update(root_sha256=root_sha, pan_native_sha256=pan_native)
        if args.view:
            fixture["view_manifest_sha256"] = file_targets.FILES_SHA256
        if args.mapped:
            fixture["mapped_files"] = True
        if args.code_pages:
            fixture["code_pages"] = True
        if args.dyld_closure:
            fixture["dyld_closure"] = True
        result = {"dev-init": fixture, "transport_archive_sha256": sha(archive), "source_sha256": VIRTIO_SHA,
                  "runtime_qualified": False}
        (output / "build.json").write_text(json.dumps(result, indent=2) + "\n")
        print("Development init fixture", fixture["kernel_sha256"])
        return

    # Independently link the same transport to the original 20H392 storage family.
    # Keep the early security initializer and the startup trust-cache calls.
    wave.mkdir()
    owner_root = None
    if args.owner_root_policies:
        verified_archive = build_driver(args, output, verified=True)
        owner_root = build_owner_root(args, obj, output)
        wave_archive = verified_archive
    else:
        wave_archive = archive
    build_config(args.tree, obj, wave, observer=False)
    WAVE["trust_startup"](obj / (STARTUP + ".json"), wave / "trust-startup.o", os.environ)
    glue = args.wave2 / "scripts/build-stage3-storage-glue.py"
    subprocess.run([*PYTHON, glue, "--kernel", full / "kernel.macho", "--plan", full / "kernel.json",
                    "--build-archive", "--asm-subset", "all16", "--out-dir", wave / "glue",
                    "--check-object", args.tree / "build/ram-block/libRamBlock.a", "--check-object", wave_archive,
                    "--fail-on-missing-early-init", "--fail-on-source-storage"],
                   env=dict(os.environ, PYTHONPATH=str(args.tree / "scripts")), check=True)
    if owner_root is None:
        link(obj, wave, wave_archive, wave / "glue/libSagitStorageBindings.a")
    else:
        link(obj, wave, wave_archive, wave / "glue/libSagitStorageBindings.a",
             extra_files=owner_root["extra_files"],
             replacements={"bsd/DEVELOPMENT/bsd_init.o": owner_root["bsd_init"]})
    merged = prelink(args, wave, target, wave2=True)
    WAVE["storage_glue"](glue, wave / "kernel.macho", wave / "kernel.json", archive,
                         wave / "final-glue", args.tree, args.wave2, os.environ, final=True)
    check(sha(wave / "glue/original-bindings.S") == sha(wave / "final-glue/original-bindings.S") ==
          metadata["wave2_build"]["storage_glue_original_bindings_sha256"], "storage bindings changed")
    for dest in (dev, wave):
        link_map = (dest / "kernel-link.map").read_text(errors="replace")
        check(link_map.count("libVirtioMmioBlock.a(NativeVirtioBlock.o)") == 1 and
              "_native_virtio_read_checkpoint" in link_map, "VirtIO driver missing or duplicated")
        check(("_sagit_vm_media_checkpoint" in link_map) == (dest == dev), "observer in wrong kernel")
        check(("_sagit_vm_file_checkpoint" in link_map) == (dest == dev and args.files),
              "file probe in wrong kernel")
        check(("_sagit_vm_event_checkpoint" in link_map) == (dest == dev and events is not None),
              "event probe in wrong kernel")
        if dest == wave and owner_root is not None:
            for symbol in ("_native_verified_block_root_authorized", "_vr_open", "_vr_xnu_crypto",
                           "_native_owner_root_checkpoint", "_verified_root_policies",
                           "_verified_root_policy_count"):
                check(symbol in link_map, f"missing owner-root symbol {symbol}")
    result = {"storage": fixture, "wave2": merged, "transport_archive_sha256": sha(archive),
              "source_sha256": VIRTIO_SHA, "runtime_qualified": False}
    if owner_root is not None:
        result["owner_root"] = owner_root["metadata"]
        result["owner_root"]["verified_driver_archive_sha256"] = sha(wave_archive)
    if args.files:
        result["storage"]["file_manifest_sha256"] = file_targets.FILES_SHA256
    if events:
        result["storage"]["event_archive_sha256"] = sha(events)
        result["storage"]["event_queue_capacity"] = 4096
        if args.touch_trace:
            result["storage"]["touch_trace_sha256"] = sha(args.touch_trace)
    (output / "build.json").write_text(json.dumps(result, indent=2) + "\n")
    print("Storage fixture", fixture["kernel_sha256"])
    print("Wave 2 link", merged["kernel_sha256"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dev-init", action="store_true", help="build the native PAN development HFS test")
    parser.add_argument("--view", action="store_true", help="mount APFS as restricted data volumes under dev-init")
    parser.add_argument("--mapped", action="store_true", help="compare read and read-only mmap for all view files")
    parser.add_argument("--code-pages", action="store_true", help="compare mapped pages with original CodeDirectories")
    parser.add_argument("--dyld-closure", action="store_true", help="resolve guest Mach-O dependencies via pread")
    parser.add_argument("--files", action="store_true", help="read APFS files in the storage fixture")
    parser.add_argument("--event-source", type=lambda s: Path(s).resolve(),
                        help="IOHIDFamily-1915.140.3 checkout for the QEMU touch event test")
    parser.add_argument("--touch-trace", type=Path, help="replay the recorded F12 slot changes in QEMU")
    parser.add_argument("--owner-root-policies", type=lambda s: Path(s).resolve(),
                        help="directory with OS/SystemOS VROOT manifests and trusted-key.bin")
    for option in ("tree", "baseline", "closure-dir", "unixnu", "wave2", "kernelcache", "donor", "output-dir"):
        parser.add_argument("--" + option, type=lambda s: Path(s).resolve(), required=True)
    args = parser.parse_args()
    if args.view and not args.dev_init:
        parser.error("--view requires --dev-init")
    if args.mapped and not args.view:
        parser.error("--mapped requires --view")
    if args.code_pages and not args.mapped:
        parser.error("--code-pages requires --mapped")
    if args.dyld_closure and not args.code_pages:
        parser.error("--dyld-closure requires --code-pages")
    if args.dev_init and (args.files or args.event_source):
        parser.error("--dev-init uses a separate PAN build tree and root")
    if args.touch_trace and not args.event_source:
        parser.error("--touch-trace requires --event-source")
    os.environ.update(PYTHONDONTWRITEBYTECODE="1", UNIXNU_XNU_ARCH="arm64", UNIXNU_IOS_VERSION="16.0")
    try:
        build(args)
    except (OSError, ValueError, KeyError, WAVE["BuildError"], subprocess.CalledProcessError) as error:
        parser.exit(2, f"{parser.prog}: {error}\n")


if __name__ == "__main__":
    main()
