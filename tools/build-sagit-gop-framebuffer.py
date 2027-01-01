#!/usr/bin/env python3
"""Build and audit the Sagit 20H392 GOP driver in a private ARM64 directory."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
OFFLINE = Path("/Volumes/BACKUP_A/sagit-20h392/offline-closure-20H392")
BUILD_ROOT = OFFLINE / "m8-pre-gop-arm64"
TREE = Path("/private/tmp/mi6-native.CqOwzyMI/build1/unixnu-src/out/sagit/ios-16.7.16-20H392/sagit/tree")
SOURCE = ROOT.parent / "unixnu-src/drivers/GopFramebuffer"
STOCK = ROOT.parent / "artifacts/local-mac-inputs/ipsw/20H392/kernelcache.decompressed"
WAVE2 = OFFLINE / "qemu-owner-root-20H392/wave2"
REPORT = ROOT / "reports/m8-pre-gop-arm64-closure.json"
RECIPE = Path("build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json")
TARGET = "arm64-apple-ios16.0"
LEGACY_HEADER = "OriginalLegacyFramebufferABI.h"
UNITS = ("NativeLegacyDisplay", "NativeGOPPresenter")
ARCHIVE = "libGopFramebuffer.a"
DISPLAY_BUNDLES = (
    "com.apple.iokit.IOSurface",
    "com.apple.iokit.IOMobileGraphicsFamily",
    "com.apple.driver.AppleM2ScalerCSCDriver",
    "com.apple.driver.IODARTFamily",
)
LINK_SYMBOL = re.compile(r"^0x[0-9a-fA-F]+\s+0x[0-9a-fA-F]+\s+\[\s*(\d+)\]\s+(\S+)$")
LINK_OBJECT = re.compile(r"^\[\s*(\d+)\]\s+(.+)$")


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def report_bytes(report):
    return (json.dumps(report, indent=2, sort_keys=True) + "\n").encode("utf-8")


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tree", type=Path, default=TREE)
    parser.add_argument("--source", type=Path, default=SOURCE, help="GopFramebuffer source directory")
    parser.add_argument("--kernelcache", type=Path, default=STOCK, help="stock 20H392 kernelcache")
    parser.add_argument("--wave2-dir", type=Path, default=WAVE2, help="directory of map, native and prelinked images")
    parser.add_argument("--out", type=Path, default=BUILD_ROOT, help="unused destination within the M8-pre build root")
    parser.add_argument("--report", type=Path, default=REPORT, help="repo report or a new JSON file in the private output")
    parser.add_argument("--legacy-abi-dir", type=Path, help="read-only directory of a qualified generated legacy header")
    args = parser.parse_args(argv)
    for name in ("tree", "source", "kernelcache", "wave2_dir", "out", "report", "legacy_abi_dir"):
        path = getattr(args, name)
        if path is not None:
            setattr(args, name, path.resolve())

    # Anchor write paths to the requested directories. Never stage a build in an input.
    if not args.out.is_relative_to(BUILD_ROOT) or any(
        args.out.is_relative_to(path) or path.is_relative_to(args.out)
        for path in (args.tree, args.source, args.wave2_dir, args.kernelcache, args.legacy_abi_dir)
        if path is not None
    ):
        parser.error("--out must be inside the dedicated M8-pre build root and separate from all inputs")
    artifact_names = ("driver-tree", ARCHIVE, *(unit + ".o" for unit in UNITS))
    if any(os.path.lexists(args.out / name) for name in artifact_names):
        parser.error("--out already contains build artifacts; choose an unused directory inside the build root")
    if args.report != REPORT and (
        args.report.parent != args.out or args.report.suffix != ".json" or os.path.lexists(args.report)
    ):
        parser.error("--report must be the requested repo report or a new JSON file directly in --out")

    inputs = [args.tree / RECIPE, args.kernelcache, args.wave2_dir / "kernel-link.map",
              args.wave2_dir / "kernel.native", args.wave2_dir / "kernel.macho",
              args.source / "OriginalMobileFramebufferABI.h"]
    inputs.extend(args.source / (unit + ".cpp") for unit in UNITS)
    if args.legacy_abi_dir is not None:
        inputs.append(args.legacy_abi_dir / LEGACY_HEADER)
    for path in inputs:
        if not path.is_file():
            parser.error(f"missing input file: {path}")
    return args


def command(args, cwd):
    env = dict(os.environ, LC_ALL="C", TMPDIR=str(cwd), ZERO_AR_DATE="1")
    result = subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True, errors="replace")
    return {"argv": list(args), "exit_code": result.returncode, "stdout": result.stdout, "stderr": result.stderr}


def checked(result):
    if result["exit_code"]:
        raise ValueError(f"{result['argv']} exited {result['exit_code']}: {result['stderr'].strip()}")
    return result["stdout"]


def private_recipe(args, record):
    private = args.out / "driver-tree"
    private.mkdir()  # Atomic claim of this output directory for a single run.
    for relative in (".cache/xnu-work", ".cache/fakeroot", "build/xnu/ios-obj"):
        link = private / relative
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to((args.tree / relative).resolve(strict=True), target_is_directory=True)
    cwd = Path(record["directory"])
    if cwd != (args.tree / RECIPE).parent:
        raise ValueError(f"unexpected compile-record working directory: {cwd}")
    return private.relative_to(args.out)


def compile_argv(args, record, private, sdk, clang, source, output=None):
    original = record["arguments"]
    if original.count(record["file"]) != 1 or original.count("-o") != 1:
        raise ValueError("compile record must contain one source and one -o")
    result = [clang]
    arguments = iter(original[1:])
    for flag in arguments:
        if flag == record["file"]:
            result.append(str(source))
        elif flag == "-o":
            next(arguments)
        elif flag in ("-arch", "-isysroot", "-target", "-MF", "-MT", "-MQ", "-MJ"):
            next(arguments)
        elif flag == "-Xclang":
            value = next(arguments)
            if not value.startswith("-W"):
                result.extend((flag, value))
        elif flag == "-I":
            include = next(arguments)
            path = (Path(record["directory"]) / include).relative_to(args.tree)
            result.extend(("-I", str(private / path)))
        elif flag.startswith("-fsanitize-ignorelist="):
            path = Path(flag.partition("=")[2]).relative_to(args.tree)
            result.append(f"-fsanitize-ignorelist={private / path}")
        elif flag.startswith(("-W", "--target=", "-mios-version-min=")) or flag in ("-c", "-MD", "-MMD", "-MP"):
            continue
        else:
            result.append(flag)
    result.extend((
        "-target", TARGET, "-isysroot", sdk, "-fdebug-compilation-dir=.", "-fno-color-diagnostics",
        "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-Wno-c99-designator",
        "-Wno-reorder-init-list", "-Wno-deprecated-enum-enum-conversion",
        "-Wno-unnecessary-virtual-specifier", "-I", str(private / ".cache/xnu-work/osfmk"),
    ))
    if args.legacy_abi_dir is not None:
        result.extend(("-I", str(args.legacy_abi_dir)))
    if output is None:
        result.extend(("-fsyntax-only", "-Wno-pragma-once-outside-header"))
    else:
        result.extend(("-c", "-o", output))
    return result


def symbol_list(name, option, cwd):
    result = command(["xcrun", "--sdk", "iphoneos", "nm", "-j", option, name], cwd)
    return sorted(set(checked(result).splitlines()))


def object_info(path):
    with path.open("rb") as stream:
        header = stream.read(32)
    if len(header) != 32 or struct.unpack_from("<4I", header) != (0xfeedfacf, 0x0100000c, 0, 1):
        raise ValueError(f"{path.name} is not an ARM64 Mach-O object")
    command_result = command(["xcrun", "--sdk", "iphoneos", "otool", "-l", path.name], path.parent)
    load_commands = checked(command_result)
    version = re.search(r"cmd LC_BUILD_VERSION\s+cmdsize \d+\s+platform (\S+)\s+minos (\S+)\s+sdk (\S+)",
                        load_commands)
    if version is None or version.group(1, 2) != ("2", "16.0"):
        raise ValueError(f"{path.name} does not declare iOS 16.0 in LC_BUILD_VERSION")
    exports = symbol_list(path.name, "-gU", path.parent)
    imports = symbol_list(path.name, "-u", path.parent)
    return {
        "name": path.name,
        "sha256": sha(path),
        "macho": {"architecture": "arm64", "platform": "iOS", "minos": version[2], "sdk": version[3]},
        "nm_defined_external": exports,
        "nm_undefined": imports,
        "defined_external_count": len(exports),
        "undefined_count": len(imports),
    }


def live_link_symbols(path, wanted):
    objects = {}
    symbols = {}
    section = ""
    seen_symbols = False
    # ld can copy arbitrary bytes from cstring sections into literal summaries.
    for line in path.read_text(errors="replace").splitlines():
        if line.startswith("# ") and line.endswith(":"):
            section = line
            seen_symbols |= section == "# Symbols:"
        if section == "# Object files:" and (match := LINK_OBJECT.fullmatch(line)):
            objects[match[1]] = match[2]
        if section == "# Symbols:" and (match := LINK_SYMBOL.fullmatch(line)) and match[2] in wanted:
            symbols.setdefault(match[2], set()).add(objects[match[1]])
    if not objects or not seen_symbols:
        raise ValueError(f"unexpected ld map layout: {path}")
    return {name: sorted(providers) for name, providers in symbols.items()}


def bundle_records(data, prelink):
    # Reuse the existing Mach-O section locator and OSUnserializeXML ID/IDREF parser.
    root, ids = prelink["_parse_prelink_xml"](prelink["_prelink_info_section"](data))
    records = {}
    for element in root.iter("dict"):
        fields = prelink["_dict_values"](element, ids)
        name = fields.get("CFBundleIdentifier")
        if not name or "CFBundleVersion" not in fields:
            continue  # A nested IOKit personality can repeat the bundle identifier.
        libraries = {}
        for key, value in zip(list(element)[::2], list(element)[1::2]):
            if key.text == "OSBundleLibraries":
                if "IDREF" in value.attrib:
                    value = ids[value.attrib["IDREF"]]
                libraries = prelink["_dict_values"](value, ids)
        if name in records:
            raise ValueError(f"duplicate prelink bundle: {name}")
        records[name] = {
            "version": fields["CFBundleVersion"],
            "executable": fields.get("CFBundleExecutable"),
            "executable_size": int(fields.get("_PrelinkExecutableSize", "0"), 0),
            "libraries": libraries,
        }
    return records


def closure(stock, wave2):
    required = set(DISPLAY_BUNDLES)
    pending = list(DISPLAY_BUNDLES)
    while pending:
        name = pending.pop()
        for dep in stock.get(name, {}).get("libraries", {}):
            if dep not in required and dep not in wave2:
                required.add(dep)
                pending.append(dep)

    bundles = {}
    for name in sorted(required):
        entry = stock.get(name)
        current = wave2.get(name)
        if current and current["executable_size"]:
            category = "provided_by_wave2_prelink"
        elif entry and entry["executable_size"]:
            category = "wave3_prelink_required"
        else:
            category = "source_adaptation_or_provider_verification"
        bundles[name] = {"stock": entry, "wave2": current, "category": category}
    existing = {dep: wave2[dep]["version"] for entry in bundles.values() if entry["stock"]
                for dep in entry["stock"]["libraries"] if dep in wave2 and dep not in bundles}
    return {"bundles": bundles, "dependencies_already_in_wave2": existing}


def audit_imports(wave2, objects, cwd):
    wanted = {name for item in objects for name in item["nm_undefined"]}
    local = {name for item in objects for name in item["nm_defined_external"]}
    native = set(symbol_list(str(wave2 / "kernel.native"), "-gU", cwd))
    mapped = live_link_symbols(wave2 / "kernel-link.map", wanted)
    rows = {}
    for name in sorted(wanted):
        if name in local:
            category = "provided_by_built_gop_object"
        elif name in native:
            category = "provided_by_current_native_kernel"
        elif name == "_native_legacy_gpu_complete":
            category = "requires_unbuilt_legacy_object"
        else:
            category = "source_adaptation_or_unverified_provider"
        rows[name] = {"category": category, "native_external": name in native,
                      "wave2_map_objects": mapped.get(name, [])}
    return rows


def build(args):
    prelink = runpy.run_path(str(ROOT / "tools/audit-20h392-hid-abi.py"))
    stock_data, stock_sha = prelink["_read_kernelcache"](args.kernelcache)
    if stock_sha != prelink["PINNED_STOCK_20H392_SHA256"]:
        raise ValueError("stock kernelcache SHA-256 does not match 20H392")
    wave2_image = args.wave2_dir / "kernel.macho"
    wave2_data, wave2_sha = prelink["_read_kernelcache"](wave2_image)
    try:
        stock = bundle_records(stock_data, prelink)
        wave2 = bundle_records(wave2_data, prelink)
    except prelink["AuditError"] as error:
        raise ValueError(str(error)) from error
    recipe = args.tree / RECIPE
    record = json.loads(recipe.read_text().strip().rstrip(","))
    args.out.mkdir(parents=True, exist_ok=True)
    private = private_recipe(args, record)
    sdk = command(["xcrun", "--sdk", "iphoneos", "--show-sdk-path"], args.out)
    sdk_path = checked(sdk).strip()
    clang = checked(command(["xcrun", "--sdk", "iphoneos", "--find", "clang"], args.out)).strip()
    # Report SDK selection, but omit successful xcodebuild discovery logs with
    # timestamps and process IDs. Keep the compiler's own diagnostics verbatim.
    sdk_selection = {"argv": sdk["argv"], "exit_code": sdk["exit_code"], "path": sdk_path}
    compiler = command([clang, "--version"], args.out)
    checked(compiler)
    units = {}
    for unit in UNITS:
        source = args.source / (unit + ".cpp")
        name = unit + ".o"
        result = command(compile_argv(args, record, private, sdk_path, clang, source, name), args.out)
        obj = object_info(args.out / name) if result["exit_code"] == 0 else None
        units[unit] = {"compile": result, "source_sha256": sha(source), "object": obj}
    objects = [unit["object"] for unit in units.values() if unit["object"] is not None]

    header = args.source / "OriginalMobileFramebufferABI.h"
    syntax = command(compile_argv(args, record, private, sdk_path, clang, header), args.out)
    legacy_header_paths = [args.source / LEGACY_HEADER, args.tree / "build/native-legacy-display" / LEGACY_HEADER]
    if args.legacy_abi_dir is not None:
        legacy_header_paths.append(args.legacy_abi_dir / LEGACY_HEADER)
    legacy_headers = {str(path): sha(path) if path.is_file() else None for path in legacy_header_paths}
    archive = None
    archive_command = None
    if len(objects) == len(UNITS):
        archive_command = command(["xcrun", "--sdk", "iphoneos", "ar", "rcs", ARCHIVE,
                                   *(obj["name"] for obj in objects)], args.out)
        if archive_command["exit_code"] == 0:
            listing = checked(command(["xcrun", "--sdk", "iphoneos", "ar", "t", ARCHIVE], args.out))
            # Apple ar may list the table of contents beside the object members.
            members = [name for name in listing.splitlines() if not name.startswith("__.SYMDEF")]
            if members != [obj["name"] for obj in objects]:
                raise ValueError(f"unexpected archive members: {members}")
            archive = {
                "name": ARCHIVE,
                "sha256": sha(args.out / ARCHIVE),
                "members": members,
                "external_defined_count": len({name for obj in objects for name in obj["nm_defined_external"]}),
                "undefined_union_count": len({name for obj in objects for name in obj["nm_undefined"]}),
                "external_undefined_after_member_resolution": sorted(
                    {name for obj in objects for name in obj["nm_undefined"]}
                    - {name for obj in objects for name in obj["nm_defined_external"]}),
            }

    return {
        "schema_version": 1,
        "status": "archive_built" if archive else "archive_blocked",
        "build": {"cwd": str(args.out), "target": TARGET, "sdk": sdk_selection, "compiler": compiler,
                  "archive_environment": {"ZERO_AR_DATE": "1"},
                  "translation_units": units, "archive": archive, "archive_command": archive_command},
        "abi": {
            "generated_legacy_header_sha256_by_path": legacy_headers,
            "mobile_framebuffer_header": {"sha256": sha(header), "syntax_probe": syntax,
                                          "scope": "iOS 17 experimental declarations against the iOS 16 target's build headers"},
            "stock_iOS16_binary_abi_verified": False,
            "presenter_dependency": "Separate translation unit imports native_legacy_gpu_complete. The legacy unit "
                                    "calls native_legacy_gpu_offer, which needs glue to native_gop_gpu_offer.",
        },
        "inputs": {
            "compile_record": {"path": str(recipe), "sha256": sha(recipe)},
            "stock_kernelcache": {"path": str(args.kernelcache), "sha256": stock_sha,
                                  "section": "__PRELINK_INFO.__info"},
            "wave2_kernel": {"path": str(wave2_image), "sha256": wave2_sha,
                             "section": "__PRELINK_INFO.__info"},
            "wave2_native": {"path": str(args.wave2_dir / "kernel.native"), "sha256": sha(args.wave2_dir / "kernel.native")},
            "wave2_link_map": {"path": str(args.wave2_dir / "kernel-link.map"), "sha256": sha(args.wave2_dir / "kernel-link.map")},
        },
        "closure": {
            "object_imports": audit_imports(args.wave2_dir, objects, args.out),
            "imports_complete": len(objects) == len(UNITS),
            "source_adaptation": {
                "failed_translation_units": sorted(name for name, unit in units.items() if unit["compile"]["exit_code"]),
                "legacy_header_name": LEGACY_HEADER,
                "mobile_framebuffer_header_probe_exit_code": syntax["exit_code"],
                "legacy_gpu_offer_glue": "NativeLegacyDisplay calls native_legacy_gpu_offer; "
                                         "NativeGOPPresenter defines native_gop_gpu_offer with an extra IOService argument.",
            },
            "wave3": closure(stock, wave2),
            "scope": "Native exports are verified with nm and attributed against live map entries. "
                     "Stock bundle metadata gives dependency evidence; binary ABI, runtime registration and scanout are unverified.",
        },
    }


def main(argv=None):
    args = parse_args(argv)
    try:
        result = build(args)
        with tempfile.NamedTemporaryFile(dir=args.report.parent, delete=False) as stream:
            temp = Path(stream.name)
            try:
                stream.write(report_bytes(result))
                stream.close()
                temp.replace(args.report)
            finally:
                temp.unlink(missing_ok=True)
    except (LookupError, OSError, ValueError) as error:
        raise SystemExit(f"GOP audit failed: {error}") from error
    print(f"{args.report}: {result['status']}")
    return 0 if result["build"]["archive"] is not None else 1


if __name__ == "__main__":
    raise SystemExit(main())
