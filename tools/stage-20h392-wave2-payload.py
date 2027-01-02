#!/usr/bin/env python3
"""Assemble a Wave 2 host fixture and check its FAT contents with DarwinBoot."""

import argparse
import ast
import ctypes
import hashlib
import json
from pathlib import Path
import re
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib


TOOLS = Path(__file__).resolve().parent
PROFILE = Path("profiles/os/ios-16.7.16-20H392")
PREFIX = "::/EFI/UniXNU/"
PYTHON = [sys.executable, "-B"]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def merge_profile(args, build, output):
    wave2, closure = args.wave2, args.closure_dir
    waves = tomllib.loads((wave2 / "docs/stage3-20h392-waves.toml").read_text())
    base_path = args.unixnu / PROFILE / "profile.toml"
    if not base_path.is_file():
        base_path = args.donor / PROFILE / "profile.toml"
    base = base_path.read_text()
    # Match build-v140.sh and the d20ap identity in the pinned restore.
    base = base.replace('"chip_id" = 32785', '"chip_id" = 32789')
    base = base.replace('"target" = "arm64-apple-ios16.0"', '"target" = "ios"')
    if "ios_version" not in tomllib.loads(base)["os"]:
        base = base.replace('"sdk" = "16.0"', '"sdk" = "16.0"\n"ios_version" = "16.0"')
    profile = tomllib.loads(base)
    require(profile["os"].get("ios_version") == "16.0" and profile["os"]["target"] == "ios",
            "expected arm64 iOS 16.0 kernel target")
    require(profile["ipsw"]["chip_id"] == 0x8015 and profile["ipsw"]["board_id"] == 2 and
            profile["ipsw"]["device_class"] == "d20ap", "expected d20ap restore identity")
    spec = profile["kernel"]["prelink"]
    require(profile["ipsw"]["build"] == "20H392" and
            spec["kernelcache_sha256"] == build["kernelcache_sha256"], "OS profile mismatch")
    roots = [item for wave in ("wave1", "wave2") for item in waves["waves"][wave]["required_roots"]]
    security = waves["security"]
    bundle = security["early_security_init_bundle"]
    early = security["early_security_init_candidate_unslid"]
    slid = int(early, 0) + int(spec["slide"], 0)
    require(build["early_security_initializers"] == {bundle: hex(slid)}, "wrong AMFI initializer")
    require(len(roots) == 14 and set(roots) <= set(build["components"]), "Wave 2 roots mismatch")
    replacement = f'roots = {json.dumps(roots)}\nearly_security_init = "{bundle}={early}"'
    merged, count = re.subn(r'(?m)^"?roots"?\s*=\s*\[.*\]$', replacement, base)
    require(count == 1, "expected exactly one roots array in the stock OS profile")
    merged += "\n" + (TOOLS.parent / PROFILE / "m7.toml").read_text()
    combined = tomllib.loads(merged)
    require(combined["kernel"]["prelink"]["roots"] == roots, "prelink profile mismatch")
    root = runpy.run_path(str(TOOLS / "stage-20h392-root.py"))
    readback = root["verify_output"](closure / "stage3-20H392")
    for item, window in zip(combined["userdata"]["windows"], readback["windows"], strict=True):
        name = item["name"]
        require(name == window["name"], "wrong window order")
        for key in ("volume_uuid", "image_sha256"):
            expected = combined["root"][name.lower() + "_" + key]
            actual = window["volume_uuid" if key == "volume_uuid" else "sha256"]
            require(actual == expected, f"{name} {key} mismatch")
    for key in ("image_sha256", "manifest_sha256"):
        require(combined["userdata"][key] == readback[key], f"userdata {key} mismatch")
    (output / "profile.toml").write_text(merged)
    return combined


def verify_calls(unixnu, build, packed):
    """Check the two BL targets in the file that will be read from FAT."""
    sys.path.insert(0, str(unixnu / "kits/XnuPrelink"))
    import native_prelink

    kernel = packed.read_bytes()
    segments = native_prelink.macho(kernel)["segments"]
    symbols = {}
    required = ["_kernel_bootstrap_thread", "_trust_cache_runtime_init", "_load_static_trust_cache"]
    for line in (build / "kernel-link.map").read_text(errors="replace").splitlines():
        match = re.match(r"^(0x\w+)\s+(0x\w+)\s+\[\s*\d+\]\s+(\S+)$", line)
        if match and match[3] in required:
            symbols[match[3]] = int(match[1], 16), int(match[2], 16)
    start, size = symbols[required[0]]
    offset = native_prelink.backed_offset(segments, start, size, len(kernel))
    calls = []
    for index in range(0, size, 4):
        word, = struct.unpack_from("<I", kernel, offset + index)
        if word >> 26 != 0x25:
            continue
        displacement = ((word & 0x3ffffff) ^ 0x2000000) - 0x2000000
        target = start + index + displacement * 4
        for name in required[1:]:
            if target == symbols[name][0]:
                calls.append(dict(call=hex(start + index), function=name, target=hex(target)))
    require([entry["function"] for entry in calls] == required[1:], "missing trust cache startup calls")
    return calls


def loader_check(unixnu, adt, bundle, scratch):
    # Reuse the UniXNU host definitions and compile both production parsing functions.
    source = unixnu / "drivers/DarwinBoot"
    driver = source / "DarwinBootPkg/Driver"
    test = ast.parse((source / "Test/test-adt-window.py").read_text())
    preamble = next(ast.literal_eval(item.value) for item in test.body
                    if isinstance(item, ast.Assign) and getattr(item.targets[0], "id", "") == "preamble")
    code = (driver / "DarwinBoot.c").read_text()
    parsers = code[code.index("STATIC\nBOOLEAN\nAdtNode ("):code.index("\nSTATIC\nEFI_STATUS\nGetMap (")]
    entry = """
int verify(const UINT8 *tree, UINTN size, const UINT8 *bytes, UINTN len,
           UINT64 *window, UINTN *ramdisk, UINTN *tc) {
    UINTN at = 0, addon = MAX_UINTN, policy = MAX_UINTN, excluded = MAX_UINTN;
    UINTN capacity = 0, inputs = MAX_UINTN;
    BOOLEAN packed = FALSE;
    *ramdisk = MAX_UINTN;
    *tc = MAX_UINTN;
    *window = 0;
    if (!AdtNode(tree, size, &at, 0, 3, ramdisk, tc, &addon, &policy, window,
                 &packed, &excluded, &capacity, &inputs) || at != size) return -1;
    if (*ramdisk == MAX_UINTN || *tc == MAX_UINTN || packed ||
        !IsZeroBuffer(tree + *ramdisk, 16) || !IsZeroBuffer(tree + *tc, 16)) return -2;
    return ValidTrustCaches(bytes, len);
}
"""
    library = scratch / "parser.dylib"
    subprocess.run(["xcrun", "clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-dynamiclib",
                    "-I", driver, "-x", "c", "-", "-o", library],
                   input=(preamble + parsers + entry).encode(), check=True)
    verify = ctypes.CDLL(str(library)).verify
    pointer = ctypes.POINTER(ctypes.c_size_t)
    verify.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t,
                       ctypes.POINTER(ctypes.c_uint64), pointer, pointer]
    window = ctypes.c_uint64()
    ramdisk, trust = ctypes.c_size_t(), ctypes.c_size_t()
    for data, expected in ((bundle[:-1], 0), (bundle, 1)):
        status = verify(adt, len(adt), data, len(data), ctypes.byref(window),
                        ctypes.byref(ramdisk), ctypes.byref(trust))
        require(status == expected, f"DarwinBoot host parser returned {status} for {len(data)} bytes")
    return dict(owned_bytes=window.value, ramdisk_offset=ramdisk.value, trust_offset=trust.value,
                valid_trust_caches=True, rejected_truncation=True)


def read_fat(fat, path):
    return subprocess.check_output(["mtype", "-i", fat, PREFIX + path])


def assemble(args, output, scratch):
    build, wave2, base = args.build, args.wave2, args.baseline
    manifest = json.loads((base / "manifest.json").read_text())
    for name in ("kernel.macho.adt", "rootfs.hfs", "payload.img"):
        require(digest(base / name) == manifest["files"][name]["sha256"], f"baseline mismatch: {name}")
    record = json.loads((build / "build-result.json").read_text())
    require(digest(build / "kernel.macho") == record["candidate_sha256"], "candidate mismatch")
    require(digest(build / "kernel.json") == record["plan_sha256"], "plan mismatch")
    packed = output / "kernel.stripped.macho"
    subprocess.run([*PYTHON, args.donor / "tools/strip-prelinked-kernel.py", build / "kernel.macho",
                    packed], check=True)
    subprocess.run([*PYTHON, TOOLS / "rebase-sagit-sections.py", build / "kernel.macho", packed], check=True)
    calls = verify_calls(args.unixnu, build, packed)

    adt = output / "kernel.macho.adt"
    patch = wave2 / "scripts/patch-sagit-adt-security.py"
    subprocess.run([*PYTHON, patch, base / adt.name, "-o", adt, "--random-nonce"], check=True)
    tree = runpy.run_path(str(patch))["parse_adt"](adt.read_bytes())
    chosen, = tree.find_children("chosen")
    memory, = chosen.find_children("memory-map")
    require(not memory.find_props("TrustCache"), "baseline already contains a trust cache slot")
    memory.set_prop("TrustCache", bytes(16))
    adt.write_bytes(tree.to_bytes())

    source = scratch / "original.img"
    shutil.copyfile(base / "payload.img", source)
    for name, path in (("kernel.macho", packed), ("kernel.macho.adt", adt)):
        subprocess.run(["mcopy", "-o", "-i", source, path, PREFIX + "Payloads/" + name], check=True)
    bundle = args.closure_dir / "ValidTrustCaches-supplied.bin"
    fat = output / "payload.img"
    subprocess.run([*PYTHON, wave2 / "tools/inject-trustcache.py", "--fat", source, "--out", fat,
                    "--trustcache", bundle], check=True)
    config = tomllib.loads(read_fat(fat, "unixnu.toml").decode())
    entry, = [item for item in config["entry"] if item["id"] == config["boot"]["default"]]
    require(entry["type"] == "xnu" and entry["path"] == "Payloads/kernel.macho" and
            entry["initrd"] == "Payloads/root.img" and entry["args"] == manifest["boot_args"] and
            "rd=md0" in entry["args"].split(), "unexpected FAT boot configuration")
    inputs = {"kernel.macho": packed, "kernel.macho.adt": adt, "root.img": base / "rootfs.hfs",
              "kernel.macho.trustcache": bundle}
    hashes = {}
    for name, path in inputs.items():
        data = read_fat(fat, "Payloads/" + name)
        require(data == path.read_bytes(), f"FAT readback mismatch: {name}")
        hashes[name] = hashlib.sha256(data).hexdigest()
    loader = loader_check(args.unixnu, adt.read_bytes(), bundle.read_bytes(), scratch)
    profile = merge_profile(args, record, output)
    require([hashes["kernel.macho.trustcache"]] == profile["payload"]["trust_cache_sha256"],
            "trust bundle does not match the 20H392 profile")
    report = {
        "scope": "offline Wave 2 FAT16 transport with HFS RAM test root",
        "boot_args": entry["args"], "payload_sha256": digest(fat),
        "prelink_sha256": record["candidate_sha256"], "readback_sha256": hashes,
        "profile_sha256": digest(output / "profile.toml"), "darwinboot_host": loader,
        "startup_calls": calls, "device_boot_qualified": False,
        "trust_cache_runtime_verified": False, "apfs_root_mounted": False,
        "native_launchd_pid1_verified": False, "springboard_runtime_verified": False,
    }
    report_path = output / "manifest.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n")
    subprocess.run([*PYTHON, wave2 / "scripts/check-stage3-closure.py", "--kernel", build / "kernel.macho",
                    "--plan", build / "kernel.json", "--adt", adt, "--manifest", report_path,
                    "--target-wave", "2", "--strict", "--json-out", output / "wave2-closure.json"], check=True)
    print(json.dumps(report, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("build", "baseline", "closure-dir", "unixnu", "donor", "wave2", "output-dir"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    try:
        target = args.output_dir.absolute()
        require(not target.exists() and not target.is_symlink(), f"output already exists: {target}")
        with tempfile.TemporaryDirectory(dir=target.parent) as directory:
            scratch = Path(directory)
            work = scratch / "wave2"
            work.mkdir()
            assemble(args, work, scratch)
            root = runpy.run_path(str(TOOLS / "stage-20h392-root.py"))
            root["publish_exclusive"](work, target)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as exc:
        parser.exit(2, f"{parser.prog}: {exc}\n")


if __name__ == "__main__":
    main()
