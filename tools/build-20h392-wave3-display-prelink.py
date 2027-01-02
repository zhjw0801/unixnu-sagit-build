#!/usr/bin/env python3
"""Build and audit the offline 20H392 Wave 3 display prelink."""

import argparse
import json
import lzma
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tomllib


ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "reports/m8-pre-20h392-wave3-prelink.json"
KC_SHA256 = "ae36144edbd1aebce562b662ed0c19053c95026d0950eeab5c9e695fe72e2f71"
SLIDE = -0x1000000
AMFI = "com.apple.driver.AppleMobileFileIntegrity"
AMFI_ORIGINAL = 0xfffffff0056f8320
EARLY_INIT = {AMFI: AMFI_ORIGINAL + SLIDE}
DISPLAY_ROOTS = (
    "com.apple.iokit.IOSurface",
    "com.apple.iokit.IOMobileGraphicsFamily",
    "com.apple.driver.AppleM2ScalerCSCDriver",
    "com.apple.driver.IODARTFamily",
)
RAMDISK_LIMIT = 36 << 20
MAX_RAW_SIZE = 64 << 20
LZMA_PRESET = 6

WAVE2 = runpy.run_path(str(ROOT / "tools/build-20h392-wave2-offline.py"))
GOP = runpy.run_path(str(ROOT / "tools/build-sagit-gop-framebuffer.py"))
need = WAVE2["need"]
sha256 = WAVE2["sha256"]


def components(record, label):
    names = record.get("components")
    need(isinstance(names, list) and all(isinstance(name, str) and name for name in names)
         and len(names) == len(set(names)), f"{label} has invalid components")
    return set(names)


def run(command, output, env, *, print_stdout=True):
    result = subprocess.run(command, cwd=output, env=env, capture_output=True, text=True)
    if print_stdout:
        print(result.stdout, end="")
    print(result.stderr, end="", file=sys.stderr)
    return result


def symbol_audit(obj, kernel, link_map, output, env):
    undefined = GOP["object_info"](obj)["nm_undefined"]
    candidate = run(["xcrun", "nm", "-j", "-gU", str(kernel)], output, env, print_stdout=False)
    candidate.check_returncode()
    definitions = set(candidate.stdout.splitlines())
    link_map_symbols = GOP["live_link_symbols"](link_map, set(undefined))
    resolved = {
        name: {"candidate_external": name in definitions,
               "wave2_map_objects": link_map_symbols.get(name, [])}
        for name in undefined if name in definitions or name in link_map_symbols
    }
    return {
        "object_sha256": sha256(obj), "wave2_map_sha256": sha256(link_map),
        "undefined_symbols": undefined, "resolved": resolved,
        "remaining_unresolved": sorted(set(undefined) - resolved.keys()),
        "method": "Exact defined external names in candidate Mach-O or live Wave 2 ld map entries. "
                  "Stripped kext implementations without exact symbol evidence remain unresolved.",
    }


def measure(path):
    compressor = lzma.LZMACompressor(format=lzma.FORMAT_ALONE, preset=LZMA_PRESET)
    estimated_bytes = 0
    with path.open("rb") as image:
        for chunk in iter(lambda: image.read(1 << 20), b""):
            estimated_bytes += len(compressor.compress(chunk))
    estimated_bytes += len(compressor.flush())
    raw_bytes = path.stat().st_size
    return {
        "raw_bytes": raw_bytes, "raw_limit_bytes": MAX_RAW_SIZE,
        "fits_raw_limit": raw_bytes <= MAX_RAW_SIZE,
        "lzma_alone_bytes": estimated_bytes, "lzma_preset": LZMA_PRESET,
        "ramdisk_limit_bytes": RAMDISK_LIMIT,
        "fits_ramdisk_limit": estimated_bytes <= RAMDISK_LIMIT,
    }


def build(args):
    emit = args.tree / "kits/XnuPrelink/emit_prelink.py"
    profile = args.wave2 / "docs/stage3-20h392-waves.toml"
    output = args.output_dir
    for path in (emit, profile, args.native, args.wave2_map, args.wave2_result,
                 args.kernelcache, args.stripper, args.gop_obj):
        need(path.is_file(), f"missing input: {path}")
        need(not output.is_relative_to(path.parent), f"output overlaps input directory: {path.parent}")
    for path in (args.tree, args.wave2, ROOT):
        need(not output.is_relative_to(path), f"output overlaps source tree: {path}")
    need(not output.exists(), f"output directory already exists: {output}")

    original_sha = sha256(args.kernelcache)
    need(original_sha == KC_SHA256, f"kernelcache SHA-256 mismatch: {original_sha}")
    config = tomllib.loads(profile.read_text(encoding="utf-8"))
    base_roots = [name for wave in ("wave1", "wave2")
                  for name in config["waves"][wave]["required_roots"]]
    need(len(base_roots) == len(set(base_roots)) == 14, "expected 14 unique Wave 1+2 roots")
    need(set(DISPLAY_ROOTS) <= set(config["waves"]["wave3"]["required_roots"]),
         "Wave 3 profile lacks display roots")
    roots = [*base_roots, *DISPLAY_ROOTS]
    need(len(roots) == len(set(roots)), "display and baseline roots overlap")
    baseline = WAVE2["load_json"](args.wave2_result)
    wave2_components = components(baseline, "Wave 2")
    need(len(wave2_components) == baseline.get("component_count") == 17
         and set(base_roots) <= wave2_components, "invalid Wave 2 component baseline")
    native_sha = sha256(args.native)
    need(baseline.get("native_sha256") == native_sha
         and baseline.get("kernelcache_sha256") == original_sha, "Wave 2 input hash mismatch")
    report = {
        "schema_version": 1, "runtime_qualified": False, "bootable": False,
        "original_sha256": original_sha, "native_sha256": native_sha, "slide": SLIDE,
        "roots": roots, "wave2_components": sorted(wave2_components),
        "wave2_result_sha256": sha256(args.wave2_result),
    }

    output.mkdir()
    temporary = output / "tmp"
    temporary.mkdir()
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", TMPDIR=str(temporary))
    kernel = output / "kernel.macho"
    command = [sys.executable, "-B", str(emit), "--kernel", str(args.native),
               "--prelinked", str(args.kernelcache), f"--slide={SLIDE:#x}",
               "--early-security-init", f"{AMFI}={AMFI_ORIGINAL:#x}", "--output", str(kernel)]
    for root in roots:
        command.extend(("--root", root))
    emitted = run(command, output, env)
    report["emit_exit_code"] = emitted.returncode
    if emitted.returncode:
        report.update(status="emit_failed", emit_stdout=emitted.stdout, emit_stderr=emitted.stderr)
        return report, emitted.returncode

    plan_path = kernel.with_suffix(".json")
    plan = WAVE2["load_json"](plan_path)
    for field, expected in {
        "original_sha256": original_sha, "native_sha256": native_sha,
        "candidate_sha256": sha256(kernel), "slide": SLIDE,
        "early_security_initializers": EARLY_INIT,
    }.items():
        need(plan.get(field) == expected, f"prelink plan {field} mismatch")
    wave3_components = components(plan, "Wave 3")
    need(set(roots) <= wave3_components, "prelink plan is missing requested roots")
    stripped = output / "kernel.stripped.macho"
    run([sys.executable, "-B", str(args.stripper), str(kernel), str(stripped)], output, env).check_returncode()
    report.update(
        status="static-prelink-complete", candidate_sha256=plan["candidate_sha256"],
        candidate_bytes=kernel.stat().st_size, plan_sha256=sha256(plan_path),
        stripped_sha256=sha256(stripped), early_security_initializers=plan["early_security_initializers"],
        component_count=len(wave3_components), components=sorted(wave3_components),
        added_components=sorted(wave3_components - wave2_components),
        removed_components=sorted(wave2_components - wave3_components),
        sizes=measure(stripped),
        native_gop_presenter=symbol_audit(args.gop_obj, kernel, args.wave2_map, output, env),
    )
    return report, 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("tree", "wave2", "native", "wave2-map", "wave2-result", "kernelcache",
                 "stripper", "gop-obj", "output-dir"):
        parser.add_argument(f"--{name}", required=True, type=lambda value: Path(value).resolve())
    args = parser.parse_args()
    try:
        report, exit_code = build(args)
        REPORT.write_bytes(GOP["report_bytes"](report))
    except (OSError, ValueError, KeyError, WAVE2["BuildError"], subprocess.CalledProcessError) as error:
        parser.exit(1, f"Wave 3 prelink failed: {error}\n")
    print(f"{REPORT} ({report['status']})")
    return exit_code if exit_code >= 0 else 128 - exit_code


if __name__ == "__main__":
    raise SystemExit(main())
