#!/usr/bin/env python3
"""Verify a prelinked 20H392 kernel.macho (+ optional ADT) against Stage 3 waves.

Pure Python stdlib. Parses:
  - docs/stage3-20h392-waves.toml
  - kernel.macho __PRELINK_INFO/__info XML plist fragment
  - kernel.macho LC_SYMTAB for duplicate libSourceStorage.a classes in __kernel__
  - kernel.json (extents, early_security_initializers, slide, original_sha256)
  - Optional kernel.macho.adt security contract check (via patch-sagit-adt-security.py)
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import plistlib
import struct
import sys
import tomllib
from typing import Any

MH_MAGIC_64 = 0xFEEDFACF
LC_SYMTAB = 0x2
LC_SEGMENT_64 = 0x19

DEFAULT_PROFILE = Path(__file__).resolve().parent.parent / "docs" / "stage3-20h392-waves.toml"


class ClosureError(ValueError):
    """Raised on malformed inputs or missing profile files."""


def load_adt_module() -> Any:
    helper = Path(__file__).resolve().parent / "patch-sagit-adt-security.py"
    spec = importlib.util.spec_from_file_location("patch_sagit_adt_security", helper)
    if spec is None or spec.loader is None:
        raise ClosureError(f"cannot load ADT helper from {helper}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def parse_macho_prelink_and_symtab(kernel_bytes: bytes) -> tuple[list[dict[str, Any]], dict[str, list[int]]]:
    if len(kernel_bytes) < 32:
        raise ClosureError("kernel.macho truncated")
    magic, _cpu, _sub, _ft, ncmds, sizeofcmds, _flags, _res = struct.unpack_from("<8I", kernel_bytes, 0)
    if magic != MH_MAGIC_64:
        raise ClosureError(f"expected MH_MAGIC_64, got {magic:#x}")

    prelink_raw: bytes | None = None
    symtab: tuple[int, int, int, int] | None = None
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", kernel_bytes, off)
        if cmd == LC_SEGMENT_64:
            segname = kernel_bytes[off + 8:off + 24].split(b"\0", 1)[0].decode("ascii", "replace")
            _vm, _vs, _fo, _fs, _mp, _ip, nsects, _sf = struct.unpack_from("<4Q4I", kernel_bytes, off + 24)
            if segname == "__PRELINK_INFO":
                soff = off + 72
                for _ in range(nsects):
                    sname = kernel_bytes[soff:soff + 16].split(b"\0", 1)[0].decode("ascii", "replace")
                    _sa, ssize, sfoff = struct.unpack_from("<QQI", kernel_bytes, soff + 32)
                    if sname == "__info":
                        prelink_raw = kernel_bytes[sfoff:sfoff + ssize].rstrip(b"\0")
                    soff += 80
        elif cmd == LC_SYMTAB:
            symtab = struct.unpack_from("<4I", kernel_bytes, off + 8)
        off += cmdsize

    if prelink_raw is None:
        raise ClosureError("missing __PRELINK_INFO/__info section")
    if symtab is None:
        raise ClosureError("missing LC_SYMTAB")

    if prelink_raw.lstrip().startswith(b"<dict>"):
        xml = b'<?xml version="1.0" encoding="UTF-8"?><plist version="1.0">' + prelink_raw + b"</plist>"
    else:
        xml = prelink_raw
    plist = plistlib.loads(xml)
    bundles = plist.get("_PrelinkInfoDictionary")
    if not isinstance(bundles, list):
        raise ClosureError("__PRELINK_INFO/_PrelinkInfoDictionary missing or not a list")

    symoff, nsyms, stroff, strsize = symtab
    va_by_name: dict[str, list[int]] = {}
    for i in range(nsyms):
        strx, n_type, _sect, _desc, value = struct.unpack_from("<IBBHQ", kernel_bytes, symoff + i * 16)
        if (n_type & 0xE0) != 0 or (n_type & 0x0E) != 0x0E:
            continue
        end = kernel_bytes.find(b"\0", stroff + strx, stroff + strsize)
        if end < 0:
            continue
        name = kernel_bytes[stroff + strx:end].decode("ascii", "replace")
        va_by_name.setdefault(name, []).append(value)

    return bundles, va_by_name


def check_closure(
    profile: dict[str, Any],
    kernel_path: Path,
    plan_path: Path,
    *,
    target_wave: int,
    adt_path: Path | None = None,
    manifest_path: Path | None = None,
) -> dict[str, Any]:
    kernel_bytes = kernel_path.read_bytes()
    kernel_sha256 = hashlib.sha256(kernel_bytes).hexdigest()
    plan = json.loads(plan_path.read_text())
    bundles, va_by_name = parse_macho_prelink_and_symtab(kernel_bytes)

    meta = profile["meta"]
    security = profile["security"]
    waves = profile["waves"]
    dup_classes = profile["duplicate_check"]["forbidden_kernel_classes"]

    bundle_map: dict[str, dict[str, Any]] = {}
    duplicate_bundles: list[str] = []
    for item in bundles:
        bid = item.get("CFBundleIdentifier")
        if not bid:
            continue
        if bid in bundle_map:
            duplicate_bundles.append(bid)
        bundle_map[bid] = item

    kpis = {bid for bid in bundle_map if bid.startswith("com.apple.kpi.")}
    non_kpi = sorted(bid for bid in bundle_map if not bid.startswith("com.apple.kpi."))

    # Check internal OSBundleLibraries dependency closure across all prelinked bundles.
    missing_deps: list[str] = []
    for bid in non_kpi:
        libs = bundle_map[bid].get("OSBundleLibraries", {}) or {}
        for dep in sorted(libs.keys()):
            if dep not in bundle_map:
                missing_deps.append(f"{bid} -> {dep}")

    # Evaluate waves 1..3.
    wave_reports: dict[str, Any] = {}
    accounted: set[str] = set()
    for wave_num in (1, 2, 3):
        key = f"wave{wave_num}"
        spec = waves[key]
        req = list(spec["required_roots"])
        trans = list(spec.get("expected_transitive", []))
        present_req = [b for b in req if b in bundle_map]
        missing_req = [b for b in req if b not in bundle_map]
        present_trans = [b for b in trans if b in bundle_map]
        missing_trans = [b for b in trans if b not in bundle_map]
        accounted.update(req)
        accounted.update(trans)
        wave_reports[key] = {
            "name": spec["name"],
            "required_for_target": wave_num <= target_wave,
            "present_roots": present_req,
            "missing_roots": missing_req,
            "present_transitive": present_trans,
            "missing_transitive": missing_trans,
            "complete": not missing_req and not missing_trans,
        }

    wave4 = waves["wave4"]
    deferred_present = [b for b in wave4["defer"] if b in bundle_map]
    omitted_present = [b for b in wave4["omit"] if b in bundle_map]
    verify_present = [b for b in wave4["verify"] if b in bundle_map]
    accounted.update(wave4["defer"])
    accounted.update(wave4["omit"])
    accounted.update(wave4["verify"])
    unexpected_bundles = sorted(b for b in non_kpi if b not in accounted)

    # Check duplicate IOStorageFamily classes inside __kernel__ (outside IOStorageFamily extents).
    storage_extents = [
        e for e in plan.get("extents", [])
        if e.get("module") == "com.apple.iokit.IOStorageFamily"
    ]
    def in_storage(va: int) -> bool:
        return any(e["va"] <= va < e["va"] + e["size"] for e in storage_extents)

    dup_kernel_classes: list[str] = []
    for cls in dup_classes:
        sym = f"__ZTV{len(cls)}{cls}"
        hits = [a for a in set(va_by_name.get(sym, [])) if not in_storage(a)]
        if hits:
            dup_kernel_classes.append(cls)
        elif cls in ("IORequest", "IORequestsPool", "IOStorage"):
            # Fallback check for constructor/metaclass if vtable symbol absent.
            meta_sym = f"__ZN{len(cls)}{cls}10gMetaClassE"
            mhits = [a for a in set(va_by_name.get(meta_sym, [])) if not in_storage(a)]
            if mhits:
                dup_kernel_classes.append(cls)

    early_init = plan.get("early_security_initializers", {}) or {}
    amfi_bundle = security["early_security_init_bundle"]
    amfi_early_addr = early_init.get(amfi_bundle)

    # Check boot_args if manifest.json provided.
    boot_args_hits: list[str] = []
    if manifest_path is not None:
        manifest = json.loads(manifest_path.read_text())
        boot_args = manifest.get("boot_args", "")
        for bad in security["forbidden_boot_args"]:
            if bad in boot_args:
                boot_args_hits.append(bad)

    adt_audit: dict[str, Any] | None = None
    if adt_path is not None:
        adt_mod = load_adt_module()
        adt_audit = adt_mod.check_security_state(
            adt_mod.parse_adt(adt_path.read_bytes()),
            expected_strings=security.get("required_chosen_strings"),
            expected_u32=security.get("required_chosen_u32"),
            bnch_len=int(security.get("bnch_length_bytes", 48)),
        )

    # Collect strict gate blockers.
    blockers: list[str] = []
    if plan.get("candidate_sha256") != kernel_sha256:
        blockers.append("kernel.macho sha256 does not match kernel.json candidate_sha256")
    if plan.get("original_sha256") != meta["kernelcache_sha256"]:
        blockers.append(f"kernel.json original_sha256 mismatch (expected {meta['kernelcache_sha256']})")
    if plan.get("slide") != meta["slide"]:
        blockers.append(f"slide mismatch: {plan.get('slide')} != {meta['slide']}")
    if duplicate_bundles:
        blockers.append(f"duplicate __PRELINK_INFO bundle IDs: {duplicate_bundles}")
    if missing_deps:
        blockers.append(f"unresolved OSBundleLibraries: {missing_deps}")
    for wave_num in range(1, target_wave + 1):
        wr = wave_reports[f"wave{wave_num}"]
        if wr["missing_roots"]:
            blockers.append(f"wave{wave_num} missing roots: {wr['missing_roots']}")
    if deferred_present:
        blockers.append(f"deferred Wave 4 bundles unexpectedly present: {deferred_present}")
    if omitted_present:
        blockers.append(f"omitted Wave 4 bundles unexpectedly present: {omitted_present}")
    if security["forbid_lib_source_storage"] and dup_kernel_classes:
        blockers.append(f"libSourceStorage.a duplicate classes in __kernel__: {dup_kernel_classes}")
    if target_wave >= 2 and not amfi_early_addr:
        blockers.append(f"missing early_security_initializers[{amfi_bundle!r}]")
    if boot_args_hits:
        blockers.append(f"forbidden auth-bypass boot-args found: {boot_args_hits}")
    if adt_audit is not None and not adt_audit["ok"]:
        blockers.extend(f"ADT: {msg}" for msg in adt_audit["issues"])

    return {
        "target_wave": target_wave,
        "gate_ok": not blockers,
        "blockers": blockers,
        "kernel": str(kernel_path),
        "kernel_sha256": kernel_sha256,
        "prelink_kpi_count": len(kpis),
        "prelink_kext_count": len(non_kpi),
        "duplicate_bundles": duplicate_bundles,
        "missing_dependencies": missing_deps,
        "early_security_initializers": early_init,
        "waves": wave_reports,
        "wave4_status": {
            "verify_present": verify_present,
            "deferred_present": deferred_present,
            "omitted_present": omitted_present,
        },
        "unexpected_bundles": unexpected_bundles,
        "lib_source_storage_duplicate_classes": dup_kernel_classes,
        "forbidden_boot_args_hits": boot_args_hits,
        "adt_security_audit": adt_audit,
    }


def default_plan_path(kernel_path: Path) -> Path:
    if kernel_path.suffix == ".macho":
        return kernel_path.with_suffix(".json")
    return kernel_path.with_name(kernel_path.name + ".json")


def print_summary(report: dict[str, Any]) -> None:
    print(f"Stage 3 Closure Check (target_wave={report['target_wave']}): gate_ok={report['gate_ok']}")
    print(f"  kernel: {report['kernel']} (kpis={report['prelink_kpi_count']}, kexts={report['prelink_kext_count']})")
    for key in ("wave1", "wave2", "wave3"):
        wr = report["waves"][key]
        tag = "REQ" if wr["required_for_target"] else "OPT"
        print(
            f"  [{tag}] {key} ({wr['name']}): "
            f"roots={len(wr['present_roots'])}/{len(wr['present_roots']) + len(wr['missing_roots'])}, "
            f"missing={wr['missing_roots']}, "
            f"transitive={len(wr['present_transitive'])}/{len(wr['present_transitive']) + len(wr['missing_transitive'])}"
        )
    print(f"  early_security_initializers: {report['early_security_initializers']}")
    print(f"  libSourceStorage duplicate classes in __kernel__: {report['lib_source_storage_duplicate_classes']}")
    if report["adt_security_audit"] is not None:
        print(f"  ADT security ok: {report['adt_security_audit']['ok']}")
    if report["blockers"]:
        print("  Blockers:")
        for b in report["blockers"]:
            print(f"    - {b}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--profile", type=Path, default=DEFAULT_PROFILE)
    parser.add_argument("--kernel", type=Path, required=True, help="Prelinked kernel.macho")
    parser.add_argument("--plan", type=Path, help="Prelink plan JSON (default: <kernel>.json)")
    parser.add_argument("--adt", type=Path, help="Optional kernel.macho.adt to audit")
    parser.add_argument("--manifest", type=Path, help="Optional manifest.json to scan boot_args")
    parser.add_argument("--target-wave", type=int, choices=(1, 2, 3), default=2)
    parser.add_argument("--json", action="store_true", help="Emit deterministic JSON report")
    parser.add_argument("--json-out", type=Path, help="Write deterministic JSON report to file")
    parser.add_argument("--strict", action="store_true", help="Exit 1 if any Stage 3 gate blocker exists")
    args = parser.parse_args(argv)

    profile = tomllib.loads(args.profile.read_text())
    plan_path = args.plan or default_plan_path(args.kernel)
    report = check_closure(
        profile,
        args.kernel,
        plan_path,
        target_wave=args.target_wave,
        adt_path=args.adt,
        manifest_path=args.manifest,
    )

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print_summary(report)

    if args.strict and not report["gate_ok"]:
        return 1
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ClosureError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(2)
