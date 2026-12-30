#!/usr/bin/env python3
"""Stage 3 Wave 2 storage-glue generator and dry-run integration validator.

Pure Python stdlib. Reuses scripts/extract-20h392-storage-bindings.py to verify
the prelinked iOS 16.7.16 (20H392) com.apple.iokit.IOStorageFamily contract
and emits deduplicated binding glue so RamBlock and NativeUfs can link against
Apple's unchanged IOStorageFamily kext without full libSourceStorage.a.

Also checks optional object/archive symbol sets (via nm or plain symbol files)
for:
  - Undefined IOBlockStorageDevice imports outside the 16 safe non-trapping
    bindings (failing loudly on D1Ev/D0Ev abstract traps).
  - Duplicate IOBlockStorageDevice binding definitions across multiple
    archives (preventing -force_load duplicate-symbol failures when both
    RamBlock and NativeUfs are linked).

Finally produces a factual Wave 2 readiness checklist covering:
  - Dropping libSourceStorage.a (XNU_SOURCE_STORAGE=0)
  - ApplePMGRNub provider-less nub contract
  - SoftwareAES / IOAESAccelerator requirement (XNU_NATIVE_AES=1)
  - StaticTrustCache + Cryptex1,SystemTrustCache bundle + runtime init
  - AMFI early_security_init status (never guessed!)
  - ADT security state (/chosen/manifest-properties/BNCH & aligned flags)
  - DBRDISK1 OwnerData seed sizing & 20H392 launchd SHA-256 note
"""

from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
DEFAULT_PROFILE = SCRIPTS_DIR.parent / "docs" / "stage3-20h392-waves.toml"

# Verified 20H392 kext executable SHA-256 hashes (from stage1b-fulllog kernel.json).
WAVE2_REQUIRED_KEXTS: dict[str, str] = {
    "com.apple.iokit.IOStorageFamily": "830f554645f75cb8dedf8236da6c6664fb011614c45c71fb8137eed849872cae",
    "com.apple.iokit.IOCryptoAcceleratorFamily": "03d2f6495e9429fe3ccd4cbba6e790026ed324b3a8e9a25bf4487a10064d7bf4",
    "com.apple.driver.ApplePMGR": "6dc274f0b7b16cc1e73231fdcd206901dfb4ded4367ad4fb8400bcad2f5f09c4",
    "com.apple.security.AppleImage4": "5cc5a51dc849c107dbcc1d642c9fb8bcee7b63c1924304b2001b497501760e48",
    "com.apple.kext.CoreTrust": "6aca3235583995bffc85a868cf403837cc0ed77509c7e1626eae4f103e66aed2",
    "com.apple.driver.AppleMobileFileIntegrity": "8af7bb686a4f7d3247a0e44e03bcbca58a87d99634d35976999238b082af9e89",
    "com.apple.security.sandbox": "136ebb035175d77b3608507f6041c1a3e62fc273d604193efc26473874b981bb",
    "com.apple.filesystems.apfs": "23ccdad37cde69656096d890df56bc505fc886b5663d9eeca1a7884f1071c888",
}

UNIXNU_21H461_LAUNCHD_SHA256 = "8cec9a3c44a443b08e977ccc5d577850316ad428c575dc01f09b018dbd5b6a25"
TRAPPING_DTOR_RE = re.compile(r"IOBlockStorageDeviceD[01]Ev$")


class GlueError(ValueError):
    """Raised when storage glue or symbol validation fails."""


def _load_sibling(name: str, filename: str) -> Any:
    path = SCRIPTS_DIR / filename
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise GlueError(f"cannot load sibling script {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def scan_kernel_markers(kernel_path: Path, plan: dict[str, Any]) -> dict[str, Any]:
    """Read-only check of Wave 2 kext hashes and ApplePMGRNub / IOAESAccelerator strings."""
    data = kernel_path.read_bytes()
    off = 32
    ncmds = struct.unpack_from("<I", data, 16)[0]
    segs: list[tuple[str, int, int, int]] = []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmd == 0x19:
            name = data[off + 8:off + 24].split(b"\0", 1)[0].decode("ascii", "replace")
            vmaddr, _vmsize, fileoff, filesize = struct.unpack_from("<4Q", data, off + 24)
            segs.append((name, vmaddr, fileoff, filesize))
        off += cmdsize

    extents = plan.get("extents", [])

    def string_modules(needle: bytes) -> list[str]:
        mods: set[str] = set()
        for _name, vm, fo, fs in segs:
            idx = data.find(needle, fo, fo + fs)
            while idx != -1:
                va = vm + (idx - fo)
                for ext in extents:
                    if ext["va"] <= va < ext["va"] + ext["size"]:
                        mods.add(ext["module"])
                idx = data.find(needle, idx + 1, fo + fs)
        return sorted(mods)

    hashes_found = plan.get("original_executable_sha256", {})
    kext_status: dict[str, Any] = {}
    for mod, expected_sha in WAVE2_REQUIRED_KEXTS.items():
        actual_sha = hashes_found.get(mod)
        kext_status[mod] = {
            "present": actual_sha is not None,
            "sha256_match": actual_sha == expected_sha,
            "actual_sha256": actual_sha,
            "expected_sha256": expected_sha,
        }

    return {
        "kext_status": kext_status,
        "apple_pmgr_nub_refs": string_modules(b"ApplePMGRNub\0"),
        "io_aes_accelerator_refs": string_modules(b"IOAESAccelerator\0"),
        "early_security_initializers": plan.get("early_security_initializers", {}) or {},
    }


def read_object_symbols(
    path: Path, *, is_symbol_file: bool = False, nm_command: tuple[str, ...] = ("nm",)
) -> tuple[set[str], set[str]]:
    """Return (undefined_symbols, defined_symbols) from a .o/.a file or plain text list."""
    if is_symbol_file:
        undef: set[str] = set()
        defn: set[str] = set()
        for raw in path.read_text().splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) == 1:
                undef.add(parts[0])
            elif len(parts) == 2 and parts[0] in ("U", "u"):
                undef.add(parts[1])
            elif len(parts) == 2 and parts[0] in ("T", "D", "S", "B", "R", "A"):
                defn.add(parts[1])
            else:
                raise GlueError(f"{path}: unrecognized symbol-file line: {raw!r}")
        return undef, defn

    nm = shutil.which(nm_command[0])
    if not nm:
        raise GlueError("nm is required to inspect object/archive files (or use --check-symbol-file)")
    proc = subprocess.run([nm, *nm_command[1:], "-g", str(path)], capture_output=True, text=True)
    if proc.returncode != 0:
        raise GlueError(f"nm failed on {path}: {proc.stderr.strip()}")
    undef = set()
    defn = set()
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line or line.endswith(":"):
            continue
        parts = line.split()
        if len(parts) == 2 and parts[0] == "U":
            undef.add(parts[1])
        elif len(parts) == 3 and parts[1] in ("T", "D", "S", "B", "R", "A", "C"):
            defn.add(parts[2])
    return undef, defn


def audit_driver_symbols(
    inputs: list[tuple[Path, bool]],
    allowed_bindings: dict[str, str],
    *, nm_command: tuple[str, ...] = ("nm",),
) -> dict[str, Any]:
    """Verify driver objects/archives against the 16 safe bindings and detect duplicates."""
    per_input: list[dict[str, Any]] = []
    defined_providers: dict[str, list[str]] = {}
    all_needed: set[str] = set()
    errors: list[str] = []

    for path, is_symfile in inputs:
        undef, defn = read_object_symbols(path, is_symbol_file=is_symfile, nm_command=nm_command)
        iobsd_undef = sorted(s for s in undef if "IOBlockStorageDevice" in s)
        iobsd_defn = sorted(s for s in defn if "IOBlockStorageDevice" in s)

        bad_traps = [s for s in iobsd_undef if TRAPPING_DTOR_RE.search(s)]
        unknown = [s for s in iobsd_undef if s not in allowed_bindings and s not in bad_traps]
        bound = [s for s in iobsd_undef if s in allowed_bindings]

        if bad_traps:
            errors.append(f"{path}: forbidden abstract trapping destructor import(s): {bad_traps}")
        if unknown:
            errors.append(f"{path}: unqualified IOBlockStorageDevice import(s): {unknown}")

        for sym in iobsd_defn:
            if sym in allowed_bindings:
                defined_providers.setdefault(sym, []).append(str(path))
        all_needed.update(bound)

        per_input.append({
            "path": str(path),
            "kind": "symbol_file" if is_symfile else "object_or_archive",
            "undefined_iobsd": iobsd_undef,
            "bound_from_20h392": bound,
            "forbidden_trapping_dtors": bad_traps,
            "unqualified_imports": unknown,
            "defined_iobsd_bindings": [s for s in iobsd_defn if s in allowed_bindings],
        })

    duplicate_providers = {
        sym: owners for sym, owners in sorted(defined_providers.items()) if len(owners) > 1
    }
    if duplicate_providers:
        errors.append(
            "duplicate IOBlockStorageDevice binding definitions across force-loaded inputs: "
            + ", ".join(f"{sym} in {owners}" for sym, owners in duplicate_providers.items())
        )

    return {
        "ok": not errors,
        "errors": errors,
        "inputs": per_input,
        "union_needed_bindings": sorted(all_needed),
        "duplicate_providers": duplicate_providers,
    }


def build_wave2_checklist(
    storage_report: dict[str, Any],
    markers: dict[str, Any],
    adt_audit: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    kext_status = markers["kext_status"]
    amfi_early = markers["early_security_initializers"].get("com.apple.driver.AppleMobileFileIntegrity")
    dups = storage_report["lib_source_storage_duplicates"]
    return [
        {
            "id": "drop-lib-source-storage",
            "status": "ACTION_REQUIRED" if dups else "PASS",
            "detail": (
                f"XNU_SOURCE_STORAGE=0 required; {len(dups)} duplicate IOStorageFamily vtable(s) remain in __kernel__"
                if dups
                else "Zero duplicate IOStorageFamily vtables in __kernel__"
            ),
            "required_action": "Remove libSourceStorage.a and link a single deduplicated original-bindings.o shared by RamBlock and NativeUfs.",
        },
        {
            "id": "dedup-binding-object",
            "status": "READY",
            "detail": (
                "Emit ONE libSagitStorageBindings.a (or single original-bindings.o) instead of embedding original-bindings.o inside both libRamBlock.a and libNativeUfs.a (build-xnu-4k-baseline.sh uses -force_load on each archive)."
            ),
            "core_11_count": len(storage_report["core_11_bindings"]),
            "all_bindable_16_count": len(storage_report["all_bindable_16_symbols"]),
        },
        {
            "id": "software-aes",
            "status": "READY" if kext_status["com.apple.iokit.IOCryptoAcceleratorFamily"]["sha256_match"] else "MISSING_KEXT",
            "detail": (
                f"IOCryptoAcceleratorFamily sha256_match={kext_status['com.apple.iokit.IOCryptoAcceleratorFamily']['sha256_match']}, "
                f"IOAESAccelerator refs={markers['io_aes_accelerator_refs']}"
            ),
            "required_action": "Enable XNU_NATIVE_AES=1 (build-xnu-4k-baseline.sh:222-228 requires it when XNU_SOURCE_STORAGE=0 and XNU_NATIVE_RAM_BLOCK=1) and audit 20H392 IOAESAccelerator ABI before linking libSoftwareAES.a.",
        },
        {
            "id": "apple-pmgr-nub",
            "status": "READY" if kext_status["com.apple.driver.ApplePMGR"]["sha256_match"] else "MISSING_KEXT",
            "detail": (
                f"ApplePMGR sha256_match={kext_status['com.apple.driver.ApplePMGR']['sha256_match']}, "
                f"ApplePMGRNub refs={markers['apple_pmgr_nub_refs']}"
            ),
            "required_action": (
                "Enable sagit_pmgr_nub=1 (rebased/0061-sagit-pmgr-nub.patch) to publish provider-less ApplePMGRNub (nub+0x88 == NULL, classSize=0x740). "
                "Verified 20H392 ApplePMGR provider slots are +0x9c0/+0x9c8 (312/313, NOT 21H461 320/321)."
            ),
        },
        {
            "id": "trustcache-bundle",
            "status": "ACTION_REQUIRED",
            "detail": "Pack 20H392 StaticTrustCache + Cryptex1,SystemTrustCache into DarwinBoot ValidTrustCaches bundle (NOT raw IM4P DER).",
            "required_action": "Pin SHA-256 in [payload] trust_cache_sha256, reserve /chosen/memory-map/TrustCache, enable CONFIG_XNU_TRUST_CACHE_RUNTIME=y (native-trust-cache-runtime.patch) and CONFIG_XNU_NATIVE_CS_HASH_CACHE=y.",
        },
        {
            "id": "amfi-early-security-init",
            "status": "PASS" if amfi_early else "UNPINNED",
            "detail": (
                f"early_security_initializers['com.apple.driver.AppleMobileFileIntegrity']={amfi_early}"
                if amfi_early
                else "early_security_initializers['com.apple.driver.AppleMobileFileIntegrity'] is missing (never guessed!)"
            ),
            "required_action": (
                "Pin early_security_init = \"com.apple.driver.AppleMobileFileIntegrity=0xfffffff0056f8320\" "
                "(unslid kern_return_t wrapper -> CAS-guarded _mac_policy_register at unslid 0xfffffff0056f7c54) "
                "in profile.toml and verify in Gate 3A."
            ),
        },
        {
            "id": "adt-security-alignment",
            "status": "PENDING_ADT" if adt_audit is None else ("PASS" if adt_audit["ok"] else "ACTION_REQUIRED"),
            "detail": (
                "No --adt supplied"
                if adt_audit is None
                else f"ok={adt_audit['ok']}, issues={adt_audit['issues']}"
            ),
            "required_action": "Run scripts/patch-sagit-adt-security.py to set 48-byte /chosen/manifest-properties/BNCH, remove zero /chosen/boot-manifest-hash, and align /chosen security flags.",
        },
        {
            "id": "owner-data-dbrd1-sizing",
            "status": "NOTE",
            "detail": (
                "Gate 3C: 32 MiB DBRDISK1 volatile RAM seed (owned_memory_size >= 0x40000000). "
                "Gate 3D: 1 GiB sparse DBRDISK1 RAM seed or 8 GiB persistent unixnu overlay to avoid containermanagerd/PosterBoard ENOSPC."
            ),
            "required_action": (
                f"Do not run prepare-owner-data-fixture.py verbatim on 20H392 (it pins 21H461 launchd sha256 {UNIXNU_21H461_LAUNCHD_SHA256[:16]}...). "
                "Build OwnerData against the 20H392 OS mount and pass --build=20H392 --no-auto-dim to seed-data-skip-setup.py."
            ),
        },
    ]


def default_plan_path(kernel_path: Path) -> Path:
    if kernel_path.suffix == ".macho":
        return kernel_path.with_suffix(".json")
    return kernel_path.with_name(kernel_path.name + ".json")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--kernel", type=Path, required=True, help="Prelinked 20H392 kernel.macho")
    parser.add_argument("--plan", type=Path, help="Prelink plan JSON (default: <kernel>.json)")
    parser.add_argument("--adt", type=Path, help="Optional kernel.macho.adt to audit in checklist")
    parser.add_argument("--out-dir", type=Path, help="Directory to write original-bindings.S, header, and manifest JSON")
    parser.add_argument("--asm-subset", choices=("core11", "all16"), default="core11")
    parser.add_argument("--check-object", type=Path, action="append", default=[], help="Audit undefined/defined IOBlockStorageDevice symbols in .o/.a via nm")
    parser.add_argument("--check-symbol-file", type=Path, action="append", default=[], help="Audit plain-text symbol file (offline test helper)")
    parser.add_argument("--build-archive", action="store_true", help="Compile one libSagitStorageBindings.a after auditing the driver archives")
    parser.add_argument("--fail-on-source-storage", action="store_true", help="Exit 1 if libSourceStorage.a duplicates remain in __kernel__")
    parser.add_argument("--fail-on-missing-early-init", action="store_true", help="Exit 1 if AMFI early_security_initializers is absent")
    parser.add_argument("--json", action="store_true", help="Print full manifest JSON to stdout")
    args = parser.parse_args(argv)
    if args.build_archive and (args.out_dir is None or not args.check_object):
        parser.error("--build-archive requires --out-dir and at least one --check-object")

    plan_path = args.plan or default_plan_path(args.kernel)
    extractor = _load_sibling("extract_20h392_storage_bindings", "extract-20h392-storage-bindings.py")
    storage_report = extractor.extract_bindings(args.kernel, plan_path)
    plan = json.loads(plan_path.read_text())
    markers = scan_kernel_markers(args.kernel, plan)

    adt_audit: dict[str, Any] | None = None
    if args.adt is not None:
        adt_mod = _load_sibling("patch_sagit_adt_security", "patch-sagit-adt-security.py")
        adt_audit = adt_mod.check_security_state(adt_mod.parse_adt(args.adt.read_bytes()))

    symbol_inputs: list[tuple[Path, bool]] = [(p, False) for p in args.check_object] + [
        (p, True) for p in args.check_symbol_file
    ]
    symbol_audit = (
        audit_driver_symbols(
            symbol_inputs, storage_report["all_bindable_16_symbols"],
            nm_command=("xcrun", "nm") if args.build_archive else ("nm",),
        )
        if symbol_inputs
        else None
    )

    checklist = build_wave2_checklist(storage_report, markers, adt_audit)
    chosen_bindings = (
        storage_report["core_11_bindings"]
        if args.asm_subset == "core11"
        else storage_report["all_bindable_16_symbols"]
    )
    asm_text = extractor.render_asm(chosen_bindings)
    header_text = extractor.render_header(storage_report)

    manifest = {
        "os_build": "20H392",
        "unixnu_baseline_commit": "8542980d",
        "candidate_sha256": storage_report["candidate_sha256"],
        "slide": storage_report["slide"],
        "asm_subset": args.asm_subset,
        "bindings_count": len(chosen_bindings),
        "dedup_rule": "Link original-bindings.o exactly once (e.g. libSagitStorageBindings.a) when force-loading both RamBlock and NativeUfs.",
        "archive_plan": {
            "archive": "libSagitStorageBindings.a",
            "members": ["original-bindings.o"],
            "driver_inputs": [str(path) for path in args.check_object],
        },
        "excluded_trapping_destructors": storage_report["excluded_trapping_destructors"],
        "lib_source_storage_duplicates": storage_report["lib_source_storage_duplicates"],
        "wave2_markers": markers,
        "symbol_audit": symbol_audit,
        "checklist": checklist,
    }

    if args.out_dir:
        args.out_dir.mkdir(parents=True, exist_ok=True)
        if args.build_archive:
            from kernel_target import TRIPLE, check_object
            from sagit_kernel_archive import create_archive

            errors = list(symbol_audit["errors"])
            missing = set(symbol_audit["union_needed_bindings"]) - chosen_bindings.keys()
            if missing:
                errors.append(f"selected assembly omits driver imports: {sorted(missing)}")
            for entry in symbol_audit["inputs"]:
                if entry["defined_iobsd_bindings"]:
                    errors.append(f"{entry['path']}: original storage bindings must live in the shared archive")
            for path in args.check_object:
                if path.suffix == ".a":
                    members = subprocess.check_output(["xcrun", "ar", "t", path], text=True).splitlines()
                    if "original-bindings.o" in members:
                        errors.append(f"{path}: embeds original-bindings.o")
            if errors:
                raise GlueError("\n".join(errors))

            with tempfile.TemporaryDirectory(dir=args.out_dir) as temporary:
                assembly = Path(temporary) / "original-bindings.S"
                object_file = assembly.with_suffix(".o")
                assembly.write_text(asm_text)
                subprocess.run(["xcrun", "clang", "-target", TRIPLE, "-c", assembly, "-o", object_file], check=True)
                check_object(object_file.read_bytes(), object_file.name)
                create_archive(args.out_dir / manifest["archive_plan"]["archive"], [object_file])
        (args.out_dir / "original-bindings.S").write_text(asm_text)
        (args.out_dir / "sagit-20h392-storage-bindings.h").write_text(header_text)
        (args.out_dir / "storage-glue-manifest.json").write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n"
        )

    if args.json:
        print(json.dumps(manifest, indent=2, sort_keys=True))
    else:
        print(
            f"Wave 2 storage glue ({args.asm_subset}, {len(chosen_bindings)} bindings, "
            f"dups={len(storage_report['lib_source_storage_duplicates'])}, "
            f"amfi_early={markers['early_security_initializers'].get('com.apple.driver.AppleMobileFileIntegrity') or 'UNPINNED'})"
        )
        for item in checklist:
            print(f"  [{item['status']:15s}] {item['id']}: {item['detail']}")

    rc = 0
    if symbol_audit is not None and not symbol_audit["ok"]:
        for err in symbol_audit["errors"]:
            print(f"ERROR: {err}", file=sys.stderr)
        rc = 2
    if args.fail_on_source_storage and storage_report["lib_source_storage_duplicates"]:
        print("ERROR: libSourceStorage.a duplicates still present in __kernel__", file=sys.stderr)
        rc = max(rc, 1)
    if args.fail_on_missing_early_init and not markers["early_security_initializers"].get(
        "com.apple.driver.AppleMobileFileIntegrity"
    ):
        print("ERROR: missing AMFI early_security_initializers pin", file=sys.stderr)
        rc = max(rc, 1)
    return rc


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(2)
