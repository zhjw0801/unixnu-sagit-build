#!/usr/bin/env python3
"""Generate the M7d static triage from the pinned 20H392 launch services audit."""

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import plistlib
import runpy
import subprocess


ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path("/Volumes/BACKUP_A/sagit-20h392/offline-closure-20H392/launch-services-20H392")
FULL_REPORT = SOURCE / "launch-services.json"
SUMMARY = ROOT / "reports/m7-launch-services-20h392.json"
OUTPUT = ROOT / "reports/m7d-20h392-service-triage.json"
TRUST_CACHE = SOURCE / "ValidTrustCaches-supplied.bin"
AUDIT_SHA = "2bedaff25379de1316600e4d7971d8d170677fe2ebcc4e48d8b9a811c187e5fe"
TRUST_SHA = "2e6540a14aaffc9e13f2103a57a1b078e1711da11629116e42f8183e0504021d"
CACHE_SHA = "c30e4aa2fd90d81ddef173cbd357fe614411c390d62f13b8b28e061af42d104a"
OBSOLETE = "resource envelope is obsolete (custom omit rules)"
INVALID_PLIST = "invalid Info.plist (plist or signature have been modified)\nIn architecture: arm64"

MISSING_PROGRAM_CLASSIFICATION = {
    "/Developer/usr/local/libexec/NFQRCoded": (
        "factory", "Factory job label and Developer service path."),
    "/usr/sbin/dietapplecamerad": (
        "variant_gated_camera_isp", "IsDarwinOS variant and an IOResources camera trigger."),
    "/usr/sbin/dietappleh13camerad": (
        "unsupported_camera_isp",
        "H13 camera job gated by the dietappleh13camerad IOResources property. "
        "The Sagit target is Qualcomm MSM8998 (README.md)."),
    "/usr/sbin/sntpd": (
        "disabled", "The cached job explicitly sets Disabled to true."),
}
METADATA_KEYS = {"CFBundleDevelopmentRegion", "CFBundleInfoDictionaryVersion", "CFBundleDisplayName"}

# Reuse the audit's selection, volume and TrustCache format without importing a
# local module that would create __pycache__.
AUDIT = runpy.run_path(str(ROOT / "tools/audit-20h392-userspace-closure.py"))
require = AUDIT["require"]


def checked_bytes(path, expected_sha):
    data = path.read_bytes()
    require(hashlib.sha256(data).hexdigest() == expected_sha, f"{path}: SHA-256 mismatch")
    return data


def mounted_os():
    images = plistlib.loads(subprocess.check_output(["hdiutil", "info", "-plist"]))["images"]
    for image in images:
        if image.get("image-path") != str(SOURCE / "OS.dmg") or image.get("writeable") is not False:
            continue
        for entity in image["system-entities"]:
            mount = entity.get("mount-point")
            if mount:
                return Path(mount)
    raise ValueError("20H392 OS.dmg needs a read-only mount, or pass --os-root")


def job_fields(plist_path, cached):
    fields = {
        "plist": plist_path,
        "label": cached["Label"],
        "disabled": cached.get("Disabled"),
        "run_at_load": cached.get("RunAtLoad"),
        "keep_alive": cached.get("KeepAlive"),
        "variant": cached.get("_LimitLoadToVariant"),
    }
    limits = {key: value for key, value in cached.items()
              if key.startswith(("LimitLoad", "_LimitLoad")) and key != "_LimitLoadToVariant"}
    if limits:
        fields["load_constraints"] = limits
    return fields


def is_arm64_member(program, modules):
    return (
        program["arch"] == "arm64"
        and bool(program["cdhash"])
        and bytes.fromhex(program["cdhash"]) in modules[program["trust_module"]]
    )


def stage1_evidence(full, programs, modules):
    evidence = []
    blockers = []
    for name, relative in AUDIT["TARGETS"].items():
        binary = full["binaries"][name]
        path = "/" + relative
        require(binary["path"] == full["os_root"] + path, f"{name}: unexpected core path")
        member = is_arm64_member(binary, modules)
        missing_required = binary["closure"]["missing_required"]
        exists = binary["bytes"] > 0
        if path in programs:
            program = programs[path]
            for field in ("bytes", "sha256", "cdhash", "trust_module", "codesign_exit", "codesign_detail"):
                require(binary[field] == program[field], f"{path}: inconsistent core {field}")
            require(missing_required == program["dependency_closure"]["missing_required"],
                    f"{path}: inconsistent core dependency closure")
            exists = exists and program["exists"]
        row = {
            "name": name, "path": path, "exists": exists, "cdhash": binary["cdhash"],
            "trust_module": binary["trust_module"], "arm64_cdhash_match": member,
            "missing_required_libraries": missing_required, "codesign_exit": binary["codesign_exit"],
            "codesign_detail": binary["codesign_detail"],
        }
        evidence.append(row)
        if not exists or not member or missing_required:
            blockers.append(row)
    return evidence, blockers


def build_report(os_root):
    full = json.loads(checked_bytes(FULL_REPORT, AUDIT_SHA))
    baseline = json.loads(SUMMARY.read_bytes())
    require(baseline["full_report_sha256"] == AUDIT_SHA, "repository audit digest mismatch")
    require(full["trust_cache_sha256"] == baseline["trust_cache_sha256"] == TRUST_SHA,
            "TrustCache provenance mismatch")
    checked_bytes(TRUST_CACHE, TRUST_SHA)
    modules = AUDIT["trust_modules"](TRUST_CACHE)
    require(full["launchd_cache"]["sha256"] == baseline["launchd_cache_sha256"] == CACHE_SHA
            and full["launchd_cache"]["codesign_exit"] == 0
            and baseline["launchd_cache_signature_verified"] is True,
            "launchd cache provenance mismatch")
    cache_file = os_root / "System/Library/xpc/launchd.plist"
    cached_jobs = plistlib.loads(checked_bytes(cache_file, CACHE_SHA))["LaunchDaemons"]
    inventory = full["launch_services"]
    jobs, programs = inventory["jobs"], inventory["programs"]
    require(set(jobs) == set(cached_jobs), "cached job paths differ from the audit")

    references = defaultdict(list)
    plist_differences = []
    for plist_path, job in sorted(jobs.items()):
        cached = cached_jobs[plist_path]
        program, source = AUDIT["selected_program"](cached)
        fields = job_fields(plist_path, cached)
        require((program, source) == (job["program"], job["program_source"])
                and all(fields[key] == job[key] for key in ("label", "disabled", "run_at_load"))
                and fields["variant"] == job["limit_load_to_variant"],
                f"{plist_path}: cached job differs from the audit")
        references[program].append(fields)
        keys = job["plist_top_level_differences"]
        if keys:
            original_path, _, _ = AUDIT["mount_path"](plist_path, {0: os_root})
            original = plistlib.loads(checked_bytes(original_path, job["plist_sha256"]))
            require(keys == AUDIT["top_level_differences"](cached, original)
                    and set(keys) <= METADATA_KEYS, f"{plist_path}: unexpected plist differences")
            plist_differences.append({
                "plist": plist_path, "label": job["label"], "program": program,
                "differing_keys": keys, "classification": "cfbundle_metadata_only",
                "affects_launchd_job_semantics": False,
                "differences": {
                    key: {"original_present": key in original, "original_value": original.get(key),
                          "cached_present": key in cached, "cached_value": cached.get(key)}
                    for key in keys
                },
            })

    require(set(references) == set(programs), "program paths differ from the cached jobs")
    core, blockers = stage1_evidence(full, programs, modules)
    critical_paths = {row["path"] for row in core}
    codesign, missing, libraries = [], [], []
    observed_failures = {category: {} for category in inventory["failures"]}
    present = members = 0
    for path, program in sorted(programs.items()):
        associated = references[path]
        require([row["plist"] for row in associated] == sorted(program["referenced_by"]),
                f"{path}: audit job references differ")
        for error in program["errors"]:
            observed_failures[error["check"]][path] = error["detail"]
        member = is_arm64_member(program, modules)
        present += program["exists"]
        members += member
        if not program["exists"]:
            classification, basis = MISSING_PROGRAM_CLASSIFICATION[path]
            missing_jobs = [
                dict(row, iokit_matching=cached_jobs[row["plist"]].get("LaunchEvents", {})
                     .get("com.apple.iokit.matching"))
                for row in associated
            ]
            missing.append({
                "path": path, "volume": program["volume"], "jobs": missing_jobs,
                "classification": classification, "basis": basis,
                "stage1_critical": path in critical_paths,
            })
        if program["codesign_exit"] not in (None, 0):
            detail = program["codesign_detail"]
            reason = detail.partition(": ")[2]
            require(reason in (OBSOLETE, INVALID_PLIST) and member,
                    f"{path}: unexpected host codesign failure or TrustCache miss")
            codesign.append({
                "path": path, "volume": program["volume"], "arch": program["arch"],
                "trust_module": program["trust_module"], "cdhash": program["cdhash"],
                "arm64_cdhash_match": member, "jobs": associated,
                "codesign_exit": program["codesign_exit"], "codesign_detail": detail,
                "reason": reason, "classification": (
                    "host_resource_envelope_diagnostic" if reason == OBSOLETE
                    else "host_info_plist_diagnostic_cause_unverified"
                ),
                "stage1_critical": path in critical_paths,
            })
        closure = program["dependency_closure"]
        for library in closure["missing_required"] if closure else ():
            library_jobs = [dict(row, mach_services=cached_jobs[row["plist"]].get("MachServices"))
                            for row in associated]
            libraries.append({
                "path": path, "required_library": library, "jobs": library_jobs,
                "direct_import": library in program["dependencies"],
                "classification": "missing_required_library_for_service",
                "stage1_critical": path in critical_paths,
                "stage1_impact": "The audited dyld view cannot resolve this import for fusiond. "
                                 "The six audited Stage-1 binary closures have no missing required imports.",
            })

    require(observed_failures == {
        category: {item["key"]: item["detail"] for item in records}
        for category, records in inventory["failures"].items()
    } and not any(job["errors"] for job in jobs.values()), "unaccounted audit failure records")
    require(inventory["failure_counts"] == {
        category: len(records) for category, records in observed_failures.items()
    }, "audit failure counts differ from records")
    codesign_counts = Counter(row["reason"] for row in codesign)
    require(codesign_counts == baseline["macos_codesign_failures"],
            "repository codesign failure totals differ")
    require(observed_failures["codesign_failures"] == {
        row["path"]: row["codesign_detail"] for row in codesign
    }, "codesign failure details differ")
    missing_summary = {row["path"]: {
        key: row["jobs"][0][key] for key in ("plist", "disabled", "run_at_load", "variant")
    } for row in missing}
    require(missing_summary == baseline["missing_programs"] and
            set(observed_failures["missing_programs"]) == set(missing_summary),
            "missing program records differ")
    require({row["path"]: [row["required_library"]] for row in libraries}
            == baseline["missing_required_images"] and
            set(observed_failures["dependency_failures"]) == {row["path"] for row in libraries},
            "missing library records differ")
    require({row["plist"]: row["differing_keys"] for row in plist_differences}
            == baseline["different_plist_fields"], "repository plist differences differ")

    require(len(jobs) == inventory["job_count"] == baseline["jobs"] == 532
            and len(programs) == inventory["unique_program_count"] == baseline["unique_program_paths"] == 524
            and present == baseline["programs_present"] == 520
            and members == baseline["ordinary_arm64_cdhash_members"] == 520,
            "inventory totals differ")
    runtime = inventory["status"]["runtime_verified"]
    pid1 = full["status"]["native_launchd_pid1_verified"]
    require(runtime is baseline["status"]["runtime_verified"] is False
            and pid1 is baseline["native_launchd_pid1_verified"] is False, "runtime status differs")
    return {
        "build": full["build"], "host_macos": baseline["host_macos"],
        "full_audit_sha256": AUDIT_SHA, "trust_cache_sha256": TRUST_SHA,
        "launchd_cache_sha256": CACHE_SHA,
        "scope": "Read-only static audit of the original 20H392 restore volumes. "
                 "CDHash match means membership in the original volume-specific module. "
                 "JSON null for a job flag means the plist key is absent.",
        "total_jobs": len(jobs), "unique_program_paths": len(programs), "programs_present": present,
        "ordinary_arm64_cdhash_members": members,
        "stage1_critical_blockers": blockers, "stage1_core_binaries": core,
        "non_blocking_or_host_codesign_artifacts": {
            "count": len(codesign) + len(missing) + len(libraries) + len(plist_differences),
            "host_codesign_failures": dict(codesign_counts),
            "missing_non_stage1_programs": len(missing),
            "missing_non_stage1_required_libraries": len(libraries),
            "cfbundle_metadata_only_plist_differences": len(plist_differences),
        },
        "runtime_verified": runtime, "native_launchd_pid1_verified": pid1,
        "codesign_failures": codesign, "missing_programs": missing,
        "missing_required_libraries": libraries, "plist_differences": plist_differences,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--os-root", type=Path, help="path to an existing 20H392 OS mount")
    args = parser.parse_args()
    try:
        report = build_report((args.os_root or mounted_os()).resolve())
        payload = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode("utf-8")
        OUTPUT.write_bytes(payload)
    except (AUDIT["ClosureError"], OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"{parser.prog}: {exc}\n")
    print(f"{hashlib.sha256(payload).hexdigest()}  {OUTPUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
