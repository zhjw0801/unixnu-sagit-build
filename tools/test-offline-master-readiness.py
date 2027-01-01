#!/usr/bin/env python3
"""Generate or verify the Mi 6 415f884 offline readiness snapshot."""

from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import runpy
import stat
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
VOLUME = Path("/Volumes/BACKUP_A")
BACKUP = VOLUME / "mi6-backup/20270101"
SAGIT = VOLUME / "sagit-20h392"
CLOSURE = SAGIT / "offline-closure-20H392"
M7F = ROOT.parent / "worktree-ag-m7f-smp-ram"
M7G = ROOT.parent / "worktree-ag-m7g-storage"
REPORT = ROOT / "reports/master-offline-readiness-20270101.json"
HARNESS = ROOT.parent / "tools/mi6_unattended.py"
BASELINE = "42a0710aa6108a75ac5828323067c0d64852d76b8b5d1c95473eec942b279ae0"
STORAGE_SHA = "67f1c7a4caa3bcca12e58f798155ca740ca6bf7cd9fec297055b26a494ce5d3c"
UNIFIED_TRANSPORT_SHA = "88142b21ac7c9696df9fb80bbd598edbbdae83353cab0b7a23c13ead420b09be"
QUAD_TRANSPORT_SHA = "c12a93f311311c40fdd421e873d6ab48b29bfd3f66bd18a2c4ebca709c01cc65"
TRUST_SHA = "2313ee1a8714c1e6b25cef9214a251ede67fa6eb4db1c33455294403b4126537"
TRUST_ENTRY = "EFI/UniXNU/Payloads/ValidTrustCaches.bin"
LADDER = ["c1-960m", "smp4-896m-hardened", "smp8-896m-hardened"]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def fingerprint(data):
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def verify_file(path, expected):
    digest = hashlib.sha256()
    size = 0
    # Nonblocking open lets an unexpected FIFO fail the regular-file check.
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb") as source:
        attributes = os.fstat(source.fileno())
        require(stat.S_ISREG(attributes.st_mode), f"{path}: expected a regular file")
        require(attributes.st_size == expected["bytes"],
                f"{path}: expected {expected['bytes']} bytes, got {attributes.st_size}")
        for block in iter(lambda: source.read(1024 * 1024), b""):
            size += len(block)
            digest.update(block)
    actual = {"bytes": size, "sha256": digest.hexdigest()}
    require(actual == expected, f"{path}: expected {expected}, got {actual}")


def display_path(path):
    if VOLUME in path.parents:
        return str(path)
    return os.path.relpath(path, ROOT)


class Evidence:
    def __init__(self):
        self.files = {}

    def record(self, path, sha256, size):
        name = display_path(path)
        expected = {"bytes": size, "sha256": sha256}
        require(self.files.setdefault(name, expected) == expected,
                f"{name}: inconsistent evidence fingerprints")
        return name

    def source_report(self, path, sha256, size=None):
        data = path.read_bytes()
        actual = fingerprint(data)
        require(actual["sha256"] == sha256, f"{path}: unexpected SHA-256 {actual['sha256']}")
        if size is not None:
            require(actual["bytes"] == size,
                    f"{path}: expected {size} bytes, got {actual['bytes']}")
        self.record(path, sha256, actual["bytes"])
        return json.loads(data), actual

    def artifact(self, path, metadata):
        return self.record(path, metadata["sha256"], metadata["bytes"])

    def artifacts(self, directory, files):
        return [self.artifact(directory / name, metadata) for name, metadata in files.items()]

    def verify(self, mounted):
        for name, expected in self.files.items():
            path = ROOT / name
            if (VOLUME in path.parents) == mounted:
                verify_file(path, expected)


def collect_m7b(evidence):
    cryptex_path = ROOT / "reports/m7b-20h392-cryptex-view-audit.json"
    cryptex, _ = evidence.source_report(
        cryptex_path, "f364e12769a520795674703a125f7ab8b82d2e280f3532b8ddcb943d546f689f", 6798)
    cryptex_flags = {name: cryptex[name] for name in (
        "cryptex_runtime_mount_verified", "negative_qemu_fault_injection_executed",
        "amfi_authorization_verified", "native_launchd_pid1_verified", "device_booted",
    )}
    require(all(value is False for value in cryptex_flags.values()),
            "M7b Cryptex view audit must be offline-only")

    host_path = ROOT / "reports/m7b-20h392-apfs-reader-host.json"
    host, _ = evidence.source_report(
        host_path, "15bcd78bb946a5b5cd7ebdd4be5e8a8c04abc604b2fa62b0e9b01c24540359ee", 12778)
    tests = host["tests"]
    failed_ids = [test["id"] for test in tests if test["passed"] is False]
    require(failed_ids == ["os_window_minus_4096"] and host["passed"] == 17 and len(tests) == 18,
            "M7b APFS host test results differ from the recorded Wave 29 outcome")
    require(any(test["id"] == "os_apfs_container_minus_4096" and test["passed"] is True
                for test in tests), "M7b APFS container truncation test must pass")
    trailing_bytes = host["image"]["windows"]["OS"]["bytes_after_apfs_container"]
    return {
        "milestone": "M7b",
        "wave_28_cryptex_view_audit": {
            "wave": 28, "commit": "4de7d49", "report": display_path(cryptex_path),
            "scripts": [evidence.record(
                ROOT / "tools/test-20h392-m7b-cryptex-view.py",
                "a93f3f5949f19c9ad70e830f8104140465702a28fe79cd1389b2bcb556a38f40", 23605)],
            **cryptex_flags,
        },
        "wave_29_apfs_reader_host": {
            "wave": 29, "commit": "c3f385c", "report": display_path(host_path),
            "sources": [
                evidence.record(ROOT / "tools/test-20h392-apfs-reader-host.cpp",
                                "b18ec63e361e12cb5dd4c8cb241497eb66f706042fd223e06a69490863a34c5b", 13027),
                evidence.record(ROOT / "tools/run-m7b-apfs-reader-host-tests.py",
                                "05510f45b03f08f63c4ff4086ec594b5b769372ff8b7d619d47e458fde5fa2df", 9004),
            ],
            "host_compiled_cpp_executed": host["host_compiled_cpp_executed"],
            "disk_image_opened_rdonly": host["disk_image_opened_rdonly"],
            "qemu_executed": host["qemu_executed"],
            "cryptex_runtime_mount_verified": host["cryptex_runtime_mount_verified"],
            "device_booted": host["device_booted"],
            "passed_count": host["passed"],
            "total_count": len(tests),
            "failed_id": failed_ids[0],
            "note": f"The OS window had {trailing_bytes:,} B of trailing padding after the APFS "
                    "container. os_apfs_container_minus_4096 passed.",
        },
    }


def collect_m7c(evidence):
    path = ROOT / "reports/m7c-20h392-owner-data-host.json"
    source, _ = evidence.source_report(
        path, "e425c7747ea4f8ba2a36180ddaa3e376471cd9f3296f7b9ce66b972152501444", 2655)
    script = evidence.record(
        ROOT / "tools/test-20h392-m7c-owner-data-host.py",
        "e4a16ccfbe3dae22923f68f5184af39161d56ae9a4542c085d181c1b5f93c8aa", 12979)
    tests = source["tests"]
    return {
        "milestone": "M7c", "wave": 31, "commit": "2383632",
        "report": display_path(path), "scripts": [script],
        **{name: source[name] for name in (
            "source_unchanged", "host_only", "guest_boot_verified",
            "hardware_persistence_verified", "device_booted", "status",
        )},
        "volume_uuid": tests["volume"]["uuid"],
        "volume_free_bytes": tests["volume"]["free_bytes"],
        "enospc_errno": tests["enospc"]["errno"], "eacces_errno": tests["eacces"]["errno"],
    }


def collect_m7d(evidence):
    path = ROOT / "reports/m7d-20h392-service-triage.json"
    source, _ = evidence.source_report(
        path, "2282e0ed8d43441782c7309ebb49713a90b5e565d811af040d630aceaa809999", 43878)
    require(source["stage1_critical_blockers"] == [], "M7d has Stage 1 critical blockers")
    return {
        "milestone": "M7d", "wave": 21, "commit": "8b9bb90", "report": display_path(path),
        "scripts": [
            evidence.record(ROOT / "tools/triage-20h392-m7d-services.py",
                            "b0f29d17aad844ef71cba1987ae51c8ba57f190d140a4bea8355303104b09491", 14876),
            evidence.record(ROOT / "tools/test-20h392-m7d-triage.py",
                            "f402b258bc719b7f20daa20a3801d5fd29af27c49ec4266e383b33a69d73712d", 9695),
        ],
        "total_jobs": source["total_jobs"],
        "unique_program_paths": source["unique_program_paths"],
        "programs_present": source["programs_present"],
        "ordinary_arm64_cdhash_members": source["ordinary_arm64_cdhash_members"],
        "stage1_critical_blockers": source["stage1_critical_blockers"],
        "runtime_verified": source["runtime_verified"],
        "native_launchd_pid1_verified": source["native_launchd_pid1_verified"],
    }


def collect_m7f(evidence):
    path = M7F / "reports/m7f-real-device-readiness-20270101.json"
    source, _ = evidence.source_report(
        path, "76df9d6a2e00d87f9747a3adf8f2f37b4bb06953b99892809c9ecc68d40c129d")
    require(source["device_serial"] == "415f884", "M7f device identity mismatch")
    backups = {entry["name"]: {"bytes": entry["bytes"], "sha256": entry["sha256"]}
               for entry in source["backups"]}
    require(set(backups) == {"sda-gpt-backup.img", "sda-gpt-primary.img",
                            "sda14-persist.img", "sda15-recovery.img", "sda9-misc.img",
                            "sde40-boot.img"}, "M7f backup set mismatch")
    require(backups["sde40-boot.img"]["sha256"] == BASELINE, "sde40 baseline mismatch")
    require([entry["label"] for entry in source["candidates"]] == LADDER,
            "M7f RAM-only ladder order mismatch")

    candidates = []
    for candidate in source["candidates"]:
        require(candidate["device_tested"] is False and candidate["verify_image_passed"] is True,
                f"Unexpected ladder qualification for {candidate['label']}")
        evidence.record(Path(candidate["image_path"]), candidate["image_sha256"],
                        candidate["image_bytes"])
        candidates.append(candidate)

    reports = {}
    report_paths = {}
    for key, milestone in source["milestones"].items():
        milestone_path = M7F / milestone["report_path"]
        reports[key], _ = evidence.source_report(milestone_path, milestone["report_sha256"])
        report_paths[key] = display_path(milestone_path)

    wave2, wave3, qemu = (reports[key] for key in ("wave2_static", "wave3_static", "wave3_qemu"))
    wave2_dir, wave3_dir, qemu_dir = (
        Path(source["milestones"][key]["artifact_dir"])
        for key in ("wave2_static", "wave3_static", "wave3_qemu"))
    wave2_files = [
        evidence.record(wave2_dir / name, wave2[sha_key], wave2[size_key])
        for name, sha_key, size_key in (
            ("kernel.macho", "candidate_sha256", "kernel_macho_bytes"),
            ("kernel.native", "native_sha256", "native_bytes"),
            ("kernel.stripped.macho", "kernel_stripped_sha256", "kernel_stripped_bytes"),
        )
    ]
    wave3_files = [
        evidence.record(wave3_dir / name, wave3[key + "_sha256"], wave3[key + "_bytes"])
        for name, key in (
            ("kernel.macho", "kernel_macho"),
            ("kernel.stripped.macho", "kernel_stripped"),
            ("payload.img", "payload_raw"),
            ("payload.img.lzma", "payload_lzma"),
            ("boot-sagit-m7f-smp8-wave3-transport-test.pad64k.img", "transport_image"),
        )
    ]
    negative_log = evidence.record(
        qemu_dir / "negative-control.txt",
        "0989e309e74e22ee58db90c944c56466fbaa79d72719591d0cbb203ead427a95", 523)
    manifest = evidence.record(
        Path(source["backup_manifest_path"]),
        "1ebe85ae77e8fda5a4c0efd297c512f34e8eeb3b823b81760a71c5134f485262", 1145)
    evidence.record(CLOSURE / "ValidTrustCaches.bin", wave3["valid_trust_caches_sha256"],
                    wave3["valid_trust_caches_bytes"])
    return {
        "milestone": "M7f",
        "readiness_report": display_path(path),
        "backup_manifest": manifest,
        "backups": evidence.artifacts(BACKUP, backups),
        "ram_only_ladder": candidates,
        "wave2_static": {"report": report_paths["wave2_static"], "artifacts": wave2_files,
                         "status": wave2["status"], "component_count": wave2["component_count"]},
        "wave3_static": {"report": report_paths["wave3_static"], "artifacts": wave3_files,
                         "status": wave3["status"], "component_count": wave3["component_count"],
                         "bootable": wave3["bootable"]},
        "wave3_qemu": {
            "report": report_paths["wave3_qemu"],
            "artifacts": runtime_artifacts(evidence, qemu_dir, qemu, 112336896, 104955904,
                                          7767941),
            "status": qemu["status"],
            "stop": qemu["stop"],
            "panic": qemu["panic"],
            "owner_root_authorized_in_qemu": qemu["owner_root_authorized"],
            "native_launchd_pid1_verified": qemu["native_launchd_pid1_verified"],
            "negative_control": {"log": negative_log, **qemu["negative_control"]},
        },
    }, backups


def runtime_artifacts(evidence, directory, report, macho_bytes, stripped_bytes, map_bytes):
    return [
        evidence.record(directory / name, report[sha_key], size)
        for name, sha_key, size in (
            ("qemu-report.json", "qemu_report_sha256", 8355),
            ("wave2/kernel.macho", "candidate_sha256", macho_bytes),
            ("wave2/kernel.stripped.macho", "kernel_stripped_sha256", stripped_bytes),
            ("wave2/kernel-link.map", "map_sha256", map_bytes),
            ("wave2/kernel.json", "plan_sha256", 13932025),
        )
    ]


def collect_m7g(evidence, backups):
    path = M7G / "reports/m7g-backup-and-plan-20270101.json"
    source, _ = evidence.source_report(path, STORAGE_SHA)
    captured = source["backup_manifest"]
    require(captured["device"] == "415f884" and captured["files"] == backups,
            "M7g capture disagrees with M7f backups")
    plan = source["plan"]
    require(plan["unixnu"]["bytes"] == 12 * 1024**3 and source["read_only"] is True,
            "M7g expected a read-only plan for 12 GiB unixnu")
    return {
        "milestone": "M7g",
        "report": display_path(path),
        "read_only_plan": source["read_only"],
        "partition_writes_authorized": False,
        "logical_sector_bytes": source["original_gpt"]["logical_sector_bytes"],
        "original_sda17": source["original_gpt"]["partitions"][16],
        "planned_sda17": plan["userdata"],
        "planned_p18_unixnu": plan["unixnu"],
        "planned_unallocated_usable_tail": plan["unallocated_usable_tail"],
    }


def m8_report(evidence, name, sha256):
    path = ROOT / f"reports/m8-pre-20h392-{name}.json"
    source, metadata = evidence.source_report(path, sha256)
    return display_path(path), source, metadata


def collect_m8_selftest(evidence, commit, name, run, sha256):
    path, source, metadata = m8_report(evidence, name, sha256)
    directory = CLOSURE / f"qemu-wave3-{run}"
    checkpoint = fingerprint(bytes.fromhex(source["result_hex"]))
    return {
        "commit": commit, "report": path, "status": source["status"],
        "observation": evidence.artifact(directory / "observation.json", metadata),
        "checkpoint": evidence.artifact(directory / "checkpoint.bin", checkpoint),
        "checkpoints_reached": source["checkpoints"],
        "panic": source["panic"], "device_booted": source["device_booted"],
    }, source


def collect_m8_envelope(evidence, variant, commit, report_sha256, transport_sha256):
    path, envelope, metadata = m8_report(
        evidence, f"smp8-wave3-{variant}-envelope", report_sha256)
    directory = SAGIT / f"m8-pre-smp8-wave3-{variant}-static"
    image_name = f"boot-sagit-m8-pre-smp8-wave3-{variant}-transport-test.pad64k.img"
    trust = envelope["inputs"]["ValidTrustCaches.bin"]
    files = envelope["artifacts"]
    require(files[image_name]["sha256"] == transport_sha256,
            f"{variant} envelope SHA-256 mismatch")
    require(trust["sha256"] == envelope["fat16"]["files"][TRUST_ENTRY]["sha256"] == TRUST_SHA,
            f"{variant} ValidTrustCaches.bin SHA-256 mismatch")
    evidence.artifact(HARNESS, envelope["inputs"]["mi6_unattended.py"])
    return {
        "commit": commit, "report": path, "status": envelope["status"],
        "artifacts": evidence.artifacts(directory, files),
        "mounted_report": evidence.artifact(directory / "convergence-summary.json", metadata),
        "transport_image": str(directory / image_name),
        "valid_trust_caches": evidence.artifact(Path(trust["path"]), trust),
        "fat16_files": envelope["fat16"]["files"],
        "bootable": envelope["bootable"],
        "device_tested": envelope["device_tested"],
        "real_device_ladder_member": envelope["real_device_ladder_member"],
        "runtime_qualified": envelope["runtime_qualified"],
    }


def collect_m8_slot_signatures(evidence):
    path = ROOT / "reports/m8-pre-20h392-fb-slot-signatures.json"
    source, _ = evidence.source_report(
        path, "ce597dad5112cb6c1ec47fd7dc5263c9cb67e76b4f50e5dcb644631cf6621d14", 859604)
    require(source["static_analysis_only"] is True and source["runtime_verified"] is False
            and source["device_tested"] is False, "M8-pre slot signatures must be static-only")
    return {
        "wave": 24, "commit": "994cfe2", "report": display_path(path),
        "scripts": [
            evidence.record(ROOT / "tools/audit-20h392-fb-slot-signatures.py",
                            "299d9e3465511f9ab3079dd5500397ab42e14e219b3aec2b69cbaebb023e271a", 30828),
            evidence.record(ROOT / "tools/test-20h392-fb-slot-signatures.py",
                            "56ae6205d629e76840264f5fec14a2865e73712f4a582a1f05a6e8593892f823", 14883),
        ],
        "summary": source["summary"],
        "static_analysis_only": source["static_analysis_only"],
        "runtime_verified": source["runtime_verified"],
        "device_tested": source["device_tested"],
        "stock_base_vtable": {"vtable_sha256": source["stock_base_vtable"]["vtable_sha256"]},
    }


def collect_m8_slot_prototypes(evidence):
    path = ROOT / "reports/m8-pre-20h392-fb-slot-prototypes.json"
    source, _ = evidence.source_report(
        path, "3fa79943d80f0ff5024a39cc02ef9270e5cfdcfcce90d9a1b0bfd9dbb88364c8", 217419)
    require(source["static_analysis_only"] is True and source["runtime_verified"] is False
            and source["device_tested"] is False, "M8-pre slot prototypes must be static-only")
    return {
        "wave": 26, "commit": "58801ee", "report": display_path(path),
        "scripts": [
            evidence.record(ROOT / "tools/audit-20h392-fb-slot-prototypes.py",
                            "999e09c70da2603d77eec48b56184cb7574cf184e62bfca8dc28da962cd19c73", 30309),
            evidence.record(ROOT / "tools/test-20h392-fb-slot-prototypes.py",
                            "9c36c6e0ffa99c98480defd360f1507de2a2d0b93c256eee94dfa62c6ba16e3c", 15328),
        ],
        "summary": source["summary"],
        "static_analysis_only": source["static_analysis_only"],
        "runtime_verified": source["runtime_verified"],
        "device_tested": source["device_tested"],
    }


def collect_splash_region(evidence):
    path = ROOT / "reports/sagit-reserved-memory-audit-20270101.json"
    source, _ = evidence.source_report(
        path, "b71cd2a2f0a0868871cbb9070f56dc88a1396da59ca9ec9a3ff3927b21f8a3f4", 15862)
    splash, other_splash = (
        dts["comparison"]["splash_discrepancy"] for dts in source["dts_sources"].values()
    )
    require(splash == other_splash and splash["dts_base_minus_real_bytes"] == 2 * 1024 * 1024,
            "Expected both sagit DTS sources to have 2 MiB of splash_region base drift")
    return {
        "audit": {
            "wave": 33, "commit": "3bdf485", "report": display_path(path),
            "scripts": [
                evidence.record(ROOT / "tools/audit-sagit-reserved-memory.py",
                                "2addbcf96425589fcbf805a7aa916b481f7363cfd7750b8dd3fb403860030fb3", 12481),
                evidence.record(ROOT / "tools/test-sagit-reserved-memory.py",
                                "6cbb6d32346cdfc10842ae6ad5a5f5b32c7a55682a988d78b6aef9ea8f51f1b3", 6773),
            ],
        },
        "dts_base_minus_real_bytes": splash["dts_base_minus_real_bytes"],
        "dts": splash["dts"],
        "real": splash["real"],
        "patch": {
            "wave": 34, "commit": "c958e01",
            "path": evidence.record(ROOT / "docs/sagit-splash-region-9d400000.patch",
                                    "9d3d33da3153653069239475796d475a77e2c3fc90b47ffe05e6792e000b503d", 497),
            "applied": False,
            "device_tested_with_fix": source["device_tested_with_fix"],
        },
    }


def collect_m8(evidence):
    link_path, link, _ = m8_report(
        evidence, "mobile-display-link",
        "03ab993f82c8ac8984f72df24c214f7da996eb337033c13d3b769c7d263d2137")
    runtime_path, runtime, _ = m8_report(
        evidence, "mobile-display-qemu",
        "c2c1725d3f6da2ec52dc2252799c46a8f1639705871cd141cc310247c3001f9e")
    history = [
        {
            "commit": commit,
            "status": status,
            "observation": evidence.record(
                CLOSURE / "qemu-wave3-mobile-display-selftest" / run / "observation.json",
                sha256, size),
        }
        for commit, run, size, sha256, status in (
            ("625d793", "run-nsy02p5b", 3416,
             "c3e7f21964e9ac3abc6b2e279baabbe0260eb59e7622069f3f8c2d6362cfb626",
             "abi-and-buttons-passed-prelinked-metaclasses-unregistered"),
            ("821fd65", "run-8j_yx0of", 3738,
             "30f3c227d7e6e6a5cdd4ca85586de745d6a1d60add05daf14c9bfa1c740d265f",
             "passed"),
            ("455e77a", "run-zg75bekc", 3940,
             "42b3ba4d5ad3a9cc8b9efc09bbf53fccf2505a9dfc219f7711040f33314e7123",
             "passed"),
        )
    ]
    waves = {}
    for wave, commit, name, run, sha256 in (
        (12, "efc0311", "mobile-display-qemu-selftest", "mobile-display-selftest/run-893q2hiy",
         "23d09a9dc875f185cfd14940eabe2ccd7c11aa432e3dba7351c874879860ff62"),
        (13, "26b1e10", "buttons-iohid-qemu", "buttons-iohid-selftest/run-s3xcsys1",
         "1996f3520e2aa1e289d50bfa0db08661f13fe6e3003f4cbdba0ac3770b94d587"),
        (14, "2a6b426", "unified-qemu", "unified-selftest/run-38dg2dsu",
         "3b303ef6c9052e81898b499b532558dd461284dd66cfb240d9f5fbd4a425fadf"),
    ):
        waves[str(wave)], source = collect_m8_selftest(evidence, commit, name, run, sha256)
        if wave == 12:
            waves["12"]["userclient_verified"] = source["userclient_verified"]
            waves["12"]["framebuffer_dimensions"] = source["result"]["uc_dims"]
        if wave == 13:
            waves["13"]["events_received"] = source["result"]["events_received"]
        if wave == 14:
            waves["14"]["events_received"] = source["result"]["btn_events_received"]
            waves["14"]["iosurface_root_published"] = bool(
                source["result"]["iosurface_root_published"])
            waves["14"]["framebuffer_coexisted_with_buttons"] = bool(
                source["result"]["fb_coexisted_with_buttons"])

    waves["15"] = collect_m8_envelope(
        evidence, "unified", "8707789",
        "5fdd65ca57b3dfea5af217db8ed83fb2b6d2b9dde146cbe2e88a2d5756fe9c81",
        UNIFIED_TRANSPORT_SHA)

    path, selectors, _ = m8_report(
        evidence, "fb-selectors",
        "72abe8cdcdfeed1f36b3a9d662804630409ab6249fa046aca0eb6a5100d7068d")
    stock = selectors["kernelcache"]
    selector_inputs = [evidence.record(ROOT / stock["path"], stock["sha256"], stock["size"])]
    for entry, sha256 in {selectors["legacy_map"]["path"]: selectors["legacy_map"]["sha256"],
                          **selectors["sagit_source_inputs"]}.items():
        selector_inputs.append(evidence.record(ROOT / entry, sha256, (ROOT / entry).stat().st_size))
    summary = selectors["summary"]
    waves["16"] = {
        "commit": "bdea0ff", "report": path, "inputs": selector_inputs,
        "selector_count": summary["selector_count"],
        "classification_counts": summary["classification_counts"],
        "implemented_slots_hit": summary["sagit_implemented_slots_hit"],
        "unclassified_stub_slots_hit": len(summary["sagit_unclassified_stubs_hit"]),
    }

    quad_qemu, source = collect_m8_selftest(
        evidence, "7bc599b", "quad-qemu", "quad-selftest/run-n6o4ppqc",
        "830cfd4dd16943815f0b9796e322e0fd4b9afbb45e5073c67d331b0ec42c357b")
    result = source["result"]
    quad_qemu.update(
        coexisted_all_four=bool(result["coexisted_all_four"]),
        button_events_received=result["btn_events_received"],
        touch_events_received=result["touch_events_received"],
    )
    quad_envelope = collect_m8_envelope(
        evidence, "quad", "6a6bc5c",
        "0229a82d4a01b201624e369d13af90c3abb3fdef5188a2fe0290453152f4dc5c",
        QUAD_TRANSPORT_SHA)

    return {
        "milestone": "M8-pre",
        "baseline_branch": "ag/m8-pre-display-buttons",
        "baseline_commit": "b365328",
        "early_display_link_and_qemu": {
            "commit": "aac02aa", "reports": [link_path, runtime_path],
            "link_artifacts": evidence.artifacts(CLOSURE / "m8-pre-mobile-display-linked",
                                                 link["artifacts"]),
            "qemu_artifacts": runtime_artifacts(
                evidence, CLOSURE / "qemu-wave3-mobile-display-20H392", runtime,
                112369664, 104972288, 7779188),
            "qemu_stop": runtime["stop"],
        },
        "waves_10_11_display_selftest_history": history,
        "waves_12_to_16": waves,
        "waves_18_to_19": {"18": quad_qemu, "19": quad_envelope},
        "wave_24_fb_slot_signatures": collect_m8_slot_signatures(evidence),
        "wave_26_fb_slot_prototypes": collect_m8_slot_prototypes(evidence),
        "waves_33_34_splash_region": collect_splash_region(evidence),
    }


def m9_host_counts(source, expected_count):
    cases = Counter(verdict for suite in source["suites"].values()
                    for verdict in suite["cases"].values())
    require(source["host_compiled_cpp_executed"] is True and source["verdict"] == "PASS"
            and source["test_count"] == expected_count and cases == {"PASS": expected_count},
            f"M9 expected all {expected_count} host tests to pass")
    return {"passed_count": cases["PASS"], "total_count": source["test_count"]}


def collect_m9(evidence):
    path = ROOT / "reports/m9-sagit-hardware-gaps-20270101.json"
    source, _ = evidence.source_report(
        path, "7444e40045daac3e95f1376a21bb80f2f056acb4d283e04dc5130a4aeb7b2957", 18528)
    require(source["real_device_verified"] is False, "M9 audit must be offline-only")
    components = source["hardware_components"]

    blueprint_path = ROOT / "reports/m9-sagit-driver-blueprint-20270101.json"
    blueprint, _ = evidence.source_report(
        blueprint_path, "5e2d5227048b50fb56e82f665352cbc35238019a36629a4c8f221bf1c545bb4d", 17256)
    protocol_path = ROOT / "reports/m9-sagit-protocol-host-tests-20270101.json"
    protocol, _ = evidence.source_report(
        protocol_path, "92e4e106a09e35de858b95d7ffe3ee8bccc6a44fb5025102baea56486e3bed28", 6709)
    startup_path = ROOT / "reports/m9-sagit-startup-audio-rpm-host-tests-20270101.json"
    startup, _ = evidence.source_report(
        startup_path, "a3cb576d2976fd0f52f68006c24fecc082a82c0d993dc17089d610037aa842e2", 10165)
    bus_sensors_path = ROOT / "reports/m9-sagit-bus-sensors-host-tests-20270101.json"
    bus_sensors, _ = evidence.source_report(
        bus_sensors_path, "1dbd494fa11b8018e420630c9f52fffd0a0dedb38e027b2c40dfdfa1c83119e1", 3567)
    rtc_input_mmu_path = ROOT / "reports/m9-sagit-rtc-input-mmu-host-tests-20270101.json"
    rtc_input_mmu, _ = evidence.source_report(
        rtc_input_mmu_path, "d465bd277ae8a20938e3d00808ae822b2666a2b9c55237cf08598f10da353140", 3645)
    touch_bt_path = ROOT / "reports/m9-sagit-touch-bt-host-tests-20270101.json"
    touch_bt, _ = evidence.source_report(
        touch_bt_path, "cf28be905396126f24580b7abd4014790f070546e342dae405d8a4fc12169c72", 4766)
    wifi_baseband_path = ROOT / "reports/m9-sagit-wifi-baseband-host-tests-20270101.json"
    wifi_baseband, _ = evidence.source_report(
        wifi_baseband_path, "e57beeef30edc6ee8519b892c5532e39540e36511e719e366fc6da036bc53f76", 6038)
    ufs_usb_dsi_path = ROOT / "reports/m9-sagit-ufs-usb-dsi-host-tests-20270101.json"
    ufs_usb_dsi, _ = evidence.source_report(
        ufs_usb_dsi_path, "59a28c8c71138c65b6de4ca81d31c51628c3f8498f7a21a27b6003614512dce9", 5314)
    for flag in ("real_device_verified_in_20h392", "device_booted"):
        require(all(report[flag] is False
                    for report in (blueprint, protocol, startup, bus_sensors, rtc_input_mmu,
                                   touch_bt, wifi_baseband, ufs_usb_dsi)),
                f"M9 blueprint and standalone host tests must report {flag}=false")
    require(blueprint["host_tests_passed"] is True, "M9 blueprint reference host tests must pass")
    protocol_counts = m9_host_counts(protocol, 73)
    startup_counts = m9_host_counts(startup, 45)
    bus_sensors_counts = m9_host_counts(bus_sensors, 27)
    rtc_input_mmu_counts = m9_host_counts(rtc_input_mmu, 21)
    touch_bt_counts = m9_host_counts(touch_bt, 42)
    wifi_baseband_counts = m9_host_counts(wifi_baseband, 38)
    ufs_usb_dsi_counts = m9_host_counts(ufs_usb_dsi, 32)
    host_counts = (protocol_counts, startup_counts, bus_sensors_counts, rtc_input_mmu_counts,
                   touch_bt_counts, wifi_baseband_counts, ufs_usb_dsi_counts)

    return {
        "milestone": "M9", "wave": 23, "commit": "994cfe2", "report": display_path(path),
        "component_count": len(components),
        "status_counts": dict(Counter(component["status"] for component in components)),
        "real_device_verified": source["real_device_verified"],
        "wave_35_driver_blueprint": {
            "wave": 35, "commit": "057fca8", "report": display_path(blueprint_path),
            "blueprint": evidence.record(ROOT / "docs/m9-sagit-driver-blueprint-20h392.md",
                                         "0f04ac62b08773c7817b7c7e4e30eb92d29c10c86b6cf7aab965b8630693c914", 26230),
            "runner": evidence.record(ROOT / "tools/run-m9-reference-host-tests.py",
                                      "e0b95ab9c2cba0414702dbbcbea9253515c497afd061c952a4a5ff300e4b4a49", 16990),
            "host_tests_passed": blueprint["host_tests_passed"],
        },
        "wave_36_protocol_host_tests": {
            "wave": 36, "commit": "cce12cc", "report": display_path(protocol_path),
            "runner": evidence.record(ROOT / "tools/run-m9-protocol-host-tests.py",
                                      "afd25ca7cb8750b0e29dc3aa5674c29b89c186d4873b96672d90ad8ce7d68ffb", 7106),
            "sources": [
                evidence.record(ROOT / "tools/test-m9-wled-host.cpp",
                                "88af4cc08d2f26252b9d6a9cbce36d1e46ea76e3e994c9b3eb25c168f4fb8302", 9598),
                evidence.record(ROOT / "tools/test-m9-adreno-fw-host.cpp",
                                "f6d09b183010f914f69831615d8e7d1d6b0c3808ec82d465f4c1aedaa8ff6685", 10019),
                evidence.record(ROOT / "tools/test-m9-adsp-apr-host.cpp",
                                "9313d0f08a5d5bb2400c370ebf4cddd6b64effb1e4086ccab637daef242dc0c8", 8382),
            ],
            **protocol_counts,
        },
        "wave_37_startup_audio_rpm_host_tests": {
            "wave": 37, "commit": "e2bc8fc", "report": display_path(startup_path),
            "runner": evidence.record(ROOT / "tools/run-m9-startup-audio-rpm-tests.py",
                                      "3ec69ca989ca13ea4e394b9c82d331161a1452fde8f6a46cb0a7025a36faf870", 10346),
            "sources": [
                evidence.record(ROOT / "tools/test-m9-adreno-startup-host.cpp",
                                "56f2b5e4613986469b67a0c1973219895b67ee0b9f1d1e9538dd3a8477d9275c", 10365),
                evidence.record(ROOT / "tools/test-m9-adsp-output-host.cpp",
                                "0509875c87c6e1aad9f1c7aebb4ff9b2695726101bd8e0db1ed6f4d29b0bf42b", 12072),
                evidence.record(ROOT / "tools/test-m9-rpm-handoff-host.cpp",
                                "fd0cf1695bb49f96b81c1096f13a3e5c59af8f900f36f8305382e0e6acf6bd8a", 13394),
            ],
            **startup_counts,
        },
        "wave_39_bus_sensors_host_tests": {
            "wave": 39, "commit": "c6cc72a", "report": display_path(bus_sensors_path),
            "runner": evidence.record(ROOT / "tools/run-m9-bus-sensors-tests.py",
                                      "f3567e4ee3054d4823cb562c19b106f368e6ca7963522c04001244e9f5882fff", 7114),
            "sources": [
                evidence.record(ROOT / "tools/test-m9-spmi-arbiter-host.cpp",
                                "5d2bfde59e054d933bcdcc92434cc2801a967a00629040a9387c6e7aa14868ad", 10309),
                evidence.record(ROOT / "tools/test-m9-haptics-host.cpp",
                                "84da4376c47687c4b16e5d2ed8ef7e226370f7a2b6d305f269f48f03d7adbdd7", 14853),
                evidence.record(ROOT / "tools/test-m9-gyro-host.cpp",
                                "6c79b4f3891f9ca81f812cf60d855b2eb9f7ba58d39011292ae30e3682d685ee", 13113),
            ],
            **bus_sensors_counts,
        },
        "wave_40_rtc_input_mmu_host_tests": {
            "wave": 40, "commit": "2ccec3b", "report": display_path(rtc_input_mmu_path),
            "runner": evidence.record(ROOT / "tools/run-m9-rtc-input-mmu-tests.py",
                                      "3de7d2aa2e33493ca25e276dcec891143f401fcb19f34758adb9e72a1fa1f8f6", 7192),
            "sources": [
                evidence.record(ROOT / "tools/test-m9-pmic-rtc-host.cpp",
                                "d9a446030b18389a4cfee77bfa0441bd6ed91a56e1a3a51c63dd603c70566c9e", 5482),
                evidence.record(ROOT / "tools/test-m9-pmic-inputs-host.cpp",
                                "68323f98e5f5693a41761a67cd6914eb160a79c2634f289a07e4fc06c442ca9b", 9574),
                evidence.record(ROOT / "tools/test-m9-adreno-mmu-host.cpp",
                                "96ef771e45b3fc8ec330da2ace08e0954b8877c7081f41da83e3f6d7e7a82886", 15044),
            ],
            **rtc_input_mmu_counts,
        },
        "wave_42_touch_bt_host_tests": {
            "wave": 42, "commit": "5552df3", "report": display_path(touch_bt_path),
            "runner": evidence.record(ROOT / "tools/run-m9-touch-bt-tests.py",
                                      "2991bdca5c363c4beb75d895dbc76ed06ea09c44d3979c560916db39a4b73b23", 6574),
            "sources": [
                evidence.record(ROOT / "tools/test-m9-rmi4-host.cpp",
                                "2b97f85ad7752f843f53254c556c671629a2c8c972fba9d8247b85a9dacf13b1", 17346),
                evidence.record(ROOT / "tools/test-m9-bt-h4-host.cpp",
                                "8f73873f13aa87c6272d75110669d2d6970cd3ed4cfe22ef63c545e70e711155", 12334),
                evidence.record(ROOT / "tools/test-m9-bt-ibs-host.cpp",
                                "5ca3d6188ba77b1d89e178ce12c150bbe984dd38a89f8a08126a8189ee8ab7ae", 14119),
            ],
            **touch_bt_counts,
        },
        "wave_43_wifi_baseband_host_tests": {
            "wave": 43, "commit": "286139a", "report": display_path(wifi_baseband_path),
            "runner": evidence.record(ROOT / "tools/run-m9-wifi-baseband-tests.py",
                                      "e19d2855eaed84cd9d0973da8240f0c9dfcbc27898a3b7dbc41cc29dd0ec6c8b", 10382),
            "sources": [
                evidence.record(ROOT / "tools/test-m9-wlan-ce-host.cpp",
                                "f464dc42d3457207011a477c0bad1bb1bc8057367601fc58f72af0e33adbbaec", 9151),
                evidence.record(ROOT / "tools/test-m9-wlan-board-host.cpp",
                                "be62de579722d5104259d7817cfc85126f99ea896fa10e0036fdb2f9021a845a", 11383),
                evidence.record(ROOT / "tools/test-m9-baseband-fifo-host.cpp",
                                "d974455fabe01e2c402720f8e4cf196a2a51c70d1f880f645cc8f8027d04eaa7", 17023),
            ],
            **wifi_baseband_counts,
        },
        "wave_45_ufs_usb_dsi_host_tests": {
            "wave": 45, "commit": "b365328", "report": display_path(ufs_usb_dsi_path),
            "runner": evidence.record(ROOT / "tools/run-m9-ufs-usb-dsi-tests.py",
                                      "f09faafd37219a40651ca849dda6d9f1a11ed95acce7fb380edef6c5311cb646", 8705),
            "sources": [
                evidence.record(ROOT / "tools/test-m9-ufs-proto-host.cpp",
                                "43221e0d6b98a8f7fc61014b72cd336b0da0301460f6d7345aa36030ebce0779", 12208),
                evidence.record(ROOT / "tools/test-m9-dwc3-xfer-host.cpp",
                                "67a562f67ae896447c7135d1f0ac8064e6f9b04ac2756cc3c717d55001a7153e", 18208),
                evidence.record(ROOT / "tools/test-m9-mipi-dsi-host.cpp",
                                "b59f08963ccdde71c2e3be98c52c56278983227601c8776205e70adbf6dbe8ff", 12084),
            ],
            **ufs_usb_dsi_counts,
        },
        "standalone_host_tests": {key: sum(counts[key] for counts in host_counts)
                                  for key in ("passed_count", "total_count")},
        "real_device_verified_in_20h392": False,
        "device_booted": False,
    }


def remaining_gates(ladder):
    return {
        "m7f_device_return": {
            "issue": 16, "milestone": "M7f", "device_serial": "415f884",
            "starting_condition": "Wave 1 smp4-960m hung on the physical Mi 6.",
            "steps": [
                {"action": "Hard reboot to stock Android", "button": "Power",
                 "hold_seconds": [10, 15]},
                {"action": "Verify stock boot and device identity. Read /dev/block/sde40 and "
                           "require the baseline SHA-256. Collect and inspect console-ramoops-0 "
                           "before another RAM boot. Record its absence if it is unavailable.",
                 "sde40_baseline_sha256": BASELINE,
                 "pstore_file": "/sys/fs/pstore/console-ramoops-0",
                 "pstore_command": ["python3", display_path(HARNESS), "--harvest-pstore"]},
                {"action": "Run preflight from this worktree and repeat before each rung.",
                 "command": ["python3", display_path(HARNESS), "--check"],
                 "temperature_max_celsius_exclusive": 45,
                 "battery_min_percent_inclusive": 20,
                 "battery_health": "good"},
                {"action": "Use only the staged RAM-only ladder in order. For each rung, "
                           "capture the boot outcome and console/pstore evidence, return to "
                           "stock Android and require sde40 to match the baseline before and "
                           "after. Stop on timeout, unexpected outcome, failed preflight, "
                           "or unavailable or mismatched post-boot hash.",
                 "ladder": [
                     {"candidate": item["label"],
                      "command": ["python3", display_path(HARNESS), "--boot-ram",
                                  item["image_path"]],
                      "sde40_baseline_checks": ["before", "after"]}
                     for item in ladder
                 ]},
            ],
        },
        "m7g_storage_authorization": {
            "issue": 17, "milestone": "M7g", "explicit_user_authorization_required": True,
            "gate": "Obtain explicit user authorization before any GPT or ext4 change to "
                    "shrink sda17 and carve p18 unixnu (12 GiB, intended read-only use). "
                    "Before any authorized resize, verify a separate restorable userdata "
                    "backup and revalidate live disk geometry, filesystem health and capacity.",
        },
        "native_pid1_and_userspace": {
            "issues": {"14": "M7e", "13": "M7d", "12": "M7c", "11": "M7b", "10": "M7a"},
            "gate": "Verify native launchd as PID 1 and original userspace under the owner "
                    "RSA-3072 VROOT root policy with stock Apple TrustCache, AMFI, "
                    "CoreTrust and sandbox enforcement.",
        },
        "desktop_input_and_stage2": {
            "issues": {"15": "M8a", "8": "M8", "9": "M6d", "18": "M9"},
            "gates": [
                "Verify the SpringBoard desktop and real display presentation.",
                "Verify real S3330 touch delivery.",
                "Verify physical buttons and lock/wake behavior.",
                "Complete and validate the daily-driver Stage 2 roadmap.",
            ],
        },
    }


def build_report():
    evidence = Evidence()
    m7b = collect_m7b(evidence)
    m7c = collect_m7c(evidence)
    m7d = collect_m7d(evidence)
    m7f, backups = collect_m7f(evidence)
    m7g = collect_m7g(evidence, backups)
    m8 = collect_m8(evidence)
    m9 = collect_m9(evidence)
    evidence.verify(mounted=False)
    return {
        "schema_version": 1,
        "date": "2027-01-01",
        "wave": 46,
        "device": {"model": "Mi 6", "product": "sagit", "serial": "415f884"},
        "status": "offline-evidence-verified-device-gates-pending",
        "adb_fastboot_executed": False,
        "partition_writes_authorized": False,
        "real_device_verified": False,
        "unified_envelope_bootable": False,
        "quad_envelope_bootable": False,
        "tracks": {
            "11": m7b,
            "12": m7c,
            "13": m7d,
            "14": {
                "milestone": "M7e",
                "wave_27_post_init_probe_status": "declined_by_local_executor_no_files_created_qemu_not_started",
            },
            "16": m7f,
            "17": m7g,
            "18": m9,
            "19": m8,
        },
        "remaining_device_gates": remaining_gates(m7f["ram_only_ladder"]),
        "file_evidence": evidence.files,
    }, evidence


def verify_mounted_consistency(report):
    m7f = report["tracks"]["16"]
    manifest_path = Path(m7f["backup_manifest"])
    manifest = json.loads(manifest_path.read_bytes())
    expected = {Path(path).name: report["file_evidence"][path] for path in m7f["backups"]}
    require(manifest["device"] == "415f884" and manifest["files"] == expected,
            f"{manifest_path}: backup manifest disagrees with audit")

    # Reuse only the existing, read-only format parsers. Verify the embedded
    # bytes in each actual transport image as well as the loose source file.
    parser = runpy.run_path(str(HARNESS))
    m8 = report["tracks"]["19"]
    for wave in (m8["waves_12_to_16"]["15"], m8["waves_18_to_19"]["19"]):
        verify_embedded_payload(wave, report["file_evidence"], parser)


def verify_embedded_payload(wave, files, parser):
    transport = Path(wave["transport_image"])
    image = parser["read_image"](transport)
    require(fingerprint(image) == files[str(transport)],
            f"{transport}: transport image fingerprint differs")
    _, ramdisk = parser["boot_sections"](image, {})
    directory = transport.parent
    require(fingerprint(ramdisk) == files[str(directory / "payload.img.lzma")],
            f"{transport}: embedded compressed payload differs from its staged file")
    raw = parser["unpack_ramdisk"](ramdisk, {})
    require(fingerprint(raw) == files[str(directory / "payload.img")],
            f"{transport}: embedded FAT16 differs from its staged file")
    fat = parser["Fat16"](raw)
    for name, metadata in wave["fat16_files"].items():
        entry = fat.locate(name)
        require(entry is not None, f"{transport}: file missing from transport FAT16: {name}")
        require(fingerprint(fat.read(entry, metadata["bytes"])) == metadata,
                f"{transport}: FAT16 file fingerprint differs: {name}")


def canonical_json(report):
    return (json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8")


class OfflineMasterReadinessTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report, cls.evidence = build_report()

    def test_canonical_report_matches_local_evidence(self):
        self.assertEqual(REPORT.read_bytes(), canonical_json(self.report))

    def test_device_and_partition_gates_remain_open(self):
        for name in ("adb_fastboot_executed", "partition_writes_authorized",
                     "real_device_verified", "unified_envelope_bootable",
                     "quad_envelope_bootable"):
            with self.subTest(flag=name):
                self.assertIs(self.report[name], False)
        tracks = self.report["tracks"]
        self.assertEqual([entry["label"] for entry in tracks["16"]["ram_only_ladder"]], LADDER)
        self.assertIs(tracks["17"]["partition_writes_authorized"], False)
        self.assertIs(tracks["19"]["waves_12_to_16"]["15"]["real_device_ladder_member"], False)
        quad = tracks["19"]["waves_18_to_19"]
        self.assertIs(quad["18"]["device_booted"], False)
        for name in ("bootable", "device_tested", "real_device_ladder_member", "runtime_qualified"):
            with self.subTest(quad_envelope_flag=name):
                self.assertIs(quad["19"][name], False)
        qemu = tracks["16"]["wave3_qemu"]
        self.assertEqual(qemu["stop"], "_load_init_program")
        self.assertIs(qemu["native_launchd_pid1_verified"], False)
        self.assertIs(qemu["negative_control"]["tampered_block_refused"], True)
        self.assertIs(qemu["negative_control"]["owner_root_authorized"], False)

    def test_mounted_artifact_sizes_and_sha256(self):
        if not VOLUME.is_mount():
            self.skipTest(f"{VOLUME} is not mounted")
        self.evidence.verify(mounted=True)

    def test_mounted_backup_manifest_and_embedded_transport_payload(self):
        if not VOLUME.is_mount():
            self.skipTest(f"{VOLUME} is not mounted")
        verify_mounted_consistency(self.report)


if __name__ == "__main__":
    if sys.argv[1:] == ["--write-report"]:
        try:
            require(VOLUME.is_mount(), f"{VOLUME} must be mounted to generate the report")
            report, evidence = build_report()
            evidence.verify(mounted=True)
            verify_mounted_consistency(report)
            data = canonical_json(report)
            REPORT.write_bytes(data)
            print(f"{hashlib.sha256(data).hexdigest()}  {display_path(REPORT)}")
        except (OSError, ValueError) as exc:
            sys.exit(f"Offline readiness report failed: {exc}")
    else:
        unittest.main()
