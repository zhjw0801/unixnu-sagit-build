#!/usr/bin/env python3
"""Regenerate and test the 20H392 Cryptex view audit from pinned local evidence.

The backup report is checked when available. Its pinned digest is recorded
even when the backup volume is absent, so canonical output is portable.
"""

import copy
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sys
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "reports/m7b-20h392-cryptex-view-audit.json"
VIEW_SOURCE = "tools/qemu-20h392/SagitApfsView.cpp"
READER_SOURCE = "tools/qemu-20h392/ApfsReader.hpp"
OFFLINE = "reports/m7-20h392-offline-closure.json"
APFS = "reports/m7-qemu-apfs-data-views-20h392.json"
DYLD = "reports/m7-qemu-dyld-closure-20h392.json"
PAGES = "reports/m7-qemu-code-pages-20h392.json"
SERVICES = "reports/m7-launch-services-20h392.json"
TRIAGE = "reports/m7d-20h392-service-triage.json"
BACKUP = "/Volumes/BACKUP_A/sagit-20h392/offline-closure-20H392/userspace-closure-report.json"
INPUT_SHA256 = {
    OFFLINE: "13b469902c4d7c7ec2a63450c79a58ffdb8e830c8d033089c898cb4b4a593060",
    APFS: "c3a922863ccecd32913c58c21ef25c28ff3251dc4463b70f68c898eec6aa7a39",
    DYLD: "4933a18567b7b26c985919eedde549c20ceabac4d17aa4e7945694a17e5b623a",
    PAGES: "9bac1cd105f5ef44aa58a866506138211813f9b950191aaf33266cb1f67db0ab",
    SERVICES: "627aa2187f2896eca2c873187b100b943ae7c4341063509c49dc0588f6b396b6",
    TRIAGE: "2282e0ed8d43441782c7309ebb49713a90b5e565d811af040d630aceaa809999",
    BACKUP: "be36d659b51b915c37603f5ddafe2996d4fd83d7dfc2b3d77572cff0a5c13c04",
}
OS_LINK = "../../private/preboot/Cryptexes/OS"
CACHE = "/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64"
LAUNCHD_CACHE = "/System/Library/xpc/launchd.plist"
STALE_PROBE = "WebContentExtension.appex"
VOLUMES = {
    "OS": {"capacity_bytes": 5_488_281_088, "uuid": "CA538815-24C1-4EB7-9295-4D7B0F5BB9EE"},
    "SystemOS": {"capacity_bytes": 2_743_074_816, "uuid": "50A2C063-4499-4960-A8ED-EEB276A2B550"},
}
FILE_TOTALS = {"file_count": 52, "logical_bytes": 3_333_676_326}
CODE_TOTALS = {"directories": 51, "checked_pages": 203_798, "covered_bytes": 3_326_498_024}
WRITE_OPEN_ERRNO = {"OS": 30, "SystemOS": 30}  # Darwin EROFS
BACKEND_POLICY = {"wr_operations": 0, "wr_bytes": 0, "read_only": True}


def expect(actual, expected, label):
    if type(actual) is not type(expected) or actual != expected:
        raise ValueError(f"{label}: expected {expected!r}, got {actual!r}")
    return actual


def check_fields(record, fields, label):
    return {
        key: expect(record[key], expected, f"{label}.{key}")
        for key, expected in fields.items()
    }


def decode_report(raw, expected_sha256, label):
    digest = hashlib.sha256(raw).hexdigest()
    expect(digest, expected_sha256, f"{label} SHA-256")
    try:
        data = json.loads(raw)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{label}: invalid JSON") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{label}: expected a JSON object")
    return data, digest


def read_inputs():
    reports, hashes = {}, {}
    for name, expected in INPUT_SHA256.items():
        try:
            raw = (ROOT / name).read_bytes()
        except FileNotFoundError:
            if name == BACKUP:
                continue
            raise
        reports[name], hashes[name] = decode_report(raw, expected, name)
    return reports, hashes


def audit_qemu(reports):
    expected_root = reports[OFFLINE]["shngroot_v1"]["image_sha256"]
    apfs = reports[APFS]
    baseline = apfs["data_views"]["files"]
    expect(set(baseline), set(VOLUMES), "APFS view volume names")
    for name, count in (("OS", 8), ("SystemOS", 44)):
        expect(len(baseline[name]), count, f"{name} file count")
    files = baseline["OS"] | baseline["SystemOS"]
    expect(len(files), FILE_TOTALS["file_count"], "unique APFS view paths")
    expect(sum(f["bytes"] for f in files.values()), FILE_TOTALS["logical_bytes"], "APFS file byte sum")

    runs = {}
    for name in (APFS, DYLD, PAGES):
        run = reports[name]
        view = run["data_views"]
        check_fields(run, {
            "shngroot_sha256": expected_root,
            "view_manifest_sha256": apfs["view_manifest_sha256"],
            "native_launchd_pid1_verified": False,
            "device_booted": False,
        }, name)
        runs[name] = check_fields(run, {"native_read_failures": 0}, name)
        runs[name].update(check_fields(view, {
            **FILE_TOTALS, "filesystem": "sagitapfs", "unmounts": 2,
        }, name))
        expect(set(view["write_open_errno"]), set(WRITE_OPEN_ERRNO), f"{name} write-open volumes")
        runs[name]["write_open_errno"] = check_fields(view["write_open_errno"], WRITE_OPEN_ERRNO, name)
        expect(set(run["backend"]), set(VOLUMES), f"{name} backend volumes")
        runs[name]["backend"] = {
            volume: check_fields(stats, BACKEND_POLICY, f"{name}.{volume}")
            for volume, stats in run["backend"].items()
        }
        expect(set(view["files"]), set(baseline), f"{name} file volume names")
        for volume, inventory in view["files"].items():
            expect(set(inventory), set(baseline[volume]), f"{name}.{volume} inventory")
            for path, entry in inventory.items():
                expected = baseline[volume][path]
                location = f"{name}:{volume}:{path}"
                check_fields(entry, expected, location)
                if name != APFS:
                    expect(entry["mmap_sha256"], expected["sha256"], f"{location} mmap hash")

    page_stats = reports[PAGES]["data_views"]["code_pages"]
    expect(reports[DYLD]["data_views"]["code_pages"], page_stats, "dyld/code-pages evidence")
    pages = page_stats["files"]
    expect(set(pages), set(files) - {LAUNCHD_CACHE + ".sig"}, "code-page file inventory")
    check_fields(page_stats, {"hash": "SHA-256", "amfi_authorization_verified": False}, PAGES)
    check_fields({
        "directories": len(pages),
        "checked_pages": sum(page["checked_pages"] for page in pages.values()),
        "covered_bytes": sum(page["code_limit"] for page in pages.values()),
    }, CODE_TOTALS, "code-page sums")
    for name in (DYLD, PAGES):
        view = reports[name]["data_views"]
        runs[name].update(check_fields(view["mappings"], {
            "files": 52, "logical_bytes": 3_333_676_326, "paired_windows": 234,
            "protection": "PROT_READ", "flags": "MAP_PRIVATE", "pagein_errors": 0,
        }, f"{name} mappings"))
        runs[name].update(check_fields(view["code_pages"], CODE_TOTALS, f"{name} code pages"))
    return runs


def audit_cryptex(reports):
    offline = reports[OFFLINE]
    cryptex = check_fields(offline["cryptex_view"], {
        "os_link_target": OS_LINK,
        "systemos_probe": CACHE.lstrip("/"),
        "zzyb_extension_probe_in_systemos": False,
        "runtime_mount_verified": False,
    }, OFFLINE)
    expect(offline["ipsw"]["product_build_version"], "20H392", "offline restore build")
    windows = offline["shngroot_v1"]
    expect(windows["verified_readback"], True, "offline window readback")
    expect([entry["name"] for entry in windows["windows"]], list(VOLUMES), "offline window names")
    volumes = {}
    for entry in windows["windows"]:
        name = entry["name"]
        volumes[name] = check_fields({
            "capacity_bytes": entry["size"], "uuid": entry["volume_uuid"],
        }, VOLUMES[name], name)

    view = reports[APFS]["data_views"]
    cache = view["files"]["SystemOS"]
    expect(any(STALE_PROBE in name for name in cache), False, "stale probe in SystemOS inventory")
    expect(any(STALE_PROBE in name for name in reports[SERVICES]["selected_programs"]),
           False, "stale probe in selected launch services")
    backup = reports.get(BACKUP)
    if backup is not None:
        expect(backup["cryptex_view"], cryptex, "backup Cryptex view")
        expect(backup["build"], "20H392", "backup build")
        host_cache = backup["dyld_shared_cache"]
        check_fields(host_cache, offline["dyld"], "backup cache totals")
        host_files = {}
        for entry in host_cache["files"]:
            basename = PurePosixPath(entry["path"]).relative_to(host_cache["root"])
            path = f"{PurePosixPath(CACHE).parent}/{basename}"
            host_files[path] = {key: entry[key] for key in ("bytes", "sha256")}
        expect(len(host_files), len(host_cache["files"]), "unique backup cache paths")
        expect(host_files, cache, "host/QEMU SystemOS cache inventory")
        expect(backup["dependency_closure"], offline["dependency_closure"], "backup dyld closure")
    return {
        **cryptex,
        "stale_probe": {
            "name": STALE_PROBE,
            "systemos_probe_recorded_present": cryptex["zzyb_extension_probe_in_systemos"],
            "listed_in_qemu_systemos_inventory": False,
            "listed_in_selected_launch_services": False,
        },
        "volumes": volumes,
    }


def audit_closure(reports):
    offline, service, triage = (reports[name] for name in (OFFLINE, SERVICES, TRIAGE))
    view = reports[DYLD]["data_views"]
    files = view["files"]
    system_cache = files["SystemOS"]
    closure = view["dyld_closure"]
    index = check_fields(closure["cache_index"], {
        "files": len(system_cache), "images": offline["dyld"]["image_count"], "runtime_mappings": 51,
    }, "dyld cache index")
    cache_summary = check_fields(offline["dyld"], {
        "file_count": len(system_cache), "total_bytes": sum(f["bytes"] for f in system_cache.values()),
        "implementation_location": "Cryptex1,SystemOS",
    }, "offline dyld cache")
    symbols_path = CACHE + ".symbols"
    subcaches = set(system_cache) - {CACHE, symbols_path}
    matches = [re.fullmatch(re.escape(CACHE) + r"\.(\d{2})(?:\.(?:dylddata|dyldlinkedit))?", path)
               for path in subcaches]
    if None in matches:
        raise ValueError("unexpected dyld subcache filename")
    expect(sorted(int(match[1]) for match in matches), list(range(1, 43)), "dyld subcache ordinals")
    expect(offline["dependency_closure"]["unique_cached_images_visited"], 1102, "offline dyld roots")
    expect(offline["dependency_closure"]["missing_required"], [], "offline missing required images")
    stats = check_fields(closure, {
        "unique_images": 1102, "pread_count": 1157, "pread_bytes": 73_183_232, "missing_required": [],
    }, "QEMU dyld closure")
    roots = closure["roots"]
    expect(len(triage["stage1_core_binaries"]), 6, "triage stage-1 binary count")
    expect({entry["path"] for entry in triage["stage1_core_binaries"]}, set(roots), "dyld root paths")
    for entry in triage["stage1_core_binaries"]:
        path = entry["path"]
        binary = offline["executables"][entry["name"]]
        expect(files["OS"][path]["sha256"], binary["sha256"], f"{path} offline/QEMU file hash")
        expect(view["code_pages"]["files"][path]["cdhash"], binary["cdhash"], f"{path} code-page CDHash")
        expect(entry["cdhash"], binary["cdhash"], f"{path} triage CDHash")
        check_fields(roots[path], {
            "cache_images": binary["closure"]["cache_images"],
            "missing_weak": binary["closure"]["missing_weak"],
            "interpreter": binary["interpreter"],
        }, path)
        expect(binary["closure"]["missing_required"], entry["missing_required_libraries"],
               f"{path} missing required libraries")
    stats["launchd"] = check_fields(roots["/sbin/launchd"], {"cache_images": 36, "edges": 355}, "launchd")
    stats["cache_index"] = index
    stats["shared_cache"] = {
        **cache_summary, "subcache_count": len(subcaches),
        "symbols_file": {"path": symbols_path, **reports[APFS]["data_views"]["files"]["SystemOS"][symbols_path]},
    }

    launch_cache = offline["launchd_cache"]
    expect(files["OS"][LAUNCHD_CACHE]["sha256"], launch_cache["sha256"], "QEMU launchd cache digest")
    expect(files["OS"][LAUNCHD_CACHE + ".sig"]["sha256"], launch_cache["signature_sha256"],
           "QEMU launchd cache signature digest")
    check_fields(service, {
        "ipsw_sha256": offline["ipsw"]["sha256"],
        "launchd_cache_sha256": launch_cache["sha256"],
        "jobs": launch_cache["job_count"],
        "launchd_cache_signature_verified": True,
        "native_launchd_pid1_verified": False,
    }, SERVICES)
    check_fields(triage, {
        "build": "20H392", "full_audit_sha256": service["full_report_sha256"],
        "launchd_cache_sha256": service["launchd_cache_sha256"], "total_jobs": service["jobs"],
        "trust_cache_sha256": service["trust_cache_sha256"],
        "native_launchd_pid1_verified": False, "runtime_verified": False,
    }, TRIAGE)
    expect(service["status"]["runtime_verified"], False, "launch services runtime")
    if BACKUP in reports:
        check_fields(reports[BACKUP]["launchd_cache"], {
            "sha256": launch_cache["sha256"], "signature_sha256": launch_cache["signature_sha256"],
            "job_count": launch_cache["job_count"],
        }, BACKUP)
    return stats, {
        "launchd_cache_sha256": launch_cache["sha256"], "job_count": service["jobs"],
        "triage_full_audit_sha256": triage["full_audit_sha256"], "matched_stage1_binaries": len(roots),
    }


def check_lines(source, start, *expected):
    for line, statement in enumerate(expected, start):
        actual = source[line - 1].strip() if line <= len(source) else None
        expect(actual, statement, f"source line {line}")


def audit_source():
    view = (ROOT / VIEW_SOURCE).read_text(encoding="utf-8").splitlines()
    reader = (ROOT / READER_SOURCE).read_text(encoding="utf-8").splitlines()
    check_lines(view, 32, "constexpr uint32_t safetyFlags = MNT_RDONLY | MNT_NOEXEC | MNT_NODEV | MNT_NOSUID;")
    check_lines(view, 111,
                "if (!device || !data || (flags & safetyFlags) != safetyFlags || (flags & (MNT_ROOTFS | MNT_UPDATE)))",
                "return EROFS;")
    check_lines(view, 119,
                "if (VNOP_IOCTL(device, DKIOCGETBLOCKSIZE, reinterpret_cast<caddr_t>(&sector), FREAD, context) ||",
                "VNOP_IOCTL(device, DKIOCGETBLOCKCOUNT, reinterpret_cast<caddr_t>(&sectors), FREAD, context) ||",
                "VNOP_IOCTL(device, DKIOCISWRITABLE, reinterpret_cast<caddr_t>(&writable), FREAD, context) ||",
                "writable || sector != 512)", "return ENXIO;")
    os_bytes = VOLUMES["OS"]["capacity_bytes"]
    system_bytes = VOLUMES["SystemOS"]["capacity_bytes"]
    check_lines(view, 125, f"bool os = sectors == {os_bytes}ULL / 512;",
                f"if ((!os && sectors != {system_bytes}ULL / 512) || memcmp(uuid, os ? uuidOS : uuidSystemOS, 16))",
                "return EINVAL;")
    check_lines(view, 278, "return (args->a_mode & (FWRITE | O_TRUNC)) ? EROFS : 0;")
    check_lines(view, 432, "{&vnop_open_desc, reinterpret_cast<Operation>(entryOpen)},")
    check_lines(view, 426, "static int noWrite(void *) { return EROFS; }")
    check_lines(view, 444, *(f"{{&vnop_{op}_desc, noWrite}},"
                             for op in ("write", "create", "setattr", "remove", "rename")))
    check_lines(view, 234, "if (!allowed)", "return ENOENT;")
    check_lines(view, 434, "{&vnop_lookup_desc, reinterpret_cast<Operation>(lookupEntry)},")
    check_lines(view, 243,
                "bool valid = reader.findEntry(directory->info.id, name->cn_nameptr, name->cn_namelen, id) &&")
    check_lines(view, 248, "if (!valid) {", "IOFree(entry, sizeof(*entry));", "return EIO;")
    check_lines(reader, 450, "if (!length || !walk(q, root, 0, fext ? rootDigest : nullptr) || !q.found)",
                "return false;")
    check_lines(reader, 360, 'memcmp(data + 32, "APSB", 4) || memcmp(data + 240, uuid, 16))', "return false;")
    check_lines(view, 139, "if (!root || !volume->lock || !reader.open(os ? 17408 : 0, sectors * sector, uuid) ||",
                "!reader.inodeInfo(2, root->info) || (root->info.mode & S_IFMT) != S_IFDIR) {")
    check_lines(view, 143, "releaseVolume(volume);", "return EIO;")
    check_lines(view, 459, "fs.vfs_mount = mountView;")
    return {
        "source": VIEW_SOURCE,
        "reader_source": READER_SOURCE,
        "verification": "static source and host unit checks",
        "contracts": {
            name: {"condition_line": condition, "return_line": line, "errno": errno, "return_code": code}
            for name, condition, line, errno, code in (
                ("missing_device_or_args_unsafe_flags_rootfs_update", 111, 112, "EROFS", 30),
                ("writable_device_invalid_sector_size_or_ioctl_failure", 119, 123, "ENXIO", 6),
                ("capacity_or_requested_uuid_mismatch_including_swapped_request", 125, 127, "EINVAL", 22),
                ("write_open_or_truncate", 278, 278, "EROFS", 30),
                ("noWrite_vnop_stub", 426, 426, "EROFS", 30),
                ("lookup_path_missing_from_allowlist", 234, 235, "ENOENT", 2),
            )
        },
        "reader_failure_paths": {
            "on_disk_volume_uuid_mismatch": {"reader_return_line": 361, "reader_return_value": False,
                                             "view_return_line": 144, "errno": "EIO", "return_code": 5},
            "allowlisted_file_missing_on_disk": {"reader_return_line": 451, "reader_return_value": False,
                                                "view_return_line": 250, "errno": "EIO", "return_code": 5},
        },
    }


def canonical_json(report):
    return (json.dumps(report, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")


def generate_report(reports, hashes):
    qemu = audit_qemu(reports)
    cryptex = audit_cryptex(reports)
    dyld, launch = audit_closure(reports)
    offline_status = reports[OFFLINE]["status"]
    expect(offline_status["native_launchd_pid1_verified"], False, "offline native launchd")
    expect(offline_status["real_device_written"], False, "offline device write")
    if BACKUP in reports:
        expect(reports[BACKUP]["status"], offline_status, "backup runtime status")
    return {
        "build": "20H392",
        "scope": "M7b offline audit of pinned source and reports",
        "input_report_sha256": {name: digest for name, digest in hashes.items() if name != BACKUP},
        "optional_input_report": {
            "path": BACKUP,
            "pinned_sha256": hashes.get(BACKUP, INPUT_SHA256[BACKUP]),
            "verification": "digest and cross-report checks when available",
        },
        "cryptex_view": cryptex,
        "qemu_read_only_views": qemu,
        "dyld_closure": dyld,
        "launch_services": launch,
        "negative_contract": audit_source(),
        "cryptex_runtime_mount_verified": False,
        "negative_qemu_fault_injection_executed": False,
        "amfi_authorization_verified": False,
        "native_launchd_pid1_verified": False,
        "device_booted": False,
    }


class CryptexViewAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs, cls.hashes = read_inputs()
        cls.audit = generate_report(cls.inputs, cls.hashes)

    def test_canonical_report(self):
        self.assertEqual(OUTPUT.read_bytes(), canonical_json(self.audit))

    def test_input_sha256s(self):
        recorded = {
            **self.audit["input_report_sha256"],
            BACKUP: self.audit["optional_input_report"]["pinned_sha256"],
        }
        self.assertEqual(recorded, INPUT_SHA256)
        for name in self.inputs:
            with self.subTest(input=name):
                actual = hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
                self.assertEqual(actual, recorded[name])

    def test_optional_backup_absent(self):
        read_bytes = Path.read_bytes

        def read_without_backup(path):
            if path == Path(BACKUP):
                raise FileNotFoundError(path)
            return read_bytes(path)

        with patch.object(Path, "read_bytes", read_without_backup):
            inputs, hashes = read_inputs()
        self.assertNotIn(BACKUP, inputs)
        self.assertNotIn(BACKUP, hashes)
        self.assertEqual(canonical_json(generate_report(inputs, hashes)), canonical_json(self.audit))

    def test_cross_report_consistency(self):
        self.assertEqual(self.audit["cryptex_view"]["volumes"], VOLUMES)
        self.assertEqual(self.audit["cryptex_view"]["os_link_target"], OS_LINK)
        self.assertIs(self.audit["cryptex_view"]["stale_probe"]["systemos_probe_recorded_present"], False)
        for name in (APFS, DYLD, PAGES):
            with self.subTest(report=name):
                run = self.audit["qemu_read_only_views"][name]
                self.assertEqual((run["file_count"], run["logical_bytes"]), (52, 3_333_676_326))
                self.assertEqual((run["unmounts"], run["native_read_failures"]), (2, 0))
                self.assertEqual(run["write_open_errno"], {"OS": 30, "SystemOS": 30})
                self.assertEqual(run["backend"], {"OS": BACKEND_POLICY, "SystemOS": BACKEND_POLICY})
                if name != APFS:
                    self.assertEqual((run["paired_windows"], run["checked_pages"], run["covered_bytes"]),
                                     (234, 203_798, 3_326_498_024))
        closure = self.audit["dyld_closure"]
        self.assertEqual(closure["launchd"], {"cache_images": 36, "edges": 355})
        self.assertEqual((closure["unique_images"], closure["pread_count"], closure["pread_bytes"]),
                         (1102, 1157, 73_183_232))
        self.assertEqual(closure["cache_index"]["runtime_mappings"], 51)
        self.assertEqual(closure["shared_cache"]["subcache_count"], 42)
        self.assertEqual(closure["shared_cache"]["symbols_file"]["path"], CACHE + ".symbols")
        self.assertEqual(self.audit["launch_services"]["job_count"], 532)

    def test_negative_source_contracts(self):
        contracts = audit_source()["contracts"]
        actual = {(rule["condition_line"], rule["return_line"], rule["errno"], rule["return_code"])
                  for rule in contracts.values()}
        self.assertEqual(len(contracts), 6)
        self.assertEqual(actual, {
            (111, 112, "EROFS", 30), (119, 123, "ENXIO", 6), (125, 127, "EINVAL", 22),
            (278, 278, "EROFS", 30), (426, 426, "EROFS", 30), (234, 235, "ENOENT", 2),
        })
        self.assertEqual(self.audit["negative_contract"]["contracts"], contracts)

    def test_runtime_gaps(self):
        for key in ("cryptex_runtime_mount_verified", "negative_qemu_fault_injection_executed",
                    "amfi_authorization_verified", "native_launchd_pid1_verified", "device_booted"):
            with self.subTest(flag=key):
                self.assertIs(self.audit[key], False)

    def test_tampered_and_corrupt_json_rejected(self):
        changed = copy.deepcopy(self.inputs[APFS])
        changed["data_views"]["files"]["SystemOS"][CACHE]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            decode_report(canonical_json(changed), INPUT_SHA256[APFS], APFS)
        with self.assertRaisesRegex(ValueError, "SystemOS"):
            audit_qemu({**self.inputs, APFS: changed})
        corrupt = b'{"data_views":'
        with self.assertRaisesRegex(ValueError, "invalid JSON"):
            decode_report(corrupt, hashlib.sha256(corrupt).hexdigest(), "corrupt fixture")


if __name__ == "__main__":
    if sys.argv[1:] == ["--write-report"]:
        OUTPUT.write_bytes(canonical_json(generate_report(*read_inputs())))
    else:
        unittest.main()
