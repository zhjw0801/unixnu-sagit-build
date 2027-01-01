#!/usr/bin/env python3
"""Verify M7d triage against the pinned audit and original offline inputs."""

from collections import Counter
import hashlib
import json
from pathlib import Path
import plistlib
import runpy
import unittest


TRIAGE = runpy.run_path(str(Path(__file__).with_name("triage-20h392-m7d-services.py")))
INVALID_PATH = "/System/Library/CryptoTokenKit/usbsmartcardreaderd.slotd/usbsmartcardreaderd"
SPRINGBOARD = "/System/Library/CoreServices/SpringBoard.app/SpringBoard"
FUSION_LIBRARY = "/System/Library/PrivateFrameworks/FusionPluginKit.framework/FusionPluginKit"


class ServiceTriageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads(TRIAGE["OUTPUT"].read_bytes())
        cls.full = json.loads(TRIAGE["FULL_REPORT"].read_bytes())
        cls.inventory = cls.full["launch_services"]
        cls.baseline = json.loads(TRIAGE["SUMMARY"].read_bytes())
        root = TRIAGE["mounted_os"]()
        cls.cached = plistlib.loads(
            (root / "System/Library/xpc/launchd.plist").read_bytes())["LaunchDaemons"]

    def test_pinned_sources_and_inventory_counts(self):
        report = self.report
        self.assertEqual(hashlib.sha256(TRIAGE["FULL_REPORT"].read_bytes()).hexdigest(),
                         self.baseline["full_report_sha256"])
        self.assertEqual(report["full_audit_sha256"], self.baseline["full_report_sha256"])
        self.assertEqual(report["host_macos"], "27.2.1")
        self.assertEqual(
            tuple(report[key] for key in ("total_jobs", "unique_program_paths", "programs_present",
                                          "ordinary_arm64_cdhash_members")),
            (532, 524, 520, 520),
        )
        with self.assertRaisesRegex(TRIAGE["AUDIT"]["ClosureError"], "SHA-256 mismatch"):
            TRIAGE["checked_bytes"](TRIAGE["FULL_REPORT"], "0" * 64)

    def test_codesign_rows_preserve_every_path_and_raw_diagnostic(self):
        rows = self.report["codesign_failures"]
        self.assertEqual(len(rows), 39)
        self.assertEqual({row["path"]: row["codesign_detail"] for row in rows}, {
            entry["key"]: entry["detail"] for entry in self.inventory["failures"]["codesign_failures"]
        })
        self.assertEqual(Counter(row["reason"] for row in rows), {
            "resource envelope is obsolete (custom omit rules)": 38,
            "invalid Info.plist (plist or signature have been modified)\nIn architecture: arm64": 1,
        })
        self.assertEqual([row["path"] for row in rows if "invalid Info.plist" in row["reason"]],
                         [INVALID_PATH])
        self.assertEqual([row["path"] for row in rows if row["stage1_critical"]], [SPRINGBOARD])
        self.assertEqual(Counter(row["volume"] for row in rows), {"OS": 38, "App": 1})

    def test_all_ordinary_arm64_cdhashes_match_original_modules(self):
        # Read the three original IM4P restore members independently of the
        # generator's bundle parser.
        extract = runpy.run_path(str(Path(__file__).with_name("extract-20h392-ipsw-closure.py")))
        members = []
        for name, im4p_type, expected_count in (("StaticTrustCache.bin", "trst", 2754),
                                                ("Cryptex1,SystemTrustCache.bin", "trcs", 61),
                                                ("Cryptex1,AppTrustCache.bin", "trca", 30)):
            count, module = extract["trust_module"](
                (TRIAGE["SOURCE"] / name).read_bytes(), name, im4p_type)
            self.assertEqual(count, expected_count)
            members.append({module[offset:offset + 20].hex() for offset in range(24, len(module), 24)})
        programs = self.inventory["programs"]
        present = [program for program in programs.values() if program["exists"]]
        self.assertEqual(len(present), 520)
        for program in present:
            with self.subTest(path=program["path"]):
                self.assertEqual(program["arch"], "arm64")
                self.assertIn(program["cdhash"], members[program["trust_module"]])
        for row in self.report["codesign_failures"]:
            with self.subTest(path=row["path"]):
                program = programs[row["path"]]
                self.assertEqual(row["trust_module"], program["trust_module"])
                self.assertEqual(row["cdhash"], program["cdhash"])
                self.assertIs(row["arm64_cdhash_match"], True)

    def test_codesign_job_labels_and_flags_match_the_signed_cache(self):
        for row in self.report["codesign_failures"]:
            with self.subTest(path=row["path"]):
                refs = self.inventory["programs"][row["path"]]["referenced_by"]
                self.assertEqual([job["plist"] for job in row["jobs"]], sorted(refs))
                for job in row["jobs"]:
                    cached = self.cached[job["plist"]]
                    self.assertEqual(job["label"], cached["Label"])
                    self.assertEqual(job["run_at_load"], cached.get("RunAtLoad"))
                    self.assertEqual(job["keep_alive"], cached.get("KeepAlive"))
                    self.assertEqual(job["disabled"], cached.get("Disabled"))
        jobs = {row["path"]: row["jobs"][0] for row in self.report["codesign_failures"]}
        self.assertIs(jobs[SPRINGBOARD]["keep_alive"], True)
        mode = "/System/Library/PrivateFrameworks/AutomationMode.framework/AutomationModeUI.app/AutomationModeUI"
        self.assertEqual(jobs[mode]["keep_alive"], {
            "PathState": {"/var/db/com.apple.dt.automationmode/automation-enabled": True}
        })

    def test_missing_programs_preserve_flags_and_classification(self):
        expected = {
            "/Developer/usr/local/libexec/NFQRCoded": "factory",
            "/usr/sbin/dietapplecamerad": "variant_gated_camera_isp",
            "/usr/sbin/dietappleh13camerad": "unsupported_camera_isp",
            "/usr/sbin/sntpd": "disabled",
        }
        self.assertEqual(len(self.report["missing_programs"]), 4)
        self.assertEqual({row["path"]: row["classification"] for row in self.report["missing_programs"]},
                         expected)
        for row in self.report["missing_programs"]:
            with self.subTest(path=row["path"]):
                self.assertIs(row["stage1_critical"], False)
                job, = row["jobs"]
                baseline = self.baseline["missing_programs"][row["path"]]
                self.assertEqual({key: job[key] for key in baseline}, baseline)
                self.assertEqual(job["iokit_matching"], self.cached[job["plist"]]
                                 .get("LaunchEvents", {}).get("com.apple.iokit.matching"))

    def test_fusiond_dependency_and_job_flags(self):
        row, = self.report["missing_required_libraries"]
        self.assertEqual(row["path"], "/usr/libexec/fusiond")
        self.assertEqual(row["required_library"], FUSION_LIBRARY)
        self.assertIs(row["direct_import"], True)
        self.assertIs(row["stage1_critical"], False)
        job, = row["jobs"]
        self.assertEqual(job["plist"], "/System/Library/LaunchDaemons/com.apple.fusiond.plist")
        self.assertEqual(job["label"], "com.apple.fusiond")
        self.assertEqual(job["mach_services"], {"com.apple.fusiond": True})
        for flag in ("disabled", "run_at_load", "keep_alive"):
            self.assertIsNone(job[flag])

    def test_plist_differences_are_original_bundle_metadata(self):
        rows = self.report["plist_differences"]
        self.assertEqual(len(rows), 3)
        self.assertEqual({row["plist"]: row["differing_keys"] for row in rows},
                         self.baseline["different_plist_fields"])
        original_values = {"CFBundleDevelopmentRegion": "English",
                           "CFBundleInfoDictionaryVersion": "6.0", "CFBundleDisplayName": "Remote"}
        for row in rows:
            with self.subTest(plist=row["plist"]):
                self.assertIs(row["affects_launchd_job_semantics"], False)
                self.assertEqual(set(row["differences"]), set(row["differing_keys"]))
                for key, values in row["differences"].items():
                    self.assertEqual(values, {
                        "original_present": True, "original_value": original_values[key],
                        "cached_present": False, "cached_value": None,
                    })

    def test_summary_keeps_static_and_runtime_results_distinct(self):
        report = self.report
        self.assertEqual(report["stage1_critical_blockers"], [])
        self.assertEqual({row["name"] for row in report["stage1_core_binaries"]},
                         {"SpringBoard", "backboardd", "runningboardd", "launchd", "dyld",
                          "launchd_cache_loader"})
        for row in report["stage1_core_binaries"]:
            self.assertIs(row["exists"], True)
            self.assertIs(row["arm64_cdhash_match"], True)
            self.assertEqual(row["missing_required_libraries"], [])
            self.assertEqual(row["codesign_exit"], 1 if row["path"] == SPRINGBOARD else 0)
        summary = report["non_blocking_or_host_codesign_artifacts"]
        self.assertEqual(summary["count"], 47)
        self.assertEqual(summary["host_codesign_failures"], self.baseline["macos_codesign_failures"])
        self.assertEqual(summary["missing_non_stage1_programs"], 4)
        self.assertEqual(summary["missing_non_stage1_required_libraries"], 1)
        self.assertEqual(summary["cfbundle_metadata_only_plist_differences"], 3)
        self.assertIs(report["runtime_verified"], False)
        self.assertIs(report["native_launchd_pid1_verified"], False)


if __name__ == "__main__":
    unittest.main()
