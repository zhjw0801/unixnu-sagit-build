#!/usr/bin/env python3
"""Verify the offline evidence for the Mi 6 RAM-only bring-up ladder."""

import hashlib
import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "reports/m7f-real-device-readiness-20270101.json"
CANDIDATE_REPORT = ROOT / "reports/m7f-offline-candidates-20270101.json"
MOUNT = Path("/Volumes/BACKUP_A")
BACKUP_DIR = MOUNT / "mi6-backup/20270101"
BUILD_DIR = MOUNT / "sagit-20h392"
DEVICE_SERIAL = "415f884"
BOOT_BACKUP = "sde40-boot.img"
BOOT_BASELINE = "42a0710aa6108a75ac5828323067c0d64852d76b8b5d1c95473eec942b279ae0"
BACKUPS = {
    "sda-gpt-backup.img": (65536, "43563ec1b7df747b89f545ad69e2dcdc76828df4f2ad72c223ce0b21ca9494ef"),
    "sda-gpt-primary.img": (65536, "15379a1ebc06f1115b977bdc71c561c5d10b9be6a7318281e4a6df46137caf15"),
    "sda14-persist.img": (67108864, "b9f9450e540471466427304251a3b69d6c301ebe8aaabd3775cd37ad22515539"),
    "sda15-recovery.img": (67108864, "76eb9e2fc2ad653015418f9f096716341d4d1550efffb8ecc8a6f0bb11707f7f"),
    "sda9-misc.img": (4194304, "3edfd5ae8e89ecf3ca41ff3749bc43a7a62dafe7870906240e6bbf3f659664c5"),
    BOOT_BACKUP: (67108864, BOOT_BASELINE),
}
CANDIDATES = {
    "c1-960m": (1, False, "0x3c000000", "c7ab99daef438ce1b4659909dbf2e3896cad99bae239950f3d4690c1dcd62d9a"),
    "smp4-896m-hardened": (4, True, "0x38000000", "66ae56f3cecc6e8412e67c30057e60eb6124d9b843263851cf091e6f06cb24eb"),
    "smp8-896m-hardened": (8, True, "0x38000000", "12eac1994368c5e3308bd924b011d0c6571be02ffc13766ee0e4367a4d54cc4a"),
}
CANDIDATE_BYTES = 15073280
MILESTONES = {
    "wave2_static": ("m7f-smp8-wave2-merge-20270101.json", "m7f-smp8-wave2-static"),
    "wave3_static": ("m7f-smp8-wave3-convergence-20270101.json", "m7f-smp8-wave3-static"),
    "wave3_qemu": (
        "m7f-wave3-qemu-runtime-20270101.json",
        "offline-closure-20H392/qemu-wave3-display-20H392",
    ),
}


def canonical_json(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")


def read_json(path):
    return json.loads(path.read_bytes())


def candidate_path(label):
    return BUILD_DIR / f"m7f-{label}-build" / f"boot-sagit-m7f-{label}.pad64k.img"


class ReadinessReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = REPORT.read_bytes()
        cls.report = json.loads(cls.raw)

    def test_canonical_json(self):
        self.assertEqual(self.raw, canonical_json(self.report))

    def test_offline_readiness_flags(self):
        self.assertEqual(set(self.report), {
            "adb_fastboot_executed", "backup_manifest_path", "backups", "candidates", "device_serial",
            "milestones", "partition_writes_authorized", "ready_for_ram_only_ladder", "return_checklist", "status",
        })
        self.assertEqual(self.report["status"], "offline-ready-awaiting-device-415f884")
        self.assertEqual(self.report["device_serial"], DEVICE_SERIAL)
        self.assertIs(self.report["adb_fastboot_executed"], False)
        self.assertIs(self.report["ready_for_ram_only_ladder"], True)
        self.assertIs(self.report["partition_writes_authorized"], False)

    def test_backup_summary(self):
        self.assertEqual(self.report["backup_manifest_path"], str(BACKUP_DIR / "backup-manifest.json"))
        expected = []
        for name, (size, digest) in sorted(BACKUPS.items()):
            entry = {"name": name, "bytes": size, "sha256": digest}
            if name == BOOT_BACKUP:
                entry["matches_baseline"] = True
            expected.append(entry)
        self.assertEqual(canonical_json(self.report["backups"]), canonical_json(expected))

    def test_candidate_ladder_matches_staged_report(self):
        staged = read_json(CANDIDATE_REPORT)
        self.assertEqual(staged["mode"], "offline_staged_ram_only")
        self.assertEqual([item["label"] for item in staged["candidates"]], list(CANDIDATES))
        self.assertEqual([item["label"] for item in self.report["candidates"]], list(CANDIDATES))
        for candidate, original in zip(self.report["candidates"], staged["candidates"]):
            label = candidate["label"]
            with self.subTest(candidate=label):
                cpus, gic, memory, digest = CANDIDATES[label]
                expected = {
                    "label": label,
                    "image_path": str(candidate_path(label)),
                    "image_bytes": CANDIDATE_BYTES,
                    "image_sha256": digest,
                    "smp_cpus": cpus,
                    "armcpu_gic": gic,
                    "owned_memory_size": memory,
                    "verify_image_passed": True,
                    "device_tested": False,
                }
                self.assertEqual(canonical_json(candidate), canonical_json(expected))
                self.assertEqual(canonical_json({key: original[key] for key in expected}), canonical_json(expected))

    def test_static_and_qemu_milestone_links(self):
        self.assertEqual(set(self.report["milestones"]), set(MILESTONES))
        for name, (filename, directory) in MILESTONES.items():
            with self.subTest(milestone=name):
                relative_path = f"reports/{filename}"
                raw = (ROOT / relative_path).read_bytes()
                source = json.loads(raw)
                self.assertEqual(self.report["milestones"][name], {
                    "artifact_dir": str(BUILD_DIR / directory),
                    "report_path": relative_path,
                    "report_sha256": hashlib.sha256(raw).hexdigest(),
                    "status": source["status"],
                })
                if name == "wave3_qemu":
                    self.assertIs(source["qemu_tcg_tested"], True)
                    self.assertIs(source["device_booted"], False)
                else:
                    self.assertIs(source["bootable"], False)
                    self.assertIs(source["device_tested"], False)

    def test_ordered_return_checklist(self):
        expected = [
            {"step": "hard-reboot", "hold_button": "Power", "hold_seconds": [10, 15]},
            {
                "step": "collect-and-check-baseline",
                "actions": [
                    {"collect": "console-ramoops-0"},
                    {"verify_partition": "sde40", "baseline_sha256": BOOT_BASELINE},
                ],
            },
            {
                "step": "check-battery-and-temperature",
                "battery_min_percent_inclusive": 20,
                "temperature_max_celsius_exclusive": 45,
            },
        ]
        for label in CANDIDATES:
            expected.append({
                "step": "ram-only-boot",
                "candidate": label,
                "command": ["fastboot", "-s", DEVICE_SERIAL, "boot", str(candidate_path(label))],
                "verify_sde40_baseline": ["before", "after"],
            })
        expected.append({
            "step": "authorize-resize",
            "issue": 17,
            "milestone": "M7g",
            "explicit_authorization_required": True,
        })
        # Exact commands and step keys reject extra steps, flash, and dd.
        self.assertEqual(canonical_json(self.report["return_checklist"]), canonical_json(expected))


@unittest.skipUnless(MOUNT.is_dir(), f"staged artifacts unavailable at {MOUNT}")
class MountedArtifactTests(unittest.TestCase):
    def assert_file_matches(self, path, digest, size=None):
        if size is not None:
            self.assertEqual(path.stat().st_size, size, str(path))
        with path.open("rb") as stream:
            actual = hashlib.file_digest(stream, "sha256").hexdigest()
        self.assertEqual(actual, digest, str(path))

    def test_all_six_backups_match_manifest_and_boot_baseline(self):
        manifest = read_json(BACKUP_DIR / "backup-manifest.json")
        self.assertEqual(manifest["device"], DEVICE_SERIAL)
        self.assertIs(manifest["read_only"], True)
        self.assertIs(manifest["sde40_matches_baseline"], True)
        self.assertEqual(set(manifest["files"]), set(BACKUPS))
        for name, (size, digest) in BACKUPS.items():
            with self.subTest(backup=name):
                entry = manifest["files"][name]
                self.assertEqual(entry, {"bytes": size, "sha256": digest})
                self.assert_file_matches(BACKUP_DIR / name, entry["sha256"], entry["bytes"])

    def test_all_three_candidate_images_and_verification_logs(self):
        for candidate in read_json(CANDIDATE_REPORT)["candidates"]:
            label = candidate["label"]
            with self.subTest(candidate=label):
                image = candidate_path(label)
                self.assertEqual(candidate["image_path"], str(image))
                self.assertIs(candidate["verify_image_passed"], True)
                self.assertIs(candidate["device_tested"], False)
                self.assert_file_matches(image, candidate["image_sha256"], candidate["image_bytes"])
                manifest = read_json(image.with_name("manifest.json"))
                for key in ("smp_cpus", "armcpu_gic", "owned_memory_size"):
                    self.assertEqual(canonical_json(manifest[key]), canonical_json(candidate[key]), key)
                lines = image.with_name("verify-image.txt").read_text(encoding="utf-8").splitlines()
                self.assertEqual(lines[-1:], ["Image verification: PASS"])
                self.assertIn(f"Image: {image}", lines)
                self.assertIn(f'total_size: {candidate["image_bytes"]}', lines)
                self.assertIn(f'sha256: "{candidate["image_sha256"]}"', lines)

    def assert_milestone_artifacts(self, name, artifacts):
        filename, directory = MILESTONES[name]
        source = read_json(ROOT / "reports" / filename)
        for relative_path, digest_key, size_key in artifacts:
            with self.subTest(artifact=relative_path):
                self.assert_file_matches(
                    BUILD_DIR / directory / relative_path,
                    source[digest_key],
                    source[size_key] if size_key else None,
                )

    def test_wave2_static_artifacts(self):
        self.assert_milestone_artifacts("wave2_static", (
            ("kernel.macho", "candidate_sha256", "kernel_macho_bytes"),
            ("kernel.native", "native_sha256", "native_bytes"),
            ("kernel.stripped.macho", "kernel_stripped_sha256", "kernel_stripped_bytes"),
            ("kernel.json", "plan_sha256", None),
            ("glue/original-bindings.S", "storage_glue_original_bindings_sha256", None),
        ))

    def test_wave3_static_artifacts(self):
        self.assert_milestone_artifacts("wave3_static", (
            ("kernel.macho", "kernel_macho_sha256", "kernel_macho_bytes"),
            ("kernel.stripped.macho", "kernel_stripped_sha256", "kernel_stripped_bytes"),
            ("kernel.json", "plan_sha256", None),
            ("payload.img", "payload_raw_sha256", "payload_raw_bytes"),
            ("payload.img.lzma", "payload_lzma_sha256", "payload_lzma_bytes"),
            ("boot-sagit-m7f-smp8-wave3-transport-test.pad64k.img", "transport_image_sha256", "transport_image_bytes"),
            ("final-glue/original-bindings.S", "storage_glue_original_bindings_sha256", None),
        ))
        directory = BUILD_DIR / MILESTONES["wave3_static"][1]
        lines = (directory / "verify-image.txt").read_text(encoding="utf-8").splitlines()
        self.assertEqual(lines[-1:], ["Image verification: PASS"])

    def test_wave3_qemu_artifacts(self):
        self.assert_milestone_artifacts("wave3_qemu", (
            ("qemu-report.json", "qemu_report_sha256", None),
            ("wave2/kernel.macho", "candidate_sha256", None),
            ("wave2/kernel.stripped.macho", "kernel_stripped_sha256", None),
            ("wave2/kernel.json", "plan_sha256", None),
            ("wave2/kernel-link.map", "map_sha256", None),
        ))


if __name__ == "__main__":
    unittest.main()
