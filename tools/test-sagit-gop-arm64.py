#!/usr/bin/env python3
"""Lightweight checks for the Sagit GOP build and its generated closure report."""

import json
from pathlib import Path
import runpy
import unittest
from contextlib import redirect_stderr
from io import StringIO
from unittest.mock import Mock


BUILD = runpy.run_path(str(Path(__file__).with_name("build-sagit-gop-framebuffer.py")))
EXTRACT = runpy.run_path(str(Path(__file__).with_name("extract-20h392-legacy-display-abi.py")))


class GopClosureTests(unittest.TestCase):
    def test_20h392_abi_rejects_mismatched_digest_before_parsing(self):
        wrong_image = Mock()
        wrong_image.read_bytes.return_value = b"unrecognized kernelcache"
        missing_source = Mock()
        with self.assertRaisesRegex(ValueError, "kernelcache SHA-256 mismatch"):
            EXTRACT["extract"](wrong_image, missing_source)
        missing_source.read_bytes.assert_not_called()

    def test_20h392_abi_report_records_real_classes_and_blocker(self):
        report = json.loads(EXTRACT["REPORT"].read_bytes())
        self.assertEqual(report["kernelcache"]["sha256"], EXTRACT["PINNED_SHA256"])
        self.assertEqual(report["bundle"]["lc_symtab"],
                         {"command_count": 1, "symbol_count": 0, "status": "stripped"})
        inventory = report["registration_inventory"]
        self.assertEqual((inventory["module_initializer_count"], inventory["class_count"]), (10, 12))
        classes = {item["name"]: item for item in report["classes"]}
        self.assertEqual(len(classes), inventory["class_count"])
        expected = {
            "IOMobileFramebuffer": ("IOService", 144, 252, "0xfffffff006ded7f0"),
            "IOMobileFramebufferService": ("IOMobileFramebuffer", 144, 252, "0xfffffff006dee080"),
            "IOMobileFramebufferLegacy": ("IOMobileFramebufferService", 5728, 338, "0xfffffff006defce0"),
            "IOMobileFramebufferUserClient": ("IOUserClient", 1184, 187, "0xfffffff006dec868"),
        }
        for name, fields in expected.items():
            item = classes[name]
            self.assertEqual(tuple(item[key] for key in ("superclass", "sizeof", "vtable_slot_count", "vptr")),
                             fields)
            self.assertEqual(int(item["vtable_end_exclusive"], 16) - int(item["vptr"], 16), 8 * fields[2])
        scheduler = classes["UPAsynchronousScheduler"]
        self.assertEqual(scheduler["vtable_slot_count"], 17)
        self.assertEqual(scheduler["secondary_vtable"]["vtable_slot_count"], 1)
        for name in ("IOMobileFramebufferAP", "AppleCLCD2"):
            self.assertFalse(report["class_name_checks"][name]["registered_by_bundle"])
        self.assertEqual(report["status"], "archive_blocked")
        self.assertFalse(report["static_abi_qualified"])
        self.assertIsNone(report["generated_header"])
        self.assertIn("zero symbols", report["exact_blocker"])
        self.assertIn("NATIVE_LEGACY_LEAVES", report["source_contract"]["configuration_macros"])

    @unittest.skipUnless(EXTRACT["STOCK"].is_file() and (EXTRACT["ROOT"] / EXTRACT["SOURCE"]).is_file(),
                         "local pinned kernelcache and driver source are required for replay")
    def test_20h392_abi_replays_the_pinned_inputs(self):
        replay = EXTRACT["extract"](EXTRACT["STOCK"])
        self.assertEqual(BUILD["report_bytes"](replay), EXTRACT["REPORT"].read_bytes())

    def test_parameter_validation(self):
        parse = BUILD["parse_args"]
        cases = (
            ["--out", str(BUILD["TREE"])],
            ["--out", str(BUILD["SOURCE"])],
            ["--out", str(BUILD["BUILD_ROOT"] / ".." / "outside")],
            ["--out", str(BUILD["BUILD_ROOT"] / "validation"), "--report", "/tmp/closure.json"],
            ["--out", str(BUILD["BUILD_ROOT"] / "validation"), "--tree", "/no-such-gop-tree"],
            ["--out", str(BUILD["BUILD_ROOT"] / "validation"), "--legacy-abi-dir", "/no-such-gop-abi"],
        )
        for argv in cases:
            with self.subTest(argv=argv), redirect_stderr(StringIO()), self.assertRaises(SystemExit) as error:
                parse(argv)
            self.assertEqual(error.exception.code, 2)

    def test_transitive_closure_uses_image_presence(self):
        roots = BUILD["DISPLAY_BUNDLES"]
        stock = {
            roots[0]: {"version": "1", "executable_size": 42, "libraries": {}},
            roots[1]: {"version": "2", "executable_size": 42, "libraries": {"IOAV": "1", "have": "1"}},
            "IOAV": {"version": "3", "executable_size": 42, "libraries": {"missing": "1"}},
        }
        current = {roots[0]: stock[roots[0]], "have": {"version": "1", "executable_size": 42}}
        result = BUILD["closure"](stock, current)
        self.assertEqual(result["bundles"][roots[0]]["category"], "provided_by_wave2_prelink")
        self.assertEqual(result["bundles"]["IOAV"]["category"], "wave3_prelink_required")
        self.assertEqual(result["bundles"]["missing"]["category"], "source_adaptation_or_provider_verification")
        self.assertEqual(result["dependencies_already_in_wave2"], {"have": "1"})

    def test_link_map_matches_live_exact_symbols(self):
        class MapFixture:
            def read_text(self, *, errors):
                return (
                    "# Object files:\n[  1] display.o\n# Symbols:\n"
                    "0x1 0x8 [  1] _real_export\n"
                    "0x2 0x8 [  1] literal string: _mention_only\n"
                    "# Dead Stripped Symbols:\n0x3 0x8 [  1] _dead_export\n"
                )

        names = {"_real_export", "_mention_only", "_dead_export", "_real"}
        self.assertEqual(BUILD["live_link_symbols"](MapFixture(), names), {"_real_export": ["display.o"]})

    def test_report_schema_and_deterministic_encoding(self):
        raw = BUILD["REPORT"].read_bytes()
        report = json.loads(raw)
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["build"]["target"], "arm64-apple-ios16.0")
        self.assertEqual(set(report["build"]["translation_units"]), set(BUILD["UNITS"]))
        self.assertTrue(set(BUILD["DISPLAY_BUNDLES"]) <= set(report["closure"]["wave3"]["bundles"]))
        self.assertEqual(report["inputs"]["stock_kernelcache"]["section"], "__PRELINK_INFO.__info")
        self.assertEqual(raw, BUILD["report_bytes"](report))
        self.assertEqual(raw, BUILD["report_bytes"](dict(reversed(list(report.items())))))
        self.assertNotIn("timestamp", report)

        objects = []
        for unit in report["build"]["translation_units"].values():
            self.assertRegex(unit["source_sha256"], r"^[0-9a-f]{64}$")
            self.assertIn("-target", unit["compile"]["argv"])
            obj = unit["object"]
            if unit["compile"]["exit_code"] != 0:
                self.assertIsNone(obj)
                self.assertTrue(unit["compile"]["stderr"])
            else:
                self.assertRegex(obj["sha256"], r"^[0-9a-f]{64}$")
                self.assertEqual(obj["macho"]["minos"], "16.0")
                self.assertEqual(obj["defined_external_count"], len(obj["nm_defined_external"]))
                self.assertEqual(obj["undefined_count"], len(obj["nm_undefined"]))
                for key in ("nm_defined_external", "nm_undefined"):
                    self.assertEqual(obj[key], sorted(set(obj[key])))
                objects.append(obj)
        self.assertEqual(set(report["closure"]["object_imports"]),
                         {name for obj in objects for name in obj["nm_undefined"]})
        self.assertEqual(report["closure"]["imports_complete"], len(objects) == len(BUILD["UNITS"]))
        archive = report["build"]["archive"]
        if archive is None:
            self.assertEqual(report["status"], "archive_blocked")
        else:
            self.assertEqual(report["status"], "archive_built")
            self.assertRegex(archive["sha256"], r"^[0-9a-f]{64}$")
            self.assertEqual(set(archive["members"]), {obj["name"] for obj in objects})


if __name__ == "__main__":
    unittest.main()
