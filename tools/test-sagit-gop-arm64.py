#!/usr/bin/env python3
"""Lightweight checks for the Sagit GOP build and its generated closure report."""

import json
from pathlib import Path
import runpy
import unittest
from contextlib import redirect_stderr
from io import StringIO


BUILD = runpy.run_path(str(Path(__file__).with_name("build-sagit-gop-framebuffer.py")))


class GopClosureTests(unittest.TestCase):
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
