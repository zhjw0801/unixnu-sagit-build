#!/usr/bin/env python3
"""Lightweight checks for the Sagit GOP build and its generated closure report."""

from collections import Counter
import hashlib
import json
from pathlib import Path
import runpy
import struct
import unittest
from contextlib import redirect_stderr
from io import StringIO
from unittest.mock import Mock


BUILD = runpy.run_path(str(Path(__file__).with_name("build-sagit-gop-framebuffer.py")))
EXTRACT = runpy.run_path(str(Path(__file__).with_name("extract-20h392-legacy-display-abi.py")))
SLOT_MAP = runpy.run_path(str(Path(__file__).with_name("map-20h392-legacy-vtable-slots.py")))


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


class LegacyVtableMapTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = SLOT_MAP["REPORT"].read_bytes()
        cls.report = json.loads(cls.raw)
        cls.abi_raw = EXTRACT["REPORT"].read_bytes()
        cls.abi = json.loads(cls.abi_raw)

    def test_hashes_and_canonical_encoding(self):
        self.assertEqual(self.report["kernelcache"]["sha256"],
                         "ae36144edbd1aebce562b662ed0c19053c95026d0950eeab5c9e695fe72e2f71")
        self.assertEqual(self.report["kernelcache"], self.abi["kernelcache"])
        self.assertEqual(self.report["abi_report"]["sha256"], hashlib.sha256(self.abi_raw).hexdigest())
        self.assertEqual(self.raw, SLOT_MAP["report_bytes"](self.report))
        self.assertEqual(self.raw, SLOT_MAP["report_bytes"](dict(reversed(list(self.report.items())))))
        self.assertFalse(self.report["static_abi_qualified"])
        self.assertEqual(self.report["status"], "archive_blocked")
        compatibility = self.report["compatibility"]
        self.assertEqual((compatibility["reference_sizeof"], compatibility["reference_slots"],
                          compatibility["stock_sizeof"], compatibility["stock_slots"]), (6304, 358, 5728, 338))

    def test_rejects_bad_input_before_parsing_or_reading_source(self):
        wrong = Mock()
        wrong.read_bytes.return_value = b"wrong image"
        abi, source = Mock(), Mock()
        with self.assertRaisesRegex(ValueError, "kernelcache SHA-256 mismatch"):
            SLOT_MAP["generate"](wrong, abi_path=abi, source=source)
        abi.read_bytes.assert_not_called()
        source.read_bytes.assert_not_called()
        self.assertEqual(SLOT_MAP["ABI_SHA256"], "38a6fa556aea6fc5c8cba179097c8477e17ffb832b8b6decd8b71242e96f9156")

    @unittest.skipUnless(EXTRACT["STOCK"].is_file(), "local pinned kernelcache required")
    def test_rejects_wrong_abi_and_wrong_source(self):
        wrong = Mock()
        wrong.read_bytes.return_value = b"{}"
        source = Mock()
        with self.assertRaisesRegex(ValueError, "ABI report SHA-256 mismatch"):
            SLOT_MAP["generate"](EXTRACT["STOCK"], abi_path=wrong, source=source)
        source.read_bytes.assert_not_called()
        with self.assertRaisesRegex(ValueError, "driver source differs"):
            SLOT_MAP["generate"](EXTRACT["STOCK"], source=wrong)

    def test_inheritance_diff_matches_pinned_tables(self):
        tables = self.report["vtables"]
        expected = {
            "IOMobileFramebuffer": ("IOService", 252, 3, 84, 77),
            "IOMobileFramebufferService": ("IOMobileFramebuffer", 252, 3, 0, 77),
            "IOMobileFramebufferLegacy": ("IOMobileFramebufferService", 338, 93, 86, 9),
            "IOMobileFramebufferUserClient": ("IOUserClient", 187, 9, 1, 0),
            "IOMFBSwapIORequest": ("OSObject", 16, 5, 1, 0),
        }
        self.assertEqual(set(tables), set(expected))
        self.assertEqual(self.report["inheritance_chain"], [
            "IOService", "IOMobileFramebuffer", "IOMobileFramebufferService", "IOMobileFramebufferLegacy"])
        abi_tables = {row["name"]: row for row in self.abi["classes"]}
        pure_target = self.report["pure_virtual_anchor"]["address"]
        for name, (parent, size, changed, added, pure) in expected.items():
            with self.subTest(table=name):
                row = tables[name]
                diff = row["diff"]
                stock = abi_tables[name]
                self.assertEqual(row["parent"], parent)
                self.assertEqual((len(row["slots"]), len(diff["changed_slots"]), diff["added"],
                                  len(diff["pure_virtual_slots"])), (size, changed, added, pure))
                self.assertEqual(diff["inherited"] + changed, diff["parent_slot_count"])
                self.assertEqual(self.report["summary"]["changed_slots_vs_parent"][name], changed)
                self.assertEqual(self.report["summary"]["pure_virtual_slots"][name], pure)
                self.assertEqual((row["vptr"], row["sizeof"]), (stock["vptr"], stock["sizeof"]))
                self.assertEqual(diff["pure_virtual_slots"], stock["pure_virtual_slots"])
                payload = b"".join(struct.pack("<Q", int(slot["target"], 16)) for slot in row["slots"])
                self.assertEqual(hashlib.sha256(payload).hexdigest(), stock["vtable_sha256"])
                for index, slot in enumerate(row["slots"]):
                    self.assertEqual(slot["index"], index)
                    self.assertEqual(int(slot["entry_address"], 16), int(row["vptr"], 16) + 8 * index)
                    self.assertEqual(slot["pure_virtual"], slot["target"] == pure_target)
                    if parent in tables and index < tables[parent]["vtable_slot_count"]:
                        self.assertEqual(slot["parent_target"], tables[parent]["slots"][index]["target"])
                    if index >= diff["parent_slot_count"]:
                        self.assertIsNone(slot["parent_target"])
                        self.assertEqual(slot["relation"], "added")
                    else:
                        self.assertIsNotNone(slot["parent_target"])
                        relation = "inherited" if slot["target"] == slot["parent_target"] else "overridden"
                        self.assertEqual(slot["relation"], relation)
                        self.assertEqual(index in diff["changed_slots"], relation == "overridden")
        legacy = tables["IOMobileFramebufferLegacy"]
        self.assertEqual(legacy["vtable_start"], "0xfffffff006defcd0")
        self.assertEqual(len(legacy["diff"]["implemented_parent_pure_virtual_slots"]), 73)

    def test_source_requirements_cover_occurrences_and_missing_leaf_definition(self):
        requirements = self.report["requirements"]
        contract = self.abi["source_contract"]
        for key, role in (
            ("named_overrides", "override"), ("qualified_base_calls", "qualified_super_call"),
            ("framebuffer_helpers", "family_helper"), ("layout_offsets", "field_dependency"),
            ("structors_macro", "structor_macro"), ("base_and_request_types", "type_dependency"),
        ):
            actual = {name: req["source"][role] for name, req in requirements.items() if role in req["source"]}
            self.assertEqual({name: actual[name] for name in contract[key]}, contract[key])
            if role in ("override", "qualified_super_call", "family_helper", "structor_macro"):
                self.assertEqual(set(actual), set(contract[key]))
        self.assertEqual(len(contract["named_overrides"]), 27)
        self.assertEqual(len(requirements["collectCompletionReports"]["declarations"]), 2)
        self.assertEqual(requirements["IOService::registerService"]["source"]["helper_call"], [567])
        self.assertEqual(requirements["initialized"]["source"]["field_dependency"], [543])
        self.assertEqual(requirements["SwapInfoBlob"]["source"]["type_dependency"], [840, 841])
        for name in ("native_legacy_set_refresh_properties", "native_legacy_vsync_notify",
                     "native_legacy_swap_info_dispatch", "native_legacy_hotplug_notify",
                     "nativeSendAsyncResult", "getWorkLoop", "PMinit", "PMstop", "retain", "release"):
            self.assertIn("helper_call", requirements[name]["source"], name)
        self.assertEqual(requirements["NATIVE_LEGACY_LEAVES"]["status"], "unrecovered")
        self.assertEqual(requirements["NATIVE_LEGACY_LEAVES"]["source"]["opaque_override_expansion"], [1224])
        self.assertIsNone(self.report["native_legacy_leaves"]["entries"])
        self.assertIsNone(self.report["native_legacy_leaves"]["entry_count"])
        counts = Counter(req["status"] for req in requirements.values())
        self.assertEqual(set(counts), {"proven", "partial", "unrecovered"})
        self.assertEqual(self.report["summary"]["total_required"], len(requirements))
        self.assertEqual({key: self.report["summary"][key] for key in counts}, counts)

    def test_named_claims_have_distinct_slots_and_concrete_evidence(self):
        tables = self.report["vtables"]
        for name, row in tables.items():
            claims = [slot for slot in row["slots"] if slot["status"] != "unrecovered"]
            self.assertEqual(len({claim["name"] for claim in claims}), len(claims), name)
            for claim in claims:
                self.assertTrue(claim["evidence"], claim["name"])
                self.assertTrue(all("kind" in ev and ("address" in ev or "entry_address" in ev)
                                    for ev in claim["evidence"]), claim["name"])
        requirements = self.report["requirements"]
        mapped = set()
        for name, req in requirements.items():
            if req["status"] != "unrecovered":
                self.assertTrue(req["evidence"], name)
            for evidence in req["evidence"]:
                if evidence["kind"] == "vtable_claim":
                    location = evidence["table"], evidence["slot"]
                    self.assertNotIn(location, mapped)
                    mapped.add(location)
                    claim = tables[location[0]]["slots"][location[1]]
                    self.assertEqual((claim["name"], claim["status"]), (name, req["status"]))
                    self.assertIn(req["status"], ("proven", "partial"))
        legacy = tables["IOMobileFramebufferLegacy"]["slots"]
        for index, name in {14: "free", 84: "registerService", 86: "start", 87: "stop",
                            141: "newUserClient", 155: "setPowerState", 188: "getDotPitch",
                            274: "startHardware", 276: "kickSwapQueue", 281: "completeCurrentSwap",
                            282: "validateSwap", 287: "getRefreshAttributes"}.items():
            self.assertEqual((legacy[index]["name"], legacy[index]["status"]), (name, "proven"))
        self.assertEqual((legacy[321]["name"], legacy[321]["status"], legacy[321]["pure_virtual"]),
                         ("collectCompletionReports", "partial", True))
        self.assertEqual(requirements["getColorRemapMode"]["status"], "partial")
        self.assertEqual(requirements["cancelSwapsAfterTimeout"]["status"], "unrecovered")
        self.assertEqual(requirements["kLegacyCurrentSwap"]["stock_offset"], 0x1308)
        selectors = self.report["external_method_dispatch"]["selectors"]
        self.assertEqual({int(key): row["evidence"][1]["slot"] for key, row in selectors.items()},
                         {6: 176, 72: 208, 74: 212})
        self.assertEqual(tables["IOMobileFramebufferUserClient"]["slots"][168]["name"], "externalMethod")

    @unittest.skipUnless(EXTRACT["STOCK"].is_file() and (EXTRACT["ROOT"] / EXTRACT["SOURCE"]).is_file(),
                         "local pinned kernelcache and driver source are required for replay")
    def test_replays_all_binary_evidence_and_report_bytes(self):
        replay = SLOT_MAP["generate"](EXTRACT["STOCK"])
        self.assertEqual(self.raw, SLOT_MAP["report_bytes"](replay))
        evidence = SLOT_MAP["BinaryEvidence"](EXTRACT["STOCK"].read_bytes(), self.abi)
        with self.assertRaisesRegex(ValueError, "instruction evidence mismatch"):
            evidence.code(0xfffffff005c1b5d4, 0)
        with self.assertRaisesRegex(ValueError, "cstring evidence mismatch"):
            evidence.string(0xfffffff005c1b5ec, 1, 0xfffffff004f5cc01, "different literal")
        with self.assertRaisesRegex(ValueError, "expected BL"):
            evidence.bl(0xfffffff005c1b5e0, 0xfffffff005c1e12c)


if __name__ == "__main__":
    unittest.main()
