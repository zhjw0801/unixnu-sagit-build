#!/usr/bin/env python3
"""Lightweight checks for the Sagit GOP build and its generated closure report."""

from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import unittest
from contextlib import redirect_stderr
from io import StringIO
from unittest.mock import Mock


BUILD = runpy.run_path(str(Path(__file__).with_name("build-sagit-gop-framebuffer.py")))
EXTRACT = runpy.run_path(str(Path(__file__).with_name("extract-20h392-legacy-display-abi.py")))
SLOT_MAP = runpy.run_path(str(Path(__file__).with_name("map-20h392-legacy-vtable-slots.py")))
WAVE3 = runpy.run_path(str(Path(__file__).with_name("build-20h392-wave3-display-prelink.py")))
MOBILE = runpy.run_path(str(Path(__file__).with_name("build-sagit-mobile-display-arm64.py")))
MOBILE_LINK = runpy.run_path(str(Path(__file__).with_name("build-sagit-display-bindings.py")))
OFFLINE = Path("/Volumes/BACKUP_A/sagit-20h392/offline-closure-20H392")
WAVE2_OUTPUT = OFFLINE / "wave2-static"
WAVE3_OUTPUT = OFFLINE / "m8-pre-wave3-display-prelink"
PRESENTER = OFFLINE / "m8-pre-gop-arm64/NativeGOPPresenter.o"
SELFTEST_REPORT = BUILD["ROOT"] / "reports/m8-pre-20h392-mobile-display-qemu-selftest.json"
MOBILE_ABI_SOURCE_REV = "aac02aac1ad3792f592559570b95916a6b7c69fb"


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


class Wave3PrelinkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = WAVE3["REPORT"].read_bytes()
        cls.report = json.loads(cls.raw)

    def test_wave3_profile_and_deterministic_encoding(self):
        report = self.report
        self.assertEqual(self.raw, BUILD["report_bytes"](report))
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["status"], "static-prelink-complete")
        self.assertEqual(report["emit_exit_code"], 0)
        self.assertIs(report["runtime_qualified"], False)
        self.assertIs(report["bootable"], False)
        self.assertEqual(report["slide"], -0x1000000)
        self.assertEqual(report["early_security_initializers"],
                         {"com.apple.driver.AppleMobileFileIntegrity": 0xfffffff0046f8320})
        self.assertEqual(report["original_sha256"], EXTRACT["PINNED_SHA256"])
        self.assertEqual(report["native_sha256"],
                         "3174b5f6ab74a71ee7d334099d1f428e646e6395e8b65ff387d6a933f0447d38")
        self.assertEqual(report["wave2_result_sha256"],
                         "3b8b9360dd2f1709efc29717ef039fa5e57e54d45697d1d391e582ec72d86a4a")
        for field, expected in {
            "candidate_sha256": "66a04fddc7660fc2eb68113431aef6ce018b9ab1065df06a60ec8a988358c483",
            "plan_sha256": "7b79479568cffb0a29b7fa53b6752a366a4ddec505fbe73289e7fbb1777009a1",
            "stripped_sha256": "104f3f10a5dc7621ea012399b4198e24f69f00d41edb9bc9cc59b9aa673a49ec",
        }.items():
            self.assertEqual(report[field], expected)

    def test_wave3_component_delta_and_size_limits(self):
        report = self.report
        roots = report["roots"]
        baseline = set(report["wave2_components"])
        components = set(report["components"])
        self.assertEqual(len(roots), len(set(roots)))
        self.assertEqual(len(roots), 18)
        self.assertEqual(tuple(roots[14:]), WAVE3["DISPLAY_ROOTS"])
        self.assertLessEqual(set(roots[:14]), baseline)
        self.assertLessEqual(set(roots), components)
        self.assertEqual(report["wave2_components"], sorted(baseline))
        self.assertEqual(len(baseline), 17)
        self.assertEqual(report["components"], sorted(components))
        self.assertEqual(report["component_count"], len(components))
        self.assertEqual(report["component_count"], 27)
        self.assertEqual(report["added_components"], sorted(components - baseline))
        self.assertEqual(report["removed_components"], sorted(baseline - components))
        self.assertEqual(report["removed_components"], [])
        self.assertEqual(report["added_components"], [
            "com.apple.driver.AppleAudioClockLibs", "com.apple.driver.AppleIISController",
            "com.apple.driver.AppleM2ScalerCSCDriver", "com.apple.driver.IODARTFamily",
            "com.apple.iokit.IOAVFamily", "com.apple.iokit.IOAudio2Family",
            "com.apple.iokit.IOCECFamily", "com.apple.iokit.IOHDCPFamily",
            "com.apple.iokit.IOMobileGraphicsFamily", "com.apple.iokit.IOSurface",
        ])
        self.assertEqual(report["candidate_bytes"], 48_001_024)
        sizes = report["sizes"]
        self.assertEqual(sizes["raw_bytes"], 40_632_320)
        self.assertEqual(sizes["lzma_alone_bytes"], 5_608_856)
        self.assertEqual(sizes["lzma_preset"], 6)
        self.assertEqual(sizes["raw_limit_bytes"], 67_108_864)
        self.assertEqual(sizes["ramdisk_limit_bytes"], 37_748_736)
        self.assertIs(sizes["fits_raw_limit"], True)
        self.assertIs(sizes["fits_ramdisk_limit"], True)
        self.assertLessEqual(sizes["raw_bytes"], sizes["raw_limit_bytes"])
        self.assertLessEqual(sizes["lzma_alone_bytes"], sizes["ramdisk_limit_bytes"])

    def test_wave3_presenter_symbol_accounting(self):
        audit = self.report["native_gop_presenter"]
        self.assertEqual(audit["object_sha256"],
                         "183d58507ba12c778666430fc05d8db4e833b2f7a612a49e1847df84eb6ec4bb")
        self.assertEqual(audit["wave2_map_sha256"],
                         "22e0f7c93de1d2a193a0e14c91f0ea2fc1c13418b7876aac8033c723527554dd")
        undefined = audit["undefined_symbols"]
        resolved = audit["resolved"]
        unresolved = audit["remaining_unresolved"]
        self.assertEqual(undefined, sorted(set(undefined)))
        self.assertEqual(len(undefined), 224)
        self.assertEqual(len(resolved), 223)
        self.assertEqual(unresolved, ["_native_legacy_gpu_complete"])
        self.assertFalse(resolved.keys() & set(unresolved))
        self.assertEqual(set(undefined), resolved.keys() | set(unresolved))
        for name, entries in resolved.items():
            with self.subTest(symbol=name):
                self.assertIs(entries["candidate_external"], True)
                self.assertTrue(entries["wave2_map_objects"])
                self.assertEqual(entries["wave2_map_objects"], sorted(set(entries["wave2_map_objects"])))

    @unittest.skipUnless(all(path.is_file() for path in (
        WAVE2_OUTPUT / "build-result.json", WAVE2_OUTPUT / "kernel-link.map",
        WAVE2_OUTPUT / "kernel.native", WAVE3_OUTPUT / "kernel.json", WAVE3_OUTPUT / "kernel.macho",
        WAVE3_OUTPUT / "kernel.stripped.macho", PRESENTER,
    )), "local Wave 2 and Wave 3 artifacts required for replay")
    def test_wave3_replays_local_plan_components_sizes_and_symbols(self):
        report = self.report
        paths = {
            "wave2_result_sha256": WAVE2_OUTPUT / "build-result.json",
            "native_sha256": WAVE2_OUTPUT / "kernel.native",
            "plan_sha256": WAVE3_OUTPUT / "kernel.json",
            "candidate_sha256": WAVE3_OUTPUT / "kernel.macho",
            "stripped_sha256": WAVE3_OUTPUT / "kernel.stripped.macho",
        }
        for field, path in paths.items():
            self.assertEqual(report[field], WAVE3["sha256"](path))
        base = json.loads(paths["wave2_result_sha256"].read_bytes())
        self.assertEqual(report["wave2_components"], sorted(base["components"]))
        plan = json.loads(paths["plan_sha256"].read_bytes())
        for field in ("original_sha256", "native_sha256", "candidate_sha256", "candidate_bytes",
                      "slide", "early_security_initializers"):
            self.assertEqual(report[field], plan[field])
        self.assertEqual(report["components"], sorted(plan["components"]))
        self.assertEqual(report["sizes"], WAVE3["measure"](paths["stripped_sha256"]))
        audit = report["native_gop_presenter"]
        self.assertEqual(audit["object_sha256"], WAVE3["sha256"](PRESENTER))
        link_map = WAVE2_OUTPUT / "kernel-link.map"
        self.assertEqual(audit["wave2_map_sha256"], WAVE3["sha256"](link_map))
        undefined = subprocess.check_output(["xcrun", "nm", "-ju", str(PRESENTER)], text=True).splitlines()
        defined = subprocess.check_output(
            ["xcrun", "nm", "-jgU", str(paths["candidate_sha256"])], text=True).splitlines()
        self.assertEqual(audit["undefined_symbols"], sorted(set(undefined)))
        mapped = BUILD["live_link_symbols"](link_map, set(undefined))
        for name in undefined:
            if name in audit["resolved"]:
                self.assertEqual(audit["resolved"][name]["candidate_external"], name in defined)
                self.assertEqual(audit["resolved"][name]["wave2_map_objects"], mapped.get(name, []))
            else:
                self.assertNotIn(name, defined)
                self.assertNotIn(name, mapped)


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
                         {6: 176, 8: 246, 72: 208, 74: 212})
        self.assertEqual(tables["IOMobileFramebufferUserClient"]["slots"][168]["name"], "externalMethod")

    def test_native_mobile_display_uses_stock_dispatch_and_layout(self):
        mobile = self.report["native_mobile_display_abi"]
        self.assertIs(mobile["static_abi_qualified"], False)
        self.assertEqual((mobile["stock"]["build"], mobile["stock"]["slot_count"],
                          mobile["stock"]["sizeof"]), ("20H392", 252, 144))
        self.assertEqual((mobile["reference"]["build"], mobile["reference"]["slot_count"],
                          mobile["reference"]["sizeof"]), ("iOS 17", 262, 144))
        tables = self.report["vtables"]
        base = tables["IOMobileFramebuffer"]
        self.assertEqual(mobile["stock"]["slot_count"], base["vtable_slot_count"])
        self.assertEqual(mobile["stock"]["sizeof"], base["sizeof"])
        self.assertEqual(mobile["stock"]["layout_evidence"],
                         self.report["layout"]["class_layouts"]["IOMobileFramebuffer"]["evidence"])
        expected = {
            "beforeExternalMethod": (182, 182, "0xfffffff005c0d320", "0xfffffff005c32684"),
            "releaseClientState": (193, 193, "0xfffffff005c0b7fc", "0xfffffff005c2afb8"),
            "getDisplayDimensions": (246, 249, "0xfffffff005c0c0c8", "0xfffffff005c327ac"),
        }
        self.assertEqual(mobile["methods"].keys(), expected.keys())
        for name, (stock_slot, reference_slot, dispatch, target) in expected.items():
            with self.subTest(method=name):
                row = mobile["methods"][name]
                self.assertEqual((row["stock_slot"], row["reference_slot"], row["stock_implementation"],
                                  row["status"]), (stock_slot, reference_slot, target, "proven"))
                slot = base["slots"][stock_slot]
                self.assertEqual((slot["name"], slot["status"], slot["pure_virtual"]),
                                 (name, "proven", True))
                self.assertEqual(tables["IOMobileFramebufferLegacy"]["slots"][stock_slot]["target"], target)
                self.assertIn((dispatch, stock_slot, 8 * stock_slot),
                              {(ev["address"], ev["slot"], ev["vptr_byte_offset"])
                               for ev in slot["evidence"] if ev["kind"] == "virtual_dispatch"})
        self.assertEqual(mobile["methods"]["releaseClientState"]["stock_operation"], "hdcp_client_will_stop")
        selector = self.report["external_method_dispatch"]["selectors"]["8"]
        self.assertEqual(selector["scalar_input_count"], 0)
        self.assertEqual(selector["scalar_output_count"], 2)

    def test_deeper_legacy_evidence_and_source_qualification(self):
        legacy = self.report["vtables"]["IOMobileFramebufferLegacy"]["slots"]
        for slot, name in ((285, "create_default_fb_surface"), (293, "frame_info_notification_callback")):
            self.assertEqual((legacy[slot]["name"], legacy[slot]["status"]), (name, "proven"))
        requirements = self.report["requirements"]
        vbl = requirements["kLegacyVsyncClients"]
        self.assertEqual((vbl["status"], vbl["stock_offset"], vbl["access_width"]), ("proven", 0x1380, 8))
        self.assertTrue(any(ev.get("string") == "dropped VBL message\n" for ev in vbl["evidence"]))
        self.assertTrue(any(ev.get("address") == "0xfffffff005c29948" and ev["words"][0] == "f949c108"
                            for ev in vbl["evidence"]))
        for name in ("applyStateRequest", "collectCompletionReports", "getColorRemapMode",
                     "pendingSwapRequest", "supportedFrameInfo", "kRequestSurfaces",
                     "activateOnlyPendingSwap", "installDefaultSurface"):
            self.assertEqual(requirements[name]["status"], "partial", name)
            self.assertTrue(requirements[name]["evidence"], name)
        for name in ("isMainDisplay", "installBootDimensions", "doSwapInfoNotify", "cancelSwapsAfterTimeout"):
            self.assertEqual(requirements[name]["status"], "unrecovered", name)

    @unittest.skipUnless(all(path.is_file() for path in (
        EXTRACT["STOCK"], EXTRACT["ROOT"] / EXTRACT["SOURCE"],
        SLOT_MAP["ROOT"] / SLOT_MAP["MOBILE_SOURCE"], SLOT_MAP["ROOT"] / SLOT_MAP["MOBILE_HEADER"],
    )),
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


class MobileDisplayABITests(unittest.TestCase):
    METHODS = {
        182: ("beforeExternalMethod", "IOReturn beforeExternalMethod()", "20beforeExternalMethodEv"),
        193: ("releaseClientState", "IOReturn releaseClientState(IOUserClient *)",
              "18releaseClientStateEP12IOUserClient"),
        246: ("getDisplayDimensions", "void getDisplayDimensions(uint32_t *, uint32_t *)",
              "20getDisplayDimensionsEPjS0_"),
    }

    @classmethod
    def setUpClass(cls):
        cls.raw = MOBILE["REPORT"].read_bytes()
        cls.report = json.loads(cls.raw)

    def test_mobile_header_layout_and_virtual_slots(self):
        header = MOBILE["HEADER"].read_text()
        self.assertIn("class IOMobileFramebuffer : public IOService", header)
        self.assertIn("OSDeclareAbstractStructors(IOMobileFramebuffer)", header)
        self.assertIn("uint64_t familyPrivate;", header)
        self.assertIn("static_assert(sizeof(IOService) == 136 && sizeof(IOMobileFramebuffer) == 144);", header)
        declarations = re.findall(r"^\s*virtual\s+(.+?)\s*=\s*0;\s*//\s*(\d+)\s*$", header, re.MULTILINE)
        self.assertEqual(len(re.findall(r"\bvirtual\b", header)), 84)
        self.assertEqual([int(slot) for _, slot in declarations], list(range(168, 252)))
        for declaration, slot_text in declarations:
            slot = int(slot_text)
            with self.subTest(slot=slot):
                if slot in self.METHODS:
                    self.assertEqual(declaration, self.METHODS[slot][1])
                else:
                    self.assertEqual(declaration, f"__attribute__((noreturn)) void unclassified{slot}()")

    def test_mobile_report_schema_encoding_and_slot_targets(self):
        report = self.report
        self.assertEqual(self.raw, BUILD["report_bytes"](report))
        self.assertEqual(set(report), {"schema_version", "status", "runtime_qualified", "registry_published",
                                       "build", "inputs", "object", "symbol_audit", "parent_abi"})
        self.assertEqual(report["schema_version"], 2)
        self.assertEqual(report["status"], "object_and_vtable_verified")
        self.assertIs(report["runtime_qualified"], False)
        self.assertIs(report["registry_published"], False)
        self.assertEqual(report["build"]["target"], "arm64-apple-ios16.0")
        self.assertEqual(report["build"]["mode"], "read_only_object_replay")
        self.assertEqual(report["inputs"]["stock_kernelcache"]["sha256"], EXTRACT["PINNED_SHA256"])
        obj = report["object"]
        self.assertEqual(obj["name"], "SagitNativeMobileDisplay.o")
        self.assertGreater(obj["bytes"], 0)
        self.assertRegex(obj["sha256"], r"^[0-9a-f]{64}$")
        for key in ("header", "legacy_vtable_map", "display_abi"):
            evidence = report["inputs"][key]
            self.assertEqual(evidence["sha256"], BUILD["sha"](BUILD["ROOT"] / evidence["path"]))
        source = report["inputs"]["source"]
        old_source = subprocess.check_output(
            ["git", "show", f"{MOBILE_ABI_SOURCE_REV}:{source['path']}"], cwd=BUILD["ROOT"])
        self.assertEqual(source["sha256"], hashlib.sha256(old_source).hexdigest())
        vtable = obj["vtable"]
        self.assertEqual(vtable["symbol"], "__ZTV24SagitNativeMobileDisplay")
        self.assertEqual((vtable["total"], vtable["inherited"], vtable["pointer_bytes"]), (252, 168, 8))
        self.assertEqual((vtable["header_words"], vtable["trailing_null_words"]), (2, 1))
        self.assertEqual(vtable["symbol_extent_bytes"], (2 + 252 + 1) * 8)
        slots = vtable["slots"]
        self.assertEqual(sorted(map(int, slots)), list(range(168, 252)))
        for index, slot in slots.items():
            with self.subTest(slot=index):
                number = int(index)
                method, _, mangled = self.METHODS.get(number, (f"unclassified{number}", "", f"15unclassified{number}Ev"))
                self.assertEqual(slot, {"method": method, "symbol": "__ZN24SagitNativeMobileDisplay" + mangled,
                                        "unclassified": number not in self.METHODS})

    def test_mobile_symbol_and_parent_address_accounting(self):
        audit = self.report["symbol_audit"]
        rows = audit["symbols"]
        self.assertEqual(sorted(rows), self.report["object"]["undefined_symbols"])
        self.assertEqual(audit["undefined_count"], len(rows))
        counts = audit["counts"]
        self.assertEqual(set(counts), {"resolved_in_kernel", "requires_parent_glue", "unresolved"})
        self.assertEqual(sum(counts.values()), audit["undefined_count"])
        for category, count in counts.items():
            self.assertEqual(count, sum(row["category"] == category for row in rows.values()))
        for symbol, row in rows.items():
            if row["category"] == "resolved_in_kernel":
                self.assertTrue(row["wave2_map_objects"], symbol)
                definition, = row["wave3_external_definitions"]
                self.assertRegex(definition["address"], r"^0x[0-9a-f]+$")
                self.assertFalse(definition["segment"].startswith(("__PRELINK", "__PLK")))

        parent = self.report["parent_abi"]
        self.assertEqual((parent["stock_build"], parent["sizeof"], parent["bundle"]),
                         ("20H392", 144, "com.apple.iokit.IOMobileGraphicsFamily"))
        stock = next(row for row in json.loads(EXTRACT["REPORT"].read_bytes())["classes"]
                     if row["name"] == "IOMobileFramebuffer")
        for anchor in ("metaclass", "vptr", "vtable_start"):
            self.assertEqual(parent[anchor]["stock_address"], stock[anchor])
        self.assertEqual(parent["vptr"]["wave3_verified_slots"], 252)
        for source in ("stock_address", "wave3_address"):
            self.assertEqual(int(parent["vptr"][source], 16) - int(parent["vtable_start"][source], 16), 16)
        self.assertGreater(parent["metaclass"]["wave3_verified_references"], 0)

        glue = {name: row for name, row in rows.items() if row["category"] == "requires_parent_glue"}
        expected = {
            "__ZN19IOMobileFramebuffer10gMetaClassE": {
                key: parent["metaclass"][key] for key in ("stock_address", "wave3_address")},
            "__ZN19IOMobileFramebufferC2EPK11OSMetaClass": {
                "stock_address": "0xfffffff005c0f674", "wave3_address": "0xfffffff004c0f674"},
            "__ZN19IOMobileFramebufferD2Ev": {"stock_address": None, "wave3_address": None},
        }
        self.assertEqual({name: row["parent_address_evidence"] for name, row in glue.items()}, expected)
        for row in glue.values():
            self.assertEqual(row["wave2_map_objects"], [])
            self.assertEqual(row["wave3_external_definitions"], [])

    def test_mobile_parent_c2_chain_and_d2_blocker(self):
        parent = self.report["parent_abi"]
        ctor = parent["constructor_c2"]
        dtor = parent["destructor_d2"]
        self.assertEqual(ctor["status"], "proven")
        self.assertEqual(ctor["direct_branch_references"], ["0xfffffff005c0f89c"])
        chain = ctor["constructors"]
        self.assertEqual(chain["IOMobileFramebuffer"]["vptr_store_at"], "0xfffffff005c0f6b0")
        self.assertEqual(chain["IOMobileFramebuffer"]["words_le32"][12:16],
                         ["0x940096b8", "0xf94003e0", "0xf94007e8", "0xf9000008"])
        self.assertEqual(chain["IOMobileFramebufferService"]["callee"], ctor["stock_address"])
        self.assertEqual(chain["IOMobileFramebufferLegacy"]["callee"], "0xfffffff005c0f86c")
        self.assertEqual(ctor["ioservice_import"]["stock_target"], "0xfffffff007755d74")
        self.assertEqual(ctor["ioservice_import"]["wave3_target"], "0xfffffff0078a2c90")

        self.assertEqual(dtor["status"], "unproven")
        self.assertIsNone(dtor["stock_address"])
        self.assertIsNone(dtor["wave3_address"])
        self.assertEqual(dtor["adjacent_candidate"], "0xfffffff005c0f6c0")
        wrappers = {row["stock_address"]: row for row in dtor["matching_wrappers"]}
        candidate = wrappers[dtor["adjacent_candidate"]]
        self.assertEqual(candidate["words_le32"][6:], [
            "0x940096ae", "0xf94003e0", "0xa9417bfd", "0x910083ff", "0xd65f03c0"])
        self.assertEqual(candidate["direct_branch_references"], [])
        self.assertEqual(candidate["aligned_literal_file_offsets"], [])
        self.assertIn("0xfffffff005c19668", wrappers)
        service_dtor = dtor["legacy_destructor_path"]["service"]
        self.assertEqual(service_dtor["stock_address"], "0xfffffff005c0f8b8")
        self.assertEqual(service_dtor["direct_branch_references"], ["0xfffffff005c19c20"])
        self.assertEqual(service_dtor["callee"], "0xfffffff005c35190")
        self.assertEqual(dtor["ioservice_import"]["stock_target"], "0xfffffff007755da4")
        self.assertEqual(dtor["ioservice_import"]["wave3_target"], "0xfffffff0078a2cd0")
        for name, addresses in (
            ("IOMobileFramebuffer", ("0xfffffff005c0f6ec", "0xfffffff005c0f700")),
            ("IOMobileFramebufferService", ("0xfffffff005c0f8ec", "0xfffffff005c0f900")),
            ("IOMobileFramebufferLegacy", ("0xfffffff005c19c34", "0xfffffff005c19c48")),
        ):
            with self.subTest(name=name):
                slots = dtor["vtable_slots"][name]
                self.assertEqual(tuple(row["stock_address"] for row in slots), addresses)
                self.assertEqual([row["words_le32"][-1] for row in slots], ["0xd4200020", "0xd4200020"])

    @unittest.skipUnless(all(path.is_file() for path in (
        EXTRACT["STOCK"], MOBILE["OBJECT"], MOBILE["WAVE3_IMAGE"], MOBILE["WAVE3_MANIFEST"],
        MOBILE["WAVE2_MAP"], MOBILE["RECIPE"],
    )), "pinned stock, local build inputs and Wave 3 image are required for full replay")
    def test_mobile_replays_stock_and_wave3_structor_evidence(self):
        # The archived object comes from the source revision checked above.
        expected = json.loads(self.raw)
        expected["inputs"]["source"]["sha256"] = BUILD["sha"](MOBILE["SOURCE"])
        self.assertEqual(BUILD["report_bytes"](MOBILE["build"]()), BUILD["report_bytes"](expected))

    @unittest.skipUnless(MOBILE["OBJECT"].is_file(), "local SagitNativeMobileDisplay.o is required for replay")
    def test_mobile_replays_local_object_slots_and_hashes(self):
        path = MOBILE["OBJECT"]
        recorded = self.report["object"]
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), recorded["sha256"])
        self.assertEqual(path.stat().st_size, recorded["bytes"])
        self.assertEqual(MOBILE["verify_object"](path), recorded)
        symbols = subprocess.check_output(
            ["xcrun", "--no-cache", "--sdk", "iphoneos", "nm", "-ju", str(path)], text=True)
        self.assertEqual(sorted(set(symbols.splitlines())), recorded["undefined_symbols"])

        # Make slot 246 point to slot 249's implementation without changing the table size.
        object_data = bytearray(path.read_bytes())
        image = MOBILE["MachO"](object_data, 1)
        vtable = recorded["vtable"]
        section = next(row for row in image.sections if f"{row.segment},{row.name}" == vtable["section"])
        address_point = vtable["section_offset"] + 16
        relocations = {
            offset: (index, attributes) for index, (offset, attributes) in enumerate(image.section_relocations(section))
        }
        dimensions_relocation, _ = relocations[address_point + 246 * 8]
        _, wrong_target = relocations[address_point + 249 * 8]
        struct.pack_into("<I", object_data, section.relocations + 8 * dimensions_relocation + 4, wrong_target)
        with self.assertRaisesRegex(ValueError, r"slot 246: .*unclassified249"):
            MOBILE["verify_object"](Mock(read_bytes=Mock(return_value=bytes(object_data))))


class MobileDisplayLinkTests(unittest.TestCase):
    REQUIRED = {
        "__ZN24SagitNativeMobileDisplay10gMetaClassE",
        "_sagit_native_mobile_display_create", "__ZTV24SagitNativeMobileDisplay",
        "__ZN19IOMobileFramebuffer10gMetaClassE", "__ZN19IOMobileFramebufferC2EPK11OSMetaClass",
        "__ZN19IOMobileFramebufferD2Ev", "_sagit_buttons_build_report", "_sagit_buttons_descriptor",
        "_sagit_buttons_force_release", "_sagit_buttons_init", "_sagit_buttons_update",
    }

    def setUp(self):
        self.raw = MOBILE_LINK["REPORT"].read_bytes()
        self.report = json.loads(self.raw)

    def test_mobile_link_report_schema_and_determinism(self):
        report = self.report
        self.assertEqual(self.raw, BUILD["report_bytes"](report))
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["status"], "static-display-link-complete")
        self.assertEqual(report["target"], "arm64-apple-ios16.0")
        self.assertEqual(report["link_exit_code"], 0)
        self.assertEqual(report["unresolved_symbols"], [])
        self.assertEqual(report["slide"], -0x1000000)
        for key in ("runtime_qualified", "registry_published", "bootable"):
            self.assertIs(report[key], False)
        self.assertEqual(report["dups_in_kernel"], 0)
        self.assertEqual(report["component_count"], 27)
        self.assertEqual(len(set(report["components"])), 27)
        self.assertEqual(len(report["roots"]), 18)
        wave3 = json.loads(WAVE3["REPORT"].read_bytes())
        self.assertEqual(report["roots"], wave3["roots"])
        self.assertEqual(report["components"], wave3["components"])
        self.assertEqual(report["early_security_initializers"],
                         {"com.apple.driver.AppleMobileFileIntegrity": 0xfffffff0046f8320})
        self.assertEqual(report["inputs"]["kernelcache.decompressed"]["sha256"], EXTRACT["PINNED_SHA256"])
        self.assertEqual(set(report["artifacts"]), {
            "display-bindings.S", "display-bindings.o", "libSagitDisplayBindings.a",
            "libSagitNativeMobileDisplay.a", "kernel.filelist", "kernel-link.map", "kernel.native",
            "kernel.macho", "kernel.json", "kernel.stripped.macho", "final-glue/storage-glue-manifest.json",
        })
        for records in (report["inputs"], report["artifacts"]):
            for name, record in records.items():
                with self.subTest(artifact=name):
                    self.assertEqual(set(record), {"bytes", "sha256"})
                    self.assertGreater(record["bytes"], 0)
                    self.assertRegex(record["sha256"], r"^[0-9a-f]{64}$")
        sizes = report["sizes"]
        self.assertEqual(sizes["raw_bytes"], report["artifacts"]["kernel.stripped.macho"]["bytes"])
        self.assertGreater(sizes["lzma_alone_bytes"], 0)
        self.assertLess(sizes["lzma_alone_bytes"], 36 << 20)

    def test_mobile_link_parent_bindings_and_required_symbols(self):
        report = self.report
        self.assertEqual(report["d2_binding_mode"], "semantic_trampoline_to_IOService_D2")
        self.assertIsNone(report["stock_d2_unique_attribution"])
        self.assertEqual(report["stock_d2_wrapper_candidates"], ["0xfffffff005c0f6c0", "0xfffffff005c19668"])
        meta = "__ZN19IOMobileFramebuffer10gMetaClassE"
        self.assertEqual(report["parent_wave3_addresses"], {
            meta: "0xfffffff006a41358", "__ZN19IOMobileFramebufferC2EPK11OSMetaClass": "0xfffffff004c0f674",
        })
        native = report["native_symbols"]
        self.assertEqual(set(native), self.REQUIRED)
        self.assertEqual(native, report["prelinked_symbols"])
        self.assertEqual(native[meta], "0xfffffff006a41358")
        self.assertNotEqual(native["__ZN19IOMobileFramebufferD2Ev"], report["ioservice_d2"])
        for name, address in native.items():
            with self.subTest(symbol=name):
                self.assertRegex(address, r"^0x[0-9a-f]{16}$")
                map_symbols = report["link_map_symbols"]
                self.assertTrue(map_symbols.get(name) or (name == meta and map_symbols.get(meta + ".got")))

    @unittest.skipUnless((MOBILE_LINK["OUTPUT"] / "kernel.native").is_file(),
                         "local Track 8A artifacts are required for replay")
    def test_mobile_link_replays_local_artifacts(self):
        output = MOBILE_LINK["OUTPUT"]
        for name, recorded in self.report["artifacts"].items():
            with self.subTest(artifact=name):
                path = output / name
                self.assertEqual(path.stat().st_size, recorded["bytes"])
                with path.open("rb") as stream:
                    self.assertEqual(hashlib.file_digest(stream, "sha256").hexdigest(), recorded["sha256"])
        for key, result in MOBILE_LINK["verify_symbols"](output).items():
            self.assertEqual(self.report[key], result)
        plan = json.loads((output / "kernel.json").read_bytes())
        glue = json.loads((output / "final-glue/storage-glue-manifest.json").read_bytes())
        self.assertEqual(sorted(plan["components"]), self.report["components"])
        self.assertEqual(plan["early_security_initializers"], self.report["early_security_initializers"])
        self.assertEqual(len(glue["lib_source_storage_duplicates"]), self.report["dups_in_kernel"])


class MobileDisplayQemuSelftestTests(unittest.TestCase):
    def setUp(self):
        self.raw = SELFTEST_REPORT.read_bytes()
        self.report = json.loads(self.raw)

    def test_selftest_report_schema_and_determinism(self):
        report = self.report
        self.assertEqual(self.raw, BUILD["report_bytes"](report))
        self.assertEqual(set(report), {
            "schema_version", "status", "owner_root_used", "apple_auth_override_used", "device_booted",
            "registry_published", "checkpoints", "panic", "result", "result_hex", "serial_panic_seen",
            "userclient_verified", "qemu_tcg_tested", "components", "component_count", "slide",
            "early_security_initializers", "display_source_sha256", "probe_source_sha256",
            "stock_wave2_link_map_sha256", "vtable", "emulator", "prestage",
        })
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["emulator"], "QEMU emulator version 9.2.4")
        self.assertIs(report["qemu_tcg_tested"], True)
        pin = BUILD["ROOT"].parent / "worktree-ag-m7f-smp-ram/tools/qemu-20h392/owner_root.json"
        owner_root = json.loads(pin.read_bytes())
        prestage = report["prestage"]
        self.assertIs(prestage["verified"], True)
        self.assertIs(prestage["apple_personalization_claimed"], False)
        self.assertEqual(prestage, {
            "verified": True,
            "trust_model": "owner development RSA-3072 key embedded in QEMU pre-stage",
            "apple_personalization_claimed": False,
            "signature_algorithm": owner_root["signature_algorithm"],
            "manifest_magic": "SBMAN002", "manifest_version": 2,
            "public_key_modulus_sha256": owner_root["public_modulus_sha256"],
            "prestage_elf_sha256": owner_root["prestage_elf_sha256"],
        })
        for field in ("owner_root_used", "apple_auth_override_used", "device_booted"):
            self.assertIs(report[field], False)
        self.assertIs(report["registry_published"], True)
        self.assertIs(report["userclient_verified"], True)
        profile = json.loads(WAVE3["REPORT"].read_bytes())
        self.assertEqual(report["components"], sorted(profile["components"]))
        self.assertEqual(report["component_count"], 27)
        self.assertEqual(report["slide"], -0x1000000)
        self.assertEqual(report["early_security_initializers"], WAVE3["EARLY_INIT"])
        self.assertEqual(report["display_source_sha256"], BUILD["sha"](MOBILE["SOURCE"]))
        self.assertEqual(report["probe_source_sha256"], BUILD["sha"](Path(__file__).with_name(
            "sagit-m8-pre-qemu-selftest.cpp")))
        self.assertRegex(report["stock_wave2_link_map_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(report["vtable"], {"total": 252, "slots": {
            "182": "beforeExternalMethod", "193": "releaseClientState", "246": "getDisplayDimensions",
        }})

    def test_live_display_and_buttons_checkpoint(self):
        report = self.report
        self.assertIsNone(report["panic"], report["panic"])
        self.assertIs(report["serial_panic_seen"], False)
        self.assertEqual(report["status"], "passed", report["checkpoints"])
        self.assertEqual(report["checkpoints"], [
            "_StartIOKitMatching", "_IOKitBSDInit", "IOMobileFramebuffer::C2",
            "IOMobileFramebufferUserClient::start", "IOMobileFramebufferUserClient::externalMethod",
            "IOMobileFramebufferUserClient::stop", "__ZN19IOMobileFramebufferD2Ev", "_sagit_m8_pre_selftest_checkpoint",
        ])
        result = report["result"]
        metas = result["metaclasses"]
        classes = ("IOMobileFramebuffer", "IOMobileFramebufferService", "IOMobileFramebufferLegacy",
                   "IOMobileFramebufferUserClient", "IOSurfaceRoot", "SagitNativeMobileDisplay")
        self.assertEqual(set(metas), set(classes))
        self.assertEqual(metas["IOMobileFramebuffer"], "0xfffffff006a41358")
        self.assertEqual(len(set(metas.values())), len(classes))
        for pointer in metas.values():
            self.assertRegex(pointer, r"\A0xfffffff0[0-9a-f]{8}\Z")
        expected = {
            "magic": "0x4d385354", "version": 4, "metaclasses": metas, "super_match": 1, "dynamic_cast_ok": 1,
            "iosurface_load_rc": "0x00000000", "iomgfx_load_rc": "0x00000000",
            "fb_registry_attached": 1, "fb_registry_matched": 1, "fb_registry_provider_match": 1,
            "fb_registry_cleaned": 1, "iosurface_root_published": 1,
            "uc_open_rc": "0x00000000", "uc_meta_match": 1, "uc_provider_match": 1,
            "uc_dims_rc": "0x00000000", "uc_dims_output_count": 2, "uc_dims": [1080, 1920],
            "uc_close_rc": "0x00000000",
            "before_rc": 0, "dims": [1080, 1920], "release_client_rc": "0xe00002c2", "released_ok": 1,
            "buttons_neutral_after_force_release": 1, "buttons_reports": [0, 2, 10, 6, 6, 3, 0, 0],
            "buttons_usage_mask": 15,
        }
        self.assertEqual(result, expected)
        self.assertEqual(bytes.fromhex(report["result_hex"]), struct.pack(
            "<II2I6Q21I9B", 0x4d385354, 4, 0, 0, *(int(metas[name], 16) for name in classes),
            1, 1, 1, 1, 1, 1, 1,
            0, 1, 1, 0, 2, 1080, 1920, 0,
            0, 1080, 1920, 0xe00002c2, 1, 1,
            0, 2, 10, 6, 6, 3, 0, 0, 15))


class ButtonsIOHIDQemuTests(unittest.TestCase):
    def setUp(self):
        self.root = BUILD["ROOT"]
        self.raw = (self.root / "reports/m8-pre-20h392-buttons-iohid-qemu.json").read_bytes()
        self.report = json.loads(self.raw)

    def test_report_schema_and_prestage_attestation(self):
        report = self.report
        self.assertEqual(self.raw, BUILD["report_bytes"](report))
        self.assertEqual(set(report), {
            "schema_version", "status", "owner_root_used", "apple_auth_override_used", "device_booted",
            "qemu_tcg_tested", "checkpoints", "panic", "result", "result_hex", "serial_panic_seen",
            "prestage", "components", "component_count", "slide", "early_security_initializers",
            "iohid_source_revision", "source_sha256", "stock_wave2_link_map_sha256",
            "buttons_archive_sha256", "emulator",
        })
        self.assertIs(type(report["schema_version"]), int)
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["status"], "passed", report["checkpoints"])
        self.assertEqual(report["emulator"], "QEMU emulator version 9.2.4")
        self.assertIs(report["qemu_tcg_tested"], True)
        self.assertIsNone(report["panic"], report["panic"])
        for field in ("owner_root_used", "apple_auth_override_used", "device_booted", "serial_panic_seen"):
            self.assertIs(report[field], False, field)

        pin = json.loads((self.root / "tools/qemu-20h392/owner_root.json").read_bytes())
        self.assertEqual(report["prestage"], {
            "verified": True,
            "trust_model": "owner development RSA-3072 key embedded in QEMU pre-stage",
            "apple_personalization_claimed": pin["apple_personalization_claimed"],
            "signature_algorithm": pin["signature_algorithm"],
            "manifest_magic": "SBMAN002", "manifest_version": 2,
            "public_key_modulus_sha256": pin["public_modulus_sha256"],
            "prestage_elf_sha256": pin["prestage_elf_sha256"],
        })
        self.assertIs(report["prestage"]["verified"], True)
        self.assertIs(report["prestage"]["apple_personalization_claimed"], False)
        profile = json.loads(WAVE3["REPORT"].read_bytes())
        self.assertEqual(report["components"], sorted(profile["components"]))
        self.assertEqual(report["component_count"], 27)
        self.assertEqual(report["slide"], -0x1000000)
        self.assertEqual(report["early_security_initializers"], WAVE3["EARLY_INIT"])
        for field in ("stock_wave2_link_map_sha256", "buttons_archive_sha256"):
            self.assertRegex(report[field], r"\A[0-9a-f]{64}\Z")

    def test_source_sha256s(self):
        self.assertEqual(self.report["iohid_source_revision"], "2365347f5147a1e2a46de21acd08d27fe0906e85")
        sources = (
            "drivers/SagitButtons.cpp", "drivers/SagitButtons.h",
            "drivers/SagitButtonsDevice.cpp", "drivers/SagitButtonsDevice.h",
            "drivers/SagitButtonEventService.cpp", "drivers/SagitButtonEventService.h",
            "drivers/SagitHIDKeys.h", "scripts/sagit_iohid.py",
            "tools/run-m8-pre-buttons-iohid-qemu.py", "tools/sagit-m8-pre-buttons-qemu-probe.cpp",
        )
        feed = self.root.parent / "artifacts/local-mac-inputs"
        family = "IOHIDFamily-1915.140.3"
        event_sources = (
            "IOHIDFamily/IOHIDEvent.cpp", "IOHIDFamily/IOHIDEventService.cpp",
            "IOHIDFamily/IOHIDEventServiceQueue.cpp", "IOHIDFamily/IOHIDEventServiceUserClient.cpp",
            "HIDDriverKit/IOHIDDevice.iig", "HIDDriverKit/IOHIDInterface.iig",
            "HIDDriverKit/IOHIDEventService.iig",
        )
        expected = {name: BUILD["sha"](self.root / name) for name in sources}
        expected.update({f"{family}/{name}": BUILD["sha"](feed / family / name) for name in event_sources})
        self.assertEqual(self.report["source_sha256"], expected)

    def test_live_buttons_checkpoint_and_result(self):
        report = self.report
        first = ["_StartIOKitMatching", "_IOKitBSDInit"]
        checkpoint = "_sagit_m8_pre_buttons_checkpoint"
        self.assertIn(report["checkpoints"], [
            [*first, checkpoint],
            [*first, "_vfs_mountroot", checkpoint],
        ])
        result = report["result"]
        expected_fields = {
            "magic": 0x4d384254, "version": 1, "status": 0,
            "device_started": 1, "interface_found": 1, "service_started": 1,
            "elements_count": result["elements_count"], "registry_matched": 1, "wrong_usage_rejected": 1,
            "client_opened": 1, "client_closed": 1, "registry_cleaned": 1,
            "events_received": 8, "events_enqueued": 8, "payload_bytes_ok": 8,
            "update_calls_ok": 1, "force_release_ok": 1,
        }
        events = [
            [0x0c, 0x30, 1], [0x0c, 0xea, 1], [0x0c, 0xe9, 1], [0x0c, 0xea, 0],
            [0x0c, 0xe9, 0], [0x0c, 0x40, 1], [0x0c, 0x30, 0], [0x0c, 0x40, 0],
        ]
        self.assertEqual(result, {**expected_fields, "events": events})
        self.assertGreaterEqual(result["elements_count"], 1)
        for field in expected_fields:
            self.assertIs(type(result[field]), int, field)

        packet = struct.Struct("<17I16H16H16B")
        raw = bytes.fromhex(report["result_hex"])
        self.assertEqual(report["result_hex"], raw.hex())
        self.assertEqual(len(raw), packet.size)
        decoded = packet.unpack(raw)
        self.assertEqual(decoded[:17], tuple(expected_fields.values()))
        self.assertEqual([list(event) for event in zip(decoded[17:25], decoded[33:41], decoded[49:57])], events)
        padding = (0,) * 8
        pages, usages, downs = zip(*events)
        self.assertEqual(raw, packet.pack(
            *expected_fields.values(), *pages, *padding, *usages, *padding, *downs, *padding))


class UnifiedM8PreQemuTests(unittest.TestCase):
    def setUp(self):
        self.root = BUILD["ROOT"]
        self.raw = (self.root / "reports/m8-pre-20h392-unified-qemu.json").read_bytes()
        self.report = json.loads(self.raw)

    def test_report_schema_and_prestage_attestation(self):
        report = self.report
        self.assertEqual(self.raw, BUILD["report_bytes"](report))
        self.assertEqual(set(report), {
            "schema_version", "status", "owner_root_used", "apple_auth_override_used", "device_booted",
            "qemu_tcg_tested", "checkpoints", "panic", "result", "result_hex", "serial_panic_seen",
            "prestage", "components", "component_count", "slide", "early_security_initializers",
            "iohid_source_revision", "source_sha256", "stock_wave2_link_map_sha256",
            "display_bindings_archive_sha256", "buttons_archive_sha256", "undefined_symbol_counts",
            "emulator", "validation_failures", "vtable",
        })
        self.assertIs(type(report["schema_version"]), int)
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["status"], "passed", report["validation_failures"])
        self.assertEqual(report["validation_failures"], [])
        self.assertEqual(report["emulator"], "QEMU emulator version 9.2.4")
        self.assertIs(report["qemu_tcg_tested"], True)
        self.assertIsNone(report["panic"])
        for field in ("owner_root_used", "apple_auth_override_used", "device_booted", "serial_panic_seen"):
            self.assertIs(report[field], False, field)

        pin = json.loads((self.root / "tools/qemu-20h392/owner_root.json").read_bytes())
        self.assertEqual(report["prestage"], {
            "verified": True,
            "trust_model": "owner development RSA-3072 key embedded in QEMU pre-stage",
            "apple_personalization_claimed": pin["apple_personalization_claimed"],
            "signature_algorithm": pin["signature_algorithm"],
            "manifest_magic": "SBMAN002", "manifest_version": 2,
            "public_key_modulus_sha256": pin["public_modulus_sha256"],
            "prestage_elf_sha256": pin["prestage_elf_sha256"],
        })
        self.assertIs(report["prestage"]["verified"], True)
        self.assertIs(report["prestage"]["apple_personalization_claimed"], False)
        profile = json.loads(WAVE3["REPORT"].read_bytes())
        self.assertEqual(report["components"], sorted(profile["components"]))
        self.assertEqual(report["component_count"], 27)
        self.assertEqual(report["slide"], -0x1000000)
        self.assertEqual(report["early_security_initializers"], WAVE3["EARLY_INIT"])
        self.assertEqual(report["undefined_symbol_counts"], {"kernel.native": 0, "kernel.macho": 0})
        self.assertEqual(report["vtable"], {"total": 252, "slots": {
            "182": "beforeExternalMethod", "193": "releaseClientState", "246": "getDisplayDimensions",
        }})
        for field in ("stock_wave2_link_map_sha256", "buttons_archive_sha256", "display_bindings_archive_sha256"):
            self.assertRegex(report[field], r"\A[0-9a-f]{64}\Z")

    def test_source_sha256s(self):
        family = "IOHIDFamily-1915.140.3"
        feed = self.root.parent / "artifacts/local-mac-inputs" / family
        self.assertEqual(self.report["iohid_source_revision"], "2365347f5147a1e2a46de21acd08d27fe0906e85")
        sources = (
            "drivers/OriginalMobileFramebufferABI_20H392.h", "drivers/SagitNativeMobileDisplay.cpp",
            "drivers/SagitButtons.cpp", "drivers/SagitButtons.h",
            "drivers/SagitButtonsDevice.cpp", "drivers/SagitButtonsDevice.h",
            "drivers/SagitButtonEventService.cpp", "drivers/SagitButtonEventService.h",
            "drivers/SagitHIDKeys.h", "scripts/sagit_iohid.py",
            "tools/run-m8-pre-buttons-iohid-qemu.py", "tools/sagit-m8-pre-buttons-qemu-probe.cpp",
            "tools/run-m8-pre-qemu-selftest.py",
            "tools/run-m8-pre-unified-qemu.py", "tools/sagit-m8-pre-unified-qemu-probe.cpp",
        )
        event_sources = (
            "IOHIDFamily/IOHIDEvent.cpp", "IOHIDFamily/IOHIDEventService.cpp",
            "IOHIDFamily/IOHIDEventServiceQueue.cpp", "IOHIDFamily/IOHIDEventServiceUserClient.cpp",
            "HIDDriverKit/IOHIDDevice.iig", "HIDDriverKit/IOHIDInterface.iig",
            "HIDDriverKit/IOHIDEventService.iig",
        )
        expected = {name: BUILD["sha"](self.root / name) for name in sources}
        expected.update({f"{family}/{name}": BUILD["sha"](feed / name) for name in event_sources})
        self.assertEqual(self.report["source_sha256"], expected)

    def test_live_unified_checkpoint_and_result(self):
        checkpoints = self.report["checkpoints"]
        expected_checkpoints = [
            "_StartIOKitMatching", "_IOKitBSDInit", "IOMobileFramebuffer::C2",
            "IOMobileFramebufferUserClient::start", "IOMobileFramebufferUserClient::externalMethod",
            "IOMobileFramebufferUserClient::stop", "__ZN19IOMobileFramebufferD2Ev",
            "_sagit_m8_pre_unified_checkpoint",
        ]
        self.assertLessEqual(checkpoints.count("_vfs_mountroot"), 1)
        self.assertEqual(checkpoints[-1], expected_checkpoints[-1])
        self.assertEqual([name for name in checkpoints if name != "_vfs_mountroot"], expected_checkpoints)

        result = self.report["result"]
        meta_order = (
            "IOMobileFramebuffer", "IOMobileFramebufferService", "IOMobileFramebufferLegacy",
            "IOMobileFramebufferUserClient", "IOSurfaceRoot", "IOSurfaceRootUserClient",
            "SagitNativeMobileDisplay",
        )
        metas = result["metaclasses"]
        self.assertEqual(set(metas), set(meta_order))
        self.assertEqual(len(set(metas.values())), 7)
        for pointer in metas.values():
            self.assertRegex(pointer, r"\A0xfffffff0[0-9a-f]{8}\Z")
        self.assertEqual(metas["IOMobileFramebuffer"], "0xfffffff006a41358")

        header = {
            "magic": "0x4d38554e", "version": 1, "status": 0,
            "iosurface_load_rc": "0x00000000", "iomgfx_load_rc": "0x00000000",
        }
        fields = {
            "super_match": 1, "iosurface_root_published": 1, "surf_uc_open_rc": "0x00000000",
            "surf_uc_meta_match": 1, "surf_uc_provider_match": 1, "surf_uc_close_rc": "0x00000000",
            "fb_registry_attached": 1, "fb_registry_matched": 1, "fb_registry_provider_match": 1,
            "dynamic_cast_ok": 1, "before_rc": 0, "fb_width": 1080, "fb_height": 1920,
            "release_client_rc": "0xe00002c2", "fb_uc_open_rc": "0x00000000", "fb_uc_meta_match": 1,
            "fb_uc_provider_match": 1, "fb_uc_dims_rc": "0x00000000", "fb_uc_dims_output_count": 2,
            "fb_uc_width": 1080, "fb_uc_height": 1920, "fb_uc_close_rc": "0x00000000",
            "btn_device_started": 1, "btn_interface_found": 1, "btn_service_started": 1,
            "btn_elements_count": 7, "btn_registry_matched": 1, "btn_wrong_usage_rejected": 1,
            "btn_client_opened": 1, "btn_client_closed": 1, "btn_registry_cleaned": 1,
            "btn_events_received": 8, "btn_events_enqueued": 8, "btn_payload_bytes_ok": 8,
            "btn_update_calls_ok": 1, "btn_force_release_ok": 1,
            "fb_coexisted_with_buttons": 1, "fb_released_ok": 1, "fb_registry_cleaned": 1,
        }
        events = [
            [12, 48, 1], [12, 234, 1], [12, 233, 1], [12, 234, 0],
            [12, 233, 0], [12, 64, 1], [12, 48, 0], [12, 64, 0],
        ]
        self.assertEqual(result, {**header, **fields, "metaclasses": metas, "events": events})
        for field, expected in {**header, **fields}.items():
            self.assertIs(type(result[field]), type(expected), field)

        packet = struct.Struct("<5I7Q39I16H16H16B")
        raw = bytes.fromhex(self.report["result_hex"])
        self.assertEqual(self.report["result_hex"], raw.hex())
        self.assertEqual(len(raw), packet.size)
        self.assertEqual(packet.size, 312)
        self.assertEqual(len(fields), 39)
        header_values = [int(value, 16) if isinstance(value, str) else value for value in header.values()]
        meta_values = [int(metas[name], 16) for name in meta_order]
        body_values = [int(value, 16) if isinstance(value, str) else value for value in fields.values()]
        decoded = packet.unpack(raw)
        self.assertEqual(decoded[:51], (*header_values, *meta_values, *body_values))
        self.assertEqual([list(event) for event in zip(decoded[51:59], decoded[67:75], decoded[83:91])], events)
        pages, usages, downs = zip(*events)
        padding = (0,) * 8
        self.assertEqual(raw, packet.pack(
            *header_values, *meta_values, *body_values,
            *pages, *padding, *usages, *padding, *downs, *padding,
        ))


class QuadM8PreQemuTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = BUILD["ROOT"]
        cls.raw = (cls.root / "reports/m8-pre-20h392-quad-qemu.json").read_bytes()
        cls.report = json.loads(cls.raw)
        cls.result = cls.report["result"]

    def test_authenticated_27_component_boot_and_clean_checkpoint(self):
        report = self.report
        self.assertEqual(report["status"], "passed", report["validation_failures"])
        self.assertEqual(report["validation_failures"], [])
        self.assertEqual(report["emulator"], "QEMU emulator version 9.2.4")
        self.assertIs(report["qemu_tcg_tested"], True)
        self.assertIsNone(report["panic"])
        for field in ("serial_panic_seen", "device_booted", "owner_root_used", "apple_auth_override_used"):
            self.assertIs(report[field], False, field)
        pin = json.loads((self.root / "tools/qemu-20h392/owner_root.json").read_bytes())
        self.assertEqual(report["prestage"], {
            "verified": True, "handoff_el": 1, "cntfrq_hz": 1000000000,
            "manifest_magic": "SBMAN002", "manifest_version": 2,
            "trust_model": "owner development RSA-3072 key embedded in QEMU pre-stage",
            "signature_algorithm": pin["signature_algorithm"],
            "public_key_modulus_sha256": pin["public_modulus_sha256"],
            "prestage_elf_sha256": pin["prestage_elf_sha256"],
            "apple_personalization_claimed": False,
        })
        profile = json.loads(WAVE3["REPORT"].read_bytes())
        self.assertEqual(report["components"], sorted(profile["components"]))
        self.assertEqual(report["component_count"], 27)
        self.assertEqual(report["early_security_initializers"], WAVE3["EARLY_INIT"])
        self.assertEqual(report["undefined_symbol_counts"], {"kernel.native": 0, "kernel.macho": 0})
        checkpoints = report["checkpoints"]
        self.assertLessEqual(checkpoints.count("_vfs_mountroot"), 1)
        self.assertEqual(checkpoints[-1], "_sagit_m8_pre_quad_checkpoint")
        self.assertEqual([name for name in checkpoints if name != "_vfs_mountroot"], [
            "_StartIOKitMatching", "_IOKitBSDInit", "IOMobileFramebuffer::C2",
            "IOMobileFramebufferUserClient::start", "IOMobileFramebufferUserClient::externalMethod",
            "IOMobileFramebufferUserClient::stop", "__ZN19IOMobileFramebufferD2Ev",
            "_sagit_m8_pre_quad_checkpoint",
        ])

    def test_stock_clients_buttons_and_teardown(self):
        unified = json.loads((self.root / "reports/m8-pre-20h392-unified-qemu.json").read_bytes())
        for key, expected in unified["result"].items():
            if key not in ("magic", "metaclasses"):
                self.assertEqual(self.result[key], expected, key)
        metas = self.result["metaclasses"]
        self.assertEqual(metas.keys(), unified["result"]["metaclasses"].keys())
        self.assertEqual(len(set(metas.values())), 7)
        for pointer in metas.values():
            self.assertRegex(pointer, r"\A0xfffffff0[0-9a-f]{8}\Z")
        self.assertEqual(metas["IOMobileFramebuffer"], "0xfffffff006a41358")
        for field in ("surf_registry_coexisted", "surf_uc_terminated", "surf_registry_cleaned",
                      "fb_uc_terminated", "btn_device_registry_cleaned"):
            self.assertEqual(self.result[field], 1, field)

    def test_touch_registry_isolation_and_queue_delivery(self):
        expected = {
            "coexisted_all_four": 1, "hid_services_distinct": 1, "btn_registry_matched": 1,
            "touch_begin_rc": "0x00000000", "touch_digitizer_ready": 1, "touch_interface_found": 1,
            "touch_service_started": 1, "touch_provider_match": 1, "touch_registry_matched": 1,
            "touch_wrong_usage_rejected": 1, "touch_client_opened": 1, "touch_client_closed": 1,
            "touch_submit_rc": "0x00000000", "touch_frames_submitted": 5,
            "touch_events_received": 4, "touch_events_enqueued": 4, "touch_payload_bytes_ok": 4,
            "touch_event_types": [11, 11, 11, 11], "touch_child_counts": [2, 2, 2, 1],
            "touch_active_flags": [1, 1, 1, 0], "touch_registry_cleaned": 1,
            "touch_digitizer_stopped": 1, "touch_device_registry_cleaned": 1,
            "touch_interface_registry_cleaned": 1,
        }
        self.assertEqual({field: self.result[field] for field in expected}, expected)

    def test_packed_result_and_source_provenance(self):
        runner = runpy.run_path(str(self.root / "tools/run-m8-pre-quad-qemu.py"))
        packet = struct.Struct("<5I7Q64I16H16H16B4B4B4B")
        raw_result = bytes.fromhex(self.report["result_hex"])
        self.assertEqual(self.raw, BUILD["report_bytes"](self.report))
        self.assertEqual(len(raw_result), 424)
        self.assertEqual(packet.unpack(raw_result)[-12:], (11, 11, 11, 11, 2, 2, 2, 1, 1, 1, 1, 0))
        self.assertEqual(runner["decode_result"](raw_result), self.result)
        self.assertEqual(runner["encode_result"](self.result), raw_result)
        self.assertEqual(runner["result_failures"](self.result, raw_result), [])
        bad = {**self.result, "touch_child_counts": [2, 2, 1, 1]}
        self.assertTrue(runner["result_failures"](bad, runner["encode_result"](bad)))
        self.assertEqual(self.report["source_sha256"], runner["source_hashes"]())
        self.assertEqual(self.report["digitizer_symbol_provider"], "libSagitIOHID.a(SagitDigitizer.o)")
        self.assertEqual(self.report["iohid_source_revision"], "2365347f5147a1e2a46de21acd08d27fe0906e85")


class Wave3UnifiedEnvelopeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.builder = runpy.run_path(str(Path(__file__).with_name("build-m8-pre-wave3-unified-envelope.py")))
        cls.output = cls.builder["OUTPUT"]
        cls.report_path = cls.builder["REPORT"]
        cls.report = json.loads(cls.report_path.read_bytes())

    def test_report_is_canonical_and_static_only(self):
        self.assertEqual(self.report_path.read_bytes(), BUILD["report_bytes"](self.report))
        self.assertEqual(self.report["status"], "static-transport-verified")
        for flag in ("bootable", "runtime_qualified", "device_tested", "real_device_ladder_member"):
            self.assertIs(self.report[flag], False)

    def test_wave3_closure_and_original_wave2_inputs(self):
        profile = json.loads(WAVE3["REPORT"].read_bytes())
        self.assertEqual(self.report["components"], sorted(profile["components"]))
        self.assertEqual(self.report["component_count"], 27)
        self.assertEqual(self.report["early_security_initializers"],
                         {"com.apple.driver.AppleMobileFileIntegrity": 0xfffffff0046f8320})
        self.assertEqual(self.report["dups_in_kernel"], 0)
        self.assertEqual(self.report["display_vtable_slots"], 252)
        self.assertLessEqual(self.report["kernel_stripped_lzma_bytes"], 37_748_736)
        self.assertLessEqual(self.report["artifacts"]["payload.img.lzma"]["bytes"], 37_748_736)
        for name in ("trust-startup.o", "libSagitStorageBindings.a", "original-bindings.S"):
            artifact = self.report["inputs"][name]
            self.assertEqual(self.builder["measure"](Path(artifact["path"])),
                             {key: artifact[key] for key in ("bytes", "sha256")})
        self.assertEqual(self.report["inputs"]["original-bindings.S"]["sha256"],
                         "d549d065ad136176c1cfc5b2868a9beb91c1fcd8870ee1a859085e5d6760b390")

    def test_replay_link_map_and_macho_checks(self):
        link_map = self.output / "kernel-link.map"
        self.assertEqual(self.builder["map_report"](link_map), self.report["link_map"])
        self.assertEqual(set(self.report["link_map"]["retained_hardware_probes"]),
                         {"_sagit_ufs_ro_probe_start", "_sagit_input_probe_start", "_sagit_disp_probe_start"})
        self.assertEqual(self.builder["symbol_report"](
            self.output / "kernel.native", self.output / "kernel.macho", self.output, None),
            self.report["symbols"])

    def test_replay_transport_and_trust_cache(self):
        unpack = runpy.run_path(str(Path(__file__).with_name("mksagit-payload-lzma.py")))["unpack"]
        image = (self.output / self.builder["TRANSPORT"]).read_bytes()
        sections = runpy.run_path(str(Path(__file__).with_name("repack-bootimg.py")))["unpack"](image)
        ramdisk = (self.output / "payload.img.lzma").read_bytes()
        self.assertEqual(len(image) % 65536, 0)
        self.assertEqual(sections[3], ramdisk)
        self.assertEqual(unpack(ramdisk), (self.output / "payload.img").read_bytes())
        payload = self.report["fat16"]
        self.assertEqual(payload["bytes"], 56 << 20)
        self.assertEqual(payload["volume_label"], "ADRENOLINE")
        self.assertGreater(payload["free_bytes"], 0)
        self.assertEqual(payload["kernel_args"], self.builder["WAVE6_ARGS"])
        self.assertEqual(payload["files"]["EFI/UniXNU/Payloads/ValidTrustCaches.bin"], {
            "bytes": 67620,
            "sha256": "2313ee1a8714c1e6b25cef9214a251ede67fa6eb4db1c33455294403b4126537",
        })
        trust = subprocess.check_output([
            "mtype", "-i", self.output / "payload.img", "::/EFI/UniXNU/Payloads/ValidTrustCaches.bin",
        ])
        self.assertEqual(trust, self.builder["TRUST"].read_bytes())

    def test_artifacts_and_verifier_stdout_match_report(self):
        self.assertEqual((self.output / "convergence-summary.json").read_bytes(), self.report_path.read_bytes())
        self.assertEqual(len(self.report["artifacts"]), 10)
        for name, measured in self.report["artifacts"].items():
            with self.subTest(name=name):
                self.assertEqual(self.builder["measure"](self.output / name), measured)
        verify = self.report["verify_image"]
        self.assertEqual(verify["exit_code"], 0)
        self.assertEqual(verify["status"], "PASS")
        self.assertEqual((self.output / "verify-image.txt").read_text().splitlines(), verify["stdout"])
        self.assertIn("Image verification: PASS", verify["stdout"])


class Wave3QuadEnvelopeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.builder = runpy.run_path(str(Path(__file__).with_name("build-m8-pre-wave3-quad-envelope.py")))
        cls.wave15 = cls.builder["WAVE15"]
        cls.output = cls.builder["OUTPUT"]
        cls.raw_report = cls.builder["REPORT"].read_bytes()
        cls.report = json.loads(cls.raw_report)

    def test_canonical_report_and_static_scope(self):
        self.assertEqual(self.report["status"], "static-transport-verified")
        self.assertEqual(self.raw_report, BUILD["report_bytes"](self.report))
        self.assertEqual(self.raw_report, (self.output / "convergence-summary.json").read_bytes())
        for flag in ("bootable", "runtime_qualified", "device_tested", "real_device_ladder_member"):
            self.assertIs(self.report[flag], False)

    def test_pinned_event_sources_and_full_stack(self):
        pins = json.loads(self.builder["WAVE18_REPORT"].read_bytes())["source_sha256"]
        for name in ("SagitButtonEventService", "SagitTouchEventService"):
            for suffix in (".cpp", ".h"):
                source = self.report["inputs"][name + suffix]
                self.assertEqual(source["sha256"], pins[f"drivers/{name}{suffix}"])
                self.assertEqual(self.wave15.measure(Path(source["path"])),
                                 {key: source[key] for key in ("bytes", "sha256")})
        self.assertEqual(set(self.report["compiled_objects"]), {
            "sagit_dwc3_console.o", "SagitNativeMobileDisplay.o", "SagitButtonsDevice.o",
            "SagitButtonEventService.o", "SagitTouchEventService.o", "IOHIDEvent.o",
            "IOHIDEventService.o", "IOHIDEventService.iig.o", "IOHIDEventServiceQueue.o",
            "IOHIDEventServiceUserClient.o",
        })
        self.assertEqual(self.report["iohid_source_revision"], "2365347f5147a1e2a46de21acd08d27fe0906e85")
        self.assertEqual(self.report["display_vtable_slots"], 252)

    def test_prelink_components_storage_and_size_limits(self):
        profile = json.loads(WAVE3["REPORT"].read_bytes())
        self.assertEqual(self.report["components"], sorted(profile["components"]))
        self.assertEqual(self.report["component_count"], 27)
        self.assertEqual(self.report["early_security_initializers"],
                         {"com.apple.driver.AppleMobileFileIntegrity": 0xfffffff0046f8320})
        self.assertEqual(self.report["dups_in_kernel"], 0)
        self.assertEqual(self.report["inputs"]["original-bindings.S"]["sha256"],
                         "d549d065ad136176c1cfc5b2868a9beb91c1fcd8870ee1a859085e5d6760b390")
        stripped = WAVE3["measure"](self.output / "kernel.stripped.macho")
        self.assertEqual(stripped["lzma_alone_bytes"], self.report["kernel_stripped_lzma_bytes"])
        self.assertLessEqual(stripped["lzma_alone_bytes"], 37_748_736)
        self.assertLessEqual(self.report["artifacts"]["payload.img.lzma"]["bytes"], 37_748_736)

    def test_symbol_and_link_map_replay(self):
        checks = self.builder["map_report"](self.output / "kernel-link.map")
        self.assertEqual(checks, self.report["link_map"])
        self.assertEqual(checks["forbidden_symbols_present"], dict.fromkeys((
            "_native_owner_root_checkpoint", "_sagit_m8_pre_selftest_checkpoint",
            "_sagit_m8_pre_buttons_checkpoint", "_sagit_m8_pre_unified_checkpoint",
            "_sagit_m8_pre_quad_checkpoint", "_sagit_vm_event_checkpoint", "VirtioMmioBlock",
        ), False))
        self.assertEqual(Path(checks["touch_vtable_provider"]).name, "SagitTouchEventService.o")
        self.assertFalse(checks["libSourceStorage.a"])
        self.assertEqual(len(checks["storage_got_references"]), 2)
        for row in checks["storage_got_references"]:
            self.assertTrue(row["symbol"].endswith(".got"))
            self.assertTrue(row["provider"].endswith("/libSagitStorageBindings.a(original-bindings.o)"))
        symbols = self.wave15.symbol_report(self.output / "kernel.native", self.output / "kernel.macho",
                                           self.output, None)
        self.assertEqual(symbols, self.report["symbols"])
        for row in symbols.values():
            self.assertEqual(row["undefined_count"], 0)
            self.assertEqual(row["duplicate_external_count"], 0)
            self.assertIn("__ZTV22SagitTouchEventService", row["required_symbols"])

    def test_fat16_transport_and_trust_cache_replay(self):
        image = (self.output / self.builder["TRANSPORT"]).read_bytes()
        boot = runpy.run_path(str(Path(__file__).with_name("repack-bootimg.py")))
        lzma_pack = runpy.run_path(str(Path(__file__).with_name("mksagit-payload-lzma.py")))
        ramdisk = (self.output / "payload.img.lzma").read_bytes()
        self.assertEqual(len(image) % 65536, 0)
        self.assertEqual(boot["unpack"](image)[3], ramdisk)
        self.assertEqual(lzma_pack["unpack"](ramdisk), (self.output / "payload.img").read_bytes())
        fat = self.report["fat16"]
        self.assertEqual((fat["bytes"], fat["volume_label"], fat["kernel_args"]),
                         (56 << 20, "ADRENOLINE", self.wave15.WAVE6_ARGS))
        self.assertGreater(fat["free_bytes"], 0)
        trust = subprocess.check_output([
            "mtype", "-i", self.output / "payload.img", "::/EFI/UniXNU/Payloads/ValidTrustCaches.bin",
        ])
        self.assertEqual(trust, self.wave15.TRUST.read_bytes())
        self.assertEqual((len(trust), hashlib.sha256(trust).hexdigest()),
                         (67620, "2313ee1a8714c1e6b25cef9214a251ede67fa6eb4db1c33455294403b4126537"))
        self.assertIs(fat["valid_trust_caches_byte_verified"], True)

    def test_artifact_hashes_and_transport_verifier(self):
        artifacts = self.report["artifacts"]
        self.assertEqual(set(artifacts) | {"convergence-summary.json"},
                         {path.name for path in self.output.iterdir()})
        for name, measured in artifacts.items():
            with self.subTest(name=name):
                self.assertEqual(self.wave15.measure(self.output / name), measured)
        verify = self.report["verify_image"]
        self.assertEqual((verify["exit_code"], verify["status"]), (0, "PASS"))
        self.assertEqual(verify["stdout"], (self.output / "verify-image.txt").read_text().splitlines())
        self.assertIn("Image verification: PASS", verify["stdout"])


class FbSelectorAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.audit = runpy.run_path(str(Path(__file__).with_name("audit-20h392-fb-selectors.py")))
        cls.raw = cls.audit["REPORT"].read_bytes()
        cls.report = json.loads(cls.raw)
        cls.rows = cls.report["selectors"]

    def test_all_descriptors_match_stock_bytes_and_wave3_addresses(self):
        self.assertEqual(self.report["dispatch_table"]["bounds_instructions"][0],
                         {"address": "0xfffffff005c0d2f4", "word": "71015d08"})
        self.assertEqual(self.report["dispatch_table"]["file_offset"], "0x29b4f58")
        with self.audit["STOCK"].open("rb") as stream:
            stream.seek(0x29b4f58)
            descriptors = stream.read(87 * 24)
        self.assertEqual([row["selector"] for row in self.rows], list(range(87)))
        self.assertEqual(b"".join(bytes.fromhex(row["raw_hex"]) for row in self.rows), descriptors)
        for selector, (handler, *counts) in enumerate(struct.iter_unpack("<Q4I", descriptors)):
            with self.subTest(selector=selector):
                row = self.rows[selector]
                self.assertEqual(int(row["entry_address"], 16), 0xfffffff006decf58 + selector * 24)
                self.assertEqual([row[key] for key in self.audit["FIELDS"]], counts)
                self.assertEqual(row["handler_va_unslid"], hex(handler) if handler else None)
                self.assertEqual(row["handler_va_wave3"], hex(handler - 0x1000000) if handler else None)
        self.assertEqual(self.rows[86]["structure_input_size"], 0xffffffff)

    def test_reference_anchors_and_additional_provider_calls(self):
        anchors = self.report["legacy_cross_check"]
        self.assertEqual({int(n): value["slot"] for n, value in anchors.items()},
                         {6: 176, 8: 246, 72: 208, 74: 212})
        self.assertTrue(all(value["status"] == "match" for value in anchors.values()))
        self.assertEqual(self.rows[72]["proven_slots"], [208, 209, 210])
        self.assertEqual(self.rows[81]["proven_slots"], [217])
        self.assertEqual(self.rows[81]["direct_bl_calls"], [])
        self.assertEqual(self.rows[47]["proven_slots"], [191])
        self.assertNotIn(5, self.rows[47]["proven_slots"])
        self.assertEqual(self.rows[47]["provider_vtable_calls"][0]["loads"][0],
                         {"address": "0xfffffff005c0cf50", "word": "f9406d08"})

    def test_classification_and_sagit_coverage(self):
        counts = Counter(row["classification"] for row in self.rows)
        self.assertEqual(counts, {"null_handler": 9, "no_provider_vtable_call_seen": 15,
                                  "proven_direct_vtable_slot": 63})
        nulls = [row["selector"] for row in self.rows if row["classification"] == "null_handler"]
        self.assertEqual(nulls, [59, 60, 61, 62, 63, 64, 65, 70, 71])
        summary = self.report["summary"]
        self.assertEqual(summary["classification_counts"], {**counts, "indirect_or_multi_hop": 0})
        self.assertEqual(summary["non_null_handlers"], 78)
        self.assertEqual(summary["sagit_implemented_slots_hit"], [246])
        self.assertEqual(len(summary["sagit_unclassified_stubs_hit"]), 65)
        self.assertEqual([int(slot) for slot, row in self.report["sagit_framebuffer_slots"].items()
                          if row["status"] == "implemented"], [182, 193, 246])
        for row in self.report["proven_vtable_slots"]:
            self.assertEqual(set(row["stock_vtables"]), {"IOMobileFramebuffer", "IOMobileFramebufferLegacy"})

    def test_scan_rejects_unrelated_receivers_and_stops_at_boundaries(self):
        words = (
            0x34000041,  # CBZ w1, +8. One path skips the provider load.
            0xf9406c00,  # LDR x0, [x0, #0xd8]
            0xf9400008, 0xf942c108, 0xd63f0100, 0xd65f03c0,
            0x94000001,  # BL after RET, outside the function scan.
        )
        fake = Mock()
        fake.data = struct.pack(f"<{len(words)}I", *words)
        start = 0x1000
        fake.offset.return_value = 0
        text = self.audit["Text"](fake, (start, start + len(fake.data)))
        straight_line = text.scan(start + 4, [text.end])
        joined = text.scan(start, [text.end])
        self.assertEqual([edge["slot"] for edge in straight_line["provider_vtable_calls"]], [176])
        self.assertEqual(joined["provider_vtable_calls"], [])
        self.assertEqual(joined["unresolved_transfers"][0]["kind"], "blr")
        self.assertEqual(joined["direct_bl_calls"], [])
        cut = text.scan(start + 4, [start + 16, text.end])
        self.assertEqual(cut["provider_vtable_calls"], [])
        self.assertEqual(cut["stop_reason"], "next_known_entry")

    def test_replay_is_canonical_and_rejects_wrong_kernelcache(self):
        replay = self.audit["generate"]()
        self.assertEqual(self.audit["report_bytes"](replay), self.raw)
        wrong = Mock()
        wrong.read_bytes.return_value = b"wrong kernelcache"
        with self.assertRaisesRegex(ValueError, "kernelcache SHA-256 mismatch"):
            self.audit["generate"](wrong)


if __name__ == "__main__":
    unittest.main()
