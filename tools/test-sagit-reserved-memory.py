#!/usr/bin/env python3
"""Verify the checked-in Sagit reserved-memory audit against its source files."""

import hashlib
import json
from pathlib import Path
import runpy
import unittest


ROOT = Path(__file__).resolve().parents[1]
AUDIT = ROOT / "tools/audit-sagit-reserved-memory.py"
REPORT = ROOT / "reports/sagit-reserved-memory-audit-20270101.json"
DTS_PATHS = {
    "../xiahaor-unixnu-sagit/dts/sagit.dts",
    "../ilertnost-unixnu-sagit/dts/sagit.dts",
}


class ReservedMemoryAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.audit = runpy.run_path(str(AUDIT))
        cls.report_bytes = REPORT.read_bytes()
        cls.report = json.loads(cls.report_bytes)

    def test_report_generation_is_byte_identical(self):
        generate = self.audit["report_bytes"]
        self.assertEqual(generate(), generate())
        self.assertEqual(generate(), self.report_bytes)

    def test_all_input_sha256s_match_disk(self):
        hashes = self.report["input_sha256"]
        self.assertEqual(set(hashes), DTS_PATHS | {
            "../docs/mi6-device-inventory.txt",
            "../worktree-ag-m7f-smp-ram/reports/m7f-real-device-readiness-20270101.json",
            "../worktree-ag-m7f-smp-ram/reports/m7f-high-ram-dma-audit.json",
        })
        for path, digest in hashes.items():
            with self.subTest(path=path):
                self.assertEqual(hashlib.sha256((ROOT / path).read_bytes()).hexdigest(), digest)

    def test_inventory_includes_all_fixed_and_size_only_nodes(self):
        real = self.report["real_device_reserved_memory"]
        self.assertEqual((real["node_count"], real["fixed_region_count"],
                          real["size_only_node_count"]), (14, 9, 5))
        nodes = real["nodes"]
        sizes = {name: node["size_bytes"] for name, node in nodes.items()
                 if node["property"] == "size"}
        self.assertEqual(sizes, {
            "adsp_region": 0x00800000,
            "linux,cma": 0x02000000,
            "qseecom_region": 0x01400000,
            "secure_region": 0x05c00000,
            "sp_region": 0x00800000,
        })
        self.assertTrue(all(nodes[name]["base"] is None for name in sizes))
        self.assertEqual(nodes["splash_region@9d600000"]["dt_bytes_hex"],
                         "000000009d4000000000000002400000")

    def test_eight_of_nine_identical_and_exact_splash_drift(self):
        self.assertEqual(set(self.report["dts_sources"]), DTS_PATHS)
        real = self.report["real_device_reserved_memory"]["nodes"]
        for path, port in self.report["dts_sources"].items():
            with self.subTest(path=path):
                comparison = port["comparison"]
                self.assertEqual(len(port["reserved_memory_reg"]), 9)
                self.assertEqual(comparison["fixed_region_count"], 9)
                self.assertEqual(comparison["identical_reg_count"], 8)
                expected = {name.replace("@0x", "@") for name, node in real.items()
                            if node["property"] == "reg"} - {"splash_region@9d600000"}
                self.assertEqual(set(comparison["identical_reg_nodes"]), expected)
                for name in expected:
                    source_name = ("pil_adsp_region@0x8b200000"
                                   if name == "pil_adsp_region@8b200000" else name)
                    region = port["reserved_memory_reg"][name]
                    self.assertEqual(region, {key: real[source_name][key] for key in region})
                splash = comparison["splash_discrepancy"]
                self.assertEqual(splash["real"], {
                    "base": "0x9d400000", "end_exclusive": "0x9f800000",
                    "size_bytes": 0x02400000,
                })
                self.assertEqual(splash["dts"], {
                    "base": "0x9d600000", "end_exclusive": "0x9fa00000",
                    "size_bytes": 0x02400000,
                })
                self.assertEqual(splash["dts_base_minus_real_bytes"], 0x200000)
                self.assertEqual(splash["real_only"], [{
                    "base": "0x9d400000", "end_exclusive": "0x9d600000", "size_bytes": 0x200000,
                }])
                self.assertEqual(splash["dts_only"], [{
                    "base": "0x9f800000", "end_exclusive": "0x9fa00000", "size_bytes": 0x200000,
                }])

    def test_gop_framebuffer_uncovered_bytes(self):
        gop = self.report["gop_framebuffer"]
        self.assertEqual((gop["base"], gop["end_exclusive"], gop["size_bytes"]),
                         ("0x9d400000", "0x9dbe9000", 8_294_400))
        captured = gop["real_device_coverage"]
        self.assertEqual((captured["covered_bytes"], captured["uncovered_bytes"]),
                         (8_294_400, 0))
        self.assertTrue(captured["fully_covered"])
        for path, port in self.report["dts_sources"].items():
            with self.subTest(path=path):
                coverage = port["framebuffer_coverage"]
                self.assertEqual((coverage["covered_bytes"], coverage["uncovered_bytes"]),
                                 (6_197_248, 2_097_152))
                self.assertEqual(coverage["uncovered_ranges"], [{
                    "base": "0x9d400000", "end_exclusive": "0x9d600000", "size_bytes": 2_097_152,
                }])

    def test_owned_memory_placement_and_fix_flags(self):
        assessment = self.report["m7f_owned_memory"]
        self.assertFalse(assessment["upper_bank_fits_2_gib_by_documented_bounds"])
        checks = assessment["checks"]
        self.assertEqual([row["owned_size_mib"] for row in checks], [896, 960, 2048])
        for row, end, overlap in zip(checks,
                                     ("0x7cc04000", "0x80c04000", "0xc4c04000"),
                                     (0, 0, 0x02400000)):
            with self.subTest(size_mib=row["owned_size_mib"]):
                self.assertIsNone(row["actual_base"])
                self.assertIsNone(row["actual_splash_overlap_bytes"])
                example = row["example_at_0x44c04000"]
                self.assertEqual(example["window"]["base"], "0x44c04000")
                self.assertEqual(example["window"]["end_exclusive"], end)
                self.assertEqual(example["splash_overlap_bytes"], overlap)
        self.assertEqual(checks[-1]["staged_candidates"], [])
        self.assertEqual(self.report["recommended_dts_line"],
                         "splash_region@9d400000 { reg = <0x0 0x9d400000 0x0 0x02400000>; no-map; };")
        self.assertIs(self.report["real_device_dts_verified"], True)
        self.assertIs(self.report["external_dts_modified"], False)
        self.assertIs(self.report["device_tested_with_fix"], False)


if __name__ == "__main__":
    unittest.main()
