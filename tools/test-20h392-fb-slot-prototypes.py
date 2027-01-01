#!/usr/bin/env python3
"""Cross-check the offline framebuffer prototype report against its pinned inputs."""

from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
AUDIT = ROOT / "tools/audit-20h392-fb-slot-prototypes.py"
REPORT = ROOT / "reports/m8-pre-20h392-fb-slot-prototypes.json"
PRIOR = ROOT / "reports/m8-pre-20h392-fb-slot-signatures.json"
KERNEL = ROOT.parent / "artifacts/local-mac-inputs/ipsw/20H392/kernelcache.decompressed"
KERNEL_HASH = "ae36144edbd1aebce562b662ed0c19053c95026d0950eeab5c9e695fe72e2f71"
PRIOR_HASH = "ce597dad5112cb6c1ec47fd7dc5263c9cb67e76b4f50e5dcb644631cf6621d14"
WARNING = "IOMFB: WARNING: reserved user client function called\n"


class KernelBytes:
    def __init__(self, data):
        self.data = data
        magic, _, _, _, count = struct.unpack_from("<5I", data)
        if magic != 0xfeedfacf:
            raise ValueError("expected a little-endian 64-bit Mach-O")
        self.segments = []
        cursor = 32
        for _ in range(count):
            command, size = struct.unpack_from("<II", data, cursor)
            if command == 0x19:
                _, address, vmsize, offset, filesize, _, prot = struct.unpack_from(
                    "<16s4Q2I", data, cursor + 8,
                )
                self.segments.append((address, offset, min(vmsize, filesize), prot))
            cursor += size

    def offset(self, address, size, executable=False):
        matches = [offset + address - vm for vm, offset, length, prot in self.segments
                   if vm <= address and address + size <= vm + length and (not executable or prot & 4)]
        if len(matches) != 1:
            raise ValueError(f"address {address:#x} does not map uniquely")
        return matches[0]


class SlotPrototypesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kernel = KernelBytes(KERNEL.read_bytes())
        cls.prior_bytes = PRIOR.read_bytes()
        cls.prior = json.loads(cls.prior_bytes)
        cls.report_bytes = REPORT.read_bytes()
        cls.report = json.loads(cls.report_bytes)
        cls.selectors = cls.report["selectors"]
        cls.slots = {s["slot"]: s for s in cls.report["provider_slots"]}

    def assert_instruction(self, row):
        pc = int(row["address"], 16)
        offset = self.kernel.offset(pc, 4, executable=True)
        word, = struct.unpack_from("<I", self.kernel.data, offset)
        self.assertEqual(row["word"], f"{word:08x}")
        return word

    def test_input_hashes_and_flags(self):
        self.assertEqual(hashlib.sha256(self.kernel.data).hexdigest(), KERNEL_HASH)
        self.assertEqual(hashlib.sha256(self.prior_bytes).hexdigest(), PRIOR_HASH)
        self.assertEqual(self.report["kernelcache"]["sha256"], KERNEL_HASH)
        self.assertEqual(self.report["slot_signatures"]["sha256"], PRIOR_HASH)
        self.assertIs(self.report["static_analysis_only"], True)
        self.assertIs(self.report["runtime_verified"], False)
        self.assertIs(self.report["device_tested"], False)

    def test_all_selectors_slots_and_callsites(self):
        self.assertEqual([row["selector"] for row in self.selectors], list(range(87)))
        original = {(row["selector"], call["address"]): call["slot"]
                    for row in self.prior["selectors"] for call in row["provider_vtable_calls"]}
        actual = {(call["selector"], call["call"]["address"]): slot
                  for slot, row in self.slots.items() for call in row["callsites"]}
        self.assertEqual(len(actual), 70)
        self.assertEqual(sum(len(s["callsites"]) for s in self.slots.values()), 70)
        self.assertEqual(actual, original)
        self.assertEqual(len(self.slots), 66)
        self.assertEqual(list(self.slots), sorted(set(original.values())))
        for row, old in zip(self.selectors, self.prior["selectors"]):
            self.assertEqual(row["proven_slots"], old["proven_slots"])
            self.assertEqual(row["handler_va_unslid"], old["handler_va_unslid"])
            self.assertEqual(row["scanned_functions"], old["disassembly_keys"])
            if old["classification"] == "null_handler":
                self.assertEqual(row["provenance"], "null_handler")
        for slot, row in self.slots.items():
            hits = [selector for selector in self.selectors if slot in selector["proven_slots"]]
            self.assertEqual(row["selectors"], [s["selector"] for s in hits])
            self.assertEqual(row["literal_string_anchors"], [
                {"selector": s["selector"], "strings": s["literal_strings"]}
                for s in hits if s["literal_strings"]
            ])
            self.assertIs(row["derived_from_callsite_only"], True)
            self.assertEqual(row["observed_abi_pattern"],
                             " | ".join(sorted({c["observed_abi_pattern"] for c in row["callsites"]})))

    def test_literal_bytes_and_anchors(self):
        for index, slots, needles in (
            (3, [174, 240], ("default_fb_surface", "No Default FB Surface found")),
            (47, [191], ("hdcp_send_request",)),
            (48, [192], ("hdcp_get_reply",)),
            (78, [222], ("isSetBlockEnumAllowed",)),
        ):
            with self.subTest(selector=index):
                selector = self.selectors[index]
                self.assertEqual(selector["proven_slots"], slots)
                self.assertEqual(selector["provenance"], "literal_string_evidenced")
                for needle in needles:
                    self.assertTrue(any(needle in text for text in selector["literal_strings"]), needle)
        for selector in self.selectors:
            seen = set()
            for ref in selector["literal_references"]:
                page, add = ref["instructions"]
                a, b = self.assert_instruction(page), self.assert_instruction(add)
                self.assertEqual(a & 0x9f000000, 0x90000000)
                self.assertEqual(b & 0xff800000, 0x91000000)
                self.assertEqual(a & 31, (b >> 5) & 31)
                pc = int(page["address"], 16)
                imm21 = ((a >> 5) & 0x7ffff) * 4 + ((a >> 29) & 3)
                if imm21 & (1 << 20):
                    imm21 -= 1 << 21
                add_imm = ((b >> 10) & 4095) << (12 if b & (1 << 22) else 0)
                address = ((pc // 4096) + imm21) * 4096 + add_imm
                raw = ref["string"].encode("ascii") + b"\0"
                offset = self.kernel.offset(address, len(raw))
                self.assertEqual(hex(address), ref["string_address"])
                self.assertEqual(offset, ref["file_offset"])
                self.assertEqual(self.kernel.data[offset:offset + len(raw)], raw)
                self.assertIn(ref["function_entry"], selector["scanned_functions"])
                seen.add(ref["string"])
            self.assertEqual(selector["literal_strings"], sorted(seen))

    def test_entitlements_and_client_type(self):
        expected = {i: "com.apple.private.gain-map-access" for i in (5, 68, 86)}
        expected[78] = "com.apple.private.iomfb.set-block"
        expected[83] = "com.apple.private.allow-explicit-graphics-priority"
        self.assertEqual({s["selector"]: s["entitlement_strings"] for s in self.selectors
                          if s["entitlement_strings"]}, {i: [name] for i, name in expected.items()})
        for index, name in expected.items():
            gate, = self.selectors[index]["entitlement_gates"]
            self.assertEqual(gate["entitlement"], name)
            self.assertEqual(gate["entitlement_import"]["symbol"],
                             "__ZN12IOUserClient21copyClientEntitlementEP4taskPKc")
            self.assertEqual(self.assert_instruction(gate["helper_result_test"]) & 0x7f00001f,
                             0x37000000)
            for instruction in gate["argument_transfer"]:
                self.assert_instruction(instruction)
        self.assertEqual([s["selector"] for s in self.selectors if s["client_type_gates"]], [78])
        gate, = self.selectors[78]["client_type_gates"]
        self.assertEqual(gate["field_offset"], "0x104")
        self.assertEqual([c["immediate"] for c in gate["observed_comparisons"]], [1, 2])
        self.assertIn(0xb9410502, [self.assert_instruction(row) for row in gate["field_transfer"]])
        for compare in gate["observed_comparisons"]:
            word = self.assert_instruction(compare["instructions"][1])
            self.assertEqual((word >> 10) & 4095, compare["immediate"])

    def test_reserved_handlers(self):
        logged, direct = "0xfffffff005c0f2d0", "0xfffffff005c0f208"
        rows = [s for s in self.selectors if s["handler_va_unslid"] == logged]
        self.assertEqual(len(rows), 14)
        self.assertTrue(all(WARNING in s["literal_strings"] for s in rows))
        self.assertEqual(self.selectors[75]["handler_va_unslid"], direct)
        self.assertEqual([s["selector"] for s in self.selectors if s["handler_va_unslid"] == direct], [75])
        for selector in [*rows, self.selectors[75]]:
            self.assertEqual(selector["provenance"], "reserved_unsupported")
            self.assertEqual(selector["reserved_handler"], selector["handler_va_unslid"])
        for handler, behavior in ((logged, "log_then_return"), (direct, "direct_return")):
            result = self.report["reserved_handlers"][handler]
            self.assertEqual(result["behavior"], behavior)
            raw = [self.assert_instruction(row) for row in result["return_evidence"]]
            self.assertEqual(raw[:2], [0x528058e0, 0x72bc0000])
            self.assertEqual(raw[-1], 0xd65f03c0)
            self.assertEqual(result["return_u32"], "0xe00002c7")
        result = self.report["reserved_handlers"][logged]
        self.assertEqual(result["warning_reference"]["string"], WARNING)
        self.assertEqual(result["log_import"]["symbol"], "_IOLog")
        self.assertEqual(self.assert_instruction(result["log_call"]) >> 26, 0b100101)

    def test_argument_registers_and_return_evidence(self):
        for slot, row in self.slots.items():
            for call in row["callsites"]:
                with self.subTest(slot=slot, pc=call["call"]["address"]):
                    self.assertIs(call["derived_from_callsite_only"], True)
                    self.assertEqual(self.assert_instruction(call["call"]), 0xd63f0100)
                    body = self.prior["function_disassembly"][call["function_entry"]]["instructions"]
                    pc = int(call["call"]["address"], 16)
                    start = int(call["block_start"], 16)
                    last = {}
                    for instruction in body:
                        address = int(instruction["address"], 16)
                        if not start <= address < pc:
                            continue
                        op = instruction["asm"].split()[0]
                        self.assertNotIn(op, ("b", "bl", "blr", "tbz", "tbnz", "ret"))
                        dest = re.match(r"\w+ ([wx])([1-7])(?:,|$)", instruction["asm"])
                        if dest and not op.startswith("st"):
                            last["x" + dest[2]] = (instruction, "w32" if dest[1] == "w" else "x64")
                    self.assertEqual(call["arguments"].keys(), last.keys())
                    for reg, arg in call["arguments"].items():
                        self.assertEqual((arg["instruction"], arg["register_width"]), last[reg])
                        self.assert_instruction(arg["instruction"])
                        if "immediate" in arg:
                            for instruction in arg["immediate_instructions"]:
                                self.assert_instruction(instruction)
                    for instruction in call["return_evidence"]:
                        self.assert_instruction(instruction)
                    if forwarded := call.get("forwarded_to_handler"):
                        self.assert_instruction(forwarded["call"])
                        for instruction in forwarded["return_evidence"]:
                            self.assert_instruction(instruction)
        self.assertEqual(self.slots[174]["observed_abi_pattern"], "slot174(w32, w32) -> w32")
        args = [call["arguments"]["x1"] for call in self.slots[215]["callsites"]]
        self.assertEqual({(a["width"], a["register_width"], a["immediate"]) for a in args},
                         {("immediate", "w32", 0), ("immediate", "w32", 1)})
        self.assertTrue(all(c["return_use"] == "ignored_or_overwritten" for c in self.slots[169]["callsites"]))
        self.assertEqual(self.slots[184]["callsites"][0]["return_use"], "tested_bool_tbz_tbnz")
        self.assertEqual(self.slots[192]["callsites"][0]["arguments"]["x2"]["width"], "stack_ptr")
        self.assertEqual(self.slots[222]["callsites"][0]["arguments"]["x7"]["source_register_width"], "w32")
        self.assertEqual(self.slots[239]["callsites"][0]["return_use"], "stored_or_returned_x64")
        ret247 = self.slots[247]["callsites"][0]
        self.assertEqual(ret247["return_use"], "stored_or_returned_w32")
        self.assertIn("sxtw x8, w8", [row["asm"] for row in ret247["return_evidence"]])

    def test_summary_counts(self):
        summary = self.report["summary"]
        calls = [call for row in self.slots.values() for call in row["callsites"]]
        self.assertEqual(summary["selector_count"], 87)
        self.assertEqual(summary["provider_slot_count"], 66)
        self.assertEqual(summary["callsite_count"], 70)
        self.assertEqual(summary["selector_provenance_counts"],
                         Counter(row["provenance"] for row in self.selectors))
        self.assertEqual(summary["return_use_counts"], Counter(call["return_use"] for call in calls))

    def test_double_run_reproducible(self):
        with tempfile.TemporaryDirectory(prefix="20h392-slot-prototype-test-") as td:
            paths = [Path(td) / name for name in ("first.json", "second.json")]
            for path in paths:
                proc = subprocess.run([sys.executable, "-B", str(AUDIT), "--output", str(path)],
                                      cwd=ROOT, capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(paths[0].read_bytes(), paths[1].read_bytes())
            self.assertEqual(paths[0].read_bytes(), self.report_bytes)

    def test_bad_input_hash_fails_loudly(self):
        with tempfile.TemporaryDirectory(prefix="20h392-slot-prototype-bad-pin-") as td:
            bad = Path(td) / "wrong-input"
            bad.write_bytes(b"deliberately wrong")
            output = Path(td) / "report.json"
            for arg in ("--kernelcache", "--signatures"):
                with self.subTest(input=arg):
                    proc = subprocess.run([sys.executable, "-B", str(AUDIT), arg, str(bad),
                                           "--output", str(output)], cwd=ROOT, capture_output=True, text=True)
                    self.assertEqual(proc.returncode, 1)
                    self.assertIn("wrong-input SHA-256 mismatch", proc.stderr)
                    self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
