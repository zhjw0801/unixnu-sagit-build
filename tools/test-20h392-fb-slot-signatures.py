#!/usr/bin/env python3
"""Check the 20H392 framebuffer ABI report against the pinned bytes and LLVM."""

from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile
from types import SimpleNamespace
import unittest


ROOT = Path(__file__).resolve().parents[1]
AUDIT = ROOT / "tools/audit-20h392-fb-slot-signatures.py"
REPORT = ROOT / "reports/m8-pre-20h392-fb-slot-signatures.json"
PRIOR = ROOT / "reports/m8-pre-20h392-fb-selectors.json"
KERNEL = ROOT.parent / "artifacts/local-mac-inputs/ipsw/20H392/kernelcache.decompressed"
KERNEL_HASH = "ae36144edbd1aebce562b662ed0c19053c95026d0950eeab5c9e695fe72e2f71"
PRIOR_HASH = "72abe8cdcdfeed1f36b3a9d662804630409ab6249fa046aca0eb6a5100d7068d"
FIELDS = (
    "checkScalarInputCount", "checkStructureInputSize",
    "checkScalarOutputCount", "checkStructureOutputSize",
)


class KernelBytes:
    """Independent file-backed VM address translation from the top-level Mach-O."""

    def __init__(self, data):
        magic, = struct.unpack_from("<I", data)
        if magic != 0xfeedfacf:
            raise ValueError("expected a little-endian Mach-O 64")
        self.data = data
        self.segments = []
        count, = struct.unpack_from("<I", data, 16)
        cursor = 32
        for _ in range(count):
            command, size = struct.unpack_from("<II", data, cursor)
            if command == 0x19:
                _, address, _, file_offset, file_size = struct.unpack_from("<16s4Q", data, cursor + 8)
                self.segments.append((address, file_offset, file_size))
            cursor += size

    def read(self, address, size):
        for vm, file_offset, file_size in self.segments:
            if vm <= address and address + size <= vm + file_size:
                start = file_offset + address - vm
                return self.data[start:start + size]
        raise ValueError(f"address {address:#x} is outside file-backed segments")


def instruction_rows(data):
    if isinstance(data, dict):
        if {"address", "word", "asm"} <= data.keys():
            yield data
        for child in data.values():
            yield from instruction_rows(child)
    if isinstance(data, list):
        for child in data:
            yield from instruction_rows(child)


class SlotSignaturesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stock = KernelBytes(KERNEL.read_bytes())
        cls.previous = PRIOR.read_bytes()
        cls.payload = REPORT.read_bytes()
        cls.report = json.loads(cls.payload)
        cls.selectors = cls.report["selectors"]
        cls.slots = {row["slot"]: row for row in cls.report["family_vtable_slots"]}

    def test_input_hashes_and_flags(self):
        self.assertEqual(hashlib.sha256(self.stock.data).hexdigest(), KERNEL_HASH)
        self.assertEqual(hashlib.sha256(self.previous).hexdigest(), PRIOR_HASH)
        self.assertEqual(self.report["kernelcache"]["sha256"], KERNEL_HASH)
        self.assertEqual(self.report["selector_reference"]["sha256"], PRIOR_HASH)
        legacy = ROOT / self.report["legacy_map"]["path"]
        self.assertEqual(hashlib.sha256(legacy.read_bytes()).hexdigest(), self.report["legacy_map"]["sha256"])
        self.assertIs(self.report["runtime_verified"], False)
        self.assertIs(self.report["device_tested"], False)
        self.assertIs(self.report["static_analysis_only"], True)

    def test_bad_pins_fail_before_analysis(self):
        generate = runpy.run_path(str(AUDIT))["generate"]
        changed = SimpleNamespace(name="modified_input", read_bytes=lambda: b"modified")
        with self.assertRaisesRegex(ValueError, "modified_input SHA-256 mismatch"):
            generate(changed, PRIOR)
        with self.assertRaisesRegex(ValueError, "modified_input SHA-256 mismatch"):
            generate(KERNEL, changed)

    def test_dispatch_descriptors_and_pointer_roundtrip(self):
        prior = json.loads(self.previous)["selectors"]
        self.assertEqual([r["selector"] for r in self.selectors], list(range(87)))
        table = self.report["dispatch_table"]
        self.assertEqual((table["address"], table["descriptor_size"], table["count"]),
                         ("0xfffffff006decf58", 24, 87))
        self.assertEqual([(f["name"], f["offset"], f["size"]) for f in table["fields"]],
                         [("function", 0, 8)] + [(name, 8 + 4 * i, 4) for i, name in enumerate(FIELDS)])
        self.assertEqual(self.report["pointer_layout"]["encoding"], "materialized_unslid_va_or_zero")
        for image in self.report["pointer_layout"]["mach_o"].values():
            self.assertIs(image["LC_DYLD_CHAINED_FIXUPS_present"], False)
            self.assertFalse(any(image["thread_starts_section_sizes"]))
            self.assertFalse(any(image["dyld_info_rebase_sizes"]))

        for selector, row in enumerate(self.selectors):
            with self.subTest(selector=selector):
                start = 0xfffffff006decf58 + 24 * selector
                raw = self.stock.read(start, 24)
                handler, *checks = struct.unpack("<Q4I", raw)
                self.assertEqual(row["entry_address"], hex(start))
                self.assertEqual(row["raw_descriptor_hex"], raw.hex())
                self.assertEqual(int(row["function_pointer_raw_u64"], 16), handler)
                self.assertEqual(row["handler_va_unslid"], hex(handler) if handler else None)
                self.assertEqual(row["handler_va_wave3"], hex(handler - 0x1000000) if handler else None)
                self.assertEqual([row[key] for key in FIELDS], checks)
                self.assertEqual(row["variable_check_fields"], [key for key, check in zip(FIELDS, checks)
                                                                if check == 0xffffffff])
                for key in ("classification", "proven_slots"):
                    self.assertEqual(row[key], prior[selector][key])
                self.assertEqual(bool(row["disassembly_keys"]), bool(handler))
                self.assertEqual(row["proven_slots"], sorted({c["slot"] for c in row["provider_vtable_calls"]}))
        self.assertEqual(self.selectors[86]["variable_check_fields"], ["checkStructureInputSize"])
        self.assertEqual(table["variable_check"]["raw_u32"], 0xffffffff)

    def test_selector_anchors(self):
        anchors = {
            6: ([3, 0, 0, 0], [176], "0xfffffff005c0bf5c"),
            8: ([0, 0, 2, 0], [246], "0xfffffff005c0c0d0"),
            72: ([4, 0, 0, 0], [208, 209, 210], "0xfffffff005c0cad8"),
            74: ([1, 0, 1, 64], [212], "0xfffffff005c0cc5c"),
        }
        for selector, (counts, slots, callsite) in anchors.items():
            with self.subTest(selector=selector):
                row = self.selectors[selector]
                self.assertEqual([row[key] for key in FIELDS], counts)
                self.assertEqual(row["proven_slots"], slots)
                call = next(c for c in row["provider_vtable_calls"] if c["address"] == callsite)
                self.assertEqual(call["slot"], slots[0])
                self.assertEqual(call["vptr_byte_offset"], 8 * slots[0])
                self.assertEqual(self.report["selector_anchor_cross_checks"][str(selector)]["callsite"], callsite)
                link = call["handler_bl"]
                displacement, = struct.unpack("<i", self.stock.read(int(link["address"], 16), 4))
                displacement = (displacement << 6 & 0xffffffff)
                if displacement & 0x80000000:
                    displacement -= 0x100000000
                target = int(link["address"], 16) + (displacement >> 4)
                self.assertEqual(call["wrapper_entry"], hex(target))
        labels = self.selectors[8]["semantic_evidence"]["literal_references"]
        self.assertEqual([row["string"] for row in labels], ["width", "height"])

    def test_family_slots_and_sagit_anchors(self):
        self.assertEqual(list(self.slots), list(range(168, 252)))
        stock = self.report["stock_base_vtable"]
        self.assertEqual(stock["vptr"], "0xfffffff006ded7f0")
        table = self.stock.read(int(stock["vptr"], 16), 252 * 8)
        self.assertEqual(hashlib.sha256(table).hexdigest(), stock["vtable_sha256"])
        for slot, row in self.slots.items():
            with self.subTest(slot=slot):
                delta = slot * 8
                self.assertEqual(row["byte_offset"], delta)
                self.assertEqual(row["entry_address"], hex(0xfffffff006ded7f0 + delta))
                target, = struct.unpack_from("<Q", table, delta)
                self.assertEqual(row["target_va_unslid"], hex(target))
                self.assertTrue(1 <= len(row["disassembly"]) <= 24)
                self.assertEqual(row["disassembly"][0]["address"], hex(target))
                self.assertEqual(row["selectors"], [r["selector"] for r in self.selectors if slot in r["proven_slots"]])

        self.assertEqual(Counter(row["classification"] for row in self.slots.values()),
                         {"pure_virtual_or_panic": 77, "returns_constant": 5, "stack_only_return": 2})
        constants = {225: "0xe00002c7", 248: "0x0", 249: "0x7", 250: "0x1", 251: "0x11"}
        self.assertEqual({n: row["constant"] for n, row in self.slots.items() if "constant" in row}, constants)
        self.assertEqual(self.slots[225]["constant_name"], "kIOReturnUnsupported")
        implemented = {n: row["sagit"]["source_method"] for n, row in self.slots.items()
                       if row["sagit"]["status"] == "implemented"}
        self.assertEqual(implemented, {182: "beforeExternalMethod", 193: "releaseClientState",
                                       246: "getDisplayDimensions"})
        for slot in implemented:
            self.assertEqual(self.slots[slot]["target_va_unslid"], "0xfffffff00770ace4")
        self.assertEqual(self.slots[182]["selectors"], [])
        self.assertEqual(self.slots[182]["other_callsite"]["callsite"], "0xfffffff005c0d328")
        self.assertEqual(self.slots[193]["selectors"], [])
        self.assertEqual(self.slots[193]["other_callsite"]["callsite"], "0xfffffff005c0b804")
        self.assertEqual(self.slots[246]["selectors"], [8])

    def test_all_disassembly_words_match_kernel(self):
        for row in instruction_rows(self.report):
            expected, = struct.unpack("<I", self.stock.read(int(row["address"], 16), 4))
            self.assertEqual(row["word"], f"{expected:08x}", row["address"])
        for row in self.selectors:
            bodies = {k: self.report["function_disassembly"][k]["instructions"]
                      for k in row["disassembly_keys"]}
            for call in row["provider_vtable_calls"]:
                instructions = {insn["address"]: insn for insn in bodies[call["disassembly_key"]]}
                self.assertEqual(instructions[call["address"]]["word"], call["word"])
                for load in call["loads"]:
                    self.assertEqual(instructions[load["address"]]["word"], load["word"])

    def test_independent_llvm_callsite_double_check(self):
        cases = (
            (6, 0xfffffff005c0bf5c, 0x580, ["ldr x8, [sp, #0x8]", "str w0, [sp, #0x10]"]),
            (8, 0xfffffff005c0c0d0, 0x7b0, ["mov w0, #0x0"]),
            (72, 0xfffffff005c0cad8, 0x680, ["str w0, [sp, #0x14]"]),
            (72, 0xfffffff005c0cb24, 0x690, ["str w0, [sp, #0x14]"]),
            (72, 0xfffffff005c0cb68, 0x688, ["stur w0, [x29, #-0x4]"]),
            (74, 0xfffffff005c0cc5c, 0x6a0, ["str w0, [sp, #0x8]"]),
        )
        for selector, pc, slot_offset, following in cases:
            with self.subTest(selector=selector, pc=hex(pc)):
                size = 6 + len(following)
                words = struct.unpack(f"<{size}I", self.stock.read(pc - 20, 4 * size))
                with tempfile.TemporaryDirectory(prefix="m8-fb-slot-test-") as directory:
                    source = Path(directory) / "reference.s"
                    obj = source.with_suffix(".o")
                    source.write_text(".text\n" + "".join(f".long 0x{word:08x}\n" for word in words),
                                      encoding="ascii")
                    subprocess.run(["clang", "-target", "arm64-apple-macos", "-c", source, "-o", obj],
                                   check=True, capture_output=True, text=True)
                    output = subprocess.run(["objdump", "-d", obj], check=True, capture_output=True,
                                            text=True).stdout

                decoded = []
                for line in output.splitlines():
                    item = re.match(r"\s*[0-9a-f]+:\s+([0-9a-f]{8})\s+(.+)$", line)
                    if item:
                        decoded.append((item[1], " ".join(item[2].split(";")[0].split())))
                self.assertEqual([int(word, 16) for word, _ in decoded], list(words))
                self.assertEqual([asm for _, asm in decoded[3:]],
                                 ["ldr x8, [x0]", f"ldr x8, [x8, #{slot_offset:#x}]", "blr x8", *following])
                call = next(c for c in self.selectors[selector]["provider_vtable_calls"] if c["address"] == hex(pc))
                body = self.report["function_disassembly"][call["disassembly_key"]]["instructions"]
                output_window = [(insn["word"], insn["asm"]) for insn in body
                                 if pc - 20 <= int(insn["address"], 16) <= pc + 4 * len(following)]
                self.assertEqual(output_window, decoded)
        call = self.selectors[8]["provider_vtable_calls"][0]
        body = self.report["function_disassembly"][call["disassembly_key"]]["instructions"]
        self.assertIn("ldr x1, [sp, #0x10]", [row["asm"] for row in body])
        self.assertIn("ldr x2, [sp, #0x8]", [row["asm"] for row in body])

    def test_candidates_and_reproducible_report(self):
        candidates = self.report["next_implementation_candidates"]
        self.assertEqual(len(candidates), 49)
        self.assertEqual([row["selector"] for row in candidates[:3]], [26, 79, 85])
        self.assertEqual([r["sort_key"] for r in candidates], sorted(r["sort_key"] for r in candidates))
        self.assertNotIn(86, {row["selector"] for row in candidates})
        for candidate in candidates:
            row = self.selectors[candidate["selector"]]
            self.assertFalse(row["variable_check_fields"])
            self.assertEqual(candidate["dispatch_checks"], [row[name] for name in FIELDS])
            self.assertEqual(candidate["required_sagit_stub_slots"], [
                n for n in row["proven_slots"] if self.slots[n]["sagit"]["status"] == "unclassified_stub"
            ])
        audit = runpy.run_path(str(AUDIT))
        generated = audit["REFERENCE"]["report_bytes"](audit["generate"]())
        self.assertEqual(generated, self.payload)


if __name__ == "__main__":
    unittest.main()
