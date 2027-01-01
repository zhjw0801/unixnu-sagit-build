#!/usr/bin/env python3
"""Audit Sagit's DMA address assumptions and test the offline ADT opt-in."""

from __future__ import annotations

import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PATCH = Path("rebased/0056-sagit-dwc3-console.patch")
REPORT = ROOT / "reports/m7f-high-ram-dma-audit.json"
VALIDATOR = ROOT / "scripts/patch-sagit-adt-memory.py"
PLAN = ROOT.parent / "docs/stage2b-ram-smp-plan.md"
INVENTORY = ROOT.parent / "docs/mi6-device-inventory.txt"
LOW_BASE, LOW_BANK_END = 0x43404000, 0x83300000
ILERTNOST_BASE = 0x44C04000
LOW_MIN, LOW_MAX, HIGH_MAX = 0x10000000, 0x3C000000, 0x80000000
ALIGNMENT, DMA_CEILING = 0x200000, 0x80000000
UPPER_BASE, UPPER_END = 0xE0600000, 0x130000000
RAMOOPS_BASE, RAMOOPS_END = 0xB0000000, 0xB0400000

DMA_RULES = (
    ("arena_and_subbuffers",
     r"\b(?:DMA_SIZE|EVENT_OFFSET|TRB_OFFSET|SETUP_OFFSET|TX_OFFSET|SMMU_L1_OFFSET) =|"
     r"static uint8_t \*?g_sagit_dwc3_dma|_Static_assert\((?:RX_OFFSET|SMMU_L1_OFFSET)|"
     r"SMMU_L2_OFFSET \+ DMA_PAGE <= DMA_SIZE|"
     r"return (?:TRB_OFFSET|start_transfer\(.*(?:SETUP|CONTROL|TX)_OFFSET)|"
     r"!start_transfer\(BULK_OUT, RX_OFFSET",
     "One 128 KiB static BSS backing array yields a 64 KiB aligned DMA arena. "
     "The event ring, four endpoint TRB slots, setup/control buffers, bulk TX/RX "
     "bounce buffers and two SMMU table pages are slices of that arena."),
    ("cpu_only_buffers",
     r"static uint8_t (?:tx|rx)_ring\[|uint8_t line_coding\[|char (?:command|reply)\[",
     "Software rings and protocol state are CPU buffers. USB transfers use the arena."),
    ("virtual_to_physical",
     r"\bkvtophys\(|uint64_t pa = 0|align_off = \(DMA_SIZE|"
     r"g_sagit_dwc3_dma = g_sagit_dwc3_dma_raw",
     "Translate raw and aligned kernel virtual addresses into uint64_t variables. "
     "Translate each arena page again to verify physical contiguity."),
    ("low_address_guard",
     r"\bcheck_dma_address\(|raw_pa == 0|0x80000000ULL|"
     r"offset < DMA_SIZE; offset \+= DMA_PAGE|DMA arena must be contiguous",
     "Reject zero/missing mappings, noncontiguous pages, a misaligned base or an "
     "arena extending past the exclusive physical limit 0x80000000. A high "
     "placement stops console startup before DMA programming."),
    ("narrowed_base",
     r"\buint32_t dma_pa;|usb\.dma_pa = \(uint32_t\)pa",
     "Store the physical base in 32 bits after the low-address guard. Removing "
     "the guard alone would still lose upper address bits above 4 GiB."),
    ("transfer_addresses",
     r"uint32_t buffer_(?:low|high);|(?:\.|->)buffer_(?:low|high)\s*=|"
     r"endpoint_command\(ep, DEP_START,|reg_write\(usb\.core, DEPCMDPAR[01]",
     "TRB payloads set buffer_low and implicitly zero buffer_high. STARTTRANSFER "
     "puts the TRB address in DEPCMDPAR1 with zero in DEPCMDPAR0."),
    ("event_ring_address",
     r"reg_write\(usb\.core, GEVNTADR(?:LO|HI)",
     "Setup programs only the low event-ring address and writes zero to GEVNTADRHI. "
     "Cleanup clears both registers."),
    ("smmu_identity_addresses",
     r"pa_bits\[|ias_enc >|uint64_t (?:dma_block|l[12]_pa) =|"
     r"uint64_t \*l[12] =|l1\[dma_block|unsigned l2_idx|l2\[l2_idx\]|"
     r"reg_write\(usb\.smmu1, cb \+ SMMU_CB_TTBR0",
     "The identity context maps one aligned 2 MiB block and splits TTBR0 into both "
     "words. Its table and block addresses are derived from the already narrowed "
     "usb.dma_pa. IAS/OAS and identity mapping require separate validation for high DMA."),
    ("other_address_handling",
     r"\(uintptr_t\)buffer|ml_io_map_unmappable\(|"
     r"reg_read\(smmu, SMMU_SGFAR|\(unsigned long long\)high << 32",
     "Cache line rounding uses virtual addresses, MMIO mapping is separate, and "
     "SMMU fault diagnostics reconstruct both 32-bit halves."),
)


def scan_dma() -> dict:
    lines = [
        (number, line[1:].strip())
        for number, line in enumerate((ROOT / PATCH).read_text().splitlines(), 1)
        if line.startswith("+") and not line.startswith("+++")
    ]
    findings = {}
    for name, pattern, explanation in DMA_RULES:
        findings[name] = {
            "finding": explanation,
            "matches": [
                {"line": number, "code": code}
                for number, code in lines if re.search(pattern, code)
            ],
        }
    findings["address_word_helpers"] = {
        "matches": [
            {"line": number, "code": code}
            for number, code in lines if re.search(r"\b(?:lower|upper)_32_bits\b", code)
        ],
    }
    return findings


def read_pan() -> dict:
    source_override = os.environ.get("UNIXNU_SRC")
    device_override = os.environ.get("UNIXNU_DEVICE")
    source = Path(source_override) if source_override else ROOT / "unixnu-src"
    device = Path(device_override) if device_override else ROOT / "unixnu-sagit"
    if not source_override and not source.is_dir():
        source = ROOT.parent / "unixnu-src"
    if not device_override and not device.is_dir():
        device = ROOT.parent / "ilertnost-unixnu-sagit"
    # Use UniXNU's actual parser and env conversion. Run with -B because the
    # source checkout may be outside this worktree.
    code = """
import json
from pathlib import Path
import sys
from types import SimpleNamespace

sys.path.insert(0, str(Path(sys.argv[1]) / "scripts"))
from unixnu.config import parse_config
from unixnu.kernel import xnu_env

source, device = map(Path, sys.argv[1:])
arch = (source / "profiles/arch/arm64/configs/common.config").read_text()
board = (device / "configs/sagit_defconfig").read_text()
# UniXNU cmd_defconfig appends the device defconfig after the profile fragments.
config = parse_config(arch + "\\n" + board)
env = xnu_env(SimpleNamespace(need_config=lambda: config, tree=device))
print(json.dumps({
    "board_defconfig_entries": [
        line.strip() for line in board.splitlines()
        if line.strip().startswith("CONFIG_XNU_NATIVE_PAN=")
    ],
    "XNU_NATIVE_PAN": env.get("XNU_NATIVE_PAN"),
}))
"""
    result = subprocess.run(
        [sys.executable, "-B", "-c", code, str(source), str(device)],
        capture_output=True, text=True, timeout=10,
    )
    if result.returncode != 0:
        raise RuntimeError(f"UniXNU PAN configuration check failed: {result.stderr.strip()}")
    return json.loads(result.stdout)


def overlaps(left: tuple[int, int], right: tuple[int, int]) -> bool:
    return max(left[0], right[0]) < min(left[1], right[1])


def report_text(dma: dict, pan: dict) -> str:
    low_window = (LOW_BASE, LOW_BASE + LOW_MAX)
    ramoops = (RAMOOPS_BASE, RAMOOPS_END)
    report = {
        "scope": "Offline source and ADT audit. No firmware memory-map dump or hardware boot.",
        "patch": PATCH.as_posix(),
        "patch_line_numbers": "One-based physical line numbers in the patch file.",
        "dma": dma,
        "memory": {
            "addresses": "All physical intervals are half-open.",
            "source": "../docs/stage2b-ram-smp-plan.md:110,123-138,153-162",
            "low_bank": {
                "range": [hex(LOW_BASE), hex(LOW_BANK_END)],
                "bytes": hex(LOW_BANK_END - LOW_BASE),
                "evidence": "Stage 2A base as reported in the plan, with PcdFdtStoreAddress "
                            "as the documented FDT cutoff.",
                "fits_1_gib": LOW_BANK_END - LOW_BASE >= 0x40000000,
            },
            "low_ram_policy": {
                "size_inclusive": [hex(LOW_MIN), hex(LOW_MAX)],
                "max_window_at_stage2a_base": list(map(hex, low_window)),
                "window_end_below_dma_limit": low_window[1] <= DMA_CEILING,
                "example_max_window_at_ilertnost_base": [
                    hex(ILERTNOST_BASE), hex(ILERTNOST_BASE + LOW_MAX),
                ],
                "placement_caveat": "The same size at the alternate reported base crosses "
                                    "the DMA ceiling. The runtime guard checks the actual arena.",
            },
            "ramoops": {
                "range": list(map(hex, ramoops)),
                "source": "../docs/mi6-device-inventory.txt:109-118",
                "overlaps_low_bank": overlaps((LOW_BASE, LOW_BANK_END), ramoops),
                "overlaps_default_max_window": overlaps(low_window, ramoops),
                "firmware_note": "build.sh:447-455 requests 0x200 pages for the 2 MiB "
                                 "console. The device inventory reports the full 4 MiB "
                                 "console and pmsg exclusion.",
            },
            "upper_bank": {
                "approximate_range": [hex(UPPER_BASE), hex(UPPER_END)],
                "evidence": "Estimated from the plan's firmware layout. Exact free runs "
                            "and placement depend on EDK2 allocations.",
                "possible_1_gib_placement": "A 1 GiB request exceeds the example low bank "
                                            "and may place the kernel BSS in upper RAM.",
                "fits_2_gib": UPPER_END - UPPER_BASE >= HIGH_MAX,
            },
            "opt_in_size_inclusive": [hex(LOW_MAX + ALIGNMENT), hex(HIGH_MAX)],
            "size_alignment": hex(ALIGNMENT),
            "hardware_prerequisite": "Keep opt-in artifacts offline until DWC3 DMA is "
                                     "decoupled from high kernel RAM and EDK2 provides "
                                     "a verified contiguous, hole-free window.",
        },
        "native_pan": {
            "target": "MSM8998 ARMv8.0",
            "source": "configs/sagit_defconfig in the build-v140 device input",
            **pan,
        },
    }
    return json.dumps(report, indent=2) + "\n"


def run_validator(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", str(VALIDATOR), *args],
        capture_output=True, text=True, timeout=10,
    )


class StaticAuditTests(unittest.TestCase):
    def test_dma_scan_covers_guard_and_address_consumers(self) -> None:
        dma = scan_dma()
        for name in (rule[0] for rule in DMA_RULES):
            self.assertTrue(dma[name]["matches"], name)
        self.assertEqual(dma["address_word_helpers"]["matches"], [])
        checks = {
            "arena_and_subbuffers": ["g_sagit_dwc3_dma_raw[DMA_SIZE * 2]", "DMA_SIZE = 0x10000U"],
            "virtual_to_physical": ["kvtophys((vm_offset_t)&g_sagit_dwc3_dma[offset]) != pa + offset"],
            "low_address_guard": ["pa > 0x80000000ULL - DMA_SIZE", "if (!check_dma_address(raw_pa, pa))"],
            "narrowed_base": ["uint32_t dma_pa;", "usb.dma_pa = (uint32_t)pa;"],
            "transfer_addresses": [".buffer_low = length == 0 ? 0 : usb.dma_pa + buffer_offset",
                                   "DEP_START, 0, usb.dma_pa + offset, 0"],
            "event_ring_address": ["GEVNTADRLO, usb.dma_pa + EVENT_OFFSET", "GEVNTADRHI, 0"],
            "smmu_identity_addresses": ["(uint64_t)usb.dma_pa + SMMU_L1_OFFSET", "(uint32_t)(l1_pa >> 32)"],
        }
        for name, fragments in checks.items():
            code = "\n".join(match["code"] for match in dma[name]["matches"])
            for fragment in fragments:
                self.assertIn(fragment, code)
        self.assertFalse(any(re.search(r"(?:\.|->)buffer_high\s*=", match["code"])
                             for match in dma["transfer_addresses"]["matches"]))
        guard_call = next(
            match["line"] for match in dma["low_address_guard"]["matches"]
            if match["code"].startswith("if (!check_dma_address(")
        )
        self.assertLess(guard_call, dma["narrowed_base"]["matches"][-1]["line"])

    def test_documented_physical_windows_and_ramoops_exclusion(self) -> None:
        plan = PLAN.read_text()
        for fragment in (f"{LOW_BASE:#x}..{LOW_BANK_END:#x}", f"{ILERTNOST_BASE:#x}",
                         f"{RAMOOPS_BASE:#x} .. {RAMOOPS_END:#x}",
                         f"~{UPPER_BASE:#x} .. {UPPER_END:#x}"):
            self.assertIn(fragment, plan.lower())
        inventory = INVENTORY.read_text()
        self.assertIn(f"ramoops/parameters/mem_address: {RAMOOPS_BASE}", inventory)
        self.assertIn(f"ramoops/parameters/mem_size: {RAMOOPS_END - RAMOOPS_BASE}", inventory)
        low_window = (LOW_BASE, LOW_BASE + LOW_MAX)
        low_bank = (LOW_BASE, LOW_BANK_END)
        ramoops = (RAMOOPS_BASE, RAMOOPS_END)
        self.assertLessEqual(low_window[1], DMA_CEILING)
        self.assertGreater(ILERTNOST_BASE + LOW_MAX, DMA_CEILING)
        self.assertLess(DMA_CEILING, LOW_BANK_END)
        self.assertFalse(overlaps(low_window, ramoops))
        self.assertFalse(overlaps(low_bank, ramoops))
        self.assertLess(LOW_BANK_END - LOW_BASE, 0x40000000)
        self.assertGreater(UPPER_BASE, DMA_CEILING)
        self.assertLess(UPPER_END - UPPER_BASE, HIGH_MAX)

    def test_native_pan_is_disabled(self) -> None:
        self.assertEqual(read_pan(), {
            "board_defconfig_entries": ["CONFIG_XNU_NATIVE_PAN=n"],
            "XNU_NATIVE_PAN": "0",
        })

    def test_report_matches_current_sources(self) -> None:
        self.assertEqual(
            REPORT.read_bytes(), report_text(scan_dma(), read_pan()).encode(),
            "Audit report is stale. Run this script with --write-report and review the diff.",
        )


class HighRamOptInTests(unittest.TestCase):
    def assert_warning(self, stderr: str) -> None:
        for text in ("warning:", "offline", "DWC3 low-address DMA", "EDK2",
                     "hole-free", "do not boot on hardware"):
            self.assertIn(text, stderr)

    def test_default_low_size_endpoints(self) -> None:
        for args, size in (
            (("--validate-s",), LOW_MIN),
            (("--validate-size",), LOW_MAX),
            (("--allow-high-ram", "--validate-size"), LOW_MAX),
        ):
            with self.subTest(args=args, size=hex(size)):
                result = run_validator(*args, hex(size))
                self.assertEqual((result.returncode, result.stdout, result.stderr),
                                 (0, f"{size:#x}\n", ""))

    def test_default_rejects_high_sizes(self) -> None:
        for size in (LOW_MAX + 1, LOW_MAX + ALIGNMENT, 0x40000000, HIGH_MAX):
            with self.subTest(size=hex(size)):
                result = run_validator("--validate-size", hex(size))
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertIn("outside Phase 2B-1 safe low-RAM bounds", result.stderr)

    def test_high_opt_in_accepts_aligned_sizes_and_warns(self) -> None:
        for size in (LOW_MAX + ALIGNMENT, 0x40000000, HIGH_MAX):
            with self.subTest(size=hex(size)):
                result = run_validator("--allow-high-ram", "--validate-size", hex(size))
                self.assertEqual((result.returncode, result.stdout), (0, f"{size:#x}\n"))
                self.assert_warning(result.stderr)

    def test_opt_in_rejects_out_of_range_and_unaligned_sizes(self) -> None:
        for size, error in (
            (LOW_MIN - ALIGNMENT, "outside"),
            (LOW_MAX + 1, "not 2 MiB"),
            (0x40000001, "not 2 MiB"),
            (HIGH_MAX + ALIGNMENT, "outside"),
        ):
            with self.subTest(size=hex(size)):
                result = run_validator("--allow-high-ram", "--validate-size", hex(size))
                self.assertEqual((result.returncode, result.stdout), (2, ""))
                self.assertIn(error, result.stderr)
        result = run_validator("--allow-high-ra", "--validate-size", "0x40000000")
        self.assertEqual(result.returncode, 2)
        self.assertIn("requires the full --allow-high-ram flag", result.stderr)

    def test_owned_memory_size_mutation_requires_opt_in(self) -> None:
        def name_property(name: bytes) -> bytes:
            return struct.pack("<32sI", b"name", len(name)) + name + b"\0" * (-len(name) % 4)

        fixture = (struct.pack("<II", 1, 1) + name_property(b"device-tree\0")
                   + struct.pack("<II", 1, 0) + name_property(b"chosen\0"))
        with tempfile.TemporaryDirectory(prefix="m7f-adt-", dir=ROOT) as temporary:
            input_adt = Path(temporary) / "input.adt"
            output_adt = Path(temporary) / "output.adt"
            input_adt.write_bytes(fixture)
            args = ("--input", str(input_adt), "--output", str(output_adt),
                    "--owned-memory-size", "0x40000000")
            denied = run_validator(*args)
            self.assertEqual(denied.returncode, 2, denied.stderr)
            self.assertFalse(output_adt.exists())
            accepted = run_validator("--allow-high-ram", *args)
            self.assertEqual(accepted.returncode, 0, accepted.stderr)
            self.assert_warning(accepted.stderr)
            result = run_validator("--input", str(output_adt), "--inspect")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("darwinboot-memory-size: 0x40000000\n", result.stdout)
            self.assertEqual(input_adt.read_bytes(), fixture)


if __name__ == "__main__":
    if sys.argv[1:] == ["--write-report"]:
        REPORT.write_bytes(report_text(scan_dma(), read_pan()).encode())
    else:
        unittest.main(verbosity=2)
