#!/usr/bin/env python3
"""Audit Sagit's DMA addressing and test the offline ADT opt-in."""

from __future__ import annotations

import json
import os
import re
import shutil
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
     r"\b(?:check_dma_address|dma_addr_allowed)\(|raw_pa == 0|pa \+ size > pa|"
     r"0x80000000ULL|offset < DMA_SIZE; offset \+= DMA_PAGE|DMA arena must be",
     "Reject zero/missing mappings, noncontiguous pages, a misaligned base or an "
     "overflowing arena in both modes. Default placement requires 64 KiB "
     "alignment and the entire arena must fit below 0x80000000."),
    ("dma64_opt_in",
     r"int allow_dma64 = 0|sagit_dwc3_dma64|allow_dma64 == 1",
     "Only sagit_dwc3_dma64=1 lifts the 2 GiB ceiling and accepts 16 KiB "
     "alignment. Allocation still targets 64 KiB alignment, and the SMMU "
     "checks still apply."),
    ("physical_base",
     r"\buint64_t dma_pa;|usb\.dma_pa = pa;",
     "Store the validated physical base as uint64_t."),
    ("address_word_helpers",
     r"^dma_(?:lo|hi)\(|return \(uint32_t\)\(pa (?:&|>>)",
     "The host C test compiles the driver's address split and guard for low, "
     "high 32-bit, and above-4-GiB addresses, plus invalid inputs."),
    ("transfer_addresses",
     r"uint64_t (?:buffer|trb)_pa =|uint32_t buffer_(?:low|high);|"
     r"(?:\.|->)buffer_(?:low|high)\s*=|endpoint_command\(ep, DEP_START,|"
     r"reg_write\(usb\.core, DEPCMDPAR[01]",
     "TRBs encode both words of the payload address. Zero-length transfers set "
     "both to zero. STARTTRANSFER writes the TRB address low word to DEPCMDPAR1 "
     "and high word to DEPCMDPAR0."),
    ("event_ring_address",
     r"uint64_t event_pa =|reg_write\(usb\.core, GEVNTADR(?:LO|HI)",
     "Setup programs both event-ring address words. Cleanup clears both registers."),
    ("smmu_identity_addresses",
     r"pa_bits\[|ias_enc >|dma_block >=|usb\.dma_pa - dma_block|"
     r"exceeds identity aperture|crosses the 2 MiB identity block|"
     r"uint64_t (?:dma_block|l[12]_pa) =|"
     r"uint64_t \*l[12] =|l1\[dma_block|unsigned l2_idx|l2\[l2_idx\]|"
     r"reg_write\(usb\.smmu1, cb \+ SMMU_CB_TTBR0",
     "The identity context maps one aligned 2 MiB block using full physical "
     "addresses and splits TTBR0 into both words. It rejects a block outside the "
     "configured 32- or 36-bit IAS or the reported OAS before writing tables. "
     "An arena crossing a 2 MiB boundary also fails the identity check."),
    ("other_address_handling",
     r"\(uintptr_t\)buffer|ml_io_map_unmappable\(|"
     r"reg_read\(smmu, SMMU_SGFAR|\(unsigned long long\)high << 32",
     "Cache line rounding uses virtual addresses, MMIO mapping is separate, and "
     "SMMU fault diagnostics reconstruct both 32-bit halves."),
)


def extract_driver_file(filename: str) -> list[tuple[int, str]]:
    lines = (ROOT / PATCH).read_text(encoding="utf-8").splitlines()
    header = lines.index(f"+++ b/osfmk/arm64/{filename}")
    hunk = re.fullmatch(r"@@ -0,0 \+1,(\d+) @@", lines[header + 1])
    if lines[header - 1] != "--- /dev/null" or hunk is None:
        raise ValueError(f"Expected a single new-file hunk for {filename}")

    start = header + 2
    end = next((i for i in range(start, len(lines)) if lines[i].startswith("diff --git ")),
               len(lines))
    if end - start != int(hunk[1]) or any(not line.startswith("+") for line in lines[start:end]):
        raise ValueError(f"Invalid new-file hunk body or line count for {filename}")
    return [(i + 1, lines[i][1:]) for i in range(start, end)]


def scan_dma() -> dict:
    lines = [(number, code.strip()) for number, code in extract_driver_file("sagit_dwc3_console.c")]
    findings = {}
    for name, pattern, explanation in DMA_RULES:
        findings[name] = {
            "finding": explanation,
            "matches": [
                {"line": number, "code": code}
                for number, code in lines if re.search(pattern, code)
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
        "scope": "Offline source and ADT audit with host C encoding coverage. "
                 "No firmware memory-map dump or hardware boot.",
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
            "hardware_prerequisite": "High-RAM artifacts remain offline pending hardware "
                                     "validation of high DWC3 DMA through the selected SMMU "
                                     "mode and a verified contiguous, hole-free EDK2 window.",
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
    def test_driver_patch_hunks_extract(self) -> None:
        header = extract_driver_file("sagit_dwc3_console.h")
        driver = extract_driver_file("sagit_dwc3_console.c")
        self.assertEqual(header[0][1], "#ifndef SAGIT_DWC3_CONSOLE_H")
        self.assertEqual(header[-1][1], "#endif")
        self.assertEqual(driver[-1][1], "#endif /* ARM64_BOARD_CONFIG_BCM2837 */")

    def test_dma_scan_covers_guard_and_address_consumers(self) -> None:
        dma = scan_dma()
        for name in (rule[0] for rule in DMA_RULES):
            self.assertTrue(dma[name]["matches"], name)
        checks = {
            "arena_and_subbuffers": ["g_sagit_dwc3_dma_raw[DMA_SIZE * 2]", "DMA_SIZE = 0x10000U"],
            "virtual_to_physical": ["kvtophys((vm_offset_t)&g_sagit_dwc3_dma[offset]) != pa + offset"],
            "low_address_guard": ["pa + size > pa", "allow_dma64 || pa + size <= 0x80000000ULL",
                                  "!dma_addr_allowed(pa, DMA_SIZE, allow_dma64)"],
            "dma64_opt_in": ['int allow_dma64 = 0;',
                             'PE_parse_boot_argn("sagit_dwc3_dma64", &allow_dma64, sizeof(allow_dma64))',
                             'if (!check_dma_address(raw_pa, pa, allow_dma64 == 1))'],
            "physical_base": ["uint64_t dma_pa;", "usb.dma_pa = pa;"],
            "transfer_addresses": ["uint64_t buffer_pa = length == 0 ? 0 : usb.dma_pa + buffer_offset",
                                   ".buffer_low = dma_lo(buffer_pa)", ".buffer_high = dma_hi(buffer_pa)",
                                   "uint64_t trb_pa = usb.dma_pa + offset",
                                   "DEP_START, dma_hi(trb_pa), dma_lo(trb_pa), 0",
                                   "DEPCMDPAR0 + bank, p0", "DEPCMDPAR1 + bank, p1"],
            "event_ring_address": ["uint64_t event_pa = usb.dma_pa + EVENT_OFFSET",
                                   "GEVNTADRLO, dma_lo(event_pa)", "GEVNTADRHI, dma_hi(event_pa)",
                                   "GEVNTADRLO + bank, 0", "GEVNTADRHI + bank, 0"],
            "smmu_identity_addresses": ["dma_block >= (1ULL << ias) || dma_block >= (1ULL << oas)",
                                        "usb.dma_pa - dma_block > 0x200000ULL - DMA_SIZE",
                                        "uint64_t dma_block = usb.dma_pa & ~0x1fffffULL",
                                        "uint64_t l1_pa = usb.dma_pa + SMMU_L1_OFFSET",
                                        "uint64_t l2_pa = usb.dma_pa + SMMU_L2_OFFSET",
                                        "SMMU_CB_TTBR0, dma_lo(l1_pa)", "SMMU_CB_TTBR0 + 4, dma_hi(l1_pa)"],
        }
        for name, fragments in checks.items():
            code = "\n".join(match["code"] for match in dma[name]["matches"])
            for fragment in fragments:
                self.assertIn(fragment, code)
        guard_call = next(
            match["line"] for match in dma["dma64_opt_in"]["matches"]
            if match["code"].startswith("if (!check_dma_address(")
        )
        self.assertLess(guard_call, dma["physical_base"]["matches"][-1]["line"])

    def test_host_c_dma_encoding(self) -> None:
        driver = "\n".join(code for _, code in extract_driver_file("sagit_dwc3_console.c"))
        constants = re.search(r"^\tDMA_SIZE = .*\bDMA64_ALIGNMENT = .*,$", driver, re.MULTILINE)
        self.assertIsNotNone(constants, "missing DMA arena constants")
        helpers = []
        for kind, name in (("uint32_t", "dma_lo"), ("uint32_t", "dma_hi"),
                           ("bool", "dma_addr_allowed")):
            helper = re.search(rf"^static inline {kind}\n{name}\([^\n]+\)\n\{{\n.*?^\}}",
                               driver, re.MULTILINE | re.DOTALL)
            self.assertIsNotNone(helper, f"missing {name}")
            helpers.append(helper[0])

        source = "\n".join([
            "#include <assert.h>", "#include <inttypes.h>", "#include <stdbool.h>",
            "#include <stddef.h>", "#include <stdio.h>", f"enum {{ {constants[0].strip()} }};",
            *helpers,
            r"""
static void
check(uint64_t pa, uint32_t lo, uint32_t hi, bool default_ok, bool opt_in_ok)
{
    assert(dma_lo(pa) == lo);
    assert(dma_hi(pa) == hi);
    assert(dma_addr_allowed(pa, DMA_SIZE, false) == default_ok);
    assert(dma_addr_allowed(pa, DMA_SIZE, true) == opt_in_ok);
    printf("PASS pa=0x%016" PRIx64 " lo=0x%08" PRIx32 " hi=0x%08" PRIx32
           " default=%s opt-in=%s\n", pa, lo, hi,
           default_ok ? "allow" : "reject", opt_in_ok ? "allow" : "reject");
}

int
main(void)
{
    check(0x44000000, 0x44000000, 0, true, true);
    check(0x7fff0000, 0x7fff0000, 0, true, true);
    check(0x80000000, 0x80000000, 0, false, true);
    check(0xe0600000, 0xe0600000, 0, false, true);
    check(0x100004000ULL, 0x00004000, 1, false, true);
    check(0, 0, 0, false, false);
    check(0x100001000ULL, 0x00001000, 1, false, false);
    check(0x100004001ULL, 0x00004001, 1, false, false);
    check(0xfffffffffffff000ULL, 0xfffff000, 0xffffffff, false, false);
    check(0xffffffffffff0000ULL, 0xffff0000, 0xffffffff, false, false);
    return 0;
}
""",
        ])
        compiler = shutil.which("clang") or shutil.which("cc")
        self.assertIsNotNone(compiler, "host DMA encoding test requires clang or cc")
        with tempfile.TemporaryDirectory(prefix="m7f-dma-", dir=ROOT) as temporary:
            binary = Path(temporary) / "dma-encoding"
            build = subprocess.run(
                [compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", "-x", "c", "-o", str(binary), "-"],
                input=source, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(build.returncode, 0, build.stderr)
            result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            print("\n" + result.stdout, end="", flush=True)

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
