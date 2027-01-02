#!/usr/bin/env python3
"""Offline regression tests for the M7f SMP, low-RAM, and XNU patch configuration."""

from __future__ import annotations

import os
import re
import runpy
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
REBASED = ROOT / "rebased"
RAMOOPS = REBASED / "0055-sagit-ramoops-wdt.patch"
DWC3 = REBASED / "0056-sagit-dwc3-console.patch"
VALIDATOR = ROOT / "scripts" / "patch-sagit-adt-memory.py"
ARMCPU_SOURCE = ROOT.parent / "unixnu-src" / "drivers" / "ArmCpu" / "ArmCpu.cpp"
ARMCPU_PATCHER = ROOT / "scripts" / "patch-armcpu-msm8998.py"
ENV = {"PATH": os.environ.get("PATH", os.defpath), "LC_ALL": "C"}


class SmpConfigTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        build = (ROOT / "build-v140.sh").read_text(encoding="utf-8")
        config = build[:build.index("\nvalidate_kernelcache_file() {")]
        # Point the extracted configuration at the real ADT validator.
        root_line = next(line for line in config.splitlines() if line.startswith("ROOT="))
        config = config.replace(root_line, f"ROOT={shlex.quote(str(ROOT))}", 1)
        boot_start = build.index("\nBOOT_ARGS=")
        boot_end = build.index('\npython3 "$STRIPPER"', boot_start)
        cls.script = config + build[boot_start:boot_end] + "\n" + (
            'printf "%s %s %s\\n%s\\n" "$SAGIT_SMP_CPUS" "$SAGIT_ARMCPU_GIC" '
            '"$SAGIT_OWNED_MEMORY_SIZE" "$BOOT_ARGS"\n'
        )

    def run_config(self, **overrides: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", "-c", self.script], cwd=ROOT, env={**ENV, **overrides},
            capture_output=True, text=True, timeout=10,
        )

    def assert_config(
        self, result: subprocess.CompletedProcess[str], cpus: int, gic: int,
    ) -> None:
        self.assertEqual(result.returncode, 0, result.stderr)
        config, boot_args = result.stdout.splitlines()[-2:]
        self.assertEqual(config.split(), [str(cpus), str(gic), "0x38000000"])
        args = [
            arg for arg in shlex.split(boot_args)
            if arg.startswith(("smp=", "cpus=", "armcpu-timer-intid=", "armcpu-skip-gic="))
        ]
        expected = ["armcpu-timer-intid=19" if gic else "armcpu-skip-gic=1"]
        if cpus > 1:
            expected.extend(("smp=1", f"cpus={cpus}"))
        self.assertCountEqual(args, expected)

    def test_build_defaults(self) -> None:
        self.assert_config(self.run_config(), cpus=1, gic=0)

    def test_supported_cpu_counts(self) -> None:
        for cpus in (1, 2, 4, 8):
            with self.subTest(cpus=cpus):
                result = self.run_config(SAGIT_SMP_CPUS=str(cpus), SAGIT_ARMCPU_GIC="0")
                self.assert_config(result, cpus=cpus, gic=int(cpus > 1))

    def test_unsupported_cpu_counts(self) -> None:
        for cpus in ("0", "3", "16", "invalid"):
            with self.subTest(cpus=cpus):
                result = self.run_config(SAGIT_SMP_CPUS=cpus)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("SAGIT_SMP_CPUS must be", result.stderr)


class OwnedMemoryTests(unittest.TestCase):
    def validate_size(self, size: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-B", str(VALIDATOR), "--validate-size", size],
            capture_output=True, text=True, timeout=10,
        )

    def test_default_and_maximum_sizes(self) -> None:
        for size in ("0x38000000", "0x3c000000"):
            with self.subTest(size=size):
                result = self.validate_size(size)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), size)

    def test_sizes_above_dma_ceiling(self) -> None:
        # Both one byte over the ceiling and the next 2 MiB-aligned size.
        for size in ("0x3c000001", "0x3c200000"):
            with self.subTest(size=size):
                result = self.validate_size(size)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("outside Phase 2B-1 safe low-RAM bounds", result.stderr)
                self.assertIn("0x80000000", result.stderr)


class PatchTests(unittest.TestCase):
    def test_armcpu_gic_patch_and_idempotency(self) -> None:
        with tempfile.TemporaryDirectory(prefix="m7f-armcpu-", dir=ROOT) as temporary:
            target = Path(temporary) / ARMCPU_SOURCE.name
            shutil.copyfile(ARMCPU_SOURCE, target)
            original = target.read_bytes()
            command = [sys.executable, "-B", str(ARMCPU_PATCHER), str(target)]

            first = subprocess.run(command, capture_output=True, text=True, timeout=10)
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual(first.stderr, "")
            patched = target.read_bytes()
            self.assertTrue(patched != original, "first run did not patch ArmCpu.cpp")
            code = patched.decode("utf-8")
            for fragment in (
                "static bool waitMsm8998Gic (",
                "static bool enableLocalSgiPpi (",
                "GICD_CTLR ARE_NS readback / RWP",
                "GICR_ISENABLER0 after enable",
                "if ((read32 (dist, 0) & 0x40U) != 0) {\n"
                "    write32 (sgi, 0x80, read32 (sgi, 0x80) | mask);",
                "GICR_IGROUPR0 readback",
            ):
                self.assertTrue(fragment in code, f"missing GIC patch fragment: {fragment}")

            boot_guard = (
                "  if (!secondary) {\n"
                "    if (!waitMsm8998Gic (dist, 0, kGicdRwp | kGicdAreNs, kGicdAreNs,"
            )
            self.assertTrue(boot_guard in code, "missing boot-only distributor block")
            boot_block = code.split(boot_guard, 1)[1].split("\n  }", 1)[0]
            group1_write = "write32 (dist, 0, read32 (dist, 0) | kGicdGroup1Ns);"
            self.assertIn(group1_write, boot_block)
            self.assertIn("GICD_CTLR Group1NS readback / RWP", boot_block)
            self.assertEqual(code.count(group1_write), 1)

            second = subprocess.run(command, capture_output=True, text=True, timeout=10)
            self.assertEqual(second.returncode, 0, second.stderr)
            self.assertEqual(second.stderr, "")
            self.assertIn("MSM8998 ArmCpu edits already applied", second.stdout)
            self.assertTrue(target.read_bytes() == patched, "second run changed ArmCpu.cpp")

    def test_armcpu_psci_smp_diagnostics(self) -> None:
        patch = runpy.run_path(str(ARMCPU_PATCHER))["patch_armcpu"]
        code = patch(ARMCPU_SOURCE.read_text(encoding="utf-8"))

        for declaration in ("void sagit_ramoops_puts_raw (const char *)", "char cpu_ttep[]", "char sysreg_restore[]"):
            self.assertIn(f'extern "C" {declaration} __attribute__ ((weak));', code)
        helper = code.split("static void sagitSmpLog (", 1)[1].split("\n}", 1)[0]
        self.assertRegex(
            helper,
            r"\{\s*if \(sagit_ramoops_puts_raw == nullptr\) \{ return; \}\s*"
            r"char line\[\d+\];\s*snprintf \(line, sizeof \(line\), format, args\.\.\.\);\s*"
            r"sagit_ramoops_puts_raw \(line\);",
        )

        start = code.split("kern_return_t ArmCpu::startCPU (", 1)[1].split("\n}", 1)[0]
        guard = '  if (PE_parse_boot_argn ("armcpu-psci-probe", &probe, sizeof (probe)) && probe == 1) {\n'
        self.assertIn(guard, start)
        before_probe, guarded = start.split(guard, 1)
        probe, normal = guarded.split("\n  }", 1)
        self.assertNotIn("psciCall", before_probe)
        self.assertEqual(
            re.findall(r"psciCall \(([^)]*)\)", probe),
            ["hvc, 0x84000000ULL, 0, 0, 0", "hvc, 0xc4000004ULL, affinity & 0xff00ffffffULL, 0, 0"],
        )
        self.assertTrue(probe.rstrip().endswith("return KERN_NOT_SUPPORTED;"))
        self.assertNotIn("cleanToMemory", before_probe + probe)
        self.assertIn("PSCI probe entry affinity=0x%llx entry_pa=0x%llx conduit=%s", probe)
        self.assertIn("rc=0x%08x (%d)", probe)
        for name in ("PSCI_VERSION", "PSCI_AFFINITY_INFO"):
            for log in ("sagitSmpLog", "printf"):
                self.assertIn(f'{log} (format, logicalId, "{name}",', probe)

        self.assertIn("if (gStats &&", normal)
        self.assertEqual(start.count("0xc4000003ULL"), 1)
        before_on, after_on = normal.split("  int64_t result = psciCall (hvc, 0xc4000003ULL", 1)
        for symbol, length in (("cpu_ttep", "64"), ("sysreg_restore", "0x1000")):
            clean = f"cleanToMemory ({symbol}, {length});"
            self.assertIn(f"if ({symbol} != nullptr) {{ {clean} }}", before_on)
            self.assertEqual(start.count(clean), 1)
        for clean in (
            "cleanToMemory (LowResetVectorBase, 0x10000);",
            "cleanToMemory (ResetHandlerData, 0x1000);",
            "cleanToMemory (const_boot_args, 0x1000);",
        ):
            self.assertIn(clean, before_on)
        self.assertRegex(before_on, r'  sagitSmpLog \("ArmCpu: CPU %u PSCI CPU_ON enter[^;]*;\n\Z')
        self.assertIn('sagitSmpLog ("ArmCpu: CPU %u PSCI CPU_ON returned rc=', after_on.splitlines()[1])

        finish = code.split("bool ArmCpu::finishSecondary (", 1)[1].split("\n}", 1)[0]
        self.assertIn('sagitSmpLog ("ArmCpu: CPU %u finishSecondary ml_processor_register status=%d', finish)
        secondary_init = code.split("void ArmCpu::initCPU (", 1)[1].split("\n  if (!boot) {", 1)[0]
        for phase in ("mpidr=", "wakeRedistributor result=", "enableGic done", "step 7 done"):
            self.assertIn(f'sagitSmpLog ("ArmCpu: CPU %u initCPU {phase}', secondary_init)

    def test_armcpu_upgrades_previous_patches(self) -> None:
        patcher = runpy.run_path(str(ARMCPU_PATCHER))
        patch = patcher["patch_armcpu"]
        updated = patch(ARMCPU_SOURCE.read_text(encoding="utf-8"))

        hardened = updated
        for _, old, new in reversed(patcher["SMP_REPLACEMENTS"]):
            hardened = hardened.replace(new, old, 1)
        legacy = hardened
        for _, old, new in reversed(patcher["GIC_REPLACEMENTS"]):
            legacy = legacy.replace(new, old, 1)

        self.assertNotIn("armcpu-psci-probe", hardened)
        self.assertIn("waitMsm8998Gic", hardened)
        self.assertNotIn("waitMsm8998Gic", legacy)
        self.assertIn("armcpu-timer-intid", legacy)
        for state, source in (("legacy", legacy), ("hardened", hardened)):
            with self.subTest(state=state):
                result = patch(source)
                self.assertTrue(result == updated, "upgrade generated different output")
                self.assertTrue(patch(result) == result, "rerun changed upgraded source")

    def test_rebased_patch_syntax_and_m7f_targets(self) -> None:
        patch_paths = sorted(REBASED.glob("*.patch"))
        expected_targets = {
            RAMOOPS: {"osfmk/kern/printf.c", "osfmk/console/serial_console.c"},
            DWC3: {
                "osfmk/arm64/sagit_dwc3_console.c", "osfmk/arm64/sagit_dwc3_console.h",
                "osfmk/conf/files.arm64", "osfmk/kern/startup.c",
            },
        }
        self.assertTrue(expected_targets.keys() <= set(patch_paths))
        for patch in patch_paths:
            with self.subTest(patch=patch.name):
                result = subprocess.run(
                    ["git", "apply", "--numstat", "--", str(patch)], cwd=ROOT,
                    capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                targets = [line.split("\t", 2)[2] for line in result.stdout.splitlines()]
                self.assertTrue(targets, "patch has no file changes")
                if patch in expected_targets:
                    self.assertCountEqual(targets, expected_targets[patch])

    def test_armcpu_diagnostics_have_a_weak_fallback(self) -> None:
        stub = "+__attribute__((weak)) void\n+sagit_gic_diag_snapshot(const char *tag)\n"
        self.assertTrue(stub in RAMOOPS.read_text(encoding="utf-8"), "missing weak GIC diagnostic stub")

    def test_dwc3_polling_and_reply_framing(self) -> None:
        patch = DWC3.read_text(encoding="utf-8")
        for fragment in (
            "+dwc3_udelay(unsigned us)",
            '+\tuint64_t start = __builtin_arm_rsr64("CNTVCT_EL0");',
            "if (bounce[i] == '\\n')",
            "usb.reply_pos != 0 || usb.tx_at_line_end",
            "else if (!usb.sending_separator)",
        ):
            self.assertTrue(fragment in patch, f"missing DWC3 fix: {fragment}")
        self.assertFalse("memchr(" in patch, "DWC3 newline scan must not call memchr")


if __name__ == "__main__":
    unittest.main(verbosity=2)
