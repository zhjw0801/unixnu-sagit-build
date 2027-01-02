#!/usr/bin/env python3
"""Tests for the stock 20H392 IOHIDDevice ABI recovery evidence."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools/recover-20h392-hid-device-abi.py"
KERNELCACHE = ROOT.parent / "artifacts/local-mac-inputs/ipsw/20H392/kernelcache.decompressed"
LINK_REPORT = ROOT.parent / "artifacts/sagit-hid-parser-20261230T161621+0800/digitizer/link.json"
PINNED_SHA256 = "ae36144edbd1aebce562b662ed0c19053c95026d0950eeab5c9e695fe72e2f71"


@unittest.skipUnless(KERNELCACHE.is_file(), "local 20H392 kernelcache is unavailable")
class RecoveryTests(unittest.TestCase):
    def run_recovery(self, *extra: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT), "--kernelcache", str(KERNELCACHE), *extra],
            check=False,
            capture_output=True,
            text=True,
        )

    def test_recovers_all_54_symbols(self) -> None:
        result = self.run_recovery(
            "--expected-sha256",
            PINNED_SHA256,
            "--link-report",
            str(LINK_REPORT),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["qualification"]["native_hid_abi"], "UNQUALIFIED")
        self.assertTrue(payload["qualification"]["stock_only"])
        self.assertFalse(payload["qualification"]["linkable"])
        self.assertEqual(payload["vtable"]["slot_count"], 207)
        self.assertEqual(payload["vtable"]["slot_207"], "0x0")
        self.assertEqual(payload["source_crosscheck"]["relocation_count"], 207)
        self.assertEqual(set(payload["subclasses"]), {"IOHIDUserDevice", "AppleUserHIDDevice"})
        self.assertEqual(payload["vtable"]["address_point"], "0xfffffff006cba2d0")
        self.assertEqual(payload["vtable"]["slot_180"], "0xfffffff00770ace4")
        self.assertEqual(payload["unresolved_import_count"], 54)
        self.assertEqual(len(payload["virtual_bindings"]), 45)
        self.assertEqual(len(payload["non_vtable_bindings"]), 9)

    def test_wrong_hash_fails_closed(self) -> None:
        result = self.run_recovery("--expected-sha256", "0" * 64)
        self.assertEqual(result.returncode, 2)
        self.assertIn("SHA-256 mismatch", result.stderr)


if __name__ == "__main__":
    unittest.main()
