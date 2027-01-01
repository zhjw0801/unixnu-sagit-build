#!/usr/bin/env python3
"""Host checks for the bounded UFS/GPT RAM-root service integration."""

from __future__ import annotations

import pathlib
import shutil
import subprocess
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "build-rootfs-hfs.sh"
SOURCE = ROOT / "rootfs" / "ufsbsd_main.c"
DONOR_LAUNCHD = ROOT.parent / "xiahaor-unixnu-sagit" / "rootfs" / "launchd_main.c"


class RootfsUfsBsdTests(unittest.TestCase):
    def test_script_is_self_locating_and_wires_ufsbsd_service(self) -> None:
        text = SCRIPT.read_text(encoding="utf-8")
        self.assertIn('ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"', text)
        self.assertIn('ROOTFS_SOURCE="$ROOT/rootfs"', text)
        self.assertIn('Missing tracked UFS BSD probe source', text)
        self.assertIn('replacement = \'"/sbin/fbinfo", "/sbin/ufsbsd" };\'', text)
        self.assertIn("for program in launchd hello svc2", text)
        self.assertIn("fbinfo ttest ufsbsd; do", text)
        self.assertIn('[[ "$program" != ufsbsd ]] || source_path="$ROOTFS_SOURCE/ufsbsd_main.c"', text)

    def test_ufsbsd_source_is_read_only_bounded_probe(self) -> None:
        text = SOURCE.read_text(encoding="utf-8")
        self.assertIn("opens storage O_RDONLY", text)
        self.assertIn("never writes, mounts or changes policy", text)
        self.assertIn("SYS_PREAD", text)
        self.assertIn("DKIOCISWRITABLE", text)
        self.assertNotIn("SYS_WRITE, (long)path", text)
        self.assertNotIn("SYS_UNLINK", text)

    def test_shell_syntax(self) -> None:
        result = subprocess.run(
            ["bash", "-n", str(SCRIPT)], capture_output=True, text=True
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(shutil.which("clang"), "clang is unavailable")
    def test_arm64_ios_syntax(self) -> None:
        result = subprocess.run(
            [
                "clang",
                "-target",
                "arm64-apple-ios16.0",
                "-ffreestanding",
                "-fno-builtin",
                "-fno-stack-protector",
                "-O2",
                "-fsyntax-only",
                str(SOURCE),
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
