#!/usr/bin/env python3
"""Regression cases for the host-only 20H392 launchd service audit."""

import runpy
import struct
import tempfile
import unittest
from pathlib import Path


audit = runpy.run_path(str(Path(__file__).with_name("audit-20h392-userspace-closure.py")))
ClosureError = audit["ClosureError"]


class LaunchServices(unittest.TestCase):
    def test_universal_program_uses_plain_arm64(self):
        # First slice is arm64e, which the Mac may otherwise select by default.
        def header(subtype):
            return struct.pack("<8I", 0xfeedfacf, 0x100000c, subtype, 2, 0, 0, 0, 0)

        table = struct.pack(">II", 0xcafebabe, 2)
        table += struct.pack(">5I", 0x100000c, 0x80000002, 64, 32, 5)
        table += struct.pack(">5I", 0x100000c, 0, 96, 32, 5)
        data = table.ljust(64, b"\0") + header(0x80000002) + header(0)
        with tempfile.TemporaryDirectory() as folder:
            program = Path(folder) / "service"
            program.write_bytes(data)
            self.assertEqual(audit["arm64_slice"](program), (96, 32))
            for bad in (data[:-1], data[:96] + header(2), header(2)):
                program.write_bytes(bad)
                with self.assertRaises(ClosureError):
                    audit["arm64_slice"](program)

    def test_cryptex_program_stays_on_its_volume(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            app = root / "App"
            app.mkdir()
            (app / "alias").symlink_to(root)
            mounts = {0: root, 2: app}
            lookup = audit["mount_path"]
            prefix = "/System/Cryptexes/App/"
            self.assertEqual(lookup(prefix + "usr/libexec/x", mounts), (app / "usr/libexec/x", 2, "App"))
            for name in ("alias/usr", "../usr", "/usr"):
                with self.assertRaises(ClosureError):
                    lookup(prefix + name, mounts)

    def test_complete_diagnostics_preserve_required_imports(self):
        cache_type = audit["SystemCache"]
        cache = cache_type.__new__(cache_type)
        cache.images = {"present": 1}
        cache.commands = {"present": [("indirect", False)]}
        imports = [("present", False), ("optional", True), ("direct", False), ("direct", True)]
        with self.assertRaises(ClosureError):
            cache.closure(imports)
        report = cache.closure(imports, collect_missing=True)
        self.assertEqual(report["missing_required"], ["direct", "indirect"])
        self.assertEqual(report["missing_weak"], ["optional"])
        self.assertEqual(report["cache_images"], 1)


if __name__ == "__main__":
    unittest.main()
