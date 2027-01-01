#!/usr/bin/env python3
"""Check the M7f Wave 2 static merge report and offline relink behavior."""

import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shlex
import sys
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
BUILDER = ROOT / "tools/build-20h392-wave2-offline.py"
REPORT = ROOT / "reports/m7f-smp8-wave2-merge-20270101.json"
STATIC_DIR = Path("/Volumes/BACKUP_A/sagit-20h392/m7f-smp8-wave2-static")

EXPECTED_REPORT = {
    "archives_in_link_map": {
        "libHfsSource.a": True,
        "libRamBlock.a": True,
        "libSagitHIDParser.a": True,
        "libSagitIOHID.a": True,
        "libSagitStorageBindings.a": True,
        "libSourceStorage.a": False,
    },
    "authorization_qualified": False,
    "bootable": False,
    "build_config": {
        "armcpu_gic": True,
        "dwc3_dma64_patch": True,
        "owned_memory_size": "0x38000000",
        "sagit_source_iohid": True,
        "smp_cpus": 8,
    },
    "candidate_sha256": "0fbfc881578f9050f4b6cdacdb71d40031bb5c32dc450e943fae521cf53cec17",
    "component_count": 17,
    "components": [
        "com.apple.AppleFSCompression.AppleFSCompressionTypeZlib",
        "com.apple.driver.AppleARMPlatform",
        "com.apple.driver.AppleEffaceableStorage",
        "com.apple.driver.AppleMobileFileIntegrity",
        "com.apple.driver.ApplePMGR",
        "com.apple.filesystems.apfs",
        "com.apple.iokit.CoreAnalyticsFamily",
        "com.apple.iokit.IOCryptoAcceleratorFamily",
        "com.apple.iokit.IOReportFamily",
        "com.apple.iokit.IOSlowAdaptiveClockingFamily",
        "com.apple.iokit.IOStorageFamily",
        "com.apple.kec.Libm",
        "com.apple.kec.corecrypto",
        "com.apple.kext.AppleMatch",
        "com.apple.kext.CoreTrust",
        "com.apple.security.AppleImage4",
        "com.apple.security.sandbox",
    ],
    "device_tested": False,
    "dma64_boot_arg_marker_in_native": True,
    "duplicate_storage_class_check": {
        "binding_got_references": {
            "object": "libSagitStorageBindings.a(original-bindings.o)",
            "object_index": 1007,
            "symbols": [
                "__ZN20IOBlockStorageDevice10gMetaClassE.got",
                "__ZTV20IOBlockStorageDevice.got",
            ],
        },
        "dups_in_kernel": 0,
    },
    "early_security_initializers": {
        "com.apple.driver.AppleMobileFileIntegrity": "0xfffffff0046f8320",
    },
    "kernel_macho_bytes": 47960064,
    "kernel_stripped_bytes": 40476672,
    "kernel_stripped_lzma_bytes": 5104208,
    "kernel_stripped_sha256": "f713f24bf1cf1765c56571855b6ca2660c59b9e3953ca76142bedadd3f978745",
    "kernelcache_sha256": "ae36144edbd1aebce562b662ed0c19053c95026d0950eeab5c9e695fe72e2f71",
    "native_bytes": 19500008,
    "native_sha256": "c2cdddae59c39ff6b158bb35c36e3e3ca46b5fa86b5d90a199eba6178dc5c606",
    "plan_sha256": "7c376ca3e12aa5abdb9000863153aa938430841c747913e49c18a12b6841cbdc",
    "ramdisk_limit_bytes": 37748736,
    "runtime_qualified": False,
    "status": "static-prelink-complete",
    "storage_glue_byte_identical": True,
    "storage_glue_original_bindings_sha256": "d549d065ad136176c1cfc5b2868a9beb91c1fcd8870ee1a859085e5d6760b390",
    "symbols": {
        "_load_static_trust_cache": True,
        "_sagit_dwc3_console_start": True,
        "_sagit_gic_diag_snapshot": True,
        "_trust_cache_runtime_init": True,
    },
    "within_ramdisk_limit": True,
}

# From the Wave 2 profile's duplicate_check.forbidden_kernel_classes.
FORBIDDEN_STORAGE_CLASSES = (
    "IOAppleLabelScheme",
    "IOApplePartitionScheme",
    "IOBlockStorageDevice",
    "IOBlockStorageDriver",
    "IOFDiskPartitionScheme",
    "IOFilterScheme",
    "IOGUIDPartitionScheme",
    "IOMedia",
    "IOMediaBSDClient",
    "IOPartitionScheme",
    "IORequest",
    "IORequestsPool",
    "IOStorage",
)


class LinkNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("wave2_offline", BUILDER)
        cls.builder = importlib.util.module_from_spec(spec)
        with mock.patch.object(sys, "dont_write_bytecode", True):
            spec.loader.exec_module(cls.builder)

    def setUp(self):
        self.tree = Path("/wave2 link fixture")
        self.build = self.tree / "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837"
        self.record = self.build / "osfmk/DEVELOPMENT/startup.o.json"
        self.output = self.tree / "output/kernel.native"
        self.startup = self.output.with_name("trust-startup.o")
        self.bindings = self.output.parent / "glue/libSagitStorageBindings.a"
        self.map_path = self.output.with_name("kernel-link.map")
        self.map_flag = f"-Wl,-map,{self.map_path}"
        self.archives = [
            "-Wl,-force_load,/archives/libSourceStorage.a",
            "/archives/libRamBlock.a",
            "/archives/libSagitIOHID.a",
            "/archives/libSagitHIDParser.a",
        ]
        self.expected_archives = [f"-Wl,-force_load,{self.bindings}", *self.archives[1:]]
        self.archive_file = (
            self.build / "mach.development.bcm2837.link/mach.development.bcm2837.linkarchives"
        )
        self.present_files = {
            self.build / name
            for name in ("version.o", "lastkerneldataconst.o", "lastkernelconstructor.o")
        }
        self.run_linker = self.enterContext(mock.patch.object(self.builder, "run"))
        self.run_linker.side_effect = lambda *_: self.present_files.add(self.map_path)
        binary_inputs = {self.build / ".LDFLAGS": b"clang -nostdlib\0"}
        self.enterContext(mock.patch.object(
            Path, "read_bytes", autospec=True, side_effect=binary_inputs.__getitem__,
        ))
        self.enterContext(mock.patch.object(
            Path, "read_text", autospec=True, side_effect=self.read_fixture_text,
        ))
        self.enterContext(mock.patch.object(Path, "write_text", autospec=True))
        self.enterContext(mock.patch.object(
            Path, "is_file", autospec=True, side_effect=self.present_files.__contains__,
        ))

    def read_fixture_text(self, path, *, encoding):
        return {
            self.archive_file: shlex.join(self.archives),
            self.build / "link.filelist": f"{(self.record.parent / 'startup.o').resolve()}\n",
        }[path]

    def link(self):
        self.builder.link_native(self.tree, self.record, self.startup, self.bindings, self.output, {})

    def assert_archive_arguments(self, expected):
        self.run_linker.assert_called_once()
        command, _, _ = self.run_linker.call_args.args
        output_index = command.index("-o") + 1
        self.assertEqual(command[output_index], str(self.output))
        self.assertEqual(command[output_index + 1:], expected)

    def test_appends_missing_map_flag(self):
        self.link()
        self.assert_archive_arguments([*self.expected_archives, self.map_flag])

    def test_replaces_single_map_flag_in_place(self):
        self.archives.insert(2, "-Wl,-map,/original/kernel-link.map")
        self.link()
        expected = [*self.expected_archives[:2], self.map_flag, *self.expected_archives[2:]]
        self.assert_archive_arguments(expected)

    def test_rejects_two_map_flags(self):
        self.archives.extend(("-Wl,-map,/original/first.map", "-Wl,-map,/original/second.map"))
        with self.assertRaisesRegex(self.builder.BuildError, r"^original link must contain at most one -map$"):
            self.link()
        self.run_linker.assert_not_called()


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.raw = REPORT.read_bytes()
        self.report = json.loads(self.raw)

    def test_canonical_json(self):
        expected = json.dumps(self.report, indent=2, sort_keys=True) + "\n"
        self.assertEqual(self.raw, expected.encode("utf-8"))

    def test_exact_report_schema_and_values(self):
        # JSON comparison also distinguishes numeric fields from booleans.
        self.assertMultiLineEqual(
            json.dumps(self.report, indent=2, sort_keys=True),
            json.dumps(EXPECTED_REPORT, indent=2, sort_keys=True),
        )

    def test_component_and_ramdisk_invariants(self):
        components = self.report["components"]
        self.assertEqual(components, sorted(set(components)))
        self.assertEqual(self.report["component_count"], len(components))
        compressed = self.report["kernel_stripped_lzma_bytes"]
        self.assertLess(compressed, self.report["kernel_stripped_bytes"])
        self.assertIs(self.report["within_ramdisk_limit"], compressed <= self.report["ramdisk_limit_bytes"])


@unittest.skipUnless(STATIC_DIR.is_dir(), f"local artifacts unavailable at {STATIC_DIR}")
class LocalArtifactTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads(REPORT.read_bytes())

    def test_artifact_hashes_and_sizes(self):
        for filename, hash_key, size_key in (
            ("kernel.native", "native_sha256", "native_bytes"),
            ("kernel.macho", "candidate_sha256", "kernel_macho_bytes"),
            ("kernel.stripped.macho", "kernel_stripped_sha256", "kernel_stripped_bytes"),
            ("kernel.json", "plan_sha256", None),
            ("glue/original-bindings.S", "storage_glue_original_bindings_sha256", None),
        ):
            with self.subTest(filename=filename):
                path = STATIC_DIR / filename
                with path.open("rb") as stream:
                    self.assertEqual(hashlib.file_digest(stream, "sha256").hexdigest(), self.report[hash_key])
                if size_key is not None:
                    self.assertEqual(path.stat().st_size, self.report[size_key])
        marker_present = b"sagit_dwc3_dma64" in (STATIC_DIR / "kernel.native").read_bytes()
        self.assertIs(self.report["dma64_boot_arg_marker_in_native"], marker_present)

    def test_prelink_plan_and_final_glue(self):
        plan = json.loads((STATIC_DIR / "kernel.json").read_bytes())
        self.assertEqual(plan["original_sha256"], self.report["kernelcache_sha256"])
        self.assertEqual(sorted(plan["components"]), self.report["components"])
        self.assertEqual(
            {bundle: f"{address:#x}" for bundle, address in plan["early_security_initializers"].items()},
            self.report["early_security_initializers"],
        )
        final_glue = STATIC_DIR / "final-glue"
        manifest = json.loads((final_glue / "storage-glue-manifest.json").read_bytes())
        self.assertEqual(manifest["candidate_sha256"], self.report["candidate_sha256"])
        self.assertEqual(manifest["lib_source_storage_duplicates"], [])
        original_assembly = (STATIC_DIR / "glue/original-bindings.S").read_bytes()
        self.assertIs(self.report["storage_glue_byte_identical"],
                      original_assembly == (final_glue / "original-bindings.S").read_bytes())

    def test_link_map_archives_symbols_and_storage_class_attribution(self):
        # ld can include arbitrary bytes from Mach-O strings in the symbol rows.
        link_map = (STATIC_DIR / "kernel-link.map").read_text(encoding="utf-8", errors="surrogateescape")
        lines = link_map.split("\n")
        object_rows = lines[lines.index("# Object files:") + 1:lines.index("# Sections:")]
        objects = {
            int(index): path
            for index, path in re.findall(r"^\[[ \t]*(\d+)\][ \t]+(.+)$", "\n".join(object_rows), re.MULTILINE)
        }
        archives = {Path(path).name.partition("(")[0] for path in objects.values()}
        self.assertEqual({name: name in archives for name in self.report["archives_in_link_map"]},
                         self.report["archives_in_link_map"])

        symbol_rows = lines[lines.index("# Symbols:") + 2:]
        if "# Dead Stripped Symbols:" in symbol_rows:
            symbol_rows = symbol_rows[:symbol_rows.index("# Dead Stripped Symbols:")]
        symbols = re.findall(
            r"^0x[0-9a-fA-F]+[ \t]+0x[0-9a-fA-F]+[ \t]+\[[ \t]*(\d+)\][ \t]+(.+)$",
            "\n".join(symbol_rows), re.MULTILINE,
        )
        defined_names = {symbol for _, symbol in symbols}
        self.assertEqual({name: name in defined_names for name in self.report["symbols"]},
                         self.report["symbols"])

        class_symbols = {
            symbol
            for name in FORBIDDEN_STORAGE_CLASSES
            for symbol in (f"__ZTV{len(name)}{name}", f"__ZN{len(name)}{name}10gMetaClassE")
        }
        duplicates = [(objects[int(index)], symbol) for index, symbol in symbols if symbol in class_symbols]
        got_references = [
            (int(index), objects[int(index)], symbol)
            for index, symbol in symbols
            if symbol.endswith(".got") and symbol.removesuffix(".got") in class_symbols
        ]
        duplicate_check = self.report["duplicate_storage_class_check"]
        self.assertEqual(len(duplicates), duplicate_check["dups_in_kernel"], duplicates)
        bindings = duplicate_check["binding_got_references"]
        bindings_path = STATIC_DIR / "glue" / bindings["object"]
        self.assertCountEqual(got_references, [
            (bindings["object_index"], str(bindings_path), symbol) for symbol in bindings["symbols"]
        ])


if __name__ == "__main__":
    unittest.main()
