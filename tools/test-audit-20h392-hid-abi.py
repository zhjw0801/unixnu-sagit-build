#!/usr/bin/env python3
"""Synthetic tests plus an optional pinned live sample for the HID audit."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import pathlib
import struct
import subprocess
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
HELPER = ROOT / "tools" / "audit-20h392-hid-abi.py"
LIVE_KERNELCACHE = pathlib.Path(
    os.environ.get(
        "MI6_20H392_KERNELCACHE",
        ROOT.parent / "artifacts/local-mac-inputs/ipsw/20H392/kernelcache.decompressed",
    )
)
MODULE_SPEC = importlib.util.spec_from_file_location("audit_20h392_hid_abi", HELPER)
assert MODULE_SPEC and MODULE_SPEC.loader
AUDIT = importlib.util.module_from_spec(MODULE_SPEC)
MODULE_SPEC.loader.exec_module(AUDIT)


SYNTHETIC_IOHID_LOAD_ADDRESS = 0xFFFF_FFF0_04E1_A6C0
SYNTHETIC_IOHID_TEXT_SIZE = 0x623A
SYNTHETIC_PRELINK_TEXT_VA = 0xFFFF_FFF0_04DB_4000
SYNTHETIC_PRELINK_TEXT_FILEOFF = 0x3000
SYNTHETIC_PRELINK_TEXT_SIZE = 0x70000
SYNTHETIC_TEXT_EXEC_TOP_VA = 0xFFFF_FFF0_0558_0000
SYNTHETIC_TEXT_EXEC_TOP_FILEOFF = 0x90000
SYNTHETIC_TEXT_EXEC_TOP_SIZE = 0x10000
SYNTHETIC_TEXT_EXEC_VA = 0xFFFF_FFF0_0558_1000
SYNTHETIC_TEXT_EXEC_BYTES = b"IOHIDFamily synthetic __TEXT_EXEC\n"
SYNTHETIC_IOHID_HEADER_FILEOFF = SYNTHETIC_PRELINK_TEXT_FILEOFF + (
    SYNTHETIC_IOHID_LOAD_ADDRESS - SYNTHETIC_PRELINK_TEXT_VA
)
SYNTHETIC_IOHID_CSTRING_OFFSET = 0x1000
SYNTHETIC_IOHID_CSTRING_VA = (
    SYNTHETIC_IOHID_LOAD_ADDRESS + SYNTHETIC_IOHID_CSTRING_OFFSET
)
SYNTHETIC_IOHID_CSTRING_BYTES = (
    b"site.IOHIDDevice\0"
    b"IOHIDDevice\0"
    b"IOHIDDeviceExtra\0"
    b"IOHIDEvent\0"
    b"IOHIDElement\0"
    b"IOHIDInterface\0"
)
SYNTHETIC_DATA_VA = 0xFFFF_FFF0_06CB_6A80
SYNTHETIC_DATA_TOP_FILEOFF = 0xA0000
SYNTHETIC_DATA_EMBEDDED_FILEOFF = 0x40000
SYNTHETIC_EXECUTABLE_RUN_COUNT = 9
SYNTHETIC_EXECUTABLE_MAX_RUN_LENGTH = 3
SYNTHETIC_KERNELCACHE_UUID = bytes.fromhex("00112233445566778899aabbccddeeff")
SYNTHETIC_IOHID_UUID = bytes.fromhex("ffeeddccbbaa99887766554433221100")


def _segment_command_64(
    name: bytes,
    *,
    vmaddr: int,
    vmsize: int,
    fileoff: int,
    filesize: int,
    maxprot: int,
    initprot: int,
    nsects: int = 0,
) -> bytes:
    if len(name) > 16:
        raise ValueError("Mach-O segment name exceeds 16 bytes")
    return struct.pack(
        "<II16sQQQQiiII",
        0x19,
        72 + 80 * nsects,
        name.ljust(16, b"\0"),
        vmaddr,
        vmsize,
        fileoff,
        filesize,
        maxprot,
        initprot,
        nsects,
        0,
    )


def _section_64(
    name: bytes,
    segment: bytes,
    *,
    vmaddr: int,
    size: int,
    fileoff: int,
    flags: int = 0,
) -> bytes:
    if len(name) > 16 or len(segment) > 16:
        raise ValueError("Mach-O section or segment name exceeds 16 bytes")
    return struct.pack(
        "<16s16sQQIIIIIIII",
        name.ljust(16, b"\0"),
        segment.ljust(16, b"\0"),
        vmaddr,
        size,
        fileoff,
        0,
        0,
        0,
        flags,
        0,
        0,
        0,
    )


def _synthetic_exact_cstring_offset(name: str) -> int:
    needle = name.encode("ascii") + b"\0"
    search_offset = 0
    while True:
        position = SYNTHETIC_IOHID_CSTRING_BYTES.find(needle, search_offset)
        if position < 0:
            raise ValueError(f"synthetic cstring is missing {name}")
        if position == 0 or SYNTHETIC_IOHID_CSTRING_BYTES[position - 1] == 0:
            return position
        search_offset = position + 1


def _synthetic_class_string_va(name: str) -> int:
    return SYNTHETIC_IOHID_CSTRING_VA + _synthetic_exact_cstring_offset(name)


def _synthetic_iohid_data() -> bytes:
    data = bytearray(b"_ZTI\0_ZTV\0_ZTS\0typeinfo\0vtable\0")
    data.extend(b"\0" * ((-len(data)) % 8))
    device_address = _synthetic_class_string_va("IOHIDDevice")
    for address in (
        device_address,
        _synthetic_class_string_va("IOHIDEvent"),
        device_address,
        _synthetic_class_string_va("IOHIDElement"),
        _synthetic_class_string_va("IOHIDInterface"),
    ):
        data.extend(struct.pack("<Q", address))
    data.extend(b"\0" * 8)
    for run_index in range(SYNTHETIC_EXECUTABLE_RUN_COUNT):
        run_length = (
            SYNTHETIC_EXECUTABLE_MAX_RUN_LENGTH if run_index == 0 else 1
        )
        for pointer_index in range(run_length):
            data.extend(struct.pack("<Q", SYNTHETIC_TEXT_EXEC_VA + 4 * pointer_index))
        data.extend(struct.pack("<Q", 0))
    return bytes(data)


def _uuid_command(uuid_bytes: bytes) -> bytes:
    if len(uuid_bytes) != 16:
        raise ValueError("synthetic UUID must be 16 bytes")
    return struct.pack("<II", 0x1B, 24) + uuid_bytes


def _make_kernelcache_with_iohid_macho(xml: bytes) -> bytes:
    kext_base_offset = SYNTHETIC_IOHID_HEADER_FILEOFF
    text_exec_top_offset = SYNTHETIC_TEXT_EXEC_TOP_FILEOFF + (
        SYNTHETIC_TEXT_EXEC_VA - SYNTHETIC_TEXT_EXEC_TOP_VA
    )
    text_exec_fileoff = text_exec_top_offset - kext_base_offset
    if text_exec_fileoff <= 0:
        raise ValueError("synthetic IOHIDFamily layout is invalid")

    text_exec_size = len(SYNTHETIC_TEXT_EXEC_BYTES)
    cstring_size = len(SYNTHETIC_IOHID_CSTRING_BYTES)
    if (
        SYNTHETIC_IOHID_CSTRING_OFFSET + cstring_size
        > SYNTHETIC_IOHID_TEXT_SIZE
    ):
        raise ValueError("synthetic IOHIDFamily __cstring exceeds __TEXT")
    data = _synthetic_iohid_data()
    data_size = len(data)
    embedded_commands = b"".join(
        (
            _segment_command_64(
                b"__TEXT",
                vmaddr=SYNTHETIC_IOHID_LOAD_ADDRESS,
                vmsize=SYNTHETIC_IOHID_TEXT_SIZE,
                fileoff=0,
                filesize=SYNTHETIC_IOHID_TEXT_SIZE,
                maxprot=1,
                initprot=1,
                nsects=1,
            ),
            _section_64(
                b"__cstring",
                b"__TEXT",
                vmaddr=SYNTHETIC_IOHID_CSTRING_VA,
                size=cstring_size,
                fileoff=SYNTHETIC_IOHID_CSTRING_OFFSET,
                flags=0x2,
            ),
            _segment_command_64(
                b"__TEXT_EXEC",
                vmaddr=SYNTHETIC_TEXT_EXEC_VA,
                vmsize=text_exec_size,
                fileoff=text_exec_fileoff,
                filesize=text_exec_size,
                maxprot=5,
                initprot=5,
                nsects=1,
            ),
            _section_64(
                b"__text",
                b"__TEXT_EXEC",
                vmaddr=SYNTHETIC_TEXT_EXEC_VA,
                size=text_exec_size,
                fileoff=text_exec_fileoff,
                flags=0x80000400,
            ),
            _segment_command_64(
                b"__DATA_CONST",
                vmaddr=SYNTHETIC_DATA_VA,
                vmsize=data_size,
                fileoff=SYNTHETIC_DATA_EMBEDDED_FILEOFF,
                filesize=data_size,
                maxprot=1,
                initprot=1,
                nsects=1,
            ),
            _section_64(
                b"__const",
                b"__DATA_CONST",
                vmaddr=SYNTHETIC_DATA_VA,
                size=data_size,
                fileoff=SYNTHETIC_DATA_EMBEDDED_FILEOFF,
            ),
            _uuid_command(SYNTHETIC_IOHID_UUID),
            struct.pack("<II4I", 0x2, 24, 0, 0, 0, 0),
        )
    )
    embedded = bytearray(
        struct.pack(
            "<8I",
            0xFEEDFACF,
            0x0100000C,
            0,
            0xB,
            5,
            len(embedded_commands),
            0,
            0,
        )
        + embedded_commands
    )
    if len(embedded) > SYNTHETIC_IOHID_CSTRING_OFFSET:
        raise ValueError("synthetic IOHIDFamily header overlaps __cstring")
    embedded.extend(
        b"\0" * (SYNTHETIC_IOHID_CSTRING_OFFSET - len(embedded))
    )
    embedded.extend(SYNTHETIC_IOHID_CSTRING_BYTES)
    if len(embedded) > text_exec_fileoff:
        raise ValueError("synthetic IOHIDFamily __TEXT overlaps __TEXT_EXEC")
    embedded.extend(b"\0" * (text_exec_fileoff - len(embedded)))
    embedded.extend(SYNTHETIC_TEXT_EXEC_BYTES)

    info_offset = 0x1000
    info_segment = _segment_command_64(
        b"__PRELINK_INFO",
        vmaddr=0xFFFF_FFF0_07BB_C000,
        vmsize=len(xml),
        fileoff=info_offset,
        filesize=len(xml),
        maxprot=3,
        initprot=3,
        nsects=1,
    )
    info_section = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__info".ljust(16, b"\0"),
        b"__PRELINK_INFO".ljust(16, b"\0"),
        0,
        len(xml),
        info_offset,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    )
    prelink_text_segment = _segment_command_64(
        b"__PRELINK_TEXT",
        vmaddr=SYNTHETIC_PRELINK_TEXT_VA,
        vmsize=SYNTHETIC_PRELINK_TEXT_SIZE,
        fileoff=SYNTHETIC_PRELINK_TEXT_FILEOFF,
        filesize=SYNTHETIC_PRELINK_TEXT_SIZE,
        maxprot=1,
        initprot=1,
    )
    text_exec_top_segment = _segment_command_64(
        b"__PLK_TEXT_EXEC",
        vmaddr=SYNTHETIC_TEXT_EXEC_TOP_VA,
        vmsize=SYNTHETIC_TEXT_EXEC_TOP_SIZE,
        fileoff=SYNTHETIC_TEXT_EXEC_TOP_FILEOFF,
        filesize=SYNTHETIC_TEXT_EXEC_TOP_SIZE,
        maxprot=5,
        initprot=5,
    )
    data_top_segment = _segment_command_64(
        b"__PLK_DATA_CONST",
        vmaddr=SYNTHETIC_DATA_VA,
        vmsize=data_size,
        fileoff=SYNTHETIC_DATA_TOP_FILEOFF,
        filesize=data_size,
        maxprot=1,
        initprot=1,
    )
    commands = (
        info_segment
        + info_section
        + prelink_text_segment
        + text_exec_top_segment
        + data_top_segment
        + _uuid_command(SYNTHETIC_KERNELCACHE_UUID)
    )
    header = struct.pack(
        "<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 5, len(commands), 0, 0
    )
    total_size = max(
        info_offset + len(xml),
        kext_base_offset + len(embedded),
        SYNTHETIC_TEXT_EXEC_TOP_FILEOFF + SYNTHETIC_TEXT_EXEC_TOP_SIZE,
        SYNTHETIC_DATA_TOP_FILEOFF + data_size,
    )
    result = bytearray(total_size)
    result[:len(header) + len(commands)] = header + commands
    result[info_offset:info_offset + len(xml)] = xml
    result[kext_base_offset:kext_base_offset + len(embedded)] = embedded
    result[
        SYNTHETIC_DATA_TOP_FILEOFF:SYNTHETIC_DATA_TOP_FILEOFF + data_size
    ] = data
    return bytes(result)


def make_kernelcache(*, with_prelink: bool = True, with_iohid_macho: bool = False) -> bytes:
    xml = (
        b'<dict><key>_PrelinkInfoDictionary</key><array>'
        b'<dict><key>CFBundleIdentifier</key><string ID="bundle">com.apple.iokit.IOHIDFamily</string>'
        b'<key>CFBundleExecutable</key><string ID="exec">IOHIDFamily</string>'
        b'<key>_PrelinkExecutableLoadAddr</key><integer>0xfffffff004e1a6c0</integer>'
        b'<key>_PrelinkExecutableSize</key><integer>0x623a</integer>'
        b'<key>_PrelinkBundlePath</key><string>/System/Library/Extensions/IOHIDFamily.kext</string>'
        b'<key>VersionReference</key><string ID="version">2.0.0</string>'
        b'<key>CFBundleVersion</key><string IDREF="version">ignored</string></dict>'
        b'<dict><key>CFBundleIdentifier</key><string>com.apple.driver.AppleMultitouchSPI</string>'
        b'<key>CFBundleExecutable</key><string>AppleMultitouchSPI</string>'
        b'<key>_PrelinkExecutableLoadAddr</key><integer>0xfffffff004ea0980</integer>'
        b'<key>_PrelinkExecutableSize</key><integer>0x4dac</integer>'
        b'<key>_PrelinkBundlePath</key><string>/System/Library/Extensions/AppleMultitouchSPI.kext</string>'
        b'<key>CFBundleVersion</key><string>6140.3</string></dict>'
        b'<dict><key>CFBundleIdentifier</key><string>com.apple.driver.AppleMultitouchDriver</string>'
        b'<key>CFBundleExecutable</key><string>AppleMultitouchDriver</string>'
        b'<key>_PrelinkExecutableLoadAddr</key><integer>0xfffffff004ee3740</integer>'
        b'<key>_PrelinkExecutableSize</key><integer>0x584a</integer>'
        b'<key>_PrelinkBundlePath</key><string>/System/Library/Extensions/AppleMultitouchDriver.kext</string>'
        b'<key>CFBundleVersion</key><string>6140.3</string></dict>'
        b'</array></dict>'
    )
    if not with_prelink:
        return struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0, 0)
    if with_iohid_macho:
        return _make_kernelcache_with_iohid_macho(xml)
    offset = 0x1000
    segment_size = 72 + 80
    header = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 1, segment_size, 0, 0)
    segment = struct.pack(
        "<II16sQQQQiiII",
        0x19,
        segment_size,
        b"__PRELINK_INFO\0\0\0",
        0,
        len(xml),
        offset,
        len(xml),
        0,
        0,
        1,
        0,
    )
    section = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__info\0\0\0\0\0\0\0\0\0\0",
        b"__PRELINK_INFO\0\0\0",
        0,
        len(xml),
        offset,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    )
    return header + segment + section + b"\0" * (offset - len(header) - len(segment) - len(section)) + xml


class AuditToolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory(prefix="audit-20h392-")
        self.addCleanup(self.tempdir.cleanup)
        self.root = pathlib.Path(self.tempdir.name)
        self.sample = self.root / "kernelcache"
        self.sample.write_bytes(make_kernelcache())
        self.sha256 = hashlib.sha256(self.sample.read_bytes()).hexdigest()

    def run_helper(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["python3", str(HELPER), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_synthetic_success_and_idref(self) -> None:
        result = AUDIT.audit_kernelcache(self.sample, self.sha256)
        self.assertEqual(result["abi_qualification"], "UNQUALIFIED")
        self.assertEqual(result["expected_sha256"], self.sha256)
        self.assertFalse(result["stock_metadata_evidence"])
        self.assertFalse(result["stock_kernelcache_pin"]["matched"])
        self.assertEqual(len(result["targets"]), 3)
        self.assertEqual(result["targets"][0]["version"], "2.0.0")
        self.assertEqual(result["targets"][0]["size"], 0x623A)
        self.assertEqual(result["targets"][0]["load_address"], "0xfffffff004e1a6c0")
        binary = result["binary_internal"]
        self.assertEqual(binary["status"], "unavailable")
        self.assertFalse(binary["used_for_abi_qualification"])
        self.assertIn("IOHIDFamily", binary["reason"])
        self.assertEqual(binary["file_backed_sections"], [])

    def test_synthetic_iohid_family_text_exec_identity_and_contract(self) -> None:
        sample = self.root / "kernelcache-iohid"
        sample.write_bytes(make_kernelcache(with_iohid_macho=True))
        digest = hashlib.sha256(sample.read_bytes()).hexdigest()
        result = AUDIT.audit_kernelcache(sample, digest)

        identity = result["iohid_family_text_exec"]
        self.assertEqual(identity["status"], "available")
        self.assertEqual(identity["bundle_identifier"], "com.apple.iokit.IOHIDFamily")
        self.assertEqual(identity["segment"], "__TEXT_EXEC")
        self.assertEqual(identity["vm_address"], f"0x{SYNTHETIC_TEXT_EXEC_VA:x}")
        self.assertEqual(identity["size"], len(SYNTHETIC_TEXT_EXEC_BYTES))
        self.assertEqual(
            identity["file_offset"],
            SYNTHETIC_TEXT_EXEC_TOP_FILEOFF
            + (SYNTHETIC_TEXT_EXEC_VA - SYNTHETIC_TEXT_EXEC_TOP_VA),
        )
        self.assertEqual(
            identity["sha256"],
            hashlib.sha256(SYNTHETIC_TEXT_EXEC_BYTES).hexdigest(),
        )
        self.assertIsNone(identity["reason"])

        contract = result["abi_contract"]
        self.assertEqual(contract["abi_qualification"], "UNQUALIFIED")
        self.assertEqual(contract["bundle_identifier"], "com.apple.iokit.IOHIDFamily")
        self.assertEqual(contract["class_name"], "IOHIDDevice")
        self.assertEqual(contract["evidence"]["kernelcache_sha256"], digest)
        self.assertEqual(
            contract["evidence"]["kernelcache_uuid"], SYNTHETIC_KERNELCACHE_UUID.hex()
        )
        self.assertEqual(
            contract["evidence"]["iohid_family_uuid"], SYNTHETIC_IOHID_UUID.hex()
        )
        self.assertFalse(contract["evidence"]["stock_kernelcache_pin_matched"])
        self.assertEqual(
            contract["evidence"]["iohid_family_text_exec_sha256"], identity["sha256"]
        )
        self.assertEqual(contract["evidence"]["iohid_family_text_exec_status"], "available")
        self.assertEqual(contract["evidence"]["symtab_symbol_count"], 0)

        layout = contract["iohid_device"]
        self.assertEqual(layout["status"], "unavailable")
        self.assertIsNone(layout["instance_size"])
        self.assertIsNone(layout["vtable_layout"])
        self.assertIn("stripped", layout["reason"].lower())
        self.assertIn("0 symbols", layout["reason"])
        self.assertFalse(contract["contract_complete"])
        self.assertEqual(
            contract["blockers"],
            [
                "IOHIDDevice instance size is unverified",
                "IOHIDDevice vtable layout is unverified",
                "IOHIDDevice method signatures are unverified",
            ],
        )

        binary = result["binary_internal"]
        self.assertEqual(binary["status"], "available")
        self.assertFalse(binary["used_for_abi_qualification"])
        self.assertIsNone(binary["reason"])
        sections = {item["name"]: item for item in binary["file_backed_sections"]}
        self.assertEqual(
            set(sections),
            {"__TEXT.__cstring", "__TEXT_EXEC.__text", "__DATA_CONST.__const"},
        )
        cstring = sections["__TEXT.__cstring"]
        self.assertEqual(cstring["vm_address"], f"0x{SYNTHETIC_IOHID_CSTRING_VA:x}")
        self.assertEqual(
            cstring["file_offset"],
            SYNTHETIC_IOHID_HEADER_FILEOFF + SYNTHETIC_IOHID_CSTRING_OFFSET,
        )
        self.assertEqual(cstring["size"], len(SYNTHETIC_IOHID_CSTRING_BYTES))
        self.assertEqual(
            cstring["sha256"],
            hashlib.sha256(SYNTHETIC_IOHID_CSTRING_BYTES).hexdigest(),
        )
        text_section = sections["__TEXT_EXEC.__text"]
        self.assertEqual(
            text_section["file_offset"],
            SYNTHETIC_TEXT_EXEC_TOP_FILEOFF
            + (SYNTHETIC_TEXT_EXEC_VA - SYNTHETIC_TEXT_EXEC_TOP_VA),
        )
        self.assertEqual(
            text_section["sha256"],
            hashlib.sha256(SYNTHETIC_TEXT_EXEC_BYTES).hexdigest(),
        )
        data_section = sections["__DATA_CONST.__const"]
        synthetic_data = _synthetic_iohid_data()
        self.assertEqual(data_section["vm_address"], f"0x{SYNTHETIC_DATA_VA:x}")
        self.assertEqual(data_section["file_offset"], SYNTHETIC_DATA_TOP_FILEOFF)
        self.assertNotEqual(
            data_section["file_offset"],
            SYNTHETIC_IOHID_HEADER_FILEOFF + SYNTHETIC_DATA_EMBEDDED_FILEOFF,
        )
        self.assertEqual(data_section["size"], len(synthetic_data))
        self.assertEqual(
            data_section["sha256"], hashlib.sha256(synthetic_data).hexdigest()
        )

        class_strings = {item["name"]: item for item in binary["class_strings"]}
        self.assertEqual(
            set(class_strings),
            {"IOHIDDevice", "IOHIDEvent", "IOHIDElement", "IOHIDInterface"},
        )
        for name, item in class_strings.items():
            expected_address = _synthetic_class_string_va(name)
            self.assertEqual(item["vm_address"], f"0x{expected_address:x}")
            self.assertEqual(
                item["file_offset"],
                SYNTHETIC_IOHID_HEADER_FILEOFF
                + SYNTHETIC_IOHID_CSTRING_OFFSET
                + _synthetic_exact_cstring_offset(name),
            )
        self.assertEqual(
            binary["class_string_pointer_xref_counts"],
            {
                "IOHIDDevice": 2,
                "IOHIDElement": 1,
                "IOHIDEvent": 1,
                "IOHIDInterface": 1,
            },
        )
        self.assertEqual(
            binary["rtti_marker_counts"],
            {marker: 1 for marker in AUDIT.RTTI_MARKERS},
        )
        runs = binary["executable_pointer_runs"]
        self.assertEqual(runs["run_count"], SYNTHETIC_EXECUTABLE_RUN_COUNT)
        self.assertEqual(runs["max_length"], SYNTHETIC_EXECUTABLE_MAX_RUN_LENGTH)
        self.assertEqual(len(runs["runs"]), 8)
        self.assertTrue(runs["runs_truncated"])
        first_run_offset = synthetic_data.index(struct.pack("<Q", SYNTHETIC_TEXT_EXEC_VA))
        self.assertEqual(
            runs["runs"][0]["vm_address"],
            f"0x{SYNTHETIC_DATA_VA + first_run_offset:x}",
        )
        self.assertEqual(
            runs["runs"][0]["file_offset"],
            SYNTHETIC_DATA_TOP_FILEOFF + first_run_offset,
        )
        self.assertEqual(
            runs["runs"][0]["length"], SYNTHETIC_EXECUTABLE_MAX_RUN_LENGTH
        )

        strict = self.run_helper(
            "--kernelcache",
            str(sample),
            "--expected-sha256",
            digest,
            "--require-abi-contract",
        )
        self.assertEqual(strict.returncode, 3, strict.stderr)
        self.assertEqual(strict.stderr, "")
        strict_json = json.loads(strict.stdout)
        self.assertEqual(strict_json["abi_qualification"], "UNQUALIFIED")
        self.assertFalse(strict_json["abi_contract"]["contract_complete"])
        self.assertEqual(strict_json["binary_internal"]["status"], "available")

    def test_synthetic_missing_iohid_image_marks_contract_unavailable(self) -> None:
        result = AUDIT.audit_kernelcache(self.sample, self.sha256)
        identity = result["iohid_family_text_exec"]
        self.assertEqual(identity["status"], "unavailable")
        self.assertIsNone(identity["sha256"])
        self.assertIn("IOHIDFamily", identity["reason"])

        contract = result["abi_contract"]
        self.assertEqual(contract["abi_qualification"], "UNQUALIFIED")
        self.assertIsNone(contract["evidence"]["iohid_family_text_exec_sha256"])
        self.assertIsNone(contract["evidence"]["iohid_family_uuid"])
        self.assertEqual(contract["evidence"]["iohid_family_text_exec_status"], "unavailable")
        self.assertIsNone(contract["evidence"]["symtab_symbol_count"])
        layout = contract["iohid_device"]
        self.assertEqual(layout["status"], "unavailable")
        self.assertIsNone(layout["instance_size"])
        self.assertIsNone(layout["vtable_layout"])
        self.assertIn("identity unavailable", layout["reason"])
        binary = result["binary_internal"]
        self.assertEqual(binary["status"], "unavailable")
        self.assertFalse(binary["used_for_abi_qualification"])
        self.assertEqual(binary["file_backed_sections"], [])

    def test_cli_json_is_sorted_and_input_is_unchanged(self) -> None:
        before = self.sample.read_bytes()
        result = self.run_helper("--kernelcache", str(self.sample), "--expected-sha256", self.sha256)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        parsed = json.loads(result.stdout)
        self.assertEqual(list(parsed), sorted(parsed))
        self.assertEqual(self.sample.read_bytes(), before)
        repeated = self.run_helper(
            "--kernelcache", str(self.sample), "--expected-sha256", self.sha256
        )
        self.assertEqual(repeated.returncode, 0, repeated.stderr)
        self.assertEqual(repeated.stdout, result.stdout)

    def test_strict_synthetic_incomplete_contract_returns_three_and_json(self) -> None:
        before = self.sample.read_bytes()
        result = self.run_helper(
            "--kernelcache",
            str(self.sample),
            "--expected-sha256",
            self.sha256,
            "--require-abi-contract",
        )
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertEqual(result.stderr, "")
        parsed = json.loads(result.stdout)
        self.assertFalse(parsed["abi_contract"]["contract_complete"])
        self.assertEqual(parsed["abi_qualification"], "UNQUALIFIED")
        self.assertEqual(parsed["binary_internal"]["status"], "unavailable")
        self.assertEqual(self.sample.read_bytes(), before)

    def test_wrong_sha256_is_rejected(self) -> None:
        result = self.run_helper("--kernelcache", str(self.sample), "--expected-sha256", "0" * 64)
        self.assertEqual(result.returncode, 2)
        self.assertIn("SHA-256 mismatch", result.stderr)

    def test_missing_prelink_section_is_rejected(self) -> None:
        missing = self.root / "missing"
        missing.write_bytes(make_kernelcache(with_prelink=False))
        digest = hashlib.sha256(missing.read_bytes()).hexdigest()
        result = self.run_helper("--kernelcache", str(missing), "--expected-sha256", digest)
        self.assertEqual(result.returncode, 2)
        self.assertIn("missing __PRELINK_INFO.__info section", result.stderr)

    @unittest.skipUnless(LIVE_KERNELCACHE.is_file(), "local 20H392 stock kernelcache is unavailable")
    def test_pinned_live_20h392_stock_kernelcache(self) -> None:
        before = LIVE_KERNELCACHE.read_bytes()
        result = AUDIT.audit_kernelcache(
            LIVE_KERNELCACHE, AUDIT.PINNED_STOCK_20H392_SHA256
        )
        self.assertTrue(result["stock_metadata_evidence"])
        self.assertTrue(result["stock_kernelcache_pin"]["matched"])
        self.assertEqual(result["file_sha256"], AUDIT.PINNED_STOCK_20H392_SHA256)
        self.assertEqual([item["bundle_identifier"] for item in result["targets"]], list(AUDIT.TARGET_BUNDLES))
        self.assertEqual(result["abi_qualification"], "UNQUALIFIED")

        identity = result["iohid_family_text_exec"]
        self.assertEqual(identity["status"], "available")
        self.assertEqual(identity["bundle_identifier"], "com.apple.iokit.IOHIDFamily")
        self.assertEqual(identity["segment"], "__TEXT_EXEC")
        self.assertEqual(identity["vm_address"], "0xfffffff00570d000")
        self.assertEqual(identity["size"], 0x438A4)
        self.assertEqual(identity["file_offset"], 0x12D5000)
        self.assertEqual(
            identity["sha256"],
            "65bd5c8a6d32f2cb18ffb7f1497ae89c6156ee4f0b7f40ed28f33f854155b099",
        )

        binary = result["binary_internal"]
        self.assertEqual(binary["status"], "available")
        self.assertFalse(binary["used_for_abi_qualification"])
        self.assertIsNone(binary["reason"])
        sections = {item["name"]: item for item in binary["file_backed_sections"]}
        self.assertEqual(len(sections), 11)
        self.assertEqual(sections["__TEXT.__cstring"]["vm_address"], "0xfffffff004e1ad18")
        self.assertEqual(sections["__TEXT.__cstring"]["file_offset"], 0x9E2D18)
        self.assertEqual(sections["__TEXT.__cstring"]["size"], 0x239E)
        self.assertEqual(sections["__DATA.__data"]["vm_address"], "0xfffffff007a11bc0")
        self.assertEqual(sections["__DATA.__data"]["file_offset"], 0x2BD5BC0)
        self.assertNotEqual(
            sections["__DATA.__data"]["file_offset"], 0x9E26C0 + 0x2BF7500
        )
        class_strings = {item["name"]: item for item in binary["class_strings"]}
        self.assertEqual(class_strings["IOHIDDevice"]["vm_address"], "0xfffffff004e1bc54")
        self.assertEqual(class_strings["IOHIDDevice"]["file_offset"], 0x9E3C54)
        self.assertEqual(class_strings["IOHIDDevice"]["pointer_xref_count"], 0)
        self.assertEqual(binary["class_string_pointer_xref_counts"]["IOHIDDevice"], 0)
        self.assertEqual(
            binary["rtti_marker_counts"],
            {marker: 0 for marker in AUDIT.RTTI_MARKERS},
        )
        runs = binary["executable_pointer_runs"]
        self.assertEqual(runs["run_count"], 158)
        self.assertEqual(runs["max_length"], 230)
        self.assertEqual(len(runs["runs"]), 8)
        self.assertEqual(runs["runs"][0]["vm_address"], "0xfffffff006cb6a80")
        self.assertEqual(runs["runs"][0]["file_offset"], 0x287EA80)
        self.assertEqual(runs["runs"][0]["length"], 20)

        contract = result["abi_contract"]
        self.assertEqual(contract["abi_qualification"], "UNQUALIFIED")
        self.assertEqual(contract["bundle_identifier"], "com.apple.iokit.IOHIDFamily")
        self.assertEqual(contract["class_name"], "IOHIDDevice")
        self.assertEqual(
            contract["evidence"]["kernelcache_sha256"], AUDIT.PINNED_STOCK_20H392_SHA256
        )
        self.assertTrue(contract["evidence"]["stock_kernelcache_pin_matched"])
        self.assertEqual(
            contract["evidence"]["iohid_family_text_exec_sha256"], identity["sha256"]
        )
        self.assertEqual(contract["evidence"]["iohid_family_text_exec_status"], "available")
        self.assertEqual(contract["evidence"]["kernelcache_uuid"], "28e24ce2ba1c38b1ac56c0be08a077bc")
        self.assertEqual(contract["evidence"]["iohid_family_uuid"], "ba576f00111f36d28d3f02226d4183e0")
        self.assertEqual(contract["evidence"]["symtab_symbol_count"], 0)

        layout = contract["iohid_device"]
        self.assertEqual(layout["status"], "unavailable")
        self.assertIsNone(layout["instance_size"])
        self.assertIsNone(layout["vtable_layout"])
        self.assertIn("stripped", layout["reason"].lower())
        self.assertIn("0 symbols", layout["reason"])

        strict = self.run_helper(
            "--kernelcache",
            str(LIVE_KERNELCACHE),
            "--expected-sha256",
            AUDIT.PINNED_STOCK_20H392_SHA256,
            "--require-abi-contract",
        )
        self.assertEqual(strict.returncode, 3, strict.stderr)
        self.assertEqual(strict.stderr, "")
        strict_json = json.loads(strict.stdout)
        self.assertFalse(strict_json["abi_contract"]["contract_complete"])
        self.assertEqual(strict_json["abi_qualification"], "UNQUALIFIED")
        self.assertEqual(strict_json["binary_internal"]["status"], "available")
        self.assertEqual(LIVE_KERNELCACHE.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
