#!/usr/bin/env python3
"""Deterministic host fixture for the sagit F12-to-HID publication boundary.

The fixture covers the deliberately source-independent report contract in
sagit_hid_publication.c (compiled and executed on the host with a capturing
sink), the real F12 decoder from 0058+0061, patch/series application checks
reconstructed from rebased/*.patch only plus an optional real-XNU replay via
--xnu-root, build-v140.sh env/manifest provenance checks, and kernelcache
reuse validation. It never opens a device, sends a report to iOS, or claims
that the 20H392 private IOHID ABI is qualified.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest

MAX_CONTACTS = 10
REPORT_ID = 0x01
DIGITIZER_CONTACT_BYTES = 9
DIGITIZER_REPORT_BYTES = 1 + MAX_CONTACTS * DIGITIZER_CONTACT_BYTES + 3
DIGITIZER_DESCRIPTOR_BYTES = 785
DIGITIZER_FEATURE_ID = 0x02
SCAN_TIME_UNIT_NS = 100_000

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
REBASED = REPO_ROOT / "rebased"
BUILD_SCRIPT = REPO_ROOT / "build-v140.sh"
PINNED_STOCK_20H392_SHA256 = (
    "ae36144edbd1aebce562b662ed0c19053c95026d0950eeab5c9e695fe72e2f71"
)

PATCH_FILES = {
    "0056": "0056-sagit-dwc3-console.patch",
    "0057": "0057-sagit-ufs-ro-probe.patch",
    "0058": "0058-sagit-spmi-touch-probe.patch",
    "0059": "0059-sagit-mdss-display-probe.patch",
    "0060": "0060-sagit-ufs-readonly-media.patch",
    "0061": "0061-sagit-hid-input-publication.patch",
}

# Pinned provenance for the two closure patches. Any edit to these patches must
# update this table together with the manifest expectations.
PINNED_PATCH_SHA256 = {
    "0060-sagit-ufs-readonly-media.patch":
        "c3bc02a25a94edc807b5363097e71e83832f1d456add4dd00f88d6084da1b2eb",
    "0061-sagit-hid-input-publication.patch":
        "6b0ac7939699cb280fe11ce00608a811cc5a803dd75deb5b4b76b7ab175f7af1",
}

SOURCE_ROOT: pathlib.Path | None = None
XNU_ROOT: pathlib.Path | None = None
REAL_BASE_STATUS = "NOT_RUN"
F12_FIXTURE_STATUS = "NOT_RUN"

# Minimal synthetic osfmk/conf/files.arm64 base matching the context lines the
# 0056-0061 hunks anchor on. No external XNU source tree is required.
FILES_ARM64_BASE = (
    "".join(f"base-line-{i}\n" for i in range(1, 42))
    + "osfmk/arm64/arm_vm_init.c\toptional config_pmap_ppl\n"
    + "osfmk/arm64/arm64_hypercall.c\tstandard\n"
    + "osfmk/arm/io_map.c\t\tstandard\n"
    + "osfmk/arm64/loose_ends.c\tstandard\n"
    + "".join(f"tail-line-{i}\n" for i in range(1, 6))
)

# Clean XNU 8796 iokit/KernelConfigTables.cpp shape. The padded prefix keeps
# the 0060 hunk's line numbers aligned; the tail is the exact base context.
KERNEL_CONFIG_TABLES_XNU_8796 = (
    "".join(f"/* xnu-8796 header line {i} */\n" for i in range(1, 35))
    + """const char * gIOKernelConfigTables =
    "("
    "   {"
    "     'IOClass'         = IOPanicPlatform;"
    "     'IOProviderClass' = IOPlatformExpertDevice;"
    "     'IOProbeScore'    = 0:32;"
    "   }"
    ")";
"""
)

# Clean XNU 8796 iokit/conf/files context for the 0060 registration hunk.
IOKIT_CONF_FILES_XNU_8796 = (
    "".join(f"# xnu-8796 iokit line {i}\n" for i in range(1, 125))
    + "# Property tables for kernel-linked objects\n"
    + "\n"
    + "iokit/KernelConfigTables.cpp\t\t\t\toptional iokitcpp\n"
    + "\n"
    + "# BSD shim files\n"
    + "\n"
    + "iokit/bsddev/IOKitBSDInit.cpp\t\t\t\toptional iokitcpp\n"
)


def build_report(frame: list[dict], max_x: int = 1080, max_y: int = 1920) -> bytes:
    if len(frame) > MAX_CONTACTS or max_x <= 0 or max_y <= 0:
        raise ValueError("invalid frame bounds")
    seen: set[int] = set()
    body = bytearray((REPORT_ID, 0))
    for contact in frame:
        if not contact["active"]:
            continue
        slot = contact["slot"]
        if not 0 <= slot < MAX_CONTACTS or slot in seen:
            raise ValueError("duplicate or out-of-range slot")
        if not 0 <= contact["x"] <= max_x or not 0 <= contact["y"] <= max_y:
            raise ValueError("out-of-range coordinate")
        seen.add(slot)
        body.extend(
            (
                slot + 1,
                0x01,
                contact["x"] & 0xFF,
                contact["x"] >> 8,
                contact["y"] & 0xFF,
                contact["y"] >> 8,
                contact["pressure"] & 0xFF,
                contact["width"] & 0xFF,
            )
        )
    body[1] = len(seen)
    return bytes(body)


def contact(slot: int, x: int, y: int, pressure: int = 20, width: int = 4) -> dict:
    return {
        "active": True,
        "slot": slot,
        "x": x,
        "y": y,
        "pressure": pressure,
        "width": width,
    }


class HidReportFixture(unittest.TestCase):
    def test_down(self) -> None:
        self.assertEqual(
            build_report([contact(0, 100, 200)]),
            bytes((1, 1, 1, 1, 100, 0, 200, 0, 20, 4)),
        )

    def test_move_keeps_slot_id(self) -> None:
        first = build_report([contact(2, 100, 200)])
        moved = build_report([contact(2, 101, 202)])
        self.assertEqual(first[2], moved[2])
        self.assertEqual(moved[4:8], bytes((101, 0, 202, 0)))

    def test_multi_contact(self) -> None:
        report = build_report([contact(0, 10, 20), contact(3, 30, 40)])
        self.assertEqual(report[1], 2)
        self.assertEqual((report[2], report[10]), (1, 4))

    def test_neutral_release(self) -> None:
        self.assertEqual(build_report([]), bytes((1, 0)))

    def test_out_of_range_rejection(self) -> None:
        with self.assertRaises(ValueError):
            build_report([contact(0, 1081, 200)])
        with self.assertRaises(ValueError):
            build_report([contact(10, 100, 200)])

    def test_stable_ids_with_sparse_slots(self) -> None:
        down = build_report([contact(7, 100, 200)])
        moved = build_report([contact(1, 50, 60), contact(7, 110, 220)])
        self.assertEqual(down[2], 8)
        self.assertEqual(moved[10], 8)


FINGER_DESCRIPTOR = bytes((
    0x05, 0x0d, 0x09, 0x22, 0xa1, 0x02,
    0x09, 0x42, 0x09, 0x32, 0x09, 0x47, 0x15, 0x00, 0x25, 0x01,
    0x75, 0x01, 0x95, 0x03, 0x81, 0x02,
    0x75, 0x05, 0x95, 0x01, 0x81, 0x03,
    0x09, 0x51, 0x25, 0x09, 0x75, 0x08, 0x81, 0x02,
    0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x26, 0xff, 0x7f,
    0x75, 0x10, 0x95, 0x02, 0x81, 0x02,
    0x05, 0x0d, 0x09, 0x48, 0x09, 0x49, 0x26, 0xff, 0x00,
    0x75, 0x08, 0x95, 0x02, 0x81, 0x02,
    0x75, 0x08, 0x95, 0x01, 0x81, 0x03,
    0xc0,
))
DESCRIPTOR_BEGIN = bytes((
    0x05, 0x0d, 0x09, 0x04, 0xa1, 0x01, 0x85, REPORT_ID,
))
DESCRIPTOR_END = bytes((
    0x05, 0x0d, 0x09, 0x54, 0x15, 0x00, 0x25, 0x0a,
    0x75, 0x08, 0x95, 0x01, 0x81, 0x02,
    0x09, 0x56, 0x27, 0xff, 0xff, 0x00, 0x00, 0x75, 0x10,
    0x55, 0x0c, 0x66, 0x01, 0x10, 0x81, 0x02,
    0x55, 0x00, 0x65, 0x00,
    0x85, DIGITIZER_FEATURE_ID,
    0x09, 0x55, 0x25, 0x0a, 0x75, 0x08, 0x95, 0x01, 0xb1, 0x02,
    0xc0,
))


def build_descriptor() -> bytes:
    return DESCRIPTOR_BEGIN + FINGER_DESCRIPTOR * MAX_CONTACTS + DESCRIPTOR_END


def digitizer_contact(
    active: bool,
    x: int = 0,
    y: int = 0,
    width: int = 0,
    height: int = 0,
) -> dict:
    return {
        "active": active,
        "x": x,
        "y": y,
        "width": width,
        "height": height,
    }


def digitizer_frame(
    max_x: int = 1080,
    max_y: int = 1920,
    scan_time_ns: int = 0,
    contacts: dict[int, dict] | None = None,
) -> dict:
    slots = [digitizer_contact(False) for _ in range(MAX_CONTACTS)]
    if contacts:
        for slot, value in contacts.items():
            if not 0 <= slot < MAX_CONTACTS:
                raise ValueError("out-of-range slot")
            slots[slot] = dict(value)
    return {
        "max_x": max_x,
        "max_y": max_y,
        "scan_time_ns": scan_time_ns,
        "contacts": slots,
    }


def normalize_axis(value: int, maximum: int) -> int:
    return value * 32767 // maximum


def build_digitizer_report(frame: dict) -> bytes:
    max_x = frame["max_x"]
    max_y = frame["max_y"]
    if max_x <= 0 or max_y <= 0:
        raise ValueError("invalid frame bounds")
    if len(frame["contacts"]) != MAX_CONTACTS:
        raise ValueError("fixed 10-slot frame required")

    out = bytearray(DIGITIZER_REPORT_BYTES)
    out[0] = REPORT_ID
    active = 0
    for slot, item in enumerate(frame["contacts"]):
        x = item["x"]
        y = item["y"]
        if not 0 <= x <= max_x or not 0 <= y <= max_y:
            raise ValueError("out-of-range coordinate")
        off = 1 + slot * DIGITIZER_CONTACT_BYTES
        out[off] = 0x07 if item["active"] else 0x04
        out[off + 1] = slot
        out[off + 2:off + 4] = normalize_axis(x, max_x).to_bytes(2, "little")
        out[off + 4:off + 6] = normalize_axis(y, max_y).to_bytes(2, "little")
        out[off + 6] = item["width"] & 0xFF
        out[off + 7] = item["height"] & 0xFF
        out[off + 8] = 0
        if item["active"]:
            active += 1
    out[1 + MAX_CONTACTS * DIGITIZER_CONTACT_BYTES] = active
    scan_time = (frame["scan_time_ns"] // SCAN_TIME_UNIT_NS) & 0xFFFF
    out[-2:] = scan_time.to_bytes(2, "little")
    return bytes(out)


def parse_digitizer_contact(report: bytes, slot: int) -> dict:
    off = 1 + slot * DIGITIZER_CONTACT_BYTES
    return {
        "flags": report[off],
        "id": report[off + 1],
        "x": int.from_bytes(report[off + 2:off + 4], "little"),
        "y": int.from_bytes(report[off + 4:off + 6], "little"),
        "width": report[off + 6],
        "height": report[off + 7],
        "reserved": report[off + 8],
    }


class DeliveryState:
    def __init__(self) -> None:
        self.accepted = [digitizer_contact(False) for _ in range(MAX_CONTACTS)]
        self.neutral_pending = False

    def release(self) -> None:
        self.neutral_pending = True

    def held(self) -> bool:
        return any(contact["active"] for contact in self.accepted)

    def releasing(self) -> bool:
        return self.neutral_pending

    def send(self, frame: dict, sink) -> tuple[int, bytes]:
        if len(frame["contacts"]) != MAX_CONTACTS:
            raise ValueError("fixed 10-slot frame required")
        next_contacts = [dict(contact) for contact in frame["contacts"]]
        if self.neutral_pending:
            next_contacts = [digitizer_contact(False) for _ in range(MAX_CONTACTS)]
        for slot in range(MAX_CONTACTS):
            if not next_contacts[slot]["active"]:
                for key in ("x", "y", "width", "height"):
                    next_contacts[slot][key] = self.accepted[slot][key]
        next_frame = {
            "max_x": frame["max_x"],
            "max_y": frame["max_y"],
            "scan_time_ns": frame["scan_time_ns"],
            "contacts": next_contacts,
        }
        report = build_digitizer_report(next_frame)
        rc = sink(report)
        if rc != 0:
            return rc, report
        self.accepted = [dict(contact) for contact in next_contacts]
        self.neutral_pending = False
        return 0, report


class DigitizerReportFixture(unittest.TestCase):
    def test_descriptor_matches_donor_layout(self) -> None:
        descriptor = build_descriptor()
        self.assertEqual(len(descriptor), DIGITIZER_DESCRIPTOR_BYTES)
        self.assertEqual(
            descriptor,
            DESCRIPTOR_BEGIN + FINGER_DESCRIPTOR * MAX_CONTACTS + DESCRIPTOR_END,
        )
        self.assertEqual(descriptor[7], REPORT_ID)
        self.assertEqual(descriptor.count(FINGER_DESCRIPTOR), MAX_CONTACTS)
        self.assertIn(bytes((0x85, DIGITIZER_FEATURE_ID)), descriptor)

    def test_fixed_length_all_slots_and_stable_ids(self) -> None:
        report = build_digitizer_report(digitizer_frame(contacts={
            0: digitizer_contact(True, 100, 200, 4, 3),
            7: digitizer_contact(True, 300, 400, 9, 8),
        }))
        self.assertEqual(len(report), DIGITIZER_REPORT_BYTES)
        self.assertEqual(report[0], REPORT_ID)
        self.assertEqual(report[91], 2)
        for slot in range(MAX_CONTACTS):
            parsed = parse_digitizer_contact(report, slot)
            self.assertEqual(parsed["id"], slot)
            self.assertEqual(parsed["flags"], 0x07 if slot in (0, 7) else 0x04)
            self.assertEqual(parsed["reserved"], 0)

    def test_normalization_width_height_and_scan_time(self) -> None:
        report = build_digitizer_report(digitizer_frame(
            scan_time_ns=123_456_789,
            contacts={
                0: digitizer_contact(True, 1080, 1920, 4, 3),
                7: digitizer_contact(True, 100, 200, 9, 8),
            },
        ))
        c0 = parse_digitizer_contact(report, 0)
        c7 = parse_digitizer_contact(report, 7)
        self.assertEqual((c0["x"], c0["y"]), (32767, 32767))
        self.assertEqual((c7["x"], c7["y"]), (3033, 3413))
        self.assertEqual((c0["width"], c0["height"]), (4, 3))
        self.assertEqual((c7["width"], c7["height"]), (9, 8))
        self.assertEqual(int.from_bytes(report[92:94], "little"), 1234)

        wrapped = build_digitizer_report(
            digitizer_frame(scan_time_ns=0x10000 * SCAN_TIME_UNIT_NS)
        )
        self.assertEqual(int.from_bytes(wrapped[92:94], "little"), 0)

    def test_stable_id_across_move(self) -> None:
        down = build_digitizer_report(digitizer_frame(
            contacts={7: digitizer_contact(True, 100, 200)},
        ))
        moved = build_digitizer_report(digitizer_frame(
            contacts={7: digitizer_contact(True, 110, 220)},
        ))
        self.assertEqual(parse_digitizer_contact(down, 7)["id"], 7)
        self.assertEqual(parse_digitizer_contact(moved, 7)["id"], 7)
        self.assertNotEqual(
            parse_digitizer_contact(down, 7)["x"],
            parse_digitizer_contact(moved, 7)["x"],
        )

    def test_neutral_all_slots_present(self) -> None:
        report = build_digitizer_report(digitizer_frame())
        self.assertEqual(len(report), DIGITIZER_REPORT_BYTES)
        self.assertEqual(report[0], REPORT_ID)
        self.assertEqual(report[91], 0)
        for slot in range(MAX_CONTACTS):
            parsed = parse_digitizer_contact(report, slot)
            self.assertEqual(parsed["flags"], 0x04)
            self.assertEqual(parsed["id"], slot)
            self.assertEqual((parsed["x"], parsed["y"]), (0, 0))

    def test_ten_active_contacts(self) -> None:
        contacts = {
            slot: digitizer_contact(True, slot, slot, slot, slot)
            for slot in range(MAX_CONTACTS)
        }
        report = build_digitizer_report(digitizer_frame(contacts=contacts))
        self.assertEqual(report[91], MAX_CONTACTS)
        for slot in range(MAX_CONTACTS):
            self.assertEqual(parse_digitizer_contact(report, slot)["flags"], 0x07)

    def test_invalid_bounds(self) -> None:
        with self.assertRaises(ValueError):
            build_digitizer_report(digitizer_frame(max_x=0))
        with self.assertRaises(ValueError):
            build_digitizer_report(digitizer_frame(
                contacts={0: digitizer_contact(True, 1081, 0)},
            ))


class DigitizerDeliveryFixture(unittest.TestCase):
    def test_release_preserves_last_accepted_coordinates(self) -> None:
        state = DeliveryState()
        down = digitizer_frame(
            scan_time_ns=100_000,
            contacts={
                0: digitizer_contact(True, 100, 200, 4, 3),
                7: digitizer_contact(True, 300, 400, 9, 8),
            },
        )
        rc, _ = state.send(down, lambda _: 0)
        self.assertEqual(rc, 0)
        self.assertTrue(state.held())
        self.assertFalse(state.releasing())

        state.release()
        self.assertTrue(state.releasing())
        release = digitizer_frame(scan_time_ns=200_000)
        rc, report = state.send(release, lambda _: 0)
        self.assertEqual(rc, 0)
        self.assertFalse(state.held())
        self.assertFalse(state.releasing())
        self.assertEqual(report[91], 0)

        c0 = parse_digitizer_contact(report, 0)
        self.assertEqual(c0["flags"], 0x04)
        self.assertEqual(
            (c0["x"], c0["y"]),
            (normalize_axis(100, 1080), normalize_axis(200, 1920)),
        )
        self.assertEqual((c0["width"], c0["height"]), (4, 3))

        c7 = parse_digitizer_contact(report, 7)
        self.assertEqual(c7["flags"], 0x04)
        self.assertEqual(
            (c7["x"], c7["y"]),
            (normalize_axis(300, 1080), normalize_axis(400, 1920)),
        )
        self.assertEqual((c7["width"], c7["height"]), (9, 8))

        untouched = parse_digitizer_contact(report, 1)
        self.assertEqual((untouched["flags"], untouched["x"], untouched["y"]),
                         (0x04, 0, 0))

    def test_neutral_initial_state(self) -> None:
        state = DeliveryState()
        self.assertFalse(state.held())
        self.assertFalse(state.releasing())
        rc, report = state.send(digitizer_frame(), lambda _: 0)
        self.assertEqual(rc, 0)
        self.assertEqual(len(report), DIGITIZER_REPORT_BYTES)
        self.assertEqual(report[91], 0)
        for slot in range(MAX_CONTACTS):
            parsed = parse_digitizer_contact(report, slot)
            self.assertEqual(parsed["flags"], 0x04)
            self.assertEqual(parsed["id"], slot)
            self.assertEqual((parsed["x"], parsed["y"]), (0, 0))

    def test_failed_sink_keeps_accepted_state_and_coordinates(self) -> None:
        state = DeliveryState()
        down = digitizer_frame(contacts={
            0: digitizer_contact(True, 100, 200, 4, 3),
        })
        rc, _ = state.send(down, lambda _: 0)
        self.assertEqual(rc, 0)
        state.release()

        release = digitizer_frame(contacts={
            0: digitizer_contact(True, 900, 900, 1, 1),
        })
        rc, failed_report = state.send(release, lambda _: -7)
        self.assertEqual(rc, -7)
        self.assertEqual(failed_report[91], 0)
        self.assertTrue(state.held())
        self.assertTrue(state.releasing())

        rc, report = state.send(digitizer_frame(), lambda _: 0)
        self.assertEqual(rc, 0)
        self.assertFalse(state.held())
        self.assertFalse(state.releasing())
        c0 = parse_digitizer_contact(report, 0)
        self.assertEqual(c0["flags"], 0x04)
        self.assertEqual(
            (c0["x"], c0["y"]),
            (normalize_axis(100, 1080), normalize_axis(200, 1920)),
        )
        self.assertEqual((c0["width"], c0["height"]), (4, 3))


def patch_text(name: str) -> str:
    return (REBASED / name).read_text()


def patch_sections(text: str) -> dict[str, str]:
    sections: dict[str, list[str]] = {}
    current: str | None = None
    for line in text.splitlines(keepends=True):
        if line.startswith("diff --git "):
            parts = line.split()
            target = parts[3][2:] if parts[3].startswith("b/") else parts[3]
            current = target
            sections[current] = [line]
        elif current is not None:
            sections[current].append(line)
    return {target: "".join(lines) for target, lines in sections.items()}


def extract_new_file(section: str) -> str:
    out: list[str] = []
    in_hunk = False
    for line in section.splitlines(keepends=True):
        if line.startswith("@@"):
            in_hunk = True
            continue
        if line.startswith(("--- ", "+++ ", "new file", "index ", "old mode", "new mode")):
            continue
        if in_hunk and line.startswith("+"):
            out.append(line[1:])
    return "".join(out)


def apply_patch_to_files(
    files: dict[str, str], patch: str
) -> tuple[int, str, dict[str, str]]:
    if shutil.which("git") is None:
        raise AssertionError("git is required for deterministic patch checks")
    with tempfile.TemporaryDirectory(prefix="sagit-patch-") as temp:
        root = pathlib.Path(temp)
        for rel, content in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        patch_path = root / ".check.patch"
        patch_path.write_text(patch)
        check = subprocess.run(
            ["git", "apply", "--check", str(patch_path)],
            cwd=root,
            capture_output=True,
            text=True,
        )
        if check.returncode != 0:
            return check.returncode, check.stderr.strip(), files
        applied = subprocess.run(
            ["git", "apply", str(patch_path)],
            cwd=root,
            capture_output=True,
            text=True,
        )
        if applied.returncode != 0:
            return applied.returncode, applied.stderr.strip(), files
        updated = {}
        for rel in files:
            path = root / rel
            if path.is_file():
                updated[rel] = path.read_text()
        return 0, "", updated


def materialize_git_tree(
    source_root: pathlib.Path, destination: pathlib.Path
) -> None:
    archive_path = destination.parent / "base.tar"
    with archive_path.open("wb") as output:
        result = subprocess.run(
            ["git", "-C", str(source_root), "archive", "--format=tar", "HEAD"],
            stdout=output,
            stderr=subprocess.PIPE,
        )
    if result.returncode != 0:
        raise AssertionError(
            f"git archive failed for {source_root} (rc={result.returncode}): "
            f"{result.stderr.decode('utf-8', errors='replace').strip()}"
        )
    with tarfile.open(archive_path, mode="r:") as archive:
        try:
            archive.extractall(destination, filter="data")
        except TypeError:
            archive.extractall(destination)


def parse_probe_series_order() -> list[str]:
    text = BUILD_SCRIPT.read_text()
    match = re.search(
        r"for probe_patch in \\\n((?:[ \t]+[^\n]+\\\n)*[ \t]+[^\n]+)\n",
        text,
    )
    if not match:
        raise AssertionError("probe_patch loop not found in build-v140.sh")
    return [
        line.strip().rstrip("\\").strip()
        for line in match.group(1).splitlines()
    ]


class PatchSeriesFixture(unittest.TestCase):
    def test_0061_files_arm64_applies_strictly_after_input_probe(self) -> None:
        sections = {
            key: patch_sections(patch_text(name))
            for key, name in PATCH_FILES.items()
        }
        probe_order = parse_probe_series_order()
        self.assertEqual(
            probe_order,
            [
                PATCH_FILES["0057"],
                PATCH_FILES["0058"],
                PATCH_FILES["0059"],
                PATCH_FILES["0061"],
            ],
        )
        files = {"osfmk/conf/files.arm64": FILES_ARM64_BASE}
        for name in [PATCH_FILES["0056"], *probe_order]:
            section = sections[name.split("-")[0]]["osfmk/conf/files.arm64"]
            rc, err, files = apply_patch_to_files(files, section)
            self.assertEqual(rc, 0, f"{name}: {err}")
        lines = files["osfmk/conf/files.arm64"].splitlines()
        index = {
            line.split("\t")[0]: i
            for i, line in enumerate(lines)
            if line.startswith("osfmk/arm64/sagit_")
        }
        self.assertEqual(
            index["osfmk/arm64/sagit_input_probe.c"] + 1,
            index["osfmk/arm64/sagit_hid_publication.c"],
        )
        self.assertEqual(
            index["osfmk/arm64/sagit_hid_publication.c"] + 1,
            index["osfmk/arm64/sagit_disp_probe.c"],
        )

    def test_0061_input_probe_hunks_apply_to_0058(self) -> None:
        p58 = patch_sections(patch_text(PATCH_FILES["0058"]))
        p61 = patch_sections(patch_text(PATCH_FILES["0061"]))
        target = "osfmk/arm64/sagit_input_probe.c"
        files = {target: extract_new_file(p58[target])}
        rc, err, files = apply_patch_to_files(files, p61[target])
        self.assertEqual(rc, 0, err)
        updated = files[target]
        self.assertIn('#include "sagit_hid_publication.h"', updated)
        self.assertIn("sagit_hid_publish_touch_frame", updated)
        self.assertIn("struct sagit_hid_digitizer_frame digitizer = {0};", updated)
        self.assertIn("dst->width = src->wx;", updated)
        self.assertIn("dst->height = src->wy;", updated)
        self.assertIn("sagit_hid_delivery_send(delivery, &digitizer, sink,", updated)
        self.assertIn("int rc = sagit_hid_publish_touch_frame(frame,", updated)
        self.assertNotIn("sagit_hid_publish_frame", updated)
        self.assertIn("sagit_hid_emit_frame", updated)
        self.assertIn("sagit_hid_diagnostic_sink", updated)
        self.assertIn(
            "sagit_hid_set_report_sink(sagit_hid_diagnostic_sink, &g_hid_diagnostic);",
            updated,
        )
        self.assertIn('sink=diagnostic', updated)
        self.assertIn('PE_parse_boot_argn("sagit_hid_publish"', updated)
        self.assertIn("g_input.hid_publish = (hid_arg == 1);", updated)
        self.assertIn("sagit_hid_native_abi_qualified()", updated)
        self.assertIn("sagit_hid_delivery_terminal_release", updated)
        self.assertIn("sagit_hid_terminal_epilogue(void)", updated)

    def test_0061_terminal_epilogue_covers_touch_stop_paths(self) -> None:
        updated = load_input_probe_source()
        self.assertIsNotNone(updated)
        assert updated is not None
        self.assertIn("sagit_hid_delivery_terminal_release", updated)
        self.assertIn("sagit_hid_terminal_epilogue(void)", updated)
        self.assertEqual(updated.count("sagit_hid_terminal_epilogue();"), 4)
        for marker in (
            "RMI4 polling stopped after repeated I2C errors",
            "RMI4 paused on status=",
            "RMI4 data polling stopped after repeated I2C errors",
        ):
            offset = updated.index(marker)
            self.assertIn(
                "sagit_hid_terminal_epilogue();",
                updated[offset:offset + 400],
                marker,
            )
        stop_offset = updated.index(
            'SAGIT_INPUT_PRINTF("sagit_input: polling stopped'
        )
        self.assertIn(
            "sagit_hid_terminal_epilogue();",
            updated[stop_offset - 160:stop_offset],
        )

    def test_0060_media_patch_applies_to_0057_ufs_probe(self) -> None:
        p57 = patch_sections(patch_text(PATCH_FILES["0057"]))
        p60 = patch_sections(patch_text(PATCH_FILES["0060"]))
        targets = [
            "osfmk/arm64/sagit_ufs_ro_probe.c",
            "osfmk/arm64/sagit_ufs_ro_probe.h",
        ]
        files = {target: extract_new_file(p57[target]) for target in targets}
        for target in targets:
            rc, err, files = apply_patch_to_files(files, p60[target])
            self.assertEqual(rc, 0, f"{target}: {err}")
        probe_c = files["osfmk/arm64/sagit_ufs_ro_probe.c"]
        self.assertIn("sagit_ufs_media_open", probe_c)
        self.assertIn('PE_parse_boot_argn("sagit_ufs_media"', probe_c)
        self.assertIn("iokit/SagitUFSReadOnly.cpp", p60)
        self.assertIn("iokit/KernelConfigTables.cpp", p60)
        self.assertIn("iokit/conf/files", p60)

    def test_0060_iokit_conf_files_registers_media_driver(self) -> None:
        p60 = patch_sections(patch_text(PATCH_FILES["0060"]))
        target = "iokit/conf/files"
        self.assertIn(target, p60)
        rc, err, files = apply_patch_to_files(
            {target: IOKIT_CONF_FILES_XNU_8796}, p60[target]
        )
        self.assertEqual(rc, 0, err)
        lines = files[target].splitlines()
        kernel_tables = "iokit/KernelConfigTables.cpp\t\t\t\toptional iokitcpp"
        media_driver = "iokit/SagitUFSReadOnly.cpp\t\t\t\toptional iokitcpp"
        self.assertIn(kernel_tables, lines)
        self.assertIn(media_driver, lines)
        self.assertEqual(
            lines.index(media_driver),
            lines.index(kernel_tables) + 1,
        )

    def test_0060_kernel_config_tables_applies_to_clean_and_ramblock_bases(self) -> None:
        p60 = patch_sections(patch_text(PATCH_FILES["0060"]))
        target = "iokit/KernelConfigTables.cpp"
        native_ramblock_entry = (
            '    "   {"\n'
            '    "     \'IOClass\'         = NativeRamBlock;"\n'
            '    "     \'IOProviderClass\' = IOPlatformExpertDevice;"\n'
            '    "     \'IOProbeScore\'    = 900:32;"\n'
            '    "   },"\n'
            '    "   {"\n'
        )
        ramblock_base = KERNEL_CONFIG_TABLES_XNU_8796.replace(
            '    "   {"\n'
            '    "     \'IOClass\'         = IOPanicPlatform;"\n',
            native_ramblock_entry
            + '    "     \'IOClass\'         = IOPanicPlatform;"\n',
            1,
        )
        cases = (
            ("clean-xnu-8796", KERNEL_CONFIG_TABLES_XNU_8796, 5),
            ("native-ramblock", ramblock_base, 6),
        )
        for label, base, expected_io_classes in cases:
            with self.subTest(label=label):
                rc, err, files = apply_patch_to_files(
                    {target: base}, p60[target]
                )
                self.assertEqual(rc, 0, f"{label}: {err}")
                updated = files[target]
                self.assertEqual(
                    updated.count("'IOClass'"), expected_io_classes
                )
                self.assertLess(
                    updated.index("'IOClass'         = SagitUFSReadOnly;"),
                    updated.index("'IOClass'         = IOPanicPlatform;"),
                )

    def test_build_script_leaves_media_driver_to_xnu(self) -> None:
        script = (REPO_ROOT / "scripts/build-source-storage-arm64.py").read_text()
        self.assertNotIn("SagitUFSReadOnly", script)
        self.assertNotIn("iokit/SagitUFSReadOnly.cpp", script)

    def test_patch_sha256_pinned(self) -> None:
        for name, expected in PINNED_PATCH_SHA256.items():
            digest = hashlib.sha256((REBASED / name).read_bytes()).hexdigest()
            self.assertEqual(digest, expected, name)


class RealBasePatchFixture(unittest.TestCase):
    def setUp(self) -> None:
        if XNU_ROOT is None:
            self.skipTest("--xnu-root not supplied")

    def test_0060_applies_after_0056_0059_on_clean_xnu_tree(self) -> None:
        global REAL_BASE_STATUS
        assert XNU_ROOT is not None
        with tempfile.TemporaryDirectory(prefix="sagit-xnu-0060-") as temp:
            root = pathlib.Path(temp) / "tree"
            root.mkdir()
            materialize_git_tree(XNU_ROOT, root)
            for key in ("0056", "0057", "0058", "0059", "0060"):
                patch_path = REBASED / PATCH_FILES[key]
                for check in (True, False):
                    command = ["git", "apply"]
                    if check:
                        command.append("--check")
                    command.append(str(patch_path))
                    result = subprocess.run(
                        command,
                        cwd=root,
                        capture_output=True,
                        text=True,
                    )
                    action = "check" if check else "apply"
                    self.assertEqual(
                        result.returncode,
                        0,
                        f"{PATCH_FILES[key]} {action} failed: "
                        f"{result.stderr.strip()}",
                    )
            media = (root / "iokit/SagitUFSReadOnly.cpp").read_text()
            probe = (root / "osfmk/arm64/sagit_ufs_ro_probe.c").read_text()
            config = (root / "iokit/KernelConfigTables.cpp").read_text()
            files_conf = (root / "iokit/conf/files").read_text()
            self.assertIn("getDirection() != kIODirectionIn", media)
            self.assertIn("kIOReturnNotWritable", media)
            self.assertIn("media != 1", media)
            self.assertIn('PE_parse_boot_argn("sagit_ufs_media"', probe)
            self.assertLess(
                config.index("'IOClass'         = SagitUFSReadOnly;"),
                config.index("'IOClass'         = IOPanicPlatform;"),
            )
            self.assertIn(
                "iokit/SagitUFSReadOnly.cpp\t\t\t\toptional iokitcpp",
                files_conf,
            )
            self.assertLess(
                files_conf.index("iokit/KernelConfigTables.cpp"),
                files_conf.index("iokit/SagitUFSReadOnly.cpp"),
            )
        REAL_BASE_STATUS = "PASS"


def extract_validation_prologue() -> str:
    lines = BUILD_SCRIPT.read_text().splitlines(keepends=True)
    out: list[str] = []
    for line in lines:
        if line.startswith("export DONOR"):
            break
        out.append(line)
    text = "".join(out)
    root_line = 'ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"\n'
    if root_line not in text:
        raise AssertionError("ROOT line not found in build-v140.sh prologue")
    return text.replace(root_line, f"ROOT={shlex.quote(str(REPO_ROOT))}\n", 1)


def run_validation(env_overrides: dict[str, str]) -> subprocess.CompletedProcess[str]:
    prologue = extract_validation_prologue()
    with tempfile.TemporaryDirectory(prefix="sagit-env-") as temp:
        script = pathlib.Path(temp) / "prologue.sh"
        script.write_text(prologue)
        env = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith("SAGIT_")
            and key not in ("STAGE1B_RAMROOT", "V140_VARIANT")
        }
        env.update(env_overrides)
        return subprocess.run(
            ["bash", str(script)],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
        )


def run_kernelcache_validation(
    path: pathlib.Path, expected_sha256: str
) -> subprocess.CompletedProcess[str]:
    prologue = extract_validation_prologue()
    script = (
        prologue
        + '\nvalidate_kernelcache_reuse_path '
        + '"$KERNELCACHE_TEST_PATH" "$KERNELCACHE_TEST_EXPECTED"\n'
    )
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("SAGIT_")
        and key not in ("STAGE1B_RAMROOT", "V140_VARIANT")
    }
    env["KERNELCACHE_TEST_PATH"] = str(path)
    env["KERNELCACHE_TEST_EXPECTED"] = expected_sha256
    return subprocess.run(
        ["bash", "-c", script],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )


def run_boot_arg_tail(flags: dict[str, int]) -> str:
    text = BUILD_SCRIPT.read_text()
    start_marker = 'if [ "$SAGIT_UFS_PROBE" = 1 ]; then'
    end_marker = (
        'if [ "$SAGIT_UFS_MEDIA" = 1 ]; then\n'
        '  BOOT_ARGS="$BOOT_ARGS sagit_ufs_media=1"\n'
        'fi\n'
    )
    start = text.index(start_marker)
    end = text.index(end_marker) + len(end_marker)
    block = text[start:end]
    assignments = "\n".join(f"{key}={value}" for key, value in flags.items())
    script = (
        'set -euo pipefail\n'
        'BOOT_ARGS="-v -enable_kprintf_spam debug=0x14e sagit_wdt=31"\n'
        f"{assignments}\n"
        f"{block}"
        'printf "%s\\n" "$BOOT_ARGS"\n'
    )
    result = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
    if result.returncode != 0:
        raise AssertionError(result.stderr)
    return result.stdout.strip()


def extract_stage1b_board_script() -> str:
    lines = BUILD_SCRIPT.read_text().splitlines()
    marker = 'python3 - "$DEV" "$STAGE1B_RAMROOT" <<\'PY\''
    for index, line in enumerate(lines):
        if line == marker:
            body: list[str] = []
            for body_line in lines[index + 1:]:
                if body_line == "PY":
                    return "\n".join(body) + "\n"
                body.append(body_line)
            raise AssertionError("Stage 1B board script heredoc is not terminated")
    raise AssertionError("Stage 1B board script heredoc not found in build-v140.sh")


def run_stage1b_board_script(
    device: pathlib.Path, enabled: bool
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["python3", "-", str(device), "1" if enabled else "0"],
        input=extract_stage1b_board_script(),
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
    )


def extract_stage1b_prelink_verifier() -> str:
    lines = BUILD_SCRIPT.read_text().splitlines()
    marker = 'cat > "$DEV/scripts/verify-stage1b-archives.py" <<\'PY_PRELINK\''
    for index, line in enumerate(lines):
        if line.strip() == marker:
            body: list[str] = []
            for body_line in lines[index + 1:]:
                if body_line == "PY_PRELINK":
                    return "\n".join(body) + "\n"
                body.append(body_line)
            raise AssertionError("Stage 1B pre-link verifier heredoc is not terminated")
    raise AssertionError("Stage 1B pre-link verifier heredoc not found in build-v140.sh")


def extract_manifest_script() -> tuple[list[str], str]:
    lines = BUILD_SCRIPT.read_text().splitlines()
    for index, line in enumerate(lines):
        if line.startswith('python3 - "$STAGE"'):
            prefix = line.split("<<'PY'")[0]
            tokens = shlex.split(prefix)[2:]
            body: list[str] = []
            for body_line in lines[index + 1:]:
                if body_line == "PY":
                    return tokens, "\n".join(body) + "\n"
                body.append(body_line)
            raise AssertionError("manifest heredoc is not terminated")
    raise AssertionError("manifest heredoc not found in build-v140.sh")


def run_manifest_script(
    stage: pathlib.Path,
    boot_args: str,
    flags: dict[str, object],
    series: pathlib.Path,
) -> dict:
    tokens, body = extract_manifest_script()
    values = {
        "$STAGE": str(stage),
        "$BOOT_ARGS": boot_args,
        "$STAGE1B_RAMROOT": "1" if flags["inner_initrd"] else "0",
        "$SAGIT_OWNED_MEMORY_SIZE": "0x38000000",
        "$SAGIT_ARMCPU_GIC": "1" if flags["armcpu_gic"] else "0",
        "$SAGIT_SMP_CPUS": str(flags["smp_cpus"]),
        "$SAGIT_INCLUDE_PROBES": "1" if flags["include_probes"] else "0",
        "$SAGIT_UFS_PROBE": str(flags["ufs_probe"]),
        "$SAGIT_INPUT_PROBE": str(flags["input_probe"]),
        "$SAGIT_DISP_PROBE": str(flags["disp_probe"]),
        "$SAGIT_HID_PUBLISH": str(flags["hid_publish"]),
        "$SAGIT_UFS_MEDIA": str(flags["ufs_media"]),
        "$ROOT": str(REPO_ROOT),
        "$DEV/patches/xnu/series": str(series),
        "$KERNELCACHE_REUSED": (
            "1" if flags.get("kernelcache_reused", False) else "0"
        ),
        "$KERNELCACHE_SOURCE": str(
            flags.get("kernelcache_source", "pinned-20H392-IPSW")
        ),
        "$KERNELCACHE_SHA256": str(
            flags.get("kernelcache_sha256", PINNED_STOCK_20H392_SHA256)
        ),
        "$KERNELCACHE_PROVENANCE": str(
            flags.get(
                "kernelcache_provenance",
                "pinned 20H392 IPSW; extracted 64-bit ARM64 Mach-O; "
                "SHA-256 matched pinned 20H392 kernelcache",
            )
        ),
        "$PINNED_STOCK_KERNELCACHE_SHA256": PINNED_STOCK_20H392_SHA256,
    }
    args = []
    for token in tokens:
        if token not in values:
            raise AssertionError(f"unmapped manifest token: {token}")
        args.append(values[token])
    result = subprocess.run(
        [sys.executable, "-c", body, *args],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise AssertionError(f"manifest script failed: {result.stderr}")
    return json.loads((stage / "manifest.json").read_text())


def make_stage(parent: pathlib.Path, inner_initrd: bool) -> pathlib.Path:
    stage = parent / "stage"
    stage.mkdir(parents=True)
    names = [
        "kernel.stripped.macho",
        "kernel.macho.adt",
        "payload.img",
        "payload.img.lzma",
    ]
    if inner_initrd:
        names.append("rootfs.hfs")
    for name in names:
        (stage / name).write_bytes(f"fixture:{name}".encode())
    return stage


class BuildScriptFixture(unittest.TestCase):
    def test_defaults_are_off_and_validation_accepts(self) -> None:
        result = run_validation({})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("SAGIT_HID_PUBLISH=0 SAGIT_UFS_MEDIA=0", result.stdout)

    def test_stage1b_archive_setup_enables_mockfs_and_prelink_check(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sagit-stage1b-board-") as temp:
            device = pathlib.Path(temp)
            (device / "configs").mkdir()
            board = device / "board.toml"
            board.write_text(
                "[kernel]\n"
                "archives = [\n"
                '  "build-libpthread-kernel.py",\n'
                '  "component:RamBlock",\n'
                '  "build-mockfs-fixture.py",\n'
                "]\n"
            )
            config = device / "configs/sagit_defconfig"
            config.write_text(
                "CONFIG_XNU_NATIVE_RAM_BLOCK=n\n"
                "CONFIG_XNU_NATIVE_UFS=n\n"
                "CONFIG_XNU_SOURCE_MOCKFS=n\n"
            )

            enabled = run_stage1b_board_script(device, True)
            self.assertEqual(enabled.returncode, 0, enabled.stderr)
            archives = tomllib.loads(board.read_text())["kernel"]["archives"]
            self.assertEqual(
                archives,
                [
                    "build-libpthread-kernel.py",
                    "component:RamBlock",
                    "build-sagit-ramblock-stub.py",
                    "build-source-storage-arm64.py",
                    "build-sagit-hfs.py",
                    "build-mockfs-fixture.py",
                    "verify-stage1b-archives.py",
                ],
            )
            config_lines = config.read_text().splitlines()
            self.assertIn("CONFIG_XNU_NATIVE_RAM_BLOCK=y", config_lines)
            self.assertIn("CONFIG_XNU_SOURCE_MOCKFS=y", config_lines)

            disabled = run_stage1b_board_script(device, False)
            self.assertEqual(disabled.returncode, 0, disabled.stderr)
            archives = tomllib.loads(board.read_text())["kernel"]["archives"]
            self.assertEqual(
                archives,
                [
                    "build-libpthread-kernel.py",
                    "component:RamBlock",
                    "build-mockfs-fixture.py",
                ],
            )
            config_lines = config.read_text().splitlines()
            self.assertIn("CONFIG_XNU_NATIVE_RAM_BLOCK=n", config_lines)
            self.assertIn("CONFIG_XNU_SOURCE_MOCKFS=y", config_lines)

    def test_stage1b_prelink_verifier_checks_hfs_and_mockfs_symbols(self) -> None:
        verifier = extract_stage1b_prelink_verifier()
        compile(verifier, "verify-stage1b-archives.py", "exec")
        build_text = BUILD_SCRIPT.read_text()
        for required in (
            "libHfsSource.a",
            "libmockfs_fixture.a",
            "hfs_iokit.o",
            "hfs_vfsops.o",
            "hfs_vnops.o",
            "mockfs_fsnode.o",
            "mockfs_vfsops.o",
            "mockfs_vnops.o",
            "_sagit_hfs_register",
            "_hfs_vfsops",
            "_hfs_vnodeop_opv_desc",
            "_mockfs_vfsops",
            "_mockfs_vnodeop_opv_desc",
            'run_tool("ar", "t", str(archive))',
            'run_tool("nm", "-gU", "-j", str(archive))',
            "export XNU_SOURCE_MOCKFS=1",
        ):
            self.assertIn(required, build_text)

    def test_kernelcache_reuse_requires_regular_macho_and_pinned_hash(self) -> None:
        macho = struct.pack(
            "<8I",
            0xFEEDFACF,
            0x0100000C,
            0,
            2,
            0,
            0,
            0,
            0,
        )
        with tempfile.TemporaryDirectory(prefix="sagit-kernelcache-") as temp:
            root = pathlib.Path(temp)
            valid = root / "kernelcache"
            valid.write_bytes(macho)
            digest = hashlib.sha256(macho).hexdigest()

            accepted = run_kernelcache_validation(valid, digest)
            self.assertEqual(accepted.returncode, 0, accepted.stderr)
            self.assertEqual(accepted.stdout.splitlines()[-1], digest)

            mismatch = run_kernelcache_validation(valid, "0" * 64)
            self.assertNotEqual(mismatch.returncode, 0)
            self.assertIn("SHA-256 mismatch", mismatch.stderr)

            plain = root / "plain.txt"
            plain.write_text("arbitrary plain text is not a kernelcache\n" * 4)
            plain_result = run_kernelcache_validation(plain, digest)
            self.assertNotEqual(plain_result.returncode, 0)
            self.assertIn("not a 64-bit Mach-O", plain_result.stderr)

            bad_cpu = root / "bad-cpu.macho"
            bad_cpu.write_bytes(struct.pack(
                "<8I", 0xFEEDFACF, 0x01000007, 0, 2, 0, 0, 0, 0
            ))
            bad_cpu_result = run_kernelcache_validation(
                bad_cpu, hashlib.sha256(bad_cpu.read_bytes()).hexdigest()
            )
            self.assertNotEqual(bad_cpu_result.returncode, 0)
            self.assertIn("not an ARM64 Mach-O", bad_cpu_result.stderr)

            wrong_type = root / "kext.macho"
            wrong_type.write_bytes(struct.pack(
                "<8I", 0xFEEDFACF, 0x0100000C, 0, 0xB, 0, 0, 0, 0
            ))
            wrong_type_result = run_kernelcache_validation(
                wrong_type, hashlib.sha256(wrong_type.read_bytes()).hexdigest()
            )
            self.assertNotEqual(wrong_type_result.returncode, 0)
            self.assertIn("not an MH_EXECUTE Mach-O", wrong_type_result.stderr)

            directory = root / "directory"
            directory.mkdir()
            directory_result = run_kernelcache_validation(directory, digest)
            self.assertNotEqual(directory_result.returncode, 0)
            self.assertIn("not an existing regular file", directory_result.stderr)

            link = root / "kernelcache-link"
            link.symlink_to(valid)
            link_result = run_kernelcache_validation(link, digest)
            self.assertNotEqual(link_result.returncode, 0)
            self.assertIn("not a symlink", link_result.stderr)

        build_text = BUILD_SCRIPT.read_text()
        self.assertIn(
            f"PINNED_STOCK_KERNELCACHE_SHA256={PINNED_STOCK_20H392_SHA256}",
            build_text,
        )
        self.assertIn(
            'validate_kernelcache_reuse_path "$UNIXNU_KERNELCACHE" '
            '"$PINNED_STOCK_KERNELCACHE_SHA256"',
            build_text,
        )
        self.assertIn("Refusing invalid UNIXNU_KERNELCACHE", build_text)
        self.assertNotIn("falling back to fixed 20H392 IPSW fetch", build_text)

    def test_explicit_enable_values_accepted(self) -> None:
        cases = (
            ({"SAGIT_HID_PUBLISH": "1", "SAGIT_INPUT_PROBE": "1"}, "SAGIT_HID_PUBLISH=1"),
            (
                {"SAGIT_UFS_MEDIA": "1", "STAGE1B_RAMROOT": "1"},
                "SAGIT_UFS_MEDIA=1",
            ),
            (
                {"SAGIT_UFS_PROBE": "1", "SAGIT_INPUT_PROBE": "1",
                 "SAGIT_DISP_PROBE": "3"},
                "SAGIT_DISP_PROBE=3",
            ),
        )
        for env, expected in cases:
            result = run_validation(env)
            self.assertEqual(result.returncode, 0, f"{env}: {result.stderr}")
            self.assertIn(expected, result.stdout)

    def test_invalid_flag_values_and_dependencies_rejected(self) -> None:
        cases = (
            {"SAGIT_HID_PUBLISH": "2"},
            {"SAGIT_HID_PUBLISH": "1", "SAGIT_INPUT_PROBE": "0"},
            {"SAGIT_UFS_MEDIA": "2"},
            {"SAGIT_INCLUDE_PROBES": "0", "SAGIT_HID_PUBLISH": "1"},
            {"SAGIT_INCLUDE_PROBES": "0", "SAGIT_UFS_MEDIA": "1",
             "STAGE1B_RAMROOT": "1"},
            {"SAGIT_UFS_MEDIA": "1", "STAGE1B_RAMROOT": "0"},
            {"SAGIT_INCLUDE_PROBES": "0", "SAGIT_UFS_PROBE": "1"},
            {"SAGIT_INCLUDE_PROBES": "0", "SAGIT_INPUT_PROBE": "1"},
            {"SAGIT_INCLUDE_PROBES": "0", "SAGIT_DISP_PROBE": "1"},
        )
        for env in cases:
            result = run_validation(env)
            self.assertEqual(
                result.returncode, 2, f"{env}: {result.stdout} {result.stderr}"
            )

    def test_boot_args_only_when_explicitly_enabled(self) -> None:
        off = run_boot_arg_tail({
            "SAGIT_UFS_PROBE": 0, "SAGIT_INPUT_PROBE": 0,
            "SAGIT_DISP_PROBE": 0, "SAGIT_HID_PUBLISH": 0,
            "SAGIT_UFS_MEDIA": 0,
        }).split()
        self.assertNotIn("sagit_hid_publish=1", off)
        self.assertNotIn("sagit_ufs_media=1", off)
        self.assertNotIn("sagit_ufs_probe=1", off)
        self.assertNotIn("sagit_input_probe=1", off)
        self.assertNotIn("sagit_disp_probe=0", off)

        hid = run_boot_arg_tail({
            "SAGIT_UFS_PROBE": 0, "SAGIT_INPUT_PROBE": 0,
            "SAGIT_DISP_PROBE": 0, "SAGIT_HID_PUBLISH": 1,
            "SAGIT_UFS_MEDIA": 0,
        }).split()
        self.assertIn("sagit_hid_publish=1", hid)
        self.assertNotIn("sagit_ufs_media=1", hid)

        media = run_boot_arg_tail({
            "SAGIT_UFS_PROBE": 0, "SAGIT_INPUT_PROBE": 0,
            "SAGIT_DISP_PROBE": 0, "SAGIT_HID_PUBLISH": 0,
            "SAGIT_UFS_MEDIA": 1,
        }).split()
        self.assertIn("sagit_ufs_media=1", media)
        self.assertNotIn("sagit_hid_publish=1", media)

        both = run_boot_arg_tail({
            "SAGIT_UFS_PROBE": 1, "SAGIT_INPUT_PROBE": 1,
            "SAGIT_DISP_PROBE": 2, "SAGIT_HID_PUBLISH": 1,
            "SAGIT_UFS_MEDIA": 1,
        }).split()
        for expected in (
            "sagit_ufs_probe=1",
            "sagit_input_probe=1",
            "sagit_disp_probe=2",
            "sagit_hid_publish=1",
            "sagit_ufs_media=1",
        ):
            self.assertIn(expected, both)

    def test_manifest_records_flags_and_patch_provenance(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sagit-manifest-") as temp:
            root = pathlib.Path(temp)
            series = root / "series"
            series.write_text(
                "../0055-sagit-ramoops-wdt.patch\n"
                "../0056-sagit-dwc3-console.patch\n"
            )
            series_digest = hashlib.sha256(series.read_bytes()).hexdigest()

            off_dir = root / "off"
            off_dir.mkdir()
            off_stage = make_stage(off_dir, inner_initrd=False)
            off_args = (
                "-v -enable_kprintf_spam debug=0x14e sagit_wdt=31 "
                "armcpu-skip-gic=1"
            )
            manifest = run_manifest_script(
                off_stage,
                off_args,
                {
                    "inner_initrd": False,
                    "armcpu_gic": False,
                    "smp_cpus": 1,
                    "include_probes": True,
                    "ufs_probe": 0,
                    "input_probe": 0,
                    "disp_probe": 0,
                    "hid_publish": 0,
                    "ufs_media": 0,
                },
                series,
            )
            self.assertEqual(manifest["hid_publish"], 0)
            self.assertEqual(manifest["ufs_media"], 0)
            self.assertNotIn("sagit_hid_publish=1", manifest["boot_args"].split())
            self.assertNotIn("sagit_ufs_media=1", manifest["boot_args"].split())
            self.assertEqual(manifest["native_hid_abi"], "UNQUALIFIED")
            self.assertFalse(manifest["kernelcache"]["reused"])
            self.assertEqual(
                manifest["kernelcache"]["source"], "pinned-20H392-IPSW"
            )
            self.assertEqual(
                manifest["kernelcache"]["sha256"], PINNED_STOCK_20H392_SHA256
            )
            self.assertIn(
                "pinned 20H392 IPSW", manifest["kernelcache"]["provenance"]
            )
            self.assertEqual(
                manifest["kernelcache"]["pinned_stock_kernelcache_sha256"],
                PINNED_STOCK_20H392_SHA256,
            )
            self.assertEqual(
                manifest["hid_abi_audit"]["tool_path"],
                "tools/audit-20h392-hid-abi.py",
            )
            self.assertEqual(
                manifest["hid_abi_audit"]["tool_sha256"],
                hashlib.sha256(
                    (REPO_ROOT / "tools/audit-20h392-hid-abi.py").read_bytes()
                ).hexdigest(),
            )
            self.assertEqual(
                manifest["hid_abi_audit"]["pinned_stock_kernelcache_sha256"],
                PINNED_STOCK_20H392_SHA256,
            )
            self.assertEqual(manifest["hid_abi_audit"]["native_abi"], "UNQUALIFIED")
            self.assertEqual(manifest["hid_abi_audit"]["live_audit"], "not_run_by_build")
            self.assertTrue(manifest["include_probes"])
            self.assertFalse(manifest["inner_initrd"])
            self.assertEqual(manifest["ufs_probe"], 0)
            self.assertEqual(manifest["input_probe"], 0)
            self.assertEqual(manifest["disp_probe"], 0)
            self.assertEqual(manifest["owned_memory_size"], "0x38000000")
            self.assertEqual(manifest["smp_cpus"], 1)
            self.assertTrue(manifest["armcpu_skip_gic"])
            self.assertFalse(manifest["armcpu_gic"])
            self.assertEqual(
                sorted(manifest["files"]),
                [
                    "kernel.macho.adt",
                    "kernel.stripped.macho",
                    "payload.img",
                    "payload.img.lzma",
                ],
            )
            for name, record in manifest["patch_provenance"].items():
                self.assertEqual(
                    record["sha256"],
                    hashlib.sha256((REBASED / name).read_bytes()).hexdigest(),
                )
            self.assertFalse(
                manifest["patch_provenance"][
                    "0060-sagit-ufs-readonly-media.patch"
                ]["included"]
            )
            self.assertTrue(
                manifest["patch_provenance"][
                    "0061-sagit-hid-input-publication.patch"
                ]["included"]
            )
            self.assertEqual(
                manifest["series_provenance"]["sha256"], series_digest
            )

            on_dir = root / "on"
            on_dir.mkdir()
            on_stage = make_stage(on_dir, inner_initrd=True)
            on_args = (
                "-v -enable_kprintf_spam debug=0x14e sagit_wdt=31 rd=md0 "
                "armcpu-skip-gic=1 sagit_hid_publish=1 sagit_ufs_media=1"
            )
            manifest_on = run_manifest_script(
                on_stage,
                on_args,
                {
                    "inner_initrd": True,
                    "armcpu_gic": False,
                    "smp_cpus": 1,
                    "include_probes": True,
                    "ufs_probe": 1,
                    "input_probe": 1,
                    "disp_probe": 2,
                    "hid_publish": 1,
                    "ufs_media": 1,
                    "kernelcache_reused": True,
                    "kernelcache_source": "UNIXNU_KERNELCACHE",
                    "kernelcache_sha256": PINNED_STOCK_20H392_SHA256,
                    "kernelcache_provenance": (
                        "user-provided UNIXNU_KERNELCACHE; regular 64-bit "
                        "ARM64 Mach-O; SHA-256 matched pinned 20H392 kernelcache"
                    ),
                },
                series,
            )
            self.assertEqual(manifest_on["hid_publish"], 1)
            self.assertEqual(manifest_on["ufs_media"], 1)
            self.assertIn("sagit_hid_publish=1", manifest_on["boot_args"].split())
            self.assertIn("sagit_ufs_media=1", manifest_on["boot_args"].split())
            self.assertIn("rd=md0", manifest_on["boot_args"].split())
            self.assertIn("rootfs.hfs", manifest_on["files"])
            self.assertTrue(
                manifest_on["patch_provenance"][
                    "0060-sagit-ufs-readonly-media.patch"
                ]["included"]
            )
            self.assertTrue(
                manifest_on["patch_provenance"][
                    "0061-sagit-hid-input-publication.patch"
                ]["included"]
            )
            self.assertEqual(manifest_on["native_hid_abi"], "UNQUALIFIED")
            self.assertEqual(manifest_on["hid_abi_audit"]["native_abi"], "UNQUALIFIED")
            self.assertTrue(manifest_on["kernelcache"]["reused"])
            self.assertEqual(
                manifest_on["kernelcache"]["source"], "UNIXNU_KERNELCACHE"
            )
            self.assertEqual(
                manifest_on["kernelcache"]["sha256"], PINNED_STOCK_20H392_SHA256
            )
            self.assertIn(
                "UNIXNU_KERNELCACHE",
                manifest_on["kernelcache"]["provenance"],
            )
            self.assertIn(
                "pinned 20H392", manifest_on["kernelcache"]["provenance"]
            )

            none_dir = root / "none"
            none_dir.mkdir()
            none_stage = make_stage(none_dir, inner_initrd=False)
            manifest_none = run_manifest_script(
                none_stage,
                off_args,
                {
                    "inner_initrd": False,
                    "armcpu_gic": False,
                    "smp_cpus": 1,
                    "include_probes": False,
                    "ufs_probe": 0,
                    "input_probe": 0,
                    "disp_probe": 0,
                    "hid_publish": 0,
                    "ufs_media": 0,
                },
                series,
            )
            self.assertFalse(manifest_none["include_probes"])
            self.assertFalse(
                manifest_none["patch_provenance"][
                    "0060-sagit-ufs-readonly-media.patch"
                ]["included"]
            )
            self.assertFalse(
                manifest_none["patch_provenance"][
                    "0061-sagit-hid-input-publication.patch"
                ]["included"]
            )


HOST_PUBLICATION_HARNESS = r'''
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "sagit_hid_publication.h"

struct capture {
    unsigned calls;
    uint8_t bytes[SAGIT_HID_REPORT_MAX];
    size_t length;
    int result;
};

static int
capture_sink(const uint8_t *bytes, size_t length, void *context)
{
    struct capture *cap = (struct capture *)context;
    cap->calls++;
    cap->length = length;
    if (length > sizeof(cap->bytes)) {
        return -99;
    }
    memcpy(cap->bytes, bytes, length);
    return cap->result;
}

struct digitizer_capture {
    unsigned calls;
    uint8_t bytes[SAGIT_HID_DIGITIZER_REPORT_BYTES];
    size_t length;
    int result;
};

static int
digitizer_capture_sink(const uint8_t *bytes, size_t length, void *context)
{
    struct digitizer_capture *cap = (struct digitizer_capture *)context;
    cap->calls++;
    cap->length = length;
    if (length > sizeof(cap->bytes)) {
        return -99;
    }
    memcpy(cap->bytes, bytes, length);
    return cap->result;
}

static int failures;

#define CHECK(cond)                                                         \
    do {                                                                    \
        if (!(cond)) {                                                      \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            failures++;                                                     \
        }                                                                   \
    } while (0)

static struct sagit_hid_frame
base_frame(void)
{
    struct sagit_hid_frame frame;
    memset(&frame, 0, sizeof(frame));
    frame.count = 1;
    frame.max_x = 1080;
    frame.max_y = 1920;
    frame.contacts[0].active = true;
    frame.contacts[0].slot = 0;
    frame.contacts[0].x = 100;
    frame.contacts[0].y = 200;
    frame.contacts[0].pressure = 20;
    frame.contacts[0].width = 4;
    return frame;
}

int
main(void)
{
    struct capture cap = {0};
    struct sagit_hid_report report = {0};
    struct sagit_hid_frame frame = base_frame();

    CHECK(sizeof(report.bytes) == SAGIT_HID_REPORT_MAX);
    CHECK(SAGIT_HID_REPORT_MAX == 82U);
    CHECK(!sagit_hid_native_abi_qualified());

    /* A missing sink is an explicit qualification result, not a crash. */
    sagit_hid_set_report_sink(NULL, NULL);
    CHECK(sagit_hid_publish_frame(&frame, &report) == SAGIT_HID_ERR_NO_SINK);
    CHECK(report.length == 10 && report.contact_count == 1);

    /* Invalid input is rejected before any sink dispatch. */
    CHECK(sagit_hid_build_report(NULL, &report) == SAGIT_HID_ERR_INVALID);
    CHECK(sagit_hid_build_report(&frame, NULL) == SAGIT_HID_ERR_INVALID);
    struct sagit_hid_frame bad = frame;
    bad.max_x = 0;
    CHECK(sagit_hid_build_report(&bad, &report) == SAGIT_HID_ERR_INVALID);
    bad = frame;
    bad.max_y = 0;
    CHECK(sagit_hid_build_report(&bad, &report) == SAGIT_HID_ERR_INVALID);
    bad = frame;
    bad.count = SAGIT_HID_MAX_CONTACTS + 1;
    CHECK(sagit_hid_build_report(&bad, &report) == SAGIT_HID_ERR_INVALID);
    bad = frame;
    bad.contacts[0].slot = SAGIT_HID_MAX_CONTACTS;
    CHECK(sagit_hid_build_report(&bad, &report) == SAGIT_HID_ERR_INVALID);
    bad = frame;
    bad.contacts[0].x = 1081;
    CHECK(sagit_hid_build_report(&bad, &report) == SAGIT_HID_ERR_INVALID);
    bad = frame;
    bad.contacts[0].y = 1921;
    CHECK(sagit_hid_build_report(&bad, &report) == SAGIT_HID_ERR_INVALID);
    bad = frame;
    bad.count = 2;
    bad.contacts[1] = bad.contacts[0];
    CHECK(sagit_hid_build_report(&bad, &report) == SAGIT_HID_ERR_INVALID);
    CHECK(sagit_hid_publish_frame(NULL, &report) == SAGIT_HID_ERR_INVALID);
    CHECK(sagit_hid_publish_frame(&frame, NULL) == SAGIT_HID_ERR_INVALID);

    /* Down with a capturing sink. */
    sagit_hid_set_report_sink(capture_sink, &cap);
    cap.calls = 0;
    cap.result = 0;
    CHECK(sagit_hid_publish_frame(&frame, &report) == SAGIT_HID_OK);
    const uint8_t down[10] = {
        0x01, 0x01, 0x01, 0x01, 0x64, 0x00, 0xc8, 0x00, 0x14, 0x04,
    };
    CHECK(cap.calls == 1 && cap.length == 10);
    CHECK(memcmp(cap.bytes, down, 10) == 0);
    CHECK(memcmp(report.bytes, down, 10) == 0);
    CHECK(report.length == 10 && report.contact_count == 1);

    /* Move keeps the stable slot ID. */
    frame.contacts[0].x = 101;
    frame.contacts[0].y = 202;
    cap.calls = 0;
    CHECK(sagit_hid_publish_frame(&frame, &report) == SAGIT_HID_OK);
    const uint8_t moved[10] = {
        0x01, 0x01, 0x01, 0x01, 0x65, 0x00, 0xca, 0x00, 0x14, 0x04,
    };
    CHECK(cap.calls == 1 && cap.length == 10);
    CHECK(memcmp(cap.bytes, moved, 10) == 0);
    CHECK(cap.bytes[2] == down[2]);

    /* Release: zero active contacts yields the neutral two-byte report. */
    struct sagit_hid_frame release = frame;
    release.count = 0;
    cap.calls = 0;
    CHECK(sagit_hid_publish_frame(&release, &report) == SAGIT_HID_OK);
    CHECK(cap.calls == 1 && cap.length == 2);
    CHECK(cap.bytes[0] == 0x01 && cap.bytes[1] == 0x00);
    CHECK(report.contact_count == 0 && report.length == 2);

    struct sagit_hid_frame inactive = frame;
    inactive.contacts[0].active = false;
    cap.calls = 0;
    CHECK(sagit_hid_publish_frame(&inactive, &report) == SAGIT_HID_OK);
    CHECK(cap.calls == 1 && cap.length == 2 && cap.bytes[1] == 0x00);

    /* Multi-contact stable IDs with sparse slots. */
    struct sagit_hid_frame multi = base_frame();
    multi.count = 2;
    multi.contacts[1] = multi.contacts[0];
    multi.contacts[0].slot = 0;
    multi.contacts[0].x = 10;
    multi.contacts[0].y = 20;
    multi.contacts[1].slot = 3;
    multi.contacts[1].x = 30;
    multi.contacts[1].y = 40;
    cap.calls = 0;
    CHECK(sagit_hid_publish_frame(&multi, &report) == SAGIT_HID_OK);
    CHECK(cap.calls == 1 && cap.length == 18);
    CHECK(cap.bytes[1] == 2);
    CHECK(cap.bytes[2] == 1 && cap.bytes[10] == 4);

    /* Sink errors propagate. */
    cap.result = -7;
    cap.calls = 0;
    CHECK(sagit_hid_publish_frame(&frame, &report) == -7);
    CHECK(cap.calls == 1);

    /* Fixed 10-slot digitizer report and descriptor builders. */
    CHECK(SAGIT_HID_DIGITIZER_CONTACT_BYTES == 9U);
    CHECK(SAGIT_HID_DIGITIZER_REPORT_BYTES == 94U);
    CHECK(SAGIT_HID_DESCRIPTOR_BYTES == 785U);
    CHECK(SAGIT_HID_DIGITIZER_REPORT_ID == 1U);
    CHECK(SAGIT_HID_DIGITIZER_FEATURE_ID == 2U);

    const uint8_t descriptor_begin[] = {
        0x05, 0x0d, 0x09, 0x04, 0xa1, 0x01, 0x85,
        SAGIT_HID_DIGITIZER_REPORT_ID,
    };
    const uint8_t descriptor_finger[] = {
        0x05, 0x0d, 0x09, 0x22, 0xa1, 0x02,
        0x09, 0x42, 0x09, 0x32, 0x09, 0x47, 0x15, 0x00, 0x25, 0x01,
        0x75, 0x01, 0x95, 0x03, 0x81, 0x02,
        0x75, 0x05, 0x95, 0x01, 0x81, 0x03,
        0x09, 0x51, 0x25, 0x09, 0x75, 0x08, 0x81, 0x02,
        0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x26, 0xff, 0x7f,
        0x75, 0x10, 0x95, 0x02, 0x81, 0x02,
        0x05, 0x0d, 0x09, 0x48, 0x09, 0x49, 0x26, 0xff, 0x00,
        0x75, 0x08, 0x95, 0x02, 0x81, 0x02,
        0x75, 0x08, 0x95, 0x01, 0x81, 0x03,
        0xc0,
    };
    const uint8_t descriptor_end[] = {
        0x05, 0x0d, 0x09, 0x54, 0x15, 0x00, 0x25, 0x0a,
        0x75, 0x08, 0x95, 0x01, 0x81, 0x02,
        0x09, 0x56, 0x27, 0xff, 0xff, 0x00, 0x00, 0x75, 0x10,
        0x55, 0x0c, 0x66, 0x01, 0x10, 0x81, 0x02,
        0x55, 0x00, 0x65, 0x00,
        0x85, SAGIT_HID_DIGITIZER_FEATURE_ID,
        0x09, 0x55, 0x25, 0x0a, 0x75, 0x08, 0x95, 0x01, 0xb1, 0x02,
        0xc0,
    };
    uint8_t descriptor[SAGIT_HID_DESCRIPTOR_BYTES + 8U];
    memset(descriptor, 0xa5, sizeof(descriptor));
    CHECK(sagit_hid_build_descriptor(NULL, sizeof(descriptor)) == 0U);
    CHECK(sagit_hid_build_descriptor(descriptor,
        SAGIT_HID_DESCRIPTOR_BYTES - 1U) == 0U);
    CHECK(sagit_hid_build_descriptor(descriptor, sizeof(descriptor)) ==
        SAGIT_HID_DESCRIPTOR_BYTES);
    CHECK(sizeof(descriptor_begin) + SAGIT_HID_MAX_CONTACTS *
        sizeof(descriptor_finger) + sizeof(descriptor_end) ==
        SAGIT_HID_DESCRIPTOR_BYTES);
    CHECK(memcmp(descriptor, descriptor_begin,
        sizeof(descriptor_begin)) == 0);
    for (uint8_t slot = 0U; slot < SAGIT_HID_MAX_CONTACTS; slot++) {
        CHECK(memcmp(descriptor + sizeof(descriptor_begin) +
            (size_t)slot * sizeof(descriptor_finger), descriptor_finger,
            sizeof(descriptor_finger)) == 0);
    }
    CHECK(memcmp(descriptor + sizeof(descriptor_begin) +
        SAGIT_HID_MAX_CONTACTS * sizeof(descriptor_finger), descriptor_end,
        sizeof(descriptor_end)) == 0);

    struct sagit_hid_digitizer_frame digitizer = {0};
    struct sagit_hid_digitizer_report digitizer_report = {0};
    struct digitizer_capture dcap = {0};
    digitizer.max_x = 1080U;
    digitizer.max_y = 1920U;
    digitizer.scan_time_ns = 123456789ULL;
    digitizer.contacts[0].active = true;
    digitizer.contacts[0].x = 1080U;
    digitizer.contacts[0].y = 1920U;
    digitizer.contacts[0].width = 4U;
    digitizer.contacts[0].height = 3U;
    digitizer.contacts[7].active = true;
    digitizer.contacts[7].x = 100U;
    digitizer.contacts[7].y = 200U;
    digitizer.contacts[7].width = 9U;
    digitizer.contacts[7].height = 8U;

    CHECK(sagit_hid_build_digitizer_report(NULL, &digitizer_report) ==
        SAGIT_HID_ERR_INVALID);
    CHECK(sagit_hid_build_digitizer_report(&digitizer, NULL) ==
        SAGIT_HID_ERR_INVALID);
    CHECK(sagit_hid_build_digitizer_report(&digitizer, &digitizer_report) ==
        SAGIT_HID_OK);
    CHECK(digitizer_report.length == SAGIT_HID_DIGITIZER_REPORT_BYTES);
    CHECK(digitizer_report.contact_count == 2U);
    CHECK(digitizer_report.bytes[0] == SAGIT_HID_DIGITIZER_REPORT_ID);
    CHECK(digitizer_report.bytes[91] == 2U);
    CHECK(digitizer_report.bytes[92] == 0xd2U &&
        digitizer_report.bytes[93] == 0x04U);
    for (uint8_t slot = 0U; slot < SAGIT_HID_MAX_CONTACTS; slot++) {
        const uint8_t *entry = digitizer_report.bytes + 1U +
            (size_t)slot * SAGIT_HID_DIGITIZER_CONTACT_BYTES;
        CHECK(entry[0] == ((slot == 0U || slot == 7U) ? 0x07U : 0x04U));
        CHECK(entry[1] == slot);
        CHECK(entry[8] == 0U);
    }
    CHECK(digitizer_report.bytes[3] == 0xffU &&
        digitizer_report.bytes[4] == 0x7fU);
    CHECK(digitizer_report.bytes[5] == 0xffU &&
        digitizer_report.bytes[6] == 0x7fU);
    const uint8_t *slot7 = digitizer_report.bytes + 1U + 7U * 9U;
    CHECK(slot7[2] == 0xd9U && slot7[3] == 0x0bU);
    CHECK(slot7[4] == 0x55U && slot7[5] == 0x0dU);
    CHECK(slot7[6] == 9U && slot7[7] == 8U);

    struct sagit_hid_digitizer_frame bad_digitizer = digitizer;
    bad_digitizer.max_x = 0U;
    CHECK(sagit_hid_build_digitizer_report(&bad_digitizer,
        &digitizer_report) == SAGIT_HID_ERR_INVALID);
    bad_digitizer = digitizer;
    bad_digitizer.contacts[0].x = 1081U;
    CHECK(sagit_hid_build_digitizer_report(&bad_digitizer,
        &digitizer_report) == SAGIT_HID_ERR_INVALID);

    struct sagit_hid_digitizer_frame neutral_frame = {0};
    neutral_frame.max_x = 1080U;
    neutral_frame.max_y = 1920U;
    CHECK(sagit_hid_build_digitizer_report(&neutral_frame,
        &digitizer_report) == SAGIT_HID_OK);
    CHECK(digitizer_report.length == SAGIT_HID_DIGITIZER_REPORT_BYTES);
    CHECK(digitizer_report.contact_count == 0U);
    CHECK(digitizer_report.bytes[91] == 0U);
    for (uint8_t slot = 0U; slot < SAGIT_HID_MAX_CONTACTS; slot++) {
        const uint8_t *entry = digitizer_report.bytes + 1U +
            (size_t)slot * SAGIT_HID_DIGITIZER_CONTACT_BYTES;
        CHECK(entry[0] == 0x04U && entry[1] == slot);
        CHECK(entry[2] == 0U && entry[3] == 0U);
        CHECK(entry[4] == 0U && entry[5] == 0U);
    }

    struct sagit_hid_delivery_state delivery = {0};
    struct sagit_hid_digitizer_frame delivery_down = {0};
    delivery_down.max_x = 1080U;
    delivery_down.max_y = 1920U;
    delivery_down.scan_time_ns = 100000ULL;
    delivery_down.contacts[0].active = true;
    delivery_down.contacts[0].x = 100U;
    delivery_down.contacts[0].y = 200U;
    delivery_down.contacts[0].width = 4U;
    delivery_down.contacts[0].height = 3U;

    dcap.calls = 0U;
    dcap.result = 0;
    CHECK(sagit_hid_delivery_send(NULL, &delivery_down,
        digitizer_capture_sink, &dcap, &digitizer_report) ==
        SAGIT_HID_ERR_INVALID);
    CHECK(sagit_hid_delivery_send(&delivery, NULL,
        digitizer_capture_sink, &dcap, &digitizer_report) ==
        SAGIT_HID_ERR_INVALID);
    CHECK(sagit_hid_delivery_send(&delivery, &delivery_down,
        digitizer_capture_sink, &dcap, NULL) == SAGIT_HID_ERR_INVALID);
    CHECK(sagit_hid_delivery_send(&delivery, &delivery_down,
        NULL, NULL, &digitizer_report) == SAGIT_HID_ERR_NO_SINK);
    CHECK(dcap.calls == 0U);
    CHECK(!sagit_hid_delivery_held(&delivery));
    CHECK(!sagit_hid_delivery_releasing(&delivery));

    CHECK(sagit_hid_delivery_send(&delivery, &delivery_down,
        digitizer_capture_sink, &dcap, &digitizer_report) == SAGIT_HID_OK);
    CHECK(dcap.calls == 1U &&
        dcap.length == SAGIT_HID_DIGITIZER_REPORT_BYTES);
    CHECK(memcmp(dcap.bytes, digitizer_report.bytes,
        digitizer_report.length) == 0);
    CHECK(sagit_hid_delivery_held(&delivery));
    CHECK(!sagit_hid_delivery_releasing(&delivery));

    sagit_hid_delivery_release(&delivery);
    CHECK(sagit_hid_delivery_releasing(&delivery));
    struct sagit_hid_digitizer_frame delivery_release = {0};
    delivery_release.max_x = 1080U;
    delivery_release.max_y = 1920U;
    delivery_release.scan_time_ns = 200000ULL;
    delivery_release.contacts[0].active = true;
    delivery_release.contacts[0].x = 900U;
    delivery_release.contacts[0].y = 900U;
    delivery_release.contacts[0].width = 1U;
    delivery_release.contacts[0].height = 1U;
    dcap.calls = 0U;
    dcap.result = -7;
    CHECK(sagit_hid_delivery_send(&delivery, &delivery_release,
        digitizer_capture_sink, &dcap, &digitizer_report) == -7);
    CHECK(dcap.calls == 1U &&
        dcap.length == SAGIT_HID_DIGITIZER_REPORT_BYTES);
    CHECK(digitizer_report.bytes[91] == 0U);
    CHECK(sagit_hid_delivery_held(&delivery));
    CHECK(sagit_hid_delivery_releasing(&delivery));

    dcap.calls = 0U;
    dcap.result = 0;
    CHECK(sagit_hid_delivery_send(&delivery, &delivery_release,
        digitizer_capture_sink, &dcap, &digitizer_report) == SAGIT_HID_OK);
    CHECK(dcap.calls == 1U &&
        dcap.length == SAGIT_HID_DIGITIZER_REPORT_BYTES);
    CHECK(!sagit_hid_delivery_held(&delivery));
    CHECK(!sagit_hid_delivery_releasing(&delivery));
    CHECK(digitizer_report.bytes[91] == 0U);
    const uint8_t *released0 = digitizer_report.bytes + 1U;
    CHECK(released0[0] == 0x04U && released0[1] == 0U);
    CHECK(released0[2] == 0xd9U && released0[3] == 0x0bU);
    CHECK(released0[4] == 0x55U && released0[5] == 0x0dU);
    CHECK(released0[6] == 4U && released0[7] == 3U);
    CHECK(released0[8] == 0U);
    CHECK(digitizer_report.bytes[92] == 2U &&
        digitizer_report.bytes[93] == 0U);

    struct sagit_hid_delivery_state fresh = {0};
    dcap.calls = 0U;
    CHECK(sagit_hid_delivery_send(&fresh, &neutral_frame,
        digitizer_capture_sink, &dcap, &digitizer_report) == SAGIT_HID_OK);
    CHECK(dcap.calls == 1U &&
        dcap.length == SAGIT_HID_DIGITIZER_REPORT_BYTES);
    CHECK(digitizer_report.bytes[91] == 0U);
    CHECK(digitizer_report.bytes[1] == 0x04U &&
        digitizer_report.bytes[2] == 0U);
    CHECK(digitizer_report.bytes[3] == 0U &&
        digitizer_report.bytes[4] == 0U);

    sagit_hid_delivery_reset(&delivery);
    CHECK(!sagit_hid_delivery_held(&delivery));
    CHECK(!sagit_hid_delivery_releasing(&delivery));

    if (failures != 0) {
        fprintf(stderr, "HOST_C_PUBLICATION_TEST: FAIL (%d)\n", failures);
        return 1;
    }
    printf("HOST_C_PUBLICATION_TEST: PASS\n");
    return 0;
}
'''

F12_DECODER_HARNESS = r'''
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "sagit_hid_publication.h"

int
host_input_printf(const char *fmt, ...)
{
    (void)fmt;
    return 0;
}

#include "sagit_input_probe.c"

struct f12_capture {
    unsigned calls;
    uint8_t bytes[SAGIT_HID_DIGITIZER_REPORT_BYTES];
    size_t length;
    char events[5][8];
};

static void
f12_diagnostic_log(const char *event, const uint8_t *bytes, size_t length,
    void *context)
{
    struct f12_capture *cap = (struct f12_capture *)context;
    cap->calls++;
    cap->length = length;
    if (length > sizeof(cap->bytes)) {
        return;
    }
    memcpy(cap->bytes, bytes, length);
    if (cap->calls <= 5U) {
        size_t event_length = strlen(event);
        if (event_length >= sizeof(cap->events[0])) {
            event_length = sizeof(cap->events[0]) - 1;
        }
        memcpy(cap->events[cap->calls - 1], event, event_length);
        cap->events[cap->calls - 1][event_length] = '\0';
    }
}

static int failures;

#define CHECK(cond)                                                         \
    do {                                                                    \
        if (!(cond)) {                                                      \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            failures++;                                                     \
        }                                                                   \
    } while (0)

#define DIGITIZER_COUNT_OFFSET \
    (1U + SAGIT_HID_MAX_CONTACTS * SAGIT_HID_DIGITIZER_CONTACT_BYTES)

/* Calls the touch-to-digitizer helper used by 0061's XNU wrapper. */
static int
emit_0061(const struct sagit_touch_frame *frame, uint16_t max_x,
    uint16_t max_y, struct sagit_hid_delivery_state *delivery,
    struct sagit_hid_diagnostic_context *diagnostic,
    struct sagit_hid_digitizer_report *report)
{
    return sagit_hid_publish_touch_frame(frame, max_x, max_y, 123456789ULL, delivery,
        sagit_hid_diagnostic_sink, diagnostic, report);
}

int
main(void)
{
    struct sagit_touch_frame frame;
    struct sagit_hid_digitizer_report report;
    struct sagit_hid_delivery_state delivery = {0};
    struct f12_capture cap = {0};
    struct sagit_hid_diagnostic_context diagnostic = {
        .logger = f12_diagnostic_log,
        .logger_context = &cap,
    };
    sagit_hid_set_report_sink(sagit_hid_diagnostic_sink, &diagnostic);

    /* Initial neutral frame: fixed-length digitizer report. */
    uint8_t raw_neutral[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };
    CHECK(sagit_rmi4_decode_f12(raw_neutral, 1, 1080, 1920, &frame) == RMI4_OK);
    CHECK(emit_0061(&frame, 1080, 1920, &delivery, &diagnostic, &report) ==
        SAGIT_HID_OK);
    CHECK(cap.calls == 1U &&
        cap.length == SAGIT_HID_DIGITIZER_REPORT_BYTES);
    CHECK(cap.bytes[0] == SAGIT_HID_DIGITIZER_REPORT_ID);
    CHECK(cap.bytes[DIGITIZER_COUNT_OFFSET] == 0U);
    CHECK(report.length == SAGIT_HID_DIGITIZER_REPORT_BYTES &&
        report.contact_count == 0U);
    CHECK(strcmp(cap.events[0], "neutral") == 0);
    CHECK(cap.bytes[92] == 0xd2U && cap.bytes[93] == 0x04U);

    /* F12 down. */
    uint8_t raw_down[8] = { 1, 0x64, 0x00, 0xc8, 0x00, 20, 4, 3 };
    CHECK(sagit_rmi4_decode_f12(raw_down, 1, 1080, 1920, &frame) == RMI4_OK);
    CHECK(frame.count == 1 && frame.slots[0].active);
    CHECK(frame.slots[0].x == 100 && frame.slots[0].y == 200);
    CHECK(frame.slots[0].z == 20 && frame.slots[0].wx == 4 &&
        frame.slots[0].wy == 3);
    CHECK(emit_0061(&frame, 1080, 1920, &delivery, &diagnostic, &report) ==
        SAGIT_HID_OK);
    CHECK(cap.calls == 2U &&
        cap.length == SAGIT_HID_DIGITIZER_REPORT_BYTES);
    CHECK(cap.bytes[0] == SAGIT_HID_DIGITIZER_REPORT_ID);
    CHECK(cap.bytes[1] == 0x07U && cap.bytes[2] == 0U);
    CHECK(cap.bytes[3] == 0xd9U && cap.bytes[4] == 0x0bU);
    CHECK(cap.bytes[5] == 0x55U && cap.bytes[6] == 0x0dU);
    CHECK(cap.bytes[7] == 4U && cap.bytes[8] == 3U);
    CHECK(cap.bytes[DIGITIZER_COUNT_OFFSET] == 1U);
    CHECK(strcmp(cap.events[1], "down") == 0);
    uint8_t down_bytes[SAGIT_HID_DIGITIZER_REPORT_BYTES];
    memcpy(down_bytes, cap.bytes, sizeof(down_bytes));

    /* F12 move. */
    uint8_t raw_move[8] = { 1, 0x65, 0x00, 0xca, 0x00, 20, 4, 3 };
    CHECK(sagit_rmi4_decode_f12(raw_move, 1, 1080, 1920, &frame) == RMI4_OK);
    CHECK(emit_0061(&frame, 1080, 1920, &delivery, &diagnostic, &report) ==
        SAGIT_HID_OK);
    CHECK(cap.calls == 3U &&
        cap.length == SAGIT_HID_DIGITIZER_REPORT_BYTES);
    CHECK(cap.bytes[1] == 0x07U && cap.bytes[2] == 0U);
    CHECK(cap.bytes[3] != down_bytes[3] || cap.bytes[4] != down_bytes[4]);
    CHECK(cap.bytes[5] != down_bytes[5] || cap.bytes[6] != down_bytes[6]);
    CHECK(cap.bytes[7] == 4U && cap.bytes[8] == 3U);
    CHECK(cap.bytes[DIGITIZER_COUNT_OFFSET] == 1U);
    CHECK(strcmp(cap.events[2], "move") == 0);
    uint8_t move_bytes[SAGIT_HID_DIGITIZER_REPORT_BYTES];
    memcpy(move_bytes, cap.bytes, sizeof(move_bytes));

    /* F12 release: object type 0 is inactive, so the fixed report is released. */
    uint8_t raw_release[8] = { 0, 0x64, 0x00, 0xc8, 0x00, 0, 0, 0 };
    CHECK(sagit_rmi4_decode_f12(raw_release, 1, 1080, 1920, &frame) == RMI4_OK);
    CHECK(frame.count == 1 && !frame.slots[0].active);
    CHECK(emit_0061(&frame, 1080, 1920, &delivery, &diagnostic, &report) ==
        SAGIT_HID_OK);
    CHECK(cap.calls == 4U &&
        cap.length == SAGIT_HID_DIGITIZER_REPORT_BYTES);
    CHECK(cap.bytes[0] == SAGIT_HID_DIGITIZER_REPORT_ID);
    CHECK(cap.bytes[1] == 0x04U && cap.bytes[2] == 0U);
    CHECK(cap.bytes[3] == move_bytes[3] && cap.bytes[4] == move_bytes[4]);
    CHECK(cap.bytes[5] == move_bytes[5] && cap.bytes[6] == move_bytes[6]);
    CHECK(cap.bytes[7] == 4U && cap.bytes[8] == 3U);
    CHECK(cap.bytes[DIGITIZER_COUNT_OFFSET] == 0U);
    CHECK(report.contact_count == 0U);
    CHECK(strcmp(cap.events[3], "release") == 0);

    /* A subsequent empty frame is neutral, not another release. */
    CHECK(emit_0061(&frame, 1080, 1920, &delivery, &diagnostic, &report) ==
        SAGIT_HID_OK);
    CHECK(cap.calls == 5U &&
        cap.length == SAGIT_HID_DIGITIZER_REPORT_BYTES);
    CHECK(cap.bytes[DIGITIZER_COUNT_OFFSET] == 0U);
    CHECK(strcmp(cap.events[4], "neutral") == 0);

    /* Terminal epilogue releases held contacts once, then becomes a no-op. */
    struct sagit_hid_delivery_state terminal_delivery = {0};
    struct f12_capture terminal_cap = {0};
    struct sagit_hid_diagnostic_context terminal_diagnostic = {
        .logger = f12_diagnostic_log,
        .logger_context = &terminal_cap,
    };
    CHECK(sagit_rmi4_decode_f12(raw_down, 1, 1080, 1920, &frame) == RMI4_OK);
    CHECK(emit_0061(&frame, 1080, 1920, &terminal_delivery,
        &terminal_diagnostic, &report) == SAGIT_HID_OK);
    CHECK(terminal_cap.calls == 1U);
    CHECK(sagit_hid_delivery_held(&terminal_delivery));
    CHECK(!sagit_hid_delivery_releasing(&terminal_delivery));

    CHECK(sagit_hid_delivery_terminal_release(NULL, 1080U, 1920U, 0U,
        sagit_hid_diagnostic_sink, &terminal_diagnostic,
        &report) == SAGIT_HID_ERR_INVALID);
    CHECK(sagit_hid_delivery_terminal_release(&terminal_delivery, 1080U,
        1920U, 6553700000ULL, sagit_hid_diagnostic_sink, &terminal_diagnostic,
        NULL) == SAGIT_HID_ERR_INVALID);
    CHECK(sagit_hid_delivery_terminal_release(&terminal_delivery, 1080U,
        1920U, 6553700000ULL, sagit_hid_diagnostic_sink, &terminal_diagnostic,
        &report) == SAGIT_HID_OK);
    CHECK(terminal_cap.calls == 2U);
    CHECK(terminal_cap.length == SAGIT_HID_DIGITIZER_REPORT_BYTES);
    CHECK(terminal_cap.bytes[0] == SAGIT_HID_DIGITIZER_REPORT_ID);
    CHECK(terminal_cap.bytes[1] == 0x04U && terminal_cap.bytes[2] == 0U);
    CHECK(terminal_cap.bytes[DIGITIZER_COUNT_OFFSET] == 0U);
    CHECK(terminal_cap.bytes[92] == 1U && terminal_cap.bytes[93] == 0U);
    CHECK(report.contact_count == 0U);
    CHECK(!sagit_hid_delivery_held(&terminal_delivery));
    CHECK(!sagit_hid_delivery_releasing(&terminal_delivery));
    CHECK(strcmp(terminal_cap.events[1], "release") == 0);

    CHECK(sagit_hid_delivery_terminal_release(&terminal_delivery, 1080U,
        1920U, 6553700000ULL, sagit_hid_diagnostic_sink, &terminal_diagnostic,
        &report) == SAGIT_HID_OK);
    CHECK(terminal_cap.calls == 2U);

    struct sagit_hid_delivery_state empty_delivery = {0};
    CHECK(sagit_hid_delivery_terminal_release(&empty_delivery, 0U, 0U, 0U,
        sagit_hid_diagnostic_sink, &terminal_diagnostic,
        &report) == SAGIT_HID_OK);
    CHECK(terminal_cap.calls == 2U);

    /* Preserve max bounds, stable slot index, and per-slot width/height. */
    struct sagit_touch_frame sparse = {0};
    struct sagit_hid_delivery_state sparse_delivery = {0};
    struct sagit_hid_diagnostic_context sparse_diagnostic = {
        .logger = f12_diagnostic_log,
        .logger_context = &cap,
    };
    sparse.count = RMI4_MAX_CONTACTS;
    sparse.slots[7].active = true;
    sparse.slots[7].x = 500U;
    sparse.slots[7].y = 750U;
    sparse.slots[7].wx = 9U;
    sparse.slots[7].wy = 8U;
    cap.calls = 0;
    CHECK(emit_0061(&sparse, 2000U, 3000U, &sparse_delivery,
        &sparse_diagnostic, &report) == SAGIT_HID_OK);
    CHECK(cap.calls == 1U &&
        cap.length == SAGIT_HID_DIGITIZER_REPORT_BYTES);
    CHECK(cap.bytes[1U + 7U * SAGIT_HID_DIGITIZER_CONTACT_BYTES] == 0x07U);
    CHECK(cap.bytes[2U + 7U * SAGIT_HID_DIGITIZER_CONTACT_BYTES] == 7U);
    CHECK(cap.bytes[3U + 7U * SAGIT_HID_DIGITIZER_CONTACT_BYTES] == 0xffU &&
        cap.bytes[4U + 7U * SAGIT_HID_DIGITIZER_CONTACT_BYTES] == 0x1fU);
    CHECK(cap.bytes[5U + 7U * SAGIT_HID_DIGITIZER_CONTACT_BYTES] == 0xffU &&
        cap.bytes[6U + 7U * SAGIT_HID_DIGITIZER_CONTACT_BYTES] == 0x1fU);
    CHECK(cap.bytes[7U + 7U * SAGIT_HID_DIGITIZER_CONTACT_BYTES] == 9U &&
        cap.bytes[8U + 7U * SAGIT_HID_DIGITIZER_CONTACT_BYTES] == 8U);
    CHECK(cap.bytes[DIGITIZER_COUNT_OFFSET] == 1U);

    /* Gloved finger (type 6) stays active. */
    uint8_t raw_glove[8] = { 6, 10, 0, 20, 0, 5, 1, 1 };
    CHECK(sagit_rmi4_decode_f12(raw_glove, 1, 1080, 1920, &frame) == RMI4_OK);
    CHECK(frame.slots[0].active && frame.slots[0].x == 10 &&
        frame.slots[0].y == 20);

    /* Invalid F12 input. */
    CHECK(sagit_rmi4_decode_f12(NULL, 1, 1080, 1920, &frame) == RMI4_ERR_INVALID);
    CHECK(sagit_rmi4_decode_f12(raw_down, 0, 1080, 1920, &frame) == RMI4_ERR_INVALID);
    CHECK(sagit_rmi4_decode_f12(raw_down, RMI4_MAX_CONTACTS + 1, 1080, 1920,
        &frame) == RMI4_ERR_INVALID);
    uint8_t raw_oob_x[8] = { 1, 0x39, 0x04, 0xc8, 0x00, 20, 4, 3 };
    CHECK(sagit_rmi4_decode_f12(raw_oob_x, 1, 1080, 1920, &frame) ==
        RMI4_ERR_INVALID);
    uint8_t raw_oob_y[8] = { 1, 0x64, 0x00, 0x81, 0x07, 20, 4, 3 };
    CHECK(sagit_rmi4_decode_f12(raw_oob_y, 1, 1080, 1920, &frame) ==
        RMI4_ERR_INVALID);

    if (failures != 0) {
        fprintf(stderr, "F12_HOST_TEST: FAIL (%d)\n", failures);
        return 1;
    }
    printf("F12_HOST_TEST: PASS\n");
    return 0;
}
'''


def find_compiler() -> str:
    for name in ("clang", "cc", "gcc"):
        path = shutil.which(name)
        if path:
            return path
    raise AssertionError("no host C compiler found (clang/cc/gcc)")


def load_0061_sources() -> dict[str, str]:
    if SOURCE_ROOT is not None:
        c_path = SOURCE_ROOT / "osfmk/arm64/sagit_hid_publication.c"
        h_path = SOURCE_ROOT / "osfmk/arm64/sagit_hid_publication.h"
        if c_path.is_file() and h_path.is_file():
            return {
                "osfmk/arm64/sagit_hid_publication.c": c_path.read_text(),
                "osfmk/arm64/sagit_hid_publication.h": h_path.read_text(),
            }
    sections = patch_sections(patch_text(PATCH_FILES["0061"]))
    return {
        "osfmk/arm64/sagit_hid_publication.c": extract_new_file(
            sections["osfmk/arm64/sagit_hid_publication.c"]
        ),
        "osfmk/arm64/sagit_hid_publication.h": extract_new_file(
            sections["osfmk/arm64/sagit_hid_publication.h"]
        ),
    }


def load_input_probe_source() -> str | None:
    if SOURCE_ROOT is not None:
        path = SOURCE_ROOT / "osfmk/arm64/sagit_input_probe.c"
        if path.is_file():
            return path.read_text()
    p58 = patch_sections(patch_text(PATCH_FILES["0058"]))
    p61 = patch_sections(patch_text(PATCH_FILES["0061"]))
    target = "osfmk/arm64/sagit_input_probe.c"
    if target not in p58 or target not in p61:
        return None
    files = {target: extract_new_file(p58[target])}
    rc, err, files = apply_patch_to_files(files, p61[target])
    if rc != 0:
        raise AssertionError(f"0061 input_probe hunks did not apply: {err}")
    return files[target]


def compile_and_run(
    compiler: str,
    sources: dict[str, str],
    harness: str,
    extra_flags: tuple[str, ...],
    name: str,
) -> str:
    with tempfile.TemporaryDirectory(prefix=f"sagit-{name}-") as temp:
        root = pathlib.Path(temp)
        for rel, content in sources.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        harness_path = root / "host_test.c"
        harness_path.write_text(harness)
        exe = root / "host_test"
        command = [
            compiler,
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            *extra_flags,
            "-I",
            str(root / "osfmk/arm64"),
            str(root / "osfmk/arm64/sagit_hid_publication.c"),
            str(harness_path),
            "-o",
            str(exe),
        ]
        build = subprocess.run(command, capture_output=True, text=True)
        if build.returncode != 0:
            raise AssertionError(
                f"{name} compile failed (rc={build.returncode}):\n{build.stderr}"
            )
        run = subprocess.run([str(exe)], capture_output=True, text=True)
        if run.returncode != 0:
            raise AssertionError(
                f"{name} run failed (rc={run.returncode}):\n"
                f"{run.stdout}\n{run.stderr}"
            )
        return run.stdout


class HostCCompileFixture(unittest.TestCase):
    def test_0061_publication_implementation(self) -> None:
        compiler = find_compiler()
        sources = load_0061_sources()
        output = compile_and_run(
            compiler,
            sources,
            HOST_PUBLICATION_HARNESS,
            (),
            "publication",
        )
        self.assertIn("HOST_C_PUBLICATION_TEST: PASS", output)

    def test_f12_decoder_to_publication_boundary(self) -> None:
        global F12_FIXTURE_STATUS
        compiler = find_compiler()
        sources = load_0061_sources()
        input_probe = load_input_probe_source()
        if input_probe is None:
            F12_FIXTURE_STATUS = (
                "GAP (sagit_input_probe.c unavailable; publication boundary tested)"
            )
            return
        sources["osfmk/arm64/sagit_input_probe.c"] = input_probe
        output = compile_and_run(
            compiler,
            sources,
            F12_DECODER_HARNESS,
            ("-DSAGIT_INPUT_HOST_TEST", "-Wno-unused-function"),
            "f12",
        )
        self.assertIn("F12_HOST_TEST: PASS", output)
        F12_FIXTURE_STATUS = "PASS"


def main() -> None:
    global SOURCE_ROOT, XNU_ROOT, REAL_BASE_STATUS
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-root", type=pathlib.Path)
    parser.add_argument("--xnu-root", type=pathlib.Path)
    args = parser.parse_args()
    SOURCE_ROOT = args.source_root
    XNU_ROOT = args.xnu_root
    if XNU_ROOT is None:
        REAL_BASE_STATUS = "SKIPPED (--xnu-root not supplied)"

    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    for case in (
        HidReportFixture,
        DigitizerReportFixture,
        DigitizerDeliveryFixture,
        PatchSeriesFixture,
        RealBasePatchFixture,
        BuildScriptFixture,
        HostCCompileFixture,
    ):
        suite.addTests(loader.loadTestsFromTestCase(case))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful():
        raise SystemExit(1)
    print("PATCH_SERIES_AND_HASHES: PASS")
    print(f"REAL_BASE_0060_APPLY: {REAL_BASE_STATUS}")
    print("BUILD_ENV_AND_MANIFEST: PASS")
    print("HOST_C_PUBLICATION_TEST: PASS")
    print(f"F12_DECODER_FIXTURE: {F12_FIXTURE_STATUS}")
    print("NATIVE_IOHID_20H392: UNQUALIFIED")


if __name__ == "__main__":
    main()
