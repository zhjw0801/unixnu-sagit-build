#!/usr/bin/env python3
"""Verify the M7g backup and print a read-only, offline GPT plan as JSON."""

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import unittest
from dataclasses import asdict, dataclass
from fractions import Fraction
from io import BytesIO
from pathlib import Path


BACKUP_DIR = Path("/Volumes/BACKUP_A/mi6-backup/20270101")
BACKUP_FILES = (
    "sda-gpt-backup.img",
    "sda-gpt-primary.img",
    "sda14-persist.img",
    "sda15-recovery.img",
    "sda9-misc.img",
    "sde40-boot.img",
)
BOOT_SHA256 = "42a0710aa6108a75ac5828323067c0d64852d76b8b5d1c95473eec942b279ae0"
SECTOR_BYTES = 4096
TOTAL_SECTORS = 13895680
FIRST_USABLE = 6
LAST_USABLE = 13895674
USERDATA_START = 114688
MIB = 1 << 20
GIB = 1 << 30
ALIGNMENT_SECTORS = MIB // SECTOR_BYTES
SHNGROOT_BYTES = 8233418752
LOG_BYTES = 32 * MIB
MARGIN_BYTES = 256 * MIB
USERDATA_RESERVE = 4 * GIB


class PlanError(ValueError):
    """The snapshot or requested layout failed a planning requirement."""


def require(condition, message):
    if not condition:
        raise PlanError(message)


def open_backup(path):
    # Reject special files and symlinks before opening, and check the descriptor
    # again before reading in case the directory entry changed.
    require(stat.S_ISREG(path.lstat().st_mode), f"{path.name}: expected a regular backup file")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        require(stat.S_ISREG(os.fstat(descriptor).st_mode), f"{path.name}: expected a regular backup file")
        return os.fdopen(descriptor, "rb")
    except BaseException:
        os.close(descriptor)
        raise


def read_text(path):
    with open_backup(path) as stream:
        return stream.read().decode("utf-8")


def verify_boot_digest(digest):
    require(digest == BOOT_SHA256, "sde40-boot.img: SHA-256 does not match the pinned baseline")


def verify_image(name, stream, expected_bytes, expected_sha256):
    digest = hashlib.sha256()
    actual_bytes = 0
    for chunk in iter(lambda: stream.read(MIB), b""):
        actual_bytes += len(chunk)
        digest.update(chunk)
    actual_sha256 = digest.hexdigest()
    require(actual_bytes == expected_bytes, f"{name}: byte count does not match the manifest")
    require(actual_sha256 == expected_sha256, f"{name}: SHA-256 does not match the manifest")
    return {"bytes": actual_bytes, "sha256": actual_sha256}


def verify_manifest(directory):
    manifest = json.loads(read_text(directory / "backup-manifest.json"))
    require(isinstance(manifest, dict), "backup-manifest.json: expected an object")
    expected = {
        "device": "415f884",
        "product": "sagit",
        "crypto_state": "unencrypted",
        "sda17_fstype": "ext4",
        "sda_total_bytes": TOTAL_SECTORS * SECTOR_BYTES,
        "sda_total_sectors_4k": TOTAL_SECTORS,
        "sda17_bytes": (LAST_USABLE - USERDATA_START + 1) * SECTOR_BYTES,
    }
    for field, value in expected.items():
        recorded = manifest.get(field)
        require(type(recorded) is type(value) and recorded == value,
                f"backup-manifest.json: unexpected {field}")
    require(manifest.get("read_only") is True, "backup-manifest.json: capture must be read-only")
    capture_date = manifest.get("date")
    require(isinstance(capture_date, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", capture_date),
            "backup-manifest.json: missing capture date")

    files = manifest.get("files")
    require(isinstance(files, dict) and set(files) == set(BACKUP_FILES),
            "backup-manifest.json: expected the six named backup images")
    for name, record in files.items():
        require(isinstance(record, dict), f"{name}: missing backup record")
        size = record.get("bytes")
        digest = record.get("sha256")
        require(type(size) is int and size > 0, f"{name}: invalid backup byte count")
        require(isinstance(digest, str) and re.fullmatch(r"[0-9a-fA-F]{64}", digest),
                f"{name}: invalid SHA-256 field")
    verify_boot_digest(files["sde40-boot.img"]["sha256"].lower())

    verified = {}
    for name in BACKUP_FILES:
        with open_backup(directory / name) as stream:
            verified[name] = verify_image(name, stream, files[name]["bytes"], files[name]["sha256"].lower())
    return {**expected, "date": capture_date, "read_only": True, "files": verified,
            "sde40_baseline_sha256": BOOT_SHA256, "sde40_matches_baseline": True}


@dataclass(frozen=True)
class Partition:
    number: int
    start_lba_4k: int
    end_lba_4k_inclusive: int
    code: str
    name: str


def capture(pattern, text, label):
    matches = re.findall(pattern, text, re.MULTILINE)
    require(len(matches) == 1, f"expected one {label} in the capture")
    return matches[0]


def parse_gpt(text):
    count = int(capture(r"^Disk /dev/block/sda: ([0-9]+) sectors, .+$", text, "sda disk size"))
    sector = int(capture(r"^Logical sector size: ([0-9]+) bytes$", text, "logical sector size"))
    first, last = map(int, capture(
        r"^First usable sector is ([0-9]+), last usable sector is ([0-9]+)$", text, "usable LBA range"
    ))
    require((count, sector, first, last) == (TOTAL_SECTORS, SECTOR_BYTES, FIRST_USABLE, LAST_USABLE),
            "sda-gpt-print.txt: disk geometry differs from the M7g snapshot")
    guid = capture(r"^Disk identifier \(GUID\): ([0-9A-Fa-f-]{36})$", text, "disk GUID")
    entries = int(capture(r"^Partition table holds up to ([0-9]+) entries$", text, "GPT entry count"))
    require(entries >= 18, "sda GPT has no entry for partition 18")
    heading = r"^Number +Start \(sector\) +End \(sector\) +Size +Code +Name *$"
    capture(heading, text, "GPT partition table header")
    rows = re.split(heading, text, flags=re.MULTILINE)[1]

    partitions = []
    for line in rows.splitlines():
        if not line.strip():
            continue
        row = re.fullmatch(r"\s*([0-9]+)\s+([0-9]+)\s+([0-9]+)\s+[0-9.]+\s+[A-Za-z]+"
                           r"\s+([0-9A-Fa-f]{4})\s+(.+?)\s*", line)
        require(row is not None, f"sda-gpt-print.txt: malformed partition row {line!r}")
        number, start, end = map(int, row.group(1, 2, 3))
        require(first <= start <= end <= last, f"partition {number}: outside the usable LBA range")
        partitions.append(Partition(number, start, end, row[4].upper(), row[5]))

    partitions.sort(key=lambda part: part.number)
    require([part.number for part in partitions] == list(range(1, 18)),
            "sda-gpt-print.txt: expected exactly partitions 1 through 17")
    by_start = sorted(partitions, key=lambda part: part.start_lba_4k)
    for previous, current in zip(by_start, by_start[1:]):
        require(previous.end_lba_4k_inclusive < current.start_lba_4k,
                f"partitions {previous.number} and {current.number} overlap")
    userdata = partitions[-1]
    require(userdata.name == "userdata" and userdata.start_lba_4k == USERDATA_START
            and userdata.end_lba_4k_inclusive == last,
            "partition 17 must be userdata and extend from the captured start to the last usable LBA")
    return guid, entries, partitions


def parse_userdata_info(text):
    fs_uuid, fstype = capture(
        r'^/dev/block/sda17: UUID="([0-9A-Fa-f-]{36})" TYPE="([^"]+)" *$',
        text, "sda17 filesystem probe",
    )
    require(fstype == "ext4", "sda17-info.txt: expected ext4")
    require(text.splitlines()[-1].strip() == "unencrypted", "sda17-info.txt: expected unencrypted userdata")
    capture(r"^Filesystem\s+1K-blocks\s+Used\s+Available\s+Use%\s+Mounted on *$",
            text, "df -k header")
    source, total, used, available, mount = capture(
        r"^(/sbin/\.magisk/block/data|/dev/block/sda17)\s+([0-9]+)\s+([0-9]+)"
        r"\s+([0-9]+)\s+[0-9]+%\s+(\S+)\s*$", text, "userdata df -k row",
    )
    total, used, available = map(int, (total, used, available))
    require(0 < total * 1024 <= (LAST_USABLE - USERDATA_START + 1) * SECTOR_BYTES
            and used + available <= total, "sda17-info.txt: inconsistent df block counts")
    return {
        "filesystem_uuid": fs_uuid,
        "source": source,
        "captured_mount_target": mount,
        "df_total_1k_blocks": total,
        "df_used_1k_blocks": used,
        "df_available_1k_blocks": available,
        "used_bytes": used * 1024,
    }


def unixnu_size_bytes(value):
    require(re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", value),
            "--unixnu-gib must be a positive decimal GiB value")
    return Fraction(value) * GIB


def span(start, end_exclusive):
    sectors = end_exclusive - start
    return {
        "start_lba_4k": start,
        "end_lba_4k_inclusive": end_exclusive - 1,
        "sectors_4k": sectors,
        "bytes": sectors * SECTOR_BYTES,
    }


def plan_layout(requested_bytes, used_bytes):
    require(requested_bytes % MIB == 0, "unixnu size must be a multiple of 1 MiB")
    unixnu_minimum = SHNGROOT_BYTES + LOG_BYTES + MARGIN_BYTES
    require(requested_bytes >= unixnu_minimum,
            f"insufficient unixnu space: need at least {unixnu_minimum} bytes")
    # Align the split and unixnu's exclusive end to keep its capacity exact.
    usable_end = LAST_USABLE + 1
    unixnu_end = usable_end // ALIGNMENT_SECTORS * ALIGNMENT_SECTORS
    unixnu_start = unixnu_end - int(requested_bytes) // SECTOR_BYTES
    userdata_minimum = used_bytes + USERDATA_RESERVE
    userdata = span(USERDATA_START, unixnu_start)
    require(userdata["bytes"] >= userdata_minimum,
            f"insufficient userdata space: need at least {userdata_minimum} bytes")
    return {
        "userdata": {
            "number": 17,
            "name": "userdata",
            **userdata,
            "resize2fs_target_4k_blocks": userdata["sectors_4k"],
            "minimum_bytes": userdata_minimum,
            "capacity_minus_captured_used_bytes": userdata["bytes"] - used_bytes,
        },
        "unixnu": {
            "number": 18,
            "name": "unixnu",
            **span(unixnu_start, unixnu_end),
            "minimum_bytes": unixnu_minimum,
        },
        "unallocated_usable_tail": span(unixnu_end, usable_end),
    }


def recovery_runbook(target):
    return {
        "executed": False,
        "steps": [
            "Before entering Recovery, make and verify a separate restorable userdata backup. "
            "The six captured images cover GPT and selected partitions. Keep them off-device.",
            "In Recovery, verify device identity, sector size, disk GUID and both GPT copies against "
            "the capture. Recheck encryption, current userdata usage and the ext4 block size. "
            "Stop and recalculate if the geometry, filesystem assumptions or space checks differ.",
            "Unmount userdata and all aliases. Run e2fsck offline, check the minimum size estimate "
            "with resize2fs -P and confirm compatibility with a 4096-byte ext4 block size. "
            f"Stop if the filesystem is unhealthy or the {target}-block target is too small.",
            f"Shrink ext4 offline to {target} filesystem blocks before changing GPT. "
            "Run e2fsck again and independently verify that the resulting block count times the "
            "filesystem block size fits the planned userdata partition.",
            "Preserve the disk GUID, all entries 1–16 and userdata's start, type, unique GUID, "
            "name and attributes. Change only its end and add entry 18 unixnu with a fresh unique "
            "GUID and the type agreed for the intended consumer. Prepare internally consistent "
            "primary and backup GPT headers and arrays with recalculated CRCs.",
            "Update the backup GPT entry array and then its header. Flush and verify the backup "
            "copy, then update the primary array and header. Flush and verify both copies, "
            "including CRCs, metadata, LBA bounds and kernel-visible partition sizes. "
            "Stop at any failure and verify ext4 and both GPT copies before attempting recovery.",
            "Boot stock Android. Verify that /data mounts, the data is intact and normal startup "
            "completes. If validation fails, stop and use the verified GPT backups and separate "
            "userdata recovery path as appropriate to the state of the disk.",
            "Only after stock Android passes, return to Recovery and recheck the destination is "
            "entry 18 unixnu. Verify the SHNGROOT build, image size and write bounds and preserve "
            "the 32 MiB log window and 256 MiB margin before any SHNGROOT write.",
        ],
    }


def build_report(directory, requested_bytes):
    manifest = verify_manifest(directory)
    guid, entries, partitions = parse_gpt(read_text(directory / "sda-gpt-print.txt"))
    usage = parse_userdata_info(read_text(directory / "sda17-info.txt"))
    layout = plan_layout(requested_bytes, usage["used_bytes"])
    return {
        "read_only": True,
        "backup_manifest": manifest,
        "original_gpt": {
            "disk_guid": guid,
            "entry_capacity": entries,
            "logical_sector_bytes": SECTOR_BYTES,
            "total_sectors": TOTAL_SECTORS,
            "first_usable_lba_4k": FIRST_USABLE,
            "last_usable_lba_4k_inclusive": LAST_USABLE,
            "partitions": [asdict(part) for part in partitions],
        },
        "userdata_usage": usage,
        "requirements": {
            "alignment_bytes": MIB,
            "alignment_sectors_4k": ALIGNMENT_SECTORS,
            "resize2fs_assumed_filesystem_block_bytes": SECTOR_BYTES,
            "shngroot_build": "20H392",
            "shngroot_bytes": SHNGROOT_BYTES,
            "log_window_bytes": LOG_BYTES,
            "unixnu_margin_bytes": MARGIN_BYTES,
            "userdata_reserve_bytes": USERDATA_RESERVE,
        },
        "plan": layout,
        "offline_checks": {
            "six_backup_sizes_and_sha256_verified": True,
            "sde40_sha256_matches_pinned_baseline": True,
            "partition_entries_1_through_17_in_bounds_and_non_overlapping": True,
            "original_userdata_ends_at_last_usable_lba": True,
            "userdata_ext4_and_unencrypted_in_capture": True,
            "aligned_split_and_unixnu_exclusive_end": True,
            "unixnu_capacity_meets_requirement": True,
            "userdata_capacity_meets_captured_usage_and_reserve": True,
        },
        "recovery_runbook": recovery_runbook(layout["userdata"]["resize2fs_target_4k_blocks"]),
    }


class PlanTests(unittest.TestCase):
    def test_default_layout(self):
        layout = plan_layout(unixnu_size_bytes("12"), 35305736 * 1024)
        userdata, unixnu = layout["userdata"], layout["unixnu"]
        self.assertEqual((userdata["start_lba_4k"], userdata["end_lba_4k_inclusive"]),
                         (114688, 10749695))
        self.assertEqual(userdata["resize2fs_target_4k_blocks"], 10635008)
        self.assertEqual((unixnu["start_lba_4k"], unixnu["end_lba_4k_inclusive"]),
                         (10749696, 13895423))
        self.assertEqual(unixnu["bytes"], 12884901888)
        self.assertEqual(layout["unallocated_usable_tail"]["sectors_4k"], 251)

    def test_insufficient_userdata(self):
        with self.assertRaisesRegex(PlanError, "insufficient userdata space"):
            plan_layout(unixnu_size_bytes("16"), 35305736 * 1024)

    def test_insufficient_unixnu(self):
        with self.assertRaisesRegex(PlanError, "insufficient unixnu space"):
            plan_layout(unixnu_size_bytes("7.75"), 35305736 * 1024)

    def test_unaligned_size(self):
        with self.assertRaisesRegex(PlanError, "multiple of 1 MiB"):
            plan_layout(unixnu_size_bytes("12.1"), 35305736 * 1024)

    def test_sha_mismatch(self):
        expected_sha = hashlib.sha256(b"abc").hexdigest()
        with self.assertRaisesRegex(PlanError, "SHA-256 does not match the manifest"):
            verify_image("sda9-misc.img", BytesIO(b"xyz"), 3, expected_sha)

    def test_boot_baseline_mismatch(self):
        verify_boot_digest(BOOT_SHA256)
        with self.assertRaisesRegex(PlanError, "SHA-256 does not match the pinned baseline"):
            verify_boot_digest("0" * 64)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backup-dir", type=Path, default=BACKUP_DIR,
                        help="directory containing the manifest, captures and six images")
    parser.add_argument("--unixnu-gib", default="12",
                        help="exact unixnu size in GiB, in 1 MiB increments (default: 12)")
    parser.add_argument("--self-test", action="store_true", help="run unit tests without reading the backup")
    args = parser.parse_args()
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(PlanTests)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    try:
        report = build_report(args.backup_dir, unixnu_size_bytes(args.unixnu_gib))
    except (OSError, ValueError) as error:
        print(f"m7g-gpt-plan: {error}", file=sys.stderr)
        return 1
    print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
