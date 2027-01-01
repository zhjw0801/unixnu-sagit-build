#!/usr/bin/env python3
"""Compile and exercise the 20H392 APFS reader with a read-only SHNGROOT descriptor."""

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
CLOSURE = Path("/Volumes/BACKUP_A/sagit-20h392/offline-closure-20H392")
IMAGE = CLOSURE / "stage3-20H392/userdata-root.img"
USERSPACE = CLOSURE / "userspace-closure-report.json"
SOURCE = Path("tools/test-20h392-apfs-reader-host.cpp")
OUTPUT = ROOT / "reports/m7b-20h392-apfs-reader-host.json"
LAYOUT = Path("reports/m7-20h392-offline-closure.json")
NATIVE_FILES = Path("reports/m7-qemu-native-files-20h392.json")
READER_DIR = Path("tools/qemu-20h392")
SOURCES = (
    SOURCE,
    Path(__file__).resolve().relative_to(ROOT),
    READER_DIR / "ApfsReader.hpp",
    READER_DIR / "ZBitmap.hpp",
    READER_DIR / "SagitApfsView.cpp",
    READER_DIR / "verify-storage.py",
)
TEST_IDS = (
    "os_open_root_and_files", "systemos_open_root_and_file", "os_cryptex_entry",
    "os_launchd_full_hash", "systemos_zbitmap_full_hash",
    "os_wrong_uuid", "systemos_wrong_uuid", "os_corrupt_primary_nxsb",
    "systemos_corrupt_primary_nxsb", "os_window_minus_4096", "systemos_window_minus_4096",
    "os_apfs_container_minus_4096", "os_zero_length", "systemos_zero_length",
    "os_first_read_io_error", "os_missing_path", "systemos_missing_path",
    "systemos_corrupt_lookup_metadata",
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def hash_image(stream, layout):
    """Hash the full image and both windows in one sequential read."""
    image_hash = hashlib.sha256()
    windows = {}

    def read_to(end, window_hash=None):
        remaining = end - stream.tell()
        require(remaining >= 0, "Overlapping SHNGROOT windows")
        while remaining:
            data = stream.read(min(remaining, 8 << 20))
            require(data, "Unexpected EOF while hashing SHNGROOT")
            image_hash.update(data)
            if window_hash is not None:
                window_hash.update(data)
            remaining -= len(data)

    for window in sorted(layout["windows"], key=lambda item: item["offset"]):
        read_to(window["offset"])
        window_hash = hashlib.sha256()
        read_to(window["offset"] + window["size"], window_hash)
        digest = window_hash.hexdigest()
        require(digest == window["sha256"], f"{window['name']} window hash differs from baseline")
        windows[window["name"]] = {"sha256": digest, "offset": window["offset"],
                                   "bytes": window["size"], "uuid": window["volume_uuid"]}
    read_to(layout["image_bytes"])
    digest = image_hash.hexdigest()
    require(digest == layout["image_sha256"], "SHNGROOT image hash differs from baseline")
    return digest, windows


def check_references(tests, windows, native, userspace):
    """Verify the compiled fixture parameters against the independent baselines."""
    by_id = {test["id"]: test for test in tests}
    require(tuple(by_id) == TEST_IDS and len(tests) == len(TEST_IDS), "Incomplete C++ test output")
    for test in tests:
        volume = test["volume"]
        media = native["media"][volume]
        window = windows[volume]
        nxsb = media["media_reads"]["NXSB"]["offset"]
        require(test["window_offset"] == window["offset"] and
                test["primary_nxsb_image_offset"] == window["offset"] + nxsb,
                f"{test['id']} uses the wrong image offsets")
        if test["id"].endswith("_zero_length"):
            length = 0
        elif test["id"].endswith("_window_minus_4096"):
            length = window["bytes"] - 4096
        elif test["id"] == "os_apfs_container_minus_4096":
            os_open = by_id["os_open_root_and_files"]
            length = nxsb + os_open["apfs_container_bytes"] - 4096 if os_open["open_returned"] else 5488260096
        else:
            length = window["bytes"]
        identity = next(name for name in windows if name != volume) if test["id"].endswith("_wrong_uuid") else volume
        require(test["requested_uuid"] == windows[identity]["uuid"] and test["window_length"] == length,
                f"{test['id']} uses the wrong UUID or length")
        if "expected_logical_bytes" in test:
            expected = media["apfs"]["files"][test["path"]]
            require(test["expected_logical_bytes"] == expected["bytes"], f"{test['id']} size expectation differs")
            if "expected_sha256" in test:
                require(test["expected_sha256"] == expected["sha256"], f"{test['id']} digest expectation differs")

    spring = by_id["os_open_root_and_files"]
    require(spring["springboard_expected_logical_bytes"] ==
            native["media"]["OS"]["apfs"]["files"][spring["springboard_path"]]["bytes"],
            "SpringBoard size expectation differs")
    launchd = by_id["os_launchd_full_hash"]
    expected = userspace["binaries"]["launchd"]
    require(expected["path"].endswith(launchd["path"]) and
            (expected["bytes"], expected["sha256"]) ==
            (launchd["expected_logical_bytes"], launchd["expected_sha256"]),
            "launchd expectation differs from userspace-closure-report.json")


def main():
    layout_data = (ROOT / LAYOUT).read_bytes()
    native_data = (ROOT / NATIVE_FILES).read_bytes()
    userspace_data = USERSPACE.read_bytes()
    layout = json.loads(layout_data)["shngroot_v1"]
    native = json.loads(native_data)
    userspace = json.loads(userspace_data)
    compile_command = ["clang++", "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
                       "-Wno-deprecated-declarations", str(SOURCE), "-lz", "-o", "apfs-reader-host"]

    with tempfile.TemporaryDirectory(prefix="m7b-apfs-reader-host-", dir="/tmp") as temporary:
        binary = Path(temporary) / compile_command[-1]
        subprocess.run([*compile_command[:-1], str(binary)], cwd=ROOT, check=True)
        with os.fdopen(os.open(IMAGE, os.O_RDONLY), "rb") as image:
            size = os.fstat(image.fileno())
            require(stat.S_ISREG(size.st_mode) and size.st_size == layout["image_bytes"],
                    "Unexpected SHNGROOT image type or length")
            digest, windows = hash_image(image, layout)
            run = subprocess.run([str(binary), str(image.fileno())], pass_fds=(image.fileno(),),
                                 text=True, stdout=subprocess.PIPE)

    require(run.returncode in (0, 1), f"Compiled C++ harness exited {run.returncode}")
    descriptor, *tests = [json.loads(line) for line in run.stdout.splitlines()]
    require(descriptor == {"disk_image_opened_rdonly": True}, "Missing C++ descriptor check")
    check_references(tests, windows, native, userspace)
    passed = sum(test["passed"] for test in tests)
    require(run.returncode == int(passed != len(tests)), "C++ status differs from recorded verdicts")
    for test in tests[:2]:
        if test["open_returned"]:
            window = windows[test["volume"]]
            apfs_end = test["primary_nxsb_image_offset"] + test["apfs_container_bytes"]
            window["primary_nxsb_image_offset"] = test["primary_nxsb_image_offset"]
            window["apfs_container_bytes"] = test["apfs_container_bytes"]
            window["bytes_after_apfs_container"] = window["offset"] + window["bytes"] - apfs_end

    report = {
        "build": "20H392",
        "host_compiled_cpp_executed": True,
        **descriptor,
        "qemu_executed": False,
        "cryptex_runtime_mount_verified": False,
        "device_booted": False,
        "compile_command": " ".join(compile_command[:-1]) + " <temporary-binary>",
        "compile_exit_code": 0,
        "host_binary_exit_code": run.returncode,
        "image": {"path": str(IMAGE), "bytes": layout["image_bytes"], "sha256": digest, "windows": windows},
        "source_sha256": {str(path): sha256((ROOT / path).read_bytes()) for path in SOURCES},
        "reference_sha256": {str(LAYOUT): sha256(layout_data), str(NATIVE_FILES): sha256(native_data),
                             str(USERSPACE): sha256(userspace_data)},
        "bytes_read_definition": "Bytes returned by pread in each test callback, including bytes later overlaid in memory.",
        "passed": passed,
        "failed": len(tests) - passed,
        "tests": tests,
    }
    data = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()
    if not OUTPUT.exists() or OUTPUT.read_bytes() != data:
        OUTPUT.write_bytes(data)
    for test in tests:
        verdict = "PASS" if test["passed"] else "FAIL"
        print(f"{verdict} {test['id']} ({test['bytes_read']} bytes read)")
    print(f"{passed}/{len(tests)} passed, report SHA-256 {sha256(data)}")
    return run.returncode


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
