"""Pinned logical files read by the optional QEMU APFS probe."""

import hashlib
import json
from pathlib import Path
import runpy
import uuid

from run import BASELINE, HERE, check


FILES_SHA256 = "e383ca17d3fde5fc114c93aa627b05c1a49b9a303032e271bb3fda9a652380a4"


def targets(closure):
    audit = runpy.run_path(str(HERE.parent / "audit-20h392-userspace-closure.py"))
    report = json.loads((closure / "userspace-closure-report.json").read_text())
    files = {"OS": {}, "SystemOS": {}}
    for name, path in audit["TARGETS"].items():
        binary = report["binaries"][name]
        check(binary["sha256"] == audit["PINS"][name], f"wrong OS digest for {name}")
        files["OS"]["/" + path] = (binary["bytes"], binary["sha256"])
    plist = "/System/Library/xpc/launchd.plist"
    files["OS"][plist] = (1455976, report["launchd_cache"]["sha256"])
    files["OS"][plist + ".sig"] = (19006, report["launchd_cache"]["signature_sha256"])
    cache = report["dyld_shared_cache"]["files"]
    for item in cache:
        path = "/System/Library/Caches/com.apple.dyld/" + Path(item["path"]).name
        files["SystemOS"][path] = (item["bytes"], item["sha256"])
    check(len(files["OS"]) == 8 and len(files["SystemOS"]) == len(cache) == 44, "wrong target set")
    canonical = json.dumps(files, sort_keys=True, separators=(",", ":")).encode()
    check(hashlib.sha256(canonical).hexdigest() == FILES_SHA256, "20H392 file manifest mismatch")
    return files


def write_header(closure, dest):
    """Give the guest only names and volume UUIDs, no file locations or digests."""
    files = targets(closure)
    windows = json.loads(BASELINE.read_text())["shngroot_v1"]["windows"]
    with dest.open("x") as header:
        for window in windows:
            name = window["name"]
            values = ", ".join(str(x) for x in uuid.UUID(window["volume_uuid"]).bytes)
            print(f"static const uint8_t uuid{name}[] = {{{values}}};", file=header)
            print(f"static const char paths{name}[][112] = {{", file=header)
            for path in sorted(files[name]):
                print(f"    {json.dumps(path)},", file=header)
            print("};", file=header)
