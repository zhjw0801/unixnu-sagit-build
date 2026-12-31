#!/usr/bin/env python3
"""Check the two read-only 20H392 restore volumes with macOS apfs_checkseal.

Exit 3 records a completed audit with a failed check. Exit 2 indicates an
input, tool or output error. The checker only observes existing attachments.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
STAGE = runpy.run_path(str(HERE / "stage-20h392-root.py"))
REFERENCE = HERE.parent / "reports/m7-20h392-offline-closure.json"
CHECKSEAL = Path("/System/Library/Filesystems/apfs.fs/Contents/Resources/apfs_checkseal")
ROOT_HASH_FILE = {"OS": "OS.root_hash", "SystemOS": "Cryptex1,SystemOS.root_hash"}
PINNED_INPUTS = {
    "SystemVolume": ROOT_HASH_FILE["OS"],
    "Cryptex1,SystemVolume": ROOT_HASH_FILE["SystemOS"],
    "Ap,SystemVolumeCanonicalMetadata": "OS.mtree",
}


def verify_inputs(closure_dir: Path) -> dict:
    entries = json.loads(REFERENCE.read_text())["entries"]
    verified = {}
    for name, filename in PINNED_INPUTS.items():
        entry, = (item for item in entries if item["name"] == name)
        if entry["file"] != filename:
            raise ValueError(f"unexpected reference filename for {name}")
        sha256 = hashlib.sha256()
        sha384 = hashlib.sha384()
        with STAGE["open_regular"](closure_dir / filename, "rb") as stream:
            for chunk in iter(lambda: stream.read(1 << 20), b""):
                sha256.update(chunk)
                sha384.update(chunk)
            size = stream.tell()
        if (size != entry["bytes"] or sha256.hexdigest() != entry["sha256"]
                or sha384.hexdigest() != entry["sha384"]):
            raise ValueError(f"pinned input mismatch for {filename}")
        verified[filename] = {"bytes": size, "sha384": sha384.hexdigest()}
    return verified


def run_check(device: str, root_hash: Path | None = None) -> dict:
    options = ["-I", root_hash] if root_hash else []
    result = subprocess.run([CHECKSEAL, *options, device], capture_output=True,
                            text=True, errors="replace", timeout=300)
    diagnostic = result.stderr + result.stdout
    if result.returncode == 0:
        reason = "passed"
    elif "Cannot validate a seal on the unsealed volume" in diagnostic:
        reason = "unsealed volume"
    elif "failed to decode img4" in diagnostic:
        reason = "failed to decode IMG4"
    else:
        raise ValueError(f"apfs_checkseal exited {result.returncode} on {device}: {diagnostic[:400]}")
    return {"exit": result.returncode, "reason": reason}


def audit(closure_dir: Path) -> tuple[dict, int]:
    verified = verify_inputs(closure_dir)
    STAGE["check_images"](closure_dir)
    volumes = STAGE["mounted_volumes"](closure_dir)
    observed = {}
    for name, volume in volumes.items():
        info = volume.info
        if info["FilesystemType"] != "apfs" or info["Sealed"] not in ("Yes", "No"):
            raise ValueError(f"missing APFS seal state for {name}")
        snapshots = STAGE["plist_command"](
            "diskutil", "apfs", "listSnapshots", "-plist", volume.device
        )["Snapshots"]
        if not isinstance(snapshots, list) or type(info["APFSSnapshot"]) is not bool:
            raise ValueError(f"invalid APFS snapshot state for {name}")
        observed[name] = {
            "uuid": info["VolumeUUID"],
            "writable": info["Writable"],
            "sealed": info["Sealed"] == "Yes",
            "mounted_snapshot": info["APFSSnapshot"],
            "snapshot_count": len(snapshots),
            "checks": {
                "volume_seal": run_check(volume.device),
                "supplied_root_hash": run_check(volume.device, closure_dir / ROOT_HASH_FILE[name]),
            },
        }
    passed = all(check["exit"] == 0 for volume in observed.values()
                 for check in volume["checks"].values())
    report = {
        "scope": "macOS read-only checks of the pinned 20H392 restore images",
        "pinned_inputs": verified,
        "volumes": observed,
        "all_checks_passed": passed,
        "guest_root_authentication_verified": False,
    }
    return report, 0 if passed else 3


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--closure-dir", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    try:
        report_path = args.report.expanduser().absolute()
        parent = STAGE["ensure_new_output"](report_path)
        report, status = audit(args.closure_dir.expanduser().absolute())
        with tempfile.TemporaryDirectory(dir=parent) as directory:
            temporary = Path(directory) / "report.json"
            STAGE["write_report"](temporary, report)
            STAGE["publish_exclusive"](temporary, report_path)
    except (KeyError, ValueError, OSError, subprocess.SubprocessError) as error:
        parser.exit(2, f"{parser.prog}: {error}\n")
    for name, volume in report["volumes"].items():
        print(name, volume["checks"])
    return status


if __name__ == "__main__":
    raise SystemExit(main())
