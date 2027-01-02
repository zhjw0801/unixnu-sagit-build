#!/usr/bin/env python3
"""Build a 20H392 OwnerData APFS seed from a verified OS mount."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import shutil
import stat
import subprocess
import tempfile


LAUNCHD_SHA256 = "12370e5ee35bf28ae479b6c4b4455f4f4693ab803e37c5eb3032537c18cac61c"


class SeedError(Exception):
    """Raised when the source OS is not the pinned 20H392 image."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def prepare(source_os: Path, output: Path) -> dict:
    image = output / "owner-data-20H392-32.cdr"
    if image.exists():
        raise SeedError(f"refuse to overwrite {image}")
    launchd = source_os / "sbin/launchd"
    if sha256_file(launchd) != LAUNCHD_SHA256:
        raise SeedError("source OS launchd SHA-256 is not the pinned 20H392 value")
    source = source_os / "private/var"
    if not source.is_dir():
        raise SeedError(f"missing source private/var: {source}")
    output.mkdir(parents=True, exist_ok=True)
    subprocess.run([
        "hdiutil", "create", "-size", "32m", "-layout", "NONE", "-fs", "APFS",
        "-volname", "OwnerData", "-type", "UDTO", str(image),
    ], check=True)
    temporary_mount = tempfile.TemporaryDirectory(prefix="mi6-owner-data-")
    target = Path(temporary_mount.name)
    attached = plistlib.loads(subprocess.check_output([
        "hdiutil", "attach", "-nobrowse", "-owners", "off", "-mountpoint", str(target), "-plist", str(image),
    ]))
    device = attached["system-entities"][0]["dev-entry"]
    files = 0
    bytes_copied = 0
    try:
        for current, dirs, names in os.walk(source, followlinks=False):
            dirs[:] = [name for name in dirs if name != "staged_system_apps"]
            destination = target / Path(current).relative_to(source)
            destination.mkdir(exist_ok=True)
            os.chmod(destination, stat.S_IMODE(Path(current).stat().st_mode))
            for name in list(dirs) + names:
                src = Path(current) / name
                dst = destination / name
                if src.is_symlink():
                    os.symlink(os.readlink(src), dst)
                    if name in dirs:
                        dirs.remove(name)
                elif src.is_file():
                    shutil.copy2(src, dst)
                    files += 1
                    bytes_copied += src.stat().st_size
        for name in ("keybags", "mobile/tmp", "tmp", "run"):
            (target / name).mkdir(parents=True, exist_ok=True)
        os.chmod(target / "tmp", 0o1777)
        migration = target / "mobile/Library/Preferences/com.apple.migration.plist"
        preferences = plistlib.loads(migration.read_bytes()) if migration.is_file() else {}
    finally:
        subprocess.run(["hdiutil", "detach", device], check=True)
        temporary_mount.cleanup()
    data = image.read_bytes()
    if len(data) != 32 * 1024**2 or data[32:36] != b"NXSB":
        raise SeedError("host formatting did not produce a 32 MiB APFS container")
    report = {
        "build": "20H392",
        "source_os": str(source_os),
        "launchd_sha256": LAUNCHD_SHA256,
        "image": str(image),
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "source_regular_files": files,
        "source_regular_bytes": bytes_copied,
        "guest_mutable": True,
        "last_system_version": preferences.get("LastSystemVersion"),
        "native_launchd_pid1_verified": False,
        "real_device_written": False,
    }
    (output / "owner-data-20H392-32.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-os", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        report = prepare(args.source_os, args.output)
    except (OSError, subprocess.CalledProcessError, SeedError) as exc:
        parser.exit(2, f"{parser.prog}: {exc}\n")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
