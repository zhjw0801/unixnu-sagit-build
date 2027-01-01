#!/usr/bin/env python3
"""Verify the 20H392 OwnerData APFS seed on disposable macOS disk images."""

from contextlib import contextmanager
import errno
import hashlib
import json
import os
from pathlib import Path
import plistlib
import shutil
import stat
import subprocess
import sys
import tempfile


SOURCE = Path("/Volumes/BACKUP_A/sagit-20h392/offline-closure-20H392/owner-data-20H392-32.cdr")
REPORT = Path(__file__).resolve().parents[1] / "reports/m7c-20h392-owner-data-host.json"
EXPECTED_SHA256 = "53a0eea6d51b4e214f98884002a7fbec1c07e2c6a1267b324fafd8c59b2856b4"
EXPECTED_SIZE = 32 * 1024**2
EXPECTED_UUID = "F2E4D24D-E80C-4629-9BDA-A8FED1557B59"
HDIUTIL = "/usr/bin/hdiutil"
DISKUTIL = "/usr/sbin/diskutil"
RUNTIME_DIRS = ("mobile/Library/Preferences", "mobile/tmp", "tmp", "run")
ATOMIC_NAME = ".m7c-owner-data-host-atomic"
EACCES_DIR = "run/.m7c-owner-data-host-eacces"
FILLER = "tmp/.m7c-owner-data-host-filler"
RECOVERY = "tmp/.m7c-owner-data-host-recovery"
ATOMIC_PATHS = tuple(f"{directory}/{ATOMIC_NAME}" for directory in RUNTIME_DIRS)
MARKERS = (
    *ATOMIC_PATHS, *(f"{path}.staging" for path in ATOMIC_PATHS),
    EACCES_DIR, FILLER, RECOVERY, f"{RECOVERY}.staging",
)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


class CommandFailure(RuntimeError):
    def __init__(self, args, result):
        self.command = f"{Path(args[0]).name} {args[1]}"
        self.exit_code = result.returncode
        self.stderr = result.stderr.decode("utf-8", errors="replace").rstrip()
        self.stdout = result.stdout.decode("utf-8", errors="replace").rstrip()
        details = self.stderr or self.stdout
        super().__init__(f"{self.command} exited {self.exit_code}\n{details}".rstrip())


def command(*args):
    result = subprocess.run(args, capture_output=True, check=False)
    if result.returncode:
        raise CommandFailure(args, result)
    return result.stdout


def image_identity(path):
    return {"bytes": path.stat().st_size, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def verify_identity(identity):
    require(identity["bytes"] == EXPECTED_SIZE, f"Unexpected size: {identity['bytes']}")
    require(identity["sha256"] == EXPECTED_SHA256, f"Unexpected SHA-256: {identity['sha256']}")


def copy_seed(image):
    shutil.copyfile(SOURCE, image)
    verify_identity(image_identity(image))


def attached_images():
    return plistlib.loads(command(HDIUTIL, "info", "-plist"))["images"]


def image_path(entry):
    path = entry.get("image-path", "")
    return f"/private{path}" if path.startswith("/tmp/") else path


@contextmanager
def mounted(image, mountpoint):
    mountpoint.mkdir(exist_ok=True)
    require(not os.path.ismount(mountpoint), "Disposable mountpoint is already mounted")
    device = None
    try:
        attached = plistlib.loads(command(
            HDIUTIL, "attach", "-nobrowse", "-readwrite", "-owners", "off",
            "-mountpoint", str(mountpoint), "-plist", str(image),
        ))
        device = attached["system-entities"][0]["dev-entry"]
        require(os.path.ismount(mountpoint), "hdiutil did not mount the requested mountpoint")
        yield mountpoint
    finally:
        if device is None:
            # A failed attach may have registered an image before emitting a plist.
            for entry in attached_images():
                if image_path(entry) == str(image):
                    device = entry["system-entities"][0]["dev-entry"]
                    break
        if device is not None:
            try:
                command(HDIUTIL, "detach", device)
            except CommandFailure:
                command(HDIUTIL, "detach", "-force", device)
        require(not os.path.ismount(mountpoint), "Disposable mountpoint remains mounted")


def free_bytes(path):
    stats = os.statvfs(path)
    return stats.f_bavail * stats.f_frsize


def volume_details(mountpoint):
    info = plistlib.loads(command(DISKUTIL, "info", "-plist", str(mountpoint)))
    uuid = info.get("VolumeUUID")
    require(uuid == EXPECTED_UUID, f"Unexpected volume UUID: {uuid}")
    require(info.get("FilesystemType") == "apfs", "Mounted filesystem is not APFS")
    return {"uuid": uuid, "filesystem": "apfs", "free_bytes": free_bytes(mountpoint)}


def runtime_dir(mountpoint, relative, *, create=False):
    path = mountpoint
    for part in relative.split("/"):
        path /= part
        if create:
            path.mkdir(exist_ok=True)
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            if create:
                raise
            return False
        require(stat.S_ISDIR(mode), f"Expected a real directory at {path.relative_to(mountpoint)}")
    return True


def payload(relative):
    return f"20H392 OwnerData host verification: {relative}\n".encode("ascii")


def verify_payload(mountpoint, relative):
    path = mountpoint / relative
    require(stat.S_ISREG(path.lstat().st_mode), f"Expected regular file at {relative}")
    require(path.read_bytes() == payload(relative), f"Unexpected content at {relative}")


def atomic_write(mountpoint, relative):
    target = mountpoint / relative
    staging = target.with_name(f"{target.name}.staging")
    require(not os.path.lexists(target), f"Test marker already exists: {relative}")
    with staging.open("xb") as stream:
        stream.write(payload(relative))
        stream.flush()
        os.fsync(stream.fileno())
        os.replace(staging, target)
    verify_payload(mountpoint, relative)


def check_eacces(mountpoint):
    directory = mountpoint / EACCES_DIR
    directory.mkdir()
    probe = directory / "probe"
    try:
        directory.chmod(0o555)
        try:
            with probe.open("xb"):
                pass
        except PermissionError as error:
            require(error.errno == errno.EACCES, f"Expected EACCES, observed errno {error.errno}")
            return {"status": "pass", "errno": error.errno}
        require(os.geteuid() == 0, "Write unexpectedly succeeded in a mode 0555 directory")
        return {"status": "skipped_root", "errno": None, "write_succeeded": True}
    finally:
        directory.chmod(0o755)
        probe.unlink(missing_ok=True)
        directory.rmdir()


def check_enospc(mountpoint, result):
    filler = mountpoint / FILLER
    result["free_bytes_before"] = free_bytes(mountpoint)
    written = 0
    stream = filler.open("xb", buffering=0)
    try:
        with stream:
            for chunk_size in (1024**2, 64 * 1024, 4096):
                chunk = b"\xa5" * chunk_size
                while True:
                    try:
                        count = stream.write(chunk)
                    except OSError as error:
                        if error.errno != errno.ENOSPC:
                            raise
                        break
                    require(count > 0, "Filler write made no progress")
                    written += count
                    require(written <= EXPECTED_SIZE, "Filler exceeded the image size")
            result.update(errno=errno.ENOSPC, bytes_written_before_enospc=written)
    finally:
        filler.unlink()
    atomic_write(mountpoint, RECOVERY)
    for relative in ATOMIC_PATHS:
        verify_payload(mountpoint, relative)
    result.update(recovery_write_and_readback=True, existing_atomic_readbacks=len(ATOMIC_PATHS))


def verify_fresh_markers(mountpoint):
    for relative in MARKERS:
        parent, _ = relative.rsplit("/", 1)
        if runtime_dir(mountpoint, parent):
            require(not os.path.lexists(mountpoint / relative), f"Fresh image contains {relative}")


def record_failure(result, error, work=None):
    message = str(error)
    if work is not None:
        message = message.replace(str(work), "<temporary-directory>")
        message = message.replace(f"/tmp/{work.name}", "<temporary-directory>")
    result.update(status="failed", error=message)
    if isinstance(error, CommandFailure):
        result.update(command=error.command, exit_code=error.exit_code)
    print(error, file=sys.stderr)


def main():
    tests = {
        name: {"status": "not_run"}
        for name in (
            "source_before", "initial_attach", "volume", "atomic_writes", "remount_attach",
            "remount_persistence", "eacces", "enospc", "fresh_attach", "fresh_reset",
            "mount_cleanup", "temporary_directory_cleanup", "source_after",
        )
    }
    work = None
    stage = "source_before"
    try:
        tests[stage].update(image_identity(SOURCE))
        verify_identity(tests[stage])
        tests[stage]["status"] = "pass"
        stage = "initial_attach"
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="m7c-20h392-owner-data-") as temp:
            work = Path(temp).resolve()
            image, fresh, mountpoint = (work / name for name in ("modified.cdr", "fresh.cdr", "mnt"))
            try:
                copy_seed(image)
                with mounted(image, mountpoint):
                    tests[stage]["status"] = "pass"
                    stage = "volume"
                    tests[stage].update(status="pass", **volume_details(mountpoint))
                    stage = "atomic_writes"
                    tests[stage]["verified_paths"] = []
                    for directory, relative in zip(RUNTIME_DIRS, ATOMIC_PATHS):
                        runtime_dir(mountpoint, directory, create=True)
                        atomic_write(mountpoint, relative)
                        tests[stage]["verified_paths"].append(relative)
                    tests[stage]["status"] = "pass"

                stage = "remount_attach"
                with mounted(image, mountpoint):
                    tests[stage]["status"] = "pass"
                    stage = "remount_persistence"
                    tests[stage]["verified_paths"] = []
                    volume_details(mountpoint)
                    for directory, relative in zip(RUNTIME_DIRS, ATOMIC_PATHS):
                        require(runtime_dir(mountpoint, directory), f"Missing directory: {directory}")
                        verify_payload(mountpoint, relative)
                        tests[stage]["verified_paths"].append(relative)
                    tests[stage]["status"] = "pass"

                    stage = "eacces"
                    tests[stage].update(check_eacces(mountpoint))
                    stage = "enospc"
                    check_enospc(mountpoint, tests[stage])
                    tests[stage]["status"] = "pass"

                stage = "fresh_attach"
                copy_seed(fresh)
                with mounted(fresh, mountpoint):
                    tests[stage]["status"] = "pass"
                    stage = "fresh_reset"
                    volume_details(mountpoint)
                    verify_fresh_markers(mountpoint)
                    tests[stage].update(status="pass", absent_paths=list(MARKERS))
            finally:
                try:
                    remaining = [
                        entry for entry in attached_images()
                        if image_path(entry) in (str(image), str(fresh))
                    ]
                    tests["mount_cleanup"]["remaining_images"] = len(remaining)
                    require(not remaining and not os.path.ismount(mountpoint),
                            "A disposable disk image or mountpoint remains attached")
                    tests["mount_cleanup"]["status"] = "pass"
                except Exception as error:
                    record_failure(tests["mount_cleanup"], error, work)
    except Exception as error:
        record_failure(tests[stage], error, work)
    finally:
        if work is not None:
            try:
                require(not work.exists(), "Temporary directory remains after cleanup")
                tests["temporary_directory_cleanup"]["status"] = "pass"
            except Exception as error:
                record_failure(tests["temporary_directory_cleanup"], error, work)
        try:
            tests["source_after"].update(image_identity(SOURCE))
            verify_identity(tests["source_after"])
            tests["source_after"]["status"] = "pass"
        except Exception as error:
            record_failure(tests["source_after"], error)

    passed = all(test["status"] in ("pass", "skipped_root") for test in tests.values())
    source_unchanged = tests["source_before"]["status"] == tests["source_after"]["status"] == "pass"
    report = {
        "status": "pass" if passed else "failed",
        "host_only": True,
        "source": str(SOURCE),
        "source_unchanged": source_unchanged,
        "guest_boot_verified": False,
        "hardware_persistence_verified": False,
        "device_booted": False,
        "tests": tests,
    }
    encoded = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    REPORT.write_text(encoded, encoding="utf-8")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
