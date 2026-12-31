#!/usr/bin/env python3
"""Audit the mounted 20H392 OS and System Cryptex userspace closure."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import plistlib
import re
import struct
import subprocess
import tempfile


TARGETS = {
    "launchd": "sbin/launchd",
    "dyld": "usr/lib/dyld",
    "launchd_cache_loader": "usr/libexec/launchd_cache_loader",
    "runningboardd": "usr/libexec/runningboardd",
    "backboardd": "usr/libexec/backboardd",
    "SpringBoard": "System/Library/CoreServices/SpringBoard.app/SpringBoard",
}


PINS = {
    "launchd": "12370e5ee35bf28ae479b6c4b4455f4f4693ab803e37c5eb3032537c18cac61c",
    "dyld": "5806834564fe6462ae981d0915d612b1eb2f6f168822b5d278bee56254933757",
    "launchd_cache_loader": "e1f0b581b73222465a36778af0c3260d7f52ab0e24c374b9111c599830b1e00f",
    "runningboardd": "f10b5614d269c8a8d2b2fe50604998ee57a6f9a428aab543d0973af23f1f3a9f",
    "backboardd": "7aa6f8bf5ea2c3634fb8c8916a4e9c3c84508de78eccf57ca65c1ae4f676267c",
    "SpringBoard": "ea835980610a95591fb349bca077840fab7bdd663efaa11ef054d91bc2125475",
}


class ClosureError(Exception):
    """Raised when a mounted userspace closure is incomplete or inconsistent."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def require(ok, message):
    if not ok:
        raise ClosureError(message)


def signed_file(path, hashes, module, *, detached=None):
    options = ["--detached", str(detached)] if detached else []
    result = subprocess.run(["codesign", "-d", "--verbose=4", *options, path],
                            capture_output=True, text=True, check=True)
    match = re.search(r"^CDHash=([0-9a-f]{40})$", result.stderr, re.M)
    require(match and bytes.fromhex(match[1]) in hashes[module], f"{path}: untrusted CodeDirectory")
    verify = subprocess.run(["codesign", "--verify", *options, path],
                            capture_output=True, text=True)
    return {"cdhash": match[1], "trust_module": module, "codesign_exit": verify.returncode,
            "codesign_detail": verify.stderr.strip().replace(str(path), path.name)}


def trust_modules(path):
    raw = path.read_bytes()
    # Only the original 20H392 bundles reconstructed from the signed restore inputs.
    require(hashlib.sha256(raw).hexdigest() in {
        "2313ee1a8714c1e6b25cef9214a251ede67fa6eb4db1c33455294403b4126537",
        "2e6540a14aaffc9e13f2103a57a1b078e1711da11629116e42f8183e0504021d",
    }, "unexpected 20H392 trust bundle")
    count, = struct.unpack_from("<I", raw)
    starts = struct.unpack_from(f"<{count}I", raw, 4)
    return [{raw[i:i + 20] for i in range(start + 24, end, 24)}
            for start, end in zip(starts, (*starts[1:], len(raw)))]


def cstring(data, offset, end):
    require(0 <= offset < end <= len(data), "invalid string extent")
    return data[offset:data.index(b"\0", offset, end)].decode("utf-8")


def load_commands(path, offset=0, *, kind=2, limit=None):
    """Read LC_LOAD_* commands, including weak, reexport and upward dependencies."""
    with path.open("rb") as stream:
        stream.seek(offset)
        magic, cpu, _, filetype, count, length, _, _ = struct.unpack("<8I", stream.read(32))
        require((magic, cpu, filetype) == (0xfeedfacf, 0x100000c, kind), f"{path}: wrong Mach-O")
        require(length <= 2**20 and (limit is None or 32 + length <= limit), "load commands out of range")
        data = stream.read(length)
    require(len(data) == length, "short load commands")
    deps = []
    dylinker = None
    identity = None
    pos = 0
    for _ in range(count):
        cmd, size = struct.unpack_from("<II", data, pos)
        require(size >= 8 and size % 8 == 0 and pos + size <= length, "bad Mach-O command")
        cmd &= 0x7fffffff
        if cmd in (0xc, 0xd, 0xe, 0x18, 0x1f, 0x20, 0x23):
            index, = struct.unpack_from("<I", data, pos + 8)
            require(index >= (12 if cmd == 0xe else 24), "invalid install-name offset")
            name = cstring(data, pos + index, pos + size)
            if cmd == 0xd:
                identity = name
            elif cmd == 0xe:
                dylinker = name
            else:
                deps.append((name, cmd == 0x18))
        pos += size
    require(pos == length, "incomplete Mach-O load command list")
    return identity, dylinker, deps


class SystemCache:
    """20H392 dyld_v1 arm64 header and its UUID-bound split mappings."""

    def __init__(self, root, hashes):
        main = root / "dyld_shared_cache_arm64"
        data = main.read_bytes()
        require(hashlib.sha256(data).hexdigest() ==
                "64d392d818ad12cc34bd9a79ba935c1831b0f29a11cda6a0c1a1c379220bb2c1",
                "unexpected 20H392 dyld cache index")
        subs, count = struct.unpack_from("<II", data, 0x188)
        expected = {main.name: (data[88:104], 0), main.name + ".symbols": (data[0x190:0x1a0], None)}
        for i in range(count):
            uuid, delta, suffix = struct.unpack_from("<16sQ32s", data, subs + 56 * i)
            name = main.name + suffix.split(b"\0")[0].decode("ascii")
            require(name not in expected and "/" not in name, "invalid subcache suffix")
            expected[name] = uuid, delta
        require({p.name for p in root.glob(main.name + "*")} == set(expected), "split cache file set mismatch")
        self.inventory = []
        self.mappings = []
        base, = struct.unpack_from("<Q", data, 512)
        for name, (uuid, delta) in sorted(expected.items()):
            path = root / name
            require(path.is_file() and not path.is_symlink(), f"{name}: expected regular file")
            with path.open("rb") as stream:
                header = stream.read(4096)
            require(header[:16] == b"dyld_v1   arm64\0" and header[88:104] == uuid, f"{name}: UUID or arch")
            size = path.stat().st_size
            record = signed_file(path, hashes, 1)
            require(record["codesign_exit"] == 0, f"{name}: signature verification failed")
            self.inventory.append(dict(path=str(path), bytes=size, sha256=sha256_file(path),
                                       uuid=uuid.hex(), **record))
            if delta is None:
                continue  # The symbols file is not a runtime mapping.
            start, nmaps = struct.unpack_from("<II", header, 16)
            for j in range(nmaps):
                va, span, fileoff = struct.unpack_from("<QQQ", header, start + 32 * j)
                require(j or va == base + delta, f"{name}: wrong subcache VM offset")
                require(span > 0 and fileoff + span <= size, f"{name}: truncated mapping")
                self.mappings.append((va, va + span, path, fileoff))
        self.mappings.sort()
        require(all(x[1] <= y[0] for x, y in zip(self.mappings, self.mappings[1:])),
                "overlapping cache mappings")
        self.images = {}
        first, total = struct.unpack_from("<II", data, 0x1c0)
        for index in range(total):
            va, _, _, offset, _ = struct.unpack_from("<QQQII", data, first + 32 * index)
            install_name = cstring(data, offset, len(data))
            require(install_name not in self.images, "duplicate image name")
            self.images[install_name] = va
        self.commands = {}

    def dependencies(self, name):
        if name not in self.commands:
            address = self.images[name]
            locations = [(path, off + address - start, end - address)
                         for start, end, path, off in self.mappings if start <= address < end]
            require(len(locations) == 1, f"{name}: unmapped cache image")
            path, offset, size = locations[0]
            identity, _, deps = load_commands(path, offset, kind=6, limit=size)
            require(identity == name, f"{name}: LC_ID_DYLIB is {identity}")
            self.commands[name] = deps
        return self.commands[name]

    def closure(self, deps):
        pending = list(deps)
        visited = set()
        missing_weak = set()
        while pending:
            name, weak = pending.pop()
            if name in visited:
                continue
            if name not in self.images:
                require(weak, f"missing required image {name}")
                missing_weak.add(name)
                continue
            visited.add(name)
            pending.extend(self.dependencies(name))
        return {"cache_images": len(visited), "missing_required": [], "missing_weak": sorted(missing_weak)}


def launch_jobs(root, hashes):
    cache = root / "System/Library/xpc/launchd.plist"
    detached = cache.with_suffix(".plist.sig")
    signature = signed_file(cache, hashes, 0, detached=detached)
    require(signature["codesign_exit"] == 0, "invalid launchd cache signature")
    jobs = plistlib.loads(cache.read_bytes())["LaunchDaemons"]
    selected = {}
    for program in ("backboardd", "runningboardd", "SpringBoard"):
        name = f"/System/Library/LaunchDaemons/com.apple.{program}.plist"
        job = jobs[name]
        require(job == plistlib.loads((root / name[1:]).read_bytes()), f"{program}: launch job mismatch")
        executable = job.get("Program") or job["ProgramArguments"][0]
        require(executable == "/" + TARGETS[program], f"{program}: program mismatch")
        selected[program] = {"label": job["Label"], "path": executable,
                             "mach_services": len(job.get("MachServices", {}))}
    return dict(job_count=len(jobs), jobs=selected, sha256=sha256_file(cache),
                signature_sha256=sha256_file(detached), **signature)


def audit(os_root: Path, system_cryptex_root: Path, trustcache: Path) -> dict:
    for root in (os_root, system_cryptex_root):
        version = plistlib.loads((root / "System/Library/CoreServices/SystemVersion.plist").read_bytes())
        require(version["ProductBuildVersion"] == "20H392" and version["ProductVersion"] == "16.7.16",
                f"{root}: wrong OS version")
    hashes = trust_modules(trustcache)
    os_link = os_root / "System/Cryptexes/OS"
    preboot = "../../private/preboot/Cryptexes/OS"
    require(os_link.is_symlink() and str(os_link.readlink()) == preboot,
            "unexpected 20H392 System Cryptex link")
    legacy_probe = "System/Library/ExtensionKit/Extensions/WebContentExtension.appex/Info.plist"
    dyld_root = system_cryptex_root / "System/Library/Caches/com.apple.dyld"
    cache = SystemCache(dyld_root, hashes)
    binaries = {}
    for name, relative in TARGETS.items():
        path = os_root / relative
        require(sha256_file(path) == PINS[name], f"{name}: not the expected 20H392 executable")
        _, loader, deps = load_commands(path, kind=7 if name == "dyld" else 2)
        if name != "dyld":
            require(loader == "/usr/lib/dyld", f"{name}: unexpected interpreter {loader}")
        record = signed_file(path, hashes, 0)
        binaries[name] = dict(path=str(path), bytes=path.stat().st_size, sha256=PINS[name],
                              arch="arm64", interpreter=loader, dependencies=[n for n, _ in deps],
                              closure=cache.closure(deps), **record)
    jobs = launch_jobs(os_root, hashes)
    failed = [key for key, binary in binaries.items() if binary["codesign_exit"]]
    return {
        "report": "20H392 native userspace, static load commands and original trust-cache membership",
        "build": "20H392", "ios": "16.7.16", "os_root": str(os_root),
        "system_cryptex_root": str(system_cryptex_root), "binaries": binaries,
        "launchd_cache": jobs, "trust_cache_sha256": sha256_file(trustcache),
        "cryptex_view": {
            "os_link_target": preboot,
            "systemos_probe": "System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64",
            "zzyb_extension_probe_in_systemos": (system_cryptex_root / legacy_probe).is_file(),
            "runtime_mount_verified": False,
        },
        "dyld_shared_cache": {
            "root": str(dyld_root), "image_count": len(cache.images), "file_count": len(cache.inventory),
            "total_bytes": sum(item["bytes"] for item in cache.inventory), "files": cache.inventory,
            "implementation_location": "Cryptex1,SystemOS",
        },
        "dependency_closure": {
            "scope": "arm64 LC_LOAD_DYLINKER and recursive load, weak, reexport, upward and lazy dylib commands",
            "unique_cached_images_visited": len(cache.commands), "missing_required": [],
            "host_codesign_failures": failed,
        },
        "status": {
            "host_closure_verified": not failed,
            "static_dependencies_resolved": True,
            "launchd_inputs_verified": not set(failed).intersection({"launchd", "dyld", "launchd_cache_loader"}),
            "native_rootfs_staged": False,
            "native_launchd_pid1_verified": False,
            "springboard_runtime_verified": False,
            "real_device_written": False,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--os-root", required=True, type=Path)
    parser.add_argument("--system-cryptex-root", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--trust-cache", type=Path, help="defaults to ValidTrustCaches.bin beside report")
    args = parser.parse_args()
    try:
        trustcache = args.trust_cache or args.report.parent / "ValidTrustCaches.bin"
        report = audit(args.os_root, args.system_cryptex_root, trustcache)
        args.report.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=args.report.parent) as tmp:
            staged = Path(tmp) / "report.json"
            staged.write_text(json.dumps(report, indent=2) + "\n")
            staged.replace(args.report)
    except (OSError, ValueError, KeyError, struct.error, subprocess.CalledProcessError, ClosureError) as exc:
        parser.exit(2, f"{parser.prog}: {exc}\n")
    print(json.dumps({
        "status": report["status"],
        "dependencies": report["dependency_closure"],
        "dyld_file_count": report["dyld_shared_cache"]["file_count"],
        "dyld_total_bytes": report["dyld_shared_cache"]["total_bytes"],
        "launchd_sha256": report["binaries"]["launchd"]["sha256"],
        "backboardd_sha256": report["binaries"]["backboardd"]["sha256"],
        "springboard_sha256": report["binaries"]["SpringBoard"]["sha256"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
