#!/usr/bin/env python3
"""Audit 20H392 userspace and optionally all jobs in the signed launchd cache.

Exit zero indicates a complete report. Inspect launch_services.status for
the combined service result when --app-cryptex-root is supplied.
"""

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


def signed_file(path, hashes, module, *, detached=None, architecture=None):
    options = ["--detached", str(detached)] if detached else []
    selection = ["--arch", architecture] if architecture else []
    result = subprocess.run(["codesign", "-d", "--verbose=4", *selection, *options, path],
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

    def closure(self, deps, *, collect_missing=False):
        pending = list(deps)
        visited = set()
        missing_weak = set()
        missing_required = set()
        while pending:
            name, weak = pending.pop()
            if name in visited:
                continue
            if name not in self.images:
                require(weak or collect_missing, f"missing required image {name}")
                if weak:
                    missing_weak.add(name)
                else:
                    missing_required.add(name)
                continue
            visited.add(name)
            pending.extend(self.dependencies(name))
        return {"cache_images": len(visited), "missing_required": sorted(missing_required),
                "missing_weak": sorted(missing_weak - missing_required)}


def launch_jobs(root, hashes, *, include_jobs=False):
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
    result = dict(job_count=len(jobs), jobs=selected, sha256=sha256_file(cache),
                  signature_sha256=sha256_file(detached), **signature)
    return (result, jobs) if include_jobs else result


def check_cryptex_links(root, names):
    links = {}
    for name in names:
        target = f"../../private/preboot/Cryptexes/{name}"
        link = root / "System/Cryptexes" / name
        require(link.is_symlink() and str(link.readlink()) == target,
                f"unexpected 20H392 {name} Cryptex link")
        links[name] = {"path": f"/System/Cryptexes/{name}", "relative_target": target}
    return links


def mount_path(value, mounts):
    require(isinstance(value, str) and value.startswith("/") and not value.startswith("//") and
            "\0" not in value, f"{value!r}: path is not absolute")
    parts = value[1:].split("/")
    require(parts and all(part and part not in (".", "..") for part in parts),
            f"{value}: unsafe path component")
    if value in ("/System/Cryptexes/App", "/System/Cryptexes/OS"):
        raise ClosureError(f"{value}: Cryptex mount root is not a file")
    if value.startswith("/System/Cryptexes/App/"):
        module, volume, relative = 2, "App", value[len("/System/Cryptexes/App/"):]
    elif value.startswith("/System/Cryptexes/OS/"):
        module, volume, relative = 1, "System", value[len("/System/Cryptexes/OS/"):]
    else:
        module, volume, relative = 0, "OS", value[1:]
    require(module in mounts, f"{value}: {volume} Cryptex mount is unavailable")
    root = mounts[module]
    resolved = (root / relative).resolve(strict=False)
    require(resolved != root and root in resolved.parents,
            f"{value}: resolves outside the {volume} mount")
    return resolved, module, volume


def top_level_differences(cached, original):
    return sorted(name for name in set(cached) | set(original)
                  if name not in cached or name not in original or cached[name] != original[name])


def record_failure(record, failures, category, key, exc):
    detail = str(exc) or exc.__class__.__name__
    record["errors"].append({"check": category, "detail": detail})
    failures[category].append({"key": key, "detail": detail})


def selected_program(job):
    if "Program" in job:
        return job["Program"], "Program"
    arguments = job.get("ProgramArguments")
    require(isinstance(arguments, list) and arguments,
            "job has neither Program nor a non-empty ProgramArguments")
    return arguments[0], "ProgramArguments[0]"


def arm64_slice(path):
    """Find the ordinary arm64 executable in a thin or universal AppOS file."""
    file_size = path.stat().st_size
    offset, size = 0, file_size
    with path.open("rb") as stream:
        magic, count = struct.unpack(">II", stream.read(8))
        if magic == 0xcafebabe:
            require(0 < count <= 32, "invalid universal architecture count")
            slices = []
            for _ in range(count):
                cpu, subtype, start, length, align = struct.unpack(">5I", stream.read(20))
                require(8 + count * 20 <= start and length >= 32 and start + length <= file_size
                        and align < 32 and not start % (1 << align), "invalid universal slice")
                if cpu == 0x100000c and subtype == 0:
                    slices.append((start, length))
            require(len(slices) == 1, "expected one ordinary arm64 slice")
            offset, size = slices[0]
            stream.seek(offset)
        else:
            stream.seek(0)
        require(struct.unpack("<4I", stream.read(16)) == (0xfeedfacf, 0x100000c, 0, 2),
                "not an arm64 executable")
    return offset, size


def audit_program(path, mounts, hashes, cache, failures):
    record = {
        "path": path, "volume": None, "trust_module": None, "resolved_path": None,
        "exists": False, "bytes": None, "sha256": None, "cdhash": None,
        "codesign_exit": None, "codesign_detail": None, "arch": None,
        "interpreter": None, "dependencies": [], "dependency_closure": None,
        "referenced_by": [], "errors": [],
    }
    try:
        resolved, module, volume = mount_path(path, mounts)
    except (OSError, ClosureError, RuntimeError) as exc:
        record_failure(record, failures, "unsafe_paths", path, exc)
        return record
    record.update(volume=volume, trust_module=module, resolved_path=str(resolved))
    try:
        exists = resolved.is_file()
    except OSError as exc:
        record_failure(record, failures, "missing_programs", path, exc)
        return record
    if not exists:
        record_failure(record, failures, "missing_programs", path,
                       ClosureError(f"{path}: program does not exist"))
        return record
    record["exists"] = True
    try:
        record["bytes"] = resolved.stat().st_size
        record["sha256"] = sha256_file(resolved)
    except OSError as exc:
        record_failure(record, failures, "hash_failures", path, exc)
    try:
        record.update(signed_file(resolved, hashes, module, architecture="arm64"))
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or str(exc)).strip()
        record.update(codesign_exit=exc.returncode,
                      codesign_detail=detail.replace(str(resolved), resolved.name))
    except (OSError, ClosureError) as exc:
        record["codesign_detail"] = str(exc)
        record_failure(record, failures, "codesign_failures", path, exc)
    if record["codesign_exit"] not in (None, 0):
        record_failure(record, failures, "codesign_failures", path,
                       ClosureError(record["codesign_detail"] or
                                    f"codesign verification exited {record['codesign_exit']}"))
    try:
        offset, size = arm64_slice(resolved)
        _, loader, dependencies = load_commands(resolved, offset, kind=2, limit=size)
        record.update(arch="arm64", slice_offset=offset, slice_bytes=size, interpreter=loader,
                      dependencies=[name for name, _ in dependencies])
        if loader != "/usr/lib/dyld":
            record_failure(record, failures, "interpreter_failures", path,
                           ClosureError(f"{path}: unexpected interpreter {loader}"))
        try:
            closure = cache.closure(dependencies, collect_missing=True)
            record["dependency_closure"] = closure
            require(not closure["missing_required"],
                    f"missing required images: {', '.join(closure['missing_required'])}")
        except (ValueError, ClosureError, OSError, KeyError, struct.error) as exc:
            record_failure(record, failures, "dependency_failures", path, exc)
    except (OSError, ValueError, ClosureError, struct.error) as exc:
        record_failure(record, failures, "macho_failures", path, exc)
    return record


def audit_launch_services(jobs, mounts, hashes, cache, links):
    categories = ("invalid_jobs", "unsafe_paths", "original_plist_failures",
                  "missing_programs", "hash_failures", "codesign_failures",
                  "macho_failures", "interpreter_failures", "dependency_failures")
    failures = {category: [] for category in categories}
    jobs_report = {}
    programs_report = {}
    differing_plists = 0
    for plist_path, job in sorted(jobs.items()):
        key = str(plist_path)
        record = {"label": None, "program": None, "program_source": None,
                  "plist_volume": None, "plist_trust_module": None,
                  "plist_sha256": None, "plist_top_level_differences": [],
                  "errors": []}
        jobs_report[key] = record
        if not isinstance(job, dict):
            record_failure(record, failures, "invalid_jobs", key,
                           ClosureError("LaunchDaemons value is not a dictionary"))
            continue
        record["label"] = job.get("Label")
        if not isinstance(record["label"], str) or not record["label"]:
            record_failure(record, failures, "invalid_jobs", key, ClosureError("missing job label"))
        record["disabled"] = job.get("Disabled")
        record["run_at_load"] = job.get("RunAtLoad")
        record["limit_load_to_variant"] = job.get("_LimitLoadToVariant")
        try:
            original_path, module, volume = mount_path(plist_path, mounts)
            record.update(plist_volume=volume, plist_trust_module=module)
            require(original_path.is_file(), f"{plist_path}: original plist does not exist")
            raw = original_path.read_bytes()
            original = plistlib.loads(raw)
            require(isinstance(original, dict), f"{plist_path}: original plist is not a dictionary")
            record["plist_sha256"] = hashlib.sha256(raw).hexdigest()
            differences = top_level_differences(job, original)
            record["plist_top_level_differences"] = differences
            differing_plists += bool(differences)
        except (OSError, ValueError, ClosureError, RuntimeError) as exc:
            record_failure(record, failures, "original_plist_failures", key, exc)
        try:
            program, source = selected_program(job)
            require(isinstance(program, str), f"{key}: selected program is not a string")
        except (ClosureError, TypeError) as exc:
            record_failure(record, failures, "invalid_jobs", key, exc)
            continue
        record.update(program=program, program_source=source)
        if program not in programs_report:
            programs_report[program] = audit_program(
                program, mounts, hashes, cache, failures)
        programs_report[program]["referenced_by"].append(key)
    for program in programs_report.values():
        program["referenced_by_count"] = len(program["referenced_by"])
        program["passed"] = not program["errors"]
    for job in jobs_report.values():
        program = programs_report.get(job["program"])
        job["passed"] = (not job["errors"] and not job["plist_top_level_differences"]
                         and program is not None and program["passed"])
    failure_counts = {category: len(items) for category, items in failures.items()}
    return {
        "roots": {"OS": str(mounts[0]), "System": str(mounts[1]), "App": str(mounts[2])},
        "trust_module_count": len(hashes), "cryptex_links": links,
        "job_count": len(jobs_report), "unique_program_count": len(programs_report),
        "plists_with_top_level_differences": differing_plists,
        "jobs": jobs_report, "programs": programs_report,
        "failure_counts": failure_counts, "failures": failures,
        "combined_cached_images_visited": len(cache.commands),
        "passed_job_count": sum(item["passed"] for item in jobs_report.values()),
        "passed_program_count": sum(item["passed"] for item in programs_report.values()),
        "status": {"all_service_static_checks_passed": bool(jobs) and
                   all(item["passed"] for item in jobs_report.values()),
                   "runtime_verified": False},
    }


def audit(os_root: Path, system_cryptex_root: Path, trustcache: Path,
          app_cryptex_root: Path | None = None) -> dict:
    for root in (os_root, system_cryptex_root):
        version = plistlib.loads((root / "System/Library/CoreServices/SystemVersion.plist").read_bytes())
        require(version["ProductBuildVersion"] == "20H392" and version["ProductVersion"] == "16.7.16",
                f"{root}: wrong OS version")
    hashes = trust_modules(trustcache)
    if app_cryptex_root is not None:
        require(len(hashes) >= 3, "App Cryptex audit requires the original three trust modules")
    links = check_cryptex_links(
        os_root, ("OS", "App") if app_cryptex_root is not None else ("OS",))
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
    if app_cryptex_root is None:
        launchd_cache = launch_jobs(os_root, hashes)
    else:
        launchd_cache, jobs = launch_jobs(os_root, hashes, include_jobs=True)
    failed = [key for key, binary in binaries.items() if binary["codesign_exit"]]
    report = {
        "report": "20H392 native userspace, static load commands and original trust-cache membership",
        "build": "20H392", "ios": "16.7.16", "os_root": str(os_root),
        "system_cryptex_root": str(system_cryptex_root), "binaries": binaries,
        "launchd_cache": launchd_cache, "trust_cache_sha256": sha256_file(trustcache),
        "cryptex_view": {
            "os_link_target": links["OS"]["relative_target"],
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
    if app_cryptex_root is not None:
        mount_roots = {}
        for module, volume, root in ((0, "OS", os_root),
                                     (1, "System", system_cryptex_root),
                                     (2, "App", app_cryptex_root)):
            resolved = root.resolve(strict=True)
            require(resolved.is_dir(), f"{volume} Cryptex mount is not a directory")
            mount_roots[module] = resolved
        report["launch_services"] = audit_launch_services(
            jobs, mount_roots, hashes, cache, links)
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--os-root", required=True, type=Path)
    parser.add_argument("--system-cryptex-root", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--trust-cache", type=Path, help="defaults to ValidTrustCaches.bin beside report")
    parser.add_argument("--app-cryptex-root", type=Path,
                        help="also audit LaunchDaemons programs across the mounted App Cryptex")
    args = parser.parse_args()
    try:
        trustcache = args.trust_cache or args.report.parent / "ValidTrustCaches.bin"
        report = audit(args.os_root, args.system_cryptex_root, trustcache,
                       app_cryptex_root=args.app_cryptex_root)
        args.report.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=args.report.parent) as tmp:
            staged = Path(tmp) / "report.json"
            staged.write_text(json.dumps(report, indent=2) + "\n")
            staged.replace(args.report)
    except (OSError, ValueError, KeyError, struct.error, subprocess.CalledProcessError, ClosureError) as exc:
        parser.exit(2, f"{parser.prog}: {exc}\n")
    summary = {
        "status": report["status"],
        "dependencies": report["dependency_closure"],
        "dyld_file_count": report["dyld_shared_cache"]["file_count"],
        "dyld_total_bytes": report["dyld_shared_cache"]["total_bytes"],
        "launchd_sha256": report["binaries"]["launchd"]["sha256"],
        "backboardd_sha256": report["binaries"]["backboardd"]["sha256"],
        "springboard_sha256": report["binaries"]["SpringBoard"]["sha256"],
    }
    if "launch_services" in report:
        services = report["launch_services"]
        summary["launch_services"] = {
            "status": services["status"], "job_count": services["job_count"],
            "unique_program_count": services["unique_program_count"],
            "passed_job_count": services["passed_job_count"],
            "passed_program_count": services["passed_program_count"],
            "plists_with_top_level_differences": services["plists_with_top_level_differences"],
            "failure_counts": services["failure_counts"],
        }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
