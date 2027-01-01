#!/usr/bin/env python3
"""Compile and run the Wave 40 Stage-2 host tests against pinned headers."""

import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
DRIVERS = Path("../ref-mc-xiaoxiao/drivers")
REPORT = Path("reports/m9-sagit-rtc-input-mmu-host-tests-20270101.json")
FLAGS = ("-std=c++17", "-Wall", "-Wextra")
PINS = {
    "bus/QcomSMMU/RetainedPageTables.h": "ac5056c6d9ebaa12a129afd5447d5113a1872a945e1db419fd8e7863ee02a76d",
    "bus/QcomSPMI/PMICRTC.h": "20b22e54cf7854326cf364f3c35efa4a484dbffc83ea8e3addd3a6c2d77c2af0",
    "gpu/QcomGPU/AdrenoMMU.h": "f4a67745bb4dc2785b06bb6adef3cb7448c1827aa594b79aa870a1538785ed40",
    "include/QcomPowerHardware.h": "22f2c9a1d55cfe615ba73f307d69cfce41df2f573b2fff06a7a3c6eae29e85ce",
    "input/QcomButtons/ButtonState.h": "db8b469f08d1d29b9155a47f43110cbee1fbf80395ff1a81c4ee5a2239c5b2aa",
    "power/QcomPMIC/PMICInputs.h": "33a25dcdd82498ffe0a661b9c5c73a6158e478bec7d13eb41caf3c4ea568fad2",
}
SUITES = {
    "pmic-rtc": ("bus/QcomSPMI/PMICRTC.h", "include/QcomPowerHardware.h"),
    "pmic-inputs": ("power/QcomPMIC/PMICInputs.h", "input/QcomButtons/ButtonState.h"),
    "adreno-mmu": (
        "gpu/QcomGPU/AdrenoMMU.h",
        "bus/QcomSMMU/RetainedPageTables.h",
        "include/QcomPowerHardware.h",
    ),
}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def verify_headers():
    integrity = {}
    for header, expected in PINS.items():
        relative = DRIVERS / header
        digest = sha256((ROOT / relative).read_bytes())
        if digest != expected:
            raise ValueError(f"SHA-256 mismatch for {relative}: expected {expected}, got {digest}")
        integrity[relative.as_posix()] = {"sha256": digest, "verified": True}
    return integrity


def run_checked(argv, scratch, env, label, *, require_quiet=True):
    result = subprocess.run(argv, cwd=scratch, env=env, text=True, capture_output=True, timeout=60)
    if result.returncode or (require_quiet and result.stderr):
        raise ValueError(f"{label} exited {result.returncode}:\n{result.stdout}{result.stderr}")
    return result


def find_compiler(scratch, env):
    compiler = shutil.which("clang++")
    if compiler is None:
        raise ValueError("clang++ was not found on PATH")
    if sys.platform == "darwin" and compiler == "/usr/bin/clang++":
        compiler = run_checked(
            ["xcrun", "--find", "clang++"], scratch, env, "Find clang++", require_quiet=False
        ).stdout.strip()
        if not env.get("SDKROOT"):
            env["SDKROOT"] = run_checked(
                ["xcrun", "--sdk", "macosx", "--show-sdk-path"],
                scratch, env, "Find macOS SDK", require_quiet=False,
            ).stdout.strip()
    return compiler


def verify_dependencies(scratch, source, headers, sdk_root):
    depfile = (scratch / "host-test.d").read_text(encoding="utf-8").replace("\\\n", "")
    target, colon, dependencies = depfile.partition(":")
    if not colon or target != "host-test":
        raise ValueError(f"Unexpected dependency target for {source}: {target!r}")
    actual = {(scratch / path).resolve() for path in shlex.split(dependencies)}
    if sys.platform == "darwin" and sdk_root:
        # Apple Clang can include this SDK metadata file even with -MMD.
        actual.discard((Path(sdk_root) / "SDKSettings.json").resolve())
    expected = {(ROOT / path).resolve() for path in (source, *headers)}
    if actual != expected:
        raise ValueError(
            f"Dependency mismatch for {source}. "
            f"Missing {sorted(map(str, expected - actual))}. "
            f"Extra {sorted(map(str, actual - expected))}."
        )


def parse_cases(stdout, source):
    cases = {}
    for line in stdout.splitlines():
        match = re.fullmatch(r"PASS ([a-z][a-z0-9_]*)", line)
        if match is None or match[1] in cases:
            raise ValueError(f"Unexpected test output from {source}: {line!r}")
        cases[match[1]] = "PASS"
    if not cases:
        raise ValueError(f"No test cases reported by {source}")
    return cases


def run_suite(compiler, name, headers, scratch, env):
    source = Path(f"tools/test-m9-{name}-host.cpp")
    paths = [DRIVERS / header for header in headers]
    reference, *dependencies = paths
    includes = dict.fromkeys(path.parent for path in paths)
    include_args = [arg for path in includes for arg in ("-I", str((ROOT / path).resolve()))]
    compiled = run_checked(
        [compiler, *FLAGS, "-MMD", "-MF", "host-test.d", "-MT", "host-test",
         *include_args, str(ROOT / source), "-o", "host-test"],
        scratch, env, f"Compile {source}",
    )
    verify_dependencies(scratch, source, paths, env.get("SDKROOT"))
    executed = run_checked(["./host-test"], scratch, env, f"Run {source}")
    cases = parse_cases(executed.stdout, source)
    return {
        "source": source.as_posix(),
        "reference_header": reference.as_posix(),
        "reference_dependencies": [path.as_posix() for path in dependencies],
        "compile_exit_code": compiled.returncode,
        "run_exit_code": executed.returncode,
        "test_count": len(cases),
        "verdict": "PASS",
        "cases": cases,
    }


def main():
    try:
        if set(PINS) != {header for headers in SUITES.values() for header in headers}:
            raise ValueError("Suite dependency lists and SHA-256 pins differ")
        integrity = verify_headers()
        env = os.environ.copy()
        for name in ("CPATH", "CPLUS_INCLUDE_PATH", "C_INCLUDE_PATH", "OBJC_INCLUDE_PATH"):
            env.pop(name, None)
        with tempfile.TemporaryDirectory(prefix="m9-rtc-input-mmu-", dir="/tmp") as directory:
            scratch = Path(directory)
            env.update(LC_ALL="C", TMPDIR=directory)
            compiler = find_compiler(scratch, env)
            suites = {
                name: run_suite(compiler, name, headers, scratch, env)
                for name, headers in SUITES.items()
            }
        verify_headers()
        count = sum(suite["test_count"] for suite in suites.values())
        report = {
            "schema_version": 1,
            "compiler": "clang++",
            "compile_flags": list(FLAGS),
            "source_integrity": integrity,
            "suites": suites,
            "test_count": count,
            "verdict": "PASS",
            "host_compiled_cpp_executed": True,
            "real_device_verified_in_20h392": False,
            "device_booted": False,
        }
        data = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode("utf-8")
        (ROOT / REPORT).write_bytes(data)
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        print(f"M9 RTC/input/MMU host verification failed: {error}", file=sys.stderr)
        return 1

    for name, suite in suites.items():
        print(f"{name} {suite['verdict']} ({suite['test_count']} cases)")
    print(f"{count} cases passed; {len(integrity)} reference SHA-256 pins verified")
    print(f"{sha256(data)}  {REPORT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
