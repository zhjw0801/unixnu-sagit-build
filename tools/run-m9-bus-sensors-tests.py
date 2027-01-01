#!/usr/bin/env python3
"""Compile and run the M9 SPMI, haptics, and gyro host tests."""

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
REPORT = Path("reports/m9-sagit-bus-sensors-host-tests-20270101.json")
FLAGS = ("-std=c++17", "-Wall", "-Wextra", "-MMD", "-MF", "host-test.d", "-MT", "host-test")
SUITES = {
    "spmi-arbiter": (
        "bus/QcomSPMI/SPMIArbiter.h",
        "include/QcomPowerHardware.h",
    ),
    "haptics": (
        "input/PMI8998Haptics/PMI8998HapticsHardware.h",
        "include/HapticsProtocol.h",
    ),
    "gyro": ("input/SPIGyro/GyroSensor.h",),
}
PINS = {
    "bus/QcomSPMI/SPMIArbiter.h": "362c3826d4cc99bc66923ebdc8d1a88e22b85d3c5a42eb809006dc0089bc9a14",
    "include/QcomPowerHardware.h": "22f2c9a1d55cfe615ba73f307d69cfce41df2f573b2fff06a7a3c6eae29e85ce",
    "input/PMI8998Haptics/PMI8998HapticsHardware.h": "d7255376acbab2ac8373895334e31cc59710954c66ea0249e1139216124a699f",
    "include/HapticsProtocol.h": "206cf72db1ebe3ce2301d11a285d43fa287f52864d3fd984f8b1e989e15c93b6",
    "input/SPIGyro/GyroSensor.h": "cf686d9330abfc3140439d89145502d85b86ab0d51502a31bf5d2da56140f396",
}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def verify_headers():
    integrity = {}
    for header, expected in PINS.items():
        relative = DRIVERS / header
        digest = sha256((ROOT / relative).read_bytes())
        if digest != expected:
            raise ValueError(f"SHA-256 mismatch for {relative}: {digest} != {expected}")
        integrity[str(relative)] = {"sha256": digest, "verified": True}
    return integrity


def checked(argv, scratch, env, label, *, allow_stderr=False):
    result = subprocess.run(argv, cwd=scratch, env=env, text=True, capture_output=True, timeout=60)
    if result.returncode or (result.stderr and not allow_stderr):
        raise ValueError(f"{label} exited {result.returncode}:\n{result.stdout}{result.stderr}")
    return result


def find_compiler(scratch, env):
    compiler = shutil.which("clang++")
    if compiler is None:
        raise ValueError("clang++ was not found on PATH")
    if sys.platform == "darwin" and compiler == "/usr/bin/clang++":
        # Resolve the Apple launcher so its diagnostics do not mask compiler warnings.
        compiler = checked(
            ["xcrun", "--find", "clang++"], scratch, env, "Find clang++", allow_stderr=True
        ).stdout.strip()
        if not env.get("SDKROOT"):
            env["SDKROOT"] = checked(
                ["xcrun", "--sdk", "macosx", "--show-sdk-path"],
                scratch, env, "Find macOS SDK", allow_stderr=True,
            ).stdout.strip()
    return compiler


def verify_dependencies(scratch, source, headers, sdk_root):
    depfile = (scratch / "host-test.d").read_text(encoding="utf-8").replace("\\\n", "")
    target, separator, dependencies = depfile.partition(":")
    if not separator or target != "host-test":
        raise ValueError(f"Unexpected compiler dependency target for {source}: {target!r}")
    actual = {(scratch / path).resolve() for path in shlex.split(dependencies)}
    if sys.platform == "darwin" and sdk_root:
        # Apple Clang reports this toolchain metadata even with -MMD.
        actual.discard((Path(sdk_root) / "SDKSettings.json").resolve())
    expected = {(ROOT / path).resolve() for path in (source, *headers)}
    if actual != expected:
        missing = sorted(str(path) for path in expected - actual)
        extra = sorted(str(path) for path in actual - expected)
        raise ValueError(f"Dependency mismatch for {source}, missing {missing}, extra {extra}")


def parse_cases(stdout, source):
    cases = {}
    for line in stdout.splitlines():
        match = re.fullmatch(r"PASS ([a-z][a-z0-9_]*)", line)
        if not match or match[1] in cases:
            raise ValueError(f"Unexpected test output from {source}: {line!r}")
        cases[match[1]] = "PASS"
    if not cases:
        raise ValueError(f"No test cases reported by {source}")
    return cases


def run_suite(compiler, name, headers, scratch, env):
    source = Path(f"tools/test-m9-{name}-host.cpp")
    reference, *dependencies = (DRIVERS / path for path in headers)
    include_dirs = (reference.parent, DRIVERS / "include")
    includes = [arg for path in include_dirs for arg in ("-I", str((ROOT / path).resolve()))]
    compiled = checked(
        [compiler, *FLAGS, *includes, str(ROOT / source), "-o", "host-test"],
        scratch, env, f"Compile {source}",
    )
    verify_dependencies(scratch, source, (reference, *dependencies), env.get("SDKROOT"))
    executed = checked(["./host-test"], scratch, env, f"Run {source}")
    cases = parse_cases(executed.stdout, source)
    return {
        "source": str(source),
        "reference_header": str(reference),
        "reference_dependencies": [str(path) for path in dependencies],
        "compile_exit_code": compiled.returncode,
        "run_exit_code": executed.returncode,
        "test_count": len(cases),
        "verdict": "PASS",
        "cases": cases,
    }


def main():
    try:
        if set(PINS) != {header for headers in SUITES.values() for header in headers}:
            raise ValueError("Compiler dependency lists and SHA-256 pins cover different headers")
        integrity = verify_headers()
        env = os.environ.copy()
        for name in ("CPATH", "CPLUS_INCLUDE_PATH", "C_INCLUDE_PATH", "OBJC_INCLUDE_PATH"):
            env.pop(name, None)
        with tempfile.TemporaryDirectory(prefix="m9-bus-sensors-", dir="/tmp") as directory:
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
        print(f"M9 bus/sensors host verification failed: {error}", file=sys.stderr)
        return 1

    for suite in suites.values():
        print(f"{suite['source']} {suite['verdict']} ({suite['test_count']} cases)")
    print(f"{count} cases passed; {len(integrity)} reference SHA-256 pins verified")
    print(f"{sha256(data)}  {REPORT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
