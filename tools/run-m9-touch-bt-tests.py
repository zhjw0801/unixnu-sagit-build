#!/usr/bin/env python3
"""Compile and run the Wave 42 Stage-2 touch and Bluetooth host suites."""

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
REPORT = Path("reports/m9-sagit-touch-bt-host-tests-20270101.json")
FLAGS = ("-std=c++17", "-Wall", "-Wextra")
RMI4 = "input/SynapticsTouch/RMI4.h"
H4 = "bluetooth/QcomBluetooth/BluetoothH4.h"
IBS = "bluetooth/QcomBluetooth/BluetoothIBS.h"
PROTOCOL = "include/BluetoothProtocol.h"
PINS = {
    RMI4: "d5b8898ea1de29b385f27f2adf1c38012c0565c04aee6502580a7a2f2eeabe31",
    H4: "4be094d818894ddee7f8da95c73ae5e69f7f87f427a5885ea3283eb55331ef48",
    IBS: "9da62c3b8c314744126c0fafa66c3fd2122e8ad00b9bc4f38ccfbde5c4cf8a70",
    PROTOCOL: "02ce4fae8bbcc6d0909745a71228acec80991d9992b809063b4914a54acbde42",
}
SUITES = {"rmi4": (RMI4,), "bt-h4": (H4, PROTOCOL), "bt-ibs": (IBS, H4, PROTOCOL)}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def verify_headers():
    integrity = {}
    for header, expected in PINS.items():
        path = DRIVERS / header
        actual = sha256((ROOT / path).read_bytes())
        if actual != expected:
            raise ValueError(f"SHA-256 mismatch for {path}: expected {expected}, got {actual}")
        integrity[path.as_posix()] = {"sha256": actual, "verified": True}
    return integrity


def checked(argv, scratch, env, label, *, require_quiet=True):
    result = subprocess.run(argv, cwd=scratch, env=env, text=True, capture_output=True, timeout=60)
    if result.returncode or (require_quiet and result.stderr):
        raise ValueError(f"{label} exited {result.returncode}:\n{result.stdout}{result.stderr}")
    return result


def find_compiler(scratch, env):
    compiler = shutil.which("clang++")
    if not compiler:
        raise ValueError("clang++ was not found on PATH")
    if sys.platform == "darwin" and compiler == "/usr/bin/clang++":
        compiler = checked(
            ["xcrun", "--find", "clang++"], scratch, env, "Find clang++", require_quiet=False
        ).stdout.strip()
        if not env.get("SDKROOT"):
            env["SDKROOT"] = checked(
                ["xcrun", "--sdk", "macosx", "--show-sdk-path"], scratch, env, "Find macOS SDK",
                require_quiet=False,
            ).stdout.strip()
    return compiler


def verify_dependencies(depfile, scratch, source, headers, sdk_root):
    target, colon, dependencies = depfile.read_text(encoding="utf-8").replace("\\\n", "").partition(":")
    if not colon or target != "host-test":
        raise ValueError(f"Unexpected dependency target for {source}: {target!r}")
    actual = {(scratch / path).resolve() for path in shlex.split(dependencies)}
    if sys.platform == "darwin" and sdk_root:
        # Apple Clang can emit SDK metadata even with -MMD.
        actual.discard((Path(sdk_root) / "SDKSettings.json").resolve())
    expected = {(ROOT / path).resolve() for path in (source, *headers)}
    if actual != expected:
        raise ValueError(f"Dependency mismatch for {source}: "
                         f"missing {sorted(expected - actual)}, extra {sorted(actual - expected)}")


def run_suite(compiler, name, headers, scratch, env):
    source = Path(f"tools/test-m9-{name}-host.cpp")
    paths = [DRIVERS / header for header in headers]
    include_dirs = dict.fromkeys((ROOT / path).resolve().parent for path in paths)
    include_args = [arg for path in include_dirs for arg in ("-I", str(path))]
    depfile = scratch / f"{name}.d"
    binary = scratch / name
    built = checked(
        [compiler, *FLAGS, "-MMD", "-MF", str(depfile), "-MT", "host-test",
         *include_args, str(ROOT / source), "-o", str(binary)],
        scratch, env, f"Compile {source}",
    )
    verify_dependencies(depfile, scratch, source, paths, env.get("SDKROOT"))
    ran = checked([str(binary)], scratch, env, f"Run {source}")
    cases = {}
    for line in ran.stdout.splitlines():
        match = re.fullmatch(r"PASS ([a-z][a-z0-9_]*)", line)
        if not match or match[1] in cases:
            raise ValueError(f"Unexpected test output from {source}: {line!r}")
        cases[match[1]] = "PASS"
    if not cases:
        raise ValueError(f"No test cases reported by {source}")
    return {
        "source": source.as_posix(),
        "reference_header": paths[0].as_posix(),
        "reference_dependencies": [path.as_posix() for path in paths[1:]],
        "compile_exit_code": built.returncode,
        "run_exit_code": ran.returncode,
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
        with tempfile.TemporaryDirectory(prefix="m9-touch-bt-", dir="/tmp") as directory:
            scratch = Path(directory)
            env.update(LC_ALL="C", TMPDIR=directory)
            compiler = find_compiler(scratch, env)
            suites = {name: run_suite(compiler, name, headers, scratch, env)
                      for name, headers in SUITES.items()}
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
        print(f"M9 touch/Bluetooth host verification failed: {error}", file=sys.stderr)
        return 1

    for name, suite in suites.items():
        print(f"{name} {suite['verdict']} ({suite['test_count']} cases)")
    print(f"{count} cases passed; {len(integrity)} reference SHA-256 pins verified")
    print(f"{sha256(data)}  {REPORT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
