#!/usr/bin/env python3
"""Compile and run the Wave 36 standalone tests against pinned reference headers."""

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
REPORT = Path("reports/m9-sagit-protocol-host-tests-20270101.json")
FLAGS = ("-std=c++17", "-Wall", "-Wextra", "-MMD", "-MF", "host-test.d", "-MT", "host-test")

WLED = DRIVERS / "display/PMI8998WLED/PMI8998WLEDHardware.h"
POWER = DRIVERS / "include/QcomPowerHardware.h"
BACKLIGHT = DRIVERS / "include/DisplayBacklight.h"
ADRENO = DRIVERS / "gpu/QcomGPU/AdrenoFirmware.h"
ADSP = DRIVERS / "audio/QcomAudio/ADSPProtocol.h"
BASEBAND = DRIVERS / "include/BasebandProtocol.h"
PINS = {
    WLED: "6f9edc373183e1f5a1e60cee7e34fbf37063ce89b08290c6c9ae28dbeb32af9e",
    POWER: "22f2c9a1d55cfe615ba73f307d69cfce41df2f573b2fff06a7a3c6eae29e85ce",
    BACKLIGHT: "bec98199eef25458cd67658bb1b26a3cb602ade5d249ebcf2cc3caf8fb4e7d32",
    ADRENO: "6645894c51836452ee8aa92e90244fabbe4e972ba81fa8152c7865e01e126a1a",
    ADSP: "c74740badc5b46a64c714e26434e0e8821d402433dedb88fd77654445550c972",
    BASEBAND: "83dfdc3fce3f7a4d20fb09ced4c24fee38ea34a09a23a62792aa19a7ee1c0d21",
}
SUITES = {
    "wled": ("tools/test-m9-wled-host.cpp", (WLED, POWER, BACKLIGHT)),
    "adreno_fw": ("tools/test-m9-adreno-fw-host.cpp", (ADRENO,)),
    "adsp_apr": ("tools/test-m9-adsp-apr-host.cpp", (ADSP, BASEBAND)),
}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def verify_sources():
    verified = {}
    for path, expected in PINS.items():
        digest = sha256((ROOT / path).read_bytes())
        if digest != expected:
            raise ValueError(f"SHA-256 mismatch for {path}: {digest} != {expected}")
        verified[str(path)] = {"sha256": digest, "verified": True}
    return verified


def xcode_path(*args):
    result = subprocess.run(["xcrun", *args], text=True, capture_output=True, timeout=60)
    if result.returncode:
        raise ValueError(f"xcrun exited {result.returncode}: {result.stderr}")
    return result.stdout.strip()


def find_compiler(env):
    compiler = shutil.which("clang++")
    if compiler is None:
        raise ValueError("clang++ was not found on PATH")
    if sys.platform == "darwin" and compiler == "/usr/bin/clang++":
        # Use the Xcode toolchain directly so launcher diagnostics are separate.
        compiler = xcode_path("--find", "clang++")
        if not env.get("SDKROOT"):
            env["SDKROOT"] = xcode_path("--sdk", "macosx", "--show-sdk-path")
    return compiler


def run_checked(argv, scratch, env, label):
    result = subprocess.run(
        argv, cwd=scratch, env=env, text=True, capture_output=True, timeout=60
    )
    if result.returncode or result.stderr:
        diagnostics = result.stdout + result.stderr
        raise ValueError(f"{label} exited {result.returncode} with diagnostics:\n{diagnostics}")
    return result


def verify_dependencies(scratch, source, headers, sdk_root):
    depfile = (scratch / "host-test.d").read_text(encoding="utf-8").replace("\\\n", "")
    target, _, dependencies = depfile.partition(":")
    if target != "host-test":
        raise ValueError(f"Unexpected compiler dependency target for {source}: {target!r}")
    actual = {(scratch / path).resolve() for path in shlex.split(dependencies)}
    if sys.platform == "darwin" and sdk_root:
        # Apple Clang adds target SDK metadata to the depfile even with -MMD.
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
        if match is None or match[1] in cases:
            raise ValueError(f"Unexpected test output from {source}: {line!r}")
        cases[match[1]] = "PASS"
    if not cases:
        raise ValueError(f"No test cases reported by {source}")
    return cases


def run_suite(compiler, source, headers, scratch, env):
    includes = tuple(dict.fromkeys(path.parent for path in headers))
    include_args = [arg for path in includes for arg in ("-I", str((ROOT / path).resolve()))]
    compile_result = run_checked(
        [compiler, *FLAGS, *include_args, str(ROOT / source), "-o", "host-test"],
        scratch, env, f"Compile {source}",
    )
    verify_dependencies(scratch, source, headers, env.get("SDKROOT"))
    run_result = run_checked(["./host-test"], scratch, env, f"Run {source}")
    cases = parse_cases(run_result.stdout, source)
    return {
        "source": source,
        "reference_header": str(headers[0]),
        "reference_dependencies": [str(path) for path in headers[1:]],
        "include_dirs": [str(path) for path in includes],
        "compile_exit_code": compile_result.returncode,
        "run_exit_code": run_result.returncode,
        "test_count": len(cases),
        "verdict": "PASS",
        "cases": cases,
    }


def main():
    try:
        source_integrity = verify_sources()
        env = os.environ.copy()
        for name in ("CPATH", "CPLUS_INCLUDE_PATH", "C_INCLUDE_PATH", "OBJC_INCLUDE_PATH"):
            env.pop(name, None)
        compiler = find_compiler(env)
        suites = {}
        with tempfile.TemporaryDirectory(prefix="m9-protocol-host-", dir="/tmp") as directory:
            scratch = Path(directory)
            env.update(LC_ALL="C", TMPDIR=directory)
            for name, (source, headers) in SUITES.items():
                suites[name] = run_suite(compiler, source, headers, scratch, env)
        verify_sources()
        test_count = sum(suite["test_count"] for suite in suites.values())
        report = {
            "schema_version": 1,
            "compiler": "clang++",
            "compile_flags": list(FLAGS),
            "source_integrity": source_integrity,
            "suites": suites,
            "test_count": test_count,
            "verdict": "PASS",
            "host_compiled_cpp_executed": True,
            "real_device_verified_in_20h392": False,
            "device_booted": False,
        }
        data = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode("utf-8")
        (ROOT / REPORT).write_bytes(data)
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        print(f"M9 protocol host verification failed: {error}", file=sys.stderr)
        return 1

    for suite in suites.values():
        print(f"{suite['source']} {suite['verdict']} ({suite['test_count']} cases)")
    print(f"{test_count} cases passed; {len(source_integrity)} reference SHA-256 pins verified")
    print(f"{sha256(data)}  {REPORT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
