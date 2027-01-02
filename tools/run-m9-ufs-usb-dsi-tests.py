#!/usr/bin/env python3
"""Run the Wave 45 Stage-2 C++17 host suites against pinned reference headers."""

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
REPORT = Path("reports/m9-sagit-ufs-usb-dsi-host-tests-20270101.json")
FLAGS = ("-std=c++17", "-Wall", "-Wextra")
MODES = {"normal": (), "asan_ubsan": ("-fsanitize=address,undefined", "-fno-sanitize-recover=all")}
PINS = {
    "storage/QcomUFS/UFSProtocol.h":
        "6d59e1b4876523c8a409d7c8cdf464c1bcab00690d2de48054434072648771d3",
    "usb/QcomUSB/DWC3Transfer.h":
        "851ee2aeeb6021bf1924d36e89af217e714366d42d929922417cd6e6b594090b",
    "usb/QcomUSB/DWC3Registers.h":
        "b9495f52d499f03ee22589cf85e2d13282f808657d16ba1e1280b1b157c1e3a5",
    "usb/QcomUSB/USBProtocol.h":
        "587e92164185670ef51f661bcf8c8828d7acbc1a9885ffa2fc3ef75bdcb0955a",
    "display/QcomMIPIDSI/MIPIDSIProtocol.h":
        "7a80e1c9cf4fc2bd381eb331e8b115d1fa016ba55971701f376ea7abed779057",
}
SUITES = {
    "ufs-proto": ("storage/QcomUFS/UFSProtocol.h",),
    "dwc3-xfer": ("usb/QcomUSB/DWC3Transfer.h", "usb/QcomUSB/DWC3Registers.h",
                  "usb/QcomUSB/USBProtocol.h"),
    "mipi-dsi": ("display/QcomMIPIDSI/MIPIDSIProtocol.h",),
}
COVERAGE_LIMITS = {
    "ufs-proto": (
        "The response API takes fixed 512-byte backing storage and checks declared lengths. "
        "It has no actual buffer length argument or query opcode echo check. "
        "It checks the expected LUN, while the driver checks supported LUN indices."
    ),
    "dwc3-xfer": (
        "The suite exercises full descriptor capacity and reuse from slot zero. "
        "Event-ring wrap is implemented in DWC3Core.h."
    ),
    "mipi-dsi": (
        "Command framing uses a Qualcomm DMA descriptor. "
        "The readback parser checks types and lengths and extracts payload bytes. "
        "On-wire ECC and CRC validation is outside these APIs."
    ),
}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def verify_headers():
    integrity = {}
    for name, expected in PINS.items():
        path = DRIVERS / name
        actual = sha256((ROOT / path).read_bytes())
        if actual != expected:
            raise ValueError(f"SHA-256 mismatch for {path}: expected {expected}, got {actual}")
        integrity[path.as_posix()] = {"sha256": actual, "verified": True}
    return integrity


def run_checked(argv, scratch, env, label, *, quiet=True):
    result = subprocess.run(argv, cwd=scratch, env=env, text=True, capture_output=True, timeout=60)
    if result.returncode or (quiet and result.stderr):
        raise ValueError(f"{label} exited {result.returncode}:\n{result.stdout}{result.stderr}")
    return result


def find_compiler(scratch, env):
    compiler = shutil.which("clang++")
    if compiler is None:
        raise ValueError("clang++ was not found on PATH")
    if sys.platform == "darwin" and compiler == "/usr/bin/clang++":
        # Xcode can log sandbox diagnostics during tool discovery.
        compiler = run_checked(["xcrun", "--find", "clang++"], scratch, env,
                               "Find clang++", quiet=False).stdout.strip()
        if not env.get("SDKROOT"):
            env["SDKROOT"] = run_checked(["xcrun", "--sdk", "macosx", "--show-sdk-path"],
                                        scratch, env, "Find macOS SDK", quiet=False).stdout.strip()
    return compiler


def verify_dependencies(depfile, binary, expected, sdk_root):
    contents = depfile.read_text(encoding="utf-8").replace("\\\n", "")
    target, colon, dependencies = contents.partition(":")
    if not colon or target != binary.name:
        raise ValueError(f"Unexpected dependency target for {binary.name}: {target!r}")
    actual = {(depfile.parent / item).resolve() for item in shlex.split(dependencies)}
    if sys.platform == "darwin" and sdk_root:
        # Apple Clang sometimes lists this SDK metadata file in -MMD output.
        actual.discard((Path(sdk_root) / "SDKSettings.json").resolve())
    if actual != expected:
        missing = sorted(map(str, expected - actual))
        extra = sorted(map(str, actual - expected))
        raise ValueError(f"Dependency mismatch for {binary.name}. Missing {missing}. Extra {extra}.")


def parse_cases(stdout, label):
    cases = {}
    for line in stdout.splitlines():
        match = re.fullmatch(r"PASS ([a-z][a-z0-9_]*)", line)
        if match is None or match[1] in cases:
            raise ValueError(f"Unexpected test output from {label}: {line!r}")
        cases[match[1]] = "PASS"
    if not cases:
        raise ValueError(f"No test cases reported by {label}")
    return cases


def run_suite(compiler, name, headers, scratch, env):
    source = Path(f"tools/test-m9-{name}-host.cpp")
    paths = [DRIVERS / header for header in headers]
    expected = {(ROOT / path).resolve() for path in (source, *paths)}
    include_dir = (ROOT / paths[0].parent).resolve()
    cases_by_mode = {}
    runs = {}
    for mode, flags in MODES.items():
        binary = scratch / f"{name}-{mode}"
        depfile = binary.with_suffix(".d")
        compiled = run_checked(
            [compiler, *FLAGS, *flags, "-MMD", "-MF", str(depfile), "-MT", binary.name,
             "-I", str(include_dir), str(ROOT / source), "-o", str(binary)],
            scratch, env, f"Compile {binary.name}",
        )
        if compiled.stdout:
            raise ValueError(f"Unexpected compiler output from {binary.name}: {compiled.stdout!r}")
        verify_dependencies(depfile, binary, expected, env.get("SDKROOT"))
        executed = run_checked([str(binary)], scratch, env, f"Run {binary.name}")
        cases = parse_cases(executed.stdout, binary.name)
        cases_by_mode[mode] = cases
        runs[mode] = {
            "compile_exit_code": compiled.returncode,
            "run_exit_code": executed.returncode,
            "test_count": len(cases),
            "verdict": "PASS",
        }
    if cases_by_mode["normal"] != cases_by_mode["asan_ubsan"]:
        raise ValueError(f"Normal and ASan/UBSan case lists differ for {name}")
    return {
        "source": source.as_posix(),
        "reference_header": paths[0].as_posix(),
        "reference_dependencies": [path.as_posix() for path in paths[1:]],
        "coverage_limit": COVERAGE_LIMITS[name],
        "test_count": len(cases_by_mode["normal"]),
        "verdict": "PASS",
        "cases": cases_by_mode["normal"],
        "runs": runs,
    }


def main():
    try:
        if set(PINS) != {header for headers in SUITES.values() for header in headers}:
            raise ValueError("Suite dependency lists and SHA-256 pins differ")
        integrity = verify_headers()
        env = os.environ.copy()
        for name in ("CPATH", "CPLUS_INCLUDE_PATH", "C_INCLUDE_PATH", "OBJC_INCLUDE_PATH",
                     "CCC_OVERRIDE_OPTIONS"):
            env.pop(name, None)
        with tempfile.TemporaryDirectory(prefix="m9-ufs-usb-dsi-", dir="/tmp") as directory:
            scratch = Path(directory)
            env.update(LC_ALL="C", TMPDIR=directory, ASAN_OPTIONS="halt_on_error=1",
                       UBSAN_OPTIONS="halt_on_error=1")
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
            "compile_flags": {mode: [*FLAGS, *flags] for mode, flags in MODES.items()},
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
        print(f"M9 UFS/USB/DSI host verification failed: {error}", file=sys.stderr)
        return 1

    for name, suite in suites.items():
        print(f"{name} PASS ({suite['test_count']} cases each in normal and ASan/UBSan)")
    print(f"{count} distinct cases passed in both modes, {len(integrity)} header SHA-256 pins verified")
    print(f"{sha256(data)}  {REPORT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
