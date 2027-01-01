#!/usr/bin/env python3
"""Build and verify the Wave 43 Stage-2 Wi-Fi and baseband host suites."""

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
REPORT = Path("reports/m9-sagit-wifi-baseband-host-tests-20270101.json")
FLAGS = ("-std=c++17", "-Wall", "-Wextra")
SANITIZER_FLAGS = ("-fsanitize=address,undefined", "-fno-sanitize-recover=all")
CE = "wifi/QcomWLAN/WLANCopyEngine.h"
BOARD = "wifi/QcomWLAN/WLANBoardData.h"
FIFO = "baseband/QcomBaseband/BasebandFIFO.h"
WLAN_PROTOCOL = "include/WLANProtocol.h"
BASEBAND_PROTOCOL = "include/BasebandProtocol.h"
PINS = {
    CE: "e7a9b4560528ba85e251e52998748f57e35b823ce1787aead6adf552b379729e",
    BOARD: "cc1829dede3c92db2a36f9eef188eb8aab60a8b28b4ca78b45686447510a42b2",
    FIFO: "ffc11acd92866a34a89bb470bda9a3c2da4291e9e367fa68288b6b0c50749d50",
    WLAN_PROTOCOL: "3a6e54facb7dfce38fa51639bcc40fd4dd7092126ee1cb27c8d49639f31613d1",
    BASEBAND_PROTOCOL: "83dfdc3fce3f7a4d20fb09ced4c24fee38ea34a09a23a62792aa19a7ee1c0d21",
}
SUITES = {
    "wlan-ce": (CE, WLAN_PROTOCOL),
    "wlan-board": (BOARD, WLAN_PROTOCOL),
    "baseband-fifo": (FIFO, BASEBAND_PROTOCOL),
}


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


def run(argv, scratch, env):
    return subprocess.run(argv, cwd=scratch, env=env, text=True, capture_output=True, timeout=60)


def checked(result, label, *, quiet=True):
    if result.returncode or (quiet and result.stderr):
        raise ValueError(f"{label} exited {result.returncode}:\n{result.stdout}{result.stderr}")
    return result


def find_compiler(scratch, env):
    compiler = shutil.which("clang++")
    if not compiler:
        raise ValueError("clang++ was not found on PATH")
    if sys.platform == "darwin" and compiler == "/usr/bin/clang++":
        # xcodebuild may emit discovery diagnostics while xcrun returns a valid path.
        compiler = checked(
            run(["xcrun", "--find", "clang++"], scratch, env), "Find clang++", quiet=False
        ).stdout.strip()
        if not env.get("SDKROOT"):
            env["SDKROOT"] = checked(
                run(["xcrun", "--sdk", "macosx", "--show-sdk-path"], scratch, env),
                "Find macOS SDK", quiet=False,
            ).stdout.strip()
    return compiler


def include_args(headers):
    include_dirs = dict.fromkeys((ROOT / path).resolve().parent for path in headers)
    return [arg for path in include_dirs for arg in ("-I", str(path))]


def verify_dependencies(depfile, scratch, source, headers, sdk_root):
    contents = depfile.read_text(encoding="utf-8").replace("\\\n", "")
    target, colon, dependencies = contents.partition(":")
    if not colon or target != "host-test":
        raise ValueError(f"Unexpected dependency target for {source}: {target!r}")
    actual = {(scratch / path).resolve() for path in shlex.split(dependencies)}
    if sys.platform == "darwin" and sdk_root:
        # Apple Clang can include this SDK metadata in its -MMD output.
        actual.discard((Path(sdk_root) / "SDKSettings.json").resolve())
    expected = {(ROOT / path).resolve() for path in (source, *headers)}
    if actual != expected:
        raise ValueError(f"Dependency mismatch for {source}: "
                         f"missing {sorted(expected - actual)}, extra {sorted(actual - expected)}")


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


def build_and_run(compiler, flags, name, source, headers, scratch, env):
    depfile = scratch / f"{name}.d"
    binary = scratch / name
    built = checked(
        run([compiler, *FLAGS, *flags, "-MMD", "-MF", str(depfile), "-MT", "host-test",
             *include_args(headers), str(ROOT / source), "-o", str(binary)], scratch, env),
        f"Compile {name}",
    )
    verify_dependencies(depfile, scratch, source, headers, env.get("SDKROOT"))
    ran = checked(run([str(binary)], scratch, env), f"Run {name}")
    return {
        "compile_exit_code": built.returncode,
        "run_exit_code": ran.returncode,
    }, parse_cases(ran.stdout, source)


def probe_sanitizers(compiler, scratch, env):
    source = scratch / "sanitizer-probe.cpp"
    binary = scratch / "sanitizer-probe"
    source.write_text("int main() { return 0; }\n", encoding="utf-8")
    probe = {"flags": list(SANITIZER_FLAGS), "available": False}
    built = run([compiler, *FLAGS, *SANITIZER_FLAGS, str(source), "-o", str(binary)], scratch, env)
    probe["probe_compile_exit_code"] = built.returncode
    if built.returncode:
        print(f"ASan/UBSan probe could not compile:\n{built.stderr}", file=sys.stderr)
        return probe
    checked(built, "Compile ASan/UBSan probe")
    ran = run([str(binary)], scratch, env)
    probe["probe_run_exit_code"] = ran.returncode
    if ran.returncode:
        print(f"ASan/UBSan probe could not run:\n{ran.stderr}", file=sys.stderr)
        return probe
    checked(ran, "Run ASan/UBSan probe")
    probe["available"] = True
    return probe


def verify_rejected_ring_sizes(compiler, scratch, env):
    source = scratch / "invalid-ring.cpp"
    headers = [DRIVERS / header for header in SUITES["wlan-ce"]]
    cases = {}
    for count in (0, 1, 3, 4096):
        source.write_text(
            f"#include <WLANCopyEngine.h>\nWLAN::CopyEngineRing<{count}> invalid_ring;\n",
            encoding="utf-8",
        )
        result = run([compiler, *FLAGS, "-fsyntax-only", *include_args(headers), str(source)],
                     scratch, env)
        if result.returncode != 1 or not re.search(
            r"WLANCopyEngine\.h:\d+:\d+: error: static assertion failed[^\n]*power-of-two CE ring",
            result.stderr,
        ):
            raise ValueError(f"Expected ring-size static assertion for {count}:\n{result.stderr}")
        cases[f"rejects_ring_size_{count}"] = {"verdict": "PASS", "compile_exit_code": 1}
    return cases


def run_suite(compiler, name, headers, sanitizers, scratch, env):
    source = Path(f"tools/test-m9-{name}-host.cpp")
    paths = [DRIVERS / header for header in headers]
    baseline, cases = build_and_run(compiler, (), name, source, paths, scratch, env)
    result = {
        **baseline,
        "source": source.as_posix(),
        "reference_header": paths[0].as_posix(),
        "reference_dependencies": [path.as_posix() for path in paths[1:]],
        "test_count": len(cases),
        "verdict": "PASS",
        "cases": cases,
    }
    if sanitizers["available"]:
        sanitized, repeat = build_and_run(
            compiler, SANITIZER_FLAGS, f"{name}-sanitized", source, paths, scratch, env
        )
        if repeat != cases:
            raise ValueError(f"ASan/UBSan case results differ for {source}")
        result["sanitized"] = {**sanitized, "test_count": len(repeat), "verdict": "PASS"}
    else:
        result["sanitized"] = {"verdict": "UNAVAILABLE"}
    return result


def main():
    try:
        if set(PINS) != {header for headers in SUITES.values() for header in headers}:
            raise ValueError("Suite dependency lists and SHA-256 pins differ")
        integrity = verify_headers()
        env = os.environ.copy()
        for name in ("CPATH", "CPLUS_INCLUDE_PATH", "C_INCLUDE_PATH", "OBJC_INCLUDE_PATH"):
            env.pop(name, None)
        with tempfile.TemporaryDirectory(prefix="m9-wifi-baseband-", dir="/tmp") as directory:
            scratch = Path(directory)
            env.update(LC_ALL="C", TMPDIR=directory,
                       ASAN_OPTIONS="halt_on_error=1", UBSAN_OPTIONS="halt_on_error=1")
            compiler = find_compiler(scratch, env)
            sanitizers = probe_sanitizers(compiler, scratch, env)
            suites = {name: run_suite(compiler, name, headers, sanitizers, scratch, env)
                      for name, headers in SUITES.items()}
            compile_rejections = verify_rejected_ring_sizes(compiler, scratch, env)
        verify_headers()
        count = sum(suite["test_count"] for suite in suites.values())
        report = {
            "schema_version": 1,
            "compiler": "clang++",
            "compile_flags": list(FLAGS),
            "sanitizers": sanitizers,
            "source_integrity": integrity,
            "suites": suites,
            "test_count": count,
            "wlan_ce_compile_rejections": compile_rejections,
            "coverage_notes": [
                "selectBoard and selectSNOCBoard validate the container magic and TLV layout. "
                "The format parsed by these APIs has no version or checksum field.",
            ],
            "verdict": "PASS",
            "host_compiled_cpp_executed": True,
            "real_device_verified_in_20h392": False,
            "device_booted": False,
        }
        data = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode("utf-8")
        output = ROOT / REPORT
        if not output.exists() or output.read_bytes() != data:
            output.write_bytes(data)
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        print(f"M9 Wi-Fi/baseband host verification failed: {error}", file=sys.stderr)
        return 1

    for name, suite in suites.items():
        print(f"{name} {suite['verdict']} ({suite['test_count']} cases, "
              f"ASan/UBSan {suite['sanitized']['verdict']})")
    print(f"{count} runtime cases passed, {len(compile_rejections)} CE sizes rejected, "
          f"{len(integrity)} reference SHA-256 pins verified")
    print(f"{sha256(data)}  {REPORT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
