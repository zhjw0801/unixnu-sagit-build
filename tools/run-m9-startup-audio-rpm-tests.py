#!/usr/bin/env python3
"""Compile and run Wave 37 host tests against the pinned reference tree."""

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
REPORT = Path("reports/m9-sagit-startup-audio-rpm-host-tests-20270101.json")
FLAGS = ("-std=c++17", "-Wall", "-Wextra", "-MMD", "-MF", "host-test.d", "-MT", "host-test")
PINS = {
    "audio/QcomAudio/ADSPOutput.h": "ee1a1670e2cf4671022922199a04ab03d54d212dd65bdaec8ec01e87119317f7",
    "audio/QcomAudio/ADSPProtocol.h": "c74740badc5b46a64c714e26434e0e8821d402433dedb88fd77654445550c972",
    "bus/QcomSMMU/RetainedPageTables.h": "ac5056c6d9ebaa12a129afd5447d5113a1872a945e1db419fd8e7863ee02a76d",
    "gpu/QcomGPU/AdrenoAddressSpace.h": "3561a9ea23054ba72ea008e71bc20448cdde4547bb3bf42ab0539a700c58b0f8",
    "gpu/QcomGPU/AdrenoBackend.h": "a53aee11f0f40f343248f7bed6e0426986da63c6bb065796ca87feee2a6ce2bf",
    "gpu/QcomGPU/AdrenoComputeRestore.h": "a87c85f558aeae9d05da72683e3cf0386e78a4afe83a8a0676d6580a872b4225",
    "gpu/QcomGPU/AdrenoMMU.h": "f4a67745bb4dc2785b06bb6adef3cb7448c1827aa594b79aa870a1538785ed40",
    "gpu/QcomGPU/AdrenoPreemptionProbe.h": "0f1aebac1a948bed671012b43a4ad02e9257e2a25488bb4cd4f1e1d20be0341c",
    "gpu/QcomGPU/AdrenoStartup.h": "ac94d77fb84d4a1a6eee3e73b46369cfdf10ef3263cdae30ddedf584d3909d5a",
    "gpu/QcomGPU/AdrenoSubmit.h": "e272f39c183787ea6d9ad494f073e8d441243d1e7c5aa52e515d6ce25a40b3a2",
    "gpu/QcomGPU/GPUResources.h": "3602e0f91b8e97790423b21f72997b408740bd201a9efc06cf4a88a90868600d",
    "include/AudioOutputTypes.h": "7e3e9e7e134258120a3bc2d764f5a8178e1815ebf7ab329a36f52f30cec693a5",
    "include/BasebandProtocol.h": "83dfdc3fce3f7a4d20fb09ced4c24fee38ea34a09a23a62792aa19a7ee1c0d21",
    "include/ClockControllerProtocol.h": "8f846c0965544942937d81182192e700987e4d7e528bb802e6b9034b43321531",
    "include/GPUDiagnostics.h": "21c07bf3045371b34deff4498c291e8d5b02fff44b805bfe695a77f224fb8a17",
    "include/GPUUserProtocol.h": "3f455789264eb9b4e5ba4142e77fd34f5f83bd5dfd51d7e93d6b8b55435f7533",
    "include/PowerVoltagePolicy.h": "57f05677c751c4073adf48b8b9ef9a374b4ea4d3566c740830f8bc78bd8d5d55",
    "include/QcomPowerHardware.h": "22f2c9a1d55cfe615ba73f307d69cfce41df2f573b2fff06a7a3c6eae29e85ce",
    "power/QcomRPM/RPMClockHandoff.h": "c26c23c59e8b73b42f2b5932ea460a05a8aead56a56ea53f19855d3d530b9a2c",
    "power/QcomRPM/RPMInterconnect.h": "0af34679e8409169f3aa2d01044442cf3569c6c37d8adb40e0bf8cc8c869015c",
    "power/QcomRPM/RPMRails.h": "9bb70c36cf91232f1572f8d5aaa422d3d81910c0281f429a57b7f0f3740c1e58",
    "power/QcomRPM/RPMRegulators.h": "e1e546ab5d922d90e344c11656e2e7d6eb073d1b5ef081b4f1f5d8b81e9f7eae",
    "power/QcomRPM/RPMResourceHandoff.h": "51f2e8c9a22720962caf3941bc1829f77c09e90e2de174d6f409ac2166ac9cf4",
    "power/QcomRPM/RPMTransport.h": "7cf08decfaa4be4c7089dd82a6086bcbc8f61375ef51b06ffdcdd9c5318322b3",
}
SUITES = {
    "adreno-startup": (
        "gpu/QcomGPU/AdrenoStartup.h",
        "gpu/QcomGPU/AdrenoSubmit.h",
        "gpu/QcomGPU/AdrenoBackend.h",
        "gpu/QcomGPU/GPUResources.h",
        "gpu/QcomGPU/AdrenoAddressSpace.h",
        "gpu/QcomGPU/AdrenoMMU.h",
        "gpu/QcomGPU/AdrenoComputeRestore.h",
        "gpu/QcomGPU/AdrenoPreemptionProbe.h",
        "bus/QcomSMMU/RetainedPageTables.h",
        "include/GPUDiagnostics.h",
        "include/GPUUserProtocol.h",
        "include/QcomPowerHardware.h",
    ),
    "adsp-output": (
        "audio/QcomAudio/ADSPOutput.h",
        "audio/QcomAudio/ADSPProtocol.h",
        "include/AudioOutputTypes.h",
        "include/BasebandProtocol.h",
    ),
    "rpm-handoff": (
        "power/QcomRPM/RPMResourceHandoff.h",
        "power/QcomRPM/RPMClockHandoff.h",
        "power/QcomRPM/RPMInterconnect.h",
        "power/QcomRPM/RPMRails.h",
        "power/QcomRPM/RPMRegulators.h",
        "power/QcomRPM/RPMTransport.h",
        "include/ClockControllerProtocol.h",
        "include/PowerVoltagePolicy.h",
        "include/QcomPowerHardware.h",
    ),
}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def verify_headers():
    verified = {}
    for header, expected in PINS.items():
        relative = DRIVERS / header
        digest = sha256((ROOT / relative).read_bytes())
        if digest != expected:
            raise ValueError(f"SHA-256 mismatch for {relative}: {digest} != {expected}")
        verified[str(relative)] = {"sha256": digest, "verified": True}
    return verified


def run_checked(argv, scratch, env, label, *, require_quiet=True):
    result = subprocess.run(argv, cwd=scratch, env=env, text=True, capture_output=True, timeout=60)
    if result.returncode or (require_quiet and result.stderr):
        raise ValueError(f"{label} exited {result.returncode} with diagnostics:\n{result.stdout}{result.stderr}")
    return result


def find_compiler(scratch, env):
    compiler = shutil.which("clang++")
    if compiler is None:
        raise ValueError("clang++ was not found on PATH")
    if sys.platform == "darwin" and compiler == "/usr/bin/clang++":
        # xcrun may print Xcode launcher diagnostics even when the lookup
        # succeeds. Only the actual compiler and tests must be silent on stderr.
        compiler = run_checked(
            ["xcrun", "--find", "clang++"], scratch, env, "Find clang++", require_quiet=False
        ).stdout.strip()
        if not env.get("SDKROOT"):
            env["SDKROOT"] = run_checked(
                ["xcrun", "--sdk", "macosx", "--show-sdk-path"], scratch, env, "Find macOS SDK",
                require_quiet=False,
            ).stdout.strip()
    return compiler


def verify_dependencies(scratch, source, headers, sdk_root):
    depfile = (scratch / "host-test.d").read_text(encoding="utf-8").replace("\\\n", "")
    target, separator, dependencies = depfile.partition(":")
    if not separator or target != "host-test":
        raise ValueError(f"Unexpected compiler dependency target for {source}: {target!r}")
    actual = {(scratch / path).resolve() for path in shlex.split(dependencies)}
    if sys.platform == "darwin" and sdk_root:
        # Apple Clang records its target SDK metadata even with -MMD.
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


def run_suite(compiler, name, headers, scratch, env):
    source = Path(f"tools/test-m9-{name}-host.cpp")
    reference, *dependencies = (DRIVERS / path for path in headers)
    # In-tree relative includes (including RetainedPageTables.h) resolve from
    # their includer's directory, so only the target directory and shared
    # driver include directory need explicit compiler search paths.
    includes = (reference.parent, DRIVERS / "include")
    include_args = [arg for path in includes for arg in ("-I", str((ROOT / path).resolve()))]
    compiled = run_checked(
        [compiler, *FLAGS, *include_args, str(ROOT / source), "-o", "host-test"],
        scratch, env, f"Compile {source}",
    )
    verify_dependencies(scratch, source, (reference, *dependencies), env.get("SDKROOT"))
    executed = run_checked(["./host-test"], scratch, env, f"Run {source}")
    cases = parse_cases(executed.stdout, source)
    return {
        "source": str(source),
        "reference_header": str(reference),
        "reference_dependencies": [str(path) for path in dependencies],
        "include_dirs": [str(path) for path in includes],
        "compile_exit_code": compiled.returncode,
        "run_exit_code": executed.returncode,
        "test_count": len(cases),
        "verdict": "PASS",
        "cases": cases,
    }


def main():
    try:
        if set(PINS) != {header for headers in SUITES.values() for header in headers}:
            raise ValueError("Compiler dependency lists and SHA-256 pins must cover the same headers")
        integrity = verify_headers()
        env = os.environ.copy()
        for name in ("CPATH", "CPLUS_INCLUDE_PATH", "C_INCLUDE_PATH", "OBJC_INCLUDE_PATH"):
            env.pop(name, None)
        with tempfile.TemporaryDirectory(prefix="m9-startup-audio-rpm-", dir="/tmp") as directory:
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
        print(f"M9 startup/audio/RPM host verification failed: {error}", file=sys.stderr)
        return 1

    for suite in suites.values():
        print(f"{suite['source']} {suite['verdict']} ({suite['test_count']} cases)")
    print(f"{count} cases passed; {len(integrity)} reference SHA-256 pins verified")
    print(f"{sha256(data)}  {REPORT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
