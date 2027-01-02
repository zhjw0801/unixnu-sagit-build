#!/usr/bin/env python3
"""Verify the M9 evidence snapshot and run the reference host tests."""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
REFERENCE = Path("../ref-mc-xiaoxiao")
BATTERY = REFERENCE / "drivers/power/QcomBattery"
REPORT = ROOT / "reports/m9-sagit-driver-blueprint-20270101.json"
COMPILE_FLAGS = ("-std=c++17", "-Wall", "-Wextra")
TEST_DRIVERS = (
    "drivers/display/PMI8998WLED",
    "drivers/gpu/QcomGPU",
    "drivers/audio/QcomAudio",
)
SOURCE_SUFFIXES = {".c", ".cc", ".cpp", ".cxx", ".C"}
MAIN = re.compile(r"^\s*(?:int|auto)\s+main\s*\(", re.MULTILINE)

# SHA-256 pins for the blueprint's source links and the battery host fixtures.
SOURCE_PINS = {
    "../docs/mi6-device-inventory.txt": "fcaf3f4d011f7685f828f9e6930f76ddd8a608ef1411ee8b81afaf58a94ca7b9",
    "../ref-mc-xiaoxiao/README.md": "da63b53b6d0a9db3c91bfc4ee53b6a7463c402db23d29241eb4e608bbdb8b358",
    "../ref-mc-xiaoxiao/boards/xiaomi/sagit/board.dts": "e0bffa58a9756d211e37ff254528ffd1b83cbf93e522c03bec9a1c8adcf12002",
    "../ref-mc-xiaoxiao/boards/xiaomi/sagit/board.toml": "50b068be64cd6b5c74e571289d47d2a4458acb3c50186db84d5823b934987703",
    "../ref-mc-xiaoxiao/boards/xiaomi/sagit/gpu-firmware.json": "2f4cd66664add5aa6bddd18d46f42f3b77556606011f393b228e3b0c37dcfd03",
    "../ref-mc-xiaoxiao/boards/xiaomi/sagit/handoff/display.json": "d2680921fca2a30307fc3a95c743e66388ba6e68f8877ee40b1e43e2f16f8113",
    "../ref-mc-xiaoxiao/boards/xiaomi/sagit/handoff/gpu.json": "43f61502cecdd1c7394cde7ad984dce2777116a4ef0397d29043e653a1804774",
    "../ref-mc-xiaoxiao/boards/xiaomi/sagit/handoff/touch.json": "b8d5dad827a69352771193cfc750cb67c5d8be762cdea269ff40dd41d413abb0",
    "../ref-mc-xiaoxiao/drivers/audio/QcomAudio/ADSPProtocol.h": "c74740badc5b46a64c714e26434e0e8821d402433dedb88fd77654445550c972",
    "../ref-mc-xiaoxiao/drivers/audio/QcomAudio/Info.plist": "fe5328cbb371e52038f727a1201107200c965179f4bc6ef2ef30de89ea35bab3",
    "../ref-mc-xiaoxiao/drivers/audio/QcomAudio/QcomADSP.cpp": "2574154f7fca9df26bf1a1a58bec0ebeae8ed20ed4990cc2fb9c7189d19ff0d1",
    "../ref-mc-xiaoxiao/drivers/audio/QcomAudio/QcomAudio.cpp": "28c6780279bc3c703fecda07558de3a3e0cb1696ebd2f25587f1b8a824ee0c17",
    "../ref-mc-xiaoxiao/drivers/bus/QcomSPMI/QcomPMICRTC.cpp": "44f8e8e60dbd66e7b573f1f248c576110b6f297f850b3a9831e75782beb038df",
    "../ref-mc-xiaoxiao/drivers/clock/QcomGCC/GCCRegisters.h": "360eff78e650570fae88c483286e27c5c15dc32a898868c0d9c5d902d29291aa",
    "../ref-mc-xiaoxiao/drivers/clock/QcomGCC/Info.plist": "c4994a9851f5d9441ebcb9ac77142556aa05b95ac5b657b8249e2c97358789a9",
    "../ref-mc-xiaoxiao/drivers/clock/QcomGPUCC/ClockTables.h": "38bc0c77d4c295c84f23e93f9b60933b5d83701e0809198109abfc04785897c5",
    "../ref-mc-xiaoxiao/drivers/clock/QcomGPUCC/Info.plist": "86752044078abc2a68ac19d1943aef635b02479a16e33883bcb43d1e9ed8f586",
    "../ref-mc-xiaoxiao/drivers/clock/QcomMMCC/ClockTables.h": "ad9682b6bb8dd6da1a22894edbd77a9d7d9d8339f84afda8d5b95d7935b06838",
    "../ref-mc-xiaoxiao/drivers/clock/QcomMMCC/Info.plist": "076571b647253c0bc81ba6e83a0980c2f959658e335ba6c3a8abfdc69d5c7336",
    "../ref-mc-xiaoxiao/drivers/clock/QcomOSM/Info.plist": "6542b75d30009fac39d85023a4ef7a0eae1f183f9c9ad075d27e94f86c6a0c14",
    "../ref-mc-xiaoxiao/drivers/clock/QcomOSM/QcomOSM.cpp": "241cd5e00aee5725be6c5b71af2bef017453d0ff7dc69a513a84f74690a29817",
    "../ref-mc-xiaoxiao/drivers/display/PMI8998WLED/PMI8998WLED.cpp": "fbe25f23823046b34a2448c2871b4c6e19a920cdb57741a96fd523b07f041dd4",
    "../ref-mc-xiaoxiao/drivers/display/PMI8998WLED/PMI8998WLEDHardware.h": "6f9edc373183e1f5a1e60cee7e34fbf37063ce89b08290c6c9ae28dbeb32af9e",
    "../ref-mc-xiaoxiao/drivers/gpu/QcomGPU/AdrenoFirmware.h": "6645894c51836452ee8aa92e90244fabbe4e972ba81fa8152c7865e01e126a1a",
    "../ref-mc-xiaoxiao/drivers/gpu/QcomGPU/AdrenoStartup.h": "ac94d77fb84d4a1a6eee3e73b46369cfdf10ef3263cdae30ddedf584d3909d5a",
    "../ref-mc-xiaoxiao/drivers/gpu/QcomGPU/Info.plist": "864c001af84c19830332a29bea58e7ae0e670a75a0eba42872988bc775e0cd36",
    "../ref-mc-xiaoxiao/drivers/power/QcomBattery/Info.plist": "dbdf36a05e90c3cc1245346b43137d38f8de2c1bc92b1709a6ddb0f3fdeb41aa",
    "../ref-mc-xiaoxiao/drivers/power/QcomBattery/PMI8998Battery.h": "b4ba48465a12b0776a0f06d156fc93ce0d9df9b624ff2802fb0ec51bf49dae5c",
    "../ref-mc-xiaoxiao/drivers/power/QcomBattery/PMI8998Charger.h": "8337c48e702a8a56371920f969399c0e1c03453ac1775742243dc0b03576a775",
    "../ref-mc-xiaoxiao/drivers/power/QcomBattery/PMI8998Input.h": "359f0a8a887c33bd2688f74f4b002c417a8050015fec46d971204f5b553a43ee",
    "../ref-mc-xiaoxiao/drivers/power/QcomBattery/QcomBattery.cpp": "9366499f5fa7d4f106449512ac2c92c00594939a75d8f03d047e1491e186671c",
    "../ref-mc-xiaoxiao/drivers/power/QcomBattery/tests/charger_test.cpp": "6cc0df776cfd5e3f50e463cd95064b37d6cd4864ee4a8f53337107daa7232415",
    "../ref-mc-xiaoxiao/drivers/power/QcomBattery/tests/runtime_test.cpp": "1f01c2103c817a6ed2fa52348d9225fd4dc6be50f64dbccdd1df2ce11cae4ca2",
    "../ref-mc-xiaoxiao/drivers/power/QcomBattery/tests/shim/IOKit/IOLib.h": "4175c671e0c924a487e1046784ec5520c95283b3e3c2677bac4b144f772be7ca",
    "../ref-mc-xiaoxiao/drivers/power/QcomBattery/tests/shim/IOKit/IOTimerEventSource.h": "4175c671e0c924a487e1046784ec5520c95283b3e3c2677bac4b144f772be7ca",
    "../ref-mc-xiaoxiao/drivers/power/QcomBattery/tests/shim/IOKit/IOUserClient.h": "4175c671e0c924a487e1046784ec5520c95283b3e3c2677bac4b144f772be7ca",
    "../ref-mc-xiaoxiao/drivers/power/QcomBattery/tests/shim/IOKit/pwr_mgt/IOPM.h": "4175c671e0c924a487e1046784ec5520c95283b3e3c2677bac4b144f772be7ca",
    "../ref-mc-xiaoxiao/drivers/power/QcomBattery/tests/shim/IOKit/pwr_mgt/IOPMPowerSource.h": "4175c671e0c924a487e1046784ec5520c95283b3e3c2677bac4b144f772be7ca",
    "../ref-mc-xiaoxiao/drivers/power/QcomBattery/tests/shim/KernelShim.h": "f9827961f8df6cec00018d11d667c78bd95d658a6a5da61b3b1d01142c32d965",
    "../ref-mc-xiaoxiao/drivers/power/QcomBattery/tests/shim/QcomSPMI.h": "4175c671e0c924a487e1046784ec5520c95283b3e3c2677bac4b144f772be7ca",
    "../ref-mc-xiaoxiao/drivers/power/QcomBattery/tests/shim/kern/clock.h": "4175c671e0c924a487e1046784ec5520c95283b3e3c2677bac4b144f772be7ca",
    "../ref-mc-xiaoxiao/drivers/power/QcomBattery/tests/shim/libkern/c++/OSBoolean.h": "4175c671e0c924a487e1046784ec5520c95283b3e3c2677bac4b144f772be7ca",
    "../ref-mc-xiaoxiao/drivers/power/QcomBattery/tests/shim/libkern/c++/OSNumber.h": "4175c671e0c924a487e1046784ec5520c95283b3e3c2677bac4b144f772be7ca",
    "../ref-mc-xiaoxiao/drivers/power/QcomRPM/Info.plist": "e29511374c73d4bd2964918befbb049927b6790514741a86c5fafe7446daa705",
    "../ref-mc-xiaoxiao/drivers/power/QcomRPM/RPMClockHandoff.h": "c26c23c59e8b73b42f2b5932ea460a05a8aead56a56ea53f19855d3d530b9a2c",
    "../ref-mc-xiaoxiao/drivers/power/QcomRPM/RPMInterconnect.h": "0af34679e8409169f3aa2d01044442cf3569c6c37d8adb40e0bf8cc8c869015c",
    "../ref-mc-xiaoxiao/drivers/power/QcomRPM/RPMRegulators.h": "e1e546ab5d922d90e344c11656e2e7d6eb073d1b5ef081b4f1f5d8b81e9f7eae",
    "../ref-mc-xiaoxiao/drivers/power/QcomRPM/RPMResourceHandoff.h": "51f2e8c9a22720962caf3941bc1829f77c09e90e2de174d6f409ac2166ac9cf4",
    "../ref-mc-xiaoxiao/firmware/ios/22H374-j171ap/abi/apple-audio2-abi.json": "37136bae85b127104c4ea1afbcc872565ade0cbce936d19a1c23fe5f6b509633",
    "../ref-mc-xiaoxiao/firmware/ios/22H374-j171ap/abi/apple-gpu-abi.json": "980e88ee6d496ba46ce8bad61c42ac166a4635b909140b8781678340ed05c652",
    "../ref-mc-xiaoxiao/firmware/ios/22H374-j171ap/abi/apple-iomapper-abi.json": "c672830c7108cb2a9906eb127ff79b297040b2175ebf714e542ae0db9c81e663",
    "../ref-mc-xiaoxiao/firmware/ios/22H374-j171ap/abi/apple-mobile-graphics-abi.json": "81e70dc16902b6b3f59f0a741dbfb678355f12e95cf6b92c1d41b1676b4d0ec2",
    "../ref-mc-xiaoxiao/firmware/ios/22H374-j171ap/abi/apple-networking-abi.json": "10489a41970aab9edfcdda8837ecc799bcc77311d90b4b4448e6d79a34356d02",
    "../ref-mc-xiaoxiao/firmware/ios/22H374-j171ap/abi/driverkit-abi.json": "81386c75acc961665979560355f5281a9bad7b96603f3909d19e67d342904ed8",
    "../ref-mc-xiaoxiao/firmware/ios/22H374-j171ap/abi/metal-plugin-abi.json": "e6219ea57f56dcccd9e082f37ed80e399a9191685168d01969cbeff594a55b59",
    "../ref-mc-xiaoxiao/firmware/ios/22H374-j171ap/drivers.json": "cef67fcf5b3c07a8695e2030e7ca2e42aba1489259db613da8d7aefb70c9f565",
    "../ref-mc-xiaoxiao/firmware/ios/22H374-j171ap/firmware.toml": "b11f2b7510580b05209a1914c53aafb59ab5f6da90e196c2b86fb6d61f327b6e",
    "../ref-mc-xiaoxiao/firmware/ios/22H374-j171ap/models/bluetooth.json": "ec62ea2a515c54ad77a74cccb5c2eb483f22abefb858c181bf41322f5d4106e7",
    "../ref-mc-xiaoxiao/platforms/qcom/msm8998/handoff.py": "d734eea9cf2360b8b78bfd104b26fee71c282d9ff37ad1756877dca8a47f41ec",
    "../ref-mc-xiaoxiao/platforms/qcom/msm8998/soc.dtsi": "3826486691858d483f76d77c9824fe1fb688ac10f682ab4996953dc228e0061c",
    "../ref-mc-xiaoxiao/tools/dependencies.json": "18ffcdd53b3b348cc2c07bc663927fbd38ea9281a0b0b314de853a24fd9c1c5f",
    "../ref-mc-xiaoxiao/tools/project/build/bridge.py": "7b174ce254dcc116bd781e680e18ff703cd2c483bfa91012b7d5cf77660107a4",
    "../ref-mc-xiaoxiao/tools/project/build/drivers.py": "846b2a8801d822768ed622b2cfca47b61b9303a3841579441a99e1692d261766",
    "../ref-mc-xiaoxiao/tools/project/build/gpu.py": "673617ff2f657331c689a00fbc2b1758a0958d8c80d0c8d738fc042a4e5c10c8",
    "../ref-mc-xiaoxiao/tools/project/tests/test_battery_control.py": "92d1371aedc21865243c32c6e8b5af7af9407cbd1be4200de22d8b845514651b",
    "../unixnu-src/docs/devices/gts7xlwifi.md": "cc1d9d3bbb12b506e8273b30c0429d5ff9df8c4ac758a1dfff3a4e87ea68b602",
    "../unixnu-src/drivers/Adreno740/NativeAdrenoGmuConfig.cpp": "b9ba364145169828cf4c743ea8807f536213878f655ae1351334681e35ddf458",
    "../unixnu-src/drivers/Adreno740/README.md": "9b2550cc695bdea751e70f65c868980b42d83c0b6fc7907cbe03305e64f2be61",
    "../unixnu-src/drivers/AdrenoMetal/README.md": "10493032904f4ed6b22adad64daeb1c4f08082b5d9c84289764234104cbd389c",
    "README.md": "e6c691492fbeae803ba42bdb7c04a7543faf239bd87b98d74b2f912bb96eb0fa",
    "docs/m7-20h392-offline-merge-plan.md": "42738a087b2a4304cfffbf4143aa40d0bb106e0d920948e18912f1f185f5f214",
    "reports/m6c-iohid-device-abi-recovery-20H392.json": "9d741d9bc06acc5523aedafccedea22844f7b78c2c99a6985eb47f8c79595b10",
    "reports/m8-pre-20h392-buttons-iohid-qemu.json": "1996f3520e2aa1e289d50bfa0db08661f13fe6e3003f4cbdba0ac3770b94d587",
    "reports/m8-pre-20h392-fb-slot-prototypes.json": "3fa79943d80f0ff5024a39cc02ef9270e5cfdcfcce90d9a1b0bfd9dbb88364c8",
    "reports/m8-pre-20h392-mobile-display-abi.json": "ee6d9e1420bf99af5de0eff93189ba61deb5c6a9c6b4a90329c3bcf915ac8b89",
    "reports/m8-pre-20h392-mobile-display-qemu-selftest.json": "23d09a9dc875f185cfd14940eabe2ccd7c11aa432e3dba7351c874879860ff62",
    "reports/m8-pre-20h392-wave3-display-kexts.json": "4056f9ed1f33d46585956d301ff962d7de116155cac32ee5b777b1e5d678151a",
    "reports/m8-pre-20h392-wave3-prelink.json": "9d48d49d641e16a1a9bb8a698bbefd4aff5d84e709913e329d96b0d3af42a682",
    "reports/m9-sagit-hardware-gaps-20270101.json": "7444e40045daac3e95f1376a21bb80f2f056acb4d283e04dc5130a4aeb7b2957",
}


def verify_sources():
    verified = {}
    for relative, expected in sorted(SOURCE_PINS.items()):
        digest = hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()
        if digest != expected:
            raise ValueError(f"SHA-256 mismatch for {relative}: {digest} != {expected}")
        verified[relative] = {"sha256": digest, "verified": True}
    return verified


def compile_test(compiler, source, includes, scratch, env):
    command = ["clang++", *COMPILE_FLAGS]
    for include in includes:
        command.extend(("-I", str(include)))
    command.extend((str(source), "-o", "host-test"))

    # Source arguments in the report are worktree-relative. Resolve them before
    # switching to the scratch directory so compiler outputs stay there.
    actual = [compiler, *COMPILE_FLAGS]
    for include in includes:
        actual.extend(("-I", str((ROOT / include).resolve())))
    actual.extend((str((ROOT / source).resolve()), "-o", "host-test"))
    result = subprocess.run(
        actual, cwd=scratch, env=env, capture_output=True, text=True, timeout=60
    )
    return {"argv": command, "exit_code": result.returncode}, result.stderr


def run_test(compiler, source, includes, scratch, env, probe_without_shim=False):
    compile_record, diagnostics = compile_test(compiler, source, includes, scratch, env)
    test = {"source": str(source), "attempts": [compile_record], "run": None}
    if probe_without_shim:
        test["standalone_without_shim"] = compile_record["exit_code"] == 0
        if compile_record["exit_code"] != 0 and "'KernelShim.h' file not found" in diagnostics:
            compile_record["missing_header"] = "KernelShim.h"
            shim = BATTERY / "tests/shim"
            test["required_include"] = str(shim)
            compile_record, diagnostics = compile_test(
                compiler, source, (shim, *includes), scratch, env
            )
            test["attempts"].append(compile_record)
    if compile_record["exit_code"] != 0:
        print(diagnostics.rstrip(), file=sys.stderr)
        test["verdict"] = "compile_failed"
        return test

    result = subprocess.run(
        ["./host-test"], cwd=scratch, env=env, capture_output=True, text=True, timeout=30
    )
    test["run"] = {"argv": ["./host-test"], "exit_code": result.returncode}
    if result.returncode == 0:
        test["run"]["stdout"] = result.stdout.rstrip("\n")
        test["verdict"] = "passed_with_reference_shim" if "required_include" in test else "passed"
    else:
        print(result.stdout + result.stderr, file=sys.stderr, end="")
        test["verdict"] = "failed"
    return test


def discover_tests(compiler, driver, scratch, env):
    folder = REFERENCE / driver
    if not (ROOT / folder).is_dir():
        raise ValueError(f"Missing reference driver directory {folder}")
    sources = sorted(
        path for path in (ROOT / folder).rglob("*")
        if path.is_file() and path.suffix in SOURCE_SUFFIXES
    )
    entry_points = [
        folder / path.relative_to(ROOT / folder) for path in sources
        if MAIN.search(path.read_text(encoding="utf-8"))
    ]
    tests = [run_test(compiler, source, (folder,), scratch, env) for source in entry_points]
    return {
        "directory": str(folder),
        "translation_units_scanned": len(sources),
        "discovery": "standalone_entry_points_found" if tests else "no_standalone_tests_found",
        "tests": tests,
    }


def main():
    try:
        source_hashes = verify_sources()
        compiler = shutil.which("clang++")
        if compiler is None:
            raise ValueError("clang++ was not found on PATH")

        with tempfile.TemporaryDirectory(prefix="m9-reference-host-", dir="/tmp") as directory:
            scratch = Path(directory)
            env = os.environ.copy()
            for name in ("CPATH", "CPLUS_INCLUDE_PATH", "C_INCLUDE_PATH", "OBJC_INCLUDE_PATH"):
                env.pop(name, None)
            env.update(LC_ALL="C", TMPDIR=directory)
            battery = [
                run_test(compiler, BATTERY / "tests/charger_test.cpp", (BATTERY,), scratch, env),
                run_test(compiler, BATTERY / "tests/runtime_test.cpp", (BATTERY,), scratch, env,
                         probe_without_shim=True),
            ]
            discovery = [discover_tests(compiler, driver, scratch, env) for driver in TEST_DRIVERS]

        tests = battery + [test for suite in discovery for test in suite["tests"]]
        passed = all(test["verdict"] in {"passed", "passed_with_reference_shim"} for test in tests)
        report = {
            "schema_version": 1,
            "reference_repo": "ref-mc-xiaoxiao",
            "reference_os_target": "22H374-j171ap",
            "our_os_target": "20H392-d20ap",
            "real_device_verified_in_20h392": False,
            "device_booted": False,
            "source_integrity": source_hashes,
            "battery_tests": battery,
            "driver_test_discovery": discovery,
            "host_tests_passed": passed,
        }
        data = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode("utf-8")
        REPORT.write_bytes(data)
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        print(f"M9 host verification failed: {error}", file=sys.stderr)
        return 1

    for test in tests:
        print(f"{Path(test['source']).name} {test['verdict']}")
    for suite in discovery:
        print(f"{Path(suite['directory']).name} {suite['discovery']}")
    print(f"Verified {len(source_hashes)} SHA-256 pins")
    print(f"{hashlib.sha256(data).hexdigest()}  {REPORT.relative_to(ROOT)}")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
