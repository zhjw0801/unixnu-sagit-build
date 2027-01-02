#!/usr/bin/env python3
"""Exercise the portable buttons ABI and record a read-only GOP source audit."""

import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
GOP = "../unixnu-src/drivers/GopFramebuffer"
REPORT = ROOT / "reports/m8-pre-display-buttons-host.json"
SANITIZERS = [
    "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
    "-fno-sanitize-recover=all", "-fno-omit-frame-pointer",
]

C_ABI = r"""
#include "SagitButtons.h"

int test_c_abi(void)
{
    SagitButtons state;
    const SagitButtonsConfig config = SAGIT_BUTTONS_DEFAULT_CONFIG;
    size_t size = 0;
    sagit_buttons_init(&state, &config);
    return sagit_buttons_descriptor(&size) != NULL && size != 0 &&
           sagit_buttons_update(&state, 1, 1, 0, 0) == 0 &&
           sagit_buttons_update(&state, 1, 1, 0, 0) ==
               sagit_buttons_build_report(SAGIT_BUTTONS_POWER) &&
           sagit_buttons_force_release(&state) == 0;
}
"""

HARNESS = r"""
#include "SagitButtons.h"

#include <cassert>
#include <cstdio>
#include <vector>

extern "C" int test_c_abi(void);

static_assert(SAGIT_BUTTONS_PON_PPID == 0x008 && SAGIT_BUTTONS_GPIO6_PPID == 0x0c5);
static_assert(SAGIT_BUTTONS_RT_STS == 0x10);

constexpr uint8_t home = SAGIT_BUTTONS_HOME;
constexpr uint8_t power = SAGIT_BUTTONS_POWER;
constexpr uint8_t up = SAGIT_BUTTONS_VOL_UP;
constexpr uint8_t down = SAGIT_BUTTONS_VOL_DOWN;

struct Buttons {
    SagitButtons state;

    explicit Buttons(const SagitButtonsConfig *config = nullptr)
    {
        sagit_buttons_init(&state, config);
    }

    uint8_t sample(uint8_t pon = 0, uint8_t gpio6 = 1, uint8_t hint = 0,
                   uint64_t ms = 0)
    {
        return sagit_buttons_update(&state, pon, gpio6, hint, ms);
    }
};

void single_key(uint8_t pon, uint8_t gpio6, uint8_t report)
{
    Buttons buttons;
    assert(buttons.sample(0xfc, 0xff) == 0);
    assert(buttons.sample(pon, gpio6) == 0);
    assert(buttons.sample(pon, gpio6) == report);
    assert(buttons.sample() == report);
    assert(buttons.sample() == 0);
}

void sample_debounce()
{
    SagitButtonsConfig config = SAGIT_BUTTONS_DEFAULT_CONFIG;
    config.debounce_samples = 3;
    Buttons buttons(&config);
    assert(buttons.sample(1) == 0); // Isolated Power spike.
    assert(buttons.sample() == 0);
    assert(buttons.sample(1) == 0);
    assert(buttons.sample(3) == 0); // RESIN noise does not interrupt Power.
    assert(buttons.sample(1) == power);
    assert(buttons.sample() == power);
    assert(buttons.sample(1) == power); // Isolated release spike.
    assert(buttons.sample() == power);
    assert(buttons.sample() == power);
    assert(buttons.sample() == 0);
}

void timed_debounce()
{
    SagitButtonsConfig config = SAGIT_BUTTONS_DEFAULT_CONFIG;
    config.debounce_ms = 10;
    Buttons buttons(&config);
    assert(buttons.sample(1, 1, 0, 100) == 0);
    assert(buttons.sample(0, 1, 0, 150) == 0); // Time alone cannot pass.
    assert(buttons.sample(1, 1, 0, 151) == 0);
    assert(buttons.sample(1, 1, 0, 151) == 0); // Count alone cannot pass.
    assert(buttons.sample(1, 1, 0, 160) == 0);
    assert(buttons.sample(1, 1, 0, 161) == power);
    assert(buttons.sample(0, 1, 0, 180) == power);
    assert(buttons.sample(0, 1, 0, 189) == power);
    assert(buttons.sample(0, 1, 0, 190) == 0);
}

void configurable_polarity()
{
    SagitButtonsConfig config = SAGIT_BUTTONS_DEFAULT_CONFIG;
    config.debounce_samples = 1;
    config.active_low_mask = power | down;
    config.home_chord_mask = 0;
    Buttons buttons(&config);
    assert(buttons.sample(3, 0) == 0);
    assert(buttons.sample(2, 0) == power);
    assert(buttons.sample(1, 0) == down);
    assert(buttons.sample(3, 1) == up);
    assert(buttons.sample(0, 1) == (power | up | down));
    assert(buttons.sample(3, 0) == 0);
}

void home_short_chord()
{
    Buttons buttons;
    assert(buttons.sample(0, 0) == 0);
    assert(buttons.sample(0, 0) == up);
    assert(buttons.sample(2, 0) == up);
    assert(buttons.sample(2, 0) == home);
    assert(buttons.sample(2, 1) == home);
    assert(buttons.sample(2, 1) == 0); // Staggered release must not emit down.
    assert(buttons.sample(2, 0) == 0);
    assert(buttons.sample(2, 0) == 0); // Repressing one chord member cannot retrigger.
    assert(buttons.sample() == 0);
    assert(buttons.sample() == 0);
    assert(buttons.sample(2, 0) == 0);
    assert(buttons.sample(2, 0) == home);
    assert(buttons.sample() == home);
    assert(buttons.sample() == 0);
}

void home_configurable_hold()
{
    SagitButtonsConfig config = SAGIT_BUTTONS_DEFAULT_CONFIG;
    config.debounce_samples = 1;
    config.home_chord_mask = power | down;
    config.home_hold_ms = 30;
    Buttons buttons(&config);
    assert(buttons.sample(3, 1, 0, 5) == 0);
    assert(buttons.sample(0, 1, 0, 34) == 0); // Release before hold threshold.
    assert(buttons.sample(3, 1, 0, 35) == 0);
    assert(buttons.sample(3, 0, 0, 64) == up);
    assert(buttons.sample(3, 0, 0, 65) == (up | home));
    assert(buttons.sample(1, 0, 0, 66) == up); // Non-members remain independent.
    assert(buttons.sample(0, 1, 0, 67) == 0);
    assert(buttons.sample(1, 1, 0, 68) == power);
    assert(buttons.sample(0, 1, 0, 69) == 0);
}

void home_independent_hint()
{
    Buttons buttons;
    assert(buttons.sample(0, 1, 1) == 0);
    assert(buttons.sample() == 0);
    assert(buttons.sample(0, 1, 1) == 0);
    assert(buttons.sample(0, 1, 1) == home);
    assert(buttons.sample(2, 0, 1) == home);
    assert(buttons.sample(2, 0, 1) == home);
    assert(buttons.sample(2, 0) == home);
    assert(buttons.sample(2, 0) == home); // The chord still independently owns Home.
    assert(buttons.sample() == home);
    assert(buttons.sample() == 0);
    assert(buttons.sample(0, 1, 1) == 0);
    assert(buttons.sample(0, 1, 1) == home);
    assert(buttons.sample() == home);
    assert(buttons.sample() == 0);
}

void force_release()
{
    SagitButtonsConfig config = SAGIT_BUTTONS_DEFAULT_CONFIG;
    config.home_chord_mask = 0;
    config.debounce_samples = 0; // Explicit zero selects the two-sample default.
    Buttons buttons(&config);
    assert(buttons.sample(3, 0, 1) == 0);
    assert(buttons.sample(3, 0, 1) == (home | power | up | down));
    assert(sagit_buttons_force_release(&buttons.state) == 0);
    assert(buttons.sample(3, 0, 1) == 0);
    assert(buttons.sample(3, 0, 1) == 0);
    assert(buttons.sample() == 0); // A single idle glitch must not rearm.
    assert(buttons.sample(3, 0, 1) == 0);
    assert(buttons.sample(3, 0, 1) == 0);
    assert(buttons.sample(3, 1, 1) == 0);
    assert(buttons.sample(3, 1, 1) == 0); // Release only Vol-Up.
    assert(buttons.sample(3, 0, 1) == 0);
    assert(buttons.sample(3, 0, 1) == up);
    assert(buttons.sample() == up);
    assert(buttons.sample() == 0);
    assert(buttons.sample(3, 0, 1) == 0);
    assert(buttons.sample(3, 0, 1) == (home | power | up | down));
}

void force_release_chord()
{
    Buttons buttons;
    assert(buttons.sample(3, 0) == 0);
    assert(buttons.sample(3, 0) == (power | home));
    assert(sagit_buttons_force_release(&buttons.state) == 0);
    assert(sagit_buttons_force_release(&buttons.state) == 0);
    assert(buttons.sample(3, 0) == 0);
    assert(buttons.sample(3, 0) == 0);
    assert(buttons.sample() == 0);
    assert(buttons.sample() == 0);
    assert(buttons.sample(3, 0) == 0);
    assert(buttons.sample(3, 0) == (power | home));
}

void descriptor()
{
    size_t length = 0;
    const uint8_t *data = sagit_buttons_descriptor(&length);
    assert(data && data == sagit_buttons_descriptor(nullptr) && length > 0);

    unsigned page = 0, report_size = 0, report_count = 0, report_bits = 0;
    unsigned minimum = 2, maximum = 2, collections = 0, depth = 0;
    std::vector<unsigned> usages, fields;
    for (size_t i = 0; i < length;) {
        const uint8_t prefix = data[i++];
        const unsigned width = (prefix & 3) == 3 ? 4 : prefix & 3;
        assert(prefix != 0xfe && width <= length - i);
        unsigned value = 0;
        for (unsigned byte = 0; byte < width; ++byte)
            value |= unsigned(data[i++]) << (8 * byte);
        switch (prefix & 0xfc) {
        case 0x04: page = value; break;
        case 0x08: usages.push_back(value); break;
        case 0x14: minimum = value; break;
        case 0x24: maximum = value; break;
        case 0x74: report_size = value; break;
        case 0x94: report_count = value; break;
        case 0xa0:
            assert(page == 0x0c && value == 1 && depth == 0 &&
                   usages == std::vector<unsigned>{1});
            ++collections;
            ++depth;
            break;
        case 0x80:
            assert(page == 0x0c && depth == 1 && report_size == 1 &&
                   report_count == 4 && minimum == 0 && maximum == 1);
            if (report_bits == 0) {
                assert(value == 2 && usages.size() == report_count);
                fields = usages;
            } else {
                assert(report_bits == 4 && value == 3 && usages.empty());
            }
            report_bits += report_size * report_count;
            break;
        case 0xc0:
            assert(depth == 1 && width == 0 && report_bits == 8);
            --depth;
            break;
        default: assert(false); // Includes Report ID and unexpected main items.
        }
        if ((prefix & 0x0c) == 0) // HID local items reset at each main item.
            usages.clear();
    }
    assert(depth == 0 && collections == 1 && report_bits == 8);
    assert((fields == std::vector<unsigned>{0x40, 0x30, 0xe9, 0xea}));
    assert(home == (1u << 0) && power == (1u << 1) &&
           up == (1u << 2) && down == (1u << 3));
}

int main()
{
    single_key(1, 0xff, power); std::puts("PASS power");
    single_key(2, 0xff, down); std::puts("PASS volume_down_resin");
    single_key(0xfc, 0xfe, up); std::puts("PASS volume_up_active_low");
    sample_debounce(); std::puts("PASS debounce_samples");
    timed_debounce(); std::puts("PASS debounce_ms");
    configurable_polarity(); std::puts("PASS configurable_polarity");
    home_short_chord(); std::puts("PASS home_short_chord");
    home_configurable_hold(); std::puts("PASS home_configurable_hold");
    home_independent_hint(); std::puts("PASS home_independent_hint");
    force_release(); std::puts("PASS force_release_multikey");
    force_release_chord(); std::puts("PASS force_release_chord");
    descriptor(); std::puts("PASS hid_descriptor");
    for (unsigned mask = 0; mask < 256; ++mask)
        assert(sagit_buttons_build_report(static_cast<uint8_t>(mask)) == (mask & 0x0f));
    std::puts("PASS report_builder");
    assert(test_c_abi());
    std::puts("PASS c_abi");
}
"""


def evidence(path, *snippets):
    """Record current line numbers and literal excerpts for reviewed code."""
    lines = (ROOT / path).read_text(encoding="utf-8").splitlines()
    result = []
    for snippet in snippets:
        fragments = snippet.splitlines()
        matches = [
            i for i in range(len(lines) - len(fragments) + 1)
            if all(fragment in lines[i + j] for j, fragment in enumerate(fragments))
        ]
        if not matches:
            raise ValueError(f"{path}: missing source evidence for {snippet!r}")
        for start in matches:
            result.extend({"line": i + 1, "code": lines[i].strip()}
                          for i in range(start, start + len(fragments)))
    return {"path": path, "excerpts": result}


def audit_gop():
    display = f"{GOP}/NativeLegacyDisplay.cpp"
    abi = f"{GOP}/OriginalMobileFramebufferABI.h"
    board = "rebased/0059-sagit-mdss-display-probe.patch"
    width, height, depth, stride = 1080, 1920, 32, 4320
    length = stride * height
    return {
        "scope": "Static source audit and split-out fence harness on the host",
        "sagit": {
            "physical_base": "0x9d400000", "width": width, "height": height,
            "bits_per_pixel": depth, "stride_bytes": stride, "mapping_bytes": length,
            "mapping_bytes_hex": hex(length), "vsync_boot_arg": "vsync=<Hz>",
        },
        "geometry": {
            "matches_scalar_guards": (
                0 < width <= 16384 and 0 < height <= 16384 and depth == 32
                and width * 4 <= stride <= (2**64 - 1) // height
            ),
            "mapping_conditions": (
                "offline-legacy-gop=1; successful PE_current_console with zero rotation; "
                "provider memory index 0 gives a nonzero virtual address, physical base "
                "0x9d400000 and exactly 8294400 bytes; installed dimensions round-trip "
                "and the mapping observer accepts it. Optional default-surface setup "
                "must also succeed when enabled."
            ),
            "evidence": evidence(
                display,
                'PE_parse_boot_argn("offline-legacy-gop",&enabled,sizeof(enabled));\n'
                "if(enabled!=1)return false;",
                "!provider || PE_current_console(&video) || !video.v_baseAddr",
                "!video.v_width || !video.v_height || video.v_depth!=32 || video.v_rotate",
                "video.v_width>16384 || video.v_height>16384 || video.v_rowBytes<video.v_width*4",
                "video.v_rowBytes>UINT64_MAX/video.v_height",
                "provider->mapDeviceMemoryWithIndex(0,kIOMapInhibitCache)",
                "mapping->getVirtualAddress() && mapping->getPhysicalAddress()==video.v_baseAddr",
                "mapping->getLength()==video.v_rowBytes*video.v_height",
                "installBootDimensions((uint32_t)video.v_width,(uint32_t)video.v_height)",
                "valid=width==video.v_width && height==video.v_height",
                "valid=native_legacy_gop_mapping_observed(this,bootMapping,width,height)",
                "if(valid)valid=installDefaultSurface(width,height)",
                "if(!native_legacy_copy_pixels(reinterpret_cast<volatile void *>(bootMapping->getVirtualAddress())\n"
                "bootMapping->getLength(),video.v_rowBytes,reinterpret_cast<const void *>(source->getVirtualAddress()),",
            ),
            "board_evidence": evidence(
                board,
                "SAGIT_DISP_FB_PA           0x9d400000UL",
                "SAGIT_DISP_FB_WIDTH        1080U",
                "SAGIT_DISP_FB_HEIGHT       1920U",
                "SAGIT_DISP_FB_ROWBYTES     4320U",
                "SAGIT_DISP_FB_SIZE         0x007e9000UL",
                "GOP framebuffer 0x9d400000, 1080x1920 BGRA",
            ),
        },
        "vsync": {
            "finding": (
                "The default weak refresh provider reads vsync=<Hz> into a zero-initialized "
                "unsigned. The software timer requires 1–240 Hz, a primary mapped display, "
                "a work loop and a registered vsync client. Its cadence is 1000000000/hz ns. "
                "The primary flag comes from v_display==1. The refresh-attribute override "
                "applies only above 60 Hz through 240 Hz. No board refresh rate was assumed."
            ),
            "evidence": evidence(
                display,
                '__attribute__((weak)) unsigned native_legacy_refresh_hz(void)',
                'unsigned hz=0;PE_parse_boot_argn("vsync",&hz,sizeof(hz));return hz;',
                "primary=video.v_display==1",
                "if(!hz || hz>240 || !primary || !bootMapping || vsyncTimer)return;",
                "loop->addEventSource(timer)!=kIOReturnSuccess",
                "nanoseconds_to_absolutetime(1000000000ull/hz,&vsyncInterval)",
                "if(!vsyncTimer || vsyncArmed || !vsyncWanted())return;",
                "if(!vsyncWanted()){native_legacy_vsync_observed(2,vsyncHz);return;}",
                "native_legacy_vsync_notify(this,now,mach_continuous_time(),vsyncInterval);",
                "if(hz<=60 || hz>240)return true;",
            ),
        },
        "abi": {
            "finding": (
                "The header declares the supplied iOS17 family layout, "
                "getDisplayDimensions(uint32_t *, uint32_t *) and the 136/144-byte "
                "IOService/IOMobileFramebuffer size assertions. The display uses the "
                "dimensions contract with uint32_t values. Binary compatibility with "
                "the target kernel and an actual Mi 6 boot were not exercised."
            ),
            "evidence": evidence(
                abi,
                "Experimental binary dispatch layout for the exact supplied iOS17 family.",
                "virtual void getDisplayDimensions(uint32_t *, uint32_t *) = 0;",
                "static_assert(sizeof(IOService)==136 && sizeof(IOMobileFramebuffer)==144);",
            ),
        },
    }


def run(argv, env, work, commands, env_overrides=None):
    label = [arg.replace(str(work), "<tmp>") for arg in argv]
    print(shlex.join(label), flush=True)
    result = subprocess.run(
        argv, cwd=ROOT, env=env, check=False, capture_output=True, text=True,
    )
    entry = {"argv": label, "exit_code": result.returncode}
    if env_overrides:
        entry["environment"] = env_overrides
    for stream in ("stdout", "stderr"):
        output = getattr(result, stream).replace(str(work), "<tmp>").rstrip()
        if output:
            if stream == "stdout" or result.returncode:
                entry[stream] = output
            print(output, file=sys.stderr if stream == "stderr" else sys.stdout)
    commands.append(entry)
    print(f"exit {result.returncode}", flush=True)
    return entry


def main():
    commands = []
    cases = []
    report = {"commands": commands, "buttons_cases": cases}
    output_dir = os.environ.get("SAGIT_BUTTONS_OUTPUT_DIR")
    report_path = Path(output_dir).resolve() / REPORT.name if output_dir else REPORT
    work_root = report_path.parent if output_dir else ROOT
    with tempfile.TemporaryDirectory(prefix=".sagit-buttons-", dir=work_root) as directory:
        work = Path(directory)
        env = dict(os.environ, TMPDIR=str(work), CLANG_MODULE_CACHE_PATH=str(work / "clang-cache"))
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        (work / "c-abi.c").write_text(C_ABI, encoding="utf-8")
        (work / "harness.cpp").write_text(HARNESS, encoding="utf-8")
        c_build = run([
            "clang", "-std=c11", *SANITIZERS, "-I", "drivers",
            str(work / "c-abi.c"), "-c", "-o", str(work / "c-abi.o"),
        ], env, work, commands)
        if c_build["exit_code"] == 0:
            cpp_build = run([
                "clang++", "-std=c++17", *SANITIZERS, "-I", "drivers",
                "drivers/SagitButtons.cpp", str(work / "harness.cpp"),
                str(work / "c-abi.o"), "-o", str(work / "test-buttons"),
            ], env, work, commands)
            if cpp_build["exit_code"] == 0:
                test = run([str(work / "test-buttons")], env, work, commands)
                cases.extend(line[5:] for line in test.get("stdout", "").splitlines()
                             if line.startswith("PASS "))

        fence = run(["python3", f"{GOP}/Test/check-fence-wait.py"],
                    dict(env, CXX="clang++"), work, commands, {"CXX": "clang++"})
        try:
            audit = audit_gop()
        except (OSError, ValueError) as error:
            audit = {"error": str(error)}
            print(error, file=sys.stderr)

        report["buttons_cases_passed"] = len(cases)
        report["gop_framebuffer"] = audit
        report["fence_wait_exit_code"] = fence["exit_code"]
        report["passed"] = (
            len(cases) == 14 and all(command["exit_code"] == 0 for command in commands)
            and audit.get("geometry", {}).get("matches_scalar_guards", False)
        )
        staged_report = work / REPORT.name
        staged_report.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n",
                                 encoding="utf-8")
        staged_report.replace(report_path)

    display_path = report_path if output_dir else REPORT.relative_to(ROOT)
    print(f"{len(cases)} button/HID cases passed; report {display_path}")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
