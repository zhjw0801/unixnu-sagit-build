#!/usr/bin/env python3
"""Replay PM8998 register reads on the host and build the iOS ARM64 button archive."""

import hashlib
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = Path("/Volumes/BACKUP_A/sagit-20h392/offline-closure-20H392/m8-pre-gop-arm64")
ARCHIVE = "libSagitButtons.a"
ARM64 = runpy.run_path(str(ROOT / "tools/test-sagit-buttons-arm64.py"))

HARNESS = r"""
#include "SagitButtons.h"
#include <cassert>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <optional>

// PM8998 SID 0 and byte reads, from rebased/0058-sagit-spmi-touch-probe.patch.
struct SpmiFrame {
    uint8_t pon;
    uint8_t gpio6;
    bool gpio6_ok = true;

    std::optional<uint8_t> read(unsigned sid, unsigned ppid, unsigned offset) const
    {
        assert(sid == 0 && offset == 0x10);
        if (ppid == 0x008)
            return pon;
        assert(ppid == 0x0c5);
        return gpio6_ok ? std::optional<uint8_t>{gpio6} : std::nullopt;
    }
};

static uint8_t poll(SagitButtons &state, const SpmiFrame &frame, uint64_t tick,
                    uint8_t previous)
{
    const auto pon = frame.read(0, SAGIT_BUTTONS_PON_PPID, SAGIT_BUTTONS_RT_STS);
    const auto gpio6 = frame.read(0, SAGIT_BUTTONS_GPIO6_PPID, SAGIT_BUTTONS_RT_STS);
    if (!pon || !gpio6)
        return previous; // An incomplete pair must not advance debouncing.
    return sagit_buttons_update(&state, *pon, *gpio6, 0, tick);
}

int main()
{
    // Consumer Control, four one-bit fields in report order, then constant padding.
    const uint8_t expected_descriptor[] = {
        0x05, 0x0c, 0x09, 0x01, 0xa1, 0x01, 0x15, 0x00, 0x25, 0x01,
        0x75, 0x01, 0x95, 0x04, 0x09, 0x40, 0x09, 0x30, 0x09, 0xe9,
        0x09, 0xea, 0x81, 0x02, 0x95, 0x04, 0x81, 0x03, 0xc0
    };
    size_t size = 0;
    const auto *descriptor = sagit_buttons_descriptor(&size);
    assert(size == sizeof(expected_descriptor));
    assert(std::memcmp(descriptor, expected_descriptor, size) == 0);

    constexpr SpmiFrame idle{0xf0, 0xaf};
    constexpr SpmiFrame power{0xf1, 0xaf};  // PON bit 0, active high.
    constexpr SpmiFrame up{0xf0, 0xae};     // GPIO6 bit 0, active low.
    constexpr SpmiFrame down{0xf2, 0xaf};   // PON bit 1, active high.
    constexpr SpmiFrame chord{0xf2, 0xae};
    const struct {
        SpmiFrame frame;
        uint8_t report;
    } samples[] = {
        {idle, 0}, {idle, 0},
        {power, 0}, {idle, 0}, // Press bounce.
        {power, 0}, {{0xf1, 0xaf, false}, 0}, {power, 0x02}, {power, 0x02},
        {idle, 0x02}, {power, 0x02}, {idle, 0x02}, {idle, 0}, // Release bounce.
        {up, 0}, {up, 0x04}, {idle, 0x04}, {idle, 0},
        {down, 0}, {down, 0x08}, {idle, 0x08}, {idle, 0},
        {chord, 0}, {chord, 0x01}, {chord, 0x01}, // Both volume keys yield Home.
        {up, 0x01}, {up, 0}, {up, 0}, {idle, 0}, {idle, 0}, // Drain the chord.
        {up, 0}, {up, 0x04},
    };
    SagitButtons state;
    sagit_buttons_init(&state, nullptr);
    uint64_t tick = 0;
    uint8_t report = 0;
    for (const auto &sample : samples) {
        report = poll(state, sample.frame, ++tick, report);
        if (report != sample.report) {
            std::fprintf(stderr, "sample %llu: HID report 0x%02x, expected 0x%02x\n",
                         static_cast<unsigned long long>(tick), report, sample.report);
            return 1;
        }
    }
    report = sagit_buttons_force_release(&state);
    assert(report == 0);
    for (const auto &frame : {up, up, idle, idle, up}) {
        report = poll(state, frame, ++tick, report);
        assert(report == 0);
    }
    assert(poll(state, up, ++tick, report) == 0x04);
    std::puts("PASS: PM8998 SPMI bytes -> debounced Consumer Control HID -> neutral");
}
"""


def test_host(work, env):
    run = ARM64["run"]
    harness = work / "spmi-buttons.cpp"
    harness.write_text(HARNESS, encoding="utf-8")
    binary = str(work / "test-spmi-buttons")
    run(["xcrun", "--sdk", "macosx", "clang++", *ARM64["WARNINGS"],
         "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
         "-fno-omit-frame-pointer", "-I", "drivers", ARM64["BUTTONS"],
         str(harness), "-o", binary], work, env)
    run([binary], work, env)


def build_archive(work, env):
    run = ARM64["run"]
    ARM64["check_arm64"](work, env)
    archive = work / ARCHIVE
    ar = ["xcrun", "--sdk", "iphoneos", "ar"]
    run([*ar, "rcs", str(archive), str(work / "SagitButtons.o")], work, env)
    members = run([*ar, "t", str(archive)], work, env).splitlines()
    if [name for name in members if not name.startswith("__.SYMDEF")] != ["SagitButtons.o"]:
        raise ValueError(f"unexpected archive members: {members!r}")
    kind = run(["file", "-b", str(archive)], work, env).strip()
    if "ar archive" not in kind:
        raise ValueError(f"expected an ar archive, got {kind!r}")
    symbols = run(["nm", "-gUj", str(archive)], work, env).splitlines()
    exports = {line.strip() for line in symbols if line.strip() and not line.endswith(":")}
    if exports != ARM64["EXPORTS"]:
        raise ValueError(f"unexpected archive exports: {sorted(exports)!r}")
    data = archive.read_bytes()
    destination = archive.replace(OUTPUT / ARCHIVE)
    print(f"{destination} ({len(data)} bytes)")
    print(f"SHA-256 {hashlib.sha256(data).hexdigest()}")


def main():
    try:
        OUTPUT.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".spmi-buttons-", dir=OUTPUT) as directory:
            work = Path(directory)
            env = dict(os.environ, TMPDIR=str(work), CLANG_MODULE_CACHE_PATH=str(work / "clang-cache"),
                       LC_ALL="C", ZERO_AR_DATE="1")
            test_host(work, env)
            build_archive(work, env)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
