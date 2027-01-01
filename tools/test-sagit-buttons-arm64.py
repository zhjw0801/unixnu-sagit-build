#!/usr/bin/env python3
"""Check the iOS ARM64 button object and exercise the adapter with a host mock."""

import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
BUTTONS = "drivers/SagitButtons.cpp"
SERVICE = "drivers/SagitButtonEventService.cpp"
WARNINGS = ("-std=c++17", "-Wall", "-Wextra", "-Werror")
EXPORTS = {
    "_sagit_buttons_init",
    "_sagit_buttons_update",
    "_sagit_buttons_force_release",
    "_sagit_buttons_descriptor",
    "_sagit_buttons_build_report",
}
# Clang may lower struct initialization and assignment to these XNU routines
# even with -ffreestanding.
ALLOWED_IMPORTS = {"_memcpy", "_memset"}

# These stand-ins expose only the interfaces called by the adapter. The
# recorder and C++ RTTI are test fixtures with no kernel ABI assumptions.
MOCK_HEADERS = {
    "IOHIDEvent.h": r"""
#pragma once
#include <cstdint>

using AbsoluteTime = uint64_t;
class IOHIDEvent {
public:
    AbsoluteTime timestamp;
    uint16_t page, usage;
    uint32_t down;
    static inline bool failNext = false;

    static IOHIDEvent *keyboardEvent(AbsoluteTime timestamp, uint16_t page,
                                    uint16_t usage, uint32_t down, uint32_t = 0)
    {
        if (failNext) {
            failNext = false;
            return nullptr;
        }
        return new IOHIDEvent{timestamp, page, usage, down};
    }
    void release() { delete this; }
};
""",
    "IOHIDEventService.h": r"""
#pragma once
#include "IOHIDEvent.h"
#include <cstring>
#include <vector>

#define OSDeclareDefaultStructors(type)
#define OSDefineMetaClassAndStructors(type, base)
#define OSDynamicCast(type, object) dynamic_cast<type *>(object)
#define OSSafeReleaseNULL(object) do { if (object) (object)->release(); (object) = nullptr; } while (0)

class OSObject {
public:
    virtual ~OSObject() = default;
};
class IOService : public OSObject {};
class OSArray {
public:
    OSObject *entry = nullptr;
    unsigned getCount() const { return entry ? 1 : 0; }
    OSObject *getObject(unsigned) const { return entry; }
    void release() {}
};
struct OSBoolean {};
inline const OSBoolean trueValue;
inline const auto *kOSBooleanTrue = &trueValue;

class IOHIDEventService : public IOService {
public:
    virtual bool handleStart(IOService *) { return true; }
    virtual OSArray *getReportElements() { return nullptr; }
    virtual void free() {}
    bool defaultBehavior = false;
    unsigned primaryPage = 0, primaryUsage = 0;
    std::vector<IOHIDEvent> events;

    bool setProperty(const char *key, const OSBoolean *value)
    {
        defaultBehavior = std::strcmp(key, "HIDDefaultBehavior") == 0 && value == kOSBooleanTrue;
        return defaultBehavior;
    }
    bool setProperty(const char *key, uint64_t value, unsigned bits)
    {
        if (bits != 32)
            return false;
        if (std::strcmp(key, "PrimaryUsagePage") == 0)
            primaryPage = value;
        else if (std::strcmp(key, "PrimaryUsage") == 0)
            primaryUsage = value;
        else
            return false;
        return true;
    }
    void dispatchEvent(IOHIDEvent *event) { events.push_back(*event); }
};
""",
    "IOHIDInterface.h": r"""
#pragma once
#include "IOHIDEventService.h"

constexpr unsigned kIOHIDElementTypeCollection = 513;
class IOHIDElement : public OSObject {
public:
    unsigned page = 0x0c;
    unsigned getType() const { return kIOHIDElementTypeCollection; }
    unsigned getUsagePage() const { return page; }
    unsigned getUsage() const { return 1; }
};
class IOHIDInterface : public IOService {
public:
    IOHIDElement element;
    OSArray elements;
    IOHIDInterface() { elements.entry = &element; }
    OSArray *createMatchingElements() { return &elements; }
};
""",
}

HARNESS = r"""
#include "SagitButtonEventService.h"
#include <IOKit/hid/IOHIDInterface.h>
#include <cassert>

static void check(const SagitButtonEventService &service, size_t index,
                  AbsoluteTime time, uint16_t usage, bool down)
{
    const auto &event = service.events.at(index);
    assert(event.timestamp == time && event.page == 0x0c);
    assert(event.usage == usage && event.down == down);
}

int main()
{
    IOService other;
    SagitButtonEventService wrongProvider;
    assert(!wrongProvider.handleStart(&other));
    wrongProvider.free();

    IOHIDInterface provider;
    SagitButtonEventService wrongCollection;
    provider.element.page = 0x0d;
    assert(!wrongCollection.handleStart(&provider));
    wrongCollection.free();

    SagitButtonEventService service;
    provider.element.page = 0x0c;
    assert(service.handleStart(&provider));
    assert(service.getReportElements() == &provider.elements);
    assert(service.defaultBehavior && service.primaryPage == 0x0c && service.primaryUsage == 1);

    assert(service.update(1, 1, 0, 0, 1)); // First Power and Vol-Up sample.
    assert(service.events.empty());
    assert(service.update(2, 1, 0, 0, 2));
    check(service, 0, 2, 0x30, true);
    check(service, 1, 2, 0xe9, true);
    assert(service.update(3, 1, 0, 0, 3));
    assert(service.events.size() == 2);

    assert(service.update(4, 3, 0, 0, 4));
    assert(service.update(5, 3, 0, 0, 5)); // The volume chord produces Home.
    check(service, 2, 5, 0xe9, false);
    check(service, 3, 5, 0x40, true);

    IOHIDEvent::failNext = true;
    assert(!service.forceRelease(6));
    check(service, 4, 6, 0x40, false);
    assert(service.forceRelease(7));
    check(service, 5, 7, 0x30, false);
    assert(service.update(8, 3, 0, 0, 8));
    assert(service.update(9, 3, 0, 0, 9));
    assert(service.events.size() == 6); // Held buttons are still blocked.

    assert(service.update(10, 0, 1, 0, 10));
    assert(service.update(11, 0, 1, 0, 11)); // Rearm after two neutral samples.
    assert(service.update(12, 2, 1, 0, 12));
    IOHIDEvent::failNext = true;
    assert(!service.update(13, 2, 1, 0, 13));
    assert(service.events.size() == 6);
    assert(service.update(14, 2, 1, 0, 14));
    check(service, 6, 14, 0xea, true);
    assert(service.forceRelease(15));
    check(service, 7, 15, 0xea, false);
    assert(service.events.size() == 8);
    service.free();
}
"""


def run(args, work, env):
    print(shlex.join(args).replace(str(work), "<tmp>"), flush=True)
    result = subprocess.run(args, cwd=ROOT, env=env, capture_output=True, text=True)
    if result.stdout:
        print(result.stdout.replace(str(work), "<tmp>"), end="")
    if result.stderr:
        print(result.stderr.replace(str(work), "<tmp>"), end="", file=sys.stderr)
    print(f"exit {result.returncode}", flush=True)
    result.check_returncode()
    return result.stdout


def check_arm64(work, env):
    obj = str(work / "SagitButtons.o")
    run(["xcrun", "--sdk", "iphoneos", "clang++", "-target", "arm64-apple-ios16.0",
         *WARNINGS, "-ffreestanding", "-fno-exceptions", "-fno-rtti", "-c", BUTTONS,
         "-o", obj], work, env)
    kind = run(["file", "-b", obj], work, env).strip()
    if kind != "Mach-O 64-bit object arm64":
        raise ValueError(f"expected arm64 Mach-O object, got {kind!r}")
    exports = set(run(["nm", "-gUj", obj], work, env).split())
    if exports != EXPORTS:
        raise ValueError(f"missing exports: {sorted(EXPORTS - exports)}; "
                         f"unexpected exports: {sorted(exports - EXPORTS)}")
    imports = set(run(["nm", "-uj", obj], work, env).split())
    if imports - ALLOWED_IMPORTS:
        raise ValueError(f"unexpected undefined symbols: {sorted(imports - ALLOWED_IMPORTS)}")


def check_mock(work, env):
    print("Host mock check only. No native IOHIDFamily ABI, kernel link, or runtime validation.")
    include = work / "include"
    headers = include / "IOKit" / "hid"
    headers.mkdir(parents=True)
    for name, contents in MOCK_HEADERS.items():
        (headers / name).write_text(contents, encoding="utf-8")
    harness = work / "harness.cpp"
    harness.write_text(HARNESS, encoding="utf-8")
    binary = str(work / "test-button-event-service")
    run(["xcrun", "--sdk", "macosx", "clang++", *WARNINGS, "-I", str(include),
         "-I", "drivers", BUTTONS, SERVICE, str(harness), "-o", binary], work, env)
    run([binary], work, env)


def main():
    try:
        with tempfile.TemporaryDirectory(prefix=".sagit-buttons-arm64-", dir=ROOT) as directory:
            work = Path(directory)
            env = dict(os.environ, TMPDIR=str(work), CLANG_MODULE_CACHE_PATH=str(work / "clang-cache"))
            check_arm64(work, env)
            check_mock(work, env)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print("PASS: ARM64 button core and host mock event service")
    return 0


if __name__ == "__main__":
    sys.exit(main())
