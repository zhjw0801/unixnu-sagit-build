#!/usr/bin/env python3
"""Extend the offline 20H392 Wave 3 transport with the Wave 18 touch service."""

import importlib.util
from pathlib import Path
import sys


# The Wave 15 recipe has module-level settings. Give this build its own instance.
sys.dont_write_bytecode = True
recipe = Path(__file__).with_name("build-m8-pre-wave3-unified-envelope.py")
spec = importlib.util.spec_from_file_location("wave15_quad_recipe", recipe)
WAVE15 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(WAVE15)

OUTPUT = WAVE15.VOLUME / "m8-pre-smp8-wave3-quad-static"
REPORT = WAVE15.ROOT / "reports/m8-pre-20h392-smp8-wave3-quad-envelope.json"
TRANSPORT = "boot-sagit-m8-pre-smp8-wave3-quad-transport-test.pad64k.img"
WAVE18_REPORT = WAVE15.ROOT / "reports/m8-pre-20h392-quad-qemu.json"
DRIVERS = WAVE15.HID["DRIVERS"]
TOUCH = DRIVERS / "SagitTouchEventService.cpp"
TOUCH_VTABLE = "__ZTV22SagitTouchEventService"
EVENT_SOURCES = (DRIVERS / "SagitButtonEventService.cpp", TOUCH)

wave15_compile_events = WAVE15.compile_buttons_and_events
wave15_map_report = WAVE15.map_report
wave15_build = WAVE15.build


def compile_quad_events(work, env):
    objects, revision = wave15_compile_events(work, env)
    # Wave 15 has already generated these headers and loaded the compile helpers.
    from sagit_iohid import STORAGE_HEADERS, XNU, compile_object, compile_record

    feed = WAVE15.HID["FEED"]
    sdk = Path(WAVE15.sdk_path("macosx", work, env))
    sdk_headers = sdk / "System/Library/Frameworks/Kernel.framework/Versions/A/Headers"
    headers, system = work / "include", feed / "IOHIDSystem"
    includes = (headers, STORAGE_HEADERS, feed / "IOHIDFamily", system, headers / "IOKit/hidsystem",
                XNU / "osfmk", XNU / "osfmk/arm64", system / "IOHIDDescriptorParser", DRIVERS)
    flags = ("-std=gnu++17", "-idirafter", str(sdk_headers), "-include", str(DRIVERS / "SagitHIDKeys.h"),
             "-DSAGIT_SOURCE_IOHID=1", "-DSAGIT_SOURCE_EVENTS=1",
             f"-ffile-prefix-map={work}=/sagit-buttons", f"-ffile-prefix-map={feed}=/IOHIDFamily")
    touch_object = work / TOUCH.with_suffix(".o").name
    compile_object(compile_record(), TOUCH, touch_object, includes=includes, flags=flags)
    return [*objects, touch_object], revision


def map_report(link_map):
    report = wave15_map_report(link_map)
    providers = WAVE15.GOP["live_link_symbols"](link_map, {TOUCH_VTABLE}).get(TOUCH_VTABLE, [])
    WAVE15.need(len(providers) == 1 and Path(providers[0]).name == TOUCH.with_suffix(".o").name,
                f"unexpected {TOUCH_VTABLE} providers: {providers}")
    return {**report, "touch_vtable_provider": providers[0]}


def build(output, work, env):
    evidence = WAVE15.load_json(WAVE18_REPORT)
    WAVE15.need(evidence["status"] == "passed", "Wave 18 touch evidence did not pass")
    event_inputs = {}
    for source in EVENT_SOURCES:
        for path in (source, source.with_suffix(".h")):
            measured = WAVE15.measure(path)
            pin = evidence["source_sha256"][str(path.relative_to(WAVE15.ROOT))]
            WAVE15.need(measured["sha256"] == pin, f"{path.name} differs from Wave 18 evidence")
            event_inputs[path.name] = {"path": str(path), **measured}
    report = wave15_build(output, work, env)
    for pinned in event_inputs.values():
        WAVE15.need(WAVE15.sha(Path(pinned["path"])) == pinned["sha256"],
                    f"{pinned['path']} changed during the build")
    report["inputs"].update(event_inputs)
    return report


WAVE15.OUTPUT = OUTPUT
WAVE15.REPORT = REPORT
WAVE15.TRANSPORT = TRANSPORT
WAVE15.REQUIRED_SYMBOLS = WAVE15.REQUIRED_SYMBOLS | {TOUCH_VTABLE}
WAVE15.FORBIDDEN_SYMBOLS = (*WAVE15.FORBIDDEN_SYMBOLS, "_sagit_m8_pre_quad_checkpoint")
WAVE15.compile_buttons_and_events = compile_quad_events
WAVE15.map_report = map_report
WAVE15.build = build


if __name__ == "__main__":
    WAVE15.main()
