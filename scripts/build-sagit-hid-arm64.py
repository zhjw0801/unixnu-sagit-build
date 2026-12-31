#!/usr/bin/env python3
"""Build the input-report reader from the pinned public IOHIDFamily release."""

import os
from pathlib import Path
import subprocess
import tempfile

from sagit_kernel_archive import (
    STORAGE_HEADERS, TREE, XNU, compile_object, compile_record, create_archive, run_builder,
)

# IOHIDFamily-1915.140.3. The parser uses C interfaces and owns its preparsed data.
REVISION = "2365347f5147a1e2a46de21acd08d27fe0906e85"
SOURCES = (
    "HIDCheckReport", "HIDCountDescriptorItems", "HIDGetButtonsOnPage", "HIDGetCaps",
    "HIDGetCollectionNodes", "HIDGetData", "HIDGetUsageValue", "HIDHasUsage",
    "HIDIsButtonOrValue", "HIDNextItem", "HIDOpenCloseDescriptor", "HIDParseDescriptor",
    "HIDPostProcessRIValue", "HIDProcessCollection", "HIDProcessGlobalItem",
    "HIDProcessLocalItem", "HIDProcessMainItem", "HIDProcessReportItem",
    "HIDScaleUsageValue", "HIDUsageAndPageFromIndex",
)


def main():
    feed = Path(os.environ["SAGIT_IOHID_SOURCE"]).resolve(strict=True)
    revision = subprocess.check_output(["git", "-C", feed, "rev-parse", "HEAD"], text=True).strip()
    if revision != REVISION:
        raise ValueError(f"{feed}: expected IOHIDFamily {REVISION}, got {revision}")
    if subprocess.check_output(["git", "-C", feed, "status", "--porcelain"]):
        raise ValueError(f"{feed}: expected a clean IOHIDFamily checkout")

    out = TREE / "build/sagit-hid"
    out.mkdir(parents=True, exist_ok=True)
    record = compile_record()
    parser = feed / "IOHIDSystem/IOHIDDescriptorParser"
    includes = (STORAGE_HEADERS, feed / "IOHIDSystem/IOKit/hidsystem",
                feed / "IOHIDFamily", XNU / "osfmk")
    sources = [parser / f"{name}.c" for name in SOURCES]
    native = os.environ.get("SAGIT_SOURCE_IOHID") == "1"
    source_events = os.environ.get("SAGIT_SOURCE_EVENTS", "0")
    if source_events not in ("0", "1"):
        raise ValueError("SAGIT_SOURCE_EVENTS must be 0 or 1")
    with_events = source_events == "1"
    if with_events and not native:
        raise ValueError("SAGIT_SOURCE_EVENTS=1 requires SAGIT_SOURCE_IOHID=1")
    if native:
        sources.extend(parser / name for name in (
            "HIDGetButtonCaps.c", "HIDGetValueCaps.c", "HIDUsageInRange.c",
        ))
    sources.append(XNU / "osfmk/arm64/sagit_hid_parser.c")
    objects = []
    for source in sources:
        obj = out / source.with_suffix(".o").name
        compile_object(record, source, obj, includes=includes, language="c",
                       flags=("-std=gnu11", f"-ffile-prefix-map={feed}=/IOHIDFamily"))
        objects.append(obj)
    create_archive(out / "libSagitHIDParser.a", objects)
    if native:
        from sagit_iohid import compile_stack, check_source_pair

        driver = Path(os.environ["SAGIT_IOHID_DRIVER"]).resolve(strict=True)
        with tempfile.TemporaryDirectory(dir=out) as scratch:
            work = Path(scratch)
            units, _ = compile_stack(feed, driver, work, with_family=True,
                                     with_events=with_events)
            report = check_source_pair(units, work)
            create_archive(out / "libSagitIOHID.a", units)
            for name in ("source-link.json", "SagitHID.partial.o", "IOHIDDevice.o", "SagitDigitizer.o"):
                (work / name).replace(out / name)
            print("Resolved IOHIDDevice imports:", len(report["iohid_device_imports"]))
    (out / "source-revision").write_text(revision + "\n")


if __name__ == "__main__":
    run_builder(main)
