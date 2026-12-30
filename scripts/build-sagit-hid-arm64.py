#!/usr/bin/env python3
"""Build the input-report reader from the pinned public IOHIDFamily release."""

import os
from pathlib import Path
import subprocess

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
    sources.append(XNU / "osfmk/arm64/sagit_hid_parser.c")
    objects = []
    for source in sources:
        obj = out / source.with_suffix(".o").name
        compile_object(record, source, obj, includes=includes, language="c",
                       flags=("-std=gnu11", f"-ffile-prefix-map={feed}=/IOHIDFamily"))
        objects.append(obj)
    create_archive(out / "libSagitHIDParser.a", objects)
    (out / "source-revision").write_text(revision + "\n")


if __name__ == "__main__":
    run_builder(main)
