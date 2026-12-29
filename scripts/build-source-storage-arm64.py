#!/usr/bin/env python3
"""Compile the public, pinned IOStorageFamily kernel target for Sagit."""

import re
import subprocess

from sagit_kernel_archive import (
    STORAGE_HEADERS, TREE, XNU, compile_object, compile_record, create_archive,
    run_builder,
)

REVISION = "e45fbe30a7879e0b16e26dddb78538f1b00e0bff"
# IOStorageFamily's kernel target, excluding the generated DriverKit device.
SOURCES = (
    "IOAppleLabelScheme", "IOApplePartitionScheme", "IOBlockStorageDevice",
    "IOBlockStorageDriver", "IOFDiskPartitionScheme", "IOFilterScheme",
    "IOGUIDPartitionScheme", "IOMedia", "IOMediaBSDClient", "IOPartitionScheme",
    "IORequest", "IORequestsPool", "IOStorage",
)
DRIVERKIT_INCLUDE = re.compile(r'^[ \t]*#\s*include\s*[<"][^>"\n]*IOUserBlockStorageDevice\.h[>"].*\n',
                               re.MULTILINE)
DRIVERKIT_BRANCH = re.compile(
    r'\bif\s*\(\s*(?:\w+->)*_?userBlockStorageDevice\s*(?:!=\s*(?:NULL|nullptr))?\s*\)\s*\{'
)
DRIVERKIT_CAST = re.compile(r'\bOSDynamicCast\s*\(\s*IOUserBlockStorageDevice\s*,\s*[^()]+\)')
CPP_TOKEN = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[{}]', re.DOTALL)


def without_driverkit(source):
    source, includes = DRIVERKIT_INCLUDE.subn("", source)
    source = DRIVERKIT_CAST.sub("nullptr", source)
    branches = list(DRIVERKIT_BRANCH.finditer(source))
    if includes != 1 or not branches:
        raise ValueError("IOBlockStorageDriver.cpp: expected DriverKit include and user-device branches")

    for branch in reversed(branches):
        depth = 1
        for token in CPP_TOKEN.finditer(source, branch.end()):
            depth += (token[0] == "{") - (token[0] == "}")
            if depth == 0:
                source = source[:branch.start()] + "if (false) {}" + source[token.end():]
                break
        else:
            raise ValueError("IOBlockStorageDriver.cpp: unterminated user-device branch")
    return source


def main():
    # The resolver links tree/refer/IOStorageFamily to SRC/out/feeds/IOStorageFamily-*.
    storage = (TREE / "refer/IOStorageFamily").resolve(strict=True)
    revision = subprocess.check_output(["git", "-C", storage, "rev-parse", "HEAD"],
                                       text=True).strip()
    if revision != REVISION:
        raise ValueError(f"{storage}: expected {REVISION}, got {revision}")
    if subprocess.check_output(["git", "-C", storage, "status", "--porcelain"], text=True):
        raise ValueError(f"{storage}: expected a clean IOStorageFamily feed")
    out = TREE / "build/source-storage-arm64"
    out.mkdir(parents=True, exist_ok=True)
    driver_name = "IOBlockStorageDriver.cpp"
    driver = out / driver_name
    driver.write_text(without_driverkit((storage / driver_name).read_text()))

    record = compile_record()
    objects = []
    for name in SOURCES:
        source = driver if name == driver.stem else storage / f"{name}.cpp"
        output = out / f"{name}.o"
        flags = ("-std=gnu++14",) if name == "IOMediaBSDClient" else ()
        compile_object(record, source, output, includes=(storage, XNU / "osfmk", STORAGE_HEADERS),
                       flags=flags)
        objects.append(output)
    create_archive(out / "libSourceStorage.a", objects)


if __name__ == "__main__":
    run_builder(main)
