#!/usr/bin/env python3
"""Build the public hfs-627.100.6 iOS filesystem against the Sagit XNU tree."""

import os
from pathlib import Path
import re
import subprocess
import tempfile

from sagit_kernel_archive import (
    STORAGE_HEADERS, TREE, XNU, compile_object, compile_record, create_archive,
    run_builder,
)

REPOSITORY = "https://github.com/apple-oss-distributions/hfs.git"
TAG = "hfs-627.100.6"
VFS_ADD = re.compile(r"\bvfs_fsadd\s*\(\s*&\s*(\w+)\s*,")


def fetch(out):
    checkout = out / TAG
    if not checkout.is_dir():
        with tempfile.TemporaryDirectory(dir=out, prefix="clone-") as temporary:
            candidate = Path(temporary) / TAG
            try:
                subprocess.run(["git", "clone", "--depth", "1", "--single-branch",
                                "--branch", TAG, REPOSITORY, candidate], check=True)
            except subprocess.CalledProcessError as error:
                raise ValueError(f"unable to clone {REPOSITORY} at {TAG}; check network access") from error
            candidate.rename(checkout)
    head = subprocess.check_output(["git", "-C", checkout, "rev-parse", "HEAD"], text=True)
    tagged = subprocess.check_output(["git", "-C", checkout, "rev-parse",
                                      f"refs/tags/{TAG}^{{commit}}"], text=True)
    status = subprocess.check_output(["git", "-C", checkout, "status", "--porcelain"], text=True)
    if head != tagged or status:
        raise ValueError(f"{checkout}: expected a clean checkout at {TAG}")
    return checkout / "core"


def vfs_entry(source):
    # Use the exact VFS entry from this tag, including its vnode-op tables and
    # flag values. Only the registration call gains a second entry point.
    calls = list(VFS_ADD.finditer(source))
    if len(calls) != 1:
        raise ValueError("hfs_iokit.cpp: expected one vfs_fsadd(&entry, ...) call")
    call = calls[0]
    name = call[1]
    declarations = list(re.finditer(
        rf"^([ \t]*)(?:static\s+)?struct\s+vfs_fsentry\s+{name}\b([^;]*);",
        source[:call.start()], re.MULTILINE,
    ))
    if len(declarations) != 1:
        raise ValueError(f"hfs_iokit.cpp: missing unique struct vfs_fsentry {name}")
    declaration = declarations[0]

    initialization = ""
    if declaration[1]:
        setup = re.findall(
            rf"^[ \t]*(?:{name}\.vfe_\w+\s*\|?=|"
            rf"(?:strlcpy|strcpy)\s*\(\s*{name}\.vfe_fsname\s*,)[^;]+;",
            source[declaration.end():call.start()], re.MULTILINE,
        )
        initializer = declaration[2] if declaration[2].strip() else "{}"
        initialization = "\n".join([f"struct vfs_fsentry {name}{initializer};", *setup])
        if not declaration[2].strip() and not setup:
            raise ValueError(f"hfs_iokit.cpp: no initialization found for {name}")
    return f"{initialization}\n#define SAGIT_HFS_VFSENTRY {name}\n"


def main():
    out = TREE / "build/hfs-src-arm64"
    out.mkdir(parents=True, exist_ok=True)
    core = fetch(out)
    stub = Path(os.environ["UNIXNU_DEVICE"]) / "overlay/hfs-stub"
    iokit = core / "hfs_iokit.cpp"
    (out / "sagit_hfs_vfsentry.inc").write_text(vfs_entry(iokit.read_text()))
    # Include the upstream file and shim in one translation unit for private
    # VFS symbols. The fetched checkout stays clean.
    registration = out / "hfs_iokit.cpp"
    registration.write_text(f'#include "{iokit}"\n#include "sagit_hfs_register.cpp"\n')

    sources = sorted(core.glob("*.c"))
    if len(sources) != 37:
        raise ValueError(f"{TAG}: expected 37 core C files, found {len(sources)}")
    includes = (stub / "ios", stub, out, core, XNU / "bsd", XNU, XNU / "osfmk", STORAGE_HEADERS)
    forced = ("-include", str(core / "kext-config.h"),
              "-include", str(stub / "hfs_compat.h"))
    record = compile_record()
    objects = []
    for source in [*sources, registration]:
        is_c = source.suffix == ".c"
        language = "c" if is_c else "c++"
        mode = (
            ("-std=gnu17", "-UXNU_KERNEL_PRIVATE")
            if is_c
            else ("-std=gnu++17", "-Wno-reorder-init-list", "-Wno-c99-designator")
        )
        cprotect = ("-include", str(core / "hfs_cprotect.h")) if is_c else ()
        output = out / f"{source.stem}.o"
        compile_object(record, source, output, includes=includes, language=language,
                       flags=(*mode, *forced, *cprotect))
        objects.append(output)
    create_archive(out / "libHfsSource.a", objects)


if __name__ == "__main__":
    run_builder(main)
