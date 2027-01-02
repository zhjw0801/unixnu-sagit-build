#!/usr/bin/env python3
"""Add the Sagit RAM-only store hooks to the already-built RamBlock archive."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from sagit_kernel_archive import (
    STORAGE_HEADERS, TREE, XNU, compile_object, compile_record, run_builder,
)


def main():
    donor = Path(os.environ["DONOR"])
    source = donor.resolve() / "drivers/RamBlockStoreStub.cpp"
    out = TREE / "build/ram-block"
    archive = out / "libRamBlock.a"
    members = subprocess.check_output(["xcrun", "ar", "t", archive], text=True).splitlines()
    if members.count("NativeRamBlock.o") != 1:
        raise ValueError(f"{archive}: expected one NativeRamBlock.o from component:RamBlock")

    output = out / "RamBlockStoreStub.o"
    compile_object(compile_record(), source, output, includes=(XNU / "osfmk", STORAGE_HEADERS),
                   flags=("-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter"))
    with tempfile.TemporaryDirectory(dir=out) as temporary:
        candidate = Path(temporary) / archive.name
        shutil.copyfile(archive, candidate)
        subprocess.run(["xcrun", "ar", "rcs", candidate, output], check=True)
        candidate.replace(archive)
    print(f"{archive}: added {output.name}")


if __name__ == "__main__":
    run_builder(main)
