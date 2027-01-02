#!/usr/bin/env python3
"""Build the isolated Apple HID interface and Mi 6 device, then report link gaps."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def symbols(path, options):
    return set(output("xcrun", "nm", options, "-j", path).splitlines())


def build(tree, source, destination):
    # Use the same compile record, target checks and source revision as the parser.
    os.environ.update(UNIXNU_XNU_ARCH="arm64", UNIXNU_IOS_VERSION="16.0")
    sys.path.insert(0, str(tree / "scripts"))
    from sagit_kernel_archive import RECORD
    sys.path.insert(0, str(ROOT / "scripts"))
    from sagit_iohid import compile_stack
    from kernel_target import check_object

    pinned = (tree / "build/sagit-hid/source-revision").read_text().strip()
    if output("git", "-C", source, "rev-parse", "HEAD") != pinned:
        raise ValueError("IOHIDFamily checkout differs from the kernel parser build")
    if output("git", "-C", source, "status", "--porcelain"):
        raise ValueError("IOHIDFamily checkout has local changes")
    native = RECORD.parents[2] / "mach.development.bcm2837.unstripped"
    manifest = json.loads((tree.parent / "kernel/manifest.json").read_bytes())
    if digest(native) != manifest["kernel_link"]["unstripped_sha256"]:
        raise ValueError("kernel differs from its link manifest")
    if manifest["hid_parser"]["revision"] != pinned:
        raise ValueError("manifest differs from the parser revision")

    device = ROOT / "drivers/SagitDigitizer.cpp"
    definition = source / "HIDDriverKit/IOHIDDevice.iig"
    destination.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(dir=destination) as directory:
        work = Path(directory)
        header = work / "include/HIDDriverKit/IOHIDDevice.h"
        native_source = "source_iohid" in manifest
        # Rebuild the pair independently, checking the actual kernel's exports.
        objects, sdk = compile_stack(source, device, work, with_family=native_source,
                                     pair_only=True)

        combined = work / "SagitHID.partial.o"
        # Keep debug data on the original objects. OSO records embed the temporary
        # directory and link timestamp in a relocatable link unless suppressed.
        subprocess.run(["xcrun", "ld", "-r", "-S", "-arch", "arm64", "-platform_version",
                        "ios", "16.0", "16.0", "-o", combined, *objects], check=True)
        check_object(combined.read_bytes(), combined.name)
        exports = symbols(native, "-gU")
        imports = symbols(objects[0], "-u")
        missing = imports - exports
        remaining = symbols(combined, "-u") - exports
        report = {
            "source_revision": pinned, "kernel_sha256": digest(native),
            "driver_sha256": digest(device), "iig_definition_sha256": digest(definition),
            "iig_header_sha256": digest(header), "sdk": sdk,
            "object_sha256": {path.name: digest(path) for path in [*objects, combined]},
            "imports": len(imports), "provided_by_kernel": len(imports & exports),
            "provided_by_iig": sorted(missing - remaining),
            "new_iig_imports": sorted(remaining - missing),
            "missing": sorted(remaining), "native_hid_abi": manifest["native_hid_abi"],
            "scope": "ARM64 relocatable link", "runtime_verified": False,
        }
        report_path = work / "link.json"
        report_path.write_text(json.dumps(report, indent=2) + "\n")
        for artifact in (*objects, combined, report_path):
            artifact.replace(destination / artifact.name)
        print(f"{destination}/link.json: {len(remaining)} unresolved kernel imports")
        return bool(remaining)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tree", type=Path, required=True, help="resolved Sagit build tree")
    parser.add_argument("--source", type=Path, required=True, help="pinned IOHIDFamily checkout")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--require-resolved", action="store_true")
    args = parser.parse_args()
    try:
        missing = build(args.tree.resolve(), args.source.resolve(), args.out.resolve())
    except (OSError, KeyError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Digitizer build failed: {error}\n")
    if args.require_resolved and missing:
        parser.exit(3, "IOHIDDevice dependencies remain unresolved\n")


if __name__ == "__main__":
    main()
