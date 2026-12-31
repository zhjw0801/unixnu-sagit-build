#!/usr/bin/env python3
"""Bind a RAM-root candidate to XNU's final link outputs before publishing it."""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess


def sha256(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def record_link(build, manifest, series):
    tree = (build / "tree").resolve()
    objects = tree / "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837"
    name = "mach.development.bcm2837"
    native = objects / f"{name}.unstripped"
    archives = objects / f"{name}.link" / f"{name}.linkarchives"
    link_args = shlex.split(archives.read_text())
    files = (objects / "link.filelist").read_text().splitlines()
    symbols = subprocess.check_output(["xcrun", "nm", "-gU", "-j", native], text=True).splitlines()
    symbol_counts = Counter(symbols)
    for symbol in ("_sagit_vm_event_checkpoint", "_sagit_vm_start_events"):
        if symbol_counts[symbol]:
            raise ValueError(f"{native}: forbidden EventProbe symbol {symbol}")
    if any(Path(item).name == "EventProbe.o" for item in files):
        raise ValueError(f"{native}: forbidden EventProbe.o in link.filelist")
    required = ["_mockfs_vfsops", "_mockfs_vnodeop_opv_desc", "_sagit_hfs_register"]
    probes = manifest["include_probes"]
    if probes:
        required += ["__ZTV16SagitUFSReadOnly", "_sagit_hid_publish_frame"]
    hid_parser = "0062-sagit-hid-parser.patch" in manifest["patch_provenance"]
    source_hid = "0063-sagit-source-iohid.patch" in manifest["patch_provenance"]
    source_events_value = os.environ.get("SAGIT_SOURCE_EVENTS", "0")
    if source_events_value not in ("0", "1"):
        raise ValueError("SAGIT_SOURCE_EVENTS must be 0 or 1")
    source_events = source_events_value == "1"
    if source_events and (not source_hid or not hid_parser):
        raise ValueError("source events require source HID and its parser")
    if source_hid:
        required += ["_sagit_digitizer_begin", "_sagit_digitizer_submit", "_sagit_digitizer_end",
                     "_sagit_digitizer_ready", "__ZTV14SagitDigitizer", "__ZTV11IOHIDDevice",
                     "__ZTV14IOHIDInterface", "__ZN11IOHIDDevice10gMetaClassE",
                     "__ZN11IOHIDDevice12handleReportEP18IOMemoryDescriptor15IOHIDReportTypej"]
    if source_events:
        required += ["__ZTV10IOHIDEvent", "__ZTV17IOHIDEventService",
                     "__ZTV22SagitTouchEventService", "_sagit_touch_observer_open",
                     "_sagit_touch_observer_close"]
    if hid_parser:
        required += ["_HIDOpenReportDescriptor", "_HIDGetUsageValue", "_HIDGetButtonsOnPage",
                     "_sagit_hid_parser_open", "_sagit_hid_parser_read", "_sagit_hid_parser_close"]
    for symbol in required:
        if symbol_counts[symbol] != 1:
            raise ValueError(f"{native}: expected one definition of {symbol}")
    media_count = sum(Path(item).name == "SagitUFSReadOnly.cpo" for item in files)
    if media_count != int(probes):
        raise ValueError(f"unexpected UFS media object count in link.filelist: {media_count}")

    provenance = {}
    search_dirs = [Path(arg[2:]) for arg in link_args if arg.startswith("-L")]
    for arg in link_args:
        if arg.startswith("-l"):
            library = f"lib{arg[2:]}.a"
            candidates = [base / library for base in search_dirs if (base / library).is_file()]
            if len(candidates) != 1:
                raise ValueError(f"cannot resolve {arg} against XNU archive directories")
            path = candidates[0].resolve(strict=True)
        elif arg.endswith(".a"):
            path = Path(arg.removeprefix("-Wl,-force_load,")).resolve(strict=True)
        else:
            continue
        if path.name in provenance:
            raise ValueError(f"archive appears twice: {path.name}")
        provenance[path.name] = {
            "path": str(path.relative_to(tree)),
            "sha256": sha256(path),
            "force_load": arg.startswith("-Wl,-force_load,"),
        }
    if hid_parser != provenance.get("libSagitHIDParser.a", {}).get("force_load", False):
        raise ValueError(f"{archives}: HID parser archive does not match the selected patches")
    if source_hid != provenance.get("libSagitIOHID.a", {}).get("force_load", False):
        raise ValueError(f"{archives}: source HID archive and selected patches disagree")
    if source_hid:
        base = tree / "build/sagit-hid"
        archive = tree / provenance["libSagitIOHID.a"]["path"]
        archive_members = {
            Path(item).name for item in subprocess.check_output(
                ["xcrun", "ar", "t", archive], text=True
            ).splitlines()
        }
        if "EventProbe.o" in archive_members:
            raise ValueError(f"{archive}: forbidden EventProbe.o")
        evidence = json.loads((tree / "build/sagit-hid/source-link.json").read_text())
        plan = json.loads((build / "kernel/kernel.json").read_text())
        if "com.apple.iokit.IOHIDFamily" in plan["components"]:
            raise ValueError("duplicate source and binary IOHIDFamily providers")
        if source_events:
            event_objects = (
                "IOHIDEvent.o", "IOHIDEventService.o", "IOHIDEventService.iig.o",
                "IOHIDEventServiceUserClient.o", "IOHIDEventServiceQueue.o",
                "SagitTouchEventService.o", "SagitTouchObserver.o",
            )
            missing_evidence = sorted(set(event_objects) - set(evidence["objects"]))
            missing_members = sorted(set(event_objects) - set(archive_members))
            if missing_evidence or missing_members:
                raise ValueError("source HID event objects are incomplete")
        if "EventProbe.o" in evidence["objects"]:
            raise ValueError("source HID evidence includes EventProbe.o")
        imports = evidence["iohid_device_imports"]
        if len(set(imports)) != 54 or evidence["missing"] or set(imports) - set(symbols):
            raise ValueError("unresolved IOHIDDevice imports in linked kernel")
        abi_path = base / "source-abi.json"
        abi = json.loads(abi_path.read_text())
        checked = abi["source_crosscheck"]
        if (set(imports) != set(abi["unresolved_imports"])
                or checked["source_definitions"] != 54
                or checked["base_sha256"] != evidence["objects"]["IOHIDDevice.o"]
                or checked["object_sha256"] != sha256(base / "SagitHID.partial.o")):
            raise ValueError("source and ABI evidence disagree")
        evidence["abi_sha256"] = sha256(abi_path)
        manifest["source_iohid"] = evidence
    if hid_parser:
        manifest["hid_parser"] = {
            "source": "apple-oss-distributions/IOHIDFamily",
            "revision": (tree / "build/sagit-hid/source-revision").read_text().strip(),
            "sink": ("IOHIDEventService" if source_events else
                     "IOHIDInterface" if source_hid else "diagnostic"),
        }
    for archive in ("libSourceStorage.a", "libRamBlock.a", "libHfsSource.a", "libmockfs_fixture.a"):
        if not provenance.get(archive, {}).get("force_load"):
            raise ValueError(f"{archives}: missing force-loaded {archive}")
    members = subprocess.check_output(
        ["xcrun", "ar", "t", tree / provenance["libSourceStorage.a"]["path"]], text=True
    )
    if "SagitUFSReadOnly" in members:
        raise ValueError("UFS media driver also compiled into libSourceStorage.a")

    lines = [line.strip() for line in series.read_text().splitlines()]
    for patch, info in manifest["patch_provenance"].items():
        entry = f"../{patch}"
        if lines.count(entry) != int(info["included"]):
            raise ValueError(f"{series}: unexpected inclusion of {patch}")
        if info["included"] and sha256(series.parent / entry) != info["sha256"]:
            raise ValueError(f"{patch}: staged patch differs from manifest")
    manifest["archive_provenance"] = provenance
    manifest["kernel_link"] = {
        "unstripped_sha256": sha256(native),
        "prelinked_sha256": sha256(build / "kernel/kernel.macho"),
        "media_object_count": media_count,
        "defined_symbols": required,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("series", type=Path)
    args = parser.parse_args()
    manifest = json.loads(args.manifest.read_text())
    try:
        record_link(args.build, manifest, args.series)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"Final XNU link check failed: {exc}\n")
    args.manifest.write_text(json.dumps(manifest, indent=2) + "\n")


if __name__ == "__main__":
    main()
