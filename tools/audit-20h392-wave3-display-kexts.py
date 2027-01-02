#!/usr/bin/env python3
"""Audit the file-backed display kext closure in the pinned 20H392 images."""

import hashlib
import json
from pathlib import Path
import runpy
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
STOCK = Path("../artifacts/local-mac-inputs/ipsw/20H392/kernelcache.decompressed")
WAVE2 = Path("/Volumes/BACKUP_A/sagit-20h392/offline-closure-20H392/qemu-owner-root-20H392/wave2/kernel.macho")
WAVE2_SHA256 = "f507976e00a3b9bbe1f0c0927502c995bc7aeae37da59afb260eb2f5e98afe81"
REPORT = ROOT / "reports/m8-pre-20h392-wave3-display-kexts.json"
BUNDLES = (
    "com.apple.iokit.IOSurface",
    "com.apple.iokit.IOMobileGraphicsFamily",
    "com.apple.driver.AppleM2ScalerCSCDriver",
    "com.apple.driver.IODARTFamily",
    "com.apple.iokit.IOAVFamily",
    "com.apple.driver.AppleAudioClockLibs",
    "com.apple.driver.AppleIISController",
    "com.apple.iokit.IOAudio2Family",
    "com.apple.iokit.IOCECFamily",
    "com.apple.iokit.IOHDCPFamily",
)
MACHO = runpy.run_path(str(ROOT / "tools/audit-20h392-hid-abi.py"))


def read_pinned(path, expected_sha256):
    data, sha256 = MACHO["_read_kernelcache"](path)
    if sha256 != expected_sha256:
        raise ValueError(f"{path}: SHA-256 mismatch (expected {expected_sha256}, got {sha256})")
    return data


def prelink_records(data):
    root, ids = MACHO["_parse_prelink_xml"](MACHO["_prelink_info_section"](data))
    top = root if root.tag == "dict" else root.find("dict")
    children = list(top) if top is not None else []
    top_fields = {key.text: value for key, value in zip(children[::2], children[1::2])}
    array = top_fields.get("_PrelinkInfoDictionary")
    if array is None or array.tag != "array":
        raise ValueError("missing or invalid _PrelinkInfoDictionary array")
    records = {}
    for entry in array:
        fields = MACHO["_dict_values"](entry, ids)
        name = fields["CFBundleIdentifier"]
        if name in records:
            raise ValueError(f"duplicate prelink bundle: {name}")
        fields["OSBundleLibraries"] = {}
        elements = list(entry)
        for key, value in zip(elements[::2], elements[1::2]):
            if key.text == "OSBundleLibraries":
                if "IDREF" in value.attrib:
                    value = ids[value.attrib["IDREF"]]
                if value.tag != "dict":
                    raise ValueError(f"{name}: OSBundleLibraries must be a dictionary")
                fields["OSBundleLibraries"] = MACHO["_dict_values"](value, ids)
        records[name] = fields
    return records


def top_segments(data, label):
    segments, _ = MACHO["_parse_macho_segments"](
        data, 0, label=label, allowed_filetypes=(MACHO["MH_EXECUTE"],)
    )
    return segments


def embedded_layout(data, outer, name, fields):
    executable_size = int(fields.get("_PrelinkExecutableSize", "0"), 0)
    result = {
        "prelink_executable_size_bytes": executable_size,
        "payload_file_bytes": 0,
        "header_file_offset": None,
        "lc_uuid": None,
        "lc_symtab_symbol_count": None,
        "segments": {},
        "text_exec_status": "metadata_only",
    }
    if executable_size == 0:
        return result

    address = int(fields["_PrelinkExecutableLoadAddr"], 0)
    offset = MACHO["_file_offset_for_va"](outer, address, executable_size, label=name)
    segments, symtab = MACHO["_parse_macho_segments"](
        data, offset, label=name, allowed_filetypes=(MACHO["MH_KEXT_BUNDLE"], MACHO["MH_EXECUTE"])
    )
    text = MACHO["_unique_segment"](segments, "__TEXT", label=name)
    if (text["vmaddr"], text["filesize"]) != (address, executable_size):
        raise ValueError(f"{name}: __TEXT extent disagrees with prelink metadata")
    result.update(
        header_file_offset=offset,
        lc_uuid=MACHO["_macho_uuid"](data, offset, label=name),
        lc_symtab_symbol_count=MACHO["_embedded_symtab_symbol_count"](
            data, offset, symtab, label=name
        ),
        text_exec_status="absent",
    )

    for segment in segments:
        segment_name = segment["name"]
        if segment_name in result["segments"]:
            raise ValueError(f"{name}: duplicate segment {segment_name}")
        size = segment["filesize"]
        file_offset = None
        if size:
            # Embedded segment fileoffs need not locate the bytes in the cache.
            file_offset = MACHO["_file_offset_for_va"](
                outer, segment["vmaddr"], size, label=f"{name} {segment_name}"
            )
            if not 0 <= file_offset <= len(data) - size:
                raise ValueError(f"{name}: {segment_name} is outside the kernelcache")
        row = {"file_bytes": size, "vm_bytes": segment["vmsize"], "file_offset": file_offset}
        if segment_name == "__TEXT_EXEC":
            row["sha256"] = None
            result["text_exec_status"] = "unbacked"
            if size:
                if not segment["initprot"] & MACHO["VM_PROT_EXECUTE"]:
                    raise ValueError(f"{name}: __TEXT_EXEC lacks execute permission")
                row["sha256"] = hashlib.sha256(data[file_offset:file_offset + size]).hexdigest()
                result["text_exec_status"] = "present"
        result["segments"][segment_name] = row
        result["payload_file_bytes"] += size
    return result


def audit(stock_path, wave2_path):
    stock_sha = MACHO["PINNED_STOCK_20H392_SHA256"]
    stock = read_pinned(stock_path, stock_sha)
    wave2 = read_pinned(wave2_path, WAVE2_SHA256)
    stock_records, wave2_records = prelink_records(stock), prelink_records(wave2)
    stock_outer = top_segments(stock, "stock 20H392")
    wave2_outer = top_segments(wave2, "Wave 2")
    bundles = {}
    for name in BUNDLES:
        fields = stock_records[name]
        layout = embedded_layout(stock, stock_outer, name, fields)
        baseline = wave2_records.get(name)
        wave2_layout = embedded_layout(wave2, wave2_outer, name, baseline) if baseline is not None else None
        baseline_bytes = wave2_layout["payload_file_bytes"] if wave2_layout is not None else 0
        bundles[name] = {
            "CFBundleIdentifier": name,
            "CFBundleVersion": fields["CFBundleVersion"],
            "CFBundleExecutable": fields.get("CFBundleExecutable"),
            "OSBundleIsKernelComponent": fields.get("OSBundleIsKernelComponent"),
            "OSBundleLibraries": fields["OSBundleLibraries"],
            "stock": layout,
            "wave2": wave2_layout,
            "payload_delta_bytes": layout["payload_file_bytes"] - baseline_bytes,
        }

    external = {dep for bundle in bundles.values() for dep in bundle["OSBundleLibraries"]} - bundles.keys()
    providers = {
        name: {
            "CFBundleVersion": wave2_records[name]["CFBundleVersion"],
            "prelink_executable_size_bytes": int(wave2_records[name].get("_PrelinkExecutableSize", "0"), 0),
        }
        for name in sorted(external & wave2_records.keys())
    }
    return {
        "schema_version": 1,
        "build": "20H392",
        "inputs": {
            "stock_kernelcache": {"path": str(STOCK), "sha256": stock_sha},
            "wave2_kernel": {"path": str(WAVE2), "sha256": WAVE2_SHA256},
        },
        "bundles": bundles,
        "wave2_dependency_providers": providers,
        "dependencies_outside_wave2_and_the_ten_bundles": sorted(external - providers.keys()),
        "totals": {
            "stock_payload_file_bytes": sum(b["stock"]["payload_file_bytes"] for b in bundles.values()),
            "wave2_payload_file_bytes": sum(b["wave2"]["payload_file_bytes"] for b in bundles.values() if b["wave2"]),
            "wave3_payload_delta_bytes": sum(b["payload_delta_bytes"] for b in bundles.values()),
            "prelink_executable_size_delta_bytes": sum(
                b["stock"]["prelink_executable_size_bytes"]
                - (b["wave2"]["prelink_executable_size_bytes"] if b["wave2"] else 0)
                for b in bundles.values()
            ),
        },
        "size_basis": (
            "Sum of embedded LC_SEGMENT_64 file-backed byte counts for the ten bundles, "
            "less the same bundles' file-backed bytes in Wave 2. Excludes image layout padding "
            "and prelink XML. _PrelinkExecutableSize is reported separately and measures __TEXT."
        ),
    }


def main():
    try:
        report = audit(ROOT / STOCK, WAVE2)
        output = json.dumps(report, indent=2, sort_keys=True) + "\n"
        with tempfile.TemporaryDirectory(prefix=".wave3-audit-", dir=REPORT.parent) as directory:
            staged = Path(directory) / REPORT.name
            staged.write_text(output, encoding="utf-8")
            staged.replace(REPORT)
    except (MACHO["AuditError"], OSError, KeyError, ValueError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    delta = report["totals"]["wave3_payload_delta_bytes"]
    print(f"{len(report['bundles'])} Wave 3 kexts, {delta:+,} file-backed bytes vs Wave 2")
    print(REPORT.relative_to(ROOT))
    return 0


if __name__ == "__main__":
    sys.exit(main())
